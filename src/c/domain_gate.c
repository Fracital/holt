/*
 * src/c/domain_gate.c - on-demand TLS SNI domain approval gate (allow_domain(sni)).
 *
 * Replaces the 800ms HTTP hop to 172.16.5.62:8822/ask by evaluating:
 *   1. Static local allowlist (krunkio, fracital, holyunb, blockshooter names).
 *   2. Shared Redis `linkroute:v1` suffix lookup (with www. stripped for routing).
 *   3. Shared Postgres `link_route` suffix lookup (`WHERE domain IN ($1, ...)`).
 *   4. Optional live DNS A/AAAA check callback (edge load-balancer IP check).
 *
 * Preserves exact normalized SNI (including `www.`) for `auto-ssl:<sni>:latest` cert lookup
 * and `on_acme_order(sni)` triggers. Uses positive/negative caching (never caching backend
 * errors as DENY) and per-SNI single-flight coalescing across concurrent handshakes.
 */
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct gate_cache_entry {
	char sni[HOLT_MAX_DOMAIN_LEN + 1];
	enum holt_domain_decision decision;
	uint64_t expires_at_ms;
	uint64_t last_access_ms;
} gate_cache_entry;

typedef struct gate_inflight {
	char sni[HOLT_MAX_DOMAIN_LEN + 1];
	pthread_cond_t cv;
	int done;
	int waiters;
	enum holt_domain_decision result;
	struct gate_inflight *next;
} gate_inflight;

struct holt_domain_gate {
	holt_domain_gate_config cfg;
	holt_ctx *parent;
	pthread_mutex_t mu;
	gate_cache_entry *entries;
	size_t count;
	size_t cap;
	gate_inflight *inflight;
};

holt_domain_gate *holt_domain_gate_new(const holt_domain_gate_config *cfg, holt_ctx *parent) {
	if (!cfg || !parent) return NULL;
	holt_domain_gate *g = calloc(1, sizeof(*g));
	if (!g) return NULL;
	g->cfg = *cfg;
	if (g->cfg.positive_ttl_s == 0) g->cfg.positive_ttl_s = 300;
	if (g->cfg.negative_ttl_s == 0) g->cfg.negative_ttl_s = 30;
	if (!g->cfg.cert_key_pattern[0]) {
		snprintf(g->cfg.cert_key_pattern, sizeof(g->cfg.cert_key_pattern), "auto-ssl:%%s:latest");
	}
	if (!g->cfg.acme_key_pattern[0]) {
		snprintf(g->cfg.acme_key_pattern, sizeof(g->cfg.acme_key_pattern), "holywisp:acme:%%s");
	}
	g->parent = parent;
	g->cap = cfg->max_entries > 0 ? cfg->max_entries : 4096;
	g->entries = calloc(g->cap, sizeof(*g->entries));
	if (!g->entries) {
		free(g);
		return NULL;
	}
	pthread_mutex_init(&g->mu, NULL);
	return g;
}

void holt_domain_gate_free(holt_domain_gate *g) {
	if (!g) return;
	gate_inflight *f = g->inflight;
	while (f) {
		gate_inflight *next = f->next;
		pthread_cond_destroy(&f->cv);
		free(f);
		f = next;
	}
	pthread_mutex_destroy(&g->mu);
	free(g->entries);
	free(g);
}

static gate_cache_entry *gate_find_locked(holt_domain_gate *g, const char *sni) {
	for (size_t i = 0; i < g->count; i++) {
		if (strcmp(g->entries[i].sni, sni) == 0) return &g->entries[i];
	}
	return NULL;
}

static void gate_store_locked(holt_domain_gate *g, const char *sni,
                              enum holt_domain_decision dec, uint64_t now_ms) {
	gate_cache_entry *e = gate_find_locked(g, sni);
	if (!e) {
		if (g->count < g->cap) {
			e = &g->entries[g->count++];
		} else {
			size_t victim = 0;
			for (size_t i = 1; i < g->count; i++) {
				if (g->entries[i].last_access_ms < g->entries[victim].last_access_ms) victim = i;
			}
			e = &g->entries[victim];
		}
		snprintf(e->sni, sizeof(e->sni), "%s", sni);
	}
	uint32_t ttl_s = (dec == HOLT_DOMAIN_ALLOW) ? g->cfg.positive_ttl_s : g->cfg.negative_ttl_s;
	e->decision = dec;
	e->expires_at_ms = now_ms + (uint64_t)ttl_s * 1000u;
	e->last_access_ms = now_ms;
}

void holt_domain_gate_invalidate_entry(holt_domain_gate *g, const char *sni) {
	if (!g) return;
	pthread_mutex_lock(&g->mu);
	if (!sni || !*sni || strcmp(sni, "*") == 0) {
		g->count = 0;
		pthread_mutex_unlock(&g->mu);
		return;
	}
	char norm[HOLT_MAX_DOMAIN_LEN + 1];
	if (holt_normalize_sni(sni, norm, sizeof(norm)) == 0) {
		for (size_t i = 0; i < g->count; i++) {
			if (strcmp(g->entries[i].sni, norm) == 0) {
				g->entries[i] = g->entries[g->count - 1];
				g->count--;
				break;
			}
		}
	}
	pthread_mutex_unlock(&g->mu);
}

static int static_allow_match(const holt_domain_gate *g, const char *sni) {
	size_t slen = strlen(sni);
	for (size_t i = 0; i < g->cfg.static_allow_count; i++) {
		const char *pat = g->cfg.static_allow_domains[i];
		if (!pat[0]) continue;
		if (strcmp(pat, sni) == 0) return 1;
		// Wildcard "*.example.com" matches apex subdomains.
		if (pat[0] == '*' && pat[1] == '.') {
			const char *suffix = pat + 1; // ".example.com"
			size_t suflen = strlen(suffix);
			if (slen > suflen && strcmp(sni + (slen - suflen), suffix) == 0) return 1;
		}
	}
	return 0;
}

static enum holt_domain_decision gate_lookup_backend(holt_domain_gate *g, const char *exact_sni) {
	hw_app_ctx *app = g->parent->app;
	int approved = 0;
	int has_cert = 0;
	int any_backend_ok = 0;
	int any_backend_err = 0;

	// Build routing suffix candidates (with www. stripped, matching link_route / linkroute:v1).
	char route_host[HOLT_MAX_DOMAIN_LEN + 1];
	char cands[HOLT_MAX_DOMAIN_LABELS][HOLT_MAX_DOMAIN_LEN + 1];
	size_t cand_count = 0;
	if (holt_normalize_host(exact_sni, route_host, sizeof(route_host)) == 0) {
		cand_count = holt_domain_candidates(route_host, cands);
	}

	// 1. Static local allowlist.
	if (static_allow_match(g, exact_sni)) {
		approved = 1;
		any_backend_ok = 1;
	}

	// 2. Shared Redis `linkroute:v1` suffix lookup (for approval) and `auto-ssl:<exact_sni>:latest`
	//    (ONLY to determine whether a cert already exists, never as standalone approval).
	if (app && app->redis && app->redis->ops) {
		if (!approved && app->redis->ops->hmget && cand_count > 0) {
			const char *fields[HOLT_MAX_DOMAIN_LABELS + 1];
			char *vals[HOLT_MAX_DOMAIN_LABELS + 1];
			size_t lens[HOLT_MAX_DOMAIN_LABELS + 1];
			fields[0] = "__ready";
			for (size_t i = 0; i < cand_count; i++) fields[i + 1] = cands[i];
			memset(vals, 0, sizeof(vals));
			memset(lens, 0, sizeof(lens));

			if (app->redis->ops->hmget(app->redis->impl, g->parent->cfg.byod.redis_hash, fields,
			                           cand_count + 1u, vals, lens) == 0) {
				if (vals[0] != NULL) {
					any_backend_ok = 1;
					for (size_t i = 0; i < cand_count; i++) {
						if (vals[i + 1] && holt_byod_site_parse(vals[i + 1], NULL)) {
							approved = 1;
							break;
						}
					}
				} else {
					any_backend_err = 1;
				}
				for (size_t i = 0; i < cand_count + 1u; i++) free(vals[i]);
			} else {
				any_backend_err = 1;
			}
		}
	}

	// 3. Shared Postgres `link_route` suffix match (`WHERE domain IN ($1, ...)`).
	if (!approved && app && app->pg && app->pg->ops && app->pg->ops->exec_params && cand_count > 0) {
		char sql[256];
		int pos = snprintf(sql, sizeof(sql), "SELECT 1 FROM link_route WHERE domain IN (");
		int sql_ok = (pos > 0 && (size_t)pos < sizeof(sql));
		const char *params[HOLT_MAX_DOMAIN_LABELS];
		for (size_t i = 0; i < cand_count && sql_ok; i++) {
			params[i] = cands[i];
			int step = snprintf(sql + pos, sizeof(sql) - (size_t)pos, "%s$%zu",
			                    i == 0 ? "" : ",", i + 1u);
			if (step < 0 || (size_t)step >= sizeof(sql) - (size_t)pos) {
				sql_ok = 0;
			} else {
				pos += step;
			}
		}
		if (sql_ok) {
			int step = snprintf(sql + pos, sizeof(sql) - (size_t)pos, ") LIMIT 1");
			if (step < 0 || (size_t)step >= sizeof(sql) - (size_t)pos) sql_ok = 0;
		}

		if (sql_ok) {
			hw_pg_result res;
			memset(&res, 0, sizeof(res));
			if (app->pg->ops->exec_params(app->pg->impl, sql, (int)cand_count, params, &res) == 0) {
				any_backend_ok = 1;
				if (res.row_count > 0) approved = 1;
				hw_pg_result_free(&res);
			} else {
				any_backend_err = 1;
			}
		}
	}

	// 4. Optional live DNS A/AAAA edge load-balancer check (matches domains-service.ts:116).
	if (!approved && g->cfg.dns_check) {
		int drc = g->cfg.dns_check(exact_sni, g->cfg.dns_ud);
		if (drc == 1) {
			approved = 1;
			any_backend_ok = 1;
		} else if (drc == 0) {
			any_backend_ok = 1;
		} else {
			any_backend_err = 1;
		}
	}

	if (!approved) {
		// Never negative-cache a backend outage as DENY.
		return (!any_backend_ok && any_backend_err) ? HOLT_DOMAIN_ERROR : HOLT_DOMAIN_DENY;
	}

	// Only check `auto-ssl:<exact_sni>:latest` after approval so denied/flood SNIs never waste a Redis GET.
	if (app && app->redis && app->redis->ops && app->redis->ops->get) {
		char cert_key[HOLT_MAX_DOMAIN_LEN + 128];
		if (holt_format_key_pattern(g->cfg.cert_key_pattern, exact_sni, cert_key, sizeof(cert_key)) == 0) {
			char *cert_val = NULL;
			size_t cert_len = 0;
			int rc = app->redis->ops->get(app->redis->impl, cert_key, &cert_val, &cert_len);
			if (rc == 1 && cert_val && cert_len > 0) {
				has_cert = 1;
			}
			free(cert_val);
		}
	}

	// Trigger on-demand ACME order for exact_sni (preserving www.) if no cert exists yet.
	if (!has_cert && g->cfg.on_acme_order) {
		if (g->cfg.on_acme_order(exact_sni, g->cfg.acme_ud) != 0) {
			return HOLT_DOMAIN_ERROR;
		}
	}
	return HOLT_DOMAIN_ALLOW;
}

enum holt_domain_decision holt_domain_gate_allow(holt_domain_gate *g, const char *sni) {
	if (!g || !sni || !*sni) return HOLT_DOMAIN_DENY;

	char exact_sni[HOLT_MAX_DOMAIN_LEN + 1];
	if (holt_normalize_sni(sni, exact_sni, sizeof(exact_sni)) != 0) return HOLT_DOMAIN_DENY;

	uint64_t now_ms = holt_now_ms(g->parent);

	pthread_mutex_lock(&g->mu);
	gate_cache_entry *e = gate_find_locked(g, exact_sni);
	if (e && now_ms < e->expires_at_ms) {
		e->last_access_ms = now_ms;
		enum holt_domain_decision hit = e->decision;
		pthread_mutex_unlock(&g->mu);
		return hit;
	}

	// Single-flight coalescing: join an existing in-flight lookup for the same SNI if present.
	gate_inflight *flight = g->inflight;
	while (flight) {
		if (strcmp(flight->sni, exact_sni) == 0) break;
		flight = flight->next;
	}
	if (flight) {
		flight->waiters++;
		while (!flight->done) {
			pthread_cond_wait(&flight->cv, &g->mu);
		}
		enum holt_domain_decision dec = flight->result;
		flight->waiters--;
		if (flight->waiters == 0) {
			pthread_cond_destroy(&flight->cv);
			free(flight);
		}
		pthread_mutex_unlock(&g->mu);
		return dec;
	}

	flight = calloc(1, sizeof(*flight));
	if (!flight) {
		pthread_mutex_unlock(&g->mu);
		return HOLT_DOMAIN_ERROR;
	}
	snprintf(flight->sni, sizeof(flight->sni), "%s", exact_sni);
	pthread_cond_init(&flight->cv, NULL);
	flight->next = g->inflight;
	g->inflight = flight;
	pthread_mutex_unlock(&g->mu);

	enum holt_domain_decision dec = gate_lookup_backend(g, exact_sni);

	now_ms = holt_now_ms(g->parent);
	pthread_mutex_lock(&g->mu);
	if (dec != HOLT_DOMAIN_ERROR) {
		gate_store_locked(g, exact_sni, dec, now_ms);
	}

	gate_inflight **pp = &g->inflight;
	while (*pp) {
		if (*pp == flight) {
			*pp = flight->next;
			break;
		}
		pp = &(*pp)->next;
	}

	flight->result = dec;
	flight->done = 1;
	if (flight->waiters > 0) {
		pthread_cond_broadcast(&flight->cv);
	} else {
		pthread_cond_destroy(&flight->cv);
		free(flight);
	}
	pthread_mutex_unlock(&g->mu);
	return dec;
}
