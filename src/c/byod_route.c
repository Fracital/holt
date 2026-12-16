/*
 * src/c/byod_route.c - native C11 BYOD domain router replacing OpenResty's link_routes.lua.
 *
 * Looks up `HMGET linkroute:v1 __ready <suffixes...>` over the injected shared Redis handle,
 * mapping custom domains to abstract, fracital, stomp, holy, or krunk (with holywisp placeholder
 * for unmapped domains). Maintains a thread-safe 30s fresh / 24h stale in-memory cache with
 * Redis-down backoff, site capability mask fallback, and safe pub/sub invalidation.
 */
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *holt_byod_site_name(enum holt_byod_site site) {
	switch (site) {
	case HOLT_SITE_ABSTRACT: return "abstract";
	case HOLT_SITE_FRACITAL: return "fracital";
	case HOLT_SITE_STOMP:    return "stomp";
	case HOLT_SITE_HOLY:     return "holy";
	case HOLT_SITE_KRUNK:    return "krunk";
	case HOLT_SITE_HOLYWISP: return "holywisp";
	case HOLT_SITE_SPLASH:   return "splash";
	}
	return "abstract";
}

int holt_byod_site_parse(const char *name, enum holt_byod_site *out) {
	if (!name || !*name) return 0;
	enum holt_byod_site s;
	if (strcmp(name, "abstract") == 0) s = HOLT_SITE_ABSTRACT;
	else if (strcmp(name, "fracital") == 0) s = HOLT_SITE_FRACITAL;
	else if (strcmp(name, "stomp") == 0) s = HOLT_SITE_STOMP;
	else if (strcmp(name, "holy") == 0) s = HOLT_SITE_HOLY;
	else if (strcmp(name, "krunk") == 0) s = HOLT_SITE_KRUNK;
	else if (strcmp(name, "splash") == 0) s = HOLT_SITE_SPLASH;
	else return 0;
	if (out) *out = s;
	return 1;
}

static enum holt_byod_site site_usable(uint32_t mask, enum holt_byod_site s) {
	uint32_t bit = 1u << (unsigned)s;
	return (mask & bit) ? s : HOLT_SITE_ABSTRACT;
}

// Host normalization matching link_routes.lua:94-107 (strip :port, trailing '.', leading 'www.',
// then enforce length <= 253 and [a-z0-9_.-]).
int holt_normalize_host(const char *host, char *out, size_t out_cap) {
	if (!host || !out || out_cap < 2) return -1;

	const char *colon = strchr(host, ':');
	size_t len = colon ? (size_t)(colon - host) : strlen(host);
	if (colon) {
		const char *p = colon + 1;
		if (!*p) return -1;
		while (*p) {
			if (!isdigit((unsigned char)*p)) return -1;
			p++;
		}
	}

	while (len > 0 && host[len - 1] == '.') len--;
	if (len == 0 || len > HOLT_MAX_DOMAIN_LEN + 4u) return -1;

	char buf[HOLT_MAX_DOMAIN_LEN + 5];
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)host[i];
		if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) {
			return -1;
		}
		buf[i] = (char)c;
	}
	buf[len] = '\0';

	// Strip leading www. BEFORE checking len > 253 (matches link_routes.lua:99-100).
	const char *start = buf;
	if (len > 4 && memcmp(start, "www.", 4) == 0) {
		start += 4;
		len -= 4;
	}
	if (len == 0 || len > HOLT_MAX_DOMAIN_LEN || start[0] == '.' || strstr(start, "..") != NULL) {
		return -1;
	}
	if (len + 1u > out_cap) return -1;

	memcpy(out, start, len + 1u);
	return 0;
}

// Strict TLS SNI normalization: lowercase, strip trailing '.', preserve 'www.', enforce RFC 1035
// label syntax (no ':port', no '_', no leading/trailing '-', no all-numeric TLD, at least 1 dot).
int holt_normalize_sni(const char *sni, char *out, size_t out_cap) {
	if (!sni || !out || out_cap < 2) return -1;
	size_t len = strlen(sni);
	while (len > 0 && sni[len - 1] == '.') len--;
	if (len == 0 || len > HOLT_MAX_DOMAIN_LEN || len + 1u > out_cap) return -1;

	size_t label_len = 0;
	int dot_count = 0;
	int last_label_all_digits = 1;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)sni[i];
		if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
		if (c == '.') {
			if (label_len == 0 || label_len > 63 || out[i - 1] == '-') return -1;
			dot_count++;
			label_len = 0;
			last_label_all_digits = 1;
		} else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			if (label_len == 0 && c == '-') return -1;
			if (!isdigit(c)) last_label_all_digits = 0;
			label_len++;
			if (label_len > 63) return -1;
		} else {
			return -1;
		}
		out[i] = (char)c;
	}
	if (label_len == 0 || out[len - 1] == '-' || dot_count == 0 || last_label_all_digits) {
		return -1;
	}
	out[len] = '\0';
	return 0;
}

size_t holt_domain_candidates(const char *norm_host,
                              char out[HOLT_MAX_DOMAIN_LABELS][HOLT_MAX_DOMAIN_LEN + 1]) {
	if (!norm_host || !*norm_host) return 0;
	size_t count = 0;
	snprintf(out[count++], HOLT_MAX_DOMAIN_LEN + 1, "%s", norm_host);

	const char *rest = norm_host;
	while (count < HOLT_MAX_DOMAIN_LABELS) {
		const char *dot = strchr(rest, '.');
		if (!dot) break;
		rest = dot + 1;
		if (!strchr(rest, '.')) break; // Never query a bare TLD
		snprintf(out[count++], HOLT_MAX_DOMAIN_LEN + 1, "%s", rest);
	}
	return count;
}

typedef struct byod_entry {
	char host[HOLT_MAX_DOMAIN_LEN + 1];
	enum holt_byod_site fresh_site;
	uint64_t fresh_until_ms;
	enum holt_byod_site stale_site;
	uint64_t stale_until_ms;
	int has_stale;
	uint64_t last_access_ms;
} byod_entry;

struct holt_byod_router {
	holt_byod_config cfg;
	holt_ctx *parent;
	pthread_mutex_t mu;
	byod_entry *entries;
	size_t count;
	size_t cap;
	uint64_t redis_down_until_ms;
	void *sub_handle;
};

static void byod_pubsub_on_invalidate(const char *channel, const char *msg, size_t msg_len,
                                      void *ud) {
	(void)channel;
	holt_byod_router *r = (holt_byod_router *)ud;
	if (!r) return;
	if (!msg || msg_len == 0 || (msg_len == 1 && msg[0] == '*')) {
		holt_byod_router_invalidate(r, NULL);
		return;
	}
	// Reject overlong pub/sub messages instead of silently truncating.
	if (msg_len > HOLT_MAX_DOMAIN_LEN) return;
	char domain[HOLT_MAX_DOMAIN_LEN + 1];
	memcpy(domain, msg, msg_len);
	domain[msg_len] = '\0';
	holt_byod_router_invalidate(r, domain);
}

holt_byod_router *holt_byod_router_new(const holt_byod_config *cfg, holt_ctx *parent) {
	if (!cfg || !parent) return NULL;
	holt_byod_router *r = calloc(1, sizeof(*r));
	if (!r) return NULL;
	r->cfg = *cfg;
	if (r->cfg.fresh_ttl_s == 0) r->cfg.fresh_ttl_s = 30;
	if (r->cfg.stale_ttl_s == 0) r->cfg.stale_ttl_s = 86400;
	if (r->cfg.retry_ttl_s == 0) r->cfg.retry_ttl_s = 5;
	if (r->cfg.down_ttl_s == 0) r->cfg.down_ttl_s = 2;
	if (r->cfg.sites_mask == 0) r->cfg.sites_mask = HOLT_SITE_MASK_ALL;
	r->cfg.sites_mask |= HOLT_SITE_BIT_ABSTRACT;
	if (!r->cfg.redis_hash[0]) {
		snprintf(r->cfg.redis_hash, sizeof(r->cfg.redis_hash), "linkroute:v1");
	}
	r->parent = parent;
	r->cap = cfg->max_entries > 0 ? cfg->max_entries : 4096;
	r->entries = calloc(r->cap, sizeof(*r->entries));
	if (!r->entries) {
		free(r);
		return NULL;
	}
	pthread_mutex_init(&r->mu, NULL);

	if (r->cfg.invalidation_channel[0] && parent->app && parent->app->redis &&
	    parent->app->redis->ops && parent->app->redis->ops->subscribe) {
		(void)parent->app->redis->ops->subscribe(parent->app->redis->impl,
		                                         r->cfg.invalidation_channel,
		                                         byod_pubsub_on_invalidate, r, &r->sub_handle);
	}
	return r;
}

void holt_byod_router_free(holt_byod_router *r) {
	if (!r) return;
	// Unsubscribe BEFORE destroying mutex / freeing `r` to prevent pub/sub UAF.
	if (r->sub_handle && r->parent && r->parent->app && r->parent->app->redis &&
	    r->parent->app->redis->ops && r->parent->app->redis->ops->unsubscribe) {
		r->parent->app->redis->ops->unsubscribe(r->parent->app->redis->impl, r->sub_handle);
		r->sub_handle = NULL;
	}
	pthread_mutex_destroy(&r->mu);
	free(r->entries);
	free(r);
}

static byod_entry *byod_find_locked(holt_byod_router *r, const char *host) {
	for (size_t i = 0; i < r->count; i++) {
		if (strcmp(r->entries[i].host, host) == 0) return &r->entries[i];
	}
	return NULL;
}

static byod_entry *byod_upsert_locked(holt_byod_router *r, const char *host, uint64_t now_ms) {
	byod_entry *e = byod_find_locked(r, host);
	if (e) {
		e->last_access_ms = now_ms;
		return e;
	}
	if (r->count < r->cap) {
		e = &r->entries[r->count++];
		memset(e, 0, sizeof(*e));
		snprintf(e->host, sizeof(e->host), "%s", host);
		e->last_access_ms = now_ms;
		return e;
	}
	size_t victim = 0;
	for (size_t i = 1; i < r->count; i++) {
		if (r->entries[i].last_access_ms < r->entries[victim].last_access_ms) victim = i;
	}
	e = &r->entries[victim];
	memset(e, 0, sizeof(*e));
	snprintf(e->host, sizeof(e->host), "%s", host);
	e->last_access_ms = now_ms;
	return e;
}

// Expire fresh TTL immediately while preserving the 24h stale fallback copy.
void holt_byod_router_invalidate(holt_byod_router *r, const char *domain) {
	if (!r) return;
	pthread_mutex_lock(&r->mu);
	if (!domain || !*domain || strcmp(domain, "*") == 0) {
		for (size_t i = 0; i < r->count; i++) {
			r->entries[i].fresh_until_ms = 0;
		}
		pthread_mutex_unlock(&r->mu);
		return;
	}
	char norm[HOLT_MAX_DOMAIN_LEN + 1];
	if (holt_normalize_host(domain, norm, sizeof(norm)) != 0) {
		pthread_mutex_unlock(&r->mu);
		return;
	}
	size_t nlen = strlen(norm);
	for (size_t i = 0; i < r->count; i++) {
		size_t hlen = strlen(r->entries[i].host);
		int match = (hlen == nlen && strcmp(r->entries[i].host, norm) == 0) ||
		            (hlen > nlen && r->entries[i].host[hlen - nlen - 1] == '.' &&
		             strcmp(r->entries[i].host + (hlen - nlen), norm) == 0);
		if (match) {
			r->entries[i].fresh_until_ms = 0;
		}
	}
	pthread_mutex_unlock(&r->mu);
}

enum holt_byod_site holt_byod_router_resolve(holt_byod_router *r, const char *host) {
	if (!r) return HOLT_SITE_ABSTRACT;

	char norm[HOLT_MAX_DOMAIN_LEN + 1];
	if (holt_normalize_host(host, norm, sizeof(norm)) != 0) {
		return site_usable(r->cfg.sites_mask, r->cfg.default_site);
	}

	uint64_t now_ms = holt_now_ms(r->parent);

	pthread_mutex_lock(&r->mu);
	byod_entry *e = byod_find_locked(r, norm);
	if (e && now_ms < e->fresh_until_ms) {
		e->last_access_ms = now_ms;
		enum holt_byod_site hit = site_usable(r->cfg.sites_mask, e->fresh_site);
		pthread_mutex_unlock(&r->mu);
		return hit;
	}
	int redis_down = (now_ms < r->redis_down_until_ms);
	pthread_mutex_unlock(&r->mu);

	int answered = 0;
	int got_valid = 0;
	enum holt_byod_site resolved = r->cfg.default_site;

	hw_redis_client *rc = (r->parent->app) ? r->parent->app->redis : NULL;
	if (!redis_down && rc && rc->ops && rc->ops->hmget) {
		char cands[HOLT_MAX_DOMAIN_LABELS][HOLT_MAX_DOMAIN_LEN + 1];
		size_t cand_count = holt_domain_candidates(norm, cands);

		const char *fields[HOLT_MAX_DOMAIN_LABELS + 1];
		char *vals[HOLT_MAX_DOMAIN_LABELS + 1];
		size_t lens[HOLT_MAX_DOMAIN_LABELS + 1];
		fields[0] = "__ready";
		for (size_t i = 0; i < cand_count; i++) fields[i + 1] = cands[i];
		memset(vals, 0, sizeof(vals));
		memset(lens, 0, sizeof(lens));

		if (rc->ops->hmget(rc->impl, r->cfg.redis_hash, fields, cand_count + 1u, vals, lens) == 0) {
			answered = 1;
			if (vals[0] != NULL) {
				got_valid = 1;
				resolved = r->cfg.default_site;
				for (size_t i = 0; i < cand_count; i++) {
					enum holt_byod_site parsed;
					if (vals[i + 1] && holt_byod_site_parse(vals[i + 1], &parsed)) {
						resolved = parsed;
						break;
					}
				}
			}
			for (size_t i = 0; i < cand_count + 1u; i++) free(vals[i]);
		}
	}

	now_ms = holt_now_ms(r->parent);
	pthread_mutex_lock(&r->mu);
	e = byod_upsert_locked(r, norm, now_ms);
	if (got_valid) {
		e->fresh_site = resolved;
		e->fresh_until_ms = now_ms + (uint64_t)r->cfg.fresh_ttl_s * 1000u;
		e->stale_site = resolved;
		e->stale_until_ms = now_ms + (uint64_t)r->cfg.stale_ttl_s * 1000u;
		e->has_stale = 1;
		pthread_mutex_unlock(&r->mu);
		return site_usable(r->cfg.sites_mask, resolved);
	}

	if (!redis_down && !answered) {
		r->redis_down_until_ms = now_ms + (uint64_t)r->cfg.down_ttl_s * 1000u;
	}

	enum holt_byod_site fallback = r->cfg.unavailable_site;
	if (e->has_stale && now_ms < e->stale_until_ms) {
		fallback = e->stale_site;
	}
	e->fresh_site = fallback;
	e->fresh_until_ms = now_ms + (uint64_t)r->cfg.retry_ttl_s * 1000u;
	pthread_mutex_unlock(&r->mu);
	return site_usable(r->cfg.sites_mask, fallback);
}
