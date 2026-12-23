/*
 * src/c/hw_module.c - holyWisp one-line App Integration ABI (HW_APP_ABI_VERSION 1) entrypoint.
 *
 * Exports `const hw_app_module *hw_app_module_v1(void)` for both static bundling in libholt.a
 * and dynamic loading as libhw_holt.so via `use holt;` in holyWisp.
 *
 * Consolidates all Holt HTTP/WS services in-process:
 *   - holt.service: /holt-embed.js, /embed, /api/session, /api/me, OPTIONS /api/..., /assets/...,
 *     /<platform>/ proxy embed shell + /<platform>/assets/..., /<platform>/_holt/...
 *   - holt-chat.service: /api/discord/bridge/..., /avatars/<64hex>.webp, /api/platform/<id>/...
 *   - holt-lab.service: /lab/...
 *   - Edge domain services: /ask, /internal/ask, /.well-known/acme-challenge/, /room/..., /healthz,
 *     and direct in-process allow_domain(sni) for holyWisp's on-demand ACME TLS.
 *
 * Adapts host->redis, host->pg, host->now_ms, host->wall_sec, and host->arg without duplicating
 * connection pools and without destroying borrowed host pools in .destroy.
 */
#include "holt/c_backend_v2.h"
#include "holt/chat_service.h"
#include "holt/hw_shm_contract.h"
#include "holt/embed_policy.h"
#include "holt/filter_check.h"
#include "holt/holt.h"
#include "holt/identity_token.h"
#include "holt/lab_service.h"
#include "holywisp/app.h"
#include "holywisp/ext_runtime.h"
#include "internal.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__GNUC__) || defined(__clang__)
#define HOLT_EXPORT __attribute__((visibility("default")))
#else
#define HOLT_EXPORT
#endif

#define HOLT_MOD_MAX_ORIGINS_PER_PLAT 16
#define HOLT_MOD_MAX_STATIC_BYTES     (4u * 1024u * 1024u)

// ---- Zero-UB forwarding adapters for host->redis and host->pg --------------------------------

static int adapt_redis_hmget(void *impl, const char *key, const char *const *fields,
                             size_t field_count, char **vals_out, size_t *lens_out) {
	hw_app_redis *r = (hw_app_redis *)impl;
	if (!r || !r->ops || !r->ops->hmget) return -1;
	return r->ops->hmget(r->impl, key, fields, field_count, vals_out, lens_out);
}

static int adapt_redis_get(void *impl, const char *key, char **val_out, size_t *len_out) {
	hw_app_redis *r = (hw_app_redis *)impl;
	if (!r || !r->ops || !r->ops->get) return -1;
	return r->ops->get(r->impl, key, val_out, len_out);
}

static int adapt_redis_set(void *impl, const char *key, const void *val, size_t len,
                           uint64_t ttl_ms) {
	hw_app_redis *r = (hw_app_redis *)impl;
	if (!r || !r->ops || !r->ops->set) return -1;
	return r->ops->set(r->impl, key, val, len, ttl_ms);
}

static int adapt_redis_del(void *impl, const char *key) {
	hw_app_redis *r = (hw_app_redis *)impl;
	if (!r || !r->ops || !r->ops->del) return -1;
	return r->ops->del(r->impl, key);
}

static int adapt_redis_publish(void *impl, const char *channel, const void *msg, size_t len) {
	hw_app_redis *r = (hw_app_redis *)impl;
	if (!r || !r->ops || !r->ops->publish) return -1;
	return r->ops->publish(r->impl, channel, msg, len);
}

static int adapt_redis_subscribe(void *impl, const char *channel, hw_redis_pubsub_cb cb, void *ud,
                                 void **sub_out) {
	hw_app_redis *r = (hw_app_redis *)impl;
	if (!r || !r->ops || !r->ops->subscribe) return -1;
	return r->ops->subscribe(r->impl, channel, cb, ud, sub_out);
}

static void adapt_redis_unsubscribe(void *impl, void *sub) {
	hw_app_redis *r = (hw_app_redis *)impl;
	if (!r || !r->ops || !r->ops->unsubscribe) return;
	r->ops->unsubscribe(r->impl, sub);
}

static const hw_redis_ops ADAPT_REDIS_OPS = {
	.hmget = adapt_redis_hmget,
	.get = adapt_redis_get,
	.set = adapt_redis_set,
	.del = adapt_redis_del,
	.publish = adapt_redis_publish,
	.subscribe = adapt_redis_subscribe,
	.unsubscribe = adapt_redis_unsubscribe,
	.destroy = NULL, // Borrowed from holyWisp: never destroy host->redis
};

static void free_app_pg_result(hw_app_pg_result *res) {
	if (!res || !res->rows) return;
	for (size_t i = 0; i < res->row_count; i++) {
		if (res->rows[i].cols) {
			for (size_t c = 0; c < res->rows[i].col_count; c++) {
				free(res->rows[i].cols[c]);
			}
			free(res->rows[i].cols);
		}
	}
	free(res->rows);
	res->rows = NULL;
	res->row_count = 0;
}

static int adapt_pg_exec_params(void *impl, const char *sql, int nparams,
                                const char *const *params, hw_pg_result *out) {
	hw_app_pg_pool *p = (hw_app_pg_pool *)impl;
	if (!p || !p->ops || !p->ops->exec_params || !out) return -1;

	hw_app_pg_result app_res;
	memset(&app_res, 0, sizeof(app_res));
	int rc = p->ops->exec_params(p->impl, sql, nparams, params, &app_res);
	memset(out, 0, sizeof(*out));
	memcpy(out->err, app_res.err, sizeof(out->err));
	if (rc != 0) {
		free_app_pg_result(&app_res);
		return rc;
	}

	out->col_count = app_res.col_count;
	if (app_res.row_count > 0 && app_res.rows) {
		out->rows = calloc(app_res.row_count, sizeof(*out->rows));
		if (!out->rows) {
			free_app_pg_result(&app_res);
			return -1;
		}
		out->row_count = app_res.row_count;
		for (size_t i = 0; i < app_res.row_count; i++) {
			out->rows[i].cols = app_res.rows[i].cols;
			out->rows[i].col_count = app_res.rows[i].col_count;
		}
		free(app_res.rows);
	}
	return 0;
}

static void adapt_pg_stats(void *impl, size_t *active_out, size_t *idle_out, size_t *max_out) {
	hw_app_pg_pool *p = (hw_app_pg_pool *)impl;
	if (!p || !p->ops || !p->ops->stats) return;
	p->ops->stats(p->impl, active_out, idle_out, max_out);
}

static const hw_pg_pool_ops ADAPT_PG_OPS = {
	.exec_params = adapt_pg_exec_params,
	.stats = adapt_pg_stats,
	.destroy = NULL, // Borrowed from holyWisp: never destroy host->pg
};

// ---- Platform storage & static bundle cache --------------------------------------------------

typedef struct plat_backing {
	char id[33];
	char name[64];
	char identity_namespace[33];
	char default_guild[32];
	char issuer[128];
	char secret[128];
	char hook_secret[128];
	char token_storage_key[64];
	char account_link[256];
	char settings_link[256];
	char verify_email_link[256];
	char sign_in_link[256];
	char origins[HOLT_MOD_MAX_ORIGINS_PER_PLAT][128];
	const char *origin_ptrs[HOLT_MOD_MAX_ORIGINS_PER_PLAT];
	size_t origin_count;
	int trusted;
	int chat;
} plat_backing;

typedef struct hw_ext_syms {
	hw_ext_registry *(*get_global)(void);
	size_t (*list)(const hw_ext_registry *reg, hw_ext_info *out, size_t cap);
	size_t (*match_all)(const hw_ext_registry *reg, const char *url, uint32_t resource_type,
	                    hw_ext_match_result *out, size_t cap);
	int (*install_dir)(hw_ext_registry *reg, const char *dir_path, const char *override_id,
	                   char id_out[HW_EXT_ID_LEN + 1], char *err, size_t err_cap);
	int (*uninstall)(hw_ext_registry *reg, const char *ext_id);
	int (*seed_managed)(hw_ext_registry *reg, const char *ext_id,
	                    const char *key, const char *value_json);
} hw_ext_syms;

typedef struct ext_loader_ctx {
	hw_ext_registry *reg;
	int (*install_dir)(hw_ext_registry *reg, const char *dir_path,
	                   const char *override_id, char *id_out, char *err_buf, size_t err_cap);
	char dir[PATH_MAX];
	long budget_ms;
	_Atomic int stop;
	_Atomic int state; /* bit 0 = thread done, bit 1 = shutdown detached */
	pthread_t thread;
} ext_loader_ctx;

#define EXT_LOADER_DONE     1
#define EXT_LOADER_DETACHED 2

typedef struct holt_mod_state {
	hw_redis_client *redis_wrap;
	hw_pg_pool *pg_wrap;
	hw_app_ctx app;
	holt_ctx *holt;
	holt_lab_ctx *lab;
	holt_event_bus *events;
	holt_rate_limiter *rate_limiter;
	holt_jti_cache *jti_cache;
	holt_shm_region *shm;
	hw_shm_host_syms shm_host;
	int c_backend_v2_enabled;
	hw_ext_syms ext_syms;
	ext_loader_ctx *ext_loader;

	pthread_rwlock_t assets_rw;
	char config_path[PATH_MAX];
	char dist_dir[PATH_MAX];
	char dist_real[PATH_MAX];
	char loader_file[PATH_MAX];
	char public_origin[128];
	char *embed_html;
	size_t embed_html_len;
	holt_embed_hashes script_hashes;
	int has_script_hashes;
	char *loader_js;
	size_t loader_js_len;

	plat_backing plat_store[HOLT_MAX_PLATFORMS];
	holt_embed_platform embed_plats[HOLT_MAX_PLATFORMS];
	holt_identity_platform id_plats[HOLT_MAX_PLATFORMS];
	holt_platform_hook hook_plats[HOLT_MAX_PLATFORMS];
	size_t plat_count;
} holt_mod_state;

// ---- File reading & MIME helpers -------------------------------------------------------------

static char *read_file_bounded(const char *path, size_t max_bytes, size_t *len_out) {
	if (!path || !*path) return NULL;
	FILE *fp = fopen(path, "rb");
	if (!fp) return NULL;
	struct stat st;
	if (fstat(fileno(fp), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
	    (uint64_t)st.st_size > max_bytes) {
		fclose(fp);
		return NULL;
	}
	size_t sz = (size_t)st.st_size;
	char *buf = malloc(sz + 1u);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	size_t got = sz > 0 ? fread(buf, 1, sz, fp) : 0;
	fclose(fp);
	if (got != sz) {
		free(buf);
		return NULL;
	}
	buf[sz] = '\0';
	if (len_out) *len_out = sz;
	return buf;
}

static const char *mime_for_path(const char *path) {
	const char *dot = strrchr(path, '.');
	if (!dot) return "application/octet-stream";
	if (strcmp(dot, ".js") == 0 || strcmp(dot, ".mjs") == 0) return "text/javascript; charset=utf-8";
	if (strcmp(dot, ".css") == 0) return "text/css; charset=utf-8";
	if (strcmp(dot, ".json") == 0) return "application/json; charset=utf-8";
	if (strcmp(dot, ".wasm") == 0) return "application/wasm";
	if (strcmp(dot, ".svg") == 0) return "image/svg+xml";
	if (strcmp(dot, ".png") == 0) return "image/png";
	if (strcmp(dot, ".webp") == 0) return "image/webp";
	if (strcmp(dot, ".woff2") == 0) return "font/woff2";
	if (strcmp(dot, ".html") == 0) return "text/html; charset=utf-8";
	return "application/octet-stream";
}

static void reload_static_assets_locked(holt_mod_state *st) {
	free(st->embed_html);
	st->embed_html = NULL;
	st->embed_html_len = 0;
	st->has_script_hashes = 0;
	memset(&st->script_hashes, 0, sizeof(st->script_hashes));

	free(st->loader_js);
	st->loader_js = NULL;
	st->loader_js_len = 0;
	st->dist_real[0] = '\0';

	if (st->dist_dir[0]) {
		if (realpath(st->dist_dir, st->dist_real) != NULL) {
			char idx_path[PATH_MAX + 32];
			int n = snprintf(idx_path, sizeof(idx_path), "%s/index.html", st->dist_real);
			if (n > 0 && (size_t)n < sizeof(idx_path)) {
				st->embed_html = read_file_bounded(idx_path, HOLT_MOD_MAX_STATIC_BYTES,
				                                   &st->embed_html_len);
				if (st->embed_html &&
				    holt_embed_script_hashes(st->embed_html, st->embed_html_len,
				                             &st->script_hashes) == 0) {
					st->has_script_hashes = 1;
				}
			}
		}
	}

	if (st->loader_file[0]) {
		st->loader_js = read_file_bounded(st->loader_file, HOLT_MOD_MAX_STATIC_BYTES,
		                                  &st->loader_js_len);
	}
}

// ---- Lightweight JSON array/object loader for HOLT_CONFIG_JSON -------------------------------

static const char *j_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *j_skip_str(const char *p) {
	if (*p != '"') return NULL;
	p++;
	while (*p && *p != '"') {
		if (*p == '\\' && p[1]) p += 2;
		else p++;
	}
	return (*p == '"') ? p + 1 : NULL;
}

static const char *j_skip_val(const char *p) {
	p = j_ws(p);
	if (!*p) return NULL;
	if (*p == '"') return j_skip_str(p);
	if (*p == '{' || *p == '[') {
		char stack[32];
		size_t sp = 0;
		stack[sp++] = (*p == '{') ? '}' : ']';
		p++;
		while (*p && sp > 0) {
			if (*p == '"') {
				p = j_skip_str(p);
				if (!p) return NULL;
				continue;
			}
			if (*p == '{' || *p == '[') {
				if (sp >= sizeof(stack)) return NULL;
				stack[sp++] = (*p == '{') ? '}' : ']';
			} else if (*p == '}' || *p == ']') {
				if (stack[sp - 1] != *p) return NULL;
				sp--;
			}
			p++;
		}
		return (sp == 0) ? p : NULL;
	}
	while (*p && *p != ',' && *p != '}' && *p != ']' &&
	       *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
		p++;
	}
	return p;
}

static const char *j_find_key(const char *obj, const char *key) {
	size_t klen = strlen(key);
	const char *p = j_ws(obj);
	if (*p != '{') return NULL;
	p = j_ws(p + 1);
	if (*p == '}') return NULL;
	while (*p) {
		p = j_ws(p);
		if (*p != '"') return NULL;
		const char *ks = p + 1;
		const char *ke = j_skip_str(p);
		if (!ke) return NULL;
		size_t flen = (size_t)((ke - 1) - ks);
		p = j_ws(ke);
		if (*p != ':') return NULL;
		p = j_ws(p + 1);
		if (flen == klen && memcmp(ks, key, klen) == 0) return p;
		p = j_skip_val(p);
		if (!p) return NULL;
		p = j_ws(p);
		if (*p == ',') {
			p++;
			continue;
		}
		break;
	}
	return NULL;
}

static size_t j_parse_string_array(const char *arr_start, char *dst_base, size_t stride,
                                   size_t max_items) {
	const char *p = j_ws(arr_start);
	if (*p != '[') return 0;
	p = j_ws(p + 1);
	size_t count = 0;
	while (*p && *p != ']' && count < max_items) {
		if (*p != '"') break;
		const char *s = p + 1;
		const char *e = j_skip_str(p);
		if (!e) break;
		size_t slen = (size_t)((e - 1) - s);
		if (slen > 0 && slen < stride) {
			char *slot = dst_base + count * stride;
			memcpy(slot, s, slen);
			slot[slen] = '\0';
			count++;
		}
		p = j_ws(e);
		if (*p == ',') p = j_ws(p + 1);
	}
	return count;
}

static void sync_platform_views(holt_mod_state *st, holt_config *cfg) {
	for (size_t i = 0; i < st->plat_count; i++) {
		plat_backing *b = &st->plat_store[i];
		for (size_t j = 0; j < b->origin_count; j++) {
			b->origin_ptrs[j] = b->origins[j];
		}

		holt_embed_platform *ep = &st->embed_plats[i];
		memset(ep, 0, sizeof(*ep));
		ep->id = b->id;
		ep->name = b->name[0] ? b->name : b->id;
		ep->allowed_origins = b->origin_count > 0 ? b->origin_ptrs : NULL;
		ep->allowed_origin_count = b->origin_count;
		ep->links.account = b->account_link[0] ? b->account_link : "/account";
		ep->links.settings = b->settings_link[0] ? b->settings_link : "/settings";
		ep->links.verify_email = b->verify_email_link[0] ? b->verify_email_link : NULL;
		ep->links.sign_in = b->sign_in_link[0] ? b->sign_in_link : NULL;
		ep->token_storage_key = b->token_storage_key[0] ? b->token_storage_key : NULL;
		ep->chat = b->chat;

		holt_identity_platform *ip = &st->id_plats[i];
		memset(ip, 0, sizeof(*ip));
		ip->id = b->id;
		ip->identity_namespace = b->identity_namespace[0] ? b->identity_namespace : b->id;
		ip->issuer = b->issuer[0] ? b->issuer : NULL;
		ip->secret = b->secret[0] ? b->secret : NULL;
		ip->trusted = b->trusted;

		holt_platform_hook *hp = &st->hook_plats[i];
		memset(hp, 0, sizeof(*hp));
		snprintf(hp->platform_id, sizeof(hp->platform_id), "%s", b->id);
		snprintf(hp->identity_namespace, sizeof(hp->identity_namespace), "%s",
		         b->identity_namespace[0] ? b->identity_namespace : b->id);
		snprintf(hp->hook_secret, sizeof(hp->hook_secret), "%s", b->hook_secret);
		hp->trusted = b->trusted;

		if (cfg && i < HOLT_MAX_PLATFORMS) {
			holt_platform_config *pc = &cfg->platforms[i];
			snprintf(pc->id, sizeof(pc->id), "%s", b->id);
			snprintf(pc->name, sizeof(pc->name), "%s", b->name[0] ? b->name : b->id);
			snprintf(pc->identity_namespace, sizeof(pc->identity_namespace), "%s",
			         b->identity_namespace[0] ? b->identity_namespace : b->id);
			snprintf(pc->default_guild, sizeof(pc->default_guild), "%s", b->default_guild);
			pc->trusted = b->trusted;
			pc->chat_enabled = b->chat;
		}
	}
	if (cfg) cfg->platform_count = st->plat_count;
}

static void load_config_json_file(holt_mod_state *st, holt_config *cfg, const char *path) {
	size_t flen = 0;
	char *json = read_file_bounded(path, 512u * 1024u, &flen);
	if (!json) return;

	(void)holt_json_get_string(json, "byod_token", cfg->byod_token, sizeof(cfg->byod_token));
	(void)holt_json_get_string(json, "license_secret", cfg->license_secret,
	                           sizeof(cfg->license_secret));
	(void)holt_json_get_string(json, "session_secret", cfg->session_secret,
	                           sizeof(cfg->session_secret));
	int lic_on = 1;
	if (holt_json_get_bool(json, "licensing", &lic_on) == 0) {
		cfg->licensing_enabled = lic_on;
	}
	(void)holt_json_get_string(json, "public_origin", st->public_origin, sizeof(st->public_origin));
	(void)holt_json_get_string(json, "dist_dir", st->dist_dir, sizeof(st->dist_dir));
	(void)holt_json_get_string(json, "loader_file", st->loader_file, sizeof(st->loader_file));

	const char *plats = j_find_key(json, "platforms");
	if (plats && *j_ws(plats) == '[') {
		const char *p = j_ws(j_ws(plats) + 1);
		while (*p && *p != ']' && st->plat_count < HOLT_MAX_PLATFORMS) {
			if (*p != '{') break;
			const char *end = j_skip_val(p);
			if (!end) break;
			size_t obj_len = (size_t)(end - p);
			char *obj = malloc(obj_len + 1u);
			if (!obj) break;
			memcpy(obj, p, obj_len);
			obj[obj_len] = '\0';

			plat_backing *b = &st->plat_store[st->plat_count];
			memset(b, 0, sizeof(*b));
			if (holt_json_get_string(obj, "id", b->id, sizeof(b->id)) == 0 && b->id[0]) {
				(void)holt_json_get_string(obj, "name", b->name, sizeof(b->name));
				(void)holt_json_get_string(obj, "identityNamespace", b->identity_namespace,
				                           sizeof(b->identity_namespace));
				(void)holt_json_get_string(obj, "defaultGuild", b->default_guild,
				                           sizeof(b->default_guild));
				(void)holt_json_get_string(obj, "issuer", b->issuer, sizeof(b->issuer));
				(void)holt_json_get_string(obj, "secret", b->secret, sizeof(b->secret));
				(void)holt_json_get_string(obj, "hookSecret", b->hook_secret,
				                           sizeof(b->hook_secret));
				(void)holt_json_get_string(obj, "tokenStorageKey", b->token_storage_key,
				                           sizeof(b->token_storage_key));
				(void)holt_json_get_string(obj, "accountLink", b->account_link,
				                           sizeof(b->account_link));
				(void)holt_json_get_string(obj, "settingsLink", b->settings_link,
				                           sizeof(b->settings_link));
				(void)holt_json_get_string(obj, "verifyEmailLink", b->verify_email_link,
				                           sizeof(b->verify_email_link));
				(void)holt_json_get_string(obj, "signInLink", b->sign_in_link,
				                           sizeof(b->sign_in_link));
				(void)holt_json_get_bool(obj, "trusted", &b->trusted);
				(void)holt_json_get_bool(obj, "chat", &b->chat);

				const char *origs = j_find_key(obj, "allowedOrigins");
				if (origs) {
					b->origin_count = j_parse_string_array(
						origs, &b->origins[0][0], sizeof(b->origins[0]),
						HOLT_MOD_MAX_ORIGINS_PER_PLAT);
				}
				const char *lids = j_find_key(obj, "registeredLids");
				if (lids) {
					cfg->platforms[st->plat_count].registered_lid_count = j_parse_string_array(
						lids, &cfg->platforms[st->plat_count].registered_lids[0][0],
						sizeof(cfg->platforms[st->plat_count].registered_lids[0]),
						HOLT_MAX_REGISTERED_LIDS);
				}
				st->plat_count++;
			}
			free(obj);
			p = j_ws(end);
			if (*p == ',') p = j_ws(p + 1);
		}
	}

	free(json);
	sync_platform_views(st, cfg);
}

// Parse env vars and optional `use holt <arg>;` tokens.
static void apply_host_arg(holt_mod_state *st, holt_config *cfg, const char *arg) {
	const char *env_cfg = getenv("HOLT_CONFIG_JSON");
	const char *env_dist = getenv("HOLT_DIST_DIR");
	const char *env_loader = getenv("HOLT_LOADER_FILE");
	const char *env_byod = getenv("HOLT_BYOD_TOKEN");
	const char *env_lic = getenv("HOLT_LICENSE_SECRET");
	const char *env_sess = getenv("HOLT_SESSION_SECRET");
	const char *env_lic_on = getenv("HOLT_LICENSING");

	if (env_cfg && *env_cfg) snprintf(st->config_path, sizeof(st->config_path), "%s", env_cfg);
	if (env_dist && *env_dist) snprintf(st->dist_dir, sizeof(st->dist_dir), "%s", env_dist);
	if (env_loader && *env_loader) {
		snprintf(st->loader_file, sizeof(st->loader_file), "%s", env_loader);
	}

	if (arg && *arg) {
		const char *p = arg;
		while (*p) {
			while (*p == ' ' || *p == '\t' || *p == ';') p++;
			if (!*p) break;
			const char *end = p;
			while (*end && *end != ' ' && *end != '\t' && *end != ';') end++;
			size_t tok_len = (size_t)(end - p);
			const char *eq = memchr(p, '=', tok_len);
			if (eq) {
				size_t klen = (size_t)(eq - p);
				const char *val = eq + 1;
				size_t vlen = (size_t)(end - val);
				if (klen == 6 && memcmp(p, "config", 6) == 0 && vlen < sizeof(st->config_path)) {
					memcpy(st->config_path, val, vlen);
					st->config_path[vlen] = '\0';
				}
			}
			p = end;
		}
	}

	// Load JSON config first so explicit env vars and `use holt ...;` args can override it.
	if (st->config_path[0]) {
		load_config_json_file(st, cfg, st->config_path);
	}

	if (env_byod && *env_byod) snprintf(cfg->byod_token, sizeof(cfg->byod_token), "%s", env_byod);
	if (env_lic && *env_lic) snprintf(cfg->license_secret, sizeof(cfg->license_secret), "%s", env_lic);
	if (env_sess && *env_sess) snprintf(cfg->session_secret, sizeof(cfg->session_secret), "%s", env_sess);
	if (env_lic_on && strcmp(env_lic_on, "0") == 0) cfg->licensing_enabled = 0;

	if (!arg || !*arg) return;
	const char *p = arg;
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == ';') p++;
		if (!*p) break;
		const char *end = p;
		while (*end && *end != ' ' && *end != '\t' && *end != ';') end++;
		size_t tok_len = (size_t)(end - p);
		const char *eq = memchr(p, '=', tok_len);
		if (eq) {
			size_t klen = (size_t)(eq - p);
			const char *val = eq + 1;
			size_t vlen = (size_t)(end - val);
			if (klen == 9 && memcmp(p, "licensing", 9) == 0 && vlen == 1) {
				cfg->licensing_enabled = (val[0] != '0');
			} else if (klen == 10 && memcmp(p, "byod_token", 10) == 0 &&
			           vlen < sizeof(cfg->byod_token)) {
				memcpy(cfg->byod_token, val, vlen);
				cfg->byod_token[vlen] = '\0';
			} else if (klen == 14 && memcmp(p, "license_secret", 14) == 0 &&
			           vlen < sizeof(cfg->license_secret)) {
				memcpy(cfg->license_secret, val, vlen);
				cfg->license_secret[vlen] = '\0';
			} else if (klen == 14 && memcmp(p, "session_secret", 14) == 0 &&
			           vlen < sizeof(cfg->session_secret)) {
				memcpy(cfg->session_secret, val, vlen);
				cfg->session_secret[vlen] = '\0';
			} else if (klen == 8 && memcmp(p, "dist_dir", 8) == 0 &&
			           vlen < sizeof(st->dist_dir)) {
				memcpy(st->dist_dir, val, vlen);
				st->dist_dir[vlen] = '\0';
			} else if (klen == 11 && memcmp(p, "loader_file", 11) == 0 &&
			           vlen < sizeof(st->loader_file)) {
				memcpy(st->loader_file, val, vlen);
				st->loader_file[vlen] = '\0';
			}
		}
		p = end;
	}
}

// ---- Static /assets/* and proxy-embed /<platform>/ serving -----------------------------------

static int safe_rel_asset_path(const char *rel) {
	if (!rel || !*rel || rel[0] == '/') return 0;
	if (strstr(rel, "..") != NULL) return 0;
	for (const char *p = rel; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c < 0x20u || c == 0x7fu || c == '\\') return 0;
	}
	return 1;
}

static int serve_dist_asset_locked(const holt_mod_state *st, const char *rel_path,
                                   holt_http_resp *resp) {
	// If no Holt dist_dir is configured, pass through to holyWisp's own static host
	// (so mounting `use holt;` on fracit.al or splash does not intercept their /assets/*).
	if (!st->dist_real[0]) return 0;
	if (!safe_rel_asset_path(rel_path)) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid asset path\"}");
		return 1;
	}
	char candidate[PATH_MAX + 256];
	int n = snprintf(candidate, sizeof(candidate), "%s/%s", st->dist_real, rel_path);
	if (n <= 0 || (size_t)n >= sizeof(candidate)) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid asset path\"}");
		return 1;
	}
	char resolved[PATH_MAX];
	if (realpath(candidate, resolved) == NULL) {
		return 0; // Not a Holt dist file; let holyWisp's static site handler try.
	}
	size_t root_len = strlen(st->dist_real);
	if (strncmp(resolved, st->dist_real, root_len) != 0 ||
	    (resolved[root_len] != '/' && resolved[root_len] != '\0')) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"forbidden\"}");
		return 1;
	}
	size_t flen = 0;
	char *bytes = read_file_bounded(resolved, HOLT_MOD_MAX_STATIC_BYTES, &flen);
	if (!bytes) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"asset not found\"}");
		return 1;
	}
	resp->status = 200;
	snprintf(resp->content_type, sizeof(resp->content_type), "%s", mime_for_path(resolved));
	(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=31536000, immutable");
	(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
	int rc = holt_http_resp_set_body(resp, bytes, flen);
	free(bytes);
	return rc == 0 ? 1 : -1;
}

static int serve_proxy_embed_page_locked(const holt_mod_state *st, const holt_http_req *req,
                                         const char *plat_id, holt_http_resp *resp) {
	const holt_embed_platform *ep = NULL;
	const char *home_guild = NULL;
	for (size_t i = 0; i < st->plat_count; i++) {
		if (strcmp(st->embed_plats[i].id, plat_id) == 0) {
			ep = &st->embed_plats[i];
			home_guild = st->plat_store[i].default_guild[0] ? st->plat_store[i].default_guild : NULL;
			break;
		}
	}
	if (!ep || !st->embed_html) return 0;

	const char *lic = holt_http_req_header(req, "X-Holt-License");
	if (holt_check_license(st->holt, plat_id, lic, NULL) != HOLT_LIC_OK) {
		resp->status = 403;
		snprintf(resp->content_type, sizeof(resp->content_type), "text/plain; charset=utf-8");
		static const char UNLIC[] =
			"This site is not licensed to embed this chat, or its license has expired or been revoked.";
		holt_http_resp_set_body(resp, UNLIC, sizeof(UNLIC) - 1u);
		return 1;
	}

	char csp[1024];
	const holt_embed_hashes *hashes = st->has_script_hashes ? &st->script_hashes : NULL;
	if (holt_embed_csp(ep, hashes, HOLT_EMBED_PROXY, csp, sizeof(csp)) < 0) {
		holt_http_resp_set_json(resp, 500, "{\"error\":\"csp build failed\"}");
		return 1;
	}

	char block[2048];
	int blen = holt_embed_platform_block(ep, HOLT_EMBED_PROXY, home_guild, block, sizeof(block));
	if (blen < 0) {
		holt_http_resp_set_json(resp, 500, "{\"error\":\"platform block failed\"}");
		return 1;
	}

	const char *head_close = strstr(st->embed_html, "</head>");
	size_t out_len = st->embed_html_len + (size_t)blen + 1u;
	char *html = malloc(out_len + 1u);
	if (!html) return -1;

	if (head_close) {
		size_t pre = (size_t)(head_close - st->embed_html);
		size_t post = st->embed_html_len - pre;
		memcpy(html, st->embed_html, pre);
		memcpy(html + pre, block, (size_t)blen);
		html[pre + (size_t)blen] = '\n';
		memcpy(html + pre + (size_t)blen + 1u, head_close, post);
		html[out_len] = '\0';
	} else {
		memcpy(html, block, (size_t)blen);
		memcpy(html + (size_t)blen, st->embed_html, st->embed_html_len);
		out_len = (size_t)blen + st->embed_html_len;
		html[out_len] = '\0';
	}

	resp->status = 200;
	snprintf(resp->content_type, sizeof(resp->content_type), "text/html; charset=utf-8");
	(void)holt_http_resp_set_header(resp, "Content-Security-Policy", csp);
	(void)holt_http_resp_set_header(resp, "Cache-Control", "no-store");
	(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
	(void)holt_http_resp_set_header(resp, "Referrer-Policy", "strict-origin-when-cross-origin");
	int rc = holt_http_resp_set_body(resp, html, out_len);
	free(html);
	return rc == 0 ? 1 : -1;
}

// ---- Optional holyWisp Chrome extension runtime bridge (zero hard link dependency) -----------

static int ext_ci_contains(const char *hay, const char *needle) {
	if (!hay || !needle || !*needle) return 0;
	size_t nlen = strlen(needle);
	for (const char *p = hay; *p; p++) {
		size_t i = 0;
		while (i < nlen && p[i] &&
		       tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
			i++;
		}
		if (i == nlen) return 1;
	}
	return 0;
}

static const char *auto_ext_override_id(const char *name) {
	if (!name) return NULL;
	if (strcmp(name, "goguardian") == 0) return "haldlgldplgnggkjaafhelgiaglafanh";
	if (strcmp(name, "contentkeeper") == 0) return "odoanpnonilogofggaohhkdkdgbhdljp";
	if (strcmp(name, "iboss") == 0) return "mkhjobnjhllkhekbbedlkmgcglgaeidc";
	if (strcmp(name, "lanschool") == 0) return "honjcnefekfnompampcpmcdadibmjhlk";
	if (strcmp(name, "smoothwall") == 0) return "jbldkhfglmgeihlcaeliadhipokhocnm";
	if (strcmp(name, "dnsfilter") == 0) return "ahailcbfmbjeilfjapehbjlclkeffojh";
	if (strcmp(name, "sophos") == 0) return "lkffbjbdklhachngaoeelmcgijmlicph";
	if (strcmp(name, "symantec") == 0) return "iolbmilfmmnjgokbpioleboailbcggdo";
	if (strcmp(name, "symantec-bp") == 0) return "hielpjjagjimpgppnopiibaefhfpbpfn";
	return NULL;
}

static int ext_matches_vendor(const char *vendor_slug, const char *ext_name, const char *ext_id) {
	if (!vendor_slug || !*vendor_slug) return 1;
	const char *name = ext_name ? ext_name : "";
	const char *id = ext_id ? ext_id : "";

	const char *known_id = auto_ext_override_id(vendor_slug);
	if (known_id && strcmp(id, known_id) == 0) {
		return 1;
	}
	if (strcmp(vendor_slug, "symantec") == 0 &&
	    strcmp(id, "hielpjjagjimpgppnopiibaefhfpbpfn") == 0) {
		return 1;
	}

	if (strcmp(vendor_slug, "blocksi") == 0) {
		if (ext_ci_contains(name, "blocksiai") || ext_ci_contains(name, "blocksi ai") ||
		    ext_ci_contains(name, "blocksi-ai") || ext_ci_contains(name, "blocksi_ai")) {
			return 0;
		}
		return ext_ci_contains(name, "blocksi") || ext_ci_contains(id, "blocksi");
	}
	if (strcmp(vendor_slug, "blocksiai") == 0) {
		return ext_ci_contains(name, "blocksiai") || ext_ci_contains(name, "blocksi ai") ||
		       ext_ci_contains(name, "blocksi-ai") || ext_ci_contains(name, "blocksi_ai") ||
		       ext_ci_contains(id, "blocksiai");
	}
	if (strcmp(vendor_slug, "drewcotech-horizon") == 0) {
		return ext_ci_contains(name, "drewcotech") || ext_ci_contains(name, "horizon") ||
		       ext_ci_contains(id, "drewcotech") || ext_ci_contains(id, "horizon");
	}
	if (strcmp(vendor_slug, "cisco") == 0) {
		return ext_ci_contains(name, "cisco") || ext_ci_contains(name, "umbrella") ||
		       ext_ci_contains(id, "cisco") || ext_ci_contains(id, "umbrella");
	}
	if (strcmp(vendor_slug, "aristotlek12") == 0) {
		return ext_ci_contains(name, "aristotle") || ext_ci_contains(id, "aristotle");
	}
	if (ext_ci_contains(name, vendor_slug) || ext_ci_contains(id, vendor_slug)) {
		return 1;
	}
	const holt_filter_vendor_info *info = holt_filter_find_vendor(vendor_slug);
	if (info && info->display_name &&
	    (ext_ci_contains(name, info->display_name) || ext_ci_contains(id, info->display_name))) {
		return 1;
	}
	return 0;
}

static void copy_cstr_bounded(char *dst, size_t dst_cap, const char *src, size_t src_cap) {
	if (!dst || dst_cap == 0) return;
	size_t max_len = src_cap < dst_cap - 1u ? src_cap : dst_cap - 1u;
	size_t n = strnlen(src, max_len);
	if (n > 0) memcpy(dst, src, n);
	dst[n] = '\0';
}

static size_t ext_bridge_list(void *ud, holt_ext_summary *out, size_t cap) {
	holt_mod_state *st = (holt_mod_state *)ud;
	if (!st || !st->ext_syms.get_global || !st->ext_syms.list) return 0;
	hw_ext_registry *reg = st->ext_syms.get_global();
	if (!reg) return 0;

	hw_ext_info infos[HW_EXT_MAX_EXTENSIONS];
	memset(infos, 0, sizeof(infos));
	size_t total = st->ext_syms.list(reg, infos, HW_EXT_MAX_EXTENSIONS);
	if (out && cap > 0) {
		size_t n = total < cap ? total : cap;
		if (n > HW_EXT_MAX_EXTENSIONS) n = HW_EXT_MAX_EXTENSIONS;
		for (size_t i = 0; i < n; i++) {
			memset(&out[i], 0, sizeof(out[i]));
			copy_cstr_bounded(out[i].id, sizeof(out[i].id), infos[i].id, sizeof(infos[i].id));
			copy_cstr_bounded(out[i].name, sizeof(out[i].name),
			                  infos[i].name, sizeof(infos[i].name));
			copy_cstr_bounded(out[i].version, sizeof(out[i].version),
			                  infos[i].version, sizeof(infos[i].version));
			out[i].manifest_version = infos[i].manifest_version;
			out[i].static_rules = infos[i].static_rule_count;
			out[i].dynamic_rules = infos[i].dynamic_rule_count;
		}
	}
	return total;
}

static int ext_action_rank(enum hw_ext_dnr_action_type act) {
	switch (act) {
	case HW_EXT_DNR_ALLOW:
	case HW_EXT_DNR_ALLOW_ALL_REQUESTS: return 3;
	case HW_EXT_DNR_BLOCK:              return 2;
	case HW_EXT_DNR_REDIRECT:           return 1;
	default:                            return 0;
	}
}

static int ext_bridge_match_vendor(void *ud, const char *vendor_slug, const char *url,
                                   holt_ext_verdict *out) {
	holt_mod_state *st = (holt_mod_state *)ud;
	if (!st || !url || !out || !st->ext_syms.get_global || !st->ext_syms.match_all) return -1;
	hw_ext_registry *reg = st->ext_syms.get_global();
	if (!reg) return 0;

	hw_ext_match_result matches[HW_EXT_MAX_EXTENSIONS];
	memset(matches, 0, sizeof(matches));
	size_t count = st->ext_syms.match_all(reg, url, HW_EXT_RES_MAIN_FRAME,
	                                        matches, HW_EXT_MAX_EXTENSIONS);
	if (count > HW_EXT_MAX_EXTENSIONS) count = HW_EXT_MAX_EXTENSIONS;

	int best_idx = -1;
	int best_rank = 0;
	for (size_t i = 0; i < count; i++) {
		int rank = ext_action_rank(matches[i].action);
		if (rank == 0) continue;
		if (!ext_matches_vendor(vendor_slug, matches[i].ext_name, matches[i].ext_id)) continue;
		if (rank > best_rank) {
			best_rank = rank;
			best_idx = (int)i;
		}
	}
	if (best_idx < 0) return 0;

	const hw_ext_match_result *m = &matches[best_idx];
	memset(out, 0, sizeof(*out));
	copy_cstr_bounded(out->ext_id, sizeof(out->ext_id), m->ext_id, sizeof(m->ext_id));
	copy_cstr_bounded(out->ext_name, sizeof(out->ext_name), m->ext_name, sizeof(m->ext_name));
	out->rule_id = m->matched_rule_id;
	if (m->action == HW_EXT_DNR_ALLOW || m->action == HW_EXT_DNR_ALLOW_ALL_REQUESTS) {
		out->allowed = 1;
		snprintf(out->detail, sizeof(out->detail), "Allowed by DNR rule %d", (int)m->matched_rule_id);
	} else if (m->action == HW_EXT_DNR_REDIRECT) {
		out->blocked = 1;
		snprintf(out->detail, sizeof(out->detail), "Redirected by DNR rule %d", (int)m->matched_rule_id);
	} else {
		out->blocked = 1;
		snprintf(out->detail, sizeof(out->detail), "Blocked by DNR rule %d", (int)m->matched_rule_id);
	}
	return 1;
}

static int ext_bridge_install(void *ud, const char *dir_path, const char *override_id,
                              char id_out[33], char *err, size_t err_cap) {
	holt_mod_state *st = (holt_mod_state *)ud;
	if (!st || !st->ext_syms.get_global || !st->ext_syms.install_dir) return -1;
	hw_ext_registry *reg = st->ext_syms.get_global();
	if (!reg) {
		if (err && err_cap) snprintf(err, err_cap, "extension registry unavailable");
		return -1;
	}
	return st->ext_syms.install_dir(reg, dir_path, override_id, id_out, err, err_cap);
}

static int ext_bridge_uninstall(void *ud, const char *ext_id) {
	holt_mod_state *st = (holt_mod_state *)ud;
	if (!st || !st->ext_syms.get_global || !st->ext_syms.uninstall) return -1;
	hw_ext_registry *reg = st->ext_syms.get_global();
	if (!reg) return -1;
	return st->ext_syms.uninstall(reg, ext_id);
}

static int ext_bridge_seed_policy(void *ud, const char *ext_id, const char *key,
                                  const char *value_json) {
	holt_mod_state *st = (holt_mod_state *)ud;
	if (!st || !st->ext_syms.get_global || !st->ext_syms.seed_managed) return -1;
	hw_ext_registry *reg = st->ext_syms.get_global();
	if (!reg) return -1;
	return st->ext_syms.seed_managed(reg, ext_id, key, value_json);
}

static void dl_bind_sym(void *dst_fn_ptr, size_t sz, const char *name) {
	void *sym = dlsym(RTLD_DEFAULT, name);
	if (sym) memcpy(dst_fn_ptr, &sym, sz);
}

static void try_wire_hw_ext_bridge(holt_mod_state *st) {
	dl_bind_sym(&st->ext_syms.get_global, sizeof(st->ext_syms.get_global), "hw_ext_global_registry");
	dl_bind_sym(&st->ext_syms.list, sizeof(st->ext_syms.list), "hw_ext_list");
	dl_bind_sym(&st->ext_syms.match_all, sizeof(st->ext_syms.match_all), "hw_ext_match_all");
	dl_bind_sym(&st->ext_syms.install_dir, sizeof(st->ext_syms.install_dir), "hw_ext_install_dir");
	dl_bind_sym(&st->ext_syms.uninstall, sizeof(st->ext_syms.uninstall), "hw_ext_uninstall");
	dl_bind_sym(&st->ext_syms.seed_managed, sizeof(st->ext_syms.seed_managed), "hw_ext_storage_seed_managed");

	if (!st->ext_syms.get_global || !st->ext_syms.list || !st->ext_syms.match_all) {
		return; // Host binary does not export holyWisp's extension runtime; leave unattached.
	}

	holt_ext_bridge_ops ops = {
		.list_exts = ext_bridge_list,
		.match_vendor = ext_bridge_match_vendor,
		.install_ext = st->ext_syms.install_dir ? ext_bridge_install : NULL,
		.uninstall_ext = st->ext_syms.uninstall ? ext_bridge_uninstall : NULL,
		.seed_policy = st->ext_syms.seed_managed ? ext_bridge_seed_policy : NULL,
	};
	holt_filter_set_ext_bridge(holt_get_filter_engine(st->holt), &ops, st);
}

static long mono_ms_now(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
	return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

static void run_ext_auto_load(ext_loader_ctx *ctx) {
	if (!ctx || !ctx->reg || !ctx->install_dir || !ctx->dir[0]) return;

	DIR *dp = opendir(ctx->dir);
	if (!dp) return;

	long start_ms = mono_ms_now();
	struct dirent *de;
	while ((de = readdir(dp)) != NULL) {
		if (atomic_load(&ctx->stop)) break;
		if (ctx->budget_ms > 0 && start_ms > 0) {
			long elapsed = mono_ms_now() - start_ms;
			if (elapsed >= ctx->budget_ms) {
				fprintf(stderr,
				        "[holt] extension auto-load stopped after %ldms budget (%ldms elapsed)\n",
				        ctx->budget_ms, elapsed);
				break;
			}
		}
		if (de->d_name[0] == '.' &&
		    (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
			continue;
		}
		char sub_path[PATH_MAX];
		int sn = snprintf(sub_path, sizeof(sub_path), "%s/%s", ctx->dir, de->d_name);
		if (sn <= 0 || (size_t)sn >= sizeof(sub_path)) continue;

		struct stat sb;
		if (stat(sub_path, &sb) != 0 || !S_ISDIR(sb.st_mode)) continue;

		char manifest_path[PATH_MAX];
		int mn = snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json", sub_path);
		if (mn <= 0 || (size_t)mn >= sizeof(manifest_path)) continue;
		if (access(manifest_path, R_OK) != 0) continue;

		const char *override_id = auto_ext_override_id(de->d_name);
		char id_out[33] = { 0 };
		char err_buf[256] = { 0 };
		long t0 = mono_ms_now();
		int rc = ctx->install_dir(ctx->reg, sub_path, override_id, id_out, err_buf,
		                          sizeof(err_buf));
		long dt = mono_ms_now() - t0;
		if (rc == 0) {
			fprintf(stderr, "[holt] auto-loaded extension %s (%s) in %ldms\n",
			        de->d_name, id_out, dt);
		}
		if (dt >= 1000L) {
			fprintf(stderr,
			        "[holt] WARNING: extension %s took %ldms to load (rc=%d)\n",
			        de->d_name, dt, rc);
		}
	}
	closedir(dp);
}

static void *ext_loader_thread_fn(void *arg) {
	ext_loader_ctx *ctx = (ext_loader_ctx *)arg;
	run_ext_auto_load(ctx);
	int prev = atomic_fetch_or(&ctx->state, EXT_LOADER_DONE);
	if (prev & EXT_LOADER_DETACHED) {
		// The shutdown gave up on joining and will not free the context, so the
		// thread does it once it is done.
		free(ctx);
	}
	return NULL;
}

// The loader thread runs inside this shared object, and holyWisp unloads the module
// right after mod_destroy() returns. A loader thread that is still running then executes
// unmapped code and takes the whole process down with SIGSEGV, which is what the edge
// deploy pre-flight hit (exit 139 right after the detach warning).
//
// Two things keep that from happening:
//   1. the module pins its own mapping for the life of the process, so any thread of this
//      library that outlives the shutdown still runs on live code;
//   2. the shutdown waits briefly for the loader thread and joins it when it stops, so
//      the common case tears the thread down cleanly.
//
// The wait is deliberately short. The host's own config-check watchdog kills the process
// after 20s, so a long join here would trade a segfault for a watchdog kill (exit 70).
// The loader stops at the next extension boundary once the stop flag is set, so the wait
// only has to cover the one install that is already running.
#define HOLT_EXT_JOIN_DEFAULT_MS 2000L

static long ext_join_timeout_ms(void) {
	const char *env = getenv("HOLT_EXT_JOIN_TIMEOUT_MS");
	if (env && env[0]) {
		long parsed = strtol(env, NULL, 10);
		if (parsed >= 0) return parsed;
	}
	return HOLT_EXT_JOIN_DEFAULT_MS;
}

// Keeps this shared object mapped for the rest of the process. RTLD_NOLOAD only succeeds
// when the object is already loaded, which is the case here: the host holds it open.
// The handle is never closed on purpose.
//
// The address handed to dladdr is the address of a function in this file, not the address
// of a variable: a static variable can be emitted outside the shared object (or land in the
// executable), and then dladdr names the wrong file and the pin silently does nothing.
// The conversion to void * is what dladdr takes, and POSIX defines it for this use.
static void pin_module_mapping(void) {
	Dl_info info;
	union { void (*fn)(void); void *obj; } u;
	u.fn = pin_module_mapping;
	if (!dladdr(u.obj, &info) || !info.dli_fname) {
		fprintf(stderr, "[holt] WARNING: cannot locate the extension module mapping\n");
		return;
	}
	size_t len = strlen(info.dli_fname);
	if (len < 3 || strcmp(info.dli_fname + len - 3, ".so") != 0) {
		fprintf(stderr, "[holt] WARNING: extension module is not a shared object (%s)\n", info.dli_fname);
		return;
	}
	void *self = dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD);
	if (self) {
		fprintf(stderr, "[holt] extension module mapping pinned (%s)\n", info.dli_fname);
	} else {
		fprintf(stderr, "[holt] WARNING: cannot pin the extension module mapping (%s)\n", info.dli_fname);
	}
}

// True when the host was started as a configuration check (`holywisp -t` or
// `--check-config`). A config check asks whether the server would start with this
// configuration; it does not need the extensions installed, and installing them there
// spawned a loader thread that raced the host's teardown: the thread was still inside
// the host's extension registry while the host shut the registry down, and the config
// check hung until the host's own 20s watchdog killed it (exit 70).
static int host_is_config_check(void) {
	FILE *f = fopen("/proc/self/cmdline", "rb");
	if (!f) return 0;
	char buf[4096];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	if (n == 0) return 0;
	buf[n] = '\0';
	// The command line is a list of NUL-separated arguments.
	for (size_t i = 0; i < n; i++) {
		if (buf[i] != '\0') continue;
		const char *arg = buf + i + 1;
		if (strcmp(arg, "-t") == 0 || strcmp(arg, "--check-config") == 0) return 1;
	}
	return 0;
}

static void start_auto_load_ext_dir(holt_mod_state *st) {
	if (!st || !st->ext_syms.get_global || !st->ext_syms.install_dir) return;

	// A config check does not need the extensions, and the loader thread it would
	// spawn races the host's teardown (see host_is_config_check).
	if (host_is_config_check()) {
		fprintf(stderr, "[holt] config check: extension auto-load skipped\n");
		return;
	}

	const char *mode = getenv("HOLT_EXT_AUTO_LOAD");
	if (mode && (strcmp(mode, "0") == 0 || strcmp(mode, "off") == 0 ||
	             strcmp(mode, "none") == 0)) {
		return;
	}

	const char *env_dir = getenv("HOLT_EXT_AUTO_DIR");
	const char *dir = env_dir ? env_dir : "/opt/holt/extensions";
	if (!dir[0] || strcmp(dir, "none") == 0) return;

	hw_ext_registry *reg = st->ext_syms.get_global();
	if (!reg) return;

	ext_loader_ctx *ctx = calloc(1, sizeof(*ctx));
	if (!ctx) return;
	ctx->reg = reg;
	ctx->install_dir = st->ext_syms.install_dir;
	snprintf(ctx->dir, sizeof(ctx->dir), "%s", dir);
	ctx->budget_ms = 15000L;
	const char *budget_env = getenv("HOLT_EXT_AUTO_BUDGET_MS");
	if (budget_env && budget_env[0]) {
		long parsed = strtol(budget_env, NULL, 10);
		if (parsed >= 0) ctx->budget_ms = parsed;
	}

	// Explicit opt-in synchronous mode for debugging; default is async so mod_init
	// never blocks holywisp startup or `holywisp -t` config checks.
	if (mode && strcmp(mode, "sync") == 0) {
		run_ext_auto_load(ctx);
		free(ctx);
		return;
	}

	if (pthread_create(&ctx->thread, NULL, ext_loader_thread_fn, ctx) != 0) {
		fprintf(stderr, "[holt] WARNING: failed to spawn async extension loader thread\n");
		free(ctx);
		return;
	}
	// The loader thread runs inside this library, so the library must outlive it.
	pin_module_mapping();
	st->ext_loader = ctx;
}

static void stop_auto_load_ext_dir(holt_mod_state *st) {
	if (!st || !st->ext_loader) return;
	ext_loader_ctx *ctx = st->ext_loader;
	st->ext_loader = NULL;
	atomic_store(&ctx->stop, 1);

	// The loader stops at the next extension boundary once ctx->stop is set, so the wait
	// is one extension install at most. It is bounded so a wedged install cannot hold the
	// shutdown forever, and the thread is joined rather than detached: the library must
	// not be unmapped while the thread is still inside it.
	long timeout_ms = ext_join_timeout_ms();
	long deadline = mono_ms_now() + timeout_ms;
	while (!(atomic_load(&ctx->state) & EXT_LOADER_DONE) && mono_ms_now() < deadline) {
		struct timespec req = { .tv_sec = 0, .tv_nsec = 5 * 1000 * 1000L };
		nanosleep(&req, NULL);
	}
	int prev = atomic_fetch_or(&ctx->state, EXT_LOADER_DETACHED);
	if (prev & EXT_LOADER_DONE) {
		pthread_join(ctx->thread, NULL);
		free(ctx);
	} else {
		// The loader is wedged inside one install. The mapping stays pinned (see
		// pin_module_mapping), so the thread keeps running on live code; it is left
		// detached because joining it would block the shutdown forever.
		fprintf(stderr,
		        "[holt] WARNING: extension auto-loader still busy after %ldms; module stays mapped\n",
		        timeout_ms);
		pthread_detach(ctx->thread);
	}
}

// ---- hw_app_module callbacks -----------------------------------------------------------------

static void *mod_init(const hw_app_host_ctx *host, char *err, size_t err_cap) {
	if (!host || host->abi_version != HW_APP_ABI_VERSION) {
		if (err && err_cap) snprintf(err, err_cap, "holt: unsupported hw_app ABI version");
		return NULL;
	}

	holt_mod_state *st = calloc(1, sizeof(*st));
	if (!st) {
		if (err && err_cap) snprintf(err, err_cap, "holt: out of memory");
		return NULL;
	}
	pthread_rwlock_init(&st->assets_rw, NULL);

	if (host->redis) {
		st->redis_wrap = hw_redis_client_wrap(host->redis, &ADAPT_REDIS_OPS, 0);
		if (!st->redis_wrap) {
			pthread_rwlock_destroy(&st->assets_rw);
			free(st);
			if (err && err_cap) snprintf(err, err_cap, "holt: failed to wrap host redis");
			return NULL;
		}
	}
	if (host->pg) {
		st->pg_wrap = hw_pg_pool_wrap(host->pg, &ADAPT_PG_OPS, 0);
		if (!st->pg_wrap) {
			hw_redis_client_free(st->redis_wrap);
			pthread_rwlock_destroy(&st->assets_rw);
			free(st);
			if (err && err_cap) snprintf(err, err_cap, "holt: failed to wrap host pg pool");
			return NULL;
		}
	}

	st->app.abi_version = HOLT_ABI_VERSION;
	st->app.redis = st->redis_wrap;
	st->app.pg = st->pg_wrap;
	st->app.now_ms = host->now_ms;
	st->app.wall_sec = host->wall_sec;
	st->app.clock_ud = host->clock_ud;

	holt_config cfg;
	holt_config_defaults(&cfg);
	apply_host_arg(st, &cfg, host->arg);
	reload_static_assets_locked(st);

	st->holt = holt_new(&cfg, &st->app);
	if (!st->holt) {
		free(st->embed_html);
		free(st->loader_js);
		hw_pg_pool_free(st->pg_wrap);
		hw_redis_client_free(st->redis_wrap);
		pthread_rwlock_destroy(&st->assets_rw);
		free(st);
		if (err && err_cap) snprintf(err, err_cap, "holt: holt_new failed");
		return NULL;
	}
	holt_bind_app(st->holt, &st->app);

	holt_lab_config lab_cfg;
	memset(&lab_cfg, 0, sizeof(lab_cfg));
	st->lab = holt_lab_new(&lab_cfg);

	holt_event_bus_config ev_cfg;
	memset(&ev_cfg, 0, sizeof(ev_cfg));
	ev_cfg.redis = st->redis_wrap;
	ev_cfg.pg = st->pg_wrap;
	ev_cfg.persist_event_log = 1;
	st->events = holt_event_bus_new(&ev_cfg);
	st->rate_limiter = holt_rate_limiter_new(4096, 60, 60000);
	st->jti_cache = holt_jti_cache_new(0);
	st->c_backend_v2_enabled = holt_c_backend_v2_env_enabled();
	dl_bind_sym(&st->shm_host.open, sizeof(st->shm_host.open), "hw_shm_arena_open");
	dl_bind_sym(&st->shm_host.base, sizeof(st->shm_host.base), "hw_shm_arena_base");
	dl_bind_sym(&st->shm_host.publish_slot, sizeof(st->shm_host.publish_slot), "hw_shm_arena_publish_slot");
	dl_bind_sym(&st->shm_host.lookup_slot, sizeof(st->shm_host.lookup_slot), "hw_shm_arena_lookup_slot");
	dl_bind_sym(&st->shm_host.close, sizeof(st->shm_host.close), "hw_shm_arena_close");
	const char *shm_disable = getenv("HOLT_SHM_DISABLE");
	if (!shm_disable || strcmp(shm_disable, "1") != 0) {
		const char *shm_name = getenv("HOLT_SHM_NAME");
		if (!shm_name || !shm_name[0]) shm_name = HOLT_SHM_DEFAULT_NAME;
		st->shm = holt_shm_open(shm_name, 0);
		if (st->shm) {
			holt_shm_set_active_filter_arena(st->shm);
		}
	}
	try_wire_hw_ext_bridge(st);
	start_auto_load_ext_dir(st);
	(void)holt_filter_install_live_probes(holt_get_filter_engine(st->holt));
	/* Pre-warm offline filter lists into the shared memory arena so filter_list_entries
	 * is populated immediately and survives restarts without per-worker disk reparsing. */
	if (st->shm) {
		holt_filter_engine *feng = holt_get_filter_engine(st->holt);
		static const char *const k_prewarm[] = {
			"netsupport_ctiru", "securly_cipa", "linewize_fallback"
		};
		for (size_t i = 0; i < sizeof(k_prewarm) / sizeof(k_prewarm[0]); i++) {
			holt_filter_req preq;
			holt_filter_report prep;
			memset(&preq, 0, sizeof(preq));
			memset(&prep, 0, sizeof(prep));
			preq.url = "https://example.com/";
			preq.vendor_slug = k_prewarm[i];
			preq.nocache = 1;
			(void)holt_filter_check(feng, &preq, &prep);
		}
	}
	return st;
}

static int mod_on_http(void *state, const hw_app_http_req *req, hw_app_http_resp *resp) {
	holt_mod_state *st = (holt_mod_state *)state;
	if (!st || !st->holt || !req || !resp) return -1;

	holt_http_header hdrs[HW_APP_MAX_HEADERS];
	size_t hcount = req->header_count < HW_APP_MAX_HEADERS ? req->header_count : HW_APP_MAX_HEADERS;
	for (size_t i = 0; i < hcount; i++) {
		hdrs[i].name = req->headers[i].name;
		hdrs[i].value = req->headers[i].value;
	}

	holt_http_req hreq = {
		.method = req->method,
		.path = req->path,
		.query = req->query ? req->query : "",
		.host = req->host ? req->host : "",
		.client_ip = req->client_ip ? req->client_ip : "",
		.headers = hcount > 0 ? hdrs : NULL,
		.header_count = hcount,
		.body = req->body,
		.body_len = req->body_len,
	};

	holt_http_resp hresp;
	holt_http_resp_init(&hresp);
	int rc = 0;

	// 1. holt-lab.service (/lab/*)
	if (st->lab && (strncmp(hreq.path, "/lab/", 5) == 0 || strcmp(hreq.path, "/lab") == 0)) {
		rc = holt_lab_on_http(st->lab, &hreq, &hresp);
	}

	// 2. holt.service iframe embed & API (/holt-embed.js, /embed, OPTIONS /api/*, /api/session, /api/me)
	if (rc == 0 && (strcmp(hreq.path, "/holt-embed.js") == 0 ||
	                strcmp(hreq.path, "/embed") == 0 ||
	                strcmp(hreq.path, "/api/session") == 0 ||
	                strcmp(hreq.path, "/api/me") == 0 ||
	                (strcmp(hreq.method, "OPTIONS") == 0 && strncmp(hreq.path, "/api/", 5) == 0))) {
		pthread_rwlock_rdlock(&st->assets_rw);
		holt_embed_service_cfg esvc;
		memset(&esvc, 0, sizeof(esvc));
		esvc.holt = st->holt;
		esvc.platforms = st->plat_count > 0 ? st->embed_plats : NULL;
		esvc.id_platforms = st->plat_count > 0 ? st->id_plats : NULL;
		esvc.platform_count = st->plat_count;
		esvc.jti_cache = st->jti_cache;
		esvc.public_origin = st->public_origin[0] ? st->public_origin : NULL;
		esvc.loader_js = st->loader_js;
		esvc.loader_js_len = st->loader_js_len;
		esvc.embed_html = st->embed_html;
		esvc.embed_html_len = st->embed_html_len;
		esvc.script_hashes = st->has_script_hashes ? &st->script_hashes : NULL;
		rc = holt_embed_handle_http(&esvc, &hreq, &hresp);
		pthread_rwlock_unlock(&st->assets_rw);
	}

	// 3. Static build assets (/assets/*) and proxy-embedded platform pages (/<platform>/, /<platform>/assets/*)
	if (rc == 0 && strcmp(hreq.method, "GET") == 0 && strncmp(hreq.path, "/assets/", 8) == 0) {
		pthread_rwlock_rdlock(&st->assets_rw);
		rc = serve_dist_asset_locked(st, hreq.path + 1, &hresp);
		pthread_rwlock_unlock(&st->assets_rw);
	}
	if (rc == 0 && strcmp(hreq.method, "GET") == 0 && hreq.path[0] == '/') {
		const char *slash = strchr(hreq.path + 1, '/');
		if (slash) {
			size_t plen = (size_t)(slash - (hreq.path + 1));
			if (plen > 0 && plen <= 32) {
				char plat_id[33];
				memcpy(plat_id, hreq.path + 1, plen);
				plat_id[plen] = '\0';
				if (strcmp(slash, "/") == 0) {
					pthread_rwlock_rdlock(&st->assets_rw);
					rc = serve_proxy_embed_page_locked(st, &hreq, plat_id, &hresp);
					pthread_rwlock_unlock(&st->assets_rw);
				} else if (strncmp(slash, "/assets/", 8) == 0 &&
				           holt_find_platform(st->holt, plat_id) != NULL) {
					pthread_rwlock_rdlock(&st->assets_rw);
					rc = serve_dist_asset_locked(st, slash + 1, &hresp);
					pthread_rwlock_unlock(&st->assets_rw);
				}
			}
		} else {
			/* holyWisp's normalize_app_path() strips trailing slashes, so GET /<platform>/
			 * arrives here as "/<platform>". Serving the licensed proxy embed page directly
			 * prevents an infinite 308 -> /<platform>/ -> /<platform> redirect loop. */
			size_t plen = strlen(hreq.path + 1);
			if (plen > 0 && plen <= 32) {
				char plat_id[33];
				memcpy(plat_id, hreq.path + 1, plen);
				plat_id[plen] = '\0';
				pthread_rwlock_rdlock(&st->assets_rw);
				rc = serve_proxy_embed_page_locked(st, &hreq, plat_id, &hresp);
				pthread_rwlock_unlock(&st->assets_rw);
			}
		}
	}

	// 4. holt-chat.service (/api/discord/bridge/*, /avatars/<64hex>.webp, /api/platform/*)
	if (rc == 0 && (strncmp(hreq.path, "/api/discord/bridge/", 20) == 0 ||
	                strncmp(hreq.path, "/avatars/", 9) == 0 ||
	                strncmp(hreq.path, "/api/platform/", 14) == 0)) {
		holt_chat_service_config chat_cfg;
		memset(&chat_cfg, 0, sizeof(chat_cfg));
		chat_cfg.pg = st->pg_wrap;
		chat_cfg.redis = st->redis_wrap;
		chat_cfg.bus = st->events;
		chat_cfg.limiter = st->rate_limiter;
		chat_cfg.now_ms = st->app.now_ms;
		chat_cfg.wall_sec = st->app.wall_sec;
		chat_cfg.clock_ud = st->app.clock_ud;
		chat_cfg.platforms = st->plat_count > 0 ? st->hook_plats : NULL;
		chat_cfg.platform_count = st->plat_count;
		rc = holt_chat_handle_http(&chat_cfg, &hreq, &hresp);
	}

	// 4b. Feature-flagged HOLT_C_BACKEND_V2 own-accounts & status routes
	if (rc == 0 && st->c_backend_v2_enabled) {
		holt_c_backend_v2_cfg v2 = {
			.enabled = st->c_backend_v2_enabled,
			.holt = st->holt,
			.shm = st->shm,
		};
		rc = holt_c_backend_v2_handle_http(&v2, &hreq, &hresp);
	}

	// 5. Core holt routes (/healthz, /.well-known/acme-challenge/, /ask, /room/*, /<platform>/_holt/*)
	if (rc == 0) {
		rc = holt_on_http(st->holt, &hreq, &hresp);
	}

	if (rc == 1) {
		resp->status = hresp.status;
		snprintf(resp->content_type, sizeof(resp->content_type), "%s", hresp.content_type);
		resp->extra_header_count =
			hresp.extra_header_count < HW_APP_MAX_HEADERS ? hresp.extra_header_count : HW_APP_MAX_HEADERS;
		for (size_t i = 0; i < resp->extra_header_count; i++) {
			snprintf(resp->extra_headers[i], sizeof(resp->extra_headers[0]), "%s",
			         hresp.extra_headers[i]);
		}
		if (hresp.body_len < HW_APP_INLINE_BODY) {
			if (resp->body && resp->body != resp->inline_body) free(resp->body);
			if (hresp.body_len > 0 && hresp.body) {
				memcpy(resp->inline_body, hresp.body, hresp.body_len);
			}
			resp->inline_body[hresp.body_len] = '\0';
			resp->body = resp->inline_body;
			resp->body_len = hresp.body_len;
			resp->body_cap = HW_APP_INLINE_BODY - 1u;
			holt_http_resp_free(&hresp);
		} else {
			if (resp->body && resp->body != resp->inline_body) free(resp->body);
			resp->body = hresp.body;
			resp->body_len = hresp.body_len;
			resp->body_cap = hresp.body_cap;
			hresp.body = NULL;
		}
	} else {
		holt_http_resp_free(&hresp);
	}
	return rc;
}

typedef struct ws_bridge_ctx {
	hw_app_ws_conn *host_conn;
	char path_copy[256];
	char ip_copy[64];
	int closed_on_open;
	holt_ws_conn holt_conn;
} ws_bridge_ctx;

static int ws_bridge_send(holt_ws_conn *c, enum holt_ws_opcode op, const uint8_t *data,
                          size_t len) {
	ws_bridge_ctx *b = (ws_bridge_ctx *)c->transport_ud;
	if (!b || !b->host_conn || !b->host_conn->send) return -1;
	return b->host_conn->send(b->host_conn, (enum hw_app_ws_opcode)op, data, len);
}

static void ws_bridge_close(holt_ws_conn *c, uint16_t code, const char *reason) {
	ws_bridge_ctx *b = (ws_bridge_ctx *)c->transport_ud;
	if (!b || !b->host_conn) return;
	b->closed_on_open = 1;
	if (b->host_conn->close) b->host_conn->close(b->host_conn, code, reason);
}

static int mod_on_ws(void *state, hw_app_ws_conn *conn, const hw_app_ws_frame *frame) {
	holt_mod_state *st = (holt_mod_state *)state;
	if (!st || !st->holt || !conn || !frame) return -1;

	ws_bridge_ctx *b = (ws_bridge_ctx *)conn->app_ud;
	if (frame->opcode == HW_APP_WS_OPEN) {
		if (!b) {
			b = calloc(1, sizeof(*b));
			if (!b) return -1;
			b->host_conn = conn;
			snprintf(b->path_copy, sizeof(b->path_copy), "%s", conn->path ? conn->path : "");
			snprintf(b->ip_copy, sizeof(b->ip_copy), "%s", conn->client_ip ? conn->client_ip : "");
			b->holt_conn.conn_id = conn->conn_id;
			b->holt_conn.path = b->path_copy;
			b->holt_conn.query = conn->query;
			b->holt_conn.client_ip = b->ip_copy;
			b->holt_conn.bearer_token = conn->bearer_token;
			b->holt_conn.license_hdr = conn->license_hdr;
			b->holt_conn.send = ws_bridge_send;
			b->holt_conn.close = ws_bridge_close;
			b->holt_conn.transport_ud = b;
			conn->app_ud = b;
		}
	}
	if (!b) return 0;

	holt_ws_frame hframe = {
		.opcode = (enum holt_ws_opcode)frame->opcode,
		.data = frame->data,
		.len = frame->len,
	};
	int rc = holt_on_ws(st->holt, &b->holt_conn, &hframe);
	if (frame->opcode == HW_APP_WS_CLOSE ||
	    (frame->opcode == HW_APP_WS_OPEN && (rc <= 0 || b->closed_on_open))) {
		conn->app_ud = NULL;
		free(b);
	}
	return rc;
}

static int mod_allow_domain(void *state, const char *domain) {
	holt_mod_state *st = (holt_mod_state *)state;
	if (!st || !st->holt || !domain) return -1;
	enum holt_domain_decision dec = holt_allow_domain(st->holt, domain);
	if (dec == HOLT_DOMAIN_ALLOW) return 1;
	if (dec == HOLT_DOMAIN_DENY) return 0;
	return -1;
}

static int mod_on_reload(void *state, char *err, size_t err_cap) {
	holt_mod_state *st = (holt_mod_state *)state;
	(void)err;
	(void)err_cap;
	if (!st || !st->holt) return -1;
	// Refresh BYOD routing fresh TTLs, TLS domain gate cache, and on-disk embed shell / loader.
	holt_byod_invalidate(st->holt, NULL);
	holt_domain_gate_invalidate(st->holt, NULL);
	pthread_rwlock_wrlock(&st->assets_rw);
	reload_static_assets_locked(st);
	pthread_rwlock_unlock(&st->assets_rw);
	return 0;
}

static void mod_destroy(void *state) {
	holt_mod_state *st = (holt_mod_state *)state;
	if (!st) return;
	stop_auto_load_ext_dir(st);
	holt_shm_close(st->shm);
	holt_jti_cache_free(st->jti_cache);
	holt_rate_limiter_free(st->rate_limiter);
	holt_event_bus_free(st->events);
	holt_lab_free(st->lab);
	holt_free(st->holt);
	free(st->embed_html);
	free(st->loader_js);
	pthread_rwlock_destroy(&st->assets_rw);
	// Free non-owning wrappers only; host->pg and host->redis remain owned by holyWisp.
	hw_pg_pool_free(st->pg_wrap);
	hw_redis_client_free(st->redis_wrap);
	free(st);
}

static const hw_app_module HOLT_MODULE = {
	.abi_version = HW_APP_ABI_VERSION,
	.name = "holt",
	.default_mounts = {
		"/_holt/",
		"/ask",
		"/internal/ask",
		"/room/",
		"/systemya",
		"/abulxt",
		"/abstract",
		"/fracital",
		"/lab/",
		"/api/",
		"/avatars/",
		"/assets/",
		"/embed",
		"/holt-embed.js",
		"/.well-known/acme-challenge/",
		"/healthz",
	},
	.default_mount_count = 16,
	.init = mod_init,
	.on_http = mod_on_http,
	.on_ws = mod_on_ws,
	.allow_domain = mod_allow_domain,
	.on_reload = mod_on_reload,
	.destroy = mod_destroy,
};

HOLT_EXPORT const hw_app_module *hw_app_module_v1(void);

HOLT_EXPORT const hw_app_module *hw_app_module_v1(void) {
	return &HOLT_MODULE;
}

HOLT_EXPORT int hw_app_health_v1(void *state, char *detail, size_t detail_cap);

HOLT_EXPORT int hw_app_health_v1(void *state, char *detail, size_t detail_cap) {
	holt_mod_state *st = (holt_mod_state *)state;
	if (!st || !st->holt) {
		if (detail && detail_cap) snprintf(detail, detail_cap, "uninitialized");
		return -1;
	}
	if (detail && detail_cap) {
		snprintf(detail, detail_cap,
		         "ok vendors=%d platforms=%zu c_backend_v2=%d shm=%d shm_mode=%s shm_name=%s",
		         HOLT_FILTER_VENDOR_COUNT, st->plat_count,
		         st->c_backend_v2_enabled, st->shm ? 1 : 0,
		         holt_shm_backend_name(st->shm), holt_shm_segment_name(st->shm));
	}
	return 0;
}

/*
 * Optional in-process URL/host content filter check for holyWisp's `holt_filter on;` gate.
 * Uses holt_filter_engine's 65536-entry / 300s L1 cache, single-flight coalescing, and Redis L2.
 * Returns 1 = BLOCK, 0 = ALLOW, -1 = ERROR/UNAVAILABLE (caller must fail open).
 */
HOLT_EXPORT int hw_app_filter_check_v1(void *state, const char *url, const char *vendor_slug,
                                       char *category_out, size_t category_cap);

HOLT_EXPORT int hw_app_filter_check_v1(void *state, const char *url, const char *vendor_slug,
                                       char *category_out, size_t category_cap) {
	if (category_out && category_cap > 0) category_out[0] = '\0';
	holt_mod_state *st = (holt_mod_state *)state;
	if (!st || !st->holt || !url || !*url) return -1;
	holt_filter_engine *eng = holt_get_filter_engine(st->holt);
	if (!eng) return -1;

	holt_filter_req freq;
	memset(&freq, 0, sizeof(freq));
	freq.url = url;
	freq.vendor_slug = (vendor_slug && *vendor_slug) ? vendor_slug : "cloudflare";
	freq.nocache = 0;

	holt_filter_report report;
	memset(&report, 0, sizeof(report));
	if (holt_filter_check(eng, &freq, &report) != 0) return -1;
	if (report.blocked_count > 0 || report.classification == HOLT_FCLASS_BLOCKED) {
		if (category_out && category_cap > 0) {
			const char *vname = NULL;
			const char *cat = NULL;
			for (size_t i = 0; i < report.result_count; i++) {
				if (report.results[i].verdict == HOLT_VERDICT_BLOCK) {
					vname = report.results[i].display_name[0] ? report.results[i].display_name
					                                          : report.results[i].slug;
					cat = report.results[i].category;
					break;
				}
			}
			if (vname && cat && *cat) {
				snprintf(category_out, category_cap, "%s: %s", vname, cat);
			} else if (vname) {
				snprintf(category_out, category_cap, "%s", vname);
			} else {
				snprintf(category_out, category_cap, "blocked");
			}
		}
		return 1;
	}
	if (report.total_count == 0) return -1;
	return 0;
}
