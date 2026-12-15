/*
 * src/c/hw_module.c - holyWisp one-line App Integration ABI (HW_APP_ABI_VERSION 1) entrypoint.
 *
 * Exports `const hw_app_module *hw_app_module_v1(void)` for both static bundling in libholt.a
 * and dynamic loading as libhw_holt.so via `use holt;` in holyWisp.
 *
 * Adapts host->redis, host->pg, host->now_ms, host->wall_sec, and host->arg into holt_new()
 * without duplicating connection pools and without destroying borrowed host pools in .destroy.
 */
#include "holt/holt.h"
#include "holt/chat_service.h"
#include "holt/lab_service.h"
#include "holywisp/app.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define HOLT_EXPORT __attribute__((visibility("default")))
#else
#define HOLT_EXPORT
#endif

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

// ---- Module state & config parsing -----------------------------------------------------------

typedef struct holt_mod_state {
	hw_redis_client *redis_wrap;
	hw_pg_pool *pg_wrap;
	hw_app_ctx app;
	holt_ctx *holt;
	holt_lab_ctx *lab;
	holt_event_bus *events;
	holt_rate_limiter *rate_limiter;
} holt_mod_state;

// Parse optional `use holt <arg>;` tokens: e.g. "licensing=0 byod_token=... license_secret=... session_secret=..."
static void apply_host_arg(holt_config *cfg, const char *arg) {
	const char *env_byod = getenv("HOLT_BYOD_TOKEN");
	const char *env_lic = getenv("HOLT_LICENSE_SECRET");
	const char *env_sess = getenv("HOLT_SESSION_SECRET");
	const char *env_lic_on = getenv("HOLT_LICENSING");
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
			}
		}
		p = end;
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

	if (host->redis) {
		st->redis_wrap = hw_redis_client_wrap(host->redis, &ADAPT_REDIS_OPS, 0);
		if (!st->redis_wrap) {
			free(st);
			if (err && err_cap) snprintf(err, err_cap, "holt: failed to wrap host redis");
			return NULL;
		}
	}
	if (host->pg) {
		st->pg_wrap = hw_pg_pool_wrap(host->pg, &ADAPT_PG_OPS, 0);
		if (!st->pg_wrap) {
			hw_redis_client_free(st->redis_wrap);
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
	apply_host_arg(&cfg, host->arg);

	st->holt = holt_new(&cfg, &st->app);
	if (!st->holt) {
		hw_pg_pool_free(st->pg_wrap);
		hw_redis_client_free(st->redis_wrap);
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
	// Dispatch across consolidated Holt services: holt-lab, holt-chat, and core holt.
	if (st->lab && strncmp(hreq.path, "/lab/", 5) == 0) {
		rc = holt_lab_on_http(st->lab, &hreq, &hresp);
	}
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
		rc = holt_chat_handle_http(&chat_cfg, &hreq, &hresp);
	}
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
		// Copy small bodies into resp->inline_body (zero malloc/free); for larger bodies,
		// transfer heap ownership without ever freeing resp->inline_body.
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
	// Refresh BYOD routing fresh TTLs (preserving 24h stale fallback) and TLS domain gate cache.
	holt_byod_invalidate(st->holt, NULL);
	holt_domain_gate_invalidate(st->holt, NULL);
	return 0;
}

static void mod_destroy(void *state) {
	holt_mod_state *st = (holt_mod_state *)state;
	if (!st) return;
	holt_rate_limiter_free(st->rate_limiter);
	holt_event_bus_free(st->events);
	holt_lab_free(st->lab);
	holt_free(st->holt);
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
		"/lab/",
		"/api/",
		"/avatars/",
		"/embed",
		"/holt-embed.js",
		"/.well-known/acme-challenge/",
		"/healthz",
	},
	.default_mount_count = 12,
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
