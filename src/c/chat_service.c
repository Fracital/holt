/*
 * src/c/chat_service.c - Holt C11 chat service, Discord bridge ingestion, event bus,
 * bounded fixed-window rate limiter, SSRF-safe partner avatar URL validator, and
 * hook HMAC-SHA256 signing/verification.
 *
 * Deliberately does not own borrowed hw_pg_pool or hw_redis_client handles.
 */
#include "holt/chat_service.h"
#include "internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

// ---- Small helpers ---------------------------------------------------------------------------

static int pg_ready(const hw_pg_pool *pool) {
	return pool != NULL && pool->ops != NULL && pool->ops->exec_params != NULL;
}

static uint64_t svc_now_ms(const holt_chat_service_config *svc) {
	if (svc && svc->now_ms) return svc->now_ms(svc->clock_ud);
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int64_t svc_wall_sec(const holt_chat_service_config *svc) {
	if (svc && svc->wall_sec) return svc->wall_sec(svc->clock_ud);
	return (int64_t)time(NULL);
}

static int parse_i64_strict(const char *s, int64_t *out) {
	if (!s || !*s || !out) return 0;
	if (*s == '+' || isspace((unsigned char)*s)) return 0;
	errno = 0;
	char *end = NULL;
	long long v = strtoll(s, &end, 10);
	if (errno == ERANGE || end == s || *end != '\0') return 0;
	*out = (int64_t)v;
	return 1;
}

static int is_ascii_hex_lower(char c) {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static int hex_nibble(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int is_valid_snowflake(const char *s) {
	if (!s) return 0;
	size_t len = strlen(s);
	if (len < 15u || len > 22u) return 0;
	for (size_t i = 0; i < len; i++) {
		if (!isdigit((unsigned char)s[i])) return 0;
	}
	return 1;
}

static int is_valid_platform_slug(const char *s, size_t len) {
	if (!s || len == 0 || len > 32u) return 0;
	if (!(s[0] >= 'a' && s[0] <= 'z')) return 0;
	for (size_t i = 1; i < len; i++) {
		char c = s[i];
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return 0;
	}
	return 1;
}

static int is_valid_web_key_for_ns(const char *key, const char *ns) {
	if (!key || !ns || !*ns) return 0;
	size_t ns_len = strlen(ns);
	if (strncmp(key, ns, ns_len) != 0 || key[ns_len] != ':') return 0;
	const char *sub = key + ns_len + 1u;
	size_t sub_len = strlen(sub);
	if (sub_len == 0 || sub_len > 128u || strlen(key) >= 164u) return 0;
	for (size_t i = 0; i < sub_len; i++) {
		unsigned char c = (unsigned char)sub[i];
		if (c < 0x21u || c == 0x7fu) return 0;
	}
	return 1;
}

// ---- Growable string buffer ------------------------------------------------------------------

typedef struct sbuf {
	char *data;
	size_t len;
	size_t cap;
	int failed;
} sbuf;

static void sbuf_init(sbuf *b) {
	b->data = NULL;
	b->len = 0;
	b->cap = 0;
	b->failed = 0;
}

static void sbuf_free(sbuf *b) {
	free(b->data);
	b->data = NULL;
	b->len = 0;
	b->cap = 0;
	b->failed = 0;
}

static int sbuf_reserve(sbuf *b, size_t extra) {
	if (b->failed) return -1;
	if (extra > SIZE_MAX - b->len - 1u) {
		b->failed = 1;
		return -1;
	}
	size_t need = b->len + extra + 1u;
	if (need <= b->cap) return 0;
	size_t next = b->cap ? b->cap : 256u;
	while (next < need) {
		if (next > SIZE_MAX / 2u) {
			next = need;
			break;
		}
		next *= 2u;
	}
	char *p = realloc(b->data, next);
	if (!p) {
		b->failed = 1;
		return -1;
	}
	b->data = p;
	b->cap = next;
	return 0;
}

static void sbuf_append_mem(sbuf *b, const char *s, size_t n) {
	if (b->failed || (n > 0 && !s)) return;
	if (sbuf_reserve(b, n) != 0) return;
	if (n > 0) memcpy(b->data + b->len, s, n);
	b->len += n;
	b->data[b->len] = '\0';
}

static void sbuf_append(sbuf *b, const char *s) {
	if (!s) return;
	sbuf_append_mem(b, s, strlen(s));
}

static void sbuf_append_i64(sbuf *b, int64_t v) {
	char tmp[32];
	int n = snprintf(tmp, sizeof(tmp), "%" PRId64, v);
	if (n > 0) sbuf_append_mem(b, tmp, (size_t)n);
}

static void sbuf_append_u64(sbuf *b, uint64_t v) {
	char tmp[32];
	int n = snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
	if (n > 0) sbuf_append_mem(b, tmp, (size_t)n);
}

static void sbuf_append_json_str(sbuf *b, const char *s) {
	sbuf_append_mem(b, "\"", 1u);
	if (s) {
		for (size_t i = 0; s[i] != '\0'; i++) {
			unsigned char c = (unsigned char)s[i];
			switch (c) {
			case '"':  sbuf_append_mem(b, "\\\"", 2u); break;
			case '\\': sbuf_append_mem(b, "\\\\", 2u); break;
			case '\b': sbuf_append_mem(b, "\\b", 2u); break;
			case '\f': sbuf_append_mem(b, "\\f", 2u); break;
			case '\n': sbuf_append_mem(b, "\\n", 2u); break;
			case '\r': sbuf_append_mem(b, "\\r", 2u); break;
			case '\t': sbuf_append_mem(b, "\\t", 2u); break;
			default:
				if (c < 0x20u) {
					char esc[7];
					int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
					if (n == 6) sbuf_append_mem(b, esc, 6u);
				} else {
					char ch = (char)c;
					sbuf_append_mem(b, &ch, 1u);
				}
				break;
			}
		}
	}
	sbuf_append_mem(b, "\"", 1u);
}

static void sbuf_append_json_nullable_str(sbuf *b, const char *s) {
	if (!s || !*s) {
		sbuf_append(b, "null");
	} else {
		sbuf_append_json_str(b, s);
	}
}

// ---- Minimal depth-aware JSON helpers for objects/arrays -------------------------------------

static const char *skip_ws(const char *p) {
	while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	return p;
}

static const char *skip_json_string(const char *p) {
	if (!p || *p != '"') return NULL;
	p++;
	while (*p) {
		if (*p == '\\') {
			p++;
			if (!*p) return NULL;
			p++;
			continue;
		}
		if (*p == '"') return p + 1;
		p++;
	}
	return NULL;
}

static const char *skip_json_value(const char *p) {
	p = skip_ws(p);
	if (!p || !*p) return NULL;
	if (*p == '"') return skip_json_string(p);
	if (*p == '{' || *p == '[') {
		char open = *p;
		char close = (open == '{') ? '}' : ']';
		int depth = 0;
		while (*p) {
			if (*p == '"') {
				p = skip_json_string(p);
				if (!p) return NULL;
				continue;
			}
			if (*p == open) {
				depth++;
			} else if (*p == close) {
				depth--;
				if (depth == 0) return p + 1;
			}
			p++;
		}
		return NULL;
	}
	while (*p && *p != ',' && *p != '}' && *p != ']' &&
	       *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
		p++;
	}
	return p;
}

static const char *find_top_json_value(const char *json, const char *key, size_t *val_len_out) {
	if (!json || !key) return NULL;
	const char *p = skip_ws(json);
	if (*p != '{') return NULL;
	p = skip_ws(p + 1);
	size_t key_len = strlen(key);
	while (*p && *p != '}') {
		if (*p != '"') return NULL;
		const char *kstart = p + 1;
		const char *kend = skip_json_string(p);
		if (!kend) return NULL;
		size_t klen = (size_t)((kend - 1) - kstart);
		p = skip_ws(kend);
		if (*p != ':') return NULL;
		p = skip_ws(p + 1);
		const char *vstart = p;
		const char *vend = skip_json_value(vstart);
		if (!vend) return NULL;
		if (klen == key_len && memcmp(kstart, key, key_len) == 0) {
			if (val_len_out) *val_len_out = (size_t)(vend - vstart);
			return vstart;
		}
		p = skip_ws(vend);
		if (*p == ',') {
			p = skip_ws(p + 1);
			continue;
		}
		break;
	}
	return NULL;
}

static int decode_json_string_at(const char *p, char *out, size_t out_cap, const char **next_out) {
	if (!p || *p != '"' || !out || out_cap == 0) return -1;
	p++;
	size_t o = 0;
	while (*p && *p != '"') {
		char ch = *p++;
		if (ch == '\\') {
			if (!*p) return -1;
			char esc = *p++;
			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'b':  ch = '\b'; break;
			case '\f': ch = '\f'; break;
			case '\n': ch = '\n'; break;
			case '\r': ch = '\r'; break;
			case '\t': ch = '\t'; break;
			case 'u': {
				unsigned code = 0;
				for (int i = 0; i < 4; i++) {
					int d = hex_nibble(p[i]);
					if (d < 0) return -1;
					code = (code << 4) | (unsigned)d;
				}
				p += 4;
				if (code == 0 || code > 0x7fu) return -1;
				ch = (char)code;
				break;
			}
			default: return -1;
			}
		}
		if (o + 1u >= out_cap) return -1;
		out[o++] = ch;
	}
	if (*p != '"') return -1;
	out[o] = '\0';
	if (next_out) *next_out = p + 1;
	return 0;
}

// ---- 1. Hook signing (exact 1:1 with main/src/server/hook-signature.ts) ----------------------

static int compute_hook_v1(const char *secret, const void *body, size_t body_len,
                           int64_t t, char v1_out[64]) {
	char prefix[32];
	int plen = snprintf(prefix, sizeof(prefix), "%" PRId64 ".", t);
	if (plen <= 0 || (size_t)plen >= sizeof(prefix)) return -1;
	if (body_len > SIZE_MAX - (size_t)plen) return -1;
	size_t total = (size_t)plen + body_len;

	uint8_t stack_buf[1024];
	uint8_t *msg = stack_buf;
	uint8_t *heap_buf = NULL;
	if (total > sizeof(stack_buf)) {
		heap_buf = malloc(total);
		if (!heap_buf) return -1;
		msg = heap_buf;
	}

	memcpy(msg, prefix, (size_t)plen);
	if (body_len > 0) memcpy(msg + (size_t)plen, body, body_len);

	uint8_t mac[HOLT_SHA256_LEN];
	holt_hmac_sha256((const uint8_t *)secret, strlen(secret), msg, total, mac);
	free(heap_buf);

	return holt_b64url_encode(mac, sizeof(mac), v1_out, 64u);
}

int holt_hook_sign_body(const char *secret, const void *body, size_t body_len,
                        int64_t now_sec, char *out, size_t out_cap) {
	if (!secret || !*secret || (!body && body_len > 0) || !out || out_cap == 0) return -1;

	char v1[64];
	int v1_len = compute_hook_v1(secret, body, body_len, now_sec, v1);
	if (v1_len <= 0) return -1;

	int n = snprintf(out, out_cap, "t=%" PRId64 ",v1=%s", now_sec, v1);
	if (n < 0 || (size_t)n >= out_cap) return -1;
	return n;
}

int holt_hook_verify_body(const char *secret, const void *body, size_t body_len,
                          const char *header, int64_t now_sec) {
	if (!secret || !*secret || (!body && body_len > 0) || !header || !*header) return 0;

	int have_t = 0;
	int have_v1 = 0;
	char t_str[32];
	char v1_given[96];
	t_str[0] = '\0';
	v1_given[0] = '\0';

	const char *p = header;
	while (*p) {
		const char *comma = strchr(p, ',');
		const char *part_end = comma ? comma : (p + strlen(p));

		while (p < part_end && isspace((unsigned char)*p)) p++;
		while (part_end > p && isspace((unsigned char)part_end[-1])) part_end--;

		const char *eq = memchr(p, '=', (size_t)(part_end - p));
		if (eq) {
			size_t klen = (size_t)(eq - p);
			const char *vstart = eq + 1;
			size_t vlen = (size_t)(part_end - vstart);
			if (klen == 1u && p[0] == 't') {
				if (vlen == 0 || vlen >= sizeof(t_str)) return 0;
				memcpy(t_str, vstart, vlen);
				t_str[vlen] = '\0';
				have_t = 1;
			} else if (klen == 2u && p[0] == 'v' && p[1] == '1') {
				if (vlen == 0 || vlen >= sizeof(v1_given)) return 0;
				memcpy(v1_given, vstart, vlen);
				v1_given[vlen] = '\0';
				have_v1 = 1;
			}
		}

		if (!comma) break;
		p = comma + 1;
	}

	if (!have_t || !have_v1) return 0;

	int64_t t = 0;
	if (!parse_i64_strict(t_str, &t)) return 0;

	uint64_t skew = (now_sec >= t)
		? ((uint64_t)now_sec - (uint64_t)t)
		: ((uint64_t)t - (uint64_t)now_sec);
	if (skew > (uint64_t)HOLT_HOOK_MAX_SKEW_SEC) return 0;

	char expected[64];
	int expected_len = compute_hook_v1(secret, body, body_len, t, expected);
	if (expected_len <= 0) return 0;

	size_t given_len = strlen(v1_given);
	if (given_len != (size_t)expected_len) return 0;
	return holt_ct_equal(v1_given, expected, (size_t)expected_len) ? 1 : 0;
}

// ---- 2. Thread-safe bounded fixed-window per-key rate limiter --------------------------------

typedef struct rl_entry {
	char *key;
	uint64_t hash;
	uint64_t window_start_ms;
	uint64_t last_seen_ms;
	uint32_t count;
	int in_use;
	int next; /* Index in entries[], or -1 */
} rl_entry;

struct holt_rate_limiter {
	pthread_mutex_t mu;
	size_t max_keys;
	size_t bucket_count;
	size_t active_count;
	uint32_t limit;
	uint64_t window_ms;
	rl_entry *entries;
	int *buckets;
};

static uint64_t fnv1a_64(const char *s) {
	uint64_t h = 14695981039346656037ULL;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		h ^= (uint64_t)(*p);
		h *= 1099511628211ULL;
	}
	return h;
}

static size_t next_pow2(size_t n) {
	size_t p = 16u;
	while (p < n && p <= (SIZE_MAX / 2u)) p *= 2u;
	return p;
}

static void rl_unlink_slot(holt_rate_limiter *rl, int slot) {
	size_t b = (size_t)(rl->entries[slot].hash & (rl->bucket_count - 1u));
	int *cur = &rl->buckets[b];
	while (*cur != -1) {
		if (*cur == slot) {
			*cur = rl->entries[slot].next;
			rl->entries[slot].next = -1;
			return;
		}
		cur = &rl->entries[*cur].next;
	}
}

static void rl_clear_slot(holt_rate_limiter *rl, int slot) {
	if (!rl->entries[slot].in_use) return;
	rl_unlink_slot(rl, slot);
	free(rl->entries[slot].key);
	rl->entries[slot].key = NULL;
	rl->entries[slot].in_use = 0;
	rl->entries[slot].count = 0;
	rl->active_count--;
}

holt_rate_limiter *holt_rate_limiter_new(size_t max_keys, uint32_t limit, uint64_t window_ms) {
	if (limit == 0 || window_ms == 0) return NULL;
	if (max_keys == 0) max_keys = 4096u;
	if (max_keys > (size_t)INT_MAX / 2u) return NULL;

	holt_rate_limiter *rl = calloc(1u, sizeof(*rl));
	if (!rl) return NULL;
	if (pthread_mutex_init(&rl->mu, NULL) != 0) {
		free(rl);
		return NULL;
	}

	rl->max_keys = max_keys;
	rl->bucket_count = next_pow2(max_keys * 2u);
	rl->limit = limit;
	rl->window_ms = window_ms;
	rl->entries = calloc(max_keys, sizeof(*rl->entries));
	rl->buckets = malloc(rl->bucket_count * sizeof(*rl->buckets));
	if (!rl->entries || !rl->buckets) {
		free(rl->entries);
		free(rl->buckets);
		pthread_mutex_destroy(&rl->mu);
		free(rl);
		return NULL;
	}
	for (size_t i = 0; i < rl->bucket_count; i++) rl->buckets[i] = -1;
	for (size_t i = 0; i < rl->max_keys; i++) rl->entries[i].next = -1;
	return rl;
}

void holt_rate_limiter_free(holt_rate_limiter *rl) {
	if (!rl) return;
	pthread_mutex_lock(&rl->mu);
	for (size_t i = 0; i < rl->max_keys; i++) {
		free(rl->entries[i].key);
	}
	free(rl->entries);
	free(rl->buckets);
	pthread_mutex_unlock(&rl->mu);
	pthread_mutex_destroy(&rl->mu);
	free(rl);
}

int holt_rate_limiter_check(holt_rate_limiter *rl, const char *key, uint64_t now_ms,
                            holt_rate_limit_result *out) {
	if (!rl || !key || !*key) return -1;

	pthread_mutex_lock(&rl->mu);

	uint64_t h = fnv1a_64(key);
	size_t b = (size_t)(h & (rl->bucket_count - 1u));
	int slot = -1;
	for (int cur = rl->buckets[b]; cur != -1; cur = rl->entries[cur].next) {
		if (rl->entries[cur].hash == h && strcmp(rl->entries[cur].key, key) == 0) {
			slot = cur;
			break;
		}
	}

	if (slot == -1) {
		if (rl->active_count >= rl->max_keys) {
			// Sweep expired windows first.
			for (size_t i = 0; i < rl->max_keys; i++) {
				if (rl->entries[i].in_use &&
				    (now_ms < rl->entries[i].window_start_ms ||
				     now_ms - rl->entries[i].window_start_ms >= rl->window_ms)) {
					rl_clear_slot(rl, (int)i);
				}
			}
		}
		if (rl->active_count >= rl->max_keys) {
			// Still full: evict oldest last_seen entry.
			int victim = 0;
			uint64_t oldest = UINT64_MAX;
			for (size_t i = 0; i < rl->max_keys; i++) {
				if (rl->entries[i].in_use && rl->entries[i].last_seen_ms <= oldest) {
					oldest = rl->entries[i].last_seen_ms;
					victim = (int)i;
				}
			}
			rl_clear_slot(rl, victim);
		}
		for (size_t i = 0; i < rl->max_keys; i++) {
			if (!rl->entries[i].in_use) {
				slot = (int)i;
				break;
			}
		}
		if (slot == -1) {
			pthread_mutex_unlock(&rl->mu);
			return -1;
		}

		size_t klen = strlen(key);
		char *kdup = malloc(klen + 1u);
		if (!kdup) {
			pthread_mutex_unlock(&rl->mu);
			return -1;
		}
		memcpy(kdup, key, klen + 1u);

		rl->entries[slot].key = kdup;
		rl->entries[slot].hash = h;
		rl->entries[slot].window_start_ms = now_ms;
		rl->entries[slot].last_seen_ms = now_ms;
		rl->entries[slot].count = 0;
		rl->entries[slot].in_use = 1;
		rl->entries[slot].next = rl->buckets[b];
		rl->buckets[b] = slot;
		rl->active_count++;
	}

	rl_entry *e = &rl->entries[slot];
	if (now_ms < e->window_start_ms || now_ms - e->window_start_ms >= rl->window_ms) {
		e->window_start_ms = now_ms;
		e->count = 0;
	}
	e->last_seen_ms = now_ms;

	int allowed = 0;
	uint32_t retry_s = 0;
	uint32_t remaining = 0;
	if (e->count < rl->limit) {
		e->count++;
		allowed = 1;
		remaining = rl->limit - e->count;
	} else {
		uint64_t elapsed = now_ms - e->window_start_ms;
		uint64_t rem_ms = (elapsed < rl->window_ms) ? (rl->window_ms - elapsed) : 1u;
		uint64_t secs = (rem_ms + 999u) / 1000u;
		if (secs == 0) secs = 1u;
		retry_s = (secs > UINT32_MAX) ? UINT32_MAX : (uint32_t)secs;
		allowed = 0;
		remaining = 0;
	}

	pthread_mutex_unlock(&rl->mu);

	if (out) {
		out->allowed = allowed;
		out->retry_after_s = retry_s;
		out->remaining = remaining;
	}
	return allowed;
}

// ---- 3. Thread-safe event bus (in-process + Redis pub/sub + Postgres event_log) --------------

typedef struct event_sub {
	uint64_t id;
	char owner_key[164];
	holt_event_cb cb;
	void *ud;
} event_sub;

struct holt_event_bus {
	pthread_mutex_t mu;
	hw_redis_client *redis;
	hw_pg_pool *pg;
	void *redis_sub;
	char redis_channel[128];
	char origin_tag[64];
	int persist_event_log;
	uint64_t seq;
	uint64_t next_sub_id;
	event_sub *subs;
	size_t sub_count;
	size_t sub_cap;
};

static pthread_mutex_t g_origin_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_origin_counter = 0;

static void generate_origin_tag(char out[64]) {
	pthread_mutex_lock(&g_origin_mu);
	uint64_t id = ++g_origin_counter;
	pthread_mutex_unlock(&g_origin_mu);

	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	snprintf(out, 64u, "holt-%ld-%" PRIu64 "-%lx",
	         (long)getpid(), id, (unsigned long)(ts.tv_nsec ^ ts.tv_sec));
}

static void dispatch_local(holt_event_bus *bus, uint64_t seq, const char *owner_key,
                           const char *type, const char *payload_json) {
	event_sub *snap = NULL;
	size_t snap_count = 0;

	pthread_mutex_lock(&bus->mu);
	for (size_t i = 0; i < bus->sub_count; i++) {
		if (strcmp(bus->subs[i].owner_key, owner_key) == 0) snap_count++;
	}
	if (snap_count > 0) {
		snap = malloc(snap_count * sizeof(*snap));
		if (snap) {
			size_t k = 0;
			for (size_t i = 0; i < bus->sub_count; i++) {
				if (strcmp(bus->subs[i].owner_key, owner_key) == 0) {
					snap[k++] = bus->subs[i];
				}
			}
		} else {
			snap_count = 0;
		}
	}
	pthread_mutex_unlock(&bus->mu);

	if (snap_count == 0) return;

	holt_event ev;
	ev.seq = seq;
	ev.owner_key = owner_key;
	ev.type = type;
	ev.payload_json = payload_json;
	for (size_t i = 0; i < snap_count; i++) {
		snap[i].cb(&ev, snap[i].ud);
	}
	free(snap);
}

static void event_bus_on_redis_msg(const char *channel, const char *msg, size_t msg_len, void *ud) {
	(void)channel;
	holt_event_bus *bus = (holt_event_bus *)ud;
	if (!bus || !msg || msg_len == 0) return;

	char *buf = malloc(msg_len + 1u);
	if (!buf) return;
	memcpy(buf, msg, msg_len);
	buf[msg_len] = '\0';

	char origin[64];
	char owner_key[164];
	char type[128];
	int64_t seq_i64 = 0;

	if (holt_json_get_string(buf, "origin", origin, sizeof(origin)) != 0 ||
	    holt_json_get_string(buf, "ownerKey", owner_key, sizeof(owner_key)) != 0 ||
	    holt_json_get_string(buf, "type", type, sizeof(type)) != 0) {
		free(buf);
		return;
	}

	// Origin-tag dedup: ignore our own locally emitted Redis publications.
	if (strcmp(origin, bus->origin_tag) == 0) {
		free(buf);
		return;
	}

	uint64_t seq = 0;
	if (holt_json_get_int64(buf, "seq", &seq_i64) == 0 && seq_i64 > 0) {
		seq = (uint64_t)seq_i64;
	}

	size_t payload_len = 0;
	const char *payload_ptr = find_top_json_value(buf, "payload", &payload_len);
	char *payload_copy = NULL;
	const char *payload_str = "{}";
	if (payload_ptr && payload_len > 0) {
		payload_copy = malloc(payload_len + 1u);
		if (payload_copy) {
			memcpy(payload_copy, payload_ptr, payload_len);
			payload_copy[payload_len] = '\0';
			payload_str = payload_copy;
		}
	}

	pthread_mutex_lock(&bus->mu);
	if (seq > bus->seq) {
		bus->seq = seq;
	} else if (seq == 0) {
		seq = ++bus->seq;
	}
	pthread_mutex_unlock(&bus->mu);

	dispatch_local(bus, seq, owner_key, type, payload_str);

	free(payload_copy);
	free(buf);
}

holt_event_bus *holt_event_bus_new(const holt_event_bus_config *cfg) {
	holt_event_bus *bus = calloc(1u, sizeof(*bus));
	if (!bus) return NULL;
	if (pthread_mutex_init(&bus->mu, NULL) != 0) {
		free(bus);
		return NULL;
	}

	snprintf(bus->redis_channel, sizeof(bus->redis_channel), "%s",
	         (cfg && cfg->redis_channel && cfg->redis_channel[0])
	             ? cfg->redis_channel
	             : HOLT_EVENT_DEFAULT_REDIS_CHANNEL);

	if (cfg && cfg->origin_tag && cfg->origin_tag[0]) {
		snprintf(bus->origin_tag, sizeof(bus->origin_tag), "%s", cfg->origin_tag);
	} else {
		generate_origin_tag(bus->origin_tag);
	}

	if (cfg) {
		bus->redis = cfg->redis;
		bus->pg = cfg->pg;
		bus->persist_event_log = cfg->persist_event_log ? 1 : 0;
	}

	if (bus->redis && bus->redis->ops && bus->redis->ops->subscribe) {
		void *sub = NULL;
		if (bus->redis->ops->subscribe(bus->redis->impl, bus->redis_channel,
		                               event_bus_on_redis_msg, bus, &sub) == 0) {
			bus->redis_sub = sub;
		}
	}

	return bus;
}

void holt_event_bus_free(holt_event_bus *bus) {
	if (!bus) return;
	if (bus->redis_sub && bus->redis && bus->redis->ops && bus->redis->ops->unsubscribe) {
		bus->redis->ops->unsubscribe(bus->redis->impl, bus->redis_sub);
		bus->redis_sub = NULL;
	}
	pthread_mutex_lock(&bus->mu);
	free(bus->subs);
	bus->subs = NULL;
	bus->sub_count = 0;
	bus->sub_cap = 0;
	pthread_mutex_unlock(&bus->mu);
	pthread_mutex_destroy(&bus->mu);
	free(bus);
}

uint64_t holt_event_bus_subscribe(holt_event_bus *bus, const char *owner_key,
                                  holt_event_cb cb, void *ud) {
	if (!bus || !owner_key || !*owner_key || !cb) return 0;
	if (strlen(owner_key) >= sizeof(bus->subs[0].owner_key)) return 0;

	pthread_mutex_lock(&bus->mu);
	if (bus->sub_count == bus->sub_cap) {
		size_t next_cap = bus->sub_cap ? bus->sub_cap * 2u : 16u;
		event_sub *ns = realloc(bus->subs, next_cap * sizeof(*ns));
		if (!ns) {
			pthread_mutex_unlock(&bus->mu);
			return 0;
		}
		bus->subs = ns;
		bus->sub_cap = next_cap;
	}
	uint64_t id = ++bus->next_sub_id;
	event_sub *s = &bus->subs[bus->sub_count++];
	s->id = id;
	snprintf(s->owner_key, sizeof(s->owner_key), "%s", owner_key);
	s->cb = cb;
	s->ud = ud;
	pthread_mutex_unlock(&bus->mu);
	return id;
}

int holt_event_bus_unsubscribe(holt_event_bus *bus, uint64_t sub_id) {
	if (!bus || sub_id == 0) return -1;
	int found = 0;
	pthread_mutex_lock(&bus->mu);
	for (size_t i = 0; i < bus->sub_count; i++) {
		if (bus->subs[i].id == sub_id) {
			if (i + 1u < bus->sub_count) {
				bus->subs[i] = bus->subs[bus->sub_count - 1u];
			}
			bus->sub_count--;
			found = 1;
			break;
		}
	}
	pthread_mutex_unlock(&bus->mu);
	return found;
}

int holt_event_bus_emit(holt_event_bus *bus, const char *owner_key, const char *type,
                        const char *payload_json, uint64_t *seq_out) {
	if (!bus || !owner_key || !*owner_key || !type || !*type) return -1;
	const char *payload = (payload_json && *payload_json) ? payload_json : "{}";

	uint64_t db_seq = 0;
	if (bus->persist_event_log && pg_ready(bus->pg)) {
		const char *params[3] = { owner_key, type, payload };
		static const char *const INSERT_EVENT_SQL =
			"INSERT INTO event_log (owner_key, type, payload) "
			"VALUES ($1, $2, $3::jsonb) RETURNING seq";
		hw_pg_result res;
		memset(&res, 0, sizeof(res));
		if (bus->pg->ops->exec_params(bus->pg->impl, INSERT_EVENT_SQL, 3, params, &res) != 0) {
			hw_pg_result_free(&res);
			return -1;
		}
		if (res.row_count > 0 && res.rows && res.rows[0].col_count > 0 && res.rows[0].cols[0]) {
			int64_t parsed = 0;
			if (parse_i64_strict(res.rows[0].cols[0], &parsed) && parsed > 0) {
				db_seq = (uint64_t)parsed;
			}
		}
		hw_pg_result_free(&res);
	}

	pthread_mutex_lock(&bus->mu);
	if (db_seq > bus->seq) {
		bus->seq = db_seq;
	} else {
		bus->seq++;
	}
	uint64_t seq = bus->seq;
	pthread_mutex_unlock(&bus->mu);

	dispatch_local(bus, seq, owner_key, type, payload);

	if (bus->redis && bus->redis->ops && bus->redis->ops->publish) {
		sbuf env;
		sbuf_init(&env);
		sbuf_append(&env, "{\"origin\":");
		sbuf_append_json_str(&env, bus->origin_tag);
		sbuf_append(&env, ",\"seq\":");
		sbuf_append_u64(&env, seq);
		sbuf_append(&env, ",\"ownerKey\":");
		sbuf_append_json_str(&env, owner_key);
		sbuf_append(&env, ",\"type\":");
		sbuf_append_json_str(&env, type);
		sbuf_append(&env, ",\"payload\":");
		sbuf_append(&env, payload);
		sbuf_append(&env, "}");
		if (!env.failed && env.data) {
			(void)bus->redis->ops->publish(bus->redis->impl, bus->redis_channel,
			                               env.data, env.len);
		}
		sbuf_free(&env);
	}

	if (seq_out) *seq_out = seq;
	return 0;
}

// ---- 4. SSRF-safe partner avatar URL validator -----------------------------------------------

static int ends_with_icase(const char *s, size_t slen, const char *suffix) {
	size_t suflen = strlen(suffix);
	if (slen < suflen) return 0;
	const char *p = s + (slen - suflen);
	for (size_t i = 0; i < suflen; i++) {
		if (tolower((unsigned char)p[i]) != tolower((unsigned char)suffix[i])) return 0;
	}
	return 1;
}

static int is_numeric_or_hex_label(const char *label, size_t len) {
	if (len == 0) return 0;
	int all_digits = 1;
	for (size_t i = 0; i < len; i++) {
		if (!isdigit((unsigned char)label[i])) {
			all_digits = 0;
			break;
		}
	}
	if (all_digits) return 1;

	if (len >= 3u && label[0] == '0' && (label[1] == 'x' || label[1] == 'X')) {
		for (size_t i = 2u; i < len; i++) {
			if (!isxdigit((unsigned char)label[i])) return 0;
		}
		return 1;
	}
	return 0;
}

int holt_validate_partner_avatar_url(const char *url) {
	if (!url || !*url) return 0;
	size_t len = strlen(url);
	if (len > 2048u || len < 10u) return 0;

	// Reject any control characters or whitespace anywhere in the URL.
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20u || c == 0x7fu) return 0;
	}

	// HTTPS scheme only (case-insensitive on "https://").
	const char *scheme = "https://";
	for (size_t i = 0; i < 8u; i++) {
		if (tolower((unsigned char)url[i]) != scheme[i]) return 0;
	}

	const char *auth_start = url + 8u;
	const char *auth_end = auth_start;
	while (*auth_end && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') {
		// Reject credentials '@', IPv6 brackets, and backslashes in authority.
		if (*auth_end == '@' || *auth_end == '[' || *auth_end == ']' || *auth_end == '\\') {
			return 0;
		}
		auth_end++;
	}

	size_t auth_len = (size_t)(auth_end - auth_start);
	if (auth_len == 0) return 0;

	// Check optional port: only explicit :443 or default (omitted) is permitted.
	const char *colon = memchr(auth_start, ':', auth_len);
	size_t host_len = auth_len;
	if (colon) {
		// Reject multiple colons (e.g. raw IPv6).
		if (memchr(colon + 1, ':', (size_t)(auth_end - (colon + 1))) != NULL) return 0;
		size_t port_len = (size_t)(auth_end - (colon + 1));
		if (port_len != 3u || memcmp(colon + 1, "443", 3u) != 0) return 0;
		host_len = (size_t)(colon - auth_start);
	}

	if (host_len == 0 || host_len > HOLT_MAX_DOMAIN_LEN) return 0;

	// Copy lowercase hostname and validate DNS label structure.
	char host[HOLT_MAX_DOMAIN_LEN + 1];
	for (size_t i = 0; i < host_len; i++) {
		host[i] = (char)tolower((unsigned char)auth_start[i]);
	}
	host[host_len] = '\0';

	// Reject leading/trailing dots and single-label hosts.
	if (host[0] == '.' || host[host_len - 1u] == '.') return 0;

	size_t dot_count = 0;
	const char *label_start = host;
	const char *last_label = host;
	size_t last_label_len = 0;
	for (size_t i = 0; i <= host_len; i++) {
		char c = host[i];
		if (c == '.' || c == '\0') {
			size_t llen = (size_t)((host + i) - label_start);
			if (llen == 0 || llen > 63u) return 0;
			if (label_start[0] == '-' || label_start[llen - 1u] == '-') return 0;
			last_label = label_start;
			last_label_len = llen;
			if (c == '.') dot_count++;
			label_start = host + i + 1u;
		} else {
			if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
				return 0;
			}
		}
	}

	if (dot_count == 0) return 0;

	// Reject IPv4 and numeric/hex/octal IP literals.
	if (is_numeric_or_hex_label(last_label, last_label_len)) return 0;
	struct in_addr v4;
	if (inet_pton(AF_INET, host, &v4) == 1) return 0;

	// Reject localhost and private/internal DNS suffixes.
	if (strcmp(host, "localhost") == 0 ||
	    ends_with_icase(host, host_len, ".localhost") ||
	    ends_with_icase(host, host_len, ".local") ||
	    ends_with_icase(host, host_len, ".internal") ||
	    ends_with_icase(host, host_len, ".lan") ||
	    ends_with_icase(host, host_len, ".home.arpa")) {
		return 0;
	}

	return 1;
}

// ---- 5. Chat HTTP service (holt-chat.service) ------------------------------------------------

static int extract_query_param(const char *query, const char *key, char *out, size_t out_cap) {
	if (!query || !*query || !key || !*key || !out || out_cap == 0) return 0;
	size_t klen = strlen(key);
	const char *p = query;
	while (*p) {
		const char *amp = strchr(p, '&');
		const char *end = amp ? amp : (p + strlen(p));
		const char *eq = memchr(p, '=', (size_t)(end - p));
		if (eq && (size_t)(eq - p) == klen && memcmp(p, key, klen) == 0) {
			const char *v = eq + 1;
			size_t o = 0;
			while (v < end) {
				char c = *v++;
				if (c == '+') {
					c = ' ';
				} else if (c == '%' && v + 2 <= end) {
					int hi = hex_nibble(v[0]);
					int lo = hex_nibble(v[1]);
					if (hi < 0 || lo < 0) return 0;
					int byte = (hi << 4) | lo;
					if (byte == 0) return 0;
					c = (char)byte;
					v += 2;
				}
				if (o + 1u >= out_cap) return 0;
				out[o++] = c;
			}
			out[o] = '\0';
			return 1;
		}
		if (!amp) break;
		p = amp + 1;
	}
	return 0;
}

static int check_rate_limit(const holt_chat_service_config *svc, const char *route_tag,
                            const holt_http_req *req, holt_http_resp *resp) {
	if (!svc->limiter) return 1;
	const char *ip = (req->client_ip && req->client_ip[0]) ? req->client_ip : "unknown";
	char rl_key[192];
	snprintf(rl_key, sizeof(rl_key), "%s:%s", route_tag, ip);

	holt_rate_limit_result r;
	memset(&r, 0, sizeof(r));
	int rc = holt_rate_limiter_check(svc->limiter, rl_key, svc_now_ms(svc), &r);
	if (rc == 0) {
		char hdr[32];
		snprintf(hdr, sizeof(hdr), "%" PRIu32, r.retry_after_s);
		(void)holt_http_resp_set_header(resp, "Retry-After", hdr);
		char body[256];
		snprintf(body, sizeof(body),
		         "{\"message\":\"You are being rate limited.\",\"retry_after\":%" PRIu32
		         ",\"global\":false,\"code\":429}",
		         r.retry_after_s);
		(void)holt_http_resp_set_json(resp, 429, body);
		return 0;
	}
	return 1;
}

static int handle_bridge_channels(const holt_chat_service_config *svc, const holt_http_req *req,
                                  holt_http_resp *resp) {
	if (strcmp(req->method, "GET") != 0) {
		(void)holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
		return 1;
	}
	if (!check_rate_limit(svc, "channels", req, resp)) return 1;
	if (!pg_ready(svc->pg)) {
		(void)holt_http_resp_set_json(resp, 503, "{\"error\":\"database unavailable\"}");
		return 1;
	}

	char guild_id[64];
	guild_id[0] = '\0';
	if (!extract_query_param(req->query, "guild_id", guild_id, sizeof(guild_id))) {
		(void)extract_query_param(req->query, "guildId", guild_id, sizeof(guild_id));
	}

	holt_db_channel *channels = NULL;
	size_t count = 0;
	if (holt_db_list_channels(svc->pg, guild_id[0] ? guild_id : NULL, &channels, &count) != 0) {
		(void)holt_http_resp_set_json(resp, 500, "{\"error\":\"database error\"}");
		return 1;
	}

	sbuf b;
	sbuf_init(&b);
	sbuf_append(&b, "{\"channels\":[");
	for (size_t i = 0; i < count; i++) {
		if (i > 0) sbuf_append(&b, ",");
		const holt_db_channel *c = &channels[i];
		sbuf_append(&b, "{\"id\":");
		sbuf_append_i64(&b, c->id);
		sbuf_append(&b, ",\"guildId\":");
		sbuf_append_json_str(&b, c->guild_id);
		sbuf_append(&b, ",\"channelId\":");
		sbuf_append_json_str(&b, c->channel_id);
		sbuf_append(&b, ",\"name\":");
		sbuf_append_json_str(&b, c->name);
		sbuf_append(&b, ",\"topic\":");
		sbuf_append_json_str(&b, c->topic);
		sbuf_append(&b, ",\"position\":");
		sbuf_append_i64(&b, c->position);
		sbuf_append(&b, ",\"enabled\":");
		sbuf_append(&b, c->enabled ? "true" : "false");
		sbuf_append(&b, ",\"locked\":");
		sbuf_append(&b, c->locked ? "true" : "false");
		sbuf_append(&b, ",\"parentId\":");
		sbuf_append_json_nullable_str(&b, c->parent_id);
		sbuf_append(&b, ",\"everyoneCanView\":");
		sbuf_append(&b, c->everyone_can_view ? "true" : "false");
		sbuf_append(&b, ",\"type\":");
		sbuf_append_i64(&b, c->type);
		sbuf_append(&b, ",\"flags\":");
		sbuf_append_i64(&b, c->flags);
		sbuf_append(&b, ",\"rateLimitPerUser\":");
		sbuf_append_i64(&b, c->rate_limit_per_user);
		sbuf_append(&b, "}");
	}
	sbuf_append(&b, "]}");
	holt_db_channels_free(channels);

	if (b.failed || !b.data) {
		sbuf_free(&b);
		return -1;
	}
	int rc = holt_http_resp_set_json(resp, 200, b.data);
	sbuf_free(&b);
	return rc == 0 ? 1 : -1;
}

static int handle_bridge_messages_get(const holt_chat_service_config *svc, const holt_http_req *req,
                                      holt_http_resp *resp) {
	char channel_id[64];
	channel_id[0] = '\0';
	if (!extract_query_param(req->query, "channel_id", channel_id, sizeof(channel_id)) &&
	    !extract_query_param(req->query, "channelId", channel_id, sizeof(channel_id))) {
		(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"channel_id is required\"}");
		return 1;
	}
	if (!channel_id[0]) {
		(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"channel_id is required\"}");
		return 1;
	}

	size_t limit = 50u;
	char limit_str[32];
	if (extract_query_param(req->query, "limit", limit_str, sizeof(limit_str))) {
		int64_t parsed = 0;
		if (parse_i64_strict(limit_str, &parsed) && parsed > 0) {
			limit = (parsed > (int64_t)HOLT_DB_MAX_RECENT_LIMIT)
				? HOLT_DB_MAX_RECENT_LIMIT
				: (size_t)parsed;
		}
	}

	holt_db_message *msgs = NULL;
	size_t count = 0;
	if (holt_db_recent_messages(svc->pg, channel_id, limit, &msgs, &count) != 0) {
		(void)holt_http_resp_set_json(resp, 500, "{\"error\":\"database error\"}");
		return 1;
	}

	sbuf b;
	sbuf_init(&b);
	sbuf_append(&b, "{\"channelId\":");
	sbuf_append_json_str(&b, channel_id);
	sbuf_append(&b, ",\"messages\":[");
	for (size_t i = 0; i < count; i++) {
		if (i > 0) sbuf_append(&b, ",");
		const holt_db_message *m = &msgs[i];
		sbuf_append(&b, "{\"id\":");
		sbuf_append_i64(&b, m->id);
		sbuf_append(&b, ",\"channelId\":");
		sbuf_append_json_str(&b, m->channel_id);
		sbuf_append(&b, ",\"direction\":");
		sbuf_append_json_str(&b, m->direction);
		sbuf_append(&b, ",\"discordMessageId\":");
		sbuf_append_json_nullable_str(&b, m->discord_message_id);
		sbuf_append(&b, ",\"authorKey\":");
		sbuf_append_json_str(&b, m->author_key);
		sbuf_append(&b, ",\"authorName\":");
		sbuf_append_json_str(&b, m->author_name);
		sbuf_append(&b, ",\"authorAvatar\":");
		sbuf_append_json_nullable_str(&b, m->author_avatar);
		sbuf_append(&b, ",\"authorColor\":");
		sbuf_append_json_nullable_str(&b, m->author_color);
		sbuf_append(&b, ",\"authorRole\":");
		sbuf_append_json_nullable_str(&b, m->author_role);
		sbuf_append(&b, ",\"authorBot\":");
		sbuf_append(&b, m->author_bot ? "true" : "false");
		sbuf_append(&b, ",\"content\":");
		sbuf_append_json_str(&b, m->content ? m->content : "");
		sbuf_append(&b, ",\"replyTo\":");
		sbuf_append_json_nullable_str(&b, m->reply_to);
		sbuf_append(&b, ",\"clientId\":");
		sbuf_append_json_nullable_str(&b, m->client_id);
		sbuf_append(&b, ",\"replyMention\":");
		sbuf_append(&b, m->reply_mention ? "true" : "false");
		sbuf_append(&b, ",\"messageType\":");
		sbuf_append_i64(&b, m->message_type);
		sbuf_append(&b, ",\"flags\":");
		sbuf_append_i64(&b, m->flags);
		sbuf_append(&b, ",\"createdAt\":");
		sbuf_append_json_str(&b, m->created_at);
		sbuf_append(&b, ",\"editedAt\":");
		sbuf_append_json_nullable_str(&b, m->edited_at);
		sbuf_append(&b, "}");
	}
	sbuf_append(&b, "]}");
	holt_db_messages_free(msgs, count);

	if (b.failed || !b.data) {
		sbuf_free(&b);
		return -1;
	}
	int rc = holt_http_resp_set_json(resp, 200, b.data);
	sbuf_free(&b);
	return rc == 0 ? 1 : -1;
}

static int handle_bridge_messages_post(const holt_chat_service_config *svc, const holt_http_req *req,
                                       holt_http_resp *resp) {
	if (!req->body || req->body_len == 0) {
		(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"body is required\"}");
		return 1;
	}

	char *body_str = malloc(req->body_len + 1u);
	if (!body_str) return -1;
	memcpy(body_str, req->body, req->body_len);
	body_str[req->body_len] = '\0';

	char channel_id[64];
	char author_key[164];
	char author_name[128];
	char content[2048];
	char client_id[64];
	char reply_to[64];
	client_id[0] = '\0';
	reply_to[0] = '\0';

	int ok = (holt_json_get_string(body_str, "channelId", channel_id, sizeof(channel_id)) == 0 &&
	          holt_json_get_string(body_str, "authorKey", author_key, sizeof(author_key)) == 0 &&
	          holt_json_get_string(body_str, "authorName", author_name, sizeof(author_name)) == 0 &&
	          holt_json_get_string(body_str, "content", content, sizeof(content)) == 0);
	(void)holt_json_get_string(body_str, "clientId", client_id, sizeof(client_id));
	(void)holt_json_get_string(body_str, "replyTo", reply_to, sizeof(reply_to));
	free(body_str);

	if (!ok || !channel_id[0] || !author_key[0] || !author_name[0] || !content[0]) {
		(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"missing required fields\"}");
		return 1;
	}

	char ban_reason[256];
	int ext_ban = holt_db_is_banned(svc->pg, HOLT_BAN_SUBJECT_EXT, author_key, NULL,
	                                ban_reason, sizeof(ban_reason));
	if (ext_ban == 1) {
		(void)holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (req->client_ip && req->client_ip[0]) {
		int ip_ban = holt_db_is_banned(svc->pg, HOLT_BAN_SUBJECT_IP, req->client_ip, NULL,
		                               ban_reason, sizeof(ban_reason));
		if (ip_ban == 1) {
			(void)holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
	}

	const char *params[6] = {
		channel_id, author_key, author_name, content, reply_to, client_id
	};
	static const char *const INSERT_WEB_MSG_SQL =
		"INSERT INTO discord_bridge_message "
		"(channel_id, direction, author_key, author_name, content, reply_to, client_id) "
		"VALUES ($1, 'web', $2, $3, $4, NULLIF($5, ''), NULLIF($6, '')) "
		"RETURNING id";

	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (svc->pg->ops->exec_params(svc->pg->impl, INSERT_WEB_MSG_SQL, 6, params, &res) != 0) {
		hw_pg_result_free(&res);
		(void)holt_http_resp_set_json(resp, 500, "{\"error\":\"database error\"}");
		return 1;
	}

	int64_t msg_id = 0;
	if (res.row_count > 0 && res.rows && res.rows[0].col_count > 0 && res.rows[0].cols[0]) {
		(void)parse_i64_strict(res.rows[0].cols[0], &msg_id);
	}
	hw_pg_result_free(&res);

	if (svc->bus) {
		sbuf ev;
		sbuf_init(&ev);
		sbuf_append(&ev, "{\"id\":");
		sbuf_append_i64(&ev, msg_id);
		sbuf_append(&ev, ",\"channelId\":");
		sbuf_append_json_str(&ev, channel_id);
		sbuf_append(&ev, ",\"authorKey\":");
		sbuf_append_json_str(&ev, author_key);
		sbuf_append(&ev, ",\"authorName\":");
		sbuf_append_json_str(&ev, author_name);
		sbuf_append(&ev, ",\"content\":");
		sbuf_append_json_str(&ev, content);
		sbuf_append(&ev, "}");
		if (!ev.failed && ev.data) {
			(void)holt_event_bus_emit(svc->bus, HOLT_EVENT_BRIDGE_OWNER,
			                          "bridge.message.create", ev.data, NULL);
		}
		sbuf_free(&ev);
	}

	char out_json[128];
	snprintf(out_json, sizeof(out_json), "{\"ok\":true,\"id\":%" PRId64 "}", msg_id);
	return holt_http_resp_set_json(resp, 201, out_json) == 0 ? 1 : -1;
}

static int handle_bridge_messages(const holt_chat_service_config *svc, const holt_http_req *req,
                                  holt_http_resp *resp) {
	if (!check_rate_limit(svc, "messages", req, resp)) return 1;
	if (!pg_ready(svc->pg)) {
		(void)holt_http_resp_set_json(resp, 503, "{\"error\":\"database unavailable\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") == 0) {
		return handle_bridge_messages_get(svc, req, resp);
	}
	if (strcmp(req->method, "POST") == 0) {
		return handle_bridge_messages_post(svc, req, resp);
	}
	(void)holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
	return 1;
}

static int handle_bridge_presence(const holt_chat_service_config *svc, const holt_http_req *req,
                                  holt_http_resp *resp) {
	if (!check_rate_limit(svc, "presence", req, resp)) return 1;
	if (!pg_ready(svc->pg)) {
		(void)holt_http_resp_set_json(resp, 503, "{\"error\":\"database unavailable\"}");
		return 1;
	}

	if (strcmp(req->method, "GET") == 0) {
		char key[164];
		if (!extract_query_param(req->query, "key", key, sizeof(key)) || !key[0]) {
			(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"key is required\"}");
			return 1;
		}
		enum holt_presence_status st = HOLT_PRESENCE_ONLINE;
		int found = holt_db_get_presence(svc->pg, key, &st);
		if (found < 0) {
			(void)holt_http_resp_set_json(resp, 500, "{\"error\":\"database error\"}");
			return 1;
		}
		const char *st_name = (found == 1) ? holt_presence_status_name(st) : "offline";
		sbuf b;
		sbuf_init(&b);
		sbuf_append(&b, "{\"key\":");
		sbuf_append_json_str(&b, key);
		sbuf_append(&b, ",\"status\":");
		sbuf_append_json_str(&b, st_name ? st_name : "offline");
		sbuf_append(&b, "}");
		if (b.failed || !b.data) {
			sbuf_free(&b);
			return -1;
		}
		int rc = holt_http_resp_set_json(resp, 200, b.data);
		sbuf_free(&b);
		return rc == 0 ? 1 : -1;
	}

	if (strcmp(req->method, "POST") == 0) {
		if (!req->body || req->body_len == 0) {
			(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"body is required\"}");
			return 1;
		}
		char *body_str = malloc(req->body_len + 1u);
		if (!body_str) return -1;
		memcpy(body_str, req->body, req->body_len);
		body_str[req->body_len] = '\0';

		char key[164];
		char status_str[32];
		int ok = (holt_json_get_string(body_str, "key", key, sizeof(key)) == 0 &&
		          holt_json_get_string(body_str, "status", status_str, sizeof(status_str)) == 0);
		free(body_str);

		enum holt_presence_status st = HOLT_PRESENCE_ONLINE;
		if (!ok || !key[0] || !holt_presence_status_parse(status_str, &st)) {
			(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid key or status\"}");
			return 1;
		}
		if (holt_db_set_presence(svc->pg, key, st) != 0) {
			(void)holt_http_resp_set_json(resp, 500, "{\"error\":\"database error\"}");
			return 1;
		}

		sbuf b;
		sbuf_init(&b);
		sbuf_append(&b, "{\"key\":");
		sbuf_append_json_str(&b, key);
		sbuf_append(&b, ",\"status\":");
		sbuf_append_json_str(&b, holt_presence_status_name(st));
		sbuf_append(&b, "}");
		if (b.failed || !b.data) {
			sbuf_free(&b);
			return -1;
		}
		if (svc->bus) {
			(void)holt_event_bus_emit(svc->bus, HOLT_EVENT_BRIDGE_OWNER,
			                          "bridge.presence.update", b.data, NULL);
		}
		int rc = holt_http_resp_set_json(resp, 200, b.data);
		sbuf_free(&b);
		return rc == 0 ? 1 : -1;
	}

	(void)holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
	return 1;
}

static int decode_pg_bytea(const char *raw, uint8_t **out_bytes, size_t *out_len) {
	if (!raw || !out_bytes || !out_len) return -1;
	size_t raw_len = strlen(raw);
	if (raw_len >= 2u && raw[0] == '\\' && raw[1] == 'x') {
		size_t hex_len = raw_len - 2u;
		if ((hex_len & 1u) != 0) return -1;
		size_t nbytes = hex_len / 2u;
		uint8_t *buf = malloc(nbytes > 0 ? nbytes : 1u);
		if (!buf) return -1;
		for (size_t i = 0; i < nbytes; i++) {
			int hi = hex_nibble(raw[2u + i * 2u]);
			int lo = hex_nibble(raw[2u + i * 2u + 1u]);
			if (hi < 0 || lo < 0) {
				free(buf);
				return -1;
			}
			buf[i] = (uint8_t)((hi << 4) | lo);
		}
		*out_bytes = buf;
		*out_len = nbytes;
		return 0;
	}
	uint8_t *buf = malloc(raw_len > 0 ? raw_len : 1u);
	if (!buf) return -1;
	if (raw_len > 0) memcpy(buf, raw, raw_len);
	*out_bytes = buf;
	*out_len = raw_len;
	return 0;
}

static int handle_avatar_get(const holt_chat_service_config *svc, const holt_http_req *req,
                             holt_http_resp *resp) {
	int is_head = (strcmp(req->method, "HEAD") == 0);
	if (!is_head && strcmp(req->method, "GET") != 0) {
		resp->status = 405;
		snprintf(resp->content_type, sizeof(resp->content_type), "text/plain; charset=utf-8");
		(void)holt_http_resp_set_body(resp, "method not allowed", 18u);
		return 1;
	}

	// Exact match: "/avatars/" (9) + 64 lowercase hex chars + ".webp" (5) = 78 bytes.
	const char *path = req->path;
	size_t plen = strlen(path);
	if (plen != 78u || memcmp(path, "/avatars/", 9u) != 0 || memcmp(path + 73u, ".webp", 5u) != 0) {
		resp->status = 404;
		(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=300");
		return 1;
	}
	char sha256[65];
	for (size_t i = 0; i < 64u; i++) {
		if (!is_ascii_hex_lower(path[9u + i])) {
			resp->status = 404;
			(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=300");
			return 1;
		}
		sha256[i] = path[9u + i];
	}
	sha256[64] = '\0';

	if (!pg_ready(svc->pg)) {
		resp->status = 404;
		(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=300");
		return 1;
	}

	const char *params[1] = { sha256 };
	static const char *const AVATAR_SQL =
		"SELECT bytes FROM partner_avatar_image "
		"WHERE sha256 = $1 AND status = 'approved'";

	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (svc->pg->ops->exec_params(svc->pg->impl, AVATAR_SQL, 1, params, &res) != 0) {
		hw_pg_result_free(&res);
		resp->status = 500;
		return 1;
	}

	if (res.row_count == 0 || !res.rows || res.rows[0].col_count == 0 ||
	    !res.rows[0].cols[0] || !res.rows[0].cols[0][0]) {
		hw_pg_result_free(&res);
		resp->status = 404;
		(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=300");
		return 1;
	}

	uint8_t *bytes = NULL;
	size_t blen = 0;
	int dec_rc = decode_pg_bytea(res.rows[0].cols[0], &bytes, &blen);
	hw_pg_result_free(&res);
	if (dec_rc != 0 || blen == 0) {
		free(bytes);
		resp->status = 404;
		(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=300");
		return 1;
	}

	resp->status = 200;
	snprintf(resp->content_type, sizeof(resp->content_type), "image/webp");
	(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=86400");
	(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
	(void)holt_http_resp_set_header(resp, "Content-Security-Policy",
	                                "default-src 'none'; sandbox");
	(void)holt_http_resp_set_header(resp, "Cross-Origin-Resource-Policy", "cross-origin");
	if (!is_head) {
		int rc = holt_http_resp_set_body(resp, bytes, blen);
		free(bytes);
		return rc == 0 ? 1 : -1;
	}
	free(bytes);
	return 1;
}

static const holt_platform_hook *find_platform_hook(const holt_chat_service_config *svc,
                                                    const char *id) {
	if (!svc || !svc->platforms || !id) return NULL;
	for (size_t i = 0; i < svc->platform_count; i++) {
		if (strcmp(svc->platforms[i].platform_id, id) == 0) {
			return &svc->platforms[i];
		}
	}
	return NULL;
}

static int handle_platform_push(const holt_chat_service_config *svc, const holt_http_req *req,
                                holt_http_resp *resp, const char *platform_id,
                                const char *action) {
	if (strcmp(req->method, "POST") != 0) {
		(void)holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
		return 1;
	}

	const holt_platform_hook *plat = find_platform_hook(svc, platform_id);
	if (!plat || !plat->hook_secret[0]) {
		(void)holt_http_resp_set_json(resp, 404, "{\"error\":\"unknown platform\"}");
		return 1;
	}

	// Enforce X-Holt-Signature HMAC-SHA256 verification before reading/mutating state.
	const char *sig_hdr = holt_http_req_header(req, HOLT_HOOK_SIGNATURE_HEADER);
	if (!holt_hook_verify_body(plat->hook_secret, req->body, req->body_len,
	                           sig_hdr, svc_wall_sec(svc))) {
		(void)holt_http_resp_set_json(resp, 401, "{\"error\":\"invalid signature\"}");
		return 1;
	}

	if (!pg_ready(svc->pg)) {
		(void)holt_http_resp_set_json(resp, 503, "{\"error\":\"database unavailable\"}");
		return 1;
	}

	if (!req->body || req->body_len == 0) {
		(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"bad request\"}");
		return 1;
	}

	char *body_str = malloc(req->body_len + 1u);
	if (!body_str) return -1;
	memcpy(body_str, req->body, req->body_len);
	body_str[req->body_len] = '\0';

	if (strcmp(action, "identities") == 0) {
		size_t arr_len = 0;
		const char *arr = find_top_json_value(body_str, "identities", &arr_len);
		if (!arr || *arr != '[') {
			free(body_str);
			(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"identities array required\"}");
			return 1;
		}

		size_t updated = 0;
		const char *p = skip_ws(arr + 1);
		const char *arr_end = arr + arr_len;
		while (p < arr_end && *p != ']' && updated < 500u) {
			if (*p != '{') break;
			const char *obj_end = skip_json_value(p);
			if (!obj_end || obj_end > arr_end) break;

			size_t obj_len = (size_t)(obj_end - p);
			char *obj = malloc(obj_len + 1u);
			if (!obj) {
				free(body_str);
				return -1;
			}
			memcpy(obj, p, obj_len);
			obj[obj_len] = '\0';

			holt_db_identity ident;
			memset(&ident, 0, sizeof(ident));
			char key[164];
			char name[84];
			key[0] = '\0';
			name[0] = '\0';
			if (holt_json_get_string(obj, "key", key, sizeof(key)) == 0 &&
			    holt_json_get_string(obj, "name", name, sizeof(name)) == 0 &&
			    is_valid_web_key_for_ns(key, plat->identity_namespace) &&
			    name[0] != '\0') {
				snprintf(ident.key, sizeof(ident.key), "%s", key);
				snprintf(ident.platform, sizeof(ident.platform), "%s", plat->platform_id);
				snprintf(ident.name, sizeof(ident.name), "%s", name);

				int ev_flag = 0;
				if (holt_json_get_bool(obj, "emailVerified", &ev_flag) == 0) {
					ident.email_verified = ev_flag ? 1 : 0;
				}

				// Platform trust boundary: only trusted platforms may assert avatar, discordId, admin.
				if (plat->trusted) {
					char avatar[256];
					if (holt_json_get_string(obj, "avatar", avatar, sizeof(avatar)) == 0 &&
					    strncmp(avatar, "https://", 8u) == 0) {
						snprintf(ident.avatar, sizeof(ident.avatar), "%s", avatar);
					}
					char did[24];
					if (holt_json_get_string(obj, "discordId", did, sizeof(did)) == 0 &&
					    is_valid_snowflake(did)) {
						snprintf(ident.discord_id, sizeof(ident.discord_id), "%s", did);
					}
					int admin_flag = 0;
					if (holt_json_get_bool(obj, "admin", &admin_flag) == 0) {
						ident.admin = admin_flag ? 1 : 0;
					}
				}

				if (holt_db_upsert_identity(svc->pg, &ident) == 0) {
					updated++;
				}
			}
			free(obj);

			p = skip_ws(obj_end);
			if (*p == ',') p = skip_ws(p + 1);
		}
		free(body_str);

		if (updated > 0 && svc->bus) {
			char ev[96];
			snprintf(ev, sizeof(ev), "{\"platform\":\"%s\",\"updated\":%zu}",
			         plat->platform_id, updated);
			(void)holt_event_bus_emit(svc->bus, HOLT_EVENT_BRIDGE_OWNER,
			                          "bridge.identities.changed", ev, NULL);
		}

		char out_json[64];
		snprintf(out_json, sizeof(out_json), "{\"updated\":%zu}", updated);
		return holt_http_resp_set_json(resp, 200, out_json) == 0 ? 1 : -1;
	}

	if (strcmp(action, "forget") == 0) {
		size_t arr_len = 0;
		const char *arr = find_top_json_value(body_str, "keys", &arr_len);
		if (!arr || *arr != '[') {
			free(body_str);
			(void)holt_http_resp_set_json(resp, 400, "{\"error\":\"keys array required\"}");
			return 1;
		}

		size_t forgotten = 0;
		const char *p = skip_ws(arr + 1);
		const char *arr_end = arr + arr_len;
		while (p < arr_end && *p != ']' && forgotten < 500u) {
			char key[164];
			const char *next = NULL;
			if (decode_json_string_at(p, key, sizeof(key), &next) != 0) break;
			if (is_valid_web_key_for_ns(key, plat->identity_namespace)) {
				const char *params[1] = { key };
				static const char *const FORGET_SQLS[4] = {
					"DELETE FROM chat_identity WHERE key = $1",
					"DELETE FROM chat_presence WHERE key = $1",
					"DELETE FROM chat_guild_folders WHERE key = $1",
					"DELETE FROM discord_bridge_onboarding_state WHERE identity_key = $1"
				};
				int ok = 1;
				for (size_t i = 0; i < 4u; i++) {
					hw_pg_result res;
					memset(&res, 0, sizeof(res));
					if (svc->pg->ops->exec_params(svc->pg->impl, FORGET_SQLS[i],
					                              1, params, &res) != 0) {
						ok = 0;
					}
					hw_pg_result_free(&res);
					if (!ok) break;
				}
				if (ok) forgotten++;
			}
			p = skip_ws(next);
			if (*p == ',') p = skip_ws(p + 1);
		}
		free(body_str);

		if (forgotten > 0 && svc->bus) {
			char ev[96];
			snprintf(ev, sizeof(ev), "{\"platform\":\"%s\",\"forgotten\":%zu}",
			         plat->platform_id, forgotten);
			(void)holt_event_bus_emit(svc->bus, HOLT_EVENT_BRIDGE_OWNER,
			                          "bridge.identities.changed", ev, NULL);
		}

		char out_json[64];
		snprintf(out_json, sizeof(out_json), "{\"forgotten\":%zu}", forgotten);
		return holt_http_resp_set_json(resp, 200, out_json) == 0 ? 1 : -1;
	}

	free(body_str);
	(void)holt_http_resp_set_json(resp, 404, "{\"error\":\"not found\"}");
	return 1;
}

int holt_chat_handle_http(const holt_chat_service_config *svc, const holt_http_req *req,
                          holt_http_resp *resp) {
	if (!svc || !req || !req->method || !req->path || !resp) return -1;

	const char *path = req->path;
	if (strcmp(path, "/api/discord/bridge/channels") == 0) {
		return handle_bridge_channels(svc, req, resp);
	}
	if (strcmp(path, "/api/discord/bridge/messages") == 0) {
		return handle_bridge_messages(svc, req, resp);
	}
	if (strcmp(path, "/api/discord/bridge/presence") == 0) {
		return handle_bridge_presence(svc, req, resp);
	}
	if (strncmp(path, "/avatars/", 9u) == 0) {
		return handle_avatar_get(svc, req, resp);
	}
	if (strncmp(path, "/api/platform/", 14u) == 0) {
		const char *id_start = path + 14u;
		const char *slash = strchr(id_start, '/');
		if (!slash) return 0;
		size_t id_len = (size_t)(slash - id_start);
		const char *action = slash + 1;
		if (!is_valid_platform_slug(id_start, id_len)) return 0;
		if (strcmp(action, "identities") != 0 && strcmp(action, "forget") != 0) return 0;

		char platform_id[33];
		memcpy(platform_id, id_start, id_len);
		platform_id[id_len] = '\0';
		return handle_platform_push(svc, req, resp, platform_id, action);
	}

	return 0;
}

// ---- 6. Discord gateway ingestion & platform relay (holt-discord.service) --------------------

static int64_t extract_first_i64(const hw_pg_result *res) {
	if (!res || res->row_count == 0 || !res->rows || res->rows[0].col_count == 0 ||
	    !res->rows[0].cols[0]) {
		return 0;
	}
	int64_t v = 0;
	return parse_i64_strict(res->rows[0].cols[0], &v) ? v : 0;
}

int holt_discord_ingest_event(hw_pg_pool *pg, holt_event_bus *bus,
                              const holt_discord_gateway_event *ev,
                              holt_discord_ingest_result *out) {
	if (!pg_ready(pg) || !ev || !ev->channel_id || !ev->channel_id[0] ||
	    !ev->discord_message_id || !ev->discord_message_id[0]) {
		return -1;
	}

	int64_t msg_id = 0;
	const char *event_type = NULL;
	sbuf payload;
	sbuf_init(&payload);

	hw_pg_result res;
	memset(&res, 0, sizeof(res));

	switch (ev->kind) {
	case HOLT_DISCORD_EVENT_MESSAGE_CREATE: {
		if (!ev->author_id || !ev->author_id[0] || !ev->author_name || !ev->author_name[0]) {
			sbuf_free(&payload);
			return -1;
		}
		char author_key[164];
		if (strncmp(ev->author_id, "discord:", 8u) == 0) {
			snprintf(author_key, sizeof(author_key), "%s", ev->author_id);
		} else {
			snprintf(author_key, sizeof(author_key), "discord:%s", ev->author_id);
		}
		char mtype_buf[16];
		char flags_buf[16];
		snprintf(mtype_buf, sizeof(mtype_buf), "%d", (int)ev->message_type);
		snprintf(flags_buf, sizeof(flags_buf), "%" PRId32, ev->flags);

		const char *params[12] = {
			ev->channel_id,
			ev->discord_message_id,
			author_key,
			ev->author_name,
			ev->author_avatar ? ev->author_avatar : "",
			ev->author_color ? ev->author_color : "",
			ev->author_role ? ev->author_role : "",
			ev->author_bot ? "true" : "false",
			ev->content ? ev->content : "",
			ev->reply_to ? ev->reply_to : "",
			mtype_buf,
			flags_buf
		};
		static const char *const SQL_CREATE =
			"INSERT INTO discord_bridge_message "
			"(channel_id, direction, discord_message_id, author_key, author_name, "
			"author_avatar, author_color, author_role, author_bot, content, "
			"reply_to, message_type, flags) "
			"VALUES ($1, 'discord', $2, $3, $4, NULLIF($5, ''), NULLIF($6, ''), "
			"NULLIF($7, ''), $8::boolean, $9, NULLIF($10, ''), $11::smallint, $12::integer) "
			"ON CONFLICT (discord_message_id) WHERE discord_message_id IS NOT NULL "
			"DO NOTHING RETURNING id";

		if (pg->ops->exec_params(pg->impl, SQL_CREATE, 12, params, &res) != 0) {
			hw_pg_result_free(&res);
			sbuf_free(&payload);
			return -1;
		}
		msg_id = extract_first_i64(&res);
		hw_pg_result_free(&res);

		event_type = "bridge.message.create";
		sbuf_append(&payload, "{\"id\":");
		sbuf_append_i64(&payload, msg_id);
		if (ev->guild_id && ev->guild_id[0]) {
			sbuf_append(&payload, ",\"guildId\":");
			sbuf_append_json_str(&payload, ev->guild_id);
		}
		sbuf_append(&payload, ",\"channelId\":");
		sbuf_append_json_str(&payload, ev->channel_id);
		sbuf_append(&payload, ",\"discordMessageId\":");
		sbuf_append_json_str(&payload, ev->discord_message_id);
		sbuf_append(&payload, ",\"authorKey\":");
		sbuf_append_json_str(&payload, author_key);
		sbuf_append(&payload, ",\"authorName\":");
		sbuf_append_json_str(&payload, ev->author_name);
		sbuf_append(&payload, ",\"authorBot\":");
		sbuf_append(&payload, ev->author_bot ? "true" : "false");
		sbuf_append(&payload, ",\"content\":");
		sbuf_append_json_str(&payload, ev->content ? ev->content : "");
		sbuf_append(&payload, "}");
		break;
	}
	case HOLT_DISCORD_EVENT_MESSAGE_UPDATE: {
		const char *params[2] = {
			ev->content ? ev->content : "",
			ev->discord_message_id
		};
		static const char *const SQL_UPDATE =
			"UPDATE discord_bridge_message SET content = $1, edited_at = NOW() "
			"WHERE discord_message_id = $2 AND deleted_at IS NULL RETURNING id";
		if (pg->ops->exec_params(pg->impl, SQL_UPDATE, 2, params, &res) != 0) {
			hw_pg_result_free(&res);
			sbuf_free(&payload);
			return -1;
		}
		msg_id = extract_first_i64(&res);
		hw_pg_result_free(&res);

		event_type = "bridge.message.update";
		sbuf_append(&payload, "{\"id\":");
		sbuf_append_i64(&payload, msg_id);
		if (ev->guild_id && ev->guild_id[0]) {
			sbuf_append(&payload, ",\"guildId\":");
			sbuf_append_json_str(&payload, ev->guild_id);
		}
		sbuf_append(&payload, ",\"channelId\":");
		sbuf_append_json_str(&payload, ev->channel_id);
		sbuf_append(&payload, ",\"discordMessageId\":");
		sbuf_append_json_str(&payload, ev->discord_message_id);
		sbuf_append(&payload, ",\"content\":");
		sbuf_append_json_str(&payload, ev->content ? ev->content : "");
		sbuf_append(&payload, "}");
		break;
	}
	case HOLT_DISCORD_EVENT_MESSAGE_DELETE: {
		const char *params[1] = { ev->discord_message_id };
		static const char *const SQL_DELETE =
			"UPDATE discord_bridge_message SET deleted_at = NOW() "
			"WHERE discord_message_id = $1 AND deleted_at IS NULL RETURNING id";
		if (pg->ops->exec_params(pg->impl, SQL_DELETE, 1, params, &res) != 0) {
			hw_pg_result_free(&res);
			sbuf_free(&payload);
			return -1;
		}
		msg_id = extract_first_i64(&res);
		hw_pg_result_free(&res);

		event_type = "bridge.message.delete";
		sbuf_append(&payload, "{\"id\":");
		sbuf_append_i64(&payload, msg_id);
		if (ev->guild_id && ev->guild_id[0]) {
			sbuf_append(&payload, ",\"guildId\":");
			sbuf_append_json_str(&payload, ev->guild_id);
		}
		sbuf_append(&payload, ",\"channelId\":");
		sbuf_append_json_str(&payload, ev->channel_id);
		sbuf_append(&payload, ",\"discordMessageId\":");
		sbuf_append_json_str(&payload, ev->discord_message_id);
		sbuf_append(&payload, "}");
		break;
	}
	case HOLT_DISCORD_EVENT_REACTION_ADD: {
		if (!ev->emoji || !ev->emoji[0] || !ev->reactor_key || !ev->reactor_key[0]) {
			sbuf_free(&payload);
			return -1;
		}
		const char *params[3] = { ev->discord_message_id, ev->emoji, ev->reactor_key };
		static const char *const SQL_REACT_ADD =
			"INSERT INTO discord_bridge_reaction (message_id, emoji, reactor_key) "
			"SELECT id, $2, $3 FROM discord_bridge_message "
			"WHERE discord_message_id = $1 AND deleted_at IS NULL "
			"ON CONFLICT (message_id, emoji, reactor_key) DO NOTHING RETURNING message_id";
		if (pg->ops->exec_params(pg->impl, SQL_REACT_ADD, 3, params, &res) != 0) {
			hw_pg_result_free(&res);
			sbuf_free(&payload);
			return -1;
		}
		msg_id = extract_first_i64(&res);
		hw_pg_result_free(&res);

		event_type = "bridge.reaction.add";
		sbuf_append(&payload, "{\"messageId\":");
		sbuf_append_i64(&payload, msg_id);
		if (ev->guild_id && ev->guild_id[0]) {
			sbuf_append(&payload, ",\"guildId\":");
			sbuf_append_json_str(&payload, ev->guild_id);
		}
		sbuf_append(&payload, ",\"channelId\":");
		sbuf_append_json_str(&payload, ev->channel_id);
		sbuf_append(&payload, ",\"discordMessageId\":");
		sbuf_append_json_str(&payload, ev->discord_message_id);
		sbuf_append(&payload, ",\"emoji\":");
		sbuf_append_json_str(&payload, ev->emoji);
		sbuf_append(&payload, ",\"reactorKey\":");
		sbuf_append_json_str(&payload, ev->reactor_key);
		sbuf_append(&payload, "}");
		break;
	}
	case HOLT_DISCORD_EVENT_REACTION_REMOVE: {
		if (!ev->emoji || !ev->emoji[0] || !ev->reactor_key || !ev->reactor_key[0]) {
			sbuf_free(&payload);
			return -1;
		}
		const char *params[3] = { ev->discord_message_id, ev->emoji, ev->reactor_key };
		static const char *const SQL_REACT_REM =
			"DELETE FROM discord_bridge_reaction "
			"WHERE message_id = (SELECT id FROM discord_bridge_message "
			"WHERE discord_message_id = $1 AND deleted_at IS NULL LIMIT 1) "
			"AND emoji = $2 AND reactor_key = $3 RETURNING message_id";
		if (pg->ops->exec_params(pg->impl, SQL_REACT_REM, 3, params, &res) != 0) {
			hw_pg_result_free(&res);
			sbuf_free(&payload);
			return -1;
		}
		msg_id = extract_first_i64(&res);
		hw_pg_result_free(&res);

		event_type = "bridge.reaction.remove";
		sbuf_append(&payload, "{\"messageId\":");
		sbuf_append_i64(&payload, msg_id);
		if (ev->guild_id && ev->guild_id[0]) {
			sbuf_append(&payload, ",\"guildId\":");
			sbuf_append_json_str(&payload, ev->guild_id);
		}
		sbuf_append(&payload, ",\"channelId\":");
		sbuf_append_json_str(&payload, ev->channel_id);
		sbuf_append(&payload, ",\"discordMessageId\":");
		sbuf_append_json_str(&payload, ev->discord_message_id);
		sbuf_append(&payload, ",\"emoji\":");
		sbuf_append_json_str(&payload, ev->emoji);
		sbuf_append(&payload, ",\"reactorKey\":");
		sbuf_append_json_str(&payload, ev->reactor_key);
		sbuf_append(&payload, "}");
		break;
	}
	default:
		sbuf_free(&payload);
		return -1;
	}

	if (payload.failed || !payload.data) {
		sbuf_free(&payload);
		return -1;
	}

	uint64_t seq = 0;
	if (bus) {
		if (holt_event_bus_emit(bus, HOLT_EVENT_BRIDGE_OWNER, event_type,
		                        payload.data, &seq) != 0) {
			sbuf_free(&payload);
			return -1;
		}
	}
	sbuf_free(&payload);

	if (out) {
		out->message_id = msg_id;
		out->event_seq = seq;
	}
	return 0;
}

void holt_relay_payload_free(holt_relay_payload *p) {
	if (!p) return;
	free(p->body);
	p->body = NULL;
	p->body_len = 0;
	p->path[0] = '\0';
	p->signature[0] = '\0';
}

int holt_discord_format_relay_payload(const char *hook_secret, int is_interaction,
                                      const char *event_type, const char *raw_json,
                                      int64_t now_sec, holt_relay_payload *out) {
	if (!hook_secret || !*hook_secret || !raw_json || !*raw_json || !out) return -1;
	if (!is_interaction && (!event_type || !*event_type)) return -1;

	memset(out, 0, sizeof(*out));

	sbuf b;
	sbuf_init(&b);
	if (is_interaction) {
		snprintf(out->path, sizeof(out->path), "/interaction");
		sbuf_append(&b, "{\"interaction\":");
		sbuf_append(&b, raw_json);
		sbuf_append(&b, "}");
	} else {
		snprintf(out->path, sizeof(out->path), "/event");
		sbuf_append(&b, "{\"t\":");
		sbuf_append_json_str(&b, event_type);
		sbuf_append(&b, ",\"d\":");
		sbuf_append(&b, raw_json);
		sbuf_append(&b, "}");
	}

	if (b.failed || !b.data) {
		sbuf_free(&b);
		return -1;
	}

	if (holt_hook_sign_body(hook_secret, b.data, b.len, now_sec,
	                        out->signature, sizeof(out->signature)) < 0) {
		sbuf_free(&b);
		return -1;
	}

	out->body = b.data;
	out->body_len = b.len;
	return 0;
}
