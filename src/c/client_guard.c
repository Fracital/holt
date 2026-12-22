/*
 * src/c/client_guard.c - Holt-native client verification, extension-to-vendor mapping,
 * bot/automation scoring, replay/hold/pin/crowding/velocity state, optional Redis and Postgres
 * persistence, crawler rDNS+fDNS confirmation with caching and bounded timeouts, deterministic
 * JS proof-of-work, dual-key masked protobuf wire codec, AEAD tokens and _cv cookies,
 * sticky daily educational covers, gate and iframe HTML, stateless HMAC-SHA256 Wisp tickets,
 * and window.HoltClient runtime JS.
 */
#include "holt/client_guard.h"
#include "internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>

// ---- Dual-key masked protobuf wire keys -------------------------------------------------------

static const uint32_t ACTIVE_WIRE_KEY[8] = {
	0x6b419f23u, 0xc82e5d17u, 0x93a7b4c1u, 0x45d18e3bu,
	0xb70f26a9u, 0x2e8c41f5u, 0xd1537a8du, 0x19f4c6e3u
};

static const uint32_t LEGACY_WIRE_KEY[8] = {
	0x5c3a8e19u, 0xd4172b6fu, 0x89f0c3a5u, 0x3174e2d1u,
	0xa6b90547u, 0x72d81f83u, 0xe04c6a9du, 0x1b9537cfu
};

// ---- Purpose and challenge intensity helpers --------------------------------------------------

const char *holt_guard_purpose_name(enum holt_guard_purpose p) {
	switch (p) {
		case HOLT_GPURP_GATE:   return "gate";
		case HOLT_GPURP_WISP:   return "wisp";
		case HOLT_GPURP_SIGNUP: return "signup";
		case HOLT_GPURP_LOGIN:  return "login";
		case HOLT_GPURP_SYNC:   return "sync";
		case HOLT_GPURP_DAILY:  return "daily";
		default:                return "gate";
	}
}

int holt_guard_purpose_parse(const char *s, enum holt_guard_purpose *out) {
	if (!s || !*s || !out) return -1;
	if (strcasecmp(s, "gate") == 0)   { *out = HOLT_GPURP_GATE; return 0; }
	if (strcasecmp(s, "wisp") == 0)   { *out = HOLT_GPURP_WISP; return 0; }
	if (strcasecmp(s, "signup") == 0) { *out = HOLT_GPURP_SIGNUP; return 0; }
	if (strcasecmp(s, "login") == 0)  { *out = HOLT_GPURP_LOGIN; return 0; }
	if (strcasecmp(s, "sync") == 0)   { *out = HOLT_GPURP_SYNC; return 0; }
	if (strcasecmp(s, "daily") == 0)  { *out = HOLT_GPURP_DAILY; return 0; }
	return -1;
}

uint32_t holt_guard_challenge_rounds(int intensity) {
	static const uint32_t INTENSITY_TABLE[4] = { 64u, 128u, 256u, 512u };
	if (intensity < 0) return INTENSITY_TABLE[0];
	if (intensity >= 4) return INTENSITY_TABLE[3];
	return INTENSITY_TABLE[intensity];
}

// ---- Thread-safe guard state (L1 memory + optional Redis / Postgres) --------------------------

typedef struct nonce_slot {
	char nonce[40];
	int64_t exp_sec;
} nonce_slot;

typedef struct ip_strike_slot {
	char ip[64];
	uint32_t failures;
	int64_t window_start;
	int64_t hold_until;
} ip_strike_slot;

typedef struct pin_slot {
	char key[96];
	int permanent;
	int64_t exp_sec;
} pin_slot;

typedef struct crowd_slot {
	char tm[40];
	char principals[12][33];
	size_t count;
	int64_t last_sec;
} crowd_slot;

typedef struct velocity_slot {
	char ip[64];
	int64_t ts_ms[HOLT_GUARD_VEL_RING_CAP];
	uint32_t path_hashes[HOLT_GUARD_VEL_RING_CAP];
	size_t count;
	size_t head;
	int64_t last_ms;
} velocity_slot;

typedef struct crawler_cache_slot {
	char key[320];
	int64_t exp_sec;
	holt_guard_crawler_result result;
} crawler_cache_slot;

struct holt_guard_state {
	pthread_mutex_t mu;
	hw_redis_client *redis; // Borrowed; never freed here
	hw_pg_pool *pg;         // Borrowed; never freed here
	nonce_slot nonces[HOLT_GUARD_NONCE_RING_CAP];
	size_t nonce_head;
	ip_strike_slot strikes[HOLT_GUARD_IP_TABLE_CAP];
	pin_slot pins[HOLT_GUARD_PIN_TABLE_CAP];
	crowd_slot crowd[HOLT_GUARD_CROWD_TABLE_CAP];
	velocity_slot velocity[HOLT_GUARD_VEL_TABLE_CAP];
	crawler_cache_slot crawler_cache[HOLT_GUARD_CRAWLER_CACHE_CAP];
	holt_guard_stats stats;
};

static double pure_sqrt(double x) {
	if (x <= 0.0) return 0.0;
	double r = x;
	for (int i = 0; i < 16; i++) r = 0.5 * (r + x / r);
	return r;
}

static uint32_t fnv1a_32(const char *s) {
	uint32_t h = 2166136261u;
	if (!s) return h;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		h ^= (uint32_t)*p;
		h *= 16777619u;
	}
	return h;
}

holt_guard_state *holt_guard_state_new(void) {
	holt_guard_state *st = calloc(1, sizeof(*st));
	if (!st) return NULL;
	pthread_mutex_init(&st->mu, NULL);
	return st;
}

void holt_guard_state_free(holt_guard_state *st) {
	if (!st) return;
	pthread_mutex_destroy(&st->mu);
	free(st);
}

void holt_guard_state_set_backends(holt_guard_state *st, hw_redis_client *redis, hw_pg_pool *pg) {
	if (!st) return;
	pthread_mutex_lock(&st->mu);
	st->redis = redis;
	st->pg = pg;
	pthread_mutex_unlock(&st->mu);
}

void holt_guard_reset(holt_guard_state *st) {
	if (!st) return;
	pthread_mutex_lock(&st->mu);
	memset(st->nonces, 0, sizeof(st->nonces));
	st->nonce_head = 0;
	memset(st->strikes, 0, sizeof(st->strikes));
	memset(st->pins, 0, sizeof(st->pins));
	memset(st->crowd, 0, sizeof(st->crowd));
	memset(st->velocity, 0, sizeof(st->velocity));
	memset(st->crawler_cache, 0, sizeof(st->crawler_cache));
	memset(&st->stats, 0, sizeof(st->stats));
	hw_pg_pool *pg = st->pg;
	pthread_mutex_unlock(&st->mu);
	if (pg && pg->ops && pg->ops->exec_params) {
		hw_pg_result res;
		memset(&res, 0, sizeof(res));
		if (pg->ops->exec_params(pg->impl, "DELETE FROM holt_guard_checks", 0, NULL, &res) == 0) {
			hw_pg_result_free(&res);
		}
	}
}

static hw_redis_client *get_redis(holt_guard_state *st) {
	hw_redis_client *rc = NULL;
	if (!st) return NULL;
	pthread_mutex_lock(&st->mu);
	rc = st->redis;
	pthread_mutex_unlock(&st->mu);
	if (rc && rc->ops && rc->ops->get && rc->ops->set) return rc;
	return NULL;
}

int holt_guard_nonce_consume(holt_guard_state *st, const char *nonce, int64_t now_sec,
                             int64_t ttl_sec) {
	if (!st || !nonce || !*nonce) return 0;
	if (ttl_sec <= 0) ttl_sec = 300;
	pthread_mutex_lock(&st->mu);
	for (size_t i = 0; i < HOLT_GUARD_NONCE_RING_CAP; i++) {
		if (st->nonces[i].exp_sec > now_sec &&
		    strcmp(st->nonces[i].nonce, nonce) == 0) {
			pthread_mutex_unlock(&st->mu);
			return 0;
		}
	}
	hw_redis_client *rc = (st->redis && st->redis->ops && st->redis->ops->get && st->redis->ops->set)
	                          ? st->redis : NULL;
	pthread_mutex_unlock(&st->mu);

	// Check durable Redis copy so replays are blocked across restarts or workers.
	if (rc) {
		char rkey[128];
		snprintf(rkey, sizeof(rkey), "holt:guard:nonce:%s", nonce);
		char *val = NULL;
		size_t vlen = 0;
		int gr = rc->ops->get(rc->impl, rkey, &val, &vlen);
		if (val) free(val);
		if (gr == 1) return 0;
		(void)rc->ops->set(rc->impl, rkey, "1", 1, (uint64_t)ttl_sec * 1000ULL);
	}

	pthread_mutex_lock(&st->mu);
	for (size_t i = 0; i < HOLT_GUARD_NONCE_RING_CAP; i++) {
		if (st->nonces[i].exp_sec > now_sec &&
		    strcmp(st->nonces[i].nonce, nonce) == 0) {
			pthread_mutex_unlock(&st->mu);
			return 0;
		}
	}
	nonce_slot *slot = &st->nonces[st->nonce_head];
	st->nonce_head = (st->nonce_head + 1u) % HOLT_GUARD_NONCE_RING_CAP;
	snprintf(slot->nonce, sizeof(slot->nonce), "%s", nonce);
	slot->exp_sec = now_sec + ttl_sec;
	pthread_mutex_unlock(&st->mu);
	return 1;
}

int holt_guard_record_failure(holt_guard_state *st, const char *ip, int is_fleet,
                              int64_t now_sec) {
	if (!st || !ip || !*ip || is_fleet) return 0;
	pthread_mutex_lock(&st->mu);
	ip_strike_slot *slot = NULL;
	ip_strike_slot *oldest = &st->strikes[0];
	for (size_t i = 0; i < HOLT_GUARD_IP_TABLE_CAP; i++) {
		if (strcmp(st->strikes[i].ip, ip) == 0) {
			slot = &st->strikes[i];
			break;
		}
		if (st->strikes[i].ip[0] == '\0' && !slot) {
			slot = &st->strikes[i];
		}
		if (st->strikes[i].window_start < oldest->window_start) {
			oldest = &st->strikes[i];
		}
	}
	if (!slot) slot = oldest;
	if (strcmp(slot->ip, ip) != 0 || now_sec - slot->window_start > HOLT_GUARD_HOLD_WINDOW_SEC) {
		snprintf(slot->ip, sizeof(slot->ip), "%s", ip);
		slot->failures = 0;
		slot->window_start = now_sec;
		slot->hold_until = 0;
	}
	slot->failures++;
	int held = 0;
	if (slot->failures >= HOLT_GUARD_HOLD_THRESHOLD) {
		if (slot->hold_until <= now_sec) {
			st->stats.ip_holds++;
		}
		slot->hold_until = now_sec + HOLT_GUARD_HOLD_DURATION_SEC;
		held = 1;
	}
	hw_redis_client *rc = (held && st->redis && st->redis->ops && st->redis->ops->set)
	                          ? st->redis : NULL;
	pthread_mutex_unlock(&st->mu);

	if (rc) {
		char rkey[128];
		snprintf(rkey, sizeof(rkey), "holt:guard:hold:%s", ip);
		(void)rc->ops->set(rc->impl, rkey, "1", 1,
		                   (uint64_t)HOLT_GUARD_HOLD_DURATION_SEC * 1000ULL);
	}
	return held;
}

int holt_guard_is_ip_held(holt_guard_state *st, const char *ip, int64_t now_sec) {
	if (!st || !ip || !*ip) return 0;
	int held = 0;
	pthread_mutex_lock(&st->mu);
	for (size_t i = 0; i < HOLT_GUARD_IP_TABLE_CAP; i++) {
		if (strcmp(st->strikes[i].ip, ip) == 0) {
			held = (st->strikes[i].hold_until > now_sec) ? 1 : 0;
			break;
		}
	}
	pthread_mutex_unlock(&st->mu);
	if (held) return 1;

	hw_redis_client *rc = get_redis(st);
	if (rc) {
		char rkey[128];
		snprintf(rkey, sizeof(rkey), "holt:guard:hold:%s", ip);
		char *val = NULL;
		size_t vlen = 0;
		int gr = rc->ops->get(rc->impl, rkey, &val, &vlen);
		if (val) free(val);
		if (gr == 1) return 1;
	}
	return 0;
}

void holt_guard_pin_decoy(holt_guard_state *st, const char *key, int permanent, int64_t now_sec) {
	if (!st || !key || !*key) return;
	int is_perm = 0;
	uint64_t ttl_sec = 0;
	pthread_mutex_lock(&st->mu);
	pin_slot *slot = NULL;
	pin_slot *oldest = &st->pins[0];
	for (size_t i = 0; i < HOLT_GUARD_PIN_TABLE_CAP; i++) {
		if (strcmp(st->pins[i].key, key) == 0) {
			slot = &st->pins[i];
			break;
		}
		if (st->pins[i].key[0] == '\0' && !slot) {
			slot = &st->pins[i];
		}
		if (st->pins[i].exp_sec < oldest->exp_sec) {
			oldest = &st->pins[i];
		}
	}
	if (!slot) slot = oldest;
	snprintf(slot->key, sizeof(slot->key), "%s", key);
	slot->permanent = (slot->permanent || permanent) ? 1 : 0;
	is_perm = slot->permanent;
	ttl_sec = (uint64_t)(is_perm ? HOLT_GUARD_PERM_DECOY_MAX_AGE : HOLT_GUARD_TEMP_DECOY_MAX_AGE);
	slot->exp_sec = now_sec + (int64_t)ttl_sec;
	st->stats.decoy_pins++;
	hw_redis_client *rc = (st->redis && st->redis->ops && st->redis->ops->set) ? st->redis : NULL;
	pthread_mutex_unlock(&st->mu);

	if (rc) {
		char rkey[160];
		snprintf(rkey, sizeof(rkey), "holt:guard:pin:%s", key);
		const char *pv = is_perm ? "2" : "1";
		(void)rc->ops->set(rc->impl, rkey, pv, 1, ttl_sec * 1000ULL);
	}
}

int holt_guard_is_pinned(holt_guard_state *st, const char *key, int64_t now_sec) {
	if (!st || !key || !*key) return 0;
	int res = 0;
	pthread_mutex_lock(&st->mu);
	for (size_t i = 0; i < HOLT_GUARD_PIN_TABLE_CAP; i++) {
		if (strcmp(st->pins[i].key, key) == 0) {
			if (st->pins[i].exp_sec > now_sec) {
				res = st->pins[i].permanent ? 2 : 1;
			}
			break;
		}
	}
	pthread_mutex_unlock(&st->mu);
	if (res > 0) return res;

	hw_redis_client *rc = get_redis(st);
	if (rc) {
		char rkey[160];
		snprintf(rkey, sizeof(rkey), "holt:guard:pin:%s", key);
		char *val = NULL;
		size_t vlen = 0;
		int gr = rc->ops->get(rc->impl, rkey, &val, &vlen);
		if (gr == 1 && val) {
			res = (val[0] == '2') ? 2 : 1;
		}
		if (val) free(val);
	}
	return res;
}

int holt_guard_crowd_record(holt_guard_state *st, const char *tm, const char *principal,
                            int64_t now_sec, size_t *distinct_out) {
	if (!st || !tm || !*tm || !principal || !*principal) return 0;
	pthread_mutex_lock(&st->mu);
	crowd_slot *slot = NULL;
	crowd_slot *oldest = &st->crowd[0];
	for (size_t i = 0; i < HOLT_GUARD_CROWD_TABLE_CAP; i++) {
		if (strcmp(st->crowd[i].tm, tm) == 0) {
			slot = &st->crowd[i];
			break;
		}
		if (st->crowd[i].tm[0] == '\0' && !slot) {
			slot = &st->crowd[i];
		}
		if (st->crowd[i].last_sec < oldest->last_sec) {
			oldest = &st->crowd[i];
		}
	}
	if (!slot) slot = oldest;
	if (strcmp(slot->tm, tm) != 0) {
		memset(slot, 0, sizeof(*slot));
		snprintf(slot->tm, sizeof(slot->tm), "%s", tm);
	}
	slot->last_sec = now_sec;
	int seen = 0;
	for (size_t i = 0; i < slot->count; i++) {
		if (strcmp(slot->principals[i], principal) == 0) {
			seen = 1;
			break;
		}
	}
	if (!seen && slot->count < 12) {
		snprintf(slot->principals[slot->count++], 33, "%s", principal);
	}
	size_t c = slot->count;
	pthread_mutex_unlock(&st->mu);
	if (distinct_out) *distinct_out = c;
	return c > HOLT_GUARD_CROWDING_LIMIT ? 1 : 0;
}

int holt_guard_velocity_record(holt_guard_state *st, const char *ip, const char *path,
                               int64_t now_ms, double *cv_out, size_t *distinct_paths_out) {
	if (!st || !ip || !*ip) return -1;
	uint32_t ph = fnv1a_32(path ? path : "");
	pthread_mutex_lock(&st->mu);
	velocity_slot *slot = NULL;
	velocity_slot *oldest = &st->velocity[0];
	for (size_t i = 0; i < HOLT_GUARD_VEL_TABLE_CAP; i++) {
		if (strcmp(st->velocity[i].ip, ip) == 0) {
			slot = &st->velocity[i];
			break;
		}
		if (st->velocity[i].ip[0] == '\0' && !slot) {
			slot = &st->velocity[i];
		}
		if (st->velocity[i].last_ms < oldest->last_ms) {
			oldest = &st->velocity[i];
		}
	}
	if (!slot) slot = oldest;
	if (strcmp(slot->ip, ip) != 0) {
		memset(slot, 0, sizeof(*slot));
		snprintf(slot->ip, sizeof(slot->ip), "%s", ip);
	}
	slot->ts_ms[slot->head] = now_ms;
	slot->path_hashes[slot->head] = ph;
	slot->head = (slot->head + 1u) % HOLT_GUARD_VEL_RING_CAP;
	if (slot->count < HOLT_GUARD_VEL_RING_CAP) slot->count++;
	slot->last_ms = now_ms;

	// Count distinct path hashes in the ring.
	size_t distinct = 0;
	for (size_t i = 0; i < slot->count; i++) {
		int dup = 0;
		for (size_t j = 0; j < i; j++) {
			if (slot->path_hashes[j] == slot->path_hashes[i]) {
				dup = 1;
				break;
			}
		}
		if (!dup) distinct++;
	}

	// Compute coefficient of variation across ordered inter-arrival deltas.
	double cv = 0.0;
	if (slot->count >= 3) {
		size_t start = (slot->count == HOLT_GUARD_VEL_RING_CAP) ? slot->head : 0;
		size_t n_deltas = slot->count - 1;
		double sum = 0.0;
		double deltas[HOLT_GUARD_VEL_RING_CAP];
		for (size_t i = 0; i < n_deltas; i++) {
			int64_t a = slot->ts_ms[(start + i) % HOLT_GUARD_VEL_RING_CAP];
			int64_t b = slot->ts_ms[(start + i + 1) % HOLT_GUARD_VEL_RING_CAP];
			double d = (b > a) ? (double)(b - a) : 0.0;
			deltas[i] = d;
			sum += d;
		}
		double mean = sum / (double)n_deltas;
		if (mean > 0.0) {
			double var = 0.0;
			for (size_t i = 0; i < n_deltas; i++) {
				double diff = deltas[i] - mean;
				var += diff * diff;
			}
			var /= (double)n_deltas;
			cv = pure_sqrt(var) / mean;
		}
	}
	pthread_mutex_unlock(&st->mu);
	if (cv_out) *cv_out = cv;
	if (distinct_paths_out) *distinct_paths_out = distinct;
	return 0;
}

void holt_guard_stat_inc(holt_guard_state *st, int which) {
	if (!st) return;
	pthread_mutex_lock(&st->mu);
	switch (which) {
		case HOLT_GSTAT_GATE_STARTS:      st->stats.gate_starts++; break;
		case HOLT_GSTAT_GATE_PASSES:      st->stats.gate_passes++; break;
		case HOLT_GSTAT_GATE_FAILS:       st->stats.gate_fails++; break;
		case HOLT_GSTAT_DECOY_SERVES:     st->stats.decoy_serves++; break;
		case HOLT_GSTAT_DECOY_PINS:       st->stats.decoy_pins++; break;
		case HOLT_GSTAT_IP_HOLDS:         st->stats.ip_holds++; break;
		case HOLT_GSTAT_CRAWLER_CHECKS:   st->stats.crawler_checks++; break;
		case HOLT_GSTAT_CRAWLER_VERIFIED: st->stats.crawler_verified++; break;
		case HOLT_GSTAT_WISP_MINTED:      st->stats.wisp_tickets_minted++; break;
		case HOLT_GSTAT_WISP_VERIFIED:    st->stats.wisp_tickets_verified++; break;
		case HOLT_GSTAT_DETECT_CALLS:     st->stats.detect_calls++; break;
		case HOLT_GSTAT_UNBLOCKED_CALLS:  st->stats.unblocked_calls++; break;
		default: break;
	}
	pthread_mutex_unlock(&st->mu);
}

void holt_guard_stats_snapshot(holt_guard_state *st, holt_guard_stats *out) {
	memset(out, 0, sizeof(*out));
	if (!st) return;
	pthread_mutex_lock(&st->mu);
	*out = st->stats;
	pthread_mutex_unlock(&st->mu);
}

int holt_guard_stats_to_json(holt_guard_state *st, char *out, size_t out_cap) {
	holt_guard_stats s;
	holt_guard_stats_snapshot(st, &s);
	int n = snprintf(
		out, out_cap,
		"{\"gateStarts\":%llu,\"gatePasses\":%llu,\"gateFails\":%llu,"
		"\"coverServes\":%llu,\"coverPins\":%llu,\"ipHolds\":%llu,"
		"\"crawlerChecks\":%llu,\"crawlerVerified\":%llu,"
		"\"wispTicketsMinted\":%llu,\"wispTicketsVerified\":%llu,"
		"\"detectCalls\":%llu,\"unblockedCalls\":%llu}",
		(unsigned long long)s.gate_starts,
		(unsigned long long)s.gate_passes,
		(unsigned long long)s.gate_fails,
		(unsigned long long)s.decoy_serves,
		(unsigned long long)s.decoy_pins,
		(unsigned long long)s.ip_holds,
		(unsigned long long)s.crawler_checks,
		(unsigned long long)s.crawler_verified,
		(unsigned long long)s.wisp_tickets_minted,
		(unsigned long long)s.wisp_tickets_verified,
		(unsigned long long)s.detect_calls,
		(unsigned long long)s.unblocked_calls);
	return (n >= 0 && (size_t)n < out_cap) ? n : -1;
}

// ---- Profile/device correlation backed by hw_pg_pool ------------------------------------------

static void digest_to_hex(const uint8_t d[32], char hex[65]) {
	static const char HEX[] = "0123456789abcdef";
	for (int i = 0; i < 32; i++) {
		hex[i * 2] = HEX[(d[i] >> 4) & 0x0fu];
		hex[i * 2 + 1] = HEX[d[i] & 0x0fu];
	}
	hex[64] = '\0';
}

int holt_guard_profile_key(const char *secret, const char *tm, const char *gpu, char out[33]) {
	if (!out) return -1;
	const char *sec = (secret && *secret) ? secret : "holt-guard";
	char msg[512];
	int n = snprintf(msg, sizeof(msg), "prof|%s|%s", tm ? tm : "", gpu ? gpu : "");
	if (n < 0 || (size_t)n >= sizeof(msg)) return -1;
	uint8_t d[32];
	holt_hmac_sha256((const uint8_t *)sec, strlen(sec), (const uint8_t *)msg, (size_t)n, d);
	char hex[65];
	digest_to_hex(d, hex);
	memcpy(out, hex, 32);
	out[32] = '\0';
	return 0;
}

int holt_guard_device_key(const char *secret, const char *ip_net, const char *ua_fam,
                          const char *tm, char out[33]) {
	if (!out) return -1;
	const char *sec = (secret && *secret) ? secret : "holt-guard";
	char msg[512];
	int n = snprintf(msg, sizeof(msg), "dev|%s|%s|%s",
	                 ip_net ? ip_net : "", ua_fam ? ua_fam : "", tm ? tm : "");
	if (n < 0 || (size_t)n >= sizeof(msg)) return -1;
	uint8_t d[32];
	holt_hmac_sha256((const uint8_t *)sec, strlen(sec), (const uint8_t *)msg, (size_t)n, d);
	char hex[65];
	digest_to_hex(d, hex);
	memcpy(out, hex, 32);
	out[32] = '\0';
	return 0;
}

static hw_pg_pool *get_pg(holt_guard_state *st) {
	hw_pg_pool *pg = NULL;
	if (!st) return NULL;
	pthread_mutex_lock(&st->mu);
	pg = st->pg;
	pthread_mutex_unlock(&st->mu);
	if (pg && pg->ops && pg->ops->exec_params) return pg;
	return NULL;
}

int holt_guard_record_check(holt_guard_state *st, const char *user_id, const char *ip_net,
                            const char *ua_fam, const char *purpose, const char *status,
                            const char *source, const char *profile_k, const char *device_k,
                            uint32_t bot_flags, int64_t now_sec) {
	hw_pg_pool *pg = get_pg(st);
	if (!pg) return 0;
	char bf_buf[32], ts_buf[32];
	snprintf(bf_buf, sizeof(bf_buf), "%u", bot_flags);
	snprintf(ts_buf, sizeof(ts_buf), "%lld", (long long)now_sec);
	const char *params[10] = {
		user_id ? user_id : "",
		ip_net ? ip_net : "",
		ua_fam ? ua_fam : "",
		purpose ? purpose : "gate",
		status ? status : "",
		source ? source : "",
		profile_k ? profile_k : "",
		device_k ? device_k : "",
		bf_buf,
		ts_buf
	};
	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	int rc = pg->ops->exec_params(
		pg->impl,
		"INSERT INTO holt_guard_checks "
		"(user_id,ip_net,ua_fam,purpose,status,source,profile_key,device_key,bot_flags,checked_at) "
		"VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::bigint,$10::bigint)",
		10, params, &res);
	hw_pg_result_free(&res);
	return rc;
}

static int pg_rows_to_json(hw_pg_result *res, const char *const *keys, size_t key_count,
                           const char *wrapper_key, char *out, size_t out_cap) {
	size_t pos = 0;
	int n = snprintf(out, out_cap, "{\"%s\":[", wrapper_key);
	if (n < 0 || (size_t)n >= out_cap) return -1;
	pos = (size_t)n;
	for (size_t r = 0; r < res->row_count; r++) {
		n = snprintf(out + pos, out_cap - pos, "%s{", r == 0 ? "" : ",");
		if (n < 0 || (size_t)n >= out_cap - pos) return -1;
		pos += (size_t)n;
		for (size_t c = 0; c < key_count && c < res->rows[r].col_count; c++) {
			char esc[256];
			holt_json_escape(res->rows[r].cols[c] ? res->rows[r].cols[c] : "", esc, sizeof(esc));
			n = snprintf(out + pos, out_cap - pos, "%s\"%s\":\"%s\"",
			             c == 0 ? "" : ",", keys[c], esc);
			if (n < 0 || (size_t)n >= out_cap - pos) return -1;
			pos += (size_t)n;
		}
		n = snprintf(out + pos, out_cap - pos, "}");
		if (n < 0 || (size_t)n >= out_cap - pos) return -1;
		pos += (size_t)n;
	}
	n = snprintf(out + pos, out_cap - pos, "]}");
	if (n < 0 || (size_t)n >= out_cap - pos) return -1;
	pos += (size_t)n;
	return (int)pos;
}

int holt_guard_related(holt_guard_state *st, const char *profile_k, const char *device_k,
                       char *out_json, size_t out_cap) {
	if (!out_json || out_cap < 32) return -1;
	hw_pg_pool *pg = get_pg(st);
	if (!pg) {
		int n = snprintf(out_json, out_cap, "{\"related\":[]}");
		return (n >= 0 && (size_t)n < out_cap) ? n : -1;
	}
	const char *params[2] = { profile_k ? profile_k : "", device_k ? device_k : "" };
	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (pg->ops->exec_params(
			pg->impl,
			"SELECT user_id, ip_net, purpose, status, checked_at::text FROM holt_guard_checks "
			"WHERE ($1 <> '' AND profile_key = $1) OR ($2 <> '' AND device_key = $2) "
			"ORDER BY checked_at DESC LIMIT 50",
			2, params, &res) != 0) {
		hw_pg_result_free(&res);
		int n = snprintf(out_json, out_cap, "{\"related\":[]}");
		return (n >= 0 && (size_t)n < out_cap) ? n : -1;
	}
	static const char *const KEYS[5] = { "userId", "ipNet", "purpose", "status", "checkedAt" };
	int ret = pg_rows_to_json(&res, KEYS, 5, "related", out_json, out_cap);
	hw_pg_result_free(&res);
	return ret;
}

int holt_guard_same_profile(holt_guard_state *st, const char *profile_k,
                            char *out_json, size_t out_cap) {
	if (!out_json || out_cap < 32) return -1;
	hw_pg_pool *pg = get_pg(st);
	if (!pg || !profile_k || !*profile_k) {
		int n = snprintf(out_json, out_cap, "{\"accounts\":[]}");
		return (n >= 0 && (size_t)n < out_cap) ? n : -1;
	}
	const char *params[1] = { profile_k };
	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (pg->ops->exec_params(
			pg->impl,
			"SELECT user_id, MAX(checked_at)::text FROM holt_guard_checks "
			"WHERE profile_key = $1 AND user_id <> '' "
			"GROUP BY user_id ORDER BY MAX(checked_at) DESC LIMIT 50",
			1, params, &res) != 0) {
		hw_pg_result_free(&res);
		int n = snprintf(out_json, out_cap, "{\"accounts\":[]}");
		return (n >= 0 && (size_t)n < out_cap) ? n : -1;
	}
	static const char *const KEYS[2] = { "userId", "lastSeen" };
	int ret = pg_rows_to_json(&res, KEYS, 2, "accounts", out_json, out_cap);
	hw_pg_result_free(&res);
	return ret;
}

int holt_guard_for_user(holt_guard_state *st, const char *user_id,
                        char *out_json, size_t out_cap) {
	if (!out_json || out_cap < 32) return -1;
	hw_pg_pool *pg = get_pg(st);
	if (!pg || !user_id || !*user_id) {
		int n = snprintf(out_json, out_cap, "{\"checks\":[]}");
		return (n >= 0 && (size_t)n < out_cap) ? n : -1;
	}
	const char *params[1] = { user_id };
	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (pg->ops->exec_params(
			pg->impl,
			"SELECT ip_net, ua_fam, purpose, status, source, checked_at::text "
			"FROM holt_guard_checks WHERE user_id = $1 ORDER BY checked_at DESC LIMIT 50",
			1, params, &res) != 0) {
		hw_pg_result_free(&res);
		int n = snprintf(out_json, out_cap, "{\"checks\":[]}");
		return (n >= 0 && (size_t)n < out_cap) ? n : -1;
	}
	static const char *const KEYS[6] = { "ipNet", "uaFam", "purpose", "status", "source", "checkedAt" };
	int ret = pg_rows_to_json(&res, KEYS, 6, "checks", out_json, out_cap);
	hw_pg_result_free(&res);
	return ret;
}

int holt_guard_gate_sources(holt_guard_state *st, char *out_json, size_t out_cap) {
	if (!out_json || out_cap < 32) return -1;
	hw_pg_pool *pg = get_pg(st);
	if (!pg) {
		holt_guard_stats s;
		holt_guard_stats_snapshot(st, &s);
		int n = snprintf(out_json, out_cap,
		                 "{\"sources\":[],\"persistent\":false,\"gateStarts\":%llu,\"gatePasses\":%llu,\"gateFails\":%llu}",
		                 (unsigned long long)s.gate_starts,
		                 (unsigned long long)s.gate_passes,
		                 (unsigned long long)s.gate_fails);
		return (n >= 0 && (size_t)n < out_cap) ? n : -1;
	}
	hw_pg_result res;
	memset(&res, 0, sizeof(res));
	if (pg->ops->exec_params(
			pg->impl,
			"SELECT source, COUNT(*)::text, MAX(checked_at)::text "
			"FROM holt_guard_checks GROUP BY source ORDER BY COUNT(*) DESC LIMIT 100",
			0, NULL, &res) != 0) {
		hw_pg_result_free(&res);
		int n = snprintf(out_json, out_cap, "{\"sources\":[],\"persistent\":true}");
		return (n >= 0 && (size_t)n < out_cap) ? n : -1;
	}
	static const char *const KEYS[3] = { "source", "count", "lastSeen" };
	int ret = pg_rows_to_json(&res, KEYS, 3, "sources", out_json, out_cap);
	hw_pg_result_free(&res);
	return ret;
}

// ---- School-filter Chrome extension catalog (verified WAR paths, no synthetic IDs) ------------

static const holt_guard_ext_entry GUARD_EXT_CATALOG[] = {
	// Core filter and classroom extensions (misattributions fixed, verified WAR paths).
	{ "haldlgldplgnggkjaafhelgiaglafanh", "icons/enabled-light-128.png",                 "goguardian",                        "GoGuardian Student",                    0, 1 },
	{ "ifinpabiejbjobcphhaomiifjibpkjlf", "chat/assets/imgs/pendo.png",                  "linewizeFilter",                    "Linewize Filter",                       1, 1 },
	{ "iheobagjkfklnlikgihanlhcddjoihkg", "fonts/Metropolis.css",                        "securly",                           "Securly",                               1, 1 },
	{ "joflmkccibkooplaeoinecjbmdebglab", "fonts/Metropolis.css",                        "securly",                           "Securly",                               0, 1 },
	{ "kfiocjonplkilcjfgabfngiddebalkod", "fonts/Metropolis.css",                        "securly",                           "Securly",                               0, 1 },
	{ "lcgajdcbmhepemmlpemkkpgagieehmjp", "fonts/Metropolis.css",                        "securly",                           "Securly",                               0, 1 },
	{ "ckecmkbnoanpgplccmnoikfmpcdladkc", "fonts/Metropolis.css",                        "securly",                           "Securly",                               0, 1 },
	{ "hkobaiihndnbfhbkmjjfbdimfbdcppdh", "disconnected.html",                           "securlyClassroom",                  "Securly Classroom",                     0, 1 },
	{ "jfbecfmiegcjddenjhlbhlikcbfmnafd", "disconnected.html",                           "securlyClassroom",                  "Securly Classroom",                     1, 1 },
	{ "adkcpkpghahmbopkjchobieckeoaoeem", "blocked.png",                                 "lightspeedFilterAgent",             "Lightspeed Filter Agent",               1, 1 },
	{ "ehnniokiiebpinnfegpkdlcamgdcaaje", "blocked.png",                                 "lightspeedFilterAgent",             "Lightspeed Filter Agent",               0, 1 },
	{ "molgbfminhipdelmipmknlibjddljlne", "manifest.json",                               "lightspeed",                        "Lightspeed AccessScan",                 1, 1 },
	{ "njdniclgegijdcdliklgieicanpmcngj", "js/speed_test.js",                            "lightspeedDigitalInsightAgent",     "Lightspeed Digital Insight Agent",      0, 1 },
	{ "kkbmdgjggcdajckdlbngdjonpchpaiea", "assets/icon-classroom-128.png",               "lightspeedClassroom",               "Lightspeed Classroom",                  0, 1 },
	{ "jjpmjccpemllnmgiaojaocgnakpmfgjg", "licenses.html",                               "imperoBackdrop",                    "Impero Backdrop",                       1, 1 },
	{ "ddfbkhpmcdbciejenfcolaaiebnjcbfc", "background/assets/pages/default-blocked.html","linewize",                          "Linewize",                              0, 1 },
	{ "baleiojnjpgeojohhhfbichcodgljmnj", "blocked.html",                                "lanschool",                         "LanSchool",                             0, 1 },
	{ "bggfcpfjbdkhfhfmkjpbhnkhnpjjeomc", "manifest.json",                               "lanschool",                         "LanSchool Air",                         1, 1 },
	{ "ifeifkfohlobcbhmlfkenopaimbmnahb", "manifest.json",                               "lanschool",                         "LanSchool Air",                         0, 1 },
	{ "honjcnefekfnompampcpmcdadibmjhlk", "blocked.html",                                "lanschoolWebHelper",                "LanSchool Web Helper",                  0, 1 },
	{ "ghlpmldmjjhmdgmneoaibbegkjjbonbk", "images/icons/yt-denied.png",                  "blocksi",                           "Blocksi",                               0, 1 },
	{ "igbgpehnbmhgdgjbhkkpedommgmfbeao", "block_iframe.html",                           "fortiguard",                        "FortiGuard",                            0, 1 },
	{ "jgnjaoilojahgagddnkeankieagghabk", "_locales/ja/messages.json",                   "ciscoSecurity",                     "Cisco Security",                        0, 1 },
	{ "jcdhmojfecjfmbdpchihbeilohgnbdci", "blocked.html",                                "ciscoUmbrella",                     "Cisco Umbrella",                        0, 1 },
	{ "jdogphakondfdmcanpapfahkdomaicfa", "img/ckauth19x.png",                           "contentkeeper",                     "ContentKeeper",                         0, 1 },
	{ "odoanpnonilogofggaohhkdkdgbhdljp", "img/ckauth19x.png",                           "ckAuthenticatorG3",                 "ContentKeeper Authenticator G3",        0, 1 },
	{ "agimnkijcaahngcdmfeangaknmldooml", "manifest.json",                               "contentkeeper",                     "ContentKeeper Agent",                   0, 0 },
	{ "mkhjobnjhllkhekbbedlkmgcglgaeidc", "restricted.html",                             "iboss",                             "iBoss Cloud",                           0, 1 },
	{ "kmffehbidlalibfeklaefnckpidbodff", "restricted.html",                             "iboss",                             "iBoss Cloud",                           0, 1 },
	{ "hpamladjhjimikgajbgjmcopoejbpnfp", "blocked.html",                                "hapara",                            "Hapara",                                0, 1 },
	{ "kbohafcopfpigkjdimdcdgenlhkmhbnc", "blocked.html",                                "hapara",                            "Hapara",                                0, 1 },
	{ "aceopacgaepdcelohobicpffbbejnfac", "blocked.html",                                "hapara",                            "Hapara",                                0, 1 },
	{ "kmpjlilnemjciohjckjadmgmicoldglf", "blocked.html",                                "hapara",                            "Hapara Highlights",                     1, 0 },
	{ "jbddgjglgkkneonnineaohdhabjbgopi", "pages/message-page.html",                     "interclassFilteringService",        "InterCLASS Filtering Service",          0, 0 },
	{ "ecjoghccnjlodjlmkgmnbnkdcbnjgden", "resources/options.js",                        "intersafeGatewayConnectionAgent",   "Intersafe Gateway Connection Agent",    0, 0 },
	{ "pabjlbjcgldndnpjnokjakbdofjgnfia", "image/allow_icon/shield_green_128x128.png",   "loiLoWebFilters",                   "LoiLo Web Filters",                     0, 0 },
	{ "cgbbbjmgdpnifijconhamggjehlamcif", "images/gopher-buddy_128x128_color.png",       "gopherBuddy",                       "Gopher Buddy",                          0, 0 },
	{ "dbpnkcjkchadgbgihmmolkjcgjkodoaf", "block.html",                                  "prismaBrowser",                     "Prisma Browser Extension",              0, 0 },
	{ "jgfbgkjjlonelmpenhpfeeljjlcgnkpe", "images/128x128.png",                          "classlinkOneClick",                 "ClassLink OneClick",                    0, 0 },
	{ "cgigopjakkeclhggchgnhmpmhghcbnaf", "css/blocked_overlay.css",                     "imtLazarus",                        "IMTLazarus",                            0, 0 },
	{ "fgmafhdohjkdhfaacgbgclmfgkgokgmb", "block.html",                                  "mobileGuardian",                    "Mobile Guardian",                       0, 0 },
	{ "gcjpefhffmcgplgklffgbebganmhffje", "_locales/lt/messages.json",                   "netsupportSchoolStudent",           "NetSupport School Student",             0, 0 },
	{ "mpkdoimpgkhjcicmhmlmgboelebflpla", "_locales/lt/messages.json",                   "classroomdotcloudStudent",          "classroom.cloud Student",               0, 0 },
	{ "fogjeanjfbiombghnmkmmophfeccjdki", "manifest.json",                               "lockdownBrowser",                   "LockDown Browser",                      0, 0 },
	{ "apchgbgnimojffnkddiigiekiooeieno", "pages/blockPage.html",                        "borderlessClassroomStudent",        "Borderless Classroom Student",          0, 0 },
	{ "kdpgkligilplaanoablcpjahjjeghcl",  "pages/blockPage.html",                        "borderlessClassroomStudent",        "Borderless Classroom Student",          0, 0 },
	{ "djpknfecbncogekjnjppojlaipeobkmo", "assets/images/icon_128.png",                  "lockdownBrowserAPClassroomEdition", "LockDown Browser AP Classroom Edition", 0, 0 },
	{ "eoobggamkobbcpiojefejfglbfcacgca", "assets/images/icon_128.png",                  "lugusSchool",                       "Lugus School",                          0, 0 },
	{ "hacaeeoapmdgmhifjcgbblcobgnmceff", "icons/block.png",                             "noDirectIp",                        "No Direct IP",                          0, 0 },
	{ "jbldkhfglmgeihlcaeliadhipokhocnm", "manifest.json",                               "smoothwall",                        "Smoothwall",                            0, 0 },
	{ "lkffbjbdklhachngaoeelmcgijmlicph", "manifest.json",                               "sophos",                            "Sophos Chrome Security",                0, 1 },
	{ "iolbmilfmmnjgokbpioleboailbcggdo", "manifest.json",                               "symantec",                          "Norton Safe Web",                       0, 1 },
	{ "hielpjjagjimpgppnopiibaefhfpbpfn", "manifest.json",                               "symantec",                          "Symantec Browser Protection",           0, 1 },
	{ "gndmhdcefbhlchkhipcnnbkcmicncehk", "manifest.json",                               "bark",                              "Bark for Chrome",                       0, 0 },
	{ "jaoebbicndkbfbceeaillbggkacffhkn", "manifest.json",                               "deledao",                           "Deledao ActiveScan",                    0, 1 },
	{ "meflmbllfghllgbgjkhfpgbjkofkpgda", "manifest.json",                               "aristotlek12",                      "AristotleK12 Borderless",               0, 1 },
	{ "lmhndclggkgnhlnhjhfpgbjkofkpgda", "manifest.json",                               "senso",                             "Senso Cloud Monitor",                   0, 1 },
};

static const size_t GUARD_EXT_COUNT = sizeof(GUARD_EXT_CATALOG) / sizeof(GUARD_EXT_CATALOG[0]);

// Consumer extensions (real Chrome Web Store IDs from the reference list, no synthetic entries).
static const holt_guard_ext_pair CONSUMER_EXT_PAIRS[] = {
	{ "bmnlcjabgnpnenekpadlanbbkooimhnj", "manifest.json" },
	{ "aapbdbdomjkkjkaonfhkkikfgjllcleb", "popup_css_compiled.css" },
	{ "gighmmpiobklfepjocnamgkkbiglidom", "adblock-options-index.html" },
	{ "kbfnbcaeplbcioakkpcpgfkobkghlhen", "src/css/Grammarly.styles.css" },
	{ "cjpalhdlnbpafiamejdnhcphjbkeiagm", "web_accessible_resources/noop.txt" },
	{ "cfhdojbkjhnklbpkdaibdccddilifddb", "include.preload.js" },
	{ "nngceckbapebfimnlniiiahkandclblb", "notification/bar.html" },
	{ "hdokiejnpimakedhajhdlcegeplioahd", "overlay.html" },
	{ "aeblfdkhhhdcdjpifhhbdiojplfjncoa", "images/icons/app_icon-dark_bg-color-unlocked-16.png" },
	{ "eimadpbcbfnmbkopoojfekhnkhdbieeh", "ui/popup/index.html" },
	{ "fmkadmapgofadopljbjfkapdkoienihi", "build/react_devtools_backend.js" },
	{ "lmhkpmbekcpmknklioeibfkpmmfibljd", "page.bundle.js" },
	{ "nkbihfbeogaeaoehlefnkodbefgpgknn", "inpage.js" },
	{ "bfnaelmomeimhlpmgjnjophhpkkoljpa", "solana.js" },
	{ "ghbmnnjooekpmoecnnnilnnbdlolhkhi", "page_embed_script.js" },
	{ "lpcaedmchfhocbbapmcbpinfpgnhiddi", "notes.html" },
	{ "mmeijimgabbpbgpdklnllpncmdofkcpn", "html/popup.html" },
	{ "liecbddmkiiihnedobmlmillhodjkdmb", "css/content.css" },
	{ "efaidnbmnnnibpcajpcglclefindmkaj", "browser/js/frame.html" },
	{ "bhlhnicpbhignbdhedgjhgdocnmhomnp", "manifest.json" },
	{ "dbepggeogbaibhgnhhndojpepiihcmeb", "pages/hud.html" },
	{ "oldceeleldhonbafppcapldpdifcinji", "assets/images/logo.svg" },
	{ "mnjggcdmjocbbbhaepdhchncahnbgone", "icons/LogoSponsorBlocker256px.png" },
	{ "gebbhagfogifgggkldgodflihgfeippi", "icons/icon48.png" },
	{ "dhdgffkkebhmkfjojejmpbldmpobfkfo", "options.html" },
	{ "jinjaccalgkegednnccohejagnlnfdag", "options/index.html" },
	{ "clngdbkpkpeebahjckkjfobafhncgmne", "manage.html" },
	{ "hlkenndednhfkekhgcdicdfddnkalmdm", "popup.html" },
	{ "gcbommkclmclpchllfjekcdonpmejbdp", "manifest.json" },
	{ "pkehgijcmpdhfbdbbnkijodmdjhbjlgp", "skin/popup.html" },
	{ "bkdgflcldnnnapblkhphbgpggdiikppg", "public/css/popup.css" },
	{ "fhbjgbiflinjbdggehcddcbncdddomop", "manifest.json" },
	{ "apdfllckaahabafndbhieahigkjlhalf", "manifest.json" },
	{ "pjkljhegncpnkpknbcohdijeoejaedia", "manifest.json" },
	{ "blpcfgokakmgnkcojhhkbfbldkacnbeo", "manifest.json" },
	{ "felcaaldnbdncclmgdcncolpebgiejap", "manifest.json" },
	{ "aohghmighlieiainnegkcijnfilokake", "manifest.json" },
	{ "aapocclcgogkmnckokdopfmhonfmgoek", "manifest.json" },
	{ "nmmhkkegccagdldgiimedpiccmgmieda", "manifest.json" },
	{ "mhjfbmdgcfjbbpaeojofohoefgiehjai", "manifest.json" },
};

static const size_t CONSUMER_EXT_COUNT = sizeof(CONSUMER_EXT_PAIRS) / sizeof(CONSUMER_EXT_PAIRS[0]);

static const holt_guard_ext_pair TIMED_EXT_PAIRS[] = {
	{ "molgbfminhipdelmipmknlibjddljlne", "icon.png" },
	{ "ifinpabiejbjobcphhaomiifjibpkjlf", "icon.png" },
	{ "adkcpkpghahmbopkjchobieckeoaoeem", "icon.png" },
	{ "iheobagjkfklnlikgihanlhcddjoihkg", "icon.png" },
	{ "haldlgldplgnggkjaafhelgiaglafanh", "icon.png" },
	{ "jjpmjccpemllnmgiaojaocgnakpmfgjg", "icon.png" },
	{ "kmpjlilnemjciohjckjadmgmicoldglf", "icon.png" },
	{ "bggfcpfjbdkhfhfmkjpbhnkhnpjjeomc", "icon.png" },
	{ "jfbecfmiegcjddenjhlbhlikcbfmnafd", "icon.png" },
};

static const size_t TIMED_EXT_COUNT = sizeof(TIMED_EXT_PAIRS) / sizeof(TIMED_EXT_PAIRS[0]);

static pthread_once_t g_catalog_once = PTHREAD_ONCE_INIT;
static char g_catalog_version[13];
static holt_guard_ext_pair g_deep_primary[160];
static size_t g_deep_primary_count = 0;

int holt_guard_ext_hash_entries(const holt_guard_ext_entry *entries, size_t count, char out[13]) {
	if (!out) return -1;
	// Hash canonical "id:path|vendor|teacher\n" lines and take the first 12 hex chars.
	char *buf = malloc(count * 256 + 1);
	if (!buf) return -1;
	size_t pos = 0;
	for (size_t i = 0; i < count; i++) {
		int n = snprintf(buf + pos, count * 256 + 1 - pos, "%s:%s|%s|%d\n",
		                 entries[i].ext_id ? entries[i].ext_id : "",
		                 entries[i].probe_path ? entries[i].probe_path : "",
		                 entries[i].vendor_slug ? entries[i].vendor_slug : "",
		                 entries[i].is_teacher ? 1 : 0);
		if (n < 0) {
			free(buf);
			return -1;
		}
		pos += (size_t)n;
	}
	uint8_t digest[32];
	holt_sha256((const uint8_t *)buf, pos, digest);
	free(buf);
	char hex[65];
	digest_to_hex(digest, hex);
	memcpy(out, hex, 12);
	out[12] = '\0';
	return 0;
}

static void init_catalog_once(void) {
	(void)holt_guard_ext_hash_entries(GUARD_EXT_CATALOG, GUARD_EXT_COUNT, g_catalog_version);
	size_t idx = 0;
	for (size_t i = 0; i < GUARD_EXT_COUNT && idx < 160; i++) {
		snprintf(g_deep_primary[idx].id, sizeof(g_deep_primary[idx].id), "%s", GUARD_EXT_CATALOG[i].ext_id);
		snprintf(g_deep_primary[idx].path, sizeof(g_deep_primary[idx].path), "%s", GUARD_EXT_CATALOG[i].probe_path);
		idx++;
	}
	for (size_t i = 0; i < CONSUMER_EXT_COUNT && idx < 160; i++) {
		int dup = 0;
		for (size_t j = 0; j < idx; j++) {
			if (strcasecmp(g_deep_primary[j].id, CONSUMER_EXT_PAIRS[i].id) == 0) {
				dup = 1;
				break;
			}
		}
		if (!dup) {
			g_deep_primary[idx++] = CONSUMER_EXT_PAIRS[i];
		}
	}
	g_deep_primary_count = idx;
}

const char *holt_guard_ext_catalog_version(void) {
	pthread_once(&g_catalog_once, init_catalog_once);
	return g_catalog_version;
}

size_t holt_guard_ext_list_parts(int deep,
                                 const holt_guard_ext_pair **primary_out, size_t *primary_count_out,
                                 const holt_guard_ext_pair **timed_out, size_t *timed_count_out) {
	pthread_once(&g_catalog_once, init_catalog_once);
	size_t pc = deep ? g_deep_primary_count : GUARD_EXT_COUNT;
	if (primary_out) *primary_out = g_deep_primary;
	if (primary_count_out) *primary_count_out = pc;
	if (timed_out) *timed_out = TIMED_EXT_PAIRS;
	if (timed_count_out) *timed_count_out = TIMED_EXT_COUNT;
	return pc + TIMED_EXT_COUNT;
}

const holt_guard_ext_entry *holt_guard_ext_catalog(size_t *count_out) {
	if (count_out) *count_out = GUARD_EXT_COUNT;
	return GUARD_EXT_CATALOG;
}

const holt_guard_ext_entry *holt_guard_ext_lookup(const char *ext_id) {
	if (!ext_id || !*ext_id) return NULL;
	for (size_t i = 0; i < GUARD_EXT_COUNT; i++) {
		if (strcasecmp(GUARD_EXT_CATALOG[i].ext_id, ext_id) == 0) {
			return &GUARD_EXT_CATALOG[i];
		}
	}
	return NULL;
}

int holt_guard_is_teacher_ext(const char *ext_id) {
	const holt_guard_ext_entry *e = holt_guard_ext_lookup(ext_id);
	return e ? e->is_teacher : 0;
}

size_t holt_guard_map_extensions(const char *const *ext_ids, size_t ext_count,
                                 int live_only,
                                 char vendors_out[][32], size_t max_vendors,
                                 int *teacher_detected_out) {
	size_t n = 0;
	int teacher = 0;
	for (size_t i = 0; i < ext_count; i++) {
		const holt_guard_ext_entry *e = holt_guard_ext_lookup(ext_ids[i]);
		if (!e) continue;
		if (e->is_teacher) teacher = 1;
		if (live_only && !e->has_live_probe) continue;
		int dup = 0;
		for (size_t j = 0; j < n; j++) {
			if (strcmp(vendors_out[j], e->vendor_slug) == 0) {
				dup = 1;
				break;
			}
		}
		if (!dup && n < max_vendors) {
			snprintf(vendors_out[n], 32, "%s", e->vendor_slug);
			n++;
		}
	}
	if (teacher_detected_out) *teacher_detected_out = teacher;
	return n;
}

// ---- String matching, referrer, UA, and bot-flag classifiers ----------------------------------

static int strcasestr_ascii(const char *hay, const char *needle) {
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

static int extract_referer_host(const char *referer, char *host_out, size_t cap) {
	if (!referer || !*referer || !host_out || cap == 0) return -1;
	const char *p = strstr(referer, "://");
	p = p ? p + 3 : referer;
	const char *slash = strpbrk(p, "/?#");
	size_t len = slash ? (size_t)(slash - p) : strlen(p);
	const char *at = memchr(p, '@', len);
	if (at) {
		len -= (size_t)(at + 1 - p);
		p = at + 1;
	}
	const char *colon = memchr(p, ':', len);
	if (colon) len = (size_t)(colon - p);
	if (len == 0 || len >= cap) return -1;
	for (size_t i = 0; i < len; i++) {
		host_out[i] = (char)tolower((unsigned char)p[i]);
	}
	host_out[len] = '\0';
	return 0;
}

static int host_matches_domain(const char *host, const char *domain) {
	size_t hlen = strlen(host);
	size_t dlen = strlen(domain);
	if (hlen == dlen) return strcasecmp(host, domain) == 0;
	if (hlen > dlen && host[hlen - dlen - 1] == '.') {
		return strcasecmp(host + hlen - dlen, domain) == 0;
	}
	return 0;
}

static const char *FILTER_VENDOR_DOMAINS[] = {
	"securly.com", "securly.io", "goguardian.com", "lightspeedsystems.com", "lsfilter.com",
	"relay.school", "catchon.com", "lsclassroom.com", "lsrelayaccess.com", "lsaccess.me", "lsurl.me",
	"bark.us", "gaggle.net", "linewize.net", "linewize.com", "familyzone.com",
	"contentkeeper.com", "blocksi.net", "appcontext.app",
	"iboss.com", "ibosscloud.com", "ibossgov.com", "myiboss.net", "ibosstest.com",
	"hapara.com", "lanschool.com", "lenovosoftware.com", "stone-ware.com",
	"deledao.com", "aristotleinsight.com", "smoothwall.com",
	"fortiguard.com", "fortiguard.net", "fortinet.net", "brightcloud.com", "zscaler.com",
	"cisco.com", "opendns.com", "opendnstest.com", "checkumbrella.com", "internetbadguys.com", "umbrella.com",
	"paloaltonetworks.com", "classifier.talon-sec.com", "classifier-auf.talon-sec.com",
	"studentontask.com", "imperosoftware.com", "imtlazarus.com", "interclasscloud.com",
	"loilonote.app", "loilo.tv", "mobileguardian.com", "classroom.cloud", "netsupportsoftware.com",
	"analytics-events.apis.classlink.com", "beta-analytics-events.apis.classlink.com",
	"analytics-log.classlink.io", "analytics-log-beta.classlink.io",
	"site.com"
};

int holt_guard_is_filter_vendor_referer(const char *referer) {
	char host[256];
	if (extract_referer_host(referer, host, sizeof(host)) != 0) return 0;
	size_t n = sizeof(FILTER_VENDOR_DOMAINS) / sizeof(FILTER_VENDOR_DOMAINS[0]);
	for (size_t i = 0; i < n; i++) {
		if (host_matches_domain(host, FILTER_VENDOR_DOMAINS[i])) return 1;
	}
	return 0;
}

int holt_guard_is_permanent_decoy_referer(const char *referer) {
	char host[256];
	if (extract_referer_host(referer, host, sizeof(host)) != 0) return 0;
	return host_matches_domain(host, "site.com");
}

static const char *SCRAPER_UA_TOKENS[] = {
	"curl", "wget", "python-requests", "python-urllib", "aiohttp", "httpx",
	"go-http-client", "java/", "okhttp", "axios", "node-fetch", "undici",
	"got/", "libwww-perl", "scrapy", "headlesschrome", "phantomjs", "slimerjs",
	"playwright", "puppeteer", "selenium", "webdriver", "cypress", "electron/",
	"ahrefsbot", "semrushbot", "mj12bot", "dotbot", "petalbot", "bytespider",
	"gptbot", "claudebot", "ccbot", "facebookexternalhit", "twitterbot",
	"discordbot", "slackbot", "whatsapp", "telegrambot",
	"mediapartners-google", "googlebot", "bingbot", "yandexbot", "baiduspider",
	"duckduckbot"
};

int holt_guard_is_obvious_scraper_ua(const char *ua) {
	if (!ua || !*ua) return 0;
	size_t n = sizeof(SCRAPER_UA_TOKENS) / sizeof(SCRAPER_UA_TOKENS[0]);
	for (size_t i = 0; i < n; i++) {
		if (strcasestr_ascii(ua, SCRAPER_UA_TOKENS[i])) return 1;
	}
	return 0;
}

int holt_guard_ua_family(const char *ua, char *out, size_t cap) {
	if (!out || cap < 16) return -1;
	const char *s = ua ? ua : "";
	const char *browser =
		strcasestr_ascii(s, "Edg/") ? "edge" :
		strcasestr_ascii(s, "OPR/") ? "opera" :
		strcasestr_ascii(s, "Firefox/") ? "ff" :
		(strcasestr_ascii(s, "Chrome/") || strcasestr_ascii(s, "CriOS/")) ? "cr" :
		strcasestr_ascii(s, "Safari/") ? "sf" : "other";
	const char *os =
		strcasestr_ascii(s, "CrOS") ? "cros" :
		(strcasestr_ascii(s, "iPhone") || strcasestr_ascii(s, "iPad") || strcasestr_ascii(s, "iPod")) ? "ios" :
		strcasestr_ascii(s, "Android") ? "and" :
		strcasestr_ascii(s, "Windows") ? "win" :
		(strcasestr_ascii(s, "Macintosh") || strcasestr_ascii(s, "Mac OS X")) ? "mac" :
		strcasestr_ascii(s, "Linux") ? "lin" : "other";
	int n = snprintf(out, cap, "%s|%s", browser, os);
	return (n >= 0 && (size_t)n < cap) ? 0 : -1;
}

static const struct {
	uint32_t bit;
	const char *name;
	int weight;
} BOT_FLAG_TABLE[] = {
	{ HOLT_GBOT_WEBDRIVER,           "webdriver",             40 },
	{ HOLT_GBOT_HEADLESS_UA,         "headless_ua",           35 },
	{ HOLT_GBOT_AUTOMATION_GLOBALS,  "automation_globals",    35 },
	{ HOLT_GBOT_MISSING_CHROME_OBJ,  "missing_chrome_obj",    20 },
	{ HOLT_GBOT_ZERO_PLUGINS_LANGS,  "zero_plugins_or_langs", 15 },
	{ HOLT_GBOT_SOFTWARE_WEBGL,      "software_webgl",        15 },
	{ HOLT_GBOT_ZERO_VIEWPORT,       "zero_viewport",         15 },
	{ HOLT_GBOT_TAMPERED_PROTOTYPE,  "tampered_prototype",    25 },
	{ HOLT_GBOT_PERMISSIONS_ANOMALY, "permissions_anomaly",   20 },
	{ HOLT_GBOT_TIMING_ANOMALY,      "timing_anomaly",        15 },
};

int holt_guard_bot_score(uint32_t mask) {
	int score = 0;
	size_t n = sizeof(BOT_FLAG_TABLE) / sizeof(BOT_FLAG_TABLE[0]);
	for (size_t i = 0; i < n; i++) {
		if (mask & BOT_FLAG_TABLE[i].bit) score += BOT_FLAG_TABLE[i].weight;
	}
	return score > 100 ? 100 : score;
}

const char *holt_guard_risk_level(int score, int teacher_or_ref) {
	if (teacher_or_ref || score >= 70) return "critical";
	if (score >= 40) return "high";
	if (score >= 15) return "medium";
	return "low";
}

size_t holt_guard_bot_flag_names(uint32_t mask, const char **names_out, size_t cap) {
	size_t out_n = 0;
	size_t n = sizeof(BOT_FLAG_TABLE) / sizeof(BOT_FLAG_TABLE[0]);
	for (size_t i = 0; i < n && out_n < cap; i++) {
		if (mask & BOT_FLAG_TABLE[i].bit) {
			names_out[out_n++] = BOT_FLAG_TABLE[i].name;
		}
	}
	return out_n;
}

void holt_guard_evaluate_detection(const char *const *ext_ids, size_t ext_count,
                                   uint32_t bot_flags,
                                   const char *referer,
                                   const char *user_agent,
                                   const char *accept_language,
                                   const char *sec_fetch_mode,
                                   holt_guard_detect_result *out) {
	memset(out, 0, sizeof(*out));
	out->bot_flags = bot_flags;
	out->bot_score = holt_guard_bot_score(bot_flags);
	out->filter_vendor_referer = holt_guard_is_filter_vendor_referer(referer);
	out->permanent_decoy_referer = holt_guard_is_permanent_decoy_referer(referer);
	out->scraper_ua = holt_guard_is_obvious_scraper_ua(user_agent);

	// Browser navigation missing Accept-Language is a weak headless/script signal.
	if (user_agent && strcasestr_ascii(user_agent, "Mozilla/") &&
	    (!accept_language || !*accept_language) &&
	    (sec_fetch_mode && strcasecmp(sec_fetch_mode, "navigate") == 0)) {
		out->header_anomaly = 1;
		if (out->bot_score <= 85) out->bot_score += 15;
	}

	for (size_t i = 0; i < ext_count; i++) {
		const holt_guard_ext_entry *e = holt_guard_ext_lookup(ext_ids[i]);
		if (!e) continue;
		int dup_ext = 0;
		for (size_t j = 0; j < out->detected_ext_count; j++) {
			if (strcasecmp(out->detected_exts[j], e->ext_id) == 0) {
				dup_ext = 1;
				break;
			}
		}
		if (!dup_ext && out->detected_ext_count < 32) {
			snprintf(out->detected_exts[out->detected_ext_count++], 33, "%s", e->ext_id);
		}
	}

	out->vendor_count = holt_guard_map_extensions(
		ext_ids, ext_count, 0, out->vendors, 24, &out->teacher_detected);

	int hard_ref = (out->teacher_detected || out->filter_vendor_referer ||
	                out->permanent_decoy_referer || out->scraper_ua);
	out->decoy_recommended = (hard_ref || out->bot_score >= 40) ? 1 : 0;
	out->risk_level = holt_guard_risk_level(out->bot_score, hard_ref);
	out->recommended_action = out->decoy_recommended ? "cover"
	                        : (out->bot_score >= 15 ? "challenge" : "allow");
}

// ---- Verified search-crawler rDNS + fDNS check (hardened, cached, bounded timeout) ------------

static const struct {
	const char *ua_token;
	const char *name;
	const char *suffixes[2];
} CRAWLER_RULES[] = {
	{ "Googlebot",             "googlebot",  { ".googlebot.com", ".google.com" } },
	{ "Mediapartners-Google",  "googlebot",  { ".googlebot.com", ".google.com" } },
	{ "AdsBot-Google",         "googlebot",  { ".googlebot.com", ".google.com" } },
	{ "Google-InspectionTool", "googlebot",  { ".googlebot.com", ".google.com" } },
	{ "bingbot",               "bingbot",    { ".search.msn.com", NULL } },
	{ "msnbot",                "bingbot",    { ".search.msn.com", NULL } },
	{ "BingPreview",           "bingbot",    { ".search.msn.com", NULL } },
	{ "DuckDuckBot",           "duckduckgo", { ".duckduckgo.com", NULL } },
	{ "Applebot",              "applebot",   { ".applebot.apple.com", NULL } },
};

static void strip_v4_mapped(const char *raw_ip, char *out, size_t cap) {
	if (!raw_ip || !out || cap == 0) return;
	while (*raw_ip == ' ' || *raw_ip == '\t') raw_ip++;
	if (strncasecmp(raw_ip, "::ffff:", 7) == 0) raw_ip += 7;
	snprintf(out, cap, "%s", raw_ip);
	size_t len = strlen(out);
	while (len > 0 && (out[len - 1] == ' ' || out[len - 1] == '\t')) {
		out[--len] = '\0';
	}
}

int holt_guard_is_private_or_reserved_ip(const char *raw_ip) {
	if (!raw_ip || !*raw_ip) return 1;
	char ip[128];
	strip_v4_mapped(raw_ip, ip, sizeof(ip));
	struct in_addr v4;
	if (inet_pton(AF_INET, ip, &v4) == 1) {
		uint32_t a = ntohl(v4.s_addr);
		if ((a & 0xff000000u) == 0x00000000u) return 1; // 0.0.0.0/8
		if ((a & 0xff000000u) == 0x0a000000u) return 1; // 10.0.0.0/8
		if ((a & 0xffc00000u) == 0x64400000u) return 1; // 100.64.0.0/10
		if ((a & 0xff000000u) == 0x7f000000u) return 1; // 127.0.0.0/8
		if ((a & 0xffff0000u) == 0xa9fe0000u) return 1; // 169.254.0.0/16
		if ((a & 0xfff00000u) == 0xac100000u) return 1; // 172.16.0.0/12
		if ((a & 0xffff0000u) == 0xc0a80000u) return 1; // 192.168.0.0/16
		if ((a & 0xffff0000u) == 0xc6120000u) return 1; // 198.18.0.0/15
		if ((a & 0xf0000000u) == 0xe0000000u) return 1; // 224.0.0.0/4 multicast
		if ((a & 0xf0000000u) == 0xf0000000u) return 1; // 240.0.0.0/4 reserved
		return 0;
	}
	struct in6_addr v6;
	if (inet_pton(AF_INET6, ip, &v6) == 1) {
		const uint8_t *b = v6.s6_addr;
		int all_zero = 1;
		for (int i = 0; i < 16; i++) {
			if (b[i] != 0) { all_zero = 0; break; }
		}
		if (all_zero) return 1; // ::
		int loopback = 1;
		for (int i = 0; i < 15; i++) {
			if (b[i] != 0) { loopback = 0; break; }
		}
		if (loopback && b[15] == 1) return 1; // ::1
		if ((b[0] & 0xfe) == 0xfc) return 1;  // fc00::/7 ULA
		if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return 1; // fe80::/10 link-local
		if (b[0] == 0xff) return 1; // ff00::/8 multicast
		return 0;
	}
	return 1;
}

typedef struct dns_query_job {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	int done;
	int abandoned;
	int is_ptr;
	char ip[128];
	char host[256];
	int rc;
} dns_query_job;

static void *dns_query_worker(void *arg) {
	dns_query_job *job = (dns_query_job *)arg;
	if (job->is_ptr) {
		struct addrinfo hints;
		struct addrinfo *res = NULL;
		memset(&hints, 0, sizeof(hints));
		hints.ai_flags = AI_NUMERICHOST;
		if (getaddrinfo(job->ip, NULL, &hints, &res) == 0 && res) {
			int r = getnameinfo(res->ai_addr, res->ai_addrlen,
			                    job->host, (socklen_t)sizeof(job->host),
			                    NULL, 0, NI_NAMEREQD);
			freeaddrinfo(res);
			job->rc = (r == 0) ? 0 : -1;
		} else {
			job->rc = -1;
		}
	} else {
		struct addrinfo hints;
		struct addrinfo *res = NULL;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_UNSPEC;
		int matched = 0;
		if (getaddrinfo(job->host, NULL, &hints, &res) == 0 && res) {
			for (struct addrinfo *p = res; p; p = p->ai_next) {
				char buf[INET6_ADDRSTRLEN];
				void *addr = NULL;
				if (p->ai_family == AF_INET) {
					addr = &((struct sockaddr_in *)p->ai_addr)->sin_addr;
				} else if (p->ai_family == AF_INET6) {
					addr = &((struct sockaddr_in6 *)p->ai_addr)->sin6_addr;
				}
				if (addr && inet_ntop(p->ai_family, addr, buf, sizeof(buf)) != NULL) {
					char norm[128];
					strip_v4_mapped(buf, norm, sizeof(norm));
					if (strcasecmp(norm, job->ip) == 0) {
						matched = 1;
						break;
					}
				}
			}
			freeaddrinfo(res);
		}
		job->rc = matched;
	}

	pthread_mutex_lock(&job->mu);
	int ab = job->abandoned;
	job->done = 1;
	pthread_cond_signal(&job->cv);
	pthread_mutex_unlock(&job->mu);
	if (ab) {
		pthread_cond_destroy(&job->cv);
		pthread_mutex_destroy(&job->mu);
		free(job);
	}
	return NULL;
}

static int run_dns_job_timed(dns_query_job *job, long timeout_ms) {
	pthread_t tid;
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if (pthread_create(&tid, &attr, dns_query_worker, job) != 0) {
		pthread_attr_destroy(&attr);
		return -1;
	}
	pthread_attr_destroy(&attr);

	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += timeout_ms / 1000;
	ts.tv_nsec += (timeout_ms % 1000) * 1000000L;
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000L;
	}

	pthread_mutex_lock(&job->mu);
	while (!job->done) {
		int w = pthread_cond_timedwait(&job->cv, &job->mu, &ts);
		if (w != 0 && !job->done) {
			job->abandoned = 1;
			pthread_mutex_unlock(&job->mu);
			return -1;
		}
	}
	int rc = job->rc;
	pthread_mutex_unlock(&job->mu);
	return rc;
}

static int default_ptr_lookup(void *ud, const char *ip, char *host_out, size_t host_cap) {
	(void)ud;
	dns_query_job *job = calloc(1, sizeof(*job));
	if (!job) return -1;
	pthread_mutex_init(&job->mu, NULL);
	pthread_cond_init(&job->cv, NULL);
	job->is_ptr = 1;
	snprintf(job->ip, sizeof(job->ip), "%s", ip);
	int rc = run_dns_job_timed(job, 1500);
	if (rc == 0) {
		snprintf(host_out, host_cap, "%s", job->host);
	}
	if (!job->abandoned) {
		pthread_cond_destroy(&job->cv);
		pthread_mutex_destroy(&job->mu);
		free(job);
	}
	return rc;
}

static int default_fwd_match(void *ud, const char *hostname, const char *expected_ip) {
	(void)ud;
	dns_query_job *job = calloc(1, sizeof(*job));
	if (!job) return 0;
	pthread_mutex_init(&job->mu, NULL);
	pthread_cond_init(&job->cv, NULL);
	job->is_ptr = 0;
	snprintf(job->host, sizeof(job->host), "%s", hostname);
	snprintf(job->ip, sizeof(job->ip), "%s", expected_ip);
	int rc = run_dns_job_timed(job, 1500);
	if (!job->abandoned) {
		pthread_cond_destroy(&job->cv);
		pthread_mutex_destroy(&job->mu);
		free(job);
	}
	return rc == 1 ? 1 : 0;
}

static int host_ends_with_ci(const char *host, const char *suffix) {
	if (!host || !suffix) return 0;
	size_t hlen = strlen(host);
	size_t slen = strlen(suffix);
	if (hlen < slen) return 0;
	return strcasecmp(host + hlen - slen, suffix) == 0;
}

void holt_guard_verify_crawler_cached(holt_guard_state *st, const char *ua, const char *ip,
                                      const holt_guard_dns_ops *dns_ops, int64_t now_sec,
                                      holt_guard_crawler_result *out) {
	memset(out, 0, sizeof(*out));
	if (!ua || !*ua || !ip || !*ip) {
		snprintf(out->reason, sizeof(out->reason), "missing_input");
		return;
	}
	int rule_idx = -1;
	size_t rn = sizeof(CRAWLER_RULES) / sizeof(CRAWLER_RULES[0]);
	for (size_t i = 0; i < rn; i++) {
		if (strcasestr_ascii(ua, CRAWLER_RULES[i].ua_token)) {
			rule_idx = (int)i;
			break;
		}
	}
	if (rule_idx < 0) {
		snprintf(out->reason, sizeof(out->reason), "not_crawler_ua");
		return;
	}
	out->matched_ua = 1;
	snprintf(out->crawler_name, sizeof(out->crawler_name), "%s", CRAWLER_RULES[rule_idx].name);

	char norm_ip[128];
	strip_v4_mapped(ip, norm_ip, sizeof(norm_ip));
	if (holt_guard_is_private_or_reserved_ip(norm_ip)) {
		snprintf(out->reason, sizeof(out->reason), "reserved_ip");
		return;
	}

	char ckey[320];
	snprintf(ckey, sizeof(ckey), "%s|%s", out->crawler_name, norm_ip);
	if (st && now_sec > 0) {
		pthread_mutex_lock(&st->mu);
		for (size_t i = 0; i < HOLT_GUARD_CRAWLER_CACHE_CAP; i++) {
			if (st->crawler_cache[i].exp_sec > now_sec &&
			    strcmp(st->crawler_cache[i].key, ckey) == 0) {
				*out = st->crawler_cache[i].result;
				pthread_mutex_unlock(&st->mu);
				return;
			}
		}
		pthread_mutex_unlock(&st->mu);
	}

	int (*ptr_fn)(void *, const char *, char *, size_t) =
		(dns_ops && dns_ops->ptr_lookup) ? dns_ops->ptr_lookup : default_ptr_lookup;
	int (*fwd_fn)(void *, const char *, const char *) =
		(dns_ops && dns_ops->fwd_match) ? dns_ops->fwd_match : default_fwd_match;
	void *ud = dns_ops ? dns_ops->ud : NULL;

	if (ptr_fn(ud, norm_ip, out->ptr_host, sizeof(out->ptr_host)) != 0 || !out->ptr_host[0]) {
		snprintf(out->reason, sizeof(out->reason), "ptr_failed");
		goto cache_store;
	}
	// Strip trailing DNS root dot before suffix matching and forward confirmation.
	size_t plen = strlen(out->ptr_host);
	while (plen > 0 && out->ptr_host[plen - 1] == '.') {
		out->ptr_host[--plen] = '\0';
	}

	int suffix_ok = 0;
	for (int j = 0; j < 2; j++) {
		const char *suf = CRAWLER_RULES[rule_idx].suffixes[j];
		if (suf && host_ends_with_ci(out->ptr_host, suf)) {
			suffix_ok = 1;
			break;
		}
	}
	if (!suffix_ok) {
		snprintf(out->reason, sizeof(out->reason), "ptr_suffix_mismatch");
		goto cache_store;
	}
	if (!fwd_fn(ud, out->ptr_host, norm_ip)) {
		snprintf(out->reason, sizeof(out->reason), "fwd_mismatch");
		goto cache_store;
	}
	out->verified = 1;
	snprintf(out->reason, sizeof(out->reason), "verified");

cache_store:
	if (st && now_sec > 0) {
		int64_t ttl = out->verified ? HOLT_GUARD_CRAWLER_POS_TTL_SEC : HOLT_GUARD_CRAWLER_NEG_TTL_SEC;
		pthread_mutex_lock(&st->mu);
		crawler_cache_slot *slot = NULL;
		crawler_cache_slot *oldest = &st->crawler_cache[0];
		for (size_t i = 0; i < HOLT_GUARD_CRAWLER_CACHE_CAP; i++) {
			if (strcmp(st->crawler_cache[i].key, ckey) == 0) {
				slot = &st->crawler_cache[i];
				break;
			}
			if (st->crawler_cache[i].key[0] == '\0' && !slot) {
				slot = &st->crawler_cache[i];
			}
			if (st->crawler_cache[i].exp_sec < oldest->exp_sec) {
				oldest = &st->crawler_cache[i];
			}
		}
		if (!slot) slot = oldest;
		snprintf(slot->key, sizeof(slot->key), "%s", ckey);
		slot->exp_sec = now_sec + ttl;
		slot->result = *out;
		pthread_mutex_unlock(&st->mu);
	}
}

void holt_guard_verify_crawler(const char *ua, const char *ip,
                               const holt_guard_dns_ops *dns_ops,
                               holt_guard_crawler_result *out) {
	holt_guard_verify_crawler_cached(NULL, ua, ip, dns_ops, 0, out);
}

// ---- Deterministic JS execution proof-of-work -------------------------------------------------

int holt_guard_compute_proof(const char *nonce, const char *salt, uint32_t rounds,
                             const char *tm, uint32_t bot_mask, const char *build_salt,
                             char out_hex[33]) {
	if (!nonce || !salt || !tm || !out_hex) return -1;
	if (rounds < 1u) rounds = 1u;
	if (rounds > 20000u) rounds = 20000u;
	const char *bs = (build_salt && *build_salt) ? build_salt : "hg-proof-v2-active";
	char seed[512];
	int sn = snprintf(seed, sizeof(seed), "%s|%s|%s|%s|%u", bs, nonce, salt, tm, bot_mask);
	if (sn < 0 || (size_t)sn >= sizeof(seed)) return -1;
	uint8_t digest[32];
	holt_sha256((const uint8_t *)seed, (size_t)sn, digest);
	char acc[65];
	digest_to_hex(digest, acc);
	for (uint32_t i = 0; i < rounds; i++) {
		char step[256];
		int ln = snprintf(step, sizeof(step), "%s:%u:%s", acc, i, salt);
		if (ln < 0 || (size_t)ln >= sizeof(step)) return -1;
		holt_sha256((const uint8_t *)step, (size_t)ln, digest);
		digest_to_hex(digest, acc);
	}
	memcpy(out_hex, acc, 32);
	out_hex[32] = '\0';
	return 0;
}

// ---- Masked Protobuf wire codec (domains 1 to 8) ----------------------------------------------

static inline uint32_t rotl32(uint32_t v, unsigned n) {
	return (v << n) | (v >> (32u - n));
}

static inline uint32_t load_le32(const uint8_t *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wire_init(const uint8_t salt[16], uint32_t domain, int legacy, uint32_t st[5]) {
	const uint32_t *K = legacy ? LEGACY_WIRE_KEY : ACTIVE_WIRE_KEY;
	uint32_t s0 = K[0] ^ load_le32(salt + 0) ^ (domain * 0x9e3779b1u);
	uint32_t s1 = K[1] ^ load_le32(salt + 4) ^ K[4];
	uint32_t s2 = K[2] ^ load_le32(salt + 8) ^ K[5];
	uint32_t s3 = K[3] ^ load_le32(salt + 12) ^ K[6];
	uint32_t w = K[7] ^ ((domain + 23u) * 0x85ebca6bu);
	for (int i = 0; i < 20; i++) {
		s0 += s1;
		s3 = rotl32(s3 ^ s0, 16);
		s2 += s3;
		s1 = rotl32(s1 ^ s2, 12);
		s0 += s1 + w;
		s3 = rotl32(s3 ^ s0, 8);
		s2 += s3;
		s1 = rotl32(s1 ^ s2, 7);
		w += 0x9e3779b9u;
	}
	if ((s0 | s1 | s2 | s3) == 0u) s0 = 0x6d2b79f5u;
	st[0] = s0; st[1] = s1; st[2] = s2; st[3] = s3; st[4] = w;
}

void holt_guard_wire_mask(const uint8_t *in, uint8_t *out, size_t len,
                          const uint8_t salt[16], uint32_t domain, int legacy) {
	uint32_t st[5];
	wire_init(salt, domain, legacy, st);
	uint32_t s0 = st[0], s1 = st[1], s2 = st[2], s3 = st[3], w = st[4];
	for (size_t i = 0; i < len; i += 4) {
		w += 0x9e3779b9u;
		uint32_t ks = (rotl32(s1 * 5u, 7) * 9u) ^ w;
		uint32_t t = s1 << 9;
		s2 ^= s0;
		s3 ^= s1;
		s1 ^= s2;
		s0 ^= s3;
		s2 ^= t;
		s3 = rotl32(s3, 11);
		out[i] = (uint8_t)(in[i] ^ (ks & 0xffu));
		if (i + 1 < len) out[i + 1] = (uint8_t)(in[i + 1] ^ ((ks >> 8) & 0xffu));
		if (i + 2 < len) out[i + 2] = (uint8_t)(in[i + 2] ^ ((ks >> 16) & 0xffu));
		if (i + 3 < len) out[i + 3] = (uint8_t)(in[i + 3] ^ ((ks >> 24) & 0xffu));
	}
}

uint32_t holt_guard_wire_tag32(const uint8_t *plain, size_t len,
                               const uint8_t salt[16], uint32_t domain, int legacy) {
	uint32_t st[5];
	wire_init(salt, domain ^ 0x5au, legacy, st);
	uint32_t h = st[0] ^ ((uint32_t)len * 0x85ebca6bu);
	for (size_t i = 0; i < len; i++) {
		h = (h ^ plain[i]) * 0x01000193u;
	}
	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	return h ^ st[1] ^ st[2] ^ st[3];
}

static int pb_put_varint(uint8_t *buf, size_t cap, size_t *pos, uint64_t v) {
	while (v >= 0x80u) {
		if (*pos >= cap) return -1;
		buf[(*pos)++] = (uint8_t)((v & 0x7fu) | 0x80u);
		v >>= 7;
	}
	if (*pos >= cap) return -1;
	buf[(*pos)++] = (uint8_t)(v & 0x7fu);
	return 0;
}

static int pb_put_uint(uint8_t *buf, size_t cap, size_t *pos, uint32_t field, uint64_t v) {
	if (pb_put_varint(buf, cap, pos, ((uint64_t)field << 3) | 0u) != 0) return -1;
	return pb_put_varint(buf, cap, pos, v);
}

static int pb_put_bytes(uint8_t *buf, size_t cap, size_t *pos, uint32_t field,
                        const uint8_t *data, size_t len) {
	if (pb_put_varint(buf, cap, pos, ((uint64_t)field << 3) | 2u) != 0) return -1;
	if (pb_put_varint(buf, cap, pos, (uint64_t)len) != 0) return -1;
	if (*pos + len > cap) return -1;
	if (len > 0) memcpy(buf + *pos, data, len);
	*pos += len;
	return 0;
}

static int pb_put_str_bounded(uint8_t *buf, size_t cap, size_t *pos, uint32_t field,
                              const char *s, size_t max_len) {
	if (!s || max_len == 0 || !*s) return 0;
	size_t n = strnlen(s, max_len);
	if (n == 0) return 0;
	return pb_put_bytes(buf, cap, pos, field, (const uint8_t *)s, n);
}

static int pb_put_str(uint8_t *buf, size_t cap, size_t *pos, uint32_t field, const char *s) {
	if (!s || !*s) return 0;
	return pb_put_bytes(buf, cap, pos, field, (const uint8_t *)s, strlen(s));
}

static int pb_get_varint(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out) {
	uint64_t r = 0;
	unsigned shift = 0;
	for (int i = 0; i < 10; i++) {
		if (*pos >= len) return -1;
		uint8_t x = buf[(*pos)++];
		r |= (uint64_t)(x & 0x7fu) << shift;
		if ((x & 0x80u) == 0u) {
			*out = r;
			return 0;
		}
		shift += 7u;
	}
	return -1;
}

static int pb_skip_field(const uint8_t *buf, size_t len, size_t *pos, uint64_t wire_type) {
	if (wire_type == 0) {
		uint64_t dummy = 0;
		return pb_get_varint(buf, len, pos, &dummy);
	}
	if (wire_type == 1) {
		if (*pos + 8 > len) return -1;
		*pos += 8;
		return 0;
	}
	if (wire_type == 2) {
		uint64_t l = 0;
		if (pb_get_varint(buf, len, pos, &l) != 0 || *pos + l > len) return -1;
		*pos += (size_t)l;
		return 0;
	}
	if (wire_type == 5) {
		if (*pos + 4 > len) return -1;
		*pos += 4;
		return 0;
	}
	return -1;
}

static int wire_fill_pad(size_t min_pad, size_t max_pad, uint8_t salt_out[16],
                         uint8_t *pad_out, size_t pad_cap, size_t *pad_len_out) {
	if (holt_rand_bytes(salt_out, 16) != 0) return -1;
	uint8_t rbyte = 0;
	if (holt_rand_bytes(&rbyte, 1) != 0) return -1;
	if (max_pad < min_pad) max_pad = min_pad;
	size_t span = max_pad - min_pad + 1u;
	size_t plen = min_pad + ((size_t)rbyte % span);
	if (plen > pad_cap) plen = pad_cap;
	if (plen > 0 && holt_rand_bytes(pad_out, plen) != 0) return -1;
	*pad_len_out = plen;
	return 0;
}

int holt_guard_wire_wrap(const uint8_t *plain, size_t plain_len,
                         uint32_t domain, int legacy,
                         const uint8_t salt[16], const uint8_t *pad, size_t pad_len,
                         uint64_t ts_ms,
                         uint8_t *out, size_t out_cap) {
	uint8_t *blob = NULL;
	if (plain_len > 0) {
		blob = malloc(plain_len);
		if (!blob) return -1;
		holt_guard_wire_mask(plain, blob, plain_len, salt, domain, legacy);
	}
	uint32_t seq = holt_guard_wire_tag32(plain, plain_len, salt, domain, legacy);
	size_t pos = 0;
	int ok = 0;
	if (pb_put_uint(out, out_cap, &pos, 1u, HOLT_GUARD_WIRE_VER) == 0 &&
	    pb_put_bytes(out, out_cap, &pos, 2u, salt, 16) == 0 &&
	    pb_put_bytes(out, out_cap, &pos, 3u, blob, plain_len) == 0 &&
	    pb_put_uint(out, out_cap, &pos, 4u, ts_ms) == 0 &&
	    pb_put_uint(out, out_cap, &pos, 5u, (uint64_t)seq) == 0 &&
	    pb_put_bytes(out, out_cap, &pos, 6u, pad, pad_len) == 0) {
		ok = 1;
	}
	free(blob);
	return ok ? (int)pos : -1;
}

int holt_guard_wire_unwrap(const uint8_t *raw, size_t raw_len,
                           uint32_t domain, int legacy,
                           uint8_t *plain_out, size_t plain_cap) {
	size_t pos = 0;
	uint64_t ver = 0;
	const uint8_t *salt = NULL;
	size_t salt_len = 0;
	const uint8_t *blob = NULL;
	size_t blob_len = 0;
	int have_seq = 0;
	uint32_t seq = 0;

	while (pos < raw_len) {
		uint64_t tag = 0;
		if (pb_get_varint(raw, raw_len, &pos, &tag) != 0) return -1;
		uint64_t f = tag >> 3;
		uint64_t w = tag & 7u;
		if (f == 1 && w == 0) {
			if (pb_get_varint(raw, raw_len, &pos, &ver) != 0) return -1;
		} else if (f == 2 && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(raw, raw_len, &pos, &l) != 0 || pos + l > raw_len) return -1;
			salt = raw + pos;
			salt_len = (size_t)l;
			pos += (size_t)l;
		} else if (f == 3 && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(raw, raw_len, &pos, &l) != 0 || pos + l > raw_len) return -1;
			blob = raw + pos;
			blob_len = (size_t)l;
			pos += (size_t)l;
		} else if (f == 5 && w == 0) {
			uint64_t sv = 0;
			if (pb_get_varint(raw, raw_len, &pos, &sv) != 0) return -1;
			seq = (uint32_t)(sv & 0xffffffffu);
			have_seq = 1;
		} else {
			if (pb_skip_field(raw, raw_len, &pos, w) != 0) return -1;
		}
	}

	if (ver != HOLT_GUARD_WIRE_VER || !salt || salt_len != 16 || !blob || !have_seq) return -1;
	if (blob_len > plain_cap) return -1;
	if (blob_len > 0) holt_guard_wire_mask(blob, plain_out, blob_len, salt, domain, legacy);
	if (holt_guard_wire_tag32(plain_out, blob_len, salt, domain, legacy) != seq) return -1;
	return (int)blob_len;
}

int holt_guard_wire_decode_auto(const uint8_t *raw, size_t raw_len,
                                uint32_t domain,
                                uint8_t *plain_out, size_t plain_cap,
                                int *legacy_out) {
	if (domain == HOLT_GUARD_DOM_WISP_REQ || domain == HOLT_GUARD_DOM_WISP_RES) {
		int n = holt_guard_wire_unwrap(raw, raw_len, domain, 1, plain_out, plain_cap);
		if (n >= 0 && legacy_out) *legacy_out = 1;
		return n;
	}
	int n = holt_guard_wire_unwrap(raw, raw_len, domain, 0, plain_out, plain_cap);
	if (n >= 0) {
		if (legacy_out) *legacy_out = 0;
		return n;
	}
	n = holt_guard_wire_unwrap(raw, raw_len, domain, 1, plain_out, plain_cap);
	if (n >= 0 && legacy_out) *legacy_out = 1;
	return n;
}

int holt_guard_wire_encode_json(const char *json, uint32_t domain, int legacy,
                                size_t min_pad, size_t max_pad, uint64_t ts_ms,
                                uint8_t *out, size_t out_cap) {
	if (!json || !out) return -1;
	size_t jlen = strlen(json);
	uint8_t *plain = malloc(jlen + 16);
	if (!plain) return -1;
	size_t ppos = 0;
	if (pb_put_bytes(plain, jlen + 16, &ppos, 1u, (const uint8_t *)json, jlen) != 0) {
		free(plain);
		return -1;
	}
	uint8_t salt[16];
	uint8_t pad[256];
	size_t pad_len = 0;
	if (wire_fill_pad(min_pad, max_pad, salt, pad, sizeof(pad), &pad_len) != 0) {
		free(plain);
		return -1;
	}
	int n = holt_guard_wire_wrap(plain, ppos, domain, legacy, salt, pad, pad_len, ts_ms, out, out_cap);
	free(plain);
	return n;
}

int holt_guard_wire_decode_json(const uint8_t *raw, size_t raw_len, uint32_t domain,
                                char *json_out, size_t json_cap, int *legacy_out) {
	if (!raw || !json_out || json_cap == 0) return -1;
	uint8_t *plain = malloc(raw_len + 1);
	if (!plain) return -1;
	int plen = holt_guard_wire_decode_auto(raw, raw_len, domain, plain, raw_len, legacy_out);
	if (plen < 0) {
		free(plain);
		return -1;
	}
	size_t pos = 0;
	int found = -1;
	while (pos < (size_t)plen) {
		uint64_t tag = 0;
		if (pb_get_varint(plain, (size_t)plen, &pos, &tag) != 0) break;
		uint64_t f = tag >> 3;
		uint64_t w = tag & 7u;
		if (f == 1 && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(plain, (size_t)plen, &pos, &l) != 0 || pos + l > (size_t)plen) break;
			if (l >= json_cap) break;
			if (l > 0) memcpy(json_out, plain + pos, (size_t)l);
			json_out[l] = '\0';
			found = (int)l;
			break;
		}
		if (pb_skip_field(plain, (size_t)plen, &pos, w) != 0) break;
	}
	free(plain);
	return found;
}

int holt_guard_wire_encode_ext_list(const holt_guard_ext_pair *primary, size_t primary_count,
                                    const holt_guard_ext_pair *timed, size_t timed_count,
                                    int deep, int legacy, uint64_t ts_ms,
                                    uint8_t *out, size_t out_cap) {
	if (!out) return -1;
	if ((primary_count > 0 && !primary) || (timed_count > 0 && !timed)) return -1;
	size_t cap = (primary_count + timed_count) * 192 + 64;
	uint8_t *plain = malloc(cap);
	if (!plain) return -1;
	size_t ppos = 0;
	for (size_t i = 0; i < primary_count; i++) {
		uint8_t entry[192];
		size_t epos = 0;
		if (pb_put_str_bounded(entry, sizeof(entry), &epos, 1u, primary[i].id, sizeof(primary[i].id)) != 0 ||
		    pb_put_str_bounded(entry, sizeof(entry), &epos, 2u, primary[i].path, sizeof(primary[i].path)) != 0 ||
		    pb_put_bytes(plain, cap, &ppos, 1u, entry, epos) != 0) {
			free(plain);
			return -1;
		}
	}
	for (size_t i = 0; i < timed_count; i++) {
		uint8_t entry[192];
		size_t epos = 0;
		if (pb_put_str_bounded(entry, sizeof(entry), &epos, 1u, timed[i].id, sizeof(timed[i].id)) != 0 ||
		    pb_put_str_bounded(entry, sizeof(entry), &epos, 2u, timed[i].path, sizeof(timed[i].path)) != 0 ||
		    pb_put_bytes(plain, cap, &ppos, 2u, entry, epos) != 0) {
			free(plain);
			return -1;
		}
	}
	uint8_t salt[16];
	uint8_t pad[128];
	size_t pad_len = 0;
	if (wire_fill_pad(32, 96, salt, pad, sizeof(pad), &pad_len) != 0) {
		free(plain);
		return -1;
	}
	uint32_t dom = deep ? HOLT_GUARD_DOM_EXT_DEEP : HOLT_GUARD_DOM_EXT_CORE;
	int n = holt_guard_wire_wrap(plain, ppos, dom, legacy, salt, pad, pad_len, ts_ms, out, out_cap);
	free(plain);
	return n;
}

static int decode_ext_pair(const uint8_t *buf, size_t len, holt_guard_ext_pair *out) {
	memset(out, 0, sizeof(*out));
	size_t pos = 0;
	while (pos < len) {
		uint64_t tag = 0;
		if (pb_get_varint(buf, len, &pos, &tag) != 0) return -1;
		uint64_t f = tag >> 3;
		uint64_t w = tag & 7u;
		if ((f == 1 || f == 2) && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(buf, len, &pos, &l) != 0 || pos + l > len) return -1;
			if (f == 1) {
				size_t cp = (size_t)l < sizeof(out->id) - 1 ? (size_t)l : sizeof(out->id) - 1;
				memcpy(out->id, buf + pos, cp);
				out->id[cp] = '\0';
			} else {
				size_t cp = (size_t)l < sizeof(out->path) - 1 ? (size_t)l : sizeof(out->path) - 1;
				memcpy(out->path, buf + pos, cp);
				out->path[cp] = '\0';
			}
			pos += (size_t)l;
		} else {
			if (pb_skip_field(buf, len, &pos, w) != 0) return -1;
		}
	}
	return out->id[0] ? 0 : -1;
}

int holt_guard_wire_decode_ext_list(const uint8_t *raw, size_t raw_len, int deep, int legacy,
                                    holt_guard_ext_pair *primary_out, size_t max_primary,
                                    size_t *primary_count_out,
                                    holt_guard_ext_pair *timed_out, size_t max_timed,
                                    size_t *timed_count_out) {
	uint8_t *plain = malloc(raw_len + 1);
	if (!plain) return -1;
	uint32_t dom = deep ? HOLT_GUARD_DOM_EXT_DEEP : HOLT_GUARD_DOM_EXT_CORE;
	int plen = holt_guard_wire_unwrap(raw, raw_len, dom, legacy, plain, raw_len);
	if (plen < 0) {
		free(plain);
		return -1;
	}
	size_t pc = 0, tc = 0, pos = 0;
	while (pos < (size_t)plen) {
		uint64_t tag = 0;
		if (pb_get_varint(plain, (size_t)plen, &pos, &tag) != 0) {
			free(plain);
			return -1;
		}
		uint64_t f = tag >> 3;
		uint64_t w = tag & 7u;
		if ((f == 1 || f == 2) && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(plain, (size_t)plen, &pos, &l) != 0 || pos + l > (size_t)plen) {
				free(plain);
				return -1;
			}
			holt_guard_ext_pair pair;
			if (decode_ext_pair(plain + pos, (size_t)l, &pair) == 0) {
				if (f == 1 && primary_out && pc < max_primary) primary_out[pc++] = pair;
				else if (f == 2 && timed_out && tc < max_timed) timed_out[tc++] = pair;
			}
			pos += (size_t)l;
		} else {
			if (pb_skip_field(plain, (size_t)plen, &pos, w) != 0) {
				free(plain);
				return -1;
			}
		}
	}
	free(plain);
	if (primary_count_out) *primary_count_out = pc;
	if (timed_count_out) *timed_count_out = tc;
	return 0;
}

int holt_guard_wire_encode_wisp_req(const char *pass, const char *d, uint64_t ts_ms,
                                    uint8_t *out, size_t out_cap) {
	if (!out) return -1;
	uint8_t plain[4096];
	size_t ppos = 0;
	if (pb_put_str(plain, sizeof(plain), &ppos, 1u, pass) != 0 ||
	    pb_put_str(plain, sizeof(plain), &ppos, 2u, d) != 0) {
		return -1;
	}
	uint8_t salt[16];
	uint8_t pad[96];
	size_t pad_len = 0;
	if (wire_fill_pad(24, 64, salt, pad, sizeof(pad), &pad_len) != 0) return -1;
	return holt_guard_wire_wrap(plain, ppos, HOLT_GUARD_DOM_WISP_REQ, 1,
	                            salt, pad, pad_len, ts_ms, out, out_cap);
}

int holt_guard_wire_decode_wisp_req(const uint8_t *raw, size_t raw_len,
                                    char *pass_out, size_t pass_cap,
                                    char *d_out, size_t d_cap) {
	if (pass_out && pass_cap > 0) pass_out[0] = '\0';
	if (d_out && d_cap > 0) d_out[0] = '\0';
	uint8_t *plain = malloc(raw_len + 1);
	if (!plain) return -1;
	int plen = holt_guard_wire_unwrap(raw, raw_len, HOLT_GUARD_DOM_WISP_REQ, 1, plain, raw_len);
	if (plen < 0) {
		free(plain);
		return -1;
	}
	size_t pos = 0;
	while (pos < (size_t)plen) {
		uint64_t tag = 0;
		if (pb_get_varint(plain, (size_t)plen, &pos, &tag) != 0) {
			free(plain);
			return -1;
		}
		uint64_t f = tag >> 3;
		uint64_t w = tag & 7u;
		if ((f == 1 || f == 2) && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(plain, (size_t)plen, &pos, &l) != 0 || pos + l > (size_t)plen) {
				free(plain);
				return -1;
			}
			if (f == 1 && pass_out && pass_cap > 0) {
				size_t cp = (size_t)l < pass_cap - 1 ? (size_t)l : pass_cap - 1;
				memcpy(pass_out, plain + pos, cp);
				pass_out[cp] = '\0';
			} else if (f == 2 && d_out && d_cap > 0) {
				size_t cp = (size_t)l < d_cap - 1 ? (size_t)l : d_cap - 1;
				memcpy(d_out, plain + pos, cp);
				d_out[cp] = '\0';
			}
			pos += (size_t)l;
		} else {
			if (pb_skip_field(plain, (size_t)plen, &pos, w) != 0) {
				free(plain);
				return -1;
			}
		}
	}
	free(plain);
	return 0;
}

int holt_guard_wire_encode_wisp_res(int code, const char *token, uint64_t exp_ms,
                                    uint64_t ts_ms, uint8_t *out, size_t out_cap) {
	if (!out || code < 1 || code > 4) return -1;
	uint8_t plain[512];
	size_t ppos = 0;
	if (pb_put_uint(plain, sizeof(plain), &ppos, 1u, (uint64_t)code) != 0) return -1;
	if (code == 1) {
		if (pb_put_str(plain, sizeof(plain), &ppos, 2u, token) != 0 ||
		    pb_put_uint(plain, sizeof(plain), &ppos, 3u, exp_ms) != 0) {
			return -1;
		}
	}
	uint8_t salt[16];
	uint8_t pad[200];
	size_t pad_len = 0;
	size_t min_pad = (code == 1) ? 16u : 110u;
	size_t max_pad = (code == 1) ? 56u : 170u;
	if (wire_fill_pad(min_pad, max_pad, salt, pad, sizeof(pad), &pad_len) != 0) return -1;
	return holt_guard_wire_wrap(plain, ppos, HOLT_GUARD_DOM_WISP_RES, 1,
	                            salt, pad, pad_len, ts_ms, out, out_cap);
}

int holt_guard_wire_decode_wisp_res(const uint8_t *raw, size_t raw_len,
                                    int *code_out, char *token_out, size_t token_cap,
                                    uint64_t *exp_ms_out) {
	if (token_out && token_cap > 0) token_out[0] = '\0';
	if (exp_ms_out) *exp_ms_out = 0;
	uint8_t *plain = malloc(raw_len + 1);
	if (!plain) return -1;
	int plen = holt_guard_wire_unwrap(raw, raw_len, HOLT_GUARD_DOM_WISP_RES, 1, plain, raw_len);
	if (plen < 0) {
		free(plain);
		return -1;
	}
	int code = 0;
	size_t pos = 0;
	while (pos < (size_t)plen) {
		uint64_t tag = 0;
		if (pb_get_varint(plain, (size_t)plen, &pos, &tag) != 0) {
			free(plain);
			return -1;
		}
		uint64_t f = tag >> 3;
		uint64_t w = tag & 7u;
		if (f == 1 && w == 0) {
			uint64_t cv = 0;
			if (pb_get_varint(plain, (size_t)plen, &pos, &cv) != 0) {
				free(plain);
				return -1;
			}
			code = (int)cv;
		} else if (f == 2 && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(plain, (size_t)plen, &pos, &l) != 0 || pos + l > (size_t)plen) {
				free(plain);
				return -1;
			}
			if (token_out && token_cap > 0) {
				size_t cp = (size_t)l < token_cap - 1 ? (size_t)l : token_cap - 1;
				memcpy(token_out, plain + pos, cp);
				token_out[cp] = '\0';
			}
			pos += (size_t)l;
		} else if (f == 3 && w == 0) {
			uint64_t ev = 0;
			if (pb_get_varint(plain, (size_t)plen, &pos, &ev) != 0) {
				free(plain);
				return -1;
			}
			if (exp_ms_out) *exp_ms_out = ev;
		} else {
			if (pb_skip_field(plain, (size_t)plen, &pos, w) != 0) {
				free(plain);
				return -1;
			}
		}
	}
	free(plain);
	if (code < 1 || code > 4) return -1;
	if (code_out) *code_out = code;
	return 0;
}

// ---- AEAD tokens (ChaCha20-Poly1305, dot-free base64url) --------------------------------------

static void derive_domain_key(const char *secret, const char *domain, uint8_t key_out[32]) {
	holt_hmac_sha256((const uint8_t *)secret, strlen(secret),
	                 (const uint8_t *)domain, strlen(domain), key_out);
}

int holt_guard_seal_token(const char *secret, const char *domain, const char *payload_json,
                          char *out, size_t out_cap) {
	if (!secret || !*secret || !domain || !*domain || !payload_json || !out || out_cap == 0) {
		return -1;
	}
	size_t plen = strlen(payload_json);
	if (plen == 0 || plen > 2048) return -1;

	uint8_t key[32];
	derive_domain_key(secret, domain, key);
	uint8_t iv[12];
	if (holt_rand_bytes(iv, sizeof(iv)) != 0) {
		holt_secure_zero(key, sizeof(key));
		return -1;
	}
	size_t rlen = 12 + plen + 16;
	uint8_t *raw = malloc(rlen);
	if (!raw) {
		holt_secure_zero(key, sizeof(key));
		return -1;
	}
	memcpy(raw, iv, 12);
	holt_chacha20poly1305_seal(key, iv, (const uint8_t *)domain, strlen(domain),
	                           (const uint8_t *)payload_json, plen, raw + 12);
	holt_secure_zero(key, sizeof(key));
	int enc = holt_b64url_encode(raw, rlen, out, out_cap);
	free(raw);
	return enc >= 0 ? enc : -1;
}

int holt_guard_open_token(const char *secret, const char *domain, const char *token,
                          char *payload_out, size_t payload_cap) {
	if (!secret || !*secret || !domain || !*domain || !token || !*token ||
	    !payload_out || payload_cap < 2) {
		return -1;
	}
	size_t tlen = strlen(token);
	if (tlen > 4096 || strchr(token, '.') != NULL) return -1;

	size_t raw_cap = (tlen * 3) / 4 + 4;
	uint8_t *raw = malloc(raw_cap);
	if (!raw) return -1;
	int rlen = holt_b64url_decode(token, tlen, raw, raw_cap);
	if (rlen < 12 + 16 + 2) {
		free(raw);
		return -1;
	}
	size_t plen = (size_t)rlen - 12 - 16;
	if (plen >= payload_cap) {
		free(raw);
		return -1;
	}
	uint8_t key[32];
	derive_domain_key(secret, domain, key);
	int rc = holt_chacha20poly1305_open(key, raw, (const uint8_t *)domain, strlen(domain),
	                                    raw + 12, plen, (uint8_t *)payload_out);
	holt_secure_zero(key, sizeof(key));
	free(raw);
	if (rc != 0) {
		payload_out[0] = '\0';
		return -1;
	}
	payload_out[plen] = '\0';
	return (int)plen;
}

int holt_guard_verify_pass(const char *secret, const char *token,
                           const char *user_agent, int64_t now_sec,
                           enum holt_guard_purpose *purpose_out, int64_t *exp_sec_out) {
	char payload[512];
	if (holt_guard_open_token(secret, "holt-pass-v2", token, payload, sizeof(payload)) < 0) {
		return -1;
	}
	char purp_str[32] = {0};
	char ua_tok[32] = {0};
	int64_t exp_sec = 0;
	if (holt_json_get_string(payload, "purp", purp_str, sizeof(purp_str)) != 0 ||
	    holt_json_get_int64(payload, "exp", &exp_sec) != 0) {
		return -1;
	}
	enum holt_guard_purpose purp = HOLT_GPURP_GATE;
	if (holt_guard_purpose_parse(purp_str, &purp) != 0) return -1;
	if (exp_sec <= now_sec) return -1;
	if (user_agent != NULL && holt_json_get_string(payload, "ua", ua_tok, sizeof(ua_tok)) == 0) {
		char want_ua[32];
		holt_guard_ua_family(user_agent, want_ua, sizeof(want_ua));
		if (strcmp(ua_tok, want_ua) != 0) return -1;
	}
	if (purpose_out) *purpose_out = purp;
	if (exp_sec_out) *exp_sec_out = exp_sec;
	return 0;
}

// ---- AEAD _cv cookies (ChaCha20-Poly1305, holt-cv-v3) -----------------------------------------

static void ua_hash_bytes(const char *ua, const uint8_t key[32], uint8_t out8[8]) {
	char fam[32];
	char msg[48];
	uint8_t digest[32];
	if (holt_guard_ua_family(ua, fam, sizeof(fam)) != 0) {
		snprintf(fam, sizeof(fam), "other|other");
	}
	int n = snprintf(msg, sizeof(msg), "ua:%s", fam);
	holt_hmac_sha256(key, 32, (const uint8_t *)msg, (size_t)(n > 0 ? n : 0), digest);
	memcpy(out8, digest, 8);
}

int holt_guard_read_cv_cookie(const char *cookie_header, char *val_out, size_t val_cap) {
	if (!cookie_header || !*cookie_header || !val_out || val_cap == 0) return -1;
	const char *p = cookie_header;
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == ';') p++;
		if (!*p) break;
		const char *eq = strchr(p, '=');
		const char *semi = strchr(p, ';');
		if (!eq || (semi && semi < eq)) {
			if (!semi) break;
			p = semi + 1;
			continue;
		}
		size_t nlen = (size_t)(eq - p);
		while (nlen > 0 && (p[nlen - 1] == ' ' || p[nlen - 1] == '\t')) nlen--;
		if (nlen == 3 && strncmp(p, "_cv", 3) == 0) {
			const char *v = eq + 1;
			while (*v == ' ' || *v == '\t') v++;
			const char *vend = semi ? semi : (v + strlen(v));
			while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
			size_t vlen = (size_t)(vend - v);
			if (vlen == 0 || vlen >= val_cap) return -1;
			memcpy(val_out, v, vlen);
			val_out[vlen] = '\0';
			return 0;
		}
		if (!semi) break;
		p = semi + 1;
	}
	return -1;
}

int holt_guard_seal_cv_cookie(const char *secret, uint8_t kind, uint32_t exp_sec,
                              const char *user_agent, char *val_out, size_t val_cap) {
	if (!secret || !*secret || !val_out || val_cap < 88) return -1;
	uint8_t key[32];
	derive_domain_key(secret, "holt-cv-v3", key);

	uint8_t iv[12];
	uint8_t plain[HOLT_GUARD_COOKIE_PLAIN_LEN];
	if (holt_rand_bytes(iv, sizeof(iv)) != 0) {
		holt_secure_zero(key, sizeof(key));
		return -1;
	}
	plain[0] = kind;
	plain[1] = (uint8_t)(exp_sec >> 24);
	plain[2] = (uint8_t)(exp_sec >> 16);
	plain[3] = (uint8_t)(exp_sec >> 8);
	plain[4] = (uint8_t)(exp_sec);
	ua_hash_bytes(user_agent, key, plain + 5);
	if (holt_rand_bytes(plain + 13, HOLT_GUARD_COOKIE_PLAIN_LEN - 13) != 0) {
		holt_secure_zero(key, sizeof(key));
		holt_secure_zero(plain, sizeof(plain));
		return -1;
	}

	uint8_t raw[1 + 12 + HOLT_GUARD_COOKIE_PLAIN_LEN + 16];
	uint8_t aad[1] = { HOLT_GUARD_COOKIE_VERSION };
	raw[0] = HOLT_GUARD_COOKIE_VERSION;
	memcpy(raw + 1, iv, 12);
	holt_chacha20poly1305_seal(key, iv, aad, sizeof(aad),
	                           plain, sizeof(plain), raw + 13);
	holt_secure_zero(key, sizeof(key));
	holt_secure_zero(plain, sizeof(plain));
	return holt_b64url_encode(raw, sizeof(raw), val_out, val_cap) >= 0 ? 0 : -1;
}

int holt_guard_open_cv_cookie(const char *secret, const char *val,
                              const char *user_agent, int64_t now_sec,
                              uint8_t *kind_out, uint32_t *exp_sec_out) {
	if (!secret || !*secret || !val || !*val || strlen(val) > 256 || strchr(val, '.')) return -1;
	uint8_t raw[1 + 12 + HOLT_GUARD_COOKIE_PLAIN_LEN + 16];
	int rlen = holt_b64url_decode(val, strlen(val), raw, sizeof(raw));
	if (rlen != (int)sizeof(raw) || raw[0] != HOLT_GUARD_COOKIE_VERSION) return -1;

	uint8_t key[32];
	derive_domain_key(secret, "holt-cv-v3", key);
	uint8_t aad[1] = { HOLT_GUARD_COOKIE_VERSION };
	uint8_t plain[HOLT_GUARD_COOKIE_PLAIN_LEN];
	int ok = (holt_chacha20poly1305_open(key, raw + 1, aad, sizeof(aad),
	                                     raw + 13, HOLT_GUARD_COOKIE_PLAIN_LEN, plain) == 0);
	if (ok) {
		uint8_t kind = plain[0];
		uint32_t exp_sec = ((uint32_t)plain[1] << 24) | ((uint32_t)plain[2] << 16) |
		                   ((uint32_t)plain[3] << 8) | (uint32_t)plain[4];
		if (kind != HOLT_GUARD_COOKIE_KIND_PASS &&
		    kind != HOLT_GUARD_COOKIE_KIND_DTEMP &&
		    kind != HOLT_GUARD_COOKIE_KIND_DPERM) {
			ok = 0;
		} else if ((int64_t)exp_sec <= now_sec) {
			ok = 0;
		} else if (user_agent != NULL) {
			uint8_t want_ua[8];
			ua_hash_bytes(user_agent, key, want_ua);
			if (!holt_ct_equal(plain + 5, want_ua, 8)) ok = 0;
		}
		if (ok) {
			if (kind_out) *kind_out = kind;
			if (exp_sec_out) *exp_sec_out = exp_sec;
		}
	}
	holt_secure_zero(key, sizeof(key));
	holt_secure_zero(plain, sizeof(plain));
	return ok ? 0 : -1;
}

int holt_guard_inspect_cv_cookie(const char *secret, const char *val, int64_t now_sec,
                                 uint8_t *kind_out, uint32_t *exp_sec_out) {
	return holt_guard_open_cv_cookie(secret, val, NULL, now_sec, kind_out, exp_sec_out);
}

int holt_guard_format_pass_cookie(const char *secret, const char *user_agent,
                                  uint32_t hours, int64_t now_sec,
                                  char *hdr_out, size_t hdr_cap) {
	uint32_t max_age = hours > 0 ? hours * 3600u : 24u * 3600u;
	if (max_age < 60u) max_age = 60u;
	uint32_t exp_sec = (uint32_t)(now_sec + (int64_t)max_age);
	char val[128];
	if (holt_guard_seal_cv_cookie(secret, HOLT_GUARD_COOKIE_KIND_PASS, exp_sec,
	                              user_agent, val, sizeof(val)) != 0) {
		return -1;
	}
	int n = snprintf(hdr_out, hdr_cap,
	                 "_cv=%s; Path=/; Max-Age=%u; HttpOnly; Secure; SameSite=None; Partitioned",
	                 val, max_age);
	return (n >= 0 && (size_t)n < hdr_cap) ? 0 : -1;
}

int holt_guard_format_decoy_cookie(const char *secret, const char *user_agent,
                                   int permanent, int64_t now_sec,
                                   char *hdr_out, size_t hdr_cap) {
	uint32_t max_age = permanent ? HOLT_GUARD_PERM_DECOY_MAX_AGE : HOLT_GUARD_TEMP_DECOY_MAX_AGE;
	uint8_t kind = permanent ? HOLT_GUARD_COOKIE_KIND_DPERM : HOLT_GUARD_COOKIE_KIND_DTEMP;
	uint32_t exp_sec = (uint32_t)(now_sec + (int64_t)max_age);
	char val[128];
	if (holt_guard_seal_cv_cookie(secret, kind, exp_sec, user_agent, val, sizeof(val)) != 0) {
		return -1;
	}
	int n = snprintf(hdr_out, hdr_cap,
	                 "_cv=%s; Path=/; Max-Age=%u; HttpOnly; Secure; SameSite=None; Partitioned",
	                 val, max_age);
	return (n >= 0 && (size_t)n < hdr_cap) ? 0 : -1;
}

// ---- Sticky daily educational covers, gate HTML, and iframe host page -------------------------

static const holt_guard_edu_cover EDU_COVERS[4] = {
	{
		"ap-bio-cell-energetics",
		"Cellular Energetics & ATP Synthesis - Study Guide",
		"AP Biology - Unit 3",
		"Structured review notes covering enzyme catalysis, cellular respiration, oxidative phosphorylation, and photosynthetic light reactions.",
		{
			"Explain how enzymes lower activation energy and how pH, temperature, and competitive inhibitors alter reaction velocity.",
			"Trace carbon and electron flow across glycolysis, pyruvate oxidation, the citric acid cycle, and the electron transport chain.",
			"Compare chemiosmosis across mitochondrial inner membranes and chloroplast thylakoid membranes."
		},
		"1. Enzyme Kinetics and Regulation",
		"Enzymes are biological catalysts that stabilize the transition state of biochemical reactions without being consumed. Allosteric effectors bind outside the active site to shift quaternary conformation between tense (T) and relaxed (R) states, enabling feedback inhibition along multi-step metabolic pathways.",
		"2. Aerobic Respiration and Proton Gradients",
		"Complete oxidation of one glucose molecule yields NADH and FADH2 electron carriers that donate high-energy electrons to inner mitochondrial complexes I-IV. Proton pumping into the intermembrane space establishes an electrochemical proton-motive force that drives ATP synthase.",
		{ "Chemiosmosis", "Allosteric Site", "Photophosphorylation" },
		{
			"Coupling of proton diffusion down an electrochemical gradient to ATP synthesis.",
			"Regulatory binding region distinct from an enzyme's catalytic active site.",
			"Light-driven ATP generation during the thylakoid electron transport reactions."
		},
		{
			"How does an uncoupling agent that increases inner-membrane proton permeability affect oxygen consumption and ATP yield?",
			"Why does fermentation regenerate NAD+ even though it produces no additional ATP beyond glycolysis?"
		}
	},
	{
		"world-history-maritime-empires",
		"Early Modern Maritime Networks (1450-1750) - Review Notes",
		"AP World History - Unit 4",
		"Comparative overview of transoceanic trade routes, navigational innovations, mercantilist policy, and ecological exchange.",
		{
			"Analyze how cartography, lateen sails, and astronomical instruments expanded transoceanic navigation.",
			"Evaluate the economic effects of silver flows connecting Potosi, Manila, and Ming taxation.",
			"Explain demographic and agricultural consequences of the Columbian Exchange across Afro-Eurasia and the Americas."
		},
		"1. Navigational Technology and State Sponsorship",
		"Cross-cultural diffusion of the magnetic compass, astrolabe, and sternpost rudder allowed Iberian and later Dutch and English mariners to chart monsoon and trade-wind gyres systematically. Chartered joint-stock companies pooled private capital while exercising state-backed trade monopolies.",
		"2. Global Silver Circulation and Mercantilism",
		"Single-Whip tax reforms in Ming China created sustained global demand for silver bullion. Spanish galleons carried American silver across the Pacific from Acapulco to Manila in exchange for silk, porcelain, and lacquerware, binding regional economies into a single bullion market.",
		{ "Mercantilism", "Joint-Stock Company", "Columbian Exchange" },
		{
			"Economic doctrine emphasizing favorable trade balances and bullion accumulation.",
			"Chartered enterprise sharing maritime risk and profits across multiple investors.",
			"Hemispheric transfer of crops, livestock, pathogens, and populations after 1492."
		},
		{
			"Compare how Portuguese trading-post empires in the Indian Ocean differed from Spanish territorial administration in the Americas.",
			"In what ways did New World staple crops alter population trajectories in Europe and East Asia?"
		}
	},
	{
		"calculus-fundamental-theorem",
		"Riemann Sums & The Fundamental Theorem of Calculus - Notes",
		"AP Calculus AB - Unit 6",
		"Core definitions, accumulation functions, definite integral properties, and substitution techniques for single-variable calculus.",
		{
			"Approximate definite integrals using left, right, midpoint, and trapezoidal Riemann sums.",
			"Apply both parts of the Fundamental Theorem of Calculus to differentiate accumulation functions and evaluate definite integrals.",
			"Use u-substitution to transform composite integrands and update definite integration bounds."
		},
		"1. Accumulation Functions and Continuity",
		"If f is continuous on [a, b], then the accumulation function F(x) = integral from a to x of f(t) dt is continuous on [a, b] and differentiable on (a, b) with F'(x) = f(x). Combining this relation with the Chain Rule handles variable upper and lower bounds.",
		"2. Net Change and Definite Integration",
		"The definite integral of a rate of change over [a, b] equals the net change in the underlying quantity: F(b) - F(a). Distinguishing total distance traveled from net displacement requires integrating the absolute value of velocity.",
		{ "Riemann Sum", "Antiderivative", "Net Change Theorem" },
		{
			"Finite partition approximation of signed area beneath a curve on a closed interval.",
			"A function F whose derivative equals a given function f on an interval.",
			"Interpretation of a definite integral as total accumulated change of a rate."
		},
		{
			"When does a left Riemann sum overestimate the definite integral of a continuous function?",
			"Explain why changing the limits of integration during u-substitution avoids needing to back-substitute."
		}
	},
	{
		"chemistry-thermodynamics-equilibrium",
		"Chemical Equilibrium & Gibbs Free Energy - Study Packet",
		"AP Chemistry - Unit 7 & 9",
		"Reference notes on reaction quotients, Le Chatelier's principle, enthalpy-entropy balance, and thermodynamic favorability.",
		{
			"Calculate equilibrium constants Kc and Kp from balanced stoichiometric expressions.",
			"Predict shifts in equilibrium composition when concentration, pressure, or temperature changes.",
			"Relate delta G, delta H, delta S, and K to determine whether a reaction is thermodynamically favored."
		},
		"1. Equilibrium Expressions and Reaction Quotient",
		"At dynamic equilibrium, forward and reverse reaction rates are equal so reactant and product concentrations stay constant. Comparing the instantaneous reaction quotient Q against K predicts whether the system proceeds forward (Q < K) or in reverse (Q > K).",
		"2. Gibbs Free Energy and Temperature Dependence",
		"Thermodynamic favorability is governed by delta G = delta H - T * delta S. Exothermic reactions with positive entropy change remain favored at all temperatures, whereas endothermic reactions with positive entropy change become favored only above the crossover temperature T = delta H / delta S.",
		{ "Reaction Quotient", "Le Chatelier's Principle", "Gibbs Free Energy" },
		{
			"Mass-action ratio evaluated at any instant to predict direction of net reaction.",
			"Principle stating a disturbed equilibrium shifts to counteract the applied stress.",
			"State function combining enthalpy and entropy to predict spontaneous direction."
		},
		{
			"How does adding an inert gas at constant volume affect the equilibrium partial pressures of a gaseous system?",
			"Explain why a negative delta G does not necessarily imply a fast reaction rate."
		}
	}
};

const holt_guard_edu_cover *holt_guard_pick_sticky_cover(const char *host, const char *day_utc) {
	char day_buf[40];
	if (!day_utc || !*day_utc) {
		time_t now = time(NULL);
		struct tm tmv;
		gmtime_r(&now, &tmv);
		snprintf(day_buf, sizeof(day_buf), "%04d-%02d-%02d",
		         tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday);
		day_utc = day_buf;
	}
	char seed[300];
	int n = snprintf(seed, sizeof(seed), "%s|%s", (host && *host) ? host : "default", day_utc);
	uint8_t digest[32];
	holt_sha256((const uint8_t *)seed, (size_t)(n > 0 ? n : 0), digest);
	size_t idx = (size_t)digest[0] % (sizeof(EDU_COVERS) / sizeof(EDU_COVERS[0]));
	return &EDU_COVERS[idx];
}

int holt_guard_render_decoy_html(const char *host, const char *day_utc,
                                 char *out, size_t out_cap) {
	const holt_guard_edu_cover *c = holt_guard_pick_sticky_cover(host, day_utc);
	int n = snprintf(
		out, out_cap,
		"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
		"<title>%s</title>"
		"<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:780px;margin:2rem auto;padding:0 1.25rem;line-height:1.6;color:#1e293b;background:#f8fafc}"
		"header{border-bottom:2px solid #cbd5e1;padding-bottom:1rem;margin-bottom:1.5rem}"
		".tag{display:inline-block;background:#e2e8f0;color:#334155;font-size:.8rem;padding:.2rem .6rem;border-radius:4px;font-weight:600}"
		"h1{margin:.5rem 0;font-size:1.75rem}h2{margin-top:1.75rem;color:#0f172a}"
		"section,ul,dl{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:1rem 1.25rem;margin-bottom:1rem}"
		"dt{font-weight:700;color:#0f172a}dd{margin:0 0 .65rem 0;color:#475569}</style></head>"
		"<body><header><span class=\"tag\">%s</span><h1>%s</h1><p>%s</p></header>"
		"<h2>Learning Objectives</h2><ul><li>%s</li><li>%s</li><li>%s</li></ul>"
		"<section><h2>%s</h2><p>%s</p></section>"
		"<section><h2>%s</h2><p>%s</p></section>"
		"<h2>Key Vocabulary</h2><dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl>"
		"<h2>Review Questions</h2><ul><li>%s</li><li>%s</li></ul>"
		"</body></html>",
		c->title, c->subject, c->title, c->description,
		c->objectives[0], c->objectives[1], c->objectives[2],
		c->sec1_heading, c->sec1_body,
		c->sec2_heading, c->sec2_body,
		c->vocab_term[0], c->vocab_def[0],
		c->vocab_term[1], c->vocab_def[1],
		c->vocab_term[2], c->vocab_def[2],
		c->questions[0], c->questions[1]);
	return (n >= 0 && (size_t)n < out_cap) ? n : -1;
}

int holt_guard_render_gate_html(const char *host, const char *day_utc,
                                const char *mount_prefix,
                                char *out, size_t out_cap) {
	const holt_guard_edu_cover *c = holt_guard_pick_sticky_cover(host, day_utc);
	const char *mp = (mount_prefix && *mount_prefix) ? mount_prefix : "/_holt/api/t";
	int n = snprintf(
		out, out_cap,
		"<!doctype html><html lang=\"en\" data-hg-g=\"1\"><head><meta charset=\"utf-8\">"
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
		"<title>%s</title>"
		"<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:720px;margin:3rem auto;padding:0 1.25rem;color:#1e293b;background:#f8fafc}"
		".card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:1.5rem}"
		"p{color:#475569;line-height:1.6}</style></head>"
		"<body><div class=\"card\" id=\"hg-root\"><h1>%s</h1><p>%s</p>"
		"<p id=\"hg-status\">Checking browser...</p></div>"
		"<script src=\"%s/rt.js\"></script></body></html>",
		c->title, c->title, c->description, mp);
	return (n >= 0 && (size_t)n < out_cap) ? n : -1;
}

int holt_guard_render_iframe_html(const char *mount_prefix, char *out, size_t out_cap) {
	const char *mp = (mount_prefix && *mount_prefix) ? mount_prefix : "/_holt/api/t";
	int n = snprintf(
		out, out_cap,
		"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
		"<base href=\"%s/\">"
		"<title>Browser Check</title>"
		"<style>html,body{margin:0;height:100%%;background:#0d0d0e;color:#e5e7eb;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}"
		".wrap{min-height:100%%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:.85rem;padding:1.5rem;text-align:center}"
		".wrap.quiet{display:none}"
		".spinner{width:26px;height:26px;border:3px solid #27272a;border-top-color:#e5e7eb;border-radius:50%%;animation:sp .8s linear infinite}"
		".spinner.hidden{display:none}"
		".status{font-size:.95rem;color:#a1a1aa;max-width:340px}"
		".actions{display:none;gap:.6rem;margin-top:.25rem}"
		".actions.show{display:flex}"
		".actions button{cursor:pointer;background:#27272a;color:#f4f4f5;border:1px solid #3f3f46;border-radius:7px;padding:.45rem .9rem;font-size:.85rem}"
		".actions button.primary{background:#4f46e5;border-color:#6366f1}"
		"@keyframes sp{to{transform:rotate(360deg)}}</style></head>"
		"<body><div class=\"wrap\" id=\"hg-wrap\">"
		"<div class=\"spinner\" id=\"hg-spinner\" aria-hidden=\"true\"></div>"
		"<div class=\"status\" id=\"hg-status\">Verifying browser...</div>"
		"<div class=\"actions\" id=\"hg-actions\">"
		"<button type=\"button\" class=\"primary\" id=\"hg-retry\">Try again</button>"
		"<button type=\"button\" id=\"hg-cancel\">Cancel</button>"
		"</div></div>"
		"<script src=\"%s/rt.js\"></script></body></html>",
		mp, mp);
	return (n >= 0 && (size_t)n < out_cap) ? n : -1;
}

// ---- Stateless HMAC-SHA256 Wisp handshake tickets (holt-wisp-v1) ------------------------------

int holt_guard_normalize_wisp_net(const char *raw_ip, char *out, size_t cap) {
	if (!raw_ip || !out || cap < 32) return -1;
	while (*raw_ip == ' ' || *raw_ip == '\t') raw_ip++;
	const char *ip = raw_ip;
	if (strncasecmp(ip, "::ffff:", 7) == 0) ip += 7;
	unsigned a = 0, b = 0, c = 0, d = 0;
	char extra = 0;
	if (sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) == 4 &&
	    a <= 255u && b <= 255u && c <= 255u && d <= 255u) {
		int n = snprintf(out, cap, "%u.%u.%u.0/24", a, b, c);
		return (n >= 0 && (size_t)n < cap) ? 0 : -1;
	}
	if (!strchr(ip, ':')) return -1;
	uint16_t groups[8] = { 0 };
	char buf[128];
	size_t len = strlen(ip);
	while (len > 0 && (ip[len - 1] == ' ' || ip[len - 1] == '\t')) len--;
	if (len == 0 || len >= sizeof(buf)) return -1;
	memcpy(buf, ip, len);
	buf[len] = '\0';

	char *dbl = strstr(buf, "::");
	if (dbl) {
		if (strstr(dbl + 2, "::")) return -1;
		*dbl = '\0';
		char *left = buf;
		char *right = dbl + 2;
		uint16_t lg[8] = { 0 }, rg[8] = { 0 };
		size_t ln = 0, rn = 0;
		for (char *p = left; *p; ) {
			if (ln >= 8) return -1;
			char *end = NULL;
			unsigned long v = strtoul(p, &end, 16);
			if (end == p || v > 0xffffu || (*end != ':' && *end != '\0')) return -1;
			lg[ln++] = (uint16_t)v;
			p = (*end == ':') ? end + 1 : end;
		}
		for (char *p = right; *p; ) {
			if (rn >= 8) return -1;
			char *end = NULL;
			unsigned long v = strtoul(p, &end, 16);
			if (end == p || v > 0xffffu || (*end != ':' && *end != '\0')) return -1;
			rg[rn++] = (uint16_t)v;
			p = (*end == ':') ? end + 1 : end;
		}
		if (ln + rn > 8) return -1;
		for (size_t i = 0; i < ln; i++) groups[i] = lg[i];
		for (size_t i = 0; i < rn; i++) groups[8 - rn + i] = rg[i];
	} else {
		size_t idx = 0;
		for (char *p = buf; *p; ) {
			if (idx >= 8) return -1;
			char *end = NULL;
			unsigned long v = strtoul(p, &end, 16);
			if (end == p || v > 0xffffu || (*end != ':' && *end != '\0')) return -1;
			groups[idx++] = (uint16_t)v;
			p = (*end == ':') ? end + 1 : end;
		}
		if (idx != 8) return -1;
	}
	int n = snprintf(out, cap, "%04x:%04x:%04x:%04x::/64",
	                 groups[0], groups[1], groups[2], groups[3]);
	return (n >= 0 && (size_t)n < cap) ? 0 : -1;
}

static void wisp_ip_tag(const char *ip, const uint8_t key[32], char tag_out[16]) {
	char net[64];
	if (!ip || holt_guard_normalize_wisp_net(ip, net, sizeof(net)) != 0) {
		snprintf(tag_out, 16, "*");
		return;
	}
	char msg[80];
	int n = snprintf(msg, sizeof(msg), "ip:%s", net);
	uint8_t digest[32];
	holt_hmac_sha256(key, 32, (const uint8_t *)msg, (size_t)(n > 0 ? n : 0), digest);
	for (int i = 0; i < 6; i++) {
		snprintf(tag_out + i * 2, 3, "%02x", digest[i]);
	}
	tag_out[12] = '\0';
}

int holt_guard_mint_wisp_ticket(const char *secret, const char *user_agent,
                                const char *ip, uint32_t ttl_sec, int64_t now_ms,
                                char *token_out, size_t token_cap,
                                int64_t *exp_ms_out, char *nonce_out, size_t nonce_cap) {
	if (!secret || !*secret || !token_out || token_cap < 128) return -1;
	if (ttl_sec == 0) ttl_sec = HOLT_GUARD_WISP_DEFAULT_TTL;
	if (ttl_sec < HOLT_GUARD_WISP_MIN_TTL) ttl_sec = HOLT_GUARD_WISP_MIN_TTL;
	if (ttl_sec > HOLT_GUARD_WISP_MAX_TTL) ttl_sec = HOLT_GUARD_WISP_MAX_TTL;
	if (now_ms <= 0) {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		now_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
	}
	int64_t exp_sec = (now_ms / 1000) + (int64_t)ttl_sec;

	uint8_t key[32];
	derive_domain_key(secret, "holt-wisp-v1", key);

	char ua_fam[32];
	holt_guard_ua_family(user_agent, ua_fam, sizeof(ua_fam));
	char ip_tag[16];
	wisp_ip_tag(ip, key, ip_tag);

	uint8_t nbytes[4];
	if (holt_rand_bytes(nbytes, sizeof(nbytes)) != 0) {
		holt_secure_zero(key, sizeof(key));
		return -1;
	}
	char nonce[16];
	snprintf(nonce, sizeof(nonce), "%02x%02x%02x%02x",
	         nbytes[0], nbytes[1], nbytes[2], nbytes[3]);

	char plain[128];
	int plen = snprintf(plain, sizeof(plain), "1,%lld,%s,%s,%s",
	                    (long long)exp_sec, ua_fam, ip_tag, nonce);
	if (plen < 0 || (size_t)plen >= sizeof(plain)) {
		holt_secure_zero(key, sizeof(key));
		return -1;
	}

	char body_b64[192];
	int blen = holt_b64url_encode((const uint8_t *)plain, (size_t)plen, body_b64, sizeof(body_b64));
	if (blen < 0) {
		holt_secure_zero(key, sizeof(key));
		return -1;
	}

	uint8_t mac[32];
	holt_hmac_sha256(key, 32, (const uint8_t *)body_b64, (size_t)blen, mac);
	char mac_b64[64];
	int mlen = holt_b64url_encode(mac, 32, mac_b64, sizeof(mac_b64));
	holt_secure_zero(key, sizeof(key));
	if (mlen < 0) return -1;

	int n = snprintf(token_out, token_cap, "%s.%s", body_b64, mac_b64);
	if (n < 0 || (size_t)n >= token_cap) return -1;
	if (exp_ms_out) *exp_ms_out = exp_sec * 1000;
	if (nonce_out && nonce_cap > 0) snprintf(nonce_out, nonce_cap, "%s", nonce);
	return 0;
}

void holt_guard_verify_wisp_ticket(const char *raw_token, const char *secret,
                                   const char *user_agent, const char *ip,
                                   int check_ip, int64_t now_ms,
                                   holt_guard_wisp_verify_result *out) {
	memset(out, 0, sizeof(*out));
	if (!secret || !*secret) {
		snprintf(out->reason, sizeof(out->reason), "disabled");
		return;
	}
	if (!raw_token || !*raw_token || strlen(raw_token) > 256) {
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	const char *dot = strchr(raw_token, '.');
	if (!dot || strchr(dot + 1, '.') != NULL) {
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	size_t blen = (size_t)(dot - raw_token);
	size_t mlen = strlen(dot + 1);
	if (blen == 0 || mlen == 0) {
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}

	uint8_t got_mac[48];
	int got_len = holt_b64url_decode(dot + 1, mlen, got_mac, sizeof(got_mac));
	if (got_len != 32) {
		snprintf(out->reason, sizeof(out->reason), "sig");
		return;
	}

	uint8_t key[32];
	derive_domain_key(secret, "holt-wisp-v1", key);
	uint8_t want_mac[32];
	holt_hmac_sha256(key, 32, (const uint8_t *)raw_token, blen, want_mac);
	if (!holt_ct_equal(got_mac, want_mac, 32)) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "sig");
		return;
	}

	uint8_t decoded[192];
	int dlen = holt_b64url_decode(raw_token, blen, decoded, sizeof(decoded) - 1);
	if (dlen <= 0) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	decoded[dlen] = '\0';

	char *parts[5] = { 0 };
	int pc = 0;
	char *p = (char *)decoded;
	parts[pc++] = p;
	while (*p && pc < 5) {
		if (*p == ',') {
			*p = '\0';
			parts[pc++] = p + 1;
		}
		p++;
	}
	if (pc != 5 || strchr(parts[4], ',') != NULL || strcmp(parts[0], "1") != 0 || !*parts[4]) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	char *end = NULL;
	long long exp_sec = strtoll(parts[1], &end, 10);
	if (!end || *end != '\0' || exp_sec <= 0) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	if (now_ms <= 0) {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		now_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
	}
	if (exp_sec <= now_ms / 1000) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "expired");
		return;
	}
	if (user_agent != NULL) {
		char want_ua[32];
		holt_guard_ua_family(user_agent, want_ua, sizeof(want_ua));
		if (strcmp(parts[2], want_ua) != 0) {
			holt_secure_zero(key, sizeof(key));
			snprintf(out->reason, sizeof(out->reason), "ua");
			return;
		}
	}
	int ip_match = 1;
	if (strcmp(parts[3], "*") != 0 && ip && *ip) {
		char want_tag[16];
		wisp_ip_tag(ip, key, want_tag);
		ip_match = holt_ct_equal(parts[3], want_tag, strlen(want_tag) + 1) ? 1 : 0;
	}
	holt_secure_zero(key, sizeof(key));
	if (check_ip && !ip_match) {
		snprintf(out->reason, sizeof(out->reason), "ip");
		return;
	}
	out->ok = 1;
	out->ip_match = ip_match;
	out->exp_ms = exp_sec * 1000;
	snprintf(out->nonce, sizeof(out->nonce), "%s", parts[4]);
}

void holt_guard_verify_wisp_ticket_multi(const char *raw_token,
                                         const char *const *secrets, size_t secret_count,
                                         const char *user_agent, const char *ip,
                                         int check_ip, int64_t now_ms,
                                         holt_guard_wisp_verify_result *out) {
	memset(out, 0, sizeof(*out));
	if (!secrets || secret_count == 0) {
		snprintf(out->reason, sizeof(out->reason), "disabled");
		return;
	}
	int tried = 0;
	for (size_t i = 0; i < secret_count; i++) {
		if (!secrets[i] || !*secrets[i]) continue;
		tried = 1;
		holt_guard_wisp_verify_result tmp;
		holt_guard_verify_wisp_ticket(raw_token, secrets[i], user_agent, ip, check_ip, now_ms, &tmp);
		if (tmp.ok) {
			*out = tmp;
			return;
		}
		if (strcmp(tmp.reason, "sig") != 0) {
			*out = tmp;
			return;
		}
		*out = tmp;
	}
	if (!tried) {
		snprintf(out->reason, sizeof(out->reason), "disabled");
	}
}

static int is_b64url_char(char c) {
	return isalnum((unsigned char)c) || c == '-' || c == '_';
}

int holt_guard_extract_wisp_ticket(const char *uri, char *token_out, size_t token_cap) {
	if (!uri || !token_out || token_cap == 0) return 0;
	const char *p = uri;
	while ((p = strstr(p, "/s/")) != NULL) {
		const char *s = p + 3;
		size_t b = 0;
		while (is_b64url_char(s[b])) b++;
		if (b >= 16 && b <= 180 && s[b] == '.') {
			size_t m = 0;
			while (is_b64url_char(s[b + 1 + m])) m++;
			char after = s[b + 1 + m];
			if (m >= 40 && m <= 46 && (after == '\0' || after == '/' || after == '?')) {
				size_t tlen = b + 1 + m;
				if (tlen >= token_cap) return 0;
				memcpy(token_out, s, tlen);
				token_out[tlen] = '\0';
				return 1;
			}
		}
		p += 3;
	}
	return 0;
}

// ---- JSON catalog serializer ------------------------------------------------------------------

int holt_guard_catalog_to_json(char *out, size_t out_cap) {
	const char *ver = holt_guard_ext_catalog_version();
	size_t pos = 0;
	int n = snprintf(out, out_cap, "{\"version\":\"%s\",\"count\":%zu,\"extensions\":[",
	                 ver, GUARD_EXT_COUNT);
	if (n < 0 || (size_t)n >= out_cap) return -1;
	pos = (size_t)n;
	for (size_t i = 0; i < GUARD_EXT_COUNT; i++) {
		const holt_guard_ext_entry *e = &GUARD_EXT_CATALOG[i];
		n = snprintf(out + pos, out_cap - pos,
		             "%s{\"id\":\"%s\",\"probePath\":\"%s\",\"vendor\":\"%s\","
		             "\"label\":\"%s\",\"isTeacher\":%s,\"hasLiveProbe\":%s}",
		             i == 0 ? "" : ",",
		             e->ext_id, e->probe_path, e->vendor_slug, e->label,
		             e->is_teacher ? "true" : "false",
		             e->has_live_probe ? "true" : "false");
		if (n < 0 || (size_t)n >= out_cap - pos) return -1;
		pos += (size_t)n;
	}
	n = snprintf(out + pos, out_cap - pos, "]}");
	if (n < 0 || (size_t)n >= out_cap - pos) return -1;
	pos += (size_t)n;
	return (int)pos;
}

// ---- Embeddable browser runtime JS (window.HoltClient) ----------------------------------------

int holt_guard_build_detect_js(char *out, size_t out_cap) {
	const char *ver = holt_guard_ext_catalog_version();
	size_t pos = 0;
	int n = snprintf(out, out_cap, "(function(g){'use strict';var PROBES=[");
	if (n < 0 || (size_t)n >= out_cap) return -1;
	pos = (size_t)n;
	for (size_t i = 0; i < GUARD_EXT_COUNT; i++) {
		const holt_guard_ext_entry *e = &GUARD_EXT_CATALOG[i];
		n = snprintf(out + pos, out_cap - pos,
		             "%s['%s','%s','%s',%d]",
		             i == 0 ? "" : ",",
		             e->ext_id, e->probe_path, e->vendor_slug, e->is_teacher ? 1 : 0);
		if (n < 0 || (size_t)n >= out_cap - pos) return -1;
		pos += (size_t)n;
	}
	n = snprintf(out + pos, out_cap - pos, "];var VER='%s';var TIMED=[", ver);
	if (n < 0 || (size_t)n >= out_cap - pos) return -1;
	pos += (size_t)n;
	for (size_t i = 0; i < TIMED_EXT_COUNT; i++) {
		n = snprintf(out + pos, out_cap - pos, "%s['%s','%s']",
		             i == 0 ? "" : ",", TIMED_EXT_PAIRS[i].id, TIMED_EXT_PAIRS[i].path);
		if (n < 0 || (size_t)n >= out_cap - pos) return -1;
		pos += (size_t)n;
	}
	static const char *const JS_CHUNKS[] = {
		"];"
		"var WIRE_TYPE='application/x-protobuf',WIRE_VER=2,"
		"DOM_S_REQ=1,DOM_S_RES=2,DOM_F_REQ=3,DOM_F_RES=4,DOM_E_CORE=5,DOM_E_DEEP=6;"
		"var ACTIVE_KEY=[0x6b419f23,0xc82e5d17,0x93a7b4c1,0x45d18e3b,0xb70f26a9,0x2e8c41f5,0xd1537a8d,0x19f4c6e3];"
		"var PROOF_SALT='hg-proof-v2-active',GATE_ATTR='data-hg-g';"
		"var te=typeof TextEncoder!=='undefined'?new TextEncoder():null;"
		"var td=typeof TextDecoder!=='undefined'?new TextDecoder():null;"
		"function rotl(v,n){return((v<<n)|(v>>>(32-n)))>>>0;}"
		"function u32le(b,o){return(b[o]|(b[o+1]<<8)|(b[o+2]<<16)|(b[o+3]<<24))>>>0;}"
		"function randBytes(l){var a=new Uint8Array(l);if(g.crypto&&g.crypto.getRandomValues)g.crypto.getRandomValues(a);return a;}"
		"function wireInit(salt,dom){var K=ACTIVE_KEY;"
		"var s0=(K[0]^u32le(salt,0)^Math.imul(dom|0,0x9e3779b1))>>>0;"
		"var s1=(K[1]^u32le(salt,4)^K[4])>>>0,s2=(K[2]^u32le(salt,8)^K[5])>>>0,s3=(K[3]^u32le(salt,12)^K[6])>>>0;"
		"var w=(K[7]^Math.imul(dom+23,0x85ebca6b))>>>0;"
		"for(var i=0;i<20;i++){s0=(s0+s1)>>>0;s3=rotl(s3^s0,16);s2=(s2+s3)>>>0;s1=rotl(s1^s2,12);"
		"s0=(s0+s1+w)>>>0;s3=rotl(s3^s0,8);s2=(s2+s3)>>>0;s1=rotl(s1^s2,7);w=(w+0x9e3779b9)>>>0;}"
		"if((s0|s1|s2|s3)===0)s0=0x6d2b79f5;return[s0,s1,s2,s3,w];}"
		"function wireMask(d,salt,dom){var o=new Uint8Array(d.length),st=wireInit(salt,dom),"
		"s0=st[0],s1=st[1],s2=st[2],s3=st[3],w=st[4];"
		"for(var i=0;i<d.length;i+=4){w=(w+0x9e3779b9)>>>0;"
		"var ks=(Math.imul(rotl(Math.imul(s1,5)>>>0,7),9)^w)>>>0,t=(s1<<9)>>>0;"
		"s2=(s2^s0)>>>0;s3=(s3^s1)>>>0;s1=(s1^s2)>>>0;s0=(s0^s3)>>>0;s2=(s2^t)>>>0;s3=rotl(s3,11);"
		"o[i]=d[i]^(ks&255);if(i+1<d.length)o[i+1]=d[i+1]^((ks>>>8)&255);"
		"if(i+2<d.length)o[i+2]=d[i+2]^((ks>>>16)&255);if(i+3<d.length)o[i+3]=d[i+3]^((ks>>>24)&255);}return o;}"
		"function wireTag32(p,salt,dom){var st=wireInit(salt,dom^0x5a),h=(st[0]^Math.imul(p.length,0x85ebca6b))>>>0;"
		"for(var i=0;i<p.length;i++)h=Math.imul(h^p[i],0x01000193)>>>0;"
		"h^=h>>>16;h=Math.imul(h,0x85ebca6b)>>>0;h^=h>>>13;h=Math.imul(h,0xc2b2ae35)>>>0;h^=h>>>16;"
		"return(h^st[1]^st[2]^st[3])>>>0;}"
		"function PbW(c){this.b=new Uint8Array(c||256);this.n=0;}",
		"PbW.prototype.grow=function(e){if(this.n+e<=this.b.length)return;var c=this.b.length*2;"
		"while(c<this.n+e)c*=2;var x=new Uint8Array(c);x.set(this.b.subarray(0,this.n));this.b=x;};"
		"PbW.prototype.varint=function(v){var x=v<0?v>>>0:Math.floor(v);this.grow(10);"
		"while(x>=128){this.b[this.n++]=(x&127)|128;x=Math.floor(x/128);}this.b[this.n++]=x&127;};"
		"PbW.prototype.uint=function(f,v){this.varint(f<<3);this.varint(v);};"
		"PbW.prototype.bytes=function(f,d){this.varint((f<<3)|2);this.varint(d.length);this.grow(d.length);this.b.set(d,this.n);this.n+=d.length;};"
		"PbW.prototype.str=function(f,s){if(s&&te)this.bytes(f,te.encode(s));};"
		"PbW.prototype.done=function(){return this.b.subarray(0,this.n);};"
		"function PbR(b){this.b=b;this.p=0;}"
		"PbR.prototype.eof=function(){return this.p>=this.b.length;};"
		"PbR.prototype.varint=function(){var r=0,m=1;for(var i=0;i<10;i++){if(this.p>=this.b.length)throw 1;"
		"var x=this.b[this.p++];r+=(x&127)*m;if(!(x&128))return r;m*=128;}throw 1;};"
		"PbR.prototype.tag=function(){var t=this.varint();return{f:Math.floor(t/8),w:t&7};};"
		"PbR.prototype.bytes=function(){var l=this.varint();if(l<0||this.p+l>this.b.length)throw 1;"
		"var o=this.b.subarray(this.p,this.p+l);this.p+=l;return o;};"
		"PbR.prototype.str=function(){return td?td.decode(this.bytes()):'';};"
		"PbR.prototype.skip=function(w){if(w===0)this.varint();else if(w===1)this.p+=8;else if(w===2)this.bytes();else if(w===5)this.p+=4;else throw 1;};"
		"function wireWrap(p,dom,mn,mx){var salt=randBytes(16),blob=wireMask(p,salt,dom),seq=wireTag32(p,salt,dom);"
		"var pl=mn+(randBytes(1)[0]%Math.max(1,mx-mn+1)),w=new PbW(blob.length+pl+48);"
		"w.uint(1,WIRE_VER);w.bytes(2,salt);w.bytes(3,blob);w.uint(4,Date.now());w.uint(5,seq);w.bytes(6,randBytes(pl));return w.done();}"
		"function wireUnwrap(raw,dom){try{var r=new PbR(raw),ver=0,salt=null,blob=null,seq=-1;"
		"while(!r.eof()){var t=r.tag();if(t.f===1&&t.w===0)ver=r.varint();else if(t.f===2&&t.w===2)salt=r.bytes();"
		"else if(t.f===3&&t.w===2)blob=r.bytes();else if(t.f===5&&t.w===0)seq=r.varint()>>>0;else r.skip(t.w);}"
		"if(ver!==WIRE_VER||!salt||salt.length!==16||!blob||seq<0)return null;"
		"var p=wireMask(blob,salt,dom);return wireTag32(p,salt,dom)===seq?p:null;}catch(_){return null;}}"
		"function encWireJson(o,dom){var w=new PbW(256);w.str(1,JSON.stringify(o));return wireWrap(w.done(),dom,24,64);}"
		"function decWireJson(raw,dom){var p=wireUnwrap(raw,dom);if(!p)return null;"
		"try{var r=new PbR(p);while(!r.eof()){var t=r.tag();if(t.f===1&&t.w===2)return JSON.parse(r.str());r.skip(t.w);}}catch(_){}return null;}"
		"function decWireExt(raw,deep){var p=wireUnwrap(raw,deep?DOM_E_DEEP:DOM_E_CORE);if(!p)return null;"
		"try{var r=new PbR(p),pr=[],tm=[];var rp=function(b){var x=new PbR(b),id='',rs='';"
		"while(!x.eof()){var pt=x.tag();if(pt.f===1&&pt.w===2)id=x.str();else if(pt.f===2&&pt.w===2)rs=x.str();else x.skip(pt.w);}"
		"return id?[id,rs]:null;};"
		"while(!r.eof()){var t=r.tag();if(t.f===1&&t.w===2){var a=rp(r.bytes());if(a)pr.push(a);}"
		"else if(t.f===2&&t.w===2){var b=rp(r.bytes());if(b)tm.push(b);}else r.skip(t.w);}"
		"return{primary:pr,timed:tm};}catch(_){return null;}}",
		"var kin={pm:0,cl:0,dt:[]};"
		"if(g.addEventListener){var _lt=0;"
		"g.addEventListener('pointermove',function(){kin.pm++;var n=Date.now();if(_lt&&kin.dt.length<16)kin.dt.push(n-_lt);_lt=n;},{passive:true});"
		"g.addEventListener('click',function(){kin.cl++;},{passive:true});}"
		"function sha256Hex(str){"
		"if(g.crypto&&g.crypto.subtle&&te){return g.crypto.subtle.digest('SHA-256',te.encode(str))"
		".then(function(b){var a=new Uint8Array(b),h='';for(var i=0;i<a.length;i++)h+=a[i].toString(16).padStart(2,'0');return h;});}"
		"var h1=0x811c9dc5,h2=0x9e3779b9;for(var j=0;j<str.length;j++){var c=str.charCodeAt(j);h1=Math.imul(h1^c,0x01000193)>>>0;h2=Math.imul(h2^(c+j),0x85ebca6b)>>>0;}"
		"return Promise.resolve((h1.toString(16).padStart(8,'0')+h2.toString(16).padStart(8,'0')).repeat(2));}"
		"function webglInfo(){try{var cv=g.document.createElement('canvas'),gl=cv.getContext('webgl')||cv.getContext('experimental-webgl');"
		"if(!gl)return{v:'',r:''};var ex=gl.getExtension('WEBGL_debug_renderer_info');"
		"return ex?{v:String(gl.getParameter(ex.UNMASKED_VENDOR_WEBGL)||''),r:String(gl.getParameter(ex.UNMASKED_RENDERER_WEBGL)||'')}"
		":{v:String(gl.getParameter(gl.VENDOR)||''),r:String(gl.getParameter(gl.RENDERER)||'')};}catch(_){return{v:'',r:''};}}"
		"function canvasSig(){try{var c=g.document.createElement('canvas');c.width=240;c.height=60;"
		"var x=c.getContext('2d');if(!x)return{s:'',n:0};"
		"var draw=function(){x.clearRect(0,0,240,60);x.textBaseline='top';x.font='14px Arial,sans-serif';"
		"x.fillStyle='#f60';x.fillRect(10,8,90,24);x.fillStyle='#069';x.fillText('Holt-v1 \\u03a9 2026',14,12);"
		"x.strokeStyle='rgba(102,204,0,0.7)';x.beginPath();x.arc(160,30,18,0,Math.PI*2);x.stroke();return c.toDataURL();};"
		"var a=draw(),b=draw();return{s:a,n:a===b?0:1};}catch(_){return{s:'',n:0};}}"
		"function audioSig(){return new Promise(function(res){var done=false,fin=function(v){if(!done){done=true;res(v);}};"
		"setTimeout(function(){fin('');},150);"
		"try{var C=g.OfflineAudioContext||g.webkitOfflineAudioContext;if(!C)return fin('');"
		"var ctx=new C(1,4410,44100),o=ctx.createOscillator(),cp=ctx.createDynamicsCompressor();"
		"o.type='triangle';o.frequency.value=10000;cp.threshold.value=-50;cp.knee.value=40;cp.ratio.value=12;cp.attack.value=0;cp.release.value=0.25;"
		"o.connect(cp);cp.connect(ctx.destination);o.start(0);"
		"ctx.startRendering().then(function(buf){var d=buf.getChannelData(0),s=0;for(var i=450;i<500;i++)s+=Math.abs(d[i]||0);fin(s.toFixed(6));})"
		".catch(function(){fin('');});}catch(_){fin('');}});}"
		"function rafCadence(){return new Promise(function(res){if(typeof g.requestAnimationFrame!=='function')return res([]);"
		"var ds=[],last=0,n=0,done=false;setTimeout(function(){if(!done){done=true;res(ds);}},260);"
		"var step=function(t){if(done)return;if(last)ds.push(Math.round((t-last)*10)/10);last=t;if(++n>=9){done=true;res(ds);}else g.requestAnimationFrame(step);};"
		"try{g.requestAnimationFrame(step);}catch(_){done=true;res(ds);}});}"
		"function timerProbe(){try{var prev=performance.now(),diffs=0,bad=0;"
		"for(var i=0;i<18000;i++){var cur=performance.now();if(!isFinite(cur)||cur<prev){bad=1;break;}if(cur>prev)diffs++;prev=cur;}"
		"return{bad:bad,diffs:diffs};}catch(_){return{bad:1,diffs:0};}}",
		"function realmCheck(){try{var f=g.document.createElement('iframe');f.setAttribute('sandbox','allow-same-origin');f.style.display='none';"
		"g.document.body.appendChild(f);var w=f.contentWindow,mm=false;"
		"if(w&&w.navigator){mm=(!!w.navigator.webdriver!==!!g.navigator.webdriver)||(typeof w.chrome!==typeof g.chrome);}"
		"f.remove();return mm?1:0;}catch(_){return 0;}}"
		"function workerCheck(){return new Promise(function(res){if(typeof g.Worker==='undefined'||typeof g.Blob==='undefined'||typeof g.URL==='undefined')return res(0);"
		"var done=false,fin=function(v){if(!done){done=true;res(v);}};setTimeout(function(){fin(0);},120);"
		"try{var src='self.postMessage({ua:navigator.userAgent,hc:navigator.hardwareConcurrency||0,lg:(navigator.languages||[]).length});';"
		"var bl=new Blob([src],{type:'application/javascript'}),u=URL.createObjectURL(bl),wk=new Worker(u);"
		"wk.onmessage=function(e){var d=e.data||{},mm=(d.ua!==g.navigator.userAgent)||(d.hc!==(g.navigator.hardwareConcurrency||0));wk.terminate();URL.revokeObjectURL(u);fin(mm?1:0);};"
		"wk.onerror=function(){wk.terminate();URL.revokeObjectURL(u);fin(0);};}catch(_){fin(0);}});}"
		"function botFlags(gpu){"
		"var m=0,nav=g.navigator||{},ua=String(nav.userAgent||'');"
		"if(nav.webdriver===true)m|=1;"
		"try{if(Object.prototype.hasOwnProperty.call(nav,'webdriver'))m|=1;"
		"var np=Object.getPrototypeOf(nav),nd=np&&Object.getOwnPropertyDescriptor(np,'webdriver');"
		"if(nd&&nd.get&&Function.prototype.toString.call(nd.get).indexOf('[native code]')===-1)m|=128;}catch(_){}"
		"if(/HeadlessChrome|PhantomJS|SlimerJS|Playwright|Puppeteer|Selenium|WebDriver/i.test(ua))m|=2;"
		"var keys=['__playwright','__playwright__binding__','__pw_manual','__pwInitScripts','__puppeteer_evaluation_script__','_phantom','callPhantom','__nightmare','_selenium','_Selenium_IDE_Recorder','domAutomation','domAutomationController','__webdriver_evaluate','__selenium_evaluate','__webdriver_script_fn','__fxdriver_evaluate','__driver_unwrapped','__webdriver_unwrapped'];"
		"for(var i=0;i<keys.length;i++){if(keys[i] in g||(g.document&&keys[i] in g.document)){m|=4;break;}}"
		"try{var wk=Object.getOwnPropertyNames(g);for(var w=0;w<wk.length;w++){if(wk[w].indexOf('cdc_')===0||wk[w].indexOf('$cdc_')===0){m|=4;break;}}"
		"if(g.document){var dk=Object.getOwnPropertyNames(g.document);for(var d=0;d<dk.length;d++){if(dk[d].indexOf('cdc_')===0||dk[d].indexOf('$cdc_')===0){m|=4;break;}}}}catch(_){}"
		"if(/Chrome\\/\\d+/.test(ua)&&!/Edg\\/|OPR\\//.test(ua)&&typeof g.chrome==='undefined')m|=8;"
		"if(!Array.isArray(nav.languages)||nav.languages.length===0)m|=16;"
		"if(/SwiftShader|llvmpipe|Mesa OffScreen|Software Rasterizer|Software Adapter|Microsoft Basic Render/i.test(gpu||''))m|=32;"
		"try{if(g.self===g.top&&g.outerWidth===0&&g.outerHeight===0)m|=64;}catch(_){}"
		"try{if(Function.prototype.toString.call(Function.prototype.toString).indexOf('[native code]')===-1)m|=128;}catch(_){m|=128;}"
		"var tp=timerProbe();if(tp.bad)m|=512;",
		"return m>>>0;}"
		"function checkPermsAnomaly(){return new Promise(function(res){"
		"try{var nav=g.navigator||{};if(nav.permissions&&typeof nav.permissions.query==='function'&&typeof g.Notification!=='undefined'){"
		"nav.permissions.query({name:'notifications'}).then(function(p){res((g.Notification.permission==='denied'&&p&&p.state==='prompt')?256:0);}).catch(function(){res(0);});"
		"}else res(0);}catch(_){res(0);}});}"
		"function solveProof(n,s,r,tm,bot,bs){"
		"var rounds=Math.max(1,Math.min(20000,Math.floor(r||1)));"
		"var p=sha256Hex((bs||PROOF_SALT)+'|'+n+'|'+s+'|'+tm+'|'+(bot>>>0));"
		"for(var i=0;i<rounds;i++){(function(idx){p=p.then(function(acc){return sha256Hex(acc+':'+idx+':'+s);});})(i);}"
		"return p.then(function(h){return h.slice(0,32);});}"
		"function probeOne(p,timeoutMs){return new Promise(function(resolve){"
		"var done=false,ctrl=typeof AbortController!=='undefined'?new AbortController():null;"
		"var t=setTimeout(function(){if(!done){done=true;if(ctrl)try{ctrl.abort();}catch(_){}resolve(false);}},timeoutMs||220);"
		"try{fetch('chrome-extension://'+p[0]+'/'+p[1],{method:'GET',cache:'no-store',credentials:'omit',redirect:'error',signal:ctrl?ctrl.signal:undefined})"
		".then(function(r){if(!done){done=true;clearTimeout(t);resolve(!!(r&&(r.ok||r.type==='opaque')&&(!r.headers||r.headers.get('x-civil-probe-miss')!=='1')));}})"
		".catch(function(){if(!done){done=true;clearTimeout(t);resolve(false);}});"
		"}catch(_){if(!done){done=true;clearTimeout(t);resolve(false);}}});}"
		"function probeBatched(list,timeoutMs){var hits=[],i=0;"
		"function next(){if(i>=list.length)return Promise.resolve(hits);"
		"var sl=list.slice(i,i+16);i+=16;"
		"return Promise.all(sl.map(function(p){return probeOne(p,timeoutMs).then(function(h){return h?p:null;});}))"
		".then(function(r){for(var k=0;k<r.length;k++)if(r[k])hits.push(r[k]);return next();});}"
		"return next();}",
		"function detect(opts){opts=opts||{};var timeoutMs=opts.timeoutMs||220,gl=webglInfo(),cv=canvasSig(),bf=botFlags(gl.r);"
		"var scr=g.screen||{},nav=g.navigator||{},tz='';try{tz=Intl.DateTimeFormat().resolvedOptions().timeZone||'';}catch(_){}"
		"var env={sw:scr.width||0,sh:scr.height||0,dpr:Number(g.devicePixelRatio||1),tzo:new Date().getTimezoneOffset(),tz:tz,"
		"hc:Number(nav.hardwareConcurrency||0),dm:Number(nav.deviceMemory||0),lang:String(nav.language||''),"
		"plat:String(nav.platform||''),tp:Number(nav.maxTouchPoints||0),cvn:cv.n,rc:realmCheck()};"
		"var extP=probeBatched(PROBES,timeoutMs);"
		"var timP=probeBatched(TIMED,timeoutMs);"
		"return Promise.all([extP,timP,audioSig(),checkPermsAnomaly(),rafCadence(),workerCheck()]).then(function(arr){"
		"var hits=arr[0],thits=arr[1],aud=arr[2],pbit=arr[3],raf=arr[4],wm=arr[5];"
		"bf=(bf|pbit)>>>0;env.raf=raf;env.wm=wm;env.kin={pm:kin.pm,cl:kin.cl};"
		"var exts=[],vendors=[],seen={},teacher=false;"
		"for(var i=0;i<hits.length;i++){var p=hits[i];exts.push(p[0]);if(!seen[p[2]]){seen[p[2]]=1;vendors.push(p[2]);}if(p[3])teacher=true;}"
		"var timed=[];for(var j=0;j<thits.length;j++)timed.push(thits[j][0]);"
		"var fpSrc=[gl.v,gl.r,cv.s.slice(0,512),aud,env.sw+'x'+env.sh+'@'+env.dpr,env.tz,env.hc,env.dm,env.lang,env.plat,env.tp].join('|');"
		"return sha256Hex(fpSrc).then(function(h){"
		"return{extensions:exts,timed:timed,vendors:vendors,teacherDetected:teacher,botFlags:bf,tm:h.slice(0,32),gpu:gl.r,env:env,referer:g.document?g.document.referrer:''};});});}"
		"function postWire(url,obj,rd,sd){return fetch(url,{method:'POST',headers:{'Content-Type':WIRE_TYPE,Accept:WIRE_TYPE},body:encWireJson(obj,rd)})"
		".then(function(r){var ct=(r.headers.get('content-type')||'').toLowerCase();"
		"if(ct.indexOf('protobuf')>=0||ct.indexOf('octet-stream')>=0)return r.arrayBuffer().then(function(b){return decWireJson(new Uint8Array(b),sd);});"
		"return r.json();});}"
		"function findUnblocked(opts){opts=opts||{};var base=(opts.apiBase||'').replace(/\\/$/,'');"
		"return detect(opts).then(function(det){"
		"return fetch(base+'/_holt/api/filter/unblocked',{method:'POST',headers:{'Content-Type':'application/json'},"
		"body:JSON.stringify({extensions:det.extensions,vendors:opts.vendors||det.vendors,urls:opts.urls||[],nocache:!!opts.nocache,maxResults:opts.maxResults||20})})"
		".then(function(r){return r.json();}).then(function(data){data.detection=det;return data;});});}"
		"function runGate(opts){opts=opts||{};var base=(opts.apiBase||'').replace(/\\/$/,''),t0=Date.now();"
		"return postWire(base+'/_holt/api/t/s',{purpose:opts.purpose||'gate'},DOM_S_REQ,DOM_S_RES).then(function(st){"
		"if(!st||st.status!=='challenge')return st||{status:'error'};"
		"return detect(opts).then(function(det){"
		"return solveProof(st.nonce,st.salt,st.rounds,det.tm,det.botFlags).then(function(proof){"
		"var wait=Math.max(0,190-(Date.now()-t0));"
		"return new Promise(function(rv){setTimeout(rv,wait);}).then(function(){"
		"return postWire(base+'/_holt/api/t/f',{token:st.token,proof:proof,tm:det.tm,botFlags:det.botFlags,extensions:det.extensions},DOM_F_REQ,DOM_F_RES);});});});});}"
		"function mintWispTicket(opts){opts=opts||{};var base=(opts.apiBase||'').replace(/\\/$/,'');"
		"var doMint=function(pass){var body={ttlSec:opts.ttlSec||1800};if(pass)body.pass=pass;"
		"return fetch(base+'/_holt/api/t/w',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})"
		".then(function(r){return r.json().then(function(j){return{status:r.status,body:j};});});};"
		"return doMint(opts.pass||'').then(function(res){"
		"if(res.status===401||(res.body&&res.body.status==='check')){"
		"return runGate({apiBase:base,purpose:'wisp'}).then(function(gr){"
		"if(gr&&gr.status==='success'&&gr.pass)return doMint(gr.pass).then(function(r2){return r2.body;});return gr;});}"
		"return res.body;});}"
		"g.HoltClient={version:VER,probes:PROBES,timed:TIMED,detect:detect,findUnblocked:findUnblocked,solveProof:solveProof,runGate:runGate,mintWispTicket:mintWispTicket,botFlags:botFlags,wire:{encJson:encWireJson,decJson:decWireJson,decExt:decWireExt}};",
		"if(g.document&&g.document.documentElement&&g.document.documentElement.hasAttribute(GATE_ATTR)){"
		"var stEl=g.document.getElementById('hg-status'),root=g.document.getElementById('hg-root');"
		"var showRetry=function(msg){if(stEl)stEl.textContent=msg;if(root&&!g.document.getElementById('hg-gate-retry')){"
		"var b=g.document.createElement('button');b.id='hg-gate-retry';b.textContent='Try again';b.onclick=function(){g.location.reload();};root.appendChild(b);}};"
		"runGate({purpose:'gate'}).then(function(res){"
		"if(res&&res.status==='success'){try{sessionStorage.removeItem('hg_cover_reloads');}catch(_){}if(stEl)stEl.textContent='Verified.';g.location.reload();}"
		"else if(res&&res.decoy){var c=0;try{c=Number(sessionStorage.getItem('hg_cover_reloads')||'0');}catch(_){}"
		"if(c<2){try{sessionStorage.setItem('hg_cover_reloads',String(c+1));}catch(_){}g.location.reload();}else showRetry('Verification could not be completed.');}"
		"else showRetry('Check failed. Click below to retry.');}).catch(function(){showRetry('Connection error.');});}"
		"else if(g.parent&&g.parent!==g&&g.document&&g.document.getElementById('hg-wrap')){"
		"var wrap=g.document.getElementById('hg-wrap'),spin=g.document.getElementById('hg-spinner'),"
		"sel=g.document.getElementById('hg-status'),act=g.document.getElementById('hg-actions'),"
		"rb=g.document.getElementById('hg-retry'),cb=g.document.getElementById('hg-cancel');"
		"var quiet=g.location&&g.location.hash==='#s';if(quiet&&wrap)wrap.classList.add('quiet');"
		"var po='*',busy=false,last=null;var pp=function(m){g.parent.postMessage(m,po);};"
		"var exec=function(msg){if(busy)return;busy=true;if(spin)spin.classList.remove('hidden');if(act)act.classList.remove('show');"
		"if(sel)sel.textContent='Verifying browser...';"
		"runGate({purpose:msg.purpose||'sync'}).then(function(res){busy=false;"
		"if(res&&res.status==='success'){pp({hg:'done',status:'ok',pass:res.pass||''});}"
		"else{if(wrap)wrap.classList.remove('quiet');if(spin)spin.classList.add('hidden');"
		"if(sel)sel.textContent='Verification failed.';if(act)act.classList.add('show');pp({hg:'fail'});}})"
		".catch(function(){busy=false;if(wrap)wrap.classList.remove('quiet');if(spin)spin.classList.add('hidden');if(act)act.classList.add('show');pp({hg:'fail'});});};"
		"if(rb)rb.onclick=function(){if(last)exec(last);};"
		"if(cb)cb.onclick=function(){pp({hg:'done',status:'cancel'});};"
		"g.addEventListener('message',function(e){if(e.source!==g.parent)return;var m=e.data;if(!m||m.hg!=='go')return;"
		"if(e.origin&&e.origin!=='null')po=e.origin;last=m;exec(m);});"
		"g.parent.postMessage({hg:'ready'},'*');}"
		"})(typeof window!=='undefined'?window:globalThis);"
	};
	for (size_t i = 0; i < sizeof(JS_CHUNKS) / sizeof(JS_CHUNKS[0]); i++) {
		size_t clen = strlen(JS_CHUNKS[i]);
		if (pos + clen >= out_cap) return -1;
		memcpy(out + pos, JS_CHUNKS[i], clen);
		pos += clen;
	}
	out[pos] = '\0';
	return (int)pos;
}
