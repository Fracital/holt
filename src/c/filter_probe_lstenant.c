/*
 * src/c/filter_probe_lstenant.c - Per-tenant Lightspeed taxonomy and policy cache.
 */
#include "filter_probe_lstenant.h"
#include "holt/filter_creds.h"
#include "filter_probe_lswire.h"
#include "internal.h"

#include <ctype.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define LST_CONNECT_TIMEOUT_MS 1500L
#define LST_HTTP_TIMEOUT_MS    2500L
#define LST_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

typedef struct lst_cat_entry {
	int id;
	char label[64];
} lst_cat_entry;

typedef struct lst_tenant_slot {
	int in_use;
	char customer_id[65];

	lst_cat_entry tax[HOLT_LSTENANT_MAX_CATS];
	size_t tax_count;
	int tax_loaded;
	uint64_t tax_expires_ms;

	int blocked_ids[HOLT_LSTENANT_MAX_CATS];
	size_t blocked_count;
	int policy_loaded;
	uint64_t policy_expires_ms;

	/* District identity from block_page_settings.json, if it was fetched. */
	char district[HOLT_LSTENANT_DISTRICT_MAX];
	int district_loaded;
} lst_tenant_slot;

static pthread_mutex_t g_lst_mu = PTHREAD_MUTEX_INITIALIZER;
static lst_tenant_slot g_lst_slots[HOLT_LSTENANT_MAX_TENANTS];
static size_t g_lst_evict_cursor = 0;

static uint64_t lst_mono_ms(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

int holt_fp_lstenant_valid_customer_id(const char *customer_id) {
	if (!customer_id || !customer_id[0]) return 0;
	size_t n = strlen(customer_id);
	if (n == 0 || n > 64u) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)customer_id[i];
		if (!(isalnum(c) || c == '-' || c == '_' || c == '.')) {
			return 0;
		}
	}
	return 1;
}

int holt_fp_lstenant_taxonomy_url(const char *customer_id, char *out, size_t out_cap) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id) || !out || out_cap == 0) {
		return -1;
	}
	uint8_t digest[HOLT_SHA256_LEN];
	holt_sha256((const uint8_t *)customer_id, strlen(customer_id), digest);

	static const char hex[] = "0123456789abcdef";
	char sha_hex[HOLT_SHA256_LEN * 2u + 1u];
	for (size_t i = 0; i < HOLT_SHA256_LEN; i++) {
		sha_hex[i * 2u] = hex[(digest[i] >> 4) & 0x0Fu];
		sha_hex[i * 2u + 1u] = hex[digest[i] & 0x0Fu];
	}
	sha_hex[HOLT_SHA256_LEN * 2u] = '\0';

	int n = snprintf(out, out_cap, "%s/%s/categories.json", HOLT_LSTENANT_TAX_BASE, sha_hex);
	if (n <= 0 || (size_t)n >= out_cap) return -1;
	return 0;
}

/*
 * block_page_settings.json lives under the same sha256(customer_id) prefix and
 * carries the tenant's own block-page branding. Its block_screen_name is the
 * district name, which is the clearest tenant identity available without any
 * credential. Checked live 2026-12-20: 62-2124-A000 is Evergreen Public
 * Schools, 62-2201-A000 is Beaverton School District, and 60-4811-A000 is
 * Stafford County Public Schools.
 */
int holt_fp_lstenant_blockpage_url(const char *customer_id, char *out, size_t out_cap) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id) || !out || out_cap == 0) {
		return -1;
	}
	uint8_t digest[HOLT_SHA256_LEN];
	holt_sha256((const uint8_t *)customer_id, strlen(customer_id), digest);

	static const char hex[] = "0123456789abcdef";
	char sha_hex[HOLT_SHA256_LEN * 2u + 1u];
	for (size_t i = 0; i < HOLT_SHA256_LEN; i++) {
		sha_hex[i * 2u] = hex[(digest[i] >> 4) & 0x0Fu];
		sha_hex[i * 2u + 1u] = hex[digest[i] & 0x0Fu];
	}
	sha_hex[HOLT_SHA256_LEN * 2u] = '\0';

	int n = snprintf(out, out_cap, "%s/%s/block_page_settings.json", HOLT_LSTENANT_TAX_BASE,
	                 sha_hex);
	if (n <= 0 || (size_t)n >= out_cap) return -1;
	return 0;
}

static lst_tenant_slot *lst_find_slot_locked(const char *customer_id) {
	for (size_t i = 0; i < HOLT_LSTENANT_MAX_TENANTS; i++) {
		if (g_lst_slots[i].in_use && strcmp(g_lst_slots[i].customer_id, customer_id) == 0) {
			return &g_lst_slots[i];
		}
	}
	return NULL;
}

static lst_tenant_slot *lst_get_or_alloc_slot_locked(const char *customer_id) {
	lst_tenant_slot *slot = lst_find_slot_locked(customer_id);
	if (slot) return slot;

	for (size_t i = 0; i < HOLT_LSTENANT_MAX_TENANTS; i++) {
		if (!g_lst_slots[i].in_use) {
			slot = &g_lst_slots[i];
			break;
		}
	}
	if (!slot) {
		slot = &g_lst_slots[g_lst_evict_cursor % HOLT_LSTENANT_MAX_TENANTS];
		g_lst_evict_cursor = (g_lst_evict_cursor + 1u) % HOLT_LSTENANT_MAX_TENANTS;
	}
	memset(slot, 0, sizeof(*slot));
	slot->in_use = 1;
	snprintf(slot->customer_id, sizeof(slot->customer_id), "%s", customer_id);
	return slot;
}

static int lst_cmp_cat(const void *a, const void *b) {
	const lst_cat_entry *x = (const lst_cat_entry *)a;
	const lst_cat_entry *y = (const lst_cat_entry *)b;
	return (x->id > y->id) - (x->id < y->id);
}

static int lst_cmp_int(const void *a, const void *b) {
	int x = *(const int *)a;
	int y = *(const int *)b;
	return (x > y) - (x < y);
}

static const char *lst_skip_ws(const char *p, const char *end) {
	while (p < end && isspace((unsigned char)*p)) p++;
	return p;
}

/* Read a JSON string literal starting at opening quote; advances *pp past closing quote. */
static int lst_read_json_str(const char **pp, const char *end, char *out, size_t cap) {
	const char *p = *pp;
	if (p >= end || *p != '"') return -1;
	p++;
	size_t oi = 0;
	while (p < end && *p != '"') {
		char ch = *p++;
		if (ch == '\\') {
			if (p >= end) return -1;
			char esc = *p++;
			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'b':  ch = '\b'; break;
			case 'f':  ch = '\f'; break;
			case 'n':  ch = '\n'; break;
			case 'r':  ch = '\r'; break;
			case 't':  ch = '\t'; break;
			default:   ch = esc; break;
			}
		}
		if (out && oi + 1u < cap) {
			out[oi++] = ch;
		}
	}
	if (p >= end || *p != '"') return -1;
	if (out && cap > 0) out[oi] = '\0';
	*pp = p + 1;
	return 0;
}

/* Skip any JSON value so the parser stays synced when ignoring unrelated fields. */
static const char *lst_skip_json_val(const char *p, const char *end) {
	p = lst_skip_ws(p, end);
	if (p >= end) return NULL;
	if (*p == '"') {
		const char *cur = p;
		if (lst_read_json_str(&cur, end, NULL, 0) != 0) return NULL;
		return cur;
	}
	if (*p == '{' || *p == '[') {
		char open = *p;
		char close = (open == '{') ? '}' : ']';
		int depth = 1;
		p++;
		while (p < end && depth > 0) {
			if (*p == '"') {
				const char *cur = p;
				if (lst_read_json_str(&cur, end, NULL, 0) != 0) return NULL;
				p = cur;
				continue;
			}
			if (*p == open) depth++;
			else if (*p == close) depth--;
			p++;
		}
		return depth == 0 ? p : NULL;
	}
	while (p < end && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) p++;
	return p;
}

static int lst_parse_flat_taxonomy(const char *p, const char *end,
                                   lst_cat_entry *entries, size_t max_entries, size_t *count_out) {
	size_t n = 0;
	p = lst_skip_ws(p + 1, end);
	while (p < end && *p != '}') {
		if (*p != '"') return -1;
		char key[32];
		if (lst_read_json_str(&p, end, key, sizeof(key)) != 0) return -1;
		p = lst_skip_ws(p, end);
		if (p >= end || *p != ':') return -1;
		p = lst_skip_ws(p + 1, end);

		char val[64];
		if (p < end && *p == '"') {
			if (lst_read_json_str(&p, end, val, sizeof(val)) != 0) return -1;
			char *kend = NULL;
			long cid = strtol(key, &kend, 10);
			if (kend != key && *kend == '\0' && cid >= 0 && cid <= 1000000 && val[0] != '\0') {
				if (n < max_entries) {
					entries[n].id = (int)cid;
					snprintf(entries[n].label, sizeof(entries[n].label), "%s", val);
					n++;
				}
			}
		} else {
			p = lst_skip_json_val(p, end);
			if (!p) return -1;
		}
		p = lst_skip_ws(p, end);
		if (p < end && *p == ',') {
			p = lst_skip_ws(p + 1, end);
		}
	}
	if (p >= end || *p != '}') return -1;
	*count_out = n;
	return 0;
}

static int lst_parse_array_taxonomy(const char *p, const char *end,
                                    lst_cat_entry *entries, size_t max_entries, size_t *count_out) {
	size_t n = 0;
	p = lst_skip_ws(p + 1, end);
	while (p < end && *p != ']') {
		if (*p != '{') return -1;
		p = lst_skip_ws(p + 1, end);
		int has_id = 0;
		int cid = 0;
		char name[64] = { 0 };
		while (p < end && *p != '}') {
			if (*p != '"') return -1;
			char key[32];
			if (lst_read_json_str(&p, end, key, sizeof(key)) != 0) return -1;
			p = lst_skip_ws(p, end);
			if (p >= end || *p != ':') return -1;
			p = lst_skip_ws(p + 1, end);
			if (strcmp(key, "id") == 0 && p < end &&
			    (isdigit((unsigned char)*p) || *p == '-')) {
				char *iend = NULL;
				long v = strtol(p, &iend, 10);
				if (iend != p) {
					cid = (int)v;
					has_id = 1;
					p = iend;
				}
			} else if (strcmp(key, "name") == 0 && p < end && *p == '"') {
				if (lst_read_json_str(&p, end, name, sizeof(name)) != 0) return -1;
			} else {
				p = lst_skip_json_val(p, end);
				if (!p) return -1;
			}
			p = lst_skip_ws(p, end);
			if (p < end && *p == ',') p = lst_skip_ws(p + 1, end);
		}
		if (p >= end || *p != '}') return -1;
		p++;
		if (has_id && cid >= 0 && name[0] != '\0' && n < max_entries) {
			entries[n].id = cid;
			snprintf(entries[n].label, sizeof(entries[n].label), "%s", name);
			n++;
		}
		p = lst_skip_ws(p, end);
		if (p < end && *p == ',') p = lst_skip_ws(p + 1, end);
	}
	if (p >= end || *p != ']') return -1;
	*count_out = n;
	return 0;
}

int holt_fp_lstenant_parse_taxonomy(const char *customer_id, const char *json, size_t len) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id) || !json || len == 0) {
		return -1;
	}
	const char *end = json + len;
	const char *p = lst_skip_ws(json, end);
	if (p >= end) return -1;

	lst_cat_entry *tmp = (lst_cat_entry *)malloc(sizeof(*tmp) * HOLT_LSTENANT_MAX_CATS);
	if (!tmp) return -1;
	size_t n = 0;
	int rc = -1;
	if (*p == '{') {
		rc = lst_parse_flat_taxonomy(p, end, tmp, HOLT_LSTENANT_MAX_CATS, &n);
	} else if (*p == '[') {
		rc = lst_parse_array_taxonomy(p, end, tmp, HOLT_LSTENANT_MAX_CATS, &n);
	}
	if (rc != 0) {
		free(tmp);
		return -1;
	}

	if (n > 1u) {
		qsort(tmp, n, sizeof(tmp[0]), lst_cmp_cat);
	}

	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_get_or_alloc_slot_locked(customer_id);
	memcpy(slot->tax, tmp, n * sizeof(tmp[0]));
	slot->tax_count = n;
	slot->tax_loaded = 1;
	slot->tax_expires_ms = lst_mono_ms() + HOLT_LSTENANT_TTL_MS;
	pthread_mutex_unlock(&g_lst_mu);

	free(tmp);
	return (int)n;
}

const char *holt_fp_lstenant_lookup_cached(const char *customer_id, int id,
                                           char *scratch, size_t cap) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id) || !scratch || cap == 0) {
		return NULL;
	}
	if (id == 0) return NULL;

	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_find_slot_locked(customer_id);
	if (!slot || !slot->tax_loaded || slot->tax_count == 0) {
		pthread_mutex_unlock(&g_lst_mu);
		return NULL;
	}
	size_t lo = 0;
	size_t hi = slot->tax_count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (slot->tax[mid].id == id) {
			snprintf(scratch, cap, "%s", slot->tax[mid].label);
			pthread_mutex_unlock(&g_lst_mu);
			return scratch;
		}
		if (slot->tax[mid].id < id) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	pthread_mutex_unlock(&g_lst_mu);
	return NULL;
}

const char *holt_fp_lstenant_cat_name(const char *customer_id, int id,
                                      char *scratch, size_t cap) {
	if (id == 0) return "Unknown";

	const char *cid = (customer_id && customer_id[0]) ? customer_id
	                                                  : HOLT_LSTENANT_DEFAULT_CUSTOMER_ID;
	if (!holt_fp_lstenant_valid_customer_id(cid)) {
		return "Unknown";
	}

	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_find_slot_locked(cid);
	if (slot && slot->tax_loaded) {
		size_t lo = 0;
		size_t hi = slot->tax_count;
		while (lo < hi) {
			size_t mid = lo + (hi - lo) / 2u;
			if (slot->tax[mid].id == id) {
				if (scratch && cap > 0) {
					snprintf(scratch, cap, "%s", slot->tax[mid].label);
					pthread_mutex_unlock(&g_lst_mu);
					return scratch;
				}
				pthread_mutex_unlock(&g_lst_mu);
				return "Unknown";
			}
			if (slot->tax[mid].id < id) {
				lo = mid + 1u;
			} else {
				hi = mid;
			}
		}
		pthread_mutex_unlock(&g_lst_mu);
		return "Unknown";
	}
	pthread_mutex_unlock(&g_lst_mu);

	/*
	 * Only the active default tenant (62-2124-A000) has a compiled-in fallback.
	 * Unloaded non-default tenants return "Unknown" so a missing fetch never
	 * emits another tenant's vocabulary.
	 */
	if (strcmp(cid, HOLT_LSTENANT_DEFAULT_CUSTOMER_ID) == 0) {
		return holt_fp_lightspeed_default_cat_name(id);
	}
	return "Unknown";
}

/* Locate a key's value inside a JSON object starting at '{'. */
static const char *lst_obj_find_key(const char *obj, const char *end, const char *want_key) {
	const char *p = lst_skip_ws(obj, end);
	if (p >= end || *p != '{') return NULL;
	p = lst_skip_ws(p + 1, end);
	while (p < end && *p != '}') {
		if (*p != '"') return NULL;
		char key[64];
		if (lst_read_json_str(&p, end, key, sizeof(key)) != 0) return NULL;
		p = lst_skip_ws(p, end);
		if (p >= end || *p != ':') return NULL;
		p = lst_skip_ws(p + 1, end);
		if (strcmp(key, want_key) == 0) {
			return p;
		}
		p = lst_skip_json_val(p, end);
		if (!p) return NULL;
		p = lst_skip_ws(p, end);
		if (p < end && *p == ',') p = lst_skip_ws(p + 1, end);
	}
	return NULL;
}

/*
 * Parse block_page_settings.json and cache the district name under
 * customer_id. The payload looks like
 *   {"categories":{...},"block_screen_color":"#00cc44",
 *    "block_screen_name":"Evergreen Public Schools"}
 * Returns 0 on success, -1 when the payload has no usable name.
 */
int holt_fp_lstenant_parse_blockpage(const char *customer_id, const char *body, size_t len) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id) || !body || len == 0) return -1;

	const char *end = body + len;
	const char *p = lst_obj_find_key(body, end, "block_screen_name");
	if (!p || p >= end || *p != '"') return -1;

	char name[HOLT_LSTENANT_DISTRICT_MAX];
	if (lst_read_json_str(&p, end, name, sizeof(name)) != 0) return -1;
	if (!name[0]) return -1;

	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_get_or_alloc_slot_locked(customer_id);
	snprintf(slot->district, sizeof(slot->district), "%s", name);
	slot->district_loaded = 1;
	pthread_mutex_unlock(&g_lst_mu);
	return 0;
}

/*
 * Copy the cached district name for customer_id into out.
 * Returns 0 on success, -1 when the tenant was never fetched or out is too
 * small. The name is copied rather than returned as a pointer because the
 * cache slot can be evicted and reused while the caller still holds it.
 */
int holt_fp_lstenant_district_copy(const char *customer_id, char *out, size_t out_cap) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id) || !out || out_cap == 0) return -1;

	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_find_slot_locked(customer_id);
	int ret = -1;
	if (slot && slot->district_loaded && slot->district[0]) {
		snprintf(out, out_cap, "%s", slot->district);
		ret = 0;
	}
	pthread_mutex_unlock(&g_lst_mu);
	return ret;
}


int holt_fp_lstenant_parse_policy(const char *customer_id, const char *json, size_t len) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id) || !json || len == 0) {
		return -1;
	}
	const char *end = json + len;
	const char *cf = lst_obj_find_key(json, end, "content_filter");
	if (!cf) return -1;
	const char *cats = lst_obj_find_key(cf, end, "categories");
	if (!cats) return -1;
	const char *blocked = lst_obj_find_key(cats, end, "blocked");
	if (!blocked || *blocked != '[') return -1;

	int ids[HOLT_LSTENANT_MAX_CATS];
	size_t n = 0;
	const char *p = lst_skip_ws(blocked + 1, end);
	while (p < end && *p != ']') {
		if (!isdigit((unsigned char)*p) && *p != '-') return -1;
		char *iend = NULL;
		long v = strtol(p, &iend, 10);
		if (iend == p) return -1;
		if (v >= 0 && v <= 1000000 && n < HOLT_LSTENANT_MAX_CATS) {
			ids[n++] = (int)v;
		}
		p = lst_skip_ws(iend, end);
		if (p < end && *p == ',') {
			p = lst_skip_ws(p + 1, end);
		}
	}
	if (p >= end || *p != ']') return -1;

	if (n > 1u) {
		qsort(ids, n, sizeof(ids[0]), lst_cmp_int);
		size_t uniq = 1u;
		for (size_t i = 1u; i < n; i++) {
			if (ids[i] != ids[uniq - 1u]) {
				ids[uniq++] = ids[i];
			}
		}
		n = uniq;
	}

	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_get_or_alloc_slot_locked(customer_id);
	if (n > 0) {
		memcpy(slot->blocked_ids, ids, n * sizeof(ids[0]));
	}
	slot->blocked_count = n;
	slot->policy_loaded = 1;
	slot->policy_expires_ms = lst_mono_ms() + HOLT_LSTENANT_TTL_MS;
	pthread_mutex_unlock(&g_lst_mu);

	return (int)n;
}

int holt_fp_lstenant_policy_is_blocked(const char *customer_id, int id) {
	const char *cid = (customer_id && customer_id[0]) ? customer_id
	                                                  : HOLT_LSTENANT_DEFAULT_CUSTOMER_ID;
	if (!holt_fp_lstenant_valid_customer_id(cid)) return -1;

	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_find_slot_locked(cid);
	/* An empty policy list falls back to the static table rather than erroring or over-allowing. */
	if (!slot || !slot->policy_loaded || slot->blocked_count == 0) {
		pthread_mutex_unlock(&g_lst_mu);
		return -1;
	}
	size_t lo = 0;
	size_t hi = slot->blocked_count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (slot->blocked_ids[mid] == id) {
			pthread_mutex_unlock(&g_lst_mu);
			return 1;
		}
		if (slot->blocked_ids[mid] < id) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	pthread_mutex_unlock(&g_lst_mu);
	return 0;
}

/*
 * Fallback blocked list, used only when the tenant policy could not be loaded.
 * Every id here is blocked in at least one live tenant policy checked on
 * 2026-12-20 (62-2124-A000, 62-2201-A000, 60-4811-A000). An id that no known
 * tenant blocks must not appear here: the fallback would then report a block
 * the vendor never makes. Id 103 (adult.lifestyles) is absent for that
 * reason: none of the three known tenants blocks it.
 */
int holt_fp_lstenant_static_is_blocked(int id) {
	switch (id) {
	case 2:
	case 4:
	case 8:
	case 12:
	case 21:
	case 28:
	case 31:
	case 32:
	case 33:
	case 39:
	case 42:
	case 55:
	case 66:
	case 67:
	case 70:
	case 94:
	case 100:
	case 101:
	case 102:
	case 118:
	case 126:
	case 134:
	case 137:
	case 1003:
		return 1;
	default:
		return 0;
	}
}

static int lst_is_generic_deny_label(const char *label) {
	if (!label || !label[0]) return 1;
	return strcasecmp(label, "Deny") == 0 ||
	       strcasecmp(label, "Blocked") == 0 ||
	       strcasecmp(label, "Block") == 0 ||
	       strcasecmp(label, "Custom Block") == 0 ||
	       strcasecmp(label, "Lockout Custom Block List") == 0 ||
	       strcasecmp(label, "Access Denied") == 0 ||
	       strcasecmp(label, "Local Block") == 0;
}

static const char *lst_strip_tenant_prefix(const char *s) {
	static const char *const k_prefixes[] = {
		"EvergreenPS ",
		"Evergreen PS ",
		"Evergreen ",
		"BSD ",
		"Stafford ",
		"SCPS ",
	};
	for (size_t i = 0; i < sizeof(k_prefixes) / sizeof(k_prefixes[0]); i++) {
		size_t plen = strlen(k_prefixes[i]);
		if (strncasecmp(s, k_prefixes[i], plen) == 0 && s[plen] != '\0') {
			return s + plen;
		}
	}
	return s;
}

static void lst_format_label(const char *raw, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return;
	out[0] = '\0';
	if (!raw || !raw[0]) return;

	const char *s = lst_strip_tenant_prefix(raw);

	if (strcasecmp(s, "Deny") == 0) {
		snprintf(out, out_cap, "Blocked");
		return;
	}

	static const struct { const char *slug; const char *label; } k_pretty[] = {
		{ "porn",                     "Pornography" },
		{ "porn.illicit",             "Illicit Pornography" },
		{ "youtube",                  "YouTube" },
		{ "audio-video",              "Audio & Video" },
		{ "kids_and_teens",           "Kids & Teens" },
		{ "kids_and_teens.chat",      "Kids & Teens Chat" },
		{ "entertainment.radio_and_tv", "Radio & TV" },
		{ "security.proxy",           "Security / Proxy" },
		{ "security.warez",           "Warez / Hacking" },
		{ "security.malware",         "Malware" },
		{ "security.shorteners",      "URL Shorteners" },
		{ "security.translators",     "Translators" },
		{ "security.nettools",        "Network Tools" },
		{ "forums.p2p",               "P2P" },
		{ "forums.im",                "Instant Messaging" },
		{ "forums.email",             "Email" },
		{ "forums.blogs",             "Blogs" },
		{ "forums.social_networking", "Social Networking" },
		{ "forums.dating",            "Dating" },
		{ "forums.personals",         "Personals" },
		{ "forums.newsgroups",        "Newsgroups" },
		{ "business.finance",         "Finance" },
		{ "business.jobs",            "Jobs" },
		{ "business.real_estate",     "Real Estate" },
		{ "computers.filehosting",    "File Hosting" },
		{ "computers.storage",        "Cloud Storage" },
		{ "computers.analytics",      "Web Analytics" },
		{ "ai.generative",            "Generative AI" },
		{ "ai.detective",             "AI Detective" },
		{ "artificial_intelligence",  "Artificial Intelligence" },
		{ "access-denied",            "Access Denied" },
		{ "local-allow",              "Local Allow" },
		{ "local-block",              "Local Block" },
	};
	for (size_t i = 0; i < sizeof(k_pretty) / sizeof(k_pretty[0]); i++) {
		if (strcasecmp(s, k_pretty[i].slug) == 0) {
			snprintf(out, out_cap, "%s", k_pretty[i].label);
			return;
		}
	}

	int has_upper = 0;
	for (const char *p = s; *p; p++) {
		if (*p >= 'A' && *p <= 'Z') {
			has_upper = 1;
			break;
		}
	}
	if (has_upper) {
		snprintf(out, out_cap, "%s", s);
		return;
	}

	/* Lowercase slug: convert '.', '_', '-' to spaces and title-case words. */
	size_t n = 0;
	int cap_next = 1;
	for (const unsigned char *p = (const unsigned char *)s; *p && n + 1u < out_cap; p++) {
		if (*p == '.' || *p == '_' || *p == '-' || *p == ' ') {
			if (n > 0 && out[n - 1u] != ' ') {
				out[n++] = ' ';
			}
			cap_next = 1;
		} else {
			out[n++] = cap_next ? (char)toupper(*p) : (char)*p;
			cap_next = 0;
		}
	}
	out[n] = '\0';
}

int holt_fp_lstenant_parse_reply(const char *customer_id, const char *body, size_t len,
                                 holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (!body || len == 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Lightspeed empty reply");
		return -1;
	}

	const char *end = body + len;
	int cat_ids[16];
	size_t ncats = 0;

	const char *cats_p = lst_obj_find_key(body, end, "cats");
	if (cats_p && *cats_p == '[') {
		cats_p = lst_skip_ws(cats_p + 1, end);
		while (cats_p < end && *cats_p != ']' && ncats < 16u) {
			if (!isdigit((unsigned char)*cats_p) && *cats_p != '-') break;
			char *iend = NULL;
			long v = strtol(cats_p, &iend, 10);
			if (iend == cats_p) break;
			cat_ids[ncats++] = (int)v;
			cats_p = lst_skip_ws(iend, end);
			if (cats_p < end && *cats_p == ',') {
				cats_p = lst_skip_ws(cats_p + 1, end);
			}
		}
	}
	if (ncats == 0) {
		const char *cat_p = lst_obj_find_key(body, end, "cat");
		if (cat_p && (isdigit((unsigned char)*cat_p) || *cat_p == '-')) {
			char *iend = NULL;
			long v = strtol(cat_p, &iend, 10);
			if (iend != cat_p) {
				cat_ids[ncats++] = (int)v;
			}
		}
	}
	if (ncats == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Lightspeed missing category");
		return -1;
	}

	int any_blocked = 0;
	int all_zero = 1;
	char blocked_name[64] = { 0 };
	char first_specific[64] = { 0 };
	char joined[128] = { 0 };
	size_t jpos = 0;
	size_t jcount = 0;

	for (size_t i = 0; i < ncats; i++) {
		int cid = cat_ids[i];
		if (cid != 0) all_zero = 0;

		char scratch[64];
		const char *resolved = holt_fp_lstenant_cat_name(customer_id, cid, scratch, sizeof(scratch));
		char label[64];
		if (cid == 0) {
			snprintf(label, sizeof(label), "Unrated");
		} else if (resolved && strcmp(resolved, "Unknown") != 0) {
			lst_format_label(resolved, label, sizeof(label));
		} else {
			snprintf(label, sizeof(label), "Category %d", cid);
		}

		if (cid != 0 && !first_specific[0] && !lst_is_generic_deny_label(label) &&
		    strncmp(label, "Category ", 9) != 0) {
			snprintf(first_specific, sizeof(first_specific), "%s", label);
		}

		int is_blocked = 0;
		if (cid != 0) {
			int pol = holt_fp_lstenant_policy_is_blocked(customer_id, cid);
			is_blocked = (pol >= 0) ? pol : holt_fp_lstenant_static_is_blocked(cid);
		}

		if (is_blocked) {
			if (!any_blocked) {
				any_blocked = 1;
				snprintf(blocked_name, sizeof(blocked_name), "%s", label);
			} else if (lst_is_generic_deny_label(blocked_name) &&
			           !lst_is_generic_deny_label(label)) {
				snprintf(blocked_name, sizeof(blocked_name), "%s", label);
			}
		}
		if (jcount < 3u) {
			int w = snprintf(joined + jpos, sizeof(joined) - jpos, "%s%s",
			                 jcount ? ", " : "", label);
			if (w > 0 && (size_t)w < sizeof(joined) - jpos) {
				jpos += (size_t)w;
				jcount++;
			}
		}
	}

	if (all_zero) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unrated");
	} else if (any_blocked) {
		out->verdict = HOLT_VERDICT_BLOCK;
		if (lst_is_generic_deny_label(blocked_name) && first_specific[0]) {
			snprintf(out->category, sizeof(out->category), "%s", first_specific);
		} else {
			snprintf(out->category, sizeof(out->category), "%s",
			         blocked_name[0] ? blocked_name : "Blocked");
		}
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", joined[0] ? joined : "Allowed");
	}
	return 0;
}

static int lst_b64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len) {
	static const int8_t dec[128] = {
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
		52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
		-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
		15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
		-1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
		41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1
	};
	if (!in || !out || !out_len) return -1;
	size_t n = 0;
	int val = 0;
	int valb = -8;
	for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
		if (*p == '\r' || *p == '\n') continue;
		if (*p == '=') break;
		if (*p >= 128u || dec[*p] < 0) return -1;
		val = (val << 6) + dec[*p];
		valb += 6;
		if (valb >= 0) {
			if (n >= out_cap) return -1;
			out[n++] = (uint8_t)((val >> valb) & 0xFF);
			valb -= 8;
		}
	}
	*out_len = n;
	return 0;
}

int holt_fp_lstenant_pubkey_bytes(uint8_t out[32], size_t *out_len) {
	if (!out) return -1;
	size_t n = 0;
	if (lst_b64_decode(HOLT_LSTENANT_PUBKEY_B64, out, 32u, &n) != 0) {
		if (out_len) *out_len = 0;
		return -1;
	}
	if (out_len) *out_len = n;
	return (n == 32u) ? 0 : -1;
}

typedef struct lst_canon_kv {
	const char *key;
	size_t klen;
	const char *val;
	size_t vlen;
} lst_canon_kv;

static int lst_cmp_canon_kv(const void *a, const void *b) {
	const lst_canon_kv *x = (const lst_canon_kv *)a;
	const lst_canon_kv *y = (const lst_canon_kv *)b;
	size_t minl = x->klen < y->klen ? x->klen : y->klen;
	int c = memcmp(x->key, y->key, minl);
	if (c != 0) return c;
	return (x->klen > y->klen) - (x->klen < y->klen);
}

static int lst_canon_append(char *out, size_t out_cap, size_t *pos, const char *s, size_t slen) {
	if (*pos + slen + 1u > out_cap) return -1;
	memcpy(out + *pos, s, slen);
	*pos += slen;
	out[*pos] = '\0';
	return 0;
}

static int lst_canon_emit(const char *p, const char *end, int drop_sig,
                          char *out, size_t out_cap, size_t *pos) {
	p = lst_skip_ws(p, end);
	if (p >= end) return -1;

	if (*p == '{') {
		lst_canon_kv kvs[64];
		size_t nkv = 0;
		p = lst_skip_ws(p + 1, end);
		while (p < end && *p != '}') {
			if (*p != '"' || nkv >= 64u) return -1;
			const char *ks = p + 1;
			const char *ke = lst_skip_json_val(p, end);
			if (!ke || ke <= ks) return -1;
			size_t klen = (size_t)((ke - 1) - ks);
			p = lst_skip_ws(ke, end);
			if (p >= end || *p != ':') return -1;
			const char *vs = lst_skip_ws(p + 1, end);
			const char *ve = lst_skip_json_val(vs, end);
			if (!ve) return -1;
			if (!(drop_sig && klen == 9u && memcmp(ks, "signature", 9) == 0)) {
				kvs[nkv].key = ks;
				kvs[nkv].klen = klen;
				kvs[nkv].val = vs;
				kvs[nkv].vlen = (size_t)(ve - vs);
				nkv++;
			}
			p = lst_skip_ws(ve, end);
			if (p < end && *p == ',') p = lst_skip_ws(p + 1, end);
		}
		if (p >= end || *p != '}') return -1;
		if (nkv > 1u) {
			qsort(kvs, nkv, sizeof(kvs[0]), lst_cmp_canon_kv);
		}
		if (lst_canon_append(out, out_cap, pos, "{", 1u) != 0) return -1;
		for (size_t i = 0; i < nkv; i++) {
			if (i > 0 && lst_canon_append(out, out_cap, pos, ",", 1u) != 0) return -1;
			if (lst_canon_append(out, out_cap, pos, "\"", 1u) != 0 ||
			    lst_canon_append(out, out_cap, pos, kvs[i].key, kvs[i].klen) != 0 ||
			    lst_canon_append(out, out_cap, pos, "\":", 2u) != 0) {
				return -1;
			}
			if (lst_canon_emit(kvs[i].val, kvs[i].val + kvs[i].vlen, 0, out, out_cap, pos) != 0) {
				return -1;
			}
		}
		return lst_canon_append(out, out_cap, pos, "}", 1u);
	}

	if (*p == '[') {
		if (lst_canon_append(out, out_cap, pos, "[", 1u) != 0) return -1;
		p = lst_skip_ws(p + 1, end);
		size_t idx = 0;
		while (p < end && *p != ']') {
			if (idx > 0 && lst_canon_append(out, out_cap, pos, ",", 1u) != 0) return -1;
			const char *ve = lst_skip_json_val(p, end);
			if (!ve) return -1;
			if (lst_canon_emit(p, ve, 0, out, out_cap, pos) != 0) return -1;
			idx++;
			p = lst_skip_ws(ve, end);
			if (p < end && *p == ',') p = lst_skip_ws(p + 1, end);
		}
		if (p >= end || *p != ']') return -1;
		return lst_canon_append(out, out_cap, pos, "]", 1u);
	}

	const char *ve = lst_skip_json_val(p, end);
	if (!ve) return -1;
	return lst_canon_append(out, out_cap, pos, p, (size_t)(ve - p));
}

int holt_fp_lstenant_canonical_signed_json(const char *body, size_t len,
                                           char *out, size_t out_cap, size_t *out_len) {
	if (!body || len == 0 || !out || out_cap == 0) return -1;
	size_t pos = 0;
	out[0] = '\0';
	if (lst_canon_emit(body, body + len, 1, out, out_cap, &pos) != 0) {
		out[0] = '\0';
		if (out_len) *out_len = 0;
		return -1;
	}
	if (out_len) *out_len = pos;
	return 0;
}

int holt_fp_lstenant_reply_matches_nonce(const char *body, size_t len,
                                         const char *expected_nonce) {
	if (!body || len == 0 || !expected_nonce || !expected_nonce[0]) return 0;
	const char *end = body + len;

	const char *act_p = lst_obj_find_key(body, end, "action");
	if (!act_p || *act_p != '"') return 0;
	char action[32];
	if (lst_read_json_str(&act_p, end, action, sizeof(action)) != 0 ||
	    strcmp(action, "host_lookup") != 0) {
		return 0;
	}

	const char *nonce_p = lst_obj_find_key(body, end, "nonce");
	if (!nonce_p || *nonce_p != '"') return 0;
	char nonce[128];
	if (lst_read_json_str(&nonce_p, end, nonce, sizeof(nonce)) != 0) return 0;
	return strcmp(nonce, expected_nonce) == 0 ? 1 : 0;
}

int holt_fp_lstenant_parse_reply_checked(const char *customer_id, const char *expected_nonce,
                                         const char *body, size_t len,
                                         holt_filter_result *out) {
	if (!out) return -1;
	if (!holt_fp_lstenant_reply_matches_nonce(body, len, expected_nonce)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Lightspeed nonce mismatch");
		return -1;
	}
	return holt_fp_lstenant_parse_reply(customer_id, body, len, out);
}

void holt_fp_lstenant_cache_clear(void) {
	pthread_mutex_lock(&g_lst_mu);
	memset(g_lst_slots, 0, sizeof(g_lst_slots));
	g_lst_evict_cursor = 0;
	pthread_mutex_unlock(&g_lst_mu);
}

#ifdef HOLT_HAVE_CURL

typedef struct lst_http_buf {
	char *data;
	size_t len;
	size_t cap;
	int overflowed;
} lst_http_buf;

static size_t lst_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	lst_http_buf *rb = (lst_http_buf *)userdata;
	size_t total = size * nmemb;
	if (rb->len + total >= rb->cap) {
		rb->overflowed = 1;
		return 0;
	}
	memcpy(rb->data + rb->len, ptr, total);
	rb->len += total;
	rb->data[rb->len] = '\0';
	return total;
}

int holt_fp_lstenant_load_taxonomy(const char *customer_id) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id)) return -1;

	uint64_t now = lst_mono_ms();
	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_get_or_alloc_slot_locked(customer_id);
	if (slot->tax_loaded && now < slot->tax_expires_ms) {
		pthread_mutex_unlock(&g_lst_mu);
		return 0;
	}
	if (!slot->tax_loaded && now < slot->tax_expires_ms) {
		/* Backoff window after a recent fetch failure prevents S3 stampedes. */
		pthread_mutex_unlock(&g_lst_mu);
		return -1;
	}
	slot->tax_expires_ms = now + HOLT_LSTENANT_FAIL_BACKOFF_MS;
	pthread_mutex_unlock(&g_lst_mu);

	char url[256];
	if (holt_fp_lstenant_taxonomy_url(customer_id, url, sizeof(url)) != 0) {
		return -1;
	}

	char *body = (char *)malloc(HOLT_LSTENANT_TAX_MAX_CAP);
	if (!body) return -1;
	body[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(body);
		return -1;
	}

	lst_http_buf rb = { .data = body, .len = 0, .cap = HOLT_LSTENANT_TAX_MAX_CAP, .overflowed = 0 };
	struct curl_slist *hdrs = curl_slist_append(NULL, "Accept: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, LST_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, lst_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, LST_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, LST_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	int ret = -1;
	if (rc == CURLE_OK && status == 200 && !rb.overflowed && rb.len > 0) {
		if (holt_fp_lstenant_parse_taxonomy(customer_id, rb.data, rb.len) >= 0) {
			ret = 0;
		}
	}
	free(body);
	return ret;
}

/*
 * Fetch block_page_settings.json for the tenant and cache its district name.
 * A failure here is not fatal: the district name is a diagnostic label, and
 * the taxonomy and policy paths work without it.
 */
int holt_fp_lstenant_load_blockpage(const char *customer_id) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id)) return -1;

	uint64_t now = lst_mono_ms();
	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_get_or_alloc_slot_locked(customer_id);
	if (slot->district_loaded) {
		pthread_mutex_unlock(&g_lst_mu);
		return 0;
	}
	pthread_mutex_unlock(&g_lst_mu);

	char url[256];
	if (holt_fp_lstenant_blockpage_url(customer_id, url, sizeof(url)) != 0) {
		return -1;
	}

	char *body = (char *)malloc(HOLT_LSTENANT_TAX_MAX_CAP);
	if (!body) return -1;
	body[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(body);
		return -1;
	}

	lst_http_buf rb = { .data = body, .len = 0, .cap = HOLT_LSTENANT_TAX_MAX_CAP, .overflowed = 0 };
	struct curl_slist *hdrs = curl_slist_append(NULL, "Accept: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, LST_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, lst_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, LST_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, LST_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	int ret = -1;
	if (rc == CURLE_OK && status == 200 && !rb.overflowed && rb.len > 0) {
		if (holt_fp_lstenant_parse_blockpage(customer_id, rb.data, rb.len) == 0) {
			ret = 0;
		}
	}
	free(body);
	(void)now;
	return ret;
}

int holt_fp_lstenant_load_policy(const char *customer_id) {
	if (!holt_fp_lstenant_valid_customer_id(customer_id)) return -1;

	uint64_t now = lst_mono_ms();
	pthread_mutex_lock(&g_lst_mu);
	lst_tenant_slot *slot = lst_get_or_alloc_slot_locked(customer_id);
	if (slot->policy_loaded && now < slot->policy_expires_ms) {
		pthread_mutex_unlock(&g_lst_mu);
		return 0;
	}
	if (!slot->policy_loaded && now < slot->policy_expires_ms) {
		pthread_mutex_unlock(&g_lst_mu);
		return -1;
	}
	slot->policy_expires_ms = now + HOLT_LSTENANT_FAIL_BACKOFF_MS;
	pthread_mutex_unlock(&g_lst_mu);

	const char *api_key = holt_cred_get("HOLT_LIGHTSPEED_API_KEY");
	if (!api_key || !api_key[0]) api_key = HOLT_LSTENANT_DEFAULT_API_KEY;

	char key_hdr[256];
	char cid_hdr[128];
	int kn = snprintf(key_hdr, sizeof(key_hdr), "x-api-key: %s", api_key);
	int cn = snprintf(cid_hdr, sizeof(cid_hdr), "customerid: %s", customer_id);
	if (kn <= 0 || (size_t)kn >= sizeof(key_hdr) || cn <= 0 || (size_t)cn >= sizeof(cid_hdr)) {
		return -1;
	}

	static const char req_body[] =
	    "{\"userEmail\":\"s@example.edu\",\"directoryUsername\":\"s\","
	    "\"upn\":\"s@example.edu\",\"platform\":\"cros\",\"udid\":\"s\","
	    "\"lastPolicyEpochMS\":0,\"public_key\":\"" HOLT_LSTENANT_PUBKEY_B64 "\","
	    "\"agent_version\":\"" HOLT_LSTENANT_AGENT_VERSION "\"}";

	char *body = (char *)malloc(HOLT_LSTENANT_POLICY_MAX_CAP);
	if (!body) return -1;
	body[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) {
		free(body);
		return -1;
	}

	lst_http_buf rb = {
		.data = body,
		.len = 0,
		.cap = HOLT_LSTENANT_POLICY_MAX_CAP,
		.overflowed = 0,
	};
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, key_hdr);
	hdrs = curl_slist_append(hdrs, cid_hdr);
	hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
	hdrs = curl_slist_append(hdrs, "Accept: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, HOLT_LSTENANT_POLICY_URL);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, LST_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)(sizeof(req_body) - 1u));
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, lst_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, LST_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, LST_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	int ret = -1;
	if (rc == CURLE_OK && status == 200 && !rb.overflowed && rb.len > 0) {
		if (holt_fp_lstenant_parse_policy(customer_id, rb.data, rb.len) >= 0) {
			ret = 0;
		}
	}
	free(body);
	return ret;
}

#else

int holt_fp_lstenant_load_taxonomy(const char *customer_id) {
	(void)customer_id;
	return -1;
}

int holt_fp_lstenant_load_policy(const char *customer_id) {
	(void)customer_id;
	return -1;
}

int holt_fp_lstenant_load_blockpage(const char *customer_id) {
	(void)customer_id;
	return -1;
}

#endif /* HOLT_HAVE_CURL */

int holt_fp_lightspeed2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *customer_id = holt_cred_get("HOLT_LIGHTSPEED2_CUSTOMER_ID");
	if (!customer_id || !customer_id[0]) customer_id = HOLT_LSTENANT2_CUSTOMER_ID;
	const char *agent_id = holt_cred_get("HOLT_LIGHTSPEED2_AGENT_ID");
	if (!agent_id || !agent_id[0]) agent_id = HOLT_LSTENANT_DEFAULT_AGENT_ID;

	int rc = holt_fp_lightspeed_check_tenant(customer_id, agent_id, host, out);
	if (rc == 0 && out) {
		const char *suffix = strstr(out->source, "unverified") ? "lightspeed-ws-b-unverified"
		                                                       : "lightspeed-ws-b";
		snprintf(out->source, sizeof(out->source), "%s", suffix);
	}
	return rc;
}

int holt_fp_lightspeed3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *customer_id = holt_cred_get("HOLT_LIGHTSPEED3_CUSTOMER_ID");
	if (!customer_id || !customer_id[0]) customer_id = HOLT_LSTENANT3_CUSTOMER_ID;
	const char *agent_id = holt_cred_get("HOLT_LIGHTSPEED3_AGENT_ID");
	if (!agent_id || !agent_id[0]) agent_id = HOLT_LSTENANT_DEFAULT_AGENT_ID;

	int rc = holt_fp_lightspeed_check_tenant(customer_id, agent_id, host, out);
	if (rc == 0 && out) {
		const char *suffix = strstr(out->source, "unverified") ? "lightspeed-ws-c-unverified"
		                                                       : "lightspeed-ws-c";
		snprintf(out->source, sizeof(out->source), "%s", suffix);
	}
	return rc;
}
