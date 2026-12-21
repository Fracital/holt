/*
 * src/c/filter_probe_imtlazarus.c - IMTLazarus offline category list probe.
 *
 * The IMTLazarus extension ships its forced block caches as plain JS arrays in
 * bl/categories.js. Each array is a list of domains the extension blocks, and
 * the extension matches a hostname by walking the parent-domain suffixes of the
 * host (its get_domain_subniveles helper), so a hit on "example.com" also
 * blocks "www.example.com".
 *
 * The list carries no adult categories. It covers gambling, dating, drugs,
 * violence, weapons, social networks, games, shopping, entertainment, fashion
 * and education.
 */
#include "filter_probe_imtlazarus.h"

#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IMT_CAT_COUNT 11

typedef struct {
	const char *array_name; /* The JS array name in categories.js */
	const char *label;      /* The category name holt reports */
} imt_cat_def;

static const imt_cat_def g_imt_cats[IMT_CAT_COUNT] = {
	{ "local_forced_caches_block_gambling_list", "Gambling" },
	{ "local_forced_caches_block_dating_list", "Dating" },
	{ "local_forced_caches_block_drugs_list", "Drugs" },
	{ "local_forced_caches_block_violence_list", "Violence" },
	{ "local_forced_caches_block_weapon_list", "Weapons" },
	{ "local_forced_caches_block_socialnet_list", "Social Media" },
	{ "local_forced_caches_block_games_list", "Gaming" },
	{ "local_forced_caches_block_shopping_list", "Shopping" },
	{ "local_forced_caches_block_entertainment_list", "Entertainment" },
	{ "local_forced_caches_block_fashionbeauty_list", "Fashion" },
	{ "local_forced_caches_education_list", "Education" },
};

/* Open-addressed hash set of domains, one per category (~501k domains total). */
typedef struct {
	char **slots; /* Domain strings, NULL when empty */
	size_t cap;   /* Always a power of two */
	size_t count;
} imt_set;

/* State values: 0 = uninitialized, 1 = loaded, -1 = list missing/unreadable. */
static pthread_mutex_t g_imt_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int g_imt_state = 0;
static imt_set g_imt_sets[IMT_CAT_COUNT];
static char g_imt_missing_path[512];

static int imt_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	size_t n = strlen(host);
	if (n > 253u) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)host[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (host[0] == '.' || host[0] == '-' || host[n - 1u] == '.' || host[n - 1u] == '-') return 0;
	return 1;
}

static uint64_t imt_hash(const char *s) {
	uint64_t h = 1469598103934665603ull; /* FNV-1a */
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		h ^= (uint64_t)*p;
		h *= 1099511628211ull;
	}
	return h;
}

static int imt_set_init(imt_set *set, size_t cap) {
	set->slots = calloc(cap, sizeof(char *));
	if (!set->slots) return -1;
	set->cap = cap;
	set->count = 0;
	return 0;
}

static void imt_set_free(imt_set *set) {
	if (!set) return;
	if (set->slots) {
		for (size_t i = 0; i < set->cap; i++) {
			free(set->slots[i]);
		}
		free(set->slots);
	}
	set->slots = NULL;
	set->cap = 0;
	set->count = 0;
}

static void imt_free_all_sets(void) {
	for (int c = 0; c < IMT_CAT_COUNT; c++) {
		imt_set_free(&g_imt_sets[c]);
	}
}

static int imt_set_grow(imt_set *set) {
	size_t new_cap = set->cap * 2u;
	char **ns = calloc(new_cap, sizeof(char *));
	if (!ns) return -1;
	for (size_t i = 0; i < set->cap; i++) {
		if (!set->slots[i]) continue;
		size_t j = (size_t)(imt_hash(set->slots[i]) & (new_cap - 1u));
		while (ns[j]) j = (j + 1u) & (new_cap - 1u);
		ns[j] = set->slots[i];
	}
	free(set->slots);
	set->slots = ns;
	set->cap = new_cap;
	return 0;
}

/* Reject malformed entries in categories.js (such as "??"-prefixed hosts or
 * DNS service labels such as _tcp) so they cannot pollute the lookup set. */
static int imt_valid_domain(const char *d, size_t len) {
	if (len == 0 || len > 253u) return 0;
	if (d[0] == '.' || d[len - 1u] == '.') return 0;
	size_t label_len = 0;
	for (size_t i = 0; i < len; i++) {
		char c = d[i];
		if (c == '.') {
			if (label_len == 0) return 0;
			label_len = 0;
			continue;
		}
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '-')) {
			return 0;
		}
		label_len++;
	}
	return label_len > 0;
}

static int imt_set_add(imt_set *set, const char *domain, size_t len) {
	if (!imt_valid_domain(domain, len)) return 0;
	if ((set->count + 1u) * 10u >= set->cap * 7u) {
		if (imt_set_grow(set) != 0) return -1;
	}
	char *copy = malloc(len + 1u);
	if (!copy) return -1;
	for (size_t k = 0; k < len; k++) {
		copy[k] = (char)tolower((unsigned char)domain[k]);
	}
	copy[len] = '\0';
	size_t i = (size_t)(imt_hash(copy) & (set->cap - 1u));
	while (set->slots[i]) {
		if (strcmp(set->slots[i], copy) == 0) {
			free(copy);
			return 0;
		}
		i = (i + 1u) & (set->cap - 1u);
	}
	set->slots[i] = copy;
	set->count++;
	return 1;
}

static int imt_set_has(const imt_set *set, const char *domain) {
	if (!set->slots || set->count == 0) return 0;
	size_t i = (size_t)(imt_hash(domain) & (set->cap - 1u));
	size_t probes = 0;
	while (set->slots[i]) {
		if (strcmp(set->slots[i], domain) == 0) return 1;
		i = (i + 1u) & (set->cap - 1u);
		if (++probes > set->cap) return 0;
	}
	return 0;
}

static int imt_load_file(const char *path) {
	FILE *fp = fopen(path, "rb");
	if (!fp) return -1;
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -1;
	}
	long size = ftell(fp);
	if (size <= 0 || size > 64L * 1024L * 1024L) {
		fclose(fp);
		return -1;
	}
	rewind(fp);
	char *buf = malloc((size_t)size + 1u);
	if (!buf) {
		fclose(fp);
		return -1;
	}
	size_t got = fread(buf, 1u, (size_t)size, fp);
	fclose(fp);
	buf[got] = '\0';

	for (int c = 0; c < IMT_CAT_COUNT; c++) {
		size_t name_len = strlen(g_imt_cats[c].array_name);
		const char *p = buf;
		int found = 0;
		while ((p = strstr(p, g_imt_cats[c].array_name)) != NULL) {
			p += name_len;
			if (*p != '=') continue;
			p++;
			if (*p != '[') continue;
			const char *start = p + 1;
			const char *end = start;
			int depth = 1;
			while (*end && depth > 0) {
				if (*end == '"') {
					end++;
					while (*end && *end != '"') {
						if (*end == '\\' && end[1]) end++;
						end++;
					}
					if (*end == '"') end++;
					continue;
				}
				if (*end == '[') depth++;
				else if (*end == ']') depth--;
				if (depth == 0) break;
				end++;
			}
			if (depth != 0) break;

			const char *q = start;
			while ((q = strchr(q, '"')) != NULL) {
				/* Stop at the closing bracket so an empty array cannot bleed into the next one. */
				if (q >= end) break;
				q++;
				const char *e = strchr(q, '"');
				if (!e || e >= end) break;
				imt_set_add(&g_imt_sets[c], q, (size_t)(e - q));
				q = e + 1;
				if (q >= end) break;
			}
			found = 1;
			break;
		}
		if (!found) {
			free(buf);
			return -1;
		}
	}
	free(buf);
	return 0;
}

static int imt_ensure_loaded(void) {
	int st = atomic_load_explicit(&g_imt_state, memory_order_acquire);
	if (st != 0) return st;

	pthread_mutex_lock(&g_imt_mu);
	st = atomic_load_explicit(&g_imt_state, memory_order_relaxed);
	if (st != 0) {
		pthread_mutex_unlock(&g_imt_mu);
		return st;
	}

	g_imt_missing_path[0] = '\0';
	for (int c = 0; c < IMT_CAT_COUNT; c++) {
		if (imt_set_init(&g_imt_sets[c], 1024u) != 0) {
			imt_free_all_sets();
			snprintf(g_imt_missing_path, sizeof(g_imt_missing_path), "%s",
			         HOLT_IMTLAZARUS_DEFAULT_PATH);
			atomic_store_explicit(&g_imt_state, -1, memory_order_release);
			pthread_mutex_unlock(&g_imt_mu);
			return -1;
		}
	}

	const char *env = getenv(HOLT_IMTLAZARUS_ENV_PATH);
	if (env && env[0]) {
		/* When the operator explicitly configures HOLT_IMT_LIST_PATH, do not
		 * silently fall back to another file on disk if that path is missing. */
		if (imt_load_file(env) == 0) {
			atomic_store_explicit(&g_imt_state, 1, memory_order_release);
			pthread_mutex_unlock(&g_imt_mu);
			return 1;
		}
		imt_free_all_sets();
		snprintf(g_imt_missing_path, sizeof(g_imt_missing_path), "%s", env);
		atomic_store_explicit(&g_imt_state, -1, memory_order_release);
		pthread_mutex_unlock(&g_imt_mu);
		return -1;
	}

	if (imt_load_file(HOLT_IMTLAZARUS_DEFAULT_PATH) == 0) {
		atomic_store_explicit(&g_imt_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_imt_mu);
		return 1;
	}
	imt_free_all_sets();
	for (int c = 0; c < IMT_CAT_COUNT; c++) {
		if (imt_set_init(&g_imt_sets[c], 1024u) != 0) {
			imt_free_all_sets();
			snprintf(g_imt_missing_path, sizeof(g_imt_missing_path), "%s",
			         HOLT_IMTLAZARUS_DEFAULT_PATH);
			atomic_store_explicit(&g_imt_state, -1, memory_order_release);
			pthread_mutex_unlock(&g_imt_mu);
			return -1;
		}
	}

	if (imt_load_file(HOLT_IMTLAZARUS_STAGING_PATH) == 0) {
		atomic_store_explicit(&g_imt_state, 1, memory_order_release);
		pthread_mutex_unlock(&g_imt_mu);
		return 1;
	}

	imt_free_all_sets();
	snprintf(g_imt_missing_path, sizeof(g_imt_missing_path), "%s", HOLT_IMTLAZARUS_DEFAULT_PATH);
	atomic_store_explicit(&g_imt_state, -1, memory_order_release);
	pthread_mutex_unlock(&g_imt_mu);
	return -1;
}

void holt_fp_imtlazarus_reset(void) {
	pthread_mutex_lock(&g_imt_mu);
	imt_free_all_sets();
	g_imt_missing_path[0] = '\0';
	atomic_store_explicit(&g_imt_state, 0, memory_order_release);
	pthread_mutex_unlock(&g_imt_mu);
}

int holt_fp_imtlazarus_missing_path(char *out, size_t cap) {
	if (!out || cap == 0) return -1;
	pthread_mutex_lock(&g_imt_mu);
	snprintf(out, cap, "%s", g_imt_missing_path);
	pthread_mutex_unlock(&g_imt_mu);
	return 0;
}

int holt_fp_imtlazarus_lookup(const char *host, char *cat_out, size_t cat_cap) {
	if (!host || !host[0]) return -1;
	if (imt_ensure_loaded() != 1) return -1;

	char norm[256];
	size_t hlen = strlen(host);
	if (hlen >= sizeof(norm)) hlen = sizeof(norm) - 1u;
	size_t o = 0;
	for (size_t i = 0; i < hlen; i++) {
		char c = (char)tolower((unsigned char)host[i]);
		if (c == ':' || c == '/' || c == '?' || c == '#') break;
		norm[o++] = c;
	}
	while (o > 0 && norm[o - 1u] == '.') o--;
	norm[o] = '\0';
	if (o == 0) return 0;

	/* Match exact host and parent-domain suffixes (www.example.com -> example.com). */
	for (size_t start = 0; start < o; start++) {
		if (start > 0 && norm[start - 1u] != '.') continue;
		for (int c = 0; c < IMT_CAT_COUNT; c++) {
			if (!imt_set_has(&g_imt_sets[c], norm + start)) continue;
			if (cat_out && cat_cap) {
				snprintf(cat_out, cat_cap, "%s", g_imt_cats[c].label);
			}
			return 1;
		}
	}
	return 0;
}

int holt_fp_imtlazarus_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !imt_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_IMTLAZARUS_SOURCE);

	char cat[128] = { 0 };
	int hit = holt_fp_imtlazarus_lookup(host, cat, sizeof(cat));
	if (hit < 0) {
		char missing[512] = { 0 };
		holt_fp_imtlazarus_missing_path(missing, sizeof(missing));
		const char *looked = missing[0] ? missing : HOLT_IMTLAZARUS_DEFAULT_PATH;
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "IMT category list not found (looked in %.87s)", looked);
		return 0;
	}

	if (hit == 1) {
		out->verdict = (strcmp(cat, "Education") == 0) ? HOLT_VERDICT_ALLOW : HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", cat);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		/* "Not in the blocklist" is a HOST REPORT, not a category. It says the
		 * name is absent from this list, which is a fact about the list and not
		 * the vendor's opinion about the content, so the category stays empty. */
		snprintf(out->category, sizeof(out->category), "%s", "");
	}
	return 0;
}

int holt_fp_imtlazarus_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = HOLT_IMTLAZARUS_SOURCE,
		.auth = "none",
		.check = holt_fp_imtlazarus_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_IMTLAZARUS_SLUG, &ops, NULL);
}
