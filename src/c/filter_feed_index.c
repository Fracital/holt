/*
 * src/c/filter_feed_index.c - reader for the offline feed index.
 *
 * The file layout the indexer writes:
 *
 *   offset  size  field
 *        0     8  magic "HOLTFIDX"
 *        8     1  format version
 *        9     7  reserved
 *       16     2  feed id length
 *       18    64  feed id, NUL padded
 *       82     8  hash count, little endian
 *       90     8  fetched at, unix seconds, little endian
 *       98   256  source url, NUL padded
 *      354    64  reserved
 *      418     -  hash array, count entries of 8 bytes, little endian, sorted
 *
 * The header is padded to a whole number of 8 byte words so the hash array
 * stays aligned. The reader does not depend on that padding beyond reading the
 * count from the fixed offset and taking the array from the end of the header.
 */
#include "filter_feed_index.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FEED_ID_OFFSET   18  /* the 2 byte length sits at 16 */
#define FEED_ID_LEN_OFF  16
#define FEED_ID_MAX      64
#define COUNT_OFFSET     82
#define FETCHED_OFFSET   90
#define URL_OFFSET       98
#define URL_MAX          256
#define RESERVED_TAIL    64
#define HEADER_FIXED_END (URL_OFFSET + URL_MAX + RESERVED_TAIL)

/* The header length the indexer writes: fixed part padded to 8 byte words. */
static size_t header_size(void) {
	size_t size = HEADER_FIXED_END;
	while (size % 8u != 0u) {
		size++;
	}
	return size;
}

uint64_t holt_feed_index_hash(const char *host) {
	/* FNV-1a, matching tooling/feeds_index.py byte for byte. */
	const uint64_t offset_basis = 1469598103934665603ull;
	const uint64_t prime = 1099511628211ull;
	uint64_t hash = offset_basis;
	if (!host) {
		return 0;
	}
	for (const unsigned char *p = (const unsigned char *)host; *p; p++) {
		hash ^= (uint64_t)*p;
		hash *= prime;
	}
	return hash;
}

static uint64_t read_le64(const unsigned char *p) {
	uint64_t value = 0;
	for (int i = 7; i >= 0; i--) {
		value = (value << 8) | (uint64_t)p[i];
	}
	return value;
}

int holt_feed_index_load(const char *path, holt_feed_index *set) {
	if (!path || !set) {
		return -1;
	}
	memset(set, 0, sizeof(*set));

	FILE *fp = fopen(path, "rb");
	if (!fp) {
		return -1;
	}

	unsigned char header[HEADER_FIXED_END + 8u];
	size_t want = header_size();
	size_t got = fread(header, 1, sizeof(header), fp);
	if (got < sizeof(header) || memcmp(header, HOLT_FEED_INDEX_MAGIC, HOLT_FEED_INDEX_MAGIC_LEN) != 0) {
		fclose(fp);
		return -1;
	}
	if (header[8] != HOLT_FEED_INDEX_VERSION) {
		fclose(fp);
		return -1;
	}

	uint64_t count = read_le64(header + COUNT_OFFSET);
	uint64_t fetched_at = read_le64(header + FETCHED_OFFSET);
	/* Bound per-index heap load to 4M hashes (32 MiB max); probes stream one .idx at a time. */
	if (count == 0 || count > (uint64_t)4u * 1024u * 1024u) {
		fclose(fp);
		return -1;
	}

	uint16_t id_len = 0;
	id_len = (uint16_t)(header[FEED_ID_LEN_OFF] | (uint16_t)header[FEED_ID_LEN_OFF + 1] << 8);
	if (id_len >= FEED_ID_MAX) {
		fclose(fp);
		return -1;
	}
	memcpy(set->feed_id, header + FEED_ID_OFFSET, id_len);
	set->feed_id[id_len] = '\0';
	memcpy(set->source_url, header + URL_OFFSET, URL_MAX);
	set->source_url[URL_MAX - 1] = '\0';
	set->fetched_at = fetched_at;

	set->hashes = malloc((size_t)count * sizeof(uint64_t));
	if (!set->hashes) {
		fclose(fp);
		return -1;
	}

	/* The hash array starts right after the padded header. */
	if (fseek(fp, (long)want, SEEK_SET) != 0) {
		free(set->hashes);
		set->hashes = NULL;
		fclose(fp);
		return -1;
	}

	unsigned char raw[8];
	for (uint64_t i = 0; i < count; i++) {
		if (fread(raw, 1, 8, fp) != 8) {
			free(set->hashes);
			set->hashes = NULL;
			fclose(fp);
			return -1;
		}
		set->hashes[i] = read_le64(raw);
	}
	fclose(fp);

	set->count = (size_t)count;
	set->loaded = 1;
	return 0;
}

void holt_feed_index_free(holt_feed_index *set) {
	if (!set) {
		return;
	}
	free(set->hashes);
	set->hashes = NULL;
	set->count = 0;
	set->loaded = 0;
}

static int hash_sorted_contains(const uint64_t *hashes, size_t count, uint64_t value) {
	size_t low = 0;
	size_t high = count;
	while (low < high) {
		size_t mid = low + (high - low) / 2u;
		if (hashes[mid] == value) {
			return 1;
		}
		if (hashes[mid] < value) {
			low = mid + 1u;
		} else {
			high = mid;
		}
	}
	return 0;
}

int holt_feed_index_contains(const holt_feed_index *set, const char *host) {
	if (!set || !set->loaded || !host || !host[0]) {
		return -1;
	}

	char lowered[256];
	size_t len = strlen(host);
	while (len > 0 && host[len - 1u] == '.') {
		len--; /* A trailing dot is not part of the host. */
	}
	if (len == 0 || len >= sizeof(lowered)) {
		return -1;
	}
	for (size_t i = 0; i < len; i++) {
		lowered[i] = (char)tolower((unsigned char)host[i]);
	}
	lowered[len] = '\0';

	/*
	 * Walk the suffixes from the full host down to the last two labels. A
	 * feed entry for "example.com" has to match "www.example.com", and a bare
	 * TLD is never indexed, so the walk stops at two labels.
	 */
	size_t labels = 1;
	int is_address = 1;
	for (size_t i = 0; i < len; i++) {
		if (lowered[i] == '.') {
			labels++;
		} else if (!isdigit((unsigned char)lowered[i])) {
			is_address = 0;
		}
	}

	char candidate[256];
	if (is_address) {
		/* An IPv4 address is indexed whole, there are no labels to walk. */
		memcpy(candidate, lowered, len);
		candidate[len] = '\0';
		if (hash_sorted_contains(set->hashes, set->count, holt_feed_index_hash(candidate))) {
			return 1;
		}
		return 0;
	}

	for (size_t skip = 0; skip + 2u <= labels; skip++) {
		const char *cursor = lowered;
		for (size_t s = 0; s < skip; s++) {
			const char *dot = strchr(cursor, '.');
			if (!dot) {
				cursor = NULL;
				break;
			}
			cursor = dot + 1;
		}
		if (!cursor || !*cursor) {
			break;
		}
		size_t suffix_len = strlen(cursor);
		if (suffix_len == 0 || suffix_len >= sizeof(candidate)) {
			break;
		}
		memcpy(candidate, cursor, suffix_len);
		candidate[suffix_len] = '\0';
		if (hash_sorted_contains(set->hashes, set->count, holt_feed_index_hash(candidate))) {
			return 1;
		}
	}
	return 0;
}

/*
 * The category holt reports for a feed hit, keyed by the feed id. A host can
 * sit in several feeds at once, so each label carries a priority and the
 * highest one wins. A phishing or adult entry is more useful than an
 * advertising entry, and an advertising entry beats nothing.
 */
typedef struct {
	const char *needle;
	const char *label;
	int priority;
} feed_label_rule;

static const feed_label_rule g_label_rules[] = {
	{ "openphish", "Phishing", 40 },
	{ "certpl", "Phishing", 40 },
	{ "nsfw", "Mature", 30 },
	{ "gambling", "Gambling", 30 },
	{ "feodo", "Malware & Phishing", 50 },
	{ "phish", "Phishing", 40 },
	{ "malware", "Malware & Phishing", 50 },
	{ "scam", "Phishing", 40 },
};

static const char *feed_label_for(const char *feed_id) {
	for (size_t i = 0; i < sizeof(g_label_rules) / sizeof(g_label_rules[0]); i++) {
		if (strstr(feed_id, g_label_rules[i].needle)) {
			return g_label_rules[i].label;
		}
	}
	return "Advertising";
}

static int feed_label_priority(const char *feed_id) {
	for (size_t i = 0; i < sizeof(g_label_rules) / sizeof(g_label_rules[0]); i++) {
		if (strstr(feed_id, g_label_rules[i].needle)) {
			return g_label_rules[i].priority;
		}
	}
	return 10;
}

int holt_feed_index_lookup_dir(const char *dir, const char *host, char *feed_id, size_t feed_id_cap,
                               char *label_out, size_t label_cap) {
	if (!dir || !host || !host[0]) {
		return -1;
	}

	DIR *handle = opendir(dir);
	if (!handle) {
		return -1;
	}

	int found = 0;
	int best_priority = 0;
	struct dirent *entry;
	while ((entry = readdir(handle)) != NULL) {
		size_t name_len = strlen(entry->d_name);
		if (name_len < 5u || strcmp(entry->d_name + name_len - 4u, ".idx") != 0) {
			continue;
		}
		char path[1024];
		int written = snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
		if (written <= 0 || (size_t)written >= sizeof(path)) {
			continue;
		}

		holt_feed_index set;
		if (holt_feed_index_load(path, &set) != 0) {
			continue;
		}
		int hit = holt_feed_index_contains(&set, host);
		if (hit == 1) {
			int priority = feed_label_priority(set.feed_id);
			/* Keep the most specific category when several feeds match. */
			if (!found || priority > best_priority) {
				if (feed_id && feed_id_cap > 0) {
					snprintf(feed_id, feed_id_cap, "%s", set.feed_id);
				}
				if (label_out && label_cap > 0) {
					snprintf(label_out, label_cap, "%s", feed_label_for(set.feed_id));
				}
				best_priority = priority;
				found = 1;
			}
		}
		holt_feed_index_free(&set);
	}
	closedir(handle);
	return found;
}
