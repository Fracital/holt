/*
 * src/c/filter_feed_index.h - reader for the offline feed index.
 *
 * The indexer (tooling/feeds_index.py) turns the public filtering feeds into
 * one sorted hashed set file per feed. This reader loads those files and
 * answers "is this host in this feed" with a local binary search, so the
 * check path never opens the network for feed data.
 *
 * The hash is FNV-1a over the lowercased host, and the set holds the host
 * plus every parent suffix down to two labels. A feed entry for "example.com"
 * therefore also matches "www.example.com", and a bare TLD is never indexed.
 */
#ifndef HOLT_FILTER_FEED_INDEX_H
#define HOLT_FILTER_FEED_INDEX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The file magic and version the indexer writes. */
#define HOLT_FEED_INDEX_MAGIC        "HOLTFIDX"
#define HOLT_FEED_INDEX_MAGIC_LEN    8
#define HOLT_FEED_INDEX_VERSION      1

/* The default directory the indexer writes to on the edge. */
#define HOLT_FEED_INDEX_DEFAULT_DIR  "/var/lib/holt/feeds"

/* The environment variable that overrides the index directory. */
#define HOLT_FEED_INDEX_ENV_DIR      "HOLT_FEED_INDEX_DIR"

/* One loaded feed set. */
typedef struct {
	char feed_id[64];
	char source_url[256];
	uint64_t fetched_at;
	uint64_t *hashes;
	size_t count;
	int loaded;
} holt_feed_index;

/*
 * FNV-1a over the lowercased host, matching the indexer byte for byte.
 */
uint64_t holt_feed_index_hash(const char *host);

/*
 * Load one feed set from path into set. Returns 0 on success and -1 when the
 * file is missing, truncated, has the wrong magic or version, or cannot be
 * read. On failure the set is left unloaded.
 */
int holt_feed_index_load(const char *path, holt_feed_index *set);

/*
 * Release a loaded feed set.
 */
void holt_feed_index_free(holt_feed_index *set);

/*
 * Look up host in set. A host matches when the host itself or any parent
 * suffix down to two labels is in the set. Returns 1 on a hit, 0 on a miss
 * and -1 when set or host is invalid.
 */
int holt_feed_index_contains(const holt_feed_index *set, const char *host);

/*
 * Look up host in every .idx file in dir. On a hit, feed_id holds the name of
 * the feed that matched and label_out the category holt should report.
 * Returns 1 on a hit, 0 on a miss and -1 when dir is invalid.
 */
int holt_feed_index_lookup_dir(const char *dir, const char *host, char *feed_id,
                                size_t feed_id_cap, char *label_out, size_t label_cap);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_FEED_INDEX_H */
