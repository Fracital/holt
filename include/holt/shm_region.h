/*
 * include/holt/shm_region.h - POSIX shared memory arena for Holt and JS2WASM.
 *
 * Uses shm_open + ftruncate + mmap(MAP_SHARED) with a process-shared robust
 * pthread mutex and atomic generation counter so multiple libhw_holt.so /
 * libhw_js2wasm.so mappings or sibling processes share compiled WASM artifacts
 * and account state without duplicating private RAM.
 */
#ifndef HOLT_SHM_REGION_H
#define HOLT_SHM_REGION_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SHM_MAGIC          0x484F4C54U /* "HOLT" */
#define HOLT_SHM_VERSION        1U
#define HOLT_SHM_WASM_SLOTS     32U
#define HOLT_SHM_WASM_MAX_BYTES 65536U
#define HOLT_SHM_FLIST_SLOTS    16U
#define HOLT_SHM_FLIST_MAX_BYTES 32768U
#define HOLT_SHM_ACCT_SLOTS     256U
#define HOLT_SHM_FOLDERS_MAX    2048U

typedef struct holt_shm_region holt_shm_region;

typedef struct holt_shm_stats {
	int is_shared;
	size_t total_bytes;
	uint64_t generation;
	size_t wasm_used;
	size_t filter_list_used;
	size_t account_used;
} holt_shm_stats;

/*
 * Open or create a shared memory region.
 * When shm_name is non-NULL and starts with '/', uses shm_open(shm_name, O_CREAT|O_RDWR, 0600)
 * + mmap(MAP_SHARED). When shm_name is NULL or "anon", uses MAP_SHARED | MAP_ANONYMOUS.
 * Returns NULL on failure.
 */
holt_shm_region *holt_shm_open(const char *shm_name, int unlink_on_close);

/* Close and unmap the region (and shm_unlink if unlink_on_close was set). */
void holt_shm_close(holt_shm_region *r);

/* Read current shared memory stats. Returns 0 on success. */
int holt_shm_get_stats(const holt_shm_region *r, holt_shm_stats *out);

/* Store a compiled JS2WASM binary under key (e.g. script name or SHA-256). Returns 0 on success. */
int holt_shm_wasm_put(holt_shm_region *r, const char *key, const uint8_t *wasm, size_t wasm_len);

/* Read a compiled JS2WASM binary into buf_out. Returns 1 on hit, 0 on miss, -1 on error. */
int holt_shm_wasm_get(holt_shm_region *r, const char *key, uint8_t *buf_out, size_t buf_cap,
                      size_t *len_out);

/* Publish a filter list payload under holt.filter_lists (e.g. "ut1_gambling"). Returns 0 on success. */
int holt_shm_filter_list_put(holt_shm_region *r, const char *list_name,
                             const uint8_t *data, size_t data_len);

/* Read a filter list payload from holt.filter_lists. Returns 1 on hit, 0 on miss, -1 on error. */
int holt_shm_filter_list_get(holt_shm_region *r, const char *list_name,
                             uint8_t *buf_out, size_t buf_cap, size_t *len_out);

/* Store per-identity presence status ("online", "idle", "dnd", "invisible", "offline"). */
int holt_shm_presence_set(holt_shm_region *r, const char *ext_key, const char *status,
                          uint64_t now_ms);

/* Read per-identity presence status. Returns 1 on hit, 0 on miss, -1 on error. */
int holt_shm_presence_get(holt_shm_region *r, const char *ext_key, char *status_out,
                          size_t status_cap);

/* Store per-identity guildFolders JSON array string. Returns 0 on success. */
int holt_shm_guild_folders_set(holt_shm_region *r, const char *ext_key, const char *folders_json);

/* Read per-identity guildFolders JSON array string. Returns 1 on hit, 0 on miss, -1 on error. */
int holt_shm_guild_folders_get(holt_shm_region *r, const char *ext_key, char *json_out,
                               size_t json_cap);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_SHM_REGION_H */
