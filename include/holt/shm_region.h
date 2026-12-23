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

#include "holt/hw_shm_contract.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SHM_MAGIC           0x484F4C54U /* "HOLT" */
#define HOLT_SHM_VERSION         2U
#define HOLT_SHM_DEFAULT_NAME    "/holt_shared_v2"
#define HOLT_SHM_WASM_SLOTS      32U
#define HOLT_SHM_WASM_MAX_BYTES  65536U
#define HOLT_SHM_FLIST_SLOTS     16U
#define HOLT_SHM_FLIST_MAX_BYTES 98304U
#define HOLT_SHM_ACCT_SLOTS      256U
#define HOLT_SHM_FOLDERS_MAX     2048U

typedef struct holt_shm_region holt_shm_region;

enum holt_shm_backend_mode {
	HOLT_SHM_BACKEND_ANON = 0,
	HOLT_SHM_BACKEND_POSIX = 1,
	HOLT_SHM_BACKEND_HOST_ARENA = 2,
};

typedef struct holt_shm_stats {
	int is_shared;
	int is_host_arena;
	enum holt_shm_backend_mode backend_mode;
	size_t total_bytes;
	uint64_t generation;
	size_t wasm_used;
	size_t filter_list_used;
	size_t account_used;
} holt_shm_stats;

/*
 * Open or create a shared memory region.
 * Probes dlsym(RTLD_DEFAULT, "hw_shm_arena_*") first when shm_name is non-NULL and
 * not "/anon"; if the host exposes the arena API, binds to it and publishes
 * holt.accounts, js2wasm.bytecode, and holt.filter_lists through the host contract.
 * Otherwise falls back to POSIX shm_open + mmap(MAP_SHARED) or MAP_ANONYMOUS.
 * Returns NULL on failure.
 */
holt_shm_region *holt_shm_open(const char *shm_name, int unlink_on_close);

/*
 * Open or create a shared memory region using an explicit host symbol table
 * (NULL = auto-resolve via dlsym(RTLD_DEFAULT, ...)).
 */
holt_shm_region *holt_shm_open_with_host(const char *shm_name, int unlink_on_close,
                                         const hw_shm_host_syms *host_syms);

/* Close and unmap the region (and shm_unlink if unlink_on_close was set). */
void holt_shm_close(holt_shm_region *r);

/* Return "host_arena", "posix_shm", "anon", or "off" (when r is NULL). */
const char *holt_shm_backend_name(const holt_shm_region *r);

/* Return the active segment name (e.g. "/holt_shared_v1_arena", "/holt_shared_v1", "/anon", or "off"). */
const char *holt_shm_segment_name(const holt_shm_region *r);

/*
 * Look up a canonical slot published through the host hw_shm_arena_* contract
 * (e.g. HW_SHM_SLOT_JS2WASM_BYTECODE or HW_SHM_SLOT_HOLT_FILTER_LISTS).
 * Returns 1 on hit (populating view_out and optional ptr_out), 0 on miss or
 * when not bound to a host arena, -1 on error.
 */
int holt_shm_lookup_host_slot(const holt_shm_region *r, const char *slot_name,
                              hw_shm_slot_view *view_out, const uint8_t **ptr_out);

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

/* Bind or read the process-active shared memory arena for offline filter list loaders. */
void holt_shm_set_active_filter_arena(holt_shm_region *r);
holt_shm_region *holt_shm_get_active_filter_arena(void);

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
