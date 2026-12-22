/*
 * include/holt/hw_shm_contract.h - Host-owned shared memory arena and service
 * broker ABI contract between holyWisp (host) and libhw_holt.so / libhw_js2wasm.so.
 *
 * Aligns with /home/dev/src/holt/docs/shared-memory-plan.md and src/c/shm_region.c.
 * holyWisp exports hw_shm_arena_* symbols (via ENABLE_EXPORTS ON) and/or passes
 * hw_shm_ops on hw_app_host_ctx. libhw_holt.so resolves them at init via
 * dlsym(RTLD_DEFAULT, ...) and falls back to POSIX shm_open() when the host does
 * not yet expose the arena API.
 */
#ifndef HOLT_HW_SHM_CONTRACT_H
#define HOLT_HW_SHM_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef HOLYWISP_SHM_ARENA_H

#define HW_SHM_ABI_VERSION      1U
#define HW_SHM_READ             (1U << 0)
#define HW_SHM_WRITE            (1U << 1)
#define HW_SHM_CREATE           (1U << 2)
#define HW_SHM_SEALABLE         (1U << 3)
#define HW_SHM_FALLBACK_PRIVATE (1U << 4)

#define HW_SHM_SEAL_SHRINK      (1U << 0)
#define HW_SHM_SEAL_GROW        (1U << 1)
#define HW_SHM_SEAL_WRITE       (1U << 2)

/* Canonical named slot keys shared by libhw_holt.so and libhw_js2wasm.so. */
#define HW_SHM_SLOT_HOLT_FILTER_LISTS "holt.filter_lists"
#define HW_SHM_SLOT_HOLT_FILTER_L1    "holt.filter_l1"
#define HW_SHM_SLOT_HOLT_ACCOUNTS     "holt.accounts"
#define HW_SHM_SLOT_JS2WASM_BYTECODE  "js2wasm.bytecode"
#define HW_SHM_SLOT_JS2WASM_LINEAR    "js2wasm.linear_pool"

typedef struct hw_shm_arena hw_shm_arena;

typedef struct hw_shm_slot_view {
	uint64_t offset;     /* Byte offset from hw_shm_arena_base(arena). */
	uint64_t len;        /* Payload length in bytes. */
	uint64_t generation; /* Monotonic generation incremented on publish. */
	uint32_t flags;      /* Slot flags (bit 0 = read-only). */
	uint32_t reserved;
} hw_shm_slot_view;

#endif /* HOLYWISP_SHM_ARENA_H */

/*
 * Host-exported symbol signatures for dlsym(RTLD_DEFAULT, ...) resolution:
 *   hw_shm_arena *hw_shm_arena_open(const char *name, size_t size_bytes, uint32_t flags,
 *                                   char *err, size_t err_cap);
 *   void         *hw_shm_arena_base(const hw_shm_arena *arena);
 *   size_t        hw_shm_arena_size(const hw_shm_arena *arena);
 *   int           hw_shm_arena_fd(const hw_shm_arena *arena);
 *   int           hw_shm_arena_is_shared(const hw_shm_arena *arena);
 *   void         *hw_shm_arena_alloc(hw_shm_arena *arena, size_t size, size_t align,
 *                                    uint64_t *offset_out);
 *   int           hw_shm_arena_seal(hw_shm_arena *arena, uint32_t seal_flags);
 *   int           hw_shm_arena_publish_slot(hw_shm_arena *arena, const char *slot_name,
 *                                           uint64_t offset, uint64_t len, uint64_t gen);
 *   int           hw_shm_arena_lookup_slot(const hw_shm_arena *arena, const char *slot_name,
 *                                          hw_shm_slot_view *out);
 *   void          hw_shm_arena_close(hw_shm_arena *arena);
 */
typedef struct hw_shm_host_syms {
	hw_shm_arena *(*open)(const char *name, size_t size_bytes, uint32_t flags,
	                      char *err, size_t err_cap);
	void *(*base)(const hw_shm_arena *arena);
	size_t (*size)(const hw_shm_arena *arena);
	int (*fd)(const hw_shm_arena *arena);
	int (*is_shared)(const hw_shm_arena *arena);
	void *(*alloc)(hw_shm_arena *arena, size_t size, size_t align, uint64_t *offset_out);
	int (*seal)(hw_shm_arena *arena, uint32_t seal_flags);
	int (*publish_slot)(hw_shm_arena *arena, const char *slot_name,
	                    uint64_t offset, uint64_t len, uint64_t gen);
	int (*lookup_slot)(const hw_shm_arena *arena, const char *slot_name,
	                   hw_shm_slot_view *out);
	void (*close)(hw_shm_arena *arena);
} hw_shm_host_syms;

#ifdef __cplusplus
}
#endif

#endif /* HOLT_HW_SHM_CONTRACT_H */
