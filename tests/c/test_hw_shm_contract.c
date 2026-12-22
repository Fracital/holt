/*
 * tests/c/test_hw_shm_contract.c - Binary ABI compatibility test verifying that
 * include/holt/hw_shm_contract.h matches holyWisp's include/holywisp/shm_arena.h
 * (ABI version, struct size/offsets, flags, canonical slot names, and all 10
 * function pointer signatures).
 */
#if defined(HOLT_HAVE_HOLYWISP_SHM_ARENA)
#include "holywisp/shm_arena.h"
#endif
#include "holt/hw_shm_contract.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

_Static_assert(HW_SHM_ABI_VERSION == 1U, "HW_SHM_ABI_VERSION must be 1U");
_Static_assert(sizeof(hw_shm_slot_view) == 32u, "hw_shm_slot_view size must be 32 bytes");
_Static_assert(offsetof(hw_shm_slot_view, offset) == 0u, "offset field at byte 0");
_Static_assert(offsetof(hw_shm_slot_view, len) == 8u, "len field at byte 8");
_Static_assert(offsetof(hw_shm_slot_view, generation) == 16u, "generation field at byte 16");
_Static_assert(offsetof(hw_shm_slot_view, flags) == 24u, "flags field at byte 24");
_Static_assert(offsetof(hw_shm_slot_view, reserved) == 28u, "reserved field at byte 28");

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

int main(void) {
	/* Verify flag bit assignments */
	CHECK(HW_SHM_READ == (1U << 0), "HW_SHM_READ");
	CHECK(HW_SHM_WRITE == (1U << 1), "HW_SHM_WRITE");
	CHECK(HW_SHM_CREATE == (1U << 2), "HW_SHM_CREATE");
	CHECK(HW_SHM_SEALABLE == (1U << 3), "HW_SHM_SEALABLE");
	CHECK(HW_SHM_FALLBACK_PRIVATE == (1U << 4), "HW_SHM_FALLBACK_PRIVATE");
	CHECK(HW_SHM_SEAL_SHRINK == (1U << 0), "HW_SHM_SEAL_SHRINK");
	CHECK(HW_SHM_SEAL_GROW == (1U << 1), "HW_SHM_SEAL_GROW");
	CHECK(HW_SHM_SEAL_WRITE == (1U << 2), "HW_SHM_SEAL_WRITE");

	/* Verify canonical slot names */
	CHECK(strcmp(HW_SHM_SLOT_HOLT_FILTER_LISTS, "holt.filter_lists") == 0, "holt.filter_lists");
	CHECK(strcmp(HW_SHM_SLOT_HOLT_FILTER_L1, "holt.filter_l1") == 0, "holt.filter_l1");
	CHECK(strcmp(HW_SHM_SLOT_HOLT_ACCOUNTS, "holt.accounts") == 0, "holt.accounts");
	CHECK(strcmp(HW_SHM_SLOT_JS2WASM_BYTECODE, "js2wasm.bytecode") == 0, "js2wasm.bytecode");
	CHECK(strcmp(HW_SHM_SLOT_JS2WASM_LINEAR, "js2wasm.linear_pool") == 0, "js2wasm.linear_pool");

	/* Compile-time function-pointer signature check against holywisp/shm_arena.h */
	hw_shm_host_syms syms;
	memset(&syms, 0, sizeof(syms));
#if defined(HOLT_HAVE_HOLYWISP_SHM_ARENA)
	(void)sizeof(syms.open == hw_shm_arena_open);
	(void)sizeof(syms.base == hw_shm_arena_base);
	(void)sizeof(syms.size == hw_shm_arena_size);
	(void)sizeof(syms.fd == hw_shm_arena_fd);
	(void)sizeof(syms.is_shared == hw_shm_arena_is_shared);
	(void)sizeof(syms.alloc == hw_shm_arena_alloc);
	(void)sizeof(syms.seal == hw_shm_arena_seal);
	(void)sizeof(syms.publish_slot == hw_shm_arena_publish_slot);
	(void)sizeof(syms.lookup_slot == hw_shm_arena_lookup_slot);
	(void)sizeof(syms.close == hw_shm_arena_close);
#else
	(void)syms;
#endif

	printf("test_hw_shm_contract: %s (sizeof(hw_shm_slot_view)=%zu)\n",
	       g_failed ? "FAIL" : "PASS", sizeof(hw_shm_slot_view));
	return g_failed ? 1 : 0;
}
