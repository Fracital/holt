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
#include "holt/shm_region.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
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

/* Minimal in-process host arena implementing the hw_shm_arena_* contract. */
typedef struct mock_slot {
	int used;
	char name[64];
	hw_shm_slot_view view;
} mock_slot;

struct hw_shm_arena {
	uint8_t *buf;
	size_t size;
	size_t used;
	uint32_t seals;
	mock_slot slots[16];
};

static hw_shm_arena *mock_open(const char *name, size_t size_bytes, uint32_t flags,
                               char *err, size_t err_cap) {
	(void)name;
	(void)flags;
	(void)err;
	(void)err_cap;
	hw_shm_arena *a = calloc(1, sizeof(*a));
	if (!a) return NULL;
	a->buf = calloc(1, size_bytes);
	if (!a->buf) {
		free(a);
		return NULL;
	}
	a->size = size_bytes;
	a->used = 0;
	return a;
}

static void *mock_base(const hw_shm_arena *a) {
	return a ? a->buf : NULL;
}

static size_t mock_size(const hw_shm_arena *a) {
	return a ? a->size : 0;
}

static int mock_fd(const hw_shm_arena *a) {
	(void)a;
	return 42;
}

static int mock_is_shared(const hw_shm_arena *a) {
	return a ? 1 : 0;
}

static void *mock_alloc(hw_shm_arena *a, size_t size, size_t align, uint64_t *offset_out) {
	if (!a || align == 0 || (align & (align - 1u)) != 0) return NULL;
	size_t off = (a->used + align - 1u) & ~(align - 1u);
	if (off + size > a->size) return NULL;
	a->used = off + size;
	if (offset_out) *offset_out = (uint64_t)off;
	return a->buf + off;
}

static int mock_seal(hw_shm_arena *a, uint32_t seal_flags) {
	if (!a) return -1;
	a->seals |= seal_flags;
	return 0;
}

static int mock_publish_slot(hw_shm_arena *a, const char *slot_name,
                             uint64_t offset, uint64_t len, uint64_t gen) {
	if (!a || !slot_name || !slot_name[0]) return -1;
	mock_slot *slot = NULL;
	for (size_t i = 0; i < 16u; i++) {
		if (a->slots[i].used && strcmp(a->slots[i].name, slot_name) == 0) {
			slot = &a->slots[i];
			break;
		}
		if (!slot && !a->slots[i].used) slot = &a->slots[i];
	}
	if (!slot) return -1;
	slot->used = 1;
	snprintf(slot->name, sizeof(slot->name), "%s", slot_name);
	slot->view.offset = offset;
	slot->view.len = len;
	slot->view.generation = (gen > 0) ? gen : (slot->view.generation + 1u);
	slot->view.flags = 0;
	slot->view.reserved = 0;
	return 0;
}

static int mock_lookup_slot(const hw_shm_arena *a, const char *slot_name, hw_shm_slot_view *out) {
	if (!a || !slot_name || !out) return -1;
	for (size_t i = 0; i < 16u; i++) {
		if (a->slots[i].used && strcmp(a->slots[i].name, slot_name) == 0) {
			*out = a->slots[i].view;
			return 0;
		}
	}
	return -1;
}

static void mock_close(hw_shm_arena *a) {
	if (!a) return;
	free(a->buf);
	free(a);
}

static void test_host_arena_slot_roundtrip(void) {
	hw_shm_host_syms host = {
		.open = mock_open,
		.base = mock_base,
		.size = mock_size,
		.fd = mock_fd,
		.is_shared = mock_is_shared,
		.alloc = mock_alloc,
		.seal = mock_seal,
		.publish_slot = mock_publish_slot,
		.lookup_slot = mock_lookup_slot,
		.close = mock_close,
	};

	holt_shm_region *r = holt_shm_open_with_host("/holt_contract_test", 1, &host);
	CHECK(r != NULL, "holt_shm_open_with_host opens host arena");
	CHECK(strcmp(holt_shm_backend_name(r), "host_arena") == 0, "backend name is host_arena");

	holt_shm_stats st;
	CHECK(holt_shm_get_stats(r, &st) == 0 && st.is_host_arena == 1 &&
	      st.backend_mode == HOLT_SHM_BACKEND_HOST_ARENA,
	      "stats report is_host_arena=1 and HOLT_SHM_BACKEND_HOST_ARENA");

	/* Publish js2wasm.bytecode via holt_shm_wasm_put and look up via host slot API. */
	const uint8_t wasm_bytes[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
	CHECK(holt_shm_wasm_put(r, "runtime.wasm", wasm_bytes, sizeof(wasm_bytes)) == 0,
	      "holt_shm_wasm_put succeeds in host arena");
	hw_shm_slot_view wview;
	const uint8_t *wptr = NULL;
	CHECK(holt_shm_lookup_host_slot(r, HW_SHM_SLOT_JS2WASM_BYTECODE, &wview, &wptr) == 1 &&
	      wptr != NULL && wview.len == sizeof(wasm_bytes) && wview.generation >= 2u &&
	      memcmp(wptr, wasm_bytes, sizeof(wasm_bytes)) == 0,
	      "js2wasm.bytecode published and readable via hw_shm_arena_lookup_slot");

	/* Publish holt.filter_lists via holt_shm_filter_list_put and look up via host slot API. */
	const char *flist = "blocked-school-proxy.example\n";
	CHECK(holt_shm_filter_list_put(r, "ut1_proxy", (const uint8_t *)flist, strlen(flist)) == 0,
	      "holt_shm_filter_list_put succeeds in host arena");
	hw_shm_slot_view fview;
	const uint8_t *fptr = NULL;
	CHECK(holt_shm_lookup_host_slot(r, HW_SHM_SLOT_HOLT_FILTER_LISTS, &fview, &fptr) == 1 &&
	      fptr != NULL && fview.len == strlen(flist) && fview.generation > wview.generation &&
	      memcmp(fptr, flist, strlen(flist)) == 0,
	      "holt.filter_lists published and readable via hw_shm_arena_lookup_slot");

	holt_shm_close(r);

	/* Verify POSIX / anon fallback reports distinct backend name and lookup returns 0. */
	holt_shm_region *anon = holt_shm_open("/anon", 0);
	CHECK(anon != NULL && strcmp(holt_shm_backend_name(anon), "anon") == 0,
	      "anon fallback reports backend name anon");
	CHECK(holt_shm_lookup_host_slot(anon, HW_SHM_SLOT_JS2WASM_BYTECODE, &wview, &wptr) == 0,
	      "anon fallback returns 0 on host slot lookup");
	holt_shm_close(anon);
}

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

	test_host_arena_slot_roundtrip();

	printf("test_hw_shm_contract: %s (sizeof(hw_shm_slot_view)=%zu)\n",
	       g_failed ? "FAIL" : "PASS", sizeof(hw_shm_slot_view));
	return g_failed ? 1 : 0;
}
