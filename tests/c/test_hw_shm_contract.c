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

#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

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
	CHECK(strcmp(holt_shm_segment_name(r), "/holt_contract_test_v2_arena") == 0,
	      "host_arena segment name carries versioned _v2_arena suffix");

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
	CHECK(anon != NULL && strcmp(holt_shm_backend_name(anon), "anon") == 0 &&
	      strcmp(holt_shm_segment_name(anon), "/anon") == 0,
	      "anon fallback reports backend name anon and segment /anon");
	CHECK(strcmp(holt_shm_segment_name(NULL), "off") == 0, "NULL region reports segment off");
	CHECK(holt_shm_lookup_host_slot(anon, HW_SHM_SLOT_JS2WASM_BYTECODE, &wview, &wptr) == 0,
	      "anon fallback returns 0 on host slot lookup");
	holt_shm_close(anon);
}

static int g_undersized_calls = 0;
static hw_shm_arena *mock_open_undersized_then_ok(const char *name, size_t size_bytes, uint32_t flags,
                                                  char *err, size_t err_cap) {
	g_undersized_calls++;
	if (g_undersized_calls == 1) {
		if (err && err_cap) snprintf(err, err_cap, "existing arena size too small");
		return NULL;
	}
	return mock_open(name, size_bytes, flags, err, err_cap);
}

static void test_host_arena_auto_rebuild_on_size_mismatch(void) {
	hw_shm_host_syms syms = {
		.open = mock_open_undersized_then_ok,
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
	g_undersized_calls = 0;
	holt_shm_region *r = holt_shm_open_with_host("/holt_rebuild_test", 1, &syms);
	CHECK(r != NULL, "auto-rebuild opens host_arena after undersized rejection");
	CHECK(g_undersized_calls == 2, "open retried once after size-mismatch unlink");
	CHECK(strcmp(holt_shm_backend_name(r), "host_arena") == 0, "auto-rebuilt backend is host_arena");
	CHECK(strcmp(holt_shm_segment_name(r), "/holt_rebuild_test_v2_arena") == 0,
	      "auto-rebuilt arena uses versioned _v2_arena name");
	holt_shm_close(r);
}

static hw_shm_arena *mock_open_foreign_magic(const char *name, size_t size_bytes, uint32_t flags,
                                             char *err, size_t err_cap) {
	(void)name;
	(void)size_bytes;
	(void)flags;
	if (err && err_cap > 0) {
		snprintf(err, err_cap, "foreign magic 0x484f4c54 != HWSM");
	}
	return NULL;
}

static void test_stale_magic_rejection_and_rebuild(void) {
	/* 1. Host arena rejects foreign magic -> holt_shm_open_with_host falls back cleanly to posix_shm. */
	char shm_name[64];
	snprintf(shm_name, sizeof(shm_name), "/holt_stale_test_%d", (int)getpid());
	shm_unlink(shm_name);

	hw_shm_host_syms foreign_host = {
		.open = mock_open_foreign_magic,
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
	holt_shm_region *fb = holt_shm_open_with_host(shm_name, 1, &foreign_host);
	CHECK(fb != NULL, "foreign-magic host open falls back cleanly");
	CHECK(strcmp(holt_shm_backend_name(fb), "posix_shm") == 0,
	      "foreign-magic host open reports posix_shm (not host_arena)");
	CHECK(strcmp(holt_shm_segment_name(fb), shm_name) == 0 &&
	      strstr(holt_shm_segment_name(fb), "_arena") == NULL,
	      "posix_shm segment name stays distinct from host_arena _arena name");
	holt_shm_close(fb);

	/* 2. Stale POSIX segment with wrong magic (0xDEADBEEF) is detected and rebuilt cleanly. */
	char stale_name[64];
	snprintf(stale_name, sizeof(stale_name), "/holt_corrupt_test_%d", (int)getpid());
	shm_unlink(stale_name);
	int fd = shm_open(stale_name, O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(fd >= 0, "create stale POSIX shm segment");
	if (fd >= 0) {
		/* Write wrong magic + bogus version at offset 0 of a full-sized segment. */
		holt_shm_region *tmp = holt_shm_open("/anon", 0);
		holt_shm_stats tst;
		memset(&tst, 0, sizeof(tst));
		(void)holt_shm_get_stats(tmp, &tst);
		size_t sz = tst.total_bytes;
		holt_shm_close(tmp);
		CHECK(ftruncate(fd, (off_t)sz) == 0, "size stale POSIX shm segment");
		uint32_t bogus[2] = { 0xDEADBEEFU, 99U };
		CHECK(pwrite(fd, bogus, sizeof(bogus), 0) == (ssize_t)sizeof(bogus),
		      "write bogus magic to stale segment");
		close(fd);

		holt_shm_region *rebuilt = holt_shm_open(stale_name, 1);
		CHECK(rebuilt != NULL, "holt_shm_open rebuilds stale POSIX segment");
		holt_shm_stats rst;
		memset(&rst, 0, sizeof(rst));
		CHECK(holt_shm_get_stats(rebuilt, &rst) == 0 && rst.generation == 1u &&
		      rst.wasm_used == 0 && rst.filter_list_used == 0 && rst.account_used == 0,
		      "rebuilt segment has fresh generation=1 and zero stale entries");
		holt_shm_close(rebuilt);
	}
}

static void test_wrong_version_rebuild(void) {
	/* Right magic (HOLT_SHM_MAGIC) but wrong version (HOLT_SHM_VERSION + 7) must rebuild. */
	char ver_name[64];
	snprintf(ver_name, sizeof(ver_name), "/holt_badver_test_%d", (int)getpid());
	shm_unlink(ver_name);

	holt_shm_region *seed = holt_shm_open(ver_name, 0);
	CHECK(seed != NULL, "seed POSIX shm for wrong-version test");
	if (!seed) return;
	CHECK(holt_shm_presence_set(seed, "sys:stale", "dnd", 999u) == 0,
	      "write stale account entry before version tamper");
	holt_shm_stats sst;
	memset(&sst, 0, sizeof(sst));
	CHECK(holt_shm_get_stats(seed, &sst) == 0 && sst.account_used == 1u && sst.generation >= 2u,
	      "seeded segment has account_used=1 and generation>=2");
	holt_shm_close(seed);

	/* Tamper with version field at offset 4 while keeping magic == HOLT_SHM_MAGIC at offset 0. */
	int fd = shm_open(ver_name, O_RDWR, 0600);
	CHECK(fd >= 0, "reopen shm fd to tamper version");
	if (fd >= 0) {
		uint32_t hdr[2] = { HOLT_SHM_MAGIC, HOLT_SHM_VERSION + 7u };
		CHECK(pwrite(fd, hdr, sizeof(hdr), 0) == (ssize_t)sizeof(hdr),
		      "write matching magic + mismatched version");
		close(fd);
	}

	holt_shm_region *rebuilt = holt_shm_open(ver_name, 1);
	CHECK(rebuilt != NULL, "holt_shm_open rebuilds wrong-version segment");
	if (rebuilt) {
		holt_shm_stats rst;
		memset(&rst, 0, sizeof(rst));
		CHECK(holt_shm_get_stats(rebuilt, &rst) == 0 && rst.generation == 1u &&
		      rst.account_used == 0 && rst.wasm_used == 0 && rst.filter_list_used == 0,
		      "wrong-version segment rebuilt with fresh generation=1 and zero stale entries");
		char pres[16] = { 0 };
		CHECK(holt_shm_presence_get(rebuilt, "sys:stale", pres, sizeof(pres)) == 0,
		      "stale account entry cleared on version mismatch rebuild");
		holt_shm_close(rebuilt);
	}
}

static void test_undersized_segment_rebuild(void) {
	/* Segment smaller than sizeof(shm_layout) with valid magic+version must resize and rebuild. */
	char small_name[64];
	snprintf(small_name, sizeof(small_name), "/holt_small_test_%d", (int)getpid());
	shm_unlink(small_name);

	int fd = shm_open(small_name, O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(fd >= 0, "create undersized POSIX shm segment");
	if (fd >= 0) {
		CHECK(ftruncate(fd, 64) == 0, "truncate segment to 64 bytes (too small)");
		uint32_t hdr[2] = { HOLT_SHM_MAGIC, HOLT_SHM_VERSION };
		CHECK(pwrite(fd, hdr, sizeof(hdr), 0) == (ssize_t)sizeof(hdr),
		      "write valid magic+version into undersized segment");
		close(fd);
	}

	holt_shm_region *rebuilt = holt_shm_open(small_name, 1);
	CHECK(rebuilt != NULL, "holt_shm_open resizes and rebuilds undersized segment without SIGBUS");
	if (rebuilt) {
		holt_shm_stats rst;
		memset(&rst, 0, sizeof(rst));
		CHECK(holt_shm_get_stats(rebuilt, &rst) == 0 && rst.total_bytes > 64u &&
		      rst.generation == 1u && rst.account_used == 0,
		      "resized segment has full layout size and fresh generation=1");
		CHECK(holt_shm_presence_set(rebuilt, "sys:ok", "idle", 42u) == 0,
		      "writes succeed across rebuilt layout");
		holt_shm_close(rebuilt);
	}
}

typedef struct concurrent_open_arg {
	const char *shm_name;
	pthread_barrier_t *barrier;
	holt_shm_region *region;
	const char *key;
	const char *status;
	int write_rc;
} concurrent_open_arg;

static void *concurrent_open_worker(void *ud) {
	concurrent_open_arg *arg = (concurrent_open_arg *)ud;
	(void)pthread_barrier_wait(arg->barrier);
	arg->region = holt_shm_open(arg->shm_name, 0);
	if (arg->region) {
		arg->write_rc = holt_shm_presence_set(arg->region, arg->key, arg->status, 100u);
	} else {
		arg->write_rc = -1;
	}
	return NULL;
}

static void test_concurrent_two_thread_open(void) {
	char race_name[64];
	snprintf(race_name, sizeof(race_name), "/holt_race_test_%d", (int)getpid());
	shm_unlink(race_name);

	pthread_barrier_t bar;
	CHECK(pthread_barrier_init(&bar, NULL, 2) == 0, "init barrier for 2 threads");

	concurrent_open_arg a = {
		.shm_name = race_name,
		.barrier = &bar,
		.region = NULL,
		.key = "sys:t1",
		.status = "dnd",
		.write_rc = -1,
	};
	concurrent_open_arg b = {
		.shm_name = race_name,
		.barrier = &bar,
		.region = NULL,
		.key = "sys:t2",
		.status = "idle",
		.write_rc = -1,
	};

	pthread_t t1, t2;
	CHECK(pthread_create(&t1, NULL, concurrent_open_worker, &a) == 0, "spawn thread 1");
	CHECK(pthread_create(&t2, NULL, concurrent_open_worker, &b) == 0, "spawn thread 2");
	(void)pthread_join(t1, NULL);
	(void)pthread_join(t2, NULL);
	pthread_barrier_destroy(&bar);

	CHECK(a.region != NULL && b.region != NULL, "both threads opened shm concurrently");
	CHECK(a.write_rc == 0 && b.write_rc == 0, "both threads wrote cleanly to shared layout");

	if (a.region && b.region) {
		char s1[16] = { 0 }, s2[16] = { 0 };
		CHECK(holt_shm_presence_get(b.region, "sys:t1", s1, sizeof(s1)) == 1 &&
		      strcmp(s1, "dnd") == 0,
		      "thread 2 sees thread 1 write (shared single layout)");
		CHECK(holt_shm_presence_get(a.region, "sys:t2", s2, sizeof(s2)) == 1 &&
		      strcmp(s2, "idle") == 0,
		      "thread 1 sees thread 2 write (shared single layout)");
		holt_shm_stats st;
		memset(&st, 0, sizeof(st));
		CHECK(holt_shm_get_stats(a.region, &st) == 0 && st.account_used == 2u &&
		      st.generation >= 3u,
		      "concurrent open preserved both entries without double-init clobber");
	}
	if (a.region) holt_shm_close(a.region);
	if (b.region) holt_shm_close(b.region);
	shm_unlink(race_name);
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
	test_host_arena_auto_rebuild_on_size_mismatch();
	test_stale_magic_rejection_and_rebuild();
	test_wrong_version_rebuild();
	test_undersized_segment_rebuild();
	test_concurrent_two_thread_open();

	printf("test_hw_shm_contract: %s (sizeof(hw_shm_slot_view)=%zu)\n",
	       g_failed ? "FAIL" : "PASS", sizeof(hw_shm_slot_view));
	return g_failed ? 1 : 0;
}
