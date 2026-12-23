/*
 * src/c/shm_region.c - POSIX shared memory arena for Holt and JS2WASM.
 */
#include "holt/shm_region.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct shm_wasm_slot {
	uint8_t in_use;
	char key[128];
	uint32_t len;
	uint8_t data[HOLT_SHM_WASM_MAX_BYTES];
} shm_wasm_slot;

typedef struct shm_flist_slot {
	uint8_t in_use;
	char name[128];
	uint32_t len;
	uint8_t data[HOLT_SHM_FLIST_MAX_BYTES];
} shm_flist_slot;

typedef struct shm_acct_slot {
	uint8_t in_use;
	char ext_key[160];
	char presence[16];
	uint64_t presence_ms;
	char guild_folders[HOLT_SHM_FOLDERS_MAX];
} shm_acct_slot;

typedef struct shm_layout {
	uint32_t magic;
	uint32_t version;
	uint64_t total_bytes;
	_Atomic uint64_t generation;
	pthread_mutex_t mu;
	shm_wasm_slot wasm_slots[HOLT_SHM_WASM_SLOTS];
	shm_flist_slot flist_slots[HOLT_SHM_FLIST_SLOTS];
	shm_acct_slot acct_slots[HOLT_SHM_ACCT_SLOTS];
} shm_layout;

struct holt_shm_region {
	shm_layout *mem;
	size_t map_size;
	int fd;
	int is_shared;
	int unlink_on_close;
	enum holt_shm_backend_mode backend_mode;
	hw_shm_host_syms host;
	hw_shm_arena *arena;
	char name[160];
};

static void shm_dl_bind(void *fn_out, size_t fn_size, const char *sym) {
	void *p = dlsym(RTLD_DEFAULT, sym);
	if (p && fn_size == sizeof(void *)) {
		memcpy(fn_out, &p, sizeof(void *));
	}
}

static void shm_resolve_host_syms(hw_shm_host_syms *out) {
	memset(out, 0, sizeof(*out));
	shm_dl_bind(&out->open, sizeof(out->open), "hw_shm_arena_open");
	shm_dl_bind(&out->base, sizeof(out->base), "hw_shm_arena_base");
	shm_dl_bind(&out->size, sizeof(out->size), "hw_shm_arena_size");
	shm_dl_bind(&out->fd, sizeof(out->fd), "hw_shm_arena_fd");
	shm_dl_bind(&out->is_shared, sizeof(out->is_shared), "hw_shm_arena_is_shared");
	shm_dl_bind(&out->alloc, sizeof(out->alloc), "hw_shm_arena_alloc");
	shm_dl_bind(&out->seal, sizeof(out->seal), "hw_shm_arena_seal");
	shm_dl_bind(&out->publish_slot, sizeof(out->publish_slot), "hw_shm_arena_publish_slot");
	shm_dl_bind(&out->lookup_slot, sizeof(out->lookup_slot), "hw_shm_arena_lookup_slot");
	shm_dl_bind(&out->close, sizeof(out->close), "hw_shm_arena_close");
}

static int shm_host_syms_complete(const hw_shm_host_syms *h) {
	return h && h->open && h->base && h->size && h->is_shared &&
	       h->alloc && h->publish_slot && h->lookup_slot && h->close;
}

static pthread_mutex_t g_shm_open_mu = PTHREAD_MUTEX_INITIALIZER;

static int lock_layout(shm_layout *m) {
	int rc = pthread_mutex_lock(&m->mu);
	if (rc == EOWNERDEAD) {
		(void)pthread_mutex_consistent(&m->mu);
		return 0;
	}
	return rc == 0 ? 0 : -1;
}

static void init_layout(shm_layout *m, size_t total_bytes) {
	memset(m, 0, total_bytes);
	pthread_mutexattr_t attr;
	pthread_mutexattr_init(&attr);
	(void)pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
	(void)pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
	pthread_mutex_init(&m->mu, &attr);
	pthread_mutexattr_destroy(&attr);
	m->total_bytes = (uint64_t)total_bytes;
	m->version = HOLT_SHM_VERSION;
	atomic_store(&m->generation, 1u);
	m->magic = HOLT_SHM_MAGIC;
}

holt_shm_region *holt_shm_open_with_host(const char *shm_name, int unlink_on_close,
                                         const hw_shm_host_syms *host_syms) {
	holt_shm_region *r = calloc(1, sizeof(*r));
	if (!r) return NULL;
	r->fd = -1;
	r->map_size = sizeof(shm_layout);
	r->unlink_on_close = unlink_on_close;
	r->backend_mode = HOLT_SHM_BACKEND_ANON;

	int use_named = (shm_name && shm_name[0] == '/' && strcmp(shm_name, "/anon") != 0);
	int created = 0;

	if (use_named) {
		pthread_mutex_lock(&g_shm_open_mu);
		snprintf(r->name, sizeof(r->name), "%s", shm_name);
		if (host_syms) {
			r->host = *host_syms;
		} else {
			shm_resolve_host_syms(&r->host);
		}
		if (shm_host_syms_complete(&r->host)) {
			char aerr[256] = { 0 };
			char arena_name[160];
			/* Version-scoped host arena name prevents cross-version layout corruption
			 * during rolling upgrades when an older binary still maps an older arena. */
			char ver_sfx[16];
			snprintf(ver_sfx, sizeof(ver_sfx), "_v%u", HOLT_SHM_VERSION);
			size_t slen = strlen(shm_name);
			size_t vlen = strlen(ver_sfx);
			if (slen >= vlen && strcmp(shm_name + slen - vlen, ver_sfx) == 0) {
				snprintf(arena_name, sizeof(arena_name), "%.148s_arena", shm_name);
			} else {
				snprintf(arena_name, sizeof(arena_name), "%.140s_v%u_arena", shm_name, HOLT_SHM_VERSION);
			}
			size_t arena_bytes = r->map_size + 256u * 1024u;
			hw_shm_arena *a = r->host.open(arena_name, arena_bytes,
			                               HW_SHM_READ | HW_SHM_WRITE | HW_SHM_CREATE,
			                               aerr, sizeof(aerr));
			if (!a && arena_name[0] == '/' &&
			    (strstr(aerr, "size") != NULL || strstr(aerr, "small") != NULL ||
			     strstr(aerr, "trunc") != NULL)) {
				/* Existing undersized arena with our versioned name: unlink and rebuild once. */
				(void)shm_unlink(arena_name);
				aerr[0] = '\0';
				a = r->host.open(arena_name, arena_bytes,
				                 HW_SHM_READ | HW_SHM_WRITE | HW_SHM_CREATE,
				                 aerr, sizeof(aerr));
			}
			if (!a) {
				if (aerr[0]) {
					fprintf(stderr, "[holt] hw_shm_arena_open(%s) failed: %s (falling back to posix_shm)\n",
					        arena_name, aerr);
				}
			} else {
				uint8_t *abase = (uint8_t *)r->host.base(a);
				size_t asize = r->host.size(a);
				hw_shm_slot_view view;
				memset(&view, 0, sizeof(view));
				shm_layout *lay = NULL;
				if (abase && r->host.lookup_slot(a, HW_SHM_SLOT_HOLT_ACCOUNTS, &view) == 0 &&
				    view.len >= r->map_size && view.offset + view.len <= asize) {
					lay = (shm_layout *)(abase + view.offset);
				} else if (abase) {
					uint64_t off = 0;
					void *ptr = r->host.alloc(a, r->map_size, 64u, &off);
					if (ptr && off + r->map_size <= asize) {
						lay = (shm_layout *)ptr;
						init_layout(lay, r->map_size);
						(void)r->host.publish_slot(a, HW_SHM_SLOT_HOLT_ACCOUNTS,
						                           off, (uint64_t)r->map_size, 0);
					}
				}
				if (lay) {
					r->arena = a;
					r->mem = lay;
					r->fd = r->host.fd ? r->host.fd(a) : -1;
					r->is_shared = r->host.is_shared(a);
					r->backend_mode = HOLT_SHM_BACKEND_HOST_ARENA;
					snprintf(r->name, sizeof(r->name), "%s", arena_name);
					if (r->mem->magic != HOLT_SHM_MAGIC || r->mem->version != HOLT_SHM_VERSION ||
					    r->mem->total_bytes != (uint64_t)r->map_size) {
						init_layout(r->mem, r->map_size);
					}
					pthread_mutex_unlock(&g_shm_open_mu);
					return r;
				}
				r->host.close(a);
			}
		}

		int fd = shm_open(r->name, O_CREAT | O_EXCL | O_RDWR, 0600);
		if (fd >= 0) {
			created = 1;
		} else if (errno == EEXIST) {
			fd = shm_open(r->name, O_RDWR, 0600);
		}
		if (fd >= 0) {
			(void)flock(fd, LOCK_EX);
			int need_rebuild = created;
			if (!created) {
				/* Detect older/truncated layouts before mmap to avoid SIGBUS. */
				struct stat sb;
				if (fstat(fd, &sb) != 0 || sb.st_size != (off_t)r->map_size) {
					need_rebuild = 1;
				}
			}
			if (need_rebuild && ftruncate(fd, (off_t)r->map_size) != 0) {
				(void)flock(fd, LOCK_UN);
				close(fd);
				if (created) shm_unlink(r->name);
				pthread_mutex_unlock(&g_shm_open_mu);
				free(r);
				return NULL;
			}
			void *p = mmap(NULL, r->map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			if (p != MAP_FAILED) {
				r->fd = fd;
				r->mem = (shm_layout *)p;
				r->is_shared = 1;
				r->backend_mode = HOLT_SHM_BACKEND_POSIX;
				if (need_rebuild || r->mem->magic != HOLT_SHM_MAGIC ||
				    r->mem->version != HOLT_SHM_VERSION ||
				    r->mem->total_bytes != (uint64_t)r->map_size) {
					init_layout(r->mem, r->map_size);
				}
				(void)flock(fd, LOCK_UN);
				pthread_mutex_unlock(&g_shm_open_mu);
				return r;
			}
			(void)flock(fd, LOCK_UN);
			close(fd);
			if (created) shm_unlink(r->name);
		}
		pthread_mutex_unlock(&g_shm_open_mu);
	}

	/* Fallback: anonymous MAP_SHARED mapping. */
	void *p = mmap(NULL, r->map_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) {
		free(r);
		return NULL;
	}
	r->mem = (shm_layout *)p;
	r->is_shared = 1;
	r->backend_mode = HOLT_SHM_BACKEND_ANON;
	snprintf(r->name, sizeof(r->name), "/anon");
	init_layout(r->mem, r->map_size);
	return r;
}

holt_shm_region *holt_shm_open(const char *shm_name, int unlink_on_close) {
	return holt_shm_open_with_host(shm_name, unlink_on_close, NULL);
}

static _Atomic(holt_shm_region *) g_active_filter_arena = NULL;

void holt_shm_close(holt_shm_region *r) {
	if (!r) return;
	if (r->backend_mode == HOLT_SHM_BACKEND_HOST_ARENA) {
		if (r->arena && r->host.close) {
			r->host.close(r->arena);
		}
		free(r);
		return;
	}
	if (r->mem) munmap(r->mem, r->map_size);
	if (r->fd >= 0) close(r->fd);
	holt_shm_region *expected = r;
	atomic_compare_exchange_strong_explicit(&g_active_filter_arena, &expected, NULL,
	                                        memory_order_acq_rel, memory_order_relaxed);
	if (r->unlink_on_close && r->backend_mode == HOLT_SHM_BACKEND_POSIX && r->name[0] == '/') {
		shm_unlink(r->name);
	}
	free(r);
}

const char *holt_shm_backend_name(const holt_shm_region *r) {
	if (!r) return "off";
	switch (r->backend_mode) {
	case HOLT_SHM_BACKEND_HOST_ARENA: return "host_arena";
	case HOLT_SHM_BACKEND_POSIX:      return "posix_shm";
	case HOLT_SHM_BACKEND_ANON:       return "anon";
	}
	return "anon";
}

const char *holt_shm_segment_name(const holt_shm_region *r) {
	if (!r) return "off";
	if (r->name[0]) return r->name;
	return "/anon";
}

int holt_shm_lookup_host_slot(const holt_shm_region *r, const char *slot_name,
                              hw_shm_slot_view *view_out, const uint8_t **ptr_out) {
	if (ptr_out) *ptr_out = NULL;
	if (!r || !slot_name || !slot_name[0] || !view_out) return -1;
	memset(view_out, 0, sizeof(*view_out));
	if (r->backend_mode != HOLT_SHM_BACKEND_HOST_ARENA || !r->arena || !r->host.lookup_slot ||
	    !r->host.base || !r->host.size) {
		return 0;
	}
	if (r->host.lookup_slot(r->arena, slot_name, view_out) != 0) {
		return 0;
	}
	const uint8_t *base = (const uint8_t *)r->host.base(r->arena);
	size_t asize = r->host.size(r->arena);
	if (!base || view_out->offset + view_out->len > asize) {
		return -1;
	}
	if (ptr_out) *ptr_out = base + view_out->offset;
	return 1;
}

int holt_shm_get_stats(const holt_shm_region *r, holt_shm_stats *out) {
	if (!r || !r->mem || !out) return -1;
	memset(out, 0, sizeof(*out));
	out->is_shared = r->is_shared;
	out->is_host_arena = (r->backend_mode == HOLT_SHM_BACKEND_HOST_ARENA) ? 1 : 0;
	out->backend_mode = r->backend_mode;
	out->total_bytes = r->map_size;
	if (lock_layout(r->mem) != 0) return -1;
	out->generation = atomic_load(&r->mem->generation);
	for (size_t i = 0; i < HOLT_SHM_WASM_SLOTS; i++) {
		if (r->mem->wasm_slots[i].in_use) out->wasm_used++;
	}
	for (size_t i = 0; i < HOLT_SHM_FLIST_SLOTS; i++) {
		if (r->mem->flist_slots[i].in_use) out->filter_list_used++;
	}
	for (size_t i = 0; i < HOLT_SHM_ACCT_SLOTS; i++) {
		if (r->mem->acct_slots[i].in_use) out->account_used++;
	}
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}

int holt_shm_wasm_put(holt_shm_region *r, const char *key, const uint8_t *wasm, size_t wasm_len) {
	if (!r || !r->mem || !key || !key[0] || !wasm || wasm_len == 0 ||
	    wasm_len > HOLT_SHM_WASM_MAX_BYTES) {
		return -1;
	}
	if (lock_layout(r->mem) != 0) return -1;
	shm_wasm_slot *slot = NULL;
	for (size_t i = 0; i < HOLT_SHM_WASM_SLOTS; i++) {
		if (r->mem->wasm_slots[i].in_use && strcmp(r->mem->wasm_slots[i].key, key) == 0) {
			slot = &r->mem->wasm_slots[i];
			break;
		}
		if (!slot && !r->mem->wasm_slots[i].in_use) {
			slot = &r->mem->wasm_slots[i];
		}
	}
	if (!slot) slot = &r->mem->wasm_slots[0];
	slot->in_use = 1;
	snprintf(slot->key, sizeof(slot->key), "%s", key);
	slot->len = (uint32_t)wasm_len;
	memcpy(slot->data, wasm, wasm_len);
	uint64_t gen = atomic_fetch_add(&r->mem->generation, 1u) + 1u;
	if (r->backend_mode == HOLT_SHM_BACKEND_HOST_ARENA && r->arena &&
	    r->host.base && r->host.publish_slot) {
		const uint8_t *base = (const uint8_t *)r->host.base(r->arena);
		if (base && (const uint8_t *)slot->data >= base) {
			uint64_t off = (uint64_t)((const uint8_t *)slot->data - base);
			(void)r->host.publish_slot(r->arena, HW_SHM_SLOT_JS2WASM_BYTECODE,
			                           off, (uint64_t)wasm_len, gen);
		}
	}
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}

int holt_shm_wasm_get(holt_shm_region *r, const char *key, uint8_t *buf_out, size_t buf_cap,
                      size_t *len_out) {
	if (!r || !r->mem || !key || !key[0] || !buf_out || !len_out) return -1;
	*len_out = 0;
	if (lock_layout(r->mem) != 0) return -1;
	for (size_t i = 0; i < HOLT_SHM_WASM_SLOTS; i++) {
		shm_wasm_slot *s = &r->mem->wasm_slots[i];
		if (s->in_use && strcmp(s->key, key) == 0) {
			if (s->len > buf_cap) {
				pthread_mutex_unlock(&r->mem->mu);
				return -1;
			}
			memcpy(buf_out, s->data, s->len);
			*len_out = s->len;
			pthread_mutex_unlock(&r->mem->mu);
			return 1;
		}
	}
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}

int holt_shm_filter_list_put(holt_shm_region *r, const char *list_name,
                             const uint8_t *data, size_t data_len) {
	if (!r || !r->mem || !list_name || !list_name[0] || !data || data_len == 0 ||
	    data_len > HOLT_SHM_FLIST_MAX_BYTES) {
		return -1;
	}
	if (lock_layout(r->mem) != 0) return -1;
	shm_flist_slot *slot = NULL;
	for (size_t i = 0; i < HOLT_SHM_FLIST_SLOTS; i++) {
		if (r->mem->flist_slots[i].in_use && strcmp(r->mem->flist_slots[i].name, list_name) == 0) {
			slot = &r->mem->flist_slots[i];
			break;
		}
		if (!slot && !r->mem->flist_slots[i].in_use) {
			slot = &r->mem->flist_slots[i];
		}
	}
	if (!slot) slot = &r->mem->flist_slots[0];
	slot->in_use = 1;
	snprintf(slot->name, sizeof(slot->name), "%s", list_name);
	slot->len = (uint32_t)data_len;
	memcpy(slot->data, data, data_len);
	uint64_t gen = atomic_fetch_add(&r->mem->generation, 1u) + 1u;
	if (r->backend_mode == HOLT_SHM_BACKEND_HOST_ARENA && r->arena &&
	    r->host.base && r->host.publish_slot) {
		const uint8_t *base = (const uint8_t *)r->host.base(r->arena);
		if (base && (const uint8_t *)slot->data >= base) {
			uint64_t off = (uint64_t)((const uint8_t *)slot->data - base);
			(void)r->host.publish_slot(r->arena, HW_SHM_SLOT_HOLT_FILTER_LISTS,
			                           off, (uint64_t)data_len, gen);
		}
	}
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}

int holt_shm_filter_list_get(holt_shm_region *r, const char *list_name,
                             uint8_t *buf_out, size_t buf_cap, size_t *len_out) {
	if (!r || !r->mem || !list_name || !list_name[0] || !buf_out || !len_out) return -1;
	*len_out = 0;
	if (lock_layout(r->mem) != 0) return -1;
	for (size_t i = 0; i < HOLT_SHM_FLIST_SLOTS; i++) {
		shm_flist_slot *s = &r->mem->flist_slots[i];
		if (s->in_use && strcmp(s->name, list_name) == 0) {
			if (s->len > buf_cap) {
				pthread_mutex_unlock(&r->mem->mu);
				return -1;
			}
			memcpy(buf_out, s->data, s->len);
			*len_out = s->len;
			pthread_mutex_unlock(&r->mem->mu);
			return 1;
		}
	}
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}

void holt_shm_set_active_filter_arena(holt_shm_region *r) {
	atomic_store_explicit(&g_active_filter_arena, r, memory_order_release);
}

holt_shm_region *holt_shm_get_active_filter_arena(void) {
	return atomic_load_explicit(&g_active_filter_arena, memory_order_acquire);
}

static shm_acct_slot *find_or_alloc_acct(shm_layout *m, const char *ext_key) {
	shm_acct_slot *free_slot = NULL;
	for (size_t i = 0; i < HOLT_SHM_ACCT_SLOTS; i++) {
		if (m->acct_slots[i].in_use && strcmp(m->acct_slots[i].ext_key, ext_key) == 0) {
			return &m->acct_slots[i];
		}
		if (!free_slot && !m->acct_slots[i].in_use) {
			free_slot = &m->acct_slots[i];
		}
	}
	if (!free_slot) free_slot = &m->acct_slots[0];
	memset(free_slot, 0, sizeof(*free_slot));
	free_slot->in_use = 1;
	snprintf(free_slot->ext_key, sizeof(free_slot->ext_key), "%s", ext_key);
	snprintf(free_slot->presence, sizeof(free_slot->presence), "online");
	snprintf(free_slot->guild_folders, sizeof(free_slot->guild_folders), "[]");
	return free_slot;
}

int holt_shm_presence_set(holt_shm_region *r, const char *ext_key, const char *status,
                          uint64_t now_ms) {
	if (!r || !r->mem || !ext_key || !ext_key[0] || !status || !status[0]) return -1;
	if (lock_layout(r->mem) != 0) return -1;
	shm_acct_slot *s = find_or_alloc_acct(r->mem, ext_key);
	snprintf(s->presence, sizeof(s->presence), "%s", status);
	s->presence_ms = now_ms;
	atomic_fetch_add(&r->mem->generation, 1u);
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}

int holt_shm_presence_get(holt_shm_region *r, const char *ext_key, char *status_out,
                          size_t status_cap) {
	if (!r || !r->mem || !ext_key || !ext_key[0] || !status_out || status_cap == 0) return -1;
	if (lock_layout(r->mem) != 0) return -1;
	for (size_t i = 0; i < HOLT_SHM_ACCT_SLOTS; i++) {
		shm_acct_slot *s = &r->mem->acct_slots[i];
		if (s->in_use && strcmp(s->ext_key, ext_key) == 0) {
			snprintf(status_out, status_cap, "%s", s->presence[0] ? s->presence : "online");
			pthread_mutex_unlock(&r->mem->mu);
			return 1;
		}
	}
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}

int holt_shm_guild_folders_set(holt_shm_region *r, const char *ext_key, const char *folders_json) {
	if (!r || !r->mem || !ext_key || !ext_key[0] || !folders_json) return -1;
	if (strlen(folders_json) >= HOLT_SHM_FOLDERS_MAX) return -1;
	if (lock_layout(r->mem) != 0) return -1;
	shm_acct_slot *s = find_or_alloc_acct(r->mem, ext_key);
	snprintf(s->guild_folders, sizeof(s->guild_folders), "%s", folders_json);
	atomic_fetch_add(&r->mem->generation, 1u);
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}

int holt_shm_guild_folders_get(holt_shm_region *r, const char *ext_key, char *json_out,
                               size_t json_cap) {
	if (!r || !r->mem || !ext_key || !ext_key[0] || !json_out || json_cap == 0) return -1;
	if (lock_layout(r->mem) != 0) return -1;
	for (size_t i = 0; i < HOLT_SHM_ACCT_SLOTS; i++) {
		shm_acct_slot *s = &r->mem->acct_slots[i];
		if (s->in_use && strcmp(s->ext_key, ext_key) == 0) {
			snprintf(json_out, json_cap, "%s", s->guild_folders[0] ? s->guild_folders : "[]");
			pthread_mutex_unlock(&r->mem->mu);
			return 1;
		}
	}
	pthread_mutex_unlock(&r->mem->mu);
	return 0;
}
