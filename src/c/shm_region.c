/*
 * src/c/shm_region.c - POSIX shared memory arena for Holt and JS2WASM.
 */
#include "holt/shm_region.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
	char name[128];
};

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

holt_shm_region *holt_shm_open(const char *shm_name, int unlink_on_close) {
	holt_shm_region *r = calloc(1, sizeof(*r));
	if (!r) return NULL;
	r->fd = -1;
	r->map_size = sizeof(shm_layout);
	r->unlink_on_close = unlink_on_close;

	int use_named = (shm_name && shm_name[0] == '/' && strcmp(shm_name, "/anon") != 0);
	int created = 0;

	if (use_named) {
		snprintf(r->name, sizeof(r->name), "%s", shm_name);
		int fd = shm_open(r->name, O_CREAT | O_EXCL | O_RDWR, 0600);
		if (fd >= 0) {
			created = 1;
		} else if (errno == EEXIST) {
			fd = shm_open(r->name, O_RDWR, 0600);
		}
		if (fd >= 0) {
			if (created && ftruncate(fd, (off_t)r->map_size) != 0) {
				close(fd);
				shm_unlink(r->name);
				free(r);
				return NULL;
			}
			void *p = mmap(NULL, r->map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			if (p != MAP_FAILED) {
				r->fd = fd;
				r->mem = (shm_layout *)p;
				r->is_shared = 1;
				if (created || r->mem->magic != HOLT_SHM_MAGIC || r->mem->version != HOLT_SHM_VERSION) {
					init_layout(r->mem, r->map_size);
				}
				return r;
			}
			close(fd);
			if (created) shm_unlink(r->name);
		}
	}

	/* Fallback: anonymous MAP_SHARED mapping. */
	void *p = mmap(NULL, r->map_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) {
		free(r);
		return NULL;
	}
	r->mem = (shm_layout *)p;
	r->is_shared = 1;
	r->name[0] = '\0';
	init_layout(r->mem, r->map_size);
	return r;
}

void holt_shm_close(holt_shm_region *r) {
	if (!r) return;
	if (r->mem) munmap(r->mem, r->map_size);
	if (r->fd >= 0) close(r->fd);
	if (r->unlink_on_close && r->name[0] == '/') {
		shm_unlink(r->name);
	}
	free(r);
}

int holt_shm_get_stats(const holt_shm_region *r, holt_shm_stats *out) {
	if (!r || !r->mem || !out) return -1;
	memset(out, 0, sizeof(*out));
	out->is_shared = r->is_shared;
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
	atomic_fetch_add(&r->mem->generation, 1u);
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
	atomic_fetch_add(&r->mem->generation, 1u);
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
