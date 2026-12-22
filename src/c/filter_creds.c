/*
 * src/c/filter_creds.c - Unified credential loader for Holt filter probes.
 */
#include "holt/filter_creds.h"

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define HOLT_CRED_MAX_ENTRIES 256
#define HOLT_CRED_KEY_MAX     128
#define HOLT_CRED_VAL_MAX     2048

typedef struct holt_cred_entry {
	char key[HOLT_CRED_KEY_MAX];
	char val[HOLT_CRED_VAL_MAX];
} holt_cred_entry;

static pthread_mutex_t g_cred_mu = PTHREAD_MUTEX_INITIALIZER;
static holt_cred_entry g_entries[HOLT_CRED_MAX_ENTRIES];
static size_t g_entry_count = 0;
static char g_loaded_path[512] = { 0 };
static time_t g_loaded_mtime = 0;
static off_t g_loaded_size = -1;
static int g_loaded_ok = 0;
static int g_loaded_exists = -1;
static uint64_t g_cred_gen = 1;

static char *trim_ascii(char *s) {
	while (*s && isspace((unsigned char)*s)) s++;
	size_t n = strlen(s);
	while (n > 0 && isspace((unsigned char)s[n - 1])) {
		s[--n] = '\0';
	}
	return s;
}

static void cred_load_locked(const char *path) {
	g_entry_count = 0;
	g_loaded_ok = 0;
	g_loaded_mtime = 0;
	g_loaded_size = -1;
	snprintf(g_loaded_path, sizeof(g_loaded_path), "%s", path);

	struct stat st;
	if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
		if (g_loaded_exists != 0) {
			g_cred_gen++;
		}
		g_loaded_exists = 0;
		g_loaded_ok = 1;
		return;
	}
	FILE *fp = fopen(path, "r");
	if (!fp) {
		g_loaded_exists = 0;
		return;
	}

	char line[HOLT_CRED_KEY_MAX + HOLT_CRED_VAL_MAX + 64];
	while (fgets(line, sizeof(line), fp) != NULL) {
		char *p = trim_ascii(line);
		if (!p[0] || p[0] == '#') continue;
		if (strncmp(p, "export ", 7u) == 0 || strncmp(p, "export\t", 7u) == 0) {
			p = trim_ascii(p + 7u);
		}
		char *eq = strchr(p, '=');
		if (!eq || eq == p) continue;
		*eq = '\0';
		char *key = trim_ascii(p);
		char *val = trim_ascii(eq + 1);
		if (!key[0] || !val[0]) continue;

		size_t vlen = strlen(val);
		if (vlen >= 2u && ((val[0] == '"' && val[vlen - 1u] == '"') ||
		                   (val[0] == '\'' && val[vlen - 1u] == '\''))) {
			val[vlen - 1u] = '\0';
			val++;
		}
		if (!val[0]) continue;

		/* Update existing key in-place if repeated, else append. */
		holt_cred_entry *slot = NULL;
		for (size_t i = 0; i < g_entry_count; i++) {
			if (strcmp(g_entries[i].key, key) == 0) {
				slot = &g_entries[i];
				break;
			}
		}
		if (!slot) {
			if (g_entry_count >= HOLT_CRED_MAX_ENTRIES) continue;
			slot = &g_entries[g_entry_count++];
		}
		snprintf(slot->key, sizeof(slot->key), "%s", key);
		snprintf(slot->val, sizeof(slot->val), "%s", val);
	}
	fclose(fp);
	g_loaded_mtime = st.st_mtime;
	g_loaded_size = st.st_size;
	g_loaded_exists = 1;
	g_loaded_ok = 1;
	g_cred_gen++;
}

static void cred_sync_locked(void) {
	const char *path = getenv(HOLT_CREDENTIALS_FILE_ENV);
	if (!path || !path[0]) path = HOLT_CREDENTIALS_DEFAULT_PATH;

	int need_reload = (!g_loaded_ok || strcmp(g_loaded_path, path) != 0);
	if (!need_reload) {
		struct stat st;
		int exists = (stat(path, &st) == 0 && S_ISREG(st.st_mode)) ? 1 : 0;
		if (exists != g_loaded_exists) {
			need_reload = 1;
		} else if (exists && (st.st_mtime != g_loaded_mtime || st.st_size != g_loaded_size)) {
			need_reload = 1;
		}
	}
	if (need_reload) {
		cred_load_locked(path);
	}
}

const char *holt_cred_get(const char *name) {
	if (!name || !name[0]) return NULL;

	/* Process environment always takes precedence over the credentials file. */
	const char *env_val = getenv(name);
	if (env_val && env_val[0]) return env_val;

	pthread_mutex_lock(&g_cred_mu);
	cred_sync_locked();

	const char *found = NULL;
	for (size_t i = 0; i < g_entry_count; i++) {
		if (strcmp(g_entries[i].key, name) == 0) {
			found = g_entries[i].val;
			break;
		}
	}
	pthread_mutex_unlock(&g_cred_mu);
	return (found && found[0]) ? found : NULL;
}

uint64_t holt_cred_generation(void) {
	pthread_mutex_lock(&g_cred_mu);
	cred_sync_locked();
	uint64_t gen = g_cred_gen;
	pthread_mutex_unlock(&g_cred_mu);
	return gen;
}

void holt_cred_reload(void) {
	pthread_mutex_lock(&g_cred_mu);
	g_loaded_ok = 0;
	g_loaded_size = -1;
	g_loaded_exists = -1;
	g_cred_gen++;
	pthread_mutex_unlock(&g_cred_mu);
}

void holt_cred_clear(void) {
	pthread_mutex_lock(&g_cred_mu);
	g_entry_count = 0;
	g_loaded_ok = 0;
	g_loaded_path[0] = '\0';
	g_loaded_mtime = 0;
	g_loaded_size = -1;
	g_loaded_exists = -1;
	g_cred_gen++;
	pthread_mutex_unlock(&g_cred_mu);
}
