/*
 * include/holt/filter_creds.h - Unified credential lookup for Holt filter probes.
 *
 * Resolution order for holt_cred_get(name):
 *   1. Process environment (getenv(name)) when non-NULL and non-empty.
 *   2. Optional credentials file pointed to by HOLT_CREDENTIALS_FILE
 *      (defaults to /etc/holywisp/holt-credentials.env when unset).
 *
 * The file parser supports KEY=VALUE lines, optional leading "export ",
 * '#' comments, blank lines, and matching single or double quotes.
 * Thread-safe and auto-reloads when the file path, mtime, or size changes.
 */
#ifndef HOLT_FILTER_CREDS_H
#define HOLT_FILTER_CREDS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_CREDENTIALS_FILE_ENV     "HOLT_CREDENTIALS_FILE"
#define HOLT_CREDENTIALS_DEFAULT_PATH "/etc/holywisp/holt-credentials.env"

/*
 * Return the credential value for `name` (process env wins over credentials file),
 * or NULL if unset/empty in both.
 */
const char *holt_cred_get(const char *name);

/*
 * Return the current credentials generation counter, checking the file's
 * path, mtime, and size and reloading (incrementing the counter) on change.
 */
uint64_t holt_cred_generation(void);

/* Force reload of the credentials file on the next holt_cred_get() call. */
void holt_cred_reload(void);

/* Clear cached credentials in memory (primarily for unit tests). */
void holt_cred_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_CREDS_H */
