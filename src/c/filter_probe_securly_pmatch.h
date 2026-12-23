/*
 * src/c/filter_probe_securly_pmatch.h - Securly AES-encrypted phrase match list probe.
 *
 * Evidence: securly-for-chromebooks-legacy/unpacked/securly.min.js
 *   - URL: http://cdn1.securly.com/pmatch.json (override: HOLT_SECURLY_PMATCH_FILE)
 *   - Encryption: OpenSSL-compatible CryptoJS AES-256-CBC ("Salted__" + 8-byte salt,
 *     EVP_BytesToKey MD5), passphrase "SeCuRlY@321$".
 *   - Categories: Bully, Grief, Violence.
 */
#ifndef HOLT_FILTER_PROBE_SECURLY_PMATCH_H
#define HOLT_FILTER_PROBE_SECURLY_PMATCH_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_SECURLY_PMATCH_SLUG         "securly-pmatch"
#define HOLT_SECURLY_PMATCH_DISPLAY_NAME "Securly PhraseMatch"
#define HOLT_SECURLY_PMATCH_SOURCE       "securly-pmatch-list"
#define HOLT_SECURLY_PMATCH_URL          "http://cdn1.securly.com/pmatch.json"
#define HOLT_SECURLY_PMATCH_PASSPHRASE   "SeCuRlY@321$"
#define HOLT_SECURLY_PMATCH_DEFAULT_PATH "/opt/holt/extensions/securly/pmatch.json"

/* Decrypt a CryptoJS "Salted__" base64 AES-256-CBC payload using passphrase. Returns 0 on success. */
int holt_fp_securly_pmatch_decrypt(const char *b64, size_t b64_len, const char *passphrase,
                                   char **plain_out, size_t *plain_len_out);

/* Match a URL or query string against a decrypted pmatch JSON object {"Bully":[...],"Grief":[...],"Violence":[...]}. */
int holt_fp_securly_pmatch_match_json(const char *json, size_t len, const char *text,
                                      holt_filter_result *out);

/* Provider callback matching holt_filter_provider_ops.check. */
int holt_fp_securly_pmatch_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out);

/* Register the Securly PhraseMatch probe on eng. Returns 0 on success. */
int holt_fp_securly_pmatch_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SECURLY_PMATCH_H */
