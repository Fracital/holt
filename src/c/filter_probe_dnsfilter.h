/*
 * src/c/filter_probe_dnsfilter.h - DNSFilter domain categorization probe.
 *
 * Endpoint (verified live 2026-12-20):
 *   GET https://api.dnsfilter.com/v1/domains/user_lookup?fqdn=<percent-encoded-host>
 *   Headers:
 *     Authorization: Token <token>
 *     Accept: application/json
 *
 * Token resolution:
 *   Reads HOLT_DNSFILTER_TOKEN from the environment first; if unset or empty,
 *   falls back to reading the token from the file path in HOLT_DNSFILTER_TOKEN_FILE
 *   so local runs and containers do not need a systemd env file. There is no
 *   built-in fallback token; without either source the probe is unconfigured
 *   (holt_fp_dnsfilter_register() returns 1 and holt_fp_dnsfilter_probe_check()
 *   sets HOLT_VERDICT_ERROR and returns -1).
 *
 * Category ID table:
 *   Synced directly from the public zero-auth endpoint
 *   GET https://api.dnsfilter.com/v1/categories (55 Webshrinker/DNSFilter
 *   categories, verified live 2026-12-20). This fixes the stale ID map where
 *   category 11 was mislabeled as Child Abuse instead of Education & Self Help
 *   and category 25 was mislabeled as Games instead of Proxy & Filter Avoidance.
 *
 * Exposed as a standalone header so the coordinator/wireup worker can wire it
 * into filter_vendor_probes.c without colliding with concurrent edits.
 */
#ifndef HOLT_FILTER_PROBE_DNSFILTER_H
#define HOLT_FILTER_PROBE_DNSFILTER_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_DNSFILTER_SLUG         "dnsfilter"
#define HOLT_DNSFILTER_DISPLAY_NAME "DNSFilter"
#define HOLT_DNSFILTER_ENDPOINT     "https://api.dnsfilter.com/v1/domains/user_lookup"
#define HOLT_DNSFILTER_RESP_CAP     16384u

/*
 * Return the human-readable category name for a DNSFilter category ID from the
 * live /v1/categories table, or NULL if unknown.
 */
const char *holt_fp_dnsfilter_cat_name(int id);

/*
 * Return 1 if the DNSFilter category ID is blocked under default K-12/enterprise
 * policy (Adult Content, Drugs, Gambling, Hacking & Cracking, Proxy & Filter
 * Avoidance, Weapons, P2P & Illegal, Phishing, Botnet, Cryptomining, Malware,
 * Terrorism & Hate, Malicious Domain Protection, Self Harm, Suspicious &
 * Deceptive), else 0.
 */
int holt_fp_dnsfilter_is_blocked_cat(int id);

/*
 * Parse a DNSFilter /v1/domains/user_lookup JSON:API response body.
 *
 * Observed live response shapes (2026-12-20):
 *   example.com:
 *     {"data":{"id":"","type":"domains","attributes":{"name":"example.com","host":"example.com"},
 *      "relationships":{"categories":{"data":[{"id":"19","type":"categories"}]},"applications":{"data":[]}}}}
 *   pornhub.com:
 *     {"data":{"id":"","type":"domains","attributes":{"name":"pornhub.com","host":"pornhub.com"},
 *      "relationships":{"categories":{"data":[{"id":"2","type":"categories"}]},
 *      "applications":{"data":[{"id":377,"name":"pornhub","category":"BETA"}]}}}}
 *   croxyproxy.com:
 *     {"data":{"id":"","type":"domains","attributes":{"name":"croxyproxy.com","host":"croxyproxy.com"},
 *      "relationships":{"categories":{"data":[{"id":"19","type":"categories"},{"id":"25","type":"categories"}]},
 *      "applications":{"data":[]}}}}
 *
 * Returns 0 on success (populating out->verdict and out->category), or -1 on
 * invalid input, error JSON, missing "data"/"categories" structure, or
 * malformed JSON.
 */
int holt_fp_dnsfilter_parse_response(const char *body, size_t len, holt_filter_result *out);

/*
 * Load the DNSFilter API token from HOLT_DNSFILTER_TOKEN, falling back to
 * reading the file at HOLT_DNSFILTER_TOKEN_FILE (trimming surrounding ASCII
 * whitespace). Returns 0 on success with the NUL-terminated token in out,
 * or -1 if no usable token is available.
 */
int holt_fp_dnsfilter_load_token(char *out, size_t cap);

/*
 * Probe callback matching holt_filter_provider_ops.check.
 * Loads the token via holt_fp_dnsfilter_load_token(); if unavailable,
 * sets out->verdict = HOLT_VERDICT_ERROR and returns -1.
 * Otherwise performs GET https://api.dnsfilter.com/v1/domains/user_lookup?fqdn=<host>
 * and feeds the response to holt_fp_dnsfilter_parse_response().
 * Returns 0 on success, -1 on missing token, transport, HTTP, or parse error.
 */
int holt_fp_dnsfilter_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out);

/*
 * Register the DNSFilter probe with eng under slug "dnsfilter" (auth "env").
 * Returns 0 if registered, 1 if skipped (no usable token from env or file, or
 * no libcurl), or -1 on error.
 */
int holt_fp_dnsfilter_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_DNSFILTER_H */
