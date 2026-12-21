/*
 * src/c/filter_probe_zeroroute.h - Zero-auth filter routes, compiled-in
 * taxonomies, and second-tenant probes for Blocksi, iBoss, Securly, and
 * Linewize.
 *
 * Provides:
 *   - Blocksi Web v1 (92-entry) and AI v2 (89-entry) category tables
 *     extracted from Blocksi Chrome extension celjchjgliegnlalhjegfcaacphgdkij
 *   - blocksi_b: Blocksi AI LLM URL classifier (api.blocksi.net/url-classifier-llm/predict_url)
 *   - blocksi_v2: Blocksi v2 full-url-existence cache (api.blocksi.net/v2/url-classifier-llm/full-url-existence)
 *   - iboss_b / iboss_c: iBoss multi-cluster probes (cn-1174729911-vnsg11510 and bmg70338)
 *   - Securly 64-bit category bitmask decoder (35 category + 7 shared flags)
 *   - securly_b: Securly second regional broker cluster (useast-www.securly.com)
 *   - securly_squid: Securly zero-auth squid DNS filter via CURLOPT_RESOLVE
 *   - linewize_b / linewize_nz: Linewize deviceid probes (US PHYS-SMIC-US-0000-3190 and NZ .school.nz) plus
 *     sphirewall.{theme,category,subcategory} splitter and blocked signature set
 */
#ifndef HOLT_FILTER_PROBE_ZEROROUTE_H
#define HOLT_FILTER_PROBE_ZEROROUTE_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Blocksi Web v1 & AI v2 ------------------------------------------------------------------ */

#define HOLT_BLOCKSI_AI_SLUG         "blocksi_b"
#define HOLT_BLOCKSI_AI_PRIMARY_SLUG "blocksi"
#define HOLT_BLOCKSI_AI_DISPLAY_NAME "Blocksi AI (Classifier)"
#define HOLT_BLOCKSI_AI_URL          "https://api.blocksi.net/url-classifier-llm/predict_url"
#define HOLT_BLOCKSI_AI_AUTH_HEADER  "Authorization: Basic QXp6YXo6QmxvY2tzaUthcmlt"

#define HOLT_BLOCKSI_V2_SLUG                "blocksi_v2"
#define HOLT_BLOCKSI_V2_PRIMARY_SLUG        "blocksi"
#define HOLT_BLOCKSI_V2_DISPLAY_NAME        "Blocksi v2 (Full-URL Cache)"
#define HOLT_BLOCKSI_V2_URL                 "https://api.blocksi.net/v2/url-classifier-llm/full-url-existence"
/* Vendor-global Basic pair from public CRX ghlpmldmjjhmdgmneoaibbegkjjbonbk (v4.9.28); overridable via HOLT_BLOCKSI_V2_AUTH. */
#define HOLT_BLOCKSI_V2_DEFAULT_AUTH_HEADER "Authorization: Basic VVJMc19DbGFzc2lmaWVyOlRpdGV1Zl8yMDI1"

/*
 * Look up a Blocksi Web v1 category ID (from service1.blocksi.net/getRating.json).
 * Returns "Unknown" for unmapped IDs; never returns NULL.
 */
const char *holt_fp_blocksi_cat_name(int id);

/* Look up the Blocksi Web v1 major group name for a category ID. Never returns NULL. */
const char *holt_fp_blocksi_cat_group(int id);

/*
 * Return the default school verdict kind for a Blocksi Web v1 category ID:
 *   0 = allow, 1 = block, 2 = warn, 3 = unknown (700 or negative/unmapped).
 */
int holt_fp_blocksi_cat_verdict_kind(int id);

/* Return the compiled-in Blocksi Web v1 table entry count (92). */
size_t holt_fp_blocksi_web_cat_count(void);

/* Look up a Blocksi AI v2 category ID. Returns "Unknown" if unmapped; never NULL. */
const char *holt_fp_blocksi_ai_cat_name(int id);

/* Return the compiled-in Blocksi AI v2 table entry count (89). */
size_t holt_fp_blocksi_ai_cat_count(void);

/*
 * Build the JSON POST body and Authorization header for Blocksi AI predict_url.
 * Returns 0 on success, -1 on invalid args or buffer overflow.
 */
int holt_fp_blocksi_ai_build_request(const char *host, const char *canonical_url,
                                     char *body_out, size_t body_cap,
                                     char *auth_hdr_out, size_t auth_cap);

/*
 * Parse a Blocksi AI predict_url JSON response into out.
 * Sets out->verdict = HOLT_VERDICT_ERROR and returns -1 if no category marker is present.
 */
int holt_fp_blocksi_ai_parse_reply(const char *body, size_t len, holt_filter_result *out);

/* Second-tenant probe callback for blocksi_b (api.blocksi.net LLM classifier). */
int holt_fp_blocksi_ai_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/*
 * Build the JSON POST body and Authorization header for Blocksi v2 full-url-existence.
 * Uses auth_override if non-empty, else HOLT_BLOCKSI_V2_AUTH env var, else vendor default.
 * Returns 0 on success, -1 on invalid args or buffer overflow.
 */
int holt_fp_blocksi_v2_build_request(const char *host, const char *canonical_url,
                                     const char *auth_override,
                                     char *body_out, size_t body_cap,
                                     char *auth_hdr_out, size_t auth_cap);

/*
 * Parse a Blocksi v2 full-url-existence JSON response into out.
 * Treats literal "undefined" as HOLT_VERDICT_UNKNOWN ("Uncategorized"), never as a category.
 * Sets out->verdict = HOLT_VERDICT_ERROR and returns -1 if no category key is present.
 */
int holt_fp_blocksi_v2_parse_reply(const char *body, size_t len, holt_filter_result *out);

/* Probe callback for blocksi_v2 (api.blocksi.net/v2/url-classifier-llm/full-url-existence). */
int holt_fp_blocksi_v2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/* ---- iBoss Multi-Cluster (B & C) ------------------------------------------------------------- */

#define HOLT_IBOSS2_SLUG            "iboss_b"
#define HOLT_IBOSS2_PRIMARY_SLUG    "iboss"
#define HOLT_IBOSS2_DISPLAY_NAME    "iBoss (Cluster B)"
#define HOLT_IBOSS2_DEFAULT_CLUSTER "cn-1174729911-vnsg11510.ibosscloud.com"
#define HOLT_IBOSS3_SLUG            "iboss_c"
#define HOLT_IBOSS3_PRIMARY_SLUG    "iboss"
#define HOLT_IBOSS3_DISPLAY_NAME    "iBoss (Cluster C)"
#define HOLT_IBOSS3_DEFAULT_CLUSTER "bmg70338.ibosscloud.com"
#define HOLT_IBOSS_DEFAULT_KEY      "29XA3PD231"

/* Return the number of verified live iBoss clusters (3). */
size_t holt_fp_iboss_cluster_count(void);

/* Return the i-th verified live iBoss cluster hostname, or NULL if out of range. */
const char *holt_fp_iboss_cluster(size_t index);

/*
 * Run an iBoss performUrlFiltering check against an explicit cluster host.
 * Defined in filter_vendor_probes.c so primary and cluster B/C share one wire path.
 */
int holt_fp_iboss_check_cluster(const char *cluster, const char *key, const char *email,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out);

/* Second-tenant probe callback for iboss_b (HOLT_IBOSS_CLUSTER2 or cluster B default). */
int holt_fp_iboss2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/* Third-tenant probe callback for iboss_c (HOLT_IBOSS_CLUSTER3 or cluster C default). */
int holt_fp_iboss3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/* ---- Securly bitmask decoder, Squid DNS filter, and Cluster B -------------------------------- */

#define HOLT_SECURLY2_SLUG            "securly_b"
#define HOLT_SECURLY2_PRIMARY_SLUG    "securly"
#define HOLT_SECURLY2_DISPLAY_NAME    "Securly (US-East Broker)"
#define HOLT_SECURLY2_DEFAULT_CLUSTER "https://useast-www.securly.com/crextn"
#define HOLT_SECURLY2_DEFAULT_EMAIL   "student@k12.hi.us"

#define HOLT_SECURLY_SQUID_SLUG         "securly_squid"
#define HOLT_SECURLY_SQUID_PRIMARY_SLUG "securly"
#define HOLT_SECURLY_SQUID_DISPLAY_NAME "Securly (Squid DNS Zero-Auth)"

/*
 * Look up a single Securly category bit (0-63).
 * Sets *is_school_blocked = 1 for school-blocked bits and *is_shared_flag = 1
 * for shared classifier/metadata bits (16, 23, 25, 26, 36, 41, 42).
 * Returns NULL for unmapped bits.
 */
const char *holt_fp_securly_bit_name(int bit, int *is_school_blocked, int *is_shared_flag);

/*
 * Decode a 64-bit Securly category bitmask into a comma-separated label list in out.
 * Writes "Uncategorized" when mask == 0, and "Unknown category bit <N>" for any
 * unmapped set bit. Sets *has_blocked_out = 1 if any school-blocked bit is set.
 * Returns the number of set bits decoded, or -1 on invalid args.
 */
int holt_fp_securly_decode_bitmask(uint64_t mask, char *out, size_t out_cap,
                                   int *has_blocked_out);

/*
 * Parse a Securly squid DNS 307 Location header pointing to
 * www-filter.c*.securly.com/broker/dns?...&categoryid=<mask>.
 * Sets out->verdict = HOLT_VERDICT_ERROR and returns -1 if Location is not a
 * Securly broker/dns redirect or has no valid categoryid.
 */
int holt_fp_securly_squid_parse_location(const char *location, holt_filter_result *out);

/*
 * Validate HTTP status (must be 307) and Location header for a Securly squid response.
 * Any non-307 status or missing categoryid sets out->verdict = HOLT_VERDICT_ERROR and returns -1.
 */
int holt_fp_securly_squid_parse_response(long http_status, const char *location,
                                         holt_filter_result *out);

/* Return the number of verified working Securly squid filter IPs (5). */
size_t holt_fp_securly_squid_ip_count(void);

/* Return the i-th verified working Securly squid filter IP, or NULL if out of range. */
const char *holt_fp_securly_squid_ip(size_t index);

/* Zero-auth Securly squid DNS probe using CURLOPT_RESOLVE against working squid IPs. */
int holt_fp_securly_squid_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                      const char *canonical_url, const char *host,
                                      holt_filter_result *out);

/*
 * Run a Securly crextn/broker check against an explicit cluster URL and email.
 * Defined in filter_vendor_probes.c so primary and cluster B share one wire path.
 */
int holt_fp_securly_check_cluster(const char *cluster_url, const char *email,
                                  const char *host, holt_filter_result *out);

/* Second-tenant probe callback for securly_b (useast-www.securly.com / k12.hi.us). */
int holt_fp_securly2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out);

/* ---- Linewize second device & sphirewall signature vocabulary -------------------------------- */

#define HOLT_LINEWIZE2_SLUG                 "linewize_b"
#define HOLT_LINEWIZE2_PRIMARY_SLUG         "linewize"
#define HOLT_LINEWIZE2_DISPLAY_NAME         "Linewize (PHYS-SMIC-US)"
#define HOLT_LINEWIZE2_DEFAULT_DEVICE_ID    "PHYS-SMIC-US-0000-3190"
#define HOLT_LINEWIZE_NZ_SLUG               "linewize_nz"
#define HOLT_LINEWIZE_NZ_PRIMARY_SLUG       "linewize"
#define HOLT_LINEWIZE_NZ_DISPLAY_NAME       "Linewize (NZ .school.nz)"
#define HOLT_LINEWIZE_NZ_DEFAULT_DEVICE_ID  "stjohns.school.nz"
#define HOLT_LINEWIZE_DEFAULT_BASE_URL      "https://mvgateway.syd-1.linewize.net"

/* Return the number of verified live NZ .school.nz Linewize device IDs (18). */
size_t holt_fp_linewize_nz_tenant_count(void);

/* Return the i-th verified live NZ .school.nz device ID, or NULL if out of range. */
const char *holt_fp_linewize_nz_tenant(size_t index);

/*
 * Parse a Linewize /get/verdict JSON response (supports both full gateway keys
 * verdict/method/signatures/rule and compact keys v/m/sig/rule).
 * Rejects invalid_deviceid and missing verdict markers with HOLT_VERDICT_ERROR (-1).
 */
int holt_fp_linewize_parse_deviceid_verdict(const char *body, size_t len,
                                            holt_filter_result *out);

/*
 * Build a Linewize /get/verdict request URL with deviceid, cev=3.3.0, identity,
 * and requested_website query parameters. Returns 0 on success, -1 on error.
 */
int holt_fp_linewize_build_verdict_url(const char *base_url, const char *device_id,
                                       const char *identity, const char *host,
                                       char *out, size_t out_cap);

/*
 * Split a Linewize sphirewall dotted signature (e.g. "sphirewall.application.porn"
 * or "sphirewall.blocklist.proxies") into theme, category, and subcategory.
 * Returns the number of parts parsed (1-3), or -1 on empty/NULL input.
 */
int holt_fp_linewize_split_sig(const char *raw, char *theme_out, size_t tcap,
                               char *cat_out, size_t ccap,
                               char *sub_out, size_t scap);

/*
 * Return 1 if a Linewize signature or subcategory name is in the compiled-in
 * blocked-signature vocabulary (27 entries), 0 otherwise.
 */
int holt_fp_linewize_is_blocked_sig(const char *sig);

/* Return the compiled-in Linewize blocked-signature vocabulary count (27). */
size_t holt_fp_linewize_blocked_sig_count(void);

/* Second-tenant probe callback for linewize_b (PHYS-SMIC-US-0000-3190). */
int holt_fp_linewize2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out);

/* NZ tenant probe callback for linewize_nz (stjohns.school.nz on mvgateway.syd-1). */
int holt_fp_linewize_nz_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out);

/* ---- Securly CIPA Offline SHA-1 Host Hash Set ------------------------------------------------ */

#define HOLT_SECURLY_CIPA_SLUG         "securly_cipa"
#define HOLT_SECURLY_CIPA_PRIMARY_SLUG "securly"
#define HOLT_SECURLY_CIPA_DISPLAY_NAME "Securly (CIPA Offline Set)"
#define HOLT_SECURLY_CIPA_SOURCE       "securly-cipa-offline"
#define HOLT_SECURLY_CIPA_ENV_PATH     "HOLT_SECURLY_CIPA_LIST_PATH"
#define HOLT_SECURLY_CIPA_DEFAULT_PATH "/opt/holt/extensions/securly/cipa-set-encrypted.txt"
#define HOLT_SECURLY_CIPA_STAGING_PATH \
	"/home/dev/.local/share/holt/extensions-staging/securly/cipa-set-encrypted.txt"
#define HOLT_SECURLY_CIPA_BLOCK_LABEL  "Securly CIPA Set"
#define HOLT_SECURLY_CIPA_ALLOW_LABEL  "Not in Securly CIPA Set"

/*
 * Compute raw 20-byte SHA-1 digest of data[0..len-1] into out[20].
 */
void holt_fp_sha1(const uint8_t *data, size_t len, uint8_t out[20]);

/*
 * Look up host (and parent domain suffixes) in the loaded Securly CIPA SHA-1 set.
 * Returns 1 when blocked, 0 when allowed (miss), or -1 when the list file is
 * missing, unreadable, malformed, or host is empty.
 */
int holt_fp_securly_cipa_lookup(const char *host);

/*
 * Copy the path that failed to load into out (empty string if loaded).
 * Returns 0 on success, -1 if out is NULL or cap is 0.
 */
int holt_fp_securly_cipa_missing_path(char *out, size_t cap);

/*
 * Probe callback matching holt_filter_provider_ops.check for Securly CIPA offline list.
 * Missing or malformed list files return 0 with out->verdict = HOLT_VERDICT_ERROR.
 */
int holt_fp_securly_cipa_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out);

/*
 * Register the Securly CIPA offline probe with eng under slug "securly_cipa".
 * Returns 0 on success, -1 on error.
 */
int holt_fp_securly_cipa_register(holt_filter_engine *eng);

/*
 * Release cached hash table and reset loader state so the next lookup reloads
 * from HOLT_SECURLY_CIPA_LIST_PATH or the default/staging paths.
 */
void holt_fp_securly_cipa_reset(void);

/* ---- Linewize Offline Fallback Domain List --------------------------------------------------- */

#define HOLT_LINEWIZE_FALLBACK_SLUG         "linewize_fallback"
#define HOLT_LINEWIZE_FALLBACK_PRIMARY_SLUG "linewize"
#define HOLT_LINEWIZE_FALLBACK_DISPLAY_NAME "Linewize (Fallback Offline List)"
#define HOLT_LINEWIZE_FALLBACK_SOURCE       "linewize-fallback-offline"
#define HOLT_LINEWIZE_FALLBACK_ENV_PATH     "HOLT_LINEWIZE_FALLBACK_LIST_PATH"
#define HOLT_LINEWIZE_FALLBACK_DEFAULT_PATH \
	"/opt/holt/extensions/linewizeConnect/offscreen/assets/domains.json"
#define HOLT_LINEWIZE_FALLBACK_STAGING_PATH \
	"/home/dev/.local/share/holt/extensions-staging/linewizeConnect/offscreen/assets/domains.json"
#define HOLT_LINEWIZE_FALLBACK_BLOCK_LABEL  "Linewize Fallback List"
#define HOLT_LINEWIZE_FALLBACK_ALLOW_LABEL  "Not in Linewize Fallback List"

/*
 * Look up host (and parent domain suffixes) in the loaded Linewize fallback JSON domain list.
 * Returns 1 when blocked, 0 when allowed (miss), or -1 when the list file is
 * missing, unreadable, malformed, or host is empty.
 */
int holt_fp_linewize_fallback_lookup(const char *host);

/*
 * Copy the path that failed to load into out (empty string if loaded).
 * Returns 0 on success, -1 if out is NULL or cap is 0.
 */
int holt_fp_linewize_fallback_missing_path(char *out, size_t cap);

/*
 * Probe callback matching holt_filter_provider_ops.check for Linewize fallback offline list.
 * Registered separately from live Linewize gateway probes so gateway failures remain ERROR.
 */
int holt_fp_linewize_fallback_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                          const char *canonical_url, const char *host,
                                          holt_filter_result *out);

/*
 * Register the Linewize fallback offline probe with eng under slug "linewize_fallback".
 * Returns 0 on success, -1 on error.
 */
int holt_fp_linewize_fallback_register(holt_filter_engine *eng);

/*
 * Release cached hash table and reset loader state so the next lookup reloads
 * from HOLT_LINEWIZE_FALLBACK_LIST_PATH or the default/staging paths.
 */
void holt_fp_linewize_fallback_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_ZEROROUTE_H */
