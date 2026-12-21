/*
 * src/c/filter_probe_nsw.h - Multi-tenant Netsweeper / LanSchool probe,
 * deny URL parser, full category vocabulary, and second-tenant registration.
 *
 * Netsweeper's per-district filter nodes expose the tenant policy by node
 * hostname on port 3431 (not by the numeric group ID in the request). Each
 * verified public node can be queried independently so Holt can cross-check
 * verdicts and policy names across districts.
 */
#ifndef HOLT_FILTER_PROBE_NSW_H
#define HOLT_FILTER_PROBE_NSW_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_NSW_DEFAULT_HOST     "demo.netsweeper.com"
#define HOLT_NSW_DEFAULT_PORT     3431u
#define HOLT_NSW_DEFAULT_GROUP_ID "3372822944"
#define HOLT_NSW_MAX_CATS         8u
#define HOLT_NSW_RESP_CAP         4096u
#define HOLT_NSW_MAX_NODES        24u
#define HOLT_NSW_UNCAT_MARKER     "Uncategorized"

typedef struct holt_fp_nsw_tenant {
	const char *slug;
	const char *display_name;
	const char *host;
	uint16_t port;
	/* Set to 1 only for specific hosts whose TLS cert cannot verify cleanly. */
	int insecure_tls;
	const char *tls_note;
} holt_fp_nsw_tenant;

typedef struct holt_fp_nsw_deny_info {
	int cat_ids[HOLT_NSW_MAX_CATS];
	size_t cat_count;
	char groupname[64];
	char policyname[64];
	char dpid[32];
	char dpruleid[32];
} holt_fp_nsw_deny_info;

/*
 * Map a Netsweeper numeric category ID to its live renderer-confirmed vendor
 * name. IDs with no rendered category label (such as generic restricted or
 * system reason IDs 81 and 107) return HOLT_NSW_UNCAT_MARKER and never a
 * fabricated category string.
 */
const char *holt_fp_nsw_cat_name(int cat_id);

/* Return the number of renderer-confirmed entries in the category table. */
size_t holt_fp_nsw_cat_count(void);

/*
 * Base64url-encode the Netsweeper RUS request payload:
 *   "001 <url> - - - <group_id>"
 * Returns 0 on success, -1 on invalid arguments or output buffer overflow.
 */
int holt_fp_nsw_encode_request(const char *url, const char *group_id,
                               char *out, size_t out_cap);

/*
 * Parse a Netsweeper deny URL (from an HTTP Location header or plain-text
 * response body) and extract cat (including comma-separated lists like
 * "23,302"), groupname, policyname, dpid, and dpruleid.
 * Returns 0 if at least one category ID or deny marker was parsed, -1 otherwise.
 */
int holt_fp_nsw_parse_deny_url(const char *url, size_t len,
                               holt_fp_nsw_deny_info *info);

/*
 * Classify a Netsweeper HTTP response from its optional Location header and
 * response body.
 *   - Deny redirect Location or deny URL body -> HOLT_VERDICT_BLOCK
 *   - Body starting with "ALLOW"              -> HOLT_VERDICT_ALLOW
 *   - Missing/unrecognized verdict marker     -> HOLT_VERDICT_ERROR (returns -1)
 * If info_out is non-NULL, it receives parsed deny metadata on BLOCK.
 */
int holt_fp_nsw_parse_response(const char *location, const char *body,
                               size_t body_len, holt_filter_result *out,
                               holt_fp_nsw_deny_info *info_out);

/*
 * Return the built-in verified public Netsweeper tenant table.
 * Index 0 is the primary default ("lanschool" -> demo.netsweeper.com);
 * subsequent entries are independent secondary tenants ("lanschool_b" .. "lanschool_q").
 */
size_t holt_fp_nsw_default_tenants(const holt_fp_nsw_tenant **out_list);

/*
 * Resolve the active list of Netsweeper node hostnames from a comma-separated
 * env override string (e.g. HOLT_LANSCHOOL_NODES). When env_val is NULL or
 * empty, populates hosts_out from the built-in verified default table.
 * Returns the number of hostnames written.
 */
size_t holt_fp_nsw_resolve_nodes(const char *env_val, char hosts_out[][128],
                                 size_t max_hosts);

/*
 * Return 1 if host is one of the specific verified Netsweeper nodes that
 * require per-host TLS verification bypass, 0 otherwise.
 */
int holt_fp_nsw_host_needs_insecure_tls(const char *host);

/*
 * Execute a live Netsweeper probe against a specific node hostname or base URL
 * (e.g. "filter.crstcloud.netsweeper.com" or "http://127.0.0.1:12345").
 * Never follows redirects; reads the Location header or bounded response body.
 */
int holt_fp_nsw_check_node(const char *node_url_or_host, const char *group_id,
                           int insecure_tls, const char *host,
                           holt_filter_result *out,
                           holt_fp_nsw_deny_info *info_out);

/*
 * Register all secondary Netsweeper district tenants (lanschool_b .. lanschool_q)
 * into the shared second-tenant registry in filter_probe_secondtenant.c.
 * Returns the number of Netsweeper secondary tenants registered.
 */
int holt_fp_nsw_register_secondtenants(void);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_NSW_H */
