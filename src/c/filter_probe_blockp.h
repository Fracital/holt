/*
 * src/c/filter_probe_blockp.h - BlockP URL classification probe.
 *
 * Route:
 *   GET https://classify-api.blockp.io/lookup?domain=<host>
 *   Authorization: Bearer <token>
 *
 * Uses the vendor-shipped bearer token by default, overridable via HOLT_BLOCKP_TOKEN.
 */
#ifndef HOLT_FILTER_PROBE_BLOCKP_H
#define HOLT_FILTER_PROBE_BLOCKP_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_BLOCKP_SLUG          "blockp"
#define HOLT_BLOCKP_SOURCE        "blockp-api"
#define HOLT_BLOCKP_ENDPOINT      "https://classify-api.blockp.io/lookup"
#define HOLT_BLOCKP_TOKEN_ENV     "HOLT_BLOCKP_TOKEN"
#define HOLT_BLOCKP_DEFAULT_TOKEN \
	"4ed6b81b7e6cec6376ed02f928b82d3a67a2163635801146aae921a3b4a06fe1"

/* Return 1 if a BlockP group name is in the blocked set, 0 otherwise. */
int holt_fp_blockp_group_is_blocked(const char *group);

/*
 * Parse a BlockP /lookup JSON body into out.
 * Uses data.category array verbatim, plus rating.adult, rating.nudity, and data.group.
 * Returns 0 on success, -1 on error or success:false.
 */
int holt_fp_blockp_parse_response(const char *body, size_t len, holt_filter_result *out);

/* Probe callback matching holt_filter_provider_ops.check. */
int holt_fp_blockp_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out);

/* Register the BlockP probe under slug "blockp". */
int holt_fp_blockp_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_BLOCKP_H */
