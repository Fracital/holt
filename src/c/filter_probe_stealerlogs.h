/*
 * src/c/filter_probe_stealerlogs.h - Stealerlogs credential leak lookup probe.
 */
#ifndef HOLT_FILTER_PROBE_STEALERLOGS_H
#define HOLT_FILTER_PROBE_STEALERLOGS_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_STEALERLOGS_ENDPOINT "https://stealerlogs.com/api/search"

int holt_fp_stealerlogs_build_url(const char *host, char *url_out, size_t cap);

/*
 * Parse a Stealerlogs /api/search JSON response, filtering hits[] to entries whose
 * origin URL host matches `host` exactly (case-insensitive, stripping leading "www.").
 */
int holt_fp_stealerlogs_parse_response(const char *host, const char *body, size_t len,
                                       holt_filter_result *out);

int holt_fp_stealerlogs_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out);

/* Registers "stealerlogs" only when HOLT_STEALERLOGS_API_KEY is set in env. */
int holt_fp_stealerlogs_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_STEALERLOGS_H */
