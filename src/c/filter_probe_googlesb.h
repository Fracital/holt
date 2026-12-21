/*
 * src/c/filter_probe_googlesb.h - Google Safe Browsing site status probe.
 */
#ifndef HOLT_FILTER_PROBE_GOOGLESB_H
#define HOLT_FILTER_PROBE_GOOGLESB_H

#include "holt/filter_check.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_GOOGLESB_SLUG     "google-safebrowsing"
#define HOLT_GOOGLESB_SOURCE   "google-safebrowsing-api"
#define HOLT_GOOGLESB_ENDPOINT "https://transparencyreport.google.com/transparencyreport/api/v3/safebrowsing/status"
/*
 * Google answers a plain curl with a /sorry/ redirect once it sees the request
 * often enough. A browser User-Agent is what the transparency report page
 * itself sends, so it is what the probe sends too.
 */
#define HOLT_GOOGLESB_UA \
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

int holt_fp_googlesb_build_url(const char *host, char *url_out, size_t cap);
int holt_fp_googlesb_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_googlesb_check(void *ud, const holt_filter_vendor_info *vendor,
                           const char *canonical_url, const char *host,
                           holt_filter_result *out);
int holt_fp_googlesb_register(holt_filter_engine *eng);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_GOOGLESB_H */
