/*
 * src/c/filter_http_ratelimit.h - shared handling of HTTP 429 from a vendor upstream.
 *
 * A 429 from a vendor is not a broken probe. It says the vendor is rate
 * limiting this source address, which is a fact about the vendor's server and
 * not a statement about the host being checked. Reporting it as verdict=error
 * makes a working filter look broken, and that is how a rate limit turns into
 * "this filter is unavailable".
 *
 * The rule is one retry, honouring the reset the server asked for, and then
 * UNKNOWN with the reason. UNKNOWN is the honest answer: the vendor did not
 * say whether the host is blocked and it did not fail either.
 */
#ifndef HOLT_FILTER_HTTP_RATELIMIT_H
#define HOLT_FILTER_HTTP_RATELIMIT_H

#include <stddef.h>

#include "holt/filter_check.h"

#ifdef __cplusplus
extern "C" {
#endif

// How long to wait before the single retry, in seconds. Capped so a hostile or
// mistaken header cannot stall a request for minutes.
#define HOLT_FILTER_429_MAX_WAIT_S 5

// Read the reset hint from a response's headers and return the number of
// seconds to wait. Accepts RateLimit-Reset (seconds or an HTTP date), the
// Retry-After header (seconds or an HTTP date) and the X-RateLimit-Reset
// spelling. Returns 0 when no usable hint is present, so the caller picks
// its own default.
int holt_filter_429_reset_seconds(const char *headers);

// The status of the last HTTP request this thread made through the shared
// vendor HTTP layer. A probe that just saw a non-2xx reads this to tell a
// rate limit (429) from a real failure.
long holt_filter_http_last_status(void);

// True when the last HTTP request this thread made was answered 429.
int holt_filter_http_was_ratelimited(void);

// Record the outcome of an HTTP request so the next probe can read it.
void holt_filter_http_set_last_status(long status);

// Record the reset hint the server asked for, in seconds, so the reason
// string can name it. Zero means the server gave no usable hint.
void holt_filter_http_set_last_reset(int seconds);

// Report an HTTP failure on a probe result.
//
// A 429 is reported as UNKNOWN with the rate limit reason, because the
// upstream said "come back later" and that is neither a verdict about the
// host nor a broken endpoint. Every other failure keeps the ERROR verdict
// with the caller's own reason string.
void holt_filter_report_http_failure(holt_filter_result *out, const char *vendor_label,
                                     const char *error_reason);

// Report a 429 that survived its retry. The verdict is UNKNOWN and the
// category carries the reason, never ERROR.
void holt_filter_429_report(char *category, size_t cap, const char *vendor_label,
                             const char *headers);

#ifdef __cplusplus
}
#endif

#endif
