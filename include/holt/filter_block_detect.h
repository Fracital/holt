/*
 * Block-page and challenge detection for filter vendor probes.
 *
 * A probe that fetches a page through a school filter has three honest answers:
 * the vendor blocked it, the vendor let it through, or the probe could not tell
 * (a captcha wall, a network failure, an upstream error). The third case must
 * never read as clean, because "clean" is a positive claim about the vendor's
 * policy and a broken probe has no such claim to make.
 *
 * The vendor block pages and block markers are taken from Civil's
 * misc/filterProbe/probeData.json so both projects read the same corpus.
 */
#ifndef HOLT_FILTER_BLOCK_DETECT_H
#define HOLT_FILTER_BLOCK_DETECT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verdict values mirror holt_filter_result so a detection can be copied into a
 * probe result without a translation table. */
typedef enum {
	HOLT_BLOCK_DETECT_CLEAN = 0,  /* no block page and no marker found */
	HOLT_BLOCK_DETECT_BLOCK = 1,  /* a vendor block page or marker was found */
	HOLT_BLOCK_DETECT_CHALLENGE = 2, /* a captcha or challenge page was found */
} holt_block_detect_kind;

/* Classifies a fetched page body for the given vendor slug.
 *
 * vendor_slug may be NULL, in which case every known vendor's markers are
 * considered. body may be NULL or empty, which yields HOLT_BLOCK_DETECT_CLEAN
 * because there is nothing to match against.
 *
 * out_label receives a short description of what matched ("Blocked by
 * GoGuardian", "Challenge page") and is left empty when nothing matched. */
holt_block_detect_kind holt_block_detect_classify(const char *vendor_slug,
                                                  const char *body, size_t len,
                                                  char *out_label, size_t label_cap);

/* Classifies by the URL the page came from, for the vendor's own block page
 * hosts. Returns HOLT_BLOCK_DETECT_CLEAN when the URL is not a block page. */
holt_block_detect_kind holt_block_detect_classify_url(const char *vendor_slug,
                                                       const char *url,
                                                       char *out_label, size_t label_cap);

/* The combined decision for one probe observation.
 *
 * A block page wins over a block marker, because the vendor's own page is the
 * direct evidence. A block marker wins over a bot wall, because text the
 * vendor wrote about its own policy is stronger than a third-party widget that
 * happens to sit on the same page. A challenge is reported only when no block
 * text matched.
 *
 * fetch_error is the reason the page could not be fetched, or NULL when the
 * fetch worked. A fetch error yields HOLT_BLOCK_DETECT_CHALLENGE with the
 * reason in out_label, because the probe learned nothing about the vendor and
 * must not read as clean. */
holt_block_detect_kind holt_block_detect_inspect(const char *vendor_slug,
                                                 const char *final_url,
                                                 const char *body, size_t len,
                                                 const char *fetch_error,
                                                 char *out_label, size_t label_cap);

/* True when the body carries a third-party bot wall (recaptcha, hcaptcha,
 * turnstile, perimeterx and the rest). Every entry names a specific widget or
 * its vendor, so prose that merely mentions captcha does not match. A wall is
 * neither a block nor a pass: it means the probe could not read the vendor's
 * policy. School filters do not serve one; filter_settle.c clicks through their
 * interstitials instead. */
int holt_block_detect_is_challenge(const char *body, size_t len);

/* Number of vendors with block data compiled in. */
size_t holt_block_detect_vendor_count(void);

/* Vendor slug at the given index, or NULL when the index is out of range. */
const char *holt_block_detect_vendor_slug(size_t index);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_BLOCK_DETECT_H */
