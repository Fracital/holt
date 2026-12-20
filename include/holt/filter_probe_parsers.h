/*
 * holt/filter_probe_parsers.h - Pure response parsers for filter_vendor_probes.c.
 *
 * Splits HTTP, WebSocket, and DNS wire parsing from network I/O so fixture tests can
 * exercise every vendor parser without live network calls.
 */
#ifndef HOLT_FILTER_PROBE_PARSERS_H
#define HOLT_FILTER_PROBE_PARSERS_H

#include "holt/filter_check.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int holt_fp_blocksi_parse_rating(const char *body, size_t len, holt_filter_result *out);
int holt_fp_fortiguard_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_linewize_parse_verdict(const char *body, size_t len, holt_filter_result *out);
int holt_fp_lightspeed_parse_reply(const char *body, size_t len, holt_filter_result *out);
int holt_fp_securly_parse_broker(const char *body, size_t len, holt_filter_result *out);
int holt_fp_aristotle_parse_reply(const char *body, size_t len, holt_filter_result *out);
int holt_fp_deledao_parse_category(const char *body, size_t len, holt_filter_result *out);
int holt_fp_senso_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_sophos_parse_lookup(const char *body, size_t len, holt_filter_result *out);
int holt_fp_symantec_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_iboss_parse_filtering(const char *body, size_t len, holt_filter_result *out);
int holt_fp_lanschool_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_goguardian_parse_models(const char *body, size_t len, holt_filter_result *out);
int holt_fp_goguardian_parse_categories(const char *body, size_t len, holt_filter_result *out);
int holt_fp_palo_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_zscaler_parse_lookup(const char *body, size_t len, holt_filter_result *out);
int holt_fp_webshrinker_parse_response(const char *body, size_t len, holt_filter_result *out);
int holt_fp_hapara_parse_state(const char *body, size_t len, holt_filter_result *out);
int holt_fp_gaggle_parse_reply(const char *body, size_t len, holt_filter_result *out);
int holt_fp_contentkeeper_parse_reply(const char *body, size_t len, holt_filter_result *out);
int holt_fp_dnsfilter_parse_lookup(const char *body, size_t len, holt_filter_result *out);
int holt_fp_loilo_parse_reply(const char *body, size_t len, holt_filter_result *out);

/* Helper checks exposed for unit tests. */
int holt_fp_iboss_is_intrinsic_allow(const char *host);
int holt_fp_securly_parse_manifest_version(const char *xml, size_t len, char *out, size_t out_cap);
int holt_fp_lightspeed_verify_reply(const char *body, size_t len);

/* ContentKeeper salted-container helpers, exposed so the fixture tests can check the
 * encrypt and decrypt round trip without a network call. Both need OpenSSL crypto in
 * the build and return -1 when it is missing. */
int holt_fp_ck_encrypt_container(const char *plaintext, char *out, size_t out_cap);
int holt_fp_ck_decrypt_container(const char *b64, char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_PARSERS_H */
