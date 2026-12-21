/*
 * src/c/filter_probe_urlguard.c - External-linkage wrappers for the shared
 * URL, header, and query-encoding guards used by holt vendor filter probes.
 */
#include "filter_probe_urlguard.h"

int holt_fp_urlguard_header_val_ok(const char *val) {
	return holt_fp_urlguard_header_val_ok_impl(val);
}

int holt_fp_urlguard_check_https_url(const char *url) {
	return holt_fp_urlguard_check_https_url_impl(url);
}

int holt_fp_urlguard_check_wss_url(const char *url) {
	return holt_fp_urlguard_check_wss_url_impl(url);
}

int holt_fp_urlguard_percent_encode(const char *in, char *out, size_t cap) {
	return holt_fp_urlguard_percent_encode_impl(in, out, cap);
}
