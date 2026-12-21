/*
 * src/c/filter_http_ratelimit.c - shared handling of HTTP 429 from a vendor upstream.
 */
#include "filter_http_ratelimit.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* The status of the last request each thread made. It is thread local because
 * the probe fan-out runs vendors in parallel and each one reads its own
 * result straight after its own request. */
static _Thread_local long g_last_http_status = 0;
static _Thread_local int g_last_http_reset_s = 0;

long holt_filter_http_last_status(void) {
	return g_last_http_status;
}

int holt_filter_http_was_ratelimited(void) {
	return g_last_http_status == 429;
}

void holt_filter_http_set_last_status(long status) {
	g_last_http_status = status;
}

void holt_filter_http_set_last_reset(int seconds) {
	g_last_http_reset_s = seconds;
}

/* Parse the seconds part of an HTTP date (the delta-seconds form is what every
 * rate limiter actually sends, the date form is handled by falling back to the
 * default wait). */
static int header_value(const char *headers, const char *name, char *out, size_t cap) {
	if (!headers || !name || !out || cap == 0) return 0;
	out[0] = '\0';
	size_t nlen = strlen(name);

	const char *p = headers;
	while (*p) {
		const char *line = p;
		const char *eol = strpbrk(p, "\r\n");
		size_t llen = eol ? (size_t)(eol - line) : strlen(line);

		/* Header names are case insensitive. */
		if (llen > nlen && strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
			const char *v = line + nlen + 1;
			size_t vlen = llen - nlen - 1;
			while (vlen > 0 && (*v == ' ' || *v == '\t')) {
				v++;
				vlen--;
			}
			while (vlen > 0 && (v[vlen - 1u] == ' ' || v[vlen - 1u] == '\t')) vlen--;
			if (vlen >= cap) vlen = cap - 1u;
			memcpy(out, v, vlen);
			out[vlen] = '\0';
			return 1;
		}
		if (!eol) break;
		p = eol + 1;
		while (*p == '\r' || *p == '\n') p++;
	}
	return 0;
}

static int parse_seconds(const char *s, int *out) {
	if (!s || !s[0]) return 0;
	/* An HTTP date starts with a weekday name, not a digit. */
	if (!isdigit((unsigned char)s[0])) return 0;
	char *end = NULL;
	long v = strtol(s, &end, 10);
	if (end == s || v < 0) return 0;
	*out = (int)v;
	return 1;
}

int holt_filter_429_reset_seconds(const char *headers) {
	if (!headers) return 0;
	char buf[128];

	/* RateLimit-Reset first: it is the header the limiter on holt's own check
	 * endpoint and most vendor APIs use. */
	static const char *k_names[] = {
		"RateLimit-Reset", "X-RateLimit-Reset", "Retry-After", "X-Retry-After",
	};
	for (size_t i = 0; i < sizeof(k_names) / sizeof(k_names[0]); i++) {
		if (!header_value(headers, k_names[i], buf, sizeof(buf))) continue;
		int secs = 0;
		if (parse_seconds(buf, &secs)) {
			if (secs > HOLT_FILTER_429_MAX_WAIT_S) secs = HOLT_FILTER_429_MAX_WAIT_S;
			return secs;
		}
	}
	return 0;
}

void holt_filter_429_report(char *category, size_t cap, const char *vendor_label,
                             const char *headers) {
	if (!category || cap == 0) return;
	int wait = holt_filter_429_reset_seconds(headers);
	if (wait <= 0) wait = g_last_http_reset_s;
	const char *label = (vendor_label && vendor_label[0]) ? vendor_label : "vendor";
	if (wait > 0) {
		snprintf(category, cap, "Rate limited by %s (429), retried after %ds", label, wait);
	} else {
		snprintf(category, cap, "Rate limited by %s (429), retry did not clear", label);
	}
}

void holt_filter_report_http_failure(holt_filter_result *out, const char *vendor_label,
                                     const char *error_reason) {
	if (!out) return;
	if (holt_filter_http_was_ratelimited()) {
		/* A rate limit is not a broken probe. The upstream said "come back
		 * later", so the honest verdict is that the vendor did not say. */
		out->verdict = HOLT_VERDICT_UNKNOWN;
		holt_filter_429_report(out->category, sizeof(out->category), vendor_label, NULL);
		return;
	}
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "%s",
	         (error_reason && error_reason[0]) ? error_reason : "Probe error: upstream failure");
}
