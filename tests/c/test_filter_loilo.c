/*
 * tests/c/test_filter_loilo.c - Unit tests for LoiLo Web Filters response parser and probe.
 */
#include "filter_probe_loilo.h"

#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, msg)                                                                           \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (!(cond)) {                                                                             \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                        \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_EQ(a, b, msg)                                                                        \
	do {                                                                                           \
		g_checks++;                                                                                \
		if ((a) != (b)) {                                                                          \
			fprintf(stderr, "FAIL %s:%d: %s (got %ld, want %ld)\n", __FILE__, __LINE__, (msg),     \
			        (long)(a), (long)(b));                                                         \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_STR(a, b, msg)                                                                       \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (strcmp((a), (b)) != 0) {                                                               \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), (a), (b));                                                              \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

typedef struct mock_http_cfg {
	int rc;
	long status;
	const char *body;
	char last_req[640];
} mock_http_cfg;

static int mock_http_transport(void *ud, const char *endpoint,
                               const char *req_body, size_t req_len,
                               char *resp_out, size_t resp_cap,
                               size_t *resp_len_out, long *http_status_out) {
	mock_http_cfg *cfg = (mock_http_cfg *)ud;
	(void)endpoint;
	if (req_body && req_len < sizeof(cfg->last_req)) {
		memcpy(cfg->last_req, req_body, req_len);
		cfg->last_req[req_len] = '\0';
	}
	if (cfg->rc != 0) {
		*resp_len_out = 0;
		*http_status_out = 0;
		return cfg->rc;
	}
	size_t blen = cfg->body ? strlen(cfg->body) : 0;
	if (blen >= resp_cap) blen = resp_cap - 1u;
	if (blen > 0) memcpy(resp_out, cfg->body, blen);
	resp_out[blen] = '\0';
	*resp_len_out = blen;
	*http_status_out = cfg->status;
	return 0;
}

static void test_uncategorized_not_blocked(void) {
	holt_filter_result r;

	/* Live example.com response in student mode: can:false + Uncategorized must NOT block. */
	static const char example_json[] =
	    "{\"url\":\"https://example.com/\",\"can\":false,\"source\":\"Categories\","
	    "\"source_type\":\"categories\",\"categorizing\":false,\"categories\":[\"Uncategorized\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(example_json, sizeof(example_json) - 1u, &r), 0,
	         "example.com parse rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "example.com must not be blocked");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "example.com verdict is unknown");
	CHECK_STR(r.category, "Uncategorized", "example.com category");

	/* Case-insensitive uncategorized check. */
	static const char lower_uncat[] =
	    "{\"url\":\"https://example.org/\",\"can\":false,\"categorizing\":false,"
	    "\"categories\":[\"uncategorized\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(lower_uncat, sizeof(lower_uncat) - 1u, &r), 0,
	         "lowercase uncategorized parse rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "lowercase uncategorized must not block");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "lowercase uncategorized verdict");

	/* can:false with empty categories array must NOT block. */
	static const char empty_cats[] =
	    "{\"url\":\"https://empty.example/\",\"can\":false,\"categorizing\":false,"
	    "\"categories\":[]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(empty_cats, sizeof(empty_cats) - 1u, &r), 0,
	         "empty categories parse rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "empty categories must not block");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "empty categories verdict");
	CHECK_STR(r.category, "Uncategorized", "empty categories fallback label");

	/* can:false with missing categories key must NOT block. */
	static const char missing_cats[] =
	    "{\"url\":\"https://missing.example/\",\"can\":false,\"categorizing\":false}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(missing_cats, sizeof(missing_cats) - 1u, &r), 0,
	         "missing categories parse rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "missing categories must not block");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "missing categories verdict");

	/* Live random/nonexistent domain response: categorizing:true -> UNKNOWN. */
	static const char categorizing_json[] =
	    "{\"url\":\"https://random-uncat-test-83921.org/\",\"can\":false,\"categorizing\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(categorizing_json, sizeof(categorizing_json) - 1u, &r),
	         0, "categorizing parse rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "categorizing must not block");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "categorizing verdict");
	CHECK_STR(r.category, "Categorizing", "categorizing category");
}

static void test_real_blocks(void) {
	holt_filter_result r;

	/* Live porn.com response -> BLOCK Adult. */
	static const char porn_json[] =
	    "{\"url\":\"https://porn.com/\",\"can\":false,\"source\":\"Categories\","
	    "\"source_type\":\"categories\",\"categorizing\":false,\"categories\":[\"Adult\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(porn_json, sizeof(porn_json) - 1u, &r), 0,
	         "porn.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "porn.com verdict is block");
	CHECK_STR(r.category, "Adult", "porn.com category");

	/* Live casino.com response -> BLOCK Gambling. */
	static const char casino_json[] =
	    "{\"url\":\"https://casino.com/\",\"can\":false,\"source\":\"Categories\","
	    "\"source_type\":\"categories\",\"categorizing\":false,\"categories\":[\"Gambling\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(casino_json, sizeof(casino_json) - 1u, &r), 0,
	         "casino.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "casino.com verdict is block");
	CHECK_STR(r.category, "Gambling", "casino.com category");

	/* Mixed Uncategorized + real category with can:false -> still BLOCK. */
	static const char mixed_json[] =
	    "{\"url\":\"https://mixed.example/\",\"can\":false,\"categorizing\":false,"
	    "\"categories\":[\"Uncategorized\",\"Adult\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(mixed_json, sizeof(mixed_json) - 1u, &r), 0,
	         "mixed categories parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "mixed categories verdict is block");
	CHECK_STR(r.category, "Uncategorized, Adult", "mixed categories label");
}

static void test_allows(void) {
	holt_filter_result r;

	/* Live wikipedia.org response -> ALLOW Education. */
	static const char wiki_json[] =
	    "{\"url\":\"https://wikipedia.org/\",\"can\":true,\"source\":\"Categories\","
	    "\"source_type\":\"categories\",\"categorizing\":false,\"categories\":[\"Education\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(wiki_json, sizeof(wiki_json) - 1u, &r), 0,
	         "wikipedia.org parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "wikipedia.org verdict is allow");
	CHECK_STR(r.category, "Education", "wikipedia.org category");

	/* Live github.com response -> ALLOW Information Tech. */
	static const char github_json[] =
	    "{\"url\":\"https://github.com/\",\"can\":true,\"source\":\"Categories\","
	    "\"source_type\":\"categories\",\"categorizing\":false,\"categories\":[\"Information Tech\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(github_json, sizeof(github_json) - 1u, &r), 0,
	         "github.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "github.com verdict is allow");
	CHECK_STR(r.category, "Information Tech", "github.com category");

	/* can:true with no categories array -> ALLOW Uncategorized. */
	static const char allow_nocat[] = "{\"url\":\"https://ok.example/\",\"can\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(allow_nocat, sizeof(allow_nocat) - 1u, &r), 0,
	         "can:true nocat parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "can:true nocat verdict is allow");
	CHECK_STR(r.category, "Uncategorized", "can:true nocat category");
}

static void test_errors_and_timeouts_never_block(void) {
	holt_filter_result r;

	/* Empty body -> -1, not BLOCK. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response("", 0, &r), -1, "empty body rejected");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "empty body must not block");

	/* NULL body -> -1, not BLOCK. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(NULL, 0, &r), -1, "null body rejected");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "null body must not block");

	/* Non-JSON body -> -1, not BLOCK. */
	static const char non_json[] = "not json at all";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(non_json, sizeof(non_json) - 1u, &r), -1,
	         "non-JSON rejected");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "non-JSON must not block");

	/* HTTP HTML error body -> -1, not BLOCK. */
	static const char html_err[] = "<html><body>502 Bad Gateway</body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(html_err, sizeof(html_err) - 1u, &r), -1,
	         "HTML error body rejected");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "HTML error body must not block");

	/* JSON error body without "can" -> -1, not BLOCK. */
	static const char json_err[] = "{\"error\":\"rate limit exceeded\",\"status\":429}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(json_err, sizeof(json_err) - 1u, &r), -1,
	         "JSON error body rejected");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "JSON error body must not block");

	/* Slice bounds check: truncated length must not read past len. */
	static const char overread_guard[] =
	    "{\"url\":\"https://porn.com/\",\"can\":false,\"categories\":[\"Adult\"]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_parse_response(overread_guard, 26u, &r), -1,
	         "truncated slice rejected");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "truncated slice must not block");

	/* End-to-end probe_check with HTTP 500 error -> -1, HOLT_VERDICT_ERROR, not BLOCK. */
	mock_http_cfg cfg_500 = { .rc = 0, .status = 500, .body = "Internal Server Error" };
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_probe_check_with_transport(mock_http_transport, &cfg_500,
	                                                  "example.com", &r),
	         -1, "HTTP 500 probe rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "HTTP 500 must not block");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "HTTP 500 verdict is error");
	CHECK_STR(cfg_500.last_req,
	          "{\"url\":\"https://example.com/\",\"language\":\"en\",\"is_teacher\":false}",
	          "request body format");

	/* End-to-end probe_check with transport timeout -> -1, HOLT_VERDICT_ERROR, not BLOCK. */
	mock_http_cfg cfg_timeout = { .rc = -1, .status = 0, .body = NULL };
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_probe_check_with_transport(mock_http_transport, &cfg_timeout,
	                                                  "example.com", &r),
	         -1, "timeout probe rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "timeout must not block");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "timeout verdict is error");

	/* End-to-end probe_check with HTTP 200 empty body -> -1, HOLT_VERDICT_ERROR, not BLOCK. */
	mock_http_cfg cfg_empty = { .rc = 0, .status = 200, .body = "" };
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_loilo_probe_check_with_transport(mock_http_transport, &cfg_empty,
	                                                  "example.com", &r),
	         -1, "HTTP 200 empty body probe rc");
	CHECK(r.verdict != HOLT_VERDICT_BLOCK, "HTTP 200 empty body must not block");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "HTTP 200 empty body verdict is error");
}

int main(void) {
	test_uncategorized_not_blocked();
	test_real_blocks();
	test_allows();
	test_errors_and_timeouts_never_block();
	if (g_failures > 0) {
		fprintf(stderr, "%d/%d CHECKS FAILED\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
