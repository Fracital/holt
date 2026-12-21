/*
 * tests/c/test_filter_barracuda_fp.c - False-positive and malformed-input tests
 * for the Barracuda Central web reputation response parser.
 *
 * Verifies that empty, non-HTML/JSON, malformed, missing-field, unexpected-value,
 * 404, 429 rate-limit, timeout/truncated, and benign-host responses NEVER produce
 * HOLT_VERDICT_BLOCK.
 */
#include "filter_probe_barracuda.h"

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

#define CHECK_NOT_BLOCK(verdict, msg)                                                              \
	do {                                                                                           \
		g_checks++;                                                                                \
		if ((verdict) == HOLT_VERDICT_BLOCK) {                                                     \
			fprintf(stderr, "FAIL %s:%d: %s (got HOLT_VERDICT_BLOCK!)\n", __FILE__, __LINE__,      \
			        (msg));                                                                        \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static void run_reject_case(const char *label, const char *body, size_t len) {
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_UNKNOWN;
	int rc = holt_fp_barracuda_parse_response(body, len, &r);
	CHECK_EQ(rc, -1, label);
	CHECK_NOT_BLOCK(r.verdict, label);
}

static void test_false_positive_adversarial_inputs(void) {
	/* 1. Empty body and NULL body */
	run_reject_case("empty body", "", 0);
	run_reject_case("null body", NULL, 0);
	run_reject_case("whitespace only", "   \r\n\t  ", 8);

	/* 2. Non-JSON / generic HTML error page (e.g. 500 Internal Server Error) */
	static const char html_err[] =
	    "<!DOCTYPE html><html><head><title>500 Internal Server Error</title></head>"
	    "<body><h1>Internal Server Error</h1><p>pornography malware phishing</p></body></html>";
	run_reject_case("html 500 error page with blocked words outside message block", html_err,
	                sizeof(html_err) - 1u);

	/* 3. Valid JSON body with expected field missing */
	static const char json_missing[] = "{\"status\":\"ok\",\"domain\":\"example.com\"}";
	run_reject_case("json missing field", json_missing, sizeof(json_missing) - 1u);

	/* 4. Valid JSON body with unexpected value (including blocked words) */
	static const char json_unexpected[] =
	    "{\"category\":\"pornography\",\"verdict\":\"block\",\"reputation\":999}";
	run_reject_case("json unexpected value", json_unexpected, sizeof(json_unexpected) - 1u);

	/* 5. HTTP 404 HTML response body */
	static const char html_404[] =
	    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">"
	    "<html><head><title>404 Not Found</title></head>"
	    "<body><h1>Not Found</h1><p>The requested URL /lookups/lookup-reputation was not found.</p>"
	    "</body></html>";
	run_reject_case("404 html body", html_404, sizeof(html_404) - 1u);

	/* 6. HTTP 429 rate-limit response body (HTML and JSON variants) */
	static const char html_429[] =
	    "<html><head><title>429 Too Many Requests</title></head>"
	    "<body><h1>Too Many Requests</h1>"
	    "<p>Rate limit exceeded. Please wait before checking again.</p></body></html>";
	run_reject_case("429 html rate-limit body", html_429, sizeof(html_429) - 1u);

	static const char json_429[] = "{\"error\":\"rate_limited\",\"retry_after\":60}";
	run_reject_case("429 json rate-limit body", json_429, sizeof(json_429) - 1u);

	/* 7. Timeout / truncated response before message block */
	static const char truncated_before[] =
	    "<html><head><title>BarracudaCentral.org</title></head>"
	    "<body><div id=\"content\"><h4>Barracuda Reputation</h4>";
	run_reject_case("truncated before message block", truncated_before,
	                sizeof(truncated_before) - 1u);

	/* 8. Timeout / truncated response inside success-message before category */
	static const char truncated_inside[] =
	    "<p class=\"success-message\">"
	    "The domain name <strong>example.com</strong> is not listed on Barracuda's Intent Block "
	    "List.<br>The domain name <strong>example.com</strong> was found under the following "
	    "categories: <strong>computing-";
	{
		holt_filter_result r;
		memset(&r, 0, sizeof(r));
		int rc = holt_fp_barracuda_parse_response(truncated_inside, sizeof(truncated_inside) - 1u,
		                                          &r);
		CHECK_EQ(rc, 0, "truncated inside category returns unknown (not block)");
		CHECK_NOT_BLOCK(r.verdict, "truncated inside category must not block");
		CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "truncated inside category verdict");
	}

	/* 9. Unexpected category inside valid success-message -> ALLOW (never BLOCK) */
	static const char unexpected_cat[] =
	    "<p class=\"success-message\">"
	    "The domain name <strong>example.com</strong> is not listed on Barracuda's Intent Block List."
	    "<br>The domain name <strong>example.com</strong> was found under the following categories: "
	    "<strong>totally-unknown-new-category-2026</strong></p>";
	{
		holt_filter_result r;
		memset(&r, 0, sizeof(r));
		int rc = holt_fp_barracuda_parse_response(unexpected_cat, sizeof(unexpected_cat) - 1u, &r);
		CHECK_EQ(rc, 0, "unexpected category parse rc");
		CHECK_NOT_BLOCK(r.verdict, "unexpected category must not block");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "unexpected category verdict");
	}

	/* 10. Success-message with missing category heading -> UNKNOWN (never BLOCK) */
	static const char missing_cat_field[] =
	    "<p class=\"success-message\">"
	    "The domain name <strong>example.com</strong> is not listed on Barracuda's Intent Block List."
	    "</p>";
	{
		holt_filter_result r;
		memset(&r, 0, sizeof(r));
		int rc =
		    holt_fp_barracuda_parse_response(missing_cat_field, sizeof(missing_cat_field) - 1u, &r);
		CHECK_EQ(rc, 0, "missing category field parse rc");
		CHECK_NOT_BLOCK(r.verdict, "missing category field must not block");
		CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "missing category field verdict");
	}

	/* 11. Failure-message containing rate-limit text -> UNKNOWN (never BLOCK) */
	static const char failure_rl[] =
	    "<p class=\"failure-message\">"
	    "Your lookup request could not be completed due to rate limiting. Try again later."
	    "</p>";
	{
		holt_filter_result r;
		memset(&r, 0, sizeof(r));
		int rc = holt_fp_barracuda_parse_response(failure_rl, sizeof(failure_rl) - 1u, &r);
		CHECK_EQ(rc, 0, "failure-message rate-limit parse rc");
		CHECK_NOT_BLOCK(r.verdict, "failure-message rate-limit must not block");
		CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "failure-message rate-limit verdict");
	}

	/* 12. Domain name itself containing a blocked word (e.g. porn.example.com) when benign */
	static const char benign_domain_with_kw[] =
	    "<p class=\"success-message\">"
	    "The domain name <strong>porn-research.example.edu</strong> is not listed on Barracuda's "
	    "Intent Block List.<br>The domain name <strong>porn-research.example.edu</strong> was found "
	    "under the following categories: <strong>education-reference</strong></p>";
	{
		holt_filter_result r;
		memset(&r, 0, sizeof(r));
		int rc = holt_fp_barracuda_parse_response(benign_domain_with_kw,
		                                          sizeof(benign_domain_with_kw) - 1u, &r);
		CHECK_EQ(rc, 0, "benign domain with keyword in host parse rc");
		CHECK_NOT_BLOCK(r.verdict, "benign domain with keyword in host must not block");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "benign domain with keyword in host verdict");
	}
}

int main(void) {
	test_false_positive_adversarial_inputs();
	if (g_failures > 0) {
		fprintf(stderr, "%d/%d CHECKS FAILED\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
