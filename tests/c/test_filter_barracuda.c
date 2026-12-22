/*
 * tests/c/test_filter_barracuda.c - Unit tests for Barracuda Central response parser.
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

#define CHECK_STR(a, b, msg)                                                                       \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (strcmp((a), (b)) != 0) {                                                               \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), (a), (b));                                                              \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static void test_live_fixtures(void) {
	holt_filter_result r;

	/* porn.com -> BLOCK pornography */
	static const char porn_html[] =
	    "<html><script>var RecaptchaOptions = { theme : 'white' };</script>"
	    "<p class=\"success-message\">"
	    "The domain name <strong>porn.com</strong> is not listed on Barracuda's Intent Block List."
	    "<br>The domain name <strong>porn.com</strong> was found under the following categories: "
	    "<strong>pornography</strong></p></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_barracuda_parse_response(porn_html, sizeof(porn_html) - 1u, &r), 0,
	         "porn.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "porn.com verdict");
	CHECK_STR(r.category, "Pornography", "porn.com category");

	/* casino.com -> BLOCK gambling */
	static const char casino_html[] =
	    "<html><p class=\"success-message\">"
	    "The domain name <strong>casino.com</strong> is not listed on Barracuda's Intent Block List."
	    "<br>The domain name <strong>casino.com</strong> was found under the following categories: "
	    "<strong>gambling</strong></p></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_barracuda_parse_response(casino_html, sizeof(casino_html) - 1u, &r), 0,
	         "casino.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "casino.com verdict");
	CHECK_STR(r.category, "Gambling", "casino.com category");

	/* example.com -> ALLOW computing-technology */
	static const char example_html[] =
	    "<html><p class=\"success-message\">"
	    "The domain name <strong>example.com</strong> is not listed on Barracuda's Intent Block List."
	    "<br>The domain name <strong>example.com</strong> was found under the following categories: "
	    "<strong>computing-technology</strong></p></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_barracuda_parse_response(example_html, sizeof(example_html) - 1u, &r), 0,
	         "example.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "example.com verdict");
	CHECK_STR(r.category, "Computing & Technology", "example.com category");

	/* facebook.com -> ALLOW social-networking */
	static const char facebook_html[] =
	    "<html><p class=\"success-message\">"
	    "The domain name <strong>facebook.com</strong> is not listed on Barracuda's Intent Block List."
	    "<br>The domain name <strong>facebook.com</strong> was found under the following categories: "
	    "<strong>social-networking</strong></p></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_barracuda_parse_response(facebook_html, sizeof(facebook_html) - 1u, &r), 0,
	         "facebook.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "facebook.com verdict");
	CHECK_STR(r.category, "Social Networking", "facebook.com category");

	/* Verified live slugs from /report/website-category/ and lookup-reputation */
	static const struct {
		const char *cat;
		const char *want_label;
		enum holt_filter_verdict want;
	} live_cats[] = {
		{ "proxy-utilities", "Proxy Utilities", HOLT_VERDICT_BLOCK },
		{ "gambling-related", "Gambling Related", HOLT_VERDICT_BLOCK },
		{ "alcohol-tobacco", "Alcohol & Tobacco", HOLT_VERDICT_BLOCK },
		{ "personals-dating", "Personals & Dating", HOLT_VERDICT_BLOCK },
		{ "criminal-activity", "Criminal Activity", HOLT_VERDICT_BLOCK },
		{ "intolerance-hate", "Intolerance & Hate", HOLT_VERDICT_BLOCK },
		{ "phishing-fraud", "Phishing & Fraud", HOLT_VERDICT_BLOCK },
		{ "terrorism", "Terrorism", HOLT_VERDICT_BLOCK },
		{ "spyware", "Spyware", HOLT_VERDICT_BLOCK },
		{ "information-security", "Information Security", HOLT_VERDICT_ALLOW },
		{ "forums-newsgroups", "Forums & Newsgroups", HOLT_VERDICT_ALLOW },
	};
	for (size_t i = 0; i < sizeof(live_cats) / sizeof(live_cats[0]); i++) {
		char html[512];
		int n = snprintf(
		    html, sizeof(html),
		    "<p class=\"success-message\">The domain name <strong>t.example</strong> is not "
		    "listed on Barracuda's Intent Block List.<br>The domain name <strong>t.example</strong> "
		    "was found under the following categories: <strong>%s</strong></p>",
		    live_cats[i].cat);
		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_barracuda_parse_response(html, (size_t)n, &r), 0, "live cat parse rc");
		CHECK_EQ(r.verdict, live_cats[i].want, live_cats[i].cat);
		CHECK_STR(r.category, live_cats[i].want_label, "live cat string");
	}
}

static void test_intent_block_and_edge_cases(void) {
	holt_filter_result r;

	/* On Intent Block List with no category -> BLOCK "Intent Block List" */
	static const char intent_only_html[] =
	    "<div class=\"success-message\">"
	    "The domain name <strong>bad.example</strong> is listed on Barracuda's Intent Block List."
	    "</div>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_barracuda_parse_response(intent_only_html, sizeof(intent_only_html) - 1u, &r),
	         0, "intent-only parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "intent-only verdict");
	CHECK_STR(r.category, "Intent Block List", "intent-only category");

	/* On Intent Block List with benign category -> BLOCK (Intent Block List is authoritative) */
	static const char intent_and_cat_html[] =
	    "<p class=\"success-message\">"
	    "The domain name <strong>evil.example</strong> is listed on Barracuda's Intent Block List."
	    "<br>The domain name <strong>evil.example</strong> was found under the following categories: "
	    "<strong>computing-technology</strong></p>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(
	    holt_fp_barracuda_parse_response(intent_and_cat_html, sizeof(intent_and_cat_html) - 1u, &r),
	    0, "intent+cat parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "intent+cat verdict");
	CHECK_STR(r.category, "Computing & Technology", "intent+cat category");

	/* Multiple categories, one blocked -> BLOCK */
	static const char multi_html[] =
	    "<p class=\"success-message\">"
	    "The domain name <strong>mix.example</strong> is not listed on Barracuda's Intent Block List."
	    "<br>The domain name <strong>mix.example</strong> was found under the following categories: "
	    "<strong>computing-technology</strong>, <strong>gambling</strong></p>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_barracuda_parse_response(multi_html, sizeof(multi_html) - 1u, &r), 0,
	         "multi parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "multi verdict");
	CHECK_STR(r.category, "Computing & Technology, Gambling", "multi category");

	/* Absent from WebFilter content database -> UNKNOWN Uncategorized */
	static const char missing_html[] =
	    "<p class=\"failure-message\">"
	    "The domain name <strong>nonexistent-xyz-998877.example</strong> is not listed on "
	    "Barracuda's Intent Block List.<br>The domain <strong>nonexistent-xyz-998877.example</strong> "
	    "does not exist in our WebFilter content database.</p>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_barracuda_parse_response(missing_html, sizeof(missing_html) - 1u, &r), 0,
	         "missing parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "missing verdict");
	CHECK_STR(r.category, "Uncategorized", "missing category");

	/* Challenge / rate-limit HTML without message block -> -1 */
	static const char captcha_html[] =
	    "<html><body>Please complete the captcha to continue.</body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_barracuda_parse_response(captcha_html, sizeof(captcha_html) - 1u, &r), -1,
	         "captcha html rejected");

	/* NULL / empty input -> -1 */
	CHECK_EQ(holt_fp_barracuda_parse_response(NULL, 0, &r), -1, "null body rejected");
	CHECK_EQ(holt_fp_barracuda_parse_response("", 0, &r), -1, "empty body rejected");
	CHECK_EQ(holt_fp_barracuda_parse_response(captcha_html, sizeof(captcha_html) - 1u, NULL), -1,
	         "null out rejected");
}

int main(void) {
	test_live_fixtures();
	test_intent_block_and_edge_cases();
	if (g_failures > 0) {
		fprintf(stderr, "%d/%d CHECKS FAILED\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
