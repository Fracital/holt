/*
 * tests/c/test_filter_settle.c - unit tests for the CDP page-settling planner.
 */
#include "holt/filter_settle.h"
#include "test.h"

#include <string.h>

static void test_default_opts(void) {
	holt_settle_opts opts = holt_settle_default_opts();
	CHECK_EQ(opts.budget_ms, 6000u);
	CHECK_EQ(opts.quiet_ms, 400u);
	CHECK_EQ(opts.max_actions, 1);
}

static void test_activate_button_continue(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><h1>Warning</h1><button>Continue</button></body></html>";
	holt_settle_step step = holt_settle_plan("https://example.test/", html, 1, 0, 1,
	                                         js, sizeof(js));
	CHECK_EQ(step, HOLT_SETTLE_STEP_ACTIVATE);
	CHECK(js[0] != '\0', "expected non-empty action JS");
	CHECK(strstr(js, "querySelectorAll") != NULL, "expected querySelectorAll in action JS");
	CHECK(strstr(js, ".click()") != NULL, "expected .click() in action JS");
}

static void test_activate_link_proceed_to_site(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><a href=\"/go\">Proceed to site</a></body></html>";
	holt_settle_step step = holt_settle_plan("https://example.test/", html, 1, 0, 1,
	                                         js, sizeof(js));
	CHECK_EQ(step, HOLT_SETTLE_STEP_ACTIVATE);
	CHECK(js[0] != '\0', "expected non-empty action JS");
}

static void test_activate_input_submit_allow(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><form><input type=\"submit\" value=\"Allow\"></form></body></html>";
	holt_settle_step step = holt_settle_plan("https://example.test/", html, 1, 0, 1,
	                                         js, sizeof(js));
	CHECK_EQ(step, HOLT_SETTLE_STEP_ACTIVATE);
	CHECK(js[0] != '\0', "expected non-empty action JS");
}

static void test_activate_attr_and_case_insensitive(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><input type='BUTTON' aria-label='UNBLOCK page'></body></html>";
	holt_settle_step step = holt_settle_plan("https://example.test/", html, 1, 0, 1,
	                                         js, sizeof(js));
	CHECK_EQ(step, HOLT_SETTLE_STEP_ACTIVATE);
	CHECK(js[0] != '\0', "expected non-empty action JS");
}

static void test_skip_on_recaptcha(void) {
	char js[1024];
	memset(js, 'x', sizeof(js));
	js[sizeof(js) - 1] = '\0';
	const char *html = "<html><body><div class=\"g-recaptcha\"></div><button>Continue</button></body></html>";
	holt_settle_step step = holt_settle_plan("https://example.test/", html, 1, 0, 1,
	                                         js, sizeof(js));
	CHECK(step != HOLT_SETTLE_STEP_ACTIVATE, "must not activate on recaptcha page");
	CHECK_STR(js, "");
}

static void test_skip_on_hcaptcha(void) {
	char js[1024];
	memset(js, 'x', sizeof(js));
	js[sizeof(js) - 1] = '\0';
	const char *html = "<html><body><script src=\"https://hcaptcha.com/1/api.js\"></script><button>Continue</button></body></html>";
	holt_settle_step step = holt_settle_plan("https://example.test/", html, 1, 0, 1,
	                                         js, sizeof(js));
	CHECK(step != HOLT_SETTLE_STEP_ACTIVATE, "must not activate on hcaptcha page");
	CHECK_STR(js, "");
}

static void test_skip_on_other_challenges(void) {
	char js[1024] = { 0 };
	/* Widget and vendor tokens from filter_block_detect.c. The generic prose
	 * phrases are deliberately absent: a page that only mentions captcha is not
	 * a bot wall, so it must still be clickable. */
	const char *markers[] = {
		"<html><body>Cloudflare Turnstile <button>Continue</button></body></html>",
		"<html><body><div class=\"px-captcha\"></div><button>Proceed</button></body></html>",
		"<html><body><script src=\"https://arkoselabs.com/v2\"></script><a href='/'>Go to site</a></body></html>",
		"<html><body><div class=\"geetest_panel\"></div><button>Continue</button></body></html>",
		"<html><body><script src=\"https://js.datadome.co/tags.js\"></script><button>Continue</button></body></html>",
		"<html><body><div class=\"perimeterx\"></div><button>Continue</button></body></html>",
		"<html><body><div class=\"funcaptcha\"></div><button>Continue</button></body></html>",
		"<html><body><script src=\"/cdn-cgi/challenge?__cf_chl_tk=abc\"></script><button>Continue</button></body></html>",
	};
	for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
		holt_settle_step step = holt_settle_plan("https://example.test/", markers[i], 1, 0, 1,
		                                         js, sizeof(js));
		CHECK(step != HOLT_SETTLE_STEP_ACTIVATE, "must not activate on challenge marker %zu", i);
		CHECK_STR(js, "");
	}
}

/* A vendor interstitial with no bot wall is clicked through, which is how a
 * block page behind a continuation button gets read at all. */
static void test_activate_vendor_interstitial(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><h1>Page Blocked by School Admin</h1>"
	                   "<button>Continue</button></body></html>";
	holt_settle_step step = holt_settle_plan("https://example.test/", html, 1, 0, 1,
	                                         js, sizeof(js));
	CHECK_EQ(step, HOLT_SETTLE_STEP_ACTIVATE);
	CHECK(js[0] != '\0', "expected non-empty action JS");
}

/* "allow" must not match inside "disallow" and "continue" must not match
 * inside "continued", or an unrelated control gets clicked. */
static void test_no_activate_on_midword_match(void) {
	char js[1024] = { 0 };
	const char *markers[] = {
		"<html><body><button>Disallow</button></body></html>",
		"<html><body><button>Continued</button></body></html>",
		"<html><body><button>Allowance</button></body></html>",
		"<html><body><button>Proceeding</button></body></html>",
	};
	for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
		holt_settle_step step = holt_settle_plan("https://example.test/", markers[i], 1, 0, 1,
		                                         js, sizeof(js));
		CHECK(step != HOLT_SETTLE_STEP_ACTIVATE, "must not activate on mid-word match %zu", i);
		CHECK_STR(js, "");
	}
}

static void test_no_control_yields_wait(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><h1>Blocked</h1><p>This site is restricted.</p></body></html>";
	holt_settle_step step = holt_settle_plan("https://example.test/", html, 1, 0, 1,
	                                         js, sizeof(js));
	CHECK_EQ(step, HOLT_SETTLE_STEP_WAIT);
	CHECK_STR(js, "");
}

static void test_max_actions_blocks_activate(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><button>Continue</button></body></html>";
	CHECK_EQ(holt_settle_plan("https://example.test/", html, 1, 1, 1, js, sizeof(js)),
	         HOLT_SETTLE_STEP_WAIT);
	CHECK_STR(js, "");
	CHECK_EQ(holt_settle_plan("https://example.test/", html, 1, 0, 0, js, sizeof(js)),
	         HOLT_SETTLE_STEP_WAIT);
	CHECK_STR(js, "");
}

static void test_quiet_period_yields_settled(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><h1>Blocked</h1></body></html>";
	CHECK_EQ(holt_settle_plan_timed("https://example.test/", html, 0, 200u, 400u, 200u, 6000u,
	                                0, 1, js, sizeof(js)),
	         HOLT_SETTLE_STEP_WAIT);
	CHECK_EQ(holt_settle_plan_timed("https://example.test/", html, 0, 400u, 400u, 400u, 6000u,
	                                0, 1, js, sizeof(js)),
	         HOLT_SETTLE_STEP_SETTLED);
	CHECK_EQ(holt_settle_plan_timed("https://example.test/", html, 1, 500u, 400u, 500u, 6000u,
	                                0, 1, js, sizeof(js)),
	         HOLT_SETTLE_STEP_WAIT);
}

static void test_budget_exhausted_gives_up(void) {
	char js[1024] = { 0 };
	const char *html = "<html><body><button>Continue</button></body></html>";
	CHECK_EQ(holt_settle_plan_timed("https://example.test/", html, 1, 0u, 400u, 6000u, 6000u,
	                                0, 1, js, sizeof(js)),
	         HOLT_SETTLE_STEP_GIVE_UP);
	CHECK_STR(js, "");
}

static void test_null_curl_leaves_outputs_empty(void) {
	char url[128] = "stale";
	char body[128] = "stale";
	holt_settle_outcome out = holt_settle_page(NULL, "sess-1", NULL,
	                                           url, sizeof(url),
	                                           body, sizeof(body));
	CHECK_EQ(out, HOLT_SETTLE_UNSETTLED);
	CHECK_STR(url, "");
	CHECK_STR(body, "");
}

int main(void) {
	RUN_CASE(test_default_opts);
	RUN_CASE(test_activate_button_continue);
	RUN_CASE(test_activate_link_proceed_to_site);
	RUN_CASE(test_activate_input_submit_allow);
	RUN_CASE(test_activate_attr_and_case_insensitive);
	RUN_CASE(test_skip_on_recaptcha);
	RUN_CASE(test_skip_on_hcaptcha);
	RUN_CASE(test_skip_on_other_challenges);
	RUN_CASE(test_activate_vendor_interstitial);
	RUN_CASE(test_no_activate_on_midword_match);
	RUN_CASE(test_no_control_yields_wait);
	RUN_CASE(test_max_actions_blocks_activate);
	RUN_CASE(test_quiet_period_yields_settled);
	RUN_CASE(test_budget_exhausted_gives_up);
	RUN_CASE(test_null_curl_leaves_outputs_empty);
	printf("passed (%d checks)\n", g_checks);
	return 0;
}
