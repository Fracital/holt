/*
 * tests/c/test_embed_policy.c - unit tests for holt_embed_script_hashes, holt_embed_csp,
 * holt_embed_cors_apply, and holt_embed_platform_block.
 */
#include "holt/embed_policy.h"
#include "holt/holt.h"
#include "test.h"

#include <string.h>

static void test_script_hashes(void) {
	const char *html =
		"<!doctype html><html><head>"
		"<script src=\"/assets/app.js\"></script>"
		"<script defer SRC = \"/assets/other.js\">fallback()</script>"
		"<script type=\"application/json\" id=\"holt-platform\">{\"id\":\"a\"}</script>"
		"<script type='application/json'>{\"b\":2}</script>"
		"<script type=application/json>{\"c\":3}</script>"
		"<script></script>"
		"<script>console.log(1)</script>"
		"<SCRIPT data-src=\"keep\">window.__k=1;</SCRIPT>"
		"</head><body></body></html>";

	holt_embed_hashes hashes;
	CHECK_EQ(holt_embed_script_hashes(html, strlen(html), &hashes), 0);
	CHECK_EQ(hashes.count, 2);

	// SHA-256("console.log(1)") standard base64 verified against OpenSSL.
	CHECK_STR(hashes.hashes[0], "'sha256-CihokcEcBW4atb/CW/XWsvWwbTjqwQlE9nj9ii5ww5M='");

	CHECK(strncmp(hashes.hashes[1], "'sha256-", 8) == 0, "missing sha256 prefix");
	CHECK_EQ(strlen(hashes.hashes[1]), 53);
	CHECK(strcmp(hashes.hashes[0], hashes.hashes[1]) != 0, "distinct scripts must have distinct hashes");

	// Empty HTML produces 0 hashes cleanly.
	CHECK_EQ(holt_embed_script_hashes("", 0, &hashes), 0);
	CHECK_EQ(hashes.count, 0);

	// Rejects non-script tags like <scriptx>body</script>.
	const char *fake = "<scriptx>alert(1)</script>";
	CHECK_EQ(holt_embed_script_hashes(fake, strlen(fake), &hashes), 0);
	CHECK_EQ(hashes.count, 0);

	// Rejects NULL output.
	CHECK_EQ(holt_embed_script_hashes(html, strlen(html), NULL), -1);
}

static void test_embed_csp(void) {
	static const char *const origins[] = {
		"https://App.Example.com",
		"https://beta.example.com:8443",
	};
	holt_embed_platform p;
	memset(&p, 0, sizeof(p));
	p.id = "abulxt";
	p.name = "Abulxt";
	p.allowed_origins = origins;
	p.allowed_origin_count = 2;
	p.links.account = "/#/account";
	p.links.settings = "/#/settings";
	p.chat = 1;

	const char *html = "<script>console.log(1)</script>";
	holt_embed_hashes hashes;
	CHECK_EQ(holt_embed_script_hashes(html, strlen(html), &hashes), 0);

	char csp[2048];
	int len = holt_embed_csp(&p, &hashes, HOLT_EMBED_IFRAME, csp, sizeof(csp));
	CHECK(len > 0, "iframe csp failed");

	// Iframe mode: frame-ancestors uses lowercased allowed_origins; chat directives stay off.
	CHECK(strncmp(csp, "frame-ancestors https://app.example.com https://beta.example.com:8443; ",
	              71) == 0,
	      "unexpected iframe frame-ancestors: %s", csp);
	CHECK(strstr(csp, "; default-src 'self'; script-src 'self' 'sha256-") != NULL,
	      "missing script-src hash");
	CHECK(strstr(csp, "unsafe-eval") == NULL, "script-src must never contain unsafe-eval");
	// script-src specifically must never contain unsafe-inline (style-src has it).
	const char *script_src = strstr(csp, "script-src ");
	const char *script_end = script_src ? strchr(script_src, ';') : NULL;
	CHECK(script_src != NULL && script_end != NULL, "missing script-src directive");
	char script_dir[256];
	size_t slen = (size_t)(script_end - script_src);
	CHECK(slen < sizeof(script_dir), "script-src too long");
	memcpy(script_dir, script_src, slen);
	script_dir[slen] = '\0';
	CHECK(strstr(script_dir, "unsafe-inline") == NULL, "script-src must never have unsafe-inline");
	CHECK(strstr(csp, "; img-src https: data:; connect-src 'self'; ") != NULL,
	      "iframe mode must not emit chat img/connect-src");
	CHECK(strstr(csp, "media-src") == NULL, "iframe mode must not emit media-src");
	CHECK(strstr(csp, "; base-uri 'none'; form-action 'none'; object-src 'none'") != NULL,
	      "missing hardened directives");

	// Proxy mode with chat=1: frame-ancestors 'self' + chat directives.
	len = holt_embed_csp(&p, &hashes, HOLT_EMBED_PROXY, csp, sizeof(csp));
	CHECK(len > 0, "proxy chat csp failed");
	CHECK(strncmp(csp, "frame-ancestors 'self'; ", 24) == 0, "unexpected proxy frame-ancestors");
	CHECK(strstr(csp, "; img-src https: data: blob:; connect-src 'self' https://api.klipy.com; "
	                  "media-src https: data: blob:; frame-src https:; font-src 'self' data:; ") !=
	          NULL,
	      "missing chat directives: %s", csp);

	// Proxy mode with chat=0 and 0 hashes: no trailing space on script-src 'self'.
	p.chat = 0;
	holt_embed_hashes empty_hashes;
	memset(&empty_hashes, 0, sizeof(empty_hashes));
	len = holt_embed_csp(&p, &empty_hashes, HOLT_EMBED_PROXY, csp, sizeof(csp));
	CHECK(len > 0, "proxy non-chat csp failed");
	CHECK(strstr(csp, "; script-src 'self'; style-src 'self' 'unsafe-inline'") != NULL,
	      "unexpected empty script-src formatting: %s", csp);

	// Rejects unsafe-inline / unsafe-eval injected into hashes.
	holt_embed_hashes bad_hashes;
	memset(&bad_hashes, 0, sizeof(bad_hashes));
	snprintf(bad_hashes.hashes[0], HOLT_EMBED_HASH_LEN, "'unsafe-inline'");
	bad_hashes.count = 1;
	CHECK_EQ(holt_embed_csp(&p, &bad_hashes, HOLT_EMBED_PROXY, csp, sizeof(csp)), -1);

	snprintf(bad_hashes.hashes[0], HOLT_EMBED_HASH_LEN, "'unsafe-eval'");
	CHECK_EQ(holt_embed_csp(&p, &bad_hashes, HOLT_EMBED_PROXY, csp, sizeof(csp)), -1);

	// Rejects iframe mode with 0 allowed origins.
	p.allowed_origin_count = 0;
	CHECK_EQ(holt_embed_csp(&p, &empty_hashes, HOLT_EMBED_IFRAME, csp, sizeof(csp)), -1);

	// Rejects buffer overflow.
	p.allowed_origin_count = 2;
	CHECK_EQ(holt_embed_csp(&p, &hashes, HOLT_EMBED_PROXY, csp, 32), -1);
}

static void test_cors_apply(void) {
	static const char *const origins_a[] = { "https://abulxt.com", "https://beta.abulxt.com" };
	static const char *const origins_b[] = { "https://partner.example" };
	holt_embed_platform platforms[2];
	memset(platforms, 0, sizeof(platforms));
	platforms[0].id = "abulxt";
	platforms[0].name = "Abulxt";
	platforms[0].allowed_origins = origins_a;
	platforms[0].allowed_origin_count = 2;
	platforms[1].id = "partner";
	platforms[1].name = "Partner";
	platforms[1].allowed_origins = origins_b;
	platforms[1].allowed_origin_count = 1;

	holt_http_resp resp;
	holt_http_resp_init(&resp);

	// Case-insensitive match echoes request Origin and sets all 5 headers.
	const holt_embed_platform *matched =
		holt_embed_cors_apply(platforms, 2, "https://BETA.ABULXT.COM", &resp);
	CHECK(matched == &platforms[0], "expected platform 0");
	CHECK_EQ(resp.extra_header_count, 5);
	CHECK_STR(resp.extra_headers[0], "Access-Control-Allow-Origin: https://BETA.ABULXT.COM");
	CHECK_STR(resp.extra_headers[1], "Access-Control-Allow-Methods: GET, POST, OPTIONS");
	CHECK_STR(resp.extra_headers[2], "Access-Control-Allow-Headers: Authorization, Content-Type");
	CHECK_STR(resp.extra_headers[3], "Access-Control-Max-Age: 600");
	CHECK_STR(resp.extra_headers[4], "Vary: Origin");
	holt_http_resp_free(&resp);

	// Unmatched origin, NULL origin, and CRLF injection emit no headers.
	holt_http_resp_init(&resp);
	CHECK(holt_embed_cors_apply(platforms, 2, "https://evil.example", &resp) == NULL,
	      "evil origin must fail");
	CHECK(holt_embed_cors_apply(platforms, 2, NULL, &resp) == NULL, "NULL origin must fail");
	CHECK(holt_embed_cors_apply(platforms, 2, "https://abulxt.com\r\nX-Bad: 1", &resp) == NULL,
	      "CRLF origin must fail");
	CHECK_EQ(resp.extra_header_count, 0);

	// Atomic rollback if resp lacks 5 free header slots.
	resp.extra_header_count = HOLT_MAX_HEADERS - 2;
	CHECK(holt_embed_cors_apply(platforms, 2, "https://partner.example", &resp) == NULL,
	      "overflow must fail");
	CHECK_EQ(resp.extra_header_count, HOLT_MAX_HEADERS - 2);
	holt_http_resp_free(&resp);
}

static void test_platform_block(void) {
	static const char *const origins[] = { "https://abulxt.com" };
	holt_embed_platform p;
	memset(&p, 0, sizeof(p));
	p.id = "abulxt";
	p.name = "Abulxt </script><script>alert(1)</script>";
	p.allowed_origins = origins;
	p.allowed_origin_count = 1;
	p.links.account = "/#/account";
	p.links.settings = "/#/settings";
	p.links.verify_email = "/#/verify";
	p.links.sign_in = NULL;
	p.token_storage_key = "auth_token";
	p.chat = 1;

	char buf[2048];
	int len = holt_embed_platform_block(&p, HOLT_EMBED_PROXY, "123456789012345678", buf,
	                                    sizeof(buf));
	CHECK(len > 0, "proxy platform block failed");

	const char *prefix = "<script type=\"application/json\" id=\"holt-platform\">";
	const char *suffix = "</script>";
	size_t plen = strlen(prefix);
	size_t slen = strlen(suffix);
	CHECK(strncmp(buf, prefix, plen) == 0, "missing script prefix");
	CHECK(strcmp(buf + (size_t)len - slen, suffix) == 0, "missing script suffix");

	// Inner JSON must contain zero raw `<` characters.
	size_t inner_len = (size_t)len - plen - slen;
	for (size_t i = 0; i < inner_len; i++) {
		CHECK(buf[plen + i] != '<', "raw '<' leaked into JSON payload at offset %zu", i);
	}
	CHECK(strstr(buf, "Abulxt \\u003c/script>\\u003cscript>alert(1)\\u003c/script>") != NULL,
	      "expected escaped tag in name: %s", buf);
	CHECK(strstr(buf, "\"mode\":\"proxy\"") != NULL, "missing proxy mode");
	CHECK(strstr(buf, "\"tokenStorageKey\":\"auth_token\"") != NULL, "missing tokenStorageKey");
	CHECK(strstr(buf, "\"chat\":true") != NULL, "missing chat:true");
	CHECK(strstr(buf, "\"homeGuild\":\"123456789012345678\"") != NULL, "missing homeGuild");
	CHECK(strstr(buf, "\"verifyEmail\":\"/#/verify\",\"signIn\":null") != NULL, "unexpected links");

	// Iframe mode: tokenStorageKey is null, chat is false, homeGuild is null.
	len = holt_embed_platform_block(&p, HOLT_EMBED_IFRAME, NULL, buf, sizeof(buf));
	CHECK(len > 0, "iframe platform block failed");
	CHECK(strstr(buf, "\"mode\":\"iframe\"") != NULL, "missing iframe mode");
	CHECK(strstr(buf, "\"tokenStorageKey\":null") != NULL, "iframe must null tokenStorageKey");
	CHECK(strstr(buf, "\"chat\":false") != NULL, "iframe must set chat:false");
	CHECK(strstr(buf, "\"homeGuild\":null") != NULL, "missing null homeGuild");

	// Buffer overflow returns -1.
	CHECK_EQ(holt_embed_platform_block(&p, HOLT_EMBED_PROXY, NULL, buf, 40), -1);
}

int main(void) {
	RUN_CASE(test_script_hashes);
	RUN_CASE(test_embed_csp);
	RUN_CASE(test_cors_apply);
	RUN_CASE(test_platform_block);
	printf("test_embed_policy: %d checks passed\n", g_checks);
	return 0;
}
