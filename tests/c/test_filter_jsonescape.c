/*
 * tests/c/test_filter_jsonescape.c - regression tests for JSON escaping across
 * /_holt/api/filter/unblocked, /_holt/api/filter/check, /_holt/api/filter/vendors,
 * report/bulk JSON serializers, and Discord embed serializers.
 */
#include "holt/filter_check.h"
#include "internal.h"
#include "test.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

// ---- Strict RFC 8259 recursive-descent JSON validator + injected-key detector ----------------

typedef struct json_parser {
	const char *p;
	int saw_injected_key;
	int depth;
} json_parser;

static void jp_skip_ws(json_parser *jp) {
	while (*jp->p == ' ' || *jp->p == '\t' || *jp->p == '\r' || *jp->p == '\n') {
		jp->p++;
	}
}

static int jp_parse_value(json_parser *jp);

static int jp_parse_string(json_parser *jp, char *key_out, size_t key_cap) {
	if (*jp->p != '"') return -1;
	jp->p++;
	size_t o = 0;
	while (*jp->p && *jp->p != '"') {
		unsigned char c = (unsigned char)*jp->p;
		// RFC 8259 Section 7: unescaped control chars U+0000..U+001F are invalid JSON.
		if (c < 0x20u) return -1;
		if (c == '\\') {
			jp->p++;
			char esc = *jp->p;
			if (!esc) return -1;
			switch (esc) {
			case '"':
			case '\\':
			case '/':
			case 'b':
			case 'f':
			case 'n':
			case 'r':
			case 't':
				jp->p++;
				if (key_out && o + 1u < key_cap) key_out[o++] = esc;
				break;
			case 'u':
				jp->p++;
				for (int i = 0; i < 4; i++) {
					if (!isxdigit((unsigned char)jp->p[i])) return -1;
				}
				jp->p += 4;
				if (key_out && o + 1u < key_cap) key_out[o++] = '?';
				break;
			default:
				return -1;
			}
		} else {
			if (key_out && o + 1u < key_cap) key_out[o++] = (char)c;
			jp->p++;
		}
	}
	if (*jp->p != '"') return -1;
	jp->p++;
	if (key_out && key_cap > 0) key_out[o] = '\0';
	return 0;
}

static int jp_parse_number(json_parser *jp) {
	if (*jp->p == '-') jp->p++;
	if (*jp->p == '0') {
		jp->p++;
	} else if (isdigit((unsigned char)*jp->p)) {
		while (isdigit((unsigned char)*jp->p)) jp->p++;
	} else {
		return -1;
	}
	if (*jp->p == '.') {
		jp->p++;
		if (!isdigit((unsigned char)*jp->p)) return -1;
		while (isdigit((unsigned char)*jp->p)) jp->p++;
	}
	if (*jp->p == 'e' || *jp->p == 'E') {
		jp->p++;
		if (*jp->p == '+' || *jp->p == '-') jp->p++;
		if (!isdigit((unsigned char)*jp->p)) return -1;
		while (isdigit((unsigned char)*jp->p)) jp->p++;
	}
	return 0;
}

static int jp_parse_array(json_parser *jp) {
	if (*jp->p != '[') return -1;
	jp->p++;
	jp_skip_ws(jp);
	if (*jp->p == ']') {
		jp->p++;
		return 0;
	}
	for (;;) {
		if (jp_parse_value(jp) != 0) return -1;
		jp_skip_ws(jp);
		if (*jp->p == ',') {
			jp->p++;
			continue;
		}
		if (*jp->p == ']') {
			jp->p++;
			return 0;
		}
		return -1;
	}
}

static int jp_parse_object(json_parser *jp) {
	if (*jp->p != '{') return -1;
	jp->p++;
	jp_skip_ws(jp);
	if (*jp->p == '}') {
		jp->p++;
		return 0;
	}
	for (;;) {
		jp_skip_ws(jp);
		char key[128];
		if (jp_parse_string(jp, key, sizeof(key)) != 0) return -1;
		if (strcmp(key, "pwned") == 0 || strcmp(key, "injected") == 0) {
			jp->saw_injected_key = 1;
		}
		jp_skip_ws(jp);
		if (*jp->p != ':') return -1;
		jp->p++;
		if (jp_parse_value(jp) != 0) return -1;
		jp_skip_ws(jp);
		if (*jp->p == ',') {
			jp->p++;
			continue;
		}
		if (*jp->p == '}') {
			jp->p++;
			return 0;
		}
		return -1;
	}
}

static int jp_parse_value(json_parser *jp) {
	if (++jp->depth > 64) return -1;
	jp_skip_ws(jp);
	int rc = -1;
	if (*jp->p == '"') {
		rc = jp_parse_string(jp, NULL, 0);
	} else if (*jp->p == '{') {
		rc = jp_parse_object(jp);
	} else if (*jp->p == '[') {
		rc = jp_parse_array(jp);
	} else if (strncmp(jp->p, "true", 4) == 0) {
		jp->p += 4;
		rc = 0;
	} else if (strncmp(jp->p, "false", 5) == 0) {
		jp->p += 5;
		rc = 0;
	} else if (strncmp(jp->p, "null", 4) == 0) {
		jp->p += 4;
		rc = 0;
	} else if (*jp->p == '-' || isdigit((unsigned char)*jp->p)) {
		rc = jp_parse_number(jp);
	}
	jp->depth--;
	return rc;
}

static void assert_valid_json_no_injection(const char *json, const char *label) {
	CHECK(json != NULL && json[0] != '\0', "%s: empty json", label);
	json_parser jp = { .p = json, .saw_injected_key = 0, .depth = 0 };
	int rc = jp_parse_value(&jp);
	CHECK(rc == 0, "%s: invalid JSON near: %.40s (full: %s)", label, jp.p ? jp.p : "", json);
	jp_skip_ws(&jp);
	CHECK(*jp.p == '\0', "%s: trailing bytes after JSON: %.40s", label, jp.p);
	CHECK(jp.saw_injected_key == 0, "%s: injected key detected in JSON: %s", label, json);
}

// ---- Mock probe for HTTP route and category tests --------------------------------------------

typedef struct mock_ctx {
	int force_block;
	const char *category;
} mock_ctx;

static int mock_check(void *ud, const holt_filter_vendor_info *info,
                      const char *canonical_url, const char *host,
                      holt_filter_result *out) {
	(void)info;
	(void)canonical_url;
	mock_ctx *mc = (mock_ctx *)ud;
	if (mc->force_block || (host && strstr(host, "blocked.test") != NULL)) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	snprintf(out->category, sizeof(out->category), "%s",
	         mc->category ? mc->category : "Education");
	return 0;
}

static holt_ctx *make_test_ctx(mock_ctx *mc) {
	static hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");
	holt_filter_engine *eng = holt_get_filter_engine(h);
	holt_filter_provider_ops ops = {
		.name = "mock\"probe\\line\n1",
		.auth = "env\"auth\\x",
		.check = mock_check,
		.destroy = NULL
	};
	CHECK_EQ(holt_filter_register_provider(eng, "goguardian", &ops, mc), 0);
	return h;
}

static void post_unblocked(holt_ctx *h, const char *body, holt_http_resp *resp) {
	holt_http_req req;
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/_holt/api/filter/unblocked";
	req.client_ip = "127.0.0.1";
	req.body = (const uint8_t *)body;
	req.body_len = strlen(body);
	holt_http_resp_init(resp);
	CHECK_EQ(holt_on_http(h, &req, resp), 1);
}

// ---- Test cases ------------------------------------------------------------------------------

static void test_escape_helper_contract(void) {
	char out[256];

	holt_json_escape("a\"b\\c/d", out, sizeof(out));
	CHECK_STR(out, "a\\\"b\\\\c/d");

	holt_json_escape("line1\nline2\r\ttab", out, sizeof(out));
	CHECK_STR(out, "line1\\nline2\\r\\ttab");

	holt_json_escape("ctrl\x01\x08\x0c\x1f!", out, sizeof(out));
	CHECK_STR(out, "ctrl\\u0001\\u0008\\u000c\\u001f!");

	holt_json_escape("\\u0041", out, sizeof(out));
	CHECK_STR(out, "\\\\u0041");

	// Truncation must never split an escape sequence or drop NUL termination.
	char tiny[4];
	holt_json_escape("\"\"", tiny, sizeof(tiny));
	CHECK_STR(tiny, "\\\"");
}

static void test_unblocked_route_escaping(void) {
	mock_ctx mc = { .force_block = 0, .category = "Education" };
	holt_ctx *h = make_test_ctx(&mc);
	holt_http_resp resp;

	// 1. Authority-confusion URL (backslash + userinfo) is rejected at canonicalization,
	//    while a surviving URL with a double quote in the query exercises JSON escaping.
	post_unblocked(h, "{\"urls\":[\"https://example.com\\\\@fracit.al/\"]}", &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked backslash userinfo rejected");
	CHECK(strstr((const char *)resp.body, "\"totalCandidates\":0") != NULL,
	      "expected backslash/userinfo URL to be rejected: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	post_unblocked(h, "{\"urls\":[\"https://example.com/?x=\\\"</script>\"]}", &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked query quote escape");
	CHECK(strstr((const char *)resp.body, "https://example.com/?x=\\\"</script>") != NULL,
	      "escaped quote missing in response: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	// 2. URL with double quote attempting JSON key injection (unblocked + blocked lists)
	post_unblocked(
		h,
		"{\"urls\":["
		"\"https://ok.test/a\\\",\\\"pwned\\\":true,\\\"x\\\":\\\"b\","
		"\"https://blocked.test/c\\\",\\\"injected\\\":1,\\\"y\\\":\\\"d\""
		"],\"vendors\":[\"goguardian\\\",\\\"pwned\\\":1,\\\"z\\\":\\\"\\\\\"]}",
		&resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked quote injection");
	CHECK(strstr((const char *)resp.body, "\\\",\\\"pwned\\\":true") != NULL,
	      "escaped quote payload missing in unblocked item");
	CHECK(strstr((const char *)resp.body, "\\\",\\\"injected\\\":1") != NULL,
	      "escaped quote payload missing in blocked item");
	CHECK(strstr((const char *)resp.body, "goguardian\\\",\\\"pwned\\\":1") != NULL,
	      "escaped vendor payload missing in targetVendors");
	holt_http_resp_free(&resp);

	// 3. Newline and tab: rejected in URLs by canonicalization, escaped in targetVendors
	post_unblocked(h, "{\"urls\":[\"https://ok.test/line1\\nline2\\ttab\"]}", &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked url newline rejected");
	CHECK(strstr((const char *)resp.body, "\"totalCandidates\":0") != NULL,
	      "expected newline/tab URL to be rejected: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	post_unblocked(h, "{\"urls\":[\"https://ok.test/\"],\"vendors\":[\"line1\\nline2\\ttab\"]}", &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked vendor newline and tab");
	CHECK(strstr((const char *)resp.body, "line1\\nline2\\ttab") != NULL,
	      "escaped newline/tab missing in response: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	// 4. Control characters \x01 and \x1f: rejected in URLs, escaped in targetVendors
	post_unblocked(h, "{\"urls\":[\"https://ok.test/ctrl\\u0001end\"]}", &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked url ctrl rejected");
	CHECK(strstr((const char *)resp.body, "\"totalCandidates\":0") != NULL,
	      "expected ctrl URL to be rejected: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	post_unblocked(h, "{\"urls\":[\"https://ok.test/\"],\"vendors\":[\"ctrl\\u0001end\"]}", &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked vendor ctrl \\u0001");
	CHECK(strstr((const char *)resp.body, "ctrl\\u0001end") != NULL,
	      "escaped \\u0001 missing in response: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	const char raw_ctrl_body[] = "{\"urls\":[\"https://ok.test/\"],\"vendors\":[\"raw\x01\x1f" "end\"]}";
	post_unblocked(h, raw_ctrl_body, &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked vendor raw ctrl bytes");
	CHECK(strstr((const char *)resp.body, "raw\\u0001\\u001fend") != NULL,
	      "escaped raw ctrl bytes missing in response: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	// 5. Literal unicode escape text (\u0041): backslash rejected in URLs, escaped in targetVendors
	post_unblocked(h, "{\"urls\":[\"https://ok.test/\\\\u0041\"]}", &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked url backslash rejected");
	CHECK(strstr((const char *)resp.body, "\"totalCandidates\":0") != NULL,
	      "expected backslash URL to be rejected: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	post_unblocked(h, "{\"urls\":[\"https://ok.test/\"],\"vendors\":[\"v\\\\u0041\"]}", &resp);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "unblocked vendor literal unicode escape");
	CHECK(strstr((const char *)resp.body, "v\\\\u0041") != NULL,
	      "escaped literal \\\\u0041 missing in response: %s", (const char *)resp.body);
	holt_http_resp_free(&resp);

	holt_free(h);
}

static void test_report_host_and_category_escaping(void) {
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	snprintf(rep.input_url, sizeof(rep.input_url),
	         "https://example.com/a\",\"pwned\":true,\"b\":\"\\c\n\t\x01\\u0041");
	snprintf(rep.canonical_url, sizeof(rep.canonical_url),
	         "https://example.com/a\",\"pwned\":true,\"b\":\"\\c\n\t\x01\\u0041");
	// Host with a quote in it (direct struct serialization test)
	snprintf(rep.host, sizeof(rep.host), "evil.test\",\"pwned\":true,\"h\":\"x");
	rep.total_count = 1;
	rep.blocked_count = 1;
	rep.classification = HOLT_FCLASS_BLOCKED;
	rep.showms = 1;
	rep.expanded = 1;
	rep.result_count = 1;

	holt_filter_result *res = &rep.results[0];
	res->vendor = HOLT_FV_BARRACUDA;
	snprintf(res->slug, sizeof(res->slug), "barracuda\",\"pwned\":1");
	snprintf(res->display_name, sizeof(res->display_name), "Barracuda\"\\Name");
	res->verdict = HOLT_VERDICT_BLOCK;
	// Category with quote, backslash, newline, tab, and \x01
	snprintf(res->category, sizeof(res->category),
	         "proxy\",\"pwned\":true,\"c\":\"\\x\n\t\x01");
	snprintf(res->source, sizeof(res->source), "prov\"\\src");

	char json[8192];
	CHECK_EQ(holt_filter_report_to_json(&rep, json, sizeof(json)), 0);
	assert_valid_json_no_injection(json, "holt_filter_report_to_json");
	CHECK(strstr(json, "evil.test\\\",\\\"pwned\\\":true") != NULL,
	      "escaped host missing in report JSON");
	CHECK(strstr(json, "proxy\\\",\\\"pwned\\\":true,\\\"c\\\":\\\"\\\\x\\n\\t\\u0001") != NULL,
	      "escaped category missing in report JSON");

	// Bulk JSON serializer
	holt_filter_bulk_report bulk;
	memset(&bulk, 0, sizeof(bulk));
	bulk.total_urls = 1;
	bulk.page = 1;
	bulk.page_size = 1;
	bulk.total_pages = 1;
	bulk.item_count = 1;
	bulk.items[0] = rep;
	CHECK_EQ(holt_filter_bulk_to_json(&bulk, json, sizeof(json)), 0);
	assert_valid_json_no_injection(json, "holt_filter_bulk_to_json");

	// Discord embed serializer (single report + bulk)
	CHECK_EQ(holt_filter_report_to_discord_embed_json(&rep, json, sizeof(json)), 0);
	assert_valid_json_no_injection(json, "holt_filter_report_to_discord_embed_json");
	CHECK_EQ(holt_filter_bulk_to_discord_embed_json(&bulk, "msg\",\"pwned\":1", json, sizeof(json)), 0);
	assert_valid_json_no_injection(json, "holt_filter_bulk_to_discord_embed_json");
}

static void test_check_and_vendors_routes_escaping(void) {
	mock_ctx mc = {
		.force_block = 1,
		.category = "malicious\",\"pwned\":true,\"k\":\"\\v\n\t\x01"
	};
	holt_ctx *h = make_test_ctx(&mc);
	holt_http_resp resp;

	// /_holt/api/filter/vendors with quotes/backslashes/newlines in provider name and auth
	holt_http_req vreq;
	memset(&vreq, 0, sizeof(vreq));
	vreq.method = "GET";
	vreq.path = "/_holt/api/filter/vendors";
	vreq.client_ip = "127.0.0.1";
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_on_http(h, &vreq, &resp), 1);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "GET /vendors");
	holt_http_resp_free(&resp);

	// /_holt/api/filter/check with hostile vendor category and quote-in-path URL
	holt_http_req creq;
	memset(&creq, 0, sizeof(creq));
	creq.method = "POST";
	creq.path = "/_holt/api/filter/check";
	creq.client_ip = "127.0.0.1";
	const char *cbody = "{\"url\":\"https://example.com/a\\\",\\\"pwned\\\":1\",\"vendor\":\"goguardian\",\"nocache\":true}";
	creq.body = (const uint8_t *)cbody;
	creq.body_len = strlen(cbody);
	holt_http_resp_init(&resp);
	CHECK_EQ(holt_on_http(h, &creq, &resp), 1);
	CHECK_EQ(resp.status, 200);
	assert_valid_json_no_injection((const char *)resp.body, "POST /check");
	CHECK(strstr((const char *)resp.body, "https://example.com/a\\\",\\\"pwned\\\":1") != NULL,
	      "escaped quote URL missing in /check response");
	CHECK(strstr((const char *)resp.body, "malicious\\\",\\\"pwned\\\":true") != NULL,
	      "escaped hostile category missing in /check response");
	holt_http_resp_free(&resp);

	holt_free(h);
}

int main(void) {
	RUN_CASE(test_escape_helper_contract);
	RUN_CASE(test_unblocked_route_escaping);
	RUN_CASE(test_report_host_and_category_escaping);
	RUN_CASE(test_check_and_vendors_routes_escaping);
	printf("ALL PASS (%d checks)\n", g_checks);
	return 0;
}
