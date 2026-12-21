/*
 * tests/c/test_filter_nsw.c - Unit tests for multi-tenant Netsweeper /
 * LanSchool probe, base64url request encoding, deny Location/body parsing,
 * live renderer-confirmed category vocabulary, and second-tenant registration.
 */
#include "filter_probe_nsw.h"
#include "filter_probe_secondtenant.h"
#include "holt/filter_check.h"

#include <stdio.h>
#include <stdlib.h>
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
		const char *_got = (a);                                                                    \
		if (!_got || strcmp(_got, (b)) != 0) {                                                     \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), _got ? _got : "(null)", (b));                                           \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static void test_request_encoding(void) {
	/* Known vector: base64url("001 https://porn.com - - - 3372822944") */
	char b64[256];
	CHECK_EQ(holt_fp_nsw_encode_request("https://porn.com", "3372822944", b64, sizeof(b64)),
	         0, "encode porn.com request rc");
	CHECK_STR(b64, "MDAxIGh0dHBzOi8vcG9ybi5jb20gLSAtIC0gMzM3MjgyMjk0NA==",
	          "encode porn.com request known vector");

	/* Default group ID when NULL is passed. */
	char b64_def[256];
	CHECK_EQ(holt_fp_nsw_encode_request("https://porn.com", NULL, b64_def, sizeof(b64_def)),
	         0, "encode with NULL group_id uses default");
	CHECK_STR(b64_def, b64, "NULL group_id matches default 3372822944");

	/* Group IDs are decorative on Netsweeper nodes: 1, 0, and literal strings
	 * like nsw-byod@CRST must all encode cleanly without error. */
	char b64_var[256];
	CHECK_EQ(holt_fp_nsw_encode_request("https://porn.com", "1", b64_var, sizeof(b64_var)),
	         0, "encode with group_id=1 succeeds");
	CHECK_EQ(holt_fp_nsw_encode_request("https://porn.com", "0", b64_var, sizeof(b64_var)),
	         0, "encode with group_id=0 succeeds");
	CHECK_EQ(holt_fp_nsw_encode_request("https://porn.com", "nsw-byod@CRST",
	                                    b64_var, sizeof(b64_var)),
	         0, "encode with literal group_id nsw-byod@CRST succeeds");

	/* Reject tiny output buffer cleanly. */
	char small[8];
	CHECK_EQ(holt_fp_nsw_encode_request("https://example.com", "1", small, sizeof(small)),
	         -1, "encode rejects insufficient buffer");
}

static void test_deny_url_parser(void) {
	static const char crst_url[] =
	    "https://crstcloud.netsweeper.com/webadmin/deny/index.php"
	    "?dpid=6&dpruleid=2&cat=23&ttl=-200"
	    "&groupname=nsw%2dbyod%40CRST&policyname=nsw-byod@CRST&username=%2d";

	holt_fp_nsw_deny_info info;
	CHECK_EQ(holt_fp_nsw_parse_deny_url(crst_url, strlen(crst_url), &info), 0,
	         "parse crstcloud deny URL rc");
	CHECK_EQ(info.cat_count, 1u, "crstcloud cat_count");
	CHECK_EQ(info.cat_ids[0], 23, "crstcloud cat_ids[0]");
	CHECK_STR(info.groupname, "nsw-byod@CRST", "crstcloud percent-decoded groupname");
	CHECK_STR(info.policyname, "nsw-byod@CRST", "crstcloud policyname");
	CHECK_STR(info.dpid, "6", "crstcloud dpid");
	CHECK_STR(info.dpruleid, "2", "crstcloud dpruleid");

	/* Comma-separated category list: cat=23,302 (live ukcloud reply). */
	static const char uk_url[] =
	    "https://dpukcloud.netsweeper.com/webadmin/deny/index.php"
	    "?dpid=1&dpruleid=3&cat=23,302&ttl=-200&groupname=default&policyname=default"
	    " QDI4Njk5Mw== - 1\r\n";

	CHECK_EQ(holt_fp_nsw_parse_deny_url(uk_url, strlen(uk_url), &info), 0,
	         "parse ukcloud multi-cat URL rc");
	CHECK_EQ(info.cat_count, 2u, "ukcloud cat_count == 2");
	CHECK_EQ(info.cat_ids[0], 23, "ukcloud cat_ids[0] == 23");
	CHECK_EQ(info.cat_ids[1], 302, "ukcloud cat_ids[1] == 302");
	CHECK_STR(info.groupname, "default", "ukcloud groupname");
	CHECK_STR(info.policyname, "default", "ukcloud policyname");
	CHECK_STR(info.dpid, "1", "ukcloud dpid");
	CHECK_STR(info.dpruleid, "3", "ukcloud dpruleid");

	/* Group/policy variations on independent tenants (strata8, qaz77) must be
	 * recorded and never treated as errors. */
	static const char strata8_url[] =
	    "http://137.184.172.228:8080/webadmin/deny/index.php"
	    "?dpid=13&dpruleid=5&cat=23&ttl=-200"
	    "&groupname=GreatestGroup&policyname=Policy_formerly_known_as_default"
	    "&username=TestClient QDMzNiEs - 1\r\n";
	CHECK_EQ(holt_fp_nsw_parse_deny_url(strata8_url, strlen(strata8_url), &info), 0,
	         "parse strata8 non-default groupname/policyname rc");
	CHECK_STR(info.groupname, "GreatestGroup", "strata8 groupname recorded");
	CHECK_STR(info.policyname, "Policy_formerly_known_as_default", "strata8 policyname recorded");
	CHECK_EQ(info.cat_ids[0], 23, "strata8 cat_ids[0] == 23");

	static const char qaz77_url[] =
	    "https://qaz77.netsweeper.com/webadmin/deny/index.php"
	    "?dpid=1&dpruleid=3&cat=23&ttl=-200&groupname=default&policyname=Grade_12"
	    " QDIwMCEs - 1\r\n";
	CHECK_EQ(holt_fp_nsw_parse_deny_url(qaz77_url, strlen(qaz77_url), &info), 0,
	         "parse qaz77 Grade_12 policyname rc");
	CHECK_STR(info.groupname, "default", "qaz77 groupname recorded");
	CHECK_STR(info.policyname, "Grade_12", "qaz77 Grade_12 policyname recorded");
}

static void test_verdict_classification(void) {
	holt_filter_result r;
	holt_fp_nsw_deny_info info;

	/* Known-tenant ALLOW shape observed on demo.netsweeper.com for example.com. */
	static const char allow_body[] =
	    "ALLOW QDM4NjI0MCEsISwhLCEsISwhLCEsISwhLCEsISwhMSEsISwhZWRnYHRtdSFlZGdgdG11ISwhLCEsITEhLCEsQA== - 1\r\n";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_nsw_parse_response(NULL, allow_body, strlen(allow_body), &r, &info), 0,
	         "known-tenant ALLOW parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "known-tenant ALLOW verdict");
	CHECK_STR(r.category, "Allowed", "known-tenant ALLOW category");

	/* Known-tenant BLOCK shape observed on demo.netsweeper.com for porn.com. */
	static const char demo_block[] =
	    "https://dpdemo.netsweeper.com/webadmin/deny/index.php"
	    "?dpid=39&dpruleid=4&cat=23&ttl=-200&groupname=default&policyname=default"
	    " QDM4NjIyMiEs - 1\r\n";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_nsw_parse_response(NULL, demo_block, strlen(demo_block), &r, &info), 0,
	         "known-tenant BLOCK parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "known-tenant BLOCK verdict");
	CHECK_STR(r.category, "Pornography [default]", "known-tenant BLOCK category");

	/* Deny via HTTP Location header (302 redirect shape) with non-default group. */
	static const char loc_deny[] =
	    "https://crstcloud.netsweeper.com/webadmin/deny/index.php"
	    "?dpid=6&dpruleid=2&cat=23&ttl=-200&groupname=nsw%2dbyod%40CRST&policyname=nsw-byod@CRST";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_nsw_parse_response(loc_deny, "", 0, &r, &info), 0,
	         "Location deny parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "Location deny verdict");
	CHECK_STR(r.category, "Pornography [nsw-byod@CRST]", "Location deny category + policy");

	/* Deny via HTTP 200 plain-text body with two categories (ukcloud). */
	static const char body_multi[] =
	    "https://dpukcloud.netsweeper.com/webadmin/deny/index.php"
	    "?dpid=1&dpruleid=3&cat=23,302&ttl=-200&groupname=default&policyname=default"
	    " QDcwMDk4NTI4 - 1\r\n";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_nsw_parse_response(NULL, body_multi, strlen(body_multi), &r, &info), 0,
	         "body multi-cat deny parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "body multi-cat deny verdict");
	CHECK_STR(r.category, "Pornography, Hypertext Transfer Secure [default]",
	          "body multi-cat formatted category");

	/* Live strata8 cat=107 deny has no rendered category label: must emit the
	 * explicit uncategorised marker and record the tenant policy, never invent a name. */
	static const char strata8_cat107[] =
	    "http://137.184.172.228:8080/webadmin/deny/index.php"
	    "?dpid=8&dpruleid=4&cat=107&ttl=0&groupname=GreatestGroup"
	    "&policyname=Policy_formerly_known_as_default QDM1NSEs - 1\r\n";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_nsw_parse_response(NULL, strata8_cat107, strlen(strata8_cat107), &r, &info), 0,
	         "strata8 cat=107 parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "strata8 cat=107 verdict is BLOCK");
	CHECK_STR(r.category, HOLT_NSW_UNCAT_MARKER " [Policy_formerly_known_as_default]",
	          "strata8 cat=107 emits explicit uncategorised marker");

	/* Response with no verdict marker must be HOLT_VERDICT_ERROR, never false BLOCK or ALLOW. */
	static const char garbage[] = "<html><body>502 Bad Gateway</body></html>";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_nsw_parse_response(NULL, garbage, strlen(garbage), &r, &info), -1,
	         "no-verdict HTML returns -1");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "no-verdict HTML is HOLT_VERDICT_ERROR");

	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_nsw_parse_response(NULL, "", 0, &r, &info), -1,
	         "empty body returns -1");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "empty body is HOLT_VERDICT_ERROR");
}

static void test_unreachable_tenant(void) {
	/* Unreachable tenant (closed loopback port 1) must return HOLT_VERDICT_ERROR
	 * and never HOLT_VERDICT_ALLOW. */
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	int rc = holt_fp_nsw_check_node("http://127.0.0.1:1", HOLT_NSW_DEFAULT_GROUP_ID,
	                                0, "example.com", &r, NULL);
	CHECK_EQ(rc, -1, "unreachable tenant returns -1");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "unreachable tenant verdict is HOLT_VERDICT_ERROR");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "unreachable tenant never returns ALLOW");
}

static void test_tenant_list_and_overrides(void) {
	const holt_fp_nsw_tenant *list = NULL;
	size_t n = holt_fp_nsw_default_tenants(&list);
	CHECK(list != NULL, "default tenant list non-NULL");
	CHECK_EQ(n, 17u, "default tenant list has 17 verified public nodes");

	/* Index 0 must be demo.netsweeper.com (strict TLS). */
	CHECK_STR(list[0].slug, "lanschool", "default tenant slug is lanschool");
	CHECK_STR(list[0].host, "demo.netsweeper.com",
	          "default tenant host is demo.netsweeper.com");
	CHECK_EQ(list[0].insecure_tls, 0, "default demo.netsweeper.com uses strict TLS");

	/* Verify all 17 live nodes are present and the 3 NXDOMAIN ones are excluded. */
	int has_demo = 0;
	int has_wavenet = 0;
	int has_crst = 0;
	int has_eu = 0;
	int has_lanc = 0;
	int has_uk8 = 0;
	int has_usa8 = 0;
	int has_wisc = 0;
	int has_uk = 0;
	int has_usa = 0;
	int has_cloud = 0;
	int has_qaz80 = 0;
	int has_qaz76 = 0;
	int has_qaz77 = 0;
	int has_qaz78 = 0;
	int has_strata8 = 0;
	int has_uk8e = 0;
	int has_dead = 0;
	for (size_t i = 0; i < n; i++) {
		const char *h = list[i].host;
		if (strcmp(h, "demo.netsweeper.com") == 0) has_demo = 1;
		if (strcmp(h, "filter.wavenetcloud.netsweeper.com") == 0) has_wavenet = 1;
		if (strcmp(h, "filter.crstcloud.netsweeper.com") == 0) has_crst = 1;
		if (strcmp(h, "filter.eucloud.netsweeper.com") == 0) has_eu = 1;
		if (strcmp(h, "filter.lancashirecloud.netsweeper.com") == 0) has_lanc = 1;
		if (strcmp(h, "filter.ukcloud8.netsweeper.com") == 0) has_uk8 = 1;
		if (strcmp(h, "filter.usacloud8.netsweeper.com") == 0) has_usa8 = 1;
		if (strcmp(h, "filter.wiscnetcloud.netsweeper.com") == 0) has_wisc = 1;
		if (strcmp(h, "filter.ukcloud.netsweeper.com") == 0) has_uk = 1;
		if (strcmp(h, "filter.usacloud.netsweeper.com") == 0) has_usa = 1;
		if (strcmp(h, "filter.cloud.netsweeper.com") == 0) has_cloud = 1;
		if (strcmp(h, "qaz80.netsweeper.com") == 0) has_qaz80 = 1;
		if (strcmp(h, "qaz76.netsweeper.com") == 0) has_qaz76 = 1;
		if (strcmp(h, "qaz77.netsweeper.com") == 0) has_qaz77 = 1;
		if (strcmp(h, "qaz78.netsweeper.com") == 0) has_qaz78 = 1;
		if (strcmp(h, "strata8.netsweeper.com") == 0) has_strata8 = 1;
		if (strcmp(h, "filter.ukcloud8e.netsweeper.com") == 0) has_uk8e = 1;
		if (strcmp(h, "filter.coopacademiescloud.netsweeper.com") == 0 ||
		    strcmp(h, "filter.loughboroughcloud.netsweeper.com") == 0 ||
		    strcmp(h, "filter.webcheckuk.netsweeper.com") == 0) {
			has_dead = 1;
		}
	}
	CHECK(has_demo && has_wavenet && has_crst && has_eu && has_lanc &&
	      has_uk8 && has_usa8 && has_wisc && has_uk && has_usa && has_cloud &&
	      has_qaz80 && has_qaz76 && has_qaz77 && has_qaz78 && has_strata8 && has_uk8e,
	      "all 17 verified public nodes present");
	CHECK_EQ(has_dead, 0, "dead NXDOMAIN nodes excluded");

	/* Per-host TLS bypass only for documented insecure hosts, never globally. */
	CHECK_EQ(holt_fp_nsw_host_needs_insecure_tls("filter.ukcloud8e.netsweeper.com"), 1,
	         "filter.ukcloud8e.netsweeper.com flagged for per-host TLS bypass");
	CHECK_EQ(holt_fp_nsw_host_needs_insecure_tls("filter.cloud.netsweeper.com"), 1,
	         "filter.cloud.netsweeper.com flagged for per-host TLS bypass");
	CHECK_EQ(holt_fp_nsw_host_needs_insecure_tls("demo.netsweeper.com"), 0,
	         "demo.netsweeper.com uses strict TLS");
	CHECK_EQ(holt_fp_nsw_host_needs_insecure_tls("filter.ukcloud8.netsweeper.com"), 0,
	         "filter.ukcloud8.netsweeper.com uses strict TLS");
	CHECK_EQ(holt_fp_nsw_host_needs_insecure_tls("filter.wavenetcloud.netsweeper.com"), 0,
	         "filter.wavenetcloud.netsweeper.com uses strict TLS");
	CHECK_EQ(holt_fp_nsw_host_needs_insecure_tls("qaz76.netsweeper.com"), 0,
	         "qaz76.netsweeper.com uses strict TLS");
	CHECK_EQ(holt_fp_nsw_host_needs_insecure_tls("strata8.netsweeper.com"), 0,
	         "strata8.netsweeper.com uses strict TLS");

	/* HOLT_LANSCHOOL_NODES comma-separated override resolution. */
	char hosts[8][128];
	size_t rcnt = holt_fp_nsw_resolve_nodes(
	    "demo.netsweeper.com, filter.wavenetcloud.netsweeper.com", hosts, 8u);
	CHECK_EQ(rcnt, 2u, "resolve_nodes parses 2 comma-separated hosts");
	CHECK_STR(hosts[0], "demo.netsweeper.com", "resolve_nodes[0]");
	CHECK_STR(hosts[1], "filter.wavenetcloud.netsweeper.com", "resolve_nodes[1]");

#ifdef HOLT_HAVE_CURL
	/* Secondary tenants registered in the shared second-tenant registry. */
	(void)holt_fp_secondtenant_register_all();
	const holt_fp_secondtenant_entry *sb = holt_fp_secondtenant_find("lanschool_b");
	CHECK(sb != NULL, "lanschool_b (wavenetcloud) registered in shared second-tenant registry");
	if (sb) {
		CHECK_STR(sb->primary_slug, "lanschool", "lanschool_b primary_slug");
	}
	const holt_fp_secondtenant_entry *sq = holt_fp_secondtenant_find("lanschool_q");
	CHECK(sq != NULL, "lanschool_q (ukcloud8e) registered in shared second-tenant registry");
#endif
}

static void test_category_vocabulary(void) {
	/* 788 official renderer-confirmed categories in 1..1200 plus 1328 -> Casino. */
	CHECK_EQ(holt_fp_nsw_cat_count(), 789u, "renderer-confirmed table has 789 entries");

	/* Confirmed IDs map to exact vendor-rendered names. */
	CHECK_STR(holt_fp_nsw_cat_name(23), "Pornography", "cat 23 -> Pornography");
	CHECK_STR(holt_fp_nsw_cat_name(31), "Technology", "cat 31 -> Technology");
	CHECK_STR(holt_fp_nsw_cat_name(32), "Web Proxy", "cat 32 -> Web Proxy");
	CHECK_STR(holt_fp_nsw_cat_name(43), "Peer to Peer", "cat 43 -> Peer to Peer");
	CHECK_STR(holt_fp_nsw_cat_name(54), "Web Chat", "cat 54 -> Web Chat");
	CHECK_STR(holt_fp_nsw_cat_name(68), "Open Mixed Content", "cat 68 -> Open Mixed Content");
	CHECK_STR(holt_fp_nsw_cat_name(69), "Adult Mixed Content", "cat 69 -> Adult Mixed Content");
	CHECK_STR(holt_fp_nsw_cat_name(98), "IWF NPI", "cat 98 -> IWF NPI");
	CHECK_STR(holt_fp_nsw_cat_name(115), "Hacking", "cat 115 -> Hacking");
	CHECK_STR(holt_fp_nsw_cat_name(254), "New URL", "cat 254 -> New URL");
	CHECK_STR(holt_fp_nsw_cat_name(302), "Hypertext Transfer Secure",
	          "cat 302 -> Hypertext Transfer Secure");
	CHECK_STR(holt_fp_nsw_cat_name(1328), "Casino", "cat 1328 -> Casino");

	/* IDs with no rendered category name (generic restricted or system reason
	 * templates: 81, 100, 107) must emit HOLT_NSW_UNCAT_MARKER, never a fabricated name. */
	CHECK_STR(holt_fp_nsw_cat_name(81), HOLT_NSW_UNCAT_MARKER,
	          "cat 81 has no rendered name -> Uncategorized (not fabricated Cryptocurrency)");
	CHECK_STR(holt_fp_nsw_cat_name(100), HOLT_NSW_UNCAT_MARKER,
	          "cat 100 renders system reason -> Uncategorized");
	CHECK_STR(holt_fp_nsw_cat_name(107), HOLT_NSW_UNCAT_MARKER,
	          "cat 107 has no rendered name -> Uncategorized");
	CHECK_STR(holt_fp_nsw_cat_name(9999), HOLT_NSW_UNCAT_MARKER,
	          "unknown cat 9999 -> Uncategorized");
	CHECK_STR(holt_fp_nsw_cat_name(0), HOLT_NSW_UNCAT_MARKER,
	          "unknown cat 0 -> Uncategorized");
	CHECK_STR(holt_fp_nsw_cat_name(-5), HOLT_NSW_UNCAT_MARKER,
	          "negative cat -5 -> Uncategorized");
}

int main(void) {
	test_request_encoding();
	test_deny_url_parser();
	test_verdict_classification();
	test_unreachable_tenant();
	test_tenant_list_and_overrides();
	test_category_vocabulary();

	printf("test_filter_nsw: %d checks, %d failures\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
