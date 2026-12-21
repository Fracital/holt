/*
 * tests/c/test_filter_zeroroute.c - Unit tests for zero-auth routes,
 * compiled-in category tables, bitmask decoding, and second-tenant probes
 * for Blocksi, iBoss, Securly, and Linewize.
 */
#include "filter_probe_secondtenant.h"
#include "filter_probe_zeroroute.h"
#include "holt/filter_check.h"
#include "holt/filter_probe_parsers.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

static void test_blocksi_tables(void) {
	CHECK_EQ(holt_fp_blocksi_web_cat_count(), 92u, "Blocksi Web v1 table has 92 entries");
	CHECK_EQ(holt_fp_blocksi_ai_cat_count(), 89u, "Blocksi AI v2 table has 89 entries");

	/* Required live-verified IDs (306, 506, 501, 402) plus additional verified IDs. */
	CHECK_STR(holt_fp_blocksi_cat_name(306), "Pornography", "Blocksi 306 -> Pornography");
	CHECK_STR(holt_fp_blocksi_cat_name(506), "Information Technology",
	          "Blocksi 506 -> Information Technology");
	CHECK_STR(holt_fp_blocksi_cat_name(501), "Search Engines and Portals",
	          "Blocksi 501 -> Search Engines and Portals");
	CHECK_STR(holt_fp_blocksi_cat_name(402), "Streaming Media and Download",
	          "Blocksi 402 -> Streaming Media and Download");
	CHECK_STR(holt_fp_blocksi_cat_name(104), "Newly Observed Domain",
	          "Blocksi 104 -> Newly Observed Domain");
	CHECK_STR(holt_fp_blocksi_cat_name(505), "Government and Legal Organizations",
	          "Blocksi 505 -> Government and Legal Organizations");
	CHECK_STR(holt_fp_blocksi_cat_name(608), "Job Search", "Blocksi 608 -> Job Search");
	CHECK_STR(holt_fp_blocksi_cat_name(613), "Reference", "Blocksi 613 -> Reference");
	CHECK_STR(holt_fp_blocksi_cat_name(625), "Newsgroups and Message Boards",
	          "Blocksi 625 -> Newsgroups and Message Boards");
	CHECK_STR(holt_fp_blocksi_cat_name(700), "Unrated", "Blocksi 700 -> Unrated");

	/* Unknown IDs must return "Unknown", never NULL. */
	CHECK(holt_fp_blocksi_cat_name(9999) != NULL, "Blocksi unknown ID is never NULL");
	CHECK_STR(holt_fp_blocksi_cat_name(9999), "Unknown", "Blocksi 9999 -> Unknown");
	CHECK_STR(holt_fp_blocksi_cat_name(-1), "Unknown", "Blocksi -1 -> Unknown");
	CHECK_STR(holt_fp_blocksi_cat_name(0), "Unknown", "Blocksi 0 -> Unknown");

	/* Blocksi AI v2 table spot checks. */
	CHECK_STR(holt_fp_blocksi_ai_cat_name(807), "Pornography", "Blocksi AI 807 -> Pornography");
	CHECK_STR(holt_fp_blocksi_ai_cat_name(308), "Information Technology",
	          "Blocksi AI 308 -> Information Technology");
	CHECK_STR(holt_fp_blocksi_ai_cat_name(9999), "Unknown", "Blocksi AI 9999 -> Unknown");

	/* Live rating JSON parsing through the compiled-in table. */
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *porn_json = "{\"URL\":\"porn.com\",\"Category\":306}";
	CHECK_EQ(holt_fp_blocksi_parse_rating(porn_json, strlen(porn_json), &r), 0,
	         "Blocksi parse porn.com");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "Blocksi porn.com verdict");
	CHECK_STR(r.category, "Pornography", "Blocksi porn.com category");

	memset(&r, 0, sizeof(r));
	const char *wiki_json = "{\"URL\":\"wikipedia.org\",\"Category\":613}";
	CHECK_EQ(holt_fp_blocksi_parse_rating(wiki_json, strlen(wiki_json), &r), 0,
	         "Blocksi parse wikipedia.org");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "Blocksi wikipedia.org verdict");
	CHECK_STR(r.category, "Reference", "Blocksi wikipedia.org category");

	/* Missing verdict marker -> HOLT_VERDICT_ERROR, never false BLOCK. */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	const char *empty_json = "{\"URL\":\"example.com\"}";
	CHECK_EQ(holt_fp_blocksi_parse_rating(empty_json, strlen(empty_json), &r), -1,
	         "Blocksi missing Category returns -1");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "Blocksi missing Category sets ERROR");
}

static void test_blocksi_ai_route(void) {
	char body[256];
	char auth[128];
	CHECK_EQ(holt_fp_blocksi_ai_build_request("porn.com", NULL, body, sizeof(body),
	                                          auth, sizeof(auth)),
	         0, "Blocksi AI request build rc");
	CHECK_STR(body, "{\"url\":\"https://porn.com\"}", "Blocksi AI POST JSON body");
	CHECK_STR(auth, "Authorization: Basic QXp6YXo6QmxvY2tzaUthcmlt",
	          "Blocksi AI Basic Authorization header");

	holt_filter_result r;
	const char *porn_resp =
	    "{\"status\":\"exists\",\"document\":{\"url\":\"https://porn.com\","
	    "\"predicted_major_category\":\"High-Risk Content\","
	    "\"predicted_specific_category\":\"Pornography\"}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_ai_parse_reply(porn_resp, strlen(porn_resp), &r), 0,
	         "Blocksi AI porn.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "Blocksi AI porn.com verdict");
	CHECK_STR(r.category, "Pornography", "Blocksi AI porn.com category");

	const char *ex_resp =
	    "{\"status\":\"exists\",\"document\":{\"url\":\"https://example.com\","
	    "\"predicted_major_category\":\"Media and Entertainment\","
	    "\"predicted_specific_category\":\"News and Media\"}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_ai_parse_reply(ex_resp, strlen(ex_resp), &r), 0,
	         "Blocksi AI example.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "Blocksi AI example.com verdict");
	CHECK_STR(r.category, "News and Media", "Blocksi AI example.com category");

	/* No verdict marker -> HOLT_VERDICT_ERROR, never false BLOCK. */
	const char *no_marker = "{\"status\":\"ok\",\"message\":\"queued\"}";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_blocksi_ai_parse_reply(no_marker, strlen(no_marker), &r), -1,
	         "Blocksi AI missing marker rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "Blocksi AI missing marker verdict is ERROR");
}

static void test_blocksi_v2_route(void) {
	char body[256];
	char auth[192];
	CHECK_EQ(holt_fp_blocksi_v2_build_request("pornhub.com", NULL, NULL,
	                                          body, sizeof(body), auth, sizeof(auth)),
	         0, "Blocksi v2 request build rc");
	CHECK_STR(body, "{\"url\":\"https://pornhub.com\",\"full_path\":true,\"region\":\"us\"}",
	          "Blocksi v2 POST JSON body");
	CHECK_STR(auth, HOLT_BLOCKSI_V2_DEFAULT_AUTH_HEADER,
	          "Blocksi v2 default Basic Authorization header");

	/* Explicit auth override takes precedence over default. */
	CHECK_EQ(holt_fp_blocksi_v2_build_request("example.com", NULL, "Basic dGVzdDp0ZXN0",
	                                          body, sizeof(body), auth, sizeof(auth)),
	         0, "Blocksi v2 override build rc");
	CHECK_STR(auth, "Authorization: Basic dGVzdDp0ZXN0",
	          "Blocksi v2 override Authorization header");

	holt_filter_result r;
	const char *ph_resp = "{\"category\":\"Pornography\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_v2_parse_reply(ph_resp, strlen(ph_resp), &r), 0,
	         "Blocksi v2 pornhub.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "Blocksi v2 pornhub.com verdict");
	CHECK_STR(r.category, "Pornography", "Blocksi v2 pornhub.com category");

	const char *ex_resp = "{\"category\":\"General Reference\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_v2_parse_reply(ex_resp, strlen(ex_resp), &r), 0,
	         "Blocksi v2 example.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "Blocksi v2 example.com verdict");
	CHECK_STR(r.category, "General Reference", "Blocksi v2 example.com category");

	/* "undefined" means uncached in full-url-existence -> UNKNOWN / Uncategorized. */
	const char *undef_resp = "{\"category\":\"undefined\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_v2_parse_reply(undef_resp, strlen(undef_resp), &r), 0,
	         "Blocksi v2 undefined parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "Blocksi v2 undefined verdict is UNKNOWN");
	CHECK_STR(r.category, "Uncategorized", "Blocksi v2 undefined maps to Uncategorized");

	/* Missing category key -> HOLT_VERDICT_ERROR. */
	const char *bad_resp = "{\"error\":\"Unauthorized Access\"}";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_blocksi_v2_parse_reply(bad_resp, strlen(bad_resp), &r), -1,
	         "Blocksi v2 missing category rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "Blocksi v2 missing category verdict is ERROR");
}

static void test_securly_bitmask_and_squid(void) {
	char labels[256];
	int blocked = -1;

	/* 67108872 = 0x4000008 = (1 << 3) | (1 << 26) -> Pornography + Shared known-site flag. */
	int nbits = holt_fp_securly_decode_bitmask(UINT64_C(67108872), labels, sizeof(labels),
	                                           &blocked);
	CHECK_EQ(nbits, 2, "Securly 67108872 decodes 2 bits");
	CHECK_EQ(blocked, 1, "Securly 67108872 sets blocked flag");
	CHECK_STR(labels, "Pornography, Shared known-site flag",
	          "Securly 67108872 exact label set");

	/* 67174432 = bits {5,16,26} (gambling.com) -> Gambling + Shared classifier + Shared known-site. */
	nbits = holt_fp_securly_decode_bitmask(UINT64_C(67174432), labels, sizeof(labels), &blocked);
	CHECK_EQ(nbits, 3, "Securly 67174432 decodes 3 bits");
	CHECK_EQ(blocked, 1, "Securly 67174432 sets blocked flag");
	CHECK_STR(labels, "Gambling, Shared classifier flag, Shared known-site flag",
	          "Securly 67174432 exact label set");

	/* 100663304 = 0x6000008 = bits {3,25,26} (xvideos.com) -> Pornography + shared flags. */
	nbits = holt_fp_securly_decode_bitmask(UINT64_C(100663304), labels, sizeof(labels), &blocked);
	CHECK_EQ(nbits, 3, "Securly 100663304 decodes 3 bits");
	CHECK_EQ(blocked, 1, "Securly 100663304 sets blocked flag");
	CHECK_STR(labels, "Pornography, Shared web/content flag, Shared known-site flag",
	          "Securly 100663304 exact label set");

	/* 2214592512 = 0x84000000 = bits {26,31} (wikipedia.org) -> Shared known-site + Educational -> ALLOW. */
	nbits = holt_fp_securly_decode_bitmask(UINT64_C(2214592512), labels, sizeof(labels), &blocked);
	CHECK_EQ(nbits, 2, "Securly 2214592512 decodes 2 bits");
	CHECK_EQ(blocked, 0, "Securly 2214592512 is not blocked");
	CHECK_STR(labels, "Shared known-site flag, Educational",
	          "Securly 2214592512 exact label set");

	/* 4398138785792 = bits {23,24,26,42} (example.com) -> ALLOW. */
	nbits = holt_fp_securly_decode_bitmask(UINT64_C(4398138785792), labels, sizeof(labels), &blocked);
	CHECK_EQ(nbits, 4, "Securly 4398138785792 decodes 4 bits");
	CHECK_EQ(blocked, 0, "Securly 4398138785792 is not blocked");
	CHECK_STR(labels,
	          "Shared app/content flag, Web Mail / Portal, Shared known-site flag, Shared high-order classifier flag",
	          "Securly 4398138785792 exact label set");

	/* 0 -> Uncategorized, not blocked. */
	blocked = 1;
	nbits = holt_fp_securly_decode_bitmask(0u, labels, sizeof(labels), &blocked);
	CHECK_EQ(nbits, 0, "Securly 0 decodes 0 bits");
	CHECK_EQ(blocked, 0, "Securly 0 is not blocked");
	CHECK_STR(labels, "Uncategorized", "Securly 0 label");

	/* Unknown bit (bit 60) -> explicit unknown label, not blocked. */
	blocked = 1;
	nbits = holt_fp_securly_decode_bitmask(UINT64_C(1) << 60u, labels, sizeof(labels), &blocked);
	CHECK_EQ(nbits, 1, "Securly unknown bit decodes 1 bit");
	CHECK_EQ(blocked, 0, "Securly unknown bit is not blocked");
	CHECK_STR(labels, "Unknown category bit 60", "Securly unknown bit label");

	/* Squid Location parser on real porn.com redirect -> BLOCK. */
	holt_filter_result r;
	const char *loc_porn =
	    "https://www-filter.c2.securly.com/broker/dns?reason=&categoryid=67108872"
	    "&policyid=0&i2n=2924660571&url=cG9ybi5jb20v&ssl=true&pac=true";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_securly_squid_parse_location(loc_porn, &r), 0,
	         "Securly squid porn.com Location parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "Securly squid porn.com verdict");
	CHECK_STR(r.category, "Pornography, Shared known-site flag",
	          "Securly squid porn.com category");

	/* Squid Location parser on real example.com redirect (4398138785792) -> ALLOW. */
	const char *loc_ex =
	    "https://www-filter.c2.securly.com/broker/dns?reason=&categoryid=4398138785792"
	    "&policyid=0&i2n=2924660571&url=ZXhhbXBsZS5jb20v&ssl=true&pac=true";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_securly_squid_parse_location(loc_ex, &r), 0,
	         "Securly squid example.com Location parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "Securly squid example.com verdict");

	/* Location without categoryid -> HOLT_VERDICT_ERROR, never ALLOW or BLOCK. */
	const char *loc_bad = "https://www-filter.c2.securly.com/broker/dns?reason=unknown";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_securly_squid_parse_location(loc_bad, &r), -1,
	         "Securly squid missing categoryid rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "Securly squid missing categoryid verdict is ERROR");

	/* Response parser: 307 succeeds; non-307 (200/302/502) must be ERROR, never ALLOW. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_securly_squid_parse_response(307, loc_porn, &r), 0,
	         "Securly squid 307 response parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "Securly squid 307 porn.com verdict");

	long bad_statuses[] = { 200, 301, 302, 403, 502 };
	for (size_t i = 0; i < sizeof(bad_statuses) / sizeof(bad_statuses[0]); i++) {
		memset(&r, 0, sizeof(r));
		r.verdict = HOLT_VERDICT_ALLOW;
		CHECK_EQ(holt_fp_securly_squid_parse_response(bad_statuses[i], loc_ex, &r), -1,
		         "Securly squid non-307 status returns -1");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR,
		         "Securly squid non-307 status verdict is ERROR");
	}

	/* Verify working squid IPs and absence of dead (.11/.12) and non-filtering sibling IPs. */
	CHECK_EQ(holt_fp_securly_squid_ip_count(), 5u, "Securly squid IP count is 5");
	CHECK_STR(holt_fp_securly_squid_ip(0), "204.110.222.113", "Securly squid IP 0 is c2");
	CHECK_STR(holt_fp_securly_squid_ip(1), "204.110.223.111", "Securly squid IP 1 is c3");
	CHECK_STR(holt_fp_securly_squid_ip(2), "204.110.221.100", "Securly squid IP 2 is c5a");
	CHECK_STR(holt_fp_securly_squid_ip(3), "204.110.221.103", "Securly squid IP 3 is c5b");
	CHECK_STR(holt_fp_securly_squid_ip(4), "67.226.223.10", "Securly squid IP 4 is c6");
	for (size_t i = 0; i < holt_fp_securly_squid_ip_count(); i++) {
		const char *ip = holt_fp_securly_squid_ip(i);
		CHECK(ip != NULL &&
		      strcmp(ip, "67.226.223.11") != 0 &&
		      strcmp(ip, "67.226.223.12") != 0 &&
		      strcmp(ip, "204.110.222.11") != 0 &&
		      strcmp(ip, "204.110.223.104") != 0 &&
		      strcmp(ip, "67.226.223.100") != 0 &&
		      strcmp(ip, "67.226.221.99") != 0 &&
		      strcmp(ip, "67.226.221.106") != 0,
		      "Securly squid list excludes dead and non-filtering sibling IPs");
	}
}

static void test_linewize_url_and_vocab(void) {
	char url[1024];
	CHECK_EQ(holt_fp_linewize_build_verdict_url(HOLT_LINEWIZE_DEFAULT_BASE_URL,
	                                            HOLT_LINEWIZE2_DEFAULT_DEVICE_ID,
	                                            "null", "porn.com", url, sizeof(url)),
	         0, "Linewize verdict URL build rc");
	CHECK(strstr(url, "deviceid=PHYS-SMIC-US-0000-3190") != NULL,
	      "Linewize URL contains deviceid");
	CHECK(strstr(url, "cev=3.3.0") != NULL, "Linewize URL contains cev=3.3.0");
	CHECK(strstr(url, "identity=null") != NULL, "Linewize URL contains identity=null");
	CHECK(strstr(url, "requested_website=porn.com") != NULL,
	      "Linewize URL contains requested_website=porn.com");

	char theme[64], cat[64], sub[64];
	CHECK_EQ(holt_fp_linewize_split_sig("sphirewall.application.porn",
	                                    theme, sizeof(theme), cat, sizeof(cat),
	                                    sub, sizeof(sub)),
	         3, "Linewize split 3-part sphirewall signature");
	CHECK_STR(theme, "sphirewall", "Linewize sig theme");
	CHECK_STR(cat, "application", "Linewize sig category");
	CHECK_STR(sub, "porn", "Linewize sig subcategory");

	CHECK_EQ(holt_fp_linewize_blocked_sig_count(), 27u,
	         "Linewize blocked signature vocabulary has 27 entries");
	CHECK_EQ(holt_fp_linewize_is_blocked_sig("sphirewall.application.porn"), 1,
	         "Linewize sphirewall.application.porn is blocked");
	CHECK_EQ(holt_fp_linewize_is_blocked_sig("sphirewall.blocklist.proxies"), 1,
	         "Linewize sphirewall.blocklist.proxies is blocked");
	CHECK_EQ(holt_fp_linewize_is_blocked_sig("sphirewall.application.computing"), 0,
	         "Linewize sphirewall.application.computing is not blocked");

	/* NZ tenant list: 18 verified .school.nz tenants, dead wainuibeach excluded. */
	CHECK_EQ(holt_fp_linewize_nz_tenant_count(), 18u, "Linewize NZ tenant count is 18");
	CHECK_STR(holt_fp_linewize_nz_tenant(0), "stjohns.school.nz", "Linewize NZ tenant 0");
	for (size_t i = 0; i < holt_fp_linewize_nz_tenant_count(); i++) {
		const char *tid = holt_fp_linewize_nz_tenant(i);
		CHECK(tid != NULL && strstr(tid, ".school.nz") != NULL &&
		      strcmp(tid, "wainuibeach.school.nz") != 0,
		      "Linewize NZ tenant has .school.nz suffix and excludes wainuibeach");
	}

	/* Device-ID verdict parser: compact shape, full shape, fallback ALLOW, invalid_deviceid ERROR. */
	holt_filter_result r;
	const char *lw_compact_block =
	    "{\"v\":0,\"m\":\"rule_match\",\"sig\":\"sphirewall.application.porn\","
	    "\"rule\":\"Global Block List | All \"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_linewize_parse_deviceid_verdict(lw_compact_block, strlen(lw_compact_block), &r),
	         0, "Linewize compact rule_match parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "Linewize compact rule_match verdict is BLOCK");
	CHECK_STR(r.category, "porn", "Linewize compact rule_match category");

	const char *lw_compact_allow =
	    "{\"v\":1,\"m\":\"fallback\",\"sig\":\"sphirewall.application.computing\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_linewize_parse_deviceid_verdict(lw_compact_allow, strlen(lw_compact_allow), &r),
	         0, "Linewize compact fallback parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "Linewize compact fallback verdict is ALLOW");
	CHECK_STR(r.category, "computing", "Linewize compact fallback category");

	const char *lw_full_nz_block =
	    "{\"verdict\":0,\"deviceid\":\"stjohns.school.nz\",\"method\":\"rule_match\","
	    "\"signatures\":{\"signature\":\"sphirewall.application.porn\","
	    "\"category\":\"sphirewall.application.offensive\","
	    "\"subCategory\":\"sphirewall.application.porn\"}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_linewize_parse_deviceid_verdict(lw_full_nz_block, strlen(lw_full_nz_block), &r),
	         0, "Linewize full NZ rule_match parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "Linewize full NZ rule_match verdict is BLOCK");
	CHECK_STR(r.category, "porn", "Linewize full NZ rule_match category");

	const char *lw_invalid = "{\"method\":\"invalid_deviceid\"}";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_linewize_parse_deviceid_verdict(lw_invalid, strlen(lw_invalid), &r),
	         -1, "Linewize invalid_deviceid returns -1");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "Linewize invalid_deviceid verdict is ERROR");
}

static void test_secondtenant_registrations(void) {
#ifdef HOLT_HAVE_CURL
	/* Verify all 4 vendor zero-auth / second-tenant routes are registered. */
	const holt_fp_secondtenant_entry *bs = holt_fp_secondtenant_find(HOLT_BLOCKSI_AI_SLUG);
	CHECK(bs != NULL, "blocksi_b is registered");
	if (bs) {
		CHECK_STR(bs->primary_slug, "blocksi", "blocksi_b primary_slug");
		CHECK(bs->ops.check != NULL, "blocksi_b check callback non-NULL");
	}

	const holt_fp_secondtenant_entry *ib = holt_fp_secondtenant_find(HOLT_IBOSS2_SLUG);
	CHECK(ib != NULL, "iboss_b is registered");
	if (ib) {
		CHECK_STR(ib->primary_slug, "iboss", "iboss_b primary_slug");
		CHECK(ib->ops.check != NULL, "iboss_b check callback non-NULL");
	}
	CHECK(strcmp(HOLT_IBOSS2_DEFAULT_CLUSTER, "cn1759617341-vnsg10840.ibosscloud.com") != 0,
	      "iBoss cluster B is distinct from primary cluster");
	CHECK_STR(HOLT_IBOSS2_DEFAULT_CLUSTER, "cn-1174729911-vnsg11510.ibosscloud.com",
	          "iBoss cluster B default host");
	CHECK_STR(HOLT_IBOSS3_DEFAULT_CLUSTER, "bmg70338.ibosscloud.com",
	          "iBoss cluster C default host");
	CHECK_EQ(holt_fp_iboss_cluster_count(), 3u, "iBoss verified cluster count is 3");
	CHECK_STR(holt_fp_iboss_cluster(0), "cn1759617341-vnsg10840.ibosscloud.com", "iBoss cluster 0");
	CHECK_STR(holt_fp_iboss_cluster(1), "cn-1174729911-vnsg11510.ibosscloud.com", "iBoss cluster 1");
	CHECK_STR(holt_fp_iboss_cluster(2), "bmg70338.ibosscloud.com", "iBoss cluster 2");

	const holt_fp_secondtenant_entry *sc = holt_fp_secondtenant_find(HOLT_SECURLY2_SLUG);
	CHECK(sc != NULL, "securly_b is registered");
	if (sc) {
		CHECK_STR(sc->primary_slug, "securly", "securly_b primary_slug");
		CHECK(sc->ops.check != NULL, "securly_b check callback non-NULL");
	}

	const holt_fp_secondtenant_entry *sq = holt_fp_secondtenant_find(HOLT_SECURLY_SQUID_SLUG);
	CHECK(sq != NULL, "securly_squid is registered");
	if (sq) {
		CHECK_STR(sq->primary_slug, "securly", "securly_squid primary_slug");
		CHECK(sq->ops.check != NULL, "securly_squid check callback non-NULL");
	}

	const holt_fp_secondtenant_entry *lw = holt_fp_secondtenant_find(HOLT_LINEWIZE2_SLUG);
	CHECK(lw != NULL, "linewize_b is registered");
	if (lw) {
		CHECK_STR(lw->primary_slug, "linewize", "linewize_b primary_slug");
		CHECK(lw->ops.check != NULL, "linewize_b check callback non-NULL");
	}
	CHECK_STR(HOLT_LINEWIZE2_DEFAULT_DEVICE_ID, "PHYS-SMIC-US-0000-3190",
	          "Linewize second tenant default deviceid");
#endif
}

static void test_securly_cipa_offline(void) {
	/* 1. Verify built-in SHA-1 matches known digest for porn.com. */
	uint8_t digest[20];
	holt_fp_sha1((const uint8_t *)"porn.com", 8u, digest);
	char hex[41];
	static const char k_hex[] = "0123456789abcdef";
	for (size_t i = 0; i < 20u; i++) {
		hex[i * 2u] = k_hex[(digest[i] >> 4) & 0x0Fu];
		hex[i * 2u + 1u] = k_hex[digest[i] & 0x0Fu];
	}
	hex[40] = '\0';
	CHECK_STR(hex, "12efce51c8de2213f993fbda04e979ac17a75f0d", "sha1(porn.com) matches RFC 3174");

	/* 2. Missing list file must return HOLT_VERDICT_ERROR, never ALLOW. */
	const char *bad_path = "/tmp/holt-nonexistent-securly/cipa-set-encrypted.txt";
	CHECK_EQ(setenv(HOLT_SECURLY_CIPA_ENV_PATH, bad_path, 1), 0, "setenv missing cipa path");
	holt_fp_securly_cipa_reset();

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_securly_cipa_probe_check(NULL, NULL, "https://porn.com/", "porn.com", &r),
	         0, "cipa missing list probe_check returns 0 with explicit error");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "cipa missing list verdict is ERROR");
	CHECK(strstr(r.category, "not found") != NULL, "cipa missing list says not found");
	CHECK(strstr(r.category, bad_path) != NULL, "cipa missing list names path");
	CHECK_STR(r.source, HOLT_SECURLY_CIPA_SOURCE, "cipa missing list source");

	/* 3. Malformed list file must return HOLT_VERDICT_ERROR. */
	const char *mal_path = "/tmp/holt-test-securly-cipa-malformed.txt";
	FILE *fp = fopen(mal_path, "wb");
	CHECK(fp != NULL, "create malformed cipa fixture");
	if (fp) {
		fputs("not-a-valid-sha1-digest\n", fp);
		fclose(fp);
	}
	CHECK_EQ(setenv(HOLT_SECURLY_CIPA_ENV_PATH, mal_path, 1), 0, "setenv malformed cipa path");
	holt_fp_securly_cipa_reset();
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_securly_cipa_probe_check(NULL, NULL, "https://porn.com/", "porn.com", &r),
	         0, "cipa malformed list probe_check returns 0 with explicit error");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "cipa malformed list verdict is ERROR");
	CHECK(strstr(r.category, "malformed") != NULL, "cipa malformed list says malformed");
	unlink(mal_path);

	/* 4. Valid fixture list: blocked host, subdomain, and allowed host. */
	const char *fix_path = "/tmp/holt-test-securly-cipa-fixture.txt";
	fp = fopen(fix_path, "wb");
	CHECK(fp != NULL, "create valid cipa fixture");
	if (fp) {
		fputs("12efce51c8de2213f993fbda04e979ac17a75f0d\n"
		      "5e1f4f7baf524cadb03dbbffde68dc8c1ef253e3",
		      fp);
		fclose(fp);
	}
	CHECK_EQ(setenv(HOLT_SECURLY_CIPA_ENV_PATH, fix_path, 1), 0, "setenv valid cipa fixture");
	holt_fp_securly_cipa_reset();

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_securly_cipa_probe_check(NULL, NULL, "https://porn.com/", "porn.com", &r),
	         0, "cipa fixture porn.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "cipa fixture porn.com BLOCK");
	CHECK_STR(r.category, HOLT_SECURLY_CIPA_BLOCK_LABEL, "cipa fixture porn.com label");
	CHECK_STR(r.source, HOLT_SECURLY_CIPA_SOURCE, "cipa fixture porn.com source");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_securly_cipa_probe_check(NULL, NULL, "https://www.pornhub.com/",
	                                          "www.pornhub.com", &r),
	         0, "cipa fixture subdomain rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "cipa fixture subdomain BLOCK");
	CHECK_STR(r.category, HOLT_SECURLY_CIPA_BLOCK_LABEL, "cipa fixture subdomain label");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_securly_cipa_probe_check(NULL, NULL, "https://example.com/", "example.com",
	                                          &r),
	         0, "cipa fixture example.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "cipa fixture example.com ALLOW");
	CHECK_STR(r.category, HOLT_SECURLY_CIPA_ALLOW_LABEL, "cipa fixture example.com label");
	CHECK_STR(r.source, HOLT_SECURLY_CIPA_SOURCE, "cipa fixture example.com source");

	unlink(fix_path);

	/* 4. If the real staged Securly cipa-set-encrypted.txt is present on disk, verify live membership. */
	if (access(HOLT_SECURLY_CIPA_STAGING_PATH, R_OK) == 0) {
		CHECK_EQ(setenv(HOLT_SECURLY_CIPA_ENV_PATH, HOLT_SECURLY_CIPA_STAGING_PATH, 1), 0,
		         "setenv staged securly cipa-set-encrypted.txt");
		holt_fp_securly_cipa_reset();

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_securly_cipa_probe_check(NULL, NULL, "https://porn.com/", "porn.com", &r),
		         0, "staged cipa porn.com rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "staged cipa porn.com BLOCK");
		CHECK_STR(r.category, HOLT_SECURLY_CIPA_BLOCK_LABEL, "staged cipa porn.com label");

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_securly_cipa_probe_check(NULL, NULL, "https://casino.com/",
		                                          "casino.com", &r),
		         0, "staged cipa casino.com rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "staged cipa casino.com BLOCK");

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_securly_cipa_probe_check(NULL, NULL, "https://example.com/",
		                                          "example.com", &r),
		         0, "staged cipa example.com rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "staged cipa example.com ALLOW");
		CHECK_STR(r.category, HOLT_SECURLY_CIPA_ALLOW_LABEL, "staged cipa example.com label");
	}

	unsetenv(HOLT_SECURLY_CIPA_ENV_PATH);
	holt_fp_securly_cipa_reset();
}

static void test_linewize_fallback_offline(void) {
	/* 1. Missing list file must return HOLT_VERDICT_ERROR, never ALLOW. */
	const char *bad_path = "/tmp/holt-nonexistent-linewize/domains.json";
	CHECK_EQ(setenv(HOLT_LINEWIZE_FALLBACK_ENV_PATH, bad_path, 1), 0,
	         "setenv missing linewize fallback path");
	holt_fp_linewize_fallback_reset();

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_linewize_fallback_probe_check(NULL, NULL, "https://porn.com/", "porn.com", &r),
	         0, "linewize fallback missing list returns 0 with explicit error");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "linewize fallback missing list verdict is ERROR");
	CHECK(strstr(r.category, "not found") != NULL, "linewize fallback missing says not found");
	CHECK(strstr(r.category, bad_path) != NULL, "linewize fallback missing names path");
	CHECK_STR(r.source, HOLT_LINEWIZE_FALLBACK_SOURCE, "linewize fallback missing source");

	/* 2. Malformed JSON must return HOLT_VERDICT_ERROR. */
	const char *mal_path = "/tmp/holt-test-linewize-fallback-malformed.json";
	FILE *fp = fopen(mal_path, "wb");
	CHECK(fp != NULL, "create malformed linewize fixture");
	if (fp) {
		fputs("{\"domains\":[\"porn.com\", 123]}", fp);
		fclose(fp);
	}
	CHECK_EQ(setenv(HOLT_LINEWIZE_FALLBACK_ENV_PATH, mal_path, 1), 0,
	         "setenv malformed linewize path");
	holt_fp_linewize_fallback_reset();
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_linewize_fallback_probe_check(NULL, NULL, "https://porn.com/", "porn.com", &r),
	         0, "linewize fallback malformed returns 0 with explicit error");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "linewize fallback malformed verdict is ERROR");
	CHECK(strstr(r.category, "malformed") != NULL, "linewize fallback malformed says malformed");
	unlink(mal_path);

	/* 3. Valid fixture JSON: blocked host, subdomain, and allowed host. */
	const char *fix_path = "/tmp/holt-test-linewize-fallback-fixture.json";
	fp = fopen(fix_path, "wb");
	CHECK(fp != NULL, "create valid linewize fixture");
	if (fp) {
		fputs("{\"domains\":[\"porn.com\", \"reddit.com\", \"tiktok.com\"]}", fp);
		fclose(fp);
	}
	CHECK_EQ(setenv(HOLT_LINEWIZE_FALLBACK_ENV_PATH, fix_path, 1), 0,
	         "setenv valid linewize fixture");
	holt_fp_linewize_fallback_reset();

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_linewize_fallback_probe_check(NULL, NULL, "https://porn.com/", "porn.com", &r),
	         0, "linewize fixture porn.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "linewize fixture porn.com BLOCK");
	CHECK_STR(r.category, HOLT_LINEWIZE_FALLBACK_BLOCK_LABEL, "linewize fixture porn.com label");
	CHECK_STR(r.source, HOLT_LINEWIZE_FALLBACK_SOURCE, "linewize fixture porn.com source");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_linewize_fallback_probe_check(NULL, NULL, "https://www.tiktok.com/",
	                                               "www.tiktok.com", &r),
	         0, "linewize fixture subdomain rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "linewize fixture subdomain BLOCK");

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_linewize_fallback_probe_check(NULL, NULL, "https://example.com/",
	                                               "example.com", &r),
	         0, "linewize fixture example.com rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "linewize fixture example.com ALLOW");
	CHECK_STR(r.category, HOLT_LINEWIZE_FALLBACK_ALLOW_LABEL, "linewize fixture example.com label");
	CHECK_STR(r.source, HOLT_LINEWIZE_FALLBACK_SOURCE, "linewize fixture example.com source");
	unlink(fix_path);

	/* 4. If the real staged Linewize domains.json is present on disk, verify live membership. */
	if (access(HOLT_LINEWIZE_FALLBACK_STAGING_PATH, R_OK) == 0) {
		CHECK_EQ(setenv(HOLT_LINEWIZE_FALLBACK_ENV_PATH, HOLT_LINEWIZE_FALLBACK_STAGING_PATH, 1), 0,
		         "setenv staged linewize domains.json");
		holt_fp_linewize_fallback_reset();

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_linewize_fallback_probe_check(NULL, NULL, "https://porn.com/",
		                                               "porn.com", &r),
		         0, "staged linewize porn.com rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "staged linewize porn.com BLOCK");

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_linewize_fallback_probe_check(NULL, NULL, "https://reddit.com/",
		                                               "reddit.com", &r),
		         0, "staged linewize reddit.com rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "staged linewize reddit.com BLOCK");

		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_linewize_fallback_probe_check(NULL, NULL, "https://google.com/",
		                                               "google.com", &r),
		         0, "staged linewize google.com rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "staged linewize google.com ALLOW");
	}

	unsetenv(HOLT_LINEWIZE_FALLBACK_ENV_PATH);
	holt_fp_linewize_fallback_reset();
}

int main(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "holt_filter_engine_new");
	if (eng) {
		int reg = holt_filter_install_live_probes(eng);
		CHECK(reg > 0, "holt_filter_install_live_probes registered probes");
		test_blocksi_tables();
		test_blocksi_ai_route();
		test_blocksi_v2_route();
		test_securly_bitmask_and_squid();
		test_linewize_url_and_vocab();
		test_secondtenant_registrations();
		test_securly_cipa_offline();
		test_linewize_fallback_offline();
		holt_filter_engine_free(eng);
	}

	printf("test_filter_zeroroute: %d checks, %d failures\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
