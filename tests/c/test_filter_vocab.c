/*
 * tests/c/test_filter_vocab.c - Unit tests for Netsweeper 1202-entry category
 * vocabulary (including protocol/country ID exclusion), Deledao vocabulary
 * table with blocked flags, Gaggle ML placeholder verdict handling, and
 * AristotleK12 third-tenant registration (aristotlek12_c).
 */
#include "filter_probe_secondtenant.h"
#include "filter_probe_vocab.h"
#include "holt/filter_check.h"
#include "holt/filter_probe_parsers.h"

#include <stdint.h>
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
		const char *_got = (a);                                                                    \
		if (!_got || strcmp(_got, (b)) != 0) {                                                     \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), _got ? _got : "(null)", (b));                                           \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static int mem_contains(const uint8_t *hay, size_t hay_len, const char *needle) {
	size_t nlen = strlen(needle);
	if (nlen == 0 || nlen > hay_len) return 0;
	for (size_t i = 0; i + nlen <= hay_len; i++) {
		if (memcmp(hay + i, needle, nlen) == 0) return 1;
	}
	return 0;
}

static void test_netsweeper_vocab(void) {
	CHECK(holt_fp_vocab_nsw_count() >= 1200u, "netsweeper table has at least 1200 entries");
	CHECK_EQ(holt_fp_vocab_nsw_count(), 1202u, "netsweeper table has exact 1202 entries");

	static const struct {
		int id;
		const char *name;
	} verified[] = {
		{ 1,    "Journals and Blogs" },
		{ 2,    "Arts and Culture" },
		{ 8,    "Entertainment" },
		{ 10,   "Gambling" },
		{ 11,   "Games" },
		{ 14,   "Humor" },
		{ 23,   "Pornography" },
		{ 24,   "Sports" },
		{ 31,   "Technology" },
		{ 33,   "Social Networking" },
		{ 47,   "Redirector Page" },
		{ 54,   "Web Chat" },
		{ 57,   "Streaming Media" },
		{ 62,   "Ad Blocking" },
		{ 66,   "Business" },
		{ 68,   "Open Mixed Content" },
		{ 69,   "Adult Mixed Content" },
		{ 105,  "Simple Block" },
		{ 248,  "No Text" },
		{ 250,  "Search Keywords" },
		{ 254,  "New URL" },
		{ 302,  "Hypertext Transfer Secure" },
		{ 1311, "Instagram APP" },
		{ 1321, "Poker Stars" },
		{ 1328, "Casino" },
		{ 1333, "Bet 365" },
	};

	for (size_t i = 0; i < sizeof(verified) / sizeof(verified[0]); i++) {
		CHECK_STR(holt_fp_vocab_nsw_raw_name(verified[i].id), verified[i].name,
		          "verified netsweeper raw id");
	}

	/* Protocol marker 302 must resolve raw, but be excluded from content category. */
	CHECK_STR(holt_fp_vocab_nsw_raw_name(302), "Hypertext Transfer Secure",
	          "nsw 302 raw name");
	CHECK_EQ(holt_fp_vocab_nsw_is_non_content_id(302), 1, "nsw 302 is non-content");
	CHECK(holt_fp_vocab_nsw_content_name(302) == NULL,
	      "nsw 302 excluded from content category");

	/* Country-code IDs 2000 and 2167 must resolve raw, but be excluded from content category. */
	CHECK_STR(holt_fp_vocab_nsw_raw_name(2000), "Unknown Country", "nsw 2000 raw name");
	CHECK_STR(holt_fp_vocab_nsw_raw_name(2167), "Netherlands", "nsw 2167 raw name");
	CHECK_EQ(holt_fp_vocab_nsw_is_non_content_id(2000), 1, "nsw 2000 is non-content");
	CHECK_EQ(holt_fp_vocab_nsw_is_non_content_id(2167), 1, "nsw 2167 is non-content");
	CHECK(holt_fp_vocab_nsw_content_name(2000) == NULL,
	      "nsw 2000 excluded from content category");
	CHECK(holt_fp_vocab_nsw_content_name(2167) == NULL,
	      "nsw 2167 excluded from content category");

	/* Content IDs resolve through content lookup as well. */
	CHECK_STR(holt_fp_vocab_nsw_content_name(23), "Pornography", "nsw 23 content name");
	CHECK_STR(holt_fp_vocab_nsw_content_name(1311), "Instagram APP", "nsw 1311 content name");
	CHECK_STR(holt_fp_vocab_nsw_content_name(1321), "Poker Stars", "nsw 1321 content name");

	/* Content selector skips 302 and country IDs to return the real content category. */
	const int mixed_ids[] = { 302, 2000, 2167, 23 };
	int chosen = 0;
	CHECK_STR(holt_fp_vocab_nsw_select_content_cat(mixed_ids, 4u, &chosen), "Pornography",
	          "nsw select skips 302 and country ids");
	CHECK_EQ(chosen, 23, "nsw select chosen id");

	const int only_markers[] = { 302, 2167 };
	chosen = -1;
	CHECK_STR(holt_fp_vocab_nsw_select_content_cat(only_markers, 2u, &chosen), "Unknown",
	          "nsw select with only markers returns Unknown");
	CHECK_EQ(chosen, 0, "nsw select with only markers chosen id 0");

	/* Unknown IDs return "Unknown", never NULL, never crash. */
	CHECK_STR(holt_fp_vocab_nsw_raw_name(0), "Unknown", "nsw 0 returns Unknown");
	CHECK_STR(holt_fp_vocab_nsw_raw_name(-42), "Unknown", "nsw negative returns Unknown");
	CHECK_STR(holt_fp_vocab_nsw_raw_name(999999), "Unknown", "nsw unknown id returns Unknown");
	CHECK(holt_fp_vocab_nsw_content_name(999999) == NULL,
	      "nsw unknown id content name is NULL");

	/* Live LanSchool parser path uses the 1202-entry content selector. */
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	static const char deny_ig[] = "BLOCK &cat=302,1311";
	CHECK_EQ(holt_fp_lanschool_parse_response(deny_ig, sizeof(deny_ig) - 1u, &r), 0,
	         "lanschool parse cat=302,1311 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "lanschool parse cat=302,1311 verdict");
	CHECK_STR(r.category, "Instagram APP", "lanschool parse cat=302,1311 category");

	memset(&r, 0, sizeof(r));
	static const char deny_ps[] = "BLOCK &cat=2167,302,1321";
	CHECK_EQ(holt_fp_lanschool_parse_response(deny_ps, sizeof(deny_ps) - 1u, &r), 0,
	         "lanschool parse cat=2167,302,1321 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "lanschool parse cat=2167,302,1321 verdict");
	CHECK_STR(r.category, "Poker Stars", "lanschool parse cat=2167,302,1321 category");
}

static void test_deledao_vocab(void) {
	/* deledao.json contains 56 entries (30 blocked, 26 allowed). */
	CHECK_EQ(holt_fp_vocab_deledao_count(), 56u, "deledao table has 56 entries");

	int blocked = -1;
	CHECK_STR(holt_fp_vocab_deledao_cat_name(105, &blocked), "Adult content", "deledao 105 name");
	CHECK_EQ(blocked, 1, "deledao 105 blocked");

	blocked = -1;
	CHECK_STR(holt_fp_vocab_deledao_cat_name(109, &blocked), "Gambling", "deledao 109 name");
	CHECK_EQ(blocked, 1, "deledao 109 blocked");

	blocked = -1;
	CHECK_STR(holt_fp_vocab_deledao_cat_name(53, &blocked), "Generative AI", "deledao 53 name");
	CHECK_EQ(blocked, 1, "deledao 53 blocked");

	blocked = -1;
	CHECK_STR(holt_fp_vocab_deledao_cat_name(21, &blocked), "Education", "deledao 21 name");
	CHECK_EQ(blocked, 0, "deledao 21 not blocked");

	blocked = -1;
	CHECK_STR(holt_fp_vocab_deledao_cat_name(0, &blocked), "Uncategorized", "deledao 0 name");
	CHECK_EQ(blocked, 1, "deledao 0 blocked flag");

	blocked = 1;
	CHECK(holt_fp_vocab_deledao_cat_name(9999, &blocked) == NULL, "deledao unknown returns NULL");
	CHECK_EQ(blocked, 0, "deledao unknown resets blocked to 0");
}

static void test_gaggle_placeholder_rule(void) {
	holt_filter_result r;

	/* ML + scanRequired:true with ADULT_CONTENT is a placeholder, not a verdict. */
	static const char placeholder[] =
	    "{\"category\":\"ADULT_CONTENT\",\"source\":\"ML\",\"rating\":\"TV_G\","
	    "\"scanRequired\":true,\"screenshotRequired\":true,\"classificationNeeded\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_gaggle_parse_reply(placeholder, sizeof(placeholder) - 1u, &r), 0,
	         "gaggle placeholder parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN,
	         "gaggle ML+scanRequired ADULT_CONTENT is UNKNOWN");

	/* MANUAL + scanRequired:false with ADULT_CONTENT is a real BLOCK verdict. */
	static const char manual_blk[] =
	    "{\"category\":\"ADULT_CONTENT\",\"source\":\"MANUAL\",\"rating\":\"TV_PG\","
	    "\"scanRequired\":false}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_gaggle_parse_reply(manual_blk, sizeof(manual_blk) - 1u, &r), 0,
	         "gaggle manual adult parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "gaggle manual adult verdict");
	CHECK_STR(r.category, "Adult Content", "gaggle manual adult display category");

	/* ML + scanRequired:false with ADULT_CONTENT is not a scan-pending placeholder. */
	static const char ml_done[] =
	    "{\"category\":\"ADULT_CONTENT\",\"source\":\"ML\",\"scanRequired\":false}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_gaggle_parse_reply(ml_done, sizeof(ml_done) - 1u, &r), 0,
	         "gaggle ml scanned adult parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "gaggle ml scanned adult verdict");
	CHECK_STR(r.category, "Adult Content", "gaggle ml scanned adult display category");
}

static void test_aristotle_third_tenant(void) {
	static const char want_secret[] =
	    "2b876b7e2b485d7dc4dc59d683c39d8200f670186713c9dcab6c740e5f80f02c"
	    "51f1463e7f34d71c0274583e5e353c62eb32b72160d141ecc15ec9eb9b875529";

	CHECK_STR(HOLT_ARISTOTLE3_SLUG, "aristotlek12_c", "aristotle3 slug macro");
	CHECK_STR(HOLT_ARISTOTLE3_PRIMARY_SLUG, "aristotlek12", "aristotle3 primary macro");
	CHECK_STR(HOLT_ARISTOTLE3_DEFAULT_HOST, "aims.aristotleinsight.com",
	          "aristotle3 default host macro");
	CHECK_STR(HOLT_ARISTOTLE3_DEFAULT_SECRET, want_secret,
	          "aristotle3 default secret matches expected literal");

#ifdef HOLT_HAVE_CURL
	int n = holt_fp_secondtenant_register_all();
	CHECK(n > 0, "secondtenant_register_all registered entries");

	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find("aristotlek12_c");
	CHECK(e != NULL, "aristotlek12_c is registered in secondtenant registry");
	if (e) {
		CHECK_STR(e->slug, "aristotlek12_c", "aristotlek12_c registered slug");
		CHECK_STR(e->primary_slug, "aristotlek12", "aristotlek12_c registered primary_slug");
		CHECK_STR(e->ops.name, "aristotle-ws-c", "aristotlek12_c probe name");
		CHECK(e->ops.check != NULL, "aristotlek12_c check callback non-NULL");
	}

	/* Shared MessagePack auth frame builder produces a 302-byte fixmap frame. */
	uint8_t frame[512];
	size_t flen = 0;
	CHECK_EQ(holt_fp_aristotle_build_auth_frame(HOLT_ARISTOTLE3_DEFAULT_SECRET,
	                                            "11111111-2222-4333-8444-555555555555",
	                                            frame, sizeof(frame), &flen),
	         0, "aristotle3 MessagePack auth frame build rc");
	CHECK_EQ(frame[0], 0x89u, "aristotle3 MessagePack fixmap(9) header");
	CHECK(mem_contains(frame, flen, "aristotle-chrome-agent"),
	      "aristotle3 MessagePack frame contains aristotle-chrome-agent key");
	CHECK(mem_contains(frame, flen, want_secret),
	      "aristotle3 MessagePack frame contains tenant C secret");
#endif
}

int main(void) {
	test_netsweeper_vocab();
	test_deledao_vocab();
	test_gaggle_placeholder_rule();
	test_aristotle_third_tenant();

	printf("test_filter_vocab: %d checks, %d failures\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
