/*
 * tests/c/test_filter_lswire.c - Unit tests for Lightspeed default-tenant
 * category taxonomy table, per-tenant isolation, and InterCLASS bounds.
 */
#include "filter_probe_interclass.h"
#include "filter_probe_lstenant.h"
#include "filter_probe_lswire.h"
#include "holt/filter_probe_parsers.h"

#include <limits.h>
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

typedef struct expected_cat {
	int id;
	const char *label;
} expected_cat;

static void test_lightspeed_default_tenant_table(void) {
	holt_fp_lstenant_cache_clear();

	/* Active default tenant (62-2124-A000) slug-style labels. */
	static const expected_cat want[] = {
		{ 0, "Unknown" },
		{ 1, "local-allow" },
		{ 2, "local-block" },
		{ 3, "ads" },
		{ 4, "mature" },
		{ 5, "audio-video" },
		{ 6, "business" },
		{ 7, "errors" },
		{ 8, "drugs" },
		{ 9, "education" },
		{ 10, "business.finance" },
		{ 11, "forums" },
		{ 12, "gambling" },
		{ 13, "games" },
		{ 14, "general" },
		{ 15, "government" },
		{ 18, "business.jobs" },
		{ 19, "forums.email" },
		{ 20, "news" },
		{ 21, "porn" },
		{ 28, "security.proxy" },
		{ 29, "shopping" },
		{ 30, "sports" },
		{ 31, "suspicious" },
		{ 32, "violence" },
		{ 33, "security.warez" },
		{ 34, "directory" },
		{ 36, "travel" },
		{ 37, "automobile" },
		{ 38, "forums.newsgroups" },
		{ 39, "forums.personals" },
		{ 40, "humor" },
		{ 41, "education.lifestyles" },
		{ 42, "alcohol" },
		{ 43, "family.health" },
		{ 44, "education.science" },
		{ 45, "entertainment" },
		{ 46, "kids_and_teens" },
		{ 47, "education.arts" },
		{ 48, "education.literature" },
		{ 49, "music" },
		{ 50, "education.music" },
		{ 51, "microsoft" },
		{ 55, "spam" },
		{ 56, "ham" },
		{ 57, "computers" },
		{ 58, "family.religion" },
		{ 59, "world" },
		{ 60, "forums.p2p" },
		{ 61, "forums.im" },
		{ 66, "weapons" },
		{ 67, "access-denied" },
		{ 68, "law" },
		{ 69, "kids_and_teens.chat" },
		{ 70, "mature.language" },
		{ 71, "forums.blogs" },
		{ 72, "security" },
		{ 73, "business.real_estate" },
		{ 74, "education.games" },
		{ 75, "education.social_science" },
		{ 76, "family.food" },
		{ 78, "shopping.spam" },
		{ 79, "society" },
		{ 80, "education.sex" },
		{ 81, "shopping.auctions" },
		{ 82, "sports.fantasy" },
		{ 83, "hobby" },
		{ 84, "sports.youth" },
		{ 85, "search" },
		{ 86, "world.de" },
		{ 87, "world.es" },
		{ 88, "world.fr" },
		{ 89, "world.it" },
		{ 90, "world.jp" },
		{ 91, "world.nl" },
		{ 92, "world.pt" },
		{ 93, "world.ru" },
		{ 94, "porn.illicit" },
		{ 95, "family" },
		{ 96, "society.politics" },
		{ 97, "society.crime" },
		{ 98, "sports.martial_arts" },
		{ 99, "education.history" },
		{ 100, "mature.art" },
		{ 101, "mature.bodyart" },
		{ 102, "mature.games" },
		{ 103, "adult.lifestyles" },
		{ 104, "shopping.office_supplies" },
		{ 105, "expired" },
		{ 106, "world.pl" },
		{ 107, "world.cn" },
		{ 108, "world.kr" },
		{ 112, "plagiarism" },
		{ 113, "parked" },
		{ 115, "business.construction" },
		{ 116, "security.nettools" },
		{ 117, "forums.social_networking" },
		{ 118, "forums.dating" },
		{ 119, "business.manufacturing" },
		{ 126, "offensive" },
		{ 127, "computers.filehosting" },
		{ 128, "computers.consumer_electronics" },
		{ 129, "education.media" },
		{ 131, "entertainment.radio_and_tv" },
		{ 132, "photography" },
		{ 133, "security.shorteners" },
		{ 134, "security.malware" },
		{ 135, "security.translators" },
		{ 136, "computers.storage" },
		{ 137, "violence.extremism" },
		{ 138, "computers.analytics" },
		{ 139, "sports.esports" },
		{ 200, "Facebook" },
		{ 201, "Twitter" },
		{ 202, "Instagram" },
		{ 203, "Pinterest" },
		{ 900, "youtube" },
	};

	size_t n = sizeof(want) / sizeof(want[0]);
	for (size_t i = 0; i < n; i++) {
		const char *got = holt_fp_lightspeed_cat_name(want[i].id);
		CHECK(got != NULL, "lightspeed cat name must never be NULL");
		CHECK_STR(got, want[i].label, "default tenant slug label match");
	}
}

static void test_lightspeed_tenant2_labels(void) {
	holt_fp_lstenant_cache_clear();

	static const char t2_fixture[] =
	    "{\"85\":\"SafeSearch\",\"900\":\"Education Videos\","
	    "\"201\":\"X (formerly Twitter)\",\"94\":\"Porn - Illicit\"}";
	CHECK_EQ(holt_fp_lstenant_parse_taxonomy(HOLT_LSTENANT2_CUSTOMER_ID, t2_fixture,
	                                         sizeof(t2_fixture) - 1u),
	         4, "parse tenant 2 fixture");

	char scratch[64];
	CHECK_STR(holt_fp_lstenant_cat_name(HOLT_LSTENANT2_CUSTOMER_ID, 85, scratch, sizeof(scratch)),
	          "SafeSearch", "tenant 2 id 85");
	CHECK_STR(holt_fp_lstenant_cat_name(HOLT_LSTENANT2_CUSTOMER_ID, 900, scratch, sizeof(scratch)),
	          "Education Videos", "tenant 2 id 900");
	CHECK_STR(holt_fp_lstenant_cat_name(HOLT_LSTENANT2_CUSTOMER_ID, 201, scratch, sizeof(scratch)),
	          "X (formerly Twitter)", "tenant 2 id 201");
	CHECK_STR(holt_fp_lstenant_cat_name(HOLT_LSTENANT2_CUSTOMER_ID, 94, scratch, sizeof(scratch)),
	          "Porn - Illicit", "tenant 2 id 94");

	/* Loading tenant 2 must not pollute the default tenant (62-2124-A000). */
	CHECK_STR(holt_fp_lightspeed_cat_name(85), "search", "default tenant id 85 unchanged");
	CHECK_STR(holt_fp_lightspeed_cat_name(900), "youtube", "default tenant id 900 unchanged");
	CHECK_STR(holt_fp_lightspeed_cat_name(201), "Twitter", "default tenant id 201 unchanged");
	CHECK_STR(holt_fp_lightspeed_cat_name(94), "porn.illicit", "default tenant id 94 unchanged");

	holt_fp_lstenant_cache_clear();
}

static void test_lightspeed_unknown_and_excluded(void) {
	holt_fp_lstenant_cache_clear();

	/* ID 0 resolves to "Unknown". */
	CHECK_STR(holt_fp_lightspeed_cat_name(0), "Unknown", "id 0 must return Unknown");

	/* Tenant-specific BSD IDs must be absent from the compiled-in fallback table. */
	static const int bsd_ids[] = { 1010, 1012, 1014, 1016, 1018, 1023 };
	for (size_t i = 0; i < sizeof(bsd_ids) / sizeof(bsd_ids[0]); i++) {
		const char *got = holt_fp_lightspeed_cat_name(bsd_ids[i]);
		CHECK(got != NULL, "excluded BSD id must not return NULL");
		CHECK_STR(got, "Unknown", "excluded BSD id must return Unknown");
	}

	/* Out-of-range and unmapped IDs must return "Unknown", never NULL. */
	static const int unknown_ids[] = {
		INT_MIN, -99999, -1, 22, 199, 204, 899, 901, 1001, 1008, 1026, 999999, INT_MAX
	};
	for (size_t i = 0; i < sizeof(unknown_ids) / sizeof(unknown_ids[0]); i++) {
		const char *got = holt_fp_lightspeed_cat_name(unknown_ids[i]);
		CHECK(got != NULL, "unknown id must not return NULL");
		CHECK_STR(got, "Unknown", "unknown id must return Unknown");
	}
}

static void test_lightspeed_probe_wiring(void) {
	holt_fp_lstenant_cache_clear();
	holt_filter_result r;

	static const char search_json[] = "{\"action\":\"host_lookup\",\"cats\":[85,200]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply(HOLT_LSTENANT_DEFAULT_CUSTOMER_ID, search_json,
	                                      sizeof(search_json) - 1u, &r),
	         0, "lightspeed tenant parse search+fb rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "lightspeed search+fb verdict");
	CHECK_STR(r.category, "Search, Facebook", "lightspeed search+fb default slug labels");

	static const char yt_json[] = "{\"action\":\"host_lookup\",\"cat\":900}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply(HOLT_LSTENANT_DEFAULT_CUSTOMER_ID, yt_json,
	                                      sizeof(yt_json) - 1u, &r),
	         0, "lightspeed tenant parse 900 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "lightspeed 900 verdict");
	CHECK_STR(r.category, "YouTube", "lightspeed 900 default slug label");

	static const char proxy_json[] = "{\"action\":\"host_lookup\",\"cats\":[9,28]}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply(HOLT_LSTENANT_DEFAULT_CUSTOMER_ID, proxy_json,
	                                      sizeof(proxy_json) - 1u, &r),
	         0, "lightspeed tenant parse proxy rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "lightspeed proxy verdict");
	CHECK_STR(r.category, "Security / Proxy", "lightspeed proxy default slug label");
}

static void test_interclass_bounds(void) {
	/* Out-of-range and unmapped enum values must return "Unknown", never NULL. */
	static const int bad_ids[] = {
		INT_MIN, -100, -1, 0, 99, 108, 9999, 20000, 1000000, INT_MAX
	};
	for (size_t i = 0; i < sizeof(bad_ids) / sizeof(bad_ids[0]); i++) {
		const char *got = holt_fp_interclass_cat_name(bad_ids[i]);
		CHECK(got != NULL, "interclass out-of-range id must not return NULL");
		CHECK_STR(got, "Unknown", "interclass out-of-range id must return Unknown");
	}

	/* Spot-check valid leaf and special enum entries. */
	CHECK_STR(holt_fp_interclass_cat_name(101), "Illegal Activity", "interclass 101");
	CHECK_STR(holt_fp_interclass_cat_name(201), "Pornography", "interclass 201");
	CHECK_STR(holt_fp_interclass_cat_name(2403), "Other System Content", "interclass 2403");
	CHECK_STR(holt_fp_interclass_cat_name(999999), "Uncategorized", "interclass 999999");
}

int main(void) {
	test_lightspeed_default_tenant_table();
	test_lightspeed_tenant2_labels();
	test_lightspeed_unknown_and_excluded();
	test_lightspeed_probe_wiring();
	test_interclass_bounds();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d LSWIRE CHECKS PASSED\n", g_checks);
	return 0;
}
