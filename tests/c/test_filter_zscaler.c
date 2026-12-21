/*
 * tests/c/test_filter_zscaler.c - Unit tests for Zscaler ZIA OneAPI probe,
 * predefined 110-category vocabulary, per-tenant live urlCategories cache, and parser.
 */
#include "filter_probe_zscaler.h"

#include <limits.h>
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

typedef struct expected_zscat {
	int id;
	const char *name;
	const char *super_cat;
} expected_zscat;

static void test_zscaler_category_table(void) {
	static const expected_zscat want[] = {
		{ 1,    "OTHER_ADULT_MATERIAL",               "ADULT_MATERIAL" },
		{ 2,    "ADULT_THEMES",                       "ADULT_MATERIAL" },
		{ 3,    "LINGERIE_BIKINI",                    "ADULT_MATERIAL" },
		{ 4,    "NUDITY",                             "ADULT_MATERIAL" },
		{ 5,    "PORNOGRAPHY",                        "ADULT_MATERIAL" },
		{ 6,    "SEXUALITY",                          "ADULT_MATERIAL" },
		{ 7,    "ADULT_SEX_EDUCATION",                "ADULT_MATERIAL" },
		{ 8,    "K_12_SEX_EDUCATION",                 "ADULT_MATERIAL" },
		{ 9,    "OTHER_BUSINESS_AND_ECONOMY",         "BUSINESS_AND_ECONOMY" },
		{ 10,   "CORPORATE_MARKETING",                "BUSINESS_AND_ECONOMY" },
		{ 11,   "FINANCE",                            "BUSINESS_AND_ECONOMY" },
		{ 12,   "PROFESSIONAL_SERVICES",              "BUSINESS_AND_ECONOMY" },
		{ 13,   "CLASSIFIEDS",                        "BUSINESS_AND_ECONOMY" },
		{ 14,   "OTHER_DRUGS",                        "DRUGS" },
		{ 15,   "OTHER_EDUCATION",                    "EDUCATION" },
		{ 16,   "CONTINUING_EDUCATION_COLLEGES",      "EDUCATION" },
		{ 17,   "HISTORY",                            "EDUCATION" },
		{ 18,   "K_12",                               "EDUCATION" },
		{ 19,   "REFERENCE_SITES",                    "EDUCATION" },
		{ 20,   "SCIENCE_AND_TECHNOLOGY",             "EDUCATION" },
		{ 21,   "OTHER_ENTERTAINMENT_AND_RECREATION", "ENTERTAINMENT_AND_RECREATION" },
		{ 22,   "ENTERTAINMENT",                      "ENTERTAINMENT_AND_RECREATION" },
		{ 23,   "TELEVISION_AND_MOVIES",              "ENTERTAINMENT_AND_RECREATION" },
		{ 24,   "MUSIC",                              "ENTERTAINMENT_AND_RECREATION" },
		{ 25,   "STREAMING_MEDIA",                    "ENTERTAINMENT_AND_RECREATION" },
		{ 26,   "RADIO_STATIONS",                     "ENTERTAINMENT_AND_RECREATION" },
		{ 27,   "GAMBLING",                           "GAMBLING" },
		{ 28,   "OTHER_GAMES",                        "GAMES" },
		{ 29,   "OTHER_GOVERNMENT_AND_POLITICS",      "GOVERNMENT_AND_POLITICS" },
		{ 30,   "GOVERNMENT",                         "GOVERNMENT_AND_POLITICS" },
		{ 31,   "POLITICS",                           "GOVERNMENT_AND_POLITICS" },
		{ 32,   "HEALTH",                             "HEALTH" },
		{ 33,   "OTHER_ILLEGAL_OR_QUESTIONABLE",      "ILLEGAL_OR_QUESTIONABLE" },
		{ 34,   "COPYRIGHT_INFRINGEMENT",             "ILLEGAL_OR_QUESTIONABLE" },
		{ 35,   "COMPUTER_HACKING",                   "ILLEGAL_OR_QUESTIONABLE" },
		{ 36,   "QUESTIONABLE",                       "ILLEGAL_OR_QUESTIONABLE" },
		{ 37,   "PROFANITY",                          "ILLEGAL_OR_QUESTIONABLE" },
		{ 38,   "MATURE_HUMOR",                       "ILLEGAL_OR_QUESTIONABLE" },
		{ 39,   "ANONYMIZER",                         "ILLEGAL_OR_QUESTIONABLE" },
		{ 40,   "OTHER_INFORMATION_TECHNOLOGY",       "INFORMATION_TECHNOLOGY" },
		{ 41,   "TRANSLATORS",                        "INFORMATION_TECHNOLOGY" },
		{ 42,   "IMAGE_HOST",                         "INFORMATION_TECHNOLOGY" },
		{ 43,   "FILE_HOST",                          "INFORMATION_TECHNOLOGY" },
		{ 44,   "SHAREWARE_DOWNLOAD",                 "INFORMATION_TECHNOLOGY" },
		{ 45,   "WEB_BANNERS",                        "INFORMATION_TECHNOLOGY" },
		{ 46,   "WEB_HOST",                           "INFORMATION_TECHNOLOGY" },
		{ 47,   "WEB_SEARCH",                         "INFORMATION_TECHNOLOGY" },
		{ 48,   "PORTALS",                            "INFORMATION_TECHNOLOGY" },
		{ 49,   "SAFE_SEARCH_ENGINE",                 "INFORMATION_TECHNOLOGY" },
		{ 50,   "OTHER_INTERNET_COMMUNICATION",       "INTERNET_COMMUNICATION" },
		{ 51,   "INTERNET_SERVICES",                  "INTERNET_COMMUNICATION" },
		{ 52,   "DISCUSSION_FORUMS",                  "INTERNET_COMMUNICATION" },
		{ 53,   "ONLINE_CHAT",                        "INTERNET_COMMUNICATION" },
		{ 54,   "EMAIL_HOST",                         "INTERNET_COMMUNICATION" },
		{ 55,   "BLOG",                               "INTERNET_COMMUNICATION" },
		{ 56,   "JOB_SEARCH",                         "JOB_SEARCH" },
		{ 57,   "MILITANCY_HATE_AND_EXTREMISM",       "MILITANCY_HATE_AND_EXTREMISM" },
		{ 58,   "OTHER_MISCELLANEOUS",                "MISCELLANEOUS" },
		{ 59,   "NEWS_AND_MEDIA",                     "NEWS_AND_MEDIA" },
		{ 60,   "OTHER_RELIGION",                     "RELIGION" },
		{ 61,   "TRADITIONAL_RELIGION",               "RELIGION" },
		{ 62,   "CULT",                               "RELIGION" },
		{ 63,   "ALT_NEW_AGE",                        "RELIGION" },
		{ 69,   "OTHER_SOCIAL_AND_FAMILY_ISSUES",     "SOCIAL_AND_FAMILY_ISSUES" },
		{ 70,   "SOCIAL_ISSUES",                      "SOCIAL_AND_FAMILY_ISSUES" },
		{ 71,   "FAMILY_ISSUES",                      "SOCIAL_AND_FAMILY_ISSUES" },
		{ 72,   "OTHER_SOCIETY_AND_LIFESTYLE",        "SOCIETY_AND_LIFESTYLE" },
		{ 73,   "ART_CULTURE",                        "SOCIETY_AND_LIFESTYLE" },
		{ 74,   "ALTERNATE_LIFESTYLE",                "SOCIETY_AND_LIFESTYLE" },
		{ 75,   "HOBBIES_AND_LEISURE",                "SOCIETY_AND_LIFESTYLE" },
		{ 76,   "DINING_AND_RESTAURANT",              "SOCIETY_AND_LIFESTYLE" },
		{ 77,   "ALCOHOL_TOBACCO",                    "SOCIETY_AND_LIFESTYLE" },
		{ 78,   "SOCIAL_NETWORKING",                  "SOCIETY_AND_LIFESTYLE" },
		{ 79,   "OTHER_SHOPPING_AND_AUCTIONS",        "SHOPPING_AND_AUCTIONS" },
		{ 80,   "SPECIALIZED_SHOPPING",               "SHOPPING_AND_AUCTIONS" },
		{ 81,   "REAL_ESTATE",                        "SHOPPING_AND_AUCTIONS" },
		{ 82,   "ONLINE_AUCTIONS",                    "SHOPPING_AND_AUCTIONS" },
		{ 83,   "SPECIAL_INTERESTS",                  "SPECIAL_INTERESTS_SOCIAL_ORGANIZATIONS" },
		{ 84,   "SPORTS",                             "SPORTS" },
		{ 85,   "TASTELESS",                          "TASTELESS" },
		{ 86,   "TRAVEL",                             "TRAVEL" },
		{ 87,   "VEHICLES",                           "VEHICLES" },
		{ 88,   "VIOLENCE",                           "VIOLENCE" },
		{ 89,   "WEAPONS_AND_BOMBS",                  "WEAPONS_AND_BOMBS" },
		{ 90,   "USER_DEFINED",                       "USER_DEFINED" },
		{ 91,   "OTHER_SECURITY",                     "SECURITY" },
		{ 92,   "ADWARE_OR_SPYWARE",                  "SECURITY" },
		{ 97,   "P2P_COMMUNICATION",                  "INTERNET_COMMUNICATION" },
		{ 98,   "MISCELLANEOUS_OR_UNKNOWN",           "MISCELLANEOUS" },
		{ 100,  "SOCIAL_ADULT",                       "ADULT_MATERIAL" },
		{ 101,  "SOCIAL_NETWORKING_GAMES",            "GAMES" },
		{ 104,  "REMOTE_ACCESS",                      "INTERNET_COMMUNICATION" },
		{ 106,  "NEWLY_REG_DOMAINS",                  "MISCELLANEOUS" },
		{ 107,  "CDN",                                "INFORMATION_TECHNOLOGY" },
		{ 110,  "NON_CATEGORIZABLE",                  "MISCELLANEOUS" },
		{ 111,  "WEB_CONFERENCING",                   "INTERNET_COMMUNICATION" },
		{ 112,  "ZSPROXY_IPS",                        "INTERNET_COMMUNICATION" },
		{ 113,  "ENCR_WEB_CONTENT",                   "SECURITY" },
		{ 114,  "OSS_UPDATES",                        "INFORMATION_TECHNOLOGY" },
		{ 115,  "TRADING_BROKARAGE_INSURANCE",        "BUSINESS_AND_ECONOMY" },
		{ 117,  "DNS_OVER_HTTPS",                     "INFORMATION_TECHNOLOGY" },
		{ 118,  "MARIJUANA",                          "DRUGS" },
		{ 119,  "DYNAMIC_DNS",                        "SECURITY" },
		{ 120,  "MILITARY",                           "GOVERNMENT_AND_POLITICS" },
		{ 121,  "NEWLY_REVIVED_DOMAINS",              "SECURITY" },
		{ 122,  "AI_ML_APPS",                         "INFORMATION_TECHNOLOGY" },
		{ 124,  "FILE_CONVERTORS",                    "INFORMATION_TECHNOLOGY" },
		{ 125,  "GENERAL_AI_ML",                      "INFORMATION_TECHNOLOGY" },
		{ 126,  "INSURANCE",                          "BUSINESS_AND_ECONOMY" },
		{ 3075, "DEVELOPER_TOOLS",                    "INFORMATION_TECHNOLOGY" },
	};

	size_t n = sizeof(want) / sizeof(want[0]);
	CHECK_EQ(holt_fp_zscaler_cat_count(), 110u, "table count is 110 predefined entries");
	CHECK_EQ(n, 110u, "expected array count is 110");

	for (size_t i = 0; i < n; i++) {
		const char *name = holt_fp_zscaler_cat_name(want[i].id);
		const char *sup = holt_fp_zscaler_cat_super(want[i].id);
		const char *sup_by_name = holt_fp_zscaler_cat_super_by_name(want[i].name);
		int id_by_name = holt_fp_zscaler_cat_id_by_name(want[i].name);
		CHECK(name != NULL, "cat name must never be NULL");
		CHECK(sup != NULL, "cat super must never be NULL");
		CHECK(sup_by_name != NULL, "cat super_by_name must never be NULL");
		CHECK_STR(name, want[i].name, "cat name match");
		CHECK_STR(sup, want[i].super_cat, "cat super match");
		CHECK_STR(sup_by_name, want[i].super_cat, "cat super_by_name match");
		CHECK_EQ(id_by_name, want[i].id, "cat id_by_name match");
	}

	/* Spot checks for key leaf ids and superCategories. */
	CHECK_STR(holt_fp_zscaler_cat_name(18), "K_12", "id 18");
	CHECK_STR(holt_fp_zscaler_cat_name(19), "REFERENCE_SITES", "id 19");
	CHECK_STR(holt_fp_zscaler_cat_name(20), "SCIENCE_AND_TECHNOLOGY", "id 20");
	CHECK_STR(holt_fp_zscaler_cat_name(47), "WEB_SEARCH", "id 47");
	CHECK_STR(holt_fp_zscaler_cat_name(51), "INTERNET_SERVICES", "id 51");
	CHECK_STR(holt_fp_zscaler_cat_name(98), "MISCELLANEOUS_OR_UNKNOWN", "id 98");
	CHECK_STR(holt_fp_zscaler_cat_name(110), "NON_CATEGORIZABLE", "id 110");
	CHECK_STR(holt_fp_zscaler_cat_super(19), "EDUCATION", "super of id 19");
	CHECK_STR(holt_fp_zscaler_cat_super(47), "INFORMATION_TECHNOLOGY", "super of id 47");
	CHECK_STR(holt_fp_zscaler_cat_super(5), "ADULT_MATERIAL", "super of id 5");

	/* Unknown, gap, and out-of-range ids must return "Unknown", never NULL. */
	static const int unknown_ids[] = {
		INT_MIN, -99999, -1, 0, 64, 65, 68, 93, 96, 99, 102, 105, 108, 109,
		116, 123, 127, 128, 3074, 3076, 999999, INT_MAX
	};
	for (size_t i = 0; i < sizeof(unknown_ids) / sizeof(unknown_ids[0]); i++) {
		const char *name = holt_fp_zscaler_cat_name(unknown_ids[i]);
		const char *sup = holt_fp_zscaler_cat_super(unknown_ids[i]);
		CHECK(name != NULL, "unknown id name must not be NULL");
		CHECK(sup != NULL, "unknown id super must not be NULL");
		CHECK_STR(name, "Unknown", "unknown id name must be Unknown");
		CHECK_STR(sup, "Unknown", "unknown id super must be Unknown");
	}
	CHECK_STR(holt_fp_zscaler_cat_super_by_name(NULL), "Unknown", "NULL name super");
	CHECK_STR(holt_fp_zscaler_cat_super_by_name("NOT_A_REAL_CAT"), "Unknown", "unknown name super");
	CHECK_EQ(holt_fp_zscaler_cat_id_by_name("NOT_A_REAL_CAT"), -1, "unknown name id");
}

static void test_parse_response(void) {
	holt_filter_result r;

	/* Real recorded example.com output (Rapid7) -> ALLOW */
	static const char real_example_json[] =
	    "[{\"url\":\"example.com\","
	    "\"urlClassifications\":[\"REFERENCE_SITES\",\"INTERNET_SERVICES\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(real_example_json, sizeof(real_example_json) - 1u, &r),
	         0, "real example.com parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "real example.com verdict");
	CHECK_STR(r.category, "REFERENCE_SITES", "real example.com category");

	/* Real recorded cassette urlLookup output -> ALLOW */
	static const char web_search_json[] =
	    "[{\"url\":\"google.com\",\"urlClassifications\":[\"WEB_SEARCH\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(web_search_json, sizeof(web_search_json) - 1u, &r),
	         0, "web_search parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "web_search verdict");
	CHECK_STR(r.category, "WEB_SEARCH", "web_search category");

	/* Benign category -> ALLOW (existing compatibility check) */
	static const char ok_json[] =
	    "[{\"url\":\"example.com\",\"urlClassifications\":[\"EDUCATION\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(ok_json, sizeof(ok_json) - 1u, &r), 0, "ok parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ok verdict");
	CHECK_STR(r.category, "EDUCATION", "ok category");

	/* Blocked category in urlClassifications -> BLOCK */
	static const char blk_json[] =
	    "[{\"url\":\"proxy.example\",\"urlClassifications\":[\"TECHNOLOGY\",\"ANONYMIZER\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(blk_json, sizeof(blk_json) - 1u, &r), 0, "blk parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blk verdict");
	CHECK_STR(r.category, "ANONYMIZER", "blk category");

	/* Newly added blocked leaf categories -> BLOCK */
	static const char *const blocked_leaves[] = {
		"PORNOGRAPHY",
		"ADULT_SEX_EDUCATION",
		"K_12_SEX_EDUCATION",
		"SOCIAL_ADULT",
		"MILITARY",
		"OTHER_DRUGS",
		"OTHER_ILLEGAL_OR_QUESTIONABLE",
		"WEAPONS_AND_BOMBS",
		"ADWARE_OR_SPYWARE",
	};
	for (size_t i = 0; i < sizeof(blocked_leaves) / sizeof(blocked_leaves[0]); i++) {
		char json[256];
		int n = snprintf(json, sizeof(json),
		                 "[{\"url\":\"test.example\",\"urlClassifications\":[\"%s\"],"
		                 "\"urlClassificationsWithSecurityAlert\":[]}]",
		                 blocked_leaves[i]);
		CHECK(n > 0 && (size_t)n < sizeof(json), "format blocked leaf json");
		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_zscaler_parse_response(json, (size_t)n, &r), 0, "blocked leaf parse");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blocked leaf verdict");
		CHECK_STR(r.category, blocked_leaves[i], "blocked leaf category");
	}

	/* Security alert overrides benign/uncategorized urlClassifications -> BLOCK */
	static const char sec_json[] =
	    "[{\"url\":\"evil.example\",\"urlClassifications\":[\"MISCELLANEOUS_OR_UNKNOWN\"],"
	    "\"urlClassificationsWithSecurityAlert\":[\"MALICIOUS_WEBSITES\",\"PHISHING\"]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(sec_json, sizeof(sec_json) - 1u, &r), 0, "sec parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "sec verdict");
	CHECK_STR(r.category, "MALICIOUS_WEBSITES", "sec category");

	/* Real security alert vocabulary (SUSPICIOUS_DESTINATION) -> BLOCK */
	static const char sec_susp_json[] =
	    "[{\"url\":\"susp.example\",\"urlClassifications\":[\"REFERENCE_SITES\"],"
	    "\"urlClassificationsWithSecurityAlert\":[\"SUSPICIOUS_DESTINATION\"]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(sec_susp_json, sizeof(sec_susp_json) - 1u, &r),
	         0, "sec susp parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "sec susp verdict");
	CHECK_STR(r.category, "SUSPICIOUS_DESTINATION", "sec susp category");

	/* MISCELLANEOUS_OR_UNKNOWN and NON_CATEGORIZABLE with no security alert -> UNKNOWN */
	static const char misc_json[] =
	    "[{\"url\":\"newdomain.example\",\"urlClassifications\":[\"MISCELLANEOUS_OR_UNKNOWN\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(misc_json, sizeof(misc_json) - 1u, &r), 0, "misc parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "misc verdict");
	CHECK_STR(r.category, "MISCELLANEOUS_OR_UNKNOWN", "misc category");

	static const char noncat_json[] =
	    "[{\"url\":\"noncat.example\",\"urlClassifications\":[\"NON_CATEGORIZABLE\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(noncat_json, sizeof(noncat_json) - 1u, &r),
	         0, "noncat parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "noncat verdict");
	CHECK_STR(r.category, "NON_CATEGORIZABLE", "noncat category");

	/* Empty urlClassifications -> UNKNOWN Uncategorized, never a false BLOCK */
	static const char empty_json[] =
	    "[{\"url\":\"empty.example\",\"urlClassifications\":[],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response(empty_json, sizeof(empty_json) - 1u, &r), 0, "empty parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "empty verdict");
	CHECK_STR(r.category, "Uncategorized", "empty category");

	/* Error / malformed responses -> -1 */
	static const char err_json[] = "{\"code\":\"UNAUTHORIZED\",\"message\":\"Invalid token\"}";
	CHECK_EQ(holt_fp_zscaler_parse_response(err_json, sizeof(err_json) - 1u, &r), -1, "err json");
	CHECK_EQ(holt_fp_zscaler_parse_response("", 0, &r), -1, "empty input");
	CHECK_EQ(holt_fp_zscaler_parse_response(NULL, 10, &r), -1, "null input");
}

static void test_live_categories_cache(void) {
	holt_fp_zscaler_cat_cache_free();

	/* Live GET /zia/api/v1/urlCategories sample including empty/missing superCategory entries. */
	static const char cats_json[] =
	    "["
	    "{\"id\":\"REFERENCE_SITES\",\"val\":19,\"superCategory\":\"EDUCATION\",\"urls\":[]},"
	    "{\"id\":\"CUSTOM_01\",\"val\":128,\"superCategory\":\"ADULT_MATERIAL\",\"customCategory\":true,\"urls\":[\"bad.example\"]},"
	    "{\"id\":\"CUSTOM_02\",\"val\":129,\"superCategory\":\"\",\"customCategory\":true},"
	    "{\"id\":\"CUSTOM_03\",\"val\":130,\"customCategory\":true}"
	    "]";

	holt_zs_live_cat parsed[8];
	size_t count = 0;
	CHECK_EQ(holt_fp_zscaler_cat_parse_json(cats_json, sizeof(cats_json) - 1u, parsed, 8, &count),
	         0, "parse live urlCategories json");
	CHECK_EQ(count, 4u, "parsed 4 live categories");
	CHECK_STR(parsed[1].name, "CUSTOM_01", "custom 01 name");
	CHECK_EQ(parsed[1].id, 128, "custom 01 val");
	CHECK_STR(parsed[1].super_category, "ADULT_MATERIAL", "custom 01 super");
	CHECK_STR(parsed[2].super_category, "Unknown", "empty superCategory safely normalized");
	CHECK_STR(parsed[3].super_category, "Unknown", "missing superCategory safely normalized");

	CHECK_EQ(holt_fp_zscaler_cat_cache_is_fresh("tenant-a"), 0, "tenant-a cold before load");
	CHECK_EQ(holt_fp_zscaler_cat_cache_load("tenant-a", cats_json, sizeof(cats_json) - 1u),
	         4, "cache load returns 4");
	CHECK_EQ(holt_fp_zscaler_cat_cache_is_fresh("tenant-a"), 1, "tenant-a fresh after load");
	CHECK_EQ(holt_fp_zscaler_cat_cache_is_fresh("tenant-b"), 0, "tenant-b not fresh");

	char buf[64];
	CHECK_STR(holt_fp_zscaler_cat_name_for_tenant("tenant-a", 128, buf, sizeof(buf)),
	          "CUSTOM_01", "tenant-a resolves live custom id");
	CHECK_STR(holt_fp_zscaler_cat_name_for_tenant("tenant-b", 128, buf, sizeof(buf)),
	          "Unknown", "tenant-b does not see tenant-a custom id");
	CHECK_STR(holt_fp_zscaler_cat_name_for_tenant("tenant-a", 47, buf, sizeof(buf)),
	          "WEB_SEARCH", "tenant-a falls back to compiled-in table");

	/* Tenant-aware parser uses live superCategory to BLOCK CUSTOM_01 for tenant-a. */
	static const char custom_resp[] =
	    "[{\"url\":\"custom-bad.example\",\"urlClassifications\":[\"CUSTOM_01\"],"
	    "\"urlClassificationsWithSecurityAlert\":[]}]";
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_response_for_tenant("tenant-a", custom_resp,
	                                                   sizeof(custom_resp) - 1u, &r),
	         0, "tenant-a custom parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "tenant-a CUSTOM_01 blocks via ADULT_MATERIAL super");
	CHECK_STR(r.category, "CUSTOM_01", "tenant-a CUSTOM_01 category");

	/* Failure backoff keeps compiled-in fallback working. */
	holt_fp_zscaler_cat_cache_note_failure("tenant-b");
	CHECK_EQ(holt_fp_zscaler_cat_cache_is_fresh("tenant-b"), 1, "tenant-b backed off after failure");
	CHECK_STR(holt_fp_zscaler_cat_name_for_tenant("tenant-b", 19, buf, sizeof(buf)),
	          "REFERENCE_SITES", "tenant-b compiled-in fallback after failure");

	holt_fp_zscaler_cat_cache_free();
}

static void test_token_url_and_unconfigured(void) {
	char url[256];

	CHECK_EQ(holt_fp_zscaler_build_token_url("acme", url, sizeof(url)), 0, "bare vanity");
	CHECK_STR(url, "https://acme.zslogin.net/oauth2/v1/token", "bare vanity url");

	CHECK_EQ(holt_fp_zscaler_build_token_url("acme.zslogin.net", url, sizeof(url)), 0, "fqdn");
	CHECK_STR(url, "https://acme.zslogin.net/oauth2/v1/token", "fqdn url");

	CHECK_EQ(holt_fp_zscaler_build_token_url("securitygeekio.zslogin.net", url, sizeof(url)),
	         0, "live us1 tenant");
	CHECK_STR(url, "https://securitygeekio.zslogin.net/oauth2/v1/token", "live us1 tenant url");

	CHECK_EQ(holt_fp_zscaler_build_token_url("easm-bp-demo.zslogin.net", url, sizeof(url)),
	         0, "live eu1 tenant");
	CHECK_STR(url, "https://easm-bp-demo.zslogin.net/oauth2/v1/token", "live eu1 tenant url");

	CHECK_EQ(holt_fp_zscaler_build_token_url("https://acme.zslogin.net/", url, sizeof(url)), 0, "https");
	CHECK_STR(url, "https://acme.zslogin.net/oauth2/v1/token", "https url");

	CHECK_EQ(holt_fp_zscaler_build_token_url("http://acme.zslogin.net", url, sizeof(url)), -1, "reject http");
	CHECK_EQ(holt_fp_zscaler_build_token_url("acme/evil", url, sizeof(url)), -1, "reject path");
	CHECK_EQ(holt_fp_zscaler_build_token_url("", url, sizeof(url)), -1, "reject empty");

	/* Unconfigured when env vars are unset */
	unsetenv("HOLT_ZSCALER_TENANT");
	unsetenv("HOLT_ZSCALER_CLIENT_ID");
	unsetenv("HOLT_ZSCALER_CLIENT_SECRET");
	CHECK_EQ(holt_fp_zscaler_is_configured(), 0, "unconfigured when unset");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_probe_check(NULL, NULL, "https://example.com/", "example.com", &r),
	         -1, "probe fails when unconfigured");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "unconfigured verdict");
	CHECK(strstr(r.category, "HOLT_ZSCALER_TENANT") != NULL, "unconfigured reason mentions tenant");

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	if (eng) {
		CHECK_EQ(holt_fp_zscaler_register(eng), 1, "register skipped when unconfigured");
		holt_filter_engine_free(eng);
	}
}

static void test_sitereview_and_zulu_parsers(void) {
	holt_filter_result r;

	/* Site Review: zurldblist preferred when non-empty (PORNOGRAPHY -> BLOCK). */
	static const char sr_porn[] =
	    "{\"https://porn.com\":{\"zurldblist\":[\"PORNOGRAPHY\"],"
	    "\"thirdPartyList\":[\"REFERENCE_SITES\"],\"application\":null}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_sitereview(sr_porn, sizeof(sr_porn) - 1u, &r),
	         0, "sitereview porn parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "sitereview porn verdict");
	CHECK_STR(r.category, "PORNOGRAPHY", "sitereview porn category");

	/* Site Review: falls back to thirdPartyList when zurldblist is empty. */
	static const char sr_fallback[] =
	    "{\"https://casino.com\":{\"zurldblist\":[],"
	    "\"thirdPartyList\":[\"GAMBLING\"],\"application\":null}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_sitereview(sr_fallback, sizeof(sr_fallback) - 1u, &r),
	         0, "sitereview thirdPartyList fallback parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "sitereview gambling verdict");
	CHECK_STR(r.category, "GAMBLING", "sitereview gambling category");

	/* Site Review: clean host in zurldblist -> ALLOW with exact category. */
	static const char sr_clean[] =
	    "{\"https://example.com\":{\"zurldblist\":[\"REFERENCE_SITES\"],"
	    "\"thirdPartyList\":[],\"application\":null}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_sitereview(sr_clean, sizeof(sr_clean) - 1u, &r),
	         0, "sitereview clean parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "sitereview clean verdict");
	CHECK_STR(r.category, "REFERENCE_SITES", "sitereview clean category");

	/* Site Review: error payload carrying "code" fails closed. */
	static const char sr_err[] = "{\"code\":\"SITE_REVIEW_ACCESS_UNAVAILABLE_ERROR\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_sitereview(sr_err, sizeof(sr_err) - 1u, &r),
	         -1, "sitereview error code rejected");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "sitereview error verdict");

	/* Zulu: measured testsafebrowsing PHISHING + MALWARE rows -> BLOCK PHISHING. */
	static const char zulu_phish[] =
	    "<td><span class=\"report-icon danger\">Malicious</span></td>"
	    "<tr><td><span class=\"report-icon-after\">Zscaler Malicious URL</span></td>"
	    "<td>PHISHING</td><td class=\"fixed\">100</td></tr>"
	    "<tr><td><span class=\"report-icon-after\">Zscaler Inline</span></td>"
	    "<td>MALWARE</td><td class=\"fixed\">100</td></tr>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_zulu_report(zulu_phish, sizeof(zulu_phish) - 1u, &r),
	         0, "zulu phish parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "zulu phish verdict");
	CHECK_STR(r.category, "PHISHING", "zulu phish category");

	/* Zulu: measured malware.wicar.org (Benign 35/100 banner, MALWARE rows) -> BLOCK MALWARE. */
	static const char zulu_wicar[] =
	    "<td><span class=\"report-icon okay\">Benign</span></td>"
	    "<tr><td><span class=\"report-icon-after\">Zscaler Inline</span></td>"
	    "<td>MALWARE</td><td class=\"fixed\">100</td></tr>"
	    "<tr><td><span class=\"report-icon-after\">Zscaler Malicious URL</span></td>"
	    "<td>MALWARE</td><td class=\"fixed\">100</td></tr>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_zulu_report(zulu_wicar, sizeof(zulu_wicar) - 1u, &r),
	         0, "zulu wicar parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "zulu wicar verdict");
	CHECK_STR(r.category, "MALWARE", "zulu wicar category");

	/* Zulu: measured porn.com (Benign, No Match) -> UNKNOWN, never false ALLOW. */
	static const char zulu_benign[] =
	    "<td><span class=\"report-icon okay\">Benign</span></td>"
	    "<tr><td><span class=\"report-icon-after\">Zscaler Inline</span></td>"
	    "<td>No match</td><td class=\"fixed\">0</td></tr>"
	    "<tr><td><span class=\"report-icon-after\">Zscaler Malicious URL</span></td>"
	    "<td>No Match</td><td class=\"fixed\">0</td></tr>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_zulu_report(zulu_benign, sizeof(zulu_benign) - 1u, &r),
	         0, "zulu benign parse");
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN, "zulu benign never false allows");
	CHECK_STR(r.category, "Benign (Zulu risk only)", "zulu benign category");

	/* Zulu: incomplete/queued HTML -> ERROR. */
	static const char zulu_queued[] = "<html><body>Queued for analysis</body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_zscaler_parse_zulu_report(zulu_queued, sizeof(zulu_queued) - 1u, &r),
	         -1, "zulu queued fails closed");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "zulu queued verdict");
}

int main(void) {
	test_zscaler_category_table();
	test_parse_response();
	test_live_categories_cache();
	test_token_url_and_unconfigured();
	test_sitereview_and_zulu_parsers();
	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d ZSCALER CHECKS PASSED\n", g_checks);
	return 0;
}
