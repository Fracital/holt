/*
 * tests/c/test_filter_prisma.c - Unit tests for Prisma Access Browser (PANW AUF) probe.
 */
#include "filter_probe_prisma.h"
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
	g_checks++; \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

#define CHECK_EQ(a, b) do { \
	long long _va = (long long)(a); \
	long long _vb = (long long)(b); \
	g_checks++; \
	if (_va != _vb) { \
		fprintf(stderr, "FAIL [%s:%d]: %s (%lld) != %s (%lld)\n", \
		        __FILE__, __LINE__, #a, _va, #b, _vb); \
		g_failed++; \
	} \
} while (0)

#define CHECK_STR(a, b) do { \
	g_checks++; \
	if (strcmp((a), (b)) != 0) { \
		fprintf(stderr, "FAIL [%s:%d]: \"%s\" != \"%s\"\n", __FILE__, __LINE__, (a), (b)); \
		g_failed++; \
	} \
} while (0)

static void test_auf_parse_blocked(void) {
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *adult =
		"{\"success\":true,\"response_ts\":1766260000000,"
		"\"data\":[{\"url\":\"https://porn.com\",\"pan_db_categories\":[11,102],"
		"\"risk_level\":\"low\",\"cloud_flag\":1}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(adult, strlen(adult), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Adult");

	memset(&r, 0, sizeof(r));
	const char *malware =
		"{\"success\":true,\"data\":[{\"url\":\"https://evil.example\","
		"\"pan_db_categories\":[5,56,70,100],\"risk_level\":\"high\"}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(malware, strlen(malware), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Malware");

	memset(&r, 0, sizeof(r));
	const char *proxy =
		"{\"success\":true,\"data\":[{\"url\":\"https://vpn.example\","
		"\"pan_db_categories\":[58,101]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(proxy, strlen(proxy), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Proxy Avoidance and Anonymizers");
}

static void test_auf_parse_allowed_and_unknown(void) {
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *edu =
		"{\"success\":true,\"data\":[{\"url\":\"https://example.edu\","
		"\"pan_db_categories\":[102,70,40]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(edu, strlen(edu), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Educational Institutions");

	memset(&r, 0, sizeof(r));
	const char *meta_only =
		"{\"success\":true,\"data\":[{\"url\":\"https://new.example\","
		"\"pan_db_categories\":[70,102]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(meta_only, strlen(meta_only), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Uncategorized");

	memset(&r, 0, sizeof(r));
	const char *unk =
		"{\"success\":true,\"data\":[{\"url\":\"https://unk.example\","
		"\"pan_db_categories\":[255]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(unk, strlen(unk), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Uncategorized");
}

static void test_auf_and_webroot_errors(void) {
	holt_filter_result r;
	const char *auf_fail = "{\"success\":false,\"data\":[{\"pan_db_categories\":[5]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(auf_fail, strlen(auf_fail), &r), -1);

	/* Actual live error from classifier.talon-sec.com/getinfo?url=https://porn.com */
	const char *webroot_401 =
		"{\"query\":\"url:getinfo\",\"value\":\"https://porn.com\",\"status\":401,"
		"\"status_description\":\"Unauthorized\",\"error_code\":1042,"
		"\"error_code_description\":\"InactiveUserCredentials\"}";
	CHECK_EQ(holt_fp_prisma_parse_response(webroot_401, strlen(webroot_401), &r), -1);

	memset(&r, 0, sizeof(r));
	const char *webroot_ok =
		"{\"status\":200,\"results\":[{\"queries\":{\"getinfo\":"
		"{\"cats\":[{\"catid\":11,\"conf\":95}]}}}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(webroot_ok, strlen(webroot_ok), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Webroot 11");

	CHECK_EQ(holt_fp_prisma_parse_response("", 0, &r), -1);
	CHECK_EQ(holt_fp_prisma_parse_response("{}", 2, &r), -1);
	CHECK_EQ(holt_fp_prisma_parse_response(NULL, 5, &r), -1);
}

static void test_jwt_mint_and_env(void) {
	char jwt[512];
	CHECK_EQ(holt_fp_prisma_mint_auf_jwt("test-auf-hmac-key", 1766260000, jwt, sizeof(jwt)), 0);

	/* Verify structure: 3 base64url segments separated by dots */
	char *dot1 = strchr(jwt, '.');
	CHECK(dot1 != NULL, "jwt has first dot");
	char *dot2 = dot1 ? strchr(dot1 + 1, '.') : NULL;
	CHECK(dot2 != NULL, "jwt has second dot");
	CHECK(dot2 && strchr(dot2 + 1, '.') == NULL, "jwt has exactly 2 dots");

	/* Decode payload and confirm iss/aud/iat/exp claims */
	if (dot1 && dot2) {
		uint8_t dec[256];
		int dlen = holt_b64url_decode(dot1 + 1, (size_t)(dot2 - (dot1 + 1)),
		                              dec, sizeof(dec) - 1u);
		CHECK(dlen > 0, "payload decodes");
		if (dlen > 0) {
			dec[dlen] = '\0';
			CHECK(strstr((const char *)dec, "\"iss\":\"pab-extension\"") != NULL, "iss claim");
			CHECK(strstr((const char *)dec, "\"aud\":\"pab-cdn\"") != NULL, "aud claim");
			CHECK(strstr((const char *)dec, "\"iat\":1766260000") != NULL, "iat claim");
			CHECK(strstr((const char *)dec, "\"exp\":1766605600") != NULL, "exp claim");
		}
	}

	/* Verify env gating */
	unsetenv("HOLT_PRISMA_AUF_JWT");
	unsetenv("HOLT_PRISMA_AUF_KEY");
	CHECK_EQ(holt_fp_prisma_is_configured(), 0);
	setenv("HOLT_PRISMA_AUF_KEY", "test-key", 1);
	CHECK_EQ(holt_fp_prisma_is_configured(), 1);
	unsetenv("HOLT_PRISMA_AUF_KEY");
	setenv("HOLT_PRISMA_AUF_JWT", "a.b.c", 1);
	CHECK_EQ(holt_fp_prisma_is_configured(), 1);
	unsetenv("HOLT_PRISMA_AUF_JWT");
}

static void test_pandb_canonical_taxonomy(void) {
	/* All 90 canonical PANW Advanced URL Filtering names (PAN-OS 10.2/11.x docs, 2026-12-18). */
	static const char *const k_canonical[90] = {
		"Abortion",
		"Abused Drugs",
		"Adult",
		"Alcohol and Tobacco",
		"AI Code Assistant",
		"AI Conversational Assistant",
		"AI Data and Workflow Optimizer",
		"AI Meeting Assistant",
		"AI Media Service",
		"AI Platform Service",
		"AI Website Generator",
		"AI Writing Assistant",
		"Auctions",
		"Browser Runtime Attack",
		"Business and Economy",
		"Command and Control",
		"Compromised Website",
		"Computer and Internet Info",
		"Content Delivery Networks",
		"Copyright Infringement",
		"Cryptocurrency",
		"Dating",
		"Dynamic DNS",
		"Educational Institutions",
		"Encrypted DNS",
		"Entertainment and Arts",
		"Extremism",
		"File Converter",
		"Financial Services",
		"Gambling",
		"Games",
		"Government",
		"Grayware",
		"Hacking",
		"Health and Medicine",
		"Home and Garden",
		"Hunting and Fishing",
		"Insufficient Content",
		"Internet Communications and Telephony",
		"Internet Portals",
		"Job Search",
		"Legal",
		"Malware",
		"Marijuana",
		"Military",
		"Motor Vehicles",
		"Music",
		"Newly Registered Domains",
		"News",
		"Not-Resolved",
		"Nudity",
		"Online Storage and Backup",
		"Parked",
		"Peer-to-peer",
		"Personal Sites and Blogs",
		"Philosophy and Political Advocacy",
		"Phishing",
		"Private IP Addresses",
		"Proxy Avoidance and Anonymizers",
		"Questionable",
		"Ransomware",
		"Real Estate",
		"Real-time Detection (Advanced URL Filtering only)",
		"Recreation and Hobbies",
		"Reference and Research",
		"Religion",
		"Remote Access",
		"Scanning Activity (Advanced URL Filtering only)",
		"Search Engines",
		"Sex Education",
		"Shareware and Freeware",
		"Shopping",
		"Social Networking",
		"Society",
		"Sports",
		"Stock Advice and Tools",
		"Streaming Media",
		"Swimsuits and Intimate Apparel",
		"Training and Tools",
		"Translation",
		"Travel",
		"Unknown",
		"Weapons",
		"Web Advertisements",
		"Web-based Email",
		"Web Hosting",
		"Artificial Intelligence",
		"High Risk",
		"Medium Risk",
		"Low Risk",
	};

	size_t count = 0;
	const holt_pandb_cat_info *tbl = holt_fp_prisma_pandb_table(&count);
	CHECK(tbl != NULL, "pandb table non-NULL");
	CHECK_EQ(count, 90);

	/* Every entry in holt's table must match a canonical PANW name exactly, with no duplicates. */
	for (size_t i = 0; i < count; i++) {
		int matched = 0;
		for (size_t j = 0; j < 90; j++) {
			if (strcmp(tbl[i].name, k_canonical[j]) == 0) {
				matched = 1;
				break;
			}
		}
		CHECK(matched == 1, tbl[i].name);

		for (size_t j = i + 1; j < count; j++) {
			CHECK(strcmp(tbl[i].name, tbl[j].name) != 0, "no duplicate canonical name");
			if (tbl[i].id != HOLT_PANDB_ID_NONE && tbl[j].id != HOLT_PANDB_ID_NONE) {
				CHECK(tbl[i].id != tbl[j].id, "no duplicate numeric id");
			}
		}
	}

	/* Every canonical PANW name must exist in holt's table. */
	for (size_t j = 0; j < 90; j++) {
		const holt_pandb_cat_info *e = holt_fp_prisma_pandb_lookup_by_name(k_canonical[j]);
		CHECK(e != NULL, k_canonical[j]);
		if (e) CHECK_STR(e->name, k_canonical[j]);
	}

	/* Key numeric ID checks. */
	CHECK_STR(holt_fp_prisma_pandb_cat_name(10), "Abused Drugs");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(11), "Adult");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(15), "Marijuana");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(37), "File Converter");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(91), "AI Code Assistant");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(92), "AI Conversational Assistant");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(93), "AI Writing Assistant");

	/* Canonical updated spellings present. */
	CHECK_STR(holt_fp_prisma_pandb_cat_name(95), "AI Data and Workflow Optimizer");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(74), "Newly Registered Domains");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(31), "Peer-to-peer");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(70), "Real-time Detection (Advanced URL Filtering only)");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(90), "Scanning Activity (Advanced URL Filtering only)");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(55), "Web-based Email");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(100), "High Risk");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(101), "Medium Risk");
	CHECK_STR(holt_fp_prisma_pandb_cat_name(102), "Low Risk");

	/* Old non-canonical spellings must be completely absent from the table. */
	static const char *const k_old_spellings[] = {
		"AI Data And Workflow Optimizer",
		"Newly Registered Domain",
		"Peer to Peer",
		"Real time Detection",
		"Scanning Activity",
		"Web based Email",
		"Risk level: High",
		"Risk level: Medium",
		"Risk level: Low",
	};
	for (size_t k = 0; k < sizeof(k_old_spellings) / sizeof(k_old_spellings[0]); k++) {
		int found_old = 0;
		for (size_t i = 0; i < count; i++) {
			if (strcmp(tbl[i].name, k_old_spellings[k]) == 0) {
				found_old = 1;
				break;
			}
		}
		CHECK(found_old == 0, k_old_spellings[k]);
	}

	/* Missing entries now resolve via name/slug lookup, and Browser Runtime Attack has live id 45. */
	const holt_pandb_cat_info *bra = holt_fp_prisma_pandb_lookup_by_name("Browser Runtime Attack");
	CHECK(bra != NULL, "Browser Runtime Attack resolves by name");
	CHECK(holt_fp_prisma_pandb_lookup(45) == bra, "id 45 resolves to Browser Runtime Attack");
	if (bra) {
		CHECK_EQ(bra->id, 45);
		CHECK_STR(bra->name, "Browser Runtime Attack");
		CHECK_EQ(bra->recommended_action, HOLT_PANDB_ACTION_ALERT);
		CHECK_EQ(holt_fp_prisma_pandb_entry_is_blockable(bra), 0);
	}
	const holt_pandb_cat_info *bra_slug = holt_fp_prisma_pandb_lookup_by_name("browser-runtime-attack");
	CHECK(bra_slug == bra, "browser-runtime-attack slug resolves");

	const holt_pandb_cat_info *nr = holt_fp_prisma_pandb_lookup_by_name("Not-Resolved");
	CHECK(nr != NULL, "Not-Resolved resolves by name");
	if (nr) {
		CHECK_STR(nr->name, "Not-Resolved");
		CHECK_EQ(nr->recommended_action, HOLT_PANDB_ACTION_BLOCK);
		CHECK((nr->flags & HOLT_PANDB_FLAG_UNKNOWN) != 0, "Not-Resolved flagged unknown");
	}
	const holt_pandb_cat_info *nr_slug = holt_fp_prisma_pandb_lookup_by_name("not-resolved");
	CHECK(nr_slug == nr, "not-resolved slug resolves");

	/* CSV internal-id aliases resolve to canonical entries. */
	const holt_pandb_cat_info *nrd = holt_fp_prisma_pandb_lookup_by_name("newlyregistereddomain");
	CHECK(nrd != NULL && strcmp(nrd->name, "Newly Registered Domains") == 0, "newlyregistereddomain alias");
	const holt_pandb_cat_info *rtd = holt_fp_prisma_pandb_lookup_by_name("realtimedetection");
	CHECK(rtd != NULL && strcmp(rtd->name, "Real-time Detection (Advanced URL Filtering only)") == 0,
	      "realtimedetection alias");
	const holt_pandb_cat_info *sca = holt_fp_prisma_pandb_lookup_by_name("scanningactivity");
	CHECK(sca != NULL && strcmp(sca->name, "Scanning Activity (Advanced URL Filtering only)") == 0,
	      "scanningactivity alias");

	/* Unknown numeric IDs return "Unknown", never NULL. */
	const char *u1 = holt_fp_prisma_pandb_cat_name(9999);
	const char *u2 = holt_fp_prisma_pandb_cat_name(-42);
	const char *u3 = holt_fp_prisma_pandb_cat_name(0);
	CHECK(u1 != NULL, "unknown id 9999 non-NULL");
	CHECK(u2 != NULL, "unknown id -42 non-NULL");
	CHECK(u3 != NULL, "unknown id 0 non-NULL");
	if (u1) CHECK_STR(u1, "Unknown");
	if (u2) CHECK_STR(u2, "Unknown");
	if (u3) CHECK_STR(u3, "Unknown");

	/* Dynamic risk categories are flagged DYNAMIC_RISK and not blockable. */
	for (int rid = 100; rid <= 102; rid++) {
		const holt_pandb_cat_info *re = holt_fp_prisma_pandb_lookup(rid);
		CHECK(re != NULL, "risk entry exists");
		if (re) {
			CHECK((re->flags & HOLT_PANDB_FLAG_DYNAMIC_RISK) != 0, "risk flagged dynamic");
			CHECK_EQ(holt_fp_prisma_pandb_entry_is_blockable(re), 0);
		}
	}

	/* Deprecated Artificial Intelligence parent is not a blockable leaf; AI leaves are matched. */
	const holt_pandb_cat_info *ai_parent = holt_fp_prisma_pandb_lookup(8);
	CHECK(ai_parent != NULL, "AI parent exists");
	if (ai_parent) {
		CHECK((ai_parent->flags & HOLT_PANDB_FLAG_DEPRECATED_PARENT) != 0, "AI parent flagged deprecated");
		CHECK_EQ(holt_fp_prisma_pandb_entry_is_blockable(ai_parent), 0);
	}
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(8), 0);
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(91), 1); /* AI Code Assistant: Block */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(92), 1); /* AI Conversational Assistant: Block */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(93), 1); /* AI Writing Assistant: Block */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(98), 0); /* AI Website Generator: Alert */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(99), 0); /* AI Media Service: Alert */

	/* Recommended action Block vs Alert drives blockability. */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(2), 1);  /* Dynamic DNS: Block */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(10), 1); /* Abused Drugs: Block */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(11), 1); /* Adult: Block */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(89), 1); /* Encrypted DNS: Block */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(90), 1); /* Scanning Activity: Block */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(15), 0); /* Marijuana: Alert */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(34), 0); /* Games: Alert */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(37), 0); /* File Converter: Alert */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(40), 0); /* Educational Institutions: Alert */
	CHECK_EQ(holt_fp_prisma_pandb_is_blockable(76), 0); /* Alcohol and Tobacco: Alert */

	/* AUF JSON parsing honours AI parent deprecation and Block vs Alert verdicts. */
	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	const char *ai_with_leaf =
		"{\"success\":true,\"data\":[{\"url\":\"https://chat.example\","
		"\"pan_db_categories\":[8,92,102]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(ai_with_leaf, strlen(ai_with_leaf), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "AI Conversational Assistant");

	memset(&r, 0, sizeof(r));
	const char *ai_parent_only =
		"{\"success\":true,\"data\":[{\"url\":\"https://ai.example\","
		"\"pan_db_categories\":[8,102]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(ai_parent_only, strlen(ai_parent_only), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Artificial Intelligence");

	memset(&r, 0, sizeof(r));
	const char *alert_cat =
		"{\"success\":true,\"data\":[{\"url\":\"https://games.example\","
		"\"pan_db_categories\":[34,102]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(alert_cat, strlen(alert_cat), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Games");

	memset(&r, 0, sizeof(r));
	const char *bra_json =
		"{\"success\":true,\"data\":[{\"url\":\"https://runtime.example\","
		"\"pan_db_categories\":[\"Browser Runtime Attack\",100]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(bra_json, strlen(bra_json), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Browser Runtime Attack");

	memset(&r, 0, sizeof(r));
	const char *nr_json =
		"{\"success\":true,\"data\":[{\"url\":\"https://offline.example\","
		"\"pan_db_categories\":[\"Not-Resolved\"]}]}";
	CHECK_EQ(holt_fp_prisma_parse_response(nr_json, strlen(nr_json), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Uncategorized");
}

int main(void) {
	test_auf_parse_blocked();
	test_auf_parse_allowed_and_unknown();
	test_auf_and_webroot_errors();
	test_jwt_mint_and_env();
	test_pandb_canonical_taxonomy();

	if (g_failed != 0) {
		fprintf(stderr, "%d of %d PRISMA CHECKS FAILED\n", g_failed, g_checks);
		return 1;
	}
	printf("ALL %d PRISMA CHECKS PASSED\n", g_checks);
	return 0;
}
