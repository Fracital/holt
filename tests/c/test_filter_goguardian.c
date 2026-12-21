/*
 * tests/c/test_filter_goguardian.c - Unit tests for GoGuardian 93-entry
 * category vocabulary, Panther fullurl/categories parser, snat/ext/policy
 * dead-district detection and blacklist-driven verdicts, absence of
 * fake-evidence keyword fallback, and second-tenant registry entries.
 */
#include "filter_probe_goguardian.h"
#include "filter_probe_secondtenant.h"
#include "holt/filter_check.h"
#include "holt/filter_probe_parsers.h"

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

static void init_res(holt_filter_result *r) {
	memset(r, 0, sizeof(*r));
	r->verdict = HOLT_VERDICT_UNKNOWN;
}

static void test_vocabulary_94_entries(void) {
	size_t n = holt_fp_goguardian_cat_count();
	CHECK_EQ(n, 94u, "GoGuardian vocabulary must have 94 entries (93 base + id 107)");

	/* Every entry in the table must round-trip by ID and be strictly sorted. */
	int prev_id = -1;
	for (size_t i = 0; i < n; i++) {
		int id = -1;
		const char *name = NULL;
		int blocked = -1;
		CHECK_EQ(holt_fp_goguardian_cat_at(i, &id, &name, &blocked), 0, "cat_at in bounds");
		CHECK(id > prev_id, "vocabulary IDs strictly ascending");
		prev_id = id;
		CHECK(name != NULL && name[0] != '\0', "vocabulary entry name non-empty");
		CHECK(blocked == 0 || blocked == 1, "vocabulary blocked flag is boolean");
		CHECK_STR(holt_fp_goguardian_cat_name(id), name, "cat_name round-trip");
		CHECK_EQ(holt_fp_goguardian_cat_default_blocked(id), blocked, "cat_default_blocked round-trip");
	}
	CHECK_EQ(holt_fp_goguardian_cat_at(n, NULL, NULL, NULL), -1, "cat_at out of bounds");

	/* Spot-check required IDs and exact names. */
	CHECK_STR(holt_fp_goguardian_cat_name(2), "Pornography", "id 2 is Pornography");
	CHECK_STR(holt_fp_goguardian_cat_name(3), "Online Games", "id 3 is Online Games");
	CHECK_STR(holt_fp_goguardian_cat_name(22), "Proxy", "id 22 is Proxy");
	CHECK_STR(holt_fp_goguardian_cat_name(26), "Search Engines & Tools",
	          "id 26 is Search Engines & Tools");
	CHECK_STR(holt_fp_goguardian_cat_name(81), "Educational Resources",
	          "id 81 is Educational Resources");
	CHECK_STR(holt_fp_goguardian_cat_name(101), "Online Casinos", "id 101 is Online Casinos");
	CHECK_STR(holt_fp_goguardian_cat_name(107), "Generative Media (Image, Video, Audio & Art)",
	          "id 107 is Generative Media subcategory of 91");
	CHECK_EQ(holt_fp_goguardian_cat_default_blocked(107), 1, "id 107 is default-blocked");
	CHECK_STR(holt_fp_goguardian_cat_name(130), "Uncategorized", "id 130 is Uncategorized");

	/* Unknown IDs must return "Unknown", never NULL or crash. */
	CHECK_STR(holt_fp_goguardian_cat_name(-1), "Unknown", "id -1 is Unknown");
	CHECK_STR(holt_fp_goguardian_cat_name(1), "Unknown", "id 1 gap is Unknown");
	CHECK_STR(holt_fp_goguardian_cat_name(999), "Unknown", "id 999 is Unknown");
	CHECK_STR(holt_fp_goguardian_cat_name(123456), "Unknown", "large unknown id is Unknown");
	CHECK_EQ(holt_fp_goguardian_cat_default_blocked(999), 0, "unknown id not default-blocked");
}

static void test_panther_parsing_and_dead_district(void) {
	int ids[HOLT_GG_MAX_PARSED_CATS];
	size_t count = 0;

	/* Live Panther shape: {"categories":[{"url":"vpn.com","cats":[22]}]} */
	static const char live_proxy[] = "{\"categories\":[{\"url\":\"vpn.com\",\"cats\":[22]}]}";
	CHECK_EQ(holt_fp_goguardian_parse_panther_ids(live_proxy, sizeof(live_proxy) - 1u, ids,
	                                              HOLT_GG_MAX_PARSED_CATS, &count),
	         0, "parse live proxy cats");
	CHECK_EQ(count, 1u, "live proxy cat count");
	CHECK_EQ(ids[0], 22, "live proxy cat id 22");

	/* Multi-category live shape */
	static const char live_multi[] =
	    "{\"categories\":[{\"url\":\"test.example\",\"cats\":[81,22,2]}]}";
	CHECK_EQ(holt_fp_goguardian_parse_panther_ids(live_multi, sizeof(live_multi) - 1u, ids,
	                                              HOLT_GG_MAX_PARSED_CATS, &count),
	         0, "parse multi cats");
	CHECK_EQ(count, 3u, "multi cat count");
	CHECK_EQ(ids[0], 81, "multi cat[0] == 81");
	CHECK_EQ(ids[1], 22, "multi cat[1] == 22");
	CHECK_EQ(ids[2], 2, "multi cat[2] == 2");

	/* Dead district returns {"categories":[]} -> MUST produce ERROR, NEVER ALLOW. */
	static const char dead_empty[] = "{\"categories\":[]}";
	holt_filter_result r;
	init_res(&r);
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_goguardian_eval_panther(dead_empty, sizeof(dead_empty) - 1u, NULL, &r), -1,
	         "dead district empty categories must fail");
	CHECK(r.verdict == HOLT_VERDICT_ERROR || r.verdict == HOLT_VERDICT_UNKNOWN,
	      "dead district empty categories verdict must be ERROR or UNKNOWN");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "dead district empty categories must NEVER ALLOW");

	/* Bogus empty-url Panther response: {"categories":[{"url":"","cats":[75,83]}]} -> ERROR */
	static const char empty_url_resp[] = "{\"categories\":[{\"url\":\"\",\"cats\":[75,83]}]}";
	CHECK_EQ(holt_fp_goguardian_parse_panther_ids(empty_url_resp, sizeof(empty_url_resp) - 1u, ids,
	                                              HOLT_GG_MAX_PARSED_CATS, &count),
	         -1, "empty url field in Panther object must be rejected");
	init_res(&r);
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_goguardian_eval_panther(empty_url_resp, sizeof(empty_url_resp) - 1u, NULL, &r),
	         -1, "eval empty url field must fail");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "eval empty url field sets ERROR");

	/* Multi-category AI generative media response: midjourney.com -> [91, 107] */
	static const char mj_resp[] =
	    "{\"categories\":[{\"url\":\"midjourney.com\",\"cats\":[91,107]}]}";
	CHECK_EQ(holt_fp_goguardian_parse_panther_ids(mj_resp, sizeof(mj_resp) - 1u, ids,
	                                              HOLT_GG_MAX_PARSED_CATS, &count),
	         0, "parse midjourney [91,107]");
	CHECK_EQ(count, 2u, "midjourney cat count");
	CHECK_EQ(ids[0], 91, "midjourney cat[0] == 91");
	CHECK_EQ(ids[1], 107, "midjourney cat[1] == 107");
	init_res(&r);
	CHECK_EQ(holt_fp_goguardian_eval_panther(mj_resp, sizeof(mj_resp) - 1u, NULL, &r), 0,
	         "eval midjourney rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "midjourney [91,107] resolves to BLOCK");
	CHECK_STR(r.category, "Artificial Intelligence Tools", "midjourney cat name");

	/* Entry with empty inner cats array: {"categories":[{"url":"x","cats":[]}]} -> ERROR */
	static const char inner_empty[] = "{\"categories\":[{\"url\":\"x\",\"cats\":[]}]}";
	init_res(&r);
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_goguardian_eval_panther(inner_empty, sizeof(inner_empty) - 1u, NULL, &r), -1,
	         "empty inner cats array must fail");
	CHECK(r.verdict != HOLT_VERDICT_ALLOW, "empty inner cats must NEVER ALLOW");

	/* Public holt_fp_goguardian_parse_categories also handles the live Panther
	 * object-array shape (not just legacy string arrays) and rejects empty lists. */
	init_res(&r);
	CHECK_EQ(holt_fp_goguardian_parse_categories(live_proxy, sizeof(live_proxy) - 1u, &r), 0,
	         "parse_categories live object-array proxy rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "parse_categories live object-array proxy verdict");
	CHECK_STR(r.category, "Proxy", "parse_categories live object-array proxy category");

	static const char live_edu[] = "{\"categories\":[{\"url\":\"example.com\",\"cats\":[81]}]}";
	init_res(&r);
	CHECK_EQ(holt_fp_goguardian_parse_categories(live_edu, sizeof(live_edu) - 1u, &r), 0,
	         "parse_categories live object-array edu rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "parse_categories live object-array edu verdict");
	CHECK_STR(r.category, "Educational Resources", "parse_categories live object-array edu cat");

	init_res(&r);
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_goguardian_parse_categories(dead_empty, sizeof(dead_empty) - 1u, &r), -1,
	         "parse_categories empty must fail");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "parse_categories empty sets ERROR");
}

static void test_policy_and_blacklist_verdicts(void) {
	/* Texarkana dead policy: policyVersion -1 and all filter lists empty. */
	static const char dead_pol_json[] =
	    "{\"policy\":{\"siteCategoryFilters\":[],\"siteFilters\":[],\"appFilters\":[]},"
	    "\"policyVersion\":-1}";
	holt_gg_policy dead_pol;
	CHECK_EQ(holt_fp_goguardian_parse_policy(dead_pol_json, sizeof(dead_pol_json) - 1u, &dead_pol),
	         0, "parse dead policy");
	CHECK_EQ(dead_pol.is_dead, 1, "Texarkana policy detected as dead");
	CHECK_EQ(dead_pol.policy_version, -1, "dead policy version is -1");

	/* Evaluating Panther under a dead policy must fail with ERROR, never ALLOW. */
	static const char edu_resp[] = "{\"categories\":[{\"url\":\"example.com\",\"cats\":[81]}]}";
	holt_filter_result r;
	init_res(&r);
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_goguardian_eval_panther(edu_resp, sizeof(edu_resp) - 1u, &dead_pol, &r), -1,
	         "eval under dead policy must fail");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "eval under dead policy sets ERROR");

	/* Live district policy with custom blacklist categoryId 81 (normally allowed in vocab)
	 * and categoryId 22 (Proxy). */
	static const char live_pol_json[] =
	    "{\"policy\":{\"siteCategoryFilters\":["
	    "{\"id\":0,\"categoryId\":22,\"policyId\":0,\"filterType\":\"blacklist\",\"priority\":1},"
	    "{\"id\":1,\"categoryId\":81,\"policyId\":0,\"filterType\":\"blacklist\",\"priority\":1},"
	    "{\"id\":2,\"categoryId\":26,\"policyId\":0,\"filterType\":\"whitelist\",\"priority\":1}"
	    "],\"siteFilters\":[],\"appFilters\":[]},\"policyVersion\":0}";
	holt_gg_policy live_pol;
	CHECK_EQ(holt_fp_goguardian_parse_policy(live_pol_json, sizeof(live_pol_json) - 1u, &live_pol),
	         0, "parse live policy");
	CHECK_EQ(live_pol.is_dead, 0, "live policy is not dead");
	CHECK_EQ(live_pol.blacklist_count, 2u, "live policy extracted 2 blacklist IDs");

	/* Category 81 is allowed in vocab, but blacklisted by live_pol -> BLOCK. */
	init_res(&r);
	CHECK_EQ(holt_fp_goguardian_eval_panther(edu_resp, sizeof(edu_resp) - 1u, &live_pol, &r), 0,
	         "eval blacklisted id 81 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "district blacklist id 81 resolves to BLOCK");
	CHECK_STR(r.category, "Educational Resources", "district blacklist id 81 category name");

	/* Category 81 without live_pol (not in blacklist and not in vocab blocked set) -> ALLOW. */
	init_res(&r);
	CHECK_EQ(holt_fp_goguardian_eval_panther(edu_resp, sizeof(edu_resp) - 1u, NULL, &r), 0,
	         "eval non-blocked id 81 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "non-blocked id 81 resolves to ALLOW");
	CHECK_STR(r.category, "Educational Resources", "non-blocked id 81 category name");

	/* Category 26 (Search Engines & Tools) is not in blacklist and not in blocked set -> ALLOW. */
	static const char yt_resp[] = "{\"categories\":[{\"url\":\"youtube.com\",\"cats\":[26]}]}";
	init_res(&r);
	CHECK_EQ(holt_fp_goguardian_eval_panther(yt_resp, sizeof(yt_resp) - 1u, &live_pol, &r), 0,
	         "eval non-blocked id 26 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "non-blocked id 26 resolves to ALLOW");
	CHECK_STR(r.category, "Search Engines & Tools", "non-blocked id 26 category name");

	/* Category 22 (Proxy) -> BLOCK. */
	static const char vpn_resp[] = "{\"categories\":[{\"url\":\"vpn.com\",\"cats\":[22]}]}";
	init_res(&r);
	CHECK_EQ(holt_fp_goguardian_eval_panther(vpn_resp, sizeof(vpn_resp) - 1u, &live_pol, &r), 0,
	         "eval proxy id 22 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "proxy id 22 resolves to BLOCK");
	CHECK_STR(r.category, "Proxy", "proxy id 22 category name");

	/* Category 2 (Pornography) blocked via vocabulary fallback even when policy only lists 22. */
	static const char abq_pol_json[] =
	    "{\"policy\":{\"siteCategoryFilters\":["
	    "{\"id\":0,\"categoryId\":22,\"policyId\":0,\"filterType\":\"blacklist\",\"priority\":1}"
	    "],\"siteFilters\":[],\"appFilters\":[]},\"policyVersion\":0}";
	holt_gg_policy abq_pol;
	CHECK_EQ(holt_fp_goguardian_parse_policy(abq_pol_json, sizeof(abq_pol_json) - 1u, &abq_pol),
	         0, "parse Albuquerque-like policy");
	static const char porn_resp[] = "{\"categories\":[{\"url\":\"porn.com\",\"cats\":[2]}]}";
	init_res(&r);
	CHECK_EQ(holt_fp_goguardian_eval_panther(porn_resp, sizeof(porn_resp) - 1u, &abq_pol, &r), 0,
	         "eval porn id 2 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "porn id 2 resolves to BLOCK via vocab");
	CHECK_STR(r.category, "Pornography", "porn id 2 category name");
}

static void test_no_fake_evidence_on_probe_failure(holt_filter_engine *eng) {
#ifdef HOLT_HAVE_CURL
	/* Point GoGuardian at an invalid token so the probe fails cleanly.
	 * Previously, a failed Panther check fell back to gg_adult_term_hit() and
	 * synthesized BLOCK "Pornography" for porn.com or ALLOW "Clean (Smart Filter)".
	 * Now it MUST return HOLT_VERDICT_ERROR without fabricating a category. */
	const char *saved_tok = getenv("HOLT_GOGUARDIAN_TOKEN");
	char saved_copy[256] = { 0 };
	int had_tok = (saved_tok != NULL);
	if (had_tok) snprintf(saved_copy, sizeof(saved_copy), "%s", saved_tok);

	/* Invalid token contains whitespace, failing token validation locally without network. */
	setenv("HOLT_GOGUARDIAN_TOKEN", "invalid token with space", 1);

	holt_filter_req req;
	memset(&req, 0, sizeof(req));
	req.url = "https://porn.com/";
	req.vendor_slug = "goguardian";
	req.nocache = 1;

	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	holt_filter_set_crosscheck(eng, 0);
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0, "goguardian failed probe check rc");
	holt_filter_set_crosscheck(eng, 1);
	CHECK_EQ(rep.result_count, 1u, "goguardian failed probe result count");
	if (rep.result_count == 1u) {
		CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ERROR,
		         "failed goguardian probe on porn.com must return ERROR, not fake BLOCK");
		CHECK(strcmp(rep.results[0].category, "Pornography") != 0,
		      "failed goguardian probe must NOT fabricate Pornography category");
		CHECK(strstr(rep.results[0].category, "Probe error:") != NULL,
		      "failed goguardian probe category reports probe error");
	}

	if (had_tok) {
		setenv("HOLT_GOGUARDIAN_TOKEN", saved_copy, 1);
	} else {
		unsetenv("HOLT_GOGUARDIAN_TOKEN");
	}
#else
	(void)eng;
#endif
}

static void test_secondtenant_registry(void) {
#ifdef HOLT_HAVE_CURL
	static const char *const gg_slugs[] = {
		"goguardian_b", "goguardian_c", "goguardian_d", "goguardian_e", "goguardian_f",
	};
	for (size_t i = 0; i < sizeof(gg_slugs) / sizeof(gg_slugs[0]); i++) {
		const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(gg_slugs[i]);
		CHECK(e != NULL, "goguardian secondary slug registered in secondtenant registry");
		if (e) {
			CHECK_STR(e->slug, gg_slugs[i], "goguardian secondary slug match");
			CHECK_STR(e->primary_slug, "goguardian", "goguardian secondary primary_slug");
			CHECK(e->ops.check != NULL, "goguardian secondary check callback non-NULL");
		}
	}

	CHECK_STR(HOLT_GG_DEFAULT_ORGRAND, "fghjloeiiigikmpggkchkjjpobejinko",
	          "default orgRand is Albuquerque");
	CHECK_STR(HOLT_GG_ORGRAND_BOERNE, "lebhpmlligofigppnjkflmkagdgagcaj",
	          "Boerne ISD orgRand constant");
	CHECK_STR(HOLT_GG_ORGRAND_MILWAUKEE, "dmhpekdihnngbkinliefnclgmgkpjeoo",
	          "Milwaukee PS orgRand constant");
	CHECK_STR(HOLT_GG_ORGRAND_EXPLORE, "jjfeehgdeghiknkilcildnjofkcndjcm",
	          "Explore Academy orgRand constant");
	CHECK_STR(HOLT_GG_ORGRAND_HOOVER, "hpgndaipaddppljndnfgikkonikhiljm",
	          "Hoover City orgRand constant");

	const holt_fp_secondtenant_entry *by_primary =
	    holt_fp_secondtenant_find_for_primary("goguardian");
	CHECK(by_primary != NULL && strcmp(by_primary->slug, "goguardian_b") == 0,
	      "goguardian primary lookup resolves goguardian_b");
#endif
}

int main(void) {
	test_vocabulary_94_entries();
	test_panther_parsing_and_dead_district();
	test_policy_and_blacklist_verdicts();

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "holt_filter_engine_new");
	if (eng) {
		int reg = holt_filter_install_live_probes(eng);
		CHECK(reg > 0, "holt_filter_install_live_probes");
		test_no_fake_evidence_on_probe_failure(eng);
		test_secondtenant_registry();
		holt_filter_engine_free(eng);
	}

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d GOGUARDIAN checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d GOGUARDIAN CHECKS PASSED\n", g_checks);
	return 0;
}
