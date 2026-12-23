/*
 * tests/c/test_filter_wot.c - Unit tests for WOT (Web of Trust) probe.
 */
#include "test.h"
#include "filter_probe_wot.h"
#include "holt/filter_check.h"
#include <string.h>

static void test_wot_encode_and_parse(void) {
	char iged[1024];
	CHECK_EQ(holt_fp_wot_encode_iged("porn.com", iged, sizeof(iged)), 0);
	CHECK(strlen(iged) > 16, "iged encoded");

	holt_filter_result r;

	const char *porn = "{\"porn.com\":{\"categories\":[{\"id\":401,\"confidence\":30,\"name\":\"adult content\"}],\"safety\":\"SUSPICIOUS\",\"childSafety\":\"NOT_SAFE\",\"confidence\":24}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("porn.com", porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Adult Content");

	/* A low-confidence crowd rating (id=101 confidence=14) with safety=SUSPICIOUS is
	 * noise, not a signal: it must neither block nor warn, and the category name of
	 * that rating must not reach the label either. "malware or viruses" reads as a
	 * risk keyword to the fleet's keyword scan, and "SUSPICIOUS" reads as one too, so
	 * either of them made example.com classify yellow while nothing blocked it. */
	const char *ex = "{\"example.com\":{\"categories\":[{\"id\":101,\"confidence\":14,\"name\":\"malware or viruses\"}],\"safety\":\"SUSPICIOUS\",\"childSafety\":\"SAFE\",\"confidence\":18}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("example.com", ex, strlen(ex), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Low-confidence rating");

	/* The live example.com rating: overall confidence 21, four categories at 5 to 14
	 * confidence. Same shape, same answer. */
	const char *ex_live = "{\"example.com\":{\"categories\":[{\"id\":101,\"confidence\":14,\"group\":0,\"inherited\":0,\"name\":\"malware or viruses\"},{\"id\":202,\"confidence\":11,\"group\":2,\"inherited\":0,\"name\":\"privacy risks\"},{\"id\":203,\"confidence\":11,\"group\":2,\"inherited\":0,\"name\":\"suspicious\"},{\"id\":205,\"confidence\":5,\"group\":2,\"inherited\":0,\"name\":\"spam\"}],\"blackList\":[],\"safety\":\"SUSPICIOUS\",\"scoringFactors\":{\"BY_USER_REVIEWS\":{\"scorings\":[{\"type\":\"SCORE\",\"name\":\"SAFETY\"}]}},\"rating\":34,\"childSafety\":\"SAFE\",\"confidence\":21,\"index\":0}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("example.com", ex_live, strlen(ex_live), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Low-confidence rating");

	/* A SUSPICIOUS rating with real confidence still warns, and keeps the category
	 * that decided it. */
	const char *susp = "{\"susp.test\":{\"categories\":[{\"id\":203,\"confidence\":40,\"name\":\"suspicious\"}],\"safety\":\"SUSPICIOUS\",\"childSafety\":\"SAFE\",\"confidence\":45}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("susp.test", susp, strlen(susp), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_WARN);
	CHECK_STR(r.category, "Suspicious");

	/* A low-confidence rating next to a confident one: only the confident category is
	 * named, so the label carries the category that actually decided the verdict. */
	const char *mixed = "{\"mix.test\":{\"categories\":[{\"id\":101,\"confidence\":14,\"name\":\"spam\"},{\"id\":401,\"confidence\":30,\"name\":\"adult content\"}],\"safety\":\"SAFE\",\"childSafety\":\"SAFE\",\"confidence\":30}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("mix.test", mixed, strlen(mixed), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Adult Content");

	/* Unrated domain (rating=0, confidence=0, categories=[]) -> UNKNOWN */
	const char *unrated = "{\"malware.wicar.org\":{\"rating\":0,\"confidence\":0,\"categories\":[],\"safety\":\"UNKNOWN\",\"childSafety\":\"UNKNOWN\",\"blackList\":[]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("malware.wicar.org", unrated, strlen(unrated), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Unrated");

	/* Non-empty blackList (string or object entry) -> BLOCK */
	const char *bl_str = "{\"evil.test\":{\"rating\":0,\"confidence\":0,\"categories\":[],\"safety\":\"UNKNOWN\",\"childSafety\":\"UNKNOWN\",\"blackList\":[\"malware\"]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("evil.test", bl_str, strlen(bl_str), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Blacklisted");

	const char *bl_obj = "{\"phish.test\":{\"categories\":[],\"safety\":\"SAFE\",\"childSafety\":\"SAFE\",\"blackList\":[{\"type\":\"phishing\"}]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("phish.test", bl_obj, strlen(bl_obj), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Blacklisted");

	/* Empty blackList with SAFE rating -> ALLOW */
	const char *bl_empty = "{\"clean.test\":{\"rating\":80,\"confidence\":40,\"categories\":[],\"safety\":\"SAFE\",\"childSafety\":\"SAFE\",\"blackList\":[]}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("clean.test", bl_empty, strlen(bl_empty), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);

	/* UNSAFE / RISKY safety tokens must BLOCK even with empty categories. */
	const char *risky = "{\"bad.test\":{\"categories\":[],\"safety\":\"RISKY\",\"childSafety\":\"UNKNOWN\",\"confidence\":35}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("bad.test", risky, strlen(risky), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Risky");

	const char *unsafe = "{\"unsafe.test\":{\"categories\":[],\"safety\":\"UNSAFE\",\"childSafety\":\"UNKNOWN\",\"confidence\":35}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("unsafe.test", unsafe, strlen(unsafe), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Unsafe");

	const char *safe = "{\"reddit.com\":{\"categories\":[{\"id\":501,\"confidence\":99,\"name\":\"good site\"}],\"safety\":\"SAFE\",\"childSafety\":\"SAFE\",\"confidence\":7}}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("reddit.com", safe, strlen(safe), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Good Site");

	const char *empty = "{}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("notonanylist-9f3a2b.test", empty, strlen(empty), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_UNKNOWN);
	CHECK_STR(r.category, "Unknown rating");

	const char *bad = "{\"unexpected\":true}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_wot_parse_response("x.com", bad, strlen(bad), &r), -1);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR);
}

static void test_wot_register(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_wot_register(eng), 0);
	CHECK(holt_filter_find_vendor("wot") != NULL, "wot in catalog");
	holt_filter_engine_free(eng);
}

int main(void) {
	RUN_CASE(test_wot_encode_and_parse);
	RUN_CASE(test_wot_register);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
