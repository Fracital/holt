/*
 * tests/c/test_filter_senso.c - Unit tests for the Senso Cloud category probe.
 *
 * The category id space is numeric, so two things need guarding: a category
 * id that has no name must not ship as a raw number, and a content category
 * such as Entertainment must not be treated as a risk.
 */
#include "test.h"
#include "holt/filter_check.h"
#include "holt/filter_probe_parsers.h"

#include <string.h>

static void test_senso_harmful_category_blocks(void) {
	holt_filter_result r;

	/* 10009 is Porn: the canary category, it must block. */
	const char *porn = "[10009]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(porn, strlen(porn), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Porn");

	/* 10005 is Gambling. */
	const char *gambling = "[10005]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(gambling, strlen(gambling), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(r.category, "Gambling");
}

static void test_senso_content_category_does_not_block(void) {
	holt_filter_result r;

	/*
	 * 10127 is Entertainment. bbc.com and cnn.com come back as
	 * [10127,10308] and youtube.com as [10127]. Treating a description of the
	 * content as a risk blocked three mainstream hosts at fleet level.
	 */
	const char *entertainment = "[10127]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(entertainment, strlen(entertainment), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Entertainment");

	/* 10126 is Music, spotify.com comes back as [10126]. */
	const char *music = "[10126]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(music, strlen(music), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Music");

	/* 10266 is Online Games, roblox.com comes back as [10086,10266]. */
	const char *games = "[10266]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(games, strlen(games), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Online Games");

	/* 10497 is Artificial Intelligence, openai.com comes back as [10086,10497]. */
	const char *ai = "[10497]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(ai, strlen(ai), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Artificial Intelligence");
}

static void test_senso_named_categories(void) {
	holt_filter_result r;

	/* 10087 is Forums, reddit.com comes back as [10087]. */
	const char *forums = "[10087]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(forums, strlen(forums), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Forums");

	/* 10094 is Social Media, facebook.com comes back as [10094]. */
	const char *social = "[10094]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(social, strlen(social), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Social Media");

	/* 10432 is Malware, www.eicar.org comes back as [10432]. */
	const char *malware = "[10432]";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(malware, strlen(malware), &r), 0);
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(r.category, "Malware");
}

static void test_senso_malformed(void) {
	holt_filter_result r;

	/* A body with no category array is a parse failure. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response("not json", 8, &r), -1);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response("", 0, &r), -1);

	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_senso_parse_response(NULL, 0, &r), -1);
}

int main(void) {
	RUN_CASE(test_senso_harmful_category_blocks);
	RUN_CASE(test_senso_content_category_does_not_block);
	RUN_CASE(test_senso_named_categories);
	RUN_CASE(test_senso_malformed);
	printf("PASS test_filter_senso (%d checks)\n", g_checks);
	return 0;
}
