/*
 * tests/c/test_filter_securly_pmatch.c - Unit tests for Securly PhraseMatch probe.
 */
#include "filter_probe_securly_pmatch.h"

#include <stdio.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

int main(void) {
	const char *json = "{\"Bully\":[\"mean phrase\"],\"Grief\":[\"sad keyword\"],\"Violence\":[\"weapon guide\"]}";
	holt_filter_result r;

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_match_json(json, strlen(json), "https://search.example/?q=Mean+Phrase", &r) == 0, "miss with +");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "not matched when space replaced");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_match_json(json, strlen(json), "https://search.example/?q=weapon guide", &r) == 0, "violence match");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "verdict block");
	CHECK(strcmp(r.category, "PhraseMatch: Violence") == 0, "category Violence");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_match_json(json, strlen(json), "https://example.edu/math", &r) == 0, "clean match");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "verdict allow");

	printf("test_filter_securly_pmatch: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
