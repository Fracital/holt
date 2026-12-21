/*
 * tests/c/test_filter_classify.c - unit tests for holt_filter_classify_report()
 * covering verdict-driven classification, non-keyword category blocks, keyword
 * risk scoring, role_score semantics, ERROR/UNKNOWN/Unconfigured denominator
 * handling, and existing contract cases from test_filter_check.c.
 */
#include "holt/filter_check.h"
#include "test.h"

#include <stdio.h>
#include <string.h>

static void add_result(holt_filter_report *rep, enum holt_filter_vendor vendor,
                       enum holt_filter_verdict verdict, const char *category) {
	CHECK(rep->result_count < HOLT_FILTER_VENDOR_COUNT, "too many results");
	holt_filter_result *r = &rep->results[rep->result_count++];
	memset(r, 0, sizeof(*r));
	r->vendor = vendor;
	r->verdict = verdict;
	if (category) {
		snprintf(r->category, sizeof(r->category), "%s", category);
	}
}

static void test_single_non_keyword_block_not_green(void) {
	// Live bug repro: imtlazarus BLOCK with "Dating" must not report green.
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_IMTLAZARUS, HOLT_VERDICT_BLOCK, "Dating");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.total_count, 1);
	CHECK_EQ(rep.role_score, 0);
	CHECK_EQ(rep.max_role_score, 0);
	CHECK(rep.classification != HOLT_FCLASS_GREEN, "imtlazarus Dating block must not be green");
	CHECK_EQ(rep.classification, HOLT_FCLASS_YELLOW);

	// Even in a multi-vendor report where all other vendors allow, a substantive block is not green.
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_IMTLAZARUS, HOLT_VERDICT_BLOCK, "Dating");
	add_result(&rep, HOLT_FV_LIGHTSPEED, HOLT_VERDICT_ALLOW, "Education");
	add_result(&rep, HOLT_FV_GOGUARDIAN, HOLT_VERDICT_ALLOW, "Education");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.total_count, 3);
	CHECK(rep.classification != HOLT_FCLASS_GREEN, "substantive block in multi-vendor report must not be green");
	CHECK_EQ(rep.classification, HOLT_FCLASS_YELLOW);

	// Single-vendor Uncategorized BLOCK (1/1 blocked) must also not report green.
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_LOILO, HOLT_VERDICT_BLOCK, "Uncategorized");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.total_count, 1);
	CHECK(rep.classification != HOLT_FCLASS_GREEN, "single-vendor Uncategorized block must not be green");
	CHECK_EQ(rep.classification, HOLT_FCLASS_YELLOW);
}

static void test_category_vocabularies_block(void) {
	static const struct {
		const char *category;
		enum holt_filter_class expected;
	} cases[] = {
		{ "Dating",        HOLT_FCLASS_YELLOW  },
		{ "Social Media",  HOLT_FCLASS_YELLOW  },
		{ "Gambling",      HOLT_FCLASS_BLOCKED }, // HARD_KW escalates single-vendor block to BLOCKED
		{ "Drugs",         HOLT_FCLASS_YELLOW  },
		{ "Violence",      HOLT_FCLASS_YELLOW  },
		{ "Weapon",        HOLT_FCLASS_YELLOW  },
		{ "Games",         HOLT_FCLASS_YELLOW  },
		{ "Shopping",      HOLT_FCLASS_YELLOW  },
		{ "Entertainment", HOLT_FCLASS_YELLOW  },
		{ "Fashion",       HOLT_FCLASS_YELLOW  },
		{ "Malware",       HOLT_FCLASS_BLOCKED }, // HARD_KW escalates single-vendor block to BLOCKED
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		holt_filter_report rep;
		memset(&rep, 0, sizeof(rep));
		add_result(&rep, HOLT_FV_IMTLAZARUS, HOLT_VERDICT_BLOCK, cases[i].category);
		holt_filter_classify_report(&rep);
		CHECK_EQ(rep.blocked_count, 1);
		CHECK_EQ(rep.total_count, 1);
		CHECK(rep.classification != HOLT_FCLASS_GREEN, "category %s must not be green", cases[i].category);
		CHECK_EQ(rep.classification, cases[i].expected);
	}
}

static void test_allow_with_keyword_category(void) {
	// Single non-hard vendor ALLOW with keyword category "Gambling":
	// risk-scoring keyword flags YELLOW (caution), never BLOCKED and not GREEN.
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_BARRACUDA, HOLT_VERDICT_ALLOW, "Gambling");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.blocked_count, 0);
	CHECK_EQ(rep.total_count, 1);
	CHECK_EQ(rep.classification, HOLT_FCLASS_YELLOW);

	// Even two non-hard vendors returning ALLOW with a BLOCK_KW category stay YELLOW (not BLOCKED).
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_BARRACUDA, HOLT_VERDICT_ALLOW, "Gaming");
	add_result(&rep, HOLT_FV_DELEDAO, HOLT_VERDICT_ALLOW, "Gaming");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.blocked_count, 0);
	CHECK_EQ(rep.total_count, 2);
	CHECK_EQ(rep.classification, HOLT_FCLASS_YELLOW);
}

static void test_two_vendors_blocking_is_blocked(void) {
	// Two non-hard vendors blocking with non-keyword categories must produce BLOCKED.
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_IMTLAZARUS, HOLT_VERDICT_BLOCK, "Dating");
	add_result(&rep, HOLT_FV_INTERCLASS, HOLT_VERDICT_BLOCK, "Social Media");
	add_result(&rep, HOLT_FV_LIGHTSPEED, HOLT_VERDICT_ALLOW, "Education");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.blocked_count, 2);
	CHECK_EQ(rep.total_count, 3);
	CHECK_EQ(rep.classification, HOLT_FCLASS_BLOCKED);

	// Single hard vendor blocking with a substantive non-keyword category also produces BLOCKED.
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_SECURLY, HOLT_VERDICT_BLOCK, "Social Networking");
	add_result(&rep, HOLT_FV_LIGHTSPEED, HOLT_VERDICT_ALLOW, "Education");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.total_count, 2);
	CHECK_EQ(rep.classification, HOLT_FCLASS_BLOCKED);
}

static void test_error_and_unknown_denominator(void) {
	// Single ERROR verdict: excluded from total_count and blocked_count.
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_SMOOTHWALL, HOLT_VERDICT_ERROR, "Probe error: timeout");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.total_count, 0);
	CHECK_EQ(rep.blocked_count, 0);
	CHECK_EQ(rep.classification, HOLT_FCLASS_GREEN);

	// Multi-vendor report: ERROR excluded, Unconfigured UNKNOWN excluded, real UNKNOWN counted.
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_LIGHTSPEED, HOLT_VERDICT_ALLOW, "Education");          // counted
	add_result(&rep, HOLT_FV_GOGUARDIAN, HOLT_VERDICT_ERROR, "Probe error: timeout"); // excluded
	add_result(&rep, HOLT_FV_PALO,       HOLT_VERDICT_UNKNOWN, "Unconfigured");     // excluded
	add_result(&rep, HOLT_FV_DELEDAO,    HOLT_VERDICT_UNKNOWN, "Not Rated");        // counted
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.total_count, 2);
	CHECK_EQ(rep.blocked_count, 0);
	CHECK_EQ(rep.max_role_score, 159); // Lightspeed only (GoGuardian errored, Palo/Deledao weight 0)
	CHECK_EQ(rep.role_score, 159);
	CHECK_EQ(rep.classification, HOLT_FCLASS_GREEN);
}

static void test_zero_weight_vendor_blocks(void) {
	// Zero-weight vendor (imtlazarus, role_weight=0) blocking leaves role_score/max_role_score
	// intact for weighted vendors while still escalating classification out of green.
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_IMTLAZARUS, HOLT_VERDICT_BLOCK, "Drugs");
	add_result(&rep, HOLT_FV_GOGUARDIAN, HOLT_VERDICT_ALLOW, "Education");
	holt_filter_classify_report(&rep);

	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.total_count, 2);
	CHECK_EQ(rep.role_score, 189);
	CHECK_EQ(rep.max_role_score, 189);
	CHECK_EQ(rep.classification, HOLT_FCLASS_YELLOW);
}

static void test_existing_contract_cases(void) {
	// 1. example.org contract from test_filter_check.c:
	//    GoGuardian BLOCK "Uncategorized", 43 other vendors ALLOW "Education" -> GREEN.
	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	for (int v = 0; v < HOLT_FILTER_VENDOR_COUNT; v++) {
		if (v == HOLT_FV_GOGUARDIAN) {
			add_result(&rep, (enum holt_filter_vendor)v, HOLT_VERDICT_BLOCK, "Uncategorized");
		} else {
			add_result(&rep, (enum holt_filter_vendor)v, HOLT_VERDICT_ALLOW, "Education");
		}
	}
	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.total_count, HOLT_FILTER_VENDOR_COUNT);
	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.max_role_score, 779);
	CHECK_EQ(rep.role_score, 779 - 189);
	CHECK_EQ(rep.classification, HOLT_FCLASS_GREEN);

	// 2. bad.test contract from test_filter_check.c:
	//    FortiGuard BLOCK "Proxy Avoidance", 43 others ALLOW "Education" -> BLOCKED.
	memset(&rep, 0, sizeof(rep));
	for (int v = 0; v < HOLT_FILTER_VENDOR_COUNT; v++) {
		if (v == HOLT_FV_FORTIGUARD) {
			add_result(&rep, (enum holt_filter_vendor)v, HOLT_VERDICT_BLOCK, "Proxy Avoidance");
		} else {
			add_result(&rep, (enum holt_filter_vendor)v, HOLT_VERDICT_ALLOW, "Education");
		}
	}
	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.classification, HOLT_FCLASS_BLOCKED);

	// 3. new.test contract from test_filter_check.c:
	//    DNSFilter BLOCK "New Domains", 43 others ALLOW "Education" -> AVOID_NEWREG.
	memset(&rep, 0, sizeof(rep));
	for (int v = 0; v < HOLT_FILTER_VENDOR_COUNT; v++) {
		if (v == HOLT_FV_DNSFILTER) {
			add_result(&rep, (enum holt_filter_vendor)v, HOLT_VERDICT_BLOCK, "New Domains");
		} else {
			add_result(&rep, (enum holt_filter_vendor)v, HOLT_VERDICT_ALLOW, "Education");
		}
	}
	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.blocked_count, 1);
	CHECK_EQ(rep.classification, HOLT_FCLASS_AVOID_NEWREG);

	// 4. Parked domain risk scoring: >= 1 risk vendor + >= 2 parked total -> YELLOW.
	memset(&rep, 0, sizeof(rep));
	add_result(&rep, HOLT_FV_FORTIGUARD, HOLT_VERDICT_ALLOW, "Parked Domain");
	add_result(&rep, HOLT_FV_DELEDAO,    HOLT_VERDICT_ALLOW, "Parked Domain");
	holt_filter_classify_report(&rep);
	CHECK_EQ(rep.blocked_count, 0);
	CHECK_EQ(rep.classification, HOLT_FCLASS_YELLOW);
}

int main(void) {
	RUN_CASE(test_single_non_keyword_block_not_green);
	RUN_CASE(test_category_vocabularies_block);
	RUN_CASE(test_allow_with_keyword_category);
	RUN_CASE(test_two_vendors_blocking_is_blocked);
	RUN_CASE(test_error_and_unknown_denominator);
	RUN_CASE(test_zero_weight_vendor_blocks);
	RUN_CASE(test_existing_contract_cases);
	printf("PASS test_filter_classify (%d checks)\n", g_checks);
	return 0;
}
