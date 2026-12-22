/*
 * tests/c/test_filter_lstenant.c - Unit tests for per-tenant Lightspeed
 * taxonomy derivation, caching, policy-driven verdicts, fallback behavior,
 * second-tenant registry wiring, and Ed25519 signature rejection.
 */
#include "filter_probe_lstenant.h"
#include "filter_probe_lswire.h"
#include "filter_probe_secondtenant.h"
#include "holt/filter_probe_parsers.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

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

static void test_taxonomy_url_derivation_and_validation(void) {
	char url[256];

	CHECK_EQ(holt_fp_lstenant_taxonomy_url("62-2124-A000", url, sizeof(url)), 0, "tenant 1 url rc");
	CHECK_STR(url,
	          "https://lsrelay-config-production.s3.amazonaws.com/"
	          "f54b912ba18d55d9489a5b470797b5bcc6c662c3034c9bd26ec72d3b5dd185e1/categories.json",
	          "tenant 1 sha256 url");

	CHECK_EQ(holt_fp_lstenant_taxonomy_url("62-2201-A000", url, sizeof(url)), 0, "tenant 2 url rc");
	CHECK_STR(url,
	          "https://lsrelay-config-production.s3.amazonaws.com/"
	          "f8db5b5547d93ef167b094ef5c73485f56e752bb4971141abb5cda8ffb88c8ee/categories.json",
	          "tenant 2 sha256 url");

	CHECK_EQ(holt_fp_lstenant_taxonomy_url("60-4811-A000", url, sizeof(url)), 0, "tenant 3 url rc");
	CHECK_STR(url,
	          "https://lsrelay-config-production.s3.amazonaws.com/"
	          "84e747afc7d98b7854c513fbceec22dc1535b9f4b0112cbb9e3bf6d8a2b18185/categories.json",
	          "tenant 3 sha256 url");

	/* Reject untrusted or malformed customer IDs so they cannot reach S3. */
	CHECK_EQ(holt_fp_lstenant_valid_customer_id(""), 0, "empty customer_id invalid");
	CHECK_EQ(holt_fp_lstenant_valid_customer_id("bad/path"), 0, "slash customer_id invalid");
	CHECK_EQ(holt_fp_lstenant_valid_customer_id("bad?x=1"), 0, "query customer_id invalid");
	CHECK_EQ(holt_fp_lstenant_valid_customer_id("bad id"), 0, "space customer_id invalid");
	CHECK_EQ(holt_fp_lstenant_taxonomy_url("bad/path", url, sizeof(url)), -1,
	         "invalid customer_id rejected by url builder");
}

static void test_per_tenant_taxonomy_isolation(void) {
	holt_fp_lstenant_cache_clear();

	char scratch[64];
	/* Unloaded non-default tenants must return "Unknown", not tenant 1's labels. */
	CHECK_STR(holt_fp_lstenant_cat_name("62-2201-A000", 85, scratch, sizeof(scratch)),
	          "Unknown", "unloaded tenant 2 id 85 returns Unknown");
	CHECK_STR(holt_fp_lstenant_cat_name("60-4811-A000", 900, scratch, sizeof(scratch)),
	          "Unknown", "unloaded tenant 3 id 900 returns Unknown");

	static const char t1_json[] =
	    "{\"85\":\"search\",\"900\":\"youtube\",\"201\":\"Twitter\","
	    "\"94\":\"porn.illicit\",\"1003\":\"EvergreenPS Deny\"}";
	static const char t2_json[] =
	    "{\"85\":\"SafeSearch\",\"900\":\"Education Videos\","
	    "\"201\":\"X (formerly Twitter)\",\"94\":\"Porn - Illicit\","
	    "\"1010\":\"BSD Enrollment\"}";
	static const char t3_json[] =
	    "{\"140\":\"artificial_intelligence\",\"141\":\"ai.generative\","
	    "\"142\":\"ai.detective\",\"1003\":\"Lockout custom block list\"}";

	CHECK_EQ(holt_fp_lstenant_parse_taxonomy("62-2124-A000", t1_json, sizeof(t1_json) - 1u), 5,
	         "parse tenant 1 taxonomy");
	CHECK_EQ(holt_fp_lstenant_parse_taxonomy("62-2201-A000", t2_json, sizeof(t2_json) - 1u), 5,
	         "parse tenant 2 taxonomy");
	CHECK_EQ(holt_fp_lstenant_parse_taxonomy("60-4811-A000", t3_json, sizeof(t3_json) - 1u), 4,
	         "parse tenant 3 taxonomy");

	CHECK_STR(holt_fp_lstenant_cat_name("62-2124-A000", 85, scratch, sizeof(scratch)),
	          "search", "tenant 1 id 85");
	CHECK_STR(holt_fp_lstenant_cat_name("62-2124-A000", 1003, scratch, sizeof(scratch)),
	          "EvergreenPS Deny", "tenant 1 custom 1003");
	CHECK_STR(holt_fp_lstenant_cat_name("62-2201-A000", 85, scratch, sizeof(scratch)),
	          "SafeSearch", "tenant 2 id 85");
	CHECK_STR(holt_fp_lstenant_cat_name("62-2201-A000", 900, scratch, sizeof(scratch)),
	          "Education Videos", "tenant 2 id 900");
	CHECK_STR(holt_fp_lstenant_cat_name("62-2201-A000", 1010, scratch, sizeof(scratch)),
	          "BSD Enrollment", "tenant 2 custom 1010");
	CHECK_STR(holt_fp_lstenant_cat_name("60-4811-A000", 140, scratch, sizeof(scratch)),
	          "artificial_intelligence", "tenant 3 id 140");
	CHECK_STR(holt_fp_lstenant_cat_name("60-4811-A000", 1003, scratch, sizeof(scratch)),
	          "Lockout custom block list", "tenant 3 custom 1003");
	CHECK_STR(holt_fp_lstenant_cat_name("60-4811-A000", 1010, scratch, sizeof(scratch)),
	          "Unknown", "tenant 3 does not inherit tenant 2 custom 1010");

	holt_fp_lstenant_cache_clear();
}

static void test_policy_verdict_and_fallbacks(void) {
	holt_fp_lstenant_cache_clear();
	holt_filter_result r;

	/* Tenant 1 blocks games (13) and Facebook (200), but allows alcohol (42) in this fixture. */
	static const char t1_policy[] =
	    "{\"content_filter\":{\"categories\":{\"blocked\":[13,21,28,200],\"overrides\":[]}}}";
	CHECK_EQ(holt_fp_lstenant_parse_policy("62-2124-A000", t1_policy, sizeof(t1_policy) - 1u), 4,
	         "parse tenant 1 policy");

	/* Category in tenant blocked list resolves to BLOCK (even though static table allows 13). */
	static const char reply_games[] = "{\"action\":\"host_lookup\",\"cat\":13}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply("62-2124-A000", reply_games, sizeof(reply_games) - 1u, &r),
	         0, "policy blocked cat 13 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "cat 13 in policy blocked list -> BLOCK");
	CHECK_STR(r.category, "Games", "cat 13 label");

	/* Category not in tenant blocked list resolves to ALLOW (even though static table blocks 42). */
	static const char reply_alc[] = "{\"action\":\"host_lookup\",\"cat\":42}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply("62-2124-A000", reply_alc, sizeof(reply_alc) - 1u, &r),
	         0, "policy allowed cat 42 rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "cat 42 not in policy blocked list -> ALLOW");
	CHECK_STR(r.category, "Alcohol", "cat 42 label");

	/* Tenant 2 has an empty policy list -> must fall back to static table rather than erroring. */
	static const char empty_policy[] =
	    "{\"content_filter\":{\"categories\":{\"blocked\":[],\"overrides\":[]}}}";
	CHECK_EQ(holt_fp_lstenant_parse_policy("62-2201-A000", empty_policy,
	                                       sizeof(empty_policy) - 1u),
	         0, "parse empty policy list");
	CHECK_EQ(holt_fp_lstenant_policy_is_blocked("62-2201-A000", 28), -1,
	         "empty policy signals fallback");

	static const char reply_proxy[] = "{\"action\":\"host_lookup\",\"cat\":28}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply("62-2201-A000", reply_proxy, sizeof(reply_proxy) - 1u, &r),
	         0, "empty policy fallback proxy rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "empty policy fallback blocks static id 28");

	static const char reply_edu[] = "{\"action\":\"host_lookup\",\"cat\":9}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply("62-2201-A000", reply_edu, sizeof(reply_edu) - 1u, &r),
	         0, "empty policy fallback edu rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "empty policy fallback allows static id 9");

	/* Tenant 3 has no policy loaded (simulates fetch failure) -> fallback, never false BLOCK. */
	CHECK_EQ(holt_fp_lstenant_policy_is_blocked("60-4811-A000", 9), -1,
	         "missing policy signals fallback");
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply("60-4811-A000", reply_edu, sizeof(reply_edu) - 1u, &r),
	         0, "fetch failure fallback edu rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "fetch failure fallback does not false-block edu");

	/* Neither policy nor category available -> HOLT_VERDICT_ERROR, never false BLOCK. */
	static const char no_cat[] = "{\"action\":\"host_lookup\",\"nonce\":\"abc\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply("60-4811-A000", no_cat, sizeof(no_cat) - 1u, &r),
	         -1, "missing category returns error");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "missing category yields HOLT_VERDICT_ERROR");

	holt_fp_lstenant_cache_clear();
}

static void test_secondtenant_registry_lightspeed(void) {
#ifdef HOLT_HAVE_CURL
	int n = holt_fp_secondtenant_register_all();
	CHECK(n >= 4, "secondtenant registry has aristotle, ck, and two lightspeed tenants");

	const holt_fp_secondtenant_entry *ls_b = holt_fp_secondtenant_find(HOLT_LSTENANT2_SLUG);
	CHECK(ls_b != NULL, "lightspeed_b registered");
	if (ls_b) {
		CHECK_STR(ls_b->primary_slug, "lightspeed", "lightspeed_b primary_slug");
		CHECK(ls_b->ops.check != NULL, "lightspeed_b check callback");
	}

	const holt_fp_secondtenant_entry *ls_c = holt_fp_secondtenant_find(HOLT_LSTENANT3_SLUG);
	CHECK(ls_c != NULL, "lightspeed_c registered");
	if (ls_c) {
		CHECK_STR(ls_c->primary_slug, "lightspeed", "lightspeed_c primary_slug");
		CHECK(ls_c->ops.check != NULL, "lightspeed_c check callback");
	}
#endif
}

static void test_ed25519_verification_rejects_forgery(void) {
#if defined(HOLT_HAVE_OPENSSL) || defined(HOLT_HAVE_OPENSSL_CRYPTO)
	/* Forged 64-byte all-zero signature must be rejected (return 0). */
	static const char forged[] =
	    "{\"action\":\"host_lookup\",\"cat\":9,\"nonce\":\"1111-2222\","
	    "\"request\":{\"host\":\"example.com\"},"
	    "\"signature\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\"}";
	CHECK_EQ(holt_fp_lightspeed_verify_reply(forged, sizeof(forged) - 1u), 0,
	         "forged Ed25519 signature rejected");

	/* Missing signature must be rejected (return 0). */
	static const char unsigned_reply[] =
	    "{\"action\":\"host_lookup\",\"cat\":9,\"nonce\":\"1111-2222\"}";
	CHECK_EQ(holt_fp_lightspeed_verify_reply(unsigned_reply, sizeof(unsigned_reply) - 1u), 0,
	         "missing Ed25519 signature rejected");

	/*
	 * Live relay replies captured 2026-12-20 from
	 * wss://production-gc.lsfilter.com. A verifier that rejects every
	 * signature is as broken as one that accepts every signature, so the
	 * positive case has to be covered too.
	 */
	static const char real_example[] =
	    "{\"request\":{\"host\":\"example.com\"},\"cat\":57,\"action\":\"host_lookup\","
	    "\"nonce\":\"d4e5486c-cac0-4722-b1a3-0f51e6c9b654\",\"signature\":"
	    "\"hSR1UClEF4rzQzrU4KZbbvKo1aXft6jN9o8YazRpHnOq53SJqFHHopYizOZ2jaHOyQNxX+17AYlF8vXMFYkOCw==\"}";
	CHECK_EQ(holt_fp_lightspeed_verify_reply(real_example, sizeof(real_example) - 1u), 1,
	         "live relay reply signature verifies");

	static const char real_porn[] =
	    "{\"request\":{\"host\":\"porn.com\"},\"cat\":21,\"action\":\"host_lookup\","
	    "\"nonce\":\"fc9afc2f-8da9-4ba3-a10a-b709641ad485\",\"signature\":"
	    "\"caqM3kgwIz7Y7OIrkXvb2HX4UT+B+XeIpt3jyTgpXQ88DiLrHTxDhgxBVo5Cgwiv5dT/TVA5AFb/a8NKznbfCw==\"}";
	CHECK_EQ(holt_fp_lightspeed_verify_reply(real_porn, sizeof(real_porn) - 1u), 1,
	         "second live relay reply signature verifies");

	/* A body edited after signing must not verify. */
	char tampered[512];
	snprintf(tampered, sizeof(tampered), "%s", real_example);
	char *cat = strstr(tampered, "\"cat\":57");
	if (cat) memcpy(cat, "\"cat\":21", 8);
	CHECK_EQ(holt_fp_lightspeed_verify_reply(tampered, strlen(tampered)), 0,
	         "tampered relay reply does not verify");
#endif
}

static void test_pubkey_and_canonical_signed_json(void) {
	/* Canonical public key literal must decode to exactly 32 raw Ed25519 bytes. */
	uint8_t pub[32];
	size_t pub_len = 0;
	CHECK_EQ(strlen(HOLT_LSTENANT_PUBKEY_B64), 44u, "pubkey base64 length");
	CHECK_EQ(holt_fp_lstenant_pubkey_bytes(pub, &pub_len), 0, "pubkey decode rc");
	CHECK_EQ(pub_len, 32u, "pubkey decodes to 32 bytes");
	CHECK_STR(HOLT_LSTENANT_AGENT_VERSION, "4.4.12.1796693097", "canonical agent version");

	static const char reply_example[] =
	    "{\"request\":{\"host\":\"example.com\"},\"cat\":57,\"action\":\"host_lookup\","
	    "\"nonce\":\"d4e5486c-cac0-4722-b1a3-0f51e6c9b654\",\"signature\":"
	    "\"hSR1UClEF4rzQzrU4KZbbvKo1aXft6jN9o8YazRpHnOq53SJqFHHopYizOZ2jaHOyQNxX+17AYlF8vXMFYkOCw==\"}";

	/* Canonical signed bytes drop signature and sort keys recursively. */
	char canon[512];
	size_t clen = 0;
	CHECK_EQ(holt_fp_lstenant_canonical_signed_json(reply_example, sizeof(reply_example) - 1u,
	                                                canon, sizeof(canon), &clen),
	         0, "canonical signed json rc");
	CHECK_STR(canon,
	          "{\"action\":\"host_lookup\",\"cat\":57,"
	          "\"nonce\":\"d4e5486c-cac0-4722-b1a3-0f51e6c9b654\","
	          "\"request\":{\"host\":\"example.com\"}}",
	          "canonical signed bytes exact shape");
	CHECK(strstr(canon, "signature") == NULL, "canonical signed bytes omit signature");

	/* Nested request object keys must also be sorted. */
	static const char nested_unsorted[] =
	    "{\"signature\":\"abc\",\"request\":{\"z\":1,\"host\":\"example.com\",\"a\":2},"
	    "\"nonce\":\"n-1\",\"cat\":57,\"action\":\"host_lookup\"}";
	CHECK_EQ(holt_fp_lstenant_canonical_signed_json(nested_unsorted,
	                                                sizeof(nested_unsorted) - 1u,
	                                                canon, sizeof(canon), &clen),
	         0, "nested canonical signed json rc");
	CHECK_STR(canon,
	          "{\"action\":\"host_lookup\",\"cat\":57,\"nonce\":\"n-1\","
	          "\"request\":{\"a\":2,\"host\":\"example.com\",\"z\":1}}",
	          "nested request keys sorted");
}

static void test_nonce_mismatch_rejection(void) {
	holt_fp_lstenant_cache_clear();
	holt_filter_result r;

	static const char reply_example[] =
	    "{\"request\":{\"host\":\"example.com\"},\"cat\":57,\"action\":\"host_lookup\","
	    "\"nonce\":\"d4e5486c-cac0-4722-b1a3-0f51e6c9b654\",\"signature\":"
	    "\"hSR1UClEF4rzQzrU4KZbbvKo1aXft6jN9o8YazRpHnOq53SJqFHHopYizOZ2jaHOyQNxX+17AYlF8vXMFYkOCw==\"}";

	/* Matching nonce and action is accepted. */
	CHECK_EQ(holt_fp_lstenant_reply_matches_nonce(reply_example, sizeof(reply_example) - 1u,
	                                              "d4e5486c-cac0-4722-b1a3-0f51e6c9b654"),
	         1, "matching nonce accepted");
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply_checked(HOLT_LSTENANT_DEFAULT_CUSTOMER_ID,
	                                              "d4e5486c-cac0-4722-b1a3-0f51e6c9b654",
	                                              reply_example, sizeof(reply_example) - 1u, &r),
	         0, "checked parse with matching nonce rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "example.com cat 57 verdict");
	CHECK_STR(r.category, "Computers", "example.com cat 57 label");

	/* Reply carrying a different nonce must be rejected. */
	CHECK_EQ(holt_fp_lstenant_reply_matches_nonce(reply_example, sizeof(reply_example) - 1u,
	                                              "00000000-0000-4000-8000-000000000000"),
	         0, "mismatched nonce rejected");
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply_checked(HOLT_LSTENANT_DEFAULT_CUSTOMER_ID,
	                                              "00000000-0000-4000-8000-000000000000",
	                                              reply_example, sizeof(reply_example) - 1u, &r),
	         -1, "checked parse rejects mismatched nonce");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "mismatched nonce yields HOLT_VERDICT_ERROR");

	/* Reply missing nonce or carrying wrong action must be rejected. */
	static const char no_nonce[] = "{\"action\":\"host_lookup\",\"cat\":57}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_lstenant_parse_reply_checked(HOLT_LSTENANT_DEFAULT_CUSTOMER_ID,
	                                              "d4e5486c-cac0-4722-b1a3-0f51e6c9b654",
	                                              no_nonce, sizeof(no_nonce) - 1u, &r),
	         -1, "missing nonce rejected");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "missing nonce yields HOLT_VERDICT_ERROR");

	static const char wrong_action[] =
	    "{\"action\":\"ping\",\"cat\":57,\"nonce\":\"d4e5486c-cac0-4722-b1a3-0f51e6c9b654\"}";
	CHECK_EQ(holt_fp_lstenant_reply_matches_nonce(wrong_action, sizeof(wrong_action) - 1u,
	                                              "d4e5486c-cac0-4722-b1a3-0f51e6c9b654"),
	         0, "wrong action rejected");
}

static void test_lookup_performs_no_network_io(void) {
	holt_fp_lstenant_cache_clear();

	/*
	 * Hot-path lookups for unloaded tenants must stay strictly in memory and
	 * never trigger an S3 fetch.
	 */
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	char scratch[64];
	CHECK_STR(holt_fp_lstenant_cat_name("99-9999-Z999", 85, scratch, sizeof(scratch)),
	          "Unknown", "unloaded unknown tenant returns Unknown without fetch");
	CHECK(holt_fp_lstenant_lookup_cached("99-9999-Z999", 85, scratch, sizeof(scratch)) == NULL,
	      "unloaded tenant cache remains empty after lookup");
	CHECK_STR(holt_fp_lightspeed_cat_name(85), "search",
	          "default tenant fallback resolves in memory");
	clock_gettime(CLOCK_MONOTONIC, &t1);

	uint64_t elapsed_ms = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000u +
	                      (uint64_t)((t1.tv_nsec - t0.tv_nsec) / 1000000L);
	CHECK(elapsed_ms < 100u, "per-tenant category lookup completes without network I/O");
}

static void test_district_identity_from_blockpage(void) {
	/*
	 * block_page_settings.json lives under the same sha256(customer_id) prefix
	 * and carries the tenant's block-page branding. block_screen_name is the
	 * district name, readable with no credential.
	 */
	char url[256];
	CHECK_EQ(holt_fp_lstenant_blockpage_url("62-2124-A000", url, sizeof(url)), 0,
	         "blockpage url derived");
	CHECK(strstr(url, "/f54b912ba18d55d9489a5b470797b5bcc6c662c3034c9bd26ec72d3b5dd185e1/"
	                 "block_page_settings.json") != NULL,
	      "blockpage url uses sha256(customer_id) prefix");
	CHECK(holt_fp_lstenant_blockpage_url("bad customer id!", url, sizeof(url)) == -1,
	      "blockpage url rejects an invalid customer_id");

	/* Real payload captured 2026-12-20 from the production S3 bucket. */
	static const char bps[] =
	    "{\"categories\":{\"67\":\"access-denied\",\"3\":\"ads\",\"103\":\"adult.lifestyles\"},"
	    "\"block_screen_color\":\"#00cc44\",\"block_screen_name\":\"Evergreen Public Schools\"}";
	CHECK_EQ(holt_fp_lstenant_parse_blockpage("62-2124-A000", bps, sizeof(bps) - 1u), 0,
	         "blockpage payload parsed");
	char district[HOLT_LSTENANT_DISTRICT_MAX];
	CHECK_EQ(holt_fp_lstenant_district_copy("62-2124-A000", district, sizeof(district)), 0,
	         "district name available");
	CHECK_STR(district, "Evergreen Public Schools", "district name cached");

	/* A payload with no block_screen_name must not cache a bogus district. */
	static const char no_name[] = "{\"categories\":{\"3\":\"ads\"}}";
	CHECK_EQ(holt_fp_lstenant_parse_blockpage("62-2124-A000", no_name, sizeof(no_name) - 1u), -1,
	         "blockpage payload without a name is rejected");
	CHECK_EQ(holt_fp_lstenant_district_copy("62-2124-A000", district, sizeof(district)), 0,
	         "district name still available after a rejected payload");
	CHECK_STR(district, "Evergreen Public Schools",
	          "a rejected payload leaves the cached district untouched");

	/* A tenant that was never fetched has no district. */
	CHECK(holt_fp_lstenant_district_copy("99-9999-X999", district, sizeof(district)) == -1,
	      "unknown tenant has no district name");

	/*
	 * The district must never be folded into the category string. The
	 * category feeds holt_filter_normalize_category(), which maps any word
	 * it recognises, so "Evergreen Public Schools" would add an "Education"
	 * tag to every verdict. The district lives in its own result field.
	 */
	static const char *cats[3];
	size_t n = holt_filter_normalize_category("porn", cats, 3u);
	CHECK_EQ(n, 1u, "a plain category normalizes to one tag");
	CHECK_STR(cats[0], "Pornography", "porn normalizes to Pornography");

	n = holt_filter_normalize_category("computers", cats, 3u);
	CHECK_EQ(n, 1u, "computers normalizes to one tag");
	CHECK_STR(cats[0], "Technology", "computers normalizes to Technology");

	n = holt_filter_normalize_category("youtube", cats, 3u);
	CHECK_EQ(n, 1u, "youtube normalizes to one tag");
	CHECK_STR(cats[0], "Streaming Media", "youtube normalizes to Streaming Media");
}

int main(void) {
	test_taxonomy_url_derivation_and_validation();
	test_per_tenant_taxonomy_isolation();
	test_policy_verdict_and_fallbacks();
	test_secondtenant_registry_lightspeed();
	test_ed25519_verification_rejects_forgery();
	test_pubkey_and_canonical_signed_json();
	test_nonce_mismatch_rejection();
	test_lookup_performs_no_network_io();
	test_district_identity_from_blockpage();

	if (g_failures > 0) {
		fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
		return 1;
	}
	printf("ALL %d LSTENANT CHECKS PASSED\n", g_checks);
	return 0;
}
