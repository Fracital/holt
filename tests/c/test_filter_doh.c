/*
 * tests/c/test_filter_doh.c - Unit tests for generic RFC 8484 DoH probe.
 * Network-free: tests query building, packet evaluation, and bulk registration.
 */
#include "test.h"
#include "filter_probe_doh.h"
#include "holt/filter_check.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int build_a_reply(const uint8_t *query, size_t qlen,
                         uint8_t a0, uint8_t a1, uint8_t a2, uint8_t a3,
                         uint8_t *resp, size_t resp_cap, size_t *rlen_out) {
	if (qlen < 12u) return -1;
	size_t qsec = qlen - 12u;
	if (12u + qsec + 16u > resp_cap) return -1;
	memset(resp, 0, 12u + qsec + 16u);
	resp[0] = query[0];
	resp[1] = query[1];
	resp[2] = 0x81;
	resp[3] = 0x80; /* RA=1, NOERROR */
	resp[4] = 0; resp[5] = 1; /* QDCOUNT=1 */
	resp[6] = 0; resp[7] = 1; /* ANCOUNT=1 */
	memcpy(resp + 12u, query + 12u, qsec);
	size_t a = 12u + qsec;
	resp[a++] = 0xC0; resp[a++] = 0x0C;
	resp[a++] = 0x00; resp[a++] = 0x01; /* TYPE=A */
	resp[a++] = 0x00; resp[a++] = 0x01; /* CLASS=IN */
	resp[a++] = 0x00; resp[a++] = 0x00; resp[a++] = 0x00; resp[a++] = 0x3C;
	resp[a++] = 0x00; resp[a++] = 0x04;
	resp[a++] = a0; resp[a++] = a1; resp[a++] = a2; resp[a++] = a3;
	*rlen_out = a;
	return 0;
}

static int build_nxdomain_empty(const uint8_t *query, size_t qlen,
                                uint8_t *resp, size_t resp_cap, size_t *rlen_out) {
	if (qlen < 12u) return -1;
	size_t qsec = qlen - 12u;
	if (12u + qsec > resp_cap) return -1;
	memset(resp, 0, 12u + qsec);
	resp[0] = query[0];
	resp[1] = query[1];
	resp[2] = 0x81;
	resp[3] = 0x83; /* RA=1, RCODE=3 (NXDOMAIN), NSCOUNT=0 */
	resp[4] = 0; resp[5] = 1; /* QDCOUNT=1 */
	memcpy(resp + 12u, query + 12u, qsec);
	*rlen_out = 12u + qsec;
	return 0;
}

static void test_doh_build_and_eval(void) {
	uint8_t q[512];
	uint8_t r[512];
	size_t rlen = 0;
	int qlen = holt_fp_doh_build_query("porn.com", 0x1234u, q, sizeof(q));
	CHECK(qlen > 12, "valid query length");
	CHECK_EQ(q[0], 0x12);
	CHECK_EQ(q[1], 0x34);

	static const char *const switch_ips[] = { "130.59.170.230" };
	holt_doh_probe_cfg switch_cfg = {
		.slug = "switch",
		.doh_url = "https://dns.switch.ch/dns-query",
		.label = "switch-doh",
		.block_on_nxdomain = 0,
		.block_ips = switch_ips,
		.block_ip_count = 1,
	};

	holt_filter_result out;

	/* SWITCH.ch sinkhole 130.59.170.230 -> BLOCK */
	CHECK_EQ(build_a_reply(q, (size_t)qlen, 130, 59, 170, 230, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_doh_eval_pkt(&switch_cfg, r, rlen, 0x1234u, "porn.com", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK(strstr(out.category, "130.59.170.230") != NULL, "switch sinkhole ip in category");

	/* 0.0.0.0 sinkhole -> BLOCK */
	holt_doh_probe_cfg dnsforge_cfg = {
		.slug = "dnsforge",
		.doh_url = "https://clean.dnsforge.de/dns-query",
		.label = "dnsforge-doh",
		.block_on_nxdomain = 0,
		.block_ips = NULL,
		.block_ip_count = 0,
	};
	CHECK_EQ(build_a_reply(q, (size_t)qlen, 0, 0, 0, 0, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_doh_eval_pkt(&dnsforge_cfg, r, rlen, 0x1234u, "porn.com", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "DNS sinkhole (0.0.0.0)");

	/* Synthetic NXDOMAIN (NSCOUNT=0) with block_on_nxdomain=1 -> BLOCK */
	holt_doh_probe_cfg bunker_cfg = {
		.slug = "dnsbunker",
		.doh_url = "https://dnsbunker.org/dns-query",
		.label = "dnsbunker-doh",
		.block_on_nxdomain = 1,
		.block_ips = NULL,
		.block_ip_count = 0,
	};
	CHECK_EQ(build_nxdomain_empty(q, (size_t)qlen, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_doh_eval_pkt(&bunker_cfg, r, rlen, 0x1234u, "porn.com", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	/* A policy NXDOMAIN block says that the resolver blocks the host, not
	 * why, so the category carries no text. */
	CHECK_STR(out.category, "");

	/* Normal A record 93.184.216.34 -> ALLOW */
	qlen = holt_fp_doh_build_query("example.com", 0x5678u, q, sizeof(q));
	CHECK(qlen > 12, "valid example.com query");
	CHECK_EQ(build_a_reply(q, (size_t)qlen, 93, 184, 216, 34, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_doh_eval_pkt(&switch_cfg, r, rlen, 0x5678u, "example.com", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_ALLOW);
	/* A resolver that answered with an address gave a host report, so the
	 * category carries no text. */
	CHECK_STR(out.category, "");
}

static void test_doh_register_all(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "engine new");
	CHECK_EQ(holt_fp_doh_register_all(eng), 11);
	holt_filter_engine_free(eng);
}

/*
 * The AdGuard default resolver sinkholes malware to 94.140.14.33 and leaves adult
 * content alone, so NXDOMAIN is not a block signal for it: a domain that does not
 * exist answers NXDOMAIN too. The CleanBrowsing security filter answers NXDOMAIN
 * for malware with the RPZ SOA cleanbrowsing.rpz.noc.org in the authority section,
 * which is what makes that NXDOMAIN a filter block.
 */
static void test_doh_adguard_default_and_cb_security(void) {
	static const char *const adguard_default_block_ips[] = { "94.140.14.33" };
	uint8_t q[512];
	uint8_t r[512];
	size_t qlen = 0;
	size_t rlen = 0;
	holt_filter_result out;

	holt_doh_probe_cfg adguard_default_cfg = {
		.slug = "adguard-default",
		.doh_url = "https://dns.adguard-dns.com/dns-query",
		.label = "adguard-default-doh",
		.block_on_nxdomain = 0,
		.block_ips = adguard_default_block_ips,
		.block_ip_count = sizeof(adguard_default_block_ips) / sizeof(adguard_default_block_ips[0]),
	};
	holt_doh_probe_cfg cb_security_cfg = {
		.slug = "cleanbrowsing-security",
		.doh_url = "https://doh.cleanbrowsing.org/doh/security-filter/",
		.label = "cleanbrowsing-security-doh",
		.block_on_nxdomain = 1,
		.block_ips = NULL,
		.block_ip_count = 0,
	};

	qlen = holt_fp_doh_build_query("malware.wicar.org", 0x9ABCu, q, sizeof(q));
	CHECK(qlen > 12, "valid malware.wicar.org query");

	/* AdGuard default: the malware sinkhole IP is a block. */
	CHECK_EQ(build_a_reply(q, (size_t)qlen, 94, 140, 14, 33, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_doh_eval_pkt(&adguard_default_cfg, r, rlen, 0x9ABCu, "malware.wicar.org", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK(strstr(out.category, "94.140.14.33") != NULL, "adguard sinkhole ip in category");

	/* AdGuard default: a plain NXDOMAIN is a block too, but without the filter
	 * block wording, because this resolver does not prove the NXDOMAIN came
	 * from a policy. That matches what the UDP row already reports. */
	CHECK_EQ(build_nxdomain_empty(q, (size_t)qlen, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_doh_eval_pkt(&adguard_default_cfg, r, rlen, 0x9ABCu, "nosuchdomain.invalid", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "NXDOMAIN");

	/* CleanBrowsing security: NXDOMAIN with the RPZ SOA is a filter block. */
	CHECK_EQ(build_nxdomain_empty(q, (size_t)qlen, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_doh_eval_pkt(&cb_security_cfg, r, rlen, 0x9ABCu, "malware.wicar.org", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	/* A policy NXDOMAIN block says that the resolver blocks the host, not
	 * why, so the category carries no text. */
	CHECK_STR(out.category, "");
}

int main(void) {
	RUN_CASE(test_doh_build_and_eval);
	RUN_CASE(test_doh_register_all);
	RUN_CASE(test_doh_adguard_default_and_cb_security);
	printf("ALL %d CHECKS PASSED\n", g_checks);
	return 0;
}
