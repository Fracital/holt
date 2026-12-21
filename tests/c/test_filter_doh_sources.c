/*
 * tests/c/test_filter_doh_sources.c - Unit tests for the DoH source wire-up.
 *
 * Two things are guarded here.
 *
 * 1. The honest categories. A resolver that answered with an address gave a
 *    HOST REPORT, not a verdict, so the allow path carries no category text.
 *    A policy NXDOMAIN block carries no category text either, because the
 *    resolver said that it blocks and not why.
 *
 * 2. The sinkhole address check, which is how OpenDNS FamilyShield actually
 *    signals a block.
 *
 * There is deliberately no test for a CNAME as a block signal, because a CNAME
 * is not one. The CNAME on malware.wicar.org (wicarmalware.nfshost.com) is the
 * host's real record: it comes back identically at Google, Cloudflare and
 * AliDNS, which filter nothing, and nfshost.com is NearlyFreeSpeech's shared
 * hosting domain, so a rule keyed on that suffix would block every site on
 * that host. That case is asserted below as an ALLOW, so the reason it is not
 * a block stays visible in the test suite.
 */
#include "test.h"
#include "filter_probe_dns.h"
#include "holt/filter_check.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Build a DNS response that carries one question and a list of answer records.
 * Each record is either an A record or a CNAME, given as a dotted name. */
typedef struct {
	int is_cname;
	uint8_t a[4];
	const char *cname;
} ans_rec;

static int build_reply(const uint8_t *query, size_t qlen,
                       const ans_rec *recs, size_t nrecs,
                       uint8_t *resp, size_t resp_cap, size_t *rlen_out) {
	if (qlen < 12u) return -1;
	size_t qsec = qlen - 12u;

	/* Worst case: each record is a CNAME with up to 63 bytes of labels,
	 * plus the 10-byte record header. */
	size_t need = 12u + qsec + nrecs * 80u;
	if (need > resp_cap) return -1;
	memset(resp, 0, need);

	resp[0] = query[0];
	resp[1] = query[1];
	resp[2] = 0x81;
	resp[3] = 0x80;
	resp[4] = 0; resp[5] = 1; /* QDCOUNT */
	resp[6] = (uint8_t)(nrecs >> 8); resp[7] = (uint8_t)(nrecs & 0xFF);
	memcpy(resp + 12u, query + 12u, qsec);

	size_t a = 12u + qsec;
	for (size_t i = 0; i < nrecs; i++) {
		resp[a++] = 0xC0; resp[a++] = 0x0C; /* name = pointer to question */
		/* TYPE, two bytes: 1 for an A record, 5 for a CNAME. */
		resp[a++] = 0x00; resp[a++] = recs[i].is_cname ? 0x05 : 0x01;
		resp[a++] = 0x00; resp[a++] = 0x01; /* CLASS=IN */
		resp[a++] = 0x00; resp[a++] = 0x00; resp[a++] = 0x00; resp[a++] = 0x3C;
		if (recs[i].is_cname) {
			/* The CNAME rdata is a domain name in label form, so
			 * "wicarmalware.nfshost.com" becomes
			 * 14 "wicarmalware" 8 "nfshost" 3 "com" 0. The rdlength
			 * covers the whole encoded name, the terminating root label
			 * included, so it has to be computed before it is written. */
			uint8_t name[80];
			size_t nlen = 0;
			const char *nm = recs[i].cname;
			while (*nm) {
				const char *dot = strchr(nm, '.');
				size_t llen = dot ? (size_t)(dot - nm) : strlen(nm);
				if (llen > 63u) return -1;
				name[nlen++] = (uint8_t)llen;
				memcpy(name + nlen, nm, llen);
				nlen += llen;
				if (!dot) break;
				nm = dot + 1;
			}
			name[nlen++] = 0x00;
			resp[a++] = (uint8_t)(nlen >> 8);
			resp[a++] = (uint8_t)(nlen & 0xFFu);
			memcpy(resp + a, name, nlen);
			a += nlen;
		} else {
			resp[a++] = 0x00; resp[a++] = 0x04;
			resp[a++] = recs[i].a[0]; resp[a++] = recs[i].a[1];
			resp[a++] = recs[i].a[2]; resp[a++] = recs[i].a[3];
		}
	}
	*rlen_out = a;
	return 0;
}

static void test_cisco_sinkhole_address_blocks(void) {
	/* The adult sinkhole, 146.112.61.106, is an ADDRESS verdict and keeps
	 * its category, because the sinkhole table knows what that IP means. */
	uint8_t q[128], r[256];
	size_t qlen = 0, rlen = 0;
	CHECK_EQ(holt_dns_build_a_query("porn.com", 0x4004u, q, sizeof(q), &qlen), 0);

	ans_rec recs[1] = {
		{ .is_cname = 0, .a = { 146, 112, 61, 106 } },
	};
	CHECK_EQ(build_reply(q, qlen, recs, 1, r, sizeof(r), &rlen), 0);

	holt_filter_result out;
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_cisco_familyshield_eval_pkt(r, rlen, 0x4004u, "porn.com", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "Adult Content (146.112.61.106)");
}

static void test_cisco_cname_is_not_a_block_verdict(void) {
	/* malware.wicar.org answers CNAME=wicarmalware.nfshost.com and then its
	 * real address. The CNAME is the host's own record, and nfshost.com is a
	 * shared hosting domain, so it must not be read as a block. */
	uint8_t q[128], r[256];
	size_t qlen = 0, rlen = 0;
	CHECK_EQ(holt_dns_build_a_query("malware.wicar.org", 0x4001u, q, sizeof(q), &qlen), 0);

	ans_rec recs[2] = {
		{ .is_cname = 1, .cname = "wicarmalware.nfshost.com" },
		{ .is_cname = 0, .a = { 208, 94, 116, 246 } },
	};
	CHECK_EQ(build_reply(q, qlen, recs, 2, r, sizeof(r), &rlen), 0);

	holt_filter_result out;
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_cisco_familyshield_eval_pkt(r, rlen, 0x4001u, "malware.wicar.org", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(out.category, "");
}

static void test_dns_allow_carries_no_category(void) {
	/* A resolver that answered with an address gave a host report. The
	 * category string is empty, and the address is still returned through
	 * first_ip_out and has_ip_out. */
	uint8_t q[128], r[256];
	size_t qlen = 0, rlen = 0;
	CHECK_EQ(holt_dns_build_a_query("example.com", 0x4005u, q, sizeof(q), &qlen), 0);

	ans_rec recs[1] = {
		{ .is_cname = 0, .a = { 93, 184, 216, 34 } },
	};
	CHECK_EQ(build_reply(q, qlen, recs, 1, r, sizeof(r), &rlen), 0);

	holt_filter_result out;
	memset(&out, 0, sizeof(out));
	uint32_t first_ip = 0;
	int has_ip = 0;
	CHECK_EQ(holt_fp_dns_eval_response(r, rlen, 0x4005u, "example.com", 0, 0,
	                                   NULL, 0, &out, &first_ip, &has_ip), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_ALLOW);
	CHECK_STR(out.category, "");
	CHECK_EQ(has_ip, 1);
	CHECK_EQ(first_ip, 0x5DB8D822u); /* 93.184.216.34 */
}

static void test_dns_parse_answers_reads_cname_and_a(void) {
	/* The parser reports the A records, the first CNAME and the first TXT in
	 * the order the server sent them, so a caller can see both. */
	uint8_t q[128], r[256];
	size_t qlen = 0, rlen = 0;
	CHECK_EQ(holt_dns_build_a_query("malware.wicar.org", 0x4006u, q, sizeof(q), &qlen), 0);

	ans_rec recs[2] = {
		{ .is_cname = 1, .cname = "wicarmalware.nfshost.com" },
		{ .is_cname = 0, .a = { 208, 94, 116, 246 } },
	};
	CHECK_EQ(build_reply(q, qlen, recs, 2, r, sizeof(r), &rlen), 0);

	uint8_t rcode = 0;
	uint32_t ips[16];
	size_t nip = 0;
	char cname[256];
	char txt[256];
	CHECK_EQ(holt_dns_parse_answers(r, rlen, 0x4006u, &rcode, ips, 16, &nip,
	                                cname, sizeof(cname), txt, sizeof(txt)), 0);
	CHECK_EQ(rcode, 0);
	CHECK_EQ(nip, 1);
	CHECK_EQ(ips[0], 0xD05E74F6u); /* 208.94.116.246 */
	CHECK_STR(cname, "wicarmalware.nfshost.com");
}

int main(void) {
	RUN_CASE(test_cisco_sinkhole_address_blocks);
	RUN_CASE(test_cisco_cname_is_not_a_block_verdict);
	RUN_CASE(test_dns_allow_carries_no_category);
	RUN_CASE(test_dns_parse_answers_reads_cname_and_a);
	printf("PASS test_filter_doh_sources (%d checks)\n", g_checks);
	return 0;
}
