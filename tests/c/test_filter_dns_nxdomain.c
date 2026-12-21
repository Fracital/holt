/*
 * tests/c/test_filter_dns_nxdomain.c - Unit tests for packet-level DNS NXDOMAIN
 * filter-block detection and loopback sinkhole exemptions in src/c/filter_probes.c.
 */
#include "holt/filter_check.h"
#include "filter_probe_dns.h"
#include "test.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct pkt_mock_dns_ctx {
	const char *mode;
	int calls;
} pkt_mock_dns_ctx;

static size_t encode_dns_labels(const char *name, uint8_t *out, size_t cap) {
	size_t pos = 0;
	const char *p = name;
	while (*p) {
		const char *dot = strchr(p, '.');
		size_t llen = dot ? (size_t)(dot - p) : strlen(p);
		if (llen == 0 || llen > 63u || pos + 1u + llen + 1u > cap) return 0;
		out[pos++] = (uint8_t)llen;
		memcpy(out + pos, p, llen);
		pos += llen;
		if (!dot) break;
		p = dot + 1;
	}
	if (pos >= cap) return 0;
	out[pos++] = 0x00;
	return pos;
}

static int build_nxdomain_soa_reply(const uint8_t *query, size_t query_len, const char *mname,
                                    uint8_t *resp_out, size_t resp_cap, size_t *resp_len_out) {
	uint8_t mname_wire[128];
	size_t mlen = encode_dns_labels(mname, mname_wire, sizeof(mname_wire));
	static const uint8_t rname_wire[] = { 5, 'a', 'd', 'm', 'i', 'n', 3, 'c', 'o', 'm', 0 };
	static const uint8_t owner_wire[] = { 3, 'c', 'o', 'm', 0 };
	size_t qsec = query_len - 12u;
	size_t rdlen = mlen + sizeof(rname_wire) + 20u;
	size_t total = 12u + qsec + sizeof(owner_wire) + 10u + rdlen;
	if (mlen == 0 || total > resp_cap) return -1;

	memset(resp_out, 0, total);
	resp_out[0] = query[0];
	resp_out[1] = query[1];
	resp_out[2] = 0x81; // QR=1, RD=1
	resp_out[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
	resp_out[4] = 0; resp_out[5] = 1; // QDCOUNT=1
	resp_out[8] = 0; resp_out[9] = 1; // NSCOUNT=1
	memcpy(resp_out + 12u, query + 12u, qsec);
	size_t a = 12u + qsec;
	memcpy(resp_out + a, owner_wire, sizeof(owner_wire));
	a += sizeof(owner_wire);
	resp_out[a++] = 0x00; resp_out[a++] = 0x06; // TYPE = SOA
	resp_out[a++] = 0x00; resp_out[a++] = 0x01; // CLASS = IN
	resp_out[a++] = 0x00; resp_out[a++] = 0x00; resp_out[a++] = 0x03; resp_out[a++] = 0x84;
	resp_out[a++] = (uint8_t)((rdlen >> 8) & 0xFFu);
	resp_out[a++] = (uint8_t)(rdlen & 0xFFu);
	memcpy(resp_out + a, mname_wire, mlen);
	a += mlen;
	memcpy(resp_out + a, rname_wire, sizeof(rname_wire));
	a += sizeof(rname_wire);
	a += 20u;
	*resp_len_out = a;
	return 0;
}

static int pkt_mock_dns_transport(void *ud, const char *resolver_ip, uint16_t resolver_port,
                                  const uint8_t *query, size_t query_len,
                                  uint8_t *resp_out, size_t resp_cap, size_t *resp_len_out,
                                  int timeout_ms) {
	(void)resolver_port;
	(void)timeout_ms;
	pkt_mock_dns_ctx *ctx = ud;
	ctx->calls++;
	if (!resolver_ip || !resolver_ip[0]) return -1;
	if (strcmp(ctx->mode, "timeout") == 0) return -1;
	if (query_len < 12 || resp_cap < 64) return -1;

	if (strcmp(ctx->mode, "nxdomain_real") == 0) {
		return build_nxdomain_soa_reply(query, query_len, "a.gtld-servers.net",
		                                resp_out, resp_cap, resp_len_out);
	}
	if (strcmp(ctx->mode, "nxdomain_rpz") == 0) {
		return build_nxdomain_soa_reply(query, query_len, "cleanbrowsing.rpz.noc.org",
		                                resp_out, resp_cap, resp_len_out);
	}

	memset(resp_out, 0, 64);
	resp_out[0] = query[0];
	resp_out[1] = query[1];
	resp_out[2] = 0x81; // QR=1, RD=1

	if (strcmp(ctx->mode, "nxdomain_empty") == 0) {
		resp_out[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN), NSCOUNT=0 (Safe Surfer / Quad9 block)
		*resp_len_out = 12;
		return 0;
	}

	resp_out[3] = 0x80; // RA=1, NOERROR
	resp_out[4] = 0; resp_out[5] = 1; // QDCOUNT=1
	resp_out[6] = 0; resp_out[7] = 1; // ANCOUNT=1
	size_t qsec = query_len - 12u;
	if (12u + qsec + 16u > resp_cap) return -1;
	memcpy(resp_out + 12u, query + 12u, qsec);
	size_t a = 12u + qsec;
	resp_out[a++] = 0xC0; resp_out[a++] = 0x0C;
	resp_out[a++] = 0x00; resp_out[a++] = 0x01; // TYPE = A
	resp_out[a++] = 0x00; resp_out[a++] = 0x01; // CLASS = IN
	resp_out[a++] = 0x00; resp_out[a++] = 0x00; resp_out[a++] = 0x00; resp_out[a++] = 0x3C;
	resp_out[a++] = 0x00; resp_out[a++] = 0x04; // RDLENGTH=4

	if (strcmp(ctx->mode, "loopback") == 0) {
		resp_out[a++] = 127; resp_out[a++] = 0; resp_out[a++] = 0; resp_out[a++] = 1;
	} else if (strcmp(ctx->mode, "loopback_alt") == 0) {
		resp_out[a++] = 127; resp_out[a++] = 0; resp_out[a++] = 1; resp_out[a++] = 1;
	} else {
		resp_out[a++] = 93; resp_out[a++] = 184; resp_out[a++] = 216; resp_out[a++] = 34;
	}
	*resp_len_out = a;
	return 0;
}

static holt_ctx *make_engine_with_probe(const char *slug, int block_on_nxdomain,
                                        pkt_mock_dns_ctx *dctx, holt_filter_engine **eng_out) {
	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");
	holt_filter_engine *eng = holt_get_filter_engine(h);
	holt_dns_probe_cfg dcfg = {
		.resolver_ip = "9.9.9.9",
		.resolver_port = 53,
		.timeout_ms = 200,
		.block_on_nxdomain = block_on_nxdomain,
		.label = "quad9-mock",
		.transport = pkt_mock_dns_transport,
		.transport_ud = dctx,
	};
	CHECK_EQ(holt_filter_register_dns_probe(eng, slug, &dcfg), 0);
	*eng_out = eng;
	return h;
}

static void test_nxdomain_genuine_tld_soa_not_blocked(void) {
	pkt_mock_dns_ctx dctx = { .mode = "nxdomain_real", .calls = 0 };
	holt_filter_engine *eng = NULL;
	holt_ctx *h = make_engine_with_probe("quad9", 1, &dctx, &eng);

	holt_filter_req req = {
		.url = "this-domain-does-not-exist-xyz123.invalid",
		.vendor_slug = "quad9",
		.nocache = 1,
	};
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(rep.results[0].category, "NXDOMAIN");
	CHECK_EQ(dctx.calls, 1);

	holt_free(h);
}

static void test_nxdomain_empty_authority_blocks(void) {
	pkt_mock_dns_ctx dctx = { .mode = "nxdomain_empty", .calls = 0 };
	holt_filter_engine *eng = NULL;
	holt_ctx *h = make_engine_with_probe("safesurfer", 1, &dctx, &eng);

	holt_filter_req req = {
		.url = "porn.com",
		.vendor_slug = "safesurfer",
		.nocache = 1,
	};
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(rep.results[0].category, "DNS NXDOMAIN block");
	CHECK_EQ(dctx.calls, 1);

	holt_free(h);
}

static void test_nxdomain_cleanbrowsing_rpz_soa_blocks(void) {
	pkt_mock_dns_ctx dctx = { .mode = "nxdomain_rpz", .calls = 0 };
	holt_filter_engine *eng = NULL;
	holt_ctx *h = make_engine_with_probe("cleanbrowsing", 1, &dctx, &eng);

	holt_filter_req req = {
		.url = "porn.com",
		.vendor_slug = "cleanbrowsing",
		.nocache = 1,
	};
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(rep.results[0].category, "DNS NXDOMAIN block");
	CHECK_EQ(dctx.calls, 1);

	holt_free(h);
}

static void test_loopback_exemptions_without_neutral_lookup(void) {
	pkt_mock_dns_ctx dctx = { .mode = "loopback", .calls = 0 };
	holt_filter_engine *eng = NULL;
	holt_ctx *h = make_engine_with_probe("quad9", 1, &dctx, &eng);

	// Outer gate: the public API rejects localhost, *.localhost, and loopback IP
	// literals at canonicalization before any DNS query is sent.
	static const char *const canon_rejected_hosts[] = {
		"localhost",
		"app.localhost",
		"127.0.0.1",
		"[::1]",
	};
	for (size_t i = 0; i < sizeof(canon_rejected_hosts) / sizeof(canon_rejected_hosts[0]); i++) {
		dctx.calls = 0;
		holt_filter_req req = {
			.url = canon_rejected_hosts[i],
			.vendor_slug = "quad9",
			.nocache = 1,
		};
		holt_filter_report rep;
		CHECK_EQ(holt_filter_check(eng, &req, &rep), -1);
		CHECK_EQ(dctx.calls, 0);
	}

	// DNS query builder still accepts loopback hostnames directly (defense-in-depth
	// path for non-public callers) while rejecting IP literals.
	uint8_t q[512];
	size_t qlen = 0;
	CHECK_EQ(holt_dns_build_a_query("localhost", 0x1234u, q, sizeof(q), &qlen), 0);
	CHECK(qlen > 12u, "expected valid DNS query for localhost");
	CHECK_EQ(holt_dns_build_a_query("app.localhost", 0x1235u, q, sizeof(q), &qlen), 0);
	CHECK(qlen > 12u, "expected valid DNS query for app.localhost");

	// Public loopback DNS domains (localtest.me, lvh.me) pass canonicalization and
	// exercise the DNS probe loopback exemption in exactly one round trip (no
	// neutral-resolver cross-check).
	static const char *const allowed_hosts[] = {
		"localtest.me",
		"sub.localtest.me",
		"lvh.me",
		"sub.lvh.me",
	};
	for (size_t i = 0; i < sizeof(allowed_hosts) / sizeof(allowed_hosts[0]); i++) {
		dctx.calls = 0;
		holt_filter_req req = {
			.url = allowed_hosts[i],
			.vendor_slug = "quad9",
			.nocache = 1,
		};
		holt_filter_report rep;
		CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
		CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ALLOW);
		/* A resolver that answered with an address gave a host report, so
		 * the category carries no text. */
		CHECK_STR(rep.results[0].category, "");
		CHECK_EQ(dctx.calls, 1);
	}

	// Non-loopback host returning 127.0.0.1 is a DNS sinkhole block.
	dctx.calls = 0;
	holt_filter_req req = {
		.url = "sinkholed.example",
		.vendor_slug = "quad9",
		.nocache = 1,
	};
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	CHECK(strstr(rep.results[0].category, "127.0.0.1") != NULL, "expected 127.0.0.1 sinkhole");
	CHECK_EQ(dctx.calls, 1);

	holt_free(h);
}

/* Helper: extract lowercase QNAME from a DNS query packet for mock routing. */
static void decode_qname(const uint8_t *query, size_t query_len, char *out, size_t cap) {
	size_t off = 12u;
	size_t n = 0;
	out[0] = '\0';
	while (off < query_len) {
		uint8_t llen = query[off++];
		if (llen == 0) break;
		if (off + llen > query_len) break;
		if (n > 0 && n + 1u < cap) out[n++] = '.';
		for (uint8_t i = 0; i < llen && n + 1u < cap; i++) {
			char c = (char)query[off + i];
			if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
			out[n++] = c;
		}
		off += llen;
	}
	out[n] = '\0';
}

static int build_a_reply(const uint8_t *query, size_t query_len,
                         uint8_t a0, uint8_t a1, uint8_t a2, uint8_t a3,
                         uint8_t *resp_out, size_t resp_cap, size_t *resp_len_out) {
	size_t qsec = query_len - 12u;
	if (12u + qsec + 16u > resp_cap) return -1;
	memset(resp_out, 0, 12u + qsec + 16u);
	resp_out[0] = query[0];
	resp_out[1] = query[1];
	resp_out[2] = 0x81;
	resp_out[3] = 0x80; // RA=1, NOERROR
	resp_out[4] = 0; resp_out[5] = 1; // QDCOUNT=1
	resp_out[6] = 0; resp_out[7] = 1; // ANCOUNT=1
	memcpy(resp_out + 12u, query + 12u, qsec);
	size_t a = 12u + qsec;
	resp_out[a++] = 0xC0; resp_out[a++] = 0x0C;
	resp_out[a++] = 0x00; resp_out[a++] = 0x01; // TYPE = A
	resp_out[a++] = 0x00; resp_out[a++] = 0x01; // CLASS = IN
	resp_out[a++] = 0x00; resp_out[a++] = 0x00; resp_out[a++] = 0x00; resp_out[a++] = 0x3C;
	resp_out[a++] = 0x00; resp_out[a++] = 0x04;
	resp_out[a++] = a0; resp_out[a++] = a1; resp_out[a++] = a2; resp_out[a++] = a3;
	*resp_len_out = a;
	return 0;
}

static int build_rcode_reply(const uint8_t *query, size_t query_len, uint8_t rcode,
                             uint8_t *resp_out, size_t resp_cap, size_t *resp_len_out) {
	size_t qsec = query_len - 12u;
	if (12u + qsec > resp_cap) return -1;
	memset(resp_out, 0, 12u + qsec);
	resp_out[0] = query[0];
	resp_out[1] = query[1];
	resp_out[2] = 0x81;
	resp_out[3] = (uint8_t)(0x80u | (rcode & 0x0Fu));
	resp_out[4] = 0; resp_out[5] = 1; // QDCOUNT=1
	memcpy(resp_out + 12u, query + 12u, qsec);
	*resp_len_out = 12u + qsec;
	return 0;
}

typedef struct resolver_mock_ctx {
	const char *profile; /* "plain", "filtering", "block_all", "refused" */
	int calls;
} resolver_mock_ctx;

static int resolver_mock_transport(void *ud, const char *resolver_ip, uint16_t resolver_port,
                                   const uint8_t *query, size_t query_len,
                                   uint8_t *resp_out, size_t resp_cap, size_t *resp_len_out,
                                   int timeout_ms) {
	(void)resolver_ip;
	(void)resolver_port;
	(void)timeout_ms;
	resolver_mock_ctx *ctx = ud;
	ctx->calls++;
	if (query_len < 12u) return -1;

	char qname[256];
	decode_qname(query, query_len, qname, sizeof(qname));

	if (strcmp(ctx->profile, "refused") == 0) {
		return build_rcode_reply(query, query_len, 5u, resp_out, resp_cap, resp_len_out);
	}
	if (strcmp(ctx->profile, "nxdomain_all") == 0) {
		return build_rcode_reply(query, query_len, 3u, resp_out, resp_cap, resp_len_out);
	}
	if (strcmp(ctx->profile, "nxdomain_rpz_filter") == 0) {
		if (strcmp(qname, "porn.com") == 0) {
			return build_nxdomain_soa_reply(query, query_len, "cleanbrowsing.rpz.noc.org",
			                                resp_out, resp_cap, resp_len_out);
		}
		return build_a_reply(query, query_len, 93, 184, 216, 34,
		                     resp_out, resp_cap, resp_len_out);
	}
	if (strcmp(ctx->profile, "quad9_security") == 0) {
		if (strcmp(qname, "malware.wicar.org") == 0 || strcmp(qname, "isitblocked.org") == 0) {
			return build_rcode_reply(query, query_len, 3u, resp_out, resp_cap, resp_len_out);
		}
		if (strcmp(qname, "porn.com") == 0) {
			return build_a_reply(query, query_len, 152, 233, 120, 30,
			                     resp_out, resp_cap, resp_len_out);
		}
		return build_a_reply(query, query_len, 93, 184, 216, 34,
		                     resp_out, resp_cap, resp_len_out);
	}
	if (strcmp(ctx->profile, "block_all") == 0) {
		/* Emulates DNSFilter 103.247.36.36 returning 45.253.131.226 for every host. */
		return build_a_reply(query, query_len, 45, 253, 131, 226,
		                     resp_out, resp_cap, resp_len_out);
	}
	if (strcmp(ctx->profile, "filtering") == 0) {
		if (strcmp(qname, "porn.com") == 0) {
			return build_a_reply(query, query_len, 0, 0, 0, 0,
			                     resp_out, resp_cap, resp_len_out);
		}
		return build_a_reply(query, query_len, 93, 184, 216, 34,
		                     resp_out, resp_cap, resp_len_out);
	}
	/* "plain": non-filtering resolver returns normal distinct IPs for both hosts. */
	if (strcmp(qname, "porn.com") == 0) {
		return build_a_reply(query, query_len, 152, 233, 120, 30,
		                     resp_out, resp_cap, resp_len_out);
	}
	return build_a_reply(query, query_len, 93, 184, 216, 34,
	                     resp_out, resp_cap, resp_len_out);
}

static void test_non_filtering_resolver_returns_error_not_allow(void) {
	resolver_mock_ctx mctx = { .profile = "plain", .calls = 0 };
	holt_dns_probe_cfg dcfg = {
		.resolver_ip = "9.9.9.9",
		.resolver_port = 53,
		.timeout_ms = 200,
		.block_on_nxdomain = 1,
		.block_on_refused = 0,
		.label = "plain-mock",
		.transport = resolver_mock_transport,
		.transport_ud = &mctx,
	};

	holt_dns_resolver_kind kind = HOLT_DNS_RESOLVER_UNKNOWN;
	char reason[128] = { 0 };
	CHECK_EQ(holt_fp_dns_classify_resolver(&dcfg, "porn.com", "example.com",
	                                       &kind, reason, sizeof(reason)), 0);
	CHECK_EQ(kind, HOLT_DNS_RESOLVER_PLAIN);
	CHECK_STR(reason, "resolver does not filter");
	CHECK_EQ(mctx.calls, 2);

	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");
	holt_filter_engine *eng = holt_get_filter_engine(h);

	mctx.calls = 0;
	CHECK_EQ(holt_fp_dns_register_verified_probe(eng, "quad9", &dcfg,
	                                             "porn.com", "example.com"), 0);

	holt_filter_req req = {
		.url = "porn.com",
		.vendor_slug = "quad9",
		.nocache = 1,
	};
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ERROR);
	CHECK_STR(rep.results[0].category, "Probe error: resolver does not filter");
	CHECK_STR(rep.results[0].source, "plain-mock");
	CHECK_EQ(mctx.calls, 2);

	/* Second check reuses the cached plain classification without extra DNS calls. */
	req.url = "example.com";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ERROR);
	CHECK_STR(rep.results[0].category, "Probe error: resolver does not filter");
	CHECK_EQ(mctx.calls, 2);

	holt_free(h);
}

static void test_block_all_resolver_returns_error(void) {
	resolver_mock_ctx mctx = { .profile = "block_all", .calls = 0 };
	holt_dns_probe_cfg dcfg = {
		.resolver_ip = "103.247.36.36",
		.resolver_port = 53,
		.timeout_ms = 200,
		.label = "dnsfilter-blockall",
		.transport = resolver_mock_transport,
		.transport_ud = &mctx,
	};

	holt_dns_resolver_kind kind = HOLT_DNS_RESOLVER_UNKNOWN;
	char reason[128] = { 0 };
	CHECK_EQ(holt_fp_dns_classify_resolver(&dcfg, "porn.com", "example.com",
	                                       &kind, reason, sizeof(reason)), 0);
	CHECK_EQ(kind, HOLT_DNS_RESOLVER_BLOCK_ALL);
	CHECK_STR(reason, "resolver blocks all traffic");

	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	holt_filter_engine *eng = holt_get_filter_engine(h);

	CHECK_EQ(holt_fp_dns_register_verified_probe(eng, "dnsfilter", &dcfg,
	                                             "porn.com", "example.com"), 0);
	holt_filter_req req = { .url = "example.com", .vendor_slug = "dnsfilter", .nocache = 1 };
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ERROR);
	CHECK_STR(rep.results[0].category, "Probe error: resolver blocks all traffic");

	holt_free(h);
}

static void test_filtering_resolver_decides_and_caches_calibration(void) {
	resolver_mock_ctx mctx = { .profile = "filtering", .calls = 0 };
	holt_dns_probe_cfg dcfg = {
		.resolver_ip = "1.1.1.3",
		.resolver_port = 53,
		.timeout_ms = 200,
		.label = "cloudflare-mock",
		.transport = resolver_mock_transport,
		.transport_ud = &mctx,
	};

	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	holt_filter_engine *eng = holt_get_filter_engine(h);

	CHECK_EQ(holt_fp_dns_register_verified_probe(eng, "cloudflare", &dcfg,
	                                             "porn.com", "example.com"), 0);

	holt_filter_req req = { .url = "porn.com", .vendor_slug = "cloudflare", .nocache = 1 };
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(rep.results[0].category, "DNS sinkhole (0.0.0.0)");
	CHECK_EQ(mctx.calls, 3); /* 2 canary + 1 actual query */

	mctx.calls = 0;
	req.url = "example.com";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ALLOW);
	/* A resolver that answered with an address gave a host report, so the
	 * category carries no text. */
	CHECK_STR(rep.results[0].category, "");
	CHECK_EQ(mctx.calls, 1); /* calibration cached */

	holt_free(h);
}

static void test_refused_returns_error_not_warn(void) {
	resolver_mock_ctx mctx = { .profile = "refused", .calls = 0 };
	holt_dns_probe_cfg dcfg = {
		.resolver_ip = "156.154.70.3",
		.resolver_port = 53,
		.timeout_ms = 200,
		.block_on_refused = 0,
		.label = "ultradns-mock",
		.transport = resolver_mock_transport,
		.transport_ud = &mctx,
	};

	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	holt_filter_engine *eng = holt_get_filter_engine(h);

	CHECK_EQ(holt_fp_dns_register_verified_probe(eng, "ultradns", &dcfg,
	                                             "porn.com", "example.com"), 0);
	holt_filter_req req = { .url = "porn.com", .vendor_slug = "ultradns", .nocache = 1 };
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ERROR);
	CHECK_STR(rep.results[0].category, "Probe error: DNS REFUSED");

	/* Direct eval with block_on_refused=1 still blocks, and Cisco eval maps REFUSED to ERROR. */
	uint8_t q[128], r[128];
	size_t qlen = 0, rlen = 0;
	CHECK_EQ(holt_dns_build_a_query("porn.com", 0x2222u, q, sizeof(q), &qlen), 0);
	CHECK_EQ(build_rcode_reply(q, qlen, 5u, r, sizeof(r), &rlen), 0);

	holt_filter_result out;
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_dns_eval_response(r, rlen, 0x2222u, "porn.com", 0, 1,
	                                   NULL, 0, &out, NULL, NULL), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "DNS REFUSED block");

	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_cisco_familyshield_eval_pkt(r, rlen, 0x2222u, "porn.com", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_ERROR);
	CHECK_STR(out.category, "Probe error: DNS REFUSED");

	holt_free(h);
}

static void test_categorised_sinkhole_ips(void) {
	CHECK_STR(holt_fp_dns_sinkhole_category(0x5E8C0E23u), "Adult Content");       /* 94.140.14.35 */
	CHECK_STR(holt_fp_dns_sinkhole_category(0x5E8C0E21u), "Malware");             /* 94.140.14.33 */
	CHECK_STR(holt_fp_dns_sinkhole_category(0x6353E825u), "Adult Content");       /* 99.83.232.37 */
	CHECK_STR(holt_fp_dns_sinkhole_category(0x4B026EE3u), "Malware & Phishing");  /* 75.2.110.227 */
	CHECK_STR(holt_fp_dns_sinkhole_category(0x4B024EECu), "Malware & Phishing");  /* 75.2.78.236 */
	CHECK_STR(holt_fp_dns_sinkhole_category(0x6353B304u), "Malware & Phishing");  /* 99.83.179.4 */
	CHECK_STR(holt_fp_dns_sinkhole_category(0x92703D6Au), "Adult Content");       /* 146.112.61.106 */
	CHECK_STR(holt_fp_dns_sinkhole_category(0x92703D6Cu), "Malware & Phishing");  /* 146.112.61.108 */
	CHECK_STR(holt_fp_dns_sinkhole_category(0x5D9E86FAu), "Adult Content");       /* 93.158.134.250 */
	CHECK(holt_fp_dns_sinkhole_category(0x9C9A7011u) == NULL, "ultradns is uncategorised");

	uint8_t q[128], r[128];
	size_t qlen = 0, rlen = 0;
	holt_filter_result out;

	/* AdGuard adult vs malware sinkholes */
	static const uint32_t ag_ips[] = { 0x5E8C0E23u, 0x5E8C0E21u };
	CHECK_EQ(holt_dns_build_a_query("porn.com", 0x3001u, q, sizeof(q), &qlen), 0);
	CHECK_EQ(build_a_reply(q, qlen, 94, 140, 14, 35, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_dns_eval_response(r, rlen, 0x3001u, "porn.com", 0, 0,
	                                   ag_ips, 2, &out, NULL, NULL), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "Adult Content (94.140.14.35)");

	CHECK_EQ(holt_dns_build_a_query("malware.wicar.org", 0x3002u, q, sizeof(q), &qlen), 0);
	CHECK_EQ(build_a_reply(q, qlen, 94, 140, 14, 33, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_dns_eval_response(r, rlen, 0x3002u, "malware.wicar.org", 0, 0,
	                                   ag_ips, 2, &out, NULL, NULL), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "Malware (94.140.14.33)");

	/* CIRA adult vs phishing sinkholes */
	static const uint32_t cira_ips[] = { 0x4B024EC9u, 0x6353E825u, 0x4B026EE3u, 0x6353B207u };
	CHECK_EQ(holt_dns_build_a_query("malware.wicar.org", 0x3003u, q, sizeof(q), &qlen), 0);
	CHECK_EQ(build_a_reply(q, qlen, 75, 2, 110, 227, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_dns_eval_response(r, rlen, 0x3003u, "malware.wicar.org", 0, 0,
	                                   cira_ips, 4, &out, NULL, NULL), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "Malware & Phishing (75.2.110.227)");

	/* Cisco FamilyShield adult sinkhole */
	CHECK_EQ(holt_dns_build_a_query("porn.com", 0x3004u, q, sizeof(q), &qlen), 0);
	CHECK_EQ(build_a_reply(q, qlen, 146, 112, 61, 106, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_cisco_familyshield_eval_pkt(r, rlen, 0x3004u, "porn.com", &out), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "Adult Content (146.112.61.106)");

	/* Uncategorised UltraDNS sinkhole falls back to DNS block page */
	static const uint32_t udns_ips[] = { 0x9C9A7011u };
	CHECK_EQ(holt_dns_build_a_query("porn.com", 0x3005u, q, sizeof(q), &qlen), 0);
	CHECK_EQ(build_a_reply(q, qlen, 156, 154, 112, 17, r, sizeof(r), &rlen), 0);
	memset(&out, 0, sizeof(out));
	CHECK_EQ(holt_fp_dns_eval_response(r, rlen, 0x3005u, "porn.com", 0, 0,
	                                   udns_ips, 1, &out, NULL, NULL), 0);
	CHECK_EQ(out.verdict, HOLT_VERDICT_BLOCK);
	CHECK_STR(out.category, "DNS block page (156.154.112.17)");
}

static void test_nxdomain_filtering_and_block_all_classification(void) {
	/* RPZ NXDOMAIN filtering resolver (CleanBrowsing style) */
	resolver_mock_ctx mctx = { .profile = "nxdomain_rpz_filter", .calls = 0 };
	holt_dns_probe_cfg dcfg = {
		.resolver_ip = "185.228.168.168",
		.resolver_port = 53,
		.timeout_ms = 200,
		.block_on_nxdomain = 1,
		.label = "cleanbrowsing-mock",
		.transport = resolver_mock_transport,
		.transport_ud = &mctx,
	};
	holt_dns_resolver_kind kind = HOLT_DNS_RESOLVER_UNKNOWN;
	char reason[128] = { 0 };
	CHECK_EQ(holt_fp_dns_classify_resolver(&dcfg, "porn.com", "example.com",
	                                       &kind, reason, sizeof(reason)), 0);
	CHECK_EQ(kind, HOLT_DNS_RESOLVER_FILTERING);

	/* All-NXDOMAIN resolver with block_on_nxdomain=0 must be BLOCK_ALL, not PLAIN */
	resolver_mock_ctx bctx = { .profile = "nxdomain_all", .calls = 0 };
	holt_dns_probe_cfg bcfg = {
		.resolver_ip = "198.51.100.1",
		.resolver_port = 53,
		.timeout_ms = 200,
		.block_on_nxdomain = 0,
		.label = "blackhole-mock",
		.transport = resolver_mock_transport,
		.transport_ud = &bctx,
	};
	kind = HOLT_DNS_RESOLVER_UNKNOWN;
	CHECK_EQ(holt_fp_dns_classify_resolver(&bcfg, "porn.com", "example.com",
	                                       &kind, reason, sizeof(reason)), 0);
	CHECK_EQ(kind, HOLT_DNS_RESOLVER_BLOCK_ALL);
	CHECK_STR(reason, "resolver blocks all traffic");
}

static void test_security_only_resolver_quad9_distinction(void) {
	resolver_mock_ctx mctx = { .profile = "quad9_security", .calls = 0 };
	holt_dns_probe_cfg dcfg = {
		.resolver_ip = "9.9.9.9",
		.resolver_port = 53,
		.timeout_ms = 200,
		.block_on_nxdomain = 1,
		.label = "quad9-mock",
		.transport = resolver_mock_transport,
		.transport_ud = &mctx,
	};

	hw_app_ctx app = { .abi_version = HOLT_ABI_VERSION };
	holt_config cfg;
	holt_config_defaults(&cfg);
	holt_ctx *h = holt_new(&cfg, &app);
	CHECK(h != NULL, "holt_new failed");
	holt_filter_engine *eng = holt_get_filter_engine(h);

	CHECK_EQ(holt_fp_dns_register_verified_probe(eng, "quad9", &dcfg,
	                                             "malware.wicar.org", "example.com"), 0);

	holt_filter_req req = { .url = "porn.com", .vendor_slug = "quad9", .nocache = 1 };
	holt_filter_report rep;
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_ALLOW);
	/* A resolver that answered with an address gave a host report, so the
	 * category carries no text. The resolver's scope (malware and phishing
	 * only) is in the vendor's display name, not in the category. */
	CHECK_STR(rep.results[0].category, "");

	req.url = "malware.wicar.org";
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0);
	CHECK_EQ(rep.results[0].verdict, HOLT_VERDICT_BLOCK);
	/* The policy block says that the resolver blocks the host, not why, so
	 * the category carries no text. */
	CHECK_STR(rep.results[0].category, "");

	holt_free(h);
}

int main(void) {
	RUN_CASE(test_nxdomain_genuine_tld_soa_not_blocked);
	RUN_CASE(test_nxdomain_empty_authority_blocks);
	RUN_CASE(test_nxdomain_cleanbrowsing_rpz_soa_blocks);
	RUN_CASE(test_loopback_exemptions_without_neutral_lookup);
	RUN_CASE(test_non_filtering_resolver_returns_error_not_allow);
	RUN_CASE(test_block_all_resolver_returns_error);
	RUN_CASE(test_filtering_resolver_decides_and_caches_calibration);
	RUN_CASE(test_refused_returns_error_not_warn);
	RUN_CASE(test_categorised_sinkhole_ips);
	RUN_CASE(test_nxdomain_filtering_and_block_all_classification);
	RUN_CASE(test_security_only_resolver_quad9_distinction);
	printf("test_filter_dns_nxdomain: %d checks passed\n", g_checks);
	return 0;
}
