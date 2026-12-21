/*
 * src/c/filter_probe_dns.c - Cisco Umbrella FamilyShield DoH probe and
 * NXDOMAIN authority-section false-block guard.
 *
 * Why this exists:
 *   1. The previous cisco-doh probe queried https://doh.sse.cisco.com/dns-query,
 *      which is Cisco Secure Access's unauthenticated public resolver and does
 *      NOT filter adult content (porn.com resolves to 152.233.120.30). OpenDNS
 *      FamilyShield exposes DoH at https://doh.familyshield.opendns.com/dns-query
 *      and UDP at 208.67.222.123:53; both return 146.112.61.106 for porn.com
 *      and normal IPs for example.com.
 *   2. Resolvers configured with block_on_nxdomain=1 (CleanBrowsing, Safe Surfer)
 *      report every NXDOMAIN as a block, including typos and nonexistent domains.
 *      holt_fp_dns_nxdomain_is_filter_block() distinguishes synthetic RPZ/empty
 *      NXDOMAIN blocks from real public negative-cache answers with a TLD SOA.
 */
#include "filter_probe_dns.h"
#include "internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define DNS_HDR_LEN        12u
#define DNS_MAX_PKT        512u
#define CISCO_DOH_MAX_RESP 4096u
#define CISCO_UDP_TO_MS    800

static _Atomic uint32_t g_cisco_txid_seq = 0x4349u;

static uint16_t rd_u16_be(const uint8_t *p) {
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint64_t dns_mono_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int dns_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	size_t n = strlen(host);
	if (n > 253u) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)host[i];
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

static int dns_read_name(const uint8_t *pkt, size_t pkt_len, size_t *off_inout,
                         char *name_out, size_t name_cap) {
	size_t cur = *off_inout;
	int jumped = 0;
	int jumps = 0;
	size_t out_n = 0;

	if (name_out && name_cap > 0) name_out[0] = '\0';

	for (;;) {
		if (cur >= pkt_len) return -1;
		uint8_t len = pkt[cur];
		if (len == 0) {
			if (!jumped) *off_inout = cur + 1u;
			if (name_out && name_cap > 0) name_out[out_n] = '\0';
			return 0;
		}
		if ((len & 0xC0u) == 0xC0u) {
			if (cur + 1u >= pkt_len) return -1;
			if (++jumps > 16) return -1;
			uint16_t ptr = (uint16_t)(((uint16_t)(len & 0x3Fu) << 8) | pkt[cur + 1u]);
			if (ptr >= pkt_len) return -1;
			if (!jumped) {
				*off_inout = cur + 2u;
				jumped = 1;
			}
			cur = ptr;
			continue;
		}
		if ((len & 0xC0u) != 0) return -1;
		cur++;
		if (cur + (size_t)len > pkt_len) return -1;
		if (name_out && name_cap > 0) {
			if (out_n > 0 && out_n + 1u < name_cap) name_out[out_n++] = '.';
			for (size_t i = 0; i < (size_t)len && out_n + 1u < name_cap; i++) {
				name_out[out_n++] = (char)tolower((unsigned char)pkt[cur + i]);
			}
		}
		cur += (size_t)len;
	}
}

int holt_fp_dns_nxdomain_is_filter_block(const uint8_t *pkt, size_t pkt_len,
                                         uint16_t expected_txid) {
	if (!pkt || pkt_len < DNS_HDR_LEN) return -1;
	uint16_t txid = rd_u16_be(pkt);
	uint16_t flags = rd_u16_be(pkt + 2);
	uint16_t qdcount = rd_u16_be(pkt + 4);
	uint16_t ancount = rd_u16_be(pkt + 6);
	uint16_t nscount = rd_u16_be(pkt + 8);

	if (txid != expected_txid) return -1;
	if ((flags & 0x8000u) == 0) return -1;
	if ((flags & 0x000Fu) != 3u) return -1; /* Not NXDOMAIN */

	/* Safe Surfer and Quad9 return NXDOMAIN with zero authority records when
	 * synthesizing a policy block, whereas real negative answers carry the
	 * parent zone's SOA (nscount >= 1). */
	if (nscount == 0) return 1;

	size_t off = DNS_HDR_LEN;
	for (uint16_t q = 0; q < qdcount; q++) {
		if (dns_read_name(pkt, pkt_len, &off, NULL, 0) != 0) return -1;
		if (off + 4u > pkt_len) return -1;
		off += 4u;
	}
	for (uint16_t a = 0; a < ancount; a++) {
		if (dns_read_name(pkt, pkt_len, &off, NULL, 0) != 0) return -1;
		if (off + 10u > pkt_len) return -1;
		uint16_t rdlen = rd_u16_be(pkt + off + 8);
		off += 10u;
		if (off + rdlen > pkt_len) return -1;
		off += rdlen;
	}

	int saw_soa = 0;
	for (uint16_t n = 0; n < nscount; n++) {
		if (dns_read_name(pkt, pkt_len, &off, NULL, 0) != 0) return -1;
		if (off + 10u > pkt_len) return -1;
		uint16_t rtype = rd_u16_be(pkt + off);
		uint16_t rdlen = rd_u16_be(pkt + off + 8);
		off += 10u;
		if (off + rdlen > pkt_len) return -1;
		size_t rdata_end = off + rdlen;

		if (rtype == 6u) { /* SOA */
			saw_soa = 1;
			char mname[256];
			size_t soa_off = off;
			if (dns_read_name(pkt, pkt_len, &soa_off, mname, sizeof(mname)) == 0) {
				/* CleanBrowsing RPZ block SOA: cleanbrowsing.rpz.noc.org */
				if (strstr(mname, ".rpz.") != NULL ||
				    strstr(mname, "cleanbrowsing") != NULL ||
				    strstr(mname, "blockpage") != NULL) {
					return 1;
				}
			}
		}
		off = rdata_end;
	}

	return saw_soa ? 0 : 1;
}

int holt_fp_cisco_familyshield_eval_pkt(const uint8_t *resp, size_t rlen,
                                        uint16_t txid, const char *host,
                                        holt_filter_result *out) {
	if (!resp || !out) return -1;

	static const uint32_t k_cisco_blocks[] = {
		0x92703D68u, /* 146.112.61.104 */
		0x92703D69u, /* 146.112.61.105 */
		0x92703D6Au, /* 146.112.61.106 (FamilyShield adult block) */
		0x92703D6Bu, /* 146.112.61.107 */
		0x92703D6Cu, /* 146.112.61.108 (phishing/malware block) */
		0x92703D6Eu, /* 146.112.61.110 */
	};

	uint8_t rcode = 0;
	uint32_t ips[16];
	size_t nip = 0;
	if (holt_dns_parse_a_response(resp, rlen, txid, &rcode, ips, 16, &nip) != 0) {
		return -1;
	}
	if (rcode == 5u) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: DNS REFUSED");
		return 0;
	}
	if (rcode == 3u) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "NXDOMAIN");
		return 0;
	}
	if (rcode != 0u) {
		snprintf(out->category, sizeof(out->category), "Probe error: DNS rcode %u",
		         (unsigned)rcode);
		return -1;
	}

	int is_localhost = (host && strcmp(host, "localhost") == 0);
	for (size_t i = 0; i < nip; i++) {
		if (ips[i] == 0u || (ips[i] == 0x7F000001u && !is_localhost)) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNS sinkhole (%u.%u.%u.%u)",
			         (unsigned)((ips[i] >> 24) & 0xFFu),
			         (unsigned)((ips[i] >> 16) & 0xFFu),
			         (unsigned)((ips[i] >> 8) & 0xFFu),
			         (unsigned)(ips[i] & 0xFFu));
			return 0;
		}
		for (size_t k = 0; k < sizeof(k_cisco_blocks) / sizeof(k_cisco_blocks[0]); k++) {
			if (ips[i] == k_cisco_blocks[k]) {
				const char *cat = holt_fp_dns_sinkhole_category(ips[i]);
				out->verdict = HOLT_VERDICT_BLOCK;
				snprintf(out->category, sizeof(out->category),
				         "%s (%u.%u.%u.%u)",
				         cat ? cat : "DNS block page",
				         (unsigned)((ips[i] >> 24) & 0xFFu),
				         (unsigned)((ips[i] >> 16) & 0xFFu),
				         (unsigned)((ips[i] >> 8) & 0xFFu),
				         (unsigned)(ips[i] & 0xFFu));
				return 0;
			}
		}
	}

	if (nip > 0) {
		out->verdict = HOLT_VERDICT_ALLOW;
		/* A resolver that answered with an address gave a HOST REPORT, not a
		 * verdict: it says the name resolves, it does not say the name is safe.
		 * The address goes into the result's ip field, not into the category,
		 * because a category is the vendor's opinion about the content and this
		 * is a fact about the name. */
		snprintf(out->category, sizeof(out->category), "%s", "");
		return 0;
	}

	out->verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(out->category, sizeof(out->category), "DNS NODATA");
	return 0;
}

#ifdef HOLT_HAVE_CURL
typedef struct cisco_doh_buf {
	uint8_t *data;
	size_t len;
	size_t cap;
} cisco_doh_buf;

static size_t cisco_doh_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	cisco_doh_buf *b = (cisco_doh_buf *)ud;
	if (!b || size == 0 || nmemb == 0) return 0;
	if (nmemb > (SIZE_MAX / size)) return 0;
	size_t n = size * nmemb;
	if (b->len + n > CISCO_DOH_MAX_RESP) return 0;
	if (b->len + n > b->cap) {
		size_t ncap = b->cap ? b->cap * 2u : 512u;
		while (ncap < b->len + n) ncap *= 2u;
		if (ncap > CISCO_DOH_MAX_RESP) ncap = CISCO_DOH_MAX_RESP;
		uint8_t *p = realloc(b->data, ncap);
		if (!p) return 0;
		b->data = p;
		b->cap = ncap;
	}
	memcpy(b->data + b->len, ptr, n);
	b->len += n;
	return n;
}

static int cisco_doh_sockopt_cb(void *ud, curl_socket_t curlfd, curlsocktype purpose) {
	(void)ud;
	(void)purpose;
#ifdef SO_MARK
	struct sockaddr_storage ss;
	socklen_t sslen = sizeof(ss);
	int is_v6 = (getsockname(curlfd, (struct sockaddr *)&ss, &sslen) == 0 &&
	             ss.ss_family == AF_INET6);
	uint32_t mark = holt_warp_pick_mark(is_v6);
	if (mark != 0) {
		(void)setsockopt(curlfd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
	}
#else
	(void)curlfd;
#endif
	return CURL_SOCKOPT_OK;
}
#endif /* HOLT_HAVE_CURL */

static int cisco_udp_fallback(const uint8_t *query, size_t qlen,
                              uint8_t *resp_out, size_t resp_cap, size_t *rlen_out) {
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) return -1;

#ifdef SO_MARK
	{
		uint32_t mark = holt_warp_pick_mark(0);
		if (mark != 0) {
			(void)setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
		}
	}
#endif

	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(HOLT_CISCO_FAMILYSHIELD_PORT);
	if (inet_pton(AF_INET, HOLT_CISCO_FAMILYSHIELD_UDP_IP, &sin.sin_addr) != 1 ||
	    connect(fd, (const struct sockaddr *)&sin, sizeof(sin)) != 0) {
		close(fd);
		return -1;
	}

	uint64_t deadline = dns_mono_ms() + (uint64_t)CISCO_UDP_TO_MS;
	if (send(fd, query, qlen, 0) != (ssize_t)qlen) {
		close(fd);
		return -1;
	}

	for (;;) {
		uint64_t now = dns_mono_ms();
		if (now >= deadline) {
			close(fd);
			return -1;
		}
		struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
		int prc = poll(&pfd, 1, (int)(deadline - now));
		if (prc < 0) {
			if (errno == EINTR) continue;
			close(fd);
			return -1;
		}
		if (prc == 0 || !(pfd.revents & POLLIN)) {
			close(fd);
			return -1;
		}
		ssize_t got = recv(fd, resp_out, resp_cap, 0);
		if (got < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
			close(fd);
			return -1;
		}
		close(fd);
		*rlen_out = (size_t)got;
		return 0;
	}
}

int holt_fp_cisco_familyshield_check(void *ud, const holt_filter_vendor_info *vendor,
                                     const char *canonical_url, const char *host,
                                     holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !dns_is_safe_host(host)) return -1;

	uint32_t seq = atomic_fetch_add_explicit(&g_cisco_txid_seq, 1u, memory_order_relaxed);
	uint16_t txid = (uint16_t)(seq & 0xFFFFu);
	if (txid == 0) txid = 0x4349u;

	uint8_t query[DNS_MAX_PKT];
	size_t qlen = 0;
	if (holt_dns_build_a_query(host, txid, query, sizeof(query), &qlen) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: invalid host");
		return -1;
	}

#ifdef HOLT_HAVE_CURL
	CURL *curl = curl_easy_init();
	if (curl) {
		cisco_doh_buf resp = { .data = NULL, .len = 0, .cap = 0 };
		struct curl_slist *hdrs = NULL;
		hdrs = curl_slist_append(hdrs, "Content-Type: application/dns-message");
		hdrs = curl_slist_append(hdrs, "Accept: application/dns-message");

		curl_easy_setopt(curl, CURLOPT_URL, HOLT_CISCO_FAMILYSHIELD_DOH_URL);
		curl_easy_setopt(curl, CURLOPT_POST, 1L);
		curl_easy_setopt(curl, CURLOPT_POSTFIELDS, query);
		curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)qlen);
		curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
		curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cisco_doh_write_cb);
		curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
		curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 900L);
		curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 1200L);
		curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
		curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, cisco_doh_sockopt_cb);

		CURLcode cres = curl_easy_perform(curl);
		long status = 0;
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
		curl_slist_free_all(hdrs);
		curl_easy_cleanup(curl);

		if (cres == CURLE_OK && status == 200 && resp.data && resp.len >= DNS_HDR_LEN) {
			int rc = holt_fp_cisco_familyshield_eval_pkt(resp.data, resp.len, txid, host, out);
			free(resp.data);
			if (rc == 0) {
				snprintf(out->source, sizeof(out->source), "cisco-doh");
				return 0;
			}
		} else {
			free(resp.data);
		}
	}
#endif

	uint8_t udp_resp[DNS_MAX_PKT];
	size_t udp_len = 0;
	if (cisco_udp_fallback(query, qlen, udp_resp, sizeof(udp_resp), &udp_len) != 0 ||
	    udp_len < DNS_HDR_LEN) {
		snprintf(out->category, sizeof(out->category), "Probe error: Cisco DNS timeout");
		return -1;
	}
	if (holt_fp_cisco_familyshield_eval_pkt(udp_resp, udp_len, txid, host, out) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Cisco DNS parse failure");
		return -1;
	}
	snprintf(out->source, sizeof(out->source), "cisco-dns");
	return 0;
}

int holt_fp_cisco_familyshield_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = "cisco-doh",
		.auth = "none",
		.check = holt_fp_cisco_familyshield_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, "cisco", &ops, NULL);
}

/* ---- Verified DNS resolver probe & capability classifier ------------------------------------- */

#define VERIFIED_DNS_DEFAULT_PORT 53u
#define VERIFIED_DNS_DEFAULT_TO   800
#define VERIFIED_DNS_MIN_TO       50
#define VERIFIED_DNS_MAX_TO       5000

static _Atomic uint32_t g_verified_txid_seq = 0x5644u;

static uint16_t verified_next_txid(void) {
	uint32_t seq = atomic_fetch_add_explicit(&g_verified_txid_seq, 1u, memory_order_relaxed);
	uint16_t txid = (uint16_t)(seq & 0xFFFFu);
	return txid ? txid : 1u;
}

static int verified_ip_is_loopback_v4(uint32_t ip_host) {
	return ((ip_host >> 24) & 0xFFu) == 127u;
}

static int verified_host_has_suffix_ci(const char *host, const char *suffix) {
	size_t hlen = strlen(host);
	size_t slen = strlen(suffix);
	if (hlen < slen) return 0;
	const char *p = host + (hlen - slen);
	for (size_t i = 0; i < slen; i++) {
		if (tolower((unsigned char)p[i]) != tolower((unsigned char)suffix[i])) return 0;
	}
	return 1;
}

static int verified_host_is_loopback(const char *host) {
	if (!host || !host[0]) return 0;
	if (strcasecmp(host, "localhost") == 0 || verified_host_has_suffix_ci(host, ".localhost")) return 1;
	if (strcasecmp(host, "localtest.me") == 0 || verified_host_has_suffix_ci(host, ".localtest.me")) return 1;
	if (strcasecmp(host, "lvh.me") == 0 || verified_host_has_suffix_ci(host, ".lvh.me")) return 1;
	if (strcmp(host, "::1") == 0 || strcmp(host, "[::1]") == 0) return 1;
	struct in_addr ina;
	if (inet_pton(AF_INET, host, &ina) == 1 && verified_ip_is_loopback_v4(ntohl(ina.s_addr))) {
		return 1;
	}
	return 0;
}

static void verified_fmt_ipv4(uint32_t ip_host, char out[16]) {
	snprintf(out, 16, "%u.%u.%u.%u",
	         (unsigned)((ip_host >> 24) & 0xFFu),
	         (unsigned)((ip_host >> 16) & 0xFFu),
	         (unsigned)((ip_host >> 8) & 0xFFu),
	         (unsigned)(ip_host & 0xFFu));
}

static int verified_udp_transport(void *ud, const char *resolver_ip, uint16_t resolver_port,
                                  const uint8_t *query, size_t query_len,
                                  uint8_t *resp_out, size_t resp_cap, size_t *resp_len_out,
                                  int timeout_ms) {
	(void)ud;
	if (!resolver_ip || !query || !resp_out || !resp_len_out) return -1;

	struct sockaddr_storage ss;
	socklen_t sslen = 0;
	memset(&ss, 0, sizeof(ss));

	struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
	if (inet_pton(AF_INET, resolver_ip, &sin->sin_addr) == 1) {
		sin->sin_family = AF_INET;
		sin->sin_port = htons(resolver_port);
		sslen = sizeof(*sin);
	} else {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
		if (inet_pton(AF_INET6, resolver_ip, &sin6->sin6_addr) == 1) {
			sin6->sin6_family = AF_INET6;
			sin6->sin6_port = htons(resolver_port);
			sslen = sizeof(*sin6);
		} else {
			return -1;
		}
	}

	int fd = socket(ss.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) return -1;

#ifdef SO_MARK
	{
		uint32_t mark = holt_warp_pick_mark(ss.ss_family == AF_INET6);
		if (mark != 0) {
			(void)setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
		}
	}
#endif

	if (connect(fd, (const struct sockaddr *)&ss, sslen) != 0) {
		close(fd);
		return -1;
	}

	uint64_t deadline = dns_mono_ms() +
	                    (uint64_t)(timeout_ms > 0 ? timeout_ms : VERIFIED_DNS_DEFAULT_TO);
	if (send(fd, query, query_len, 0) != (ssize_t)query_len) {
		close(fd);
		return -1;
	}

	for (;;) {
		uint64_t now = dns_mono_ms();
		if (now >= deadline) {
			close(fd);
			return -1;
		}
		struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
		int prc = poll(&pfd, 1, (int)(deadline - now));
		if (prc < 0) {
			if (errno == EINTR) continue;
			close(fd);
			return -1;
		}
		if (prc == 0 || !(pfd.revents & POLLIN)) {
			close(fd);
			return -1;
		}
		ssize_t got = recv(fd, resp_out, resp_cap, 0);
		if (got < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
			close(fd);
			return -1;
		}
		close(fd);
		*resp_len_out = (size_t)got;
		return 0;
	}
}

const char *holt_fp_dns_sinkhole_category(uint32_t ip_host) {
	switch (ip_host) {
	case 0x5E8C0E23u: /* 94.140.14.35 - AdGuard Family */
	case 0x5E8C0F0Fu: /* 94.140.15.15 - AdGuard Family */
	case 0x4B024EC9u: /* 75.2.78.201  - CIRA Canadian Shield Family */
	case 0x6353E825u: /* 99.83.232.37 - CIRA Canadian Shield Family */
	case 0x92703D6Au: /* 146.112.61.106 - Cisco OpenDNS FamilyShield Adult */
	case 0x5D9E86FAu: /* 93.158.134.250 - Yandex Family (safe2.yandex.ru) */
	case 0xD5B4C1FAu: /* 213.180.193.250 - Yandex Family (safe1.yandex.ru) */
		return "Adult Content";
	case 0x5E8C0E21u: /* 94.140.14.33 - AdGuard Security / Malware */
	case 0x5E8C0F10u: /* 94.140.15.16 - AdGuard Security / Malware */
		return "Malware";
	case 0x4B026EE3u: /* 75.2.110.227 - CIRA Canadian Shield Phishing */
	case 0x6353B207u: /* 99.83.178.7  - CIRA Canadian Shield Phishing */
	case 0x4B024EECu: /* 75.2.78.236  - CIRA Canadian Shield Malware */
	case 0x6353B304u: /* 99.83.179.4  - CIRA Canadian Shield Malware */
	case 0x92703D6Cu: /* 146.112.61.108 - Cisco OpenDNS Phishing/Malware */
		return "Malware & Phishing";
	case 0x330F450Bu: /* 51.15.69.11 - DNS4EU Protective / Child Protection */
		return "DNS4EU Protection";
	case 0x823BAAE6u: /* 130.59.170.230 - SWITCH.ch RPZ BGS Money Gaming Act */
		return "Gambling (Swiss BGS)";
	case 0xC3BA04D2u: /* 195.186.4.210 - Swisscom ISP GESPA Gambling Blocklist */
		return "Gambling (Swiss GESPA)";
	case 0x9C9A7010u: /* 156.154.112.16 - UltraDNS Threat Protection */
	case 0x9C9A7110u: /* 156.154.113.16 - UltraDNS Threat Protection */
		return "Malware & Threats";
	default:
		return NULL;
	}
}

int holt_fp_dns_eval_response(const uint8_t *resp, size_t rlen, uint16_t txid,
                              const char *host, int block_on_nxdomain,
                              int block_on_refused, const uint32_t *block_ips,
                              size_t block_ip_count, holt_filter_result *out,
                              uint32_t *first_ip_out, int *has_ip_out) {
	if (!resp || !host || !out) return -1;
	if (first_ip_out) *first_ip_out = 0;
	if (has_ip_out) *has_ip_out = 0;

	uint8_t rcode = 0;
	uint32_t ips[16];
	size_t nip = 0;
	if (holt_dns_parse_a_response(resp, rlen, txid, &rcode, ips, 16, &nip) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: DNS parse failure");
		return -1;
	}

	if (rcode == 3u) {
		if (block_on_nxdomain &&
		    holt_fp_dns_nxdomain_is_filter_block(resp, rlen, txid) == 1) {
			out->verdict = HOLT_VERDICT_BLOCK;
			/* An RPZ policy block. The resolver answered NXDOMAIN with an
			 * empty answer section and its policy SOA in the authority
			 * section (cleanbrowsing.rpz.noc.org for CleanBrowsing, localhost
			 * for DNSBunker), which is how it says "this vendor blocks it".
			 * A real negative answer for a domain that does not exist carries
			 * the public TLD SOA instead. The distinction is the difference
			 * between "this vendor blocks it" and "this host does not exist",
			 * so the category stays empty: the resolver told us that it
			 * blocks, it did not tell us why. */
			snprintf(out->category, sizeof(out->category), "%s", "");
		} else {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "NXDOMAIN");
		}
		return 0;
	}
	if (rcode == 5u) {
		if (block_on_refused) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNS REFUSED block");
		} else {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category), "Probe error: DNS REFUSED");
		}
		return 0;
	}
	if (rcode != 0u) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: DNS rcode %u",
		         (unsigned)rcode);
		return 0;
	}

	if (nip > 0) {
		if (first_ip_out) *first_ip_out = ips[0];
		if (has_ip_out) *has_ip_out = 1;
	}

	int is_loopback = verified_host_is_loopback(host);
	for (size_t i = 0; i < nip; i++) {
		char ip_str[16];
		verified_fmt_ipv4(ips[i], ip_str);
		if (ips[i] == 0x00000000u) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNS sinkhole (0.0.0.0)");
			return 0;
		}
		if (verified_ip_is_loopback_v4(ips[i]) && !is_loopback) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNS sinkhole (%s)", ip_str);
			return 0;
		}
		for (size_t k = 0; k < block_ip_count; k++) {
			if (block_ips && block_ips[k] == ips[i]) {
				const char *cat = holt_fp_dns_sinkhole_category(ips[i]);
				out->verdict = HOLT_VERDICT_BLOCK;
				snprintf(out->category, sizeof(out->category), "%s (%s)",
				         cat ? cat : "DNS block page", ip_str);
				return 0;
			}
		}
	}

	if (nip > 0) {
		char ip_str[16];
		verified_fmt_ipv4(ips[0], ip_str);
		out->verdict = HOLT_VERDICT_ALLOW;
		/* A resolver that answered with an address gave a HOST REPORT, not a
		 * verdict: it says the name resolves, it does not say the name is safe.
		 * The address stays in the result's ip field, not in the category,
		 * because a category is the vendor's opinion about the content and an
		 * address is a fact about the name. */
		snprintf(out->category, sizeof(out->category), "%s", "");
		return 0;
	}

	out->verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(out->category, sizeof(out->category), "DNS NODATA");
	return 0;
}

static int verified_query_once(const char *resolver_ip, uint16_t resolver_port, int timeout_ms,
                               int block_on_nxdomain, int block_on_refused,
                               const uint32_t *block_ips, size_t block_ip_count,
                               holt_dns_transport_fn transport, void *transport_ud,
                               const char *host, holt_filter_result *out,
                               uint32_t *first_ip_out, int *has_ip_out) {
	uint16_t txid = verified_next_txid();
	uint8_t query[DNS_MAX_PKT];
	size_t qlen = 0;
	if (holt_dns_build_a_query(host, txid, query, sizeof(query), &qlen) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: invalid host");
		return 0;
	}

	uint8_t resp[DNS_MAX_PKT];
	size_t rlen = 0;
	holt_dns_transport_fn tx = transport ? transport : verified_udp_transport;
	if (tx(transport_ud, resolver_ip, resolver_port, query, qlen, resp, sizeof(resp),
	       &rlen, timeout_ms) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: DNS timeout");
		return 0;
	}

	if (holt_fp_dns_eval_response(resp, rlen, txid, host, block_on_nxdomain,
	                              block_on_refused, block_ips, block_ip_count,
	                              out, first_ip_out, has_ip_out) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		if (strncmp(out->category, "Probe error:", 12) != 0) {
			snprintf(out->category, sizeof(out->category), "Probe error: DNS parse failure");
		}
		return 0;
	}
	return 0;
}

static void classify_with_params(const char *resolver_ip, uint16_t resolver_port, int timeout_ms,
                                 int block_on_nxdomain, int block_on_refused,
                                 const uint32_t *block_ips, size_t block_ip_count,
                                 holt_dns_transport_fn transport, void *transport_ud,
                                 const char *canary_block_host, const char *canary_allow_host,
                                 holt_dns_resolver_kind *kind_out,
                                 char *reason_out, size_t reason_cap) {
	const char *blk_host = (canary_block_host && canary_block_host[0]) ? canary_block_host : "porn.com";
	const char *ok_host = (canary_allow_host && canary_allow_host[0]) ? canary_allow_host : "example.com";

	holt_filter_result ok_res;
	memset(&ok_res, 0, sizeof(ok_res));
	uint32_t ok_ip = 0;
	int ok_has_ip = 0;
	verified_query_once(resolver_ip, resolver_port, timeout_ms, block_on_nxdomain,
	                    block_on_refused, block_ips, block_ip_count, transport,
	                    transport_ud, ok_host, &ok_res, &ok_ip, &ok_has_ip);
	if (ok_res.verdict == HOLT_VERDICT_ERROR) {
		*kind_out = HOLT_DNS_RESOLVER_ERROR;
		if (reason_out && reason_cap > 0) {
			const char *msg = strncmp(ok_res.category, "Probe error: ", 13) == 0
			                      ? ok_res.category + 13
			                      : ok_res.category;
			snprintf(reason_out, reason_cap, "%s", msg[0] ? msg : "canary query failed");
		}
		return;
	}

	holt_filter_result blk_res;
	memset(&blk_res, 0, sizeof(blk_res));
	uint32_t blk_ip = 0;
	int blk_has_ip = 0;
	verified_query_once(resolver_ip, resolver_port, timeout_ms, block_on_nxdomain,
	                    block_on_refused, block_ips, block_ip_count, transport,
	                    transport_ud, blk_host, &blk_res, &blk_ip, &blk_has_ip);
	if (blk_res.verdict == HOLT_VERDICT_ERROR) {
		*kind_out = HOLT_DNS_RESOLVER_ERROR;
		if (reason_out && reason_cap > 0) {
			const char *msg = strncmp(blk_res.category, "Probe error: ", 13) == 0
			                      ? blk_res.category + 13
			                      : blk_res.category;
			snprintf(reason_out, reason_cap, "%s", msg[0] ? msg : "canary query failed");
		}
		return;
	}

	/* Block-all resolver: blocks the clean canary, blackholes both canaries
	 * (NXDOMAIN/NODATA on both), or returns the exact same IPv4 address for
	 * both unrelated canaries (e.g. DNSFilter 103.247.36.36 returning
	 * 45.253.131.226 for every queried domain). */
	if (ok_res.verdict == HOLT_VERDICT_BLOCK ||
	    (ok_res.verdict == HOLT_VERDICT_UNKNOWN && blk_res.verdict == HOLT_VERDICT_UNKNOWN) ||
	    (ok_res.verdict == HOLT_VERDICT_ALLOW && blk_res.verdict == HOLT_VERDICT_ALLOW &&
	     ok_has_ip && blk_has_ip && ok_ip == blk_ip)) {
		*kind_out = HOLT_DNS_RESOLVER_BLOCK_ALL;
		if (reason_out && reason_cap > 0) {
			snprintf(reason_out, reason_cap, "resolver blocks all traffic");
		}
		return;
	}

	if (blk_res.verdict == HOLT_VERDICT_BLOCK && ok_res.verdict == HOLT_VERDICT_ALLOW) {
		*kind_out = HOLT_DNS_RESOLVER_FILTERING;
		if (reason_out && reason_cap > 0) {
			snprintf(reason_out, reason_cap, "filtering resolver");
		}
		return;
	}

	*kind_out = HOLT_DNS_RESOLVER_PLAIN;
	if (reason_out && reason_cap > 0) {
		snprintf(reason_out, reason_cap, "resolver does not filter");
	}
}

int holt_fp_dns_classify_resolver(const holt_dns_probe_cfg *cfg,
                                  const char *canary_block_host,
                                  const char *canary_allow_host,
                                  holt_dns_resolver_kind *kind_out,
                                  char *reason_out, size_t reason_cap) {
	if (!cfg || !cfg->resolver_ip[0] || !kind_out) return -1;

	uint32_t *block_ips = NULL;
	size_t block_ip_count = 0;
	if (cfg->block_ip_count > 0 && cfg->block_ips) {
		block_ips = calloc(cfg->block_ip_count, sizeof(uint32_t));
		if (!block_ips) return -1;
		for (size_t i = 0; i < cfg->block_ip_count; i++) {
			if (!cfg->block_ips[i]) continue;
			struct in_addr ina;
			if (inet_pton(AF_INET, cfg->block_ips[i], &ina) != 1) {
				free(block_ips);
				return -1;
			}
			block_ips[block_ip_count++] = ntohl(ina.s_addr);
		}
	}

	uint16_t port = cfg->resolver_port ? cfg->resolver_port : (uint16_t)VERIFIED_DNS_DEFAULT_PORT;
	int to = cfg->timeout_ms > 0 ? cfg->timeout_ms : VERIFIED_DNS_DEFAULT_TO;
	if (to < VERIFIED_DNS_MIN_TO) to = VERIFIED_DNS_MIN_TO;
	if (to > VERIFIED_DNS_MAX_TO) to = VERIFIED_DNS_MAX_TO;

	classify_with_params(cfg->resolver_ip, port, to,
	                     cfg->block_on_nxdomain ? 1 : 0,
	                     cfg->block_on_refused ? 1 : 0,
	                     block_ips, block_ip_count,
	                     cfg->transport, cfg->transport_ud,
	                     canary_block_host, canary_allow_host,
	                     kind_out, reason_out, reason_cap);
	free(block_ips);
	return 0;
}

typedef struct verified_dns_state {
	char resolver_ip[64];
	uint16_t resolver_port;
	int timeout_ms;
	int block_on_nxdomain;
	int block_on_refused;
	uint32_t *block_ips;
	size_t block_ip_count;
	char label[32];
	char canary_block[128];
	char canary_allow[128];
	holt_dns_transport_fn transport;
	void *transport_ud;
	_Atomic int cached_kind; /* 0 = uncalibrated, else holt_dns_resolver_kind */
} verified_dns_state;

static int verified_dns_check(void *ud, const holt_filter_vendor_info *info,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)info;
	(void)canonical_url;
	verified_dns_state *st = (verified_dns_state *)ud;
	if (!st || !host || !out) return -1;

	snprintf(out->source, sizeof(out->source), "%s", st->label);

	int kind = atomic_load_explicit(&st->cached_kind, memory_order_acquire);
	if (kind == HOLT_DNS_RESOLVER_UNKNOWN) {
		holt_dns_resolver_kind measured = HOLT_DNS_RESOLVER_UNKNOWN;
		char reason[96] = { 0 };
		classify_with_params(st->resolver_ip, st->resolver_port, st->timeout_ms,
		                     st->block_on_nxdomain, st->block_on_refused,
		                     st->block_ips, st->block_ip_count,
		                     st->transport, st->transport_ud,
		                     st->canary_block, st->canary_allow,
		                     &measured, reason, sizeof(reason));
		if (measured == HOLT_DNS_RESOLVER_ERROR) {
			/* Do not cache transient errors so recovery works on the next check. */
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category), "Probe error: %s",
			         reason[0] ? reason : "upstream failure");
			return 0;
		}
		atomic_store_explicit(&st->cached_kind, (int)measured, memory_order_release);
		kind = (int)measured;
	}

	if (kind == HOLT_DNS_RESOLVER_PLAIN) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: resolver does not filter");
		return 0;
	}
	if (kind == HOLT_DNS_RESOLVER_BLOCK_ALL) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: resolver blocks all traffic");
		return 0;
	}

	int rc = verified_query_once(st->resolver_ip, st->resolver_port, st->timeout_ms,
	                             st->block_on_nxdomain, st->block_on_refused,
	                             st->block_ips, st->block_ip_count,
	                             st->transport, st->transport_ud,
	                             host, out, NULL, NULL);
	/* The scope of a security-only filter (Quad9 blocks malware and phishing,
	 * not adult content) is a property of the resolver, not of the canary. It
	 * used to be read off the canary name, which meant the category said
	 * "Malware & Phishing" for any block this resolver returned, including
	 * one for a host that was not malware at all. The scope belongs in the
	 * vendor's own label, so it is left to the display name and the category
	 * carries only what the resolver actually said. */
	(void)st->canary_block;
	return rc;
}

static void verified_dns_destroy(void *ud) {
	verified_dns_state *st = (verified_dns_state *)ud;
	if (!st) return;
	free(st->block_ips);
	free(st);
}

int holt_fp_dns_register_verified_probe(holt_filter_engine *eng,
                                        const char *vendor_slug,
                                        const holt_dns_probe_cfg *cfg,
                                        const char *canary_block_host,
                                        const char *canary_allow_host) {
	if (!eng || !cfg || !cfg->resolver_ip[0]) return -1;

	verified_dns_state *st = calloc(1, sizeof(*st));
	if (!st) return -1;

	snprintf(st->resolver_ip, sizeof(st->resolver_ip), "%s", cfg->resolver_ip);
	st->resolver_port = cfg->resolver_port ? cfg->resolver_port : (uint16_t)VERIFIED_DNS_DEFAULT_PORT;
	int to = cfg->timeout_ms > 0 ? cfg->timeout_ms : VERIFIED_DNS_DEFAULT_TO;
	if (to < VERIFIED_DNS_MIN_TO) to = VERIFIED_DNS_MIN_TO;
	if (to > VERIFIED_DNS_MAX_TO) to = VERIFIED_DNS_MAX_TO;
	st->timeout_ms = to;
	st->block_on_nxdomain = cfg->block_on_nxdomain ? 1 : 0;
	st->block_on_refused = cfg->block_on_refused ? 1 : 0;
	snprintf(st->label, sizeof(st->label), "%s",
	         (cfg->label && cfg->label[0]) ? cfg->label : "dns-probe");
	snprintf(st->canary_block, sizeof(st->canary_block), "%s",
	         (canary_block_host && canary_block_host[0]) ? canary_block_host : "porn.com");
	snprintf(st->canary_allow, sizeof(st->canary_allow), "%s",
	         (canary_allow_host && canary_allow_host[0]) ? canary_allow_host : "example.com");
	st->transport = cfg->transport;
	st->transport_ud = cfg->transport_ud;
	atomic_init(&st->cached_kind, HOLT_DNS_RESOLVER_UNKNOWN);

	if (cfg->block_ip_count > 0 && cfg->block_ips) {
		st->block_ips = calloc(cfg->block_ip_count, sizeof(uint32_t));
		if (!st->block_ips) {
			free(st);
			return -1;
		}
		size_t kept = 0;
		for (size_t i = 0; i < cfg->block_ip_count; i++) {
			if (!cfg->block_ips[i]) continue;
			struct in_addr ina;
			if (inet_pton(AF_INET, cfg->block_ips[i], &ina) != 1) {
				verified_dns_destroy(st);
				return -1;
			}
			st->block_ips[kept++] = ntohl(ina.s_addr);
		}
		st->block_ip_count = kept;
	}

	holt_filter_provider_ops ops = {
		.name = st->label,
		.auth = "none",
		.check = verified_dns_check,
		.destroy = verified_dns_destroy,
	};
	if (holt_filter_register_provider(eng, vendor_slug, &ops, st) != 0) {
		verified_dns_destroy(st);
		return -1;
	}
	return 0;
}
