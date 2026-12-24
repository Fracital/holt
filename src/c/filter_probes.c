/*
 * src/c/filter_probes.c - Pure C11 UDP DNS wire-protocol filter probe.
 *
 * Builds and parses RFC 1035 A-record queries directly over non-blocking UDP sockets bounded
 * by poll() (or an injectable mock transport callback for deterministic tests). Detects DNS
 * filter sinkholes (0.0.0.0, 127.0.0.1 for non-localhost hosts), REFUSED, optional NXDOMAIN,
 * and caller-configured block-page IPv4 addresses.
 *
 * Deliberately avoids blocking getaddrinfo() and never caches transient network errors:
 * transport/parse failures and non-block DNS error rcodes return -1 so filter_check.c emits
 * HOLT_VERDICT_ERROR without populating L1/L2 caches.
 */
#include "holt/filter_check.h"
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

#define DNS_MAX_PACKET   512u
#define DNS_HEADER_LEN   12u
#define DNS_DEFAULT_PORT 53u
#define DNS_DEFAULT_TO   800
#define DNS_MIN_TO       50
#define DNS_MAX_TO       5000

static _Atomic uint32_t g_txid_seq = 1u;

typedef struct dns_probe_state {
	char resolver_ip[64];
	uint16_t resolver_port;
	int timeout_ms;
	int block_on_nxdomain;
	int block_on_refused;
	uint32_t *block_ips; // Host byte order
	size_t block_ip_count;
	char label[32];
	holt_dns_transport_fn transport;
	void *transport_ud;
} dns_probe_state;

static uint64_t mono_now_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint16_t read_u16_be(const uint8_t *p) {
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void write_u16_be(uint8_t *p, uint16_t v) {
	p[0] = (uint8_t)((v >> 8) & 0xFFu);
	p[1] = (uint8_t)(v & 0xFFu);
}

static uint32_t read_u32_be(const uint8_t *p) {
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void format_ipv4(uint32_t ip_host, char out[16]) {
	snprintf(out, 16, "%u.%u.%u.%u",
	         (unsigned)((ip_host >> 24) & 0xFFu),
	         (unsigned)((ip_host >> 16) & 0xFFu),
	         (unsigned)((ip_host >> 8) & 0xFFu),
	         (unsigned)(ip_host & 0xFFu));
}

int holt_dns_build_a_query(const char *host, uint16_t txid, uint8_t *out, size_t cap,
                           size_t *len_out) {
	if (!host || !out || !len_out) return -1;
	size_t hlen = strlen(host);
	while (hlen > 0 && host[hlen - 1] == '.') hlen--;
	if (hlen == 0 || hlen > 253u) return -1;

	// Reject IPv4/bracketed IPv6 literals or illegal DNS label characters.
	if (host[0] == '[') return -1;
	char hbuf[256];
	memcpy(hbuf, host, hlen);
	hbuf[hlen] = '\0';
	struct in_addr ina;
	if (inet_pton(AF_INET, hbuf, &ina) == 1) return -1;
	if (cap < DNS_HEADER_LEN + hlen + 6u) return -1;

	memset(out, 0, DNS_HEADER_LEN);
	write_u16_be(out, txid);
	write_u16_be(out + 2, 0x0100u); // Standard query, RD=1
	write_u16_be(out + 4, 1u);      // QDCOUNT=1

	size_t pos = DNS_HEADER_LEN;
	size_t i = 0;
	while (i < hlen) {
		size_t lstart = i;
		while (i < hlen && host[i] != '.') {
			unsigned char c = (unsigned char)host[i];
			if (!(isalnum(c) || c == '-' || c == '_')) return -1;
			i++;
		}
		size_t llen = i - lstart;
		if (llen == 0 || llen > 63u) return -1;
		if (pos + 1u + llen + 5u > cap) return -1;
		out[pos++] = (uint8_t)llen;
		memcpy(out + pos, host + lstart, llen);
		pos += llen;
		if (i < hlen && host[i] == '.') i++;
	}
	out[pos++] = 0x00u;         // Root label terminator
	write_u16_be(out + pos, 1u); // QTYPE = A
	pos += 2u;
	write_u16_be(out + pos, 1u); // QCLASS = IN
	pos += 2u;

	*len_out = pos;
	return 0;
}

static int skip_dns_name(const uint8_t *pkt, size_t pkt_len, size_t *off_inout) {
	size_t off = *off_inout;
	size_t cur = off;
	int jumped = 0;
	int jumps = 0;

	for (;;) {
		if (cur >= pkt_len) return -1;
		uint8_t len = pkt[cur];
		if (len == 0) {
			if (!jumped) *off_inout = cur + 1u;
			return 0;
		}
		if ((len & 0xC0u) == 0xC0u) {
			if (cur + 1u >= pkt_len) return -1;
			if (++jumps > 16) return -1; // Guard against compression pointer loops
			uint16_t ptr = (uint16_t)(((uint16_t)(len & 0x3Fu) << 8) | pkt[cur + 1u]);
			if (ptr >= pkt_len) return -1;
			if (!jumped) {
				*off_inout = cur + 2u;
				jumped = 1;
			}
			cur = ptr;
			continue;
		}
		if ((len & 0xC0u) != 0) return -1; // Reserved label type
		cur += 1u + (size_t)len;
		if (cur > pkt_len) return -1;
	}
}

int holt_dns_parse_a_response(const uint8_t *pkt, size_t pkt_len, uint16_t expected_txid,
                              uint8_t *rcode_out, uint32_t *ipv4_out, size_t ipv4_cap,
                              size_t *ipv4_count_out) {
	if (!pkt || pkt_len < DNS_HEADER_LEN || !rcode_out || !ipv4_count_out) return -1;

	uint16_t txid = read_u16_be(pkt);
	uint16_t flags = read_u16_be(pkt + 2);
	uint16_t qdcount = read_u16_be(pkt + 4);
	uint16_t ancount = read_u16_be(pkt + 6);

	if (txid != expected_txid) return -1;
	if ((flags & 0x8000u) == 0) return -1; // QR bit must indicate a response

	*rcode_out = (uint8_t)(flags & 0x000Fu);
	*ipv4_count_out = 0;

	size_t off = DNS_HEADER_LEN;
	for (uint16_t q = 0; q < qdcount; q++) {
		if (skip_dns_name(pkt, pkt_len, &off) != 0) return -1;
		if (off + 4u > pkt_len) return -1;
		off += 4u;
	}

	size_t found = 0;
	for (uint16_t a = 0; a < ancount; a++) {
		if (skip_dns_name(pkt, pkt_len, &off) != 0) return -1;
		if (off + 10u > pkt_len) return -1;
		uint16_t atype = read_u16_be(pkt + off);
		uint16_t aclass = read_u16_be(pkt + off + 2);
		uint16_t rdlen = read_u16_be(pkt + off + 8);
		off += 10u;
		if (off + rdlen > pkt_len) return -1;

		if (atype == 1u && aclass == 1u && rdlen == 4u) {
			if (ipv4_out && found < ipv4_cap) {
				ipv4_out[found] = read_u32_be(pkt + off);
			}
			found++;
		}
		off += rdlen;
	}

	*ipv4_count_out = (ipv4_out && found > ipv4_cap) ? ipv4_cap : found;
	return 0;
}

/*
 * Walk the answer section and report the A records, the CNAME targets and the
 * TXT payloads in the order the server sent them.
 *
 * Why this exists: a filtered resolver answers in one of two shapes. Either it
 * returns an ADDRESS verdict (a sinkhole IP, 0.0.0.0, or nothing at all) or
 * it returns a NAME verdict, where the category is spelled out in a CNAME or a
 * TXT record. OpenDNS FamilyShield does both at once for a malware name: the
 * answer section holds a CNAME to wicarmalware.nfshost.com followed by the
 * sinkhole A record. A parser that reads only the first record gets the CNAME
 * and never sees the address; one that reads only the last gets the address
 * and never sees the category. The order matters, so this returns all three
 * lists rather than collapsing them.
 */
/*
 * Read a domain name as dotted text into out.
 *
 * The name may be compressed (a pointer into the question section), so this
 * follows the pointer and joins the labels it finds there. It never writes more
 * than cap bytes including the terminator.
 */
static int read_dns_name_text(const uint8_t *pkt, size_t pkt_len, size_t *off_inout,
                               char *out, size_t cap) {
	if (!pkt || !off_inout || !out || cap == 0) return -1;
	size_t cur = *off_inout;
	size_t wrote = 0;
	int jumped = 0;
	int jumps = 0;

	for (;;) {
		if (cur >= pkt_len) return -1;
		uint8_t len = pkt[cur];
		if (len == 0) {
			if (!jumped) *off_inout = cur + 1u;
			out[wrote] = '\0';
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
		if (cur + 1u + (size_t)len > pkt_len) return -1;
		if (wrote > 0) {
			if (wrote + 1u >= cap) return -1;
			out[wrote++] = '.';
		}
		for (size_t i = 0; i < (size_t)len; i++) {
			if (wrote + 1u >= cap) return -1;
			out[wrote++] = (char)tolower((unsigned char)pkt[cur + 1u + i]);
		}
		cur += 1u + (size_t)len;
	}
}

int holt_dns_parse_answers(const uint8_t *pkt, size_t pkt_len, uint16_t expected_txid,
                            uint8_t *rcode_out, uint32_t *ipv4_out, size_t ipv4_cap,
                            size_t *ipv4_count_out, char *cname_out, size_t cname_cap,
                            char *txt_out, size_t txt_cap) {
	if (!pkt || pkt_len < DNS_HEADER_LEN || !rcode_out || !ipv4_count_out) return -1;

	uint16_t txid = read_u16_be(pkt);
	uint16_t flags = read_u16_be(pkt + 2);
	uint16_t qdcount = read_u16_be(pkt + 4);
	uint16_t ancount = read_u16_be(pkt + 6);

	if (txid != expected_txid) return -1;
	if ((flags & 0x8000u) == 0) return -1;

	*rcode_out = (uint8_t)(flags & 0x000Fu);
	*ipv4_count_out = 0;
	if (cname_out && cname_cap) cname_out[0] = '\0';
	if (txt_out && txt_cap) txt_out[0] = '\0';

	size_t off = DNS_HEADER_LEN;
	for (uint16_t q = 0; q < qdcount; q++) {
		if (skip_dns_name(pkt, pkt_len, &off) != 0) return -1;
		if (off + 4u > pkt_len) return -1;
		off += 4u;
	}

	size_t found = 0;
	for (uint16_t a = 0; a < ancount; a++) {
		if (skip_dns_name(pkt, pkt_len, &off) != 0) return -1;
		if (off + 10u > pkt_len) return -1;
		uint16_t atype = read_u16_be(pkt + off);
		uint16_t aclass = read_u16_be(pkt + off + 2);
		uint16_t rdlen = read_u16_be(pkt + off + 8);
		off += 10u;
		if (off + rdlen > pkt_len) return -1;

		if (atype == 1u && aclass == 1u && rdlen == 4u) {
			if (ipv4_out && found < ipv4_cap) {
				ipv4_out[found] = read_u32_be(pkt + off);
			}
			found++;
		} else if (atype == 5u && cname_out && cname_cap && cname_out[0] == '\0') {
			/* The first CNAME in the answer section is the one that names the
			 * blocked category. Later CNAMEs are the redirect chain. */
			size_t cpos = off;
			if (read_dns_name_text(pkt, pkt_len, &cpos, cname_out, cname_cap) != 0) {
				cname_out[0] = '\0';
			}
		} else if (atype == 16u && txt_out && txt_cap && txt_out[0] == '\0') {
			size_t tpos = off;
			size_t n = rdlen < (txt_cap - 1u) ? rdlen : (txt_cap - 1u);
			memcpy(txt_out, pkt + tpos, n);
			txt_out[n] = '\0';
			/* A TXT record is length-prefixed per string. Drop the prefix byte
			 * when the whole payload is a single string. */
			if (n > 0 && (size_t)(unsigned char)txt_out[0] == n - 1u) {
				memmove(txt_out, txt_out + 1, n - 1u);
				txt_out[n - 1u] = '\0';
			}
		}
		off += rdlen;
	}

	*ipv4_count_out = (ipv4_out && found > ipv4_cap) ? ipv4_cap : found;
	return 0;
}

static int udp_dns_transport(void *ud, const char *resolver_ip, uint16_t resolver_port,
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

	uint64_t total_ms = (uint64_t)(timeout_ms > 0 ? timeout_ms : DNS_DEFAULT_TO);
	uint64_t overall_deadline = mono_now_ms() + total_ms;
	uint64_t first_budget = total_ms / 2u;
	if (first_budget < 300u) first_budget = total_ms < 300u ? total_ms : 300u;

	for (int attempt = 0; attempt < 2; attempt++) {
		uint64_t now = mono_now_ms();
		if (now >= overall_deadline) return -1;
		uint64_t attempt_deadline = (attempt == 0 && (now + first_budget) < overall_deadline)
		                                ? (now + first_budget)
		                                : overall_deadline;

		int fd = socket(ss.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0) continue;

#ifdef SO_MARK
		// Attempt 0 routes via WARP; attempt 1 falls back to direct egress if a WARP tunnel drops UDP 53.
		if (attempt == 0) {
			uint32_t mark = holt_warp_pick_mark(ss.ss_family == AF_INET6);
			if (mark != 0) {
				(void)setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
			}
		}
#endif

		// connect() pins the UDP peer so recv() ignores unsolicited datagrams from other hosts.
		if (connect(fd, (const struct sockaddr *)&ss, sslen) != 0) {
			close(fd);
			continue;
		}

		ssize_t sent = send(fd, query, query_len, 0);
		if (sent != (ssize_t)query_len) {
			close(fd);
			continue;
		}

		for (;;) {
			now = mono_now_ms();
			if (now >= attempt_deadline) {
				close(fd);
				break;
			}
			int rem = (int)(attempt_deadline - now);
			struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
			int prc = poll(&pfd, 1, rem);
			if (prc < 0) {
				if (errno == EINTR) continue;
				close(fd);
				break;
			}
			if (prc == 0 || !(pfd.revents & POLLIN)) {
				close(fd);
				break;
			}
			ssize_t got = recv(fd, resp_out, resp_cap, 0);
			if (got < 0) {
				if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
				close(fd);
				break;
			}
			close(fd);
			*resp_len_out = (size_t)got;
			return 0;
		}
	}
	return -1;
}

static int ip_in_blocklist(const dns_probe_state *st, uint32_t ip_host) {
	for (size_t i = 0; i < st->block_ip_count; i++) {
		if (st->block_ips[i] == ip_host) return 1;
	}
	return 0;
}

static int ip_is_loopback_v4(uint32_t ip_host) {
	return ((ip_host >> 24) & 0xFFu) == 127u;
}

static int host_has_suffix_ci(const char *host, const char *suffix) {
	size_t hlen = strlen(host);
	size_t slen = strlen(suffix);
	if (hlen < slen) return 0;
	const char *p = host + (hlen - slen);
	for (size_t i = 0; i < slen; i++) {
		if (tolower((unsigned char)p[i]) != tolower((unsigned char)suffix[i])) return 0;
	}
	return 1;
}

/*
 * Exempt known loopback hostnames from the 127.0.0.0/8 sinkhole rule so
 * legitimate loopback DNS answers return ALLOW without a second resolver lookup.
 * localtest.me and lvh.me (and their subdomains) pass holt_filter_canonicalize_url()
 * and still hit this check on the public path. localhost, *.localhost, ::1, and
 * 127.0.0.0/8 are rejected upstream by canonicalization on the public path, and
 * stay here as defense in depth for any direct caller of the DNS probe.
 */
static int host_is_loopback_name(const char *host) {
	if (!host || !host[0]) return 0;
	if (strcasecmp(host, "localhost") == 0 || host_has_suffix_ci(host, ".localhost")) return 1;
	if (strcasecmp(host, "localtest.me") == 0 || host_has_suffix_ci(host, ".localtest.me")) return 1;
	if (strcasecmp(host, "lvh.me") == 0 || host_has_suffix_ci(host, ".lvh.me")) return 1;
	if (strcmp(host, "::1") == 0 || strcmp(host, "[::1]") == 0) return 1;
	// Loopback IPv4 literal (127.x.x.x)
	struct in_addr ina;
	if (inet_pton(AF_INET, host, &ina) == 1 && ip_is_loopback_v4(ntohl(ina.s_addr))) {
		return 1;
	}
	return 0;
}

static uint16_t next_txid(void) {
	uint32_t seq = atomic_fetch_add_explicit(&g_txid_seq, 1u, memory_order_relaxed);
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	uint16_t txid = (uint16_t)((seq ^ (uint32_t)ts.tv_nsec ^ ((uint32_t)ts.tv_nsec >> 16)) & 0xFFFFu);
	return txid ? txid : 1u;
}

static int dns_probe_check(void *ud, const holt_filter_vendor_info *info,
                           const char *canonical_url, const char *host,
                           holt_filter_result *out) {
	(void)info;
	(void)canonical_url;
	const dns_probe_state *st = (const dns_probe_state *)ud;
	if (!st || !host || !out) return -1;

	uint16_t txid = next_txid();

	snprintf(out->source, sizeof(out->source), "%s", st->label);

	uint8_t query[DNS_MAX_PACKET];
	size_t qlen = 0;
	if (holt_dns_build_a_query(host, txid, query, sizeof(query), &qlen) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: invalid host");
		return -1;
	}

	uint8_t resp[DNS_MAX_PACKET];
	size_t rlen = 0;
	holt_dns_transport_fn tx = st->transport ? st->transport : udp_dns_transport;
	if (tx(st->transport_ud, st->resolver_ip, st->resolver_port,
	       query, qlen, resp, sizeof(resp), &rlen, st->timeout_ms) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: DNS timeout");
		return -1;
	}

	uint8_t rcode = 0;
	uint32_t ips[16];
	size_t nip = 0;
	if (holt_dns_parse_a_response(resp, rlen, txid, &rcode, ips, 16, &nip) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: DNS parse failure");
		return -1;
	}

	if (rcode == 3u) { // NXDOMAIN
		if (st->block_on_nxdomain &&
		    holt_fp_dns_nxdomain_is_filter_block(resp, rlen, txid) == 1) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNS NXDOMAIN block");
		} else {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "NXDOMAIN");
		}
		return 0;
	}
	if (rcode == 5u) { // REFUSED
		if (st->block_on_refused) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNS REFUSED block");
		} else {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category), "Probe error: DNS REFUSED");
		}
		return 0;
	}
	if (rcode != 0u) {
		snprintf(out->category, sizeof(out->category), "Probe error: DNS rcode %u", (unsigned)rcode);
		return -1; // Transient SERVFAIL/FORMERR -> caller marks ERROR and skips cache
	}

	int is_loopback_host = host_is_loopback_name(host);
	for (size_t i = 0; i < nip; i++) {
		char ip_str[16];
		format_ipv4(ips[i], ip_str);
		if (ips[i] == 0x00000000u) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNS sinkhole (0.0.0.0)");
			return 0;
		}
		if (ip_is_loopback_v4(ips[i])) {
			// Exempt loopback names (localhost, *.localhost, localtest.me, lvh.me,
			// ::1, 127.0.0.0/8) so legitimate loopback answers return ALLOW.
			if (!is_loopback_host) {
				out->verdict = HOLT_VERDICT_BLOCK;
				snprintf(out->category, sizeof(out->category), "DNS sinkhole (%s)", ip_str);
				return 0;
			}
		}
		if (ip_in_blocklist(st, ips[i])) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "DNS block page (%s)", ip_str);
			return 0;
		}
	}

	if (nip > 0) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Allowed");
		return 0;
	}

	out->verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(out->category, sizeof(out->category), "DNS NODATA");
	return 0;
}

static void dns_probe_destroy(void *ud) {
	dns_probe_state *st = (dns_probe_state *)ud;
	if (!st) return;
	free(st->block_ips);
	free(st);
}

int holt_filter_register_dns_probe(holt_filter_engine *eng, const char *vendor_slug,
                                   const holt_dns_probe_cfg *cfg) {
	if (!eng || !cfg || !cfg->resolver_ip[0]) return -1;

	dns_probe_state *st = calloc(1, sizeof(*st));
	if (!st) return -1;

	snprintf(st->resolver_ip, sizeof(st->resolver_ip), "%s", cfg->resolver_ip);
	st->resolver_port = cfg->resolver_port ? cfg->resolver_port : (uint16_t)DNS_DEFAULT_PORT;
	int to = cfg->timeout_ms > 0 ? cfg->timeout_ms : DNS_DEFAULT_TO;
	if (to < DNS_MIN_TO) to = DNS_MIN_TO;
	if (to > DNS_MAX_TO) to = DNS_MAX_TO;
	st->timeout_ms = to;
	st->block_on_nxdomain = cfg->block_on_nxdomain ? 1 : 0;
	st->block_on_refused = cfg->block_on_refused ? 1 : 0;
	snprintf(st->label, sizeof(st->label), "%s",
	         (cfg->label && cfg->label[0]) ? cfg->label : "dns-probe");
	st->transport = cfg->transport;
	st->transport_ud = cfg->transport_ud;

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
				dns_probe_destroy(st);
				return -1;
			}
			st->block_ips[kept++] = ntohl(ina.s_addr);
		}
		st->block_ip_count = kept;
	}

	holt_filter_provider_ops ops = {
		.name = st->label,
		.check = dns_probe_check,
		.destroy = dns_probe_destroy,
	};
	if (holt_filter_register_provider(eng, vendor_slug, &ops, st) != 0) {
		dns_probe_destroy(st);
		return -1;
	}
	return 0;
}
