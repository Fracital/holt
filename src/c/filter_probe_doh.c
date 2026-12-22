/*
 * src/c/filter_probe_doh.c - Generic RFC 8484 wire-format DoH filtered resolver probe.
 */
#include "filter_probe_doh.h"
#include "filter_probe_dns.h"
#include "internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define DOH_MAX_PKT         512u
#define DOH_MAX_RESP        4096u
#define DOH_MAX_BLOCK_IPS   16u
#define DOH_CONNECT_TO_MS   1500L
#define DOH_TOTAL_TO_MS     2500L

static _Atomic uint32_t g_doh_txid_seq = 0x4448u;

static const char *const k_switch_block_ips[] = { "130.59.170.230" };
static const char *const k_adguard_default_block_ips[] = { "94.140.14.33" };

static const holt_doh_probe_cfg k_doh_resolvers[] = {
	{
		.slug = "switch",
		.doh_url = "https://dns.switch.ch/dns-query",
		.label = "switch-doh",
		.block_on_nxdomain = 0,
		.block_ips = k_switch_block_ips,
		.block_ip_count = sizeof(k_switch_block_ips) / sizeof(k_switch_block_ips[0]),
	},
	{
		.slug = "dnsbunker",
		.doh_url = "https://dnsbunker.org/dns-query",
		.label = "dnsbunker-doh",
		.block_on_nxdomain = 1,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
	{
		.slug = "dnsforge",
		.doh_url = "https://clean.dnsforge.de/dns-query",
		.label = "dnsforge-doh",
		.block_on_nxdomain = 0,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
	{
		.slug = "openbld",
		.doh_url = "https://ada.openbld.net/dns-query",
		.label = "openbld-doh",
		.block_on_nxdomain = 0,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
	{
		.slug = "decloudus",
		.doh_url = "https://dns.decloudus.com/dns-query",
		.label = "decloudus-doh",
		.block_on_nxdomain = 1,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
	{
		.slug = "libredns",
		.doh_url = "https://doh.libredns.gr/noads",
		.label = "libredns-doh",
		.block_on_nxdomain = 0,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
	{
		.slug = "tiarapp",
		.doh_url = "https://doh.tiar.app/dns-query",
		.label = "tiarapp-doh",
		.block_on_nxdomain = 0,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
	{
		/* AdGuard's default filter is a security-only policy: it sinkholes malware
		 * to 94.140.14.33 and leaves adult content alone. The AdGuard Family
		 * filter (already shipped as the "adguard" row over UDP) blocks adult
		 * content too, so this is a distinct policy, not a second copy of it.
		 * NXDOMAIN is not a block signal here: a nonexistent domain answers
		 * NXDOMAIN under this resolver as well. */
		.slug = "adguard-default",
		.doh_url = "https://dns.adguard-dns.com/dns-query",
		.label = "adguard-default-doh",
		.block_on_nxdomain = 0,
		.block_ips = k_adguard_default_block_ips,
		.block_ip_count = sizeof(k_adguard_default_block_ips) / sizeof(k_adguard_default_block_ips[0]),
	},
	{
		/* CleanBrowsing's security filter blocks malware and phishing only and
		 * leaves adult content alone. The UDP row shipped as "cleanbrowsing"
		 * points at 185.228.168.168, which also answers NXDOMAIN for adult
		 * domains, so it is a family-level policy and this is not a copy of
		 * it. The NXDOMAIN here carries the RPZ SOA cleanbrowsing.rpz.noc.org,
		 * so it is a filter block and not a missing domain. */
		.slug = "cleanbrowsing-security",
		.doh_url = "https://doh.cleanbrowsing.org/doh/security-filter/",
		.label = "cleanbrowsing-security-doh",
		.block_on_nxdomain = 1,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
	{
		/* CleanBrowsing's family filter over DoH. The UDP row shipped as
		 * "cleanbrowsing" points at 185.228.168.168 and is the same policy,
		 * but the UDP path answers NXDOMAIN for the adult canary with an
		 * empty answer section while the DoH path answers it with the RPZ SOA
		 * in the authority section, so the DoH path can tell a policy block
		 * from a missing domain and the UDP path sometimes cannot.
		 * This is a transport for the same filter, not a second filter. */
		.slug = "cleanbrowsing-family",
		.doh_url = "https://doh.cleanbrowsing.org/doh/family-filter/",
		.label = "cleanbrowsing-family-doh",
		.block_on_nxdomain = 1,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
	{
		/* CleanBrowsing's adult filter over DoH. The UDP row shipped as
		 * "cleanbrowsing-adult" points at 185.228.168.10, which is the same
		 * policy reached over UDP. Same transport argument as the family row
		 * above: the DoH path carries the RPZ SOA, so a block is a block. */
		.slug = "cleanbrowsing-adult-doh",
		.doh_url = "https://doh.cleanbrowsing.org/doh/adult-filter/",
		.label = "cleanbrowsing-adult-doh",
		.block_on_nxdomain = 1,
		.block_ips = NULL,
		.block_ip_count = 0,
	},
};

/* Single heap allocation so .destroy = free releases all copied strings safely. */
typedef struct doh_owned_cfg {
	holt_doh_probe_cfg cfg;
	char slug[64];
	char doh_url[256];
	char label[32];
	char block_ip_strs[DOH_MAX_BLOCK_IPS][48];
	const char *block_ip_ptrs[DOH_MAX_BLOCK_IPS];
} doh_owned_cfg;

static int doh_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	size_t n = strlen(host);
	if (n > 253u) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)host[i];
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return 0;
	}
	return 1;
}

int holt_fp_doh_build_query(const char *host, uint16_t txid, uint8_t *buf, size_t cap) {
	if (!host || !buf || cap == 0) return -1;
	size_t qlen = 0;
	if (holt_dns_build_a_query(host, txid, buf, cap, &qlen) != 0) return -1;
	if (qlen == 0 || qlen > (size_t)INT_MAX) return -1;
	return (int)qlen;
}

int holt_fp_doh_eval_pkt(const holt_doh_probe_cfg *cfg, const uint8_t *resp, size_t rlen,
                         uint16_t txid, const char *host, holt_filter_result *out) {
	if (!cfg || !resp || !host || !out) return -1;

	uint32_t stack_ips[DOH_MAX_BLOCK_IPS];
	uint32_t *block_ips = NULL;
	size_t kept = 0;

	if (cfg->block_ip_count > 0 && cfg->block_ips) {
		if (cfg->block_ip_count <= DOH_MAX_BLOCK_IPS) {
			block_ips = stack_ips;
		} else {
			block_ips = calloc(cfg->block_ip_count, sizeof(uint32_t));
			if (!block_ips) return -1;
		}
		for (size_t i = 0; i < cfg->block_ip_count; i++) {
			if (!cfg->block_ips[i] || !cfg->block_ips[i][0]) continue;
			struct in_addr ina;
			if (inet_pton(AF_INET, cfg->block_ips[i], &ina) == 1) {
				block_ips[kept++] = ntohl(ina.s_addr);
			}
		}
	}

	int rc = holt_fp_dns_eval_response(resp, rlen, txid, host,
	                                   cfg->block_on_nxdomain ? 1 : 0, 0,
	                                   kept > 0 ? block_ips : NULL, kept,
	                                   out, NULL, NULL);

	if (rc == 0 && out->category[0] == '\0') {
		if (out->verdict == HOLT_VERDICT_BLOCK) {
			snprintf(out->category, sizeof(out->category), "Blocked (Policy)");
		} else if (out->verdict == HOLT_VERDICT_ALLOW) {
			snprintf(out->category, sizeof(out->category), "Allowed");
		}
	}

	if (block_ips != stack_ips) free(block_ips);
	return rc;
}

#ifdef HOLT_HAVE_CURL
typedef struct doh_resp_buf {
	uint8_t *data;
	size_t len;
	size_t cap;
} doh_resp_buf;

static size_t doh_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	doh_resp_buf *b = (doh_resp_buf *)ud;
	if (!b || size == 0 || nmemb == 0) return 0;
	if (nmemb > (SIZE_MAX / size)) return 0;
	size_t n = size * nmemb;
	if (b->len + n > DOH_MAX_RESP) return 0;
	if (b->len + n > b->cap) {
		size_t ncap = b->cap ? b->cap * 2u : 512u;
		while (ncap < b->len + n) ncap *= 2u;
		if (ncap > DOH_MAX_RESP) ncap = DOH_MAX_RESP;
		uint8_t *p = realloc(b->data, ncap);
		if (!p) return 0;
		b->data = p;
		b->cap = ncap;
	}
	memcpy(b->data + b->len, ptr, n);
	b->len += n;
	return n;
}

static int doh_sockopt_cb(void *ud, curl_socket_t curlfd, curlsocktype purpose) {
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

static int doh_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                           const char *canonical_url, const char *host,
                           holt_filter_result *out) {
	(void)vendor;
	(void)canonical_url;
	const doh_owned_cfg *owned = (const doh_owned_cfg *)ud;
	if (!owned || !host || !out || !doh_is_safe_host(host)) return -1;

	snprintf(out->source, sizeof(out->source), "%s", owned->label);

#ifdef HOLT_HAVE_CURL
	uint32_t seq = atomic_fetch_add_explicit(&g_doh_txid_seq, 1u, memory_order_relaxed);
	uint16_t txid = (uint16_t)(seq & 0xFFFFu);
	if (txid == 0) txid = 0x4448u;

	uint8_t query[DOH_MAX_PKT];
	int qlen = holt_fp_doh_build_query(host, txid, query, sizeof(query));
	if (qlen <= 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: invalid host");
		return -1;
	}

	CURL *curl = curl_easy_init();
	if (!curl) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: curl init failed");
		return -1;
	}

	doh_resp_buf resp = { .data = NULL, .len = 0, .cap = 0 };
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Content-Type: application/dns-message");
	hdrs = curl_slist_append(hdrs, "Accept: application/dns-message");

	curl_easy_setopt(curl, CURLOPT_URL, owned->doh_url);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, query);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)qlen);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, doh_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, DOH_CONNECT_TO_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, DOH_TOTAL_TO_MS);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, doh_sockopt_cb);

	CURLcode cres = curl_easy_perform(curl);
	long status = 0;
	if (cres == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (cres != CURLE_OK || status != 200 || !resp.data || resp.len < 12u) {
		free(resp.data);
		out->verdict = HOLT_VERDICT_ERROR;
		if (cres != CURLE_OK) {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: DoH request failed");
		} else {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: DoH HTTP %ld", status);
		}
		return -1;
	}

	int rc = holt_fp_doh_eval_pkt(&owned->cfg, resp.data, resp.len, txid, host, out);
	free(resp.data);
	return rc;
#else
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category), "Probe error: libcurl not enabled");
	return -1;
#endif
}

int holt_fp_doh_register_one(holt_filter_engine *eng, const holt_doh_probe_cfg *cfg) {
	if (!eng || !cfg || !cfg->slug || !cfg->slug[0] || !cfg->doh_url || !cfg->doh_url[0]) {
		return -1;
	}
	if (cfg->block_ip_count > DOH_MAX_BLOCK_IPS) return -1;

	doh_owned_cfg *owned = calloc(1, sizeof(*owned));
	if (!owned) return -1;

	snprintf(owned->slug, sizeof(owned->slug), "%s", cfg->slug);
	snprintf(owned->doh_url, sizeof(owned->doh_url), "%s", cfg->doh_url);
	snprintf(owned->label, sizeof(owned->label), "%s",
	         (cfg->label && cfg->label[0]) ? cfg->label : "doh-probe");

	owned->cfg.slug = owned->slug;
	owned->cfg.doh_url = owned->doh_url;
	owned->cfg.label = owned->label;
	owned->cfg.block_on_nxdomain = cfg->block_on_nxdomain ? 1 : 0;

	size_t kept = 0;
	if (cfg->block_ip_count > 0 && cfg->block_ips) {
		for (size_t i = 0; i < cfg->block_ip_count; i++) {
			if (!cfg->block_ips[i] || !cfg->block_ips[i][0]) continue;
			snprintf(owned->block_ip_strs[kept], sizeof(owned->block_ip_strs[kept]),
			         "%s", cfg->block_ips[i]);
			owned->block_ip_ptrs[kept] = owned->block_ip_strs[kept];
			kept++;
		}
	}
	owned->cfg.block_ips = kept > 0 ? owned->block_ip_ptrs : NULL;
	owned->cfg.block_ip_count = kept;

	holt_filter_provider_ops ops = {
		.name = owned->label,
		.auth = "none",
		.check = doh_probe_check,
		.destroy = free,
	};
	if (holt_filter_register_provider(eng, owned->slug, &ops, owned) != 0) {
		free(owned);
		return -1;
	}
	return 0;
}

int holt_fp_doh_register_all(holt_filter_engine *eng) {
	if (!eng) return -1;
	int registered = 0;
	for (size_t i = 0; i < sizeof(k_doh_resolvers) / sizeof(k_doh_resolvers[0]); i++) {
		if (holt_fp_doh_register_one(eng, &k_doh_resolvers[i]) == 0) {
			registered++;
		}
	}
	return registered;
}
