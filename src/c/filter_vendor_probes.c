/*
 * src/c/filter_vendor_probes.c - Live zero-key C11 vendor filter probes.
 *
 * Registers real, thread-safe probes for vendors that expose public rating,
 * WebSocket, or DNS filtering endpoints without private district credentials:
 *   - cisco:        DoH/UDP DNS FamilyShield (208.67.222.123:53, block IPs 146.112.61.x)
 *   - blocksi:      https://service1.blocksi.net/getRating.json
 *   - blocksiai:    https://service1.blocksi.net/getRating.json (shared rating API)
 *   - fortiguard:   https://wsfgd1.fortiguard.net:3400/service/wfquery
 *   - linewize:     https://mvgateway.syd-1.linewize.net/get/verdict
 *   - lightspeed:   wss://production-gc.lsfilter.com/ (WebSocket)
 *   - securly:      https://www.securly.com/crextn/broker (CrOS UA + bitmask)
 *   - aristotlek12: wss://lenape.aristotleinsight.com/wss/wf (MessagePack WS)
 *   - deledao:      https://cc.deledao.com/GetCategory (POST JSON)
 *   - senso:        https://filtering.senso.cloud/filter/lookup (GET JSON)
 *   - goguardian:   extapi.goguardian.com register + snat.goguardian.com smart-filtering models
 *   - sophos:       https://4.sophosxl.net/lookup (SXL4 protobuf POST)
 *   - symantec:     https://safeweb.norton.com/safeweb/sites/v1/details (Gen Digital / Symantec)
 *
 * Thread safety & latency:
 *   - curl_global_init() runs exactly once via pthread_once().
 *   - A mutex-locked CURLSH shares DNS cache, TLS sessions, and HTTP keep-alive
 *     connections across all worker threads.
 *   - All probes use bounded timeouts and CURLOPT_NOSIGNAL=1 so parallel checks
 *     stay well under Discord's 3-second interaction deadline.
 */
#include "holt/filter_check.h"
#include "holt/filter_creds.h"
#include "holt/filter_probe_parsers.h"
#include "holt/filter_block_detect.h"
#include "holt/filter_settle.h"
#include "internal.h"
#include "filter_probe_avast.h"
#include "filter_probe_barracuda.h"
#include "filter_probe_bitdefender.h"
#include "filter_probe_blockp.h"
#include "filter_probe_blocksi_table.h"
#include "filter_probe_classlink.h"
#include "filter_probe_deledao.h"
#include "filter_probe_dns.h"
#include "filter_probe_dnsfilter.h"
#include "filter_http_ratelimit.h"
#include "filter_probe_doh.h"
#include "filter_probe_drewcotech.h"
#include "filter_probe_dyknow.h"
#include "filter_probe_emsisoft.h"
#include "filter_probe_goguardian.h"
#include "filter_probe_hapara.h"
#include "filter_probe_impero.h"
#include "filter_probe_imtlazarus.h"
#include "filter_probe_interclass.h"
#include "filter_probe_kiddoware.h"
#include "filter_probe_loilo.h"
#include "filter_probe_lstenant.h"
#include "filter_probe_lswire.h"
#include "filter_probe_malwarebytes.h"
#include "filter_probe_mobileguardian.h"
#include "filter_probe_netcraft.h"
#include "filter_probe_netsupport.h"
#include "filter_probe_nsw.h"
#include "filter_probe_phishdestroy.h"
#include "filter_probe_phishstats.h"
#include "filter_probe_prisma.h"
#include "filter_probe_sinkingyachts.h"
#include "filter_probe_scamadviser.h"
#include "filter_probe_secondtenant.h"
#include "filter_probe_smartscreen.h"
#include "filter_probe_sucuri.h"
#include "filter_probe_surbl.h"
#include "filter_probe_talos.h"
#include "filter_probe_trendmicro.h"
#include "filter_probe_urlguard.h"
#include "filter_probe_urlvoid.h"
#include "filter_probe_vionika.h"
#include "filter_probe_walshy.h"
#include "filter_probe_googlesb.h"
#include "filter_probe_securly_non_cipa.h"
#include "filter_probe_securly_iwf.h"
#include "filter_probe_smoothwall_iwf_ctiru.h"
#include "filter_probe_gaggle_rules.h"
#include "filter_probe_sophos_sxl4_t14.h"
#include "filter_probe_ut1_toulouse.h"
#include "filter_probe_dnsbl_feeds.h"
#include "filter_probe_forcepoint.h"
#include "filter_probe_akamai_sia.h"
#include "filter_probe_netspark.h"
#include "filter_probe_securly_pmatch.h"
#include "filter_probe_gaggle_easylist.h"
#include "filter_probe_dnsfilter_doh.h"
#include "filter_probe_cisco_umbrella_doh.h"
#include "filter_probe_fortiguard_vrquery.h"
#include "filter_probe_vocab.h"
#include "filter_probe_wot.h"
#include "filter_probe_zeroroute.h"
#include "filter_probe_zscaler.h"

#if defined(HOLT_HAVE_OPENSSL) || defined(HOLT_HAVE_OPENSSL_CRYPTO)
#include <openssl/evp.h>
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* ---- WARP kernel WireGuard fwmark selector --------------------------------------------------- */

#define WARP_STATE_DEFAULT_PATH "/run/abulxt-edge-router/warp.json"
#define WARP_CACHE_TTL_MS       5000u
#define WARP_MAX_MARKS          32u
#define WARP_FILE_CAP           8192u

static pthread_mutex_t g_warp_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_warp_v4[WARP_MAX_MARKS];
static size_t g_warp_v4_n = 0;
static uint32_t g_warp_v6[WARP_MAX_MARKS];
static size_t g_warp_v6_n = 0;
static uint64_t g_warp_expires_ms = 0;
static int g_warp_loaded = 0;
static _Atomic uint32_t g_warp_rr = 0u;

static uint64_t warp_mono_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static size_t parse_warp_marks_array(const char *json, const char *key,
                                     uint32_t *out, size_t cap) {
	char pat[16];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return 0;

	const char *p = strstr(json, pat);
	if (!p) return 0;
	p += (size_t)pn;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != ':') return 0;
	p++;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != '[') return 0;
	p++;

	const char *end = strchr(p, ']');
	if (!end) return 0;

	size_t n = 0;
	while (p < end && n < cap) {
		const char *mk = strstr(p, "\"mark\"");
		if (!mk || mk >= end) break;
		mk += 6;
		while (mk < end && isspace((unsigned char)*mk)) mk++;
		if (mk >= end || *mk != ':') {
			p = mk;
			continue;
		}
		mk++;
		while (mk < end && isspace((unsigned char)*mk)) mk++;
		if (mk < end && isdigit((unsigned char)*mk)) {
			char *num_end = NULL;
			unsigned long v = strtoul(mk, &num_end, 10);
			if (num_end != mk && v > 0 && v <= 0xFFFFFFFFUL) {
				out[n++] = (uint32_t)v;
			}
			p = (num_end && num_end > mk) ? num_end : mk + 1;
		} else {
			p = mk;
		}
	}
	return n;
}

uint32_t holt_warp_pick_mark(int is_v6) {
	const char *disabled = holt_cred_get("HOLT_WARP_DISABLE");
	if (disabled && strcmp(disabled, "1") == 0) return 0u;

	uint64_t now = warp_mono_ms();
	uint32_t mark = 0u;

	pthread_mutex_lock(&g_warp_mu);
	if (!g_warp_loaded || now >= g_warp_expires_ms) {
		g_warp_v4_n = 0;
		g_warp_v6_n = 0;
		g_warp_expires_ms = now + WARP_CACHE_TTL_MS;
		g_warp_loaded = 1;

		const char *path = holt_cred_get("HOLT_WARP_STATE_PATH");
		if (!path || !path[0]) path = WARP_STATE_DEFAULT_PATH;

		int fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			char buf[WARP_FILE_CAP];
			size_t off = 0;
			while (off + 1u < sizeof(buf)) {
				ssize_t r = read(fd, buf + off, sizeof(buf) - 1u - off);
				if (r <= 0) break;
				off += (size_t)r;
			}
			close(fd);
			buf[off] = '\0';
			if (off > 0) {
				g_warp_v4_n = parse_warp_marks_array(buf, "v4", g_warp_v4, WARP_MAX_MARKS);
				g_warp_v6_n = parse_warp_marks_array(buf, "v6", g_warp_v6, WARP_MAX_MARKS);
			}
		}
	}

	const uint32_t *arr = is_v6 ? g_warp_v6 : g_warp_v4;
	size_t n = is_v6 ? g_warp_v6_n : g_warp_v4_n;
	if (n > 0) {
		uint32_t idx = atomic_fetch_add_explicit(&g_warp_rr, 1u, memory_order_relaxed);
		mark = arr[idx % n];
	}
	pthread_mutex_unlock(&g_warp_mu);
	return mark;
}

static const char *json_find_key_value(const char *json, const char *key) {
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
	const char *search = json;
	while ((search = strstr(search, pat)) != NULL) {
		const char *p = search + (size_t)pn;
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p == ':') {
			p++;
			while (*p && isspace((unsigned char)*p)) p++;
			return p;
		}
		search += (size_t)pn;
	}
	return NULL;
}

static int json_find_int_key(const char *json, const char *key, int allow_array, int *out) {
	const char *p = json_find_key_value(json, key);
	if (!p) return -1;
	if (allow_array && *p == '[') {
		p++;
		while (*p && isspace((unsigned char)*p)) p++;
	}
	if (*p == '-' || isdigit((unsigned char)*p)) {
		char *end = NULL;
		long v = strtol(p, &end, 10);
		if (end != p) {
			*out = (int)v;
			return 0;
		}
	}
	return -1;
}

static int json_find_bool_key(const char *json, const char *key, int *out) {
	const char *p = json_find_key_value(json, key);
	if (!p) return -1;
	if (strncmp(p, "true", 4) == 0) {
		*out = 1;
		return 0;
	}
	if (strncmp(p, "false", 5) == 0) {
		*out = 0;
		return 0;
	}
	return -1;
}

/* Copies the string elements of a JSON array into out, joined with ", ". Returns 0 when the
 * key holds an array with at least one string, -1 when the key is missing or holds something
 * else. An empty array is not an error, it leaves out empty and returns 0. */
static int json_find_str_array(const char *json, const char *key, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return -1;
	out[0] = '\0';
	const char *p = json_find_key_value(json, key);
	if (!p || *p != '[') return -1;
	p++;
	size_t n = 0;
	int found = 0;
	while (*p) {
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p == ']') break;
		if (*p != '"') {
			/* A non-string element means this is not the array shape we expect. */
			out[0] = '\0';
			return -1;
		}
		p++;
		char item[128];
		size_t m = 0;
		while (*p && *p != '"' && m + 1u < sizeof(item)) {
			if (*p == '\\' && p[1]) {
				p++;
				if (*p == 'n' || *p == 'r' || *p == 't') item[m++] = ' ';
				else item[m++] = *p;
				p++;
			} else {
				item[m++] = *p++;
			}
		}
		item[m] = '\0';
		if (*p != '"') {
			out[0] = '\0';
			return -1;
		}
		p++;
		found = 1;
		if (n + 1u < out_cap) {
			size_t rem = out_cap - n;
			int written = snprintf(out + n, rem, "%s%s", n > 0 ? ", " : "", item);
			if (written < 0) break;
			n += ((size_t)written < rem) ? (size_t)written : (rem - 1u);
		}
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p == ',') p++;
	}
	return found ? 0 : -1;
}

static int json_find_str_after(const char *json, const char *key, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return -1;
	const char *p = json_find_key_value(json, key);
	if (!p || *p != '"') return -1;
	p++;
	size_t n = 0;
	while (*p && *p != '"' && n + 1u < out_cap) {
		if (*p == '\\' && p[1]) {
			p++;
			if (*p == 'n' || *p == 'r' || *p == 't') out[n++] = ' ';
			else out[n++] = *p;
			p++;
		} else {
			out[n++] = *p++;
		}
	}
	out[n] = '\0';
	return n > 0 ? 0 : -1;
}

/* ---- Gaggle, ContentKeeper and DNSFilter parsers ---------------------------------------- */

/* ---- Gaggle (public guest category API) ------------------------------------------------------- */

/* The guest header value was recovered from a public source and is a single shared credential
 * (no second one exists); it grants nothing beyond a category lookup. */
#define GAGGLE_GUEST_AUTH "MzAwNTU5OTg6NjNjNjBmOTQtNGQyZC00MWRhLWE0ZWQtOWY2NTA2NTVjNWUy"

static const char *const GAGGLE_BLOCKED_CATS[] = {
	"ADULT_CONTENT", "PORNOGRAPHY", "VIOLENCE", "DRUGS", "WEAPONS", "GAMBLING",
	"HATE_SPEECH", "PHISHING", "MALWARE", "PROXY_VPN", "WEB_PROXIES", "SELF_HARM",
	"EATING_DISORDER", "BULLYING", "DEPRESSION", "ALCOHOL", "TOBACCO",
};

static int gaggle_is_blocked_cat(const char *raw) {
	if (!raw) return 0;
	for (size_t i = 0; i < sizeof(GAGGLE_BLOCKED_CATS) / sizeof(GAGGLE_BLOCKED_CATS[0]); i++) {
		if (strcmp(raw, GAGGLE_BLOCKED_CATS[i]) == 0) return 1;
	}
	return 0;
}

/* "ADULT_CONTENT" reads as "Adult Content": lowercase, underscores to spaces, then each word
 * starts with an upper-case letter. */
static void gaggle_display_cat(const char *raw, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return;
	out[0] = '\0';
	if (!raw || !raw[0]) return;
	size_t n = 0;
	int at_word_start = 1;
	for (const char *p = raw; *p && n + 1u < out_cap; p++) {
		char c = *p;
		if (c == '_') {
			c = ' ';
			at_word_start = 1;
		} else if (c >= 'A' && c <= 'Z') {
			c = (char)(c - 'A' + 'a');
			if (at_word_start) {
				c = (char)(c - 'a' + 'A');
				at_word_start = 0;
			}
		} else {
			at_word_start = 0;
		}
		out[n++] = c;
	}
	out[n] = '\0';
}


int holt_fp_gaggle_parse_reply(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[2048];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char raw[128];
	if (json_find_str_after(buf, "category", raw, sizeof(raw)) != 0) {
		/* A reply without a category still carries a rating, which is the weaker signal. */
		if (json_find_str_after(buf, "rating", raw, sizeof(raw)) != 0) {
			snprintf(out->category, sizeof(out->category), "Unknown");
			out->verdict = HOLT_VERDICT_UNKNOWN;
			return 0;
		}
	}

	/* ADULT_CONTENT with source "ML" and scanRequired true means the domain is not in
	 * Gaggle's manual list and the category is a placeholder pending scan, not a verdict. */
	char src[32] = { 0 };
	int scan_req = 0;
	if (strcmp(raw, "ADULT_CONTENT") == 0 &&
	    json_find_str_after(buf, "source", src, sizeof(src)) == 0 &&
	    strcmp(src, "ML") == 0 &&
	    json_find_bool_key(buf, "scanRequired", &scan_req) == 0 &&
	    scan_req == 1) {
		snprintf(out->category, sizeof(out->category), "Unknown (ML scan pending)");
		out->verdict = HOLT_VERDICT_UNKNOWN;
		return 0;
	}

	char display[128];
	gaggle_display_cat(raw, display, sizeof(display));
	snprintf(out->category, sizeof(out->category), "%s",
	         display[0] ? display : "Unknown");
	out->verdict = gaggle_is_blocked_cat(raw) ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	return 0;
}

int holt_fp_contentkeeper_parse_reply(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[2048];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int status = 0;
	if (json_find_int_key(buf, "status", 0, &status) != 0) {
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		out->verdict = HOLT_VERDICT_UNKNOWN;
		return 0;
	}

	char cat[128];
	if (json_find_str_after(buf, "catDesc", cat, sizeof(cat)) != 0) cat[0] = '\0';

	int is_generic = (!cat[0] || strcmp(cat, "ContentKeeper") == 0);

	/* status 2 is the block signal. The responder sends "Non-Managed" for a host that is
	 * not covered by the tenant's own policy but is blocked globally. */
	if (status == 2) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s",
		         (strcmp(cat, "Non-Managed") == 0 || is_generic)
		             ? "Non-Managed (Global)"
		             : cat);
		return 0;
	}

	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "%s", is_generic ? "Allowed" : cat);
	return 0;
}

/* ---- DNSFilter (guest domain lookup, token gated) --------------------------------------------- */

/* The blocked set is the policy categories DNSFilter blocks by default, in the live id
 * space: adult, dating, drugs, gambling, hacking, filter avoidance, weapons, illegal
 * downloads, phishing, botnet, cryptomining, malware, terrorism, self harm and the
 * deceptive-domain classes. */
static int dnsfilter_is_blocked_cat(int id) {
	switch (id) {
	case 2: case 8: case 9: case 14: case 16: case 25: case 38: case 39: case 52:
	case 54: case 55: case 66: case 68: case 76: case 81: case 83:
		return 1;
	default:
		return 0;
	}
}

int holt_fp_dnsfilter_parse_lookup(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	/* The categories live in data.relationships.categories.data as a list of id strings.
	 * An empty list means the host matched no category, which the reference checker treats
	 * as a block. */
	const char *p = json_find_key_value(buf, "categories");
	if (!p) {
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		out->verdict = HOLT_VERDICT_UNKNOWN;
		return 0;
	}
	const char *d = json_find_key_value(p, "data");
	if (!d) {
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		out->verdict = HOLT_VERDICT_UNKNOWN;
		return 0;
	}
	p = d;
	if (*p != '[') {
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		out->verdict = HOLT_VERDICT_UNKNOWN;
		return 0;
	}

	int ids[64];
	int count = 0;
	int blocked = 0;
	const char *q = p;
	while ((q = strstr(q, "\"id\"")) != NULL) {
		q += 4;
		while (*q && isspace((unsigned char)*q)) q++;
		if (*q != ':') break;
		q++;
		while (*q && isspace((unsigned char)*q)) q++;
		if (*q != '"') break;
		q++;
		char *end = NULL;
		long v = strtol(q, &end, 10);
		if (end == q) break;
		if (count < (int)(sizeof(ids) / sizeof(ids[0]))) {
			ids[count++] = (int)v;
			if (dnsfilter_is_blocked_cat((int)v)) blocked = 1;
		}
		q = end;
	}

	if (count == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	char cat[128];
	size_t o = 0;
	cat[0] = '\0';
	for (int i = 0; i < count && o + 1u < sizeof(cat); i++) {
		const char *name = holt_fp_dnsfilter_cat_name(ids[i]);
		char fallback[32];
		if (!name) {
			/* An id with no table entry is a category holt has not seen, and the reference
			 * checker names it after its number rather than dropping it. */
			snprintf(fallback, sizeof(fallback), "Category %d", ids[i]);
			name = fallback;
		}
		size_t rem = sizeof(cat) - o;
		int written = snprintf(cat + o, rem, "%s%s", i > 0 ? ", " : "", name);
		if (written < 0) break;
		o += ((size_t)written < rem) ? (size_t)written : (rem - 1u);
	}
	snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Uncategorized");
	out->verdict = blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	return 0;
}

/* ---- LoiLo Web Filters (public fallback categorization) -------------------------------------- */

/* The fallback endpoint answers with one of three shapes:
 *   {"url":"...","can":true,"source":"Categories","source_type":"categories",
 *    "categorizing":false,"categories":["Information Tech"]}
 *   {"url":"...","can":false,"categorizing":true}
 *   {"url":"...","can":false,"source":"Categories",...,"categories":["Uncategorized"]}
 *
 * "can" is the block signal and false means blocked, which is the opposite of what the field
 * name suggests. A "categorizing":true body means the judgement had not finished, so there is
 * no verdict to report.
 *
 * The parser reads plain JSON and needs no crypto, so it lives outside the OpenSSL guard and
 * stays testable in a build without libcrypto. */
int holt_fp_loilo_parse_reply(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int can = 0;
	if (json_find_bool_key(buf, "can", &can) != 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	int categorizing = 0;
	if (json_find_bool_key(buf, "categorizing", &categorizing) == 0 && categorizing) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Categorizing");
		return 0;
	}

	char cats[128];
	if (json_find_str_array(buf, "categories", cats, sizeof(cats)) != 0) cats[0] = '\0';

	out->verdict = can ? HOLT_VERDICT_ALLOW : HOLT_VERDICT_BLOCK;
	snprintf(out->category, sizeof(out->category), "%s", cats[0] ? cats : "Uncategorized");
	return 0;
}

/* The public key identifies the ContentKeeper client, and the password is the fixed string
 * the client ships with. */
#define CK_PUBLIC_KEY  "ycyxT-S"
#define CK_PASSWORD    "fZHBT]4Jt]&BF*<hp'&Q"
#define CK_SERVER      "http://c93600.pa.ep.contentkeeper.net"

#if defined(HOLT_HAVE_OPENSSL_CRYPTO)

/* OpenSSL's EVP_BytesToKey with MD5 and no passphrase: digest = MD5(digest || password || salt),
 * repeated until 48 bytes are collected, then key = bytes 0-31 and iv = bytes 32-47. */
static int ck_derive_key_iv(const uint8_t *password, size_t password_len,
                             const uint8_t salt[8], uint8_t key[32], uint8_t iv[16]) {
	/* OpenSSL's EVP_BytesToKey starts from an empty digest, so the first round hashes
	 * the password and the salt only. Starting from 16 zero bytes yields a different
	 * key and the responder's reply decrypts to garbage. */
	uint8_t digest[16] = { 0 };
	size_t digest_len = 0;
	uint8_t derived[48];
	size_t have = 0;
	while (have < sizeof(derived)) {
		uint8_t *buf = derived + have;
		size_t room = sizeof(derived) - have;
		if (room > 16u) room = 16u;
		uint8_t block[16 + 64 + 8];
		size_t bl = 0;
		memcpy(block, digest, digest_len);
		bl += digest_len;
		memcpy(block + bl, password, password_len);
		bl += password_len;
		memcpy(block + bl, salt, 8u);
		bl += 8u;
		if (holt_md5(block, bl, digest) != 0) return -1;
		digest_len = 16u;
		memcpy(buf, digest, room);
		have += room;
	}
	memcpy(key, derived, 32u);
	memcpy(iv, derived + 32u, 16u);
	holt_secure_zero(derived, sizeof(derived));
	return 0;
}

/* Packs a plaintext into the OpenSSL salted container: "Salted__" || salt || AES-256-CBC(plaintext),
 * then standard base64. Returns 0 on success, -1 on failure. */
int holt_fp_ck_encrypt_container(const char *plaintext, char *out, size_t out_cap) {
	if (!plaintext || !out || out_cap == 0) return -1;
	const char *ck_pass = holt_cred_get("HOLT_CONTENTKEEPER_PASSWORD");
	if (!ck_pass || !ck_pass[0]) ck_pass = CK_PASSWORD;
	const char *ck_pub = holt_cred_get("HOLT_CONTENTKEEPER_PUBLIC_KEY");
	if (!ck_pub || !ck_pub[0]) ck_pub = CK_PUBLIC_KEY;

	uint8_t salt[8];
	if (holt_rand_bytes(salt, sizeof(salt)) != 0) return -1;

	uint8_t password[128];
	size_t pass_len = strlen(ck_pass);
	size_t pub_len = strlen(ck_pub);
	size_t password_len = pass_len + pub_len;
	if (password_len >= sizeof(password)) return -1;
	memcpy(password, ck_pass, pass_len);
	memcpy(password + pass_len, ck_pub, pub_len);

	uint8_t key[32];
	uint8_t iv[16];
	if (ck_derive_key_iv(password, password_len, salt, key, iv) != 0) return -1;

	size_t plain_len = strlen(plaintext);
	uint8_t padded[512];
	if (plain_len + 16u >= sizeof(padded)) return -1;
	memcpy(padded, plaintext, plain_len);
	size_t pad = 16u - (plain_len % 16u);
	memset(padded + plain_len, (int)pad, pad);
	size_t padded_len = plain_len + pad;

	uint8_t cipher[512];
	int clen = holt_aes_256_cbc(key, iv, padded, padded_len, cipher, sizeof(cipher), 1);
	if (clen <= 0) return -1;

	uint8_t container[8 + 8 + 512];
	memcpy(container, "Salted__", 8u);
	memcpy(container + 8, salt, 8u);
	memcpy(container + 16, cipher, (size_t)clen);

	if (holt_b64_encode(container, 16u + (size_t)clen, out, out_cap) < 0) return -1;
	holt_secure_zero(password, sizeof(password));
	holt_secure_zero(key, sizeof(key));
	holt_secure_zero(iv, sizeof(iv));
	return 0;
}

/* Unpacks the same container and returns the plaintext, or -1 when the body is not a valid
 * salted blob. */
int holt_fp_ck_decrypt_container(const char *b64, char *out, size_t out_cap) {
	if (!b64 || !out || out_cap == 0) return -1;
	const char *ck_pass = holt_cred_get("HOLT_CONTENTKEEPER_PASSWORD");
	if (!ck_pass || !ck_pass[0]) ck_pass = CK_PASSWORD;
	const char *ck_pub = holt_cred_get("HOLT_CONTENTKEEPER_PUBLIC_KEY");
	if (!ck_pub || !ck_pub[0]) ck_pub = CK_PUBLIC_KEY;

	uint8_t raw[1024];
	int rlen = holt_b64_decode(b64, strlen(b64), raw, sizeof(raw));
	if (rlen < 16 + 16) return -1;
	if (memcmp(raw, "Salted__", 8u) != 0) return -1;

	uint8_t password[128];
	size_t pass_len = strlen(ck_pass);
	size_t pub_len = strlen(ck_pub);
	size_t password_len = pass_len + pub_len;
	if (password_len >= sizeof(password)) return -1;
	memcpy(password, ck_pass, pass_len);
	memcpy(password + pass_len, ck_pub, pub_len);

	uint8_t key[32];
	uint8_t iv[16];
	if (ck_derive_key_iv(password, password_len, raw + 8, key, iv) != 0) return -1;

	uint8_t plain[1024];
	int plen = holt_aes_256_cbc(key, iv, raw + 16, (size_t)(rlen - 16), plain, sizeof(plain), 0);
	if (plen <= 0 || plen > (int)sizeof(plain)) return -1;

	uint8_t pad = plain[plen - 1];
	if (pad == 0 || pad > 16 || (size_t)pad > (size_t)plen) return -1;
	for (int i = 0; i < (int)pad; i++) {
		if (plain[plen - 1 - i] != pad) return -1;
	}
	size_t text_len = (size_t)plen - pad;
	if (text_len >= out_cap) return -1;
	memcpy(out, plain, text_len);
	out[text_len] = '\0';
	holt_secure_zero(password, sizeof(password));
	holt_secure_zero(key, sizeof(key));
	holt_secure_zero(iv, sizeof(iv));
	holt_secure_zero(plain, sizeof(plain));
	return 0;
}

#endif /* HOLT_HAVE_OPENSSL_CRYPTO */




#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#include <time.h>

#define PROBE_CONNECT_TIMEOUT_MS 900L
#define PROBE_HTTP_TIMEOUT_MS    1200L
// service1.blocksi.net answers in 30ms when it is warm and in 3.3s to 4.9s when it is not.
#define BLOCKSI_HTTP_TIMEOUT_MS  8000L
#define SENSO_HTTP_TIMEOUT_MS    4000L
#define CK_HTTP_TIMEOUT_MS       4000L
#define PROBE_WS_CONNECT_MS      1000L
// The whole handle's budget. It has to be above the reply deadline below, because with
// CURLOPT_CONNECT_ONLY the same timeout bounds the tunnel the reply is read from.
#define PROBE_WS_TIMEOUT_MS      10000L
// How long a websocket probe waits for the reply frame. It has to be well above the
// 5ms poll interval and above the worst reply seen from the edge (1633ms), or a slow
// relay looks like a dead vendor.
#define PROBE_WS_REPLY_MS        5000u
#define PROBE_WS_POLL_NS         5000000L /* 5 ms */
#define PROBE_RESP_CAP           16384u

#define PROBE_DEFAULT_UA "Mozilla/5.0 Chrome/131.0.0.0"
#define PROBE_CROS_UA                                                                              \
	"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 "                                 \
	"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

/* ---- Shared libcurl init & connection/DNS/TLS cache ------------------------------------------ */

static pthread_once_t g_curl_once = PTHREAD_ONCE_INIT;
static int g_curl_inited = 0;
static CURLSH *g_curl_share = NULL;
static pthread_mutex_t g_share_locks[CURL_LOCK_DATA_LAST];
static char g_forti_client_key[65];
static uint8_t g_sophos_machine_id[16];

/* Forward declarations for destructor cleanup of model and CDP discovery caches. */
static void goguardian_cache_free(void);
static void cdp_cache_free(void);
static void securly_cluster_cache_free(void);
static void lightspeed_tax_cache_free(void);
static void linewize_cfg_cache_free(void);

static void share_lock_cb(CURL *handle, curl_lock_data data, curl_lock_access access, void *ud) {
	(void)handle;
	(void)access;
	(void)ud;
	if (data >= 0 && data < CURL_LOCK_DATA_LAST) {
		pthread_mutex_lock(&g_share_locks[data]);
	}
}

static void share_unlock_cb(CURL *handle, curl_lock_data data, void *ud) {
	(void)handle;
	(void)ud;
	if (data >= 0 && data < CURL_LOCK_DATA_LAST) {
		pthread_mutex_unlock(&g_share_locks[data]);
	}
}

static void generate_random_hex(char *out, size_t byte_len) {
	static const char hex[] = "0123456789abcdef";
	uint8_t raw[32];
	if (byte_len > sizeof(raw)) byte_len = sizeof(raw);

	int got = 0;
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		size_t off = 0;
		while (off < byte_len) {
			ssize_t r = read(fd, raw + off, byte_len - off);
			if (r <= 0) break;
			off += (size_t)r;
		}
		close(fd);
		got = (off == byte_len);
	}
	if (!got) {
		struct timespec ts;
		clock_gettime(CLOCK_MONOTONIC, &ts);
		uint64_t seed = (uint64_t)ts.tv_sec ^ ((uint64_t)ts.tv_nsec << 17) ^
		                ((uint64_t)(uintptr_t)&ts >> 3) ^ (uint64_t)getpid();
		for (size_t i = 0; i < byte_len; i++) {
			seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
			raw[i] = (uint8_t)(seed >> 33);
		}
	}
	for (size_t i = 0; i < byte_len; i++) {
		out[i * 2u] = hex[(raw[i] >> 4) & 0x0Fu];
		out[i * 2u + 1u] = hex[raw[i] & 0x0Fu];
	}
	out[byte_len * 2u] = '\0';
}

static void curl_global_init_once(void) {
	(void)curl_global_init(CURL_GLOBAL_DEFAULT);
	for (int i = 0; i < CURL_LOCK_DATA_LAST; i++) {
		pthread_mutex_init(&g_share_locks[i], NULL);
	}
	g_curl_share = curl_share_init();
	if (g_curl_share) {
		curl_share_setopt(g_curl_share, CURLSHOPT_LOCKFUNC, share_lock_cb);
		curl_share_setopt(g_curl_share, CURLSHOPT_UNLOCKFUNC, share_unlock_cb);
		curl_share_setopt(g_curl_share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
		curl_share_setopt(g_curl_share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
		curl_share_setopt(g_curl_share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
	}
	generate_random_hex(g_forti_client_key, 32u);
	for (size_t i = 0; i < sizeof(g_sophos_machine_id); i++) {
		unsigned int byte_val = 0;
		if (sscanf(g_forti_client_key + (i * 2u), "%2x", &byte_val) == 1) {
			g_sophos_machine_id[i] = (uint8_t)byte_val;
		}
	}
	g_curl_inited = 1;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((destructor))
static void curl_share_teardown(void) {
	goguardian_cache_free();
	cdp_cache_free();
	securly_cluster_cache_free();
	lightspeed_tax_cache_free();
	linewize_cfg_cache_free();
	holt_fp_zscaler_token_cache_free();
	holt_fp_netsupport_cache_free();
	if (!g_curl_inited) return;
	if (g_curl_share) {
		curl_share_cleanup(g_curl_share);
		g_curl_share = NULL;
	}
	for (int i = 0; i < CURL_LOCK_DATA_LAST; i++) {
		pthread_mutex_destroy(&g_share_locks[i]);
	}
	g_curl_inited = 0;
}
#endif

static void ensure_curl_ready(void) {
	pthread_once(&g_curl_once, curl_global_init_once);
}

static int warp_sockopt_cb(void *clientp, curl_socket_t curlfd, curlsocktype purpose) {
	(void)clientp;
#ifdef SO_MARK
	if (purpose == CURLSOCKTYPE_IPCXN) {
		int domain = AF_INET;
		socklen_t dlen = (socklen_t)sizeof(domain);
		if (getsockopt(curlfd, SOL_SOCKET, SO_DOMAIN, &domain, &dlen) != 0) {
			domain = AF_INET;
		}
		uint32_t mark = holt_warp_pick_mark(domain == AF_INET6);
		if (mark != 0u) {
			(void)setsockopt(curlfd, SOL_SOCKET, SO_MARK, &mark, (socklen_t)sizeof(mark));
		}
	}
#else
	(void)curlfd;
	(void)purpose;
#endif
	return CURL_SOCKOPT_OK;
}

static uint64_t probe_mono_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void probe_make_uuid(char out[37]) {
	char hex[33];
	generate_random_hex(hex, 16u);
	hex[12] = '4';
	hex[16] = "89ab"[((unsigned)hex[16]) & 3u];
	snprintf(out, 37, "%.8s-%.4s-%.4s-%.4s-%.12s", hex, hex + 8, hex + 12, hex + 16, hex + 20);
}

static int is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c <= 0x20u || c >= 0x7Fu || c == '"' || c == '\\' || c == '\'' || c == '/' ||
		    c == '?' || c == '#' || c == '@') {
			return 0;
		}
	}
	return 1;
}

/* ---- Encoding helpers ------------------------------------------------------------------------ */

static int url_encode_component(const char *src, char *out, size_t cap) {
	static const char hex[] = "0123456789ABCDEF";
	if (!src || !out || cap == 0) return -1;
	size_t n = 0;
	for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
		unsigned char c = *p;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			if (n + 1u >= cap) return -1;
			out[n++] = (char)c;
		} else {
			if (n + 3u >= cap) return -1;
			out[n++] = '%';
			out[n++] = hex[(c >> 4) & 0x0Fu];
			out[n++] = hex[c & 0x0Fu];
		}
	}
	out[n] = '\0';
	return 0;
}

static int base64url_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
	static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	if (!in || !out) return -1;
	size_t need = ((len + 2u) / 3u) * 4u + 1u;
	if (cap < need) return -1;
	size_t j = 0;
	for (size_t i = 0; i < len; i += 3u) {
		uint32_t v = (uint32_t)in[i] << 16;
		if (i + 1u < len) v |= (uint32_t)in[i + 1u] << 8;
		if (i + 2u < len) v |= (uint32_t)in[i + 2u];
		out[j++] = b64[(v >> 18) & 0x3Fu];
		out[j++] = b64[(v >> 12) & 0x3Fu];
		if (i + 1u < len) out[j++] = b64[(v >> 6) & 0x3Fu];
		if (i + 2u < len) out[j++] = b64[v & 0x3Fu];
	}
	out[j] = '\0';
	return 0;
}

static int base64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
	static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	if (!in || !out) return -1;
	size_t need = ((len + 2u) / 3u) * 4u + 1u;
	if (cap < need) return -1;
	size_t j = 0;
	for (size_t i = 0; i < len; i += 3u) {
		uint32_t v = (uint32_t)in[i] << 16;
		if (i + 1u < len) v |= (uint32_t)in[i + 1u] << 8;
		if (i + 2u < len) v |= (uint32_t)in[i + 2u];
		out[j++] = b64[(v >> 18) & 0x3Fu];
		out[j++] = b64[(v >> 12) & 0x3Fu];
		out[j++] = (i + 1u < len) ? b64[(v >> 6) & 0x3Fu] : '=';
		out[j++] = (i + 2u < len) ? b64[v & 0x3Fu] : '=';
	}
	out[j] = '\0';
	return 0;
}

/* ---- HTTP & JSON helpers --------------------------------------------------------------------- */

typedef struct http_buf {
	char *data;
	size_t len;
	size_t cap;
	size_t max_cap;
} http_buf;

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *ud) {
	if (size != 0 && nmemb > SIZE_MAX / size) return 0;
	size_t total = size * nmemb;
	http_buf *b = (http_buf *)ud;
	if (!b || !ptr || total == 0) return total;
	size_t limit = b->max_cap ? b->max_cap : PROBE_RESP_CAP;
	if (total > limit || b->len + total + 1u > limit) return 0;
	if (b->len + total + 1u > b->cap) {
		size_t ncap = b->cap ? b->cap * 2u : 1024u;
		while (ncap < b->len + total + 1u) ncap *= 2u;
		if (ncap > limit) ncap = limit;
		char *nd = realloc(b->data, ncap);
		if (!nd) return 0;
		b->data = nd;
		b->cap = ncap;
	}
	memcpy(b->data + b->len, ptr, total);
	b->len += total;
	b->data[b->len] = '\0';
	return total;
}

static void apply_mullvad_proxy(CURL *curl, const char *url, int use_warp) {
	if (!curl || !use_warp || !url) return;
	const char *proxy = holt_cred_get("HOLT_MULLVAD_SOCKS5");
	if (!proxy || !proxy[0]) return;
	/* Never route loopback CDP/local traffic through an external SOCKS5 proxy. */
	if (strncmp(url, "http://127.0.0.1", 16) == 0 ||
	    strncmp(url, "http://localhost", 16) == 0 ||
	    strncmp(url, "ws://127.0.0.1", 14) == 0 ||
	    strncmp(url, "ws://localhost", 14) == 0) {
		return;
	}
	curl_easy_setopt(curl, CURLOPT_PROXY, proxy);
}

/* Capture the response headers so the 429 path can read the reset hint. */
typedef struct http_hdrs {
	char buf[1024];
	size_t len;
} http_hdrs;

static size_t header_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
	if (size != 0 && nmemb > SIZE_MAX / size) return 0;
	size_t total = size * nmemb;
	http_hdrs *h = (http_hdrs *)ud;
	if (!h) return total;
	if (h->len + total >= sizeof(h->buf)) {
		size_t room = sizeof(h->buf) - h->len - 1u;
		memcpy(h->buf + h->len, ptr, room);
		h->len += room;
		h->buf[h->len] = '\0';
		return total;
	}
	memcpy(h->buf + h->len, ptr, total);
	h->len += total;
	h->buf[h->len] = '\0';
	return total;
}

/*
 * One GET with a single retry when the upstream answers 429.
 *
 * A rate limit is not a broken endpoint. The upstream said "come back later",
 * so the honest thing is to wait the time it asked for and try once more. If
 * the retry also gets 429 the caller gets a non-2xx status and reports it as
 * UNKNOWN, not ERROR.
 */
static int http_get_text_status(const char *url, const char *accept_hdr, const char *extra_hdr,
                                const char *user_agent, int use_warp, long timeout_ms,
                                long *status_out, char *out, size_t out_cap) {
	if (!url || !out || out_cap == 0) return -1;
	ensure_curl_ready();
	out[0] = '\0';
	if (status_out) *status_out = 0;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	http_buf buf = { .data = NULL, .len = 0, .cap = 0, .max_cap = out_cap };
	http_hdrs rhdrs = { .buf = {0}, .len = 0 };
	struct curl_slist *hdrs = NULL;
	if (accept_hdr && accept_hdr[0]) {
		hdrs = curl_slist_append(hdrs, accept_hdr);
	}
	if (extra_hdr && extra_hdr[0]) {
		hdrs = curl_slist_append(hdrs, extra_hdr);
	}

	curl_easy_setopt(curl, CURLOPT_URL, url);
	if (hdrs) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
	curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
	curl_easy_setopt(curl, CURLOPT_HEADERDATA, &rhdrs);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS,
	                 use_warp ? PROBE_CONNECT_TIMEOUT_MS : timeout_ms);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 2L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_USERAGENT,
	                 (user_agent && user_agent[0]) ? user_agent : PROBE_DEFAULT_UA);
	if (use_warp) {
		curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, warp_sockopt_cb);
		apply_mullvad_proxy(curl, url, use_warp);
	}
	if (g_curl_share) {
		curl_easy_setopt(curl, CURLOPT_SHARE, g_curl_share);
	}

	CURLcode res = CURLE_OK;
	long status = 0;
	for (int attempt = 0; attempt < 2; attempt++) {
		buf.len = 0;
		rhdrs.len = 0;
		rhdrs.buf[0] = '\0';
		res = curl_easy_perform(curl);
		status = 0;
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
		if (res != CURLE_OK || status != 429 || attempt == 1) break;

		/* The upstream asked for a pause. Honour it, wait no longer than the
		 * cap allows, and try exactly once more. */
		int wait = holt_filter_429_reset_seconds(rhdrs.buf);
		if (wait <= 0) wait = 1;
		holt_filter_http_set_last_reset(wait);
		sleep((unsigned)wait);
	}
	if (status_out) *status_out = status;
	holt_filter_http_set_last_status(status);
	if (hdrs) curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (res != CURLE_OK) {
		free(buf.data);
		return -1;
	}
	if (buf.data && buf.len > 0 && buf.len < out_cap) {
		memcpy(out, buf.data, buf.len + 1u);
	}
	free(buf.data);
	if (status < 200 || status >= 300 || !out[0]) {
		return -1;
	}
	return 0;
}

static int http_get_text_opts(const char *url, const char *accept_hdr, const char *extra_hdr,
                              const char *user_agent, int use_warp, long timeout_ms,
                              char *out, size_t out_cap) {
	return http_get_text_status(url, accept_hdr, extra_hdr, user_agent, use_warp, timeout_ms,
	                            NULL, out, out_cap);
}

static int http_get_text(const char *url, const char *accept_hdr, const char *extra_hdr,
                         const char *user_agent, char *out, size_t out_cap) {
	return http_get_text_opts(url, accept_hdr, extra_hdr, user_agent, 1, PROBE_HTTP_TIMEOUT_MS,
	                          out, out_cap);
}

static int http_get_json(const char *url, const char *extra_hdr, char *out, size_t out_cap) {
	return http_get_text(url, "Accept: application/json", extra_hdr, PROBE_DEFAULT_UA, out,
	                     out_cap);
}

// The same request with a budget of its own, for the endpoints that are known to be
// slower than the shared one.
static int http_get_json_slow(const char *url, const char *extra_hdr, long timeout_ms,
                              char *out, size_t out_cap) {
	return http_get_text_opts(url, "Accept: application/json", extra_hdr, PROBE_DEFAULT_UA, 1,
	                          timeout_ms, out, out_cap);
}

static int http_post_json_hdr(const char *url, const char *json_body, const char *extra_hdr,
                              const char *content_type, char *out, size_t out_cap) {
	if (!url || !json_body || !out || out_cap == 0) return -1;
	ensure_curl_ready();
	out[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	http_buf buf = { .data = NULL, .len = 0, .cap = 0, .max_cap = out_cap };
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	hdrs = curl_slist_append(hdrs, (content_type && content_type[0])
	                                   ? content_type
	                                   : "Content-Type: application/json");
	if (extra_hdr && extra_hdr[0]) {
		hdrs = curl_slist_append(hdrs, extra_hdr);
	}

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, PROBE_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, PROBE_HTTP_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 2L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, PROBE_DEFAULT_UA);
	curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, warp_sockopt_cb);
	apply_mullvad_proxy(curl, url, 1);
	if (g_curl_share) {
		curl_easy_setopt(curl, CURLOPT_SHARE, g_curl_share);
	}

	CURLcode res = curl_easy_perform(curl);
	long status = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	if (hdrs) curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (res != CURLE_OK || status < 200 || status >= 300 || !buf.data || buf.len == 0 ||
	    buf.len >= out_cap) {
		free(buf.data);
		return -1;
	}
	memcpy(out, buf.data, buf.len + 1u);
	free(buf.data);
	return 0;
}


/* ---- Blocksi Web & Blocksi AI ----------------------------------------------------------------- */

static const holt_blocksi_bundle_cat *blocksi_bundle_cat_lookup(int id) {
	size_t lo = 0;
	size_t hi = HOLT_BLOCKSI_BUNDLE_CAT_COUNT;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (k_blocksi_bundle_cats[mid].id == id) return &k_blocksi_bundle_cats[mid];
		if (k_blocksi_bundle_cats[mid].id < id) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	return NULL;
}

static int blocksi_bundle_group_verdict_kind(const char *group) {
	if (!group || !group[0]) return 0;
	if (strcmp(group, "Adult/Mature Content") == 0 ||
	    strcmp(group, "Unethical") == 0 ||
	    strcmp(group, "Security Risk") == 0) {
		return 1;
	}
	if (strcmp(group, "Unrated") == 0) return 3;
	return 0;
}

int holt_fp_blocksi_parse_rating(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int cat_id = -1;
	if (json_find_int_key(buf, "Category", 0, &cat_id) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		return -1;
	}

	/* Built-in k_blocksi_web_cats is the verdict-kind authority (preserves deliberate
	 * ALLOW/WARN carve-outs like 207, 300, 301, 303, 310, 103, 104, 105). The generated
	 * background.js table is consulted ONLY when the built-in table has no entry. */
	const char *cname = holt_fp_blocksi_cat_name(cat_id);
	int has_builtin = (strcmp(cname, "Unknown") != 0);
	const holt_blocksi_bundle_cat *bcat = has_builtin ? NULL : blocksi_bundle_cat_lookup(cat_id);
	int vkind = has_builtin ? holt_fp_blocksi_cat_verdict_kind(cat_id)
	                        : (bcat ? blocksi_bundle_group_verdict_kind(bcat->group)
	                                : holt_fp_blocksi_cat_verdict_kind(cat_id));

	if (has_builtin) {
		snprintf(out->category, sizeof(out->category), "%s", cname);
	} else if (bcat && bcat->name && bcat->name[0]) {
		snprintf(out->category, sizeof(out->category), "%s", bcat->name);
	} else if (cat_id == 700 || cat_id < 0 || vkind == 3) {
		snprintf(out->category, sizeof(out->category), "Unrated");
	} else if (vkind == 0) {
		snprintf(out->category, sizeof(out->category), "Unrated (Allowed)");
	} else {
		snprintf(out->category, sizeof(out->category), "Category %d", cat_id);
	}

	if (cat_id == 700 || cat_id < 0 || vkind == 3) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
	} else if (vkind == 2) {
		out->verdict = HOLT_VERDICT_WARN;
	} else if (vkind == 1) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	return 0;
}

static int blocksi_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	/* service1.blocksi.net/getRating.json ignores x-api-key; send it only when explicitly set. */
	const char *api_key = holt_cred_get("HOLT_BLOCKSI_API_KEY");

	char target[512];
	int tn = snprintf(target, sizeof(target), "https://%s", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	char enc_target[1024];
	if (url_encode_component(target, enc_target, sizeof(enc_target)) != 0) return -1;

	char req_url[1280];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "https://service1.blocksi.net/getRating.json?url=%s", enc_target);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char key_hdr[256];
	const char *hdr_arg = NULL;
	if (api_key && api_key[0]) {
		int kn = snprintf(key_hdr, sizeof(key_hdr), "x-api-key: %s", api_key);
		if (kn <= 0 || (size_t)kn >= sizeof(key_hdr)) return -1;
		hdr_arg = key_hdr;
	}

	char body[4096];
	// service1.blocksi.net answers in 30ms when it is warm and in 3.3s to 4.9s when it is
	// not, so the shared 1200ms budget turned the slow case into a probe error.
	int got = http_get_json_slow(req_url, hdr_arg, BLOCKSI_HTTP_TIMEOUT_MS, body, sizeof(body));
	if (got != 0) {
		/* One retry on transport failure before reporting probe error. */
		got = http_get_json_slow(req_url, hdr_arg, BLOCKSI_HTTP_TIMEOUT_MS, body, sizeof(body));
	}
	if (got != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Blocksi HTTP failure");
		return -1;
	}

	if (holt_fp_blocksi_parse_rating(body, strlen(body), out) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Blocksi parse failure");
		return -1;
	}
	return 0;
}

/* ---- FortiGuard ------------------------------------------------------------------------------- */

/* Category table aligned with Civil/misc/filters/fortiguard/checker.ts. */
static const char *fortiguard_cat_name(int id, int *verdict_kind) {
	/* verdict_kind: 0 = allow, 1 = block, 2 = warn, 3 = unknown */
	*verdict_kind = 0;
	switch (id) {
	case 0:   *verdict_kind = 3; return "Not Rated";
	case 1:   *verdict_kind = 1; return "Drug Abuse";
	case 2:   return "Alternative Beliefs";
	case 3:   *verdict_kind = 1; return "Hacking";
	case 4:   *verdict_kind = 1; return "Illegal or Unethical";
	case 5:   *verdict_kind = 1; return "Discrimination";
	case 6:   *verdict_kind = 1; return "Explicit Violence";
	case 7:   return "Abortion";
	case 8:   *verdict_kind = 1; return "Other Adult Materials";
	case 9:   return "Advocacy Organizations";
	case 10:  *verdict_kind = 1; return "Alcohol and Tobacco";
	case 11:  *verdict_kind = 1; return "Gambling";
	case 12:  *verdict_kind = 1; return "Extremist Groups";
	case 13:  *verdict_kind = 1; return "Nudity and Risque";
	case 14:  *verdict_kind = 1; return "Pornography";
	case 15:  *verdict_kind = 1; return "Dating";
	case 16:  *verdict_kind = 1; return "Weapons (Sales)";
	case 17:  return "Advertising";
	case 18:  return "Brokerage and Trading";
	case 19:  return "Freeware and Software Downloads";
	case 20:  return "Games";
	case 23:  return "Web-based Email";
	case 24:  return "File Sharing and Storage";
	case 25:  return "Streaming Media and Download";
	case 26:  *verdict_kind = 1; return "Malicious Websites";
	case 28:  return "Entertainment";
	case 29:  return "Arts and Culture";
	case 30:  return "Education";
	case 31:  return "Finance and Banking";
	case 33:  return "Health and Wellness";
	case 34:  return "Job Search";
	case 35:  return "Medicine";
	case 36:  return "News and Media";
	case 37:  return "Social Networking";
	case 38:  return "Political Organizations";
	case 39:  return "Reference";
	case 40:  return "Global Religion";
	case 41:  return "Search Engines and Portals";
	case 42:  return "Shopping";
	case 43:  return "General Organizations";
	case 44:  return "Society and Lifestyles";
	case 46:  return "Sports";
	case 47:  return "Travel";
	case 48:  return "Personal Vehicles";
	case 49:  return "Business";
	case 50:  return "Information and Computer Security";
	case 51:  return "Government and Legal Organizations";
	case 52:  return "Information Technology";
	case 53:  return "Armed Forces";
	case 54:  return "Dynamic Content";
	case 55:  return "Meaningless Content";
	case 56:  return "Web Hosting";
	case 57:  *verdict_kind = 1; return "Marijuana";
	case 58:  return "Folklore";
	case 59:  *verdict_kind = 1; return "Proxy Avoidance";
	case 61:  *verdict_kind = 1; return "Phishing";
	case 62:  return "Plagiarism";
	case 63:  return "Sex Education";
	case 64:  *verdict_kind = 1; return "Alcohol";
	case 65:  *verdict_kind = 1; return "Tobacco";
	case 66:  *verdict_kind = 1; return "Lingerie and Swimsuit";
	case 67:  *verdict_kind = 1; return "Sports Hunting and War Games";
	case 68:  return "Web Chat";
	case 69:  return "Instant Messaging";
	case 70:  return "Newsgroups and Message Boards";
	case 71:  return "Digital Postcards";
	case 72:  return "Peer-to-peer File Sharing";
	case 75:  return "Internet Radio and TV";
	case 76:  return "Internet Telephony";
	case 77:  return "Child Education";
	case 78:  return "Real Estate";
	case 79:  return "Restaurant and Dining";
	case 80:  return "Personal Websites and Blogs";
	case 81:  return "Secure Websites";
	case 82:  return "Content Servers";
	case 83:  *verdict_kind = 1; return "Child Abuse";
	case 84:  return "Web-based Applications";
	case 85:  return "Domain Parking";
	case 86:  *verdict_kind = 1; return "Spam URLs";
	case 87:  return "Personal Privacy";
	case 88:  *verdict_kind = 2; return "Dynamic DNS";
	case 89:  return "Auction";
	case 90:  *verdict_kind = 2; return "Newly Observed Domain";
	case 91:  *verdict_kind = 2; return "Newly Registered Domain";
	case 92:  return "Charitable Organizations";
	case 93:  return "Remote Access";
	case 94:  return "Web Analytics";
	case 95:  return "Online Meeting";
	case 96:  *verdict_kind = 1; return "Terrorism";
	case 97:  return "URL Shortening";
	case 98:  *verdict_kind = 1; return "Crypto Mining";
	case 99:  *verdict_kind = 1; return "Potentially Unwanted Program";
	case 100: return "Artificial Intelligence Technology";
	case 101: return "Cryptocurrency";
	default:  return NULL;
	}
}

int holt_fp_fortiguard_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int status = -1;
	if (json_find_int_key(buf, "status", 0, &status) != 0 || status != 0) {
		return -1;
	}
	int cat_id = -1;
	if (json_find_int_key(buf, "data", 1, &cat_id) != 0) {
		return -1;
	}

	int vkind = 0;
	const char *cname = fortiguard_cat_name(cat_id, &vkind);
	if (!cname && cat_id > 0) {
		cname = holt_fp_fortiguard_vr_cat_name(cat_id);
	}
	if (cname) {
		snprintf(out->category, sizeof(out->category), "%s", cname);
	} else if (cat_id == 0 || cat_id < 0 || vkind == 3) {
		snprintf(out->category, sizeof(out->category), "Not Rated");
	} else if (vkind == 0) {
		snprintf(out->category, sizeof(out->category), "Unrated (Allowed)");
	} else {
		snprintf(out->category, sizeof(out->category), "Category %d", cat_id);
	}

	if (cat_id == 0 || cat_id < 0 || vkind == 3) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
	} else if (vkind == 2) {
		out->verdict = HOLT_VERDICT_WARN;
	} else if (vkind == 1) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	return 0;
}

static int fortiguard_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !is_safe_host(host)) return -1;
	ensure_curl_ready();

	static const char *const k_bases[3] = {
		"https://wsfgd1.fortiguard.net:3400",
		"https://wsfgd2.fortiguard.net:3400",
		"https://globalurl.fortinet.net",
	};
	static const char *const k_catvers[3] = { "10", "9", "8" };

	char full_target[512];
	if (canonical_url && canonical_url[0]) {
		snprintf(full_target, sizeof(full_target), "%s", canonical_url);
	} else {
		snprintf(full_target, sizeof(full_target), "https://%s/", host);
	}
	char origin_target[512];
	snprintf(origin_target, sizeof(origin_target), "https://%s/", host);

	char enc_full[1024];
	char enc_origin[1024];
	if (url_encode_component(full_target, enc_full, sizeof(enc_full)) != 0 ||
	    url_encode_component(origin_target, enc_origin, sizeof(enc_origin)) != 0) {
		return -1;
	}

	for (size_t bi = 0; bi < 3u; bi++) {
		for (size_t vi = 0; vi < 3u; vi++) {
			for (int trimmed = 0; trimmed < 2; trimmed++) {
				const char *qurl = trimmed ? enc_origin : enc_full;
				char req_url[1536];
				int rn = snprintf(req_url, sizeof(req_url),
				                  "%s/service/wfquery"
				                  "?protver=1.0&cltkey=%s&clttype=ie&type=cate&catver=%s&qurl=%s",
				                  k_bases[bi], g_forti_client_key, k_catvers[vi], qurl);
				if (rn <= 0 || (size_t)rn >= sizeof(req_url)) break;

				char body[4096];
				long http_status = 0;
				int rc = http_get_text_status(req_url, "Accept: application/json", NULL,
				                              PROBE_DEFAULT_UA, 1, PROBE_HTTP_TIMEOUT_MS,
				                              &http_status, body, sizeof(body));
				if (http_status == 414 && !trimmed) {
					continue; /* Retry once with origin-only URL */
				}
				if (rc != 0) {
					break; /* Try next base URL / catver */
				}
				int jstatus = -1;
				if (json_find_int_key(body, "status", 0, &jstatus) == 0 &&
				    (jstatus == 2 || jstatus == 3) && !trimmed) {
					continue; /* FortiClient retries status 2/3 with origin-only URL */
				}
				if (holt_fp_fortiguard_parse_response(body, strlen(body), out) == 0) {
					return 0;
				}
				break;
			}
		}
	}
	snprintf(out->category, sizeof(out->category), "Probe error: FortiGuard unavailable");
	return -1;
}

/* ---- Linewize --------------------------------------------------------------------------------- */

static void format_linewize_cat(const char *raw, char *out, size_t out_cap) {
	if (!raw || !*raw || !out || out_cap == 0) {
		if (out && out_cap > 0) out[0] = '\0';
		return;
	}
	const char *dot = strrchr(raw, '.');
	const char *src = (dot && dot[1]) ? dot + 1 : raw;

	static const struct { const char *slug; const char *label; } k_linewize_pretty[] = {
		{ "softwareandtech",  "Software & Tech" },
		{ "searchengines",    "Search Engines" },
		{ "socialnetworking", "Social Networking" },
		{ "onlinegames",      "Online Games" },
		{ "streamingmedia",   "Streaming Media" },
		{ "webhosting",       "Web Hosting" },
		{ "newsandmedia",     "News & Media" },
		{ "adultcontent",     "Adult Content" },
	};
	for (size_t i = 0; i < sizeof(k_linewize_pretty) / sizeof(k_linewize_pretty[0]); i++) {
		if (strcasecmp(src, k_linewize_pretty[i].slug) == 0) {
			snprintf(out, out_cap, "%s", k_linewize_pretty[i].label);
			return;
		}
	}
	size_t n = 0;
	int cap_next = 1;
	for (; *src && n + 1u < out_cap; src++) {
		if (*src == '_' || *src == '-' || *src == ' ') {
			if (n > 0 && out[n - 1u] != ' ') {
				out[n++] = ' ';
			}
			cap_next = 1;
		} else {
			out[n++] = cap_next ? (char)toupper((unsigned char)*src) : (char)tolower((unsigned char)*src);
			cap_next = 0;
		}
	}
	out[n] = '\0';

	/* Replace " And " with " & " for crisp compact display. */
	char *and_p = strstr(out, " And ");
	if (and_p) {
		and_p[1] = '&';
		memmove(and_p + 2, and_p + 4, strlen(and_p + 4) + 1u);
	}
}

#define LINEWIZE_CFG_TTL_MS (3600u * 1000u)

static pthread_mutex_t g_lw_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_lw_email[256];
static char g_lw_verdict_url[256];
static char g_lw_device_id[128];
static uint64_t g_lw_expires_ms = 0;

static void linewize_cfg_cache_free(void) {
	pthread_mutex_lock(&g_lw_mu);
	g_lw_email[0] = '\0';
	g_lw_verdict_url[0] = '\0';
	g_lw_device_id[0] = '\0';
	g_lw_expires_ms = 0;
	pthread_mutex_unlock(&g_lw_mu);
}

static int linewize_discover_config(const char *email, char *verdict_url_out, size_t vcap,
                                    char *device_id_out, size_t dcap) {
	uint64_t now = probe_mono_ms();
	pthread_mutex_lock(&g_lw_mu);
	if (g_lw_verdict_url[0] && now < g_lw_expires_ms && strcasecmp(g_lw_email, email) == 0) {
		snprintf(verdict_url_out, vcap, "%s", g_lw_verdict_url);
		snprintf(device_id_out, dcap, "%s", g_lw_device_id);
		pthread_mutex_unlock(&g_lw_mu);
		return 0;
	}
	pthread_mutex_unlock(&g_lw_mu);

	static const char *const k_regions[6] = {
		"beta-1", "sit", "syd-1", "syd-2", "uk-1", "us-1"
	};
	char enc_email[512];
	if (url_encode_component(email, enc_email, sizeof(enc_email)) != 0) return -1;

	for (size_t i = 0; i < 6u; i++) {
		char uid_url[768];
		snprintf(uid_url, sizeof(uid_url),
		         "https://configuration-gw.%s.linewize.net/get/configuration/userid?identity=%s",
		         k_regions[i], enc_email);
		char uid_body[2048];
		if (http_get_json(uid_url, NULL, uid_body, sizeof(uid_body)) != 0) continue;

		char uid[128] = { 0 };
		char did[128] = { 0 };
		if (json_find_str_after(uid_body, "userid", uid, sizeof(uid)) != 0 &&
		    json_find_str_after(uid_body, "userId", uid, sizeof(uid)) != 0) {
			continue;
		}
		if (json_find_str_after(uid_body, "deviceid", did, sizeof(did)) != 0 &&
		    json_find_str_after(uid_body, "deviceId", did, sizeof(did)) != 0) {
			snprintf(did, sizeof(did), "chrome");
		}

		char enc_uid[256], enc_did[256];
		if (url_encode_component(uid, enc_uid, sizeof(enc_uid)) != 0 ||
		    url_encode_component(did, enc_did, sizeof(enc_did)) != 0) {
			continue;
		}
		char cfg_url[1024];
		snprintf(cfg_url, sizeof(cfg_url),
		         "https://configuration-gw.%s.linewize.net/get/configuration/chrome-extension"
		         "?user=%s&deviceid=%s&agt=chrome&ver=3.3.0",
		         k_regions[i], enc_uid, enc_did);
		char actor_hdr[192];
		snprintf(actor_hdr, sizeof(actor_hdr), "X-Actor-Id: %s", uid);
		char cfg_body[8192];
		if (http_get_json(cfg_url, actor_hdr, cfg_body, sizeof(cfg_body)) != 0) continue;

		char vurl[256] = { 0 };
		if (json_find_str_after(cfg_body, "verdict_server", vurl, sizeof(vurl)) != 0 &&
		    json_find_str_after(cfg_body, "verdictServer", vurl, sizeof(vurl)) != 0 &&
		    json_find_str_after(cfg_body, "verdict_server_url", vurl, sizeof(vurl)) != 0) {
			continue;
		}
		size_t vlen = strlen(vurl);
		while (vlen > 0 && vurl[vlen - 1u] == '/') vurl[--vlen] = '\0';
		if (vlen == 0) continue;

		pthread_mutex_lock(&g_lw_mu);
		snprintf(g_lw_email, sizeof(g_lw_email), "%s", email);
		snprintf(g_lw_verdict_url, sizeof(g_lw_verdict_url), "%s", vurl);
		snprintf(g_lw_device_id, sizeof(g_lw_device_id), "%s", did);
		g_lw_expires_ms = now + LINEWIZE_CFG_TTL_MS;
		pthread_mutex_unlock(&g_lw_mu);

		snprintf(verdict_url_out, vcap, "%s", vurl);
		snprintf(device_id_out, dcap, "%s", did);
		return 0;
	}
	return -1;
}

int holt_fp_linewize_parse_verdict(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[8192];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int verdict = -1;
	if (json_find_int_key(buf, "verdict", 0, &verdict) != 0) {
		char vstr[32] = { 0 };
		if (json_find_str_after(buf, "verdict", vstr, sizeof(vstr)) != 0) {
			return -1;
		}
		if (strcasecmp(vstr, "BLOCK") == 0) verdict = 0;
		else if (strcasecmp(vstr, "ALLOW") == 0 || strcasecmp(vstr, "BYPASS") == 0) verdict = 1;
		else if (strcasecmp(vstr, "WARN") == 0) verdict = 2;
		else verdict = -1;
	}

	char raw_sig[128] = { 0 };
	(void)json_find_str_after(buf, "signature", raw_sig, sizeof(raw_sig));

	char raw_cat[128] = { 0 };
	if (json_find_str_after(buf, "subCategory", raw_cat, sizeof(raw_cat)) != 0) {
		(void)json_find_str_after(buf, "category", raw_cat, sizeof(raw_cat));
	}
	char pretty_cat[128] = { 0 };
	format_linewize_cat(raw_cat, pretty_cat, sizeof(pretty_cat));

	/* If the server explicitly returned signature "Fallback" without a block,
	 * it had no affirmative rating for the domain. */
	if (verdict != 0 && strcmp(raw_sig, "Fallback") == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s",
		         pretty_cat[0] ? pretty_cat : "Unrated");
		return 0;
	}

	if (verdict == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s",
		         pretty_cat[0] ? pretty_cat : "Blocked");
	} else if (verdict == 1) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s",
		         pretty_cat[0] ? pretty_cat : "Allowed");
	} else if (verdict == 2) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "%s",
		         pretty_cat[0] ? pretty_cat : "Warning");
	} else {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s",
		         pretty_cat[0] ? pretty_cat : "Unknown");
	}
	return 0;
}

static int linewize_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	char enc_host[512];
	if (url_encode_component(host, enc_host, sizeof(enc_host)) != 0) return -1;

	const char *email = holt_cred_get("HOLT_LINEWIZE_EMAIL");
	char base_url[256] = "https://mvgateway.syd-1.linewize.net";
	char device_id[128] = "otorohanga.college.nz";
	char identity[256] = "null";
	if (email && email[0]) {
		char disc_url[256] = { 0 };
		char disc_did[128] = { 0 };
		if (linewize_discover_config(email, disc_url, sizeof(disc_url), disc_did, sizeof(disc_did)) == 0) {
			snprintf(base_url, sizeof(base_url), "%s", disc_url);
			snprintf(device_id, sizeof(device_id), "%s", disc_did);
			if (url_encode_component(email, identity, sizeof(identity)) != 0) {
				snprintf(identity, sizeof(identity), "null");
			}
		}
	}

	char enc_did[256];
	if (url_encode_component(device_id, enc_did, sizeof(enc_did)) != 0) return -1;

	char req_url[1536];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "%s/get/verdict"
	                  "?deviceid=%s&cev=3.3.0&identity=%s"
	                  "&chrome_id=ddfbkhpmcdbciejenfcolaaiebnjcbfc"
	                  "&requested_website=%s&requested_path=%%2F"
	                  "&is_delegation_active=false&is_on_network=false",
	                  base_url, enc_did, identity, enc_host);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[8192];
	if (http_get_json(req_url, NULL, body, sizeof(body)) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Linewize HTTP failure");
		return -1;
	}
	if (holt_fp_linewize_parse_verdict(body, strlen(body), out) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Linewize parse failure");
		return -1;
	}
	return 0;
}

/* ---- Lightspeed Relay (WebSocket via libcurl 8.x) --------------------------------------------- */

/* Category table aligned with live lsrelay categories.json taxonomy. */
static const char *lightspeed_cat_name(int id, int *is_blocked) {
	*is_blocked = 0;
	switch (id) {
	case 0:    return "Unknown";
	case 1:    return "Local Allow";
	case 2:    *is_blocked = 1; return "Local Block";
	case 3:    return "Ads";
	case 4:    *is_blocked = 1; return "Mature";
	case 5:    return "Audio & Video";
	case 6:    return "Business";
	case 7:    return "Errors";
	case 8:    *is_blocked = 1; return "Drugs";
	case 9:    return "Education";
	case 10:   return "Finance";
	case 11:   return "Forums";
	case 12:   *is_blocked = 1; return "Gambling";
	case 13:   return "Games";
	case 14:   return "General";
	case 15:   return "Government";
	case 18:   return "Jobs";
	case 19:   return "Email";
	case 20:   return "News";
	case 21:   *is_blocked = 1; return "Pornography";
	case 28:   *is_blocked = 1; return "Security / Proxy";
	case 29:   return "Shopping";
	case 30:   return "Sports";
	case 31:   *is_blocked = 1; return "Suspicious";
	case 32:   *is_blocked = 1; return "Violence";
	case 33:   *is_blocked = 1; return "Warez / Hacking";
	case 34:   return "Directory";
	case 36:   return "Travel";
	case 37:   return "Automobile";
	case 38:   return "Newsgroups";
	case 39:   *is_blocked = 1; return "Personals";
	case 40:   return "Humor";
	case 42:   *is_blocked = 1; return "Alcohol";
	case 43:   return "Health";
	case 44:   return "Science";
	case 45:   return "Entertainment";
	case 46:   return "Kids & Teens";
	case 47:   return "Arts";
	case 48:   return "Literature";
	case 49:   return "Music";
	case 50:   return "Education / Music";
	case 55:   *is_blocked = 1; return "Spam";
	case 57:   return "Computers";
	case 58:   return "Religion";
	case 60:   return "P2P";
	case 61:   return "Instant Messaging";
	case 66:   *is_blocked = 1; return "Weapons";
	case 67:   *is_blocked = 1; return "Access Denied";
	case 68:   return "Law";
	case 70:   *is_blocked = 1; return "Mature Language";
	case 71:   return "Blogs";
	case 72:   return "Security";
	case 74:   return "Educational Games";
	case 79:   return "Society";
	case 80:   return "Sex Education";
	case 81:   return "Auctions";
	case 85:   return "Search";
	case 94:   *is_blocked = 1; return "Illicit Pornography";
	case 97:   return "Crime";
	case 100:  *is_blocked = 1; return "Mature Art";
	case 101:  *is_blocked = 1; return "Mature Bodyart";
	case 102:  *is_blocked = 1; return "Mature Games";
	case 103:  *is_blocked = 1; return "Adult Lifestyles";
	case 112:  return "Plagiarism";
	case 113:  return "Parked";
	case 117:  return "Social Networking";
	case 118:  *is_blocked = 1; return "Dating";
	case 126:  *is_blocked = 1; return "Offensive";
	case 127:  return "File Hosting";
	case 131:  return "Radio & TV";
	case 133:  return "URL Shorteners";
	case 134:  *is_blocked = 1; return "Malware";
	case 135:  return "Translators";
	case 136:  return "Cloud Storage";
	case 137:  *is_blocked = 1; return "Extremism";
	case 140:  return "Artificial Intelligence";
	case 141:  return "Generative AI";
	case 142:  return "AI Detective";
	case 900:  return "YouTube";
	case 1003: *is_blocked = 1; return "Lockout Custom Block List";
	case 1004: return "Under Review";
	case 1005: return "Unknown .Zip / .Mov TLDs";
	case 1006: return "Replit Domains";
	case 1007: return "AWS Class Domains";
	case 1008: return "Ignite Reading Allow";
	default:   return NULL;
	}
}

#define LS_PUBKEY_B64 HOLT_LSTENANT_PUBKEY_B64

static void lightspeed_tax_cache_free(void) {
	holt_fp_lstenant_cache_clear();
}

#if defined(HOLT_HAVE_OPENSSL) || defined(HOLT_HAVE_OPENSSL_CRYPTO)
static int ls_b64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len) {
	static const int8_t dec[128] = {
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
		-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
		52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
		-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
		15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
		-1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
		41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1
	};
	size_t n = 0;
	int val = 0;
	int valb = -8;
	for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
		if (*p == '\r' || *p == '\n') continue;
		if (*p == '=') break;
		if (*p >= 128u || dec[*p] < 0) return -1;
		val = (val << 6) + dec[*p];
		valb += 6;
		if (valb >= 0) {
			if (n >= out_cap) return -1;
			out[n++] = (uint8_t)((val >> valb) & 0xFF);
			valb -= 8;
		}
	}
	*out_len = n;
	return 0;
}

typedef struct ls_kv {
	const char *key;
	size_t klen;
	const char *val_start;
	size_t vlen;
} ls_kv;

static int ls_cmp_kv(const void *a, const void *b) {
	const ls_kv *x = (const ls_kv *)a;
	const ls_kv *y = (const ls_kv *)b;
	size_t minl = x->klen < y->klen ? x->klen : y->klen;
	int c = memcmp(x->key, y->key, minl);
	if (c != 0) return c;
	return (x->klen < y->klen) ? -1 : (x->klen > y->klen ? 1 : 0);
}

static const char *ls_skip_ws(const char *p, const char *end) {
	while (p < end && isspace((unsigned char)*p)) p++;
	return p;
}

static const char *ls_skip_val(const char *p, const char *end) {
	p = ls_skip_ws(p, end);
	if (p >= end) return NULL;
	if (*p == '"') {
		p++;
		while (p < end) {
			if (*p == '\\' && p + 1 < end) { p += 2; continue; }
			if (*p == '"') return p + 1;
			p++;
		}
		return NULL;
	}
	if (*p == '{' || *p == '[') {
		char open = *p;
		char close = (open == '{') ? '}' : ']';
		int depth = 1;
		p++;
		while (p < end && depth > 0) {
			if (*p == '"') {
				p = ls_skip_val(p, end);
				if (!p) return NULL;
				continue;
			}
			if (*p == open) depth++;
			else if (*p == close) depth--;
			p++;
		}
		return depth == 0 ? p : NULL;
	}
	while (p < end && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) p++;
	return p;
}

static int ls_canon_append(char **buf, size_t *len, size_t *cap, const char *s, size_t slen) {
	if (*len + slen + 1u > *cap) {
		size_t ncap = (*cap ? *cap : 256u) * 2u;
		while (ncap < *len + slen + 1u) ncap *= 2u;
		char *nb = realloc(*buf, ncap);
		if (!nb) return -1;
		*buf = nb;
		*cap = ncap;
	}
	memcpy(*buf + *len, s, slen);
	*len += slen;
	(*buf)[*len] = '\0';
	return 0;
}

static int ls_canon_val(const char *p, const char *end, int drop_sig,
                        char **buf, size_t *len, size_t *cap) {
	p = ls_skip_ws(p, end);
	if (p >= end) return -1;
	if (*p == '{') {
		ls_kv kvs[64];
		size_t nkv = 0;
		p = ls_skip_ws(p + 1, end);
		while (p < end && *p != '}') {
			if (*p != '"' || nkv >= 64u) return -1;
			const char *ks = p + 1;
			const char *ke = ls_skip_val(p, end);
			if (!ke) return -1;
			size_t klen = (size_t)((ke - 1) - ks);
			p = ls_skip_ws(ke, end);
			if (p >= end || *p != ':') return -1;
			const char *vs = ls_skip_ws(p + 1, end);
			const char *ve = ls_skip_val(vs, end);
			if (!ve) return -1;
			if (!(drop_sig && klen == 9u && memcmp(ks, "signature", 9) == 0)) {
				kvs[nkv].key = ks;
				kvs[nkv].klen = klen;
				kvs[nkv].val_start = vs;
				kvs[nkv].vlen = (size_t)(ve - vs);
				nkv++;
			}
			p = ls_skip_ws(ve, end);
			if (p < end && *p == ',') p = ls_skip_ws(p + 1, end);
		}
		qsort(kvs, nkv, sizeof(kvs[0]), ls_cmp_kv);
		if (ls_canon_append(buf, len, cap, "{", 1) != 0) return -1;
		for (size_t i = 0; i < nkv; i++) {
			if (i > 0 && ls_canon_append(buf, len, cap, ",", 1) != 0) return -1;
			if (ls_canon_append(buf, len, cap, "\"", 1) != 0 ||
			    ls_canon_append(buf, len, cap, kvs[i].key, kvs[i].klen) != 0 ||
			    ls_canon_append(buf, len, cap, "\":", 2) != 0) return -1;
			if (ls_canon_val(kvs[i].val_start, kvs[i].val_start + kvs[i].vlen, 0,
			                 buf, len, cap) != 0) return -1;
		}
		return ls_canon_append(buf, len, cap, "}", 1);
	}
	if (*p == '[') {
		if (ls_canon_append(buf, len, cap, "[", 1) != 0) return -1;
		p = ls_skip_ws(p + 1, end);
		size_t idx = 0;
		while (p < end && *p != ']') {
			if (idx > 0 && ls_canon_append(buf, len, cap, ",", 1) != 0) return -1;
			const char *ve = ls_skip_val(p, end);
			if (!ve) return -1;
			if (ls_canon_val(p, ve, 0, buf, len, cap) != 0) return -1;
			idx++;
			p = ls_skip_ws(ve, end);
			if (p < end && *p == ',') p = ls_skip_ws(p + 1, end);
		}
		return ls_canon_append(buf, len, cap, "]", 1);
	}
	const char *ve = ls_skip_val(p, end);
	if (!ve) return -1;
	return ls_canon_append(buf, len, cap, p, (size_t)(ve - p));
}
#endif /* HOLT_HAVE_OPENSSL || HOLT_HAVE_OPENSSL_CRYPTO */

int holt_fp_lightspeed_verify_reply(const char *body, size_t len) {
#if defined(HOLT_HAVE_OPENSSL) || defined(HOLT_HAVE_OPENSSL_CRYPTO)
	if (!body || len == 0) return 0;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char sig_b64[256] = { 0 };
	if (json_find_str_after(buf, "signature", sig_b64, sizeof(sig_b64)) != 0 || !sig_b64[0]) {
		return 0;
	}
	uint8_t sig[64];
	size_t sig_len = 0;
	if (ls_b64_decode(sig_b64, sig, sizeof(sig), &sig_len) != 0 || sig_len != 64u) {
		return 0;
	}
	uint8_t pub[32];
	size_t pub_len = 0;
	if (ls_b64_decode(LS_PUBKEY_B64, pub, sizeof(pub), &pub_len) != 0 || pub_len != 32u) {
		return 0;
	}

	char *canon = NULL;
	size_t clen = 0, ccap = 0;
	if (ls_canon_val(buf, buf + n, 1, &canon, &clen, &ccap) != 0 || !canon) {
		free(canon);
		return 0;
	}

	EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32u);
	EVP_MD_CTX *mctx = EVP_MD_CTX_new();
	int ok = 0;
	if (pkey && mctx &&
	    EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
	    EVP_DigestVerify(mctx, sig, 64u, (const unsigned char *)canon, clen) == 1) {
		ok = 1;
	}
	if (mctx) EVP_MD_CTX_free(mctx);
	if (pkey) EVP_PKEY_free(pkey);
	free(canon);
	return ok;
#else
	(void)body;
	(void)len;
	return -1;
#endif
}

int holt_fp_lightspeed_parse_reply(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int cat_ids[16];
	size_t ncats = 0;
	const char *cats_p = json_find_key_value(buf, "cats");
	if (cats_p && *cats_p == '[') {
		cats_p++;
		while (*cats_p && *cats_p != ']' && ncats < 16u) {
			while (*cats_p && (isspace((unsigned char)*cats_p) || *cats_p == ',')) cats_p++;
			if (!*cats_p || *cats_p == ']') break;
			if (!isdigit((unsigned char)*cats_p) && *cats_p != '-') break;
			char *end = NULL;
			long v = strtol(cats_p, &end, 10);
			if (end == cats_p) break;
			cat_ids[ncats++] = (int)v;
			cats_p = end;
		}
	}
	if (ncats == 0) {
		int single = -1;
		if (json_find_int_key(buf, "cat", 0, &single) != 0) {
			return -1;
		}
		cat_ids[ncats++] = single;
	}

	int any_blocked = 0;
	int all_zero = 1;
	char blocked_name[64] = { 0 };
	char first_specific[64] = { 0 };
	char joined[128] = { 0 };
	size_t jpos = 0;
	size_t jcount = 0;

	for (size_t i = 0; i < ncats; i++) {
		int cid = cat_ids[i];
		if (cid != 0) all_zero = 0;
		int is_blocked = 0;
		const char *cname = lightspeed_cat_name(cid, &is_blocked);
		if (cid != 0) {
			int pol = holt_fp_lstenant_policy_is_blocked(HOLT_LSTENANT_DEFAULT_CUSTOMER_ID, cid);
			if (pol >= 0) is_blocked = pol;
		}
		char tax_buf[64];
		const char *resolved = holt_fp_lstenant_lookup_cached(
		    HOLT_LSTENANT_DEFAULT_CUSTOMER_ID, cid, tax_buf, sizeof(tax_buf));
		if (!resolved) resolved = cname;
		if (!resolved && cid != 0) {
			const char *static_name = holt_fp_lightspeed_cat_name(cid);
			if (strcmp(static_name, "Unknown") != 0) {
				resolved = static_name;
			}
		}

		char label[64];
		if (resolved) {
			const char *s = resolved;
			if (strncasecmp(s, "EvergreenPS ", 12) == 0 && s[12]) s += 12;
			else if (strncasecmp(s, "Evergreen PS ", 13) == 0 && s[13]) s += 13;
			else if (strncasecmp(s, "Evergreen ", 10) == 0 && s[10]) s += 10;
			else if (strncasecmp(s, "BSD ", 4) == 0 && s[4]) s += 4;
			if (strcasecmp(s, "Deny") == 0) {
				snprintf(label, sizeof(label), "Blocked");
			} else if (strcasecmp(s, "porn") == 0) {
				snprintf(label, sizeof(label), "Pornography");
			} else if (strcasecmp(s, "porn.illicit") == 0) {
				snprintf(label, sizeof(label), "Illicit Pornography");
			} else if (strcasecmp(s, "youtube") == 0) {
				snprintf(label, sizeof(label), "YouTube");
			} else if (strcasecmp(s, "security.proxy") == 0) {
				snprintf(label, sizeof(label), "Security / Proxy");
			} else {
				snprintf(label, sizeof(label), "%s", s);
				if (label[0] >= 'a' && label[0] <= 'z') {
					label[0] = (char)(label[0] - 'a' + 'A');
				}
			}
		} else if (cid == 0) {
			snprintf(label, sizeof(label), "Unrated");
		} else {
			snprintf(label, sizeof(label), "Category %d", cid);
		}

		int is_generic_deny = (strcasecmp(label, "Blocked") == 0 ||
		                       strcasecmp(label, "Deny") == 0 ||
		                       strcasecmp(label, "Lockout Custom Block List") == 0 ||
		                       strcasecmp(label, "Access Denied") == 0 ||
		                       strcasecmp(label, "Local Block") == 0);
		if (cid != 0 && !first_specific[0] && !is_generic_deny &&
		    strncmp(label, "Category ", 9) != 0) {
			snprintf(first_specific, sizeof(first_specific), "%s", label);
		}

		if (is_blocked) {
			if (!any_blocked) {
				any_blocked = 1;
				snprintf(blocked_name, sizeof(blocked_name), "%s", label);
			} else if ((strcasecmp(blocked_name, "Blocked") == 0 ||
			            strcasecmp(blocked_name, "Lockout Custom Block List") == 0) &&
			           !is_generic_deny) {
				snprintf(blocked_name, sizeof(blocked_name), "%s", label);
			}
		}
		if (jcount < 3u) {
			int w = snprintf(joined + jpos, sizeof(joined) - jpos, "%s%s",
			                 jcount ? ", " : "", label);
			if (w > 0 && (size_t)w < sizeof(joined) - jpos) {
				jpos += (size_t)w;
				jcount++;
			}
		}
	}

	if (all_zero) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unrated");
	} else if (any_blocked) {
		out->verdict = HOLT_VERDICT_BLOCK;
		if ((strcasecmp(blocked_name, "Blocked") == 0 ||
		     strcasecmp(blocked_name, "Lockout Custom Block List") == 0) &&
		    first_specific[0]) {
			snprintf(out->category, sizeof(out->category), "%s", first_specific);
		} else {
			snprintf(out->category, sizeof(out->category), "%s",
			         blocked_name[0] ? blocked_name : "Blocked");
		}
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", joined[0] ? joined : "Allowed");
	}
	return 0;
}

int holt_fp_lightspeed_check_tenant(const char *customer_id, const char *agent_id,
                                    const char *host, holt_filter_result *out) {
	if (!host || !out || !is_safe_host(host)) return -1;
	if (!customer_id || !customer_id[0]) customer_id = HOLT_LSTENANT_DEFAULT_CUSTOMER_ID;
	if (!agent_id || !agent_id[0]) agent_id = HOLT_LSTENANT_DEFAULT_AGENT_ID;
	if (!holt_fp_lstenant_valid_customer_id(customer_id)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: invalid Lightspeed customer_id");
		return -1;
	}

	char enc_agent[256];
	char enc_cid[256];
	if (url_encode_component(agent_id, enc_agent, sizeof(enc_agent)) != 0 ||
	    url_encode_component(customer_id, enc_cid, sizeof(enc_cid)) != 0) {
		return -1;
	}

	char ws_url[768];
	int wn = snprintf(ws_url, sizeof(ws_url),
	                  "wss://production-gc.lsfilter.com/"
	                  "?a=%s&customer_id=%s&agentType=chrome&agentVersion=%s",
	                  enc_agent, enc_cid, HOLT_LSTENANT_AGENT_VERSION);
	if (wn <= 0 || (size_t)wn >= sizeof(ws_url)) return -1;

	ensure_curl_ready();
	/* Refresh cached per-tenant vocabulary and blocked-category policy (bounded + TTL-cached). */
	(void)holt_fp_lstenant_load_taxonomy(customer_id);
	(void)holt_fp_lstenant_load_policy(customer_id);
	/* The district name names the tenant a verdict came from. */
	(void)holt_fp_lstenant_load_blockpage(customer_id);

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	curl_easy_setopt(curl, CURLOPT_URL, ws_url);
	curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 2L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, PROBE_WS_CONNECT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, PROBE_WS_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, warp_sockopt_cb);
	if (g_curl_share) {
		curl_easy_setopt(curl, CURLOPT_SHARE, g_curl_share);
	}

	if (curl_easy_perform(curl) != CURLE_OK) {
		curl_easy_cleanup(curl);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Lightspeed WS connect");
		return -1;
	}

	char nonce[37];
	probe_make_uuid(nonce);
	char esc_cid[256];
	holt_json_escape(customer_id, esc_cid, sizeof(esc_cid));
	char msg[768];
	int mlen = snprintf(msg, sizeof(msg),
	                    "{\"action\":\"dy_lookup\",\"host\":\"%s\",\"ip\":\"\","
	                    "\"customerId\":\"%s\",\"noCache\":false,\"username\":\"\","
	                    "\"agentVersion\":\"%s\",\"os\":\"cros\",\"nonce\":\"%s\"}",
	                    host, esc_cid, HOLT_LSTENANT_AGENT_VERSION, nonce);
	if (mlen <= 0 || (size_t)mlen >= sizeof(msg)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	size_t sent = 0;
	CURLcode res = curl_ws_send(curl, msg, (size_t)mlen, &sent, 0, CURLWS_TEXT);
	if (res != CURLE_OK) {
		curl_easy_cleanup(curl);
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Lightspeed WS send");
		return -1;
	}

	char buf[4096];
	size_t rlen = 0;
	const struct curl_ws_frame *meta = NULL;
	// The reply deadline has to cover a slow relay, not just a slow network. Measured
	// from the edge, the same lookup came back in 41ms to 66ms on a good day and in
	// 1633ms on another, and a 1200ms deadline turned that into a probe error on a
	// host with nothing blocking it.
	uint64_t deadline = probe_mono_ms() + PROBE_WS_REPLY_MS;
	int got_reply = 0;

	while (probe_mono_ms() < deadline) {
		res = curl_ws_recv(curl, buf, sizeof(buf) - 1u, &rlen, &meta);
		if (res == CURLE_OK && rlen > 0) {
			buf[rlen] = '\0';
			if (strstr(buf, "\"host_lookup\"") && strstr(buf, nonce)) {
				got_reply = 1;
				break;
			}
		} else if (res == CURLE_AGAIN) {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = PROBE_WS_POLL_NS };
			nanosleep(&ts, NULL);
		} else {
			break;
		}
	}

	size_t close_sent = 0;
	(void)curl_ws_send(curl, "", 0, &close_sent, 0, CURLWS_CLOSE);
	curl_easy_cleanup(curl);

	if (!got_reply) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Lightspeed WS timeout");
		return -1;
	}

	int vrf = holt_fp_lightspeed_verify_reply(buf, strlen(buf));
	if (vrf == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: invalid Lightspeed signature");
		return -1;
	}
	if (holt_fp_lstenant_parse_reply(customer_id, buf, strlen(buf), out) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Lightspeed parse failure");
		return -1;
	}
	snprintf(out->source, sizeof(out->source), "%s",
	         (vrf == 1) ? "lightspeed-ws" : "lightspeed-ws-unverified");
	/*
	 * The verdict itself says only "Porn" or "Computers". Two tenants
	 * disagree on 41 category ids, so a verdict without the tenant it came
	 * from cannot be cross-checked. The district goes in its own field
	 * because the category string feeds the normalized category taxonomy.
	 */
	char district[HOLT_LSTENANT_DISTRICT_MAX];
	if (holt_fp_lstenant_district_copy(customer_id, district, sizeof(district)) == 0 &&
	    district[0]) {
		size_t dlen = strlen(district);
		if (dlen < sizeof(out->tenant)) {
			memcpy(out->tenant, district, dlen + 1u);
		}
	}
	return 0;
}

static int lightspeed_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *customer_id = holt_cred_get("HOLT_LIGHTSPEED_CUSTOMER_ID");
	if (!customer_id || !customer_id[0]) customer_id = HOLT_LSTENANT_DEFAULT_CUSTOMER_ID;
	const char *agent_id = holt_cred_get("HOLT_LIGHTSPEED_AGENT_ID");
	if (!agent_id || !agent_id[0]) agent_id = HOLT_LSTENANT_DEFAULT_AGENT_ID;

	return holt_fp_lightspeed_check_tenant(customer_id, agent_id, host, out);
}

/* ---- Securly (broker API with bitmask decoding) ----------------------------------------------- */

/* Bit numbering aligned with Civil/misc/filters/securly/categories.ts. */
static const char *securly_bit_name(int bit, int *is_school_blocked) {
	*is_school_blocked = 0;
	switch (bit) {
	case 1:  return "Streaming Media";
	case 2:  return "Educational / Reference";
	case 3:  *is_school_blocked = 1; return "Pornography";
	case 4:  *is_school_blocked = 1; return "Drugs";
	case 5:  *is_school_blocked = 1; return "Gambling";
	case 6:  *is_school_blocked = 1; return "Violence / Weapons";
	case 7:  *is_school_blocked = 1; return "Hate Speech / Discrimination";
	case 8:  *is_school_blocked = 1; return "Anonymizers / Proxy / VPN";
	case 9:  return "Chat / Messaging";
	case 10: return "Web Mail";
	case 11: return "Gaming / Entertainment";
	case 12: return "Shopping / eCommerce";
	case 13: return "Social Networking";
	case 14: return "News / Media";
	case 15: return "Sports";
	case 17: return "Health";
	case 18: return "Finance / Banking";
	case 19: return "Travel";
	case 20: return "Technology / Software";
	case 21: return "Arts & Entertainment";
	case 22: *is_school_blocked = 1; return "Self-harm / Crisis";
	case 24: return "Web Mail / Portal";
	case 27: *is_school_blocked = 1; return "Terrorism / Extremism";
	case 28: *is_school_blocked = 1; return "Child Safety / IWF";
	case 29: return "Profanity / Vulgarity";
	case 30: *is_school_blocked = 1; return "Illegal Activity";
	case 31: return "Educational";
	case 32: *is_school_blocked = 1; return "Malware / Phishing";
	case 33: *is_school_blocked = 1; return "Peer-to-peer";
	case 34: *is_school_blocked = 1; return "Nudity";
	case 35: return "Lifestyle / Blogs";
	case 37: return "Health / Drugs";
	case 38: *is_school_blocked = 1; return "Bullying";
	case 39: *is_school_blocked = 1; return "Alcohol / Tobacco";
	case 40: return "Safe-for-work Adult";
	default: return NULL;
	}
}

/* Cached Securly regional cluster discovery (matches Civil/misc/filters/securly/cluster.ts). */
#define SECURLY_CLUSTER_TTL_MS (3600u * 1000u)
#define SECURLY_VER_TTL_MS     (6u * 3600u * 1000u)
#define SECURLY_DEFAULT_VER    "2.98.66"
#define SECURLY_MANIFEST_URL   "https://crextnaut.securly.com/subscribers/defaultfrommanifest@securly.com/update-manifest.xml"
#define SECURLY_DEFAULT_CLUSTER "https://www.securly.com/crextn"

static pthread_mutex_t g_securly_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_securly_domain[128];
static char g_securly_cluster[256];
static uint64_t g_securly_expires_ms = 0;
static char g_securly_ver[32];
static uint64_t g_securly_ver_expires_ms = 0;

static void securly_cluster_cache_free(void) {
	pthread_mutex_lock(&g_securly_mu);
	g_securly_domain[0] = '\0';
	g_securly_cluster[0] = '\0';
	g_securly_expires_ms = 0;
	g_securly_ver[0] = '\0';
	g_securly_ver_expires_ms = 0;
	pthread_mutex_unlock(&g_securly_mu);
}

static int cmp_semver(const char *a, const char *b) {
	int pa[4] = {0}, pb[4] = {0};
	sscanf(a, "%d.%d.%d.%d", &pa[0], &pa[1], &pa[2], &pa[3]);
	sscanf(b, "%d.%d.%d.%d", &pb[0], &pb[1], &pb[2], &pb[3]);
	for (int i = 0; i < 4; i++) {
		if (pa[i] != pb[i]) return pa[i] - pb[i];
	}
	return 0;
}

int holt_fp_securly_parse_manifest_version(const char *xml, size_t len, char *out, size_t out_cap) {
	if (!xml || len == 0 || !out || out_cap == 0) return -1;
	const char *p = xml;
	const char *end = xml + len;
	char best[32] = { 0 };
	while (p < end) {
		const char *vp = strstr(p, "version=");
		if (!vp || vp >= end) break;
		vp += 8;
		if (vp >= end || (*vp != '"' && *vp != '\'')) {
			p = vp;
			continue;
		}
		char q = *vp++;
		char cand[32];
		size_t k = 0;
		while (vp < end && *vp != q && k + 1u < sizeof(cand)) {
			if (!isdigit((unsigned char)*vp) && *vp != '.') {
				k = 0;
				break;
			}
			cand[k++] = *vp++;
		}
		cand[k] = '\0';
		if (k > 0 && strchr(cand, '.') != NULL) {
			if (!best[0] || cmp_semver(cand, best) > 0) {
				snprintf(best, sizeof(best), "%s", cand);
			}
		}
		p = vp;
	}
	if (!best[0]) return -1;
	snprintf(out, out_cap, "%s", best);
	return 0;
}

static void securly_resolve_version(char *out, size_t out_cap) {
	uint64_t now = probe_mono_ms();
	pthread_mutex_lock(&g_securly_mu);
	if (g_securly_ver[0] && now < g_securly_ver_expires_ms) {
		snprintf(out, out_cap, "%s", g_securly_ver);
		pthread_mutex_unlock(&g_securly_mu);
		return;
	}
	pthread_mutex_unlock(&g_securly_mu);

	char ver[32] = SECURLY_DEFAULT_VER;
	char xml[8192];
	if (http_get_text_opts(SECURLY_MANIFEST_URL, "Accept: application/xml", NULL,
	                       PROBE_CROS_UA, 1, 1500L, xml, sizeof(xml)) == 0) {
		(void)holt_fp_securly_parse_manifest_version(xml, strlen(xml), ver, sizeof(ver));
	}
	pthread_mutex_lock(&g_securly_mu);
	snprintf(g_securly_ver, sizeof(g_securly_ver), "%s", ver);
	g_securly_ver_expires_ms = now + SECURLY_VER_TTL_MS;
	pthread_mutex_unlock(&g_securly_mu);
	snprintf(out, out_cap, "%s", ver);
}

static int securly_resolve_cluster(const char *email, char *out, size_t out_cap) {
	const char *at = strrchr(email, '@');
	const char *domain = (at && at[1]) ? at + 1 : "";
	if (!domain[0]) {
		snprintf(out, out_cap, "%s", SECURLY_DEFAULT_CLUSTER);
		return 0;
	}

	uint64_t now = probe_mono_ms();
	pthread_mutex_lock(&g_securly_mu);
	if (g_securly_cluster[0] && now < g_securly_expires_ms &&
	    strcasecmp(g_securly_domain, domain) == 0) {
		snprintf(out, out_cap, "%s", g_securly_cluster);
		pthread_mutex_unlock(&g_securly_mu);
		return 0;
	}
	pthread_mutex_unlock(&g_securly_mu);

	char enc_domain[256];
	if (url_encode_component(domain, enc_domain, sizeof(enc_domain)) != 0) {
		snprintf(out, out_cap, "%s", SECURLY_DEFAULT_CLUSTER);
		return 0;
	}
	char req_url[512];
	snprintf(req_url, sizeof(req_url),
	         "https://www.securly.com/crextn/cluster?domain=%s&reasonCode=", enc_domain);

	char resp[512];
	char resolved[256] = SECURLY_DEFAULT_CLUSTER;
	if (http_get_text(req_url, "Accept: text/plain", NULL, PROBE_CROS_UA, resp, sizeof(resp)) ==
	    0) {
		char *s = resp;
		while (*s && isspace((unsigned char)*s)) s++;
		size_t slen = strlen(s);
		while (slen > 0 && isspace((unsigned char)s[slen - 1u])) s[--slen] = '\0';
		char *m = strstr(s, "_disableIWF");
		if (m) *m = '\0';
		m = strstr(s, "_updateIWF");
		if (m) *m = '\0';
		slen = strlen(s);
		while (slen > 0 && isspace((unsigned char)s[slen - 1u])) s[--slen] = '\0';
		if (strcmp(s, "unknown") == 0 || strcmp(s, "UNKNOWN_SCHOOL") == 0 ||
		    strcmp(s, "AVOID_OS") == 0) {
			return -1;
		}
		if (slen > 0 && strstr(s, ".securly.com") != NULL) {
			while (slen > 0 && s[slen - 1u] == '/') s[--slen] = '\0';
			if (strncmp(s, "https://", 8) == 0) {
				snprintf(resolved, sizeof(resolved), "%.255s", s);
			} else if (strncmp(s, "http://", 7) == 0) {
				snprintf(resolved, sizeof(resolved), "https://%.247s", s + 7);
			} else {
				snprintf(resolved, sizeof(resolved), "https://%.247s", s);
			}
		}
	}

	pthread_mutex_lock(&g_securly_mu);
	snprintf(g_securly_domain, sizeof(g_securly_domain), "%s", domain);
	snprintf(g_securly_cluster, sizeof(g_securly_cluster), "%s", resolved);
	g_securly_expires_ms = now + SECURLY_CLUSTER_TTL_MS;
	pthread_mutex_unlock(&g_securly_mu);

	snprintf(out, out_cap, "%s", resolved);
	return 0;
}

int holt_fp_securly_parse_broker(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[1024];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char *start = buf;
	while (*start && isspace((unsigned char)*start)) start++;
	size_t blen = strlen(start);
	while (blen > 0 && isspace((unsigned char)start[blen - 1u])) start[--blen] = '\0';
	if (blen == 0) return -1;

	if (strncmp(start, "FAILED_OPEN:", 12) == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized (Fail-Open)");
		return 0;
	}

	/* Split decision:policyId:categoryBitmask:keyword:... */
	char *c1 = strchr(start, ':');
	if (!c1) return -1;
	*c1 = '\0';
	const char *decision = start;

	char *p_pol = c1 + 1;
	char *c2 = strchr(p_pol, ':');
	uint64_t mask = 0;
	const char *keyword = NULL;
	if (c2) {
		char *p_cat = c2 + 1;
		char *c3 = strchr(p_cat, ':');
		if (c3) {
			*c3 = '\0';
			char *p_kw = c3 + 1;
			char *c4 = strchr(p_kw, ':');
			if (c4) *c4 = '\0';
			if (p_kw[0] && strcmp(p_kw, "-1") != 0) {
				keyword = p_kw;
			}
		}
		if (isdigit((unsigned char)*p_cat)) {
			mask = strtoull(p_cat, NULL, 10);
		}
	}

	const char *first_cat = NULL;
	const char *blocked_cat = NULL;
	for (int bit = 0; bit < 64; bit++) {
		if ((mask & (UINT64_C(1) << (unsigned)bit)) == 0) continue;
		int sb = 0;
		const char *nm = securly_bit_name(bit, &sb);
		if (!nm) continue;
		if (!first_cat) first_cat = nm;
		if (sb && !blocked_cat) blocked_cat = nm;
	}

	const char *base_cat = NULL;
	if (strcmp(decision, "DENY") == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		base_cat = blocked_cat ? blocked_cat : (first_cat ? first_cat : "Blocked");
	} else if (strcmp(decision, "PAUSE") == 0) {
		out->verdict = HOLT_VERDICT_WARN;
		base_cat = first_cat ? first_cat : "Paused";
	} else if (strcmp(decision, "ERROR") == 0 || strcmp(decision, "UNKNOWN") == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		base_cat = first_cat ? first_cat : "Unknown";
	} else if (strcmp(decision, "ALLOW") == 0 || strcmp(decision, "SS") == 0 ||
	           strcmp(decision, "YT") == 0 || strcmp(decision, "GM") == 0) {
		if (blocked_cat) {
			out->verdict = HOLT_VERDICT_BLOCK;
			base_cat = blocked_cat;
		} else {
			out->verdict = HOLT_VERDICT_ALLOW;
			base_cat = first_cat ? first_cat : "Allowed";
		}
	} else {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		base_cat = first_cat ? first_cat : "Unknown";
	}

	if (keyword && keyword[0]) {
		snprintf(out->category, sizeof(out->category), "%s (keyword: %s)", base_cat, keyword);
	} else {
		snprintf(out->category, sizeof(out->category), "%s", base_cat);
	}
	return 0;
}

int holt_fp_securly_check_cluster(const char *cluster_url, const char *email,
                                  const char *host, holt_filter_result *out) {
	if (!cluster_url || !cluster_url[0] || !email || !email[0] ||
	    !host || !out || !is_safe_host(host)) {
		return -1;
	}

	char ver[32];
	securly_resolve_version(ver, sizeof(ver));

	char target[512];
	int tn = snprintf(target, sizeof(target), "https://%s", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	char b64_url[768];
	if (base64_encode((const uint8_t *)target, (size_t)tn, b64_url, sizeof(b64_url)) != 0) {
		return -1;
	}

	char enc_email[256];
	char enc_host[512];
	char enc_b64[1024];
	char enc_cu[512];
	if (url_encode_component(email, enc_email, sizeof(enc_email)) != 0) return -1;
	if (url_encode_component(host, enc_host, sizeof(enc_host)) != 0) return -1;
	if (url_encode_component(b64_url, enc_b64, sizeof(enc_b64)) != 0) return -1;
	if (url_encode_component(cluster_url, enc_cu, sizeof(enc_cu)) != 0) return -1;

	char req_url[2560];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "%s/broker"
	                  "?useremail=%s&reason=crextn&host=%s&url=%s"
	                  "&msg=&ver=%s&cu=%s"
	                  "&uf=1&cf=1",
	                  cluster_url, enc_email, enc_host, enc_b64, ver, enc_cu);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[1024];
	if (http_get_text(req_url, "Accept: text/plain", NULL, PROBE_CROS_UA, body, sizeof(body)) !=
	    0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Securly HTTP failure");
		return -1;
	}
	if (holt_fp_securly_parse_broker(body, strlen(body), out) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Securly parse failure");
		return -1;
	}
	return 0;
}

static int securly_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	if (!host || !out || !is_safe_host(host)) return -1;

	const char *email = holt_cred_get("HOLT_SECURLY_EMAIL");
	if (email && (strcasecmp(email, "none") == 0 || strcasecmp(email, "zeroauth") == 0)) {
		return holt_fp_securly_squid_probe_check(ud, vendor, canonical_url, host, out);
	}
	if (!email || !email[0]) email = "spstudent1@d11.org";

	char cluster_url[256];
	if (securly_resolve_cluster(email, cluster_url, sizeof(cluster_url)) != 0) {
		if (holt_fp_securly_squid_probe_check(ud, vendor, canonical_url, host, out) == 0) {
			return 0;
		}
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "No School Cluster");
		return 0;
	}

	if (holt_fp_securly_check_cluster(cluster_url, email, host, out) == 0) {
		return 0;
	}
	/* Fall back to zero-auth squid DNS filter if the email broker fails. */
	return holt_fp_securly_squid_probe_check(ud, vendor, canonical_url, host, out);
}

/* ---- Aristotle K12 (WebSocket + minimal MessagePack framing) ---------------------------------- */

typedef struct mp_buf {
	uint8_t *data;
	size_t len;
	size_t cap;
	int err;
} mp_buf;

static void mp_put_bytes(mp_buf *b, const void *src, size_t n) {
	if (b->err || b->len + n > b->cap) {
		b->err = 1;
		return;
	}
	memcpy(b->data + b->len, src, n);
	b->len += n;
}

static void mp_put_u8(mp_buf *b, uint8_t v) {
	mp_put_bytes(b, &v, 1u);
}

static void mp_put_map_hdr(mp_buf *b, uint8_t count) {
	mp_put_u8(b, (uint8_t)(0x80u | (count & 0x0Fu)));
}

static void mp_put_bool(mp_buf *b, int v) {
	mp_put_u8(b, v ? 0xC3u : 0xC2u);
}

static void mp_put_fixuint(mp_buf *b, uint8_t v) {
	mp_put_u8(b, (uint8_t)(v & 0x7Fu));
}

static void mp_put_str(mp_buf *b, const char *s) {
	size_t n = strlen(s);
	if (n < 32u) {
		mp_put_u8(b, (uint8_t)(0xA0u | n));
	} else if (n < 256u) {
		mp_put_u8(b, 0xD9u);
		mp_put_u8(b, (uint8_t)n);
	} else if (n < 65536u) {
		mp_put_u8(b, 0xDAu);
		mp_put_u8(b, (uint8_t)((n >> 8) & 0xFFu));
		mp_put_u8(b, (uint8_t)(n & 0xFFu));
	} else {
		b->err = 1;
		return;
	}
	mp_put_bytes(b, s, n);
}

static int aristotle_ws_recv_json(CURL *curl, char *buf, size_t cap, uint64_t deadline) {
	size_t rlen = 0;
	const struct curl_ws_frame *meta = NULL;
	while (probe_mono_ms() < deadline) {
		CURLcode res = curl_ws_recv(curl, buf, cap - 1u, &rlen, &meta);
		if (res == CURLE_OK && rlen > 0) {
			buf[rlen] = '\0';
			return 0;
		}
		if (res == CURLE_AGAIN) {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = PROBE_WS_POLL_NS };
			nanosleep(&ts, NULL);
			continue;
		}
		return -1;
	}
	return -1;
}

int holt_fp_aristotle_parse_reply(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int is_blocked = 0;
	if (json_find_bool_key(buf, "block", &is_blocked) != 0) return -1;
	char cat[128] = { 0 };
	char block_type[32] = { 0 };
	(void)json_find_str_after(buf, "category", cat, sizeof(cat));
	(void)json_find_str_after(buf, "block_type", block_type, sizeof(block_type));

	if (is_blocked) {
		out->verdict = HOLT_VERDICT_BLOCK;
		if (strcmp(block_type, "tld") == 0 && cat[0]) {
			snprintf(out->category, sizeof(out->category), "Blocked TLD (.%.111s)", cat);
		} else {
			snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Blocked");
		}
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		if (strcmp(block_type, "tld") == 0 && cat[0]) {
			snprintf(out->category, sizeof(out->category), "Allowed (.%.115s)", cat);
		} else {
			snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Allowed");
		}
	}
	return 0;
}

int holt_fp_aristotle_build_auth_frame(const char *secret, const char *session_id,
                                       uint8_t *out, size_t cap, size_t *len_out) {
	if (!secret || !secret[0] || !session_id || !session_id[0] || !out || cap == 0 || !len_out) {
		return -1;
	}
	mp_buf ab = { .data = out, .len = 0, .cap = cap, .err = 0 };
	mp_put_map_hdr(&ab, 9u);
	mp_put_str(&ab, "cmd");          mp_put_fixuint(&ab, 0u);
	mp_put_str(&ab, "auth");         mp_put_bool(&ab, 1);
	mp_put_str(&ab, "key");          mp_put_str(&ab, "aristotle-chrome-agent");
	mp_put_str(&ab, "secret");       mp_put_str(&ab, secret);
	mp_put_str(&ab, "guid");         mp_put_str(&ab, session_id);
	mp_put_str(&ab, "os");           mp_put_str(&ab, "win");
	mp_put_str(&ab, "user_id");      mp_put_str(&ab, "holt-probe");
	mp_put_str(&ab, "connect_time"); mp_put_str(&ab, "Thu, 01 Jan 2026 00:00:00 GMT");
	mp_put_str(&ab, "version");      mp_put_str(&ab, "1.0.0");
	if (ab.err) return -1;
	*len_out = ab.len;
	return 0;
}

int holt_fp_aristotle_check_tenant(const char *api_host, const char *secret,
                                   const char *host, holt_filter_result *out) {
	if (!api_host || !api_host[0] || !is_safe_host(api_host) || !secret || !secret[0] ||
	    !host || !out || !is_safe_host(host)) {
		return -1;
	}

	ensure_curl_ready();

	char session_id[37];
	char req_id[37];
	probe_make_uuid(session_id);
	probe_make_uuid(req_id);

	char ws_url[256];
	int wn = snprintf(ws_url, sizeof(ws_url), "wss://%s/wss/wf?ssId=%s", api_host, session_id);
	if (wn <= 0 || (size_t)wn >= sizeof(ws_url)) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	curl_easy_setopt(curl, CURLOPT_URL, ws_url);
	curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 2L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, PROBE_WS_CONNECT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, PROBE_WS_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, warp_sockopt_cb);
	if (g_curl_share) {
		curl_easy_setopt(curl, CURLOPT_SHARE, g_curl_share);
	}

	if (curl_easy_perform(curl) != CURLE_OK) {
		curl_easy_cleanup(curl);
		return -1;
	}

	uint64_t deadline = probe_mono_ms() + PROBE_WS_REPLY_MS;

	/* Both tenants require binary MessagePack auth frames; some tenants
	 * (including hamiltoncstn.aristotleinsight.com) ignore JSON auth frames
	 * and time out without replying. */
	uint8_t auth_raw[512];
	size_t auth_len = 0;
	if (holt_fp_aristotle_build_auth_frame(secret, session_id, auth_raw, sizeof(auth_raw),
	                                       &auth_len) != 0) {
		curl_easy_cleanup(curl);
		return -1;
	}

	size_t sent = 0;
	if (curl_ws_send(curl, auth_raw, auth_len, &sent, 0, CURLWS_BINARY) != CURLE_OK) {
		curl_easy_cleanup(curl);
		return -1;
	}

	char buf[4096];
	int authed = 0;
	while (probe_mono_ms() < deadline) {
		if (aristotle_ws_recv_json(curl, buf, sizeof(buf), deadline) != 0) break;
		int a = -1;
		if (json_find_bool_key(buf, "authenticated", &a) == 0) {
			authed = a;
			break;
		}
	}
	if (!authed) {
		size_t cs = 0;
		(void)curl_ws_send(curl, "", 0, &cs, 0, CURLWS_CLOSE);
		curl_easy_cleanup(curl);
		return -1;
	}

	char target[512];
	int tn = snprintf(target, sizeof(target), "https://%s", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	uint8_t chk_raw[768];
	mp_buf cb = { .data = chk_raw, .len = 0, .cap = sizeof(chk_raw), .err = 0 };
	mp_put_map_hdr(&cb, 4u);
	mp_put_str(&cb, "cmd");    mp_put_fixuint(&cb, 2u);
	mp_put_str(&cb, "url");    mp_put_str(&cb, target);
	mp_put_str(&cb, "type");   mp_put_str(&cb, "main_frame");
	mp_put_str(&cb, "_msgId"); mp_put_str(&cb, req_id);

	if (cb.err || curl_ws_send(curl, cb.data, cb.len, &sent, 0, CURLWS_BINARY) != CURLE_OK) {
		curl_easy_cleanup(curl);
		return -1;
	}

	int got_verdict = 0;
	int is_blocked = 0;
	char cat[128] = { 0 };
	char block_type[32] = { 0 };
	while (probe_mono_ms() < deadline) {
		if (aristotle_ws_recv_json(curl, buf, sizeof(buf), deadline) != 0) break;
		char echoed[64] = { 0 };
		if (json_find_str_after(buf, "requestId", echoed, sizeof(echoed)) != 0) {
			(void)json_find_str_after(buf, "_msgId", echoed, sizeof(echoed));
		}
		/* Match requestId/_msgId when the server echoes one; some tenants omit both
		 * fields on cmd:2 replies and return the verdict directly. */
		if (echoed[0] != '\0' && strcmp(echoed, req_id) != 0) continue;
		if (json_find_bool_key(buf, "block", &is_blocked) == 0) {
			(void)json_find_str_after(buf, "category", cat, sizeof(cat));
			(void)json_find_str_after(buf, "block_type", block_type, sizeof(block_type));
			got_verdict = 1;
			break;
		}
	}

	size_t close_sent = 0;
	(void)curl_ws_send(curl, "", 0, &close_sent, 0, CURLWS_CLOSE);
	curl_easy_cleanup(curl);

	if (!got_verdict) {
		snprintf(out->category, sizeof(out->category), "Probe error: Aristotle WS timeout");
		return -1;
	}
	if (holt_fp_aristotle_parse_reply(buf, strlen(buf), out) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Aristotle parse failure");
		return -1;
	}
	return 0;
}

static int aristotle_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	const char *api_host = holt_cred_get("HOLT_ARISTOTLE_HOST");
	if (!api_host || !api_host[0]) api_host = "lenape.aristotleinsight.com";
	const char *secret = holt_cred_get("HOLT_ARISTOTLE_SECRET");
	if (!secret || !secret[0]) {
		secret = "dec18994c0964e2c38508ee4abd7b46c1bf6ef32de1d03c7202236896335a934"
		         "a3d8e7e3e755de31f2dd1f8291d59be3504ab02358b212a61c5652c3f6f37a04";
	}
	return holt_fp_aristotle_check_tenant(api_host, secret, host, out);
}

/* ---- Deledao (POST JSON GetCategory API) ------------------------------------------------------ */

static const char *deledao_cat_name(int id, int *is_blocked) {
	return holt_fp_vocab_deledao_cat_name(id, is_blocked);
}

int holt_fp_deledao_parse_category(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char *buf = malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, body, len);
	buf[len] = '\0';

	int cat_id = 0;
	int found = (json_find_int_key(buf, "Cats", 1, &cat_id) == 0 && cat_id > 0);
	free(buf);
	if (!found) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	int is_blocked = 0;
	const char *cname = deledao_cat_name(cat_id, &is_blocked);
	if (cname) {
		snprintf(out->category, sizeof(out->category), "%s", cname);
	} else {
		snprintf(out->category, sizeof(out->category), "Category %d", cat_id);
	}
	out->verdict = is_blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
	return 0;
}

/* ---- Senso Cloud (GET JSON lookup API) -------------------------------------------------------- */

static const char *senso_cat_name(int id, int *is_blocked) {
	*is_blocked = 0;
	switch (id) {
	case 10001: *is_blocked = 1; return "Abortion";
	case 10003: *is_blocked = 1; return "Pro-Life";
	case 10005: *is_blocked = 1; return "Gambling";
	case 10009: *is_blocked = 1; return "Porn";
	/* Only the genuinely harmful categories block. A content category such as
	 * Entertainment, Music or Online Games is a description, not a risk, and
	 * marking it as blocking turned bbc.com, cnn.com, youtube.com, netflix.com,
	 * spotify.com, twitch.tv, roblox.com and openai.com into fleet-level blocks.
	 * The ids were confirmed live on 2026-12-21 by looking up the hosts that
	 * return them. */
	case 10012: *is_blocked = 1; return "Adult / Mature";
	case 10033: return "Cars";
	case 10044: return "Car Rental";
	case 10047: return "Business";
	case 10055: return "Marketing & Email";
	case 10058: return "Productivity & Office";
	case 10067: return "Job Search";
	case 10080: return "File Sharing / Torrents";
	case 10083: *is_blocked = 1; return "File Sharing / Torrents";
	case 10085: *is_blocked = 1; return "Proxies";
	case 10086: return "Online Games / Chat";
	case 10087: return "Forums";
	case 10088: return "Online Messaging";
	case 10090: return "Blogs & Publishing";
	case 10091: return "Photo Sharing";
	case 10092: return "Professional Networking";
	case 10094: return "Social Media";
	case 10104: return "Education";
	case 10105: return "Higher Education";
	case 10106: return "Educational Resources";
	case 10112: return "Language Learning";
	case 10113: return "Books";
	case 10115: return "Search Engines";
	case 10119: return "Search Engines / Reference";
	case 10121: return "Movies & Film";
	case 10122: return "Events & Ticketing";
	case 10124: return "Streaming Services";
	case 10125: return "Music & Radio";
	case 10126: return "Music";
	case 10127: return "Entertainment";
	case 10128: return "News & Media";
	case 10149: return "Banking / Finance";
	case 10151: return "Payment Services";
	case 10152: return "Finance";
	case 10158: return "Payments";
	case 10172: return "Restaurants";
	case 10182: return "Food";
	case 10221: return "Drugs & Medicine";
	case 10234: return "Health & Medicine";
	case 10235: return "Generative AI";
	case 10243: return "Chess";
	case 10260: return "Unblocked Games";
	case 10266: return "Online Games";
	case 10283: return "Dating";
	case 10298: *is_blocked = 1; return "Malware";
	case 10301: return "General";
	case 10303: return "Web Applications";
	case 10304: return "Local / Intranet";
	case 10308: return "News";
	case 10310: return "Technology News";
	case 10311: return "News & Media";
	case 10313: return "Search Engines";
	case 10314: return "Online News";
	case 10316: return "Advertising";
	case 10325: return "Standards & Public Bodies";
	case 10330: return "Politics & Government";
	case 10331: return "Political News";
	case 10333: return "Government & Research";
	case 10337: return "Real Estate";
	case 10362: return "Educational Games";
	case 10363: return "Auctions";
	case 10368: return "E-Commerce";
	case 10415: *is_blocked = 1; return "Gambling";
	case 10418: return "Security Software";
	case 10430: return "Design Software";
	case 10432: return "Malware";
	case 10433: return "Instant Messaging";
	case 10442: return "Video Conferencing";
	case 10444: return "Security Research";
	case 10445: return "Productivity & Collaboration";
	case 10448: *is_blocked = 1; return "VPN";
	case 10449: return "File Storage";
	case 10454: return "Security & Dev Tools";
	case 10457: return "Coding Tools";
	case 10458: return "Server Hosting";
	case 10460: return "Developer Tools";
	case 10463: return "Travel";
	case 10465: return "Lodging & Rentals";
	case 10466: return "Car Rental";
	case 10467: return "Car Rental";
	case 10478: return "Hotels & Lodging";
	case 10489: return "Travel Booking";
	case 10497: return "Artificial Intelligence";
	default:    return NULL;
	}
}

int holt_fp_senso_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[1024];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *p = strchr(buf, '[');
	if (!p) return -1;
	p++;

	const char *first_name = NULL;
	const char *blocked_name = NULL;
	int first_id = -1;
	int count = 0;

	while (*p && *p != ']') {
		while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
		if (!*p || *p == ']') break;
		if (!isdigit((unsigned char)*p) && *p != '-') break;
		char *end = NULL;
		long id = strtol(p, &end, 10);
		if (end == p) break;
		p = end;
		if (first_id < 0) first_id = (int)id;
		count++;

		int sb = 0;
		const char *nm = senso_cat_name((int)id, &sb);
		if (nm) {
			if (!first_name) first_name = nm;
			if (sb && !blocked_name) blocked_name = nm;
		}
	}

	if (count == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}
	if (blocked_name) {
		/* A host can carry more than one id: bet365.com answers 10005 and
		 * 10415, stripchat.com answers 10086 and 10009, solidtorrents.to
		 * answers 10080 and 10083. The verdict comes from the STRONGEST id,
		 * the one that blocks, and not from the first id in the list, which
		 * for bet365.com is the content category Gambling and for
		 * stripchat.com is the content category Online Games / Chat. */
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", blocked_name);
	} else if (first_name) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", first_name);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Category %d", first_id);
	}
	return 0;
}

static int senso_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	char target[512];
	int tn = snprintf(target, sizeof(target), "https://%s", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	char enc_target[1024];
	if (url_encode_component(target, enc_target, sizeof(enc_target)) != 0) return -1;

	char req_url[1280];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "https://filtering.senso.cloud/filter/lookup?url=%s", enc_target);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[1024];
	int got = http_get_json_slow(req_url, NULL, SENSO_HTTP_TIMEOUT_MS, body, sizeof(body));
	if (got != 0) {
		/* One retry on transport failure before reporting probe error. */
		got = http_get_json_slow(req_url, NULL, SENSO_HTTP_TIMEOUT_MS, body, sizeof(body));
	}
	if (got != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Senso HTTP failure");
		return -1;
	}
	if (holt_fp_senso_parse_response(body, strlen(body), out) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Senso parse failure");
		return -1;
	}
	return 0;
}

/* ---- GoGuardian Panther + Smart-Filtering Models ---------------------------------------------- */

#define GG_MODEL_TTL_MS   (3600u * 1000u)
#define GG_RETRY_BACKOFF  (30u * 1000u)
#define GG_MODEL_MAX_CAP  (256u * 1024u)
#define GG_FALLBACK_VER   HOLT_GG_FALLBACK_VER

typedef struct gg_kw_list {
	char **items;
	size_t count;
	size_t cap;
} gg_kw_list;

static pthread_mutex_t g_gg_mu = PTHREAD_MUTEX_INITIALIZER;
static gg_kw_list g_gg_proxies = { 0 };
static gg_kw_list g_gg_threats = { 0 };
static uint64_t g_gg_expires_ms = 0;
static int g_gg_loaded = 0;

static void gg_kw_list_free(gg_kw_list *l) {
	if (!l) return;
	for (size_t i = 0; i < l->count; i++) {
		free(l->items[i]);
	}
	free(l->items);
	l->items = NULL;
	l->count = 0;
	l->cap = 0;
}

static void goguardian_cache_free(void) {
	pthread_mutex_lock(&g_gg_mu);
	gg_kw_list_free(&g_gg_proxies);
	gg_kw_list_free(&g_gg_threats);
	g_gg_expires_ms = 0;
	g_gg_loaded = 0;
	pthread_mutex_unlock(&g_gg_mu);
	holt_fp_goguardian_cache_clear();
}

static void gg_kw_list_push(gg_kw_list *l, const char *s, size_t len) {
	if (!l || !s || len == 0 || len > 256u) return;
	/* Trim surrounding ASCII whitespace. */
	while (len > 0 && isspace((unsigned char)s[0])) {
		s++;
		len--;
	}
	while (len > 0 && isspace((unsigned char)s[len - 1u])) {
		len--;
	}
	if (len == 0) return;

	if (l->count == l->cap) {
		size_t ncap = l->cap ? l->cap * 2u : 64u;
		char **ni = realloc(l->items, ncap * sizeof(*ni));
		if (!ni) return;
		l->items = ni;
		l->cap = ncap;
	}
	char *copy = malloc(len + 1u);
	if (!copy) return;
	for (size_t i = 0; i < len; i++) {
		copy[i] = (char)tolower((unsigned char)s[i]);
	}
	copy[len] = '\0';
	l->items[l->count++] = copy;
}

static int b64_val(unsigned char c) {
	if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
	if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
	if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

static int gg_b64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len) {
	size_t n = 0;
	int val = 0;
	int valb = -8;
	for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
		if (*p == '=') break;
		int d = b64_val(*p);
		if (d < 0) continue;
		val = (val << 6) + d;
		valb += 6;
		if (valb >= 0) {
			if (n >= out_cap) return -1;
			out[n++] = (uint8_t)((val >> valb) & 0xFF);
			valb -= 8;
		}
	}
	*out_len = n;
	return 0;
}

static int gg_compute_ext_id(const char *manifest_key_b64, char out[33]) {
	uint8_t key_bytes[512];
	size_t key_len = 0;
	if (gg_b64_decode(manifest_key_b64, key_bytes, sizeof(key_bytes), &key_len) != 0 ||
	    key_len == 0) {
		return -1;
	}
	uint8_t digest[HOLT_SHA256_LEN];
	holt_sha256(key_bytes, key_len, digest);
	for (size_t i = 0; i < 16u; i++) {
		out[i * 2u] = (char)('a' + ((digest[i] >> 4) & 0x0Fu));
		out[i * 2u + 1u] = (char)('a' + (digest[i] & 0x0Fu));
	}
	out[32] = '\0';
	return 0;
}

static int gg_http_get_redirect_noauth(const char *url, const char *tok, const char *ver,
                                       char *out, size_t out_cap) {
	ensure_curl_ready();
	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	char h_auth[256];
	char h_comp[256];
	char h_ver[96];
	snprintf(h_auth, sizeof(h_auth), "Authorization: %s", tok);
	snprintf(h_comp, sizeof(h_comp), "Comprand-Authorization: %s", tok);
	snprintf(h_ver, sizeof(h_ver), "extensionversion: %s", ver);

	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	hdrs = curl_slist_append(hdrs, h_auth);
	hdrs = curl_slist_append(hdrs, h_comp);
	hdrs = curl_slist_append(hdrs, h_ver);

	http_buf buf = { .data = NULL, .len = 0, .cap = 0, .max_cap = out_cap };
	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2000L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 4000L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, PROBE_DEFAULT_UA);
	curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, warp_sockopt_cb);
	if (g_curl_share) curl_easy_setopt(curl, CURLOPT_SHARE, g_curl_share);

	CURLcode res = curl_easy_perform(curl);
	long status = 0;
	char *redir = NULL;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_getinfo(curl, CURLINFO_REDIRECT_URL, &redir);

	if (res == CURLE_OK && (status == 301 || status == 302 || status == 303 ||
	                        status == 307 || status == 308) && redir && redir[0]) {
		char redir_copy[2048];
		snprintf(redir_copy, sizeof(redir_copy), "%s", redir);
		free(buf.data);
		curl_slist_free_all(hdrs);
		curl_easy_cleanup(curl);
		return http_get_text_opts(redir_copy, "Accept: application/json", NULL,
		                          PROBE_DEFAULT_UA, 1, 4000L, out, out_cap);
	}

	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);
	if (res != CURLE_OK || status < 200 || status >= 300 || !buf.data || buf.len == 0 ||
	    buf.len >= out_cap) {
		free(buf.data);
		return -1;
	}
	memcpy(out, buf.data, buf.len + 1u);
	free(buf.data);
	return 0;
}

static void gg_parse_proxy_keywords(const char *json, gg_kw_list *out) {
	const char *p = json_find_key_value(json, "proxy_keywords");
	if (!p || *p != '[') return;
	p++;
	while (*p && *p != ']') {
		while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
		if (*p != '"') break;
		p++;
		const char *s = p;
		while (*p && *p != '"') {
			if (*p == '\\' && p[1]) p += 2;
			else p++;
		}
		if (*p == '"') {
			gg_kw_list_push(out, s, (size_t)(p - s));
			p++;
		}
	}
}

static void gg_parse_threat_keywords(const char *json, gg_kw_list *out) {
	/* Extract every "value": "..." entry from predicate arrays. */
	const char *search = json;
	while ((search = strstr(search, "\"value\"")) != NULL) {
		const char *p = search + 7;
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p == ':') {
			p++;
			while (*p && isspace((unsigned char)*p)) p++;
			if (*p == '"') {
				p++;
				const char *s = p;
				while (*p && *p != '"') {
					if (*p == '\\' && p[1]) p += 2;
					else p++;
				}
				if (*p == '"') {
					gg_kw_list_push(out, s, (size_t)(p - s));
					search = p + 1;
					continue;
				}
			}
		}
		search += 7;
	}
}

/* Panther answers {"categories":[{"url":"...","cats":[22]}]} on the live
 * /api/v1/ext/fullurl/categories endpoint, and legacy unit fixtures pass
 * {"categories":["Pornography","Gambling"]}. An empty or absent list means a
 * dead district or missing policy, never a clean host: return -1 with
 * HOLT_VERDICT_ERROR so the caller never answers ALLOW. */
int holt_fp_goguardian_parse_categories(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	/* Prefer the live Panther integer-ID shape first. */
	if (holt_fp_goguardian_eval_panther(body, len, NULL, out) == 0) {
		return 0;
	}

	/* Legacy string-array fixture shape: {"categories":["Pornography","Gambling"]}. */
	const char *p = json_find_key_value(body, "categories");
	if (!p || *p != '[') {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian invalid categories response");
		return -1;
	}

	size_t n = 0;
	char first[128] = { 0 };
	const char *q = p + 1;
	while (*q && *q != ']') {
		while (*q && (isspace((unsigned char)*q) || *q == ',')) q++;
		if (*q != '"') break;
		q++;
		const char *s = q;
		while (*q && *q != '"') {
			if (*q == '\\' && q[1]) q += 2;
			else q++;
		}
		if (*q != '"') break;
		if (n == 0) {
			size_t cl = (size_t)(q - s);
			if (cl >= sizeof(first)) cl = sizeof(first) - 1u;
			memcpy(first, s, cl);
			first[cl] = '\0';
		}
		n++;
		q++;
	}
	if (n == 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian empty categories (dead district)");
		return -1;
	}

	out->verdict = HOLT_VERDICT_BLOCK;
	if (first[0]) {
		snprintf(out->category, sizeof(out->category), "%s", first);
	} else {
		snprintf(out->category, sizeof(out->category), "Category %zu", n);
	}
	return 0;
}

static int gg_resolve_primary_org_rand(char out[33]) {
	const char *org_env = holt_cred_get("HOLT_GOGUARDIAN_ORGRAND");
	if (org_env && org_env[0]) {
		size_t n = strlen(org_env);
		if (n >= 33u) return -1;
		memcpy(out, org_env, n + 1u);
		return 0;
	}
	const char *license_key = holt_cred_get("HOLT_GOGUARDIAN_LICENSE_KEY");
	if (license_key && license_key[0]) {
		return gg_compute_ext_id(license_key, out);
	}
	snprintf(out, 33u, "%s", HOLT_GG_DEFAULT_ORGRAND);
	return 0;
}

/* Kept for smart-filtering model fetch path (proxies/threats S3 redirect without auth). */
static int __attribute__((unused)) gg_fetch_models_locked(gg_kw_list *proxies_out,
                                                          gg_kw_list *threats_out) {
	char ext_id[33];
	if (gg_resolve_primary_org_rand(ext_id) != 0) return -1;

	/* Step 1: Resolve current extension version from stable.xml (with fallback). */
	char ver[64] = GG_FALLBACK_VER;
	char xml_buf[2048];
	if (http_get_text_opts("https://ext.goguardian.com/stable.xml", "Accept: application/xml",
	                       NULL, PROBE_DEFAULT_UA, 1, 2000L, xml_buf, sizeof(xml_buf)) == 0) {
		const char *uc = strstr(xml_buf, "updatecheck");
		if (uc) {
			const char *vp = strstr(uc, "version=");
			if (vp) {
				vp += 8;
				char q = *vp;
				if (q == '\'' || q == '"') {
					vp++;
					size_t n = 0;
					while (*vp && *vp != q && n + 1u < sizeof(ver)) {
						ver[n++] = *vp++;
					}
					if (n > 0) ver[n] = '\0';
				}
			}
		}
	}

	/* Step 2: Register to obtain compRandUuid token. */
	char reg_body[128];
	snprintf(reg_body, sizeof(reg_body), "{\"orgRands\":[\"%s\"]}", ext_id);
	char ver_hdr[96];
	snprintf(ver_hdr, sizeof(ver_hdr), "extensionversion: %s", ver);

	ensure_curl_ready();
	CURL *curl = curl_easy_init();
	if (!curl) return -1;
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
	hdrs = curl_slist_append(hdrs, ver_hdr);

	http_buf rbuf = { .data = NULL, .len = 0, .cap = 0, .max_cap = 8192u };
	curl_easy_setopt(curl, CURLOPT_URL, "https://extapi.goguardian.com/api/v1/ext/register");
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, reg_body);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rbuf);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 2000L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 3000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, PROBE_DEFAULT_UA);
	curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, warp_sockopt_cb);
	if (g_curl_share) curl_easy_setopt(curl, CURLOPT_SHARE, g_curl_share);

	CURLcode res = curl_easy_perform(curl);
	long status = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	char tok[160] = { 0 };
	if (res != CURLE_OK || status < 200 || status >= 300 || !rbuf.data ||
	    json_find_str_after(rbuf.data, "compRandUuid", tok, sizeof(tok)) != 0 || !tok[0]) {
		free(rbuf.data);
		return -1;
	}
	free(rbuf.data);

	/* Step 3: Fetch proxies and threats models (following S3 redirect without auth headers). */
	char *model_buf = calloc(1, GG_MODEL_MAX_CAP);
	if (!model_buf) return -1;

	static const char *const model_names[2] = { "proxies", "threats" };
	int ok_any = 0;
	for (size_t i = 0; i < 2u; i++) {
		char vurl[256];
		snprintf(vurl, sizeof(vurl),
		         "https://snat.goguardian.com/api/v1/ext/smart-filtering/models/%s/version/current",
		         model_names[i]);
		char vresp[1024];
		if (gg_http_get_redirect_noauth(vurl, tok, ver, vresp, sizeof(vresp)) != 0) {
			continue;
		}
		char mver[64] = { 0 };
		if (json_find_str_after(vresp, "version", mver, sizeof(mver)) != 0 || !mver[0]) {
			continue;
		}
		char murl[320];
		snprintf(murl, sizeof(murl),
		         "https://snat.goguardian.com/api/v1/ext/smart-filtering/models/%s/%s/model.json",
		         model_names[i], mver);
		if (gg_http_get_redirect_noauth(murl, tok, ver, model_buf, GG_MODEL_MAX_CAP) != 0) {
			continue;
		}
		if (i == 0) {
			gg_parse_proxy_keywords(model_buf, proxies_out);
		} else {
			gg_parse_threat_keywords(model_buf, threats_out);
		}
		ok_any = 1;
	}

	free(model_buf);
	return ok_any ? 0 : -1;
}

int holt_fp_goguardian_parse_models(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char *buf = malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, body, len);
	buf[len] = '\0';

	gg_kw_list proxies = { 0 };
	gg_kw_list threats = { 0 };
	gg_parse_proxy_keywords(buf, &proxies);
	gg_parse_threat_keywords(buf, &threats);
	free(buf);

	size_t total = proxies.count + threats.count;
	gg_kw_list_free(&proxies);
	gg_kw_list_free(&threats);
	if (total == 0) return -1;

	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category), "Loaded (%zu keywords)", total);
	return 0;
}

static int goguardian_try_token_check(const char *token, const char *canonical_url,
                                      const char *host, holt_filter_result *out) {
	(void)canonical_url;
	return holt_fp_goguardian_check_with_token(token, HOLT_GG_FALLBACK_VER, host,
	                                           "goguardian-token", out);
}

static int goguardian_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !is_safe_host(host)) return -1;

	/* Explicit compRandUuid token override: query Panther directly. */
	const char *gg_tok = holt_cred_get("HOLT_GOGUARDIAN_TOKEN");
	if (gg_tok && gg_tok[0]) {
		return goguardian_try_token_check(gg_tok, canonical_url, host, out);
	}

	/* Resolve active district orgRand (HOLT_GOGUARDIAN_ORGRAND, derived from
	 * HOLT_GOGUARDIAN_LICENSE_KEY, or default Albuquerque Public Schools). */
	char org_rand[33];
	if (gg_resolve_primary_org_rand(org_rand) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian invalid district key");
		return -1;
	}

	/* Primary verdict comes from Panther /api/v1/ext/fullurl/categories plus the
	 * cached snat /api/v1/ext/policy blacklist. Never fabricate keyword verdicts
	 * when Panther fails or the district is dead. */
	if (holt_fp_goguardian_check_district(org_rand, "goguardian-panther", host, out) == 0) {
		/* Keep smart-filtering model fetch path exercised on demand when needed,
		 * while letting Panther settle the authoritative category verdict. */
		return 0;
	}

	/* If Panther failed or the district returned empty categories, report an error.
	 * Never fall back to local keyword matching or adult-term lists. */
	if (out->verdict != HOLT_VERDICT_ERROR) {
		out->verdict = HOLT_VERDICT_ERROR;
	}
	if (!out->category[0]) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: GoGuardian panther lookup failed");
	}
	return -1;
}

/* ---- Sophos Labs SXL4 (binary protobuf over HTTPS) -------------------------------------------- */

typedef struct pb_buf {
	uint8_t *data;
	size_t len;
	size_t cap;
	int err;
} pb_buf;

static void pb_put_byte(pb_buf *b, uint8_t v) {
	if (b->err || b->len >= b->cap) {
		b->err = 1;
		return;
	}
	b->data[b->len++] = v;
}

static void pb_put_varint(pb_buf *b, uint64_t v) {
	do {
		uint8_t byte = (uint8_t)(v & 0x7Fu);
		v >>= 7;
		if (v) byte |= 0x80u;
		pb_put_byte(b, byte);
	} while (v && !b->err);
}

static void pb_put_field_varint(pb_buf *b, uint32_t field_num, uint64_t v) {
	pb_put_varint(b, ((uint64_t)field_num << 3) | 0u);
	pb_put_varint(b, v);
}

static void pb_put_field_bytes(pb_buf *b, uint32_t field_num, const void *src, size_t n) {
	pb_put_varint(b, ((uint64_t)field_num << 3) | 2u);
	pb_put_varint(b, (uint64_t)n);
	if (b->err || b->len + n > b->cap) {
		b->err = 1;
		return;
	}
	memcpy(b->data + b->len, src, n);
	b->len += n;
}

static int pb_read_varint(const uint8_t *buf, size_t end, size_t *pos, uint64_t *out) {
	uint64_t val = 0;
	unsigned shift = 0;
	while (*pos < end) {
		uint8_t byte = buf[(*pos)++];
		if (shift >= 64u) return -1;
		val |= (uint64_t)(byte & 0x7Fu) << shift;
		if ((byte & 0x80u) == 0u) {
			*out = val;
			return 0;
		}
		shift += 7u;
	}
	return -1;
}

static int pb_skip_field(const uint8_t *buf, size_t end, size_t *pos, uint32_t wire_type) {
	uint64_t dummy = 0;
	switch (wire_type) {
	case 0u: return pb_read_varint(buf, end, pos, &dummy);
	case 1u:
		if (*pos + 8u > end) return -1;
		*pos += 8u;
		return 0;
	case 2u:
		if (pb_read_varint(buf, end, pos, &dummy) != 0) return -1;
		if (*pos + (size_t)dummy > end) return -1;
		*pos += (size_t)dummy;
		return 0;
	case 5u:
		if (*pos + 4u > end) return -1;
		*pos += 4u;
		return 0;
	default:
		return -1;
	}
}

static const char *sophos_prod_cat_name(uint64_t id, int *verdict_kind) {
	/* verdict_kind: 0 = allow, 1 = block, 2 = warn, 3 = unknown */
	*verdict_kind = 0;
	switch (id) {
	case 0:  *verdict_kind = 3; return "Uncategorized";
	case 1:  return "Advertisements";
	case 2:  *verdict_kind = 1; return "Alcohol & Tobacco";
	case 3:  *verdict_kind = 1; return "Anonymizers / Proxy";
	case 4:  return "Auctions & Classifieds";
	case 5:  return "Blogs & Forums";
	case 6:  return "General Business";
	case 7:  return "Business Cloud Apps";
	case 8:  return "Business Networking";
	case 9:  *verdict_kind = 1; return "Command & Control";
	case 10: return "Content Delivery";
	case 11: *verdict_kind = 1; return "Controlled Substances";
	case 12: *verdict_kind = 1; return "Criminal Activity";
	case 13: return "CRL & OCSP";
	case 14: return "Downloads";
	case 15: *verdict_kind = 2; return "Dynamic DNS";
	case 16: return "Education";
	case 17: return "Entertainment";
	case 18: *verdict_kind = 1; return "Extreme";
	case 19: return "Fashion & Beauty";
	case 20: return "Financial Services";
	case 21: *verdict_kind = 1; return "Gambling";
	case 22: return "Games";
	case 23: return "Government";
	case 24: *verdict_kind = 1; return "Hacking";
	case 25: return "Health & Medicine";
	case 26: return "Hobbies";
	case 27: return "Hunting & Fishing";
	case 28: return "Image Search";
	case 29: return "Information Technology";
	case 30: *verdict_kind = 1; return "Intellectual Piracy";
	case 31: *verdict_kind = 1; return "Intolerance & Hate";
	case 32: return "Job Search";
	case 33: return "Kids Sites";
	case 34: *verdict_kind = 1; return "Legal Highs";
	case 35: return "Live Audio";
	case 36: return "Live Video";
	case 37: *verdict_kind = 1; return "Marijuana";
	case 38: *verdict_kind = 1; return "Militancy & Extremist";
	case 39: return "Military";
	case 40: *verdict_kind = 2; return "Newly Registered Domain";
	case 41: return "News";
	case 42: return "NGOs & Non-Profits";
	case 43: *verdict_kind = 1; return "Nudity";
	case 44: return "Online Chat";
	case 45: return "Online Shopping";
	case 46: return "Parked Domains";
	case 47: *verdict_kind = 1; return "P2P & Torrents";
	case 48: return "Personal Cloud Apps";
	case 49: return "Personal Network Storage";
	case 50: *verdict_kind = 1; return "Personals & Dating";
	case 51: return "Personal Sites";
	case 52: *verdict_kind = 1; return "Phishing & Fraud";
	case 53: return "Photo Galleries";
	case 54: return "Plagiarism";
	case 55: return "Political Organizations";
	case 56: return "Portal Sites";
	case 57: return "Professional Organizations";
	case 58: *verdict_kind = 1; return "Suicide & Self-harm";
	case 59: return "Radio & Audio Hosting";
	case 60: return "Real Estate";
	case 61: return "Reference";
	case 62: return "Religion & Spirituality";
	case 63: return "Restaurants & Dining";
	case 64: return "Search Engines";
	case 65: return "Sex Education";
	case 66: *verdict_kind = 1; return "Sexually Explicit";
	case 67: return "Social Networks";
	case 68: return "Software Updates";
	case 69: *verdict_kind = 1; return "Spam URLs";
	case 70: return "Sports";
	case 71: *verdict_kind = 1; return "Spyware & Malware";
	case 72: return "Stocks & Trading";
	case 73: return "Surveillance";
	case 74: *verdict_kind = 1; return "Swimwear & Lingerie";
	case 75: return "Translators";
	case 76: return "Travel";
	case 77: *verdict_kind = 1; return "Unauthorized Software";
	case 78: return "Video Hosting";
	case 79: return "Voice & Video Calls";
	case 80: *verdict_kind = 1; return "Weapons";
	case 81: return "Web Email";
	case 82: *verdict_kind = 1; return "Child Safety / IWF";
	case 83: return "Society & Culture";
	case 84: return "Vehicles";
	default: return NULL;
	}
}

int holt_fp_sophos_parse_lookup(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	/* Decode Response -> lookup(3) -> url_results(2) -> category(2) / threat_name(3). */
	const uint8_t *buf = (const uint8_t *)body;
	size_t end = len;
	size_t pos = 0;
	int have_cat = 0;
	uint64_t prod_cat = 0;
	uint64_t univ_cat = 0;
	char threat_name[96] = { 0 };

	while (pos < end) {
		uint64_t tag = 0;
		if (pb_read_varint(buf, end, &pos, &tag) != 0) break;
		uint32_t fnum = (uint32_t)(tag >> 3);
		uint32_t wtype = (uint32_t)(tag & 7u);
		if (fnum == 3u && wtype == 2u) {
			uint64_t llen = 0;
			if (pb_read_varint(buf, end, &pos, &llen) != 0 || pos + (size_t)llen > end) break;
			size_t lend = pos + (size_t)llen;
			while (pos < lend) {
				uint64_t t2 = 0;
				if (pb_read_varint(buf, lend, &pos, &t2) != 0) break;
				uint32_t f2 = (uint32_t)(t2 >> 3);
				uint32_t w2 = (uint32_t)(t2 & 7u);
				if (f2 == 2u && w2 == 2u) {
					uint64_t ulen = 0;
					if (pb_read_varint(buf, lend, &pos, &ulen) != 0 || pos + (size_t)ulen > lend) {
						break;
					}
					size_t uend = pos + (size_t)ulen;
					while (pos < uend) {
						uint64_t t3 = 0;
						if (pb_read_varint(buf, uend, &pos, &t3) != 0) break;
						uint32_t f3 = (uint32_t)(t3 >> 3);
						uint32_t w3 = (uint32_t)(t3 & 7u);
						if (f3 == 2u && w3 == 2u) {
							uint64_t clen = 0;
							if (pb_read_varint(buf, uend, &pos, &clen) != 0 ||
							    pos + (size_t)clen > uend) {
								break;
							}
							size_t cend = pos + (size_t)clen;
							have_cat = 1;
							while (pos < cend) {
								uint64_t t4 = 0;
								if (pb_read_varint(buf, cend, &pos, &t4) != 0) break;
								uint32_t f4 = (uint32_t)(t4 >> 3);
								uint32_t w4 = (uint32_t)(t4 & 7u);
								if (f4 == 1u && w4 == 0u) {
									(void)pb_read_varint(buf, cend, &pos, &univ_cat);
								} else if (f4 == 5u && w4 == 0u) {
									(void)pb_read_varint(buf, cend, &pos, &prod_cat);
								} else if (pb_skip_field(buf, cend, &pos, w4) != 0) {
									break;
								}
							}
							pos = cend;
						} else if (f3 == 3u && w3 == 2u) {
							uint64_t slen = 0;
							if (pb_read_varint(buf, uend, &pos, &slen) != 0 ||
							    pos + (size_t)slen > uend) {
								break;
							}
							size_t copy_n = (size_t)slen < sizeof(threat_name) - 1u
							                    ? (size_t)slen
							                    : sizeof(threat_name) - 1u;
							memcpy(threat_name, buf + pos, copy_n);
							threat_name[copy_n] = '\0';
							pos += (size_t)slen;
						} else if (pb_skip_field(buf, uend, &pos, w3) != 0) {
							break;
						}
					}
					pos = uend;
				} else if (pb_skip_field(buf, lend, &pos, w2) != 0) {
					break;
				}
			}
			pos = lend;
		} else if (pb_skip_field(buf, end, &pos, wtype) != 0) {
			break;
		}
	}

	if (threat_name[0]) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Threat (%s)", threat_name);
		return 0;
	}
	if (!have_cat || (prod_cat == 0 && univ_cat == 0)) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}

	int vkind = 0;
	const char *cname = sophos_prod_cat_name(prod_cat, &vkind);
	if (!cname && prod_cat > 0) {
		cname = holt_fp_sophos_sxl4_t14_cat_name((int)prod_cat);
		if (cname) vkind = 1;
	}
	if (!cname && univ_cat > 0) {
		cname = holt_fp_sophos_sxl4_t14_universal_name((int)univ_cat);
		if (cname) vkind = 1;
	}
	if (cname) {
		snprintf(out->category, sizeof(out->category), "%s", cname);
	} else {
		snprintf(out->category, sizeof(out->category), "Category %llu",
		         (unsigned long long)(prod_cat ? prod_cat : univ_cat));
	}
	if (vkind == 3) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
	} else if (vkind == 2) {
		out->verdict = HOLT_VERDICT_WARN;
	} else if (vkind == 1) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	return 0;
}

static int sophos_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !is_safe_host(host)) return -1;
	ensure_curl_ready();

	char target[512];
	int tn = (canonical_url && canonical_url[0])
	             ? snprintf(target, sizeof(target), "%s", canonical_url)
	             : snprintf(target, sizeof(target), "https://%s/", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	/* Encode SXL4 Request protobuf (VERSION_1_4_0 = 503307768, product_id = 26). */
	uint8_t creds_raw[64];
	pb_buf cb = { .data = creds_raw, .len = 0, .cap = sizeof(creds_raw), .err = 0 };
	pb_put_field_bytes(&cb, 1u, "CHROME_EXTENSION", 16u);
	pb_put_field_bytes(&cb, 2u, g_sophos_machine_id, sizeof(g_sophos_machine_id));

	uint8_t prod_raw[48];
	pb_buf pb = { .data = prod_raw, .len = 0, .cap = sizeof(prod_raw), .err = 0 };
	pb_put_field_varint(&pb, 1u, 26u);
	pb_put_field_bytes(&pb, 4u, "2.0.2218", 8u);

	uint8_t ukey_raw[528];
	pb_buf uk = { .data = ukey_raw, .len = 0, .cap = sizeof(ukey_raw), .err = 0 };
	pb_put_field_bytes(&uk, 1u, target, (size_t)tn);

	uint8_t uq_raw[544];
	pb_buf uq = { .data = uq_raw, .len = 0, .cap = sizeof(uq_raw), .err = 0 };
	pb_put_field_bytes(&uq, 1u, uk.data, uk.len);

	uint8_t lk_raw[560];
	pb_buf lk = { .data = lk_raw, .len = 0, .cap = sizeof(lk_raw), .err = 0 };
	pb_put_field_varint(&lk, 1u, 2u); /* Priority HIGH */
	pb_put_field_bytes(&lk, 3u, uq.data, uq.len);

	uint8_t req_raw[768];
	pb_buf rb = { .data = req_raw, .len = 0, .cap = sizeof(req_raw), .err = 0 };
	pb_put_field_varint(&rb, 1u, 503307768u); /* VERSION_1_4_0 */
	pb_put_field_varint(&rb, 2u, 2u);         /* id */
	pb_put_field_bytes(&rb, 3u, cb.data, cb.len);
	pb_put_field_bytes(&rb, 4u, pb.data, pb.len);
	pb_put_field_bytes(&rb, 5u, lk.data, lk.len);
	if (cb.err || pb.err || uk.err || uq.err || lk.err || rb.err) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	http_buf resp = { .data = NULL, .len = 0, .cap = 0, .max_cap = PROBE_RESP_CAP };
	struct curl_slist *hdrs = curl_slist_append(NULL, "Content-Type: application/octet-stream");

	curl_easy_setopt(curl, CURLOPT_URL, "https://4.sophosxl.net/lookup");
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, rb.data);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)rb.len);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 1200L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 2000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, PROBE_DEFAULT_UA);
	curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, warp_sockopt_cb);
	if (g_curl_share) curl_easy_setopt(curl, CURLOPT_SHARE, g_curl_share);

	CURLcode cres = curl_easy_perform(curl);
	long status = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);

	if (cres != CURLE_OK || status < 200 || status >= 300 || !resp.data || resp.len == 0) {
		free(resp.data);
		snprintf(out->category, sizeof(out->category), "Probe error: Sophos HTTP failure");
		return -1;
	}
	int rc = holt_fp_sophos_parse_lookup(resp.data, resp.len, out);
	free(resp.data);
	if (rc != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Sophos parse failure");
	}
	return rc;
}

/* ---- Symantec / Norton Safe Web (Gen Digital WebPulse-backed JSON API) ------------------------ */

static const char *symantec_cat_name(int id, int *is_blocked) {
	*is_blocked = 0;
	switch (id) {
	case 0:  return "Uncategorized";
	case 3:  *is_blocked = 1; return "Pornography";
	case 4:  *is_blocked = 1; return "Adult / Mature";
	case 5:  *is_blocked = 1; return "Malicious / Phishing";
	case 11: *is_blocked = 1; return "Gambling";
	case 14: *is_blocked = 1; return "Violence / Hate";
	case 15: *is_blocked = 1; return "Weapons";
	case 17: *is_blocked = 1; return "Hacking";
	case 18: *is_blocked = 1; return "Phishing";
	case 23: *is_blocked = 1; return "Alcohol";
	case 24: *is_blocked = 1; return "Drugs";
	case 25: *is_blocked = 1; return "Tobacco";
	case 27: return "Education";
	case 31: return "Finance";
	case 33: return "Games";
	case 37: return "Health";
	case 38: return "Technology / Internet";
	case 40: return "Search Engines / Portals";
	case 43: *is_blocked = 1; return "Malware";
	case 44: *is_blocked = 1; return "Suspicious";
	case 46: return "News / Media";
	case 49: return "Reference";
	case 50: return "Audio / Video";
	case 53: return "Newsgroups / Forums";
	case 55: return "Social Networking";
	case 58: return "Shopping";
	/* Confirmed live against safeweb.norton.com on 2026-12-21 by looking up the
	 * hosts that return each id. 45 is indeed.com, monster.com, glassdoor.com
	 * and ziprecruiter.com, 59 is ebay.com and liveauctioneers.com, 60 is
	 * auction.com, 66 is expedia.com, kayak.com and priceline.com. */
	case 45: return "Jobs / Careers";
	case 59: return "Auctions";
	case 60: return "Auctions";
	case 66: return "Travel";
	case 20: return "Streaming Services";
	case 21: return "Business / Professional";
	case 105: return "Business / Company Information";
	case 113: return "Music Streaming";
	case 114: return "Video Streaming";
	case 107: return "Streaming Services";
	case 84: return "Audio / Video";
	case 85: return "Software / Developer Tools";
	case 86: *is_blocked = 1; return "Proxy Avoidance / VPN";
	default: return NULL;
	}
}

int holt_fp_symantec_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[2048];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	char rating[16] = { 0 };
	(void)json_find_str_after(buf, "rating", rating, sizeof(rating));
	if (strcmp(rating, "b") == 0 || strcmp(rating, "r") == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Malicious / Unsafe");
		return 0;
	}
	if (strcmp(rating, "w") == 0) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "Caution");
		return 0;
	}

	const char *p = json_find_key_value(buf, "categories");
	if (!p || *p != '[') {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}
	p++;

	const char *first_name = NULL;
	const char *blocked_name = NULL;
	int first_nonzero_id = 0;
	int nonzero_count = 0;

	while (*p && *p != ']') {
		while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
		if (!*p || *p == ']') break;
		if (!isdigit((unsigned char)*p) && *p != '-') break;
		char *end = NULL;
		long id = strtol(p, &end, 10);
		if (end == p) break;
		p = end;
		if (id <= 0) continue;
		if (first_nonzero_id == 0) first_nonzero_id = (int)id;
		nonzero_count++;

		int sb = 0;
		const char *nm = symantec_cat_name((int)id, &sb);
		if (nm) {
			if (!first_name) first_name = nm;
			if (sb && !blocked_name) blocked_name = nm;
		}
	}

	if (nonzero_count == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}
	if (blocked_name) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", blocked_name);
	} else if (first_name) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", first_name);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Category %d", first_nonzero_id);
	}
	return 0;
}

static int symantec_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	char enc_host[512];
	if (url_encode_component(host, enc_host, sizeof(enc_host)) != 0) return -1;

	char req_url[768];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "https://safeweb.norton.com/safeweb/sites/v1/details?url=%s&insert=0",
	                  enc_host);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[2048];
	if (http_get_json(req_url, NULL, body, sizeof(body)) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Symantec HTTP failure");
		return -1;
	}
	if (holt_fp_symantec_parse_response(body, strlen(body), out) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Symantec parse failure");
		return -1;
	}
	return 0;
}

/* ---- iBoss Cloud (performUrlFiltering; active when HOLT_IBOSS_SECURITY_KEY / IBOSS_SECURITY_KEY set) */

static int host_matches_suffix(const char *host, const char *domain) {
	size_t hlen = strlen(host);
	size_t dlen = strlen(domain);
	if (hlen == dlen && strcasecmp(host, domain) == 0) return 1;
	if (hlen > dlen && host[hlen - dlen - 1u] == '.' &&
	    strcasecmp(host + (hlen - dlen), domain) == 0) {
		return 1;
	}
	return 0;
}

int holt_fp_iboss_is_intrinsic_allow(const char *host) {
	if (!host || !host[0]) return 0;
	/* Civil/misc/filters/iboss/constants.ts lines 21-51. */
	static const char *const k_bypass[] = {
		"gstatic.com", "gvt1.com", "gvt2.com", "gvt3.com",
		"clients1.google.com", "clients2.google.com", "clients3.google.com",
		"clients4.google.com", "clients5.google.com", "clients6.google.com",
		"accounts.google.com"
	};
	static const char *const k_domains[] = {
		"google.com", "googleusercontent.com", "1e100.net",
		"accounts.youtube.com", "activation.rfbd.org", "android.com",
		"cros-omahaproxy.appspot.com", "google-analytics.com",
		"googleapis.com", "gweb-gettingstartedguide.appspot.com",
		"learningally.org", "llnwd.net", "omahaproxy.appspot.com",
		"vexrobotics.com"
	};
	for (size_t i = 0; i < sizeof(k_bypass) / sizeof(k_bypass[0]); i++) {
		if (host_matches_suffix(host, k_bypass[i])) return 1;
	}
	for (size_t i = 0; i < sizeof(k_domains) / sizeof(k_domains[0]); i++) {
		if (host_matches_suffix(host, k_domains[i])) return 1;
	}
	return 0;
}

int holt_fp_iboss_parse_filtering(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	int err_code = 0;
	if (json_find_int_key(buf, "errorCode", 0, &err_code) == 0 && err_code != 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Cloud Error (%d)", err_code);
		return 0;
	}
	int block_url = 0;
	if (json_find_int_key(buf, "blockUrl", 0, &block_url) != 0) {
		return -1;
	}
	char cat[128] = { 0 };
	if (block_url != 0) {
		if (json_find_str_after(buf, "blockReason", cat, sizeof(cat)) != 0 || !cat[0]) {
			if (json_find_str_after(buf, "categoryName", cat, sizeof(cat)) != 0 || !cat[0]) {
				(void)json_find_str_after(buf, "groupName", cat, sizeof(cat));
			}
		}
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Blocked");
	} else {
		if (json_find_str_after(buf, "categoryName", cat, sizeof(cat)) != 0 || !cat[0]) {
			(void)json_find_str_after(buf, "groupName", cat, sizeof(cat));
		}
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Allowed");
	}
	return 0;
}

int holt_fp_iboss_check_cluster(const char *cluster, const char *key, const char *email,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	if (!cluster || !cluster[0] || !key || !key[0] || !host || !out || !is_safe_host(host)) {
		return -1;
	}

	if (holt_fp_iboss_is_intrinsic_allow(host)) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Intrinsic Allow");
		snprintf(out->source, sizeof(out->source), "iboss-api");
		return 0;
	}

	const char *use_email = (email && email[0]) ? email : "whydoihavetoputthisherelmfao";

	char target[512];
	int tn = (canonical_url && canonical_url[0])
	             ? snprintf(target, sizeof(target), "%s", canonical_url)
	             : snprintf(target, sizeof(target), "https://%s/", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	char enc_key[256];
	char enc_email[256];
	char enc_url[1024];
	if (url_encode_component(key, enc_key, sizeof(enc_key)) != 0) return -1;
	if (url_encode_component(use_email, enc_email, sizeof(enc_email)) != 0) return -1;
	if (url_encode_component(target, enc_url, sizeof(enc_url)) != 0) return -1;

	char req_url[2048];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "https://%s:8026/json/mobileClient/performUrlFiltering"
	                  "?securityKey=%s&userEmail=%s&overrideRequest=false&url=%s",
	                  cluster, enc_key, enc_email, enc_url);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[4096];
	if (http_get_json(req_url, NULL, body, sizeof(body)) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: iBoss HTTP failure");
		return -1;
	}
	if (holt_fp_iboss_parse_filtering(body, strlen(body), out) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: iBoss parse failure");
		return -1;
	}
	return 0;
}

static int iboss_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	const char *key = holt_cred_get("HOLT_IBOSS_SECURITY_KEY");
	if (!key || !key[0]) key = holt_cred_get("IBOSS_SECURITY_KEY");
	if (!key || !key[0]) key = HOLT_IBOSS_DEFAULT_KEY;

	const char *cluster = holt_cred_get("HOLT_IBOSS_CLUSTER");
	if (!cluster || !cluster[0]) cluster = "cn1759617341-vnsg10840.ibosscloud.com";
	const char *email = holt_cred_get("HOLT_IBOSS_EMAIL");
	if (!email || !email[0]) email = "whydoihavetoputthisherelmfao";

	return holt_fp_iboss_check_cluster(cluster, key, email, canonical_url, host, out);
}

/* ---- LanSchool Netsweeper (per-district node hostname selects tenant policy) ------------------
 * Verified 2026-12-20: the node hostname selects the tenant and its policy (per-district
 * Netsweeper nodes exist and carry distinct policy names, e.g. filter.crstcloud.netsweeper.com
 * with nsw-byod@CRST). On a given node, the numeric group ID in the request does not change
 * which policy is applied. Implementation lives in src/c/filter_probe_nsw.c. */

static void lanschool_apply_vocab_cat(const holt_fp_nsw_deny_info *info,
                                      holt_filter_result *out) {
	if (!info || !out || out->verdict != HOLT_VERDICT_BLOCK || info->cat_count == 0) return;
	const char *cat = holt_fp_vocab_nsw_select_content_cat(info->cat_ids, info->cat_count, NULL);
	if (cat && strcmp(cat, "Unknown") != 0) {
		snprintf(out->category, sizeof(out->category), "%s", cat);
	}
}

int holt_fp_lanschool_parse_response(const char *body, size_t len, holt_filter_result *out) {
	holt_fp_nsw_deny_info info;
	memset(&info, 0, sizeof(info));
	int rc = holt_fp_nsw_parse_response(NULL, body, len, out, &info);
	if (rc == 0) lanschool_apply_vocab_cat(&info, out);
	return rc;
}

static int lanschool_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	/* Honor legacy single-host overrides first; otherwise use the first node
	 * from HOLT_LANSCHOOL_NODES or the verified default wavenetcloud host. */
	const char *node = holt_cred_get("HOLT_LANSCHOOL_HOST");
	if (!node || !node[0]) node = holt_cred_get("CIVIL_REP_LANSCHOOL_URL");
	char resolved[1][128];
	if (!node || !node[0]) {
		const char *nodes_env = holt_cred_get("HOLT_LANSCHOOL_NODES");
		if (nodes_env && nodes_env[0] &&
		    holt_fp_nsw_resolve_nodes(nodes_env, resolved, 1u) > 0) {
			node = resolved[0];
		} else {
			node = HOLT_NSW_DEFAULT_HOST;
		}
	}

	const char *group_id = holt_cred_get("HOLT_LANSCHOOL_GROUP_ID");
	if (!group_id || !group_id[0]) group_id = HOLT_NSW_DEFAULT_GROUP_ID;

	holt_fp_nsw_deny_info info;
	memset(&info, 0, sizeof(info));
	int rc = holt_fp_nsw_check_node(node, group_id,
	                                holt_fp_nsw_host_needs_insecure_tls(node),
	                                host, out, &info);
	if (rc == 0) lanschool_apply_vocab_cat(&info, out);
	return rc;
}

/* ---- Optional pure-C11 Chrome CDP WebSocket fallback (loopback/tunneled, no WARP SO_MARK) ---- */

static int ci_strstr_bounded(const char *hay, size_t hay_len, const char *needle) {
	size_t nlen = strlen(needle);
	if (nlen == 0 || nlen > hay_len) return 0;
	for (size_t i = 0; i + nlen <= hay_len; i++) {
		size_t j = 0;
		while (j < nlen &&
		       tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) {
			j++;
		}
		if (j == nlen) return 1;
	}
	return 0;
}

typedef struct cdp_ext_id_map {
	const char *slug;
	const char *webstore_id;
	const char *devbox_id;
} cdp_ext_id_map;

static const cdp_ext_id_map k_cdp_ext_ids[] = {
	{ "goguardian",    "haldlgldplgnggkjaafhelgiaglafanh", "haldlgldplgnggkjaafhelgiaglafanh" },
	{ "contentkeeper", "odoanpnonilogofggaohhkdkdgbhdljp", "ecfghnnahdkcnijjcljhkhimmeeenmgo" },
	{ "smoothwall",    "jbldkhfglmgeihlcaeliadhipokhocnm", "jphbjkefmleedggacifbdejilnpomlni" },
	{ "lanschool",     "honjcnefekfnompampcpmcdadibmjhlk", "gpghimehmhgbemdmkcfmmhihbhegclai" },
	{ "sophos",        "lkffbjbdklhachngaoeelmcgijmlicph", "fbjmpelcadlnjklnpacbfcbphhhegkne" },
	{ "symantec",      "iolbmilfmmnjgokbpioleboailbcggdo", "hjfbbpbjjjdaaajlhkmlcllpifofkdhl" },
	{ "symantec-bp",   "hielpjjagjimpgppnopiibaefhfpbpfn", "kgfpebfhbknlmnmaebjcedjdoamdgcfd" },
	{ "iboss",         "mkhjobnjhllkhekbbedlkmgcglgaeidc", "aaiiodnclkalgndhiahjplmbojmnfodj" },
};

static int cdp_has_vendor_extension(const char *list_json, const char *vendor_slug) {
	if (!list_json || !vendor_slug || !vendor_slug[0]) return 0;
	const char *ws_id = NULL;
	const char *db_id = NULL;
	for (size_t i = 0; i < sizeof(k_cdp_ext_ids) / sizeof(k_cdp_ext_ids[0]); i++) {
		if (strcmp(k_cdp_ext_ids[i].slug, vendor_slug) == 0) {
			ws_id = k_cdp_ext_ids[i].webstore_id;
			db_id = k_cdp_ext_ids[i].devbox_id;
			break;
		}
	}
	const char *p = list_json;
	while ((p = strchr(p, '{')) != NULL) {
		const char *end = strchr(p, '}');
		if (!end) break;
		size_t obj_len = (size_t)(end - p + 1);
		if (ci_strstr_bounded(p, obj_len, "chrome-extension://")) {
			if ((ws_id && ci_strstr_bounded(p, obj_len, ws_id)) ||
			    (db_id && ci_strstr_bounded(p, obj_len, db_id)) ||
			    ci_strstr_bounded(p, obj_len, vendor_slug)) {
				return 1;
			}
		}
		p = end + 1;
	}
	return 0;
}

static int cdp_ws_send_json(CURL *curl, const char *json) {
	size_t sent = 0;
	CURLcode res = curl_ws_send(curl, json, strlen(json), &sent, 0, CURLWS_TEXT);
	return res == CURLE_OK ? 0 : -1;
}

static int cdp_ws_recv_msg(CURL *curl, char *buf, size_t cap, uint64_t deadline) {
	size_t rlen = 0;
	const struct curl_ws_frame *meta = NULL;
	while (probe_mono_ms() < deadline) {
		CURLcode res = curl_ws_recv(curl, buf, cap - 1u, &rlen, &meta);
		if (res == CURLE_OK && rlen > 0) {
			buf[rlen] = '\0';
			return (int)rlen;
		}
		if (res == CURLE_AGAIN) {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = PROBE_WS_POLL_NS };
			nanosleep(&ts, NULL);
			continue;
		}
		return -1;
	}
	return -1;
}

#define CDP_DISCOVERY_TTL_MS   (30u * 1000u)
#define CDP_MAX_CONCURRENT_TABS 4
#define CDP_LIST_MAX_CAP       65536u

static pthread_mutex_t g_cdp_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_cdp_cached_base[512];
static char g_cdp_cached_ws_url[512];
static char *g_cdp_cached_list = NULL;
static uint64_t g_cdp_expires_ms = 0;
static int g_cdp_loaded = 0;
static int g_cdp_active_tabs = 0;

static void cdp_cache_free(void) {
	pthread_mutex_lock(&g_cdp_mu);
	free(g_cdp_cached_list);
	g_cdp_cached_list = NULL;
	g_cdp_cached_base[0] = '\0';
	g_cdp_cached_ws_url[0] = '\0';
	g_cdp_expires_ms = 0;
	g_cdp_loaded = 0;
	pthread_mutex_unlock(&g_cdp_mu);
}

static int cdp_refresh_discovery_locked(const char *norm_base, uint64_t now,
                                        char *ws_url_out, size_t ws_cap) {
	int cache_valid = g_cdp_loaded && now < g_cdp_expires_ms &&
	                  strcmp(g_cdp_cached_base, norm_base) == 0 &&
	                  g_cdp_cached_ws_url[0] != '\0' && g_cdp_cached_list != NULL;
	if (cache_valid) {
		if (ws_url_out && ws_cap > 0) {
			snprintf(ws_url_out, ws_cap, "%s", g_cdp_cached_ws_url);
		}
		return 0;
	}
	char ver_url[512];
	char ws_url[512] = { 0 };
	int vn = snprintf(ver_url, sizeof(ver_url), "%s/json/version", norm_base);
	char ver_body[4096];
	if (vn <= 0 || (size_t)vn >= sizeof(ver_url) ||
	    http_get_text_opts(ver_url, "Accept: application/json", NULL, PROBE_DEFAULT_UA, 0,
	                       1500L, ver_body, sizeof(ver_body)) != 0 ||
	    json_find_str_after(ver_body, "webSocketDebuggerUrl", ws_url, sizeof(ws_url)) != 0 ||
	    !ws_url[0]) {
		return -1;
	}
	char list_url[512];
	int ln = snprintf(list_url, sizeof(list_url), "%s/json/list", norm_base);
	char *list_body = calloc(1, CDP_LIST_MAX_CAP);
	if (ln <= 0 || (size_t)ln >= sizeof(list_url) || !list_body ||
	    http_get_text_opts(list_url, "Accept: application/json", NULL, PROBE_DEFAULT_UA, 0,
	                       1500L, list_body, CDP_LIST_MAX_CAP) != 0) {
		free(list_body);
		return -1;
	}
	free(g_cdp_cached_list);
	g_cdp_cached_list = list_body;
	snprintf(g_cdp_cached_base, sizeof(g_cdp_cached_base), "%s", norm_base);
	snprintf(g_cdp_cached_ws_url, sizeof(g_cdp_cached_ws_url), "%s", ws_url);
	g_cdp_expires_ms = now + CDP_DISCOVERY_TTL_MS;
	g_cdp_loaded = 1;
	if (ws_url_out && ws_cap > 0) {
		snprintf(ws_url_out, ws_cap, "%s", ws_url);
	}
	return 0;
}

int holt_filter_cdp_has_vendor(const char *vendor_slug) {
	if (!vendor_slug || !vendor_slug[0]) return 0;
	const char *base = holt_cred_get("HOLT_CDP_URL");
	if (!base || !base[0]) return 0;
	size_t blen = strlen(base);
	while (blen > 0 && base[blen - 1u] == '/') blen--;
	if (blen == 0 || blen > 480u) return 0;
	char norm_base[512];
	snprintf(norm_base, sizeof(norm_base), "%.*s", (int)blen, base);
	ensure_curl_ready();
	uint64_t now = probe_mono_ms();
	int found = 0;
	pthread_mutex_lock(&g_cdp_mu);
	if (cdp_refresh_discovery_locked(norm_base, now, NULL, 0) == 0) {
		found = cdp_has_vendor_extension(g_cdp_cached_list, vendor_slug);
	}
	pthread_mutex_unlock(&g_cdp_mu);
	return found;
}

static int chrome_cdp_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	if (!vendor || !vendor->slug || !out) return -1;
	const char *base = holt_cred_get("HOLT_CDP_URL");
	if (!base || !base[0]) return -1;
	ensure_curl_ready();

	size_t blen = strlen(base);
	while (blen > 0 && base[blen - 1u] == '/') blen--;
	if (blen == 0 || blen > 480u) return -1;

	char norm_base[512];
	snprintf(norm_base, sizeof(norm_base), "%.*s", (int)blen, base);

	/* Steps A & B: Cached 30s /json/version + /json/list discovery (no WARP SO_MARK). */
	uint64_t now = probe_mono_ms();
	char ws_url[512] = { 0 };
	int has_ext = 0;

	pthread_mutex_lock(&g_cdp_mu);
	if (cdp_refresh_discovery_locked(norm_base, now, ws_url, sizeof(ws_url)) != 0) {
		pthread_mutex_unlock(&g_cdp_mu);
		return -1;
	}
	has_ext = cdp_has_vendor_extension(g_cdp_cached_list, vendor->slug);
	pthread_mutex_unlock(&g_cdp_mu);

	if (!has_ext) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unconfigured");
		return 0;
	}

	char target[512];
	if (canonical_url && canonical_url[0]) {
		snprintf(target, sizeof(target), "%s", canonical_url);
	} else if (host && host[0]) {
		snprintf(target, sizeof(target), "https://%s/", host);
	} else {
		return -1;
	}
	if (!holt_fp_urlguard_check_url_scheme_impl(target, "https://", 8u) &&
	    !holt_fp_urlguard_check_url_scheme_impl(target, "http://", 7u)) {
		return -1;
	}

	/* Enforce bounded concurrent CDP tab limit (max 4). */
	pthread_mutex_lock(&g_cdp_mu);
	if (g_cdp_active_tabs >= CDP_MAX_CONCURRENT_TABS) {
		pthread_mutex_unlock(&g_cdp_mu);
		return -1;
	}
	g_cdp_active_tabs++;
	pthread_mutex_unlock(&g_cdp_mu);

	/* Step C: Connect over libcurl WebSocket (no WARP SO_MARK). */
	CURL *curl = curl_easy_init();
	if (!curl) {
		pthread_mutex_lock(&g_cdp_mu);
		g_cdp_active_tabs--;
		pthread_mutex_unlock(&g_cdp_mu);
		return -1;
	}

	curl_easy_setopt(curl, CURLOPT_URL, ws_url);
	curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 2L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 1500L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 5000L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	if (g_curl_share) {
		curl_easy_setopt(curl, CURLOPT_SHARE, g_curl_share);
	}

	if (curl_easy_perform(curl) != CURLE_OK) {
		curl_easy_cleanup(curl);
		pthread_mutex_lock(&g_cdp_mu);
		g_cdp_active_tabs--;
		pthread_mutex_unlock(&g_cdp_mu);
		return -1;
	}

	uint64_t deadline = probe_mono_ms() + 4000u;
	char buf[8192];
	char target_id[128] = { 0 };
	char session_id[128] = { 0 };
	int rc = -1;

	if (cdp_ws_send_json(curl,
	                     "{\"id\":1,\"method\":\"Target.createTarget\","
	                     "\"params\":{\"url\":\"about:blank\"}}") != 0) {
		goto cleanup;
	}
	while (probe_mono_ms() < deadline) {
		int rlen = cdp_ws_recv_msg(curl, buf, sizeof(buf), deadline);
		if (rlen <= 0) goto cleanup;
		int id = -1;
		if (json_find_int_key(buf, "id", 0, &id) == 0 && id == 1) {
			if (json_find_str_after(buf, "targetId", target_id, sizeof(target_id)) != 0) {
				goto cleanup;
			}
			break;
		}
	}
	if (!target_id[0]) goto cleanup;

	char cmd[1280];
	snprintf(cmd, sizeof(cmd),
	         "{\"id\":2,\"method\":\"Target.attachToTarget\","
	         "\"params\":{\"targetId\":\"%s\",\"flatten\":true}}",
	         target_id);
	if (cdp_ws_send_json(curl, cmd) != 0) goto cleanup;
	while (probe_mono_ms() < deadline) {
		int rlen = cdp_ws_recv_msg(curl, buf, sizeof(buf), deadline);
		if (rlen <= 0) goto cleanup;
		int id = -1;
		if (json_find_int_key(buf, "id", 0, &id) == 0 && id == 2) {
			if (json_find_str_after(buf, "sessionId", session_id, sizeof(session_id)) != 0) {
				goto cleanup;
			}
			break;
		}
	}
	if (!session_id[0]) goto cleanup;

	snprintf(cmd, sizeof(cmd),
	         "{\"id\":3,\"sessionId\":\"%s\",\"method\":\"Page.enable\"}", session_id);
	if (cdp_ws_send_json(curl, cmd) != 0) goto cleanup;
	snprintf(cmd, sizeof(cmd),
	         "{\"id\":4,\"sessionId\":\"%s\",\"method\":\"Network.enable\"}", session_id);
	if (cdp_ws_send_json(curl, cmd) != 0) goto cleanup;
	snprintf(cmd, sizeof(cmd),
	         "{\"id\":6,\"sessionId\":\"%s\",\"method\":\"Runtime.enable\"}", session_id);
	if (cdp_ws_send_json(curl, cmd) != 0) goto cleanup;

	char esc_url[1024];
	holt_json_escape(target, esc_url, sizeof(esc_url));
	int cn = snprintf(cmd, sizeof(cmd),
	                  "{\"id\":5,\"sessionId\":\"%s\",\"method\":\"Page.navigate\","
	                  "\"params\":{\"url\":\"%s\"}}",
	                  session_id, esc_url);
	if (cn <= 0 || (size_t)cn >= sizeof(cmd) || cdp_ws_send_json(curl, cmd) != 0) {
		goto cleanup;
	}

	while (probe_mono_ms() < deadline) {
		int rlen = cdp_ws_recv_msg(curl, buf, sizeof(buf), deadline);
		if (rlen <= 0) break;
		if (strstr(buf, "Network.loadingFailed") &&
		    strstr(buf, "ERR_BLOCKED_BY_CLIENT") &&
		    strstr(buf, "\"type\":\"Document\"")) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Blocked by Chrome extension");
			rc = 0;
			break;
		}
		if (strstr(buf, "Page.loadEventFired") || strstr(buf, "Page.frameStoppedLoading")) {
			/* Wait for the page to settle before reading it so intermediate extension
			 * screens do not mask the real verdict. A challenge is reported as a
			 * challenge and never as clean, because a captcha wall proves nothing about
			 * the vendor's policy. */
			char page_url[1024] = { 0 };
			char page_body[16384] = { 0 };
			holt_settle_opts settle_opts = holt_settle_default_opts();
			holt_settle_outcome settled = holt_settle_page(
				curl, session_id, &settle_opts, page_url, sizeof(page_url),
				page_body, sizeof(page_body));
			if (settled != HOLT_SETTLE_LOADED && settled != HOLT_SETTLE_PROGRESSED) {
				/* The page did not settle within the budget, so the probe has learned
				 * nothing about the vendor. Reporting it as clean would be a claim it
				 * cannot support. */
				out->verdict = HOLT_VERDICT_ERROR;
				snprintf(out->category, sizeof(out->category),
				         "Probe error: page did not settle");
				rc = -1;
				break;
			}

			/* The label buffer matches out->category exactly, so the copy below can
			 * never truncate. A wider buffer makes the compiler reject the copy as a
			 * possible truncation instead. */
			char label[sizeof(out->category)] = { 0 };
			holt_block_detect_kind kind = holt_block_detect_inspect(
				vendor->slug, page_url, page_body, strlen(page_body), NULL,
				label, sizeof(label));
			if (kind == HOLT_BLOCK_DETECT_BLOCK) {
				out->verdict = HOLT_VERDICT_BLOCK;
				snprintf(out->category, sizeof(out->category), "%s", label);
			} else if (kind == HOLT_BLOCK_DETECT_CHALLENGE) {
				out->verdict = HOLT_VERDICT_WARN;
				snprintf(out->category, sizeof(out->category), "%s", label);
			} else {
				out->verdict = HOLT_VERDICT_ALLOW;
				snprintf(out->category, sizeof(out->category), "Allowed (Chrome CDP)");
			}
			rc = 0;
			break;
		}
	}

cleanup:
	if (target_id[0]) {
		snprintf(cmd, sizeof(cmd),
		         "{\"id\":99,\"method\":\"Target.closeTarget\","
		         "\"params\":{\"targetId\":\"%s\"}}",
		         target_id);
		(void)cdp_ws_send_json(curl, cmd);
	}
	size_t close_sent = 0;
	(void)curl_ws_send(curl, "", 0, &close_sent, 0, CURLWS_CLOSE);
	curl_easy_cleanup(curl);
	pthread_mutex_lock(&g_cdp_mu);
	g_cdp_active_tabs--;
	pthread_mutex_unlock(&g_cdp_mu);
	return rc;
}

/* ---- Shared credentialed blocklist (Zscaler ZIA & Webshrinker v3) ------------------------------ */

static int cat_matches_cred_blocklist(const char *cat) {
	if (!cat || !cat[0]) return 0;
	static const char *const k_block[] = {
		"pornography", "adult", "proxy", "anonymizer",
		"gambling", "weapons", "drugs", "malware", "phishing"
	};
	char lower[256];
	size_t i = 0;
	for (; cat[i] && i + 1u < sizeof(lower); i++) {
		lower[i] = (char)tolower((unsigned char)cat[i]);
	}
	lower[i] = '\0';
	for (size_t k = 0; k < sizeof(k_block) / sizeof(k_block[0]); k++) {
		if (strstr(lower, k_block[k]) != NULL) return 1;
	}
	return 0;
}

/* ---- Palo Alto NGFW / Panorama XML API (HOLT_PALO_API_URL + HOLT_PALO_API_KEY) ---------------- */

int holt_fp_palo_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	if (!strstr(buf, "status=\"success\"") && !strstr(buf, "status='success'")) {
		snprintf(out->category, sizeof(out->category), "Probe error: Palo non-success status");
		return -1;
	}
	const char *cat = NULL;
	const char *res_start = strstr(buf, "<result>");
	const char *search = res_start ? res_start + 8 : buf;
	/* PAN-OS XML puts a newline after <result> before the host line. */
	while (*search == '\r' || *search == '\n' || *search == ' ' || *search == '\t') search++;
	/* PAN-DB CLI XML returns either <category>...</category> or text like "... (category)". */
	const char *ctag = strstr(search, "<category>");
	char cat_buf[128] = { 0 };
	if (ctag) {
		ctag += 10;
		const char *cend = strstr(ctag, "</category>");
		if (cend && cend > ctag) {
			size_t cl = (size_t)(cend - ctag);
			if (cl >= sizeof(cat_buf)) cl = sizeof(cat_buf) - 1u;
			memcpy(cat_buf, ctag, cl);
			cat_buf[cl] = '\0';
			cat = cat_buf;
		}
	} else {
		const char *rend = strstr(search, "</result>");
		const char *lp = strstr(search, " ");
		const char *nl = strpbrk(search, "\r\n<");
		if (rend && nl && nl > search) {
			const char *line = search;
			size_t lmax = (size_t)(nl - line);
			if (lmax >= sizeof(cat_buf)) lmax = sizeof(cat_buf) - 1u;
			/* Often formatted as "<host> <category> (Base db)" */
			if (lp && lp < nl) {
				const char *c0 = lp + 1;
				while (c0 < nl && isspace((unsigned char)*c0)) c0++;
				const char *c1 = c0;
				while (c1 < nl && *c1 != '(' && *c1 != '\r' && *c1 != '\n') c1++;
				while (c1 > c0 && isspace((unsigned char)c1[-1])) c1--;
				size_t cl = (size_t)(c1 - c0);
				if (cl > 0 && cl < sizeof(cat_buf)) {
					memcpy(cat_buf, c0, cl);
					cat_buf[cl] = '\0';
					cat = cat_buf;
				}
			}
			if (!cat && lmax > 0) {
				memcpy(cat_buf, line, lmax);
				cat_buf[lmax] = '\0';
				cat = cat_buf;
			}
		}
	}
	if (!cat || !cat[0]) {
		snprintf(out->category, sizeof(out->category), "Probe error: Palo parse failure");
		return -1;
	}
	snprintf(out->category, sizeof(out->category), "%s", cat);
	if (strcasecmp(cat, "not-resolved") == 0 || strcasecmp(cat, "unknown") == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
	} else if (cat_matches_cred_blocklist(cat)) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	return 0;
}

static int palo_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                            const char *canonical_url, const char *host,
                            holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;
	const char *base = holt_cred_get("HOLT_PALO_API_URL");
	const char *key = holt_cred_get("HOLT_PALO_API_KEY");
	if (!base || !base[0] || !key || !key[0]) return -1;

	size_t blen = strlen(base);
	while (blen > 0 && base[blen - 1u] == '/') blen--;

	char cmd[512];
	snprintf(cmd, sizeof(cmd), "<test><url>%s</url></test>", host);
	char enc_cmd[1024], enc_key[512];
	if (url_encode_component(cmd, enc_cmd, sizeof(enc_cmd)) != 0 ||
	    url_encode_component(key, enc_key, sizeof(enc_key)) != 0) {
		return -1;
	}
	char req_url[2048];
	int rn = snprintf(req_url, sizeof(req_url), "%.*s/api/?type=op&cmd=%s&key=%s",
	                  (int)blen, base, enc_cmd, enc_key);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[4096];
	if (http_get_text(req_url, "Accept: application/xml", NULL, PROBE_DEFAULT_UA,
	                  body, sizeof(body)) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Palo HTTP failure");
		return -1;
	}
	return holt_fp_palo_parse_response(body, strlen(body), out);
}

/* ---- DNSFilter / Webshrinker v3 (HOLT_WEBSHRINKER_KEY + HOLT_WEBSHRINKER_SECRET) ------------- */

int holt_fp_webshrinker_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;
	char buf[4096];
	size_t n = len < sizeof(buf) - 1u ? len : sizeof(buf) - 1u;
	memcpy(buf, body, n);
	buf[n] = '\0';

	const char *p = json_find_key_value(buf, "categories");
	if (!p || *p != '[') return -1;
	p++;
	int any_block = 0;
	char first_cat[64] = { 0 };
	char block_cat[64] = { 0 };
	size_t count = 0;
	while (*p && *p != ']') {
		while (*p && *p != '{' && *p != ']' && *p != '"') p++;
		if (*p == ']' || !*p) break;
		char cat[64] = { 0 };
		if (*p == '"') {
			p++;
			size_t k = 0;
			while (*p && *p != '"' && k + 1u < sizeof(cat)) {
				cat[k++] = *p++;
			}
			cat[k] = '\0';
			if (*p == '"') p++;
		} else if (*p == '{') {
			const char *oend = strchr(p, '}');
			if (!oend) break;
			(void)json_find_str_after(p, "label", cat, sizeof(cat));
			if (!cat[0]) (void)json_find_str_after(p, "id", cat, sizeof(cat));
			p = oend + 1;
		}
		if (!cat[0]) continue;
		if (!first_cat[0]) snprintf(first_cat, sizeof(first_cat), "%s", cat);
		if (cat_matches_cred_blocklist(cat) && !any_block) {
			any_block = 1;
			snprintf(block_cat, sizeof(block_cat), "%s", cat);
		}
		count++;
	}
	if (count == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized");
		return 0;
	}
	if (any_block) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", block_cat);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", first_cat);
	}
	return 0;
}

static int webshrinker_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !is_safe_host(host)) return -1;
	const char *key = holt_cred_get("HOLT_WEBSHRINKER_KEY");
	const char *sec = holt_cred_get("HOLT_WEBSHRINKER_SECRET");
	if (!key || !key[0] || !sec || !sec[0]) return -1;

	char target[512];
	if (canonical_url && canonical_url[0]) {
		snprintf(target, sizeof(target), "%s", canonical_url);
	} else {
		snprintf(target, sizeof(target), "https://%s/", host);
	}
	char b64url[768];
	if (base64url_encode((const uint8_t *)target, strlen(target), b64url, sizeof(b64url)) != 0) {
		return -1;
	}
	char creds[512], b64creds[768], auth_hdr[800];
	snprintf(creds, sizeof(creds), "%s:%s", key, sec);
	if (base64_encode((const uint8_t *)creds, strlen(creds), b64creds, sizeof(b64creds)) != 0) {
		return -1;
	}
	snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Basic %s", b64creds);

	char req_url[1024];
	snprintf(req_url, sizeof(req_url), "https://api.webshrinker.com/categories/v3/%s", b64url);
	char body[4096];
	if (http_get_json(req_url, auth_hdr, body, sizeof(body)) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Webshrinker HTTP failure");
		return -1;
	}
	if (holt_fp_webshrinker_parse_response(body, strlen(body), out) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Webshrinker parse failure");
		return -1;
	}
	return 0;
}

/* ---- Hapara Highlights (HOLT_HAPARA_EMAIL) ---------------------------------------------------- */

static int hapara_host_suffix_match(const char *host, const char *link) {
	const char *p = link;
	if (strncmp(p, "https://", 8) == 0) p += 8;
	else if (strncmp(p, "http://", 7) == 0) p += 7;
	if (strncmp(p, "www.", 4) == 0) p += 4;
	const char *end = strpbrk(p, "/?#:");
	size_t llen = end ? (size_t)(end - p) : strlen(p);
	if (llen == 0 || llen > 253u) return 0;
	char dom[256];
	for (size_t i = 0; i < llen; i++) dom[i] = (char)tolower((unsigned char)p[i]);
	dom[llen] = '\0';

	const char *h = host;
	if (strncmp(h, "www.", 4) == 0) h += 4;
	return host_matches_suffix(h, dom);
}

static int hapara_google_alias_match(const char *link, const char *url) {
	if (!link || !url) return 0;
	const char *ld = strstr(link, "/d/");
	const char *ud = strstr(url, "/d/");
	if (ld && ud && (strstr(link, "docs.google.com") || strstr(link, "drive.google.com"))) {
		ld += 3; ud += 3;
		if (strncmp(ld, "e/", 2) == 0) ld += 2;
		if (strncmp(ud, "e/", 2) == 0) ud += 2;
		const char *le = strpbrk(ld, "/?#");
		const char *ue = strpbrk(ud, "/?#");
		size_t ll = le ? (size_t)(le - ld) : strlen(ld);
		size_t ul = ue ? (size_t)(ue - ud) : strlen(ud);
		if (ll > 0 && ll == ul && memcmp(ld, ud, ll) == 0) return 1;
	}
	return 0;
}

static int hapara_eval_state(const char *body, size_t len, const char *canonical_url,
                             const char *host, holt_filter_result *out, int *had_session_out) {
	if (had_session_out) *had_session_out = 0;
	if (!body || len == 0 || !out) return -1;
	char *buf = malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, body, len);
	buf[len] = '\0';

	const char *sessions = json_find_key_value(buf, "CurrentSessions");
	if (!sessions || *sessions != '[') {
		free(buf);
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "No active session");
		return 0;
	}

	const char *p = sessions;
	int found_pause = 0;
	int found_restrict = 0;
	while ((p = strstr(p, "\"Type\"")) != NULL) {
		char stype[32] = { 0 };
		if (json_find_str_after(p, "Type", stype, sizeof(stype)) != 0) {
			p += 6;
			continue;
		}
		if (strcmp(stype, "lock") == 0) {
			if (had_session_out) *had_session_out = 1;
			free(buf);
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Locked Session");
			return 0;
		}
		if (strcmp(stype, "pausescreen") == 0) {
			found_pause = 1;
			if (had_session_out) *had_session_out = 1;
		} else if (strcmp(stype, "filter") == 0 || strcmp(stype, "focus") == 0) {
			found_restrict = 1;
			if (had_session_out) *had_session_out = 1;
			int host_hit = 0;
			const char *lp = json_find_key_value(p, "Links");
			if (lp && *lp == '[') {
				lp++;
				while (*lp && *lp != ']') {
					while (*lp && (isspace((unsigned char)*lp) || *lp == ',')) lp++;
					if (*lp != '"') break;
					lp++;
					char link[256];
					size_t k = 0;
					while (*lp && *lp != '"' && k + 1u < sizeof(link)) {
						if (*lp == '\\' && lp[1]) lp++;
						link[k++] = *lp++;
					}
					link[k] = '\0';
					if (*lp == '"') lp++;
					if (host && host[0] &&
					    (hapara_host_suffix_match(host, link) ||
					     (canonical_url && hapara_google_alias_match(link, canonical_url)))) {
						host_hit = 1;
						break;
					}
				}
			}
			if (strcmp(stype, "filter") == 0 && host_hit) {
				free(buf);
				out->verdict = HOLT_VERDICT_BLOCK;
				snprintf(out->category, sizeof(out->category), "Filter Session Block");
				return 0;
			}
			if (strcmp(stype, "focus") == 0 && !host_hit) {
				free(buf);
				out->verdict = HOLT_VERDICT_BLOCK;
				snprintf(out->category, sizeof(out->category), "Focus Session Block");
				return 0;
			}
		}
		p += 6;
	}

	free(buf);
	if (found_pause) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "Screen Paused");
		return 0;
	}
	out->verdict = HOLT_VERDICT_ALLOW;
	snprintf(out->category, sizeof(out->category),
	         found_restrict ? "Allowed by session" : "No active session");
	return 0;
}

int holt_fp_hapara_parse_state(const char *body, size_t len, holt_filter_result *out) {
	return hapara_eval_state(body, len, NULL, NULL, out, NULL);
}

static int gaggle_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                              const char *canonical_url, const char *host,
                              holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	const char *auth = holt_cred_get("HOLT_GAGGLE_AUTH");
	if (!auth || !auth[0]) auth = GAGGLE_GUEST_AUTH;

	char req_body[512];
	int bn = snprintf(req_body, sizeof(req_body), "{\"url\":\"%s\"}", host);
	if (bn <= 0 || (size_t)bn >= sizeof(req_body)) return -1;

	char auth_hdr[256];
	int an = snprintf(auth_hdr, sizeof(auth_hdr), "X-Gaggle-Auth-Guest: %s", auth);
	if (an <= 0 || (size_t)an >= sizeof(auth_hdr)) return -1;

	const size_t body_cap = 8192u;
	char *body = malloc(body_cap);
	if (!body) return -1;
	if (http_post_json_hdr("https://content-filter-api.gaggle.services/client/get-category",
	                       req_body, auth_hdr, "Content-Type: application/json",
	                       body, body_cap) != 0) {
		free(body);
		snprintf(out->category, sizeof(out->category), "Probe error: Gaggle HTTP failure");
		return -1;
	}
	int rc = holt_fp_gaggle_parse_reply(body, strlen(body), out);
	free(body);
	if (rc != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Gaggle parse failure");
	}
	return rc;
}



static int contentkeeper_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                    const char *canonical_url, const char *host,
                                    holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	const char *ck_server = holt_cred_get("HOLT_CONTENTKEEPER_SERVER");
	if (!ck_server || !ck_server[0]) ck_server = CK_SERVER;
	const char *ck_pub = holt_cred_get("HOLT_CONTENTKEEPER_PUBLIC_KEY");
	if (!ck_pub || !ck_pub[0]) ck_pub = CK_PUBLIC_KEY;

#if !defined(HOLT_HAVE_OPENSSL_CRYPTO)
	snprintf(out->category, sizeof(out->category), "Probe error: ContentKeeper needs OpenSSL");
	return -1;
#else
	char plaintext[512];
	int pn = snprintf(plaintext, sizeof(plaintext),
	                   "<a>probe@example.invalid</a><i>1</i><os>1</os><c>%s</c>", host);
	if (pn <= 0 || (size_t)pn >= sizeof(plaintext)) return -1;

	char payload[1024];
	if (holt_fp_ck_encrypt_container(plaintext, payload, sizeof(payload)) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: ContentKeeper encrypt failure");
		return -1;
	}

	/* The angle brackets and the base64 must stay raw. Percent-encoding either one makes the
	 * responder answer with the plain string "ContentKeeper Sync Responder" instead of the
	 * encrypted sync body. */
	char url[2048];
	int un = snprintf(url, sizeof(url), "%s/?sPol=<e>%s</e><g>%s</g>",
	                  ck_server, ck_pub, payload);
	if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

	const size_t body_cap = 8192u;
	char *body = malloc(body_cap);
	if (!body) return -1;
	int got = http_get_text_opts(url, "Accept: application/json", NULL, PROBE_DEFAULT_UA,
	                             1, CK_HTTP_TIMEOUT_MS, body, body_cap);
	if (got != 0) {
		/* One retry on transport failure before reporting probe error. */
		got = http_get_text_opts(url, "Accept: application/json", NULL, PROBE_DEFAULT_UA,
		                         1, CK_HTTP_TIMEOUT_MS, body, body_cap);
	}
	if (got != 0) {
		free(body);
		snprintf(out->category, sizeof(out->category), "Probe error: ContentKeeper HTTP failure");
		return -1;
	}

	char plain[4096];
	if (holt_fp_ck_decrypt_container(body, plain, sizeof(plain)) != 0) {
		free(body);
		snprintf(out->category, sizeof(out->category), "Probe error: ContentKeeper decrypt failure");
		return -1;
	}
	free(body);

	int rc = holt_fp_contentkeeper_parse_reply(plain, strlen(plain), out);
	if (rc != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: ContentKeeper parse failure");
	}
	return rc;
#endif
}

#else

int holt_fp_aristotle_build_auth_frame(const char *secret, const char *session_id,
                                       uint8_t *out, size_t cap, size_t *len_out) {
	(void)secret;
	(void)session_id;
	(void)out;
	(void)cap;
	(void)len_out;
	return -1;
}

int holt_fp_aristotle_check_tenant(const char *api_host, const char *secret,
                                   const char *host, holt_filter_result *out) {
	(void)api_host;
	(void)secret;
	(void)host;
	(void)out;
	return -1;
}

int holt_filter_cdp_has_vendor(const char *vendor_slug) {
	(void)vendor_slug;
	return 0;
}

int holt_fp_lightspeed_check_tenant(const char *customer_id, const char *agent_id,
                                    const char *host, holt_filter_result *out) {
	(void)customer_id;
	(void)agent_id;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Lightspeed WS needs libcurl");
	}
	return -1;
}

#endif /* HOLT_HAVE_CURL */

/* ---- IMTLazarus offline category provider (zero-key, cached in memory) ------------------------ */

/* The IMTLazarus extension ships its forced block caches as plain JS arrays in
 * bl/categories.js. Each array is a list of domains the extension blocks, and the
 * extension matches a hostname by walking the parent-domain suffixes of the host
 * (its get_domain_subniveles helper), so a hit on "example.com" also blocks
 * "www.example.com".
 *
 * The list carries no adult categories. It covers gambling, dating, drugs, violence,
 * weapons, social networks, games, shopping, entertainment, fashion and education. */

#define IMT_CAT_COUNT 11

typedef struct {
	const char *array_name; /* The JS array name in categories.js */
	const char *label;      /* The category name holt reports */
} imt_cat_def;

static const imt_cat_def g_imt_cats[IMT_CAT_COUNT] = {
	{ "local_forced_caches_block_gambling_list", "Gambling" },
	{ "local_forced_caches_block_dating_list", "Dating" },
	{ "local_forced_caches_block_drugs_list", "Drugs" },
	{ "local_forced_caches_block_violence_list", "Violence" },
	{ "local_forced_caches_block_weapon_list", "Weapons" },
	{ "local_forced_caches_block_socialnet_list", "Social Media" },
	{ "local_forced_caches_block_games_list", "Gaming" },
	{ "local_forced_caches_block_shopping_list", "Shopping" },
	{ "local_forced_caches_block_entertainment_list", "Entertainment" },
	{ "local_forced_caches_block_fashionbeauty_list", "Fashion" },
	{ "local_forced_caches_education_list", "Education" },
};

/* An open-addressed hash set of domains, one per category. The whole list is about
 * 501k domains across 11 arrays, so a linear scan per lookup is not usable. */
typedef struct {
	char **slots;   /* Domain strings, NULL when empty */
	size_t cap;     /* Always a power of two */
	size_t count;
} imt_set;

static uint64_t imt_hash(const char *s) {
	uint64_t h = 1469598103934665603ull; /* FNV-1a */
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		h ^= (uint64_t)*p;
		h *= 1099511628211ull;
	}
	return h;
}

static int imt_set_init(imt_set *set, size_t cap) {
	set->slots = calloc(cap, sizeof(char *));
	if (!set->slots) return -1;
	set->cap = cap;
	set->count = 0;
	return 0;
}

static int imt_set_grow(imt_set *set) {
	size_t new_cap = set->cap * 2u;
	char **ns = calloc(new_cap, sizeof(char *));
	if (!ns) return -1;
	for (size_t i = 0; i < set->cap; i++) {
		if (!set->slots[i]) continue;
		size_t j = (size_t)(imt_hash(set->slots[i]) & (new_cap - 1u));
		while (ns[j]) j = (j + 1u) & (new_cap - 1u);
		ns[j] = set->slots[i];
	}
	free(set->slots);
	set->slots = ns;
	set->cap = new_cap;
	return 0;
}

/* A domain is usable when it is a plain host name: letters, digits, dots and dashes
 * only, with a label at each dot boundary. The list carries 295 malformed entries
 * (27 of them "??"-prefixed, 47 single-"?"-prefixed, 141 with underscores such as
 * "_aaplcache3._tcp.3ctech.local", leading/trailing dots, and a base64 blob) and
 * they must not reach the set, or "adioemu.com" would match "??adioemu.com". */
static int imt_valid_domain(const char *d, size_t len) {
	if (len == 0 || len > 253) return 0;
	if (d[0] == '.' || d[len - 1u] == '.') return 0;
	size_t label_len = 0;
	for (size_t i = 0; i < len; i++) {
		char c = d[i];
		if (c == '.') {
			if (label_len == 0) return 0;
			label_len = 0;
			continue;
		}
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '-')) {
			return 0;
		}
		label_len++;
	}
	return label_len > 0;
}

static int imt_set_add(imt_set *set, const char *domain, size_t len) {
	if (!imt_valid_domain(domain, len)) return 0;
	if ((set->count + 1u) * 10u >= set->cap * 7u) {
		if (imt_set_grow(set) != 0) return -1;
	}
	char *copy = malloc(len + 1u);
	if (!copy) return -1;
	memcpy(copy, domain, len);
	copy[len] = '\0';
	size_t i = (size_t)(imt_hash(copy) & (set->cap - 1u));
	while (set->slots[i]) {
		if (strcmp(set->slots[i], copy) == 0) {
			free(copy);
			return 0;
		}
		i = (i + 1u) & (set->cap - 1u);
	}
	set->slots[i] = copy;
	set->count++;
	return 1;
}

static int imt_set_has(const imt_set *set, const char *domain) {
	if (!set->slots || set->count == 0) return 0;
	size_t i = (size_t)(imt_hash(domain) & (set->cap - 1u));
	size_t probes = 0;
	while (set->slots[i]) {
		if (strcmp(set->slots[i], domain) == 0) return 1;
		i = (i + 1u) & (set->cap - 1u);
		if (++probes > set->cap) return 0;
	}
	return 0;
}

static pthread_once_t g_imt_once = PTHREAD_ONCE_INIT;
static imt_set g_imt_sets[IMT_CAT_COUNT];
static int g_imt_loaded = 0;

/* Reads the whole categories.js file and hands each array body to the parser. */
static int imt_load_file(const char *path) {
	FILE *fp = fopen(path, "rb");
	if (!fp) return -1;
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -1;
	}
	long size = ftell(fp);
	if (size <= 0 || size > 64L * 1024L * 1024L) {
		fclose(fp);
		return -1;
	}
	rewind(fp);
	char *buf = malloc((size_t)size + 1u);
	if (!buf) {
		fclose(fp);
		return -1;
	}
	size_t got = fread(buf, 1u, (size_t)size, fp);
	fclose(fp);
	buf[got] = '\0';

	for (int c = 0; c < IMT_CAT_COUNT; c++) {
		size_t name_len = strlen(g_imt_cats[c].array_name);
		const char *p = buf;
		int found = 0;
		while ((p = strstr(p, g_imt_cats[c].array_name)) != NULL) {
			p += name_len;
			if (*p != '=') continue;
			p++;
			if (*p != '[') continue;
			const char *start = p + 1;
			const char *end = start;
			int depth = 1;
			while (*end && depth > 0) {
				if (*end == '"') {
					/* Skip a quoted entry so a bracket inside one cannot throw the
					 * bracket count off. The list holds no escapes. */
					end++;
					while (*end && *end != '"') {
						if (*end == '\\' && end[1]) end++;
						end++;
					}
					if (*end == '"') end++;
					continue;
				}
				if (*end == '[') depth++;
				else if (*end == ']') depth--;
				if (depth == 0) break;
				end++;
			}
			if (depth != 0) break;

			/* Walk the quoted entries of this array body. */
			const char *q = start;
			while ((q = strchr(q, '"')) != NULL) {
				q++;
				const char *e = strchr(q, '"');
				if (!e) break;
				imt_set_add(&g_imt_sets[c], q, (size_t)(e - q));
				q = e + 1;
				if (q >= end) break;
			}
			found = 1;
			break;
		}
		if (!found) {
			free(buf);
			return -1;
		}
	}
	free(buf);
	return 0;
}

static void imt_init_once(void) {
	for (int c = 0; c < IMT_CAT_COUNT; c++) {
		/* The largest array holds about 230k domains, so start it at a power of two
		 * above 230k and let the set grow from there. */
		if (imt_set_init(&g_imt_sets[c], 1024u) != 0) return;
	}

	char path[1024];
	const char *env = holt_cred_get("HOLT_IMT_LIST_PATH");
	if (env && env[0]) {
		int n = snprintf(path, sizeof(path), "%s", env);
		if (n > 0 && (size_t)n < sizeof(path) && imt_load_file(path) == 0) {
			g_imt_loaded = 1;
			return;
		}
	}
	if (imt_load_file("/opt/holt/extensions/imtlazarus/bl/categories.js") == 0) {
		g_imt_loaded = 1;
		return;
	}
	if (imt_load_file("/home/dev/.local/share/holt/extensions-staging/imtlazarus/bl/categories.js") == 0) {
		g_imt_loaded = 1;
		return;
	}
}

/* Returns 1 when blocked (cat_out holds the category), 0 when allowed, -1 when the
 * list is unavailable. */
int holt_imtlazarus_lookup(const char *host, char *cat_out, size_t cat_cap) {
	if (!host || !host[0]) return -1;
	pthread_once(&g_imt_once, imt_init_once);
	if (!g_imt_loaded) return -1;

	char norm[256];
	size_t hlen = strlen(host);
	if (hlen >= sizeof(norm)) hlen = sizeof(norm) - 1u;
	size_t o = 0;
	for (size_t i = 0; i < hlen; i++) {
		char c = (char)tolower((unsigned char)host[i]);
		if (c == ':' || c == '/' || c == '?' || c == '#') break;
		norm[o++] = c;
	}
	while (o > 0 && norm[o - 1u] == '.') o--;
	norm[o] = '\0';
	if (o == 0) return 0;

	/* The extension walks the parent domains of the host, so a host matches when any
	 * suffix of it is on a list. "www.example.com" walks to "example.com" and "com". */
	for (size_t start = 0; start < o; start++) {
		if (start > 0 && norm[start - 1u] != '.') continue;
		for (int c = 0; c < IMT_CAT_COUNT; c++) {
			if (!imt_set_has(&g_imt_sets[c], norm + start)) continue;
			if (cat_out && cat_cap) {
				snprintf(cat_out, cat_cap, "%s", g_imt_cats[c].label);
			}
			return 1;
		}
	}
	return 0;
}

/* ---- Smoothwall offline mini-blocklist provider (zero-key, cached in memory) ------------------ */

typedef struct sw_entry {
	char *rev_key; /* Reversed domain key ending with '.' (matches Smoothwall asset format) */
	char *cat_ids; /* Raw comma-separated category IDs (e.g. "11,39") */
} sw_entry;

typedef struct sw_cat {
	char id[16];
	char name[64];
} sw_cat;

typedef struct sw_bucket {
	sw_entry *items;
	size_t count;
	size_t cap;
} sw_bucket;

#define SW_BUCKET_COM   0
#define SW_BUCKET_NET   1
#define SW_BUCKET_ORG   2
#define SW_BUCKET_UK    3
#define SW_BUCKET_OTHER 4
#define SW_BUCKET_COUNT 5

static pthread_once_t g_sw_once = PTHREAD_ONCE_INIT;
static sw_bucket g_sw_buckets[SW_BUCKET_COUNT];
static sw_cat g_sw_cats[64];
static size_t g_sw_cat_count = 0;
static size_t g_sw_total_entries = 0;
static int g_sw_loaded = 0;

static int sw_cmp_entry(const void *a, const void *b) {
	const sw_entry *ea = (const sw_entry *)a;
	const sw_entry *eb = (const sw_entry *)b;
	return strcmp(ea->rev_key, eb->rev_key);
}

static char *sw_read_file(const char *path, size_t *len_out) {
	FILE *fp = fopen(path, "rb");
	if (!fp) return NULL;
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return NULL;
	}
	long sz = ftell(fp);
	if (sz <= 0 || sz > 16L * 1024L * 1024L) {
		fclose(fp);
		return NULL;
	}
	if (fseek(fp, 0, SEEK_SET) != 0) {
		fclose(fp);
		return NULL;
	}
	char *buf = malloc((size_t)sz + 1u);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	size_t got = fread(buf, 1u, (size_t)sz, fp);
	fclose(fp);
	if (got != (size_t)sz) {
		free(buf);
		return NULL;
	}
	buf[got] = '\0';
	if (len_out) *len_out = got;
	return buf;
}

/* Smoothwall asset files are double-encoded JSON strings (e.g. "[\"foo.|39\"]"). */
static char *sw_unescape_json_string(const char *raw, size_t raw_len) {
	size_t start = 0;
	while (start < raw_len && isspace((unsigned char)raw[start])) start++;
	if (start >= raw_len) return NULL;
	if (raw[start] != '"') {
		char *copy = malloc(raw_len + 1u);
		if (!copy) return NULL;
		memcpy(copy, raw, raw_len + 1u);
		return copy;
	}
	char *out = malloc(raw_len + 1u);
	if (!out) return NULL;
	size_t i = start + 1u;
	size_t o = 0;
	while (i < raw_len) {
		char c = raw[i++];
		if (c == '"') break;
		if (c == '\\' && i < raw_len) {
			char n = raw[i++];
			switch (n) {
				case '"':  out[o++] = '"';  break;
				case '\\': out[o++] = '\\'; break;
				case '/':  out[o++] = '/';  break;
				case 'n':  out[o++] = '\n'; break;
				case 'r':  out[o++] = '\r'; break;
				case 't':  out[o++] = '\t'; break;
				default:   out[o++] = n;    break;
			}
		} else {
			out[o++] = c;
		}
	}
	out[o] = '\0';
	return out;
}

static void sw_parse_categories(const char *json) {
	if (!json) return;
	const char *p = json;
	while ((p = strstr(p, "\"id\"")) != NULL && g_sw_cat_count < 64) {
		p += 4;
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p != ':') continue;
		p++;
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p != '"') continue;
		p++;
		const char *id_end = strchr(p, '"');
		if (!id_end) break;
		size_t id_len = (size_t)(id_end - p);
		if (id_len == 0 || id_len >= sizeof(g_sw_cats[0].id)) {
			p = id_end + 1;
			continue;
		}
		char id_buf[16];
		memcpy(id_buf, p, id_len);
		id_buf[id_len] = '\0';
		p = id_end + 1;

		const char *nm = strstr(p, "\"name\"");
		if (!nm) break;
		nm += 6;
		while (*nm && isspace((unsigned char)*nm)) nm++;
		if (*nm != ':') continue;
		nm++;
		while (*nm && isspace((unsigned char)*nm)) nm++;
		if (*nm != '"') continue;
		nm++;
		const char *nm_end = strchr(nm, '"');
		if (!nm_end) break;
		const char *ts = nm;
		const char *te = nm_end;
		while (ts < te && isspace((unsigned char)*ts)) ts++;
		while (te > ts && isspace((unsigned char)te[-1])) te--;
		size_t nm_len = (size_t)(te - ts);
		if (nm_len >= sizeof(g_sw_cats[0].name)) nm_len = sizeof(g_sw_cats[0].name) - 1u;

		sw_cat *c = &g_sw_cats[g_sw_cat_count++];
		memcpy(c->id, id_buf, id_len + 1u);
		memcpy(c->name, ts, nm_len);
		c->name[nm_len] = '\0';
		p = nm_end + 1;
	}
}

static int sw_bucket_push(sw_bucket *b, const char *rev, size_t rev_len,
                          const char *cats, size_t cats_len) {
	if (b->count == b->cap) {
		size_t new_cap = b->cap ? b->cap * 2u : 512u;
		sw_entry *ni = realloc(b->items, new_cap * sizeof(*ni));
		if (!ni) return -1;
		b->items = ni;
		b->cap = new_cap;
	}
	char *rk = malloc(rev_len + 1u);
	char *ck = malloc(cats_len + 1u);
	if (!rk || !ck) {
		free(rk);
		free(ck);
		return -1;
	}
	memcpy(rk, rev, rev_len);
	rk[rev_len] = '\0';
	memcpy(ck, cats, cats_len);
	ck[cats_len] = '\0';
	b->items[b->count].rev_key = rk;
	b->items[b->count].cat_ids = ck;
	b->count++;
	return 0;
}

static void sw_parse_domain_array(sw_bucket *b, const char *json) {
	if (!json) return;
	const char *p = json;
	while ((p = strchr(p, '"')) != NULL) {
		p++;
		const char *end = strchr(p, '"');
		if (!end) break;
		size_t len = (size_t)(end - p);
		const char *bar = memchr(p, '|', len);
		if (bar && bar > p && bar + 1 < end) {
			size_t rev_len = (size_t)(bar - p);
			size_t cats_len = (size_t)(end - (bar + 1));
			if (sw_bucket_push(b, p, rev_len, bar + 1, cats_len) == 0) {
				g_sw_total_entries++;
			}
		}
		p = end + 1;
	}
	if (b->count > 1) {
		qsort(b->items, b->count, sizeof(*b->items), sw_cmp_entry);
	}
}

static int sw_try_load_dir(const char *dir) {
	if (!dir || !dir[0]) return -1;
	char path[512];
	int n = snprintf(path, sizeof(path), "%s/domainsurlscom.json", dir);
	if (n <= 0 || (size_t)n >= sizeof(path)) return -1;
	FILE *probe = fopen(path, "rb");
	if (!probe) return -1;
	fclose(probe);

	size_t rlen = 0;
	char *raw = NULL;
	char *inner = NULL;

	snprintf(path, sizeof(path), "%s/categorydata.json", dir);
	raw = sw_read_file(path, &rlen);
	if (raw) {
		inner = sw_unescape_json_string(raw, rlen);
		free(raw);
		if (inner) {
			sw_parse_categories(inner);
			free(inner);
		}
	}

	static const struct {
		int idx;
		const char *file;
	} files[SW_BUCKET_COUNT] = {
		{ SW_BUCKET_COM,   "domainsurlscom.json" },
		{ SW_BUCKET_NET,   "domainsurlsnet.json" },
		{ SW_BUCKET_ORG,   "domainsurlsorg.json" },
		{ SW_BUCKET_UK,    "domainsurlsuk.json" },
		{ SW_BUCKET_OTHER, "domainsurlsother.json" },
	};
	for (size_t i = 0; i < SW_BUCKET_COUNT; i++) {
		snprintf(path, sizeof(path), "%s/%s", dir, files[i].file);
		raw = sw_read_file(path, &rlen);
		if (!raw) continue;
		inner = sw_unescape_json_string(raw, rlen);
		free(raw);
		if (!inner) continue;
		sw_parse_domain_array(&g_sw_buckets[files[i].idx], inner);
		free(inner);
	}
	return g_sw_total_entries > 0 ? 0 : -1;
}

static void sw_init_once(void) {
	const char *env_dir = holt_cred_get("HOLT_EXTENSIONS_DIR");
	char env_sw[512];
	if (env_dir && env_dir[0]) {
		int n = snprintf(env_sw, sizeof(env_sw), "%s/smoothwall/mini-blocklist-data/assets", env_dir);
		if (n > 0 && (size_t)n < sizeof(env_sw) && sw_try_load_dir(env_sw) == 0) {
			g_sw_loaded = 1;
			return;
		}
	}
	if (sw_try_load_dir("/opt/holt/extensions/smoothwall/mini-blocklist-data/assets") == 0) {
		g_sw_loaded = 1;
		return;
	}
	if (sw_try_load_dir("/home/dev/.local/share/holt/extensions/smoothwall/mini-blocklist-data/assets") == 0) {
		g_sw_loaded = 1;
		return;
	}
}

static const char *sw_cat_name(const char *id) {
	for (size_t i = 0; i < g_sw_cat_count; i++) {
		if (strcmp(g_sw_cats[i].id, id) == 0) return g_sw_cats[i].name;
	}
	return NULL;
}

static void sw_format_cats(const char *cat_ids, char *out, size_t cap) {
	if (!out || cap == 0) return;
	out[0] = '\0';
	size_t pos = 0;
	const char *p = cat_ids;
	while (*p && pos + 2u < cap) {
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);
		if (len > 0 && len < 16u) {
			char id[16];
			memcpy(id, p, len);
			id[len] = '\0';
			const char *nm = sw_cat_name(id);
			int n = snprintf(out + pos, cap - pos, "%s%s", pos ? ", " : "", nm ? nm : id);
			if (n > 0 && (size_t)n < cap - pos) {
				pos += (size_t)n;
			}
		}
		if (!comma) break;
		p = comma + 1;
	}
	if (out[0] == '\0') {
		snprintf(out, cap, "Blocked");
	}
}

static int sw_lookup_bucket(int bucket_idx, const char *domain, char *cat_out, size_t cat_cap) {
	const sw_bucket *b = &g_sw_buckets[bucket_idx];
	if (b->count == 0) return 0;
	size_t dlen = strlen(domain);
	if (dlen == 0 || dlen > 250u) return 0;
	char rev[256];
	for (size_t i = 0; i < dlen; i++) {
		rev[i] = (char)tolower((unsigned char)domain[dlen - 1u - i]);
	}
	rev[dlen] = '.';
	rev[dlen + 1u] = '\0';

	sw_entry key = { .rev_key = rev, .cat_ids = NULL };
	sw_entry *hit = bsearch(&key, b->items, b->count, sizeof(*b->items), sw_cmp_entry);
	if (!hit) return 0;
	sw_format_cats(hit->cat_ids, cat_out, cat_cap);
	return 1;
}

static int sw_ends_with_ci(const char *s, size_t slen, const char *suf) {
	size_t suflen = strlen(suf);
	if (slen <= suflen) return 0;
	const char *p = s + (slen - suflen);
	for (size_t i = 0; i < suflen; i++) {
		if (tolower((unsigned char)p[i]) != tolower((unsigned char)suf[i])) return 0;
	}
	return 1;
}

int holt_smoothwall_lookup(const char *host, char *cat_out, size_t cat_cap) {
	if (!host || !host[0]) return -1;
	pthread_once(&g_sw_once, sw_init_once);
	if (!g_sw_loaded) return -1;

	char norm[256];
	size_t hlen = strlen(host);
	if (hlen >= sizeof(norm)) hlen = sizeof(norm) - 1u;
	size_t o = 0;
	for (size_t i = 0; i < hlen; i++) {
		char c = (char)tolower((unsigned char)host[i]);
		if (c == ':' || c == '/' || c == '?' || c == '#') break;
		norm[o++] = c;
	}
	while (o > 0 && norm[o - 1u] == '.') o--;
	norm[o] = '\0';
	if (o == 0) return 0;

	const char *cand = norm;
	if (strncmp(cand, "www.", 4) == 0 && cand[4] != '\0') cand += 4;

	for (;;) {
		size_t clen = strlen(cand);
		if (sw_ends_with_ci(cand, clen, ".com")) {
			char base[256];
			size_t bl = clen - 4u;
			memcpy(base, cand, bl);
			base[bl] = '\0';
			if (sw_lookup_bucket(SW_BUCKET_COM, base, cat_out, cat_cap)) return 1;
		} else if (sw_ends_with_ci(cand, clen, ".net")) {
			char base[256];
			size_t bl = clen - 4u;
			memcpy(base, cand, bl);
			base[bl] = '\0';
			if (sw_lookup_bucket(SW_BUCKET_NET, base, cat_out, cat_cap)) return 1;
		} else if (sw_ends_with_ci(cand, clen, ".org")) {
			char base[256];
			size_t bl = clen - 4u;
			memcpy(base, cand, bl);
			base[bl] = '\0';
			if (sw_lookup_bucket(SW_BUCKET_ORG, base, cat_out, cat_cap)) return 1;
		} else if (sw_ends_with_ci(cand, clen, ".co.uk")) {
			char base[256];
			size_t bl = clen - 6u;
			memcpy(base, cand, bl);
			base[bl] = '\0';
			if (sw_lookup_bucket(SW_BUCKET_UK, base, cat_out, cat_cap)) return 1;
		} else if (sw_ends_with_ci(cand, clen, ".uk")) {
			char base[256];
			size_t bl = clen - 3u;
			memcpy(base, cand, bl);
			base[bl] = '\0';
			if (sw_lookup_bucket(SW_BUCKET_UK, base, cat_out, cat_cap)) return 1;
		} else {
			if (sw_lookup_bucket(SW_BUCKET_OTHER, cand, cat_out, cat_cap)) return 1;
		}

		const char *dot = strchr(cand, '.');
		if (!dot || !strchr(dot + 1, '.')) break;
		cand = dot + 1;
	}
	return 0;
}

static int smoothwall_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out) return -1;
	char cat[128] = { 0 };
	int hit = holt_smoothwall_lookup(host, cat, sizeof(cat));
	if (hit < 0) return -1;
	snprintf(out->source, sizeof(out->source), "smoothwall-mini");
	if (hit == 1) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", cat);
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Allowed");
	}
	return 0;
}


/* ---- ContentKeeper (sync responder) ---------------------------------------------------------- */


int holt_filter_install_live_probes(holt_filter_engine *eng) {
	if (!eng) return -1;
	int registered = 0;

	/* Cisco Umbrella / OpenDNS FamilyShield DoH probe with UDP 208.67.222.123:53 fallback. */
	if (holt_fp_cisco_familyshield_register(eng) == 0) {
		registered++;
	}

	static const char *const adguard_block_ips[] = {
		"94.140.14.35",
		"94.140.14.33",
		"94.140.15.15",
		"94.140.15.16",
	};
	static const char *const ultradns_block_ips[] = {
		"156.154.112.17",
		"156.154.113.17",
		"156.154.112.16",
		"156.154.113.16",
	};
	static const char *const cira_block_ips[] = {
		"75.2.78.201",
		"99.83.232.37",
		"75.2.110.227",
		"99.83.178.7",
		"75.2.78.236",
		"99.83.179.4",
	};
	static const char *const yandex_block_ips[] = {
		"93.158.134.250",
		"213.180.193.250",
	};
	static const char *const dns4eu_block_ips[] = {
		"51.15.69.11",
	};
	static const char *const swisscom_block_ips[] = {
		"195.186.4.210",
	};
	static const char *const ultradns_threat_block_ips[] = {
		"156.154.112.16",
		"156.154.113.16",
	};
	static const struct {
		const char *slug;
		const char *ip;
		int block_nx;
		const char *const *block_ips;
		size_t block_ip_count;
		const char *label;
		const char *block_canary;
	} extra_dns[] = {
		{ "cloudflare",          "1.1.1.3",         0, NULL,                      0, "cloudflare-dns",          "porn.com" },
		{ "cleanbrowsing",       "185.228.168.168", 1, NULL,                      0, "cleanbrowsing-dns",       "porn.com" },
		{ "adguard",             "94.140.14.15",    0, adguard_block_ips,         4, "adguard-dns",             "porn.com" },
		/* Quad9 (9.9.9.9) is a malware/phishing-only resolver (allows adult domains like porn.com,
		 * blocks malware domains like malware.wicar.org). Use a malware canary so it stays verified
		 * honestly as a security-only filter rather than failing adult-filter calibration. */
		{ "quad9",               "9.9.9.9",         1, NULL,                      0, "quad9-dns",               "malware.wicar.org" },
		{ "controld",            "76.76.2.4",       0, NULL,                      0, "controld-dns",            "porn.com" },
		{ "ultradns",            "156.154.70.3",    0, ultradns_block_ips,        4, "ultradns-dns",            "porn.com" },
		{ "cira",                "149.112.121.30",  0, cira_block_ips,            6, "cira-dns",                "porn.com" },
		{ "yandex",              "77.88.8.7",       0, yandex_block_ips,          2, "yandex-dns",              "porn.com" },
		{ "safesurfer",          "104.197.28.121",  1, NULL,                      0, "safesurfer-dns",          "porn.com" },
		{ "dnsforfamily",        "94.130.180.225",  0, NULL,                      0, "dnsforfamily-dns",        "porn.com" },
		{ "dns4eu",              "86.54.11.12",     0, dns4eu_block_ips,          1, "dns4eu-dns",              "porn.com" },
		{ "dns4eu-protective",   "86.54.11.1",      0, dns4eu_block_ips,          1, "dns4eu-protective-dns",   "malware.wicar.org" },
		{ "swisscom",            "195.186.1.162",   0, swisscom_block_ips,        1, "swisscom-dns",            "casino.com" },
		{ "ultradns-threat",     "156.154.70.2",    0, ultradns_threat_block_ips, 2, "ultradns-threat-dns",     "holyunb.locker" },
		{ "cleanbrowsing-adult", "185.228.168.10",  1, NULL,                      0, "cleanbrowsing-adult-dns", "porn.com" },
		{ "cloudflare-security", "1.1.1.2",         0, NULL,                      0, "cloudflare-security-dns", "malware.wicar.org" },
	};
	for (size_t i = 0; i < sizeof(extra_dns) / sizeof(extra_dns[0]); i++) {
		holt_dns_probe_cfg cfg = {
			.resolver_port = 53,
			.timeout_ms = 1500,
			.block_on_nxdomain = extra_dns[i].block_nx,
			.block_ips = extra_dns[i].block_ips,
			.block_ip_count = extra_dns[i].block_ip_count,
			.label = extra_dns[i].label,
			.transport = NULL,
			.transport_ud = NULL,
		};
		snprintf(cfg.resolver_ip, sizeof(cfg.resolver_ip), "%s", extra_dns[i].ip);
		if (holt_fp_dns_register_verified_probe(eng, extra_dns[i].slug, &cfg,
		                                        extra_dns[i].block_canary, "example.com") == 0) {
			registered++;
		}
	}

#ifdef HOLT_HAVE_CURL
	ensure_curl_ready();

	holt_filter_provider_ops blocksi_ops = {
		.name = "blocksi-api",
		.check = blocksi_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "blocksi", &blocksi_ops, NULL) == 0) registered++;
	if (holt_filter_register_provider(eng, "blocksiai", &blocksi_ops, NULL) == 0) registered++;

	holt_filter_provider_ops fortiguard_ops = {
		.name = "fortiguard-api",
		.check = fortiguard_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "fortiguard", &fortiguard_ops, NULL) == 0) registered++;

	holt_filter_provider_ops linewize_ops = {
		.name = "linewize-api",
		.check = linewize_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "linewize", &linewize_ops, NULL) == 0) registered++;

	holt_filter_provider_ops lightspeed_ops = {
		.name = "lightspeed-ws",
		.check = lightspeed_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "lightspeed", &lightspeed_ops, NULL) == 0) registered++;

	holt_filter_provider_ops securly_ops = {
		.name = "securly-broker",
		.check = securly_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "securly", &securly_ops, NULL) == 0) registered++;

	holt_filter_provider_ops aristotle_ops = {
		.name = "aristotle-ws",
		.check = aristotle_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "aristotlek12", &aristotle_ops, NULL) == 0) {
		registered++;
	}

	if (holt_fp_deledao_register(eng) == 0) {
		registered++;
	}

	holt_filter_provider_ops senso_ops = {
		.name = "senso-api",
		.check = senso_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "senso", &senso_ops, NULL) == 0) {
		registered++;
	}

	holt_filter_provider_ops goguardian_ops = {
		.name = "goguardian-sf",
		.check = goguardian_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "goguardian", &goguardian_ops, NULL) == 0) {
		registered++;
	}

	holt_filter_provider_ops sophos_ops = {
		.name = "sophos-sxl4",
		.check = sophos_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "sophos", &sophos_ops, NULL) == 0) {
		registered++;
	}

	holt_filter_provider_ops symantec_ops = {
		.name = "norton-safeweb",
		.check = symantec_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "symantec", &symantec_ops, NULL) == 0) {
		registered++;
	}

	holt_filter_provider_ops iboss_ops = {
		.name = "iboss-api",
		.check = iboss_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "iboss", &iboss_ops, NULL) == 0) {
		registered++;
	}

	holt_filter_provider_ops lanschool_ops = {
		.name = "lanschool-netsweeper",
		.auth = "none",
		.check = lanschool_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "lanschool", &lanschool_ops, NULL) == 0) {
		registered++;
	}

	/* Credentialed probes: registered only when their env vars are set so /vendors stays honest. */
	if (holt_fp_hapara_register(eng) == 0) {
		registered++;
	}

	const char *palo_url = holt_cred_get("HOLT_PALO_API_URL");
	const char *palo_key = holt_cred_get("HOLT_PALO_API_KEY");
	if (palo_url && palo_url[0] && palo_key && palo_key[0]) {
		holt_filter_provider_ops palo_ops = {
			.name = "palo-xml-api",
			.auth = "env",
			.check = palo_probe_check,
			.destroy = NULL,
		};
		if (holt_filter_register_provider(eng, "palo", &palo_ops, NULL) == 0) {
			registered++;
		}
	}

	const char *zs_tenant = holt_cred_get("HOLT_ZSCALER_TENANT");
	const char *zs_cid = holt_cred_get("HOLT_ZSCALER_CLIENT_ID");
	const char *zs_sec = holt_cred_get("HOLT_ZSCALER_CLIENT_SECRET");
	if (zs_tenant && zs_tenant[0] && zs_cid && zs_cid[0] && zs_sec && zs_sec[0]) {
		if (holt_fp_zscaler_register(eng) == 0) {
			registered++;
		}
	}

	if (holt_fp_classlink_register(eng) == 0) {
		registered++;
	}

	if (holt_fp_dyknow_register(eng) == 0) {
		registered++;
	}

	if (holt_fp_impero_register(eng) == 0) {
		registered++;
	}

	if (holt_fp_mobileguardian_register(eng) == 0) {
		registered++;
	}

	if (holt_fp_netsupport_register(eng) == 0) {
		registered++;
	}

	if (holt_fp_prisma_register(eng) == 0) {
		registered++;
	}

	const char *ws_key = holt_cred_get("HOLT_WEBSHRINKER_KEY");
	const char *ws_sec = holt_cred_get("HOLT_WEBSHRINKER_SECRET");
	if (ws_key && ws_key[0] && ws_sec && ws_sec[0]) {
		holt_filter_provider_ops ws_ops = {
			.name = "webshrinker-v3",
			.auth = "env",
			.check = webshrinker_probe_check,
			.destroy = NULL,
		};
		if (holt_filter_register_provider(eng, "dnsfilter", &ws_ops, NULL) == 0) {
			registered++;
		}
	}

	if (holt_fp_loilo_register(eng) == 0) {
		registered++;
	}

	const char *cdp_url = holt_cred_get("HOLT_CDP_URL");
	if (cdp_url && cdp_url[0]) {
		holt_filter_provider_ops cdp_ops = {
			.name = "chrome-cdp",
			.check = chrome_cdp_probe_check,
			.destroy = NULL,
		};
		if (holt_filter_register_provider(eng, "*", &cdp_ops, NULL) == 0) {
			registered++;
		}
	}
#endif

	holt_filter_provider_ops smoothwall_ops = {
		.name = "smoothwall-mini",
		.auth = "none",
		.check = smoothwall_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "smoothwall", &smoothwall_ops, NULL) == 0) {
		registered++;
	}

	/* The IMTLazarus offline list ships with the extension bundle, so this probe needs
	 * no tenant credential. It only works when the bundle is on disk. */
	if (holt_fp_imtlazarus_register(eng) == 0) {
		registered++;
	}

	/* Barracuda Central answers a public reputation lookup with no credential. */
	if (holt_fp_barracuda_register(eng) == 0) {
		registered++;
	}

	/* InterCLASS url_check/v3 answers with no credential. */
	if (holt_fp_interclass_register(eng) == 0) {
		registered++;
	}

	/* DrewcoTech Horizon hrzn.php answers with no credential. */
	if (holt_fp_drewcotech_register(eng) == 0) {
		registered++;
	}

	/* Bitdefender TrafficLight /url/status answers with no credential. */
	if (holt_fp_bitdefender_register(eng) == 0) {
		registered++;
	}

	/* BlockP /lookup answers with the vendor-shipped bearer token. */
	if (holt_fp_blockp_register(eng) == 0) {
		registered++;
	}

	/* Vionika /services/examine/domain answers with the vendor-shipped key. */
	if (holt_fp_vionika_register(eng) == 0) {
		registered++;
	}

	/* Kiddoware Safe Browser answers with the vendor-shipped firebaseId and key. */
	if (holt_fp_kiddoware_register(eng) == 0) {
		registered++;
	}

	/* Avast URLite v3 security classifier answers with no credential. */
	if (holt_fp_avast_register(eng) == 0) {
		registered++;
	}

	/* Emsisoft Alomar security classifier answers with salted MD5 hash, no credential. */
	if (holt_fp_emsisoft_register(eng) == 0) {
		registered++;
	}

	/* Microsoft Defender SmartScreen Navigate/1 with PatentHash signer. */
	if (holt_fp_smartscreen_register(eng) == 0) {
		registered++;
	}

	/* WOT (Web of Trust) anonymous registerClient + score.mywot.com/scores. */
	if (holt_fp_wot_register(eng) == 0) {
		registered++;
	}

	/* Cisco Talos Intelligence AUP category classifier, no credential. */
	if (holt_fp_talos_register(eng) == 0) {
		registered++;
	}

	/* Trend Micro Site Safety Center two-step session-cookie form POST. */
	if (holt_fp_trendmicro_register(eng) == 0) {
		registered++;
	}

	/* Netcraft Extension v4 risk-rating lookup, no credential. */
	if (holt_fp_netcraft_register(eng) == 0) {
		registered++;
	}

	/* Malwarebytes Browser Guard Webb classification API with extension-shipped HS256 JWT. */
	if (holt_fp_malwarebytes_register(eng) == 0) {
		registered++;
	}

	/* PhishDestroy free unauthenticated domain threat check API. */
	if (holt_fp_phishdestroy_register(eng) == 0) {
		registered++;
	}

	/* Sucuri SiteCheck v3 unauthenticated security scan API. */
	if (holt_fp_sucuri_register(eng) == 0) {
		registered++;
	}

	/* SURBL Multi DNSBL lookup via DoH JSON with bitmask classification. */
	if (holt_fp_surbl_register(eng) == 0) {
		registered++;
	}

	/* PhishStats exact-host phishing lookup API. */
	if (holt_fp_phishstats_register(eng) == 0) {
		registered++;
	}

	/* Sinking Yachts phishing domain API. */
	if (holt_fp_sinkingyachts_register(eng) == 0) {
		registered++;
	}

	/* Walshy bad domain API. */
	if (holt_fp_walshy_register(eng) == 0) {
		registered++;
	}

	/* Google Safe Browsing site status API. */
	if (holt_fp_googlesb_register(eng) == 0) {
		registered++;
	}

	/* URLVoid cached 36-engine blacklist aggregation lookup. */
	if (holt_fp_urlvoid_register(eng) == 0) {
		registered++;
	}

	/* ScamAdviser trust score rating lookup. */
	if (holt_fp_scamadviser_register(eng) == 0) {
		registered++;
	}

	/* Phase A archive-backed probes (Securly Non-CIPA/IWF, Smoothwall IWF/CTIRU,
	 * Gaggle DNR rules, Sophos SXL4 T14 taxonomy). */
	if (holt_fp_securly_non_cipa_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_securly_iwf_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_smoothwall_iwf_ctiru_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_netsupport_ctiru_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_gaggle_rules_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_sophos_sxl4_t14_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_securly_pmatch_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_gaggle_easylist_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_dnsfilter_doh_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_cisco_umbrella_doh_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_fortiguard_vrquery_register(eng) == 0) {
		registered++;
	}

	/* Phase B gap probes (UT1 Toulouse feed, DNSBL feeds, plus credential-gated
	 * Forcepoint, Akamai SIA, and NetSpark which stay dark unless configured). */
	if (holt_fp_ut1_toulouse_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_dnsbl_feeds_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_forcepoint_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_akamai_sia_register(eng) == 0) {
		registered++;
	}
	if (holt_fp_netspark_register(eng) == 0) {
		registered++;
	}

	/* RFC 8484 wire-format DoH filtered resolvers (SWITCH.ch RPZ, DNSBunker, DNSForge,
	 * OpenBLD, DeCloudUs, LibreDNS, Tiar.app). */
	int doh_reg = holt_fp_doh_register_all(eng);
	if (doh_reg > 0) {
		registered += doh_reg;
	}

#ifdef HOLT_HAVE_CURL
	holt_filter_provider_ops gaggle_ops = {
		.name = "gaggle-api",
		.auth = "none",
		.check = gaggle_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "gaggle", &gaggle_ops, NULL) == 0) {
		registered++;
	}

	holt_filter_provider_ops contentkeeper_ops = {
		.name = "contentkeeper-sync",
		.auth = "none",
		.check = contentkeeper_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "contentkeeper", &contentkeeper_ops, NULL) == 0) {
		registered++;
	}

	/* Register second-tenant cross-check probes (aristotlek12_b, aristotlek12_c,
	 * contentkeeper_b, lightspeed_b/c, lanschool_b..j, etc.) in the shared registry. */
	(void)holt_fp_secondtenant_register_all();

	/* The Webshrinker v3 path is the documented, credentialed one and keeps the dnsfilter
	 * slug. The DNSFilter guest lookup is the fallback: it needs HOLT_DNSFILTER_TOKEN and
	 * only claims the slot when the Webshrinker credentials are absent. */
	if (!(ws_key && ws_key[0] && ws_sec && ws_sec[0])) {
		if (holt_fp_dnsfilter_register(eng) == 0) {
			registered++;
		}
	}
#endif /* HOLT_HAVE_CURL */

	/* Register the three R2 offline list probes through the second-tenant registry
	 * pointing at their primary catalog slugs (securly, linewize, netsupport) without
	 * adding new catalog rows to g_vendors (which stays at 44). */
	static const holt_fp_secondtenant_entry securly_cipa_st = {
		.slug = HOLT_SECURLY_CIPA_SLUG,
		.primary_slug = HOLT_SECURLY_CIPA_PRIMARY_SLUG,
		.display_name = HOLT_SECURLY_CIPA_DISPLAY_NAME,
		.ops = {
			.name = HOLT_SECURLY_CIPA_SOURCE,
			.auth = "none",
			.check = holt_fp_securly_cipa_probe_check,
			.destroy = NULL,
		},
	};
	(void)holt_fp_secondtenant_register(&securly_cipa_st);

	static const holt_fp_secondtenant_entry linewize_fallback_st = {
		.slug = HOLT_LINEWIZE_FALLBACK_SLUG,
		.primary_slug = HOLT_LINEWIZE_FALLBACK_PRIMARY_SLUG,
		.display_name = HOLT_LINEWIZE_FALLBACK_DISPLAY_NAME,
		.ops = {
			.name = HOLT_LINEWIZE_FALLBACK_SOURCE,
			.auth = "none",
			.check = holt_fp_linewize_fallback_probe_check,
			.destroy = NULL,
		},
	};
	(void)holt_fp_secondtenant_register(&linewize_fallback_st);

	static const holt_fp_secondtenant_entry netsupport_ctiru_st = {
		.slug = HOLT_NETSUPPORT_CTIRU_SLUG,
		.primary_slug = HOLT_NETSUPPORT_CTIRU_PRIMARY_SLUG,
		.display_name = HOLT_NETSUPPORT_CTIRU_DISPLAY_NAME,
		.ops = {
			.name = HOLT_NETSUPPORT_CTIRU_SOURCE,
			.auth = "none",
			.check = holt_fp_netsupport_ctiru_probe_check,
			.destroy = NULL,
		},
	};
	(void)holt_fp_secondtenant_register(&netsupport_ctiru_st);

	/* Register the 23 cataloged second-tenant probes directly into eng->per_vendor[]
	 * so /_holt/api/filter/vendors reports them as configured and ?vendor=<slug> works. */
	static const char *const k_second_slugs[] = {
		"goguardian_b", "goguardian_c", "goguardian_d", "goguardian_e", "goguardian_f",
		"securly_b", "securly_cipa", "securly_squid",
		"blocksi_b", "blocksi_v2",
		"contentkeeper_b", "contentkeeper_c", "contentkeeper_uk",
		"aristotlek12_b", "aristotlek12_c",
		"iboss_b", "iboss_c",
		"linewize_b", "linewize_fallback", "linewize_nz",
		"lightspeed_b", "lightspeed_c",
		"netsweeper_demo",
	};
	for (size_t i = 0; i < sizeof(k_second_slugs) / sizeof(k_second_slugs[0]); i++) {
		const holt_fp_secondtenant_entry *st = holt_fp_secondtenant_find(k_second_slugs[i]);
		if (st && st->ops.check &&
		    holt_filter_register_provider(eng, st->slug, &st->ops, NULL) == 0) {
			registered++;
		}
	}

	holt_filter_set_parallel(eng, 1);
	holt_filter_mark_live_probes(eng, holt_cred_generation());
	return registered;
}

void holt_filter_refresh_credentialed_probes(holt_filter_engine *eng) {
	if (!eng) return;
	/* Re-evaluate file-backed offline probes when credentials/env paths change. */
	if (holt_fp_securly_non_cipa_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, HOLT_SECURLY_NON_CIPA_SLUG);
	}
	if (holt_fp_securly_iwf_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, HOLT_SECURLY_IWF_SLUG);
	}
	if (holt_fp_smoothwall_iwf_ctiru_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, HOLT_SMOOTHWALL_IWF_CTIRU_SLUG);
	}
	if (holt_fp_gaggle_rules_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, HOLT_GAGGLE_RULES_SLUG);
	}
	if (holt_fp_securly_pmatch_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, HOLT_SECURLY_PMATCH_SLUG);
	}
	if (holt_fp_gaggle_easylist_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, HOLT_GAGGLE_EASYLIST_SLUG);
	}
	if (holt_fp_ut1_toulouse_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, HOLT_UT1_TOULOUSE_SLUG);
	}
	if (holt_fp_dnsbl_feeds_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, HOLT_DNSBL_FEEDS_SLUG);
	}
#ifdef HOLT_HAVE_CURL
	if (holt_fp_hapara_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "hapara");
	}

	const char *palo_url = holt_cred_get("HOLT_PALO_API_URL");
	const char *palo_key = holt_cred_get("HOLT_PALO_API_KEY");
	if (palo_url && palo_url[0] && palo_key && palo_key[0]) {
		holt_filter_provider_ops palo_ops = {
			.name = "palo-xml-api",
			.auth = "env",
			.check = palo_probe_check,
			.destroy = NULL,
		};
		(void)holt_filter_register_provider(eng, "palo", &palo_ops, NULL);
	} else {
		(void)holt_filter_unregister_provider(eng, "palo");
	}

	const char *zs_tenant = holt_cred_get("HOLT_ZSCALER_TENANT");
	const char *zs_cid = holt_cred_get("HOLT_ZSCALER_CLIENT_ID");
	const char *zs_sec = holt_cred_get("HOLT_ZSCALER_CLIENT_SECRET");
	if (zs_tenant && zs_tenant[0] && zs_cid && zs_cid[0] && zs_sec && zs_sec[0]) {
		(void)holt_fp_zscaler_register(eng);
	} else {
		(void)holt_filter_unregister_provider(eng, "zscaler");
	}

	if (holt_fp_classlink_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "classlink");
	}
	if (holt_fp_dyknow_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "dyknow");
	}
	if (holt_fp_impero_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "impero");
	}
	if (holt_fp_mobileguardian_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "mobileguardian");
	}
	if (holt_fp_netsupport_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "netsupport");
	}
	if (holt_fp_prisma_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "prisma");
	}

	const char *ws_key = holt_cred_get("HOLT_WEBSHRINKER_KEY");
	const char *ws_sec = holt_cred_get("HOLT_WEBSHRINKER_SECRET");
	if (ws_key && ws_key[0] && ws_sec && ws_sec[0]) {
		holt_filter_provider_ops ws_ops = {
			.name = "webshrinker-v3",
			.auth = "env",
			.check = webshrinker_probe_check,
			.destroy = NULL,
		};
		(void)holt_filter_register_provider(eng, "dnsfilter", &ws_ops, NULL);
	} else if (holt_fp_dnsfilter_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "dnsfilter");
	}

	if (holt_fp_loilo_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "loilo");
	}

	if (holt_fp_forcepoint_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "forcepoint");
	}
	if (holt_fp_akamai_sia_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "akamai-sia");
	}
	if (holt_fp_netspark_register(eng) != 0) {
		(void)holt_filter_unregister_provider(eng, "netspark");
	}

	const char *cdp_url = holt_cred_get("HOLT_CDP_URL");
	if (cdp_url && cdp_url[0]) {
		holt_filter_provider_ops cdp_ops = {
			.name = "chrome-cdp",
			.check = chrome_cdp_probe_check,
			.destroy = NULL,
		};
		(void)holt_filter_register_provider(eng, "*", &cdp_ops, NULL);
	} else {
		(void)holt_filter_unregister_provider(eng, "*");
	}
#endif
}
