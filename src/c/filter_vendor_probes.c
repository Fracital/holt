/*
 * src/c/filter_vendor_probes.c - Live zero-key C11 vendor filter probes.
 *
 * Registers real, thread-safe probes for vendors that expose public rating,
 * WebSocket, or DNS filtering endpoints without private district credentials:
 *   - cisco:        UDP DNS FamilyShield (208.67.222.123:53, block IPs 146.112.61.x)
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
#include "internal.h"

#include <ctype.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
	const char *disabled = getenv("HOLT_WARP_DISABLE");
	if (disabled && strcmp(disabled, "1") == 0) return 0u;

	uint64_t now = warp_mono_ms();
	uint32_t mark = 0u;

	pthread_mutex_lock(&g_warp_mu);
	if (!g_warp_loaded || now >= g_warp_expires_ms) {
		g_warp_v4_n = 0;
		g_warp_v6_n = 0;
		g_warp_expires_ms = now + WARP_CACHE_TTL_MS;
		g_warp_loaded = 1;

		const char *path = getenv("HOLT_WARP_STATE_PATH");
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

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#include <time.h>

#define PROBE_CONNECT_TIMEOUT_MS 900L
#define PROBE_HTTP_TIMEOUT_MS    1200L
#define PROBE_WS_CONNECT_MS      1000L
#define PROBE_WS_TIMEOUT_MS      1600L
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

static int http_get_text_opts(const char *url, const char *accept_hdr, const char *extra_hdr,
                              const char *user_agent, int use_warp, long timeout_ms,
                              char *out, size_t out_cap) {
	if (!url || !out || out_cap == 0) return -1;
	ensure_curl_ready();
	out[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	http_buf buf = { .data = NULL, .len = 0, .cap = 0, .max_cap = out_cap };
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
	}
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

static int http_get_text(const char *url, const char *accept_hdr, const char *extra_hdr,
                         const char *user_agent, char *out, size_t out_cap) {
	return http_get_text_opts(url, accept_hdr, extra_hdr, user_agent, 1, PROBE_HTTP_TIMEOUT_MS,
	                          out, out_cap);
}

static int http_get_json(const char *url, const char *extra_hdr, char *out, size_t out_cap) {
	return http_get_text(url, "Accept: application/json", extra_hdr, PROBE_DEFAULT_UA, out,
	                     out_cap);
}

static int http_post_json(const char *url, const char *json_body, char *out, size_t out_cap) {
	if (!url || !json_body || !out || out_cap == 0) return -1;
	ensure_curl_ready();
	out[0] = '\0';

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	http_buf buf = { .data = NULL, .len = 0, .cap = 0, .max_cap = out_cap };
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Accept: application/json");
	hdrs = curl_slist_append(hdrs, "Content-Type: application/json");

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

/* ---- Blocksi Web & Blocksi AI ----------------------------------------------------------------- */

/* Category table aligned with Civil/misc/filters/blocksi/checker.ts. */
static const char *blocksi_cat_name(int id, int *verdict_kind) {
	/* verdict_kind: 0 = allow, 1 = block, 2 = warn, 3 = unknown */
	*verdict_kind = 0;
	switch (id) {
	case 100: *verdict_kind = 1; return "Malicious Websites";
	case 101: *verdict_kind = 1; return "Phishing";
	case 102: *verdict_kind = 1; return "Spam URLs";
	case 103: *verdict_kind = 2; return "Newly Registered Domain";
	case 104: *verdict_kind = 2; return "Newly Observed Domain";
	case 105: *verdict_kind = 2; return "Dynamic DNS";
	case 200: *verdict_kind = 1; return "Drug Abuse";
	case 201: *verdict_kind = 1; return "Hacking";
	case 202: *verdict_kind = 1; return "Illegal or Unethical";
	case 203: *verdict_kind = 1; return "Discrimination";
	case 204: *verdict_kind = 1; return "Explicit Violence";
	case 205: *verdict_kind = 1; return "Extremist Groups";
	case 206: *verdict_kind = 1; return "Proxy Avoidance";
	case 207: return "Plagiarism";
	case 208: *verdict_kind = 1; return "Child Abuse";
	case 300: return "Alternative Beliefs";
	case 301: return "Abortion";
	case 302: *verdict_kind = 1; return "Adult";
	case 303: return "Advocacy Organizations";
	case 304: *verdict_kind = 1; return "Gambling";
	case 305: *verdict_kind = 1; return "Nudity and Risque";
	case 306: *verdict_kind = 1; return "Pornography";
	case 307: *verdict_kind = 1; return "Dating";
	case 308: *verdict_kind = 1; return "Weapons (sales)";
	case 309: *verdict_kind = 1; return "Marijuana";
	case 310: return "Sex Education";
	case 311: *verdict_kind = 1; return "Alcohol";
	case 312: *verdict_kind = 1; return "Tobacco";
	case 400: return "Freeware and Software Downloads";
	case 401: return "File Sharing and Storage";
	case 402: return "Streaming Media and Download";
	case 403: return "Internet Telephony";
	case 404: return "Peer-to-peer File Sharing";
	case 405: return "Streaming Media and Download";
	case 500: return "Finance and Banking";
	case 501: return "Search Engines and Portals";
	case 502: return "Business";
	case 503: return "Government and Legal";
	case 504: return "Health and Wellness";
	case 505: return "Job Search";
	case 506: return "Information Technology";
	case 507: return "News and Media";
	case 508: return "Web Hosting";
	case 509: return "Reference";
	case 510: return "Education";
	case 513: return "Web Analytics";
	case 600: return "Advertising";
	case 601: return "Entertainment";
	case 602: return "Games";
	case 603: return "Web-based Email";
	case 604: return "Entertainment";
	case 606: return "Education";
	case 610: return "News and Media";
	case 611: return "Social Networking";
	case 615: return "Shopping and Auction";
	case 617: return "Sports";
	case 700: *verdict_kind = 3; return "Unrated";
	default:  return NULL;
	}
}

static int blocksi_probe_check(void *ud, const holt_filter_vendor_info *vendor,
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
	                  "https://service1.blocksi.net/getRating.json?url=%s", enc_target);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[4096];
	if (http_get_json(req_url, "x-api-key: 64NQWtq9QFiaGqiYgikhAzebf", body, sizeof(body)) != 0) {
		return -1;
	}

	int cat_id = -1;
	if (json_find_int_key(body, "Category", 0, &cat_id) != 0) {
		return -1;
	}

	int vkind = 0;
	const char *cname = blocksi_cat_name(cat_id, &vkind);
	if (cname) {
		snprintf(out->category, sizeof(out->category), "%s", cname);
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

static int fortiguard_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;
	ensure_curl_ready();

	char target[512];
	int tn = snprintf(target, sizeof(target), "https://%s/", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	char enc_target[1024];
	if (url_encode_component(target, enc_target, sizeof(enc_target)) != 0) return -1;

	char req_url[1408];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "https://wsfgd1.fortiguard.net:3400/service/wfquery"
	                  "?protver=1.0&cltkey=%s&clttype=ie&type=cate&catver=10&qurl=%s",
	                  g_forti_client_key, enc_target);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[4096];
	if (http_get_json(req_url, NULL, body, sizeof(body)) != 0) {
		return -1;
	}

	int status = -1;
	if (json_find_int_key(body, "status", 0, &status) != 0 || status != 0) {
		return -1;
	}
	int cat_id = -1;
	if (json_find_int_key(body, "data", 1, &cat_id) != 0) {
		return -1;
	}

	int vkind = 0;
	const char *cname = fortiguard_cat_name(cat_id, &vkind);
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

static int linewize_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                const char *canonical_url, const char *host,
                                holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	char enc_host[512];
	if (url_encode_component(host, enc_host, sizeof(enc_host)) != 0) return -1;

	char req_url[1024];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "https://mvgateway.syd-1.linewize.net/get/verdict"
	                  "?deviceid=otorohanga.college.nz&cev=3.3.0&identity=null"
	                  "&chrome_id=ddfbkhpmcdbciejenfcolaaiebnjcbfc"
	                  "&requested_website=%s&requested_path=%%2F"
	                  "&is_delegation_active=false&is_on_network=false",
	                  enc_host);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[8192];
	if (http_get_json(req_url, NULL, body, sizeof(body)) != 0) {
		return -1;
	}

	int verdict = -1;
	if (json_find_int_key(body, "verdict", 0, &verdict) != 0) {
		char vstr[32] = { 0 };
		if (json_find_str_after(body, "verdict", vstr, sizeof(vstr)) != 0) {
			return -1;
		}
		if (strcasecmp(vstr, "BLOCK") == 0) verdict = 0;
		else if (strcasecmp(vstr, "ALLOW") == 0 || strcasecmp(vstr, "BYPASS") == 0) verdict = 1;
		else if (strcasecmp(vstr, "WARN") == 0) verdict = 2;
		else verdict = -1;
	}

	char raw_sig[128] = { 0 };
	(void)json_find_str_after(body, "signature", raw_sig, sizeof(raw_sig));

	char raw_cat[128] = { 0 };
	if (json_find_str_after(body, "subCategory", raw_cat, sizeof(raw_cat)) != 0) {
		(void)json_find_str_after(body, "category", raw_cat, sizeof(raw_cat));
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
	case 21:   *is_blocked = 1; return "Porn";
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
	case 94:   *is_blocked = 1; return "Illicit Porn";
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

static int lightspeed_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;
	ensure_curl_ready();

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	const char *ws_url =
		"wss://production-gc.lsfilter.com/"
		"?a=0ef9b862-b74f-4e8d-8aad-be549c5f452a"
		"&customer_id=62-2124-A000&agentType=chrome&agentVersion=4.4.1";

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

	char nonce[37];
	probe_make_uuid(nonce);
	char msg[512];
	int mlen = snprintf(msg, sizeof(msg),
	                    "{\"action\":\"dy_lookup\",\"host\":\"%s\",\"nonce\":\"%s\","
	                    "\"customerId\":\"62-2124-A000\",\"agentVersion\":\"4.4.1\","
	                    "\"os\":\"cros\",\"noCache\":false}",
	                    host, nonce);
	if (mlen <= 0 || (size_t)mlen >= sizeof(msg)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	size_t sent = 0;
	CURLcode res = curl_ws_send(curl, msg, (size_t)mlen, &sent, 0, CURLWS_TEXT);
	if (res != CURLE_OK) {
		curl_easy_cleanup(curl);
		return -1;
	}

	char buf[4096];
	size_t rlen = 0;
	const struct curl_ws_frame *meta = NULL;
	uint64_t deadline = probe_mono_ms() + 1200u;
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

	if (!got_reply) return -1;

	int cat_id = -1;
	if (json_find_int_key(buf, "cat", 0, &cat_id) != 0) {
		if (json_find_int_key(buf, "cats", 1, &cat_id) != 0) {
			return -1;
		}
	}

	int is_blocked = 0;
	const char *cname = lightspeed_cat_name(cat_id, &is_blocked);
	if (cname) {
		snprintf(out->category, sizeof(out->category), "%s", cname);
	} else if (cat_id == 0) {
		snprintf(out->category, sizeof(out->category), "Unrated");
	} else {
		snprintf(out->category, sizeof(out->category), "Category %d", cat_id);
	}

	if (cat_id == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
	} else if (is_blocked) {
		out->verdict = HOLT_VERDICT_BLOCK;
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
	}
	return 0;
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
#define SECURLY_DEFAULT_CLUSTER "https://www.securly.com/crextn"

static pthread_mutex_t g_securly_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_securly_domain[128];
static char g_securly_cluster[256];
static uint64_t g_securly_expires_ms = 0;

static void securly_cluster_cache_free(void) {
	pthread_mutex_lock(&g_securly_mu);
	g_securly_domain[0] = '\0';
	g_securly_cluster[0] = '\0';
	g_securly_expires_ms = 0;
	pthread_mutex_unlock(&g_securly_mu);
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

static int securly_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	const char *email = getenv("HOLT_SECURLY_EMAIL");
	if (!email || !email[0]) email = "spstudent1@d11.org";

	char cluster_url[256];
	if (securly_resolve_cluster(email, cluster_url, sizeof(cluster_url)) != 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "No School Cluster");
		return 0;
	}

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
	                  "&msg=&ver=2.98.66&cu=%s"
	                  "&uf=1&cf=1",
	                  cluster_url, enc_email, enc_host, enc_b64, enc_cu);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[1024];
	if (http_get_text(req_url, "Accept: text/plain", NULL, PROBE_CROS_UA, body, sizeof(body)) !=
	    0) {
		return -1;
	}

	/* Trim leading/trailing whitespace */
	char *start = body;
	while (*start && isspace((unsigned char)*start)) start++;
	size_t blen = strlen(start);
	while (blen > 0 && isspace((unsigned char)start[blen - 1u])) start[--blen] = '\0';
	if (blen == 0) return -1;

	if (strncmp(start, "FAILED_OPEN:", 12) == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Uncategorized (Fail-Open)");
		return 0;
	}

	/* Split decision:policyId:categoryBitmask:... */
	char *c1 = strchr(start, ':');
	if (!c1) return -1;
	*c1 = '\0';
	const char *decision = start;

	char *p_pol = c1 + 1;
	char *c2 = strchr(p_pol, ':');
	uint64_t mask = 0;
	if (c2) {
		char *p_cat = c2 + 1;
		char *c3 = strchr(p_cat, ':');
		if (c3) *c3 = '\0';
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

	if (strcmp(decision, "DENY") == 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s",
		         blocked_cat ? blocked_cat : (first_cat ? first_cat : "Blocked"));
	} else if (strcmp(decision, "PAUSE") == 0) {
		out->verdict = HOLT_VERDICT_WARN;
		snprintf(out->category, sizeof(out->category), "%s",
		         first_cat ? first_cat : "Paused");
	} else if (strcmp(decision, "ERROR") == 0 || strcmp(decision, "UNKNOWN") == 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s",
		         first_cat ? first_cat : "Unknown");
	} else if (strcmp(decision, "ALLOW") == 0 || strcmp(decision, "SS") == 0 ||
	           strcmp(decision, "YT") == 0 || strcmp(decision, "GM") == 0) {
		if (blocked_cat) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s", blocked_cat);
		} else {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "%s",
			         first_cat ? first_cat : "Allowed");
		}
	} else {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "%s",
		         first_cat ? first_cat : "Unknown");
	}
	return 0;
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

static int aristotle_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;
	ensure_curl_ready();

	const char *api_host = getenv("HOLT_ARISTOTLE_HOST");
	if (!api_host || !api_host[0]) api_host = "lenape.aristotleinsight.com";
	const char *secret = getenv("HOLT_ARISTOTLE_SECRET");
	if (!secret || !secret[0]) {
		secret = "dec18994c0964e2c38508ee4abd7b46c1bf6ef32de1d03c7202236896335a934"
		         "a3d8e7e3e755de31f2dd1f8291d59be3504ab02358b212a61c5652c3f6f37a04";
	}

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

	uint64_t deadline = probe_mono_ms() + 1400u;

	uint8_t auth_raw[512];
	mp_buf ab = { .data = auth_raw, .len = 0, .cap = sizeof(auth_raw), .err = 0 };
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

	size_t sent = 0;
	if (ab.err || curl_ws_send(curl, ab.data, ab.len, &sent, 0, CURLWS_BINARY) != CURLE_OK) {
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
		if (strcmp(echoed, req_id) != 0) continue;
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

	if (!got_verdict) return -1;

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

/* ---- Deledao (POST JSON GetCategory API) ------------------------------------------------------ */

static const char *deledao_cat_name(int id, int *is_blocked) {
	*is_blocked = 0;
	switch (id) {
	case 0:   return "Uncategorized";
	case 1:   return "Test";
	case 2:   *is_blocked = 1; return "Blocked List";
	case 3:   return "Reserved";
	case 4:   return "Allowlist";
	case 20:  return "Business";
	case 21:  return "Education";
	case 22:  return "Reference";
	case 23:  *is_blocked = 1; return "Entertainment";
	case 24:  return "News and Media";
	case 25:  return "Government";
	case 26:  return "Military";
	case 27:  return "Political Organizations";
	case 28:  return "Health";
	case 29:  return "Information Technology";
	case 30:  return "Search Engines and Portals";
	case 31:  return "Religion";
	case 32:  *is_blocked = 1; return "Shopping";
	case 34:  return "Real Estate";
	case 35:  return "Society and Lifestyles";
	case 36:  *is_blocked = 1; return "Brokerage and Trading";
	case 37:  *is_blocked = 1; return "Sports";
	case 38:  *is_blocked = 1; return "Sports Hunting and Gun Clubs";
	case 39:  *is_blocked = 1; return "Personal Websites and Blogs";
	case 40:  return "Email";
	case 41:  return "Content Servers";
	case 42:  *is_blocked = 1; return "Streaming Media";
	case 43:  return "File Sharing and Storage";
	case 44:  return "Travel";
	case 45:  return "Vehicles";
	case 46:  return "Finance and Banking";
	case 47:  *is_blocked = 1; return "Parked Domain";
	case 51:  *is_blocked = 1; return "Proxy and VPN Services";
	case 53:  *is_blocked = 1; return "Generative AI";
	case 90:  *is_blocked = 1; return "Advertising";
	case 101: return "Abortion";
	case 102: return "Reserved";
	case 103: *is_blocked = 1; return "Intimate Apparel";
	case 104: *is_blocked = 1; return "Nudity";
	case 105: *is_blocked = 1; return "Adult Content";
	case 106: return "Sex Education";
	case 107: *is_blocked = 1; return "Drugs";
	case 108: *is_blocked = 1; return "Marijuana";
	case 109: *is_blocked = 1; return "Gambling";
	case 110: *is_blocked = 1; return "Illegal or Questionable";
	case 111: *is_blocked = 1; return "Extremist Groups";
	case 112: *is_blocked = 1; return "Alcohol and Tobacco";
	case 113: *is_blocked = 1; return "Sexuality";
	case 114: *is_blocked = 1; return "Tasteless";
	case 115: *is_blocked = 1; return "Violence";
	case 116: *is_blocked = 1; return "Dating";
	case 117: *is_blocked = 1; return "Social Networking";
	case 118: *is_blocked = 1; return "Games";
	case 119: *is_blocked = 1; return "Weapons";
	case 120: *is_blocked = 1; return "Self-harm";
	case 121: return "Educational Games";
	default:  return NULL;
	}
}

static int deledao_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	char req_body[512];
	int bn = snprintf(req_body, sizeof(req_body),
	                  "{\"version\":\"1.2\",\"auth\":\"56afc0786f82c9e6fc4d49b5e63789dd\","
	                  "\"hostlist\":[\"%s\"]}",
	                  host);
	if (bn <= 0 || (size_t)bn >= sizeof(req_body)) return -1;

	const size_t body_cap = 65536u;
	char *body = malloc(body_cap);
	if (!body) return -1;
	if (http_post_json("https://cc.deledao.com/GetCategory", req_body, body, body_cap) != 0) {
		free(body);
		return -1;
	}

	int cat_id = 0;
	int found = (json_find_int_key(body, "Cats", 1, &cat_id) == 0 && cat_id > 0);
	free(body);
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
	case 10033: return "Cars";
	case 10047: return "Business";
	case 10085: *is_blocked = 1; return "Proxies";
	case 10088: *is_blocked = 1; return "Online Messaging";
	case 10104: return "Education";
	case 10106: return "Educational Resources";
	case 10112: return "Language Learning";
	case 10113: return "Books";
	case 10115: return "Search Engines";
	case 10124: *is_blocked = 1; return "Streaming Services";
	case 10125: *is_blocked = 1; return "Music & Radio";
	case 10126: *is_blocked = 1; return "Music";
	case 10127: *is_blocked = 1; return "Entertainment";
	case 10128: return "News & Media";
	case 10151: return "Payment Services";
	case 10152: return "Finance";
	case 10182: return "Food";
	case 10260: *is_blocked = 1; return "Unblocked Games";
	case 10266: *is_blocked = 1; return "Online Games";
	case 10301: return "General";
	case 10303: return "Web Applications";
	case 10313: return "Search Engines";
	case 10316: *is_blocked = 1; return "Advertising";
	case 10362: return "Educational Games";
	case 10448: *is_blocked = 1; return "VPN";
	case 10457: return "Coding Tools";
	case 10458: *is_blocked = 1; return "Server Hosting";
	case 10460: return "Developer Tools";
	case 10463: return "Travel";
	case 10497: *is_blocked = 1; return "Artificial Intelligence";
	default:    return NULL;
	}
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
	if (http_get_json(req_url, NULL, body, sizeof(body)) != 0) {
		return -1;
	}

	const char *p = strchr(body, '[');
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

/* ---- GoGuardian Smart-Filtering Models (register + cached keyword models) --------------------- */

#define GG_MODEL_TTL_MS   (3600u * 1000u)
#define GG_RETRY_BACKOFF  (30u * 1000u)
#define GG_MODEL_MAX_CAP  (256u * 1024u)
#define GG_FALLBACK_VER   "4.0.7468.1"

/* Texarkana public district license key (see Civil/misc/filters/goguardian/license.ts). */
static const char GG_TEXARKANA_LICENSE_KEY[] =
	"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2Zsv+sN+lREXhcFsRT0Ih6XoH3b/WArf"
	"LLGIBJnMJFtBQxzeg2JxvwOGguKnU/zlr18oqbAJIXACgGGwwuC6aJuGmfkeLZu88PX1Uwulo/9n"
	"BZQcTgdZr3Jr+brmYrEi9OoSrTvMhd0qShhSScTp76m7KGZR1C7z05yURkEIWMO9Zy37Ci18CC55O"
	"16hH2kYFB0DgPrn5qCO5In5d17SAy7HaObeW7VMon9Qx2J3BYHOFkUKc6DY/TdU1preUHRCnxQXP"
	"jjJrjcDfjhhfUZYWRTOo7SkmNsrCnfQegmuLikRLtTkmp2QAhqMoCQbDLXDK31DWXbycFPt4gmHh"
	"geuBQIDAQAB";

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

static int gg_fetch_models_locked(gg_kw_list *proxies_out, gg_kw_list *threats_out) {
	char ext_id[33];
	if (gg_compute_ext_id(GG_TEXARKANA_LICENSE_KEY, ext_id) != 0) return -1;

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

static int gg_is_word_char(unsigned char c) {
	return isalnum(c) || c == '_';
}

static int gg_match_keyword_list(const char *hay_lower, size_t hay_len, const gg_kw_list *list) {
	for (size_t i = 0; i < list->count; i++) {
		const char *kw = list->items[i];
		size_t klen = strlen(kw);
		if (klen == 0 || klen > hay_len) continue;
		const char *p = hay_lower;
		while ((p = strstr(p, kw)) != NULL) {
			size_t off = (size_t)(p - hay_lower);
			int left_ok = (off == 0) || !gg_is_word_char((unsigned char)hay_lower[off - 1u]);
			int right_ok = (off + klen == hay_len) ||
			               !gg_is_word_char((unsigned char)hay_lower[off + klen]);
			if (left_ok && right_ok) return 1;
			p += 1;
		}
	}
	return 0;
}

static int goguardian_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !is_safe_host(host)) return -1;

	uint64_t now = probe_mono_ms();
	pthread_mutex_lock(&g_gg_mu);
	if (!g_gg_loaded || now >= g_gg_expires_ms) {
		gg_kw_list new_proxies = { 0 };
		gg_kw_list new_threats = { 0 };
		if (gg_fetch_models_locked(&new_proxies, &new_threats) == 0) {
			gg_kw_list_free(&g_gg_proxies);
			gg_kw_list_free(&g_gg_threats);
			g_gg_proxies = new_proxies;
			g_gg_threats = new_threats;
			g_gg_expires_ms = now + GG_MODEL_TTL_MS;
			g_gg_loaded = 1;
		} else {
			gg_kw_list_free(&new_proxies);
			gg_kw_list_free(&new_threats);
			if (!g_gg_loaded) {
				g_gg_expires_ms = now + GG_RETRY_BACKOFF;
				pthread_mutex_unlock(&g_gg_mu);
				return -1;
			}
			g_gg_expires_ms = now + GG_RETRY_BACKOFF;
		}
	}

	char hay[640];
	int hn = snprintf(hay, sizeof(hay), "%s %s",
	                  (canonical_url && canonical_url[0]) ? canonical_url : "", host);
	if (hn <= 0) {
		pthread_mutex_unlock(&g_gg_mu);
		return -1;
	}
	size_t hlen = (size_t)hn < sizeof(hay) ? (size_t)hn : sizeof(hay) - 1u;
	for (size_t i = 0; i < hlen; i++) {
		hay[i] = (char)tolower((unsigned char)hay[i]);
	}
	hay[hlen] = '\0';

	int proxy_hit = gg_match_keyword_list(hay, hlen, &g_gg_proxies);
	int threat_hit = !proxy_hit && gg_match_keyword_list(hay, hlen, &g_gg_threats);
	pthread_mutex_unlock(&g_gg_mu);

	if (proxy_hit) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Proxy Detected");
	} else if (threat_hit) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Threat Detected");
	} else {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Clean (Smart Filter)");
	}
	return 0;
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
		return -1;
	}

	/* Decode Response -> lookup(3) -> url_results(2) -> category(2) / threat_name(3). */
	const uint8_t *buf = (const uint8_t *)resp.data;
	size_t end = resp.len;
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
	free(resp.data);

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
	case 84: return "Audio / Video";
	case 85: return "Software / Developer Tools";
	case 86: *is_blocked = 1; return "Proxy Avoidance / VPN";
	default: return NULL;
	}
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
		return -1;
	}

	char rating[16] = { 0 };
	(void)json_find_str_after(body, "rating", rating, sizeof(rating));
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

	const char *p = json_find_key_value(body, "categories");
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

/* ---- iBoss Cloud (performUrlFiltering; active when HOLT_IBOSS_SECURITY_KEY / IBOSS_SECURITY_KEY set) */

static int iboss_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                             const char *canonical_url, const char *host,
                             holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	if (!host || !out || !is_safe_host(host)) return -1;

	const char *key = getenv("HOLT_IBOSS_SECURITY_KEY");
	if (!key || !key[0]) key = getenv("IBOSS_SECURITY_KEY");
	if (!key || !key[0]) key = "29XA3PD231";

	const char *cluster = getenv("HOLT_IBOSS_CLUSTER");
	if (!cluster || !cluster[0]) cluster = "cn1759617341-vnsg10840.ibosscloud.com";
	const char *email = getenv("HOLT_IBOSS_EMAIL");
	if (!email || !email[0]) email = "whydoihavetoputthisherelmfao";

	char target[512];
	int tn = (canonical_url && canonical_url[0])
	             ? snprintf(target, sizeof(target), "%s", canonical_url)
	             : snprintf(target, sizeof(target), "https://%s/", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target)) return -1;

	char enc_key[256];
	char enc_email[256];
	char enc_url[1024];
	if (url_encode_component(key, enc_key, sizeof(enc_key)) != 0) return -1;
	if (url_encode_component(email, enc_email, sizeof(enc_email)) != 0) return -1;
	if (url_encode_component(target, enc_url, sizeof(enc_url)) != 0) return -1;

	char req_url[2048];
	int rn = snprintf(req_url, sizeof(req_url),
	                  "https://%s:8026/json/mobileClient/performUrlFiltering"
	                  "?securityKey=%s&userEmail=%s&overrideRequest=false&url=%s",
	                  cluster, enc_key, enc_email, enc_url);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[4096];
	if (http_get_json(req_url, NULL, body, sizeof(body)) != 0) {
		return -1;
	}

	int err_code = 0;
	if (json_find_int_key(body, "errorCode", 0, &err_code) == 0 && err_code != 0) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Cloud Error (%d)", err_code);
		return 0;
	}
	int block_url = 0;
	if (json_find_int_key(body, "blockUrl", 0, &block_url) != 0) {
		return -1;
	}
	char cat[128] = { 0 };
	if (block_url != 0) {
		if (json_find_str_after(body, "blockReason", cat, sizeof(cat)) != 0 || !cat[0]) {
			if (json_find_str_after(body, "categoryName", cat, sizeof(cat)) != 0 || !cat[0]) {
				(void)json_find_str_after(body, "groupName", cat, sizeof(cat));
			}
		}
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Blocked");
	} else {
		if (json_find_str_after(body, "categoryName", cat, sizeof(cat)) != 0 || !cat[0]) {
			(void)json_find_str_after(body, "groupName", cat, sizeof(cat));
		}
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", cat[0] ? cat : "Allowed");
	}
	return 0;
}

/* ---- LanSchool Netsweeper (base64 node; live default wavenetcloud, env-overridable) ---------- */

static const char *netsweeper_cat_name(int id) {
	switch (id) {
	case 1:  return "Journals and Blogs";
	case 2:  return "Arts and Culture";
	case 3:  return "Nudity";
	case 4:  return "Criminal Skills";
	case 5:  return "Occult";
	case 6:  return "Match Making";
	case 7:  return "Substance Abuse";
	case 8:  return "Entertainment";
	case 9:  return "Extreme";
	case 10: return "Gambling";
	case 11: return "Games";
	case 12: return "General News";
	case 13: return "Hate Speech";
	case 14: return "Humor";
	case 15: return "Financial Services";
	case 16: return "Job Search";
	case 17: return "Adware";
	case 18: return "Phishing";
	case 19: return "Sales";
	case 20: return "Government";
	case 21: return "Viruses";
	case 22: return "Health";
	case 23: return "Pornography";
	case 24: return "Sports";
	case 25: return "Travel";
	case 26: return "Religion";
	case 27: return "Sex Education";
	case 28: return "Search Engine";
	case 29: return "Abortions";
	case 30: return "Tobacco";
	case 31: return "Technology";
	case 32: return "Web Proxy";
	case 33: return "Social Networking";
	case 34: return "Intimate Apparel";
	case 35: return "Web Storage";
	case 36: return "Educational Games";
	case 37: return "Portals";
	case 38: return "Advertising";
	case 39: return "Classifieds";
	case 40: return "Under Construction";
	case 41: return "Lifestyle Choices";
	case 42: return "Pay to Surf";
	case 43: return "Peer to Peer";
	case 44: return "Matrimonial";
	case 45: return "General";
	case 46: return "Parked";
	case 47: return "Redirector Page";
	case 48: return "Phone Cards";
	case 49: return "Remote Access Tools";
	case 50: return "Education";
	case 51: return "Real Estate";
	case 52: return "Medication";
	case 53: return "Web Email";
	case 54: return "Web Chat";
	case 55: return "Culinary";
	case 56: return "Environmental";
	case 57: return "Streaming Media";
	case 58: return "Legal";
	case 59: return "Infected Hosts";
	case 60: return "Malicious Web Obfuscation";
	case 61: return "Malware";
	case 62: return "Ad Blocking";
	case 63: return "Privacy";
	case 64: return "References";
	case 65: return "Vehicles";
	case 66: return "Business";
	case 67: return "HTTP Errors";
	case 68: return "Open Mixed Content";
	case 69: return "Adult Mixed Content";
	case 70: return "Malware Hosts";
	case 71: return "Phishing Hosts";
	case 72: return "Content Server";
	case 73: return "Copyright Infringement";
	case 74: return "Body Modification";
	case 76: return "Self Harm";
	case 77: return "Bullying";
	case 79: return "Age Restriction";
	case 98: return "IWF NPI";
	default: return NULL;
	}
}

static int lanschool_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                 const char *canonical_url, const char *host,
                                 holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	if (!host || !out || !is_safe_host(host)) return -1;

	const char *node = getenv("HOLT_LANSCHOOL_HOST");
	if (!node || !node[0]) node = getenv("CIVIL_REP_LANSCHOOL_URL");
	if (!node || !node[0]) node = "https://filter.wavenetcloud.netsweeper.com:3431";

	char raw_payload[512];
	int pn = snprintf(raw_payload, sizeof(raw_payload),
	                  "001 https://%s - - - - 3372822944", host);
	if (pn <= 0 || (size_t)pn >= sizeof(raw_payload)) return -1;

	char b64_payload[768];
	if (base64_encode((const uint8_t *)raw_payload, (size_t)pn,
	                  b64_payload, sizeof(b64_payload)) != 0) {
		return -1;
	}

	size_t nlen = strlen(node);
	const char *sep = (nlen > 0 && node[nlen - 1u] == '/') ? "" : "/";
	char req_url[1280];
	int rn = snprintf(req_url, sizeof(req_url), "%s%s%s", node, sep, b64_payload);
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[1024];
	if (http_get_text(req_url, "Accept: text/plain", NULL, PROBE_DEFAULT_UA, body, sizeof(body)) !=
	    0) {
		return -1;
	}
	if (strncmp(body, "ALLOW", 5) == 0) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Allowed");
		return 0;
	}
	const char *catp = strstr(body, "&cat=");
	if (catp) {
		catp += 5;
		char cat_id[64];
		size_t ci = 0;
		while (catp[ci] && catp[ci] != '&' && !isspace((unsigned char)catp[ci]) &&
		       ci + 1u < sizeof(cat_id)) {
			cat_id[ci] = catp[ci];
			ci++;
		}
		cat_id[ci] = '\0';
		out->verdict = HOLT_VERDICT_BLOCK;
		int nid = cat_id[0] ? atoi(cat_id) : 0;
		const char *nname = (nid > 0) ? netsweeper_cat_name(nid) : NULL;
		if (nname) {
			snprintf(out->category, sizeof(out->category), "%s", nname);
		} else {
			snprintf(out->category, sizeof(out->category), "Category %s", cat_id[0] ? cat_id : "?");
		}
		return 0;
	}
	out->verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(out->category, sizeof(out->category), "Unknown");
	return 0;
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

static int cdp_has_vendor_extension(const char *list_json, const char *vendor_slug) {
	if (!list_json || !vendor_slug || !vendor_slug[0]) return 0;
	const char *p = list_json;
	while ((p = strchr(p, '{')) != NULL) {
		const char *end = strchr(p, '}');
		if (!end) break;
		size_t obj_len = (size_t)(end - p + 1);
		if (ci_strstr_bounded(p, obj_len, "chrome-extension://") &&
		    ci_strstr_bounded(p, obj_len, vendor_slug)) {
			return 1;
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

static int chrome_cdp_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	if (!vendor || !vendor->slug || !out) return -1;
	const char *base = getenv("HOLT_CDP_URL");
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
	int cache_valid = g_cdp_loaded && now < g_cdp_expires_ms &&
	                  strcmp(g_cdp_cached_base, norm_base) == 0 &&
	                  g_cdp_cached_ws_url[0] != '\0' && g_cdp_cached_list != NULL;
	if (!cache_valid) {
		char ver_url[512];
		int vn = snprintf(ver_url, sizeof(ver_url), "%s/json/version", norm_base);
		char ver_body[4096];
		if (vn <= 0 || (size_t)vn >= sizeof(ver_url) ||
		    http_get_text_opts(ver_url, "Accept: application/json", NULL, PROBE_DEFAULT_UA, 0,
		                       1500L, ver_body, sizeof(ver_body)) != 0 ||
		    json_find_str_after(ver_body, "webSocketDebuggerUrl", ws_url, sizeof(ws_url)) != 0 ||
		    !ws_url[0]) {
			pthread_mutex_unlock(&g_cdp_mu);
			return -1;
		}

		char list_url[512];
		int ln = snprintf(list_url, sizeof(list_url), "%s/json/list", norm_base);
		char *list_body = calloc(1, CDP_LIST_MAX_CAP);
		if (ln <= 0 || (size_t)ln >= sizeof(list_url) || !list_body ||
		    http_get_text_opts(list_url, "Accept: application/json", NULL, PROBE_DEFAULT_UA, 0,
		                       1500L, list_body, CDP_LIST_MAX_CAP) != 0) {
			free(list_body);
			pthread_mutex_unlock(&g_cdp_mu);
			return -1;
		}

		free(g_cdp_cached_list);
		g_cdp_cached_list = list_body;
		snprintf(g_cdp_cached_base, sizeof(g_cdp_cached_base), "%s", norm_base);
		snprintf(g_cdp_cached_ws_url, sizeof(g_cdp_cached_ws_url), "%s", ws_url);
		g_cdp_expires_ms = now + CDP_DISCOVERY_TTL_MS;
		g_cdp_loaded = 1;
	} else {
		snprintf(ws_url, sizeof(ws_url), "%s", g_cdp_cached_ws_url);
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
		if (strstr(buf, "ERR_BLOCKED_BY_CLIENT") || strstr(buf, "chrome-extension://")) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Blocked by Chrome extension");
			rc = 0;
			break;
		}
		if (strstr(buf, "Page.loadEventFired") || strstr(buf, "Page.frameStoppedLoading")) {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "Allowed (Chrome CDP)");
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

#endif /* HOLT_HAVE_CURL */

int holt_filter_install_live_probes(holt_filter_engine *eng) {
	if (!eng) return -1;
	int registered = 0;

	/* Cisco Umbrella / OpenDNS FamilyShield UDP DNS probe (zero external deps). */
	static const char *const cisco_block_ips[] = {
		"146.112.61.104",
		"146.112.61.105",
		"146.112.61.106",
		"146.112.61.107",
		"146.112.61.108",
		"146.112.61.110",
	};
	holt_dns_probe_cfg cisco_cfg = {
		.resolver_ip = "208.67.222.123",
		.resolver_port = 53,
		.timeout_ms = 800,
		.block_on_nxdomain = 0,
		.block_ips = cisco_block_ips,
		.block_ip_count = sizeof(cisco_block_ips) / sizeof(cisco_block_ips[0]),
		.label = "cisco-dns",
		.transport = NULL,
		.transport_ud = NULL,
	};
	if (holt_filter_register_dns_probe(eng, "cisco", &cisco_cfg) == 0) {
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
	static const struct {
		const char *slug;
		const char *ip;
		int block_nx;
		const char *const *block_ips;
		size_t block_ip_count;
		const char *label;
	} extra_dns[] = {
		{ "cloudflare",    "1.1.1.3",         0, NULL,               0, "cloudflare-dns" },
		{ "cleanbrowsing", "185.228.168.168", 1, NULL,               0, "cleanbrowsing-dns" },
		{ "adguard",       "94.140.14.15",    0, adguard_block_ips,  4, "adguard-dns" },
		{ "quad9",         "9.9.9.9",         1, NULL,               0, "quad9-dns" },
		{ "controld",      "76.76.2.4",       0, NULL,               0, "controld-dns" },
		{ "ultradns",      "156.154.70.3",    0, ultradns_block_ips, 4, "ultradns-dns" },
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
		if (holt_filter_register_dns_probe(eng, extra_dns[i].slug, &cfg) == 0) {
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

	holt_filter_provider_ops deledao_ops = {
		.name = "deledao-api",
		.check = deledao_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "deledao", &deledao_ops, NULL) == 0) {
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
		.check = lanschool_probe_check,
		.destroy = NULL,
	};
	if (holt_filter_register_provider(eng, "lanschool", &lanschool_ops, NULL) == 0) {
		registered++;
	}

	const char *cdp_url = getenv("HOLT_CDP_URL");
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

	holt_filter_set_parallel(eng, 1);
	return registered;
}
