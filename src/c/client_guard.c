/*
 * src/c/client_guard.c - Holt-native client verification, extension-to-vendor mapping,
 * bot/automation scoring, replay/hold/pin/crowding state, crawler rDNS+fDNS confirmation,
 * deterministic JS proof-of-work, dual-key masked protobuf wire codec, fixed-length
 * AES-256-GCM _cv cookies, sticky daily educational covers, polymorphic gate HTML,
 * stateless HMAC-SHA256 Wisp handshake tickets, and window.HoltClient runtime JS.
 */
#include "holt/client_guard.h"
#include "internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>

// ---- Dual-key masked protobuf wire keys -------------------------------------------------------

static const uint32_t ACTIVE_WIRE_KEY[8] = {
	0x6b419f23u, 0xc82e5d17u, 0x93a7b4c1u, 0x45d18e3bu,
	0xb70f26a9u, 0x2e8c41f5u, 0xd1537a8du, 0x19f4c6e3u
};

static const uint32_t LEGACY_WIRE_KEY[8] = {
	0x5c3a8e19u, 0xd4172b6fu, 0x89f0c3a5u, 0x3174e2d1u,
	0xa6b90547u, 0x72d81f83u, 0xe04c6a9du, 0x1b9537cfu
};

// ---- In-memory thread-safe guard state --------------------------------------------------------

typedef struct nonce_slot {
	char nonce[40];
	int64_t exp_sec;
} nonce_slot;

typedef struct ip_strike_slot {
	char ip[64];
	uint32_t failures;
	int64_t window_start;
	int64_t hold_until;
} ip_strike_slot;

typedef struct pin_slot {
	char key[96];
	int permanent;
	int64_t exp_sec;
} pin_slot;

typedef struct crowd_slot {
	char tm[40];
	char principals[12][33];
	size_t count;
	int64_t last_sec;
} crowd_slot;

struct holt_guard_state {
	pthread_mutex_t mu;
	nonce_slot nonces[HOLT_GUARD_NONCE_RING_CAP];
	size_t nonce_head;
	ip_strike_slot strikes[HOLT_GUARD_IP_TABLE_CAP];
	pin_slot pins[HOLT_GUARD_PIN_TABLE_CAP];
	crowd_slot crowd[HOLT_GUARD_CROWD_TABLE_CAP];
	holt_guard_stats stats;
};

holt_guard_state *holt_guard_state_new(void) {
	holt_guard_state *st = calloc(1, sizeof(*st));
	if (!st) return NULL;
	pthread_mutex_init(&st->mu, NULL);
	return st;
}

void holt_guard_state_free(holt_guard_state *st) {
	if (!st) return;
	pthread_mutex_destroy(&st->mu);
	free(st);
}

int holt_guard_nonce_consume(holt_guard_state *st, const char *nonce, int64_t now_sec,
                             int64_t ttl_sec) {
	if (!st || !nonce || !*nonce) return 0;
	if (ttl_sec <= 0) ttl_sec = 300;
	pthread_mutex_lock(&st->mu);
	for (size_t i = 0; i < HOLT_GUARD_NONCE_RING_CAP; i++) {
		if (st->nonces[i].exp_sec > now_sec &&
		    strcmp(st->nonces[i].nonce, nonce) == 0) {
			pthread_mutex_unlock(&st->mu);
			return 0;
		}
	}
	nonce_slot *slot = &st->nonces[st->nonce_head];
	st->nonce_head = (st->nonce_head + 1u) % HOLT_GUARD_NONCE_RING_CAP;
	snprintf(slot->nonce, sizeof(slot->nonce), "%s", nonce);
	slot->exp_sec = now_sec + ttl_sec;
	pthread_mutex_unlock(&st->mu);
	return 1;
}

int holt_guard_record_failure(holt_guard_state *st, const char *ip, int is_fleet,
                              int64_t now_sec) {
	if (!st || !ip || !*ip || is_fleet) return 0;
	pthread_mutex_lock(&st->mu);
	ip_strike_slot *slot = NULL;
	ip_strike_slot *oldest = &st->strikes[0];
	for (size_t i = 0; i < HOLT_GUARD_IP_TABLE_CAP; i++) {
		if (strcmp(st->strikes[i].ip, ip) == 0) {
			slot = &st->strikes[i];
			break;
		}
		if (st->strikes[i].ip[0] == '\0' && !slot) {
			slot = &st->strikes[i];
		}
		if (st->strikes[i].window_start < oldest->window_start) {
			oldest = &st->strikes[i];
		}
	}
	if (!slot) slot = oldest;
	if (strcmp(slot->ip, ip) != 0 || now_sec - slot->window_start > HOLT_GUARD_HOLD_WINDOW_SEC) {
		snprintf(slot->ip, sizeof(slot->ip), "%s", ip);
		slot->failures = 0;
		slot->window_start = now_sec;
		slot->hold_until = 0;
	}
	slot->failures++;
	int held = 0;
	if (slot->failures >= HOLT_GUARD_HOLD_THRESHOLD) {
		if (slot->hold_until <= now_sec) {
			st->stats.ip_holds++;
		}
		slot->hold_until = now_sec + HOLT_GUARD_HOLD_DURATION_SEC;
		held = 1;
	}
	pthread_mutex_unlock(&st->mu);
	return held;
}

int holt_guard_is_ip_held(holt_guard_state *st, const char *ip, int64_t now_sec) {
	if (!st || !ip || !*ip) return 0;
	int held = 0;
	pthread_mutex_lock(&st->mu);
	for (size_t i = 0; i < HOLT_GUARD_IP_TABLE_CAP; i++) {
		if (strcmp(st->strikes[i].ip, ip) == 0) {
			held = (st->strikes[i].hold_until > now_sec) ? 1 : 0;
			break;
		}
	}
	pthread_mutex_unlock(&st->mu);
	return held;
}

void holt_guard_pin_decoy(holt_guard_state *st, const char *key, int permanent, int64_t now_sec) {
	if (!st || !key || !*key) return;
	pthread_mutex_lock(&st->mu);
	pin_slot *slot = NULL;
	pin_slot *oldest = &st->pins[0];
	for (size_t i = 0; i < HOLT_GUARD_PIN_TABLE_CAP; i++) {
		if (strcmp(st->pins[i].key, key) == 0) {
			slot = &st->pins[i];
			break;
		}
		if (st->pins[i].key[0] == '\0' && !slot) {
			slot = &st->pins[i];
		}
		if (st->pins[i].exp_sec < oldest->exp_sec) {
			oldest = &st->pins[i];
		}
	}
	if (!slot) slot = oldest;
	snprintf(slot->key, sizeof(slot->key), "%s", key);
	slot->permanent = (slot->permanent || permanent) ? 1 : 0;
	slot->exp_sec = now_sec + (int64_t)(slot->permanent ? HOLT_GUARD_PERM_DECOY_MAX_AGE
	                                                    : HOLT_GUARD_TEMP_DECOY_MAX_AGE);
	st->stats.decoy_pins++;
	pthread_mutex_unlock(&st->mu);
}

int holt_guard_is_pinned(holt_guard_state *st, const char *key, int64_t now_sec) {
	if (!st || !key || !*key) return 0;
	int res = 0;
	pthread_mutex_lock(&st->mu);
	for (size_t i = 0; i < HOLT_GUARD_PIN_TABLE_CAP; i++) {
		if (strcmp(st->pins[i].key, key) == 0) {
			if (st->pins[i].exp_sec > now_sec) {
				res = st->pins[i].permanent ? 2 : 1;
			}
			break;
		}
	}
	pthread_mutex_unlock(&st->mu);
	return res;
}

int holt_guard_crowd_record(holt_guard_state *st, const char *tm, const char *principal,
                            int64_t now_sec, size_t *distinct_out) {
	if (!st || !tm || !*tm || !principal || !*principal) return 0;
	pthread_mutex_lock(&st->mu);
	crowd_slot *slot = NULL;
	crowd_slot *oldest = &st->crowd[0];
	for (size_t i = 0; i < HOLT_GUARD_CROWD_TABLE_CAP; i++) {
		if (strcmp(st->crowd[i].tm, tm) == 0) {
			slot = &st->crowd[i];
			break;
		}
		if (st->crowd[i].tm[0] == '\0' && !slot) {
			slot = &st->crowd[i];
		}
		if (st->crowd[i].last_sec < oldest->last_sec) {
			oldest = &st->crowd[i];
		}
	}
	if (!slot) slot = oldest;
	if (strcmp(slot->tm, tm) != 0) {
		memset(slot, 0, sizeof(*slot));
		snprintf(slot->tm, sizeof(slot->tm), "%s", tm);
	}
	slot->last_sec = now_sec;
	int seen = 0;
	for (size_t i = 0; i < slot->count; i++) {
		if (strcmp(slot->principals[i], principal) == 0) {
			seen = 1;
			break;
		}
	}
	if (!seen && slot->count < 12) {
		snprintf(slot->principals[slot->count++], 33, "%s", principal);
	}
	size_t c = slot->count;
	pthread_mutex_unlock(&st->mu);
	if (distinct_out) *distinct_out = c;
	return c > HOLT_GUARD_CROWDING_LIMIT ? 1 : 0;
}

void holt_guard_stat_inc(holt_guard_state *st, int which) {
	if (!st) return;
	pthread_mutex_lock(&st->mu);
	switch (which) {
		case HOLT_GSTAT_GATE_STARTS:      st->stats.gate_starts++; break;
		case HOLT_GSTAT_GATE_PASSES:      st->stats.gate_passes++; break;
		case HOLT_GSTAT_GATE_FAILS:       st->stats.gate_fails++; break;
		case HOLT_GSTAT_DECOY_SERVES:     st->stats.decoy_serves++; break;
		case HOLT_GSTAT_DECOY_PINS:       st->stats.decoy_pins++; break;
		case HOLT_GSTAT_IP_HOLDS:         st->stats.ip_holds++; break;
		case HOLT_GSTAT_CRAWLER_CHECKS:   st->stats.crawler_checks++; break;
		case HOLT_GSTAT_CRAWLER_VERIFIED: st->stats.crawler_verified++; break;
		case HOLT_GSTAT_WISP_MINTED:      st->stats.wisp_tickets_minted++; break;
		case HOLT_GSTAT_WISP_VERIFIED:    st->stats.wisp_tickets_verified++; break;
		case HOLT_GSTAT_DETECT_CALLS:     st->stats.detect_calls++; break;
		case HOLT_GSTAT_UNBLOCKED_CALLS:  st->stats.unblocked_calls++; break;
		default: break;
	}
	pthread_mutex_unlock(&st->mu);
}

void holt_guard_stats_snapshot(holt_guard_state *st, holt_guard_stats *out) {
	memset(out, 0, sizeof(*out));
	if (!st) return;
	pthread_mutex_lock(&st->mu);
	*out = st->stats;
	pthread_mutex_unlock(&st->mu);
}

int holt_guard_stats_to_json(holt_guard_state *st, char *out, size_t out_cap) {
	holt_guard_stats s;
	holt_guard_stats_snapshot(st, &s);
	int n = snprintf(
		out, out_cap,
		"{\"gateStarts\":%llu,\"gatePasses\":%llu,\"gateFails\":%llu,"
		"\"coverServes\":%llu,\"coverPins\":%llu,\"ipHolds\":%llu,"
		"\"crawlerChecks\":%llu,\"crawlerVerified\":%llu,"
		"\"wispTicketsMinted\":%llu,\"wispTicketsVerified\":%llu,"
		"\"detectCalls\":%llu,\"unblockedCalls\":%llu}",
		(unsigned long long)s.gate_starts,
		(unsigned long long)s.gate_passes,
		(unsigned long long)s.gate_fails,
		(unsigned long long)s.decoy_serves,
		(unsigned long long)s.decoy_pins,
		(unsigned long long)s.ip_holds,
		(unsigned long long)s.crawler_checks,
		(unsigned long long)s.crawler_verified,
		(unsigned long long)s.wisp_tickets_minted,
		(unsigned long long)s.wisp_tickets_verified,
		(unsigned long long)s.detect_calls,
		(unsigned long long)s.unblocked_calls);
	return (n >= 0 && (size_t)n < out_cap) ? n : -1;
}

// ---- School-filter Chrome extension catalog ---------------------------------------------------

static const holt_guard_ext_entry GUARD_EXT_CATALOG[] = {
	{ "haldlgldplgnggkjaafhelgiaglafanh", "manifest.json", "goguardian",    "GoGuardian Student",          0, 1 },
	{ "ifinpabiejbjobcphhaomiifjibpkjlf", "manifest.json", "goguardian",    "GoGuardian Teacher",          1, 1 },
	{ "iheobagjkfklnlikgihanlhcddjoihkg", "manifest.json", "securly",       "Securly",                     1, 1 },
	{ "joflmkccibkooplaeoinecjbmdebglab", "manifest.json", "securly",       "Securly Classroom",           0, 1 },
	{ "adkcpkpghahmbopkjchobieckeoaoeem", "manifest.json", "lightspeed",    "Lightspeed Filter Agent",     1, 1 },
	{ "molgbfminhipdelmipmknlibjddljlne", "manifest.json", "lightspeed",    "Lightspeed AccessScan",       1, 1 },
	{ "jjpmjccpemllnmgiaojaocgnakpmfgjg", "manifest.json", "linewize",      "Impero / Classwize",          1, 1 },
	{ "ddfbkhpmcdbciejenfcolaaiebnjcbfc", "manifest.json", "linewize",      "Linewize",                    0, 1 },
	{ "bggfcpfjbdkhfhfmkjpbhnkhnpjjeomc", "manifest.json", "lanschool",     "LanSchool Air",               1, 1 },
	{ "jfbecfmiegcjddenjhlbhlikcbfmnafd", "manifest.json", "blocksi",       "Blocksi",                     1, 1 },
	{ "kmffehbidlalibfeklaefnckpidbodff", "manifest.json", "iboss",         "iBoss Cloud",                 0, 1 },
	{ "ifeifkfohlobcbhmlfkenopaimbmnahb", "manifest.json", "gaggle",        "Gaggle",                      0, 0 },
	{ "jbldkhfglmgeihlcaeliadhipokhocnm", "manifest.json", "smoothwall",    "Smoothwall",                  0, 0 },
	{ "lkffbjbdklhachngaoeelmcgijmlicph", "manifest.json", "sophos",        "Sophos Chrome Security",      0, 1 },
	{ "iolbmilfmmnjgokbpioleboailbcggdo", "manifest.json", "symantec",      "Norton Safe Web",             0, 1 },
	{ "hielpjjagjimpgppnopiibaefhfpbpfn", "manifest.json", "symantec",      "Symantec Browser Protection", 0, 1 },
	{ "kmpjlilnemjciohjckjadmgmicoldglf", "manifest.json", "hapara",        "Hapara Highlights",           1, 0 },
	{ "gndmhdcefbhlchkhipcnnbkcmicncehk", "manifest.json", "bark",          "Bark for Chrome",             0, 0 },
	{ "jaoebbicndkbfbceeaillbggkacffhkn", "manifest.json", "deledao",       "Deledao ActiveScan",          0, 1 },
	{ "agimnkijcaahngcdmfeangaknmldooml", "manifest.json", "contentkeeper", "ContentKeeper Agent",         0, 0 },
	{ "meflmbllfghllgbgjkhfpgbjkofkpgda", "manifest.json", "aristotlek12",  "AristotleK12 Borderless",     0, 1 },
	{ "lmhndclggkgnhlnhjhfpgbjkofkpgda", "manifest.json", "senso",         "Senso Cloud Monitor",         0, 1 },
	{ "dbpnkcjkchadgbgihmmolkjcgjkodoaf", "startup.html",  "palo",          "Prisma Browser Extension",    0, 0 },
	{ "ehldjdeaoebgafllfobddbfbfpmammmc", "manifest.json", "dyknow",        "Dyknow Cloud",                1, 0 },
	{ "becdplfalooflanipjoblcmpaekkbbhe", "manifest.json", "gopherbuddy",   "Gopher Buddy Premium",        0, 0 },
	{ "ihidolefpgnimlmgfljonacidpkmbhcl", "manifest.json", "classlink",     "ClassLink Analytics+",        0, 0 },
	{ "jgfbgkjjlonelmpenhpfeeljjlcgnkpe", "manifest.json", "classlink",     "ClassLink OneClick",          0, 0 },
};

static const size_t GUARD_EXT_COUNT = sizeof(GUARD_EXT_CATALOG) / sizeof(GUARD_EXT_CATALOG[0]);

const holt_guard_ext_entry *holt_guard_ext_catalog(size_t *count_out) {
	if (count_out) *count_out = GUARD_EXT_COUNT;
	return GUARD_EXT_CATALOG;
}

const holt_guard_ext_entry *holt_guard_ext_lookup(const char *ext_id) {
	if (!ext_id || strlen(ext_id) != 32) return NULL;
	for (size_t i = 0; i < GUARD_EXT_COUNT; i++) {
		if (strcasecmp(GUARD_EXT_CATALOG[i].ext_id, ext_id) == 0) {
			return &GUARD_EXT_CATALOG[i];
		}
	}
	return NULL;
}

int holt_guard_is_teacher_ext(const char *ext_id) {
	const holt_guard_ext_entry *e = holt_guard_ext_lookup(ext_id);
	return e ? e->is_teacher : 0;
}

size_t holt_guard_map_extensions(const char *const *ext_ids, size_t ext_count,
                                 int live_only,
                                 char vendors_out[][32], size_t max_vendors,
                                 int *teacher_detected_out) {
	size_t n = 0;
	int teacher = 0;
	for (size_t i = 0; i < ext_count; i++) {
		const holt_guard_ext_entry *e = holt_guard_ext_lookup(ext_ids[i]);
		if (!e) continue;
		if (e->is_teacher) teacher = 1;
		if (live_only && !e->has_live_probe) continue;
		int dup = 0;
		for (size_t j = 0; j < n; j++) {
			if (strcmp(vendors_out[j], e->vendor_slug) == 0) {
				dup = 1;
				break;
			}
		}
		if (!dup && n < max_vendors) {
			snprintf(vendors_out[n], 32, "%s", e->vendor_slug);
			n++;
		}
	}
	if (teacher_detected_out) *teacher_detected_out = teacher;
	return n;
}

// ---- String matching, referrer, UA, and bot-flag classifiers ----------------------------------

static int strcasestr_ascii(const char *hay, const char *needle) {
	if (!hay || !needle || !*needle) return 0;
	size_t nlen = strlen(needle);
	for (const char *p = hay; *p; p++) {
		size_t i = 0;
		while (i < nlen && p[i] &&
		       tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
			i++;
		}
		if (i == nlen) return 1;
	}
	return 0;
}

static int extract_referer_host(const char *referer, char *host_out, size_t cap) {
	if (!referer || !*referer || !host_out || cap == 0) return -1;
	const char *p = strstr(referer, "://");
	p = p ? p + 3 : referer;
	const char *slash = strpbrk(p, "/?#");
	size_t len = slash ? (size_t)(slash - p) : strlen(p);
	const char *at = memchr(p, '@', len);
	if (at) {
		len -= (size_t)(at + 1 - p);
		p = at + 1;
	}
	const char *colon = memchr(p, ':', len);
	if (colon) len = (size_t)(colon - p);
	if (len == 0 || len >= cap) return -1;
	for (size_t i = 0; i < len; i++) {
		host_out[i] = (char)tolower((unsigned char)p[i]);
	}
	host_out[len] = '\0';
	return 0;
}

static int host_matches_domain(const char *host, const char *domain) {
	size_t hlen = strlen(host);
	size_t dlen = strlen(domain);
	if (hlen == dlen) return strcasecmp(host, domain) == 0;
	if (hlen > dlen && host[hlen - dlen - 1] == '.') {
		return strcasecmp(host + hlen - dlen, domain) == 0;
	}
	return 0;
}

static const char *FILTER_VENDOR_DOMAINS[] = {
	"securly.com", "securly.io", "goguardian.com", "lightspeedsystems.com", "lsfilter.com",
	"relay.school", "catchon.com", "lsclassroom.com", "lsrelayaccess.com", "lsaccess.me", "lsurl.me",
	"bark.us", "gaggle.net", "linewize.net", "linewize.com", "familyzone.com",
	"contentkeeper.com", "blocksi.net", "appcontext.app",
	"iboss.com", "ibosscloud.com", "ibossgov.com", "myiboss.net", "ibosstest.com",
	"hapara.com", "lanschool.com", "lenovosoftware.com", "stone-ware.com",
	"deledao.com", "aristotleinsight.com", "smoothwall.com",
	"fortiguard.com", "fortinet.net", "brightcloud.com", "zscaler.com",
	"cisco.com", "opendns.com", "opendnstest.com", "checkumbrella.com", "internetbadguys.com", "umbrella.com",
	"paloaltonetworks.com", "classifier.talon-sec.com", "classifier-auf.talon-sec.com",
	"studentontask.com", "imperosoftware.com", "imtlazarus.com", "interclasscloud.com",
	"loilonote.app", "loilo.tv", "mobileguardian.com", "classroom.cloud", "netsupportsoftware.com",
	"analytics-events.apis.classlink.com", "analytics-log.classlink.io",
	"site.com"
};

int holt_guard_is_filter_vendor_referer(const char *referer) {
	char host[256];
	if (extract_referer_host(referer, host, sizeof(host)) != 0) return 0;
	size_t n = sizeof(FILTER_VENDOR_DOMAINS) / sizeof(FILTER_VENDOR_DOMAINS[0]);
	for (size_t i = 0; i < n; i++) {
		if (host_matches_domain(host, FILTER_VENDOR_DOMAINS[i])) return 1;
	}
	return 0;
}

int holt_guard_is_permanent_decoy_referer(const char *referer) {
	char host[256];
	if (extract_referer_host(referer, host, sizeof(host)) != 0) return 0;
	return host_matches_domain(host, "site.com");
}

static const char *SCRAPER_UA_TOKENS[] = {
	"curl", "wget", "python-requests", "python-urllib", "aiohttp", "httpx",
	"go-http-client", "java/", "okhttp", "axios", "node-fetch", "undici",
	"got/", "libwww-perl", "scrapy", "headlesschrome", "phantomjs", "slimerjs",
	"playwright", "puppeteer", "selenium", "webdriver", "cypress", "electron/",
	"ahrefsbot", "semrushbot", "mj12bot", "dotbot", "petalbot", "bytespider",
	"gptbot", "claudebot", "ccbot", "facebookexternalhit", "twitterbot",
	"discordbot", "slackbot", "whatsapp", "telegrambot",
	"mediapartners-google", "googlebot", "bingbot", "yandexbot", "baiduspider",
	"duckduckbot"
};

int holt_guard_is_obvious_scraper_ua(const char *ua) {
	if (!ua || !*ua) return 0;
	size_t n = sizeof(SCRAPER_UA_TOKENS) / sizeof(SCRAPER_UA_TOKENS[0]);
	for (size_t i = 0; i < n; i++) {
		if (strcasestr_ascii(ua, SCRAPER_UA_TOKENS[i])) return 1;
	}
	return 0;
}

int holt_guard_ua_family(const char *ua, char *out, size_t cap) {
	if (!out || cap < 16) return -1;
	const char *s = ua ? ua : "";
	const char *browser =
		strcasestr_ascii(s, "Edg/") ? "edge" :
		strcasestr_ascii(s, "OPR/") ? "opera" :
		strcasestr_ascii(s, "Firefox/") ? "ff" :
		(strcasestr_ascii(s, "Chrome/") || strcasestr_ascii(s, "CriOS/")) ? "cr" :
		strcasestr_ascii(s, "Safari/") ? "sf" : "other";
	const char *os =
		strcasestr_ascii(s, "CrOS") ? "cros" :
		(strcasestr_ascii(s, "iPhone") || strcasestr_ascii(s, "iPad") || strcasestr_ascii(s, "iPod")) ? "ios" :
		strcasestr_ascii(s, "Android") ? "and" :
		strcasestr_ascii(s, "Windows") ? "win" :
		(strcasestr_ascii(s, "Macintosh") || strcasestr_ascii(s, "Mac OS X")) ? "mac" :
		strcasestr_ascii(s, "Linux") ? "lin" : "other";
	int n = snprintf(out, cap, "%s|%s", browser, os);
	return (n >= 0 && (size_t)n < cap) ? 0 : -1;
}

static const struct {
	uint32_t bit;
	const char *name;
	int weight;
} BOT_FLAG_TABLE[] = {
	{ HOLT_GBOT_WEBDRIVER,           "webdriver",             40 },
	{ HOLT_GBOT_HEADLESS_UA,         "headless_ua",           35 },
	{ HOLT_GBOT_AUTOMATION_GLOBALS,  "automation_globals",    35 },
	{ HOLT_GBOT_MISSING_CHROME_OBJ,  "missing_chrome_obj",    20 },
	{ HOLT_GBOT_ZERO_PLUGINS_LANGS,  "zero_plugins_or_langs", 15 },
	{ HOLT_GBOT_SOFTWARE_WEBGL,      "software_webgl",        15 },
	{ HOLT_GBOT_ZERO_VIEWPORT,       "zero_viewport",         15 },
	{ HOLT_GBOT_TAMPERED_PROTOTYPE,  "tampered_prototype",    25 },
	{ HOLT_GBOT_PERMISSIONS_ANOMALY, "permissions_anomaly",   20 },
	{ HOLT_GBOT_TIMING_ANOMALY,      "timing_anomaly",        15 },
};

int holt_guard_bot_score(uint32_t mask) {
	int score = 0;
	size_t n = sizeof(BOT_FLAG_TABLE) / sizeof(BOT_FLAG_TABLE[0]);
	for (size_t i = 0; i < n; i++) {
		if (mask & BOT_FLAG_TABLE[i].bit) score += BOT_FLAG_TABLE[i].weight;
	}
	return score > 100 ? 100 : score;
}

const char *holt_guard_risk_level(int score, int teacher_or_ref) {
	if (teacher_or_ref || score >= 70) return "critical";
	if (score >= 40) return "high";
	if (score >= 15) return "medium";
	return "low";
}

size_t holt_guard_bot_flag_names(uint32_t mask, const char **names_out, size_t cap) {
	size_t out_n = 0;
	size_t n = sizeof(BOT_FLAG_TABLE) / sizeof(BOT_FLAG_TABLE[0]);
	for (size_t i = 0; i < n && out_n < cap; i++) {
		if (mask & BOT_FLAG_TABLE[i].bit) {
			names_out[out_n++] = BOT_FLAG_TABLE[i].name;
		}
	}
	return out_n;
}

void holt_guard_evaluate_detection(const char *const *ext_ids, size_t ext_count,
                                   uint32_t bot_flags,
                                   const char *referer,
                                   const char *user_agent,
                                   const char *accept_language,
                                   const char *sec_fetch_mode,
                                   holt_guard_detect_result *out) {
	memset(out, 0, sizeof(*out));
	out->bot_flags = bot_flags;
	out->bot_score = holt_guard_bot_score(bot_flags);
	out->filter_vendor_referer = holt_guard_is_filter_vendor_referer(referer);
	out->permanent_decoy_referer = holt_guard_is_permanent_decoy_referer(referer);
	out->scraper_ua = holt_guard_is_obvious_scraper_ua(user_agent);

	// Browser navigation missing Accept-Language is a weak headless/script signal.
	if (user_agent && strcasestr_ascii(user_agent, "Mozilla/") &&
	    (!accept_language || !*accept_language) &&
	    (sec_fetch_mode && strcasecmp(sec_fetch_mode, "navigate") == 0)) {
		out->header_anomaly = 1;
		if (out->bot_score <= 85) out->bot_score += 15;
	}

	for (size_t i = 0; i < ext_count; i++) {
		const holt_guard_ext_entry *e = holt_guard_ext_lookup(ext_ids[i]);
		if (!e) continue;
		int dup_ext = 0;
		for (size_t j = 0; j < out->detected_ext_count; j++) {
			if (strcasecmp(out->detected_exts[j], e->ext_id) == 0) {
				dup_ext = 1;
				break;
			}
		}
		if (!dup_ext && out->detected_ext_count < 32) {
			snprintf(out->detected_exts[out->detected_ext_count++], 33, "%s", e->ext_id);
		}
	}

	out->vendor_count = holt_guard_map_extensions(
		ext_ids, ext_count, 0, out->vendors, 24, &out->teacher_detected);

	int hard_ref = (out->teacher_detected || out->filter_vendor_referer ||
	                out->permanent_decoy_referer || out->scraper_ua);
	out->decoy_recommended = (hard_ref || out->bot_score >= 40) ? 1 : 0;
	out->risk_level = holt_guard_risk_level(out->bot_score, hard_ref);
	out->recommended_action = out->decoy_recommended ? "cover"
	                        : (out->bot_score >= 15 ? "challenge" : "allow");
}

// ---- Verified search-crawler rDNS + fDNS check ------------------------------------------------

static const struct {
	const char *ua_token;
	const char *name;
	const char *suffixes[2];
} CRAWLER_RULES[] = {
	{ "Googlebot",             "googlebot",  { ".googlebot.com", ".google.com" } },
	{ "Mediapartners-Google",  "googlebot",  { ".googlebot.com", ".google.com" } },
	{ "AdsBot-Google",         "googlebot",  { ".googlebot.com", ".google.com" } },
	{ "Google-InspectionTool", "googlebot",  { ".googlebot.com", ".google.com" } },
	{ "bingbot",               "bingbot",    { ".search.msn.com", NULL } },
	{ "msnbot",                "bingbot",    { ".search.msn.com", NULL } },
	{ "BingPreview",           "bingbot",    { ".search.msn.com", NULL } },
	{ "DuckDuckBot",           "duckduckgo", { ".duckduckgo.com", NULL } },
	{ "Applebot",              "applebot",   { ".applebot.apple.com", NULL } },
};

static int default_ptr_lookup(void *ud, const char *ip, char *host_out, size_t host_cap) {
	(void)ud;
	struct addrinfo hints;
	struct addrinfo *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_flags = AI_NUMERICHOST;
	if (getaddrinfo(ip, NULL, &hints, &res) != 0 || !res) return -1;
	int rc = getnameinfo(res->ai_addr, res->ai_addrlen, host_out, (socklen_t)host_cap,
	                     NULL, 0, NI_NAMEREQD);
	freeaddrinfo(res);
	return rc == 0 ? 0 : -1;
}

static int default_fwd_match(void *ud, const char *hostname, const char *expected_ip) {
	(void)ud;
	struct addrinfo hints;
	struct addrinfo *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	if (getaddrinfo(hostname, NULL, &hints, &res) != 0 || !res) return 0;
	int matched = 0;
	for (struct addrinfo *p = res; p; p = p->ai_next) {
		char buf[INET6_ADDRSTRLEN];
		void *addr = NULL;
		if (p->ai_family == AF_INET) {
			addr = &((struct sockaddr_in *)p->ai_addr)->sin_addr;
		} else if (p->ai_family == AF_INET6) {
			addr = &((struct sockaddr_in6 *)p->ai_addr)->sin6_addr;
		}
		if (addr && inet_ntop(p->ai_family, addr, buf, sizeof(buf)) != NULL) {
			if (strcasecmp(buf, expected_ip) == 0) {
				matched = 1;
				break;
			}
		}
	}
	freeaddrinfo(res);
	return matched;
}

static int host_ends_with_ci(const char *host, const char *suffix) {
	if (!host || !suffix) return 0;
	size_t hlen = strlen(host);
	size_t slen = strlen(suffix);
	if (hlen < slen) return 0;
	return strcasecmp(host + hlen - slen, suffix) == 0;
}

void holt_guard_verify_crawler(const char *ua, const char *ip,
                               const holt_guard_dns_ops *dns_ops,
                               holt_guard_crawler_result *out) {
	memset(out, 0, sizeof(*out));
	if (!ua || !*ua || !ip || !*ip) {
		snprintf(out->reason, sizeof(out->reason), "missing_input");
		return;
	}
	int rule_idx = -1;
	size_t rn = sizeof(CRAWLER_RULES) / sizeof(CRAWLER_RULES[0]);
	for (size_t i = 0; i < rn; i++) {
		if (strcasestr_ascii(ua, CRAWLER_RULES[i].ua_token)) {
			rule_idx = (int)i;
			break;
		}
	}
	if (rule_idx < 0) {
		snprintf(out->reason, sizeof(out->reason), "not_crawler_ua");
		return;
	}
	out->matched_ua = 1;
	snprintf(out->crawler_name, sizeof(out->crawler_name), "%s", CRAWLER_RULES[rule_idx].name);

	int (*ptr_fn)(void *, const char *, char *, size_t) =
		(dns_ops && dns_ops->ptr_lookup) ? dns_ops->ptr_lookup : default_ptr_lookup;
	int (*fwd_fn)(void *, const char *, const char *) =
		(dns_ops && dns_ops->fwd_match) ? dns_ops->fwd_match : default_fwd_match;
	void *ud = dns_ops ? dns_ops->ud : NULL;

	if (ptr_fn(ud, ip, out->ptr_host, sizeof(out->ptr_host)) != 0 || !out->ptr_host[0]) {
		snprintf(out->reason, sizeof(out->reason), "ptr_failed");
		return;
	}
	int suffix_ok = 0;
	for (int j = 0; j < 2; j++) {
		const char *suf = CRAWLER_RULES[rule_idx].suffixes[j];
		if (suf && host_ends_with_ci(out->ptr_host, suf)) {
			suffix_ok = 1;
			break;
		}
	}
	if (!suffix_ok) {
		snprintf(out->reason, sizeof(out->reason), "ptr_suffix_mismatch");
		return;
	}
	if (!fwd_fn(ud, out->ptr_host, ip)) {
		snprintf(out->reason, sizeof(out->reason), "fwd_mismatch");
		return;
	}
	out->verified = 1;
	snprintf(out->reason, sizeof(out->reason), "verified");
}

// ---- Deterministic JS execution proof-of-work -------------------------------------------------

static void digest_to_hex(const uint8_t d[32], char hex[65]) {
	static const char HEX[] = "0123456789abcdef";
	for (int i = 0; i < 32; i++) {
		hex[i * 2] = HEX[(d[i] >> 4) & 0x0fu];
		hex[i * 2 + 1] = HEX[d[i] & 0x0fu];
	}
	hex[64] = '\0';
}

int holt_guard_compute_proof(const char *nonce, const char *salt, uint32_t rounds,
                             const char *tm, uint32_t bot_mask, const char *build_salt,
                             char out_hex[33]) {
	if (!nonce || !salt || !tm || !out_hex) return -1;
	if (rounds < 1u) rounds = 1u;
	if (rounds > 20000u) rounds = 20000u;
	const char *bs = (build_salt && *build_salt) ? build_salt : "hg-proof-v2-active";
	char seed[512];
	int sn = snprintf(seed, sizeof(seed), "%s|%s|%s|%s|%u", bs, nonce, salt, tm, bot_mask);
	if (sn < 0 || (size_t)sn >= sizeof(seed)) return -1;
	uint8_t digest[32];
	holt_sha256((const uint8_t *)seed, (size_t)sn, digest);
	char acc[65];
	digest_to_hex(digest, acc);
	for (uint32_t i = 0; i < rounds; i++) {
		char step[256];
		int ln = snprintf(step, sizeof(step), "%s:%u:%s", acc, i, salt);
		if (ln < 0 || (size_t)ln >= sizeof(step)) return -1;
		holt_sha256((const uint8_t *)step, (size_t)ln, digest);
		digest_to_hex(digest, acc);
	}
	memcpy(out_hex, acc, 32);
	out_hex[32] = '\0';
	return 0;
}

// ---- Masked Protobuf wire codec ---------------------------------------------------------------

static inline uint32_t rotl32(uint32_t v, unsigned n) {
	return (v << n) | (v >> (32u - n));
}

static inline uint32_t load_le32(const uint8_t *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wire_init(const uint8_t salt[16], uint32_t domain, int legacy, uint32_t st[5]) {
	const uint32_t *K = legacy ? LEGACY_WIRE_KEY : ACTIVE_WIRE_KEY;
	uint32_t s0 = K[0] ^ load_le32(salt + 0) ^ (domain * 0x9e3779b1u);
	uint32_t s1 = K[1] ^ load_le32(salt + 4) ^ K[4];
	uint32_t s2 = K[2] ^ load_le32(salt + 8) ^ K[5];
	uint32_t s3 = K[3] ^ load_le32(salt + 12) ^ K[6];
	uint32_t w = K[7] ^ ((domain + 23u) * 0x85ebca6bu);
	for (int i = 0; i < 20; i++) {
		s0 += s1;
		s3 = rotl32(s3 ^ s0, 16);
		s2 += s3;
		s1 = rotl32(s1 ^ s2, 12);
		s0 += s1 + w;
		s3 = rotl32(s3 ^ s0, 8);
		s2 += s3;
		s1 = rotl32(s1 ^ s2, 7);
		w += 0x9e3779b9u;
	}
	if ((s0 | s1 | s2 | s3) == 0u) s0 = 0x6d2b79f5u;
	st[0] = s0; st[1] = s1; st[2] = s2; st[3] = s3; st[4] = w;
}

void holt_guard_wire_mask(const uint8_t *in, uint8_t *out, size_t len,
                          const uint8_t salt[16], uint32_t domain, int legacy) {
	uint32_t st[5];
	wire_init(salt, domain, legacy, st);
	uint32_t s0 = st[0], s1 = st[1], s2 = st[2], s3 = st[3], w = st[4];
	for (size_t i = 0; i < len; i += 4) {
		w += 0x9e3779b9u;
		uint32_t ks = (rotl32(s1 * 5u, 7) * 9u) ^ w;
		uint32_t t = s1 << 9;
		s2 ^= s0;
		s3 ^= s1;
		s1 ^= s2;
		s0 ^= s3;
		s2 ^= t;
		s3 = rotl32(s3, 11);
		out[i] = (uint8_t)(in[i] ^ (ks & 0xffu));
		if (i + 1 < len) out[i + 1] = (uint8_t)(in[i + 1] ^ ((ks >> 8) & 0xffu));
		if (i + 2 < len) out[i + 2] = (uint8_t)(in[i + 2] ^ ((ks >> 16) & 0xffu));
		if (i + 3 < len) out[i + 3] = (uint8_t)(in[i + 3] ^ ((ks >> 24) & 0xffu));
	}
}

uint32_t holt_guard_wire_tag32(const uint8_t *plain, size_t len,
                               const uint8_t salt[16], uint32_t domain, int legacy) {
	uint32_t st[5];
	wire_init(salt, domain ^ 0x5au, legacy, st);
	uint32_t h = st[0] ^ ((uint32_t)len * 0x85ebca6bu);
	for (size_t i = 0; i < len; i++) {
		h = (h ^ plain[i]) * 0x01000193u;
	}
	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	return h ^ st[1] ^ st[2] ^ st[3];
}

static int pb_put_varint(uint8_t *buf, size_t cap, size_t *pos, uint64_t v) {
	while (v >= 0x80u) {
		if (*pos >= cap) return -1;
		buf[(*pos)++] = (uint8_t)((v & 0x7fu) | 0x80u);
		v >>= 7;
	}
	if (*pos >= cap) return -1;
	buf[(*pos)++] = (uint8_t)(v & 0x7fu);
	return 0;
}

static int pb_put_bytes(uint8_t *buf, size_t cap, size_t *pos, uint32_t field,
                        const uint8_t *data, size_t len) {
	if (pb_put_varint(buf, cap, pos, ((uint64_t)field << 3) | 2u) != 0) return -1;
	if (pb_put_varint(buf, cap, pos, (uint64_t)len) != 0) return -1;
	if (*pos + len > cap) return -1;
	if (len > 0) memcpy(buf + *pos, data, len);
	*pos += len;
	return 0;
}

static int pb_get_varint(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out) {
	uint64_t r = 0;
	unsigned shift = 0;
	for (int i = 0; i < 10; i++) {
		if (*pos >= len) return -1;
		uint8_t x = buf[(*pos)++];
		r |= (uint64_t)(x & 0x7fu) << shift;
		if ((x & 0x80u) == 0u) {
			*out = r;
			return 0;
		}
		shift += 7u;
	}
	return -1;
}

int holt_guard_wire_wrap(const uint8_t *plain, size_t plain_len,
                         uint32_t domain, int legacy,
                         const uint8_t salt[16], const uint8_t *pad, size_t pad_len,
                         uint64_t ts_ms,
                         uint8_t *out, size_t out_cap) {
	uint8_t *blob = NULL;
	if (plain_len > 0) {
		blob = malloc(plain_len);
		if (!blob) return -1;
		holt_guard_wire_mask(plain, blob, plain_len, salt, domain, legacy);
	}
	uint32_t seq = holt_guard_wire_tag32(plain, plain_len, salt, domain, legacy);
	size_t pos = 0;
	int ok = 0;
	if (pb_put_varint(out, out_cap, &pos, (1u << 3) | 0u) == 0 &&
	    pb_put_varint(out, out_cap, &pos, HOLT_GUARD_WIRE_VER) == 0 &&
	    pb_put_bytes(out, out_cap, &pos, 2u, salt, 16) == 0 &&
	    pb_put_bytes(out, out_cap, &pos, 3u, blob, plain_len) == 0 &&
	    pb_put_varint(out, out_cap, &pos, (4u << 3) | 0u) == 0 &&
	    pb_put_varint(out, out_cap, &pos, ts_ms) == 0 &&
	    pb_put_varint(out, out_cap, &pos, (5u << 3) | 0u) == 0 &&
	    pb_put_varint(out, out_cap, &pos, (uint64_t)seq) == 0 &&
	    pb_put_bytes(out, out_cap, &pos, 6u, pad, pad_len) == 0) {
		ok = 1;
	}
	free(blob);
	return ok ? (int)pos : -1;
}

int holt_guard_wire_unwrap(const uint8_t *raw, size_t raw_len,
                           uint32_t domain, int legacy,
                           uint8_t *plain_out, size_t plain_cap) {
	size_t pos = 0;
	uint64_t ver = 0;
	const uint8_t *salt = NULL;
	size_t salt_len = 0;
	const uint8_t *blob = NULL;
	size_t blob_len = 0;
	int have_seq = 0;
	uint32_t seq = 0;

	while (pos < raw_len) {
		uint64_t tag = 0;
		if (pb_get_varint(raw, raw_len, &pos, &tag) != 0) return -1;
		uint64_t f = tag >> 3;
		uint64_t w = tag & 7u;
		if (f == 1 && w == 0) {
			if (pb_get_varint(raw, raw_len, &pos, &ver) != 0) return -1;
		} else if (f == 2 && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(raw, raw_len, &pos, &l) != 0 || pos + l > raw_len) return -1;
			salt = raw + pos;
			salt_len = (size_t)l;
			pos += (size_t)l;
		} else if (f == 3 && w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(raw, raw_len, &pos, &l) != 0 || pos + l > raw_len) return -1;
			blob = raw + pos;
			blob_len = (size_t)l;
			pos += (size_t)l;
		} else if (f == 5 && w == 0) {
			uint64_t sv = 0;
			if (pb_get_varint(raw, raw_len, &pos, &sv) != 0) return -1;
			seq = (uint32_t)(sv & 0xffffffffu);
			have_seq = 1;
		} else if (w == 0) {
			uint64_t dummy = 0;
			if (pb_get_varint(raw, raw_len, &pos, &dummy) != 0) return -1;
		} else if (w == 1) {
			if (pos + 8 > raw_len) return -1;
			pos += 8;
		} else if (w == 2) {
			uint64_t l = 0;
			if (pb_get_varint(raw, raw_len, &pos, &l) != 0 || pos + l > raw_len) return -1;
			pos += (size_t)l;
		} else if (w == 5) {
			if (pos + 4 > raw_len) return -1;
			pos += 4;
		} else {
			return -1;
		}
	}

	if (ver != HOLT_GUARD_WIRE_VER || !salt || salt_len != 16 || !blob || !have_seq) return -1;
	if (blob_len > plain_cap) return -1;
	holt_guard_wire_mask(blob, plain_out, blob_len, salt, domain, legacy);
	if (holt_guard_wire_tag32(plain_out, blob_len, salt, domain, legacy) != seq) return -1;
	return (int)blob_len;
}

// ---- AEAD _cv cookies (AES-256-GCM via OpenSSL EVP) -------------------------------------------

static void derive_domain_key(const char *secret, const char *domain, uint8_t key_out[32]) {
	holt_hmac_sha256((const uint8_t *)secret, strlen(secret),
	                 (const uint8_t *)domain, strlen(domain), key_out);
}

static void ua_hash_bytes(const char *ua, const uint8_t key[32], uint8_t out8[8]) {
	char fam[32];
	char msg[48];
	uint8_t digest[32];
	if (holt_guard_ua_family(ua, fam, sizeof(fam)) != 0) {
		snprintf(fam, sizeof(fam), "other|other");
	}
	int n = snprintf(msg, sizeof(msg), "ua:%s", fam);
	holt_hmac_sha256(key, 32, (const uint8_t *)msg, (size_t)(n > 0 ? n : 0), digest);
	memcpy(out8, digest, 8);
}

int holt_guard_read_cv_cookie(const char *cookie_header, char *val_out, size_t val_cap) {
	if (!cookie_header || !*cookie_header || !val_out || val_cap == 0) return -1;
	const char *p = cookie_header;
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == ';') p++;
		if (!*p) break;
		const char *eq = strchr(p, '=');
		const char *semi = strchr(p, ';');
		if (!eq || (semi && semi < eq)) {
			if (!semi) break;
			p = semi + 1;
			continue;
		}
		size_t nlen = (size_t)(eq - p);
		while (nlen > 0 && (p[nlen - 1] == ' ' || p[nlen - 1] == '\t')) nlen--;
		if (nlen == 3 && strncmp(p, "_cv", 3) == 0) {
			const char *v = eq + 1;
			while (*v == ' ' || *v == '\t') v++;
			const char *vend = semi ? semi : (v + strlen(v));
			while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
			size_t vlen = (size_t)(vend - v);
			if (vlen == 0 || vlen >= val_cap) return -1;
			memcpy(val_out, v, vlen);
			val_out[vlen] = '\0';
			return 0;
		}
		if (!semi) break;
		p = semi + 1;
	}
	return -1;
}

int holt_guard_seal_cv_cookie(const char *secret, uint8_t kind, uint32_t exp_sec,
                              const char *user_agent, char *val_out, size_t val_cap) {
	if (!secret || !*secret || !val_out || val_cap < 88) return -1;
	uint8_t key[32];
	derive_domain_key(secret, "holt-cv-v3", key);

	uint8_t iv[12];
	uint8_t plain[HOLT_GUARD_COOKIE_PLAIN_LEN];
	if (holt_rand_bytes(iv, sizeof(iv)) != 0) {
		holt_secure_zero(key, sizeof(key));
		return -1;
	}
	plain[0] = kind;
	plain[1] = (uint8_t)(exp_sec >> 24);
	plain[2] = (uint8_t)(exp_sec >> 16);
	plain[3] = (uint8_t)(exp_sec >> 8);
	plain[4] = (uint8_t)(exp_sec);
	ua_hash_bytes(user_agent, key, plain + 5);
	if (holt_rand_bytes(plain + 13, HOLT_GUARD_COOKIE_PLAIN_LEN - 13) != 0) {
		holt_secure_zero(key, sizeof(key));
		holt_secure_zero(plain, sizeof(plain));
		return -1;
	}

	uint8_t raw[1 + 12 + HOLT_GUARD_COOKIE_PLAIN_LEN + 16];
	uint8_t aad[1] = { HOLT_GUARD_COOKIE_VERSION };
	raw[0] = HOLT_GUARD_COOKIE_VERSION;
	memcpy(raw + 1, iv, 12);
	holt_chacha20poly1305_seal(key, iv, aad, sizeof(aad),
	                           plain, sizeof(plain), raw + 13);
	holt_secure_zero(key, sizeof(key));
	holt_secure_zero(plain, sizeof(plain));
	return holt_b64url_encode(raw, sizeof(raw), val_out, val_cap) >= 0 ? 0 : -1;
}

int holt_guard_open_cv_cookie(const char *secret, const char *val,
                              const char *user_agent, int64_t now_sec,
                              uint8_t *kind_out, uint32_t *exp_sec_out) {
	if (!secret || !*secret || !val || !*val || strlen(val) > 256 || strchr(val, '.')) return -1;
	uint8_t raw[1 + 12 + HOLT_GUARD_COOKIE_PLAIN_LEN + 16];
	int rlen = holt_b64url_decode(val, strlen(val), raw, sizeof(raw));
	if (rlen != (int)sizeof(raw) || raw[0] != HOLT_GUARD_COOKIE_VERSION) return -1;

	uint8_t key[32];
	derive_domain_key(secret, "holt-cv-v3", key);
	uint8_t aad[1] = { HOLT_GUARD_COOKIE_VERSION };
	uint8_t plain[HOLT_GUARD_COOKIE_PLAIN_LEN];
	int ok = (holt_chacha20poly1305_open(key, raw + 1, aad, sizeof(aad),
	                                     raw + 13, HOLT_GUARD_COOKIE_PLAIN_LEN, plain) == 0);
	if (ok) {
		uint8_t kind = plain[0];
		uint32_t exp_sec = ((uint32_t)plain[1] << 24) | ((uint32_t)plain[2] << 16) |
		                   ((uint32_t)plain[3] << 8) | (uint32_t)plain[4];
		if (kind != HOLT_GUARD_COOKIE_KIND_PASS &&
		    kind != HOLT_GUARD_COOKIE_KIND_DTEMP &&
		    kind != HOLT_GUARD_COOKIE_KIND_DPERM) {
			ok = 0;
		} else if ((int64_t)exp_sec <= now_sec) {
			ok = 0;
		} else if (user_agent != NULL) {
			uint8_t want_ua[8];
			ua_hash_bytes(user_agent, key, want_ua);
			if (!holt_ct_equal(plain + 5, want_ua, 8)) ok = 0;
		}
		if (ok) {
			if (kind_out) *kind_out = kind;
			if (exp_sec_out) *exp_sec_out = exp_sec;
		}
	}
	holt_secure_zero(key, sizeof(key));
	holt_secure_zero(plain, sizeof(plain));
	return ok ? 0 : -1;
}

int holt_guard_format_pass_cookie(const char *secret, const char *user_agent,
                                  uint32_t hours, int64_t now_sec,
                                  char *hdr_out, size_t hdr_cap) {
	uint32_t max_age = hours > 0 ? hours * 3600u : 24u * 3600u;
	if (max_age < 60u) max_age = 60u;
	uint32_t exp_sec = (uint32_t)(now_sec + (int64_t)max_age);
	char val[128];
	if (holt_guard_seal_cv_cookie(secret, HOLT_GUARD_COOKIE_KIND_PASS, exp_sec,
	                              user_agent, val, sizeof(val)) != 0) {
		return -1;
	}
	int n = snprintf(hdr_out, hdr_cap,
	                 "_cv=%s; Path=/; Max-Age=%u; HttpOnly; Secure; SameSite=None; Partitioned",
	                 val, max_age);
	return (n >= 0 && (size_t)n < hdr_cap) ? 0 : -1;
}

int holt_guard_format_decoy_cookie(const char *secret, const char *user_agent,
                                   int permanent, int64_t now_sec,
                                   char *hdr_out, size_t hdr_cap) {
	uint32_t max_age = permanent ? HOLT_GUARD_PERM_DECOY_MAX_AGE : HOLT_GUARD_TEMP_DECOY_MAX_AGE;
	uint8_t kind = permanent ? HOLT_GUARD_COOKIE_KIND_DPERM : HOLT_GUARD_COOKIE_KIND_DTEMP;
	uint32_t exp_sec = (uint32_t)(now_sec + (int64_t)max_age);
	char val[128];
	if (holt_guard_seal_cv_cookie(secret, kind, exp_sec, user_agent, val, sizeof(val)) != 0) {
		return -1;
	}
	int n = snprintf(hdr_out, hdr_cap,
	                 "_cv=%s; Path=/; Max-Age=%u; HttpOnly; Secure; SameSite=None; Partitioned",
	                 val, max_age);
	return (n >= 0 && (size_t)n < hdr_cap) ? 0 : -1;
}

// ---- Sticky daily educational covers & polymorphic gate HTML ----------------------------------

static const holt_guard_edu_cover EDU_COVERS[4] = {
	{
		"ap-bio-cell-energetics",
		"Cellular Energetics & ATP Synthesis - Study Guide",
		"AP Biology - Unit 3",
		"Structured review notes covering enzyme catalysis, cellular respiration, oxidative phosphorylation, and photosynthetic light reactions.",
		{
			"Explain how enzymes lower activation energy and how pH, temperature, and competitive inhibitors alter reaction velocity.",
			"Trace carbon and electron flow across glycolysis, pyruvate oxidation, the citric acid cycle, and the electron transport chain.",
			"Compare chemiosmosis across mitochondrial inner membranes and chloroplast thylakoid membranes."
		},
		"1. Enzyme Kinetics and Regulation",
		"Enzymes are biological catalysts that stabilize the transition state of biochemical reactions without being consumed. Allosteric effectors bind outside the active site to shift quaternary conformation between tense (T) and relaxed (R) states, enabling feedback inhibition along multi-step metabolic pathways.",
		"2. Aerobic Respiration and Proton Gradients",
		"Complete oxidation of one glucose molecule yields NADH and FADH2 electron carriers that donate high-energy electrons to inner mitochondrial complexes I-IV. Proton pumping into the intermembrane space establishes an electrochemical proton-motive force that drives ATP synthase.",
		{ "Chemiosmosis", "Allosteric Site", "Photophosphorylation" },
		{
			"Coupling of proton diffusion down an electrochemical gradient to ATP synthesis.",
			"Regulatory binding region distinct from an enzyme's catalytic active site.",
			"Light-driven ATP generation during the thylakoid electron transport reactions."
		},
		{
			"How does an uncoupling agent that increases inner-membrane proton permeability affect oxygen consumption and ATP yield?",
			"Why does fermentation regenerate NAD+ even though it produces no additional ATP beyond glycolysis?"
		}
	},
	{
		"world-history-maritime-empires",
		"Early Modern Maritime Networks (1450-1750) - Review Notes",
		"AP World History - Unit 4",
		"Comparative overview of transoceanic trade routes, navigational innovations, mercantilist policy, and ecological exchange.",
		{
			"Analyze how cartography, lateen sails, and astronomical instruments expanded transoceanic navigation.",
			"Evaluate the economic effects of silver flows connecting Potosi, Manila, and Ming taxation.",
			"Explain demographic and agricultural consequences of the Columbian Exchange across Afro-Eurasia and the Americas."
		},
		"1. Navigational Technology and State Sponsorship",
		"Cross-cultural diffusion of the magnetic compass, astrolabe, and sternpost rudder allowed Iberian and later Dutch and English mariners to chart monsoon and trade-wind gyres systematically. Chartered joint-stock companies pooled private capital while exercising state-backed trade monopolies.",
		"2. Global Silver Circulation and Mercantilism",
		"Single-Whip tax reforms in Ming China created sustained global demand for silver bullion. Spanish galleons carried American silver across the Pacific from Acapulco to Manila in exchange for silk, porcelain, and lacquerware, binding regional economies into a single bullion market.",
		{ "Mercantilism", "Joint-Stock Company", "Columbian Exchange" },
		{
			"Economic doctrine emphasizing favorable trade balances and bullion accumulation.",
			"Chartered enterprise sharing maritime risk and profits across multiple investors.",
			"Hemispheric transfer of crops, livestock, pathogens, and populations after 1492."
		},
		{
			"Compare how Portuguese trading-post empires in the Indian Ocean differed from Spanish territorial administration in the Americas.",
			"In what ways did New World staple crops alter population trajectories in Europe and East Asia?"
		}
	},
	{
		"calculus-fundamental-theorem",
		"Riemann Sums & The Fundamental Theorem of Calculus - Notes",
		"AP Calculus AB - Unit 6",
		"Core definitions, accumulation functions, definite integral properties, and substitution techniques for single-variable calculus.",
		{
			"Approximate definite integrals using left, right, midpoint, and trapezoidal Riemann sums.",
			"Apply both parts of the Fundamental Theorem of Calculus to differentiate accumulation functions and evaluate definite integrals.",
			"Use u-substitution to transform composite integrands and update definite integration bounds."
		},
		"1. Accumulation Functions and Continuity",
		"If f is continuous on [a, b], then the accumulation function F(x) = integral from a to x of f(t) dt is continuous on [a, b] and differentiable on (a, b) with F'(x) = f(x). Combining this relation with the Chain Rule handles variable upper and lower bounds.",
		"2. Net Change and Definite Integration",
		"The definite integral of a rate of change over [a, b] equals the net change in the underlying quantity: F(b) - F(a). Distinguishing total distance traveled from net displacement requires integrating the absolute value of velocity.",
		{ "Riemann Sum", "Antiderivative", "Net Change Theorem" },
		{
			"Finite partition approximation of signed area beneath a curve on a closed interval.",
			"A function F whose derivative equals a given function f on an interval.",
			"Interpretation of a definite integral as total accumulated change of a rate."
		},
		{
			"When does a left Riemann sum overestimate the definite integral of a continuous function?",
			"Explain why changing the limits of integration during u-substitution avoids needing to back-substitute."
		}
	},
	{
		"chemistry-thermodynamics-equilibrium",
		"Chemical Equilibrium & Gibbs Free Energy - Study Packet",
		"AP Chemistry - Unit 7 & 9",
		"Reference notes on reaction quotients, Le Chatelier's principle, enthalpy-entropy balance, and thermodynamic favorability.",
		{
			"Calculate equilibrium constants Kc and Kp from balanced stoichiometric expressions.",
			"Predict shifts in equilibrium composition when concentration, pressure, or temperature changes.",
			"Relate delta G, delta H, delta S, and K to determine whether a reaction is thermodynamically favored."
		},
		"1. Equilibrium Expressions and Reaction Quotient",
		"At dynamic equilibrium, forward and reverse reaction rates are equal so reactant and product concentrations stay constant. Comparing the instantaneous reaction quotient Q against K predicts whether the system proceeds forward (Q < K) or in reverse (Q > K).",
		"2. Gibbs Free Energy and Temperature Dependence",
		"Thermodynamic favorability is governed by delta G = delta H - T * delta S. Exothermic reactions with positive entropy change remain favored at all temperatures, whereas endothermic reactions with positive entropy change become favored only above the crossover temperature T = delta H / delta S.",
		{ "Reaction Quotient", "Le Chatelier's Principle", "Gibbs Free Energy" },
		{
			"Mass-action ratio evaluated at any instant to predict direction of net reaction.",
			"Principle stating a disturbed equilibrium shifts to counteract the applied stress.",
			"State function combining enthalpy and entropy to predict spontaneous direction."
		},
		{
			"How does adding an inert gas at constant volume affect the equilibrium partial pressures of a gaseous system?",
			"Explain why a negative delta G does not necessarily imply a fast reaction rate."
		}
	}
};

const holt_guard_edu_cover *holt_guard_pick_sticky_cover(const char *host, const char *day_utc) {
	char day_buf[40];
	if (!day_utc || !*day_utc) {
		time_t now = time(NULL);
		struct tm tmv;
		gmtime_r(&now, &tmv);
		snprintf(day_buf, sizeof(day_buf), "%04d-%02d-%02d",
		         tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday);
		day_utc = day_buf;
	}
	char seed[300];
	int n = snprintf(seed, sizeof(seed), "%s|%s", (host && *host) ? host : "default", day_utc);
	uint8_t digest[32];
	holt_sha256((const uint8_t *)seed, (size_t)(n > 0 ? n : 0), digest);
	size_t idx = (size_t)digest[0] % (sizeof(EDU_COVERS) / sizeof(EDU_COVERS[0]));
	return &EDU_COVERS[idx];
}

int holt_guard_render_decoy_html(const char *host, const char *day_utc,
                                 char *out, size_t out_cap) {
	const holt_guard_edu_cover *c = holt_guard_pick_sticky_cover(host, day_utc);
	int n = snprintf(
		out, out_cap,
		"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
		"<title>%s</title>"
		"<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:780px;margin:2rem auto;padding:0 1.25rem;line-height:1.6;color:#1e293b;background:#f8fafc}"
		"header{border-bottom:2px solid #cbd5e1;padding-bottom:1rem;margin-bottom:1.5rem}"
		".tag{display:inline-block;background:#e2e8f0;color:#334155;font-size:.8rem;padding:.2rem .6rem;border-radius:4px;font-weight:600}"
		"h1{margin:.5rem 0;font-size:1.75rem}h2{margin-top:1.75rem;color:#0f172a}"
		"section,ul,dl{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:1rem 1.25rem;margin-bottom:1rem}"
		"dt{font-weight:700;color:#0f172a}dd{margin:0 0 .65rem 0;color:#475569}</style></head>"
		"<body><header><span class=\"tag\">%s</span><h1>%s</h1><p>%s</p></header>"
		"<h2>Learning Objectives</h2><ul><li>%s</li><li>%s</li><li>%s</li></ul>"
		"<section><h2>%s</h2><p>%s</p></section>"
		"<section><h2>%s</h2><p>%s</p></section>"
		"<h2>Key Vocabulary</h2><dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl>"
		"<h2>Review Questions</h2><ul><li>%s</li><li>%s</li></ul>"
		"</body></html>",
		c->title, c->subject, c->title, c->description,
		c->objectives[0], c->objectives[1], c->objectives[2],
		c->sec1_heading, c->sec1_body,
		c->sec2_heading, c->sec2_body,
		c->vocab_term[0], c->vocab_def[0],
		c->vocab_term[1], c->vocab_def[1],
		c->vocab_term[2], c->vocab_def[2],
		c->questions[0], c->questions[1]);
	return (n >= 0 && (size_t)n < out_cap) ? n : -1;
}

int holt_guard_render_gate_html(const char *host, const char *day_utc,
                                const char *mount_prefix,
                                char *out, size_t out_cap) {
	const holt_guard_edu_cover *c = holt_guard_pick_sticky_cover(host, day_utc);
	const char *mp = (mount_prefix && *mount_prefix) ? mount_prefix : "/_holt/api/t";
	int n = snprintf(
		out, out_cap,
		"<!doctype html><html lang=\"en\" data-hg-g=\"1\"><head><meta charset=\"utf-8\">"
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
		"<title>%s</title>"
		"<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:720px;margin:3rem auto;padding:0 1.25rem;color:#1e293b;background:#f8fafc}"
		".card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:1.5rem}"
		"p{color:#475569;line-height:1.6}</style></head>"
		"<body><div class=\"card\"><h1>%s</h1><p>%s</p><p id=\"hg-s\">Checking browser...</p></div>"
		"<script src=\"%s/rt.js\"></script></body></html>",
		c->title, c->title, c->description, mp);
	return (n >= 0 && (size_t)n < out_cap) ? n : -1;
}

// ---- Stateless HMAC-SHA256 Wisp handshake tickets (holt-wisp-v1) ------------------------------

int holt_guard_normalize_wisp_net(const char *raw_ip, char *out, size_t cap) {
	if (!raw_ip || !out || cap < 32) return -1;
	while (*raw_ip == ' ' || *raw_ip == '\t') raw_ip++;
	const char *ip = raw_ip;
	if (strncasecmp(ip, "::ffff:", 7) == 0) ip += 7;
	unsigned a = 0, b = 0, c = 0, d = 0;
	char extra = 0;
	if (sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) == 4 &&
	    a <= 255u && b <= 255u && c <= 255u && d <= 255u) {
		int n = snprintf(out, cap, "%u.%u.%u.0/24", a, b, c);
		return (n >= 0 && (size_t)n < cap) ? 0 : -1;
	}
	if (!strchr(ip, ':')) return -1;
	uint16_t groups[8] = { 0 };
	char buf[128];
	size_t len = strlen(ip);
	while (len > 0 && (ip[len - 1] == ' ' || ip[len - 1] == '\t')) len--;
	if (len == 0 || len >= sizeof(buf)) return -1;
	memcpy(buf, ip, len);
	buf[len] = '\0';

	char *dbl = strstr(buf, "::");
	if (dbl) {
		if (strstr(dbl + 2, "::")) return -1;
		*dbl = '\0';
		char *left = buf;
		char *right = dbl + 2;
		uint16_t lg[8] = { 0 }, rg[8] = { 0 };
		size_t ln = 0, rn = 0;
		for (char *p = left; *p; ) {
			if (ln >= 8) return -1;
			char *end = NULL;
			unsigned long v = strtoul(p, &end, 16);
			if (end == p || v > 0xffffu || (*end != ':' && *end != '\0')) return -1;
			lg[ln++] = (uint16_t)v;
			p = (*end == ':') ? end + 1 : end;
		}
		for (char *p = right; *p; ) {
			if (rn >= 8) return -1;
			char *end = NULL;
			unsigned long v = strtoul(p, &end, 16);
			if (end == p || v > 0xffffu || (*end != ':' && *end != '\0')) return -1;
			rg[rn++] = (uint16_t)v;
			p = (*end == ':') ? end + 1 : end;
		}
		if (ln + rn > 8) return -1;
		for (size_t i = 0; i < ln; i++) groups[i] = lg[i];
		for (size_t i = 0; i < rn; i++) groups[8 - rn + i] = rg[i];
	} else {
		size_t idx = 0;
		for (char *p = buf; *p; ) {
			if (idx >= 8) return -1;
			char *end = NULL;
			unsigned long v = strtoul(p, &end, 16);
			if (end == p || v > 0xffffu || (*end != ':' && *end != '\0')) return -1;
			groups[idx++] = (uint16_t)v;
			p = (*end == ':') ? end + 1 : end;
		}
		if (idx != 8) return -1;
	}
	int n = snprintf(out, cap, "%04x:%04x:%04x:%04x::/64",
	                 groups[0], groups[1], groups[2], groups[3]);
	return (n >= 0 && (size_t)n < cap) ? 0 : -1;
}

static void wisp_ip_tag(const char *ip, const uint8_t key[32], char tag_out[16]) {
	char net[64];
	if (!ip || holt_guard_normalize_wisp_net(ip, net, sizeof(net)) != 0) {
		snprintf(tag_out, 16, "*");
		return;
	}
	char msg[80];
	int n = snprintf(msg, sizeof(msg), "ip:%s", net);
	uint8_t digest[32];
	holt_hmac_sha256(key, 32, (const uint8_t *)msg, (size_t)(n > 0 ? n : 0), digest);
	for (int i = 0; i < 6; i++) {
		snprintf(tag_out + i * 2, 3, "%02x", digest[i]);
	}
	tag_out[12] = '\0';
}

int holt_guard_mint_wisp_ticket(const char *secret, const char *user_agent,
                                const char *ip, uint32_t ttl_sec, int64_t now_ms,
                                char *token_out, size_t token_cap,
                                int64_t *exp_ms_out, char *nonce_out, size_t nonce_cap) {
	if (!secret || !*secret || !token_out || token_cap < 128) return -1;
	if (ttl_sec == 0) ttl_sec = HOLT_GUARD_WISP_DEFAULT_TTL;
	if (ttl_sec < HOLT_GUARD_WISP_MIN_TTL) ttl_sec = HOLT_GUARD_WISP_MIN_TTL;
	if (ttl_sec > HOLT_GUARD_WISP_MAX_TTL) ttl_sec = HOLT_GUARD_WISP_MAX_TTL;
	if (now_ms <= 0) {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		now_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
	}
	int64_t exp_sec = (now_ms / 1000) + (int64_t)ttl_sec;

	uint8_t key[32];
	derive_domain_key(secret, "holt-wisp-v1", key);

	char ua_fam[32];
	holt_guard_ua_family(user_agent, ua_fam, sizeof(ua_fam));
	char ip_tag[16];
	wisp_ip_tag(ip, key, ip_tag);

	uint8_t nbytes[4];
	if (holt_rand_bytes(nbytes, sizeof(nbytes)) != 0) {
		holt_secure_zero(key, sizeof(key));
		return -1;
	}
	char nonce[16];
	snprintf(nonce, sizeof(nonce), "%02x%02x%02x%02x",
	         nbytes[0], nbytes[1], nbytes[2], nbytes[3]);

	char plain[128];
	int plen = snprintf(plain, sizeof(plain), "1,%lld,%s,%s,%s",
	                    (long long)exp_sec, ua_fam, ip_tag, nonce);
	if (plen < 0 || (size_t)plen >= sizeof(plain)) return -1;

	char body_b64[192];
	int blen = holt_b64url_encode((const uint8_t *)plain, (size_t)plen, body_b64, sizeof(body_b64));
	if (blen < 0) return -1;

	uint8_t mac[32];
	holt_hmac_sha256(key, 32, (const uint8_t *)body_b64, (size_t)blen, mac);
	char mac_b64[64];
	int mlen = holt_b64url_encode(mac, 32, mac_b64, sizeof(mac_b64));
	holt_secure_zero(key, sizeof(key));
	if (mlen < 0) return -1;

	int n = snprintf(token_out, token_cap, "%s.%s", body_b64, mac_b64);
	if (n < 0 || (size_t)n >= token_cap) return -1;
	if (exp_ms_out) *exp_ms_out = exp_sec * 1000;
	if (nonce_out && nonce_cap > 0) snprintf(nonce_out, nonce_cap, "%s", nonce);
	return 0;
}

void holt_guard_verify_wisp_ticket(const char *raw_token, const char *secret,
                                   const char *user_agent, const char *ip,
                                   int check_ip, int64_t now_ms,
                                   holt_guard_wisp_verify_result *out) {
	memset(out, 0, sizeof(*out));
	if (!secret || !*secret) {
		snprintf(out->reason, sizeof(out->reason), "disabled");
		return;
	}
	if (!raw_token || !*raw_token || strlen(raw_token) > 256) {
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	const char *dot = strchr(raw_token, '.');
	if (!dot || strchr(dot + 1, '.') != NULL) {
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	size_t blen = (size_t)(dot - raw_token);
	size_t mlen = strlen(dot + 1);
	if (blen == 0 || mlen == 0) {
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}

	uint8_t got_mac[48];
	int got_len = holt_b64url_decode(dot + 1, mlen, got_mac, sizeof(got_mac));
	if (got_len != 32) {
		snprintf(out->reason, sizeof(out->reason), "sig");
		return;
	}

	uint8_t key[32];
	derive_domain_key(secret, "holt-wisp-v1", key);
	uint8_t want_mac[32];
	holt_hmac_sha256(key, 32, (const uint8_t *)raw_token, blen, want_mac);
	if (!holt_ct_equal(got_mac, want_mac, 32)) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "sig");
		return;
	}

	uint8_t decoded[192];
	int dlen = holt_b64url_decode(raw_token, blen, decoded, sizeof(decoded) - 1);
	if (dlen <= 0) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	decoded[dlen] = '\0';

	char *parts[5] = { 0 };
	int pc = 0;
	char *p = (char *)decoded;
	parts[pc++] = p;
	while (*p && pc < 5) {
		if (*p == ',') {
			*p = '\0';
			parts[pc++] = p + 1;
		}
		p++;
	}
	if (pc != 5 || strchr(parts[4], ',') != NULL || strcmp(parts[0], "1") != 0 || !*parts[4]) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	char *end = NULL;
	long long exp_sec = strtoll(parts[1], &end, 10);
	if (!end || *end != '\0' || exp_sec <= 0) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "format");
		return;
	}
	if (now_ms <= 0) {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		now_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
	}
	if (exp_sec <= now_ms / 1000) {
		holt_secure_zero(key, sizeof(key));
		snprintf(out->reason, sizeof(out->reason), "expired");
		return;
	}
	if (user_agent != NULL) {
		char want_ua[32];
		holt_guard_ua_family(user_agent, want_ua, sizeof(want_ua));
		if (strcmp(parts[2], want_ua) != 0) {
			holt_secure_zero(key, sizeof(key));
			snprintf(out->reason, sizeof(out->reason), "ua");
			return;
		}
	}
	int ip_match = 1;
	if (strcmp(parts[3], "*") != 0 && ip && *ip) {
		char want_tag[16];
		wisp_ip_tag(ip, key, want_tag);
		ip_match = holt_ct_equal(parts[3], want_tag, strlen(want_tag) + 1) ? 1 : 0;
	}
	holt_secure_zero(key, sizeof(key));
	if (check_ip && !ip_match) {
		snprintf(out->reason, sizeof(out->reason), "ip");
		return;
	}
	out->ok = 1;
	out->ip_match = ip_match;
	out->exp_ms = exp_sec * 1000;
	snprintf(out->nonce, sizeof(out->nonce), "%s", parts[4]);
}

static int is_b64url_char(char c) {
	return isalnum((unsigned char)c) || c == '-' || c == '_';
}

int holt_guard_extract_wisp_ticket(const char *uri, char *token_out, size_t token_cap) {
	if (!uri || !token_out || token_cap == 0) return 0;
	const char *p = uri;
	while ((p = strstr(p, "/s/")) != NULL) {
		const char *s = p + 3;
		size_t b = 0;
		while (is_b64url_char(s[b])) b++;
		if (b >= 16 && b <= 180 && s[b] == '.') {
			size_t m = 0;
			while (is_b64url_char(s[b + 1 + m])) m++;
			char after = s[b + 1 + m];
			if (m >= 40 && m <= 46 && (after == '\0' || after == '/' || after == '?')) {
				size_t tlen = b + 1 + m;
				if (tlen >= token_cap) return 0;
				memcpy(token_out, s, tlen);
				token_out[tlen] = '\0';
				return 1;
			}
		}
		p += 3;
	}
	return 0;
}

// ---- JSON catalog serializer ------------------------------------------------------------------

int holt_guard_catalog_to_json(char *out, size_t out_cap) {
	size_t pos = 0;
	int n = snprintf(out, out_cap, "{\"version\":\"holt-guard-1\",\"count\":%zu,\"extensions\":[",
	                 GUARD_EXT_COUNT);
	if (n < 0 || (size_t)n >= out_cap) return -1;
	pos = (size_t)n;
	for (size_t i = 0; i < GUARD_EXT_COUNT; i++) {
		const holt_guard_ext_entry *e = &GUARD_EXT_CATALOG[i];
		n = snprintf(out + pos, out_cap - pos,
		             "%s{\"id\":\"%s\",\"probePath\":\"%s\",\"vendor\":\"%s\","
		             "\"label\":\"%s\",\"isTeacher\":%s,\"hasLiveProbe\":%s}",
		             i == 0 ? "" : ",",
		             e->ext_id, e->probe_path, e->vendor_slug, e->label,
		             e->is_teacher ? "true" : "false",
		             e->has_live_probe ? "true" : "false");
		if (n < 0 || (size_t)n >= out_cap - pos) return -1;
		pos += (size_t)n;
	}
	n = snprintf(out + pos, out_cap - pos, "]}");
	if (n < 0 || (size_t)n >= out_cap - pos) return -1;
	pos += (size_t)n;
	return (int)pos;
}

// ---- Embeddable browser runtime JS (window.HoltClient) ----------------------------------------

int holt_guard_build_detect_js(char *out, size_t out_cap) {
	size_t pos = 0;
	int n = snprintf(out, out_cap, "(function(g){'use strict';var PROBES=[");
	if (n < 0 || (size_t)n >= out_cap) return -1;
	pos = (size_t)n;
	for (size_t i = 0; i < GUARD_EXT_COUNT; i++) {
		const holt_guard_ext_entry *e = &GUARD_EXT_CATALOG[i];
		n = snprintf(out + pos, out_cap - pos,
		             "%s['%s','%s','%s',%d]",
		             i == 0 ? "" : ",",
		             e->ext_id, e->probe_path, e->vendor_slug, e->is_teacher ? 1 : 0);
		if (n < 0 || (size_t)n >= out_cap - pos) return -1;
		pos += (size_t)n;
	}
	static const char *const JS_CHUNKS[] = {
		"];"
		"function sha256Hex(str){"
		"if(g.crypto&&g.crypto.subtle){return g.crypto.subtle.digest('SHA-256',new TextEncoder().encode(str))"
		".then(function(b){var a=new Uint8Array(b),h='';for(var i=0;i<a.length;i++)h+=a[i].toString(16).padStart(2,'0');return h;});}"
		"var h1=0x811c9dc5,h2=0x9e3779b9;for(var j=0;j<str.length;j++){var c=str.charCodeAt(j);h1=Math.imul(h1^c,0x01000193)>>>0;h2=Math.imul(h2^(c+j),0x85ebca6b)>>>0;}"
		"return Promise.resolve((h1.toString(16).padStart(8,'0')+h2.toString(16).padStart(8,'0')).repeat(2));}"
		"function webglInfo(){try{var cv=g.document.createElement('canvas'),gl=cv.getContext('webgl')||cv.getContext('experimental-webgl');"
		"if(!gl)return{v:'',r:''};var ex=gl.getExtension('WEBGL_debug_renderer_info');"
		"return ex?{v:String(gl.getParameter(ex.UNMASKED_VENDOR_WEBGL)||''),r:String(gl.getParameter(ex.UNMASKED_RENDERER_WEBGL)||'')}"
		":{v:String(gl.getParameter(gl.VENDOR)||''),r:String(gl.getParameter(gl.RENDERER)||'')};}catch(_){return{v:'',r:''};}}",
		"function botFlags(gpu){"
		"var m=0,nav=g.navigator||{},ua=String(nav.userAgent||'');"
		"if(nav.webdriver===true)m|=1;"
		"try{if(Object.prototype.hasOwnProperty.call(nav,'webdriver'))m|=1;"
		"var np=Object.getPrototypeOf(nav),nd=np&&Object.getOwnPropertyDescriptor(np,'webdriver');"
		"if(nd&&nd.get&&Function.prototype.toString.call(nd.get).indexOf('[native code]')===-1)m|=128;}catch(_){}"
		"if(/HeadlessChrome|PhantomJS|SlimerJS|Playwright|Puppeteer|Selenium|WebDriver/i.test(ua))m|=2;"
		"var keys=['__playwright','__playwright__binding__','__pw_manual','__pwInitScripts','__puppeteer_evaluation_script__','_phantom','callPhantom','__nightmare','_selenium','_Selenium_IDE_Recorder','domAutomation','domAutomationController','__webdriver_evaluate','__selenium_evaluate','__webdriver_script_fn','__fxdriver_evaluate','__driver_unwrapped','__webdriver_unwrapped'];"
		"for(var i=0;i<keys.length;i++){if(keys[i] in g||(g.document&&keys[i] in g.document)){m|=4;break;}}"
		"try{var wk=Object.getOwnPropertyNames(g);for(var w=0;w<wk.length;w++){if(wk[w].indexOf('cdc_')===0||wk[w].indexOf('$cdc_')===0){m|=4;break;}}"
		"if(g.document){var dk=Object.getOwnPropertyNames(g.document);for(var d=0;d<dk.length;d++){if(dk[d].indexOf('cdc_')===0||dk[d].indexOf('$cdc_')===0){m|=4;break;}}}}catch(_){}"
		"if(/Chrome\\/\\d+/.test(ua)&&!/Edg\\/|OPR\\//.test(ua)&&typeof g.chrome==='undefined')m|=8;"
		"if(!Array.isArray(nav.languages)||nav.languages.length===0)m|=16;"
		"if(/SwiftShader|llvmpipe|Mesa OffScreen|Software Rasterizer|Software Adapter|Microsoft Basic Render/i.test(gpu||''))m|=32;"
		"try{if(g.self===g.top&&g.outerWidth===0&&g.outerHeight===0)m|=64;}catch(_){}"
		"try{if(Function.prototype.toString.call(Function.prototype.toString).indexOf('[native code]')===-1)m|=128;}catch(_){m|=128;}"
		"try{var tA=performance.now(),tB=performance.now();if(!isFinite(tA)||!isFinite(tB)||tB<tA)m|=512;}catch(_){m|=512;}"
		"return m>>>0;}",
		"function solveProof(n,s,r,tm,bot,bs){"
		"var rounds=Math.max(1,Math.min(20000,Math.floor(r||1)));"
		"var p=sha256Hex((bs||'hg-proof-v2-active')+'|'+n+'|'+s+'|'+tm+'|'+(bot>>>0));"
		"for(var i=0;i<rounds;i++){(function(idx){p=p.then(function(acc){return sha256Hex(acc+':'+idx+':'+s);});})(i);}"
		"return p.then(function(h){return h.slice(0,32);});}"
		"function probeOne(p,timeoutMs){"
		"return new Promise(function(resolve){"
		"var done=false,ctrl=typeof AbortController!=='undefined'?new AbortController():null;"
		"var t=setTimeout(function(){if(!done){done=true;if(ctrl)try{ctrl.abort();}catch(_){}resolve(false);}},timeoutMs||220);"
		"try{fetch('chrome-extension://'+p[0]+'/'+p[1],{method:'GET',cache:'no-store',signal:ctrl?ctrl.signal:undefined})"
		".then(function(r){if(!done){done=true;clearTimeout(t);resolve(!!r);}})"
		".catch(function(){if(!done){done=true;clearTimeout(t);resolve(false);}});"
		"}catch(_){if(!done){done=true;clearTimeout(t);resolve(false);}}});}",
		"function detect(opts){"
		"opts=opts||{};var timeoutMs=opts.timeoutMs||220,gl=webglInfo(),bf=botFlags(gl.r);"
		"var scr=g.screen||{},nav=g.navigator||{};"
		"var env={sw:scr.width||0,sh:scr.height||0,dpr:Number(g.devicePixelRatio||1),hc:Number(nav.hardwareConcurrency||0),lang:String(nav.language||'')};"
		"var jobs=PROBES.map(function(p){return probeOne(p,timeoutMs).then(function(hit){return hit?p:null;});});"
		"var fpP=sha256Hex([gl.v,gl.r,env.sw+'x'+env.sh+'@'+env.dpr,env.hc,env.lang].join('|')).then(function(h){return h.slice(0,32);});"
		"return Promise.all([Promise.all(jobs),fpP]).then(function(pair){"
		"var res=pair[0],tm=pair[1],exts=[],vendors=[],seen={},teacher=false;"
		"for(var i=0;i<res.length;i++){var p=res[i];if(!p)continue;"
		"exts.push(p[0]);if(!seen[p[2]]){seen[p[2]]=1;vendors.push(p[2]);}if(p[3])teacher=true;}"
		"return{extensions:exts,vendors:vendors,teacherDetected:teacher,botFlags:bf,tm:tm,gpu:gl.r,env:env,referer:g.document?g.document.referrer:''};});}",
		"function findUnblocked(opts){"
		"opts=opts||{};var base=(opts.apiBase||'').replace(/\\/$/,'');"
		"return detect(opts).then(function(det){"
		"return fetch(base+'/_holt/api/filter/unblocked',{method:'POST',headers:{'Content-Type':'application/json'},"
		"body:JSON.stringify({extensions:det.extensions,vendors:opts.vendors||det.vendors,urls:opts.urls||[],nocache:!!opts.nocache,maxResults:opts.maxResults||20})})"
		".then(function(r){return r.json();}).then(function(data){data.detection=det;return data;});});}"
		"function runGate(opts){"
		"opts=opts||{};var base=(opts.apiBase||'').replace(/\\/$/,'');"
		"return fetch(base+'/_holt/api/t/s',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})"
		".then(function(r){return r.json();}).then(function(st){"
		"if(st.status!=='challenge')return st;"
		"return detect(opts).then(function(det){"
		"return solveProof(st.nonce,st.salt,st.rounds,det.tm,det.botFlags).then(function(proof){"
		"return fetch(base+'/_holt/api/t/f',{method:'POST',headers:{'Content-Type':'application/json'},"
		"body:JSON.stringify({nonce:st.nonce,salt:st.salt,rounds:st.rounds,proof:proof,tm:det.tm,botFlags:det.botFlags,extensions:det.extensions})})"
		".then(function(r){return r.json();});});});});}"
		"function mintWispTicket(opts){"
		"opts=opts||{};var base=(opts.apiBase||'').replace(/\\/$/,'');"
		"return fetch(base+'/_holt/api/t/w',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ttlSec:opts.ttlSec||1800})})"
		".then(function(r){return r.json();});}"
		"g.HoltClient={version:'holt-guard-1',probes:PROBES,detect:detect,findUnblocked:findUnblocked,solveProof:solveProof,runGate:runGate,mintWispTicket:mintWispTicket,botFlags:botFlags};"
		"})(typeof window!=='undefined'?window:globalThis);"
	};
	for (size_t i = 0; i < sizeof(JS_CHUNKS) / sizeof(JS_CHUNKS[0]); i++) {
		size_t clen = strlen(JS_CHUNKS[i]);
		if (pos + clen >= out_cap) return -1;
		memcpy(out + pos, JS_CHUNKS[i], clen);
		pos += clen;
	}
	out[pos] = '\0';
	return (int)pos;
}
