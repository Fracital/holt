/*
 * holt/filter_check.h - Solar-aligned 44-vendor web filter checking framework in pure C11.
 *
 * Mirrors Solar's live /check (all + vendor subcommands) and /bulkcheck contract, plus
 * cloaks-fracital's strict count, role-weighted score, and classifyCheck() rubric.
 *
 * Keeps zero hard link dependency on libholywisp-server: holyWisp's C11 Chrome extension runtime
 * (hw_ext_registry) plugs in through holt_ext_bridge_ops callbacks, and individual vendor API
 * probes plug in through holt_filter_provider_ops. Shared Redis caching uses holt's borrowed
 * hw_redis_client handle (holt:fcheck:v1:<slug>:<host>, default 300s TTL, bypassed on nocache=1).
 */
#ifndef HOLT_FILTER_CHECK_H
#define HOLT_FILTER_CHECK_H

#include "holt/holt.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_FILTER_VENDOR_COUNT   121
#define HOLT_FILTER_MAX_BULK_URLS  32
#define HOLT_FILTER_CACHE_TTL_MS   (300u * 1000u)
#define HOLT_FILTER_L1_CAP         65536u
#define HOLT_FILTER_L1_TTL_MS      (300u * 1000u)
#define HOLT_FILTER_MAX_EXT_LIST   64

enum holt_filter_vendor {
	HOLT_FV_GOGUARDIAN = 0,
	HOLT_FV_LIGHTSPEED,
	HOLT_FV_SECURLY,
	HOLT_FV_CONTENTKEEPER,
	HOLT_FV_LINEWIZE,
	HOLT_FV_CISCO,
	HOLT_FV_IBOSS,
	HOLT_FV_FORTIGUARD,
	HOLT_FV_LANSCHOOL,
	HOLT_FV_PALO,
	HOLT_FV_BLOCKSI,
	HOLT_FV_BLOCKSIAI,
	HOLT_FV_ARISTOTLEK12,
	HOLT_FV_SENSO,
	HOLT_FV_GAGGLE,
	HOLT_FV_DNSFILTER,
	HOLT_FV_SYMANTEC,
	HOLT_FV_SMOOTHWALL,
	HOLT_FV_SOPHOS,
	HOLT_FV_DELEDAO,
	HOLT_FV_DREWCOTECH_HORIZON,
	HOLT_FV_ZSCALER,
	HOLT_FV_CLOUDFLARE,
	HOLT_FV_CLEANBROWSING,
	HOLT_FV_ADGUARD,
	HOLT_FV_QUAD9,
	HOLT_FV_CONTROLD,
	HOLT_FV_ULTRADNS,
	HOLT_FV_HAPARA,
	HOLT_FV_PRISMA,
	HOLT_FV_DYKNOW,
	HOLT_FV_CLASSLINK,
	HOLT_FV_GOPHERBUDDY,
	HOLT_FV_IMPERO,
	HOLT_FV_IMTLAZARUS,
	HOLT_FV_INTERCLASS,
	HOLT_FV_LOILO,
	HOLT_FV_MOBILEGUARDIAN,
	HOLT_FV_NETSUPPORT,
	HOLT_FV_CIRA,
	HOLT_FV_YANDEX,
	HOLT_FV_SAFESURFER,
	HOLT_FV_DNSFORFAMILY,
	HOLT_FV_BARRACUDA,
	HOLT_FV_BITDEFENDER,
	HOLT_FV_BLOCKP,
	HOLT_FV_VIONIKA,
	HOLT_FV_KIDDOWARE,
	HOLT_FV_AVAST,
	HOLT_FV_EMSISOFT,
	HOLT_FV_SMARTSCREEN,
	HOLT_FV_WOT,
	HOLT_FV_TALOS,
	HOLT_FV_TRENDMICRO,
	HOLT_FV_NETCRAFT,
	HOLT_FV_MALWAREBYTES,
	HOLT_FV_PHISHDESTROY,
	HOLT_FV_SUCURI,
	HOLT_FV_SURBL,
	HOLT_FV_PHISHSTATS,
	HOLT_FV_URLVOID,
	HOLT_FV_SCAMADVISER,
	HOLT_FV_SWITCH,
	HOLT_FV_DNSBUNKER,
	HOLT_FV_DNSFORGE,
	HOLT_FV_OPENBLD,
	HOLT_FV_DECLOUDUS,
	HOLT_FV_LIBREDNS,
	HOLT_FV_TIARAPP,
	HOLT_FV_DNS4EU,
	HOLT_FV_DNS4EU_PROTECTIVE,
	HOLT_FV_SWISSCOM,
	HOLT_FV_ULTRADNS_THREAT,
	HOLT_FV_CLEANBROWSING_ADULT,
	HOLT_FV_CLOUDFLARE_SECURITY,
	HOLT_FV_SINKINGYACHTS,
	HOLT_FV_WALSHY,
	HOLT_FV_GOOGLESB,
	HOLT_FV_CLEANBROWSING_SECURITY,
	HOLT_FV_ADGUARD_DEFAULT,
	HOLT_FV_CLEANBROWSING_FAMILY,
	HOLT_FV_CLEANBROWSING_ADULT_DOH,
	HOLT_FV_SECURLY_NON_CIPA,
	HOLT_FV_SECURLY_IWF,
	HOLT_FV_SMOOTHWALL_IWF_CTIRU,
	HOLT_FV_NETSUPPORT_CTIRU,
	HOLT_FV_GAGGLE_RULES,
	HOLT_FV_SOPHOS_SXL4_T14,
	HOLT_FV_UT1_TOULOUSE,
	HOLT_FV_DNSBL_FEEDS,
	HOLT_FV_FORCEPOINT,
	HOLT_FV_AKAMAI_SIA,
	HOLT_FV_NETSPARK,
	HOLT_FV_SECURLY_PMATCH,
	HOLT_FV_GAGGLE_EASYLIST,
	HOLT_FV_DNSFILTER_DOH,
	HOLT_FV_CISCO_UMBRELLA_DOH,
	HOLT_FV_FORTIGUARD_VRQUERY,
	HOLT_FV_GOGUARDIAN_B,
	HOLT_FV_GOGUARDIAN_C,
	HOLT_FV_GOGUARDIAN_D,
	HOLT_FV_GOGUARDIAN_E,
	HOLT_FV_GOGUARDIAN_F,
	HOLT_FV_SECURLY_B,
	HOLT_FV_SECURLY_CIPA,
	HOLT_FV_SECURLY_SQUID,
	HOLT_FV_BLOCKSI_B,
	HOLT_FV_BLOCKSI_V2,
	HOLT_FV_CONTENTKEEPER_B,
	HOLT_FV_CONTENTKEEPER_C,
	HOLT_FV_CONTENTKEEPER_UK,
	HOLT_FV_ARISTOTLEK12_B,
	HOLT_FV_ARISTOTLEK12_C,
	HOLT_FV_IBOSS_B,
	HOLT_FV_IBOSS_C,
	HOLT_FV_LINEWIZE_B,
	HOLT_FV_LINEWIZE_FALLBACK,
	HOLT_FV_LINEWIZE_NZ,
	HOLT_FV_LIGHTSPEED_B,
	HOLT_FV_LIGHTSPEED_C,
	HOLT_FV_NETSWEEPER_DEMO
};

enum holt_filter_verdict {
	HOLT_VERDICT_ALLOW = 0,
	HOLT_VERDICT_BLOCK = 1,
	HOLT_VERDICT_WARN = 2,
	HOLT_VERDICT_UNKNOWN = 3,
	HOLT_VERDICT_ERROR = 4
};

enum holt_filter_class {
	HOLT_FCLASS_GREEN = 0,
	HOLT_FCLASS_YELLOW = 1,
	HOLT_FCLASS_AVOID_NEWREG = 2,
	HOLT_FCLASS_BLOCKED = 3
};

// Walk the answer section of an RFC 1035 response packet and report the A records, the
// first CNAME target and the first TXT payload, all in the order the server sent them.
// A resolver answers a blocked name with an address verdict (a sinkhole IP or 0.0.0.0), and
// a resolver that redirects can add a CNAME or a TXT alongside it, so a caller that wants
// both needs both.
// NOTE: a CNAME is not a block verdict. The CNAME on malware.wicar.org
// (wicarmalware.nfshost.com) is the host's real record and is present at
// every unfiltered resolver, and nfshost.com is NearlyFreeSpeech's shared
// hosting domain, so a block rule keyed on that suffix has no way to bound
// itself. OpenDNS FamilyShield signals a block with a sinkhole address.
// Returns 0 on success, -1 on malformed packet.
int holt_dns_parse_answers(const uint8_t *pkt, size_t pkt_len, uint16_t expected_txid,
                           uint8_t *rcode_out, uint32_t *ipv4_out, size_t ipv4_cap,
                           size_t *ipv4_count_out, char *cname_out, size_t cname_cap,
                           char *txt_out, size_t txt_cap);

typedef struct holt_filter_vendor_info {
	enum holt_filter_vendor id;
	const char *slug;         // Live Solar /check subcommand name (e.g. "blocksi", "aristotlek12")
	const char *display_name; // Live Solar display name (e.g. "Blocksi Web", "DrewcoTech Horizon")
	const char *description;  // Live Solar subcommand description
	int role_weight;          // From cloaks-fracital weighted-shortlist (0 if unstated)
	int default_enabled;      // 1 if included in default /check all suite
} holt_filter_vendor_info;

typedef struct holt_filter_result {
	enum holt_filter_vendor vendor;
	char slug[32];
	char display_name[48];
	enum holt_filter_verdict verdict;
	char category[128];
	uint32_t elapsed_ms;
	int from_cache;
	char source[32]; // "cache", "provider", "ext-runtime", "unconfigured"
	// Tenant identity for per-tenant vendors (Lightspeed district name), empty when unknown.
	char tenant[64];
} holt_filter_result;

// Mirrors Solar's /check options: url, vendor ("all" or slug), nocache, showms, expanded, hidden.
typedef struct holt_filter_req {
	const char *url;
	const char *vendor_slug; // NULL or "all" checks all configured vendors
	int nocache;
	int showms;
	int expanded;
	int hidden;
} holt_filter_req;

typedef struct holt_filter_report {
	char input_url[512];
	char canonical_url[512];
	char host[HOLT_MAX_DOMAIN_LEN + 1];
	char scope_slug[24];
	int cached; // 1 if every returned vendor came from cache
	int showms;
	int expanded;
	int hidden;
	size_t blocked_count;
	size_t total_count;
	int role_score;     // Sum of role_weight for allowed vendors with known weights
	int max_role_score; // Sum of role_weight for evaluated vendors with known weights
	enum holt_filter_class classification;
	holt_filter_result results[HOLT_FILTER_VENDOR_COUNT];
	size_t result_count;
} holt_filter_report;

typedef struct holt_filter_bulk_report {
	size_t total_urls;
	size_t page;
	size_t page_size;
	size_t total_pages;
	size_t item_count;
	holt_filter_report items[HOLT_FILTER_MAX_BULK_URLS];
} holt_filter_bulk_report;

// ---- Extension-runtime bridge (decouples libholt.a from libholywisp-server) -------------------

typedef struct holt_ext_summary {
	char id[33];
	char name[128];
	char version[64];
	int manifest_version;
	size_t static_rules;
	size_t dynamic_rules;
} holt_ext_summary;

typedef struct holt_ext_verdict {
	char ext_id[33];
	char ext_name[128];
	int blocked;      // 1 if blocked/redirected by extension rule
	int allowed;      // 1 if explicitly allowed by allow/allowAllRequests rule
	int32_t rule_id;
	char detail[128];
} holt_ext_verdict;

typedef struct holt_ext_bridge_ops {
	// List installed extensions into out[0..cap-1]. Returns total installed count.
	size_t (*list_exts)(void *ud, holt_ext_summary *out, size_t cap);
	// Match a URL against installed extension matching vendor_slug (or all if vendor_slug == NULL).
	// Returns 1 if matched (verdict populated), 0 if no match, -1 on error.
	int (*match_vendor)(void *ud, const char *vendor_slug, const char *url,
	                    holt_ext_verdict *out);
	// Optional admin callbacks (NULL if extension runtime does not expose them).
	// Install unpacked extension directory. Returns 0 on success (id_out populated), -1 on error.
	int (*install_ext)(void *ud, const char *dir_path, const char *override_id,
	                   char id_out[33], char *err, size_t err_cap);
	// Uninstall extension by ID. Returns 0 on success, -1 if not found or on error.
	int (*uninstall_ext)(void *ud, const char *ext_id);
	// Seed a key/value JSON pair into chrome.storage.managed. Returns 0 on success, -1 on error.
	int (*seed_policy)(void *ud, const char *ext_id, const char *key, const char *value_json);
} holt_ext_bridge_ops;

// ---- Pluggable vendor probe provider vtable ---------------------------------------------------

typedef struct holt_filter_provider_ops {
	const char *name;
	// Auth kind reported in /vendors ("none" when NULL, or "env").
	const char *auth;
	// Probe vendor for canonical_url / host. Returns 0 on success (out populated), -1 on error.
	int (*check)(void *ud, const holt_filter_vendor_info *info,
	             const char *canonical_url, const char *host,
	             holt_filter_result *out);
	// Optional destructor invoked on holt_filter_engine_free() if non-NULL.
	void (*destroy)(void *ud);
} holt_filter_provider_ops;

// ---- Built-in DNS wire-protocol filter probe (filter_probes.c) --------------------------------

// Optional transport override for deterministic unit tests or custom resolvers.
// Sends query[0..query_len-1] to resolver_ip:resolver_port and writes the reply into
// resp_out[0..resp_cap-1]. Returns 0 on success, -1 on timeout or error.
typedef int (*holt_dns_transport_fn)(void *ud, const char *resolver_ip, uint16_t resolver_port,
                                     const uint8_t *query, size_t query_len,
                                     uint8_t *resp_out, size_t resp_cap, size_t *resp_len_out,
                                     int timeout_ms);

typedef struct holt_dns_probe_cfg {
	char resolver_ip[64];          // IPv4 or IPv6 literal address (e.g. "185.228.168.168")
	uint16_t resolver_port;        // 0 defaults to 53
	int timeout_ms;                // 0 defaults to 800 ms (clamped to 50..5000 ms)
	int block_on_nxdomain;         // 1 = treat NXDOMAIN (rcode=3) as HOLT_VERDICT_BLOCK
	int block_on_refused;          // 1 = treat REFUSED (rcode=5) as HOLT_VERDICT_BLOCK, else WARN
	const char *const *block_ips;  // Optional sinkhole/block-page IPv4 strings
	size_t block_ip_count;
	const char *label;             // Optional provider source label (defaults to "dns-probe")
	holt_dns_transport_fn transport; // NULL = non-blocking UDP socket with poll() timeout
	void *transport_ud;
} holt_dns_probe_cfg;

// Build an RFC 1035 A-record query packet (RD=1). Returns 0 on success, -1 on invalid host/overflow.
int holt_dns_build_a_query(const char *host, uint16_t txid, uint8_t *out, size_t cap,
                           size_t *len_out);

// Parse an RFC 1035 response packet. IPv4 addresses are written in host byte order.
// Handles compression pointers with loop protection. Returns 0 on success, -1 on malformed packet.
int holt_dns_parse_a_response(const uint8_t *pkt, size_t pkt_len, uint16_t expected_txid,
                              uint8_t *rcode_out, uint32_t *ipv4_out, size_t ipv4_cap,
                              size_t *ipv4_count_out);

// ---- Engine lifecycle & API -------------------------------------------------------------------

typedef struct holt_filter_engine holt_filter_engine;

holt_filter_engine *holt_filter_engine_new(holt_ctx *parent);
void holt_filter_engine_free(holt_filter_engine *eng);

// Register a custom probe callback for one vendor slug (or NULL/wildcard to cover all vendors).
int holt_filter_register_provider(holt_filter_engine *eng, const char *vendor_slug,
                                  const holt_filter_provider_ops *ops, void *ud);

/* Unregister an active provider slot for vendor_slug (or "*" for fallback). */
int holt_filter_unregister_provider(holt_filter_engine *eng, const char *vendor_slug);

/* Mark engine as having live probes installed at credential generation `cred_gen`. */
void holt_filter_mark_live_probes(holt_filter_engine *eng, uint64_t cred_gen);

/* Re-evaluate credential-gated probes after HOLT_CREDENTIALS_FILE changes. */
void holt_filter_refresh_credentialed_probes(holt_filter_engine *eng);

// Register a UDP DNS wire-protocol sinkhole/block-page probe for vendor_slug (or "*").
// Copies cfg strings and block_ips internally; cfg may be stack-allocated.
int holt_filter_register_dns_probe(holt_filter_engine *eng, const char *vendor_slug,
                                   const holt_dns_probe_cfg *cfg);

// Install built-in live zero-key vendor probes (Cisco DNS, Blocksi, FortiGuard, Linewize)
// and enable bounded parallel evaluation. Returns the number of registered probes.
int holt_filter_install_live_probes(holt_filter_engine *eng);

// Toggle bounded parallel pthread evaluation for uncached multi-vendor checks when external
// probes are active. Registered providers must be thread-safe when enabled.
void holt_filter_set_parallel(holt_filter_engine *eng, int enabled);

// Toggle second-tenant cross-checking for primary providers that have a registered second tenant.
// Enabled by default on new engines; tests exercising a single primary probe in isolation can
// disable it so they do not invoke live second-tenant entries.
void holt_filter_set_crosscheck(holt_filter_engine *eng, int enabled);

// Flush all entries from the in-process L1 cache.
void holt_filter_l1_clear(holt_filter_engine *eng);

// Attach an extension-runtime bridge (e.g. wrapping holyWisp's hw_ext_registry).
void holt_filter_set_ext_bridge(holt_filter_engine *eng, const holt_ext_bridge_ops *ops, void *ud);

// Vendor catalog lookup helpers.
const holt_filter_vendor_info *holt_filter_vendors(size_t *count_out);
const holt_filter_vendor_info *holt_filter_find_vendor(const char *slug);

// Normalize user input into canonical URL ("https://example.org/") and lowercased host.
int holt_filter_canonicalize_url(const char *input, char *url_out, size_t url_cap,
                                 char *host_out, size_t host_cap);

// Run single-vendor or all-vendor check with optional Redis cache.
int holt_filter_check(holt_filter_engine *eng, const holt_filter_req *req,
                      holt_filter_report *out);

// Run bulk check over comma-separated URLs (matching Solar /bulkcheck) with pagination.
int holt_filter_bulk_check(holt_filter_engine *eng, const char *comma_urls,
                           size_t page, size_t page_size, int nocache, int showms,
                           int expanded, holt_filter_bulk_report *out);

// Recompute blocked_count, role_score, and classification on a populated report.
void holt_filter_classify_report(holt_filter_report *report);

const char *holt_filter_verdict_name(enum holt_filter_verdict v);
const char *holt_filter_class_name(enum holt_filter_class c);

// Map a raw vendor category string (or comma-separated list) into Civil's normalized vocabulary.
// Writes up to min(cap, 3) unique static category names into out[] and returns the count written.
size_t holt_filter_normalize_category(const char *raw, const char *out[], size_t cap);

// JSON serializers (return 0 on success, -1 on truncation/error).
int holt_filter_vendors_to_json(char *out, size_t cap);
int holt_filter_vendors_to_json_for_engine(const holt_filter_engine *eng, char *out, size_t cap);
int holt_filter_report_to_json(const holt_filter_report *report, char *out, size_t cap);
int holt_filter_bulk_to_json(const holt_filter_bulk_report *bulk, char *out, size_t cap);
int holt_filter_extensions_to_json(const holt_filter_engine *eng, char *out, size_t cap);

// Solar Discord Embed JSON serializers (return 0 on success, -1 on truncation/error).
// message_id is embedded in pagination button custom_id ("bn:<id>" / "bp:<id>"); NULL uses "0".
int holt_filter_report_to_discord_embed_json(const holt_filter_report *report,
                                             char *out, size_t cap);
int holt_filter_bulk_to_discord_embed_json(const holt_filter_bulk_report *bulk,
                                           const char *message_id, char *out, size_t cap);

// Expose engine attached to holt_ctx for host integration.
holt_filter_engine *holt_get_filter_engine(holt_ctx *h);

// Internal HTTP handler invoked from holt_on_http() for /_holt/api/filter/*.
int holt_filter_handle_http(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp);

// Shared HTTP helpers (filter_check.c), used by guard_routes.c as well.

// Reads one percent-decoded query parameter. Returns 1 on hit, 0 on miss, -1 on a NUL byte or
// a value longer than cap.
int holt_query_get_param(const char *qs, const char *key, char *out, size_t cap);

// Parses "true"/"1"/"yes" and "false"/"0"/"no" case-insensitively. Returns 1 on a recognized value.
int holt_parse_bool_str(const char *s, int *out);

// Reads a top-level JSON string array into out[][512]. Returns the number of non-empty items.
int holt_json_get_str_array(const char *json, const char *key, char out[][512], size_t max_items);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_CHECK_H */
