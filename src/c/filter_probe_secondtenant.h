/*
 * src/c/filter_probe_secondtenant.h - Second-tenant cross-check probes for
 * AristotleK12 and ContentKeeper.
 *
 * Provides a second independent policy route for vendors that otherwise depend
 * on a single tenant credential or endpoint, so Holt can detect false positives
 * by disagreement between two policies:
 *   - aristotlek12_b: wss://hamiltoncstn.aristotleinsight.com/wss/wf
 *                     (MessagePack binary WebSocket framing, shared with primary)
 *   - contentkeeper_b: POST https://ckf01.millsapisd.net/cgi-bin/ck/re_u.cgi
 *                      (plain form POST + HTML verdict cell parser, no crypto)
 *
 * The core 44-vendor catalog in filter_check.h is fixed, so second-tenant
 * probes live in a dedicated registry initialized by
 * holt_filter_install_live_probes() and queried by slug or primary slug.
 */
#ifndef HOLT_FILTER_PROBE_SECONDTENANT_H
#define HOLT_FILTER_PROBE_SECONDTENANT_H

#include "holt/filter_check.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_ARISTOTLE2_SLUG          "aristotlek12_b"
#define HOLT_ARISTOTLE2_PRIMARY_SLUG  "aristotlek12"
#define HOLT_ARISTOTLE2_DISPLAY_NAME  "AristotleK12 (Tenant B)"
#define HOLT_ARISTOTLE2_DEFAULT_HOST  "hamiltoncstn.aristotleinsight.com"
#define HOLT_ARISTOTLE2_DEFAULT_SECRET                                                             \
	"bc49421b5659aa068f58f37986e8485bfb9d0de3c8b7bc52bdbcae18903a443c"                             \
	"0b039339039440f943fb8bc42019ffa8a2658fc1a149ee686f18bf830b47ee85"

/*
 * Third live AristotleK12 tenant recovered from the unpacked public extension
 * (jfpdbojeodfaegpeifpckcakkagamjnp v23.19.0 config.json). Note: a fourth
 * tenant (warrencs.aristotleinsight.com, 199.245.146.10) accepts the WebSocket
 * handshake but rejects all known secrets with authenticated:false, so it is
 * intentionally not registered.
 */
#define HOLT_ARISTOTLE3_SLUG          "aristotlek12_c"
#define HOLT_ARISTOTLE3_PRIMARY_SLUG  "aristotlek12"
#define HOLT_ARISTOTLE3_DISPLAY_NAME  "AristotleK12 (Tenant C)"
#define HOLT_ARISTOTLE3_DEFAULT_HOST  "aims.aristotleinsight.com"
#define HOLT_ARISTOTLE3_DEFAULT_SECRET                                                             \
	"2b876b7e2b485d7dc4dc59d683c39d8200f670186713c9dcab6c740e5f80f02c"                             \
	"51f1463e7f34d71c0274583e5e353c62eb32b72160d141ecc15ec9eb9b875529"

#define HOLT_CONTENTKEEPER2_SLUG         "contentkeeper_b"
#define HOLT_CONTENTKEEPER2_PRIMARY_SLUG "contentkeeper"
#define HOLT_CONTENTKEEPER2_DISPLAY_NAME "ContentKeeper (re_u.cgi)"
#define HOLT_CONTENTKEEPER2_DEFAULT_HOST "ckf01.millsapisd.net"
#define HOLT_CONTENTKEEPER2_REU_PATH     "/cgi-bin/ck/re_u.cgi"
#define HOLT_CONTENTKEEPER2_RESP_CAP     65536u

#define HOLT_CONTENTKEEPER3_SLUG           "contentkeeper_c"
#define HOLT_CONTENTKEEPER3_PRIMARY_SLUG   "contentkeeper"
#define HOLT_CONTENTKEEPER3_DISPLAY_NAME   "ContentKeeper (Sync Tenant C)"
#define HOLT_CONTENTKEEPER3_DEFAULT_SERVER "http://ee1126.pa.ep.contentkeeper.net"
#define HOLT_CONTENTKEEPER_SYNC_PUBLIC_KEY "ycyxT-S"

#define HOLT_CONTENTKEEPER_UK_SLUG         "contentkeeper_uk"
#define HOLT_CONTENTKEEPER_UK_PRIMARY_SLUG "contentkeeper"
#define HOLT_CONTENTKEEPER_UK_DISPLAY_NAME "ContentKeeper (UK Sync)"

#define HOLT_NETSWEEPER_DEMO_SLUG         "netsweeper_demo"
#define HOLT_NETSWEEPER_DEMO_PRIMARY_SLUG "lanschool"
#define HOLT_NETSWEEPER_DEMO_DISPLAY_NAME "Netsweeper (Demo Tenant)"
#define HOLT_NETSWEEPER_DEMO_HOST         "demo.netsweeper.com"
#define HOLT_NETSWEEPER_DEMO_SOURCE       "netsweeper-demo"

typedef struct holt_fp_secondtenant_entry {
	const char *slug;
	const char *primary_slug;
	const char *display_name;
	holt_filter_provider_ops ops;
} holt_fp_secondtenant_entry;

/*
 * Structured metadata descriptor for staged second-tenant registry entries.
 * Kept separate from holt_fp_secondtenant_entry so positional initializers in
 * sibling probe files remain untouched and warning-free.
 */
typedef struct holt_fp_secondtenant_meta {
	const char *key;
	const char *display_name;
	const char *vendor;
	const char *host;
	const char *alt_host;
	uint16_t port;
	const char *tls_posture;
	const char *method;
	const char *path;
	const char *credential_const;
	const char *category_vocab;
	const char *source_tag;
	const char *credential_env_var;
} holt_fp_secondtenant_meta;

/*
 * Explicit (primary_slug, secondary_slug) pairing for automatic cross-checks.
 * Each entry names the two distinct endpoints being compared and states what a
 * verdict disagreement between them means, so holt_fp_secondtenant_find_for_primary()
 * never depends on registration order or pairs a primary against its own endpoint:
 *   - aristotlek12  -> aristotlek12_c (lenape vs aims): tenant policy divergence (9/29)
 *   - contentkeeper -> contentkeeper_c (c93600 vs ee1126): tenant policy divergence (12/29)
 *   - lightspeed    -> lightspeed_b (62-2124-A000 vs 62-2201-A000): district policy divergence
 *   - blocksi       -> blocksi_b (Web v1 getRating vs AI LLM predict_url): classifier divergence
 *   - iboss         -> iboss_b (cluster A vs cluster B 122542/1393): tenant policy divergence
 *   - securly       -> securly_b (www.securly.com vs useast-www.securly.com): regional broker divergence
 *   - linewize      -> linewize_b (primary device vs PHYS-SMIC-US-0000-3190): device policy divergence
 *   - lanschool     -> lanschool_b (demo.netsweeper.com vs filter.wavenetcloud.netsweeper.com):
 *                      district policy divergence (15/29; skips tautological netsweeper_demo)
 *   - goguardian    -> goguardian_b (primary orgRand vs Albuquerque orgRand): district policy divergence
 *   - netsupport    -> netsupport_ctiru (classroom.cloud API vs offline Data/ctiru.txt):
 *                      per-school policy vs UK CTIRU list divergence
 */
typedef struct holt_fp_crosscheck_pair {
	const char *primary_slug;
	const char *secondary_slug;
	const char *primary_endpoint;
	const char *secondary_endpoint;
	const char *disagreement_meaning;
} holt_fp_crosscheck_pair;

typedef enum holt_fp_crosscheck_agreement {
	HOLT_CROSSCHECK_AGREE = 0,
	HOLT_CROSSCHECK_DISAGREE = 1,
	HOLT_CROSSCHECK_ERROR = 2
} holt_fp_crosscheck_agreement;

/*
 * Result of comparing a primary vendor tenant against a second tenant for one
 * host. Carries both full holt_filter_result records and an explicit
 * agree/disagree flag so disagreements are never silently hidden.
 */
typedef struct holt_fp_crosscheck_result {
	char vendor_slug[32];
	char second_slug[32];
	char host[HOLT_MAX_DOMAIN_LEN + 1];
	holt_filter_result primary;
	holt_filter_result second;
	int primary_rc;
	int second_rc;
	holt_fp_crosscheck_agreement agreement;
	int agrees;
	int disagrees;
} holt_fp_crosscheck_result;

/*
 * Build the AristotleK12 MessagePack binary auth frame (cmd=0, 9-entry map).
 * Shared by both primary and second-tenant Aristotle probes so both are
 * guaranteed to send the binary MessagePack frame required by tenants that
 * ignore JSON auth frames. Returns 0 on success, -1 on overflow or bad args.
 */
int holt_fp_aristotle_build_auth_frame(const char *secret, const char *session_id,
                                       uint8_t *out, size_t cap, size_t *len_out);

/*
 * Run an AristotleK12 WebSocket check against an explicit tenant host and
 * secret using the shared MessagePack binary framing path.
 * Defined in filter_vendor_probes.c. Returns 0 on success, -1 on error.
 */
int holt_fp_aristotle_check_tenant(const char *api_host, const char *secret,
                                   const char *host, holt_filter_result *out);

/*
 * Second-tenant AristotleK12 probe callback (HOLT_ARISTOTLE_HOST2 /
 * HOLT_ARISTOTLE_SECRET2 with hamiltoncstn.aristotleinsight.com defaults).
 */
int holt_fp_aristotle2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/*
 * Third-tenant AristotleK12 probe callback (HOLT_ARISTOTLE_HOST3 /
 * HOLT_ARISTOTLE_SECRET3 with aims.aristotleinsight.com defaults).
 * Reuses the shared MessagePack binary WebSocket framing path.
 */
int holt_fp_aristotle3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out);

/*
 * Parse a ContentKeeper re_u.cgi HTML response by locating the verdict cell
 * (color: #ff0000;'>CATEGORY -> BLOCK, color: Blue;'>CATEGORY -> ALLOW).
 * Returns 0 on success, -1 on missing verdict cell or invalid input
 * (setting out->verdict to HOLT_VERDICT_ERROR).
 */
int holt_fp_ck_reu_parse_html(const char *body, size_t len, holt_filter_result *out);

/*
 * Second-route ContentKeeper probe callback (HOLT_CONTENTKEEPER_HOST2 with
 * ckf01.millsapisd.net default). Sends a bounded form POST to
 * /cgi-bin/ck/re_u.cgi and parses the HTML verdict cell.
 */
int holt_fp_contentkeeper2_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out);

/* Return the number of verified live UK ContentKeeper sync servers (3). */
size_t holt_fp_contentkeeper_uk_server_count(void);

/* Return the i-th verified live UK ContentKeeper sync server URL, or NULL if out of range. */
const char *holt_fp_contentkeeper_uk_server(size_t index);

/*
 * Third-route ContentKeeper sync probe callback (HOLT_CONTENTKEEPER_SERVER3
 * with ee1126.pa.ep.contentkeeper.net default). Reuses the shared OpenSSL
 * salted container and JSON reply parser.
 */
int holt_fp_contentkeeper3_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                       const char *canonical_url, const char *host,
                                       holt_filter_result *out);

/*
 * UK regional ContentKeeper sync probe callback (HOLT_CONTENTKEEPER_SERVER_UK
 * override, otherwise cycles across the three verified UK sync servers).
 */
int holt_fp_contentkeeper_uk_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                         const char *canonical_url, const char *host,
                                         holt_filter_result *out);

/*
 * Netsweeper demo tenant probe callback (HOLT_NETSWEEPER_DEMO_HOST or
 * HOLT_LANSCHOOL_DEMO_HOST; defaults to demo.netsweeper.com:3431, strict TLS).
 */
int holt_fp_netsweeper_demo_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                        const char *canonical_url, const char *host,
                                        holt_filter_result *out);

/* Structured metadata lookup for staged second-tenant registry entries. */
const holt_fp_secondtenant_meta *holt_fp_secondtenant_meta_find(const char *key);
size_t holt_fp_secondtenant_meta_count(void);
const holt_fp_secondtenant_meta *holt_fp_secondtenant_meta_at(size_t index);

/* Human-readable label for holt_fp_crosscheck_agreement ("agree", "disagree", "error"). */
const char *holt_fp_crosscheck_agreement_name(holt_fp_crosscheck_agreement agreement);

/*
 * Run two injectable provider callbacks (primary_ops and second_ops) for one
 * host, populating both verdicts, categories, source tags, and explicit
 * agree/disagree/error flags. Used directly by unit tests with pure fixture
 * callbacks (zero network I/O) and by live cross-check wrappers.
 */
int holt_fp_secondtenant_crosscheck_ops(const char *primary_slug,
                                        const holt_filter_provider_ops *primary_ops,
                                        void *primary_ud,
                                        const char *second_slug,
                                        const holt_filter_provider_ops *second_ops,
                                        void *second_ud,
                                        const char *canonical_url,
                                        const char *host,
                                        holt_fp_crosscheck_result *out);

/*
 * Run primary_slug via eng and second_slug via the second-tenant registry for
 * one host, populating both verdicts, categories, source tags, and explicit
 * agree/disagree/error flags. Returns 0 when both probes were invoked, -1 on
 * bad args or unregistered second_slug.
 */
int holt_fp_secondtenant_crosscheck(holt_filter_engine *eng,
                                    const char *primary_slug,
                                    const char *second_slug,
                                    const char *canonical_url,
                                    const char *host,
                                    holt_fp_crosscheck_result *out);

/* Cross-check ContentKeeper primary (c93600) against second tenant (contentkeeper_c / ee1126). */
int holt_fp_contentkeeper_crosscheck(holt_filter_engine *eng,
                                     const char *canonical_url,
                                     const char *host,
                                     holt_fp_crosscheck_result *out);

/* Cross-check Netsweeper/LanSchool primary (demo.netsweeper.com) against district tenant (lanschool_b / wavenetcloud). */
int holt_fp_netsweeper_crosscheck(holt_filter_engine *eng,
                                  const char *canonical_url,
                                  const char *host,
                                  holt_fp_crosscheck_result *out);

/*
 * Register a single second-tenant probe entry. Idempotent by slug and
 * thread-safe. Rejects self-pairing (slug == primary_slug). Returns 0 on
 * success, -1 if entry is invalid, tautological, or registry full.
 */
int holt_fp_secondtenant_register(const holt_fp_secondtenant_entry *entry);

/*
 * Validate and register a second-tenant probe entry against its primary
 * endpoint. Rejects tautological pairs where primary_endpoint and
 * secondary_endpoint normalize to the same endpoint, reporting the reason in
 * err_out (or stderr if err_out is NULL) and returning -1 without registering.
 */
int holt_fp_secondtenant_register_pair(const holt_fp_secondtenant_entry *entry,
                                       const char *primary_endpoint,
                                       const char *secondary_endpoint,
                                       char *err_out, size_t err_cap);

/* Return 1 if two endpoint strings normalize to the same host/port/path, 0 otherwise. */
int holt_fp_secondtenant_endpoints_equal(const char *a, const char *b);

/* Explicit cross-check pairing table accessors. */
size_t holt_fp_secondtenant_pair_count(void);
const holt_fp_crosscheck_pair *holt_fp_secondtenant_pair_at(size_t index);
const holt_fp_crosscheck_pair *holt_fp_secondtenant_pair_find(const char *primary_slug);

/*
 * Register all built-in second-tenant probes. Idempotent and thread-safe.
 * Returns the number of registered second-tenant probes.
 */
int holt_fp_secondtenant_register_all(void);

/* Look up a registered second-tenant probe by its slug (e.g. "aristotlek12_b"). */
const holt_fp_secondtenant_entry *holt_fp_secondtenant_find(const char *slug);

/* Look up a registered second-tenant probe by its primary vendor slug. */
const holt_fp_secondtenant_entry *holt_fp_secondtenant_find_for_primary(const char *primary_slug);

/* Return the number of registered second-tenant probes. */
size_t holt_fp_secondtenant_count(void);

/*
 * Execute a registered second-tenant probe by slug and populate out.
 * Returns 0 on success, -1 if slug is not registered or the probe fails.
 */
int holt_fp_secondtenant_check(const char *slug, const char *canonical_url,
                               const char *host, holt_filter_result *out);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_SECONDTENANT_H */
