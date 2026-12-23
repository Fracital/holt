/*
 * src/c/internal.h - internal module structs, crypto/time helpers, and sub-component declarations.
 */
#ifndef HOLT_INTERNAL_H
#define HOLT_INTERNAL_H

#include "holt/client_guard.h"
#include "holt/filter_check.h"
#include "holt/holt.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

// ---- Monotonic & wall-clock time -------------------------------------------------------------

uint64_t holt_now_ms(const holt_ctx *h);
int64_t holt_wall_sec(const holt_ctx *h);

// ---- Pure C11 crypto & JWT helpers (crypto.c) ------------------------------------------------

#define HOLT_SHA256_LEN 32

void holt_sha256(const uint8_t *data, size_t len, uint8_t out[HOLT_SHA256_LEN]);
void holt_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                      uint8_t out[HOLT_SHA256_LEN]);
int holt_ct_equal(const void *a, const void *b, size_t len);
void holt_secure_zero(void *ptr, size_t len);
int holt_rand_bytes(uint8_t *out, size_t len);

// RFC 8439 ChaCha20-Poly1305 AEAD (matches holywisp/aead.h byte-for-byte).
// Seal writes len bytes of ciphertext followed by 16-byte tag into out.
// Open reads len+16 bytes from in, writes len bytes into out, returns 0 or -1 on bad tag.
void holt_chacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *in, size_t len, uint8_t *out);
int holt_chacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *in, size_t len, uint8_t *out);
// Safe literal "%s" substitution for Redis key patterns (rejects any other '%' specifier).
int holt_format_key_pattern(const char *pat, const char *val, char *out, size_t out_cap);

// Base64url (RFC 4648 section 5, no '=' padding).
// Returns output length on success, -1 on buffer overflow or invalid input.
int holt_b64url_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
int holt_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap);

// Standard base64 (RFC 4648 section 4, with '=' padding).
// Returns output length on success, -1 on buffer overflow or invalid input.
int holt_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
int holt_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap);

// MD5 and AES-256-CBC, available only when the build defines HOLT_HAVE_OPENSSL_CRYPTO.
// holt_md5 writes 16 bytes. holt_aes_256_cbc runs one block operation with PKCS#7
// padding handled by the caller, and returns the byte count or -1.
#if defined(HOLT_HAVE_OPENSSL_CRYPTO)
int holt_md5(const uint8_t *data, size_t len, uint8_t out[16]);
int holt_aes_256_cbc(const uint8_t key[32], const uint8_t iv[16], const uint8_t *in,
                     size_t in_len, uint8_t *out, size_t out_cap, int encrypt);
#endif

// HS256 JWT helpers.
int holt_jwt_sign_hs256(const char *payload_json, const char *secret, char *out, size_t out_cap);
int holt_jwt_verify_hs256(const char *token, const char *secret, char *payload_out,
                          size_t payload_cap);

// Depth-aware top-level JSON claim helpers (rejects nested shadowing, non-integers, bad bools).
int holt_json_has_key(const char *json, const char *key);
int holt_json_get_string(const char *json, const char *key, char *out, size_t out_cap);
int holt_json_get_int64(const char *json, const char *key, int64_t *out);
int holt_json_get_bool(const char *json, const char *key, int *out);
void holt_json_escape(const char *src, char *dst, size_t dst_cap);

// ---- BYOD Domain Router (byod_route.c) -------------------------------------------------------

typedef struct holt_byod_router holt_byod_router;

holt_byod_router *holt_byod_router_new(const holt_byod_config *cfg, holt_ctx *parent);
void holt_byod_router_free(holt_byod_router *r);
enum holt_byod_site holt_byod_router_resolve(holt_byod_router *r, const char *host);
void holt_byod_router_invalidate(holt_byod_router *r, const char *domain);
size_t holt_domain_candidates(const char *norm_host,
                              char out[HOLT_MAX_DOMAIN_LABELS][HOLT_MAX_DOMAIN_LEN + 1]);

// ---- On-demand TLS Domain Approval Gate (domain_gate.c) --------------------------------------

typedef struct holt_domain_gate holt_domain_gate;

holt_domain_gate *holt_domain_gate_new(const holt_domain_gate_config *cfg, holt_ctx *parent);
void holt_domain_gate_free(holt_domain_gate *g);
enum holt_domain_decision holt_domain_gate_allow(holt_domain_gate *g, const char *sni);
void holt_domain_gate_invalidate_entry(holt_domain_gate *g, const char *sni);

// ---- Room & WebSocket Manager (room.c) -------------------------------------------------------

typedef struct holt_room_mgr holt_room_mgr;

holt_room_mgr *holt_room_mgr_new(void);
void holt_room_mgr_free(holt_room_mgr *m);
int holt_room_http_state(holt_room_mgr *m, const char *room_id, holt_http_resp *resp);
// `is_rt_stream`: 1 for /<platform>/_holt/api/rt (never rebroadcasts client frames, enforces
// platform-scoped session); 0 for /room/<id> (collaborative broadcast room).
int holt_room_on_ws(holt_ctx *h, holt_room_mgr *m, const char *room_id,
                    const char *expected_platform, int is_rt_stream,
                    holt_ws_conn *conn, const holt_ws_frame *frame);
int holt_room_publish_event(holt_ctx *h, holt_room_mgr *m, const char *room_id,
                            const char *event_type, const char *payload_json);

// ---- Main Holt Context -----------------------------------------------------------------------

struct holt_ctx {
	holt_config cfg;
	hw_app_ctx *app; // Borrowed; holt_free() never destroys app->redis or app->pg
	char principal_dk_b64[64]; // Precomputed HMAC(session_secret, "holt-chat principal v1")
	holt_byod_router *byod;
	holt_domain_gate *gate;
	holt_room_mgr *rooms;
	holt_filter_engine *filters;
	holt_guard_state *guard;
};

// Platform lookup helper (holt.c).
const holt_platform_config *holt_find_platform(const holt_ctx *h, const char *id);

// WARP kernel WireGuard tunnel fwmark selector (filter_vendor_probes.c).
// Returns 0 when disabled or unavailable.
uint32_t holt_warp_pick_mark(int is_v6);

// Returns 1 when Chrome CDP is configured and reports a loaded extension for vendor_slug.
int holt_filter_cdp_has_vendor(const char *vendor_slug);

// Offline Smoothwall mini-blocklist lookup (filter_vendor_probes.c).
// Returns 1 if blocked (cat_out filled), 0 if allowed, -1 if blocklist unavailable.
int holt_smoothwall_lookup(const char *host, char *cat_out, size_t cat_cap);

// Offline IMTLazarus category lookup (filter_vendor_probes.c).
// Returns 1 if blocked (cat_out filled), 0 if allowed, -1 if the list is unavailable.
int holt_imtlazarus_lookup(const char *host, char *cat_out, size_t cat_cap);

// Guard HTTP routes (guard_routes.c): returns 1 when the route was handled.
int holt_guard_handle_http(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp);

#endif /* HOLT_INTERNAL_H */
