/*
 * src/c/auth.c - X-BYOD-Token, X-Holt-License (HS256 JWT + bridge register), Holt Bearer
 * session JWT (all 11 claims), signed X-Holt-Principal, and distributed edge IP ban checks.
 *
 * Security invariants (AGENTS.md):
 *   - Never log a license value, BYOD token, or session secret.
 *   - Constant-time comparison on all secret/MAC checks.
 *   - No cookies or storage for identity: sessions travel strictly as Bearer tokens.
 */
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int valid_lid(const char *s) {
	size_t len = strlen(s);
	if (len < 8 || len > 64) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '_' || c == '-')) return 0;
	}
	return 1;
}

static int valid_platform_slug(const char *s) {
	size_t len = strlen(s);
	if (len == 0 || len > 32) return 0;
	if (!(s[0] >= 'a' && s[0] <= 'z')) return 0;
	for (size_t i = 1; i < len; i++) {
		char c = s[i];
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return 0;
	}
	return 1;
}

static int valid_discord_id(const char *s) {
	size_t len = strlen(s);
	if (len < 15 || len > 22) return 0;
	for (size_t i = 0; i < len; i++) {
		if (!isdigit((unsigned char)s[i])) return 0;
	}
	return 1;
}

int holt_verify_byod_token(const holt_ctx *h, const char *token) {
	if (!h || !h->cfg.byod_token[0] || !token) return 0;
	// Hash both sides before constant-time compare so token length is never leaked by timing.
	uint8_t ha[HOLT_SHA256_LEN];
	uint8_t hb[HOLT_SHA256_LEN];
	holt_sha256((const uint8_t *)h->cfg.byod_token, strlen(h->cfg.byod_token), ha);
	holt_sha256((const uint8_t *)token, strlen(token), hb);
	int eq = holt_ct_equal(ha, hb, HOLT_SHA256_LEN);
	holt_secure_zero(ha, sizeof(ha));
	holt_secure_zero(hb, sizeof(hb));
	return eq;
}

enum holt_license_status holt_check_license(const holt_ctx *h, const char *platform_id,
                                            const char *token, holt_license_info *out) {
	if (!h || !platform_id || !*platform_id) return HOLT_LIC_INVALID;
	if (!h->cfg.licensing_enabled) return HOLT_LIC_OK;
	if (!token || !*token) return HOLT_LIC_MISSING;

	while (*token == ' ' || *token == '\t' || *token == '\r' || *token == '\n') token++;
	size_t tlen = strlen(token);
	while (tlen > 0 && (token[tlen - 1] == ' ' || token[tlen - 1] == '\t' ||
	                    token[tlen - 1] == '\r' || token[tlen - 1] == '\n')) {
		tlen--;
	}
	// Matches license.ts:92-94: non-empty whitespace-only header is INVALID, not MISSING.
	if (tlen == 0 || tlen > HOLT_MAX_LICENSE_CHARS) return HOLT_LIC_INVALID;

	char trimmed[HOLT_MAX_LICENSE_CHARS + 1];
	memcpy(trimmed, token, tlen);
	trimmed[tlen] = '\0';

	char payload[2048];
	if (holt_jwt_verify_hs256(trimmed, h->cfg.license_secret, payload, sizeof(payload)) != 0) {
		return HOLT_LIC_INVALID;
	}

	char typ[32];
	char lid[65];
	char plat[33];
	int64_t iat = 0;
	int64_t exp = 0;

	if (holt_json_get_string(payload, "typ", typ, sizeof(typ)) != 0 ||
	    strcmp(typ, "holt-license") != 0) {
		return HOLT_LIC_INVALID;
	}
	if (holt_json_get_string(payload, "lid", lid, sizeof(lid)) != 0 || !valid_lid(lid)) {
		return HOLT_LIC_INVALID;
	}
	if (holt_json_get_string(payload, "platform", plat, sizeof(plat)) != 0 ||
	    !valid_platform_slug(plat)) {
		return HOLT_LIC_INVALID;
	}
	if (holt_json_get_int64(payload, "iat", &iat) != 0) {
		return HOLT_LIC_INVALID;
	}

	// Matches license.ts:80: if `exp` is present, it MUST be a valid integer.
	int has_exp = 0;
	if (holt_json_has_key(payload, "exp")) {
		if (holt_json_get_int64(payload, "exp", &exp) != 0) return HOLT_LIC_INVALID;
		has_exp = 1;
	}

	if (strcmp(plat, platform_id) != 0) return HOLT_LIC_WRONG_PLATFORM;

	for (size_t i = 0; i < h->cfg.revoked_lid_count; i++) {
		if (strcmp(h->cfg.revoked_lids[i], lid) == 0) return HOLT_LIC_REVOKED;
	}

	// Bridge license register (mirrors holt-service.ts:214-218).
	const holt_platform_config *pconf = holt_find_platform(h, platform_id);
	if (pconf && pconf->registered_lid_count > 0) {
		int found = 0;
		for (size_t i = 0; i < pconf->registered_lid_count; i++) {
			if (strcmp(pconf->registered_lids[i], lid) == 0) {
				found = 1;
				break;
			}
		}
		if (!found) return HOLT_LIC_REVOKED;
	}

	int64_t now_s = holt_wall_sec(h);
	if (has_exp && exp <= now_s) return HOLT_LIC_EXPIRED;

	if (out) {
		memset(out, 0, sizeof(*out));
		snprintf(out->lid, sizeof(out->lid), "%s", lid);
		snprintf(out->platform, sizeof(out->platform), "%s", plat);
		out->issued_at = iat;
		out->expires_at = has_exp ? exp : 0;
		(void)holt_json_get_string(payload, "note", out->note, sizeof(out->note));
	}
	return HOLT_LIC_OK;
}

static int format_principal_payload(const holt_principal *p, int64_t now_s, int64_t exp_s,
                                    const char *typ, char *payload, size_t payload_cap) {
	char key_esc[340];
	char plat_esc[72];
	char name_esc[180];
	char av_esc[520];
	char asrc_esc[520];
	char tier_esc[140];
	holt_json_escape(p->key, key_esc, sizeof(key_esc));
	holt_json_escape(p->platform_id, plat_esc, sizeof(plat_esc));
	holt_json_escape(p->name, name_esc, sizeof(name_esc));
	holt_json_escape(p->avatar, av_esc, sizeof(av_esc));
	holt_json_escape(p->avatar_source, asrc_esc, sizeof(asrc_esc));
	holt_json_escape(p->tier, tier_esc, sizeof(tier_esc));

	int pos = snprintf(payload, payload_cap,
	                   "{\"typ\":\"%s\",\"iat\":%lld,\"exp\":%lld,"
	                   "\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\",\"ev\":%s",
	                   typ, (long long)now_s, (long long)exp_s,
	                   key_esc, plat_esc, name_esc, p->email_verified ? "true" : "false");
	if (pos < 0 || (size_t)pos >= payload_cap) return -1;

	int step;
	if (p->avatar[0]) {
		step = snprintf(payload + pos, payload_cap - (size_t)pos, ",\"avatar\":\"%s\"", av_esc);
	} else {
		step = snprintf(payload + pos, payload_cap - (size_t)pos, ",\"avatar\":null");
	}
	if (step < 0 || (size_t)step >= payload_cap - (size_t)pos) return -1;
	pos += step;

	if (p->avatar_source[0]) {
		step = snprintf(payload + pos, payload_cap - (size_t)pos, ",\"asrc\":\"%s\"", asrc_esc);
		if (step < 0 || (size_t)step >= payload_cap - (size_t)pos) return -1;
		pos += step;
	}
	if (p->tier[0]) {
		step = snprintf(payload + pos, payload_cap - (size_t)pos, ",\"tier\":\"%s\"", tier_esc);
	} else {
		step = snprintf(payload + pos, payload_cap - (size_t)pos, ",\"tier\":null");
	}
	if (step < 0 || (size_t)step >= payload_cap - (size_t)pos) return -1;
	pos += step;

	if (p->discord_id[0] && valid_discord_id(p->discord_id)) {
		step = snprintf(payload + pos, payload_cap - (size_t)pos, ",\"did\":\"%s\"", p->discord_id);
		if (step < 0 || (size_t)step >= payload_cap - (size_t)pos) return -1;
		pos += step;
	}
	if (p->admin) {
		step = snprintf(payload + pos, payload_cap - (size_t)pos, ",\"adm\":true");
		if (step < 0 || (size_t)step >= payload_cap - (size_t)pos) return -1;
		pos += step;
	}
	if ((size_t)pos + 2u > payload_cap) return -1;
	payload[pos++] = '}';
	payload[pos] = '\0';
	return 0;
}

static int parse_principal_payload(const char *payload, const char *expected_typ, int64_t now_s,
                                   holt_principal *out) {
	char typ[32];
	if (holt_json_get_string(payload, "typ", typ, sizeof(typ)) != 0 ||
	    strcmp(typ, expected_typ) != 0) {
		return -1;
	}

	int64_t exp = 0;
	if (holt_json_get_int64(payload, "exp", &exp) != 0 || exp <= now_s) return -1;
	int64_t iat = 0;
	(void)holt_json_get_int64(payload, "iat", &iat);

	holt_principal tmp;
	memset(&tmp, 0, sizeof(tmp));
	if (holt_json_get_string(payload, "key", tmp.key, sizeof(tmp.key)) != 0 ||
	    holt_json_get_string(payload, "platform", tmp.platform_id, sizeof(tmp.platform_id)) != 0 ||
	    holt_json_get_string(payload, "name", tmp.name, sizeof(tmp.name)) != 0) {
		return -1;
	}

	int ev = 0;
	int adm = 0;
	if (holt_json_get_bool(payload, "ev", &ev) == 0) tmp.email_verified = ev;
	if (holt_json_get_bool(payload, "adm", &adm) == 0) tmp.admin = adm;
	(void)holt_json_get_string(payload, "avatar", tmp.avatar, sizeof(tmp.avatar));
	(void)holt_json_get_string(payload, "asrc", tmp.avatar_source, sizeof(tmp.avatar_source));
	(void)holt_json_get_string(payload, "tier", tmp.tier, sizeof(tmp.tier));

	char did[24];
	if (holt_json_get_string(payload, "did", did, sizeof(did)) == 0 && valid_discord_id(did)) {
		memcpy(tmp.discord_id, did, sizeof(tmp.discord_id));
	}
	tmp.issued_at = iat;
	tmp.expires_at = exp;

	if (out) *out = tmp;
	return 0;
}

int holt_issue_session(const holt_ctx *h, const holt_principal *p, uint32_t ttl_s,
                       char *out, size_t out_cap) {
	if (!h || !p || !out || out_cap == 0 || !h->cfg.session_secret[0]) return -1;
	if (!p->key[0] || !p->platform_id[0] || !p->name[0]) return -1;
	if (ttl_s == 0) ttl_s = 12u * 60u * 60u;

	int64_t now_s = holt_wall_sec(h);
	char payload[2048];
	if (format_principal_payload(p, now_s, now_s + (int64_t)ttl_s, "holt-session",
	                             payload, sizeof(payload)) != 0) {
		return -1;
	}
	return holt_jwt_sign_hs256(payload, h->cfg.session_secret, out, out_cap);
}

int holt_verify_session(const holt_ctx *h, const char *token, holt_principal *out) {
	if (!h || !token || !*token || !h->cfg.session_secret[0]) return -1;

	char payload[2048];
	if (holt_jwt_verify_hs256(token, h->cfg.session_secret, payload, sizeof(payload)) != 0) {
		return -1;
	}
	return parse_principal_payload(payload, "holt-session", holt_wall_sec(h), out);
}

int holt_sign_principal(const holt_ctx *h, const holt_principal *p, char *out, size_t out_cap) {
	if (!h || !p || !out || out_cap == 0 || !h->principal_dk_b64[0]) return -1;
	int64_t now_s = holt_wall_sec(h);
	char payload[2048];
	if (format_principal_payload(p, now_s, now_s + 60, "holt-principal",
	                             payload, sizeof(payload)) != 0) {
		return -1;
	}
	return holt_jwt_sign_hs256(payload, h->principal_dk_b64, out, out_cap);
}

int holt_verify_principal(const holt_ctx *h, const char *header_val, holt_principal *out) {
	if (!h || !header_val || !*header_val || !h->principal_dk_b64[0]) return -1;
	char payload[2048];
	if (holt_jwt_verify_hs256(header_val, h->principal_dk_b64, payload, sizeof(payload)) != 0) {
		return -1;
	}
	return parse_principal_payload(payload, "holt-principal", holt_wall_sec(h), out);
}

int holt_is_ip_banned(holt_ctx *h, const char *client_ip) {
	if (!h || !client_ip || !*client_ip) return 0;
	if (!h->app || !h->app->redis || !h->app->redis->ops || !h->app->redis->ops->get) return 0;

	char key[128];
	int n = snprintf(key, sizeof(key), "holt:ban:ip:%s", client_ip);
	if (n < 0 || (size_t)n >= sizeof(key)) return 0;

	char *val = NULL;
	size_t vlen = 0;
	int rc = h->app->redis->ops->get(h->app->redis->impl, key, &val, &vlen);
	free(val);
	if (rc < 0) return -1;
	return rc == 1 ? 1 : 0;
}
