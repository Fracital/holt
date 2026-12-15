/*
 * src/c/identity_token.c - HS256 identity token verification and thread-safe bounded jti
 * single-use replay cache. Mirrors main/src/server/identity-token.ts 1:1.
 */
#include "holt/identity_token.h"
#include "holt/chat_service.h"
#include "internal.h"

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- Bounded thread-safe jti replay cache ----------------------------------------------------

typedef struct jti_entry {
	char key[200]; // "<platform_id(<=32)>\n<jti(<=128)>"
	int64_t exp;
} jti_entry;

struct holt_jti_cache {
	pthread_mutex_t mu;
	jti_entry *entries;
	size_t count;
	size_t cap;
};

holt_jti_cache *holt_jti_cache_new(size_t max_entries) {
	if (max_entries == 0) {
		max_entries = HOLT_ID_TOKEN_DEFAULT_JTI_CAP;
	}
	holt_jti_cache *c = (holt_jti_cache *)calloc(1, sizeof(*c));
	if (!c) return NULL;
	c->entries = (jti_entry *)calloc(max_entries, sizeof(*c->entries));
	if (!c->entries) {
		free(c);
		return NULL;
	}
	if (pthread_mutex_init(&c->mu, NULL) != 0) {
		free(c->entries);
		free(c);
		return NULL;
	}
	c->cap = max_entries;
	c->count = 0;
	return c;
}

void holt_jti_cache_free(holt_jti_cache *cache) {
	if (!cache) return;
	pthread_mutex_destroy(&cache->mu);
	free(cache->entries);
	free(cache);
}

size_t holt_jti_cache_size(holt_jti_cache *cache) {
	if (!cache) return 0;
	pthread_mutex_lock(&cache->mu);
	size_t n = cache->count;
	pthread_mutex_unlock(&cache->mu);
	return n;
}

void holt_jti_cache_clear(holt_jti_cache *cache) {
	if (!cache) return;
	pthread_mutex_lock(&cache->mu);
	cache->count = 0;
	pthread_mutex_unlock(&cache->mu);
}

static enum holt_id_token_status jti_cache_consume(holt_jti_cache *cache, const char *platform_id,
                                                   const char *jti, int64_t exp_s, int64_t now_s) {
	char scoped[200];
	int n = snprintf(scoped, sizeof(scoped), "%s\n%s", platform_id, jti);
	if (n < 0 || (size_t)n >= sizeof(scoped)) {
		return HOLT_ID_ERR_JTI_MALFORMED;
	}

	pthread_mutex_lock(&cache->mu);

	// Sweep expired entries (exp <= now_s), matching identity-token.ts sweep().
	size_t w = 0;
	for (size_t r = 0; r < cache->count; r++) {
		if (cache->entries[r].exp > now_s) {
			if (w != r) {
				cache->entries[w] = cache->entries[r];
			}
			w++;
		}
	}
	cache->count = w;

	for (size_t i = 0; i < cache->count; i++) {
		if (strcmp(cache->entries[i].key, scoped) == 0) {
			pthread_mutex_unlock(&cache->mu);
			return HOLT_ID_ERR_REPLAY;
		}
	}

	size_t slot;
	if (cache->count < cache->cap) {
		slot = cache->count++;
	} else {
		// Evict the entry with the earliest expiry to preserve the memory bound.
		slot = 0;
		for (size_t i = 1; i < cache->count; i++) {
			if (cache->entries[i].exp < cache->entries[slot].exp) {
				slot = i;
			}
		}
	}

	snprintf(cache->entries[slot].key, sizeof(cache->entries[slot].key), "%s", scoped);
	cache->entries[slot].exp = exp_s;

	pthread_mutex_unlock(&cache->mu);
	return HOLT_ID_OK;
}

// ---- Top-level JSON helpers for null checks and aud array ------------------------------------

static const char *id_skip_ws(const char *p) {
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	return p;
}

static const char *id_skip_string(const char *p) {
	if (*p != '"') return NULL;
	p++;
	while (*p && *p != '"') {
		if (*p == '\\') {
			if (!p[1]) return NULL;
			p += 2;
		} else {
			p++;
		}
	}
	return (*p == '"') ? p + 1 : NULL;
}

static const char *id_skip_value(const char *p) {
	p = id_skip_ws(p);
	if (!*p) return NULL;
	if (*p == '"') return id_skip_string(p);
	if (*p == '{' || *p == '[') {
		char open = *p++;
		char close = (open == '{') ? '}' : ']';
		int depth = 1;
		while (*p && depth > 0) {
			if (*p == '"') {
				p = id_skip_string(p);
				if (!p) return NULL;
				continue;
			}
			if (*p == open) depth++;
			else if (*p == close) depth--;
			p++;
		}
		return (depth == 0) ? p : NULL;
	}
	while (*p && *p != ',' && *p != '}' && *p != ']' &&
	       *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
		p++;
	}
	return p;
}

static const char *id_find_top_value(const char *json, const char *key) {
	if (!json || !key || !*key) return NULL;
	size_t klen = strlen(key);
	const char *p = id_skip_ws(json);
	if (*p != '{') return NULL;
	p = id_skip_ws(p + 1);
	if (*p == '}') return NULL;

	const char *found = NULL;
	while (*p) {
		p = id_skip_ws(p);
		if (*p != '"') return NULL;
		const char *kstart = p + 1;
		const char *kend = id_skip_string(p);
		if (!kend) return NULL;
		size_t found_len = (size_t)((kend - 1) - kstart);
		p = id_skip_ws(kend);
		if (*p != ':') return NULL;
		p = id_skip_ws(p + 1);
		if (found_len == klen && memcmp(kstart, key, klen) == 0) {
			found = p; // Last-wins to match V8 JSON.parse()
		}
		p = id_skip_value(p);
		if (!p) return NULL;
		p = id_skip_ws(p);
		if (*p == ',') {
			p++;
			continue;
		}
		break;
	}
	return found;
}

static int id_is_delim(char c) {
	return c == '\0' || c == ',' || c == '}' || c == ']' ||
	       c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int id_json_is_null(const char *json, const char *key) {
	const char *v = id_find_top_value(json, key);
	if (!v) return 0;
	return strncmp(v, "null", 4) == 0 && id_is_delim(v[4]);
}

static int id_decode_string_at(const char *v, char *out, size_t out_cap, const char **end_out) {
	if (!v || *v != '"' || !out || out_cap == 0) return -1;
	v++;
	size_t o = 0;
	while (*v && *v != '"') {
		char ch = *v++;
		if (ch == '\\') {
			if (!*v) return -1;
			char esc = *v++;
			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'b':  ch = '\b'; break;
			case 'f':  ch = '\f'; break;
			case 'n':  ch = '\n'; break;
			case 'r':  ch = '\r'; break;
			case 't':  ch = '\t'; break;
			case 'u': {
				unsigned code = 0;
				for (int i = 0; i < 4; i++) {
					if (!isxdigit((unsigned char)v[i])) return -1;
					char hx = v[i];
					unsigned d = (hx >= '0' && hx <= '9') ? (unsigned)(hx - '0')
					             : (hx >= 'a' && hx <= 'f') ? (unsigned)(hx - 'a' + 10)
					                                        : (unsigned)(hx - 'A' + 10);
					code = (code << 4) | d;
				}
				v += 4;
				if (code == 0 || code > 0x7fu) return -1;
				ch = (char)code;
				break;
			}
			default: return -1;
			}
		}
		if (o + 1u >= out_cap) return -1;
		out[o++] = ch;
	}
	if (*v != '"') return -1;
	out[o] = '\0';
	if (end_out) *end_out = v + 1;
	return 0;
}

static int id_aud_has_holt(const char *payload) {
	const char *v = id_find_top_value(payload, "aud");
	if (!v) return 0;

	if (*v == '"') {
		char buf[16];
		if (id_decode_string_at(v, buf, sizeof(buf), NULL) == 0 && strcmp(buf, "holt") == 0) {
			return 1;
		}
		return 0;
	}

	if (*v != '[') return 0;
	const char *p = id_skip_ws(v + 1);
	if (*p == ']') return 0;

	int found = 0;
	while (*p) {
		p = id_skip_ws(p);
		if (*p == '"') {
			char buf[16];
			const char *next = NULL;
			if (id_decode_string_at(p, buf, sizeof(buf), &next) == 0) {
				if (strcmp(buf, "holt") == 0) found = 1;
				p = next;
			} else {
				// String longer than 15 chars cannot equal "holt"; skip it cleanly.
				p = id_skip_string(p);
				if (!p) return 0;
			}
		} else {
			p = id_skip_value(p);
			if (!p) return 0;
		}
		p = id_skip_ws(p);
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == ']') {
			return found;
		}
		return 0;
	}
	return 0;
}

// ---- Claim validators ------------------------------------------------------------------------

static int valid_subject(const char *s) {
	size_t len = strlen(s);
	if (len == 0 || len > HOLT_ID_TOKEN_SUB_MAX) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return 0;
	}
	return 1;
}

static int valid_tier(const char *s) {
	size_t len = strlen(s);
	if (len == 0 || len > HOLT_ID_TOKEN_TIER_MAX) return 0;
	if (!(s[0] >= 'a' && s[0] <= 'z')) return 0;
	for (size_t i = 1; i < len; i++) {
		char c = s[i];
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return 0;
	}
	return 1;
}

static int ascii_is_ws(unsigned char c) {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static enum holt_id_token_status validate_https_avatar(const char *url) {
	size_t len = strlen(url);
	if (len == 0 || len >= 256u) {
		return HOLT_ID_ERR_AVATAR_MALFORMED;
	}

	// Reject control characters and whitespace anywhere in the URL.
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20u || c == 0x7fu) {
			return HOLT_ID_ERR_AVATAR_MALFORMED;
		}
	}

	// Parse RFC 3986 scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"
	if (!isalpha((unsigned char)url[0])) {
		return HOLT_ID_ERR_AVATAR_MALFORMED;
	}
	size_t colon = 1;
	while (colon < len && url[colon] != ':') {
		unsigned char c = (unsigned char)url[colon];
		if (!(isalnum(c) || c == '+' || c == '-' || c == '.')) {
			return HOLT_ID_ERR_AVATAR_MALFORMED;
		}
		colon++;
	}
	if (colon >= len || url[colon] != ':') {
		return HOLT_ID_ERR_AVATAR_MALFORMED;
	}

	// Scheme must be "https" (case-insensitive).
	if (colon != 5 ||
	    tolower((unsigned char)url[0]) != 'h' ||
	    tolower((unsigned char)url[1]) != 't' ||
	    tolower((unsigned char)url[2]) != 't' ||
	    tolower((unsigned char)url[3]) != 'p' ||
	    tolower((unsigned char)url[4]) != 's') {
		return HOLT_ID_ERR_AVATAR_NOT_HTTPS;
	}

	// Must have "://" followed by a non-empty authority, and pass SSRF public-HTTPS checks
	// (rejects loopback/private/link-local/metadata IPs, localhost, non-443 ports, credentials).
	if (len < 8 || url[5] != ':' || url[6] != '/' || url[7] != '/') {
		return HOLT_ID_ERR_AVATAR_MALFORMED;
	}
	if (!holt_validate_partner_avatar_url(url)) {
		return HOLT_ID_ERR_AVATAR_MALFORMED;
	}

	const char *auth_start = url + 8;
	const char *auth_end = auth_start;
	while (*auth_end && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') {
		auth_end++;
	}
	if (auth_end == auth_start) {
		return HOLT_ID_ERR_AVATAR_MALFORMED;
	}

	// Reject embedded userinfo ('@') in avatar URLs.
	for (const char *p = auth_start; p < auth_end; p++) {
		if (*p == '@') return HOLT_ID_ERR_AVATAR_MALFORMED;
	}

	const char *port_sep = NULL;
	if (*auth_start == '[') {
		// Bracketed IPv6 literal host.
		const char *close_br = auth_start + 1;
		while (close_br < auth_end && *close_br != ']') {
			unsigned char c = (unsigned char)*close_br;
			if (!(isxdigit(c) || c == ':' || c == '.')) {
				return HOLT_ID_ERR_AVATAR_MALFORMED;
			}
			close_br++;
		}
		if (close_br == auth_start + 1 || close_br >= auth_end || *close_br != ']') {
			return HOLT_ID_ERR_AVATAR_MALFORMED;
		}
		if (close_br + 1 < auth_end) {
			if (close_br[1] != ':') return HOLT_ID_ERR_AVATAR_MALFORMED;
			port_sep = close_br + 1;
		}
	} else {
		// Domain / IPv4 host.
		const char *host_end = auth_start;
		while (host_end < auth_end && *host_end != ':') {
			char c = *host_end;
			if (c == '[' || c == ']' || c == '<' || c == '>' || c == '"' ||
			    c == '\\' || c == '^' || c == '`' || c == '{' || c == '|' || c == '}') {
				return HOLT_ID_ERR_AVATAR_MALFORMED;
			}
			host_end++;
		}
		if (host_end == auth_start) {
			return HOLT_ID_ERR_AVATAR_MALFORMED;
		}
		if (host_end < auth_end) {
			port_sep = host_end;
		}
	}

	if (port_sep) {
		const char *p = port_sep + 1;
		if (p >= auth_end) {
			return HOLT_ID_ERR_AVATAR_MALFORMED;
		}
		unsigned long port = 0;
		while (p < auth_end) {
			if (!isdigit((unsigned char)*p)) {
				return HOLT_ID_ERR_AVATAR_MALFORMED;
			}
			port = port * 10ul + (unsigned long)(*p - '0');
			if (port > 65535ul) {
				return HOLT_ID_ERR_AVATAR_MALFORMED;
			}
			p++;
		}
		if (port == 0ul) {
			return HOLT_ID_ERR_AVATAR_MALFORMED;
		}
	}

	return HOLT_ID_OK;
}

// ---- Public API ------------------------------------------------------------------------------

const char *holt_id_token_status_str(enum holt_id_token_status status) {
	switch (status) {
	case HOLT_ID_OK:                   return "ok";
	case HOLT_ID_ERR_INVALID_ARG:      return "invalid argument";
	case HOLT_ID_ERR_DISABLED:         return "this platform does not use identity tokens";
	case HOLT_ID_ERR_BAD_TOKEN:        return "bad token";
	case HOLT_ID_ERR_WRONG_ISSUER:     return "wrong issuer";
	case HOLT_ID_ERR_WRONG_AUDIENCE:   return "wrong audience";
	case HOLT_ID_ERR_IAT_REQUIRED:     return "iat is required";
	case HOLT_ID_ERR_EXP_REQUIRED:     return "exp is required";
	case HOLT_ID_ERR_FUTURE:           return "token is from the future";
	case HOLT_ID_ERR_EXPIRED:          return "token expired";
	case HOLT_ID_ERR_TTL_TOO_LONG:     return "token lifetime too long";
	case HOLT_ID_ERR_SUB_REQUIRED:     return "sub is required";
	case HOLT_ID_ERR_SUB_MALFORMED:    return "sub is malformed";
	case HOLT_ID_ERR_NAME_REQUIRED:    return "name is required";
	case HOLT_ID_ERR_AVATAR_MALFORMED: return "avatar is malformed";
	case HOLT_ID_ERR_AVATAR_NOT_HTTPS: return "avatar must be https";
	case HOLT_ID_ERR_TIER_MALFORMED:   return "tier is malformed";
	case HOLT_ID_ERR_JTI_MALFORMED:    return "jti is malformed";
	case HOLT_ID_ERR_REPLAY:           return "token already used";
	}
	return "unknown error";
}

enum holt_id_token_status holt_verify_identity_token(const char *token,
                                                     const holt_identity_platform *platform,
                                                     holt_jti_cache *jti_cache,
                                                     int64_t now_sec,
                                                     holt_principal *out) {
	if (out) {
		memset(out, 0, sizeof(*out));
	}
	if (!token || !platform || !jti_cache || !platform->id || !platform->id[0] ||
	    !platform->identity_namespace || !platform->identity_namespace[0]) {
		return HOLT_ID_ERR_INVALID_ARG;
	}
	if (strlen(platform->id) >= sizeof(out->platform_id) ||
	    strlen(platform->identity_namespace) > 32u) {
		return HOLT_ID_ERR_INVALID_ARG;
	}

	// A proxy-embedding-only platform has no token secret or issuer.
	if (!platform->secret || !platform->secret[0] ||
	    !platform->issuer || !platform->issuer[0]) {
		return HOLT_ID_ERR_DISABLED;
	}

	char payload[4096];
	if (holt_jwt_verify_hs256(token, platform->secret, payload, sizeof(payload)) != 0) {
		return HOLT_ID_ERR_BAD_TOKEN;
	}

	char iss[256];
	if (holt_json_get_string(payload, "iss", iss, sizeof(iss)) != 0 ||
	    strcmp(iss, platform->issuer) != 0) {
		return HOLT_ID_ERR_WRONG_ISSUER;
	}

	if (!id_aud_has_holt(payload)) {
		return HOLT_ID_ERR_WRONG_AUDIENCE;
	}

	int64_t iat = 0;
	int64_t exp = 0;
	if (holt_json_get_int64(payload, "iat", &iat) != 0) {
		return HOLT_ID_ERR_IAT_REQUIRED;
	}
	if (holt_json_get_int64(payload, "exp", &exp) != 0) {
		return HOLT_ID_ERR_EXP_REQUIRED;
	}
	if (iat > now_sec && ((uint64_t)iat - (uint64_t)now_sec) > (uint64_t)HOLT_ID_TOKEN_CLOCK_SKEW_SECONDS) {
		return HOLT_ID_ERR_FUTURE;
	}
	if (exp <= now_sec) {
		return HOLT_ID_ERR_EXPIRED;
	}
	if (exp > iat && ((uint64_t)exp - (uint64_t)iat) > (uint64_t)HOLT_ID_TOKEN_MAX_TTL_SECONDS) {
		return HOLT_ID_ERR_TTL_TOO_LONG;
	}

	char sub[HOLT_ID_TOKEN_SUB_MAX + 2];
	if (holt_json_get_string(payload, "sub", sub, sizeof(sub)) != 0) {
		// Distinguish missing/non-string from overly long string.
		const char *sub_v = id_find_top_value(payload, "sub");
		if (sub_v && *sub_v == '"') {
			return HOLT_ID_ERR_SUB_MALFORMED;
		}
		return HOLT_ID_ERR_SUB_REQUIRED;
	}
	if (!valid_subject(sub)) {
		return HOLT_ID_ERR_SUB_MALFORMED;
	}

	char name_raw[256];
	if (holt_json_get_string(payload, "name", name_raw, sizeof(name_raw)) != 0) {
		return HOLT_ID_ERR_NAME_REQUIRED;
	}
	const char *nstart = name_raw;
	while (*nstart && ascii_is_ws((unsigned char)*nstart)) nstart++;
	size_t nlen = strlen(nstart);
	while (nlen > 0 && ascii_is_ws((unsigned char)nstart[nlen - 1])) nlen--;
	if (nlen == 0 || nlen > HOLT_ID_TOKEN_NAME_MAX) {
		return HOLT_ID_ERR_NAME_REQUIRED;
	}

	int ev_val = 0;
	int email_verified = (holt_json_get_bool(payload, "email_verified", &ev_val) == 0 && ev_val == 1) ? 1 : 0;

	char avatar[256];
	avatar[0] = '\0';
	if (holt_json_has_key(payload, "avatar") && !id_json_is_null(payload, "avatar")) {
		char av_raw[512];
		if (holt_json_get_string(payload, "avatar", av_raw, sizeof(av_raw)) != 0) {
			return HOLT_ID_ERR_AVATAR_MALFORMED;
		}
		enum holt_id_token_status av_rc = validate_https_avatar(av_raw);
		if (av_rc != HOLT_ID_OK) {
			return av_rc;
		}
		size_t av_len = strlen(av_raw);
		memcpy(avatar, av_raw, av_len + 1u);
	}

	char tier[HOLT_ID_TOKEN_TIER_MAX + 1];
	tier[0] = '\0';
	if (holt_json_has_key(payload, "tier") && !id_json_is_null(payload, "tier")) {
		char tier_raw[64];
		if (holt_json_get_string(payload, "tier", tier_raw, sizeof(tier_raw)) != 0 ||
		    !valid_tier(tier_raw)) {
			return HOLT_ID_ERR_TIER_MALFORMED;
		}
		size_t t_len = strlen(tier_raw);
		memcpy(tier, tier_raw, t_len + 1u);
	}

	// Single-use jti check runs last so malformed tokens never burn a jti slot.
	if (holt_json_has_key(payload, "jti")) {
		char jti[HOLT_ID_TOKEN_JTI_MAX + 2];
		if (holt_json_get_string(payload, "jti", jti, sizeof(jti)) != 0) {
			return HOLT_ID_ERR_JTI_MALFORMED;
		}
		size_t jlen = strlen(jti);
		if (jlen == 0 || jlen > HOLT_ID_TOKEN_JTI_MAX) {
			return HOLT_ID_ERR_JTI_MALFORMED;
		}
		enum holt_id_token_status jrc = jti_cache_consume(jti_cache, platform->id, jti, exp, now_sec);
		if (jrc != HOLT_ID_OK) {
			return jrc;
		}
	}

	if (out) {
		holt_principal tmp;
		memset(&tmp, 0, sizeof(tmp));
		int kn = snprintf(tmp.key, sizeof(tmp.key), "%s:%s", platform->identity_namespace, sub);
		if (kn < 0 || (size_t)kn >= sizeof(tmp.key)) {
			return HOLT_ID_ERR_INVALID_ARG;
		}
		snprintf(tmp.platform_id, sizeof(tmp.platform_id), "%s", platform->id);
		memcpy(tmp.name, nstart, nlen);
		tmp.name[nlen] = '\0';
		tmp.email_verified = email_verified;

		// Platform trust boundary:
		//   - trusted platforms: avatar goes to principal.avatar.
		//   - untrusted platforms: avatar goes to principal.avatar_source only.
		//   - identity tokens never carry discord_id or admin (AGENTS.md).
		if (avatar[0]) {
			if (platform->trusted) {
				snprintf(tmp.avatar, sizeof(tmp.avatar), "%s", avatar);
			} else {
				snprintf(tmp.avatar_source, sizeof(tmp.avatar_source), "%s", avatar);
			}
		}
		if (tier[0]) {
			snprintf(tmp.tier, sizeof(tmp.tier), "%s", tier);
		}
		tmp.discord_id[0] = '\0';
		tmp.admin = 0;
		tmp.issued_at = iat;
		tmp.expires_at = exp;
		*out = tmp;
	}

	return HOLT_ID_OK;
}
