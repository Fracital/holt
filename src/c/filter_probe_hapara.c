/*
 * src/c/filter_probe_hapara.c - Hapara Highlights session state and HLBus probe.
 *
 * Implements the full Hapara Highlights v6.10.2 client flow:
 *   1. POST <api_base>/admin/config/highlights
 *   2. Regex WhiteList check (matching hlsessions J(e)) and Valid/InvalidCode check
 *   3. POST <api_base>/hlstate/student/state
 *   4. HLBus WebSocket (HLBusURL) with student registration handshake and
 *      system.guidebrowsing / system.pausesession frame parsing
 */
#define _POSIX_C_SOURCE 200809L

#include "filter_probe_deledao.h"
#include "holt/filter_creds.h"
#include "filter_probe_hapara.h"
#include "filter_probe_urlguard.h"

#include <ctype.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define HP_CONNECT_TIMEOUT_MS 2000L
#define HP_HTTP_TIMEOUT_MS    5000L
#define HP_WS_WAIT_MS            4000u
#define HP_WS_POLL_NS            20000000L
#define HP_USER_AGENT            "holt-hapara-highlights/6.10.2"
#define HP_WHITELIST_MAX_ENTRIES 64u
#define HP_WHITELIST_MAX_PAT_LEN 256u

int holt_fp_hapara_is_configured(void) {
	const char *email = holt_cred_get("HOLT_HAPARA_EMAIL");
	return (email && email[0]) ? 1 : 0;
}

static int hp_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	size_t n = strlen(host);
	if (n > 253u) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)host[i];
		if (!(isalnum(c) || c == '.' || c == '-')) return 0;
	}
	if (host[0] == '.' || host[0] == '-' || host[n - 1u] == '.' || host[n - 1u] == '-') return 0;
	return 1;
}

static void hp_json_escape(const char *src, char *dst, size_t cap) {
	if (!dst || cap == 0) return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	size_t o = 0;
	for (const char *p = src; *p && o + 2u < cap; p++) {
		unsigned char c = (unsigned char)*p;
		if (c == '"' || c == '\\') {
			if (o + 3u > cap) break;
			dst[o++] = '\\';
			dst[o++] = (char)c;
		} else if (c >= 0x20u && c != 0x7fu) {
			dst[o++] = (char)c;
		}
	}
	dst[o] = '\0';
}

static const char *hp_json_find_key_value(const char *json, const char *key) {
	if (!json || !key || !key[0]) return NULL;
	char needle[128];
	int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
	if (n <= 0 || (size_t)n >= sizeof(needle)) return NULL;
	const char *p = json;
	while ((p = strstr(p, needle)) != NULL) {
		const char *after = p + (size_t)n;
		while (*after && isspace((unsigned char)*after)) after++;
		if (*after == ':') {
			after++;
			while (*after && isspace((unsigned char)*after)) after++;
			return after;
		}
		p = after;
	}
	return NULL;
}

static int hp_json_extract_string(const char *val, char *out, size_t cap) {
	if (!val || *val != '"' || !out || cap == 0) return -1;
	val++;
	size_t o = 0;
	while (*val && *val != '"') {
		if (*val == '\\' && val[1]) {
			val++;
			char ch = *val;
			if (ch == 'n') ch = '\n';
			else if (ch == 'r') ch = '\r';
			else if (ch == 't') ch = '\t';
			if (o + 1u < cap) out[o++] = ch;
			val++;
			continue;
		}
		if (o + 1u < cap) out[o++] = *val;
		val++;
	}
	out[o] = '\0';
	return (*val == '"') ? 0 : -1;
}

static int hp_json_find_str(const char *json, const char *key, char *out, size_t cap) {
	const char *v = hp_json_find_key_value(json, key);
	if (!v) return -1;
	return hp_json_extract_string(v, out, cap);
}

static int hp_json_find_bool(const char *json, const char *key, int *out) {
	const char *v = hp_json_find_key_value(json, key);
	if (!v || !out) return -1;
	if (strncmp(v, "true", 4) == 0) {
		*out = 1;
		return 0;
	}
	if (strncmp(v, "false", 5) == 0) {
		*out = 0;
		return 0;
	}
	return -1;
}

static int hp_json_find_int64(const char *json, const char *key, int64_t *out) {
	const char *v = hp_json_find_key_value(json, key);
	if (!v || !out) return -1;
	if (!(*v == '-' || isdigit((unsigned char)*v))) return -1;
	char *endp = NULL;
	long long val = strtoll(v, &endp, 10);
	if (!endp || endp == v) return -1;
	*out = (int64_t)val;
	return 0;
}

static const char *hp_find_matching_brace(const char *start, char open_ch, char close_ch) {
	if (!start || *start != open_ch) return NULL;
	int depth = 0;
	int in_str = 0;
	for (const char *p = start; *p; p++) {
		if (in_str) {
			if (*p == '\\' && p[1]) {
				p++;
			} else if (*p == '"') {
				in_str = 0;
			}
			continue;
		}
		if (*p == '"') {
			in_str = 1;
		} else if (*p == open_ch) {
			depth++;
		} else if (*p == close_ch) {
			depth--;
			if (depth == 0) return p;
		}
	}
	return NULL;
}

static int hp_host_matches_suffix(const char *host, const char *domain) {
	if (!host || !domain || !domain[0]) return 0;
	size_t hl = strlen(host);
	size_t dl = strlen(domain);
	if (hl == dl) return strcasecmp(host, domain) == 0;
	if (hl > dl && host[hl - dl - 1u] == '.') {
		return strcasecmp(host + (hl - dl), domain) == 0;
	}
	return 0;
}

static int hp_host_suffix_match_link(const char *host, const char *link) {
	if (!host || !link || !host[0] || !link[0]) return 0;
	const char *p = link;
	const char *scheme = strstr(p, "://");
	if (scheme) p = scheme + 3;
	if (strncasecmp(p, "www.", 4) == 0) p += 4;
	const char *end = strpbrk(p, "/:?#");
	size_t dl = end ? (size_t)(end - p) : strlen(p);
	if (dl == 0 || dl >= 256u) return 0;
	char dom[256];
	memcpy(dom, p, dl);
	dom[dl] = '\0';
	const char *h = host;
	if (strncasecmp(h, "www.", 4) == 0) h += 4;
	return hp_host_matches_suffix(h, dom);
}

static int hp_google_alias_match(const char *link, const char *url) {
	if (!link || !url) return 0;
	const char *ld = strstr(link, "/d/");
	const char *ud = strstr(url, "/d/");
	if (ld && ud && (strstr(link, "docs.google.com") || strstr(link, "drive.google.com"))) {
		ld += 3;
		ud += 3;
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

static int hp_same_url_norm(const char *a, const char *b) {
	if (!a || !b) return 0;
	if (strncasecmp(a, "https://", 8) == 0) a += 8;
	else if (strncasecmp(a, "http://", 7) == 0) a += 7;
	if (strncasecmp(b, "https://", 8) == 0) b += 8;
	else if (strncasecmp(b, "http://", 7) == 0) b += 7;
	if (strncasecmp(a, "www.", 4) == 0) a += 4;
	if (strncasecmp(b, "www.", 4) == 0) b += 4;
	size_t la = strlen(a);
	size_t lb = strlen(b);
	while (la > 0 && a[la - 1u] == '/') la--;
	while (lb > 0 && b[lb - 1u] == '/') lb--;
	return (la > 0 && la == lb && strncasecmp(a, b, la) == 0) ? 1 : 0;
}

/*
 * Reject ReDoS-prone ERE patterns before passing remote WhiteList entries to regcomp():
 * caps nesting depth, total quantifier count, {m,n} repetition bounds, consecutive
 * quantifiers, and quantified groups that contain inner quantifiers or alternations.
 */
static int hp_regex_is_safe(const char *pat, size_t plen) {
	if (!pat || plen == 0 || plen > HP_WHITELIST_MAX_PAT_LEN) return 0;

	int depth = 0;
	int group_has_quant[8] = { 0 };
	int group_has_alt[8] = { 0 };
	int quant_count = 0;
	int prev_was_quant = 0;
	int in_class = 0;

	for (size_t i = 0; i < plen; i++) {
		char c = pat[i];
		if (c == '\\') {
			if (i + 1u >= plen) return 0;
			i++;
			prev_was_quant = 0;
			continue;
		}
		if (in_class) {
			if (c == ']') in_class = 0;
			continue;
		}
		if (c == '[') {
			in_class = 1;
			prev_was_quant = 0;
			continue;
		}
		if (c == '(') {
			if (depth >= 4) return 0;
			depth++;
			group_has_quant[depth] = 0;
			group_has_alt[depth] = 0;
			prev_was_quant = 0;
			continue;
		}
		if (c == '|') {
			if (depth > 0) group_has_alt[depth] = 1;
			prev_was_quant = 0;
			continue;
		}
		if (c == ')') {
			if (depth <= 0) return 0;
			int had_q = group_has_quant[depth];
			int had_a = group_has_alt[depth];
			depth--;
			if (had_q && depth > 0) group_has_quant[depth] = 1;
			/* Check if this closing group is immediately followed by a quantifier. */
			if (i + 1u < plen) {
				char nxt = pat[i + 1u];
				if (nxt == '*' || nxt == '+' || nxt == '?' || nxt == '{') {
					if (had_q || had_a) return 0;
				}
			}
			prev_was_quant = 0;
			continue;
		}
		if (c == '*' || c == '+' || c == '?') {
			if (prev_was_quant) return 0;
			quant_count++;
			if (quant_count > 8) return 0;
			if (depth > 0) group_has_quant[depth] = 1;
			prev_was_quant = 1;
			continue;
		}
		if (c == '{') {
			if (prev_was_quant) return 0;
			size_t j = i + 1u;
			unsigned long cur = 0;
			int saw_digit = 0;
			while (j < plen && pat[j] != '}') {
				if (isdigit((unsigned char)pat[j])) {
					saw_digit = 1;
					cur = cur * 10u + (unsigned long)(pat[j] - '0');
					if (cur > 16u) return 0;
				} else if (pat[j] == ',') {
					cur = 0;
				} else {
					return 0;
				}
				j++;
			}
			if (j >= plen || !saw_digit) return 0;
			i = j;
			quant_count++;
			if (quant_count > 8) return 0;
			if (depth > 0) group_has_quant[depth] = 1;
			prev_was_quant = 1;
			continue;
		}
		prev_was_quant = 0;
	}
	if (in_class || depth != 0) return 0;
	return 1;
}

int holt_fp_hapara_match_whitelist(const char *pattern, const char *url, const char *host) {
	if (!pattern || !pattern[0]) return 0;
	while (*pattern && isspace((unsigned char)*pattern)) pattern++;
	size_t plen = strlen(pattern);
	while (plen > 0 && isspace((unsigned char)pattern[plen - 1u])) plen--;
	if (plen == 0 || plen > HP_WHITELIST_MAX_PAT_LEN) return 0;

	char pat[HP_WHITELIST_MAX_PAT_LEN + 1u];
	memcpy(pat, pattern, plen);
	pat[plen] = '\0';

	if (!hp_regex_is_safe(pat, plen)) return 0;

	char target[512];
	if (url && url[0]) {
		snprintf(target, sizeof(target), "%s", url);
	} else if (host && host[0]) {
		snprintf(target, sizeof(target), "https://%s/", host);
	} else {
		return 0;
	}

	regex_t re;
	if (regcomp(&re, pat, REG_EXTENDED | REG_ICASE | REG_NOSUB) == 0) {
		int matched = (regexec(&re, target, 0, NULL, 0) == 0) ? 1 : 0;
		regfree(&re);
		if (matched) return 1;
	} else {
		if (strstr(target, pat) != NULL) return 1;
		if (host && host[0] && strstr(host, pat) != NULL) return 1;
	}
	return 0;
}

int holt_fp_hapara_parse_config(const char *body, size_t len, const char *canonical_url,
                                const char *host, holt_hapara_config *out) {
	if (!body || len == 0 || len > HOLT_HAPARA_RESP_CAP || !out) return -1;
	memset(out, 0, sizeof(*out));
	snprintf(out->classes_json, sizeof(out->classes_json), "[]");

	char *buf = (char *)malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, body, len);
	buf[len] = '\0';

	const char *p = buf;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != '[' && *p != '{') {
		free(buf);
		return -1;
	}

	if (hp_json_find_str(buf, "ID", out->user_id, sizeof(out->user_id)) != 0) {
		(void)hp_json_find_str(buf, "UserId", out->user_id, sizeof(out->user_id));
	}
	if (hp_json_find_str(buf, "PrimaryEmail", out->primary_email, sizeof(out->primary_email)) != 0 ||
	    !out->primary_email[0]) {
		(void)hp_json_find_str(buf, "Email", out->primary_email, sizeof(out->primary_email));
	}
	(void)hp_json_find_str(buf, "HLBusURL", out->hl_bus_url, sizeof(out->hl_bus_url));
	(void)hp_json_find_str(buf, "InvalidCode", out->invalid_code, sizeof(out->invalid_code));

	int valid_val = 0;
	if (hp_json_find_bool(buf, "Valid", &valid_val) == 0) {
		out->valid = valid_val;
	} else {
		/* Older responses without Valid flag are treated as valid if ID is present. */
		out->valid = (out->user_id[0] != '\0') ? 1 : 0;
	}

	const char *cp = hp_json_find_key_value(buf, "Classes");
	if (cp && *cp == '[') {
		const char *cend = hp_find_matching_brace(cp, '[', ']');
		if (cend && (size_t)(cend - cp + 1) < sizeof(out->classes_json)) {
			size_t cl = (size_t)(cend - cp + 1);
			memcpy(out->classes_json, cp, cl);
			out->classes_json[cl] = '\0';
		}
	}

	const char *wl = hp_json_find_key_value(buf, "WhiteList");
	if (wl && *wl == '[') {
		wl++;
		size_t wl_count = 0;
		while (*wl && *wl != ']' && wl_count < HP_WHITELIST_MAX_ENTRIES) {
			while (*wl && (isspace((unsigned char)*wl) || *wl == ',')) wl++;
			if (*wl != '"') break;
			char pat[HP_WHITELIST_MAX_PAT_LEN + 1u];
			if (hp_json_extract_string(wl, pat, sizeof(pat)) != 0) break;
			/* Advance past closing quote. */
			wl++;
			while (*wl && *wl != '"') {
				if (*wl == '\\' && wl[1]) wl++;
				wl++;
			}
			if (*wl == '"') wl++;
			wl_count++;
			if (holt_fp_hapara_match_whitelist(pat, canonical_url, host)) {
				out->whitelisted = 1;
				break;
			}
		}
	}

	free(buf);
	return 0;
}

static int hp_eval_single_session(const char *obj, size_t obj_len, const char *canonical_url,
                                  const char *host, int64_t now_ms, holt_filter_result *out,
                                  int *had_session_out, int *found_pause_out,
                                  int *found_restrict_out) {
	if (!obj || obj_len == 0 || obj_len > HOLT_HAPARA_RESP_CAP) return -1;
	char *sbuf = (char *)malloc(obj_len + 1u);
	if (!sbuf) return -1;
	memcpy(sbuf, obj, obj_len);
	sbuf[obj_len] = '\0';

	char stype[32] = { 0 };
	if (hp_json_find_str(sbuf, "Type", stype, sizeof(stype)) != 0 || !stype[0]) {
		free(sbuf);
		return 0;
	}

	/* Check session expiry when both End and now_ms are positive. */
	int64_t end_ms = 0;
	if (now_ms > 0 && hp_json_find_int64(sbuf, "End", &end_ms) == 0 && end_ms > 0 &&
	    now_ms >= end_ms) {
		free(sbuf);
		return 0;
	}

	if (strcmp(stype, "lock") == 0) {
		if (had_session_out) *had_session_out = 1;
		free(sbuf);
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "Locked Session");
		return 1;
	}

	if (strcmp(stype, "pausescreen") == 0) {
		if (had_session_out) *had_session_out = 1;
		if (found_pause_out) *found_pause_out = 1;
		free(sbuf);
		return 0;
	}

	if (strcmp(stype, "filter") == 0 || strcmp(stype, "focus") == 0) {
		if (had_session_out) *had_session_out = 1;
		if (found_restrict_out) *found_restrict_out = 1;

		char focus_type[32] = { 0 };
		(void)hp_json_find_str(sbuf, "FocusType", focus_type, sizeof(focus_type));
		int links_only = (strcmp(stype, "focus") == 0 && strcmp(focus_type, "links") == 0);

		int host_hit = 0;
		const char *lp = hp_json_find_key_value(sbuf, "Links");
		if (lp) {
			if (*lp != '[') {
				free(sbuf);
				return -1;
			}
			lp++;
			int links_closed = 0;
			while (*lp) {
				while (*lp && isspace((unsigned char)*lp)) lp++;
				if (*lp == ']') {
					links_closed = 1;
					break;
				}
				if (*lp != '"') {
					free(sbuf);
					return -1;
				}
				char link[256];
				if (hp_json_extract_string(lp, link, sizeof(link)) != 0) {
					free(sbuf);
					return -1;
				}
				lp++;
				while (*lp && *lp != '"') {
					if (*lp == '\\' && lp[1]) lp++;
					lp++;
				}
				if (*lp != '"') {
					free(sbuf);
					return -1;
				}
				lp++;

				if (!host_hit) {
					if (links_only) {
						if ((canonical_url &&
						     (hp_same_url_norm(link, canonical_url) ||
						      hp_google_alias_match(link, canonical_url))) ||
						    (!canonical_url && host &&
						     hp_host_suffix_match_link(host, link))) {
							host_hit = 1;
						}
					} else {
						if ((host && host[0] &&
						     hp_host_suffix_match_link(host, link)) ||
						    (canonical_url &&
						     hp_google_alias_match(link, canonical_url))) {
							host_hit = 1;
						}
					}
				}

				while (*lp && isspace((unsigned char)*lp)) lp++;
				if (*lp == ',') {
					lp++;
					while (*lp && isspace((unsigned char)*lp)) lp++;
					if (*lp == ']') {
						free(sbuf);
						return -1;
					}
				} else if (*lp == ']') {
					links_closed = 1;
					break;
				} else {
					free(sbuf);
					return -1;
				}
			}
			if (!links_closed) {
				free(sbuf);
				return -1;
			}
		} else if (strcmp(stype, "focus") == 0) {
			free(sbuf);
			return -1;
		}

		if (strcmp(stype, "filter") == 0 && host_hit) {
			free(sbuf);
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Filter Session Block");
			return 1;
		}
		if (strcmp(stype, "focus") == 0 && !host_hit) {
			free(sbuf);
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "Focus Session Block");
			return 1;
		}
	}

	free(sbuf);
	return 0;
}

int holt_fp_hapara_eval_state(const char *body, size_t len, const char *canonical_url,
                              const char *host, int64_t now_ms, holt_filter_result *out,
                              int *had_session_out) {
	if (had_session_out) *had_session_out = 0;
	if (!body || len == 0 || len > HOLT_HAPARA_RESP_CAP || !out) return -1;

	char *buf = (char *)malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, body, len);
	buf[len] = '\0';

	int found_pause = 0;
	int found_restrict = 0;

	const char *sessions = hp_json_find_key_value(buf, "CurrentSessions");
	if (sessions && *sessions == '[') {
		const char *arr_end = hp_find_matching_brace(sessions, '[', ']');
		if (!arr_end) {
			free(buf);
			return -1;
		}
		const char *p = sessions + 1;
		while (p < arr_end) {
			while (p < arr_end && (isspace((unsigned char)*p) || *p == ',')) p++;
			if (p >= arr_end || *p != '{') break;
			const char *oend = hp_find_matching_brace(p, '{', '}');
			if (!oend || oend > arr_end) break;
			int rc = hp_eval_single_session(p, (size_t)(oend - p + 1), canonical_url, host,
			                                now_ms, out, had_session_out, &found_pause,
			                                &found_restrict);
			if (rc < 0) {
				free(buf);
				return -1;
			}
			if (rc == 1) {
				free(buf);
				return 0;
			}
			p = oend + 1;
		}
	} else {
		/* Support evaluating a standalone Session object directly. */
		const char *p = buf;
		while (*p && isspace((unsigned char)*p)) p++;
		if (*p == '{' && hp_json_find_key_value(p, "Type") != NULL) {
			const char *oend = hp_find_matching_brace(p, '{', '}');
			if (!oend) {
				free(buf);
				return -1;
			}
			int rc = hp_eval_single_session(p, (size_t)(oend - p + 1), canonical_url, host,
			                                now_ms, out, had_session_out, &found_pause,
			                                &found_restrict);
			if (rc < 0) {
				free(buf);
				return -1;
			}
			if (rc == 1) {
				free(buf);
				return 0;
			}
		} else {
			free(buf);
			return -1;
		}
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

int holt_fp_hapara_parse_ws_message(const char *msg, size_t len, const char *canonical_url,
                                    const char *host, int64_t now_ms, holt_filter_result *out,
                                    int *handled_out) {
	if (handled_out) *handled_out = 0;
	if (!msg || len == 0 || len > HOLT_HAPARA_RESP_CAP || !out) return -1;

	char *buf = (char *)malloc(len + 1u);
	if (!buf) return -1;
	memcpy(buf, msg, len);
	buf[len] = '\0';

	const char *p = buf;
	while (*p && isspace((unsigned char)*p)) p++;
	if (*p != '{') {
		free(buf);
		return -1;
	}

	if (hp_json_find_key_value(buf, "CurrentSessions") != NULL) {
		int had = 0;
		int rc = holt_fp_hapara_eval_state(buf, len, canonical_url, host, now_ms, out, &had);
		if (rc == 0 && handled_out) *handled_out = had;
		free(buf);
		return rc;
	}

	char msg_type[64] = { 0 };
	if (hp_json_find_str(buf, "type", msg_type, sizeof(msg_type)) != 0) {
		free(buf);
		return 0;
	}

	if (strcmp(msg_type, "connection.successful") == 0 ||
	    strcmp(msg_type, "connection.pong") == 0 ||
	    strcmp(msg_type, "connection.ping") == 0) {
		free(buf);
		return 0;
	}

	const char *data = hp_json_find_key_value(buf, "data");
	if (!data || *data != '{') {
		free(buf);
		return 0;
	}
	const char *data_end = hp_find_matching_brace(data, '{', '}');
	if (!data_end) {
		free(buf);
		return -1;
	}

	char data_type[64] = { 0 };
	(void)hp_json_find_str(data, "type", data_type, sizeof(data_type));

	if (strcmp(msg_type, "system.guidebrowsing") == 0) {
		if (strcmp(data_type, "session.state.release") == 0) {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "Session released");
			if (handled_out) *handled_out = 1;
			free(buf);
			return 0;
		}
		if (strcmp(data_type, "session.state.create") == 0 ||
		    strcmp(data_type, "session.state.update") == 0) {
			const char *sess = hp_json_find_key_value(data, "Session");
			if (sess && *sess == '{') {
				const char *send = hp_find_matching_brace(sess, '{', '}');
				if (send && send <= data_end) {
					int had = 0;
					int rc = holt_fp_hapara_eval_state(sess, (size_t)(send - sess + 1),
					                                   canonical_url, host, now_ms, out, &had);
					if (rc == 0 && handled_out) *handled_out = had;
					free(buf);
					return rc;
				}
			}
		}
	} else if (strcmp(msg_type, "system.pausesession") == 0) {
		if (strcmp(data_type, "pausescreen.state.create") == 0) {
			out->verdict = HOLT_VERDICT_WARN;
			snprintf(out->category, sizeof(out->category), "Screen Paused");
			if (handled_out) *handled_out = 1;
			free(buf);
			return 0;
		}
		if (strcmp(data_type, "pausescreen.state.release") == 0) {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "Screen Unpaused");
			if (handled_out) *handled_out = 1;
			free(buf);
			return 0;
		}
	}

	free(buf);
	return 0;
}

int holt_fp_hapara_eval_filter_http(long http_status, const char *body, size_t len,
                                    holt_filter_result *out) {
	if (!out) return -1;
	out->verdict = HOLT_VERDICT_ERROR;
	if (http_status != 200L) {
		if (http_status == 0L) {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: Hapara Filter transport failure");
		} else {
			snprintf(out->category, sizeof(out->category),
			         "Probe error: Hapara Filter HTTP %ld", http_status);
		}
		return -1;
	}
	if (!body || len == 0) {
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Hapara Filter empty response");
		return -1;
	}
	if (holt_fp_deledao_parse_response(body, len, out) != 0) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: Hapara Filter parse failure");
		return -1;
	}
	snprintf(out->source, sizeof(out->source), "%s", HOLT_HAPARA_FILTER_SOURCE);
	return 0;
}

int holt_fp_hapara_build_ws_handshake(const char *user_id, const char *instance_id,
                                      const char *email, char *out, size_t cap) {
	if (!user_id || !user_id[0] || !instance_id || !instance_id[0] || !out || cap < 64u) {
		return -1;
	}
	const char *domain = "";
	if (email) {
		const char *at = strchr(email, '@');
		if (at && at[1]) domain = at + 1;
	}
	char esc_uid[256];
	char esc_iid[128];
	char esc_dom[256];
	hp_json_escape(user_id, esc_uid, sizeof(esc_uid));
	hp_json_escape(instance_id, esc_iid, sizeof(esc_iid));
	hp_json_escape(domain, esc_dom, sizeof(esc_dom));
	int n = snprintf(out, cap,
	                 "{\"students\":[\"%s\"],\"instance_id\":\"%s\",\"domain\":\"%s\"}",
	                 esc_uid, esc_iid, esc_dom);
	if (n <= 0 || (size_t)n >= cap) return -1;
	return 0;
}

#ifdef HOLT_HAVE_CURL

struct hp_buf {
	char *data;
	size_t len;
	size_t cap;
};

static size_t hp_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	struct hp_buf *b = (struct hp_buf *)userdata;
	if (!b || !b->data || b->cap == 0 || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t total = size * nmemb;
	size_t avail = (b->cap - 1u > b->len) ? (b->cap - 1u - b->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(b->data + b->len, ptr, copy);
		b->len += copy;
		b->data[b->len] = '\0';
	}
	return total;
}

static uint64_t hp_mono_ms(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int64_t hp_wall_ms(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
	return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
}

static int hp_http_post_json(const char *url, const char *body, char *out, size_t out_cap,
                             long *http_code_out) {
	if (!url || !body || !out || out_cap < 2u) return -1;
	if (!holt_fp_urlguard_check_https_url_impl(url)) return -1;
	out[0] = '\0';
	if (http_code_out) *http_code_out = 0;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct hp_buf b = { .data = out, .len = 0, .cap = out_cap };
	struct curl_slist *hdrs = NULL;
	hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
	hdrs = curl_slist_append(hdrs, "Accept: application/json");

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, HP_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(body));
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, hp_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &b);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, HP_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, HP_HTTP_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

	CURLcode rc = curl_easy_perform(curl);
	long code = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
		if (http_code_out) *http_code_out = code;
	}
	curl_slist_free_all(hdrs);
	curl_easy_cleanup(curl);
	return (rc == CURLE_OK && code >= 200L && code < 300L) ? 0 : -1;
}

static int hp_api_base(char *out, size_t cap) {
	const char *env = holt_cred_get("HOLT_HAPARA_API_BASE");
	const char *base = (env && env[0]) ? env : HOLT_HAPARA_DEFAULT_API_BASE;
	size_t n = strlen(base);
	while (n > 0 && base[n - 1u] == '/') n--;
	int w = snprintf(out, cap, "%.*s", (int)n, base);
	if (w <= 0 || (size_t)w >= cap) return -1;
	return holt_fp_urlguard_check_https_url_impl(out) ? 0 : -1;
}

int holt_fp_hapara_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	if (!out) return -1;
	if (!host || !hp_is_safe_host(host)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: invalid host");
		return -1;
	}

	/* Default zero-key path: Hapara Filter is white-labeled Deledao and queries
	 * cc.deledao.com/GetCategory with the vendor-global demo constant. */
	const char *email = holt_cred_get("HOLT_HAPARA_EMAIL");
	if (!email || !email[0]) {
		int rc = holt_fp_deledao_probe_check(ud, vendor, canonical_url, host, out);
		if (rc != 0) {
			out->verdict = HOLT_VERDICT_ERROR;
			return -1;
		}
		snprintf(out->source, sizeof(out->source), "%s", HOLT_HAPARA_FILTER_SOURCE);
		return 0;
	}

	char api_base[256];
	if (hp_api_base(api_base, sizeof(api_base)) != 0) {
		snprintf(out->category, sizeof(out->category), "Probe error: Hapara API base invalid");
		return -1;
	}

	char cfg_url[320];
	snprintf(cfg_url, sizeof(cfg_url), "%s%s", api_base, HOLT_HAPARA_CONFIG_PATH);

	char esc_email[256];
	hp_json_escape(email, esc_email, sizeof(esc_email));

	char cfg_req[2048];
	snprintf(cfg_req, sizeof(cfg_req),
	         "{\"flags\":["
	         "\"HAP-6944-screenshot-interval_extension\","
	         "\"PERM-0000-Allow-EyesOnMe-Escape_extension\","
	         "\"PERM-0000-debug-logging_extension\","
	         "\"HAP-9651-take-over-blocking-request\","
	         "\"HAP-9942-breaking-pause-screen-on-chromebook\","
	         "\"HAP-11000-new-deledao-id\","
	         "\"HAP-10524-normalization\","
	         "\"PS-1075-token-refresh-before-expiry\","
	         "\"SUPPORT_001-throttle-extension-logging\","
	         "\"PS-1895-enable-auth-in-extension\","
	         "\"PS-1350-student-class-level-ui-enhancements\","
	         "\"HL-05-Improvements-Focus-browsing\","
	         "\"HAP-12335-mv3-force-reinit-tabs\","
	         "\"PS-3182-Iframe-blocking\","
	         "\"PS-3816-Disable-PIP\","
	         "\"SS-01-share-screen-signalling-fix\","
	         "\"PERM-0000-share-screen-disable-force-full-screen\"],"
	         "\"emails\":[\"%s\"]}",
	         esc_email);

	char cfg_resp[HOLT_HAPARA_RESP_CAP];
	long http_code = 0;
	if (hp_http_post_json(cfg_url, cfg_req, cfg_resp, sizeof(cfg_resp), &http_code) != 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "No Hapara config available");
		return 0;
	}

	holt_hapara_config cfg;
	if (holt_fp_hapara_parse_config(cfg_resp, strlen(cfg_resp), canonical_url, host, &cfg) != 0) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Invalid Hapara config");
		return 0;
	}

	if (cfg.whitelisted) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Whitelisted");
		return 0;
	}

	if (!cfg.valid) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		if (cfg.invalid_code[0]) {
			snprintf(out->category, sizeof(out->category), "Hapara account invalid (%s)",
			         cfg.invalid_code);
		} else {
			snprintf(out->category, sizeof(out->category), "Hapara account invalid");
		}
		return 0;
	}

	const char *uid = cfg.user_id[0] ? cfg.user_id : email;
	char esc_uid[256];
	hp_json_escape(uid, esc_uid, sizeof(esc_uid));

	char st_url[320];
	snprintf(st_url, sizeof(st_url), "%s%s", api_base, HOLT_HAPARA_STATE_PATH);
	char st_req[1536];
	snprintf(st_req, sizeof(st_req), "[{\"ID\":\"%s\",\"Classes\":%s}]", esc_uid, cfg.classes_json);

	int64_t now_ms = hp_wall_ms();
	char st_resp[HOLT_HAPARA_RESP_CAP];
	int had_session = 0;
	if (hp_http_post_json(st_url, st_req, st_resp, sizeof(st_resp), &http_code) == 0) {
		if (holt_fp_hapara_eval_state(st_resp, strlen(st_resp), canonical_url, host, now_ms, out,
		                              &had_session) == 0 &&
		    had_session) {
			return 0;
		}
	}

	/* If REST returned no active session, connect to HLBusURL with the real student handshake. */
	const char *ws_url = cfg.hl_bus_url[0] ? cfg.hl_bus_url : HOLT_HAPARA_DEFAULT_HLBUS;
	char handshake[768];
	if (holt_fp_urlguard_check_wss_url_impl(ws_url) &&
	    holt_fp_hapara_build_ws_handshake(uid, "holt-probe-instance", email, handshake,
	                                      sizeof(handshake)) == 0) {
		CURL *curl = curl_easy_init();
		if (curl) {
			curl_easy_setopt(curl, CURLOPT_URL, ws_url);
			curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "wss");
			curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
			curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 2L);
			curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, HP_CONNECT_TIMEOUT_MS);
			curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)HP_WS_WAIT_MS);
			curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
			if (curl_easy_perform(curl) == CURLE_OK) {
				size_t sent = 0;
				(void)curl_ws_send(curl, handshake, strlen(handshake), &sent, 0, CURLWS_TEXT);
				static const char ping_msg[] = "{\"type\":\"connection.ping\"}";
				(void)curl_ws_send(curl, ping_msg, sizeof(ping_msg) - 1u, &sent, 0, CURLWS_TEXT);

				uint64_t deadline = hp_mono_ms() + HP_WS_WAIT_MS;
				char wbuf[8192];
				size_t rlen = 0;
				const struct curl_ws_frame *meta = NULL;
				while (hp_mono_ms() < deadline) {
					CURLcode wr = curl_ws_recv(curl, wbuf, sizeof(wbuf) - 1u, &rlen, &meta);
					if (wr == CURLE_OK && rlen > 0) {
						wbuf[rlen] = '\0';
						int handled = 0;
						if (holt_fp_hapara_parse_ws_message(wbuf, rlen, canonical_url, host,
						                                    now_ms, out, &handled) == 0 &&
						    handled) {
							had_session = 1;
							break;
						}
					} else if (wr == CURLE_AGAIN) {
						struct timespec ts = { .tv_sec = 0, .tv_nsec = HP_WS_POLL_NS };
						nanosleep(&ts, NULL);
					} else {
						break;
					}
				}
				(void)curl_ws_send(curl, "", 0, &sent, 0, CURLWS_CLOSE);
			}
			curl_easy_cleanup(curl);
		}
	}

	if (!had_session) {
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "No active session");
	}
	return 0;
}

int holt_fp_hapara_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	int has_email = holt_fp_hapara_is_configured();
	holt_filter_provider_ops ops = {
		.name = has_email ? "hapara-api" : HOLT_HAPARA_FILTER_SOURCE,
		.auth = has_email ? "env" : "none",
		.check = holt_fp_hapara_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_HAPARA_SLUG, &ops, NULL);
}

#else

int holt_fp_hapara_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                               const char *canonical_url, const char *host,
                               holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: Hapara needs libcurl");
	}
	return -1;
}

int holt_fp_hapara_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif
