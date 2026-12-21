/*
 * src/c/filter_probe_extruntime.c - Chrome extension runtime filter probe & pure parser.
 *
 * Parses bench_ext_dnr --probe / extprobe.mjs JSON output and enforces the honest-error
 * contract for all five extension-runtime failure modes so an unseeded, crashed, or
 * catch-all bundle is never misreported as HOLT_VERDICT_ALLOW.
 */
#include "filter_probe_extruntime.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_probe_error(holt_filter_result *out, const char *reason) {
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->source, sizeof(out->source), "%s", HOLT_EXTRUNTIME_SOURCE);
	snprintf(out->category, sizeof(out->category), "Probe error: %.110s",
	         (reason && *reason) ? reason : "unknown extension runtime failure");
}

holt_extruntime_action holt_fp_extruntime_parse_action(const char *action_name) {
	if (!action_name || !*action_name) return HOLT_EXT_ACT_UNKNOWN;
	if (strcmp(action_name, "none") == 0) return HOLT_EXT_ACT_NONE;
	if (strcmp(action_name, "allow") == 0) return HOLT_EXT_ACT_ALLOW;
	if (strcmp(action_name, "allowAllRequests") == 0) return HOLT_EXT_ACT_ALLOW_ALL;
	if (strcmp(action_name, "block") == 0) return HOLT_EXT_ACT_BLOCK;
	if (strcmp(action_name, "redirect") == 0) return HOLT_EXT_ACT_REDIRECT;
	if (strcmp(action_name, "upgradeScheme") == 0) return HOLT_EXT_ACT_UPGRADE_SCHEME;
	if (strcmp(action_name, "modifyHeaders") == 0) return HOLT_EXT_ACT_MODIFY_HEADERS;
	return HOLT_EXT_ACT_UNKNOWN;
}

int holt_fp_extruntime_eval_snapshot(const holt_extruntime_snapshot *snap,
                                     holt_filter_result *out) {
	if (!snap || !out) return -1;

	snprintf(out->source, sizeof(out->source), "%s", HOLT_EXTRUNTIME_SOURCE);

	/* Error case 1: extension install failed. */
	if (!snap->install_ok) {
		char msg[128];
		if (snap->install_err[0] != '\0') {
			snprintf(msg, sizeof(msg), "extension install failed (%.80s)", snap->install_err);
		} else {
			snprintf(msg, sizeof(msg), "extension install failed");
		}
		set_probe_error(out, msg);
		return 0;
	}

	/*
	 * Error case 3: JS startup threw an exception.
	 * hw_ext_install_dir / hw_ext_install_dir_seeded returns 0 even when js_snap.init_ext
	 * fails, leaving the JS exception in err[]. Never trust install_ok alone.
	 */
	if (snap->v8_init_err[0] != '\0') {
		char msg[128];
		snprintf(msg, sizeof(msg), "JS init failed (%.90s)", snap->v8_init_err);
		set_probe_error(out, msg);
		return 0;
	}

	size_t total_rules = snap->static_rule_count + snap->dynamic_rule_count +
	                     snap->session_rule_count;

	/* Error case 2: V8 not attached when extension has no static DNR rules to evaluate. */
	if (!snap->v8_attached && snap->static_rule_count == 0) {
		set_probe_error(out, "V8 runtime unavailable");
		return 0;
	}

	/*
	 * Error case 4: non-deciding or unseeded bundle.
	 * Zero DNR rules and zero blocking webRequest listeners means an empty list looks
	 * identical to nothing blocked; never emit ALLOW.
	 */
	if (total_rules == 0 && snap->wr_blocking_count == 0) {
		set_probe_error(out, "extension has no active blocking rules or listeners");
		return 0;
	}

	/* Error case 5a: target URL missing from matches[]. */
	if (!snap->target_found) {
		set_probe_error(out, "target URL missing from probe matches");
		return 0;
	}

	/* Error case 5b: hardcoded catch-all rule (e.g. interclass urlFilter:"*"). */
	if (snap->catch_all_detected &&
	    (snap->action == HOLT_EXT_ACT_BLOCK || snap->action == HOLT_EXT_ACT_REDIRECT)) {
		set_probe_error(out, "catch-all rule (not a classifier)");
		return 0;
	}

	/*
	 * Error case 6: an ALLOW nobody decided.
	 * The runtime is offline: fetch and XMLHttpRequest read packaged files only, so an
	 * extension can never load a policy list at request time. Two measured signals say
	 * the ALLOW is the absence of a policy rather than a verdict:
	 *   - host_error_count > 0: the extension's own policy fetch failed (a 503 and
	 *     friends), so the rules it holds are a stub.
	 *   - managed_schema_keys > 0 with seeded_managed_keys == 0: the bundle declares a
	 *     managed-storage policy (linewizeConnect "configuration"), and nothing was
	 *     seeded into it, so its list is empty.
	 * A BLOCK or REDIRECT is a matched rule, direct evidence, and survives both.
	 */
	int allow_unproven = 0;
	const char *allow_reason = NULL;
	if (snap->host_error_count > 0) {
		allow_unproven = 1;
		allow_reason = "extension policy fetch failed";
	} else if (snap->managed_schema_keys > 0 && snap->seeded_managed_keys == 0) {
		allow_unproven = 1;
		allow_reason = "extension policy not seeded";
	}
	if (allow_unproven && (snap->action == HOLT_EXT_ACT_ALLOW ||
	                       snap->action == HOLT_EXT_ACT_ALLOW_ALL ||
	                       snap->action == HOLT_EXT_ACT_NONE)) {
		char msg[128];
		if (snap->host_error_count > 0) {
			snprintf(msg, sizeof(msg), "%s (%zu host error(s))", allow_reason,
			         snap->host_error_count);
		} else {
			snprintf(msg, sizeof(msg), "%s (%zu managed key(s), 0 seeded)", allow_reason,
			         snap->managed_schema_keys);
		}
		set_probe_error(out, msg);
		return 0;
	}

	switch (snap->action) {
	case HOLT_EXT_ACT_BLOCK:
		out->verdict = HOLT_VERDICT_BLOCK;
		if (snap->rule_id > 0) {
			snprintf(out->category, sizeof(out->category), "Blocked by extension rule #%d",
			         (int)snap->rule_id);
		} else {
			snprintf(out->category, sizeof(out->category), "Blocked by extension webRequest");
		}
		return 0;

	case HOLT_EXT_ACT_REDIRECT:
		out->verdict = HOLT_VERDICT_BLOCK;
		if (snap->rule_id > 0) {
			snprintf(out->category, sizeof(out->category), "Redirected by extension rule #%d",
			         (int)snap->rule_id);
		} else {
			snprintf(out->category, sizeof(out->category), "Redirected by extension webRequest");
		}
		return 0;

	case HOLT_EXT_ACT_ALLOW:
	case HOLT_EXT_ACT_ALLOW_ALL:
		out->verdict = HOLT_VERDICT_ALLOW;
		if (snap->rule_id > 0) {
			snprintf(out->category, sizeof(out->category), "Allowed by extension rule #%d",
			         (int)snap->rule_id);
		} else {
			snprintf(out->category, sizeof(out->category), "Allowed by extension");
		}
		return 0;

	case HOLT_EXT_ACT_NONE:
	case HOLT_EXT_ACT_UPGRADE_SCHEME:
	case HOLT_EXT_ACT_MODIFY_HEADERS:
		out->verdict = HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "Allowed by extension");
		return 0;

	default:
		set_probe_error(out, "unrecognized extension action");
		return 0;
	}
}

/* ---- Minimal bounded JSON field extractors (zero external dependencies) ---- */

static const char *skip_ws(const char *p, const char *end) {
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
	return p;
}

static const char *parse_json_string(const char *p, const char *end, char *out, size_t cap) {
	if (p >= end || *p != '"') return NULL;
	p++;
	size_t o = 0;
	while (p < end) {
		char c = *p++;
		if (c == '"') {
			if (out && cap > 0) out[o] = '\0';
			return p;
		}
		if (c == '\\') {
			if (p >= end) return NULL;
			char esc = *p++;
			switch (esc) {
			case '"':  c = '"'; break;
			case '\\': c = '\\'; break;
			case '/':  c = '/'; break;
			case 'b':  c = '\b'; break;
			case 'f':  c = '\f'; break;
			case 'n':  c = '\n'; break;
			case 'r':  c = '\r'; break;
			case 't':  c = '\t'; break;
			case 'u':
				if (end - p < 4) return NULL;
				p += 4;
				c = '?';
				break;
			default:
				c = esc;
				break;
			}
		}
		if (out && cap > 0 && o + 1u < cap) {
			out[o++] = c;
		}
	}
	return NULL;
}

/*
 * Find `"key" : <value>` within a flat JSON object slice [obj, obj_end), skipping nested
 * objects/arrays so we never accidentally match a key inside a child array.
 */
static const char *find_obj_key(const char *obj, const char *obj_end, const char *key) {
	const char *p = skip_ws(obj, obj_end);
	if (p >= obj_end || *p != '{') return NULL;
	p++;
	size_t klen = strlen(key);
	int depth = 0;
	while (p < obj_end) {
		p = skip_ws(p, obj_end);
		if (p >= obj_end) return NULL;
		if (*p == '}') {
			if (depth == 0) return NULL;
			depth--;
			p++;
			continue;
		}
		if (*p == '{' || *p == '[') {
			depth++;
			p++;
			continue;
		}
		if (*p == ']') {
			if (depth > 0) depth--;
			p++;
			continue;
		}
		if (*p == '"') {
			char kbuf[128];
			const char *after = parse_json_string(p, obj_end, kbuf, sizeof(kbuf));
			if (!after) return NULL;
			const char *colon = skip_ws(after, obj_end);
			if (depth == 0 && colon < obj_end && *colon == ':') {
				if (strlen(kbuf) == klen && strcmp(kbuf, key) == 0) {
					return skip_ws(colon + 1, obj_end);
				}
				p = colon + 1;
				continue;
			}
			p = after;
			continue;
		}
		p++;
	}
	return NULL;
}

static int json_get_bool(const char *obj, const char *obj_end, const char *key, int *out_val) {
	const char *v = find_obj_key(obj, obj_end, key);
	if (!v) return 0;
	if ((size_t)(obj_end - v) >= 4u && memcmp(v, "true", 4u) == 0) {
		*out_val = 1;
		return 1;
	}
	if ((size_t)(obj_end - v) >= 5u && memcmp(v, "false", 5u) == 0) {
		*out_val = 0;
		return 1;
	}
	return 0;
}

static int json_get_int64(const char *obj, const char *obj_end, const char *key, int64_t *out_val) {
	const char *v = find_obj_key(obj, obj_end, key);
	if (!v || v >= obj_end) return 0;
	if (*v != '-' && !isdigit((unsigned char)*v)) return 0;
	char buf[32];
	size_t n = 0;
	if (*v == '-') buf[n++] = *v++;
	while (v < obj_end && isdigit((unsigned char)*v) && n + 1u < sizeof(buf)) {
		buf[n++] = *v++;
	}
	buf[n] = '\0';
	if (n == 0 || (n == 1 && buf[0] == '-')) return 0;
	*out_val = strtoll(buf, NULL, 10);
	return 1;
}

static int json_get_str(const char *obj, const char *obj_end, const char *key,
                        char *out, size_t cap) {
	const char *v = find_obj_key(obj, obj_end, key);
	if (!v || v >= obj_end || *v != '"') return 0;
	return parse_json_string(v, obj_end, out, cap) != NULL;
}

static int is_clean_canary_url(const char *url) {
	if (!url) return 0;
	return strcmp(url, "https://example.com/") == 0 ||
	       strcmp(url, "http://example.com/") == 0 ||
	       strcmp(url, "https://example.com") == 0;
}

static int urls_equal_loose(const char *a, const char *b) {
	if (!a || !b) return 0;
	if (strcmp(a, b) == 0) return 1;
	size_t la = strlen(a);
	size_t lb = strlen(b);
	if (la > 0 && a[la - 1u] == '/') la--;
	if (lb > 0 && b[lb - 1u] == '/') lb--;
	return la == lb && strncmp(a, b, la) == 0;
}

/*
 * Count the elements of a JSON array without allocating. hostErrors is an array of
 * strings; the count tells the evaluator that the extension's own policy fetch failed,
 * so any allow it reports is a missing policy rather than a decision.
 */
static size_t json_count_array(const char *arr, const char *end) {
	if (!arr || arr >= end || *arr != '[') return 0;
	size_t count = 0;
	const char *p = arr + 1;
	int depth = 0;
	int in_str = 0;
	int esc = 0;
	int expect_value = 1;
	for (; p < end; p++) {
		char c = *p;
		if (in_str) {
			if (esc) {
				esc = 0;
			} else if (c == '\\') {
				esc = 1;
			} else if (c == '"') {
				in_str = 0;
			}
			continue;
		}
		if (c == '"') {
			if (depth == 0 && expect_value) {
				count++;
				expect_value = 0;
			}
			in_str = 1;
			continue;
		}
		if (c == '[' || c == '{') {
			if (depth == 0 && expect_value) {
				count++;
				expect_value = 0;
			}
			depth++;
			continue;
		}
		if (c == ']' || c == '}') {
			if (depth == 0) break;
			depth--;
			continue;
		}
		if (depth == 0) {
			if (c == ',') {
				expect_value = 1;
				continue;
			}
			if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
			if (expect_value) {
				count++;
				expect_value = 0;
			}
		}
	}
	return count;
}

int holt_fp_extruntime_parse_probe_json(const char *json, size_t len,
                                        const char *target_url,
                                        holt_filter_result *out) {
	if (!out) return -1;
	memset(out, 0, sizeof(*out));

	if (!json || len == 0 || !target_url || !*target_url) {
		set_probe_error(out, "malformed probe output");
		return 0;
	}

	const char *end = json + len;
	const char *root = skip_ws(json, end);
	if (root >= end || *root != '{') {
		set_probe_error(out, "malformed probe output");
		return 0;
	}

	holt_extruntime_snapshot snap;
	memset(&snap, 0, sizeof(snap));

	/*
	 * bench_ext_dnr --probe emits "ok":true/false.
	 * extprobe.mjs omits "ok" on success and emits "id" / "matches".
	 */
	int ok_val = 0;
	if (json_get_bool(root, end, "ok", &ok_val)) {
		snap.install_ok = ok_val;
	} else if (find_obj_key(root, end, "matches") != NULL) {
		snap.install_ok = 1;
	} else {
		set_probe_error(out, "malformed probe output");
		return 0;
	}

	(void)json_get_str(root, end, "error", snap.install_err, sizeof(snap.install_err));
	(void)json_get_bool(root, end, "v8_attached", &snap.v8_attached);
	(void)json_get_str(root, end, "v8_init_err", snap.v8_init_err, sizeof(snap.v8_init_err));

	int64_t n = 0;
	if (json_get_int64(root, end, "static_rule_count", &n) && n > 0)
		snap.static_rule_count = (size_t)n;
	if (json_get_int64(root, end, "dynamic_rule_count", &n) && n > 0)
		snap.dynamic_rule_count = (size_t)n;
	if (json_get_int64(root, end, "session_rule_count", &n) && n > 0)
		snap.session_rule_count = (size_t)n;
	if (json_get_int64(root, end, "webrequestBlockingCount", &n) && n > 0)
		snap.wr_blocking_count = (size_t)n;
	{
		const char *herr = find_obj_key(root, end, "hostErrors");
		if (herr) snap.host_error_count = json_count_array(herr, end);
		const char *mschema = find_obj_key(root, end, "managedSchemaKeys");
		if (mschema) snap.managed_schema_keys = json_count_array(mschema, end);
		const char *mseeded = find_obj_key(root, end, "seededManagedKeys");
		if (mseeded) snap.seeded_managed_keys = json_count_array(mseeded, end);
	}

	/* Parse matches[] array for target_url and clean canary (example.com) catch-all check. */
	const char *arr = find_obj_key(root, end, "matches");
	int canary_blocked = 0;
	int32_t canary_rule_id = 0;
	holt_extruntime_action canary_action = HOLT_EXT_ACT_NONE;

	if (arr && arr < end && *arr == '[') {
		const char *p = arr + 1;
		while (p < end) {
			p = skip_ws(p, end);
			if (p >= end || *p == ']') break;
			if (*p == ',') { p++; continue; }
			if (*p != '{') break;

			/* Find matching '}' for this match entry object. */
			const char *obj_start = p;
			int depth = 0;
			int in_str = 0;
			while (p < end) {
				char c = *p++;
				if (in_str) {
					if (c == '\\' && p < end) { p++; continue; }
					if (c == '"') in_str = 0;
				} else {
					if (c == '"') in_str = 1;
					else if (c == '{') depth++;
					else if (c == '}') {
						depth--;
						if (depth == 0) break;
					}
				}
			}
			if (depth != 0) {
				set_probe_error(out, "malformed probe output");
				return 0;
			}
			const char *obj_end = p;

			char m_url[512] = {0};
			char m_act[64] = {0};
			char m_redir[256] = {0};
			int64_t m_rid = 0;
			if (!json_get_str(obj_start, obj_end, "url", m_url, sizeof(m_url))) continue;
			(void)json_get_str(obj_start, obj_end, "action", m_act, sizeof(m_act));
			(void)json_get_int64(obj_start, obj_end, "rule_id", &m_rid);
			(void)json_get_str(obj_start, obj_end, "redirect_url", m_redir, sizeof(m_redir));

			holt_extruntime_action act = holt_fp_extruntime_parse_action(m_act);

			if (urls_equal_loose(m_url, target_url)) {
				snap.target_found = 1;
				snap.action = act;
				snap.rule_id = (int32_t)m_rid;
				snprintf(snap.redirect_url, sizeof(snap.redirect_url), "%s", m_redir);
			}
			if (is_clean_canary_url(m_url) &&
			    (act == HOLT_EXT_ACT_BLOCK || act == HOLT_EXT_ACT_REDIRECT)) {
				canary_blocked = 1;
				canary_rule_id = (int32_t)m_rid;
				canary_action = act;
			}
		}
	}

	/*
	 * Catch-all rule detection: if the clean canary (example.com) was blocked or redirected
	 * by the same rule_id/action, this bundle is a catch-all redirector (like interclass
	 * rules/guard.json), not a URL classifier.
	 */
	if (canary_blocked && snap.target_found &&
	    snap.action == canary_action && snap.rule_id == canary_rule_id) {
		snap.catch_all_detected = 1;
	}

	return holt_fp_extruntime_eval_snapshot(&snap, out);
}

int holt_fp_extruntime_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                   const char *canonical_url, const char *host,
                                   holt_filter_result *out) {
	(void)vendor;
	(void)host;
	if (!out) return -1;

	const holt_extruntime_probe_cfg *cfg = (const holt_extruntime_probe_cfg *)ud;
	if (!cfg || !cfg->runner || !canonical_url || !*canonical_url) {
		set_probe_error(out, "extension runtime runner unconfigured");
		return 0;
	}

	char buf[32768];
	size_t n = 0;
	if (cfg->runner(cfg->runner_ud, cfg->bundle_dir, canonical_url, buf, sizeof(buf), &n) != 0) {
		set_probe_error(out, "extension runtime runner failed");
		return 0;
	}
	return holt_fp_extruntime_parse_probe_json(buf, n, canonical_url, out);
}

static void extruntime_cfg_destroy(void *ud) {
	free(ud);
}

int holt_fp_extruntime_register(holt_filter_engine *eng,
                                const holt_extruntime_probe_cfg *cfg) {
	if (!eng || !cfg || !cfg->slug[0] || !cfg->runner) return -1;

	holt_extruntime_probe_cfg *copy =
	    (holt_extruntime_probe_cfg *)calloc(1, sizeof(*copy));
	if (!copy) return -1;
	*copy = *cfg;

	holt_filter_provider_ops ops = {
		.name = HOLT_EXTRUNTIME_SOURCE,
		.auth = "none",
		.check = holt_fp_extruntime_probe_check,
		.destroy = extruntime_cfg_destroy,
	};
	if (holt_filter_register_provider(eng, copy->slug, &ops, copy) != 0) {
		free(copy);
		return -1;
	}
	return 0;
}
