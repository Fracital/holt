/*
 * src/c/filter_settle.c - CDP page-settling wait loop and continuation planner.
 *
 * Waits for a page loaded through a filter extension to stop changing before
 * the caller classifies its URL and HTML, and advances a single safe
 * continuation control when one is present without a human-verification wall.
 */
#include "holt/filter_block_detect.h"
#include "holt/filter_settle.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define SETTLE_POLL_MS          150u
#define SETTLE_WS_POLL_NS       5000000L /* 5 ms */
#define SETTLE_RECV_BUF_CAP     65536u
#define SETTLE_VALUE_BUF_CAP    32768u
#define SETTLE_HTML_BUF_CAP     24576u
#define SETTLE_URL_BUF_CAP      1024u
#define SETTLE_CMD_BUF_CAP      2048u
#define SETTLE_ACTION_BUF_CAP   1024u
#define SETTLE_CDP_MSG_ID       7

static const char *const k_continue_phrases[] = {
	"proceed to site",
	"go to site",
	"stay on page",
	"try again",
	"continue",
	"proceed",
	"allow",
	"unblock",
};

static const char k_activate_js[] =
	"(() => {"
	" const words = ['proceed to site','go to site','stay on page','try again',"
	"'continue','proceed','allow','unblock'];"
	" const isWord = c => !c || !/[a-z0-9]/i.test(c);"
	" const els = document.querySelectorAll('button,a,input[type=submit],input[type=button]');"
	" for (const el of els) {"
	" const parts = [el.textContent || '', el.getAttribute('value') || '',"
	" el.getAttribute('aria-label') || '', el.getAttribute('title') || ''];"
	" const hay = parts.join(' ').toLowerCase();"
	" for (const w of words) {"
	" const at = hay.indexOf(w);"
	" if (at === -1) continue;"
	" if (!isWord(hay.charAt(at - 1)) || !isWord(hay.charAt(at + w.length))) continue;"
	" el.click(); return true;"
	" }"
	" }"
	" return false;"
	"})()";

holt_settle_opts holt_settle_default_opts(void) {
	holt_settle_opts opts;
	opts.budget_ms = 6000u;
	opts.quiet_ms = 400u;
	opts.max_actions = 1;
	return opts;
}

static int settle_ci_prefix_n(const char *s, size_t len, const char *prefix) {
	size_t plen = strlen(prefix);
	if (len < plen) return 0;
	for (size_t i = 0; i < plen; i++) {
		if (tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) {
			return 0;
		}
	}
	return 1;
}

static int settle_ci_eq_n(const char *s, size_t len, const char *word) {
	size_t wlen = strlen(word);
	if (len != wlen) return 0;
	return settle_ci_prefix_n(s, len, word);
}

/* True when the body carries a third-party bot wall. The list lives in
 * filter_block_detect.c so the classifier and this planner cannot drift. */
static int settle_has_challenge(const char *body, size_t body_len) {
	return holt_block_detect_is_challenge(body, body_len);
}

/* Case-insensitive substring search that requires word boundaries on both
 * sides. Without the boundary test "allow" matches inside "disallow" and
 * "continue" inside "continued", which would click an unrelated control. */
static int settle_ci_contains_word_n(const char *hay, size_t hay_len,
                                     const char *needle) {
	if (!hay || !needle || !needle[0]) return 0;
	size_t nlen = strlen(needle);
	if (nlen > hay_len) return 0;
	size_t limit = hay_len - nlen;
	for (size_t i = 0; i <= limit; i++) {
		size_t j = 0;
		while (j < nlen &&
		       tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) {
			j++;
		}
		if (j != nlen) continue;
		if (i > 0 && isalnum((unsigned char)hay[i - 1])) continue;
		if (i + nlen < hay_len && isalnum((unsigned char)hay[i + nlen])) continue;
		return 1;
	}
	return 0;
}

static int settle_matches_continue_phrase(const char *text, size_t len) {
	size_t count = sizeof(k_continue_phrases) / sizeof(k_continue_phrases[0]);
	for (size_t i = 0; i < count; i++) {
		if (settle_ci_contains_word_n(text, len, k_continue_phrases[i])) {
			return 1;
		}
	}
	return 0;
}

/* Extracts the raw value slice for an HTML attribute inside an opening tag. */
static int settle_tag_attr(const char *tag, size_t tag_len, const char *name,
                           const char **val_out, size_t *val_len_out) {
	size_t i = 0;
	while (i < tag_len && tag[i] != '>' && !isspace((unsigned char)tag[i])) {
		i++;
	}
	while (i < tag_len) {
		while (i < tag_len && (isspace((unsigned char)tag[i]) || tag[i] == '/')) i++;
		if (i >= tag_len || tag[i] == '>') break;

		size_t key_start = i;
		while (i < tag_len && tag[i] != '=' && tag[i] != '>' &&
		       !isspace((unsigned char)tag[i]) && tag[i] != '/') {
			i++;
		}
		size_t key_len = i - key_start;
		while (i < tag_len && isspace((unsigned char)tag[i])) i++;
		if (i >= tag_len || tag[i] != '=') continue;
		i++;
		while (i < tag_len && isspace((unsigned char)tag[i])) i++;
		if (i >= tag_len) break;

		const char *vstart = NULL;
		size_t vlen = 0;
		if (tag[i] == '"' || tag[i] == '\'') {
			char quote = tag[i++];
			vstart = tag + i;
			while (i < tag_len && tag[i] != quote) i++;
			vlen = (size_t)((tag + i) - vstart);
			if (i < tag_len) i++;
		} else {
			vstart = tag + i;
			while (i < tag_len && !isspace((unsigned char)tag[i]) && tag[i] != '>') i++;
			vlen = (size_t)((tag + i) - vstart);
		}

		if (settle_ci_eq_n(tag + key_start, key_len, name)) {
			*val_out = vstart;
			*val_len_out = vlen;
			return 1;
		}
	}
	return 0;
}

static int settle_tag_has_continue_attr(const char *tag, size_t tag_len) {
	static const char *const k_attrs[] = { "value", "aria-label", "title" };
	for (size_t i = 0; i < sizeof(k_attrs) / sizeof(k_attrs[0]); i++) {
		const char *val = NULL;
		size_t vlen = 0;
		if (settle_tag_attr(tag, tag_len, k_attrs[i], &val, &vlen) &&
		    settle_matches_continue_phrase(val, vlen)) {
			return 1;
		}
	}
	return 0;
}

static int settle_inner_text_matches(const char *inner, size_t inner_len) {
	char plain[512];
	size_t n = 0;
	int in_tag = 0;
	for (size_t i = 0; i < inner_len && n + 1u < sizeof(plain); i++) {
		char c = inner[i];
		if (c == '<') {
			in_tag = 1;
			continue;
		}
		if (c == '>') {
			in_tag = 0;
			if (n > 0 && plain[n - 1u] != ' ') plain[n++] = ' ';
			continue;
		}
		if (in_tag) continue;
		if (isspace((unsigned char)c)) {
			if (n > 0 && plain[n - 1u] != ' ') plain[n++] = ' ';
		} else {
			plain[n++] = c;
		}
	}
	plain[n] = '\0';
	return settle_matches_continue_phrase(plain, n);
}

static const char *settle_find_close_tag(const char *p, const char *end, const char *tag_name) {
	size_t tlen = strlen(tag_name);
	while (p < end) {
		const char *lt = memchr(p, '<', (size_t)(end - p));
		if (!lt) return NULL;
		if (lt + 1 < end && lt[1] == '/') {
			const char *nm = lt + 2;
			size_t rem = (size_t)(end - nm);
			if (rem > tlen && settle_ci_prefix_n(nm, rem, tag_name)) {
				char after = nm[tlen];
				if (after == '>' || isspace((unsigned char)after)) {
					return lt;
				}
			}
		}
		p = lt + 1;
	}
	return NULL;
}

static int settle_find_continue_control(const char *body, size_t body_len) {
	const char *p = body;
	const char *end = body + body_len;

	while (p < end) {
		const char *lt = memchr(p, '<', (size_t)(end - p));
		if (!lt) break;
		const char *gt = memchr(lt + 1, '>', (size_t)(end - (lt + 1)));
		if (!gt) break;

		const char *tag = lt + 1;
		size_t tag_len = (size_t)(gt - tag);
		p = gt + 1;

		/* Skip comments and closing tags. */
		if (tag_len == 0 || tag[0] == '/' || tag[0] == '!') continue;

		size_t name_len = 0;
		while (name_len < tag_len && !isspace((unsigned char)tag[name_len]) &&
		       tag[name_len] != '/') {
			name_len++;
		}

		if (settle_ci_eq_n(tag, name_len, "input")) {
			const char *type_val = NULL;
			size_t type_len = 0;
			if (settle_tag_attr(tag, tag_len, "type", &type_val, &type_len) &&
			    (settle_ci_eq_n(type_val, type_len, "submit") ||
			     settle_ci_eq_n(type_val, type_len, "button"))) {
				if (settle_tag_has_continue_attr(tag, tag_len)) {
					return 1;
				}
			}
		} else if (settle_ci_eq_n(tag, name_len, "button")) {
			if (settle_tag_has_continue_attr(tag, tag_len)) {
				return 1;
			}
			const char *close = settle_find_close_tag(p, end, "button");
			size_t inner_len = close ? (size_t)(close - p) : (size_t)(end - p);
			if (settle_inner_text_matches(p, inner_len)) {
				return 1;
			}
		} else if (settle_ci_eq_n(tag, name_len, "a")) {
			if (settle_tag_has_continue_attr(tag, tag_len)) {
				return 1;
			}
			const char *close = settle_find_close_tag(p, end, "a");
			size_t inner_len = close ? (size_t)(close - p) : (size_t)(end - p);
			if (settle_inner_text_matches(p, inner_len)) {
				return 1;
			}
		}
	}
	return 0;
}

holt_settle_step holt_settle_plan(const char *url, const char *body,
                                  int body_changed, int actions_taken,
                                  int max_actions,
                                  char *out_action_js, size_t action_cap) {
	(void)url;
	(void)body_changed;
	if (out_action_js && action_cap > 0) {
		out_action_js[0] = '\0';
	}
	if (!body || !body[0]) {
		return HOLT_SETTLE_STEP_WAIT;
	}
	if (max_actions <= 0 || actions_taken >= max_actions) {
		return HOLT_SETTLE_STEP_WAIT;
	}
	size_t body_len = strlen(body);
	/* Never activate controls on a page with a captcha or verification check. */
	if (settle_has_challenge(body, body_len)) {
		return HOLT_SETTLE_STEP_WAIT;
	}
	if (settle_find_continue_control(body, body_len)) {
		if (out_action_js && action_cap > 0) {
			snprintf(out_action_js, action_cap, "%s", k_activate_js);
		}
		return HOLT_SETTLE_STEP_ACTIVATE;
	}
	return HOLT_SETTLE_STEP_WAIT;
}

holt_settle_step holt_settle_plan_timed(const char *url, const char *body,
                                        int body_changed,
                                        uint64_t elapsed_quiet_ms,
                                        uint64_t quiet_ms,
                                        uint64_t elapsed_total_ms,
                                        uint64_t budget_ms,
                                        int actions_taken,
                                        int max_actions,
                                        char *out_action_js, size_t action_cap) {
	if (out_action_js && action_cap > 0) {
		out_action_js[0] = '\0';
	}
	if (elapsed_total_ms >= budget_ms) {
		return HOLT_SETTLE_STEP_GIVE_UP;
	}
	holt_settle_step step = holt_settle_plan(url, body, body_changed, actions_taken,
	                                         max_actions, out_action_js, action_cap);
	if (step == HOLT_SETTLE_STEP_ACTIVATE) {
		return step;
	}
	if (!body_changed && body && body[0] && elapsed_quiet_ms >= quiet_ms) {
		return HOLT_SETTLE_STEP_SETTLED;
	}
	return HOLT_SETTLE_STEP_WAIT;
}

#ifdef HOLT_HAVE_CURL

static uint64_t settle_mono_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void settle_sleep_ms(uint64_t ms) {
	struct timespec ts;
	ts.tv_sec = (time_t)(ms / 1000u);
	ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
	nanosleep(&ts, NULL);
}

static const char *settle_json_find_key_value(const char *json, const char *key) {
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

static int settle_json_find_int_key(const char *json, const char *key, int allow_array, int *out) {
	const char *p = settle_json_find_key_value(json, key);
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

static int settle_json_find_str_after(const char *json, const char *key, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return -1;
	const char *p = settle_json_find_key_value(json, key);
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

static int settle_json_escape(const char *src, char *dst, size_t dst_cap) {
	size_t n = 0;
	for (size_t i = 0; src[i] != '\0'; i++) {
		char c = src[i];
		if (c == '"' || c == '\\') {
			if (n + 2u >= dst_cap) return -1;
			dst[n++] = '\\';
			dst[n++] = c;
		} else if (c == '\n') {
			if (n + 2u >= dst_cap) return -1;
			dst[n++] = '\\';
			dst[n++] = 'n';
		} else if (c == '\r') {
			if (n + 2u >= dst_cap) return -1;
			dst[n++] = '\\';
			dst[n++] = 'r';
		} else {
			if (n + 1u >= dst_cap) return -1;
			dst[n++] = c;
		}
	}
	dst[n] = '\0';
	return 0;
}

static int settle_ws_send_json(CURL *curl, const char *json) {
	size_t sent = 0;
	CURLcode res = curl_ws_send(curl, json, strlen(json), &sent, 0, CURLWS_TEXT);
	return res == CURLE_OK ? 0 : -1;
}

static int settle_ws_recv_msg(CURL *curl, char *buf, size_t cap, uint64_t deadline) {
	size_t rlen = 0;
	const struct curl_ws_frame *meta = NULL;
	while (settle_mono_ms() < deadline) {
		CURLcode res = curl_ws_recv(curl, buf, cap - 1u, &rlen, &meta);
		if (res == CURLE_OK && rlen > 0) {
			buf[rlen] = '\0';
			return (int)rlen;
		}
		if (res == CURLE_AGAIN) {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = SETTLE_WS_POLL_NS };
			nanosleep(&ts, NULL);
			continue;
		}
		return -1;
	}
	return -1;
}

static int settle_eval_page_state(CURL *curl, const char *session_id,
                                  uint64_t deadline,
                                  char *rbuf, size_t rbuf_cap,
                                  char *value_buf, size_t value_cap,
                                  char *url_out, size_t url_cap,
                                  char *html_out, size_t html_cap) {
	char cmd[SETTLE_CMD_BUF_CAP];
	int cn = snprintf(cmd, sizeof(cmd),
	                  "{\"id\":%d,\"sessionId\":\"%s\",\"method\":\"Runtime.evaluate\","
	                  "\"params\":{\"expression\":\"JSON.stringify({u:location.href,"
	                  "h:document.documentElement?document.documentElement.outerHTML:''})\","
	                  "\"returnByValue\":true}}",
	                  SETTLE_CDP_MSG_ID, session_id);
	if (cn <= 0 || (size_t)cn >= sizeof(cmd)) return -1;
	if (settle_ws_send_json(curl, cmd) != 0) return -1;

	while (settle_mono_ms() < deadline) {
		int rlen = settle_ws_recv_msg(curl, rbuf, rbuf_cap, deadline);
		if (rlen <= 0) return -1;
		int id = -1;
		if (settle_json_find_int_key(rbuf, "id", 0, &id) != 0 || id != SETTLE_CDP_MSG_ID) {
			continue;
		}
		if (settle_json_find_str_after(rbuf, "value", value_buf, value_cap) != 0) {
			return -1;
		}
		if (settle_json_find_str_after(value_buf, "u", url_out, url_cap) != 0) {
			return -1;
		}
		if (settle_json_find_str_after(value_buf, "h", html_out, html_cap) != 0) {
			return -1;
		}
		return 0;
	}
	return -1;
}

static int settle_eval_action(CURL *curl, const char *session_id,
                              const char *action_js, uint64_t deadline,
                              char *rbuf, size_t rbuf_cap) {
	char esc_js[SETTLE_ACTION_BUF_CAP + 256u];
	if (settle_json_escape(action_js, esc_js, sizeof(esc_js)) != 0) return -1;

	char cmd[SETTLE_CMD_BUF_CAP];
	int cn = snprintf(cmd, sizeof(cmd),
	                  "{\"id\":%d,\"sessionId\":\"%s\",\"method\":\"Runtime.evaluate\","
	                  "\"params\":{\"expression\":\"%s\",\"returnByValue\":true}}",
	                  SETTLE_CDP_MSG_ID, session_id, esc_js);
	if (cn <= 0 || (size_t)cn >= sizeof(cmd)) return -1;
	if (settle_ws_send_json(curl, cmd) != 0) return -1;

	while (settle_mono_ms() < deadline) {
		int rlen = settle_ws_recv_msg(curl, rbuf, rbuf_cap, deadline);
		if (rlen <= 0) return -1;
		int id = -1;
		if (settle_json_find_int_key(rbuf, "id", 0, &id) == 0 && id == SETTLE_CDP_MSG_ID) {
			return 0;
		}
	}
	return -1;
}

holt_settle_outcome holt_settle_page(void *curl, const char *session_id,
                                     const holt_settle_opts *opts,
                                     char *url_out, size_t url_cap,
                                     char *body_out, size_t body_cap) {
	if (url_out && url_cap > 0) url_out[0] = '\0';
	if (body_out && body_cap > 0) body_out[0] = '\0';

	if (!curl || !session_id || !session_id[0] || !url_out || url_cap == 0 ||
	    !body_out || body_cap == 0) {
		return HOLT_SETTLE_UNSETTLED;
	}

	holt_settle_opts eff = opts ? *opts : holt_settle_default_opts();
	CURL *handle = (CURL *)curl;

	char *rbuf = malloc(SETTLE_RECV_BUF_CAP);
	char *value_buf = malloc(SETTLE_VALUE_BUF_CAP);
	char *cur_html = malloc(SETTLE_HTML_BUF_CAP);
	char *prev_html = malloc(SETTLE_HTML_BUF_CAP);
	char *cur_url = malloc(SETTLE_URL_BUF_CAP);
	if (!rbuf || !value_buf || !cur_html || !prev_html || !cur_url) {
		free(rbuf);
		free(value_buf);
		free(cur_html);
		free(prev_html);
		free(cur_url);
		return HOLT_SETTLE_UNSETTLED;
	}
	prev_html[0] = '\0';
	cur_html[0] = '\0';
	cur_url[0] = '\0';

	uint64_t start_ms = settle_mono_ms();
	uint64_t deadline = start_ms + eff.budget_ms;
	uint64_t last_change_ms = start_ms;
	int have_prev = 0;
	int actions_taken = 0;
	holt_settle_outcome outcome = HOLT_SETTLE_UNSETTLED;

	for (;;) {
		uint64_t now = settle_mono_ms();
		if (now >= deadline) {
			outcome = HOLT_SETTLE_UNSETTLED;
			break;
		}

		uint64_t read_deadline = now + 3000u;
		if (read_deadline > deadline) read_deadline = deadline;

		if (settle_eval_page_state(handle, session_id, read_deadline,
		                           rbuf, SETTLE_RECV_BUF_CAP,
		                           value_buf, SETTLE_VALUE_BUF_CAP,
		                           cur_url, SETTLE_URL_BUF_CAP,
		                           cur_html, SETTLE_HTML_BUF_CAP) != 0) {
			outcome = HOLT_SETTLE_UNSETTLED;
			break;
		}

		now = settle_mono_ms();
		int body_changed = !have_prev || strcmp(cur_html, prev_html) != 0;
		if (body_changed) {
			snprintf(prev_html, SETTLE_HTML_BUF_CAP, "%s", cur_html);
			last_change_ms = now;
			have_prev = 1;
		}

		char action_js[SETTLE_ACTION_BUF_CAP];
		holt_settle_step step = holt_settle_plan_timed(
			cur_url, cur_html, body_changed,
			now - last_change_ms, eff.quiet_ms,
			now - start_ms, eff.budget_ms,
			actions_taken, eff.max_actions,
			action_js, sizeof(action_js));

		if (step == HOLT_SETTLE_STEP_SETTLED) {
			snprintf(url_out, url_cap, "%s", cur_url);
			snprintf(body_out, body_cap, "%s", cur_html);
			outcome = actions_taken > 0 ? HOLT_SETTLE_PROGRESSED : HOLT_SETTLE_LOADED;
			break;
		}

		if (step == HOLT_SETTLE_STEP_GIVE_UP) {
			outcome = HOLT_SETTLE_UNSETTLED;
			break;
		}

		if (step == HOLT_SETTLE_STEP_ACTIVATE && action_js[0] != '\0') {
			uint64_t act_deadline = now + 3000u;
			if (act_deadline > deadline) act_deadline = deadline;
			(void)settle_eval_action(handle, session_id, action_js, act_deadline,
			                         rbuf, SETTLE_RECV_BUF_CAP);
			actions_taken++;
			last_change_ms = settle_mono_ms();
		}

		now = settle_mono_ms();
		if (now >= deadline) {
			outcome = HOLT_SETTLE_UNSETTLED;
			break;
		}
		uint64_t remaining = deadline - now;
		settle_sleep_ms(remaining < SETTLE_POLL_MS ? remaining : SETTLE_POLL_MS);
	}

	free(rbuf);
	free(value_buf);
	free(cur_html);
	free(prev_html);
	free(cur_url);
	return outcome;
}

#else

holt_settle_outcome holt_settle_page(void *curl, const char *session_id,
                                     const holt_settle_opts *opts,
                                     char *url_out, size_t url_cap,
                                     char *body_out, size_t body_cap) {
	(void)curl;
	(void)session_id;
	(void)opts;
	if (url_out && url_cap > 0) url_out[0] = '\0';
	if (body_out && body_cap > 0) body_out[0] = '\0';
	return HOLT_SETTLE_UNSETTLED;
}

#endif /* HOLT_HAVE_CURL */
