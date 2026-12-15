/*
 * src/c/lab_service.c - C11 holt-lab.service (1:1 port of lab/server.mjs) and holt.service
 * embed/iframe HTTP route handlers.
 *
 * Security invariants:
 *   - Lab passwords use 16-byte CSPRNG salts from /dev/urandom and PBKDF2-HMAC-SHA256 (10,000
 *     rounds by default) with constant-time verification (holt_ct_equal).
 *   - Lab sessions use 24-byte CSPRNG tokens (base64url) stored in a bounded, mutex-protected table.
 *   - Embed routes enforce holt_check_license before revealing embed mode, emit strict CSP via
 *     holt_embed_csp (never unsafe-inline/unsafe-eval in script-src), and enforce the platform
 *     origin and identity-token trust boundary on /api/session and /api/me.
 */
#include "holt/lab_service.h"
#include "internal.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// ---- Shared ASCII, CSPRNG, and PBKDF2-HMAC-SHA256 helpers ------------------------------------

static int ascii_strcasecmp(const char *a, const char *b) {
	while (*a && *b) {
		int ca = tolower((unsigned char)*a++);
		int cb = tolower((unsigned char)*b++);
		if (ca != cb) return ca - cb;
	}
	return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static int csprng_bytes(uint8_t *out, size_t len) {
	if (!out && len > 0) return -1;
	int flags = O_RDONLY;
#ifdef O_CLOEXEC
	flags |= O_CLOEXEC;
#endif
	int fd = open("/dev/urandom", flags);
	if (fd < 0) return -1;

	size_t got = 0;
	while (got < len) {
		ssize_t n = read(fd, out + got, len - got);
		if (n < 0) {
			if (errno == EINTR) continue;
			close(fd);
			return -1;
		}
		if (n == 0) {
			close(fd);
			return -1;
		}
		got += (size_t)n;
	}
	close(fd);
	return 0;
}

int holt_pbkdf2_hmac_sha256(const uint8_t *password, size_t password_len,
                            const uint8_t *salt, size_t salt_len,
                            uint32_t iterations,
                            uint8_t *dk_out, size_t dk_len) {
	if ((!password && password_len > 0) || (!salt && salt_len > 0) ||
	    !dk_out || dk_len == 0 || iterations == 0) {
		return -1;
	}
	if (salt_len > SIZE_MAX - 4u) return -1;

	uint8_t *salt_block = malloc(salt_len + 4u);
	if (!salt_block) return -1;
	if (salt_len > 0) memcpy(salt_block, salt, salt_len);

	uint8_t u[HOLT_SHA256_LEN];
	uint8_t t[HOLT_SHA256_LEN];
	size_t offset = 0;
	uint32_t block_idx = 1;

	while (offset < dk_len) {
		salt_block[salt_len + 0u] = (uint8_t)((block_idx >> 24) & 0xffu);
		salt_block[salt_len + 1u] = (uint8_t)((block_idx >> 16) & 0xffu);
		salt_block[salt_len + 2u] = (uint8_t)((block_idx >> 8) & 0xffu);
		salt_block[salt_len + 3u] = (uint8_t)(block_idx & 0xffu);

		holt_hmac_sha256(password, password_len, salt_block, salt_len + 4u, u);
		memcpy(t, u, HOLT_SHA256_LEN);

		for (uint32_t iter = 1; iter < iterations; iter++) {
			holt_hmac_sha256(password, password_len, u, HOLT_SHA256_LEN, u);
			for (size_t j = 0; j < HOLT_SHA256_LEN; j++) {
				t[j] ^= u[j];
			}
		}

		size_t take = dk_len - offset;
		if (take > HOLT_SHA256_LEN) take = HOLT_SHA256_LEN;
		memcpy(dk_out + offset, t, take);
		offset += take;
		block_idx++;
	}

	// Scrub sensitive stack/heap buffers before returning.
	memset(u, 0, sizeof(u));
	memset(t, 0, sizeof(t));
	memset(salt_block, 0, salt_len + 4u);
	free(salt_block);
	return 0;
}

// ---- Bounded string builder for JSON responses -----------------------------------------------

typedef struct json_buf {
	char *data;
	size_t cap;
	size_t len;
	int overflow;
} json_buf;

static void jb_init(json_buf *jb, char *buf, size_t cap) {
	jb->data = buf;
	jb->cap = cap;
	jb->len = 0;
	jb->overflow = (buf == NULL || cap == 0);
	if (!jb->overflow) jb->data[0] = '\0';
}

static void jb_putc(json_buf *jb, char c) {
	if (jb->overflow) return;
	if (jb->len + 1u >= jb->cap) {
		jb->overflow = 1;
		return;
	}
	jb->data[jb->len++] = c;
	jb->data[jb->len] = '\0';
}

static void jb_puts(json_buf *jb, const char *s) {
	if (jb->overflow || !s) return;
	size_t n = strlen(s);
	if (jb->len + n >= jb->cap) {
		jb->overflow = 1;
		return;
	}
	memcpy(jb->data + jb->len, s, n);
	jb->len += n;
	jb->data[jb->len] = '\0';
}

static void jb_put_i64(json_buf *jb, int64_t v) {
	char tmp[32];
	int n = snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
	if (n < 0 || (size_t)n >= sizeof(tmp)) {
		jb->overflow = 1;
		return;
	}
	jb_puts(jb, tmp);
}

static void jb_put_json_str(json_buf *jb, const char *s) {
	jb_putc(jb, '"');
	for (size_t i = 0; s && s[i]; i++) {
		unsigned char c = (unsigned char)s[i];
		switch (c) {
		case '"':  jb_puts(jb, "\\\""); break;
		case '\\': jb_puts(jb, "\\\\"); break;
		case '\b': jb_puts(jb, "\\b"); break;
		case '\f': jb_puts(jb, "\\f"); break;
		case '\n': jb_puts(jb, "\\n"); break;
		case '\r': jb_puts(jb, "\\r"); break;
		case '\t': jb_puts(jb, "\\t"); break;
		default:
			if (c < 0x20u) {
				char esc[7];
				snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
				jb_puts(jb, esc);
			} else {
				jb_putc(jb, (char)c);
			}
			break;
		}
	}
	jb_putc(jb, '"');
}

static void jb_put_json_opt_str(json_buf *jb, const char *s) {
	if (s && s[0] != '\0') {
		jb_put_json_str(jb, s);
	} else {
		jb_puts(jb, "null");
	}
}

static int resp_set_text(holt_http_resp *resp, int status, const char *content_type,
                         const char *body, size_t body_len, const char *cache_control) {
	resp->status = status;
	snprintf(resp->content_type, sizeof(resp->content_type), "%s", content_type);
	if (cache_control &&
	    holt_http_resp_set_header(resp, "Cache-Control", cache_control) != 0) {
		return -1;
	}
	if (holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff") != 0) {
		return -1;
	}
	return holt_http_resp_set_body(resp, body, body_len);
}

static int resp_set_json_error(holt_http_resp *resp, int status, const char *err_msg,
                               const char *code) {
	char buf[512];
	json_buf jb;
	jb_init(&jb, buf, sizeof(buf));
	jb_puts(&jb, "{\"error\":");
	jb_put_json_str(&jb, err_msg ? err_msg : "error");
	if (code && code[0] != '\0') {
		jb_puts(&jb, ",\"code\":");
		jb_put_json_str(&jb, code);
	}
	jb_putc(&jb, '}');
	if (jb.overflow) return -1;
	return holt_http_resp_set_json(resp, status, buf);
}

static int body_to_json_obj(const holt_http_req *req, size_t max_bytes,
                            char *out, size_t out_cap) {
	if (!req || !out || out_cap == 0) return -1;
	if (req->body_len == 0 || req->body_len > max_bytes || req->body_len >= out_cap || !req->body) {
		return -1;
	}
	for (size_t i = 0; i < req->body_len; i++) {
		if (req->body[i] == '\0') return -1;
	}
	memcpy(out, req->body, req->body_len);
	out[req->body_len] = '\0';

	// Verify outer JSON object delimiters (trimming leading/trailing ASCII whitespace).
	const char *p = out;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	if (*p != '{') return -1;
	size_t end = req->body_len;
	while (end > 0 && (out[end - 1u] == ' ' || out[end - 1u] == '\t' ||
	                   out[end - 1u] == '\r' || out[end - 1u] == '\n')) {
		end--;
	}
	if (end < 2u || out[end - 1u] != '}') return -1;
	return 0;
}

// ---- holt-lab.service (1:1 port of lab/server.mjs) -------------------------------------------

#define LAB_SESSION_TOKEN_CAP 40u // base64url(24 bytes) = 32 chars + NUL

typedef struct lab_user {
	int used;
	uint64_t id;
	char username[HOLT_LAB_MAX_USERNAME + 1u];
	uint8_t salt[HOLT_LAB_SALT_BYTES];
	uint8_t hash[HOLT_LAB_HASH_BYTES];
} lab_user;

typedef struct lab_session {
	int used;
	uint64_t seq;
	uint64_t user_id;
	char token[LAB_SESSION_TOKEN_CAP];
} lab_session;

struct holt_lab_ctx {
	pthread_mutex_t mu;
	size_t max_users;
	size_t max_sessions;
	uint32_t pbkdf2_rounds;
	uint64_t next_user_id;
	uint64_t next_session_seq;
	lab_user *users;
	lab_session *sessions;
};

static const char LAB_INDEX_HTML[] =
	"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
	"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
	"<title>holt lab</title><style>"
	":root{color-scheme:light dark;--bg:#0f1115;--fg:#e8e8ea;--muted:#9aa0a6;--line:#2a2e36;--accent:#7aa2f7}"
	"@media (prefers-color-scheme:light){:root{--bg:#fff;--fg:#16181d;--muted:#5f6368;--line:#dde1e6;--accent:#2f5bd3}}"
	"body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}"
	"main{max-width:520px;margin:0 auto;padding:32px 16px}"
	"h1{font-size:22px;margin:0 0 4px}p{color:var(--muted);margin:0 0 20px}"
	"form{display:grid;gap:8px;margin:16px 0}"
	"input,button{font:inherit;padding:8px 10px;border-radius:6px;border:1px solid var(--line);background:transparent;color:inherit}"
	"button{background:var(--accent);color:#fff;border:0;cursor:pointer}"
	".row{display:flex;gap:8px}.row button{flex:1}a{color:var(--accent)}"
	"#who{padding:10px 12px;border:1px solid var(--line);border-radius:8px}</style></head><body><main>"
	"<h1>holt lab</h1><p>A test partner site with its own accounts, for checking holt's embedding, licensing and federation.</p>"
	"<div id=\"who\">Checking who is signed in...</div>"
	"<form id=\"auth\"><input id=\"username\" placeholder=\"username\" autocomplete=\"username\" required minlength=\"3\" maxlength=\"24\">"
	"<input id=\"password\" type=\"password\" placeholder=\"password\" autocomplete=\"current-password\" required minlength=\"8\">"
	"<div class=\"row\"><button type=\"submit\" data-act=\"login\">Sign in</button><button type=\"submit\" data-act=\"signup\">Sign up</button></div></form>"
	"<p><a href=\"/chat/\">Open the chat</a> | <a href=\"/lab/account\">Account</a> | <a href=\"#\" id=\"logout\">Sign out</a></p>"
	"<script>"
	"const KEY='lab-session';"
	"const api=(p,i={})=>fetch(p,{...i,credentials:'omit',headers:{'Content-Type':'application/json',...(localStorage.getItem(KEY)?{'X-Lab-Session':localStorage.getItem(KEY)}:{})}}).then(r=>r.json());"
	"async function who(){const m=await api('/lab/api/auth/me');document.getElementById('who').textContent=m.authenticated?'Signed in as '+m.user.username+' (lab:'+m.user.id+')':'Not signed in.';}"
	"let act='login';document.querySelectorAll('[data-act]').forEach(b=>b.addEventListener('click',()=>{act=b.dataset.act;}));"
	"document.getElementById('auth').addEventListener('submit',async e=>{e.preventDefault();const r=await api('/lab/api/auth/'+act,{method:'POST',body:JSON.stringify({username:username.value,password:password.value})});if(r.sessionToken)localStorage.setItem(KEY,r.sessionToken);else alert(r.error||'failed');who();});"
	"document.getElementById('logout').addEventListener('click',async e=>{e.preventDefault();await api('/lab/api/auth/logout',{method:'POST'});localStorage.removeItem(KEY);who();});"
	"who();"
	"</script></main></body></html>";

static const char LAB_ACCOUNT_HTML[] =
	"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
	"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
	"<title>holt lab account</title></head>"
	"<body style=\"font:15px system-ui;max-width:520px;margin:32px auto;padding:0 16px\">"
	"<h1>holt lab account</h1><p id=\"me\">...</p><p><a href=\"/lab/\">Back</a></p>"
	"<script>fetch('/lab/api/auth/me',{headers:localStorage.getItem('lab-session')?{'X-Lab-Session':localStorage.getItem('lab-session')}:{}})"
	".then(r=>r.json()).then(m=>{document.getElementById('me').textContent=m.authenticated?'You are '+m.user.username+' (lab:'+m.user.id+').':'Not signed in.';});"
	"</script></body></html>";

holt_lab_ctx *holt_lab_new(const holt_lab_config *cfg) {
	size_t max_users = (cfg && cfg->max_users > 0) ? cfg->max_users : HOLT_LAB_DEFAULT_MAX_USERS;
	size_t max_sessions =
		(cfg && cfg->max_sessions > 0) ? cfg->max_sessions : HOLT_LAB_DEFAULT_MAX_SESS;
	uint32_t rounds =
		(cfg && cfg->pbkdf2_rounds > 0) ? cfg->pbkdf2_rounds : HOLT_LAB_DEFAULT_ROUNDS;

	holt_lab_ctx *lab = calloc(1, sizeof(*lab));
	if (!lab) return NULL;
	lab->users = calloc(max_users, sizeof(*lab->users));
	lab->sessions = calloc(max_sessions, sizeof(*lab->sessions));
	if (!lab->users || !lab->sessions) {
		free(lab->users);
		free(lab->sessions);
		free(lab);
		return NULL;
	}
	if (pthread_mutex_init(&lab->mu, NULL) != 0) {
		free(lab->users);
		free(lab->sessions);
		free(lab);
		return NULL;
	}
	lab->max_users = max_users;
	lab->max_sessions = max_sessions;
	lab->pbkdf2_rounds = rounds;
	lab->next_user_id = 1;
	lab->next_session_seq = 1;
	return lab;
}

void holt_lab_free(holt_lab_ctx *lab) {
	if (!lab) return;
	pthread_mutex_destroy(&lab->mu);
	if (lab->users) {
		memset(lab->users, 0, lab->max_users * sizeof(*lab->users));
		free(lab->users);
	}
	if (lab->sessions) {
		memset(lab->sessions, 0, lab->max_sessions * sizeof(*lab->sessions));
		free(lab->sessions);
	}
	free(lab);
}

static int lab_valid_username(const char *s) {
	if (!s) return 0;
	size_t len = strlen(s);
	if (len < HOLT_LAB_MIN_USERNAME || len > HOLT_LAB_MAX_USERNAME) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '_' || c == '-')) return 0;
	}
	return 1;
}

static void lab_trim_copy(const char *src, char *dst, size_t dst_cap) {
	if (!dst || dst_cap == 0) return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	while (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n') src++;
	size_t len = strlen(src);
	while (len > 0 && (src[len - 1u] == ' ' || src[len - 1u] == '\t' ||
	                   src[len - 1u] == '\r' || src[len - 1u] == '\n')) {
		len--;
	}
	if (len >= dst_cap) len = dst_cap - 1u;
	memcpy(dst, src, len);
	dst[len] = '\0';
}

static lab_user *lab_find_user_by_name_locked(holt_lab_ctx *lab, const char *username) {
	for (size_t i = 0; i < lab->max_users; i++) {
		if (lab->users[i].used && ascii_strcasecmp(lab->users[i].username, username) == 0) {
			return &lab->users[i];
		}
	}
	return NULL;
}

static lab_user *lab_find_user_by_id_locked(holt_lab_ctx *lab, uint64_t id) {
	for (size_t i = 0; i < lab->max_users; i++) {
		if (lab->users[i].used && lab->users[i].id == id) {
			return &lab->users[i];
		}
	}
	return NULL;
}

static int lab_gen_session_token(char out[LAB_SESSION_TOKEN_CAP]) {
	uint8_t raw[HOLT_LAB_SESSION_BYTES];
	if (csprng_bytes(raw, sizeof(raw)) != 0) return -1;
	int n = holt_b64url_encode(raw, sizeof(raw), out, LAB_SESSION_TOKEN_CAP);
	memset(raw, 0, sizeof(raw));
	return n > 0 ? 0 : -1;
}

static void lab_insert_session_locked(holt_lab_ctx *lab, uint64_t user_id,
                                      const char token[LAB_SESSION_TOKEN_CAP]) {
	size_t slot = 0;
	int found_free = 0;
	uint64_t oldest_seq = UINT64_MAX;
	size_t oldest_slot = 0;

	for (size_t i = 0; i < lab->max_sessions; i++) {
		if (!lab->sessions[i].used) {
			slot = i;
			found_free = 1;
			break;
		}
		if (lab->sessions[i].seq < oldest_seq) {
			oldest_seq = lab->sessions[i].seq;
			oldest_slot = i;
		}
	}
	if (!found_free) slot = oldest_slot;

	lab->sessions[slot].used = 1;
	lab->sessions[slot].seq = lab->next_session_seq++;
	lab->sessions[slot].user_id = user_id;
	memcpy(lab->sessions[slot].token, token, LAB_SESSION_TOKEN_CAP);
}

static void jb_put_lab_user(json_buf *jb, uint64_t id, const char *username) {
	char id_str[32];
	snprintf(id_str, sizeof(id_str), "%llu", (unsigned long long)id);
	jb_puts(jb, "{\"id\":");
	jb_put_json_str(jb, id_str);
	jb_puts(jb, ",\"username\":");
	jb_put_json_str(jb, username);
	jb_puts(jb, ",\"emailNotice\":null}");
}

static int lab_handle_signup(holt_lab_ctx *lab, const holt_http_req *req, holt_http_resp *resp) {
	char body_buf[HOLT_LAB_MAX_BODY + 1u];
	if (body_to_json_obj(req, HOLT_LAB_MAX_BODY, body_buf, sizeof(body_buf)) != 0) {
		return resp_set_json_error(resp, 400, "username and password are required", NULL) == 0
		           ? 1
		           : -1;
	}

	char raw_user[128];
	char password[HOLT_LAB_MAX_PASSWORD + 1u];
	if (holt_json_get_string(body_buf, "username", raw_user, sizeof(raw_user)) != 0 ||
	    holt_json_get_string(body_buf, "password", password, sizeof(password)) != 0) {
		memset(password, 0, sizeof(password));
		return resp_set_json_error(resp, 400, "username and password are required", NULL) == 0
		           ? 1
		           : -1;
	}

	char username[64];
	lab_trim_copy(raw_user, username, sizeof(username));
	if (!lab_valid_username(username)) {
		memset(password, 0, sizeof(password));
		return resp_set_json_error(resp, 400, "username: 3-24 letters, digits, _ or -", NULL) == 0
		           ? 1
		           : -1;
	}

	size_t pw_len = strlen(password);
	if (pw_len < HOLT_LAB_MIN_PASSWORD) {
		memset(password, 0, sizeof(password));
		return resp_set_json_error(resp, 400, "password: at least 8 characters", NULL) == 0
		           ? 1
		           : -1;
	}

	// Generate salt, derive PBKDF2 key, and mint session token outside the mutex.
	uint8_t salt[HOLT_LAB_SALT_BYTES];
	uint8_t hash[HOLT_LAB_HASH_BYTES];
	char session_tok[LAB_SESSION_TOKEN_CAP];
	if (csprng_bytes(salt, sizeof(salt)) != 0 ||
	    holt_pbkdf2_hmac_sha256((const uint8_t *)password, pw_len,
	                            salt, sizeof(salt), lab->pbkdf2_rounds,
	                            hash, sizeof(hash)) != 0 ||
	    lab_gen_session_token(session_tok) != 0) {
		memset(password, 0, sizeof(password));
		memset(salt, 0, sizeof(salt));
		memset(hash, 0, sizeof(hash));
		return -1;
	}
	memset(password, 0, sizeof(password));

	uint64_t user_id = 0;
	int conflict = 0;
	int full = 0;

	pthread_mutex_lock(&lab->mu);
	if (lab_find_user_by_name_locked(lab, username) != NULL) {
		conflict = 1;
	} else {
		size_t slot = lab->max_users;
		for (size_t i = 0; i < lab->max_users; i++) {
			if (!lab->users[i].used) {
				slot = i;
				break;
			}
		}
		if (slot == lab->max_users) {
			full = 1;
		} else {
			user_id = lab->next_user_id++;
			lab->users[slot].used = 1;
			lab->users[slot].id = user_id;
			size_t ulen = strlen(username);
			memcpy(lab->users[slot].username, username, ulen + 1u);
			memcpy(lab->users[slot].salt, salt, sizeof(salt));
			memcpy(lab->users[slot].hash, hash, sizeof(hash));
			lab_insert_session_locked(lab, user_id, session_tok);
		}
	}
	pthread_mutex_unlock(&lab->mu);

	memset(salt, 0, sizeof(salt));
	memset(hash, 0, sizeof(hash));

	if (conflict) {
		memset(session_tok, 0, sizeof(session_tok));
		return resp_set_json_error(resp, 409, "that username is taken", NULL) == 0 ? 1 : -1;
	}
	if (full) {
		memset(session_tok, 0, sizeof(session_tok));
		return resp_set_json_error(resp, 503, "user limit reached", NULL) == 0 ? 1 : -1;
	}

	char out[512];
	json_buf jb;
	jb_init(&jb, out, sizeof(out));
	jb_puts(&jb, "{\"sessionToken\":");
	jb_put_json_str(&jb, session_tok);
	jb_puts(&jb, ",\"user\":");
	jb_put_lab_user(&jb, user_id, username);
	jb_putc(&jb, '}');
	memset(session_tok, 0, sizeof(session_tok));
	if (jb.overflow) return -1;
	return holt_http_resp_set_json(resp, 201, out) == 0 ? 1 : -1;
}

static int lab_handle_login(holt_lab_ctx *lab, const holt_http_req *req, holt_http_resp *resp) {
	char body_buf[HOLT_LAB_MAX_BODY + 1u];
	if (body_to_json_obj(req, HOLT_LAB_MAX_BODY, body_buf, sizeof(body_buf)) != 0) {
		return resp_set_json_error(resp, 400, "username and password are required", NULL) == 0
		           ? 1
		           : -1;
	}

	char raw_user[128];
	char password[HOLT_LAB_MAX_PASSWORD + 1u];
	if (holt_json_get_string(body_buf, "username", raw_user, sizeof(raw_user)) != 0 ||
	    holt_json_get_string(body_buf, "password", password, sizeof(password)) != 0) {
		memset(password, 0, sizeof(password));
		return resp_set_json_error(resp, 400, "username and password are required", NULL) == 0
		           ? 1
		           : -1;
	}

	char username[64];
	lab_trim_copy(raw_user, username, sizeof(username));

	int found = 0;
	uint64_t user_id = 0;
	char canonical_user[HOLT_LAB_MAX_USERNAME + 1u];
	uint8_t salt[HOLT_LAB_SALT_BYTES];
	uint8_t expected_hash[HOLT_LAB_HASH_BYTES];

	pthread_mutex_lock(&lab->mu);
	lab_user *u = lab_find_user_by_name_locked(lab, username);
	if (u) {
		found = 1;
		user_id = u->id;
		memcpy(canonical_user, u->username, sizeof(canonical_user));
		memcpy(salt, u->salt, sizeof(salt));
		memcpy(expected_hash, u->hash, sizeof(expected_hash));
	}
	pthread_mutex_unlock(&lab->mu);

	if (!found) {
		memset(password, 0, sizeof(password));
		return resp_set_json_error(resp, 401, "wrong username or password", NULL) == 0 ? 1 : -1;
	}

	uint8_t derived[HOLT_LAB_HASH_BYTES];
	int kdf_rc = holt_pbkdf2_hmac_sha256((const uint8_t *)password, strlen(password),
	                                     salt, sizeof(salt), lab->pbkdf2_rounds,
	                                     derived, sizeof(derived));
	memset(password, 0, sizeof(password));
	memset(salt, 0, sizeof(salt));
	if (kdf_rc != 0) {
		memset(expected_hash, 0, sizeof(expected_hash));
		memset(derived, 0, sizeof(derived));
		return -1;
	}

	int ok = holt_ct_equal(derived, expected_hash, HOLT_LAB_HASH_BYTES);
	memset(expected_hash, 0, sizeof(expected_hash));
	memset(derived, 0, sizeof(derived));
	if (!ok) {
		return resp_set_json_error(resp, 401, "wrong username or password", NULL) == 0 ? 1 : -1;
	}

	char session_tok[LAB_SESSION_TOKEN_CAP];
	if (lab_gen_session_token(session_tok) != 0) return -1;

	pthread_mutex_lock(&lab->mu);
	lab_insert_session_locked(lab, user_id, session_tok);
	pthread_mutex_unlock(&lab->mu);

	char out[512];
	json_buf jb;
	jb_init(&jb, out, sizeof(out));
	jb_puts(&jb, "{\"sessionToken\":");
	jb_put_json_str(&jb, session_tok);
	jb_puts(&jb, ",\"user\":");
	jb_put_lab_user(&jb, user_id, canonical_user);
	jb_putc(&jb, '}');
	memset(session_tok, 0, sizeof(session_tok));
	if (jb.overflow) return -1;
	return holt_http_resp_set_json(resp, 200, out) == 0 ? 1 : -1;
}

static int lab_handle_logout(holt_lab_ctx *lab, const holt_http_req *req, holt_http_resp *resp) {
	const char *tok = holt_http_req_header(req, "X-Lab-Session");
	if (tok && tok[0] != '\0') {
		size_t tlen = strlen(tok);
		pthread_mutex_lock(&lab->mu);
		for (size_t i = 0; i < lab->max_sessions; i++) {
			if (lab->sessions[i].used && strlen(lab->sessions[i].token) == tlen &&
			    holt_ct_equal(lab->sessions[i].token, tok, tlen)) {
				memset(&lab->sessions[i], 0, sizeof(lab->sessions[i]));
				break;
			}
		}
		pthread_mutex_unlock(&lab->mu);
	}
	return holt_http_resp_set_json(resp, 200, "{\"ok\":true}") == 0 ? 1 : -1;
}

static int lab_handle_me(holt_lab_ctx *lab, const holt_http_req *req, holt_http_resp *resp) {
	const char *tok = holt_http_req_header(req, "X-Lab-Session");
	int authed = 0;
	uint64_t user_id = 0;
	char username[HOLT_LAB_MAX_USERNAME + 1u];

	if (tok && tok[0] != '\0') {
		size_t tlen = strlen(tok);
		pthread_mutex_lock(&lab->mu);
		for (size_t i = 0; i < lab->max_sessions; i++) {
			if (lab->sessions[i].used && strlen(lab->sessions[i].token) == tlen &&
			    holt_ct_equal(lab->sessions[i].token, tok, tlen)) {
				lab_user *u = lab_find_user_by_id_locked(lab, lab->sessions[i].user_id);
				if (u) {
					authed = 1;
					user_id = u->id;
					memcpy(username, u->username, sizeof(username));
				}
				break;
			}
		}
		pthread_mutex_unlock(&lab->mu);
	}

	if (!authed) {
		return holt_http_resp_set_json(resp, 200, "{\"authenticated\":false}") == 0 ? 1 : -1;
	}

	char out[512];
	json_buf jb;
	jb_init(&jb, out, sizeof(out));
	jb_puts(&jb, "{\"authenticated\":true,\"user\":");
	jb_put_lab_user(&jb, user_id, username);
	jb_putc(&jb, '}');
	if (jb.overflow) return -1;
	return holt_http_resp_set_json(resp, 200, out) == 0 ? 1 : -1;
}

int holt_lab_on_http(holt_lab_ctx *lab, const holt_http_req *req, holt_http_resp *resp) {
	if (!lab || !req || !req->method || !req->path || !resp) return -1;

	const char *path = req->path;
	if (strcmp(path, "/lab") == 0 || strcmp(path, "/lab/") == 0) {
		if (strcmp(req->method, "GET") != 0) {
			return resp_set_json_error(resp, 404, "not found", NULL) == 0 ? 1 : -1;
		}
		return resp_set_text(resp, 200, "text/html; charset=utf-8",
		                     LAB_INDEX_HTML, sizeof(LAB_INDEX_HTML) - 1u, "no-store") == 0
		           ? 1
		           : -1;
	}
	if (strncmp(path, "/lab/", 5) != 0) return 0;

	const char *sub = path + 4; // Starts with '/' (e.g. "/account", "/api/auth/signup")
	if (strcmp(sub, "/healthz") == 0 && strcmp(req->method, "GET") == 0) {
		return holt_http_resp_set_json(resp, 200, "{\"ok\":true}") == 0 ? 1 : -1;
	}
	if (strcmp(sub, "/account") == 0 && strcmp(req->method, "GET") == 0) {
		return resp_set_text(resp, 200, "text/html; charset=utf-8",
		                     LAB_ACCOUNT_HTML, sizeof(LAB_ACCOUNT_HTML) - 1u, "no-store") == 0
		           ? 1
		           : -1;
	}
	if (strcmp(sub, "/api/auth/me") == 0 && strcmp(req->method, "GET") == 0) {
		return lab_handle_me(lab, req, resp);
	}
	if (strcmp(sub, "/api/auth/signup") == 0 && strcmp(req->method, "POST") == 0) {
		return lab_handle_signup(lab, req, resp);
	}
	if (strcmp(sub, "/api/auth/login") == 0 && strcmp(req->method, "POST") == 0) {
		return lab_handle_login(lab, req, resp);
	}
	if (strcmp(sub, "/api/auth/logout") == 0 && strcmp(req->method, "POST") == 0) {
		return lab_handle_logout(lab, req, resp);
	}

	return resp_set_json_error(resp, 404, "not found", NULL) == 0 ? 1 : -1;
}

// ---- holt.service embed / iframe HTTP route handlers -----------------------------------------

#define EMBED_MAX_BODY_BYTES 16384u

static const char UNLICENSED_TEXT[] =
	"This site is not licensed to embed this chat, or its license has expired or been revoked.";

static const char DEFAULT_LOADER_JS[] =
	"/* holt-embed.js */\n"
	"window.HoltEmbed=window.HoltEmbed||{version:1};\n";

static const char DEFAULT_EMBED_HTML[] =
	"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
	"<title>holt</title></head><body><div id=\"root\"></div></body></html>";

static int hex_nibble(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int query_get_param(const char *query, const char *key, char *out, size_t out_cap) {
	if (!query || !*query || !key || !*key || !out || out_cap == 0) return -1;
	size_t klen = strlen(key);
	const char *p = query;

	while (*p) {
		const char *amp = strchr(p, '&');
		size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
		if (seg_len > klen && memcmp(p, key, klen) == 0 && p[klen] == '=') {
			const char *val = p + klen + 1u;
			size_t vlen = seg_len - klen - 1u;
			size_t o = 0;
			for (size_t i = 0; i < vlen; i++) {
				char c = val[i];
				if (c == '+') {
					c = ' ';
				} else if (c == '%' && i + 2u < vlen) {
					int hi = hex_nibble(val[i + 1u]);
					int lo = hex_nibble(val[i + 2u]);
					if (hi < 0 || lo < 0) return -1;
					int decoded = (hi << 4) | lo;
					if (decoded == 0) return -1;
					c = (char)decoded;
					i += 2u;
				}
				if (o + 1u >= out_cap) return -1;
				out[o++] = c;
			}
			out[o] = '\0';
			return 0;
		}
		if (!amp) break;
		p = amp + 1;
	}
	return -1;
}

static int find_embed_platform_idx(const holt_embed_service_cfg *svc, const char *id) {
	if (!svc || !svc->platforms || !id || !*id) return -1;
	for (size_t i = 0; i < svc->platform_count; i++) {
		if (svc->platforms[i].id && strcmp(svc->platforms[i].id, id) == 0) {
			return (int)i;
		}
	}
	return -1;
}

static const char *extract_bearer_token(const holt_http_req *req) {
	const char *auth = holt_http_req_header(req, "Authorization");
	if (!auth) return NULL;
	if (strncmp(auth, "Bearer", 6) != 0) return NULL;
	const char *p = auth + 6;
	if (*p != ' ' && *p != '\t') return NULL;
	while (*p == ' ' || *p == '\t') p++;
	if (*p == '\0') return NULL;
	for (const char *q = p; *q; q++) {
		if (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') return NULL;
	}
	return p;
}

static void jb_put_public_principal(json_buf *jb, const holt_principal *p) {
	jb_puts(jb, "{\"key\":");
	jb_put_json_str(jb, p->key);
	jb_puts(jb, ",\"platform\":");
	jb_put_json_str(jb, p->platform_id);
	jb_puts(jb, ",\"name\":");
	jb_put_json_str(jb, p->name);
	jb_puts(jb, ",\"emailVerified\":");
	jb_puts(jb, p->email_verified ? "true" : "false");
	jb_puts(jb, ",\"avatar\":");
	jb_put_json_opt_str(jb, p->avatar);
	jb_puts(jb, ",\"tier\":");
	jb_put_json_opt_str(jb, p->tier);
	jb_puts(jb, ",\"admin\":");
	jb_puts(jb, p->admin ? "true" : "false");
	jb_putc(jb, '}');
}

static void jb_put_embed_links(json_buf *jb, const holt_embed_links *links) {
	jb_puts(jb, "{\"account\":");
	jb_put_json_opt_str(jb, links->account);
	jb_puts(jb, ",\"settings\":");
	jb_put_json_opt_str(jb, links->settings);
	jb_puts(jb, ",\"verifyEmail\":");
	jb_put_json_opt_str(jb, links->verify_email);
	jb_puts(jb, ",\"signIn\":");
	jb_put_json_opt_str(jb, links->sign_in);
	jb_putc(jb, '}');
}

static int embed_handle_loader(const holt_embed_service_cfg *svc, const holt_http_req *req,
                               holt_http_resp *resp) {
	if (strcmp(req->method, "GET") != 0) {
		return resp_set_text(resp, 405, "text/plain; charset=utf-8",
		                     "method not allowed", 18, "no-store") == 0
		           ? 1
		           : -1;
	}
	const char *js = svc->loader_js ? svc->loader_js : DEFAULT_LOADER_JS;
	size_t js_len = svc->loader_js
	                    ? (svc->loader_js_len ? svc->loader_js_len : strlen(svc->loader_js))
	                    : (sizeof(DEFAULT_LOADER_JS) - 1u);
	if (holt_http_resp_set_header(resp, "Access-Control-Allow-Origin", "*") != 0) return -1;
	return resp_set_text(resp, 200, "text/javascript; charset=utf-8",
	                     js, js_len, "public, max-age=300") == 0
	           ? 1
	           : -1;
}

static int embed_handle_page(const holt_embed_service_cfg *svc, const holt_http_req *req,
                             holt_http_resp *resp) {
	if (strcmp(req->method, "GET") != 0) {
		return resp_set_text(resp, 405, "text/plain; charset=utf-8",
		                     "method not allowed", 18, "no-store") == 0
		           ? 1
		           : -1;
	}

	char platform_id[64];
	if (query_get_param(req->query, "platform", platform_id, sizeof(platform_id)) != 0) {
		return resp_set_text(resp, 404, "text/plain; charset=utf-8",
		                     "unknown platform", 16, "no-store") == 0
		           ? 1
		           : -1;
	}

	int idx = find_embed_platform_idx(svc, platform_id);
	if (idx < 0) {
		return resp_set_text(resp, 404, "text/plain; charset=utf-8",
		                     "unknown platform", 16, "no-store") == 0
		           ? 1
		           : -1;
	}
	const holt_embed_platform *plat = &svc->platforms[idx];

	// License first: an unlicensed caller learns nothing about how a platform embeds.
	char lic_tok[HOLT_MAX_LICENSE_CHARS + 1u];
	int has_lic = (query_get_param(req->query, "license", lic_tok, sizeof(lic_tok)) == 0);
	enum holt_license_status lstat =
		holt_check_license(svc->holt, plat->id, has_lic ? lic_tok : NULL, NULL);
	memset(lic_tok, 0, sizeof(lic_tok));
	if (lstat != HOLT_LIC_OK) {
		return resp_set_text(resp, 403, "text/plain; charset=utf-8",
		                     UNLICENSED_TEXT, sizeof(UNLICENSED_TEXT) - 1u, "no-store") == 0
		           ? 1
		           : -1;
	}

	// Proxy-only platforms have no identity-token secret configured.
	if (svc->id_platforms &&
	    (!svc->id_platforms[idx].secret || svc->id_platforms[idx].secret[0] == '\0')) {
		return resp_set_text(resp, 404, "text/plain; charset=utf-8",
		                     "this platform embeds by proxy", 29, "no-store") == 0
		           ? 1
		           : -1;
	}

	const char *shell = svc->embed_html ? svc->embed_html : DEFAULT_EMBED_HTML;
	size_t shell_len = svc->embed_html
	                       ? (svc->embed_html_len ? svc->embed_html_len : strlen(svc->embed_html))
	                       : (sizeof(DEFAULT_EMBED_HTML) - 1u);

	holt_embed_hashes computed;
	const holt_embed_hashes *hashes = svc->script_hashes;
	if (!hashes) {
		if (holt_embed_script_hashes(shell, shell_len, &computed) != 0) return -1;
		hashes = &computed;
	}

	char csp[HOLT_MAX_HEADER_LINE];
	if (holt_embed_csp(plat, hashes, HOLT_EMBED_IFRAME, csp, sizeof(csp)) < 0) return -1;

	char block[4096];
	int block_len = holt_embed_platform_block(plat, HOLT_EMBED_IFRAME, NULL, block, sizeof(block));
	if (block_len < 0) return -1;

	// Inject platform JSON block immediately before </head>, or prepend if </head> is absent.
	size_t out_len = shell_len + (size_t)block_len + 1u;
	char *page = malloc(out_len + 1u);
	if (!page) return -1;

	static const char k_head_close[] = "</head>";
	const char *head_pos = NULL;
	if (shell_len >= sizeof(k_head_close) - 1u) {
		for (size_t i = 0; i + (sizeof(k_head_close) - 1u) <= shell_len; i++) {
			if (memcmp(shell + i, k_head_close, sizeof(k_head_close) - 1u) == 0) {
				head_pos = shell + i;
				break;
			}
		}
	}

	size_t final_len = 0;
	if (head_pos) {
		size_t prefix_len = (size_t)(head_pos - shell);
		size_t suffix_len = shell_len - prefix_len;
		memcpy(page, shell, prefix_len);
		memcpy(page + prefix_len, block, (size_t)block_len);
		page[prefix_len + (size_t)block_len] = '\n';
		memcpy(page + prefix_len + (size_t)block_len + 1u, head_pos, suffix_len);
		final_len = prefix_len + (size_t)block_len + 1u + suffix_len;
	} else {
		memcpy(page, block, (size_t)block_len);
		memcpy(page + (size_t)block_len, shell, shell_len);
		final_len = (size_t)block_len + shell_len;
	}
	page[final_len] = '\0';

	if (holt_http_resp_set_header(resp, "Content-Security-Policy", csp) != 0 ||
	    holt_http_resp_set_header(resp, "Referrer-Policy",
	                              "strict-origin-when-cross-origin") != 0) {
		free(page);
		return -1;
	}
	int rc = resp_set_text(resp, 200, "text/html; charset=utf-8", page, final_len, "no-store");
	free(page);
	return rc == 0 ? 1 : -1;
}

static int embed_handle_api_session(const holt_embed_service_cfg *svc,
                                    const holt_embed_platform *cors_plat,
                                    const holt_http_req *req, holt_http_resp *resp) {
	if (strcmp(req->method, "POST") != 0) {
		return resp_set_json_error(resp, 405, "method not allowed", NULL) == 0 ? 1 : -1;
	}

	char *body_buf = malloc(EMBED_MAX_BODY_BYTES + 1u);
	if (!body_buf) return -1;
	if (body_to_json_obj(req, EMBED_MAX_BODY_BYTES, body_buf, EMBED_MAX_BODY_BYTES + 1u) != 0) {
		free(body_buf);
		return resp_set_json_error(resp, 400, "bad request", NULL) == 0 ? 1 : -1;
	}

	char platform_id[64];
	if (holt_json_get_string(body_buf, "platform", platform_id, sizeof(platform_id)) != 0) {
		free(body_buf);
		return resp_set_json_error(resp, 404, "unknown platform", NULL) == 0 ? 1 : -1;
	}

	int idx = find_embed_platform_idx(svc, platform_id);
	if (idx < 0) {
		free(body_buf);
		return resp_set_json_error(resp, 404, "unknown platform", NULL) == 0 ? 1 : -1;
	}
	const holt_embed_platform *target = &svc->platforms[idx];

	// A page may only exchange tokens for the platform its origin belongs to.
	if (cors_plat && strcmp(cors_plat->id, target->id) != 0) {
		free(body_buf);
		return resp_set_json_error(resp, 403, "origin belongs to another platform", NULL) == 0
		           ? 1
		           : -1;
	}

	char lic_tok[HOLT_MAX_LICENSE_CHARS + 1u];
	int has_lic = (holt_json_get_string(body_buf, "license", lic_tok, sizeof(lic_tok)) == 0);
	enum holt_license_status lstat =
		holt_check_license(svc->holt, target->id, has_lic ? lic_tok : NULL, NULL);
	memset(lic_tok, 0, sizeof(lic_tok));
	if (lstat != HOLT_LIC_OK) {
		free(body_buf);
		return resp_set_json_error(resp, 403, UNLICENSED_TEXT, "unlicensed") == 0 ? 1 : -1;
	}

	char id_tok[4096];
	if (holt_json_get_string(body_buf, "token", id_tok, sizeof(id_tok)) != 0 || id_tok[0] == '\0') {
		free(body_buf);
		return resp_set_json_error(resp, 400, "token is required", NULL) == 0 ? 1 : -1;
	}
	free(body_buf);

	if (!svc->id_platforms) {
		memset(id_tok, 0, sizeof(id_tok));
		return resp_set_json_error(resp, 401,
		                           holt_id_token_status_str(HOLT_ID_ERR_DISABLED), NULL) == 0
		           ? 1
		           : -1;
	}

	int64_t now_sec = holt_wall_sec(svc->holt);
	holt_principal principal;
	enum holt_id_token_status istat =
		holt_verify_identity_token(id_tok, &svc->id_platforms[idx], svc->jti_cache,
		                           now_sec, &principal);
	memset(id_tok, 0, sizeof(id_tok));
	if (istat != HOLT_ID_OK) {
		return resp_set_json_error(resp, 401, holt_id_token_status_str(istat), NULL) == 0
		           ? 1
		           : -1;
	}

	uint32_t ttl_s = svc->session_ttl_s ? svc->session_ttl_s : (12u * 60u * 60u);
	char session_tok[2048];
	if (holt_issue_session(svc->holt, &principal, ttl_s, session_tok, sizeof(session_tok)) != 0) {
		return -1;
	}
	int64_t expires_at_ms = (now_sec + (int64_t)ttl_s) * 1000;

	char out[4096];
	json_buf jb;
	jb_init(&jb, out, sizeof(out));
	jb_puts(&jb, "{\"session\":");
	jb_put_json_str(&jb, session_tok);
	jb_puts(&jb, ",\"expiresAt\":");
	jb_put_i64(&jb, expires_at_ms);
	jb_puts(&jb, ",\"principal\":");
	jb_put_public_principal(&jb, &principal);
	jb_puts(&jb, ",\"links\":");
	jb_put_embed_links(&jb, &target->links);
	jb_putc(&jb, '}');
	memset(session_tok, 0, sizeof(session_tok));
	if (jb.overflow) return -1;
	return holt_http_resp_set_json(resp, 200, out) == 0 ? 1 : -1;
}

static int embed_handle_api_me(const holt_embed_service_cfg *svc,
                               const holt_http_req *req, holt_http_resp *resp) {
	if (strcmp(req->method, "GET") != 0) {
		return resp_set_json_error(resp, 405, "method not allowed", NULL) == 0 ? 1 : -1;
	}

	const char *bearer_tok = extract_bearer_token(req);
	holt_principal principal;
	if (!bearer_tok || holt_verify_session(svc->holt, bearer_tok, &principal) != 0) {
		return resp_set_json_error(resp, 401, "session expired", "token-expired") == 0 ? 1 : -1;
	}

	int idx = find_embed_platform_idx(svc, principal.platform_id);
	if (idx < 0) {
		return resp_set_json_error(resp, 401, "platform no longer configured", NULL) == 0
		           ? 1
		           : -1;
	}

	char out[2048];
	json_buf jb;
	jb_init(&jb, out, sizeof(out));
	jb_puts(&jb, "{\"principal\":");
	jb_put_public_principal(&jb, &principal);
	jb_puts(&jb, ",\"links\":");
	jb_put_embed_links(&jb, &svc->platforms[idx].links);
	jb_putc(&jb, '}');
	if (jb.overflow) return -1;
	return holt_http_resp_set_json(resp, 200, out) == 0 ? 1 : -1;
}

int holt_embed_handle_http(const holt_embed_service_cfg *svc, const holt_http_req *req,
                           holt_http_resp *resp) {
	if (!svc || !svc->holt || !req || !req->method || !req->path || !resp) return -1;

	const char *path = req->path;
	if (strcmp(path, "/holt-embed.js") == 0) {
		return embed_handle_loader(svc, req, resp);
	}
	if (strcmp(path, "/embed") == 0) {
		return embed_handle_page(svc, req, resp);
	}
	if (strncmp(path, "/api/", 5) == 0) {
		const char *origin = holt_http_req_header(req, "Origin");
		const holt_embed_platform *cors_plat =
			holt_embed_cors_apply(svc->platforms, svc->platform_count, origin, resp);

		if (strcmp(req->method, "OPTIONS") == 0) {
			resp->status = cors_plat ? 204 : 403;
			return holt_http_resp_set_body(resp, "", 0) == 0 ? 1 : -1;
		}

		int same_origin = (origin == NULL || origin[0] == '\0' ||
		                   (svc->public_origin && svc->public_origin[0] != '\0' &&
		                    ascii_strcasecmp(origin, svc->public_origin) == 0));
		if (!cors_plat && !same_origin) {
			return resp_set_json_error(resp, 403, "origin not allowed", NULL) == 0 ? 1 : -1;
		}

		if (strcmp(path, "/api/session") == 0) {
			return embed_handle_api_session(svc, cors_plat, req, resp);
		}
		if (strcmp(path, "/api/me") == 0) {
			return embed_handle_api_me(svc, req, resp);
		}
		return resp_set_json_error(resp, 404, "not found", NULL) == 0 ? 1 : -1;
	}

	return 0;
}
