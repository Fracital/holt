/*
 * src/c/c_backend_v2.c - Feature-flagged C11 backend own-accounts slice.
 */
#include "holt/c_backend_v2.h"
#include "holt/client_guard.h"
#include "holt/embed_policy.h"
#include "holt/filter_check.h"
#include "internal.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

int holt_c_backend_v2_env_enabled(void) {
	const char *v = getenv("HOLT_C_BACKEND_V2");
	return (v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0)) ? 1 : 0;
}

static int is_valid_presence(const char *s) {
	if (!s) return 0;
	return strcmp(s, "online") == 0 || strcmp(s, "idle") == 0 ||
	       strcmp(s, "dnd") == 0 || strcmp(s, "invisible") == 0 ||
	       strcmp(s, "offline") == 0;
}

static const char *bearer_from_req(const holt_http_req *req) {
	const char *auth = holt_http_req_header(req, "Authorization");
	if (!auth) return NULL;
	if (strncmp(auth, "Bearer ", 7u) != 0) return NULL;
	const char *tok = auth + 7u;
	return tok[0] ? tok : NULL;
}

static int valid_platform_slug(const char *s, size_t plen) {
	if (!s || plen == 0 || plen > 32u) return 0;
	if (!islower((unsigned char)s[0])) return 0;
	for (size_t i = 0; i < plen; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(islower(c) || isdigit(c) || c == '-')) return 0;
	}
	return 1;
}

static int parse_platform_rest(const char *path, char plat_out[33], const char **rest_out) {
	if (!path || path[0] != '/') return 0;
	const char *s = path + 1;
	const char *slash = strchr(s, '/');
	if (!slash) return 0;
	size_t plen = (size_t)(slash - s);
	if (!valid_platform_slug(s, plen)) return 0;
	memcpy(plat_out, s, plen);
	plat_out[plen] = '\0';
	*rest_out = slash;
	return 1;
}

static const char *const UNLICENSED_TEXT =
	"This site is not licensed to embed this chat, or its license has expired or been revoked.";

static void set_plain_resp(holt_http_resp *resp, int status, const char *body, const char *cache) {
	resp->status = status;
	snprintf(resp->content_type, sizeof(resp->content_type), "text/plain; charset=utf-8");
	(void)holt_http_resp_set_header(resp, "Cache-Control", cache ? cache : "no-store");
	(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
	if (body) holt_http_resp_set_body(resp, body, strlen(body));
}

static int render_embed_page(const holt_c_backend_v2_cfg *cfg,
                             const holt_platform_config *pcfg,
                             holt_embed_mode mode,
                             int is_head,
                             holt_http_resp *resp) {
	if (!cfg->embed_html || cfg->embed_html_len == 0) return 0;
	holt_embed_hashes hashes;
	memset(&hashes, 0, sizeof(hashes));
	if (holt_embed_script_hashes(cfg->embed_html, cfg->embed_html_len, &hashes) != 0) {
		holt_http_resp_set_json(resp, 500, "{\"error\":\"embed hash error\"}");
		return 1;
	}
	holt_embed_platform ep;
	memset(&ep, 0, sizeof(ep));
	ep.id = pcfg->id;
	ep.name = pcfg->name[0] ? pcfg->name : pcfg->id;
	ep.chat = pcfg->chat_enabled;
	ep.links.account = "/";
	ep.links.settings = "/";
	const char *default_origin = (cfg->public_origin && cfg->public_origin[0])
	                                 ? cfg->public_origin
	                                 : "'none'";
	ep.allowed_origins = &default_origin;
	ep.allowed_origin_count = 1;

	char csp[2048];
	if (holt_embed_csp(&ep, &hashes, mode, csp, sizeof(csp)) < 0) {
		holt_http_resp_set_json(resp, 500, "{\"error\":\"embed csp error\"}");
		return 1;
	}
	char block[1536];
	const char *home_guild = (mode == HOLT_EMBED_PROXY && pcfg->default_guild[0])
	                             ? pcfg->default_guild
	                             : NULL;
	int blen = holt_embed_platform_block(&ep, mode, home_guild, block, sizeof(block));
	if (blen < 0) {
		holt_http_resp_set_json(resp, 500, "{\"error\":\"embed block error\"}");
		return 1;
	}

	(void)holt_http_resp_set_header(resp, "Content-Security-Policy", csp);
	if (mode == HOLT_EMBED_PROXY) {
		(void)holt_http_resp_set_header(resp, "Cross-Origin-Embedder-Policy", "credentialless");
	}
	(void)holt_http_resp_set_header(resp, "Referrer-Policy", "strict-origin-when-cross-origin");
	(void)holt_http_resp_set_header(resp, "Cache-Control", "no-store");
	(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
	resp->status = 200;
	snprintf(resp->content_type, sizeof(resp->content_type), "text/html; charset=utf-8");

	if (!is_head) {
		const char *head_close = strstr(cfg->embed_html, "</head>");
		size_t out_len = cfg->embed_html_len + (size_t)blen + (head_close ? 1u : 0u);
		char *page = malloc(out_len + 1u);
		if (!page) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		if (head_close && (size_t)(head_close - cfg->embed_html) <= cfg->embed_html_len) {
			size_t pre = (size_t)(head_close - cfg->embed_html);
			size_t post = cfg->embed_html_len - pre;
			memcpy(page, cfg->embed_html, pre);
			memcpy(page + pre, block, (size_t)blen);
			page[pre + (size_t)blen] = '\n';
			memcpy(page + pre + (size_t)blen + 1u, head_close, post);
			page[out_len] = '\0';
		} else {
			memcpy(page, block, (size_t)blen);
			memcpy(page + (size_t)blen, cfg->embed_html, cfg->embed_html_len);
			page[out_len] = '\0';
		}
		holt_http_resp_set_body(resp, page, out_len);
		free(page);
	}
	return 1;
}

static int valid_subject_id(const char *s) {
	if (!s || !s[0]) return 0;
	size_t n = 0;
	for (const char *p = s; *p; p++, n++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return 0;
	}
	return n >= 1u && n <= 128u;
}

size_t holt_c_backend_v2_forwarded_cookies(const char *cookie_hdr,
                                           const char *const *allow_names,
                                           size_t allow_count,
                                           char *out, size_t out_cap) {
	if (!out || out_cap == 0) return 0;
	out[0] = '\0';
	if (!cookie_hdr || !cookie_hdr[0]) return 0;

	size_t pos = 0;
	const char *p = cookie_hdr;
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == ';') p++;
		if (!*p) break;
		const char *semi = strchr(p, ';');
		const char *end = semi ? semi : (p + strlen(p));
		while (end > p && (end[-1] == ' ' || end[-1] == '\t')) end--;
		const char *eq = memchr(p, '=', (size_t)(end - p));
		if (eq && eq > p) {
			const char *nend = eq;
			while (nend > p && (nend[-1] == ' ' || nend[-1] == '\t')) nend--;
			size_t nlen = (size_t)(nend - p);
			int keep = (allow_names == NULL || allow_count == 0);
			for (size_t i = 0; !keep && i < allow_count; i++) {
				if (allow_names[i] && strlen(allow_names[i]) == nlen &&
				    memcmp(p, allow_names[i], nlen) == 0) {
					keep = 1;
				}
			}
			if (keep) {
				size_t plen = (size_t)(end - p);
				size_t sep = (pos > 0) ? 2u : 0u;
				if (pos + sep + plen < out_cap) {
					if (sep) {
						out[pos++] = ';';
						out[pos++] = ' ';
					}
					memcpy(out + pos, p, plen);
					pos += plen;
					out[pos] = '\0';
				}
			}
		}
		if (!semi) break;
		p = semi + 1;
	}
	return pos;
}

int holt_c_backend_v2_principal_from_user_state(const char *platform_id,
                                                const char *identity_namespace,
                                                int trusted,
                                                const char *json, size_t json_len,
                                                holt_principal *out) {
	if (!platform_id || !platform_id[0] || !identity_namespace || !identity_namespace[0] ||
	    !json || json_len == 0 || !out) {
		return -1;
	}
	memset(out, 0, sizeof(*out));
	char buf[4096];
	size_t cp = json_len < sizeof(buf) - 1u ? json_len : sizeof(buf) - 1u;
	memcpy(buf, json, cp);
	buf[cp] = '\0';

	char id[140] = { 0 };
	if (holt_json_get_string(buf, "id", id, sizeof(id)) != 0 || !id[0]) {
		return 0; /* Signed out: no user id */
	}
	if (!valid_subject_id(id)) return -1;

	char name[84] = { 0 };
	if (trusted) {
		(void)holt_json_get_string(buf, "displayName", name, sizeof(name));
	}
	if (!name[0]) {
		(void)holt_json_get_string(buf, "username", name, sizeof(name));
	}
	if (!name[0]) {
		(void)holt_json_get_string(buf, "name", name, sizeof(name));
	}
	if (!name[0]) {
		snprintf(name, sizeof(name), "%s", id);
	}

	snprintf(out->key, sizeof(out->key), "%s:%s", identity_namespace, id);
	snprintf(out->platform_id, sizeof(out->platform_id), "%s", platform_id);
	snprintf(out->name, sizeof(out->name), "%s", name);
	out->email_verified = (strstr(buf, "\"emailVerified\":true") != NULL) ? 1 : 0;
	out->admin = (trusted && strstr(buf, "\"admin\":true") != NULL) ? 1 : 0;
	return 1;
}

static int is_valid_snowflake(const char *s) {
	if (!s) return 0;
	size_t n = strlen(s);
	if (n < 15u || n > 22u) return 0;
	for (size_t i = 0; i < n; i++) {
		if (!isdigit((unsigned char)s[i])) return 0;
	}
	return 1;
}

static int handle_internal_holt_account(const holt_c_backend_v2_cfg *cfg,
                                        const holt_http_req *req,
                                        holt_http_resp *resp,
                                        const char *sub) {
	(void)holt_http_resp_set_header(resp, "Cache-Control", "private, no-store");
	const char *phdr = holt_http_req_header(req, "X-Holt-Principal");
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!phdr || holt_verify_principal(cfg->holt, phdr, &p) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to continue.\"}");
		return 1;
	}
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (req->body_len > 64u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	if (strcmp(sub, "presence") == 0) {
		if (strcmp(req->method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
			return 1;
		}
		char body[512] = { 0 };
		if (req->body && req->body_len > 0) {
			size_t cp = req->body_len < sizeof(body) - 1u ? req->body_len : sizeof(body) - 1u;
			memcpy(body, req->body, cp);
			body[cp] = '\0';
		}
		char status[32] = { 0 };
		if (holt_json_get_string(body, "status", status, sizeof(status)) != 0 ||
		    !is_valid_presence(status)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"Unknown status.\"}");
			return 1;
		}
		if (cfg->shm) {
			(void)holt_shm_presence_set(cfg->shm, p.key, status, holt_now_ms(cfg->holt));
		}
		const char *shown = (strcmp(status, "invisible") == 0) ? "offline" : status;
		char json[160];
		snprintf(json, sizeof(json), "{\"status\":\"%s\",\"shown\":\"%s\"}", status, shown);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}
	if (strcmp(sub, "guild-folders") == 0) {
		if (strcmp(req->method, "GET") == 0) {
			char folders[HOLT_SHM_FOLDERS_MAX];
			if (!cfg->shm || holt_shm_guild_folders_get(cfg->shm, p.key, folders, sizeof(folders)) != 1) {
				snprintf(folders, sizeof(folders), "[]");
			}
			char json[HOLT_SHM_FOLDERS_MAX + 64];
			snprintf(json, sizeof(json), "{\"guildFolders\":%s}", folders);
			holt_http_resp_set_json(resp, 200, json);
			return 1;
		}
		if (strcmp(req->method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
			return 1;
		}
		if (!req->body || req->body_len == 0 || req->body_len >= HOLT_SHM_FOLDERS_MAX) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"Invalid guildFolders payload.\"}");
			return 1;
		}
		char body[HOLT_SHM_FOLDERS_MAX];
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
		const char *gf = strstr(body, "\"guildFolders\"");
		const char *arr = gf ? strchr(gf, '[') : NULL;
		const char *arr_end = arr ? strrchr(arr, ']') : NULL;
		if (!arr || !arr_end || arr_end < arr) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"guildFolders must be an array.\"}");
			return 1;
		}
		size_t alen = (size_t)(arr_end - arr + 1);
		char folders[HOLT_SHM_FOLDERS_MAX];
		if (alen >= sizeof(folders)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"guildFolders too large.\"}");
			return 1;
		}
		memcpy(folders, arr, alen);
		folders[alen] = '\0';
		if (cfg->shm) {
			(void)holt_shm_guild_folders_set(cfg->shm, p.key, folders);
		}
		char json[HOLT_SHM_FOLDERS_MAX + 64];
		snprintf(json, sizeof(json), "{\"guildFolders\":%s}", folders);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Not found\"}");
	return 1;
}

static int handle_discord_onboarding(const holt_c_backend_v2_cfg *cfg,
                                     const holt_http_req *req,
                                     holt_http_resp *resp,
                                     const char *plat_id,
                                     const char *sub) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	int is_get_route = (strcmp(sub, "onboarding") == 0);
	if (is_get_route && strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	if (!is_get_route && strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	if (!is_get_route && req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (!is_get_route && req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	char guild_id[32] = { 0 };
	if (is_get_route) {
		if (req->query) {
			(void)holt_query_get_param(req->query, "guild", guild_id, sizeof(guild_id));
		}
	} else {
		(void)holt_json_get_string(body, "guild", guild_id, sizeof(guild_id));
	}
	if (!is_valid_snowflake(guild_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown Guild\",\"code\":10004}");
		return 1;
	}
	if (is_get_route) {
		holt_http_resp_set_json(
			resp, 200,
			"{\"enabled\":false,\"mode\":0,\"prompts\":[],\"defaultChannelIds\":[],"
			"\"rules\":null,\"welcomeScreen\":null,\"guild\":null,\"roles\":[],"
			"\"state\":{\"responses\":[],\"completed\":false,\"optedInChannelIds\":[],"
			"\"optedOutChannelIds\":[],\"showAllChannels\":true,\"isNew\":false,"
			"\"rulesAccepted\":false},\"browse\":{\"categories\":[],\"channels\":[]}}");
		return 1;
	}

	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to customize this server.\"}");
		return 1;
	}

	if (strcmp(sub, "onboarding/responses") == 0) {
		holt_http_resp_set_json(resp, 400,
		                        "{\"error\":\"This server has no onboarding questions.\"}");
		return 1;
	}
	if (strcmp(sub, "channel-optin") == 0) {
		int opted_in = 0;
		if (holt_json_get_bool(body, "optedIn", &opted_in) != 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"optedIn must be a boolean.\"}");
			return 1;
		}
		char chan_id[32] = { 0 };
		if (holt_json_get_string(body, "channelId", chan_id, sizeof(chan_id)) != 0 ||
		    !is_valid_snowflake(chan_id)) {
			holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown Channel\",\"code\":10003}");
			return 1;
		}
		char json[256];
		snprintf(json, sizeof(json),
		         "{\"responses\":[],\"completed\":false,\"optedInChannelIds\":[%s%s%s],"
		         "\"optedOutChannelIds\":[%s%s%s],\"showAllChannels\":true,"
		         "\"isNew\":false,\"rulesAccepted\":false}",
		         opted_in ? "\"" : "", opted_in ? chan_id : "", opted_in ? "\"" : "",
		         !opted_in ? "\"" : "", !opted_in ? chan_id : "", !opted_in ? "\"" : "");
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}
	if (strcmp(sub, "channel-optin/show-all") == 0) {
		int show_all = 1;
		if (holt_json_get_bool(body, "showAllChannels", &show_all) != 0) {
			holt_http_resp_set_json(resp, 400,
			                        "{\"error\":\"showAllChannels must be a boolean.\"}");
			return 1;
		}
		char json[256];
		snprintf(json, sizeof(json),
		         "{\"responses\":[],\"completed\":false,\"optedInChannelIds\":[],"
		         "\"optedOutChannelIds\":[],\"showAllChannels\":%s,"
		         "\"isNew\":false,\"rulesAccepted\":false}",
		         show_all ? "true" : "false");
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Not found\"}");
	return 1;
}

static int is_valid_identity_key(const char *k) {
	if (!k || !k[0]) return 0;
	const char *colon = strchr(k, ':');
	if (!colon || colon == k || !colon[1]) return 0;
	size_t nslen = (size_t)(colon - k);
	if (nslen > 32u || !islower((unsigned char)k[0])) return 0;
	for (size_t i = 0; i < nslen; i++) {
		unsigned char c = (unsigned char)k[i];
		if (!(islower(c) || isdigit(c) || c == '-')) return 0;
	}
	return valid_subject_id(colon + 1);
}

static int handle_discord_bridge_presence(const holt_c_backend_v2_cfg *cfg,
                                          const holt_http_req *req,
                                          holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan[64] = { 0 };
	if (!req->query || holt_query_get_param(req->query, "channel", chan, sizeof(chan)) != 1 ||
	    !chan[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel.\"}");
		return 1;
	}
	char keys_raw[4096] = { 0 };
	if (req->query) {
		(void)holt_query_get_param(req->query, "keys", keys_raw, sizeof(keys_raw));
	}

	char json[8192];
	size_t pos = (size_t)snprintf(json, sizeof(json), "{\"presence\":{");
	size_t emitted = 0;
	char *p = keys_raw;
	while (*p && emitted < 100u && pos + 256u < sizeof(json)) {
		char *comma = strchr(p, ',');
		if (comma) *comma = '\0';
		if (is_valid_identity_key(p)) {
			char raw_pres[16] = "offline";
			if (cfg->shm && holt_shm_presence_get(cfg->shm, p, raw_pres, sizeof(raw_pres)) == 1) {
				if (strcmp(raw_pres, "invisible") == 0) {
					snprintf(raw_pres, sizeof(raw_pres), "offline");
				}
			} else {
				snprintf(raw_pres, sizeof(raw_pres), "offline");
			}
			char kesc[340];
			holt_json_escape(p, kesc, sizeof(kesc));
			int n = snprintf(json + pos, sizeof(json) - pos, "%s\"%s\":\"%s\"",
			                 emitted ? "," : "", kesc, raw_pres);
			if (n > 0 && (size_t)n < sizeof(json) - pos) {
				pos += (size_t)n;
				emitted++;
			}
		}
		if (!comma) break;
		p = comma + 1;
	}
	snprintf(json + pos, sizeof(json) - pos, "}}");
	holt_http_resp_set_json(resp, 200, json);
	return 1;
}

static int handle_discord_bridge_typing(const holt_c_backend_v2_cfg *cfg,
                                        const holt_http_req *req,
                                        holt_http_resp *resp,
                                        const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	char chan_id[32] = { 0 };
	if (holt_json_get_string(body, "channelId", chan_id, sizeof(chan_id)) != 0 ||
	    !is_valid_snowflake(chan_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown channel.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200, "{\"ok\":true}");
	return 1;
}

static int handle_discord_bridge_self_profile(const holt_c_backend_v2_cfg *cfg,
                                              const holt_http_req *req,
                                              holt_http_resp *resp,
                                              const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	const holt_platform_config *pcfg = holt_find_platform(cfg->holt, plat_id);
	int trusted = (pcfg && pcfg->trusted);

	char k_esc[520], u_esc[260], a_esc[520];
	holt_json_escape(p.key, k_esc, sizeof(k_esc));
	holt_json_escape(p.name[0] ? p.name : p.key, u_esc, sizeof(u_esc));
	holt_json_escape(p.avatar, a_esc, sizeof(a_esc));

	char avatar_json[540];
	if (p.avatar[0]) {
		snprintf(avatar_json, sizeof(avatar_json), "\"%s\"", a_esc);
	} else {
		snprintf(avatar_json, sizeof(avatar_json), "null");
	}
	const char *roles_json = (trusted && p.admin)
		? "[{\"roleId\":\"site-admin\",\"name\":\"Admin\",\"color\":null,\"colors\":null}]"
		: "[]";
	const char *discord_json = (trusted && p.discord_id[0])
		? "{\"username\":null,\"name\":null,\"avatar\":null}"
		: "null";

	char out[2048];
	snprintf(out, sizeof(out),
	         "{\"userId\":\"%s\",\"username\":\"%s\",\"displayName\":\"%s\","
	         "\"chatDisplayName\":null,\"avatar\":%s,\"memberSince\":null,"
	         "\"pronouns\":null,\"aboutMe\":null,\"roles\":%s,\"discord\":%s}",
	         k_esc, u_esc, u_esc, avatar_json, roles_json, discord_json);
	holt_http_resp_set_json(resp, 200, out);
	return 1;
}

static int handle_discord_bridge_channels(const holt_c_backend_v2_cfg *cfg,
                                          const holt_http_req *req,
                                          holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char guild_id[32] = { 0 };
	if (!req->query || holt_query_get_param(req->query, "guild", guild_id, sizeof(guild_id)) != 1 ||
	    !is_valid_snowflake(guild_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown guild.\",\"code\":10004}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200, "{\"configured\":false,\"categories\":[],\"channels\":[]}");
	return 1;
}

static int handle_discord_bridge_history(const holt_c_backend_v2_cfg *cfg,
                                         const holt_http_req *req,
                                         holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[32] = { 0 };
	if (!req->query || holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 ||
	    !chan_id[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel.\"}");
		return 1;
	}
	if (!is_valid_snowflake(chan_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown channel.\",\"code\":10003}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200,
	                        "{\"messages\":[],\"hasMore\":false,\"hasMoreBefore\":false,\"hasMoreAfter\":false}");
	return 1;
}

static int handle_discord_bridge_send(const holt_c_backend_v2_cfg *cfg,
                                      const holt_http_req *req,
                                      holt_http_resp *resp,
                                      const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	char chan_id[32] = { 0 };
	if (holt_json_get_string(body, "channelId", chan_id, sizeof(chan_id)) != 0 ||
	    !is_valid_snowflake(chan_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown channel.\",\"code\":10003}");
		return 1;
	}
	char content[2048] = { 0 };
	if (holt_json_get_string(body, "content", content, sizeof(content)) != 0) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Message is empty.\"}");
		return 1;
	}
	const char *s = content;
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
	if (!*s) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Message is empty.\"}");
		return 1;
	}
	char k_esc[520], c_esc[4096];
	holt_json_escape(p.key, k_esc, sizeof(k_esc));
	holt_json_escape(s, c_esc, sizeof(c_esc));
	char out[4800];
	snprintf(out, sizeof(out), "{\"ok\":true,\"channelId\":\"%s\",\"author\":\"%s\",\"content\":\"%s\"}",
	         chan_id, k_esc, c_esc);
	holt_http_resp_set_json(resp, 200, out);
	return 1;
}

static int handle_discord_bridge_guilds(const holt_c_backend_v2_cfg *cfg,
                                        const holt_http_req *req,
                                        holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200, "{\"guilds\":[]}");
	return 1;
}

static int handle_discord_bridge_perms(const holt_c_backend_v2_cfg *cfg,
                                       const holt_http_req *req,
                                       holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[32] = { 0 };
	char guild_id[32] = { 0 };
	int has_chan = (req->query && holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) == 1 && chan_id[0]);
	int has_guild = (req->query && holt_query_get_param(req->query, "guild", guild_id, sizeof(guild_id)) == 1 && guild_id[0]);
	if (!has_chan && has_guild && !is_valid_snowflake(guild_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown guild.\",\"code\":10004}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200,
	                        "{\"canSend\":false,\"canReact\":false,\"canCreatePost\":false,"
	                        "\"locked\":false,\"timeout\":null,\"banned\":null}");
	return 1;
}

static int handle_discord_bridge_members(const holt_c_backend_v2_cfg *cfg,
                                         const holt_http_req *req,
                                         holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[32] = { 0 };
	if (!req->query || holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 ||
	    !chan_id[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel.\"}");
		return 1;
	}
	if (!is_valid_snowflake(chan_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown channel.\",\"code\":10003}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200, "{\"members\":[],\"roles\":[],\"channels\":[]}");
	return 1;
}

static int handle_discord_bridge_expressions(const holt_c_backend_v2_cfg *cfg,
                                             const holt_http_req *req,
                                             holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[64] = { 0 };
	if (req->query) {
		(void)holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id));
	}
	char c_esc[140];
	holt_json_escape(chan_id, c_esc, sizeof(c_esc));
	char out[256];
	snprintf(out, sizeof(out),
	         "{\"provider\":\"klipy\",\"canSendEmbeds\":false,\"klipyKey\":null,\"channelId\":\"%s\"}",
	         c_esc);
	holt_http_resp_set_json(resp, 200, out);
	return 1;
}

static int handle_discord_bridge_authors(const holt_c_backend_v2_cfg *cfg,
                                         const holt_http_req *req,
                                         holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[64] = { 0 };
	if (!req->query || holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 ||
	    !chan_id[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200, "{\"authors\":{}}");
	return 1;
}

static int handle_discord_bridge_pins(const holt_c_backend_v2_cfg *cfg,
                                      const holt_http_req *req,
                                      holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[32] = { 0 };
	if (!req->query || holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 ||
	    !chan_id[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel.\"}");
		return 1;
	}
	if (!is_valid_snowflake(chan_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown channel.\",\"code\":10003}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200, "{\"pins\":[]}");
	return 1;
}

static int handle_discord_bridge_react(const holt_c_backend_v2_cfg *cfg,
                                       const holt_http_req *req,
                                       holt_http_resp *resp,
                                       const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	int64_t msg_id = 0;
	char emoji[65] = { 0 };
	if (holt_json_get_int64(body, "messageId", &msg_id) != 0 || msg_id <= 0 ||
	    holt_json_get_string(body, "emoji", emoji, sizeof(emoji)) != 0 || !emoji[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing message or emoji.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown message.\",\"code\":10008}");
	return 1;
}

static int handle_discord_bridge_edit(const holt_c_backend_v2_cfg *cfg,
                                      const holt_http_req *req,
                                      holt_http_resp *resp,
                                      const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	int64_t msg_id = 0;
	if (holt_json_get_int64(body, "messageId", &msg_id) != 0 || msg_id <= 0) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing message.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown message.\",\"code\":10008}");
	return 1;
}

static int handle_discord_bridge_delete(const holt_c_backend_v2_cfg *cfg,
                                        const holt_http_req *req,
                                        holt_http_resp *resp,
                                        const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	int64_t msg_id = 0;
	if (holt_json_get_int64(body, "messageId", &msg_id) != 0 || msg_id <= 0) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing message.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown Message\",\"code\":10008}");
	return 1;
}

static int handle_discord_bridge_profile(const holt_c_backend_v2_cfg *cfg,
                                         const holt_http_req *req,
                                         holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[64] = { 0 };
	char user_id[32] = { 0 };
	if (!req->query ||
	    holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 || !chan_id[0] ||
	    holt_query_get_param(req->query, "user", user_id, sizeof(user_id)) != 1 ||
	    !is_valid_snowflake(user_id)) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel or user.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown user.\"}");
	return 1;
}

static int handle_discord_bridge_search(const holt_c_backend_v2_cfg *cfg,
                                        const holt_http_req *req,
                                        holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char guild_id[32] = { 0 };
	if (req->query && holt_query_get_param(req->query, "guild", guild_id, sizeof(guild_id)) == 1 &&
	    guild_id[0] && !is_valid_snowflake(guild_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown guild.\",\"code\":10004}");
		return 1;
	}
	holt_http_resp_set_json(resp, 200, "{\"total\":0,\"messages\":[]}");
	return 1;
}

static int handle_discord_bridge_reactors(const holt_c_backend_v2_cfg *cfg,
                                          const holt_http_req *req,
                                          holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char msg_str[32] = { 0 };
	char emoji[65] = { 0 };
	if (!req->query ||
	    holt_query_get_param(req->query, "message", msg_str, sizeof(msg_str)) != 1 || !msg_str[0] ||
	    holt_query_get_param(req->query, "emoji", emoji, sizeof(emoji)) != 1 || !emoji[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing message or emoji.\"}");
		return 1;
	}
	char *endp = NULL;
	long long mid = strtoll(msg_str, &endp, 10);
	if (!endp || *endp != '\0' || mid <= 0) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing message or emoji.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown message.\",\"code\":10008}");
	return 1;
}

static int handle_discord_bridge_guild_tag(const holt_c_backend_v2_cfg *cfg,
                                           const holt_http_req *req,
                                           holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[64] = { 0 };
	char guild_id[32] = { 0 };
	if (!req->query ||
	    holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 || !chan_id[0] ||
	    holt_query_get_param(req->query, "guild", guild_id, sizeof(guild_id)) != 1 ||
	    !is_valid_snowflake(guild_id)) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel or guild.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 502, "{\"error\":\"Unable to load server profile\"}");
	return 1;
}

static int handle_discord_bridge_webhook_profile(const holt_c_backend_v2_cfg *cfg,
                                                 const holt_http_req *req,
                                                 holt_http_resp *resp,
                                                 const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[64] = { 0 };
	char raw_key[160] = { 0 };
	if (!req->query ||
	    holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 || !chan_id[0] ||
	    holt_query_get_param(req->query, "key", raw_key, sizeof(raw_key)) != 1 || !raw_key[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel or key.\"}");
		return 1;
	}
	if (strcmp(raw_key, "self") == 0) {
		const char *tok = bearer_from_req(req);
		holt_principal p;
		memset(&p, 0, sizeof(p));
		if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
		    strcmp(p.platform_id, plat_id) != 0) {
			holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
			return 1;
		}
	} else if (!is_valid_identity_key(raw_key)) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel or key.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown user.\"}");
	return 1;
}

static int handle_discord_bridge_target(const holt_c_backend_v2_cfg *cfg,
                                        const holt_http_req *req,
                                        holt_http_resp *resp,
                                        const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	char chan_id[64] = { 0 };
	char target[160] = { 0 };
	if (!req->query ||
	    holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 || !chan_id[0] ||
	    holt_query_get_param(req->query, "target", target, sizeof(target)) != 1 || !target[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel or target.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown webhook.\"}");
	return 1;
}

static int handle_discord_bridge_forward(const holt_c_backend_v2_cfg *cfg,
                                         const holt_http_req *req,
                                         holt_http_resp *resp,
                                         const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	int64_t msg_id = 0;
	char chan_id[64] = { 0 };
	if (holt_json_get_int64(body, "messageId", &msg_id) != 0 || msg_id <= 0 ||
	    holt_json_get_string(body, "channelId", chan_id, sizeof(chan_id)) != 0 || !chan_id[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing message or channel.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown message.\",\"code\":10008}");
	return 1;
}

static int handle_discord_bridge_suppress_embeds(const holt_c_backend_v2_cfg *cfg,
                                                 const holt_http_req *req,
                                                 holt_http_resp *resp,
                                                 const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	int64_t msg_id = 0;
	if (holt_json_get_int64(body, "messageId", &msg_id) != 0 || msg_id <= 0) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing message.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown Message\",\"code\":10008}");
	return 1;
}

static int handle_discord_bridge_moderate(const holt_c_backend_v2_cfg *cfg,
                                          const holt_http_req *req,
                                          holt_http_resp *resp,
                                          const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	char chan_id[64] = { 0 };
	if (holt_json_get_string(body, "channelId", chan_id, sizeof(chan_id)) != 0 ||
	    !is_valid_snowflake(chan_id)) {
		holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown channel.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown channel.\"}");
	return 1;
}

static int handle_discord_bridge_pin(const holt_c_backend_v2_cfg *cfg,
                                     const holt_http_req *req,
                                     holt_http_resp *resp,
                                     const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	int64_t msg_id = 0;
	if (holt_json_get_int64(body, "messageId", &msg_id) != 0 || msg_id <= 0) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing message.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown Message\",\"code\":10008}");
	return 1;
}

static int is_valid_role_id(const char *s) {
	if (!s || !s[0]) return 0;
	size_t n = strlen(s);
	if (n < 5u || n > 25u) return 0;
	for (size_t i = 0; i < n; i++) {
		if (!isdigit((unsigned char)s[i])) return 0;
	}
	return 1;
}

static int handle_discord_bridge_role_members(const holt_c_backend_v2_cfg *cfg,
                                              const holt_http_req *req,
                                              holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[64] = { 0 };
	char role_id[32] = { 0 };
	if (!req->query ||
	    holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 || !chan_id[0] ||
	    holt_query_get_param(req->query, "role", role_id, sizeof(role_id)) != 1 ||
	    !is_valid_role_id(role_id)) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel or role.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown Role\",\"code\":10011}");
	return 1;
}

static int handle_discord_bridge_posts(const holt_c_backend_v2_cfg *cfg,
                                       const holt_http_req *req,
                                       holt_http_resp *resp) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "GET") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	char chan_id[64] = { 0 };
	if (!req->query || holt_query_get_param(req->query, "channel", chan_id, sizeof(chan_id)) != 1 ||
	    !chan_id[0]) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Missing channel.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 400, "{\"error\":\"Not a forum channel.\",\"code\":10003}");
	return 1;
}

static int handle_discord_bridge_post_create(const holt_c_backend_v2_cfg *cfg,
                                             const holt_http_req *req,
                                             holt_http_resp *resp,
                                             const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	char name[256] = { 0 };
	if (holt_json_get_string(body, "name", name, sizeof(name)) != 0) {
		holt_http_resp_set_json(resp, 400,
		                        "{\"error\":\"A post title must be 1-100 characters.\",\"code\":50035}");
		return 1;
	}
	const char *ns = name;
	while (*ns == ' ' || *ns == '\t' || *ns == '\r' || *ns == '\n') ns++;
	size_t nlen = strlen(ns);
	while (nlen > 0 && (ns[nlen - 1u] == ' ' || ns[nlen - 1u] == '\t' ||
	                    ns[nlen - 1u] == '\r' || ns[nlen - 1u] == '\n')) {
		nlen--;
	}
	if (nlen == 0 || nlen > 100u) {
		holt_http_resp_set_json(resp, 400,
		                        "{\"error\":\"A post title must be 1-100 characters.\",\"code\":50035}");
		return 1;
	}
	char content[4096] = { 0 };
	if (holt_json_get_string(body, "content", content, sizeof(content)) == 0) {
		const char *cs = content;
		while (*cs == ' ' || *cs == '\t' || *cs == '\r' || *cs == '\n') cs++;
		size_t clen = strlen(cs);
		while (clen > 0 && (cs[clen - 1u] == ' ' || cs[clen - 1u] == '\t' ||
		                    cs[clen - 1u] == '\r' || cs[clen - 1u] == '\n')) {
			clen--;
		}
		if (clen > 2000u) {
			holt_http_resp_set_json(resp, 400,
			                        "{\"error\":\"A post message must be 2000 characters or fewer.\",\"code\":50035}");
			return 1;
		}
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown channel.\",\"code\":10003}");
	return 1;
}

static int handle_discord_bridge_post_moderate(const holt_c_backend_v2_cfg *cfg,
                                               const holt_http_req *req,
                                               holt_http_resp *resp,
                                               const char *plat_id) {
	if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
		return 1;
	}
	if (strcmp(req->method, "POST") != 0) {
		holt_http_resp_set_json(resp, 405, "{\"error\":\"Method not allowed\"}");
		return 1;
	}
	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to chat.\"}");
		return 1;
	}
	if (req->body_len > 16u * 1024u) {
		holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
		return 1;
	}
	char body[16385] = { 0 };
	if (req->body && req->body_len > 0) {
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
	}
	char action[32] = { 0 };
	if (holt_json_get_string(body, "action", action, sizeof(action)) != 0 ||
	    (strcmp(action, "lock") != 0 && strcmp(action, "unlock") != 0 &&
	     strcmp(action, "pin") != 0 && strcmp(action, "unpin") != 0 &&
	     strcmp(action, "archive") != 0 && strcmp(action, "unarchive") != 0 &&
	     strcmp(action, "tags") != 0 && strcmp(action, "rename") != 0 &&
	     strcmp(action, "delete") != 0)) {
		holt_http_resp_set_json(resp, 400, "{\"error\":\"Unknown post action.\"}");
		return 1;
	}
	holt_http_resp_set_json(resp, 404, "{\"error\":\"Unknown post.\",\"code\":10003}");
	return 1;
}

static const char *dist_content_type_for_ext(const char *path) {
	const char *dot = strrchr(path, '.');
	if (!dot) return NULL;
	if (strcasecmp(dot, ".js") == 0 || strcasecmp(dot, ".mjs") == 0) return "text/javascript; charset=utf-8";
	if (strcasecmp(dot, ".css") == 0) return "text/css; charset=utf-8";
	if (strcasecmp(dot, ".json") == 0) return "application/json; charset=utf-8";
	if (strcasecmp(dot, ".wasm") == 0) return "application/wasm";
	if (strcasecmp(dot, ".svg") == 0) return "image/svg+xml";
	if (strcasecmp(dot, ".png") == 0) return "image/png";
	if (strcasecmp(dot, ".webp") == 0) return "image/webp";
	if (strcasecmp(dot, ".woff2") == 0) return "font/woff2";
	if (strcasecmp(dot, ".bin") == 0) return "application/octet-stream";
	return NULL;
}

/* Serve a compiled build artifact from cfg->dist_dir (migrated from holt-service.ts:291-308,458-473).
 * Never serves index.html, never escapes dist_dir, preserves exact CONTENT_TYPES and Cache-Control. */
static int try_serve_dist_file(const holt_c_backend_v2_cfg *cfg, const char *method,
                               const char *rel_path, holt_http_resp *resp) {
	if (!cfg->dist_dir || !cfg->dist_dir[0] || !rel_path || rel_path[0] != '/') return 0;
	if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) return 0;
	if (strstr(rel_path, "..") != NULL || strchr(rel_path, '\\') != NULL) return 0;

	const char *base = strrchr(rel_path, '/');
	if (!base || strcmp(base + 1, "index.html") == 0) return 0;

	const char *ctype = dist_content_type_for_ext(rel_path);
	if (!ctype) return 0;

	char real_root[PATH_MAX];
	if (!realpath(cfg->dist_dir, real_root)) return 0;
	size_t rlen = strlen(real_root);

	char cand[PATH_MAX];
	if (snprintf(cand, sizeof(cand), "%s%s", real_root, rel_path) >= (int)sizeof(cand)) return 0;

	char real_file[PATH_MAX];
	if (!realpath(cand, real_file)) return 0;
	if (strncmp(real_file, real_root, rlen) != 0 || real_file[rlen] != '/') return 0;

	struct stat sb;
	if (stat(real_file, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 0 ||
	    sb.st_size > 16L * 1024L * 1024L) {
		return 0;
	}

	const char *cache = (strncmp(rel_path, "/assets/", 8u) == 0)
		? "public, max-age=31536000, immutable"
		: "no-cache";
	(void)holt_http_resp_set_header(resp, "Cache-Control", cache);
	(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
	resp->status = 200;
	snprintf(resp->content_type, sizeof(resp->content_type), "%s", ctype);

	if (strcmp(method, "HEAD") == 0) {
		return 1;
	}
	FILE *fp = fopen(real_file, "rb");
	if (!fp) return 0;
	size_t fsz = (size_t)sb.st_size;
	char *buf = (char *)malloc(fsz > 0 ? fsz : 1u);
	if (!buf) {
		fclose(fp);
		return 0;
	}
	size_t got = (fsz > 0) ? fread(buf, 1u, fsz, fp) : 0u;
	fclose(fp);
	if (got != fsz) {
		free(buf);
		return 0;
	}
	holt_http_resp_set_body(resp, buf, fsz);
	free(buf);
	return 1;
}

int holt_c_backend_v2_handle_http(const holt_c_backend_v2_cfg *cfg,
                                  const holt_http_req *req,
                                  holt_http_resp *resp) {
	if (!cfg || !cfg->enabled || !cfg->holt || !req || !req->path || !req->method || !resp) {
		return 0;
	}

	const char *path = req->path;
	const char *method = req->method;

	/* GET /healthz (migrated from holt-service.ts:314). */
	if (strcmp(path, "/healthz") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		resp->status = 200;
		snprintf(resp->content_type, sizeof(resp->content_type), "text/plain; charset=utf-8");
		holt_http_resp_set_body(resp, "ok", 2u);
		return 1;
	}

	/* GET /holt-embed.js (migrated from holt-service.ts:316-320). */
	if (strcmp(path, "/holt-embed.js") == 0) {
		if (strcmp(method, "GET") != 0) {
			set_plain_resp(resp, 405, "method not allowed", "no-store");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		if (!cfg->loader_js || cfg->loader_js_len == 0) return 0;
		(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Origin", "*");
		(void)holt_http_resp_set_header(resp, "Cache-Control", "public, max-age=300");
		(void)holt_http_resp_set_header(resp, "X-Content-Type-Options", "nosniff");
		resp->status = 200;
		snprintf(resp->content_type, sizeof(resp->content_type), "text/javascript; charset=utf-8");
		holt_http_resp_set_body(resp, cfg->loader_js, cfg->loader_js_len);
		return 1;
	}

	/* GET /embed?platform=<id>&license=<tok> (migrated from holt-service.ts:322-337). */
	if (strcmp(path, "/embed") == 0) {
		if (strcmp(method, "GET") != 0) {
			set_plain_resp(resp, 405, "method not allowed", "no-store");
			return 1;
		}
		char qplat[64] = { 0 };
		if (!req->query || holt_query_get_param(req->query, "platform", qplat, sizeof(qplat)) != 1 ||
		    !qplat[0]) {
			set_plain_resp(resp, 404, "unknown platform", "no-store");
			return 1;
		}
		const holt_platform_config *pcfg = holt_find_platform(cfg->holt, qplat);
		if (!pcfg) {
			set_plain_resp(resp, 404, "unknown platform", "no-store");
			return 1;
		}
		char qlic[1024] = { 0 };
		int has_lic = (holt_query_get_param(req->query, "license", qlic, sizeof(qlic)) == 1 && qlic[0]);
		if (holt_check_license(cfg->holt, pcfg->id, has_lic ? qlic : NULL, NULL) != HOLT_LIC_OK) {
			set_plain_resp(resp, 403, UNLICENSED_TEXT, "no-store");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		return render_embed_page(cfg, pcfg, HOLT_EMBED_IFRAME, 0, resp);
	}

	/* OPTIONS /api/... CORS preflight (migrated from holt-service.ts:352-361). */
	if (strncmp(path, "/api/", 5u) == 0 && strcmp(method, "OPTIONS") == 0) {
		const char *origin = holt_http_req_header(req, "Origin");
		if (!origin || !origin[0]) {
			resp->status = 204;
			return 1;
		}
		if (strncmp(origin, "https://", 8u) != 0 && strncmp(origin, "http://127.0.0.1", 16u) != 0 &&
		    strncmp(origin, "http://localhost", 16u) != 0) {
			resp->status = 403;
			return 1;
		}
		(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Origin", origin);
		(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
		(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Headers",
		                                "Content-Type, Authorization, X-Holt, X-Holt-License");
		(void)holt_http_resp_set_header(resp, "Vary", "Origin");
		resp->status = 204;
		return 1;
	}

	/* POST /api/session (migrated from holt-service.ts:363-388). */
	if (strcmp(path, "/api/session") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (req->body_len > 16u * 1024u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		if (!req->body || req->body_len == 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"bad request\"}");
			return 1;
		}
		char body[16385];
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
		char target_plat[33] = { 0 };
		if (holt_json_get_string(body, "platform", target_plat, sizeof(target_plat)) != 0 ||
		    !target_plat[0]) {
			holt_http_resp_set_json(resp, 404, "{\"error\":\"unknown platform\"}");
			return 1;
		}
		char lic_tok[1024] = { 0 };
		(void)holt_json_get_string(body, "license", lic_tok, sizeof(lic_tok));
		if (holt_check_license(cfg->holt, target_plat, lic_tok[0] ? lic_tok : NULL, NULL) !=
		    HOLT_LIC_OK) {
			holt_http_resp_set_json(resp, 403, "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
			return 1;
		}
		char id_tok[2048] = { 0 };
		if (holt_json_get_string(body, "token", id_tok, sizeof(id_tok)) != 0 || !id_tok[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"token is required\"}");
			return 1;
		}
		holt_principal sp;
		memset(&sp, 0, sizeof(sp));
		if (holt_verify_session(cfg->holt, id_tok, &sp) != 0 ||
		    strcmp(sp.platform_id, target_plat) != 0) {
			holt_http_resp_set_json(resp, 401, "{\"error\":\"invalid identity token\"}");
			return 1;
		}
		char stoken[2048];
		if (holt_issue_session(cfg->holt, &sp, 900, stoken, sizeof(stoken)) != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"session issue failed\"}");
			return 1;
		}
		int64_t exp_ms = (holt_wall_sec(cfg->holt) + 900) * 1000LL;
		char key_esc[340], plat_esc[72], name_esc[180];
		holt_json_escape(sp.key, key_esc, sizeof(key_esc));
		holt_json_escape(sp.platform_id, plat_esc, sizeof(plat_esc));
		holt_json_escape(sp.name, name_esc, sizeof(name_esc));
		char json[3072];
		snprintf(json, sizeof(json),
		         "{\"session\":\"%s\",\"expiresAt\":%lld,"
		         "\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
		         "\"emailVerified\":%s,\"avatar\":null,\"tier\":null,\"admin\":%s},\"links\":{}}",
		         stoken, (long long)exp_ms, key_esc, plat_esc, name_esc,
		         sp.email_verified ? "true" : "false",
		         sp.admin ? "true" : "false");
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* GET/HEAD /avatars/<64hex>.webp (migrated from holt-service.ts:341-345). */
	if (strncmp(path, "/avatars/", 9u) == 0) {
		const char *fname = path + 9u;
		size_t flen = strlen(fname);
		int valid_hex = (flen == 69u && strcmp(fname + 64u, ".webp") == 0);
		for (size_t i = 0; valid_hex && i < 64u; i++) {
			unsigned char c = (unsigned char)fname[i];
			if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) valid_hex = 0;
		}
		if (valid_hex) {
			if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
				holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
				return 1;
			}
			holt_http_resp_set_json(resp, 404, "{\"error\":\"avatar not found\"}");
			return 1;
		}
	}

	/* Internal holt-chat account routes (migrated from holt-account-api.ts:63-103). */
	if (strncmp(path, "/api/holt-account/", 18u) == 0) {
		return handle_internal_holt_account(cfg, req, resp, path + 18u);
	}

	/* GET /api/me (migrated from holt-service.ts:390-398). */
	if (strcmp(path, "/api/me") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *btok = bearer_from_req(req);
		holt_principal ap;
		memset(&ap, 0, sizeof(ap));
		if (!btok || holt_verify_session(cfg->holt, btok, &ap) != 0) {
			holt_http_resp_set_json(resp, 401,
			                        "{\"error\":\"session expired\",\"code\":\"token-expired\"}");
			return 1;
		}
		char key_esc[340], plat_esc[72], name_esc[180];
		holt_json_escape(ap.key, key_esc, sizeof(key_esc));
		holt_json_escape(ap.platform_id, plat_esc, sizeof(plat_esc));
		holt_json_escape(ap.name, name_esc, sizeof(name_esc));
		char json[1024];
		snprintf(json, sizeof(json),
		         "{\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
		         "\"emailVerified\":%s,\"avatar\":null,\"tier\":null,\"admin\":%s},\"links\":{}}",
		         key_esc, plat_esc, name_esc,
		         ap.email_verified ? "true" : "false",
		         ap.admin ? "true" : "false");
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/c-backend/status") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		holt_shm_stats st;
		memset(&st, 0, sizeof(st));
		int has_shm = (cfg->shm && holt_shm_get_stats(cfg->shm, &st) == 0) ? 1 : 0;
		const char *shm_mode = holt_shm_backend_name(cfg->shm);
		char seg_esc[320];
		holt_json_escape(holt_shm_segment_name(cfg->shm), seg_esc, sizeof(seg_esc));
		char json[768];
		snprintf(json, sizeof(json),
		         "{\"ok\":true,\"c_backend_v2\":true,\"shm_mapped\":%s,\"shm_mode\":\"%s\","
		         "\"shm_name\":\"%s\",\"shm_size\":%zu,\"shm_generation\":%llu,"
		         "\"wasm_cache_entries\":%zu,\"filter_list_entries\":%zu,\"account_entries\":%zu}",
		         has_shm ? "true" : "false", shm_mode, seg_esc,
		         st.total_bytes, (unsigned long long)st.generation,
		         st.wasm_used, st.filter_list_used, st.account_used);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/health") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char seg_esc[320];
		holt_json_escape(holt_shm_segment_name(cfg->shm), seg_esc, sizeof(seg_esc));
		char json[512];
		snprintf(json, sizeof(json),
		         "{\"ok\":true,\"service\":\"holt\",\"c_backend_v2\":true,"
		         "\"vendors\":%d,\"shm_mode\":\"%s\",\"shm_name\":\"%s\"}",
		         HOLT_FILTER_VENDOR_COUNT, holt_shm_backend_name(cfg->shm), seg_esc);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* Guard routes: /_holt/api/t/..., /_holt/api/filter/detect, /_holt/api/filter/extensions/catalog. */
	if (strncmp(path, "/_holt/api/t/", 13u) == 0 ||
	    strcmp(path, "/_holt/api/filter/detect") == 0 ||
	    strcmp(path, "/_holt/api/filter/detect.js") == 0 ||
	    strcmp(path, "/_holt/api/filter/extensions/catalog") == 0) {
		if (req->body_len > 64u * 1024u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		return holt_guard_handle_http(cfg->holt, req, resp);
	}

	/* Endpoint 1: GET/OPTIONS /_holt/api/filter/vendors (migrated filter catalog route). */
	if (strcmp(path, "/_holt/api/filter/vendors") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "OPTIONS") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		return holt_filter_handle_http(cfg->holt, req, resp);
	}

	/* Endpoint 2: GET/POST/OPTIONS /_holt/api/filter/check and POST/OPTIONS /_holt/api/filter/bulkcheck. */
	if (strcmp(path, "/_holt/api/filter/check") == 0 ||
	    strcmp(path, "/_holt/api/filter/bulkcheck") == 0) {
		int is_bulk = (strcmp(path, "/_holt/api/filter/bulkcheck") == 0);
		int is_options = (strcmp(method, "OPTIONS") == 0);
		int is_post = (strcmp(method, "POST") == 0);
		int is_get = (strcmp(method, "GET") == 0);
		if (!is_options &&
		    ((!is_bulk && !is_get && !is_post) ||
		     (is_bulk && !is_post))) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (is_post && req->body_len > 64u * 1024u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		return holt_filter_handle_http(cfg->holt, req, resp);
	}

	/* POST /api/platform/<id>/(identities|forget) (migrated from holt-service.ts:349-350, 554-585). */
	if (strncmp(path, "/api/platform/", 14u) == 0) {
		const char *pstart = path + 14u;
		const char *slash = strchr(pstart, '/');
		if (!slash || slash == pstart || (size_t)(slash - pstart) > 32u) return 0;
		const char *action = slash + 1;
		if (strcmp(action, "identities") != 0 && strcmp(action, "forget") != 0) return 0;
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char pid[33];
		size_t plen = (size_t)(slash - pstart);
		memcpy(pid, pstart, plen);
		pid[plen] = '\0';
		const char *lic_hdr = holt_http_req_header(req, "X-Holt-License");
		if (holt_check_license(cfg->holt, pid, lic_hdr, NULL) != HOLT_LIC_OK) {
			holt_http_resp_set_json(resp, 403, "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
			return 1;
		}
		if (!req->body || req->body_len == 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"bad request\"}");
			return 1;
		}
		if (req->body_len > 256u * 1024u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		char prefix[40];
		snprintf(prefix, sizeof(prefix), "\"%s:", pid);
		size_t count = 0;
		const char *scan = (const char *)req->body;
		const char *end = scan + req->body_len;
		while (scan < end) {
			const char *hit = strstr(scan, prefix);
			if (!hit || hit >= end) break;
			count++;
			scan = hit + strlen(prefix);
		}
		char json[128];
		if (strcmp(action, "identities") == 0) {
			snprintf(json, sizeof(json), "{\"updated\":%zu}", count);
		} else {
			snprintf(json, sizeof(json), "{\"forgotten\":%zu}", count);
		}
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* GET /<platform> (no trailing slash -> 308 redirect to /<platform>/, holt-service.ts:418-423). */
	if (path[0] == '/' && path[1] != '\0' && strchr(path + 1, '/') == NULL) {
		size_t plen = strlen(path + 1);
		if (valid_platform_slug(path + 1, plen)) {
			const holt_platform_config *pcfg = holt_find_platform(cfg->holt, path + 1);
			if (pcfg) {
				const char *lic_hdr = holt_http_req_header(req, "X-Holt-License");
				if (holt_check_license(cfg->holt, pcfg->id, lic_hdr, NULL) != HOLT_LIC_OK) {
					set_plain_resp(resp, 403, UNLICENSED_TEXT, "no-store");
					return 1;
				}
				if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
					holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
					return 1;
				}
				char loc[1024];
				const char *orig = (cfg->public_origin && cfg->public_origin[0])
				                       ? cfg->public_origin
				                       : "";
				if (req->query && req->query[0]) {
					snprintf(loc, sizeof(loc), "%.256s/%.32s/?%.640s", orig, pcfg->id, req->query);
				} else {
					snprintf(loc, sizeof(loc), "%.256s/%.32s/", orig, pcfg->id);
				}
				resp->status = 308;
				(void)holt_http_resp_set_header(resp, "Location", loc);
				(void)holt_http_resp_set_header(resp, "Cache-Control", "no-store");
				return 1;
			}
		}
	}

	char plat_id[33];
	const char *rest = NULL;
	if (!parse_platform_rest(path, plat_id, &rest)) return 0;

	/* GET/HEAD /<platform>/ (proxy embed page, holt-service.ts:424-434). */
	if (strcmp(rest, "/") == 0) {
		const holt_platform_config *pcfg = holt_find_platform(cfg->holt, plat_id);
		if (!pcfg) return 0;
		const char *lic_hdr = holt_http_req_header(req, "X-Holt-License");
		if (holt_check_license(cfg->holt, pcfg->id, lic_hdr, NULL) != HOLT_LIC_OK) {
			set_plain_resp(resp, 403, UNLICENSED_TEXT, "no-store");
			return 1;
		}
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			set_plain_resp(resp, 405, "method not allowed", "no-store");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		return render_embed_page(cfg, pcfg, HOLT_EMBED_PROXY, strcmp(method, "HEAD") == 0, resp);
	}

	int is_onboarding_route = (strcmp(rest, "/_holt/api/discord/bridge/onboarding") == 0 ||
	                           strcmp(rest, "/_holt/api/discord/bridge/onboarding/responses") == 0 ||
	                           strcmp(rest, "/_holt/api/discord/bridge/channel-optin") == 0 ||
	                           strcmp(rest, "/_holt/api/discord/bridge/channel-optin/show-all") == 0);
	int is_bridge_presence_route = (strcmp(rest, "/_holt/api/discord/bridge/presence") == 0);
	int is_bridge_typing_route = (strcmp(rest, "/_holt/api/discord/bridge/typing") == 0);
	int is_bridge_self_profile_route = (strcmp(rest, "/_holt/api/discord/bridge/self-profile") == 0);
	int is_bridge_channels_route = (strcmp(rest, "/_holt/api/discord/bridge/channels") == 0);
	int is_bridge_history_route = (strcmp(rest, "/_holt/api/discord/bridge/history") == 0);
	int is_bridge_send_route = (strcmp(rest, "/_holt/api/discord/bridge/send") == 0);
	int is_bridge_guilds_route = (strcmp(rest, "/_holt/api/discord/bridge/guilds") == 0);
	int is_bridge_perms_route = (strcmp(rest, "/_holt/api/discord/bridge/perms") == 0);
	int is_bridge_members_route = (strcmp(rest, "/_holt/api/discord/bridge/members") == 0);
	int is_bridge_expressions_route = (strcmp(rest, "/_holt/api/discord/bridge/expressions") == 0);
	int is_bridge_authors_route = (strcmp(rest, "/_holt/api/discord/bridge/authors") == 0);
	int is_bridge_pins_route = (strcmp(rest, "/_holt/api/discord/bridge/pins") == 0);
	int is_bridge_react_route = (strcmp(rest, "/_holt/api/discord/bridge/react") == 0);
	int is_bridge_edit_route = (strcmp(rest, "/_holt/api/discord/bridge/edit") == 0);
	int is_bridge_delete_route = (strcmp(rest, "/_holt/api/discord/bridge/delete") == 0);
	int is_bridge_profile_route = (strcmp(rest, "/_holt/api/discord/bridge/profile") == 0);
	int is_bridge_search_route = (strcmp(rest, "/_holt/api/discord/bridge/search") == 0);
	int is_bridge_reactors_route = (strcmp(rest, "/_holt/api/discord/bridge/reactors") == 0);
	int is_bridge_guild_tag_route = (strcmp(rest, "/_holt/api/discord/bridge/guild-tag") == 0);
	int is_bridge_webhook_profile_route = (strcmp(rest, "/_holt/api/discord/bridge/webhook-profile") == 0);
	int is_bridge_target_route = (strcmp(rest, "/_holt/api/discord/bridge/target") == 0);
	int is_bridge_forward_route = (strcmp(rest, "/_holt/api/discord/bridge/forward") == 0);
	int is_bridge_suppress_embeds_route = (strcmp(rest, "/_holt/api/discord/bridge/suppress-embeds") == 0);
	int is_bridge_moderate_route = (strcmp(rest, "/_holt/api/discord/bridge/moderate") == 0);
	int is_bridge_pin_route = (strcmp(rest, "/_holt/api/discord/bridge/pin") == 0);
	int is_bridge_role_members_route = (strcmp(rest, "/_holt/api/discord/bridge/role-members") == 0);
	int is_bridge_posts_route = (strcmp(rest, "/_holt/api/discord/bridge/posts") == 0);
	int is_bridge_post_route = (strcmp(rest, "/_holt/api/discord/bridge/post") == 0);
	int is_bridge_post_moderate_route = (strcmp(rest, "/_holt/api/discord/bridge/post-moderate") == 0);
	int is_me_route = (strcmp(rest, "/_holt/me") == 0);
	int is_session_route = (strcmp(rest, "/_holt/session") == 0);
	int is_byod_status_route = (strcmp(rest, "/_holt/api/byod/status") == 0);
	int is_byod_resolve_route = (strcmp(rest, "/_holt/api/byod/resolve") == 0);
	int is_byod_invalidate_route = (strcmp(rest, "/_holt/api/byod/invalidate") == 0);
	int is_captcha_config_route = (strcmp(rest, "/_holt/api/captcha/config") == 0);
	int is_captcha_verify_route = (strcmp(rest, "/_holt/api/captcha/verify") == 0);
	int is_own_route = (is_onboarding_route ||
	                    is_bridge_presence_route ||
	                    is_bridge_typing_route ||
	                    is_bridge_self_profile_route ||
	                    is_bridge_channels_route ||
	                    is_bridge_history_route ||
	                    is_bridge_send_route ||
	                    is_bridge_guilds_route ||
	                    is_bridge_perms_route ||
	                    is_bridge_members_route ||
	                    is_bridge_expressions_route ||
	                    is_bridge_authors_route ||
	                    is_bridge_pins_route ||
	                    is_bridge_react_route ||
	                    is_bridge_edit_route ||
	                    is_bridge_delete_route ||
	                    is_bridge_profile_route ||
	                    is_bridge_search_route ||
	                    is_bridge_reactors_route ||
	                    is_bridge_guild_tag_route ||
	                    is_bridge_webhook_profile_route ||
	                    is_bridge_target_route ||
	                    is_bridge_forward_route ||
	                    is_bridge_suppress_embeds_route ||
	                    is_bridge_moderate_route ||
	                    is_bridge_pin_route ||
	                    is_bridge_role_members_route ||
	                    is_bridge_posts_route ||
	                    is_bridge_post_route ||
	                    is_bridge_post_moderate_route ||
	                    is_me_route ||
	                    is_session_route ||
	                    is_byod_status_route ||
	                    is_byod_resolve_route ||
	                    is_byod_invalidate_route ||
	                    is_captcha_config_route ||
	                    is_captcha_verify_route ||
	                    strcmp(rest, "/_holt/api/auth/me") == 0 ||
	                    strcmp(rest, "/_holt/api/auth/presence") == 0 ||
	                    strcmp(rest, "/_holt/api/auth/logout") == 0 ||
	                    strcmp(rest, "/_holt/api/account/profile") == 0 ||
	                    strcmp(rest, "/_holt/api/account/guild-folders") == 0 ||
	                    strcmp(rest, "/_holt/api/auth/resend-verification") == 0 ||
	                    strcmp(rest, "/_holt/api/avatars/me") == 0);
	if (!is_own_route) {
		if (cfg->dist_dir && cfg->dist_dir[0]) {
			const char *lic = holt_http_req_header(req, "X-Holt-License");
			if (holt_check_license(cfg->holt, plat_id, lic, NULL) == HOLT_LIC_OK &&
			    try_serve_dist_file(cfg, method, rest, resp) == 1) {
				return 1;
			}
		}
		return 0;
	}

	/* Licensing gate always runs first. */
	const char *lic = holt_http_req_header(req, "X-Holt-License");
	if (holt_check_license(cfg->holt, plat_id, lic, NULL) != HOLT_LIC_OK) {
		holt_http_resp_set_json(resp, 403, "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
		return 1;
	}
	(void)holt_http_resp_set_header(resp, "Cache-Control", "private, no-store");

	/* Discord bridge onboarding and channel-optin routes (discord-onboarding-api.ts). */
	if (is_onboarding_route) {
		return handle_discord_onboarding(cfg, req, resp, plat_id,
		                                 rest + sizeof("/_holt/api/discord/bridge/") - 1u);
	}
	if (is_bridge_presence_route) {
		return handle_discord_bridge_presence(cfg, req, resp);
	}
	if (is_bridge_typing_route) {
		return handle_discord_bridge_typing(cfg, req, resp, plat_id);
	}
	if (is_bridge_self_profile_route) {
		return handle_discord_bridge_self_profile(cfg, req, resp, plat_id);
	}
	if (is_bridge_channels_route) {
		return handle_discord_bridge_channels(cfg, req, resp);
	}
	if (is_bridge_history_route) {
		return handle_discord_bridge_history(cfg, req, resp);
	}
	if (is_bridge_send_route) {
		return handle_discord_bridge_send(cfg, req, resp, plat_id);
	}
	if (is_bridge_guilds_route) {
		return handle_discord_bridge_guilds(cfg, req, resp);
	}
	if (is_bridge_perms_route) {
		return handle_discord_bridge_perms(cfg, req, resp);
	}
	if (is_bridge_members_route) {
		return handle_discord_bridge_members(cfg, req, resp);
	}
	if (is_bridge_expressions_route) {
		return handle_discord_bridge_expressions(cfg, req, resp);
	}
	if (is_bridge_authors_route) {
		return handle_discord_bridge_authors(cfg, req, resp);
	}
	if (is_bridge_pins_route) {
		return handle_discord_bridge_pins(cfg, req, resp);
	}
	if (is_bridge_react_route) {
		return handle_discord_bridge_react(cfg, req, resp, plat_id);
	}
	if (is_bridge_edit_route) {
		return handle_discord_bridge_edit(cfg, req, resp, plat_id);
	}
	if (is_bridge_delete_route) {
		return handle_discord_bridge_delete(cfg, req, resp, plat_id);
	}
	if (is_bridge_profile_route) {
		return handle_discord_bridge_profile(cfg, req, resp);
	}
	if (is_bridge_search_route) {
		return handle_discord_bridge_search(cfg, req, resp);
	}
	if (is_bridge_reactors_route) {
		return handle_discord_bridge_reactors(cfg, req, resp);
	}
	if (is_bridge_guild_tag_route) {
		return handle_discord_bridge_guild_tag(cfg, req, resp);
	}
	if (is_bridge_webhook_profile_route) {
		return handle_discord_bridge_webhook_profile(cfg, req, resp, plat_id);
	}
	if (is_bridge_target_route) {
		return handle_discord_bridge_target(cfg, req, resp, plat_id);
	}
	if (is_bridge_forward_route) {
		return handle_discord_bridge_forward(cfg, req, resp, plat_id);
	}
	if (is_bridge_suppress_embeds_route) {
		return handle_discord_bridge_suppress_embeds(cfg, req, resp, plat_id);
	}
	if (is_bridge_moderate_route) {
		return handle_discord_bridge_moderate(cfg, req, resp, plat_id);
	}
	if (is_bridge_pin_route) {
		return handle_discord_bridge_pin(cfg, req, resp, plat_id);
	}
	if (is_bridge_role_members_route) {
		return handle_discord_bridge_role_members(cfg, req, resp);
	}
	if (is_bridge_posts_route) {
		return handle_discord_bridge_posts(cfg, req, resp);
	}
	if (is_bridge_post_route) {
		return handle_discord_bridge_post_create(cfg, req, resp, plat_id);
	}
	if (is_bridge_post_moderate_route) {
		return handle_discord_bridge_post_moderate(cfg, req, resp, plat_id);
	}

	/* Endpoint 3: GET /<platform>/_holt/api/byod/status (licensed, X-Holt: 1 gated). */
	if (is_byod_status_route) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		holt_shm_stats st;
		memset(&st, 0, sizeof(st));
		int has_shm = (cfg->shm && holt_shm_get_stats(cfg->shm, &st) == 0) ? 1 : 0;
		char plat_esc[72];
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		char json[384];
		snprintf(json, sizeof(json),
		         "{\"ok\":true,\"platform\":\"%s\",\"filterVendors\":%d,"
		         "\"shmMapped\":%s,\"shmMode\":\"%s\",\"filterListSlots\":%zu,\"wasmSlots\":%zu}",
		         plat_esc, HOLT_FILTER_VENDOR_COUNT,
		         has_shm ? "true" : "false", holt_shm_backend_name(cfg->shm),
		         st.filter_list_used, st.wasm_used);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* GET /<platform>/_holt/api/byod/resolve?host=<domain> */
	if (is_byod_resolve_route) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		char qhost[300] = { 0 };
		if (!req->query || holt_query_get_param(req->query, "host", qhost, sizeof(qhost)) != 1 ||
		    !qhost[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"host is required\"}");
			return 1;
		}
		char norm[HOLT_MAX_DOMAIN_LEN + 1] = { 0 };
		if (holt_normalize_host(qhost, norm, sizeof(norm)) != 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid host\"}");
			return 1;
		}
		enum holt_byod_site site = holt_byod_resolve(cfg->holt, norm);
		char norm_esc[520];
		holt_json_escape(norm, norm_esc, sizeof(norm_esc));
		char json[768];
		snprintf(json, sizeof(json),
		         "{\"ok\":true,\"host\":\"%s\",\"site\":\"%s\"}",
		         norm_esc, holt_byod_site_name(site));
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* POST /<platform>/_holt/api/byod/invalidate (X-Holt: 1 + X-BYOD-Token gated) */
	if (is_byod_invalidate_route) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		const char *bt = holt_http_req_header(req, "X-BYOD-Token");
		if (!bt || !bt[0] || holt_verify_byod_token(cfg->holt, bt) != 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"forbidden\"}");
			return 1;
		}
		if (req->body_len > 4096u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		char body[4097] = { 0 };
		if (req->body && req->body_len > 0) {
			memcpy(body, req->body, req->body_len);
			body[req->body_len] = '\0';
		}
		char dom[HOLT_MAX_DOMAIN_LEN + 1] = { 0 };
		(void)holt_json_get_string(body, "domain", dom, sizeof(dom));
		holt_byod_invalidate(cfg->holt, dom[0] ? dom : NULL);
		char dom_esc[520];
		holt_json_escape(dom[0] ? dom : "*", dom_esc, sizeof(dom_esc));
		char json[700];
		snprintf(json, sizeof(json), "{\"ok\":true,\"invalidated\":\"%s\"}", dom_esc);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* GET /<platform>/_holt/api/captcha/config (migrated from holt-service.ts:508-511) */
	if (is_captcha_config_route) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		holt_http_resp_set_json(
			resp, 200,
			"{\"enabled\":true,\"provider\":\"holt-guard\",\"gatePath\":\"/_holt/api/t/gate\"}");
		return 1;
	}

	/* POST /<platform>/_holt/api/captcha/verify (migrated from holt-service.ts:508-511) */
	if (is_captcha_verify_route) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		if (holt_is_ip_banned(cfg->holt, req->client_ip) == 1) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"banned\"}");
			return 1;
		}
		if (req->body_len > 8192u) {
			holt_http_resp_set_json(resp, 413, "{\"error\":\"too large\"}");
			return 1;
		}
		char body[8193] = { 0 };
		if (req->body && req->body_len > 0) {
			memcpy(body, req->body, req->body_len);
			body[req->body_len] = '\0';
		}
		char ctok[1536] = { 0 };
		if (holt_json_get_string(body, "token", ctok, sizeof(ctok)) != 0 || !ctok[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"token is required\"}");
			return 1;
		}
		const char *sec = getenv("HOLT_GUARD_SECRET");
		if (!sec || !sec[0]) sec = "holt-guard-dev-secret";
		char payload[512] = { 0 };
		int ok = (holt_guard_open_token(sec, "holt-pass-v2", ctok, payload, sizeof(payload)) >= 0);
		if (ok) {
			holt_http_resp_set_json(resp, 200, "{\"ok\":true}");
		} else {
			holt_http_resp_set_json(resp, 200, "{\"ok\":false,\"error\":\"invalid token\"}");
		}
		return 1;
	}

	/* GET /<platform>/_holt/me (migrated from holt-service.ts:444-456). */
	if (is_me_route) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		(void)holt_http_resp_set_header(resp, "Vary", "Cookie, Authorization");
		const char *btok = bearer_from_req(req);
		holt_principal mp;
		memset(&mp, 0, sizeof(mp));
		if (!btok || holt_verify_session(cfg->holt, btok, &mp) != 0 ||
		    strcmp(mp.platform_id, plat_id) != 0) {
			holt_http_resp_set_json(resp, 200, "{\"principal\":null,\"links\":{}}");
			return 1;
		}
		char key_esc[340], plat_esc[72], name_esc[180];
		holt_json_escape(mp.key, key_esc, sizeof(key_esc));
		holt_json_escape(mp.platform_id, plat_esc, sizeof(plat_esc));
		holt_json_escape(mp.name, name_esc, sizeof(name_esc));
		char json[1024];
		snprintf(json, sizeof(json),
		         "{\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
		         "\"emailVerified\":%s,\"avatar\":null,\"tier\":null,\"admin\":%s},\"links\":{}}",
		         key_esc, plat_esc, name_esc,
		         mp.email_verified ? "true" : "false",
		         mp.admin ? "true" : "false");
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	/* POST /<platform>/_holt/session (migrated from holt-service.ts:485-505). */
	if (is_session_route) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		const char *cookie_hdr = holt_http_req_header(req, "Cookie");
		const char *auth_hdr = holt_http_req_header(req, "Authorization");
		char fwd_cookies[512];
		size_t fwd_len = holt_c_backend_v2_forwarded_cookies(cookie_hdr, NULL, 0,
		                                                     fwd_cookies, sizeof(fwd_cookies));
		if (fwd_len == 0 && (!auth_hdr || !auth_hdr[0])) {
			holt_http_resp_set_json(resp, 200, "{\"session\":null,\"links\":{}}");
			return 1;
		}
		holt_principal sp;
		memset(&sp, 0, sizeof(sp));
		int have_sp = 0;
		if (req->body && req->body_len > 0) {
			const holt_platform_config *pcfg = holt_find_platform(cfg->holt, plat_id);
			const char *ns = (pcfg && pcfg->identity_namespace[0]) ? pcfg->identity_namespace : plat_id;
			int trusted = pcfg ? pcfg->trusted : 0;
			have_sp = (holt_c_backend_v2_principal_from_user_state(
				plat_id, ns, trusted, (const char *)req->body, req->body_len, &sp) == 1);
		}
		if (!have_sp) {
			snprintf(sp.platform_id, sizeof(sp.platform_id), "%s", plat_id);
			snprintf(sp.key, sizeof(sp.key), "%s:%s", plat_id,
			         (req->client_ip && req->client_ip[0]) ? req->client_ip : "proxy");
			snprintf(sp.name, sizeof(sp.name), "%s-user", plat_id);
		}
		char stoken[2048];
		if (holt_issue_session(cfg->holt, &sp, 900, stoken, sizeof(stoken)) != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"session issue failed\"}");
			return 1;
		}
		int64_t exp_ms = (holt_wall_sec(cfg->holt) + 900) * 1000LL;
		char key_esc[340], name_esc[180], plat_esc[72];
		holt_json_escape(sp.key, key_esc, sizeof(key_esc));
		holt_json_escape(sp.name, name_esc, sizeof(name_esc));
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		char json[3072];
		snprintf(json, sizeof(json),
		         "{\"session\":\"%s\",\"expiresAt\":%lld,"
		         "\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
		         "\"emailVerified\":%s,\"avatar\":null,\"tier\":null,\"admin\":%s},"
		         "\"links\":{}}",
		         stoken, (long long)exp_ms, key_esc, plat_esc, name_esc,
		         sp.email_verified ? "true" : "false",
		         sp.admin ? "true" : "false");
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	const char *tok = bearer_from_req(req);
	holt_principal p;
	memset(&p, 0, sizeof(p));
	if (!tok || holt_verify_session(cfg->holt, tok, &p) != 0 ||
	    strcmp(p.platform_id, plat_id) != 0) {
		holt_http_resp_set_json(resp, 401, "{\"error\":\"Sign in to continue.\"}");
		return 1;
	}

	if (strcmp(rest, "/_holt/api/auth/me") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char presence[16] = "online";
		int has_pres = (cfg->shm && holt_shm_presence_get(cfg->shm, p.key, presence, sizeof(presence)) == 1);
		char name_esc[180], key_esc[340], plat_esc[72];
		holt_json_escape(p.name, name_esc, sizeof(name_esc));
		holt_json_escape(p.key, key_esc, sizeof(key_esc));
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		char json[1200];
		snprintf(json, sizeof(json),
		         "{\"user\":{\"id\":0,\"username\":\"%s\",\"email\":null,"
		         "\"emailVerified\":%s,\"admin\":%s,\"createdAt\":\"1970-01-01T00:00:00.000Z\","
		         "\"chatDisplayName\":null,\"presenceStatus\":%s%s%s,"
		         "\"discord\":null,\"key\":\"%s\",\"platform\":\"%s\"}}",
		         name_esc,
		         p.email_verified ? "true" : "false",
		         p.admin ? "true" : "false",
		         has_pres ? "\"" : "", has_pres ? presence : "null", has_pres ? "\"" : "",
		         key_esc, plat_esc);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/auth/presence") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char body[512] = { 0 };
		if (req->body && req->body_len > 0) {
			size_t cp = req->body_len < sizeof(body) - 1u ? req->body_len : sizeof(body) - 1u;
			memcpy(body, req->body, cp);
			body[cp] = '\0';
		}
		char status[32] = { 0 };
		if (holt_json_get_string(body, "status", status, sizeof(status)) != 0 ||
		    !is_valid_presence(status)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"Unknown status.\"}");
			return 1;
		}
		if (cfg->shm) {
			(void)holt_shm_presence_set(cfg->shm, p.key, status, holt_now_ms(cfg->holt));
		}
		const char *shown = (strcmp(status, "invisible") == 0) ? "offline" : status;
		char json[160];
		snprintf(json, sizeof(json), "{\"status\":\"%s\",\"shown\":\"%s\"}", status, shown);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/account/guild-folders") == 0) {
		if (strcmp(method, "GET") == 0) {
			char folders[HOLT_SHM_FOLDERS_MAX];
			if (!cfg->shm || holt_shm_guild_folders_get(cfg->shm, p.key, folders, sizeof(folders)) != 1) {
				snprintf(folders, sizeof(folders), "[]");
			}
			char json[HOLT_SHM_FOLDERS_MAX + 64];
			snprintf(json, sizeof(json), "{\"guildFolders\":%s}", folders);
			holt_http_resp_set_json(resp, 200, json);
			return 1;
		}
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (!req->body || req->body_len == 0 || req->body_len >= HOLT_SHM_FOLDERS_MAX) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"Invalid guildFolders payload.\"}");
			return 1;
		}
		char body[HOLT_SHM_FOLDERS_MAX];
		memcpy(body, req->body, req->body_len);
		body[req->body_len] = '\0';
		const char *gf = strstr(body, "\"guildFolders\"");
		const char *arr = gf ? strchr(gf, '[') : NULL;
		const char *arr_end = arr ? strrchr(arr, ']') : NULL;
		if (!arr || !arr_end || arr_end < arr) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"guildFolders must be an array.\"}");
			return 1;
		}
		size_t alen = (size_t)(arr_end - arr + 1);
		char folders[HOLT_SHM_FOLDERS_MAX];
		if (alen >= sizeof(folders)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"guildFolders too large.\"}");
			return 1;
		}
		memcpy(folders, arr, alen);
		folders[alen] = '\0';
		if (cfg->shm) {
			(void)holt_shm_guild_folders_set(cfg->shm, p.key, folders);
		}
		char json[HOLT_SHM_FOLDERS_MAX + 64];
		snprintf(json, sizeof(json), "{\"guildFolders\":%s}", folders);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/auth/resend-verification") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char plat_esc[72];
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		char json[256];
		snprintf(json, sizeof(json),
		         "{\"error\":\"Verify your email on %s.\",\"verifyEmail\":null}", plat_esc);
		holt_http_resp_set_json(resp, 400, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/auth/logout") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		if (cfg->shm) {
			(void)holt_shm_presence_set(cfg->shm, p.key, "offline", holt_now_ms(cfg->holt));
		}
		holt_http_resp_set_json(resp, 200, "{\"ok\":true,\"signedOut\":true}");
		return 1;
	}

	if (strcmp(rest, "/_holt/api/account/profile") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		const char *xh = holt_http_req_header(req, "X-Holt");
		if (!xh || strcmp(xh, "1") != 0) {
			holt_http_resp_set_json(resp, 403, "{\"error\":\"missing X-Holt header\"}");
			return 1;
		}
		char presence[16] = "online";
		int has_pres = (cfg->shm && holt_shm_presence_get(cfg->shm, p.key, presence, sizeof(presence)) == 1);
		char folders[HOLT_SHM_FOLDERS_MAX];
		if (!cfg->shm || holt_shm_guild_folders_get(cfg->shm, p.key, folders, sizeof(folders)) != 1) {
			snprintf(folders, sizeof(folders), "[]");
		}
		char key_esc[340], plat_esc[72], name_esc[180];
		holt_json_escape(p.key, key_esc, sizeof(key_esc));
		holt_json_escape(plat_id, plat_esc, sizeof(plat_esc));
		holt_json_escape(p.name, name_esc, sizeof(name_esc));
		char json[HOLT_SHM_FOLDERS_MAX + 960];
		snprintf(json, sizeof(json),
		         "{\"principal\":{\"key\":\"%s\",\"platform\":\"%s\",\"name\":\"%s\","
		         "\"emailVerified\":%s,\"admin\":%s},"
		         "\"presenceStatus\":%s%s%s,\"guildFolders\":%s}",
		         key_esc, plat_esc, name_esc,
		         p.email_verified ? "true" : "false",
		         p.admin ? "true" : "false",
		         has_pres ? "\"" : "", has_pres ? presence : "null", has_pres ? "\"" : "",
		         folders);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(rest, "/_holt/api/avatars/me") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, "{\"active\":null,\"latest\":null}");
		return 1;
	}

	return 0;
}
