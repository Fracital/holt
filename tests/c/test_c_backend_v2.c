/*
 * tests/c/test_c_backend_v2.c - Unit tests for POSIX shared memory arena
 * (holt_shm_region) and feature-flagged HOLT_C_BACKEND_V2 own-accounts slice.
 */
#include "holt/c_backend_v2.h"
#include "holt/shm_region.h"
#if defined(HOLT_HAVE_HOLYWISP_APP)
#include "holywisp/app.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_failed = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_failed++; \
	} \
} while (0)

static void test_shm_cross_mapping(void) {
	char shm_name[64];
	snprintf(shm_name, sizeof(shm_name), "/holt_test_shm_%d", (int)getpid());

	holt_shm_region *a = holt_shm_open(shm_name, 1);
	holt_shm_region *b = holt_shm_open(shm_name, 0);
	CHECK(a != NULL && b != NULL, "open two independent shm mappings");

	const uint8_t wasm_magic[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
	CHECK(holt_shm_wasm_put(a, "boot.js", wasm_magic, sizeof(wasm_magic)) == 0, "put wasm in A");

	uint8_t read_buf[16];
	size_t read_len = 0;
	CHECK(holt_shm_wasm_get(b, "boot.js", read_buf, sizeof(read_buf), &read_len) == 1, "read wasm from B");
	CHECK(read_len == sizeof(wasm_magic) && memcmp(read_buf, wasm_magic, sizeof(wasm_magic)) == 0,
	      "wasm bytes identical across shared memory mappings");

	CHECK(holt_shm_presence_set(a, "sys:u1", "dnd", 12345u) == 0, "set presence in A");
	char pres[16] = { 0 };
	CHECK(holt_shm_presence_get(b, "sys:u1", pres, sizeof(pres)) == 1 && strcmp(pres, "dnd") == 0,
	      "presence visible in B");

	CHECK(holt_shm_guild_folders_set(a, "sys:u1", "[{\"id\":1}]") == 0, "set folders in A");
	char folders[128] = { 0 };
	CHECK(holt_shm_guild_folders_get(b, "sys:u1", folders, sizeof(folders)) == 1 &&
	      strcmp(folders, "[{\"id\":1}]") == 0, "folders visible in B");

	holt_shm_stats st;
	CHECK(holt_shm_get_stats(b, &st) == 0 && st.is_shared == 1 && st.wasm_used == 1 && st.account_used == 1,
	      "shm stats reflect shared state");

	holt_shm_close(b);
	holt_shm_close(a);
}

static void test_shm_cross_process_wasm(void) {
	char shm_name[64];
	snprintf(shm_name, sizeof(shm_name), "/holt_xproc_wasm_%d", (int)getpid());

	holt_shm_region *parent = holt_shm_open(shm_name, 1);
	CHECK(parent != NULL, "parent open POSIX shm");
	if (!parent) return;

	const uint8_t parent_wasm[12] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60 };
	CHECK(holt_shm_wasm_put(parent, "parent.js", parent_wasm, sizeof(parent_wasm)) == 0,
	      "parent puts WASM payload into shared memory");

	pid_t pid = fork();
	CHECK(pid >= 0, "fork child process");
	if (pid == 0) {
		holt_shm_region *child = holt_shm_open(shm_name, 0);
		if (!child) _exit(10);
		uint8_t buf[32];
		size_t got = 0;
		if (holt_shm_wasm_get(child, "parent.js", buf, sizeof(buf), &got) != 1 ||
		    got != sizeof(parent_wasm) || memcmp(buf, parent_wasm, sizeof(parent_wasm)) != 0) {
			holt_shm_close(child);
			_exit(11);
		}
		const uint8_t child_wasm[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
		if (holt_shm_wasm_put(child, "child.js", child_wasm, sizeof(child_wasm)) != 0) {
			holt_shm_close(child);
			_exit(12);
		}
		holt_shm_close(child);
		_exit(0);
	}

	int status = 0;
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "child process read parent WASM and wrote child WASM across POSIX shm");

	uint8_t child_read[16];
	size_t child_len = 0;
	const uint8_t expect_child[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
	CHECK(holt_shm_wasm_get(parent, "child.js", child_read, sizeof(child_read), &child_len) == 1 &&
	      child_len == sizeof(expect_child) && memcmp(child_read, expect_child, sizeof(expect_child)) == 0,
	      "parent reads child WASM payload back from shared memory");

	holt_shm_close(parent);
}

static void test_shm_cross_process_filter_list(void) {
	char shm_name[64];
	snprintf(shm_name, sizeof(shm_name), "/holt_xproc_flist_%d", (int)getpid());

	holt_shm_region *parent = holt_shm_open(shm_name, 1);
	CHECK(parent != NULL, "parent open POSIX shm for filter_lists");
	if (!parent) return;

	const char *flist = "bet.example\ncasino.example\nproxy.example\n";
	CHECK(holt_shm_filter_list_put(parent, "ut1_gambling",
	                               (const uint8_t *)flist, strlen(flist)) == 0,
	      "parent publishes filter list into holt.filter_lists slot");

	pid_t pid = fork();
	CHECK(pid >= 0, "fork child for filter list read-back");
	if (pid == 0) {
		holt_shm_region *child = holt_shm_open(shm_name, 0);
		if (!child) _exit(20);
		uint8_t buf[128];
		size_t got = 0;
		if (holt_shm_filter_list_get(child, "ut1_gambling", buf, sizeof(buf), &got) != 1 ||
		    got != strlen(flist) || memcmp(buf, flist, got) != 0) {
			holt_shm_close(child);
			_exit(21);
		}
		holt_shm_close(child);
		_exit(0);
	}

	int status = 0;
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "forked child read back holt.filter_lists payload verbatim");
	holt_shm_close(parent);
}

static void test_slice3_filter_and_byod_routes(void) {
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;
	holt_config hcfg;
	holt_config_defaults(&hcfg);
	hcfg.licensing_enabled = 0;
	snprintf(hcfg.session_secret, sizeof(hcfg.session_secret),
	         "0123456789abcdef0123456789abcdef0123456789abcdef");
	holt_ctx *h = holt_new(&hcfg, &app);
	CHECK(h != NULL, "holt_new for slice 3");
	if (!h) return;

	holt_shm_region *shm = holt_shm_open(NULL, 0);
	holt_c_backend_v2_cfg v2 = { .enabled = 1, .holt = h, .shm = shm };
	holt_http_req req;
	holt_http_resp resp;

	/* 1. GET /_holt/api/filter/vendors -> 200 with 97 vendors; POST -> 405 */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/_holt/api/filter/vendors";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "POST /_holt/api/filter/vendors -> 405");
	holt_http_resp_free(&resp);

	req.method = "GET";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"count\":97") != NULL,
	      "GET /_holt/api/filter/vendors -> 200 with 97 vendors");
	holt_http_resp_free(&resp);

	/* 2. GET /_holt/api/filter/check (POST -> 405) and POST /_holt/api/filter/bulkcheck (413 on >64KB) */
	req.method = "POST";
	req.path = "/_holt/api/filter/check";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "POST /_holt/api/filter/check -> 405");
	holt_http_resp_free(&resp);

	req.method = "POST";
	req.path = "/_holt/api/filter/bulkcheck";
	req.body_len = 65u * 1024u;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 413,
	      "POST /_holt/api/filter/bulkcheck >64KB -> 413");
	holt_http_resp_free(&resp);

	/* 3. GET /<platform>/_holt/api/byod/status (403 without X-Holt: 1, 200 with X-Holt: 1) */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/systemya/_holt/api/byod/status";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "GET /systemya/_holt/api/byod/status without X-Holt: 1 -> 403");
	holt_http_resp_free(&resp);

	holt_http_header xh[1] = { { "X-Holt", "1" } };
	req.headers = xh;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"filterVendors\":97") != NULL &&
	      strstr((const char *)resp.body, "\"shmMapped\":true") != NULL,
	      "GET /systemya/_holt/api/byod/status -> 200 with filterVendors:97 and shmMapped:true");
	holt_http_resp_free(&resp);

	holt_shm_close(shm);
	holt_free(h);
}

#if defined(HOLT_HAVE_HOLYWISP_APP)
extern const hw_app_module *hw_app_module_v1(void);
extern int hw_app_health_v1(void *state, char *detail, size_t detail_cap);

static void test_hw_module_feature_flag_states(void) {
	const hw_app_module *mod = hw_app_module_v1();
	CHECK(mod != NULL && mod->init != NULL && mod->on_http != NULL && mod->destroy != NULL,
	      "hw_app_module_v1 descriptor valid");

	hw_app_host_ctx host;
	memset(&host, 0, sizeof(host));
	host.abi_version = HW_APP_ABI_VERSION;
	char err[128] = { 0 };
	char health[128] = { 0 };

	/* 1. Default OFF: HOLT_C_BACKEND_V2 unset -> status route returns 404 (not c_backend_v2 200) */
	unsetenv("HOLT_C_BACKEND_V2");
	void *st_off = mod->init(&host, err, sizeof(err));
	CHECK(st_off != NULL, "hw_module init with flag OFF");
	CHECK(hw_app_health_v1(st_off, health, sizeof(health)) == 0 &&
	      strstr(health, "c_backend_v2=0") != NULL, "health reports c_backend_v2=0");

	hw_app_http_req req;
	hw_app_http_resp resp;
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/_holt/api/c-backend/status";
	memset(&resp, 0, sizeof(resp));
	resp.body = resp.inline_body;
	resp.body_cap = HW_APP_INLINE_BODY - 1u;
	resp.file_fd = -1;
	(void)mod->on_http(st_off, &req, &resp);
	CHECK(resp.status != 200, "flag OFF does not serve c-backend status 200");
	if (resp.body && resp.body != resp.inline_body) free(resp.body);
	mod->destroy(st_off);

	/* 2. Enabled ON: HOLT_C_BACKEND_V2=1 -> status route returns 200 with shm_mapped:true */
	setenv("HOLT_C_BACKEND_V2", "1", 1);
	setenv("HOLT_SHM_NAME", "/anon", 1);
	void *st_on = mod->init(&host, err, sizeof(err));
	CHECK(st_on != NULL, "hw_module init with flag ON");
	CHECK(hw_app_health_v1(st_on, health, sizeof(health)) == 0 &&
	      strstr(health, "c_backend_v2=1 shm=1 shm_mode=") != NULL,
	      "health reports c_backend_v2=1 shm=1 shm_mode=...");

	memset(&resp, 0, sizeof(resp));
	resp.body = resp.inline_body;
	resp.body_cap = HW_APP_INLINE_BODY - 1u;
	resp.file_fd = -1;
	CHECK(mod->on_http(st_on, &req, &resp) == 1 && resp.status == 200 &&
	      resp.body != NULL && strstr((const char *)resp.body, "\"c_backend_v2\":true") != NULL &&
	      strstr((const char *)resp.body, "\"shm_mapped\":true") != NULL,
	      "flag ON serves /_holt/api/c-backend/status 200 through hw_module");
	if (resp.body && resp.body != resp.inline_body) free(resp.body);
	mod->destroy(st_on);
	unsetenv("HOLT_C_BACKEND_V2");
	unsetenv("HOLT_SHM_NAME");
}
#endif /* HOLT_HAVE_HOLYWISP_APP */

static void test_c_backend_v2_routes(void) {
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;

	holt_config hcfg;
	holt_config_defaults(&hcfg);
	hcfg.licensing_enabled = 0;
	snprintf(hcfg.session_secret, sizeof(hcfg.session_secret),
	         "0123456789abcdef0123456789abcdef0123456789abcdef");

	holt_ctx *h = holt_new(&hcfg, &app);
	CHECK(h != NULL, "holt_new");
	if (!h) return;

	holt_shm_region *shm = holt_shm_open(NULL, 0);
	CHECK(shm != NULL, "anon MAP_SHARED shm");

	holt_c_backend_v2_cfg v2 = { .enabled = 0, .holt = h, .shm = shm };
	holt_http_req req;
	holt_http_resp resp;
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/_holt/api/c-backend/status";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 0, "flag OFF passes through");
	holt_http_resp_free(&resp);

	/* Enable feature flag */
	v2.enabled = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1, "status handled when flag ON");
	CHECK(resp.status == 200 && strstr((const char *)resp.body, "\"c_backend_v2\":true") != NULL,
	      "status JSON reports c_backend_v2:true");
	holt_http_resp_free(&resp);

	/* Unauthenticated /auth/me -> 401 */
	req.method = "GET";
	req.path = "/systemya/_holt/api/auth/me";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401, "401 without bearer");
	holt_http_resp_free(&resp);

	/* Issue real session token and exercise presence + guild-folders + auth/me + avatars/me */
	holt_principal p;
	memset(&p, 0, sizeof(p));
	snprintf(p.key, sizeof(p.key), "systemya:42");
	snprintf(p.platform_id, sizeof(p.platform_id), "systemya");
	snprintf(p.name, sizeof(p.name), "vida");
	p.email_verified = 1;
	char tok[2048];
	CHECK(holt_issue_session(h, &p, 900, tok, sizeof(tok)) == 0, "issue session");

	char auth_hdr[2100];
	snprintf(auth_hdr, sizeof(auth_hdr), "Bearer %s", tok);
	holt_http_header hdrs[1] = { { "Authorization", auth_hdr } };
	req.headers = hdrs;
	req.header_count = 1;

	/* POST presence */
	const char *pbody = "{\"status\":\"dnd\"}";
	req.method = "POST";
	req.path = "/systemya/_holt/api/auth/presence";
	req.body = (const uint8_t *)pbody;
	req.body_len = strlen(pbody);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"shown\":\"dnd\"") != NULL, "presence set to dnd");
	holt_http_resp_free(&resp);

	/* GET auth/me reflects presence from shm */
	req.method = "GET";
	req.path = "/systemya/_holt/api/auth/me";
	req.body = NULL;
	req.body_len = 0;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"presenceStatus\":\"dnd\"") != NULL, "auth/me reads shm presence");
	holt_http_resp_free(&resp);

	/* POST + GET guild-folders */
	const char *fbody = "{\"guildFolders\":[{\"id\":7,\"guildIds\":[\"123\"]}]}";
	req.method = "POST";
	req.path = "/systemya/_holt/api/account/guild-folders";
	req.body = (const uint8_t *)fbody;
	req.body_len = strlen(fbody);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200, "guild-folders POST");
	holt_http_resp_free(&resp);

	req.method = "GET";
	req.body = NULL;
	req.body_len = 0;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"guildIds\":[\"123\"]") != NULL, "guild-folders GET round-trip");
	holt_http_resp_free(&resp);

	holt_shm_close(shm);
	holt_free(h);
}

static void test_slice2_forward_auth_and_session(void) {
	/* 1. forwardedCookies allowlist filtering */
	const char *allow[2] = { "sid", "csrf" };
	char out[256];
	size_t n = holt_c_backend_v2_forwarded_cookies("foo=1; sid=abc123; bar=2; csrf=xyz", allow, 2, out, sizeof(out));
	CHECK(n > 0 && strcmp(out, "sid=abc123; csrf=xyz") == 0, "forwardedCookies keeps only allowlisted cookies");

	/* 2. principalFromUserState trust boundary (untrusted partner cannot assert admin) */
	holt_principal p;
	const char *ustate = "{\"id\":\"u99\",\"username\":\"darcy\",\"displayName\":\"vida\",\"emailVerified\":true,\"admin\":true}";
	CHECK(holt_c_backend_v2_principal_from_user_state("partner", "partner", 0, ustate, strlen(ustate), &p) == 1,
	      "untrusted user-state parsed");
	CHECK(strcmp(p.key, "partner:u99") == 0 && strcmp(p.name, "darcy") == 0 && p.admin == 0 && p.email_verified == 1,
	      "untrusted partner cannot claim admin or displayName");
	CHECK(holt_c_backend_v2_principal_from_user_state("abulxt", "abulxt", 1, ustate, strlen(ustate), &p) == 1,
	      "trusted user-state parsed");
	CHECK(strcmp(p.name, "vida") == 0 && p.admin == 1, "trusted platform may assert displayName and admin");

	/* 3. POST /<platform>/_holt/session route */
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;
	holt_config hcfg;
	holt_config_defaults(&hcfg);
	hcfg.licensing_enabled = 0;
	snprintf(hcfg.session_secret, sizeof(hcfg.session_secret),
	         "0123456789abcdef0123456789abcdef0123456789abcdef");
	holt_ctx *h = holt_new(&hcfg, &app);
	CHECK(h != NULL, "holt_new for session test");
	if (!h) return;

	holt_c_backend_v2_cfg v2 = { .enabled = 1, .holt = h, .shm = NULL };
	holt_http_req req;
	holt_http_resp resp;
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/systemya/_holt/session";

	/* Missing X-Holt: 1 -> 403 */
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403, "403 without X-Holt: 1");
	holt_http_resp_free(&resp);

	/* X-Holt: 1 without cookies/auth -> 200 {session:null} */
	holt_http_header h1[1] = { { "X-Holt", "1" } };
	req.headers = h1;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"session\":null") != NULL, "signed out returns session:null");
	holt_http_resp_free(&resp);

	/* X-Holt: 1 + Cookie + user-state -> 200 {session, expiresAt, principal} */
	holt_http_header h2[2] = { { "X-Holt", "1" }, { "Cookie", "sid=ok" } };
	req.headers = h2;
	req.header_count = 2;
	req.body = (const uint8_t *)ustate;
	req.body_len = strlen(ustate);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"session\":\"") != NULL &&
	      strstr((const char *)resp.body, "\"key\":\"systemya:u99\"") != NULL,
	      "POST /<platform>/_holt/session issues verified session");
	holt_http_resp_free(&resp);

	/* 4. GET /<platform>/_holt/me route */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/systemya/_holt/me";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "GET /_holt/me 403 without X-Holt: 1");
	holt_http_resp_free(&resp);

	req.headers = h1;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"principal\":null") != NULL,
	      "GET /_holt/me signed out returns principal:null");
	holt_http_resp_free(&resp);

	/* 5. POST /api/platform/<id>/(identities|forget) routes */
	const char *id_push = "{\"identities\":[{\"key\":\"systemya:1\",\"name\":\"a\"},{\"key\":\"systemya:2\",\"name\":\"b\"},{\"key\":\"other:3\",\"name\":\"c\"}]}";
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/api/platform/systemya/identities";
	req.body = (const uint8_t *)id_push;
	req.body_len = strlen(id_push);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"updated\":2") != NULL,
	      "POST /api/platform/systemya/identities counts only namespace-scoped keys");
	holt_http_resp_free(&resp);

	const char *forget_push = "{\"keys\":[\"systemya:1\",\"other:9\"]}";
	req.path = "/api/platform/systemya/forget";
	req.body = (const uint8_t *)forget_push;
	req.body_len = strlen(forget_push);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"forgotten\":1") != NULL,
	      "POST /api/platform/systemya/forget counts only namespace-scoped keys");
	holt_http_resp_free(&resp);

	holt_free(h);
}

static void test_slice4_guard_byod_and_account_routes(void) {
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;

	holt_config hcfg;
	holt_config_defaults(&hcfg);
	snprintf(hcfg.session_secret, sizeof(hcfg.session_secret), "test-v2-slice4-session-secret");
	snprintf(hcfg.byod_token, sizeof(hcfg.byod_token), "test-v2-byod-secret-token");
	hcfg.licensing_enabled = 0;

	holt_ctx *h = holt_new(&hcfg, &app);
	CHECK(h != NULL, "slice4 holt_new");
	holt_shm_region *shm = holt_shm_open("/anon", 0);
	CHECK(shm != NULL, "slice4 holt_shm_open");

	holt_c_backend_v2_cfg v2 = { .enabled = 1, .holt = h, .shm = shm };
	holt_http_req req;
	holt_http_resp resp;

	/* 1. GET /_holt/api/health */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/_holt/api/health";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"c_backend_v2\":true") != NULL &&
	      strstr((const char *)resp.body, "\"shm_mode\":\"anon\"") != NULL,
	      "GET /_holt/api/health -> 200 with c_backend_v2 and shm_mode");
	holt_http_resp_free(&resp);

	/* 2. Guard route: GET /_holt/api/t/gate?format=json -> 200; oversized body -> 413 */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/_holt/api/t/gate";
	req.query = "format=json";
	req.client_ip = "203.0.113.44";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"decision\":") != NULL,
	      "GET /_holt/api/t/gate?format=json -> 200 with decision");
	holt_http_resp_free(&resp);

	req.method = "POST";
	req.path = "/_holt/api/filter/detect";
	req.body_len = 65u * 1024u;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 413,
	      "POST /_holt/api/filter/detect >64KiB -> 413");
	holt_http_resp_free(&resp);

	/* 3. BYOD resolve route: X-Holt required, invalid host -> 400, valid host -> 200 */
	holt_http_header xh_only[1] = { { "X-Holt", "1" } };
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/systemya/_holt/api/byod/resolve";
	req.query = "host=example.com";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "GET /systemya/_holt/api/byod/resolve without X-Holt -> 403");
	holt_http_resp_free(&resp);

	req.headers = xh_only;
	req.header_count = 1;
	req.query = "host=bad..host";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "GET /systemya/_holt/api/byod/resolve invalid host -> 400");
	holt_http_resp_free(&resp);

	req.query = "host=WWW.Example.COM:443";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"host\":\"example.com\"") != NULL &&
	      strstr((const char *)resp.body, "\"site\":") != NULL,
	      "GET /systemya/_holt/api/byod/resolve normalizes host and returns site");
	holt_http_resp_free(&resp);

	/* 4. BYOD invalidate route: X-BYOD-Token required (403 without), 200 with valid token */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/systemya/_holt/api/byod/invalidate";
	req.headers = xh_only;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "POST /systemya/_holt/api/byod/invalidate without X-BYOD-Token -> 403");
	holt_http_resp_free(&resp);

	holt_http_header inv_hdrs[2] = {
		{ "X-Holt", "1" },
		{ "X-BYOD-Token", "test-v2-byod-secret-token" },
	};
	const char *inv_body = "{\"domain\":\"example.com\"}";
	req.headers = inv_hdrs;
	req.header_count = 2;
	req.body = (const uint8_t *)inv_body;
	req.body_len = strlen(inv_body);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"invalidated\":\"example.com\"") != NULL,
	      "POST /systemya/_holt/api/byod/invalidate with valid token -> 200");
	holt_http_resp_free(&resp);

	/* 5. Account profile + auth logout */
	holt_principal pr;
	memset(&pr, 0, sizeof(pr));
	snprintf(pr.key, sizeof(pr.key), "systemya:u99");
	snprintf(pr.platform_id, sizeof(pr.platform_id), "systemya");
	snprintf(pr.name, sizeof(pr.name), "alice");
	char tok[2048];
	CHECK(holt_issue_session(h, &pr, 900, tok, sizeof(tok)) == 0, "issue slice4 session");
	char auth_val[2100];
	snprintf(auth_val, sizeof(auth_val), "Bearer %s", tok);
	holt_http_header auth_xh[2] = {
		{ "Authorization", auth_val },
		{ "X-Holt", "1" },
	};
	(void)holt_shm_presence_set(shm, "systemya:u99", "dnd", 12345);
	(void)holt_shm_guild_folders_set(shm, "systemya:u99", "[{\"id\":7}]");

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/systemya/_holt/api/account/profile";
	req.headers = auth_xh;
	req.header_count = 2;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"presenceStatus\":\"dnd\"") != NULL &&
	      strstr((const char *)resp.body, "\"guildFolders\":[{\"id\":7}]") != NULL,
	      "GET /systemya/_holt/api/account/profile returns principal, presence, and guildFolders");
	holt_http_resp_free(&resp);

	req.method = "POST";
	req.path = "/systemya/_holt/api/auth/logout";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"signedOut\":true") != NULL,
	      "POST /systemya/_holt/api/auth/logout -> 200 signedOut:true");
	holt_http_resp_free(&resp);

	char pres_after[16] = { 0 };
	CHECK(holt_shm_presence_get(shm, "systemya:u99", pres_after, sizeof(pres_after)) == 1 &&
	      strcmp(pres_after, "offline") == 0,
	      "logout sets presence to offline in shared memory");

	holt_shm_close(shm);
	holt_free(h);
}

int main(void) {
	test_shm_cross_mapping();
	test_shm_cross_process_wasm();
	test_shm_cross_process_filter_list();
	test_c_backend_v2_routes();
	test_slice2_forward_auth_and_session();
	test_slice3_filter_and_byod_routes();
	test_slice4_guard_byod_and_account_routes();
#if defined(HOLT_HAVE_HOLYWISP_APP)
	test_hw_module_feature_flag_states();
#endif
	printf("test_c_backend_v2: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
