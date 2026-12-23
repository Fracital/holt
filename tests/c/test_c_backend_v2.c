/*
 * tests/c/test_c_backend_v2.c - Unit tests for POSIX shared memory arena
 * (holt_shm_region) and feature-flagged HOLT_C_BACKEND_V2 own-accounts slice.
 */
#include "holt/c_backend_v2.h"
#include "holt/shm_region.h"
#include "internal.h"
#if defined(HOLT_HAVE_HOLYWISP_APP)
#include "holywisp/app.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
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

	/* 1. GET /_holt/api/filter/vendors -> 200 with 121 vendors; POST -> 405 */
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
	      strstr((const char *)resp.body, "\"count\":121") != NULL,
	      "GET /_holt/api/filter/vendors -> 200 with 121 vendors");
	holt_http_resp_free(&resp);

	/* 2. GET/POST/OPTIONS /_holt/api/filter/check and POST /_holt/api/filter/bulkcheck (413 on >64KB) */
	req.method = "DELETE";
	req.path = "/_holt/api/filter/check";
	req.body = NULL;
	req.body_len = 0;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "DELETE /_holt/api/filter/check -> 405");
	holt_http_resp_free(&resp);

	req.method = "OPTIONS";
	req.path = "/_holt/api/filter/check";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 204,
	      "OPTIONS /_holt/api/filter/check -> 204");
	holt_http_resp_free(&resp);

	req.method = "POST";
	req.path = "/_holt/api/filter/check";
	req.body = NULL;
	req.body_len = 0;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "POST /_holt/api/filter/check empty body -> 400");
	holt_http_resp_free(&resp);

	req.method = "POST";
	req.path = "/_holt/api/filter/check";
	req.body_len = 65u * 1024u;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 413,
	      "POST /_holt/api/filter/check >64KB -> 413");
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
	      strstr((const char *)resp.body, "\"filterVendors\":121") != NULL &&
	      strstr((const char *)resp.body, "\"shmMapped\":true") != NULL,
	      "GET /systemya/_holt/api/byod/status -> 200 with filterVendors:121 and shmMapped:true");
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
	printf("flag=OFF GET /_holt/api/c-backend/status -> %d %s\n",
	       resp.status, resp.body ? (const char *)resp.body : "");
	if (resp.body && resp.body != resp.inline_body) free(resp.body);

	hw_app_header xh_hdr[1] = { { "X-Holt", "1" } };
	hw_app_http_req off_r;
	memset(&off_r, 0, sizeof(off_r));
	off_r.method = "GET";
	off_r.path = "/systemya/_holt/api/byod/resolve";
	off_r.query = "host=example.com";
	off_r.headers = xh_hdr;
	off_r.header_count = 1;
	memset(&resp, 0, sizeof(resp));
	resp.body = resp.inline_body;
	resp.body_cap = HW_APP_INLINE_BODY - 1u;
	resp.file_fd = -1;
	(void)mod->on_http(st_off, &off_r, &resp);
	printf("flag=OFF GET /systemya/_holt/api/byod/resolve -> %d %s\n",
	       resp.status, resp.body ? (const char *)resp.body : "");
	if (resp.body && resp.body != resp.inline_body) free(resp.body);

	off_r.path = "/systemya/_holt/api/account/profile";
	off_r.query = "";
	memset(&resp, 0, sizeof(resp));
	resp.body = resp.inline_body;
	resp.body_cap = HW_APP_INLINE_BODY - 1u;
	resp.file_fd = -1;
	(void)mod->on_http(st_off, &off_r, &resp);
	printf("flag=OFF GET /systemya/_holt/api/account/profile -> %d %s\n",
	       resp.status, resp.body ? (const char *)resp.body : "");
	if (resp.body && resp.body != resp.inline_body) free(resp.body);
	mod->destroy(st_off);

	/* 2. Enabled ON: HOLT_C_BACKEND_V2=1 -> status route returns 200 with shm_mapped:true */
	setenv("HOLT_C_BACKEND_V2", "1", 1);
	setenv("HOLT_SHM_NAME", "/anon", 1);
	void *st_on = mod->init(&host, err, sizeof(err));
	CHECK(st_on != NULL, "hw_module init with flag ON");
	CHECK(hw_app_health_v1(st_on, health, sizeof(health)) == 0 &&
	      strstr(health, "c_backend_v2=1 shm=1 shm_mode=") != NULL &&
	      strstr(health, "shm_name=") != NULL,
	      "health reports c_backend_v2=1 shm=1 shm_mode=... shm_name=...");

	memset(&resp, 0, sizeof(resp));
	resp.body = resp.inline_body;
	resp.body_cap = HW_APP_INLINE_BODY - 1u;
	resp.file_fd = -1;
	CHECK(mod->on_http(st_on, &req, &resp) == 1 && resp.status == 200 &&
	      resp.body != NULL && strstr((const char *)resp.body, "\"c_backend_v2\":true") != NULL &&
	      strstr((const char *)resp.body, "\"shm_mapped\":true") != NULL,
	      "flag ON serves /_holt/api/c-backend/status 200 through hw_module");
	printf("flag=ON  GET /_holt/api/c-backend/status -> %d %s\n",
	       resp.status, resp.body ? (const char *)resp.body : "");
	if (resp.body && resp.body != resp.inline_body) free(resp.body);

	/* Also verify ON vs OFF for /systemya/_holt/api/byod/resolve and /systemya/_holt/api/account/profile */
	hw_app_host_ctx host_nolic;
	memset(&host_nolic, 0, sizeof(host_nolic));
	host_nolic.abi_version = HW_APP_ABI_VERSION;
	host_nolic.arg = "licensing=0";
	void *st_nolic_on = mod->init(&host_nolic, err, sizeof(err));
	CHECK(st_nolic_on != NULL, "hw_module init with licensing=0 flag ON");

	hw_app_http_req r2;
	memset(&r2, 0, sizeof(r2));
	r2.method = "GET";
	r2.path = "/systemya/_holt/api/byod/resolve";
	r2.query = "host=example.com";
	r2.headers = xh_hdr;
	r2.header_count = 1;
	memset(&resp, 0, sizeof(resp));
	resp.body = resp.inline_body;
	resp.body_cap = HW_APP_INLINE_BODY - 1u;
	resp.file_fd = -1;
	CHECK(mod->on_http(st_nolic_on, &r2, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"host\":\"example.com\"") != NULL,
	      "flag ON serves /systemya/_holt/api/byod/resolve 200 through hw_module");
	printf("flag=ON  GET /systemya/_holt/api/byod/resolve -> %d %s\n",
	       resp.status, resp.body ? (const char *)resp.body : "");
	if (resp.body && resp.body != resp.inline_body) free(resp.body);

	r2.path = "/systemya/_holt/api/account/profile";
	r2.query = "";
	memset(&resp, 0, sizeof(resp));
	resp.body = resp.inline_body;
	resp.body_cap = HW_APP_INLINE_BODY - 1u;
	resp.file_fd = -1;
	CHECK(mod->on_http(st_nolic_on, &r2, &resp) == 1 && resp.status == 401 &&
	      strstr((const char *)resp.body, "Sign in to continue.") != NULL,
	      "flag ON serves /systemya/_holt/api/account/profile 401 without Bearer");
	printf("flag=ON  GET /systemya/_holt/api/account/profile (no auth) -> %d %s\n",
	       resp.status, resp.body ? (const char *)resp.body : "");
	if (resp.body && resp.body != resp.inline_body) free(resp.body);
	mod->destroy(st_nolic_on);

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

static void test_slice5_healthz_api_me_and_captcha_routes(void) {
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;

	holt_config hcfg;
	holt_config_defaults(&hcfg);
	snprintf(hcfg.session_secret, sizeof(hcfg.session_secret), "test-v2-slice5-session-secret");
	hcfg.licensing_enabled = 0;

	holt_ctx *h = holt_new(&hcfg, &app);
	CHECK(h != NULL, "slice5 holt_new");
	holt_c_backend_v2_cfg v2 = { .enabled = 1, .holt = h, .shm = NULL };

	holt_http_req req;
	holt_http_resp resp;

	/* 1. GET /healthz -> 200 text/plain "ok"; POST /healthz -> 405 */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/healthz";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      resp.body_len == 2u && memcmp(resp.body, "ok", 2u) == 0 &&
	      strstr(resp.content_type, "text/plain") != NULL,
	      "GET /healthz -> 200 text/plain ok");
	holt_http_resp_free(&resp);

	req.method = "POST";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "POST /healthz -> 405");
	holt_http_resp_free(&resp);

	/* 2. GET /api/me -> 401 token-expired without Bearer, 200 with valid Bearer */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/api/me";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401 &&
	      strstr((const char *)resp.body, "\"code\":\"token-expired\"") != NULL,
	      "GET /api/me without Bearer -> 401 token-expired");
	holt_http_resp_free(&resp);

	holt_principal pr;
	memset(&pr, 0, sizeof(pr));
	snprintf(pr.key, sizeof(pr.key), "fracital:u7");
	snprintf(pr.platform_id, sizeof(pr.platform_id), "fracital");
	snprintf(pr.name, sizeof(pr.name), "vida");
	pr.email_verified = 1;
	char tok[2048];
	CHECK(holt_issue_session(h, &pr, 900, tok, sizeof(tok)) == 0, "issue slice5 session");
	char auth_val[2100];
	snprintf(auth_val, sizeof(auth_val), "Bearer %s", tok);
	holt_http_header ah[1] = { { "Authorization", auth_val } };
	req.headers = ah;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"key\":\"fracital:u7\"") != NULL &&
	      strstr((const char *)resp.body, "\"emailVerified\":true") != NULL,
	      "GET /api/me with valid Bearer -> 200 principal");
	holt_http_resp_free(&resp);

	/* 3. GET /<platform>/_holt/api/captcha/config & POST /<platform>/_holt/api/captcha/verify */
	holt_http_header xh[1] = { { "X-Holt", "1" } };
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/captcha/config";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "GET captcha/config without X-Holt -> 403");
	holt_http_resp_free(&resp);

	req.headers = xh;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"provider\":\"holt-guard\"") != NULL,
	      "GET captcha/config with X-Holt -> 200");
	holt_http_resp_free(&resp);

	req.method = "POST";
	req.path = "/fracital/_holt/api/captcha/verify";
	const char *empty_body = "{}";
	req.body = (const uint8_t *)empty_body;
	req.body_len = strlen(empty_body);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "POST captcha/verify missing token -> 400");
	holt_http_resp_free(&resp);

	const char *bad_tok = "{\"token\":\"invalid.token\"}";
	req.body = (const uint8_t *)bad_tok;
	req.body_len = strlen(bad_tok);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"ok\":false") != NULL,
	      "POST captcha/verify invalid token -> 200 ok:false");
	holt_http_resp_free(&resp);

	holt_free(h);
}

static void test_slice6_cors_session_and_avatars_routes(void) {
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;

	holt_config hcfg;
	holt_config_defaults(&hcfg);
	snprintf(hcfg.session_secret, sizeof(hcfg.session_secret), "test-v2-slice6-session-secret");
	hcfg.licensing_enabled = 0;

	holt_ctx *h = holt_new(&hcfg, &app);
	CHECK(h != NULL, "slice6 holt_new");
	holt_c_backend_v2_cfg v2 = { .enabled = 1, .holt = h, .shm = NULL };

	holt_http_req req;
	holt_http_resp resp;

	/* 1. OPTIONS /api/session CORS preflight: https -> 204, http://evil -> 403 */
	holt_http_header ok_orig[1] = { { "Origin", "https://fracit.al" } };
	memset(&req, 0, sizeof(req));
	req.method = "OPTIONS";
	req.path = "/api/session";
	req.headers = ok_orig;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 204,
	      "OPTIONS /api/session https origin -> 204");
	holt_http_resp_free(&resp);

	holt_http_header bad_orig[1] = { { "Origin", "http://evil.example" } };
	req.headers = bad_orig;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "OPTIONS /api/session non-https origin -> 403");
	holt_http_resp_free(&resp);

	/* 2. POST /api/session: bad request, missing token, valid token exchange */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/api/session";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "GET /api/session -> 405");
	holt_http_resp_free(&resp);

	req.method = "POST";
	const char *no_tok = "{\"platform\":\"fracital\"}";
	req.body = (const uint8_t *)no_tok;
	req.body_len = strlen(no_tok);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "POST /api/session missing token -> 400");
	holt_http_resp_free(&resp);

	holt_principal pr;
	memset(&pr, 0, sizeof(pr));
	snprintf(pr.key, sizeof(pr.key), "fracital:u42");
	snprintf(pr.platform_id, sizeof(pr.platform_id), "fracital");
	snprintf(pr.name, sizeof(pr.name), "vida");
	char tok[2048];
	CHECK(holt_issue_session(h, &pr, 900, tok, sizeof(tok)) == 0, "issue slice6 token");
	char sess_body[2300];
	snprintf(sess_body, sizeof(sess_body), "{\"platform\":\"fracital\",\"token\":\"%s\"}", tok);
	req.body = (const uint8_t *)sess_body;
	req.body_len = strlen(sess_body);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"session\":\"") != NULL &&
	      strstr((const char *)resp.body, "\"key\":\"fracital:u42\"") != NULL,
	      "POST /api/session valid token -> 200 session");
	holt_http_resp_free(&resp);

	/* 3. GET/HEAD /avatars/<64hex>.webp -> 404; POST -> 405 */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/avatars/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.webp";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404,
	      "GET /avatars/<64hex>.webp -> 404");
	holt_http_resp_free(&resp);

	req.method = "POST";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "POST /avatars/<64hex>.webp -> 405");
	holt_http_resp_free(&resp);

	holt_free(h);
}

static const char *resp_header_val(const holt_http_resp *resp, const char *name) {
	size_t nlen = strlen(name);
	for (size_t i = 0; i < resp->extra_header_count; i++) {
		const char *line = resp->extra_headers[i];
		if (strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
			const char *v = line + nlen + 1;
			while (*v == ' ' || *v == '\t') v++;
			return v;
		}
	}
	return NULL;
}

static void test_slice7_embed_loader_and_proxy_routes(void) {
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;

	holt_config hcfg;
	holt_config_defaults(&hcfg);
	snprintf(hcfg.session_secret, sizeof(hcfg.session_secret), "test-v2-slice7-session-secret-012345");
	snprintf(hcfg.license_secret, sizeof(hcfg.license_secret), "test-v2-slice7-license-secret-012345");
	hcfg.licensing_enabled = 1;
	hcfg.platform_count = 1;
	snprintf(hcfg.platforms[0].id, sizeof(hcfg.platforms[0].id), "fracital");
	snprintf(hcfg.platforms[0].name, sizeof(hcfg.platforms[0].name), "Fracital");
	snprintf(hcfg.platforms[0].identity_namespace, sizeof(hcfg.platforms[0].identity_namespace), "fracital");
	hcfg.platforms[0].trusted = 1;
	hcfg.platforms[0].chat_enabled = 1;
	snprintf(hcfg.platforms[0].default_guild, sizeof(hcfg.platforms[0].default_guild), "123456789012345678");

	holt_ctx *h = holt_new(&hcfg, &app);
	CHECK(h != NULL, "slice7 holt_new");
	holt_shm_region *shm = holt_shm_open("/anon", 0);
	CHECK(shm != NULL, "slice7 holt_shm_open");

	char lic_tok[1024];
	const char *lic_payload =
		"{\"typ\":\"holt-license\",\"lid\":\"lic_slice7_1\",\"platform\":\"fracital\","
		"\"iat\":1700000000,\"exp\":4102444800}";
	CHECK(holt_jwt_sign_hs256(lic_payload, hcfg.license_secret, lic_tok, sizeof(lic_tok)) == 0,
	      "issue slice7 license");

	const char *loader_src = "window.HoltEmbed = true;\n";
	const char *embed_doc = "<!doctype html><html><head><script>console.log(1)</script></head><body></body></html>";
	holt_c_backend_v2_cfg v2 = {
		.enabled = 1,
		.holt = h,
		.shm = shm,
		.loader_js = loader_src,
		.loader_js_len = strlen(loader_src),
		.embed_html = embed_doc,
		.embed_html_len = strlen(embed_doc),
		.public_origin = "https://holt.example",
	};

	holt_http_req req;
	holt_http_resp resp;

	/* 1. GET /holt-embed.js -> 200 text/javascript + ACAO *; POST -> 405 */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/holt-embed.js";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "POST /holt-embed.js -> 405");
	holt_http_resp_free(&resp);

	req.method = "GET";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr(resp.content_type, "text/javascript") != NULL &&
	      resp_header_val(&resp, "Access-Control-Allow-Origin") != NULL &&
	      strcmp(resp_header_val(&resp, "Access-Control-Allow-Origin"), "*") == 0 &&
	      resp.body_len == strlen(loader_src),
	      "GET /holt-embed.js -> 200 with ACAO * and loader body");
	holt_http_resp_free(&resp);

	/* 2. GET /embed: unknown platform -> 404; unlicensed -> 403; licensed -> 200 with CSP + platform block */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/embed";
	req.query = "platform=nonexistent";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404,
	      "GET /embed?platform=nonexistent -> 404");
	holt_http_resp_free(&resp);

	req.query = "platform=fracital";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "GET /embed without license -> 403");
	holt_http_resp_free(&resp);

	char embed_q[1200];
	snprintf(embed_q, sizeof(embed_q), "platform=fracital&license=%s", lic_tok);
	req.query = embed_q;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      resp_header_val(&resp, "Content-Security-Policy") != NULL &&
	      strstr(resp_header_val(&resp, "Content-Security-Policy"), "'sha256-") != NULL &&
	      strstr((const char *)resp.body, "id=\"holt-platform\"") != NULL &&
	      strstr((const char *)resp.body, "\"mode\":\"iframe\"") != NULL,
	      "GET /embed licensed -> 200 with CSP sha256 hash and iframe platform block");
	holt_http_resp_free(&resp);

	/* 3. GET /<platform> (no trailing slash): unlicensed -> 403; licensed -> 308 with Location */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital";
	req.query = "tab=chat";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "GET /fracital unlicensed -> 403");
	holt_http_resp_free(&resp);

	holt_http_header lic_hdr[1] = { { "X-Holt-License", lic_tok } };
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 308 &&
	      resp_header_val(&resp, "Location") != NULL &&
	      strcmp(resp_header_val(&resp, "Location"), "https://holt.example/fracital/?tab=chat") == 0,
	      "GET /fracital licensed -> 308 Location https://holt.example/fracital/?tab=chat");
	holt_http_resp_free(&resp);

	/* 4. GET/HEAD /<platform>/ (proxy embed page): 403 unlicensed, 405 POST, 200 with COEP + homeGuild */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "GET /fracital/ unlicensed -> 403");
	holt_http_resp_free(&resp);

	req.headers = lic_hdr;
	req.header_count = 1;
	req.method = "POST";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "POST /fracital/ -> 405");
	holt_http_resp_free(&resp);

	req.method = "GET";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      resp_header_val(&resp, "Cross-Origin-Embedder-Policy") != NULL &&
	      strcmp(resp_header_val(&resp, "Cross-Origin-Embedder-Policy"), "credentialless") == 0 &&
	      strstr((const char *)resp.body, "\"mode\":\"proxy\"") != NULL &&
	      strstr((const char *)resp.body, "\"homeGuild\":\"123456789012345678\"") != NULL,
	      "GET /fracital/ licensed -> 200 with COEP credentialless and proxy homeGuild");
	holt_http_resp_free(&resp);

	req.method = "HEAD";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      resp.body_len == 0,
	      "HEAD /fracital/ licensed -> 200 empty body");
	holt_http_resp_free(&resp);

	/* 5. Status & health JSON include distinct shm_name alongside shm_mode */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/_holt/api/c-backend/status";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"shm_mode\":\"anon\"") != NULL &&
	      strstr((const char *)resp.body, "\"shm_name\":\"/anon\"") != NULL,
	      "GET /_holt/api/c-backend/status reports shm_mode and shm_name");
	holt_http_resp_free(&resp);

	/* 6. POST /<platform>/_holt/session honors trusted platform flag */
	holt_http_header sess_hdrs[3] = {
		{ "X-Holt-License", lic_tok },
		{ "X-Holt", "1" },
		{ "Cookie", "sid=abc" },
	};
	const char *admin_state = "{\"id\":\"u1\",\"displayName\":\"Vida\",\"admin\":true}";
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/fracital/_holt/session";
	req.headers = sess_hdrs;
	req.header_count = 3;
	req.body = (const uint8_t *)admin_state;
	req.body_len = strlen(admin_state);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"admin\":true") != NULL,
	      "POST /fracital/_holt/session preserves admin:true for trusted platform");
	holt_http_resp_free(&resp);

	holt_shm_close(shm);
	holt_free(h);
}

static void test_slice8_internal_account_and_onboarding_routes(void) {
	hw_app_ctx app;
	memset(&app, 0, sizeof(app));
	app.abi_version = HOLT_ABI_VERSION;

	holt_config hcfg;
	holt_config_defaults(&hcfg);
	snprintf(hcfg.session_secret, sizeof(hcfg.session_secret), "test-v2-slice8-session-secret-012345");
	snprintf(hcfg.license_secret, sizeof(hcfg.license_secret), "test-v2-slice8-license-secret-012345");
	hcfg.licensing_enabled = 1;
	hcfg.platform_count = 1;
	snprintf(hcfg.platforms[0].id, sizeof(hcfg.platforms[0].id), "fracital");
	snprintf(hcfg.platforms[0].name, sizeof(hcfg.platforms[0].name), "Fracital");
	snprintf(hcfg.platforms[0].identity_namespace, sizeof(hcfg.platforms[0].identity_namespace), "fracital");
	hcfg.platforms[0].trusted = 1;
	hcfg.platforms[0].chat_enabled = 1;

	holt_ctx *h = holt_new(&hcfg, &app);
	CHECK(h != NULL, "slice8 holt_new");
	holt_shm_region *shm = holt_shm_open("/anon", 0);
	CHECK(shm != NULL, "slice8 holt_shm_open");

	char lic_tok[1024];
	const char *lic_payload =
		"{\"typ\":\"holt-license\",\"lid\":\"lic_slice8_1\",\"platform\":\"fracital\","
		"\"iat\":1700000000,\"exp\":4102444800}";
	CHECK(holt_jwt_sign_hs256(lic_payload, hcfg.license_secret, lic_tok, sizeof(lic_tok)) == 0,
	      "issue slice8 license");

	holt_principal pr;
	memset(&pr, 0, sizeof(pr));
	snprintf(pr.key, sizeof(pr.key), "fracital:u88");
	snprintf(pr.platform_id, sizeof(pr.platform_id), "fracital");
	snprintf(pr.name, sizeof(pr.name), "vida");
	char sess_tok[2048];
	CHECK(holt_issue_session(h, &pr, 900, sess_tok, sizeof(sess_tok)) == 0, "issue slice8 session");
	char signed_pr[2048];
	CHECK(holt_sign_principal(h, &pr, signed_pr, sizeof(signed_pr)) == 0, "sign slice8 principal");

	holt_c_backend_v2_cfg v2 = { .enabled = 1, .holt = h, .shm = shm };
	holt_http_req req;
	holt_http_resp resp;

	/* 1. Internal /api/holt-account/presence & guild-folders (X-Holt-Principal auth) */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/api/holt-account/presence";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401,
	      "POST /api/holt-account/presence without X-Holt-Principal -> 401");
	holt_http_resp_free(&resp);

	holt_http_header pr_hdr[1] = { { "X-Holt-Principal", signed_pr } };
	const char *pbody = "{\"status\":\"invisible\"}";
	req.headers = pr_hdr;
	req.header_count = 1;
	req.body = (const uint8_t *)pbody;
	req.body_len = strlen(pbody);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"status\":\"invisible\"") != NULL &&
	      strstr((const char *)resp.body, "\"shown\":\"offline\"") != NULL,
	      "POST /api/holt-account/presence invisible -> 200 shown:offline");
	holt_http_resp_free(&resp);

	const char *gf_body = "{\"guildFolders\":[{\"id\":9,\"guildIds\":[\"123456789012345678\"]}]}";
	req.path = "/api/holt-account/guild-folders";
	req.body = (const uint8_t *)gf_body;
	req.body_len = strlen(gf_body);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"id\":9") != NULL,
	      "POST /api/holt-account/guild-folders -> 200");
	holt_http_resp_free(&resp);

	req.method = "GET";
	req.body = NULL;
	req.body_len = 0;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"id\":9") != NULL,
	      "GET /api/holt-account/guild-folders reads back shm payload");
	holt_http_resp_free(&resp);

	/* 2. Discord onboarding routes: license first, guild snowflake, guest GET, auth POST */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/onboarding";
	req.query = "guild=123456789012345678";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 403,
	      "GET onboarding unlicensed -> 403");
	holt_http_resp_free(&resp);

	holt_http_header lic_hdr[1] = { { "X-Holt-License", lic_tok } };
	req.headers = lic_hdr;
	req.header_count = 1;
	req.query = "guild=not-a-snowflake";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "\"code\":10004") != NULL,
	      "GET onboarding invalid guild -> 404 Unknown Guild 10004");
	holt_http_resp_free(&resp);

	req.query = "guild=123456789012345678";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"showAllChannels\":true") != NULL,
	      "GET onboarding guest with valid guild -> 200");
	holt_http_resp_free(&resp);

	/* POST channel-optin/show-all without Bearer -> 401; with Bearer -> 200 */
	const char *sa_body = "{\"guild\":\"123456789012345678\",\"showAllChannels\":false}";
	req.method = "POST";
	req.path = "/fracital/_holt/api/discord/bridge/channel-optin/show-all";
	req.query = "";
	req.body = (const uint8_t *)sa_body;
	req.body_len = strlen(sa_body);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401,
	      "POST channel-optin/show-all without Bearer -> 401");
	holt_http_resp_free(&resp);

	char auth_val[2100];
	snprintf(auth_val, sizeof(auth_val), "Bearer %s", sess_tok);
	holt_http_header lic_auth[2] = {
		{ "X-Holt-License", lic_tok },
		{ "Authorization", auth_val },
	};
	req.headers = lic_auth;
	req.header_count = 2;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"showAllChannels\":false") != NULL,
	      "POST channel-optin/show-all with Bearer -> 200 showAllChannels:false");
	holt_http_resp_free(&resp);

	/* POST channel-optin: invalid channel -> 404 10003; valid channel -> 200 */
	const char *bad_ch = "{\"guild\":\"123456789012345678\",\"channelId\":\"bad\",\"optedIn\":true}";
	req.path = "/fracital/_holt/api/discord/bridge/channel-optin";
	req.body = (const uint8_t *)bad_ch;
	req.body_len = strlen(bad_ch);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "\"code\":10003") != NULL,
	      "POST channel-optin invalid channel -> 404 10003");
	holt_http_resp_free(&resp);

	const char *ok_ch = "{\"guild\":\"123456789012345678\",\"channelId\":\"222222222222222222\",\"optedIn\":true}";
	req.body = (const uint8_t *)ok_ch;
	req.body_len = strlen(ok_ch);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"optedInChannelIds\":[\"222222222222222222\"]") != NULL,
	      "POST channel-optin valid channel -> 200 optedInChannelIds");
	holt_http_resp_free(&resp);

	/* POST onboarding/responses -> 400 no onboarding questions */
	const char *resp_body = "{\"guild\":\"123456789012345678\",\"optionIds\":[]}";
	req.path = "/fracital/_holt/api/discord/bridge/onboarding/responses";
	req.body = (const uint8_t *)resp_body;
	req.body_len = strlen(resp_body);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400 &&
	      strstr((const char *)resp.body, "no onboarding questions") != NULL,
	      "POST onboarding/responses -> 400 no onboarding questions");
	holt_http_resp_free(&resp);

	/* 3. Slice 9: GET /<platform>/_holt/api/discord/bridge/presence & POST .../typing */
	(void)holt_shm_presence_set(shm, "fracital:u88", "invisible", 500u);
	(void)holt_shm_presence_set(shm, "fracital:u99", "dnd", 500u);
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/presence";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "GET bridge/presence missing channel -> 400");
	holt_http_resp_free(&resp);

	req.query = "channel=123456789012345678&keys=fracital:u88,fracital:u99,fracital:missing";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"fracital:u88\":\"offline\"") != NULL &&
	      strstr((const char *)resp.body, "\"fracital:u99\":\"dnd\"") != NULL &&
	      strstr((const char *)resp.body, "\"fracital:missing\":\"offline\"") != NULL,
	      "GET bridge/presence maps invisible->offline, dnd->dnd, missing->offline");
	holt_http_resp_free(&resp);

	/* POST bridge/typing: 401 without Bearer, 404 invalid channelId, 200 valid snowflake */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/fracital/_holt/api/discord/bridge/typing";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401 &&
	      strstr((const char *)resp.body, "Sign in to chat.") != NULL,
	      "POST bridge/typing without Bearer -> 401");
	holt_http_resp_free(&resp);

	req.headers = lic_auth;
	req.header_count = 2;
	const char *bad_typ = "{\"channelId\":\"bad\"}";
	req.body = (const uint8_t *)bad_typ;
	req.body_len = strlen(bad_typ);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404,
	      "POST bridge/typing invalid channelId -> 404");
	holt_http_resp_free(&resp);

	const char *ok_typ = "{\"channelId\":\"123456789012345678\"}";
	req.body = (const uint8_t *)ok_typ;
	req.body_len = strlen(ok_typ);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"ok\":true") != NULL,
	      "POST bridge/typing valid channelId -> 200 ok:true");
	holt_http_resp_free(&resp);

	/* Slice 10: GET bridge/self-profile: 405 POST, 401 without Bearer, 200 with session */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/fracital/_holt/api/discord/bridge/self-profile";
	req.headers = lic_auth;
	req.header_count = 2;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "POST bridge/self-profile -> 405");
	holt_http_resp_free(&resp);

	req.method = "GET";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401 &&
	      strstr((const char *)resp.body, "Sign in to chat.") != NULL,
	      "GET bridge/self-profile without Bearer -> 401");
	holt_http_resp_free(&resp);

	req.headers = lic_auth;
	req.header_count = 2;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"userId\":\"fracital:") != NULL &&
	      strstr((const char *)resp.body, "\"roles\":") != NULL &&
	      strstr((const char *)resp.body, "\"chatDisplayName\":null") != NULL,
	      "GET bridge/self-profile with Bearer -> 200 with userId, roles, chatDisplayName");
	holt_http_resp_free(&resp);

	/* Slice 11: GET bridge/channels, GET bridge/history, POST bridge/send */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/channels";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown guild.") != NULL,
	      "GET bridge/channels without guild -> 404 Unknown guild");
	holt_http_resp_free(&resp);

	req.query = "guild=123456789012345678";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"channels\":[]") != NULL,
	      "GET bridge/channels with valid guild -> 200");
	holt_http_resp_free(&resp);

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/history";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400 &&
	      strstr((const char *)resp.body, "Missing channel.") != NULL,
	      "GET bridge/history without channel -> 400");
	holt_http_resp_free(&resp);

	req.query = "channel=123456789012345678&limit=25";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"messages\":[]") != NULL &&
	      strstr((const char *)resp.body, "\"hasMore\":false") != NULL,
	      "GET bridge/history valid channel -> 200");
	holt_http_resp_free(&resp);

	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/fracital/_holt/api/discord/bridge/send";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401 &&
	      strstr((const char *)resp.body, "Sign in to chat.") != NULL,
	      "POST bridge/send without Bearer -> 401");
	holt_http_resp_free(&resp);

	req.headers = lic_auth;
	req.header_count = 2;
	const char *empty_msg = "{\"channelId\":\"123456789012345678\",\"content\":\"   \"}";
	req.body = (const uint8_t *)empty_msg;
	req.body_len = strlen(empty_msg);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400 &&
	      strstr((const char *)resp.body, "Message is empty.") != NULL,
	      "POST bridge/send whitespace content -> 400");
	holt_http_resp_free(&resp);

	const char *ok_msg = "{\"channelId\":\"123456789012345678\",\"content\":\"hello holt\"}";
	req.body = (const uint8_t *)ok_msg;
	req.body_len = strlen(ok_msg);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"ok\":true") != NULL &&
	      strstr((const char *)resp.body, "\"content\":\"hello holt\"") != NULL,
	      "POST bridge/send valid payload -> 200");
	holt_http_resp_free(&resp);

	/* Slice 12: GET bridge/guilds, GET bridge/perms, GET bridge/members */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/fracital/_holt/api/discord/bridge/guilds";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 405,
	      "POST bridge/guilds -> 405");
	holt_http_resp_free(&resp);

	req.method = "GET";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"guilds\":[]") != NULL,
	      "GET bridge/guilds -> 200");
	holt_http_resp_free(&resp);

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/perms";
	req.query = "guild=bad";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown guild.") != NULL,
	      "GET bridge/perms invalid guild -> 404");
	holt_http_resp_free(&resp);

	req.query = "guild=123456789012345678";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"canSend\":false") != NULL,
	      "GET bridge/perms valid guild -> 200");
	holt_http_resp_free(&resp);

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/members";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400 &&
	      strstr((const char *)resp.body, "Missing channel.") != NULL,
	      "GET bridge/members missing channel -> 400");
	holt_http_resp_free(&resp);

	req.query = "channel=123456789012345678&q=test&limit=8";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"members\":[]") != NULL &&
	      strstr((const char *)resp.body, "\"roles\":[]") != NULL &&
	      strstr((const char *)resp.body, "\"channels\":[]") != NULL,
	      "GET bridge/members valid channel -> 200");
	holt_http_resp_free(&resp);

	/* Slice 13: GET bridge/expressions, GET bridge/authors, GET bridge/pins */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/expressions";
	req.query = "channel=123456789012345678";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"provider\":\"klipy\"") != NULL &&
	      strstr((const char *)resp.body, "\"klipyKey\":null") != NULL,
	      "GET bridge/expressions -> 200 klipy");
	holt_http_resp_free(&resp);

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/authors";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400 &&
	      strstr((const char *)resp.body, "Missing channel.") != NULL,
	      "GET bridge/authors missing channel -> 400");
	holt_http_resp_free(&resp);

	req.query = "channel=123456789012345678&ids=111111111111111111";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"authors\":{}") != NULL,
	      "GET bridge/authors valid channel -> 200");
	holt_http_resp_free(&resp);

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/pins";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "GET bridge/pins missing channel -> 400");
	holt_http_resp_free(&resp);

	req.query = "channel=123456789012345678";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"pins\":[]") != NULL,
	      "GET bridge/pins valid channel -> 200");
	holt_http_resp_free(&resp);

	/* Slice 14: POST bridge/react, POST bridge/edit, POST bridge/delete */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/fracital/_holt/api/discord/bridge/react";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401,
	      "POST bridge/react without Bearer -> 401");
	holt_http_resp_free(&resp);

	req.headers = lic_auth;
	req.header_count = 2;
	const char *bad_react = "{\"messageId\":1}";
	req.body = (const uint8_t *)bad_react;
	req.body_len = strlen(bad_react);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "POST bridge/react missing emoji -> 400");
	holt_http_resp_free(&resp);

	const char *ok_react = "{\"messageId\":42,\"emoji\":\"thumbsup\"}";
	req.body = (const uint8_t *)ok_react;
	req.body_len = strlen(ok_react);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "10008") != NULL,
	      "POST bridge/react unknown message -> 404 code 10008");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/edit";
	const char *bad_edit = "{\"content\":\"hi\"}";
	req.body = (const uint8_t *)bad_edit;
	req.body_len = strlen(bad_edit);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "POST bridge/edit missing messageId -> 400");
	holt_http_resp_free(&resp);

	const char *ok_edit = "{\"messageId\":42,\"content\":\"updated\"}";
	req.body = (const uint8_t *)ok_edit;
	req.body_len = strlen(ok_edit);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "10008") != NULL,
	      "POST bridge/edit unknown message -> 404 code 10008");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/delete";
	const char *ok_del = "{\"messageId\":42}";
	req.body = (const uint8_t *)ok_del;
	req.body_len = strlen(ok_del);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown Message") != NULL,
	      "POST bridge/delete unknown message -> 404 Unknown Message");
	holt_http_resp_free(&resp);

	/* Slice 15: GET bridge/profile, GET bridge/search, GET bridge/reactors */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/profile";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "GET bridge/profile missing params -> 400");
	holt_http_resp_free(&resp);

	req.query = "channel=123456789012345678&user=111111111111111111";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown user.") != NULL,
	      "GET bridge/profile unknown user -> 404");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/search";
	req.query = "guild=bad";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown guild.") != NULL,
	      "GET bridge/search invalid guild -> 404");
	holt_http_resp_free(&resp);

	req.query = "content=hello&guild=123456789012345678";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strstr((const char *)resp.body, "\"messages\":[]") != NULL,
	      "GET bridge/search valid query -> 200");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/reactors";
	req.query = "message=0&emoji=fire";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "GET bridge/reactors invalid message -> 400");
	holt_http_resp_free(&resp);

	req.query = "message=42&emoji=fire";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "10008") != NULL,
	      "GET bridge/reactors unknown message -> 404 code 10008");
	holt_http_resp_free(&resp);

	/* Slice 16: GET bridge/guild-tag, GET bridge/webhook-profile, GET bridge/target */
	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/guild-tag";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "GET bridge/guild-tag missing params -> 400");
	holt_http_resp_free(&resp);

	req.query = "channel=123456789012345678&guild=123456789012345678";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 502 &&
	      strstr((const char *)resp.body, "Unable to load server profile") != NULL,
	      "GET bridge/guild-tag valid params -> 502 without bot token");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/webhook-profile";
	req.query = "channel=123456789012345678&key=self";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401,
	      "GET bridge/webhook-profile key=self without Bearer -> 401");
	holt_http_resp_free(&resp);

	req.query = "channel=123456789012345678&key=fracital:user1";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown user.") != NULL,
	      "GET bridge/webhook-profile valid key -> 404");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/target";
	req.query = "channel=123456789012345678&target=fracital:user1";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401,
	      "GET bridge/target without Bearer -> 401");
	holt_http_resp_free(&resp);

	req.headers = lic_auth;
	req.header_count = 2;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown webhook.") != NULL,
	      "GET bridge/target with Bearer -> 404 Unknown webhook");
	holt_http_resp_free(&resp);

	/* Slice 17: POST bridge/forward, POST bridge/suppress-embeds, POST bridge/moderate */
	memset(&req, 0, sizeof(req));
	req.method = "POST";
	req.path = "/fracital/_holt/api/discord/bridge/forward";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 401,
	      "POST bridge/forward without Bearer -> 401");
	holt_http_resp_free(&resp);

	req.headers = lic_auth;
	req.header_count = 2;
	const char *bad_fwd = "{\"messageId\":0,\"channelId\":\"\"}";
	req.body = (const uint8_t *)bad_fwd;
	req.body_len = strlen(bad_fwd);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "POST bridge/forward missing params -> 400");
	holt_http_resp_free(&resp);

	const char *ok_fwd = "{\"messageId\":42,\"channelId\":\"123456789012345678\"}";
	req.body = (const uint8_t *)ok_fwd;
	req.body_len = strlen(ok_fwd);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "10008") != NULL,
	      "POST bridge/forward unknown message -> 404 code 10008");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/suppress-embeds";
	const char *bad_sup = "{\"messageId\":0}";
	req.body = (const uint8_t *)bad_sup;
	req.body_len = strlen(bad_sup);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400,
	      "POST bridge/suppress-embeds missing messageId -> 400");
	holt_http_resp_free(&resp);

	const char *ok_sup = "{\"messageId\":42}";
	req.body = (const uint8_t *)ok_sup;
	req.body_len = strlen(ok_sup);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown Message") != NULL,
	      "POST bridge/suppress-embeds unknown message -> 404");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/moderate";
	const char *ok_mod = "{\"action\":\"lockdown\",\"channelId\":\"123456789012345678\"}";
	req.body = (const uint8_t *)ok_mod;
	req.body_len = strlen(ok_mod);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown channel.") != NULL,
	      "POST bridge/moderate unknown channel -> 404");
	holt_http_resp_free(&resp);

	/* Slice 18: pin, role-members, posts, post, post-moderate, and static distFile */
	req.path = "/fracital/_holt/api/discord/bridge/pin";
	const char *ok_pin = "{\"messageId\":42,\"pinned\":true}";
	req.body = (const uint8_t *)ok_pin;
	req.body_len = strlen(ok_pin);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown Message") != NULL,
	      "POST bridge/pin unknown message -> 404 Unknown Message");
	holt_http_resp_free(&resp);

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/_holt/api/discord/bridge/role-members";
	req.query = "channel=123456789012345678&role=99999";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown Role") != NULL &&
	      strstr((const char *)resp.body, "10011") != NULL,
	      "GET bridge/role-members unknown role -> 404 code 10011");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/posts";
	req.query = "channel=123456789012345678";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400 &&
	      strstr((const char *)resp.body, "Not a forum channel.") != NULL,
	      "GET bridge/posts non-forum channel -> 400");
	holt_http_resp_free(&resp);

	req.method = "POST";
	req.path = "/fracital/_holt/api/discord/bridge/post";
	req.query = NULL;
	req.headers = lic_auth;
	req.header_count = 2;
	const char *bad_post = "{\"channelId\":\"123456789012345678\",\"name\":\"\"}";
	req.body = (const uint8_t *)bad_post;
	req.body_len = strlen(bad_post);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400 &&
	      strstr((const char *)resp.body, "A post title must be 1-100 characters.") != NULL,
	      "POST bridge/post empty title -> 400 code 50035");
	holt_http_resp_free(&resp);

	const char *ok_post = "{\"channelId\":\"123456789012345678\",\"name\":\"Hello\",\"content\":\"Body\"}";
	req.body = (const uint8_t *)ok_post;
	req.body_len = strlen(ok_post);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown channel.") != NULL,
	      "POST bridge/post unknown channel -> 404");
	holt_http_resp_free(&resp);

	req.path = "/fracital/_holt/api/discord/bridge/post-moderate";
	const char *bad_pm = "{\"action\":\"nope\",\"postId\":\"123456789012345678\"}";
	req.body = (const uint8_t *)bad_pm;
	req.body_len = strlen(bad_pm);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 400 &&
	      strstr((const char *)resp.body, "Unknown post action.") != NULL,
	      "POST bridge/post-moderate invalid action -> 400");
	holt_http_resp_free(&resp);

	const char *ok_pm = "{\"action\":\"lock\",\"postId\":\"123456789012345678\"}";
	req.body = (const uint8_t *)ok_pm;
	req.body_len = strlen(ok_pm);
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 404 &&
	      strstr((const char *)resp.body, "Unknown post.") != NULL,
	      "POST bridge/post-moderate unknown post -> 404");
	holt_http_resp_free(&resp);

	/* Static distFile serving: assets immutable, non-assets no-cache, index.html blocked, traversal blocked */
	char dist_tmp[128], assets_dir[160], js_path[192], idx_path[192], json_path[192];
	snprintf(dist_tmp, sizeof(dist_tmp), "/tmp/holt_dist_test_%d", (int)getpid());
	snprintf(assets_dir, sizeof(assets_dir), "%s/assets", dist_tmp);
	snprintf(js_path, sizeof(js_path), "%s/app-abc123.js", assets_dir);
	snprintf(idx_path, sizeof(idx_path), "%s/index.html", dist_tmp);
	snprintf(json_path, sizeof(json_path), "%s/manifest.json", dist_tmp);
	(void)mkdir(dist_tmp, 0755);
	(void)mkdir(assets_dir, 0755);
	FILE *dfp = fopen(js_path, "wb");
	if (dfp) { fprintf(dfp, "console.log(1);\n"); fclose(dfp); }
	dfp = fopen(idx_path, "wb");
	if (dfp) { fprintf(dfp, "<html></html>"); fclose(dfp); }
	dfp = fopen(json_path, "wb");
	if (dfp) { fprintf(dfp, "{\"ok\":true}"); fclose(dfp); }
	v2.dist_dir = dist_tmp;

	memset(&req, 0, sizeof(req));
	req.method = "GET";
	req.path = "/fracital/assets/app-abc123.js";
	req.headers = lic_hdr;
	req.header_count = 1;
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strcmp(resp.content_type, "text/javascript; charset=utf-8") == 0 &&
	      resp_header_val(&resp, "Cache-Control") != NULL &&
	      strcmp(resp_header_val(&resp, "Cache-Control"), "public, max-age=31536000, immutable") == 0 &&
	      strstr((const char *)resp.body, "console.log(1)") != NULL,
	      "distFile /assets/*.js -> 200 text/javascript immutable");
	holt_http_resp_free(&resp);

	req.path = "/fracital/manifest.json";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 1 && resp.status == 200 &&
	      strcmp(resp.content_type, "application/json; charset=utf-8") == 0 &&
	      resp_header_val(&resp, "Cache-Control") != NULL &&
	      strcmp(resp_header_val(&resp, "Cache-Control"), "no-cache") == 0,
	      "distFile /manifest.json -> 200 application/json no-cache");
	holt_http_resp_free(&resp);

	req.path = "/fracital/index.html";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 0,
	      "distFile never serves index.html");
	holt_http_resp_free(&resp);

	req.path = "/fracital/../etc/passwd";
	holt_http_resp_init(&resp);
	CHECK(holt_c_backend_v2_handle_http(&v2, &req, &resp) == 0,
	      "distFile blocks path traversal");
	holt_http_resp_free(&resp);

	v2.dist_dir = NULL;
	unlink(js_path);
	unlink(idx_path);
	unlink(json_path);
	rmdir(assets_dir);
	rmdir(dist_tmp);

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
	test_slice5_healthz_api_me_and_captcha_routes();
	test_slice6_cors_session_and_avatars_routes();
	test_slice7_embed_loader_and_proxy_routes();
	test_slice8_internal_account_and_onboarding_routes();
#if defined(HOLT_HAVE_HOLYWISP_APP)
	test_hw_module_feature_flag_states();
#endif
	printf("test_c_backend_v2: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
