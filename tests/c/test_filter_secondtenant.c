/*
 * tests/c/test_filter_secondtenant.c - Unit tests for second-tenant probes
 * (AristotleK12 tenant B, ContentKeeper re_u.cgi), Deledao default auth
 * constant, and LanSchool probe execution with an arbitrary group ID.
 */
#include "filter_probe_deledao.h"
#include "filter_probe_nsw.h"
#include "filter_probe_secondtenant.h"
#include "filter_probe_zeroroute.h"
#include "holt/filter_check.h"
#include "holt/filter_probe_parsers.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, msg)                                                                           \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (!(cond)) {                                                                             \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                        \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_EQ(a, b, msg)                                                                        \
	do {                                                                                           \
		g_checks++;                                                                                \
		if ((a) != (b)) {                                                                          \
			fprintf(stderr, "FAIL %s:%d: %s (got %ld, want %ld)\n", __FILE__, __LINE__, (msg),     \
			        (long)(a), (long)(b));                                                         \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_STR(a, b, msg)                                                                       \
	do {                                                                                           \
		g_checks++;                                                                                \
		const char *_got = (a);                                                                    \
		if (!_got || strcmp(_got, (b)) != 0) {                                                     \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), _got ? _got : "(null)", (b));                                           \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static int mem_contains(const uint8_t *hay, size_t hay_len, const char *needle) {
	size_t nlen = strlen(needle);
	if (nlen == 0 || nlen > hay_len) return 0;
	for (size_t i = 0; i + nlen <= hay_len; i++) {
		if (memcmp(hay + i, needle, nlen) == 0) return 1;
	}
	return 0;
}

static void test_aristotle_second_tenant(holt_filter_engine *eng) {
	(void)eng;
#ifdef HOLT_HAVE_CURL
	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(HOLT_ARISTOTLE2_SLUG);
	CHECK(e != NULL, "aristotlek12_b is registered");
	if (e) {
		CHECK_STR(e->slug, "aristotlek12_b", "aristotlek12_b slug");
		CHECK_STR(e->primary_slug, "aristotlek12", "aristotlek12_b primary_slug");
		CHECK_STR(e->ops.name, "aristotle-ws-b", "aristotlek12_b probe name");
		CHECK(e->ops.check != NULL, "aristotlek12_b check callback non-NULL");
	}

	const holt_fp_secondtenant_entry *by_primary =
	    holt_fp_secondtenant_find_for_primary("aristotlek12");
	CHECK(by_primary != NULL && strcmp(by_primary->slug, "aristotlek12_c") == 0,
	      "aristotlek12 primary lookup resolves aristotlek12_c");

	/* Verify the shared MessagePack binary auth frame builder encodes a 9-entry
	 * fixmap (0x89) containing the second tenant secret. */
	uint8_t frame[512];
	size_t flen = 0;
	CHECK_EQ(holt_fp_aristotle_build_auth_frame(HOLT_ARISTOTLE2_DEFAULT_SECRET,
	                                            "11111111-2222-4333-8444-555555555555",
	                                            frame, sizeof(frame), &flen),
	         0, "aristotle2 MessagePack auth frame build rc");
	CHECK(flen > 160u, "aristotle2 MessagePack auth frame length");
	CHECK_EQ(frame[0], 0x89u, "aristotle2 MessagePack fixmap(9) header byte");
	CHECK(mem_contains(frame, flen, "aristotle-chrome-agent"),
	      "aristotle2 MessagePack frame contains agent key");
	CHECK(mem_contains(frame, flen, HOLT_ARISTOTLE2_DEFAULT_SECRET),
	      "aristotle2 MessagePack frame contains tenant B secret");
#endif

	/* Verify verdict parsing on tenant B's live responses and disagreement with tenant A. */
	holt_filter_result r;

	static const char t2_example[] =
	    "{\"cmd\":2,\"block\":true,\"block_type\":\"url\",\"category\":\"! Blocked\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_aristotle_parse_reply(t2_example, sizeof(t2_example) - 1u, &r), 0,
	         "aristotle2 example.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "aristotle2 example.com verdict");
	CHECK_STR(r.category, "! Blocked", "aristotle2 example.com category");

	static const char t2_porn[] =
	    "{\"cmd\":2,\"block\":true,\"block_type\":\"url\",\"category\":\"Adult\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_aristotle_parse_reply(t2_porn, sizeof(t2_porn) - 1u, &r), 0,
	         "aristotle2 porn.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "aristotle2 porn.com verdict");
	CHECK_STR(r.category, "Adult", "aristotle2 porn.com category");

	static const char t1_example[] =
	    "{\"cmd\":2,\"block\":false,\"block_type\":\"tld\",\"category\":\"com\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_aristotle_parse_reply(t1_example, sizeof(t1_example) - 1u, &r), 0,
	         "aristotle1 example.com parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "aristotle1 example.com verdict");
	CHECK_STR(r.category, "Allowed (.com)", "aristotle1 example.com category");
}

static void test_contentkeeper_reu_parser(void) {
#ifdef HOLT_HAVE_CURL
	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(HOLT_CONTENTKEEPER2_SLUG);
	CHECK(e != NULL, "contentkeeper_b is registered");
	if (e) {
		CHECK_STR(e->slug, "contentkeeper_b", "contentkeeper_b slug");
		CHECK_STR(e->primary_slug, "contentkeeper", "contentkeeper_b primary_slug");
		CHECK_STR(e->ops.name, "contentkeeper-reu", "contentkeeper_b probe name");
		CHECK(e->ops.check != NULL, "contentkeeper_b check callback non-NULL");
	}
#endif

	holt_filter_result r;

	/* Red verdict: Computing/IT -> BLOCK */
	static const char ck_red_it[] =
	    "<html><head><style>.warn { color: #ff0000; }</style></head><body>"
	    "<table><tr><td style='font-weight:bold; color: #ff0000;'>Computing/IT</td></tr></table>"
	    "</body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_ck_reu_parse_html(ck_red_it, sizeof(ck_red_it) - 1u, &r), 0,
	         "ck re_u red Computing/IT rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ck re_u red Computing/IT verdict");
	CHECK_STR(r.category, "Computing/IT", "ck re_u red Computing/IT category");

	/* Red verdict: Adult Content -> BLOCK */
	static const char ck_red_adult[] =
	    "<html><body><table><tr><td style='color: #ff0000;'>Adult Content</td></tr></table>"
	    "</body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_ck_reu_parse_html(ck_red_adult, sizeof(ck_red_adult) - 1u, &r), 0,
	         "ck re_u red Adult Content rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ck re_u red Adult Content verdict");
	CHECK_STR(r.category, "Adult Content", "ck re_u red Adult Content category");

	/* Blue verdict: Education -> ALLOW */
	static const char ck_blue_edu[] =
	    "<html><body><table><tr><td style='color: Blue;'>Education</td></tr></table>"
	    "</body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_ck_reu_parse_html(ck_blue_edu, sizeof(ck_blue_edu) - 1u, &r), 0,
	         "ck re_u blue Education rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ck re_u blue Education verdict");
	CHECK_STR(r.category, "Education", "ck re_u blue Education category");

	/* Blue verdict with double quotes and HTML entity -> ALLOW */
	static const char ck_blue_ent[] =
	    "<html><body><span style=\"color: Blue;\">  Business &amp; Finance  </span></body></html>";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_ck_reu_parse_html(ck_blue_ent, sizeof(ck_blue_ent) - 1u, &r), 0,
	         "ck re_u blue entity rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ck re_u blue entity verdict");
	CHECK_STR(r.category, "Business & Finance", "ck re_u blue entity category");

	/* No verdict cell -> ERROR */
	static const char ck_no_cell[] =
	    "<html><head><style>td { color: #ff0000; }</style>"
	    "<script>var s = \"color: Blue;'>Fake\";</script></head>"
	    "<body><p>ContentKeeper URL lookup form</p></body></html>";
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_ck_reu_parse_html(ck_no_cell, sizeof(ck_no_cell) - 1u, &r), -1,
	         "ck re_u missing verdict cell rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "ck re_u missing verdict cell verdict");

	/* Empty body -> ERROR */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_ck_reu_parse_html("", 0, &r), -1, "ck re_u empty body rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "ck re_u empty body verdict");

	/* NULL body -> ERROR */
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_BLOCK;
	CHECK_EQ(holt_fp_ck_reu_parse_html(NULL, 0, &r), -1, "ck re_u NULL body rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "ck re_u NULL body verdict");
}

static void test_deledao_default_auth(void) {
	CHECK_STR(HOLT_DELEDAO_DEFAULT_AUTH, "56afc0786f82c9e6fc4d49b5e63789dd",
	          "deledao default auth literal matches vendor-wide public API key");
}

#ifdef HOLT_HAVE_CURL
typedef struct ls_mock_srv {
	int listen_fd;
	const char *reply_body;
} ls_mock_srv;

static void *ls_mock_thread(void *arg) {
	ls_mock_srv *srv = (ls_mock_srv *)arg;
	int cfd = accept(srv->listen_fd, NULL, NULL);
	if (cfd >= 0) {
		char req_buf[1024];
		(void)recv(cfd, req_buf, sizeof(req_buf) - 1u, 0);
		char resp[512];
		int n = snprintf(resp, sizeof(resp),
		                 "HTTP/1.1 200 OK\r\n"
		                 "Content-Type: text/plain\r\n"
		                 "Content-Length: %zu\r\n"
		                 "Connection: close\r\n\r\n%s",
		                 strlen(srv->reply_body), srv->reply_body);
		if (n > 0) {
			(void)send(cfd, resp, (size_t)n, 0);
		}
		close(cfd);
	}
	return NULL;
}

static void run_lanschool_arbitrary_gid(holt_filter_engine *eng, const char *gid,
                                        const char *reply_body,
                                        enum holt_filter_verdict want_verdict,
                                        const char *want_cat) {
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(lfd >= 0, "lanschool mock socket");
	if (lfd < 0) return;

	int yes = 1;
	(void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;

	if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 4) != 0) {
		CHECK(0, "lanschool mock bind/listen");
		close(lfd);
		return;
	}

	socklen_t alen = sizeof(addr);
	if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
		CHECK(0, "lanschool mock getsockname");
		close(lfd);
		return;
	}
	unsigned short port = ntohs(addr.sin_port);

	ls_mock_srv srv = { .listen_fd = lfd, .reply_body = reply_body };
	pthread_t tid;
	CHECK_EQ(pthread_create(&tid, NULL, ls_mock_thread, &srv), 0, "lanschool mock thread");

	char url[128];
	snprintf(url, sizeof(url), "http://127.0.0.1:%u", (unsigned)port);
	setenv("HOLT_LANSCHOOL_HOST", url, 1);
	setenv("HOLT_LANSCHOOL_GROUP_ID", gid, 1);

	holt_filter_req req;
	memset(&req, 0, sizeof(req));
	req.url = "https://example.com/";
	req.vendor_slug = "lanschool";
	req.nocache = 1;

	holt_filter_report rep;
	memset(&rep, 0, sizeof(rep));
	holt_filter_set_crosscheck(eng, 0);
	CHECK_EQ(holt_filter_check(eng, &req, &rep), 0, "lanschool arbitrary gid check rc");
	holt_filter_set_crosscheck(eng, 1);
	CHECK_EQ(rep.result_count, 1u, "lanschool arbitrary gid result count");
	if (rep.result_count == 1u) {
		CHECK_EQ(rep.results[0].verdict, want_verdict, "lanschool arbitrary gid verdict");
		CHECK_STR(rep.results[0].category, want_cat, "lanschool arbitrary gid category");
	}

	unsetenv("HOLT_LANSCHOOL_HOST");
	unsetenv("HOLT_LANSCHOOL_GROUP_ID");
	pthread_join(tid, NULL);
	close(lfd);
}

static unsigned short st_alloc_closed_port(void) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return 0;
	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	unsigned short port = 0;
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
		socklen_t alen = sizeof(addr);
		if (getsockname(fd, (struct sockaddr *)&addr, &alen) == 0) {
			port = ntohs(addr.sin_port);
		}
	}
	close(fd);
	return port;
}

static int st_run_mock_http(const char *reply_body, unsigned short *port_out,
                            int *lfd_out, ls_mock_srv *srv_out, pthread_t *tid_out) {
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0) return -1;
	int yes = 1;
	(void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 4) != 0) {
		close(lfd);
		return -1;
	}
	socklen_t alen = sizeof(addr);
	if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
		close(lfd);
		return -1;
	}
	*port_out = ntohs(addr.sin_port);
	*lfd_out = lfd;
	srv_out->listen_fd = lfd;
	srv_out->reply_body = reply_body;
	if (pthread_create(tid_out, NULL, ls_mock_thread, srv_out) != 0) {
		close(lfd);
		return -1;
	}
	return 0;
}

static void test_iboss_c_entry(void) {
	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(HOLT_IBOSS3_SLUG);
	CHECK(e != NULL, "iboss_c is registered");
	if (e) {
		CHECK_STR(e->slug, "iboss_c", "iboss_c slug");
		CHECK_STR(e->primary_slug, "iboss", "iboss_c primary_slug");
		CHECK_STR(e->ops.name, "iboss-api-c", "iboss_c probe name");
		CHECK_STR(e->ops.auth, "none", "iboss_c auth");
		CHECK(e->ops.check == holt_fp_iboss3_probe_check, "iboss_c check callback");
	}
	const holt_fp_secondtenant_entry *by_primary = holt_fp_secondtenant_find_for_primary("iboss");
	CHECK(by_primary != NULL && strcmp(by_primary->primary_slug, "iboss") == 0,
	      "iboss primary lookup succeeds");

	holt_filter_result r;
	static const char ib_block[] =
	    "{\"blockUrl\":1,\"blockReason\":\"Pornography\",\"categoryName\":\"Pornography\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_iboss_parse_filtering(ib_block, sizeof(ib_block) - 1u, &r), 0,
	         "iboss_c block parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "iboss_c block verdict");

	static const char ib_allow[] = "{\"blockUrl\":0,\"blockReason\":\"\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_iboss_parse_filtering(ib_allow, sizeof(ib_allow) - 1u, &r), 0,
	         "iboss_c allow parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "iboss_c allow verdict");

	/* Intrinsic allow path executes through holt_fp_secondtenant_check offline. */
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_secondtenant_check(HOLT_IBOSS3_SLUG, "https://google.com/",
	                                    "google.com", &r),
	         0, "iboss_c intrinsic allow rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "iboss_c intrinsic allow verdict");

	/* Unreachable cluster must return ERROR, never ALLOW. */
	unsigned short closed_port = st_alloc_closed_port();
	CHECK(closed_port > 0, "iboss_c closed loopback port");
	char proxy_url[64];
	snprintf(proxy_url, sizeof(proxy_url), "http://127.0.0.1:%u", (unsigned)closed_port);
	setenv("HOLT_IBOSS_CLUSTER3", "127.0.0.1", 1);
	setenv("https_proxy", proxy_url, 1);
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_secondtenant_check(HOLT_IBOSS3_SLUG, "https://example.com/",
	                                    "example.com", &r),
	         -1, "iboss_c unreachable rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "iboss_c unreachable verdict is ERROR");
	unsetenv("https_proxy");
	unsetenv("HOLT_IBOSS_CLUSTER3");
}

static void test_linewize_nz_entry(void) {
	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(HOLT_LINEWIZE_NZ_SLUG);
	CHECK(e != NULL, "linewize_nz is registered");
	if (e) {
		CHECK_STR(e->slug, "linewize_nz", "linewize_nz slug");
		CHECK_STR(e->primary_slug, "linewize", "linewize_nz primary_slug");
		CHECK_STR(e->ops.name, "linewize-api-nz", "linewize_nz probe name");
		CHECK_STR(e->ops.auth, "none", "linewize_nz auth");
		CHECK(e->ops.check == holt_fp_linewize_nz_probe_check, "linewize_nz check callback");
	}
	const holt_fp_secondtenant_entry *by_primary =
	    holt_fp_secondtenant_find_for_primary("linewize");
	CHECK(by_primary != NULL && strcmp(by_primary->primary_slug, "linewize") == 0,
	      "linewize primary lookup succeeds");

	/* Dead wainuibeach tenant must stay excluded from the NZ tenant list. */
	size_t nz_n = holt_fp_linewize_nz_tenant_count();
	CHECK_EQ(nz_n, 18u, "linewize_nz tenant count is 18");
	int found_dead = 0;
	for (size_t i = 0; i < nz_n; i++) {
		const char *t = holt_fp_linewize_nz_tenant(i);
		if (t && strstr(t, "wainuibeach") != NULL) found_dead = 1;
	}
	CHECK_EQ(found_dead, 0, "linewize_nz excludes dead wainuibeach");

	unsigned short port = 0;
	int lfd = -1;
	ls_mock_srv srv;
	pthread_t tid;
	char base_url[64];
	holt_filter_result r;

	/* Blocked verdict via mock gateway. */
	static const char lw_block[] =
	    "{\"verdict\":0,\"method\":\"rule_match\",\"sig\":\"sphirewall.application.porn\"}";
	CHECK_EQ(st_run_mock_http(lw_block, &port, &lfd, &srv, &tid), 0, "linewize_nz block mock");
	if (lfd >= 0) {
		snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%u", (unsigned)port);
		setenv("HOLT_LINEWIZE_BASE_URL_NZ", base_url, 1);
		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_secondtenant_check(HOLT_LINEWIZE_NZ_SLUG, "https://porn.com/",
		                                    "porn.com", &r),
		         0, "linewize_nz block check rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "linewize_nz block verdict");
		CHECK_STR(r.category, "porn", "linewize_nz block category");
		unsetenv("HOLT_LINEWIZE_BASE_URL_NZ");
		pthread_join(tid, NULL);
		close(lfd);
	}

	/* Allowed verdict via mock gateway. */
	static const char lw_allow[] = "{\"verdict\":1,\"method\":\"fallback\"}";
	lfd = -1;
	CHECK_EQ(st_run_mock_http(lw_allow, &port, &lfd, &srv, &tid), 0, "linewize_nz allow mock");
	if (lfd >= 0) {
		snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%u", (unsigned)port);
		setenv("HOLT_LINEWIZE_BASE_URL_NZ", base_url, 1);
		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_secondtenant_check(HOLT_LINEWIZE_NZ_SLUG, "https://example.com/",
		                                    "example.com", &r),
		         0, "linewize_nz allow check rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "linewize_nz allow verdict");
		unsetenv("HOLT_LINEWIZE_BASE_URL_NZ");
		pthread_join(tid, NULL);
		close(lfd);
	}

	/* Unreachable gateway must return ERROR, never ALLOW. */
	unsigned short closed_port = st_alloc_closed_port();
	snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%u", (unsigned)closed_port);
	setenv("HOLT_LINEWIZE_BASE_URL_NZ", base_url, 1);
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_secondtenant_check(HOLT_LINEWIZE_NZ_SLUG, "https://example.com/",
	                                    "example.com", &r),
	         -1, "linewize_nz unreachable rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "linewize_nz unreachable verdict is ERROR");
	unsetenv("HOLT_LINEWIZE_BASE_URL_NZ");
}

static void test_blocksi_v2_entry(void) {
	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(HOLT_BLOCKSI_V2_SLUG);
	CHECK(e != NULL, "blocksi_v2 is registered");
	if (e) {
		CHECK_STR(e->slug, "blocksi_v2", "blocksi_v2 slug");
		CHECK_STR(e->primary_slug, "blocksi", "blocksi_v2 primary_slug");
		CHECK_STR(e->ops.name, "blocksi-v2", "blocksi_v2 probe name");
		CHECK_STR(e->ops.auth, "none", "blocksi_v2 auth");
		CHECK(e->ops.check == holt_fp_blocksi_v2_probe_check, "blocksi_v2 check callback");
	}
	const holt_fp_secondtenant_entry *by_primary =
	    holt_fp_secondtenant_find_for_primary("blocksi");
	CHECK(by_primary != NULL && strcmp(by_primary->primary_slug, "blocksi") == 0,
	      "blocksi primary lookup succeeds");

	holt_filter_result r;
	static const char b_block[] = "{\"category\":\"Pornography\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_v2_parse_reply(b_block, sizeof(b_block) - 1u, &r), 0,
	         "blocksi_v2 block parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "blocksi_v2 block verdict");

	static const char b_allow[] = "{\"category\":\"General Reference\"}";
	memset(&r, 0, sizeof(r));
	CHECK_EQ(holt_fp_blocksi_v2_parse_reply(b_allow, sizeof(b_allow) - 1u, &r), 0,
	         "blocksi_v2 allow parse rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "blocksi_v2 allow verdict");

	/* Unreachable endpoint must return ERROR, never ALLOW. */
	unsigned short closed_port = st_alloc_closed_port();
	char proxy_url[64];
	snprintf(proxy_url, sizeof(proxy_url), "http://127.0.0.1:%u", (unsigned)closed_port);
	setenv("https_proxy", proxy_url, 1);
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_secondtenant_check(HOLT_BLOCKSI_V2_SLUG, "https://example.com/",
	                                    "example.com", &r),
	         -1, "blocksi_v2 unreachable rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "blocksi_v2 unreachable verdict is ERROR");
	unsetenv("https_proxy");
}

static void run_ck_sync_entry_tests(const char *slug, const char *probe_name,
                                    const char *env_server_key) {
	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(slug);
	CHECK(e != NULL, "contentkeeper sync entry is registered");
	if (e) {
		CHECK_STR(e->slug, slug, "contentkeeper sync slug");
		CHECK_STR(e->primary_slug, "contentkeeper", "contentkeeper sync primary_slug");
		CHECK_STR(e->ops.name, probe_name, "contentkeeper sync probe name");
		CHECK_STR(e->ops.auth, "none", "contentkeeper sync auth");
		CHECK(e->ops.check != NULL, "contentkeeper sync check callback");
	}
	const holt_fp_secondtenant_entry *by_primary =
	    holt_fp_secondtenant_find_for_primary("contentkeeper");
	CHECK(by_primary != NULL && strcmp(by_primary->primary_slug, "contentkeeper") == 0,
	      "contentkeeper primary lookup succeeds");

#ifdef HOLT_HAVE_OPENSSL_CRYPTO
	char enc_block[1024];
	char enc_allow[1024];
	CHECK_EQ(holt_fp_ck_encrypt_container(
	             "{\"status\":2,\"catDesc\":\"Adult Content (Global)\"}",
	             enc_block, sizeof(enc_block)),
	         0, "ck sync encrypt block fixture");
	CHECK_EQ(holt_fp_ck_encrypt_container(
	             "{\"status\":9,\"catDesc\":\"ContentKeeper\"}",
	             enc_allow, sizeof(enc_allow)),
	         0, "ck sync encrypt allow fixture");

	unsigned short port = 0;
	int lfd = -1;
	ls_mock_srv srv;
	pthread_t tid;
	char srv_url[64];
	holt_filter_result r;

	CHECK_EQ(st_run_mock_http(enc_block, &port, &lfd, &srv, &tid), 0, "ck sync block mock");
	if (lfd >= 0) {
		snprintf(srv_url, sizeof(srv_url), "http://127.0.0.1:%u", (unsigned)port);
		setenv(env_server_key, srv_url, 1);
		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_secondtenant_check(slug, "https://porn.com/", "porn.com", &r),
		         0, "ck sync block check rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "ck sync block verdict");
		CHECK_STR(r.category, "Adult Content (Global)", "ck sync block category");
		unsetenv(env_server_key);
		pthread_join(tid, NULL);
		close(lfd);
	}

	lfd = -1;
	CHECK_EQ(st_run_mock_http(enc_allow, &port, &lfd, &srv, &tid), 0, "ck sync allow mock");
	if (lfd >= 0) {
		snprintf(srv_url, sizeof(srv_url), "http://127.0.0.1:%u", (unsigned)port);
		setenv(env_server_key, srv_url, 1);
		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_secondtenant_check(slug, "https://example.com/", "example.com", &r),
		         0, "ck sync allow check rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_ALLOW, "ck sync allow verdict");
		unsetenv(env_server_key);
		pthread_join(tid, NULL);
		close(lfd);
	}

	unsigned short closed_port = st_alloc_closed_port();
	snprintf(srv_url, sizeof(srv_url), "http://127.0.0.1:%u", (unsigned)closed_port);
	setenv(env_server_key, srv_url, 1);
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_secondtenant_check(slug, "https://example.com/", "example.com", &r),
	         -1, "ck sync unreachable rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "ck sync unreachable verdict is ERROR");
	unsetenv(env_server_key);
#else
	(void)env_server_key;
#endif
}

static void test_contentkeeper_sync_entries(void) {
	CHECK_EQ(holt_fp_contentkeeper_uk_server_count(), 3u, "contentkeeper UK pool has 3 servers");
	CHECK(holt_fp_contentkeeper_uk_server(0) != NULL, "contentkeeper UK server 0");
	CHECK(holt_fp_contentkeeper_uk_server(2) != NULL, "contentkeeper UK server 2");
	CHECK(holt_fp_contentkeeper_uk_server(3) == NULL, "contentkeeper UK server out-of-range");

	run_ck_sync_entry_tests(HOLT_CONTENTKEEPER3_SLUG, "contentkeeper-sync-c",
	                        "HOLT_CONTENTKEEPER_SERVER3");
	run_ck_sync_entry_tests(HOLT_CONTENTKEEPER_UK_SLUG, "contentkeeper-sync-uk",
	                        "HOLT_CONTENTKEEPER_SERVER_UK");
}

static void test_securly_squid_and_registry_count(void) {
	const holt_fp_secondtenant_entry *sq = holt_fp_secondtenant_find(HOLT_SECURLY_SQUID_SLUG);
	CHECK(sq != NULL, "securly_squid is registered");
	if (sq) {
		CHECK_STR(sq->primary_slug, "securly", "securly_squid primary_slug");
		CHECK(sq->ops.check == holt_fp_securly_squid_probe_check, "securly_squid check callback");
	}
	CHECK(holt_fp_secondtenant_count() >= 37u, "second-tenant registry holds at least 37 distinct entries");
	CHECK(holt_fp_secondtenant_find("lanschool_demo") == NULL, "lanschool_demo dropped");
	CHECK(holt_fp_secondtenant_find("contentkeeper_ee1126") == NULL, "contentkeeper_ee1126 dropped");
}

static void test_staged_meta_iboss_c(void) {
	const holt_fp_secondtenant_meta *m = holt_fp_secondtenant_meta_find("iboss_c");
	CHECK(m != NULL, "iboss_c metadata exists");
	if (m) {
		CHECK_STR(m->key, "iboss_c", "iboss_c meta key");
		CHECK_STR(m->vendor, "iboss", "iboss_c meta vendor");
		CHECK_STR(m->host, "bmg70338.ibosscloud.com", "iboss_c meta host");
		CHECK_STR(m->alt_host, "cn-1174729911-vnsg11510.ibosscloud.com", "iboss_c meta alt_host");
		CHECK_EQ(m->port, 8026u, "iboss_c meta port");
		CHECK_STR(m->tls_posture, "tls-strict", "iboss_c meta tls_posture");
		CHECK_STR(m->method, "GET", "iboss_c meta method");
		CHECK_STR(m->path, "/json/mobileClient/performUrlFiltering", "iboss_c meta path");
		CHECK(m->credential_const != NULL && strstr(m->credential_const, "124891/711") != NULL &&
		          strstr(m->credential_const, "122542/1393") != NULL &&
		          strstr(m->credential_const, HOLT_IBOSS_DEFAULT_KEY) != NULL,
		      "iboss_c meta credential_const carries both tenants and key");
		CHECK(m->category_vocab != NULL && m->category_vocab[0] != '\0', "iboss_c meta category_vocab");
		CHECK_STR(m->source_tag, "iboss-api-c", "iboss_c meta source_tag");
		CHECK(m->credential_env_var != NULL &&
		          strstr(m->credential_env_var, "HOLT_IBOSS_SECURITY_KEY") != NULL,
		      "iboss_c meta credential_env_var");
	}
	const holt_fp_secondtenant_meta *mb = holt_fp_secondtenant_meta_find("iboss_b");
	CHECK(mb != NULL, "iboss_b sibling metadata exists");
	if (mb) {
		CHECK_STR(mb->host, "cn-1174729911-vnsg11510.ibosscloud.com", "iboss_b meta host");
		CHECK(mb->credential_const != NULL && strstr(mb->credential_const, "122542/1393") != NULL,
		      "iboss_b meta tenant 122542/1393");
	}
}

static void test_staged_meta_linewize_nz(void) {
	const holt_fp_secondtenant_meta *m = holt_fp_secondtenant_meta_find("linewize_nz");
	CHECK(m != NULL, "linewize_nz metadata exists");
	if (m) {
		CHECK_STR(m->key, "linewize_nz", "linewize_nz meta key");
		CHECK_STR(m->vendor, "linewize", "linewize_nz meta vendor");
		CHECK_STR(m->host, "mvgateway.syd-1.linewize.net", "linewize_nz meta host");
		CHECK_EQ(m->port, 443u, "linewize_nz meta port");
		CHECK_STR(m->tls_posture, "tls-strict", "linewize_nz meta tls_posture");
		CHECK_STR(m->method, "GET", "linewize_nz meta method");
		CHECK_STR(m->path, "/get/verdict", "linewize_nz meta path");
		CHECK(m->credential_const != NULL &&
		          strstr(m->credential_const, "stjohns.school.nz") != NULL,
		      "linewize_nz meta default deviceid");
		CHECK(m->category_vocab != NULL && strstr(m->category_vocab, "sphirewall") != NULL,
		      "linewize_nz meta category_vocab");
		CHECK_STR(m->source_tag, "linewize-api-nz", "linewize_nz meta source_tag");
		CHECK(m->credential_env_var != NULL &&
		          strstr(m->credential_env_var, "HOLT_LINEWIZE_DEVICE_ID_NZ") != NULL,
		      "linewize_nz meta credential_env_var");
	}
}

static void test_staged_meta_blocksi_v2(void) {
	const holt_fp_secondtenant_meta *m = holt_fp_secondtenant_meta_find("blocksi_v2");
	CHECK(m != NULL, "blocksi_v2 metadata exists");
	if (m) {
		CHECK_STR(m->key, "blocksi_v2", "blocksi_v2 meta key");
		CHECK_STR(m->vendor, "blocksi", "blocksi_v2 meta vendor");
		CHECK_STR(m->host, "api.blocksi.net", "blocksi_v2 meta host");
		CHECK_EQ(m->port, 443u, "blocksi_v2 meta port");
		CHECK_STR(m->tls_posture, "tls-strict", "blocksi_v2 meta tls_posture");
		CHECK_STR(m->method, "POST", "blocksi_v2 meta method");
		CHECK_STR(m->path, "/v2/url-classifier-llm/full-url-existence", "blocksi_v2 meta path");
		CHECK_STR(m->credential_const, HOLT_BLOCKSI_V2_DEFAULT_AUTH_HEADER,
		          "blocksi_v2 meta default auth header");
		CHECK(m->category_vocab != NULL && strstr(m->category_vocab, "blocksi-ai-v2") != NULL,
		      "blocksi_v2 meta category_vocab");
		CHECK_STR(m->source_tag, "blocksi-v2", "blocksi_v2 meta source_tag");
		CHECK_STR(m->credential_env_var, "HOLT_BLOCKSI_V2_AUTH", "blocksi_v2 meta env var");
	}

	char req_body[512];
	char auth_hdr[192];
	setenv("HOLT_BLOCKSI_V2_AUTH", "Basic dGVzdDp0ZXN0", 1);
	CHECK_EQ(holt_fp_blocksi_v2_build_request("example.com", "https://example.com/", NULL,
	                                          req_body, sizeof(req_body), auth_hdr, sizeof(auth_hdr)),
	         0, "blocksi_v2 env override build rc");
	CHECK_STR(auth_hdr, "Authorization: Basic dGVzdDp0ZXN0", "blocksi_v2 env override applied");
	unsetenv("HOLT_BLOCKSI_V2_AUTH");
}

static void test_staged_meta_contentkeeper_c(void) {
	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(HOLT_CONTENTKEEPER3_SLUG);
	CHECK(e != NULL, "contentkeeper_c is registered");
	if (e) {
		CHECK_STR(e->slug, "contentkeeper_c", "contentkeeper_c slug");
		CHECK_STR(e->primary_slug, "contentkeeper", "contentkeeper_c primary_slug");
		CHECK_STR(e->ops.name, "contentkeeper-sync-c", "contentkeeper_c probe name");
		CHECK(e->ops.check == holt_fp_contentkeeper3_probe_check,
		      "contentkeeper_c check callback");
	}
	const holt_fp_secondtenant_meta *m = holt_fp_secondtenant_meta_find("contentkeeper_c");
	CHECK(m != NULL, "contentkeeper_c metadata exists");
	if (m) {
		CHECK_STR(m->vendor, "contentkeeper", "contentkeeper_c meta vendor");
		CHECK_STR(m->host, "ee1126.pa.ep.contentkeeper.net", "contentkeeper_c meta host");
		CHECK_STR(m->alt_host, "c93600.pa.ep.contentkeeper.net", "contentkeeper_c meta alt_host");
		CHECK_EQ(m->port, 80u, "contentkeeper_c meta port");
		CHECK_STR(m->method, "GET", "contentkeeper_c meta method");
		CHECK_STR(m->source_tag, "contentkeeper-sync-c", "contentkeeper_c meta source_tag");
		CHECK(m->credential_const != NULL && strstr(m->credential_const, "ycyxT-S") != NULL,
		      "contentkeeper_c meta public key");
	}
	CHECK(holt_fp_secondtenant_meta_find("contentkeeper_ee1126") == NULL,
	      "contentkeeper_ee1126 metadata removed");
}

static void test_staged_netsweeper_demo(void) {
	const holt_fp_secondtenant_entry *e = holt_fp_secondtenant_find(HOLT_NETSWEEPER_DEMO_SLUG);
	CHECK(e != NULL, "netsweeper_demo is registered");
	if (e) {
		CHECK_STR(e->slug, "netsweeper_demo", "netsweeper_demo slug");
		CHECK_STR(e->primary_slug, "lanschool", "netsweeper_demo primary_slug");
		CHECK_STR(e->ops.name, "netsweeper-demo", "netsweeper_demo probe name");
		CHECK(e->ops.check == holt_fp_netsweeper_demo_probe_check,
		      "netsweeper_demo check callback");
	}
	const holt_fp_secondtenant_entry *by_primary =
	    holt_fp_secondtenant_find_for_primary("lanschool");
	CHECK(by_primary != NULL && strcmp(by_primary->primary_slug, "lanschool") == 0,
	      "lanschool primary lookup succeeds");
	const holt_fp_secondtenant_meta *m = holt_fp_secondtenant_meta_find("netsweeper_demo");
	CHECK(m != NULL, "netsweeper_demo metadata exists");
	if (m) {
		CHECK_STR(m->vendor, "lanschool", "netsweeper_demo meta vendor");
		CHECK_STR(m->host, "demo.netsweeper.com", "netsweeper_demo meta host");
		CHECK(m->alt_host == NULL, "netsweeper_demo meta alt_host is NULL");
		CHECK_EQ(m->port, 3431u, "netsweeper_demo meta port");
		CHECK_STR(m->tls_posture, "tls-strict", "netsweeper_demo meta tls_posture");
		CHECK_STR(m->method, "GET", "netsweeper_demo meta method");
		CHECK_STR(m->source_tag, "netsweeper-demo", "netsweeper_demo meta source_tag");
		CHECK(m->credential_env_var != NULL &&
		          strstr(m->credential_env_var, "HOLT_NETSWEEPER_DEMO_HOST") != NULL,
		      "netsweeper_demo meta env var");
	}

	unsigned short port = 0;
	int lfd = -1;
	ls_mock_srv srv;
	pthread_t tid;
	char node_url[64];
	holt_filter_result r;

	CHECK_EQ(st_run_mock_http("BLOCK &cat=23", &port, &lfd, &srv, &tid), 0,
	         "netsweeper_demo block mock");
	if (lfd >= 0) {
		snprintf(node_url, sizeof(node_url), "http://127.0.0.1:%u", (unsigned)port);
		setenv("HOLT_NETSWEEPER_DEMO_HOST", node_url, 1);
		memset(&r, 0, sizeof(r));
		CHECK_EQ(holt_fp_secondtenant_check(HOLT_NETSWEEPER_DEMO_SLUG, "https://porn.com/",
		                                    "porn.com", &r),
		         0, "netsweeper_demo block rc");
		CHECK_EQ(r.verdict, HOLT_VERDICT_BLOCK, "netsweeper_demo block verdict");
		CHECK_STR(r.category, "Pornography", "netsweeper_demo block category");
		CHECK_STR(r.source, "netsweeper-demo", "netsweeper_demo block source tag");
		unsetenv("HOLT_NETSWEEPER_DEMO_HOST");
		pthread_join(tid, NULL);
		close(lfd);
	}

	unsigned short closed_port = st_alloc_closed_port();
	snprintf(node_url, sizeof(node_url), "http://127.0.0.1:%u", (unsigned)closed_port);
	setenv("HOLT_NETSWEEPER_DEMO_HOST", node_url, 1);
	memset(&r, 0, sizeof(r));
	r.verdict = HOLT_VERDICT_ALLOW;
	CHECK_EQ(holt_fp_secondtenant_check(HOLT_NETSWEEPER_DEMO_SLUG, "https://example.com/",
	                                    "example.com", &r),
	         -1, "netsweeper_demo unreachable rc");
	CHECK_EQ(r.verdict, HOLT_VERDICT_ERROR, "netsweeper_demo unreachable verdict is ERROR");
	unsetenv("HOLT_NETSWEEPER_DEMO_HOST");
}

/* Pure fixture callbacks for zero-network cross-check tests. */
typedef struct xc_fixture_ud {
	const char *body; /* NULL simulates upstream failure (returns -1 / ERROR) */
	const char *source;
	int is_nsw;       /* 0 = ContentKeeper JSON parser, 1 = Netsweeper parser */
} xc_fixture_ud;

static int xc_fixture_check(void *ud, const holt_filter_vendor_info *vendor,
                            const char *canonical_url, const char *host,
                            holt_filter_result *out) {
	(void)vendor;
	(void)canonical_url;
	(void)host;
	const xc_fixture_ud *fx = (const xc_fixture_ud *)ud;
	if (!fx || !out) return -1;
	if (fx->source && fx->source[0]) {
		snprintf(out->source, sizeof(out->source), "%s", fx->source);
	}
	if (!fx->body) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category), "Probe error: upstream unreachable");
		return -1;
	}
	if (fx->is_nsw) {
		return holt_fp_nsw_parse_response(NULL, fx->body, strlen(fx->body), out, NULL);
	}
	return holt_fp_contentkeeper_parse_reply(fx->body, strlen(fx->body), out);
}

static void test_crosscheck_contentkeeper(holt_filter_engine *eng) {
	(void)eng;
	/* Live-captured ContentKeeper decrypted JSON fixtures (c93600 vs ee1126). */
	static const char ck_reddit_block[] =
	    "{\"pol\":\"default\",\"catDesc\":\"SocialNetworking (Global)\","
	    "\"redirectUrl\":\"\",\"vlan\":0,\"cfgUpd\":1700000000,"
	    "\"filterMode\":100,\"iLogging\":1,\"status\":2,\"dslCfg\":1}";
	static const char ck_porn_block[] =
	    "{\"pol\":\"default\",\"catDesc\":\"Adult Content (Global)\","
	    "\"redirectUrl\":\"\",\"vlan\":0,\"cfgUpd\":1700000000,"
	    "\"filterMode\":100,\"iLogging\":1,\"status\":2,\"dslCfg\":1}";
	static const char ck_allow[] =
	    "{\"vlan\":0,\"cfgUpd\":1700000000,\"filterMode\":100,"
	    "\"iLogging\":1,\"status\":9,\"dslCfg\":1}";

	holt_filter_provider_ops pri_ops = {
		.name = "contentkeeper-sync",
		.auth = "none",
		.check = xc_fixture_check,
		.destroy = NULL,
	};
	holt_filter_provider_ops sec_ops = {
		.name = "contentkeeper-sync-c",
		.auth = "none",
		.check = xc_fixture_check,
		.destroy = NULL,
	};
	holt_fp_crosscheck_result xc;

	/* AGREE case: porn.com -> both c93600 and ee1126 BLOCK Adult Content (Global). */
	xc_fixture_ud p_porn = { .body = ck_porn_block, .source = "contentkeeper-sync", .is_nsw = 0 };
	xc_fixture_ud s_porn = { .body = ck_porn_block, .source = "contentkeeper-sync-c", .is_nsw = 0 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("contentkeeper", &pri_ops, &p_porn,
	                                             HOLT_CONTENTKEEPER3_SLUG, &sec_ops, &s_porn,
	                                             "https://porn.com/", "porn.com", &xc),
	         0, "ck xc porn agree rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_BLOCK, "ck xc porn primary verdict");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_BLOCK, "ck xc porn second verdict");
	CHECK_STR(xc.primary.category, "Adult Content (Global)", "ck xc porn primary category");
	CHECK_STR(xc.second.category, "Adult Content (Global)", "ck xc porn second category");
	CHECK_STR(xc.primary.source, "contentkeeper-sync", "ck xc porn primary source");
	CHECK_STR(xc.second.source, "contentkeeper-sync-c", "ck xc porn second source");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_AGREE, "ck xc porn agree enum");
	CHECK_EQ(xc.agrees, 1, "ck xc porn agrees flag");
	CHECK_EQ(xc.disagrees, 0, "ck xc porn disagrees flag");
	CHECK_STR(holt_fp_crosscheck_agreement_name(xc.agreement), "agree", "ck xc porn agree name");

	/* AGREE case: example.com -> both ALLOW. */
	xc_fixture_ud p_ex = { .body = ck_allow, .source = "contentkeeper-sync", .is_nsw = 0 };
	xc_fixture_ud s_ex = { .body = ck_allow, .source = "contentkeeper-sync-c", .is_nsw = 0 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("contentkeeper", &pri_ops, &p_ex,
	                                             HOLT_CONTENTKEEPER3_SLUG, &sec_ops, &s_ex,
	                                             "https://example.com/", "example.com", &xc),
	         0, "ck xc example agree rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_ALLOW, "ck xc example primary verdict");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_ALLOW, "ck xc example second verdict");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_AGREE, "ck xc example agree enum");
	CHECK_EQ(xc.agrees, 1, "ck xc example agrees flag");
	CHECK_EQ(xc.disagrees, 0, "ck xc example disagrees flag");

	/* DISAGREE case: reddit.com -> c93600 BLOCK SocialNetworking (Global), ee1126 ALLOW. */
	xc_fixture_ud p_red = { .body = ck_reddit_block, .source = "contentkeeper-sync", .is_nsw = 0 };
	xc_fixture_ud s_red = { .body = ck_allow, .source = "contentkeeper-sync-c", .is_nsw = 0 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("contentkeeper", &pri_ops, &p_red,
	                                             HOLT_CONTENTKEEPER3_SLUG, &sec_ops, &s_red,
	                                             "https://reddit.com/", "reddit.com", &xc),
	         0, "ck xc reddit disagree rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_BLOCK, "ck xc reddit primary verdict");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_ALLOW, "ck xc reddit second verdict");
	CHECK_STR(xc.primary.category, "SocialNetworking (Global)", "ck xc reddit primary category");
	CHECK_STR(xc.primary.source, "contentkeeper-sync", "ck xc reddit primary source");
	CHECK_STR(xc.second.source, "contentkeeper-sync-c", "ck xc reddit second source");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_DISAGREE, "ck xc reddit disagree enum");
	CHECK_EQ(xc.agrees, 0, "ck xc reddit agrees flag");
	CHECK_EQ(xc.disagrees, 1, "ck xc reddit disagrees flag");
	CHECK_STR(holt_fp_crosscheck_agreement_name(xc.agreement), "disagree",
	          "ck xc reddit disagree name");

	/* BOTH-ERROR case: both routes unreachable -> ERROR, never ALLOW. */
	xc_fixture_ud p_err = { .body = NULL, .source = "contentkeeper-sync", .is_nsw = 0 };
	xc_fixture_ud s_err = { .body = NULL, .source = "contentkeeper-sync-c", .is_nsw = 0 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("contentkeeper", &pri_ops, &p_err,
	                                             HOLT_CONTENTKEEPER3_SLUG, &sec_ops, &s_err,
	                                             "https://example.com/", "example.com", &xc),
	         0, "ck xc both-err rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_ERROR, "ck xc both-err primary verdict is ERROR");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_ERROR, "ck xc both-err second verdict is ERROR");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_ERROR, "ck xc both-err agreement is ERROR");
	CHECK_EQ(xc.agrees, 0, "ck xc both-err agrees is 0");
	CHECK_EQ(xc.disagrees, 0, "ck xc both-err disagrees is 0");
	CHECK_STR(holt_fp_crosscheck_agreement_name(xc.agreement), "error", "ck xc both-err name");
}

static void test_crosscheck_netsweeper(holt_filter_engine *eng) {
	(void)eng;
	/* Live-proven Netsweeper pair: demo (primary) vs wavenetcloud (lanschool_b). */
	holt_filter_provider_ops pri_ops = {
		.name = "lanschool-nsw-demo",
		.auth = "none",
		.check = xc_fixture_check,
		.destroy = NULL,
	};
	holt_filter_provider_ops sec_ops = {
		.name = "lanschool-nsw-b",
		.auth = "none",
		.check = xc_fixture_check,
		.destroy = NULL,
	};
	holt_fp_crosscheck_result xc;

	/* AGREE case: porn.com -> both BLOCK cat=23 (Pornography). */
	xc_fixture_ud p_porn = { .body = "BLOCK &cat=23", .source = "lanschool-nsw-demo", .is_nsw = 1 };
	xc_fixture_ud s_porn = { .body = "BLOCK &cat=23", .source = "lanschool-nsw-b", .is_nsw = 1 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("lanschool", &pri_ops, &p_porn,
	                                             "lanschool_b", &sec_ops, &s_porn,
	                                             "https://porn.com/", "porn.com", &xc),
	         0, "nsw xc porn agree rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_BLOCK, "nsw xc porn primary verdict");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_BLOCK, "nsw xc porn second verdict");
	CHECK_STR(xc.primary.category, "Pornography", "nsw xc porn primary category");
	CHECK_STR(xc.second.category, "Pornography", "nsw xc porn second category");
	CHECK_STR(xc.primary.source, "lanschool-nsw-demo", "nsw xc porn primary source");
	CHECK_STR(xc.second.source, "lanschool-nsw-b", "nsw xc porn second source");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_AGREE, "nsw xc porn agree enum");
	CHECK_EQ(xc.agrees, 1, "nsw xc porn agrees flag");
	CHECK_EQ(xc.disagrees, 0, "nsw xc porn disagrees flag");

	/* AGREE case: example.com -> both ALLOW. */
	xc_fixture_ud p_ex = { .body = "ALLOW", .source = "lanschool-nsw-demo", .is_nsw = 1 };
	xc_fixture_ud s_ex = { .body = "ALLOW", .source = "lanschool-nsw-b", .is_nsw = 1 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("lanschool", &pri_ops, &p_ex,
	                                             "lanschool_b", &sec_ops, &s_ex,
	                                             "https://example.com/", "example.com", &xc),
	         0, "nsw xc example agree rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_ALLOW, "nsw xc example primary verdict");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_ALLOW, "nsw xc example second verdict");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_AGREE, "nsw xc example agree enum");
	CHECK_EQ(xc.agrees, 1, "nsw xc example agrees flag");
	CHECK_EQ(xc.disagrees, 0, "nsw xc example disagrees flag");

	/* DISAGREE case: casino.com -> demo ALLOW, wavenetcloud BLOCK cat=10 (Gambling). */
	xc_fixture_ud p_cas = { .body = "ALLOW", .source = "lanschool-nsw-demo", .is_nsw = 1 };
	xc_fixture_ud s_cas = { .body = "BLOCK &cat=10", .source = "lanschool-nsw-b", .is_nsw = 1 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("lanschool", &pri_ops, &p_cas,
	                                             "lanschool_b", &sec_ops, &s_cas,
	                                             "https://casino.com/", "casino.com", &xc),
	         0, "nsw xc casino disagree rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_ALLOW, "nsw xc casino primary verdict");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_BLOCK, "nsw xc casino second verdict");
	CHECK_STR(xc.primary.category, "Allowed", "nsw xc casino primary category");
	CHECK_STR(xc.second.category, "Gambling", "nsw xc casino second category");
	CHECK_STR(xc.primary.source, "lanschool-nsw-demo", "nsw xc casino primary source");
	CHECK_STR(xc.second.source, "lanschool-nsw-b", "nsw xc casino second source");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_DISAGREE, "nsw xc casino disagree enum");
	CHECK_EQ(xc.agrees, 0, "nsw xc casino agrees flag");
	CHECK_EQ(xc.disagrees, 1, "nsw xc casino disagrees flag");

	/* DISAGREE case: reddit.com -> demo ALLOW, wavenetcloud BLOCK cat=54,68. */
	xc_fixture_ud p_red = { .body = "ALLOW", .source = "lanschool-nsw-demo", .is_nsw = 1 };
	xc_fixture_ud s_red = { .body = "BLOCK &cat=54,68", .source = "lanschool-nsw-b", .is_nsw = 1 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("lanschool", &pri_ops, &p_red,
	                                             "lanschool_b", &sec_ops, &s_red,
	                                             "https://reddit.com/", "reddit.com", &xc),
	         0, "nsw xc reddit disagree rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_ALLOW, "nsw xc reddit primary verdict");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_BLOCK, "nsw xc reddit second verdict");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_DISAGREE, "nsw xc reddit disagree enum");
	CHECK_EQ(xc.agrees, 0, "nsw xc reddit agrees flag");
	CHECK_EQ(xc.disagrees, 1, "nsw xc reddit disagrees flag");

	/* ONE-ERROR DISAGREE case: primary ALLOW, second unreachable -> DISAGREE, second ERROR. */
	xc_fixture_ud p_ok = { .body = "ALLOW", .source = "lanschool-nsw-demo", .is_nsw = 1 };
	xc_fixture_ud s_err = { .body = NULL, .source = "lanschool-nsw-b", .is_nsw = 1 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("lanschool", &pri_ops, &p_ok,
	                                             "lanschool_b", &sec_ops, &s_err,
	                                             "https://example.com/", "example.com", &xc),
	         0, "nsw xc one-err rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_ALLOW, "nsw xc one-err primary verdict");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_ERROR, "nsw xc one-err second verdict");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_DISAGREE, "nsw xc one-err agreement is DISAGREE");
	CHECK_EQ(xc.agrees, 0, "nsw xc one-err agrees flag");
	CHECK_EQ(xc.disagrees, 1, "nsw xc one-err disagrees flag");
	CHECK_STR(holt_fp_crosscheck_agreement_name(xc.agreement), "disagree",
	          "nsw xc one-err agreement name");

	/* BOTH-ERROR case: both routes unreachable -> ERROR, never ALLOW. */
	xc_fixture_ud p_err = { .body = NULL, .source = "lanschool-nsw-demo", .is_nsw = 1 };
	memset(&xc, 0, sizeof(xc));
	CHECK_EQ(holt_fp_secondtenant_crosscheck_ops("lanschool", &pri_ops, &p_err,
	                                             "lanschool_b", &sec_ops, &s_err,
	                                             "https://example.com/", "example.com", &xc),
	         0, "nsw xc both-err rc");
	CHECK_EQ(xc.primary.verdict, HOLT_VERDICT_ERROR, "nsw xc both-err primary verdict is ERROR");
	CHECK_EQ(xc.second.verdict, HOLT_VERDICT_ERROR, "nsw xc both-err second verdict is ERROR");
	CHECK_EQ(xc.agreement, HOLT_CROSSCHECK_ERROR, "nsw xc both-err agreement is ERROR");
	CHECK_EQ(xc.agrees, 0, "nsw xc both-err agrees is 0");
	CHECK_EQ(xc.disagrees, 0, "nsw xc both-err disagrees is 0");
	CHECK_STR(holt_fp_crosscheck_agreement_name(xc.agreement), "error", "nsw xc both-err name");
}
#endif

static void test_lanschool_arbitrary_group_id(holt_filter_engine *eng) {
#ifdef HOLT_HAVE_CURL
	run_lanschool_arbitrary_gid(eng, "1234567890", "ALLOW", HOLT_VERDICT_ALLOW, "Allowed");
	run_lanschool_arbitrary_gid(eng, "42", "BLOCK &cat=23", HOLT_VERDICT_BLOCK, "Pornography");
#else
	(void)eng;
#endif
}

int main(void) {
	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "holt_filter_engine_new");
	if (eng) {
		int reg = holt_filter_install_live_probes(eng);
		CHECK(reg > 0, "holt_filter_install_live_probes registered probes");
		test_aristotle_second_tenant(eng);
		test_contentkeeper_reu_parser();
		test_deledao_default_auth();
		test_lanschool_arbitrary_group_id(eng);
#ifdef HOLT_HAVE_CURL
		test_iboss_c_entry();
		test_linewize_nz_entry();
		test_blocksi_v2_entry();
		test_contentkeeper_sync_entries();
		test_securly_squid_and_registry_count();
		test_staged_meta_iboss_c();
		test_staged_meta_linewize_nz();
		test_staged_meta_blocksi_v2();
		test_staged_meta_contentkeeper_c();
		test_staged_netsweeper_demo();
		test_crosscheck_contentkeeper(eng);
		test_crosscheck_netsweeper(eng);
#endif
		holt_filter_engine_free(eng);
	}

	printf("test_filter_secondtenant: %d checks, %d failures\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
