/*
 * tests/c/test_filter_offline_registration.c - Conditional registration and
 * default-path tests for file-backed offline filter probes.
 */
#include "holt/filter_check.h"
#include "holt/filter_creds.h"
#include "filter_probe_securly_pmatch.h"
#include "filter_probe_smoothwall_iwf_ctiru.h"
#include "filter_probe_securly_iwf.h"
#include "filter_probe_gaggle_easylist.h"
#include "filter_probe_gaggle_rules.h"
#include "filter_probe_securly_non_cipa.h"
#include "filter_probe_ut1_toulouse.h"
#include "filter_probe_dnsbl_feeds.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_failed = 0;

#define CHECK(cond, msg)                                                                          \
	do {                                                                                          \
		if (!(cond)) {                                                                            \
			fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg);                       \
			g_failed++;                                                                           \
		}                                                                                         \
	} while (0)

static int write_bytes(const char *path, const void *data, size_t len) {
	FILE *fp = fopen(path, "wb");
	if (!fp) return -1;
	size_t w = fwrite(data, 1, len, fp);
	fclose(fp);
	return (w == len) ? 0 : -1;
}

int main(void) {
	char tmpdir[] = "/tmp/holt-offline-reg-XXXXXX";
	CHECK(mkdtemp(tmpdir) != NULL, "mkdtemp");

	char missing_path[256];
	snprintf(missing_path, sizeof(missing_path), "%s/does-not-exist", tmpdir);

	/* 1. Missing paths must refuse registration (return 1) so catalog stays honest. */
	setenv("HOLT_SECURLY_PMATCH_FILE", missing_path, 1);
	setenv("HOLT_SMOOTHWALL_ASSETS_DIR", missing_path, 1);
	setenv("HOLT_SECURLY_IWF_FILE", missing_path, 1);
	setenv("HOLT_GAGGLE_EASYLIST_FILE", missing_path, 1);
	setenv("HOLT_GAGGLE_RULES_DIR", missing_path, 1);
	setenv("HOLT_SECURLY_NON_CIPA_FILE", missing_path, 1);
	setenv("HOLT_UT1_FEED_DIR", missing_path, 1);
	setenv("HOLT_DNSBL_FEED_DIR", missing_path, 1);

	holt_filter_engine *eng = holt_filter_engine_new(NULL);
	CHECK(eng != NULL, "create engine");
	CHECK(holt_fp_securly_pmatch_register(eng) == 1, "securly-pmatch skips when missing");
	CHECK(holt_fp_smoothwall_iwf_ctiru_register(eng) == 1, "smoothwall-iwf-ctiru skips when missing");
	CHECK(holt_fp_securly_iwf_register(eng) == 1, "securly-iwf skips when missing");
	CHECK(holt_fp_gaggle_easylist_register(eng) == 1, "gaggle-easylist skips when missing");
	CHECK(holt_fp_gaggle_rules_register(eng) == 1, "gaggle-rules skips when missing");
	CHECK(holt_fp_securly_non_cipa_register(eng) == 1, "securly-non-cipa skips when missing");
	CHECK(holt_fp_ut1_toulouse_register(eng) == 1, "ut1-toulouse skips when missing");
	CHECK(holt_fp_dnsbl_feeds_register(eng) == 1, "dnsbl-feeds skips when missing");

	/* 2. Unexported engine.bin header must also be rejected by gaggle-easylist. */
	char eng_bin_path[256];
	snprintf(eng_bin_path, sizeof(eng_bin_path), "%s/engine.bin", tmpdir);
	unsigned char bin_hdr[16] = { 0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	                              0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48 };
	CHECK(write_bytes(eng_bin_path, bin_hdr, sizeof(bin_hdr)) == 0, "write fake engine.bin");
	setenv("HOLT_GAGGLE_EASYLIST_FILE", eng_bin_path, 1);
	CHECK(holt_fp_gaggle_easylist_register(eng) == 1, "gaggle-easylist rejects engine.bin");

	/* 3. Valid staged files register and return real BLOCK/ALLOW verdicts (never UNKNOWN). */
	char pmatch_path[256];
	snprintf(pmatch_path, sizeof(pmatch_path), "%s/pmatch.json", tmpdir);
	const char *pmatch_json = "{\"Bully\":[\"mean phrase\"],\"Grief\":[],\"Violence\":[\"weapon guide\"]}";
	CHECK(write_bytes(pmatch_path, pmatch_json, strlen(pmatch_json)) == 0, "write pmatch.json");
	setenv("HOLT_SECURLY_PMATCH_FILE", pmatch_path, 1);
	CHECK(holt_fp_securly_pmatch_register(eng) == 0, "securly-pmatch registers when file exists");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_check(NULL, NULL, "https://search.example/?q=weapon guide", "search.example", &r) == 0, "pmatch check");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "pmatch blocks weapon guide");

	/* Smoothwall assets dir with iwflist.json. */
	char sw_dir[256], sw_iwf[300], blocked_sha1[41];
	snprintf(sw_dir, sizeof(sw_dir), "%s/sw", tmpdir);
	CHECK(mkdir(sw_dir, 0700) == 0, "mkdir sw");
	CHECK(holt_fp_securly_sha1_host("bad.iwf.test", blocked_sha1) == 0, "sha1 bad.iwf.test");
	snprintf(sw_iwf, sizeof(sw_iwf), "%s/iwflist.json", sw_dir);
	char sw_json[128];
	snprintf(sw_json, sizeof(sw_json), "[\"%s\"]", blocked_sha1);
	CHECK(write_bytes(sw_iwf, sw_json, strlen(sw_json)) == 0, "write iwflist.json");
	setenv("HOLT_SMOOTHWALL_ASSETS_DIR", sw_dir, 1);
	CHECK(holt_fp_smoothwall_iwf_ctiru_register(eng) == 0, "smoothwall registers when iwflist exists");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_smoothwall_iwf_ctiru_check(NULL, NULL, "https://bad.iwf.test/", "bad.iwf.test", &r) == 0, "smoothwall check");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "smoothwall blocks sha1");

	/* Securly IWF 41-byte single-SHA1 file (matches edge iwf-encode.txt shape). */
	char iwf_path[256], iwf_line[44];
	snprintf(iwf_path, sizeof(iwf_path), "%s/iwf-encode.txt", tmpdir);
	snprintf(iwf_line, sizeof(iwf_line), "%s\n", blocked_sha1);
	CHECK(write_bytes(iwf_path, iwf_line, strlen(iwf_line)) == 0, "write iwf-encode.txt");
	setenv("HOLT_SECURLY_IWF_FILE", iwf_path, 1);
	CHECK(holt_fp_securly_iwf_register(eng) == 0, "securly-iwf registers on 41-byte sha1 file");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_iwf_check(NULL, NULL, "https://bad.iwf.test/", "bad.iwf.test", &r) == 0, "iwf hit");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "iwf blocks matching sha1");
	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_iwf_check(NULL, NULL, "https://clean.test/", "clean.test", &r) == 0, "iwf miss");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "iwf allows non-matching host");

	/* Gaggle EasyList text rules. */
	char easy_path[256];
	snprintf(easy_path, sizeof(easy_path), "%s/easylist.txt", tmpdir);
	const char *easy_txt = "||ads.example.test^\n";
	CHECK(write_bytes(easy_path, easy_txt, strlen(easy_txt)) == 0, "write easylist.txt");
	setenv("HOLT_GAGGLE_EASYLIST_FILE", easy_path, 1);
	CHECK(holt_fp_gaggle_easylist_register(eng) == 0, "gaggle-easylist registers on text rules");

	/* Gaggle DNR rules dir. */
	char gr_dir[256], gr_games[300];
	snprintf(gr_dir, sizeof(gr_dir), "%s/gr", tmpdir);
	CHECK(mkdir(gr_dir, 0700) == 0, "mkdir gr");
	snprintf(gr_games, sizeof(gr_games), "%s/games.json", gr_dir);
	const char *gr_json = "[{\"condition\":{\"urlFilter\":\"||coolmath.test^\"}}]";
	CHECK(write_bytes(gr_games, gr_json, strlen(gr_json)) == 0, "write games.json");
	setenv("HOLT_GAGGLE_RULES_DIR", gr_dir, 1);
	CHECK(holt_fp_gaggle_rules_register(eng) == 0, "gaggle-rules registers when games.json exists");

	/* Securly Non-CIPA file. */
	char nc_path[256], nc_line[64];
	snprintf(nc_path, sizeof(nc_path), "%s/non-cipa-encode.txt", tmpdir);
	snprintf(nc_line, sizeof(nc_line), "%s,8\n", blocked_sha1);
	CHECK(write_bytes(nc_path, nc_line, strlen(nc_line)) == 0, "write non-cipa-encode.txt");
	setenv("HOLT_SECURLY_NON_CIPA_FILE", nc_path, 1);
	CHECK(holt_fp_securly_non_cipa_register(eng) == 0, "securly-non-cipa registers when file exists");

	/* 4. Default path constants match edge layout. */
	CHECK(strcmp(HOLT_SECURLY_PMATCH_DEFAULT_PATH, "/opt/holt/extensions/securly/pmatch.json") == 0,
	      "pmatch default path");
	CHECK(strcmp(HOLT_SMOOTHWALL_ASSETS_DEFAULT_DIR,
	             "/opt/holt/extensions/smoothwall/mini-blocklist-data/assets") == 0,
	      "smoothwall assets default dir");
	CHECK(strcmp(HOLT_SECURLY_IWF_DEFAULT_PATH, "/opt/holt/extensions/securly/iwf-encode.txt") == 0,
	      "securly iwf default path");

	holt_filter_engine_free(eng);

	/* Cleanup temp files. */
	unlink(eng_bin_path);
	unlink(pmatch_path);
	unlink(sw_iwf);
	rmdir(sw_dir);
	unlink(iwf_path);
	unlink(easy_path);
	unlink(gr_games);
	rmdir(gr_dir);
	unlink(nc_path);
	rmdir(tmpdir);

	printf("test_filter_offline_registration: %s\n", g_failed ? "FAIL" : "PASS");
	return g_failed ? 1 : 0;
}
