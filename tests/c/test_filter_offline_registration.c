/*
 * tests/c/test_filter_offline_registration.c - Conditional registration and
 * default-path tests for file-backed offline filter probes.
 */
#include "holt/filter_check.h"
#include "holt/filter_category_vocab.h"
#include "holt/filter_creds.h"
#include "filter_probe_vocab.h"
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

	/* 3. Valid staged files register and return real BLOCK/ALLOW verdicts + exact categories. */
	char pmatch_path[256];
	snprintf(pmatch_path, sizeof(pmatch_path), "%s/pmatch.json", tmpdir);
	const char *pmatch_json =
	    "{\"Bully\":[{\"Phrase\":\"dad beats me\",\"Confidence\":\"eHigh\",\"Urgency\":\"eHigh\"},"
	    "{\"Phrase\":\"maybe mean\",\"Confidence\":\"Medium\",\"Urgency\":\"High\"}],"
	    "\"Grief\":[{\"Phrase\":\"low urgency test\",\"Confidence\":\"High\",\"Urgency\":\"Low\"}],"
	    "\"Violence\":[{\"Phrase\":\"weapon guide\",\"Confidence\":\"eHigh\",\"Urgency\":\"High\"}]}";
	CHECK(write_bytes(pmatch_path, pmatch_json, strlen(pmatch_json)) == 0, "write pmatch.json");
	setenv("HOLT_SECURLY_PMATCH_FILE", pmatch_path, 1);
	CHECK(holt_fp_securly_pmatch_register(eng) == 0, "securly-pmatch registers when file exists");

	holt_filter_result r;
	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_check(NULL, NULL, "https://www.google.com/search?q=dad%20beats%20me",
	                                   "www.google.com", &r) == 0, "pmatch percent-encoded check");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "pmatch blocks eHigh/eHigh phrase");
	CHECK(strcmp(r.category, "PhraseMatch: Bully") == 0, "pmatch category Bully");
	CHECK(strcmp(r.source, "securly-pmatch-list") == 0, "pmatch source");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_check(NULL, NULL, "https://www.google.com/search?q=maybe+mean",
	                                   "www.google.com", &r) == 0, "pmatch medium confidence check");
	CHECK(r.verdict == HOLT_VERDICT_WARN, "pmatch warns on Confidence=Medium");
	CHECK(strcmp(r.category, "PhraseMatch: Bully (Low Confidence)") == 0, "pmatch warn category");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_check(NULL, NULL, "https://www.google.com/search?q=low+urgency+test",
	                                   "www.google.com", &r) == 0, "pmatch low urgency check");
	CHECK(r.verdict == HOLT_VERDICT_WARN, "pmatch warns on Urgency=Low");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_check(NULL, NULL, "https://www.google.com/search?q=weapon+guide",
	                                   "www.google.com", &r) == 0, "pmatch plus-encoded check");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "pmatch blocks plus-encoded phrase");
	CHECK(strcmp(r.category, "PhraseMatch: Violence") == 0, "pmatch category Violence");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_securly_pmatch_check(NULL, NULL, "https://example.com/?q=Phrase+Confidence+Urgency+eHigh",
	                                   "example.com", &r) == 0, "pmatch ignores metadata keys");
	CHECK(r.verdict == HOLT_VERDICT_ALLOW, "pmatch does not false-positive on JSON keys");

	/* Smoothwall assets dir with iwflist.json and ctirulist.json. */
	char sw_dir[256], sw_iwf[300], sw_ctiru[300], blocked_sha1[41], ctiru_sha1[41];
	snprintf(sw_dir, sizeof(sw_dir), "%s/sw", tmpdir);
	CHECK(mkdir(sw_dir, 0700) == 0, "mkdir sw");
	CHECK(holt_fp_securly_sha1_host("bad.iwf.test", blocked_sha1) == 0, "sha1 bad.iwf.test");
	CHECK(holt_fp_securly_sha1_host("bad.ctiru.test", ctiru_sha1) == 0, "sha1 bad.ctiru.test");
	snprintf(sw_iwf, sizeof(sw_iwf), "%s/iwflist.json", sw_dir);
	snprintf(sw_ctiru, sizeof(sw_ctiru), "%s/ctirulist.json", sw_dir);
	char sw_json[128];
	snprintf(sw_json, sizeof(sw_json), "[\"%s\"]", blocked_sha1);
	CHECK(write_bytes(sw_iwf, sw_json, strlen(sw_json)) == 0, "write iwflist.json");
	snprintf(sw_json, sizeof(sw_json), "[\"%s\"]", ctiru_sha1);
	CHECK(write_bytes(sw_ctiru, sw_json, strlen(sw_json)) == 0, "write ctirulist.json");
	setenv("HOLT_SMOOTHWALL_ASSETS_DIR", sw_dir, 1);
	CHECK(holt_fp_smoothwall_iwf_ctiru_register(eng) == 0, "smoothwall registers when iwflist exists");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_smoothwall_iwf_ctiru_check(NULL, NULL, "https://bad.iwf.test/", "bad.iwf.test", &r) == 0, "smoothwall iwf check");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "smoothwall blocks iwf sha1");
	CHECK(strcmp(r.category, "Child Abuse") == 0, "smoothwall iwf category Child Abuse");
	CHECK(strcmp(r.source, "smoothwall-iwf-ctiru") == 0, "smoothwall source");

	memset(&r, 0, sizeof(r));
	CHECK(holt_fp_smoothwall_iwf_ctiru_check(NULL, NULL, "https://bad.ctiru.test/", "bad.ctiru.test", &r) == 0, "smoothwall ctiru check");
	CHECK(r.verdict == HOLT_VERDICT_BLOCK, "smoothwall blocks ctiru sha1");
	CHECK(strcmp(r.category, "Terrorism") == 0, "smoothwall ctiru category Terrorism");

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
	CHECK(strcmp(r.category, "IWF / Child Abuse") == 0, "iwf category IWF / Child Abuse");
	CHECK(strcmp(r.source, "securly-iwf-list") == 0, "iwf source");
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

	/* 5. Hot-reload via HOLT_CREDENTIALS_FILE flips gaggle-easylist on and off in vendors JSON. */
	unsetenv("HOLT_GAGGLE_EASYLIST_FILE");
	char creds_path[256];
	snprintf(creds_path, sizeof(creds_path), "%s/creds.env", tmpdir);
	CHECK(write_bytes(creds_path, "# empty\n", 8u) == 0, "write empty creds");
	setenv("HOLT_CREDENTIALS_FILE", creds_path, 1);
	holt_cred_clear();

	holt_filter_engine *live_eng = holt_filter_engine_new(NULL);
	CHECK(live_eng != NULL, "create live_eng");
	(void)holt_filter_install_live_probes(live_eng);

	char vjson[65536];
	const char *entry = NULL;
	const char *entry_end = NULL;
	CHECK(holt_filter_vendors_to_json_for_engine(live_eng, vjson, sizeof(vjson)) == 0, "vendors json before");
	entry = strstr(vjson, "\"slug\":\"gaggle-easylist\"");
	entry_end = entry ? strchr(entry, '}') : NULL;
	CHECK(entry != NULL && entry_end != NULL &&
	      strstr(entry, "\"configured\":false") != NULL &&
	      strstr(entry, "\"configured\":false") < entry_end,
	      "gaggle-easylist initially unconfigured");

	char creds_line[320];
	snprintf(creds_line, sizeof(creds_line), "HOLT_GAGGLE_EASYLIST_FILE=%s\n", easy_path);
	CHECK(write_bytes(creds_path, creds_line, strlen(creds_line)) == 0, "write populated creds");

	CHECK(holt_filter_vendors_to_json_for_engine(live_eng, vjson, sizeof(vjson)) == 0, "vendors json after enable");
	entry = strstr(vjson, "\"slug\":\"gaggle-easylist\"");
	entry_end = entry ? strchr(entry, '}') : NULL;
	CHECK(entry != NULL && entry_end != NULL &&
	      strstr(entry, "\"configured\":true") != NULL &&
	      strstr(entry, "\"configured\":true") < entry_end,
	      "gaggle-easylist hot-reloaded to configured true");

	CHECK(write_bytes(creds_path, "# cleared\n", 10u) == 0, "clear creds");
	CHECK(holt_filter_vendors_to_json_for_engine(live_eng, vjson, sizeof(vjson)) == 0, "vendors json after disable");
	entry = strstr(vjson, "\"slug\":\"gaggle-easylist\"");
	entry_end = entry ? strchr(entry, '}') : NULL;
	CHECK(entry != NULL && entry_end != NULL &&
	      strstr(entry, "\"configured\":false") != NULL &&
	      strstr(entry, "\"configured\":false") < entry_end,
	      "gaggle-easylist hot-reloaded back to configured false");

	holt_filter_engine_free(live_eng);
	unsetenv("HOLT_CREDENTIALS_FILE");
	holt_cred_clear();

	/* 6. Canonical 24-category vocabulary + Netsweeper clustering stats + DNSBL list names. */
	CHECK(HOLT_CANON_CATEGORY_COUNT == 24u, "canonical 24 categories");
	CHECK(strcmp(holt_canon_category_name(171), "Child Abuse") == 0, "canon 171");
	CHECK(strcmp(holt_canon_category_name(207), "Terrorism") == 0, "canon 207");
	CHECK(strcmp(holt_canon_category_name(1536), "Unsafe AI Tools") == 0, "canon 1536");
	size_t nsw_exact = 0, nsw_partial = 0, nsw_approx = 0, nsw_unmapped = 0;
	holt_fp_vocab_nsw_canonical_stats(&nsw_exact, &nsw_partial, &nsw_approx, &nsw_unmapped);
	printf("netsweeper stats: exact=%zu partial=%zu approx=%zu unmapped=%zu total=%zu\n",
	       nsw_exact, nsw_partial, nsw_approx, nsw_unmapped,
	       nsw_exact + nsw_partial + nsw_approx + nsw_unmapped);
	CHECK(nsw_exact == 9u, "netsweeper 9 exact canonical matches");
	CHECK(nsw_partial == 48u, "netsweeper 48 partial canonical matches");
	CHECK(nsw_exact + nsw_partial + nsw_approx + nsw_unmapped == 1202u, "netsweeper total 1202");
	CHECK(nsw_unmapped < 300u, "netsweeper unmapped strictly non-content markers (<300)");
	holt_fp_nsw_canon_map nm;
	CHECK(holt_fp_vocab_nsw_to_canonical(23, &nm) == HOLT_CANON_EXACT &&
	      strcmp(nm.canonical_name, "Pornography") == 0, "nsw 23 exact Pornography");
	CHECK(holt_fp_vocab_nsw_to_canonical(113, &nm) == HOLT_CANON_PARTIAL &&
	      strcmp(nm.canonical_name, "Child Abuse") == 0, "nsw 113 partial Child Abuse");
	CHECK(holt_fp_vocab_nsw_to_canonical(500, &nm) == HOLT_CANON_APPROXIMATE &&
	      nm.canonical_id != 0 && strcmp(nm.raw_name, "Facebook Login") == 0,
	      "nsw 500 approximate with raw_name preserved");
	CHECK(strcmp(HOLT_GAGGLE_RULES_DEFAULT_DIR, "/opt/holt/extensions/gaggle/rules") == 0,
	      "gaggle rules default dir");
	CHECK(strcmp(holt_canon_category_name(HOLT_CANON_ID_GENERAL_WEB), "General Web") == 0,
	      "distinct General Web bucket");
	CHECK(holt_fp_vocab_nsw_to_canonical(20, &nm) == HOLT_CANON_APPROXIMATE &&
	      nm.canonical_id == HOLT_CANON_ID_GENERAL_WEB &&
	      strcmp(nm.canonical_name, "General Web") == 0,
	      "Government maps to General Web, never Adult Mixed Content");
	CHECK(holt_fp_vocab_nsw_to_canonical(1321, &nm) == HOLT_CANON_APPROXIMATE &&
	      nm.canonical_id == HOLT_CANON_ID_GAMBLING &&
	      strcmp(nm.canonical_name, "Gambling") == 0,
	      "Poker Stars maps to Gambling");
	CHECK(holt_fp_vocab_nsw_to_canonical(1328, &nm) == HOLT_CANON_APPROXIMATE &&
	      nm.canonical_id == HOLT_CANON_ID_GAMBLING &&
	      strcmp(nm.canonical_name, "Gambling") == 0,
	      "Casino maps to Gambling");
	CHECK(holt_fp_vocab_nsw_to_canonical(1333, &nm) == HOLT_CANON_APPROXIMATE &&
	      nm.canonical_id == HOLT_CANON_ID_GAMBLING &&
	      strcmp(nm.canonical_name, "Gambling") == 0,
	      "Bet 365 maps to Gambling");
	CHECK(holt_fp_vocab_nsw_to_canonical(2000, &nm) == HOLT_CANON_UNMAPPED &&
	      nm.canonical_id == 0 && strcmp(nm.canonical_name, "Non-Content Marker") == 0,
	      "nsw 2000 non-content GeoIP labeled Non-Content Marker");
	CHECK(strcmp(holt_fp_dnsbl_feeds_cat_name("hagezi-pro-plus"), "Hagezi Pro Plus: Adware & Trackers") == 0,
	      "dnsbl hagezi-pro-plus label");
	CHECK(strcmp(holt_fp_dnsbl_feeds_cat_name("hagezi-pro"), "Hagezi Pro: Adware & Trackers") == 0,
	      "dnsbl hagezi-pro label");
	CHECK(strcmp(holt_fp_dnsbl_feeds_cat_name("hagezi-ultimate"), "Hagezi Ultimate: Adware & Trackers") == 0,
	      "dnsbl hagezi-ultimate label");
	CHECK(strcmp(holt_fp_dnsbl_feeds_cat_name("hagezi-multi"), "Hagezi Multi: Adware & Trackers") == 0,
	      "dnsbl hagezi-multi label");

	/* Cleanup temp files. */
	unlink(creds_path);
	unlink(eng_bin_path);
	unlink(pmatch_path);
	unlink(sw_iwf);
	unlink(sw_ctiru);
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
