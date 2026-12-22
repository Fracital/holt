# K-12 school filter and archive gap wiring plan

Master C11 implementation plan for the Main Worker (`92ad62c2`). Combines the 11 archive-backed candidates from `tooling/scratch/filters/WIRING.md` (Phase A) followed by the 5 K-12 school filter research gaps from `docs/school-filters-research.md` (Phase B), plus the audit of existing probes that still emit raw numeric category IDs.

## Shared catalog and build edits

Apply these shared edits in lockstep as Phase A and Phase B probes are wired:

1. `include/holt/filter_check.h`:
   - Phase A adds 9 new standalone probe slugs (`securly_non_cipa`, `securly_iwf`, `securly_pmatch`, `smoothwall_iwf_ctiru`, `gaggle_rules`, `gaggle_easylist`, `dnsfilter_doh`, `cisco_umbrella_doh`, `fortiguard_vrquery`; the other two Phase A items extend existing `smoothwall-mini` and `sophos-sxl4` in place).
   - Phase B adds 5 new primary vendor catalog slugs (`ut1-toulouse`, `dnsbl-feeds`, `forcepoint`, `akamai-sia`, `netspark`).
   - Note on registration scope:
     - Register the 9 Phase A archive sub-probes either via `holt_fp_secondtenant_register()` (matching `securly_cipa`, `linewize_fallback`, and `netsupport_ctiru` at `src/c/filter_vendor_probes.c:6560-6597`, which keeps `HOLT_FILTER_VENDOR_COUNT` at `82` for Phase A) OR as primary rows in `g_vendors[]`.
     - Register the 5 Phase B new vendors as primary rows in `g_vendors[]`, bumping `#define HOLT_FILTER_VENDOR_COUNT 82` to `#define HOLT_FILTER_VENDOR_COUNT 87` and appending to `enum holt_filter_vendor` (after `HOLT_FV_CLEANBROWSING_ADULT_DOH`):
       ```c
       	HOLT_FV_UT1_TOULOUSE,
       	HOLT_FV_DNSBL_FEEDS,
       	HOLT_FV_FORCEPOINT,
       	HOLT_FV_AKAMAI_SIA,
       	HOLT_FV_NETSPARK
       ```

2. `src/c/filter_check.c`:
   - Append the five Phase B rows to `static const holt_filter_vendor_info g_vendors[HOLT_FILTER_VENDOR_COUNT]`:
     ```c
     	{ HOLT_FV_UT1_TOULOUSE,           "ut1-toulouse",         "UT1 Toulouse",            "Check against UT1 Toulouse SquidGuard pack", 0, 1 },
     	{ HOLT_FV_DNSBL_FEEDS,            "dnsbl-feeds",          "District DNSBL Feeds",    "Check against StevenBlack/OISD/HaGeZi DNSBL feeds", 0, 1 },
     	{ HOLT_FV_FORCEPOINT,             "forcepoint",           "Forcepoint (Websense)",   "Check against Forcepoint URL Database", 0, 1 },
     	{ HOLT_FV_AKAMAI_SIA,             "akamai-sia",           "Akamai SIA/ETP",          "Check against Akamai Secure Internet Access", 0, 1 },
     	{ HOLT_FV_NETSPARK,               "netspark",             "NetSpark Mobile",         "Check against NetSpark dynamic content filter", 0, 1 }
     ```
   - Add `unconfigured_reason_for_slug()` branches (around line 2186):
     ```c
     	if (strcmp(slug, "ut1-toulouse") == 0) {
     		return "Needs offline UT1 .idx files in HOLT_FEED_INDEX_DIR (default /var/lib/holt/feeds); run tooling/feeds_index.py";
     	}
     	if (strcmp(slug, "dnsbl-feeds") == 0) {
     		return "Needs offline DNSBL .idx files in HOLT_FEED_INDEX_DIR (default /var/lib/holt/feeds); run tooling/feeds_index.py";
     	}
     	if (strcmp(slug, "forcepoint") == 0) {
     		return "Needs HOLT_FORCEPOINT_API_URL and HOLT_FORCEPOINT_API_KEY (Forcepoint URL Database API; sitelookup.forcepoint.com NXDOMAIN)";
     	}
     	if (strcmp(slug, "akamai-sia") == 0) {
     		return "Needs HOLT_AKAMAI_SIA_HOST, HOLT_AKAMAI_SIA_CLIENT_TOKEN, HOLT_AKAMAI_SIA_CLIENT_SECRET, HOLT_AKAMAI_SIA_ACCESS_TOKEN (Akamai EdgeGrid SIA/ETP API)";
     	}
     	if (strcmp(slug, "netspark") == 0) {
     		return "Needs HOLT_NETSPARK_API_URL and HOLT_NETSPARK_API_KEY (NetSpark dynamic content inspection API)";
     	}
     ```

3. `CMakeLists.txt`:
   - Add to `HOLT_CORE_SOURCES`:
     ```cmake
       src/c/filter_probe_securly_ext.c
       src/c/filter_probe_smoothwall_ext.c
       src/c/filter_probe_gaggle_rules.c
       src/c/filter_probe_dnsfilter_doh.c
       src/c/filter_probe_cisco_umbrella_doh.c
       src/c/filter_probe_fortiguard_vr.c
       src/c/filter_probe_ut1_toulouse.c
       src/c/filter_probe_dnsbl_feeds.c
       src/c/filter_probe_forcepoint.c
       src/c/filter_probe_akamai_sia.c
       src/c/filter_probe_netspark.c
     ```
   - Add to `HOLT_TESTS`:
     ```cmake
         test_filter_securly_ext
         test_filter_smoothwall_ext
         test_filter_gaggle_rules
         test_filter_dnsfilter_doh
         test_filter_cisco_umbrella_doh
         test_filter_fortiguard_vr
         test_filter_ut1_toulouse
         test_filter_dnsbl_feeds
         test_filter_forcepoint
         test_filter_akamai_sia
         test_filter_netspark
     ```

4. `src/c/filter_vendor_probes.c`:
   - Add `#include` directives alongside lines 40-65 for every new `filter_probe_*.h` header listed above.
   - Add registration calls inside `holt_filter_register_default_probes()` (lines 6344-6598) in the exact order below.

---

## Phase A: Archive-backed candidates (in wiring order)

### A1. `securly_non_cipa` (Securly Non-CIPA SHA-1 Blocklist)
- **Files**: `src/c/filter_probe_securly_ext.h`, `src/c/filter_probe_securly_ext.c` (groups A1, A2, A3)
- **Public URL / local path**: `http://cdn1.securly.com/non-cipa-encode.txt` (cached locally via `HOLT_SECURLY_NON_CIPA_PATH`, default `/var/lib/holt/feeds/securly-non-cipa.txt`).
- **Env / auth**: None required (`auth = "none"`).
- **Registration in `src/c/filter_vendor_probes.c`** (alongside `securly_cipa_st` at line 6560):
  ```c
  	static const holt_fp_secondtenant_entry securly_non_cipa_st = {
  		.slug = "securly_non_cipa",
  		.primary_slug = "securly",
  		.display_name = "Securly Non-CIPA",
  		.ops = {
  			.name = "securly-non-cipa",
  			.auth = "none",
  			.check = holt_fp_securly_non_cipa_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&securly_non_cipa_st);
  ```
- **Category mapping** (`securly-for-chromebooks-legacy/unpacked/securly.min.js`, char 15891): lowercase host, strip leading `www.`, SHA-1 hex lookup in `<sha1>,<bitmask>` lines: bit 3 (`8`) -> `"Pornography"`, bit 4 (`16`) -> `"Drugs"`, bit 5 (`32`) -> `"Gambling"`. Join multiple bits with `", "`.
- **CTest**: `tests/c/test_filter_securly_ext.c` (`test_securly_non_cipa_bitmask()`, `test_securly_www_strip()`).

### A2. `securly_iwf` (Securly IWF SHA-1 Blocklist)
- **Files**: `src/c/filter_probe_securly_ext.h`, `src/c/filter_probe_securly_ext.c`
- **Public URL / local path**: `http://cdn1.securly.com/iwf-encode.txt` (cached locally via `HOLT_SECURLY_IWF_PATH`, default `/var/lib/holt/feeds/securly-iwf.txt`).
- **Env / auth**: None required (`auth = "none"`).
- **Registration in `src/c/filter_vendor_probes.c`**:
  ```c
  	static const holt_fp_secondtenant_entry securly_iwf_st = {
  		.slug = "securly_iwf",
  		.primary_slug = "securly",
  		.display_name = "Securly IWF",
  		.ops = {
  			.name = "securly-iwf",
  			.auth = "none",
  			.check = holt_fp_securly_iwf_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&securly_iwf_st);
  ```
- **Category mapping**: 40-char lowercase SHA-1 set membership -> `HOLT_VERDICT_BLOCK`, `"IWF / Child Abuse"`.
- **CTest**: `tests/c/test_filter_securly_ext.c` (`test_securly_iwf_hit_and_miss()`).

### A3. `securly_pmatch` (Securly AES-Encrypted Phrase Match List)
- **Files**: `src/c/filter_probe_securly_ext.h`, `src/c/filter_probe_securly_ext.c`
- **Public URL / local path**: `http://cdn1.securly.com/pmatch.json` (cached via `HOLT_SECURLY_PMATCH_PATH`).
- **Env / auth**: None required (`auth = "none"`); requires `HOLT_HAVE_OPENSSL_CRYPTO` for OpenSSL `Salted__` EVP_BytesToKey MD5 + AES-256-CBC decryption with passphrase `"SeCuRlY@321$"`.
- **Registration in `src/c/filter_vendor_probes.c`**:
  ```c
  	static const holt_fp_secondtenant_entry securly_pmatch_st = {
  		.slug = "securly_pmatch",
  		.primary_slug = "securly",
  		.display_name = "Securly Phrase Match",
  		.ops = {
  			.name = "securly-pmatch",
  			.auth = "none",
  			.check = holt_fp_securly_pmatch_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&securly_pmatch_st);
  ```
- **Category mapping**: Decrypted JSON keys `Bully`, `Grief`, `Violence` -> `HOLT_VERDICT_WARN` / `HOLT_VERDICT_BLOCK` with `"Safety Phrase (<key>)"`.
- **CTest**: `tests/c/test_filter_securly_ext.c` (`test_securly_pmatch_decrypt_and_match()`).

### A4. `smoothwall_iwf_ctiru` (Smoothwall IWF, CTIRU, Regex, Video IDs)
- **Files**: `src/c/filter_probe_smoothwall_ext.h`, `src/c/filter_probe_smoothwall_ext.c`
- **Local path**: `HOLT_SMOOTHWALL_ASSETS_DIR` (default `/opt/holt/extensions/smoothwall/mini-blocklist-data/assets`), reading double-encoded JSON files `iwflist.json` (11,106 SHA-1s), `ctirulist.json` (15,060 SHA-1s), `regexpurls.json`, `videoids.json` (54 entries).
- **Env / auth**: None required (`auth = "none"`).
- **Registration in `src/c/filter_vendor_probes.c`**:
  ```c
  	static const holt_fp_secondtenant_entry smoothwall_iwf_ctiru_st = {
  		.slug = "smoothwall_iwf_ctiru",
  		.primary_slug = "smoothwall",
  		.display_name = "Smoothwall IWF/CTIRU",
  		.ops = {
  			.name = "smoothwall-iwf-ctiru",
  			.auth = "none",
  			.check = holt_fp_smoothwall_iwf_ctiru_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&smoothwall_iwf_ctiru_st);
  ```
- **Category mapping**: `iwflist.json` hit -> ID `171` (`Child Abuse`); `ctirulist.json` hit -> ID `207` (`Terrorism`).
- **CTest**: `tests/c/test_filter_smoothwall_ext.c` (`test_smoothwall_iwf_hit()`, `test_smoothwall_ctiru_hit()`, `test_smoothwall_double_json_decode()`).

### A5. Smoothwall 24-category taxonomy extension (`smoothwall-mini` upgrade)
- **File edited**: `src/c/filter_vendor_probes.c` (around line 5676 in `smoothwall_probe_check`) + helper in `src/c/filter_probe_smoothwall_ext.c`.
- **Local path**: `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/categorydata.json` and `removetags.json` (1,909 reversed-domain exception entries like `"ac.adanac.|9"`).
- **Category mapping (exact 24 IDs)**:
  `6` Violence, `9` Drugs, `11` Adult Mixed Content, `13` Gambling, `19` Video Games, `23` Academic Dishonesty, `26` Nudity, `35` Intolerance, `39` Pornography, `41` Sexuality, `111` Gore, `114` Alcohol and Tobacco, `171` Child Abuse, `181` Weapons, `182` Hunting and Sporting, `194` Intimate Apparel and Swimwear, `207` Terrorism, `214` Self Harm, `223` Abortions, `227` Criminal Activity, `231` Fireworks, `528` Inappropriate/Vulgar Search Terms, `747` Marijuana, `1536` Unsafe AI Tools.
- **Behavior**: Subtract any matching `removetags.json` category IDs from `domainsurls*.json` hits before deciding verdict.
- **CTest**: `tests/c/test_filter_smoothwall_ext.c` (`test_smoothwall_24_cat_table()`, `test_smoothwall_removetags_exception()`).

### A6. `gaggle_rules` (Gaggle Offline MV3 DNR Rulesets)
- **Files**: `src/c/filter_probe_gaggle_rules.h`, `src/c/filter_probe_gaggle_rules.c` (groups A6 and A7)
- **Local path**: `HOLT_GAGGLE_RULES_DIR` (default `/opt/holt/extensions/gaggle/rules`), loading 10 block JSONs + 4 `domain-groups/*.json` allow files (570 rules total).
- **Env / auth**: None required (`auth = "none"`).
- **Registration in `src/c/filter_vendor_probes.c`**:
  ```c
  	static const holt_fp_secondtenant_entry gaggle_rules_st = {
  		.slug = "gaggle_rules",
  		.primary_slug = "gaggle",
  		.display_name = "Gaggle Offline Rules",
  		.ops = {
  			.name = "gaggle-dnr-rules",
  			.auth = "none",
  			.check = holt_fp_gaggle_rules_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&gaggle_rules_st);
  ```
- **Category mapping**: Allow groups checked first (`never_block`, `google`, `learning_systems`, `microsoft`). Block stems: `adult_content` -> `"Adult Content"`, `ai_tools` -> `"AI Tools"`, `ai_search_answers` -> `"AI Search Answers"`, `gambling` -> `"Gambling"`, `games` -> `"Games"`, `online_shopping` -> `"Online Shopping"`, `social_media` -> `"Social Media"`, `streaming` -> `"Streaming"`, `safesearch` -> `"SafeSearch"`, `penalty` -> `"Penalty"`.
- **CTest**: `tests/c/test_filter_gaggle_rules.c` (`test_gaggle_dnr_domain_hit()`, `test_gaggle_never_block_allow()`, `test_gaggle_regex_rule()`).

### A7. `gaggle_easylist` (Gaggle Bundled EasyList Engine)
- **Files**: `src/c/filter_probe_gaggle_rules.h`, `src/c/filter_probe_gaggle_rules.c`
- **Local path**: Offline `.idx` exported from `gaggle/unpacked/vendor/easylist/engine.bin` (2.07 MiB `@ghostery/adblocker` v3 binary) via `tooling/feeds_index.py` into `gaggle-easylist.idx` under `HOLT_FEED_INDEX_DIR`.
- **Env / auth**: None required (`auth = "none"`).
- **Registration in `src/c/filter_vendor_probes.c`**:
  ```c
  	static const holt_fp_secondtenant_entry gaggle_easylist_st = {
  		.slug = "gaggle_easylist",
  		.primary_slug = "gaggle",
  		.display_name = "Gaggle EasyList",
  		.ops = {
  			.name = "gaggle-easylist-idx",
  			.auth = "none",
  			.check = holt_fp_gaggle_easylist_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&gaggle_easylist_st);
  ```
- **Category mapping**: Hit -> `HOLT_VERDICT_BLOCK`, `"Ads / Trackers (EasyList)"`.
- **CTest**: `tests/c/test_filter_gaggle_rules.c` (`test_gaggle_easylist_idx_hit()`).

### A8. `dnsfilter_doh` (DNSFilter Zero-Key DoH + Blockpage IP Table)
- **Files**: `src/c/filter_probe_dnsfilter_doh.h`, `src/c/filter_probe_dnsfilter_doh.c`
- **Public URLs**:
  - `POST https://doh.dnsfilter.com/dns-query` (`Content-Type: application/dns-message`, `Accept: application/dns-message`)
  - `GET https://chromeupdate.dnsfilter.com/chrome-extension/blockpage_server_ips.json`
  - `GET https://iwf.filterdns.net/status.json`
- **Env / auth**: None required (`auth = "none"`); requires `HOLT_HAVE_CURL`.
- **Registration in `src/c/filter_vendor_probes.c`** (inside `#ifdef HOLT_HAVE_CURL`):
  ```c
  	static const holt_fp_secondtenant_entry dnsfilter_doh_st = {
  		.slug = "dnsfilter_doh",
  		.primary_slug = "dnsfilter",
  		.display_name = "DNSFilter DoH",
  		.ops = {
  			.name = "dnsfilter-doh",
  			.auth = "none",
  			.check = holt_fp_dnsfilter_doh_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&dnsfilter_doh_st);
  ```
- **Category mapping**: Parse A records with `holt_dns_parse_answers()`; IP match in `blockpage_server_ips.json` -> `HOLT_VERDICT_BLOCK`, `"DNSFilter Blocked"`; else `HOLT_VERDICT_ALLOW`, `"Allowed"`.
- **CTest**: `tests/c/test_filter_dnsfilter_doh.c` (`test_dnsfilter_blockpage_ip_parse()`, `test_dnsfilter_doh_block_and_allow()`).

### A9. `cisco_umbrella_doh` (Cisco Security for Chromebook DoH)
- **Files**: `src/c/filter_probe_cisco_umbrella_doh.h`, `src/c/filter_probe_cisco_umbrella_doh.c`
- **Public URLs**: `POST https://doh.umbrella.com/dns-query` (RFC 8484 binary DNS POST, fallback `https://doh.sse.cisco.com/dns-query`).
- **Env / auth**: None required (`auth = "none"`); requires `HOLT_HAVE_CURL`.
- **Registration in `src/c/filter_vendor_probes.c`** (inside `#ifdef HOLT_HAVE_CURL`):
  ```c
  	static const holt_fp_secondtenant_entry cisco_umbrella_doh_st = {
  		.slug = "cisco_umbrella_doh",
  		.primary_slug = "cisco",
  		.display_name = "Cisco Umbrella DoH",
  		.ops = {
  			.name = "cisco-umbrella-doh",
  			.auth = "none",
  			.check = holt_fp_cisco_umbrella_doh_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&cisco_umbrella_doh_st);
  ```
- **Category mapping** (OpenDNS/Umbrella blockpage IP table): `146.112.61.104` -> `"Malware"`, `.105` -> `"Botnet"`, `.106` -> `"Adult / Category Block"`, `.107` -> `"Phishing"`, `.108` -> `"Malware / Command"`, `.110` -> `"Blocked"`.
- **CTest**: `tests/c/test_filter_cisco_umbrella_doh.c` (`test_umbrella_blockpage_ip_map()`, `test_umbrella_doh_response_parse()`).

### A10. `fortiguard_vrquery` (FortiGuard Video Rating API)
- **Files**: `src/c/filter_probe_fortiguard_vr.h`, `src/c/filter_probe_fortiguard_vr.c`
- **Public URL**: `GET https://wsfgd1.fortiguard.net:3400/service/vrquery?protver=1.0&cltkey=&clttype=chrome&type=vr&catver=10&vid=youtube:<video_id>`
- **Env / auth**: None required (`auth = "none"`); requires `HOLT_HAVE_CURL`.
- **Registration in `src/c/filter_vendor_probes.c`** (inside `#ifdef HOLT_HAVE_CURL`):
  ```c
  	static const holt_fp_secondtenant_entry fortiguard_vr_st = {
  		.slug = "fortiguard_vrquery",
  		.primary_slug = "fortiguard",
  		.display_name = "FortiGuard Video Rating",
  		.ops = {
  			.name = "fortiguard-vrquery",
  			.auth = "none",
  			.check = holt_fp_fortiguard_vr_probe_check,
  			.destroy = NULL,
  		},
  	};
  	(void)holt_fp_secondtenant_register(&fortiguard_vr_st);
  ```
- **Category mapping**: Extracts `status == 0` and `data.category[0]` using FortiGuard `catver=10` category table (shared with `fortiguard_cat_name()` in `src/c/filter_vendor_probes.c:1354`). Returns `HOLT_VERDICT_UNKNOWN` when URL has no YouTube video ID.
- **CTest**: `tests/c/test_filter_fortiguard_vr.c` (`test_fortiguard_vr_extract_youtube_id()`, `test_fortiguard_vr_parse_json()`).

### A11. `sophos_sxl4_t14` (Sophos SXL4 T14 Taxonomy + Demo Fallback)
- **File edited**: `src/c/filter_vendor_probes.c` (`sophos_prod_cat_name()` around line 3860 and `sophos_probe_check()` around line 4068).
- **Public URLs**: Primary `https://4.sophosxl.net/lookup`, demo fallback `https://android.demo.sophosxl.net/lookup` (`sophos_chrome_security/unpacked/src/utils/constants.js`).
- **Category mapping** (`sophos_chrome_security/unpacked/src/utils/t14.js`): add T14 policy group helper and UniversalCategory fallbacks (`50` -> `"Tasteless"`, `52` -> `"Violence"`), plus ProductivityCategory IDs `85` Cryptocurrency, `86` Generative AI, `87` Dynamic DNS, `88` URL Shorteners, `89` Command & Control.
- **CTest**: Add `test_sophos_t14_taxonomy_and_universal_fallback()` to existing `tests/c/test_filter_check.c` or a dedicated `tests/c/test_filter_sophos_t14.c`.

---

## Phase B: K-12 school filter research gap probes (in wiring order)

### B1. UT1 Toulouse / SquidGuard / e2guardian blocklist pack (`ut1-toulouse`)

- **New source files**: `src/c/filter_probe_ut1_toulouse.h`, `src/c/filter_probe_ut1_toulouse.c`
- **Public URL / local path read**:
  - Offline indexer source: `https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz` (full) or `https://dsi.ut-capitole.fr/blacklists/download/blacklists_for_pfsense_reducted.tar.gz` (pfSense reduced).
  - Runtime local directory read by C probe (zero network calls on check path): `getenv("HOLT_UT1_FEED_DIR")`, falling back to `getenv(HOLT_FEED_INDEX_ENV_DIR)` (`"HOLT_FEED_INDEX_DIR"`), falling back to `HOLT_FEED_INDEX_DEFAULT_DIR` (`"/var/lib/holt/feeds"`).
  - Scans only `ut1-*.idx` files in that directory using `holt_feed_index_load()` and `holt_feed_index_contains()` from `src/c/filter_feed_index.h`.
- **Environment variables / credentials**:
  - None required for auth (`auth = "none"`).
  - Optional: `HOLT_UT1_FEED_DIR` (override directory) or `HOLT_FEED_INDEX_DIR` (shared feed index dir).
  - Dark/skipped when no `ut1-*.idx` file exists in the resolved directory (`holt_fp_ut1_toulouse_register()` returns `1`).
- **Registration entry in `src/c/filter_vendor_probes.c`** (outside `#ifdef HOLT_HAVE_CURL`, next to `holt_fp_imtlazarus_register` around line 6391):
  ```c
  	/* UT1 Toulouse SquidGuard/e2guardian offline .idx feed pack, no credential. */
  	if (holt_fp_ut1_toulouse_register(eng) == 0) {
  		registered++;
  	}
  ```
  Inside `holt_fp_ut1_toulouse_register(holt_filter_engine *eng)`:
  ```c
  	holt_filter_provider_ops ops = {
  		.name = "ut1-toulouse-idx",
  		.auth = "none",
  		.check = holt_fp_ut1_toulouse_probe_check,
  		.destroy = NULL,
  	};
  	return holt_filter_register_provider(eng, HOLT_UT1_TOULOUSE_SLUG, &ops, NULL);
  ```
- **Category mapping table**:
  - Lives in `src/c/filter_probe_ut1_toulouse.c` (`holt_fp_ut1_cat_name(const char *feed_id, int *priority_out, int *is_blocked_out)`) and mirrors `g_label_rules[]` in `src/c/filter_feed_index.c` (lines 254-263).
  - Exact UT1 folder stems (`ut1-<folder>.idx`) to map:
    - `ut1-adult`, `ut1-mixed_adult`, `ut1-lingerie` -> `"Adult Content"` (priority 40, block)
    - `ut1-malware`, `ut1-cryptojacking` -> `"Malware & Phishing"` (priority 50, block)
    - `ut1-phishing`, `ut1-ddos`, `ut1-stalkerware`, `ut1-doh` -> `"Phishing / Security"` (priority 45, block)
    - `ut1-proxy`, `ut1-vpn`, `ut1-redirector`, `ut1-strict_redirector`, `ut1-strong_redirector` -> `"Proxy & Filter Avoidance"` (priority 45, block)
    - `ut1-gambling` -> `"Gambling"` (priority 35, block)
    - `ut1-drugs` -> `"Drugs"` (priority 35, block)
    - `ut1-hacking`, `ut1-warez`, `ut1-filehosting` -> `"Hacking & Warez"` (priority 35, block)
    - `ut1-violence`, `ut1-agressif`, `ut1-sect`, `ut1-dangerous_material` -> `"Violence & Hate"` (priority 35, block)
    - `ut1-dating` -> `"Dating & Personals"` (priority 30, block)
    - `ut1-games` -> `"Games"` (priority 20, block)
    - `ut1-social_networks`, `ut1-chat`, `ut1-forums` -> `"Social Networking"` (priority 15, allow or warn)
    - `ut1-publicite`, `ut1-marketingware` -> `"Advertising"` (priority 10, block)
  - Also add `"ut1-adult"`, `"ut1-proxy"`, `"ut1-malware"`, `"ut1-phishing"`, `"ut1-gambling"`, `"ut1-drugs"`, `"ut1-hacking"`, `"ut1-games"` tar-extraction entries to `tooling/feeds_index.py` (`FEEDS` dict, `kind: "ut1-tar"`).
- **CTest file and test functions**:
  - File: `tests/c/test_filter_ut1_toulouse.c`
  - Test functions: `test_ut1_cat_mapping()`, `test_ut1_idx_hit_and_suffix()`, `test_ut1_highest_priority_wins()`, `test_ut1_unconfigured_when_dir_empty()`.

---

### B2. District-run open-source DNSBL feeds (`dnsbl-feeds`)

- **New source files**: `src/c/filter_probe_dnsbl_feeds.h`, `src/c/filter_probe_dnsbl_feeds.c`
- **Public URL / local path read**:
  - Already indexed by `tooling/feeds_index.py` (lines 112-196):
    - `stevenblack`: `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` (HTTP 200)
    - `hagezi-multi`: `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt`
    - `hagezi-pro`: `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt`
    - `hagezi-nsfw`: `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt`
    - `hagezi-gambling`: `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt`
    - `adaway`: `https://adaway.org/hosts.txt`
    - `yoyo`: `https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext`
    - Add OISD big/small to `tooling/feeds_index.py`: `oisd-big` (`https://big.oisd.nl/domainswild2`).
  - Runtime local directory read by C probe: `getenv("HOLT_DNSBL_FEED_DIR")`, falling back to `getenv(HOLT_FEED_INDEX_ENV_DIR)` (`"HOLT_FEED_INDEX_DIR"`), falling back to `HOLT_FEED_INDEX_DEFAULT_DIR` (`"/var/lib/holt/feeds"`).
  - Delegates directly to `holt_feed_index_lookup_dir()` in `src/c/filter_feed_index.c` (lines 283-331), filtering to DNSBL feed stems (`stevenblack`, `oisd`, `hagezi`, `adaway`, `yoyo`, `openphish`, `certpl`, `feodo`).
- **Environment variables / credentials**:
  - None required (`auth = "none"`).
  - Optional: `HOLT_DNSBL_FEED_DIR` or `HOLT_FEED_INDEX_DIR`.
  - Dark/skipped when directory is missing or contains no `.idx` files (`holt_fp_dnsbl_feeds_register()` returns `1`).
- **Registration entry in `src/c/filter_vendor_probes.c`** (outside `#ifdef HOLT_HAVE_CURL`, right after `holt_fp_ut1_toulouse_register`):
  ```c
  	/* District-run open-source DNSBL feeds (StevenBlack, OISD, HaGeZi) via offline .idx. */
  	if (holt_fp_dnsbl_feeds_register(eng) == 0) {
  		registered++;
  	}
  ```
  Inside `holt_fp_dnsbl_feeds_register(holt_filter_engine *eng)`:
  ```c
  	holt_filter_provider_ops ops = {
  		.name = "dnsbl-feeds-idx",
  		.auth = "none",
  		.check = holt_fp_dnsbl_feeds_probe_check,
  		.destroy = NULL,
  	};
  	return holt_filter_register_provider(eng, HOLT_DNSBL_FEEDS_SLUG, &ops, NULL);
  ```
- **Category mapping table**:
  - Reuses `g_label_rules[]` in `src/c/filter_feed_index.c` (lines 254-263):
    - `feodo`, `malware` -> `"Malware & Phishing"` (priority 50)
    - `openphish`, `certpl`, `phish`, `scam` -> `"Phishing"` (priority 40)
    - `nsfw` -> `"Mature"` (priority 30)
    - `gambling` -> `"Gambling"` (priority 30)
    - `stevenblack`, `oisd`, `hagezi`, `adaway`, `yoyo` (default) -> `"Advertising"` (priority 10)
  - On hit: `out->verdict = HOLT_VERDICT_BLOCK`, `out->category = label_out`. On miss with loaded `.idx` files: `out->verdict = HOLT_VERDICT_ALLOW`, `out->category = "Not Listed"`.
- **CTest file and test functions**:
  - File: `tests/c/test_filter_dnsbl_feeds.c`
  - Test functions: `test_dnsbl_stevenblack_hit()`, `test_dnsbl_priority_nsfw_over_ads()`, `test_dnsbl_clean_miss()`, `test_dnsbl_unconfigured_empty_dir()`.

---

### B3. Forcepoint / Websense (`forcepoint`)

- **New source files**: `src/c/filter_probe_forcepoint.h`, `src/c/filter_probe_forcepoint.c`
- **Public URL / endpoint**:
  - `https://sitelookup.forcepoint.com/` returned DNS NXDOMAIN on 2026-12-22.
  - Customer/licensed API URL supplied via `HOLT_FORCEPOINT_API_URL`.
- **Environment variables / credentials** (dark when unset, matching `filter_probe_prisma.c` lines 53-59):
  - Required: `HOLT_FORCEPOINT_API_URL` and `HOLT_FORCEPOINT_API_KEY` (sent as `Authorization: Bearer <key>`).
  - `holt_fp_forcepoint_is_configured()` returns `1` only when both are set and non-empty; otherwise `holt_fp_forcepoint_register()` returns `1` and `holt_fp_forcepoint_probe_check()` sets `HOLT_VERDICT_ERROR` and returns `-1`.
- **Registration entry in `src/c/filter_vendor_probes.c`** (inside `#ifdef HOLT_HAVE_CURL`, next to `holt_fp_prisma_register` at line 6344):
  ```c
  	if (holt_fp_forcepoint_register(eng) == 0) {
  		registered++;
  	}
  ```
  Inside `holt_fp_forcepoint_register(holt_filter_engine *eng)`:
  ```c
  	if (!eng) return -1;
  	if (!holt_fp_forcepoint_is_configured()) return 1;
  	holt_filter_provider_ops ops = {
  		.name = "forcepoint-api",
  		.auth = "env",
  		.check = holt_fp_forcepoint_probe_check,
  		.destroy = NULL,
  	};
  	return holt_filter_register_provider(eng, HOLT_FORCEPOINT_SLUG, &ops, NULL);
  ```
- **Category mapping table**:
  - Lives in `src/c/filter_probe_forcepoint.c` as `const char *holt_fp_forcepoint_cat_name(int cat_id, int *is_blocked)`.
  - Official Forcepoint URL Database SIEM numeric category IDs:
    - `0` -> `"Uncategorized"` (allow/unknown), `1` -> `"Adult Material"` (block), `2` -> `"Business and Economy"` (allow), `3` -> `"Education"` (allow), `4` -> `"Financial Data and Services"` (allow), `5` -> `"Government"` (allow), `6` -> `"Health"` (allow), `7` -> `"Information Technology"` (allow), `8` -> `"Internet Communication"` (allow), `9` -> `"Job Search"` (allow), `10` -> `"Militancy and Extremist"` (block), `11` -> `"News and Media"` (allow), `12` -> `"Racism and Hate"` (block), `13` -> `"Gambling"` (block), `14` -> `"Games"` (block), `15` -> `"Illegal or Questionable"` (block), `16` -> `"Tasteless"` (block), `17` -> `"Violence"` (block), `18` -> `"Weapons"` (block), `19` -> `"Shopping"` (allow), `20` -> `"Society and Lifestyles"` (allow), `21` -> `"Sports"` (allow), `22` -> `"Travel"` (allow), `23` -> `"Vehicles"` (allow), `24` -> `"Abortion"` (allow), `25` -> `"Advocacy Groups"` (allow), `26` -> `"Entertainment"` (allow), `27` -> `"Drugs"` (block), `28` -> `"Nudity"` (block), `29` -> `"Sex"` (block), `30` -> `"Alcohol and Tobacco"` (block), `32` -> `"Proxy Avoidance"` (block), `33` -> `"Spyware"` (block), `34` -> `"Malicious Web Sites"` (block), `35` -> `"Phishing and Other Frauds"` (block), `36` -> `"Hacking"` (block), `37` -> `"Peer-to-Peer File Sharing"` (block), `38` -> `"Social Networking"` (allow), `49` -> `"Keyloggers"` (block), `50` -> `"Bot Networks"` (block), `51` -> `"Command and Control Centers"` (block), `52` -> `"Potentially Unwanted Software"` (block), `53` -> `"Compromised Websites"` (block), `54` -> `"Dynamic Content"` (allow), `55` -> `"Newly Registered Websites"` (warn), `56` -> `"Cryptomining"` (block).
  - Never emit `"Category %d"`: return `"Unmapped (Forcepoint id %d)"` only if an unknown numeric ID appears.
- **CTest file and test functions**:
  - File: `tests/c/test_filter_forcepoint.c`
  - Test functions: `test_forcepoint_cat_table()`, `test_forcepoint_parse_json_blocked()`, `test_forcepoint_parse_json_allowed()`, `test_forcepoint_dark_when_unconfigured()`.

---

### B4. Akamai Enterprise Threat Protector / Secure Internet Access (`akamai-sia`)

- **New source files**: `src/c/filter_probe_akamai_sia.h`, `src/c/filter_probe_akamai_sia.c`
- **Public URL / endpoint**:
  - Endpoint template: `https://<HOLT_AKAMAI_SIA_HOST>/etp-config/v1/configs/<config_id>/categories` and `/etp-report/v1/configs/<config_id>/threat-intelligence/domain-details?domain=<host>` (Akamai EdgeGrid HMAC-SHA256 auth, documented at `https://techdocs.akamai.com/`).
- **Environment variables / credentials** (dark when unset, same pattern as `filter_probe_prisma.c`):
  - Required: `HOLT_AKAMAI_SIA_HOST`, `HOLT_AKAMAI_SIA_CLIENT_TOKEN`, `HOLT_AKAMAI_SIA_CLIENT_SECRET`, `HOLT_AKAMAI_SIA_ACCESS_TOKEN`.
  - Optional: `HOLT_AKAMAI_SIA_CONFIG_ID`.
  - `holt_fp_akamai_sia_is_configured()` returns `1` only when all four required vars are non-empty; otherwise `holt_fp_akamai_sia_register()` returns `1`.
- **Registration entry in `src/c/filter_vendor_probes.c`** (inside `#ifdef HOLT_HAVE_CURL`, right after `holt_fp_forcepoint_register`):
  ```c
  	if (holt_fp_akamai_sia_register(eng) == 0) {
  		registered++;
  	}
  ```
  Inside `holt_fp_akamai_sia_register(holt_filter_engine *eng)`:
  ```c
  	if (!eng) return -1;
  	if (!holt_fp_akamai_sia_is_configured()) return 1;
  	holt_filter_provider_ops ops = {
  		.name = "akamai-sia-api",
  		.auth = "env",
  		.check = holt_fp_akamai_sia_probe_check,
  		.destroy = NULL,
  	};
  	return holt_filter_register_provider(eng, HOLT_AKAMAI_SIA_SLUG, &ops, NULL);
  ```
- **Category mapping table**:
  - Lives in `src/c/filter_probe_akamai_sia.c` as `const char *holt_fp_akamai_sia_cat_name(const char *slug_or_id, int *is_blocked)`.
  - Maps security threat classes (`malware`, `phishing`, `command_and_control`, `dns_exfiltration`, `cryptomining`, `newly_seen_domains`, `spam`) and AUP content slugs (`adult_and_pornography`, `anonymizers`, `gambling`, `hacking`, `hate_and_racism`, `illegal_drugs`, `nudity`, `peer_to_peer`, `self_harm`, `violence`, `weapons`, `alcohol_and_tobacco`, `dating`, `games`, plus allow categories `business`, `education`, `finance`, `government`, `health`, `information_technology`, `news`, `reference`, `search_engines`, `shopping`, `social_networking`, `sports`, `streaming_media`, `travel`).
- **CTest file and test functions**:
  - File: `tests/c/test_filter_akamai_sia.c`
  - Test functions: `test_akamai_sia_cat_map()`, `test_akamai_sia_parse_threat_response()`, `test_akamai_sia_parse_aup_response()`, `test_akamai_sia_dark_when_unconfigured()`.

---

### B5. NetSpark Mobile / Canopy (`netspark`)

- **New source files**: `src/c/filter_probe_netspark.h`, `src/c/filter_probe_netspark.c`
- **Public URL / endpoint**:
  - Vendor domain: `https://www.netsparkmobile.com` (Israeli K-12 dynamic content/media inspection filter; note: not `ntst.com` Netsmart EHR).
  - Endpoint URL supplied via `HOLT_NETSPARK_API_URL`.
- **Environment variables / credentials** (dark when unset, same pattern as `filter_probe_prisma.c`):
  - Required: `HOLT_NETSPARK_API_URL` and `HOLT_NETSPARK_API_KEY`.
  - `holt_fp_netspark_is_configured()` returns `1` only when both are non-empty; otherwise `holt_fp_netspark_register()` returns `1`.
- **Registration entry in `src/c/filter_vendor_probes.c`** (inside `#ifdef HOLT_HAVE_CURL`, right after `holt_fp_akamai_sia_register`):
  ```c
  	if (holt_fp_netspark_register(eng) == 0) {
  		registered++;
  	}
  ```
  Inside `holt_fp_netspark_register(holt_filter_engine *eng)`:
  ```c
  	if (!eng) return -1;
  	if (!holt_fp_netspark_is_configured()) return 1;
  	holt_filter_provider_ops ops = {
  		.name = "netspark-api",
  		.auth = "env",
  		.check = holt_fp_netspark_probe_check,
  		.destroy = NULL,
  	};
  	return holt_filter_register_provider(eng, HOLT_NETSPARK_SLUG, &ops, NULL);
  ```
- **Category mapping table**:
  - Lives in `src/c/filter_probe_netspark.c` as `const char *holt_fp_netspark_verdict_label(const char *action, const char *reason, int *verdict_out)`.
  - Maps NetSpark dynamic inspection actions (`block` -> `HOLT_VERDICT_BLOCK`, `filter_media` / `scrub` -> `HOLT_VERDICT_WARN` with `"Dynamic Media Scrub"`, `allow` -> `HOLT_VERDICT_ALLOW`) and common reason tags (`adult`, `violence`, `gambling`, `malware`, `phishing`, `proxy`, `social`).
- **CTest file and test functions**:
  - File: `tests/c/test_filter_netspark.c`
  - Test functions: `test_netspark_parse_block()`, `test_netspark_parse_media_scrub_warn()`, `test_netspark_parse_allow()`, `test_netspark_dark_when_unconfigured()`.

---

## Audit of existing probes emitting raw numeric category IDs

Audited across all `src/c/filter_*.c` files on 2026-12-22 against the live public sources in Table 2 of `docs/school-filters-research.md`:

### 1. Live sources verified clean (no raw numeric IDs emitted)
- **Securly CIPA SHA-1 (`securly_cipa`)**: `src/c/filter_probe_zeroroute.c` (lines 1846-1935) loads `cipa-set-encrypted.txt` (21,185 SHA-1 digests, live HTTP 200 at `https://cdn1.securly.com/cipa-set-encrypted.txt`) and emits string verdicts, never numeric IDs.
- **Barracuda Central (`barracuda`)**: `src/c/filter_probe_barracuda.c` (lines 425-439) parses string WCS categories directly from `barracudacentral.org/lookups`, never numeric IDs.
- **Cisco Talos (`talos`)**: `src/c/filter_probe_talos.c` (lines 132-138) emits string AUP category names from Talos Reputation Center, never numeric IDs.
- **Netsweeper / LanSchool (`lanschool`)**: `src/c/filter_probe_nsw.c` (lines 192-986, 988-1004) maps all 788 official numeric IDs in `g_nsw_renderer_cats[]` and falls back to `HOLT_NSW_UNCAT_MARKER`, never `"Category %d"`.

### 2. Existing probes that still have raw numeric `"Category %d"` / `"Category %llu"` fallbacks

| Probe | File and line | Current fallback emitted | Source and exact IDs to map or fix |
| :--- | :--- | :--- | :--- |
| **DNSFilter** | `src/c/filter_vendor_probes.c:539` and `src/c/filter_probe_dnsfilter.c:557` | `Category %d` (in `filter_vendor_probes.c`), `Unmapped (vendor id %d)` (in `filter_probe_dnsfilter.c`) | Live `GET https://api.dnsfilter.com/v1/categories` (HTTP 200 on 2026-12-22) returns 55 IDs (`1..83`). All 55 are already present in `holt_fp_dnsfilter_cat_name()` (`filter_probe_dnsfilter.c:38-97`). Update `filter_vendor_probes.c:539` to match `filter_probe_dnsfilter.c` (treat `-1` as `"Uncategorized"`, `-2` as `"Unknown Host"` instead of `"Category -1"`). |
| **Lightspeed** | `src/c/filter_vendor_probes.c:2214` and `src/c/filter_probe_lstenant.c:807` | `Category %d` | When a tenant returns a numeric `cid` not in its local policy map, resolve against `https://archive.lightspeedsystems.com/` dynamic lookup or add missing sealed/global IDs (`security.proxy`, `security.domainsharing`, `porn`, `porn.illicit`, `games`, `forums`, `social`, `youtube`) to the static fallback table in `filter_probe_lstenant.c`. |
| **Sophos SXL4** | `src/c/filter_vendor_probes.c:4053` | `Category %llu` | `sophos_prod_cat_name()` (`filter_vendor_probes.c:3860-3950`) maps IDs `1..84`. Add `85` Cryptocurrency, `86` Generative AI, `87` Dynamic DNS, `88` URL Shorteners, `89` Command & Control, and UniversalCategory fallbacks `50` Tasteless and `52` Violence from `t14.js`. |
| **FortiGuard** | `src/c/filter_vendor_probes.c:1481` | `Category %d` | `fortiguard_cat_name()` (`filter_vendor_probes.c:1354-1455`) covers `0..99`. Add `100` Cryptocurrency and `101` Artificial Intelligence Technology from Fortinet docs (`docs.fortinet.com`). |
| **Symantec / Norton Safe Web** | `src/c/filter_vendor_probes.c:4272` | `Category %d` | `symantec_cat_name()` (`filter_vendor_probes.c:4156-4204`) maps 38 IDs out of BlueCoat/Symantec's 120+ taxonomy. Missing IDs include `1` Adult/Mature Content, `2` Abortion, `6` Military, `7` Alcohol, `8` Tobacco, `9` Entertainment, `10` Arts/Culture, `12` Brokerage/Trading, `13` Business/Economy, `16` Shopping, `19` Software Downloads, `22` Web Ads/Analytics, `26` Government/Legal, `28` Society/Daily Living, `29` Political/Social Advocacy, `30` Religion, `32` Sports/Recreation, `34` Vehicles, `35` Humor/Jokes, `36` Restaurants/Dining, `39` Intimate Apparel/Swimsuit, `41` Pornography/Nudity, `42` Alternative Spirituality, `47` Personal Sites, `48` Personals/Dating, `51` Chat/IM, `52` Email, `54` Real Estate, `56` File Storage/Sharing, `57` Media Sharing, `61` Web Hosting, `62` Content Servers, `63` Dynamic Content, `64` Suspicious/Parked, `65` Sex Education, `67` Virtual Meetings, `68` Search Engines, `83` Peer-to-Peer, `87` For Kids, `88` Web Ads, `92` Suspicious, `93` Scams/Questionable Legality, `94` Sexual Expression, `95` Marijuana, `96` Placeholders, `97` Radio/Audio Streams, `98` TV/Video Streams, `99` Piracy/Copyright Concerns, `100` Mixed Content/Potentially Adult, `101` Spam, `102` Former Category, `103` Dynamic DNS Host, `106` Malicious Outbound Data/Botnets, `108` Malicious Sources/Malnets, `118` Cryptojacking, `121` Generative AI. |
| **Blocksi** | `src/c/filter_vendor_probes.c:1283` | `Category %d` | Falls back to `"Category %d"` only when `cat_id` is absent from both `k_blocksi_web_cats` and `filter_probe_blocksi_table.h`. Keep synced with CRX `ghlpmldmjjhmdgmneoaibbegkjjbonbk`. |
| **Deledao** | `src/c/filter_vendor_probes.c:3094` and `src/c/filter_probe_deledao.c:195` | `Category %d` | Falls back when `Cats` contains an ID missing from `holt_fp_vocab_deledao_cat_name()`. |
| **Senso Cloud** | `src/c/filter_vendor_probes.c:3256` | `Category %d` | Falls back when `senso_cat_name()` (`10001..104xx`) lacks an ID; verify against Senso Cloud admin category export. |
| **InterCLASS** | `src/c/filter_probe_interclass.c:506` | `Category %d` | Falls back when `url_check/v3` returns a numeric token absent from `holt_fp_interclass_cat_name()`. |
| **GoGuardian** | `src/c/filter_vendor_probes.c:3575` | `Category %zu` | Only hit if the first category string in a non-empty response is empty (`first[0] == '\0'`); replace with `"Blocked"` instead of `"Category <count>"`. |
