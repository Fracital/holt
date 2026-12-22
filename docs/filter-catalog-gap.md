# Filter catalog gap inventory

Definitive inventory of every filter product, offline dataset, and extension-backed endpoint that holt does not yet probe, combining:
1. K-12 school filter research (`docs/school-filters-research.md`, 24 commercial and open-source products)
2. Extracted extension archive (`tooling/scratch/filters/MANIFEST.md` and `WIRING.md`, 28 vendor directories)
3. Live public category taxonomies (DNSFilter 55 IDs, Securly, UT1 Toulouse, Smoothwall, Linewize, Gaggle, Lightspeed, Barracuda, Sophos, Cisco Talos, FortiGuard, Netsweeper 788 IDs)

Total entries in the catalog gap table: **24** (11 priority archive-backed probes/taxonomy extensions, 5 K-12 research gap probes, and 8 low-priority or credential-gated archive companion extensions).

## Catalog gap table

| # | Product / Probe | Vendor domain or archive path | Mechanism | Category ID source | Public unauthenticated endpoint | Wiring order |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Securly Non-CIPA blocklist (`securly_non_cipa`) | `securly-for-chromebooks-legacy/unpacked/securly.min.js` | Local SHA-1 blocklist match (HTTP fetch) | Bitmask in `securly.min.js`: bit 3 Pornography, bit 4 Drugs, bit 5 Gambling | Yes: `http://cdn1.securly.com/non-cipa-encode.txt` | - [ ] 1 |
| 2 | Securly IWF blocklist (`securly_iwf`) | `securly-for-chromebooks-legacy/unpacked/securly.min.js` | Local SHA-1 blocklist match (HTTP fetch) | Single category: `IWF / Child Abuse` | Yes: `http://cdn1.securly.com/iwf-encode.txt` | - [ ] 2 |
| 3 | Securly Phrase Match (`securly_pmatch`) | `securly-for-chromebooks-legacy/unpacked/securly.min.js` | AES-256-CBC decrypted phrase list (HTTP fetch) | JSON keys in `pmatch.json`: `Bully`, `Grief`, `Violence` | Yes: `http://cdn1.securly.com/pmatch.json` (passphrase `SeCuRlY@321$`) | - [ ] 3 |
| 4 | Smoothwall IWF / CTIRU / Exceptions / Regex (`smoothwall_iwf_ctiru`) | `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/{iwflist,ctirulist,removetags,regexpurls,videoids}.json` | Local SHA-1 + reversed-domain + regex match | `categorydata.json` (11,106 IWF -> `171` Child Abuse; 15,060 CTIRU -> `207` Terrorism; 1,909 `removetags.json` exceptions) | Yes (local bundle in archive) | - [ ] 4 |
| 5 | Smoothwall 24-category taxonomy extension (`smoothwall` upgrade) | `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/categorydata.json` | Offline taxonomy + `removetags.json` subtraction in `smoothwall-mini` | Exact 24 IDs (`6..1536`) in `categorydata.json` | Yes (local bundle in archive) | - [ ] 5 |
| 6 | Gaggle Offline DNR Rulesets (`gaggle_rules`) | `gaggle/unpacked/rules/*.json` and `rules/domain-groups/*.json` | Local MV3 DNR domain + regex match (570 rules) | 10 filename-stem categories (`adult_content`, `ai_tools`, `ai_search_answers`, `gambling`, `games`, `online_shopping`, `social_media`, `streaming`, `safesearch`, `penalty`) + 4 allow groups | Yes (local bundle in archive) | - [ ] 6 |
| 7 | Gaggle Bundled EasyList (`gaggle_easylist`) | `gaggle/unpacked/vendor/easylist/engine.bin` | Offline exported domain/suffix index from `@ghostery/adblocker` v3 binary | Single category: `Ads / Trackers (EasyList)` | Yes (local bundle in archive) | - [ ] 7 |
| 8 | DNSFilter Zero-Key DoH (`dnsfilter_doh`) | `dnsfilter/unpacked/background.js` | RFC 8484 DoH + blockpage IP match | Blockpage IP table (`blockpage_server_ips.json`) + live 55-category JSON (`https://api.dnsfilter.com/v1/categories`) | Yes: `https://doh.dnsfilter.com/dns-query`, `https://chromeupdate.dnsfilter.com/chrome-extension/blockpage_server_ips.json`, `https://iwf.filterdns.net/status.json` | - [ ] 8 |
| 9 | Cisco Umbrella Chromebook DoH (`cisco_umbrella_doh`) | `cisco_security_for_chromebook/unpacked/background.js` | RFC 8484 binary DoH POST | OpenDNS/Umbrella blockpage IP map (`146.112.61.104..110`) + `debug.opendns.com` TXT | Yes: `https://doh.umbrella.com/dns-query` | - [ ] 9 |
| 10 | FortiGuard YouTube Video Rating (`fortiguard_vrquery`) | `fortinet_forticlient_chromebook_webfilter/unpacked/service_worker.js` | HTTP GET JSON (`catver=10`, `type=vr`) | FortiGuard `catver=10` category IDs (`data.category[0]`) | Yes: `https://wsfgd1.fortiguard.net:3400/service/vrquery` | - [ ] 10 |
| 11 | Sophos SXL4 T14 Taxonomy and Demo Endpoint (`sophos_sxl4_t14`) | `sophos_chrome_security/unpacked/src/utils/t14.js` and `constants.js` | SXL4 HTTP POST + T14 14-group policy taxonomy | 22 ProductivityCategory IDs + 2 UniversalCategory fallbacks (`50`, `52`) in `t14.js` | Yes: `https://android.demo.sophosxl.net/lookup` | - [ ] 11 |
| 12 | UT1 Toulouse / SquidGuard / e2guardian (`ut1-toulouse`) | `dsi.ut-capitole.fr` | Offline `.idx` feed index (`filter_feed_index.c`) | UT1 archive folder names (`adult`, `proxy`, `malware`, `phishing`, `gambling`, `drugs`, `hacking`, `games`, etc.) | Yes: `https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz` (HTTP 200) | - [ ] 12 |
| 13 | District-run DNSBL feeds: pfBlockerNG / Pi-hole / eBlocker (`dnsbl-feeds`) | `raw.githubusercontent.com/StevenBlack/hosts`, `big.oisd.nl`, `github.com/hagezi/dns-blocklists` | Offline `.idx` feed index (`filter_feed_index.c`) | Feed-stem priority rules in `filter_feed_index.c` (`Malware & Phishing`, `Phishing`, `Mature`, `Gambling`, `Advertising`) | Yes: `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` (HTTP 200), `https://big.oisd.nl/domainswild2` | - [ ] 13 |
| 14 | Forcepoint / Websense (`forcepoint`) | `forcepoint.com` (`help.forcepoint.com`) | Customer SWG/URL Database HTTP API (dark without credentials) | Forcepoint URL Database SIEM numeric IDs (`0..56+`, e.g., `1` Adult Material, `3` Education, `13` Gambling, `14` Games, `32` Proxy Avoidance) | No (`sitelookup.forcepoint.com` NXDOMAIN on 2026-12-22) | - [ ] 14 |
| 15 | Akamai Enterprise Threat Protector / SIA (`akamai-sia`) | `akamai.com` (`techdocs.akamai.com`) | EdgeGrid HMAC-SHA256 cloud API (dark without credentials) | Akamai SIA/ETP threat classes and AUP category slugs via `/etp-config/v1/configs/<id>/categories` | No (requires Akamai EdgeGrid credentials) | - [ ] 15 |
| 16 | NetSpark Mobile / Canopy (`netspark`) | `netsparkmobile.com` | Dynamic text/image/video content inspection API (dark without credentials) | Dynamic inspection actions (`block`, `filter_media`, `allow`) and reason tags | No (no public lookup API) | - [ ] 16 |
| 17 | GoGuardian Beacon Fullpage ML (`goguardian_beacon`) | `goguardian_main/unpacked/background.js` | HTTP POST JSON (requires `authorization: compRand`) | Self-harm / Beacon ML classification | No (requires tenant `compRand` token) | - [ ] 17 |
| 18 | ContentKeeper CK-Express DoH TXT (`contentkeeper_dns_txt`) | `contentkeeper_ck_express_tp/unpacked/doh.js` and `dnsV3.js` | DoH TXT tenant config discovery | Tenant serial / policy discovery (not direct URL rating) | No (tenant serial required for `ceprof.contentkeeper.net/ck-e-tp`) | - [ ] 18 |
| 19 | Smoothwall Safeguarding Client (`smoothwall_safeguarding`) | `smoothwall_safeguarding_client/unpacked/main.bundle.js` | Regional safeguarding API + search-term regexes | Safeguarding keyword/event monitoring | No (requires device GUID / serial) | - [ ] 19 |
| 20 | Lightspeed Insight Agent / CatchOn (`lightspeed_catchon`) | `lightspeed_insight_agent/unpacked/env/prod.json` | HTTP JSON EdTech telemetry | App usage analytics (no URL category taxonomy) | No (requires CatchOn license key) | - [ ] 20 |
| 21 | Forcepoint DLP Extension (`forcepoint_dlp`) | `forcepoint_dlp_extension/unpacked/background.js` | Native messaging to local Forcepoint One Endpoint + 1 DNR rule | Local endpoint DLP POST/PUT inspection only | No (requires local Forcepoint One Endpoint agent) | - [ ] 21 |
| 22 | Securly Classroom (`securly_classroom`) | `securly-classroom/unpacked/background.js` | Classroom WebSocket / HTTP device console | Teacher screen/tab control only (no URL category taxonomy) | No (requires teacher/classroom session) | - [ ] 22 |
| 23 | LanSchool Air / Student / Web Helper (`lanschool_air_ext`) | `lanschool_air/`, `lanschool_student/`, `lanschool_web_helper/` | Classroom WebSocket / PNaCl local session control | Teacher allow/block session lists only (Netsweeper web filter is already wired as `lanschool`) | No (requires classroom session) | - [ ] 23 |
| 24 | Lightspeed Alert / Signal Helpers (`lightspeed_helpers`) | `lightspeed_alert_helper/`, `lightspeed_signal_helper/` | Local `wss://` bridge to native OS agent | Alert/Signal telemetry only (Lightspeed web filter is already wired as `lightspeed`) | No (requires local Lightspeed agent) | - [ ] 24 |

## Live public taxonomy source coverage

| Taxonomy source | Status in holt | Notes |
| :--- | :--- | :--- |
| DNSFilter (`https://api.dnsfilter.com/v1/categories`, 55 IDs) | Mapped in `filter_probe_dnsfilter.c:38-97` | Add zero-key `dnsfilter_doh` (item 8) and fix `filter_vendor_probes.c:539` `"Category %d"` fallback |
| Securly (`https://cdn1.securly.com/cipa-set-encrypted.txt`, 21,185 SHA-1s) | Wired as `securly_cipa` | Add `securly_non_cipa`, `securly_iwf`, `securly_pmatch` (items 1-3) |
| UT1 Toulouse (`blacklists.tar.gz`) | Not wired | Wire as `ut1-toulouse` (item 12) |
| Smoothwall (`categorydata.json`, 24 IDs + IWF/CTIRU) | Partial (`domainsurls*.json` wired as `smoothwall-mini`) | Wire `smoothwall_iwf_ctiru` + 24-category `categorydata.json` + `removetags.json` (items 4-5) |
| Linewize (`domains.json`, 170,302 domains) | Wired as `linewize_fallback` | Complete |
| Gaggle (570 DNR rules + EasyList `engine.bin`) | Cloud API wired; offline rules not wired | Wire `gaggle_rules` and `gaggle_easylist` (items 6-7) |
| Lightspeed (`https://archive.lightspeedsystems.com/`) | Wired (`lightspeed`, `lightspeed_b`, `lightspeed_c`) | Fill missing numeric `cid` fallbacks in `filter_vendor_probes.c:2214` and `filter_probe_lstenant.c:807` |
| Barracuda (`https://www.barracudacentral.org/lookups`) | Wired (`barracuda`) | Emits string categories; clean |
| Sophos (`https://intelix.sophos.com/`, `t14.js`) | Wired (`sophos-sxl4`, IDs 1..84) | Add `sophos_sxl4_t14` (item 11) and IDs 85..89 in `sophos_prod_cat_name()` |
| Cisco Talos (`https://www.talosintelligence.com/reputation_center`) | Wired (`talos`) | Emits string categories; clean |
| FortiGuard (`catver=10`, `/service/wfquery`) | Wired (`fortiguard`, IDs 0..99) | Add `fortiguard_vrquery` (item 10) and IDs `100` Cryptocurrency, `101` AI Technology |
| Netsweeper (788 numeric IDs in `g_nsw_renderer_cats[]`) | Wired (`lanschool`, `lanschool_b..q`, `netsweeper_demo`) | All 788 IDs mapped in `filter_probe_nsw.c`; clean |
| ClassLink / Gopher Buddy (local-lane audit 2026-12-22) | Honestly dark (not web filters) | Neither extension requests `webRequest`, `declarativeNetRequest`, `history`, or `proxy`; `classlink` `urlMatchesToIgnore` is telemetry-only (`cl-utils.js:92`), `gopherbuddy` hits are Angular `PRECONNECT_CHECK_BLOCKLIST` + telemetry (see `docs/local-blocklist-lanes.md`) |
