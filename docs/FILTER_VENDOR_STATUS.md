# Filter vendor status and operator runbook

Operator runbook for the 44 web filter vendors in Holt (`libhw_holt.so` running inside `abulxt-edge-wisp.service` on `edge`, `172.16.5.10`), verified against `https://fracit.al/_holt/api/filter/vendors` and `https://fracit.al/_holt/api/filter/bulkcheck` on 2026-12-20.

As of 2026-12-20 (in the current `/home/dev/src/holt` source tree), 34 vendors have live zero-key probes (`configured: true`) and 10 vendors stay dark (`configured: false`) until their required environment variables or tenant credentials are configured. Unconfigured vendors are omitted from `/_holt/api/filter/check?vendor=all` and `/_holt/api/filter/bulkcheck`, and excluded from `total` counts.

Note: `edge` (`172.16.5.10`) must be rebuilt from `build-c-release` and deployed via `hw_deploy` (`mode: "all"`) for the newly wired probes (`hapara` zero-key, `drewcotech-horizon`, `cisco` FamilyShield DoH, `loilo` student-mode fix, NXDOMAIN packet check, `goguardian` Albuquerque default, `lightspeed` `tenant` field, `dnsfilter` 55-category table + token file, and the `imtlazarus` bundle sync) to take effect in production.

## All 44 vendors

Reason strings below match `unconfigured_reason_for_slug()` in `src/c/filter_check.c` on 2026-12-20.

| Slug | Display name | Status | Probe name | Auth type | API reason when dark |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `goguardian` | GoGuardian | live | `goguardian-sf` | none | |
| `lightspeed` | Lightspeed | live | `lightspeed-ws` | none | |
| `securly` | Securly | live | `securly-broker` | none | |
| `contentkeeper` | ContentKeeper | live | `contentkeeper-sync` | none | |
| `linewize` | Linewize | live | `linewize-api` | none | |
| `cisco` | Cisco Umbrella | live | `cisco-doh` | none | |
| `iboss` | iBoss | live | `iboss-api` | none | |
| `fortiguard` | FortiGuard | live | `fortiguard-api` | none | |
| `lanschool` | LanSchool | live | `lanschool-netsweeper` | none | |
| `palo` | Palo Alto | dark | none | env var | Needs HOLT_PALO_API_URL (NGFW or Panorama base URL) and HOLT_PALO_API_KEY (PAN-OS XML API key, e.g. LUFRPT1...); no public URL lookup, the web page is captcha gated |
| `blocksi` | Blocksi Web | live | `blocksi-api` | none | |
| `blocksiai` | Blocksi AI | live | `blocksi-api` | none | |
| `aristotlek12` | AristotleK12 | live | `aristotle-ws` | none | |
| `senso` | Senso Cloud | live | `senso-api` | none | |
| `gaggle` | Gaggle | live | `gaggle-api` | none | |
| `dnsfilter` | DNSFilter | dark | none | env var | Needs HOLT_DNSFILTER_TOKEN (guest lookup, current token expires 2027-01-24) or HOLT_WEBSHRINKER_KEY and HOLT_WEBSHRINKER_SECRET (Webshrinker v3) |
| `symantec` | Symantec | live | `norton-safeweb` | none | |
| `smoothwall` | Smoothwall | live | `smoothwall-mini` | none | |
| `sophos` | Sophos | live | `sophos-sxl4` | none | |
| `deledao` | Deledao | live | `deledao-api` | none | |
| `drewcotech-horizon` | DrewcoTech Horizon | live | `drewcotech-hrzn` | none | |
| `zscaler` | Zscaler | dark | none | env var | Needs HOLT_ZSCALER_TENANT, HOLT_ZSCALER_CLIENT_ID, HOLT_ZSCALER_CLIENT_SECRET (ZIA API) |
| `cloudflare` | Cloudflare Families | live | `cloudflare-dns` | none | |
| `cleanbrowsing` | CleanBrowsing | live | `cleanbrowsing-dns` | none | |
| `adguard` | AdGuard Family | live | `adguard-dns` | none | |
| `quad9` | Quad9 Security | live | `quad9-dns` | none | |
| `controld` | Control D Family | live | `controld-dns` | none | |
| `ultradns` | UltraDNS Family | live | `ultradns-dns` | none | |
| `hapara` | Hapara | live | `hapara-deledao` (`hapara-api` when `HOLT_HAPARA_EMAIL` set) | none (`env` with email) | |
| `prisma` | Prisma Browser | dark | none | env var | Needs HOLT_PRISMA_AUF_JWT or HOLT_PRISMA_AUF_KEY (Prisma Access Browser PANW AUF); legacy talon classifier credential is inactive |
| `dyknow` | Dyknow Cloud | dark | none | env var | No public categorization API; the extension evaluates teacher-pushed local lists |
| `classlink` | ClassLink | dark | none | env var | No public categorization API; the extension posts SSO telemetry only |
| `gopherbuddy` | Gopher Buddy | dark | none | none | No public categorization API; Gopher Buddy is a CDW Chromebook fleet and session telemetry extension, not a web filter |
| `impero` | Impero | dark | none | env var | No public categorization API; the extension evaluates tutor-pushed lists locally |
| `imtlazarus` | IMTLazarus | live | `imtlazarus-offline` | none | |
| `interclass` | InterCLASS | live | `interclass-api` | none | |
| `loilo` | LoiLo | live | `loilo-fallback` | none | |
| `mobileguardian` | Mobile Guardian | dark | none | env var | Needs HOLT_MOBILEGUARDIAN_DEVICE_SIG (enrolled Mobile Guardian device signature; optional HOLT_MOBILEGUARDIAN_API_BASE) |
| `netsupport` | NetSupport | dark | none | env var | Needs HOLT_NETSUPPORT_ACCOUNT_ID and HOLT_NETSUPPORT_DEVICE_ID (classroom.cloud getInternetRestrictionsConfig; optional HOLT_NETSUPPORT_REGION); NetSupport School Student filters tabs locally against tutor-pushed lists |
| `cira` | CIRA Canadian Shield | live | `cira-dns` | none | |
| `yandex` | Yandex Family DNS | live | `yandex-dns` | none | |
| `safesurfer` | Safe Surfer DNS | live | `safesurfer-dns` | none | |
| `dnsforfamily` | DNS for Family | live | `dnsforfamily-dns` | none | |
| `barracuda` | Barracuda Central | live | `barracuda-web` | none | |

## Updates landed on 2026-12-20

These changes are in the `/home/dev/src/holt` source tree and take effect on `edge` after rebuilding `build-c-release/libhw_holt.so` and running `hw_deploy` (`mode: "all"`):

- Tenant leak fix (`src/c/filter_check.c`, `tests/c/test_filter_check.c`, `src/c/filter_probe_lstenant.h`, `src/c/filter_probe_lstenant.c`): `init_result_header()` now clears `res->tenant[0]` so a reused `holt_filter_report` cannot carry a stale tenant, verified by `test_tenant_reset_on_reuse()`. Stale pointer-accessor comments in `filter_probe_lstenant.h` and `filter_probe_lstenant.c` were corrected to document that `holt_fp_lstenant_district_copy()` copies into a caller buffer instead of returning a pointer to an evictable cache slot.
- `hapara` moved from dark to live zero-key (`hapara-deledao`, `src/c/filter_probe_hapara.c`): Hapara Filter ships Deledao's white-labeled extension (`feahffpjnjlbbjjocajdmbbgbmplnpji` / `hpamladjhjimikgajbgjmcopoejbpnfp`) talking to `https://cc.deledao.com/GetCategory` with the vendor-global public demo constant. When `HOLT_HAPARA_EMAIL` is set, the probe switches to `hapara-api` (`auth: "env"`) for Highlights classroom sessions.
- `drewcotech-horizon` moved from dark to live zero-key (`drewcotech-hrzn`, `src/c/filter_probe_drewcotech.c`): calls `GET https://drewcotech.com/hrzn.php?url=<url>` with no credential.
- `cisco` fixed (`src/c/filter_probe_dns.c`): switched from Cisco Secure Access (`doh.sse.cisco.com`, which did not filter adult content) to OpenDNS FamilyShield DoH (`https://doh.familyshield.opendns.com/dns-query`, UDP `208.67.222.123:53` fallback), so `porn.com` returns `block` (`146.112.61.106`).
- `quad9`, `cleanbrowsing`, and `safesurfer` NXDOMAIN fix (`src/c/filter_probe_dns.c`, `src/c/filter_probes.c`): packet-level SOA/authority inspection (`holt_fp_dns_nxdomain_is_filter_block`) distinguishes filter-block NXDOMAIN from genuine nonexistent domains, so typos and `.invalid` hosts return `unknown` instead of false `block`. `quad9` remains threat-intel only (malware and phishing; no adult content filtering on any public tier).
- `loilo` false-positive fix (`src/c/filter_probe_loilo.c`): in student mode (`is_teacher: false`), `can: false` with only `Uncategorized` returns `unknown` instead of `block`, fixing the false block on `example.com`.
- `barracuda` source tag fix (`src/c/filter_probe_barracuda.c`): sets `out->source` to `"barracuda-web"` on parsed responses.
- `goguardian` reconciliation (`src/c/filter_probe_goguardian.c`, `tests/c/test_filter_goguardian.c`): switched default district from dead Texarkana (`HOLT_GG_ORGRAND_TEXARKANA`, `ccajkibjnganmdhmmbnkljcnfhmkmopj`, `orgID` 7906, retained as a dead-policy negative control) to Albuquerque Public Schools (`fghjloeiiigikmpggkchkjjpobejinko`, `orgID` 15880) using Panther `GET /api/v1/ext/fullurl/categories?url=<host>` and `snat` policy, removing fabricated keyword verdicts (668 of 668 checks green).
- `lightspeed` tenant identity (`include/holt/filter_check.h`, `src/c/filter_probe_lstenant.c`): added `tenant[64]` on `holt_filter_result` (emitted as `"tenant"` in JSON when non-empty), populated from each tenant's `block_page_settings.json` (`Evergreen Public Schools` default, `Beaverton School District` on `lightspeed_b`, `Stafford County Public Schools` on `lightspeed_c`).
- `prisma` / PAN-DB live category IDs (`src/c/filter_probe_prisma.c`): updated the compiled PAN-DB table (90 entries in `holt_fp_prisma_pandb_table()`, sourced from the 89-ID live table at `/tmp/pandb_live_categories.tsv`) with live numeric IDs including `45` (`"Browser Runtime Attack"`), `251` (`"Private IP Addresses"`), and `255` (`"Unknown"`).
- `securly_squid` zero-credential route (`src/c/filter_probe_zeroroute.c`, `src/c/filter_probe_zeroroute.h`): queries Securly squid DNS interceptors directly over HTTPS via `CURLOPT_RESOLVE` (override env `HOLT_SECURLY_SQUID_IP`, source `securly-squid`). Verified live IPs: `204.110.222.113`, `204.110.223.111`, `204.110.221.100`, `204.110.221.103`, and `67.226.223.10`. Dead IPs `67.226.223.11` and `67.226.223.12` (and non-filtering siblings `.222.11`, `.223.104`, `.223.100`, `.221.99`, `.221.106`) are excluded. Response contract: HTTP `307` with a `Location` header to `securly.com/broker/dns` carrying `categoryid=<bitmask>` decodes the 64-bit category bitmask (`BLOCK` when any school-blocked bit is set, `ALLOW` when no school-blocked bit is set); any non-307 status, missing `broker/dns` redirect, or missing/malformed `categoryid` returns `ERROR` and never `ALLOW`.
- `linewize_nz` deviceid route (`src/c/filter_probe_zeroroute.c`, `src/c/filter_probe_zeroroute.h`): 18 verified `.school.nz` tenants on `https://mvgateway.syd-1.linewize.net`, default `stjohns.school.nz`, with dead `wainuibeach.school.nz` excluded. Outcomes in `holt_fp_linewize_parse_deviceid_verdict()`: `rule_match` maps to `BLOCK`, `fallback` maps to `ALLOW`, and `invalid_deviceid` maps to `ERROR`.
- `iboss` multi-cluster update (`src/c/filter_probe_zeroroute.c`, `src/c/filter_probe_zeroroute.h`): default Cluster B (`iboss_b`, `HOLT_IBOSS_CLUSTER2`) moved from `cn1631599950-11-vnsg14405` (same tenant as primary) to `cn-1174729911-vnsg11510.ibosscloud.com` (tenant `122542/1393`); Cluster C (`iboss_c`, `HOLT_IBOSS_CLUSTER3`) added `bmg70338.ibosscloud.com` (tenant `124891/711`).
- `blocksi_v2` route (`src/c/filter_probe_zeroroute.c`, `src/c/filter_probe_zeroroute.h`): `POST https://api.blocksi.net/v2/url-classifier-llm/full-url-existence` (`blocksi-v2`) with the vendor-global Basic credential extracted from the public Blocksi CRX (`ghlpmldmjjhmdgmneoaibbegkjjbonbk` v4.9.28 in `filter_probe_zeroroute.h`), overridable via `HOLT_BLOCKSI_V2_AUTH`. Evaluates full-URL existence (not host existence); `"undefined"` (and empty/`"null"`) maps to `unknown` (`HOLT_VERDICT_UNKNOWN`) with category `"Uncategorized"`, and missing `category` returns `ERROR`.
- `contentkeeper` second and UK tenants (`src/c/filter_probe_secondtenant.c`, `src/c/filter_probe_secondtenant.h`): added second live sync tenant `http://ee1126.pa.ep.contentkeeper.net` (`contentkeeper_c`, `HOLT_CONTENTKEEPER_SERVER3`), which disagrees with the known `c93600` primary tenant on 14 of 29 tested domains, plus three UK sync tenants (`contentkeeper_uk`, `HOLT_CONTENTKEEPER_SERVER_UK`): `2ad5d0`, `877981`, and `a95453` under `pa.ep.uk.contentkeeper.net`.
- `lanschool` / Netsweeper (`src/c/filter_probe_nsw.c`, `src/c/filter_probe_nsw.h`): default node updated to vendor demo tenant `demo.netsweeper.com:3431` (also `dpdemo.netsweeper.com`, strict TLS), with multi-tenant override `HOLT_LANSCHOOL_NODES`. Added six more tenants (`lanschool_l` through `lanschool_q`): `qaz80.netsweeper.com`, `qaz76.netsweeper.com`, `qaz77.netsweeper.com`, `qaz78.netsweeper.com`, `strata8.netsweeper.com`, and `filter.ukcloud8e.netsweeper.com` (per-host `insecure_tls = 1` for certificate hostname mismatch, alongside `filter.ukcloud`, `filter.usacloud`, and `filter.cloud`). The live deny-page renderer confirmed 788 official category names for IDs `1..1200` plus `1328` (`Casino`). Group IDs are decorative: `3372822944`, `1`, `0`, and `nsw-byod@CRST` return identical answers.
- `dnsfilter` taxonomy and token file (`src/c/filter_probe_dnsfilter.c`, `src/c/filter_probe_dnsfilter.h`): synced the official 55-name taxonomy reachable with no credential at `GET https://api.dnsfilter.com/v1/categories`, added `HOLT_DNSFILTER_TOKEN_FILE` fallback alongside `HOLT_DNSFILTER_TOKEN`, and prohibited the fabricated `"Category <id>"` string for unknown IDs.
- Three zero-credential offline list probes (secondary slugs compiled and tested in `libholt.a`; pending wire-up in `holt_filter_install_live_probes()` in `src/c/filter_vendor_probes.c`):
  - `securly_cipa` (`securly-cipa-offline`, `HOLT_SECURLY_CIPA_LIST_PATH`, default `/opt/holt/extensions/securly/cipa-set-encrypted.txt`, source `https://cdn1.securly.com/cipa-set-encrypted.txt`, 21,185 SHA-1 digests).
  - `linewize_fallback` (`linewize-fallback-offline`, `HOLT_LINEWIZE_FALLBACK_LIST_PATH`, default `/opt/holt/extensions/linewizeConnect/offscreen/assets/domains.json`, 170,302 entries from public CRX `ddfbkhpmcdbciejenfcolaaiebnjcbfc`).
  - `netsupport_ctiru` (`netsupport-ctiru-offline`, `HOLT_NETSUPPORT_CTIRU_LIST_PATH`, default `/opt/holt/extensions/netsupport/Data/ctiru.txt`, 10,456 entries from public CRX `gcjpefhffmcgplgklffgbebganmhffje`).
- Second-tenant cross-check registry (`src/c/filter_probe_secondtenant.c`): registered `aristotlek12_b`, `aristotlek12_c`, `contentkeeper_b`, `contentkeeper_c`, `contentkeeper_uk`, `lightspeed_b`, `lightspeed_c`, `blocksi_b`, `blocksi_v2`, `iboss_b`, `iboss_c`, `securly_b`, `securly_squid`, `linewize_b`, `linewize_nz`, `lanschool_demo` (plus `lanschool_b` through `lanschool_q`), and `goguardian_b` through `goguardian_f`.

## Live verdict verification (2026-12-20, pre-deploy baseline)

Captured before the `build-c-release` redeploy via `POST https://fracit.al/_holt/api/filter/bulkcheck` with `{"urls":"porn.com\nexample.com","page":1,"pageSize":2,"nocache":true,"showms":true}` on 2026-12-20.

Summary (pre-deploy baseline):
- `porn.com`: 29 blocked of 31 scored vendors (`classification: "blocked"`). `cisco` still hit `doh.sse.cisco.com` (fixed in source to FamilyShield DoH) and `quad9` is malware/phishing threat-intel only. `imtlazarus` returned `error` because `/opt/holt/extensions/imtlazarus/bl/categories.js` was not synced on `edge` yet.
- `example.com`: 1 blocked of 31 scored vendors (`classification: "green"`). `loilo` returned `block` (`Uncategorized`) before the student-mode fix landed in `src/c/filter_probe_loilo.c`. `deledao` and `interclass` returned `unknown` (`Uncategorized`). `cleanbrowsing` timed out once at 1501 ms in the bulk burst and returned `allow` (`Resolved (104.20.23.154)`, 15 ms) on an immediate single-vendor retry. `imtlazarus` returned `error` for the same missing extension bundle.

| Slug | `porn.com` verdict | `porn.com` category | `example.com` verdict | `example.com` category |
| :--- | :--- | :--- | :--- | :--- |
| `goguardian` | `block` | Pornography | `allow` | Clean (Smart Filter) |
| `lightspeed` | `block` | Porn | `allow` | Computers |
| `securly` | `block` | Pornography | `allow` | Web Mail / Portal |
| `contentkeeper` | `block` | Adult Content (Global) | `allow` | ContentKeeper |
| `linewize` | `block` | Porn | `allow` | Computing |
| `cisco` | `allow` | Resolved (152.233.120.16) | `allow` | Resolved (104.20.23.154) |
| `iboss` | `block` | Keyword: "porn" | `allow` | Allowed |
| `fortiguard` | `block` | Pornography | `allow` | Information Technology |
| `lanschool` | `block` | Pornography | `allow` | Allowed |
| `blocksi` | `block` | Pornography | `allow` | Information Technology |
| `blocksiai` | `block` | Pornography | `allow` | Information Technology |
| `aristotlek12` | `block` | Adult | `allow` | Allowed (.com) |
| `senso` | `block` | Porn | `allow` | Developer Tools |
| `gaggle` | `block` | Adult Content | `allow` | Other |
| `symantec` | `block` | Pornography | `allow` | Technology / Internet |
| `smoothwall` | `block` | Adult Mixed Content, Pornography | `allow` | Not in Smoothwall blocklist |
| `sophos` | `block` | Sexually Explicit | `allow` | Information Technology |
| `deledao` | `block` | Adult Content | `unknown` | Uncategorized |
| `cloudflare` | `block` | DNS sinkhole (0.0.0.0) | `allow` | Resolved (104.20.23.154) |
| `cleanbrowsing` | `block` | DNS NXDOMAIN block | `allow` | Resolved (104.20.23.154) (15 ms retry after 1501 ms burst timeout) |
| `adguard` | `block` | DNS block page (94.140.14.35) | `allow` | Resolved (172.66.147.243) |
| `quad9` | `allow` | Resolved (152.233.120.28) | `allow` | Resolved (172.66.147.243) |
| `controld` | `block` | DNS sinkhole (0.0.0.0) | `allow` | Resolved (104.20.23.154) |
| `ultradns` | `block` | DNS block page (156.154.112.17) | `allow` | Resolved (172.66.147.243) |
| `imtlazarus` | `error` | Probe error: upstream failure | `error` | Probe error: upstream failure |
| `interclass` | `block` | Pornography | `unknown` | Uncategorized |
| `loilo` | `block` | Adult | `block` | Uncategorized |
| `cira` | `block` | DNS block page (75.2.78.201) | `allow` | Resolved (172.66.147.243) |
| `yandex` | `block` | DNS block page (93.158.134.250) | `allow` | Resolved (8.47.69.0) |
| `safesurfer` | `block` | DNS NXDOMAIN block | `allow` | Resolved (172.66.147.243) |
| `dnsforfamily` | `block` | DNS sinkhole (0.0.0.0) | `allow` | Resolved (172.66.147.243) |
| `barracuda` | `block` | pornography | `allow` | computing-technology |

## Where environment variables live on edge

`libhw_holt.so` runs inside `abulxt-edge-wisp.service` (`User=abulxt-wisp`) on `edge` (`172.16.5.10`). As of 2026-12-20, `/etc/systemd/system/abulxt-edge-wisp.service` loads these `EnvironmentFile` entries:

- `/etc/holywisp/edge.env` (mode `0640`, `root:abulxt-wisp`)
- `/etc/holywisp/fg.env`
- `/etc/holywisp/website2.env`
- `/etc/holywisp/fracital.env`
- `/etc/holywisp/krunknative.env`
- `/etc/holywisp/kewl.env`
- `/etc/holywisp/vault.env`

Put `HOLT_*` variables in `/etc/holywisp/edge.env` (already wired in), or create `/etc/holywisp/holt.env` (mode `0640`, `root:abulxt-wisp`) after adding `EnvironmentFile=-/etc/holywisp/holt.env` to `/etc/systemd/system/abulxt-edge-wisp.service` (see `/home/dev/src/holt/deploy/holt-cdp-edge.patch`) and running `systemctl daemon-reload`.

A `SIGHUP` reload does not re-read systemd `EnvironmentFile` files. Always run a full restart after editing env files:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

## Dark vendor activation guides (10)

The pre-deploy `edge` build had 11 dark vendors (`hapara` moved to live zero-key via `hapara-deledao` in `src/c/filter_probe_hapara.c` on 2026-12-20, leaving 10 dark vendors in the current source tree).

### Palo Alto (`palo`)

- What it needs: a PAN-OS NGFW or Panorama appliance reachable from `edge` and a PAN-OS XML API key.
- Zero-auth status (closed negative on 2026-12-20): the only real public lookup is `POST https://urlfiltering.paloaltonetworks.com/query/` behind reCAPTCHA v2. `/single_cr/?url=` returns a byte-identical body for every URL. `content.paloaltonetworks.com` has no category surface (HTTP 404 on 44 of 45 paths; only `/health` returns 200). All 102 `/test-<slug>` pages on `urlfiltering.urlcloud.paloaltonetworks.com` return static test templates with zero sample URLs, and no vendor-published PAN-OS XML API demo host or `LUFRPT1` key exists.
- Probe registered when active: `palo-xml-api` (`auth: "env"`).
- Env vars: `HOLT_PALO_API_URL`, `HOLT_PALO_API_KEY` (both required).
- Value shape:
  - `HOLT_PALO_API_URL=https://fw.example.net` (base URL without trailing `/api/`)
  - `HOLT_PALO_API_KEY=LUFRPT1...` (PAN-OS XML API key)
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="palo")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=palo&nocache=true&showms=true"
```

### DNSFilter (`dnsfilter`)

- What it needs: either a Webshrinker Website Category API v3 key pair (preferred) or a DNSFilter guest lookup JWT. `HOLT_DNSFILTER_TOKEN` (or `HOLT_DNSFILTER_TOKEN_FILE`) only claims the `dnsfilter` slot when Webshrinker vars are unset. The official 55-name taxonomy is reachable with no credential at `GET https://api.dnsfilter.com/v1/categories`; unknown IDs never emit a fabricated `"Category <id>"` label.
- Probe registered when active: `webshrinker-v3` (`auth: "env"`) or `dnsfilter-api` (`auth: "env"`).
- Env vars:
  - Webshrinker path: `HOLT_WEBSHRINKER_KEY` and `HOLT_WEBSHRINKER_SECRET` (both required).
  - DNSFilter guest path: `HOLT_DNSFILTER_TOKEN` or `HOLT_DNSFILTER_TOKEN_FILE` (current guest token expires 2027-01-24).
- Value shape:
  - `HOLT_WEBSHRINKER_KEY=<access_key>` and `HOLT_WEBSHRINKER_SECRET=<secret_key>` (HTTP Basic credentials)
  - `HOLT_DNSFILTER_TOKEN=eyJ...` (raw JWT string without the `Token ` prefix) or `HOLT_DNSFILTER_TOKEN_FILE=/path/to/token`
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="dnsfilter")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=dnsfilter&nocache=true&showms=true"
```

### Zscaler (`zscaler`)

- What it needs: Zscaler Internet Access (ZIA) OneAPI OAuth2 client credentials from a ZIdentity tenant. Public `POST https://sitereview.zscaler.com/api/lookup` returns HTTP 403 (`Server: Zscaler`) even with full Chrome 131 headers and a `GET /` session cookie (IP/egress enforcement, not a header check).
- Probe registered when active: `zscaler-zia-api` (`auth: "env"`), backed by the compiled-in 110 predefined ZIA leaf categories (`src/c/filter_probe_zscaler.c`) and a bounded per-tenant `GET /zia/api/v1/urlCategories` cache with fallback.
- Env vars: `HOLT_ZSCALER_TENANT`, `HOLT_ZSCALER_CLIENT_ID`, `HOLT_ZSCALER_CLIENT_SECRET` (all three required); optional `HOLT_ZSCALER_API_BASE`.
- Value shape:
  - `HOLT_ZSCALER_TENANT=acme` (vanity subdomain or full `acme.zslogin.net` hostname)
  - `HOLT_ZSCALER_CLIENT_ID=<oauth2_client_id>`
  - `HOLT_ZSCALER_CLIENT_SECRET=<oauth2_client_secret>`
  - `HOLT_ZSCALER_API_BASE=https://api.zsapi.net` (optional, must start with `https://`)
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="zscaler")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=zscaler&nocache=true&showms=true"
```

### Prisma Browser (`prisma`)

- What it needs: an active Prisma Access Browser (Talon / PANW AUF) tenant credential. The Talon classifier (`https://classifier-auf.talon-sec.com/url/lookup/talon`) rejects inactive credentials. The compiled PAN-DB category table in `src/c/filter_probe_prisma.c` holds 90 entries (from the 89 live IDs in `/tmp/pandb_live_categories.tsv`), including ID `45` (`"Browser Runtime Attack"`), `251` (`"Private IP Addresses"`), and `255` (`"Unknown"`).
- Probe registered when active: `prisma-auf` (`auth: "env"`).
- Env vars: `HOLT_PRISMA_AUF_JWT` or `HOLT_PRISMA_AUF_KEY` (either one activates the probe); optional `HOLT_PRISMA_AUF_URL`.
- Value shape:
  - `HOLT_PRISMA_AUF_JWT=eyJ...` (pre-minted `X-Talon-Signature` JWT)
  - `HOLT_PRISMA_AUF_KEY=<signing_key>` (HMAC signing key used to mint a 4-day AUF JWT)
  - `HOLT_PRISMA_AUF_URL=https://classifier-auf.talon-sec.com` (optional base URL override)
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="prisma")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=prisma&nocache=true&showms=true"
```

### Dyknow Cloud (`dyknow`)

- What it needs: a teacher-pushed Dyknow Cloud blocking plan JSON, an active OAuth access token, or a managed Dyknow tenant account. Dyknow has no public categorization API.
- Probe registered when active: `dyknow-cloud-plan` (`auth: "env"`).
- Env vars (any one of three modes activates the probe):
  - Static plan mode: `HOLT_DYKNOW_PLAN_JSON`
  - Direct token mode: `HOLT_DYKNOW_ACCESS_TOKEN`
  - OAuth login mode: `HOLT_DYKNOW_USERNAME` and `HOLT_DYKNOW_CUSTOMER_TOKEN` (optional `HOLT_DYKNOW_PASSWORD`, `HOLT_DYKNOW_VANITY`, `HOLT_DYKNOW_OAUTH_URL`, `HOLT_DYKNOW_API_BASE`)
- Value shape:
  - `HOLT_DYKNOW_PLAN_JSON={"blocked":[...],"allowed":[...]}` (raw JSON or file path to plan JSON)
  - `HOLT_DYKNOW_ACCESS_TOKEN=<oauth_bearer_token>`
  - `HOLT_DYKNOW_USERNAME=student@school.edu`, `HOLT_DYKNOW_CUSTOMER_TOKEN=<tenant_token>`
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="dyknow")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=dyknow&nocache=true&showms=true"
```

### ClassLink (`classlink`)

- What it needs: a ClassLink Analytics+ GWS or anonymous ingest token. ClassLink extensions post SSO and usage telemetry only and have no URL categorization or blocking API, so even when lit up the probe reports `verdict: "unknown"`.
- Probe registered when active: `classlink-analytics-api` (`auth: "env"`).
- Env vars: `HOLT_CLASSLINK_GWS_TOKEN` or `HOLT_CLASSLINK_ANON_TOKEN` (either one activates the probe); optional `HOLT_CLASSLINK_API_URL`, `HOLT_CLASSLINK_ATTRIBUTION_NOTE`.
- Value shape:
  - `HOLT_CLASSLINK_GWS_TOKEN=<gws_bearer_token>`
  - `HOLT_CLASSLINK_ANON_TOKEN=<anon_token>`
  - `HOLT_CLASSLINK_API_URL=https://...` (optional, must start with `https://`)
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="classlink")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=classlink&nocache=true&showms=true"
```

### Gopher Buddy (`gopherbuddy`)

- What it needs: cannot be activated as a web filter. Gopher Buddy is a CDW Chromebook fleet and session telemetry extension with no `webRequest`, `declarativeNetRequest`, `tabs`, `webNavigation`, or `history` permissions and no URL categorization service.
- Env vars: none.
- Value shape: not applicable.
- Where on `edge`: no env file change. Leave dark.
- Restart: not applicable.
- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="gopherbuddy")'
```

### Impero (`impero`)

- What it needs: either a static Impero Backdrop `twin_desired` policy JSON or a managed Impero Backdrop school code and student username to pull tutor-pushed `blockList` / `allowList` rules.
- Probe registered when active: `impero-backdrop` (`auth: "env"`).
- Env vars (either mode activates the probe):
  - Static twin mode: `HOLT_IMPERO_TWIN_JSON`
  - Live Backdrop mode: `HOLT_IMPERO_SCHOOL_CODE` and `HOLT_IMPERO_USERNAME` (both required; optional `HOLT_IMPERO_ACCESS_CODE`, `HOLT_IMPERO_DEVICE_ID`)
- Value shape:
  - `HOLT_IMPERO_TWIN_JSON={"blockList":[...],"allowList":[...],"disableWeb":false}`
  - `HOLT_IMPERO_SCHOOL_CODE=<6_char_school_code>`, `HOLT_IMPERO_USERNAME=student@school.edu`
  - `HOLT_IMPERO_DEVICE_ID=00000000-0000-4000-8000-000000000001` (optional UUID)
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="impero")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=impero&nocache=true&showms=true"
```

### Mobile Guardian (`mobileguardian`)

- What it needs: a Mobile Guardian server-issued enrolled device signature (`sig`, returned by the backend during school device enrollment and not client-derivable) for `GET https://<api_host>/json?sig=<sig>&ver=2.0&action=urlIsAllowed&uri=<url>`. `api_host` is regional, not per-tenant (`https://api.mobileguardian.com` for EU, `https://us-api.mobileguardian.com` for US/Intl).
- Probe registered when active: `mobileguardian-api` (`auth: "env"`).
- Env vars: `HOLT_MOBILEGUARDIAN_DEVICE_SIG` (required); optional `HOLT_MOBILEGUARDIAN_API_BASE`.
- Value shape:
  - `HOLT_MOBILEGUARDIAN_DEVICE_SIG=<server_issued_enrollment_signature>`
  - `HOLT_MOBILEGUARDIAN_API_BASE=https://api.mobileguardian.com` (optional regional override: `https://api.mobileguardian.com` EU or `https://us-api.mobileguardian.com` US/Intl)
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="mobileguardian")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=mobileguardian&nocache=true&showms=true"
```

### NetSupport (`netsupport`)

- What it needs: a NetSupport `classroom.cloud` tenant account ID and enrolled device ID so the probe can fetch `getInternetRestrictionsConfig` and evaluate tutor-pushed tab rules.
- Probe registered when active: `netsupport-ir-api` (`auth: "env"`).
- Env vars: `HOLT_NETSUPPORT_ACCOUNT_ID` and `HOLT_NETSUPPORT_DEVICE_ID` (both required); optional `HOLT_NETSUPPORT_REGION`.
- Value shape:
  - `HOLT_NETSUPPORT_ACCOUNT_ID=<account_slug_or_id>`
  - `HOLT_NETSUPPORT_DEVICE_ID=<device_id>`
  - `HOLT_NETSUPPORT_REGION=us` (optional region slug, for example `us`, `eu`, `uk`)
- Where on `edge`: `/etc/holywisp/edge.env` (or `/etc/holywisp/holt.env` once wired in), mode `0640`, `root:abulxt-wisp`.
- Restart:

```sh
ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

- Verification:

```sh
curl -s https://fracit.al/_holt/api/filter/vendors | jq '.vendors[] | select(.slug=="netsupport")'
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=netsupport&nocache=true&showms=true"
```

## Build and deploy procedure

`libhw_holt.so` is built on `devbox` (`/home/dev/src/holt`) and deployed to `edge:/usr/lib/holywisp/apps/libhw_holt.so`.

### Stale library trap

`hw_deploy` with `target: "holt"` and `mode: "so"` (defined in `/home/dev/src/holyWisp/mcp/lib/registry.mjs`) always copies `/home/dev/src/holt/build-c-release/libhw_holt.so`. It does not read `build-c/libhw_holt.so` or `build/libhw_holt.so`.

If you compile only in `build-c` and then invoke `hw_deploy` without rebuilding `build-c-release` (for example with `build: false`), `hw_deploy` copies the old `build-c-release/libhw_holt.so`, restarts `abulxt-edge-wisp.service`, passes `https://fracit.al/_holt/health` (`200 OK`), and leaves the live API silently running the previous vendor list and probe code.

Always build `build-c-release` explicitly before deploying, and compare SHA-256 hashes between `devbox` and `edge` afterward.

### Exact commands

1. Configure `build-c-release` once if the directory does not exist:

```sh
cmake -S /home/dev/src/holt -B /home/dev/src/holt/build-c-release -DCMAKE_BUILD_TYPE=Release
```

2. Rebuild `hw_holt` inside `build-c-release`:

```sh
cd /home/dev/src/holt && cmake --build build-c-release --target hw_holt -j
```

3. Run the C11 test suite against `build-c-release`:

```sh
ctest --test-dir /home/dev/src/holt/build-c-release --output-on-failure
```

4. Deploy `/home/dev/src/holt/build-c-release/libhw_holt.so` and extension bundles to `edge` via `hw_deploy` (`target: "holt"`, `mode: "all"`, the default mode; use `mode: "so"` for the `.so` only or `mode: "extensions"` for bundles only). `hw_deploy` syncs `/opt/holt/extensions` first (so `pthread_once` offline probes see the new files on startup), backs up the previous `.so` to `.prev`, installs the new `.so` (`0755`), restarts `abulxt-edge-wisp.service`, and checks `https://fracit.al/_holt/health`.

5. Verify the deployed binary hash and live vendor counts:

```sh
sha256sum /home/dev/src/holt/build-c-release/libhw_holt.so
ssh edge 'sha256sum /usr/lib/holywisp/apps/libhw_holt.so'
curl -s https://fracit.al/_holt/api/filter/vendors | jq '{count, configuredCount}'
```

If a deploy breaks `/_holt/health` or a probe, roll back to `.prev` via `hw_deploy_rollback` (`target: "holt"`).

## Extension bundle sync

At startup, `auto_load_ext_dir()` in `/home/dev/src/holt/src/c/hw_module.c` reads `HOLT_EXT_AUTO_DIR` (default `/opt/holt/extensions`; set to empty or `"none"` to disable), walks direct subdirectories for a readable `manifest.json`, and loads each bundle into the `holyWisp` extension runtime.

Two zero-key offline probes read data files directly from `/opt/holt/extensions` (loaded once per process via `pthread_once`):

1. `imtlazarus` (`imtlazarus-offline`, in `src/c/filter_probe_imtlazarus.c`, open action on `edge`):
   - Lookup order: `HOLT_IMT_LIST_PATH`, then `/opt/holt/extensions/imtlazarus/bl/categories.js`, then `/home/dev/.local/share/holt/extensions-staging/imtlazarus/bl/categories.js`.
   - Required file: `/opt/holt/extensions/imtlazarus/bl/categories.js` (9,588,400 bytes, SHA-256 `cc64870a00691f89f0ac5f75556f3a90c61f123beca296fa0add5719050972dd`, 500,766 valid unique domains across 11 categories: gambling, dating, drugs, violence, weapons, social media, games, shopping, entertainment, fashion, education; no adult categories).
   - Source on `devbox`: `/home/dev/.local/share/holt/extensions-staging/imtlazarus` (mode `0700` on `devbox`, so sync commands must pass `--no-owner --no-group --chmod=Du=rwx,Dg=rx,Do=rx,Fu=rw,Fg=r,Fo=r`).
   - Open action on `edge` (2026-12-20): `/opt/holt/extensions/imtlazarus/bl/categories.js` is not synced on `edge`, and `abulxt-edge-wisp.service` runs as `abulxt-wisp:abulxt-wisp` with `ProtectSystem=strict` and `ProtectHome=yes` (hiding `/home/dev/...`). On the currently deployed `.so`, live `imtlazarus` checks return `verdict: "error"` with `category: "Probe error: upstream failure"`; after redeploying `src/c/filter_probe_imtlazarus.c`, missing-file errors return `verdict: "error"` with `category: "IMT category list not found (looked in /opt/holt/extensions/imtlazarus/bl/categories.js)"`. Because `g_imt_state` caches `-1` for the process lifetime, restart `abulxt-edge-wisp.service` after syncing.

2. `smoothwall` (`smoothwall-mini`, in `src/c/filter_vendor_probes.c`):
   - Lookup order: `$HOLT_EXTENSIONS_DIR/smoothwall/mini-blocklist-data/assets`, then `/opt/holt/extensions/smoothwall/mini-blocklist-data/assets`, then `/home/dev/.local/share/holt/extensions/smoothwall/mini-blocklist-data/assets`.
   - Required files: `smoothwall/mini-blocklist-data/assets/` (17 JSON files including `categorydata.json`, `domainsurlscom.json`, `domainsurlsnet.json`, `domainsurlsorg.json`, `domainsurlsother.json`, `domainsurlsuk.json`, `ctirulist.json`, `iwflist.json`).
   - Source on `devbox`: `/home/dev/.local/share/holt/extensions/smoothwall`.
   - Status on `edge` on 2026-12-20: present at `/opt/holt/extensions/smoothwall` and answering in 0 to 1 ms.

Bundles present on `edge:/opt/holt/extensions` on 2026-12-20 (8 total): `contentkeeper`, `goguardian`, `iboss`, `lanschool`, `smoothwall`, `sophos`, `symantec`, `symantec-bp`.

### Sync commands

Sync `imtlazarus` (either minimal 1-file copy for `imtlazarus-offline` or full bundle via `holt_ext_sync({ vendor: "imtlazarus", dryRun: false })`) and refresh `smoothwall` from `devbox` to `edge:/opt/holt/extensions/`, passing `--no-owner --no-group` so `abulxt-wisp` can read them, then restart `abulxt-edge-wisp.service`:

```sh
rsync -az --no-owner --no-group --chmod=Du=rwx,Dg=rx,Do=rx,Fu=rw,Fg=r,Fo=r \
  /home/dev/.local/share/holt/extensions-staging/imtlazarus \
  edge:/opt/holt/extensions/

rsync -az --no-owner --no-group --chmod=Du=rwx,Dg=rx,Do=rx,Fu=rw,Fg=r,Fo=r \
  /home/dev/.local/share/holt/extensions/smoothwall \
  edge:/opt/holt/extensions/

ssh edge 'systemctl restart abulxt-edge-wisp.service'
```

Verify both loaded extensions and offline probes after restart:

```sh
curl -s https://fracit.al/_holt/api/filter/extensions | jq '{count, names: [.extensions[].name]}'
curl -s "https://fracit.al/_holt/api/filter/check?url=bet365.com&vendor=imtlazarus&nocache=true&showms=true"
curl -s "https://fracit.al/_holt/api/filter/check?url=porn.com&vendor=smoothwall&nocache=true&showms=true"
```

## Troubleshooting

| Symptom | Likely cause | Fix |
| :--- | :--- | :--- |
| Vendor shows `configured: false` in `/_holt/api/filter/vendors` | Required `HOLT_*` env vars are unset, empty, or missing one var in a multi-var set (for example Zscaler needs all three of `HOLT_ZSCALER_TENANT`, `HOLT_ZSCALER_CLIENT_ID`, and `HOLT_ZSCALER_CLIENT_SECRET`), or the vendor has no public API | Check `reason` in `GET /_holt/api/filter/vendors`, set all required env vars in `/etc/holywisp/edge.env` (or wired `holt.env`), and run `ssh edge 'systemctl restart abulxt-edge-wisp.service'` |
| Probe error vs genuine allow (`verdict: "error"` vs `verdict: "allow"`) | `verdict: "error"` (`category` starts with `"Probe error: "`) means transport timeout, DNS failure, parse failure, or missing offline list; it is never cached and is excluded from `total` and `roleScore`. `verdict: "allow"` means the upstream answered clean and is cached (300 s L1, 300 s L2) | Retry with `nocache=true&showms=true` to check for transient upstream timeouts (such as a 1500 ms DNS timeout). For `imtlazarus` returning `Probe error: upstream failure`, sync `/opt/holt/extensions/imtlazarus/bl/categories.js` to `edge` and restart |
| Stale library after deploy (old vendor count or missing probe after `hw_deploy`) | Compiled in `build-c` instead of `build-c-release`, or ran `hw_deploy` with `build: false`, so `hw_deploy` copied a stale `/home/dev/src/holt/build-c-release/libhw_holt.so` | Run `cmake --build /home/dev/src/holt/build-c-release --target hw_holt -j`, re-run `hw_deploy` (`target: "holt"`, `mode: "so"`), and compare `sha256sum` on `devbox` and `edge:/usr/lib/holywisp/apps/libhw_holt.so` |
| Dark vendor stays `configured: false` even with a credential set | Env var was placed in `/etc/holywisp/holt.env` before `EnvironmentFile=-/etc/holywisp/holt.env` was added to `abulxt-edge-wisp.service`, file permissions block `abulxt-wisp` (`0600 root:root`), or `SIGHUP` reload was used instead of `systemctl restart` | Confirm `EnvironmentFile=` in `/etc/systemd/system/abulxt-edge-wisp.service`, set `chmod 0640` and `chown root:abulxt-wisp`, run `systemctl daemon-reload && systemctl restart abulxt-edge-wisp.service`, and verify via `GET /_holt/api/filter/vendors` |
| False block on a benign host (such as `example.com`) | Vendor fallback policy fails closed on uncategorized domains (for example `loilo` returns `can: false` and `block` with `Uncategorized` on `example.com`), keyword/suffix rule matched, or a stale L1/L2 Redis cache entry (`holt:fcheck:v1:<slug>:<host>`) is being served | Re-test with `nocache=true` on the single vendor (`vendor=<slug>`). If `nocache=true` changes the verdict, flush or expire the Redis key (`holt:fcheck:v1:<slug>:<host>` and `holt:fcheck:v1:all:<host>`). If the upstream vendor itself returns block on an uncategorized host, inspect `category` and `source` before changing probe policy |
