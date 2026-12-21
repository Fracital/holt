# Filter provisioning guide

Official provisioning, API access, and environment variables for web filter vendors in Holt (as of 2026-12-20).

Holt defines 44 vendors. 33 have live zero-key C11 probes (`goguardian`, `lightspeed`, `securly`, `contentkeeper`, `linewize`, `cisco`, `iboss`, `fortiguard`, `lanschool`, `blocksi`, `blocksiai`, `aristotlek12`, `senso`, `gaggle`, `symantec`, `smoothwall`, `sophos`, `deledao`, `drewcotech-horizon`, `cloudflare`, `cleanbrowsing`, `adguard`, `quad9`, `controld`, `ultradns`, `imtlazarus`, `interclass`, `loilo`, `cira`, `yandex`, `safesurfer`, `dnsforfamily`, `barracuda`). The remaining 11 need credentials, a tenant, or have no public categorization API (`palo`, `dnsfilter`, `zscaler`, `hapara`, `prisma`, `dyknow`, `classlink`, `gopherbuddy`, `impero`, `mobileguardian`, `netsupport`) and stay dark until their environment variables or tenant accounts exist.

`contentkeeper` and `gaggle` answer without credentials: the ContentKeeper probe derives its key from the fixed client password the product ships with, and the Gaggle guest category API is public. `cisco` queries the OpenDNS FamilyShield DoH resolver (`https://doh.familyshield.opendns.com/dns-query`) with UDP `208.67.222.123:53` fallback under the provider name `cisco-doh`. `quad9` (`quad9-dns`) is malware and phishing threat-intel only and does not filter adult or K-12 content categories on any public tier (all four public Quad9 IPs resolve `porn.com` to a normal address). For DNS resolvers that signal blocks with `NXDOMAIN` (`quad9`, `cleanbrowsing`, `safesurfer`), the probe distinguishes a filter-block `NXDOMAIN` from a genuine nonexistent domain by inspecting the DNS response packet, so a block only appears when the resolver returned a filter-block `NXDOMAIN`. `smoothwall` reads an offline mini-blocklist. `imtlazarus` reads an offline category list shipped in the extension bundle (`bl/categories.js`, 500,766 valid unique domains across 11 categories after rejecting 295 malformed entries including names containing `_`; no adult categories). `interclass` calls `POST https://wf.interclasscloud.com/url_check/v3` without credentials (the DNR guard in the extension bundle fails closed until tenant policy loads). `barracuda` calls `POST https://www.barracudacentral.org/lookups/lookup-reputation` without credentials. `drewcotech-horizon` calls `GET https://drewcotech.com/hrzn.php?url=<url>` without credentials. `loilo` uses the public fallback categorization endpoint in student mode (`is_teacher: false`); `can: false` with a real category returns `block`, while `can: false` with only `Uncategorized` returns `unknown` so uncategorised domains such as `example.com` are not reported as blocked. `dnsfilter` claims a slot via `HOLT_DNSFILTER_TOKEN` only when Webshrinker credentials are absent.

Unconfigured vendors are hidden from `/check all` and `/bulkcheck` responses and excluded from `total` counts. `GET /_holt/api/filter/vendors` reports `configured`, `reason`, `probe`, and `auth` for every vendor, and an explicit single-vendor lookup (`vendor=<slug>`) returns that vendor's status.

Probe failures return `verdict: "error"` with `category: "Probe error: <short reason>"`. Holt calls `interclass`, `barracuda`, and `drewcotech-horizon` directly without credentials, and never submits CAPTCHAs, never strips DOM fields, and never calls WAF-blocked or CAPTCHA-gated public portals (`urlfiltering.paloaltonetworks.com`, `sitereview.zscaler.com`, or unregistered DNSFilter IPs `103.247.36.36` / `103.247.37.37`).

## Environment variables

| Vendor | Env vars | What it buys |
| :--- | :--- | :--- |
| `palo` | `HOLT_PALO_API_URL`, `HOLT_PALO_API_KEY` | Official NGFW or Panorama XML API (`GET <url>/api/?type=op&cmd=<test><url><host></url></test>&key=<key>`, PAN-OS XML API key such as `LUFRPT1...`). Registers `palo-xml-api` with `auth: "env"`. No public URL lookup; the web page is captcha gated. |
| `zscaler` | `HOLT_ZSCALER_TENANT`, `HOLT_ZSCALER_CLIENT_ID`, `HOLT_ZSCALER_CLIENT_SECRET`, optional `HOLT_ZSCALER_API_BASE` | Official ZIA OneAPI via ZIdentity OAuth2 client credentials (`POST https://<vanity_domain>.zslogin.net/oauth2/v1/token` with `audience=https://api.zscaler.com`, then `POST https://api.zsapi.net/zia/api/v1/urlLookup` with raw JSON array body `["<host>"]`). `HOLT_ZSCALER_API_BASE` overrides `https://api.zsapi.net`. Registers `zscaler-zia-api` with `auth: "env"`. |
| `dnsfilter` | `HOLT_WEBSHRINKER_KEY`, `HOLT_WEBSHRINKER_SECRET`, or `HOLT_DNSFILTER_TOKEN` | Webshrinker Website Category API v3 (`GET https://api.webshrinker.com/categories/v3/<urlsafe_b64_url>` with HTTP Basic auth; registers `webshrinker-v3` with `auth: "env"`). When Webshrinker vars are unset, `HOLT_DNSFILTER_TOKEN` (DNSFilter API JWT, current token expires `2027-01-24`; required, no built-in fallback) enables `GET https://api.dnsfilter.com/v1/domains/user_lookup?fqdn=<host>` (`Authorization: Token <token>`; returns category ids such as `2` for `porn.com`; registers `dnsfilter-api` with `auth: "env"`). Stays unconfigured when neither credential set is provided. |
| `hapara` | `HOLT_HAPARA_EMAIL`, optional `HOLT_HAPARA_API_BASE` | Hapara Highlights student config (`/admin/config/highlights`), state (`/hlstate/student/state`), and `HLBusURL` WebSocket (8 s cap). `HOLT_HAPARA_API_BASE` overrides the default API base URL. Registers `hapara-api` with `auth: "env"`. |
| `prisma` | `HOLT_PRISMA_AUF_JWT` or `HOLT_PRISMA_AUF_KEY`, optional `HOLT_PRISMA_AUF_URL` | Prisma Access Browser PANW AUF URL lookup (`GET https://classifier-auf.talon-sec.com/url/lookup/talon?url=...`). `HOLT_PRISMA_AUF_URL` overrides the default lookup endpoint. Registers `prisma-auf` with `auth: "env"`. |
| `classlink` | `HOLT_CLASSLINK_GWS_TOKEN` or `HOLT_CLASSLINK_ANON_TOKEN`, optional `HOLT_CLASSLINK_API_URL`, `HOLT_CLASSLINK_ATTRIBUTION_NOTE` | ClassLink Analytics Plus API lookup (`classlink-analytics-api`, `auth: "env"`). |
| `dyknow` | `HOLT_DYKNOW_PLAN_JSON` or `HOLT_DYKNOW_ACCESS_TOKEN` or (`HOLT_DYKNOW_USERNAME` + `HOLT_DYKNOW_CUSTOMER_TOKEN`), optional `HOLT_DYKNOW_PASSWORD`, `HOLT_DYKNOW_VANITY`, `HOLT_DYKNOW_OAUTH_URL`, `HOLT_DYKNOW_API_BASE`, `HOLT_DYKNOW_CLIENT_BASIC_AUTH` | Dyknow Cloud blocking plan evaluation (`dyknow-cloud-plan`, `auth: "env"`). |
| `impero` | `HOLT_IMPERO_TWIN_JSON` or (`HOLT_IMPERO_SCHOOL_CODE` + `HOLT_IMPERO_USERNAME`), optional `HOLT_IMPERO_ACCESS_CODE`, `HOLT_IMPERO_DEVICE_ID`, `HOLT_IMPERO_CLIENT_TOKEN` | Impero Backdrop list evaluation (`impero-backdrop`, `auth: "env"`). |
| `mobileguardian` | `HOLT_MOBILEGUARDIAN_DEVICE_SIG`, optional `HOLT_MOBILEGUARDIAN_API_BASE` | Mobile Guardian enrolled device URL lookup (`mobileguardian-api`, `auth: "env"`). |
| `netsupport` | `HOLT_NETSUPPORT_ACCOUNT_ID`, `HOLT_NETSUPPORT_DEVICE_ID`, optional `HOLT_NETSUPPORT_REGION` | NetSupport classroom.cloud `getInternetRestrictionsConfig` lookup (`netsupport-ir-api`, `auth: "env"`). |
| `imtlazarus` | `HOLT_IMT_LIST_PATH` | Optional path override for the IMTLazarus extension bundle category list (`bl/categories.js`). Falls back to `/opt/holt/extensions/imtlazarus/bl/categories.js` and then `/home/dev/.local/share/holt/extensions-staging/imtlazarus/bl/categories.js`. |
| `blocksi`, `blocksiai` | `HOLT_BLOCKSI_API_KEY` | Optional API key override for `https://service1.blocksi.net/getRating.json` (`x-api-key` header). Uses the built-in default key when unset. |
| `lightspeed` | `HOLT_LIGHTSPEED_CUSTOMER_ID`, `HOLT_LIGHTSPEED_AGENT_ID`, `HOLT_LIGHTSPEED_API_KEY`, `HOLT_LIGHTSPEED2_CUSTOMER_ID`, `HOLT_LIGHTSPEED3_CUSTOMER_ID` | Optional Lightspeed Relay customer ID, agent UUID, and Relay policy API key overrides for `wss://production-gc.lsfilter.com/` and `https://devices.filter.relay.school/filter/chrome/v2/user_policy`. Default tenant is `62-2124-A000`; second and third cross-check tenants are registered in `filter_probe_secondtenant` as `lightspeed_b` (`62-2201-A000`) and `lightspeed_c` (`60-4811-A000`). |
| `gaggle` | `HOLT_GAGGLE_AUTH` | Optional `X-Gaggle-Auth-Guest` token override for `https://content-filter-api.gaggle.services/client/get-category`. Uses the single shared guest token recovered from a public source when unset (no second token exists). |
| `contentkeeper` | `HOLT_CONTENTKEEPER_SERVER`, `HOLT_CONTENTKEEPER_PUBLIC_KEY`, `HOLT_CONTENTKEEPER_PASSWORD`, `HOLT_CONTENTKEEPER_HOST2` | Optional overrides for the ContentKeeper sync responder base URL, client public key, AES-256-CBC password, and the second-route plain `re_u.cgi` appliance host (`contentkeeper_b`, default `ckf01.millsapisd.net`). Uses the built-in defaults when unset. |
| `deledao` | `HOLT_DELEDAO_AUTH` | Optional override for the Deledao `auth` field on `POST https://cc.deledao.com/GetCategory`. Uses the built-in vendor-wide public API key (`56afc0786f82c9e6fc4d49b5e63789dd`, shared by all Deledao deployments, not a per-tenant secret) when unset. |
| `goguardian` | `HOLT_GOGUARDIAN_ORGRAND`, `HOLT_GOGUARDIAN_ORGRAND2`..`HOLT_GOGUARDIAN_ORGRAND6`, `HOLT_GOGUARDIAN_TOKEN`, `HOLT_GOGUARDIAN_LICENSE_KEY` | District `orgRand` overrides or optional `compRandUuid` bearer token for Panther (`GET https://panther.goguardian.com/api/v1/ext/fullurl/categories?url=<host>`) plus cached district policy (`GET https://snat.goguardian.com/api/v1/ext/policy`). Default district is Albuquerque Public Schools (`fghjloeiiigikmpggkchkjjpobejinko`, `orgID` 15880; Texarkana is dead with `policyVersion: -1` and empty categories). Cross-check tenants registered in `filter_probe_secondtenant`: `goguardian_b` (Albuquerque), `goguardian_c` (Boerne ISD Texas, `lebhpmlligofigppnjkflmkagdgagcaj`, `orgID` 18974), `goguardian_d` (Milwaukee Public Schools, `dmhpekdihnngbkinliefnclgmgkpjeoo`, `orgID` 11218), `goguardian_e` (Explore Academy, `jjfeehgdeghiknkilcildnjofkcndjcm`, `orgID` 22387), and `goguardian_f` (Hoover City Schools, `hpgndaipaddppljndnfgikkonikhiljm`, `orgID` 8235). Reports a probe error when Panther fails or returns empty categories; never fabricates keyword verdicts. |
| `linewize` | `HOLT_LINEWIZE_EMAIL` | Optional student email for regional discovery across `beta-1`, `sit`, `syd-1`, `syd-2`, `uk-1`, `us-1` (`/get/configuration/userid` and `/get/configuration/chrome-extension` with `X-Actor-Id`). Falls back to `mvgateway.syd-1.linewize.net`. |
| `securly` | `HOLT_SECURLY_EMAIL` | Optional school email for Securly cluster discovery (`crextn/cluster`). Extension version is fetched from `update-manifest.xml` (highest semver, 6 h cache). |
| `iboss` | `HOLT_IBOSS_SECURITY_KEY` (or `IBOSS_SECURITY_KEY`), `HOLT_IBOSS_CLUSTER`, `HOLT_IBOSS_EMAIL` | Overrides the default iBoss cloud key, cluster host, and email for `performUrlFiltering`. Intrinsic bypass and allow domains short-circuit before the cloud call. |
| `lanschool` | `HOLT_LANSCHOOL_HOST` (or `CIVIL_REP_LANSCHOOL_URL`), `HOLT_LANSCHOOL_NODES`, `HOLT_LANSCHOOL_GROUP_ID` | Overrides the default Netsweeper node (`filter.wavenetcloud.netsweeper.com:3431`), comma-separated node list (`HOLT_LANSCHOOL_NODES`), and numeric group ID. The node hostname is the tenant selector (verified secondary tenants `lanschool_b` through `lanschool_j` are registered in the shared second-tenant registry); on a given node, the numeric group ID does not change which policy is applied. |
| `aristotlek12` | `HOLT_ARISTOTLE_HOST`, `HOLT_ARISTOTLE_SECRET`, `HOLT_ARISTOTLE_HOST2`, `HOLT_ARISTOTLE_SECRET2`, `HOLT_ARISTOTLE_HOST3`, `HOLT_ARISTOTLE_SECRET3` | Overrides the primary (`lenape.aristotleinsight.com`), second (`aristotlek12_b`, default `hamiltoncstn.aristotleinsight.com`), and third (`aristotlek12_c`, default `aims.aristotleinsight.com`) Aristotle K12 WebSocket hosts and agent secrets. All three use MessagePack binary frames with auth key `aristotle-chrome-agent`. (`warrencs.aristotleinsight.com` accepts the WebSocket handshake but rejects all known secrets, so it is not registered.) |
| `cdp` | `HOLT_CDP_URL` | Optional Chrome DevTools Protocol base URL for wildcard fallback (`chrome-cdp`). No default; provider does not register when unset. |
| `extensions` | `HOLT_EXT_AUTO_DIR` | Directory of unpacked vendor extension bundles to auto-load at init (`auto_load_ext_dir()` in `src/c/hw_module.c`). Defaults to `/opt/holt/extensions`; empty or `"none"` disables it. |
| `guard` | `HOLT_GUARD_IP_ALLOW` | Comma-separated IPv4 addresses and CIDR blocks whose clients bypass the guard challenge (`src/c/guard_ip_allow.c`). No default; empty when unset. |
| `warp` | `HOLT_WARP_DISABLE`, `HOLT_WARP_STATE_PATH` | Disables or relocates WARP `SO_MARK` fwmark selection (default `/run/abulxt-edge-router/warp.json`). |

### Zscaler OneAPI (`zscaler`)

Implemented in `src/c/filter_probe_zscaler.c` (`holt_fp_zscaler_register()`). When `HOLT_ZSCALER_TENANT`, `HOLT_ZSCALER_CLIENT_ID`, and `HOLT_ZSCALER_CLIENT_SECRET` are all set and non-empty, Holt registers `zscaler-zia-api` with `auth: "env"`:

- `HOLT_ZSCALER_TENANT`: ZIdentity vanity domain, either bare (`acme`, expanded to `https://acme.zslogin.net/oauth2/v1/token`) or a full hostname (`acme.zslogin.net`).
- Token request: `POST https://<vanity_domain>.zslogin.net/oauth2/v1/token` with `Content-Type: application/x-www-form-urlencoded` and form body `grant_type=client_credentials&client_id=...&client_secret=...&audience=https%3A%2F%2Fapi.zscaler.com`. The token is cached in memory until 30 s before `expires_in` and cleared on HTTP 401. (The legacy route `POST https://api.zsapi.net/zia/api/v1/authenticate` with `{"username","password","apiKey"}` returns 401 without legacy credentials.)
- Category vocabulary: ships a compiled-in table of the 110 predefined ZIA leaf categories (`val -> name` and `superCategory`, excluding per-tenant custom categories) and opportunistically refreshes `GET https://api.zsapi.net/zia/api/v1/urlCategories` (bounded to 256 KiB, cached per tenant, falling back to the compiled-in table on HTTP 403 IP-allowlist or transport errors).
- Lookup request: `POST https://api.zsapi.net/zia/api/v1/urlLookup` with `Authorization: Bearer <access_token>`, `Content-Type: application/json`, and raw JSON array body `["<host>"]`. Responses carry leaf category arrays in `urlClassifications` (for example `["REFERENCE_SITES","INTERNET_SERVICES"]`) and a separate `urlClassificationsWithSecurityAlert` array. Set `HOLT_ZSCALER_API_BASE` (must start with `https://`) to override `https://api.zsapi.net`.
- Public `sitereview.zscaler.com` note: `POST https://sitereview.zscaler.com/api/lookup` returns HTTP 403 (`Server: Zscaler`) even with a full Chrome 131 header set and session cookie from `GET /`, confirming IP/egress enforcement rather than a header check.
- Verdict: non-empty `urlClassificationsWithSecurityAlert` returns `block`; otherwise `urlClassifications` is checked against the blocked category set, returning `block`, `unknown` (for `MISCELLANEOUS_OR_UNKNOWN`, `UNKNOWN`, `UNCATEGORIZED`, `NONE`, or empty), or `allow`.

### Barracuda Central (`barracuda`)

Implemented in `src/c/filter_probe_barracuda.c` (`holt_fp_barracuda_register()`), registered unconditionally as `barracuda-web` with `auth: "none"`:

- Request: `POST https://www.barracudacentral.org/lookups/lookup-reputation` with `Content-Type: application/x-www-form-urlencoded`, `Referer: https://www.barracudacentral.org/lookups/lookup-reputation`, and body `lookup_entry=<host>&cid=&submit=Check+Reputation`.
- Verdict: parses `<p class="success-message">` or `<p class="failure-message">` (returns a probe error when neither block is present, such as on a CAPTCHA or rate-limit page). A listing on Barracuda's Intent Block List is an authoritative `block` (reporting the extracted category or `"Intent Block List"`). Otherwise, `<strong>` categories after `"found under the following categories:"` return `block` when any matches the blocked set (pornography, gambling, malware, phishing, proxy avoidance, and related categories) and `allow` for benign categories. Domains absent from the WebFilter content database and not on the Intent Block List return `unknown` with category `"Uncategorized"`.

### InterCLASS (`interclass`)

Implemented in `src/c/filter_probe_interclass.c` (`holt_fp_interclass_register()`), registered unconditionally as `interclass-api` with `auth: "none"`:

- Request: `POST https://wf.interclasscloud.com/url_check/v3` with headers `Accept: application/json`, `Content-Type: application/json;charset=UTF-8`, and `Cache-Control: no-cache`, and JSON body `{"user_mailaddress":"probe@example.invalid","target_url":"https://<host>/","category_list":"101,102,...,2403","alert_category_list":[],"org_id":-1,"group_id":-1,"parent_org_id":-1}`.
- Behavior: sending all 150 numeric leaf category IDs from `filter_category.json` (`101` to `2403`) causes the server to return the exact category IDs for categorized domains and `PASS` with an empty list for uncategorized domains. The probe maps those IDs to English category names and applies the K-12 blocked category policy. Verified live on 6 of 6 test hosts with no credential. The DNR guard in the extension bundle fails closed until tenant policy loads, so Holt uses this direct probe instead.

### DrewcoTech Horizon (`drewcotech-horizon`)

Implemented in `src/c/filter_probe_drewcotech.c` (`holt_fp_drewcotech_register()`), registered unconditionally as `drewcotech-hrzn` with `auth: "none"`:

- Request: `GET https://drewcotech.com/hrzn.php?url=<percent-encoded URL>` with header `Accept: application/json`.
- Verdict: requires a JSON response with both a boolean `blocked` field and a non-empty string `domain` field. `blocked: true` returns `block` with the reported `category`; `blocked: false` returns `allow`.

### IMTLazarus (`imtlazarus`)

Implemented in `src/c/filter_vendor_probes.c`, registered unconditionally as `imtlazarus-offline` with `auth: "none"`:

- Source: reads the offline category blocklist shipped inside the IMTLazarus extension bundle (`bl/categories.js`), checking `HOLT_IMT_LIST_PATH`, then `/opt/holt/extensions/imtlazarus/bl/categories.js`, then `/home/dev/.local/share/holt/extensions-staging/imtlazarus/bl/categories.js`.
- Contents: 500,766 valid unique domains across 11 categories (gambling, dating, drugs, violence, weapons, social media, games, shopping, entertainment, fashion, and education; no adult categories) after rejecting 295 malformed entries including names containing `_`. Matches parent-domain suffixes the same way the extension does.

### `HOLT_CDP_URL`

- Purpose: base URL of a Chrome DevTools Protocol endpoint. When set and non-empty, `holt` registers the wildcard filter provider (`*`, probe name `chrome-cdp`, implemented by `chrome_cdp_probe_check` in `src/c/filter_vendor_probes.c`) that drives real Chrome to load a page and classify the result.
- Default: no default; the provider does not register at all when unset or empty.
- Format: HTTP base URL pointing at Chromium's `--remote-debugging-port` listener.
- Example: `http://127.0.0.1:9222`

### `HOLT_EXT_AUTO_DIR`

- Purpose: directory of unpacked vendor extension bundles to auto-load on startup. Implemented by `auto_load_ext_dir()` in `src/c/hw_module.c` (line 974). It walks direct subdirectories, checks for a readable `manifest.json` in each one, and installs each bundle through the extension runtime registry.
- Default: `/opt/holt/extensions`. Setting it to an empty string or `none` disables auto-loading.
- Format: filesystem directory path containing one subdirectory per unpacked extension bundle.
- Example: `/opt/holt/extensions`

### `HOLT_GUARD_IP_ALLOW`

- Purpose: comma-separated list of IPv4 addresses and CIDR blocks whose clients bypass the guard challenge page. Implemented in `src/c/guard_ip_allow.c` (`include/holt/guard_ip_allow.h`). Consulted in `src/c/guard_routes.c` (line 412), where `ip_allowed` feeds the `decision = "allow"` branch instead of `"challenge"`.
- Default: no default; feature disabled when unset or when every entry is malformed (zero entries loaded).
- Format: comma-separated IPv4 dotted-quad addresses (treated as `/32`) and IPv4 CIDR blocks with prefix lengths `1` to `32`, up to 256 entries. Leading and trailing spaces or tabs around each entry are trimmed. IPv4-mapped IPv6 client addresses such as `::ffff:203.0.113.7` are accepted and compared as IPv4 for dual-stack sockets.
- Safety rules: a malformed entry or a `/0` prefix is ignored rather than widening the allowlist. The allowlist bypasses the challenge only; a held or pinned client, permanent decoy referer, filter vendor referer, decoy cookie, or obvious scraper (without verified crawler status) still receives `"cover"`.
- Example: `203.0.113.7,198.51.100.0/24`

## Vendors without a public lookup API

`contentkeeper`, `gaggle`, `interclass`, `barracuda`, and `drewcotech-horizon` have live zero-key probes, and `smoothwall` and `imtlazarus` read offline lists (see the summary at the top of this file). The 11 credentialed, tenant-gated, or non-filter vendors stay dark unless configured.

### Gopher Buddy (`gopherbuddy`)

Gopher Buddy ("Gopher Buddy for Gopher for Chrome Premium" by CDW Amplified for Education) is a Chromebook fleet and session telemetry extension, not a web filter. Its manifest declares no `webRequest`, `declarativeNetRequest`, `tabs`, `webNavigation`, or `history` permissions, so it cannot inspect or block URLs. Its recovered endpoints are `GET https://gopher-buddy-prod.appspot.com/check-in?apiToken=<token>&domain=&deviceId=&email=` (licensing and device details) and `POST https://pubsub.googleapis.com/v1/projects/gopher-buddy-prod/topics/session-ingest:publish?key=<AIzaSy key>` (session pings). It stays dark because there is no categorization service behind it.

## LanSchool Air note

LanSchool Air is not implementable server-side because its URL verdict depends on a local Chrome native-messaging host running on the managed device. Do not add a separate LanSchool Air vendor entry that can only ever report unconfigured. The existing `lanschool` entry uses the Netsweeper node protocol against `https://filter.wavenetcloud.netsweeper.com:3431`; the node hostname selects the tenant and its policy (per-district nodes exist and carry distinct policy names), while the numeric group ID does not change the applied policy on a given node.

## Lightspeed signature verification

Lightspeed replies are verified with Ed25519 over recursive sorted canonical JSON (with the `signature` key dropped) using the public key `EL37vf6CEFtOP+141jvhQhNmHTQtQovjLxdTPBlZYTw=` whenever Holt is compiled with `HOLT_HAVE_OPENSSL_CRYPTO=1` (or `HOLT_HAVE_OPENSSL=1`) and linked against `OpenSSL::Crypto`. Forged or unsigned replies are rejected with `HOLT_VERDICT_ERROR`. When OpenSSL is not compiled in, the probe still runs and sets `source` to `"lightspeed-ws-unverified"`.

## Extension catalog ID mismatches

The extension catalog at `/home/dev/.cache/holt-ext-index/catalog.json` (generated by `tools/extnav.mjs` from `Filter-Sources/main/extensions.json` plus `CIVIL_ADDITIONS`) records each extension's Chrome Web Store or Omaha ID. When an unpacked bundle under `/home/dev/.local/share/holt/extensions-staging/<folder>/` has no `manifest.key`, Chrome and `extnav.mjs` fall back to `sha256(absolute_bundle_path)` mapped to `a-p` nibbles, so the derived ID intentionally differs from the catalog ID.

The following four cases are expected and documented, not bugs:

| Vendor | Catalog folder | Catalog ID | Derived ID (staging) | Reason |
| :--- | :--- | :--- | :--- | :--- |
| `impero` | `impero` | `jjpmjccpemllnmgiaojaocgnakpmfgjg` | `jnnejhhnkmjfggogngajkbcckjnionla` | Bundle has no `manifest.key`; host falls back to path-derived ID from `/home/dev/.local/share/holt/extensions-staging/impero`. |
| `netsupport` | `netsupport` | `gcjpefhffmcgplgklffgbebganmhffje` | `nfblomkellpmloemdpbifkagfndpmljf` | Bundle has no `manifest.key`; host falls back to path-derived ID from `/home/dev/.local/share/holt/extensions-staging/netsupport`. |
| `classlink` | `classlinkAnalyticsPlus` | `ihidolefpgnimlmgfljonacidpkmbhcl` | `mjbokmgfdmggdiiledcgfcpfehdgfmgi` | Bundle has no `manifest.key`; host falls back to path-derived ID from `/home/dev/.local/share/holt/extensions-staging/classlinkAnalyticsPlus`. |
| `dyknow` | `dyknowCloud` | `kmpjlilnemjciohjckjadmgmicoldglf` (was `ehldjdeaoebgafllfobddbfbfpmammmc`) | `kmpjlilnemjciohjckjadmgmicoldglf` | Previously mismatched because `CIVIL_ADDITIONS` stored Securly's Omaha update-manifest `appid` (`ehldjdeaoebgafllfobddbfbfpmammmc`). The bundle's real `manifest.key` hashes to `kmpjlilnemjciohjckjadmgmicoldglf`; `tools/extnav.mjs` now records `id: kmpjlilnemjciohjckjadmgmicoldglf` and keeps `fetchId: ehldjdeaoebgafllfobddbfbfpmammmc` for `update-manifest.xml` fetches. |

Other unpacked bundles without `manifest.key` follow the same path-derived fallback rule. `securly` (`securly`) is an additional key-derived mismatch: its catalog ID is `ckecmkbnoanpgplccmnoikfmpcdladkc` (Securly's Omaha feed `appid`), while the staged bundle's `manifest.key` hashes to `iheobagjkfklnlikgihanlhcddjoihkg`.
