# Local blocklist lanes for the four vendors with no categorization API

`dyknow`, `classlink`, `gopherbuddy` and `impero` have no public categorization API, so they cannot be
lit by a remote lookup. Each one is instead a list that the extension evaluates locally: a teacher
pushes a plan, a tutor pushes a twin, or nothing ships at all. This doc records where the content
actually lives, what shape it has, and what a local-list probe would need.

## Summary, one block per vendor

| Vendor | Bundle path | Format | Size | Blocklist content | Verdict |
| --- | --- | --- | ---: | --- | --- |
| `dyknow` | `tooling/scratch/filters/dyknow-cloud/unpacked/` (also `extensions-staging/dyknowCloud/`) | CRX + unpacked MV3 extension, JS modules | CRX 5,356,986 bytes, 310 files, 9,584,535 bytes unpacked | None ships. The plan is pushed over the `dyknow.me/application_blocking` cabra channel as a QSR tracker state | Local lane available now. `HOLT_DYKNOW_PLAN_JSON` already parses it, with an `@path` file form |
| `impero` | `extensions-staging/impero/` | MV3 extension plus `ChromeOS-Client-MV3.zip` 3,764,708 bytes, JS plus TypeScript declarations | 199 files, 13,352,390 bytes | None ships. The lists arrive over the hub WebSocket as a device twin | Local lane available once the `@path` file form is added to the twin parser |
| `classlink` | `extensions-staging/classlinkOneClick/`, `extensions-staging/classlinkAnalyticsPlus/` | MV3 extension, JS plus HTML plus a policy schema | 27 files 331,110 bytes, 28 files 320,134 bytes | Nothing. No domain list, no taxonomy, no ruleset, and no permission that could block a URL | Nothing to index. The probe stays `HOLT_VERDICT_UNKNOWN` |
| `gopherbuddy` | `extensions-staging/gopherBuddyPremium/` | MV3 extension, webpack bundles plus source maps | 54 files, 53,892,899 bytes | Nothing. No list file, and the manifest carries no URL permission | Nothing to index. The vendor stays dark |

## Where the content is

The archive at `tooling/scratch/filters/` holds 28 vendor extension directories, 1,845 files. Its
`MANIFEST.md` lists 30 `vendor-ruleset-json` files and 5 `category-taxonomy-json` files, but every
one of them belongs to Gaggle, Smoothwall or Forcepoint. Dyknow is the only one of these four
vendors in the archive, and it ships no ruleset file: its data files are `bower.json` (386 bytes),
`package.json` (1,213), `package-lock.json` (292,443) and `manifest.json` (1,791), none of which
carry a domain list.

ClassLink OneClick, ClassLink Analytics+, Gopher Buddy Premium and Impero Backdrop MV3 are not in
the archive at all. They live in the staging bundle root
`/home/dev/.local/share/holt/extensions-staging/`, which is the same root the other offline probes
read from (`/opt/holt/extensions` on the edge). The ext-lane mining reports for them are in
`tooling/scratch/ext_lane/` (`classlinkOneClick.json`, `classlinkAnalyticsPlus.json`,
`gopherBuddyPremium.json`, `impero.json`).

## Dyknow Cloud (`dyknow`)

- Source: `tooling/scratch/filters/dyknow-cloud/unpacked/`, identical to
  `/home/dev/.local/share/holt/extensions-staging/dyknowCloud/` (the three files that matter,
  `js/mjs/qsr/blockingManager.js`, `js/mjs/cabra/helper/urlFilter.js` and `js/mjs/qsr/state.js`,
  are byte-identical between the two).
- Version 7.11.38, extension id `kmpjlilnemjciohjckjadmgmicoldglf`.
- Blocklist content: none ships. The plan arrives over the `dyknow.me/application_blocking` cabra
  channel as a QSR tracker state.

### The plan shape

`js/mjs/cabra/session.js:153` (`_getFrame`) takes `broadcastObject.payload` as the frame. The
blocking plan is the frame's `payload` key. `js/mjs/qsr/blockingManager.js:155` and `:158` read
`rule.type` and branch on it; `:179` and `:182` do the same for URL filtering.

```json
{
  "payload": {
    "type": "whitelist",
    "bundles": [
      {
        "applications": [
          { "name": "khanacademy", "identifier": "khanacademy.org", "os": { "type": "web" } },
          { "name": "testnav", "identifier": "mdmkkicfmmkgmpkmkdikhlbggogpicma", "os": { "type": "chrome" } }
        ]
      }
    ]
  }
}
```

That excerpt is the vendor's own fixture, `dyknowCloud/test/mjs/qsr/blockingManager.tests.js:148`
and `:176`, and the same shape appears in
`dyknowCloud/test/mjs/cabra/activityTrackerSessionAndBlocking.tests.js:70`.

- `type` is exactly `whitelist` or `blacklist`. Any other value is ignored, so the plan type has to
  be validated before use.
- `bundles` is an array of groups, each with an `applications` array. The existing C parser
  (`holt_fp_dyknow_eval_plan`, `src/c/filter_probe_dyknow.c:319`) already unwraps a `payload` key
  and reads `type`, `bundles`, and each application's `identifier` and `os.type`.
- `os.type` is one of `web`, `web-fragment`, `chrome`, `windows`, `mac`.
  `blockingManager.js:133` (`websitesFromBundles`) keeps `web` and `web-fragment` for URL filtering
  and adds `chrome`; `applicationsForOsType` (`:93`) drops the rest.
- `web-fragment` means a URL substring match rather than a whole host. `urlFilter.js:136`
  (`shouldFilterWebsiteWithURL`) and `:147` handle the `web-fragment` branch, and
  `urlFilter.js:108` shows the shipped example `{identifier: "securly.com/blocked", ostype:
  "web-fragment"}`.
- The two lists are evaluated in opposite directions. `whitelist` means allow only what is listed,
  `blacklist` means block only what is listed.

### What the existing probe already does

`HOLT_DYKNOW_PLAN_JSON` (`src/c/filter_probe_dyknow.h:25`) takes the plan JSON as a string, or
`@/path/to/plan.json` to read it from disk (`dk_load_plan_source`, `src/c/filter_probe_dyknow.c:439`).
That is the whole local lane already: the plan is a local file, no network call. The missing piece
is a plain list form, because a teacher plan is a set of application identifiers, not a category
taxonomy.

Category mapping: none exists. The plan carries no category ids. The only labels are the two
plan types, which the current parser renders as `Dyknow Allow-Only Plan` and `Dyknow Block-Only Plan`
(`src/c/filter_probe_dyknow.c`, verdict block).

## Impero (`impero`)

- Source: `/home/dev/.local/share/holt/extensions-staging/impero/`, "Impero Backdrop MV3" version
  4.0.286.
- Blocklist content: none ships. The lists arrive over the hub WebSocket as a device twin.

### The twin shape

`impero/js/serviceWorker.js:35500` handles the frame: `"twin_desired"===t.method &&
this.onTwinUpdatedCallback(t.payload)`. The twin payload keys are in the `TwinSourcePayload` enum
(`impero/js/src/app/enum/general.enum.d.ts:39-43`): `disableWeb`, `lockScreen`, `blockList`,
`allowList`.

```json
{
  "method": "twin_desired",
  "payload": {
    "blockList": ["*example.com*", "*.blocked.example"],
    "allowList": ["*school.edu*"],
    "disableWeb": false,
    "lockScreen": false
  }
}
```

The bare payload without the envelope also parses: `holt_fp_impero_parse_twin`
(`src/c/filter_probe_impero.c:287`) accepts either the `{"method":"twin_desired","payload":{...}}`
envelope or the payload object alone.

- `blockList` and `allowList` are arrays of strings. `impero/js/serviceWorker.js:825241` and `:825562`
  copy them into `Browser.blacklist` and `Browser.whitelist`.
- `disableWeb` is a boolean. When true, every URL is blocked, except `chrome://` pages.
- The matching rule is `Browser._matchList`, `impero/js/serviceWorker.js:327330`:
  `!this.isWebDisabled && !url.startsWith("chrome://") &&
  list.some(entry => url.toLowerCase().includes(entry.replace(/\*/g, "").toLowerCase()))`.
  So the match is a case-insensitive substring of the whole URL, with every `*` stripped from the
  list entry first. A `*` in an entry is a wildcard that is removed before the comparison, so
  `*example.com*` matches any URL containing `example.com`.
- The vendor's own type declaration is `impero/js/src/app/interfaces/general.interface.d.ts:93-96`:
  `allowList?: string[]; blockList?: string[]; disableWeb?: boolean;`.
- Caps in the current C parser: `HOLT_IMPERO_MAX_LIST_ITEMS` 128 entries,
  `HOLT_IMPERO_MAX_ENTRY_LEN` 256 bytes (`src/c/filter_probe_impero.h:74-75`).

### What the existing probe already does

`HOLT_IMPERO_TWIN_JSON` (`src/c/filter_probe_impero.h:43`) takes the twin JSON as a string. Unlike
Dyknow, it has no `@path` form: `src/c/filter_probe_impero.c:785` reads the variable and
passes the value straight to `holt_fp_impero_parse_twin` at `:788`, so a file path in that variable
fails to parse. Adding the `@path` form is the one small change that makes it a real local list.

Category mapping: none. The word `category` has zero hits in the whole bundle, and the twin payload
carries no category ids. The vendor's lists are untyped.

## ClassLink (`classlink`)

- Source: `/home/dev/.local/share/holt/extensions-staging/classlinkOneClick/` (manifest 851 bytes,
  "ClassLink OneClick Extension" 12.7) and
  `/home/dev/.local/share/holt/extensions-staging/classlinkAnalyticsPlus/` (manifest 1,614 bytes,
  "ClassLink Analytics+" 0.6.6).
- Verdict: there is no category data to index. No domain list, no taxonomy table, no ruleset.

Evidence:

- Neither manifest asks for `webRequest`, `declarativeNetRequest`, `history` or `proxy`. OneClick
  asks for `activeTab, tabs, scripting, webNavigation, storage, idle`; Analytics+ asks for
  `alarms, idle, storage, tabs, webNavigation, scripting`. There is no permission that could block a
  URL.
- A scan of every `.js` file in both bundles for `categor`, `blocklist`, `blockList`, `denylist`,
  `denied` and `allowlist` returns nothing. The only hit is `policy` in
  `classlinkAnalyticsPlus/configuration-service.js`, 6 hits, and they are all about managed
  storage policy, not URL policy.
- A scan for embedded domain strings finds one hit, `session-manager.js:7`, the word
  "somewebsite.com" in a property doc comment, which is a test fixture.
- The closest thing to a list is `urlMatchesToIgnore` in
  `classlinkAnalyticsPlus/configuration-service.js:201`, a policy key that holds domains to skip
  when logging. It is an allow list for telemetry, it comes from the district's own managed
  storage, and it is consumed at `classlinkAnalyticsPlus/cl-utils.js:92`:
  `!cfgSvc.IGNORED_URLS.some(match => url.includes(match))`. It never blocks anything.
- The app catalog is fetched at runtime from `betamyapps.classlink.com` and
  `betalaunchpad.classlink.com`, so even the app list is not local.

The current probe already reports this honestly: `src/c/filter_probe_classlink.c:267` and `:363`
set `HOLT_VERDICT_UNKNOWN` rather than inventing a verdict.

## Gopher Buddy (`gopherbuddy`)

- Source: `/home/dev/.local/share/holt/extensions-staging/gopherBuddyPremium/`, "Gopher Buddy for
  Gopher for Chrome Premium" version 1.0.0.15.
- Verdict: there is no category data to index. The extension is a fleet and session telemetry agent.

Evidence:

- The manifest (834 bytes) asks for `alarms, browsingData, storage, idle, identity.email, identity,
  notifications, enterprise.deviceAttributes, enterprise.networkingAttributes`. No
  `webRequest`, no `declarativeNetRequest`, no `tabs`, no `webNavigation`, no `history`. It cannot
  inspect or block a URL.
- `gopherBuddyPremium/extension-ServiceWorker.js` (231,502 bytes) has zero hits for `blocklist`,
  `blockList`, `blocked`, `category`, `categor`, `restriction` and `filtering`. The seven `blocklist`
  hits are all in `vendor.64632322c015de7b.js` and all belong to the Angular router's
  `PRECONNECT_CHECK_BLOCKLIST`, an unrelated internal list of origins the router will not preconnect
  to. The five `category` hits in the same vendor file are Angular i18n plumbing
  ("category for a given value", "category for the defined locale").
- The only data files in the bundle are `manifest.json` (834), `3rdpartylicenses.txt` (21,882) and
  images. There is no list file.
- The four endpoints it uses are telemetry:
  `https://gopher-buddy-prod.appspot.com/check-in` (`extension-ServiceWorker.js:169928`),
  `https://gopher-buddy-prod.appspot.com/support` for help and device info, and
  `https://pubsub.googleapis.com/v1/projects/gopher-buddy-prod/topics/session-ingest:publish`
  (`:167994`).

The current probe is absent by design. `src/c/filter_check.c:2183` returns the "not a web filter"
reason for the slug, and the vendor stays dark.

## What a local-list probe for each would need

| Vendor | Input file | Parser | Category mapping | Proposed env var |
| --- | --- | --- | --- | --- |
| `dyknow` | The QSR blocking plan JSON, `{"payload":{"type":"whitelist"\|"blacklist","bundles":[...]}}` | JSON, unwrap `payload`, read `type`, walk `bundles[].applications[]`, take `identifier` plus `os.type` | None. Two labels only: allow-only plan and block-only plan. `web` and `web-fragment` identifiers are URL rules, the rest are app rules | `HOLT_DYKNOW_PLAN_FILE` |
| `impero` | The device twin JSON, `{"method":"twin_desired","payload":{"blockList":[...],"allowList":[...],"disableWeb":bool}}` | JSON, unwrap `payload` when `method` is `twin_desired`, collect the two string arrays, read `disableWeb` | None. The lists are untyped; the only distinction is block against allow | `HOLT_IMPERO_TWIN_FILE` |
| `classlink` | Nothing exists. The closest candidate is the `urlMatchesToIgnore` policy key | A plain substring list, but it is an allow list for telemetry and carries no category | None. No category vocabulary exists in either bundle | `HOLT_CLASSLINK_IGNORE_LIST` |
| `gopherbuddy` | Nothing exists | No parser. There is no list, no taxonomy and no URL capability | None | `HOLT_GOPHERBUDDY_LIST` |

### Notes on the env var names

The existing convention is `HOLT_<VENDOR>_LIST_PATH` for a file path to a list on disk
(`HOLT_SECURLY_CIPA_LIST_PATH`, `HOLT_NETSUPPORT_CTIRU_LIST_PATH`,
`HOLT_LINEWIZE_FALLBACK_LIST_PATH`, `HOLT_IMT_LIST_PATH`) and `HOLT_<VENDOR>_FILE` for a file
(`HOLT_GAGGLE_EASYLIST_FILE`, `HOLT_SECURLY_IWF_FILE`).

- `HOLT_DYKNOW_PLAN_FILE` and `HOLT_IMPERO_TWIN_FILE` are the file-path twins of the existing
  `HOLT_DYKNOW_PLAN_JSON` and `HOLT_IMPERO_TWIN_JSON`, which both already exist and both already
  take the JSON. The Dyknow probe accepts `@path` today. The Impero probe does not, so
  `HOLT_IMPERO_TWIN_FILE` needs that `@path` branch added to `dk_load_plan_source`-style loading
  before it means anything.
- `HOLT_CLASSLINK_IGNORE_LIST` and `HOLT_GOPHERBUDDY_LIST` are placeholders. ClassLink would be
  `HOLT_CLASSLINK_LIST_PATH` to match the `*_LIST_PATH` convention if a list ever exists, and
  Gopher Buddy would be `HOLT_GOPHERBUDDY_LIST_PATH`. Neither vendor has a list file to point at,
  so neither env var has anything to read, and shipping them would be a fake offline lane.

### The credentials file constrains the plan and twin

`holt_cred_get` (`include/holt/filter_creds.h:4`) reads the process environment first, then
`HOLT_CREDENTIALS_FILE`, default `/etc/holywisp/holt-credentials.env`. That file is parsed as
`KEY=VALUE` lines with an optional `export` prefix, `#` comments and matching quotes. A plan or
twin JSON is a single line of JSON with no newlines, so it does fit, but only if it is quoted and
only if it is short. A real teacher plan carries hundreds of application identifiers, so the file
form is not where these belong.

That makes the `@path` form the right shape for both lanes:

- Dyknow already has it. `HOLT_DYKNOW_PLAN_JSON=@/opt/holt/extensions/dyknow/plan.json` works
  today.
- Impero does not. `HOLT_IMPERO_TWIN_JSON=@/opt/holt/extensions/impero/twin.json` would be parsed
  as JSON today and fail. The `@path` branch has to exist before the Impero lane is real.

### What an offline lane can and cannot buy

- Dyknow and Impero can light up today. Both already parse their local plan and twin with no
  network call. Adding the `@path` file form for Impero, and pointing the two env vars at files on
  the edge, is the whole job.
- ClassLink cannot light up from a local list. Its only list is a telemetry ignore list, which
  would answer "allowed" for everything it names and would say nothing about the rest. The honest
  state stays `HOLT_VERDICT_UNKNOWN` until a district token exists.
- Gopher Buddy cannot light up at all. There is no list and no URL capability in the product. The
  honest state stays dark.

## Where the four vendors sit today

| Slug | Status | Reason in `src/c/filter_check.c` |
| --- | --- | --- |
| `dyknow` | dark, local lane available | "No public categorization API; the extension evaluates teacher-pushed local lists" |
| `classlink` | dark, no local content | "No public categorization API; the extension posts SSO telemetry only" |
| `gopherbuddy` | dark, no local content | "No public categorization API; Gopher Buddy is a CDW Chromebook fleet and session telemetry extension, not a web filter" |
| `impero` | dark, local lane available | "No public categorization API; the extension evaluates tutor-pushed lists locally" |

## Files cited

| Path | Bytes | What it holds |
| --- | ---: | --- |
| `tooling/scratch/filters/dyknow-cloud/unpacked/js/mjs/qsr/blockingManager.js` | 7,914 | The `type` branch, the bundle walk, the `web` / `web-fragment` split |
| `tooling/scratch/filters/dyknow-cloud/unpacked/js/mjs/cabra/helper/urlFilter.js` | 18,560 | The `web-fragment` matching and the core whitelist |
| `tooling/scratch/filters/dyknow-cloud/unpacked/js/mjs/cabra/appBlockingSession.js` | 1,929 | The cabra session that applies the plan |
| `tooling/scratch/filters/dyknow-cloud/unpacked/js/mjs/qsr/state.js` | 3,536 | The tracker state wrapper |
| `tooling/scratch/filters/dyknow-cloud/unpacked/test/mjs/qsr/blockingManager.tests.js` | 12,692 | The vendor's own plan fixture, the excerpt above |
| `extensions-staging/dyknowCloud/js/mjs/settings.js` | 2,610 | The API and OAuth hosts |
| `extensions-staging/impero/js/serviceWorker.js` | 910,716 | The twin handler, the list setter, the `_matchList` rule, the keyword fetch |
| `extensions-staging/impero/js/src/app/interfaces/general.interface.d.ts` | 6,013 | `IKeywordEntry` and the twin field types |
| `extensions-staging/impero/js/src/app/enum/general.enum.d.ts` | 1,769 | `TwinSourcePayload` key names |
| `extensions-staging/classlinkAnalyticsPlus/configuration-service.js` | 32,996 | The policy keys, `urlMatchesToIgnore` |
| `extensions-staging/classlinkAnalyticsPlus/cl-utils.js` | 9,425 | The ignore list consumer |
| `extensions-staging/classlinkAnalyticsPlus/manifest.json` | 1,614 | The permission set |
| `extensions-staging/classlinkOneClick/manifest.json` | 851 | The permission set |
| `extensions-staging/gopherBuddyPremium/extension-ServiceWorker.js` | 231,502 | The telemetry endpoints, no filter logic |
| `extensions-staging/gopherBuddyPremium/manifest.json` | 834 | The permission set |

No credential value appears in this doc. The Impero bundle's static bearer placeholder and the
Gopher Buddy apiToken are named in the bundle but not reproduced here.
