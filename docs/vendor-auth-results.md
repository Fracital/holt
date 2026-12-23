# Vendor authentication results

Every row is a live request made on 2026-12-22 against the endpoint the holt
probe actually calls, with the credential the vendor extension ships in the
archive under `tooling/scratch/filters/` or the vendor's own public API. A
vendor counts as working only when a real success response came back, not a
401 or a 404.

Credential values are redacted as (length, first 6 chars). Nothing in this file
is a credential.

## Table

| slug | env var | endpoint | auth scheme | real HTTP status | response category field | works |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `dnsfilter` | `HOLT_DNSFILTER_TOKEN` | `GET https://api.dnsfilter.com/v1/domains/user_lookup?fqdn=<host>` | `Authorization: Token <jwt>` | 200 | `data.relationships.categories.data[].id` (2 = Adult Content, 19 = Information Technology) | yes |
| `dyknow` | `HOLT_DYKNOW_USERNAME` + `HOLT_DYKNOW_CUSTOMER_TOKEN`, or `HOLT_DYKNOW_ACCESS_TOKEN`, or `HOLT_DYKNOW_PLAN_JSON` | `POST https://oauth.dyknow.me/oauth/authenticate` | `Authorization: Basic <client id:secret>` plus `customer_token` in the body | 401 without the client credential, 401 with a wrong one, 400 `customer_token is invalid` with the shipped one | none yet, the request dies before a token | no |
| `classlink` | `HOLT_CLASSLINK_GWS_TOKEN` or `HOLT_CLASSLINK_ANON_TOKEN` | `POST https://analytics-events.apis.classlink.com/launch/v1p1/url/launch`, `POST https://analytics-events.apis.classlink.com/anonLaunch/v1p0/launch` | `Authorization: gws <token>`, the anonymous path takes `?token=` | 401 `Invalid token` for `gws`, 401 `Invalid OA2 Token` for `Bearer`, 200 for the anonymous path | `domainToken` and `sessionId`, telemetry only, no URL verdict | no |
| `impero` | `HOLT_IMPERO_SCHOOL_CODE` + `HOLT_IMPERO_USERNAME`, or `HOLT_IMPERO_TWIN_JSON` | `POST https://api.global.backdrop.cloud/clusters`, then `GET https://<cluster>/devices/schools/<code>` and `GET https://<cluster>/devices/automatic_login/key` | `Authorization: Bearer 0xBADC0FFEE`, a constant placeholder in the build, plus `X-Impero-Api-Version: impero.v1` | 200 for the cluster lookup, 404 `Couldn't find School` for the school, 404 `school not found, try again` for the login key | none yet, the school does not exist on the cluster | no |
| `netsupport` | `HOLT_NETSUPPORT_ACCOUNT_ID` + `HOLT_NETSUPPORT_DEVICE_ID` | `POST https://api-uksouth.classroom.cloud/api/Devices/getInternetRestrictionsConfig` | `DeviceID` and `AccountID` in the JSON body | 400 `INPUT_DATA_INVALID` for a 32 char hex AccountID, 200 `WEB0001` for every other shape | none yet, the account and device pair is unknown | no |
| `mobileguardian` | `HOLT_MOBILEGUARDIAN_DEVICE_SIG` | `GET https://api.mobileguardian.com/json?sig=<sig>&ver=2.0&action=urlIsAllowed&uri=<url>` | `sig` query parameter | 200 | `status` 0, `message` `No Config`, `data` `No webfilter configuration for this device` | no |
| `prisma` | `HOLT_PRISMA_AUF_JWT` or `HOLT_PRISMA_AUF_KEY` | `POST https://classifier-auf.talon-sec.com/url/lookup/talon?url=<url>`, `GET https://classifier.talon-sec.com/getinfo?url=<url>` | `X-Talon-Signature: <jwt>` | 401 on the lookup, 401 `error_code` 1042 `InactiveUserCredentials` on getinfo, 403 on `idm.talon-sec.com` | none yet, the tenant credential is inactive | no |
| `zscaler` | `HOLT_ZSCALER_TENANT` + `HOLT_ZSCALER_CLIENT_ID` + `HOLT_ZSCALER_CLIENT_SECRET` | `POST https://<tenant>.zslogin.net/oauth2/v1/token`, `GET https://api.zsapi.net/zia/api/v1/urlCategories`, `POST https://api.zsapi.net/zia/api/v1/urlLookup` | OAuth2 client credentials, then `Authorization: Bearer <access token>` | 401 `invalid_client` on the token, 401 `unauthorized` on both API calls | none yet, no access token | no |
| `netspark` | `HOLT_NETSPARK_API_KEY` or `HOLT_NETSPARK_TOKEN` | `GET https://api.netsparkmobile.com/v1/url/check?url=https://<host>/` | `Authorization: Bearer <key>` | 404 on the probe default and on every path variant, 502 on `api.netsparkmobile.com/mobile.php`, 302 to `en/index.php` on `www.netsparkmobile.com/mobile.php` | none, the endpoint does not exist | no |
| `forcepoint` | `HOLT_FORCEPOINT_API_KEY` + `HOLT_FORCEPOINT_ENDPOINT` or `HOLT_FORCEPOINT_FEED_URL` | `GET <endpoint>?host=<host>` | `Authorization: Bearer <key>` | no host to call, every candidate is NXDOMAIN | none | no |
| `akamai-sia` | `HOLT_AKAMAI_SIA_HOST` + `HOLT_AKAMAI_SIA_TOKEN` or `HOLT_AKAMAI_SIA_CLIENT_TOKEN` | `GET https://<host>/etp-report/v3/domains/<host>` | `Authorization: Bearer <token>` | 400 `The authorization header does not have the right format` for Bearer, 400 `Authorization header missing` for none | none yet | no |
| `palo` | `HOLT_PALO_API_URL` + `HOLT_PALO_API_KEY` | `GET <base>/api/?type=op&cmd=<urlencoded cmd>&key=<key>` | PAN-OS XML API key in the query string | no API host in the archive, the public lookup page answers 200 with a reCAPTCHA gate | none | no |
| `gopherbuddy` | none, no probe exists | `GET https://gopher-buddy-prod.appspot.com/check-in?apiToken=<token>` | `apiToken` query parameter | 404 `Error: Page not found` on `/check-in` and `/support` | none | no |

## Tenant identifiers

Each vendor wants an identifier that names one district, campus or tenant. The
archive does not carry any of them, so no tenant scoped vendor can be lit up
from it alone.

| vendor | identifier the credential is scoped to | where it comes from | env var that holds it |
| :--- | :--- | :--- | :--- |
| `dnsfilter` | none, the key is vendor global | the vendor account behind the token, a JWT with `iss` `https://dnsfilter.auth0.com/` and an `aud` of one organisation, valid until 2027-01-24 | `HOLT_DNSFILTER_TOKEN` |
| `dyknow` | `customer_token`, one per tenant | the district's own Dyknow Cloud install, the extension ships an empty value in `js/mjs/settings.js` | `HOLT_DYKNOW_CUSTOMER_TOKEN` |
| `impero` | `school_code`, exactly 6 characters | the school, the global cluster resolver maps any 6 character code to a cluster but the school must exist on it | `HOLT_IMPERO_SCHOOL_CODE` |
| `classlink` | the `gws` token, minted per district and per session | the ClassLink SSO page, the extension scrapes it out of the login page head | `HOLT_CLASSLINK_GWS_TOKEN` |
| `netsupport` | `AccountID`, the NetSupport site account | the district's NetSupport School account | `HOLT_NETSUPPORT_ACCOUNT_ID` |
| `mobileguardian` | the device `sig` of an enrolled device | the enrolled Mobile Guardian device, not any district token | `HOLT_MOBILEGUARDIAN_DEVICE_SIG` |
| `prisma` | tenant host `bfe078e7921507bb`, the Talon tenant | the Prisma Browser tenant, the host appears in `prismaBrowser/background.js`, `startup.js` and `ssoLogin.js` | `HOLT_PRISMA_AUF_JWT` |
| `zscaler` | tenant vanity domain, for example `acme.zslogin.net` | the ZIA tenant | `HOLT_ZSCALER_TENANT` |
| `netspark` | the NetSpark mobile account session | the school's NetSpark account, the endpoint wants a live session | `HOLT_NETSPARK_API_KEY` |
| `forcepoint` | the Forcepoint tenant or the feed host | the tenant's own Forcepoint One deployment | `HOLT_FORCEPOINT_ENDPOINT` |
| `akamai-sia` | the Akamai API host and its EdgeGrid credentials | the tenant's Akamai account | `HOLT_AKAMAI_SIA_HOST` |
| `palo` | the firewall or Panorama base URL and its API key | the district's own Palo Alto deployment | `HOLT_PALO_API_URL` |
| `gopherbuddy` | none, the token is vendor wide | the shipped extension value | none |

## Vendor wide browser keys in the archive

These keys ship inside the extensions, so they work on every browser a
district installs. Each one is checked against the vendor endpoint the
extension itself talks to.

| vendor | key | length and prefix | vendor endpoint it was tried against | result |
| :--- | :--- | :--- | :--- | :--- |
| `dyknow` | OAuth client id and secret in `Authorization: Basic` | (56, `M1NOOH`) | `POST https://oauth.dyknow.me/oauth/authenticate` | the client credential is accepted, the request then fails on `customer_token is invalid`, so the tenant token is the only missing piece |
| `gopherbuddy` | `apiToken` in `extension-ServiceWorker.js` | (22, `dsalj0`) | `GET https://gopher-buddy-prod.appspot.com/check-in` and `/support` | 404, the backend that shipped with the extension is gone |
| `impero` | `Authorization: Bearer 0xBADC0FFEE`, a constant placeholder in the build | (12, `0xBADC0`) | `POST https://api.global.backdrop.cloud/clusters` | the endpoint answers the same for no header, a wrong header and this header, so it is not a credential at all, only a placeholder |

## Notes per vendor

**dnsfilter.** The only vendor that answers a real categorization query. The
probe request returns the category list under
`data.relationships.categories.data`, each entry with an `id` and a `type` of
`categories`. `porn.com` returns id 2, `example.com` returns id 19. The token
is a JWT with `alg` HS256, `iss` `https://dnsfilter.auth0.com/`, one `aud` for
the organisation and an `exp` of 2027-01-24. It is vendor global, not district
scoped, so one copy lights up every district. Live through the edge API on
2026-12-22: `GET /_holt/api/filter/check?url=porn.com&vendor=dnsfilter` returned
`blocked` 1, `verdict` `block`, `category` `Adult Content`.

**dyknow.** Three probes prove the client credential in the extension is the
right one. Without an `Authorization` header the server answers 401
`invalid_client`. With a wrong `Basic` value it answers 401 `invalid_client`.
With the shipped value it answers 400 `invalid_request` with
`error_description` `customer_token is invalid`. The client credential is
accepted, the tenant credential is missing. The vendor OAuth endpoint is
`POST https://oauth.dyknow.me/oauth/authenticate`, not `/token`, which answers
404. The `grant_type` is `http://api.dyknow.com/grant_types/tacet`.

**classlink.** `Authorization: gws <token>` is the scheme the extension uses,
and the server answers `Invalid token` for a made up one. `Bearer` is read as
an OAuth2 token and answers `Invalid OA2 Token`. The anonymous ingest path
`POST /anonLaunch/v1p0/launch` answers 200 with a `domainToken` and a
`sessionId` whether or not a token is supplied, and the parser turns that into
verdict unknown with the category `Analytics telemetry only (no URL verdict)`.
So an anonymous token lights the vendor up but never returns a URL verdict.

**impero.** `POST https://api.global.backdrop.cloud/clusters` answers 200 with
`{"cluster_hostname":"api.us2.backdrop.cloud"}` for any 6 character school code
and `{"error":true,"message":"School not found"}` for every other length. The
cluster then refuses the school with 404 `Couldn't find School` and the
login key path answers 404 `school not found, try again`. The build's bearer is
a placeholder, not a credential.

**netsupport.** The format gate is exact and narrow. A 32 character hex
`AccountID` is refused with 400 `INPUT_DATA_INVALID`, and that holds for
lowercase hex, uppercase hex and mixed case hex. A 32 character `AccountID`
with one non hex character in it passes the gate, and so does a 28 character
hex one. The `DeviceID` field accepts every shape tried, a 32 character hex
one, a GUID in either case and a non hex string, so the gate is on the account
id alone. Everything that passes the gate comes back 200 with `WEB0001`, which
means the account and device pair is unknown. So the account id is a real
NetSupport site account and not a 32 hex device id. The regional host
`api-uksouth.classroom.cloud` is the only one that resolves, `useast`,
`uswest`, `euwest` and `apsouth` do not, and
`nsclassroomapi.azurewebsites.net` does not resolve either.

**mobileguardian.** The endpoint answers 200 for any sig with
`{"status":0,"message":"No Config"}`, the data field says there is no
webfilter configuration for this device. The request shape is right, the device
is simply not enrolled.

**prisma.** `classifier-auf.talon-sec.com` answers 401 for every credential
header tried, `X-Talon-Credential`, `X-Talon-Api-Key`, `Authorization: Bearer`
and `X-Talon-Signature`. A JWT signed with an arbitrary key is refused the
same way, so the tenant signing key is what matters. `classifier.talon-sec.com`
answers 401 with `error_code` 1042 `InactiveUserCredentials`, which is the
legacy credential being dead. `idm.talon-sec.com` answers 403. The tenant host
`bfe078e7921507bb.talon-sec.com` is in the bundle but answers 404 on every
`auf` path tried.

**zscaler.** The token endpoint `POST https://<tenant>.zslogin.net/oauth2/v1/token`
answers 401 `invalid_client` and the legacy `/oauth2/token` answers 404. The API
calls `GET /zia/api/v1/urlCategories` and `POST /zia/api/v1/urlLookup` answer
401 `unauthorized`. No Zscaler extension is in the archive, so there is no
tenant vanity domain to try.

**netspark.** The probe default endpoint `https://api.netsparkmobile.com/v1/url/check`
answers 404, and so do `/url/check`, `/check`, `/v1/url`, `/api/url`,
`/v1/url/isAllowed`, `/v1/urlIsAllowed`, `/v1/category`, `/v1/url/category` and
`/api/v1/url/check`. The api host serves `robots.txt` with 200 and it names
the real endpoints, `/mobile.php?a=block/` and `/mobile.php?my_block_host=`.
Those answer 502 on the api host and 302 to `en/index.php` on the www host, so
the real endpoint needs a live session cookie, not a bearer key. The default
endpoint in the probe should be corrected.

**forcepoint.** Every public candidate host is NXDOMAIN:
`sitelookup.forcepoint.com`, `filter.forcepoint.com`, `filter-api.forcepoint.com`,
`api.forcepoint.com`, `webfiltering.forcepoint.com`, `fgw.forcepoint.com` and
`threatprotection.forcepoint.com`. `forcepoint.com` answers 301 to
`www.forcepoint.com`. The shipped extension is a DLP extension and carries no
API host, only the Chrome Web Store update URL. Without a tenant supplied
feed URL there is nothing to call.

**akamai-sia.** The probe sends `Authorization: Bearer`, but the endpoint
wants EdgeGrid. `Bearer` answers 400 with the detail that the
authorization header does not have the right format, no header answers 400
`Authorization header missing`, and an EdgeGrid style header answers the same
format error. The path
`/etp-report/v3/domains/<host>` exists on `akaa-test.luna.akamaiapis.net`,
which is a test tenant, and `etp-report.akamaiapis.net`, `sia.akamaiapis.net`
and `etp-report.prod.akamaicloud.net` do not resolve.

**palo.** There is no public URL categorization API for Palo Alto, the web
lookup at `urlfiltering.paloaltonetworks.com/query/` answers 200 with a
reCAPTCHA gated form and a `csrfmiddlewaretoken`, and the probe needs a PAN-OS
XML API key against a firewall or Panorama host that the district owns.

**gopherbuddy.** There is no probe for this slug. The extension talks to
`https://gopher-buddy-prod.appspot.com` with an `apiToken` query parameter and
`/check-in` and `/support` both answer 404 with the Google App Engine
`Error: Page not found` page, so the backend is retired.
