# Filter provisioning guide

Official provisioning, API access, authentication, and trial options for the remaining unconfigured web filter vendors in Holt (as of 2026-12-18).

Live zero-key C11 probes currently cover **15 of 22** vendors: `goguardian` (Smart Filter), `lightspeed`, `securly`, `linewize`, `cisco`, `iboss`, `fortiguard`, `lanschool`, `blocksi`, `blocksiai`, `aristotlek12`, `senso`, `symantec` (Norton Safe Web), `sophos` (SXL4), and `deledao`.

Unconfigured vendors are hidden from `/check all` and `/bulkcheck` responses and excluded from `total` counts. An explicit single-vendor lookup (`vendor=<slug>`) still returns that vendor's status.

## 1. Palo Alto (`palo`)

- **Current blocker**: `GET /single_cr/?url=<host>` returns the category taxonomy (`cateNames`, IDs 1-255) without a verdict. `POST /query/` returns `captcha validation error` without a solved reCAPTCHA token.
- **Official API path**:
  - **NGFW / Panorama XML API** (with Advanced URL Filtering / PAN-DB license):
    `GET https://<firewall>/api/?type=op&cmd=<test><url><host></url></test>&key=<API_KEY>`
  - **Threat Vault API** (signature/threat metadata):
    Base URL `https://api.threatvault.paloaltonetworks.com/service/v1`, requires an active Threat Prevention or Advanced Threat Prevention subscription and Customer Support Portal API key.
- **Free trial / sandbox**: No free public sandbox API key for live PAN-DB URL lookups. Requires a licensed firewall/VM-Series or Prisma Access tenant.

## 2. Zscaler (`zscaler`)

- **Current blocker**: `POST https://sitereview.zscaler.com/api/lookup` returns HTTP `403 Forbidden` (`Server: Zscaler`) from direct `edge`, WARP, `devbox`, and `174.172.248.87`. `GET /` sets no session cookie.
- **Official API path**:
  - **ZIA Cloud Service API**:
    - `POST /api/v1/urlLookup` (up to 100 URLs per request)
    - `GET /api/v1/urlCategories` and `GET /api/v1/urlCategories/lite`
  - **Authentication**: OAuth 2.0 Client Credentials (recommended) or obfuscated API key plus admin credentials from the ZIA Admin Portal.
- **Free trial / sandbox**: ZIA API access requires an API subscription flag enabled by a Zscaler account team or partner. Separate Cloud Sandbox 30-day trials only cover file submission (`csbapi.zscaler.net`), not URL categorization.

## 3. DNSFilter (`dnsfilter`)

- **Current blocker**: Public resolvers `103.247.36.36` and `103.247.37.37` return the unregistered-IP block page (`45.253.131.226`) for every domain. Chrome Web Store CRX ID `ahailcbfmbjeilfjapehbjlclkeffojh` returns `404`.
- **Official API path**:
  - **Webshrinker Website Category API v3** (owned by DNSFilter):
    `GET https://api.webshrinker.com/categories/v3/<urlsafe_base64_target>`
  - **Authentication**: HTTP Basic Auth with Access Key (username) and Secret Key (password), or pre-signed URLs. No egress IP registration is required for API v3.
- **Pricing / trial**:
  - Prototyping: ~$500/mo (~10,000 queries/mo, 15 req/s).
  - Professional: ~$1,000/mo (~150,000 queries/mo, 30 req/s).
  - Business: ~$2,000/mo (~750,000 queries/mo, 50 req/s).
  - Core DNSFilter offers a 14-day trial that can authorize a static egress IP against `103.247.36.36`.

## 4. Smoothwall / Qoria (`smoothwall`)

- **Current blocker**: Unpacked Chrome Web Store extension (`jbldkhfglmgeihlcaeliadhipokhocnm`, v3.2.8) requires a managed school tenant configuration (`TenantId` UUID / `{glsHash}-devicemgt.smoothwall.cloud`).
- **Provisioning**: Requires a Smoothwall / Qoria multi-tenant deployment or partner/school MDM enrollment payload supplying `TenantId` and client serial (UNCL). No public developer lookup API exists.

## 5. ContentKeeper / Impero (`contentkeeper`)

- **Current blocker**: Unpacked extension (`odoanpnonilogofggaohhkdkdgbhdljp`, v5.1) targets a managed school appliance. The old `re_u.cgi` endpoint submits to an admin reclassification queue and is excluded.
- **Official API path**:
  - **Impero Public REST API**: `https://<org-short-name>.impero.com/public-api/v2/...`
  - **Authentication**: `X-Api-Key` header (default limit ~30 req/60s).
- **Provisioning**: Requires an Impero / ContentKeeper school or enterprise tenant with API access enabled.

## 6. Gaggle (`gaggle`)

- **Current blocker**: No Chrome Web Store filter extension and no public URL categorization API exist.
- **Provisioning**: District-level Google Workspace or Microsoft 365 integration only.

## 7. DrewcoTech Horizon (`drewcotech-horizon`)

- **Current blocker**: No official Chrome Web Store extension or public URL lookup API found.
- **Provisioning**: Closed / community distribution only.

## 8. GoGuardian full categories (enhancement to live `goguardian-sf`)

- **Current state**: `goguardian` is live via `snat.goguardian.com` Smart Filter models (proxy/threat detection, 1:1 with Civil), so adult/games sites without proxy/threat signals return `Clean (Smart Filter)`.
- **Full category path**: Requires a live GoGuardian school-issued bearer token (or `GOGUARDIAN_TOKEN_URL` override; the old `supercoolgenizy/superman` GitHub URL referenced by `smartfoloo/filter-checker` is gone).
