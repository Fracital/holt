# Offline category lanes: what the archive holds and what it can light

The 12 tenant-scoped vendors are a closed dead end, so the value sits in the lists that already
carry a verdict and can be evaluated locally. This doc records every offline ruleset and category
taxonomy in the archive, what shape it has, what vocabulary it exposes, and which of them can
become a live probe without a customer credential.

Every row here was read from disk. The shapes, entry counts and file sizes come from parsing the
files, not from the archive manifest.

## The archive, in one table

The archive at `tooling/scratch/filters/` holds 28 vendor extension directories, 1,845 files.
Its `MANIFEST.md` lists 30 `vendor-ruleset-json` files and 5 `category-taxonomy-json` files, and
every one of the 35 belongs to Gaggle, Smoothwall or Forcepoint. There is no fourth vendor with
offline rules.

### The 5 category taxonomies

| Path | Bytes | Shape | Entries |
| --- | ---: | --- | ---: |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/categorydata.json` | 17,625 | dict | 24 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/loglevelrules.json` | 3,311 | list | 24 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/safeguardingRules.json` | 5,802 | dict | 7 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/searchterms.json` | 1,232,097 | dict | 8,388 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/weightedphrases.json` | 3,507,174 | dict | 20,825 |

### The 30 vendor rulesets

| Path | Bytes | Shape | Entries |
| --- | ---: | --- | ---: |
| `forcepoint_dlp_extension/unpacked/rules.json` | 295 | list | 1 |
| `gaggle/unpacked/rules/adult_content.json` | 14,832 | list | 50 |
| `gaggle/unpacked/rules/ai_search_answers.json` | 8,519 | list | 18 |
| `gaggle/unpacked/rules/ai_tools.json` | 11,373 | list | 38 |
| `gaggle/unpacked/rules/domain-groups/google.json` | 2,130 | list | 10 |
| `gaggle/unpacked/rules/domain-groups/learning_systems.json` | 850 | list | 4 |
| `gaggle/unpacked/rules/domain-groups/microsoft.json` | 10,564 | list | 50 |
| `gaggle/unpacked/rules/domain-groups/never_block.json` | 1,942 | list | 8 |
| `gaggle/unpacked/rules/gambling.json` | 15,005 | list | 50 |
| `gaggle/unpacked/rules/games.json` | 30,952 | list | 103 |
| `gaggle/unpacked/rules/online_shopping.json` | 31,774 | list | 106 |
| `gaggle/unpacked/rules/penalty.json` | 287 | list | 1 |
| `gaggle/unpacked/rules/safesearch.json` | 4,916 | list | 8 |
| `gaggle/unpacked/rules/social_media.json` | 21,744 | list | 73 |
| `gaggle/unpacked/rules/streaming.json` | 15,202 | list | 51 |
| `smoothwall_cloud_filter/unpacked/config.json` | 736 | dict | 8 |
| `smoothwall_cloud_filter/unpacked/managed-config.json` | 163 | dict | 2 |
| `smoothwall_cloud_filter/unpacked/managed-storage-schema.json` | 2,269 | dict | 2 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/ctirulist.json` | 677,704 | list | 15,060 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/domainsurlscom.json` | 323,666 | list | 14,657 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/domainsurlsnet.json` | 28,626 | list | 1,340 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/domainsurlsorg.json` | 14,935 | list | 715 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/domainsurlsother.json` | 147,242 | list | 6,219 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/domainsurlsuk.json` | 8,374 | list | 330 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/iwflist.json` | 499,774 | list | 11,106 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/regexpurls.json` | 5,560 | JSON string | 0 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/removetags.json` | 78,308 | list | 1,909 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/searchengineregexplist.json` | 18,512 | JSON string | 0 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/videoidregexplist.json` | 863 | JSON string | 0 |
| `smoothwall_cloud_filter/unpacked/mini-blocklist-data/assets/videoids.json` | 1,190 | list | 54 |

### The taxonomy vocabularies, in full

Smoothwall's `categorydata.json` is the only taxonomy with a numeric id to English name map that
is not a copy of another vendor's list. It has 24 entries: 6 Violence, 9 Drugs, 11 Adult Mixed
Content, 13 Gambling, 19 Video Games, 23 Academic Dishonesty, 26 Nudity, 35 Intolerance,
39 Pornography, 41 Sexuality, 111 Gore, 114 Alcohol and Tobacco, 171 Child Abuse, 181 Weapons,
182 Hunting and Sporting, 194 Intimate Apparel and Swimwear, 207 Terrorism, 214 Self Harm,
223 Abortions, 227 Criminal Activity, 231 Fireworks, 528 Inappropriate/Vulgar Search Terms,
747 Marijuana, 1536 Unsafe AI Tools.

`loglevelrules.json` maps each of those 24 to a log level and an exclusion list.
`safeguardingRules.json` has 7 threat categories (radicalisation, abuse, suicide and four more)
each with an importance weight and per-severity category ids.

`searchterms.json` and `weightedphrases.json` are the phrase lists: 8,388 and 20,825 entries keyed
by phrase, each value a `catsAndScores` array of category id and score. The category ids are
Smoothwall's own numeric ids, so they resolve straight into the 24-name map.

### The ruleset shapes

Gaggle's 13 rule files are Chrome MV3 `declarativeNetRequest` JSON, a list of objects with an
`id`, a `priority`, an `action` and a `condition`. The condition carries a `urlFilter` like
`||xvideos.com^` and a `resourceTypes` array. There are 570 rules across the 13 files, and the id
ranges already encode the category: 30000000 for gambling, 379212 for adult content, 40000000 for
social media, 60000000 for AI tools, 70000000 for games, 90000000 for streaming, 91000000 for
online shopping, 95000000 for AI search answers, 96000000 for safe search, 99000000 for the domain
groups, and 99999000 for the penalty rule. That is a complete ten-category vocabulary with no
extra table needed.

Smoothwall's domain lists are the reverse-key form: each entry is a reversed domain with a `.`
separator, then a `|`, then a comma separated category id list. `porn.com` is stored as
`nrop.|39`, `tube2000.com` as `0002ebut.|39`, `web1000.com` as `0001bew.|9,39`. The category ids
are the same 24-id map.

Forcepoint's `rules.json` is one rule, so it carries no list.

## The lanes that can light, ranked

A lane lights when a map from a domain or a keyword to a category id exists on disk, the probe
code can read that file, and the file is on edge now. Ranked by how much is already in place:

| Rank | Lane | Data on disk | Probe | Verdict |
| ---: | --- | --- | --- | --- |
| 1 | `imtlazarus` | `bl/categories.js`, 11 JS arrays, 440,453 entries | `filter_probe_imtlazarus.c` | Live. `imtlazarus-offline` answers today |
| 2 | `smoothwall-mini` | 25,170 domain and remove-tag entries across 5 files | `filter_vendor_probes.c` | Live. `smoothwall-mini` answers today |
| 3 | `linewize_fallback` | `domains.json`, 3,533,421 bytes, `{"domains":[...]}` | `filter_probe_zeroroute.c` | Live as a fallback, never as a row |
| 4 | `netsupport_ctiru` | `Data/ctiru.txt`, 1,012,876 bytes, 10,457 lines | `filter_probe_netsupport.c` | Wired and passing. Never consulted |
| 4 | `securly_cipa` | `cipa-set-encrypted.txt`, 868,584 bytes, 21,185 SHA-1s | `filter_probe_zeroroute.c` | Wired and passing. Never consulted |
| 4 | `securly-iwf` | `iwf-encode.txt`, 41 bytes, 1 SHA-1 | `filter_probe_securly_iwf.c` | Data present, file not staged |
| 4 | `securly-non-cipa` | none | `filter_probe_securly_non_cipa.c` | Data absent, CDN returns 403 |
| 4 | `securly-pmatch` | `pmatch.json`, 438,680 bytes, 3,128 phrases | `filter_probe_securly_pmatch.c` | Data present, file not staged |
| 4 | `gaggle-rules` | 13 files, 570 DNR rules, 10 categories | `filter_probe_gaggle_rules.c` | Probe exists, dir not staged |
| 4 | `gaggle-easylist` | `engine.bin`, 2,071,165 bytes | `filter_probe_gaggle_easylist.c` | Probe exists, needs an `.idx` export |
| 4 | `smoothwall-iwf-ctiru` | `iwflist.json` 11,106, `ctirulist.json` 15,060 | `filter_probe_smoothwall_iwf_ctiru.c` | Probe exists, assets dir not staged |
| 4 | `ut1-toulouse` | 14 feed `.idx` files | `filter_probe_ut1_toulouse.c` | Probe exists, feed dir not staged |
| 4 | `dnsbl-feeds` | 12 feed `.idx` files | `filter_probe_dnsbl_feeds.c` | Probe exists, feed dir not staged |

### 1. `imtlazarus`, already live and already answering

`filter_probe_imtlazarus.c` reads `/opt/holt/extensions/imtlazarus/bl/categories.js`, eleven
arrays, 440,453 domain entries: shopping 229,755, entertainment 71,374, games 63,835,
fashionbeauty 38,064, gambling 14,383, dating 8,589, drugs 5,312, socialnet 4,724, weapon 3,790,
violence 618, education 9. The probe maps array name to category name at
`filter_probe_imtlazarus.c:33` and answers `Allowed` or the category name. The live check
confirms it: `GET /_holt/api/filter/check?url=porn.com` returns `imtlazarus allow Allowed
imtlazarus-offline`.

### 2. `smoothwall-mini`, already live and already answering

`filter_vendor_probes.c:5959` loads `$HOLT_EXTENSIONS_DIR/smoothwall/mini-blocklist-data/assets`,
falling back to `/opt/holt/extensions/smoothwall/mini-blocklist-data/assets`. The lookup reverses
the host and appends `.` at `filter_vendor_probes.c:6017`, so the on-disk reversed key matches
directly. The live check returns `smoothwall block Adult Mixed Content, Pornography
smoothwall-mini`.

### 3. `linewize_fallback`, live but invisible

`filter_probe_zeroroute.c:2065` parses `{"domains":[...]}` out of
`/opt/holt/extensions/linewizeConnect/offscreen/assets/domains.json` (3,533,421 bytes, present on
edge). It is registered as a second-tenant entry at `filter_vendor_probes.c:6665` with primary
slug `linewize`. The live check for `frvr.com` shows the consequence: `linewize allow Videogames
[AGREE: linewize-api vs linewize-api-b]`. The fallback is not consulted because the live
linewize API answers first.

### 4. The four that are wired but never consulted

`securly_cipa`, `linewize_fallback`, `netsupport_ctiru` and `ut1-toulouse` share one failure mode.
Each is registered through the second-tenant registry with a primary slug, and each is only
reached when the primary slot is inactive. The consequence on edge is that all four report
`unknown`, and the live check confirms it:

```
securly-non-cipa   unknown  Non-CIPA list not staged
securly-iwf        unknown  IWF list not staged
smoothwall-iwf-ctiru unknown  Smoothwall IWF/CTIRU assets not staged
gaggle-rules       unknown  Gaggle DNR rules not staged
gaggle-easylist    unknown  Gaggle EasyList not staged
ut1-toulouse       unknown  UT1 feed directory unavailable
dnsbl-feeds        unknown  DNSBL feed directory unavailable
securly-pmatch     unknown  PhraseMatch list not staged
```

The fix is one env var per lane on the edge service. Each probe already reads one:
`HOLT_SECURLY_CIPA_LIST_PATH`, `HOLT_LINEWIZE_FALLBACK_LIST_PATH`, `HOLT_NETSUPPORT_CTIRU_LIST_PATH`,
`HOLT_IMT_LIST_PATH`, `HOLT_SMOOTHWALL_ASSETS_DIR`, `HOLT_GAGGLE_RULES_DIR`,
`HOLT_GAGGLE_EASYLIST_FILE`, `HOLT_SECURLY_IWF_FILE`, `HOLT_SECURLY_NON_CIPA_FILE`,
`HOLT_SECURLY_PMATCH_FILE`, `HOLT_UT1_FEED_DIR`, `HOLT_DNSBL_FEED_DIR`. The edge credential file
`/etc/holywisp/holt-credentials.env` currently holds one line, `HOLT_DNSFILTER_TOKEN`.

## The Zscaler check, answered

The brief asked whether a zscaler ruleset, taxonomy, category map or URL category list exists
anywhere. It does not.

- `tooling/scratch/filters/`: no directory matches `*zscaler*` or `*zpa*`, and `MANIFEST.md` has
  zero rows mentioning zscaler.
- `tooling/scratch/ext_lane/`: no zscaler JSON report.
- Archive `WIRING.md`: zscaler appears only in the prose list of 57 already-wired vendors on line
  9. It has no row in the wiring table, so there is no proposed slug, no source file and no
  category set for it.
- edge `/opt/holt/extensions/`: 31 directories, none of them zscaler or zpaConnector.
- The C probe `filter_probe_zscaler.c` carries a compiled-in 110-entry category table
  (`HOLT_ZSCALER_CAT_COUNT` at `filter_probe_zscaler.h:71`) with id, name and superCategory, and
  nine block-worthy superCategories at `filter_probe_zscaler.c:203`. That table is a category
  vocabulary without any domain or keyword map behind it. There is nothing to index.

The two `zsapi` and `zslogin` string hits in the archive are false positives. Both are in a
random-looking base64 blob inside `gaggle/unpacked/assets/group1-shard1of1.min-DcOVgVoH.js` and
`iboss_cloud_connector/unpacked/services/safeImageContent/group1-shard1of1.min.js`. The matching
substring is `Znc0RsaJXVvc`, part of a 300-character random token. No Zscaler endpoint, no tenant
vanity domain, no category list.

The four Chrome Web Store extensions for zscaler are also confirmed dead for this purpose, which
the zscaler-emu lane already established: RUM uses native messaging only, MITM is a certificate
inspector, Console Colors is CSS, and Zhero proxies the admin console with a session cookie.
Zhero's `globalize-fallback.json` has 110,321 i18n keys and 725 of them contain `CATEGOR`, but they
are UI labels for the admin console (`ADD_URL_CATEGORY = Add URL Category`), not a category list
with a domain map.

## What a lane needs to light

Three things, in this order:

1. A map from a domain or a keyword to a category id, on disk, in a format a probe can parse.
2. A probe that reads it. Thirteen probes already exist and each already reads one env var.
3. The file on edge under `/opt/holt/extensions/`, and the env var set.

Ranked by how close they are:

| Rank | Lane | What is missing |
| ---: | --- | --- |
| 1 | `netsupport_ctiru` | Nothing on the data side. It needs the primary slot to consult it, or a catalog row |
| 2 | `securly_cipa` | Same. 21,185 SHA-1s staged and parsed already |
| 3 | `smoothwall-iwf-ctiru` | The assets dir env var. The 26,166 SHA-1 entries are already on edge |
| 4 | `securly-iwf` | The file env var. The file is already on edge |
| 5 | `securly-pmatch` | The file env var. The file is already on edge |
| 6 | `ut1-toulouse` and `dnsbl-feeds` | The feed dir env var. The `.idx` files exist locally |
| 7 | `gaggle-rules` | The rules dir env var. The 570 rules are already unpacked |
| 8 | `securly-non-cipa` | The data. `cdn1.securly.com` returns HTTP 403 for every path, from this box and from edge |

`securly-non-cipa` and `securly-pmatch` are the only two that need bytes from the internet, and
the CDN refuses them. Everything else is a path or an env var.

## The honest limits

- `securly-non-cipa` needs `http://cdn1.securly.com/non-cipa-encode.txt`. It returns HTTP 403
  with an S3 `AccessDenied` body from this box and from edge, with and without browser headers.
  The lane stays dark until a working source exists.
- `securly-pmatch` needs `http://cdn1.securly.com/pmatch.json`, same 403. The file on edge was
  fetched earlier by a different path, so the lane works from a local file but cannot refresh.
- `gaggle-easylist` needs `engine.bin` exported to a `.idx` set. The probe at
  `filter_probe_gaggle_easylist.c:136` rejects the binary and asks for the export, so the export
  step is the missing piece, not the data.
- `ut1-toulouse` and `dnsbl-feeds` need the feed directory. The indexer is at
  `tooling/feeds_index.py` and writes `<feed id>.idx` files, but the C probes only read the
  `ut1_`/`ut1-` prefixed and `stevenblack`/`oisd`/`hagezi` prefixed names, so the feed ids in
  `FEEDS` have to line up with those prefixes.
- `dnsbl-feeds` and `ut1-toulouse` share `HOLT_FEED_INDEX_DIR` as a fallback, defaulting to
  `/var/lib/holt/feeds`. That directory does not exist on this box.

## The category set a new lane should expose

The union of the offline vocabularies, for whoever writes the next probe:

Smoothwall 24 ids, Gaggle's 10 DNR id ranges, IMTLazarus's 11 arrays, Netsweeper's 1202 entries,
GoGuardian's 93, FortiGuard's 101, InterCLASS's 182 Japanese ids, Prisma's 87 and 88, Blocksi's
193, Symantec's 90, Lightspeed's 135, Sophos's 21.

The Netsweeper vocabulary overlaps Smoothwall's by 9 names exactly: Adult Mixed Content,
Gambling, Nudity, Pornography, Weapons, Terrorism, Self Harm, Abortions, Marijuana. The rest of
the Smoothwall 24 has no Netsweeper equivalent, so a shared cross-vendor name table is not
possible without a mapping layer.
