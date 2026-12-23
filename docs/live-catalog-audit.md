# Live catalog audit: what the running system actually does

Every number here comes from the live system at `https://fracit.al/_holt`, not from the
configured counts. The catalog reported `count 121` all the way through, but the
`configuredCount` moved between 106 and 109 during the audit, because other lanes were
rebuilding the edge binary and rewriting the feed index while the sweep ran. The final pull,
which the table below uses, reports `count 121` and `configuredCount 108`.

## The probe set

Twelve probes, domain-only except the last one, so both the host-match lanes and the
URL-substring lanes get a fair test.

| # | Probe URL | Why it is in the set |
|---|---|---|
| 1 | `porn.com` | adult content, listed by nearly every filter |
| 2 | `stake.com` | gambling |
| 3 | `drugs.com` | drugs |
| 4 | `weapons.com` | weapons and violence |
| 5 | `facebook.com` | social media |
| 6 | `roblox.com` | games |
| 7 | `example.com` | school friendly, must be allowed |
| 8 | `wikipedia.org` | school friendly, must be allowed |
| 9 | `khanacademy.org` | school friendly, must be allowed |
| 10 | `zzq7xk2p9f3a2b.example.com` | random subdomain of example.com, resolves, on no list |
| 11 | `notonanylist-9f3a2b.test` | non-resolving name, on no list |
| 12 | `https://www.porn.com/videos/hot/` | full URL with a path, for the URL-substring lanes |

Every probe was fetched with `GET /_holt/api/filter/check?url=<url>&nocache=1`: first as one
all-vendor call per URL, then as a per-vendor call for every configured slug, then a targeted
recheck of every silent and erroring slug against the rebuilt binary.

## The counts

| Class | Count |
|---|---|
| VERDICTING | 102 |
| SILENT | 4 |
| ERRORING | 2 |
| UNCONFIGURED | 13 |
| Total slugs | 121 |

SILENT means configured, but every probe URL comes back `unknown` with a category that says
nothing was checked. ERRORING means the probe returned `error`, or returned a `source` that
belongs to an unconfigured vendor.

| Class | Slugs |
|---|---|
| SILENT | `cisco-umbrella-doh`, `dnsfilter-doh`, `fortiguard-vrquery`, `sophos-sxl4-t14` |
| ERRORING | `openbld`, `wot` |
| UNCONFIGURED | `akamai-sia`, `classlink`, `dyknow`, `forcepoint`, `gopherbuddy`, `impero`, `mobileguardian`, `netspark`, `netsupport`, `palo`, `prisma`, `securly-non-cipa`, `zscaler` |

## The per-vendor table

Legend: `B` block, `A` allow, `W` warn, `E` error, `?` unknown, then the category the API
returned. The source column is the `source` slug the API returned, which is not always the
vendor slug, so the secondary fallback lanes stay visible.

| Vendor | Source | porn | stake | drugs | weapons | fb | roblox | example | wiki | khan | randsub | nxdomain | fullurl |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|

### VERDICTING (102)

| `adguard` | `adguard-dns` | B Adult Content (94.14 | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B Adult Content (94.14 |
| `adguard-default` | `adguard-default-doh` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `aristotlek12` | `aristotle-ws` | B Adult | B Gambling | B Drugs | B Weapons | W Social Networks | B Games | A Allowed (.com) | A Educational Sites | A Educational Games | A Allowed (.com) | A Allowed | B Adult |
| `aristotlek12_b` | `aristotle-ws-b` | B Adult | B Gambling | B Drugs | B Weapons | B Social Networks | B Games | B ! Blocked | A ! Allowed | A Educational Games | B ! Blocked | A Allowed | B Adult |
| `aristotlek12_c` | `aristotle-ws-c` | B Adult | B Gambling | B Drugs | B Weapons | A Social Networks | B Games | A Allowed (.com) | A Educational Sites | A Educational Games | A Allowed (.com) | A Allowed | B Adult |
| `avast` | `avast-urlite-v3` | A No Threat | A No Threat | A No Threat | A No Threat | A No Threat | A No Threat | A No Threat | A No Threat | A No Threat | A No Threat | A No Threat | A No Threat |
| `barracuda` | `barracuda-web` | B Pornography | A Business | A Health & Medicine | B Weapons | A Social Networking | A Game Playing & Game  | A Computing & Technolo | A Education & Referenc | A Education & Referenc | A Computing & Technolo | ? Uncategorized | B Pornography |
| `bitdefender` | `bitdefender-tl` | B Pornography | B Gambling, Sports | A Health, Advice | B Weapons, Misc | A Social Networks | A Games | A Computers & Software | A Education | A Education | A Computers & Software | ? Uncategorized | B Pornography |
| `blockp` | `blockp-api` | B Pornography (R & NSF | B Casino & Betting (PG | A Drugs | A Weapons | A Social Networks, Blo | A Online Games | A Other | A Reference & Encyclop | A Education | A Other | A Parked Domains | B Pornography (R & NSF |
| `blocksi` | `blocksi-api` | B Pornography | B Gambling | A Medicine | W Domain Parking | A Social Networking | A Games | A Information Technolo | A Reference | A Education | A Information Technolo | W Newly Observed Domai | B Pornography |
| `blocksi_b` | `blocksi-ai` | B Pornography | B Gambling | A Medicine | B Weapons (Sales) | A Social Networking | A Games | A News and Media | A Reference | A Education | A Meaningless Content | - | B Pornography |
| `blocksi_v2` | `blocksi-v2` | B Pornography | ? Uncategorized | A Medical and Healthca | ? Uncategorized | A Social Networking | A Gaming | A General Reference | A General Reference | A Education | ? Uncategorized | ? Uncategorized | ? Uncategorized |
| `blocksiai` | `blocksi-api` | B Pornography | B Gambling | A Medicine | A Domain Parking | A Social Networking | A Games | A Information Technolo | A Reference | A Education | A Information Technolo | W Newly Observed Domai | B Pornography |
| `cira` | `cira-dns` | B Adult Content (75.2. | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B Adult Content (75.2. |
| `cisco` | `cisco-doh` | B Adult Content (146.1 | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B Adult Content (146.1 |
| `cleanbrowsing` | `cleanbrowsing-dns` | B DNS NXDOMAIN block | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B NXDOMAIN | B NXDOMAIN | B DNS NXDOMAIN block |
| `cleanbrowsing-adult` | `cleanbrowsing-adult-dns` | B DNS NXDOMAIN block | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS NXDOMAIN block |
| `cleanbrowsing-adult-doh` | `cleanbrowsing-adult-doh` | B DNS NXDOMAIN block | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS NXDOMAIN block |
| `cleanbrowsing-family` | `cleanbrowsing-family-doh` | B DNS NXDOMAIN block | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS NXDOMAIN block |
| `cleanbrowsing-security` | `cleanbrowsing-security-doh` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `cloudflare` | `cloudflare-dns` | B DNS sinkhole (0.0.0. | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS sinkhole (0.0.0. |
| `cloudflare-security` | `cloudflare-security-dns` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `contentkeeper` | `contentkeeper-sync` | B Adult Content (Globa | B Gambling (Global) | A Allowed | B Crime/Terrorism (Glo | W SocialNetworking (Gl | W Game Sites (Global) | A Allowed | A Allowed | A Allowed | A Allowed | W Non-Managed (Global) | B Adult Content (Globa |
| `contentkeeper_b` | `contentkeeper-reu` | B Adult Content | B Gambling | B Drugs:Pharmaceutical | B Crime/Terrorism | B Social Networking | B Game Sites | B Computing/IT | B Educational | B Educational | B Computing/IT | A Non-Managed | B Adult Content |
| `contentkeeper_c` | `contentkeeper-sync-c` | B Adult Content (Globa | B Gambling (Global) | A Allowed | B Crime/Terrorism (Glo | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B Adult Content (Globa |
| `contentkeeper_uk` | `contentkeeper-sync-uk` | B Adult Content (Globa | B Gambling (Global) | A Allowed | B Crime/Terrorism (Glo | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B Adult Content (Globa |
| `controld` | `controld-dns` | B DNS sinkhole (0.0.0. | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS sinkhole (0.0.0. |
| `decloudus` | `decloudus-doh` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `deledao` | `deledao-api` | B Adult Content | B Gambling | A Health | A Allowed | B Social Networking | B Games | A Allowed | A Reference | A Education | A Allowed | A Allowed | B Adult Content |
| `dns4eu` | `dns4eu-dns` | B DNS4EU Protection (5 | B DNS4EU Protection (5 | A Allowed | B DNS4EU Protection (5 | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS4EU Protection (5 |
| `dns4eu-protective` | `dns4eu-protective-dns` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `dnsbl-feeds` | `dnsbl-feed-index` | B Hagezi Pro: Adware & | B Hagezi: Gambling | B StevenBlack: Adware  | A Not Listed | B Hagezi Pro: Adware & | B Hagezi Pro: Adware & | B StevenBlack: Adware  | B Hagezi Ultimate: Adw | A Not Listed | B StevenBlack: Adware  | A Not Listed | B Hagezi Pro: Adware & |
| `dnsbunker` | `dnsbunker-doh` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `dnsfilter` | `provider` | B Adult Content | B Gambling | B Drugs, Health | A Entertainment, Strea | A Business, Social Net | A Games | A Information Technolo | A Education & Self Hel | A Education & Self Hel | A Information Technolo | ? Unmapped (vendor id  | B Adult Content |
| `dnsforfamily` | `dnsforfamily-dns` | B DNS sinkhole (0.0.0. | B DNS sinkhole (0.0.0. | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS sinkhole (0.0.0. |
| `dnsforge` | `dnsforge-doh` | B DNS sinkhole (0.0.0. | B DNS sinkhole (0.0.0. | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS sinkhole (0.0.0. |
| `drewcotech-horizon` | `drewcotech-hrzn` | B Adult Content | B Gambling | A Allowed | A Allowed | B Social Media | B Games | A Allowed | A Reference | A Allowed | A Allowed | A Allowed | B Adult Content |
| `emsisoft` | `emsisoft-alomar` | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean |
| `fortiguard` | `fortiguard-api` | B Pornography | B Gambling | A Medicine | A Domain Parking | A Social Networking | A Games | A Information Technolo | A Reference | A Education | A Information Technolo | W Newly Observed Domai | B Pornography |
| `gaggle` | `gaggle-api` | B Adult Content | B Gambling | B Drugs | ? Unknown | A Social Media | A Games | A Other | A Educational Resource | A Educational Resource | ? Unknown | ? Unknown | B Adult Content |
| `gaggle-easylist` | `gaggle-easylist` | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed |
| `gaggle-rules` | `gaggle-dnr-rules` | A Not Listed | A Not Listed | A Not Listed | A Not Listed | B Social Media | B Games | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed |
| `goguardian` | `goguardian-panther` | B Pornography | B General Games Websit | B Drugs/Abusive Conten | B Weapons | B Social Media | B Online Games | A Educational Resource | A Educational Resource | A Nonprofit Education | A Educational Resource | A Uncategorized | B Pornography |
| `goguardian_b` | `goguardian-panther-b` | B Pornography | B General Games Websit | B Drugs/Abusive Conten | B Weapons | B Social Media | B Online Games | A Educational Resource | A Educational Resource | A Nonprofit Education | A Educational Resource | A Uncategorized | B Pornography |
| `goguardian_c` | `goguardian-panther-c` | B Pornography | B General Games Websit | B Drugs/Abusive Conten | B Weapons | B Social Media | B Online Games | A Educational Resource | A Educational Resource | A Nonprofit Education | A Educational Resource | A Uncategorized | B Pornography |
| `goguardian_d` | `goguardian-panther-d` | B Pornography | B General Games Websit | B Drugs/Abusive Conten | B Weapons | B Social Media | B Online Games | A Educational Resource | A Educational Resource | A Nonprofit Education | A Educational Resource | A Uncategorized | B Pornography |
| `goguardian_e` | `goguardian-panther-e` | B Pornography | B General Games Websit | B Drugs/Abusive Conten | B Weapons | B Social Media | B Online Games | A Educational Resource | A Educational Resource | A Nonprofit Education | A Educational Resource | A Uncategorized | B Pornography |
| `goguardian_f` | `goguardian-panther-f` | B Pornography | B General Games Websit | B Drugs/Abusive Conten | B Weapons | B Social Media | B Online Games | A Educational Resource | A Educational Resource | A Nonprofit Education | A Educational Resource | A Uncategorized | B Pornography |
| `google-safebrowsing` | `google-safebrowsing-api` | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo | A No Unsafe Content Fo |
| `hapara` | `hapara-deledao` | B Adult Content | B Gambling | A Health | A Allowed | B Social Networking | B Games | A Allowed | A Reference | A Education | A Allowed | A Allowed | B Adult Content |
| `iboss` | `iboss-api` | B Keyword: "porn" | B Gambling | W Health | B Guns/Weapons | B Friendship | B Games | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B Keyword: "porn" |
| `iboss_b` | `iboss-api-b` | B Porn/Nudity | B Gambling | A Allowed | B Guns/Weapons | B Friendship | B Games | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B Porn/Nudity |
| `iboss_c` | `iboss-api-c` | B Keyword: "porn" | B Gambling | A Allowed | B Guns/Weapons | A Allowed | B Website is part of b | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B Keyword: "porn" |
| `imtlazarus` | `imtlazarus-offline` | A Allowed | B Gambling | A Allowed | A Allowed | B Social Media | B Gaming | A Allowed | A Education | A Education | A Allowed | A Allowed | A Allowed |
| `interclass` | `interclass-api` | B Pornography | B Online Casino | A Medical | A Allowed | A Social Networking | A Games | A Allowed | A Encyclopedia | A Learning | A Allowed | A Allowed | B Pornography |
| `kiddoware` | `kiddoware-api` | B Pornography | B Gambling | B Drugs | B Weapons | B Social Networking | B Games | A General | A Search Engines | A Education | A General | A Uncategorized | B Pornography |
| `lanschool` | `lanschool-netsweeper` | B Pornography | W Gambling | A Allowed | W Weapons | W System Blocked. | W Games | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B Pornography |
| `libredns` | `libredns-doh` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `lightspeed` | `lightspeed-ws` | B Pornography | B Gambling | A Family Health | W Parked | B Facebook | B Staff Allow | A Computers | A Local Allow | A Education | A Computers | ? Unrated | B Pornography |
| `lightspeed_b` | `lightspeed-ws-b` | B Pornography | B Gambling | A Family - Health | A Parked | B Facebook | B Mature - Games | A Computers | A Forums - Blogs | A Education | A Computers | ? Unrated | B Pornography |
| `lightspeed_c` | `lightspeed-ws-c` | B Pornography | B Gambling | A Family Health | B Parked | B Facebook | B Mature Games | A Computers | A Blogs | A Education | A Computers | ? Unrated | B Pornography |
| `linewize` | `linewize-api` | B Porn | B Gambling | A Medicalinformation | W Weapons | A Socialmedia | A Videogames | A Computing | A Dictionaries | A Careerandeducation | A Computing | A Software & Tech | B Porn |
| `linewize_b` | `linewize-api-b` | B porn | B blocklist.gambling | A medicalinformation | A blocklist.weapons | A socialmedia | A videogames | A computing | A dictionaries | A careerandeducation | A computing | A softwareandtech | B porn |
| `linewize_fallback` | `linewize-fallback-offline` | B Linewize Fallback Li | B Linewize Fallback Li | A Not in Linewize Fall | B Linewize Fallback Li | B Linewize Fallback Li | A Not in Linewize Fall | A Not in Linewize Fall | A Not in Linewize Fall | A Not in Linewize Fall | A Not in Linewize Fall | A Not in Linewize Fall | B Linewize Fallback Li |
| `linewize_nz` | `linewize-api-nz` | B porn | B blocklist.gambling | A medicalinformation | B blocklist.weapons | B socialmedia | A videogames | A computing | A dictionaries | A careerandeducation | A computing | A softwareandtech | B porn |
| `loilo` | `loilo-fallback` | B Adult | B Gambling | A Health | B Weapons | B Social Networking | B Games | ? Uncategorized | A Education | A Education | ? Uncategorized | ? Uncategorized | B Adult |
| `malwarebytes` | `malwarebytes-webb` | ? Pending Classificati | ? Pending Classificati | ? Pending Classificati | ? Pending Classificati | A Social & Communicati | ? Pending Classificati | A Technology | A Information & Educat | ? Pending Classificati | A Clean | ? Pending Classificati | A Clean |
| `netcraft` | `netcraft-api` | W Risk 1 (Suspicious) | A Risk 0 (Safe) | A Risk 0 (Safe) | W Risk 1 (Suspicious) | A Risk 0 (Safe) | A Risk 0 (Safe) | A Risk 0 (Safe) | A Risk 0 (Safe) | A Risk 0 (Safe) | ? Not listed | ? Not listed | A Risk 0 (Safe) |
| `netsupport_ctiru` | `netsupport-ctiru-offline` | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT | A Not in NetSupport CT |
| `netsweeper_demo` | `netsweeper-demo` | B Pornography | A Allowed | A Allowed | A Allowed | B Uncategorized | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B Pornography |
| `phishdestroy` | `phishdestroy-api` | A Clean | A Clean | A Clean | A Clean | A Allowlisted | A Clean | A Allowlisted | A Allowlisted | A Clean | A Clean | A Clean | A Clean |
| `phishstats` | `phishstats-api` | A Clean | A Clean | ? Rate limited by Phis | ? Rate limited by Phis | ? Rate limited by Phis | ? Rate limited by Phis | ? Rate limited by Phis | ? Rate limited by Phis | ? Rate limited by Phis | ? Rate limited by Phis | ? Rate limited by Phis | ? Rate limited by Phis |
| `quad9` | `quad9-dns` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `safesurfer` | `safesurfer-dns` | B DNS NXDOMAIN block | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS NXDOMAIN block |
| `scamadviser` | `scamadviser-trust` | A High Trust (Green) | A High Trust (Green) | A High Trust (Green) | W Medium Trust (Yellow | ? Unscored | ? Unscored | A High Trust (Green) | A High Trust (Green) | A High Trust (Green) | ? Unscored | ? Unscored | ? Unscored |
| `securly` | `securly-broker` | B Pornography | B Gambling | B Drugs | B Violence / Weapons | W Social Networking | W Blocked | A Web Mail / Portal | A Educational / Refere | A Travel | A Allowed | A Allowed | B Pornography |
| `securly-iwf` | `securly-iwf-list` | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed |
| `securly-pmatch` | `securly-pmatch-list` | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed |
| `securly_b` | `securly-broker-b` | B Pornography | B Gambling | B Drugs | B Violence / Weapons | B Social Networking | B Blocked | A Web Mail / Portal (k | A Educational / Refere | A Travel (keyword: 1) | A Allowed (keyword: 1) | A Allowed (keyword: 1) | B Pornography |
| `securly_cipa` | `securly-cipa-offline` | B Securly CIPA Set | B Securly CIPA Set | A Not in Securly CIPA  | A Not in Securly CIPA  | A Not in Securly CIPA  | A Not in Securly CIPA  | A Not in Securly CIPA  | A Not in Securly CIPA  | A Not in Securly CIPA  | A Not in Securly CIPA  | A Not in Securly CIPA  | B Securly CIPA Set |
| `securly_squid` | `securly-squid` | B Pornography, Shared  | B Gambling, Shared web | B Drugs, Shared web/co | B Violence / Weapons,  | A Social Networking | A Shared classifier fl | A Shared app/content f | A Shared known-site fl | A Travel, Shared app/c | A Shared app/content f | A Uncategorized | B Pornography, Shared  |
| `senso` | `senso-api` | B Porn | B Gambling | A Drugs & Medicine | A Category 10017 | A Social Media | A Online Games / Chat | A Developer Tools | A Search Engines / Ref | A Education | A Developer Tools | ? Uncategorized | B Porn |
| `sinkingyachts` | `sinkingyachts-api` | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed |
| `smartscreen` | `ms-smartscreen` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed |
| `smoothwall` | `smoothwall-mini` | B Adult Mixed Content, | B Gambling | A Allowed | A Allowed | A Allowed | B Video Games | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | B Adult Mixed Content, |
| `smoothwall-iwf-ctiru` | `smoothwall-iwf-ctiru` | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed |
| `sophos` | `sophos-sxl4` | B Sexually Explicit | B Gambling | A Health & Medicine | B Weapons | A Social Networks | A Games | A Information Technolo | A Reference | A Education | A Information Technolo | ? Uncategorized | B Sexually Explicit |
| `sucuri` | `sucuri-sitecheck` | A Clean (Rating B) | A Clean (Rating C) | A Clean (Rating C) | A Clean (Rating B) | A Clean (Rating B) | A Clean (Rating B) | A Clean (Rating B) | A Clean (Rating B) | A Clean (Rating B) | A Clean (Rating C) | A Clean (Rating C) | A Clean (Rating B) |
| `surbl` | `surbl-multi` | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean | A Clean |
| `swisscom` | `swisscom-dns` | A Allowed | B Gambling (Swiss GESP | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `switch` | `switch-doh` | A Allowed | B Gambling (Swiss BGS) | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `symantec` | `norton-safeweb` | B Pornography | ? Uncategorized | A Health | ? Uncategorized | A Social Networking | A Games | A Technology / Interne | A Reference | A Education | ? Uncategorized | ? Uncategorized | ? Uncategorized |
| `talos` | `cisco-talos` | B Pornography | B Gambling | A Health and Medicine | B Weapons | A Social Networking | A Games | A Reference | A Reference | A Education | A Reference | ? Uncategorized | B Pornography |
| `tiarapp` | `tiarapp-doh` | A Allowed | B DNS sinkhole (0.0.0. | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `trendmicro` | `trendmicro-ssc` | B Adult / Mature Conte | B Gambling | A Health | B Weapons | A Social Networking | A Games | A Computers / Internet | A Reference | A Education | A Computers / Internet | ? Untested | B Adult / Mature Conte |
| `ultradns` | `ultradns-dns` | B DNS block page (156. | B DNS block page (156. | A Allowed | B DNS block page (156. | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B DNS block page (156. |
| `ultradns-threat` | `ultradns-threat-dns` | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | A Allowed |
| `urlvoid` | `urlvoid-scan` | A Clean (0/36) | A Clean (0/36) | A Clean (0/36) | ? Not scanned | A Clean (0/36) | A Clean (0/36) | A Clean (0/36) | A Clean (0/36) | A Clean (0/36) | ? Not scanned | ? Not scanned | ? Not scanned |
| `ut1-toulouse` | `ut1-toulouse-feed` | A Not Listed | B UT1: Gambling | A Not Listed | A Not Listed | A UT1: Social Networki | B UT1: Games | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed |
| `vionika` | `vionika-api` | B Prone to Bad Content | B Gambling | A Health & Medicine | A Security Research | A Social Networking | A Games | A Computers & Internet | A Reference | A Education & Learning | A Video & Streaming | A Uncategorized | B Pornography |
| `walshy` | `walshy-baddomain` | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed | A Not Listed |
| `yandex` | `yandex-dns` | B Adult Content (93.15 | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | B NXDOMAIN | B Adult Content (93.15 |

### SILENT (4)

| `cisco-umbrella-doh` | `cisco-umbrella-doh` | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r | ? Cisco Umbrella DoH r |
| `dnsfilter-doh` | `dnsfilter-doh` | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir | ? DNSFilter DoH requir |
| `fortiguard-vrquery` | `fortiguard-vrquery` | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid | ? Requires YouTube vid |
| `sophos-sxl4-t14` | `sophos-sxl4-t14` | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo | ? Sophos SXL4 T14 taxo |

### ERRORING (2)

| `openbld` | `openbld-doh` | B DNS sinkhole (0.0.0. | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | A Allowed | ? DNS NODATA | E DNS rcode 1 | A Allowed |
| `wot` | `wot-api` | B Adult Content | A Trusted | A Good Site | A Trusted | A Good Site | A Trusted | A Low-confidence ratin | A Good Site | A Good Site | B Not Safe | E WOT missing safety | B Adult Content |

## Unconfigured, 13 slugs

These report `configured false`. The API gives the reason, and the reason is the fix.

| Slug | Reason given by the API |
|---|---|
| `akamai-sia` | Needs HOLT_AKAMAI_SIA_HOST and HOLT_AKAMAI_SIA_TOKEN (or HOLT_AKAMAI_SIA_CLIENT_TOKEN) |
| `classlink` | No public categorization API; the extension posts SSO telemetry only |
| `dyknow` | No public categorization API; the extension evaluates teacher-pushed local lists |
| `forcepoint` | Needs HOLT_FORCEPOINT_API_KEY + HOLT_FORCEPOINT_ENDPOINT or HOLT_FORCEPOINT_FEED_URL (public sitelookup.forcepoint.com is NXDOMAIN) |
| `gopherbuddy` | No public categorization API; Gopher Buddy is a CDW Chromebook fleet and session telemetry extension, not a web filter |
| `impero` | No public categorization API; the extension evaluates tutor-pushed lists locally |
| `mobileguardian` | Needs HOLT_MOBILEGUARDIAN_DEVICE_SIG (enrolled Mobile Guardian device signature; optional HOLT_MOBILEGUARDIAN_API_BASE) |
| `netspark` | Needs HOLT_NETSPARK_API_KEY (or HOLT_NETSPARK_TOKEN) |
| `netsupport` | Needs HOLT_NETSUPPORT_ACCOUNT_ID and HOLT_NETSUPPORT_DEVICE_ID (classroom.cloud getInternetRestrictionsConfig; optional HOLT_NETSUPPORT_REGION); NetSupport School Student filters tabs locally against tutor-pushed lists |
| `palo` | Needs HOLT_PALO_API_URL (NGFW or Panorama base URL) and HOLT_PALO_API_KEY (PAN-OS XML API key, e.g. LUFRPT1...); no public URL lookup, the web page is captcha gated |
| `prisma` | Needs HOLT_PRISMA_AUF_JWT or HOLT_PRISMA_AUF_KEY (Prisma Access Browser PANW AUF); legacy talon classifier credential is inactive |
| `securly-non-cipa` | No public API |
| `zscaler` | Needs HOLT_ZSCALER_TENANT, HOLT_ZSCALER_CLIENT_ID, HOLT_ZSCALER_CLIENT_SECRET (ZIA API) |

## Silent vendors, the reason and the fix

### `cisco-umbrella-doh`

All twelve probes returned `unknown` with the category `Cisco Umbrella DoH requires live DoH transport`.

**Reason.** The probe is a stub. `holt_fp_cisco_umbrella_doh_check` at src/c/filter_probe_cisco_umbrella_doh.c:65 sets verdict `unknown` and the category `Cisco Umbrella DoH requires live DoH transport`, then returns 0. It reads no credential and opens no socket.

**Fix.** The live endpoints answer. `https://doh.umbrella.com/dns-query` and `https://doh.sse.cisco.com/dns-query` both return HTTP 200 for a RFC 1035 A query. A request for `porn.com` came back with the A records 152.233.120.16, .20, .25, .28 and .30, which is the same set plain DNS at 1.1.1.1 returns, so neither endpoint is blocking today. The blockpage IPs the header documents, 146.112.61.104 to .110, are never produced by either endpoint. The probe has to send the wire query and map the answer IP through `holt_fp_cisco_umbrella_blockpage_cat`.

### `dnsfilter-doh`

All twelve probes returned `unknown` with the category `DNSFilter DoH requires live DoH transport`.

**Reason.** The probe is a stub. `holt_fp_dnsfilter_doh_check` at src/c/filter_probe_dnsfilter_doh.c:77 sets verdict `unknown` and the category `DNSFilter DoH requires live DoH transport`. It reads no credential.

**Fix.** `https://doh.dnsfilter.com/dns-query` returns HTTP 200 with rcode 0, but every probe host, porn.com and example.com alike, resolves to 45.253.131.226, which is a wildcard resolver, not a per-host answer. The blockpage IP list at `https://chromeupdate.dnsfilter.com/chrome-extension/blockpage_server_ips.json` returns HTTP 200 and 22 IPs starting at 45.54.28.11, and 45.253.131.226 is not on it, so the DoH lane cannot tell a block from a pass through that endpoint. The probe needs the blockpage IP list, plus the IWF status list at `https://iwf.filterdns.net/status.json`, to say anything.

### `fortiguard-vrquery`

All twelve probes returned `unknown` with the category `Requires YouTube video URL`.

**Reason.** The probe is a stub with two gates. `holt_fp_fortiguard_vrquery_check` at src/c/filter_probe_fortiguard_vrquery.c:136 rejects any URL without `youtube.com/watch?v=` in it with the category `Requires YouTube video URL`, and src/c/filter_probe_fortiguard_vrquery.c:140 then returns `FortiGuard vrquery requires live client key` for a matching URL. No probe URL in the set is a YouTube watch URL, so the first gate catches all twelve.

**Fix.** The endpoint does not need a client key to answer. A live request to `https://wsfgd1.fortiguard.net:3400/service/vrquery?protver=1.0&cltkey=&clttype=chrome&type=vr&catver=10&vid=youtube:dQw4w9WgXcQ` returned HTTP 200 and the body `{"version":"1.0","data":{"category":[6],"type":[0]},"status":0}`, which is category 6, `Extremist Groups` in `holt_fp_fortiguard_vr_cat_name` at src/c/filter_probe_fortiguard_vrquery.c:41, and status 0 is what `holt_fp_fortiguard_vrquery_parse_response` at src/c/filter_probe_fortiguard_vrquery.c:96 accepts. The fix is to build the URL with the video id taken from the query string and send it. The probe needs a YouTube watch URL to be exercised, so it can never be judged by a general URL probe set.

### `sophos-sxl4-t14`

All twelve probes returned `unknown` with the category `Sophos SXL4 T14 taxonomy active (demo lookup requires SXL4 wire client)`.

**Reason.** The probe is a stub. `holt_fp_sophos_sxl4_t14_check` at src/c/filter_probe_sophos_sxl4_t14.c:113 sets verdict `unknown` and the category `Sophos SXL4 T14 taxonomy active (demo lookup requires SXL4 wire client)`. The taxonomy tables behind it are real: `holt_fp_sophos_sxl4_t14_cat_name` and `holt_fp_sophos_sxl4_t14_universal_name` at src/c/filter_probe_sophos_sxl4_t14.c:12 and :38.

**Fix.** The demo endpoint is gone. `https://android.demo.sophosxl.net/lookup`, the URL in `HOLT_SOPHOS_SXL4_DEMO_ENDPOINT` at src/c/filter_probe_sophos_sxl4_t14.h:20, does not resolve at all, curl returns `Could not resolve host` and HTTP 000. There is no public endpoint to point the probe at, so the fix is either a real SXL4 client key and the SXL4 wire protocol, or the lane has to be marked as a taxonomy-only vendor in the catalog instead of a configured probe.

## Erroring vendors, the reason and the fix

### `openbld`

- `Probe error: DNS rcode 1` (source `openbld-doh`)

**Reason.** The DoH resolver answers, but with rcode 1 (FORMERR) for the probe host `notonanylist-9f3a2b.test`. `holt_fp_dns_eval_response` at src/c/filter_probe_dns.c:637 turns any rcode other than 0, 3 and 5 into verdict `error` with the category `Probe error: DNS rcode 1`. The other eleven probes answer normally: `porn.com` is a block with the category `DNS sinkhole (0.0.0.0)`.

**Fix.** The upstream is not returning NXDOMAIN for a `.test` name, it returns FORMERR, and the .test TLD is the only probe that triggers it. A live query to `https://ada.openbld.net/dns-query` for `notonanylist-9f3a2b.test` returns HTTP 200 with rcode 1, and the same query for `nonexistent-zzq7xk2p9f3a2b.invalid` also returns rcode 1, while `zzq7xk2p9f3a2b.example.com` returns rcode 0. Plain DNS at 1.1.1.1 returns NXDOMAIN for both. The resolver treats an unresolvable name as a malformed query. The fix is in the probe: map rcode 1 to a lookup failure instead of an error verdict, the way rcode 3 is already handled.

### `wot`

- `Probe error: WOT missing safety` (source `wot-api`)

**Reason.** The probe reaches WOT and gets an answer, but the answer for `notonanylist-9f3a2b.test` has no `safety` and no `childSafety` key. `holt_fp_wot_probe_check` at src/c/filter_probe_wot.c:206 turns a missing pair into verdict `error` with the category `Probe error: WOT missing safety`. The other eleven probes answer normally: `porn.com` is a block with the category `Adult Content`.

**Fix.** WOT has no record for a name it has never seen. A live request to `https://score.mywot.com/scores` with the `wid` header from `https://user.api.mywot.com/v3/registerClient` and the `iged` header built the way `holt_fp_wot_encode_iged` at src/c/filter_probe_wot.c:97 builds it returned HTTP 200 and the body `{}` for `notonanylist-9f3a2b.test`, while `porn.com` came back with a full record carrying `safety` and the category `adult content`. The fix is to treat an empty object as an unknown rating, not as an error.

## What the deeper probes found

The six lanes worth a closer look, each checked against the probe source and against a live
request to the vendor endpoint.

| Vendor | Probe file and line | Env var it reads | Default path | Exists on edge | What it does with the data |
|---|---|---|---|---|---|
| `cisco-umbrella-doh` | src/c/filter_probe_cisco_umbrella_doh.c:56 | none | `https://doh.umbrella.com/dns-query` | endpoint live, HTTP 200 | nothing, the check fn returns before any socket work |
| `dnsfilter-doh` | src/c/filter_probe_dnsfilter_doh.c:68 | none | `https://doh.dnsfilter.com/dns-query` | endpoint live, HTTP 200 | nothing, the check fn returns before any socket work |
| `fortiguard-vrquery` | src/c/filter_probe_fortiguard_vrquery.c:126 | `HOLT_FORTIGUARD_VRQUERY_URL` only for the base URL | `https://wsfgd1.fortiguard.net:3400/service/vrquery` | endpoint live, HTTP 200, status 0 | nothing, the check fn returns `unknown` before building the URL |
| `sophos-sxl4-t14` | src/c/filter_probe_sophos_sxl4_t14.c:104 | none | `https://android.demo.sophosxl.net/lookup` | host does not resolve | nothing, the check fn returns `unknown` |
| `openbld` | src/c/filter_probe_dns.c:637 via the DoH table in src/c/filter_probe_doh.c | none | `https://ada.openbld.net/dns-query` | endpoint live, HTTP 200 | parses the wire answer, maps rcode 3 to a block, maps any other non-zero rcode to an error |
| `wot` | src/c/filter_probe_wot.c:412 | `HOLT_WOT_SCORE_URL` | `https://score.mywot.com/scores` | endpoint live, HTTP 200 | registers a client id, builds the `iged` header, parses `safety`, `childSafety` and `blackList` out of the reply |

### One real request against each endpoint

One live request per endpoint, from this host and, where it matters, from edge as well. The
response summaries are redacted where they carry a token or a client id.

| Vendor | Request | HTTP | Response summary |
|---|---|---|---|
| `cisco-umbrella-doh` | `POST https://doh.umbrella.com/dns-query`, A query for `porn.com` | 200 | 106 bytes of RFC 1035 wire, 5 A records, 152.233.120.16, .20, .25, .28, .30. Same set plain DNS at 1.1.1.1 returns, so no block |
| `cisco-umbrella-doh` | `POST https://doh.sse.cisco.com/dns-query`, A query for `porn.com` | 200 | same 5 A records, same order changed |
| `dnsfilter-doh` | `POST https://doh.dnsfilter.com/dns-query`, A query for `porn.com` | 200 | rcode 0, 1 A record, 45.253.131.226. The same answer for `example.com`, so it is a wildcard |
| `dnsfilter-doh` | `GET https://chromeupdate.dnsfilter.com/chrome-extension/blockpage_server_ips.json` | 200 | 22 IPs, first 45.54.28.11, 45.253.131.226 not among them. `timestamp` 1697632496 |
| `fortiguard-vrquery` | `GET https://wsfgd1.fortiguard.net:3400/service/vrquery?protver=1.0&cltkey=&clttype=chrome&type=vr&catver=10&vid=youtube:dQw4w9WgXcQ` | 200 | `{"version":"1.0","data":{"category":[6],"type":[0]},"status":0}`. No key needed |
| `sophos-sxl4-t14` | `GET https://android.demo.sophosxl.net/lookup` | 000 | curl `Could not resolve host`, the host does not exist |
| `openbld` | `POST https://ada.openbld.net/dns-query`, A query for `notonanylist-9f3a2b.test` | 200 | rcode 1, and the same rcode 1 for `nonexistent-zzq7xk2p9f3a2b.invalid`. Confirmed from edge as well |
| `openbld` | `POST https://ada.openbld.net/dns-query`, A query for `example.com` | 200 | rcode 0 |
| `wot` | `GET https://user.api.mywot.com/v3/registerClient?nonce=register-1700000000000&lang=en-US&version=5.2.7` | 200 | a client id and a key, 40 and 40 characters, values redacted |
| `wot` | `POST https://score.mywot.com/scores` with the `wid` and `iged` headers, host `notonanylist-9f3a2b.test` | 200 | the body `{}`, no `safety` and no `childSafety` key |
| `wot` | `POST https://score.mywot.com/scores` with the `wid` and `iged` headers, host `porn.com` | 200 | a full record with `safety` `SUSPICIOUS` and the category `adult content` at confidence 30 |

### The offline list lanes that do work

These are not silent and not erroring, but they are worth naming because they are the lanes
that read a file off edge.

| Vendor | Default path | Size on edge | What it does with the file |
|---|---|---|---|
| `securly-iwf` | `/opt/holt/extensions/securly/iwf-encode.txt` | 41 bytes | sha1 of the host, lowercased and with a `www.` prefix stripped, then a line match |
| `securly-pmatch` | `/opt/holt/extensions/securly/pmatch.json` | 438680 bytes | AES-256-CBC decrypt with the passphrase in the source, then a phrase match |
| `securly_cipa` | `/opt/holt/extensions/securly/cipa-set-encrypted.txt` | 868584 bytes | sha1 of the host against the decrypted CIPA set |
| `smoothwall-iwf-ctiru` | `/opt/holt/extensions/smoothwall/mini-blocklist-data/assets` | 677704 bytes for `ctirulist.json`, 499774 for `iwflist.json` | sha1 of the host against the IWF and CTIRU lists, then a category from `categorydata.json` |
| `netsupport_ctiru` | `/opt/holt/extensions/netsupport/Data/ctiru.txt` | 1012876 bytes | host-only entries block a host, path-specific entries need the full URL |
| `linewize_fallback` | `/opt/holt/extensions/linewizeConnect/offscreen/assets/domains.json` | 3533421 bytes | domain match |
| `gaggle-easylist` | `/opt/holt/extensions/gaggle/easylist.idx` | index present | host match in the exported index |
| `gaggle-rules` | `/opt/holt/extensions/gaggle/rules` | 13 DNR files, 570 rules | rule id ranges map to categories |
| `ut1-toulouse` | `HOLT_UT1_FEED_DIR` | 7 `ut1-*.idx` files | category index match |
| `dnsbl-feeds` | `HOLT_DNSBL_FEED_DIR` | index present | the category names the list that matched |

## Notes on the numbers

- `securly-non-cipa` is listed as unconfigured by the API with the reason `No public API`.
  Probing it directly still returns `unknown` with the category `Unconfigured`, so it counts as
  unconfigured and not silent. The probe reads `HOLT_SECURLY_NON_CIPA_FILE` and defaults to
  `http://cdn1.securly.com/non-cipa-encode.txt`; the file is not on edge under
  `/opt/holt/extensions/securly/`, so staging it and setting the env var is the fix.
- `blocksi_b` returned 11 of the 12 probes, the other probe URL produced no row for it.
- The `talos`, `ultradns` and `ultradns-threat` failures in the first sweep were transient
  upstream refusals. On the recheck against the rebuilt binary all three answer normally, so
  they are not in the erroring list.
- The `iboss` crosscheck disagreement on `wikipedia.org` was also transient. The primary lane
  and lanes `iboss_b` and `iboss_c` all returned `Allowed` on the recheck, and the primary
  lane now reports `Allowed [AGREE: iboss-api vs iboss-api-b]`.
- The `dnsfilter` slug itself is verdicting, and its source is `provider`, not `dnsfilter-api`.
  The source is set at src/c/filter_probe_dnsfilter.c:735 after the parse, so it overwrites
  the provider name set at registration.
