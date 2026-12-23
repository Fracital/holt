/*
 * src/c/filter_check.c - Solar-aligned 44-vendor web filter checking engine in pure C11.
 *
 * Layers a thread-safe 65536-entry in-process L1 cache (pthread_rwlock_t, 300s TTL, 4-way
 * set-associative) in front of the shared L2 Redis cache (holt:fcheck:v1:<slug>:<host>, 300s TTL).
 * Both caches are bypassed when nocache=1, and HOLT_VERDICT_WARN and HOLT_VERDICT_ERROR are never cached.
 *
 * Optional bounded pthread fan-out evaluates uncached external vendor probes concurrently while
 * keeping zero thread-spawn overhead on L1/L2 hits and local-only extension runtime checks.
 * L2 Redis reads and writes stay on the calling thread so non-thread-safe Redis backends remain
 * safe even when parallel probe mode is enabled.
 */
#include "holt/client_guard.h"
#include "holt/filter_check.h"
#include "holt/filter_creds.h"
#include "filter_probe_secondtenant.h"
#include "filter_probe_urlguard.h"
#include "internal.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOLT_FILTER_L1_WAYS       4u
#define HOLT_FILTER_L1_SETS       (HOLT_FILTER_L1_CAP / HOLT_FILTER_L1_WAYS)
#define HOLT_FILTER_MAX_WORKERS   32u
#define HOLT_FILTER_LOW_PRIO_BUDGET_MS 1500u
#define HOLT_FILTER_SF_SLOTS      256u
#define HOLT_FILTER_RL_SLOTS      4096u
#define HOLT_FILTER_MAX_UNCACHED_INFLIGHT 24u
#define HOLT_FILTER_RL_STD_BURST       120
#define HOLT_FILTER_RL_STD_RATE        5.0   // 300 url-checks/min
#define HOLT_FILTER_RL_NC_BURST        40
#define HOLT_FILTER_RL_NC_RATE         0.5   // 30 url-checks/min
#define HOLT_FILTER_MAX_BULK_PAGE_SIZE 10
#define HOLT_FILTER_MAX_UNBLOCKED_URLS 50
#define HOLT_FILTER_MAX_UNBLOCKED_NC_URLS 5

static const unsigned char g_lower[256] = {
	0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
	0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
	0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
	0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
	0x40,'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o',
	'p','q','r','s','t','u','v','w','x','y','z',0x5b,0x5c,0x5d,0x5e,0x5f,
	0x60,'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o',
	'p','q','r','s','t','u','v','w','x','y','z',0x7b,0x7c,0x7d,0x7e,0x7f,
	0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
	0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f,
	0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,
	0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,
	0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xcb,0xcc,0xcd,0xce,0xcf,
	0xd0,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xdb,0xdc,0xdd,0xde,0xdf,
	0xe0,0xe1,0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xeb,0xec,0xed,0xee,0xef,
	0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
};

static inline void fast_copy_str(char *dst, size_t cap, const char *src, size_t len) {
	if (cap == 0) return;
	if (len >= cap) len = cap - 1u;
	if (len > 0) memcpy(dst, src, len);
	dst[len] = '\0';
}

static const holt_filter_vendor_info g_vendors[HOLT_FILTER_VENDOR_COUNT] = {
	{ HOLT_FV_GOGUARDIAN,         "goguardian",         "GoGuardian",         "Check against GoGuardian",         189, 1 },
	{ HOLT_FV_LIGHTSPEED,         "lightspeed",         "Lightspeed",         "Check against Lightspeed",         159, 1 },
	{ HOLT_FV_SECURLY,            "securly",            "Securly",            "Check against Securly",             97, 1 },
	{ HOLT_FV_CONTENTKEEPER,      "contentkeeper",      "ContentKeeper",      "Check against ContentKeeper",        0, 1 },
	{ HOLT_FV_LINEWIZE,           "linewize",           "Linewize",           "Check against Linewize",            70, 1 },
	{ HOLT_FV_CISCO,              "cisco",              "OpenDNS FamilyShield","Check against OpenDNS FamilyShield",26, 1 },
	{ HOLT_FV_IBOSS,              "iboss",              "iBoss",              "Check against iBoss",                0, 1 },
	{ HOLT_FV_FORTIGUARD,         "fortiguard",         "FortiGuard",         "Check against FortiGuard",           0, 1 },
	{ HOLT_FV_LANSCHOOL,          "lanschool",          "LanSchool",          "Check against LanSchool",           18, 1 },
	{ HOLT_FV_PALO,               "palo",               "Palo Alto",          "Check against Palo Alto",            0, 1 },
	{ HOLT_FV_BLOCKSI,            "blocksi",            "Blocksi Web",        "Check against Blocksi Web",          0, 1 },
	{ HOLT_FV_BLOCKSIAI,          "blocksiai",          "Blocksi AI",         "Check against Blocksi AI",           0, 1 },
	{ HOLT_FV_ARISTOTLEK12,       "aristotlek12",       "AristotleK12",       "Check against AristotleK12",         0, 1 },
	{ HOLT_FV_SENSO,              "senso",              "Senso Cloud",        "Check against Senso Cloud",          0, 1 },
	{ HOLT_FV_GAGGLE,             "gaggle",             "Gaggle",             "Check against Gaggle",               0, 1 },
	{ HOLT_FV_DNSFILTER,          "dnsfilter",          "DNSFilter",          "Check against DNSFilter",            0, 1 },
	{ HOLT_FV_SYMANTEC,           "symantec",           "Symantec",           "Check against Symantec",             0, 1 },
	{ HOLT_FV_SMOOTHWALL,         "smoothwall",         "Smoothwall",         "Check against Smoothwall",           0, 1 },
	{ HOLT_FV_SOPHOS,             "sophos",             "Sophos",             "Check against Sophos",               0, 1 },
	{ HOLT_FV_DELEDAO,            "deledao",            "Deledao",            "Check against Deledao",              0, 1 },
	{ HOLT_FV_DREWCOTECH_HORIZON, "drewcotech-horizon", "DrewcoTech Horizon", "Check against DrewcoTech Horizon",   0, 1 },
	{ HOLT_FV_ZSCALER,            "zscaler",            "Zscaler",            "Check against Zscaler",              0, 1 },
	{ HOLT_FV_CLOUDFLARE,         "cloudflare",         "Cloudflare Families","Check against Cloudflare Families", 30, 1 },
	{ HOLT_FV_CLEANBROWSING,      "cleanbrowsing",      "CleanBrowsing",      "Check against CleanBrowsing",       40, 1 },
	{ HOLT_FV_ADGUARD,            "adguard",            "AdGuard Family",     "Check against AdGuard Family",      25, 1 },
	{ HOLT_FV_QUAD9,              "quad9",              "Quad9 Security",     "Check against Quad9 Security",      20, 1 },
	{ HOLT_FV_CONTROLD,           "controld",           "Control D Family",   "Check against Control D Family",    20, 1 },
	{ HOLT_FV_ULTRADNS,           "ultradns",           "UltraDNS Family",    "Check against UltraDNS Family",     20, 1 },
	{ HOLT_FV_HAPARA,             "hapara",             "Hapara",             "Check against Hapara",               0, 1 },
	{ HOLT_FV_PRISMA,             "prisma",             "Prisma Browser",     "Check against Prisma Browser",       0, 1 },
	{ HOLT_FV_DYKNOW,             "dyknow",             "Dyknow Cloud",       "Check against Dyknow Cloud",         0, 1 },
	{ HOLT_FV_CLASSLINK,          "classlink",          "ClassLink",          "Check against ClassLink",            0, 1 },
	{ HOLT_FV_GOPHERBUDDY,        "gopherbuddy",        "Gopher Buddy",       "Check against Gopher Buddy",         0, 1 },
	{ HOLT_FV_IMPERO,             "impero",             "Impero",             "Check against Impero",               0, 1 },
	{ HOLT_FV_IMTLAZARUS,         "imtlazarus",         "IMTLazarus",         "Check against IMTLazarus",           0, 1 },
	{ HOLT_FV_INTERCLASS,         "interclass",         "InterCLASS",         "Check against InterCLASS",           0, 1 },
	{ HOLT_FV_LOILO,              "loilo",              "LoiLo",              "Check against LoiLo",                0, 1 },
	{ HOLT_FV_MOBILEGUARDIAN,     "mobileguardian",     "Mobile Guardian",      "Check against Mobile Guardian",        0, 1 },
	{ HOLT_FV_NETSUPPORT,         "netsupport",         "NetSupport",           "Check against NetSupport",             0, 1 },
	{ HOLT_FV_CIRA,               "cira",               "CIRA Canadian Shield", "Check against CIRA Canadian Shield",  20, 1 },
	{ HOLT_FV_YANDEX,             "yandex",             "Yandex Family DNS",    "Check against Yandex Family DNS",     15, 1 },
	{ HOLT_FV_SAFESURFER,         "safesurfer",         "Safe Surfer DNS",      "Check against Safe Surfer DNS",       15, 1 },
	{ HOLT_FV_DNSFORFAMILY,       "dnsforfamily",       "DNS for Family",       "Check against DNS for Family",        15, 1 },
	{ HOLT_FV_BARRACUDA,          "barracuda",          "Barracuda Central",   "Check against Barracuda Central",      0, 1 },
	{ HOLT_FV_BITDEFENDER,        "bitdefender",        "Bitdefender",         "Check against Bitdefender",            0, 1 },
	{ HOLT_FV_BLOCKP,             "blockp",             "BlockP",              "Check against BlockP",                 0, 1 },
	{ HOLT_FV_VIONIKA,            "vionika",            "Vionika",             "Check against Vionika",                0, 1 },
	{ HOLT_FV_KIDDOWARE,          "kiddoware",          "Kiddoware",           "Check against Kiddoware",              0, 1 },
	{ HOLT_FV_AVAST,              "avast",              "Avast URLite",        "Check against Avast URLite",           0, 1 },
	{ HOLT_FV_EMSISOFT,           "emsisoft",           "Emsisoft",            "Check against Emsisoft",               0, 1 },
	{ HOLT_FV_SMARTSCREEN,        "smartscreen",        "SmartScreen",         "Check against Microsoft SmartScreen",  0, 1 },
	{ HOLT_FV_WOT,                "wot",                "Web of Trust",        "Check against Web of Trust",           0, 1 },
	{ HOLT_FV_TALOS,              "talos",              "Cisco Talos",         "Check against Cisco Talos",            0, 1 },
	{ HOLT_FV_TRENDMICRO,         "trendmicro",         "Trend Micro",         "Check against Trend Micro",            0, 1 },
	{ HOLT_FV_NETCRAFT,           "netcraft",           "Netcraft",            "Check against Netcraft",               0, 1 },
	{ HOLT_FV_MALWAREBYTES,       "malwarebytes",       "Malwarebytes",        "Check against Malwarebytes",           0, 1 },
	{ HOLT_FV_PHISHDESTROY,       "phishdestroy",       "PhishDestroy",        "Check against PhishDestroy",           0, 1 },
	{ HOLT_FV_SUCURI,             "sucuri",             "Sucuri SiteCheck",    "Check against Sucuri SiteCheck",       0, 1 },
	{ HOLT_FV_SURBL,              "surbl",              "SURBL Multi",         "Check against SURBL Multi",            0, 1 },
	{ HOLT_FV_PHISHSTATS,         "phishstats",         "PhishStats",          "Check against PhishStats",             0, 1 },
	{ HOLT_FV_URLVOID,            "urlvoid",            "URLVoid",             "Check against URLVoid",                0, 1 },
	{ HOLT_FV_SCAMADVISER,        "scamadviser",        "ScamAdviser",         "Check against ScamAdviser",            0, 1 },
	{ HOLT_FV_SWITCH,             "switch",             "SWITCH.ch RPZ",       "Check against SWITCH.ch RPZ",          0, 1 },
	{ HOLT_FV_DNSBUNKER,          "dnsbunker",          "DNSBunker TIF",       "Check against DNSBunker TIF",          0, 1 },
	{ HOLT_FV_DNSFORGE,           "dnsforge",           "DNSForge Clean",      "Check against DNSForge Clean",         0, 1 },
	{ HOLT_FV_OPENBLD,            "openbld",            "OpenBLD Adaptive",    "Check against OpenBLD Adaptive",       0, 1 },
	{ HOLT_FV_DECLOUDUS,          "decloudus",          "DeCloudUs DNS",       "Check against DeCloudUs DNS",          0, 1 },
	{ HOLT_FV_LIBREDNS,           "libredns",           "LibreDNS NoAds",      "Check against LibreDNS NoAds",         0, 1 },
	{ HOLT_FV_TIARAPP,            "tiarapp",            "Tiar.app DNS",        "Check against Tiar.app DNS",           0, 1 },
	{ HOLT_FV_DNS4EU,             "dns4eu",             "DNS4EU Child",        "Check against DNS4EU Child",           0, 1 },
	{ HOLT_FV_DNS4EU_PROTECTIVE,  "dns4eu-protective",  "DNS4EU Protective",   "Check against DNS4EU Protective",      0, 1 },
	{ HOLT_FV_SWISSCOM,           "swisscom",           "Swisscom ISP DNS",    "Check against Swisscom ISP DNS",       0, 1 },
	{ HOLT_FV_ULTRADNS_THREAT,    "ultradns-threat",    "UltraDNS Threat",     "Check against UltraDNS Threat",        0, 1 },
	{ HOLT_FV_CLEANBROWSING_ADULT,"cleanbrowsing-adult","CleanBrowsing Adult", "Check against CleanBrowsing Adult",    0, 1 },
	{ HOLT_FV_CLOUDFLARE_SECURITY,"cloudflare-security","Cloudflare Security", "Check against Cloudflare Security",    0, 1 },
	{ HOLT_FV_SINKINGYACHTS,     "sinkingyachts",      "Sinking Yachts",      "Check against Sinking Yachts phishing list", 0, 1 },
	{ HOLT_FV_WALSHY,            "walshy",             "Walshy Bad Domains",  "Check against the Walshy bad domain list", 0, 1 },
	{ HOLT_FV_GOOGLESB,          "google-safebrowsing", "Google Safe Browsing","Check against Google Safe Browsing",       0, 1 },
	{ HOLT_FV_CLEANBROWSING_SECURITY,"cleanbrowsing-security","CleanBrowsing Security", "Check against CleanBrowsing Security", 0, 1 },
	{ HOLT_FV_ADGUARD_DEFAULT,    "adguard-default",      "AdGuard Default DoH",  "Check against AdGuard Default DoH",       0, 1 },
	{ HOLT_FV_CLEANBROWSING_FAMILY,"cleanbrowsing-family","CleanBrowsing Family DoH", "Check against CleanBrowsing Family DoH", 0, 1 },
	{ HOLT_FV_CLEANBROWSING_ADULT_DOH,"cleanbrowsing-adult-doh","CleanBrowsing Adult DoH", "Check against CleanBrowsing Adult DoH", 0, 1 },
	{ HOLT_FV_SECURLY_NON_CIPA,   "securly-non-cipa",     "Securly Non-CIPA",      "Check against Securly Non-CIPA SHA-1 list", 0, 1 },
	{ HOLT_FV_SECURLY_IWF,        "securly-iwf",          "Securly IWF",           "Check against Securly IWF SHA-1 list", 0, 1 },
	{ HOLT_FV_SMOOTHWALL_IWF_CTIRU,"smoothwall-iwf-ctiru","Smoothwall IWF/CTIRU",  "Check against Smoothwall IWF/CTIRU SHA-1 lists", 0, 1 },
	{ HOLT_FV_NETSUPPORT_CTIRU,   "netsupport_ctiru",     "NetSupport CTIRU",      "Check against NetSupport offline UK CTIRU blocklist", 0, 0 },
	{ HOLT_FV_GAGGLE_RULES,       "gaggle-rules",         "Gaggle DNR Rules",      "Check against Gaggle offline DNR rulesets", 0, 1 },
	{ HOLT_FV_SOPHOS_SXL4_T14,    "sophos-sxl4-t14",      "Sophos SXL4 T14",       "Check against Sophos SXL4 T14 taxonomy", 0, 1 },
	{ HOLT_FV_UT1_TOULOUSE,       "ut1-toulouse",         "UT1 Toulouse",          "Check against UT1 Toulouse blocklist feed", 0, 1 },
	{ HOLT_FV_DNSBL_FEEDS,        "dnsbl-feeds",          "DNSBL Feeds",           "Check against StevenBlack / OISD / Hagezi DNSBL feeds", 0, 1 },
	{ HOLT_FV_FORCEPOINT,         "forcepoint",           "Forcepoint",            "Check against Forcepoint URL Database", 0, 1 },
	{ HOLT_FV_AKAMAI_SIA,         "akamai-sia",           "Akamai SIA",            "Check against Akamai Secure Internet Access", 0, 1 },
	{ HOLT_FV_NETSPARK,           "netspark",             "NetSpark",              "Check against NetSpark dynamic content filter", 0, 1 },
	{ HOLT_FV_SECURLY_PMATCH,     "securly-pmatch",       "Securly PhraseMatch",   "Check against Securly AES phrase match list", 0, 1 },
	{ HOLT_FV_GAGGLE_EASYLIST,    "gaggle-easylist",      "Gaggle EasyList",       "Check against Gaggle bundled EasyList engine", 0, 1 },
	{ HOLT_FV_DNSFILTER_DOH,      "dnsfilter-doh",        "DNSFilter DoH",         "Check against DNSFilter extension DoH blockpage IPs", 0, 1 },
	{ HOLT_FV_CISCO_UMBRELLA_DOH, "cisco-umbrella-doh",   "Cisco Umbrella DoH",    "Check against Cisco Security for Chromebook Umbrella DoH", 0, 1 },
	{ HOLT_FV_FORTIGUARD_VRQUERY, "fortiguard-vrquery",   "FortiGuard Video Rating","Check against FortiGuard YouTube vrquery API", 0, 1 },
	{ HOLT_FV_GOGUARDIAN_B,       "goguardian_b",         "GoGuardian (Tenant B)", "Check against GoGuardian secondary district tenant B", 0, 0 },
	{ HOLT_FV_GOGUARDIAN_C,       "goguardian_c",         "GoGuardian (Tenant C)", "Check against GoGuardian secondary district tenant C", 0, 0 },
	{ HOLT_FV_GOGUARDIAN_D,       "goguardian_d",         "GoGuardian (Tenant D)", "Check against GoGuardian secondary district tenant D", 0, 0 },
	{ HOLT_FV_GOGUARDIAN_E,       "goguardian_e",         "GoGuardian (Tenant E)", "Check against GoGuardian secondary district tenant E", 0, 0 },
	{ HOLT_FV_GOGUARDIAN_F,       "goguardian_f",         "GoGuardian (Tenant F)", "Check against GoGuardian secondary district tenant F", 0, 0 },
	{ HOLT_FV_SECURLY_B,          "securly_b",            "Securly (US-East)",     "Check against Securly US-East secondary broker", 0, 0 },
	{ HOLT_FV_SECURLY_CIPA,       "securly_cipa",         "Securly CIPA Offline",  "Check against Securly offline CIPA SHA-1 blocklist", 0, 0 },
	{ HOLT_FV_SECURLY_SQUID,      "securly_squid",        "Securly (Squid)",       "Check against Securly Squid secondary broker", 0, 0 },
	{ HOLT_FV_BLOCKSI_B,          "blocksi_b",            "Blocksi AI (Secondary)","Check against Blocksi AI LLM secondary classifier", 0, 0 },
	{ HOLT_FV_BLOCKSI_V2,         "blocksi_v2",           "Blocksi (v2)",          "Check against Blocksi v2 secondary endpoint", 0, 0 },
	{ HOLT_FV_CONTENTKEEPER_B,    "contentkeeper_b",      "ContentKeeper (Tenant B)","Check against ContentKeeper secondary tenant B", 0, 0 },
	{ HOLT_FV_CONTENTKEEPER_C,    "contentkeeper_c",      "ContentKeeper (Tenant C)","Check against ContentKeeper secondary tenant C", 0, 0 },
	{ HOLT_FV_CONTENTKEEPER_UK,   "contentkeeper_uk",     "ContentKeeper (UK)",    "Check against ContentKeeper UK regional cluster", 0, 0 },
	{ HOLT_FV_ARISTOTLEK12_B,     "aristotlek12_b",       "AristotleK12 (Tenant B)","Check against AristotleK12 secondary tenant B", 0, 0 },
	{ HOLT_FV_ARISTOTLEK12_C,     "aristotlek12_c",       "AristotleK12 (Tenant C)","Check against AristotleK12 secondary tenant C", 0, 0 },
	{ HOLT_FV_IBOSS_B,            "iboss_b",              "iboss (Tenant B)",      "Check against iboss secondary tenant cluster B", 0, 0 },
	{ HOLT_FV_IBOSS_C,            "iboss_c",              "iboss (Tenant C)",      "Check against iboss secondary tenant cluster C", 0, 0 },
	{ HOLT_FV_LINEWIZE_B,         "linewize_b",           "Linewize (Tenant B)",   "Check against Linewize secondary device policy B", 0, 0 },
	{ HOLT_FV_LINEWIZE_FALLBACK,  "linewize_fallback",    "Linewize Offline List", "Check against Linewize offline domains.json list", 0, 0 },
	{ HOLT_FV_LINEWIZE_NZ,        "linewize_nz",          "Linewize (NZ)",         "Check against Linewize NZ regional gateway", 0, 0 },
	{ HOLT_FV_LIGHTSPEED_B,       "lightspeed_b",         "Lightspeed (Tenant B)", "Check against Lightspeed secondary customer tenant B", 0, 0 },
	{ HOLT_FV_LIGHTSPEED_C,       "lightspeed_c",         "Lightspeed (Tenant C)", "Check against Lightspeed secondary customer tenant C", 0, 0 },
	{ HOLT_FV_NETSWEEPER_DEMO,    "netsweeper_demo",      "Netsweeper (Demo)",     "Check against Netsweeper demo categorization server", 0, 0 }
};

static int vendor_is_dns(enum holt_filter_vendor id) {
	switch (id) {
	case HOLT_FV_CISCO:
	case HOLT_FV_DNSFILTER:
	case HOLT_FV_CLOUDFLARE:
	case HOLT_FV_CLEANBROWSING:
	case HOLT_FV_ADGUARD:
	case HOLT_FV_QUAD9:
	case HOLT_FV_CONTROLD:
	case HOLT_FV_ULTRADNS:
	case HOLT_FV_CIRA:
	case HOLT_FV_YANDEX:
	case HOLT_FV_SAFESURFER:
	case HOLT_FV_DNSFORFAMILY:
	case HOLT_FV_SWITCH:
	case HOLT_FV_DNSBUNKER:
	case HOLT_FV_DNSFORGE:
	case HOLT_FV_OPENBLD:
	case HOLT_FV_DECLOUDUS:
	case HOLT_FV_LIBREDNS:
	case HOLT_FV_TIARAPP:
	case HOLT_FV_DNS4EU:
	case HOLT_FV_DNS4EU_PROTECTIVE:
	case HOLT_FV_SWISSCOM:
	case HOLT_FV_ULTRADNS_THREAT:
	case HOLT_FV_CLEANBROWSING_ADULT:
	case HOLT_FV_CLOUDFLARE_SECURITY:
	case HOLT_FV_CLEANBROWSING_SECURITY:
	case HOLT_FV_ADGUARD_DEFAULT:
	case HOLT_FV_CLEANBROWSING_FAMILY:
	case HOLT_FV_CLEANBROWSING_ADULT_DOH:
		return 1;
	default:
		return 0;
	}
}

typedef struct provider_slot {
	holt_filter_provider_ops ops;
	void *ud;
	int active;
} provider_slot;

typedef struct l1_entry {
	uint64_t hash;
	uint64_t expires_ms;
	uint64_t seq;
	enum holt_filter_vendor vendor;
	enum holt_filter_verdict verdict;
	uint8_t occupied;
	uint8_t cat_len;
	uint8_t host_len;
	char host[HOLT_MAX_DOMAIN_LEN + 1];
	char category[128];
} l1_entry;

struct parallel_batch;

typedef struct sf_slot {
	int active;
	int in_flight;
	int vendor_scope; // -1 for "all", -2 for "extensions", -3 for "dns", else vendor id 0..HOLT_FILTER_VENDOR_COUNT-1
	int readers;
	int leader_rc;
	const holt_filter_report *leader_rep;
	char host[HOLT_MAX_DOMAIN_LEN + 1];
} sf_slot;

typedef struct rl_bucket {
	double tokens;
	uint64_t last_ms;
} rl_bucket;

typedef struct rl_slot {
	uint8_t used;
	uint64_t last_access_seq;
	char ip[64];
	rl_bucket std;
	rl_bucket nocache;
} rl_slot;

struct holt_filter_engine {
	pthread_mutex_t mu;
	holt_ctx *parent;
	provider_slot per_vendor[HOLT_FILTER_VENDOR_COUNT];
	provider_slot fallback;
	holt_ext_bridge_ops ext_ops;
	void *ext_ud;
	int has_ext;
	int parallel;
	int crosscheck;
	int live_probes_installed;
	_Atomic uint64_t cred_gen;

	pthread_rwlock_t l1_rw;
	l1_entry *l1;
	uint64_t l1_seq;

	// Lazy persistent worker pool for parallel probe fan-out (zero per-check pthread_create).
	pthread_mutex_t pool_mu;
	pthread_cond_t pool_work_cv;
	pthread_cond_t pool_done_cv;
	struct parallel_batch *pool_head;
	pthread_t pool_threads[HOLT_FILTER_MAX_WORKERS - 1u];
	size_t pool_count;
	int pool_started;
	int pool_stop;

	// Bounded single-flight coalescing table for concurrent uncached lookups.
	pthread_mutex_t sf_mu;
	pthread_cond_t sf_cv;
	sf_slot sf_slots[HOLT_FILTER_SF_SLOTS];

	// Fixed-slot per-IP token-bucket rate limiter (zero per-request heap churn).
	pthread_mutex_t rl_mu;
	uint64_t rl_seq;
	rl_slot rl_slots[HOLT_FILTER_RL_SLOTS];

	// Global cap on concurrent in-flight live probe fan-outs (sheds load with 503
	// before uncached floods can starve cached L1/L2 traffic).
	_Atomic uint32_t uncached_inflight;
};

static int ci_eq(const char *a, const char *b) {
	while (*a && *b) {
		if (g_lower[(unsigned char)*a++] != g_lower[(unsigned char)*b++]) return 0;
	}
	return *a == '\0' && *b == '\0';
}

static int ci_contains_len(const char *hay, size_t hlen, const char *needle, size_t nlen) {
	if (nlen == 0 || nlen > hlen) return 0;
	unsigned char n0 = g_lower[(unsigned char)needle[0]];
	size_t limit = hlen - nlen;
	for (size_t i = 0; i <= limit; i++) {
		if (g_lower[(unsigned char)hay[i]] != n0) continue;
		size_t j = 1;
		while (j < nlen && g_lower[(unsigned char)hay[i + j]] == g_lower[(unsigned char)needle[j]]) {
			j++;
		}
		if (j == nlen) return 1;
	}
	return 0;
}

typedef struct kw_entry {
	const char *str;
	size_t len;
} kw_entry;

static int contains_any_kw(const char *hay, size_t hlen, const kw_entry *kws, size_t nkws) {
	for (size_t i = 0; i < nkws; i++) {
		if (ci_contains_len(hay, hlen, kws[i].str, kws[i].len)) return 1;
	}
	return 0;
}

const holt_filter_vendor_info *holt_filter_vendors(size_t *count_out) {
	if (count_out) *count_out = HOLT_FILTER_VENDOR_COUNT;
	return g_vendors;
}

const holt_filter_vendor_info *holt_filter_find_vendor(const char *slug) {
	if (!slug || !*slug) return NULL;
	for (size_t i = 0; i < HOLT_FILTER_VENDOR_COUNT; i++) {
		if (ci_eq(g_vendors[i].slug, slug)) return &g_vendors[i];
	}
	return NULL;
}

const char *holt_filter_verdict_name(enum holt_filter_verdict v) {
	switch (v) {
	case HOLT_VERDICT_ALLOW:   return "allow";
	case HOLT_VERDICT_BLOCK:   return "block";
	case HOLT_VERDICT_WARN:    return "warn";
	case HOLT_VERDICT_ERROR:   return "error";
	case HOLT_VERDICT_UNKNOWN:
	default:                   return "unknown";
	}
}

const char *holt_filter_class_name(enum holt_filter_class c) {
	switch (c) {
	case HOLT_FCLASS_GREEN:        return "green";
	case HOLT_FCLASS_YELLOW:       return "yellow";
	case HOLT_FCLASS_AVOID_NEWREG: return "avoid-newreg";
	case HOLT_FCLASS_BLOCKED:
	default:                       return "blocked";
	}
}

/* ---- Normalized category taxonomy (ported from Civil/misc/filters/categories.ts) ------------- */

static int cat_is_word(unsigned char c) {
	return isalnum(c);
}

static int cat_has_sub(const char *s, size_t len, const char *sub) {
	size_t slen = strlen(sub);
	if (slen == 0 || slen > len) return 0;
	for (size_t i = 0; i + slen <= len; i++) {
		if (memcmp(s + i, sub, slen) == 0) return 1;
	}
	return 0;
}

static int cat_has_word(const char *s, size_t len, const char *word) {
	size_t wlen = strlen(word);
	if (wlen == 0 || wlen > len) return 0;
	for (size_t i = 0; i + wlen <= len; i++) {
		if (memcmp(s + i, word, wlen) != 0) continue;
		int left_ok = (i == 0) || !cat_is_word((unsigned char)s[i - 1u]);
		int right_ok = (i + wlen == len) || !cat_is_word((unsigned char)s[i + wlen]);
		if (left_ok && right_ok) return 1;
	}
	return 0;
}

static int cat_has_word_prefix(const char *s, size_t len, const char *prefix) {
	size_t plen = strlen(prefix);
	if (plen == 0 || plen > len) return 0;
	for (size_t i = 0; i + plen <= len; i++) {
		if (memcmp(s + i, prefix, plen) != 0) continue;
		if (i == 0 || !cat_is_word((unsigned char)s[i - 1u])) return 1;
	}
	return 0;
}

static const char *normalize_single_category(const char *raw, size_t raw_len) {
	char w[256];
	size_t n = 0;
	int prev_space = 1;
	for (size_t i = 0; i < raw_len && n + 1u < sizeof(w); i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c == '.' || c == '_' || c == '/' || c == '-' || isspace(c)) {
			if (!prev_space) {
				w[n++] = ' ';
				prev_space = 1;
			}
		} else {
			w[n++] = (char)g_lower[c];
			prev_space = 0;
		}
	}
	while (n > 0 && w[n - 1u] == ' ') n--;
	w[n] = '\0';
	if (n == 0) return NULL;

	/* Fast path for exact matches on the most frequent live vendor categories so
	 * JSON serialization skips the ~120 substring scans below on the common case. */
	switch (w[0]) {
	case 'a':
		if (strcmp(w, "adult") == 0 || strcmp(w, "adult content") == 0 ||
		    strcmp(w, "adult content (global)") == 0) return "Mature";
		if (strcmp(w, "ai tools") == 0) return "AI Tools";
		if (strcmp(w, "allow") == 0 || strcmp(w, "allowed") == 0) return NULL;
		break;
	case 'c':
		if (strcmp(w, "clean") == 0 || strcmp(w, "clean (smart filter)") == 0 ||
		    strcmp(w, "contentkeeper") == 0) return NULL;
		break;
	case 'e':
		if (strcmp(w, "education") == 0) return "Education";
		break;
	case 'g':
		if (strcmp(w, "games") == 0) return "Games";
		break;
	case 'i':
		if (strcmp(w, "information tech") == 0) return "Technology";
		break;
	case 'o':
		if (strcmp(w, "other") == 0) return "Other";
		break;
	case 'p':
		if (strcmp(w, "proxy avoidance") == 0) return "Proxy & VPN";
		break;
	case 's':
		if (strcmp(w, "search engine") == 0) return "Search Engines";
		if (strcmp(w, "social networking") == 0) return "Social Media";
		break;
	case 'u':
		if (strcmp(w, "uncategorized") == 0 || strcmp(w, "unconfigured") == 0) {
			return "Uncategorized";
		}
		break;
	default:
		break;
	}

	/* First match wins; rules sit above broader rules that also match their names. */
	if (cat_has_sub(w, n, "sex educ") || cat_has_sub(w, n, "sexeduc") ||
	    cat_has_sub(w, n, "education sex")) return "Sex Education";
	if (cat_has_sub(w, n, "child abuse") || cat_has_sub(w, n, "child safety") ||
	    cat_has_word(w, n, "iwf")) return "Child Abuse";
	if (cat_has_sub(w, n, "porn")) return "Pornography";
	if (cat_has_sub(w, n, "nudit") || cat_has_sub(w, n, "lingerie") ||
	    cat_has_sub(w, n, "swimsuit") || cat_has_sub(w, n, "risque")) return "Nudity";
	if (cat_has_sub(w, n, "self harm") || cat_has_sub(w, n, "selfharm") ||
	    cat_has_sub(w, n, "suicide") || cat_has_sub(w, n, "crisis")) return "Self-Harm";
	if (cat_has_sub(w, n, "bully")) return "Bullying";
	if (cat_has_sub(w, n, "profan") || cat_has_sub(w, n, "vulgar") ||
	    cat_has_sub(w, n, "mature language") || cat_has_sub(w, n, "offensive")) return "Profanity";
	if (cat_has_sub(w, n, "adult") || cat_has_sub(w, n, "mature")) return "Mature";
	if (cat_has_sub(w, n, "dating") || cat_has_sub(w, n, "personals")) return "Dating";
	if (cat_has_sub(w, n, "marijuana") || cat_has_sub(w, n, "cannabis") ||
	    cat_has_sub(w, n, "drug")) return "Drugs";
	if (cat_has_sub(w, n, "alcohol") || cat_has_sub(w, n, "tobacco") ||
	    cat_has_sub(w, n, "vape") || cat_has_sub(w, n, "vaping")) return "Alcohol & Tobacco";
	if (cat_has_sub(w, n, "gambl") || cat_has_sub(w, n, "casino") ||
	    cat_has_sub(w, n, "betting") || cat_has_sub(w, n, "lotter")) return "Gambling";
	if (cat_has_sub(w, n, "terror") || cat_has_sub(w, n, "extremi")) return "Extremism";
	if (cat_has_sub(w, n, "violen") || cat_has_sub(w, n, "gore")) return "Violence";
	if (cat_has_sub(w, n, "weapon") || cat_has_sub(w, n, "firearm") ||
	    cat_has_sub(w, n, "hunting")) return "Weapons";
	if (cat_has_sub(w, n, "hate") || cat_has_sub(w, n, "discriminat")) return "Hate Speech";
	if (cat_has_sub(w, n, "hack") || cat_has_sub(w, n, "nettools")) return "Hacking";
	if (cat_has_sub(w, n, "malware") || cat_has_sub(w, n, "malicious") ||
	    cat_has_sub(w, n, "phish") || cat_has_sub(w, n, "spyware") ||
	    cat_has_sub(w, n, "botnet") || cat_has_sub(w, n, "spam") ||
	    cat_has_sub(w, n, "crypto mining") || cat_has_sub(w, n, "cryptomining") ||
	    cat_has_sub(w, n, "unwanted program") || cat_has_sub(w, n, "suspicious")) {
		return "Malware & Phishing";
	}
	if (cat_has_sub(w, n, "newly") || cat_has_sub(w, n, "dynamic dns") ||
	    cat_has_sub(w, n, "parked") || cat_has_sub(w, n, "parking") ||
	    cat_has_sub(w, n, "expired") || cat_has_sub(w, n, "meaningless")) {
		return "New & Parked Domains";
	}
	if (cat_has_sub(w, n, "prox") || cat_has_sub(w, n, "anonymi") ||
	    cat_has_sub(w, n, "vpn") || cat_has_sub(w, n, "translat") ||
	    cat_has_sub(w, n, "avoidance")) return "Proxy & VPN";
	if (cat_has_sub(w, n, "peer to peer") || cat_has_sub(w, n, "peertopeer") ||
	    cat_has_word(w, n, "p2p") || cat_has_sub(w, n, "file sharing") ||
	    cat_has_sub(w, n, "filesharing") || cat_has_sub(w, n, "file transfer") ||
	    cat_has_sub(w, n, "filehosting") || cat_has_sub(w, n, "warez") ||
	    cat_has_sub(w, n, "torrent") || cat_has_sub(w, n, "pirac") ||
	    cat_has_sub(w, n, "illegal download") || cat_has_sub(w, n, "storage")) {
		return "File Sharing";
	}
	if (cat_has_sub(w, n, "illegal") || cat_has_sub(w, n, "unethical") ||
	    cat_has_sub(w, n, "crime") || cat_has_sub(w, n, "criminal")) return "Illegal Activity";
	if (cat_has_sub(w, n, "social network") || cat_has_sub(w, n, "socialnetwork") ||
	    cat_has_sub(w, n, "facebook") || cat_has_sub(w, n, "twitter") ||
	    cat_has_sub(w, n, "instagram") || cat_has_sub(w, n, "pinterest") ||
	    cat_has_sub(w, n, "tiktok") || cat_has_sub(w, n, "snapchat") ||
	    /* LoiLo abbreviates the social networking category to "SNS". */
	    cat_has_word(w, n, "sns")) return "Social Media";
	if (cat_has_sub(w, n, "chat") || cat_has_sub(w, n, "instant messag") ||
	    cat_has_sub(w, n, "messaging") || cat_has_word(w, n, "im") ||
	    cat_has_sub(w, n, "telephony") || cat_has_sub(w, n, "meeting")) return "Chat & Messaging";
	if (cat_has_sub(w, n, "mail")) return "Email";
	if (cat_has_sub(w, n, "forum") || cat_has_sub(w, n, "newsgroup") ||
	    cat_has_sub(w, n, "message board") || cat_has_sub(w, n, "blog") ||
	    cat_has_sub(w, n, "communit")) return "Forums & Blogs";
	if (cat_has_sub(w, n, "plagiar")) return "Plagiarism";
	if (cat_has_sub(w, n, "educat") || cat_has_sub(w, n, "reference") ||
	    cat_has_sub(w, n, "school") || cat_has_sub(w, n, "kids") ||
	    cat_has_sub(w, n, "literature") || cat_has_sub(w, n, "science") ||
	    cat_has_sub(w, n, "history")) return "Education";
	if (cat_has_sub(w, n, "stream") || cat_has_sub(w, n, "radio") ||
	    cat_has_sub(w, n, "video") || cat_has_sub(w, n, "youtube") ||
	    cat_has_sub(w, n, "music") || cat_has_sub(w, n, "audio")) return "Streaming Media";
	if (cat_has_word(w, n, "game") || cat_has_word(w, n, "games") ||
	    cat_has_word(w, n, "gaming") || cat_has_sub(w, n, "esports")) return "Games";
	if (cat_has_word(w, n, "sport") || cat_has_word(w, n, "sports")) return "Sports";
	if (cat_has_sub(w, n, "news")) return "News";
	if (cat_has_sub(w, n, "shop") || cat_has_sub(w, n, "auction") ||
	    cat_has_sub(w, n, "commerce") || cat_has_sub(w, n, "retail")) return "Shopping";
	if (cat_has_sub(w, n, "financ") || cat_has_sub(w, n, "bank") ||
	    cat_has_sub(w, n, "brokerage") || cat_has_sub(w, n, "trading") ||
	    cat_has_sub(w, n, "crypto currenc") || cat_has_sub(w, n, "cryptocurrenc") ||
	    cat_has_sub(w, n, "real estate") || cat_has_sub(w, n, "insurance")) return "Finance";
	if (cat_has_word(w, n, "ai") || cat_has_sub(w, n, "artificial intelligence")) {
		return "Artificial Intelligence";
	}
	if (cat_has_sub(w, n, "health") || cat_has_sub(w, n, "medic") ||
	    cat_has_sub(w, n, "wellness") || cat_has_sub(w, n, "fitness")) return "Health";
	if (cat_has_sub(w, n, "religio") || cat_has_sub(w, n, "belief") ||
	    cat_has_sub(w, n, "folklore")) return "Religion";
	if (cat_has_sub(w, n, "govern") || cat_has_sub(w, n, "politic") ||
	    cat_has_sub(w, n, "legal") || cat_has_word(w, n, "law") ||
	    cat_has_sub(w, n, "military") || cat_has_sub(w, n, "armed forces") ||
	    cat_has_sub(w, n, "advocacy") || cat_has_sub(w, n, "abortion")) {
		return "Government & Politics";
	}
	if (cat_has_sub(w, n, "business") || cat_has_sub(w, n, "job") ||
	    cat_has_sub(w, n, "employment") || cat_has_sub(w, n, "organiz") ||
	    cat_has_sub(w, n, "organis") || cat_has_sub(w, n, "construction") ||
	    cat_has_sub(w, n, "manufactur")) return "Business";
	if (cat_has_sub(w, n, "search") || cat_has_sub(w, n, "portal") ||
	    cat_has_sub(w, n, "director")) return "Search Engines";
	if (cat_has_sub(w, n, "travel") || cat_has_sub(w, n, "hotel") ||
	    cat_has_sub(w, n, "airline")) return "Travel";
	if (cat_has_sub(w, n, "advert") || cat_has_word(w, n, "ads") ||
	    cat_has_sub(w, n, "analytics") || cat_has_sub(w, n, "marketing")) return "Advertising";
	if (cat_has_sub(w, n, "entertain") || cat_has_word(w, n, "arts") ||
	    cat_has_word_prefix(w, n, "culture") || cat_has_sub(w, n, "humor") ||
	    cat_has_sub(w, n, "celebrit") || cat_has_sub(w, n, "movie")) return "Entertainment";
	if (cat_has_sub(w, n, "tech") || cat_has_sub(w, n, "computer") ||
	    cat_has_sub(w, n, "software") || cat_has_sub(w, n, "freeware") ||
	    cat_has_sub(w, n, "shareware") || cat_has_sub(w, n, "hosting") ||
	    cat_has_sub(w, n, "internet") || cat_has_sub(w, n, "web based") ||
	    cat_has_sub(w, n, "webbased") || cat_has_sub(w, n, "content server") ||
	    cat_has_sub(w, n, "content delivery") || cat_has_word(w, n, "cdn") ||
	    cat_has_sub(w, n, "secure website") || cat_has_sub(w, n, "remote access") ||
	    cat_has_sub(w, n, "shorten") || cat_has_sub(w, n, "dynamic content") ||
	    cat_has_sub(w, n, "electronic") || cat_has_sub(w, n, "information") ||
	    cat_has_sub(w, n, "security") || cat_has_sub(w, n, "privacy") ||
	    cat_has_sub(w, n, "microsoft")) return "Technology";
	if (cat_has_sub(w, n, "lifestyle") || cat_has_sub(w, n, "society") ||
	    cat_has_sub(w, n, "hobby") || cat_has_sub(w, n, "photograph") ||
	    cat_has_sub(w, n, "food") || cat_has_sub(w, n, "restaurant") ||
	    cat_has_sub(w, n, "dining") || cat_has_sub(w, n, "vehicle") ||
	    cat_has_sub(w, n, "automobile") || cat_has_sub(w, n, "family") ||
	    cat_has_sub(w, n, "fashion")) return "Lifestyle";
	if (cat_has_sub(w, n, "not rated") || cat_has_sub(w, n, "unrated") ||
	    cat_has_sub(w, n, "uncategori") || cat_has_sub(w, n, "unknown") ||
	    cat_has_sub(w, n, "under review")) return "Uncategorized";
	return "Other";
}

size_t holt_filter_normalize_category(const char *raw, const char *out[], size_t cap) {
	if (!raw || !out || cap == 0) return 0;
	size_t max_out = cap < 3u ? cap : 3u;
	size_t count = 0;
	const char *p = raw;
	while (*p && count < max_out) {
		const char *comma = strchr(p, ',');
		size_t seg_len = comma ? (size_t)(comma - p) : strlen(p);
		const char *cat = normalize_single_category(p, seg_len);
		if (cat) {
			int dup = 0;
			for (size_t i = 0; i < count; i++) {
				if (strcmp(out[i], cat) == 0) {
					dup = 1;
					break;
				}
			}
			if (!dup) out[count++] = cat;
		}
		if (!comma) break;
		p = comma + 1;
	}
	return count;
}

// ---- In-process L1 cache (65536 entries, 4-way set-associative, 300s TTL) ----------------------

static uint64_t l1_hash_key(enum holt_filter_vendor vendor, const char *host) {
	uint64_t h = 14695981039346656037ULL;
	h ^= (uint64_t)(unsigned int)vendor;
	h *= 1099511628211ULL;
	for (const unsigned char *p = (const unsigned char *)host; *p; p++) {
		h ^= (uint64_t)(*p);
		h *= 1099511628211ULL;
	}
	return h ? h : 1ULL;
}

static int l1_read_locked(const holt_filter_engine *eng, enum holt_filter_vendor vendor,
                          const char *host, size_t host_len, uint64_t hash, uint64_t now_ms,
                          holt_filter_result *out) {
	if (!eng->l1) return 0;
	size_t base = (size_t)(hash & (HOLT_FILTER_L1_SETS - 1u)) * HOLT_FILTER_L1_WAYS;
	for (size_t w = 0; w < HOLT_FILTER_L1_WAYS; w++) {
		const l1_entry *e = &eng->l1[base + w];
		if (e->occupied && e->hash == hash && e->vendor == vendor &&
		    e->host_len == host_len && memcmp(e->host, host, host_len) == 0) {
			if (now_ms >= e->expires_ms) return 0;
			out->verdict = e->verdict;
			memcpy(out->category, e->category, (size_t)e->cat_len + 1u);
			out->from_cache = 1;
			out->elapsed_ms = 0;
			memcpy(out->source, "cache", 6);
			return 1;
		}
	}
	return 0;
}

static void l1_write_locked(holt_filter_engine *eng, enum holt_filter_vendor vendor,
                            const char *host, size_t host_len, uint64_t hash, uint64_t now_ms,
                            const holt_filter_result *res) {
	if (!eng->l1 || res->verdict == HOLT_VERDICT_WARN || res->verdict == HOLT_VERDICT_ERROR) return;
	size_t base = (size_t)(hash & (HOLT_FILTER_L1_SETS - 1u)) * HOLT_FILTER_L1_WAYS;
	size_t victim = base;
	uint64_t oldest_seq = UINT64_MAX;
	int picked = 0;

	for (size_t w = 0; w < HOLT_FILTER_L1_WAYS; w++) {
		l1_entry *e = &eng->l1[base + w];
		if (e->occupied && e->hash == hash && e->vendor == vendor &&
		    e->host_len == host_len && memcmp(e->host, host, host_len) == 0) {
			victim = base + w;
			picked = 1;
			break;
		}
		if (!picked && (!e->occupied || now_ms >= e->expires_ms)) {
			victim = base + w;
			picked = 1;
		} else if (!picked && e->seq < oldest_seq) {
			oldest_seq = e->seq;
			victim = base + w;
		}
	}

	l1_entry *dst = &eng->l1[victim];
	dst->hash = hash;
	dst->expires_ms = now_ms + HOLT_FILTER_L1_TTL_MS;
	dst->seq = ++eng->l1_seq;
	dst->vendor = vendor;
	dst->verdict = res->verdict;
	dst->occupied = 1;
	size_t hcopy = host_len < HOLT_MAX_DOMAIN_LEN ? host_len : HOLT_MAX_DOMAIN_LEN;
	memcpy(dst->host, host, hcopy);
	dst->host[hcopy] = '\0';
	dst->host_len = (uint8_t)hcopy;
	size_t clen = strnlen(res->category, sizeof(dst->category) - 1u);
	memcpy(dst->category, res->category, clen);
	dst->category[clen] = '\0';
	dst->cat_len = (uint8_t)clen;
}

void holt_filter_l1_clear(holt_filter_engine *eng) {
	if (!eng) return;
	pthread_rwlock_wrlock(&eng->l1_rw);
	if (eng->l1) {
		memset(eng->l1, 0, HOLT_FILTER_L1_CAP * sizeof(*eng->l1));
	}
	eng->l1_seq = 0;
	pthread_rwlock_unlock(&eng->l1_rw);
}

// ---- Lifecycle & configuration ----------------------------------------------------------------

holt_filter_engine *holt_filter_engine_new(holt_ctx *parent) {
	holt_filter_engine *eng = calloc(1, sizeof(*eng));
	if (!eng) return NULL;
	eng->l1 = calloc(HOLT_FILTER_L1_CAP, sizeof(*eng->l1));
	if (!eng->l1) {
		free(eng);
		return NULL;
	}
	if (pthread_mutex_init(&eng->mu, NULL) != 0) {
		free(eng->l1);
		free(eng);
		return NULL;
	}
	if (pthread_rwlock_init(&eng->l1_rw, NULL) != 0) {
		pthread_mutex_destroy(&eng->mu);
		free(eng->l1);
		free(eng);
		return NULL;
	}
	pthread_mutex_init(&eng->pool_mu, NULL);
	pthread_cond_init(&eng->pool_work_cv, NULL);
	pthread_cond_init(&eng->pool_done_cv, NULL);
	pthread_mutex_init(&eng->sf_mu, NULL);
	pthread_cond_init(&eng->sf_cv, NULL);
	pthread_mutex_init(&eng->rl_mu, NULL);
	eng->parent = parent;
	eng->crosscheck = 1;
	return eng;
}

void holt_filter_engine_free(holt_filter_engine *eng) {
	if (!eng) return;
	// Shut down lazy persistent worker pool before destroying providers.
	pthread_mutex_lock(&eng->pool_mu);
	eng->pool_stop = 1;
	pthread_cond_broadcast(&eng->pool_work_cv);
	size_t nthreads = eng->pool_count;
	pthread_mutex_unlock(&eng->pool_mu);
	for (size_t i = 0; i < nthreads; i++) {
		pthread_join(eng->pool_threads[i], NULL);
	}
	pthread_mutex_destroy(&eng->rl_mu);
	pthread_cond_destroy(&eng->sf_cv);
	pthread_mutex_destroy(&eng->sf_mu);
	pthread_cond_destroy(&eng->pool_done_cv);
	pthread_cond_destroy(&eng->pool_work_cv);
	pthread_mutex_destroy(&eng->pool_mu);

	for (size_t i = 0; i < HOLT_FILTER_VENDOR_COUNT; i++) {
		if (eng->per_vendor[i].active && eng->per_vendor[i].ops.destroy) {
			eng->per_vendor[i].ops.destroy(eng->per_vendor[i].ud);
		}
	}
	if (eng->fallback.active && eng->fallback.ops.destroy) {
		eng->fallback.ops.destroy(eng->fallback.ud);
	}
	pthread_rwlock_destroy(&eng->l1_rw);
	pthread_mutex_destroy(&eng->mu);
	free(eng->l1);
	free(eng);
}

holt_filter_engine *holt_get_filter_engine(holt_ctx *h) {
	return h ? h->filters : NULL;
}

int holt_filter_register_provider(holt_filter_engine *eng, const char *vendor_slug,
                                  const holt_filter_provider_ops *ops, void *ud) {
	if (!eng || !ops || !ops->check) return -1;
	void (*old_destroy)(void *) = NULL;
	void *old_ud = NULL;

	pthread_mutex_lock(&eng->mu);
	if (!vendor_slug || !*vendor_slug || strcmp(vendor_slug, "*") == 0) {
		if (eng->fallback.active && eng->fallback.ops.destroy && eng->fallback.ud != ud) {
			old_destroy = eng->fallback.ops.destroy;
			old_ud = eng->fallback.ud;
		}
		eng->fallback.ops = *ops;
		eng->fallback.ud = ud;
		eng->fallback.active = 1;
	} else {
		const holt_filter_vendor_info *info = holt_filter_find_vendor(vendor_slug);
		if (!info) {
			pthread_mutex_unlock(&eng->mu);
			return -1;
		}
		provider_slot *slot = &eng->per_vendor[info->id];
		if (slot->active && slot->ops.destroy && slot->ud != ud) {
			old_destroy = slot->ops.destroy;
			old_ud = slot->ud;
		}
		slot->ops = *ops;
		slot->ud = ud;
		slot->active = 1;
	}
	pthread_mutex_unlock(&eng->mu);

	if (old_destroy) old_destroy(old_ud);
	holt_filter_l1_clear(eng);
	return 0;
}

int holt_filter_unregister_provider(holt_filter_engine *eng, const char *vendor_slug) {
	if (!eng) return -1;
	void (*old_destroy)(void *) = NULL;
	void *old_ud = NULL;
	int removed = 0;

	pthread_mutex_lock(&eng->mu);
	if (!vendor_slug || !*vendor_slug || strcmp(vendor_slug, "*") == 0) {
		if (eng->fallback.active) {
			old_destroy = eng->fallback.ops.destroy;
			old_ud = eng->fallback.ud;
			memset(&eng->fallback, 0, sizeof(eng->fallback));
			removed = 1;
		}
	} else {
		const holt_filter_vendor_info *info = holt_filter_find_vendor(vendor_slug);
		if (!info) {
			pthread_mutex_unlock(&eng->mu);
			return -1;
		}
		provider_slot *slot = &eng->per_vendor[info->id];
		if (slot->active) {
			old_destroy = slot->ops.destroy;
			old_ud = slot->ud;
			memset(slot, 0, sizeof(*slot));
			removed = 1;
		}
	}
	pthread_mutex_unlock(&eng->mu);

	if (old_destroy) old_destroy(old_ud);
	if (removed) holt_filter_l1_clear(eng);
	return 0;
}

void holt_filter_mark_live_probes(holt_filter_engine *eng, uint64_t cred_gen) {
	if (!eng) return;
	pthread_mutex_lock(&eng->mu);
	eng->live_probes_installed = 1;
	atomic_store(&eng->cred_gen, cred_gen);
	pthread_mutex_unlock(&eng->mu);
}

static void maybe_refresh_cred_probes(holt_filter_engine *eng) {
	if (!eng || !eng->live_probes_installed) return;
	uint64_t cur = holt_cred_generation();
	uint64_t prev = atomic_load(&eng->cred_gen);
	if (cur != prev) {
		if (atomic_compare_exchange_strong(&eng->cred_gen, &prev, cur)) {
			holt_filter_refresh_credentialed_probes(eng);
		}
	}
}

void holt_filter_set_parallel(holt_filter_engine *eng, int enabled) {
	if (!eng) return;
	pthread_mutex_lock(&eng->mu);
	eng->parallel = enabled ? 1 : 0;
	pthread_mutex_unlock(&eng->mu);
}

void holt_filter_set_crosscheck(holt_filter_engine *eng, int enabled) {
	if (!eng) return;
	pthread_mutex_lock(&eng->mu);
	eng->crosscheck = enabled ? 1 : 0;
	pthread_mutex_unlock(&eng->mu);
}

void holt_filter_set_ext_bridge(holt_filter_engine *eng, const holt_ext_bridge_ops *ops, void *ud) {
	if (!eng) return;
	pthread_mutex_lock(&eng->mu);
	if (ops) {
		eng->ext_ops = *ops;
		eng->ext_ud = ud;
		eng->has_ext = 1;
	} else {
		memset(&eng->ext_ops, 0, sizeof(eng->ext_ops));
		eng->ext_ud = NULL;
		eng->has_ext = 0;
	}
	pthread_mutex_unlock(&eng->mu);
	holt_filter_l1_clear(eng);
}

// ---- URL canonicalization & Redis L2 cache ----------------------------------------------------

int holt_filter_canonicalize_url(const char *input, char *url_out, size_t url_cap,
                                 char *host_out, size_t host_cap) {
	if (!input || !url_out || !host_out || url_cap == 0 || host_cap == 0) return -1;
	while (*input && isspace((unsigned char)*input)) input++;
	size_t len = strlen(input);
	while (len > 0 && isspace((unsigned char)input[len - 1])) len--;
	if (len == 0 || len >= 500) return -1;

	// Detect scheme strictly BEFORE any '/', '?', or '#' so query params like
	// "example.org/r?next=http://evil.com" never confuse the host extractor.
	size_t scheme_end = 0;
	int has_scheme = 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)input[i];
		if (c == '/' || c == '?' || c == '#') break;
		if (c == ':' && i + 2u < len && input[i + 1] == '/' && input[i + 2] == '/') {
			if (i == 0 || !isalpha((unsigned char)input[0])) return -1;
			has_scheme = 1;
			scheme_end = i;
			break;
		}
		if (i == 0 ? !isalpha(c) : !(isalnum(c) || c == '+' || c == '-' || c == '.')) {
			break;
		}
	}

	char tmp[512];
	if (has_scheme) {
		int is_http = (scheme_end == 4u && strncasecmp(input, "http", 4u) == 0);
		int is_https = (scheme_end == 5u && strncasecmp(input, "https", 5u) == 0);
		if (!is_http && !is_https) return -1;
		if (len + 1u > sizeof(tmp)) return -1;
		for (size_t i = 0; i < scheme_end; i++) {
			tmp[i] = (char)g_lower[(unsigned char)input[i]];
		}
		memcpy(tmp + scheme_end, input + scheme_end, len - scheme_end);
		tmp[len] = '\0';
	} else {
		if (len + 9u > sizeof(tmp)) return -1;
		memcpy(tmp, "https://", 8);
		memcpy(tmp + 8, input, len);
		tmp[8u + len] = '\0';
		scheme_end = 5u;
	}

	// Enforce http/https scheme, port range, control-char/userinfo rejection, and
	// private/loopback/link-local/metadata IP and hostname blocking via shared urlguard.
	if (!holt_fp_urlguard_check_url_scheme_impl(tmp, "https://", 8u) &&
	    !holt_fp_urlguard_check_url_scheme_impl(tmp, "http://", 7u)) {
		return -1;
	}

	char *hstart = tmp + scheme_end + 3u;
	char *hend = strpbrk(hstart, "/?#");
	size_t auth_len = hend ? (size_t)(hend - hstart) : strlen(hstart);
	if (memchr(hstart, '@', auth_len) != NULL) return -1;

	size_t hlen = 0;
	if (hstart[0] == '[') {
		char *rb = memchr(hstart, ']', auth_len);
		if (!rb) return -1;
		hlen = (size_t)(rb - hstart) + 1u;
		// After ']', only end-of-authority or ':port' is valid.
		if (hlen < auth_len && hstart[hlen] != ':') return -1;
	} else {
		char *colon = memchr(hstart, ':', auth_len);
		hlen = colon ? (size_t)(colon - hstart) : auth_len;
		while (hlen > 0 && hstart[hlen - 1] == '.') hlen--;
	}
	if (hlen == 0 || hlen >= host_cap) return -1;

	if (hstart[0] != '[') {
		if (hstart[0] == '.') return -1;
		char prev = 0;
		for (size_t i = 0; i < hlen; i++) {
			unsigned char c = (unsigned char)hstart[i];
			if (!(isalnum(c) || c == '-' || c == '.' || c == '_')) return -1;
			if (c == '.' && prev == '.') return -1;
			host_out[i] = (char)g_lower[c];
			prev = (char)c;
		}
	} else {
		for (size_t i = 0; i < hlen; i++) {
			unsigned char c = (unsigned char)hstart[i];
			if (!(isalnum(c) || c == '[' || c == ']' || c == ':' || c == '.')) return -1;
			host_out[i] = (char)g_lower[c];
		}
	}
	host_out[hlen] = '\0';

	size_t tlen = strlen(tmp);
	if (!hend) {
		if (tlen + 2u > url_cap) return -1;
		memcpy(url_out, tmp, tlen);
		url_out[tlen] = '/';
		url_out[tlen + 1u] = '\0';
	} else {
		if (tlen + 1u > url_cap) return -1;
		memcpy(url_out, tmp, tlen + 1u);
	}
	return 0;
}

static enum holt_filter_verdict parse_verdict_name(const char *vname) {
	if (strcmp(vname, "allow") == 0) return HOLT_VERDICT_ALLOW;
	if (strcmp(vname, "block") == 0) return HOLT_VERDICT_BLOCK;
	if (strcmp(vname, "warn") == 0) return HOLT_VERDICT_WARN;
	if (strcmp(vname, "error") == 0) return HOLT_VERDICT_ERROR;
	return HOLT_VERDICT_UNKNOWN;
}

static int cache_read(holt_ctx *h, const char *slug, const char *host, holt_filter_result *out) {
	if (!h || !h->app || !h->app->redis || !h->app->redis->ops || !h->app->redis->ops->get) {
		return 0;
	}
	char key[384];
	snprintf(key, sizeof(key), "holt:fcheck:v1:%s:%s", slug, host);
	char *val = NULL;
	size_t vlen = 0;
	int rc = h->app->redis->ops->get(h->app->redis->impl, key, &val, &vlen);
	if (rc != 1 || !val) {
		free(val);
		return 0;
	}
	char vname[32] = {0};
	int got_v = holt_json_get_string(val, "verdict", vname, sizeof(vname));
	(void)holt_json_get_string(val, "category", out->category, sizeof(out->category));
	free(val);
	if (got_v != 0) return 0;

	out->verdict = parse_verdict_name(vname);
	out->from_cache = 1;
	memcpy(out->source, "cache", 6);
	return 1;
}

static void cache_write(holt_ctx *h, const char *slug, const char *host,
                        const holt_filter_result *res) {
	if (!h || !h->app || !h->app->redis || !h->app->redis->ops || !h->app->redis->ops->set) return;
	if (res->verdict == HOLT_VERDICT_WARN || res->verdict == HOLT_VERDICT_ERROR) return; // Do not cache transient vendor errors
	char key[384];
	snprintf(key, sizeof(key), "holt:fcheck:v1:%s:%s", slug, host);
	char cat_esc[260];
	holt_json_escape(res->category, cat_esc, sizeof(cat_esc));
	char json[384];
	int n = snprintf(json, sizeof(json), "{\"verdict\":\"%s\",\"category\":\"%s\"}",
	                 holt_filter_verdict_name(res->verdict), cat_esc);
	if (n > 0 && (size_t)n < sizeof(json)) {
		(void)h->app->redis->ops->set(h->app->redis->impl, key, json, (size_t)n,
		                              HOLT_FILTER_CACHE_TTL_MS);
	}
}

// Batched L2 Redis read/write for multi-vendor "all" checks: collapses per-vendor GET + SET roundtrips
// into 1 GET + 1 SET on key "holt:fcheck:v1:all:<host>".
// Wire format: one line per cached non-WARN vendor: "<slug>\t<verdict_id>\t<category>\n".
static size_t cache_read_all_bundle(holt_ctx *h, const char *host,
                                    const holt_filter_vendor_info *const *infos,
                                    const size_t *l1_miss, size_t nl1_miss,
                                    holt_filter_result *results,
                                    size_t *l2_hit, size_t *nl2_hit,
                                    size_t *probe_pos, size_t *nprobe) {
	*nl2_hit = 0;
	*nprobe = 0;
	if (!h || !h->app || !h->app->redis || !h->app->redis->ops || !h->app->redis->ops->get) {
		for (size_t k = 0; k < nl1_miss; k++) probe_pos[(*nprobe)++] = l1_miss[k];
		return 0;
	}
	char key[384];
	snprintf(key, sizeof(key), "holt:fcheck:v1:all:%s", host);
	char *val = NULL;
	size_t vlen = 0;
	int rc = h->app->redis->ops->get(h->app->redis->impl, key, &val, &vlen);
	if (rc != 1 || !val || vlen == 0) {
		free(val);
		for (size_t k = 0; k < nl1_miss; k++) probe_pos[(*nprobe)++] = l1_miss[k];
		return 0;
	}

	int hit_mask[HOLT_FILTER_VENDOR_COUNT];
	memset(hit_mask, 0, sizeof(hit_mask));
	const char *p = val;
	const char *end = val + vlen;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		const char *lend = nl ? nl : end;
		const char *t1 = memchr(p, '\t', (size_t)(lend - p));
		if (t1) {
			const char *t2 = memchr(t1 + 1, '\t', (size_t)(lend - (t1 + 1)));
			if (t2) {
				size_t slen = (size_t)(t1 - p);
				char slug_buf[32];
				if (slen > 0 && slen < sizeof(slug_buf)) {
					memcpy(slug_buf, p, slen);
					slug_buf[slen] = '\0';
					const holt_filter_vendor_info *info = holt_filter_find_vendor(slug_buf);
					if (info && info->id < HOLT_FILTER_VENDOR_COUNT &&
					    t2 == t1 + 2 && t1[1] >= '0' && t1[1] <= '4') {
						enum holt_filter_verdict v = (enum holt_filter_verdict)(t1[1] - '0');
						if (v != HOLT_VERDICT_WARN && v != HOLT_VERDICT_ERROR) {
							size_t clen = (size_t)(lend - (t2 + 1));
							for (size_t k = 0; k < nl1_miss; k++) {
								size_t pos = l1_miss[k];
								if (infos[pos]->id == info->id) {
									holt_filter_result *r = &results[pos];
									r->verdict = v;
									fast_copy_str(r->category, sizeof(r->category), t2 + 1, clen);
									r->from_cache = 1;
									memcpy(r->source, "cache", 6);
									hit_mask[pos] = 1;
									l2_hit[(*nl2_hit)++] = pos;
									break;
								}
							}
						}
					}
				}
			}
		}
		p = nl ? (nl + 1) : end;
	}
	free(val);

	for (size_t k = 0; k < nl1_miss; k++) {
		size_t pos = l1_miss[k];
		if (!hit_mask[pos]) probe_pos[(*nprobe)++] = pos;
	}
	return *nl2_hit;
}

static void cache_write_all_bundle(holt_ctx *h, const char *host,
                                   const holt_filter_result *results, size_t ntarget,
                                   const int *should_cache) {
	if (!h || !h->app || !h->app->redis || !h->app->redis->ops || !h->app->redis->ops->set) return;
	char buf[16384];
	size_t off = 0;
	size_t written = 0;
	for (size_t i = 0; i < ntarget; i++) {
		if (!should_cache[i]) continue;
		const holt_filter_result *r = &results[i];
		if (r->verdict == HOLT_VERDICT_WARN || r->verdict == HOLT_VERDICT_ERROR) continue;
		size_t slen = strlen(r->slug);
		size_t clen = strnlen(r->category, sizeof(r->category) - 1u);
		if (off + slen + 4u + clen > sizeof(buf)) break;
		memcpy(buf + off, r->slug, slen);
		off += slen;
		buf[off++] = '\t';
		buf[off++] = (char)('0' + (int)r->verdict);
		buf[off++] = '\t';
		if (clen > 0) {
			for (size_t c = 0; c < clen; c++) {
				char ch = r->category[c];
				buf[off++] = (ch == '\n' || ch == '\r' || ch == '\t') ? ' ' : ch;
			}
		}
		buf[off++] = '\n';
		written++;
	}
	if (written == 0) return;
	char key[384];
	snprintf(key, sizeof(key), "holt:fcheck:v1:all:%s", host);
	(void)h->app->redis->ops->set(h->app->redis->impl, key, buf, off, HOLT_FILTER_CACHE_TTL_MS);
}

// ---- Classification ---------------------------------------------------------------------------

static int is_uncategorized_label(const char *cat) {
	if (!cat || !cat[0]) return 1;
	return ci_eq(cat, "Uncategorized") || ci_eq(cat, "Unrated") || ci_eq(cat, "Not Rated");
}

void holt_filter_classify_report(holt_filter_report *report) {
	if (!report) return;
	static const kw_entry HARD_KW[] = {
		{ "gambl", 5 }, { "proxy", 5 }, { "anonymiz", 8 }, { "vpn", 3 },
		{ "malicious", 9 }, { "phishing", 8 }, { "malware", 7 },
		{ "adult", 5 }, { "porn", 4 }, { "nudity", 6 }
	};
	static const kw_entry BLOCK_KW[] = {
		{ "proxy", 5 }, { "anonymiz", 8 }, { "vpn", 3 }, { "malicious", 9 },
		{ "phishing", 8 }, { "malware", 7 }, { "gambl", 5 }, { "adult", 5 },
		{ "porn", 4 }, { "nudity", 6 }, { "gaming", 6 }, { "weapon", 6 },
		{ "hacking", 7 }, { "violence", 8 }, { "suspicious", 10 }, { "spam", 4 }
	};
	static const kw_entry NEWREG_KW[] = {
		{ "newly observed", 14 }, { "newly registered", 16 },
		{ "new domain", 10 }, { "newly-", 6 }
	};
	static const kw_entry PARKED_KW[] = { { "park", 4 } };

	int hard_hit = 0;
	int substantive_blocks = 0;
	int kw_risk_hits = 0;
	int newreg_hit = 0;
	int parked_hits = 0;
	int risk_parked = 0;

	report->blocked_count = 0;
	size_t evaluated_count = 0;
	report->total_count = report->result_count;
	report->role_score = 0;
	report->max_role_score = 0;

	for (size_t i = 0; i < report->result_count; i++) {
		const holt_filter_result *r = &report->results[i];
		if ((unsigned)r->vendor >= HOLT_FILTER_VENDOR_COUNT) continue;
		if (r->verdict == HOLT_VERDICT_ERROR) continue;
		const holt_filter_vendor_info *info = &g_vendors[r->vendor];
		int is_unconfigured = (r->verdict == HOLT_VERDICT_UNKNOWN &&
		                       strcmp(r->category, "Unconfigured") == 0);
		if (!is_unconfigured) evaluated_count++;
		/* UNKNOWN verdicts (including Unconfigured) must not inflate max_role_score or
		 * count against the fleet score when a vendor returns UNKNOWN for most of the web. */
		if (info->role_weight > 0 && r->verdict != HOLT_VERDICT_UNKNOWN) {
			report->max_role_score += info->role_weight;
			if (r->verdict == HOLT_VERDICT_ALLOW) {
				report->role_score += info->role_weight;
			}
		}
		if (r->verdict == HOLT_VERDICT_BLOCK) {
			report->blocked_count++;
		}

		// Once classification is already BLOCKED, skip remaining expensive keyword scans.
		if (hard_hit || report->blocked_count >= 2) continue;

		int is_hard_vendor = (r->vendor == HOLT_FV_FORTIGUARD || r->vendor == HOLT_FV_PALO ||
		                      r->vendor == HOLT_FV_CISCO || r->vendor == HOLT_FV_SECURLY ||
		                      r->vendor == HOLT_FV_SOPHOS || r->vendor == HOLT_FV_DNSFILTER ||
		                      r->vendor == HOLT_FV_LIGHTSPEED || r->vendor == HOLT_FV_GOGUARDIAN ||
		                      r->vendor == HOLT_FV_IBOSS);
		int is_risk_vendor = (r->vendor == HOLT_FV_FORTIGUARD || r->vendor == HOLT_FV_PALO ||
		                      r->vendor == HOLT_FV_CISCO || r->vendor == HOLT_FV_SECURLY ||
		                      r->vendor == HOLT_FV_SOPHOS || r->vendor == HOLT_FV_DNSFILTER);

		size_t clen = strnlen(r->category, sizeof(r->category) - 1u);
		int is_hard_kw = (clen > 0) &&
		                 contains_any_kw(r->category, clen, HARD_KW, sizeof(HARD_KW) / sizeof(HARD_KW[0]));
		int is_block_kw = (clen > 0) &&
		                  contains_any_kw(r->category, clen, BLOCK_KW, sizeof(BLOCK_KW) / sizeof(BLOCK_KW[0]));
		int is_newreg_kw = (clen > 0) &&
		                   contains_any_kw(r->category, clen, NEWREG_KW, sizeof(NEWREG_KW) / sizeof(NEWREG_KW[0]));
		int is_parked_kw = (clen > 0) &&
		                   contains_any_kw(r->category, clen, PARKED_KW, 1u);

		if (is_newreg_kw) newreg_hit = 1;
		if (is_parked_kw) {
			parked_hits++;
			if (is_risk_vendor) risk_parked++;
		}

		if (r->verdict == HOLT_VERDICT_BLOCK) {
			if (is_hard_kw) {
				hard_hit = 1;
			} else if (!is_newreg_kw && !is_uncategorized_label(r->category)) {
				/* A block with no category text is a resolver that said "blocked"
				 * without saying why. It does not count as a substantive block
				 * on its own, because a single vendor saying blocked with no
				 * reason should not by itself make the fleet say blocked. Two
				 * such blocks still make the report blocked, on blocked_count. */
				substantive_blocks++;
				if (is_hard_vendor) hard_hit = 1;
			}
		} else {
			if (is_hard_vendor && is_hard_kw) {
				hard_hit = 1;
			} else if (is_block_kw) {
				kw_risk_hits++;
			}
		}
	}
	if (report->result_count > 1) {
		report->total_count = evaluated_count;
	} else {
		report->total_count = (report->result_count == 1 &&
		                       report->results[0].verdict == HOLT_VERDICT_ERROR)
		                          ? 0
		                          : report->result_count;
	}

	if (hard_hit || report->blocked_count >= 2) {
		report->classification = HOLT_FCLASS_BLOCKED;
	} else if (substantive_blocks >= 1) {
		report->classification = HOLT_FCLASS_YELLOW;
	} else if (newreg_hit) {
		report->classification = HOLT_FCLASS_AVOID_NEWREG;
	} else if (report->blocked_count >= 1 && evaluated_count <= 1) {
		report->classification = HOLT_FCLASS_YELLOW;
	} else if (kw_risk_hits >= 1) {
		report->classification = HOLT_FCLASS_YELLOW;
	} else if (risk_parked >= 1 && parked_hits >= 2) {
		report->classification = HOLT_FCLASS_YELLOW;
	} else {
		report->classification = HOLT_FCLASS_GREEN;
	}
}

// ---- Vendor evaluation & bounded parallel fan-out ---------------------------------------------

typedef struct engine_snapshot {
	holt_filter_engine *eng;
	holt_ctx *parent;
	provider_slot per_vendor[HOLT_FILTER_VENDOR_COUNT];
	provider_slot fallback;
	holt_ext_bridge_ops ext_ops;
	void *ext_ud;
	int has_ext;
	int parallel;
	int crosscheck;
	int live_probes_installed;
	_Atomic uint64_t cred_gen;
} engine_snapshot;

static _Thread_local int g_in_crosscheck = 0;

static int is_generic_cat(const char *cat) {
	return !cat || !cat[0] ||
	       strcmp(cat, "Allowed") == 0 ||
	       strcmp(cat, "Unknown") == 0 ||
	       strcmp(cat, "Uncategorized") == 0;
}

static void apply_crosscheck_result(const holt_fp_crosscheck_result *xc, holt_filter_result *out) {
	const char *psrc = xc->primary.source[0] ? xc->primary.source : xc->vendor_slug;
	const char *ssrc = xc->second.source[0] ? xc->second.source : xc->second_slug;
	const char *pcat = xc->primary.category[0] ? xc->primary.category : "Unknown";
	const char *cat_out = pcat;
	const char *tag = "ERROR";

	snprintf(out->source, sizeof(out->source), "%s", psrc);
	if (xc->primary.tenant[0]) {
		snprintf(out->tenant, sizeof(out->tenant), "%s", xc->primary.tenant);
	}

	if (xc->agreement == HOLT_CROSSCHECK_AGREE) {
		out->verdict = xc->primary.verdict;
		tag = "AGREE";
	} else if (xc->agreement == HOLT_CROSSCHECK_DISAGREE) {
		tag = "DISAGREE";
		if (xc->primary_rc != 0 || xc->second_rc != 0 ||
		    xc->primary.verdict == HOLT_VERDICT_ERROR ||
		    xc->second.verdict == HOLT_VERDICT_ERROR) {
			/* A failed cross-check must never become ALLOW. */
			out->verdict = HOLT_VERDICT_ERROR;
		} else {
			/* A cross-tenant policy disagreement (e.g. one district allows, another
			 * blocks) is not proof of a hard block. Surface WARN while preserving
			 * a specific category over a generic "Allowed"/"Unknown" label. */
			out->verdict = HOLT_VERDICT_WARN;
			if (is_generic_cat(pcat) &&
			    !is_generic_cat(xc->second.category) &&
			    strncmp(xc->second.category, "Probe error:", 12) != 0) {
				cat_out = xc->second.category;
			}
		}
	} else {
		/* HOLT_CROSSCHECK_ERROR: both failed; never become ALLOW. */
		out->verdict = HOLT_VERDICT_ERROR;
		tag = "ERROR";
	}

	char suffix[96];
	int sn = snprintf(suffix, sizeof(suffix), " [%s: %s vs %s]", tag, psrc, ssrc);
	size_t slen = (sn > 0 && (size_t)sn < sizeof(suffix)) ? (size_t)sn : strlen(suffix);
	size_t max_cat = (sizeof(out->category) - 1u > slen) ? (sizeof(out->category) - 1u - slen) : 0u;
	if (out->verdict == HOLT_VERDICT_ERROR && strncmp(cat_out, "Probe error:", 12) != 0) {
		static const char pfx[] = "Probe error: ";
		size_t pfx_len = sizeof(pfx) - 1u;
		size_t rem = max_cat > pfx_len ? max_cat - pfx_len : 0u;
		snprintf(out->category, sizeof(out->category), "%s%.*s%s", pfx, (int)rem, cat_out, suffix);
	} else {
		snprintf(out->category, sizeof(out->category), "%.*s%s", (int)max_cat, cat_out, suffix);
	}
}

static int eval_one_vendor(const engine_snapshot *snap, const holt_filter_vendor_info *info,
                           const char *canonical_url, const char *host,
                           holt_filter_result *out) {
	uint64_t t0 = holt_now_ms(snap->parent);
	const provider_slot *slot = &snap->per_vendor[info->id];
	const provider_slot *fb = &snap->fallback;
	int resolved = 0;

	if (slot->active && slot->ops.check) {
		const holt_fp_secondtenant_entry *st =
		    (snap->crosscheck && !g_in_crosscheck && snap->eng)
		        ? holt_fp_secondtenant_find_for_primary(info->slug)
		        : NULL;
		if (st) {
			holt_fp_crosscheck_result xc;
			g_in_crosscheck = 1;
			int xrc = holt_fp_secondtenant_crosscheck(snap->eng, info->slug, st->slug,
			                                          canonical_url, host, &xc);
			g_in_crosscheck = 0;
			if (xrc == 0) {
				apply_crosscheck_result(&xc, out);
			} else {
				out->verdict = HOLT_VERDICT_ERROR;
				snprintf(out->category, sizeof(out->category),
				         "Probe error: crosscheck failed [ERROR: %s vs %s]",
				         slot->ops.name ? slot->ops.name : info->slug,
				         st->ops.name ? st->ops.name : st->slug);
				snprintf(out->source, sizeof(out->source), "%s",
				         slot->ops.name ? slot->ops.name : "provider");
			}
			resolved = 1;
		} else if (slot->ops.check(slot->ud, info, canonical_url, host, out) == 0) {
			if (!out->source[0]) {
				snprintf(out->source, sizeof(out->source), "%s",
				         slot->ops.name ? slot->ops.name : "provider");
			}
			resolved = 1;
		} else {
			out->verdict = HOLT_VERDICT_ERROR;
			if (strncmp(out->category, "Probe error:", 12) != 0) {
				snprintf(out->category, sizeof(out->category), "Probe error: upstream failure");
			}
			snprintf(out->source, sizeof(out->source), "%s",
			         slot->ops.name ? slot->ops.name : "provider");
			resolved = 1;
		}
	}

	/* Secondary / local-list precedence:
	 *   - Primary BLOCK or explicit ERROR is never overridden by the secondary.
	 *   - Primary ALLOW is checked against the secondary: a local blocklist HIT (BLOCK)
	 *     overrides primary ALLOW with out->source set to the secondary slug, while a
	 *     local miss (ALLOW/UNKNOWN) preserves the primary ALLOW and primary source.
	 *   - Primary UNKNOWN or unconfigured falls back to the secondary for BLOCK/ALLOW/WARN
	 *     with out->source set to the secondary slug.
	 */
	if ((!resolved || out->verdict == HOLT_VERDICT_UNKNOWN || out->verdict == HOLT_VERDICT_ALLOW) &&
	    !g_in_crosscheck && snap->eng) {
		const int primary_was_allow = (resolved && out->verdict == HOLT_VERDICT_ALLOW);
		const char *sec_slug = NULL;
		const holt_filter_provider_ops *sec_ops = NULL;
		void *sec_ud = NULL;
		const holt_fp_secondtenant_entry *st = holt_fp_secondtenant_find_for_primary(info->slug);
		if (st && st->ops.check) {
			sec_slug = st->slug;
			sec_ops = &st->ops;
			sec_ud = NULL;
		} else {
			const holt_fp_crosscheck_pair *pair = holt_fp_secondtenant_pair_find(info->slug);
			if (pair && pair->secondary_slug && pair->secondary_slug[0]) {
				for (size_t si = 0; si < HOLT_FILTER_VENDOR_COUNT; si++) {
					if (strcmp(g_vendors[si].slug, pair->secondary_slug) == 0) {
						if (snap->per_vendor[si].active && snap->per_vendor[si].ops.check) {
							sec_slug = pair->secondary_slug;
							sec_ops = &snap->per_vendor[si].ops;
							sec_ud = snap->per_vendor[si].ud;
						}
						break;
					}
				}
			}
		}
		if (sec_slug && sec_ops && sec_ops->check) {
			holt_filter_result sec_out = *out;
			sec_out.verdict = HOLT_VERDICT_UNKNOWN;
			sec_out.category[0] = '\0';
			sec_out.source[0] = '\0';
			g_in_crosscheck = 1;
			int src = sec_ops->check(sec_ud, info, canonical_url, host, &sec_out);
			g_in_crosscheck = 0;
			if (src == 0) {
				if (primary_was_allow) {
					if (sec_out.verdict == HOLT_VERDICT_BLOCK) {
						*out = sec_out;
						snprintf(out->source, sizeof(out->source), "%s", sec_slug);
						resolved = 1;
					}
				} else if (sec_out.verdict == HOLT_VERDICT_BLOCK ||
				           sec_out.verdict == HOLT_VERDICT_ALLOW ||
				           sec_out.verdict == HOLT_VERDICT_WARN) {
					*out = sec_out;
					snprintf(out->source, sizeof(out->source), "%s", sec_slug);
					resolved = 1;
				}
			}
		}
	}

	/* An installed extension is the vendor's own rule set, so it knows the tenant policy a
	 * generic probe cannot see. A probe that answers ALLOW must not short-circuit it, or a
	 * vendor whose probe is weaker than its bundle reports every host as clean. A probe that
	 * answers BLOCK still wins, because that is direct evidence. */
	/* InterCLASS's bundled DNR rule 1 is a fail-closed catch-all redirect stub (urlFilter:"*"),
	 * while filter_probe_interclass.c already queries the live url_check/v3 API. */
	if (resolved && out->verdict == HOLT_VERDICT_ALLOW &&
	    strcmp(info->slug, "interclass") != 0 &&
	    snap->has_ext && snap->ext_ops.match_vendor) {
		holt_ext_verdict ev;
		memset(&ev, 0, sizeof(ev));
		int mrc = snap->ext_ops.match_vendor(snap->ext_ud, info->slug, canonical_url, &ev);
		if (mrc == 1 && ev.blocked) {
			out->verdict = HOLT_VERDICT_BLOCK;
			snprintf(out->category, sizeof(out->category), "%s",
			         ev.detail[0] ? ev.detail : "Blocked by extension rule");
			snprintf(out->source, sizeof(out->source), "ext-runtime");
		}
	}

	if (!resolved && snap->has_ext && snap->ext_ops.match_vendor) {
		holt_ext_verdict ev;
		memset(&ev, 0, sizeof(ev));
		int mrc = snap->ext_ops.match_vendor(snap->ext_ud, info->slug, canonical_url, &ev);
		if (mrc == 1) {
			out->verdict = ev.blocked ? HOLT_VERDICT_BLOCK
			                          : (ev.allowed ? HOLT_VERDICT_ALLOW : HOLT_VERDICT_UNKNOWN);
			snprintf(out->category, sizeof(out->category), "%s",
			         ev.detail[0] ? ev.detail
			                      : (ev.blocked ? "Blocked by extension rule"
			                                    : "Allowed by extension rule"));
			snprintf(out->source, sizeof(out->source), "ext-runtime");
			resolved = 1;
		}
	}
	if (!resolved && fb->active && fb->ops.check) {
		if (fb->ops.check(fb->ud, info, canonical_url, host, out) == 0) {
			if (!out->source[0]) {
				snprintf(out->source, sizeof(out->source), "%s",
				         fb->ops.name ? fb->ops.name : "provider");
			}
			resolved = 1;
		} else {
			out->verdict = HOLT_VERDICT_ERROR;
			if (strncmp(out->category, "Probe error:", 12) != 0) {
				snprintf(out->category, sizeof(out->category), "Probe error: upstream failure");
			}
			snprintf(out->source, sizeof(out->source), "%s",
			         fb->ops.name ? fb->ops.name : "provider");
			resolved = 1;
		}
	}
	if (!resolved) {
		out->verdict = HOLT_VERDICT_UNKNOWN;
		snprintf(out->category, sizeof(out->category), "Unconfigured");
		snprintf(out->source, sizeof(out->source), "unconfigured");
	}

	out->vendor = info->id;
	snprintf(out->slug, sizeof(out->slug), "%s", info->slug);
	snprintf(out->display_name, sizeof(out->display_name), "%s", info->display_name);
	out->elapsed_ms = (uint32_t)(holt_now_ms(snap->parent) - t0);
	return resolved;
}

typedef struct parallel_batch {
	struct parallel_batch *next;
	const engine_snapshot *snap;
	const holt_filter_vendor_info *const *infos;
	const size_t *probe_pos;
	size_t nprobe;
	const char *canonical_url;
	const char *host;
	holt_filter_report *report;
	int *resolved;
	uint64_t start_ms;
	_Atomic size_t next_idx;
	_Atomic size_t finished;
	size_t active_refs;
} parallel_batch;

static int is_low_priority_vendor(enum holt_filter_vendor vid) {
	return vid == HOLT_FV_SCAMADVISER;
}

static void execute_batch_items(parallel_batch *b) {
	for (;;) {
		size_t k = atomic_fetch_add_explicit(&b->next_idx, 1u, memory_order_relaxed);
		if (k >= b->nprobe) break;
		size_t pos = b->probe_pos[k];
		const holt_filter_vendor_info *info = b->infos[pos];
		const provider_slot *ps = &b->snap->per_vendor[info->id];
		if (is_low_priority_vendor(info->id) && b->start_ms > 0) {
			uint64_t elapsed = holt_now_ms(b->snap->parent) - b->start_ms;
			if (elapsed >= HOLT_FILTER_LOW_PRIO_BUDGET_MS) {
				holt_filter_result *res = &b->report->results[pos];
				res->verdict = HOLT_VERDICT_ERROR;
				snprintf(res->source, sizeof(res->source), "%s",
				         (ps->active && ps->ops.name) ? ps->ops.name : info->slug);
				snprintf(res->category, sizeof(res->category),
				         "Probe error: deferred (low priority budget)");
				b->resolved[pos] = 0;
				atomic_fetch_add_explicit(&b->finished, 1u, memory_order_release);
				continue;
			}
		}
		b->resolved[pos] = eval_one_vendor(b->snap, info, b->canonical_url, b->host,
		                                   &b->report->results[pos]);
		atomic_fetch_add_explicit(&b->finished, 1u, memory_order_release);
	}
}

static void *pool_worker_main(void *arg) {
	holt_filter_engine *eng = (holt_filter_engine *)arg;
	for (;;) {
		pthread_mutex_lock(&eng->pool_mu);
		while (!eng->pool_stop && !eng->pool_head) {
			pthread_cond_wait(&eng->pool_work_cv, &eng->pool_mu);
		}
		if (eng->pool_stop && !eng->pool_head) {
			pthread_mutex_unlock(&eng->pool_mu);
			return NULL;
		}
		parallel_batch *b = eng->pool_head;
		// Grab a ref so caller won't pop stack frame while we work on b.
		b->active_refs++;
		pthread_mutex_unlock(&eng->pool_mu);

		execute_batch_items(b);

		pthread_mutex_lock(&eng->pool_mu);
		// Remove batch from list once all indices have been claimed.
		if (atomic_load_explicit(&b->next_idx, memory_order_relaxed) >= b->nprobe) {
			parallel_batch **pp = &eng->pool_head;
			while (*pp) {
				if (*pp == b) {
					*pp = b->next;
					break;
				}
				pp = &(*pp)->next;
			}
		}
		b->active_refs--;
		if (b->active_refs == 0 &&
		    atomic_load_explicit(&b->finished, memory_order_acquire) >= b->nprobe) {
			pthread_cond_broadcast(&eng->pool_done_cv);
		}
		pthread_mutex_unlock(&eng->pool_mu);
	}
}

static void ensure_worker_pool(holt_filter_engine *eng) {
	pthread_mutex_lock(&eng->pool_mu);
	if (!eng->pool_started && !eng->pool_stop) {
		eng->pool_started = 1;
		size_t want = HOLT_FILTER_MAX_WORKERS - 1u;
		for (size_t i = 0; i < want; i++) {
			if (pthread_create(&eng->pool_threads[eng->pool_count], NULL,
			                   pool_worker_main, eng) == 0) {
				eng->pool_count++;
			}
		}
	}
	pthread_mutex_unlock(&eng->pool_mu);
}

static void dispatch_parallel_batch(holt_filter_engine *eng, parallel_batch *batch) {
	ensure_worker_pool(eng);

	pthread_mutex_lock(&eng->pool_mu);
	batch->next = eng->pool_head;
	batch->active_refs = 0;
	eng->pool_head = batch;
	pthread_cond_broadcast(&eng->pool_work_cv);
	pthread_mutex_unlock(&eng->pool_mu);

	// Calling thread participates directly as worker 0.
	execute_batch_items(batch);

	pthread_mutex_lock(&eng->pool_mu);
	// Ensure batch is unlinked from queue before waiting for active workers.
	parallel_batch **pp = &eng->pool_head;
	while (*pp) {
		if (*pp == batch) {
			*pp = batch->next;
			break;
		}
		pp = &(*pp)->next;
	}
	while (batch->active_refs > 0 ||
	       atomic_load_explicit(&batch->finished, memory_order_acquire) < batch->nprobe) {
		pthread_cond_wait(&eng->pool_done_cv, &eng->pool_mu);
	}
	pthread_mutex_unlock(&eng->pool_mu);
}

static inline void init_result_header(holt_filter_result *res, const holt_filter_vendor_info *info) {
	res->vendor = info->id;
	fast_copy_str(res->slug, sizeof(res->slug), info->slug,
	              strnlen(info->slug, sizeof(res->slug) - 1u));
	fast_copy_str(res->display_name, sizeof(res->display_name), info->display_name,
	              strnlen(info->display_name, sizeof(res->display_name) - 1u));
	res->verdict = HOLT_VERDICT_UNKNOWN;
	res->category[0] = '\0';
	res->elapsed_ms = 0;
	res->from_cache = 0;
	res->source[0] = '\0';
	res->tenant[0] = '\0';
}

static uint64_t sf_hash_key(int vendor_scope, const char *host, size_t host_len) {
	uint64_t h = 14695981039346656037ULL;
	h ^= (uint64_t)(unsigned int)(vendor_scope + 1);
	h *= 1099511628211ULL;
	for (size_t i = 0; i < host_len; i++) {
		h ^= (uint64_t)(unsigned char)host[i];
		h *= 1099511628211ULL;
	}
	return h;
}

int holt_filter_check(holt_filter_engine *eng, const holt_filter_req *req,
                      holt_filter_report *out) {
	if (!eng || !req || !req->url || !out) return -1;
	maybe_refresh_cred_probes(eng);
	if (holt_filter_canonicalize_url(req->url, out->canonical_url, sizeof(out->canonical_url),
	                                 out->host, sizeof(out->host)) != 0) {
		return -1;
	}
	size_t in_len = strnlen(req->url, sizeof(out->input_url) - 1u);
	fast_copy_str(out->input_url, sizeof(out->input_url), req->url, in_len);
	size_t host_len = strlen(out->host);
	out->cached = 0;
	out->showms = req->showms;
	out->expanded = req->expanded;
	out->hidden = req->hidden;
	out->blocked_count = 0;
	out->total_count = 0;
	out->role_score = 0;
	out->max_role_score = 0;
	out->classification = HOLT_FCLASS_GREEN;

	const holt_filter_vendor_info *infos[HOLT_FILTER_VENDOR_COUNT];
	size_t ntarget = 0;
	int vendor_scope = -1;
	const char *vslug = (req->vendor_slug && *req->vendor_slug) ? req->vendor_slug : "all";
	if (ci_eq(vslug, "all")) {
		for (size_t i = 0; i < HOLT_FILTER_VENDOR_COUNT; i++) {
			if (!g_vendors[i].default_enabled) continue;
			infos[ntarget++] = &g_vendors[i];
		}
		vendor_scope = -1;
		fast_copy_str(out->scope_slug, sizeof(out->scope_slug), "all", 3u);
	} else if (ci_eq(vslug, "extensions")) {
		for (size_t i = 0; i < HOLT_FILTER_VENDOR_COUNT; i++) {
			if (!g_vendors[i].default_enabled || vendor_is_dns(g_vendors[i].id)) continue;
			infos[ntarget++] = &g_vendors[i];
		}
		vendor_scope = -2;
		fast_copy_str(out->scope_slug, sizeof(out->scope_slug), "extensions", 10u);
	} else if (ci_eq(vslug, "dns")) {
		for (size_t i = 0; i < HOLT_FILTER_VENDOR_COUNT; i++) {
			if (!g_vendors[i].default_enabled || !vendor_is_dns(g_vendors[i].id)) continue;
			infos[ntarget++] = &g_vendors[i];
		}
		vendor_scope = -3;
		fast_copy_str(out->scope_slug, sizeof(out->scope_slug), "dns", 3u);
	} else {
		const holt_filter_vendor_info *info = holt_filter_find_vendor(vslug);
		if (!info) return -1;
		infos[0] = info;
		ntarget = 1;
		vendor_scope = (int)info->id;
		fast_copy_str(out->scope_slug, sizeof(out->scope_slug), info->slug,
		              strnlen(info->slug, sizeof(out->scope_slug) - 1u));
	}
	out->result_count = ntarget;

	uint64_t hashes[HOLT_FILTER_VENDOR_COUNT];
	size_t l1_miss[HOLT_FILTER_VENDOR_COUNT];
	size_t nl1_miss = 0;
	size_t probe_pos[HOLT_FILTER_VENDOR_COUNT];
	size_t nprobe = 0;
	uint64_t now_ms = holt_now_ms(eng->parent);

	if (!req->nocache) {
		pthread_rwlock_rdlock(&eng->l1_rw);
		for (size_t i = 0; i < ntarget; i++) {
			init_result_header(&out->results[i], infos[i]);
			hashes[i] = l1_hash_key(infos[i]->id, out->host);
			if (!l1_read_locked(eng, infos[i]->id, out->host, host_len, hashes[i], now_ms,
			                    &out->results[i])) {
				l1_miss[nl1_miss++] = i;
			}
		}
		pthread_rwlock_unlock(&eng->l1_rw);

		if (nl1_miss == 0) {
			out->cached = 1;
			holt_filter_classify_report(out);
			return 0;
		}
	} else {
		for (size_t i = 0; i < ntarget; i++) {
			init_result_header(&out->results[i], infos[i]);
			hashes[i] = 0;
			probe_pos[nprobe++] = i;
		}
	}

	// Single-flight coalescing for concurrent uncached lookups (!nocache).
	sf_slot *sf = NULL;
	if (!req->nocache) {
		size_t sidx = (size_t)(sf_hash_key(vendor_scope, out->host, host_len) & (HOLT_FILTER_SF_SLOTS - 1u));
		pthread_mutex_lock(&eng->sf_mu);
		sf_slot *cand = &eng->sf_slots[sidx];
		if (cand->active && cand->in_flight && cand->vendor_scope == vendor_scope &&
		    strcmp(cand->host, out->host) == 0) {
			// Follower: register as waiter BEFORE sleeping so leader cannot free/clear leader_rep early.
			cand->readers++;
			while (cand->in_flight) {
				pthread_cond_wait(&eng->sf_cv, &eng->sf_mu);
			}
			const holt_filter_report *src = cand->leader_rep;
			int lrc = cand->leader_rc;
			pthread_mutex_unlock(&eng->sf_mu);

			if (src) {
				int saved_showms = out->showms;
				int saved_expanded = out->expanded;
				int saved_hidden = out->hidden;
				*out = *src;
				out->showms = saved_showms;
				out->expanded = saved_expanded;
				out->hidden = saved_hidden;
			}

			pthread_mutex_lock(&eng->sf_mu);
			cand->readers--;
			if (cand->readers == 0) pthread_cond_broadcast(&eng->sf_cv);
			pthread_mutex_unlock(&eng->sf_mu);
			if (src) return lrc;
		} else if (!cand->active) {
			cand->active = 1;
			cand->in_flight = 1;
			cand->vendor_scope = vendor_scope;
			cand->readers = 0;
			cand->leader_rc = -1;
			cand->leader_rep = NULL;
			fast_copy_str(cand->host, sizeof(cand->host), out->host, host_len);
			sf = cand;
			pthread_mutex_unlock(&eng->sf_mu);
		} else {
			pthread_mutex_unlock(&eng->sf_mu);
		}

		// Re-check L2 Redis cache (single batched GET for "all" when >=2 vendors missed L1).
		size_t l2_hit[HOLT_FILTER_VENDOR_COUNT];
		size_t nl2_hit = 0;
		if (vendor_scope < 0 && nl1_miss >= 2) {
			cache_read_all_bundle(eng->parent, out->host, infos, l1_miss, nl1_miss,
			                      out->results, l2_hit, &nl2_hit, probe_pos, &nprobe);
		} else {
			for (size_t k = 0; k < nl1_miss; k++) {
				size_t pos = l1_miss[k];
				if (cache_read(eng->parent, infos[pos]->slug, out->host, &out->results[pos])) {
					l2_hit[nl2_hit++] = pos;
				} else {
					probe_pos[nprobe++] = pos;
				}
			}
		}
		if (nl2_hit > 0) {
			pthread_rwlock_wrlock(&eng->l1_rw);
			for (size_t k = 0; k < nl2_hit; k++) {
				size_t pos = l2_hit[k];
				l1_write_locked(eng, infos[pos]->id, out->host, host_len, hashes[pos], now_ms,
				                &out->results[pos]);
			}
			pthread_rwlock_unlock(&eng->l1_rw);
		}
	}

	if (nprobe > 0) {
		engine_snapshot snap;
		memset(&snap, 0, sizeof(snap));
		snap.eng = eng;
		snap.parent = eng->parent;
		pthread_mutex_lock(&eng->mu);
		memcpy(snap.per_vendor, eng->per_vendor, sizeof(snap.per_vendor));
		snap.fallback = eng->fallback;
		snap.ext_ops = eng->ext_ops;
		snap.ext_ud = eng->ext_ud;
		snap.has_ext = eng->has_ext;
		snap.parallel = eng->parallel;
		snap.crosscheck = eng->crosscheck;
		pthread_mutex_unlock(&eng->mu);

		int has_provider = (snap.fallback.active && snap.fallback.ops.check != NULL);
		if (!has_provider) {
			for (size_t k = 0; k < nprobe; k++) {
				enum holt_filter_vendor vid = infos[probe_pos[k]]->id;
				if (snap.per_vendor[vid].active && snap.per_vendor[vid].ops.check != NULL) {
					has_provider = 1;
					break;
				}
			}
		}

		int resolved[HOLT_FILTER_VENDOR_COUNT];
		memset(resolved, 0, sizeof(resolved));

		if (snap.parallel && nprobe >= 2 && has_provider) {
			uint32_t prev_inflight = atomic_fetch_add_explicit(&eng->uncached_inflight, 1u,
			                                                   memory_order_acq_rel);
			if (prev_inflight >= HOLT_FILTER_MAX_UNCACHED_INFLIGHT) {
				atomic_fetch_sub_explicit(&eng->uncached_inflight, 1u, memory_order_release);
				if (sf) {
					pthread_mutex_lock(&eng->sf_mu);
					sf->in_flight = 0;
					sf->leader_rc = -2;
					sf->leader_rep = NULL;
					pthread_cond_broadcast(&eng->sf_cv);
					while (sf->readers > 0) {
						pthread_cond_wait(&eng->sf_cv, &eng->sf_mu);
					}
					sf->active = 0;
					pthread_mutex_unlock(&eng->sf_mu);
				}
				return -2;
			}
			/* Partition probe_pos so low-priority vendors run last and never
			 * occupy worker slots ahead of normal-priority probes. */
			size_t ordered_pos[HOLT_FILTER_VENDOR_COUNT];
			size_t ord_n = 0;
			for (size_t k = 0; k < nprobe; k++) {
				enum holt_filter_vendor vid = infos[probe_pos[k]]->id;
				if (!is_low_priority_vendor(vid)) {
					ordered_pos[ord_n++] = probe_pos[k];
				}
			}
			for (size_t k = 0; k < nprobe; k++) {
				enum holt_filter_vendor vid = infos[probe_pos[k]]->id;
				if (is_low_priority_vendor(vid)) {
					ordered_pos[ord_n++] = probe_pos[k];
				}
			}
			parallel_batch batch = {
				.next = NULL,
				.snap = &snap,
				.infos = infos,
				.probe_pos = ordered_pos,
				.nprobe = ord_n,
				.canonical_url = out->canonical_url,
				.host = out->host,
				.report = out,
				.resolved = resolved,
				.start_ms = holt_now_ms(eng->parent),
				.active_refs = 0
			};
			atomic_init(&batch.next_idx, 0);
			atomic_init(&batch.finished, 0);
			dispatch_parallel_batch(eng, &batch);
			atomic_fetch_sub_explicit(&eng->uncached_inflight, 1u, memory_order_release);
		} else {
			for (size_t k = 0; k < nprobe; k++) {
				size_t pos = probe_pos[k];
				resolved[pos] = eval_one_vendor(&snap, infos[pos], out->canonical_url, out->host,
				                                &out->results[pos]);
			}
		}

		if (!req->nocache) {
			uint64_t write_ms = holt_now_ms(eng->parent);
			pthread_rwlock_wrlock(&eng->l1_rw);
			for (size_t k = 0; k < nprobe; k++) {
				size_t pos = probe_pos[k];
				if (resolved[pos]) {
					l1_write_locked(eng, infos[pos]->id, out->host, host_len, hashes[pos], write_ms,
					                &out->results[pos]);
				}
			}
			pthread_rwlock_unlock(&eng->l1_rw);

			if (vendor_scope == -1 && nprobe >= 2) {
				// Single batched L2 SET containing all resolved non-WARN entries (including prior L1/L2 hits).
				int should_cache[HOLT_FILTER_VENDOR_COUNT];
				for (size_t i = 0; i < ntarget; i++) {
					should_cache[i] = (resolved[i] || out->results[i].from_cache);
				}
				cache_write_all_bundle(eng->parent, out->host, out->results, ntarget, should_cache);
			} else {
				for (size_t k = 0; k < nprobe; k++) {
					size_t pos = probe_pos[k];
					if (resolved[pos]) {
						cache_write(eng->parent, infos[pos]->slug, out->host, &out->results[pos]);
					}
				}
			}
		}
	}

	int all_cached = 1;
	for (size_t i = 0; i < ntarget; i++) {
		if (!out->results[i].from_cache) {
			all_cached = 0;
			break;
		}
	}
	out->cached = all_cached;

	holt_filter_classify_report(out);

	if (sf) {
		pthread_mutex_lock(&eng->sf_mu);
		sf->leader_rep = out;
		sf->leader_rc = 0;
		sf->in_flight = 0;
		pthread_cond_broadcast(&eng->sf_cv);
		while (sf->readers > 0) {
			pthread_cond_wait(&eng->sf_cv, &eng->sf_mu);
		}
		sf->leader_rep = NULL;
		sf->active = 0;
		pthread_mutex_unlock(&eng->sf_mu);
	}
	return 0;
}

int holt_filter_bulk_check(holt_filter_engine *eng, const char *comma_urls,
                           size_t page, size_t page_size, int nocache, int showms,
                           int expanded, holt_filter_bulk_report *out) {
	if (!eng || !comma_urls || !out) return -1;
	memset(out, 0, sizeof(*out));

	char urls[HOLT_FILTER_MAX_BULK_URLS][512];
	size_t nurls = 0;
	const char *p = comma_urls;
	while (*p && nurls < HOLT_FILTER_MAX_BULK_URLS) {
		while (*p && (isspace((unsigned char)*p) || *p == ',' || *p == '\n' || *p == '\r')) p++;
		if (!*p) break;
		const char *end = p;
		while (*end && *end != ',' && *end != '\n' && *end != '\r') end++;
		size_t ulen = (size_t)(end - p);
		while (ulen > 0 && isspace((unsigned char)p[ulen - 1])) ulen--;
		if (ulen > 0 && ulen < sizeof(urls[0])) {
			memcpy(urls[nurls], p, ulen);
			urls[nurls][ulen] = '\0';
			nurls++;
		}
		p = end;
	}
	if (nurls == 0) return -1;

	if (page_size == 0) page_size = 1;
	size_t total_pages = (nurls + page_size - 1) / page_size;
	if (page == 0) page = 1;
	if (page > total_pages) page = total_pages;

	out->total_urls = nurls;
	out->page = page;
	out->page_size = page_size;
	out->total_pages = total_pages;

	size_t start = (page - 1) * page_size;
	size_t end = start + page_size;
	if (end > nurls) end = nurls;

	for (size_t i = start; i < end; i++) {
		holt_filter_req req = {
			.url = urls[i],
			.vendor_slug = "all",
			.nocache = nocache,
			.showms = showms,
			.expanded = expanded,
			.hidden = 0
		};
		int rc = holt_filter_check(eng, &req, &out->items[out->item_count]);
		if (rc == 0) {
			out->item_count++;
		} else if (rc == -2) {
			return -2;
		}
	}
	if (out->item_count == 0) return -1;
	return 0;
}

// ---- JSON & Solar Discord embed serializers ---------------------------------------------------

static int json_append(char *out, size_t cap, size_t *pos, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(out + *pos, cap - *pos, fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= cap - *pos) return -1;
	*pos += (size_t)n;
	return 0;
}

static const char *unconfigured_reason_for_slug(const char *slug);

int holt_filter_vendors_to_json_for_engine(const holt_filter_engine *eng, char *out, size_t cap) {
	if (!out || cap == 0) return -1;
	int configured[HOLT_FILTER_VENDOR_COUNT];
	char probes[HOLT_FILTER_VENDOR_COUNT][48];
	const char *auths[HOLT_FILTER_VENDOR_COUNT];
	memset(configured, 0, sizeof(configured));
	memset(probes, 0, sizeof(probes));
	for (size_t i = 0; i < HOLT_FILTER_VENDOR_COUNT; i++) {
		auths[i] = "none";
	}
	size_t configured_count = 0;

	if (eng) {
		maybe_refresh_cred_probes((holt_filter_engine *)eng);
		pthread_mutex_lock(&((holt_filter_engine *)eng)->mu);
		int has_fb = (eng->fallback.active && eng->fallback.ops.check != NULL);
		int fb_is_cdp = has_fb && eng->fallback.ops.name &&
		                strcmp(eng->fallback.ops.name, "chrome-cdp") == 0;
		for (size_t i = 0; i < HOLT_FILTER_VENDOR_COUNT; i++) {
			const provider_slot *slot = NULL;
			if (eng->per_vendor[i].active && eng->per_vendor[i].ops.check != NULL) {
				slot = &eng->per_vendor[i];
			} else if (fb_is_cdp) {
				if (holt_filter_cdp_has_vendor(g_vendors[i].slug)) {
					slot = &eng->fallback;
				}
			} else if (has_fb) {
				slot = &eng->fallback;
			}
			if (slot) {
				configured[i] = 1;
				configured_count++;
				if (slot->ops.name && slot->ops.name[0]) {
					snprintf(probes[i], sizeof(probes[i]), "%s", slot->ops.name);
				}
				auths[i] = (slot->ops.auth && slot->ops.auth[0]) ? slot->ops.auth : "none";
			}
		}
		pthread_mutex_unlock(&((holt_filter_engine *)eng)->mu);
	}

	size_t pos = 0;
	if (json_append(out, cap, &pos, "{\"count\":%u,\"configuredCount\":%zu,\"vendors\":[",
	                (unsigned)HOLT_FILTER_VENDOR_COUNT, configured_count) != 0) {
		return -1;
	}
	for (size_t i = 0; i < HOLT_FILTER_VENDOR_COUNT; i++) {
		const holt_filter_vendor_info *v = &g_vendors[i];
		const char *reason = configured[i] ? "" : unconfigured_reason_for_slug(v->slug);
		char slug_esc[64];
		char disp_esc[96];
		char desc_esc[256];
		char reason_esc[256];
		char probe_esc[96];
		char auth_esc[64];
		holt_json_escape(v->slug, slug_esc, sizeof(slug_esc));
		holt_json_escape(v->display_name, disp_esc, sizeof(disp_esc));
		holt_json_escape(v->description, desc_esc, sizeof(desc_esc));
		holt_json_escape(reason, reason_esc, sizeof(reason_esc));
		holt_json_escape(probes[i], probe_esc, sizeof(probe_esc));
		holt_json_escape(auths[i], auth_esc, sizeof(auth_esc));
		if (json_append(out, cap, &pos,
		                "%s{\"slug\":\"%s\",\"displayName\":\"%s\",\"description\":\"%s\","
		                "\"roleWeight\":%d,\"defaultEnabled\":%s,\"configured\":%s,"
		                "\"reason\":\"%s\",\"probe\":\"%s\",\"auth\":\"%s\"}",
		                i ? "," : "", slug_esc, disp_esc, desc_esc,
		                v->role_weight, v->default_enabled ? "true" : "false",
		                configured[i] ? "true" : "false",
		                reason_esc, probe_esc, auth_esc) != 0) {
			return -1;
		}
	}
	return json_append(out, cap, &pos, "]}");
}

int holt_filter_vendors_to_json(char *out, size_t cap) {
	return holt_filter_vendors_to_json_for_engine(NULL, out, cap);
}

static int result_is_unconfigured(const holt_filter_result *it);

static int report_to_json_at(const holt_filter_report *r, char *out, size_t cap, size_t *pos) {
	char url_esc[1536], host_esc[640], in_esc[1536];
	holt_json_escape(r->canonical_url, url_esc, sizeof(url_esc));
	holt_json_escape(r->host, host_esc, sizeof(host_esc));
	holt_json_escape(r->input_url, in_esc, sizeof(in_esc));

	if (json_append(out, cap, pos,
	                "{\"inputUrl\":\"%s\",\"canonicalUrl\":\"%s\",\"host\":\"%s\","
	                "\"cached\":%s,\"blocked\":%zu,\"total\":%zu,"
	                "\"roleScore\":%d,\"maxRoleScore\":%d,\"classification\":\"%s\","
	                "\"results\":[",
	                in_esc, url_esc, host_esc,
	                r->cached ? "true" : "false", r->blocked_count, r->total_count,
	                r->role_score, r->max_role_score,
	                holt_filter_class_name(r->classification)) != 0) {
		return -1;
	}

	size_t emitted = 0;
	for (size_t i = 0; i < r->result_count; i++) {
		const holt_filter_result *it = &r->results[i];
		if (r->result_count > 1 && result_is_unconfigured(it)) continue;
		char slug_esc[96], disp_esc[128], cat_esc[512], tenant_esc[160];
		holt_json_escape(it->slug, slug_esc, sizeof(slug_esc));
		holt_json_escape(it->display_name, disp_esc, sizeof(disp_esc));
		holt_json_escape(it->category, cat_esc, sizeof(cat_esc));
		holt_json_escape(it->tenant, tenant_esc, sizeof(tenant_esc));
		if (json_append(out, cap, pos,
		                "%s{\"vendor\":\"%s\",\"displayName\":\"%s\",\"verdict\":\"%s\","
		                "\"category\":\"%s\",\"categories\":[",
		                emitted ? "," : "", slug_esc, disp_esc,
		                holt_filter_verdict_name(it->verdict), cat_esc) != 0) {
			return -1;
		}
		const char *norm_cats[3];
		size_t ncat = holt_filter_normalize_category(it->category, norm_cats, 3u);
		for (size_t c = 0; c < ncat; c++) {
			char nesc[64];
			holt_json_escape(norm_cats[c], nesc, sizeof(nesc));
			if (json_append(out, cap, pos, "%s\"%s\"", c ? "," : "", nesc) != 0) {
				return -1;
			}
		}
		if (json_append(out, cap, pos, "],\"cached\":%s",
		                it->from_cache ? "true" : "false") != 0) {
			return -1;
		}
		/* The tenant field is only emitted when a per-tenant vendor set one. */
		if (it->tenant[0]) {
			if (json_append(out, cap, pos, ",\"tenant\":\"%s\"", tenant_esc) != 0) {
				return -1;
			}
		}
		emitted++;
		if (r->showms) {
			if (json_append(out, cap, pos, ",\"elapsedMs\":%u", it->elapsed_ms) != 0) return -1;
		}
		char src_esc[128];
		holt_json_escape(it->source, src_esc, sizeof(src_esc));
		if (json_append(out, cap, pos, ",\"source\":\"%s\"", src_esc) != 0) return -1;
		if (r->expanded) {
			int rw = ((unsigned)it->vendor < HOLT_FILTER_VENDOR_COUNT) ? g_vendors[it->vendor].role_weight : 0;
			if (json_append(out, cap, pos, ",\"roleWeight\":%d", rw) != 0) return -1;
		}
		if (json_append(out, cap, pos, "}") != 0) return -1;
	}
	return json_append(out, cap, pos, "]}");
}

int holt_filter_report_to_json(const holt_filter_report *report, char *out, size_t cap) {
	if (!report || !out || cap == 0) return -1;
	size_t pos = 0;
	return report_to_json_at(report, out, cap, &pos);
}

int holt_filter_bulk_to_json(const holt_filter_bulk_report *bulk, char *out, size_t cap) {
	if (!bulk || !out || cap == 0) return -1;
	size_t pos = 0;
	if (json_append(out, cap, &pos,
	                "{\"totalUrls\":%zu,\"page\":%zu,\"pageSize\":%zu,\"totalPages\":%zu,\"items\":[",
	                bulk->total_urls, bulk->page, bulk->page_size, bulk->total_pages) != 0) {
		return -1;
	}
	for (size_t i = 0; i < bulk->item_count; i++) {
		if (i > 0 && json_append(out, cap, &pos, ",") != 0) return -1;
		if (report_to_json_at(&bulk->items[i], out, cap, &pos) != 0) return -1;
	}
	return json_append(out, cap, &pos, "]}");
}

static const char *discord_verdict_emoji(enum holt_filter_verdict v) {
	switch (v) {
	case HOLT_VERDICT_ALLOW:   return "\xE2\x9C\x85";         // U+2705 white heavy check mark
	case HOLT_VERDICT_WARN:    return "\xE2\x9A\xA0\xEF\xB8\x8F"; // U+26A0 U+FE0F warning sign
	case HOLT_VERDICT_ERROR:   return "\xE2\x9A\xA0\xEF\xB8\x8F"; // U+26A0 U+FE0F warning sign (matches Solar)
	case HOLT_VERDICT_UNKNOWN: return "\xE2\x9A\xAA";         // U+26AA white circle (unconfigured)
	case HOLT_VERDICT_BLOCK:
	default:                   return "\xE2\x9D\x8C";         // U+274C cross mark
	}
}

static uint32_t discord_embed_color(enum holt_filter_class c) {
	switch (c) {
	case HOLT_FCLASS_GREEN:        return 5763719u;  // 0x57F287
	case HOLT_FCLASS_YELLOW:
	case HOLT_FCLASS_AVOID_NEWREG: return 16705372u; // 0xFEE75C
	case HOLT_FCLASS_BLOCKED:
	default:                       return 15548997u; // 0xED4245
	}
}

static const char *unconfigured_reason_for_slug(const char *slug) {
	if (!slug || !*slug) return "No public API";
	if (strcmp(slug, "palo") == 0) {
		return "Needs HOLT_PALO_API_URL (NGFW or Panorama base URL) and HOLT_PALO_API_KEY (PAN-OS XML API key, e.g. LUFRPT1...); no public URL lookup, the web page is captcha gated";
	}
	if (strcmp(slug, "zscaler") == 0) {
		return "Needs HOLT_ZSCALER_TENANT, HOLT_ZSCALER_CLIENT_ID, HOLT_ZSCALER_CLIENT_SECRET (ZIA API)";
	}
	if (strcmp(slug, "dnsfilter") == 0) {
		return "Needs HOLT_DNSFILTER_TOKEN (guest lookup, current token expires 2027-01-24) or HOLT_WEBSHRINKER_KEY and HOLT_WEBSHRINKER_SECRET (Webshrinker v3)";
	}
	if (strcmp(slug, "contentkeeper") == 0) {
		return "Needs OpenSSL crypto in the build for the ContentKeeper sync responder";
	}
	if (strcmp(slug, "smoothwall") == 0) {
		return "Needs a managed tenant TenantId and UNCL serial";
	}
	if (strcmp(slug, "gaggle") == 0) {
		return "Needs the Gaggle guest category API to be reachable";
	}
	if (strcmp(slug, "drewcotech-horizon") == 0) {
		return "Uses the DrewcoTech Horizon hrzn.php endpoint with no credential; needs libcurl in the build";
	}
	if (strcmp(slug, "hapara") == 0) {
		return "No public categorization API; the extension evaluates teacher-pushed Focus Session lists";
	}
	if (strcmp(slug, "prisma") == 0) {
		return "Needs HOLT_PRISMA_AUF_JWT or HOLT_PRISMA_AUF_KEY (Prisma Access Browser PANW AUF); legacy talon classifier credential is inactive";
	}
	if (strcmp(slug, "dyknow") == 0) {
		return "No public categorization API; the extension evaluates teacher-pushed local lists";
	}
	if (strcmp(slug, "classlink") == 0) {
		return "No public categorization API; the extension posts SSO telemetry only";
	}
	if (strcmp(slug, "gopherbuddy") == 0) {
		return "No public categorization API; Gopher Buddy is a CDW Chromebook fleet and session telemetry extension, not a web filter";
	}
	if (strcmp(slug, "impero") == 0) {
		return "No public categorization API; the extension evaluates tutor-pushed lists locally";
	}
	if (strcmp(slug, "imtlazarus") == 0) {
		return "Uses the IMTLazarus extension's offline category list; needs the bundle on disk (no adult categories)";
	}
	if (strcmp(slug, "interclass") == 0) {
		return "Uses the InterCLASS url_check/v3 endpoint with no credential; the DNR guard in the bundle fails closed until tenant policy loads";
	}
	if (strcmp(slug, "mobileguardian") == 0) {
		return "Needs HOLT_MOBILEGUARDIAN_DEVICE_SIG (enrolled Mobile Guardian device signature; optional HOLT_MOBILEGUARDIAN_API_BASE)";
	}
	if (strcmp(slug, "netsupport") == 0) {
		return "Needs HOLT_NETSUPPORT_ACCOUNT_ID and HOLT_NETSUPPORT_DEVICE_ID (classroom.cloud getInternetRestrictionsConfig; optional HOLT_NETSUPPORT_REGION); NetSupport School Student filters tabs locally against tutor-pushed lists";
	}
	if (strcmp(slug, "ut1-toulouse") == 0) {
		return "Uses UT1 Toulouse offline feed index files (ut1_*.idx under HOLT_UT1_FEED_DIR or HOLT_FEED_INDEX_DIR)";
	}
	if (strcmp(slug, "dnsbl-feeds") == 0) {
		return "Uses StevenBlack/OISD/Hagezi offline feed index files under HOLT_DNSBL_FEED_DIR or HOLT_FEED_INDEX_DIR";
	}
	if (strcmp(slug, "forcepoint") == 0) {
		return "Needs HOLT_FORCEPOINT_API_KEY + HOLT_FORCEPOINT_ENDPOINT or HOLT_FORCEPOINT_FEED_URL (public sitelookup.forcepoint.com is NXDOMAIN)";
	}
	if (strcmp(slug, "akamai-sia") == 0) {
		return "Needs HOLT_AKAMAI_SIA_HOST and HOLT_AKAMAI_SIA_TOKEN (or HOLT_AKAMAI_SIA_CLIENT_TOKEN)";
	}
	if (strcmp(slug, "netspark") == 0) {
		return "Needs HOLT_NETSPARK_API_KEY (or HOLT_NETSPARK_TOKEN)";
	}
	if (strcmp(slug, "securly-pmatch") == 0) {
		return "Uses Securly AES-encrypted pmatch.json (set HOLT_SECURLY_PMATCH_FILE)";
	}
	if (strcmp(slug, "gaggle-easylist") == 0) {
		return "Uses Gaggle bundled EasyList export (set HOLT_GAGGLE_EASYLIST_FILE)";
	}
	if (strcmp(slug, "dnsfilter-doh") == 0) {
		return "Uses DNSFilter extension DoH resolver (doh.dnsfilter.com) and blockpage IP list";
	}
	if (strcmp(slug, "cisco-umbrella-doh") == 0) {
		return "Uses Cisco Security for Chromebook DoH resolver (doh.umbrella.com)";
	}
	if (strcmp(slug, "fortiguard-vrquery") == 0) {
		return "Uses FortiGuard YouTube video rating API (wsfgd1.fortiguard.net:3400/service/vrquery)";
	}
	return "No public API";
}

static int result_is_unconfigured(const holt_filter_result *it) {
	if (it->verdict != HOLT_VERDICT_UNKNOWN) return 0;
	if (!it->category[0] || strcmp(it->category, "Unconfigured") == 0) return 1;
	if (strcmp(it->source, "unconfigured") == 0) return 1;
	return 0;
}

static int append_discord_row(const holt_filter_report *r, const holt_filter_result *it,
                              int need_nl, char *out, size_t cap, size_t *pos) {
	char padded_name[64];
	snprintf(padded_name, sizeof(padded_name), "%-20s", it->display_name);

	int is_unconf = result_is_unconfigured(it);
	char cat_buf[128];
	if (r->expanded && is_unconf) {
		snprintf(cat_buf, sizeof(cat_buf), "Unconfigured (%s)",
		         unconfigured_reason_for_slug(it->slug));
	} else {
		fast_copy_str(cat_buf, sizeof(cat_buf), it->category,
		              strnlen(it->category, sizeof(it->category) - 1u));
	}

	if (!r->expanded) {
		const char *tag = strstr(cat_buf, " [AGREE:");
		if (!tag) tag = strstr(cat_buf, " [DISAGREE:");
		if (!tag) tag = strstr(cat_buf, " [ERROR:");
		if (tag) {
			cat_buf[(size_t)(tag - cat_buf)] = '\0';
		}
	}

	// Truncate category at 34 chars ("..." suffix) so rows stay single-line at 520px embed width.
	size_t clen = strlen(cat_buf);
	if (clen > 34u) {
		memcpy(cat_buf + 31u, "...", 4u);
	}

	const char *em = discord_verdict_emoji(it->verdict);

	char name_esc[128], cat_esc[260];
	holt_json_escape(padded_name, name_esc, sizeof(name_esc));
	holt_json_escape(cat_buf, cat_esc, sizeof(cat_esc));
	if (json_append(out, cap, pos, "%s`%s` %s", need_nl ? "\\n" : "", name_esc, em) != 0) {
		return -1;
	}
	if (cat_esc[0]) {
		if (json_append(out, cap, pos, " %s", cat_esc) != 0) return -1;
	}
	if (r->showms && !is_unconf) {
		if (json_append(out, cap, pos, " \xC2\xB7 %ums", it->elapsed_ms) != 0) return -1;
	}
	if (r->expanded && it->source[0] && !is_unconf) {
		char src_esc[64];
		holt_json_escape(it->source, src_esc, sizeof(src_esc));
		if (json_append(out, cap, pos, " \xC2\xB7 %s", src_esc) != 0) return -1;
	}
	return 0;
}

/* Count decoded characters in a JSON-escaped snippet (\\n counts as 1 char,
 * UTF-8 lead/ASCII bytes count as 1 char; continuation bytes count as 0). */
static size_t json_esc_decoded_chars(const char *s, size_t len) {
	size_t n = 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '\\' && i + 1u < len) {
			i++;
			n++;
		} else if ((c & 0xC0u) != 0x80u) {
			n++;
		}
	}
	return n;
}

static int append_discord_description(const holt_filter_report *r, char *out, size_t cap,
                                      size_t *pos) {
	if (r->result_count <= 1) {
		for (size_t i = 0; i < r->result_count; i++) {
			if (append_discord_row(r, &r->results[i], i > 0, out, cap, pos) != 0) return -1;
		}
		return 0;
	}

	/* Discord rejects embeds whose description exceeds 4096 characters. Build
	 * each row into a scratch buffer first so expanded/showms output stays
	 * cleanly under the limit with a truncation notice. */
	const size_t max_desc_chars = 3950u;
	size_t total_to_emit = 0;
	for (size_t i = 0; i < r->result_count; i++) {
		if (!r->expanded && result_is_unconfigured(&r->results[i])) continue;
		total_to_emit++;
	}

	size_t emitted = 0;
	size_t desc_chars = 0;
	int truncated = 0;

	for (int pass = 0; pass < (r->expanded ? 2 : 1) && !truncated; pass++) {
		for (size_t i = 0; i < r->result_count; i++) {
			int is_unconf = result_is_unconfigured(&r->results[i]);
			if (pass == 0 && is_unconf) continue;
			if (pass == 1 && !is_unconf) continue;
			char row_buf[512];
			size_t rpos = 0;
			row_buf[0] = '\0';
			if (append_discord_row(r, &r->results[i], emitted > 0,
			                       row_buf, sizeof(row_buf), &rpos) != 0) {
				return -1;
			}
			size_t row_chars = json_esc_decoded_chars(row_buf, rpos);
			if (desc_chars + row_chars > max_desc_chars) {
				truncated = 1;
				break;
			}
			if (json_append(out, cap, pos, "%s", row_buf) != 0) return -1;
			desc_chars += row_chars;
			emitted++;
		}
	}

	if (truncated && emitted < total_to_emit) {
		size_t remaining = total_to_emit - emitted;
		if (json_append(out, cap, pos,
		                "\\n... and %zu more (use /check extensions or /check dns)",
		                remaining) != 0) {
			return -1;
		}
	}
	return 0;
}

int holt_filter_report_to_discord_embed_json(const holt_filter_report *report,
                                             char *out, size_t cap) {
	if (!report || !out || cap == 0) return -1;
	size_t pos = 0;
	char host_esc[320], url_esc[640];
	holt_json_escape(report->host, host_esc, sizeof(host_esc));
	holt_json_escape(report->canonical_url, url_esc, sizeof(url_esc));

	int is_ext_scope = (strcmp(report->scope_slug, "extensions") == 0);
	int is_dns_scope = (strcmp(report->scope_slug, "dns") == 0);
	const char *title_suffix = is_ext_scope ? " (Extensions)"
	                         : is_dns_scope ? " (DNS)"
	                                        : "";

	if (json_append(out, cap, &pos,
	                "{\"embeds\":[{\"author\":{\"name\":\"Holt Filter Check\"},"
	                "\"title\":\"Results for: %s%s\",\"url\":\"%s\",\"color\":%u,\"description\":\"",
	                host_esc, title_suffix, url_esc, discord_embed_color(report->classification)) != 0) {
		return -1;
	}
	if (append_discord_description(report, out, cap, &pos) != 0) return -1;

	char ts_buf[32];
	time_t now_t = time(NULL);
	struct tm tm_utc;
	gmtime_r(&now_t, &tm_utc);
	strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);

	if (is_ext_scope || is_dns_scope) {
		const char *scope_param = is_ext_scope ? "extensions" : "dns";
		return json_append(out, cap, &pos,
		                   "\",\"fields\":[{\"name\":\"Public API\",\"value\":\"```sh\\ncurl \\\"https://fracit.al/_holt/api/filter/check?url=%s&vendor=%s\\\"\\n```\"},"
		                   "{\"name\":\"AI Agent Prompt\",\"value\":\"```\\nInstall the holt MCP from github.com/Fracital/holt and pull up results for %s\\n```\"}],"
		                   "\"footer\":{\"text\":\"%sFilters use default settings \xC2\xB7 %zu/%zu blocked\"},"
		                   "\"timestamp\":\"%s\"}],"
		                   "\"components\":[]}",
		                   host_esc, scope_param, host_esc,
		                   report->cached ? "Cached \xC2\xB7 " : "",
		                   report->blocked_count, report->total_count, ts_buf);
	}

	if (report->result_count == 1 && report->results[0].slug[0]) {
		char slug_esc[96];
		holt_json_escape(report->results[0].slug, slug_esc, sizeof(slug_esc));
		return json_append(out, cap, &pos,
		                   "\",\"fields\":[{\"name\":\"Public API\",\"value\":\"```sh\\ncurl \\\"https://fracit.al/_holt/api/filter/check?url=%s&vendor=%s\\\"\\n```\"},"
		                   "{\"name\":\"AI Agent Prompt\",\"value\":\"```\\nInstall the holt MCP from github.com/Fracital/holt and pull up results for %s\\n```\"}],"
		                   "\"footer\":{\"text\":\"%sFilters use default settings \xC2\xB7 %zu/%zu blocked\"},"
		                   "\"timestamp\":\"%s\"}],"
		                   "\"components\":[]}",
		                   host_esc, slug_esc, host_esc,
		                   report->cached ? "Cached \xC2\xB7 " : "",
		                   report->blocked_count, report->total_count, ts_buf);
	}
	return json_append(out, cap, &pos,
	                   "\",\"fields\":[{\"name\":\"Public API\",\"value\":\"```sh\\ncurl \\\"https://fracit.al/_holt/api/filter/check?url=%s\\\"\\n```\"},"
	                   "{\"name\":\"AI Agent Prompt\",\"value\":\"```\\nInstall the holt MCP from github.com/Fracital/holt and pull up results for %s\\n```\"}],"
	                   "\"footer\":{\"text\":\"%sFilters use default settings \xC2\xB7 %zu/%zu blocked\"},"
	                   "\"timestamp\":\"%s\"}],"
	                   "\"components\":[]}",
	                   host_esc, host_esc,
	                   report->cached ? "Cached \xC2\xB7 " : "",
	                   report->blocked_count, report->total_count, ts_buf);
}

int holt_filter_bulk_to_discord_embed_json(const holt_filter_bulk_report *bulk,
                                           const char *message_id, char *out, size_t cap) {
	if (!bulk || bulk->item_count == 0 || !out || cap == 0) return -1;
	const holt_filter_report *item = &bulk->items[0];
	const char *mid_raw = (message_id && message_id[0]) ? message_id : "0";
	char title_esc[640], mid_esc[140], host_esc[320];
	holt_json_escape(item->canonical_url, title_esc, sizeof(title_esc));
	holt_json_escape(mid_raw, mid_esc, sizeof(mid_esc));
	holt_json_escape(item->host, host_esc, sizeof(host_esc));

	size_t pos = 0;
	if (json_append(out, cap, &pos,
	                "{\"embeds\":[{\"author\":{\"name\":\"Holt Bulk Check\"},"
	                "\"title\":\"%s\",\"url\":\"%s\",\"color\":%u,\"description\":\"",
	                title_esc, title_esc, discord_embed_color(item->classification)) != 0) {
		return -1;
	}
	if (append_discord_description(item, out, cap, &pos) != 0) return -1;

	int prev_disabled = (bulk->page <= 1) ? 1 : 0;
	int next_disabled = (bulk->page >= bulk->total_pages) ? 1 : 0;

	return json_append(
		out, cap, &pos,
		"\",\"fields\":[{\"name\":\"Public API\",\"value\":\"```sh\\ncurl -X POST https://fracit.al/_holt/api/filter/bulkcheck -H 'Content-Type: application/json' -d '{\\\"urls\\\":\\\"%s\\\"}'\\n```\"},"
		"{\"name\":\"AI Agent Prompt\",\"value\":\"```\\nInstall the holt MCP from github.com/Fracital/holt and pull up results for %s\\n```\"}],"
		"\"footer\":{\"text\":\"%sFilters use default settings \xC2\xB7 %zu/%zu blocked \xC2\xB7 %zu/%zu\"}}],"
		"\"components\":[{\"type\":1,\"components\":["
		"{\"type\":2,\"style\":1,\"custom_id\":\"bp:%s\",\"emoji\":{\"name\":\"\xE2\xAC\x85\xEF\xB8\x8F\"},\"disabled\":%s},"
		"{\"type\":2,\"style\":1,\"custom_id\":\"bn:%s\",\"emoji\":{\"name\":\"\xE2\x9E\xA1\xEF\xB8\x8F\"},\"disabled\":%s}"
		"]}]}",
		host_esc, host_esc,
		item->cached ? "Cached \xC2\xB7 " : "",
		item->blocked_count, item->total_count,
		bulk->page, bulk->total_pages,
		mid_esc, prev_disabled ? "true" : "false",
		mid_esc, next_disabled ? "true" : "false");
}

int holt_filter_extensions_to_json(const holt_filter_engine *eng, char *out, size_t cap) {
	if (!eng || !out || cap == 0) return -1;
	holt_ext_bridge_ops eops = {0};
	void *eud = NULL;
	int has_ext = 0;
	pthread_mutex_lock(&((holt_filter_engine *)eng)->mu);
	has_ext = eng->has_ext;
	eops = eng->ext_ops;
	eud = eng->ext_ud;
	pthread_mutex_unlock(&((holt_filter_engine *)eng)->mu);

	holt_ext_summary list[HOLT_FILTER_MAX_EXT_LIST];
	size_t total = 0;
	if (has_ext && eops.list_exts) {
		total = eops.list_exts(eud, list, HOLT_FILTER_MAX_EXT_LIST);
	}
	size_t shown = total < HOLT_FILTER_MAX_EXT_LIST ? total : HOLT_FILTER_MAX_EXT_LIST;
	size_t pos = 0;
	if (json_append(out, cap, &pos, "{\"count\":%zu,\"extensions\":[", total) != 0) return -1;
	for (size_t i = 0; i < shown; i++) {
		char id_esc[72], name_esc[260], ver_esc[140];
		holt_json_escape(list[i].id, id_esc, sizeof(id_esc));
		holt_json_escape(list[i].name, name_esc, sizeof(name_esc));
		holt_json_escape(list[i].version, ver_esc, sizeof(ver_esc));
		if (json_append(out, cap, &pos,
		                "%s{\"id\":\"%s\",\"name\":\"%s\",\"version\":\"%s\","
		                "\"manifestVersion\":%d,\"staticRules\":%zu,\"dynamicRules\":%zu}",
		                i ? "," : "", id_esc, name_esc, ver_esc,
		                list[i].manifest_version, list[i].static_rules,
		                list[i].dynamic_rules) != 0) {
			return -1;
		}
	}
	return json_append(out, cap, &pos, "]}");
}

// ---- HTTP route handler (/_holt/api/filter/*) -------------------------------------------------

static int is_rl_exempt_ip(const char *ip) {
	if (!ip || !ip[0]) return 1;
	return (strcmp(ip, "127.0.0.1") == 0 ||
	        strcmp(ip, "::1") == 0 ||
	        strcmp(ip, "::ffff:127.0.0.1") == 0);
}

static void emit_ratelimit_headers(holt_http_resp *resp, int limit, int remaining, int reset_s) {
	char buf[32];
	int rem = remaining < 0 ? 0 : remaining;
	int rst = reset_s < 0 ? 0 : reset_s;
	snprintf(buf, sizeof(buf), "%d", limit);
	(void)holt_http_resp_set_header(resp, "X-RateLimit-Limit", buf);
	(void)holt_http_resp_set_header(resp, "RateLimit-Limit", buf);
	snprintf(buf, sizeof(buf), "%d", rem);
	(void)holt_http_resp_set_header(resp, "X-RateLimit-Remaining", buf);
	(void)holt_http_resp_set_header(resp, "RateLimit-Remaining", buf);
	snprintf(buf, sizeof(buf), "%d", rst);
	(void)holt_http_resp_set_header(resp, "X-RateLimit-Reset", buf);
	(void)holt_http_resp_set_header(resp, "RateLimit-Reset", buf);
}

// Per-IP token-bucket check with variable token cost (1 token per URL checked).
// Returns 1 if allowed, 0 if rate-limited (429 already written).
static int filter_ratelimit_check(holt_filter_engine *eng, const char *client_ip,
                                  int is_nocache, int cost, holt_http_resp *resp) {
	const int burst = is_nocache ? HOLT_FILTER_RL_NC_BURST : HOLT_FILTER_RL_STD_BURST;
	const double rate = is_nocache ? HOLT_FILTER_RL_NC_RATE : HOLT_FILTER_RL_STD_RATE;
	if (cost < 1) cost = 1;
	const double dcost = (double)cost;

	if (is_rl_exempt_ip(client_ip)) {
		emit_ratelimit_headers(resp, burst, burst, 0);
		return 1;
	}

	uint64_t now_ms = holt_now_ms(eng->parent);
	pthread_mutex_lock(&eng->rl_mu);

	rl_slot *slot = NULL;
	rl_slot *free_slot = NULL;
	rl_slot *oldest = &eng->rl_slots[0];
	for (size_t i = 0; i < HOLT_FILTER_RL_SLOTS; i++) {
		rl_slot *s = &eng->rl_slots[i];
		if (!s->used) {
			if (!free_slot) free_slot = s;
			continue;
		}
		if (strcmp(s->ip, client_ip) == 0) {
			slot = s;
			break;
		}
		if (s->last_access_seq < oldest->last_access_seq) {
			oldest = s;
		}
	}
	if (!slot) {
		slot = free_slot ? free_slot : oldest;
		slot->used = 1;
		fast_copy_str(slot->ip, sizeof(slot->ip), client_ip, strlen(client_ip));
		slot->std.tokens = (double)HOLT_FILTER_RL_STD_BURST;
		slot->std.last_ms = now_ms;
		slot->nocache.tokens = (double)HOLT_FILTER_RL_NC_BURST;
		slot->nocache.last_ms = now_ms;
	}
	slot->last_access_seq = ++eng->rl_seq;

	rl_bucket *b = is_nocache ? &slot->nocache : &slot->std;
	if (now_ms > b->last_ms) {
		double elapsed_s = (double)(now_ms - b->last_ms) / 1000.0;
		b->tokens += elapsed_s * rate;
		if (b->tokens > (double)burst) b->tokens = (double)burst;
		b->last_ms = now_ms;
	}

	if (b->tokens >= dcost) {
		b->tokens -= dcost;
		int remaining = (int)b->tokens;
		double deficit = (double)burst - b->tokens;
		int reset_s = (deficit > 0.0) ? (int)((deficit + rate - 1e-9) / rate) : 0;
		pthread_mutex_unlock(&eng->rl_mu);
		emit_ratelimit_headers(resp, burst, remaining, reset_s);
		return 1;
	}

	double need = dcost - b->tokens;
	int retry_s = (int)((need + rate - 1e-9) / rate);
	if (retry_s < 1) retry_s = 1;
	double deficit = (double)burst - b->tokens;
	int reset_s = (deficit > 0.0) ? (int)((deficit + rate - 1e-9) / rate) : 1;
	if (reset_s < 1) reset_s = 1;
	int rem_now = b->tokens > 0.0 ? (int)b->tokens : 0;
	pthread_mutex_unlock(&eng->rl_mu);

	emit_ratelimit_headers(resp, burst, rem_now, reset_s);
	char retry_buf[32];
	snprintf(retry_buf, sizeof(retry_buf), "%d", retry_s);
	(void)holt_http_resp_set_header(resp, "Retry-After", retry_buf);
	char json[128];
	snprintf(json, sizeof(json),
	         "{\"error\":\"rate limit exceeded\",\"retryAfter\":%d,\"retryAfterSeconds\":%d}",
	         retry_s, retry_s);
	holt_http_resp_set_json(resp, 429, json);
	return 0;
}

static size_t count_bulk_urls(const char *comma_urls, size_t limit) {
	if (!comma_urls) return 0;
	size_t nurls = 0;
	const char *p = comma_urls;
	while (*p && nurls < limit) {
		while (*p && (isspace((unsigned char)*p) || *p == ',' || *p == '\n' || *p == '\r')) p++;
		if (!*p) break;
		const char *end = p;
		while (*end && *end != ',' && *end != '\n' && *end != '\r') end++;
		size_t ulen = (size_t)(end - p);
		while (ulen > 0 && isspace((unsigned char)p[ulen - 1])) ulen--;
		if (ulen > 0 && ulen < 512u) {
			nurls++;
		}
		p = end;
	}
	return nurls;
}

static void add_filter_cors(holt_http_resp *resp) {
	if (!resp) return;
	(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Origin", "*");
	(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
	(void)holt_http_resp_set_header(resp, "Access-Control-Allow-Headers",
	                                "Content-Type, X-BYOD-Token, X-Holt-License");
	(void)holt_http_resp_set_header(resp, "Access-Control-Max-Age", "86400");
}

static int hex_val(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

int holt_query_get_param(const char *qs, const char *key, char *out, size_t cap) {
	if (!qs || !*qs || !key || !*key || !out || cap == 0) return 0;
	out[0] = '\0';
	size_t klen = strlen(key);
	const char *p = qs;
	while (*p) {
		if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
			p += klen + 1;
			size_t n = 0;
			while (*p && *p != '&') {
				char ch;
				if (*p == '%' && hex_val(p[1]) >= 0 && hex_val(p[2]) >= 0) {
					ch = (char)((hex_val(p[1]) << 4) | hex_val(p[2]));
					if (ch == '\0') return -1; // Reject embedded NUL byte injection
					p += 3;
				} else if (*p == '+') {
					ch = ' ';
					p++;
				} else {
					ch = *p++;
				}
				if (n + 1 >= cap) return -1; // Reject truncated parameter values
				out[n++] = ch;
			}
			out[n] = '\0';
			return 1;
		}
		const char *amp = strchr(p, '&');
		if (!amp) break;
		p = amp + 1;
	}
	return 0;
}

int holt_parse_bool_str(const char *s, int *out) {
	if (!s || !*s || !out) return 0;
	if (ci_eq(s, "true") || strcmp(s, "1") == 0 || ci_eq(s, "yes")) {
		*out = 1;
		return 1;
	}
	if (ci_eq(s, "false") || strcmp(s, "0") == 0 || ci_eq(s, "no")) {
		*out = 0;
		return 1;
	}
	return 0;
}

static const char *const g_filter_openapi_parts[] = {
	"{\"openapi\":\"3.1.0\","
	"\"info\":{\"title\":\"Holt Filter Check API\",\"version\":\"1.0.0\","
	"\"description\":\"Public REST API for checking URLs against 44 web filter vendors with L1+Redis caching and optional extension runtime evaluation. Read/check routes are public with CORS *; extension mutations require X-BYOD-Token and X-Holt-License.\"},"
	"\"servers\":[{\"url\":\"https://fracit.al\"}],"
	"\"paths\":{"
	"\"/_holt/health\":{\"get\":{\"summary\":\"Health check\",\"responses\":{\"200\":{\"description\":\"OK\"}}}},"
	"\"/_holt/api/filter/openapi.json\":{\"get\":{\"summary\":\"OpenAPI 3.1 spec\",\"responses\":{\"200\":{\"description\":\"OpenAPI JSON\"}}}},"
	"\"/_holt/api/filter/vendors\":{\"get\":{\"summary\":\"List 44 filter vendors\",\"responses\":{\"200\":{\"description\":\"Vendor list\"}}}},"
	"\"/_holt/api/filter/extensions\":{\"get\":{\"summary\":\"List loaded extensions\",\"responses\":{\"200\":{\"description\":\"Extension list\"}}}},"
	"\"/_holt/api/filter/check\":{"
	"\"get\":{\"summary\":\"Check URL (query)\","
	"\"parameters\":["
	"{\"name\":\"url\",\"in\":\"query\",\"required\":true,\"schema\":{\"type\":\"string\"}},"
	"{\"name\":\"vendor\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"default\":\"all\"}},"
	"{\"name\":\"nocache\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\",\"default\":false}},"
	"{\"name\":\"showms\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\",\"default\":false}},"
	"{\"name\":\"expanded\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\",\"default\":false}},"
	"{\"name\":\"hidden\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\",\"default\":false}},"
	"{\"name\":\"format\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"enum\":[\"json\",\"discord\"],\"default\":\"json\"}}"
	"],\"responses\":{\"200\":{\"description\":\"Report or Discord embed\"},\"400\":{\"description\":\"Invalid input\"}}},"
	"\"post\":{\"summary\":\"Check URL (JSON)\","
	"\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"url\"],"
	"\"properties\":{\"url\":{\"type\":\"string\"},\"vendor\":{\"type\":\"string\",\"default\":\"all\"},"
	"\"nocache\":{\"type\":\"boolean\"},\"showms\":{\"type\":\"boolean\"},\"expanded\":{\"type\":\"boolean\"},"
	"\"hidden\":{\"type\":\"boolean\"},\"format\":{\"type\":\"string\",\"enum\":[\"json\",\"discord\"]}}}}}},"
	"\"responses\":{\"200\":{\"description\":\"Report or Discord embed\"},\"400\":{\"description\":\"Invalid input\"}}}},",
	"\"/_holt/api/filter/bulkcheck\":{\"post\":{\"summary\":\"Check multiple URLs\","
	"\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"urls\"],"
	"\"properties\":{\"urls\":{\"type\":\"string\"},\"page\":{\"type\":\"integer\",\"default\":1,\"minimum\":1},"
	"\"pageSize\":{\"type\":\"integer\",\"default\":1,\"minimum\":1},\"nocache\":{\"type\":\"boolean\"},"
	"\"showms\":{\"type\":\"boolean\"},\"expanded\":{\"type\":\"boolean\"},"
	"\"format\":{\"type\":\"string\",\"enum\":[\"json\",\"discord\"]},\"messageId\":{\"type\":\"string\"}}}}}},"
	"\"responses\":{\"200\":{\"description\":\"Paginated report or Discord embed\"},\"400\":{\"description\":\"Invalid input\"}}}},"
	"\"/_holt/api/filter/extensions/install\":{\"post\":{\"summary\":\"Admin: install extension\",\"security\":[{\"ByodToken\":[],\"HoltLicense\":[]}],\"responses\":{\"200\":{\"description\":\"OK\"},\"403\":{\"description\":\"Forbidden\"}}}},"
	"\"/_holt/api/filter/extensions/uninstall\":{\"post\":{\"summary\":\"Admin: uninstall extension\",\"security\":[{\"ByodToken\":[],\"HoltLicense\":[]}],\"responses\":{\"200\":{\"description\":\"OK\"},\"403\":{\"description\":\"Forbidden\"}}}},"
	"\"/_holt/api/filter/extensions/policy\":{\"post\":{\"summary\":\"Admin: seed policy JSON\",\"security\":[{\"ByodToken\":[],\"HoltLicense\":[]}],\"responses\":{\"200\":{\"description\":\"OK\"},\"403\":{\"description\":\"Forbidden\"}}}},"
	"\"/_holt/api/filter/detect.js\":{\"get\":{\"summary\":\"Embeddable browser detection runtime\",\"responses\":{\"200\":{\"description\":\"JavaScript runtime\"}}}},"
	"\"/_holt/api/filter/extensions/catalog\":{\"get\":{\"summary\":\"School-filter extension catalog\",\"responses\":{\"200\":{\"description\":\"Extension catalog JSON\"}}}},"
	"\"/_holt/api/filter/detect\":{\"post\":{\"summary\":\"Evaluate detected extensions, bot signals, and referrer\",\"responses\":{\"200\":{\"description\":\"Detection verdict JSON\"}}}},"
	"\"/_holt/api/filter/unblocked\":{\"post\":{\"summary\":\"Return candidate URLs unblocked for detected filters\",\"responses\":{\"200\":{\"description\":\"Ranked unblocked links\"}}}},"
	"\"/_holt/api/filter/recommend\":{\"post\":{\"summary\":\"Alias for /_holt/api/filter/unblocked\",\"responses\":{\"200\":{\"description\":\"Ranked unblocked links\"}}}},"
	"\"/_holt/api/t/rt.js\":{\"get\":{\"summary\":\"Neutral alias for browser detection runtime\",\"responses\":{\"200\":{\"description\":\"JavaScript runtime\"}}}},"
	"\"/_holt/api/t/gate\":{\"get\":{\"summary\":\"Evaluate gate status or render gate/cover HTML\",\"responses\":{\"200\":{\"description\":\"Gate verdict or HTML\"}}}},"
	"\"/_holt/api/t/s\":{\"post\":{\"summary\":\"Start gate challenge\",\"responses\":{\"200\":{\"description\":\"Challenge nonce and salt\"}}}},"
	"\"/_holt/api/t/f\":{\"post\":{\"summary\":\"Finish gate challenge and issue _cv cookie\",\"responses\":{\"200\":{\"description\":\"Pass or cover verdict\"}}}},"
	"\"/_holt/api/t/cover\":{\"get\":{\"summary\":\"Render sticky daily educational cover HTML\",\"responses\":{\"200\":{\"description\":\"HTML cover\"}}}},"
	"\"/_holt/api/t/w\":{\"post\":{\"summary\":\"Mint stateless Wisp handshake ticket\",\"responses\":{\"200\":{\"description\":\"Signed ticket\"}}}},"
	"\"/_holt/api/t/w/verify\":{\"post\":{\"summary\":\"Verify stateless Wisp handshake ticket\",\"responses\":{\"200\":{\"description\":\"Verification result\"}}}},"
	"\"/_holt/api/t/crawler\":{\"get\":{\"summary\":\"Verify crawler UA via rDNS and fDNS\",\"responses\":{\"200\":{\"description\":\"Crawler verification result\"}}}},"
	"\"/_holt/api/t/stats\":{\"get\":{\"summary\":\"Guard telemetry counters\",\"responses\":{\"200\":{\"description\":\"Stats JSON\"}}}}"
	"},\"components\":{\"securitySchemes\":{"
	"\"ByodToken\":{\"type\":\"apiKey\",\"in\":\"header\",\"name\":\"X-BYOD-Token\"},"
	"\"HoltLicense\":{\"type\":\"apiKey\",\"in\":\"header\",\"name\":\"X-Holt-License\"}}}}"
};

static int require_filter_admin(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	const char *lic = holt_http_req_header(req, "X-Holt-License");
	if (holt_check_license(h, "holt", lic, NULL) != HOLT_LIC_OK) {
		holt_http_resp_set_json(resp, 403, "{\"code\":\"unlicensed\",\"error\":\"unlicensed\"}");
		return 0;
	}
	const char *tok = holt_http_req_header(req, "X-BYOD-Token");
	if (!holt_verify_byod_token(h, tok)) {
		holt_http_resp_set_json(resp, 403, "{\"error\":\"invalid byod token\"}");
		return 0;
	}
	return 1;
}

static void snapshot_ext_bridge(holt_filter_engine *eng, int *has_ext_out,
                                holt_ext_bridge_ops *ops_out, void **ud_out) {
	pthread_mutex_lock(&eng->mu);
	*has_ext_out = eng->has_ext;
	*ops_out = eng->ext_ops;
	*ud_out = eng->ext_ud;
	pthread_mutex_unlock(&eng->mu);
}

int holt_json_get_str_array(const char *json, const char *key,
                            char out[][512], size_t max_items) {
	if (!json || !key || !out || max_items == 0) return 0;
	char pat[96];
	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);
	if (!p) return 0;
	p += strlen(pat);
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	if (*p != ':') return 0;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	if (*p != '[') return 0;
	p++;
	size_t n = 0;
	while (*p && n < max_items) {
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',') p++;
		if (*p == ']' || !*p) break;
		if (*p != '"') break;
		p++;
		size_t o = 0;
		while (*p && *p != '"') {
			char ch = *p++;
			if (ch == '\\' && *p) {
				char esc = *p++;
				switch (esc) {
				case '"':  ch = '"'; break;
				case '\\': ch = '\\'; break;
				case '/':  ch = '/'; break;
				case 'b':  ch = '\b'; break;
				case 'f':  ch = '\f'; break;
				case 'n':  ch = '\n'; break;
				case 'r':  ch = '\r'; break;
				case 't':  ch = '\t'; break;
				case 'u': {
					int h0 = hex_val(p[0]);
					int h1 = h0 >= 0 ? hex_val(p[1]) : -1;
					int h2 = h1 >= 0 ? hex_val(p[2]) : -1;
					int h3 = h2 >= 0 ? hex_val(p[3]) : -1;
					if (h3 >= 0) {
						unsigned code = (unsigned)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
						p += 4;
						if (code > 0u && code <= 0x7fu) {
							ch = (char)code;
						} else {
							continue;
						}
					} else {
						ch = esc;
					}
					break;
				}
				default: ch = esc; break;
				}
			}
			if (o + 1u < 512) out[n][o++] = ch;
		}
		out[n][o] = '\0';
		if (*p == '"') p++;
		if (o > 0) n++;
	}
	return (int)n;
}

typedef struct unblocked_candidate {
	char url[512];
	char host[HOLT_MAX_DOMAIN_LEN + 1];
	int blocked_by_target;
	size_t total_blocked;
	size_t total_checked;
	int role_score;
} unblocked_candidate;

static int cmp_unblocked(const void *a, const void *b) {
	const unblocked_candidate *x = (const unblocked_candidate *)a;
	const unblocked_candidate *y = (const unblocked_candidate *)b;
	if (x->blocked_by_target != y->blocked_by_target) {
		return x->blocked_by_target - y->blocked_by_target;
	}
	if (x->total_blocked != y->total_blocked) {
		return (x->total_blocked < y->total_blocked) ? -1 : 1;
	}
	return y->role_score - x->role_score;
}

static int filter_handle_unblocked_route(holt_ctx *h, const holt_http_req *req,
                                            holt_http_resp *resp) {
	const char *path = req->path;
	const char *method = req->method;

	if (strcmp(path, "/_holt/api/filter/unblocked") == 0 ||
	    strcmp(path, "/_holt/api/filter/recommend") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (!req->body || req->body_len == 0 || req->body_len > 32768) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid request body\"}");
			return 1;
		}
		char *body_str = malloc(req->body_len + 1);
		if (!body_str) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		memcpy(body_str, req->body, req->body_len);
		body_str[req->body_len] = '\0';

		char (*ext_buf)[512] = calloc(32, sizeof(*ext_buf));
		char (*vendor_buf)[512] = calloc(24, sizeof(*vendor_buf));
		char (*url_buf)[512] = calloc(HOLT_FILTER_MAX_UNBLOCKED_URLS + 1, sizeof(*url_buf));
		if (!ext_buf || !vendor_buf || !url_buf) {
			free(ext_buf);
			free(vendor_buf);
			free(url_buf);
			free(body_str);
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		int ext_n = holt_json_get_str_array(body_str, "extensions", ext_buf, 32);
		int v_n = holt_json_get_str_array(body_str, "vendors", vendor_buf, 24);
		int url_n = holt_json_get_str_array(body_str, "urls", url_buf,
		                                    HOLT_FILTER_MAX_UNBLOCKED_URLS + 1);
		int nocache = 0;
		int64_t max_results = 20;
		(void)holt_json_get_bool(body_str, "nocache", &nocache);
		(void)holt_json_get_int64(body_str, "maxResults", &max_results);
		free(body_str);

		if (url_n == 0) {
			free(ext_buf);
			free(vendor_buf);
			free(url_buf);
			holt_http_resp_set_json(resp, 400, "{\"error\":\"missing urls\"}");
			return 1;
		}
		if (url_n > HOLT_FILTER_MAX_UNBLOCKED_URLS) {
			free(ext_buf);
			free(vendor_buf);
			free(url_buf);
			holt_http_resp_set_json(resp, 400, "{\"error\":\"too many urls (max 50)\"}");
			return 1;
		}
		if (nocache && url_n > HOLT_FILTER_MAX_UNBLOCKED_NC_URLS) {
			free(ext_buf);
			free(vendor_buf);
			free(url_buf);
			holt_http_resp_set_json(
				resp, 400, "{\"error\":\"too many urls for nocache request (max 5)\"}");
			return 1;
		}
		if (!filter_ratelimit_check(h->filters, req->client_ip, nocache, url_n, resp)) {
			free(ext_buf);
			free(vendor_buf);
			free(url_buf);
			return 1;
		}
		holt_guard_stat_inc(h->guard, HOLT_GSTAT_UNBLOCKED_CALLS);

		const char *ext_ptrs[32];
		for (int i = 0; i < ext_n; i++) ext_ptrs[i] = ext_buf[i];
		char target_vendors[24][32];
		int teacher = 0;
		size_t tv_n = holt_guard_map_extensions(ext_ptrs, (size_t)ext_n, 1,
		                                        target_vendors, 24, &teacher);
		for (int i = 0; i < v_n && tv_n < 24; i++) {
			int dup = 0;
			for (size_t j = 0; j < tv_n; j++) {
				if (ci_eq(target_vendors[j], vendor_buf[i])) { dup = 1; break; }
			}
			if (!dup) snprintf(target_vendors[tv_n++], 32, "%.31s", vendor_buf[i]);
		}
		free(ext_buf);
		free(vendor_buf);

		unblocked_candidate *cands = calloc((size_t)url_n, sizeof(*cands));
		holt_filter_report *rep = calloc(1, sizeof(*rep));
		if (!cands || !rep) {
			free(url_buf);
			free(cands);
			free(rep);
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}

		size_t valid_n = 0;
		for (int i = 0; i < url_n; i++) {
			holt_filter_req freq;
			memset(&freq, 0, sizeof(freq));
			freq.url = url_buf[i];
			freq.vendor_slug = "all";
			freq.nocache = nocache;
			if (holt_filter_check(h->filters, &freq, rep) != 0) continue;

			unblocked_candidate *c = &cands[valid_n++];
			snprintf(c->url, sizeof(c->url), "%s", rep->canonical_url);
			snprintf(c->host, sizeof(c->host), "%s", rep->host);
			c->total_blocked = rep->blocked_count;
			c->total_checked = rep->total_count;
			c->role_score = rep->role_score;
			if (tv_n == 0) {
				c->blocked_by_target = rep->blocked_count > 0 ? 1 : 0;
			} else {
				for (size_t j = 0; j < rep->result_count; j++) {
					if (rep->results[j].verdict != HOLT_VERDICT_BLOCK) continue;
					for (size_t k = 0; k < tv_n; k++) {
						if (ci_eq(rep->results[j].slug, target_vendors[k])) {
							c->blocked_by_target = 1;
							break;
						}
					}
					if (c->blocked_by_target) break;
				}
			}
		}
		free(url_buf);
		free(rep);

		if (valid_n > 1) qsort(cands, valid_n, sizeof(*cands), cmp_unblocked);
		size_t unblocked_total = 0;
		const char *best_url = "";
		for (size_t i = 0; i < valid_n; i++) {
			if (!cands[i].blocked_by_target) {
				if (unblocked_total == 0) best_url = cands[i].url;
				unblocked_total++;
			}
		}
		if (max_results < 1) max_results = 20;

		const size_t json_cap = 65536;
		char *json = malloc(json_cap);
		if (!json) {
			free(cands);
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		size_t pos = 0;
		int ser_err = 0;
		if (json_append(json, json_cap, &pos, "{\"targetVendors\":[") != 0) ser_err = 1;
		for (size_t i = 0; !ser_err && i < tv_n && pos < 64000; i++) {
			char tv_esc[256];
			holt_json_escape(target_vendors[i], tv_esc, sizeof(tv_esc));
			if (json_append(json, json_cap, &pos, "%s\"%s\"",
			                i == 0 ? "" : ",", tv_esc) != 0) {
				ser_err = 1;
			}
		}
		char best_esc[2048];
		holt_json_escape(best_url, best_esc, sizeof(best_esc));
		if (!ser_err && json_append(json, json_cap, &pos,
		                            "],\"teacherDetected\":%s,\"decoyRecommended\":%s,"
		                            "\"totalCandidates\":%zu,\"unblockedCount\":%zu,"
		                            "\"bestUrl\":\"%s\",\"unblocked\":[",
		                            teacher ? "true" : "false",
		                            teacher ? "true" : "false",
		                            valid_n, unblocked_total, best_esc) != 0) {
			ser_err = 1;
		}
		size_t emitted = 0;
		for (size_t i = 0; !ser_err && i < valid_n && emitted < (size_t)max_results && pos < 63000; i++) {
			if (cands[i].blocked_by_target) continue;
			char url_esc[2048], host_esc[640];
			holt_json_escape(cands[i].url, url_esc, sizeof(url_esc));
			holt_json_escape(cands[i].host, host_esc, sizeof(host_esc));
			if (json_append(json, json_cap, &pos,
			                "%s{\"url\":\"%s\",\"host\":\"%s\",\"blockedByTarget\":false,"
			                "\"totalBlocked\":%zu,\"totalChecked\":%zu,\"roleScore\":%d}",
			                emitted == 0 ? "" : ",",
			                url_esc, host_esc,
			                cands[i].total_blocked, cands[i].total_checked, cands[i].role_score) != 0) {
				ser_err = 1;
			}
			emitted++;
		}
		if (!ser_err && json_append(json, json_cap, &pos, "],\"blocked\":[") != 0) ser_err = 1;
		size_t bemitted = 0;
		for (size_t i = 0; !ser_err && i < valid_n && pos < 63000; i++) {
			if (!cands[i].blocked_by_target) continue;
			char url_esc[2048], host_esc[640];
			holt_json_escape(cands[i].url, url_esc, sizeof(url_esc));
			holt_json_escape(cands[i].host, host_esc, sizeof(host_esc));
			if (json_append(json, json_cap, &pos,
			                "%s{\"url\":\"%s\",\"host\":\"%s\",\"blockedByTarget\":true,"
			                "\"totalBlocked\":%zu,\"totalChecked\":%zu,\"roleScore\":%d}",
			                bemitted == 0 ? "" : ",",
			                url_esc, host_esc,
			                cands[i].total_blocked, cands[i].total_checked, cands[i].role_score) != 0) {
				ser_err = 1;
			}
			bemitted++;
		}
		if (!ser_err && json_append(json, json_cap, &pos, "]}") != 0) ser_err = 1;
		free(cands);
		if (ser_err) {
			free(json);
			holt_http_resp_set_json(resp, 500, "{\"error\":\"serialize failed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, json);
		free(json);
		return 1;
	}
	return 0;
}


static int filter_handle_http_inner(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	const char *path = req->path;
	const char *method = req->method;

	if (strcmp(method, "OPTIONS") == 0) {
		resp->status = 204;
		holt_http_resp_set_body(resp, "", 0);
		return 1;
	}

	if (holt_guard_handle_http(h, req, resp)) return 1;
	if (filter_handle_unblocked_route(h, req, resp)) return 1;

	if (strcmp(path, "/_holt/api/filter/openapi.json") == 0) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char oa[8192];
		size_t oapos = 0;
		for (size_t i = 0; i < sizeof(g_filter_openapi_parts) / sizeof(g_filter_openapi_parts[0]); i++) {
			size_t pl = strlen(g_filter_openapi_parts[i]);
			if (oapos + pl < sizeof(oa)) {
				memcpy(oa + oapos, g_filter_openapi_parts[i], pl);
				oapos += pl;
			}
		}
		oa[oapos] = '\0';
		holt_http_resp_set_json(resp, 200, oa);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/vendors") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char json[32768];
		if (holt_filter_vendors_to_json_for_engine(h->filters, json, sizeof(json)) != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"serialize failed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/extensions") == 0) {
		if (strcmp(method, "GET") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char json[16384];
		if (holt_filter_extensions_to_json(h->filters, json, sizeof(json)) != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"serialize failed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/extensions/install") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (!require_filter_admin(h, req, resp)) return 1;

		char body_str[4096];
		if (!req->body || req->body_len == 0 || req->body_len >= sizeof(body_str)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid request body\"}");
			return 1;
		}
		memcpy(body_str, req->body, req->body_len);
		body_str[req->body_len] = '\0';

		char dir_path[512] = {0};
		char override_id[64] = {0};
		if (holt_json_get_string(body_str, "dirPath", dir_path, sizeof(dir_path)) != 0 ||
		    !dir_path[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"missing dirPath\"}");
			return 1;
		}
		if (holt_json_get_string(body_str, "id", override_id, sizeof(override_id)) != 0) {
			(void)holt_json_get_string(body_str, "overrideId", override_id, sizeof(override_id));
		}

		holt_ext_bridge_ops eops = {0};
		void *eud = NULL;
		int has_ext = 0;
		snapshot_ext_bridge(h->filters, &has_ext, &eops, &eud);
		if (!has_ext || !eops.install_ext) {
			holt_http_resp_set_json(resp, 501, "{\"error\":\"extension runtime unavailable\"}");
			return 1;
		}

		char id_out[33] = {0};
		char err_buf[256] = {0};
		if (eops.install_ext(eud, dir_path, override_id[0] ? override_id : NULL,
		                     id_out, err_buf, sizeof(err_buf)) != 0) {
			char err_esc[520];
			holt_json_escape(err_buf[0] ? err_buf : "install failed", err_esc, sizeof(err_esc));
			char json[640];
			snprintf(json, sizeof(json), "{\"error\":\"%s\"}", err_esc);
			holt_http_resp_set_json(resp, 400, json);
			return 1;
		}
		holt_filter_l1_clear(h->filters);
		char id_esc[72];
		holt_json_escape(id_out, id_esc, sizeof(id_esc));
		char json[160];
		snprintf(json, sizeof(json), "{\"ok\":true,\"id\":\"%s\"}", id_esc);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/extensions/uninstall") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (!require_filter_admin(h, req, resp)) return 1;

		char body_str[1024];
		if (!req->body || req->body_len == 0 || req->body_len >= sizeof(body_str)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid request body\"}");
			return 1;
		}
		memcpy(body_str, req->body, req->body_len);
		body_str[req->body_len] = '\0';

		char ext_id[64] = {0};
		if (holt_json_get_string(body_str, "id", ext_id, sizeof(ext_id)) != 0 || !ext_id[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"missing id\"}");
			return 1;
		}

		holt_ext_bridge_ops eops = {0};
		void *eud = NULL;
		int has_ext = 0;
		snapshot_ext_bridge(h->filters, &has_ext, &eops, &eud);
		if (!has_ext || !eops.uninstall_ext) {
			holt_http_resp_set_json(resp, 501, "{\"error\":\"extension runtime unavailable\"}");
			return 1;
		}
		if (eops.uninstall_ext(eud, ext_id) != 0) {
			holt_http_resp_set_json(resp, 404, "{\"error\":\"extension not found\"}");
			return 1;
		}
		holt_filter_l1_clear(h->filters);
		char id_esc[140];
		holt_json_escape(ext_id, id_esc, sizeof(id_esc));
		char json[200];
		snprintf(json, sizeof(json), "{\"ok\":true,\"id\":\"%s\"}", id_esc);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/extensions/policy") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		if (!require_filter_admin(h, req, resp)) return 1;

		char body_str[8192];
		if (!req->body || req->body_len == 0 || req->body_len >= sizeof(body_str)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid request body\"}");
			return 1;
		}
		memcpy(body_str, req->body, req->body_len);
		body_str[req->body_len] = '\0';

		char ext_id[64] = {0};
		char key[128] = {0};
		char val_json[4096] = {0};
		if (holt_json_get_string(body_str, "id", ext_id, sizeof(ext_id)) != 0 || !ext_id[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"missing id\"}");
			return 1;
		}
		if (holt_json_get_string(body_str, "key", key, sizeof(key)) != 0 || !key[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"missing key\"}");
			return 1;
		}
		if (holt_json_get_string(body_str, "valueJson", val_json, sizeof(val_json)) != 0) {
			if (holt_json_get_string(body_str, "value", val_json, sizeof(val_json)) != 0 ||
			    !val_json[0]) {
				holt_http_resp_set_json(resp, 400, "{\"error\":\"missing valueJson\"}");
				return 1;
			}
		}

		holt_ext_bridge_ops eops = {0};
		void *eud = NULL;
		int has_ext = 0;
		snapshot_ext_bridge(h->filters, &has_ext, &eops, &eud);
		if (!has_ext || !eops.seed_policy) {
			holt_http_resp_set_json(resp, 501, "{\"error\":\"extension runtime unavailable\"}");
			return 1;
		}
		if (eops.seed_policy(eud, ext_id, key, val_json) != 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"policy seed failed\"}");
			return 1;
		}
		holt_filter_l1_clear(h->filters);
		char id_esc[140], key_esc[260];
		holt_json_escape(ext_id, id_esc, sizeof(id_esc));
		holt_json_escape(key, key_esc, sizeof(key_esc));
		char json[512];
		snprintf(json, sizeof(json), "{\"ok\":true,\"id\":\"%s\",\"key\":\"%s\"}", id_esc, key_esc);
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/check") == 0) {
		char url[512] = {0};
		char vendor[64] = {0};
		char format[32] = {0};
		int nocache = 0, showms = 0, expanded = 0, hidden = 0;

		if (strcmp(method, "GET") == 0) {
			if (holt_query_get_param(req->query, "url", url, sizeof(url)) != 1 || !url[0]) {
				holt_http_resp_set_json(resp, 400, "{\"error\":\"missing or invalid url\"}");
				return 1;
			}
			(void)holt_query_get_param(req->query, "vendor", vendor, sizeof(vendor));
			(void)holt_query_get_param(req->query, "format", format, sizeof(format));
			char bval[16];
			if (holt_query_get_param(req->query, "nocache", bval, sizeof(bval)) == 1) {
				(void)holt_parse_bool_str(bval, &nocache);
			}
			if (holt_query_get_param(req->query, "showms", bval, sizeof(bval)) == 1) {
				(void)holt_parse_bool_str(bval, &showms);
			}
			if (holt_query_get_param(req->query, "expanded", bval, sizeof(bval)) == 1) {
				(void)holt_parse_bool_str(bval, &expanded);
			}
			if (holt_query_get_param(req->query, "hidden", bval, sizeof(bval)) == 1) {
				(void)holt_parse_bool_str(bval, &hidden);
			}
		} else if (strcmp(method, "POST") == 0) {
			char body_str[4096];
			if (!req->body || req->body_len == 0 || req->body_len >= sizeof(body_str)) {
				holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid request body\"}");
				return 1;
			}
			memcpy(body_str, req->body, req->body_len);
			body_str[req->body_len] = '\0';

			if (holt_json_get_string(body_str, "url", url, sizeof(url)) != 0 || !url[0]) {
				holt_http_resp_set_json(resp, 400, "{\"error\":\"missing url\"}");
				return 1;
			}
			(void)holt_json_get_string(body_str, "vendor", vendor, sizeof(vendor));
			(void)holt_json_get_string(body_str, "format", format, sizeof(format));
			(void)holt_json_get_bool(body_str, "nocache", &nocache);
			(void)holt_json_get_bool(body_str, "showms", &showms);
			(void)holt_json_get_bool(body_str, "expanded", &expanded);
			(void)holt_json_get_bool(body_str, "hidden", &hidden);
		} else {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}

		if (!filter_ratelimit_check(h->filters, req->client_ip, nocache, 1, resp)) {
			return 1;
		}

		holt_filter_req freq = {
			.url = url,
			.vendor_slug = vendor[0] ? vendor : "all",
			.nocache = nocache,
			.showms = showms,
			.expanded = expanded,
			.hidden = hidden
		};
		holt_filter_report report;
		int check_rc = holt_filter_check(h->filters, &freq, &report);
		if (check_rc == -2) {
			(void)holt_http_resp_set_header(resp, "Retry-After", "1");
			holt_http_resp_set_json(resp, 503, "{\"error\":\"server busy, retry shortly\"}");
			return 1;
		}
		if (check_rc != 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid url or vendor\"}");
			return 1;
		}
		char json[32768];
		int rc = ci_eq(format, "discord")
		             ? holt_filter_report_to_discord_embed_json(&report, json, sizeof(json))
		             : holt_filter_report_to_json(&report, json, sizeof(json));
		if (rc != 0) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"serialize failed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, json);
		return 1;
	}

	if (strcmp(path, "/_holt/api/filter/bulkcheck") == 0) {
		if (strcmp(method, "POST") != 0) {
			holt_http_resp_set_json(resp, 405, "{\"error\":\"method not allowed\"}");
			return 1;
		}
		char body_str[8192];
		if (!req->body || req->body_len == 0 || req->body_len >= sizeof(body_str)) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"invalid request body\"}");
			return 1;
		}
		memcpy(body_str, req->body, req->body_len);
		body_str[req->body_len] = '\0';

		char urls[4096] = {0};
		char format[32] = {0};
		char message_id[64] = {0};
		int64_t page = 1, page_size = 1;
		int nocache = 0, showms = 0, expanded = 0;
		if (holt_json_get_string(body_str, "urls", urls, sizeof(urls)) != 0 || !urls[0]) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"missing urls\"}");
			return 1;
		}
		(void)holt_json_get_string(body_str, "format", format, sizeof(format));
		(void)holt_json_get_string(body_str, "messageId", message_id, sizeof(message_id));
		(void)holt_json_get_int64(body_str, "page", &page);
		(void)holt_json_get_int64(body_str, "pageSize", &page_size);
		(void)holt_json_get_bool(body_str, "nocache", &nocache);
		(void)holt_json_get_bool(body_str, "showms", &showms);
		(void)holt_json_get_bool(body_str, "expanded", &expanded);

		if (page_size > HOLT_FILTER_MAX_BULK_PAGE_SIZE) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"pageSize exceeds maximum of 10\"}");
			return 1;
		}
		size_t nurls = count_bulk_urls(urls, HOLT_FILTER_MAX_BULK_URLS + 1u);
		if (nurls == 0) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"no valid urls\"}");
			return 1;
		}
		if (nurls > HOLT_FILTER_MAX_BULK_URLS) {
			holt_http_resp_set_json(resp, 400, "{\"error\":\"too many urls (max 32)\"}");
			return 1;
		}
		size_t eff_page_size = page_size > 0 ? (size_t)page_size : 1u;
		size_t total_pages = (nurls + eff_page_size - 1u) / eff_page_size;
		size_t eff_page = page > 0 ? (size_t)page : 1u;
		if (eff_page > total_pages) eff_page = total_pages;
		size_t page_start = (eff_page - 1u) * eff_page_size;
		size_t page_end = page_start + eff_page_size;
		if (page_end > nurls) page_end = nurls;
		int rl_cost = (int)(page_end - page_start);
		if (rl_cost < 1) rl_cost = 1;

		if (!filter_ratelimit_check(h->filters, req->client_ip, nocache, rl_cost, resp)) {
			return 1;
		}

		holt_filter_bulk_report *bulk = calloc(1, sizeof(*bulk));
		if (!bulk) {
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		int bulk_rc = holt_filter_bulk_check(h->filters, urls, page > 0 ? (size_t)page : 1,
		                                     page_size > 0 ? (size_t)page_size : 1,
		                                     nocache, showms, expanded, bulk);
		if (bulk_rc == -2) {
			free(bulk);
			(void)holt_http_resp_set_header(resp, "Retry-After", "1");
			holt_http_resp_set_json(resp, 503, "{\"error\":\"server busy, retry shortly\"}");
			return 1;
		}
		if (bulk_rc != 0) {
			free(bulk);
			holt_http_resp_set_json(resp, 400, "{\"error\":\"no valid urls\"}");
			return 1;
		}
		char *json = malloc(65536);
		if (!json) {
			free(bulk);
			holt_http_resp_set_json(resp, 500, "{\"error\":\"out of memory\"}");
			return 1;
		}
		int rc = ci_eq(format, "discord")
		             ? holt_filter_bulk_to_discord_embed_json(
		                   bulk, message_id[0] ? message_id : NULL, json, 65536)
		             : holt_filter_bulk_to_json(bulk, json, 65536);
		free(bulk);
		if (rc != 0) {
			free(json);
			holt_http_resp_set_json(resp, 500, "{\"error\":\"serialize failed\"}");
			return 1;
		}
		holt_http_resp_set_json(resp, 200, json);
		free(json);
		return 1;
	}

	return 0;
}

int holt_filter_handle_http(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp) {
	if (!h || !h->filters || !req || !req->path || !req->method) return 0;
	int handled = filter_handle_http_inner(h, req, resp);
	if (handled) {
		add_filter_cors(resp);
	}
	return handled;
}
