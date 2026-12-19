/*
 * Block-page and challenge detection for filter vendor probes.
 *
 * A probe that fetches a page through a school filter has three honest answers:
 * the vendor blocked it, the vendor let it through, or the probe could not tell
 * (a captcha wall, a network failure, an upstream error). The third case must
 * never read as clean, because "clean" is a positive claim about the vendor's
 * policy and a broken probe has no such claim to make.
 *
 * The vendor block pages and block markers are taken from Civil's
 * misc/filterProbe/probeData.json so both projects read the same corpus.
 */
#include "holt/filter_block_detect.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

typedef struct {
	const char *slug;
	const char *display;
	const char *const *block_pages;
	size_t block_page_count;
	const char *const *markers;
	size_t marker_count;
} block_vendor;

/* Block page hosts and paths per vendor, generated from Civil's
 * misc/filterProbe/probeData.json so both projects read one corpus.
 * Markers are stored lowercased because matching lowercases the haystack
 * with ASCII tolower(); non-ASCII markers are pre-lowercased here, at
 * generation time, so their bytes can still match. A trailing slash on a
 * host means "that host and any path under it". A vendor with no pages or
 * no markers carries a single NULL entry, which the loops skip. */
static const char *const gg_pages[] = {
	"blocked.goguardian.com/",
	"chrome-extension:x3/x3-block.html",
};
static const char *const gg_markers[] = {
	"page blocked by school admin",
	"this page has been blocked by your school",
	"page blocked by your school",
	"all attempts are logged.",
};

static const char *const prisma_pages[] = {
	"chrome-extension:block.html",
};
static const char *const prisma_markers[] = {
	NULL,
};

static const char *const dyknow_pages[] = {
	"studentontask.com/",
};
static const char *const dyknow_markers[] = {
	NULL,
};

static const char *const gopherbuddy_pages[] = {
	NULL,
};
static const char *const gopherbuddy_markers[] = {
	NULL,
};

static const char *const classlink_pages[] = {
	NULL,
};
static const char *const classlink_markers[] = {
	NULL,
};

static const char *const aristotle_pages[] = {
	"chrome-extension:blocked.html",
};
static const char *const aristotle_markers[] = {
	"the website you are attempting to reach has been blocked",
	"cannot be reached while a block-by-default policy is in place",
	"internet browsing is currently restricted.",
};

static const char *const blocksi_pages[] = {
	"chrome-extension:blockPage.html",
};
static const char *const blocksi_markers[] = {
	"blocksi | access denied",
	"blocked by youtube keyword filter",
	"blocked by blocksi web chat policy",
	"blocked by the school\xe2\x80\x99s keyword filter list",
	"access blocked due to general access time restrictions",
	"access blocked due to bedtime restrictions",
};

static const char *const cisco_pages[] = {
	"block.opendns.com/",
	"chrome-extension:blocked.html",
};
static const char *const cisco_markers[] = {
	"this site is blocked due to content filtering.",
	"this site was blocked due to the following categories:",
	"block page id",
	"this site is blocked due to a security threat.",
	"security threat detected and blocked",
	"has been blocked to prevent an attack on",
};

static const char *const ck_pages[] = {
	"wh.contentkeeper.net/",
};
static const char *const ck_markers[] = {
	"contentkeeper content filtering",
};

static const char *const fortiguard_pages[] = {
	"chrome-extension:block.html",
	"chrome-extension:blocked_page.htm",
	"chrome-extension:blocked_page_FGD_down.htm",
	"chrome-extension:blocksearch.html",
	"chrome-extension:blockvideo.html",
};
static const char *const fortiguard_markers[] = {
	"web page blocked!",
	"administrator has blocked this category",
	"has been configured to block unknown urls",
	"the fortiguard url rating service is inaccessible",
};

static const char *const hapara_pages[] = {
	"chrome-extension:blocked.html",
	"chrome-extension:blocked_urls.html",
};
static const char *const hapara_markers[] = {
	"hapara highlights extension - blocked",
	"are you in the right place for learning?",
	"there may be a better site to visit for now.",
	"your browsing is guided by",
	"this page contains blocked content",
};

static const char *const iboss_pages[] = {
	"ibosscloud.com/syncCustomBranding/block_page/",
	"ibossgov.com/syncCustomBranding/block_page/",
	"chrome-extension:restricted.html",
};
static const char *const iboss_markers[] = {
	"page restricted",
	"access to the requested site has been restricted.",
	"group number:",
};

static const char *const impero_pages[] = {
	"chrome-extension:blocked.html",
};
static const char *const impero_markers[] = {
	"ask your teacher to whitelist the site",
};

static const char *const imtlazarus_pages[] = {
	"chrome-extension:internettimelock.html",
	"chrome-extension:limittimelock.html",
	"chrome-extension:screentimelock.html",
};
static const char *const imtlazarus_markers[] = {
	"tiempo de internet excedido",
	"l\xc3\xadmite horario excedido",
};

static const char *const interclass_pages[] = {
	"chrome-extension:message-page.html",
};
static const char *const interclass_markers[] = {
	"\xe3\x83\x9a\xe3\x83\xbc\xe3\x82\xb8\xe3\x81\x8c\xe3\x83\x96\xe3\x83\xad\xe3\x83\x83\xe3\x82\xaf\xe3\x81\x95\xe3\x82\x8c\xe3\x81\xa6\xe3\x81\x84\xe3\x81\xbe\xe3\x81\x99",
	"\xe3\x81\x93\xe3\x81\xaeweb\xe3\x82\xb5\xe3\x82\xa4\xe3\x83\x88\xe3\x81\xb8\xe3\x81\xae\xe3\x82\xa2\xe3\x82\xaf\xe3\x82\xbb\xe3\x82\xb9\xe3\x81\xaf\xe5\x88\xb6\xe9\x99\x90\xe3\x81\x95\xe3\x82\x8c\xe3\x81\xa6\xe3\x81\x84\xe3\x81\xbe\xe3\x81\x99\xe3\x80\x82",
	"\xe5\x88\xa9\xe7\x94\xa8\xe6\x99\x82\xe9\x96\x93\xe3\x81\x8c\xe5\x88\xb6\xe9\x99\x90\xe3\x81\xab\xe9\x81\x94\xe3\x81\x97\xe3\x81\xbe\xe3\x81\x97\xe3\x81\x9f\xe3\x80\x82",
};

static const char *const lanschool_pages[] = {
	"chrome-extension:blocked.html",
};
static const char *const lanschool_markers[] = {
	"the requested website is blocked.",
	"all websites are currently blocked.",
	"browse by ip address is blocked",
};

static const char *const lightspeed_pages[] = {
	"blocked.lsfilter.com/",
	"block.lsclassroom.com/",
	"lsrelay-config-production.s3.amazonaws.com/",
	"chrome-extension:block_screen.html",
};
static const char *const lightspeed_markers[] = {
	"lightspeed systems - dns cloud filter",
	"your teacher has blocked this website for now",
	"your access to the internet has been suspended for",
	"minutes for repeatedly attempting to visit blocked websites",
	"it is on a custom block list",
	"internet access has been disabled on this device",
};

static const char *const linewize_pages[] = {
	"linewize.net/blocked",
	"chrome-extension:default-blocked.html",
	"chrome-extension:block-page-ctiru.html",
	"chrome-extension:block-page-iwf.html",
};
static const char *const linewize_markers[] = {
	"has been blocked by your school",
	"the linewize team",
	"terrorist content identified through ctiru safeguards",
	"indecent images of children as identified by the internet watch foundation",
};

static const char *const loilo_pages[] = {
	"chrome-extension:blocked.html",
	"chrome-extension:blocked_night.html",
};
static const char *const loilo_markers[] = {
	"web\xe3\x83\x95\xe3\x82\xa3\xe3\x83\xab\xe3\x82\xbf\xe3\x81\xab\xe3\x82\x88\xe3\x82\x8a\xe3\x83\x96\xe3\x83\xad\xe3\x83\x83\xe3\x82\xaf\xe3\x81\x95\xe3\x82\x8c\xe3\x81\xbe\xe3\x81\x97\xe3\x81\x9f",
};

static const char *const mobileguardian_pages[] = {
	"chrome-extension:block.html",
};
static const char *const mobileguardian_markers[] = {
	"request access to this site",
	"due to the device not having an internet connection",
};

static const char *const netsupport_pages[] = {
	"chrome-extension:weblock.html",
	"chrome-extension:ApprovedWebList.htm",
};
static const char *const netsupport_markers[] = {
	"click internet button for a list of approved web sites",
};

static const char *const securly_pages[] = {
	"securly.com/blocked",
	"chrome-extension:blocking/block.html",
	"chrome-extension:blocking/screenlock.html",
};
static const char *const securly_markers[] = {
	"looks like this page isn't allowed",
	"for explanation of blocking details",
	"blocked by category",
	"site is in policy block list",
	"show more information about the blocked site",
	"this site has been blocked by a teacher",
	"this site has been blocked by the administrator",
	"this site is not available during site lock",
	"this content has been blocked by your administrator",
};

#define VENDOR(slug, disp, pages, markers) \
	{ slug, disp, pages, sizeof(pages) / sizeof(pages[0]), markers, sizeof(markers) / sizeof(markers[0]) }

static const block_vendor g_block_vendors[] = {
	VENDOR("goguardian", "GoGuardian", gg_pages, gg_markers),
	VENDOR("prisma", "Prisma Browser", prisma_pages, prisma_markers),
	VENDOR("dyknow", "Dyknow Cloud", dyknow_pages, dyknow_markers),
	VENDOR("gopherbuddy", "Gopher Buddy", gopherbuddy_pages, gopherbuddy_markers),
	VENDOR("classlink", "ClassLink", classlink_pages, classlink_markers),
	VENDOR("aristotle", "Aristotle K12", aristotle_pages, aristotle_markers),
	VENDOR("blocksi", "Blocksi", blocksi_pages, blocksi_markers),
	VENDOR("cisco", "Cisco Umbrella", cisco_pages, cisco_markers),
	VENDOR("contentkeeper", "ContentKeeper", ck_pages, ck_markers),
	VENDOR("fortiguard", "FortiGuard", fortiguard_pages, fortiguard_markers),
	VENDOR("hapara", "Hapara", hapara_pages, hapara_markers),
	VENDOR("iboss", "iboss", iboss_pages, iboss_markers),
	VENDOR("impero", "Impero", impero_pages, impero_markers),
	VENDOR("imtlazarus", "IMTLazarus", imtlazarus_pages, imtlazarus_markers),
	VENDOR("interclass", "InterCLASS", interclass_pages, interclass_markers),
	VENDOR("lanschool", "LanSchool", lanschool_pages, lanschool_markers),
	VENDOR("lightspeed", "Lightspeed", lightspeed_pages, lightspeed_markers),
	VENDOR("linewize", "Linewize", linewize_pages, linewize_markers),
	VENDOR("loilo", "LoiLo", loilo_pages, loilo_markers),
	VENDOR("mobileguardian", "Mobile Guardian", mobileguardian_pages, mobileguardian_markers),
	VENDOR("netsupport", "NetSupport", netsupport_pages, netsupport_markers),
	VENDOR("securly", "Securly", securly_pages, securly_markers),
};

#define BLOCK_VENDOR_COUNT (sizeof(g_block_vendors) / sizeof(g_block_vendors[0]))

/* Third-party bot walls. Every entry names a specific widget or its vendor, so
 * a page that merely mentions captcha in prose does not match. None of the 22
 * school filters in the corpus serve one: their interstitials are plain block
 * pages carrying a continuation button, which filter_settle.c clicks through. */
static const char *const g_challenge_markers[] = {
	"recaptcha",
	"g-recaptcha",
	"hcaptcha",
	"h-captcha",
	"turnstile",
	"cf-challenge",
	"cf_chl",
	"challenges.cloudflare.com",
	"px-captcha",
	"funcaptcha",
	"arkoselabs",
	"geetest",
	"datadome",
	"perimeterx",
};

#define CHALLENGE_MARKER_COUNT \
	(sizeof(g_challenge_markers) / sizeof(g_challenge_markers[0]))

static const block_vendor *find_vendor(const char *slug) {
	if (!slug || !slug[0]) return NULL;
	for (size_t i = 0; i < BLOCK_VENDOR_COUNT; i++) {
		if (strcmp(g_block_vendors[i].slug, slug) == 0) return &g_block_vendors[i];
	}
	return NULL;
}

static void lower_copy(const char *src, size_t len, char *dst, size_t cap) {
	size_t n = len < cap - 1u ? len : cap - 1u;
	for (size_t i = 0; i < n; i++) {
		dst[i] = (char)tolower((unsigned char)src[i]);
	}
	dst[n] = '\0';
}

static int contains_ci(const char *hay_lower, const char *needle_lower) {
	return needle_lower[0] && strstr(hay_lower, needle_lower) != NULL;
}

int holt_block_detect_is_challenge(const char *body, size_t len) {
	if (!body || len == 0) return 0;
	char lower[8192];
	lower_copy(body, len, lower, sizeof(lower));
	for (size_t i = 0; i < CHALLENGE_MARKER_COUNT; i++) {
		if (contains_ci(lower, g_challenge_markers[i])) return 1;
	}
	return 0;
}

static void set_label(char *out_label, size_t label_cap, const char *text) {
	if (!out_label || label_cap == 0) return;
	snprintf(out_label, label_cap, "%s", text);
}

/* A block page entry is either an extension page ("chrome-extension:file") or a
 * host with an optional path prefix. A host entry matches that host and any
 * subdomain of it, with the path under it when a path is given. */
static int block_page_matches(const char *page, const char *url) {
	if (!page || !url || !page[0] || !url[0]) return 0;

	if (strncmp(page, "chrome-extension:", 17) == 0) {
		/* A real extension URL is chrome-extension://<id>/<path>, so the
		 * table entry's file has to be matched against the tail of the path,
		 * not against the bytes right after the scheme. Any extension id is
		 * accepted: holt has no runtime id to narrow to, so a block page
		 * served under a different id than the one Civil observed still
		 * counts. Locale folders before the filename are allowed, which is
		 * what matching the "/<file>" suffix gives. */
		const char *want = page + 17;
		if (!want[0]) return 0;
		if (strncmp(url, "chrome-extension://", 19) != 0) return 0;

		const char *path = strchr(url + 19, '/');
		if (!path) return 0;

		/* The entry may carry a subpath ("x3/x3-block.html") or a bare
		 * filename ("blocked.html"); both must sit at the end of the path. */
		size_t want_len = strlen(want);
		size_t path_len = strlen(path);
		if (path_len < want_len + 1u) return 0;
		if (path[path_len - want_len - 1u] != '/') return 0;
		return strcmp(path + path_len - want_len, want) == 0;
	}

	/* Host and optional path prefix. */
	char host[256] = { 0 };
	const char *rest = url;
	if (strncmp(url, "http://", 7) == 0) rest = url + 7;
	else if (strncmp(url, "https://", 8) == 0) rest = url + 8;

	const char *slash = strchr(rest, '/');
	const char *query = strchr(rest, '?');
	size_t host_len;
	if (slash && query) host_len = (size_t)((slash < query ? slash : query) - rest);
	else if (slash) host_len = (size_t)(slash - rest);
	else if (query) host_len = (size_t)(query - rest);
	else host_len = strlen(rest);
	if (host_len >= sizeof(host)) host_len = sizeof(host) - 1u;
	memcpy(host, rest, host_len);
	host[host_len] = '\0';

	/* Lowercase for the comparison. */
	char host_lc[256];
	lower_copy(host, host_len, host_lc, sizeof(host_lc));

	char page_lc[256];
	lower_copy(page, strlen(page), page_lc, sizeof(page_lc));

	/* The page entry may itself carry a path. */
	const char *page_slash = strchr(page_lc, '/');
	char page_host[256] = { 0 };
	size_t page_host_len = page_slash ? (size_t)(page_slash - page_lc) : strlen(page_lc);
	if (page_host_len >= sizeof(page_host)) page_host_len = sizeof(page_host) - 1u;
	memcpy(page_host, page_lc, page_host_len);
	page_host[page_host_len] = '\0';

	/* Host must match exactly or be a subdomain of the page host. */
	int host_ok = 0;
	size_t hl = strlen(host_lc);
	size_t phl = strlen(page_host);
	if (hl == phl) {
		host_ok = strcmp(host_lc, page_host) == 0;
	} else if (hl > phl && host_lc[hl - phl - 1u] == '.') {
		host_ok = strcmp(host_lc + hl - phl, page_host) == 0;
	}
	if (!host_ok) return 0;

	if (!page_slash) return 1;

	/* A path was given, so the URL must carry it under the host. */
	const char *path = rest + host_len;
	if (*path != '/') path = "";
	return strncmp(path, page_slash, strlen(page_slash)) == 0;
}

holt_block_detect_kind holt_block_detect_classify_url(const char *vendor_slug,
                                                       const char *url,
                                                       char *out_label, size_t label_cap) {
	if (out_label && label_cap > 0) out_label[0] = '\0';
	if (!url || !url[0]) return HOLT_BLOCK_DETECT_CLEAN;

	const block_vendor *v = find_vendor(vendor_slug);
	if (!v) return HOLT_BLOCK_DETECT_CLEAN;

	for (size_t i = 0; i < v->block_page_count; i++) {
		/* A vendor with no block pages carries a single NULL entry. */
		if (!v->block_pages[i]) break;
		if (block_page_matches(v->block_pages[i], url)) {
			char label[128];
			snprintf(label, sizeof(label), "Blocked by %s", v->display);
			set_label(out_label, label_cap, label);
			return HOLT_BLOCK_DETECT_BLOCK;
		}
	}
	return HOLT_BLOCK_DETECT_CLEAN;
}

holt_block_detect_kind holt_block_detect_classify(const char *vendor_slug,
                                                  const char *body, size_t len,
                                                  char *out_label, size_t label_cap) {
	if (out_label && label_cap > 0) out_label[0] = '\0';
	if (!body || len == 0) return HOLT_BLOCK_DETECT_CLEAN;

	char lower[16384];
	lower_copy(body, len, lower, sizeof(lower));

	/* A vendor's own block text is the direct evidence, so it is checked before
	 * a bot wall. A wall sitting on the same page does not weaken a block the
	 * vendor has already stated. */
	const block_vendor *v = find_vendor(vendor_slug);
	if (v) {
		for (size_t i = 0; i < v->marker_count; i++) {
			/* A vendor with no markers carries a single NULL entry. */
			if (!v->markers[i]) break;
			char marker_lc[512];
			lower_copy(v->markers[i], strlen(v->markers[i]), marker_lc, sizeof(marker_lc));
			if (contains_ci(lower, marker_lc)) {
				char label[128];
				snprintf(label, sizeof(label), "Blocked by %s", v->display);
				set_label(out_label, label_cap, label);
				return HOLT_BLOCK_DETECT_BLOCK;
			}
		}
	} else {
		/* No vendor named, so every vendor's markers count. */
		for (size_t i = 0; i < BLOCK_VENDOR_COUNT; i++) {
			for (size_t j = 0; j < g_block_vendors[i].marker_count; j++) {
				if (!g_block_vendors[i].markers[j]) break;
				char marker_lc[512];
				lower_copy(g_block_vendors[i].markers[j],
				           strlen(g_block_vendors[i].markers[j]), marker_lc,
				           sizeof(marker_lc));
				if (contains_ci(lower, marker_lc)) {
					char label[128];
					snprintf(label, sizeof(label), "Blocked by %s",
					         g_block_vendors[i].display);
					set_label(out_label, label_cap, label);
					return HOLT_BLOCK_DETECT_BLOCK;
				}
			}
		}
	}

	/* No block text, so a bot wall is the only thing left to report. It is
	 * neither a block nor a pass: the probe could not read the vendor's policy. */
	if (holt_block_detect_is_challenge(body, len)) {
		set_label(out_label, label_cap, "Challenge page");
		return HOLT_BLOCK_DETECT_CHALLENGE;
	}
	return HOLT_BLOCK_DETECT_CLEAN;
}

holt_block_detect_kind holt_block_detect_inspect(const char *vendor_slug,
                                                 const char *final_url,
                                                 const char *body, size_t len,
                                                 const char *fetch_error,
                                                 char *out_label, size_t label_cap) {
	if (out_label && label_cap > 0) out_label[0] = '\0';

	/* A fetch that failed proves nothing about the vendor, so it never reads as
	 * clean. The reason is carried in the label. */
	if (fetch_error && fetch_error[0]) {
		char label[160];
		snprintf(label, sizeof(label), "Probe error: %s", fetch_error);
		set_label(out_label, label_cap, label);
		return HOLT_BLOCK_DETECT_CHALLENGE;
	}

	/* The vendor's own block page is the direct evidence, so it is checked
	 * before the body markers. */
	holt_block_detect_kind url_kind =
		holt_block_detect_classify_url(vendor_slug, final_url, out_label, label_cap);
	if (url_kind == HOLT_BLOCK_DETECT_BLOCK) return url_kind;

	return holt_block_detect_classify(vendor_slug, body, len, out_label, label_cap);
}

size_t holt_block_detect_vendor_count(void) {
	return BLOCK_VENDOR_COUNT;
}

const char *holt_block_detect_vendor_slug(size_t index) {
	if (index >= BLOCK_VENDOR_COUNT) return NULL;
	return g_block_vendors[index].slug;
}
