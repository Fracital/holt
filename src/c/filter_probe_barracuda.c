/*
 * src/c/filter_probe_barracuda.c - Barracuda Central web reputation probe.
 *
 * Endpoint:
 *   POST https://www.barracudacentral.org/lookups/lookup-reputation
 *   Form body: lookup_entry=<host>&cid=&submit=Check+Reputation
 *   Header: Referer: https://www.barracudacentral.org/lookups/lookup-reputation
 *
 * Response shape (observed live 2026-12-20, ~7608 bytes, HTTP 200):
 *   <p class="success-message">
 *     The domain name <strong>porn.com</strong> is not listed on Barracuda's Intent Block List.<br>
 *     The domain name <strong>porn.com</strong> was found under the following categories:
 *     <strong>pornography</strong>
 *   </p>
 *
 * Uncategorized domains return:
 *   <p class="failure-message">
 *     The domain name <strong>...</strong> is not listed on Barracuda's Intent Block List.<br>
 *     The domain <strong>...</strong> does not exist in our WebFilter content database. ...
 *   </p>
 *
 * Note: Normal HTTP 200 responses include a <script> block defining RecaptchaOptions even
 * when no challenge is shown, so captcha detection only triggers when neither
 * success-message nor failure-message is present.
 *
 * Verdict rules:
 *   1. Intent Block List is authoritative: if listed on Barracuda's Intent Block List,
 *      verdict is HOLT_VERDICT_BLOCK. Category is the extracted category string if present,
 *      otherwise "Intent Block List".
 *   2. Otherwise, if one or more categories are found under "found under the following
 *      categories:", verdict is HOLT_VERDICT_BLOCK when any category matches the blocked
 *      set (pornography, gambling, malware, phishing, proxy avoidance, etc.), and
 *      HOLT_VERDICT_ALLOW for benign categories (computing-technology, social-networking,
 *      information-security, etc.).
 *   3. Otherwise (not on Intent Block List and no category present, e.g. absent from the
 *      WebFilter content database), verdict is HOLT_VERDICT_UNKNOWN with category
 *      "Uncategorized".
 */
#include "filter_probe_barracuda.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define BC_CONNECT_TIMEOUT_MS 2000L
#define BC_HTTP_TIMEOUT_MS    4000L
#define BC_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

/* Case-insensitive substring search over a bounded buffer (may contain no NUL). */
static const char *bc_strcasestr_n(const char *hay, size_t hay_len, const char *needle) {
	if (!hay || !needle) return NULL;
	size_t nlen = strlen(needle);
	if (nlen == 0) return hay;
	if (nlen > hay_len) return NULL;

	size_t last = hay_len - nlen;
	for (size_t i = 0; i <= last; i++) {
		size_t j = 0;
		while (j < nlen &&
		       tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) {
			j++;
		}
		if (j == nlen) return hay + i;
	}
	return NULL;
}

static size_t bc_trim_copy(char *dst, size_t cap, const char *src, size_t len) {
	if (cap == 0) return 0;
	while (len > 0 && isspace((unsigned char)*src)) {
		src++;
		len--;
	}
	while (len > 0 && isspace((unsigned char)src[len - 1u])) {
		len--;
	}
	if (len >= cap) len = cap - 1u;
	if (len > 0) memcpy(dst, src, len);
	dst[len] = '\0';
	return len;
}

/* Locate the inner content of an element whose class attribute equals class_name
 * (e.g. <p class="success-message">...</p> or <div class="success-message">...</div>). */
static int bc_extract_message_block(const char *body, size_t len, const char *class_name,
                                    const char **inner_out, size_t *inner_len_out) {
	const char *pos = body;
	size_t rem = len;
	size_t clen = strlen(class_name);

	while (rem > 0) {
		const char *attr = bc_strcasestr_n(pos, rem, "class=");
		if (!attr) return -1;

		const char *val = attr + 6;
		size_t after_len = len - (size_t)(val - body);
		if (after_len == 0) return -1;

		char quote = '\0';
		if (*val == '"' || *val == '\'') {
			quote = *val;
			val++;
			after_len--;
		}

		int matched = 0;
		if (after_len >= clen) {
			size_t i = 0;
			while (i < clen &&
			       tolower((unsigned char)val[i]) == tolower((unsigned char)class_name[i])) {
				i++;
			}
			if (i == clen) {
				if (quote != '\0') {
					matched = (after_len > clen &&
					           (val[clen] == quote || isspace((unsigned char)val[clen])));
				} else {
					matched = (after_len == clen || val[clen] == '>' ||
					           isspace((unsigned char)val[clen]));
				}
			}
		}

		if (!matched) {
			pos = val;
			rem = after_len;
			continue;
		}

		/* Advance to the closing '>' of the opening tag. */
		const char *gt = memchr(val, '>', after_len);
		if (!gt) return -1;

		const char *inner = gt + 1;
		size_t inner_avail = len - (size_t)(inner - body);

		/* Stop at the closing </p> or </div> tag. */
		const char *end_p = bc_strcasestr_n(inner, inner_avail, "</p");
		const char *end_div = bc_strcasestr_n(inner, inner_avail, "</div");
		const char *end = NULL;
		if (end_p && end_div) {
			end = (end_p < end_div) ? end_p : end_div;
		} else {
			end = end_p ? end_p : end_div;
		}
		if (!end) end = inner + inner_avail;

		*inner_out = inner;
		*inner_len_out = (size_t)(end - inner);
		return 0;
	}
	return -1;
}

static int bc_is_blocked_category(const char *cat) {
	/* Verified against Barracuda Central's live /report/website-category/<host> select
	 * vocabulary (57 official slugs across 7 optgroups) and live lookup-reputation responses
	 * (which also emit extended slugs such as pornography, gambling-related, proxy-utilities). */
	static const char *const k_blocked[] = {
		/* Destructive optgroup */
		"criminal-activity",
		"hacking",
		"illegal-drugs",
		"intolerance-hate",
		"hate-and-intolerance",
		"phishing-fraud",
		"phishing-and-fraud",
		"phishing",
		"tasteless-offensive",
		"terrorism",
		"violence",
		"weapons",
		/* Sexual optgroup + live slugs */
		"adult",
		"adults-only",
		"intimate-apparel-swimsuit",
		"lingerie-and-swimsuits",
		"nudity",
		"explicit-art",
		"porn",
		"pornography",
		"sex",
		/* Gambling + live slugs */
		"gambling",
		"gambling-related",
		/* Proxies, P2P, and malware + live slugs */
		"proxies",
		"proxy-utilities",
		"proxy-avoidance-and-anonymizers",
		"anonymizers",
		"peer-to-peer",
		"spyware",
		"spyware-and-malware",
		"malware",
		"botnets",
		"spam-urls",
		"suspicious",
		/* Restricted leisure */
		"alcohol-tobacco",
		"alcohol-and-tobacco",
		"personals-dating",
	};

	char norm[128];
	size_t n = bc_trim_copy(norm, sizeof(norm), cat, strlen(cat));
	if (n == 0) return 0;
	for (size_t i = 0; i < n; i++) {
		norm[i] = (char)tolower((unsigned char)norm[i]);
	}

	size_t count = sizeof(k_blocked) / sizeof(k_blocked[0]);
	for (size_t i = 0; i < count; i++) {
		if (strcmp(norm, k_blocked[i]) == 0) return 1;
	}
	return 0;
}

static int bc_ci_eq(const char *a, const char *b) {
	if (!a || !b) return 0;
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static void bc_normalize_category(const char *raw, char *out, size_t cap) {
	if (!out || cap == 0) return;
	if (!raw || !raw[0]) {
		out[0] = '\0';
		return;
	}
	static const struct {
		const char *slug;
		const char *label;
	} k_map[] = {
		{ "search-engines-portals", "Search Engines & Portals" },
		{ "game-playing-game-media", "Game Playing & Game Media" },
		{ "computing-technology", "Computing & Technology" },
		{ "social-networking", "Social Networking" },
		{ "information-security", "Information Security" },
		{ "forums-newsgroups", "Forums & Newsgroups" },
		{ "education-reference", "Education & Reference" },
		{ "proxy-utilities", "Proxy Utilities" },
		{ "proxy-avoidance-and-anonymizers", "Proxy Avoidance & Anonymizers" },
		{ "gambling-related", "Gambling Related" },
		{ "alcohol-tobacco", "Alcohol & Tobacco" },
		{ "alcohol-and-tobacco", "Alcohol & Tobacco" },
		{ "personals-dating", "Personals & Dating" },
		{ "criminal-activity", "Criminal Activity" },
		{ "intolerance-hate", "Intolerance & Hate" },
		{ "hate-and-intolerance", "Hate & Intolerance" },
		{ "phishing-fraud", "Phishing & Fraud" },
		{ "phishing-and-fraud", "Phishing & Fraud" },
		{ "tasteless-offensive", "Tasteless & Offensive" },
		{ "illegal-drugs", "Illegal Drugs" },
		{ "adults-only", "Adults Only" },
		{ "intimate-apparel-swimsuit", "Intimate Apparel & Swimsuit" },
		{ "lingerie-and-swimsuits", "Lingerie & Swimsuits" },
		{ "explicit-art", "Explicit Art" },
		{ "peer-to-peer", "Peer to Peer" },
		{ "spyware-and-malware", "Spyware & Malware" },
		{ "spam-urls", "Spam URLs" },
		{ "news-media", "News & Media" },
		{ "entertainment-arts", "Entertainment & Arts" },
		{ "business-economy", "Business & Economy" },
		{ "health-medicine", "Health & Medicine" },
		{ "sports-recreation", "Sports & Recreation" },
		{ "shopping-auctions", "Shopping & Auctions" },
		{ "travel-transportation", "Travel & Transportation" },
		{ "government-law", "Government & Law" },
		{ "finance-banking", "Finance & Banking" },
		{ "web-based-email", "Web-Based Email" },
		{ "streaming-media", "Streaming Media" },
		{ "online-storage", "Online Storage" },
		{ "instant-messaging", "Instant Messaging" },
		{ "file-sharing", "File Sharing" },
		{ "advertising-pop-ups", "Advertising & Pop-Ups" },
		{ "content-delivery", "Content Delivery" },
		{ "job-search-careers", "Job Search & Careers" },
		{ "religion-beliefs", "Religion & Beliefs" },
		{ "real-estate", "Real Estate" },
		{ "chat-messaging", "Chat & Messaging" },
		{ "humor-comics", "Humor & Comics" },
		{ "personal-sites-blogs", "Personal Sites & Blogs" },
		{ "society-lifestyle", "Society & Lifestyle" },
		{ "kids-teens", "Kids & Teens" },
		{ "reference-tools", "Reference & Tools" },
		{ "science-environment", "Science & Environment" },
		{ "web-hosting", "Web Hosting" },
		{ "dynamic-dns", "Dynamic DNS" },
		{ "parked-domains", "Parked Domains" },
		{ "newly-registered-domains", "Newly Registered Domains" },
		{ "ai-machine-learning", "AI & Machine Learning" },
		{ "porn", "Pornography" },
		{ "pornography", "Pornography" },
		{ "gambling", "Gambling" },
		{ "malware", "Malware" },
		{ "phishing", "Phishing" },
		{ "terrorism", "Terrorism" },
		{ "violence", "Violence" },
		{ "weapons", "Weapons" },
		{ "hacking", "Hacking" },
		{ "nudity", "Nudity" },
		{ "sex", "Sex" },
		{ "adult", "Adult" },
		{ "proxies", "Proxies" },
		{ "anonymizers", "Anonymizers" },
		{ "spyware", "Spyware" },
		{ "botnets", "Botnets" },
		{ "suspicious", "Suspicious" },
	};
	for (size_t i = 0; i < sizeof(k_map) / sizeof(k_map[0]); i++) {
		if (bc_ci_eq(raw, k_map[i].slug)) {
			snprintf(out, cap, "%s", k_map[i].label);
			return;
		}
	}
	/* Title-case fallback for unmapped hyphenated slugs. */
	size_t o = 0;
	int cap_next = 1;
	for (const unsigned char *p = (const unsigned char *)raw; *p && o + 1u < cap; p++) {
		unsigned char c = *p;
		if (c == '-' || c == '_' || isspace(c)) {
			if (o > 0 && out[o - 1u] != ' ') {
				out[o++] = ' ';
			}
			cap_next = 1;
		} else {
			out[o++] = cap_next ? (char)toupper(c) : (char)tolower(c);
			cap_next = 0;
		}
	}
	while (o > 0 && out[o - 1u] == ' ') o--;
	out[o] = '\0';
}

/* Extract all <strong>category</strong> entries following the category heading.
 * Returns the number of categories extracted, and writes comma-separated names to out. */
static size_t bc_extract_categories(const char *msg, size_t msg_len, char *out, size_t out_cap,
                                    int *any_blocked_out) {
	out[0] = '\0';
	*any_blocked_out = 0;

	const char *marker = bc_strcasestr_n(msg, msg_len, "found under the following categories:");
	if (!marker) return 0;

	const char *pos = marker + strlen("found under the following categories:");
	size_t rem = msg_len - (size_t)(pos - msg);
	size_t used = 0;
	size_t count = 0;

	while (rem > 0) {
		const char *open = bc_strcasestr_n(pos, rem, "<strong>");
		if (!open) break;
		const char *cat_start = open + 8;
		size_t after_open = msg_len - (size_t)(cat_start - msg);
		const char *close = bc_strcasestr_n(cat_start, after_open, "</strong>");
		if (!close) break;

		char cat[128];
		size_t clen = bc_trim_copy(cat, sizeof(cat), cat_start, (size_t)(close - cat_start));
		if (clen > 0) {
			if (bc_is_blocked_category(cat)) {
				*any_blocked_out = 1;
			}
			char norm_cat[128];
			bc_normalize_category(cat, norm_cat, sizeof(norm_cat));
			size_t nlen = strlen(norm_cat);
			if (count > 0 && used + 2u < out_cap) {
				out[used++] = ',';
				out[used++] = ' ';
			}
			size_t copy = nlen;
			if (used + copy >= out_cap) copy = (out_cap > used + 1u) ? (out_cap - used - 1u) : 0u;
			if (copy > 0) {
				memcpy(out + used, norm_cat, copy);
				used += copy;
			}
			out[used] = '\0';
			count++;
		}

		pos = close + 9;
		rem = msg_len - (size_t)(pos - msg);
	}

	return count;
}

int holt_fp_barracuda_parse_response(const char *body, size_t len, holt_filter_result *out) {
	if (!body || len == 0 || !out) return -1;

	const char *msg = NULL;
	size_t msg_len = 0;

	if (bc_extract_message_block(body, len, "success-message", &msg, &msg_len) != 0 &&
	    bc_extract_message_block(body, len, "failure-message", &msg, &msg_len) != 0) {
		/* Neither expected message block was found (e.g. rate limit, captcha challenge,
		 * or layout change). Never guess a verdict from a challenge page. */
		return -1;
	}

	/* Part 1: Intent Block List (authoritative block signal). */
	int intent_not_listed =
	    (bc_strcasestr_n(msg, msg_len, "is not listed on Barracuda's Intent Block List") != NULL);
	int intent_listed =
	    (!intent_not_listed &&
	     bc_strcasestr_n(msg, msg_len, "is listed on Barracuda's Intent Block List") != NULL);

	/* Part 2: WebFilter content categories. */
	char cats[128];
	int any_cat_blocked = 0;
	size_t cat_count = bc_extract_categories(msg, msg_len, cats, sizeof(cats), &any_cat_blocked);

	if (intent_listed) {
		out->verdict = HOLT_VERDICT_BLOCK;
		snprintf(out->category, sizeof(out->category), "%s",
		         (cat_count > 0 && cats[0]) ? cats : "Intent Block List");
		return 0;
	}

	if (cat_count > 0 && cats[0]) {
		out->verdict = any_cat_blocked ? HOLT_VERDICT_BLOCK : HOLT_VERDICT_ALLOW;
		snprintf(out->category, sizeof(out->category), "%s", cats);
		return 0;
	}

	/* Not on Intent Block List and no category reported (for example, domain does not exist
	 * in Barracuda's WebFilter content database). */
	out->verdict = HOLT_VERDICT_UNKNOWN;
	snprintf(out->category, sizeof(out->category), "Uncategorized");
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct bc_resp_buf {
	char data[HOLT_BARRACUDA_RESP_CAP];
	size_t len;
} bc_resp_buf;

static size_t bc_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	bc_resp_buf *rb = (bc_resp_buf *)userdata;
	if (!rb || size == 0 || nmemb > SIZE_MAX / size) return 0;
	size_t total = size * nmemb;
	size_t avail = (rb->len < sizeof(rb->data) - 1u) ? (sizeof(rb->data) - 1u - rb->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	/* Always return total so a slightly larger page does not trigger a write error
	 * when the message block is already captured within HOLT_BARRACUDA_RESP_CAP. */
	return total;
}

int holt_fp_barracuda_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;

	if (!host || !host[0] || !out) return -1;

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	char *enc_host = curl_easy_escape(curl, host, (int)strlen(host));
	if (!enc_host) {
		curl_easy_cleanup(curl);
		return -1;
	}

	char post_body[512];
	int pn = snprintf(post_body, sizeof(post_body),
	                  "lookup_entry=%s&cid=&submit=Check+Reputation", enc_host);
	curl_free(enc_host);
	if (pn <= 0 || (size_t)pn >= sizeof(post_body)) {
		curl_easy_cleanup(curl);
		return -1;
	}

	bc_resp_buf rb;
	rb.len = 0;
	rb.data[0] = '\0';

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Content-Type: application/x-www-form-urlencoded");
	headers = curl_slist_append(headers, "Referer: " HOLT_BARRACUDA_ENDPOINT);

	curl_easy_setopt(curl, CURLOPT_URL, HOLT_BARRACUDA_ENDPOINT);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, BC_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_POST, 1L);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_body);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)pn);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, bc_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, BC_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, BC_HTTP_TIMEOUT_MS);

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || status != 200 || rb.len == 0) {
		return -1;
	}

	if (holt_fp_barracuda_parse_response(rb.data, rb.len, out) != 0) {
		return -1;
	}

	snprintf(out->source, sizeof(out->source), "barracuda-web");
	return 0;
}

int holt_fp_barracuda_register(holt_filter_engine *eng) {
	if (!eng) return -1;
	holt_filter_provider_ops ops = {
		.name = "barracuda-web",
		.auth = "none",
		.check = holt_fp_barracuda_probe_check,
		.destroy = NULL,
	};
	return holt_filter_register_provider(eng, HOLT_BARRACUDA_SLUG, &ops, NULL);
}

#else

int holt_fp_barracuda_probe_check(void *ud, const holt_filter_vendor_info *vendor,
                                  const char *canonical_url, const char *host,
                                  holt_filter_result *out) {
	(void)ud;
	(void)vendor;
	(void)canonical_url;
	(void)host;
	(void)out;
	return -1;
}

int holt_fp_barracuda_register(holt_filter_engine *eng) {
	(void)eng;
	return 1;
}

#endif /* HOLT_HAVE_CURL */
