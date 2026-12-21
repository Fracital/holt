/*
 * src/c/filter_probe_lswire.c - Default Lightspeed Relay category taxonomy table.
 *
 * Compiled-in fallback vocabulary for holt's active default Lightspeed tenant
 * (62-2124-A000, sha256 prefix
 * f54b912ba18d55d9489a5b470797b5bcc6c662c3034c9bd26ec72d3b5dd185e1).
 * Tenant-specific custom IDs (>= 1000) are excluded from this fallback table.
 */
#include "filter_probe_lswire.h"
#include "filter_probe_lstenant.h"

#include <stddef.h>

typedef struct holt_ls_cat_entry {
	int id;
	const char *label;
} holt_ls_cat_entry;

/*
 * Default tenant (62-2124-A000) slug-style taxonomy, sorted by ascending ID.
 * Tenant-specific custom IDs (1001-1013 EvergreenPS and 1010-1025 BSD) are
 * intentionally omitted so they only resolve when a tenant's categories.json
 * has been loaded into the per-tenant cache.
 */
static const holt_ls_cat_entry k_lightspeed_default_cats[] = {
	{ 0, "Unknown" },
	{ 1, "local-allow" },
	{ 2, "local-block" },
	{ 3, "ads" },
	{ 4, "mature" },
	{ 5, "audio-video" },
	{ 6, "business" },
	{ 7, "errors" },
	{ 8, "drugs" },
	{ 9, "education" },
	{ 10, "business.finance" },
	{ 11, "forums" },
	{ 12, "gambling" },
	{ 13, "games" },
	{ 14, "general" },
	{ 15, "government" },
	{ 18, "business.jobs" },
	{ 19, "forums.email" },
	{ 20, "news" },
	{ 21, "porn" },
	{ 28, "security.proxy" },
	{ 29, "shopping" },
	{ 30, "sports" },
	{ 31, "suspicious" },
	{ 32, "violence" },
	{ 33, "security.warez" },
	{ 34, "directory" },
	{ 36, "travel" },
	{ 37, "automobile" },
	{ 38, "forums.newsgroups" },
	{ 39, "forums.personals" },
	{ 40, "humor" },
	{ 41, "education.lifestyles" },
	{ 42, "alcohol" },
	{ 43, "family.health" },
	{ 44, "education.science" },
	{ 45, "entertainment" },
	{ 46, "kids_and_teens" },
	{ 47, "education.arts" },
	{ 48, "education.literature" },
	{ 49, "music" },
	{ 50, "education.music" },
	{ 51, "microsoft" },
	{ 55, "spam" },
	{ 56, "ham" },
	{ 57, "computers" },
	{ 58, "family.religion" },
	{ 59, "world" },
	{ 60, "forums.p2p" },
	{ 61, "forums.im" },
	{ 66, "weapons" },
	{ 67, "access-denied" },
	{ 68, "law" },
	{ 69, "kids_and_teens.chat" },
	{ 70, "mature.language" },
	{ 71, "forums.blogs" },
	{ 72, "security" },
	{ 73, "business.real_estate" },
	{ 74, "education.games" },
	{ 75, "education.social_science" },
	{ 76, "family.food" },
	{ 78, "shopping.spam" },
	{ 79, "society" },
	{ 80, "education.sex" },
	{ 81, "shopping.auctions" },
	{ 82, "sports.fantasy" },
	{ 83, "hobby" },
	{ 84, "sports.youth" },
	{ 85, "search" },
	{ 86, "world.de" },
	{ 87, "world.es" },
	{ 88, "world.fr" },
	{ 89, "world.it" },
	{ 90, "world.jp" },
	{ 91, "world.nl" },
	{ 92, "world.pt" },
	{ 93, "world.ru" },
	{ 94, "porn.illicit" },
	{ 95, "family" },
	{ 96, "society.politics" },
	{ 97, "society.crime" },
	{ 98, "sports.martial_arts" },
	{ 99, "education.history" },
	{ 100, "mature.art" },
	{ 101, "mature.bodyart" },
	{ 102, "mature.games" },
	{ 103, "adult.lifestyles" },
	{ 104, "shopping.office_supplies" },
	{ 105, "expired" },
	{ 106, "world.pl" },
	{ 107, "world.cn" },
	{ 108, "world.kr" },
	{ 112, "plagiarism" },
	{ 113, "parked" },
	{ 115, "business.construction" },
	{ 116, "security.nettools" },
	{ 117, "forums.social_networking" },
	{ 118, "forums.dating" },
	{ 119, "business.manufacturing" },
	{ 126, "offensive" },
	{ 127, "computers.filehosting" },
	{ 128, "computers.consumer_electronics" },
	{ 129, "education.media" },
	{ 131, "entertainment.radio_and_tv" },
	{ 132, "photography" },
	{ 133, "security.shorteners" },
	{ 134, "security.malware" },
	{ 135, "security.translators" },
	{ 136, "computers.storage" },
	{ 137, "violence.extremism" },
	{ 138, "computers.analytics" },
	{ 139, "sports.esports" },
	{ 200, "Facebook" },
	{ 201, "Twitter" },
	{ 202, "Instagram" },
	{ 203, "Pinterest" },
	{ 900, "youtube" },
};

const char *holt_fp_lightspeed_default_cat_name(int id) {
	if (id == 0) return "Unknown";
	size_t lo = 0;
	size_t hi = sizeof(k_lightspeed_default_cats) / sizeof(k_lightspeed_default_cats[0]);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (k_lightspeed_default_cats[mid].id == id) {
			return k_lightspeed_default_cats[mid].label;
		}
		if (k_lightspeed_default_cats[mid].id < id) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	return "Unknown";
}

const char *holt_fp_lightspeed_cat_name(int id) {
	static _Thread_local char tls_label[64];
	if (id == 0) return "Unknown";
	const char *cached = holt_fp_lstenant_lookup_cached(
	    HOLT_LSTENANT_DEFAULT_CUSTOMER_ID, id, tls_label, sizeof(tls_label));
	if (cached) return cached;
	return holt_fp_lightspeed_default_cat_name(id);
}
