/*
 * include/holt/filter_category_vocab.h - Canonical 24-category filtering vocabulary
 * sourced from Smoothwall categorydata.json and loglevelrules.json.
 *
 * Single home for canonical category IDs and display names shared across offline
 * probes and vendor category mapping layers (e.g. Netsweeper -> canonical).
 */
#ifndef HOLT_FILTER_CATEGORY_VOCAB_H
#define HOLT_FILTER_CATEGORY_VOCAB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLT_CANON_CATEGORY_COUNT 24u

typedef struct holt_canon_category {
	int id;
	const char *name;
} holt_canon_category;

static const holt_canon_category HOLT_CANON_CATEGORIES[HOLT_CANON_CATEGORY_COUNT] = {
	{ 6,    "Violence" },
	{ 9,    "Drugs" },
	{ 11,   "Adult Mixed Content" },
	{ 13,   "Gambling" },
	{ 19,   "Video Games" },
	{ 23,   "Academic Dishonesty" },
	{ 26,   "Nudity" },
	{ 35,   "Intolerance" },
	{ 39,   "Pornography" },
	{ 41,   "Sexuality" },
	{ 111,  "Gore" },
	{ 114,  "Alcohol and Tobacco" },
	{ 171,  "Child Abuse" },
	{ 181,  "Weapons" },
	{ 182,  "Hunting and Sporting" },
	{ 194,  "Intimate Apparel and Swimwear" },
	{ 207,  "Terrorism" },
	{ 214,  "Self Harm" },
	{ 223,  "Abortions" },
	{ 227,  "Criminal Activity" },
	{ 231,  "Fireworks" },
	{ 528,  "Inappropriate/Vulgar Search Terms" },
	{ 747,  "Marijuana" },
	{ 1536, "Unsafe AI Tools" },
};

static inline const char *holt_canon_category_name(int id) {
	for (size_t i = 0; i < HOLT_CANON_CATEGORY_COUNT; i++) {
		if (HOLT_CANON_CATEGORIES[i].id == id) {
			return HOLT_CANON_CATEGORIES[i].name;
		}
	}
	return NULL;
}

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_CATEGORY_VOCAB_H */
