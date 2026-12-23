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

/* Named canonical Smoothwall category IDs (zero bare magic numbers in probes/mappers). */
#define HOLT_CANON_ID_VIOLENCE         6
#define HOLT_CANON_ID_DRUGS            9
#define HOLT_CANON_ID_ADULT_MIXED      11
#define HOLT_CANON_ID_GAMBLING         13
#define HOLT_CANON_ID_VIDEO_GAMES      19
#define HOLT_CANON_ID_ACADEMIC_DISHON  23
#define HOLT_CANON_ID_NUDITY           26
#define HOLT_CANON_ID_INTOLERANCE      35
#define HOLT_CANON_ID_PORNOGRAPHY      39
#define HOLT_CANON_ID_SEXUALITY        41
#define HOLT_CANON_ID_GORE             111
#define HOLT_CANON_ID_ALCOHOL_TOBACCO  114
#define HOLT_CANON_ID_CHILD_ABUSE      171
#define HOLT_CANON_ID_WEAPONS          181
#define HOLT_CANON_ID_HUNTING_SPORTING 182
#define HOLT_CANON_ID_INTIMATE_APPAREL 194
#define HOLT_CANON_ID_TERRORISM        207
#define HOLT_CANON_ID_SELF_HARM        214
#define HOLT_CANON_ID_ABORTIONS        223
#define HOLT_CANON_ID_CRIMINAL         227
#define HOLT_CANON_ID_FIREWORKS        231
#define HOLT_CANON_ID_VULGAR_SEARCH    528
#define HOLT_CANON_ID_MARIJUANA        747
#define HOLT_CANON_ID_UNSAFE_AI        1536
/* Distinct canonical bucket for benign general-web/SaaS/app categories (never labeled Adult). */
#define HOLT_CANON_ID_GENERAL_WEB      9001

typedef struct holt_canon_category {
	int id;
	const char *name;
} holt_canon_category;

static const holt_canon_category HOLT_CANON_CATEGORIES[HOLT_CANON_CATEGORY_COUNT] = {
	{ HOLT_CANON_ID_VIOLENCE,         "Violence" },
	{ HOLT_CANON_ID_DRUGS,            "Drugs" },
	{ HOLT_CANON_ID_ADULT_MIXED,      "Adult Mixed Content" },
	{ HOLT_CANON_ID_GAMBLING,         "Gambling" },
	{ HOLT_CANON_ID_VIDEO_GAMES,      "Video Games" },
	{ HOLT_CANON_ID_ACADEMIC_DISHON,  "Academic Dishonesty" },
	{ HOLT_CANON_ID_NUDITY,           "Nudity" },
	{ HOLT_CANON_ID_INTOLERANCE,      "Intolerance" },
	{ HOLT_CANON_ID_PORNOGRAPHY,      "Pornography" },
	{ HOLT_CANON_ID_SEXUALITY,        "Sexuality" },
	{ HOLT_CANON_ID_GORE,             "Gore" },
	{ HOLT_CANON_ID_ALCOHOL_TOBACCO,  "Alcohol and Tobacco" },
	{ HOLT_CANON_ID_CHILD_ABUSE,      "Child Abuse" },
	{ HOLT_CANON_ID_WEAPONS,          "Weapons" },
	{ HOLT_CANON_ID_HUNTING_SPORTING, "Hunting and Sporting" },
	{ HOLT_CANON_ID_INTIMATE_APPAREL, "Intimate Apparel and Swimwear" },
	{ HOLT_CANON_ID_TERRORISM,        "Terrorism" },
	{ HOLT_CANON_ID_SELF_HARM,        "Self Harm" },
	{ HOLT_CANON_ID_ABORTIONS,        "Abortions" },
	{ HOLT_CANON_ID_CRIMINAL,         "Criminal Activity" },
	{ HOLT_CANON_ID_FIREWORKS,        "Fireworks" },
	{ HOLT_CANON_ID_VULGAR_SEARCH,    "Inappropriate/Vulgar Search Terms" },
	{ HOLT_CANON_ID_MARIJUANA,        "Marijuana" },
	{ HOLT_CANON_ID_UNSAFE_AI,        "Unsafe AI Tools" },
};

static inline const char *holt_canon_category_name(int id) {
	if (id == HOLT_CANON_ID_GENERAL_WEB) return "General Web";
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
