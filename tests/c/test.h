/*
 * tests/c/test.h - minimal C11 test harness matching holyWisp's tests/test.h.
 */
#ifndef HOLT_TESTS_TEST_H
#define HOLT_TESTS_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks;

#define CHECK(cond, ...)                                                    \
	do {                                                                    \
		g_checks++;                                                         \
		if (!(cond)) {                                                      \
			fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond); \
			fprintf(stderr, __VA_ARGS__);                                   \
			fprintf(stderr, "\n");                                          \
			exit(1);                                                        \
		}                                                                   \
	} while (0)

#define CHECK_EQ(a, b)  CHECK((a) == (b), "%lld != %lld", (long long)(a), (long long)(b))
#define CHECK_STR(a, b) CHECK(strcmp((a), (b)) == 0, "\"%s\" != \"%s\"", (a), (b))

#define RUN_CASE(fn)           \
	do {                       \
		fn();                  \
		printf("ok %s\n", #fn); \
		fflush(stdout);        \
	} while (0)

#endif /* HOLT_TESTS_TEST_H */
