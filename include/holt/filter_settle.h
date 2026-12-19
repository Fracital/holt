/*
 * Page-settling wait loop and interstitial continuation planner for CDP probes.
 *
 * When a school filter extension intervenes on a navigation, it may inject UI,
 * run checks, and either show a block page or navigate through to the target.
 * This module waits for the rendered HTML to stop changing and optionally
 * advances a safe continuation control (such as "Continue" or "Proceed to site").
 * It refuses to activate controls when a captcha or human-verification marker
 * is present on the page.
 */
#ifndef HOLT_FILTER_SETTLE_H
#define HOLT_FILTER_SETTLE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
	HOLT_SETTLE_LOADED = 0,
	HOLT_SETTLE_PROGRESSED = 1,
	HOLT_SETTLE_UNSETTLED = 2,
} holt_settle_outcome;

typedef struct {
	uint64_t budget_ms;   /* total wall clock for the wait */
	uint64_t quiet_ms;    /* page must be unchanged this long to count as settled */
	int max_actions;      /* cap on interstitial controls activated. 0 disables */
} holt_settle_opts;

/* Returns default options: 6000 ms budget, 400 ms quiet, 1 action. */
holt_settle_opts holt_settle_default_opts(void);

/* Waits on an attached CDP session until the page stops changing or the budget
 * expires. curl is a CURL * handle; it is typed void * so callers do not need
 * curl headers.
 *
 * On HOLT_SETTLE_LOADED or HOLT_SETTLE_PROGRESSED, url_out and body_out receive
 * the settled URL and rendered HTML. On HOLT_SETTLE_UNSETTLED, url_out and
 * body_out are left empty. */
holt_settle_outcome holt_settle_page(void *curl, const char *session_id,
                                     const holt_settle_opts *opts,
                                     char *url_out, size_t url_cap,
                                     char *body_out, size_t body_cap);

typedef enum {
	HOLT_SETTLE_STEP_WAIT = 0,
	HOLT_SETTLE_STEP_ACTIVATE = 1,
	HOLT_SETTLE_STEP_SETTLED = 2,
	HOLT_SETTLE_STEP_GIVE_UP = 3,
} holt_settle_step;

/* Decides what to do next given the page's current URL and HTML.
 * body_changed is whether the HTML differs from the previous tick.
 * actions_taken is how many controls have been activated so far.
 * out_action_js receives a JavaScript expression that activates the control,
 * or an empty string when there is nothing to activate. */
holt_settle_step holt_settle_plan(const char *url, const char *body,
                                  int body_changed, int actions_taken,
                                  int max_actions,
                                  char *out_action_js, size_t action_cap);

/* Timing-aware wrapper around holt_settle_plan().
 * Checks elapsed_total_ms against budget_ms and elapsed_quiet_ms against
 * quiet_ms so both the quiet-period settle rule and the budget exhaustion rule
 * can be unit tested without a browser. */
holt_settle_step holt_settle_plan_timed(const char *url, const char *body,
                                        int body_changed,
                                        uint64_t elapsed_quiet_ms,
                                        uint64_t quiet_ms,
                                        uint64_t elapsed_total_ms,
                                        uint64_t budget_ms,
                                        int actions_taken,
                                        int max_actions,
                                        char *out_action_js, size_t action_cap);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_SETTLE_H */
