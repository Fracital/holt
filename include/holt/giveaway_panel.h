/*
 * holt/giveaway_panel.h - Holt Roblox Giveaway Management Panel, proxy routes,
 * Discord announcement poster, and guild member check routes.
 */
#ifndef HOLT_GIVEAWAY_PANEL_H
#define HOLT_GIVEAWAY_PANEL_H

#include "holt/holt.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct holt_giveaway_http_resp {
	long status;
	char *body;
	size_t body_len;
} holt_giveaway_http_resp;

/* Outbound HTTP callback signature. Return 0 on transport success (status populated), -1 on error. */
typedef int (*holt_giveaway_http_fn)(const char *method,
                                     const char *url,
                                     const char *const *headers,
                                     size_t header_count,
                                     const char *body,
                                     size_t body_len,
                                     holt_giveaway_http_resp *out);

/* Override outbound HTTP transport for deterministic offline tests. Pass NULL for libcurl default. */
void holt_giveaway_set_http_fn(holt_giveaway_http_fn fn);

/* Free a response buffer allocated by holt_giveaway_http_fn. */
void holt_giveaway_http_resp_free(holt_giveaway_http_resp *resp);

/* Dispatch /_holt/giveaways, /_holt/api/giveaways*, and /_holt/api/discord/guild/<id>/member/<uid>.
 * Returns 1 if handled, 0 if the request path is not owned by this module. */
int holt_giveaway_handle_http(holt_ctx *h, const holt_http_req *req, holt_http_resp *resp);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_GIVEAWAY_PANEL_H */
