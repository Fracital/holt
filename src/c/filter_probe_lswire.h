/*
 * src/c/filter_probe_lswire.h - Default Lightspeed Relay category taxonomy table.
 *
 * Compiled-in fallback vocabulary for holt's active default Lightspeed tenant
 * (62-2124-A000, slug-style labels). Tenant-specific custom category IDs
 * (>= 1000) are excluded from the compiled-in fallback and resolved only from
 * a tenant's cached categories.json via filter_probe_lstenant.h.
 */
#ifndef HOLT_FILTER_PROBE_LSWIRE_H
#define HOLT_FILTER_PROBE_LSWIRE_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Map a numeric Lightspeed category ID to its label for the active default
 * tenant (62-2124-A000), checking the per-tenant cache first and falling back
 * to the compiled-in default tenant table. Never performs network I/O.
 * Returns "Unknown" for ID 0 or any unmapped ID; never returns NULL.
 */
const char *holt_fp_lightspeed_cat_name(int id);

/*
 * Map a numeric Lightspeed category ID directly against the compiled-in
 * default tenant (62-2124-A000) fallback table, bypassing any runtime cache.
 * Returns "Unknown" for ID 0 or any unmapped ID; never returns NULL.
 */
const char *holt_fp_lightspeed_default_cat_name(int id);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_FILTER_PROBE_LSWIRE_H */
