/*
 * IP allowlist for the guard's challenge path.
 *
 * Some clients are ours: the infrastructure's own probes, a service that
 * already sits behind a network filter, a machine an operator controls. Those
 * clients should not be handed a challenge page they cannot answer, so their
 * addresses are listed in HOLT_GUARD_IP_ALLOW and the guard lets them past.
 *
 * The list is read once at startup and never re-read, so a malformed entry
 * cannot widen the allowlist at runtime. A malformed entry is dropped rather
 * than treated as a match, because a typo must never open the gate.
 */
#ifndef HOLT_GUARD_IP_ALLOW_H
#define HOLT_GUARD_IP_ALLOW_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Loads HOLT_GUARD_IP_ALLOW into the process-wide allowlist. Safe to call more
 * than once; a later call replaces the list. Returns the number of usable
 * entries, which is 0 when the variable is unset or every entry is malformed. */
size_t holt_guard_ip_allow_load(void);

/* True when the address is covered by the allowlist. An exact address or a
 * CIDR block counts. A NULL or empty address never matches. */
int holt_guard_ip_allow_match(const char *ip);

/* Number of entries currently loaded. */
size_t holt_guard_ip_allow_count(void);

/* Parses one allowlist entry into a 4-byte address and a prefix length.
 * Returns 0 on success, -1 when the entry is malformed. Exposed for tests. */
int holt_guard_ip_allow_parse_entry(const char *entry, unsigned char out_addr[4],
                                     int *out_prefix);

#ifdef __cplusplus
}
#endif

#endif /* HOLT_GUARD_IP_ALLOW_H */
