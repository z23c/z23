/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: bounded process-local reuse of independent remote observations. */
#ifndef ZCL_NATIVE_DEV_LAND_OBSERVATION_H
#define ZCL_NATIVE_DEV_LAND_OBSERVATION_H

#include "command/native_dev_land_internal.h"

#define DL_OBSERVATION_REUSE_MS 900000

void dl_observation_remember(const struct dl_row *row, const char *tip,
                             const char *source);
bool dl_observation_take(const struct dl_dirs *d, const struct dl_row *row,
                         char tip[65], char source[65]);
/* Fetch origin/main into an initialized bare scratch repo (trying --depth=32
 * first and falling back to an unshallowed/full fetch if ancestry crosses the
 * shallow boundary or the remote refuses --depth), verify ancestry, trees,
 * and `git fsck --strict --no-reflogs`, and return tip and tip^{tree}. */
bool dl_observation_fetch_check(const char *scratch, const char *locator,
                                const struct dl_row *row,
                                char tip[65], char source[65]);

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
void dl_observation_test_clear(void);
void dl_observation_test_expire(void);
unsigned dl_observation_test_count(void);
unsigned dl_observation_test_unshallow_count(void);
#endif

#endif
