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

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
void dl_observation_test_clear(void);
void dl_observation_test_expire(void);
unsigned dl_observation_test_count(void);
#endif

#endif
