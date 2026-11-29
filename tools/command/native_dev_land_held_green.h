/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: park held rows whose exact proof passed, until publication release. */
#ifndef ZCL_NATIVE_DEV_LAND_HELD_GREEN_H
#define ZCL_NATIVE_DEV_LAND_HELD_GREEN_H

#include "command/native_dev_land_internal.h"

#define DLHG_PHASE "held_green"

bool dlhg_is_parked(const struct dl_row *r);
bool dlhg_park(const struct dl_dirs *d, long long seq, const char *local,
               const char *base, struct dl_row *out);
void dlhg_release(struct dl_row *r);
bool dlhg_reuse(const struct dl_dirs *d, struct dl_row *r, const char *main,
                bool (*proof)(const struct dl_dirs *, const struct dl_row *,
                              char digest[65]));
const char *dlhg_batch_outcome(int done, int landed, int parked, bool idle);

#endif
