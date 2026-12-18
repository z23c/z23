/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAL_INTERNAL_H
#define ZAL_INTERNAL_H

#include "zanimlod/zanimlod.h"

enum zcontract_err zal_validate_frame(const struct zal_config *config, double dt_s,
                                     const struct zal_actor *actors, size_t actor_count,
                                     const struct zal_view *views, size_t view_count,
                                     const struct zal_frame_stats *out,
                                     size_t *full_equivalent);

#endif
