/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTLM_INTERNAL_H
#define ZTLM_INTERNAL_H

#include "ztelemetry/ztelemetry.h"

static inline bool ztlm_fits(uint64_t value, uint64_t delta)
{
    return delta <= UINT64_MAX - value;
}

#endif
