/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVOICE_INTERNAL_H
#define ZVOICE_INTERNAL_H
#include "zvoice/zvoice.h"

static inline bool valid_count(size_t n)
{
    return n == ZVC_NARROW || n == ZVC_WIDE;
}

static inline int16_t clip(int x)
{
    return x < INT16_MIN ? INT16_MIN : x > INT16_MAX ? INT16_MAX : (int16_t)x;
}

#endif
