/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMATERIAL_INTERNAL_H
#define ZMATERIAL_INTERNAL_H
#include <stdbool.h>

static inline bool zmat_direction_valid(const double d[3])
{
    if (!d)
        return false;
    double n = d[0]*d[0] + d[1]*d[1] + d[2]*d[2];
    return n >= 0.999999 && n <= 1.000001;
}
#endif
