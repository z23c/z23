// SPDX-License-Identifier: Apache-2.0
#ifndef ZSMP_INTERNAL_H
#define ZSMP_INTERNAL_H
#include <zsample/zsample.h>
#include <math.h>

static const double zsmp_pi = 0x1.921fb54442d18p1;

static inline bool unit(double x)
{
    return x >= 0 && x < 1;
}
#endif
