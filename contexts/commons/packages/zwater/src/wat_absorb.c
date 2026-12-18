// SPDX-License-Identifier: Apache-2.0
#include "zwtr_internal.h"

const double zwtr_pool_rgb[3] = {0.45, 0.09, 0.045};

bool zwtr_absorb(const zwtr_band *in, zwtr_light *out)
{
    if (!zwtr_disjoint(in, sizeof *in, out, sizeof *out) ||
        !zwtr_nonnegative(in->depth) || !zwtr_nonnegative(in->sigma_t) ||
        !zwtr_nonnegative(in->radiance))
        return false;

    double tau = in->sigma_t * in->depth;
    *out = (zwtr_light){exp(-tau), -expm1(-tau) * in->radiance};
    return true;
}
