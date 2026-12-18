/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdiffract/zdiffract.h"
#include <stdio.h>

int main(void)
{
    double path[] = {0.12, 0.04}, hz[] = {125, 500, 2000}, db[3], p;
    zd_field z;
    if (!zd_knife(0, &z, &p) ||
        !zd_barrier(path, 2, 343, hz, 3, ZD_KURZE_ANDERSON, db)) return 1;
    printf("Grazing intensity %.6f\n", p);
    for (int i = 0; i < 3; ++i) printf("%.0f Hz  %.2f dB loss\n", hz[i], db[i]);
    if (!zd_wedge(4.71238898038469, 0.4, 3.2, 12, 2, ZD_RIGID, &z) ||
        !zd_far_slits(0.002, 0.00005, 0.0002, 550e-9, &p)) return 1;
    printf("Rigid coefficient %.6f %+.6fi\nDouble slit %.6f\n", z.re, z.im, p);
    return 0;
}
