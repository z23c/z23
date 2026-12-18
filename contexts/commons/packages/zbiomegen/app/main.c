/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbiomegen/zbiomegen.h"
#include <stdio.h>

int main(void)
{
    double h[63], delta[63];
    zb_flow flow[63];
    zb_climate climate[63];
    zb_grid g = {h, 7, 9, 63};
    for (int i = 0; i < 63; ++i) {
        int x = i%7 - 3;
        h[i] = 108 - i/7 + 4*(x < 0 ? -x : x);
    }
    zb_drop d = {0.5, 1.5, 1, 1, 0};
    zb_rates r = {0.01, 0.25, 0.5, 0.5, 0.1};
    if (!zb_thermal(g, 1, delta, 63) || !zb_hydraulic(g, &d, r, 5) ||
        !zb_drain(g, flow, 63, 7) || !zb_classify(g, climate, 63, 70, 0, 2400))
        return 1;
    puts("River cells use ~");
    for (int i = 0; i < 63; ++i) {
        putchar(flow[i].river ? '~' : "TtFgdRAOB"[climate[i].dominant]);
        if (i%7 == 6) putchar('\n');
    }
    printf("Outlet flux %zu, suspended sediment %.4f\n", flow[59].flux, d.sediment);
    return 0;
}
