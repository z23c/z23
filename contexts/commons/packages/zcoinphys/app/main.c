/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcoinphys/zcoinphys.h"
#include <stdio.h>

static zcoin_world table;

int main(void)
{
    zcoin_fixture shelf = {.center = {-.1, 0, -.01}, .extent = {.1, .1, .01}};
    zcoin_fixture bar = {.center = {-.065, 0, .005}, .extent = {.01, .1, .005}};
    if (!zcoin_init(&table, .45, .32) || !zcoin_attach(&table, &shelf) || !zcoin_attach(&table, &bar))
        return 1;
    for (int i = 0; i < 2; i++) {
        zcoin_body coin = {.axis = {0, 0, 1}, .center = {-.042 + .024 * i, 0, ZCOIN_HALF}};
        if (!zcoin_add(&table, &coin)) return 1;
    }
    for (int frame = 0; frame < 60; frame++) {
        table.fixture[1].velocity.x = frame < 30 ? .06 : -.06;
        if (!zcoin_step(&table, 1. / 60)) return 1;
        if (frame % 10 == 9) {
            zcoin_vec p = table.coin[1].center;
            printf("frame %d  leading coin x %.5f m  height %.5f m\n", frame + 1, p.x, p.z);
        }
    }
    return 0;
}
