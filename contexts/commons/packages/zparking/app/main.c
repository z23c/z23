/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zparking/zparking.h"

#include <stdio.h>

int main(void)
{
    struct zpk_stall stalls[2];
    struct zpk_lot lot;
    struct zpk_stall_desc curb = {
        1, ZPK_CURBSIDE_PARALLEL, 0.0, 0.0, 0.0, 0.0, 6.0, 2.5, 0.0, 0
    };
    struct zpk_vehicle car = {7, 4.5, 1.8, 0};
    struct zpk_seek seek = {0.0, 0.0, 0.0, car};
    uint32_t id = 0;
    if (zpk_lot_init(&lot, stalls, 2) != ZCONTRACT_OK)
        return 1;
    if (zpk_register(&lot, &curb) != ZCONTRACT_OK)
        return 1;
    if (zpk_find_nearest(&lot, &seek, &id) != ZCONTRACT_OK || id != 1)
        return 1;
    if (zpk_park(&lot, id, &car) != ZCONTRACT_OK)
        return 1;
    printf("%u\n", id);
    return 0;
}
