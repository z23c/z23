/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvd_internal.h"

#include <string.h>

static double joules(int64_t energy_mJ)
{
    if (energy_mJ < 0)
        energy_mJ = 0;
    return (double)energy_mJ / 1000.0;
}

enum zvd_status zvd_repair_zone(struct zvd_vehicle *vehicle, int zone_id, struct zvd_bill *bill)
{
    struct zvd_vehicle tmp;
    int64_t spent;
    if (!vehicle || zone_id < 0 || zone_id >= ZVD_ZONE_COUNT)
        return ZVD_INVALID;
    spent = vehicle->store[zone_id].absorbed_mJ;
    tmp = *vehicle;
    tmp.store[zone_id].absorbed_mJ = 0;
    zvd_i_publish(&tmp);
    if (bill) {
        memset(bill, 0, sizeof *bill);
        bill->zone_id = zone_id;
        bill->zone_cost[zone_id] = joules(spent);
        bill->cost_units = bill->zone_cost[zone_id];
    }
    *vehicle = tmp;
    return ZVD_OK;
}

enum zvd_status zvd_repair_all(struct zvd_vehicle *vehicle, struct zvd_bill *bill)
{
    struct zvd_bill cost;
    struct zchassis_car car;
    struct zvd_vehicle fresh;
    int i;
    if (!vehicle)
        return ZVD_INVALID;
    memset(&cost, 0, sizeof cost);
    cost.zone_id = -1;
    for (i = 0; i < ZVD_ZONE_COUNT; i++) {
        cost.zone_cost[i] = joules(vehicle->store[i].absorbed_mJ);
        cost.cost_units += cost.zone_cost[i];
    }
    car = vehicle->chassis;
    if (zvd_init(&car, &fresh) != ZVD_OK)
        return ZVD_INVALID;
    if (bill)
        *bill = cost;
    *vehicle = fresh;
    return ZVD_OK;
}
