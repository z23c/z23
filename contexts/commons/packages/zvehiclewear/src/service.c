/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static bool open_service(struct zvw_vehicle *vehicle, struct zvw_cost *cost,
                         struct zvw_vehicle *copy)
{
    if (!zvwi_vehicle_ok(vehicle) || !cost)
        return false;
    *copy = *vehicle;
    return true;
}

static void finish_service(struct zvw_vehicle *vehicle, struct zvw_cost *cost,
                           const struct zvw_vehicle *copy, struct zvw_cost bill)
{
    bill.total = bill.tires + bill.brakes + bill.oil + bill.suspension + bill.clutch;
    *vehicle = *copy;
    *cost = bill;
}

bool zvw_service_tires(struct zvw_vehicle *vehicle, struct zvw_cost *cost)
{
    struct zvw_vehicle copy;
    struct zvw_cost bill;
    int i;
    if (!open_service(vehicle, cost, &copy))
        return false;
    memset(&bill, 0, sizeof bill);
    for (i = 0; i < ZVW_WHEELS; ++i) {
        bill.tires += (1.0 - copy.wheel[i].tread) * 80.0;
        bill.tires += copy.wheel[i].carcass * 45.0;
        copy.wheel[i].tread = 1.0;
        copy.wheel[i].carcass = 0.0;
    }
    finish_service(vehicle, cost, &copy, bill);
    return true;
}

bool zvw_service_brakes(struct zvw_vehicle *vehicle, struct zvw_cost *cost)
{
    struct zvw_vehicle copy;
    struct zvw_cost bill;
    int i;
    if (!open_service(vehicle, cost, &copy))
        return false;
    memset(&bill, 0, sizeof bill);
    for (i = 0; i < ZVW_WHEELS; ++i) {
        bill.brakes += (1.0 - copy.wheel[i].pad) * 25.0;
        copy.wheel[i].pad = 1.0;
    }
    finish_service(vehicle, cost, &copy, bill);
    return true;
}

bool zvw_service_oil(struct zvw_vehicle *vehicle, struct zvw_cost *cost)
{
    struct zvw_vehicle copy;
    struct zvw_cost bill;
    if (!open_service(vehicle, cost, &copy))
        return false;
    memset(&bill, 0, sizeof bill);
    bill.oil = (1.0 - copy.oil) * 15.0 + copy.coolant_stress * 10.0;
    copy.oil = 1.0;
    copy.coolant_stress = 0.0;
    finish_service(vehicle, cost, &copy, bill);
    return true;
}

bool zvw_service_suspension(struct zvw_vehicle *vehicle, struct zvw_cost *cost)
{
    struct zvw_vehicle copy;
    struct zvw_cost bill;
    int i;
    if (!open_service(vehicle, cost, &copy))
        return false;
    memset(&bill, 0, sizeof bill);
    for (i = 0; i < ZVW_WHEELS; ++i) {
        bill.suspension += (1.0 - copy.wheel[i].damper) * 60.0;
        copy.wheel[i].damper = 1.0;
    }
    finish_service(vehicle, cost, &copy, bill);
    return true;
}

bool zvw_service_clutch(struct zvw_vehicle *vehicle, struct zvw_cost *cost)
{
    struct zvw_vehicle copy;
    struct zvw_cost bill;
    if (!open_service(vehicle, cost, &copy))
        return false;
    memset(&bill, 0, sizeof bill);
    bill.clutch = (1.0 - copy.clutch) * 50.0;
    copy.clutch = 1.0;
    finish_service(vehicle, cost, &copy, bill);
    return true;
}

bool zvw_service_all(struct zvw_vehicle *vehicle, struct zvw_cost *cost)
{
    struct zvw_vehicle copy;
    struct zvw_cost tires, brakes, oil, suspension, clutch, bill;
    if (!zvwi_vehicle_ok(vehicle) || !cost)
        return false;
    copy = *vehicle;
    if (!zvw_service_tires(&copy, &tires) || !zvw_service_brakes(&copy, &brakes))
        return false;
    if (!zvw_service_oil(&copy, &oil) || !zvw_service_suspension(&copy, &suspension))
        return false;
    if (!zvw_service_clutch(&copy, &clutch))
        return false;
    memset(&bill, 0, sizeof bill);
    bill.tires = tires.tires;
    bill.brakes = brakes.brakes;
    bill.oil = oil.oil;
    bill.suspension = suspension.suspension;
    bill.clutch = clutch.clutch;
    finish_service(vehicle, cost, &copy, bill);
    return true;
}
