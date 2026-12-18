/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

bool zvw_init(struct zvw_vehicle *vehicle)
{
    int i;
    if (!vehicle)
        return false;
    memset(vehicle, 0, sizeof *vehicle);
    for (i = 0; i < ZVW_WHEELS; ++i) {
        vehicle->wheel[i].tread = 1.0;
        vehicle->wheel[i].pad = 1.0;
        vehicle->wheel[i].rotor_c = 20.0;
        vehicle->wheel[i].damper = 1.0;
    }
    vehicle->oil = 1.0;
    vehicle->clutch = 1.0;
    return true;
}

bool zvw_step(struct zvw_vehicle *vehicle, const struct zvw_input *input,
              struct zvw_factors *out)
{
    struct zvw_vehicle next;
    struct zvw_factors factors;
    if (!zvwi_vehicle_ok(vehicle) || !zvwi_input_ok(input) || !out)
        return false;
    next = *vehicle;
    zvwi_integrate(&next, input);
    if (!zvw_evaluate(&next, &factors))
        return false;
    *vehicle = next;
    *out = factors;
    return true;
}

bool zvw_surface_from_chassis(enum zchassis_surface surface, enum zvw_surface *out)
{
    enum zvw_surface mapped;
    if (!out)
        return false;
    switch (surface) {
    case ZC_DRY:
    case ZC_WET:
        mapped = ZVW_ASPHALT;
        break;
    case ZC_GRAVEL:
        mapped = ZVW_GRAVEL;
        break;
    case ZC_ICE:
        mapped = ZVW_ICE;
        break;
    default:
        return false;
    }
    *out = mapped;
    return true;
}

bool zvw_export_tread(const struct zvw_vehicle *vehicle, struct zchassis_tread out[ZVW_WHEELS])
{
    struct zchassis_tread next[ZVW_WHEELS];
    int i;
    if (!zvwi_vehicle_ok(vehicle) || !out)
        return false;
    for (i = 0; i < ZVW_WHEELS; ++i) {
        next[i].temperature = 20.0;
        next[i].wear = 1.0 - vehicle->wheel[i].tread;
    }
    memcpy(out, next, sizeof next);
    return true;
}

bool zvw_scale_tire(const struct zvw_vehicle *vehicle, unsigned wheel, ztire_model *model)
{
    struct zvw_factors factors;
    ztire_model next;
    if (!zvwi_vehicle_ok(vehicle) || !model || wheel >= ZVW_WHEELS)
        return false;
    if (!isfinite(model->x.d) || !isfinite(model->y.d))
        return false;
    if (!zvw_evaluate(vehicle, &factors))
        return false;
    next = *model;
    next.x.d *= factors.grip[wheel];
    next.y.d *= factors.grip[wheel];
    *model = next;
    return true;
}
