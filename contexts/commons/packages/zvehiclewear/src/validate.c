/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include "zcontract/zcontract.h"

#include <math.h>

static bool nonneg(double x)
{
    return isfinite(x) && x >= 0.0;
}

static bool unit(double x)
{
    return nonneg(x) && x <= 1.0;
}

static bool positive(double x)
{
    return isfinite(x) && x > 0.0;
}

static bool wheel_ok(const struct zvw_wheel *wheel)
{
    return unit(wheel->tread) && unit(wheel->carcass) && unit(wheel->pad) &&
           isfinite(wheel->rotor_c) && wheel->rotor_c >= -80.0 &&
           wheel->rotor_c <= 2000.0 && unit(wheel->damper);
}

bool zvwi_vehicle_ok(const struct zvw_vehicle *vehicle)
{
    int i;
    if (!vehicle)
        return false;
    if (!unit(vehicle->oil) || !unit(vehicle->coolant_stress) || !unit(vehicle->clutch))
        return false;
    for (i = 0; i < ZVW_WHEELS; ++i)
        if (!wheel_ok(&vehicle->wheel[i]))
            return false;
    return true;
}

static bool sample_ok(const struct zvw_wheel_sample *sample)
{
    return isfinite(sample->slip_ratio) && isfinite(sample->slip_angle_rad) &&
           nonneg(sample->load_n) && nonneg(sample->speed_m_s) &&
           unit(sample->brake) && nonneg(sample->jounce);
}

static bool body_ok(const struct zvw_input *input)
{
    return isfinite(input->ambient_c) && unit(input->throttle) &&
           nonneg(input->rpm) && positive(input->redline_rpm) &&
           isfinite(input->coolant_c) && unit(input->clutch_slip) &&
           (unsigned)input->surface <= ZVW_ICE;
}

bool zvwi_input_ok(const struct zvw_input *input)
{
    int i;
    if (!input)
        return false;
    if (input->dt_s != 0.0 && !zcontract_si_finite_dt(input->dt_s))
        return false;
    if (!body_ok(input))
        return false;
    for (i = 0; i < ZVW_WHEELS; ++i)
        if (!sample_ok(&input->wheel[i]))
            return false;
    return true;
}
