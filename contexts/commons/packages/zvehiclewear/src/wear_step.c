/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

static double clamp01(double x)
{
    if (x < 0.0)
        return 0.0;
    if (x > 1.0)
        return 1.0;
    return x;
}

static double abrasion(enum zvw_surface surface)
{
    switch (surface) {
    case ZVW_ASPHALT:
        return 1.0;
    case ZVW_GRAVEL:
        return 2.8;
    case ZVW_TRACK:
        return 3.4;
    case ZVW_ICE:
        return 0.25;
    }
    return 0.0;
}

static void wear_wheel(struct zvw_wheel *wheel, const struct zvw_wheel_sample *sample,
                       double dt, double abr, double ambient)
{
    double slip = fabs(sample->slip_ratio) + 0.35 * fabs(sample->slip_angle_rad);
    double load_f = 0.25 + sample->load_n / 4000.0;
    double speed_f = 0.15 + sample->speed_m_s / 30.0;
    double over = fabs(sample->slip_ratio) - 0.08;
    double tread_rate = 0.0022 * abr * slip * load_f * speed_f;
    double flat_rate;
    double pad_rate;
    double heat;
    double cool;
    double rotor;
    double damp_rate;
    if (over < 0.0)
        over = 0.0;
    flat_rate = 0.0016 * abr * over * sample->brake * speed_f;
    pad_rate = 0.00035 * sample->brake * (0.20 + sample->speed_m_s / 20.0) *
               (0.50 + sample->load_n / 5000.0);
    heat = 1.15 * sample->brake * sample->speed_m_s * sample->speed_m_s;
    cool = (0.045 * sample->speed_m_s + 0.03) * (wheel->rotor_c - ambient);
    rotor = wheel->rotor_c + dt * (heat - cool);
    damp_rate = 0.0018 * abr * sample->jounce * (0.50 + sample->load_n / 4000.0);
    wheel->tread = clamp01(wheel->tread - tread_rate * dt);
    wheel->carcass = clamp01(wheel->carcass + (0.35 * tread_rate + flat_rate) * dt);
    wheel->pad = clamp01(wheel->pad - pad_rate * dt);
    if (wheel->rotor_c >= ambient && rotor < ambient)
        rotor = ambient;
    if (rotor < -80.0)
        rotor = -80.0;
    if (rotor > 2000.0)
        rotor = 2000.0;
    wheel->rotor_c = rotor;
    wheel->damper = clamp01(wheel->damper - damp_rate * dt);
}

static void wear_power(struct zvw_vehicle *vehicle, const struct zvw_input *input)
{
    double red = input->rpm / input->redline_rpm;
    double oil_rate = 0.0009 * (0.20 + input->throttle) * (0.30 + red * red);
    double stress = 0.0;
    double clutch_rate;
    if (red > 0.90)
        oil_rate *= 1.0 + 4.0 * (red - 0.90);
    if (input->coolant_c > 105.0)
        oil_rate *= 1.0 + (input->coolant_c - 105.0) / 40.0;
    if (input->coolant_c > 95.0)
        stress += (input->coolant_c - 95.0) / 80.0;
    if (red > 0.85)
        stress += (red - 0.85) * 0.80;
    clutch_rate = 0.0040 * input->clutch_slip * (0.30 + input->throttle) * (0.40 + red);
    vehicle->oil = clamp01(vehicle->oil - oil_rate * input->dt_s);
    vehicle->coolant_stress = clamp01(vehicle->coolant_stress + 0.0025 * stress * input->dt_s);
    vehicle->clutch = clamp01(vehicle->clutch - clutch_rate * input->dt_s);
}

void zvwi_integrate(struct zvw_vehicle *vehicle, const struct zvw_input *input)
{
    double abr = abrasion(input->surface);
    int i;
    for (i = 0; i < ZVW_WHEELS; ++i)
        wear_wheel(&vehicle->wheel[i], &input->wheel[i], input->dt_s, abr,
                   input->ambient_c);
    wear_power(vehicle, input);
}

bool zvw_evaluate(const struct zvw_vehicle *vehicle, struct zvw_factors *out)
{
    struct zvw_factors next;
    double min_brake = 1.0;
    int i;
    if (!zvwi_vehicle_ok(vehicle) || !out)
        return false;
    memset(&next, 0, sizeof next);
    for (i = 0; i < ZVW_WHEELS; ++i) {
        double excess = vehicle->wheel[i].rotor_c - 450.0;
        double fade = 1.0;
        if (excess > 0.0)
            fade = 1.0 / (1.0 + excess / 220.0);
        next.tread_factor[i] = 0.45 + 0.55 * vehicle->wheel[i].tread;
        next.grip[i] = next.tread_factor[i] * (1.0 - 0.40 * vehicle->wheel[i].carcass);
        next.brake_corner[i] = fade * (0.20 + 0.80 * vehicle->wheel[i].pad);
        next.damping_scale[i] = 0.25 + 0.75 * vehicle->wheel[i].damper;
        if (next.brake_corner[i] < min_brake)
            min_brake = next.brake_corner[i];
    }
    next.brake_torque_scale = min_brake;
    next.power_scale = (0.84 + 0.16 * vehicle->oil) * (1.0 - 0.10 * vehicle->coolant_stress);
    next.friction_scale = 1.0 + 0.12 * (1.0 - vehicle->oil) + 0.08 * vehicle->coolant_stress;
    *out = next;
    return true;
}
