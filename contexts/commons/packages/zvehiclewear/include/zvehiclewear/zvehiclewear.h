/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVEHICLEWEAR_H
#define ZVEHICLEWEAR_H

/* Caller-owned component condition. SI units: newtons, metres per second,
 * seconds, degrees Celsius, radians. Corner order is FL, FR, RL, RR.
 * Health fractions lie in [0, 1]. A false return leaves every output and
 * the live vehicle unchanged. */

#include "zchassis/zchassis.h"
#include "ztire/ztire.h"

#include <stddef.h>
#include <stdint.h>

enum zvw_surface {
    ZVW_ASPHALT = 0,
    ZVW_GRAVEL = 1,
    ZVW_TRACK = 2,
    ZVW_ICE = 3
};

enum { ZVW_WHEELS = 4, ZVW_VERSION = 1, ZVW_BLOB_MAX = 384 };

struct zvw_wheel_sample {
    double slip_ratio;
    double slip_angle_rad;
    double load_n;
    double speed_m_s;
    double brake;
    double jounce;
};

struct zvw_input {
    double dt_s;
    double ambient_c;
    double throttle;
    double rpm;
    double redline_rpm;
    double coolant_c;
    double clutch_slip;
    enum zvw_surface surface;
    struct zvw_wheel_sample wheel[ZVW_WHEELS];
};

struct zvw_wheel {
    double tread;   /* 1 fresh (8 mm), 0 bald */
    double carcass; /* 0 sound, 1 flat-spotted */
    double pad;     /* 1 fresh lining, 0 worn through */
    double rotor_c;
    double damper;  /* 1 healthy, 0 exhausted */
};

struct zvw_vehicle {
    struct zvw_wheel wheel[ZVW_WHEELS];
    double oil;            /* 1 fresh, 0 exhausted */
    double coolant_stress; /* 0 none, 1 severe */
    double clutch;         /* 1 fresh, 0 worn out */
};

struct zvw_factors {
    double tread_factor[ZVW_WHEELS];
    double grip[ZVW_WHEELS];
    double brake_corner[ZVW_WHEELS];
    double brake_torque_scale;
    double damping_scale[ZVW_WHEELS];
    double power_scale;
    double friction_scale;
};

struct zvw_cost {
    double tires;
    double brakes;
    double oil;
    double suspension;
    double clutch;
    double total;
};

bool zvw_init(struct zvw_vehicle *vehicle);
bool zvw_step(struct zvw_vehicle *vehicle, const struct zvw_input *input,
              struct zvw_factors *out);
bool zvw_evaluate(const struct zvw_vehicle *vehicle, struct zvw_factors *out);

bool zvw_service_tires(struct zvw_vehicle *vehicle, struct zvw_cost *cost);
bool zvw_service_brakes(struct zvw_vehicle *vehicle, struct zvw_cost *cost);
bool zvw_service_oil(struct zvw_vehicle *vehicle, struct zvw_cost *cost);
bool zvw_service_suspension(struct zvw_vehicle *vehicle, struct zvw_cost *cost);
bool zvw_service_clutch(struct zvw_vehicle *vehicle, struct zvw_cost *cost);
bool zvw_service_all(struct zvw_vehicle *vehicle, struct zvw_cost *cost);

bool zvw_encode(const struct zvw_vehicle *vehicle, uint8_t *out, size_t capacity,
                size_t *out_len);
bool zvw_decode(struct zvw_vehicle *vehicle, const uint8_t *data, size_t len);

bool zvw_surface_from_chassis(enum zchassis_surface surface, enum zvw_surface *out);
bool zvw_export_tread(const struct zvw_vehicle *vehicle,
                      struct zchassis_tread out[ZVW_WHEELS]);
bool zvw_scale_tire(const struct zvw_vehicle *vehicle, unsigned wheel,
                    ztire_model *model);

#endif
