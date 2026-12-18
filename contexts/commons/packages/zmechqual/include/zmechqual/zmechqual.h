// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZMECHQUAL_H
#define ZMECHQUAL_H

#include <stdint.h>

typedef struct {
    double raw_max, compensated_max;
} zmq_error;

typedef struct {
    double volume_m3, min_radius_ratio, mass_kg;
    double electrical_j, shaft_j, delivered_j, angle_rad;
    double peak_torque_nm, peak_stress_pa, peak_strain, yield_margin;
    zmq_error torque_nm, angle_error_rad;
    uint64_t digest;
} zmq_report;

// Square arm section in [0.002, 0.020] m. Clear the report on any failure.
bool zmq_qualify(double side_m, zmq_report *out);
// Reference 12 mm arm. Returns zero on failure, otherwise the report digest.
uint64_t zmq_qualify_all(zmq_report *out);

#endif
