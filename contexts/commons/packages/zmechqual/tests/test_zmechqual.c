// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zmechqual/zmechqual.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool rejects(double side)
{
    zmq_report r;
    unsigned char zero[sizeof r] = {0};
    memset(&r, 0xa5, sizeof r);
    return !zmq_qualify(side, &r) && memcmp(&r, zero, sizeof r) == 0;
}

static bool geometry(const zmq_report *r)
{
    return fabs(r->volume_m3 - 8.64e-6) < 1e-16 &&
           fabs(r->mass_kg - 0.023328) < 1e-12 &&
           r->min_radius_ratio > 0.05 && r->min_radius_ratio <= 1 &&
           fabs(r->peak_stress_pa * 0.012 * 0.012 * 0.012 - 6 * r->peak_torque_nm) < 1e-12 &&
           fabs(r->peak_strain * 68.9e9 - r->peak_stress_pa) < 1e-6 &&
           fabs((r->yield_margin + 1) * r->peak_stress_pa - 276e6) < 1e-5;
}

static bool drive(const zmq_report *r)
{
    return r->delivered_j > 0 && r->shaft_j <= r->electrical_j &&
           fabs(r->delivered_j - r->shaft_j * 0.92) < 1e-10 &&
           r->peak_torque_nm > 0 && r->peak_torque_nm <= 3 &&
           r->peak_stress_pa > 0 && r->yield_margin >= 1 && r->angle_rad > 0;
}

static bool corrected(zmq_error e)
{
    return e.raw_max > 0.02 && e.compensated_max >= 0 && e.compensated_max < 1e-9;
}

static bool wider_arm(const zmq_report *r)
{
    zmq_report other;
    return zmq_qualify(0.020, &other) && other.digest != r->digest &&
           other.mass_kg > r->mass_kg && other.angle_rad < r->angle_rad &&
           other.peak_stress_pa < r->peak_stress_pa;
}

int main(void)
{
    zmq_report r, other;
    uint64_t hash = zmq_qualify_all(&r);
    if (hash != UINT64_C(0xe4ec1f9b102c9d89) || hash != r.digest || hash != zmq_qualify_all(&other))
        return 1;
    if (!geometry(&r) || !drive(&r) || !corrected(r.torque_nm) || !corrected(r.angle_error_rad))
        return 2;
    if (!wider_arm(&r))
        return 3;
    if (zmq_qualify_all(NULL) || zmq_qualify(0.012, NULL))
        return 4;
    const double invalid[] = {NAN, INFINITY, -INFINITY, -1, 0, 0.001, 0.003, 0.021};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i)
        if (!rejects(invalid[i]))
            return 5;
    printf("zmechqual FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
