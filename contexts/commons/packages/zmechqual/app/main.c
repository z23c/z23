// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zmechqual/zmechqual.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zmq_report r;
    if (!zmq_qualify_all(&r)) {
        fputs("Engineering qualification failed\n", stderr);
        return 1;
    }
    printf("mass %.6f kg, peak %.6f Nm, stress %.3f MPa, yield margin %.3f\n",
           r.mass_kg, r.peak_torque_nm, r.peak_stress_pa / 1e6, r.yield_margin);
    printf("electrical %.6f J, shaft %.6f J, delivered %.6f J\n",
           r.electrical_j, r.shaft_j, r.delivered_j);
    printf("torque error %.3g -> %.3g Nm, angle error %.3g -> %.3g rad\n",
           r.torque_nm.raw_max, r.torque_nm.compensated_max,
           r.angle_error_rad.raw_max, r.angle_error_rad.compensated_max);
    printf("FNV-1a-64 %016" PRIx64 "\n", r.digest);
    return 0;
}
