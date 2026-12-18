/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvehicleaudio/zvehicleaudio.h"

#include "zchassis/zchassis.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static zva_synth synth;
    static float pcm[2048];
    struct zchassis_coupe coupe = zchassis_sports_coupe();
    struct zcontract_digest digest;
    zva_drive drive;
    zva_meters meters;
    int i;
    if (zvehicleaudio_init(&synth, 48000) != ZCONTRACT_OK) return 1;
    drive = (zva_drive){0};
    drive.sample_rate = 48000;
    drive.cylinders = 4;
    drive.surface = ZVA_ASPHALT;
    drive.place = ZVA_EXTERIOR_PASSBY;
    drive.ear.forward.z = 1;
    drive.ear.up.y = 1;
    drive.vehicle_pos.x = -8;
    drive.vehicle_vel.x = 28;
    zcontract_digest_init(&digest);
    for (i = 0; i < 3; ++i) {
        drive.gear = i + 1;
        drive.gear_ratio = coupe.ratio[i];
        drive.rpm = 1600 + 1800 * i;
        drive.throttle = 0.35 + 0.25 * i;
        drive.engine_load = drive.throttle;
        drive.speed_mps = 8 + 12 * i;
        if (zvehicleaudio_render(&synth, &drive, pcm, 512, &meters) != ZCONTRACT_OK) return 1;
        zcontract_digest_update(&digest, pcm, 512 * 2 * sizeof(float));
    }
    printf("%016" PRIx64 "\n", zcontract_digest_finish(&digest));
    return 0;
}
