/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsoundworld/zsoundworld.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zsw_world world;
static double pcm[2048 * 2];
static const uint64_t k_golden = UINT64_C(0xba2fe4be6fb177da);

static int add_box(zsw_v3 lo, zsw_v3 hi, zsw_surface surface, double outdoor)
{
    zsw_room_desc room;
    uint32_t id = 0;
    memset(&room, 0, sizeof room);
    room.min_pt = lo;
    room.max_pt = hi;
    room.surface = surface;
    room.outdoor = outdoor;
    return zsw_add_room(&world, &room, &id) == ZSW_OK;
}

static int add_door(uint32_t a, uint32_t b, double plane, double aperture)
{
    zsw_portal_desc door;
    uint32_t id = 0;
    memset(&door, 0, sizeof door);
    door.room_a = a;
    door.room_b = b;
    door.axis = 0;
    door.plane = plane;
    door.u0 = 0.4;
    door.u1 = 2.4;
    door.v0 = 0.1;
    door.v1 = 2.3;
    door.aperture = aperture;
    door.wall_gain[0] = 0.50;
    door.wall_gain[1] = 0.22;
    door.wall_gain[2] = 0.07;
    door.wall_gain[3] = 0.02;
    return zsw_add_portal(&world, &door, &id) == ZSW_OK;
}

static int listen(double x)
{
    zsw_listener ear;
    memset(&ear, 0, sizeof ear);
    ear.pos = (zsw_v3){x, 1.5, 1.4};
    ear.forward = (zsw_v3){1, 0, 0};
    ear.up = (zsw_v3){0, 0, 1};
    return zsw_set_listener(&world, &ear) == ZSW_OK;
}

static int play(size_t frames, zsw_meters *meters)
{
    size_t i;
    if (zsw_render(&world, pcm, frames, meters) != ZSW_OK) return 0;
    for (i = 0; i < frames * 2; ++i)
        if (!isfinite(pcm[i]) || fabs(pcm[i]) >= 1) return 0;
    return 1;
}

static int build_rooms(void)
{
    if (zsw_init(&world, 48000) != ZSW_OK) return 0;
    if (!add_box((zsw_v3){0, 0, 0}, (zsw_v3){6, 5, 3}, ZSW_CARPET, 0)) return 0;
    if (!add_box((zsw_v3){6, 0, 0}, (zsw_v3){12, 3, 3}, ZSW_TILE, 0)) return 0;
    if (!add_box((zsw_v3){12, -2, 0}, (zsw_v3){36, 6, 4}, ZSW_STONE, 1)) return 0;
    return add_door(0, 1, 6, 1) && add_door(1, 2, 12, 0) && listen(9);
}

static int run_rain_door(zsw_emitter_desc *rain, zsw_meters *shut, zsw_meters *open)
{
    uint32_t rain_id = 0;
    memset(rain, 0, sizeof *rain);
    rain->active = 1;
    rain->kind = ZSW_AMBIENT;
    rain->pos = (zsw_v3){22, 1.5, 1.4};
    rain->gain = 0.9;
    if (zsw_add_emitter(&world, rain, &rain_id) != ZSW_OK) return 0;
    if (!play(2048, shut) || !play(2048, shut)) return 0;
    if (zsw_set_aperture(&world, 1, 1) != ZSW_OK) return 0;
    return play(2048, open) && play(2048, open);
}

static int run_traffic_voice(const zsw_emitter_desc *rain, zsw_tone *slow, zsw_tone *fast,
                             double *low, zsw_meters *hall)
{
    zsw_emitter_desc motor = *rain, voice = *rain;
    uint32_t motor_id = 0, voice_id = 0;
    double high = 0, early = 0;
    motor.kind = ZSW_ENGINE;
    motor.pos.x = 26;
    motor.rpm = 1000;
    motor.throttle = 0.2;
    motor.gain = 0.7;
    voice.kind = ZSW_VOICE;
    voice.pos.x = 10;
    voice.gain = 0.5;
    if (zsw_add_emitter(&world, &motor, &motor_id) != ZSW_OK) return 0;
    if (zsw_add_emitter(&world, &voice, &voice_id) != ZSW_OK) return 0;
    if (zsw_engine_probe(&world, motor_id, slow) != ZSW_OK) return 0;
    motor.rpm = 4500;
    motor.throttle = 0.9;
    motor.vel.x = -28;
    if (zsw_set_emitter(&world, motor_id, &motor) != ZSW_OK) return 0;
    if (zsw_engine_probe(&world, motor_id, fast) != ZSW_OK) return 0;
    if (zsw_room_decay(&world, 1, low, &high, &early) != ZSW_OK) return 0;
    return listen(9) && play(1024, hall);
}

int main(void)
{
    zsw_emitter_desc rain;
    zsw_meters shut, open, hall;
    zsw_tone slow, fast;
    double low = 0;
    if (!build_rooms()) return 1;
    if (!run_rain_door(&rain, &shut, &open)) return 1;
    if (!run_traffic_voice(&rain, &slow, &fast, &low, &hall)) return 1;
    printf("closed_rms %.6f open_rms %.6f open_high %.6f\n", shut.rms, open.rms,
           open.high_ratio);
    printf("engine_hz %.3f doppler %.4f tile_rt60 %.3f\n", fast.hz, fast.doppler,
           low);
    printf("digest %016" PRIx64 "\n", hall.digest);
    if (!(open.rms > shut.rms && fast.hz > slow.hz && fast.doppler > 1)) return 1;
    if (hall.digest != k_golden) return 2;
    return 0;
}
