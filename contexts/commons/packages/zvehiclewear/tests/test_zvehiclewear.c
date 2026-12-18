/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "zvehiclewear/zvehiclewear.h"

static const uint64_t GOLDEN = UINT64_C(0x02aef4a851baabd0);

static void mix(uint64_t *digest, const void *data, size_t n)
{
    const uint8_t *bytes = data;
    size_t i;
    for (i = 0; i < n; ++i)
        *digest = (*digest ^ bytes[i]) * UINT64_C(1099511628211);
}

static struct zvw_input cruise(void)
{
    struct zvw_input in;
    int i;
    memset(&in, 0, sizeof in);
    in.dt_s = 0.1;
    in.ambient_c = 20.0;
    in.throttle = 0.15;
    in.rpm = 1800.0;
    in.redline_rpm = 7000.0;
    in.coolant_c = 90.0;
    in.surface = ZVW_ASPHALT;
    for (i = 0; i < ZVW_WHEELS; ++i) {
        in.wheel[i].slip_ratio = 0.02;
        in.wheel[i].slip_angle_rad = 0.004;
        in.wheel[i].load_n = 3200.0;
        in.wheel[i].speed_m_s = 28.0;
        in.wheel[i].brake = 0.02;
        in.wheel[i].jounce = 0.04;
    }
    return in;
}

static struct zvw_input gravel(void)
{
    struct zvw_input in = cruise();
    int i;
    in.throttle = 0.70;
    in.rpm = 5500.0;
    in.surface = ZVW_GRAVEL;
    for (i = 0; i < ZVW_WHEELS; ++i) {
        in.wheel[i].slip_ratio = 0.40;
        in.wheel[i].slip_angle_rad = 0.28;
        in.wheel[i].load_n = 6800.0;
        in.wheel[i].speed_m_s = 24.0;
        in.wheel[i].brake = 0.80;
        in.wheel[i].jounce = 1.60;
    }
    return in;
}

static int run_for(struct zvw_vehicle *vehicle, const struct zvw_input *in, int steps,
                   struct zvw_factors *out)
{
    int i;
    for (i = 0; i < steps; ++i)
        if (!zvw_step(vehicle, in, out))
            return 0;
    return 1;
}

static void scenario_abrasion(uint64_t *digest)
{
    struct zvw_vehicle gentle, hard, ice, track;
    struct zvw_input g = cruise();
    struct zvw_input h = gravel();
    struct zvw_input cold = cruise();
    struct zvw_input hot = cruise();
    struct zvw_factors fg, fh;
    int i;
    zvw_init(&gentle);
    zvw_init(&hard);
    assert(run_for(&gentle, &g, 600, &fg));
    assert(run_for(&hard, &h, 600, &fh));
    for (i = 0; i < ZVW_WHEELS; ++i) {
        assert(hard.wheel[i].tread < gentle.wheel[i].tread);
        assert(hard.wheel[i].carcass > gentle.wheel[i].carcass);
        assert(hard.wheel[i].pad < gentle.wheel[i].pad);
        assert(hard.wheel[i].rotor_c > gentle.wheel[i].rotor_c);
    }
    cold.surface = ZVW_ICE;
    hot.surface = ZVW_TRACK;
    zvw_init(&ice);
    zvw_init(&track);
    assert(run_for(&ice, &cold, 100, &fg));
    assert(run_for(&track, &hot, 100, &fh));
    assert(track.wheel[0].tread < ice.wheel[0].tread);
    mix(digest, &gentle, sizeof gentle);
    mix(digest, &hard, sizeof hard);
}

static void scenario_fade(uint64_t *digest)
{
    struct zvw_vehicle vehicle;
    struct zvw_input in = cruise();
    struct zvw_factors factors;
    double prev;
    int i;
    zvw_init(&vehicle);
    in.throttle = 0.0;
    in.surface = ZVW_TRACK;
    for (i = 0; i < ZVW_WHEELS; ++i) {
        in.wheel[i].brake = 1.0;
        in.wheel[i].speed_m_s = 40.0;
        in.wheel[i].slip_ratio = -0.18;
        in.wheel[i].load_n = 5500.0;
    }
    assert(run_for(&vehicle, &in, 50, &factors));
    assert(vehicle.wheel[0].rotor_c > 450.0);
    assert(factors.brake_torque_scale < 0.75);
    mix(digest, &factors.brake_torque_scale, sizeof factors.brake_torque_scale);
    prev = factors.brake_torque_scale;
    for (i = 0; i < ZVW_WHEELS; ++i) {
        in.wheel[i].brake = 0.0;
        in.wheel[i].speed_m_s = 32.0;
        in.wheel[i].slip_ratio = 0.02;
    }
    for (i = 0; i < 80; ++i) {
        assert(zvw_step(&vehicle, &in, &factors));
        assert(factors.brake_torque_scale + 1e-12 >= prev);
        prev = factors.brake_torque_scale;
    }
    assert(factors.brake_torque_scale > 0.95);
    mix(digest, &vehicle, sizeof vehicle);
}

static void scenario_service(uint64_t *digest)
{
    struct zvw_vehicle vehicle, pre, decoded, poisoned, brakes;
    struct zvw_input in = gravel();
    struct zvw_factors factors;
    struct zvw_cost cost, held;
    uint8_t blob[ZVW_BLOB_MAX], flipped[ZVW_BLOB_MAX], tiny[8], tiny_before[8];
    size_t n = 0;
    size_t held_len = 99;
    int i;
    in.rpm = 6900.0;
    in.throttle = 1.0;
    in.coolant_c = 120.0;
    in.clutch_slip = 0.60;
    zvw_init(&vehicle);
    assert(run_for(&vehicle, &in, 200, &factors));
    assert(vehicle.wheel[0].tread < 0.95);
    assert(vehicle.wheel[0].pad < 0.99);
    assert(vehicle.oil < 0.99);
    pre = vehicle;
    memset(&held, 0x11, sizeof held);
    cost = held;
    assert(zvw_service_tires(&vehicle, &cost));
    assert(cost.tires > 0.0);
    assert(cost.brakes == 0.0);
    assert(cost.oil == 0.0);
    assert(cost.suspension == 0.0);
    assert(cost.clutch == 0.0);
    for (i = 0; i < ZVW_WHEELS; ++i) {
        assert(vehicle.wheel[i].tread == 1.0);
        assert(vehicle.wheel[i].carcass == 0.0);
        assert(vehicle.wheel[i].pad == pre.wheel[i].pad);
        assert(vehicle.wheel[i].rotor_c == pre.wheel[i].rotor_c);
        assert(vehicle.wheel[i].damper == pre.wheel[i].damper);
    }
    assert(vehicle.oil == pre.oil);
    assert(vehicle.coolant_stress == pre.coolant_stress);
    assert(vehicle.clutch == pre.clutch);
    brakes = pre;
    assert(zvw_service_brakes(&brakes, &cost));
    assert(brakes.wheel[0].pad == 1.0);
    assert(brakes.wheel[0].tread == pre.wheel[0].tread);
    assert(zvw_encode(&vehicle, blob, sizeof blob, &n));
    memset(&decoded, 0x5a, sizeof decoded);
    assert(zvw_decode(&decoded, blob, n));
    assert(memcmp(&vehicle, &decoded, sizeof vehicle) == 0);
    memcpy(flipped, blob, n);
    flipped[n / 2] ^= 0x01u;
    poisoned = decoded;
    assert(!zvw_decode(&poisoned, flipped, n));
    assert(memcmp(&poisoned, &decoded, sizeof poisoned) == 0);
    poisoned = decoded;
    assert(!zvw_decode(&poisoned, blob, n - 1));
    assert(memcmp(&poisoned, &decoded, sizeof poisoned) == 0);
    memset(tiny, 0xa5, sizeof tiny);
    memcpy(tiny_before, tiny, sizeof tiny);
    held_len = 99;
    assert(!zvw_encode(&vehicle, tiny, sizeof tiny, &held_len));
    assert(memcmp(tiny, tiny_before, sizeof tiny) == 0);
    assert(held_len == 99);
    mix(digest, blob, n);
    mix(digest, &cost, sizeof cost);
}

static void expect_step_same(struct zvw_vehicle *vehicle, const struct zvw_input *in)
{
    struct zvw_vehicle before = *vehicle;
    struct zvw_factors factors, saved;
    memset(&factors, 0x3c, sizeof factors);
    saved = factors;
    assert(!zvw_step(vehicle, in, &factors));
    assert(memcmp(vehicle, &before, sizeof before) == 0);
    assert(memcmp(&factors, &saved, sizeof factors) == 0);
}

static void bad_dt(struct zvw_input *in) { in->dt_s = -0.1; }
static void bad_dt_nan(struct zvw_input *in) { in->dt_s = NAN; }
static void bad_dt_inf(struct zvw_input *in) { in->dt_s = INFINITY; }
static void bad_load(struct zvw_input *in) { in->wheel[1].load_n = -1.0; }
static void bad_speed(struct zvw_input *in) { in->wheel[0].speed_m_s = -0.01; }
static void bad_brake(struct zvw_input *in) { in->wheel[2].brake = -0.2; }
static void bad_brake_hi(struct zvw_input *in) { in->wheel[2].brake = 1.1; }
static void bad_throttle(struct zvw_input *in) { in->throttle = -0.05; }
static void bad_jounce(struct zvw_input *in) { in->wheel[3].jounce = -0.5; }
static void bad_slip(struct zvw_input *in) { in->wheel[0].slip_ratio = NAN; }
static void bad_surface(struct zvw_input *in) { in->surface = (enum zvw_surface)99; }
static void bad_clutch(struct zvw_input *in) { in->clutch_slip = 1.5; }
static void bad_rpm(struct zvw_input *in) { in->rpm = -10.0; }
static void bad_redline(struct zvw_input *in) { in->redline_rpm = 0.0; }

static void scenario_reject(void)
{
    void (*const fn[])(struct zvw_input *) = {
        bad_dt, bad_dt_nan, bad_dt_inf, bad_load, bad_speed, bad_brake, bad_brake_hi,
        bad_throttle, bad_jounce, bad_slip, bad_surface, bad_clutch, bad_rpm, bad_redline
    };
    struct zvw_vehicle vehicle, before;
    struct zvw_input base = cruise();
    struct zvw_factors factors, saved;
    struct zvw_cost cost, cost_saved;
    size_t i;
    zvw_init(&vehicle);
    for (i = 0; i < sizeof fn / sizeof fn[0]; ++i) {
        struct zvw_input in = base;
        fn[i](&in);
        expect_step_same(&vehicle, &in);
    }
    before = vehicle;
    memset(&factors, 0x3c, sizeof factors);
    saved = factors;
    assert(!zvw_step(NULL, &base, &factors));
    assert(!zvw_step(&vehicle, NULL, &factors));
    assert(!zvw_step(&vehicle, &base, NULL));
    assert(memcmp(&vehicle, &before, sizeof before) == 0);
    assert(memcmp(&factors, &saved, sizeof factors) == 0);
    vehicle.wheel[2].tread = 1.5;
    expect_step_same(&vehicle, &base);
    vehicle.wheel[2].tread = 1.0;
    vehicle.oil = NAN;
    expect_step_same(&vehicle, &base);
    vehicle.oil = 1.0;
    vehicle.wheel[0].pad = -0.01;
    expect_step_same(&vehicle, &base);
    memset(&cost, 0x2b, sizeof cost);
    cost_saved = cost;
    before = vehicle;
    assert(!zvw_service_oil(&vehicle, &cost));
    assert(memcmp(&vehicle, &before, sizeof before) == 0);
    assert(memcmp(&cost, &cost_saved, sizeof cost) == 0);
    zvw_init(&vehicle);
    base.wheel[0].slip_ratio = -0.25;
    base.wheel[0].slip_angle_rad = -0.20;
    assert(zvw_step(&vehicle, &base, &factors));
    assert(vehicle.wheel[0].tread < 1.0);
}

static void scenario_bridge(void)
{
    struct zvw_vehicle vehicle;
    struct zvw_factors factors;
    struct zchassis_tread tread[ZVW_WHEELS];
    ztire_model model;
    enum zvw_surface surface = ZVW_ICE;
    double peak_x;
    double peak_y;
    memset(&model, 0, sizeof model);
    model.x.d = 1.1;
    model.y.d = 1.05;
    zvw_init(&vehicle);
    vehicle.wheel[1].tread = 0.40;
    vehicle.wheel[1].carcass = 0.25;
    assert(zvw_surface_from_chassis(ZC_GRAVEL, &surface));
    assert(surface == ZVW_GRAVEL);
    assert(zvw_surface_from_chassis(ZC_WET, &surface));
    assert(surface == ZVW_ASPHALT);
    assert(!zvw_surface_from_chassis((enum zchassis_surface)40, &surface));
    assert(surface == ZVW_ASPHALT);
    assert(zvw_export_tread(&vehicle, tread));
    assert(tread[1].wear == 0.60);
    peak_x = model.x.d;
    peak_y = model.y.d;
    assert(zvw_evaluate(&vehicle, &factors));
    assert(zvw_scale_tire(&vehicle, 1, &model));
    assert(model.x.d == peak_x * factors.grip[1]);
    assert(model.y.d == peak_y * factors.grip[1]);
    assert(model.x.d < peak_x);
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    scenario_abrasion(&digest);
    scenario_fade(&digest);
    scenario_service(&digest);
    scenario_reject();
    scenario_bridge();
    printf("%016" PRIx64 "\n", digest);
    assert(digest == GOLDEN);
    return 0;
}
