/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zairengine/zairengine.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static struct zcontract_digest digest;

static void sample(double value)
{
    /* Encode signed millionths in little-endian order without struct padding. */
    assert(isfinite(value));
    uint64_t bits = (uint64_t)llround(value * 1e6);
    unsigned char bytes[8];
    for (size_t i = 0; i < sizeof bytes; ++i) {
        bytes[i] = (unsigned char)(bits & UINT64_C(255));
        bits >>= 8;
    }
    assert(zcontract_digest_update(&digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void record(const struct zae_state *s, const struct zae_output *out)
{
    const double values[] = {s->fuel_kg, out->thrust_n, out->torque_nm, out->power_w, out->rpm,
        out->n1, out->n2, out->fuel_flow_kg_s, out->egt_c, out->running, out->overheat};
    for (size_t i = 0; i < sizeof values / sizeof values[0]; ++i) sample(values[i]);
}

static struct zae_state engine(enum zae_kind kind, double fuel)
{
    struct zae_params p;
    struct zae_state s;
    assert(zae_defaults(kind, &p) == ZCONTRACT_OK);
    assert(zae_init(&p, fuel, &s) == ZCONTRACT_OK);
    return s;
}

static struct zae_output step(struct zae_state *s, const struct zae_input *in, double dt)
{
    struct zae_output out;
    assert(zae_step(s, in, dt, &out) == ZCONTRACT_OK);
    record(s, &out);
    return out;
}

static struct zae_output settle(struct zae_state *s, const struct zae_input *in, unsigned frames)
{
    struct zae_output out = {0};
    for (unsigned i = 0; i < frames; ++i) out = step(s, in, 0.25);
    return out;
}

static void atmosphere(void)
{
    struct zae_atmosphere sea, lower, boundary, high;
    assert(zae_isa(0, &sea) == ZCONTRACT_OK);
    assert(zae_isa(10999.999, &lower) == ZCONTRACT_OK);
    assert(zae_isa(11000, &boundary) == ZCONTRACT_OK);
    assert(zae_isa(20000, &high) == ZCONTRACT_OK);
    assert(fabs(sea.pressure_pa - 101325) < 1);
    assert(fabs(sea.sound_mps - 340.294) < 0.01);
    assert(fabs(boundary.temperature_k - 216.65) < 0.001);
    assert(fabs(boundary.pressure_pa - lower.pressure_pa) < 0.01);
    assert(fabs(high.temperature_k - boundary.temperature_k) < 1e-10);
    assert(fabs(high.pressure_pa - 5474.9) < 1);
    assert(high.sigma < boundary.sigma && boundary.sigma < sea.sigma);
    sample(high.pressure_pa);
}

static void piston(void)
{
    struct zae_state sea = engine(ZAE_PISTON_PROP, 80), high = sea, high8 = sea;
    struct zae_input in = {.airspeed_mps = 42, .throttle = 1, .mixture = 1};
    struct zae_output low = settle(&sea, &in, 80);
    in.altitude_m = 6000;
    struct zae_output upper = settle(&high, &in, 80);
    in.altitude_m = 8000;
    struct zae_output upper8 = settle(&high8, &in, 80);
    assert(low.power_w > upper.power_w && upper.power_w > upper8.power_w);
    assert(low.thrust_n > upper.thrust_n && upper.thrust_n > upper8.thrust_n);
    assert(upper8.thrust_n > 0 && upper8.torque_nm > 0);
    assert(low.rpm > 2600 && low.torque_nm > upper.torque_nm);
    assert(fabs(low.power_w - low.torque_nm * low.rpm * 0.10471975511965977) < 1e-6);
    assert(sea.fuel_kg < high.fuel_kg && high.fuel_kg < high8.fuel_kg && high8.fuel_kg < 80);

    in.altitude_m = 0;
    in.mixture = 0.45;
    struct zae_output lean = settle(&sea, &in, 40);
    assert(lean.power_w < low.power_w && lean.fuel_flow_kg_s < low.fuel_flow_kg_s);
}

static void turboprop(void)
{
    struct zae_state sea = engine(ZAE_TURBOPROP, 150), high = sea, above = sea;
    struct zae_input in = {.throttle = 1, .mixture = 1, .airspeed_mps = 55};
    struct zae_output low = settle(&sea, &in, 100);
    in.altitude_m = 2500;
    struct zae_output flat = settle(&high, &in, 100);
    in.altitude_m = 6000;
    struct zae_output upper = settle(&above, &in, 100);
    assert(fabs(flat.power_w - low.power_w) < 1e-6 && flat.power_w > upper.power_w);
    assert(upper.n2 > 0.99 && upper.torque_nm > 0 && upper.thrust_n > 0);
}

static void jet(void)
{
    struct zae_state s = engine(ZAE_AFTERBURNER_JET, 1000);
    struct zae_input in = {.airspeed_mps = 45, .mixture = 1};
    struct zae_output idle = settle(&s, &in, 100);
    in.throttle = 1;
    struct zae_output first = step(&s, &in, 0.25);
    struct zae_output second = settle(&s, &in, 8);
    struct zae_output dry = settle(&s, &in, 100);
    assert(first.n1 > idle.n1 && first.n1 < 0.5 && first.n2 < 0.75);
    assert(second.n1 > first.n1 && second.n1 < 0.93 && dry.n1 > 0.99);
    assert(dry.thrust_n > idle.thrust_n && !dry.overheat);

    in.afterburner = true;
    struct zae_output wet = settle(&s, &in, 100);
    assert(wet.thrust_n >= 1.35 * dry.thrust_n);
    assert(wet.fuel_flow_kg_s >= 2.0 * dry.fuel_flow_kg_s);
    assert(wet.egt_c > dry.egt_c && wet.overheat);

    in.reverser = true;
    assert(settle(&s, &in, 12).thrust_n > 0);
    in.on_ground = true;
    struct zae_output reverse = settle(&s, &in, 20);
    assert(reverse.thrust_n < 0 && reverse.fuel_flow_kg_s > 0);
    in.on_ground = false;
    assert(step(&s, &in, 0).thrust_n > 0);
    in.throttle = 0;
    assert(settle(&s, &in, 100).egt_c < dry.egt_c);

    struct zae_state fan = engine(ZAE_TURBOFAN, 250);
    in = (struct zae_input){.throttle = 1, .mixture = 1};
    struct zae_output fan_dry = settle(&fan, &in, 100);
    in.afterburner = true;
    struct zae_output fan_armed = settle(&fan, &in, 40);
    assert(fabs(fan_armed.thrust_n - fan_dry.thrust_n) < 0.1);
    in.airspeed_mps = 170;
    struct zae_output ram = step(&fan, &in, 0);
    in.altitude_m = 7000;
    struct zae_output lapse = step(&fan, &in, 0);
    assert(ram.thrust_n > fan_dry.thrust_n && ram.thrust_n > lapse.thrust_n);
}

static void reheat_controls(void)
{
    struct zae_state s = engine(ZAE_AFTERBURNER_JET, 500);
    struct zae_input in = {.afterburner = true, .mixture = 1, .throttle = nextafter(0.85, 0)};
    settle(&s, &in, 20);
    assert(s.reheat == 0);

    in.throttle = 0.85;
    settle(&s, &in, 20);
    assert(s.reheat > 0.99);

    in.reverser = true;
    settle(&s, &in, 20);
    assert(s.reheat > 0.99);
    in.on_ground = true;
    struct zae_output reverse = settle(&s, &in, 20);
    assert(reverse.thrust_n < 0 && s.reheat < 1e-6);
}

static void overheat_cycle(enum zae_kind kind)
{
    struct zae_state s = engine(kind, 500);
    struct zae_input in = {.throttle = 1, .mixture = 1,
                           .afterburner = kind == ZAE_AFTERBURNER_JET};
    struct zae_output cold = step(&s, &in, 0);
    assert(cold.running && !cold.overheat);
    struct zae_output hot = settle(&s, &in, 160);
    assert(hot.running && hot.overheat && hot.egt_c > s.params.rated_egt_c);

    in.throttle = 0.75;
    struct zae_output cruise = settle(&s, &in, 160);
    assert(cruise.running && !cruise.overheat && cruise.egt_c < s.params.rated_egt_c);

    double fuel = s.fuel_kg;
    in.throttle = 1;
    in.mixture = 0;
    struct zae_output cutoff = step(&s, &in, 1);
    assert(!cutoff.running && cutoff.fuel_flow_kg_s == 0 && s.fuel_kg == fuel);
    assert(cutoff.egt_c < cruise.egt_c);
}

static void flameout(void)
{
    struct zae_input in = {.airspeed_mps = 44, .throttle = 1, .mixture = 1};
    struct zae_state s = engine(ZAE_TURBOFAN, 0.2);
    double previous = s.fuel_kg;
    bool coasted = false;
    struct zae_output out = {0};
    for (unsigned i = 0; i < 320; ++i) {
        out = step(&s, &in, 0.05);
        assert(s.fuel_kg <= previous);
        previous = s.fuel_kg;
        if (!out.running && out.thrust_n > 0) coasted = true;
    }
    assert(coasted && s.fuel_kg == 0 && !s.running && !out.running);
    assert(out.fuel_flow_kg_s == 0 && out.thrust_n <= 0);

    s = engine(ZAE_PISTON_PROP, 10);
    struct zae_output powered = settle(&s, &in, 20);
    double fuel = s.fuel_kg;
    in.cutoff = true;
    out = step(&s, &in, 0);
    assert(!out.running && out.thrust_n == powered.thrust_n && s.fuel_kg == fuel);
    out = settle(&s, &in, 30);
    assert(out.thrust_n <= 0 && out.egt_c < powered.egt_c && s.fuel_kg == fuel);
    in.airspeed_mps = 0;
    assert(step(&s, &in, 0).thrust_n == 0);
}

static void large_step_flameout(void)
{
    struct zae_state whole = engine(ZAE_TURBOFAN, 150);
    struct zae_input in = {.throttle = 1, .mixture = 1};
    struct zae_output full = settle(&whole, &in, 160);
    whole.fuel_kg = full.fuel_flow_kg_s * 1.16;
    struct zae_state coarse = whole, fine = whole;
    in.throttle = 0;
    struct zae_output one = step(&whole, &in, 8);
    struct zae_output quarter = settle(&coarse, &in, 32);
    struct zae_output twentieth = {0};
    for (unsigned i = 0; i < 160; ++i) twentieth = step(&fine, &in, 0.05);
    assert(whole.fuel_kg == 0 && coarse.fuel_kg == 0 && fine.fuel_kg == 0);
    assert(!one.running && !quarter.running && !twentieth.running);
    assert(fabs(one.thrust_n - quarter.thrust_n) < 1e-9);
    /* The finer steps also resolve the transient fuel burn and cooling. */
    assert(fabs(one.thrust_n - twentieth.thrust_n) < 0.5);
    assert(fabs(one.egt_c - twentieth.egt_c) < 2.0);
}

static void rejected(struct zae_state *s, const struct zae_input *in, double dt)
{
    struct zae_output out;
    memset(&out, 0xa5, sizeof out);
    unsigned char saved_state[sizeof *s], saved_output[sizeof out];
    memcpy(saved_state, s, sizeof *s);
    memcpy(saved_output, &out, sizeof out);
    assert(zae_step(s, in, dt, &out) != ZCONTRACT_OK);
    assert(memcmp(saved_state, s, sizeof *s) == 0);
    assert(memcmp(saved_output, &out, sizeof out) == 0);
}

static void validation(void)
{
    struct zae_state s = engine(ZAE_PISTON_PROP, 25);
    const struct zae_input good = {.altitude_m = 5, .airspeed_mps = 1, .throttle = 1, .mixture = 1};
    const struct {
        size_t offset;
        double value;
    } cases[] = {
        {offsetof(struct zae_input, altitude_m), NAN},
        {offsetof(struct zae_input, altitude_m), INFINITY},
        {offsetof(struct zae_input, altitude_m), -1},
        {offsetof(struct zae_input, altitude_m), 20001},
        {offsetof(struct zae_input, airspeed_mps), NAN},
        {offsetof(struct zae_input, airspeed_mps), INFINITY},
        {offsetof(struct zae_input, airspeed_mps), -1},
        {offsetof(struct zae_input, throttle), NAN},
        {offsetof(struct zae_input, throttle), INFINITY},
        {offsetof(struct zae_input, throttle), -0.1},
        {offsetof(struct zae_input, throttle), 1.1},
        {offsetof(struct zae_input, mixture), NAN},
        {offsetof(struct zae_input, mixture), INFINITY},
        {offsetof(struct zae_input, mixture), -0.1},
        {offsetof(struct zae_input, mixture), 1.1},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        struct zae_input bad = good;
        memcpy((unsigned char *)&bad + cases[i].offset, &cases[i].value, sizeof(double));
        rejected(&s, &bad, 0.1);
    }
    const double invalid[] = {NAN, INFINITY, -0.1};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        rejected(&s, &good, invalid[i]);
        s.fuel_kg = invalid[i];
        rejected(&s, &good, 0.1);
        s.fuel_kg = 25;
    }
    s.params.kind = (enum zae_kind)99;
    rejected(&s, &good, 0.1);
    rejected(&s, nullptr, 0.1);
    s = engine(ZAE_PISTON_PROP, 25);
    unsigned char before[sizeof s];
    memcpy(before, &s, sizeof s);
    assert(zae_step(&s, &good, 0.1, nullptr) != ZCONTRACT_OK);
    assert(zae_init(&s.params, -1, &s) != ZCONTRACT_OK);
    assert(zae_init(nullptr, 1, &s) != ZCONTRACT_OK);
    assert(memcmp(before, &s, sizeof s) == 0);

    struct zae_output out;
    unsigned char unset[sizeof out];
    memset(&out, 0xa5, sizeof out);
    memcpy(unset, &out, sizeof out);
    assert(zae_step(nullptr, &good, 0.1, &out) != ZCONTRACT_OK);
    assert(memcmp(unset, &out, sizeof out) == 0);

    struct zae_atmosphere air;
    unsigned char saved_air[sizeof air];
    memset(&air, 0x5a, sizeof air);
    memcpy(saved_air, &air, sizeof air);
    assert(zae_isa(NAN, &air) != ZCONTRACT_OK);
    assert(zae_isa(0, nullptr) != ZCONTRACT_OK);
    assert(memcmp(saved_air, &air, sizeof air) == 0);
}

int main(void)
{
    zcontract_digest_init(&digest);
    atmosphere();
    piston();
    turboprop();
    jet();
    reheat_controls();
    overheat_cycle(ZAE_PISTON_PROP);
    overheat_cycle(ZAE_TURBOPROP);
    overheat_cycle(ZAE_TURBOFAN);
    overheat_cycle(ZAE_AFTERBURNER_JET);
    flameout();
    large_step_flameout();
    validation();
    uint64_t golden = zcontract_digest_finish(&digest);
    assert(golden == UINT64_C(0x784b44f9fa174c81));
    printf("%016" PRIx64 "\n", golden);
    return 0;
}
