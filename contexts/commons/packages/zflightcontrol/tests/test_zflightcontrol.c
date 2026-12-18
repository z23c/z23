/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zflightcontrol/zflightcontrol.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define DEG (3.14159265358979323846 / 180.0)

static const struct zfc_sample level = {
    .airspeed_mps = 40, .density_kgm3 = 1.225, .load_g = 1, .altitude_m = 1200
};

static void near(double a, double b)
{
    assert(fabs(a - b) < 1e-10);
}

static void hash_output(struct zcontract_digest *digest, const struct zfc_output *o)
{
    const double values[] = {
        o->surfaces.aileron, o->surfaces.elevator, o->surfaces.rudder,
        o->surfaces.flaps, o->surfaces.spoilers, o->surfaces.pitch_trim,
        o->guidance.bank_target_rad, o->guidance.pitch_target_rad,
        o->guidance.vertical_speed_target_mps, o->guidance.heading_error_rad,
        o->guidance.throttle, o->q_bar_pa, o->control_gain,
        o->roll_nm, o->pitch_nm, o->yaw_nm, o->flap_lift_n, o->flap_drag_n,
        o->spoiler_lift_n, o->spoiler_drag_n,
        o->alpha_prot_active, o->bank_prot_active, o->load_prot_active
    };
    /* Quantize to millionths and hash little-endian integers in field order. */
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i) {
        uint64_t value = (uint64_t)(int64_t)llround(values[i] * 1e6);
        uint8_t bytes[8];
        for (size_t byte = 0; byte < sizeof bytes; ++byte) {
            bytes[byte] = (uint8_t)value;
            value >>= 8;
        }
        assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
    }
}

static struct zfc_output step(struct zcontract_digest *digest, const struct zfc_config *config,
                              struct zfc_state *state, struct zfc_sample sample,
                              struct zfc_command command, double dt)
{
    struct zfc_output out;
    assert(zfc_step(config, state, &sample, &command, dt, &out) == ZCONTRACT_OK);
    hash_output(digest, &out);
    return out;
}

static void actuators(const struct zfc_config *config, struct zcontract_digest *digest)
{
    struct zfc_state state = {0};
    struct zfc_command command = {
        .mode = ZFC_MODE_DIRECT, .roll = 1, .pitch = 1, .yaw = -1, .trim = 1
    };
    struct zfc_output out = step(digest, config, &state, level, command, 0);
    near(out.surfaces.aileron, 0);
    near(out.surfaces.elevator, 0);
    near(out.q_bar_pa, 980);
    out = step(digest, config, &state, level, command, 0.1);
    near(out.surfaces.aileron, 6 * DEG);
    near(out.surfaces.elevator, 4.5 * DEG);
    near(out.surfaces.rudder, -5 * DEG);
    near(out.surfaces.pitch_trim, 0.3 * DEG);
    out = step(digest, config, &state, level, command, 0.1);
    near(out.surfaces.aileron, 12 * DEG);
    near(out.surfaces.elevator, 9 * DEG);
    assert(out.roll_nm > 0 && out.pitch_nm > 0 && out.yaw_nm < 0);
    assert(out.flap_lift_n == 0 && out.spoiler_drag_n == 0);

    command.flaps = 1;
    out = step(digest, config, &state, level, command, 0.5);
    near(out.surfaces.flaps, 4 * DEG);
    assert(out.flap_lift_n > 0 && out.flap_drag_n > 0);
    const double flap_lift = out.flap_lift_n;
    command.spoilers = 1;
    out = step(digest, config, &state, level, command, 0.5);
    near(out.surfaces.spoilers, 22.5 * DEG);
    assert(out.spoiler_lift_n < 0 && out.spoiler_drag_n > 0);
    assert(out.flap_lift_n > flap_lift);

    out = step(digest, config, &state, level, command, 10);
    near(out.surfaces.flaps, 40 * DEG);
    near(out.surfaces.spoilers, 55 * DEG);
    near(out.surfaces.aileron, 25 * DEG);
    near(out.surfaces.rudder, -28 * DEG);
    near(out.surfaces.pitch_trim, 8 * DEG);
    const double slow = out.surfaces.elevator;
    near(slow, 30 * DEG);
    struct zfc_sample fast = level;
    fast.airspeed_mps = 180;
    out = step(digest, config, &state, fast, command, 10);
    near(out.q_bar_pa, 19845);
    near(out.q_bar_pa * out.control_gain, config->reference_q_pa);
    near(out.surfaces.elevator, slow * out.control_gain);
    assert(out.surfaces.elevator < slow / 4);
    fast.density_kgm3 = 0;
    out = step(digest, config, &state, fast, command, 10);
    assert(out.q_bar_pa == 0 && out.roll_nm == 0 && out.pitch_nm == 0 && out.yaw_nm == 0);
}

static void envelope(const struct zfc_config *config, struct zcontract_digest *digest)
{
    struct zfc_state state = {0};
    struct zfc_sample sample = level;
    sample.alpha_rad = 16 * DEG;
    sample.bank_rad = 70 * DEG;
    sample.load_g = -1.5;
    struct zfc_command command = {.mode = ZFC_MODE_NORMAL_FBW, .roll = 1, .pitch = 1, .trim = 1};
    struct zfc_output out = step(digest, config, &state, sample, command, 4);
    assert(out.alpha_prot_active && out.bank_prot_active && out.load_prot_active);
    assert(out.surfaces.elevator < 0 && out.pitch_nm < 0);
    assert(out.surfaces.aileron < 0 && out.roll_nm < 0);

    command.mode = ZFC_MODE_DIRECT;
    out = step(digest, config, &state, sample, command, 4);
    assert(!out.alpha_prot_active && !out.bank_prot_active && !out.load_prot_active);
    near(out.surfaces.aileron, 25 * DEG);
    near(out.surfaces.elevator, 30 * DEG);
    near(out.surfaces.rudder, 0);

    command.mode = ZFC_MODE_NORMAL_FBW;
    command.trim = 0;
    sample = level;
    const double initial = out.surfaces.elevator;
    double previous = initial;
    for (int alpha_deg = 13; alpha_deg <= 18; ++alpha_deg) {
        sample.alpha_rad = alpha_deg * DEG;
        out = step(digest, config, &state, sample, command, 4);
        assert(out.alpha_prot_active && out.surfaces.elevator < previous);
        previous = out.surfaces.elevator;
    }
    assert(out.surfaces.elevator < 0);

    command.pitch = -1;
    sample.alpha_rad = -13 * DEG;
    out = step(digest, config, &state, sample, command, 4);
    assert(out.alpha_prot_active && out.surfaces.elevator > -initial);
    sample.alpha_rad = -0.5;
    out = step(digest, config, &state, sample, command, 4);
    assert(out.alpha_prot_active && out.surfaces.elevator > 0 && out.pitch_nm > 0);

    sample.load_g = 3;
    out = step(digest, config, &state, sample, command, 4);
    assert(out.alpha_prot_active && out.load_prot_active && out.pitch_nm > 0);

    command.mode = ZFC_MODE_DIRECT;
    out = step(digest, config, &state, sample, command, 4);
    assert(!out.alpha_prot_active);
    near(out.surfaces.elevator, -30 * DEG);
}

static void load_and_yaw(const struct zfc_config *config, struct zcontract_digest *digest)
{
    struct zfc_config aerobatic = *config;
    aerobatic.category = ZFC_AEROBATIC;
    const struct {
        double g, pitch, civil_direction, aerobatic_direction;
    } cases[] = {
        { 2.6,  1, -1,  1}, {-1.1, -1,  1, -1},
        { 7.6,  1, -1, -1}, {-3.1, -1,  1,  1}
    };
    struct zfc_state state = {0};
    struct zfc_sample sample = level;
    struct zfc_command command = {.mode = ZFC_MODE_NORMAL_FBW};
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        sample.load_g = cases[i].g;
        command.pitch = cases[i].pitch;
        struct zfc_output out = step(digest, config, &state, sample, command, 4);
        assert(out.load_prot_active && out.pitch_nm * cases[i].civil_direction > 0);
        out = step(digest, &aerobatic, &state, sample, command, 4);
        assert(out.pitch_nm * cases[i].aerobatic_direction > 0);
        assert(out.load_prot_active == (i >= 2));
    }

    command.pitch = 0;
    sample = level;
    sample.yaw_rate_rad_s = 0.4;
    struct zfc_output out = step(digest, config, &state, sample, command, 4);
    assert(out.yaw_nm < 0);
    sample.yaw_rate_rad_s = -0.4;
    out = step(digest, config, &state, sample, command, 4);
    assert(out.yaw_nm > 0);
    sample.yaw_rate_rad_s = 0;
    sample.bank_rad = 30 * DEG;
    out = step(digest, config, &state, sample, command, 4);
    assert(out.yaw_nm > 0);
    sample.yaw_rate_rad_s = 9.80665 * sin(sample.bank_rad) / sample.airspeed_mps;
    out = step(digest, config, &state, sample, command, 4);
    near(out.yaw_nm, 0);
    sample.beta_rad = 0.1;
    out = step(digest, config, &state, sample, command, 4);
    assert(out.yaw_nm > 0);
    sample.beta_rad = -0.1;
    out = step(digest, config, &state, sample, command, 4);
    assert(out.yaw_nm < 0);
}

static void returning_bank(const struct zfc_config *config, struct zcontract_digest *digest)
{
    struct zfc_state state = {0};
    for (int direction = -1; direction <= 1; direction += 2) {
        struct zfc_sample sample = level;
        sample.bank_rad = direction * 80 * DEG;
        sample.roll_rate_rad_s = -direction * 2;
        const struct zfc_command command = {.mode = ZFC_MODE_NORMAL_FBW, .roll = direction};
        const struct zfc_output out = step(digest, config, &state, sample, command, 4);
        assert(out.bank_prot_active && out.roll_nm * direction < 0);
    }
}

static void autopilot(const struct zfc_config *config, struct zcontract_digest *digest)
{
    struct zfc_state state = {0};
    struct zfc_sample sample = level;
    sample.heading_rad = 355 * DEG;
    struct zfc_command command = {
        .mode = ZFC_MODE_NORMAL_FBW, .holds = ZFC_HDG_HOLD | ZFC_ALT_HOLD | ZFC_SPEED_HOLD,
        .target_heading_rad = 10 * DEG, .target_altitude_m = 1500,
        .target_speed_mps = 50, .throttle = 0.5
    };
    struct zfc_output out = step(digest, config, &state, sample, command, 1);
    near(out.guidance.heading_error_rad, 15 * DEG);
    near(out.guidance.bank_target_rad, 15 * DEG);
    near(out.guidance.vertical_speed_target_mps, 8);
    assert(out.guidance.pitch_target_rad > 0);
    assert(out.surfaces.aileron > 0 && out.surfaces.elevator > 0);
    near(out.guidance.throttle, 0.85);

    sample.heading_rad = 10 * DEG;
    sample.altitude_m = 1600;
    command.target_heading_rad = 355 * DEG;
    command.target_speed_mps = 5;
    out = step(digest, config, &state, sample, command, 1);
    near(out.guidance.bank_target_rad, -15 * DEG);
    assert(out.guidance.pitch_target_rad < 0 && out.surfaces.elevator < 0);
    near(out.guidance.throttle, 0);
    command.target_speed_mps = 300;
    out = step(digest, config, &state, sample, command, 1);
    near(out.guidance.throttle, 1);

    command.mode = ZFC_MODE_DIRECT;
    out = step(digest, config, &state, sample, command, 1);
    near(out.guidance.throttle, 0.5);
    near(out.surfaces.aileron, 0);
    near(out.surfaces.elevator, 0);
}

static void rejected(const struct zfc_config *config, struct zfc_state *state,
                     const struct zfc_sample *sample, const struct zfc_command *command,
                     double dt, struct zfc_output *out, enum zcontract_err expected)
{
    unsigned char state_before[sizeof *state], out_before[sizeof *out];
    if (state)
        memcpy(state_before, state, sizeof state_before);
    if (out)
        memcpy(out_before, out, sizeof out_before);
    assert(zfc_step(config, state, sample, command, dt, out) == expected);
    if (state)
        assert(memcmp(state_before, state, sizeof state_before) == 0);
    if (out)
        assert(memcmp(out_before, out, sizeof out_before) == 0);
}

static void invalid_values(const struct zfc_config *config, struct zfc_state *state,
                           struct zfc_output *out)
{
    struct zfc_sample sample = level;
    struct zfc_command command = {0};
    const struct { double *field, invalid; } cases[] = {
        {&sample.airspeed_mps, -1}, {&sample.airspeed_mps, NAN},
        {&sample.density_kgm3, -1}, {&sample.density_kgm3, INFINITY},
        {&sample.alpha_rad, NAN}, {&sample.beta_rad, INFINITY},
        {&sample.bank_rad, NAN}, {&sample.pitch_rad, -INFINITY},
        {&sample.heading_rad, INFINITY}, {&sample.roll_rate_rad_s, NAN},
        {&sample.pitch_rate_rad_s, INFINITY}, {&sample.yaw_rate_rad_s, NAN},
        {&sample.altitude_m, INFINITY}, {&sample.vertical_speed_mps, NAN},
        {&sample.load_g, INFINITY},
        {&command.roll, -1.01}, {&command.pitch, 1.01}, {&command.yaw, NAN},
        {&command.trim, -2}, {&command.flaps, -0.01}, {&command.flaps, INFINITY},
        {&command.spoilers, 1.01}, {&command.throttle, -0.01},
        {&command.target_speed_mps, -1}, {&command.target_speed_mps, NAN},
        {&command.target_heading_rad, INFINITY}, {&command.target_altitude_m, NAN}
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        const double valid = *cases[i].field;
        *cases[i].field = cases[i].invalid;
        rejected(config, state, &sample, &command, 1, out, ZCONTRACT_OUT_OF_RANGE);
        *cases[i].field = valid;
    }

    const double invalid_dt[] = {-0.1, NAN, INFINITY};
    for (size_t i = 0; i < sizeof invalid_dt / sizeof *invalid_dt; ++i)
        rejected(config, state, &sample, &command, invalid_dt[i], out, ZCONTRACT_OUT_OF_RANGE);

    command.mode = (enum zfc_mode)9;
    rejected(config, state, &sample, &command, 1, out, ZCONTRACT_OUT_OF_RANGE);
    command.mode = ZFC_MODE_NORMAL_FBW;
    command.holds = 8;
    rejected(config, state, &sample, &command, 1, out, ZCONTRACT_OUT_OF_RANGE);
    command.holds = 0;

    struct zfc_config bad_config = *config;
    bad_config.reference_q_pa = 0;
    rejected(&bad_config, state, &sample, &command, 1, out, ZCONTRACT_OUT_OF_RANGE);
    state->surfaces.rudder = 1;
    rejected(config, state, &sample, &command, 1, out, ZCONTRACT_OUT_OF_RANGE);
    state->surfaces.rudder = 0;
    sample.airspeed_mps = DBL_MAX;
    rejected(config, state, &sample, &command, 1, out, ZCONTRACT_OVERFLOW);
    bad_config = *config;
    bad_config.wing_area_m2 = DBL_MAX;
    rejected(&bad_config, state, &level, &command, 1, out, ZCONTRACT_OVERFLOW);
}

static void validation(const struct zfc_config *config)
{
    struct zfc_state state = {.surfaces = {.aileron = 0.1, .flaps = 0.2}};
    struct zfc_output out;
    memset(&out, 0xa5, sizeof out);
    invalid_values(config, &state, &out);

    const struct zfc_command command = {0};
    const struct {
        const struct zfc_config *config;
        struct zfc_state *state;
        const struct zfc_sample *sample;
        const struct zfc_command *command;
        struct zfc_output *out;
    } cases[] = {
        {NULL, &state, &level, &command, &out},
        {config, NULL, &level, &command, &out},
        {config, &state, NULL, &command, &out},
        {config, &state, &level, NULL, &out},
        {config, &state, &level, &command, NULL}
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i)
        rejected(cases[i].config, cases[i].state, cases[i].sample, cases[i].command,
                 1, cases[i].out, ZCONTRACT_INVALID_ARG);

    const struct zair_params bad_aircraft = {0};
    struct zfc_config rejected_config = *config;
    unsigned char before[sizeof rejected_config];
    memcpy(before, &rejected_config, sizeof before);
    assert(zfc_config_from_aircraft(&bad_aircraft, ZFC_CIVIL, &rejected_config)
           == ZCONTRACT_OUT_OF_RANGE);
    assert(zfc_config_from_aircraft(NULL, ZFC_CIVIL, &rejected_config) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, &rejected_config, sizeof before) == 0);
}

int main(void)
{
    struct zair_params aircraft;
    struct zfc_config config;
    assert(zair_default_trainer(&aircraft));
    assert(zfc_config_from_aircraft(&aircraft, ZFC_CIVIL, &config) == ZCONTRACT_OK);
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    actuators(&config, &digest);
    envelope(&config, &digest);
    returning_bank(&config, &digest);
    load_and_yaw(&config, &digest);
    autopilot(&config, &digest);
    validation(&config);
    const uint64_t actual = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", actual);
    assert(actual == UINT64_C(0x790380577f2ec65d));
    return 0;
}
