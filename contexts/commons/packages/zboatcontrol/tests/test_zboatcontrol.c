/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zboatcontrol/zboatcontrol.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const double deg = 3.14159265358979323846 / 180;

static const zbc_config boat = {
    .prop_type = ZBC_SINGLE_SCREW, .density = 1025, .diameter = 0.6, .max_prop_rps = 14,
    .max_rudder_deg = 70, .rudder_rate_rad_s = 0.6,
    .rudder_area = 0.45, .rudder_aft = 2, .rudder_depth = 0.5,
    .prop_aft = 2, .prop_depth = 0.3, .prop_half_spacing = 0.8,
    .bow_max_force = 500, .bow_forward = 2.5, .bow_depth = 0.4,
    .heading_kp = 1.6, .heading_kd = 2.5, .speed_kp = 0.3, .speed_ki = 0.2
};

static const zbc_input calm = {
    .dt = 0.05, .body_to_world = {1, 0, 0, 0}, .submersion = 1, .starboard_submersion = 1,
    .shaft_submergence = 0.3, .starboard_shaft_submergence = 0.3
};

static void record(struct zcontract_digest *digest, double sample)
{
    /* Signed microunits serialized in a fixed byte order. */
    uint64_t value = (uint64_t)llround(sample * 1000000);
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i) {
        bytes[i] = (unsigned char)(value & 255u);
        value >>= 8;
    }
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static zbc_output step(const zbc_config *cfg, const zbc_input *in, zbc_state *state)
{
    zbc_output out;
    assert(zbc_step(cfg, in, state, &out) == ZCONTRACT_OK);
    return out;
}

static void propulsion_and_wash(struct zcontract_digest *digest)
{
    zbc_input in = calm;
    zbc_state state = {0};
    in.throttle = 1;
    zbc_output ahead = step(&boat, &in, &state);
    assert(ahead.prop[0].thrust > 0 && ahead.body.force.z == -ahead.prop[0].thrust);
    assert(ahead.prop[0].shaft_torque > 0);
    in.throttle = -1;
    zbc_output astern = step(&boat, &in, &state);
    assert(astern.prop[0].thrust < 0 && astern.body.force.z > 0);
    assert(fabs(astern.prop[0].thrust / ahead.prop[0].thrust + 0.65) < 1e-12);

    in.throttle = 1;
    in.submersion = 0.5;
    zbc_output shallow = step(&boat, &in, &state);
    assert(shallow.prop[0].thrust > 0 && shallow.prop[0].thrust < ahead.prop[0].thrust);
    in.submersion = 0;
    zbc_output air = step(&boat, &in, &state);
    assert(air.prop[0].thrust == 0 && air.prop[0].shaft_torque == 0 && air.v_wash == 0);

    in = calm;
    in.throttle = 1;
    in.v_flow = 3;
    zbc_output moving = step(&boat, &in, &state);
    assert(fabs(moving.prop[0].advance_ratio - 3 / (14 * 0.6)) < 1e-12);
    assert(moving.prop[0].thrust < ahead.prop[0].thrust);
    assert(moving.prop[0].shaft_torque < ahead.prop[0].shaft_torque);

    in = calm;
    in.helm = 1;
    const zbc_output idle = step(&boat, &in, &state);
    assert(state.rudder_rad == boat.rudder_rate_rad_s * in.dt && idle.body.torque.y == 0);
    in.throttle = 1;
    state = (zbc_state){0};
    const zbc_output wash = step(&boat, &in, &state);
    assert(wash.v_wash > 0 && wash.body.torque.y < idle.body.torque.y);
    assert(wash.body.torque.z < ahead.body.torque.z);

    record(digest, ahead.prop[0].thrust);
    record(digest, astern.prop[0].thrust);
    record(digest, shallow.prop[0].thrust);
    record(digest, moving.prop[0].shaft_torque);
    record(digest, wash.body.torque.y);
    record(digest, wash.body.torque.z);
}

static void cavitation(struct zcontract_digest *digest)
{
    zbc_config cfg = boat;
    cfg.max_prop_rps = 15;
    zbc_input in = calm;
    zbc_state state = {0};
    in.throttle = 1;
    in.v_flow = 3;
    in.shaft_submergence = 0.31;
    const zbc_prop_result shallow = step(&cfg, &in, &state).prop[0];
    in.shaft_submergence = 2.5;
    const zbc_prop_result middle = step(&cfg, &in, &state).prop[0];
    in.shaft_submergence = 5;
    const zbc_prop_result deep = step(&cfg, &in, &state).prop[0];
    /* All three disks are fully immersed, with equal RPM and advance. */
    assert(shallow.advance_ratio == deep.advance_ratio);
    assert(shallow.thrust > 0 && shallow.thrust < 0.95 * deep.thrust);
    assert(shallow.shaft_torque > 0 && shallow.shaft_torque < 0.95 * deep.shaft_torque);
    assert(shallow.thrust < middle.thrust && middle.thrust < deep.thrust);

    in.throttle = 0.5;
    const zbc_prop_result deep_cruise = step(&cfg, &in, &state).prop[0];
    in.shaft_submergence = 0.31;
    const zbc_prop_result shallow_cruise = step(&cfg, &in, &state).prop[0];
    assert(deep_cruise.thrust > 0 && shallow_cruise.thrust == deep_cruise.thrust);
    assert(shallow_cruise.shaft_torque == deep_cruise.shaft_torque);

    cfg.prop_type = ZBC_TWIN_SCREW;
    in.port_throttle = in.starboard_throttle = 1;
    in.starboard_shaft_submergence = 5;
    const zbc_output twin = step(&cfg, &in, &state);
    assert(twin.prop[0].thrust == shallow.thrust && twin.prop[1].thrust == deep.thrust);
    record(digest, shallow.thrust);
    record(digest, shallow.shaft_torque);
    record(digest, middle.thrust);
    record(digest, deep.thrust);
}

static void stall_and_pod(struct zcontract_digest *digest)
{
    zbc_input in = calm;
    zbc_state state = {0};
    in.dt = 3;
    in.v_flow = 2;
    in.helm = 0.5;
    const zbc_output peak = step(&boat, &in, &state);
    in.helm = 1;
    const zbc_output stalled = step(&boat, &in, &state);
    assert(peak.body.torque.y < stalled.body.torque.y && stalled.body.torque.y < 0);
    in.v_flow = -2;
    const zbc_output reverse = step(&boat, &in, &state);
    assert(reverse.body.torque.y == -stalled.body.torque.y);
    assert(reverse.body.torque.z == -stalled.body.torque.z);

    zbc_config pod = boat;
    pod.prop_type = ZBC_AZIMUTH_POD;
    in.body_to_world = (struct zcontract_quatd){sqrt(0.5), 0, -sqrt(0.5), 0};
    in.v_flow = 0;
    in.throttle = 0.5;
    const zbc_output steer = step(&pod, &in, &state);
    assert(steer.body.force.x < 0 && steer.body.force.z < 0 && steer.body.torque.y < 0);
    assert(fabs(steer.world.force.x + steer.body.force.z) < 1e-10);
    assert(fabs(steer.world.force.z - steer.body.force.x) < 1e-10);
    assert(fabs(steer.world.torque.x + steer.body.torque.z) < 1e-10);
    assert(steer.v_wash == 0);
    record(digest, stalled.body.torque.y);
    record(digest, steer.world.force.x);
    record(digest, steer.world.torque.x);
}

static void pivot_and_bow(struct zcontract_digest *digest)
{
    zbc_config twin = boat;
    zbc_input in = calm;
    zbc_state state = {0};
    twin.prop_type = ZBC_TWIN_SCREW;
    in.port_throttle = 0.6;
    in.starboard_throttle = -0.6;
    const zbc_output pivot = step(&twin, &in, &state);
    assert(pivot.prop[0].thrust > 0 && pivot.prop[1].thrust < 0);
    assert(fabs(pivot.body.force.z) < 1e-10 && pivot.body.torque.y < -100);

    twin.max_prop_rps = 25;
    in.port_throttle = 1;
    in.starboard_throttle = -1;
    in.starboard_shaft_submergence = 0.6;
    const zbc_output cavitating_pivot = step(&twin, &in, &state);
    assert(fabs(cavitating_pivot.body.force.z) < 1e-10 && cavitating_pivot.body.torque.y < -100);
    in.starboard_throttle = -0.9;
    const zbc_output unequal = step(&twin, &in, &state);
    in.starboard_throttle = 0;
    const zbc_output full_port = step(&twin, &in, &state);
    in.port_throttle = 0.9;
    const zbc_output matched_port = step(&twin, &in, &state);
    assert(full_port.body.force.z < matched_port.body.force.z);
    assert(fabs(unequal.body.force.z - (full_port.body.force.z - matched_port.body.force.z)) < 1e-10);
    twin.max_prop_rps = boat.max_prop_rps;
    in.starboard_shaft_submergence = calm.starboard_shaft_submergence;
    in.port_throttle = 0.6;
    in.starboard_throttle = -0.6;
    in.submersion = 0.4;
    in.starboard_submersion = 0.7;
    const zbc_output shallow_pivot = step(&twin, &in, &state);
    assert(fabs(shallow_pivot.body.force.z) < 1e-10 && shallow_pivot.body.torque.y < -25);

    in.starboard_submersion = 0;
    assert(step(&twin, &in, &state).body.force.z == 0);
    in.starboard_throttle = 0;
    const zbc_output one_wet = step(&twin, &in, &state);
    assert(one_wet.prop[0].thrust > 0 && one_wet.prop[1].thrust == 0);

    in = calm;
    in.bow = 0.8;
    const zbc_output bow = step(&twin, &in, &state);
    assert(bow.body.force.x == 400 && bow.body.force.z == 0);
    assert(bow.body.torque.y == -1000 && bow.body.torque.z == 160);

    in.bow = 0;
    in.speed_hold = true;
    in.target_speed = 1;
    in.port_throttle = 0.3;
    const zbc_output cruise = step(&twin, &in, &state);
    assert(cruise.prop[0].thrust > cruise.prop[1].thrust && cruise.prop[1].thrust > 0);
    record(digest, pivot.body.torque.y);
    record(digest, cavitating_pivot.body.torque.y);
    record(digest, bow.body.torque.z);
    record(digest, cruise.prop[1].thrust);
}

static void autopilot(struct zcontract_digest *digest)
{
    const double turn = 360 * deg;
    zbc_input in = calm;
    zbc_state state = {0};
    in.heading_hold = true;
    in.speed_hold = true;
    in.heading = 350 * deg;
    in.target_heading = 10 * deg;
    in.target_speed = 3;
    in.v_flow = 2;
    const zbc_output first = step(&boat, &in, &state);
    assert(fabs(first.heading_error - 20 * deg) < 1e-12);
    assert(state.rudder_rad > 0 && first.body.torque.y < 0);
    assert(fabs(state.rudder_rad) <= boat.rudder_rate_rad_s * in.dt);

    zbc_input alternate = in;
    alternate.heading -= turn;
    zbc_state same_state = {0};
    const zbc_output equivalent = step(&boat, &alternate, &same_state);
    assert(fabs(equivalent.heading_error - first.heading_error) < 1e-12);
    assert(equivalent.body.torque.y == first.body.torque.y);
    alternate.yaw_rate = 1;
    zbc_state damped = {0};
    assert(step(&boat, &alternate, &damped).body.torque.y > 0);

    double travel = 0;
    zbc_output out = first;
    for (int tick = 0; tick < 1000; ++tick) {
        /* Integrate a hull with quadratic surge drag and damped yaw. */
        const double previous = state.rudder_rad;
        out = step(&boat, &in, &state);
        assert(fabs(state.rudder_rad - previous) <= boat.rudder_rate_rad_s * in.dt + 1e-12);
        in.v_flow += in.dt * (-out.body.force.z - 20 * in.v_flow * fabs(in.v_flow)) / 450;
        in.yaw_rate += in.dt * (-out.body.torque.y - 350 * in.yaw_rate) / 900;
        const double delta = in.yaw_rate * in.dt;
        travel += delta;
        in.heading = fmod(in.heading + delta + turn, turn);
    }
    assert(travel > 19 * deg && travel < 21 * deg);
    assert(fabs(out.heading_error) < deg && fabs(in.yaw_rate) < 0.01);
    assert(fabs(in.v_flow - in.target_speed) < 0.03);
    record(digest, first.heading_error);
    record(digest, travel);
    record(digest, in.v_flow);
}

static void antipodal_heading(void)
{
    zbc_input in = calm;
    zbc_state state = {0};
    in.heading_hold = true;
    in.target_heading = 180 * deg;
    const zbc_output east = step(&boat, &in, &state);
    in.target_heading = -in.target_heading;
    const zbc_output west = step(&boat, &in, &state);
    assert(east.heading_error < 0 && east.heading_error == west.heading_error);
}

static void rejected(const zbc_config *cfg, const zbc_input *in, zbc_state *state,
                     zbc_output *out, enum zcontract_err expected)
{
    unsigned char saved_state[sizeof *state], saved_out[sizeof *out];
    if (state)
        memcpy(saved_state, state, sizeof saved_state);
    if (out)
        memcpy(saved_out, out, sizeof saved_out);
    assert(zbc_step(cfg, in, state, out) == expected);
    if (state)
        assert(memcmp(saved_state, state, sizeof saved_state) == 0);
    if (out)
        assert(memcmp(saved_out, out, sizeof saved_out) == 0);
}

static void invalid_steps(void)
{
    zbc_config cfg = boat;
    zbc_input in = calm;
    zbc_state state = {0.2, 0.4};
    zbc_output out;
    memset(&out, 0xa5, sizeof out);
    const struct { double *field; double value; } cases[] = {
        {&in.dt, 0}, {&in.dt, -1}, {&in.dt, NAN}, {&in.dt, INFINITY},
        {&in.v_flow, NAN}, {&in.v_flow, -INFINITY}, {&in.heading, NAN},
        {&in.heading, INFINITY}, {&in.yaw_rate, INFINITY}, {&in.target_heading, NAN},
        {&in.target_speed, -INFINITY}, {&in.body_to_world.w, 0},
        {&in.helm, 1.01}, {&in.helm, -1.01}, {&in.throttle, 1.01}, {&in.throttle, NAN},
        {&in.port_throttle, -1.01}, {&in.starboard_throttle, INFINITY}, {&in.bow, -1.1},
        {&in.submersion, 1.01}, {&in.submersion, NAN}, {&in.starboard_submersion, -0.01},
        {&in.shaft_submergence, -0.01}, {&in.starboard_shaft_submergence, INFINITY},
        {&cfg.diameter, 0}, {&cfg.diameter, NAN}, {&cfg.density, -1}, {&cfg.density, INFINITY},
        {&cfg.max_prop_rps, 0}, {&cfg.rudder_rate_rad_s, 0}, {&cfg.max_rudder_deg, 91},
        {&cfg.rudder_area, -0.1}, {&cfg.speed_ki, NAN},
        {&state.rudder_rad, NAN}, {&state.speed_integral, -2}
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        const double saved = *cases[i].field;
        *cases[i].field = cases[i].value;
        rejected(&cfg, &in, &state, &out, ZCONTRACT_INVALID_ARG);
        *cases[i].field = saved;
    }
    cfg.prop_type = (zbc_prop_type)99;
    rejected(&cfg, &in, &state, &out, ZCONTRACT_INVALID_ARG);
    cfg = boat;
    rejected(NULL, &in, &state, &out, ZCONTRACT_INVALID_ARG);
    rejected(&cfg, NULL, &state, &out, ZCONTRACT_INVALID_ARG);
    rejected(&cfg, &in, NULL, &out, ZCONTRACT_INVALID_ARG);
    rejected(&cfg, &in, &state, NULL, ZCONTRACT_INVALID_ARG);

    in.throttle = 1;
    cfg.diameter = DBL_MAX;
    rejected(&cfg, &in, &state, &out, ZCONTRACT_OVERFLOW);

    cfg = boat;
    cfg.speed_ki = DBL_MAX;
    in.speed_hold = true;
    in.target_speed = 2;
    in.dt = 1;
    rejected(&cfg, &in, &state, &out, ZCONTRACT_OVERFLOW);

    cfg = boat;
    in = calm;
    in.heading_hold = true;
    in.yaw_rate = DBL_MAX;
    rejected(&cfg, &in, &state, &out, ZCONTRACT_OVERFLOW);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    propulsion_and_wash(&digest);
    cavitation(&digest);
    stall_and_pod(&digest);
    pivot_and_bow(&digest);
    autopilot(&digest);
    antipodal_heading();
    invalid_steps();
    const uint64_t observed = zcontract_digest_finish(&digest);
    assert(observed == UINT64_C(0xe13397f9be860bf8));
    printf("%016" PRIx64 "\n", observed);
    return 0;
}
