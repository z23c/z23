/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zvehiclecontrol/zvehiclecontrol.h"
#include "zcontract/zcontract.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void hash_word(struct zcontract_digest *digest, int64_t value)
{
    uint64_t word = (uint64_t)value;
    unsigned char bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i) {
        bytes[i] = (unsigned char)(word & 0xff);
        word >>= 8;
    }
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void hash_output(struct zcontract_digest *digest, const struct zvc_output *out)
{
    const double values[] = {out->rack_angle, out->delta_fl, out->delta_fr,
                             out->r_target, out->throttle_out,
                             out->brake_torque[ZVC_FL], out->brake_torque[ZVC_FR],
                             out->brake_torque[ZVC_RL], out->brake_torque[ZVC_RR]};
    for (unsigned i = 0; i < sizeof values / sizeof values[0]; ++i)
        hash_word(digest, llround(values[i] * 1e9));
    hash_word(digest, out->gear_req);
    hash_word(digest, out->abs_active);
    hash_word(digest, out->tcs_active);
    hash_word(digest, out->esc_active);
}

static void steering_geometry(struct zcontract_digest *digest)
{
    struct zvc_config c = zvc_default();
    c.mode = ZVC_OFF;
    struct zvc_input in = {.steer = 1};
    struct zchassis_state f = {.vx = 5};
    struct zvc_state rack = {0};
    struct zvc_output low, high, right, straight;
    assert(zvc_step(&c, &in, &f, .25, &rack, &low));
    assert(low.delta_fl > low.delta_fr && low.delta_fr > 0);
    assert(fabs(1 / tan(low.delta_fr) - 1 / tan(low.delta_fl)
                - c.track / c.wheelbase) < 1e-6);

    f.vx = 35;
    assert(zvc_step(&c, &in, &f, .25, &rack, &high));
    assert(high.rack_angle < low.rack_angle && high.delta_fl < low.delta_fl);
    in.steer = -1;
    assert(zvc_step(&c, &in, &f, .25, &rack, &right));
    assert(right.delta_fr < right.delta_fl && right.delta_fl < 0);
    assert(fabs(right.delta_fl + high.delta_fr) < 1e-12);
    assert(fabs(right.delta_fr + high.delta_fl) < 1e-12);

    in.steer = 0.03;
    assert(zvc_step(&c, &in, &f, .25, &rack, &straight));
    assert(straight.delta_fl == 0 && straight.delta_fr == 0);
    hash_output(digest, &low);
    hash_output(digest, &high);
    hash_output(digest, &right);
    hash_output(digest, &straight);
}

static void steering_controls(struct zcontract_digest *digest)
{
    struct zvc_config c = zvc_default();
    struct zvc_input in = {.steer = 0.5};
    struct zchassis_state f = {.vx = 10};
    struct zvc_state rack = {0};
    struct zvc_output limited, normal, counter, tapered;
    assert(zvc_step(&c, &in, &f, .01, &rack, &limited));
    assert(fabs(limited.rack_angle - .025) < 1e-12);
    assert(zvc_step(&c, &in, &f, .25, &rack, &normal));
    assert(normal.rack_angle > limited.rack_angle && normal.rack_angle < 0.22);
    f.vy = -3;
    assert(zvc_step(&c, &in, &f, .25, &rack, &counter));
    assert(counter.rack_angle > normal.rack_angle);

    f.vx = 35;
    assert(zvc_step(&c, &in, &f, .01, &rack, &tapered));
    assert(fabs(counter.rack_angle - tapered.rack_angle - .025) < 1e-12);
    hash_output(digest, &limited);
    hash_output(digest, &normal);
    hash_output(digest, &counter);
    hash_output(digest, &tapered);
}

static void scaled_geometry(void)
{
    struct zvc_config c = zvc_default();
    c.wheelbase = DBL_TRUE_MIN;
    c.track = 3 * DBL_TRUE_MIN;
    struct zvc_input in = {.steer = 1};
    struct zchassis_state f = {0};
    struct zvc_state rack = {0};
    struct zvc_output out;
    assert(zvc_step(&c, &in, &f, .25, &rack, &out));
    assert(out.delta_fl > out.delta_fr && out.delta_fr > 0);
    assert(fabs(1 / tan(out.delta_fr) - 1 / tan(out.delta_fl) - 3) < 1e-6);
}

static void braking(struct zcontract_digest *digest)
{
    struct zvc_config c = zvc_default();
    struct zvc_input in = {.brake = 1};
    struct zchassis_state f = {.vx = 25, .slip = {-.35}};
    struct zvc_state rack = {0};
    struct zvc_output lockup, onset, stop, park;
    assert(zvc_step(&c, &in, &f, .02, &rack, &lockup));
    assert(lockup.abs_active && lockup.brake_torque[ZVC_FL] < lockup.brake_torque[ZVC_FR]);
    f.slip[ZVC_FL] = -c.abs_slip_threshold - .001;
    assert(zvc_step(&c, &in, &f, .02, &rack, &onset));
    assert(onset.abs_active && onset.brake_torque[ZVC_FL] > lockup.brake_torque[ZVC_FL]);
    f.vx = 1;
    f.slip[ZVC_FL] = -.35;
    assert(zvc_step(&c, &in, &f, .02, &rack, &stop));
    assert(!stop.abs_active && stop.brake_torque[ZVC_FL] == stop.brake_torque[ZVC_FR]);
    assert(stop.brake_torque[ZVC_FL] == lockup.brake_torque[ZVC_FR]);

    in = (struct zvc_input){.handbrake = .5, .gear_req = -1};
    f.vx = 25;
    assert(zvc_step(&c, &in, &f, .02, &rack, &park));
    assert(!park.abs_active && park.gear_req == -1);
    assert(park.brake_torque[ZVC_FL] == 0 && park.brake_torque[ZVC_FR] == 0);
    assert(park.brake_torque[ZVC_RL] == 900 && park.brake_torque[ZVC_RR] == 900);
    hash_output(digest, &lockup);
    hash_output(digest, &onset);
    hash_output(digest, &stop);
    hash_output(digest, &park);
}

static void stability_aids(struct zcontract_digest *digest)
{
    struct zvc_config c = zvc_default();
    struct zvc_input in = {.throttle = 1, .steer = .7, .gear_req = 3};
    struct zchassis_state f = {.vx = 15, .slip = {.30, 0, .30}};
    struct zvc_state rack = {0};
    struct zvc_output traction, over, under, sport, off;
    assert(zvc_step(&c, &in, &f, .25, &rack, &traction));
    double target = f.vx * tan(traction.rack_angle) /
                    (c.wheelbase * (1 + c.understeer * f.vx * f.vx));
    assert(fabs(target - traction.r_target) < 1e-12);
    f.yaw_rate = target;
    assert(zvc_step(&c, &in, &f, .25, &rack, &traction));
    assert(traction.tcs_active && !traction.esc_active && traction.throttle_out < in.throttle);
    assert(traction.gear_req == 3);

    f.yaw_rate = target + .4;
    assert(zvc_step(&c, &in, &f, .25, &rack, &over));
    assert(over.esc_active && over.brake_torque[ZVC_FR] > 0);
    assert(over.brake_torque[ZVC_FL] == 0 && over.brake_torque[ZVC_RL] == 0);
    assert(over.brake_torque[ZVC_RR] == 0 && over.throttle_out < traction.throttle_out);

    f.yaw_rate = target - .4;
    f.slip[ZVC_RL] = 0;
    assert(zvc_step(&c, &in, &f, .25, &rack, &under));
    assert(!under.tcs_active && under.esc_active && under.brake_torque[ZVC_RL] > 0);
    assert(under.brake_torque[ZVC_FR] == 0 && under.brake_torque[ZVC_RR] == 0);

    c.mode = ZVC_SPORT;
    f.yaw_rate = target + .1;
    f.slip[ZVC_RL] = .14;
    assert(zvc_step(&c, &in, &f, .25, &rack, &sport));
    assert(!sport.esc_active && !sport.tcs_active);
    f.slip[ZVC_RL] = .30;
    f.slip[ZVC_FL] = -.35;
    f.yaw_rate = target + .4;
    in.brake = .5;
    assert(zvc_step(&c, &in, &f, .25, &rack, &sport));
    assert(sport.esc_active && sport.tcs_active && sport.abs_active);

    c.mode = ZVC_OFF;
    assert(zvc_step(&c, &in, &f, .25, &rack, &off));
    assert(!off.abs_active && !off.tcs_active && !off.esc_active);
    assert(off.throttle_out == in.throttle && off.brake_torque[ZVC_FR] == 1500);
    assert(off.brake_torque[ZVC_FL] == off.brake_torque[ZVC_FR]);
    hash_output(digest, &traction);
    hash_output(digest, &over);
    hash_output(digest, &under);
    hash_output(digest, &sport);
    hash_output(digest, &off);
}

static void reverse_aids(struct zcontract_digest *digest)
{
    struct zvc_config c = zvc_default();
    struct zvc_input in = {.steer = .5, .throttle = .8, .brake = .5, .gear_req = -1};
    struct zchassis_state f = {.vx = -8, .slip = {.35, 0, -.3}};
    struct zvc_state rack = {0};
    struct zvc_output out;
    assert(zvc_step(&c, &in, &f, .25, &rack, &out));
    assert(out.r_target < 0 && out.tcs_active && out.abs_active);
    assert(out.brake_torque[ZVC_FL] < out.brake_torque[ZVC_FR]);
    hash_output(digest, &out);

    f.yaw_rate = out.r_target - .4;
    f.slip[ZVC_FL] = 0;
    assert(zvc_step(&c, &in, &f, .25, &rack, &out));
    assert(out.esc_active && !out.abs_active && out.brake_torque[ZVC_FR] > 1500);
    assert(out.brake_torque[ZVC_FL] == 1500);
    hash_output(digest, &out);
}

struct fixture {
    struct zvc_config config;
    struct zvc_input in;
    struct zchassis_state feedback;
    double dt;
    struct zvc_state rack;
    struct zvc_output out;
};

static void unchanged(struct fixture *f, const struct zvc_config *c,
                      const struct zvc_input *in, const struct zchassis_state *feedback,
                      struct zvc_state *rack, struct zvc_output *out)
{
    unsigned char state_before[sizeof f->rack], out_before[sizeof f->out];
    memcpy(state_before, &f->rack, sizeof state_before);
    memcpy(out_before, &f->out, sizeof out_before);
    assert(!zvc_step(c, in, feedback, f->dt, rack, out));
    assert(memcmp(state_before, &f->rack, sizeof state_before) == 0);
    assert(memcmp(out_before, &f->out, sizeof out_before) == 0);
}

static void validate_double_fields(const struct fixture *good)
{
    const double cases[] = {NAN, INFINITY, -INFINITY};
    const struct {
        size_t offset;
        double invalid[2];
        unsigned count;
    } fields[] = {
        {offsetof(struct fixture, config.wheelbase), {0, -1}, 2},
        {offsetof(struct fixture, config.track), {0, -1}, 2},
        {offsetof(struct fixture, config.abs_slip_threshold), {0, -1}, 2},
        {offsetof(struct fixture, config.tcs_slip_threshold), {0, -1}, 2},
        {offsetof(struct fixture, config.esc_deadband), {0, -1}, 2},
        {offsetof(struct fixture, config.understeer), {-1}, 1},
        {offsetof(struct fixture, in.steer), {-1.01, 1.01}, 2},
        {offsetof(struct fixture, in.throttle), {-.01, 1.01}, 2},
        {offsetof(struct fixture, in.brake), {-.01, 1.01}, 2},
        {offsetof(struct fixture, in.handbrake), {-.01, 1.01}, 2},
        {offsetof(struct fixture, feedback.vx), {0}, 0},
        {offsetof(struct fixture, feedback.vy), {0}, 0},
        {offsetof(struct fixture, feedback.yaw_rate), {0}, 0},
        {offsetof(struct fixture, feedback.slip[0]), {0}, 0},
        {offsetof(struct fixture, feedback.slip[1]), {0}, 0},
        {offsetof(struct fixture, feedback.slip[2]), {0}, 0},
        {offsetof(struct fixture, feedback.slip[3]), {0}, 0},
        {offsetof(struct fixture, dt), {0, -1}, 2},
        {offsetof(struct fixture, rack.rack_angle), {-1, 1}, 2},
    };
    unsigned nonfinite = sizeof cases / sizeof cases[0];
    for (unsigned i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        for (unsigned j = 0; j < nonfinite + fields[i].count; ++j) {
            struct fixture f = *good;
            double value = j < nonfinite ? cases[j] : fields[i].invalid[j - nonfinite];
            memcpy((unsigned char *)&f + fields[i].offset, &value, sizeof value);
            unchanged(&f, &f.config, &f.in, &f.feedback, &f.rack, &f.out);
        }
    }
}

static void fail_closed(void)
{
    struct fixture f = {.config = zvc_default(), .in = {.steer = .5, .throttle = .7},
                        .feedback = {.vx = 10}, .dt = .02};
    assert(zvc_step(&f.config, &f.in, &f.feedback, f.dt, &f.rack, &f.out));
    validate_double_fields(&f);
    unchanged(&f, NULL, &f.in, &f.feedback, &f.rack, &f.out);
    unchanged(&f, &f.config, NULL, &f.feedback, &f.rack, &f.out);
    unchanged(&f, &f.config, &f.in, NULL, &f.rack, &f.out);
    unchanged(&f, &f.config, &f.in, &f.feedback, NULL, &f.out);
    unchanged(&f, &f.config, &f.in, &f.feedback, &f.rack, NULL);

    f.config.mode = (enum zvc_mode)99;
    unchanged(&f, &f.config, &f.in, &f.feedback, &f.rack, &f.out);
    f.config.mode = (enum zvc_mode)-1;
    unchanged(&f, &f.config, &f.in, &f.feedback, &f.rack, &f.out);
    f.config.mode = ZVC_FULL_ASSISTS;
    f.config.layout = (enum zchassis_layout)99;
    unchanged(&f, &f.config, &f.in, &f.feedback, &f.rack, &f.out);
    f.config.layout = ZC_RWD;
    f.in.gear_req = 7;
    unchanged(&f, &f.config, &f.in, &f.feedback, &f.rack, &f.out);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    steering_geometry(&digest);
    steering_controls(&digest);
    scaled_geometry();
    braking(&digest);
    stability_aids(&digest);
    reverse_aids(&digest);
    fail_closed();
    uint64_t result = zcontract_digest_finish(&digest);
    assert(result == UINT64_C(0xedfbc17582246cf1));
    printf("%016" PRIx64 "\n", result);
    return 0;
}
