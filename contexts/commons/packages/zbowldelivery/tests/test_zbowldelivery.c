/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "zbowldelivery/zbowldelivery.h"

static const struct zbd_script power = {-35, 78, 88};
static const struct zbd_script neutral = {0};
static const double heavy = 7.257, light = 4.536;
static const double deg = 0.017453292519943295769;

static zbd_vec3 combination(zbd_vec3 a, double x, zbd_vec3 b, double y, zbd_vec3 c, double z)
{
    return (zbd_vec3){x*a.x + y*b.x + z*c.x, x*a.y + y*b.y + z*c.y, x*a.z + y*b.z + z*c.z};
}

static double distance(zbd_vec3 a, zbd_vec3 b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z);
}

static void same_q(zbd_quat a, zbd_quat b)
{
    assert(a.w == b.w && a.x == b.x && a.y == b.y && a.z == b.z);
}

static struct zbd_world setup(double mass, double angle)
{
    struct zbd_bowler_spec s;
    struct zbd_world w;
    assert(zbd_default_spec(mass, &s) == ZCONTRACT_OK);
    s.release_angle_deg = angle;
    assert(zbd_init(&w, &s) == ZCONTRACT_OK);
    return w;
}

static void release_check(const struct zbd_world *w, const struct zbd_world previous[4])
{
    const struct zbd_release_handoff r = w->release;
    const struct zbd_ball_state b = w->ball;
    const struct zbd_ball_state a = previous[0].ball;
    const struct zbd_ball_state p = previous[1].ball;
    const struct zbd_ball_state q = previous[2].ball;
    const struct zbd_ball_state old = previous[3].ball;
    assert(previous[0].arm.phase == ZBD_PHASE_FINGER_LIFT);
    assert(distance(r.pos, b.pos) == 0 && distance(r.vel, b.vel) == 0);
    assert(distance(r.omega, b.omega) == 0);
    same_q(r.q, b.q);
    assert(r.pos.y >= w->spec.ball_radius_m);
    const zbd_vec3 position = combination(a.pos, 4, p.pos, -6, q.pos, 4);
    const double positional_gap = distance(r.pos, combination(position, 1, old.pos, -1, old.pos, 0));
    const zbd_vec3 velocity = combination(a.vel, 4, p.vel, -6, q.vel, 4);
    const double velocity_gap = distance(r.vel, combination(velocity, 1, old.vel, -1, old.vel, 0));
    assert(positional_gap < 0.0001 && velocity_gap < 0.05);
    assert(w->arm.effective_inertia < 0.30 * previous[0].arm.effective_inertia);
    assert(w->arm.shoulder.angle > previous[0].arm.shoulder.angle);
    assert(fabs(w->arm.shoulder.rate - previous[0].arm.shoulder.rate) < 0.15);
    assert(r.start_board == 20 - r.pos.x / ZBD_BOARD_WIDTH_M);
    assert(fabs(r.launch_deg * deg - atan2(r.vel.x, r.vel.z)) < 1e-14);
    assert(fabs(r.axis_tilt_deg * deg - atan2(r.omega.y, hypot(r.omega.x, r.omega.z))) < 1e-14);
    assert(r.foul_line_fault == (w->arm.approach_z > 0));
    printf("Detach residual %.7f m, %.5f m/s; inertia %.3f -> %.3f kg m^2\n",
           positional_gap, velocity_gap, previous[0].arm.effective_inertia, w->arm.effective_inertia);
}

static struct zbd_world delivery(double angle, struct zbd_script script)
{
    struct zbd_world w = setup(heavy, angle);
    struct zbd_world history[4] = {w, w, w, w};
    struct zbd_world detached = {0};
    unsigned phases = 1;
    double worst = 0;
    double follow_apex = 0;
    for (unsigned i = 0; i < 1440; ++i) {
        assert(zbd_step_scripted(&w, &script, ZBD_SUBSTEP_S) == ZCONTRACT_OK);
        phases |= 1u << w.arm.phase;
        if (w.arm.phase == ZBD_PHASE_FOLLOW_THROUGH)
            follow_apex = fmax(follow_apex, w.arm.shoulder.angle);
        const struct zbd_world *last = &history[0];
        assert(zcontract_si_quat_unit(w.pose.hand_q) && zcontract_si_quat_unit(w.ball.q));
        assert(w.ball.pos.y >= w.spec.ball_radius_m);
        if (last->arm.phase >= ZBD_PHASE_BACKSWING && last->arm.phase <= ZBD_PHASE_DOWNSWING) {
            const double inv = 0.5 / ZBD_SUBSTEP_S;
            const zbd_vec3 fd = combination(w.ball.pos, inv, history[1].ball.pos, -inv, w.ball.pos, 0);
            worst = fmax(worst, distance(fd, last->ball.vel));
        }
        if (w.arm.phase == ZBD_PHASE_THUMB_CLEAR && last->arm.phase != w.arm.phase) {
            assert(w.tick == w.arm.contact_tick);
            assert(zbd_world_digest(&w, &(uint64_t){0}) == ZCONTRACT_OK);
            assert(distance(w.ball.omega, (zbd_vec3){0}) < 17);
        }
        if (w.arm.phase == ZBD_PHASE_RELEASED) {
            release_check(&w, history);
            detached = w;
        }
        history[3] = history[2];
        history[2] = history[1];
        history[1] = history[0];
        history[0] = w;
    }
    assert(phases == 255 && w.approach_step == 5);
    assert(worst < 0.01);
    const double elapsed = (double)(detached.tick - detached.arm.contact_tick) * ZBD_SUBSTEP_S;
    assert(elapsed >= 0.015 && elapsed <= 0.035);
    assert(follow_apex > detached.arm.shoulder.angle + 0.5);
    assert(w.arm.grip_force_n == 0 && distance(w.ball.pos, detached.ball.pos) == 0);
    printf("Trigger %+g deg: speed %.3f m/s, loft %+.3f deg at %.3f m, %.3f RPM, "
           "rotation %.3f deg, tilt %+.3f deg, grip %.3f N, FD %.5f m/s\n", angle,
           w.release.speed_mps, w.release.loft_deg, w.release.loft_height_m, w.release.rev_rpm,
           w.release.axis_rotation_deg, w.release.axis_tilt_deg, w.release.peak_grip_force_n, worst);
    return w;
}

static void compare_masses(void)
{
    struct zbd_world a = setup(heavy, 70), b = setup(light, 70);
    struct zbd_control_input u = {0};
    uint64_t apex_a = 0, apex_b = 0;
    double held_a = 0, held_b = 0;
    for (unsigned i = 0; i < 950; ++i) {
        u.target_swing_torque = i < 110 ? 23 : 0;
        assert(zbd_step_interactive(&a, &u, ZBD_SUBSTEP_S) == ZCONTRACT_OK);
        assert(zbd_step_interactive(&b, &u, ZBD_SUBSTEP_S) == ZCONTRACT_OK);
        assert(a.arm.shoulder_torque_nm == b.arm.shoulder_torque_nm);
        if (i == 40) assert(a.arm.shoulder.acceleration + 1 < b.arm.shoulder.acceleration);
        if (!apex_a && i > 110 && a.arm.shoulder.rate <= 0) apex_a = a.tick;
        if (!apex_b && i > 110 && b.arm.shoulder.rate <= 0) apex_b = b.tick;
        if (a.arm.phase < ZBD_PHASE_THUMB_CLEAR) held_a = fmax(held_a, a.arm.grip_force_n);
        if (b.arm.phase < ZBD_PHASE_THUMB_CLEAR) held_b = fmax(held_b, b.arm.grip_force_n);
    }
    printf("Equal torque: %.3f vs %.3f N, apex ticks %" PRIu64 " vs %" PRIu64 "\n",
           held_a, held_b, apex_a, apex_b);
    assert(held_a > held_b + 15);
    assert(apex_b > 0 && apex_a != apex_b && apex_a > 0);
}

static void interactive(void)
{
    struct zbd_world w = setup(heavy, 70);
    bool requested = false;
    for (unsigned i = 0; i < 950 && w.arm.phase < ZBD_PHASE_RELEASED; ++i) {
        const struct zbd_control_input u = {
            .target_swing_torque = i < 300 ? 0 : i < 395 ? 42 : i < 600 ? -65 : 105,
            .approach_vz_target = 3,
            .release_trigger = !requested && w.arm.phase == ZBD_PHASE_DOWNSWING &&
                               w.arm.shoulder.angle > -0.08
        };
        if (u.release_trigger) requested = true;
        assert(zbd_step_interactive(&w, &u, ZBD_SUBSTEP_S) == ZCONTRACT_OK);
    }
    assert(requested && w.arm.phase == ZBD_PHASE_RELEASED && !w.release_requested);
    assert(w.arm.shoulder.angle < 70 * deg && w.release.foul_line_fault);
}

static void mirror(void)
{
    struct zbd_world right = setup(heavy, 4), left;
    struct zbd_bowler_spec spec = right.spec;
    spec.swing_plane_deg = 7;
    assert(zbd_init(&right, &spec) == ZCONTRACT_OK);
    spec.swing_plane_deg *= -1;
    spec.shoulder_offset_m *= -1;
    assert(zbd_init(&left, &spec) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 1440; ++i) {
        assert(zbd_step_scripted(&right, &power, ZBD_SUBSTEP_S) == ZCONTRACT_OK);
        assert(zbd_step_scripted(&left, &power, ZBD_SUBSTEP_S) == ZCONTRACT_OK);
    }
    const struct zbd_release_handoff r = right.release, l = left.release;
    assert(fabs(r.launch_deg) > 1 && fabs(l.launch_deg + r.launch_deg) < 1e-10);
    assert(distance(r.pos, (zbd_vec3){-l.pos.x, l.pos.y, l.pos.z}) < 1e-12);
    assert(distance(r.omega, (zbd_vec3){l.omega.x, -l.omega.y, -l.omega.z}) < 1e-10);
}

static void partition(void)
{
    struct zbd_world a = setup(heavy, 4), b = a, c = a;
    for (unsigned i = 0; i < 1440; ++i) {
        assert(zbd_step_scripted(&a, &power, ZBD_SUBSTEP_S) == ZCONTRACT_OK);
        assert(zbd_step_scripted(&c, &power, 0.5 * ZBD_SUBSTEP_S) == ZCONTRACT_OK);
        assert(zbd_step_scripted(&c, &power, 0.5 * ZBD_SUBSTEP_S) == ZCONTRACT_OK);
    }
    for (unsigned i = 0; i < 60; ++i)
        assert(zbd_step_scripted(&b, &power, 0.05) == ZCONTRACT_OK);
    uint64_t da, db, dc;
    assert(zbd_world_digest(&a, &da) == ZCONTRACT_OK);
    assert(zbd_world_digest(&b, &db) == ZCONTRACT_OK);
    assert(zbd_world_digest(&c, &dc) == ZCONTRACT_OK);
    assert(da == db && db == dc);
}

static void invalid_spec(struct zbd_world *w)
{
    struct zbd_bowler_spec s = w->spec;
    assert(zbd_init(w, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(zbd_init(nullptr, &s) == ZCONTRACT_INVALID_ARG);
    assert(zbd_init(w, &w->spec) == ZCONTRACT_INVALID_ARG);
    s.ball_mass_kg = 7.27;
    assert(zbd_init(w, &s) == ZCONTRACT_OUT_OF_RANGE);
    s.ball_mass_kg = 2.69;
    assert(zbd_init(w, &s) == ZCONTRACT_OUT_OF_RANGE);
    s = w->spec;
    s.ball_radius_m = 0.22;
    assert(zbd_init(w, &s) == ZCONTRACT_OUT_OF_RANGE);
    s.ball_radius_m = NAN;
    assert(zbd_init(w, &s) == ZCONTRACT_OUT_OF_RANGE);
    s = w->spec;
    s.swing_plane_deg = INFINITY;
    assert(zbd_init(w, &s) == ZCONTRACT_OUT_OF_RANGE);
    assert(zbd_default_spec(NAN, &s) == ZCONTRACT_INVALID_ARG);
    assert(s.swing_plane_deg == INFINITY);
}

static void invalid_steps(struct zbd_world *w)
{
    struct zbd_control_input u = {0};
    struct zbd_script s = {0};
    assert(zbd_step_interactive(w, nullptr, 0) == ZCONTRACT_INVALID_ARG);
    assert(zbd_step_interactive(nullptr, &u, 0) == ZCONTRACT_INVALID_ARG);
    assert(zbd_step_interactive(w, &u, -0.01) == ZCONTRACT_OUT_OF_RANGE);
    assert(zbd_step_scripted(w, &s, 0.0501) == ZCONTRACT_OUT_OF_RANGE);
    assert(zbd_step_scripted(w, &s, INFINITY) == ZCONTRACT_INVALID_ARG);
    assert(zbd_step_interactive(w, &u, NAN) == ZCONTRACT_INVALID_ARG);
    u.target_swing_torque = NAN;
    assert(zbd_step_interactive(w, &u, ZBD_SUBSTEP_S) == ZCONTRACT_OUT_OF_RANGE);
    s.hand_turn_deg = INFINITY;
    assert(zbd_step_scripted(w, &s, ZBD_SUBSTEP_S) == ZCONTRACT_OUT_OF_RANGE);
    assert(zbd_step_interactive(w, (void *)&w->arm, ZBD_SUBSTEP_S) == ZCONTRACT_INVALID_ARG);
    assert(zbd_step_scripted(w, (void *)&w->arm, ZBD_SUBSTEP_S) == ZCONTRACT_INVALID_ARG);
}

static void validation(void)
{
    struct zbd_world w = setup(heavy, 4);
    unsigned char original[sizeof w];
    memcpy(original, &w, sizeof w);
    invalid_spec(&w);
    invalid_steps(&w);
    uint64_t sentinel = 87;
    assert(zbd_world_digest(nullptr, &sentinel) == ZCONTRACT_INVALID_ARG && sentinel == 87);
    assert(zbd_world_digest(&w, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(zbd_world_digest(&w, &w.tick) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(original, &w, sizeof w) == 0);
    w.pose.elbow_pos.x = NAN;
    assert(zbd_world_digest(&w, &sentinel) == ZCONTRACT_OUT_OF_RANGE && sentinel == 87);
}

int main(void)
{
    const struct zbd_world early = delivery(-18, power);
    const struct zbd_world clean = delivery(4, power);
    const struct zbd_world late = delivery(24, power);
    const struct zbd_world straight = delivery(4, neutral);
    assert(early.release.loft_deg < 0 && early.release.loft_height_m < 0.08);
    assert(early.release.pos.z > -0.35 && early.release.pos.z < 0);
    assert(clean.release.speed_mps >= 7.5 && clean.release.speed_mps <= 9.5);
    assert(clean.release.loft_height_m < 0.08 && fabs(clean.release.loft_deg) < 8);
    assert(late.release.loft_deg > 8 && late.release.loft_height_m > 0.25);
    assert(straight.release.rev_rpm < 180 && straight.release.axis_rotation_deg < 15);
    assert(clean.release.rev_rpm > 320 && clean.release.axis_rotation_deg > 45);
    assert(!clean.release.foul_line_fault);
    compare_masses();
    interactive();
    partition();
    mirror();
    validation();
    uint64_t digest;
    assert(zbd_world_digest(&clean, &digest) == ZCONTRACT_OK);
    assert(digest == UINT64_C(0x0866ec0c194cf684));
    printf("Digest %016" PRIx64 "\n", digest);
}
