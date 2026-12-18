/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static const zbd_vec3 x_axis = {1, 0, 0};
static const zbd_vec3 y_axis = {0, 1, 0};

static zbd_vec3 cross(zbd_vec3 a, zbd_vec3 b)
{
    return (zbd_vec3){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static zbd_quat rotation(zbd_vec3 axis, double angle)
{
    const double s = sin(angle * 0.5);
    return (zbd_quat){cos(angle * 0.5), axis.x*s, axis.y*s, axis.z*s};
}

static zbd_quat compose(zbd_quat a, zbd_quat b)
{
    const zbd_vec3 u = {a.x, a.y, a.z}, v = {b.x, b.y, b.z};
    const zbd_vec3 p = zbd_add(cross(u, v), zbd_add(zbd_scale(u, b.w), zbd_scale(v, a.w)));
    return (zbd_quat){a.w*b.w - zbd_dot(u, v), p.x, p.y, p.z};
}

static zbd_vec3 rotate(zbd_quat q, zbd_vec3 v)
{
    const zbd_vec3 u = {q.x, q.y, q.z};
    const zbd_vec3 t = zbd_scale(cross(u, v), 2);
    return zbd_add(v, zbd_add(zbd_scale(t, q.w), cross(u, t)));
}

struct frame {
    zbd_vec3 pos, vel, accel, omega, alpha;
    zbd_quat q;
};

static struct frame offset(struct frame f, zbd_vec3 local)
{
    const zbd_vec3 r = rotate(f.q, local);
    const zbd_vec3 tangent = cross(f.omega, r);
    f.pos = zbd_add(f.pos, r);
    f.vel = zbd_add(f.vel, tangent);
    f.accel = zbd_add(f.accel, zbd_add(cross(f.alpha, r), cross(f.omega, tangent)));
    return f;
}

static struct frame down(struct frame f, double length)
{
    return offset(f, (zbd_vec3){0, -length, 0});
}

static struct frame joint(struct frame f, zbd_vec3 local_axis, struct zbd_joint j)
{
    const zbd_vec3 axis = rotate(f.q, local_axis);
    f.alpha = zbd_add(f.alpha, zbd_add(zbd_scale(axis, j.acceleration),
                                     zbd_scale(cross(f.omega, axis), j.rate)));
    f.omega = zbd_add(f.omega, zbd_scale(axis, j.rate));
    f.q = compose(f.q, rotation(local_axis, j.angle));
    return f;
}

struct chain {
    struct frame shoulder, upper, fore, hand, finger;
};

static struct chain chain(const struct zbd_world *w)
{
    const struct zbd_arm_state *a = &w->arm;
    const struct zbd_bowler_spec *s = &w->spec;
    const zbd_vec3 pitch = {-1, 0, 0};
    struct chain c;
    c.shoulder = (struct frame){
        .pos = {a->approach_x + s->shoulder_offset_m,
                s->shoulder_height_m - a->hip_drop_m, a->approach_z},
        .vel = {a->approach_vx, -a->hip_drop_rate, a->approach_vz},
        .accel = {a->approach_ax, -a->hip_drop_accel, a->approach_az},
        .q = rotation(y_axis, s->swing_plane_deg * ZBD_RAD)
    };
    c.upper = joint(c.shoulder, pitch, a->shoulder);
    c.fore = joint(down(c.upper, s->upper_arm.length_m), pitch, a->elbow);
    const zbd_vec3 turn_axis = {0, -copysign(1, s->shoulder_offset_m), 0};
    c.hand = joint(joint(down(c.fore, s->forearm.length_m), turn_axis, a->turn), pitch, a->wrist);
    c.finger = down(c.hand, s->hand.length_m);
    return c;
}

void zbd_geometry(struct zbd_world *w, bool held, struct zbd_joint roll, bool track_ball)
{
    const struct chain c = chain(w);
    const double side = copysign(1, w->spec.shoulder_offset_m);
    const struct frame thumb = offset(c.hand, (zbd_vec3){side * 0.045,
                                            -w->spec.hand.length_m * 0.55, 0.026});
    w->pose = (struct zbd_arm_pose){c.shoulder.pos, c.fore.pos, c.hand.pos,
        down(c.hand, w->spec.hand.length_m * 0.5).pos, thumb.pos, c.finger.pos,
        c.upper.q, c.fore.q, c.hand.q};
    if (!track_ball) {
        w->arm.grip_force_n = 0;
        return;
    }
    const struct frame center = down(joint(c.finger, x_axis, roll), w->spec.ball_radius_m);
    w->ball.pos = center.pos;
    w->ball.vel = center.vel;
    if (held) {
        w->ball.omega = center.omega;
        w->ball.q = center.q;
    }
    const zbd_vec3 support = zbd_add(center.accel, (zbd_vec3){0, ZBD_G, 0});
    w->arm.grip_force_n = w->spec.ball_mass_kg * zbd_norm(support);
    w->arm.peak_grip_force_n = fmax(w->arm.peak_grip_force_n, w->arm.grip_force_n);
}

/* Contributions of a segment COM to the inertia and gravity moment about
 * the swing axis. The forearm and wrist coordinates are supplied by servos. */
static double load(struct frame p, struct frame base, double m, double inertia, double *gravity)
{
    const zbd_vec3 lever = zbd_add(p.pos, zbd_scale(base.pos, -1));
    const zbd_vec3 axis = rotate(base.q, (zbd_vec3){-1, 0, 0});
    const zbd_vec3 tangent = cross(axis, lever);
    *gravity += -m * ZBD_G * tangent.y;
    return inertia + m * zbd_dot(tangent, tangent);
}

double zbd_shoulder_load(const struct zbd_world *w, bool held, double *gravity_nm)
{
    const struct zbd_bowler_spec *s = &w->spec;
    const struct chain c = chain(w);
    *gravity_nm = 0;
    const double upper = load(down(c.upper, s->upper_arm.length_m * 0.5), c.shoulder,
                              s->upper_arm.mass_kg, s->upper_arm.inertia_kg_m2, gravity_nm);
    const double fore = load(down(c.fore, s->forearm.length_m * 0.5), c.shoulder,
                             s->forearm.mass_kg, s->forearm.inertia_kg_m2, gravity_nm);
    const double hand = load(down(c.hand, s->hand.length_m * 0.5), c.shoulder,
                             s->hand.mass_kg, s->hand.inertia_kg_m2, gravity_nm);
    double ball = 0;
    if (held) {
        ball = load(down(joint(c.finger, x_axis, zbd_roll(w)),
                         s->ball_radius_m), c.shoulder, s->ball_mass_kg,
                    s->ball_inertia_kg_m2, gravity_nm);
    }
    return upper + fore + hand + ball;
}

void zbd_finger_spin(struct zbd_world *w, const struct zbd_control_input *u,
                     struct zbd_joint roll, zbd_vec3 previous_spin)
{
    const struct zbd_bowler_spec *s = &w->spec;
    const zbd_vec3 axis = rotate(w->pose.hand_q, x_axis); /* Fingertip rolling axis. */
    const zbd_vec3 shaft = rotate(w->pose.hand_q, (zbd_vec3){0, -1, 0});
    const double r = s->ball_radius_m;
    const double inertia = s->ball_inertia_kg_m2;
    const double slip = roll.rate - zbd_dot(previous_spin, axis);
    const double rolling_torque = inertia * 33 * slip;
    const double snap = u->wrist_snap_torque * zbd_clamp(w->arm.wrist.rate / 6, 0, 1);
    const double limit = s->grip_friction * w->arm.grip_force_n * r;
    const double drive = zbd_clamp(rolling_torque + snap, -limit, limit);
    const double twist = copysign(1, s->shoulder_offset_m) * w->arm.turn.rate;
    const double torsion = zbd_clamp(32 * inertia * (twist - zbd_dot(previous_spin, shaft)),
                                     -limit * 0.2, limit * 0.2);
    const zbd_vec3 torque = zbd_add(zbd_scale(axis, drive), zbd_scale(shaft, torsion));
    w->ball.omega = zbd_add(previous_spin, zbd_scale(torque, ZBD_H / inertia));
    const zbd_vec3 mean = zbd_scale(zbd_add(previous_spin, w->ball.omega), 0.5);
    const double rate = zbd_norm(mean);
    if (rate > 0) {
        w->ball.q = compose(rotation(zbd_scale(mean, 1 / rate), rate * ZBD_H), w->ball.q);
        const zbd_quat q = w->ball.q;
        const double norm = sqrt(q.w*q.w + q.x*q.x + q.y*q.y + q.z*q.z);
        w->ball.q = (zbd_quat){q.w/norm, q.x/norm, q.y/norm, q.z/norm};
    }
}

void zbd_handoff(struct zbd_world *w)
{
    const struct zbd_ball_state b = w->ball;
    const double spin = zbd_norm(b.omega);
    const double horizontal_speed = hypot(b.vel.x, b.vel.z);
    const double horizontal_spin = hypot(b.omega.x, b.omega.z);
    w->release = (struct zbd_release_handoff){
        .pos = b.pos, .vel = b.vel, .omega = b.omega, .q = b.q,
        .start_board = 20 - b.pos.x / ZBD_BOARD_WIDTH_M,
        .loft_height_m = b.pos.y - w->spec.ball_radius_m,
        .speed_mps = zbd_norm(b.vel),
        .launch_deg = atan2(b.vel.x, b.vel.z) / ZBD_RAD,
        .loft_deg = atan2(b.vel.y, horizontal_speed) / ZBD_RAD,
        .rev_rpm = spin / (6 * ZBD_RAD),
        .axis_rotation_deg = atan2(fabs(b.omega.z), fabs(b.omega.x)) / ZBD_RAD,
        .axis_tilt_deg = atan2(b.omega.y, horizontal_spin) / ZBD_RAD,
        .peak_grip_force_n = w->arm.peak_grip_force_n,
        .backswing_apex_deg = w->arm.backswing_apex_deg,
        .foul_line_fault = w->arm.approach_z > 0
    };
}
