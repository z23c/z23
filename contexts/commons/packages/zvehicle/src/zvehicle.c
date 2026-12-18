/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: character, vehicle, economy, and replay (see zvehicle.h). */

#include "zvehicle/zvehicle.h"

#include <math.h>
#include <string.h>

static int bad_num(double v)
{
    return !isfinite(v);
}

static double clamp_d(double v, double lo, double hi)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

static int mul_ok(int64_t a, int64_t b, int64_t *out)
{
    if (a < 0 || b < 0)
        return 0;
    if (a != 0 && b > INT64_MAX / a)
        return 0;
    *out = a * b;
    return 1;
}

static int add_ok(int64_t a, int64_t b, int64_t *out)
{
    if (b > 0 && a > INT64_MAX - b)
        return 0;
    if (b < 0 && a < INT64_MIN - b)
        return 0;
    *out = a + b;
    return 1;
}

static int sub_pos(int64_t a, int64_t b, int64_t *out)
{
    if (b < 0 || a < b)
        return 0;
    *out = a - b;
    return 1;
}

/* ---------------- character ---------------- */

static int zchar_cfg_speed(const struct zchar_cfg *c)
{
    if (bad_num(c->max_speed) || bad_num(c->accel) || bad_num(c->air_accel))
        return 0;
    if (c->max_speed <= 0.0 || c->accel < 0.0 || c->air_accel < 0.0)
        return 0;
    return 1;
}

static int zchar_cfg_jump(const struct zchar_cfg *c)
{
    if (bad_num(c->gravity) || bad_num(c->jump_speed))
        return 0;
    if (bad_num(c->coyote_time) || bad_num(c->jump_buffer_time))
        return 0;
    if (c->gravity <= 0.0 || c->jump_speed <= 0.0)
        return 0;
    if (c->coyote_time < 0.0 || c->jump_buffer_time < 0.0)
        return 0;
    return 1;
}

static int zchar_cfg_ok(const struct zchar_cfg *c)
{
    if (!c || bad_num(c->slope_limit_cos))
        return 0;
    if (c->slope_limit_cos < -1.0 || c->slope_limit_cos > 1.0)
        return 0;
    if (!zchar_cfg_speed(c) || !zchar_cfg_jump(c))
        return 0;
    return 1;
}

static int zchar_state_ok(const struct zchar_state *s)
{
    int i;
    if (!s || bad_num(s->coyote_timer) || bad_num(s->jump_buffer))
        return 0;
    if (s->coyote_timer < 0.0 || s->jump_buffer < 0.0)
        return 0;
    for (i = 0; i < 3; i++) {
        if (bad_num(s->pos[i]) || bad_num(s->vel[i]))
            return 0;
    }
    return 1;
}

static int zchar_normal_ok(const double n[3])
{
    double len2;
    if (!n || bad_num(n[0]) || bad_num(n[1]) || bad_num(n[2]))
        return 0;
    len2 = n[0] * n[0] + n[1] * n[1] + n[2] * n[2];
    if (!isfinite(len2) || len2 == 0.0)
        return 0;
    return 1;
}

static int zchar_input_ok(const struct zchar_input *in, double ground_y,
                          const double n[3], double dt)
{
    if (!in || bad_num(in->wish_x) || bad_num(in->wish_z))
        return 0;
    if (bad_num(ground_y) || bad_num(dt) || dt <= 0.0 || dt > 1.0)
        return 0;
    return zchar_normal_ok(n);
}

static int zchar_walkable(const struct zchar_cfg *c, const double n[3])
{
    double len2 = n[0] * n[0] + n[1] * n[1] + n[2] * n[2];
    if (len2 < 0.64 || len2 > 1.44)
        return 0;
    return n[1] >= c->slope_limit_cos;
}

static void zchar_arm_buffer(struct zchar_state *s, const struct zchar_cfg *c,
                             const struct zchar_input *in)
{
    if (in->jump)
        s->jump_buffer = c->jump_buffer_time;
}

static void zchar_support(struct zchar_state *s, const struct zchar_cfg *c,
                          double ground_y, const double n[3], double dt)
{
    int near = s->pos[1] <= ground_y + 0.05;
    int falling = s->vel[1] <= 0.05;
    if (near && falling && zchar_walkable(c, n)) {
        s->grounded = 1;
        s->coyote_timer = c->coyote_time;
        s->pos[1] = ground_y;
        s->vel[1] = 0.0;
        return;
    }
    s->grounded = 0;
    (void)dt;
}

static int zchar_try_jump(struct zchar_state *s, const struct zchar_cfg *c,
                          const struct zchar_input *in)
{
    int want = in->jump || s->jump_buffer > 0.0;
    int can = s->grounded || s->coyote_timer > 0.0;
    if (!want || !can)
        return 0;
    s->vel[1] = c->jump_speed;
    s->grounded = 0;
    s->coyote_timer = 0.0;
    s->jump_buffer = 0.0;
    return 1;
}

static void zchar_expire(struct zchar_state *s, double dt)
{
    if (s->jump_buffer > 0.0)
        s->jump_buffer -= dt;
    if (s->jump_buffer < 0.0)
        s->jump_buffer = 0.0;
    if (s->grounded)
        return;
    if (s->coyote_timer > 0.0)
        s->coyote_timer -= dt;
    if (s->coyote_timer < 0.0)
        s->coyote_timer = 0.0;
}

/* Max-abs scale, then hypot, so DBL_MAX*DBL_MAX never becomes Inf<=Inf. */
static void z_cap3(double *x, double *y, double *z, double max_speed)
{
    double m = fabs(*x);
    double nx;
    double ny;
    double nz;
    double h;
    if (fabs(*y) > m)
        m = fabs(*y);
    if (fabs(*z) > m)
        m = fabs(*z);
    if (!(m > 0.0) || !isfinite(m))
        return;
    nx = *x / m;
    ny = *y / m;
    nz = *z / m;
    h = hypot(nx, hypot(ny, nz));
    if (!(h > 0.0) || !isfinite(h))
        return;
    if (m * h <= max_speed)
        return;
    *x = (nx / h) * max_speed;
    *y = (ny / h) * max_speed;
    *z = (nz / h) * max_speed;
}

static void z_unit_xz(double *x, double *z)
{
    double m = fabs(*x);
    double nx;
    double nz;
    double h;
    if (fabs(*z) > m)
        m = fabs(*z);
    if (!(m > 0.0) || !isfinite(m))
        return;
    nx = *x / m;
    nz = *z / m;
    h = hypot(nx, nz);
    if (!(h > 0.0) || !isfinite(h))
        return;
    if (m * h > 1.0) {
        *x = nx / h;
        *z = nz / h;
    }
}

static void zchar_clamp_xz(struct zchar_state *s, double max_speed)
{
    double y = 0.0;
    z_cap3(&s->vel[0], &y, &s->vel[2], max_speed);
}

static void zchar_wish(struct zchar_state *s, const struct zchar_cfg *c,
                       const struct zchar_input *in, double dt)
{
    double x = in->wish_x;
    double z = in->wish_z;
    double a = s->grounded ? c->accel : c->air_accel;
    z_unit_xz(&x, &z);
    s->vel[0] += x * a * dt;
    s->vel[2] += z * a * dt;
    zchar_clamp_xz(s, c->max_speed);
}

static void zchar_slide(struct zchar_state *s, const struct zchar_cfg *c,
                        const double n[3], double ground_y, double dt)
{
    /* Horizontal part of gravity on the plane. Normal +X is downhill +X. */
    s->vel[0] += n[0] * c->gravity * dt;
    s->vel[2] += n[2] * c->gravity * dt;
    s->vel[1] = 0.0;
    s->pos[1] = ground_y;
    s->grounded = 0;
}

static void zchar_air(struct zchar_state *s, const struct zchar_cfg *c,
                      const double n[3], double ground_y, double dt)
{
    int near = s->pos[1] <= ground_y + 0.05;
    int steep = near && !zchar_walkable(c, n);
    if (s->grounded)
        return;
    if (steep) {
        zchar_slide(s, c, n, ground_y, dt);
        return;
    }
    s->vel[1] -= c->gravity * dt;
}

static void zchar_integrate(struct zchar_state *s, double dt)
{
    s->pos[0] += s->vel[0] * dt;
    s->pos[1] += s->vel[1] * dt;
    s->pos[2] += s->vel[2] * dt;
}

static void zchar_land(struct zchar_state *s, const struct zchar_cfg *c,
                       double ground_y, const double n[3])
{
    if (s->pos[1] > ground_y || s->vel[1] > 0.0)
        return;
    if (zchar_walkable(c, n)) {
        s->pos[1] = ground_y;
        s->vel[1] = 0.0;
        s->grounded = 1;
        s->coyote_timer = c->coyote_time;
        return;
    }
    s->pos[1] = ground_y;
    s->vel[1] = 0.0;
    s->grounded = 0;
}

static void zchar_clamp_y(struct zchar_state *s, double cap)
{
    if (s->vel[1] > cap)
        s->vel[1] = cap;
    if (s->vel[1] < -cap)
        s->vel[1] = -cap;
}

bool zchar_step(struct zchar_state *st, const struct zchar_cfg *cfg,
                const struct zchar_input *input, double ground_y,
                const double ground_normal[3], double dt)
{
    struct zchar_state next;
    if (!zchar_cfg_ok(cfg) || !zchar_state_ok(st))
        return false;
    if (!zchar_input_ok(input, ground_y, ground_normal, dt))
        return false;
    next = *st;
    zchar_clamp_xz(&next, cfg->max_speed);
    zchar_clamp_y(&next, cfg->jump_speed * 4.0);
    zchar_arm_buffer(&next, cfg, input);
    zchar_support(&next, cfg, ground_y, ground_normal, dt);
    zchar_wish(&next, cfg, input, dt);
    zchar_air(&next, cfg, ground_normal, ground_y, dt);
    zchar_integrate(&next, dt);
    zchar_land(&next, cfg, ground_y, ground_normal);
    if (!zchar_try_jump(&next, cfg, input))
        zchar_expire(&next, dt);
    zchar_clamp_xz(&next, cfg->max_speed);
    zchar_clamp_y(&next, cfg->jump_speed * 4.0);
    if (!zchar_state_ok(&next))
        return false;
    *st = next;
    return true;
}

/* ---------------- car ---------------- */

static int zveh_car_cfg_body(const struct zveh_car_cfg *c)
{
    if (bad_num(c->mass) || bad_num(c->wheelbase) || bad_num(c->track))
        return 0;
    if (c->mass < 1.0 || c->mass > 1.0e7)
        return 0;
    if (c->wheelbase <= 0.2 || c->track <= 0.0)
        return 0;
    return 1;
}

static int zveh_car_cfg_force(const struct zveh_car_cfg *c)
{
    if (bad_num(c->engine_force) || bad_num(c->brake_force) || bad_num(c->drag))
        return 0;
    if (bad_num(c->cornering) || bad_num(c->max_speed) || bad_num(c->gravity))
        return 0;
    if (c->engine_force < 0.0 || c->brake_force < 0.0 || c->drag < 0.0)
        return 0;
    if (c->cornering < 0.0 || c->max_speed <= 0.0 || c->gravity <= 0.0)
        return 0;
    return 1;
}

static int zveh_car_cfg_susp(const struct zveh_car_cfg *c)
{
    if (bad_num(c->spring) || bad_num(c->damper) || bad_num(c->travel))
        return 0;
    if (bad_num(c->max_steer) || bad_num(c->steer_ref))
        return 0;
    if (c->spring <= 0.0 || c->damper < 0.0 || c->travel <= 0.0)
        return 0;
    if (c->max_steer < 0.0 || c->steer_ref <= 0.0)
        return 0;
    return 1;
}

static int zveh_car_cfg_ok(const struct zveh_car_cfg *c)
{
    if (!c || !zveh_car_cfg_body(c))
        return 0;
    if (!zveh_car_cfg_force(c) || !zveh_car_cfg_susp(c))
        return 0;
    return 1;
}

static int zveh_car_state_ok(const struct zveh_car *car)
{
    int i;
    if (!car || bad_num(car->yaw))
        return 0;
    for (i = 0; i < 3; i++) {
        if (bad_num(car->pos[i]) || bad_num(car->vel[i]))
            return 0;
    }
    for (i = 0; i < 4; i++) {
        if (bad_num(car->comp[i]) || bad_num(car->comp_v[i]))
            return 0;
    }
    return 1;
}

static int zveh_car_input_ok(const struct zveh_car_input *in, double dt)
{
    if (!in || bad_num(in->throttle) || bad_num(in->steer) || bad_num(in->brake))
        return 0;
    if (bad_num(dt) || dt <= 0.0 || dt > 1.0)
        return 0;
    return 1;
}

static void zveh_basis(double yaw, double *fx, double *fz, double *rx, double *rz)
{
    *fx = cos(yaw);
    *fz = sin(yaw);
    *rx = -(*fz);
    *rz = *fx;
}

static void zveh_longitudinal(double *forward, const struct zveh_car_cfg *c,
                              const struct zveh_car_input *in, double dt)
{
    double drive = clamp_d(in->throttle, -1.0, 1.0) * c->engine_force / c->mass;
    double brake = clamp_d(in->brake, 0.0, 1.0) * c->brake_force / c->mass * dt;
    double drag;
    *forward += drive * dt;
    if (brake > 0.0 && brake >= fabs(*forward))
        *forward = 0.0;
    else if (brake > 0.0 && *forward > 0.0)
        *forward -= brake;
    else if (brake > 0.0)
        *forward += brake;
    drag = c->drag * (*forward) * fabs(*forward) / c->mass * dt;
    *forward -= drag;
}

static void zveh_lateral(double *lateral, const struct zveh_car_cfg *c, double dt)
{
    double mag = fabs(*lateral);
    double pull = c->cornering * mag / c->mass * dt;
    if (!(pull > 0.0))
        return;
    if (pull >= mag)
        *lateral = 0.0;
    else if (*lateral > 0.0)
        *lateral -= pull;
    else
        *lateral += pull;
}

static double zveh_ackermann(const struct zveh_car_cfg *c, double forward,
                             double steer)
{
    double scale = c->steer_ref / (c->steer_ref + fabs(forward));
    double ang = clamp_d(steer, -1.0, 1.0) * c->max_steer * scale;
    double radius;
    double half;
    double inner;
    double outer;
    double mean;
    if (fabs(ang) < 1.0e-8)
        return 0.0;
    radius = c->wheelbase / tan(ang);
    half = c->track * 0.5;
    if (fabs(radius) <= half + 0.05)
        return forward * tan(ang) / c->wheelbase;
    inner = atan(c->wheelbase / (radius - copysign(half, radius)));
    outer = atan(c->wheelbase / (radius + copysign(half, radius)));
    mean = 0.5 * (inner + outer);
    if (!isfinite(mean))
        return 0.0;
    return forward * tan(mean) / c->wheelbase;
}

static void zveh_cap_speed(double *vx, double *vy, double *vz, double max_speed)
{
    z_cap3(vx, vy, vz, max_speed);
}

static void zveh_wheel(double *comp, double *cv, double target, double spring,
                       double damper, double mass, double dt, double travel)
{
    double force = spring * (target - *comp) - damper * (*cv);
    *cv += force / (mass * 0.25) * dt;
    *comp += (*cv) * dt;
    if (*comp < 0.0) {
        *comp = 0.0;
        *cv = 0.0;
    }
    if (*comp > travel) {
        *comp = travel;
        *cv = 0.0;
    }
}

static void zveh_suspension(struct zveh_car *car, const struct zveh_car_cfg *c,
                            double dt)
{
    double target = (c->mass * c->gravity * 0.25) / c->spring;
    int i;
    if (target > c->travel)
        target = c->travel;
    for (i = 0; i < 4; i++)
        zveh_wheel(&car->comp[i], &car->comp_v[i], target, c->spring, c->damper,
                   c->mass, dt, c->travel);
}

bool zveh_car_step(struct zveh_car *car, const struct zveh_car_cfg *cfg,
                   const struct zveh_car_input *input, double dt)
{
    struct zveh_car next;
    double fx, fz, rx, rz;
    double forward;
    double lateral;
    double yaw_rate;
    if (!zveh_car_cfg_ok(cfg) || !zveh_car_state_ok(car))
        return false;
    if (!zveh_car_input_ok(input, dt))
        return false;
    next = *car;
    zveh_cap_speed(&next.vel[0], &next.vel[1], &next.vel[2], cfg->max_speed);
    zveh_basis(next.yaw, &fx, &fz, &rx, &rz);
    forward = next.vel[0] * fx + next.vel[2] * fz;
    lateral = next.vel[0] * rx + next.vel[2] * rz;
    zveh_longitudinal(&forward, cfg, input, dt);
    zveh_lateral(&lateral, cfg, dt);
    next.vel[0] = fx * forward + rx * lateral;
    next.vel[2] = fz * forward + rz * lateral;
    next.vel[1] = 0.0;
    zveh_cap_speed(&next.vel[0], &next.vel[1], &next.vel[2], cfg->max_speed);
    yaw_rate = zveh_ackermann(cfg, forward, input->steer);
    if (!isfinite(yaw_rate))
        return false;
    next.yaw += yaw_rate * dt;
    next.pos[0] += next.vel[0] * dt;
    next.pos[2] += next.vel[2] * dt;
    zveh_suspension(&next, cfg, dt);
    if (!zveh_car_state_ok(&next))
        return false;
    *car = next;
    return true;
}

/* ---------------- aircraft ---------------- */

static int zveh_air_cfg_aero(const struct zveh_aircraft_cfg *c)
{
    if (bad_num(c->mass) || bad_num(c->wing_area) || bad_num(c->lift_slope))
        return 0;
    if (bad_num(c->drag_coeff) || bad_num(c->rho) || bad_num(c->stall_scale))
        return 0;
    if (c->mass < 1.0 || c->mass > 1.0e7 || c->wing_area <= 0.0)
        return 0;
    if (c->drag_coeff < 0.0 || c->rho <= 0.0)
        return 0;
    if (c->stall_scale <= 0.0 || c->stall_scale > 1.0)
        return 0;
    return 1;
}

static int zveh_air_cfg_ctrl(const struct zveh_aircraft_cfg *c)
{
    if (bad_num(c->stall_speed) || bad_num(c->stall_aoa) || bad_num(c->thrust_max))
        return 0;
    if (bad_num(c->gravity) || bad_num(c->max_speed))
        return 0;
    if (c->stall_speed < 0.0 || c->stall_aoa <= 0.0 || c->thrust_max < 0.0)
        return 0;
    if (c->gravity <= 0.0 || c->max_speed <= 0.0)
        return 0;
    return 1;
}

static int zveh_air_cfg_gain(const struct zveh_aircraft_cfg *c)
{
    if (bad_num(c->pitch_gain) || bad_num(c->roll_gain) || bad_num(c->yaw_gain))
        return 0;
    if (bad_num(c->ang_damp) || bad_num(c->lift_slope))
        return 0;
    if (c->pitch_gain < 0.0 || c->roll_gain < 0.0 || c->yaw_gain < 0.0)
        return 0;
    if (c->ang_damp < 0.0)
        return 0;
    return 1;
}

static int zveh_air_cfg_ok(const struct zveh_aircraft_cfg *c)
{
    if (!c || !zveh_air_cfg_aero(c) || !zveh_air_cfg_ctrl(c))
        return 0;
    return zveh_air_cfg_gain(c);
}

static int zveh_air_state_ok(const struct zveh_aircraft *a)
{
    int i;
    if (!a)
        return 0;
    if (bad_num(a->pitch) || bad_num(a->roll) || bad_num(a->yaw))
        return 0;
    if (bad_num(a->pitch_rate) || bad_num(a->roll_rate) || bad_num(a->yaw_rate))
        return 0;
    for (i = 0; i < 3; i++) {
        if (bad_num(a->pos[i]) || bad_num(a->vel[i]))
            return 0;
    }
    return 1;
}

static int zveh_air_input_ok(const struct zveh_aircraft_input *in, double dt)
{
    if (!in || bad_num(dt) || dt <= 0.0 || dt > 1.0)
        return 0;
    if (bad_num(in->throttle) || bad_num(in->elevator))
        return 0;
    if (bad_num(in->aileron) || bad_num(in->rudder))
        return 0;
    return 1;
}

static void zveh_rate(double *rate, double cmd, double gain, double damp, double dt)
{
    double d = damp * dt;
    if (d > 0.9)
        d = 0.9;
    *rate += clamp_d(cmd, -1.0, 1.0) * gain * dt;
    *rate -= (*rate) * d;
    *rate = clamp_d(*rate, -3.0, 3.0);
}

static void zveh_angles(struct zveh_aircraft *a, const struct zveh_aircraft_cfg *c,
                        const struct zveh_aircraft_input *in, double dt)
{
    zveh_rate(&a->pitch_rate, in->elevator, c->pitch_gain, c->ang_damp, dt);
    zveh_rate(&a->roll_rate, in->aileron, c->roll_gain, c->ang_damp, dt);
    zveh_rate(&a->yaw_rate, in->rudder, c->yaw_gain, c->ang_damp, dt);
    a->pitch += a->pitch_rate * dt;
    a->roll += a->roll_rate * dt;
    a->yaw += a->yaw_rate * dt;
    if (a->pitch > 1.2) {
        a->pitch = 1.2;
        if (a->pitch_rate > 0.0)
            a->pitch_rate = 0.0;
    }
    if (a->pitch < -1.2) {
        a->pitch = -1.2;
        if (a->pitch_rate < 0.0)
            a->pitch_rate = 0.0;
    }
}

static double zveh_cl(const struct zveh_aircraft_cfg *c, double aoa, double speed)
{
    double cl = c->lift_slope * aoa;
    if (fabs(aoa) > c->stall_aoa || speed < c->stall_speed)
        cl *= c->stall_scale;
    return cl;
}

static void zveh_apply_aero(struct zveh_aircraft *a, double lift, double drag,
                            double vx, double vy, double sp, double inv_m,
                            double dt)
{
    if (sp <= 1.0e-3)
        return;
    a->vel[0] += (-vy / sp) * lift * inv_m * dt;
    a->vel[1] += (vx / sp) * lift * inv_m * dt;
    a->vel[0] -= (vx / sp) * drag * inv_m * dt;
    a->vel[1] -= (vy / sp) * drag * inv_m * dt;
}

static void zveh_thrust_gravity(struct zveh_aircraft *a,
                                const struct zveh_aircraft_cfg *c,
                                double throttle, double dt)
{
    double inv_m = 1.0 / c->mass;
    double thrust = clamp_d(throttle, 0.0, 1.0) * c->thrust_max;
    double cp = cos(a->pitch);
    a->vel[0] += cp * cos(a->yaw) * thrust * inv_m * dt;
    a->vel[1] += sin(a->pitch) * thrust * inv_m * dt;
    a->vel[2] += cp * sin(a->yaw) * thrust * inv_m * dt;
    a->vel[1] -= c->gravity * dt;
}

static void zveh_aero(struct zveh_aircraft *a, const struct zveh_aircraft_cfg *c,
                      double throttle, double dt)
{
    double vx;
    double vy;
    double vz;
    double h;
    double sp;
    double path = 0.0;
    double aoa;
    double q;
    double lift;
    double drag;
    zveh_cap_speed(&a->vel[0], &a->vel[1], &a->vel[2], c->max_speed);
    vx = a->vel[0];
    vy = a->vel[1];
    vz = a->vel[2];
    h = hypot(vx, vz);
    sp = hypot(h, vy);
    if (h > 1.0e-6)
        path = atan2(vy, h);
    aoa = a->pitch - path;
    q = 0.5 * c->rho * sp * sp;
    lift = q * c->wing_area * zveh_cl(c, aoa, sp);
    drag = q * c->wing_area * c->drag_coeff;
    zveh_apply_aero(a, lift, drag, vx, vy, sp, 1.0 / c->mass, dt);
    zveh_thrust_gravity(a, c, throttle, dt);
    zveh_cap_speed(&a->vel[0], &a->vel[1], &a->vel[2], c->max_speed);
}

static void zveh_move_air(struct zveh_aircraft *a, double dt)
{
    a->pos[0] += a->vel[0] * dt;
    a->pos[1] += a->vel[1] * dt;
    a->pos[2] += a->vel[2] * dt;
}

bool zveh_aircraft_step(struct zveh_aircraft *craft,
                        const struct zveh_aircraft_cfg *cfg,
                        const struct zveh_aircraft_input *input, double dt)
{
    struct zveh_aircraft next;
    if (!zveh_air_cfg_ok(cfg) || !zveh_air_state_ok(craft))
        return false;
    if (!zveh_air_input_ok(input, dt))
        return false;
    next = *craft;
    zveh_angles(&next, cfg, input, dt);
    zveh_aero(&next, cfg, input->throttle, dt);
    zveh_move_air(&next, dt);
    if (!zveh_air_state_ok(&next))
        return false;
    *craft = next;
    return true;
}

/* ---------------- economy ---------------- */

static int zecon_shape(const struct zecon_ledger *book)
{
    if (!book)
        return 0;
    if (book->n_accounts < 1 || book->n_accounts > ZECON_MAX_ACCOUNTS)
        return 0;
    if (book->n_ccy < 1 || book->n_ccy > ZECON_MAX_CCY)
        return 0;
    return 1;
}

static int zecon_ix(const struct zecon_ledger *book, int32_t account, int32_t ccy)
{
    if (!zecon_shape(book) || account < 0 || ccy < 0)
        return 0;
    if (account >= book->n_accounts || ccy >= book->n_ccy)
        return 0;
    return 1;
}

bool zecon_init(struct zecon_ledger *book, int32_t n_accounts, int32_t n_ccy)
{
    if (!book || n_accounts < 1 || n_ccy < 1)
        return false;
    if (n_accounts > ZECON_MAX_ACCOUNTS || n_ccy > ZECON_MAX_CCY)
        return false;
    memset(book, 0, sizeof *book);
    book->n_accounts = n_accounts;
    book->n_ccy = n_ccy;
    return true;
}

bool zecon_set(struct zecon_ledger *book, int32_t account, int32_t ccy,
               int64_t amount)
{
    if (!zecon_ix(book, account, ccy) || amount < 0)
        return false;
    book->bal[account][ccy] = amount;
    return true;
}

bool zecon_get(const struct zecon_ledger *book, int32_t account, int32_t ccy,
               int64_t *amount)
{
    if (!amount || !zecon_ix(book, account, ccy))
        return false;
    *amount = book->bal[account][ccy];
    return true;
}

bool zecon_transfer(struct zecon_ledger *book, int32_t from_acc, int32_t to_acc,
                    int32_t ccy, int64_t amount)
{
    int64_t from_next;
    int64_t to_next;
    if (amount <= 0 || from_acc == to_acc)
        return false;
    if (!zecon_ix(book, from_acc, ccy) || !zecon_ix(book, to_acc, ccy))
        return false;
    if (!sub_pos(book->bal[from_acc][ccy], amount, &from_next))
        return false;
    if (!add_ok(book->bal[to_acc][ccy], amount, &to_next))
        return false;
    book->bal[from_acc][ccy] = from_next;
    book->bal[to_acc][ccy] = to_next;
    return true;
}

static int zecon_product_cost(const struct zecon_pool *pool, int64_t qty,
                              int64_t *cost)
{
    int64_t k;
    int64_t left;
    int64_t new_in;
    if (pool->reserve_out <= 0 || pool->reserve_in <= 0)
        return 0;
    if (qty <= 0 || qty >= pool->reserve_out)
        return 0;
    if (!mul_ok(pool->reserve_out, pool->reserve_in, &k))
        return 0;
    left = pool->reserve_out - qty;
    new_in = k / left;
    if (k % left != 0) {
        if (new_in == INT64_MAX)
            return 0;
        new_in++;
    }
    if (new_in < pool->reserve_in)
        return 0;
    *cost = new_in - pool->reserve_in;
    return 1;
}

static int zecon_linear_cost(const struct zecon_pool *pool, int64_t qty,
                             int64_t *cost)
{
    if (qty <= 0 || pool->linear_price <= 0)
        return 0;
    if (qty > pool->reserve_out)
        return 0;
    return mul_ok(qty, pool->linear_price, cost);
}

bool zecon_quote_buy(const struct zecon_pool *pool, int64_t qty, int64_t *cost)
{
    if (!pool || !cost)
        return false;
    if (pool->mode == ZECON_PRODUCT)
        return zecon_product_cost(pool, qty, cost);
    if (pool->mode == ZECON_LINEAR)
        return zecon_linear_cost(pool, qty, cost);
    return false;
}

bool zecon_execute_trade(struct zecon_ledger *book, struct zecon_pool *pool,
                         int32_t buyer, int32_t pay_ccy, int32_t good_ccy,
                         int64_t qty)
{
    int64_t cost = 0;
    int64_t pay_next;
    int64_t good_next;
    int64_t in_next;
    int64_t out_next;
    struct zecon_pool pool_next;
    if (!pool || !zecon_quote_buy(pool, qty, &cost))
        return false;
    if (pay_ccy == good_ccy)
        return false;
    if (!zecon_ix(book, buyer, pay_ccy) || !zecon_ix(book, buyer, good_ccy))
        return false;
    if (!sub_pos(book->bal[buyer][pay_ccy], cost, &pay_next))
        return false;
    if (!add_ok(book->bal[buyer][good_ccy], qty, &good_next))
        return false;
    if (!add_ok(pool->reserve_in, cost, &in_next))
        return false;
    if (!sub_pos(pool->reserve_out, qty, &out_next))
        return false;
    pool_next = *pool;
    pool_next.reserve_in = in_next;
    pool_next.reserve_out = out_next;
    book->bal[buyer][pay_ccy] = pay_next;
    book->bal[buyer][good_ccy] = good_next;
    *pool = pool_next;
    return true;
}

/* ---------------- replay ---------------- */

bool zreplay_init(struct zreplay_stream *stream, struct zreplay_input *inputs,
                  uint32_t input_cap, struct zreplay_checkpoint *checks,
                  uint32_t check_cap)
{
    if (!stream || input_cap == 0 || !inputs)
        return false;
    if (check_cap > 0 && !checks)
        return false;
    memset(stream, 0, sizeof *stream);
    stream->inputs = inputs;
    stream->input_cap = input_cap;
    stream->checks = checks;
    stream->check_cap = check_cap;
    return true;
}

static int zreplay_counts_ok(uint32_t cap, uint32_t head, uint32_t count,
                             const void *buf)
{
    if (cap == 0 || !buf || count > cap || head >= cap)
        return 0;
    return 1;
}

static int zreplay_stream_ok(const struct zreplay_stream *s)
{
    if (!s || !zreplay_counts_ok(s->input_cap, s->input_head, s->input_count,
                                 s->inputs))
        return 0;
    if (s->check_cap == 0)
        return s->check_count == 0 && s->check_head == 0;
    return zreplay_counts_ok(s->check_cap, s->check_head, s->check_count, s->checks);
}

static int zreplay_slot(uint32_t cap, uint32_t head, uint32_t count,
                        uint32_t logical, uint32_t *out)
{
    uint64_t idx;
    uint64_t slot;
    if (cap == 0 || count > cap || head >= cap || logical >= count || !out)
        return 0;
    idx = (uint64_t)cap - (uint64_t)count + (uint64_t)logical;
    slot = ((uint64_t)head + idx) % (uint64_t)cap;
    *out = (uint32_t)slot;
    return 1;
}

static int zreplay_push_check(struct zreplay_stream *s, uint64_t tick,
                              uint64_t state_hash)
{
    struct zreplay_checkpoint row;
    if (s->check_cap == 0 || !s->checks)
        return 0;
    row.tick = tick;
    row.state_hash = state_hash;
    s->checks[s->check_head] = row;
    s->check_head++;
    if (s->check_head >= s->check_cap)
        s->check_head = 0;
    if (s->check_count < s->check_cap)
        s->check_count++;
    return 1;
}

bool zreplay_record(struct zreplay_stream *stream, const struct zreplay_input *in,
                    int with_check, uint64_t state_hash)
{
    struct zreplay_stream saved;
    if (!zreplay_stream_ok(stream) || !in)
        return false;
    if (stream->has_tick && in->tick <= stream->last_tick)
        return false;
    if (with_check && (stream->check_cap == 0 || !stream->checks))
        return false;
    saved = *stream;
    stream->inputs[stream->input_head] = *in;
    stream->input_head++;
    if (stream->input_head >= stream->input_cap)
        stream->input_head = 0;
    if (stream->input_count < stream->input_cap)
        stream->input_count++;
    if (with_check && !zreplay_push_check(stream, in->tick, state_hash)) {
        *stream = saved;
        return false;
    }
    stream->last_tick = in->tick;
    stream->has_tick = 1;
    return true;
}

bool zreplay_at(const struct zreplay_stream *stream, uint32_t index,
                struct zreplay_input *out)
{
    uint32_t slot;
    if (!stream || !out || !stream->inputs)
        return false;
    if (!zreplay_slot(stream->input_cap, stream->input_head, stream->input_count,
                      index, &slot))
        return false;
    *out = stream->inputs[slot];
    return true;
}

bool zreplay_seek_tick(const struct zreplay_stream *stream, uint64_t tick,
                       uint32_t *index)
{
    uint32_t i;
    if (!stream || !index)
        return false;
    for (i = 0; i < stream->input_count; i++) {
        struct zreplay_input row;
        if (!zreplay_at(stream, i, &row))
            return false;
        if (row.tick == tick) {
            *index = i;
            return true;
        }
    }
    return false;
}

bool zreplay_checkpoint_at(const struct zreplay_stream *stream, uint64_t tick,
                           uint64_t *state_hash)
{
    uint32_t i;
    if (!stream || !state_hash || !stream->checks)
        return false;
    for (i = 0; i < stream->check_count; i++) {
        uint32_t slot = 0;
        if (!zreplay_slot(stream->check_cap, stream->check_head,
                          stream->check_count, i, &slot))
            return false;
        if (stream->checks[slot].tick == tick) {
            *state_hash = stream->checks[slot].state_hash;
            return true;
        }
    }
    return false;
}

uint64_t zreplay_fnv(uint64_t hash, const void *bytes, size_t n)
{
    const uint8_t *p = bytes;
    size_t i;
    if (!p && n > 0)
        return 0;
    for (i = 0; i < n; i++) {
        hash ^= p[i];
        hash *= 0x100000001b3ull;
    }
    return hash;
}

static uint64_t zreplay_fnv_u64(uint64_t hash, uint64_t v)
{
    uint8_t b[8];
    int i;
    for (i = 0; i < 8; i++) {
        b[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
    return zreplay_fnv(hash, b, 8);
}

static uint64_t zreplay_mix_inputs(const struct zreplay_stream *s, uint64_t h)
{
    uint32_t i;
    for (i = 0; i < s->input_count; i++) {
        struct zreplay_input row;
        if (!zreplay_at(s, i, &row))
            return 0;
        h = zreplay_fnv_u64(h, row.tick);
        h = zreplay_fnv(h, row.data, ZREPLAY_BYTES);
    }
    return h;
}

static uint64_t zreplay_mix_checks(const struct zreplay_stream *s, uint64_t h)
{
    uint32_t i;
    for (i = 0; i < s->check_count; i++) {
        uint32_t slot = 0;
        if (!zreplay_slot(s->check_cap, s->check_head, s->check_count, i, &slot))
            return 0;
        h = zreplay_fnv_u64(h, s->checks[slot].tick);
        h = zreplay_fnv_u64(h, s->checks[slot].state_hash);
    }
    return h;
}

uint64_t zreplay_digest(const struct zreplay_stream *stream)
{
    uint64_t h = 14695981039346656037ull;
    if (!zreplay_stream_ok(stream))
        return 0;
    h = zreplay_mix_inputs(stream, h);
    if (h == 0 && stream->input_count > 0)
        return 0;
    return zreplay_mix_checks(stream, h);
}

bool zreplay_verify_digest(const struct zreplay_stream *stream, uint64_t expect)
{
    if (!zreplay_stream_ok(stream))
        return false;
    return zreplay_digest(stream) == expect;
}
