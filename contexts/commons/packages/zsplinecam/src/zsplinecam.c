/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsplinecam/zsplinecam.h"
#include <math.h>
#include <stdint.h>

static bool valid(zsc_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static bool nonnegative(double x)
{
    return isfinite(x) && x >= 0;
}

static zsc_vec add(zsc_vec a, zsc_vec b)
{
    return (zsc_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static zsc_vec scale(zsc_vec a, double s)
{
    return (zsc_vec){a.x * s, a.y * s, a.z * s};
}

static double length(zsc_vec a)
{
    return hypot(hypot(a.x, a.y), a.z);
}

static zsc_quat mul(zsc_quat a, zsc_quat b)
{
    return (zsc_quat){
        a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z,
        a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
        a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
        a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w
    };
}

static bool normalize(zsc_quat *q)
{
    double n = hypot(hypot(q->w, q->x), hypot(q->y, q->z));
    if (!positive(n) || n < 1e-150) return false;
    *q = (zsc_quat){q->w/n, q->x/n, q->y/n, q->z/n};
    return true;
}

static zsc_vec rotation_error(zsc_quat q, zsc_quat target)
{
    zsc_quat inverse = {target.w, -target.x, -target.y, -target.z};
    zsc_quat r = mul(q, inverse);
    zsc_vec v = {r.x, r.y, r.z};
    double n = length(v);
    double angle = 2 * atan2(n, fabs(r.w));
    return scale(v, n == 0 ? 0 : copysign(angle/n, r.w));
}

static zsc_quat rotation(zsc_vec v)
{
    double a = length(v);
    double s = a == 0 ? 0.5 : sin(a/2)/a;
    return (zsc_quat){cos(a/2), v.x*s, v.y*s, v.z*s};
}

/* Stop at the first crossing when inherited momentum would pass the goal. */
static double spring(double x, double *v, double w, double dt)
{
    double t = w * dt;
    if (!isfinite(t)) {
        *v = 0;
        return 0;
    }
    double e = exp(-t/2);
    double y = ((1+t)*e)*(x*e) + (dt*e)*(*v*e);
    double speed = ((1-t)*e)*(*v*e) - (w*(t*e))*(x*e);
    if (!isfinite(y) || !isfinite(speed)) return NAN;
    if ((x > 0 && y <= 0) || (x < 0 && y >= 0)) {
        *v = 0;
        return 0;
    }
    *v = speed;
    return y;
}

static zsc_vec advance(zsc_vec x, zsc_vec *v, double w, double dt)
{
    return (zsc_vec){spring(x.x, &v->x, w, dt), spring(x.y, &v->y, w, dt),
                     spring(x.z, &v->z, w, dt)};
}

bool zsc_step(zsc_rig *rig, zsc_pose goal, double omega, double dt)
{
    if (!rig || !positive(omega) || !positive(dt) || !valid(goal.position)
        || !normalize(&goal.rotation)) return false;
    zsc_rig next = *rig;
    zsc_vec delta = add(next.pose.position, scale(goal.position, -1));
    if (!valid(delta) || !valid(next.velocity) || !valid(next.angular)
        || !normalize(&next.pose.rotation)) return false;
    zsc_vec error = rotation_error(next.pose.rotation, goal.rotation);
    delta = advance(delta, &next.velocity, omega, dt);
    error = advance(error, &next.angular, omega, dt);
    next.pose.position = add(goal.position, delta);
    if (!valid(next.pose.position) || !isfinite(length(error))) return false;
    next.pose.rotation = mul(rotation(error), goal.rotation);
    if (!normalize(&next.pose.rotation)) return false;
    *rig = next;
    return true;
}

bool zsc_extend(zsc_arm *arm, double desired, double clearance, double omega, double dt)
{
    if (!arm || !nonnegative(arm->length) || !isfinite(arm->velocity)
        || !nonnegative(desired) || !nonnegative(clearance)
        || !positive(omega) || !positive(dt)) return false;
    double limit = fmin(desired, clearance);
    zsc_arm a = *arm;
    if (a.length < limit) {
        a.length = limit + spring(a.length-limit, &a.velocity, omega, dt);
        if (!nonnegative(a.length)) return false;
    }
    if (a.length >= limit) a = (zsc_arm){limit, 0};
    *arm = a;
    return true;
}

static bool lens(double fov, double aspect)
{
    return positive(fov) && fov < 3.141592653589793 && positive(aspect);
}

static bool enclose(zsc_sphere *a, zsc_sphere b)
{
    if (!valid(b.center) || !nonnegative(b.radius)) return false;
    zsc_vec d = add(b.center, scale(a->center, -1));
    double n = length(d);
    if (!isfinite(n)) return false;
    if (n <= a->radius - b.radius) return true;
    if (n <= b.radius - a->radius) {
        *a = b;
        return true;
    }
    double r = (a->radius/2 + b.radius/2) + n/2;
    a->center = add(a->center, scale(d, (r-a->radius)/n));
    a->radius = r;
    return valid(a->center) && positive(r);
}

bool zsc_fit(zsc_frame *out, const zsc_sphere *targets, size_t count,
             double vertical_fov, double aspect, double margin)
{
    if (!out || !targets || !count || count > SIZE_MAX/sizeof(*targets)
        || !lens(vertical_fov, aspect) || !nonnegative(margin) || margin >= 1)
        return false;
    zsc_sphere bounds = targets[0];
    for (size_t i = 0; i < count; ++i)
        if (!enclose(&bounds, targets[i])) return false;
    double slope = tan(vertical_fov/2) * fmin(1, aspect) * (1-margin);
    if (!positive(slope)) return false;
    double distance = bounds.radius / sin(atan(slope));
    if (!isfinite(distance)) return false;
    *out = (zsc_frame){bounds, distance};
    return true;
}

bool zsc_lead(zsc_pose *out, zsc_pose base, zsc_vec velocity, double seconds, double bank)
{
    if (!out || !valid(velocity) || !nonnegative(seconds) || !isfinite(bank)
        || !normalize(&base.rotation)) return false;
    base.position = add(base.position, scale(velocity, seconds));
    if (!valid(base.position)) return false;
    base.rotation = mul(base.rotation, rotation((zsc_vec){0, 0, -bank}));
    *out = base;
    return true;
}

static bool overlaps(const zsc_shake *shake, const zsc_pose *pose)
{
    uintptr_t a = (uintptr_t)shake, b = (uintptr_t)pose;
    return a <= b ? b-a < sizeof(*shake) : a-b < sizeof(*pose);
}

bool zsc_sample(zsc_shake *shake, zsc_pose *out, zsc_pose base,
                double translation, double roll, double decay, double dt)
{
    if (!shake || !out || overlaps(shake, out) || !nonnegative(shake->trauma) || shake->trauma > 1
        || !nonnegative(shake->time) || !nonnegative(translation)
        || !nonnegative(roll) || !nonnegative(decay) || !positive(dt)) return false;
    double t = shake->time + dt;
    if (!isfinite(47*t)) return false;
    double trauma = fmax(0, shake->trauma - decay*dt);
    double gain = trauma*trauma;
    zsc_vec wave = {sin(31*t), sin(47*t), sin(23*t)};
    if (!zsc_lead(out, base, wave, translation*gain, roll*gain*sin(37*t))) return false;
    *shake = (zsc_shake){trauma, t};
    return true;
}

bool zsc_view(zsc_matrix *out, zsc_pose pose)
{
    if (!out || !valid(pose.position) || !normalize(&pose.rotation)) return false;
    zsc_quat q = pose.rotation;
    double w = q.w, x = q.x, y = q.y, z = q.z;
    zsc_matrix m = {{
        1-2*(y*y+z*z), 2*(x*y-w*z), 2*(x*z+w*y), 0,
        2*(x*y+w*z), 1-2*(x*x+z*z), 2*(y*z-w*x), 0,
        2*(x*z-w*y), 2*(y*z+w*x), 1-2*(x*x+y*y), 0,
        0, 0, 0, 1
    }};
    zsc_vec p = pose.position;
    for (int i = 0; i < 3; ++i) {
        m.m[12+i] = -(m.m[i]*p.x + m.m[4+i]*p.y + m.m[8+i]*p.z);
        if (!isfinite(m.m[12+i])) return false;
    }
    *out = m;
    return true;
}

bool zsc_projection(zsc_matrix *out, double vertical_fov, double aspect,
                    double near_z, double far_z)
{
    if (!out || !lens(vertical_fov, aspect) || !positive(near_z)
        || !positive(far_z) || near_z >= far_z) return false;
    double slope = tan(vertical_fov/2);
    if (!positive(slope)) return false;
    double y = 1/slope, x = y/aspect;
    double a = near_z/(far_z-near_z), b = near_z*(1+a);
    if (!positive(x) || !positive(y) || !positive(a) || !positive(b)) return false;
    *out = (zsc_matrix){{x,0,0,0, 0,y,0,0, 0,0,a,-1, 0,0,b,0}};
    return true;
}
