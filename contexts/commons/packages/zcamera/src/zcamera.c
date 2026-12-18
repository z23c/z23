/* SPDX-License-Identifier: Apache-2.0 */
#include "zcam_internal.h"
#include <string.h>

#include <float.h>
#include <math.h>

static const double pi = 3.14159265358979323846;

static bool fits(double x)
{
    return isfinite(x) && fabs(x) <= FLT_MAX;
}

static bool finite_vec(struct zcam_vec3 v)
{
    return fits(v.x) && fits(v.y) && fits(v.z);
}

static bool store_matrix(const double m[16], struct zcam_mat4 *out)
{
    struct zcam_mat4 result;
    for (int i = 0; i < 16; ++i) {
        if (!fits(m[i])) return false;
        result.m[i] = (float)m[i];
    }
    *out = result;
    return true;
}

static bool lens(double fov, double aspect, double n, double f)
{
    return fov > 0 && fov < pi && aspect > 0 && isfinite(aspect)
        && n > 0 && n < f && isfinite(f);
}

bool zcam_perspective(float fov_y_rad, float aspect, float near_z, float far_z,
                      struct zcam_mat4 *out)
{
    if (!out) return false;
    *out = (struct zcam_mat4){0};
    double n = near_z, f = far_z;
    if (!lens(fov_y_rad, aspect, n, f)) return false;
    double y = 1.0 / tan(0.5 * fov_y_rad);
    double m[16] = {
        [0] = y / aspect, [5] = y, [10] = -(f + n) / (f - n),
        [11] = -1, [14] = -2 * f * n / (f - n)
    };
    if (m[0] < FLT_TRUE_MIN) return false;
    return store_matrix(m, out);
}

bool zcam_ortho(float left, float right, float bottom, float top,
                float near_z, float far_z, struct zcam_mat4 *out)
{
    if (!out) return false;
    *out = (struct zcam_mat4){0};
    double l = left, r = right, b = bottom, t = top, n = near_z, f = far_z;
    if (!isfinite(l) || !isfinite(r) || !isfinite(b) || !isfinite(t)
        || !isfinite(n) || !isfinite(f)) return false;
    if (!(l < r && b < t && n < f)) return false;
    double m[16] = {
        [0] = 2 / (r-l), [5] = 2 / (t-b), [10] = -2 / (f-n),
        [12] = -(r+l) / (r-l), [13] = -(t+b) / (t-b),
        [14] = -(f+n) / (f-n), [15] = 1
    };
    return store_matrix(m, out);
}

struct vec { double x, y, z; };

static struct vec cross(struct vec a, struct vec b)
{
    return (struct vec){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static double dot(struct vec a, struct vec b)
{
    return fma(a.x, b.x, fma(a.y, b.y, a.z * b.z));
}

static bool normalize(struct vec *v)
{
    double length = sqrt(dot(*v, *v));
    if (!(length > 0)) return false;
    v->x /= length;
    v->y /= length;
    v->z /= length;
    return true;
}

bool zcam_look_at(struct zcam_vec3 eye, struct zcam_vec3 target, struct zcam_vec3 up,
                  struct zcam_mat4 *out)
{
    if (!out) return false;
    *out = (struct zcam_mat4){0};
    if (!finite_vec(eye) || !finite_vec(target) || !finite_vec(up)) return false;
    struct vec e = {eye.x, eye.y, eye.z};
    struct vec z = {e.x-target.x, e.y-target.y, e.z-target.z};
    struct vec x = cross((struct vec){up.x, up.y, up.z}, z);
    if (!normalize(&x) || !normalize(&z)) return false;
    struct vec y = cross(z, x);
    double m[16] = {
        x.x, y.x, z.x, 0, x.y, y.y, z.y, 0, x.z, y.z, z.z, 0,
        -dot(x,e), -dot(y,e), -dot(z,e), 1
    };
    return store_matrix(m, out);
}

bool zcam_frustum_from_vp(const struct zcam_mat4 *vp, struct zcam_frustum *out)
{
    if (!out) return false;
    *out = (struct zcam_frustum){0};
    if (!vp) return false;
    struct zcam_frustum result;
    for (int i = 0; i < 6; ++i) {
        double sign = i % 2 ? -1 : 1;
        double p[4];
        for (int j = 0; j < 4; ++j)
            p[j] = vp->m[4*j+3] + sign * vp->m[4*j+i/2];
        struct vec n = {p[0], p[1], p[2]};
        double length = sqrt(dot(n,n));
        if (!(length > 0) || !isfinite(length) || !fits(p[3]/length)) return false;
        result.planes[i] = (struct zcam_plane){
            (float)(n.x/length), (float)(n.y/length), (float)(n.z/length),
            (float)(p[3]/length)
        };
    }
    *out = result;
    return true;
}

static bool visible(const struct zcam_frustum *f, struct zcam_vec3 lo,
                    struct zcam_vec3 hi, double radius, bool *out)
{
    bool inside = true;
    for (int i = 0; i < 6; ++i) {
        struct zcam_plane p = f->planes[i];
        struct vec n = {p.nx, p.ny, p.nz};
        if (!(fabs(dot(n,n) - 1) <= 4 * FLT_EPSILON) || !isfinite(p.d)) return false;
        struct vec support = {
            n.x < 0 ? lo.x : hi.x, n.y < 0 ? lo.y : hi.y, n.z < 0 ? lo.z : hi.z
        };
        if (dot(n,support) + p.d < -radius * sqrt(dot(n,n))) inside = false;
    }
    *out = inside;
    return true;
}

bool zcam_frustum_test_sphere(const struct zcam_frustum *f, struct zcam_vec3 center,
                              float radius, bool *out_visible)
{
    if (!out_visible) return false;
    *out_visible = false;
    if (!f || !finite_vec(center) || !isfinite(radius) || radius < 0) return false;
    return visible(f, center, center, radius, out_visible);
}

bool zcam_frustum_test_aabb(const struct zcam_frustum *f, struct zcam_vec3 bmin,
                            struct zcam_vec3 bmax, bool *out_visible)
{
    if (!out_visible) return false;
    *out_visible = false;
    if (!f || !finite_vec(bmin) || !finite_vec(bmax)) return false;
    if (bmin.x > bmax.x || bmin.y > bmax.y || bmin.z > bmax.z) return false;
    return visible(f, bmin, bmax, 0, out_visible);
}

static double noise(uint64_t *seed)
{
    /* SplitMix64, mapped from the high 24 bits. */
    uint64_t x = (*seed += UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (double)((x ^ (x >> 31)) >> 40) * 0x1p-23 - 1;
}

struct spring {
    double omega, dt, decay, amplitude;
};

static bool advance(struct spring s, float goal, float *pos, float *vel,
                    uint64_t *seed, float *shaken)
{
    double delta = (double)*pos - goal;
    double slope = *vel + s.omega * delta;
    double u = s.omega * s.dt;
    double x = u < 0.01
        ? *pos - delta * u*u * (0.5 + u * (-1.0/3 + u * (0.125 - u/30)))
          + *vel * s.dt * s.decay
        : goal + (delta + slope * s.dt) * s.decay;
    double v = (*vel - s.omega * slope * s.dt) * s.decay;
    double offset = s.amplitude > 0 ? noise(seed) * s.amplitude : 0;
    if (!fits(x) || !fits(v) || !fits(x + offset)) return false;
    *pos = (float)x;
    *vel = (float)v;
    *shaken = (float)(x + offset);
    return true;
}

static bool usable(const struct zcam_rig *r)
{
    return finite_vec(r->pos) && finite_vec(r->vel) && finite_vec(r->target)
        && finite_vec(r->up) && (r->up.x || r->up.y || r->up.z)
        && lens(r->fov_y_rad, r->aspect, r->near_z, r->far_z)
        && isfinite(r->damping_hz) && r->damping_hz > 0
        && r->trauma >= 0 && r->trauma <= 1;
}

bool zcam_rig_step(struct zcam_rig *rig, struct zcam_vec3 desired_pos,
                   struct zcam_vec3 desired_target, float dt_s,
                   struct zcam_vec3 *out_shaken_pos)
{
    if (!out_shaken_pos) return false;
    *out_shaken_pos = (struct zcam_vec3){0};
    if (!rig || !usable(rig) || !finite_vec(desired_pos) || !finite_vec(desired_target)
        || !isfinite(dt_s) || dt_s < 0) return false;
    struct zcam_rig r = *rig;
    if (dt_s == 0) {
        *out_shaken_pos = r.pos;
        return true;
    }
    double omega = 2 * pi * r.damping_hz;
    double remaining = fmax(0, sqrt(r.trauma) - dt_s);
    r.trauma = (float)(remaining * remaining);
    struct spring s = {omega, dt_s, exp(-omega * dt_s), r.trauma};
    struct zcam_vec3 p;
    if (!advance(s, desired_pos.x, &r.pos.x, &r.vel.x, &r.shake_seed, &p.x)
        || !advance(s, desired_pos.y, &r.pos.y, &r.vel.y, &r.shake_seed, &p.y)
        || !advance(s, desired_pos.z, &r.pos.z, &r.vel.z, &r.shake_seed, &p.z))
        return false;
    r.target = desired_target;
    *rig = r;
    *out_shaken_pos = p;
    return true;
}

bool zcam_reverse_z(double fov, double aspect, float near_z, struct zcam_mat4 *out)
{
    if (!out) return false;
    *out = (struct zcam_mat4){0};
    if (!zcam_fov(fov) || !zcam_positive(aspect) || !zcam_positive(near_z)) return false;
    double y = 1/tan(fov/2);
    double m[16] = {[0]=y/aspect, [5]=y, [11]=-1, [14]=near_z};
    return m[0] >= FLT_TRUE_MIN && m[5] >= FLT_TRUE_MIN && store_matrix(m,out);
}

/* Noncryptographic replay checksum over little-endian binary32 words. */
uint64_t zcam_digest(const struct zcam_mat4 *matrix)
{
    static_assert(sizeof(float) == sizeof(uint32_t));
    if (!matrix) return 0;
    uint64_t h = UINT64_C(14695981039346656037);
    for (int i = 0; i < 16; ++i) {
        uint32_t bits;
        memcpy(&bits,&matrix->m[i],sizeof bits);
        for (int j = 0; j < 4; ++j) {
            h = (h ^ (bits & 255))*UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return h;
}
