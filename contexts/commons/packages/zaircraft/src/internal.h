/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZAIR_INTERNAL_H
#define ZAIR_INTERNAL_H
#include "zaircraft/zaircraft.h"

#include <math.h>

static const double k_g = 9.80665;
static const double k_rho0 = 1.225;
static const double k_t0 = 288.15;
static const double k_lapse = 0.0065;
static const double k_exp = 4.2561;
static const double k_t11 = 216.65;
static const double k_r = 287.05287;
static const double k_h11 = 11000.0;
static const double k_hmax = 20000.0;

static inline int finite_d(double v)
{
    return isfinite(v);
}

static inline struct zair_vec3 v3(double x, double y, double z)
{
    struct zair_vec3 r;
    r.x = x;
    r.y = y;
    r.z = z;
    return r;
}

static inline struct zair_vec3 v_add(struct zair_vec3 a, struct zair_vec3 b)
{
    return v3(a.x + b.x, a.y + b.y, a.z + b.z);
}

static inline struct zair_vec3 v_sub(struct zair_vec3 a, struct zair_vec3 b)
{
    return v3(a.x - b.x, a.y - b.y, a.z - b.z);
}

static inline struct zair_vec3 v_scale(struct zair_vec3 a, double s)
{
    return v3(a.x * s, a.y * s, a.z * s);
}

static inline struct zair_vec3 v_cross(struct zair_vec3 a, struct zair_vec3 b)
{
    return v3(a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x);
}

static inline int v_finite(struct zair_vec3 a)
{
    return finite_d(a.x) && finite_d(a.y) && finite_d(a.z);
}

static inline struct zair_quat q_mul(struct zair_quat a, struct zair_quat b)
{
    struct zair_quat r;
    r.w = a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z;
    r.x = a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y;
    r.y = a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x;
    r.z = a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w;
    return r;
}

static inline struct zair_quat q_scale(struct zair_quat a, double s)
{
    struct zair_quat r;
    r.w = a.w * s;
    r.x = a.x * s;
    r.y = a.y * s;
    r.z = a.z * s;
    return r;
}

static inline int q_norm(struct zair_quat *q)
{
    double n = sqrt(q->w * q->w + q->x * q->x + q->y * q->y + q->z * q->z);
    if (!finite_d(n) || n < 1e-12)
        return 0;
    q->w /= n;
    q->x /= n;
    q->y /= n;
    q->z /= n;
    return 1;
}

static inline struct zair_vec3 q_rot(struct zair_quat q, struct zair_vec3 v)
{
    struct zair_vec3 u = v3(q.x, q.y, q.z);
    struct zair_vec3 t = v_scale(v_cross(u, v), 2.0);
    return v_add(v, v_add(v_scale(t, q.w), v_cross(u, t)));
}

static inline struct zair_quat q_conj(struct zair_quat q)
{
    struct zair_quat r;
    r.w = q.w;
    r.x = -q.x;
    r.y = -q.y;
    r.z = -q.z;
    return r;
}

static inline int params_mass_ok(const struct zair_params *p)
{
    return finite_d(p->dry_mass_kg) && p->dry_mass_kg > 0.0
        && finite_d(p->ixx_kgm2) && p->ixx_kgm2 > 0.0
        && finite_d(p->iyy_kgm2) && p->iyy_kgm2 > 0.0
        && finite_d(p->izz_kgm2) && p->izz_kgm2 > 0.0;
}

static inline int params_wing_ok(const struct zair_params *p)
{
    return finite_d(p->wing_area_m2) && p->wing_area_m2 > 0.0
        && finite_d(p->wing_span_m) && p->wing_span_m > 0.0
        && finite_d(p->mean_chord_m) && p->mean_chord_m > 0.0
        && finite_d(p->cl_alpha) && p->cl_alpha > 0.0
        && finite_d(p->cl_max) && p->cl_max > 0.0
        && finite_d(p->alpha_stall_rad) && p->alpha_stall_rad > 0.0;
}

static inline int params_coeff_ok(const struct zair_params *p)
{
    return finite_d(p->cl0) && finite_d(p->cd0) && p->cd0 >= 0.0
        && finite_d(p->induced_k) && p->induced_k >= 0.0
        && finite_d(p->cm0) && finite_d(p->cm_alpha)
        && finite_d(p->cm_q) && finite_d(p->cm_de) && p->cm_de != 0.0;
}

static inline int params_ctrl_ok(const struct zair_params *p)
{
    return finite_d(p->cl_da) && finite_d(p->cl_p)
        && finite_d(p->cn_dr) && finite_d(p->cn_r) && finite_d(p->cn_beta)
        && finite_d(p->max_thrust_n) && p->max_thrust_n > 0.0
        && finite_d(p->sfc_kg_per_n_s) && p->sfc_kg_per_n_s >= 0.0;
}

static inline int params_aero_ok(const struct zair_params *p)
{
    return params_coeff_ok(p) && params_ctrl_ok(p);
}

static inline int params_ok(const struct zair_params *p)
{
    if (!p)
        return 0;
    return params_mass_ok(p) && params_wing_ok(p) && params_aero_ok(p);
}

static inline int ctrl_ok(const struct zair_controls *c)
{
    if (!c)
        return 0;
    if (!finite_d(c->elevator) || c->elevator < -1.0 || c->elevator > 1.0)
        return 0;
    if (!finite_d(c->aileron) || c->aileron < -1.0 || c->aileron > 1.0)
        return 0;
    if (!finite_d(c->rudder) || c->rudder < -1.0 || c->rudder > 1.0)
        return 0;
    if (!finite_d(c->throttle) || c->throttle < 0.0 || c->throttle > 1.0)
        return 0;
    return 1;
}

static inline int state_ok(const struct zair_state *s)
{
    double n;
    if (!s)
        return 0;
    if (!v_finite(s->pos_m) || !v_finite(s->vel_mps) || !v_finite(s->omega_rad_s))
        return 0;
    if (!finite_d(s->ori.w) || !finite_d(s->ori.x) || !finite_d(s->ori.y) || !finite_d(s->ori.z))
        return 0;
    n = s->ori.w * s->ori.w + s->ori.x * s->ori.x + s->ori.y * s->ori.y + s->ori.z * s->ori.z;
    if (!finite_d(s->fuel_kg) || s->fuel_kg < 0.0 || !finite_d(s->sim_time_s))
        return 0;
    return finite_d(n) && n > 1e-16;
}

bool zair_loaded_step(const struct zair_params *, struct zair_state *,
                      const struct zair_controls *, struct zair_vec3, double, double,
                      const struct zair_rotor_load *);
bool zair_collective(const struct zair_rotor *, double, double, struct zair_vec3,
                     double, double, double *);
#endif
