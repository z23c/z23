/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"
#include "trim.h"

struct zair_force {
    struct zair_vec3 body_f;
    struct zair_vec3 body_m;
    struct zair_aero_out aero;
};

static int flow_angles(struct zair_vec3 vb, double *speed, double *alpha, double *beta)
{
    double u = vb.x;
    double v = vb.y;
    double w = vb.z;
    double horiz;
    *speed = sqrt(u * u + v * v + w * w);
    if (!finite_d(*speed))
        return 0;
    if (*speed < 1e-6) {
        *alpha = 0.0;
        *beta = 0.0;
        return 1;
    }
    horiz = sqrt(u * u + w * w);
    *alpha = atan2(-w, u);
    *beta = atan2(-v, horiz);
    return finite_d(*alpha) && finite_d(*beta);
}

static void moment_body(const struct zair_params *p, const struct zair_controls *c,
                        double qbar, double speed, double alpha, double beta,
                        struct zair_vec3 omega, struct zair_vec3 *tau)
{
    double phat = 0.0;
    double qhat = 0.0;
    double rhat = 0.0;
    double q_std;
    double r_std;
    double cl;
    double cm;
    double cn;
    double qs = qbar * p->wing_area_m2;
    if (speed > 0.5) {
        phat = omega.x * p->wing_span_m / (2.0 * speed);
        q_std = -omega.y;
        r_std = -omega.z;
        qhat = q_std * p->mean_chord_m / (2.0 * speed);
        rhat = r_std * p->wing_span_m / (2.0 * speed);
    }
    cl = p->cl_da * c->aileron + p->cl_p * phat;
    cm = p->cm0 + p->cm_alpha * alpha + p->cm_q * qhat + p->cm_de * c->elevator;
    cn = p->cn_beta * beta + p->cn_r * rhat + p->cn_dr * c->rudder;
    tau->x = qs * p->wing_span_m * cl;
    tau->y = -qs * p->mean_chord_m * cm;
    tau->z = -qs * p->wing_span_m * cn;
}

static double density_altitude(double z, double ground, int rk_stage)
{
    if (rk_stage && ground >= 0.0 && z >= ground - 10.0)
        return fmax(0.0, z);
    return z;
}

static int forces_body(const struct zair_params *p, const struct zair_state *st,
                       const struct zair_controls *c, struct zair_vec3 wind,
                       double ground_elev, int rk_stage, struct zair_force *f)
{
    struct zair_quat q = st->ori;
    struct zair_vec3 vair;
    struct zair_vec3 vb;
    double speed = 0.0;
    double alpha = 0.0;
    double beta = 0.0;
    double rho = 0.0;
    double temp = 0.0;
    double agl;
    double qbar;
    double lift;
    double drag;
    double side;
    double thrust;
    double ca;
    double sa;
    int stalled = 0;
    double cl = 0.0;
    double cd = 0.0;
    if (!q_norm(&q))
        return 0;
    if (!zair_isa_density(density_altitude(st->pos_m.z, ground_elev, rk_stage), &rho, &temp))
        return 0;
    vair = v_sub(st->vel_mps, wind);
    vb = q_rot(q_conj(q), vair);
    if (!flow_angles(vb, &speed, &alpha, &beta))
        return 0;
    agl = st->pos_m.z - ground_elev;
    coeff_cl_cd(p, alpha, agl, &cl, &cd, &stalled);
    qbar = 0.5 * rho * speed * speed;
    lift = qbar * p->wing_area_m2 * cl;
    drag = qbar * p->wing_area_m2 * cd;
    side = qbar * p->wing_area_m2 * (p->cn_beta * beta);
    thrust = c->throttle * p->max_thrust_n;
    if (st->fuel_kg <= 0.0)
        thrust = 0.0;
    ca = cos(alpha);
    sa = sin(alpha);
    f->body_f = v3(-drag * ca + lift * sa + thrust, side, drag * sa + lift * ca);
    moment_body(p, c, qbar, speed, alpha, beta, st->omega_rad_s, &f->body_m);
    f->aero.density_kgm3 = rho;
    f->aero.airspeed_mps = speed;
    f->aero.alpha_rad = alpha;
    f->aero.beta_rad = beta;
    f->aero.cl = cl;
    f->aero.cd = cd;
    f->aero.lift_n = lift;
    f->aero.drag_n = drag;
    f->aero.thrust_n = thrust;
    f->aero.stalled = stalled ? true : false;
    return v_finite(f->body_f) && v_finite(f->body_m) && finite_d(lift) && finite_d(drag);
}

static void aero_clear(struct zair_aero_out *o)
{
    if (o)
        *o = (struct zair_aero_out){0};
}

bool zair_eval_aero(const struct zair_params *p, const struct zair_state *st,
                    const struct zair_controls *ctrl, struct zair_vec3 wind_mps,
                    double ground_elev_m, struct zair_aero_out *out_aero)
{
    struct zair_force f;
    aero_clear(out_aero);
    if (!out_aero || !params_ok(p) || !state_ok(st) || !ctrl_ok(ctrl))
        return false;
    if (!v_finite(wind_mps) || !finite_d(ground_elev_m))
        return false;
    if (!forces_body(p, st, ctrl, wind_mps, ground_elev_m, 0, &f))
        return false;
    *out_aero = f.aero;
    return true;
}

struct zair_dot {
    struct zair_vec3 pos;
    struct zair_vec3 vel;
    struct zair_quat ori;
    struct zair_vec3 omega;
    double fuel;
};

static struct zair_state state_advance(const struct zair_state *s, const struct zair_dot *d, double h)
{
    struct zair_state y = *s;
    y.pos_m = v_add(s->pos_m, v_scale(d->pos, h));
    y.vel_mps = v_add(s->vel_mps, v_scale(d->vel, h));
    y.ori.w = s->ori.w + d->ori.w * h;
    y.ori.x = s->ori.x + d->ori.x * h;
    y.ori.y = s->ori.y + d->ori.y * h;
    y.ori.z = s->ori.z + d->ori.z * h;
    y.omega_rad_s = v_add(s->omega_rad_s, v_scale(d->omega, h));
    y.fuel_kg = s->fuel_kg + d->fuel * h;
    return y;
}

static int omega_dot(const struct zair_params *p, struct zair_vec3 w, struct zair_vec3 tau,
                     struct zair_vec3 *out)
{
    double p_rate = w.x;
    double q = w.y;
    double r = w.z;
    out->x = (tau.x - (p->izz_kgm2 - p->iyy_kgm2) * q * r) / p->ixx_kgm2;
    out->y = (tau.y - (p->ixx_kgm2 - p->izz_kgm2) * r * p_rate) / p->iyy_kgm2;
    out->z = (tau.z - (p->iyy_kgm2 - p->ixx_kgm2) * p_rate * q) / p->izz_kgm2;
    return v_finite(*out);
}

static int deriv(const struct zair_params *p, const struct zair_state *st,
                 const struct zair_controls *c, struct zair_vec3 wind, double ground,
                 struct zair_dot *d, const struct zair_rotor_load *load)
{
    struct zair_force f;
    struct zair_quat q;
    struct zair_quat wq;
    struct zair_vec3 acc;
    double mass;
    if (!forces_body(p, st, c, wind, ground, 1, &f))
        return 0;
    if (load) {
        f.body_f = v_add(f.body_f, load->force_n);
        f.body_m = v_add(f.body_m, load->moment_nm);
    }
    mass = p->dry_mass_kg;
    if (st->fuel_kg > 0.0)
        mass += st->fuel_kg;
    q = st->ori;
    if (!q_norm(&q))
        return 0;
    acc = v_scale(q_rot(q, f.body_f), 1.0 / mass);
    acc.z -= k_g;
    wq.w = 0.0;
    wq.x = st->omega_rad_s.x;
    wq.y = st->omega_rad_s.y;
    wq.z = st->omega_rad_s.z;
    wq = q_scale(q_mul(q, wq), 0.5);
    d->pos = st->vel_mps;
    d->vel = acc;
    d->ori = wq;
    if (!omega_dot(p, st->omega_rad_s, f.body_m, &d->omega))
        return 0;
    d->fuel = -p->sfc_kg_per_n_s * f.aero.thrust_n;
    return v_finite(d->vel) && finite_d(d->fuel) && finite_d(d->ori.w);
}

static struct zair_dot dot_add(struct zair_dot a, struct zair_dot b, double sb)
{
    struct zair_dot r;
    r.pos = v_add(a.pos, v_scale(b.pos, sb));
    r.vel = v_add(a.vel, v_scale(b.vel, sb));
    r.ori.w = a.ori.w + b.ori.w * sb;
    r.ori.x = a.ori.x + b.ori.x * sb;
    r.ori.y = a.ori.y + b.ori.y * sb;
    r.ori.z = a.ori.z + b.ori.z * sb;
    r.omega = v_add(a.omega, v_scale(b.omega, sb));
    r.fuel = a.fuel + b.fuel * sb;
    return r;
}

static int rk4(const struct zair_params *p, struct zair_state *y,
               const struct zair_controls *c, struct zair_vec3 wind, double ground, double dt,
               const struct zair_rotor_load *load)
{
    struct zair_dot k1, k2, k3, k4, sum;
    struct zair_state s2, s3, s4;
    if (!deriv(p, y, c, wind, ground, &k1, load))
        return 0;
    s2 = state_advance(y, &k1, dt * 0.5);
    if (!deriv(p, &s2, c, wind, ground, &k2, load))
        return 0;
    s3 = state_advance(y, &k2, dt * 0.5);
    if (!deriv(p, &s3, c, wind, ground, &k3, load))
        return 0;
    s4 = state_advance(y, &k3, dt);
    if (!deriv(p, &s4, c, wind, ground, &k4, load))
        return 0;
    sum = k1;
    sum = dot_add(sum, k2, 2.0);
    sum = dot_add(sum, k3, 2.0);
    sum = dot_add(sum, k4, 1.0);
    *y = state_advance(y, &sum, dt / 6.0);
    y->sim_time_s += dt;
    if (y->fuel_kg < 0.0)
        y->fuel_kg = 0.0;
    if (!q_norm(&y->ori))
        return 0;
    if (y->pos_m.z < ground) {
        y->pos_m.z = ground;
        if (y->vel_mps.z < 0.0)
            y->vel_mps.z = 0.0;
    }
    return state_ok(y);
}

bool zair_loaded_step(const struct zair_params *p, struct zair_state *st,
                   const struct zair_controls *ctrl, struct zair_vec3 wind_mps,
                   double ground_elev_m, double dt_s, const struct zair_rotor_load *load)
{
    struct zair_state y;
    if (!params_ok(p) || !state_ok(st) || !ctrl_ok(ctrl))
        return false;
    if (!v_finite(wind_mps) || !finite_d(ground_elev_m) || !finite_d(dt_s))
        return false;
    if (!(dt_s > 0.0) || dt_s > 1.0)
        return false;
    y = *st;
    if (!rk4(p, &y, ctrl, wind_mps, ground_elev_m, dt_s, load))
        return false;
    *st = y;
    return true;
}

bool zair_step_rk4(const struct zair_params *p, struct zair_state *st,
                   const struct zair_controls *ctrl, struct zair_vec3 wind_mps,
                   double ground_elev_m, double dt_s)
{
    return zair_loaded_step(p, st, ctrl, wind_mps, ground_elev_m, dt_s, nullptr);
}
