/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zfq_airport_internal.h"

#include <math.h>
#include <string.h>

enum { hz = 50, altitude = 1000, speed = 55 };
static const double dt = 1.0 / hz;

struct flight {
    struct zair_params p;
    struct zair_state s;
    struct zair_controls trim, u;
    struct zct_pid height, velocity, bank, heading;
    double alpha, target;
    bool recovering;
};

static bool start(struct flight *f, enum zfq_scenario id)
{
    f->s.pos_m.z = altitude;
    f->s.fuel_kg = 80;
    if (!zair_default_trainer(&f->p) ||
        !zair_solve_level_trim(&f->p, altitude, f->s.fuel_kg, speed,
                               &f->alpha, &f->trim.elevator, &f->trim.throttle))
        return false;
    f->u = f->trim;
    f->target = altitude + (id == ZFQ_CLIMB ? 100 : 0);
    f->recovering = id == ZFQ_STALL;
    double pitch = f->recovering ? 0.34 : f->alpha;
    f->s.ori = (struct zair_quat){cos(pitch/2), 0, -sin(pitch/2), 0};
    f->s.vel_mps.x = f->recovering ? 31 : speed;
    f->height = pid(0.006, 0.00018, 0.002, -0.09, 0.09);
    f->velocity = pid(0.19, 0.025, 0.03, -f->trim.throttle, 1 - f->trim.throttle);
    f->bank = pid(1.1, 0.05, 0.12, -1, 1);
    f->heading = pid(2, 0.1, 0.45, -1, 1);
    return true;
}

static bool steer(struct flight *f, struct angles a, double v)
{
    if (!zct_pid_step(&f->bank, 0, a.bank, dt, &f->u.aileron) ||
        !zct_pid_step(&f->heading, 0, a.heading, dt, &f->u.rudder))
        return false;
    /* Freeze height and speed integrators until there is energy to pull up. */
    if (v >= 46) f->recovering = false;
    double pitch = -0.12;
    f->u.throttle = 1;
    if (!f->recovering) {
        double correction, power;
        if (!zct_pid_step(&f->height, f->target, f->s.pos_m.z, dt, &correction) ||
            !zct_pid_step(&f->velocity, speed, v, dt, &power))
            return false;
        pitch = f->alpha + correction;
        f->u.throttle = f->trim.throttle + power;
    }
    /* Positive elevator and body q both correspond to nose-down motion. */
    double elevator = f->trim.elevator + 1.8 * (a.pitch - pitch) - 0.28 * f->s.omega_rad_s.y;
    f->u.elevator = fmin(1, fmax(-1, elevator));
    return true;
}

static struct zair_vec3 wind(enum zfq_scenario id, int tick)
{
    if (id == ZFQ_GUST && tick >= 5*hz && tick < 7*hz)
        return (struct zair_vec3){0, 3, 5};
    return (struct zair_vec3){0};
}

static bool observe(struct zfq_metrics *m, const struct flight *f,
                    const struct zair_aero_out *aero, struct angles a,
                    enum zfq_scenario id, int i)
{
    double err = f->s.pos_m.z - f->target;
    double v = aero->airspeed_mps;
    double values[] = {err, v, f->s.vel_mps.z, a.pitch, a.bank, a.heading,
                       f->u.elevator, f->u.throttle, f->u.aileron, f->u.rudder};
    for (size_t j = 0; j < sizeof values / sizeof values[0]; ++j) {
        if (!(fabs(values[j]) < 1e6)) return false;
        m->digest = mix(m->digest, (uint64_t)llround(values[j] * 1e6));
    }
    m->digest = mix(m->digest, aero->stalled);
    m->final_alt_err_m = fabs(err);
    m->final_speed_err_mps = fabs(v - speed);
    m->final_vertical_mps = fabs(f->s.vel_mps.z);
    m->max_vertical_mps = fmax(m->max_vertical_mps, m->final_vertical_mps);
    m->max_alt_err_m = fmax(m->max_alt_err_m, fabs(err));
    m->max_speed_err_mps = fmax(m->max_speed_err_mps, m->final_speed_err_mps);
    m->min_airspeed_mps = fmin(m->min_airspeed_mps, v);
    m->overshoot_m = fmax(m->overshoot_m, err);
    m->max_bank_rad = fmax(m->max_bank_rad, fabs(a.bank));
    m->max_heading_rad = fmax(m->max_heading_rad, fabs(a.heading));
    m->final_heading_rad = fabs(a.heading);
    if (fabs(err) >= 2 || m->final_speed_err_mps >= 1.5 || aero->stalled)
        m->settling_s = (i + 1) * dt;
    if (aero->stalled) m->stall_exit_s = (i + 1) * dt;
    if (id == ZFQ_STALL && i == hz) m->pitch_drop_rad = 0.34 - a.pitch;
    if (id == ZFQ_GUST && i >= 27*hz)
        m->gust_recovery_m = fmax(m->gust_recovery_m, fabs(err));
    return true;
}

static bool simulate(enum zfq_scenario id, bool closed, struct zfq_metrics *m)
{
    struct flight f = {0};
    if (!start(&f, id)) return false;
    int seconds = id == ZFQ_CRUISE ? 30 : 90;
    m->digest = mix(UINT64_C(14695981039346656037), id);
    m->min_airspeed_mps = speed;
    for (int i = 0; i <= seconds*hz; ++i) {
        struct zair_vec3 w = wind(id, i);
        struct zair_aero_out aero;
        if (!zair_eval_aero(&f.p, &f.s, &f.u, w, 0, &aero)) return false;
        if (i == 0 && aero.stalled != (id == ZFQ_STALL)) return false;
        struct angles a = attitude(f.s.ori);
        if (!observe(m, &f, &aero, a, id, i)) return false;
        if (i == seconds*hz) break;
        if (closed && !steer(&f, a, aero.airspeed_mps)) return false;
        if (id == ZFQ_STALL && i == 0) m->recovery_throttle = f.u.throttle;
        if (!zair_step_rk4(&f.p, &f.s, &f.u, w, 0, dt)) return false;
    }
    return true;
}

static bool recovered(const struct zfq_metrics *m)
{
    return m->stall_exit_s > 0 && m->stall_exit_s < 2 &&
           m->pitch_drop_rad > 0.2 && m->recovery_throttle == 1 &&
           m->min_airspeed_mps > 25 && m->max_alt_err_m < 60;
}

static bool qualifies(enum zfq_scenario id, const struct zfq_metrics *m)
{
    if (m->settling_s > 40 || m->final_vertical_mps >= 0.1) return false;
    switch (id) {
    case ZFQ_CRUISE:
        return m->max_alt_err_m < 2 && m->max_speed_err_mps < 1.5;
    case ZFQ_CLIMB:
        return m->max_vertical_mps < 7 && m->overshoot_m < 3 && m->max_speed_err_mps < 2;
    case ZFQ_GUST:
        return m->gust_recovery_m < 1 && m->open_loop_err_m > 5 &&
               m->max_bank_rad < 0.05 && m->final_heading_rad < 0.001;
    case ZFQ_STALL:
        return recovered(m);
    }
    return false;
}

bool zfq_run_mission(enum zfq_scenario id, struct zfq_metrics *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (id < ZFQ_CRUISE || id > ZFQ_STALL) return false;
    struct zfq_metrics m = {0};
    if (!simulate(id, true, &m)) return false;
    if (id == ZFQ_GUST) {
        struct zfq_metrics open = {0};
        if (!simulate(id, false, &open)) return false;
        m.open_loop_err_m = open.gust_recovery_m;
        m.digest = mix(m.digest, open.digest);
    }
    m.passed = qualifies(id, &m);
    *out = m;
    return true;
}

bool zfq_qualify_all(struct zfq_report *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    struct zfq_report r = {.passed = true, .digest = UINT64_C(14695981039346656037)};
    for (int id = ZFQ_CRUISE; id <= ZFQ_STALL; ++id) {
        struct zfq_metrics *m = &r.missions[id - 1];
        if (!zfq_run_mission((enum zfq_scenario)id, m)) return false;
        r.passed = r.passed && m->passed;
        r.digest = mix(r.digest, m->digest);
    }
    *out = r;
    return true;
}
