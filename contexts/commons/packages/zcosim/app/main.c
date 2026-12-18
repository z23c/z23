/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcosim/zcosim.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t fnv_u8(uint64_t h, unsigned char b)
{
    h ^= (uint64_t)b;
    h *= UINT64_C(1099511628211);
    return h;
}

static uint64_t fnv_mem(uint64_t h, const void *p, size_t n)
{
    const unsigned char *b = p;
    size_t i = 0;
    while (i < n) {
        h = fnv_u8(h, b[i]);
        i++;
    }
    return h;
}

static uint64_t plant_digest(const zcs_sim *sim)
{
    uint64_t h = UINT64_C(14695981039346656037);
    uint32_t i = 0;
    while (i < sim->node_count) {
        const zcs_node *n = &sim->nodes[i];
        h = fnv_mem(h, &n->steps, sizeof n->steps);
        h = fnv_mem(h, &n->t_s, sizeof n->t_s);
        if (n->state_n > 0)
            h = fnv_mem(h, n->state, n->state_n * sizeof(double));
        if (n->out_n > 0)
            h = fnv_mem(h, n->out, n->out_n * sizeof(double));
        i++;
    }
    h = fnv_mem(h, &sim->max_coupling_err, sizeof sim->max_coupling_err);
    h = fnv_mem(h, &sim->events_fired, sizeof sim->events_fired);
    return h;
}

static void step_pwm(double t, double dt, double *state, size_t sn,
                     const double *in, size_t nin,
                     double *out, size_t on, void *user)
{
    uint64_t k;
    double level;
    (void)t;
    (void)dt;
    (void)sn;
    (void)in;
    (void)nin;
    (void)user;
    k = (uint64_t)state[0];
    level = (k % 10U < 5U) ? 5.0 : 1.0;
    state[0] = (double)(k + 1U);
    if (on > 0)
        out[0] = level;
}

static void step_rl(double t, double dt, double *state, size_t sn,
                    const double *in, size_t nin,
                    double *out, size_t on, void *user)
{
    double v = 0.0;
    double i;
    double resist;
    double diff;
    double accel;
    double di;
    (void)t;
    (void)sn;
    (void)user;
    if (nin > 0)
        v = in[0];
    i = state[0];
    resist = 1.0 * i;
    diff = v - resist;
    accel = diff / 0.05;
    di = dt * accel;
    state[0] = i + di;
    if (on > 0)
        out[0] = state[0];
}

static void step_mech(double t, double dt, double *state, size_t sn,
                      const double *in, size_t nin,
                      double *out, size_t on, void *user)
{
    double i = 0.0;
    double w;
    double kt_i;
    double damp;
    double torque;
    double acc;
    double dw;
    (void)t;
    (void)sn;
    (void)user;
    if (nin > 0)
        i = in[0];
    w = state[0];
    kt_i = 0.2 * i;
    damp = 0.1 * w;
    torque = kt_i - damp;
    acc = torque / 0.05;
    dw = dt * acc;
    state[0] = w + dw;
    if (on > 0)
        out[0] = state[0];
}

static int add_model(zcs_sim *sim, double dt, double *state, double *out,
                     zcs_step_fn step, uint32_t *id)
{
    zcs_node_desc d;
    memset(&d, 0, sizeof d);
    d.dt_s = dt;
    d.state = state;
    d.state_n = 1;
    d.out = out;
    d.out_n = 1;
    d.step = step;
    if (!zcs_add_node(sim, &d, id))
        return 0;
    return 1;
}

static int run_plant(uint64_t *dig, double *couple, double *energy)
{
    zcs_sim sim;
    zcs_stats stats;
    double sp = 0.0;
    double se = 0.0;
    double sm = 0.0;
    double op = 0.0;
    double oe = 0.0;
    double om = 0.0;
    uint32_t pwm = 0;
    uint32_t rl = 0;
    uint32_t mech = 0;
    double i2;
    double w2;
    zcs_init(&sim);
    if (!add_model(&sim, 1e-4, &sp, &op, step_pwm, &pwm))
        return 0;
    if (!add_model(&sim, 1e-3, &se, &oe, step_rl, &rl))
        return 0;
    if (!add_model(&sim, 1e-2, &sm, &om, step_mech, &mech))
        return 0;
    if (!zcs_add_edge(&sim, pwm, rl, true))
        return 0;
    if (!zcs_add_edge(&sim, rl, mech, true))
        return 0;
    if (!zcs_advance_to(&sim, 0.05, &stats))
        return 0;
    if (sim.nodes[pwm].steps != 500 || sim.nodes[rl].steps != 50)
        return 0;
    if (sim.nodes[mech].steps != 5)
        return 0;
    i2 = se * se;
    w2 = sm * sm;
    *energy = 0.5 * (0.05 * i2) + 0.5 * (0.05 * w2);
    *couple = stats.max_coupling_err;
    *dig = plant_digest(&sim);
    return 1;
}

static double cos2t(double t, void *user)
{
    (void)user;
    return cos(2.0 * t);
}

static int run_root(double *root)
{
    double pi_4 = 0x1.921fb54442d18p-1;
    if (!zcs_locate_zero_crossing(cos2t, NULL, 0.0, 1.0, 1e-13, 80, root))
        return 0;
    if (fabs(*root - pi_4) >= 1e-12)
        return 0;
    return 1;
}

static int run_events(void)
{
    zcs_sim sim;
    zcs_stats stats;
    zcs_init(&sim);
    if (!zcs_schedule_event(&sim, 0.3, 0, 1))
        return 0;
    if (!zcs_schedule_event(&sim, 0.1, 0, 2))
        return 0;
    if (!zcs_schedule_event(&sim, 0.2, 0, 3))
        return 0;
    if (!zcs_schedule_event(&sim, 0.2, 0, 4))
        return 0;
    if (!zcs_advance_to(&sim, 1.0, &stats))
        return 0;
    if (sim.fired_count != 4)
        return 0;
    if (sim.fired[0].tag != 2 || sim.fired[1].tag != 3)
        return 0;
    if (sim.fired[2].tag != 4 || sim.fired[3].tag != 1)
        return 0;
    return 1;
}

int main(void)
{
    uint64_t dig = 0;
    double couple = 0.0;
    double energy = 0.0;
    double root = 0.0;
    if (!run_plant(&dig, &couple, &energy))
        return 1;
    if (!run_root(&root))
        return 1;
    if (!run_events())
        return 1;
    printf("steps=500,50,5 coupling=%.17g energy=%.17g digest=%016" PRIx64
           " root=%.17g\n",
           couple, energy, dig, root);
    return 0;
}
