/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcosim/zcosim.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fails;

static void expect(int cond, const char *msg)
{
    if (cond)
        return;
    fprintf(stderr, "fail: %s\n", msg);
    g_fails++;
}

static int same_bits(double a, double b)
{
    return memcmp(&a, &b, sizeof a) == 0;
}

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

static uint64_t fnv_u64(uint64_t h, uint64_t v)
{
    return fnv_mem(h, &v, sizeof v);
}

static uint64_t fnv_f64(uint64_t h, double v)
{
    return fnv_mem(h, &v, sizeof v);
}

static uint64_t digest(const zcs_sim *sim)
{
    uint64_t h = UINT64_C(14695981039346656037);
    uint32_t i = 0;
    while (i < sim->node_count) {
        const zcs_node *n = &sim->nodes[i];
        h = fnv_u64(h, n->steps);
        h = fnv_f64(h, n->t_s);
        if (n->state_n > 0)
            h = fnv_mem(h, n->state, n->state_n * sizeof(double));
        if (n->out_n > 0)
            h = fnv_mem(h, n->out, n->out_n * sizeof(double));
        i++;
    }
    h = fnv_f64(h, sim->max_coupling_err);
    h = fnv_u64(h, sim->events_fired);
    return h;
}

static void step_pwm(double t, double dt, double *state, size_t sn,
                     const double *in, size_t nin,
                     double *out, size_t on, void *user)
{
    uint64_t k;
    double v;
    (void)t;
    (void)dt;
    (void)sn;
    (void)in;
    (void)nin;
    (void)user;
    k = (uint64_t)state[0];
    v = (k % 10U < 5U) ? 5.0 : 1.0;
    state[0] = (double)(k + 1U);
    if (on > 0)
        out[0] = v;
}

static void step_rl(double t, double dt, double *state, size_t sn,
                    const double *in, size_t nin,
                    double *out, size_t on, void *user)
{
    double v = 0.0;
    double i;
    double ri;
    double diff;
    double accel;
    double di;
    (void)t;
    (void)sn;
    (void)user;
    if (nin > 0)
        v = in[0];
    i = state[0];
    ri = 1.0 * i;
    diff = v - ri;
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
    double b_w;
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
    b_w = 0.1 * w;
    torque = kt_i - b_w;
    acc = torque / 0.05;
    dw = dt * acc;
    state[0] = w + dw;
    if (on > 0)
        out[0] = state[0];
}

static void step_hold(double t, double dt, double *state, size_t sn,
                      const double *in, size_t nin,
                      double *out, size_t on, void *user)
{
    (void)t;
    (void)dt;
    (void)in;
    (void)nin;
    (void)user;
    if (on > 0 && sn > 0)
        out[0] = state[0];
}

struct feed_count {
    int stale;
    int hits;
    double scale;
};

static bool add_model(zcs_sim *sim, double dt, double *state, double *out,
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
    return zcs_add_node(sim, &d, id);
}

static void step_token(double t, double dt, double *state, size_t sn,
                       const double *in, size_t nin,
                       double *out, size_t on, void *user)
{
    struct feed_count *c = user;
    (void)t;
    (void)dt;
    (void)sn;
    state[0] += 1.0;
    if (c != NULL && nin > 0) {
        double want = state[0] * c->scale;
        c->hits++;
        if (in[0] != want)
            c->stale++;
    }
    if (on > 0)
        out[0] = (nin > 0) ? in[0] : state[0];
}

static double plant_energy(double i, double w)
{
    double i2 = i * i;
    double w2 = w * w;
    double e_i = 0.5 * (0.05 * i2);
    double e_w = 0.5 * (0.05 * w2);
    return e_i + e_w;
}

static void test_rates(void)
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
    double energy;
    uint64_t dig;
    zcs_init(&sim);
    expect(add_model(&sim, 1e-4, &sp, &op, step_pwm, &pwm), "pwm node");
    expect(add_model(&sim, 1e-3, &se, &oe, step_rl, &rl), "rl node");
    expect(add_model(&sim, 1e-2, &sm, &om, step_mech, &mech), "mech node");
    expect(zcs_add_edge(&sim, pwm, rl, true), "pwm to rl");
    expect(zcs_add_edge(&sim, rl, mech, true), "rl to mech");
    expect(zcs_advance_to(&sim, 0.05, &stats), "advance 0.05");
    expect(sim.nodes[pwm].steps == 500, "pwm steps");
    expect(sim.nodes[rl].steps == 50, "rl steps");
    expect(sim.nodes[mech].steps == 5, "mech steps");
    expect(stats.steps == 555, "total steps");
    expect(same_bits(stats.t_s, 0.05), "barrier time");
    expect(isfinite(se) && isfinite(sm), "finite states");
    expect(stats.max_coupling_err > 0.0, "coupling observed");
    expect(stats.max_coupling_err <= 5.0, "coupling bound");
    energy = plant_energy(se, sm);
    expect(isfinite(energy) && energy < 2.0, "energy bound");
    dig = digest(&sim);
    printf("digest=%016" PRIx64 " coupling=%.17g energy=%.17g\n",
           dig, stats.max_coupling_err, energy);
    expect(dig == UINT64_C(0x99eb7a0d96768c72), "fnv digest");
}

static void test_algebra(void)
{
    zcs_sim sim;
    zcs_stats stats;
    double s0 = 0.0;
    double s1 = 0.0;
    double s2 = 0.0;
    double o0 = 0.0;
    double o1 = 0.0;
    double o2 = 0.0;
    uint32_t a = 0;
    uint32_t b = 0;
    uint32_t c = 0;
    zcs_init(&sim);
    expect(add_model(&sim, 0.01, &s0, &o0, step_hold, &a), "alg a");
    expect(add_model(&sim, 0.01, &s1, &o1, step_hold, &b), "alg b");
    expect(zcs_add_edge(&sim, a, b, true), "direct forward");
    expect(!zcs_add_edge(&sim, b, a, true), "direct cycle rejected");
    expect(sim.edge_count == 1, "rejected edge dropped");
    expect(sim.topo_ok, "graph still ordered");
    expect(!zcs_add_edge(&sim, a, a, true), "direct self loop rejected");
    zcs_init(&sim);
    expect(add_model(&sim, 0.01, &s0, &o0, step_hold, &a), "delay a");
    expect(add_model(&sim, 0.01, &s1, &o1, step_hold, &b), "delay b");
    expect(zcs_add_edge(&sim, a, b, true), "delay forward");
    expect(zcs_add_edge(&sim, b, a, false), "delayed return");
    expect(zcs_advance_to(&sim, 0.05, &stats), "delayed cycle runs");
    expect(sim.nodes[a].steps == 5 && sim.nodes[b].steps == 5, "delay steps");
    zcs_init(&sim);
    expect(add_model(&sim, 0.01, &s0, &o0, step_hold, &a), "cyc a");
    expect(add_model(&sim, 0.01, &s1, &o1, step_hold, &b), "cyc b");
    expect(add_model(&sim, 0.01, &s2, &o2, step_hold, &c), "cyc c");
    expect(zcs_add_edge(&sim, a, b, true), "cyc ab");
    expect(zcs_add_edge(&sim, b, c, true), "cyc bc");
    expect(!zcs_add_edge(&sim, c, a, true), "three cycle rejected");
}

static void test_events(void)
{
    zcs_sim sim;
    zcs_stats stats;
    zcs_init(&sim);
    expect(zcs_schedule_event(&sim, 0.3, 0, 1), "ev late");
    expect(zcs_schedule_event(&sim, 0.1, 0, 2), "ev early");
    expect(zcs_schedule_event(&sim, 0.2, 0, 3), "ev tie first");
    expect(zcs_schedule_event(&sim, 0.2, 0, 4), "ev tie second");
    expect(sim.events[0].tag == 2, "queue head is earliest");
    expect(sim.events[1].tag == 3 && sim.events[2].tag == 4, "tie order");
    expect(sim.events[1].seq_id < sim.events[2].seq_id, "tie seq");
    expect(zcs_advance_to(&sim, 1.0, &stats), "fire all");
    expect(stats.events_fired == 4, "four fires");
    expect(sim.fired_count == 4, "log length");
    expect(sim.fired[0].tag == 2 && same_bits(sim.fired[0].time_s, 0.1), "fire 0");
    expect(sim.fired[1].tag == 3 && same_bits(sim.fired[1].time_s, 0.2), "fire 1");
    expect(sim.fired[2].tag == 4 && same_bits(sim.fired[2].time_s, 0.2), "fire 2");
    expect(sim.fired[3].tag == 1 && same_bits(sim.fired[3].time_s, 0.3), "fire 3");
    expect(sim.fired[0].seq_id < sim.fired[1].seq_id, "seq rises");
    expect(sim.fired[1].seq_id < sim.fired[2].seq_id, "tie seq rises");
    expect(!zcs_schedule_event(&sim, 0.0, 0, 9), "past event rejected");
    expect(!zcs_schedule_event(&sim, NAN, 0, 9), "nan event rejected");
}

static double cos2t(double t, void *user)
{
    (void)user;
    return cos(2.0 * t);
}

static double line(double t, void *user)
{
    (void)user;
    return t - 0.25;
}

static double always_pos(double t, void *user)
{
    (void)t;
    (void)user;
    return 1.0;
}

static void test_zero(void)
{
    double root = 42.0;
    double pi_4 = 0x1.921fb54442d18p-1;
    expect(zcs_locate_zero_crossing(line, NULL, 0.0, 1.0, 1e-15, 8, &root),
           "linear root");
    expect(fabs(root - 0.25) < 1e-12, "linear accuracy");
    root = 42.0;
    expect(zcs_locate_zero_crossing(cos2t, NULL, 0.0, 1.0, 1e-13, 80, &root),
           "cos root");
    expect(fabs(root - pi_4) < 1e-12, "pi/4 accuracy");
    printf("root=%.17g err=%.17g\n", root, fabs(root - pi_4));
    root = 42.0;
    expect(!zcs_locate_zero_crossing(always_pos, NULL, 0.0, 1.0, 1e-9, 10, &root),
           "no sign change");
    expect(root == 0.0, "failed locate zeroes out");
    root = 7.0;
    expect(!zcs_locate_zero_crossing(cos2t, NULL, 0.0, 1.0, 0.0, 10, &root),
           "zero tol rejected");
    expect(root == 0.0, "bad tol zeroes out");
}

static void fill_plant(zcs_sim *sim, double *sp, double *se, double *sm,
                       double *op, double *oe, double *om)
{
    uint32_t pwm = 0;
    uint32_t rl = 0;
    uint32_t mech = 0;
    zcs_init(sim);
    expect(add_model(sim, 1e-4, sp, op, step_pwm, &pwm), "ck pwm");
    expect(add_model(sim, 1e-3, se, oe, step_rl, &rl), "ck rl");
    expect(add_model(sim, 1e-2, sm, om, step_mech, &mech), "ck mech");
    expect(zcs_add_edge(sim, pwm, rl, true), "ck edge pwm");
    expect(zcs_add_edge(sim, rl, mech, true), "ck edge rl");
}

static void test_checkpoint(void)
{
    zcs_sim sim;
    zcs_stats stats;
    double sp = 0.0;
    double se = 0.0;
    double sm = 0.0;
    double op = 0.0;
    double oe = 0.0;
    double om = 0.0;
    unsigned char buf[65536];
    unsigned char tiny[4];
    size_t need;
    uint64_t steps_pwm;
    uint64_t steps_rl;
    uint64_t steps_mech;
    double t_pwm;
    double t_rl;
    double t_mech;
    double sim_t;
    double i_saved;
    double w_saved;
    double v_saved;
    double couple;
    uint32_t ev_count;
    double ev_time;
    uint64_t ev_seq;
    uint32_t fired;
    uint64_t dig;
    uint64_t replay;
    fill_plant(&sim, &sp, &se, &sm, &op, &oe, &om);
    expect(zcs_schedule_event(&sim, 0.012, 0, 11), "ck ev a");
    expect(zcs_schedule_event(&sim, 0.03, 1, 12), "ck ev b");
    expect(zcs_schedule_event(&sim, 0.041, 2, 13), "ck ev c");
    expect(zcs_advance_to(&sim, 0.02, &stats), "advance to checkpoint");
    need = zcs_checkpoint_size(&sim);
    expect(need > 0 && need <= sizeof buf, "checkpoint size");
    memset(tiny, 0x5a, sizeof tiny);
    expect(!zcs_checkpoint(&sim, tiny, sizeof tiny), "short buffer rejected");
    expect(tiny[0] == 0x5a, "short buffer untouched");
    expect(zcs_checkpoint(&sim, buf, need), "checkpoint");
    steps_pwm = sim.nodes[0].steps;
    steps_rl = sim.nodes[1].steps;
    steps_mech = sim.nodes[2].steps;
    t_pwm = sim.nodes[0].t_s;
    t_rl = sim.nodes[1].t_s;
    t_mech = sim.nodes[2].t_s;
    sim_t = sim.t_s;
    i_saved = se;
    w_saved = sm;
    v_saved = op;
    couple = sim.max_coupling_err;
    ev_count = sim.event_count;
    ev_time = sim.events[0].time_s;
    ev_seq = sim.events[0].seq_id;
    fired = sim.fired_count;
    expect(zcs_advance_to(&sim, 0.05, &stats), "advance past checkpoint");
    expect(sim.nodes[0].steps != steps_pwm, "clock moved");
    expect(!same_bits(se, i_saved), "current moved");
    dig = digest(&sim);
    expect(zcs_rollback(&sim, buf, need), "rollback");
    expect(sim.nodes[0].steps == steps_pwm, "pwm steps restored");
    expect(sim.nodes[1].steps == steps_rl, "rl steps restored");
    expect(sim.nodes[2].steps == steps_mech, "mech steps restored");
    expect(same_bits(sim.nodes[0].t_s, t_pwm), "pwm time restored");
    expect(same_bits(sim.nodes[1].t_s, t_rl), "rl time restored");
    expect(same_bits(sim.nodes[2].t_s, t_mech), "mech time restored");
    expect(same_bits(sim.t_s, sim_t), "barrier restored");
    expect(same_bits(se, i_saved), "current restored");
    expect(same_bits(sm, w_saved), "speed restored");
    expect(same_bits(op, v_saved), "voltage restored");
    expect(same_bits(sim.max_coupling_err, couple), "coupling restored");
    expect(sim.event_count == ev_count, "queue length restored");
    expect(same_bits(sim.events[0].time_s, ev_time), "queue head time");
    expect(sim.events[0].seq_id == ev_seq, "queue head seq");
    expect(sim.fired_count == fired, "fired log restored");
    expect(zcs_advance_to(&sim, 0.05, &stats), "replay");
    replay = digest(&sim);
    expect(replay == dig, "replay digest");
    expect(!zcs_rollback(&sim, tiny, sizeof tiny), "bad image rejected");
}

static void test_coincident(bool incremental)
{
    zcs_sim sim;
    zcs_stats stats;
    double sf = 0.0;
    double sm = 0.0;
    double ss = 0.0;
    double of = 0.0;
    double om = 0.0;
    double os = 0.0;
    uint32_t fast = 0;
    uint32_t mid = 0;
    uint32_t slow = 0;
    struct feed_count mid_c;
    struct feed_count slow_c;
    memset(&mid_c, 0, sizeof mid_c);
    memset(&slow_c, 0, sizeof slow_c);
    mid_c.scale = 10.0;
    slow_c.scale = 100.0;
    zcs_init(&sim);
    expect(add_model(&sim, 1e-4, &sf, &of, step_token, &fast), "fast node");
    expect(add_model(&sim, 1e-3, &sm, &om, step_token, &mid), "mid node");
    expect(add_model(&sim, 1e-2, &ss, &os, step_token, &slow), "slow node");
    sim.nodes[mid].user = &mid_c;
    sim.nodes[slow].user = &slow_c;
    expect(zcs_add_edge(&sim, fast, mid, true), "fast to mid");
    expect(zcs_add_edge(&sim, mid, slow, true), "mid to slow");
    if (incremental) {
        for (int i = 1; i <= 50; i++) {
            expect(zcs_advance_to(&sim, i * 1e-3, &stats), "advance 1 ms");
            expect(sim.nodes[fast].steps == (uint64_t)i * 10, "fast clock aligned");
        }
    } else {
        expect(zcs_advance_to(&sim, 0.05, &stats), "coincident 50 ms");
    }
    expect(sim.nodes[fast].steps == 500, "fast steps");
    expect(mid_c.hits == 50, "fifty shared timestamps");
    expect(mid_c.stale == 0, "no stale mid sample");
    expect(slow_c.hits == 5, "slow shared timestamps");
    expect(slow_c.stale == 0, "no stale slow sample");
}

static void test_step_cap(void)
{
    zcs_sim sim;
    zcs_stats stats;
    double state = 3.0;
    double out = 4.0;
    uint32_t id = 0;
    zcs_init(&sim);
    expect(add_model(&sim, 1e-9, &state, &out, step_token, &id), "cap node");
    expect(!zcs_advance_to(&sim, 1.0, &stats), "step cap refuses");
    expect(sim.nodes[0].steps == 0, "cap leaves steps");
    expect(same_bits(sim.nodes[0].t_s, 0.0), "cap leaves node clock");
    expect(same_bits(sim.t_s, 0.0), "cap leaves barrier");
    expect(same_bits(state, 3.0), "cap leaves state");
    expect(same_bits(out, 4.0), "cap leaves output");
    expect(stats.steps == 0, "cap stats stay zero");
    expect(sim.steps_total == 0, "cap total stays zero");
}

static void test_event_cap(double target)
{
    zcs_sim sim;
    zcs_stats stats;
    double state = 3.0;
    double out = 4.0;
    uint32_t id = 0;
    unsigned char before[sizeof sim];
    zcs_init(&sim);
    expect(add_model(&sim, 1.0, &state, &out, step_token, &id), "event cap node");
    expect(zcs_schedule_event(&sim, 0.5, id, 17), "intervening event");
    memcpy(before, &sim, sizeof sim);
    expect(!zcs_advance_to(&sim, target, &stats), "event cap refuses");
    expect(memcmp(before, &sim, sizeof sim) == 0, "sim and queue unchanged");
    expect(state == 3.0 && out == 4.0, "caller buffers unchanged");
    expect(stats.steps == 0 && stats.events_fired == 0, "no reported work");
    expect(zcs_advance_to(&sim, 0.5, &stats), "retry fires preserved event");
    expect(stats.events_fired == 1 && stats.steps == 0, "event fired once");
    expect(zcs_schedule_event(&sim, 1.0, id, 18), "coincident event");
    expect(zcs_advance_to(&sim, target, &stats), "shared wave fits cap");
    expect(stats.steps == (uint64_t)target && stats.events_fired == 2,
           "retry completes all steps and events");
}

int main(void)
{
    test_rates();
    test_algebra();
    test_events();
    test_zero();
    test_checkpoint();
    test_coincident(false);
    test_coincident(true);
    test_event_cap(999999.0);
    test_event_cap(1000000.0);
    test_step_cap();
    if (g_fails != 0) {
        fprintf(stderr, "%d failure(s)\n", g_fails);
        return 1;
    }
    puts("ok");
    return 0;
}
