/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: acceptance checks for typed ports, fidelity hysteresis, and
 * the deterministic RC-thermal DC-actuator digest.
 */
#include "zmodel/zmodel.h"

#include <assert.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static const double k_dt = 1.0 / 1024.0;

static void policy_fill(struct zmod_fid_policy *pol)
{
    int level;

    memset(pol, 0, sizeof *pol);
    pol->min_dwell_s = 1.0;
    pol->radius_l3_m = 5.0;
    pol->radius_l2_m = 20.0;
    pol->radius_l1_m = 80.0;
    for (level = 0; level <= 3; level++) {
        pol->allowed_transitions |= zmod_fidelity_edge_bit(
            (enum zmod_fidelity)level, (enum zmod_fidelity)(level + 1));
        pol->allowed_transitions |= zmod_fidelity_edge_bit(
            (enum zmod_fidelity)(level + 1), (enum zmod_fidelity)level);
    }
}

static struct zmod_port port_make(enum zmod_domain domain, enum zmod_port_dir dir,
                                  int8_t e0, int8_t e1, int8_t e2, int8_t e3,
                                  int8_t e4)
{
    struct zmod_port port;

    memset(&port, 0, sizeof port);
    port.id = 1;
    port.domain = domain;
    port.dir = dir;
    port.si_exp[0] = e0;
    port.si_exp[1] = e1;
    port.si_exp[2] = e2;
    port.si_exp[3] = e3;
    port.si_exp[4] = e4;
    return port;
}

static void test_fnv(void)
{
    assert(zmod_fnv1a64("", 0) == UINT64_C(0xcbf29ce484222325));
    assert(zmod_fnv1a64("a", 1) == UINT64_C(0xaf63dc4c8601ec8c));
    assert(zmod_fnv1a64("foobar", 6) == UINT64_C(0x85944171f73967e8));
    assert(zmod_fnv1a64(NULL, 5) == UINT64_C(0xcbf29ce484222325));
}

static void test_validate(void)
{
    struct zmod_desc bad;
    const struct zmod_desc *desc = zmod_sample_desc();

    assert(zmod_validate_desc(desc));
    assert(desc->port_count == 4);
    assert(desc->state_bytes == ZMOD_SAMPLE_STATE_BYTES);
    bad = *desc;
    bad.version = 0;
    assert(!zmod_validate_desc(&bad));
    bad = *desc;
    bad.min_dt_s = 0.0;
    assert(!zmod_validate_desc(&bad));
    bad = *desc;
    bad.ports = NULL;
    assert(!zmod_validate_desc(&bad));
    assert(!zmod_validate_desc(NULL));
}

static void test_connect_match(void)
{
    const struct zmod_port *ports = zmod_sample_desc()->ports;
    struct zmod_port source;
    bool ok = false;

    source = port_make(ZMOD_DOM_ELECTRICAL, ZMOD_PORT_OUT, 2, 1, -3, -1, 0);
    assert(zmod_port_can_connect(&source, &ports[0], &ok));
    assert(ok);
    ok = false;
    assert(zmod_port_can_connect(&ports[3], &ports[2], &ok));
    assert(ok);
}

static void test_connect_reject(void)
{
    const struct zmod_port *ports = zmod_sample_desc()->ports;
    struct zmod_port thermal;
    struct zmod_port wrong_dir;
    struct zmod_port wrong_si;
    struct zmod_port acoustic;
    struct zmod_port hydraulic;
    bool ok = true;

    thermal = port_make(ZMOD_DOM_THERMAL, ZMOD_PORT_IN, 0, 0, 0, 0, 1);
    assert(zmod_port_can_connect(&ports[0], &thermal, &ok));
    assert(!ok);
    wrong_dir = port_make(ZMOD_DOM_ELECTRICAL, ZMOD_PORT_OUT, 2, 1, -3, -1, 0);
    ok = true;
    assert(zmod_port_can_connect(&wrong_dir, &wrong_dir, &ok));
    assert(!ok);
    wrong_si = port_make(ZMOD_DOM_ELECTRICAL, ZMOD_PORT_IN, 0, 0, 0, 1, 0);
    ok = true;
    assert(zmod_port_can_connect(&wrong_dir, &wrong_si, &ok));
    assert(!ok);
    acoustic = port_make(ZMOD_DOM_ACOUSTIC, ZMOD_PORT_OUT, -1, 1, -2, 0, 0);
    hydraulic = port_make(ZMOD_DOM_HYDRAULIC, ZMOD_PORT_IN, -1, 1, -2, 0, 0);
    ok = true;
    assert(zmod_port_can_connect(&acoustic, &hydraulic, &ok));
    assert(!ok);
    ok = true;
    assert(!zmod_port_can_connect(NULL, &thermal, &ok));
    assert(ok);
}

static void drive_inputs(double *effort);

static bool select_at(const struct zmod_desc *desc, const struct zmod_fid_policy *pol,
                      enum zmod_fidelity cur, double dwell, double dist,
                      bool interacting, bool eng, enum zmod_fidelity *out)
{
    return zmod_fidelity_select(desc, pol, cur, dwell, dist, interacting, eng,
                                out);
}

static void test_promote(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    struct zmod_fid_policy pol;
    enum zmod_fidelity next = ZMOD_FID_L4_SCIENTIFIC;

    policy_fill(&pol);
    assert(select_at(desc, &pol, ZMOD_FID_L0_DORMANT, 0.2, 40.0, false, false,
                     &next));
    assert(next == ZMOD_FID_L0_DORMANT);
    assert(select_at(desc, &pol, ZMOD_FID_L0_DORMANT, 1.0, 40.0, false, false,
                     &next));
    assert(next == ZMOD_FID_L1_BEHAVIORAL);
    assert(select_at(desc, &pol, ZMOD_FID_L1_BEHAVIORAL, 1.0, 10.0, false, false,
                     &next));
    assert(next == ZMOD_FID_L2_COMPONENT);
    assert(select_at(desc, &pol, ZMOD_FID_L2_COMPONENT, 1.0, 1.0, false, false,
                     &next));
    assert(next == ZMOD_FID_L3_ENGINEERING);
}

static void test_hysteresis(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    struct zmod_fid_policy pol;
    enum zmod_fidelity next = ZMOD_FID_L0_DORMANT;
    int i;

    policy_fill(&pol);
    for (i = 0; i < 20; i++) {
        double dist = 1000.0;
        if ((i % 2) == 0)
            dist = 1.0;
        assert(select_at(desc, &pol, ZMOD_FID_L2_COMPONENT, 0.05, dist, false,
                         false, &next));
        assert(next == ZMOD_FID_L2_COMPONENT);
    }
    assert(select_at(desc, &pol, ZMOD_FID_L2_COMPONENT, 1.0, 1.0, false, false,
                     &next));
    assert(next == ZMOD_FID_L3_ENGINEERING);
    assert(select_at(desc, &pol, ZMOD_FID_L3_ENGINEERING, 0.05, 1000.0, false,
                     false, &next));
    assert(next == ZMOD_FID_L3_ENGINEERING);
}

static void test_engineering_floor(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    struct zmod_fid_policy pol;
    enum zmod_fidelity next = ZMOD_FID_L0_DORMANT;

    policy_fill(&pol);
    assert(select_at(desc, &pol, ZMOD_FID_L3_ENGINEERING, 10.0, 1000.0, false,
                     true, &next));
    assert(next == ZMOD_FID_L3_ENGINEERING);
    assert(select_at(desc, &pol, ZMOD_FID_L3_ENGINEERING, 10.0, 1000.0, false,
                     false, &next));
    assert(next == ZMOD_FID_L2_COMPONENT);
    assert(select_at(desc, &pol, ZMOD_FID_L2_COMPONENT, 10.0, 1000.0, false, true,
                     &next));
    assert(next == ZMOD_FID_L3_ENGINEERING);
    next = ZMOD_FID_L1_BEHAVIORAL;
    assert(!select_at(desc, &pol, ZMOD_FID_L4_SCIENTIFIC, 2.0, 1.0, false, false,
                      &next));
    assert(next == ZMOD_FID_L1_BEHAVIORAL);
}

static void test_engineering_floor_strict(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    struct zmod_desc no_l3;
    struct zmod_fid_policy pol;
    enum zmod_fidelity next = ZMOD_FID_L0_DORMANT;

    policy_fill(&pol);
    assert(select_at(desc, &pol, ZMOD_FID_L0_DORMANT, 0.05, 1000.0, false, true,
                     &next));
    assert(next == ZMOD_FID_L3_ENGINEERING);
    next = ZMOD_FID_L0_DORMANT;
    assert(select_at(desc, &pol, ZMOD_FID_L1_BEHAVIORAL, 0.05, 1000.0, false, true,
                     &next));
    assert(next == ZMOD_FID_L3_ENGINEERING);
    next = ZMOD_FID_L0_DORMANT;
    assert(select_at(desc, &pol, ZMOD_FID_L2_COMPONENT, 0.05, 1000.0, false, true,
                     &next));
    assert(next == ZMOD_FID_L3_ENGINEERING);
    no_l3 = *desc;
    no_l3.supported_fidelity_mask &= ~(1u << (unsigned)ZMOD_FID_L3_ENGINEERING);
    next = ZMOD_FID_L1_BEHAVIORAL;
    assert(!select_at(&no_l3, &pol, ZMOD_FID_L1_BEHAVIORAL, 10.0, 1.0, false, true,
                      &next));
    assert(next == ZMOD_FID_L1_BEHAVIORAL);
}

static int64_t load_i64(const uint8_t *p, size_t off)
{
    int64_t v;

    memcpy(&v, p + off, sizeof v);
    return v;
}

static void test_unaligned_step(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    const struct zmod_ops *ops = zmod_sample_ops();
    uint8_t slab[sizeof(struct zmod_sample_state) + 8];
    uint8_t *state = slab + 1;
    double outbuf[4];
    double effort[4];
    int64_t clock = INT64_MAX - 10;
    size_t t_off = offsetof(struct zmod_sample_state, t_us);
    size_t temp_off = offsetof(struct zmod_sample_state, temp_mK);

    memset(slab, 0x5a, sizeof slab);
    memset(outbuf, 0, sizeof outbuf);
    assert(ops->init(state, (uint32_t)sizeof(struct zmod_sample_state), desc,
                     ZMOD_FID_L3_ENGINEERING));
    assert(load_i64(state, temp_off) == 293150);
    memcpy(state + t_off, &clock, sizeof clock);
    drive_inputs(effort);
    assert(ops->step(state, (uint32_t)sizeof(struct zmod_sample_state), desc,
                     ZMOD_FID_L1_BEHAVIORAL, k_dt, effort, outbuf));
    assert(load_i64(state, t_off) == INT64_MAX);
    assert(outbuf[3] == outbuf[3]);
}

static void test_negative_copper(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    const struct zmod_ops *ops = zmod_sample_ops();
    struct zmod_sample_state neg;
    struct zmod_sample_state pos;
    double effort[4];
    double out_neg[4];
    double out_pos[4];

    assert(ops->init(&neg, (uint32_t)sizeof neg, desc, ZMOD_FID_L3_ENGINEERING));
    pos = neg;
    neg.i_uA = -5000000;
    pos.i_uA = 5000000;
    drive_inputs(effort);
    effort[0] = 0.0;
    assert(ops->step(&neg, (uint32_t)sizeof neg, desc, ZMOD_FID_L3_ENGINEERING,
                     k_dt, effort, out_neg));
    assert(ops->step(&pos, (uint32_t)sizeof pos, desc, ZMOD_FID_L3_ENGINEERING,
                     k_dt, effort, out_pos));
    assert(neg.i_uA < 0);
    assert(pos.i_uA > 0);
    assert(out_neg[3] > 0.0);
    assert(out_pos[3] > 0.0);
    assert(out_neg[3] == out_pos[3]);
}

static bool xfer_ok(void *state, uint32_t state_bytes, enum zmod_fidelity from_fid,
                    enum zmod_fidelity to_fid, void *user)
{
    int *hits = user;

    (void)state;
    (void)state_bytes;
    (void)from_fid;
    (void)to_fid;
    if (hits != NULL)
        *hits += 1;
    return true;
}

static void test_transition_refuse(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    const struct zmod_ops *ops = zmod_sample_ops();
    struct zmod_fid_policy pol;
    struct zmod_sample_state state;
    struct zmod_sample_state saved;
    struct zmod_instance inst;
    struct zmod_xfer xfer;
    int hits = 0;

    policy_fill(&pol);
    assert(zmod_instance_init(&inst, desc, ops, &state, sizeof state,
                              ZMOD_FID_L3_ENGINEERING));
    saved = state;
    assert(!zmod_fidelity_transition(&inst, ZMOD_FID_L4_SCIENTIFIC, 5.0, &pol,
                                     NULL));
    assert(inst.fidelity == ZMOD_FID_L3_ENGINEERING);
    assert(inst.revision == 1);
    assert(memcmp(&state, &saved, sizeof state) == 0);
    assert(!zmod_fidelity_transition(&inst, ZMOD_FID_L2_COMPONENT, 5.0, &pol,
                                     NULL));
    assert(inst.fidelity == ZMOD_FID_L3_ENGINEERING);
    assert(memcmp(&state, &saved, sizeof state) == 0);
    xfer.fn = xfer_ok;
    xfer.user = &hits;
    assert(zmod_fidelity_transition(&inst, ZMOD_FID_L2_COMPONENT, 5.0, &pol,
                                    &xfer));
    assert(hits == 1);
    assert(inst.fidelity == ZMOD_FID_L2_COMPONENT);
    assert(inst.revision == 2);
    assert(memcmp(&state, &saved, sizeof state) == 0);
}

static void drive_inputs(double *effort)
{
    effort[0] = 12.0;
    effort[1] = 0.0;
    effort[2] = 293.15;
    effort[3] = 0.0;
}

static void test_plant_levels(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    const struct zmod_ops *ops = zmod_sample_ops();
    struct zmod_sample_state dormant;
    struct zmod_sample_state behavioral;
    struct zmod_sample_state component;
    struct zmod_sample_state engineering;
    struct zmod_instance inst;
    struct zmod_sample_state frozen;
    double effort[4];
    double out[4];
    int i;

    drive_inputs(effort);
    assert(zmod_instance_init(&inst, desc, ops, &dormant, sizeof dormant,
                              ZMOD_FID_L0_DORMANT));
    frozen = dormant;
    for (i = 0; i < 40; i++)
        assert(zmod_instance_step(&inst, k_dt, effort, out));
    assert(memcmp(&dormant, &frozen, sizeof dormant) == 0);
    assert(zmod_instance_init(&inst, desc, ops, &behavioral, sizeof behavioral,
                              ZMOD_FID_L1_BEHAVIORAL));
    for (i = 0; i < 40; i++)
        assert(zmod_instance_step(&inst, k_dt, effort, out));
    assert(behavioral.w_urad_s > 0);
    assert(behavioral.i_uA == 0);
    assert(zmod_instance_init(&inst, desc, ops, &component, sizeof component,
                              ZMOD_FID_L2_COMPONENT));
    for (i = 0; i < 80; i++)
        assert(zmod_instance_step(&inst, k_dt, effort, out));
    assert(component.v_uV > 0);
    assert(component.i_uA > 0);
    assert(component.temp_mK == 293150);
    assert(zmod_instance_init(&inst, desc, ops, &engineering, sizeof engineering,
                              ZMOD_FID_L3_ENGINEERING));
    for (i = 0; i < 80; i++)
        assert(zmod_instance_step(&inst, k_dt, effort, out));
    assert(engineering.temp_mK > 293150);
    assert(out[1] != 0.0);
}

static void test_snapshot(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    const struct zmod_ops *ops = zmod_sample_ops();
    struct zmod_sample_state state;
    struct zmod_sample_state saved;
    struct zmod_instance inst;
    uint8_t buf[128];
    uint8_t tiny[8];
    uint32_t n = 99;
    uint32_t keep;
    double effort[4];
    int i;

    drive_inputs(effort);
    assert(zmod_instance_init(&inst, desc, ops, &state, sizeof state,
                              ZMOD_FID_L3_ENGINEERING));
    for (i = 0; i < 30; i++)
        assert(zmod_instance_step(&inst, k_dt, effort, NULL));
    saved = state;
    memset(tiny, 0xa5, sizeof tiny);
    keep = n;
    assert(!zmod_instance_snapshot(&inst, tiny, sizeof tiny, &n));
    assert(n == keep);
    assert(tiny[0] == 0xa5 && tiny[7] == 0xa5);
    n = 0;
    assert(zmod_instance_snapshot(&inst, buf, sizeof buf, &n));
    assert(n == 32u + ZMOD_SAMPLE_STATE_BYTES + 8u);
    for (i = 0; i < 10; i++)
        assert(zmod_instance_step(&inst, k_dt, effort, NULL));
    assert(memcmp(&state, &saved, sizeof state) != 0);
    assert(zmod_instance_restore(&inst, buf, n));
    assert(memcmp(&state, &saved, sizeof state) == 0);
    assert(inst.fidelity == ZMOD_FID_L3_ENGINEERING);
    buf[n - 1] ^= 0x1u;
    assert(!zmod_instance_restore(&inst, buf, n));
    assert(memcmp(&state, &saved, sizeof state) == 0);
}

static uint64_t run_digest(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    const struct zmod_ops *ops = zmod_sample_ops();
    struct zmod_sample_state state;
    struct zmod_instance inst;
    double effort[4];
    uint8_t logic[4];
    int i;

    drive_inputs(effort);
    assert(zmod_instance_init(&inst, desc, ops, &state, sizeof state,
                              ZMOD_FID_L3_ENGINEERING));
    memset(logic, 0, sizeof logic);
    logic[0] = 1;
    assert(zmod_instance_event(&inst, 1, logic, 4));
    for (i = 0; i < 64; i++)
        assert(zmod_instance_step(&inst, k_dt, effort, NULL));
    return inst.state_hash;
}

static void test_digest_stable(void)
{
    uint64_t a = run_digest();
    uint64_t b = run_digest();
    double cost = -1.0;

    assert(a == b);
    assert(a != 0);
    assert(zmod_estimate_cost_us(zmod_sample_desc(), ZMOD_FID_L3_ENGINEERING, 64,
                                 &cost));
    assert(cost == 90.0 * 64.0);
    assert(!zmod_estimate_cost_us(zmod_sample_desc(), ZMOD_FID_L4_SCIENTIFIC, 1,
                                  &cost));
    assert(cost == 90.0 * 64.0);
    printf("zmodel digest %016" PRIx64 "\n", a);
}

int main(void)
{
    test_fnv();
    test_validate();
    test_connect_match();
    test_connect_reject();
    test_promote();
    test_hysteresis();
    test_engineering_floor();
    test_engineering_floor_strict();
    test_unaligned_step();
    test_negative_copper();
    test_transition_refuse();
    test_plant_levels();
    test_snapshot();
    test_digest_stable();
    return 0;
}
