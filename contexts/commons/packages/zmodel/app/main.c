/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: run the RC-thermal DC-actuator sample and print its FNV-1a-64
 * state digest after the port, fidelity, and snapshot checks.
 */
#include "zmodel/zmodel.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const double k_dt = 1.0 / 1024.0;

static int fail(const char *what)
{
    fprintf(stderr, "zmodel: %s\n", what);
    return 1;
}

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

static int check_ports(void)
{
    const struct zmod_port *ports = zmod_sample_desc()->ports;
    struct zmod_port source;
    struct zmod_port thermal;
    struct zmod_port wrong_si;
    bool ok = false;

    memset(&source, 0, sizeof source);
    source.domain = ZMOD_DOM_ELECTRICAL;
    source.dir = ZMOD_PORT_OUT;
    source.si_exp[0] = 2;
    source.si_exp[1] = 1;
    source.si_exp[2] = -3;
    source.si_exp[3] = -1;
    if (!zmod_port_can_connect(&source, &ports[0], &ok) || !ok)
        return fail("matching electrical ports");
    thermal = source;
    thermal.domain = ZMOD_DOM_THERMAL;
    thermal.dir = ZMOD_PORT_IN;
    memset(thermal.si_exp, 0, sizeof thermal.si_exp);
    thermal.si_exp[4] = 1;
    ok = true;
    if (!zmod_port_can_connect(&source, &thermal, &ok) || ok)
        return fail("electrical-to-thermal rejection");
    ok = true;
    if (!zmod_port_can_connect(&source, &source, &ok) || ok)
        return fail("direction rejection");
    wrong_si = ports[0];
    memset(wrong_si.si_exp, 0, sizeof wrong_si.si_exp);
    wrong_si.si_exp[3] = 1;
    ok = true;
    if (!zmod_port_can_connect(&source, &wrong_si, &ok) || ok)
        return fail("SI rejection");
    return 0;
}

static int check_fidelity(void)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    struct zmod_fid_policy pol;
    enum zmod_fidelity next = ZMOD_FID_L4_SCIENTIFIC;
    int i;

    policy_fill(&pol);
    if (!zmod_fidelity_select(desc, &pol, ZMOD_FID_L0_DORMANT, 1.0, 40.0, false,
                              false, &next) ||
        next != ZMOD_FID_L1_BEHAVIORAL)
        return fail("L0 to L1");
    if (!zmod_fidelity_select(desc, &pol, next, 1.0, 10.0, false, false, &next) ||
        next != ZMOD_FID_L2_COMPONENT)
        return fail("L1 to L2");
    if (!zmod_fidelity_select(desc, &pol, next, 1.0, 1.0, false, false, &next) ||
        next != ZMOD_FID_L3_ENGINEERING)
        return fail("L2 to L3");
    for (i = 0; i < 8; i++) {
        double dist = (i % 2) == 0 ? 1.0 : 1000.0;
        if (!zmod_fidelity_select(desc, &pol, ZMOD_FID_L3_ENGINEERING, 0.05, dist,
                                  false, false, &next) ||
            next != ZMOD_FID_L3_ENGINEERING)
            return fail("hysteresis");
    }
    if (!zmod_fidelity_select(desc, &pol, ZMOD_FID_L3_ENGINEERING, 10.0, 1000.0,
                              false, true, &next) ||
        next != ZMOD_FID_L3_ENGINEERING)
        return fail("engineering floor");
    return 0;
}

static int check_l4(struct zmod_instance *inst, struct zmod_sample_state *state)
{
    struct zmod_fid_policy pol;
    struct zmod_sample_state saved;

    policy_fill(&pol);
    saved = *state;
    if (zmod_fidelity_transition(inst, ZMOD_FID_L4_SCIENTIFIC, 5.0, &pol, NULL))
        return fail("L4 accepted");
    if (inst->fidelity != ZMOD_FID_L3_ENGINEERING)
        return fail("L4 mutated fidelity");
    if (inst->revision != 1)
        return fail("L4 mutated revision");
    if (memcmp(state, &saved, sizeof saved) != 0)
        return fail("L4 mutated state");
    return 0;
}

static int run_plant(struct zmod_instance *inst, struct zmod_sample_state *state)
{
    double effort[4];
    int i;

    effort[0] = 12.0;
    effort[1] = 0.0;
    effort[2] = 293.15;
    effort[3] = 0.0;
    for (i = 0; i < 64; i++) {
        if (!zmod_instance_step(inst, k_dt, effort, NULL))
            return fail("step");
    }
    if (state->v_uV <= 0)
        return fail("bus voltage did not rise");
    if (state->temp_mK <= 293150)
        return fail("thermal node did not rise");
    return 0;
}

static int check_snapshot(struct zmod_instance *inst,
                          struct zmod_sample_state *state, uint64_t *digest)
{
    struct zmod_sample_state saved;
    uint8_t buf[128];
    uint8_t tiny[4];
    uint32_t n = 7;
    double effort[4];

    effort[0] = 12.0;
    effort[1] = 0.0;
    effort[2] = 293.15;
    effort[3] = 0.0;
    saved = *state;
    memset(tiny, 0x3c, sizeof tiny);
    if (zmod_instance_snapshot(inst, tiny, sizeof tiny, &n))
        return fail("short snapshot accepted");
    if (n != 7)
        return fail("short snapshot size");
    if (tiny[0] != 0x3c)
        return fail("short snapshot wrote");
    if (!zmod_instance_snapshot(inst, buf, sizeof buf, &n))
        return fail("snapshot");
    if (!zmod_instance_step(inst, k_dt, effort, NULL))
        return fail("step after snapshot");
    if (!zmod_instance_restore(inst, buf, n))
        return fail("restore");
    if (memcmp(state, &saved, sizeof saved) != 0)
        return fail("restore inequality");
    *digest = inst->state_hash;
    return 0;
}

static int check_refuse_and_snapshot(uint64_t *digest)
{
    const struct zmod_desc *desc = zmod_sample_desc();
    const struct zmod_ops *ops = zmod_sample_ops();
    struct zmod_sample_state state;
    struct zmod_instance inst;
    int rc;

    if (!zmod_instance_init(&inst, desc, ops, &state, sizeof state,
                            ZMOD_FID_L3_ENGINEERING))
        return fail("init");
    rc = check_l4(&inst, &state);
    if (rc != 0)
        return rc;
    rc = run_plant(&inst, &state);
    if (rc != 0)
        return rc;
    return check_snapshot(&inst, &state, digest);
}

int main(void)
{
    uint64_t digest = 0;
    int rc;

    rc = check_ports();
    if (rc != 0)
        return rc;
    rc = check_fidelity();
    if (rc != 0)
        return rc;
    rc = check_refuse_and_snapshot(&digest);
    if (rc != 0)
        return rc;
    printf("zmodel digest %016" PRIx64 "\n", digest);
    return 0;
}
