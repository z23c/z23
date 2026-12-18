/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpower/zpower.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect_at(int cond, int line)
{
    if (cond)
        return;
    fprintf(stderr, "zpower fail line %d\n", line);
    g_fail = 1;
}

static zpow_batt_cfg pack_cfg(void)
{
    zpow_batt_cfg cfg;

    cfg.cells_s = 4;
    cfg.cells_p = 2;
    cfg.cell_cap_ah = 2.5;
    cfg.r0_ohm = 0.025;
    cfg.r1_ohm = 0.020;
    cfg.c1_f = 800.0;
    cfg.coulomb_eff = 1.0;
    cfg.v_cutoff = 11.0;
    cfg.i_max_a = 12.0;
    cfg.soc = 1.0;
    cfg.temp_k = 298.15;
    cfg.therm_j_per_k = 80.0;
    return cfg;
}

static zpow_dcdc buck_16_5(void)
{
    zpow_dcdc conv;

    conv.kind = ZPOW_DCDC_BUCK;
    conv.v_out = 5.0;
    conv.p_q_w = 0.08;
    conv.r_sw_ohm = 0.04;
    conv.k_sw = 0.004;
    conv.i_max_a = 10.0;
    conv.v_uvlo = 1.0;
    return conv;
}

static void test_pack_discharge(void)
{
    zpow_batt batt;
    zpow_batt_cfg cfg = pack_cfg();
    zpow_step st;
    double tau;
    double decay;
    double v_rc;
    double v_ocv = 0.0;
    double v_term;
    double temp0;

    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    expect_at(batt.q_c == 2.5 * 2.0 * 3600.0, __LINE__);
    expect_at(batt.r0_ohm == 0.025 * 4.0 / 2.0, __LINE__);
    temp0 = batt.temp_k;
    expect_at(zpow_batt_step(&batt, 5.0, 1800.0, &st) == ZPOW_OK, __LINE__);
    expect_at(fabs((batt.soc - 1.0) - (-0.5)) < 1e-10, __LINE__);
    expect_at(fabs(st.soc - batt.soc) < 1e-15, __LINE__);
    tau = batt.r1_ohm * batt.c1_f;
    decay = exp(-1800.0 / tau);
    v_rc = 5.0 * batt.r1_ohm * (1.0 - decay);
    expect_at(zpow_batt_ocv(&batt, batt.soc, &v_ocv) == ZPOW_OK, __LINE__);
    v_term = v_ocv - 5.0 * batt.r0_ohm - v_rc;
    expect_at(fabs(batt.v_rc - v_rc) < 1e-9, __LINE__);
    expect_at(fabs(batt.v_term - v_term) < 1e-9, __LINE__);
    expect_at(fabs(st.v_term - v_term) < 1e-9, __LINE__);
    expect_at(st.p_heat_w > 0.0, __LINE__);
    expect_at(batt.temp_k > temp0, __LINE__);
    expect_at(batt.uv_trip == 0, __LINE__);
    expect_at(batt.oc_trip == 0, __LINE__);
}

static void test_ocv_curve(void)
{
    zpow_batt batt;
    zpow_batt_cfg cfg = pack_cfg();
    double prev = 0.0;
    int k;

    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    expect_at(zpow_batt_ocv(&batt, 0.0, &prev) == ZPOW_OK, __LINE__);
    expect_at(fabs(prev - 12.0) < 1e-12, __LINE__);
    for (k = 1; k <= 20; k++) {
        double v = 0.0;
        expect_at(zpow_batt_ocv(&batt, (double)k / 20.0, &v) == ZPOW_OK, __LINE__);
        expect_at(v + 1e-12 >= prev, __LINE__);
        prev = v;
    }
    expect_at(fabs(prev - 16.8) < 1e-9, __LINE__);
    expect_at(zpow_batt_ocv(&batt, -0.01, &prev) == ZPOW_ERR, __LINE__);
    expect_at(prev == 0.0, __LINE__);
    expect_at(zpow_batt_ocv(&batt, 1.01, &prev) == ZPOW_ERR, __LINE__);
    expect_at(zpow_batt_ocv(&batt, nan(""), &prev) == ZPOW_ERR, __LINE__);
}

static void test_coulomb_eff(void)
{
    zpow_batt batt;
    zpow_batt_cfg cfg = pack_cfg();

    cfg.coulomb_eff = 0.5;
    cfg.soc = 0.5;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    expect_at(zpow_batt_step(&batt, -5.0, 1800.0, NULL) == ZPOW_OK, __LINE__);
    expect_at(fabs(batt.soc - 0.75) < 1e-12, __LINE__);
    cfg.soc = 1.0;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    expect_at(zpow_batt_step(&batt, 5.0, 1800.0, NULL) == ZPOW_OK, __LINE__);
    expect_at(fabs((batt.soc - 1.0) - (-0.5)) < 1e-10, __LINE__);
}

static void test_trips(void)
{
    zpow_batt batt;
    zpow_batt_cfg cfg = pack_cfg();
    zpow_step st;

    cfg.i_max_a = 4.0;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    expect_at(zpow_batt_step(&batt, 5.0, 1.0, &st) == ZPOW_OK, __LINE__);
    expect_at(batt.oc_trip == 1, __LINE__);
    expect_at(st.oc_trip == 1, __LINE__);
    cfg = pack_cfg();
    cfg.v_cutoff = 16.0;
    cfg.r0_ohm = 0.20;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    expect_at(zpow_batt_step(&batt, 5.0, 1.0, &st) == ZPOW_OK, __LINE__);
    expect_at(batt.v_term < cfg.v_cutoff, __LINE__);
    expect_at(batt.uv_trip == 1, __LINE__);
}

static void test_buck(void)
{
    zpow_dcdc conv = buck_16_5();
    zpow_dcdc_out out;
    double p_loss = 0.08 + 4.0 * 0.04 + 0.004 * 16.0 * 2.0;
    double p_in = 10.0 + p_loss;
    double i_in = p_in / 16.0;

    expect_at(zpow_dcdc_eval(&conv, 16.0, 2.0, &out) == ZPOW_OK, __LINE__);
    expect_at(fabs(out.p_out_w - 10.0) < 1e-12, __LINE__);
    expect_at(fabs(out.p_loss_w - p_loss) < 1e-12, __LINE__);
    expect_at(fabs(out.i_in - i_in) < 1e-12, __LINE__);
    expect_at(out.i_in > 10.0 / 16.0, __LINE__);
    expect_at(out.eta > 0.80, __LINE__);
    expect_at(out.eta < 0.98, __LINE__);
    expect_at(out.dropout == 0, __LINE__);
    expect_at(out.uvlo == 0, __LINE__);
    expect_at(zpow_dcdc_eval(&conv, 4.5, 2.0, &out) == ZPOW_OK, __LINE__);
    expect_at(out.dropout == 1, __LINE__);
    expect_at(out.uvlo == 0, __LINE__);
    expect_at(zpow_dcdc_eval(&conv, 16.0, 20.0, &out) == ZPOW_OK, __LINE__);
    expect_at(out.overcurrent == 1, __LINE__);
    expect_at(out.i_out == 10.0, __LINE__);
    expect_at(zpow_dcdc_eval(&conv, 0.4, 1.0, &out) == ZPOW_OK, __LINE__);
    expect_at(out.uvlo == 1, __LINE__);
    expect_at(out.i_in == 0.0, __LINE__);
}

static void test_boost(void)
{
    zpow_dcdc conv = buck_16_5();
    zpow_dcdc_out out;

    conv.kind = ZPOW_DCDC_BOOST;
    conv.v_out = 12.0;
    expect_at(zpow_dcdc_eval(&conv, 8.0, 0.5, &out) == ZPOW_OK, __LINE__);
    expect_at(out.dropout == 0, __LINE__);
    expect_at(out.p_out_w == 6.0, __LINE__);
    expect_at(out.i_in > 6.0 / 8.0, __LINE__);
    expect_at(zpow_dcdc_eval(&conv, 13.0, 0.5, &out) == ZPOW_OK, __LINE__);
    expect_at(out.dropout == 1, __LINE__);
}

static void test_reject(void)
{
    zpow_batt batt = {0};
    zpow_batt_cfg cfg = pack_cfg();
    zpow_step st;
    zpow_dcdc conv = buck_16_5();
    zpow_dcdc_out dout;
    zpow_load load;
    zpow_bus_out bout;
    double soc;

    cfg.cell_cap_ah = 0.0;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    expect_at(batt.ready == 0, __LINE__);
    cfg = pack_cfg();
    cfg.cell_cap_ah = -2.5;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    cfg = pack_cfg();
    cfg.cell_cap_ah = nan("");
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    cfg = pack_cfg();
    cfg.soc = -0.2;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    cfg = pack_cfg();
    cfg.soc = 1.2;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    cfg = pack_cfg();
    cfg.soc = nan("");
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    cfg = pack_cfg();
    cfg.r0_ohm = -0.01;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    cfg = pack_cfg();
    cfg.temp_k = -4.0;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    cfg = pack_cfg();
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    soc = batt.soc;
    expect_at(zpow_batt_step(&batt, nan(""), 1.0, &st) == ZPOW_ERR, __LINE__);
    expect_at(batt.soc == soc, __LINE__);
    expect_at(st.v_term == 0.0, __LINE__);
    expect_at(zpow_batt_step(&batt, 5.0, 0.0, &st) == ZPOW_ERR, __LINE__);
    expect_at(batt.soc == soc, __LINE__);
    expect_at(zpow_batt_step(&batt, 5.0, -1.0, &st) == ZPOW_ERR, __LINE__);
    cfg.soc = 0.01;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    soc = batt.soc;
    expect_at(zpow_batt_step(&batt, 5.0, 1800.0, &st) == ZPOW_ERR, __LINE__);
    expect_at(batt.soc == soc, __LINE__);
    expect_at(zpow_dcdc_eval(&conv, nan(""), 1.0, &dout) == ZPOW_ERR, __LINE__);
    expect_at(dout.i_in == 0.0, __LINE__);
    expect_at(zpow_dcdc_eval(&conv, 12.0, -1.0, &dout) == ZPOW_ERR, __LINE__);
    expect_at(zpow_dcdc_eval(&conv, 0.0, 1.0, &dout) == ZPOW_ERR, __LINE__);
    expect_at(zpow_dcdc_eval(NULL, 12.0, 1.0, &dout) == ZPOW_ERR, __LINE__);
    load.kind = ZPOW_LOAD_OHM;
    load.priority = 0;
    load.value = -5.0;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    soc = batt.soc;
    expect_at(zpow_bus_solve(&batt, &conv, &load, 1, 1.0, &bout) == ZPOW_ERR, __LINE__);
    expect_at(batt.soc == soc, __LINE__);
    expect_at(bout.e_batt_drawn_j == 0.0, __LINE__);
    load.value = 10.0;
    expect_at(zpow_bus_solve(&batt, &conv, &load, 17, 1.0, &bout) == ZPOW_ERR, __LINE__);
    expect_at(zpow_bus_solve(&batt, &conv, &load, 1, 0.0, &bout) == ZPOW_ERR, __LINE__);
    expect_at(zpow_bus_solve(&batt, &conv, &load, 1, nan(""), &bout) == ZPOW_ERR, __LINE__);
}

static void test_bus_energy(void)
{
    zpow_batt batt;
    zpow_batt_cfg cfg = pack_cfg();
    zpow_dcdc conv;
    zpow_load loads[3];
    double drawn = 0.0;
    double el = 0.0;
    double loss = 0.0;
    double heat = 0.0;
    double derc = 0.0;
    double chem0;
    double gap;
    int n;

    conv.kind = ZPOW_DCDC_BUCK;
    conv.v_out = 5.0;
    conv.p_q_w = 0.05;
    conv.r_sw_ohm = 0.03;
    conv.k_sw = 0.004;
    conv.i_max_a = 8.0;
    conv.v_uvlo = 6.0;
    loads[0].kind = ZPOW_LOAD_OHM;
    loads[0].priority = 0;
    loads[0].value = 20.0;
    loads[1].kind = ZPOW_LOAD_WATT;
    loads[1].priority = 1;
    loads[1].value = 4.0;
    loads[2].kind = ZPOW_LOAD_AMP;
    loads[2].priority = 2;
    loads[2].value = 0.40;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    chem0 = batt.e_drawn_j;
    for (n = 0; n < 600; n++) {
        zpow_bus_out out;
        double part;

        expect_at(zpow_bus_solve(&batt, &conv, loads, 3, 1.0, &out) == ZPOW_OK,
                  __LINE__);
        part = out.e_loads_j + out.e_dcdc_loss_j;
        part += out.e_batt_heat_j;
        part += out.de_rc_j;
        expect_at(out.e_batt_drawn_j == part, __LINE__);
        expect_at(out.served == 7u, __LINE__);
        expect_at(out.shed == 0, __LINE__);
        expect_at(out.uv_trip == 0, __LINE__);
        expect_at(out.v_out == 5.0, __LINE__);
        drawn += out.e_batt_drawn_j;
        el += out.e_loads_j;
        loss += out.e_dcdc_loss_j;
        heat += out.e_batt_heat_j;
        derc += out.de_rc_j;
    }
    gap = drawn - (el + loss + heat + derc);
    if (gap < 0.0)
        gap = -gap;
    expect_at(gap < 1e-4, __LINE__);
    gap = drawn - (batt.e_drawn_j - chem0);
    if (gap < 0.0)
        gap = -gap;
    expect_at(gap < 1e-4, __LINE__);
    expect_at(batt.soc < 1.0, __LINE__);
    expect_at(batt.soc > 0.9, __LINE__);
}

static void test_bus_shed(void)
{
    zpow_batt batt;
    zpow_batt_cfg cfg = pack_cfg();
    zpow_dcdc conv;
    zpow_load loads[2];
    zpow_bus_out out;
    int n;

    cfg.i_max_a = 3.0;
    conv.kind = ZPOW_DCDC_BUCK;
    conv.v_out = 5.0;
    conv.p_q_w = 0.05;
    conv.r_sw_ohm = 0.03;
    conv.k_sw = 0.004;
    conv.i_max_a = 8.0;
    conv.v_uvlo = 6.0;
    loads[0].kind = ZPOW_LOAD_OHM;
    loads[0].priority = 0;
    loads[0].value = 20.0;
    loads[1].kind = ZPOW_LOAD_WATT;
    loads[1].priority = 4;
    loads[1].value = 1500.0;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    for (n = 0; n < 10; n++) {
        expect_at(zpow_bus_solve(&batt, &conv, loads, 2, 1.0, &out) == ZPOW_OK,
                  __LINE__);
        expect_at(out.shed == 1, __LINE__);
        expect_at(out.served == 1u, __LINE__);
        expect_at((out.served & 2u) == 0u, __LINE__);
        expect_at(out.uv_trip == 0, __LINE__);
        expect_at(out.oc_trip == 0, __LINE__);
        expect_at(out.v_out == 5.0, __LINE__);
        expect_at(out.dropout == 0, __LINE__);
        expect_at(out.i_batt < cfg.i_max_a, __LINE__);
    }
}

static void test_reinit(void)
{
    zpow_batt_cfg cfg = pack_cfg();
    zpow_batt batt, before;

    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    expect_at(zpow_batt_step(&batt, 1.0, 2.0, NULL) == ZPOW_OK, __LINE__);
    memcpy(&before, &batt, sizeof batt);
    cfg.soc = -1.0;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    expect_at(memcmp(&batt, &before, sizeof batt) == 0, __LINE__);
    cfg = pack_cfg();
    cfg.cell_cap_ah = DBL_MAX;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    expect_at(memcmp(&batt, &before, sizeof batt) == 0, __LINE__);
    cfg = pack_cfg();
    cfg.r1_ohm = DBL_MAX;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    cfg = pack_cfg();
    cfg.c1_f = DBL_MAX;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_ERR, __LINE__);
    expect_at(memcmp(&batt, &before, sizeof batt) == 0, __LINE__);
}

static void test_overflow(void)
{
    zpow_batt_cfg cfg = pack_cfg();
    zpow_batt batt, before;
    zpow_step st;
    zpow_dcdc conv = buck_16_5();
    zpow_dcdc_out out;

    cfg.therm_j_per_k = 0.0;
    cfg.cell_cap_ah = 2e304;
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    memcpy(&before, &batt, sizeof batt);
    expect_at(zpow_batt_step(&batt, 1.0, 2e307, &st) == ZPOW_ERR, __LINE__);
    expect_at(st.dt_s == 0.0 && st.e_drawn_j == 0.0, __LINE__);
    expect_at(memcmp(&before, &batt, sizeof batt) == 0, __LINE__);
    expect_at(zpow_batt_step(&batt, 100.0, 1e306, NULL) == ZPOW_ERR, __LINE__);
    expect_at(memcmp(&before, &batt, sizeof batt) == 0, __LINE__);
    batt.e_drawn_j = DBL_MAX;
    memcpy(&before, &batt, sizeof batt);
    expect_at(zpow_batt_step(&batt, 1.0, 1e306, &st) == ZPOW_ERR, __LINE__);
    expect_at(memcmp(&before, &batt, sizeof batt) == 0, __LINE__);

    conv.k_sw = DBL_MAX;
    expect_at(zpow_dcdc_eval(&conv, 16.0, 0.0, &out) == ZPOW_ERR, __LINE__);
    expect_at(out.p_in_w == 0.0 && out.p_loss_w == 0.0, __LINE__);
}

static void test_bus_limits(void)
{
    zpow_batt_cfg cfg = pack_cfg();
    zpow_batt batt;
    zpow_dcdc conv = buck_16_5();
    zpow_dcdc_out dc;
    zpow_bus_out out;
    zpow_load loads[ZPOW_LOADS_MAX] = {
        {ZPOW_LOAD_AMP, 0, 2.0}, {ZPOW_LOAD_AMP, 1, 1.0}
    };

    conv.i_max_a = 2.0;
    expect_at(zpow_dcdc_eval(&conv, 16.0, 3.0, &dc) == ZPOW_OK, __LINE__);
    expect_at(dc.overcurrent && dc.i_out == 2.0, __LINE__);
    expect_at(zpow_batt_init(&batt, &cfg) == ZPOW_OK, __LINE__);
    expect_at(zpow_bus_solve(&batt, &conv, loads, 2, 1.0, &out) == ZPOW_OK, __LINE__);
    expect_at(out.shed == 1 && out.served == 1u, __LINE__);
    expect_at(out.i_out == 2.0 && out.p_loads_w == 10.0, __LINE__);

    for (int k = 0; k < ZPOW_LOADS_MAX; k++)
        loads[k] = (zpow_load){ZPOW_LOAD_AMP, 1, 12.0};
    expect_at(zpow_bus_solve(&batt, &conv, loads, ZPOW_LOADS_MAX, 1.0, &out)
              == ZPOW_OK, __LINE__);
    expect_at(out.shed == 16 && out.served == 0u, __LINE__);
    expect_at(!out.uvlo && !out.uv_trip && !batt.uv_trip, __LINE__);
    expect_at(out.v_out == 5.0 && out.i_out == 0.0, __LINE__);
    expect_at(out.i_batt > 0.0 && out.p_loss_w == conv.p_q_w, __LINE__);
}

static void test_trace(void)
{
    uint64_t h = zpow_trace_fnv();

    expect_at(h != 0, __LINE__);
    printf("zpower fnv1a64 %016" PRIx64 "\n", h);
}

int main(void)
{
    test_pack_discharge();
    test_ocv_curve();
    test_coulomb_eff();
    test_trips();
    test_buck();
    test_boost();
    test_reject();
    test_bus_energy();
    test_bus_shed();
    test_reinit();
    test_overflow();
    test_bus_limits();
    test_trace();
    if (g_fail)
        return 1;
    return 0;
}
