/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Analytical, transient, thermal, energy, rejection, and digest checks. */

#include "zmotor/zmotor.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
static uint64_t g_transient_digest;

static void expect(int condition, const char *name)
{
    if (condition)
        return;
    fprintf(stderr, "fail %s\n", name);
    g_fail++;
}

static struct zmot_params dc_params(void)
{
    struct zmot_params p;
    memset(&p, 0, sizeof p);
    p.model = ZMOT_DC_BRUSHED;
    p.R_ohm = 0.8;
    p.L_h = 0.02;
    p.kt_nm_per_a = 0.05;
    p.ke_v_per_rad_s = 0.05;
    p.inertia_kg_m2 = 0.002;
    p.viscous_b_nm_s = 0.0001;
    p.coulomb_nm = 0.001;
    p.max_current_a = 20.0;
    p.max_voltage_v = 24.0;
    p.thermal_cap_j_per_k = 150.0;
    p.thermal_res_k_per_w = 2.5;
    p.ambient_k = 293.15;
    p.tempco_copper_per_k = 0.00393;
    p.max_winding_k = 400.0;
    return p;
}

static int metrics_zero(const struct zmot_metrics *m)
{
    return m->resistance_ohm == 0.0 && m->back_emf_v == 0.0 &&
           m->current_a == 0.0 && m->electromagnetic_torque_nm == 0.0 &&
           m->shaft_power_w == 0.0 && m->electrical_input_power_w == 0.0 &&
           m->copper_loss_w == 0.0 && m->efficiency == 0.0 &&
           m->stall_torque_nm == 0.0 && m->no_load_speed_rad_s == 0.0;
}

static void test_analytical(void)
{
    struct zmot_params p = dc_params();
    struct zmot_metrics m;
    double expected_stall;
    double expected_no_load;
    double resistance;
    p.viscous_b_nm_s = 0.0;
    p.coulomb_nm = 0.0;
    expected_stall = p.kt_nm_per_a * 24.0 / p.R_ohm;
    expected_no_load = 24.0 / p.ke_v_per_rad_s;
    expect(zmot_steady_state(&p, 24.0, 0.0, p.ambient_k, &m), "stall query");
    expect(fabs(m.stall_torque_nm - expected_stall) < 1.0e-12, "exact stall");
    expect(m.no_load_speed_rad_s == expected_no_load, "exact no-load");
    expect(fabs(m.current_a - 24.0 / p.R_ohm) < 1.0e-12, "stall current");
    expect(m.back_emf_v == 0.0, "zero stall back-emf");

    p = dc_params();
    expect(zmot_steady_state(&p, 24.0, 100.0, 320.0, &m), "curve query");
    resistance = p.R_ohm * (1.0 + p.tempco_copper_per_k * (320.0 - p.ambient_k));
    expect(fabs(m.resistance_ohm - resistance) < 1.0e-12, "hot resistance");
    expect(fabs(m.back_emf_v - 5.0) < 1.0e-12, "curve back-emf");
    expect(fabs(m.current_a - (24.0 - 5.0) / resistance) < 1.0e-12,
           "curve current");
    expect(fabs(m.copper_loss_w - m.current_a * m.current_a * resistance) <
               1.0e-12,
           "curve copper loss");
    expect(m.no_load_speed_rad_s > 0.0 && m.no_load_speed_rad_s < 480.0,
           "friction no-load");

    memset(&m, 0x7f, sizeof m);
    p.R_ohm = -1.0;
    expect(!zmot_steady_state(&p, 24.0, 0.0, p.ambient_k, &m),
           "negative resistance rejection");
    expect(metrics_zero(&m), "steady failure zero");
    expect(!zmot_steady_state(&p, 24.0, 0.0, p.ambient_k, NULL),
           "null metrics rejection");
}

static void loaded_steady(const struct zmot_params *p, double temp, double load,
                          double *current, double *omega)
{
    double resistance = zmot_resistance(p, temp);
    *omega = (p->kt_nm_per_a * 24.0 - resistance * (load + p->coulomb_nm)) /
             (p->kt_nm_per_a * p->ke_v_per_rad_s +
              resistance * p->viscous_b_nm_s);
    *current = (24.0 - p->ke_v_per_rad_s * *omega) / resistance;
}

static void test_transient_energy(void)
{
    struct zmot_params p = dc_params();
    struct zmot_state state;
    struct zmot_state initial;
    struct zmot_energy_audit audit;
    double current_ss;
    double omega_ss;
    int index;
    int ok = 1;
    p.thermal_cap_j_per_k = 2.0;
    expect(zmot_init(&p, &state), "transient init");
    initial = state;
    for (index = 0; index < 12000; index++) {
        if (!zmot_step(&p, &state, 24.0, 0.05, 0.005))
            ok = 0;
    }
    expect(ok, "24 V transient steps");
    loaded_steady(&p, state.winding_k, 0.05, &current_ss, &omega_ss);
    printf("steady expected i=%.17g omega=%.17g\n", current_ss, omega_ss);
    expect(fabs(state.current_a - current_ss) < 1.0e-4, "current convergence");
    expect(fabs(state.omega_rad_s - omega_ss) < 1.0e-4, "speed convergence");
    expect(state.winding_k > p.ambient_k, "transient winding heating");
    expect(zmot_resistance(&p, state.winding_k) > p.R_ohm,
           "resistance increases");
    expect(zmot_energy_audit(&p, &initial, &state, &audit), "energy audit query");
    expect(audit.balanced, "energy audit balanced");
    expect(audit.relative_error < 1.0e-3, "energy balance tolerance");
    g_transient_digest = zmot_digest(&state);
    expect(g_transient_digest != 0, "nonzero digest");
    printf("transient i=%.17g omega=%.17g temp=%.17g energy_error=%.17g\n",
           state.current_a, state.omega_rad_s, state.winding_k,
           audit.relative_error);
    printf("digest=%016llx\n", (unsigned long long)g_transient_digest);
}

static void test_thermal_derating(void)
{
    struct zmot_params p = dc_params();
    struct zmot_state state;
    int index;
    int ok = 1;
    p.thermal_cap_j_per_k = 5.0;
    p.thermal_res_k_per_w = 100.0;
    p.max_winding_k = 300.0;
    expect(zmot_init(&p, &state), "thermal init");
    for (index = 0; index < 2000; index++) {
        if (!zmot_step(&p, &state, 24.0, 0.1, 0.005))
            ok = 0;
        if (state.thermal_derated)
            break;
    }
    expect(ok, "thermal steps");
    expect(state.winding_k > p.max_winding_k, "winding exceeds limit");
    expect(state.thermal_derated, "thermal derating flag");
    expect(zmot_resistance(&p, state.winding_k) > p.R_ohm,
           "thermal copper increase");
}

static void test_limits_and_bldc(void)
{
    struct zmot_params p = dc_params();
    struct zmot_state state;
    int index;
    int ok = 1;
    p.max_current_a = 2.0;
    expect(zmot_init(&p, &state), "limit init");
    for (index = 0; index < 100; index++) {
        if (!zmot_step(&p, &state, 100.0, 0.0, 0.001))
            ok = 0;
    }
    expect(ok, "limited steps");
    expect(fabs(state.current_a) <= 2.000001, "current saturation");
    expect(state.omega_rad_s > 0.0, "voltage saturation drive");

    p = dc_params();
    p.model = ZMOT_BLDC_DQ;
    expect(zmot_init(&p, &state), "BLDC init");
    expect(zmot_step(&p, &state, 24.0, 0.05, 0.005), "BLDC transient step");
    expect(state.current_a > 0.0 && state.omega_rad_s > 0.0,
           "BLDC q-axis response");
}

static void expect_step_unchanged(const struct zmot_params *p,
                                  struct zmot_state *state, double voltage,
                                  double load, double dt, const char *name)
{
    struct zmot_state saved = *state;
    expect(!zmot_step(p, state, voltage, load, dt), name);
    expect(memcmp(state, &saved, sizeof *state) == 0, "failed step untouched");
}

static void test_rejections(void)
{
    struct zmot_params p = dc_params();
    struct zmot_params bad;
    struct zmot_state state;
    struct zmot_energy_audit audit;
    expect(zmot_init(&p, &state), "rejection init");
    expect_step_unchanged(&p, &state, 24.0, 0.05, 0.0, "zero dt rejection");
    expect_step_unchanged(&p, &state, 24.0, 0.05, -0.001,
                          "negative dt rejection");
    expect_step_unchanged(&p, &state, 24.0, 0.05, NAN, "NaN dt rejection");
    expect_step_unchanged(&p, &state, 24.0, 0.05, 0.100001,
                          "oversized dt rejection");
    expect_step_unchanged(&p, &state, NAN, 0.05, 0.005,
                          "NaN voltage rejection");
    expect_step_unchanged(&p, &state, 24.0, INFINITY, 0.005,
                          "infinite load rejection");
    bad = p;
    bad.inertia_kg_m2 = 0.0;
    expect_step_unchanged(&bad, &state, 24.0, 0.05, 0.005,
                          "zero inertia rejection");
    bad = p;
    bad.max_current_a = -1.0;
    expect_step_unchanged(&bad, &state, 24.0, 0.05, 0.005,
                          "negative current limit rejection");
    bad = p;
    bad.kt_nm_per_a = 0.04;
    expect_step_unchanged(&bad, &state, 24.0, 0.05, 0.005,
                          "conversion mismatch rejection");
    expect(!zmot_step(&p, NULL, 24.0, 0.05, 0.005), "null state rejection");
    expect(!zmot_step(NULL, &state, 24.0, 0.05, 0.005), "null params rejection");
    expect(zmot_resistance(&p, NAN) == 0.0, "NaN resistance rejection");
    expect(zmot_resistance(&p, -2.0) == 0.0, "negative temperature rejection");

    memset(&audit, 0x7f, sizeof audit);
    expect(!zmot_energy_audit(&p, NULL, &state, &audit), "null audit rejection");
    expect(audit.electrical_input_j == 0.0 && audit.residual_j == 0.0 &&
               audit.relative_error == 0.0 && !audit.balanced,
           "audit failure zero");
    expect(!zmot_init(&bad, &state), "bad init rejection");
    expect(state.current_a == 0.0 && state.omega_rad_s == 0.0 &&
               state.theta_rad == 0.0 && state.winding_k == 0.0 &&
               state.electrical_input_j == 0.0 && state.mechanical_output_j == 0.0 &&
               state.copper_heat_j == 0.0 && state.friction_heat_j == 0.0 &&
               !state.thermal_derated,
           "init failure zero");
}

static void test_zero_energy_audit(void)
{
    struct zmot_params p = dc_params();
    struct zmot_state state;
    struct zmot_energy_audit audit;
    expect(zmot_init(&p, &state), "zero audit init");
    expect(zmot_energy_audit(&p, &state, &state, &audit), "zero audit query");
    expect(audit.residual_j == 0.0 && audit.relative_error == 0.0,
           "zero audit residual");
    expect(audit.balanced, "zero audit balanced");
}

int main(void)
{
    test_analytical();
    test_transient_energy();
    test_thermal_derating();
    test_limits_and_bldc();
    test_rejections();
    test_zero_energy_audit();
    if (g_fail) {
        fprintf(stderr, "zmotor tests failed %d\n", g_fail);
        return 1;
    }
    printf("zmotor tests ok\n");
    return 0;
}
