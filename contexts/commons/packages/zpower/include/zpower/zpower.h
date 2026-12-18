/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPOWER_H
#define ZPOWER_H

/*
 * Electrical power systems in SI units: volts, amperes, watts, joules,
 * ohms, farads, seconds and kelvin. Callers own every struct. The library
 * allocates nothing. A rejected call returns ZPOW_ERR, writes zeros through
 * any output pointer, and leaves an existing battery unchanged.
 *
 * Discharge current is positive. Cell ohms, farads and ampere-hours are
 * per cell. Cutoff voltage and current limit are pack quantities.
 * Series resistance scales by cells_s/cells_p. Polarization capacitance
 * scales by cells_p/cells_s. Open-circuit voltage is the cell curve times
 * cells_s.
 *
 * Cell OCV is monotonic piecewise linear, 0.0..1.0 mapping to 3.0..4.2 V:
 *   0.00  3.00
 *   0.05  3.45
 *   0.10  3.60
 *   0.20  3.70
 *   0.40  3.80
 *   0.60  3.92
 *   0.80  4.05
 *   0.90  4.12
 *   1.00  4.20
 * A 4-series pack nameplate is 14.8 V (4 times 3.7 V per cell).
 *
 * Terminal law after each step, at the updated state:
 *   V_term = V_ocv(SoC) - I*R0 - V_rc
 * Coulomb count, Q in coulombs = cell_cap_ah * cells_p * 3600:
 *   dSoC/dt = -I / Q          when I >= 0
 *   dSoC/dt = -(I * eta) / Q  when I < 0 (charge accepts coulomb_eff)
 * Polarization is the exact 1-RC step at constant current.
 * Joule heat is I^2*R0 + V_rc^2/R1, using V_rc at the start of the step.
 * The RC energy change over that frozen sample is V_rc*I - V_rc^2/R1.
 *
 * Converter loss, for a buck (regulated only while V_out <= V_in) or a
 * boost (regulated only while V_out >= V_in):
 *   P_loss = P_quiescent + I_out^2 * R_sw + k_sw * V_in * I_out
 *   I_in = (P_out + P_loss) / V_in
 * V_in below the requested buck output, or above the requested boost
 * output, sets dropout. Input below v_uvlo sets undervoltage lockout.
 * Requested current above i_max sets overcurrent and is clamped.
 *
 * The bus solves one battery, one converter and up to 16 loads. Loads are
 * resistive (ohms), constant-power (watts) or constant-current (amperes).
 * Priority 0 is critical and is never opened. Higher priority numbers are
 * shed first when the solved point is undervoltage, overcurrent, in
 * dropout, in lockout, or has no positive real input voltage. Each step
 * reports
 *   E_batt_drawn = E_loads + E_dcdc_loss + E_batt_heat + dE_rc
 * in joules.
 */

#include <stdint.h>

enum {
    ZPOW_ERR = 0,
    ZPOW_OK = 1,
    ZPOW_LOADS_MAX = 16,
    ZPOW_DCDC_BUCK = 1,
    ZPOW_DCDC_BOOST = 2,
    ZPOW_LOAD_OHM = 1,
    ZPOW_LOAD_WATT = 2,
    ZPOW_LOAD_AMP = 3
};

typedef struct zpow_batt_cfg {
    int cells_s;
    int cells_p;
    double cell_cap_ah;
    double r0_ohm;
    double r1_ohm;
    double c1_f;
    double coulomb_eff;
    double v_cutoff;
    double i_max_a;
    double soc;
    double temp_k;
    double therm_j_per_k;
} zpow_batt_cfg;

typedef struct zpow_batt {
    int cells_s;
    int cells_p;
    double cell_cap_ah;
    double r0_cell_ohm;
    double r1_cell_ohm;
    double c1_cell_f;
    double coulomb_eff;
    double v_cutoff;
    double i_max_a;
    double q_c;
    double r0_ohm;
    double r1_ohm;
    double c1_f;
    double soc;
    double v_rc;
    double v_ocv;
    double v_term;
    double i_a;
    double temp_k;
    double therm_j_per_k;
    double e_heat_j;
    double e_drawn_j;
    int uv_trip;
    int oc_trip;
    int ready;
} zpow_batt;

typedef struct zpow_step {
    double dt_s;
    double i_a;
    double soc;
    double v_rc;
    double v_ocv;
    double v_term;
    double p_heat_w;
    double e_heat_j;
    double e_drawn_j;
    double de_rc_j;
    double temp_k;
    int uv_trip;
    int oc_trip;
} zpow_step;

typedef struct zpow_dcdc {
    int kind;
    double v_out;
    double p_q_w;
    double r_sw_ohm;
    double k_sw;
    double i_max_a;
    double v_uvlo;
} zpow_dcdc;

typedef struct zpow_dcdc_out {
    double v_in;
    double v_out;
    double i_out;
    double i_in;
    double p_out_w;
    double p_loss_w;
    double p_in_w;
    double eta;
    int dropout;
    int overcurrent;
    int uvlo;
} zpow_dcdc_out;

typedef struct zpow_load {
    int kind;
    int priority;
    double value;
} zpow_load;

typedef struct zpow_bus_out {
    double v_in;
    double v_out;
    double i_batt;
    double i_out;
    double p_loads_w;
    double p_loss_w;
    double p_heat_w;
    double e_batt_drawn_j;
    double e_loads_j;
    double e_dcdc_loss_j;
    double e_batt_heat_j;
    double de_rc_j;
    double temp_k;
    uint16_t served;
    int shed;
    int uv_trip;
    int oc_trip;
    int dropout;
    int uvlo;
} zpow_bus_out;

int zpow_batt_init(zpow_batt *batt, const zpow_batt_cfg *cfg);
int zpow_batt_ocv(const zpow_batt *batt, double soc, double *v_pack);
int zpow_batt_step(zpow_batt *batt, double i_a, double dt_s, zpow_step *step);

int zpow_dcdc_eval(const zpow_dcdc *conv, double v_in, double i_out,
                   zpow_dcdc_out *out);

int zpow_bus_solve(zpow_batt *batt, const zpow_dcdc *conv,
                   const zpow_load *loads, int nloads, double dt_s,
                   zpow_bus_out *out);

/* Fixed 4S2P trace. Returns 0 when the trace itself is rejected. */
uint64_t zpow_trace_fnv(void);

#endif
