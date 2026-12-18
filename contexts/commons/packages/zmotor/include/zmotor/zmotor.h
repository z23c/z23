/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Coupled electromechanical-thermal brushed DC and BLDC motor models.
 * All storage is caller-owned. Queries zero their outputs on failure; a
 * failed step leaves the caller's state unchanged.
 */
#ifndef ZMOTOR_H
#define ZMOTOR_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zmot_model {
    ZMOT_DC_BRUSHED = 0,
    ZMOT_BLDC_DQ = 1,
    ZMOT_DC = ZMOT_DC_BRUSHED,
    ZMOT_BLDC = ZMOT_BLDC_DQ
};

/* R_ohm is specified at ambient_k. In the BLDC model, current_a is i_q,
 * i_d is regulated to zero, and pole-pair/dq scaling is folded into Kt/Ke. */
struct zmot_params {
    enum zmot_model model;
    double R_ohm;
    double L_h;
    double kt_nm_per_a;
    double ke_v_per_rad_s;
    double inertia_kg_m2;
    double viscous_b_nm_s;
    double coulomb_nm;
    double max_current_a;
    double max_voltage_v;
    double thermal_cap_j_per_k;
    double thermal_res_k_per_w;
    double ambient_k;
    double tempco_copper_per_k;
    double max_winding_k;
};

struct zmot_state {
    double current_a;
    double omega_rad_s;
    double theta_rad;
    double winding_k;
    double electrical_input_j;
    double mechanical_output_j;
    double copper_heat_j;
    double friction_heat_j;
    bool thermal_derated;
};

struct zmot_metrics {
    double resistance_ohm;
    double back_emf_v;
    double current_a;
    double electromagnetic_torque_nm;
    double shaft_power_w;
    double electrical_input_power_w;
    double copper_loss_w;
    double efficiency;
    double stall_torque_nm;
    double no_load_speed_rad_s;
};

struct zmot_energy_audit {
    double electrical_input_j;
    double mechanical_output_j;
    double copper_heat_j;
    double friction_heat_j;
    double delta_kinetic_j;
    double delta_magnetic_j;
    double residual_j;
    double relative_error;
    bool balanced;
};

/* Zero state and set its winding temperature to ambient. False zeroes state. */
bool zmot_init(const struct zmot_params *params, struct zmot_state *state);

/* Temperature-dependent copper resistance, or zero for invalid input. */
double zmot_resistance(const struct zmot_params *params, double temp_k);

/* Ideal analytical curve: voltage/current limits are not applied here.
 * Shaft power is net of viscous and Coulomb friction at omega_rad_s. */
bool zmot_steady_state(const struct zmot_params *params, double voltage_v,
                       double omega_rad_s, double temp_k,
                       struct zmot_metrics *out_metrics);

/* Coupled sub-stepped RK4 update. dt_s must be finite and in (0, 0.1].
 * Commands are voltage-saturated; current and thermal limiting are applied
 * inside every RK4 stage. Kt and Ke must be equal for energy conservation. */
bool zmot_step(const struct zmot_params *params, struct zmot_state *state,
               double voltage_cmd_v, double load_torque_nm, double dt_s);

/* Compare accumulated energy between two snapshots. The relative error is
 * |residual| / |electrical input|, or absolute residual when input is zero.
 * balanced uses a 1e-3 threshold. False zeroes out_audit. */
bool zmot_energy_audit(const struct zmot_params *params,
                       const struct zmot_state *initial,
                       const struct zmot_state *final,
                       struct zmot_energy_audit *out_audit);

/* Canonical little-endian FNV-1a-64 over numeric state fields, not padding. */
uint64_t zmot_digest(const struct zmot_state *state);

#ifdef __cplusplus
}
#endif

#endif /* ZMOTOR_H */
