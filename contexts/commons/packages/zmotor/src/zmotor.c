/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Coupled electromechanical-thermal motor models and energy accounting. */

#include "zmotor/zmotor.h"

#include <math.h>
#include <string.h>

struct zmot_point {
    double current;
    double omega;
    double theta;
    double temp;
};

struct zmot_derivative {
    double current;
    double omega;
    double theta;
    double temp;
    double electrical_power;
    double mechanical_power;
    double copper_power;
    double friction_power;
};

static int finite_number(double value)
{
    return isfinite(value);
}

static double sign_value(double value)
{
    if (value > 0.0)
        return 1.0;
    if (value < 0.0)
        return -1.0;
    return 0.0;
}

static double clamp_value(double value, double limit)
{
    if (value > limit)
        return limit;
    if (value < -limit)
        return -limit;
    return value;
}

static int params_electrical_ok(const struct zmot_params *p)
{
    if (!finite_number(p->R_ohm) || !finite_number(p->L_h))
        return 0;
    if (!finite_number(p->kt_nm_per_a) || !finite_number(p->ke_v_per_rad_s))
        return 0;
    if (!finite_number(p->max_current_a) || !finite_number(p->max_voltage_v))
        return 0;
    if (p->R_ohm <= 0.0 || p->L_h <= 0.0)
        return 0;
    if (p->kt_nm_per_a <= 0.0 || p->ke_v_per_rad_s <= 0.0)
        return 0;
    if (p->max_current_a <= 0.0 || p->max_voltage_v <= 0.0)
        return 0;
    return p->kt_nm_per_a == p->ke_v_per_rad_s;
}

static int params_mechanical_ok(const struct zmot_params *p)
{
    if (!finite_number(p->inertia_kg_m2) || !finite_number(p->viscous_b_nm_s))
        return 0;
    if (!finite_number(p->coulomb_nm))
        return 0;
    if (p->inertia_kg_m2 <= 0.0 || p->viscous_b_nm_s < 0.0)
        return 0;
    return p->coulomb_nm >= 0.0;
}

static int params_thermal_ok(const struct zmot_params *p)
{
    if (!finite_number(p->thermal_cap_j_per_k) ||
        !finite_number(p->thermal_res_k_per_w))
        return 0;
    if (!finite_number(p->ambient_k) ||
        !finite_number(p->tempco_copper_per_k) ||
        !finite_number(p->max_winding_k))
        return 0;
    if (p->thermal_cap_j_per_k <= 0.0 || p->thermal_res_k_per_w <= 0.0)
        return 0;
    if (p->ambient_k <= 0.0 || p->tempco_copper_per_k < 0.0)
        return 0;
    return p->max_winding_k > p->ambient_k;
}

static int params_ok(const struct zmot_params *p)
{
    if (!p)
        return 0;
    if (p->model != ZMOT_DC_BRUSHED && p->model != ZMOT_BLDC_DQ)
        return 0;
    if (!params_electrical_ok(p) || !params_mechanical_ok(p))
        return 0;
    return params_thermal_ok(p);
}

static int energies_ok(const struct zmot_state *s)
{
    if (!finite_number(s->electrical_input_j) ||
        !finite_number(s->mechanical_output_j))
        return 0;
    return finite_number(s->copper_heat_j) &&
           finite_number(s->friction_heat_j);
}

static int state_ok(const struct zmot_state *s)
{
    if (!s || !finite_number(s->current_a) || !finite_number(s->omega_rad_s))
        return 0;
    if (!finite_number(s->theta_rad) || !finite_number(s->winding_k))
        return 0;
    if (s->winding_k <= 0.0)
        return 0;
    return energies_ok(s);
}

static int resistance_at(const struct zmot_params *p, double temp, double *out)
{
    double resistance;
    if (!finite_number(temp) || temp <= 0.0)
        return 0;
    resistance = p->R_ohm *
                 (1.0 + p->tempco_copper_per_k * (temp - p->ambient_k));
    if (!finite_number(resistance) || resistance <= 0.0)
        return 0;
    *out = resistance;
    return 1;
}

static double thermal_scale(const struct zmot_params *p, double temp)
{
    if (temp > p->max_winding_k)
        return p->max_winding_k / temp;
    return 1.0;
}

static double limited_current_derivative(const struct zmot_params *p,
                                         double current, double derivative,
                                         double scale)
{
    double limit = p->max_current_a * scale;
    if (current >= limit && derivative > 0.0)
        return 0.0;
    if (current <= -limit && derivative < 0.0)
        return 0.0;
    return derivative;
}

static int evaluate(const struct zmot_params *p, struct zmot_point point,
                    double voltage, double load, struct zmot_derivative *out)
{
    double resistance;
    double scale;
    double terminal_command;
    double current_derivative;
    double terminal_voltage;
    double friction_torque;
    if (!resistance_at(p, point.temp, &resistance))
        return 0;
    scale = thermal_scale(p, point.temp);
    terminal_command = clamp_value(voltage, p->max_voltage_v) * scale;
    current_derivative = (terminal_command - resistance * point.current -
                          p->ke_v_per_rad_s * point.omega) /
                         p->L_h;
    current_derivative =
        limited_current_derivative(p, point.current, current_derivative, scale);
    terminal_voltage = p->L_h * current_derivative + resistance * point.current +
                       p->ke_v_per_rad_s * point.omega;
    friction_torque = p->viscous_b_nm_s * point.omega +
                      p->coulomb_nm * sign_value(point.omega);
    out->current = current_derivative;
    out->omega = (p->kt_nm_per_a * point.current - friction_torque - load) /
                 p->inertia_kg_m2;
    out->theta = point.omega;
    out->electrical_power = terminal_voltage * point.current;
    out->mechanical_power = load * point.omega;
    out->copper_power = point.current * point.current * resistance;
    out->friction_power = friction_torque * point.omega;
    out->temp = (out->copper_power + out->friction_power -
                 (point.temp - p->ambient_k) / p->thermal_res_k_per_w) /
                p->thermal_cap_j_per_k;
    return finite_number(out->current) && finite_number(out->omega) &&
           finite_number(out->temp) && finite_number(out->electrical_power) &&
           finite_number(out->mechanical_power) &&
           finite_number(out->copper_power) &&
           finite_number(out->friction_power);
}

static struct zmot_point stage_point(struct zmot_point base,
                                     const struct zmot_derivative *d,
                                     double scale)
{
    struct zmot_point point;
    point.current = base.current + d->current * scale;
    point.omega = base.omega + d->omega * scale;
    point.theta = base.theta + d->theta * scale;
    point.temp = base.temp + d->temp * scale;
    return point;
}

static double rk4_weight(double a, double b, double c, double d)
{
    return (a + 2.0 * b + 2.0 * c + d) / 6.0;
}

static int point_finite(struct zmot_point point)
{
    return finite_number(point.current) && finite_number(point.omega) &&
           finite_number(point.theta) && finite_number(point.temp) &&
           point.temp > 0.0;
}

static int integrate_substep(const struct zmot_params *p, struct zmot_state *s,
                             double voltage, double load, double h)
{
    struct zmot_point base = {s->current_a, s->omega_rad_s, s->theta_rad,
                              s->winding_k};
    struct zmot_point next;
    struct zmot_derivative k1;
    struct zmot_derivative k2;
    struct zmot_derivative k3;
    struct zmot_derivative k4;
    double current_limit;
    double magnetic_return = 0.0;
    if (!evaluate(p, base, voltage, load, &k1))
        return 0;
    if (!evaluate(p, stage_point(base, &k1, h * 0.5), voltage, load, &k2))
        return 0;
    if (!evaluate(p, stage_point(base, &k2, h * 0.5), voltage, load, &k3))
        return 0;
    if (!evaluate(p, stage_point(base, &k3, h), voltage, load, &k4))
        return 0;
    next.current = base.current + h * rk4_weight(k1.current, k2.current,
                                                 k3.current, k4.current);
    next.omega = base.omega + h * rk4_weight(k1.omega, k2.omega,
                                             k3.omega, k4.omega);
    next.theta = base.theta + h * rk4_weight(k1.theta, k2.theta,
                                             k3.theta, k4.theta);
    next.temp = base.temp + h * rk4_weight(k1.temp, k2.temp, k3.temp, k4.temp);
    if (!point_finite(next))
        return 0;
    current_limit = p->max_current_a * thermal_scale(p, next.temp);
    if (next.current > current_limit) {
        magnetic_return = 0.5 * p->L_h *
                          (next.current * next.current -
                           current_limit * current_limit);
        next.current = current_limit;
    }
    if (next.current < -current_limit) {
        magnetic_return = 0.5 * p->L_h *
                          (next.current * next.current -
                           current_limit * current_limit);
        next.current = -current_limit;
    }
    s->current_a = next.current;
    s->omega_rad_s = next.omega;
    s->theta_rad = next.theta;
    s->winding_k = next.temp;
    s->electrical_input_j +=
        h * rk4_weight(k1.electrical_power, k2.electrical_power,
                       k3.electrical_power, k4.electrical_power) -
        magnetic_return;
    s->mechanical_output_j +=
        h * rk4_weight(k1.mechanical_power, k2.mechanical_power,
                       k3.mechanical_power, k4.mechanical_power);
    s->copper_heat_j += h * rk4_weight(k1.copper_power, k2.copper_power,
                                       k3.copper_power, k4.copper_power);
    s->friction_heat_j +=
        h * rk4_weight(k1.friction_power, k2.friction_power,
                       k3.friction_power, k4.friction_power);
    return state_ok(s);
}

bool zmot_init(const struct zmot_params *params, struct zmot_state *state)
{
    if (!state)
        return false;
    memset(state, 0, sizeof *state);
    if (!params_ok(params))
        return false;
    state->winding_k = params->ambient_k;
    return true;
}

double zmot_resistance(const struct zmot_params *params, double temp_k)
{
    double resistance = 0.0;
    if (!params_ok(params))
        return 0.0;
    if (!resistance_at(params, temp_k, &resistance))
        return 0.0;
    return resistance;
}

static double no_load_speed(const struct zmot_params *p, double voltage,
                            double resistance)
{
    double direction = sign_value(voltage);
    double numerator;
    double denominator;
    if (p->viscous_b_nm_s == 0.0 && p->coulomb_nm == 0.0)
        return voltage / p->ke_v_per_rad_s;
    numerator = p->kt_nm_per_a * voltage - resistance * p->coulomb_nm * direction;
    if (numerator * direction <= 0.0)
        return 0.0;
    denominator = p->kt_nm_per_a * p->ke_v_per_rad_s +
                  resistance * p->viscous_b_nm_s;
    if (!finite_number(denominator) || denominator <= 0.0)
        return NAN;
    return numerator / denominator;
}

static int metrics_finite(const struct zmot_metrics *m)
{
    if (!finite_number(m->resistance_ohm) || !finite_number(m->back_emf_v) ||
        !finite_number(m->current_a) ||
        !finite_number(m->electromagnetic_torque_nm))
        return 0;
    return finite_number(m->shaft_power_w) &&
           finite_number(m->electrical_input_power_w) &&
           finite_number(m->copper_loss_w) && finite_number(m->efficiency) &&
           finite_number(m->stall_torque_nm) &&
           finite_number(m->no_load_speed_rad_s);
}

bool zmot_steady_state(const struct zmot_params *params, double voltage_v,
                       double omega_rad_s, double temp_k,
                       struct zmot_metrics *out_metrics)
{
    struct zmot_metrics metrics = {0};
    double friction_torque;
    if (!out_metrics)
        return false;
    *out_metrics = (struct zmot_metrics){0};
    if (!params_ok(params) || !finite_number(voltage_v) ||
        !finite_number(omega_rad_s))
        return false;
    if (!resistance_at(params, temp_k, &metrics.resistance_ohm))
        return false;
    metrics.back_emf_v = params->ke_v_per_rad_s * omega_rad_s;
    metrics.current_a =
        (voltage_v - metrics.back_emf_v) / metrics.resistance_ohm;
    metrics.electromagnetic_torque_nm = params->kt_nm_per_a * metrics.current_a;
    friction_torque = params->viscous_b_nm_s * omega_rad_s +
                      params->coulomb_nm * sign_value(omega_rad_s);
    metrics.shaft_power_w =
        (metrics.electromagnetic_torque_nm - friction_torque) * omega_rad_s;
    metrics.electrical_input_power_w = voltage_v * metrics.current_a;
    metrics.copper_loss_w =
        metrics.current_a * metrics.current_a * metrics.resistance_ohm;
    if (metrics.shaft_power_w > 0.0 && metrics.electrical_input_power_w > 0.0)
        metrics.efficiency =
            metrics.shaft_power_w / metrics.electrical_input_power_w;
    metrics.stall_torque_nm =
        params->kt_nm_per_a * voltage_v / metrics.resistance_ohm;
    metrics.no_load_speed_rad_s =
        no_load_speed(params, voltage_v, metrics.resistance_ohm);
    if (!metrics_finite(&metrics))
        return false;
    *out_metrics = metrics;
    return true;
}

bool zmot_step(const struct zmot_params *params, struct zmot_state *state,
               double voltage_cmd_v, double load_torque_nm, double dt_s)
{
    struct zmot_state next;
    unsigned int substeps;
    unsigned int index;
    double h;
    if (!params_ok(params) || !state_ok(state))
        return false;
    if (!finite_number(voltage_cmd_v) || !finite_number(load_torque_nm) ||
        !finite_number(dt_s))
        return false;
    if (dt_s <= 0.0 || dt_s > 0.1)
        return false;
    substeps = (unsigned int)(dt_s / 0.0005);
    if ((double)substeps * 0.0005 < dt_s)
        substeps++;
    if (substeps == 0)
        substeps = 1;
    h = dt_s / (double)substeps;
    next = *state;
    for (index = 0; index < substeps; index++) {
        if (!integrate_substep(params, &next, voltage_cmd_v, load_torque_nm, h))
            return false;
    }
    next.thermal_derated = next.winding_k > params->max_winding_k;
    *state = next;
    return true;
}

static int audit_finite(const struct zmot_energy_audit *a)
{
    if (!finite_number(a->electrical_input_j) ||
        !finite_number(a->mechanical_output_j) ||
        !finite_number(a->copper_heat_j) ||
        !finite_number(a->friction_heat_j))
        return 0;
    return finite_number(a->delta_kinetic_j) &&
           finite_number(a->delta_magnetic_j) && finite_number(a->residual_j) &&
           finite_number(a->relative_error);
}

bool zmot_energy_audit(const struct zmot_params *params,
                       const struct zmot_state *initial,
                       const struct zmot_state *final,
                       struct zmot_energy_audit *out_audit)
{
    struct zmot_energy_audit audit;
    if (!out_audit)
        return false;
    *out_audit = (struct zmot_energy_audit){0};
    if (!params_ok(params) || !state_ok(initial) || !state_ok(final))
        return false;
    audit.electrical_input_j =
        final->electrical_input_j - initial->electrical_input_j;
    audit.mechanical_output_j =
        final->mechanical_output_j - initial->mechanical_output_j;
    audit.copper_heat_j = final->copper_heat_j - initial->copper_heat_j;
    audit.friction_heat_j = final->friction_heat_j - initial->friction_heat_j;
    audit.delta_kinetic_j =
        0.5 * params->inertia_kg_m2 *
        (final->omega_rad_s * final->omega_rad_s -
         initial->omega_rad_s * initial->omega_rad_s);
    audit.delta_magnetic_j =
        0.5 * params->L_h *
        (final->current_a * final->current_a -
         initial->current_a * initial->current_a);
    audit.residual_j = audit.electrical_input_j - audit.mechanical_output_j -
                       audit.copper_heat_j - audit.friction_heat_j -
                       audit.delta_kinetic_j - audit.delta_magnetic_j;
    if (audit.electrical_input_j != 0.0)
        audit.relative_error = fabs(audit.residual_j / audit.electrical_input_j);
    else
        audit.relative_error = fabs(audit.residual_j);
    if (!audit_finite(&audit))
        return false;
    audit.balanced = audit.relative_error <= 1.0e-3;
    *out_audit = audit;
    return true;
}

static uint64_t fnv_byte(uint64_t hash, unsigned int byte)
{
    hash ^= (uint64_t)(byte & 0xffu);
    return hash * UINT64_C(0x100000001b3);
}

static uint64_t fnv_word(uint64_t hash, uint64_t word)
{
    unsigned int index;
    for (index = 0; index < 8; index++) {
        hash = fnv_byte(hash, (unsigned int)(word & 0xffu));
        word >>= 8;
    }
    return hash;
}

static uint64_t fnv_double(uint64_t hash, double value)
{
    uint64_t word;
    _Static_assert(sizeof value == sizeof word, "64-bit double required");
    memcpy(&word, &value, sizeof word);
    return fnv_word(hash, word);
}

uint64_t zmot_digest(const struct zmot_state *state)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    if (!state_ok(state))
        return 0;
    hash = fnv_double(hash, state->current_a);
    hash = fnv_double(hash, state->omega_rad_s);
    hash = fnv_double(hash, state->theta_rad);
    hash = fnv_double(hash, state->winding_k);
    hash = fnv_double(hash, state->electrical_input_j);
    hash = fnv_double(hash, state->mechanical_output_j);
    hash = fnv_double(hash, state->copper_heat_j);
    hash = fnv_double(hash, state->friction_heat_j);
    return fnv_byte(hash, state->thermal_derated ? 1u : 0u);
}
