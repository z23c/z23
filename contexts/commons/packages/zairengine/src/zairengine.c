/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zairengine/zairengine.h"

#include "zaircraft/zaircraft.h"
#include "zpropeller/zpropeller.h"

#include <math.h>

static const double pi = 3.14159265358979323846;
static const double rho0 = 1.225;
static const double gas_constant = 287.05287;

/* Load-dependent dry EGT rise at full power in the generic engine profiles. */
static const double dry_egt_rise_c[] = {
    [ZAE_PISTON_PROP] = 655,
    [ZAE_TURBOPROP] = 655,
    [ZAE_TURBOFAN] = 740,
    [ZAE_AFTERBURNER_JET] = 555,
};

static bool between(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

static bool propeller(enum zae_kind kind)
{
    return kind == ZAE_PISTON_PROP || kind == ZAE_TURBOPROP;
}

static bool valid_kind(enum zae_kind kind)
{
    return propeller(kind) || kind == ZAE_TURBOFAN || kind == ZAE_AFTERBURNER_JET;
}

enum zcontract_err zae_isa(double altitude_m, struct zae_atmosphere *out)
{
    struct zae_atmosphere a;
    if (!out || !between(altitude_m, 0, 20000)
        || !zair_isa_density(altitude_m, &a.density_kgm3, &a.temperature_k))
        return ZCONTRACT_INVALID_ARG;
    a.pressure_pa = a.density_kgm3 * gas_constant * a.temperature_k;
    a.sigma = a.density_kgm3 / rho0;
    a.sound_mps = sqrt(1.4 * gas_constant * a.temperature_k);
    *out = a;
    return ZCONTRACT_OK;
}

enum zcontract_err zae_defaults(enum zae_kind kind, struct zae_params *out)
{
    if (!out || !valid_kind(kind)) return ZCONTRACT_INVALID_ARG;
    switch (kind) {
    case ZAE_PISTON_PROP:
        *out = (struct zae_params){.kind = kind, .rated_power_w = 135000, .sfc = 7.6e-8,
            .prop_radius_m = 0.97, .rated_rpm = 2700, .rated_egt_c = 850};
        break;
    case ZAE_TURBOPROP:
        *out = (struct zae_params){.kind = kind, .rated_power_w = 670000, .sfc = 8.5e-8,
            .prop_radius_m = 1.35, .rated_rpm = 1900, .critical_altitude_m = 2500,
            .rated_egt_c = 840};
        break;
    case ZAE_TURBOFAN:
        *out = (struct zae_params){.kind = kind, .rated_thrust_n = 90000, .sfc = 1.7e-5,
            .rated_egt_c = 925};
        break;
    case ZAE_AFTERBURNER_JET:
        *out = (struct zae_params){.kind = kind, .rated_thrust_n = 75000, .sfc = 2.1e-5,
            .rated_egt_c = 980};
        break;
    }
    return ZCONTRACT_OK;
}

static bool valid_params(const struct zae_params *p)
{
    if (!valid_kind(p->kind) || !between(p->rated_egt_c, 100, 2000)
        || !between(p->sfc, 1e-12, 0.01))
        return false;
    if (propeller(p->kind))
        return between(p->rated_power_w, 1, 1e8) && between(p->prop_radius_m, 0.1, 12)
            && between(p->rated_rpm, 100, 10000) && between(p->critical_altitude_m, 0, 20000);
    return between(p->rated_thrust_n, 1, 1e7);
}

/* Use the blade model at a static reference point to estimate disk power losses. */
static double static_efficiency(const struct zae_params *p)
{
    zp_station stations[13];
    double r = p->prop_radius_m;
    zp_rotor rotor = {.hub = 0.17 * r, .radius = r, .chord = 0.13 * r,
                     .pitch_length = 1.45 * r, .blades = 3, .count = 13};
    zp_flight flight = {.density = rho0, .rpm = p->rated_rpm};
    zp_result loads;
    if (!zp_solve(&rotor, &flight, stations, rotor.count, &loads)
        || loads.power <= 0 || loads.thrust <= 0)
        return 0;
    double induced = sqrt(loads.thrust / (2 * rho0 * pi * r * r));
    return fmin(0.95, loads.thrust * induced / loads.power);
}

static bool valid_fuel(double kg)
{
    return kg == 0 || zcontract_si_finite_mass(kg);
}

enum zcontract_err zae_init(const struct zae_params *params, double fuel_kg, struct zae_state *out)
{
    if (!params || !out || !valid_params(params) || !valid_fuel(fuel_kg))
        return ZCONTRACT_INVALID_ARG;
    struct zae_state s = {.params = *params, .fuel_kg = fuel_kg, .egt_c = 15,
                          .running = fuel_kg > 0};
    if (propeller(params->kind)) {
        s.prop_efficiency = static_efficiency(params);
        if (s.prop_efficiency <= 0) return ZCONTRACT_OUT_OF_RANGE;
    }
    *out = s;
    return ZCONTRACT_OK;
}

static bool valid_state(const struct zae_state *s)
{
    if (!valid_params(&s->params) || !valid_fuel(s->fuel_kg)
        || !between(s->egt_c, -100, 4000))
        return false;
    const double fractions[] = {s->n1, s->n2, s->rpm_fraction,
                                s->shaft_fraction, s->reheat, s->reverse};
    for (size_t i = 0; i < sizeof fractions / sizeof fractions[0]; ++i)
        if (!between(fractions[i], 0, 1)) return false;
    return !propeller(s->params.kind) || between(s->prop_efficiency, 1e-6, 1);
}

static bool separate(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y ? y - x >= a_size : x - y >= b_size;
}

static bool valid_step(const struct zae_state *s, const struct zae_input *in,
                       double dt, const struct zae_output *out)
{
    return s && in && out
        && separate(s, sizeof *s, in, sizeof *in)
        && separate(s, sizeof *s, out, sizeof *out)
        && separate(in, sizeof *in, out, sizeof *out)
        && valid_state(s) && (dt == 0 || zcontract_si_finite_dt(dt))
        && between(in->airspeed_mps, 0, 2000)
        && between(in->throttle, 0, 1) && between(in->mixture, 0, 1);
}

static double lag(double value, double target, double tau, double dt)
{
    if (dt > 40 * tau) return target;
    double gain = -expm1(-dt / tau);
    return value + (target - value) * gain;
}

static double spool(double value, double target, double dt)
{
    double tau = target > value ? 1.1 + 4.5 * (1 - value) * (1 - value) : 2.0;
    return lag(value, target, tau, dt);
}

struct zae_condition {
    const struct zae_input *input;
    struct zae_atmosphere air;
    double lapse, mach, qbar, disk_area;
    bool prop, turbine, reverse, reheat;
};

static enum zcontract_err condition(const struct zae_params *p, const struct zae_input *in,
                                     struct zae_condition *c)
{
    if (zae_isa(in->altitude_m, &c->air) != ZCONTRACT_OK) return ZCONTRACT_INVALID_ARG;
    c->input = in;
    c->prop = propeller(p->kind);
    c->turbine = p->kind != ZAE_PISTON_PROP;
    c->reverse = !c->prop && in->on_ground && in->reverser;
    c->reheat = p->kind == ZAE_AFTERBURNER_JET && in->afterburner
        && in->throttle >= 0.85 && !c->reverse;
    c->mach = in->airspeed_mps / c->air.sound_mps;
    c->qbar = 0.5 * c->air.density_kgm3 * in->airspeed_mps * in->airspeed_mps;

    if (c->prop) {
        c->disk_area = pi * p->prop_radius_m * p->prop_radius_m;
        struct zae_atmosphere critical;
        enum zcontract_err result = zae_isa(p->critical_altitude_m, &critical);
        if (result != ZCONTRACT_OK) return result;
        double relative_density = fmin(1, c->air.sigma / critical.sigma);
        c->lapse = fmax(0, (relative_density - 0.12) / 0.88);
    } else {
        double excess_mach = fmax(0, c->mach - 0.85);
        double ram = (1 + 0.33 * c->mach) / (1 + 0.55 * excess_mach * excess_mach);
        c->lapse = pow(c->air.sigma, 0.72) * ram;
    }
    return ZCONTRACT_OK;
}

static void advance_prop(struct zae_state *s, const struct zae_condition *c, double dt)
{
    double throttle = c->input->throttle;
    double drive = 0;
    double rpm = fmin(0.38, c->input->airspeed_mps * 60
                             / (2 * pi * s->params.prop_radius_m * s->params.rated_rpm));
    if (s->running) {
        rpm = 0.30 + 0.70 * sqrt(throttle);
        if (c->turbine) {
            double turbine = fmax(0, (s->n2 - 0.40) / 0.60);
            drive = turbine * turbine;
        } else {
            double mixture = c->input->mixture;
            drive = (0.08 + 0.92 * throttle) * mixture * (2 - mixture);
        }
    }
    s->shaft_fraction = lag(s->shaft_fraction, c->lapse * drive, 0.45, dt);
    s->rpm_fraction = lag(s->rpm_fraction, rpm, 0.8, dt);
}

static void advance(struct zae_state *s, const struct zae_condition *c, double dt)
{
    double command = s->running ? c->input->throttle : 0;
    if (c->turbine) {
        double idle = s->running ? 1 : 0;
        s->n1 = spool(s->n1, idle * 0.28 + 0.72 * command, dt);
        s->n2 = spool(s->n2, idle * 0.50 + 0.50 * command, dt);
    }
    if (c->prop) advance_prop(s, c, dt);
    if (!s->running && dt > 0) {
        /* Treat residual shaft power and spool speed below instrument resolution as stopped. */
        if (s->shaft_fraction < 1e-5) s->shaft_fraction = 0;
        if (s->n1 < 0.002) s->n1 = 0;
        if (s->n2 < 0.002) s->n2 = 0;
    }
    s->reheat = lag(s->reheat, s->running && c->reheat, 0.35, dt);
    s->reverse = lag(s->reverse, c->reverse, 0.45, dt);

    double ambient = c->air.temperature_k - 273.15;
    double target = ambient;
    if (s->running) {
        double load = c->turbine ? s->n2 * s->n2 : (0.35 + 0.65 * command);
        double mixture = c->turbine ? 1 : c->input->mixture;
        target += 215 + dry_egt_rise_c[s->params.kind] * mixture * load + 320 * s->reheat;
    }
    double tau = target > s->egt_c ? 5.5 : 9 / (1 + 2 * c->mach);
    s->egt_c = lag(s->egt_c, target, tau, dt);
}

static double jet_thrust(const struct zae_state *s, const struct zae_condition *c)
{
    return s->params.rated_thrust_n * c->lapse * s->n1 * s->n1;
}

static double fuel_flow(const struct zae_state *s, const struct zae_condition *c)
{
    if (!s->running) return 0;
    double load = c->prop ? s->params.rated_power_w * s->shaft_fraction
                         : jet_thrust(s, c) * (1 + 0.50 * s->reheat) * (1 + 0.72 * s->reheat);
    return s->params.sfc * load;
}

/* P = 2 rho A v_i (V + v_i)^2 for axial flow through an actuator disk. */
static double induced_speed(double power, double density_area, double speed)
{
    double lo = 0, hi = cbrt(power / density_area);
    if (speed > 0) hi = fmin(hi, power / (density_area * speed * speed));
    for (unsigned i = 0; i < 24; ++i) {
        double mid = (lo + hi) * 0.5;
        double flow = speed + mid;
        if ((density_area * mid * flow) * flow < power) lo = mid;
        else hi = mid;
    }
    return (lo + hi) * 0.5;
}

static void prop_loads(const struct zae_state *s, const struct zae_condition *c,
                       struct zae_output *out)
{
    double speed = c->input->airspeed_mps;
    out->power_w = s->params.rated_power_w * s->shaft_fraction;
    out->rpm = s->params.rated_rpm * s->rpm_fraction;
    double omega = fmax(1e-6, out->rpm * (2 * pi / 60));
    out->torque_nm = out->power_w / omega;
    double density_area = 2 * c->air.density_kgm3 * c->disk_area;
    double induced = induced_speed(out->power_w * s->prop_efficiency, density_area, speed);
    double drag = 0.085 * c->qbar * c->disk_area * (1 - cbrt(s->shaft_fraction));
    out->thrust_n = density_area * induced * (speed + induced) - drag;
}

static struct zae_output loads(const struct zae_state *s, const struct zae_condition *c)
{
    struct zae_output out = {.fuel_flow_kg_s = fuel_flow(s, c), .egt_c = s->egt_c,
        .n1 = s->n1, .n2 = s->n2, .running = s->running,
        .overheat = s->egt_c > s->params.rated_egt_c};
    if (c->prop) {
        prop_loads(s, c, &out);
    } else {
        double speed_ratio = c->input->airspeed_mps / 150;
        double drag = 0.014 * s->params.rated_thrust_n * c->air.sigma
            * speed_ratio * speed_ratio * (1 - s->n1);
        double reverse = c->input->on_ground ? s->reverse : 0;
        out.thrust_n = jet_thrust(s, c) * (1 + 0.50 * s->reheat) * (1 - 1.42 * reverse) - drag;
    }
    return out;
}

static void burn_fuel(struct zae_state *s, const struct zae_condition *c, double dt)
{
    struct zae_state midpoint = *s;
    advance(&midpoint, c, dt * 0.5);
    double flow = fuel_flow(&midpoint, c);
    if (flow == 0 || flow < s->fuel_kg / dt) {
        /* Rounding can consume the final representable fraction even below the threshold. */
        s->fuel_kg = fmax(0, s->fuel_kg - dt * flow);
        advance(s, c, dt);
        s->running = s->fuel_kg > 0;
        return;
    }

    double fueled_time = fmin(dt, s->fuel_kg / flow);
    advance(s, c, fueled_time);
    s->fuel_kg = 0;
    s->running = false;
    advance(s, c, dt - fueled_time);
}

static void integrate(struct zae_state *s, const struct zae_condition *c, double dt)
{
    /* Resolve spool transients for 128 s, then use the settled fuel rate. */
    double elapsed = 0;
    while (s->running && elapsed < 128 && dt - elapsed > 0.25) {
        burn_fuel(s, c, 0.25);
        elapsed += 0.25;
    }
    double remainder = dt - elapsed;
    if (s->running && remainder > 0) burn_fuel(s, c, remainder);
    else advance(s, c, remainder);
}

enum zcontract_err zae_step(struct zae_state *state, const struct zae_input *input,
                          double dt_s, struct zae_output *out)
{
    struct zae_condition c = {0};
    if (!valid_step(state, input, dt_s, out)
        || condition(&state->params, input, &c) != ZCONTRACT_OK)
        return ZCONTRACT_INVALID_ARG;

    struct zae_state next = *state;
    next.running = next.fuel_kg > 0 && !input->cutoff && input->mixture > 0;
    integrate(&next, &c, dt_s);
    *out = loads(&next, &c);
    *state = next;
    return ZCONTRACT_OK;
}
