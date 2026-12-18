/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAIRENGINE_H
#define ZAIRENGINE_H

#include "zcontract/zcontract.h"

enum zae_kind {
    ZAE_PISTON_PROP,
    ZAE_TURBOFAN,
    ZAE_AFTERBURNER_JET,
    ZAE_TURBOPROP
};

struct zae_atmosphere {
    double temperature_k, pressure_pa, density_kgm3, sigma, sound_mps;
};

struct zae_params {
    enum zae_kind kind;
    /* Use shaft watts and kg/J for propeller engines, newtons and kg/(N s) for jets. */
    double rated_power_w, rated_thrust_n, sfc;
    double prop_radius_m, rated_rpm, critical_altitude_m, rated_egt_c;
};

struct zae_input {
    double altitude_m, airspeed_mps, throttle, mixture;
    bool cutoff, afterburner, reverser, on_ground;
};

struct zae_state {
    struct zae_params params;
    double fuel_kg, egt_c;
    double n1, n2, rpm_fraction, shaft_fraction, reheat, reverse;
    double prop_efficiency;
    bool running;
};

struct zae_output {
    double thrust_n, torque_nm, power_w, rpm, fuel_flow_kg_s, egt_c, n1, n2;
    bool running, overheat;
};

/* Altitude is in [0, 20000] m. All functions leave destinations untouched on error. */
enum zcontract_err zae_isa(double altitude_m, struct zae_atmosphere *out);
enum zcontract_err zae_defaults(enum zae_kind kind, struct zae_params *out);
enum zcontract_err zae_init(const struct zae_params *params, double fuel_kg, struct zae_state *out);

/* State, input and output occupy distinct storage. Fuel can be replenished by the caller.
 * Positive torque is the magnitude of the reaction opposing propeller rotation.
 * A zero-time step reports current loads and applies cutoff without advancing the dynamics. */
enum zcontract_err zae_step(struct zae_state *state, const struct zae_input *input,
                          double dt_s, struct zae_output *out);

#endif
