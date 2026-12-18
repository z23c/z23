/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCIRCUIT_H
#define ZCIRCUIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZCIR_GROUND_NET = 0,
    ZCIR_REFDES_CAP = 16,
    ZCIR_PIN_CAP = 4
};

typedef enum zcir_kind {
    ZCIR_RES = 0,
    ZCIR_CAP,
    ZCIR_IND,
    ZCIR_VSRC,
    ZCIR_ISRC,
    ZCIR_DIODE,
    ZCIR_MOSFET,
    ZCIR_OPAMP,
    ZCIR_REGULATOR,
    ZCIR_SWITCH,
    ZCIR_KIND_COUNT
} zcir_kind;

typedef struct zcir_component {
    uint32_t id;
    char refdes[ZCIR_REFDES_CAP];
    zcir_kind kind;
    uint32_t pins[ZCIR_PIN_CAP];
    uint8_t pin_count;
    double value;
    double tolerance_frac;
    double tempco_ppm_per_k;
    double max_rating_val;
} zcir_component;

typedef struct zcir_netlist {
    const zcir_component *components;
    size_t component_count;
    uint32_t ground_net;
} zcir_netlist;

typedef enum zcir_erc_code {
    ZCIR_ERC_INVALID_NETLIST = 1,
    ZCIR_ERC_MISSING_GROUND,
    ZCIR_ERC_FLOATING_NET,
    ZCIR_ERC_DUPLICATE_REFDES,
    ZCIR_ERC_SHORTED_VSRC,
    ZCIR_ERC_PARALLEL_VSRC,
    ZCIR_ERC_INVALID_VALUE,
    ZCIR_ERC_NEGATIVE_TOLERANCE,
    ZCIR_ERC_INVALID_REFDES,
    ZCIR_ERC_INVALID_PIN_COUNT
} zcir_erc_code;

typedef struct zcir_erc_error {
    zcir_erc_code code;
    uint32_t component_id;
    uint32_t other_component_id;
    uint32_t net;
} zcir_erc_error;

/* Return the total issue count and write at most error_cap canonical issues. */
size_t zcir_erc(const struct zcir_netlist *netlist,
                struct zcir_erc_error *errors, size_t error_cap);

/* The temperature is in kelvin and the reference temperature is 298.15 K. */
bool zcir_value_at_temp(const struct zcir_component *comp, double temp_k,
                        double *out_val);

/* Bounds include worst-case tolerance, at nominal or requested temperature. */
bool zcir_tolerance_bounds(const struct zcir_component *comp,
                           double *out_min, double *out_max);
bool zcir_tolerance_bounds_at_temp(const struct zcir_component *comp,
                                   double temp_k, double *out_min,
                                   double *out_max);

/* Return text bytes excluding NUL, or zero with out[0] cleared on failure. */
size_t zcir_export_spice(const struct zcir_netlist *netlist, char *out,
                         size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif
