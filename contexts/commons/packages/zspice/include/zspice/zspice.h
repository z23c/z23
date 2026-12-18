// SPDX-License-Identifier: Apache-2.0
#ifndef ZSPICE_H
#define ZSPICE_H

enum { ZSP_NODES = 32, ZSP_ELEMENTS = 64, ZSP_SOURCES = 8 };
typedef enum {
    ZSP_OK, ZSP_ERR_INVALID, ZSP_ERR_CAPACITY, ZSP_ERR_SINGULAR,
    ZSP_ERR_NUMERIC, ZSP_ERR_CONVERGENCE
} zsp_status;
typedef enum { ZSP_BE, ZSP_TRAP } zsp_method;

typedef struct {
    char kind;
    unsigned a, b;
    double value, high, delay, width, period;
} zsp_element;

// Initialize with {0}. Nodes 1..32 plus ground 0. Currents flow a to b.
// Treat all fields except method as read-only after initialization.
typedef struct {
    zsp_method method;
    unsigned count, sources;
    zsp_element elements[ZSP_ELEMENTS];
    double voltage[ZSP_NODES + 1], current[ZSP_ELEMENTS];
    double source_current[ZSP_SOURCES], time, kcl_max;
} zsp_circuit;

// R, C, L in SI units, V and I constant. D takes saturation current
// (zero selects an ideal diode). Pulse high interval is [delay, delay+width).
zsp_status zsp_add(zsp_circuit *c, char kind, unsigned a, unsigned b, double value);
zsp_status zsp_add_pulse(zsp_circuit *c, unsigned a, unsigned b, double low,
                         double high, double delay, double width, double period);
zsp_status zsp_solve_dc(zsp_circuit *c);
zsp_status zsp_step_transient(zsp_circuit *c, double dt);

#endif
