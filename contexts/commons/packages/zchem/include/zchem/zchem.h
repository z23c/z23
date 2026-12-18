/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCHEM_H
#define ZCHEM_H

#include <stddef.h>
#include <stdint.h>

enum { ZCHEM_MAX_Z = 92, ZCHEM_MAX_TERMS = 16, ZCHEM_MAX_DEPTH = 32 };

typedef struct {
    char symbol[3];
    unsigned number;
    double weight;
} zchem_element;

typedef struct {
    uint32_t atoms[ZCHEM_MAX_Z + 1]; /* indexed by atomic number */
    double grams_per_mol;
} zchem_formula;

typedef struct {
    const char *formula;
    int coefficient;
    double moles; /* initially zero for products */
    bool product;
} zchem_term;

typedef struct {
    size_t limiting; /* first limiting reactant, zero based */
    double extent, mass_in, mass_out;
    double moles[ZCHEM_MAX_TERMS], grams[ZCHEM_MAX_TERMS];
} zchem_solution;

typedef struct {
    double pressure_bar, z;
    double critical_k, critical_bar, critical_l_per_mol;
} zchem_gas;

typedef struct { double a, b, c; } zchem_batch;
typedef enum { ZCHEM_ACID, ZCHEM_BASE, ZCHEM_BUFFER } zchem_mode;

/* Separate caller-owned outputs are cleared on failure. See README for units. */
bool zchem_element_lookup(const char *symbol, zchem_element *out);
bool zchem_molar_mass(const char *formula, zchem_formula *out);
bool zchem_stoich_solve(const zchem_term *terms, size_t count, zchem_solution *out);
bool zchem_ideal_gas(double mol, double liters, double kelvin, zchem_gas *out);
bool zchem_vdw_pressure(const char *gas, double mol, double liters, double kelvin,
                        zchem_gas *out);
bool zchem_arrhenius_k(double prefactor, double joules_per_mol, double kelvin, double *out);
bool zchem_reactor_step(zchem_batch initial, double forward, double reverse,
                        double onward, double seconds, zchem_batch *out);
bool zchem_buffer_ph(zchem_mode mode, double pk, double acid, double base, double *out);

#endif
