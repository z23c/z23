/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNEOHOOK_H
#define ZNEOHOOK_H

typedef struct { double x, y, z; } zn_vec;
typedef struct { zn_vec c[3]; } zn_mat; /* columns */
typedef struct { zn_vec v[4]; } zn_nodes;
typedef struct { zn_mat u, v, rotation, stretch; zn_vec sigma; } zn_factors;
typedef struct { double energy, jacobian; zn_mat stress; } zn_response;
typedef struct { double mu, lambda, fiber_modulus, activation; zn_vec fiber; } zn_material;

/* Inputs may overlap outputs. Failure leaves outputs unchanged. */
bool zn_svd(const zn_mat *f, zn_factors *out);
bool zn_gradient(const zn_nodes *rest, const zn_nodes *x, zn_mat *out);
bool zn_evaluate(const zn_mat *f, const zn_material *m, zn_response *out);
bool zn_forces(const zn_nodes *rest, const zn_nodes *x, const zn_material *m,
               zn_nodes *out);
/* Project predicted positions for one step. Zero inverse mass pins a node. */
bool zn_project(const zn_nodes *rest, zn_nodes *x, const zn_material *m,
                const double inverse_mass[4], double dt, unsigned iterations);

#endif
