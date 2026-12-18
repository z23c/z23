/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMG_INTERNAL_H
#define ZMG_INTERNAL_H

#include "zmatgraph/zmatgraph.h"

bool zmg_finite(zmg_value value, unsigned lanes);
double zmg_clamp(double x, double low, double high);
double zmg_mix(double a, double b, double t);
double zmg_fresnel(double f0, double cosine);
double zmg_ior_f0(double ior);
zmg_value zmg_vec(zrc_vec3 v);
zrc_vec3 zmg_xyz(zmg_value v);
bool zmg_normalize(zmg_value *value, unsigned lanes);
bool zmg_ready(const zmg_graph *graph);
void zmg_pipeline(zmg_graph *graph);
enum zcontract_err zmg_node_eval(const zmg_node *node, const zmg_context *ctx,
                                 const zmg_value *values, zmg_value *out);
enum zcontract_err zmg_surface(const zmg_node *node, const zmg_context *ctx,
                               const zmg_value *values, zmg_result *out);

#endif
