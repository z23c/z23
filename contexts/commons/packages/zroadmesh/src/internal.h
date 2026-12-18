/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRM_INTERNAL_H
#define ZRM_INTERNAL_H
#include "zroadmesh/zroadmesh.h"
#include <math.h>

typedef struct { zs_vec p; double u, v; } zrm_point;
typedef struct { zs_vec p, lateral, tangent; double s; } zrm_row;
typedef struct { double start, end; } zrm_crossings;

zs_vec zrm_add(zs_vec a, zs_vec b);
zs_vec zrm_sub(zs_vec a, zs_vec b);
zs_vec zrm_mul(zs_vec a, double k);
zs_vec zrm_mix(zs_vec a, zs_vec b, double t);
double zrm_length(zs_vec a);
bool zrm_finite(zs_vec a);
double zrm_smooth(double t);
double zrm_left(const zrm_segment_desc *s);
double zrm_right(const zrm_segment_desc *s);
zrm_point zrm_offset(zrm_row row, double t, double rise);
bool zrm_face(zrm_output *o, zrm_point a, zrm_point b, zrm_point c,
              zrm_surface_kind kind, zrm_structure structure, uint32_t lane);
bool zrm_quad(zrm_output *o, zrm_point a, zrm_point b, zrm_point c, zrm_point d,
              zrm_surface_kind kind, zrm_structure structure, uint32_t lane);
bool zrm_nav_quad(zrm_output *o, zrm_point a, zrm_point b, zrm_point c, zrm_point d);
bool zrm_bound_range(zrm_output *o, size_t first);
bool zrm_build_bounds(zrm_output *o);
bool zrm_polyline(zrm_output *o, zrm_lane lane);
bool zrm_finish_lane(zrm_output *o, size_t lane);
bool zrm_sweep(zrm_output *o, const zrm_segment_desc *s, uint32_t id,
               zrm_crossings cross, const ztr_grid *terrain);
bool zrm_junction(zrm_output *o, const zrm_segment_desc *segments,
                  const zrm_intersection_desc *j);
#endif
