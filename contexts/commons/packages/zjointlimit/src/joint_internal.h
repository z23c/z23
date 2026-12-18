/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZJL_JOINT_INTERNAL_H
#define ZJL_JOINT_INTERNAL_H

#include "zjointlimit/zjointlimit.h"

#define ZJL_THIN_RADIUS 1e-15

typedef struct { zik_vec axis, x, y; } zjl_frame;

bool zjl_overlap(const void *a, size_t an, const void *b, size_t bn);
bool zjl_unit_vec(zik_vec v, zik_vec *out);
bool zjl_unit_quat(zdq_quat q, zdq_quat *out);
double zjl_dot(zik_vec a, zik_vec b);
zik_vec zjl_cross(zik_vec a, zik_vec b);
zdq_quat zjl_mul(zdq_quat a, zdq_quat b);
zdq_quat zjl_inverse(zdq_quat q);
zdq_quat zjl_align(zdq_quat q, zdq_quat reference);
double zjl_distance(zdq_quat a, zdq_quat b);
void zjl_split(zdq_quat q, zik_vec axis, double fallback, double singular,
               zdq_quat *swing, zdq_quat *twist);
enum zcontract_err zjl_prepare(const zjl_limit *limit, zjl_frame *frame);
enum zcontract_err zjl_input(const zjl_limit *limit, zdq_quat *rest,
                             zdq_quat *local, zjl_frame *frame);
double zjl_clamp(double x, double lo, double hi);
double zjl_y_radius(const zjl_limit *limit);
zjl_angles zjl_coordinates(zdq_quat relative, const zjl_limit *limit,
                            zjl_frame frame);
zjl_angles zjl_bound(const zjl_limit *limit, zjl_angles a);
zdq_quat zjl_project_capped(const zjl_limit *limit, zjl_frame frame,
                           zdq_quat rest, zdq_quat local, double swing_max);
zdq_quat zjl_project(const zjl_limit *limit, zjl_frame frame, zdq_quat rest,
                    zdq_quat local);
zdq_quat zjl_from_anim(zanim_quat q);

#endif
