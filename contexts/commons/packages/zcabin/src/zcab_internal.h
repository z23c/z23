/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCAB_INTERNAL_H
#define ZCAB_INTERNAL_H

#include "zcabin/zcabin.h"

#define ZCAB_MAGIC UINT32_C(0x5A434142)
#define ZCAB_PI 3.14159265358979323846
#define ZCAB_SW_MASK (ZCAB_SW_HEADLIGHTS | ZCAB_SW_HIGH_BEAM | ZCAB_SW_AMBER_BEACON | \
                      ZCAB_SW_WIPERS | ZCAB_SW_DEFROST | ZCAB_SW_PLOW_LIGHTS | \
                      ZCAB_SW_SPREADER)

double zcab_clamp(double v, double lo, double hi);
double zcab_exp_alpha(double dt_s, double tau_s);
bool zcab_vec3_finite(struct zcontract_vec3d v);
struct zcontract_vec3d zcab_v3_add(struct zcontract_vec3d a, struct zcontract_vec3d b);
struct zcontract_vec3d zcab_v3_sub(struct zcontract_vec3d a, struct zcontract_vec3d b);
struct zcontract_vec3d zcab_v3_scale(struct zcontract_vec3d a, double s);
double zcab_v3_dot(struct zcontract_vec3d a, struct zcontract_vec3d b);
struct zcontract_vec3d zcab_v3_cross(struct zcontract_vec3d a, struct zcontract_vec3d b);
struct zcontract_vec3d zcab_v3_norm(struct zcontract_vec3d a);
struct zcontract_quatd zcab_quat_from_euler(double pitch, double yaw, double roll);
struct zcontract_quatd zcab_quat_mul(struct zcontract_quatd a, struct zcontract_quatd b);
struct zcontract_vec3d zcab_quat_rotate(struct zcontract_quatd q, struct zcontract_vec3d v);

enum zcontract_err zcab_validate_config(const zcab_config *cfg);
enum zcontract_err zcab_validate_input(const zcab_input *in);
void zcab_step_gauges(zcab_state *cab, const zcab_input *in, double dt_s);
void zcab_step_kinematics(zcab_state *cab, const zcab_input *in, double dt_s);
void zcab_lerp_kinematics(const zcab_kinematics *a, const zcab_kinematics *b,
                          double alpha, zcab_kinematics *out);

#endif
