/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZJOINTLIMIT_H
#define ZJOINTLIMIT_H

#include <zanim/zanim.h>
#include <zcontract/zcontract.h>
#include <zdualquat/zdualquat.h>
#include <zikchain/zikchain.h>

#define ZJL_PI 3.14159265358979323846
#define ZJL_MAX_JOINTS 256u
#define ZJL_MAX_PASSES 32u

typedef enum {
    ZJL_FREE, ZJL_LOCKED, ZJL_HINGE, ZJL_SWING_TWIST_CIRCULAR,
    ZJL_SWING_TWIST_ELLIPTICAL, ZJL_SADDLE_2DOF
} zjl_kind;

typedef enum {
    ZJL_PELVIS, ZJL_SHOULDER, ZJL_ELBOW, ZJL_WRIST, ZJL_HIP, ZJL_KNEE,
    ZJL_ANKLE, ZJL_LUMBAR, ZJL_THORACIC, ZJL_NECK
} zjl_anatomy;

typedef struct {
    zjl_kind kind;
    zik_vec axis;          /* Rest-local twist or hinge axis, nonzero. */
    zik_vec swing_x;       /* Rest-local reference, nonparallel for swing joints. */
    double radius_x, radius_y; /* Circular uses radius_x for both. */
    double twist_min, twist_max;
    double margin_rad;
} zjl_limit;

/* Swing is an exponential map in the (swing_x, axis cross swing_x) plane.
 * Saddle uses independent swing bounds and zero twist. Angles are in radians. */
typedef struct { double sx, sy, twist; } zjl_angles;

enum zcontract_err zjl_preset(zjl_anatomy anatomy, zjl_limit *out);

/* rotation = swing * twist in rest coordinates, up to the quaternion double
 * cover. The exact half-turn singularity uses identity twist. */
enum zcontract_err zjl_decompose(zdq_quat rotation, zik_vec axis,
                                zdq_quat *swing, zdq_quat *twist);

/* Local orientation = rest * swing * twist. Output shares local's hemisphere.
 * Violation is the geodesic angle to the hard projection, in radians. */
enum zcontract_err zjl_project_joint(const zjl_limit *limit, zdq_quat rest,
                                    zdq_quat local, zdq_quat *out);
enum zcontract_err zjl_measure_violation(const zjl_limit *limit, zdq_quat rest,
                                         zdq_quat local, double *out);

/* Chart delta/rate limiting starts from the feasible chart coordinates of
 * local. The returned change is relative to that feasible starting point.
 * FREE passes through all three components. A zero margin gives a hard stop.
 * Rate units are radians per second, with a finite positive step in seconds. */
enum zcontract_err zjl_limit_delta(const zjl_limit *limit, zdq_quat rest,
                                   zdq_quat local, zjl_angles delta,
                                   zjl_angles *out);
enum zcontract_err zjl_limit_velocity(const zjl_limit *limit, zdq_quat rest,
                                      zdq_quat local, zjl_angles velocity,
                                      double dt, zjl_angles *out);

typedef struct {
    double max_input_violation_rad, max_violation_rad;
    double max_delta_rad, sum_squared_delta_rad2;
    unsigned passes;
} zjl_pose_report;

/* Optional IK or dynamics update between hard passes. The callback may
 * update staged rotations and receives a feasible pose at entry. Each
 * successful callback is followed by another hard pass. No callback means
 * one pass suffices for the independent local constraints. */
typedef enum zcontract_err (*zjl_pose_update)(void *context,
    const zanim_bone *bones, zanim_trs *staged, uint32_t count, unsigned pass);

/* Reads count bones and limits, uses bones[i].bind.r as rest, and changes only
 * local[i].r. All buffer ranges must be disjoint. Scratch holds count elements.
 * Validation errors leave local and report intact. A failed callback can
 * leave scratch changed. The callback owns any effects through context. */
enum zcontract_err zjl_project_pose(const zanim_bone *bones,
    const zjl_limit *limits, zanim_trs *local, uint32_t count,
    zanim_trs *scratch, uint32_t capacity, unsigned passes,
    zjl_pose_update update, void *context, zjl_pose_report *out);

#endif
