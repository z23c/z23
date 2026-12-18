/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPLINECAM_H
#define ZSPLINECAM_H

#include <stddef.h>

typedef struct { double x, y, z; } zsc_vec;
typedef struct { double w, x, y, z; } zsc_quat;
typedef struct { zsc_vec position; zsc_quat rotation; } zsc_pose;
typedef struct {
    zsc_pose pose;
    zsc_vec velocity, angular;
} zsc_rig;
typedef struct { double length, velocity; } zsc_arm;
typedef struct { zsc_vec center; double radius; } zsc_sphere;
typedef struct { zsc_sphere bounds; double distance; } zsc_frame;
typedef struct { double trauma, time; } zsc_shake;
typedef struct { double m[16]; } zsc_matrix;

bool zsc_step(zsc_rig *rig, zsc_pose goal, double omega, double dt);
bool zsc_extend(zsc_arm *arm, double desired, double clearance, double omega, double dt);
bool zsc_fit(zsc_frame *out, const zsc_sphere *targets, size_t count,
             double vertical_fov, double aspect, double margin);
bool zsc_lead(zsc_pose *out, zsc_pose base, zsc_vec velocity, double seconds, double bank);
bool zsc_sample(zsc_shake *shake, zsc_pose *out, zsc_pose base,
                double translation, double roll, double decay, double dt);
bool zsc_view(zsc_matrix *out, zsc_pose pose);
bool zsc_projection(zsc_matrix *out, double vertical_fov, double aspect,
                    double near_z, double far_z);

#endif
