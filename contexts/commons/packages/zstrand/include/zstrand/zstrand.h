// SPDX-License-Identifier: Apache-2.0
#ifndef ZSTRAND_H
#define ZSTRAND_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zstr_vec;
typedef struct { double w; zstr_vec v; } zstr_quat;

typedef struct {
    zstr_vec pos, vel;
    double inv_mass;
    zstr_vec previous, saved_pos, saved_vel; // scratch
} zstr_particle;

typedef struct {
    zstr_quat q;
    zstr_vec angular_velocity; // local radians per second
    double length, inv_inertia;
    zstr_vec rest; // joint with next frame
    zstr_quat previous, saved_q; // scratch
    zstr_vec saved_velocity;
    zstr_vec stretch_lambda, bend_lambda; // scratch
} zstr_frame;

typedef struct {
    size_t count;
    zstr_particle *particles;
    zstr_frame *frames; // count - 1 entries
    double radius, alpha_stretch, alpha_bend, alpha_twist;
} zstr_rod;

typedef struct {
    zstr_vec a, b, velocity_a, velocity_b;
    double radius, friction;
} zstr_capsule;

typedef struct {
    double dt;
    unsigned substeps, iterations;
    zstr_vec gravity, wind;
    double normal_drag, tangent_drag;
    bool attach;
    zstr_vec root;
    zstr_quat orientation;
    const zstr_capsule *capsules;
    size_t capsule_count;
    const zstr_vec *wind_offsets; // optional count local wind samples
} zstr_scene;

bool zstr_step(zstr_rod *rod, const zstr_scene *scene);
double zstr_clearance(zstr_vec position, double radius, const zstr_capsule *capsule);
uint64_t zstr_digest(const zstr_rod *rod);

#endif
