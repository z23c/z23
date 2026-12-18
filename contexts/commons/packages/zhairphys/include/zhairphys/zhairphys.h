/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHAIRPHYS_H
#define ZHAIRPHYS_H
#include <stddef.h>
#include <stdint.h>

enum { ZH_CAP = 128 };
typedef struct { double x, y, z; } zh_vec;
typedef struct {
    zh_vec x, velocity, load;
    double k1_bar, k2_bar, m_bar;
    bool pinned;
} zh_node;
typedef struct {
    double length, theta, omega;
    bool locked;
    zh_vec reference_t, reference_u;
    double reference_twist;
} zh_edge;
typedef struct {
    size_t n;
    double bend, twist, density;
    zh_node node[ZH_CAP];
    zh_edge edge[ZH_CAP - 1];
} zh_rod;
typedef struct {
    zh_vec t, u, v, bishop_u, bishop_v, m1, m2, kb, force;
    double ref_twist, integrated, torque;
} zh_sample;
typedef struct {
    zh_sample at[ZH_CAP];
    double bending, twisting;
} zh_result;
typedef struct {
    double dt, drag, damping, compliance;
    zh_vec gravity, wind;
    unsigned iterations;
} zh_step_config;

bool zh_init(zh_rod *rod, const zh_vec *points, size_t n,
             double bend, double twist, double density);
bool zh_evaluate(const zh_rod *rod, zh_result *out);
bool zh_step(zh_rod *rod, const zh_step_config *config);
bool zh_digest(const zh_rod *rod, uint64_t *out);
#endif
