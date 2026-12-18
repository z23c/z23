// SPDX-License-Identifier: Apache-2.0
#include "zrot_internal.h"
#include <string.h>

zrot_model zrot_reference(void)
{
    return (zrot_model){
        .mass = 1100, .radius = 5, .rho = 1.225, .omega = 42,
        .inertia = {1400, 2200, 3000}, .solidity = 0.075,
        .lift_slope = 5.7, .profile_cd = 0.011, .drag_area = 1.4,
        .tail_arm = 5.4, .tail_limit = 2000, .hub_stiffness = 3200
    };
}

bool zr_overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

bool zr_finite(const double *v, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!isfinite(v[i])) return false;
    return true;
}

bool zr_model(const zrot_model *m)
{
    if (!m) return false;
    double positive[] = {m->mass, m->radius, m->rho, m->omega,
        m->inertia[0], m->inertia[1], m->inertia[2], m->solidity,
        m->lift_slope, m->tail_arm, m->tail_limit};
    for (size_t i = 0; i < sizeof positive / sizeof positive[0]; ++i)
        if (!isfinite(positive[i]) || positive[i] <= 0) return false;
    double other[] = {m->profile_cd, m->drag_area, m->hub_stiffness};
    for (size_t i = 0; i < 3; ++i)
        if (!isfinite(other[i]) || other[i] < 0) return false;
    return true;
}

bool zr_state(const zrot_state *s)
{
    if (!s || !zr_finite(s->pos, 3) || !zr_finite(s->vel, 3) ||
        !zr_finite(s->omega, 3)) return false;
    const double *q = s->quat;
    return fabs(hypot(hypot(q[0], q[1]), hypot(q[2], q[3])) - 1) < 1e-9;
}

// q v q* for sign +1, inverse for -1.
void zr_rotate(const double q[4], const double v[3], double sign, double out[3])
{
    double t[3];
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        t[i] = 2 * (q[j+1]*v[k] - q[k+1]*v[j]);
    }
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        out[i] = v[i] + sign*q[0]*t[i] + q[j+1]*t[k] - q[k+1]*t[j];
    }
}

// Non-cryptographic replay checksum over binary64 words, low byte first.
static uint64_t mix(uint64_t h, const double *v, int count)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    for (int i = 0; i < count; ++i) {
        uint64_t bits;
        memcpy(&bits, &v[i], sizeof bits);
        for (int j = 0; j < 8; ++j) {
            h = (h ^ (bits & 255u)) * UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return h;
}

bool zrot_digest(const zrot_state *s, uint64_t *out)
{
    if (!out || !zr_state(s) || OVERLAP(s,out)) return false;
    uint64_t h = mix(UINT64_C(14695981039346656037), s->pos, 3);
    h = mix(h, s->vel, 3);
    h = mix(h, s->quat, 4);
    *out = mix(h, s->omega, 3);
    return true;
}
