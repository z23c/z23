/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Adapted from nim442/cdmx-eagle 94d5096d864e3847968b1efdf0bc9f74d928d27a
 * scripts/lights/integration.h, scripts/lights/transfer.cpp and
 * scripts/scenery/contact-bake.cpp (MIT, Copyright (c) 2026 nim442).
 */
#include "zlm_internal.h"

static const double tau = 6.283185307179586;
static double sat(double a) { return fmin(1, fmax(0, a)); }

static vec reflected(zlm_scene s, vec p, vec d, size_t id, zlm_probe job, uint64_t *state)
{
    vec energy = {1, 1, 1};
    for (uint32_t i = 0; i < job.hops; ++i) {
        const tri *t = s.triangles + id;
        energy = mul(energy, t->albedo);
        vec n = unit(face(t));
        if (dot(d, n) > 0)
            n = scale(n, -1);
        p = add(p, scale(n, job.epsilon));
        d = zlm_diffuse_direction(state, n);
        double distance = job.range;
        id = zlm_nearest(s, p, d, job.epsilon, &distance);
        if (id == SIZE_MAX)
            return d.y > 0 ? energy : (vec){0};
        p = add(p, scale(d, distance));
    }
    return (vec){0};
}

static void sample_side(zlm_scene s, vec p, vec d, zlm_probe job, int side,
                        uint64_t *state, zlm_transfer *sum)
{
    double distance = job.range;
    size_t id = zlm_nearest(s, p, d, job.epsilon, &distance);
    double a = distance / job.range;
    sum->visibility[side] += a * (2 - a);
    sum->clearance[side] += sat(5 * a);
    if (side)
        return;
    if (id == SIZE_MAX)
        sum->access += d.y > 0;
    else
        sum->bounce = add(sum->bounce, reflected(s, add(p, scale(d, distance)), d, id, job, state));
}

static bool in_domain(vec v)
{
    return fabs(v.x) <= 1e9 && fabs(v.y) <= 1e9 && fabs(v.z) <= 1e9;
}

static bool probe_valid(zlm_probe j)
{
    return j.samples > 0 && j.samples <= 65536 && j.hops <= 64 &&
           j.epsilon > 0 && j.range > j.epsilon && j.range <= 1e9;
}

bool zlm_hemisphere(zlm_scene s, vec p, vec n, zlm_probe j, zlm_transfer *out)
{
    if (!in_domain(p) || !in_domain(n) || dot(n, n) < 1e-20 ||
        !probe_valid(j) ||
        !zlm_check(s, (zlm_tile){1, 1, 0, 0, 1, 1}, out, 1, sizeof *out))
        return false;
    n = unit(n);
    vec tangent = unit(cross(n, fabs(n.x) > .82 ? (vec){0, 0, 1} : (vec){1, 0, 0}));
    vec across = cross(tangent, n);
    double phase = ((j.seed * 2654435761u) >> 12) * (tau / 1048576);
    uint64_t state = j.seed;
    zlm_transfer sum = {0};
    for (uint32_t i = 0; i < j.samples; ++i) {
        double r = (i + .5) / j.samples, angle = phase + 2.39996323 * i;
        vec lateral = scale(add(scale(tangent, cos(angle)), scale(across, sin(angle))), sqrt(r));
        for (int side = 0; side < 2; ++side) {
            vec axis = side ? scale(n, -1) : n;
            sample_side(s, add(p, scale(axis, j.epsilon)), add(lateral, scale(axis, sqrt(1-r))),
                        j, side, &state, &sum);
        }
    }
    for (int k = 0; k < 2; ++k) {
        sum.visibility[k] /= j.samples;
        sum.clearance[k] /= j.samples;
    }
    sum.access /= j.samples;
    sum.bounce = scale(sum.bounce, 1.0 / j.samples);
    *out = sum;
    return true;
}

static double rotation(uint32_t x, uint32_t z)
{
    uint32_t v = (x + 1) * 0xb5297a4du ^ (z + 7) * 0x68e31da4u;
    v ^= v >> 15;
    v *= 0x1b56c4e9u;
    v ^= v >> 13;
    return ((v & 0xffffffu) + .5) * (tau / 16777216);
}

static zlm_contact measure(zlm_scene s, zlm_plate b, uint32_t x, uint32_t z, const vec *dirs)
{
    double u = (x + .5) / b.size, v = (z + .5) / b.size;
    vec p = {b.x + u * b.width, b.ground + .0018, b.z + v * b.depth};
    double a = rotation(x, z), c = cos(a), sn = sin(a), total = 0;
    zlm_contact m = {0};
    for (uint32_t i = 0; i < b.samples; ++i) {
        vec q = dirs[i], d = {c*q.x - sn*q.z, q.y, sn*q.x + c*q.z};
        double w = .57 + .43 * q.y, distance = 2.38;
        total += w;
        if (zlm_nearest(s, p, d, 0, &distance) == SIZE_MAX)
            continue;
        double halo = w * exp(-1.561 * distance);
        m.pencil += w * exp(-9.376 * distance);
        m.halo += halo;
        m.mx -= halo * d.x;
        m.mz -= halo * d.z;
    }
    double t = sat(19 * fmin(fmin(u, 1-u), fmin(v, 1-v)));
    double k = t * t * (3 - 2*t) / total;
    return (zlm_contact){m.pencil*k, m.halo*k, m.mx*k, m.mz*k};
}

static uint8_t byte(double v) { return (uint8_t)(255 * sat(v) + .5); }

static void filter(const zlm_contact *m, int n, int x, int z, uint8_t *out)
{
    double total = 0;
    zlm_contact sum = {0};
    for (int i = z ? z-1 : 0; i <= z+1 && i < n; ++i)
        for (int j = x ? x-1 : 0; j <= x+1 && j < n; ++j) {
            zlm_contact a = m[i*n+j];
            double delta = a.pencil - m[z*n+x].pencil;
            double w = (i == z ? 2.25 : 1) * (j == x ? 2.25 : 1) / (1 + 330*delta*delta);
            total += w;
            sum.pencil += w*a.pencil;
            sum.halo += w*a.halo;
            sum.mx += w*a.mx;
            sum.mz += w*a.mz;
        }
    out[0] = byte(sum.pencil / total);
    out[1] = byte(sum.halo / total);
    out[2] = byte(128.0/255 + 1.75 * sum.mx / total);
    out[3] = byte(128.0/255 + 1.75 * sum.mz / total);
}

static bool plate_valid(zlm_plate b)
{
    return b.size >= 16 && b.size <= 512 && !(b.size & (b.size-1)) &&
           b.samples >= 8 && b.samples <= 2048 && in_domain((vec){b.x, b.ground, b.z}) &&
           b.width > 0 && b.depth > 0 && b.width <= 1e9 && b.depth <= 1e9;
}

bool zlm_contact_bake(zlm_scene s, zlm_plate b, zlm_contact *m, size_t capacity,
                      uint8_t *rgba, size_t pixels)
{
    if (!plate_valid(b))
        return false;
    int n = (int)b.size;
    size_t count = b.size * b.size;
    if (!rgba || pixels < count ||
        !zlm_check(s, (zlm_tile){n, n, 0, 0, n, n}, m, capacity, sizeof *m) ||
        !zlm_disjoint(m, count * sizeof *m, rgba, count * 4) ||
        !zlm_disjoint(s.triangles, s.count * sizeof(tri), rgba, count * 4))
        return false;
    vec dirs[2048];
    for (uint32_t i = 0; i < b.samples; ++i) {
        double r = (i + .5) / b.samples, a = 2.39996323 * i;
        dirs[i] = (vec){sqrt(r)*sin(a), sqrt(1-r), sqrt(r)*cos(a)};
    }
    for (int z = 0; z < n; ++z)
        for (int x = 0; x < n; ++x)
            m[z*n+x] = measure(s, b, x, z, dirs);
    for (int z = 0; z < n; ++z)
        for (int x = 0; x < n; ++x)
            filter(m, n, x, z, rgba + 4*(z*n+x));
    return true;
}
