/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "page_internal.h"

#include <float.h>

static double distance(struct zmsh_vec3 a, struct zmsh_vec3 b)
{
    double x = (double)a.x - b.x, y = (double)a.y - b.y, z = (double)a.z - b.z;
    return sqrt(x * x + y * y + z * z);
}

static bool axis_within(double a, double b, double limit)
{
    double delta = a - b;
    if (fabs(delta) != limit) return fabs(delta) < limit;
    /* Recover the exact residual of the subtraction at the inclusive boundary. */
    double virtual_b = a - delta;
    double tail = (a - (delta + virtual_b)) + (virtual_b - b);
    return delta < 0 ? tail >= 0 : tail <= 0;
}

static bool within(struct zmsh_vec3 a, struct zmsh_vec3 b, double limit)
{
    if (a.y == b.y && a.z == b.z) return axis_within(a.x, b.x, limit);
    if (a.x == b.x && a.z == b.z) return axis_within(a.y, b.y, limit);
    if (a.x == b.x && a.y == b.y) return axis_within(a.z, b.z, limit);
    return distance(a, b) * (1.0 + 8 * DBL_EPSILON) <= limit;
}

static struct zmsh_vec3 center(const struct zcp_frame *f)
{
    return (struct zmsh_vec3){ f->bounds.center[0], f->bounds.center[1], f->bounds.center[2] };
}

static unsigned position_mask(const struct zcp_frame *f)
{
    return (1u << f->bits) - 1u;
}

struct zmsh_vec3 zcp_position(const struct zcp_frame *f, uint64_t word)
{
    float xyz[3];
    unsigned mask = position_mask(f);
    for (unsigned a = 0; a < 3; ++a) {
        unsigned q = (unsigned)(word >> (f->bits * a)) & mask;
        /* Preserve both endpoints even for frames spanning very different magnitudes. */
        if (q == mask) {
            xyz[a] = f->hi[a];
        } else {
            double fraction = (double)q / mask;
            xyz[a] = (float)((1 - fraction) * f->lo[a] + fraction * f->hi[a]);
        }
    }
    return (struct zmsh_vec3){ xyz[0], xyz[1], xyz[2] };
}

/* Convert between the shared octahedral mapping's 14-bit channels and
 * the page's two 8-bit channels, with nearest-grid rounding. */
#define OCT_SCALE 16382u
#define OCT_MASK 16383u

struct zmsh_vec3 zcp_normal(const struct zcp_frame *f, uint64_t word)
{
    unsigned packed = (unsigned)(word >> (3 * f->bits));
    unsigned u = ((packed & 255u) * OCT_SCALE + 127u) / 255u;
    unsigned v = ((packed >> 8) * OCT_SCALE + 127u) / 255u;
    return zml_oct_decode(u | v << 14);
}

static unsigned pack_normal(struct zmsh_vec3 n)
{
    unsigned code = zml_oct_encode(n);
    unsigned u = ((code & OCT_MASK) * 255u + OCT_SCALE / 2u) / OCT_SCALE;
    unsigned v = ((code >> 14) * 255u + OCT_SCALE / 2u) / OCT_SCALE;
    return u | v << 8;
}

static uint64_t pack_position(const struct zcp_frame *f, struct zmsh_vec3 p)
{
    const float xyz[] = {p.x, p.y, p.z};
    unsigned mask = position_mask(f);
    uint64_t word = 0;
    for (unsigned a = 0; a < 3; ++a) {
        double extent = (double)f->hi[a] - f->lo[a];
        double q = extent > 0 ? ((double)xyz[a] - f->lo[a]) / extent * mask : 0;
        word |= (uint64_t)(q + 0.5) << (f->bits * a);
    }
    return word;
}

bool zcp_valid_word(const struct zcp_frame *f, uint64_t word)
{
    unsigned n = 3 * f->bits + 16;
    if (n < 64 && word >> n) return false;
    for (unsigned a = 0; a < 3; ++a) {
        if (f->lo[a] == f->hi[a] && ((word >> (a * f->bits)) & position_mask(f)))
            return false;
    }
    return distance(zcp_position(f, word), center(f)) <= f->bounds.radius;
}

static bool prepare_frame(const struct zcp_cluster *c, struct zcp_frame *f)
{
    *f = (struct zcp_frame){ .bounds = c->bounds, .parent_error = c->parent_error,
        .vertices = c->vertex_count, .bits = 11 };
    if (!zcp_valid_frame(f) || !zcp_valid_indices(c->indices, f->bounds.triangles, f->vertices))
        return false;
    for (unsigned i = 0; i < f->vertices; ++i) {
        struct zmsh_vec3 p = c->positions[i], n = c->normals[i];
        if (!zcp_finite3(p) || !zcp_finite3(n)) return false;
        if (n.x == 0 && n.y == 0 && n.z == 0) return false;
        const float xyz[] = {p.x, p.y, p.z};
        for (unsigned a = 0; a < 3; ++a) {
            f->lo[a] = i ? fminf(f->lo[a], xyz[a]) : xyz[a];
            f->hi[a] = i ? fmaxf(f->hi[a], xyz[a]) : xyz[a];
        }
    }
    return true;
}

static bool pack_positions(const struct zcp_cluster *c, struct zcp_frame *f,
    double max_err, uint64_t *words, double *radius)
{
    *radius = f->bounds.radius;
    for (unsigned i = 0; i < f->vertices; ++i) {
        words[i] = pack_position(f, c->positions[i]);
        struct zmsh_vec3 p = zcp_position(f, words[i]);
        if (!within(p, c->positions[i], max_err)) return false;
        *radius = fmax(*radius, distance(p, center(f)));
        *radius = fmax(*radius, distance(c->positions[i], center(f)));
    }
    return true;
}

enum zcontract_err zcp_pack_cluster(const struct zcp_cluster *c, double max_err,
    struct zcp_frame *f, uint64_t *words)
{
    if (!prepare_frame(c, f)) return ZCONTRACT_INVALID_ARG;
    double radius;
    while (!pack_positions(c, f, max_err, words, &radius)) {
        if (f->bits == 16) return ZCONTRACT_OUT_OF_RANGE;
        ++f->bits;
    }
    if (radius > FLT_MAX) return ZCONTRACT_OUT_OF_RANGE;
    f->bounds.radius = (float)radius;
    if (f->bounds.radius < radius) f->bounds.radius = nextafterf(f->bounds.radius, INFINITY);
    for (unsigned i = 0; i < f->vertices; ++i)
        words[i] |= (uint64_t)pack_normal(c->normals[i]) << (3 * f->bits);
    return ZCONTRACT_OK;
}
