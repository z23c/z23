/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRTGI_CORNELL_H
#define ZRTGI_CORNELL_H

#include "../src/internal.h"

enum { BOX_SIDE = 32, BOX_PIXELS = BOX_SIDE * BOX_SIDE, BOX_FRAMES = 8,
       BOX_TRIANGLES = 22, LEFT_FACE = 12, RIGHT_FACE = 14 };

typedef struct {
    zrtgi_triangle triangles[BOX_TRIANGLES];
    zrtgi_bvh_node nodes[2 * BOX_TRIANGLES - 1];
    uint32_t indices[BOX_TRIANGLES];
    zrtgi_bvh bvh;
    zrtgi_surface surfaces[BOX_PIXELS];
    unsigned faces[BOX_PIXELS];
    zrtgi_reservoir histories[2][BOX_PIXELS], spatial[BOX_PIXELS];
    zrtgi_vec3 raw[BOX_PIXELS], ping[BOX_PIXELS], pong[BOX_PIXELS];
    float variance[BOX_PIXELS];
    double sum[3][BOX_PIXELS], sum2[3][BOX_PIXELS];
} cornell_workspace;

typedef struct {
    double left_red, left_green, right_red, right_green;
    double variance[3];
    uint64_t digest, rays;
    unsigned left_pixels, right_pixels;
} cornell_result;

static inline void cornell_quad(zrtgi_triangle *t, zrtgi_vec3 a, zrtgi_vec3 b,
                                zrtgi_vec3 c, zrtgi_vec3 d, zrtgi_vec3 albedo)
{
    t[0] = (zrtgi_triangle){a, b, c, albedo};
    t[1] = (zrtgi_triangle){a, c, d, albedo};
}

static inline void cornell_wall(zrtgi_triangle *t, zrtgi_vec3 a, zrtgi_vec3 b,
                                float height, zrtgi_vec3 albedo)
{
    zrtgi_vec3 up = zr_vec(0, height, 0);
    cornell_quad(t, a, b, zr_add(b, up), zr_add(a, up), albedo);
}

static inline zrtgi_light cornell_scene(zrtgi_triangle *t)
{
    zrtgi_vec3 a = zr_vec(-1, 0, 0), b = zr_vec(1, 0, 0);
    zrtgi_vec3 c = zr_vec(1, 0, 2.2f), d = zr_vec(-1, 0, 2.2f);
    zrtgi_vec3 white = zr_vec(0.75f, 0.75f, 0.75f), up = zr_vec(0, 2, 0);
    cornell_quad(t, a, b, c, d, white);
    cornell_quad(t + 2, zr_add(a, up), zr_add(b, up), zr_add(c, up), zr_add(d, up), white);
    cornell_wall(t + 4, c, d, 2, white);
    cornell_wall(t + 6, d, a, 2, zr_vec(0.78f, 0.07f, 0.045f));
    cornell_wall(t + 8, b, c, 2, zr_vec(0.07f, 0.74f, 0.055f));
    a = zr_vec(-0.48f, 0, 1.07f);
    b = zr_vec(0, 0, 0.57f);
    c = zr_vec(0.48f, 0, 1.07f);
    d = zr_vec(0, 0, 1.57f);
    up = zr_vec(0, 1.02f, 0);
    cornell_quad(t + 10, zr_add(a, up), zr_add(b, up), zr_add(c, up), zr_add(d, up), white);
    cornell_wall(t + LEFT_FACE, a, b, up.v[1], white);
    cornell_wall(t + RIGHT_FACE, b, c, up.v[1], white);
    cornell_wall(t + 16, c, d, up.v[1], white);
    cornell_wall(t + 18, d, a, up.v[1], white);
    zrtgi_light light = {zr_vec(-0.37f, 1.98f, 0.65f), zr_vec(0.74f, 0, 0),
                         zr_vec(0, 0, 0.78f), zr_vec(16, 16, 16)};
    a = light.corner;
    b = zr_add(a, light.edge_u);
    d = zr_add(a, light.edge_v);
    cornell_quad(t + 20, a, b, zr_add(b, light.edge_v), d, zr_vec(0, 0, 0));
    return light;
}

static inline bool cornell_camera(cornell_workspace *w, float scale)
{
    for (size_t i = 0; i < BOX_PIXELS; ++i) {
        float x = ((float)(i % BOX_SIDE) + 0.5f) / BOX_SIDE;
        float y = ((float)(i / BOX_SIDE) + 0.5f) / BOX_SIDE;
        zrtgi_ray ray = {zr_scale(zr_vec(0, 1.18f, -3.1f), scale),
                         zr_unit(zr_vec(0.62f*(x - 0.5f), 0.62f*(0.5f - y) - 0.05f, 1)),
                         ZRTGI_EPS, 10 * scale};
        w->surfaces[i] = (zrtgi_surface){0};
        w->faces[i] = UINT32_MAX;
        for (unsigned k = 0; k < 3; ++k) w->sum[k][i] = w->sum2[k][i] = 0;
        zrtgi_hit hit;
        zrtgi_trace_result result = zrtgi_closest(&w->bvh, &ray, &hit);
        if (result == ZRTGI_INVALID) return false;
        if (result == ZRTGI_MISS) continue;
        const zrtgi_triangle *t = &w->triangles[hit.triangle];
        zrtgi_vec3 normal = zr_unit(zr_cross(zr_sub(t->b, t->a), zr_sub(t->c, t->a)));
        if (zr_dot(normal, ray.direction) > 0) normal = zr_scale(normal, -1);
        w->surfaces[i] = (zrtgi_surface){zr_add(ray.origin, zr_scale(ray.direction, hit.t)),
                                        normal, t->albedo, hit.t * ray.direction.v[2], 0, 0};
        w->faces[i] = hit.triangle & ~1u;
    }
    return true;
}

static inline uint64_t cornell_hash(uint64_t hash, zrtgi_vec3 rgb)
{
    for (unsigned c = 0; c < 3; ++c) {
        uint32_t q = (uint32_t)(fminf(1000, rgb.v[c]) * 4096 + 0.5f);
        for (unsigned byte = 0; byte < 4; ++byte) {
            hash ^= (q >> (8 * byte)) & 255u;
            hash *= UINT64_C(1099511628211);
        }
    }
    return hash;
}

static inline void cornell_measure(cornell_workspace *w, cornell_result *r)
{
    for (size_t i = 0; i < BOX_PIXELS; ++i) {
        zrtgi_vec3 filtered = w->pong[i]; /* Three passes. */
        r->digest = cornell_hash(r->digest, filtered);
        double values[3] = {zr_luma(w->raw[i]), 0, zr_luma(filtered)};
        /* ping has the second wavelet pass, so reconstruct the unfiltered estimate. */
        const zrtgi_reservoir *s = &w->spatial[i];
        values[1] = zr_luma(zr_mul(s->sample.radiance, w->surfaces[i].albedo)) *
                    zrtgi_reservoir_weight(s);
        for (unsigned k = 0; k < 3; ++k) {
            w->sum[k][i] += values[k];
            w->sum2[k][i] += values[k] * values[k];
        }
        if (w->faces[i] == LEFT_FACE) {
            r->left_red += filtered.v[0];
            r->left_green += filtered.v[1];
        }
        if (w->faces[i] == RIGHT_FACE) {
            r->right_red += filtered.v[0];
            r->right_green += filtered.v[1];
        }
    }
}

static inline bool cornell_run(cornell_workspace *w, cornell_result *r, float scale)
{
    *r = (cornell_result){.digest = UINT64_C(14695981039346656037)};
    zrtgi_light light = cornell_scene(w->triangles);
    light.corner = zr_scale(light.corner, scale);
    light.edge_u = zr_scale(light.edge_u, scale);
    light.edge_v = zr_scale(light.edge_v, scale);
    for (unsigned i = 0; i < BOX_TRIANGLES; ++i) {
        w->triangles[i].a = zr_scale(w->triangles[i].a, scale);
        w->triangles[i].b = zr_scale(w->triangles[i].b, scale);
        w->triangles[i].c = zr_scale(w->triangles[i].c, scale);
    }
    if (!zrtgi_bvh_build(&w->bvh, w->triangles, BOX_TRIANGLES, 4, w->nodes,
                         2 * BOX_TRIANGLES - 1, w->indices, BOX_TRIANGLES) ||
        !cornell_camera(w, scale)) return false;
    for (size_t i = 0; i < BOX_PIXELS; ++i) {
        r->left_pixels += w->faces[i] == LEFT_FACE;
        r->right_pixels += w->faces[i] == RIGHT_FACE;
    }
    if (!r->left_pixels || !r->right_pixels) return false;
    for (unsigned frame = 0; frame < BOX_FRAMES; ++frame) {
        unsigned slot = frame % 2;
        zrtgi_frame f = {w->surfaces, frame ? w->surfaces : NULL,
                          frame ? w->histories[1 - slot] : NULL,
                          BOX_SIDE, BOX_SIDE, UINT64_C(0x605c8ed8fef5a9b3) + frame, 3};
        zrtgi_buffers b = {w->spatial, w->histories[slot], w->raw, w->ping, w->pong,
                            w->variance, BOX_PIXELS};
        uint64_t count;
        if (!zrtgi_trace_frame(&w->bvh, &light, &f, &b, &count)) return false;
        r->rays += count;
        cornell_measure(w, r);
    }
    r->left_red /= r->left_pixels * BOX_FRAMES;
    r->left_green /= r->left_pixels * BOX_FRAMES;
    r->right_red /= r->right_pixels * BOX_FRAMES;
    r->right_green /= r->right_pixels * BOX_FRAMES;
    for (unsigned k = 0; k < 3; ++k) {
        for (size_t i = 0; i < BOX_PIXELS; ++i) {
            double mean = w->sum[k][i] / BOX_FRAMES;
            r->variance[k] += fmax(0, w->sum2[k][i] / BOX_FRAMES - mean * mean) / BOX_PIXELS;
        }
    }
    return true;
}

static inline bool cornell_passed(const cornell_result *r)
{
    return r->left_red > r->left_green * 1.2 && r->left_red - r->left_green > 0.005 &&
           r->right_green > r->right_red * 1.2 && r->right_green - r->right_red > 0.005 &&
           r->variance[1] < r->variance[0] * 0.75 && r->variance[2] < r->variance[1] * 0.90;
}

#endif
