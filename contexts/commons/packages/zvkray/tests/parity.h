/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVKR_TEST_PARITY_H
#define ZVKR_TEST_PARITY_H

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "scene.h"

void prepare_scene(struct scene *s)
{
    for (uint32_t i = 0; i < CELLS; ++i) {
        float x = (float)(i % 3) * 2.0f, y = (float)(i / 3) * 2.0f;
        float xyz[] = {x,y,0, x+1,y,0, x,y+1,0, x+1,y+1,0};
        memcpy(s->xyz + i * 12, xyz, sizeof xyz);
        uint32_t v = i * 4;
        uint32_t indices[] = {v,v+1,v+2, v+1,v+3,v+2};
        memcpy(s->indices + i * 6, indices, sizeof indices);
    }
    const struct zvkr_instance instances[] = {
        {.mask = 1, .xform = {1,0,0,0, 0,1,0,0, 0,0,1,0}},
        {.mask = 2, .custom_index = 13, .sbt_record_offset = 4, .flags = ZVKR_FORCE_OPAQUE,
         .xform = {0.9f,-0.4f,0,8, 1.2f,0.3f,0,-1, 0,0,2,0.75f}},
        {.mask = 4, .custom_index = 14, .sbt_record_offset = 8,
         .xform = {-1,0,0,-4, 0,0.6f,-0.8f,2, 0,0.8f,0.6f,-1}},
        {.mask = 8, .xform = {1,0,0,0, 0,1,0,0, 0,0,1,0}},
        {.mask = 0, .xform = {1,0,0,0, 0,1,0,0, 0,0,1,4}}
    };
    memcpy(s->instances, instances, sizeof instances);
}

enum zcontract_err build_blas(struct scene *s)
{
    return zvkr_blas_build(&s->blas, s->xyz, VERTICES, s->indices, TRIANGLES,
        s->blas_nodes, 2 * TRIANGLES, s->primitives, TRIANGLES, s->blas_scratch, TRIANGLES);
}

enum zcontract_err build_tlas(struct scene *s)
{
    return zvkr_tlas_build(&s->tlas, &s->blas, 1, s->instances, INSTANCES, s->cache, INSTANCES,
        s->tlas_nodes, 2 * INSTANCES, s->order, INSTANCES, s->tlas_scratch, INSTANCES);
}

static void transform(const float m[12], const double v[3], double p[3])
{
    for (unsigned r = 0; r < 3; ++r)
        p[r] = m[4*r]*v[0] + m[4*r+1]*v[1] + m[4*r+2]*v[2] + m[4*r+3];
}

static void cross(const double a[3], const double b[3], double p[3])
{
    p[0] = a[1]*b[2] - a[2]*b[1];
    p[1] = a[2]*b[0] - a[0]*b[2];
    p[2] = a[0]*b[1] - a[1]*b[0];
}

static double dot(const double a[3], const double b[3])
{
    return a[0]*b[0] + a[1]*b[1] + a[2]*b[2];
}

static bool reference_triangle(const double points[3][3], const struct zvkr_ray *ray,
    double *t, double *u, double *v)
{
    double e1[3], e2[3], from[3], p[3], q[3];
    for (unsigned a = 0; a < 3; ++a) {
        e1[a] = points[1][a] - points[0][a];
        e2[a] = points[2][a] - points[0][a];
        from[a] = ray->origin[a] - points[0][a];
    }
    cross(ray->dir, e2, p);
    double det = dot(p, e1);
    if (det == 0.0)
        return false;
    cross(from, e1, q);
    *u = dot(p, from) / det;
    *v = dot(q, ray->dir) / det;
    *t = dot(q, e2) / det;
    return *u >= 0 && *v >= 0 && *u + *v <= 1 && *t >= ray->t_min && *t <= ray->t_max;
}

static struct zvkr_hit brute(const struct scene *s, const struct zvkr_ray *ray)
{
    struct zvkr_hit hit = {0};
    for (uint32_t instance = 0; instance < INSTANCES; ++instance) {
        if (!(s->instances[instance].mask & ray->cull_mask))
            continue;
        for (uint32_t i = 0; i < TRIANGLES; ++i) {
            double world[3][3], t, u, v;
            for (unsigned j = 0; j < 3; ++j) {
                const float *p = &s->xyz[3 * s->indices[3*i+j]];
                double local[] = {p[0], p[1], p[2]};
                transform(s->instances[instance].xform, local, world[j]);
            }
            if (reference_triangle(world, ray, &t, &u, &v) && (!hit.hit || t < hit.t))
                hit = (struct zvkr_hit){t, u, v, instance, i, true};
        }
    }
    return hit;
}

static uint32_t random_word(uint32_t *state)
{
    *state = *state * UINT32_C(1664525) + UINT32_C(1013904223);
    return *state >> 8;
}

static struct zvkr_ray make_ray(const struct scene *s, uint32_t i, uint32_t *state)
{
    uint32_t instance = random_word(state) % (INSTANCES - 1), id = random_word(state) % CELLS;
    double object[] = {
        2.0 * (id % 3) + 0.07 + (random_word(state) % 84) * 0.01,
        2.0 * (id / 3) + 0.08 + (random_word(state) % 82) * 0.01,
        s->xyz[id * 12 + 2]
    };
    if (fabs(object[0] + object[1] - (2.0 * (id % 3 + id / 3) + 1.0)) < 1e-9)
        object[1] += 0.003;
    if (i % 11 == 0)
        object[0] += 1.0;
    double aim[3];
    transform(s->instances[instance].xform, object, aim);
    struct zvkr_ray ray = {.dir = {0.17, -0.09, -1.7}, .t_min = 0.0, .t_max = 8.0,
        .cull_mask = (uint8_t)(1u << instance)};
    if (i % 7 == 0)
        ray.cull_mask = 0xff;
    if (i % 9 == 0)
        ray.cull_mask = 0x80;
    if (i % 13 == 0)
        ray.t_max = 2.0;
    for (unsigned a = 0; a < 3; ++a)
        ray.origin[a] = aim[a] - ray.dir[a] * 3.0;
    return ray;
}

static void verify_rays(const struct scene *s, const char *phase)
{
    uint32_t seed = 23, hits = 0;
    double max_error = 0;
    for (uint32_t i = 0; i < 1000; ++i) {
        struct zvkr_ray ray = make_ray(s, i, &seed);
        struct zvkr_hit expected = brute(s, &ray), actual;
        bool any;
        assert(zvkr_trace_closest(&s->tlas, &ray, &actual) == ZCONTRACT_OK);
        assert(zvkr_trace_any_hit(&s->tlas, &ray, &any) == ZCONTRACT_OK);
        assert(actual.hit == expected.hit && any == expected.hit);
        if (expected.hit) {
            ++hits;
            double error = fabs(actual.t - expected.t);
            if (error > max_error)
                max_error = error;
            assert(error <= 1e-5);
            assert(actual.instance_index == expected.instance_index);
            assert(actual.primitive_index == expected.primitive_index);
            assert(fabs(actual.u - expected.u) <= 1e-5 && fabs(actual.v - expected.v) <= 1e-5);
        }
    }
    assert(hits > 400 && hits < 1000);
    printf("%s rays=1000 hits=%u misses=%u max_t_error=%.17g blas_sah=%.12g tlas_sah=%.12g\n",
        phase, hits, 1000 - hits, max_error, s->blas.sah_cost, s->tlas.sah_cost);
}

void parity(struct scene *s)
{
    verify_rays(s, "initial");
    struct zvkr_bvh_node before[2 * TRIANGLES];
    memcpy(before, s->blas_nodes, sizeof before);
    for (unsigned v = 0; v < VERTICES; ++v)
        s->xyz[3*v+2] = 0.25f + 0.125f * (float)(v / 4);
    assert(zvkr_blas_refit(&s->blas) == ZCONTRACT_OK);
    for (uint32_t n = 0; n < s->blas.node_count; ++n) {
        assert(s->blas_nodes[n].right == before[n].right);
        assert(s->blas_nodes[n].escape == before[n].escape);
        assert(s->blas_nodes[n].start == before[n].start);
        assert(s->blas_nodes[n].count == before[n].count);
    }
    assert(s->blas.nodes[0].bounds.lo[2] == 0.25 && s->blas.nodes[0].bounds.hi[2] == 0.875);
    assert(build_tlas(s) == ZCONTRACT_OK);
    verify_rays(s, "refitted");
}
#endif
