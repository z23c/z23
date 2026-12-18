/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zbvh/zbvh.h>

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { count = 512, ray_count = 1024 };
static struct zbvh_tri scene[count];
static struct zbvh_node nodes[2 * count];
static struct zbvh_aabb boxes[count];
static uint32_t ids[count];
static struct zbvh_tree tree;

static bool prepare(void)
{
    for (uint32_t i = 0; i < count; ++i) {
        float x = 4 * (i % 32), y = 4 * (i / 32);
        scene[i] = (struct zbvh_tri){{x,y,0}, {x+4,y,0}, {x,y+4,0}, i + 100};
    }
    if (!zbvh_build_tris(&tree, nodes, 2*count, ids, count, scene, count)) return false;
    for (uint32_t i = 0; i < count; ++i) {
        struct zbvh_tri *t = &scene[i];
        float z = (float)((i * 13) % 17);
        t->v0.z = t->v1.z = t->v2.z = z;
        boxes[i] = (struct zbvh_aabb){t->v0, {t->v1.x, t->v2.y, z}};
    }
    return zbvh_refit(&tree, boxes, count);
}

/* Vertical rays against horizontal right triangles have a direct XY test. */
static struct zbvh_hit reference(struct zbvh_ray r)
{
    struct zbvh_hit result = {};
    for (uint32_t i = 0; i < count; ++i) {
        struct zbvh_vec3 p = scene[i].v0;
        float u = (r.origin.x - p.x) / 4, v = (r.origin.y - p.y) / 4;
        float t = (p.z - r.origin.z) / r.dir.z;
        if (u < 0 || v < 0 || u + v > 1) continue;
        if (t < r.t_min || t > r.t_max) continue;
        if (!result.hit || t < result.t)
            result = (struct zbvh_hit){true, t, u, v, i, scene[i].user_id};
    }
    return result;
}

static uint64_t mix(uint64_t hash, uint32_t word)
{
    for (unsigned i = 0; i < 4; ++i) {
        hash ^= word & 255u;
        hash *= UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

static uint32_t bits(float x)
{
    uint32_t word;
    static_assert(sizeof word == sizeof x);
    memcpy(&word, &x, sizeof word);
    return word;
}

static uint64_t digest(uint64_t hash, struct zbvh_hit h)
{
    hash = mix(hash, h.hit);
    hash = mix(hash, h.prim_index);
    hash = mix(hash, h.user_id);
    hash = mix(hash, bits(h.t));
    hash = mix(hash, bits(h.u));
    return mix(hash, bits(h.v));
}

#include "../tests/qualification.h"

static int verify_mesh(void)
{
    if (!prepare()) return 1;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < ray_count; ++i) {
        bool shadow = i >= count;
        struct zbvh_vec3 p = scene[i % count].v0;
        p.x += 0.5f + (i % 4);
        p.y += 0.5f + ((i / 4) % 4);
        p.z = shadow ? -1 : 20;
        struct zbvh_ray ray = {p, {-0.0f, 0, shadow ? 1 : -1}, 0, shadow ? 9 : 20};
        struct zbvh_hit h, ref = reference(ray);
        bool found = zbvh_intersect_tris(&tree, scene, count, ray, &h);
        if (found != ref.hit || zbvh_any_hit_tris(&tree, scene, count, ray) != ref.hit ||
            h.prim_index != ref.prim_index || h.user_id != ref.user_id ||
            h.t != ref.t || h.u != ref.u || h.v != ref.v) {
            fprintf(stderr, "parity failure at ray %u\n", i);
            return 1;
        }
        hash = digest(hash, h);
    }
    printf("512 triangles, 1024 rays, FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}

int main(int argc, char **argv)
{
    bool benchmark = argc > 1 && !strcmp(argv[1], "--bench");
    if (!qualify_motion(benchmark) || !qualify_wide()) return 1;
    return verify_mesh();
}
