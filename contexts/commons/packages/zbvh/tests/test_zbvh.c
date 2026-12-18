/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zbvh/zbvh.h>

#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { size = 320, samples = 640 };
static struct zbvh_tri tris[size];
static struct zbvh_aabb boxes[size];
static struct zbvh_node nodes[2 * size];
static uint32_t ids[size];
static struct zbvh_tree tree;
static uint32_t seed = 190;

static float random_coord(void)
{
    seed = seed * 1664525u + 1013904223u;
    return (float)(seed >> 26) - 32;
}

static struct zbvh_vec3 point(void)
{
    float x = random_coord();
    float y = random_coord();
    float z = random_coord();
    return (struct zbvh_vec3){x, y, z};
}

static struct zbvh_vec3 edge(struct zbvh_vec3 a, struct zbvh_vec3 b)
{
    return (struct zbvh_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

/* Cramer's rule on the small integral scene. Compare signed numerators
   before division so boundaries and ties are independent of rounding. */
static long double det(struct zbvh_vec3 a, struct zbvh_vec3 b, struct zbvh_vec3 c)
{
    return (long double)a.x * (b.y*c.z - b.z*c.y)
         + (long double)a.y * (b.z*c.x - b.x*c.z)
         + (long double)a.z * (b.x*c.y - b.y*c.x);
}

static struct zbvh_hit brute(struct zbvh_ray ray)
{
    struct zbvh_hit hit = {};
    long double best = ray.t_max;
    for (uint32_t i = 0; i < size; ++i) {
        struct zbvh_vec3 a = edge(tris[i].v1, tris[i].v0);
        struct zbvh_vec3 b = edge(tris[i].v2, tris[i].v0);
        struct zbvh_vec3 s = edge(ray.origin, tris[i].v0);
        long double d = det(a, b, ray.dir);
        if (!d) continue;
        long double u = det(s, b, ray.dir), v = det(a, s, ray.dir);
        if (u*d < 0 || v*d < 0 || (u + v)*d > d*d) continue;
        long double t = -det(a, b, s) / d;
        if (t < ray.t_min || t > best || (hit.hit && t == best)) continue;
        best = t;
        hit = (struct zbvh_hit){true, (float)t, (float)(u/d), (float)(v/d), i, tris[i].user_id};
    }
    return hit;
}

static struct zbvh_aabb bounds(struct zbvh_tri t)
{
    struct zbvh_vec3 a = t.v0, b = t.v1, c = t.v2;
    return (struct zbvh_aabb){
        {fminf(a.x, fminf(b.x,c.x)), fminf(a.y, fminf(b.y,c.y)), fminf(a.z, fminf(b.z,c.z))},
        {fmaxf(a.x, fmaxf(b.x,c.x)), fmaxf(a.y, fmaxf(b.y,c.y)), fmaxf(a.z, fmaxf(b.z,c.z))}
    };
}

static bool touches(struct zbvh_aabb a, struct zbvh_aabb b)
{
    return a.min.x <= b.max.x && a.max.x >= b.min.x &&
           a.min.y <= b.max.y && a.max.y >= b.min.y &&
           a.min.z <= b.max.z && a.max.z >= b.min.z;
}

static void check_box(struct zbvh_aabb q)
{
    bool wanted[size];
    uint32_t found[size], total = 0;
    for (unsigned i = 0; i < size; ++i) {
        wanted[i] = touches(boxes[i], q);
        total += wanted[i];
    }
    assert(zbvh_query_aabb(&tree, boxes, size, q, NULL, 0) == total);
    assert(zbvh_query_aabb(&tree, boxes, size, q, found, size) == total);
    for (unsigned i = 0; i < total; ++i) {
        assert(found[i] < size && wanted[found[i]]);
        wanted[found[i]] = false;
    }
    uint32_t small[3] = {0, 0, UINT32_MAX};
    assert(zbvh_query_aabb(&tree, boxes, size, q, small, 2) == total);
    assert(small[2] == UINT32_MAX);
    for (unsigned i = 0; i < total && i < 2; ++i) assert(small[i] == found[i]);
}

static void compare(void)
{
    struct zbvh_ray rays[samples];
    struct zbvh_hit hits[samples];
    for (unsigned i = 0; i < samples; ++i) {
        struct zbvh_vec3 o = point(), d = point();
        if (i % 3 == 0) d = (struct zbvh_vec3){-0.0f, 0, 1};
        rays[i] = (struct zbvh_ray){o, d, 0, 128};
        check_box((struct zbvh_aabb){o, {o.x + 3, o.y + 2, o.z + 1}});
    }
    assert(zbvh_intersect_tris_batch(&tree, tris, size, rays, hits, samples));
    unsigned successes = 0;
    for (unsigned i = 0; i < samples; ++i) {
        struct zbvh_hit h, ref = brute(rays[i]);
        assert(zbvh_intersect_tris(&tree, tris, size, rays[i], &h) == ref.hit);
        assert(zbvh_any_hit_tris(&tree, tris, size, rays[i]) == ref.hit);
        assert(memcmp(&hits[i], &h, sizeof h) == 0);
        assert(h.hit == ref.hit && h.t == ref.t && h.u == ref.u && h.v == ref.v);
        assert(h.prim_index == ref.prim_index && h.user_id == ref.user_id);
        successes += h.hit;
    }
    assert(successes > 0 && successes < samples);
}

static void scene(void)
{
    for (unsigned i = 0; i < size; ++i) {
        struct zbvh_vec3 a = point(), b = point(), c = point();
        tris[i] = (struct zbvh_tri){a, b, c, 1234 + i};
        boxes[i] = bounds(tris[i]);
    }
    assert(zbvh_build_tris(&tree, nodes, 2*size, ids, size, tris, size));
    assert(tree.node_count > 1 && tree.node_count < 2*size);
    compare();
    struct zbvh_node old[2*size];
    uint32_t order[size], used = tree.node_count;
    memcpy(old, nodes, sizeof old);
    memcpy(order, ids, sizeof order);
    for (unsigned i = 0; i < size; ++i) {
        float delta = random_coord() + 24;
        tris[i].v0.x += delta;
        tris[i].v1.x += delta;
        tris[i].v2.x += delta;
        boxes[i] = bounds(tris[i]);
    }
    boxes[size - 1].min.z = NAN;
    assert(!zbvh_refit(&tree, boxes, size));
    assert(memcmp(old, nodes, sizeof old) == 0);
    boxes[size - 1] = bounds(tris[size - 1]);
    assert(zbvh_refit(&tree, boxes, size));
    assert(tree.node_count == used && memcmp(order, ids, sizeof order) == 0);
    for (unsigned i = 0; i < used; ++i) {
        assert(nodes[i].left_or_first == old[i].left_or_first);
        assert(nodes[i].count == old[i].count);
    }
    compare();
    assert(zbvh_build(&tree, nodes, 2*size, ids, size, boxes, size));
    compare();
}

static void miss(struct zbvh_ray ray)
{
    struct zbvh_hit h, batch;
    unsigned char zero[sizeof h] = {};
    memset(&h, 255, sizeof h);
    assert(!zbvh_intersect_tris(&tree, tris, 1, ray, &h));
    assert(!zbvh_any_hit_tris(&tree, tris, 1, ray));
    assert(zbvh_intersect_tris_batch(&tree, tris, 1, &ray, &batch, 1));
    assert(!memcmp(&h, zero, sizeof h) && !memcmp(&h, &batch, sizeof h));
}

static void boundaries(void)
{
    tris[0] = (struct zbvh_tri){{0,0,1}, {1,0,1}, {0,1,1}, 7};
    assert(zbvh_build_tris(&tree, nodes, 2, ids, 1, tris, 1));
    struct zbvh_hit h;
    struct zbvh_ray r = {{0.5f,0.5f,0}, {-0.0f,0,1}, 1, 1};
    assert(zbvh_intersect_tris(&tree, tris, 1, r, &h));
    assert(h.t == 1 && h.u == 0.5f && h.v == 0.5f && h.user_id == 7);
    r.origin.x = nextafterf(0.5f, 1);
    miss(r);
    r.origin = (struct zbvh_vec3){0,0,0};
    assert(zbvh_any_hit_tris(&tree, tris, 1, r));
    r.t_min = 2;
    miss(r);
    r.t_min = 0;
    r.dir.z = -1;
    miss(r);
    r.dir.z = 0;
    miss(r);
    r.dir.z = NAN;
    miss(r);
    r.dir.z = 1;
    r.t_max = INFINITY;
    miss(r);
    r.t_max = 1;
    r.origin.y = NAN;
    miss(r);
    r.origin.y = 0;
    tris[0].v2 = tris[0].v1;
    assert(zbvh_build_tris(&tree, nodes, 2, ids, 1, tris, 1));
    miss(r);
    tris[0].v1.x = FLT_MIN;
    tris[0].v2 = (struct zbvh_vec3){0,FLT_MIN,1};
    tris[1] = tris[0];
    assert(zbvh_build_tris(&tree, nodes, 4, ids, 2, tris, 2));
    assert(zbvh_intersect_tris(&tree, tris, 2, r, &h) && h.prim_index == 0);
}

static void invalid_inputs(void)
{
    struct zbvh_aabb b = {};
    struct zbvh_hit h;
    assert(zbvh_build(&tree, NULL, 0, NULL, 0, NULL, 0));
    assert(zbvh_refit(&tree, NULL, 0));
    assert(!zbvh_intersect_tris(&tree, NULL, 0, (struct zbvh_ray){}, &h));
    assert(!zbvh_query_aabb(&tree, NULL, 0, b, NULL, 0));
    assert(zbvh_build(&tree, nodes, 2, ids, 1, &b, 1));
    assert(zbvh_query_aabb(&tree, &b, 1, b, NULL, 0) == 1);
    assert(!zbvh_refit(&tree, &b, 0));
    assert(!zbvh_build(&tree, nodes, 1, ids, 1, &b, 1));
    assert(!tree.nodes && !tree.prim_indices && !tree.node_count && !tree.prim_count);
    assert(!zbvh_build(&tree, nodes, 2, ids, 0, &b, 1));
    assert(!zbvh_build(&tree, nodes, UINT32_MAX, ids, UINT32_MAX, &b, UINT32_MAX));
    b.min.y = 1;
    assert(!zbvh_build(&tree, nodes, 2, ids, 1, &b, 1));
    b.min.y = -INFINITY;
    assert(!zbvh_build(&tree, nodes, 2, ids, 1, &b, 1));
    tris[0].v2.z = NAN;
    assert(!zbvh_build_tris(&tree, nodes, 2, ids, 1, tris, 1));
}

/* Each split peels off the furthest plane. Visiting the lower child
   first keeps every ancestor's other child pending at maximum depth. */
static void depth_limit(void)
{
    enum { planes = 68 };
    for (int i = 0; i < planes; ++i) {
        float x = ldexpf(1 + i / 128.0f, 4*i - 144);
        tris[i] = (struct zbvh_tri){{x,0,0}, {x,FLT_MIN,0}, {x,0,FLT_MIN}, (uint32_t)i};
        boxes[i] = bounds(tris[i]);
    }
    assert(zbvh_build_tris(&tree, nodes, 2*planes, ids, planes, tris, planes));
    uint32_t index = 0;
    for (unsigned depth = 0; depth < 63; ++depth) {
        assert(nodes[index].count == 0);
        index = nodes[index].left_or_first;
    }
    assert(nodes[index].count == planes - 63);
    struct zbvh_aabb all = {{0,0,0}, {FLT_MAX,1,1}};
    assert(zbvh_query_aabb(&tree, boxes, planes, all, NULL, 0) == planes);
    struct zbvh_ray ray = {{0,0,0}, {1,0,0}, 0, FLT_MAX};
    struct zbvh_hit h;
    assert(zbvh_intersect_tris(&tree, tris, planes, ray, &h));
    assert(h.prim_index == 0 && h.t == tris[0].v0.x);
}

#include "qualification.h"
static void volume_queries(void)
{
    struct zbvh_dyn_tree t;
    struct zbvh_dyn_node storage[3];
    struct zbvh_aabb b = {{0,0,0},{1,1,1}};
    assert(zbvh_dyn_init(&t, storage, 3, 2));
    int32_t a = zbvh_dyn_insert(&t,b,9);
    b.min.x = 2;
    b.max.x = 3;
    int32_t c = zbvh_dyn_insert(&t,b,2);
    assert(a >= 0 && c >= 0 && zbvh_dyn_insert(&t,b,3) == -1);
    assert(zbvh_dyn_query_pairs(&t,NULL,0) == 0);
    struct zbvh_sphere spheres[] = {{{1,1,1},1},{{3,0,0},0}};
    uint32_t out[2], totals[2];
    assert(zbvh_dyn_query_sphere_batch(&t,spheres,2,out,1,totals));
    assert(totals[0] == 2 && totals[1] == 1 && out[1] == 2);
    struct zbvh_frustum f[] = {view,view};
    f[1].planes[0].offset = -2;
    f[1].planes[2].offset = 0;
    assert(zbvh_dyn_query_frustum_batch(&t,f,2,out,1,totals));
    assert(totals[0] == 0 && totals[1] == 1 && out[1] == 2);
    b.min.x = 1;
    assert(zbvh_dyn_move(&t,c,b) && zbvh_dyn_query_pairs(&t,NULL,0) == 1);
    assert(zbvh_dyn_remove(&t,a) && !zbvh_dyn_remove(&t,a));
    assert(zbvh_dyn_remove(&t,c) && t.root == -1);
}

static void deform(void)
{
    enum { n = 512 };
    struct zbvh_node mesh[2*n], saved[2*n];
    struct zbvh_aabb updated[n];
    struct zbvh_tri faces[n];
    struct zbvh_tree t;
    uint32_t order[n], prior[n];
    for (unsigned i = 0; i < n; ++i) {
        float x = (i%32)*2, y = (i/32)*2;
        faces[i] = (struct zbvh_tri){{x,y,0},{x+1,y,0},{x,y+1,0},i};
    }
    assert(zbvh_build_tris(&t,mesh,2*n,order,n,faces,n));
    memcpy(prior,order,sizeof prior);
    double before = zbvh_sah_cost(&t);
    for (unsigned i = 0; i < n; ++i) {
        faces[i].v1.z = 1 + i%13;
        faces[i].v2.z = 1 + i%7;
        updated[i] = bounds(faces[i]);
    }
    assert(zbvh_refit(&t,updated,n));
    double cost = zbvh_sah_cost(&t);
    assert(isfinite(cost) && cost > before);
    for (unsigned i = 0; i < t.node_count; ++i) {
        for (unsigned k = 0; k < 3; ++k) {
            assert(isfinite(mesh[i].min[k]));
            assert(isfinite(mesh[i].max[k]));
        }
    }
    memcpy(saved,mesh,t.node_count*sizeof *mesh);
    assert(zbvh_refit(&t,updated,n));
    assert(!memcmp(saved,mesh,t.node_count*sizeof *mesh));
    assert(!memcmp(prior,order,sizeof prior) && zbvh_sah_cost(&t) == cost);
    for (unsigned i = 0; i < n; ++i) {
        struct zbvh_ray r = {faces[i].v0,{0,0,1},0,20};
        r.origin.x += 0.25f;
        r.origin.y += 0.25f;
        struct zbvh_hit h;
        assert(zbvh_intersect_tris(&t,faces,n,r,&h));
        assert(h.prim_index == i && h.u == 0.25f && h.v == 0.25f);
        assert(h.t == (faces[i].v1.z + faces[i].v2.z)*0.25f);
    }
}


int main(void)
{
    invalid_inputs();
    boundaries();
    depth_limit();
    scene();
    volume_queries();
    deform();
    if (!qualify_motion(false) || !qualify_wide()) return 1;
    puts("zbvh parity passed");
    return 0;
}
