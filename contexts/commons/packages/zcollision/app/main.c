/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcollision/zcollision.h"

#include <stdio.h>
#include <stdint.h>

static uint64_t fnv_bytes(uint64_t h, const void *p, size_t n)
{
    const unsigned char *b = p;
    size_t i;
    for (i = 0; i < n; i++) {
        h ^= b[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static uint64_t fnv_contact(uint64_t h, struct zcol_contact c)
{
    return fnv_bytes(h, &c, sizeof c);
}

static struct zcol_vec3 at(float x, float y, float z)
{
    struct zcol_vec3 v = {0.f, 0.f, 0.f};
    v.x += x;
    v.y += y;
    v.z += z;
    return v;
}

static struct zcol_aabb make_box(float x0, float y0, float z0, float x1, float y1, float z1)
{
    struct zcol_aabb a;
    a.min = at(x0, y0, z0);
    a.max = at(x1, y1, z1);
    return a;
}

static int aabb_course(uint64_t *h)
{
    struct zcol_contact c;
    int hits = 0;
    struct zcol_aabb a = make_box(0.f, 0.f, 0.f, 1.f, 1.f, 1.f);
    if (zcol_aabb_test(a, make_box(0.5f, 0.f, 0.f, 2.f, 1.f, 1.f), &c))
        hits++;
    *h = fnv_contact(*h, c);
    if (zcol_aabb_test(a, make_box(3.f, 0.f, 0.f, 4.f, 1.f, 1.f), &c))
        hits++;
    *h = fnv_contact(*h, c);
    if (zcol_aabb_test(a, a, &c))
        hits++;
    *h = fnv_contact(*h, c);
    return hits;
}

static int sphere_course(uint64_t *h)
{
    struct zcol_contact c;
    struct zcol_sphere a, b;
    int hits = 0;
    a.center = at(0.f, 0.f, 0.f);
    a.radius = 1.f;
    b.center = at(0.f, 0.f, 0.f);
    b.radius = 1.f;
    if (zcol_sphere_test(a, b, &c))
        hits++;
    *h = fnv_contact(*h, c);
    b.center = at(4.f, 0.f, 0.f);
    if (zcol_sphere_test(a, b, &c))
        hits++;
    *h = fnv_contact(*h, c);
    b.radius = -2.f;
    if (zcol_sphere_test(a, b, &c))
        hits++;
    *h = fnv_contact(*h, c);
    return hits;
}

static int capsule_course(uint64_t *h)
{
    struct zcol_contact c;
    struct zcol_capsule a, b;
    int hits = 0;
    a.a = at(0.f, 0.f, 0.f);
    a.b = at(1.f, 0.f, 0.f);
    a.radius = 0.4f;
    b.a = at(0.f, 0.5f, 0.f);
    b.b = at(1.f, 0.5f, 0.f);
    b.radius = 0.4f;
    if (zcol_capsule_test(a, b, &c))
        hits++;
    *h = fnv_contact(*h, c);
    b.a = at(0.f, 3.f, 0.f);
    b.b = at(0.f, 4.f, 0.f);
    if (zcol_capsule_test(a, b, &c))
        hits++;
    *h = fnv_contact(*h, c);
    return hits;
}

static int obb_course(uint64_t *h)
{
    struct zcol_contact c;
    struct zcol_obb a, b;
    int hits = 0;
    const float s = 0.70710678118f;
    a.center = at(0.f, 0.f, 0.f);
    a.axes[0] = at(1.f, 0.f, 0.f);
    a.axes[1] = at(0.f, 1.f, 0.f);
    a.axes[2] = at(0.f, 0.f, 1.f);
    a.half_extents = at(1.f, 0.25f, 0.25f);
    b = a;
    b.center = at(1.2f, 0.8f, 0.f);
    b.axes[0] = at(s, s, 0.f);
    b.axes[1] = at(-s, s, 0.f);
    b.axes[2] = at(0.f, 0.f, 1.f);
    if (zcol_sat_obb(&a, &b, &c))
        hits++;
    *h = fnv_contact(*h, c);
    b.center = at(0.f, 4.f, 0.f);
    if (zcol_sat_obb(&a, &b, &c))
        hits++;
    *h = fnv_contact(*h, c);
    return hits;
}

static void cube(struct zcol_vec3 *v, float x, float h)
{
    int i;
    for (i = 0; i < 8; i++) {
        v[i].x = x + ((i & 1) ? h : -h);
        v[i].y = (i & 2) ? h : -h;
        v[i].z = (i & 4) ? h : -h;
    }
}

static int hull_course(uint64_t *h)
{
    struct zcol_vec3 ca[8], cb[8];
    struct zcol_hull a, b;
    struct zcol_contact c;
    int gjk = 0;
    int epa = 0;
    cube(ca, 0.f, 1.f);
    cube(cb, 1.25f, 1.f);
    a.verts = ca;
    a.count = 8;
    b.verts = cb;
    b.count = 8;
    if (zcol_gjk_overlap(&a, &b))
        gjk++;
    if (zcol_gjk_epa(&a, &b, &c))
        epa++;
    *h = fnv_contact(*h, c);
    cube(cb, 6.f, 1.f);
    if (zcol_gjk_overlap(&a, &b))
        gjk++;
    if (zcol_gjk_epa(&a, &b, &c))
        epa++;
    *h = fnv_contact(*h, c);
    printf("gjk %d\n", gjk);
    printf("epa %d\n", epa);
    return gjk + epa;
}

static int sweep_course(uint64_t *h)
{
    struct zcol_sweep w;
    struct zcol_sphere s;
    struct zcol_aabb box = make_box(-1.f, -1.f, -1.f, 1.f, 1.f, 1.f);
    int hits = 0;
    uint64_t hash = *h;
    s.center = at(0.f, 0.f, 5.f);
    s.radius = 0.5f;
    if (zcol_sweep_sphere_aabb(s, at(0.f, 0.f, -8.f), box, &w))
        hits++;
    hash = fnv_bytes(hash, &w, sizeof w);
    s.center = at(4.f, 4.f, 4.f);
    if (zcol_sweep_sphere_aabb(s, at(-6.f, -6.f, -6.f), box, &w))
        hits++;
    hash = fnv_bytes(hash, &w, sizeof w);
    s.center = at(0.f, 5.f, 0.f);
    if (zcol_sweep_sphere_aabb(s, at(0.f, 1.f, 0.f), box, &w))
        hits++;
    hash = fnv_bytes(hash, &w, sizeof w);
    *h = hash;
    return hits;
}

static bool advanced_course(void)
{
    struct zcol_obb wall={.axes={{.8f,.6f,0},{-.6f,.8f,0},{0,0,1}},.half_extents={.025f,2,2}};
    struct zcol_sweep hit;
    struct zcol_sphere ball={{-2,0,0},.1f};
    if (!zcol_sweep_sphere_obb(ball,at(200.f/60,0,0),&wall,&hit)) return false;
    struct zcol_obb block=wall;
    block.half_extents=at(.5f,.5f,.5f);
    block.center=at(-.416f,-.312f,0);
    struct zcol_manifold patch;
    if (!zcol_manifold_obb(&block,&wall,&patch) || patch.count!=4) return false;
    struct zcol_body base={.axes={{1,0,0},{0,1,0},{0,0,1}}}, moving=base;
    moving.inv_mass=1;
    moving.I_inv=at(1,1,1);
    moving.velocity=at(4,3,0);
    struct zcol_joint weld={.kind=ZCOL_JOINT_WELD,.break_impulse_ns=4};
    if (zcol_joint_velocity(&weld,&base,&moving,1.f/60) || !weld.broken) return false;
    struct zcol_shard shards[8];
    if (!zcol_fracture_box(&wall,20,hit.point,moving.velocity,1,8,shards)) return false;
    double mass=0;
    for (int i=0;i<8;i++) mass+=shards[i].mass;
    printf("toi %.6f contacts %u broken %d shards 8 mass %.6f\n",
           (double)hit.toi,(unsigned)patch.count,weld.broken,mass);
    return hit.toi>.552125f && hit.toi<.554125f && mass>19.99999 && mass<20.00001;
}

int main(void)
{
    uint64_t h = 14695981039346656037ULL;
    int aabb = aabb_course(&h);
    int sphere = sphere_course(&h);
    int capsule = capsule_course(&h);
    int obb = obb_course(&h);
    int sweep = sweep_course(&h);
    int hulls = hull_course(&h);
    int hits = aabb + sphere + capsule + obb + sweep + hulls;
    printf("aabb %d\n", aabb);
    printf("sphere %d\n", sphere);
    printf("capsule %d\n", capsule);
    printf("obb %d\n", obb);
    printf("sweep %d\n", sweep);
    printf("hits %d\n", hits);
    printf("fnv %016llx\n", (unsigned long long)h);
    return hits > 0 && advanced_course() ? 0 : 1;
}
