/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdecalproj/zdecalproj.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zdp_box box = {
    .right={1,0,0}, .up={0,1,0}, .forward={0,0,1}, .half_extent={2,1,1},
    .cos_angle_cutoff=0.2, .normal_offset=0.0001, .depth_fade=0.5
};
static const zdp_triangle quad[] = {
    {.position={{-6,-3,0},{6,-3,0},{6,3,0}}},
    {.position={{-6,-3,0},{6,3,0},{-6,3,0}}}
};
static uint64_t digest = UINT64_C(14695981039346656037);

static void hash(double x)
{
    uint64_t bits = (uint64_t)(int64_t)round(x*1e9);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static zdp_vec3 diff(zdp_vec3 a, zdp_vec3 b)
{
    return (zdp_vec3){a.x-b.x,a.y-b.y,a.z-b.z};
}

static double dot(zdp_vec3 a, zdp_vec3 b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static zdp_vec3 cross(const zdp_vertex *v)
{
    zdp_vec3 a = diff(v[1].position,v[0].position);
    zdp_vec3 b = diff(v[2].position,v[0].position);
    return (zdp_vec3){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static void check_vertex(zdp_box b, zdp_vertex v)
{
    zdp_vec3 p = diff(v.position,b.center);
    assert(fabs(dot(p,b.right)/b.half_extent[0]) <= 1+1e-6);
    assert(fabs(dot(p,b.up)/b.half_extent[1]) <= 1+1e-6);
    assert(fabs(dot(p,b.forward)/b.half_extent[2]) <= 1+1e-6);
    assert(fabs(dot(v.normal,v.normal)-1) < 1e-12);
    assert(v.u >= 0 && v.u <= 1);
    assert(v.v >= 0 && v.v <= 1);
    assert(v.alpha >= 0 && v.alpha <= 1);
    hash(v.position.x); hash(v.position.y); hash(v.position.z);
    hash(v.normal.x); hash(v.normal.y); hash(v.normal.z);
    hash(v.u); hash(v.v); hash(v.alpha);
}

static size_t run(zdp_box b, const zdp_triangle *mesh, size_t n, zdp_vertex *out)
{
    size_t count;
    assert(zdecalproj_project(&b,mesh,n,out,84,&count));
    assert(count % 3 == 0 && count <= 21*n);
    for (size_t i = 0; i < count; ++i) {
        check_vertex(b,out[i]);
        if (i%3 == 0) assert(dot(cross(out+i),b.forward) > 1e-12);
    }
    return count;
}

static void wall(void)
{
    zdp_vertex v[84];
    size_t count = run(box,quad,2,v);
    assert(count == 6);
    double area = 0;
    unsigned mask = 0;
    for (size_t i = 0; i < count; ++i) {
        if (i%3 == 0) area += cross(v+i).z/2;
        assert(v[i].u == 0 || v[i].u == 1);
        assert(v[i].v == 0 || v[i].v == 1);
        mask |= 1u << (unsigned)(2*v[i].v+v[i].u);
        assert(v[i].position.x == 4*v[i].u-2);
        assert(v[i].position.y == 2*v[i].v-1);
        assert(v[i].position.z == box.normal_offset && v[i].alpha == 1);
    }
    assert(mask == 15);
    assert(fabs(area-4*box.half_extent[0]*box.half_extent[1]) < 1e-9);
}

static void corner(void)
{
    double s = sqrt(0.5);
    zdp_box b = box;
    b.right = (zdp_vec3){s,0,-s};
    b.forward = (zdp_vec3){s,0,s};
    b.center = (zdp_vec3){2,0,2};
    b.normal_offset = 0;
    const zdp_triangle faces[] = {
        {.position={{2,-4,2},{2,4,2},{-4,0,2}}},
        {.position={{2,4,2},{2,-4,2},{2,0,-4}}},
        {.position={{2,4,2},{2,-4,2},{-4,0,2}}}
    };
    zdp_vertex v[84];
    assert(run(b,faces+2,1,v) == 0);
    size_t n = run(b,faces,3,v);
    double x = 0, z = 0;
    for (size_t i = 0; i < n; i += 3) {
        zdp_vec3 a = cross(v+i);
        x += a.x/2;
        z += a.z/2;
    }
    assert(fabs(x-2/s) < 1e-9 && fabs(z-2/s) < 1e-9);
    b.cos_angle_cutoff = 0.8;
    assert(run(b,faces,2,v) == 0);
}

static void depth(void)
{
    const zdp_triangle t = {
        .position={{-2,0,-2},{2,0,2},{0,1,0}},
        .normal={{0,0,1},{0.8,0,0.6},{0,0,1}}
    };
    zdp_box b = box;
    b.normal_offset = 0;
    zdp_vertex v[84];
    size_t n = run(b,&t,1,v);
    assert(n == 9);
    unsigned seen = 0;
    for (size_t i = 0; i < n; ++i) {
        zdp_vec3 p = v[i].position;
        if (fabs(p.z) == 1) {
            assert(v[i].alpha == 0);
            seen |= p.z > 0 ? 1u : 2u;
        }
        if (p.z == -1 && p.y == 0) {
            assert(fabs(v[i].normal.x-0.2/sqrt(0.85)) < 1e-12);
            seen |= 4;
        }
    }
    assert(seen == 7);
    zdp_triangle flat = quad[0];
    for (int i = 0; i < 3; ++i) {
        flat.position[i].z = 0.75;
        flat.normal[i] = (zdp_vec3){0.8,0,0.6};
    }
    assert(run(b,&flat,1,v) == 3);
    assert(fabs(v[0].alpha-0.25) < 1e-12);
}

static void strict_angle(void)
{
    zdp_box b = box;
    b.cos_angle_cutoff = 1.0;
    const zdp_triangle t = {
        .position={{0,0,0},{1,0,0},{0,1,0}},
        .normal={{1,0,0},{0,0,1},{1,0,0}}
    };
    zdp_vertex v[3];
    size_t count;
    assert(zdecalproj_project(&b,&t,1,v,3,&count));
    assert(count == 3);
    assert(v[0].alpha == 0.0);
    assert(v[1].alpha == 1.0);
    assert(v[2].alpha == 0.0);
}

static void tiny_face(void)
{
    zdp_box b = box;
    b.normal_offset = 0;
    for (int i = 0; i < 3; ++i) b.half_extent[i] = 1e-70;
    const zdp_triangle t = {.position={{0,0,0},{1e-90,0,0},{0,1e-90,0}}};
    zdp_vertex v[3];
    size_t n;
    assert(zdecalproj_project(&b,&t,1,v,3,&n));
    assert(n == 3 && cross(v).z > 0);
    for (size_t i = 0; i < n; ++i) check_vertex(b,v[i]);
}

static void guards(void)
{
    zdp_vertex v[42] = {{.alpha=7}};
    size_t n = 99;
    assert(!zdecalproj_project(NULL,quad,2,v,42,&n));
    assert(!zdecalproj_project(&box,NULL,2,v,42,&n));
    assert(!zdecalproj_project(&box,quad,2,NULL,42,&n));
    assert(!zdecalproj_project(&box,quad,2,v,42,NULL));
    assert(!zdecalproj_project(&box,quad,2,v,5,&n));
    assert(!zdecalproj_project(&box,quad,SIZE_MAX,v,42,&n));
    assert(!zdecalproj_project(&box,quad,2,v,SIZE_MAX,&n));
    assert(!zdecalproj_project(&box,quad,2,v,42,(size_t *)(void *)(v+1)));
    union { zdp_triangle t; zdp_vertex out[21]; } shared = {.t=quad[0]};
    assert(!zdecalproj_project(&box,&shared.t,1,shared.out,21,&n));
    assert(n == 99 && v[0].alpha == 7);
}

static void invalid(void)
{
    zdp_triangle t = quad[0];
    zdp_vertex v[84];
    size_t n;
    zdp_box b = box;
    b.up = b.right;
    assert(!zdecalproj_project(&b,&t,1,v,84,&n));
    b = box;
    b.half_extent[2] = 0;
    assert(!zdecalproj_project(&b,&t,1,v,84,&n));
    b.half_extent[2] = NAN;
    assert(!zdecalproj_project(&b,&t,1,v,84,&n));
    t.normal[2].x = NAN;
    assert(!zdecalproj_project(&box,&t,1,v,84,&n));
    t = quad[0];
    t.position[0].y = DBL_MAX;
    assert(!zdecalproj_project(&box,&t,1,v,84,&n));
    t.position[0] = t.position[1];
    assert(run(box,&t,1,v) == 0);
}

int main(void)
{
    wall();
    corner();
    depth();
    strict_angle();
    tiny_face();
    guards();
    invalid();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
