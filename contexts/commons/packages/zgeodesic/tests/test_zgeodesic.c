/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgeodesic/zgeodesic.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zg_point points[5000];
static zg_triangle triangles[10000];
static zg_vertex vertices[5000];
static zg_face faces[10000];
static zg_mesh mesh;
static size_t n, m;
static uint64_t digest = UINT64_C(14695981039346656037);
static const double pi = 3.14159265358979323846264338327950288;

static void record(double x)
{
    uint64_t q = (uint64_t)(int64_t)llround(x * 1000000.0);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (q & 255)) * UINT64_C(1099511628211);
        q >>= 8;
    }
}

static void face(size_t a, size_t b, size_t c)
{
    triangles[m++] = (zg_triangle){{a, b, c}};
}

static void build(zg_mass mode)
{
    assert(zg_build(&mesh, points, n, triangles, m, vertices, 5000,
                    faces, 10000, mode));
}

static void defect(double expected)
{
    for (unsigned mode = 0; mode < 2; ++mode) {
        build((zg_mass)mode);
        double sum = 0;
        for (size_t i = 0; i < n; ++i) sum += vertices[i].curvature;
        assert(fabs(sum - expected) < 1e-11);
        record(sum);
    }
}

static double squared(size_t a, size_t b)
{
    double x = points[a].x - points[b].x;
    double y = points[a].y - points[b].y;
    double z = points[a].z - points[b].z;
    return x*x + y*y + z*z;
}

static void icosahedron(void)
{
    double g = (1 + sqrt(5.0)) / 2;
    n = m = 0;
    for (int a = -1; a <= 1; a += 2)
        for (int b = -1; b <= 1; b += 2) {
            points[n++] = (zg_point){0, a, b*g};
            points[n++] = (zg_point){a, b*g, 0};
            points[n++] = (zg_point){b*g, 0, a};
        }
    for (size_t a = 0; a < n; ++a)
        for (size_t b = a+1; b < n; ++b)
            for (size_t c = b+1; c < n; ++c)
                if (fabs(squared(a,b)-4) < 1e-12 &&
                    fabs(squared(a,c)-4) < 1e-12 &&
                    fabs(squared(b,c)-4) < 1e-12) face(a,b,c);
    assert(m == 20);
    defect(4*pi);
}

static void torus(void)
{
    const size_t u = 24, v = 16;
    n = m = 0;
    for (size_t i = 0; i < u; ++i)
        for (size_t j = 0; j < v; ++j) {
            double a = 2*pi*i/u, b = 2*pi*j/v;
            points[n++] = (zg_point){(2+cos(b))*cos(a),
                                     (2+cos(b))*sin(a), sin(b)};
        }
    for (size_t i = 0; i < u; ++i)
        for (size_t j = 0; j < v; ++j) {
            size_t a=i*v+j, b=((i+1)%u)*v+j;
            size_t c=((i+1)%u)*v+(j+1)%v, d=i*v+(j+1)%v;
            face(a,b,c); face(a,c,d);
        }
    defect(0);
}

static void grid(void)
{
    static double field[5000], out[5000];
    const size_t side = 9;
    n = m = 0;
    for (size_t y = 0; y < side; ++y)
        for (size_t x = 0; x < side; ++x)
            points[n++] = (zg_point){(double)x, (double)y, 0};
    for (size_t y = 0; y+1 < side; ++y)
        for (size_t x = 0; x+1 < side; ++x) {
            size_t a=y*side+x;
            face(a,a+1,a+side+1); face(a,a+side+1,a+side);
        }
    build(ZG_BARYCENTRIC);
    for (size_t i = 0; i < n; ++i) field[i] = 1;
    assert(zg_apply(&mesh, field, out, n));
    for (size_t i = 0; i < n; ++i) assert(fabs(out[i]) < 1e-12);
    for (size_t i = 0; i < n; ++i) field[i] = 2*points[i].x-3*points[i].y;
    assert(zg_apply(&mesh, field, out, n));
    for (size_t y = 1; y+1 < side; ++y)
        for (size_t x = 1; x+1 < side; ++x)
            assert(fabs(out[y*side+x]) < 1e-12);
}

static void rings(bool sphere)
{
    const size_t steps = 32, segments = 96;
    n = 1; m = 0;
    points[0] = (zg_point){0,0,sphere ? 1 : 0};
    for (size_t r = 1; r <= steps; ++r)
        for (size_t j = 0; j < segments; ++j) {
            double t = sphere ? pi*r/(steps+1) : (double)r/steps;
            double radius = sphere ? sin(t) : t;
            double a = 2*pi*j/segments;
            points[n++] = (zg_point){radius*cos(a), radius*sin(a),
                                     sphere ? cos(t) : 0};
        }
    for (size_t j = 0; j < segments; ++j) face(0,1+j,1+(j+1)%segments);
    for (size_t r = 1; r < steps; ++r)
        for (size_t j = 0; j < segments; ++j) {
            size_t a=1+(r-1)*segments+j, b=1+(r-1)*segments+(j+1)%segments;
            size_t c=a+segments, d=b+segments;
            face(a,c,d); face(a,d,b);
        }
    if (sphere) {
        points[n++] = (zg_point){0,0,-1};
        for (size_t j = 0; j < segments; ++j)
            face(n-1,1+(steps-1)*segments+j,1+(steps-1)*segments+(j+1)%segments);
    }
}

static void heat(bool sphere)
{
    rings(sphere);
    build(ZG_BARYCENTRIC);
    size_t source = 0;
    assert(zg_distance(&mesh, &source, 1));
    double previous = 0;
    for (size_t i = 1; i < n; ++i) {
        double exact = sphere ? acos(points[i].z) : hypot(points[i].x,points[i].y);
        double d = vertices[i].distance;
        assert(isfinite(d) && d >= 0);
        assert(fabs(d-exact)/exact < (sphere ? .05 : .04));
        if (sphere && (i-1)%96 == 0) {
            assert(d > previous);
            previous = d;
        }
        record(d);
    }
    size_t path[5000];
    size_t count = zg_path(&mesh,n-1,path,5000);
    assert(count > 0 && count <= n && path[0] == n-1 && path[count-1] == source);
}

static void nearest(bool sphere)
{
    size_t sources[2] = {n-1, 0};
    assert(zg_distance(&mesh,sources,2));
    if (sphere) {
        for (size_t i = 1; i+1 < n; ++i) {
            assert(vertices[i].owner == (points[i].z > 0 ? 0 : n-1));
            double arc = acos(fabs(points[i].z));
            assert(fabs(vertices[i].distance-arc) < .05*arc);
        }
    }
    assert(vertices[0].owner == 0 && vertices[n-1].owner == n-1);
    for (size_t i = 0; i < n; ++i)
        assert(vertices[i].owner == 0 || vertices[i].owner == n-1);
}

static void guards(void)
{
    static double values[10000];
    size_t source = 0, path[8];
    assert(!zg_build(NULL,points,n,triangles,m,vertices,5000,faces,10000,ZG_BARYCENTRIC));
    assert(!zg_build(&mesh,NULL,n,triangles,m,vertices,5000,faces,10000,ZG_BARYCENTRIC));
    assert(!zg_build(&mesh,points,n,triangles,m,vertices,n-1,faces,10000,ZG_BARYCENTRIC));
    assert(!zg_build(&mesh,points,n,triangles,m,vertices,5000,faces,m-1,ZG_BARYCENTRIC));
    double saved = points[0].x;
    points[0].x = NAN;
    assert(!zg_build(&mesh,points,n,triangles,m,vertices,5000,faces,10000,ZG_BARYCENTRIC));
    points[0].x = saved;
    size_t index = triangles[0].v[0];
    triangles[0].v[0] = n;
    assert(!zg_build(&mesh,points,n,triangles,m,vertices,5000,faces,10000,ZG_BARYCENTRIC));
    triangles[0].v[0] = triangles[0].v[1];
    assert(!zg_build(&mesh,points,n,triangles,m,vertices,5000,faces,10000,ZG_BARYCENTRIC));
    triangles[0].v[0] = index;
    build(ZG_BARYCENTRIC);
    assert(!zg_apply(NULL,values,values+1,n));
    assert(!zg_apply(&mesh,NULL,values,n));
    assert(!zg_apply(&mesh,values,values+1,n));
    assert(!zg_apply(&mesh,values,values+5000,n-1));
    values[0] = INFINITY;
    assert(!zg_apply(&mesh,values,values+5000,n));
    values[0] = 0;
    assert(!zg_distance(NULL,&source,1));
    assert(!zg_distance(&mesh,NULL,1));
    source = n;
    assert(!zg_distance(&mesh,&source,1));
    assert(zg_path(NULL,0,path,8) == 0);
    assert(zg_path(&mesh,n,path,8) == 0);
    assert(zg_path(&mesh,0,NULL,8) == 0);
    assert(zg_path(&mesh,0,path,0) == 0);
}

static void element(void)
{
    points[0] = (zg_point){0,0,0};
    points[1] = (zg_point){1,0,0};
    points[2] = (zg_point){0,1,0};
    n = 3; m = 0;
    face(0,1,2);
    build(ZG_BARYCENTRIC);
    for (size_t i = 0; i < n; ++i) assert(fabs(vertices[i].mass-1.0/6) < 1e-15);
    build(ZG_VORONOI);
    assert(vertices[0].mass == .25);
    assert(vertices[1].mass == .125 && vertices[2].mass == .125);
    double turning = 0;
    for (size_t i = 0; i < n; ++i) turning += vertices[i].curvature-pi;
    assert(fabs(turning-2*pi) < 1e-14);
    double h = (2+sqrt(2.0))/3;
    assert(fabs(mesh.time-h*h) < 1e-14);
    double x[] = {1,0,0}, y[3];
    assert(zg_apply(&mesh,x,y,3));
    assert(y[0] == 1 && y[1] == -.5 && y[2] == -.5);
    points[2] = (zg_point){-1,1,0};
    build(ZG_VORONOI);
    assert(vertices[0].mass == .25 && vertices[1].mass == .125);
    double a[] = {1,2,3}, b[] = {3,2,0}, la[3], lb[3];
    assert(zg_apply(&mesh,a,la,3) && zg_apply(&mesh,b,lb,3));
    double energy = 0, skew = 0;
    for (size_t i = 0; i < n; ++i) {
        energy += a[i]*la[i];
        skew += b[i]*la[i]-a[i]*lb[i];
    }
    assert(energy > 0 && fabs(skew) < 1e-14);
    points[2] = (zg_point){2,0,0};
    assert(!zg_build(&mesh,points,n,triangles,m,vertices,n,faces,m,ZG_VORONOI));
}

int main(void)
{
    element(); icosahedron(); torus(); grid();
    heat(false); nearest(false);
    heat(true); nearest(true);
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
