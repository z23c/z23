/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmesher/zmesher.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef zmsh_point P;
typedef zmsh_tri T;
typedef zmsh_point3 Q;
static uint64_t digest = UINT64_C(14695981039346656037);
static void record(uint64_t x) {
    for (int i = 0; i < 8; i++) {
        digest ^= x & 255;
        digest *= UINT64_C(1099511628211);
        x >>= 8;
    }
}
static zmsh_tri_metrics measure(const P *p, T t) {
    zmsh_tri_metrics q;
    assert(zmsh_tri_quality(p[t.v[0]], p[t.v[1]], p[t.v[2]], &q));
    assert(q.signed_area_m2 > 0);
    for (int j = 0; j < 3; j++)
        record(t.v[j]);
    record(llround(q.signed_area_m2 * 1e10));
    return q;
}
// Independently construct the circumcenter and compare squared distances.
static double distance2(P a, P b) { return (a.x - b.x) * (a.x - b.x) + (a.y - b.y) * (a.y - b.y); }
static void empty_circle(const P *p, T t) {
    P a = p[t.v[0]], b = p[t.v[1]], c = p[t.v[2]];
    double u = distance2(b, a), v = distance2(c, a);
    double det = 2 * ((b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x));
    P center = {a.x + (u * (c.y - a.y) - v * (b.y - a.y)) / det,
                a.y + (v * (b.x - a.x) - u * (c.x - a.x)) / det};
    for (int i = 0; i < 25; i++)
        assert(distance2(center, a) - distance2(center, p[i]) < 1e-10);
}
static void grid(void) {
    P p[25];
    T t[32];
    zmsh_work w[51];
    for (int i = 0; i < 25; i++) {
        int x = i % 5, y = i / 5;
        p[i] = (P){x, y};
        if (x && x < 4 && y && y < 4) {
            p[i].x += 0.013 * (i % 7 - 3);
            p[i].y += 0.017 * (i % 9 - 4);
        }
    }
    assert(zmsh_delaunay_2d(p, 25, t, 32, w, 51) == 32);
    double area = 0;
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 3; j++)
            assert(t[i].v[j] < 25);
        area += measure(p, t[i]).signed_area_m2;
        empty_circle(p, t[i]);
    }
    assert(fabs(area - 16) < 1e-12);
    assert(!zmsh_delaunay_2d(p, 25, t, 31, w, 51));
    assert(!memcmp(t, (T[31]){0}, 31 * sizeof *t));
    assert(!zmsh_delaunay_2d(p, 25, t, 32, w, 50));
}
static const T fan[] = {{{0, 1, 4}}, {{1, 2, 4}}, {{2, 3, 4}}, {{3, 0, 4}}};
static void smooth(void) {
    P p[] = {{0, 0}, {2, 0}, {2, 2}, {0, 2}, {0.2, 0.5}}, out[5];
    zmsh_tri_metrics q;
    assert(zmsh_tri_quality(p[0], p[1], (P){1, sqrt(3)}, &q));
    assert(fabs(q.aspect_ratio - 1) < 1e-10);
    assert(fabs(q.min_angle_rad - acos(-1) / 3) < 1e-12);
    assert(fabs(q.max_angle_rad - q.min_angle_rad) < 1e-12);
    zmsh_mesh m = {p, 5, fan, 4};
    assert(zmsh_laplacian_smooth(m, out, 5));
    assert(!memcmp(p, out, 4 * sizeof *p));
    double before = 4, after = 4;
    for (int i = 0; i < 4; i++) {
        before = fmin(before, measure(p, fan[i]).min_angle_rad);
        after = fmin(after, measure(out, fan[i]).min_angle_rad);
    }
    assert(after > before);
    assert(!zmsh_laplacian_smooth(m, out, 4));
    // The mean lies outside the kernel of this concave fan.
    P concave[] = {{0, 0}, {5, 0}, {1, 1}, {0, 5}, {0.5, 0.5}};
    assert(zmsh_laplacian_smooth((zmsh_mesh){concave, 5, fan, 4}, out, 5));
    assert(!memcmp(out, concave, sizeof out));
}
static void refine(void) {
    P box[] = {{0, 0}, {2, 0}, {2, 2}, {0, 2}}, p[13];
    T faces[] = {{{0, 1, 2}}, {{0, 2, 3}}}, t[16];
    zmsh_mesh m = {box, 4, faces, 2};
    size_t n, k;
    assert(zmsh_refine_max_area(m, 0.25, p, 13, &n, t, 16, &k));
    assert(n == 13 && k == 16);
    double area = 0;
    for (size_t i = 0; i < k; i++) {
        double a = measure(p, t[i]).signed_area_m2;
        assert(a <= 0.25);
        area += a;
    }
    assert(fabs(area - 4) < 1e-12);
    assert(!zmsh_refine_max_area(m, 0.25, p, 12, &n, t, 16, &k));
    assert(n == 0 && k == 0);
    assert(!memcmp(t, (T[16]){0}, sizeof t));
    assert(!zmsh_refine_max_area(m, 0.25, p, 13, &n, t, 15, &k));
    assert(!memcmp(p, (P[13]){0}, sizeof p));
    assert(!zmsh_refine_max_area(m, NAN, p, 13, &n, t, 16, &k));
}
static void cube(void) {
    Q p[] = {{0, 0, 0}, {1, 0, 0}, {1, 1, 0}, {0, 1, 0},
             {0, 0, 1}, {1, 0, 1}, {1, 1, 1}, {0, 1, 1}};
    zmsh_tet t[6];
    zmsh_tet_metrics q;
    assert(zmsh_hex_to_tets(p, 8, t, 6) == 6);
    double volume = 0;
    for (int i = 0; i < 6; i++) {
        size_t *v = t[i].v;
        assert(zmsh_tet_quality(p[v[0]], p[v[1]], p[v[2]], p[v[3]], &q));
        assert(q.signed_volume_m3 > 0);
        volume += q.signed_volume_m3;
        record(llround(q.radius_ratio * 1e10));
        assert(!zmsh_tet_quality(p[v[0]], p[v[2]], p[v[1]], p[v[3]], &q));
        assert(q.signed_volume_m3 == 0);
    }
    assert(fabs(volume - 1) < 1e-12);
    assert(zmsh_tet_quality(p[0], p[5], p[2], p[7], &q));
    assert(fabs(q.radius_ratio - 1) < 1e-12);
    assert(fabs(q.min_dihedral_rad - acos(1.0 / 3)) < 1e-12);
    assert(!zmsh_hex_to_tets(p, 8, t, 5));
    p[5].x = INFINITY;
    assert(!zmsh_hex_to_tets(p, 8, t, 6));
    assert(!memcmp(t, (zmsh_tet[6]){0}, sizeof t));
}
static void skew_hex(void) {
    Q p[] = {{0, 0, 0}, {2, 0, 0}, {2, 3, 0}, {0, 3, 0},
             {1, 0, 4}, {3, 0, 4}, {3, 3, 4}, {1, 3, 4}};
    zmsh_tet t[6];
    assert(zmsh_hex_to_tets(p, 8, t, 6) == 6);
    double volume = 0;
    for (int i = 0; i < 6; i++) {
        size_t *v = t[i].v;
        zmsh_tet_metrics q;
        assert(zmsh_tet_quality(p[v[0]], p[v[1]], p[v[2]], p[v[3]], &q));
        volume += q.signed_volume_m3;
    }
    assert(fabs(volume - 24) < 1e-12);
}
static void invalid(void) {
    P p[] = {{0, 0}, {1, 0}, {2, 0}, {3, 0}};
    T t[4];
    zmsh_work w[9];
    zmsh_tri_metrics q;
    assert(!zmsh_delaunay_2d(p, 4, t, 4, w, 9));
    assert(!zmsh_tri_quality(p[0], p[1], p[2], &q));
    assert(q.aspect_ratio == 0);
    p[2].y = 1;
    p[3] = p[0];
    assert(!zmsh_delaunay_2d(p, 4, t, 4, w, 9));
    p[3].x = NAN;
    assert(!zmsh_delaunay_2d(p, 4, t, 4, w, 9));
    p[3].x = INFINITY;
    assert(!zmsh_delaunay_2d(p, 4, t, 4, w, 9));
}
int main(void) {
    grid();
    smooth();
    refine();
    cube();
    skew_hex();
    invalid();
    printf("zmesher FNV-1a-64 %016" PRIx64 "\n", digest);
}
