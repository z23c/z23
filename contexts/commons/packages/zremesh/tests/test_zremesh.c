/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <stdio.h>
#include "../src/internal.h"

static const zr_mesh square = {.vertices = 9,
                               .faces = 8,
                               .p = {{0, 0, 0},
                                     {.5, 0, 0},
                                     {1, 0, 0},
                                     {1, .5, 0},
                                     {1, 1, 0},
                                     {.5, 1, 0},
                                     {0, 1, 0},
                                     {0, .5, 0},
                                     {.04, .12, 0}},
                               .f = {{{0, 1, 8}},
                                     {{1, 2, 8}},
                                     {{2, 3, 8}},
                                     {{3, 4, 8}},
                                     {{4, 5, 8}},
                                     {{5, 6, 8}},
                                     {{6, 7, 8}},
                                     {{7, 0, 8}}}};

static const zr_mesh oct = {
    .vertices = 6,
    .faces = 8,
    .p = {{1, 0, 0}, {0, 1, 0}, {-1, 0, 0}, {0, -1, 0}, {.85, .05, .25}, {0, 0, -1}},
    .f = {{{0, 1, 4}},
          {{1, 2, 4}},
          {{2, 3, 4}},
          {{3, 0, 4}},
          {{1, 0, 5}},
          {{2, 1, 5}},
          {{3, 2, 5}},
          {{0, 3, 5}}}};

static uint64_t improve(const zr_mesh *m, double target, int chi)
{
    zr_mesh out;
    zr_quality a, b;
    assert(zremesh(m, &out, &a, target, 0, 0) == ZR_OK);
    assert(zremesh(m, &out, &b, target, 8, .5) == ZR_OK);
    assert(a.euler == chi && b.euler == chi);
    assert((int)out.vertices - (int)b.edges + (int)out.faces == chi);
    assert(b.boundary == (chi == 1 ? 8u : 0u));
    assert(b.min_angle_rad > .75 && b.min_angle_rad > 4 * a.min_angle_rad);
    assert(b.longest - b.shortest < .15 * (a.longest - a.shortest));
    assert(b.shortest >= .8 * target && b.longest <= 4 * target / 3);
    assert(b.splits && b.collapses && b.moves);
    if (chi == 1)
        assert(b.flips);
    for (unsigned i = 0; i < out.faces; i++) {
        vec n = normal(&out, out.f[i]);
        assert(norm(n) > 1e-6);
        assert((chi == 1 ? n.z : dot(n, out.p[out.f[i].v[0]])) > 0);
    }
    if (chi == 1)
        for (unsigned i = 0; i < out.vertices; i++)
            assert(fabs(out.p[i].z) < 1e-12);
    zr_quality again;
    assert(zremesh(m, &out, &again, target, 8, .5) == ZR_OK);
    assert(again.digest == b.digest && a.digest != b.digest);
    return b.digest;
}

static void link_test(void)
{
    zr_mesh tetra = {.vertices = 4,
                     .faces = 4,
                     .p = {{0, 0, 0}, {.1, 0, 0}, {0, 1, 0}, {0, 0, 1}},
                     .f = {{{0, 2, 1}}, {{0, 1, 3}}, {{0, 3, 2}}, {{1, 2, 3}}}},
            out;
    zr_quality q;
    assert(zremesh(&tetra, &out, &q, 1.1, 1, 0) == ZR_OK);
    assert(q.shortest == .1 && !q.collapses && q.euler == 2 && out.faces == 4);
}

static void constraints(void)
{
    zr_mesh m = {.vertices = 5,
                 .faces = 4,
                 .p = {{0, 0, 0}, {1, 0, 0}, {1, 1, 0}, {0, 1, 0}, {.48, .5, 0}},
                 .f = {{{0, 1, 4}}, {{1, 2, 4}}, {{2, 3, 4}}, {{3, 0, 4}}}},
            out;
    zr_quality q;
    assert(zremesh(&m, &out, &q, .8, 1, .5) == ZR_OK);
    assert(!q.splits && !q.collapses && q.moves == 1);
    assert(fabs(out.p[4].x - .49) < 1e-12 && out.p[4].z == 0);
    m.sharp = 1;
    m.feature[0] = (zr_pair){0, 4};
    assert(zremesh(&m, &out, &q, .8, 1, .5) == ZR_OK);
    assert(!q.moves && out.p[4].x == .48);
    m = (zr_mesh){.vertices = 4,
                  .faces = 2,
                  .sharp = 1,
                  .p = {{0, 0, 0}, {1, 0, 0}, {1, 1, 0}, {0, 1, 0}},
                  .f = {{{0, 1, 2}}, {{2, 3, 0}}},
                  .feature = {{0, 2}}};
    assert(zremesh(&m, &out, &q, 1, 1, 1) == ZR_OK);
    assert(out.sharp == 2 && q.splits == 1 && !q.collapses && !q.moves);
    assert(out.p[4].x == .5 && out.p[4].y == .5 && q.boundary == 4);
}

static void guards(void)
{
    zr_mesh m = {}, out = {.vertices = 42};
    zr_quality q = {.edges = 99};
    assert(zremesh(NULL, &out, &q, 1, 1, 0) == ZR_INVALID);
    assert(zremesh(&square, NULL, &q, 1, 1, 0) == ZR_INVALID);
    assert(zremesh(&square, &out, NULL, 1, 1, 0) == ZR_INVALID);
    assert(zremesh(&m, &out, &q, 1, 1, 0) == ZR_INVALID);
    m = square;
    assert(zremesh(&m, &m, &q, 1, 1, 0) == ZR_INVALID);
    assert(zremesh(&m, &out, (zr_quality *)(void *)&out.p[1], 1, 1, 0) == ZR_INVALID);
    assert(zremesh(&m, &out, &q, 0, 1, 0) == ZR_INVALID);
    assert(zremesh(&m, &out, &q, NAN, 1, 0) == ZR_INVALID);
    assert(zremesh(&m, &out, &q, 1, 1, NAN) == ZR_INVALID);
    assert(zremesh(&m, &out, &q, DBL_MAX, 1, 0) == ZR_INVALID);
    assert(zremesh(&m, &out, &q, 1e-5, 1, 0) == ZR_CAPACITY);
    m.p[0].x = NAN;
    assert(zremesh(&m, &out, &q, 1, 1, 0) == ZR_INVALID);
    m.p[0].x = DBL_MAX;
    assert(zremesh(&m, &out, &q, 1, 1, 0) == ZR_INVALID);
    m.vertices = ZR_VERTICES + 1;
    assert(zremesh(&m, &out, &q, 1, 1, 0) == ZR_INVALID);
    assert(out.vertices == 42 && q.edges == 99);
}

static void invalid_faces(void)
{
    zr_mesh m = square, out;
    zr_quality q;
    m.f[m.faces++] = (zr_face){{1, 8, 5}};
    assert(zremesh(&m, &out, &q, 1, 1, 0) == ZR_INVALID);
    m = square;
    m.faces = 2;
    m.vertices = 5;
    m.f[0] = (zr_face){{0, 1, 3}};
    m.f[1] = (zr_face){{0, 2, 4}};
    assert(zremesh(&m, &out, &q, 1, 1, 0) == ZR_INVALID);
    m = square;
    m.p[8] = m.p[0];
    assert(zremesh(&m, &out, &q, 1, 1, 0) == ZR_INVALID);
    m.f[0].v[0] = ZR_VERTICES;
    assert(zremesh(&m, &out, &q, 1, 1, 0) == ZR_INVALID);
}

int main(void)
{
    uint64_t sheet = improve(&square, .4, 1);
    uint64_t closed = improve(&oct, 1.2, 2);
    link_test();
    constraints();
    guards();
    invalid_faces();
    printf("%016" PRIx64 "\n", sheet * UINT64_C(1099511628211) ^ closed);
    return 0;
}
