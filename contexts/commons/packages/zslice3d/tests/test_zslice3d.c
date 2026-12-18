/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zslice3d/zslice3d.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)

static zsl_mesh melon, half_a, half_b, quarter_a, quarter_b, scratch;

static const float ZERO[3] = { 0.0f, 0.0f, 0.0f };
static const float FLESH[4] = { 0.80f, 0.05f, 0.15f, 1.0f };

static int edge_count(const zsl_mesh *m, const float a[3], const float b[3])
{
    int found = 0;
    for (size_t i = 0; i < (size_t)m->tri_count * 3u; ++i) {
        size_t next = i % 3 == 2 ? i - 2 : i + 1;
        found += !memcmp(m->v[i].pos, a, 3 * sizeof *a) &&
                 !memcmp(m->v[next].pos, b, 3 * sizeof *b);
    }
    return found;
}

/* Each edge occurs exactly once in each direction. */
static int watertight(const zsl_mesh *m)
{
    for (size_t i = 0; i < (size_t)m->tri_count * 3u; ++i) {
        size_t next = i % 3 == 2 ? i - 2 : i + 1;
        const float *a = m->v[i].pos, *b = m->v[next].pos;
        if (edge_count(m, a, b) != 1 || edge_count(m, b, a) != 1) return 0;
    }
    return m->tri_count > 0;
}

/* Counts cap triangles facing `sign * n`, checking winding agrees. */
static int cap_tris(const zsl_mesh *m, const float n[3], float sign)
{
    int count = 0;
    float len = sqrtf(n[0] * n[0] + n[1] * n[1] + n[2] * n[2]);
    for (size_t i = 0; i < (size_t)m->tri_count * 3u; i += 3) {
        const zsl_vertex *v = &m->v[i];
        float dot = 0.0f, e[2][3], face = 0.0f;
        for (int k = 0; k < 3; ++k) dot += v->normal[k] * sign * n[k] / len;
        if (dot < 0.99999f || (v->rgba[0] != FLESH[0] && v->rgba[0] > 0.1f))
            continue;
        for (int k = 0; k < 3; ++k) {
            e[0][k] = v[1].pos[k] - v[0].pos[k];
            e[1][k] = v[2].pos[k] - v[0].pos[k];
        }
        for (int k = 0; k < 3; ++k)
            face += (e[0][(k + 1) % 3] * e[1][(k + 2) % 3] -
                     e[0][(k + 2) % 3] * e[1][(k + 1) % 3]) * sign * n[k];
        if (face < -1.0e-7f) return -1;
        ++count;
    }
    return count;
}

static int check_split(const zsl_mesh *in, const float n[3], zsl_mesh *pos,
                       zsl_mesh *neg)
{
    float whole, vp, vn, c[3], cp[3], cn[3], dp = 0.0f, dn = 0.0f;
    CHECK(zsl_slice_mesh(in, ZERO, n, FLESH, pos, neg) == ZSL_SPLIT_OK);
    CHECK(watertight(pos) && watertight(neg));
    CHECK(cap_tris(pos, n, -1.0f) >= 3 && cap_tris(neg, n, 1.0f) >= 3);
    CHECK(zsl_mesh_measure(in, &whole, c) == ZSL_SPLIT_OK);
    CHECK(zsl_mesh_measure(pos, &vp, cp) == ZSL_SPLIT_OK);
    CHECK(zsl_mesh_measure(neg, &vn, cn) == ZSL_SPLIT_OK);
    CHECK(fabsf(vp + vn - whole) < 1.0e-4f * whole);
    for (int k = 0; k < 3; ++k) {
        dp += cp[k] * n[k];
        dn += cn[k] * n[k];
        CHECK(fabsf(vp * cp[k] + vn * cn[k] - whole * c[k]) < 1.0e-4f);
    }
    CHECK(dp > 0.01f && dn < -0.01f);
    for (size_t i = 0; i < (size_t)pos->tri_count * 3u; ++i) {
        const float *p = pos->v[i].pos;
        CHECK(p[0] * n[0] + p[1] * n[1] + p[2] * n[2] > -1.0e-5f);
    }
    for (size_t i = 0; i < (size_t)neg->tri_count * 3u; ++i) {
        const float *p = neg->v[i].pos;
        CHECK(p[0] * n[0] + p[1] * n[1] + p[2] * n[2] < 1.0e-5f);
    }
    return 0;
}

static int test_tetrahedron(void)
{
    const float corners[4][3] = { {0}, {2,0,0}, {0,2,0}, {0,0,2} };
    const int faces[12] = { 0,2,1, 0,1,3, 0,3,2, 1,2,3 };
    const float rim[3][3] = { {1,0,0}, {1,1,0}, {1,0,1} };
    float v, center[3];
    scratch = (zsl_mesh){ .tri_count = 4 };
    for (int i = 0; i < 12; ++i)
        memcpy(scratch.v[i].pos, corners[faces[i]], sizeof center);
    CHECK(zsl_slice_mesh(&scratch, rim[0], rim[0], FLESH, &half_a, &half_b) == ZSL_SPLIT_OK);
    CHECK(watertight(&half_a) && watertight(&half_b));
    for (int i = 0; i < 3; ++i) {
        CHECK(edge_count(&half_a, rim[i], rim[(i + 1) % 3]) == 1);
        CHECK(edge_count(&half_b, rim[i], rim[(i + 1) % 3]) == 1);
    }
    CHECK(zsl_mesh_measure(&half_a, &v, center) == ZSL_SPLIT_OK);
    CHECK(fabsf(v - 1.0f / 6.0f) < 1e-6f);
    CHECK(zsl_mesh_measure(&half_b, &v, center) == ZSL_SPLIT_OK);
    CHECK(fabsf(v - 7.0f / 6.0f) < 1e-6f);
    return 0;
}

static int test_slicing(void)
{
    const float diagonal[3] = { 0.894427f, 0.447214f, 0.0f };
    const float cross[3] = { 0.0f, 0.0f, 1.0f };
    float volume, c[3];
    CHECK(zsl_make_watermelon(ZERO, 0.5f, 0.8f, &melon) == ZSL_SPLIT_OK);
    CHECK(melon.tri_count == 224 && watertight(&melon));
    CHECK(zsl_mesh_measure(&melon, &volume, c) == ZSL_SPLIT_OK);
    CHECK(volume > 0.7f && volume < 0.838f);
    if (check_split(&melon, diagonal, &half_a, &half_b)) return 1;
    if (check_split(&half_a, cross, &quarter_a, &quarter_b)) return 1;
    if (check_split(&half_b, cross, &quarter_a, &quarter_b)) return 1;
    /* Planes through shared vertices exercise the on-plane paths. */
    if (check_split(&melon, cross, &quarter_a, &quarter_b)) return 1;
    const float axis[3] = { 1.0f, 0.0f, 0.0f };
    return check_split(&melon, axis, &quarter_a, &quarter_b);
}

static int empty(const zsl_mesh *m)
{
    static const zsl_mesh none;
    return !memcmp(m, &none, sizeof none);
}

static int refused(const zsl_mesh *in, const float *p, const float *n,
                   zsl_status want)
{
    memset(&quarter_a, 0x5a, sizeof quarter_a);
    memset(&quarter_b, 0x5a, sizeof quarter_b);
    CHECK(zsl_slice_mesh(in, p, n, FLESH, &quarter_a, &quarter_b) == want);
    CHECK(empty(&quarter_a) && empty(&quarter_b));
    return 0;
}

static int test_refusals(void)
{
    const float x[3] = { 1.0f, 0.0f, 0.0f }, far_point[3] = { 5.0f, 0.0f, 0.0f };
    const float nan3[3] = { NAN, 0.0f, 0.0f }, tip[3] = { 0.8f, 0.0f, 0.0f };
    if (refused(&melon, far_point, x, ZSL_SPLIT_MISSED)) return 1;
    if (refused(&melon, tip, x, ZSL_SPLIT_MISSED)) return 1;
    if (refused(&melon, ZERO, ZERO, ZSL_ERR_INVALID)) return 1;
    if (refused(&melon, ZERO, nan3, ZSL_ERR_INVALID)) return 1;
    if (refused(&melon, nan3, x, ZSL_ERR_INVALID)) return 1;
    scratch = melon;
    scratch.v[7].pos[1] = INFINITY;
    if (refused(&scratch, ZERO, x, ZSL_ERR_INVALID)) return 1;
    scratch = melon;
    scratch.tri_count = ZSL_MAX_TRIS + 1;
    if (refused(&scratch, ZERO, x, ZSL_ERR_CAPACITY)) return 1;
    scratch = melon; /* one pole triangle missing: the cut boundary is open */
    scratch.tri_count--;
    const float cap[3] = { 0.77f, 0.0f, 0.0f }, low[3] = { -0.79f, 0.0f, 0.0f };
    if (refused(&scratch, cap, x, ZSL_ERR_OPEN)) return 1;
    if (refused(&scratch, ZERO, x, ZSL_ERR_OPEN)) return 1;
    /* Copies of the solid until the output cannot hold the cut. */
    scratch = melon;
    memcpy(&scratch.v[224 * 3], melon.v, 224 * 3 * sizeof melon.v[0]);
    scratch.tri_count = 448;
    if (refused(&scratch, ZERO, x, ZSL_ERR_OPEN)) return 1;
    if (refused(&scratch, low, x, ZSL_ERR_CAPACITY)) return 1;
    CHECK(zsl_slice_mesh(&melon, ZERO, x, FLESH, &melon, &quarter_b) ==
          ZSL_ERR_INVALID);
    CHECK(melon.tri_count == 224 && empty(&quarter_b));
    CHECK(zsl_make_watermelon(ZERO, NAN, 0.8f, &scratch) == ZSL_ERR_INVALID);
    CHECK(empty(&scratch));
    return 0;
}

static int test_aliases(void)
{
    float v[4] = { 1, 2, 3, 4 };
    const float x[3] = { 1, 0, 0 };
    zsl_body body = { .orient = { 1 } };
    CHECK(zsl_mesh_measure(&melon, v + 1, v) == ZSL_ERR_INVALID);
    CHECK(!memcmp(v, ZERO, sizeof ZERO));
    CHECK(zsl_body_point(&body, v, v + 1) == ZSL_ERR_INVALID);
    CHECK(!memcmp(v + 1, ZERO, sizeof ZERO));
    CHECK(zsl_slice_mesh(&melon, ZERO, x, FLESH, &scratch, &scratch) == ZSL_ERR_INVALID);
    CHECK(empty(&scratch));
    CHECK(zsl_make_watermelon(scratch.v[0].pos, 1, 1, &scratch) == ZSL_ERR_INVALID);
    CHECK(empty(&scratch));
    CHECK(zsl_slice_mesh(&melon, scratch.v[0].pos, x, FLESH, &scratch, &quarter_a)
          == ZSL_ERR_INVALID);
    CHECK(empty(&scratch) && empty(&quarter_a));
    return 0;
}

static int test_invalid_state(void)
{
    zsl_halves h = { .pos.orient = { 1 } }, zero = { 0 };
    const float x[3] = { 1, 0, 0 };
    CHECK(zsl_halves_step(&h, &melon, &melon, 0.05f) == ZSL_ERR_INVALID);
    CHECK(!memcmp(&h, &zero, sizeof h));
    CHECK(zsl_halves_launch(&melon, &melon, x, ZERO, INFINITY, 0, &h) == ZSL_ERR_INVALID);
    CHECK(!memcmp(&h, &zero, sizeof h));
    CHECK(zsl_halves_launch(&melon, &melon, x, h.pos.velocity, 1, 0, &h) == ZSL_ERR_INVALID);
    CHECK(!memcmp(&h, &zero, sizeof h));
    CHECK(zsl_make_watermelon((float[3]){ 1e6f, 0, 0 }, 1, 1, &scratch) == ZSL_ERR_INVALID);
    CHECK(empty(&scratch));
    return 0;
}

static int lowest_ok(const zsl_body *b, const zsl_mesh *m)
{
    for (size_t i = 0; i < (size_t)m->tri_count * 3u; ++i) {
        float w[3];
        CHECK(zsl_body_point(b, m->v[i].pos, w) == ZSL_SPLIT_OK);
        CHECK(w[1] >= 0.0f);
    }
    return 0;
}

static int test_bounce(uint64_t *digest)
{
    const float up[3] = { 0.0f, 1.0f, 0.0f };
    const float n[3] = { 1.0f, 0.5f, 0.0f }, swing[3] = { 0.0f, 0.0f, 2.0f };
    zsl_halves h, zero;
    memset(&zero, 0, sizeof zero);
    CHECK(zsl_make_watermelon(up, 0.5f, 0.8f, &scratch) == ZSL_SPLIT_OK);
    CHECK(zsl_slice_mesh(&scratch, up, n, FLESH, &half_a, &half_b) == 0);
    CHECK(zsl_halves_launch(&half_a, &half_b, n, swing, 1.5f, 3.0f, &h) == 0);
    CHECK(h.pos.velocity[0] > 0.0f && h.neg.velocity[0] < 0.0f);
    CHECK(h.pos.omega[0] * h.neg.omega[0] + h.pos.omega[1] * h.neg.omega[1] +
          h.pos.omega[2] * h.neg.omega[2] < 0.0f);
    float gap = h.pos.center[0] - h.neg.center[0];
    int bounces = 0;
    for (int tick = 0; tick < 60; ++tick) {
        float before = h.pos.velocity[1];
        CHECK(zsl_halves_step(&h, &half_a, &half_b, 1.0f / 60.0f) == 0);
        bounces += before < 0.0f && h.pos.velocity[1] >= 0.0f;
        if (lowest_ok(&h.pos, &half_a) || lowest_ok(&h.neg, &half_b)) return 1;
        for (int k = 0; k < 3; ++k)
            *digest = (*digest ^ (uint64_t)(int64_t)(h.pos.center[k] * 256.0f)) *
                      UINT64_C(1099511628211);
    }
    CHECK(bounces > 0 && h.pos.center[0] - h.neg.center[0] > gap);
    CHECK(zsl_halves_step(&h, &half_a, &half_b, NAN) == ZSL_ERR_INVALID);
    CHECK(!memcmp(&h, &zero, sizeof h));
    CHECK(zsl_halves_launch(&half_a, &half_b, ZERO, swing, 1.0f, 1.0f, &h) ==
          ZSL_ERR_INVALID);
    CHECK(!memcmp(&h, &zero, sizeof h));
    return 0;
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    if (test_tetrahedron() || test_slicing() || test_refusals() || test_aliases() || test_invalid_state() ||
        test_bounce(&digest)) return 1;
    printf("ok %u %u %016" PRIx64 "\n", (unsigned)half_a.tri_count,
           (unsigned)half_b.tri_count, digest);
    return 0;
}
