/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhumanmesh/zhumanmesh.h"
#include <inttypes.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { MAX_VERTS = 16384, MAX_TRIS = 32768 };
static struct zhm_vertex va[MAX_VERTS], vb[MAX_VERTS];
static struct zhm_tri ta[MAX_TRIS], tb[MAX_TRIS];
static uint64_t digest = UINT64_C(14695981039346656037);

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static void mix(int64_t v)
{
    digest = (digest ^ (uint64_t)v) * UINT64_C(1099511628211);
}

static uint8_t mirrored(uint8_t j)
{
    static const uint8_t swap[ZHM_JOINT_COUNT] = {
        ZHM_PELVIS, ZHM_SPINE1, ZHM_SPINE2, ZHM_CHEST, ZHM_NECK, ZHM_HEAD,
        ZHM_R_CLAVICLE, ZHM_R_SHOULDER, ZHM_R_ELBOW, ZHM_R_WRIST, ZHM_R_HAND,
        ZHM_L_CLAVICLE, ZHM_L_SHOULDER, ZHM_L_ELBOW, ZHM_L_WRIST, ZHM_L_HAND,
        ZHM_R_HIP, ZHM_R_KNEE, ZHM_R_ANKLE, ZHM_R_TOE,
        ZHM_L_HIP, ZHM_L_KNEE, ZHM_L_ANKLE, ZHM_L_TOE};
    return swap[j];
}

/* Every vertex has a partner reflected through x = 0, on the mirrored joint. */
static bool symmetric(const struct zhm_mesh *m)
{
    for (uint32_t i = 0; i < m->vert_count; ++i) {
        const float *a = m->verts[i].pos;
        uint32_t j = 0;
        for (; j < m->vert_count; ++j) {
            const float *b = m->verts[j].pos;
            if (fabsf(a[0] + b[0]) < 1e-4f && fabsf(a[1] - b[1]) < 1e-4f
                && fabsf(a[2] - b[2]) < 1e-4f
                && m->verts[j].bone_idx[0] == mirrored(m->verts[i].bone_idx[0])
                && m->verts[j].bone_idx[1] == mirrored(m->verts[i].bone_idx[1])) break;
        }
        if (j == m->vert_count) return false;
    }
    return true;
}

/* Six times the signed volume; positive when faces point outward. */
static double volume(const struct zhm_mesh *m)
{
    double sum = 0;
    for (uint32_t i = 0; i < m->tri_count; ++i) {
        const float *a = m->verts[m->tris[i].v[0]].pos;
        const float *b = m->verts[m->tris[i].v[1]].pos;
        const float *c = m->verts[m->tris[i].v[2]].pos;
        sum += (double)a[0] * ((double)b[1] * c[2] - (double)b[2] * c[1])
             + (double)a[1] * ((double)b[2] * c[0] - (double)b[0] * c[2])
             + (double)a[2] * ((double)b[0] * c[1] - (double)b[1] * c[0]);
    }
    return sum;
}

/* Widest |x| (axis 0) or furthest z (axis 2) of head-bound vertices in a band. */
static float head_extent(const struct zhm_mesh *m, int axis, float lo, float hi)
{
    float h = 0, best = 0;
    for (uint32_t i = 0; i < m->vert_count; ++i) h = fmaxf(h, m->verts[i].pos[1]);
    for (uint32_t i = 0; i < m->vert_count; ++i) {
        const struct zhm_vertex *v = &m->verts[i];
        float y = v->pos[1] / h;
        if (v->bone_idx[0] != ZHM_HEAD || y < lo || y > hi) continue;
        best = fmaxf(best, v->pos[axis] / h);
    }
    return best;
}

static bool has_colour(const struct zhm_mesh *m, const uint8_t c[4])
{
    for (uint32_t i = 0; i < m->vert_count; ++i)
        if (!memcmp(m->verts[i].rgba, c, 4)) return true;
    return false;
}

static int character(const struct zhm_params *p, struct zhm_mesh *m)
{
    uint32_t nv, nt, joints = 0;
    float lo = 10, hi = -10;
    CHECK(zhm_required_counts(p->detail, &nv, &nt));
    CHECK(zhm_build_humanoid(p, m));
    CHECK(m->vert_count == nv && m->tri_count == nt);
    CHECK(nv >= 1200u && nt >= 2000u);
    CHECK(zhm_validate_mesh(m, p->height_m));
    for (uint32_t i = 0; i < m->vert_count; ++i) {
        const struct zhm_vertex *v = &m->verts[i];
        lo = fminf(lo, v->pos[1]);
        hi = fmaxf(hi, v->pos[1]);
        for (int b = 0; b < 2; ++b)
            if (v->bone_w[b] > 0) joints |= UINT32_C(1) << v->bone_idx[b];
        CHECK(v->uv[0] >= 0 && v->uv[0] <= 1 && v->uv[1] >= 0 && v->uv[1] <= 1);
        for (int c = 0; c < 3; ++c) mix(lroundf(v->pos[c] * 1000.0f));
    }
    CHECK(fabsf(lo) < 1e-5f && fabsf(hi - p->height_m) < 1e-4f);
    CHECK(joints == (UINT32_C(1) << ZHM_JOINT_COUNT) - 1u);
    CHECK(symmetric(m));
    CHECK(volume(m) > 0.1);
    CHECK(has_colour(m, p->skin) && has_colour(m, p->hair) && has_colour(m, p->jacket));
    CHECK(has_colour(m, p->pants) && has_colour(m, p->shoe) && has_colour(m, p->iris));
    mix(nv);
    mix(nt);
    return 0;
}

/* The validator refuses each kind of damage, and accepts the repair. */
static int damage(struct zhm_mesh *m, float height)
{
    CHECK(zhm_validate_mesh(m, height));
    struct zhm_vertex v = m->verts[7];
    m->verts[7].bone_w[0] = .99999f;
    CHECK(!zhm_validate_mesh(m, height));
    m->verts[7] = v;
    for (int i = 0; i < 3; ++i) m->verts[7].normal[i] *= .995f;
    CHECK(!zhm_validate_mesh(m, height));
    m->verts[7] = v;
    m->verts[7].normal[0] += 1.0f;
    CHECK(!zhm_validate_mesh(m, height));
    m->verts[7] = v;
    m->verts[7].bone_w[0] += 0.01f;
    CHECK(!zhm_validate_mesh(m, height));
    m->verts[7] = v;
    m->verts[7].pos[2] = NAN;
    CHECK(!zhm_validate_mesh(m, height));
    m->verts[7] = v;
    struct zhm_tri t = m->tris[3];
    struct zhm_vertex *a = &m->verts[t.v[0]], *b = &m->verts[t.v[1]];
    float x = a->pos[0], z = b->pos[2];
    a->pos[0] = b->pos[2] = FLT_MAX;
    CHECK(!zhm_validate_mesh(m, height));
    a->pos[0] = x;
    b->pos[2] = z;
    m->tris[3].v[1] = m->tris[3].v[0];
    CHECK(!zhm_validate_mesh(m, height));
    m->tris[3].v[1] = m->vert_count;
    CHECK(!zhm_validate_mesh(m, height));
    m->tris[3] = t;
    CHECK(!zhm_validate_mesh(m, height * 1.1f));
    CHECK(zhm_validate_mesh(m, height));
    return 0;
}

static int failed_build(const struct zhm_params *p, struct zhm_mesh m)
{
    m.vert_count = m.tri_count = 1;
    CHECK(!zhm_build_humanoid(p, &m));
    CHECK(!m.vert_count && !m.tri_count);
    CHECK(!memcmp(va, vb, sizeof va));
    CHECK(!memcmp(ta, tb, sizeof ta));
    return 0;
}

static int rejects(struct zhm_params p)
{
    uint32_t nv, nt;
    CHECK(zhm_required_counts(p.detail, &nv, &nt));
    CHECK(nv < MAX_VERTS && nt < MAX_TRIS);
    struct zhm_mesh m = {va, ta, nv, nt, 0, 0};
    memset(va, 0x55, sizeof va);
    memset(ta, 0x55, sizeof ta);
    memcpy(vb, va, sizeof va);
    memcpy(tb, ta, sizeof ta);
    --m.vert_cap;
    CHECK(!failed_build(&p, m));
    ++m.vert_cap;
    --m.tri_cap;
    CHECK(!failed_build(&p, m));
    ++m.tri_cap;
    CHECK(!failed_build(nullptr, m));
    CHECK(!zhm_build_humanoid(&p, nullptr));
    float *fields[] = {&p.height_m, &p.shoulder, &p.chest, &p.waist, &p.hip,
                       &p.jaw_width, &p.nose_bridge, &p.brow_ridge, &p.cheekbone};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        float saved = *fields[i];
        float lo = i == 0 ? 1.4f : i <= 4 ? .8f : 0;
        float hi = i == 0 ? 2.2f : i <= 4 ? 1.3f : 1;
        const float bad[] = {NAN, INFINITY, -INFINITY, nextafterf(lo, -INFINITY),
                             nextafterf(hi, INFINITY)};
        for (size_t j = 0; j < sizeof bad / sizeof bad[0]; ++j) {
            *fields[i] = bad[j];
            CHECK(!failed_build(&p, m));
        }
        *fields[i] = saved;
    }
    CHECK(zhm_build_humanoid(&p, &m));
    CHECK(m.vert_count == nv && m.tri_count == nt);
    CHECK(!memcmp(va + nv, vb + nv, (MAX_VERTS - nv) * sizeof *va));
    CHECK(!memcmp(ta + nt, tb + nt, (MAX_TRIS - nt) * sizeof *ta));
    return 0;
}

int main(void)
{
    struct zhm_mesh a = {va, ta, MAX_VERTS, MAX_TRIS, 0, 0};
    struct zhm_mesh b = {vb, tb, MAX_VERTS, MAX_TRIS, 0, 0};
    struct zhm_params tall, broad;
    CHECK(zhm_default_params(&tall));
    broad = tall;
    tall.height_m = 1.93f;
    tall.shoulder = 1.18f;
    tall.chest = 1.12f;
    tall.waist = 0.88f;
    tall.jaw_width = 0.2f;
    tall.nose_bridge = 0.1f;
    broad.height_m = 1.70f;
    broad.jaw_width = 1.0f;
    broad.nose_bridge = 1.0f;
    broad.brow_ridge = 0.9f;
    broad.cheekbone = 0.8f;
    memcpy(broad.skin, (uint8_t[4]){120, 82, 60, 255}, 4);
    memcpy(broad.hair, (uint8_t[4]){16, 12, 10, 255}, 4);
    memcpy(broad.jacket, (uint8_t[4]){140, 40, 36, 255}, 4);
    memcpy(broad.iris, (uint8_t[4]){60, 40, 24, 255}, 4);
    if (character(&tall, &a) || character(&broad, &b)) return 1;
    CHECK(head_extent(&b, 0, .878f, .895f) > 1.1f * head_extent(&a, 0, .878f, .895f));
    CHECK(head_extent(&b, 2, .908f, .935f) > head_extent(&a, 2, .908f, .935f) + .002f);
    CHECK(!has_colour(&a, broad.jacket));
    for (uint32_t d = 0; d <= ZHM_DETAIL_MAX; d += 2) {
        struct zhm_params p = broad;
        p.detail = d;
        if (character(&p, &b)) return 1;
    }
    CHECK(!damage(&b, broad.height_m));
    for (tall.detail = 0; tall.detail <= ZHM_DETAIL_MAX; ++tall.detail)
        CHECK(!rejects(tall));
    uint32_t nv = 1, nt = 1;
    CHECK(!zhm_required_counts(0, &nv, &nv) && !nv);
    CHECK(!zhm_required_counts(tall.detail, &nv, &nt) && !nv && !nt);
    CHECK(!zhm_build_humanoid(&tall, &a) && !a.vert_count && !a.tri_count);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
