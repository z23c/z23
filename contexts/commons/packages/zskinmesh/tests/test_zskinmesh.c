/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinmesh/zskinmesh.h"
#include <inttypes.h>
#include <math.h>
#include <float.h>
#include <stdio.h>
#include <string.h>

/* A limb along +X: RINGS rings of SIDES points, joint at x = JOINT. */
#define SIDES 8u
#define RINGS 5u
#define VERTS (SIDES * RINGS)
#define INDICES ((RINGS - 1u) * SIDES * 6u)
#define MID 2u
#define JOINT 2.0f
#define HALF_ROOT 0.70710678f

#define CHECK(c)                                                  \
    do {                                                          \
        if (!(c)) {                                               \
            fprintf(stderr, "check failed line %d\n", __LINE__);  \
            return 1;                                             \
        }                                                         \
    } while (0)

static zsk_vec3 pos[VERTS], nrm[VERTS], opos[VERTS], onrm[VERTS];
static zsk_influence infl[VERTS];
static uint32_t idx[INDICES];
static zsk_uv uv[VERTS];
static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(float f)
{
    uint32_t q = (uint32_t)(int32_t)lroundf(f * 1000.0f);
    for (int i = 0; i < 4; ++i)
        digest = (digest ^ (uint8_t)(q >> (8 * i))) * UINT64_C(1099511628211);
}

static void build_limb(void)
{
    static const float ring[SIDES][2] = {
        { 1, 0 }, { HALF_ROOT, HALF_ROOT }, { 0, 1 }, { -HALF_ROOT, HALF_ROOT },
        { -1, 0 }, { -HALF_ROOT, -HALF_ROOT }, { 0, -1 },
        { HALF_ROOT, -HALF_ROOT } };
    uint32_t n = 0;
    for (uint32_t r = 0; r < RINGS; ++r)
        for (uint32_t s = 0; s < SIDES; ++s) {
            uint32_t v = r * SIDES + s;
            pos[v] = (zsk_vec3){ (float)r, ring[s][0], ring[s][1] };
            nrm[v] = (zsk_vec3){ 0, ring[s][0], ring[s][1] };
            uint16_t far = r < MID ? 0 : r > MID ? 65535 : 32767;
            infl[v] = (zsk_influence){ { 0, 1, 0, 0 },
                { (uint16_t)(65535 - far), far, 0, 0 } };
            uv[v] = (zsk_uv){ (float)r, (float)s };
        }
    for (uint32_t r = 0; r + 1 < RINGS; ++r)
        for (uint32_t s = 0; s < SIDES; ++s) {
            uint32_t a = r * SIDES + s, b = r * SIDES + (s + 1) % SIDES;
            uint32_t q[6] = { a, b, b + SIDES, a, b + SIDES, a + SIDES };
            memcpy(&idx[n], q, sizeof q);
            n += 6;
        }
}

/* Smallest and largest distance of the middle ring from its own centre. */
static void ring_radius(const zsk_vec3 *p, float *lo, float *hi)
{
    zsk_vec3 c = {};
    for (uint32_t s = 0; s < SIDES; ++s) {
        c.x += p[MID * SIDES + s].x / SIDES;
        c.y += p[MID * SIDES + s].y / SIDES;
        c.z += p[MID * SIDES + s].z / SIDES;
    }
    *lo = 1e9f;
    *hi = 0;
    for (uint32_t s = 0; s < SIDES; ++s) {
        zsk_vec3 v = p[MID * SIDES + s];
        float x = v.x - c.x, y = v.y - c.y, z = v.z - c.z;
        float d = sqrtf(x * x + y * y + z * z);
        *lo = fminf(*lo, d);
        *hi = fmaxf(*hi, d);
    }
}

static int twist_and_bend(void)
{
    const zsk_vertices in = { pos, nrm, VERTS };
    const zsk_output out = { opos, onrm };
    zsk_bone bones[2] = { { { 0, 0, 0, 1 }, {} },
                          { { 1, 0, 0, 0 }, {} } }; /* 180 deg twist */
    const zsk_rig rig = { bones, 2, infl };
    float lo, hi;

    CHECK(zsk_skin_lbs(&rig, &in, &out) == ZSK_OK);
    ring_radius(opos, &lo, &hi);
    CHECK(hi < 0.05f); /* linear blend collapses the joint ring */
    CHECK(zsk_skin_dqs(&rig, &in, &out) == ZSK_OK);
    ring_radius(opos, &lo, &hi);
    CHECK(fabsf(lo - 1) < 1e-4f && fabsf(hi - 1) < 1e-4f);
    for (uint32_t v = 0; v < VERTS; ++v) {
        mix(opos[v].y);
        mix(opos[v].z);
    }

    /* A half twist blends to a quarter turn: (0,y,z) -> (0,-z,y). */
    for (uint32_t v = MID * SIDES; v < (MID + 1) * SIDES; ++v) {
        CHECK(fabsf(onrm[v].y + nrm[v].z) < 1e-4f);
        CHECK(fabsf(onrm[v].z - nrm[v].y) < 1e-4f);
        CHECK(fabsf(onrm[VERTS - SIDES].y + nrm[VERTS - SIDES].y) < 1e-4f);
    }

    /* 90 degree bend about +Z through the joint: t = c - R c. */
    bones[1] = (zsk_bone){ { 0, 0, HALF_ROOT, HALF_ROOT },
                           { JOINT, -JOINT, 0 } };
    CHECK(zsk_skin_lbs(&rig, &in, &out) == ZSK_OK);
    ring_radius(opos, &lo, &hi);
    CHECK(lo < 0.75f); /* cos 45 in the bend plane */
    CHECK(fabsf(onrm[VERTS - SIDES].x + 1) < 1e-4f); /* +Y turns to -X */
    CHECK(fabsf(onrm[VERTS - SIDES].y) < 1e-4f);
    CHECK(zsk_skin_dqs(&rig, &in, &out) == ZSK_OK);
    ring_radius(opos, &lo, &hi);
    CHECK(fabsf(lo - 1) < 1e-4f && fabsf(hi - 1) < 1e-4f);
    /* The far end lands exactly where the rigid bone puts it. */
    CHECK(fabsf(opos[VERTS - SIDES].x - (JOINT - 1)) < 1e-4f);
    CHECK(fabsf(opos[VERTS - SIDES].y - 2) < 1e-4f);

    /* q and -q are one rotation: alignment must give the same surface. */
    zsk_vec3 first[VERTS];
    memcpy(first, opos, sizeof first);
    for (int k = 0; k < 4; ++k)
        bones[1].rotation[k] = -bones[1].rotation[k];
    CHECK(zsk_skin_dqs(&rig, &in, &out) == ZSK_OK);
    for (uint32_t v = 0; v < VERTS; ++v) {
        CHECK(fabsf(first[v].x - opos[v].x) < 1e-4f);
        CHECK(fabsf(first[v].y - opos[v].y) < 1e-4f);
        CHECK(fabsf(first[v].z - opos[v].z) < 1e-4f);
        mix(opos[v].x);
        mix(opos[v].y);
    }
    return 0;
}

/* All four slots matter: pure translations blend to their weighted sum. */
static int four_bones(void)
{
    const zsk_vec3 p[1] = { { 1, 2, 3 } }, n[1] = { { 0, 0, 1 } };
    const zsk_bone b[4] = { { { 0, 0, 0, 1 }, { 1, 0, 0 } },
                            { { 0, 0, 0, 1 }, { 0, 1, 0 } },
                            { { 0, 0, 0, 1 }, { 0, 0, 1 } },
                            { { 0, 0, 0, 1 }, { 8, 8, 8 } } };
    const zsk_influence f[1] = { { { 0, 1, 2, 3 },
                                   { 26214, 19661, 13107, 6553 } } };
    const zsk_rig rig = { b, 4, f };
    const zsk_vertices in = { p, n, 1 };
    zsk_vec3 q[1], m[1];
    for (int dqs = 0; dqs < 2; ++dqs) {
        const zsk_output out = { q, m };
        CHECK((dqs ? zsk_skin_dqs : zsk_skin_lbs)(&rig, &in, &out) == ZSK_OK);
        CHECK(fabsf(q[0].x - 2.2f) < 1e-3f && fabsf(q[0].y - 3.1f) < 1e-3f);
        CHECK(fabsf(q[0].z - 4.0f) < 1e-3f && fabsf(m[0].z - 1) < 1e-5f);
    }
    return 0;
}

static int morphs_and_normals(void)
{
    static zsk_delta delta[2 * SIDES];
    static zsk_vec3 one[VERTS], two[VERTS], both[VERTS], scratch[VERTS];
    static zsk_vec3 sn[VERTS];
    static zsk_tangent tan[VERTS];
    zsk_morphs m = { delta, 2 * SIDES, { {} } };
    uint16_t w[ZSK_MORPH_CHANNELS] = {};
    const zsk_vertices in = { pos, nrm, VERTS };

    /* Channel 0 swells the middle ring; channel 51 slides it along +X. */
    for (uint32_t s = 0; s < SIDES; ++s) {
        uint32_t v = MID * SIDES + s;
        delta[s] = (zsk_delta){ v, { 0, pos[v].y, pos[v].z }, { 0.2f, 0, 0 } };
        delta[SIDES + s] = (zsk_delta){ v, { 0.5f, 0.25f, 0 }, {} };
    }
    m.channel[0] = (zsk_channel){ 0, SIDES };
    m.channel[51] = (zsk_channel){ SIDES, SIDES };

    w[0] = 500;
    CHECK(zsk_apply_morphs(&m, w, &in, &(zsk_output){ one, sn }) == ZSK_OK);
    CHECK(fabsf(sn[MID * SIDES].x - 0.0995037f) < 1e-5f);
    w[0] = 0;
    w[51] = 1000;
    CHECK(zsk_apply_morphs(&m, w, &in, &(zsk_output){ two, sn }) == ZSK_OK);
    w[0] = 500;
    CHECK(zsk_apply_morphs(&m, w, &in, &(zsk_output){ both, sn }) == ZSK_OK);
    for (uint32_t v = 0; v < VERTS; ++v) {
        CHECK(fabsf(both[v].x - (one[v].x + two[v].x - pos[v].x)) < 1e-5f);
        CHECK(fabsf(both[v].y - (one[v].y + two[v].y - pos[v].y)) < 1e-5f);
        CHECK(fabsf(both[v].z - (one[v].z + two[v].z - pos[v].z)) < 1e-5f);
        CHECK(fabsf(sn[v].x * sn[v].x + sn[v].y * sn[v].y +
                    sn[v].z * sn[v].z - 1) < 1e-5f);
    }
    CHECK(fabsf(both[MID * SIDES].y - 1.75f) < 1e-5f);

    const zsk_surface surf = { both, uv, VERTS, idx, INDICES };
    CHECK(zsk_recompute_normals(&surf, scratch, tan) == ZSK_OK);
    for (uint32_t v = 0; v < VERTS; ++v) {
        zsk_vec3 n = scratch[v];
        zsk_tangent t = tan[v];
        CHECK(fabsf(n.x * n.x + n.y * n.y + n.z * n.z - 1) < 1e-5f);
        CHECK(n.y * pos[v].y + n.z * pos[v].z > 0.5f); /* outward */
        CHECK(fabsf(t.x * t.x + t.y * t.y + t.z * t.z - 1) < 1e-5f);
        CHECK(fabsf(t.x * n.x + t.y * n.y + t.z * n.z) < 1e-5f);
        CHECK(t.x > 0.5f); /* u runs along +X */
        if (v % SIDES && v % SIDES != SIDES - 1) /* away from uv seam */
            CHECK(t.w == -1.0f);
        mix(n.x);
        mix(n.y);
        mix(n.z);
    }
    return 0;
}

static int degenerate_surface(void)
{
    const zsk_vec3 p[4] = { { 0, 0, 0 }, { 1, 0, 0 }, { 0, 1, 0 }, { 5, 5, 5 } };
    const uint32_t tri[9] = { 0, 1, 2, 0, 0, 1, 3, 3, 3 };
    zsk_vec3 n[4];
    const zsk_surface surf = { p, NULL, 4, tri, 9 };
    CHECK(zsk_recompute_normals(&surf, n, NULL) == ZSK_OK);
    CHECK(n[0].z == 1.0f && n[1].z == 1.0f && n[2].z == 1.0f);
    CHECK(n[3].x == 0.0f && n[3].y == 0.0f && n[3].z == 1.0f);
    return 0;
}

static int all_zero(const zsk_vec3 *a, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i)
        if (a[i].x != 0 || a[i].y != 0 || a[i].z != 0)
            return 0;
    return 1;
}

static int skin_refused(const zsk_rig *rig, const zsk_vertices *in,
                        zsk_status want)
{
    const zsk_output out = { opos, onrm };
    for (int dqs = 0; dqs < 2; ++dqs) {
        memset(opos, 0x3f, sizeof opos);
        memset(onrm, 0x3f, sizeof onrm);
        zsk_status got = dqs ? zsk_skin_dqs(rig, in, &out)
                             : zsk_skin_lbs(rig, in, &out);
        CHECK(got == want);
        CHECK(all_zero(opos, VERTS) && all_zero(onrm, VERTS));
    }
    return 0;
}

static int skin_refusals(void)
{
    zsk_bone bones[2] = { { { 0, 0, 0, 1 }, {} },
                          { { 0, 0, 0, 1 }, {} } };
    zsk_rig rig = { bones, 2, infl };
    const zsk_vertices in = { pos, nrm, VERTS };
    zsk_influence *last = &infl[VERTS - 1], keep = *last;

    last->bone[3] = 2;
    CHECK(!skin_refused(&rig, &in, ZSK_E_BONE));
    *last = (zsk_influence){ {}, {} };
    CHECK(!skin_refused(&rig, &in, ZSK_E_WEIGHT));
    *last = (zsk_influence){ {}, { 65534 } };
    CHECK(!skin_refused(&rig, &in, ZSK_E_WEIGHT));
    *last = (zsk_influence){ { 0, 1 }, { 65535, 1 } };
    CHECK(!skin_refused(&rig, &in, ZSK_E_WEIGHT));
    *last = keep;
    float y = pos[7].y;
    pos[7].y = NAN;
    CHECK(!skin_refused(&rig, &in, ZSK_E_NONFINITE));
    pos[7].y = y;
    bones[1].translation.x = INFINITY;
    CHECK(!skin_refused(&rig, &in, ZSK_E_NONFINITE));
    bones[1].translation.x = 0;
    bones[1].rotation[3] = 2;
    CHECK(!skin_refused(&rig, &in, ZSK_E_BONE));
    bones[1].rotation[3] = 1;
    rig.bone_count = ZSK_MAX_BONES + 1;
    CHECK(!skin_refused(&rig, &in, ZSK_E_ARG));
    rig.bone_count = 2;
    CHECK(zsk_skin_lbs(&rig, &in, &(zsk_output){ pos, onrm }) == ZSK_E_ARG);
    CHECK(pos[VERTS - 1].x == (float)(RINGS - 1)); /* input untouched */
    bones[0].translation.x = bones[1].translation.x = 3e38f;
    float x = pos[7].x;
    pos[7].x = 3e38f; /* finite inputs, infinite result */
    CHECK(!skin_refused(&rig, &in, ZSK_E_NONFINITE));
    pos[7].x = x;
    return 0;
}

static int morph_refused(const zsk_morphs *m, const uint16_t *w,
                         zsk_status want)
{
    const zsk_vertices in = { pos, nrm, VERTS };
    memset(opos, 0x3f, sizeof opos);
    memset(onrm, 0x3f, sizeof onrm);
    CHECK(zsk_apply_morphs(m, w, &in, &(zsk_output){ opos, onrm }) == want);
    CHECK(all_zero(opos, VERTS) && all_zero(onrm, VERTS));
    return 0;
}

static int other_refusals(void)
{
    zsk_delta d = { 0, {}, {} };
    zsk_morphs m = { &d, 1, { { 0, 1 } } };
    uint16_t w[ZSK_MORPH_CHANNELS] = { 1000 };

    w[51] = 1001;
    CHECK(!morph_refused(&m, w, ZSK_E_WEIGHT));
    w[51] = 0;
    d.vertex = VERTS;
    CHECK(!morph_refused(&m, w, ZSK_E_INDEX));
    d = (zsk_delta){ 0, { NAN, 0, 0 }, {} };
    CHECK(!morph_refused(&m, w, ZSK_E_NONFINITE));
    d.position.x = 0;
    m.channel[51] = (zsk_channel){ 1, UINT32_MAX };
    CHECK(!morph_refused(&m, w, ZSK_E_INDEX));

    zsk_surface surf = { pos, uv, VERTS, idx, INDICES };
    const zsk_vertices in = { pos, nrm, VERTS };
    CHECK(zsk_apply_morphs(&m, w, &in, &(zsk_output){ opos, nrm }) ==
          ZSK_E_ARG);
    CHECK(zsk_recompute_normals(&surf, pos, NULL) == ZSK_E_ARG);
    CHECK(zsk_recompute_normals(&surf, onrm, (zsk_tangent *)(void *)pos) ==
          ZSK_E_ARG);
    CHECK(zsk_recompute_normals(&surf, onrm, (zsk_tangent *)(void *)onrm) ==
          ZSK_E_ARG);
    CHECK(zsk_recompute_normals(&surf, (zsk_vec3 *)(void *)idx, NULL) ==
          ZSK_E_ARG);
    CHECK(pos[VERTS - 1].x == (float)(RINGS - 1) && idx[1] == 1);
    uint32_t keep = idx[INDICES - 1];
    idx[INDICES - 1] = VERTS;
    memset(onrm, 0x3f, sizeof onrm);
    CHECK(zsk_recompute_normals(&surf, onrm, NULL) == ZSK_E_INDEX);
    CHECK(all_zero(onrm, VERTS));
    idx[INDICES - 1] = keep;
    surf.index_count = INDICES - 1;
    CHECK(zsk_recompute_normals(&surf, onrm, NULL) == ZSK_E_ARG);
    surf.index_count = INDICES;
    pos[3].z = NAN;
    memset(onrm, 0x3f, sizeof onrm);
    CHECK(zsk_recompute_normals(&surf, onrm, NULL) == ZSK_E_NONFINITE);
    CHECK(all_zero(onrm, VERTS));
    return 0;
}

static int half_turn(void)
{
    zsk_bone b[2] = { { { 0, 0, 0, 1 }, {} }, { { -1, 0, 0, 0 }, { 2, 0, 0 } } };
    const zsk_influence f = { { 0, 1 }, { 32768, 32767 } };
    const zsk_rig rig = { b, 2, &f };
    const zsk_vec3 v = { 0, 1, 0 };
    const zsk_vertices in = { &v, &v, 1 };
    zsk_vec3 p, n;
    const zsk_output out = { &p, &n };
    CHECK(zsk_skin_dqs(&rig, &in, &out) == ZSK_OK);
    CHECK(n.z > 0.999f && fabsf(p.x - 1) < 1e-4f);
    b[0].rotation[3] = -1;
    CHECK(zsk_skin_dqs(&rig, &in, &out) == ZSK_OK);
    CHECK(n.z > 0.999f && fabsf(p.x - 1) < 1e-4f);
    /* Negative dot even after canonicalisation. Both dual parts carry +X. */
    b[0] = (zsk_bone){ { 0, 0, 0, 1 }, { 2, 0, 0 } };
    b[1] = (zsk_bone){ { 0.8f, 0, 0, -0.6f }, { 2, 0, 0 } };
    CHECK(zsk_skin_dqs(&rig, &in, &out) == ZSK_OK);
    CHECK(fabsf(n.z + 0.8f) < 1e-4f && fabsf(p.x - 2) < 1e-4f);
    b[1].rotation[3] = 0;
    b[1].rotation[0] = 1.001f;
    CHECK(zsk_skin_dqs(&rig, &in, &out) == ZSK_E_BONE);
    CHECK(all_zero(&p, 1) && all_zero(&n, 1));
    return 0;
}

static int output_edges(void)
{
    const zsk_vec3 v = { 0, 2, 0 };
    const zsk_vertices in = { &v, &v, 1 };
    zsk_vec3 p, n;
    zsk_delta d = { 0, {}, { 0, -2, 0 } };
    const zsk_morphs m = { &d, 1, { { 0, 1 } } };
    const uint16_t w[ZSK_MORPH_CHANNELS] = { 1000 };
    CHECK(zsk_apply_morphs(&m, w, &in, &(zsk_output){ &p, &n }) == ZSK_OK);
    CHECK(n.y == 1);
    CHECK(zsk_apply_morphs(&m, w, &in, &(zsk_output){ &p, NULL }) == ZSK_E_ARG);
    CHECK(all_zero(&p, 1));
    CHECK(zsk_skin_lbs(NULL, &in, &(zsk_output){ NULL, &n }) == ZSK_E_ARG);
    CHECK(all_zero(&n, 1));
    CHECK(zsk_apply_morphs(&m, w, &in, &(zsk_output){ (void *)&d, &n }) == ZSK_E_ARG);
    CHECK(d.normal.y == -2);
    return 0;
}

static int tangent_edges(void)
{
    const zsk_vec3 p[] = { {}, { 1, 0, 0 }, { 0, 1, 0 } };
    const uint32_t tri[] = { 0, 1, 2, 0, 0, 1 };
    zsk_uv tex[] = { {}, { 0, FLT_MAX }, { FLT_MAX, 0 } };
    const zsk_surface s = { p, tex, 3, tri, 6 };
    zsk_vec3 n[3];
    zsk_tangent t[3];
    CHECK(zsk_recompute_normals(&s, n, t) == ZSK_OK);
    CHECK(t[0].y == 1 && t[0].w == -1);
    tex[2].u = 0;
    CHECK(zsk_recompute_normals(&s, n, t) == ZSK_OK);
    CHECK(t[0].x == 1 && t[0].w == 1);
    CHECK(zsk_recompute_normals(&s, NULL, t) == ZSK_E_ARG);
    CHECK(!t[0].x && !t[0].w);
    memset(t, 0x3f, sizeof t);
    tex[2].u = NAN;
    CHECK(zsk_recompute_normals(&s, n, t) == ZSK_E_NONFINITE);
    CHECK(all_zero(n, 3));
    for (unsigned i = 0; i < 3; ++i)
        CHECK(!t[i].x && !t[i].y && !t[i].z && !t[i].w);
    return 0;
}

int main(void)
{
    build_limb();
    if (half_turn() || output_edges() || tangent_edges() ||
        twist_and_bend() || four_bones() || morphs_and_normals() ||
        degenerate_surface() || skin_refusals() || other_refusals())
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
