/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zbodyfit/zbodyfit.h"

#define GOLDEN UINT64_C(0xa0e98dab3ecfbd83)

static const zbf_params presets[] = {
    {1.52, -0.65, 0.18, 0.86, 0.93, 0.44, 0.39, 1.08},
    {1.75,  0.00, 0.45, 1.00, 1.00, 0.49, 0.42, 1.00},
    {1.85, -0.10, 0.95, 1.18, 0.94, 0.51, 0.46, 0.94},
    {1.78,  0.90, 0.87, 1.16, 1.20, 0.46, 0.43, 1.04},
    {2.05,  0.05, 0.35, 1.07, 1.02, 0.53, 0.47, 0.90}
};

static void hash_scalar(struct zcontract_digest *d, double value)
{
    /* Fixed-point micrometres, milligrams or millionths, little-endian. */
    uint64_t n = (uint64_t)llround(value * 1000000.0);
    unsigned char bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i)
        bytes[i] = (unsigned char)(n >> (8 * i));
    assert(zcontract_digest_update(d, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void hash_vec(struct zcontract_digest *d, zb_vec v)
{
    hash_scalar(d, v.x);
    hash_scalar(d, v.y);
    hash_scalar(d, v.z);
}

static void check_skeleton(zbf_params p, const zbf_skeleton *s)
{
    assert(s->joints[ZAVT_L_FOOT].rest.y == 0.0);
    assert(s->joints[ZAVT_R_FOOT].rest.y == 0.0);
    assert(s->joints[ZAVT_PELVIS].rest.y == p.height_m * p.leg_ratio);
    double derived_crown = s->joints[ZAVT_HEAD].rest.y + 0.14 * p.head_scale * p.height_m;
    assert(fabs(derived_crown - p.height_m) <= 0.002);
    assert(fabs(s->crown_y - derived_crown) <= 0.002);
    assert(fabs(s->capsule.height_m - derived_crown) <= 0.002);
    assert(s->capsule.radius_m > 0 && 2 * s->capsule.radius_m < s->capsule.height_m);
    assert(isfinite(s->mass_kg) && s->mass_kg > 0);
    for (unsigned j = 0; j < ZAVT_JOINT_COUNT; ++j) {
        const zbf_joint *joint = &s->joints[j];
        assert(joint->parent == zavt_joint_parent(j));
        assert(joint->length_m > 0 && isfinite(joint->length_scale));
        struct zavt_transform local = joint->local;
        assert(local.scale == 1.0 && local.rot.w == 1.0);
        if (joint->parent >= 0) {
            struct zavt_transform parent = s->joints[joint->parent].local;
            parent.pos = s->joints[joint->parent].rest;
            assert(zavt_transform_compose(&parent, &joint->local, &local));
        }
        assert(fabs(local.pos.x - joint->rest.x) <= 1e-12);
        assert(fabs(local.pos.y - joint->rest.y) <= 1e-12);
        assert(fabs(local.pos.z - joint->rest.z) <= 1e-12);
    }
}

static void check_morphs(const zbf_skeleton *s)
{
    const zb_vertex base = {{0, 1, 0}, {0, 0, 1}};
    const zb_delta delta = {0, {{0, 0, 0.1}, {0, 0, 0}}};
    for (size_t i = 0; i < ZBF_MORPH_COUNT; ++i) {
        double weight = s->morph_weights[i];
        assert(isfinite(weight) && weight >= 0.0 && weight <= 1.0);
        const zb_shape shape = {&delta, 1, &i, 1, ZB_PRODUCT};
        zb_vertex result;
        assert(zb_compose(&base, 1, &shape, 1, s->morph_weights,
                          ZBF_MORPH_COUNT, &result, 1));
        assert(fabs(result.position.z - 0.1 * weight) <= 1e-12);
    }
}

static void sweep(struct zcontract_digest *digest)
{
    for (size_t i = 0; i < sizeof presets / sizeof *presets; ++i) {
        zbf_skeleton s, heavier, stronger;
        zbf_params p = presets[i], changed = p;
        assert(zbf_solve_skeleton(&p, &s) == ZCONTRACT_OK);
        check_skeleton(p, &s);
        check_morphs(&s);
        changed.weight_bmi_norm = (p.weight_bmi_norm + 1.0) * 0.5;
        assert(zbf_solve_skeleton(&changed, &heavier) == ZCONTRACT_OK);
        changed = p;
        changed.muscularity = (p.muscularity + 1.0) * 0.5;
        assert(zbf_solve_skeleton(&changed, &stronger) == ZCONTRACT_OK);
        assert(heavier.capsule.radius_m > s.capsule.radius_m);
        assert(stronger.capsule.radius_m > s.capsule.radius_m);
        assert(heavier.mass_kg > s.mass_kg && stronger.mass_kg > s.mass_kg);
        hash_scalar(digest, s.mass_kg);
        hash_scalar(digest, s.capsule.radius_m);
        hash_scalar(digest, s.crown_y);
        for (unsigned j = 0; j < ZAVT_JOINT_COUNT; ++j) {
            struct zavt_vec3 rest = s.joints[j].rest;
            hash_vec(digest, (zb_vec){rest.x, rest.y, rest.z});
            hash_scalar(digest, s.joints[j].length_scale);
        }
        for (size_t j = 0; j < ZBF_MORPH_COUNT; ++j)
            hash_scalar(digest, s.morph_weights[j]);
    }
    for (unsigned cm = 140; cm <= 215; ++cm) {
        zbf_params p = presets[1];
        p.height_m = cm / 100.0;
        p.leg_ratio = cm % 2 == 0 ? 0.42 : 0.54;
        p.head_scale = cm % 2 == 0 ? 1.15 : 0.85;
        zbf_skeleton s;
        assert(zbf_solve_skeleton(&p, &s) == ZCONTRACT_OK);
        check_skeleton(p, &s);
    }
}

enum { SIDES = 4, VERTICES = 2 * SIDES, TRIANGLES = 2 * SIDES };

typedef struct {
    zbf_skin_sample skin[VERTICES];
    zbf_binding shirt_bind[VERTICES], jacket_bind[VERTICES];
    zbf_triangle triangles[TRIANGLES];
    zbf_fit_vertex staging[VERTICES];
    zbf_fit_sample samples[VERTICES];
    zb_vertex shirt[VERTICES], jacket[VERTICES];
} fixture;

static void torso(fixture *f, zbf_params p)
{
    zbf_skeleton s;
    assert(zbf_solve_skeleton(&p, &s) == ZCONTRACT_OK);
    const double x[] = {0.6, -0.8, -0.6, 0.8};
    const double z[] = {0.8, 0.6, -0.8, -0.6};
    for (size_t i = 0; i < VERTICES; ++i) {
        size_t side = i % SIDES;
        double y = s.joints[i < SIDES ? ZAVT_PELVIS : ZAVT_CHEST].rest.y;
        double radius = s.capsule.radius_m * (i < SIDES ? 0.77 : 1.0);
        f->skin[i] = (zbf_skin_sample){
            {radius * x[side], y, radius * z[side]},
            {x[side], 0, z[side]}, {-z[side], 0, x[side]}
        };
        f->shirt_bind[i] = (zbf_binding){i, {0.01, 0.005, i % 2 ? 0.007 : -0.020}};
        size_t shifted = i - side + (side + 1) % SIDES;
        f->jacket_bind[i] = (zbf_binding){shifted,
                                        {0.018, 0.007, i % 2 ? -0.005 : 0.022}};
    }
    for (size_t i = 0; i < SIDES; ++i) {
        size_t j = (i + 1) % SIDES;
        f->triangles[2*i] = (zbf_triangle){{i, j + SIDES, j}};
        f->triangles[2*i+1] = (zbf_triangle){{i, i + SIDES, j + SIDES}};
    }
}

static zbf_garment shirt_desc(const fixture *f)
{
    return (zbf_garment){
        .skin = f->skin, .skin_count = VERTICES, .binding = f->shirt_bind,
        .vertex_count = VERTICES, .triangles = f->triangles, .triangle_count = TRIANGLES,
        .layer = ZBF_SHIRT_PANTS, .clearance_m = 0.010
    };
}

static double signed_height(zb_vec a, zb_vec b, zb_vec n)
{
    return (a.x - b.x) * n.x + (a.y - b.y) * n.y + (a.z - b.z) * n.z;
}

static void check_vertex(struct zcontract_digest *digest, zb_vertex v, zb_vec outward)
{
    assert(isfinite(v.position.x) && isfinite(v.position.y) && isfinite(v.position.z));
    assert(fabs(hypot(hypot(v.normal.x, v.normal.y), v.normal.z) - 1.0) <= 1e-12);
    assert(signed_height(v.normal, (zb_vec){0}, outward) > 0.0);
    hash_vec(digest, v.position);
    hash_vec(digest, v.normal);
}

static void layers(struct zcontract_digest *digest, zbf_params p)
{
    fixture f = {0};
    torso(&f, p);
    zbf_workspace w = {f.staging, VERTICES, f.samples, VERTICES};
    zbf_garment g = shirt_desc(&f);
    assert(zbf_fit_garment(&g, &w, f.shirt, VERTICES) == ZCONTRACT_OK);
    for (size_t i = 0; i < VERTICES; ++i) {
        zbf_skin_sample s = f.skin[i];
        assert(signed_height(f.shirt[i].position, s.position, s.normal) >= g.clearance_m);
        assert(fabs(signed_height(f.shirt[i].position, s.position, s.tangent)
                    - f.shirt_bind[i].bind_offset.x) <= 1e-12);
        check_vertex(digest, f.shirt[i], s.normal);
    }
    assert(signed_height(f.shirt[1].position, f.skin[1].position, f.skin[1].normal)
                         > g.clearance_m + 0.001);

    const zbf_inner_layer inner = {g.layer, g.binding, f.shirt, VERTICES};
    g.layer = ZBF_JACKET_COAT;
    g.binding = f.jacket_bind;
    g.inner = &inner;
    g.inner_count = 1;
    g.clearance_m = 0.016;
    assert(zbf_fit_garment(&g, &w, f.jacket, VERTICES) == ZCONTRACT_OK);
    for (size_t i = 0; i < VERTICES; ++i) {
        size_t k = f.jacket_bind[i].sample;
        zbf_skin_sample s = f.skin[k];
        assert(signed_height(f.jacket[i].position, f.shirt[k].position, s.normal)
               >= g.clearance_m);
        check_vertex(digest, f.jacket[i], s.normal);
    }
}

static void invalid_params(void)
{
    const struct { size_t offset; double value; } cases[] = {
        {offsetof(zbf_params, height_m), 0}, {offsetof(zbf_params, height_m), 2.16},
        {offsetof(zbf_params, height_m), NAN}, {offsetof(zbf_params, weight_bmi_norm), INFINITY},
        {offsetof(zbf_params, weight_bmi_norm), -1.01}, {offsetof(zbf_params, muscularity), -0.01},
        {offsetof(zbf_params, muscularity), 1.01}, {offsetof(zbf_params, shoulder_ratio), 1.26},
        {offsetof(zbf_params, hip_ratio), 0.79}, {offsetof(zbf_params, leg_ratio), 0.55},
        {offsetof(zbf_params, arm_ratio), 0.37}, {offsetof(zbf_params, head_scale), 1.16}
    };
    zbf_skeleton out;
    unsigned char old[sizeof out];
    memset(&out, 0xa5, sizeof out);
    memcpy(old, &out, sizeof old);
    assert(zbf_solve_skeleton(NULL, &out) != ZCONTRACT_OK);
    assert(memcmp(old, &out, sizeof old) == 0);
    assert(zbf_solve_skeleton(&presets[0], NULL) != ZCONTRACT_OK);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        zbf_params p = presets[0];
        memcpy((unsigned char *)&p + cases[i].offset, &cases[i].value, sizeof(double));
        assert(zbf_solve_skeleton(&p, &out) != ZCONTRACT_OK);
        assert(memcmp(old, &out, sizeof old) == 0);
    }
}

typedef enum {
    NULL_SKIN, NULL_WORK, SHORT_OUT, SHORT_WORK, SHORT_ENVELOPE, BAD_LAYER,
    BAD_EASE, NAN_POINT, INF_NORMAL, ZERO_NORMAL, NONORTHOGONAL_FRAME,
    NAN_OFFSET, BAD_BINDING, BAD_TRIANGLE, BAD_INNER, BAD_LAYER_ORDER, ALIAS, OVERFLOW
} defect;

static void damage_mesh(defect d, fixture *f, zbf_inner_layer *inner, zbf_layer layer)
{
    switch (d) {
    case NAN_POINT: f->skin[VERTICES-1].position.x = NAN; break;
    case INF_NORMAL: f->skin[0].normal.x = INFINITY; break;
    case ZERO_NORMAL: f->skin[0].normal = (zb_vec){0}; break;
    case NONORTHOGONAL_FRAME: f->skin[0].tangent = f->skin[0].normal; break;
    case NAN_OFFSET: f->shirt_bind[VERTICES-1].bind_offset.z = NAN; break;
    case BAD_BINDING: f->shirt_bind[0].sample = VERTICES; break;
    case BAD_TRIANGLE: f->triangles[TRIANGLES-1].vertex[1] = VERTICES; break;
    case BAD_INNER: f->jacket[VERTICES-1].position.z = INFINITY; break;
    case BAD_LAYER_ORDER: inner->layer = layer; break;
    case ALIAS: inner->vertices = f->shirt; break;
    default: break;
    }
}

static void damage(defect d, fixture *f, zbf_garment *g, zbf_workspace *w,
                   zbf_inner_layer *inner)
{
    switch (d) {
    case NULL_SKIN: g->skin = NULL; break;
    case SHORT_WORK: --w->vertex_capacity; break;
    case SHORT_ENVELOPE: --w->skin_capacity; break;
    case BAD_LAYER: g->layer = (zbf_layer)9; break;
    case BAD_EASE: g->clearance_m = NAN; break;
    case OVERFLOW: g->clearance_m = DBL_MAX; f->shirt_bind[0].bind_offset.z = -DBL_MAX; break;
    default: damage_mesh(d, f, inner, g->layer); break;
    }
}

static void invalid_garments(void)
{
    const defect cases[] = {
        NULL_SKIN, NULL_WORK, SHORT_OUT, SHORT_WORK, SHORT_ENVELOPE, BAD_LAYER,
        BAD_EASE, NAN_POINT, INF_NORMAL, ZERO_NORMAL, NONORTHOGONAL_FRAME, NAN_OFFSET,
        BAD_BINDING, BAD_TRIANGLE, BAD_INNER, BAD_LAYER_ORDER, ALIAS, OVERFLOW
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        fixture f = {0};
        torso(&f, presets[0]);
        for (size_t j = 0; j < VERTICES; ++j)
            f.jacket[j] = (zb_vertex){f.skin[j].position, f.skin[j].normal};
        zbf_workspace w = {f.staging, VERTICES, f.samples, VERTICES};
        zbf_inner_layer inner = {ZBF_UNDERLAYER, f.shirt_bind, f.jacket, VERTICES};
        zbf_garment g = shirt_desc(&f);
        g.inner = &inner;
        g.inner_count = 1;
        unsigned char old[sizeof f.shirt];
        memset(f.shirt, 0x5a, sizeof f.shirt);
        memcpy(old, f.shirt, sizeof old);
        damage(cases[i], &f, &g, &w, &inner);
        const zbf_workspace *work = cases[i] == NULL_WORK ? NULL : &w;
        size_t capacity = cases[i] == SHORT_OUT ? VERTICES - 1 : VERTICES;
        assert(zbf_fit_garment(&g, work, f.shirt, capacity) != ZCONTRACT_OK);
        assert(memcmp(f.shirt, old, sizeof old) == 0);
    }
}

static void extreme_geometry(void)
{
    const zbf_triangle tri = {{0, 1, 2}};
    zbf_binding bind[] = {{.sample = 0}, {.sample = 1}, {.sample = 2}};
    zbf_skin_sample skin[] = {
        {{0, 0, 0}, {0, 0, 1}, {1, 0, 0}},
        {{0, 0, 1}, {0, 0, 1}, {1, 0, 0}},
        {{DBL_TRUE_MIN, -DBL_TRUE_MIN, 0}, {0, 0, 1}, {1, 0, 0}}
    };
    zbf_garment g = {skin, 3, bind, 3, &tri, 1, NULL, 0, ZBF_UNDERLAYER, 0};
    zbf_fit_vertex staging[3];
    zbf_fit_sample samples[3];
    const zbf_workspace w = {staging, 3, samples, 3};
    zb_vertex fitted[3];
    assert(zbf_fit_garment(&g, &w, fitted, 3) == ZCONTRACT_OK);
    assert(fitted[0].normal.x > 0.0 && fitted[0].normal.y > 0.0);
    assert(fabs(hypot(fitted[0].normal.x, fitted[0].normal.y) - 1.0) <= 1e-12);

    skin[0] = (zbf_skin_sample){{-0x1p53, 0, 0}, {1, 0, 0}, {0, 1, 0}};
    bind[1] = (zbf_binding){0, {1, 0, 0}};
    bind[2] = (zbf_binding){0, {0, 1, 0}};
    const zb_vertex inner_vertex = {{0.75, 0, 0}, {1, 0, 0}};
    const zbf_inner_layer inner = {g.layer, bind, &inner_vertex, 1};
    g.inner = &inner;
    g.inner_count = 1;
    g.layer = ZBF_SHIRT_PANTS;
    g.clearance_m = 0.0;
    assert(zbf_fit_garment(&g, &w, fitted, 3) == ZCONTRACT_OK);
    for (size_t i = 0; i < 3; ++i)
        assert(fitted[i].position.x - inner_vertex.position.x >= g.clearance_m);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    sweep(&digest);
    layers(&digest, presets[0]);
    layers(&digest, presets[3]);
    invalid_params();
    invalid_garments();
    extreme_geometry();
    uint64_t result = zcontract_digest_finish(&digest);
    assert(result == GOLDEN);
    printf("%016" PRIx64 "\n", result);
    return 0;
}
