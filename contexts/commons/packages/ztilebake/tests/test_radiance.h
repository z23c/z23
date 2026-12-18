/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t invalidate_pair(bench *b, const ztb_aabb *bounds,
                                const ztb_aabb *box, double margin)
{
    uint64_t initial;
    run_order(b, 0, &initial);
    size_t dirty;
    OK(ztb_invalidate(&b->bake, bounds, TARGETS, &spatial_bounds()[0], box,
                      margin, 99, &dirty));
    assert(dirty == 2 && b->dirty[0]);
    return b->bake.job.light_config_hash;
}

static void test_cross_lineage(void)
{
    static bench a, b;
    const ztb_aabb *bounds = spatial_bounds();
    uint64_t config = invalidate_pair(&a, bounds, &bounds[1], 0);
    uint64_t other = invalidate_pair(&b, bounds, &bounds[2], 0);
    assert(a.dirty[1] && b.dirty[2]);
    assert(config != other);
    payload p;
    make_payload(&p, &a, 0);
    OK(ztb_admit(&a.bake, &p.result));
    expect_reject(&b, &p.result, ZTB_ERR_MISMATCH);

    ztb_aabb box = bounds[1];
    box.min[1] = -0.0;
    assert(config == invalidate_pair(&b, bounds, &box, -0.0));
    box.min[0] = 2.25;
    assert(config != invalidate_pair(&b, bounds, &box, 0));
    assert(config != invalidate_pair(&b, bounds, &bounds[1], 0.25));

    ztb_aabb swapped[TARGETS];
    memcpy(swapped, bounds, sizeof swapped);
    swapped[1] = bounds[2];
    swapped[2] = bounds[1];
    assert(config != invalidate_pair(&b, swapped, &bounds[1], 0));
}

enum {
    RAD_TW = 8,
    RAD_TH = 8,
    RAD_TEX = 64,
    RAD_TILES = 4,
    RAD_ATLAS_W = 16,
    RAD_ATLAS = 256,
    RAD_SAMPLES = 32,
    RAD_CHUNK = 8,
    RAD_UNITS = 16,
    RAD_STAGED = 1024,
    RAD_SUN = 2 * 16 + 1,
    RAD_SHADOW = 4 * 16 + 12,
    RAD_INTERIOR = 6 * 16 + 4
};

static ztb_job rad_job(void)
{
    return (ztb_job){.world_root_hash = UINT64_C(0x71e5a11e5a11),
                     .light_config_hash = UINT64_C(0x11a77e11a77),
                     .integrator_version = 1, .tiles_x = 2, .tiles_y = 2,
                     .tile_width = RAD_TW, .tile_height = RAD_TH,
                     .total_samples = RAD_SAMPLES, .samples_per_chunk = RAD_CHUNK};
}

static ztb_key rad_key(const ztb_job *job, uint32_t tile, uint64_t start,
                       uint64_t count)
{
    return (ztb_key){job->world_root_hash, job->light_config_hash,
                     job->integrator_version, tile, start, count};
}

static void put_box(ztb_surface *s, double x0, double y0, double z0, double x1,
                    double y1, double z1, float ar, float ag, float ab,
                    float rough, float er, float eg, float eb)
{
    s->box.min[0] = x0;
    s->box.min[1] = y0;
    s->box.min[2] = z0;
    s->box.max[0] = x1;
    s->box.max[1] = y1;
    s->box.max[2] = z1;
    s->albedo[0] = ar;
    s->albedo[1] = ag;
    s->albedo[2] = ab;
    s->roughness = rough;
    s->emissive[0] = er;
    s->emissive[1] = eg;
    s->emissive[2] = eb;
}

static void put_point(ztb_light *L, float x, float y, float z, float r, float g,
                      float b)
{
    memset(L, 0, sizeof *L);
    L->kind = ZTB_LIGHT_POINT;
    L->position[0] = x;
    L->position[1] = y;
    L->position[2] = z;
    L->radiance[0] = r;
    L->radiance[1] = g;
    L->radiance[2] = b;
}

static void put_area(ztb_light *L)
{
    memset(L, 0, sizeof *L);
    L->kind = ZTB_LIGHT_AREA;
    L->position[0] = 0.30f;
    L->position[1] = 2.65f;
    L->position[2] = 0.30f;
    L->edge_u[0] = 1.40f;
    L->edge_v[2] = 1.30f;
    L->radiance[0] = 1.60f;
    L->radiance[1] = 1.55f;
    L->radiance[2] = 1.40f;
}

static void room(ztb_scene *s, int doorway)
{
    memset(s, 0, sizeof *s);
    s->tiles_x = 2;
    s->tiles_y = 2;
    s->sky[0] = 0.03f;
    s->sky[1] = 0.032f;
    s->sky[2] = 0.040f;
    s->receiver_u[0] = 4.f;
    s->receiver_v[2] = 4.f;
    s->receiver_n[1] = 1.f;
    s->receiver_albedo[0] = s->receiver_albedo[1] = s->receiver_albedo[2] = 0.72f;
    s->receiver_roughness = 0.55f;
    put_box(&s->surfaces[0], 0, -0.25, 0, 4, 0, 4, 0.70f, 0.70f, 0.68f, 0.80f, 0, 0, 0);
    put_box(&s->surfaces[1], 0, 2.70, 0, 4, 2.95, 4, 0.75f, 0.75f, 0.75f, 0.90f, 0, 0, 0);
    put_box(&s->surfaces[2], -0.20, 0, 0, 0, 2.70, 4, 0.75f, 0.18f, 0.14f, 0.70f, 0, 0, 0);
    put_box(&s->surfaces[3], 4, 0, 0, 4.20, 2.70, 4, 0.16f, 0.62f, 0.22f, 0.70f, 0, 0, 0);
    put_box(&s->surfaces[4], 0, 0, -0.20, 4, 2.70, 0, 0.70f, 0.70f, 0.70f, 0.80f, 0, 0, 0);
    put_box(&s->surfaces[5], 0, 0, 4, 4, 2.70, 4.20, 0.70f, 0.70f, 0.70f, 0.80f, 0, 0, 0);
    put_box(&s->surfaces[6], 2.35, 0.15, 0.40, 2.55, 2.20, 3.40, 0.80f, 0.80f, 0.78f, 0.40f,
            3.50f, 3.00f, 2.20f);
    s->surface_count = 7;
    if (doorway) {
        put_box(&s->surfaces[7], 1.85, 0, 0, 2.12, 2.55, 3.55, 0.05f, 0.05f, 0.05f, 0.90f,
                0, 0, 0);
        s->surface_count = 8;
    }
    put_point(&s->lights[0], 0.70f, 2.35f, 1.15f, 28.f, 26.f, 20.f);
    put_point(&s->lights[1], 0.40f, 1.50f, 0.55f, 5.f, 4.5f, 3.5f);
    put_area(&s->lights[2]);
    s->light_count = 3;
}

static float luma(const float *rgb, size_t i)
{
    return rgb[i * 3] + rgb[i * 3 + 1] + rgb[i * 3 + 2];
}

static void scatter(float *atlas, uint32_t tile, const float *tex)
{
    uint32_t tx = tile % 2, ty = tile / 2;
    for (uint32_t y = 0; y < RAD_TH; ++y)
        for (uint32_t x = 0; x < RAD_TW; ++x) {
            size_t e = (size_t)y * RAD_TW + x;
            size_t a = ((size_t)ty * RAD_TH + y) * RAD_ATLAS_W + (size_t)tx * RAD_TW + x;
            atlas[a * 3] = tex[e * 3];
            atlas[a * 3 + 1] = tex[e * 3 + 1];
            atlas[a * 3 + 2] = tex[e * 3 + 2];
        }
}

static void bake_single(const ztb_scene *scene, float *atlas)
{
    ztb_job job = rad_job();
    for (uint32_t tile = 0; tile < RAD_TILES; ++tile) {
        float tex[RAD_TEX * 3];
        ztb_key key = rad_key(&job, tile, 0, RAD_SAMPLES);
        OK(ztb_trace_unit(scene, &key, RAD_TW, RAD_TH, tex, RAD_TEX * 3));
        scatter(atlas, tile, tex);
    }
}

static void admit_means(ztb_bake *bake, const ztb_unit *u, const float *mean)
{
    double sum[RAD_TEX * 3];
    uint64_t counts[RAD_TEX];
    assert(u->element_count == RAD_TEX);
    for (uint32_t e = 0; e < RAD_TEX; ++e) {
        counts[e] = u->key.sample_count;
        for (int c = 0; c < 3; ++c)
            sum[e * 3 + c] = (double)mean[e * 3 + c] * (double)u->key.sample_count;
    }
    ztb_result result = {.key = u->key, .element_count = u->element_count,
                         .rgb_sum = sum, .sample_counts = counts};
    OK(ztb_admit(bake, &result));
}

static void bake_distributed(const ztb_scene *scene, float *atlas)
{
    static ztb_unit units[RAD_UNITS];
    static double rgb[RAD_STAGED * 3], sums[RAD_ATLAS * 3], means[RAD_ATLAS * 3];
    static uint64_t counts[RAD_STAGED], out_counts[RAD_ATLAS];
    static uint8_t admitted[RAD_UNITS], dirty[RAD_TILES];
    ztb_job job = rad_job();
    size_t n = 0, elements = 0;
    OK(ztb_plan(&job, units, RAD_UNITS, &n, &elements));
    assert(n == RAD_UNITS && elements == RAD_STAGED);
    ztb_storage storage = {rgb, RAD_STAGED * 3, counts, RAD_STAGED,
                           admitted, RAD_UNITS, dirty, RAD_TILES};
    ztb_bake bake;
    OK(ztb_init(&bake, &job, units, n, &storage));
    for (size_t i = 0; i < n; ++i) {
        float chunk[RAD_TEX * 3];
        OK(ztb_trace_unit(scene, &units[i].key, RAD_TW, RAD_TH, chunk, RAD_TEX * 3));
        if (units[i].key.sample_start == RAD_CHUNK) {
            float again[RAD_TEX * 3];
            OK(ztb_trace_unit(scene, &units[i].key, RAD_TW, RAD_TH, again, RAD_TEX * 3));
            assert(memcmp(chunk, again, sizeof chunk) == 0);
            admit_means(&bake, &units[i], again);
        } else {
            admit_means(&bake, &units[i], chunk);
        }
    }
    ztb_output output = {sums, RAD_ATLAS * 3, means, RAD_ATLAS * 3, out_counts, RAD_ATLAS};
    OK(ztb_merge(&bake, &output));
    ztb_progress_info progress;
    OK(ztb_progress(&bake, &progress));
    assert(progress.complete && progress.admitted_count == RAD_UNITS);
    for (size_t i = 0; i < RAD_ATLAS; ++i) assert(out_counts[i] == RAD_SAMPLES);
    for (size_t i = 0; i < RAD_ATLAS * 3; ++i) atlas[i] = (float)means[i];
}

static uint64_t fnv_rgb(const float *rgb, size_t n)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i) {
        uint32_t bits;
        memcpy(&bits, &rgb[i], sizeof bits);
        for (int b = 0; b < 4; ++b) {
            h = (h ^ (uint8_t)bits) * UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return h;
}

static void test_radiance_equivalence(void)
{
    ztb_scene closed, opened;
    float single[RAD_ATLAS * 3], dist[RAD_ATLAS * 3], open_rgb[RAD_ATLAS * 3];
    room(&closed, 1);
    room(&opened, 0);
    bake_single(&closed, single);
    bake_distributed(&closed, dist);
    float err = -1.f;
    OK(ztb_verify_equivalence(single, dist, RAD_ATLAS * 3, 1e-5f, &err));
    assert(err <= 1e-5f && err >= 0.f);
    assert(luma(single, RAD_SHADOW) < luma(single, RAD_SUN));
    bake_single(&opened, open_rgb);
    assert(luma(open_rgb, RAD_INTERIOR) > luma(single, RAD_INTERIOR) + 1e-3f);
    uint64_t digest = fnv_rgb(single, RAD_ATLAS * 3);
    assert(digest == UINT64_C(0x5d9ecb94f39189b9));
    printf("ztilebake radiance=%016" PRIx64 "\n", digest);
}

static void fill_rgb(float *v, size_t n, float fill)
{
    for (size_t i = 0; i < n; ++i) v[i] = fill;
}

static void expect_trace(const ztb_scene *scene, const ztb_key *key, uint32_t tw,
                         uint32_t th, float *out, size_t cap, ztb_status want)
{
    assert(ztb_trace_unit(scene, key, tw, th, out, cap) == want);
    if (out) {
        for (size_t i = 0; i < RAD_TEX * 3; ++i) assert(out[i] == 3.25f);
    }
}

static void test_radiance_guards(void)
{
    ztb_scene scene;
    room(&scene, 1);
    ztb_job job = rad_job();
    ztb_key key = rad_key(&job, 0, 0, RAD_SAMPLES);
    float out[RAD_TEX * 3];
    fill_rgb(out, RAD_TEX * 3, 3.25f);
    expect_trace(NULL, &key, RAD_TW, RAD_TH, out, RAD_TEX * 3, ZTB_ERR_ARG);
    expect_trace(&scene, NULL, RAD_TW, RAD_TH, out, RAD_TEX * 3, ZTB_ERR_ARG);
    assert(ztb_trace_unit(&scene, &key, RAD_TW, RAD_TH, NULL, RAD_TEX * 3) == ZTB_ERR_ARG);
    expect_trace(&scene, &key, 0, RAD_TH, out, RAD_TEX * 3, ZTB_ERR_ARG);
    expect_trace(&scene, &key, RAD_TW, 0, out, RAD_TEX * 3, ZTB_ERR_ARG);
    expect_trace(&scene, &key, RAD_TW, RAD_TH, out, RAD_TEX * 3 - 1, ZTB_ERR_CAPACITY);
    ztb_key empty = key;
    empty.sample_count = 0;
    expect_trace(&scene, &empty, RAD_TW, RAD_TH, out, RAD_TEX * 3, ZTB_ERR_RANGE);
    scene.surfaces[0].albedo[0] = NAN;
    expect_trace(&scene, &key, RAD_TW, RAD_TH, out, RAD_TEX * 3, ZTB_ERR_VALUE);
    room(&scene, 1);
    scene.lights[0].radiance[1] = NAN;
    expect_trace(&scene, &key, RAD_TW, RAD_TH, out, RAD_TEX * 3, ZTB_ERR_VALUE);
    room(&scene, 1);
    scene.lights[1].radiance[0] = INFINITY;
    expect_trace(&scene, &key, RAD_TW, RAD_TH, out, RAD_TEX * 3, ZTB_ERR_VALUE);

    float err = -4.f;
    float a[4] = {1.f, 2.f, 3.f, 4.f}, b[4] = {1.f, 2.f, 3.f, 4.f};
    assert(ztb_verify_equivalence(NULL, b, 4, 1.f, &err) == ZTB_ERR_ARG);
    assert(ztb_verify_equivalence(a, NULL, 4, 1.f, &err) == ZTB_ERR_ARG);
    assert(ztb_verify_equivalence(a, b, 4, 1.f, NULL) == ZTB_ERR_ARG);
    assert(ztb_verify_equivalence(a, b, 0, 1.f, &err) == ZTB_ERR_ARG);
    assert(err == -4.f);
    assert(ztb_verify_equivalence(a, b, 4, -0.1f, &err) == ZTB_ERR_VALUE);
    assert(err == -4.f);
    a[1] = NAN;
    assert(ztb_verify_equivalence(a, b, 4, 1.f, &err) == ZTB_ERR_VALUE);
    assert(err == -4.f);
    a[1] = 2.f;
    b[2] = INFINITY;
    assert(ztb_verify_equivalence(a, b, 4, 1.f, &err) == ZTB_ERR_VALUE);
    assert(err == -4.f && a[0] == 1.f && b[0] == 1.f);
    b[2] = 3.f;
    assert(ztb_verify_equivalence(a, a, 4, 1.f, &err) == ZTB_ERR_ALIAS);
    assert(ztb_verify_equivalence(a, a + 1, 3, 1.f, &err) == ZTB_ERR_ALIAS);
    assert(err == -4.f);
    b[0] = 2.f;
    float mismatch = -1.f;
    assert(ztb_verify_equivalence(a, b, 4, 0.1f, &mismatch) == ZTB_ERR_MISMATCH);
    assert(mismatch > 0.1f);
}

static void test_radiance(void)
{
    test_radiance_guards();
    test_radiance_equivalence();
}
