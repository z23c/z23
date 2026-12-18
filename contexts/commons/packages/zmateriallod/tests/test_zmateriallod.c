/* SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "zcontract/zcontract.h"
#include "zmateriallod/zmateriallod.h"

static const zml_material materials[] = {
    { /* Clearcoat car paint */
        .surface = {{{0.54f, 0.075f, 0.04f, 1}, 0.45f, 0.23f, 0.55f, {0}, 1, 0.8f},
                    .clearcoat = 0.8, .clearcoat_roughness = 0.22, .anisotropy = 0.2},
        .detail_normal_var = 0.08, .sheen = 0.06
    },
    { /* Glossy asphalt */
        .surface.base = {{0.08f, 0.075f, 0.07f, 1}, 0, 0.29f, 0.46f, {0}, 0.8f, 1},
        .detail_normal_var = 0.16
    },
    { /* Brick */
        .surface.base = {{0.41f, 0.17f, 0.11f, 1}, 0, 0.72f, 0.42f, {0}, 1, 1},
        .detail_normal_var = 0.14
    },
    { /* Foliage */
        .surface.base = {{0.12f, 0.38f, 0.08f, 1}, 0, 0.53f, 0.47f, {0}, 1, 0.9f},
        .detail_normal_var = 0.05, .sheen = 0.14, .subsurface = 0.26,
        .scatter_color = {0.29, 0.56, 0.09}
    },
    { /* Painted metal */
        .surface = {{{0.16f, 0.38f, 0.66f, 1}, 0.78f, 0.34f, 0.52f, {0}, 1, 1},
                    .anisotropy = -0.55},
        .detail_normal_var = 0.09
    },
    { /* Rough stone */
        .surface.base = {{0.35f, 0.34f, 0.28f, 1}, 0, 0.83f, 0.5f, {0}, 0.7f, 1},
        .detail_normal_var = 0.24
    }
};

static void hash_value(struct zcontract_digest *digest, double value)
{
    uint32_t n = (uint32_t)lround(value*100000);
    uint8_t bytes[] = {(uint8_t)n, (uint8_t)(n >> 8), (uint8_t)(n >> 16), (uint8_t)(n >> 24)};
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void check_costs(const zml_variant variants[4])
{
    const unsigned masks[] = {
        ZML_NORMAL_MAP | ZML_CLEARCOAT | ZML_SUBSURFACE | ZML_ANISOTROPY |
        ZML_DETAIL_MAP | ZML_PARALLAX | ZML_AO_MAP,
        ZML_NORMAL_MAP | ZML_CLEARCOAT | ZML_AO_MAP, ZML_AO_MAP, 0
    };
    for (int i = 0; i < 4; ++i) {
        assert(variants[i].features == masks[i]);
        assert(zmat_pbr_validate(&variants[i].material.surface.base));
    }
    for (int i = 1; i < 4; ++i) {
        assert(variants[i-1].alu_ops > variants[i].alu_ops);
        assert(variants[i-1].tex_samples > variants[i].tex_samples);
    }
    assert(variants[3].alu_ops*100 <= 35*variants[0].alu_ops);
    assert(variants[3].tex_samples == 1);
}

static void check_variance(zml_material material)
{
    float previous = 0;
    for (int i = 0; i <= 10; ++i) {
        material.detail_normal_var = i/10.0;
        zml_variant standard;
        assert(zml_simplify(&material, ZML_TIER1_STANDARD, &standard));
        float r = standard.material.surface.base.roughness;
        double source = material.surface.base.roughness;
        assert(fabs(r-sqrt(fmin(1, source*source+material.detail_normal_var))) < 1e-7);
        assert(r >= previous);
        previous = r;
    }
}

static void check_directional(const zml_variant *v)
{
    for (int i = 0; i <= 64; ++i) {
        double rgb[3];
        assert(zml_directional_reflectance(v, i/64.0, rgb));
        for (int c = 0; c < 3; ++c)
            assert(rgb[c] >= 0 && rgb[c] <= 1);
    }
}

static void check_energy(const zml_variant variants[4], struct zcontract_digest *digest)
{
    for (int i = 0; i < 4; ++i)
        check_directional(&variants[i]);
    for (int i = 1; i < 4; ++i) {
        zml_drift drift;
        assert(zml_energy_drift(&variants[i-1], &variants[i], &drift));
        assert(drift.absolute <= 0.05);
        assert(drift.relative <= 0.05);
        hash_value(digest, drift.after);
        assert(zml_energy_drift(&variants[ZML_TIER0_FULL], &variants[i], &drift));
        assert(drift.absolute <= 0.05);
        assert(drift.relative <= 0.05);
    }
}

static void sweep(const zml_variant variants[4], struct zcontract_digest *digest)
{
    zml_tier state = ZML_TIER0_FULL;
    unsigned visited = 0;
    for (int distance = 2; distance <= 600; distance += 2) {
        zml_view view = {distance, 768.0/distance, TIER_MEDIUM_RASTER};
        zml_selection result;
        zml_tier prior = state;
        assert(zml_select_tier(&zml_default_policy, &view, &state, &result));
        assert(result.stable == state && state >= prior);
        assert(result.fine <= result.coarse && result.coarse-result.fine <= 1);
        assert(result.coarse_weight >= 0 && result.coarse_weight <= 1);
        visited |= 1u << state;
        hash_value(digest, state);
        hash_value(digest, result.coarse_weight);
        hash_value(digest, variants[state].material.surface.base.roughness);
        hash_value(digest, variants[state].features);
        hash_value(digest, variants[state].alu_ops);
        hash_value(digest, variants[state].tex_samples);
    }
    assert(visited == 15);
}

static zml_selection select_at(int boundary, double score, bool footprint, zml_tier *state)
{
    const zml_policy *p = &zml_default_policy;
    zml_view v = {0, 1000, TIER_MEDIUM_RASTER};
    if (footprint)
        v.px_per_m = p->px_per_m[boundary]/score;
    else
        v.distance_m = p->distance_m[boundary]*score;
    zml_selection result;
    assert(zml_select_tier(p, &v, state, &result));
    return result;
}

static void check_band(int boundary, bool footprint)
{
    zml_tier fine = (zml_tier)boundary, coarse = (zml_tier)(boundary+1);
    zml_tier outward = fine, inward = coarse;
    for (int i = 0; i < 64; ++i) {
        double score = i % 2 ? 0.95 : 1.05;
        zml_selection a = select_at(boundary, score, footprint, &outward);
        zml_selection b = select_at(boundary, score, footprint, &inward);
        assert(outward == fine && inward == coarse);
        assert(a.fine == fine && a.coarse == coarse);
        assert(a.coarse_weight == b.coarse_weight);
    }
    zml_selection low = select_at(boundary, 0.88001, footprint, &outward);
    zml_selection high = select_at(boundary, 1.11999, footprint, &outward);
    assert(low.coarse_weight < 1e-6 && high.coarse_weight > 1-1e-6);
    select_at(boundary, 1.13, footprint, &outward);
    select_at(boundary, 0.87, footprint, &inward);
    assert(outward == coarse && inward == fine);
}

static void check_quality(void)
{
    zml_tier state = ZML_TIER0_FULL;
    zml_selection result;
    const zrc_tier quality[] = {TIER_ULTRA_RT, TIER_HIGH_HYBRID, TIER_MEDIUM_RASTER, TIER_LOW_FALLBACK};
    double coarse_weight = 0;
    for (int i = 0; i < 4; ++i) {
        zml_view view = {24, 1000, quality[i]};
        zml_tier prev_tier = state;
        assert(zml_select_tier(&zml_default_policy, &view, &state, &result));
        assert(result.stable == state);
        if (result.stable == prev_tier) {
            assert(result.coarse_weight >= coarse_weight);
        } else {
            assert(prev_tier == ZML_TIER0_FULL && result.stable == ZML_TIER1_STANDARD);
            assert(result.fine == state && result.coarse == state);
            assert(coarse_weight == 0.5 && result.coarse_weight == 0);
        }
        coarse_weight = result.coarse_weight;
    }
    assert(state == ZML_TIER1_STANDARD);
    zml_view extreme = {DBL_MAX, 0, TIER_ULTRA_RT};
    assert(zml_select_tier(&zml_default_policy, &extreme, &state, &result));
    assert(state == ZML_TIER3_IMPOSTOR);
}

static void reject_view(const zml_policy *p, const zml_view *v, zml_tier initial)
{
    zml_selection out;
    unsigned char snapshot[sizeof out];
    memset(&out, 0xa5, sizeof out);
    memcpy(snapshot, &out, sizeof out);
    zml_tier state = initial;
    assert(!zml_select_tier(p, v, &state, &out));
    assert(memcmp(&state, &initial, sizeof state) == 0);
    assert(memcmp(&out, snapshot, sizeof out) == 0);
}

static void invalid_selection(void)
{
    const zml_view views[] = {
        {-1, 32, TIER_MEDIUM_RASTER}, {INFINITY, 32, TIER_MEDIUM_RASTER},
        {NAN, 32, TIER_MEDIUM_RASTER}, {2, -1, TIER_MEDIUM_RASTER},
        {2, INFINITY, TIER_MEDIUM_RASTER}, {2, NAN, TIER_MEDIUM_RASTER},
        {2, 32, (zrc_tier)4}
    };
    const zml_policy policies[] = {
        {{24, 24, 260}, {32, 8, 2}, 0.12},
        {{24, 90, 260}, {32, 33, 2}, 0.12},
        {{24, 90, INFINITY}, {32, 8, 2}, 0.12},
        {{24, 90, 260}, {32, 8, NAN}, 0.12},
        {{24, 90, 260}, {32, 8, 2}, -0.12},
        {{24, 90, 260}, {32, 8, 2}, NAN}
    };
    zml_view valid = {2, 32, TIER_MEDIUM_RASTER};
    for (size_t i = 0; i < sizeof views/sizeof *views; ++i)
        reject_view(&zml_default_policy, &views[i], ZML_TIER2_FAST);
    for (size_t i = 0; i < sizeof policies/sizeof *policies; ++i)
        reject_view(&policies[i], &valid, ZML_TIER2_FAST);
    reject_view(NULL, &valid, ZML_TIER2_FAST);
    reject_view(&zml_default_policy, NULL, ZML_TIER2_FAST);
    reject_view(&zml_default_policy, &valid, (zml_tier)9);
    zml_tier state = ZML_TIER2_FAST;
    zml_selection out;
    memset(&out, 0x5a, sizeof out);
    unsigned char snapshot[sizeof out];
    memcpy(snapshot, &out, sizeof out);
    assert(!zml_select_tier(&zml_default_policy, &valid, NULL, &out));
    assert(memcmp(&out, snapshot, sizeof out) == 0);
    assert(!zml_select_tier(&zml_default_policy, &valid, &state, NULL));
    assert(state == ZML_TIER2_FAST);
}

static void reject_material(const zml_material *m, zml_tier tier)
{
    zml_variant out;
    unsigned char snapshot[sizeof out];
    memset(&out, 0x96, sizeof out);
    memcpy(snapshot, &out, sizeof out);
    assert(!zml_simplify(m, tier, &out));
    assert(memcmp(&out, snapshot, sizeof out) == 0);
}

static void invalid_material(void)
{
    zml_material m = materials[0];
    struct { void *field; bool is_float; double bad; } cases[] = {
        {&m.surface.base.roughness, true, NAN}, {&m.surface.base.roughness, true, INFINITY},
        {&m.surface.base.roughness, true, -0.1}, {&m.surface.base.base_color[0], true, 1.1},
        {&m.detail_normal_var, false, NAN}, {&m.detail_normal_var, false, INFINITY},
        {&m.detail_normal_var, false, -0.01}, {&m.surface.clearcoat_roughness, false, NAN},
        {&m.surface.clearcoat_roughness, false, 0}, {&m.surface.anisotropy, false, INFINITY},
        {&m.surface.clearcoat, false, NAN}, {&m.sheen, false, 1.1},
        {&m.subsurface, false, -0.1}, {&m.scatter_color[0], false, INFINITY}
    };
    for (size_t i = 0; i < sizeof cases/sizeof *cases; ++i) {
        m = materials[0];
        if (cases[i].is_float)
            *(float *)cases[i].field = (float)cases[i].bad;
        else
            *(double *)cases[i].field = cases[i].bad;
        reject_material(&m, ZML_TIER2_FAST);
    }
    reject_material(NULL, ZML_TIER2_FAST);
    reject_material(&materials[0], (zml_tier)9);
    assert(!zml_simplify(&materials[0], ZML_TIER2_FAST, NULL));
}

static void invalid_audit(void)
{
    zml_variant full, bad;
    assert(zml_simplify(&materials[0], ZML_TIER0_FULL, &full));
    assert(zml_simplify(&materials[0], ZML_TIER2_FAST, &bad));
    zml_drift drift;
    unsigned char snapshot[sizeof drift];
    memset(&drift, 0x3c, sizeof drift);
    memcpy(snapshot, &drift, sizeof drift);
    bad.alu_ops = -1;
    assert(!zml_energy_drift(&full, &bad, &drift));
    bad.alu_ops = 38;
    bad.tex_samples = -1;
    assert(!zml_energy_drift(&bad, &full, &drift));
    assert(!zml_energy_drift(NULL, &full, &drift));
    assert(!zml_energy_drift(&full, NULL, &drift));
    assert(!zml_energy_drift(&full, &full, NULL));
    assert(memcmp(&drift, snapshot, sizeof drift) == 0);
    double rgb[] = {1, 2, 3}, saved[] = {1, 2, 3};
    assert(!zml_directional_reflectance(&bad, 0.5, rgb));
    assert(!zml_directional_reflectance(&full, NAN, rgb));
    assert(!zml_directional_reflectance(NULL, 0.5, rgb));
    assert(!zml_directional_reflectance(&full, 0.5, NULL));
    assert(memcmp(rgb, saved, sizeof rgb) == 0);
}

static void check_energy_extremes(void)
{
    zml_material material = {.surface.base = {.roughness = 1}, .subsurface = 1,
                             .scatter_color = {0, 0.001, 0.01}};
    zml_variant variants[4];
    for (int i = 0; i < 4; ++i)
        assert(zml_simplify(&material, (zml_tier)i, &variants[i]));
    for (int i = 1; i < 4; ++i) {
        zml_drift drift;
        assert(zml_energy_drift(&variants[0], &variants[i], &drift));
        assert(drift.relative <= 0.05);
    }
    material = (zml_material){
        .surface = {.base = {.base_color = {1, 1, 1, 1}, .metallic = 1},
                    .clearcoat = 1, .clearcoat_roughness = 0.02},
        .detail_normal_var = DBL_MAX, .sheen = 1
    };
    for (int i = 0; i < 4; ++i) {
        assert(zml_simplify(&material, (zml_tier)i, &variants[i]));
        check_directional(&variants[i]);
    }
    zml_drift drift;
    assert(zml_energy_drift(&variants[0], &variants[2], &drift));
    assert(drift.relative <= 0.05);
}

static void check_unrepresentable_energy(void)
{
    /* The full scatter color is double, while every simplified tint is float. */
    const zml_material material = {.surface.base = {.roughness = 1}, .subsurface = 1,
                                   .scatter_color = {0, 1e-60, 0}};
    zml_variant full;
    assert(zml_simplify(&material, ZML_TIER0_FULL, &full));
    zml_drift drift;
    assert(zml_energy_drift(&full, &full, &drift) && drift.before > 0);
    for (int tier = ZML_TIER1_STANDARD; tier <= ZML_TIER3_IMPOSTOR; ++tier)
        reject_material(&material, (zml_tier)tier);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < sizeof materials/sizeof *materials; ++i) {
        zml_variant variants[4];
        for (int tier = 0; tier < 4; ++tier)
            assert(zml_simplify(&materials[i], (zml_tier)tier, &variants[tier]));
        check_costs(variants);
        check_variance(materials[i]);
        check_energy(variants, &digest);
        sweep(variants, &digest);
    }
    for (int i = 0; i < 3; ++i) {
        check_band(i, false);
        check_band(i, true);
    }
    check_quality();
    invalid_selection();
    invalid_material();
    invalid_audit();
    check_energy_extremes();
    check_unrepresentable_energy();
    uint64_t golden = zcontract_digest_finish(&digest);
    assert(golden == UINT64_C(0xc02224c7286372b8));
    printf("%016" PRIx64 "\n", golden);
    return 0;
}
