/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>

#include "zfoley/zfoley.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int sample_ok(float sample)
{
    union {
        float f;
        uint32_t u;
    } bits;
    uint32_t exp;
    bits.f = sample;
    exp = (bits.u >> 23) & 0xffu;
    if (exp == 0xffu)
        return 0;
    if (exp == 0u)
        return (bits.u & 0x007fffffu) == 0u;
    return sample <= 1.0f && sample >= -1.0f;
}

static void expect_pcm(const float *pcm, uint32_t count)
{
    uint32_t i;
    for (i = 0; i < count; i++)
        assert(sample_ok(pcm[i]));
}

static float peak_of(const float *pcm, uint32_t count)
{
    float peak = 0.0f;
    uint32_t i;
    for (i = 0; i < count; i++) {
        float mag = pcm[i] < 0.0f ? -pcm[i] : pcm[i];
        if (mag > peak)
            peak = mag;
    }
    return peak;
}

static double energy_of(const float *pcm, uint32_t begin, uint32_t end)
{
    double sum = 0.0;
    uint32_t i;
    for (i = begin; i < end; i++)
        sum += (double)pcm[i] * (double)pcm[i];
    return sum;
}

static void render_wood(float impulse, float *pcm, uint32_t count)
{
    struct zfl_synth synth;
    assert(zfl_synth_init(&synth, 48000u, 0x51u) == ZFL_OK);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_WOOD_LANE, impulse, 0.3f, 7u) == ZFL_OK);
    assert(zfl_render_mono(&synth, pcm, count) == ZFL_OK);
}

static void test_presets(void)
{
    struct zfl_bank bank;
    unsigned char before[sizeof bank];
    memset(&bank, 0x5a, sizeof bank);
    memcpy(before, &bank, sizeof bank);
    assert(zfl_bank_preset((enum zfl_material)99, &bank) == ZFL_OUT_OF_RANGE);
    assert(memcmp(&bank, before, sizeof bank) == 0);
    assert(zfl_bank_preset(ZFL_MAT_WOOD_LANE, NULL) == ZFL_INVALID_ARG);
    assert(zfl_bank_preset(ZFL_MAT_WOOD_LANE, &bank) == ZFL_OK);
    assert(bank.mode_count >= 1u);
    assert(bank.modes[0].freq_hz == 95.0f);
    assert(zfl_bank_preset(ZFL_MAT_BOWLING_PIN, &bank) == ZFL_OK);
    assert(bank.modes[0].freq_hz == 520.0f);
    assert(bank.modes[1].freq_hz == 1180.0f);
    assert(bank.modes[2].freq_hz == 2450.0f);
    assert(zfl_bank_preset(ZFL_MAT_STONE, &bank) == ZFL_OK);
    assert(bank.modes[0].q_factor > 20.0f);
    assert(zfl_bank_preset(ZFL_MAT_METAL, &bank) == ZFL_OK);
    assert(bank.modes[0].decay_s > 2.0f);
    assert(zfl_bank_preset(ZFL_MAT_GLASS, &bank) == ZFL_OK);
    assert(bank.modes[0].freq_hz > 1500.0f);
    assert(zfl_bank_preset(ZFL_MAT_WATER_SPLASH, &bank) == ZFL_OK);
    assert(bank.modes[0].decay_s < 0.1f);
}

static void test_init_and_roll_reject(void)
{
    struct zfl_synth synth;
    unsigned char before[sizeof synth];
    union {
        uint32_t u;
        float f;
    } bad;
    memset(&synth, 0x3c, sizeof synth);
    memcpy(before, &synth, sizeof synth);
    assert(zfl_synth_init(NULL, 48000u, 1u) == ZFL_INVALID_ARG);
    assert(zfl_synth_init(&synth, 7999u, 1u) == ZFL_OUT_OF_RANGE);
    assert(memcmp(&synth, before, sizeof synth) == 0);
    assert(zfl_synth_init(&synth, 96001u, 1u) == ZFL_OUT_OF_RANGE);
    assert(memcmp(&synth, before, sizeof synth) == 0);
    assert(zfl_synth_init(&synth, 48000u, 1u) == ZFL_OK);
    memcpy(before, &synth, sizeof synth);
    bad.u = 0x7fc00000u;
    assert(zfl_set_roll(&synth, bad.f, 0.2f, 0.2f) == ZFL_OUT_OF_RANGE);
    assert(zfl_set_roll(&synth, -0.1f, 0.2f, 0.2f) == ZFL_OUT_OF_RANGE);
    assert(zfl_set_roll(&synth, 1.0f, 1.1f, 0.0f) == ZFL_OUT_OF_RANGE);
    assert(zfl_set_roll(&synth, 1.0f, 0.0f, -0.01f) == ZFL_OUT_OF_RANGE);
    assert(memcmp(&synth, before, sizeof synth) == 0);
    assert(zfl_set_roll(&synth, 0.0f, 0.0f, 1.0f) == ZFL_OK);
    assert(zfl_set_roll(&synth, 100.0f, 1.0f, 0.0f) == ZFL_OK);
}

static void test_impact_reject(void)
{
    struct zfl_synth synth;
    unsigned char before[sizeof synth];
    union {
        uint32_t u;
        float f;
    } bad;
    assert(zfl_synth_init(&synth, 48000u, 9u) == ZFL_OK);
    memcpy(before, &synth, sizeof synth);
    bad.u = 0x7f800000u;
    assert(zfl_trigger_impact(NULL, ZFL_MAT_WOOD_LANE, 10.0f, 0.2f, 1u) == ZFL_INVALID_ARG);
    assert(zfl_trigger_impact(&synth, (enum zfl_material)40, 10.0f, 0.2f, 1u) == ZFL_OUT_OF_RANGE);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_WOOD_LANE, 0.0f, 0.2f, 1u) == ZFL_OUT_OF_RANGE);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_WOOD_LANE, 1000.1f, 0.2f, 1u) == ZFL_OUT_OF_RANGE);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_WOOD_LANE, bad.f, 0.2f, 1u) == ZFL_OUT_OF_RANGE);
    bad.u = 0x7fc00000u;
    assert(zfl_trigger_impact(&synth, ZFL_MAT_STONE, 10.0f, bad.f, 1u) == ZFL_OUT_OF_RANGE);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_STONE, 10.0f, -0.01f, 1u) == ZFL_OUT_OF_RANGE);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_STONE, 10.0f, 1.01f, 1u) == ZFL_OUT_OF_RANGE);
    assert(memcmp(&synth, before, sizeof synth) == 0);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_GLASS, 1000.0f, 0.0f, 1u) == ZFL_OK);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_GLASS, 0.25f, 1.0f, 2u) == ZFL_OK);
}

static void test_render_reject(void)
{
    struct zfl_synth synth;
    unsigned char synth_before[sizeof synth];
    float pcm[16];
    unsigned char pcm_before[sizeof pcm];
    float *alias;
    assert(zfl_synth_init(&synth, 16000u, 4u) == ZFL_OK);
    memset(pcm, 0x5a, sizeof pcm);
    memcpy(pcm_before, pcm, sizeof pcm);
    memcpy(synth_before, &synth, sizeof synth);
    assert(zfl_render_mono(NULL, pcm, 16u) == ZFL_INVALID_ARG);
    assert(zfl_render_mono(&synth, NULL, 16u) == ZFL_INVALID_ARG);
    assert(zfl_render_mono(&synth, pcm, 0u) == ZFL_INVALID_ARG);
    assert(memcmp(pcm, pcm_before, sizeof pcm) == 0);
    assert(memcmp(&synth, synth_before, sizeof synth) == 0);
    alias = (float *)(void *)&synth;
    assert(zfl_render_mono(&synth, alias, 8u) == ZFL_INVALID_ARG);
    assert(memcmp(&synth, synth_before, sizeof synth) == 0);
}

static void test_measure_reject(void)
{
    float pcm[32];
    unsigned char before[sizeof pcm];
    struct zfl_metrics metrics;
    struct zfl_metrics saved;
    union {
        uint32_t u;
        float f;
    } bad;
    uint64_t digest = UINT64_C(0x1234);
    uint64_t *alias_digest;
    memset(pcm, 0x11, sizeof pcm);
    memcpy(before, pcm, sizeof pcm);
    memset(&metrics, 0x5a, sizeof metrics);
    saved = metrics;
    assert(zfl_measure_rms_peak(NULL, 8u, &metrics) == ZFL_INVALID_ARG);
    assert(zfl_measure_rms_peak(pcm, 0u, &metrics) == ZFL_INVALID_ARG);
    assert(zfl_measure_rms_peak(pcm, 32u, (struct zfl_metrics *)(void *)(pcm + 4)) ==
           ZFL_INVALID_ARG);
    assert(memcmp(pcm, before, sizeof pcm) == 0);
    assert(memcmp(&metrics, &saved, sizeof metrics) == 0);
    pcm[0] = 0.0f;
    pcm[1] = 0.0f;
    pcm[2] = 0.0f;
    pcm[3] = 0.0f;
    bad.u = 0x7fc00000u;
    pcm[1] = bad.f;
    assert(zfl_measure_rms_peak(pcm, 4u, &metrics) == ZFL_OUT_OF_RANGE);
    assert(memcmp(&metrics, &saved, sizeof metrics) == 0);
    assert(zfl_pcm_digest(pcm, 4u, &digest) == ZFL_OUT_OF_RANGE);
    assert(digest == UINT64_C(0x1234));
    pcm[1] = 0.25f;
    memcpy(before, pcm, sizeof pcm);
    alias_digest = (uint64_t *)(void *)pcm;
    assert(zfl_pcm_digest(pcm, 8u, alias_digest) == ZFL_INVALID_ARG);
    assert(memcmp(pcm, before, sizeof pcm) == 0);
    memcpy(before, &digest, sizeof digest);
    assert(zfl_pcm_digest(NULL, 4u, &digest) == ZFL_INVALID_ARG);
    assert(zfl_pcm_digest(pcm, 0u, &digest) == ZFL_INVALID_ARG);
    assert(memcmp(&digest, before, sizeof digest) == 0);
}

static void test_signed_zero_digest(void)
{
    float positive[1];
    float negative[1];
    union {
        uint32_t u;
        float f;
    } neg0;
    uint64_t a = 0;
    uint64_t b = 0;
    positive[0] = 0.0f;
    neg0.u = 0x80000000u;
    negative[0] = neg0.f;
    assert(zfl_pcm_digest(positive, 1u, &a) == ZFL_OK);
    assert(zfl_pcm_digest(negative, 1u, &b) == ZFL_OK);
    assert(a == b);
}

static void test_impulse(void)
{
    float soft[2048];
    float hard[2048];
    render_wood(120.0f, soft, 2048u);
    render_wood(640.0f, hard, 2048u);
    expect_pcm(soft, 2048u);
    expect_pcm(hard, 2048u);
    assert(peak_of(hard, 2048u) > peak_of(soft, 2048u));
    assert(energy_of(hard, 0u, 2048u) > energy_of(soft, 0u, 2048u));
}

static void render_material(enum zfl_material material, float *pcm, uint32_t count)
{
    struct zfl_synth synth;
    assert(zfl_synth_init(&synth, 16000u, 0x44u) == ZFL_OK);
    assert(zfl_trigger_impact(&synth, material, 400.0f, 0.25f, 3u) == ZFL_OK);
    assert(zfl_render_mono(&synth, pcm, count) == ZFL_OK);
}

static void test_decay(void)
{
    static float wood[16000];
    static float metal[16000];
    double wood_early;
    double wood_late;
    double metal_early;
    double metal_late;
    render_material(ZFL_MAT_WOOD_LANE, wood, 16000u);
    render_material(ZFL_MAT_METAL, metal, 16000u);
    expect_pcm(wood, 16000u);
    expect_pcm(metal, 16000u);
    wood_early = energy_of(wood, 0u, 2000u);
    wood_late = energy_of(wood, 8000u, 16000u);
    metal_early = energy_of(metal, 0u, 2000u);
    metal_late = energy_of(metal, 8000u, 16000u);
    assert(wood_early > wood_late);
    assert(metal_late > wood_late);
    assert(metal_late / metal_early > wood_late / wood_early);
}

static double roll_energy(float speed)
{
    struct zfl_synth synth;
    float pcm[4096];
    assert(zfl_synth_init(&synth, 48000u, 99u) == ZFL_OK);
    assert(zfl_set_roll(&synth, speed, 0.85f, 0.1f) == ZFL_OK);
    assert(zfl_render_mono(&synth, pcm, 4096u) == ZFL_OK);
    expect_pcm(pcm, 4096u);
    return energy_of(pcm, 0u, 4096u);
}

static void test_roll(void)
{
    double stopped = roll_energy(0.0f);
    double slow = roll_energy(2.0f);
    double mid = roll_energy(6.0f);
    double fast = roll_energy(12.0f);
    assert(stopped < slow);
    assert(slow < mid);
    assert(mid < fast);
}

static void test_bounds(void)
{
    struct zfl_synth synth;
    float pcm[2048];
    struct zfl_metrics metrics;
    uint32_t i;
    assert(zfl_synth_init(&synth, 48000u, 0x777u) == ZFL_OK);
    for (i = 0; i < ZFL_MAX_VOICES; i++) {
        assert(zfl_trigger_impact(&synth, ZFL_MAT_METAL, 1000.0f, 0.15f,
                                  (uint64_t)i + 1u) == ZFL_OK);
    }
    assert(zfl_set_roll(&synth, 100.0f, 1.0f, 0.0f) == ZFL_OK);
    assert(zfl_render_mono(&synth, pcm, 2048u) == ZFL_OK);
    expect_pcm(pcm, 2048u);
    assert(zfl_measure_rms_peak(pcm, 2048u, &metrics) == ZFL_OK);
    assert(metrics.peak <= 1.0f);
    assert(metrics.peak >= metrics.rms);
    assert(metrics.zero_crossing_rate >= 0.0f);
    assert(metrics.zero_crossing_rate <= 1.0f);
}

static uint64_t golden_digest(void)
{
    struct zfl_synth synth;
    float pcm[4096];
    uint64_t digest = 0;
    assert(zfl_synth_init(&synth, ZFL_SAMPLE_RATE_DEFAULT, UINT64_C(0x5A230F01)) == ZFL_OK);
    assert(zfl_trigger_impact(&synth, ZFL_MAT_BOWLING_PIN, 250.0f, 0.37f, 11u) == ZFL_OK);
    assert(zfl_set_roll(&synth, 6.5f, 0.4f, 0.7f) == ZFL_OK);
    assert(zfl_render_mono(&synth, pcm, 4096u) == ZFL_OK);
    expect_pcm(pcm, 4096u);
    assert(zfl_pcm_digest(pcm, 4096u, &digest) == ZFL_OK);
    return digest;
}

int main(void)
{
    uint64_t digest;
    test_presets();
    test_init_and_roll_reject();
    test_impact_reject();
    test_render_reject();
    test_measure_reject();
    test_signed_zero_digest();
    test_impulse();
    test_decay();
    test_roll();
    test_bounds();
    digest = golden_digest();
    printf("%016" PRIx64 "\n", digest);
    fflush(stdout);
    assert(digest == UINT64_C(0xa43bf10accabf91f));
    return 0;
}
