/* Copyright 2026 Rhett Creighton. */
#include "zlipmotion/zlipmotion.h"

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const zlm_cue phrase[] = {
    {ZLM_PP, .000, .080, .2},
    {ZLM_AA, .080, .160, 1},
    {ZLM_PP, .235, .040, .4},
    {ZLM_OU, .335, .150, .8},
    {ZLM_SIL, .485, .055, 0},
};
#define PHRASE_COUNT (sizeof phrase / sizeof phrase[0])

static zlm_pose sample(double t)
{
    zlm_config config = zlm_config_default();
    zlm_pose pose;
    assert(zlm_sample(&config, phrase, PHRASE_COUNT, t, 0, &pose) == ZCONTRACT_OK);
    return pose;
}

static void bounded(double value)
{
    assert(value >= 0 && value <= 1);
}

static void check_pose(zlm_pose p)
{
    double sum = 0;
    for (size_t i = 0; i < ZLM_VISEME_COUNT; ++i) {
        bounded(p.weights[i]);
        sum += p.weights[i];
    }
    assert(fabs(sum - 1) < 1e-12);
    bounded(p.mouth.jaw_open);
    bounded(p.mouth.lip_funnel);
    bounded(p.mouth.lip_pucker);
    bounded(p.mouth.lip_stretch);
    bounded(p.mouth.tongue_tip);
    bounded(p.mouth.lip_close);
    assert(p.mouth.jaw_open + p.mouth.lip_close <= 1 + 1e-12);
    for (size_t i = 0; i < ZFAC_AU_COUNT; ++i)
        bounded(p.facial.w[i]);
    assert(p.mouth.jaw_open == p.facial.w[ZFAC_JAW_OPEN]);
    assert(p.mouth.lip_funnel == p.facial.w[ZFAC_FUNNEL]);
    assert(p.mouth.lip_pucker == p.facial.w[ZFAC_PUCKER]);
    assert(p.mouth.lip_stretch == p.facial.w[ZFAC_LIP_STRETCH]);
    assert(p.mouth.lip_close == p.facial.w[ZFAC_LIP_PRESS]);
}

static void check_silence(zlm_pose p)
{
    assert(p.weights[ZLM_SIL] == 1);
    for (size_t i = ZLM_PP; i < ZLM_VISEME_COUNT; ++i)
        assert(p.weights[i] == 0);
    for (size_t i = 0; i < ZFAC_AU_COUNT; ++i)
        assert(p.facial.w[i] == 0);
    assert(p.mouth.tongue_tip == 0);
}

static void check_timeline(void)
{
    zlm_pose first = sample(.040), second = sample(.255), vowel = sample(.160);
    assert(first.mouth.lip_close >= .85 && first.mouth.jaw_open <= .15);
    assert(second.mouth.lip_close >= .85 && second.mouth.jaw_open <= .15);
    assert(vowel.mouth.jaw_open > .65 && vowel.mouth.lip_close < .15);
    zlm_pose anticipation = sample(.295), later = sample(.305);
    assert(anticipation.mouth.lip_pucker > .05);
    assert(later.mouth.lip_pucker > anticipation.mouth.lip_pucker);
    check_silence(sample(1.04));
    check_silence(sample(-.5));

    zlm_config config = zlm_config_default();
    const zlm_cue fast[] = {{ZLM_AA, 0, .07, 1}, {ZLM_PP, .020, .012, 0},
                            {ZLM_AA, .032, .020, 1}};
    zlm_pose p;
    assert(zlm_sample(&config, fast, 3, .026, 1, &p) == ZCONTRACT_OK);
    assert(p.mouth.lip_close >= .85 && p.mouth.jaw_open <= .15);

    const zlm_cue rounded = {ZLM_OH, .2, .10, .2};
    assert(zlm_sample(&config, &rounded, 1, .16, 0, &p) == ZCONTRACT_OK);
    assert(p.mouth.lip_pucker > .05);
    assert(zlm_sample(&config, &rounded, 1, .25, 0, &p) == ZCONTRACT_OK);
    const double soft = p.mouth.jaw_open;
    assert(zlm_sample(&config, &rounded, 1, .25, 1, &p) == ZCONTRACT_OK);
    assert(p.mouth.jaw_open > soft);
    config = (zlm_config){0};
    assert(zlm_sample(&config, &rounded, 1, .16, 1, &p) == ZCONTRACT_OK);
    check_silence(p);
    assert(zlm_sample(&config, &rounded, 1, .30 + .001, 1, &p) == ZCONTRACT_OK);
    check_silence(p);
    assert(zlm_sample(&config, &rounded, 0, .25, 1, &p) == ZCONTRACT_OK);
    check_silence(p);
}

static const int frame_rates[] = {30, 60, 120};

static void check_bilabial_frame(double t)
{
    const zlm_articulators mouth = sample(t).mouth;
    assert(mouth.lip_close >= .85 && mouth.jaw_open <= .15);
    assert(mouth.lip_close == 1);
}

static void check_bilabial_core(void)
{
    const double core_start = .245, core_end = .265;
    check_bilabial_frame(core_start);
    check_bilabial_frame(core_end);
    for (size_t i = 0; i < sizeof frame_rates / sizeof frame_rates[0]; ++i) {
        /* Shift the frame grid to exercise the 40 ms cue at different phases. */
        for (int phase = 0; phase < 16; ++phase) {
            for (int frame = 0; frame <= frame_rates[i]; ++frame) {
                const double t = (frame + phase / 16.0) / frame_rates[i];
                if (t >= core_start && t <= core_end)
                    check_bilabial_frame(t);
            }
        }
    }
}

static void check_continuity(void)
{
    const double seams[] = {-.090, .020, .040, .060, .080, .135, .160,
                            .245, .255, .265, .330, .335, .410, .540};
    const double h = 1e-6;
    for (size_t i = 0; i < sizeof seams / sizeof seams[0]; ++i) {
        const double t = seams[i];
        const zlm_articulators a = sample(t - h).mouth;
        const zlm_articulators b = sample(t).mouth;
        const zlm_articulators c = sample(t + h).mouth;
        assert(fabs((c.jaw_open - 2 * b.jaw_open + a.jaw_open) / h) < .01);
        assert(fabs((c.lip_close - 2 * b.lip_close + a.lip_close) / h) < .01);
    }
    for (size_t i = 0; i < sizeof frame_rates / sizeof frame_rates[0]; ++i) {
        for (int frame = 0; frame <= frame_rates[i]; ++frame) {
            const double t = (double)frame / frame_rates[i];
            check_pose(sample(t));
        }
    }
}

static void check_tokens(void)
{
    static const struct { const char *text; zlm_viseme id; } tokens[] = {
        {"sil", ZLM_SIL}, {"m", ZLM_PP}, {"V", ZLM_FF}, {"dh", ZLM_TH},
        {"t", ZLM_DD}, {"G", ZLM_KK}, {"SH", ZLM_CH}, {"Z", ZLM_SS},
        {"L", ZLM_NN}, {"er0", ZLM_RR}, {"AA1", ZLM_AA}, {"eh0", ZLM_E},
        {"iy2", ZLM_IH}, {"ow1", ZLM_OH}, {"uw1", ZLM_OU},
    };
    for (size_t i = 0; i < sizeof tokens / sizeof tokens[0]; ++i) {
        zlm_viseme id = ZLM_VISEME_COUNT;
        assert(zlm_viseme_for_token(tokens[i].text, strlen(tokens[i].text), &id) ==
               ZCONTRACT_OK);
        assert(id == tokens[i].id);
    }
    zlm_viseme id = ZLM_RR;
    assert(zlm_viseme_for_token("PP1", 3, &id) == ZCONTRACT_NOT_FOUND);
    assert(zlm_viseme_for_token("AA", 3, &id) == ZCONTRACT_INVALID_ARG);
    assert(zlm_viseme_for_token(NULL, 2, &id) == ZCONTRACT_INVALID_ARG);
    assert(zlm_viseme_for_token("AA", 2, NULL) == ZCONTRACT_INVALID_ARG);
    assert(id == ZLM_RR);
}

enum { PCM_RATE = 16000, PCM_COUNT = 320 };

static void make_pcm(float *tone, float *noise)
{
    uint32_t seed = 67;
    for (size_t i = 0; i < PCM_COUNT; ++i) {
        tone[i] = (float)(.4 * sin(6.283185307179586 * 200 * i / PCM_RATE));
        seed = seed * UINT32_C(1664525) + UINT32_C(1013904223);
        noise[i] = (seed >> 31) ? .3f : -.3f;
    }
}

static zlm_pose live_at(const float *pcm, int fps)
{
    zlm_live live = {0};
    zlm_pose p;
    for (int i = 0; i < fps / 30; ++i)
        assert(zlm_step_pcm(&live, pcm, PCM_COUNT, PCM_RATE, 1.0 / fps, &p) == ZCONTRACT_OK);
    return p;
}

static void check_live_rates(const float *pcm, zlm_pose expected)
{
    for (size_t i = 0; i < sizeof frame_rates / sizeof frame_rates[0]; ++i) {
        const zlm_pose pose = live_at(pcm, frame_rates[i]);
        check_pose(pose);
        for (size_t j = 0; j < ZLM_VISEME_COUNT; ++j)
            assert(fabs(pose.weights[j] - expected.weights[j]) < 1e-12);
        for (size_t j = 0; j < ZFAC_AU_COUNT; ++j)
            assert(fabs(pose.facial.w[j] - expected.facial.w[j]) < 1e-12);
        assert(fabs(pose.mouth.tongue_tip - expected.mouth.tongue_tip) < 1e-12);
    }
}

static void check_pcm(void)
{
    float silent[PCM_COUNT] = {0}, tone[PCM_COUNT], noise[PCM_COUNT];
    make_pcm(tone, noise);
    zlm_pcm_features s, v, f;
    assert(zlm_analyze_pcm(silent, PCM_COUNT, PCM_RATE, &s) == ZCONTRACT_OK);
    assert(s.rms == 0 && s.ac_rms == 0 && s.zero_crossing_rate == 0);
    assert(zlm_analyze_pcm(tone, PCM_COUNT, PCM_RATE, &v) == ZCONTRACT_OK);
    assert(zlm_analyze_pcm(noise, PCM_COUNT, PCM_RATE, &f) == ZCONTRACT_OK);
    assert(v.rms > .27 && v.rms < .30 && f.zero_crossing_rate > 10 * v.zero_crossing_rate);

    check_silence(live_at(silent, 60));
    zlm_pose voiced = live_at(tone, 60), fricative = live_at(noise, 60);
    assert(voiced.mouth.jaw_open > .40 && voiced.weights[ZLM_AA] > .40);
    assert(fricative.weights[ZLM_SS] > voiced.weights[ZLM_SS] + .4);
    assert(fricative.mouth.lip_stretch > 2 * voiced.mouth.lip_stretch);
    check_live_rates(tone, voiced);
    check_live_rates(noise, fricative);

    zlm_live live = {0};
    zlm_pose p;
    assert(zlm_step_pcm(&live, tone, PCM_COUNT, PCM_RATE, .02, &p) == ZCONTRACT_OK);
    assert(zlm_step_pcm(&live, silent, PCM_COUNT, PCM_RATE, .5, &p) == ZCONTRACT_OK);
    check_silence(p);
    for (int i = 1; i <= 120; ++i) {
        assert(zlm_step_pcm(&live, tone, PCM_COUNT, PCM_RATE, 1.0 / i, &p) == ZCONTRACT_OK);
        check_pose(p);
    }
}

static void invalid_cues(void)
{
    const zlm_cue bad[] = {
        {ZLM_AA, NAN, .1, .5}, {ZLM_AA, INFINITY, .1, .5},
        {ZLM_AA, .2, NAN, .5}, {ZLM_AA, .2, INFINITY, .5}, {ZLM_AA, .2, -.1, .5},
        {ZLM_AA, .2, .1, NAN}, {ZLM_AA, .2, .1, INFINITY}, {ZLM_AA, .2, .1, -.1},
        {ZLM_AA, .2, .1, 1.1}, {ZLM_AA, -.1, .1, .5},
        {(zlm_viseme)-1, .2, .1, .5}, {ZLM_VISEME_COUNT, .2, .1, .5},
        {ZLM_AA, DBL_MAX, DBL_MAX, .5},
    };
    zlm_config config = zlm_config_default();
    zlm_pose pose;
    unsigned char before[sizeof pose];
    memset(&pose, 0xa5, sizeof pose);
    memcpy(before, &pose, sizeof pose);
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        const zlm_cue cues[] = {phrase[0], bad[i]};
        assert(zlm_sample(&config, cues, 2, .04, 0, &pose) != ZCONTRACT_OK);
        assert(memcmp(before, &pose, sizeof pose) == 0);
    }
    const zlm_config bad_configs[] = {{NAN, 0}, {0, INFINITY}, {-.1, 0}, {0, -.1}};
    for (size_t i = 0; i < sizeof bad_configs / sizeof bad_configs[0]; ++i)
        assert(zlm_sample(&bad_configs[i], phrase, 1, 0, 0, &pose) != ZCONTRACT_OK);
    assert(zlm_sample(&config, phrase, 1, NAN, 0, &pose) != ZCONTRACT_OK);
    assert(zlm_sample(&config, phrase, 1, INFINITY, 0, &pose) != ZCONTRACT_OK);
    assert(zlm_sample(&config, phrase, 1, 0, NAN, &pose) != ZCONTRACT_OK);
    assert(zlm_sample(NULL, phrase, 1, 0, 0, &pose) != ZCONTRACT_OK);
    assert(zlm_sample(&config, NULL, 0, 0, 0, &pose) != ZCONTRACT_OK);
    assert(zlm_sample(&config, phrase, 1, 0, 0, NULL) != ZCONTRACT_OK);
    assert(memcmp(before, &pose, sizeof pose) == 0);
}

static void invalid_pcm(void)
{
    const float good[] = {.25f, -.25f};
    const float nan[] = {.25f, NAN}, inf[] = {.25f, INFINITY}, range[] = {.25f, 1.1f};
    const struct {
        const float *pcm;
        size_t count;
        int rate;
        double dt;
    } bad[] = {
        {NULL, 2, PCM_RATE, .01}, {good, 0, PCM_RATE, .01},
        {good, 2, 0, .01}, {good, 2, -1, .01}, {good, 2, PCM_RATE, 0},
        {good, 2, PCM_RATE, -.01}, {good, 2, PCM_RATE, NAN}, {good, 2, PCM_RATE, INFINITY},
        {nan, 2, PCM_RATE, .01}, {inf, 2, PCM_RATE, .01}, {range, 2, PCM_RATE, .01},
    };
    zlm_live live = {{.3, .2}, {.2, .1}};
    zlm_pose pose;
    unsigned char old_pose[sizeof pose], old_live[sizeof live];
    memset(&pose, 0xa5, sizeof pose);
    memcpy(old_pose, &pose, sizeof pose);
    memcpy(old_live, &live, sizeof live);
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        assert(zlm_step_pcm(&live, bad[i].pcm, bad[i].count, bad[i].rate, bad[i].dt, &pose)
               != ZCONTRACT_OK);
        assert(memcmp(old_pose, &pose, sizeof pose) == 0);
        assert(memcmp(old_live, &live, sizeof live) == 0);
    }
    assert(zlm_step_pcm(NULL, good, 2, PCM_RATE, .01, &pose) != ZCONTRACT_OK);
    assert(zlm_step_pcm(&live, good, 2, PCM_RATE, .01, NULL) != ZCONTRACT_OK);
    assert(memcmp(old_pose, &pose, sizeof pose) == 0);
    assert(memcmp(old_live, &live, sizeof live) == 0);

    const zlm_live bad_live[] = {
        {.first = {NAN, 0}}, {.first = {0, 1.1}}, {.first = {.6, .5}},
        {.second = {0, NAN}}, {.second = {1.1, 0}}, {.second = {.5, .6}},
    };
    for (size_t i = 0; i < sizeof bad_live / sizeof bad_live[0]; ++i) {
        live = bad_live[i];
        memcpy(old_live, &live, sizeof live);
        assert(zlm_step_pcm(&live, good, 2, PCM_RATE, .01, &pose) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(old_live, &live, sizeof live) == 0);
        assert(memcmp(old_pose, &pose, sizeof pose) == 0);
    }

    zlm_pcm_features features = {.1, .2, .3};
    unsigned char old_features[sizeof features];
    memcpy(old_features, &features, sizeof features);
    assert(zlm_analyze_pcm(nan, 2, PCM_RATE, &features) != ZCONTRACT_OK);
    assert(zlm_analyze_pcm(inf, 2, PCM_RATE, &features) != ZCONTRACT_OK);
    assert(zlm_analyze_pcm(good, 2, 0, &features) != ZCONTRACT_OK);
    assert(zlm_analyze_pcm(good, 2, PCM_RATE, NULL) != ZCONTRACT_OK);
    assert(memcmp(old_features, &features, sizeof features) == 0);
}

static void digest_value(struct zcontract_digest *digest, double value)
{
    const uint32_t quantized = (uint32_t)(value * 100000 + .5);
    const uint8_t bytes[] = {(uint8_t)quantized, (uint8_t)(quantized >> 8),
                             (uint8_t)(quantized >> 16)};
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void digest_pose(struct zcontract_digest *digest, zlm_pose pose)
{
    for (size_t i = 0; i < ZLM_VISEME_COUNT; ++i)
        digest_value(digest, pose.weights[i]);
    for (size_t i = 0; i < ZFAC_AU_COUNT; ++i)
        digest_value(digest, pose.facial.w[i]);
    digest_value(digest, pose.mouth.tongue_tip);
}

static uint64_t golden_digest(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (int i = -12; i <= 125; ++i)
        digest_pose(&digest, sample(i / 120.0));

    float tone[PCM_COUNT], noise[PCM_COUNT], silent[PCM_COUNT] = {0};
    make_pcm(tone, noise);
    const float *frames[] = {silent, tone, tone, noise, noise, silent, silent};
    zlm_live live = {0};
    for (size_t i = 0; i < sizeof frames / sizeof frames[0]; ++i) {
        zlm_pose pose;
        assert(zlm_step_pcm(&live, frames[i], PCM_COUNT, PCM_RATE, .02, &pose) == ZCONTRACT_OK);
        digest_pose(&digest, pose);
    }
    return zcontract_digest_finish(&digest);
}

int main(void)
{
    check_tokens();
    check_timeline();
    check_bilabial_core();
    check_continuity();
    check_pcm();
    invalid_cues();
    invalid_pcm();
    const uint64_t digest = golden_digest();
    const uint64_t expected = UINT64_C(0x942f28e2fc150b51);
    if (digest != expected)
        fprintf(stderr, "golden digest changed to %016" PRIx64 "\n", digest);
    assert(digest == expected);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
