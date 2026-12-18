// SPDX-License-Identifier: Apache-2.0
#include "zfacial/zfacial.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void rig(void)
{
    static_assert(ZFAC_AU_COUNT == 32);
    zfac_vertex base[2] = {{{-0., 1, 2}, {0, 1, 0}}, {{1, 2, 3}, {0, 0, 1}}};
    zfac_vertex out[2];
    zfac_morph m[] = {
        {1, ZFAC_JAW_OPEN, ZFAC_AU_COUNT, {{4, 0, 0}, {0, 2, 0}}},
        {1, ZFAC_JAW_OPEN, ZFAC_SMILE_L, {{-1, 0, 0}, {0, 0, -1}}}
    };
    zfac_pose p = zfac_preset(ZFAC_NEUTRAL);
    assert(zfac_apply(&p, m, 2, base, out, 2));
    assert(!memcmp(base, out, sizeof base));
    p.w[ZFAC_JAW_OPEN] = .5;
    assert(zfac_apply(&p, m, 2, base, out, 2));
    assert(out[1].position.x == 3 && out[1].normal.y == 1);
    p.w[ZFAC_SMILE_L] = .25;
    assert(zfac_apply(&p, m, 2, base, out, 2));
    assert(out[1].position.x == 2.875 && out[1].normal.z == .875);
    assert(!memcmp(base, out, sizeof *base));
    double invalid[] = {NAN, -1, 1.01, INFINITY};
    for (size_t i = 0; i < 4; ++i) {
        p.w[ZFAC_FURROW] = invalid[i];
        assert(!zfac_apply(&p, m, 2, base, out, 2));
        assert(out[1].position.x == 2.875);
    }
    p = zfac_preset(ZFAC_JOY);
    m[1].vertex = 2;
    assert(!zfac_apply(&p, m, 2, base, out, 2));
}

static void normalized(const zfac_speech *s)
{
    double sum = 0;
    for (int i = 0; i < ZFAC_VISEME_COUNT; ++i) {
        assert(s->w[i] >= 0 && s->w[i] <= 1);
        sum += s->w[i];
    }
    assert(fabs(sum - 1) < 1e-12);
}

static void audio(void)
{
    zfac_speech s = {0};
    float pcm[320];
    unsigned tones[] = {250, 1600, 6000, 0};
    for (int j = 0; j < 4; ++j) {
        for (int i = 0; i < 320; ++i)
            pcm[i] = (float)(.5 * sin(6.283185307179586 * tones[j] * i / 16000));
        for (int k = 0; k < 40; ++k) {
            assert(zfac_sync(&s, pcm, 320, 16000));
            normalized(&s);
        }
        if (j == 0)
            assert(s.w[ZFAC_AA] + s.w[ZFAC_OO] > .9);
        if (j == 1)
            assert(s.w[ZFAC_EE] > .7);
        if (j == 2)
            assert(s.w[ZFAC_SS] > .9);
    }
    assert(s.w[ZFAC_SIL] == 1);
    pcm[1] = .75;
    assert(zfac_sync(&s, pcm, 320, 16000));
    assert(s.w[ZFAC_SIL] < 1);
    pcm[319] = NAN;
    assert(!zfac_sync(&s, pcm, 320, 16000));
    assert(s.w[ZFAC_SIL] == 1);
    normalized(&s);
}

static void bounds(zfac_gaze g)
{
    assert(fabs(g.eye_yaw) <= 35 && fabs(g.eye_pitch) <= 25);
    assert(fabs(g.head_yaw) <= 65 && fabs(g.head_pitch) <= 35);
    assert(g.blink >= 0 && g.blink <= 1);
}

static uint64_t replay(void)
{
    zfac_gaze g = {0};
    zfac_vec origin = {2, 1, 0}, right = {3, 1, 0};
    double frames[480][5];
    double peak = 0;
    for (int i = 0; i < 480; ++i) {
        double old = g.head_yaw;
        assert(zfac_track(&g, origin, right, 1. / 120));
        bounds(g);
        assert(g.head_yaw >= old && g.head_yaw - old < 2);
        if (i > 60)
            assert(fabs(g.eye_yaw + g.head_yaw - 90) < .2);
        peak = fmax(peak, g.blink);
        double row[] = {g.eye_yaw, g.head_yaw, g.eye_pitch, g.head_pitch, g.blink};
        memcpy(frames[i], row, sizeof row);
    }
    assert(peak > .99 && g.blink == 0);
    assert(g.head_yaw > 64.99 && frames[478][0] != frames[479][0]);
    assert(!zfac_track(&g, origin, origin, .01));
    for (int i = 0; i < 240; ++i) {
        assert(zfac_track(&g, origin, (zfac_vec){1, 100, 0}, .01));
        bounds(g);
    }
    assert(g.head_pitch > 34.99 && g.eye_pitch == 25);
    return zfac_digest(frames, sizeof frames);
}

static void rear_crossing(void)
{
    zfac_gaze g = {0};
    for (int i = 0; i < 200; ++i) {
        zfac_vec target = {i < 100 ? .01 : -.01, 0, -1};
        assert(zfac_track(&g, (zfac_vec){0}, target, .01));
        bounds(g);
    }
    assert(g.head_yaw > 64 && g.eye_yaw == 35);
}

int main(void)
{
    rig();
    audio();
    rear_crossing();
    assert(zfac_digest("abc", 3) == UINT64_C(0xe71fa2190541574b));
    uint64_t digest = replay();
    assert(digest == replay());
    printf("zfacial replay %016" PRIx64 "\n", digest);
    return 0;
}
