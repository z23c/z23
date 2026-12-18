/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zchoreo/zchoreo.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define POSE_N 13
#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                       \
        }                                                                   \
    } while (0)

static void pose_arr(const zch_pose *p, int32_t a[POSE_N])
{
    a[0] = p->pelvis_bob_mm;
    a[1] = p->torso_twist_mrad;
    a[2] = p->head_nod_mrad;
    a[3] = p->l_arm_pitch_mrad;
    a[4] = p->l_arm_roll_mrad;
    a[5] = p->l_elbow_mrad;
    a[6] = p->r_arm_pitch_mrad;
    a[7] = p->r_arm_roll_mrad;
    a[8] = p->r_elbow_mrad;
    a[9] = p->l_leg_hip_mrad;
    a[10] = p->l_leg_knee_mrad;
    a[11] = p->r_leg_hip_mrad;
    a[12] = p->r_leg_knee_mrad;
}

static int pose_is_zero(const zch_pose *p)
{
    int32_t a[POSE_N];
    pose_arr(p, a);
    for (int i = 0; i < POSE_N; ++i) {
        if (a[i] != 0) return 0;
    }
    return 1;
}

static void mix32(uint64_t *d, int32_t v)
{
    uint32_t u = (uint32_t)v;
    for (int k = 0; k < 4; ++k) {
        *d = (*d ^ (uint8_t)(u >> (8 * k))) * UINT64_C(1099511628211);
    }
}

static zch_status step_to(zch_bubble *b, uint32_t t)
{
    return zch_bubble_step(b, t - b->elapsed_ms);
}

static int32_t abs32(int32_t v)
{
    return v < 0 ? -v : v;
}

/* IDLE at 120 BPM: period 2000 ms, so t=0 is phase 0 and t=500 is phase 64. */
static int test_known_answers(void)
{
    zch_pose p;
    CHECK(zch_eval_pose(ZCH_CLIP_IDLE_BREATHE, 0, 120, &p) == ZCH_OK);
    CHECK(p.pelvis_bob_mm == 0 && p.torso_twist_mrad == 0 && p.head_nod_mrad == 30);
    CHECK(p.l_arm_pitch_mrad == 200 && p.r_arm_pitch_mrad == 200);
    CHECK(p.l_arm_roll_mrad == 30 && p.r_arm_roll_mrad == -30);
    CHECK(p.l_elbow_mrad == 330 && p.r_elbow_mrad == 270);
    CHECK(p.l_leg_hip_mrad == 0 && p.r_leg_hip_mrad == 0);
    CHECK(p.l_leg_knee_mrad == 50 && p.r_leg_knee_mrad == 50);

    CHECK(zch_eval_pose(ZCH_CLIP_IDLE_BREATHE, 500, 120, &p) == ZCH_OK);
    CHECK(p.head_nod_mrad == -30);
    CHECK(p.l_arm_pitch_mrad == 260 && p.r_arm_pitch_mrad == 140);
    CHECK(p.l_arm_roll_mrad == 0);

    /* KATA_GUARD is a static stance: the same pose at any time. */
    zch_pose g0, g1;
    CHECK(zch_eval_pose(ZCH_CLIP_KATA_GUARD, 0, 90, &g0) == ZCH_OK);
    CHECK(zch_eval_pose(ZCH_CLIP_KATA_GUARD, 1234, 90, &g1) == ZCH_OK);
    CHECK(memcmp(&g0, &g1, sizeof g0) == 0);
    CHECK(g0.l_arm_pitch_mrad == 1200 && g0.l_elbow_mrad == 1500);
    return 0;
}

static int test_bounds_and_continuity(void)
{
    static const uint32_t bpms[3] = {60, 120, 200};
    for (int b = 0; b < 3; ++b) {
        for (int c = 0; c < (int)ZCH_CLIP_COUNT; ++c) {
            int32_t prev[POSE_N] = {0};
            for (uint32_t t = 0; t <= 4000; ++t) {
                zch_pose p;
                int32_t a[POSE_N];
                CHECK(zch_eval_pose((zch_clip)c, t, bpms[b], &p) == ZCH_OK);
                pose_arr(&p, a);
                for (int i = 0; i < POSE_N; ++i) {
                    CHECK(abs32(a[i]) <= 4000);
                    if (t > 0) CHECK(abs32(a[i] - prev[i]) <= 40);
                    prev[i] = a[i];
                }
            }
        }
    }
    return 0;
}

static int test_bad_pose_inputs(void)
{
    zch_pose p;
    memset(&p, 0x7f, sizeof p);
    CHECK(zch_eval_pose(ZCH_CLIP_DANCE_GROOVE, 0, 120, NULL) == ZCH_ERR_NULL);
    CHECK(zch_eval_pose((zch_clip)ZCH_CLIP_COUNT, 0, 120, &p) == ZCH_ERR_CLIP);
    CHECK(pose_is_zero(&p));
    memset(&p, 0x7f, sizeof p);
    CHECK(zch_eval_pose(ZCH_CLIP_DANCE_GROOVE, 0, 59, &p) == ZCH_ERR_BPM);
    CHECK(pose_is_zero(&p));
    CHECK(zch_eval_pose(ZCH_CLIP_DANCE_GROOVE, 0, 201, &p) == ZCH_ERR_BPM);
    CHECK(zch_eval_pose(ZCH_CLIP_DANCE_GROOVE, 0, 0, &p) == ZCH_ERR_BPM);
    CHECK(zch_eval_pose(ZCH_CLIP_DANCE_GROOVE, 0, UINT32_MAX, &p) == ZCH_ERR_BPM);
    memset(&p, 0x7f, sizeof p);
    CHECK(zch_eval_pose(ZCH_CLIP_DANCE_GROOVE, UINT32_MAX, 120, &p) == ZCH_ERR_RANGE);
    CHECK(pose_is_zero(&p));
    return 0;
}

static int test_typewriter(void)
{
    zch_bubble b;
    const char text[] = "HELLO WORLD";
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, text, 11, 10, 500) == ZCH_OK);
    CHECK(b.visible_chars == 0);
    for (uint32_t t = 1; t <= 1200; ++t) {
        size_t want = (size_t)(t * 10u / 1000u);
        CHECK(step_to(&b, t) == ZCH_OK);
        CHECK(b.visible_chars == (want < 11 ? want : 11));
    }
    CHECK(b.visible_chars == 11);
    return 0;
}

static int test_pop_spring(void)
{
    zch_bubble b;
    uint32_t s[301];
    uint32_t peak = 0;
    const char text[] = "HELLO WORLD";
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SHOUT, text, 11, 10, 500) == ZCH_OK);
    s[0] = b.scale_milli;
    for (uint32_t t = 1; t <= 300; ++t) {
        CHECK(step_to(&b, t) == ZCH_OK);
        s[t] = b.scale_milli;
        if (s[t] > peak) peak = s[t];
    }
    CHECK(s[0] == 0 && s[80] == 560 && s[160] == 1120 && s[200] == 1060);
    CHECK(peak == 1120);
    CHECK(s[240] == 1000);
    for (uint32_t t = 240; t <= 300; ++t) CHECK(s[t] == 1000);
    return 0;
}

static int test_fade(void)
{
    zch_bubble b;
    const char text[] = "HELLO WORLD";
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_THOUGHT, text, 11, 10, 500) == ZCH_OK);
    CHECK(step_to(&b, 1599) == ZCH_OK);
    CHECK(b.phase == ZCH_BUBBLE_ACTIVE && b.alpha_milli == 1000);
    CHECK(step_to(&b, 1750) == ZCH_OK);
    CHECK(b.phase == ZCH_BUBBLE_FADING && b.alpha_milli == 500);
    CHECK(step_to(&b, 1899) == ZCH_OK);
    CHECK(b.alpha_milli == 3);
    CHECK(step_to(&b, 1900) == ZCH_OK);
    CHECK(b.phase == ZCH_BUBBLE_DONE && b.alpha_milli == 0);
    return 0;
}

static int test_bubble_rejects(void)
{
    zch_bubble b;
    const char text[] = "HI";
    CHECK(zch_bubble_show(NULL, ZCH_BUBBLE_SPEECH, text, 2, 10, 0) == ZCH_ERR_NULL);
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, NULL, 2, 10, 0) == ZCH_ERR_TEXT);
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, text, 0, 10, 0) == ZCH_ERR_TEXT);
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, text, SIZE_MAX, 10, 0) == ZCH_ERR_TEXT);
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, text, 2, 0, 0) == ZCH_ERR_RANGE);
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, text, 2, 10, 60001) == ZCH_ERR_RANGE);
    CHECK(zch_bubble_show(&b, (zch_bubble_style)3, text, 2, 10, 0) == ZCH_ERR_STYLE);
    CHECK(b.phase == ZCH_BUBBLE_HIDDEN);
    CHECK(zch_bubble_step(&b, 1) == ZCH_ERR_STATE);

    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, text, 2, 10, 0) == ZCH_OK);
    CHECK(zch_bubble_step(&b, ZCH_MAX_TIME_MS) == ZCH_OK);
    CHECK(zch_bubble_step(&b, 1) == ZCH_ERR_RANGE);
    CHECK(b.elapsed_ms == ZCH_MAX_TIME_MS);
    return 0;
}

static void build_demo(zch_movie *m)
{
    static const char hello[] = "HELLO THERE";
    static const char ha[] = "HA!";
    zch_cue c;
    zch_movie_init(m);

    memset(&c, 0, sizeof c);
    c = (zch_cue){0, 2000, ZCH_CLIP_BOW_GREET, 120, ZCH_SHOT_WIDE, 1,
                  hello, 11, ZCH_BUBBLE_SPEECH, 10, 500};
    zch_movie_add_cue(m, &c);
    c = (zch_cue){2000, 2000, ZCH_CLIP_DANCE_GROOVE, 120, ZCH_SHOT_OVER_SHOULDER, 2,
                  NULL, 0, ZCH_BUBBLE_SPEECH, 0, 0};
    zch_movie_add_cue(m, &c);
    c = (zch_cue){4000, 1000, ZCH_CLIP_DANCE_SPIN, 120, ZCH_SHOT_OVER_SHOULDER, 2,
                  NULL, 0, ZCH_BUBBLE_SPEECH, 0, 0};
    zch_movie_add_cue(m, &c);
    c = (zch_cue){5000, 1000, ZCH_CLIP_KATA_SLASH, 120, ZCH_SHOT_LOW_ACTION, 3,
                  ha, 3, ZCH_BUBBLE_SHOUT, 30, 0};
    zch_movie_add_cue(m, &c);
}

static int test_movie_greet_typewriter(const zch_movie *m)
{
    zch_frame f;
    CHECK(zch_movie_sample(m, 0, &f) == ZCH_OK);
    CHECK(f.cue_index == 0 && f.camera == ZCH_SHOT_WIDE && f.clip == ZCH_CLIP_BOW_GREET);
    CHECK(f.emotion_id == 1 && f.bubble.phase == ZCH_BUBBLE_ACTIVE && f.bubble.visible_chars == 0);
    CHECK(zch_movie_sample(m, 1000, &f) == ZCH_OK && f.bubble.visible_chars == 10);
    CHECK(zch_movie_sample(m, 1100, &f) == ZCH_OK && f.bubble.visible_chars == 11);
    CHECK(zch_movie_sample(m, 1999, &f) == ZCH_OK && f.cue_index == 0);
    return 0;
}

static int test_movie_cuts(const zch_movie *m)
{
    zch_frame f;
    zch_pose want;
    CHECK(zch_movie_sample(m, 2000, &f) == ZCH_OK);
    CHECK(f.cue_index == 1 && f.camera == ZCH_SHOT_OVER_SHOULDER && f.clip == ZCH_CLIP_DANCE_GROOVE);
    CHECK(f.bubble.phase == ZCH_BUBBLE_HIDDEN);
    CHECK(zch_eval_pose(ZCH_CLIP_DANCE_GROOVE, 500, 120, &want) == ZCH_OK);
    CHECK(zch_movie_sample(m, 2500, &f) == ZCH_OK);
    CHECK(memcmp(&f.pose, &want, sizeof want) == 0);
    CHECK(zch_movie_sample(m, 4000, &f) == ZCH_OK && f.cue_index == 2);
    CHECK(f.camera == ZCH_SHOT_OVER_SHOULDER && f.clip == ZCH_CLIP_DANCE_SPIN);
    CHECK(zch_movie_sample(m, 5000, &f) == ZCH_OK);
    CHECK(f.cue_index == 3 && f.camera == ZCH_SHOT_LOW_ACTION && f.clip == ZCH_CLIP_KATA_SLASH);
    CHECK(f.bubble.style == ZCH_BUBBLE_SHOUT);
    return 0;
}

static int test_movie_timeline(void)
{
    zch_movie m;
    zch_frame f;
    build_demo(&m);
    CHECK(m.count == 4 && m.end_ms == 6000);
    if (test_movie_greet_typewriter(&m)) return 1;
    if (test_movie_cuts(&m)) return 1;
    CHECK(zch_movie_sample(&m, 5999, &f) == ZCH_OK && f.cue_index == 3);
    CHECK(zch_movie_sample(&m, 6000, &f) == ZCH_ERR_RANGE);
    CHECK(f.cue_index == 0 && f.bubble.phase == ZCH_BUBBLE_HIDDEN);
    return 0;
}

static int test_movie_limits(void)
{
    zch_movie m;
    zch_cue c = {0};
    zch_movie_init(&m);
    c.duration_ms = 100;
    c.clip = ZCH_CLIP_IDLE_BREATHE;
    c.bpm = 60;
    CHECK(zch_movie_add_cue(NULL, &c) == ZCH_ERR_NULL);
    CHECK(zch_movie_add_cue(&m, NULL) == ZCH_ERR_NULL);
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_OK);
    c.start_ms = 50;
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_ERR_ORDER);
    c.start_ms = 3600000;
    c.duration_ms = 600000;
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_ERR_RANGE);
    c.start_ms = 100;
    c.duration_ms = 0;
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_ERR_RANGE);
    CHECK(m.count == 1 && m.end_ms == 100);

    zch_movie full;
    zch_movie_init(&full);
    for (uint32_t i = 0; i < ZCH_MAX_CUES; ++i) {
        c.start_ms = i;
        c.duration_ms = 1;
        CHECK(zch_movie_add_cue(&full, &c) == ZCH_OK);
    }
    c.start_ms = ZCH_MAX_CUES;
    CHECK(zch_movie_add_cue(&full, &c) == ZCH_ERR_FULL);
    CHECK(full.count == ZCH_MAX_CUES);
    return 0;
}

static int test_cue_content_rejects(void)
{
    zch_movie m;
    zch_cue c = {0};
    const char text[] = "HI";
    zch_movie_init(&m);
    c.duration_ms = 100;
    c.clip = ZCH_CLIP_IDLE_BREATHE;
    c.bpm = 120;
    c.camera = ZCH_SHOT_WIDE;
    CHECK(zch_movie_add_cue(&m, &(zch_cue){.duration_ms = 100, .clip = (zch_clip)99, .bpm = 120}) == ZCH_ERR_CLIP);
    CHECK(zch_movie_add_cue(&m, &(zch_cue){.duration_ms = 100, .clip = ZCH_CLIP_BOW_GREET, .bpm = 201}) == ZCH_ERR_BPM);
    CHECK(zch_movie_add_cue(&m, &(zch_cue){.duration_ms = 100, .clip = ZCH_CLIP_BOW_GREET, .bpm = 120, .camera = (zch_shot)4}) == ZCH_ERR_SHOT);
    CHECK(zch_movie_add_cue(&m, &(zch_cue){.duration_ms = 100, .clip = ZCH_CLIP_BOW_GREET, .bpm = 120, .emotion_id = 8}) == ZCH_ERR_EMOTION);
    c.text = text;
    c.text_len = 300;
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_ERR_TEXT);
    c.text_len = 2;
    c.chars_per_sec = 201;
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_ERR_RANGE);
    CHECK(m.count == 0);
    CHECK(zch_movie_sample(&m, 0, NULL) == ZCH_ERR_NULL);
    return 0;
}

static int test_tempo(void)
{
    zch_pose start, end;
    for (uint32_t bpm = ZCH_BPM_MIN; bpm <= ZCH_BPM_MAX; ++bpm) {
        CHECK(zch_eval_pose(ZCH_CLIP_DANCE_WAVE, 0, bpm, &start) == ZCH_OK);
        CHECK(zch_eval_pose(ZCH_CLIP_DANCE_WAVE, ZCH_MAX_TIME_MS, bpm, &end) == ZCH_OK);
        CHECK(memcmp(&start, &end, sizeof start) == 0);
    }
    return 0;
}

static int test_short_bubble(void)
{
    zch_bubble b;
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, "A", 1, 200, 0) == ZCH_OK);
    CHECK(step_to(&b, 4) == ZCH_OK && b.visible_chars == 0);
    CHECK(step_to(&b, 5) == ZCH_OK && b.visible_chars == 1);
    CHECK(step_to(&b, 239) == ZCH_OK && b.phase == ZCH_BUBBLE_ACTIVE);
    CHECK(step_to(&b, 240) == ZCH_OK && b.phase == ZCH_BUBBLE_FADING);
    CHECK(b.alpha_milli == 1000 && b.scale_milli == 1000);
    CHECK(step_to(&b, 540) == ZCH_OK && b.phase == ZCH_BUBBLE_DONE);
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, "A", 1, 3, 0) == ZCH_OK);
    CHECK(step_to(&b, 333) == ZCH_OK && b.visible_chars == 0);
    CHECK(step_to(&b, 334) == ZCH_OK && b.visible_chars == 1);
    CHECK(b.phase == ZCH_BUBBLE_FADING);
    return 0;
}

static int test_invalid_state(void)
{
    zch_bubble b;
    unsigned char zero[sizeof b] = {0};
    memset(&b, 0x55, sizeof b);
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, "A", 1, 0, 0) == ZCH_ERR_RANGE);
    CHECK(memcmp(&b, zero, sizeof b) == 0);
    CHECK(zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, "A", 1, 1, 0) == ZCH_OK);
    b.elapsed_ms = UINT32_MAX;
    CHECK(zch_bubble_step(&b, 1) == ZCH_ERR_RANGE);
    CHECK(b.elapsed_ms == UINT32_MAX);
    b.elapsed_ms = 0;
    b.chars_per_sec = 0;
    CHECK(zch_bubble_step(&b, 1) == ZCH_ERR_STATE);
    return 0;
}

static int test_movie_state(void)
{
    zch_frame f;
    unsigned char zero[sizeof f] = {0};
    zch_movie m;
    build_demo(&m);
    memset(&f, 0x55, sizeof f);
    CHECK(zch_movie_sample(NULL, 0, &f) == ZCH_ERR_NULL);
    CHECK(memcmp(&f, zero, sizeof f) == 0);
    m.cues[1].start_ms = 1999;
    CHECK(zch_movie_sample(&m, 0, &f) == ZCH_ERR_ORDER);
    m.cues[1].start_ms = 2000;
    m.cues[2].camera = ZCH_SHOT_COUNT;
    CHECK(zch_movie_sample(&m, 4000, &f) == ZCH_ERR_SHOT);
    m.cues[2].camera = ZCH_SHOT_WIDE;
    m.end_ms = 0;
    CHECK(zch_movie_add_cue(&m, &m.cues[0]) == ZCH_ERR_STATE);
    CHECK(m.count == 4);
    m.count = UINT32_MAX;
    m.end_ms = ZCH_MAX_TIME_MS;
    CHECK(zch_movie_sample(&m, 7000, &f) == ZCH_ERR_STATE);
    CHECK(memcmp(&f, zero, sizeof f) == 0);
    return 0;
}

static int test_movie_edges(void)
{
    zch_movie m;
    zch_frame f;
    zch_cue c = {.duration_ms = 1, .bpm = 200};
    CHECK(zch_movie_init(&m) == ZCH_OK);
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_OK);
    c.start_ms = UINT32_MAX;
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_ERR_RANGE);
    c.start_ms = ZCH_MAX_TIME_MS - 1;
    CHECK(zch_movie_add_cue(&m, &c) == ZCH_OK);
    CHECK(zch_movie_sample(&m, 1, &f) == ZCH_ERR_RANGE);
    CHECK(zch_movie_sample(&m, c.start_ms, &f) == ZCH_OK && f.cue_index == 1);
    CHECK(zch_movie_sample(&m, ZCH_MAX_TIME_MS, &f) == ZCH_ERR_RANGE);
    return 0;
}

static void mix_run(uint64_t *d)
{
    for (int c = 0; c < (int)ZCH_CLIP_COUNT; ++c) {
        for (uint32_t t = 0; t < 4000; ++t) {
            zch_pose p;
            int32_t a[POSE_N];
            (void)zch_eval_pose((zch_clip)c, t, 120, &p);
            pose_arr(&p, a);
            for (int i = 0; i < POSE_N; ++i) mix32(d, a[i]);
        }
    }
}

static void mix_bubble(uint64_t *d)
{
    zch_bubble b;
    const char text[] = "HELLO WORLD";
    (void)zch_bubble_show(&b, ZCH_BUBBLE_SPEECH, text, 11, 10, 500);
    for (uint32_t t = 0; t <= 1900; ++t) {
        mix32(d, (int32_t)b.visible_chars);
        mix32(d, (int32_t)b.scale_milli);
        mix32(d, (int32_t)b.alpha_milli);
        (void)zch_bubble_step(&b, 1);
    }
}

static int test_bubbles(void)
{
    if (test_typewriter()) return 1;
    if (test_pop_spring()) return 1;
    if (test_fade()) return 1;
    if (test_bubble_rejects()) return 1;
    if (test_short_bubble()) return 1;
    return test_invalid_state();
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    if (test_known_answers()) return 1;
    if (test_bounds_and_continuity()) return 1;
    if (test_bad_pose_inputs()) return 1;
    if (test_bubbles()) return 1;
    if (test_movie_timeline()) return 1;
    if (test_movie_limits()) return 1;
    if (test_cue_content_rejects()) return 1;
    if (test_tempo()) return 1;
    if (test_movie_state()) return 1;
    if (test_movie_edges()) return 1;
    mix_run(&digest);
    mix_bubble(&digest);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
