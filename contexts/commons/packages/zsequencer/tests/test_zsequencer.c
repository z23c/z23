/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* zsequencer qualification: curve exactness, exact-once delivery, scrubbing,
 * play modes, blending, fail-closed validation and determinism. */
#include "zsequencer/zsequencer.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what, int line)
{
    if (ok) return;
    fprintf(stderr, "FAIL line %d: %s\n", line, what);
    ++failures;
}
#define CHECK(x) check((x), #x, __LINE__)

#define EVENTS 12u
static const zseq_event scene_events[EVENTS] = {
    { 0.0, 0.0, 0.0, ZSEQ_CAMERA_CUT, 0u, 1u, "" },
    { 0.0, 2.0, 0.0, ZSEQ_PLAY_ANIM, 1u, 10u, "" },
    { 0.7, 1.1, 0.0, ZSEQ_BUBBLE_TEXT, 1u, 0u, "one" },
    { 1.5, 0.0, 0.0, ZSEQ_CAMERA_CUT, 0u, 2u, "" },
    { 2.5, 3.0, 0.0, ZSEQ_PLAY_ANIM, 2u, 11u, "" },
    { 3.0, 0.0, 1.0, ZSEQ_CAMERA_CUT, 0u, 3u, "" },
    { 3.9, 1.4, 0.0, ZSEQ_BUBBLE_TEXT, 2u, 0u, "two" },
    { 5.5, 0.0, 0.0, ZSEQ_PLAY_SOUND, 0u, 7u, "" },
    { 6.0, 0.0, 0.0, ZSEQ_CAMERA_CUT, 0u, 4u, "" },
    { 7.25, 2.0, 0.0, ZSEQ_SET_EMOTION, 1u, 5u, "" },
    { 8.0, 0.0, 0.0, ZSEQ_TRIGGER_FX, 0u, 8u, "" },
    { 9.99, 0.0, 0.0, ZSEQ_BUBBLE_TEXT, 1u, 0u, "fin" }
};
static const zseq_sequence scene = { .duration = 10.0, .events = scene_events,
                                     .event_count = EVENTS };

static void test_curves(void)
{
    static const zseq_key keys[] = { { 0.0, 1.0, 0.0, 0.0 },
                                     { 1.0, 0.0, 0.0, 0.0 } };
    zseq_curve c;
    double v = 0.0;
    CHECK(zseq_curve_init(&c, keys, 2u, ZSEQ_HERMITE) == ZSEQ_OK);
    for (int i = 0; i < 100; ++i) {
        const double t = i / 99.0;
        CHECK(zseq_curve_eval(&c, t, &v) == ZSEQ_OK);
        CHECK(fabs(v - (2.0 * t * t * t - 3.0 * t * t + 1.0)) < 1e-12);
    }
    /* Non-zero tangents: f(t) = t^3 on [1, 3], slopes 3 t^2. */
    static const zseq_key cubic[] = { { 1.0, 1.0, 0.0, 3.0 },
                                      { 3.0, 27.0, 27.0, 0.0 } };
    CHECK(zseq_curve_init(&c, cubic, 2u, ZSEQ_HERMITE) == ZSEQ_OK);
    CHECK(zseq_curve_eval(&c, 2.2, &v) == ZSEQ_OK);
    CHECK(fabs(v - 2.2 * 2.2 * 2.2) < 1e-12);
    static zseq_key many[64]; /* keys in pairs sharing a time: a jump */
    for (int i = 0; i < 64; ++i)
        many[i] = (zseq_key){ (double)(i / 2), (double)i, 0.0, 0.0 };
    CHECK(zseq_curve_init(&c, many, 64u, ZSEQ_STEP) == ZSEQ_OK);
    for (int i = 0; i < 32; ++i) {
        CHECK(zseq_curve_eval(&c, i + 0.5, &v) == ZSEQ_OK && v == 2.0 * i + 1.0);
        CHECK(zseq_curve_eval(&c, (double)i, &v) == ZSEQ_OK && v == 2.0 * i + 1.0);
    }
    CHECK(zseq_curve_eval(&c, -5.0, &v) == ZSEQ_OK && v == 0.0);
    CHECK(zseq_curve_eval(&c, 500.0, &v) == ZSEQ_OK && v == 63.0);
}

static void test_curve_rejects(void)
{
    zseq_key k[2] = { { 1.0, 0.0, 0.0, 0.0 }, { 0.5, 1.0, 0.0, 0.0 } };
    zseq_curve c = { 0 };
    CHECK(zseq_curve_init(&c, k, 2u, ZSEQ_LINEAR) == ZSEQ_ERR_ORDER);
    k[1].time = (double)NAN;
    CHECK(zseq_curve_init(&c, k, 2u, ZSEQ_LINEAR) == ZSEQ_ERR_VALUE);
    k[1] = (zseq_key){ 2.0, (double)INFINITY, 0.0, 0.0 };
    CHECK(zseq_curve_init(&c, k, 2u, ZSEQ_LINEAR) == ZSEQ_ERR_VALUE);
    CHECK(c.keys == NULL);
    k[1].value = 1.0;
    CHECK(zseq_curve_init(&c, k, 2u, ZSEQ_LINEAR) == ZSEQ_OK);
    double v = 42.0;
    CHECK(zseq_curve_eval(&c, (double)NAN, &v) == ZSEQ_ERR_VALUE && v == 42.0);
    CHECK(zseq_curve_eval(&c, (double)INFINITY, &v) == ZSEQ_ERR_VALUE);
    CHECK(zseq_curve_eval(&c, 1.0, &k[0].value) == ZSEQ_ERR_ALIAS);
}

static void test_xform(void)
{
    const double h = sqrt(0.5);
    zseq_xform_key k[2] = {
        { 0.0, { 0.0, 0.0, 0.0 }, { 0.0, 0.0, 0.0, 1.0 } },
        { 2.0, { 4.0, 0.0, 0.0 }, { 0.0, -h, 0.0, -h } } /* +90 deg about y */
    };
    zseq_xform_track t;
    zseq_xform p;
    CHECK(zseq_xform_init(&t, k, 2u, ZSEQ_LINEAR) == ZSEQ_OK);
    for (int i = 0; i <= 100; ++i) {
        CHECK(zseq_xform_eval(&t, i * 0.02, &p) == ZSEQ_OK);
        double norm = 0.0;
        for (int q = 0; q < 4; ++q) norm += p.rotation[q] * p.rotation[q];
        CHECK(fabs(norm - 1.0) < 1e-12);
    }
    CHECK(zseq_xform_eval(&t, 1.0, &p) == ZSEQ_OK);
    CHECK(fabs(p.position[0] - 2.0) < 1e-12);
    CHECK(fabs(p.rotation[1] - sin(acos(-1.0) / 8.0)) < 1e-12); /* short arc */
    k[1].rotation[0] = 0.5;
    CHECK(zseq_xform_init(&t, k, 2u, ZSEQ_LINEAR) == ZSEQ_ERR_VALUE);
}

/* Play until stopped, counting deliveries. deltas[] cycles. */
static void play(zseq_player *p, const double *deltas, int n, int steps,
                 unsigned seen[EVENTS])
{
    for (int i = 0; i < steps && p->playing; ++i) {
        zseq_fired fired[EVENTS * 2u];
        uint32_t count = 0u;
        CHECK(zseq_update(p, deltas[i % n], fired, EVENTS * 2u, &count) == ZSEQ_OK);
        for (uint32_t j = 0; j < count; ++j) ++seen[fired[j].event_index];
    }
}

static void expect_counts(const unsigned seen[EVENTS], unsigned want)
{
    for (uint32_t i = 0; i < EVENTS; ++i) CHECK(seen[i] == want);
}

static void start(zseq_player *p, zseq_mode mode, double speed, double at)
{
    CHECK(zseq_player_init(p, &scene) == ZSEQ_OK);
    CHECK(zseq_set_mode(p, mode) == ZSEQ_OK);
    CHECK(zseq_set_speed(p, speed) == ZSEQ_OK);
    CHECK(zseq_seek(p, at) == ZSEQ_OK);
    CHECK(zseq_play(p) == ZSEQ_OK);
}

static void test_exact_once(void)
{
    static const double rates[][5] = {
        { 1.0 / 30, 1.0 / 30, 1.0 / 30, 1.0 / 30, 1.0 / 30 },
        { 1.0 / 60, 1.0 / 60, 1.0 / 60, 1.0 / 60, 1.0 / 60 },
        { 1.0 / 120, 1.0 / 120, 1.0 / 120, 1.0 / 120, 1.0 / 120 },
        { 0.001, 0.2137, 0.0, 0.7, 0.05 }, /* irregular */
        { 1.5, 1.5, 1.5, 1.5, 1.5 }        /* lands exactly on 1.5, 3, 6 */
    };
    for (int r = 0; r < 5; ++r) {
        zseq_player p;
        unsigned seen[EVENTS] = { 0 };
        start(&p, ZSEQ_ONCE, 1.0, 0.0);
        play(&p, rates[r], 5, 4000, seen);
        CHECK(!p.playing && p.time == 10.0);
        expect_counts(seen, 1u);
    }
}

static void test_modes(void)
{
    const double quarter = 0.25;
    zseq_player p;
    unsigned seen[EVENTS] = { 0 };
    start(&p, ZSEQ_LOOP, 1.0, 0.0);
    play(&p, &quarter, 1, 119, seen);
    const double tail = 0.245; /* to 29.995 s: three whole passes */
    play(&p, &tail, 1, 1, seen);
    expect_counts(seen, 3u);
    memset(seen, 0, sizeof seen);
    start(&p, ZSEQ_ONCE, -1.0, 10.0);
    play(&p, &quarter, 1, 100, seen);
    CHECK(!p.playing && p.time == 0.0);
    expect_counts(seen, 1u);
    memset(seen, 0, sizeof seen);
    start(&p, ZSEQ_LOOP, -2.0, 10.0);
    play(&p, &quarter, 1, 40, seen); /* 20 s backwards: two passes */
    expect_counts(seen, 2u);
    memset(seen, 0, sizeof seen);
    start(&p, ZSEQ_PING_PONG, 1.0, 0.0);
    play(&p, &quarter, 1, 80, seen); /* out and back: t=0 owed once each way */
    for (uint32_t i = 0; i < EVENTS; ++i) CHECK(seen[i] == 2u);
    CHECK(p.time == 0.0 && p.bounce == 1);
    memset(seen, 0, sizeof seen);
    play(&p, &quarter, 1, 40, seen); /* no refire of t=0 after the turn */
    CHECK(seen[0] == 0u && seen[1] == 0u && seen[11] == 1u);
    memset(seen, 0, sizeof seen);
    start(&p, ZSEQ_ONCE, 1.0, 0.0);
    play(&p, &quarter, 1, 6, seen); /* at 1.5, on a cue */
    CHECK(zseq_set_speed(&p, -1.0) == ZSEQ_OK);
    play(&p, &quarter, 1, 1, seen);
    CHECK(seen[3] == 1u); /* reversing on a cue does not repeat it */
    zseq_fired none[1];
    uint32_t count = 9u;
    const double held = p.time;
    CHECK(zseq_pause(&p) == ZSEQ_OK);
    CHECK(zseq_update(&p, 1.0, none, 1u, &count) == ZSEQ_OK);
    CHECK(count == 0u);
    CHECK(p.time == held);
}

/* State implied by the delivered events must equal an instant scrub. */
static void compare_scrub(const int delivered[EVENTS], double time)
{
    uint32_t camera = 0u, live[EVENTS], n = 0u, at = 0u;
    CHECK(zseq_events_active(&scene, time, live, EVENTS, &n) == ZSEQ_OK);
    for (uint32_t i = 0; i < EVENTS; ++i)
        if (delivered[i] && scene_events[i].kind == ZSEQ_CAMERA_CUT) camera = i;
    for (uint32_t i = 0; i < EVENTS; ++i) {
        const zseq_event *e = &scene_events[i];
        const int held = delivered[i] && e->kind != ZSEQ_CAMERA_CUT &&
                         time < e->start + e->duration;
        if (i == camera || held) CHECK(at < n && live[at++] == i);
    }
    CHECK(at == n && n == 3u); /* shot 3, clip 11, bubble "two" */
}

static void test_scrub(void)
{
    zseq_player p;
    zseq_fired fired[EVENTS];
    uint32_t count = 0u, live[EVENTS], n = 0u;
    int delivered[EVENTS] = { 0 };
    start(&p, ZSEQ_ONCE, 1.0, 0.0);
    for (int i = 0; i < 135; ++i) { /* 4.5 s at 30 Hz */
        CHECK(zseq_update(&p, 1.0 / 30, fired, EVENTS, &count) == ZSEQ_OK);
        for (uint32_t j = 0; j < count; ++j) delivered[fired[j].event_index] = 1;
    }
    CHECK(fabs(p.time - 4.5) < 1e-9);
    compare_scrub(delivered, p.time);
    zseq_shot shot;
    CHECK(zseq_camera_at(&scene, 3.5, &shot) == ZSEQ_OK);
    CHECK(shot.camera == 3u && shot.prev_camera == 2u && shot.blend == 0.5);
    CHECK(zseq_seek(&p, 4.5) == ZSEQ_OK);
    CHECK(zseq_update(&p, 0.0, fired, EVENTS, &count) == ZSEQ_OK && count == 0u);
    CHECK(zseq_events_active(&scene, 4.5, live, 2u, &n) == ZSEQ_ERR_CAPACITY);
}

static void test_blend(void)
{
    static const zseq_key ka = { 0.0, 2.0, 0.0, 0.0 };
    static const zseq_key kb = { 0.0, 6.0, 0.0, 0.0 };
    static const zseq_xform_key xa = { 0.0, { 0.0, 0.0, 0.0 },
                                       { 0.0, 0.0, 0.0, 1.0 } };
    static const zseq_xform_key xb = { 0.0, { 8.0, 0.0, 0.0 },
                                       { 0.0, 1.0, 0.0, 0.0 } };
    static const zseq_curve ca = { &ka, 1u, ZSEQ_STEP };
    static const zseq_curve cb = { &kb, 1u, ZSEQ_STEP };
    static const zseq_xform_track ta = { &xa, 1u, ZSEQ_STEP };
    static const zseq_xform_track tb = { &xb, 1u, ZSEQ_STEP };
    static const zseq_sequence sa = { 1.0, &ca, 1u, &ta, 1u, NULL, 0u, 0u };
    static const zseq_sequence sb = { 1.0, &cb, 1u, &tb, 1u, NULL, 0u, 0u };
    zseq_player a, b;
    CHECK(zseq_player_init(&a, &sa) == ZSEQ_OK);
    CHECK(zseq_player_init(&b, &sb) == ZSEQ_OK);
    zseq_layer layers[2] = { { &a, 1.0 }, { &b, 3.0 } };
    double v = 0.0;
    zseq_xform pose;
    CHECK(zseq_blend_scalar(layers, 2u, 0u, &v) == ZSEQ_OK && v == 5.0);
    CHECK(zseq_blend_xform(layers, 2u, 0u, &pose) == ZSEQ_OK);
    CHECK(fabs(pose.position[0] - 6.0) < 1e-12);
    CHECK(fabs(pose.rotation[1] - sin(3.0 * acos(-1.0) / 8.0)) < 1e-12);
    CHECK(zseq_blend_scalar(layers, 2u, 1u, &v) == ZSEQ_ERR_ARGS);
    layers[0].weight = layers[1].weight = 0.0;
    CHECK(zseq_blend_scalar(layers, 2u, 0u, &v) == ZSEQ_ERR_VALUE && v == 5.0);
}

/* Two seconds of a one-second loop must not depend on the frame rate: 60 and
 * 120 Hz must match the 30 Hz run bit for bit, in each direction. */
static void test_loop_rate_independent(void)
{
    static const zseq_event cue = { 0.0, 0.0, 0.0, ZSEQ_PLAY_SOUND, 0u, 1u, "" };
    static const zseq_sequence loop = { .duration = 1.0, .events = &cue,
                                        .event_count = 1u };
    static const int rates[] = { 30, 60, 120 };
    for (int back = 0; back < 2; ++back) {
        zseq_player first = { 0 };
        unsigned first_total = 0u;
        for (int r = 0; r < 3; ++r) {
            zseq_player p;
            zseq_fired fired[2];
            uint32_t count = 0u;
            unsigned total = 0u;
            CHECK(zseq_player_init(&p, &loop) == ZSEQ_OK);
            CHECK(zseq_set_mode(&p, ZSEQ_LOOP) == ZSEQ_OK);
            CHECK(zseq_set_speed(&p, back ? -1.0 : 1.0) == ZSEQ_OK);
            CHECK(zseq_seek(&p, back ? 1.0 : 0.0) == ZSEQ_OK);
            CHECK(zseq_play(&p) == ZSEQ_OK);
            for (int i = 0; i < 2 * rates[r]; ++i) {
                CHECK(zseq_update(&p, 1.0 / rates[r], fired, 2u, &count)
                      == ZSEQ_OK);
                total += count;
            }
            if (r == 0) { first = p; first_total = total; }
            CHECK(total == first_total);
            CHECK(p.start_pending == first.start_pending);
            CHECK(p.time == first.time && p.time_error == first.time_error);
        }
        /* fl(1/30) < 1/30, so the edge at 2 s is not quite reached. */
        CHECK(first_total == (back ? 1u : 2u));
    }
}

/* ZSEQ_MAX_PASSES counts loop edges reached in one update. */
static void test_pass_limit(void)
{
    static const zseq_sequence loop = { .duration = 1.0 };
    static const struct { double dt; int want; } cases[] = {
        { 8.0, ZSEQ_OK }, { 8.5, ZSEQ_OK },
        { 9.0, ZSEQ_ERR_VALUE }, { 9.5, ZSEQ_ERR_VALUE }
    };
    for (int back = 0; back < 2; ++back) {
        for (int i = 0; i < 4; ++i) {
            zseq_player p, before;
            uint32_t count = 77u;
            CHECK(zseq_player_init(&p, &loop) == ZSEQ_OK);
            CHECK(zseq_set_mode(&p, ZSEQ_LOOP) == ZSEQ_OK);
            CHECK(zseq_set_speed(&p, back ? -1.0 : 1.0) == ZSEQ_OK);
            CHECK(zseq_seek(&p, back ? 1.0 : 0.0) == ZSEQ_OK);
            CHECK(zseq_play(&p) == ZSEQ_OK);
            before = p;
            CHECK(zseq_update(&p, cases[i].dt, NULL, 0u, &count)
                  == cases[i].want);
            if (cases[i].want != ZSEQ_OK)
                CHECK(count == 77u && memcmp(&p, &before, sizeof p) == 0);
        }
    }
}

/* 9 * 0.7 is 6.3 up to rounding: nine edges, however they are summed. */
static void test_pass_limit_fractional(void)
{
    static const zseq_sequence loop = { .duration = 0.7 };
    static const zseq_mode modes[] = { ZSEQ_LOOP, ZSEQ_PING_PONG };
    for (int m = 0; m < 2; ++m) {
        for (int back = 0; back < 2; ++back) {
            zseq_player p, before;
            uint32_t count = 77u;
            CHECK(zseq_player_init(&p, &loop) == ZSEQ_OK);
            CHECK(zseq_set_mode(&p, modes[m]) == ZSEQ_OK);
            CHECK(zseq_set_speed(&p, back ? -1.0 : 1.0) == ZSEQ_OK);
            CHECK(zseq_seek(&p, back ? 0.7 : 0.0) == ZSEQ_OK);
            CHECK(zseq_play(&p) == ZSEQ_OK);
            before = p;
            CHECK(zseq_update(&p, 6.3, NULL, 0u, &count) == ZSEQ_ERR_VALUE);
            CHECK(count == 77u && memcmp(&p, &before, sizeof p) == 0);
            CHECK(zseq_update(&p, 5.95, NULL, 0u, &count) == ZSEQ_OK);
        }
    }
}

/* A blend is sum(w v) / sum(w), whatever the layer order or weight scale. */
static void test_blend_order(void)
{
    static const zseq_key big = { 0.0, 1e16, 0.0, 0.0 };
    static const zseq_key none = { 0.0, 0.0, 0.0, 0.0 };
    static const zseq_xform_key far = { 0.0, { 1e16, 0.0, 0.0 },
                                        { 0.0, 0.0, 0.0, 1.0 } };
    static const zseq_xform_key near = { 0.0, { 0.0, 0.0, 0.0 },
                                         { 0.0, 0.0, 0.0, 1.0 } };
    static const zseq_curve cbig = { &big, 1u, ZSEQ_STEP };
    static const zseq_curve cnone = { &none, 1u, ZSEQ_STEP };
    static const zseq_xform_track tfar = { &far, 1u, ZSEQ_STEP };
    static const zseq_xform_track tnear = { &near, 1u, ZSEQ_STEP };
    static const zseq_sequence sa = { 1.0, &cbig, 1u, &tfar, 1u, NULL, 0u, 0u };
    static const zseq_sequence sb = { 1.0, &cnone, 1u, &tnear, 1u, NULL, 0u, 0u };
    static const double scales[] = { 1.0, 1e292 };
    zseq_player a, b;
    CHECK(zseq_player_init(&a, &sa) == ZSEQ_OK);
    CHECK(zseq_player_init(&b, &sb) == ZSEQ_OK);
    for (int s = 0; s < 2; ++s) {
        const zseq_layer orders[2][2] = {
            { { &a, scales[s] }, { &b, 1e16 * scales[s] } },
            { { &b, 1e16 * scales[s] }, { &a, scales[s] } }
        };
        for (int o = 0; o < 2; ++o) {
            double v = 0.0;
            zseq_xform pose;
            CHECK(zseq_blend_scalar(orders[o], 2u, 0u, &v) == ZSEQ_OK);
            CHECK(fabs(v - 1.0) < 1e-12);
            CHECK(zseq_blend_xform(orders[o], 2u, 0u, &pose) == ZSEQ_OK);
            CHECK(fabs(pose.position[0] - 1.0) < 1e-12);
        }
    }
    const zseq_layer huge[2] = { { &a, 1e308 }, { &b, 1e308 } };
    double v = 0.0;
    CHECK(zseq_blend_scalar(huge, 2u, 0u, &v) == ZSEQ_OK && v == 5e15);
}

static void test_fail_closed(void)
{
    zseq_player p, before;
    zseq_fired fired[EVENTS];
    uint32_t count = 99u, fired_at[EVENTS];
    start(&p, ZSEQ_LOOP, 1.0, 0.0);
    before = p;
    CHECK(zseq_set_speed(&p, (double)NAN) == ZSEQ_ERR_VALUE);
    CHECK(zseq_set_speed(&p, (double)INFINITY) == ZSEQ_ERR_VALUE);
    CHECK(zseq_seek(&p, -1.0) == ZSEQ_ERR_VALUE);
    CHECK(zseq_seek(&p, (double)NAN) == ZSEQ_ERR_VALUE);
    CHECK(zseq_seek(&p, (double)INFINITY) == ZSEQ_ERR_VALUE);
    CHECK(zseq_update(&p, (double)INFINITY, fired, EVENTS, &count)
          == ZSEQ_ERR_VALUE);
    CHECK(zseq_events_active(&scene, (double)INFINITY, fired_at, EVENTS, &count)
          == ZSEQ_ERR_VALUE);
    CHECK(zseq_update(&p, (double)NAN, fired, EVENTS, &count) == ZSEQ_ERR_VALUE);
    CHECK(zseq_update(&p, -0.1, fired, EVENTS, &count) == ZSEQ_ERR_VALUE);
    CHECK(zseq_update(&p, 1e9, fired, EVENTS, &count) != ZSEQ_OK);
    CHECK(zseq_update(&p, 9.0, fired, 2u, &count) == ZSEQ_ERR_CAPACITY);
    CHECK(zseq_update(&p, 1.0, (zseq_fired *)(void *)&p, 1u, &count)
          == ZSEQ_ERR_ALIAS);
    CHECK(zseq_update(&p, 1.0, fired, EVENTS, (uint32_t *)&p.playing)
          == ZSEQ_ERR_ALIAS);
    CHECK(memcmp(&p, &before, sizeof p) == 0 && count == 99u);
    zseq_sequence bad = scene;
    bad.duration = -1.0;
    CHECK(zseq_player_init(&p, &bad) == ZSEQ_ERR_VALUE);
    bad.duration = 5.0; /* events past the end */
    CHECK(zseq_player_init(&p, &bad) == ZSEQ_ERR_VALUE);
    zseq_event negative = scene_events[1];
    negative.duration = -1.0;
    bad = scene;
    bad.events = &negative;
    bad.event_count = 1u;
    CHECK(zseq_player_init(&p, &bad) == ZSEQ_ERR_VALUE);
    bad = scene;
    bad.curve_count = 1u; /* a count without an array */
    CHECK(zseq_player_init(&p, &bad) == ZSEQ_ERR_ARGS);
    zseq_shot shot;
    CHECK(zseq_camera_at(&bad, 1.0, &shot) == ZSEQ_OK && shot.camera == 1u);
    zseq_event swapped[2] = { scene_events[3], scene_events[0] };
    bad = scene;
    bad.events = swapped;
    bad.event_count = 2u;
    CHECK(zseq_player_init(&p, &bad) == ZSEQ_ERR_ORDER);
    CHECK(zseq_events_active(&scene, 1.0, (uint32_t *)(uintptr_t)scene_events,
                             4u, &count) == ZSEQ_ERR_ALIAS);
}

static void test_digest(void)
{
    zseq_player a, b;
    uint64_t da = 0u, db = 1u;
    unsigned seen[EVENTS] = { 0 };
    const double step = 0.125;
    start(&a, ZSEQ_ONCE, 1.0, 0.0);
    start(&b, ZSEQ_ONCE, 1.0, 0.0);
    play(&a, &step, 1, 33, seen);
    play(&b, &step, 1, 33, seen);
    CHECK(zseq_digest(&a, &da) == ZSEQ_OK && zseq_digest(&b, &db) == ZSEQ_OK);
    CHECK(da == db);
    play(&b, &step, 1, 1, seen);
    CHECK(zseq_digest(&b, &db) == ZSEQ_OK && da != db);
    zseq_event edited[EVENTS];
    memcpy(edited, scene_events, sizeof edited);
    edited[2].text[0] = 'O';
    zseq_sequence other = scene;
    other.events = edited;
    zseq_player c = a;
    c.sequence = &other;
    CHECK(zseq_digest(&c, &db) == ZSEQ_OK && da != db);
}

int main(void)
{
    test_curves();
    test_curve_rejects();
    test_xform();
    test_exact_once();
    test_modes();
    test_scrub();
    test_blend();
    test_blend_order();
    test_loop_rate_independent();
    test_pass_limit();
    test_pass_limit_fractional();
    test_fail_closed();
    test_digest();
    if (failures != 0) return 1;
    puts("zsequencer: all checks passed");
    return 0;
}
