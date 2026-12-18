/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zinput/zinput.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(c)                                                  \
    do {                                                          \
        if (!(c)) {                                               \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c);  \
            return 1;                                             \
        }                                                         \
    } while (0)

enum { A_JUMP, A_USE, A_SPRINT, A_DROP, A_SPECIAL, A_MOVE, A_CHARGE, A_PLAIN, A_MENU };
enum { B_SPACE = 1, B_E = 2, B_SHIFT = 3, B_F = 100 };

static double length2(float x, float y)
{
    return (double)x * (double)x + (double)y * (double)y;
}

static int test_dead_zone(void)
{
    const zin_curve c = {0.2f, 0.9f, 1.0f, 0.0f, 0.0f};
    float x, y;
    CHECK(zin_stick_apply(&c, 0.1f, -0.1f, &x, &y) == ZIN_OK);
    CHECK(x == 0.0f && y == 0.0f);
    CHECK(zin_stick_apply(&c, 0.2f, 0.0f, &x, &y) == ZIN_OK);
    CHECK(x == 0.0f && y == 0.0f);
    /* Continuous just outside the inner edge. */
    CHECK(zin_stick_apply(&c, 0.2001f, 0.0f, &x, &y) == ZIN_OK);
    CHECK(x > 0.0f && x < 0.001f && y == 0.0f);
    CHECK(zin_stick_apply(&c, 0.55f, 0.0f, &x, &y) == ZIN_OK);
    CHECK(fabsf(x - 0.5f) < 1e-5f);
    CHECK(zin_stick_apply(&c, 5.0f, 0.0f, &x, &y) == ZIN_OK);
    CHECK(x == 1.0f && y == 0.0f);
    CHECK(zin_stick_apply(&c, -1.0f, -1.0f, &x, &y) == ZIN_OK);
    CHECK(x < 0.0f && x == y && length2(x, y) <= 1.0);
    CHECK(length2(x, y) > 0.999999);
    return 0;
}

static int sweep(const zin_curve *c)
{
    for (int dir = 0; dir < 33; ++dir) {
        float ux = 1.0f - (float)dir / 16.0f;
        float uy = sqrtf(1.0f - ux * ux);
        double last = 0.0;
        for (int i = 0; i <= 1500; ++i) {
            float r = (float)i / 1000.0f, x, y;
            CHECK(zin_stick_apply(c, r * ux, r * uy, &x, &y) == ZIN_OK);
            double m = length2(x, y);
            CHECK(m <= 1.0 && m + 1e-6 >= last);
            CHECK(sqrt(m) - sqrt(last) < 0.05); /* no jumps */
            last = m;
        }
        CHECK(last > 0.999999);
    }
    return 0;
}

static int test_curves(void)
{
    const zin_curve curves[] = {{0.0f, 1.0f, 1.0f, 0.0f, 0.0f},
                                {0.15f, 0.95f, 2.5f, 0.0f, 0.0f},
                                {0.15f, 0.95f, 1.7f, 1.0f, 0.2f},
                                {0.05f, 1.0f, 8.0f, 0.5f, 0.9f}};
    for (size_t i = 0; i < sizeof curves / sizeof curves[0]; ++i)
        CHECK(sweep(&curves[i]) == 0);
    const zin_curve square = {0.0f, 1.0f, 2.0f, 0.0f, 0.0f};
    const zin_curve rootish = {0.0f, 1.0f, 0.5f, 0.0f, 0.0f};
    const zin_curve fine = {0.0f, 1.0f, 1.0f, 1.0f, 0.0f};
    float v;
    CHECK(zin_axis_apply(&square, -0.5f, &v) == ZIN_OK && v == -0.25f);
    CHECK(zin_axis_apply(&rootish, 0.25f, &v) == ZIN_OK && v == 0.5f);
    CHECK(zin_axis_apply(&fine, 0.25f, &v) == ZIN_OK && v == 0.15625f);
    return 0;
}

static int test_snap(void)
{
    const zin_curve c = {0.0f, 1.0f, 1.0f, 0.0f, 0.25f};
    float x, y;
    CHECK(zin_stick_apply(&c, 0.8f, 0.1f, &x, &y) == ZIN_OK);
    CHECK(y == 0.0f && x > 0.8f);
    CHECK(zin_stick_apply(&c, 0.5f, 0.5f, &x, &y) == ZIN_OK);
    CHECK(x == y && x > 0.0f);
    return 0;
}

static int test_reject(void)
{
    const zin_curve good = {0.1f, 0.9f, 1.0f, 0.0f, 0.0f};
    const float bad[] = {NAN, INFINITY, -INFINITY};
    float x = 7.0f, y = 7.0f;
    for (int i = 0; i < 3; ++i) {
        CHECK(zin_stick_apply(&good, bad[i], 0.5f, &x, &y) ==
              ZIN_ERR_NONFINITE);
        CHECK(x == 0.0f && y == 0.0f);
        CHECK(zin_stick_apply(&good, 0.5f, bad[i], &x, &y) ==
              ZIN_ERR_NONFINITE);
        CHECK(zin_axis_apply(&good, bad[i], &x) == ZIN_ERR_NONFINITE);
    }
    zin_curve c = good;
    c.inner_dz = 0.9f;
    CHECK(zin_stick_apply(&c, 0.5f, 0.5f, &x, &y) == ZIN_ERR_ARGS);
    c = good;
    c.gamma = NAN;
    CHECK(!zin_curve_valid(&c) && !zin_curve_valid(NULL));
    CHECK(zin_stick_apply(&good, 0.5f, 0.5f, NULL, &y) == ZIN_ERR_ARGS);
    return 0;
}

static zin_map map;
static zin_tracker trk;
static zin_raw raw;
static uint64_t now;

static int bind(uint8_t ctx, uint8_t kind, uint8_t act, uint8_t code,
                uint8_t mod)
{
    const zin_binding b = {ctx, kind, act, code, mod, 0};
    return zin_map_bind(&map, &b) != ZIN_OK;
}

static int setup(void)
{
    const zin_curve c = {0.2f, 0.9f, 1.0f, 0.0f, 0.0f};
    uint8_t idx;
    memset(&raw, 0, sizeof raw);
    now = 0;
    CHECK(zin_map_init(&map) == ZIN_OK);
    CHECK(zin_tracker_init(&trk, ZIN_BUFFER_US) == ZIN_OK);
    CHECK(zin_map_add_curve(&map, &c, &idx) == ZIN_OK && idx == 0);
    CHECK(!bind(ZIN_CTX_ON_FOOT, ZIN_BIND_BUTTON, A_JUMP, B_SPACE, 0));
    CHECK(!bind(ZIN_CTX_ON_FOOT, ZIN_BIND_BUTTON, A_USE, B_E, 0));
    CHECK(!bind(ZIN_CTX_ON_FOOT, ZIN_BIND_BUTTON, A_SPRINT, B_SHIFT, 0));
    CHECK(!bind(ZIN_CTX_ON_FOOT, ZIN_BIND_STICK, A_MOVE, 0, 1));
    CHECK(!bind(ZIN_CTX_MINIGAME, ZIN_BIND_BUTTON, A_DROP, B_SPACE, 0));
    CHECK(!bind(ZIN_CTX_MINIGAME, ZIN_BIND_BUTTON, A_PLAIN, B_F, 0));
    CHECK(!bind(ZIN_CTX_MINIGAME, ZIN_BIND_CHORD, A_SPECIAL, B_F, B_SHIFT));
    CHECK(!bind(ZIN_CTX_MINIGAME, ZIN_BIND_AXIS, A_CHARGE, 2, 0));
    return 0;
}

static int step(uint64_t dt_us)
{
    zin_frame f;
    now += dt_us;
    CHECK(zin_map_evaluate(&map, &raw, &f) == ZIN_OK);
    CHECK(zin_tracker_update(&trk, &f, now) == ZIN_OK);
    return 0;
}

static int key(unsigned button, bool down)
{
    CHECK(zin_raw_set(&raw, button, down) == ZIN_OK);
    return 0;
}

static int minigame(bool on)
{
    uint32_t mask = zin_ctx_bit(ZIN_CTX_GLOBAL_UI) |
                    zin_ctx_bit(ZIN_CTX_ON_FOOT);
    if (on)
        mask |= zin_ctx_bit(ZIN_CTX_MINIGAME);
    CHECK(zin_map_set_active(&map, mask) == ZIN_OK);
    return 0;
}

#define HAS(mask, a) (((mask) >> (a)) & 1u)

static int test_layers(void)
{
    CHECK(setup() == 0 && minigame(true) == 0);
    CHECK(key(B_SPACE, true) == 0 && key(B_E, true) == 0);
    raw.axes[0] = 1.0f;
    CHECK(step(1000) == 0);
    CHECK(HAS(trk.pressed, A_DROP) && !HAS(trk.down, A_JUMP));
    CHECK(HAS(trk.pressed, A_USE)); /* unmapped key falls through */
    CHECK(HAS(trk.down, A_MOVE) && trk.x[A_MOVE] == 1.0f);
    /* Closing the minigame must not turn the held key into a jump. */
    CHECK(minigame(false) == 0 && step(1000) == 0);
    CHECK(HAS(trk.cancelled, A_DROP) && !HAS(trk.released, A_DROP));
    CHECK(!HAS(trk.down, A_JUMP));
    CHECK(key(B_SPACE, false) == 0 && step(1000) == 0);
    CHECK(key(B_SPACE, true) == 0 && step(1000) == 0);
    CHECK(HAS(trk.pressed, A_JUMP));
    /* Opening it under a held key cancels and does not drop a coin. */
    CHECK(minigame(true) == 0 && step(1000) == 0);
    CHECK(HAS(trk.cancelled, A_JUMP) && !HAS(trk.down, A_DROP));
    CHECK(!zin_buffer_consume(&trk, A_JUMP, now));
    return 0;
}

static int test_chord(void)
{
    CHECK(setup() == 0 && minigame(true) == 0);
    CHECK(key(B_SHIFT, true) == 0 && step(1000) == 0);
    CHECK(HAS(trk.down, A_SPRINT));
    CHECK(key(B_F, true) == 0 && step(1000) == 0);
    CHECK(HAS(trk.pressed, A_SPECIAL) && !HAS(trk.down, A_PLAIN));
    CHECK(HAS(trk.cancelled, A_SPRINT));
    /* Dropping the modifier first must not press the plain key. */
    CHECK(key(B_SHIFT, false) == 0 && step(1000) == 0);
    CHECK(HAS(trk.released, A_SPECIAL) && !HAS(trk.down, A_PLAIN));
    CHECK(key(B_F, false) == 0 && step(1000) == 0);
    CHECK(key(B_F, true) == 0 && step(1000) == 0);
    CHECK(HAS(trk.pressed, A_PLAIN) && !HAS(trk.down, A_SPECIAL));
    /* Modifier after the key is not the chord and takes nothing away. */
    CHECK(key(B_SHIFT, true) == 0 && step(1000) == 0);
    CHECK(!HAS(trk.down, A_SPECIAL));
    CHECK(HAS(trk.down, A_PLAIN) && !HAS(trk.cancelled, A_PLAIN));
    CHECK(HAS(trk.pressed, A_SPRINT));
    return 0;
}

/* A higher context holding the modifier keeps a lower chord from firing. */
static int test_chord_modifier_taken(void)
{
    CHECK(setup() == 0 && minigame(true) == 0);
    CHECK(!bind(ZIN_CTX_GLOBAL_UI, ZIN_BIND_BUTTON, A_MENU, B_SHIFT, 0));
    CHECK(key(B_SHIFT, true) == 0 && step(1000) == 0);
    CHECK(key(B_F, true) == 0 && step(1000) == 0);
    CHECK(!HAS(trk.down, A_SPECIAL) && HAS(trk.down, A_MENU));
    CHECK(!HAS(trk.cancelled, A_MENU) && HAS(trk.pressed, A_PLAIN));
    return 0;
}

/* Pressing the modifier again under a held key is not a new chord press. */
static int test_chord_modifier_repress(void)
{
    CHECK(setup() == 0 && minigame(true) == 0);
    CHECK(key(B_SHIFT, true) == 0 && step(1000) == 0);
    CHECK(key(B_F, true) == 0 && step(1000) == 0);
    CHECK(HAS(trk.pressed, A_SPECIAL));
    CHECK(key(B_SHIFT, false) == 0 && step(1000) == 0);
    CHECK(key(B_SHIFT, true) == 0);
    for (int i = 0; i < 2; ++i) {
        CHECK(step(1000) == 0);
        CHECK(!HAS(trk.down, A_SPECIAL) && !HAS(trk.down, A_PLAIN));
    }
    CHECK(key(B_F, false) == 0 && step(1000) == 0);
    CHECK(key(B_F, true) == 0 && step(1000) == 0);
    CHECK(HAS(trk.pressed, A_SPECIAL));
    return 0;
}

/* A chord that cannot have its key leaves the modifier alone. */
static int test_chord_key_taken(void)
{
    CHECK(setup() == 0 && minigame(true) == 0);
    CHECK(!bind(ZIN_CTX_GLOBAL_UI, ZIN_BIND_BUTTON, A_MENU, B_F, 0));
    CHECK(key(B_SHIFT, true) == 0 && step(1000) == 0);
    CHECK(key(B_F, true) == 0 && step(1000) == 0);
    CHECK(HAS(trk.pressed, A_MENU) && !HAS(trk.down, A_SPECIAL));
    CHECK(HAS(trk.down, A_SPRINT) && !HAS(trk.cancelled, A_SPRINT));
    return 0;
}

static int test_analog(void)
{
    CHECK(setup() == 0 && minigame(true) == 0);
    raw.axes[2] = 0.55f;
    CHECK(step(1000) == 0);
    CHECK(HAS(trk.down, A_CHARGE) && fabsf(trk.x[A_CHARGE] - 0.5f) < 1e-5f);
    CHECK(minigame(false) == 0 && step(1000) == 0);
    CHECK(HAS(trk.cancelled, A_CHARGE) && trk.x[A_CHARGE] == 0.0f);
    zin_frame f;
    uint64_t before = zin_digest(&trk);
    CHECK(key(B_SPACE, true) == 0);
    raw.axes[5] = NAN;
    CHECK(zin_map_evaluate(&map, &raw, &f) == ZIN_ERR_NONFINITE);
    CHECK(f.down == 0 && f.blocked == 0 && zin_digest(&trk) == before);
    raw.axes[5] = 0.0f;
    CHECK(step(1000) == 0 && HAS(trk.pressed, A_JUMP));
    return 0;
}

static int tap(unsigned button)
{
    CHECK(key(button, true) == 0 && step(1000) == 0);
    CHECK(key(button, false) == 0 && step(1000) == 0);
    return 0;
}

static int test_buffer(void)
{
    CHECK(setup() == 0);
    CHECK(tap(B_SPACE) == 0);
    uint64_t at = trk.since_us[A_JUMP];
    CHECK(HAS(trk.released, A_JUMP) && trk.held_us[A_JUMP] == 1000);
    CHECK(zin_buffer_consume(&trk, A_JUMP, at + 120000));
    CHECK(!zin_buffer_consume(&trk, A_JUMP, at + 120000));
    CHECK(tap(B_SPACE) == 0);
    at = trk.since_us[A_JUMP];
    CHECK(!zin_buffer_consume(&trk, A_JUMP, at + 120001));
    CHECK(!zin_buffer_consume(&trk, A_JUMP, at - 1));
    CHECK(!zin_buffer_consume(&trk, A_USE, at));
    CHECK(!zin_buffer_consume(&trk, ZIN_ACTION_MAX, at));
    /* Two taps buffer two strikes. */
    CHECK(setup() == 0 && tap(B_E) == 0 && tap(B_E) == 0);
    CHECK(zin_buffer_consume(&trk, A_USE, now));
    CHECK(zin_buffer_consume(&trk, A_USE, now));
    CHECK(!zin_buffer_consume(&trk, A_USE, now));
    CHECK(tap(B_E) == 0);
    zin_buffer_flush(&trk, UINT64_C(1) << A_USE);
    CHECK(!zin_buffer_consume(&trk, A_USE, now));
    for (int i = 0; i < 40; ++i)
        CHECK(tap(B_E) == 0);
    int taken = 0;
    while (zin_buffer_consume(&trk, A_USE, now))
        ++taken;
    CHECK(taken == (int)ZIN_QUEUE_MAX);
    return 0;
}

static int test_hold_time_and_coyote(void)
{
    CHECK(setup() == 0);
    CHECK(key(B_E, true) == 0 && step(1000) == 0 && step(250000) == 0);
    CHECK(HAS(trk.down, A_USE) && !HAS(trk.pressed, A_USE));
    CHECK(trk.held_us[A_USE] == 250000);
    zin_frame f = {0};
    uint64_t before = zin_digest(&trk);
    CHECK(zin_tracker_update(&trk, &f, now - 1) == ZIN_ERR_TIME);
    f.x[0] = NAN;
    CHECK(zin_tracker_update(&trk, &f, now) == ZIN_ERR_NONFINITE);
    CHECK(zin_digest(&trk) == before && zin_digest(NULL) == 0);
    zin_coyote c = {0};
    CHECK(!zin_coyote_take(&c, 0, 100000));
    zin_coyote_mark(&c, 5000);
    CHECK(!zin_coyote_take(&c, 105001, 100000));
    CHECK(zin_coyote_take(&c, 105000, 100000));
    CHECK(!zin_coyote_take(&c, 105000, 100000));
    return 0;
}

static int test_bad_bindings(void)
{
    CHECK(setup() == 0);
    CHECK(bind(ZIN_CTX_COUNT, ZIN_BIND_BUTTON, 0, 0, 0));
    CHECK(bind(0, ZIN_BIND_BUTTON, ZIN_ACTION_MAX, 0, 0));
    CHECK(bind(0, ZIN_BIND_BUTTON, 0, ZIN_BUTTON_MAX, 0));
    CHECK(bind(0, ZIN_BIND_CHORD, 0, 4, 4));
    CHECK(bind(0, ZIN_BIND_AXIS, 0, ZIN_AXIS_MAX, 0));
    CHECK(bind(0, ZIN_BIND_STICK, 0, 1, 1));
    CHECK(bind(0, 9, 0, 0, 0));
    CHECK(zin_map_set_active(&map, zin_ctx_bit(ZIN_CTX_COUNT)) != ZIN_OK);
    CHECK(zin_raw_set(&raw, ZIN_BUTTON_MAX, true) == ZIN_ERR_ARGS);
    while (map.bind_count < ZIN_BIND_MAX)
        CHECK(!bind(0, ZIN_BIND_BUTTON, 0, 0, 0));
    CHECK(bind(0, ZIN_BIND_BUTTON, 0, 0, 0));
    return 0;
}

/* A fixed script of sticks, keys and context switches. */
static int script(uint64_t *digest)
{
    CHECK(setup() == 0);
    for (unsigned i = 0; i < 600; ++i) {
        raw.axes[0] = (float)((int)(i % 41u) - 20) / 20.0f;
        raw.axes[1] = (float)((int)(i % 29u) - 14) / 14.0f;
        raw.axes[2] = (float)(i % 17u) / 16.0f;
        CHECK(key(B_SPACE, i % 13u < 4u) == 0);
        CHECK(key(B_SHIFT, i % 31u < 11u) == 0);
        CHECK(key(B_F, i % 19u < 6u) == 0);
        CHECK(minigame(i % 97u > 50u) == 0);
        CHECK(step(8333) == 0);
    }
    *digest = zin_digest(&trk);
    return 0;
}

static int test_determinism(void)
{
    uint64_t a, b;
    CHECK(script(&a) == 0 && script(&b) == 0);
    printf("zinput digest=%016" PRIx64 "\n", a);
    CHECK(a == b && a == UINT64_C(0xef5dc9547b6a35c4));
    return 0;
}

int main(void)
{
    if (test_dead_zone() || test_curves() || test_snap() || test_reject() ||
        test_layers() || test_chord() || test_chord_modifier_taken() ||
        test_chord_modifier_repress() || test_chord_key_taken() ||
        test_analog() || test_buffer() ||
        test_hold_time_and_coyote() || test_bad_bindings() ||
        test_determinism())
        return 1;
    puts("zinput: all tests passed");
    return 0;
}
