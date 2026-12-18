/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Known-answer and invariant tests for zhud.
 */
#include "zhud/zhud.h"

#include <stdio.h>
#include <string.h>

#define CHECK(c) check((c), #c, __LINE__)

static int failures;

static void check(bool ok, const char *what, int line)
{
    if (!ok) {
        fprintf(stderr, "test_zhud:%d: %s\n", line, what);
        ++failures;
    }
}

static bool near(double a, double b, double eps)
{
    double d = a - b;
    return d <= eps && -d <= eps;
}

static const double k_screens[][2] = {
    { 1280, 720 }, { 1920, 1080 }, { 3840, 2160 }, { 3440, 1440 }, { 64, 48 }
};

/* 0: centered panel, 1: overfull row, 2..5: its children. */
static void build_tree(zhud_widget w[6])
{
    memset(w, 0, 6 * sizeof w[0]);
    w[0] = (zhud_widget){ .parent = ZHUD_ROOT, .anchor_x = 0.5,
                          .anchor_y = 0.5, .width = 200, .height = 100 };
    w[1] = (zhud_widget){ .parent = ZHUD_ROOT, .stack = ZHUD_STACK_H,
                          .anchor_x = 1, .anchor_y = 1, .width = 400,
                          .height = 64, .spacing = 8, .inset_left = 4,
                          .inset_right = 4 };
    for (int i = 2; i < 6; ++i)
        w[i] = (zhud_widget){ .parent = 1, .width = 150, .height = 48,
                              .anchor_y = 0.5 };
}

static void check_stack(const zhud_rect r[6], double width, double height)
{
    CHECK(near(r[0].x + r[0].w * 0.5, width * 0.5, 1e-9));
    CHECK(near(r[0].y + r[0].h * 0.5, height * 0.5, 1e-9));
    for (int i = 0; i < 6; ++i) {
        CHECK(r[i].w >= 0 && r[i].h >= 0 && r[i].x >= -1e-9 && r[i].y >= -1e-9);
        CHECK(r[i].x + r[i].w <= width + 1e-9);
        CHECK(r[i].y + r[i].h <= height + 1e-9);
    }
    for (int i = 3; i < 6; ++i)
        CHECK(r[i - 1].x + r[i - 1].w <= r[i].x + 1e-9);
    CHECK(r[5].x + r[5].w <= r[1].x + r[1].w + 1e-9);
}

static void test_layout_screens(void)
{
    zhud_widget w[6];
    build_tree(w);
    for (size_t i = 0; i < sizeof k_screens / sizeof k_screens[0]; ++i) {
        zhud_viewport vp;
        zhud_rect r[6];
        CHECK(zhud_viewport_init(&vp, k_screens[i][0], k_screens[i][1]) == 0);
        CHECK(zhud_layout_solve(&vp, w, 6, r) == ZHUD_OK);
        check_stack(r, vp.width, vp.height);
    }
}

static void test_layout_order_and_clamps(void)
{
    zhud_viewport vp;
    zhud_rect r[2];
    zhud_widget w[2] = {
        { .parent = 1, .width = 9000, .height = 1, .min_height = 20,
          .anchor_x = 1, .offset_x = 500 },
        { .parent = ZHUD_ROOT, .width = 100, .height = 100,
          .max_width = 80, .offset_x = -50 }
    };
    CHECK(zhud_viewport_init(&vp, 1280, 720) == ZHUD_OK);
    vp.safe_left = 10;
    CHECK(zhud_layout_solve(&vp, w, 2, r) == ZHUD_OK);
    CHECK(r[1].x == 10 && r[1].w == 80);
    CHECK(r[0].x == 10 && r[0].w == 80 && r[0].h == 20);
}

static void test_layout_rejects(void)
{
    zhud_viewport vp, bad;
    zhud_rect r[2] = { { 7, 7, 7, 7 } };
    zhud_widget w[2] = { { .parent = 1 }, { .parent = 0 } };
    CHECK(zhud_viewport_init(&vp, 1280, 720) == ZHUD_OK);
    CHECK(zhud_viewport_init(&bad, 0, 720) == ZHUD_ERR_RANGE);
    CHECK(zhud_viewport_init(&bad, 1280, -1) == ZHUD_ERR_RANGE);
    CHECK(zhud_layout_solve(&vp, w, 2, r) == ZHUD_ERR_CYCLE);
    w[0].parent = 0;
    CHECK(zhud_layout_solve(&vp, w, 1, r) == ZHUD_ERR_CYCLE);
    w[0].parent = ZHUD_ROOT;
    w[0].width = 0.0 / 0.0;
    CHECK(zhud_layout_solve(&vp, w, 1, r) == ZHUD_ERR_RANGE);
    w[0].width = 1.0 / 0.0;
    CHECK(zhud_layout_solve(&vp, w, 1, r) == ZHUD_ERR_RANGE);
    w[0].width = 1;
    vp.width = 0;
    CHECK(zhud_layout_solve(&vp, w, 1, r) == ZHUD_ERR_RANGE);
    CHECK(r[0].x == 7 && r[0].h == 7);
}

/* w = -z: the camera looks down the negative z axis. */
static const double k_view[16] = {
    1, 0, 0, 0,
    0, 1, 0, 0,
    0, 0, 1, 0,
    0, 0, -1, 0
};

static void test_projection(void)
{
    zhud_viewport vp;
    zhud_projection p;
    CHECK(zhud_viewport_init(&vp, 1920, 1080) == ZHUD_OK);
    const double front[3] = { 1, 0.5, -2 };
    CHECK(zhud_project(&vp, k_view, front, 0, &p) == ZHUD_OK);
    CHECK(p.screen_x == 1440 && p.screen_y == 405);
    CHECK(!p.behind_camera && !p.off_screen && p.arrow_x == 0);
    const double wide[3] = { 10, 0, -2 };
    CHECK(zhud_project(&vp, k_view, wide, 0, &p) == ZHUD_OK);
    CHECK(p.off_screen && !p.behind_camera);
    CHECK(p.screen_x == 1920 && p.screen_y == 540 && p.arrow_x == 1);
    const double back[3] = { -3, 0, 5 };
    CHECK(zhud_project(&vp, k_view, back, 0, &p) == ZHUD_OK);
    CHECK(p.behind_camera && p.off_screen);
    CHECK(p.screen_x == 0 && p.arrow_x == -1);
    const double eye[3] = { 0, 0, 0 };
    CHECK(zhud_project(&vp, k_view, eye, 0, &p) == ZHUD_OK);
    CHECK(p.behind_camera && p.arrow_y == 1 && p.screen_y == 1080);
    double m[16];
    memcpy(m, k_view, sizeof m);
    m[5] = 0.0 / 0.0;
    CHECK(zhud_project(&vp, m, front, 0, &p) == ZHUD_ERR_RANGE);
    CHECK(zhud_project(&vp, k_view, front, 5000, &p) == ZHUD_ERR_RANGE);
}

/* Code points in the blank-delimited word that covers byte at. */
static uint32_t word_columns(const char *text, uint32_t len, uint32_t at)
{
    uint32_t cols = 0;
    while (at > 0 && strchr(" \t\r\n", text[at - 1]) == NULL)
        --at;
    for (; at < len && strchr(" \t\r\n", text[at]) == NULL; ++at)
        cols += ((uint8_t)text[at] & 0xc0u) != 0x80u;
    return cols;
}

/* Lines fit, never cut a short word, and keep every non-blank byte. */
static void check_wrap(const char *text, uint32_t max)
{
    zhud_line lines[64];
    uint32_t n = 0, at = 0, len = (uint32_t)strlen(text);
    CHECK(zhud_wrap(text, len, max, lines, 64, &n) == ZHUD_OK);
    for (uint32_t i = 0; i < n; ++i) {
        CHECK(lines[i].columns <= max && lines[i].offset >= at);
        for (; at < lines[i].offset; ++at)
            CHECK(strchr(" \t\r\n", text[at]) != NULL);
        at = lines[i].offset + lines[i].length;
        if (lines[i].length != 0 && at < len &&
            strchr(" \t\r\n", text[at]) == NULL)
            CHECK(word_columns(text, len, at) > max);
    }
    for (; at < len; ++at)
        CHECK(strchr(" \t\r\n", text[at]) != NULL);
}

static bool line_is(const char *text, zhud_line l, const char *want)
{
    return l.length == strlen(want) &&
           memcmp(text + l.offset, want, l.length) == 0;
}

static void test_wrap(void)
{
    const char *t = "  the quick brown fox\n\njumps  \xc3\xa9\xc3\xa9"
                    "\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9 ok";
    const char *want[] = {
        "the quick", "brown fox", "", "jumps",
        "\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9 ok"
    };
    const char *five = "\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9";
    zhud_line l[16];
    uint32_t n = 0;
    for (uint32_t max = 1; max <= 20; ++max)
        check_wrap(t, max);
    CHECK(zhud_wrap(t, (uint32_t)strlen(t), 10, l, 16, &n) == ZHUD_OK);
    CHECK(n == 5);
    for (uint32_t i = 0; i < 5 && i < n; ++i)
        CHECK(line_is(t, l[i], want[i]));
    const char *split = "ab \xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9"
                        "\xc3\xa9\xc3\xa9";
    CHECK(zhud_wrap(split, (uint32_t)strlen(split), 5, l, 16, &n) == 0);
    CHECK(n == 3 && line_is(split, l[1], five) && l[1].columns == 5);
    CHECK(l[2].columns == 2 && l[2].length == 4);
}

static void test_wrap_rejects(void)
{
    zhud_line l[2] = { { 9, 9, 9 } };
    uint32_t n = 77;
    CHECK(zhud_wrap("a b c", 5, 1, l, 2, &n) == ZHUD_ERR_CAPACITY);
    CHECK(n == 77 && l[0].offset == 9);
    CHECK(zhud_wrap("a b c", 5, 1, NULL, 0, &n) == ZHUD_OK && n == 3);
    CHECK(zhud_wrap("\xc0\xaf", 2, 8, NULL, 0, &n) == ZHUD_ERR_UTF8);
    CHECK(zhud_wrap("\xed\xa0\x80", 3, 8, NULL, 0, &n) == ZHUD_ERR_UTF8);
    CHECK(zhud_wrap("\xe2\x82", 2, 8, NULL, 0, &n) == ZHUD_ERR_UTF8);
    CHECK(zhud_wrap("a\0b", 3, 8, NULL, 0, &n) == ZHUD_ERR_UTF8);
    CHECK(zhud_wrap("a", 1, 0, NULL, 0, &n) == ZHUD_ERR_RANGE);
}

static void test_wrap_overlap(void)
{
    union {
        zhud_line l[4];
        char c[4 * sizeof(zhud_line)];
    } u;
    char before[sizeof u];
    char *text = u.c + sizeof(zhud_line);
    uint32_t n = 77;
    memset(&u, 0, sizeof u);
    memcpy(text, "a b c", 5);
    memcpy(before, &u, sizeof u);
    CHECK(zhud_wrap(text, 5, 1, u.l, 4, &n) == ZHUD_ERR_ARG);
    CHECK(n == 77 && memcmp(before, &u, sizeof u) == 0);
    /* Text starting on the last byte of the lines buffer still overlaps. */
    CHECK(zhud_wrap(text - 1, 5, 8, u.l, 1, &n) == ZHUD_ERR_ARG && n == 77);
    /* Adjacent ranges share no byte. */
    CHECK(zhud_wrap(text, 5, 8, u.l, 1, &n) == ZHUD_OK && n == 1);
}

static void test_radar_tiny_radius(void)
{
    zhud_radar r = { .radius = 1e-200, .range = 100 };
    const zhud_point me = { 0, 0 }, far = { 300, 400 };
    zhud_blip b;
    CHECK(zhud_radar_project(&r, me, 0, &far, 1, &b) == ZHUD_OK);
    CHECK(b.clamped && near(b.x, 0.6e-200, 1e-212));
    CHECK(near(b.y, -0.8e-200, 1e-212));
    r.shape = ZHUD_RADAR_SQUARE;
    CHECK(zhud_radar_project(&r, me, 0, &far, 1, &b) == ZHUD_OK);
    CHECK(b.clamped && near(b.x, 0.75e-200, 1e-212));
    CHECK(near(b.y, -1e-200, 1e-212));
}

static void test_popup_expire_alias(void)
{
    zhud_popup slots[2];
    zhud_popup_pool pool;
    CHECK(zhud_popup_init(&pool, slots, 2, 2.0, 40) == ZHUD_OK);
    CHECK(zhud_popup_spawn(&pool, 1, 0, 0, 1, "a") == ZHUD_OK);
    CHECK(zhud_popup_spawn(&pool, 2, 0, 0, 2, "b") == ZHUD_OK);
    CHECK(zhud_popup_expire(&pool, 3.5, &pool.count) == ZHUD_ERR_ARG);
    CHECK(zhud_popup_expire(&pool, 3.5, &pool.head) == ZHUD_ERR_ARG);
    CHECK(pool.count == 2 && pool.head == 0 && pool.last_time == 2);
}

static void test_radar(void)
{
    zhud_radar r = { .center_x = 100, .center_y = 100, .radius = 64,
                     .range = 100 };
    const zhud_point me = { 10, 20 };
    const zhud_point far[2] = { { 310, 420 }, { 10, 70 } };
    zhud_blip b[2];
    CHECK(zhud_radar_project(&r, me, 1.0, far, 2, b) == ZHUD_OK);
    double dx = b[0].x - 100, dy = b[0].y - 100;
    CHECK(b[0].clamped && near(dx * dx + dy * dy, 4096, 1e-7));
    CHECK(near(dx, 38.4, 1e-9) && near(dy, -51.2, 1e-9));
    CHECK(b[0].distance == 500);
    CHECK(!b[1].clamped && b[1].x == 100 && b[1].y == 68);
    /* Heading east: a target due north appears on the left. */
    r.mode = ZHUD_RADAR_HEADING_UP;
    CHECK(zhud_radar_project(&r, me, 1.5707963267948966, far, 2, b) == 0);
    CHECK(near(b[1].x, 68, 1e-9) && near(b[1].y, 100, 1e-9));
    CHECK(zhud_radar_project(&r, me, -3.141592653589793, far, 2, b) == 0);
    CHECK(near(b[1].x, 100, 1e-9) && near(b[1].y, 132, 1e-9));
    r.mode = ZHUD_RADAR_NORTH_UP;
    r.shape = ZHUD_RADAR_SQUARE;
    CHECK(zhud_radar_project(&r, me, 0, far, 1, b) == ZHUD_OK);
    CHECK(b[0].clamped && near(b[0].y, 36, 1e-9) && near(b[0].x, 148, 1e-9));
    CHECK(zhud_radar_project(&r, me, 0.0 / 0.0, far, 1, b) == ZHUD_ERR_RANGE);
    r.range = 0;
    CHECK(zhud_radar_project(&r, me, 0, far, 1, b) == ZHUD_ERR_RANGE);
}

static void test_popups(void)
{
    zhud_popup slots[2];
    zhud_popup_pool pool;
    zhud_popup_view v;
    uint32_t gone = 0;
    CHECK(zhud_popup_init(&pool, slots, 2, 2.0, 40) == ZHUD_OK);
    CHECK(zhud_popup_spawn(&pool, 1, 5, 100, 1, "+100 STRIKE!") == ZHUD_OK);
    CHECK(zhud_popup_sample(&pool, 0, 2, &v) == ZHUD_OK);
    CHECK(v.alpha == 0.25 && v.y == 70 && v.x == 5);
    CHECK(zhud_popup_spawn(&pool, 2, 0, 0, 2, "HEADSHOT") == ZHUD_OK);
    CHECK(zhud_popup_spawn(&pool, 2.5, 0, 0, 3, "COIN JACKPOT") == ZHUD_OK);
    CHECK(pool.count == 2);
    CHECK(zhud_popup_sample(&pool, 0, 2.5, &v) == ZHUD_OK);
    CHECK(strcmp(v.text, "HEADSHOT") == 0);
    CHECK(zhud_popup_spawn(&pool, 1, 0, 0, 0, "late") == ZHUD_ERR_RANGE);
    CHECK(zhud_popup_spawn(&pool, 3, 0, 0, 0,
                           "0123456789012345678901234567890x") ==
          ZHUD_ERR_CAPACITY);
    CHECK(zhud_popup_spawn(&pool, 3, 0, 0, 0, "\xff") == ZHUD_ERR_UTF8);
    CHECK(zhud_popup_expire(&pool, 4, &gone) == ZHUD_OK && gone == 1);
    CHECK(zhud_popup_expire(&pool, 9, &gone) == ZHUD_OK && gone == 1);
    CHECK(pool.count == 0);
    CHECK(zhud_popup_sample(&pool, 0, 9, &v) == ZHUD_ERR_ARG);
}

/* One pass through every subsystem, folded into the digest. */
static uint64_t replay(double heading)
{
    zhud_widget w[6];
    zhud_viewport vp;
    zhud_rect rects[6];
    zhud_projection proj;
    zhud_line lines[8];
    zhud_blip blip;
    const double world[3] = { 3, 1, 4 };
    const zhud_radar radar = { 90, 90, 80, 100, ZHUD_RADAR_CIRCLE,
                               ZHUD_RADAR_HEADING_UP };
    const zhud_point me = { 0, 0 }, foe = { 123.5, -45.25 };
    zhud_frame f = { rects, &proj, lines, &blip, NULL, 6, 1, 0, 1, 0 };
    uint64_t h = 0;
    build_tree(w);
    CHECK(zhud_viewport_init(&vp, 3440, 1440) == ZHUD_OK);
    CHECK(zhud_layout_solve(&vp, w, 6, rects) == ZHUD_OK);
    CHECK(zhud_project(&vp, k_view, world, 24, &proj) == ZHUD_OK);
    CHECK(zhud_wrap("hold the north gate", 19, 8, lines, 8,
                    &f.line_count) == ZHUD_OK);
    CHECK(zhud_radar_project(&radar, me, heading, &foe, 1, &blip) == 0);
    CHECK(zhud_digest(&f, &h) == ZHUD_OK);
    return h;
}

static void test_digest(void)
{
    uint64_t h = 5;
    zhud_rect bad = { .x = 0.0 / 0.0 };
    zhud_frame f = { .rects = &bad, .rect_count = 1 };
    CHECK(zhud_digest(&f, &h) == ZHUD_ERR_RANGE && h == 5);
    f.rects = NULL;
    CHECK(zhud_digest(&f, &h) == ZHUD_ERR_ARG);
    CHECK(replay(0.75) == replay(0.75));
    CHECK(replay(0.75) != replay(0.76));
    CHECK(replay(0.75) == UINT64_C(0x9c3cd3382a8cb21f));
}

int main(void)
{
    test_layout_screens();
    test_layout_order_and_clamps();
    test_layout_rejects();
    test_projection();
    test_wrap();
    test_wrap_rejects();
    test_wrap_overlap();
    test_radar();
    test_radar_tiny_radius();
    test_popups();
    test_popup_expire_alias();
    test_digest();
    if (failures != 0)
        return 1;
    puts("zhud tests: OK");
    return 0;
}
