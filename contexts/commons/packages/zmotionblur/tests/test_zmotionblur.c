/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionblur/zmotionblur.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { W = 13, N = W * 9, M = 12, CAP = N + 2 * M };
static const zmb_settings config = {W, 9, 4, 16, 4, 180, 0.125};
static zmb_pixel scene[N];
static zmb_rgb image[N];
static zmb_vec work[CAP];

static void fill(zmb_rgb color, double speed)
{
    for (size_t i = 0; i < N; ++i)
        scene[i] = (zmb_pixel){color, 10, {speed, 0}, {0, 0}};
}

static bool render(zmb_settings s)
{
    return zmb_render(s, scene, N, work, CAP, image, N);
}

static void identity(void)
{
    for (size_t i = 0; i < N; ++i) {
        assert(image[i].r == scene[i].color.r);
        assert(image[i].g == scene[i].color.g);
        assert(image[i].b == scene[i].color.b);
    }
}

static void constant(void)
{
    fill((zmb_rgb){17.75, 2.3, 1e100}, 3);
    for (int i = 0; i < N; ++i) {
        scene[i].object = (zmb_vec){i % 21 - 10, i % 16 + 1};
        scene[i].depth = 1 + i % 7;
    }
    assert(render(config));
    identity();
}

static void occlusion(void)
{
    fill((zmb_rgb){0, 32, 9}, 16);
    scene[4] = (zmb_pixel){{3, 0, 0}, 1, {16, 0}, {-16, 0}};
    assert(render(config));
    assert(image[4].r == 3 && image[4].g == 0 && image[4].b == 0);
    scene[4].depth = 9.9375;
    assert(render(config));
    assert(image[4].g > 0 && image[4].g < 32);
}

static uint64_t digest(void)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < N; ++i) {
        uint64_t v = (uint64_t)(image[i].r * 1000000 + 0.5);
        h = (h ^ v) * UINT64_C(1099511628211);
    }
    return h;
}

static uint64_t dilation(void)
{
    fill((zmb_rgb){0}, 0);
    size_t i = 4 * W + 4;
    scene[i] = (zmb_pixel){{8, 4, 1}, 1, {0, 0}, {100, 0}};
    assert(render(config));
    assert(work[i].x == 4 && work[N + 5].x == 4);
    assert(work[N + 4].x == 0 && work[N + M + 4].x == 4);
    assert(work[N + M].x == 4 && work[N + M + 3].x == 0);
    for (size_t k = 1; k <= 3; ++k) {
        assert(image[i - k].r > image[i - k - 1].r);
        assert(image[i - k].r == image[i + k].r);
        assert(image[i - k].g == image[i - k].r / 2);
    }
    assert(image[i - 4].r == 0 && image[i - W].r == 0);
    uint64_t h = digest();
    assert(render(config) && digest() == h);
    return h;
}

static void edges(void)
{
    fill((zmb_rgb){0}, 0);
    scene[N - 1].color.b = 5;
    assert(render(config));
    identity();
    scene[N - 1].camera.y = 8;
    zmb_settings s = config;
    s.shutter = 0;
    assert(render(s));
    identity();
    assert(render(config) && work[N - 1].y == 2);
    assert(image[N - 1 - W].b > 0 && image[0].b == 0);
    s.shutter = 360;
    assert(render(s) && work[N - 1].y == 4);
    scene[0].camera.x = 1;
    scene[1].camera.x = 1.5;
    assert(render(s) && work[0].x == 0 && work[1].x == 0.375);
    fill((zmb_rgb){0}, 0);
    scene[4].color.r = 1;
    scene[4].object.x = 8;
    scene[8].object.y = 16;
    assert(render(config) && image[4].r < 1 && image[4].r > 0);
}

static void guards(void)
{
    zmb_settings s = config;
    assert(zmb_workspace(s) == CAP);
    assert(!zmb_render(s, NULL, N, work, CAP, image, N));
    assert(!zmb_render(s, scene, N, NULL, CAP, image, N));
    assert(!zmb_render(s, scene, N, work, CAP, NULL, N));
    assert(!zmb_render(s, scene, N - 1, work, CAP, image, N));
    assert(!zmb_render(s, scene, N, work, CAP - 1, image, N));
    assert(!zmb_render(s, scene, N, work, CAP, image, N - 1));
    assert(!zmb_render(s, scene, N, work, CAP, &scene[1].color, N));
    assert(!zmb_render(s, scene, N, &scene[0].object, CAP, image, N));
    assert(!zmb_render(s, scene, N, work, CAP, (zmb_rgb *)(void *)work, N));
    image[0].r = 31;
    work[0].x = 47;
    scene[N - 1].camera.y = NAN;
    assert(!render(s));
    scene[N - 1].camera.y = 0;
    scene[N - 1].object.x = INFINITY;
    assert(!render(s));
    assert(image[0].r == 31 && work[0].x == 47);
    s.width = SIZE_MAX;
    assert(!zmb_workspace(s) && !render(s));
    s = config;
    s.radius = 5;
    assert(!zmb_workspace(s));
    s = config;
    s.shutter = 361;
    assert(!zmb_workspace(s));
    s = config;
    s.tile = 0;
    assert(!zmb_workspace(s));
}

int main(void)
{
    constant();
    occlusion();
    edges();
    uint64_t h = dilation();
    assert(h == UINT64_C(0x30d0e0c230bd765f));
    guards();
    printf("%016" PRIx64 "\n", h);
    return 0;
}
