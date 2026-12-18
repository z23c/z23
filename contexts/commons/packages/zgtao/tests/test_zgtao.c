/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../app/cedar.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static float depth[COUNT];
static zgtao_pixel raw[COUNT], smooth[COUNT];

static void close_to(float x, float expected, float tolerance)
{
    if (!(fabsf(x - expected) <= tolerance))
        fprintf(stderr, "got %g, expected %g +/- %g\n", x, expected, tolerance);
    assert(fabsf(x - expected) <= tolerance);
}

static void reconstruction(void)
{
    close_to(zgtao_linear_depth(0, 1, 9), 1, 0);
    close_to(zgtao_linear_depth(.5f, 1, 9), 1.8f, 1e-6f);
    close_to(zgtao_linear_depth(1, 1, 9), 9, 0);
    assert(zgtao_linear_depth(-1, 1, 9) == 0);
    zgtao_view v = {9, 9, 10, 2, 1, depth};
    /* Plane z = 2 + x/2 in view space. */
    for (int i = 0; i < 81; i++)
        depth[i] = 2 / (1 - (i % 9 - 4) * .05f);
    zgtao_vec3 p = zgtao_position(&v, 6, 3);
    close_to(p.x, 4.f / 9, 1e-6f);
    close_to(p.y, -2.f / 9, 1e-6f);
    close_to(p.z, 20.f / 9, 1e-6f);
    zgtao_vec3 n = zgtao_normal(&v, 4, 4);
    close_to(n.x, 1 / sqrtf(5), 1e-5f);
    close_to(n.y, 0, 1e-5f);
    close_to(n.z, -2 / sqrtf(5), 1e-5f);
}
static void normal_scale(float scale)
{
    zgtao_view v = {3, 3, 1, 1, 1, depth};
    for (int i = 0; i < 9; i++)
        depth[i] = (4 + i % 3) * scale;
    zgtao_vec3 n = zgtao_normal(&v, 1, 1);
    close_to(n.x, 1 / sqrtf(17), 1e-5f);
    close_to(n.z, -4 / sqrtf(17), 1e-5f);
}

static void geometry(void)
{
    zgtao_view v = {33, 33, 32, 2, 1, depth};
    for (int i = 0; i < 33 * 33; i++)
        depth[i] = 4;
    assert(zgtao_render(&v, raw));
    for (int i = 0; i < 33 * 33; i++) {
        assert(raw[i].visibility == 1);
        assert(raw[i].bent.z == -1);
    }
    /* Ray intersections with z=4 and the perpendicular wall x=0.5. */
    for (int i = 0; i < 33 * 33; i++)
        if (i % 33 > 20)
            depth[i] = 16.f / (i % 33 - 16);
    assert(zgtao_render(&v, raw));
    zgtao_pixel corner = raw[16 * 33 + 19];
    assert(corner.visibility < .85f && corner.visibility > .45f);
    assert(corner.bent.x < -.1f);
    assert(raw[16 * 33 + 3].visibility == 1);

    for (int i = 0; i < 33 * 33; i++)
        depth[i] = i % 33 == 20 ? 3.5f : 4;
    assert(zgtao_render(&v, raw));
    float thick = raw[16 * 33 + 17].visibility;
    v.thickness = .1f;
    assert(zgtao_render(&v, raw));
    float thin = raw[16 * 33 + 17].visibility;
    assert(thin > thick && thin < 1);
    assert(raw[16 * 33 + 3].visibility == 1);
    v.radius = .4f;
    assert(zgtao_render(&v, raw));
    assert(raw[16 * 33 + 17].visibility == 1);
}
static void bilateral(void)
{
    zgtao_view v = {8, 1, 10, 1, 1, depth};
    for (int i = 0; i < 8; i++) {
        depth[i] = i < 4 ? 2 : 4;
        raw[i] = (zgtao_pixel){{0, 0, -1}, i < 4 ? 0 : 1};
    }
    assert(zgtao_denoise(&v, raw, .1f, smooth));
    assert(smooth[3].visibility == 0 && smooth[4].visibility == 1);
    raw[2].visibility = 1;
    assert(zgtao_denoise(&v, raw, .1f, smooth));
    close_to(smooth[2].visibility, 6.f / 15, 1e-6f);
    assert(smooth[4].visibility == 1);
    assert(!zgtao_denoise(&v, raw, 0, smooth));
    assert(!zgtao_denoise(&v, raw, 1, raw));
    depth[0] = 0;
    assert(zgtao_render(&v, raw) && raw[0].visibility == 1);
    depth[0] = NAN;
    assert(!zgtao_render(&v, raw));
    assert(!zgtao_render(NULL, raw));
}
static void cedar_regression(void)
{
    /* Mean PGM intensities in 16x16 tiles. Allow sub-gray-level variation. */
    const float expected[2][6] = {{254.55f, 213.45f, 220.87f, 220.72f, 235.61f, 254.38f},
                                  {253.64f, 191.95f, 255, 255, 223.45f, 252.71f}};
    zgtao_view v = cedar(depth);
    assert(zgtao_render(&v, raw));
    assert(zgtao_denoise(&v, raw, .04f, smooth));
    float tile[4][6] = {0};
    for (int i = 0; i < COUNT; i++) {
        float ao = smooth[i].visibility;
        assert(ao >= 0 && ao <= 1);
        zgtao_vec3 b = smooth[i].bent;
        close_to(b.x * b.x + b.y * b.y + b.z * b.z, 1, 1e-5f);
        tile[i / WIDTH / 16][i % WIDTH / 16] += roundf(255 * ao) / 256;
    }
    for (int y = 0; y < 4; y++)
        for (int x = 0; x < 6; x++)
            close_to(tile[y][x], expected[y == 1 || y == 2][x], .25f);
}
int main(void)
{
    reconstruction();
    normal_scale(1e9f);
    normal_scale(0x1p-70f);
    geometry();
    bilateral();
    cedar_regression();
    assert(strstr(zgtao_compute_450, "#version 450") == zgtao_compute_450);
    assert(strstr(zgtao_fragment_330, "#version 330 core") == zgtao_fragment_330);
    puts("zgtao tests passed");
}
