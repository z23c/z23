/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zddgi/zddgi.h"
#include <assert.h>
#include <math.h>
typedef zddgi_vec V;
static void oct(void)
{
    for (int i = -32; i <= 32; i++)
        for (int j = -32; j <= 32; j++) {
            V a = zddgi_decode((zddgi_uv){i / 32.f, j / 32.f});
            V b = zddgi_decode(zddgi_encode(a));
            assert(fabsf(a.x - b.x) + fabsf(a.y - b.y) + fabsf(a.z - b.z) < 1e-5f);
        }
    assert(zddgi_decode((zddgi_uv){1, 1}).z == -1);
}

static void history(void)
{
    zddgi_probe p = {0};
    zddgi_ray rays[6] = {{{1, 0, 0}, {0, 0, 0}, 2, false}, {{-1, 0, 0}, {0, 0, 0}, 2, false},
                         {{0, 1, 0}, {0, 0, 0}, 2, false}, {{0, -1, 0}, {0, 0, 0}, 2, false},
                         {{0, 0, 1}, {0, 0, 0}, 2, false}, {{0, 0, -1}, {0, 0, 0}, 2, false}};
    assert(zddgi_update(&p, rays, 6, 1, .8f));
    for (int i = 0; i < 6; i++) {
        rays[i].radiance.x = 1;
        rays[i].distance = 4;
    }
    for (int i = 1; i <= 60; i++) {
        assert(zddgi_update(&p, rays, 6, 1, .8f));
        float a = powf(.8f, i);
        assert(fabsf(p.map[6].irradiance.x - 3.14159265f * (1 - a)) < 1e-5f);
        assert(fabsf(p.map[6].second - (16 - 12 * a)) < 1e-5f);
    }
    rays[0].distance = .02f;
    assert(zddgi_update(&p, rays, 6, 1, .8f) && !p.active && p.offset.x < 0);
    rays[0].distance = 4;
    assert(zddgi_update(&p, rays, 6, 1, .8f) && p.active);
    for (int i = 0; i < 6; i++)
        rays[i].backface = true;
    assert(zddgi_update(&p, rays, 6, 1, .8f) && !p.active && fabsf(p.offset.x) <= .45f);
    rays[0].distance = NAN;
    assert(!zddgi_update(&p, rays, 6, 1, .8f));
}

static void shadows(void)
{
    assert(zddgi_visibility(1, 1, 1) == 1 && zddgi_visibility(1, 1, 2) == 0);
    assert(fabsf(zddgi_visibility(1, 2, 2) - .125f) < 1e-6f);
    zddgi_probe cell[8] = {0};
    for (int i = 0; i < 8; i++) {
        cell[i].active = true;
        for (int j = 0; j < 64; j++)
            cell[i].map[j] = (zddgi_texel){{i & 1 ? 100 : 1, 0, 0}, 2, 4};
    }
    V x = {1, 0, 0}, p = {.5f, .5f, .5f};
    assert(zddgi_sample(cell, p, x, 1).x > 80);
    assert(zddgi_sample(cell, p, (V){-1, 0, 0}, 1).x < 20);
    for (int i = 1; i < 8; i += 2)
        for (int j = 0; j < 64; j++)
            cell[i].map[j] = (zddgi_texel){{100, 0, 0}, .25f, .0625f};
    assert(fabsf(zddgi_sample(cell, p, x, 1).x - 1) < 1e-5f);
    assert(zddgi_sample(cell, (V){1, .5f, .5f}, x, 1).x == 0);
}

int main(void)
{
    oct();
    history();
    shadows();
}
