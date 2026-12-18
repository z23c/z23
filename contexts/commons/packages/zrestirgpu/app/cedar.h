/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef CEDAR_H
#define CEDAR_H
#include "zrestirgpu/zrestirgpu.h"
#include <math.h>
enum { LIGHTS = 64, PIXELS = 256, FRAMES = 128 };
/* Road receivers along a 48 m block. IDs survive truck motion. */
static float brightness(bool shop, bool lamp, float dx, float h, float y)
{
    float d2 = h * h + y * y + dx * dx;
    float power = shop ? 60 : lamp ? 280 : 140;
    if (!shop && !lamp && dx <= 0)
        power *= .05f;
    return power * h / (d2 * sqrtf(d2));
}

static float occlusion(bool shop, float x, int i)
{
    return shop && x > 18 && x < 22 && i % 2 ? 0 : 1;
}

/* Odd storefront IDs reconnect a diffuse bounce on a facing awning.
 * The factor combines albedo and the projected solid angle of the patch. */
static void cedar(zrestir_light *l, int pixel, int frame)
{
    float x = 48.f * pixel / PIXELS;
    for (int i = 0; i < LIGHTS; i++) {
        bool shop = i < 40, lamp = i >= 40 && i < 56;
        float dx = shop   ? (i / 2) * 2.4f - x
                   : lamp ? 3.f * (i - 40) - x
                          : frame * .25f + 2 * (i - 56) - x;
        float h = shop ? 2 : lamp ? 6 : 1;
        float y = shop ? 6 : lamp ? 3 : 1.5f;
        float a = brightness(shop, lamp, dx, h, y);
        if (shop && (i % 2))
            a *= .55f * .4f;
        float visible = occlusion(shop, x, i);
        l[i] = (zrestir_light){a, a * (shop ? .6f : .9f), a * (shop ? .3f : 1), visible};
    }
}

#endif
