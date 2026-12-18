/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Define the indexed mesh and check raster output at every pixel center.
 */
#include "zgpu_vulkan_graphics.h"

#ifdef ZGPU_NATIVE_VULKAN
/* Submit the near face first so drawing the far face tests depth rejection.
 * The front quadrilateral slopes in Z and shares a diagonal between triangles.
 * Both faces vary color linearly in Y and use different normal-Z lighting. */
const struct zgpu_mesh zgpu_vk_mesh = {
    .vertices = {
        {{-1, -1, 0.125f}, {0.5f, 0.25f, 0.125f}, {0, 0, 0.5f}},
        {{ 0, -1, 0.250f}, {0.5f, 0.25f, 0.125f}, {0, 0, 0.5f}},
        {{ 0,  0, 0.375f}, {1.0f, 0.25f, 0.125f}, {0, 0, 0.5f}},
        {{-1,  0, 0.250f}, {1.0f, 0.25f, 0.125f}, {0, 0, 0.5f}},
        {{-1, -1, 0.625f}, {0.125f, 0.25f, 0.5f}, {0, 0, 1}},
        {{ 1, -1, 0.750f}, {0.125f, 0.25f, 0.5f}, {0, 0, 1}},
        {{ 1,  1, 0.875f}, {0.125f, 0.75f, 0.5f}, {0, 0, 1}},
        {{-1,  1, 0.750f}, {0.125f, 0.75f, 0.5f}, {0, 0, 1}}
    },
    .indices = {0, 1, 2, 0, 2, 3, 4, 5, 6, 4, 6, 7}
};

/* Both faces' varying channel is 1/4 + (2*y+1)/(4*viewportHeight).
 * Integer arithmetic evaluates the exact center and rounds to RGBA8. */
static uint8_t gradient(uint32_t y, uint32_t height)
{
    uint64_t den = UINT64_C(4) * height;
    uint64_t num = UINT64_C(255) * (height + UINT64_C(2) * y + 1);
    return (uint8_t)((num + den / 2) / den);
}

static bool matches(const uint8_t *p, const uint8_t expected[static 4])
{
    for (size_t i = 0; i < 4; ++i) {
        int delta = (int)p[i] - expected[i];
        if (delta < -1 || delta > 1)
            return false;
    }
    return true;
}

bool zgpu_vk_pixels_match(const struct zgpu_vk_graphics *g)
{
    const uint32_t x0 = (uint32_t)g->viewport.x, y0 = (uint32_t)g->viewport.y;
    const uint32_t w = (uint32_t)g->viewport.width, h = (uint32_t)g->viewport.height;
    const uint8_t *p = g->readback.mapped;
    const uint8_t clear[] = {0, 0, 0, 255};
    for (uint32_t y = 0; y < g->extent.height; ++y) {
        const uint32_t row = y - y0;
        uint8_t near[] = {gradient(row, h), 32, 16, 255};
        uint8_t far[] = {32, gradient(row, h), 128, 255};
        for (uint32_t x = 0; x < g->extent.width; ++x, p += 4) {
            const uint32_t col = x - x0;
            const uint8_t *expected = clear;
            if (row < h && col < w)
                expected = row < h / 2 && col < w / 2 ? near : far;
            if (!matches(p, expected))
                return false;
        }
    }
    return true;
}
#endif
