/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct {
    const zrtgi_surface *surfaces;
    const zrtgi_vec3 *input;
    const float *variance;
    size_t width, height;
} image;

static float tap_weight(const image *im, size_t center, size_t tap, unsigned step)
{
    const zrtgi_surface *a = &im->surfaces[center], *b = &im->surfaces[tap];
    if (a->depth == 0 || b->depth == 0) return 0;
    float cosine = zr_dot(a->normal, b->normal);
    float depth = fabsf(a->depth - b->depth) / fminf(a->depth, b->depth);
    if (cosine < 0.8f || depth > 0.06f) return 0;
    float normal = powf(fminf(1, cosine), 32);
    float delta = fabsf(zr_luma(im->input[center]) - zr_luma(im->input[tap]));
    float sigma = 0.015f + 2.0f * sqrtf(im->variance[center]);
    return normal * expf(-depth / (0.0075f * step) - delta / sigma);
}

static zrtgi_vec3 filter(const image *im, size_t i, unsigned step)
{
    static const float kernel[5] = {1, 4, 6, 4, 1};
    int64_t x = (int64_t)(i % im->width), y = (int64_t)(i / im->width);
    float total = 36;
    zrtgi_vec3 sum = zr_scale(im->input[i], total);
    for (int dy = -2; dy <= 2; ++dy) {
        int64_t ty = y + dy * (int)step;
        if (ty < 0 || ty >= (int64_t)im->height) continue;
        for (int dx = -2; dx <= 2; ++dx) {
            int64_t tx = x + dx * (int)step;
            if (tx < 0 || tx >= (int64_t)im->width || (!dx && !dy)) continue;
            size_t j = (size_t)ty * im->width + (size_t)tx;
            float w = kernel[dx + 2] * kernel[dy + 2] * tap_weight(im, i, j, step);
            sum = zr_add(sum, zr_scale(im->input[j], w));
            total += w;
        }
    }
    return zr_scale(sum, 1.0f / total);
}

static bool valid_image(const zrtgi_surface *surfaces, const float *variance,
                        const zrtgi_vec3 *ping, size_t pixels)
{
    for (size_t i = 0; i < pixels; ++i) {
        if (!zr_surface(&surfaces[i]) || !isfinite(variance[i]) || variance[i] < 0 ||
            !zr_color(ping[i], ZRTGI_LIMIT)) return false;
    }
    return true;
}

bool zrtgi_denoise(const zrtgi_surface *surfaces, const float *variance, size_t width,
                   size_t height, zrtgi_vec3 *ping, zrtgi_vec3 *pong,
                   size_t capacity, unsigned passes)
{
    size_t pixels;
    if (!surfaces || !variance || !ping || !pong || ping == pong ||
        !zr_size(width, height, &pixels) || capacity < pixels ||
        passes > ZRTGI_MAX_PASSES) return false;
    if (!valid_image(surfaces, variance, ping, pixels)) return false;
    image im = {surfaces, ping, variance, width, height};
    for (unsigned p = 0; p < passes; ++p) {
        for (size_t i = 0; i < pixels; ++i) pong[i] = filter(&im, i, 1u << p);
        zrtgi_vec3 *next = pong;
        pong = ping;
        ping = next;
        im.input = ping;
    }
    return true;
}
