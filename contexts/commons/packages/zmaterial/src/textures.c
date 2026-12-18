/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterial/zmaterial.h"

#include <float.h>
#include <math.h>
#include <stddef.h>
static bool zmat_image_args(uint32_t width, uint32_t height, const uint8_t *rgba)
{
    if (!rgba || width == 0 || height == 0)
        return false;
    return (size_t)width <= SIZE_MAX / (size_t)height / 4u;
}

static void zmat_write_rgba(uint8_t *rgba, const uint8_t color[4])
{
    rgba[0] = color[0];
    rgba[1] = color[1];
    rgba[2] = color[2];
    rgba[3] = color[3];
}

bool zmat_tex_checker(uint32_t width, uint32_t height, uint32_t cell_size,
                      uint32_t seed, const uint8_t color_a[4],
                      const uint8_t color_b[4], uint8_t *rgba)
{
    if (!zmat_image_args(width, height, rgba) || !color_a || !color_b ||
        cell_size == 0)
        return false;
    for (uint32_t y = 0; y < height; ++y)
        for (uint32_t x = 0; x < width; ++x) {
            uint32_t parity = (x / cell_size + y / cell_size + (seed & 1u)) & 1u;
            size_t offset = 4u * ((size_t)y * width + x);
            zmat_write_rgba(rgba + offset, parity ? color_b : color_a);
        }
    return true;
}

static uint32_t zmat_hash(uint32_t seed, uint32_t x, uint32_t y)
{
    uint32_t value = seed ^ x * UINT32_C(0x9e3779b1) ^
                     y * UINT32_C(0x85ebca77);
    value ^= value >> 16;
    value *= UINT32_C(0x7feb352d);
    value ^= value >> 15;
    value *= UINT32_C(0x846ca68b);
    return value ^ (value >> 16);
}

static uint32_t zmat_fraction(uint32_t position, uint32_t cell_size)
{
    uint64_t remainder = position % cell_size;
    return (uint32_t)(remainder * UINT64_C(32768) / cell_size);
}

static uint32_t zmat_smooth(uint32_t value)
{
    uint64_t squared = (uint64_t)value * value >> 15;
    uint64_t factor = 3u * 32768u - 2u * value;
    return (uint32_t)(squared * factor >> 15);
}

static uint8_t zmat_lerp(uint8_t a, uint8_t b, uint32_t fraction)
{
    if (b >= a)
        return (uint8_t)(a + (uint32_t)(b - a) * fraction / 32768u);
    return (uint8_t)(a - (uint32_t)(a - b) * fraction / 32768u);
}

static uint8_t zmat_noise(uint32_t seed, uint32_t x, uint32_t y,
                          uint32_t cell_x, uint32_t cell_y)
{
    uint32_t x0 = x / cell_x;
    uint32_t y0 = y / cell_y;
    uint32_t tx = zmat_smooth(zmat_fraction(x, cell_x));
    uint32_t ty = zmat_smooth(zmat_fraction(y, cell_y));
    uint8_t a = (uint8_t)zmat_hash(seed, x0, y0);
    uint8_t b = (uint8_t)zmat_hash(seed, x0 + 1u, y0);
    uint8_t c = (uint8_t)zmat_hash(seed, x0, y0 + 1u);
    uint8_t d = (uint8_t)zmat_hash(seed, x0 + 1u, y0 + 1u);
    return zmat_lerp(zmat_lerp(a, b, tx), zmat_lerp(c, d, tx), ty);
}

bool zmat_tex_value_noise(uint32_t width, uint32_t height, uint32_t cell_size,
                          uint32_t seed, uint8_t *rgba)
{
    if (!zmat_image_args(width, height, rgba) || cell_size == 0)
        return false;
    for (uint32_t y = 0; y < height; ++y)
        for (uint32_t x = 0; x < width; ++x) {
            uint8_t value = zmat_noise(seed, x, y, cell_size, cell_size);
            size_t offset = 4u * ((size_t)y * width + x);
            rgba[offset] = rgba[offset + 1u] = rgba[offset + 2u] = value;
            rgba[offset + 3u] = 255u;
        }
    return true;
}

static uint8_t zmat_shade(uint8_t base, int adjustment)
{
    int value = (int)base + adjustment;
    if (value < 0)
        return 0;
    if (value > 255)
        return 255;
    return (uint8_t)value;
}

static void zmat_brick_pixel(uint32_t x, uint32_t y, uint32_t brick_width,
                             uint32_t brick_height, uint32_t mortar_width,
                             uint32_t seed, const uint8_t brick_color[4],
                             const uint8_t mortar_color[4], uint8_t *rgba)
{
    uint32_t row = y / brick_height;
    uint32_t offset = (row & 1u) ? brick_width / 2u : 0u;
    uint64_t shifted_x = (uint64_t)x + offset;
    uint32_t local_x = (uint32_t)(shifted_x % brick_width);
    uint32_t local_y = y % brick_height;
    if (local_x < mortar_width || local_y < mortar_width) {
        zmat_write_rgba(rgba, mortar_color);
        return;
    }
    uint32_t column = (uint32_t)(shifted_x / brick_width);
    int adjustment = (int)(zmat_hash(seed, column, row) % 25u) - 12;
    for (size_t i = 0; i < 3; ++i)
        rgba[i] = zmat_shade(brick_color[i], adjustment);
    rgba[3] = brick_color[3];
}

bool zmat_tex_brick(uint32_t width, uint32_t height, uint32_t brick_width,
                    uint32_t brick_height, uint32_t mortar_width, uint32_t seed,
                    const uint8_t brick_color[4],
                    const uint8_t mortar_color[4], uint8_t *rgba)
{
    if (!zmat_image_args(width, height, rgba) || !brick_color || !mortar_color)
        return false;
    if (brick_width == 0 || brick_height == 0 || mortar_width >= brick_width ||
        mortar_width >= brick_height)
        return false;
    for (uint32_t y = 0; y < height; ++y)
        for (uint32_t x = 0; x < width; ++x) {
            size_t offset = 4u * ((size_t)y * width + x);
            zmat_brick_pixel(x, y, brick_width, brick_height, mortar_width,
                             seed, brick_color, mortar_color, rgba + offset);
        }
    return true;
}

static uint32_t zmat_isqrt(uint64_t value)
{
    uint64_t result = 0;
    uint64_t bit = UINT64_C(1) << 62;
    while (bit > value)
        bit >>= 2;
    while (bit) {
        if (value >= result + bit) {
            value -= result + bit;
            result = (result >> 1) + bit;
        } else {
            result >>= 1;
        }
        bit >>= 2;
    }
    return (uint32_t)result;
}

static int32_t zmat_centered(uint32_t position, uint32_t size)
{
    uint64_t scaled = (uint64_t)position * UINT64_C(65536) / size;
    return (int32_t)scaled - 32768;
}

static void zmat_wood_pixel(uint32_t x, uint32_t y, uint32_t width,
                            uint32_t height, uint32_t ring_count, uint32_t seed,
                            uint8_t *rgba)
{
    static const uint8_t dark[3] = {74u, 38u, 17u};
    static const uint8_t light[3] = {174u, 112u, 55u};
    int32_t dx = zmat_centered(x, width);
    int32_t dy = zmat_centered(y, height) / 2;
    uint64_t squared = (uint64_t)(dx * dx) + (uint64_t)(dy * dy);
    uint32_t distance = zmat_isqrt(squared);
    uint32_t cell_x = width / 32u;
    uint32_t cell_y = height / 32u;
    if (cell_x == 0)
        cell_x = 1;
    if (cell_y == 0)
        cell_y = 1;
    uint32_t noise = zmat_noise(seed ^ UINT32_C(0x68bc21eb), x, y, cell_x, cell_y);
    int64_t phase = (int64_t)distance * ring_count + 65536 +
                    ((int)noise - 128) * 128;
    uint32_t band = (uint32_t)phase & 32767u;
    uint32_t ramp = band < 16384u ? band * 2u : (32768u - band) * 2u;
    int grain = (int)(zmat_hash(seed, x, y) & 15u) - 8;
    for (size_t i = 0; i < 3; ++i)
        rgba[i] = zmat_shade(zmat_lerp(dark[i], light[i], ramp), grain);
    rgba[3] = 255u;
}

bool zmat_tex_wood_grain(uint32_t width, uint32_t height, uint32_t ring_count,
                         uint32_t seed, uint8_t *rgba)
{
    if (!zmat_image_args(width, height, rgba) || ring_count == 0)
        return false;
    for (uint32_t y = 0; y < height; ++y)
        for (uint32_t x = 0; x < width; ++x) {
            size_t offset = 4u * ((size_t)y * width + x);
            zmat_wood_pixel(x, y, width, height, ring_count, seed, rgba + offset);
        }
    return true;
}

static uint8_t zmat_height_at(const uint8_t *height_map, uint32_t width,
                              uint32_t height, int64_t x, int64_t y)
{
    if (x < 0)
        x = 0;
    if (x >= (int64_t)width)
        x = (int64_t)width - 1;
    if (y < 0)
        y = 0;
    if (y >= (int64_t)height)
        y = (int64_t)height - 1;
    return height_map[(size_t)y * width + (size_t)x];
}

static uint8_t zmat_normal_byte(double value)
{
    if (value <= -1.0)
        return 0;
    if (value >= 1.0)
        return 255;
    return (uint8_t)((value + 1.0) * 127.5 + 0.5);
}

static void zmat_normal_pixel(const uint8_t *height_map, uint32_t width,
                              uint32_t height, uint32_t x, uint32_t y,
                              float strength, uint8_t *rgba)
{
    int64_t px = x;
    int64_t py = y;
    uint32_t tl = zmat_height_at(height_map, width, height, px - 1, py - 1);
    uint32_t tc = zmat_height_at(height_map, width, height, px, py - 1);
    uint32_t tr = zmat_height_at(height_map, width, height, px + 1, py - 1);
    uint32_t ml = zmat_height_at(height_map, width, height, px - 1, py);
    uint32_t mr = zmat_height_at(height_map, width, height, px + 1, py);
    uint32_t bl = zmat_height_at(height_map, width, height, px - 1, py + 1);
    uint32_t bc = zmat_height_at(height_map, width, height, px, py + 1);
    uint32_t br = zmat_height_at(height_map, width, height, px + 1, py + 1);
    int32_t gx = (int32_t)(tr + 2u * mr + br) - (int32_t)(tl + 2u * ml + bl);
    int32_t gy = (int32_t)(bl + 2u * bc + br) - (int32_t)(tl + 2u * tc + tr);
    double scale = (double)strength / 1020.0;
    double nx = -(double)gx * scale;
    double ny = -(double)gy * scale;
    double inverse_length = 1.0 / sqrt(nx * nx + ny * ny + 1.0);
    rgba[0] = zmat_normal_byte(nx * inverse_length);
    rgba[1] = zmat_normal_byte(ny * inverse_length);
    rgba[2] = zmat_normal_byte(inverse_length);
    rgba[3] = 255u;
}

bool zmat_height_to_normal(const uint8_t *height_map, uint32_t width,
                           uint32_t height, float strength, uint8_t *rgba)
{
    if (!zmat_image_args(width, height, rgba) || !height_map ||
        !(strength >= 0.0f && strength <= FLT_MAX))
        return false;
    for (uint32_t y = 0; y < height; ++y)
        for (uint32_t x = 0; x < width; ++x) {
            size_t offset = 4u * ((size_t)y * width + x);
            zmat_normal_pixel(height_map, width, height, x, y, strength,
                              rgba + offset);
        }
    return true;
}
