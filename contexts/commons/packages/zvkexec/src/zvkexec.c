/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zve_internal.h"
#include <stdlib.h>
#include <string.h>

uint64_t zve_fnv_bytes(uint64_t hash, const void *data, size_t size)
{
    const uint8_t *bytes = data;
    for (size_t i = 0; i < size; ++i) {
        hash ^= bytes[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t rotate64(uint64_t value, unsigned shift)
{
    return (value << shift) | (value >> (64 - shift));
}

static uint64_t load64(const uint8_t *bytes)
{
    uint64_t value = 0;
    for (uint32_t i = 0; i < 8; ++i)
        value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static void permute(uint64_t state[25])
{
    static const uint64_t constants[24] = {
        UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
        UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
        UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
        UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
        UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
        UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
        UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
        UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
        UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
        UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)
    };
    static const uint8_t rotation[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static const uint8_t lane[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };
    for (uint32_t round = 0; round < 24; ++round) {
        uint64_t column[5], t;
        for (uint32_t i = 0; i < 5; ++i)
            column[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^
                        state[i + 15] ^ state[i + 20];
        for (uint32_t i = 0; i < 5; ++i) {
            t = column[(i + 4) % 5] ^ rotate64(column[(i + 1) % 5], 1);
            for (uint32_t j = 0; j < 25; j += 5)
                state[j + i] ^= t;
        }
        t = state[1];
        for (uint32_t i = 0; i < 24; ++i) {
            uint32_t j = lane[i];
            uint64_t saved = state[j];
            state[j] = rotate64(t, rotation[i]);
            t = saved;
        }
        for (uint32_t j = 0; j < 25; j += 5) {
            uint64_t row[5];
            memcpy(row, state + j, sizeof(row));
            for (uint32_t i = 0; i < 5; ++i)
                state[j + i] = row[i] ^ ((~row[(i + 1) % 5]) & row[(i + 2) % 5]);
        }
        state[0] ^= constants[round];
    }
}

static void absorb(uint64_t state[25], const uint8_t block[136])
{
    for (uint32_t i = 0; i < 17; ++i)
        state[i] ^= load64(block + 8 * i);
    permute(state);
}

void zve_sha3_256(const void *data, size_t size, uint8_t out[32])
{
    const uint8_t *bytes = data;
    uint64_t state[25] = {0};
    uint8_t final[136] = {0};
    while (size >= 136) {
        absorb(state, bytes);
        bytes += 136;
        size -= 136;
    }
    memcpy(final, bytes, size);
    final[size] = 0x06;
    final[135] |= 0x80;
    absorb(state, final);
    for (uint32_t i = 0; i < 32; ++i)
        out[i] = (uint8_t)(state[i / 8] >> (8 * (i % 8)));
}

uint32_t zve_usage_access(zve_usage usage)
{
    switch (usage) {
    case ZVE_USAGE_COLOR_ATTACHMENT:
        return ZVE_ACCESS_COLOR_READ | ZVE_ACCESS_COLOR_WRITE;
    case ZVE_USAGE_DEPTH_ATTACHMENT:
        return ZVE_ACCESS_DEPTH_READ | ZVE_ACCESS_DEPTH_WRITE;
    case ZVE_USAGE_SHADER_READ:
        return ZVE_ACCESS_SHADER_READ;
    case ZVE_USAGE_STORAGE_WRITE:
        return ZVE_ACCESS_STORAGE_WRITE;
    case ZVE_USAGE_TRANSFER_DST:
        return ZVE_ACCESS_TRANSFER_WRITE;
    case ZVE_USAGE_PRESENT_SRC:
        return ZVE_ACCESS_PRESENT_READ;
    }
    return 0;
}

zve_layout zve_usage_layout(zve_usage usage)
{
    static const zve_layout layouts[] = {
        ZVE_LAYOUT_COLOR_ATTACHMENT, ZVE_LAYOUT_DEPTH_ATTACHMENT,
        ZVE_LAYOUT_SHADER_READ, ZVE_LAYOUT_STORAGE,
        ZVE_LAYOUT_TRANSFER_DST, ZVE_LAYOUT_PRESENT
    };
    return (uint32_t)usage <= ZVE_USAGE_PRESENT_SRC ? layouts[usage] : ZVE_LAYOUT_UNDEFINED;
}

bool zve_usage_read(zve_usage usage)
{
    const uint32_t reads = ZVE_ACCESS_SHADER_READ | ZVE_ACCESS_COLOR_READ |
                           ZVE_ACCESS_DEPTH_READ | ZVE_ACCESS_PRESENT_READ;
    return (zve_usage_access(usage) & reads) != 0;
}

bool zve_usage_write(zve_usage usage)
{
    const uint32_t writes = ZVE_ACCESS_COLOR_WRITE | ZVE_ACCESS_DEPTH_WRITE |
                            ZVE_ACCESS_STORAGE_WRITE | ZVE_ACCESS_TRANSFER_WRITE;
    return (zve_usage_access(usage) & writes) != 0;
}

uint64_t zve_pass_stage(zve_pass_kind kind)
{
    return (uint32_t)kind <= ZVE_PASS_PRESENT ? UINT64_C(1) << (uint32_t)kind : 0;
}

static uint64_t digest32(uint64_t hash, uint32_t value)
{
    uint8_t bytes[4] = {(uint8_t)value, (uint8_t)(value >> 8),
                        (uint8_t)(value >> 16), (uint8_t)(value >> 24)};
    return zve_fnv_bytes(hash, bytes, sizeof(bytes));
}

static uint32_t pixel_size(zve_format format)
{
    if (format == ZVE_FORMAT_RGBA8_UNORM || format == ZVE_FORMAT_BGRA8_UNORM)
        return 4;
    return format == ZVE_FORMAT_RGBA16_FLOAT ? 8 : 0;
}

uint64_t zve_digest(const zve_target *target)
{
    if (!target || !target->width || !target->height ||
        target->color_stride < target->width || target->depth_stride < target->width)
        return 0;
    uint32_t pixel = pixel_size(target->color_format);
    if (!pixel || !target->color ||
        (target->depth_format == ZVE_FORMAT_D32_FLOAT && !target->depth) ||
        (target->depth_format != ZVE_FORMAT_UNDEFINED &&
         target->depth_format != ZVE_FORMAT_D32_FLOAT))
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = digest32(hash, target->width);
    hash = digest32(hash, target->height);
    hash = digest32(hash, (uint32_t)target->color_format);
    hash = digest32(hash, (uint32_t)target->depth_format);
    for (uint32_t y = 0; y < target->height; ++y) {
        hash = zve_fnv_bytes(hash, target->color + (size_t)y * target->color_stride * pixel,
                             (size_t)target->width * pixel);
        if (target->depth_format == ZVE_FORMAT_D32_FLOAT)
            for (uint32_t x = 0; x < target->width; ++x) {
                uint32_t bits;
                memcpy(&bits, target->depth + (size_t)y * target->depth_stride + x, 4);
                hash = digest32(hash, bits);
            }
    }
    return hash;
}

void zve_runtime_close(zve_runtime *runtime)
{
    if (!runtime)
        return;
    if (runtime->handle && runtime->loader.unload)
        runtime->loader.unload(runtime->loader.context, runtime->handle);
    memset(runtime, 0, sizeof(*runtime));
}

bool zve_runtime_probe(zve_runtime *runtime, const char *path,
                       const zve_runtime_loader *loader)
{
    if (!runtime)
        return false;
    memset(runtime, 0, sizeof(*runtime));
    if (!loader || !loader->open || !loader->resolve || !loader->unload)
        return false;
    if (!path)
        path = getenv("ZVKEXEC_GFX_LIBRARY");
    if (!path || !*path)
        return false;
    void *handle = loader->open(loader->context, path);
    if (!handle)
        return false;
    zve_runtime_entry *entry = loader->resolve(loader->context, handle,
                                               "zve_runtime_entry");
    if (!entry || !entry(&runtime->device)) {
        loader->unload(loader->context, handle);
        memset(runtime, 0, sizeof(*runtime));
        return false;
    }
    runtime->loader = *loader;
    runtime->handle = handle;
    runtime->available = true;
    return true;
}
