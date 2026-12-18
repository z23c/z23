/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsg_internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

bool zsg_camera_matrix(const zsg_scene *scene, zsg_handle handle,
                       const double camera_origin[3], zsg_gpu_mat4 *out)
{
    if (!camera_origin || !out) return false;
    const zsg_node *node = zsg__lookup_const(scene, handle);
    if (!node || node->dirty) return false;
    double origin[3];
    for (size_t i = 0; i < 3; i++) {
        origin[i] = camera_origin[i];
        if (!isfinite(origin[i])) return false;
    }
    zsg_gpu_mat4 result = {{
        0.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 1.0f
    }};
    for (size_t row = 0; row < 3; row++) {
        for (size_t column = 0; column < 3; column++) {
            double value = node->world.m[row * 4 + column];
            if (!isfinite(value) || fabs(value) > FLT_MAX) return false;
            result.m[column * 4 + row] = (float)value;
        }
        double translation = node->world.m[row * 4 + 3] - origin[row];
        if (!isfinite(translation) || fabs(translation) > FLT_MAX) return false;
        result.m[12 + row] = (float)translation;
    }
    *out = result;
    return true;
}

static void zsg__hash_byte(uint64_t *hash, unsigned char byte)
{
    *hash = (*hash ^ byte) * UINT64_C(1099511628211);
}

static void zsg__hash_u32(uint64_t *hash, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) {
        zsg__hash_byte(hash, (unsigned char)(value >> (i * 8u)));
    }
}

static void zsg__hash_u64(uint64_t *hash, uint64_t value)
{
    for (unsigned i = 0; i < 8; i++) {
        zsg__hash_byte(hash, (unsigned char)(value >> (i * 8u)));
    }
}

static void zsg__hash_double(uint64_t *hash, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof(bits));
    zsg__hash_u64(hash, bits);
}

static void zsg__hash_trs(uint64_t *hash, const zsg_trs *trs)
{
    for (size_t i = 0; i < 3; i++) zsg__hash_double(hash, trs->translation.v[i]);
    for (size_t i = 0; i < 4; i++) zsg__hash_double(hash, trs->rotation.v[i]);
    for (size_t i = 0; i < 3; i++) zsg__hash_double(hash, trs->scale.v[i]);
}

static void zsg__hash_aabb(uint64_t *hash, const zsg_aabb *bounds)
{
    zsg__hash_byte(hash, bounds->valid ? 1u : 0u);
    for (size_t i = 0; i < 3; i++) {
        zsg__hash_double(hash, bounds->min[i]);
        zsg__hash_double(hash, bounds->max[i]);
    }
}

static void zsg__hash_node(uint64_t *hash, const zsg_scene *scene,
                           uint32_t index)
{
    const zsg_node *node = &scene->nodes[index];
    zsg__hash_byte(hash, 0xa5u);
    zsg__hash_u32(hash, index);
    zsg__hash_u32(hash, node->generation);
    zsg__hash_u32(hash, node->parent);
    zsg__hash_u32(hash, node->parent == ZSG_NIL ? 0u
                         : scene->nodes[node->parent].generation);
    zsg__hash_trs(hash, &node->local);
    for (size_t i = 0; i < 16; i++) zsg__hash_double(hash, node->world.m[i]);
    zsg__hash_aabb(hash, &node->local_bounds);
    zsg__hash_aabb(hash, &node->world_bounds);
}

bool zsg_digest(const zsg_scene *scene, uint64_t *out)
{
    if (!zsg__ok(scene) || !out) return false;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < scene->capacity; i++) {
        if (scene->nodes[i].alive) zsg__hash_node(&hash, scene, i);
    }
    zsg__hash_u32(&hash, scene->live_count);
    *out = hash;
    return true;
}

bool zsg_get_stats(const zsg_scene *scene, zsg_stats *out)
{
    if (!zsg__ok(scene) || !out) return false;
    zsg_stats result = {scene->matrix_updates, scene->bounds_updates};
    *out = result;
    return true;
}
