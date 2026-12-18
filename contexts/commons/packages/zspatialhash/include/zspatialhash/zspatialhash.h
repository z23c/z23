/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPATIALHASH_H
#define ZSPATIALHASH_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zsh_point;
typedef struct { uint32_t start, end; } zsh_bucket;
typedef struct {
    const zsh_point *points;
    const zsh_bucket *buckets;
    const uint32_t *indices;
    uint32_t count, table_size, occupied, collisions, max_bucket;
    double cell_size, load_factor;
} zsh_grid;

typedef void (*zsh_visit)(uint32_t i, uint32_t j, void *context);
typedef struct {
    bool ok;
    uint64_t count, digest;
} zsh_result;

uint32_t zsh_hash(int32_t x, int32_t y, int32_t z);
bool zsh_build(zsh_grid *grid, const zsh_point *points, size_t count, double cell_size,
               zsh_bucket *buckets, size_t table_size, uint32_t *indices, size_t capacity);
zsh_result zsh_neighbors(const zsh_grid *grid, uint32_t i, double radius,
                         zsh_visit visit, void *context);
zsh_result zsh_pairs(const zsh_grid *grid, double radius, zsh_visit visit, void *context);

#endif
