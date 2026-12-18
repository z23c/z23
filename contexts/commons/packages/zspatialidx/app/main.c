/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspatialidx/zspatialidx.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { COUNT = 2048, ROUNDS = 256 };

static struct zspatialidx_entry entries[COUNT], scratch[COUNT];
static uint32_t found[COUNT], expected[COUNT];
static uint64_t state = UINT64_C(0x9e3779b97f4a7c15);
static uint64_t hash = UINT64_C(14695981039346656037);

/* xorshift64* step with a fixed seed. */
static uint32_t draw(uint32_t bound)
{
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return (uint32_t)(state * UINT64_C(0x2545f4914f6cdd1d) % bound);
}

/* FNV-1a over the eight bytes of word. */
static void fold(uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash = (hash ^ (word & 255u)) * UINT64_C(1099511628211);
        word >>= 8;
    }
}

/* A cube of half side reach around at, never reaching below zero. */
static struct zspatialidx_box region(struct zspatialidx_cell at, uint32_t reach)
{
    struct zspatialidx_box box = {
        {at.x > reach ? at.x - reach : 0, at.y > reach ? at.y - reach : 0,
         at.z > reach ? at.z - reach : 0},
        {at.x + reach, at.y + reach, at.z + reach}
    };
    return box;
}

/* A 16 x 16 x 4 lattice beside as many scattered cells. */
static void populate(void)
{
    for (uint32_t i = 0; i < COUNT; ++i) {
        uint32_t x = draw(512), y = draw(512), z = draw(512);
        if (i < COUNT / 2) {
            x = 64 + i % 16;
            y = 64 + (i / 16) % 16;
            z = 64 + i / 256;
        }
        struct zspatialidx_cell at = {x, y, z};
        entries[i] = (struct zspatialidx_entry){zspatialidx_encode(at), i + 100};
    }
}

/* Brute force over the sorted entries. The index must reproduce it exactly. */
static uint32_t brute_aabb(struct zspatialidx_box q)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < COUNT; ++i) {
        struct zspatialidx_cell c = zspatialidx_decode(entries[i].morton_code);
        if (q.min.x <= c.x && c.x <= q.max.x && q.min.y <= c.y && c.y <= q.max.y &&
            q.min.z <= c.z && c.z <= q.max.z)
            expected[n++] = entries[i].entity_id;
    }
    return n;
}

static uint32_t brute_sphere(struct zspatialidx_sphere s)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < COUNT; ++i) {
        struct zspatialidx_cell c = zspatialidx_decode(entries[i].morton_code);
        int64_t dx = (int64_t)c.x - s.x, dy = (int64_t)c.y - s.y, dz = (int64_t)c.z - s.z;
        if ((uint64_t)(dx * dx) + (uint64_t)(dy * dy) + (uint64_t)(dz * dz) <=
            (uint64_t)s.radius * s.radius)
            expected[n++] = entries[i].entity_id;
    }
    return n;
}

/* Compares one query result with its brute-force result. */
static bool agree(uint32_t total, uint32_t n)
{
    if (total != n || memcmp(found, expected, (size_t)n * sizeof *found) != 0)
        return false;
    fold(total);
    if (n)
        fold(expected[0] ^ expected[n - 1]);
    return true;
}

static bool round_aabb(const struct zspatialidx_index *index,
                       struct zspatialidx_cell at, uint32_t reach)
{
    struct zspatialidx_box box = region(at, reach);
    uint32_t total, n = brute_aabb(box);
    return zspatialidx_query_aabb(index, box, found, COUNT, &total) &&
           agree(total, n);
}

/* True when c is a face, edge or corner neighbor of at. */
static bool adjacent(struct zspatialidx_cell c, struct zspatialidx_cell at)
{
    int64_t dx = (int64_t)c.x - at.x, dy = (int64_t)c.y - at.y;
    int64_t dz = (int64_t)c.z - at.z;
    bool near = dx >= -1 && dx <= 1 && dy >= -1 && dy <= 1 && dz >= -1 && dz <= 1;
    return near && (dx != 0 || dy != 0 || dz != 0);
}

/* Every neighbor is an adjacent cell with its own ascending code, and a range
 * lookup on that code finds exactly the entries of the cell. */
static bool round_neighbors(const struct zspatialidx_index *index,
                            struct zspatialidx_cell at)
{
    uint64_t codes[ZSPATIALIDX_NEIGHBORS], previous = 0;
    uint32_t n = zspatialidx_neighbors(at, codes, ZSPATIALIDX_NEIGHBORS);
    uint32_t residents = 0;
    if (n < 7 || n > ZSPATIALIDX_NEIGHBORS)
        return false;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t begin, end;
        if (!adjacent(zspatialidx_decode(codes[i]), at) ||
            (i > 0 && codes[i] <= previous))
            return false;
        previous = codes[i];
        if (!zspatialidx_range(index, codes[i], codes[i], &begin, &end))
            return false;
        residents += end - begin;
    }
    fold(residents);
    fold(n);
    return true;
}

int main(void)
{
    populate();
    if (!zspatialidx_sort(entries, COUNT, scratch, COUNT, COUNT))
        return 1;
    struct zspatialidx_index index = {entries, COUNT};
    for (uint32_t round = 0; round < ROUNDS; ++round) {
        struct zspatialidx_cell at = zspatialidx_decode(entries[draw(COUNT)].morton_code);
        uint32_t reach = draw(40);
        struct zspatialidx_sphere sphere = {
            (int32_t)at.x, (int32_t)at.y, (int32_t)at.z, draw(48)};
        bool ok = round_aabb(&index, at, reach);
        uint32_t total, n = brute_sphere(sphere);
        ok = zspatialidx_query_sphere(&index, sphere, found, COUNT, &total) &&
             agree(total, n) && ok;
        ok = round_neighbors(&index, at) && ok;
        if (!ok) {
            fprintf(stderr, "round %u disagrees with brute force\n", round);
            return 1;
        }
    }
    printf("%u entries, %u rounds of box, sphere and neighbor queries, FNV-1a-64 %016"
           PRIx64 "\n", (unsigned)COUNT, (unsigned)ROUNDS, hash);
    return 0;
}
