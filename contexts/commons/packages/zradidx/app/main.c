/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zradidx/zradidx.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { GRID = 12, FLOORS = 6, COUNT = GRID * GRID * FLOORS, K = 5, SWEEPS = 96 };
static const struct zradidx_box domain = {{-1, -1, -1}, {GRID * 8 + 1, GRID * 8 + 1, FLOORS * 8 + 1}};
static struct zradidx_box scene[COUNT];
static struct zradidx_node nodes[2 * COUNT];
static struct zradidx_entry entries[COUNT], temp[COUNT];
static struct zradidx_workspace work = {entries, temp, COUNT};
static struct zradidx_tree tree;
static uint32_t found[COUNT], nearest[K];
static double distance[K];
static uint8_t expected[COUNT], actual[COUNT];
static uint32_t state = 20261215u;
static uint64_t digest = UINT64_C(14695981039346656037);

static uint32_t rnd(void)
{
    state = state * 1664525u + 1013904223u;
    return state ^ state >> 13;
}

static void mix(uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest ^= word & 255u;
        digest *= UINT64_C(1099511628211);
        word >>= 8;
    }
}

/* A block of 8 x 8 x 8 cells per grid column and floor; every seventh object
   repeats its neighbour exactly, so the codes tie and ids decide. */
static void make_scene(void)
{
    for (uint32_t i = 0; i < COUNT; ++i) {
        unsigned column = i / FLOORS, floor = i % FLOORS;
        double x = (double)(column % GRID * 8), y = (double)(column / GRID * 8);
        double z = (double)(floor * 8), j = (double)(rnd() % 5u);
        if (i % 7u == 6u) { scene[i] = scene[i - 1]; continue; }
        scene[i] = (struct zradidx_box){{x + j, y, z}, {x + 7, y + 7 - j, z + 5 + j}};
    }
}

static bool overlaps(const struct zradidx_box *a, const struct zradidx_box *b)
{
    for (unsigned k = 0; k < 3; ++k)
        if (a->lo[k] > b->hi[k] || b->lo[k] > a->hi[k]) return false;
    return true;
}

static double distance2(const struct zradidx_box *b, const double p[3])
{
    double sum = 0;
    for (unsigned k = 0; k < 3; ++k) {
        double d = fmax(fmax(b->lo[k] - p[k], p[k] - b->hi[k]), 0.0);
        sum += d * d;
    }
    return sum;
}

static struct zradidx_box sweep_box(unsigned s)
{
    double x = (double)(s % GRID * 8), y = (double)(s / GRID * 8);
    return (struct zradidx_box){{x, y, 0}, {x + 10, y + 10, 48}};
}

/* The sweep box must return exactly the objects a full scan finds. */
static void check_overlap(unsigned s)
{
    struct zradidx_box query = sweep_box(s);
    uint32_t want = 0, got;
    memset(expected, 0, sizeof expected);
    memset(actual, 0, sizeof actual);
    for (uint32_t i = 0; i < COUNT; ++i) want += expected[i] = overlaps(&scene[i], &query);
    got = zradidx_query_overlap(&tree, query, found, COUNT);
    if (got != want) { fprintf(stderr, "overlap count %u vs %u at sweep %u\n", got, want, s); exit(1); }
    for (uint32_t j = 0; j < got; ++j) actual[found[j]] = 1;
    if (memcmp(actual, expected, COUNT) != 0) { fprintf(stderr, "overlap set mismatch at sweep %u\n", s); exit(1); }
    mix(got);
}

/* The k nearest at the sweep corner must equal a full selection by (distance, id). */
static void check_knn(unsigned s)
{
    struct zradidx_box box = sweep_box(s);
    const double *point = box.lo;
    static double all[COUNT];
    uint32_t picked[K];
    uint8_t taken[COUNT] = {0};
    for (uint32_t i = 0; i < COUNT; ++i) all[i] = distance2(&scene[i], point);
    for (uint32_t j = 0; j < K; ++j) {
        uint32_t pick = COUNT;
        for (uint32_t i = 0; i < COUNT; ++i)
            if (!taken[i] && (pick == COUNT || all[i] < all[pick])) pick = i;
        taken[pick] = 1;
        picked[j] = pick;
    }
    if (zradidx_query_knn(&tree, point, K, nearest, distance) != K) exit(1);
    for (uint32_t j = 0; j < K; ++j) {
        if (nearest[j] != picked[j] || distance[j] != all[picked[j]]) {
            fprintf(stderr, "k-nearest mismatch at sweep %u rank %u\n", s, j);
            exit(1);
        }
        mix(nearest[j]);
    }
}

static void run(unsigned bits)
{
    if (!zradidx_build(&tree, nodes, 2 * COUNT, &work, scene, COUNT, bits, domain)) exit(1);
    for (unsigned s = 0; s < SWEEPS; ++s) {
        check_overlap(s);
        check_knn(s);
    }
    printf("%u objects, %u nodes, %2u-bit codes: %u sweeps, overlap and k-nearest match brute force\n",
           tree.object_count, tree.node_count, bits, SWEEPS);
    mix(zradidx_digest(&tree));
}

int main(void)
{
    make_scene();
    run(ZRADIDX_BITS_30);
    run(ZRADIDX_BITS_63);
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
