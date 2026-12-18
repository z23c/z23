/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* zterridx demo: refine a terrain towards its north-east corner, list every
 * leaf with its stitch mask, show the ring of one leaf, and enumerate the
 * leaves a camera sees by a frustum footprint and by a radius. */
#include "zterridx/zterridx.h"

#include <inttypes.h>
#include <stdio.h>

#define DEMO_LOD    5u
#define DEMO_EXTENT 1024.0
#define HIT_MAX     64u

/* Stitch code letters: same level, finer, coarser, border of the domain. */
static const char CODE[4] = { 'S', 'F', 'C', 'B' };
static const char *const SECTOR[ZTERRIDX_SECTORS] = { "N", "NE", "E", "SE", "S", "SW", "W", "NW" };

static zterridx_store world; /* too large for the stack */
static uint64_t digest;

static void mix(uint32_t v)
{
    for (unsigned i = 0u; i < 4u; i++) {
        digest ^= (uint64_t)(uint8_t)(v >> (8u * i));
        digest *= UINT64_C(1099511628211);
    }
}

static int split_at(unsigned lod, uint32_t x, uint32_t y)
{
    uint32_t added = 0u;
    const int rc = zterridx_split(&world, zterridx_find(&world, lod, x, y), &added);
    if (rc == ZTERRIDX_OK) {
        printf("split (%u, %" PRIu32 ", %" PRIu32 "): +%" PRIu32 " tiles\n", lod, x, y, added);
        mix(added);
    }
    return rc;
}

static int list_leaves(void)
{
    uint32_t leaves = 0u;
    puts("lod   tx   ty  N E S W");
    for (uint32_t i = 0u; i < world.count; i++) {
        const zterridx_tile *t = &world.tiles[i];
        uint8_t mask = 0u;
        int rc;
        if (!t->leaf) continue;
        rc = zterridx_stitch(&world, i, &mask);
        if (rc != ZTERRIDX_OK) return rc;
        printf("%3u %4" PRIu32 " %4" PRIu32 "  %c %c %c %c\n", (unsigned)t->lod, t->x, t->y,
               CODE[zterridx_stitch_edge(mask, ZTERRIDX_NORTH)],
               CODE[zterridx_stitch_edge(mask, ZTERRIDX_EAST)],
               CODE[zterridx_stitch_edge(mask, ZTERRIDX_SOUTH)],
               CODE[zterridx_stitch_edge(mask, ZTERRIDX_WEST)]);
        mix(mask);
        leaves++;
    }
    printf("%" PRIu32 " leaves, %" PRIu32 " tiles\n", leaves, world.count);
    return ZTERRIDX_OK;
}

static int show_ring(uint32_t tile)
{
    const zterridx_tile *t = zterridx_at(&world, tile);
    uint32_t out[ZTERRIDX_RING_MAX];
    uint8_t sector[ZTERRIDX_SECTORS + 1u];
    const int rc = zterridx_ring(&world, tile, out, sector);
    if (rc != ZTERRIDX_OK) return rc;
    printf("ring of (%u, %" PRIu32 ", %" PRIu32 "):", (unsigned)t->lod, t->x, t->y);
    for (unsigned k = 0u; k < ZTERRIDX_SECTORS; k++) {
        printf(" %s", SECTOR[k]);
        for (uint32_t q = sector[k]; q < sector[k + 1u]; q++) {
            const zterridx_tile *n = zterridx_at(&world, out[q]);
            printf("(%u,%" PRIu32 ",%" PRIu32 ")", (unsigned)n->lod, n->x, n->y);
        }
    }
    putchar('\n');
    mix(sector[ZTERRIDX_SECTORS]);
    return ZTERRIDX_OK;
}

static int show_queries(void)
{
    const zterridx_rect footprint = { 512.0, 512.0, 1024.0, 1024.0 };
    uint32_t hits[HIT_MAX], n = 0u;
    int rc = zterridx_query_rect(&world, &footprint, ZTERRIDX_LEAVES, hits, HIT_MAX, &n);
    if (rc != ZTERRIDX_OK) return rc;
    printf("frustum footprint [%g, %g] x [%g, %g]: %" PRIu32 " leaves\n",
           footprint.x0, footprint.x1, footprint.y0, footprint.y1, n);
    mix(n);
    rc = zterridx_query_radius(&world, 768.0, 768.0, 200.0, ZTERRIDX_LEAVES, hits, HIT_MAX, &n);
    if (rc != ZTERRIDX_OK) return rc;
    printf("radius 200 around (768, 768): %" PRIu32 " leaves:", n);
    for (uint32_t q = 0u; q < n; q++) {
        const zterridx_tile *t = zterridx_at(&world, hits[q]);
        printf(" (%u,%" PRIu32 ",%" PRIu32 ")", (unsigned)t->lod, t->x, t->y);
        mix(hits[q]);
    }
    putchar('\n');
    return ZTERRIDX_OK;
}

int main(void)
{
    const zterridx_config cfg = { DEMO_LOD, 0u, DEMO_EXTENT, 1u };
    int rc = zterridx_init(&world, &cfg);
    digest = UINT64_C(14695981039346656037);
    if (rc == ZTERRIDX_OK) rc = split_at(0u, 0u, 0u);
    if (rc == ZTERRIDX_OK) rc = split_at(1u, 1u, 1u);
    if (rc == ZTERRIDX_OK) rc = split_at(2u, 2u, 2u);
    if (rc == ZTERRIDX_OK) rc = split_at(3u, 4u, 4u);
    if (rc == ZTERRIDX_OK) rc = split_at(2u, 3u, 3u);
    if (rc == ZTERRIDX_OK) rc = list_leaves();
    if (rc == ZTERRIDX_OK) rc = show_ring(zterridx_find(&world, 2u, 0u, 1u));
    if (rc == ZTERRIDX_OK) rc = show_queries();
    if (rc != ZTERRIDX_OK) {
        fprintf(stderr, "zterridx demo: %s\n", zterridx_strerror(rc));
        return 1;
    }
    printf("digest=%016" PRIx64 "\n", digest);
    return 0;
}
