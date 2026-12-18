/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/zmc_checks.h"

#include <inttypes.h>
#include <stdlib.h>
#include <time.h>

struct stream {
    uint64_t digest, pages, triangles;
    uint32_t next;
};

static bool consume(void *context, const struct zmc_page *page, const uint8_t *bytes)
{
    struct stream *s = context;
    struct zmc_cluster decoded[16];
    struct zmc_page receipt;
    if (page->id != s->next || !zmc_unpack_page(bytes, page->bytes, &receipt, decoded, 16))
        return false;
    ++s->next;
    ++s->pages;
    s->digest = digest_step(s->digest, receipt.digest);
    return true;
}

static bool run_tiles(unsigned width, uint32_t first, uint32_t tiles, bool flat, struct stream *s)
{
    for (uint32_t i = 0; i < tiles; ++i) {
        if (!cook_tile(width, first+i, flat) ||
            !zmc_pack_pages(&mesh, s->next, page_buffer, sizeof page_buffer, consume, s)) return false;
        s->triangles += 2u*width*width;
    }
    return true;
}

static bool tile_number(const char *text, uint32_t *out)
{
    char *end;
    unsigned long n = strtoul(text, &end, 10);
    if (end == text || *end || n > 100000) return false;
    *out = (uint32_t)n;
    return true;
}

int main(int argc, char **argv)
{
    uint32_t tiles = 1, first = 0;
    bool stress = argc == 2 || argc == 3;
    if (argc > 3 || (stress && (!tile_number(argv[1], &tiles) || !tiles)) ||
        (argc == 3 && !tile_number(argv[2], &first))) return 1;
    struct stream s = {.digest = UINT64_C(14695981039346656037), .next = first*CLUSTERS+1};
    clock_t start = clock();
    if (!run_tiles(SIDE, first, tiles, stress, &s)) return 1;
    if (!stress && (!verify_hierarchy() || !verify_sweep(NULL))) return 1;
    printf("%016" PRIx64 "\n", s.digest);
    if (stress)
        fprintf(stderr, "tiles=%u source_triangles=%" PRIu64 " pages=%" PRIu64 " cpu_seconds=%.3f\n",
                tiles, s.triangles, s.pages, (double)(clock()-start)/CLOCKS_PER_SEC);
    return 0;
}
