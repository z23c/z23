/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: standalone example of one frame loop: fault the pages a view
 * needs, load what the queue asks for, and let demand paging replace the
 * least recently used page once the pool is full. */
#include "zpagetab/zpagetab.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Three resources with 4, 2 and 3 pages share four frames of 1024 bytes. */
static const uint32_t page_counts[3] = {4, 2, 3};
static const uint32_t page_bases[3] = {0, 4, 6};

struct example {
    struct zpt_table table;
    struct zpt_resource resources[3];
    struct zpt_pte entries[9];
    struct zpt_frame frames[4];
    struct zpt_request queue[4];
};

/* Loads every queued request, replacing the least recently used page when
 * the pool is full. Returns false as soon as the library rejects a step. */
static bool drain(struct example *e)
{
    struct zpt_request request;
    struct zpt_token token;
    while (zpt_request_pop(&e->table, &request) == ZPT_OK) {
        enum zpt_status status = zpt_demand(&e->table, request.resource_id,
                                            request.page_index, 1024, &token);
        if (status != ZPT_OK)
            return false;
    }
    return true;
}

static bool fault_page(struct example *e, uint32_t page)
{
    uint32_t resource = page < 4 ? 0 : page < 6 ? 1 : 2;
    return zpt_fault(&e->table, resource, page - page_bases[resource]) == ZPT_MISS &&
           drain(e);
}

static bool run(uint64_t *digest)
{
    static struct example e;
    struct zpt_config config = { page_counts, 3, 4, 4, 4096 };
    struct zpt_storage storage = { e.resources, e.entries, e.frames, e.queue };
    struct zpt_token anchor;
    struct zpt_mapping mapping;
    uint32_t frame;
    if (zpt_init(&e.table, &config, &storage) != ZPT_OK)
        return false;
    /* The first page stays resident for the whole loop: a pin keeps its
     * frame out of victim selection. */
    if (!fault_page(&e, 0))
        return false;
    if (zpt_lookup(&e.table, 0, 0, &mapping) != ZPT_OK ||
        mapping.state != ZPT_RESIDENT || zpt_pin(&e.table, mapping.token) != ZPT_OK)
        return false;
    anchor = mapping.token;
    /* Four frames cannot hold nine pages, so the other three frames hand
     * themselves over to the least recently used rule while the anchor
     * keeps frame zero. */
    for (uint32_t page = 1; page < 9; ++page)
        if (!fault_page(&e, page))
            return false;
    if (zpt_access(&e.table, anchor, &frame) != ZPT_OK || frame != 0)
        return false;
    *digest = zpt_digest(&e.table);
    return zpt_unpin(&e.table, anchor) == ZPT_OK && e.table.active_bytes == 4096 &&
           e.table.resident_count + e.table.free_count == e.table.frame_count;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fputs("usage: zpagetab selftest\n", stderr);
        return 2;
    }
    uint64_t digest = 0;
    if (!run(&digest)) {
        fputs("zpagetab selftest: failed\n", stderr);
        return 1;
    }
    if (printf("zpagetab selftest: ok, table digest %016" PRIx64 "\n", digest) < 0)
        return 1;
    return fflush(stdout) != 0;
}
