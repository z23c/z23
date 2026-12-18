/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static void word(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i)
        bytes[i] = (uint8_t)(value >> (8u * i));
    zcontract_digest_update(digest, bytes, sizeof bytes);
}

static void ids(struct zcontract_digest *digest, zei_ids list, uint32_t count)
{
    word(digest, count);
    for (uint32_t i = 0; i < count; ++i) word(digest, list.data[i]);
}

uint64_t zei_digest(const zei_buffers *b, const zei_plan *p)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    word(&digest, ZEI_ABI_MAJOR);
    word(&digest, p->domains);
    ids(&digest, b->recook, p->recook_count);
    ids(&digest, b->cells, p->collision_tiles);
    ids(&digest, b->nav, p->nav_tiles);
    word(&digest, p->light_tiles);
    for (uint32_t i = 0; i < p->light_tiles; ++i) {
        const zag_invalid *light = &b->lighting[i];
        word(&digest, light->tile_id);
        word(&digest, light->region_id);
        word(&digest, light->lightmap_tile_id);
        word(&digest, light->probe_id);
        word(&digest, light->direct);
    }
    word(&digest, p->hotload_count);
    for (uint32_t i = 0; i < p->hotload_count; ++i) word(&digest, b->hotload[i]);
    word(&digest, p->rebuild_cost);
    return zcontract_digest_finish(&digest);
}
