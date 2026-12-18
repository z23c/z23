/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zstorefront/zstorefront.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void put_u32_le(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static size_t build_demo_truck_glb(uint8_t *buf, size_t cap)
{
    char json[2048];
    size_t pos = (size_t)snprintf(json, sizeof(json), "{\"asset\":{\"version\":\"2.0\"},\"nodes\":[");
    for (uint32_t i = 0; i < ZSTF_TRUCK_NODE_COUNT; ++i) {
        pos += (size_t)snprintf(json + pos, sizeof(json) - pos, "%s{\"name\":\"%s\"}",
                                (i > 0u) ? "," : "", zstf_truck_node_name(i));
    }
    pos += (size_t)snprintf(json + pos, sizeof(json) - pos, "]}");
    size_t padded = (pos + 3u) & ~3u;
    size_t total = 20u + padded;
    if (total > cap) return 0u;
    put_u32_le(buf + 0, ZSTF_GLB_MAGIC);
    put_u32_le(buf + 4, ZSTF_GLB_VERSION);
    put_u32_le(buf + 8, (uint32_t)total);
    put_u32_le(buf + 12, (uint32_t)padded);
    put_u32_le(buf + 16, ZSTF_GLB_CHUNK_JSON);
    memcpy(buf + 20u, json, pos);
    for (size_t i = pos; i < padded; ++i) buf[20u + i] = ' ';
    return total;
}

int main(void)
{
    struct zstf_block_row row;
    const float start[3] = { -28.0f, 0.0f, -10.0f };
    if (zstf_block_row_generate(&row, start, 0.0f, 56.0f, 0.18f, 2026u) != ZCONTRACT_OK) {
        return 1;
    }

    uint64_t digest = 0;
    if (zstf_block_row_digest(&row, &digest) != ZCONTRACT_OK) return 1;

    uint8_t truck_glb[2048];
    size_t glb_size = build_demo_truck_glb(truck_glb, sizeof(truck_glb));
    struct zstf_glb_report rep;
    if (glb_size == 0u ||
        zstf_validate_glb_memory(ZSTF_ASSET_TRUCK, truck_glb, glb_size, &rep) != ZCONTRACT_OK ||
        rep.status != ZSTF_GLB_OK) {
        return 1;
    }

    printf("zstorefront shops=%u digest=%016" PRIx64 "\n"
           "glb=%s status=%d nodes=%u mask=0x%06x missing=%u\n",
           row.count, digest, zstf_asset_filename(ZSTF_ASSET_TRUCK),
           (int)rep.status, rep.nodes_found, rep.required_nodes_mask, rep.missing_count);
    return 0;
}
