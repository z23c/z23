/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrawstream/zdrawstream.h"

#include <string.h>

bool zds_encode_depth(float depth, bool reversed_z, uint32_t *encoded)
{
    if (!encoded || !(depth >= 0.0f && depth <= 1.0f))
        return false;

    const double distance = reversed_z ? 1.0 - (double)depth : (double)depth;
    *encoded = (uint32_t)(distance * ZDS_DEPTH_MAX + 0.5);
    return true;
}

bool zds_pack_key(zds_key_fields fields, zds_key *key)
{
    if (!key || fields.render_pass > 15 || fields.layer > 3 ||
        fields.blend_mode > 3 || fields.pso_id > 0x3fff ||
        fields.material_id > 0x3fff || fields.depth_key > ZDS_DEPTH_MAX)
        return false;

    *key = ((uint64_t)fields.render_pass << 60) |
           ((uint64_t)fields.layer << 58) |
           ((uint64_t)fields.blend_mode << 56) |
           ((uint64_t)fields.pso_id << 42) |
           ((uint64_t)fields.material_id << 28) | fields.depth_key;
    return true;
}

zds_key_fields zds_decode_key(zds_key key)
{
    return (zds_key_fields){
        .render_pass = (uint32_t)(key >> 60),
        .layer = (uint32_t)((key >> 58) & 3),
        .blend_mode = (uint32_t)((key >> 56) & 3),
        .pso_id = (uint32_t)((key >> 42) & 0x3fff),
        .material_id = (uint32_t)((key >> 28) & 0x3fff),
        .depth_key = (uint32_t)(key & ZDS_DEPTH_MAX),
    };
}

bool zds_merge_streams(const zds_stream *streams, size_t stream_count,
                       zds_draw_item *items, size_t item_capacity, size_t *count)
{
    if (!count || (stream_count && !streams) ||
        stream_count > SIZE_MAX / sizeof(*streams))
        return false;

    size_t total = 0;
    for (size_t i = 0; i < stream_count; ++i) {
        const size_t length = streams[i].count;
        if (length > item_capacity - total ||
            length > SIZE_MAX / sizeof(*items) - total ||
            (length && (!streams[i].items || !items || streams[i].items == items)))
            return false;
        total += length;
    }

    size_t offset = 0;
    for (size_t i = 0; i < stream_count; ++i) {
        if (streams[i].count) {
            memcpy(items + offset, streams[i].items, streams[i].count * sizeof(*items));
            offset += streams[i].count;
        }
    }
    *count = total;
    return true;
}

static size_t count_pso_switches(const zds_draw_item *items, size_t count)
{
    size_t switches = 0;
    for (size_t i = 1; i < count; ++i)
        switches += ((items[i - 1].key ^ items[i].key) >> 42 & 0x3fff) != 0;
    return switches;
}

bool zds_compile(const zds_stream *streams, size_t stream_count,
                 zds_draw_item *work, size_t work_capacity,
                 zds_draw_item *scratch, size_t scratch_capacity,
                 const zds_output *output, zds_result *result)
{
    if (!result || !output)
        return false;

    size_t count;
    if (!zds_merge_streams(streams, stream_count, work, work_capacity, &count) ||
        count > UINT32_MAX)
        return false;

    const size_t switches = count_pso_switches(work, count);
    if (!zds_sort(work, count, scratch, scratch_capacity) ||
        !zds_compact(work, count, output, result))
        return false;
    result->pso_switches_before = switches;
    return true;
}
