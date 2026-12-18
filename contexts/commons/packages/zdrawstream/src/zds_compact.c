/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrawstream/zdrawstream.h"

static bool same_batch(const zds_draw_item *a, const zds_draw_item *b)
{
    return (a->key >> 28) == (b->key >> 28) && a->geometry_id == b->geometry_id;
}

static bool same_mesh(const zds_draw_item *a, const zds_draw_item *b)
{
    return a->mesh_id == b->mesh_id && a->index_count == b->index_count &&
           a->first_index == b->first_index && a->vertex_offset == b->vertex_offset;
}

static bool measure(const zds_draw_item *items, size_t count, zds_result *result)
{
    *result = (zds_result){.draw_calls_before = count, .instance_count = count};
    if (!count)
        return true;

    result->batch_count = 1;
    result->indirect_draws_after = 1;
    uint64_t prior_rank = zds_sort_rank(items[0].key);
    for (size_t i = 1; i < count; ++i) {
        const zds_draw_item *prev = &items[i - 1];
        const zds_draw_item *item = &items[i];
        const uint64_t rank = zds_sort_rank(item->key);
        if (rank < prior_rank)
            return false;
        prior_rank = rank;

        const bool compatible = same_batch(prev, item);
        result->batch_count += !compatible;
        result->indirect_draws_after += !compatible || !same_mesh(prev, item);
        result->pso_switches_after += ((prev->key ^ item->key) >> 42 & 0x3fff) != 0;
    }
    result->pso_switches_before = result->pso_switches_after;
    result->merged_instances = count - result->indirect_draws_after;
    return true;
}

static zds_batch start_batch(const zds_draw_item *item, uint32_t first_draw)
{
    const zds_key_fields fields = zds_decode_key(item->key);
    return (zds_batch){
        .first_draw = first_draw, .render_pass = fields.render_pass,
        .layer = fields.layer, .blend_mode = fields.blend_mode,
        .pso_id = fields.pso_id, .material_id = fields.material_id,
        .geometry_id = item->geometry_id,
    };
}

static void emit(const zds_draw_item *items, size_t count, const zds_output *output)
{
    size_t draws = 0;
    size_t batches = 0;
    for (size_t i = 0; i < count; ++i) {
        const zds_draw_item *item = &items[i];
        const bool compatible = i && same_batch(&items[i - 1], item);
        if (!compatible)
            output->batches[batches++] = start_batch(item, (uint32_t)draws);

        if (compatible && same_mesh(&items[i - 1], item)) {
            ++output->draws[draws - 1].instance_count;
        } else {
            output->draws[draws++] = (zds_draw_indexed_indirect){
                .index_count = item->index_count, .instance_count = 1,
                .first_index = item->first_index, .vertex_offset = item->vertex_offset,
                .first_instance = (uint32_t)i,
            };
            ++output->batches[batches - 1].draw_count;
        }

        output->instance_ids[i] = item->instance_id;
    }
}

bool zds_compact(const zds_draw_item *items, size_t count,
                 const zds_output *output, zds_result *result)
{
    if (!output || !result || count > UINT32_MAX ||
        count > SIZE_MAX / sizeof(*items) ||
        (count && (!items || !output->draws || !output->instance_ids || !output->batches)) ||
        output->instance_capacity < count)
        return false;

    zds_result sizes;
    if (!measure(items, count, &sizes) ||
        output->draw_capacity < sizes.indirect_draws_after ||
        output->batch_capacity < sizes.batch_count)
        return false;

    emit(items, count, output);
    *result = sizes;
    return true;
}
