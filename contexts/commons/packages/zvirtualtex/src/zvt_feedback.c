/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zvirtualtex/zvirtualtex.h>

#include <math.h>

static_assert(sizeof(zvt_tile) == 4 * sizeof(uint32_t));

static int order_u32(uint32_t a, uint32_t b)
{
    return (a > b) - (a < b);
}

static int by_tile(zvt_request a, zvt_request b)
{
    int order = order_u32(a.tile.tex_id, b.tile.tex_id);
    if (!order)
        order = order_u32(a.tile.mip, b.tile.mip);
    if (!order)
        order = order_u32(a.tile.y, b.tile.y);
    if (!order)
        order = order_u32(a.tile.x, b.tile.x);
    return order;
}

static int by_priority(zvt_request a, zvt_request b)
{
    if (a.coverage != b.coverage)
        return a.coverage > b.coverage ? -1 : 1;
    if (a.tile.mip != b.tile.mip)
        return order_u32(b.tile.mip, a.tile.mip);
    return by_tile(a, b);
}

typedef int (*request_order)(zvt_request, zvt_request);

static void sift(zvt_request *requests, size_t root, size_t count, request_order order)
{
    zvt_request item = requests[root];
    while (root < count / 2) {
        size_t child = 2 * root + 1;
        if (child + 1 < count && order(requests[child], requests[child + 1]) < 0)
            child++;
        if (order(item, requests[child]) >= 0)
            break;
        requests[root] = requests[child];
        root = child;
    }
    requests[root] = item;
}

static void sort(zvt_request *requests, size_t count, request_order order)
{
    for (size_t i = count / 2; i > 0; i--)
        sift(requests, i - 1, count, order);
    while (count > 1) {
        zvt_request last = requests[--count];
        requests[count] = requests[0];
        requests[0] = last;
        sift(requests, 0, count, order);
    }
}

static bool feedback_page(const zvt_atlas *atlas, const zvt_page_table *tables,
                          size_t count, zvt_tile tile, uint32_t *texel)
{
    return tile.tex_id < count && tables[tile.tex_id].owner == atlas &&
           zvt_page_read(&tables[tile.tex_id], tile, texel) && (*texel >> 24 & ZVT_PAGE_VALID);
}

static size_t collect_requests(const zvt_atlas *atlas, const zvt_page_table *tables,
                               size_t table_count, const zvt_tile *feedback,
                               size_t count, zvt_request *scratch)
{
    size_t accepted = 0;
    for (size_t i = 0; i < count; i++) {
        uint32_t texel;
        if (feedback_page(atlas, tables, table_count, feedback[i], &texel))
            scratch[accepted++] = (zvt_request){.tile = feedback[i], .coverage = 1};
    }
    sort(scratch, accepted, by_tile);
    size_t unique = 0;
    for (size_t i = 0; i < accepted; i++) {
        if (unique && by_tile(scratch[unique - 1], scratch[i]) == 0)
            scratch[unique - 1].coverage++;
        else
            scratch[unique++] = scratch[i];
    }
    sort(scratch, unique, by_priority);
    return unique;
}

static uint32_t texel_slot(const zvt_atlas *atlas, uint32_t texel)
{
    uint32_t x = texel & 255u;
    uint32_t y = texel >> 8 & 255u;
    if (x >= atlas->columns || y >= atlas->rows)
        return ZVT_NO_SLOT;
    return y * atlas->columns + x;
}

static void touch_requests(zvt_atlas *atlas, const zvt_page_table *tables,
                            zvt_request *scratch, size_t count)
{
    /* Within a frame, the highest-priority sampled slots become most recent. */
    while (count) {
        zvt_request *request = &scratch[--count];
        zvt_tile tile = request->tile;
        uint32_t texel = 0;
        zvt_page_read(&tables[tile.tex_id], tile, &texel);
        zvt_atlas_touch(atlas, texel_slot(atlas, texel));
        if ((texel >> 16 & 255u) == tile.mip)
            request->coverage = 0;
    }
}

static size_t plan_requests(const zvt_atlas *atlas, const zvt_request *requests,
                            size_t count, zvt_upload_cmd *commands, size_t limit)
{
    uint32_t free_slot = atlas->used;
    uint32_t victim = atlas->oldest;
    size_t emitted = 0;
    for (size_t i = 0; i < count && emitted < limit; i++) {
        if (!requests[i].coverage)
            continue;
        zvt_upload_cmd command = {.tile = requests[i].tile};
        if (free_slot < atlas->capacity) {
            command.slot = free_slot++;
        } else {
            if (victim == ZVT_NO_SLOT)
                break;
            command.slot = victim;
            command.has_eviction = true;
            command.evicted = atlas->slots[victim].tile;
            victim = atlas->slots[victim].next;
        }
        commands[emitted++] = command;
    }
    return emitted;
}

bool zvt_feedback(zvt_atlas *atlas, const zvt_page_table *tables, size_t table_count,
                  const zvt_tile *feedback, size_t feedback_count,
                  zvt_request *scratch, size_t scratch_count,
                  zvt_upload_cmd *commands, size_t cmd_count,
                  size_t max_uploads_per_frame, size_t *written)
{
    if (!written)
        return false;
    *written = 0;
    if (!atlas || !atlas->capacity || (!tables && table_count) ||
        feedback_count > scratch_count ||
        (feedback_count && (!feedback || !scratch)) || (cmd_count && !commands))
        return false;
    size_t count = collect_requests(atlas, tables, table_count, feedback, feedback_count, scratch);
    touch_requests(atlas, tables, scratch, count);
    size_t limit = max_uploads_per_frame < cmd_count ? max_uploads_per_frame : cmd_count;
    *written = plan_requests(atlas, scratch, count, commands, limit);
    return true;
}

static float clamp(float value, float lower, float upper)
{
    if (value < lower)
        return lower;
    if (value > upper)
        return upper;
    return value;
}

static uint32_t page_coord(float pixel, uint32_t extent, uint32_t tile_size, uint32_t mip)
{
    uint32_t index = pixel < extent ? (uint32_t)pixel : extent - 1;
    return (index / tile_size) >> mip;
}

static float atlas_coord(const zvt_atlas *atlas, float pixel, uint32_t mip,
                          uint32_t virtual_tile, uint32_t physical_tile, uint32_t slots)
{
    uint32_t stride = atlas->tile_size + 2 * atlas->gutter;
    float local = (float)(pixel / (UINT32_C(1) << mip)) - virtual_tile * atlas->tile_size;
    float within = clamp(local + atlas->gutter, 0.5f, stride - 0.5f);
    float physical_pixel = physical_tile * stride + within;
    return physical_pixel / (slots * stride);
}

static bool sample_entry(const zvt_atlas *atlas, zvt_tile tile, uint32_t texel,
                         zvt_sample *sample)
{
    uint32_t mip = texel >> 16 & 255u;
    uint32_t slot = texel_slot(atlas, texel);
    if (!(texel >> 24 & ZVT_PAGE_VALID) || mip < tile.mip || mip >= ZVT_MAX_MIPS ||
        slot >= atlas->used)
        return false;
    zvt_tile resident = atlas->slots[slot].tile;
    uint32_t shift = mip - tile.mip;
    if (resident.tex_id != tile.tex_id || resident.mip != mip ||
        resident.x != (tile.x >> shift) || resident.y != (tile.y >> shift))
        return false;
    *sample = (zvt_sample){.slot = slot, .resident_mip = mip};
    return true;
}

bool zvt_sample_virtual(const zvt_atlas *atlas, const zvt_page_table *table,
                        uint32_t mip, float u, float v, zvt_sample *sample)
{
    if (!atlas || !atlas->capacity || !table || !sample || mip >= table->mip_count ||
        table->owner != atlas || !isfinite(u) || !isfinite(v))
        return false;
    float px = clamp(u, 0, 1) * table->width;
    float py = clamp(v, 0, 1) * table->height;
    zvt_tile tile = {
        table->tex_id, mip,
        page_coord(px, table->width, atlas->tile_size, mip),
        page_coord(py, table->height, atlas->tile_size, mip),
    };
    uint32_t texel;
    if (!zvt_page_read(table, tile, &texel) || !sample_entry(atlas, tile, texel, sample))
        return false;
    zvt_tile resident = atlas->slots[sample->slot].tile;
    sample->u = atlas_coord(atlas, px, resident.mip, resident.x, texel & 255u, atlas->columns);
    sample->v = atlas_coord(atlas, py, resident.mip, resident.y, texel >> 8 & 255u, atlas->rows);
    return true;
}
