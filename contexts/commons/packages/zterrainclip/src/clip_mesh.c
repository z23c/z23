/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "clip_mesh.h"

#include <float.h>
#include <string.h>

struct ztc_point ztc_stitch(unsigned end, bool stitched, struct ztc_point p)
{
    if (!stitched)
        return p;
    const bool horizontal = p.z == 0 || p.z == end;
    const bool vertical = p.x == 0 || p.x == end;
    p.x -= horizontal && (p.x & 1u);
    p.z -= vertical && (p.z & 1u);
    return p;
}

struct ztc_triangle ztc_cell_triangle(unsigned x, unsigned z, unsigned half)
{
    if (half == 0)
        return (struct ztc_triangle){{{x, z}, {x, z + 1}, {x + 1, z}}};
    return (struct ztc_triangle){{{x + 1, z}, {x, z + 1}, {x + 1, z + 1}}};
}

int ztc_triangle_area(struct ztc_triangle triangle)
{
    const struct ztc_point a = triangle.point[0];
    const struct ztc_point b = triangle.point[1];
    const struct ztc_point c = triangle.point[2];
    return ((int)b.z - (int)a.z) * ((int)c.x - (int)a.x) -
           ((int)b.x - (int)a.x) * ((int)c.z - (int)a.z);
}

struct ztc_triangle ztc_stitch_triangle(unsigned end, bool stitched,
                                       struct ztc_triangle triangle)
{
    for (unsigned i = 0; i < 3; ++i)
        triangle.point[i] = ztc_stitch(end, stitched, triangle.point[i]);
    return triangle;
}

static unsigned level_blocks(const struct zterrainclip *clip, unsigned level,
                             struct zterrainclip_block blocks[6])
{
    const unsigned end = clip->config.grid_size - 1;
    const unsigned radius = end / 2;
    if (level == 0) {
        blocks[0] = (struct zterrainclip_block){level, 0, 0, radius, radius};
        blocks[1] = (struct zterrainclip_block){level, radius, 0, end, radius};
        blocks[2] = (struct zterrainclip_block){level, 0, radius, radius, end};
        blocks[3] = (struct zterrainclip_block){level, radius, radius, end, end};
        return 4;
    }
    const unsigned lo = (radius - 1) / 2;
    const unsigned hi = lo + radius + 1;
    const struct zterrainclip_level *inner = &clip->levels[level - 1];
    const struct zterrainclip_level *outer = &clip->levels[level];
    const unsigned hx = (unsigned)(inner->origin_x / 2 - outer->origin_x);
    const unsigned hz = (unsigned)(inner->origin_z / 2 - outer->origin_z);
    blocks[0] = (struct zterrainclip_block){level, 0, 0, end, lo};
    blocks[1] = (struct zterrainclip_block){level, 0, hi, end, end};
    blocks[2] = (struct zterrainclip_block){level, 0, lo, lo, hi};
    blocks[3] = (struct zterrainclip_block){level, hi, lo, end, hi};
    const unsigned trim_x = hx == lo ? hi - 1 : lo;
    const unsigned trim_z = hz == lo ? hi - 1 : lo;
    blocks[4] = (struct zterrainclip_block){level, trim_x, lo, trim_x + 1, hi};
    blocks[5] = (struct zterrainclip_block){level, hx, trim_z, hx + radius, trim_z + 1};
    return 6;
}

static bool nonempty(struct zterrainclip_block block)
{
    return block.x0 < block.x1 && block.z0 < block.z1;
}

static bool valid_block(const struct zterrainclip *clip, struct zterrainclip_block block)
{
    struct zterrainclip_block choices[6];
    if (block.level >= clip->config.level_count || !nonempty(block))
        return false;
    const unsigned count = level_blocks(clip, block.level, choices);
    for (unsigned i = 0; i < count; ++i) {
        if (block.x0 == choices[i].x0 && block.z0 == choices[i].z0 &&
            block.x1 == choices[i].x1 && block.z1 == choices[i].z1)
            return true;
    }
    return false;
}

static bool valid_frustum(const struct zterrainclip_frustum *frustum)
{
    if (frustum == NULL)
        return true;
    if (frustum->count > 6)
        return false;
    for (unsigned i = 0; i < frustum->count; ++i) {
        const struct zterrainclip_plane p = frustum->planes[i];
        if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z) ||
            !isfinite(p.offset) || (p.x == 0 && p.y == 0 && p.z == 0))
            return false;
    }
    return true;
}

static bool outside_plane(struct zterrainclip_plane p, struct zcontract_vec3d lo,
                          struct zcontract_vec3d hi)
{
    const double scale = fmax(fabs(p.offset), fmax(fabs(p.x), fmax(fabs(p.y), fabs(p.z))));
    const double support_x = p.x < 0 ? lo.x : hi.x;
    const double support_y = p.y < 0 ? lo.y : hi.y;
    const double support_z = p.z < 0 ? lo.z : hi.z;
    const double x = (p.x / scale) * support_x;
    const double y = (p.y / scale) * support_y;
    const double z = (p.z / scale) * support_z;
    const double offset = p.offset / scale;
    const double error = 8 * DBL_EPSILON * (fabs(x) + fabs(y) + fabs(z) + fabs(offset)) +
                         DBL_MIN * (fabs(support_x) + fabs(support_y) + fabs(support_z) + 4);
    return x + y + z + offset < -error;
}

static bool visible(const struct zterrainclip *clip, struct zterrainclip_block block,
                    const struct zterrainclip_frustum *frustum)
{
    if (frustum == NULL || frustum->count == 0)
        return true;
    const struct zterrainclip_level *level = &clip->levels[block.level];
    const unsigned end = clip->config.grid_size - 1;
    const bool stitched = block.level + 1 < clip->config.level_count;
    const bool pad_x = stitched && (block.x0 & 1u) && (block.z0 == 0 || block.z1 == end);
    const bool pad_z = stitched && (block.z0 & 1u) && (block.x0 == 0 || block.x1 == end);
    double min_y = level->min_height, max_y = level->max_height;
    if (stitched) {
        min_y = fmin(min_y, clip->levels[block.level + 1].min_height);
        max_y = fmax(max_y, clip->levels[block.level + 1].max_height);
    }
    const struct zcontract_vec3d lo = {
        (float)ztc_relative(level->origin_x + block.x0 - pad_x, level->spacing, clip->camera.x),
        nextafterf((float)min_y, -INFINITY),
        (float)ztc_relative(level->origin_z + block.z0 - pad_z, level->spacing, clip->camera.z)
    };
    const struct zcontract_vec3d hi = {
        (float)ztc_relative(level->origin_x + block.x1, level->spacing, clip->camera.x),
        nextafterf((float)max_y, INFINITY),
        (float)ztc_relative(level->origin_z + block.z1, level->spacing, clip->camera.z)
    };
    for (unsigned i = 0; i < frustum->count; ++i) {
        if (outside_plane(frustum->planes[i], lo, hi))
            return false;
    }
    return true;
}

static bool valid_block_outputs(const struct zterrainclip *clip,
                                const struct zterrainclip_frustum *frustum,
                                const struct zterrainclip_block *blocks, size_t bytes,
                                const struct zterrainclip_visibility *out)
{
    if (!ztc_output(clip, out, sizeof(*out)))
        return false;
    if (!ztc_output(clip, blocks, bytes))
        return false;
    if (ztc_overlap(blocks, bytes, out, sizeof(*out)))
        return false;
    return frustum == NULL ||
           (ztc_output(clip, frustum, sizeof(*frustum)) &&
            !ztc_overlap(frustum, sizeof(*frustum), blocks, bytes) &&
            !ztc_overlap(frustum, sizeof(*frustum), out, sizeof(*out)));
}

enum zcontract_err zterrainclip_blocks(
    const struct zterrainclip *clip, const struct zterrainclip_frustum *frustum,
    struct zterrainclip_block *blocks, size_t capacity, struct zterrainclip_visibility *out)
{
    if (!ztc_ready(clip) || capacity > SIZE_MAX / sizeof(*blocks) ||
        !valid_block_outputs(clip, frustum, blocks, capacity * sizeof(*blocks), out) ||
        !valid_frustum(frustum))
        return ZCONTRACT_INVALID_ARG;

    struct zterrainclip_block selected[ZTERRAINCLIP_MAX_BLOCKS];
    struct zterrainclip_visibility counts = {0};
    for (unsigned level = 0; level < clip->config.level_count; ++level) {
        struct zterrainclip_block candidates[6];
        const unsigned count = level_blocks(clip, level, candidates);
        for (unsigned i = 0; i < count; ++i) {
            const struct zterrainclip_block block = candidates[i];
            if (!nonempty(block))
                continue;
            ++counts.total_blocks;
            if (visible(clip, block, frustum))
                selected[counts.visible_blocks++] = block;
        }
    }
    if (capacity < counts.visible_blocks)
        return ZCONTRACT_CAPACITY;
    if (counts.visible_blocks != 0)
        memcpy(blocks, selected, counts.visible_blocks * sizeof(*blocks));
    *out = counts;
    return ZCONTRACT_OK;
}

static struct zterrainclip_vertex vertex(const struct zterrainclip *clip, unsigned level,
                                         struct ztc_point p)
{
    const struct zterrainclip_level *l = &clip->levels[level];
    const struct zterrainclip_surface s = ztc_morph(clip, level, p.x, p.z);
    return (struct zterrainclip_vertex){
        .position = {
            (float)ztc_relative(l->origin_x + p.x, l->spacing, clip->camera.x),
            (float)s.height,
            (float)ztc_relative(l->origin_z + p.z, l->spacing, clip->camera.z)
        },
        .normal = {(float)s.normal.x, (float)s.normal.y, (float)s.normal.z},
        .alpha = (float)s.alpha
    };
}

static uint32_t local_index(struct zterrainclip_block block, struct ztc_point p)
{
    return (uint32_t)(p.z - block.z0) * (block.x1 - block.x0 + 1) + p.x - block.x0;
}

static void extract_vertices(const struct zterrainclip *clip, struct zterrainclip_block block,
                             struct zterrainclip_vertex *vertices)
{
    const unsigned end = clip->config.grid_size - 1;
    const bool stitched = block.level + 1 < clip->config.level_count;
    for (unsigned z = block.z0; z <= block.z1; ++z) {
        for (unsigned x = block.x0; x <= block.x1; ++x) {
            const struct ztc_point p = {x, z};
            /* An odd edge slot can belong to a block starting at that slot. Keep
             * its index local even when its welded sample belongs to a neighbor. */
            vertices[local_index(block, p)] = vertex(clip, block.level, ztc_stitch(end, stitched, p));
        }
    }
}

static size_t extract_indices(const struct zterrainclip *clip, struct zterrainclip_block block,
                              uint32_t *indices)
{
    const unsigned end = clip->config.grid_size - 1;
    const bool stitched = block.level + 1 < clip->config.level_count;
    size_t count = 0;
    for (unsigned z = block.z0; z < block.z1; ++z) {
        for (unsigned x = block.x0; x < block.x1; ++x) {
            for (unsigned half = 0; half < 2; ++half) {
                const struct ztc_triangle cell = ztc_cell_triangle(x, z, half);
                if (ztc_triangle_area(ztc_stitch_triangle(end, stitched, cell)) == 0)
                    continue;
                for (unsigned i = 0; i < 3; ++i)
                    indices[count++] = local_index(block, cell.point[i]);
            }
        }
    }
    return count;
}

enum zcontract_err zterrainclip_extract(
    const struct zterrainclip *clip, struct zterrainclip_block block,
    struct zterrainclip_vertex *vertices, size_t vertex_capacity,
    uint32_t *indices, size_t index_capacity, size_t *index_count)
{
    if (!ztc_ready(clip) || !valid_block(clip, block) ||
        vertex_capacity > SIZE_MAX / sizeof(*vertices) || index_capacity > SIZE_MAX / sizeof(*indices))
        return ZCONTRACT_INVALID_ARG;
    const size_t vertex_bytes = vertex_capacity * sizeof(*vertices);
    const size_t index_bytes = index_capacity * sizeof(*indices);
    if (!ztc_output(clip, index_count, sizeof(*index_count)) ||
        !ztc_output(clip, vertices, vertex_bytes) || !ztc_output(clip, indices, index_bytes) ||
        ztc_overlap(vertices, vertex_bytes, indices, index_bytes) ||
        ztc_overlap(vertices, vertex_bytes, index_count, sizeof(*index_count)) ||
        ztc_overlap(indices, index_bytes, index_count, sizeof(*index_count)))
        return ZCONTRACT_INVALID_ARG;

    const size_t width = block.x1 - block.x0, height = block.z1 - block.z0;
    if (vertex_capacity < (width + 1) * (height + 1) || index_capacity < 6 * width * height)
        return ZCONTRACT_CAPACITY;
    extract_vertices(clip, block, vertices);
    *index_count = extract_indices(clip, block, indices);
    return ZCONTRACT_OK;
}
