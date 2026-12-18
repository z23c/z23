/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTERRAINCLIP_TEST_MESH_CHECKS_H
#define ZTERRAINCLIP_TEST_MESH_CHECKS_H

static bool block_selected(struct zterrainclip_block block,
                           const struct zterrainclip_block *selected, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        const struct zterrainclip_block other = selected[i];
        if (block.level == other.level && block.x0 == other.x0 && block.z0 == other.z0 &&
            block.x1 == other.x1 && block.z1 == other.z1)
            return true;
    }
    return false;
}

static bool strictly_inside(struct zcontract_vec3f point,
                            const struct zterrainclip_frustum *frustum)
{
    for (unsigned i = 0; i < frustum->count; ++i) {
        const struct zterrainclip_plane plane = frustum->planes[i];
        if (plane.x * point.x + plane.y * point.y + plane.z * point.z + plane.offset <= 0)
            return false;
    }
    return true;
}

static bool block_has_inside_vertex(struct zterrainclip_block block,
                                    const struct zterrainclip_frustum *frustum, bool selected)
{
    size_t index_count;
    assert(zterrainclip_extract(&clip, block, vertices, GRID * GRID, indices, INDICES,
                                &index_count) == ZCONTRACT_OK);
    const size_t vertex_count = (size_t)(block.x1 - block.x0 + 1) * (block.z1 - block.z0 + 1);
    bool any_inside = false;
    for (size_t i = 0; i < vertex_count; ++i) {
        const bool inside = strictly_inside(vertices[i].position, frustum);
        assert(selected || !inside);
        any_inside |= inside;
    }
    return any_inside;
}

static void check_frustum(const struct zterrainclip_frustum *frustum, size_t total)
{
    struct zterrainclip_block selected[ZTERRAINCLIP_MAX_BLOCKS];
    struct zterrainclip_visibility visibility;
    assert(zterrainclip_blocks(&clip, frustum, selected, ZTERRAINCLIP_MAX_BLOCKS,
                               &visibility) == ZCONTRACT_OK);
    assert(visibility.total_blocks == total);
    assert(visibility.visible_blocks > 0 && visibility.visible_blocks < total);

    size_t matched = 0;
    bool any_inside = false;
    for (size_t i = 0; i < total; ++i) {
        const bool kept = block_selected(blocks[i], selected, visibility.visible_blocks);
        matched += kept;
        any_inside |= block_has_inside_vertex(blocks[i], frustum, kept);
    }
    assert(matched == visibility.visible_blocks && any_inside);
}

static void culling_conservatism(void)
{
    static const struct zterrainclip_frustum tilted = {
        .planes = {{1, 0.5, -0.25, -0.5}, {-0.25, 0.5, 1, -0.5}, {-1, 0.25, -1, 10000}},
        .count = 3,
    };
    static const struct zterrainclip_frustum above = {.planes = {{0, 1, 0, -60}}, .count = 1};
    struct zterrainclip_visibility all;
    assert(zterrainclip_blocks(&clip, NULL, blocks, ZTERRAINCLIP_MAX_BLOCKS,
                               &all) == ZCONTRACT_OK);
    check_frustum(&tilted, all.total_blocks);
    check_frustum(&above, all.total_blocks);
}

static void extract_errors(struct zterrainclip_block block)
{
    size_t count = 17;
    struct zterrainclip_block invalid = block;
    invalid.level = LEVELS;
    assert(zterrainclip_extract(&clip, invalid, vertices, GRID * GRID, indices, INDICES,
                                &count) == ZCONTRACT_INVALID_ARG);
    invalid = block;
    --invalid.x1;
    assert(zterrainclip_extract(&clip, invalid, vertices, GRID * GRID, indices, INDICES,
                                &count) == ZCONTRACT_INVALID_ARG);
    assert(zterrainclip_extract(&clip, block, NULL, GRID * GRID, indices, INDICES,
                                &count) == ZCONTRACT_INVALID_ARG);
    assert(zterrainclip_extract(&clip, block, vertices, GRID * GRID, NULL, INDICES,
                                &count) == ZCONTRACT_INVALID_ARG);
    assert(zterrainclip_extract(&clip, block, vertices, GRID * GRID, indices, INDICES,
                                NULL) == ZCONTRACT_INVALID_ARG);
    assert(zterrainclip_extract(&clip, block, vertices, SIZE_MAX, indices, INDICES,
                                &count) == ZCONTRACT_INVALID_ARG);
    assert(zterrainclip_extract(&clip, block, vertices, GRID * GRID, indices, SIZE_MAX,
                                &count) == ZCONTRACT_INVALID_ARG);
    assert(zterrainclip_extract(&clip, block, vertices, 1, indices, INDICES,
                                &count) == ZCONTRACT_CAPACITY);
    assert(zterrainclip_extract(&clip, block, vertices, GRID * GRID, indices, 1,
                                &count) == ZCONTRACT_CAPACITY);
    assert(count == 17);
}

static void query_errors(void)
{
    const struct zterrainclip_level *outer = &clip.levels[LEVELS - 1];
    const double outside_x = (double)(outer->origin_x + GRID) * outer->spacing;
    struct zterrainclip_surface surface;
    assert(zterrainclip_sample_height(&clip, outside_x, clip.camera.z,
                                      &surface) == ZCONTRACT_NOT_FOUND);
    assert(zterrainclip_grid_sample(&clip, LEVELS, 0, 0, &surface) == ZCONTRACT_OUT_OF_RANGE);
    assert(zterrainclip_grid_sample(&clip, 0, GRID, 0, &surface) == ZCONTRACT_OUT_OF_RANGE);
    assert(zterrainclip_grid_sample(&clip, 0, 0, GRID, &surface) == ZCONTRACT_OUT_OF_RANGE);

    struct zterrainclip_block single;
    struct zterrainclip_visibility all;
    assert(zterrainclip_blocks(&clip, NULL, &single, 1, &all) == ZCONTRACT_CAPACITY);
    assert(zterrainclip_blocks(&clip, NULL, blocks, ZTERRAINCLIP_MAX_BLOCKS,
                               &all) == ZCONTRACT_OK);
    extract_errors(blocks[0]);
}

static void minimum_grid(void)
{
    const struct zterrainclip_config small = {7, 1, 1};
    struct zterrainclip map;
    struct zterrainclip_sample samples[49], work[49];
    struct zterrainclip_updates updates;
    assert(zterrainclip_init(&map, small, (struct zcontract_vec3d){0}, height, NULL,
                             samples, 49, work, 49, &updates) == ZCONTRACT_OK);
    assert(updates.samples_updated == 49 && updates.full_rebuilds == 1);
    struct zterrainclip_surface surface;
    assert(zterrainclip_sample_height(&map, 0, 0, &surface) == ZCONTRACT_OK);
    assert(surface.level == 0 && surface.height == height(0, 0, NULL));
    struct zterrainclip_visibility all;
    assert(zterrainclip_blocks(&map, NULL, blocks, ZTERRAINCLIP_MAX_BLOCKS, &all) == ZCONTRACT_OK);
    assert(all.total_blocks == 4 && all.visible_blocks == 4);
}

#endif
