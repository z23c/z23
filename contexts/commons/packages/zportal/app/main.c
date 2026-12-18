/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Two rooms and a door: print what the camera can see, open and closed.
 */
#include "zportal/zportal.h"

#include <inttypes.h>
#include <stdio.h>

static zprt_status build(zprt_graph *g, uint32_t *door_id)
{
    const zprt_aabb hall = {{-5, 0, 0}, {5, 4, 10}};
    const zprt_aabb pool = {{-5, 0, -10}, {5, 4, 0}};
    const zprt_portal_desc door = {
        .verts = {{-1, 0, 0}, {1, 0, 0}, {1, 2.5f, 0}, {-1, 2.5f, 0}},
        .vert_count = 4, .cell_a = 0, .cell_b = 1, .open = true};
    uint32_t id;
    zprt_status st = zprt_add_cell(g, &hall, &id);
    if (st == ZPRT_OK)
        st = zprt_add_cell(g, &pool, &id);
    if (st == ZPRT_OK)
        st = zprt_add_portal(g, &door, door_id);
    return st;
}

static zprt_status report(const zprt_graph *g, const char *label)
{
    /* Eye at (0, 1.6, 5) looking down -z, 90 degrees wide. */
    const zprt_camera cam = {
        .view_proj = {1, 0, 0, 0, 0, 1.5f, 0, -2.4f,
                      0, 0, -1, 5, 0, 0, -1, 5},
        .eye = {0, 1.6f, 5}, .near_margin = 0.1f,
        .viewport = {-1, -1, 1, 1}};
    zprt_room_vis vis[2];
    uint32_t work[4];
    zprt_result res;
    uint64_t digest = 0;
    const zprt_traversal t = {vis, 2, work, 4, ZPRT_MAX_DEPTH};
    zprt_status st = zprt_traverse(g, &cam, 0, &t, &res);
    if (st == ZPRT_OK)
        st = zprt_digest(vis, 2, &res, &digest);
    if (st != ZPRT_OK)
        return st;
    printf("%s: %" PRIu32 " room(s), digest %016" PRIx64 "\n", label,
           res.visible_count, digest);
    for (uint32_t i = 0; i < 2; i++)
        if (vis[i].visible)
            printf("  room %" PRIu32 " x %.3f..%.3f y %.3f..%.3f\n", i,
                   vis[i].rect.min_x, vis[i].rect.max_x, vis[i].rect.min_y,
                   vis[i].rect.max_y);
    return ZPRT_OK;
}

int main(void)
{
    zprt_graph g;
    zprt_cell cells[2];
    zprt_portal portals[1];
    uint32_t door_id = 0;
    zprt_status st = zprt_graph_init(&g, cells, 2, portals, 1);
    if (st == ZPRT_OK)
        st = build(&g, &door_id);
    if (st == ZPRT_OK)
        st = report(&g, "door open");
    if (st == ZPRT_OK)
        st = zprt_set_portal_open(&g, door_id, false);
    if (st == ZPRT_OK)
        st = report(&g, "door closed");
    if (st != ZPRT_OK)
        fprintf(stderr, "zportal: %s\n", zprt_status_name(st));
    return st != ZPRT_OK;
}
