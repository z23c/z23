/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znb_internal.h"

static uint32_t node_base(const znb_cache *c, int x, int y)
{
    return (uint32_t)((y * c->config.tiles_x + x) * ZNVM_POLYS);
}

static void add_pairs(znb_cache *c, int x, int y, int dir, unsigned group)
{
    struct znavgraph_graph *g = c->graph;
    int nx = x + znb_dx[dir], ny = y + znb_dy[dir];
    if (!znb_inside(c, nx, ny))
        return;
    c->edge_base[znb_slot(x, y)][group] = (uint32_t)g->edge_count;
    uint32_t a = node_base(c, x, y), b = node_base(c, nx, ny);
    for (uint32_t i = 0; i < ZNVM_POLYS; ++i) {
        uint32_t first = dir ? 0 : i + 1;
        for (uint32_t j = first; j < ZNVM_POLYS; ++j) {
            uint32_t forward, reverse;
            double cost = dir ? ZNVM_SIDE : 1;
            znavgraph_add_edge_pair(g, a + i, b + j, cost, &forward, &reverse);
            znavgraph_set_edge_blocked(g, forward, true);
            znavgraph_set_edge_blocked(g, reverse, true);
        }
    }
}

void znb_graph_init(znb_cache *c)
{
    for (int y = 0; y < c->config.tiles_y; ++y) {
        for (int x = 0; x < c->config.tiles_x; ++x) {
            struct znavgraph_point p = {(x + 0.5) * ZNVM_SIDE, (y + 0.5) * ZNVM_SIDE, 0};
            for (int i = 0; i < ZNVM_POLYS; ++i) {
                uint32_t id;
                znavgraph_add_node(c->graph, p, node_base(c, x, y) / ZNVM_POLYS, &id);
                znavgraph_set_node_traversable(c->graph, id, false);
            }
        }
    }
    for (int y = 0; y < c->config.tiles_y; ++y) {
        for (int x = 0; x < c->config.tiles_x; ++x) {
            add_pairs(c, x, y, 0, 0);
            add_pairs(c, x, y, ZNB_EAST, 1);
            add_pairs(c, x, y, ZNB_NORTH, 2);
        }
    }
}

static void sync_pairs(znb_cache *c, int x, int y, int dir, unsigned group)
{
    if (!znb_inside(c, x, y) || !znb_inside(c, x + znb_dx[dir], y + znb_dy[dir]))
        return;
    size_t slot = znb_slot(x, y);
    uint32_t edge = c->edge_base[slot][group];
    for (unsigned i = 0; i < ZNVM_POLYS; ++i) {
        unsigned first = dir ? 0 : i + 1;
        for (unsigned j = first; j < ZNVM_POLYS; ++j) {
            bool blocked = !(c->mesh->links[slot * ZNVM_POLYS + i][dir] & (1u << j));
            znavgraph_set_edge_blocked(c->graph, edge++, blocked);
            znavgraph_set_edge_blocked(c->graph, edge++, blocked);
        }
    }
}

void znb_graph_sync(znb_cache *c, int x, int y)
{
    size_t count = c->mesh->tiles[znb_slot(x, y)].count;
    uint32_t base = node_base(c, x, y);
    for (unsigned i = 0; i < ZNVM_POLYS; ++i)
        znavgraph_set_node_traversable(c->graph, base + i, i < count);

    sync_pairs(c, x, y, 0, 0);
    sync_pairs(c, x, y, ZNB_EAST, 1);
    sync_pairs(c, x - 1, y, ZNB_EAST, 1);
    sync_pairs(c, x, y, ZNB_NORTH, 2);
    sync_pairs(c, x, y - 1, ZNB_NORTH, 2);
}
