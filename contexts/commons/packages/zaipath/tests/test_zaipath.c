/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zaipath/zaipath.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint32_t value)
{
    for (unsigned shift = 0; shift < 32; shift += 8) {
        digest ^= (value >> shift) & 255u;
        digest *= UINT64_C(1099511628211);
    }
}

static bool same(struct zap_coord a, struct zap_coord b)
{
    return a.x == b.x && a.y == b.y;
}

static uint32_t route(const struct zap_grid *g, struct zap_coord a, struct zap_coord b)
{
    struct zap_result r;
    struct zap_coord path[64];
    assert(zap_astar(g, a, b, path, 64, &r));
    mix(r.found);
    mix(r.nodes_expanded);
    mix(r.total_cost);
    mix(r.path_len);
    if (!r.found) {
        assert(r.path_len == 0);
        return UINT32_MAX;
    }
    assert(r.path_len && same(path[0], a) && same(path[r.path_len - 1], b));
    uint32_t cost = 0;
    for (uint32_t i = 0; i < r.path_len; ++i) {
        struct zap_coord p = path[i];
        mix(p.x);
        mix(p.y);
        if (!i)
            continue;
        struct zap_coord q = path[i - 1];
        int dx = p.x - q.x, dy = p.y - q.y;
        assert(dx * dx + dy * dy >= 1 && dx * dx + dy * dy <= 2);
        if (dx && dy) {
            assert(g->allow_diagonal);
            assert(g->cost_cells[q.y * g->width + p.x]);
            assert(g->cost_cells[p.y * g->width + q.x]);
        }
        uint8_t weight = g->cost_cells[p.y * g->width + p.x];
        assert(weight);
        cost += (dx && dy ? 14u : 10u) * weight;
    }
    assert(cost == r.total_cost);
    return cost;
}

static void terrain(void)
{
    const uint8_t walls[] = {
        1,1,1,1,1,1,1,
        1,1,0,0,0,1,1,
        1,1,0,1,0,1,1,
        1,1,0,1,0,1,1,
        1,1,1,1,1,1,1
    };
    struct zap_grid g = {7, 5, walls, false};
    struct zap_coord a = {3, 2}, b = {3, 0}, path[35];
    struct zap_result r;
    assert(route(&g, a, b) == 100);
    assert(zap_astar(&g, a, b, path, 35, &r));
    assert(r.path_len == 11 && path[3].x == 2);
    const uint8_t swamp[] = {1,1,1,1,1, 1,10,10,10,1};
    g = (struct zap_grid){5, 2, swamp, false};
    a = (struct zap_coord){0, 1};
    b = (struct zap_coord){4, 1};
    assert(route(&g, a, b) == 60);
    g.allow_diagonal = true;
    assert(route(&g, a, b) == 48);
    assert(route(&g, b, b) == 0);
}

static void corners(void)
{
    uint8_t cells[] = {1,0,0,1};
    struct zap_grid g = {2, 2, cells, true};
    struct zap_coord p[] = {{0,0},{1,1}}, out[2];
    uint32_t n;
    assert(route(&g, p[0], p[1]) == UINT32_MAX);
    assert(!zap_smooth_path(&g, p, 2, out, 2, &n));
    cells[1] = 1;
    assert(route(&g, p[0], p[1]) == 20);
    assert(!zap_smooth_path(&g, p, 2, out, 2, &n));
    cells[2] = 1;
    assert(route(&g, p[0], p[1]) == 14);
}

static void field_check(bool diagonal)
{
    const uint8_t cells[] = {
        2,3,4,1,1,1,7,
        1,0,2,1,0,0,0,
        3,2,1,8,0,1,0,
        1,0,1,1,0,0,0,
        1,1,5,1,1,1,1
    };
    struct zap_grid g = {7, 5, cells, diagonal};
    const struct zap_coord goals[] = {{0,0},{6,0},{0,0},{1,1}};
    uint32_t field[35];
    assert(zap_dijkstra_field(&g, goals, 4, field));
    assert(field[1] == 20 && field[5] == 70);
    assert(route(&g, goals[0], (struct zap_coord){5,2}) == UINT32_MAX);
    for (uint32_t i = 0; i < 35; ++i) {
        mix(field[i]);
        if (!cells[i]) {
            assert(field[i] == UINT32_MAX);
            continue;
        }
        struct zap_coord p = {i % 7, i / 7};
        uint32_t a = route(&g, p, goals[0]), b = route(&g, p, goals[1]);
        assert(field[i] == (a < b ? a : b));
    }
}

static void smoothing(void)
{
    uint8_t cells[] = {1,1,1,1, 1,1,1,1, 1,1,1,1};
    struct zap_grid g = {4, 3, cells, false};
    struct zap_coord steps[] = {{0,0},{1,0},{1,1},{2,1},{2,2},{3,2}}, out[6];
    uint32_t n;
    assert(zap_smooth_path(&g, steps, 6, out, 2, &n));
    assert(n == 2 && same(out[0], steps[0]) && same(out[1], steps[5]));
    cells[5] = 0;
    struct zap_coord bend[] = {{0,0},{1,0},{2,0},{3,0},{3,1},{3,2}};
    assert(!zap_smooth_path(&g, bend, 6, out, 2, &n));
    assert(zap_smooth_path(&g, bend, 6, bend, 6, &n));
    assert(n == 3 && bend[1].x == 3 && bend[1].y == 0);
    assert(same(bend[0], steps[0]) && same(bend[2], steps[5]));
    for (uint32_t i = 0; i < n; ++i) {
        mix(bend[i].x);
        mix(bend[i].y);
    }
}

static void limits(void)
{
    uint8_t cells[4096];
    for (unsigned i = 0; i < 4096; ++i)
        cells[i] = 255;
    struct zap_grid g = {128, 32, cells, true};
    struct zap_coord a = {0,0}, b = {127,31}, path[128];
    struct zap_result r;
    uint32_t field[4096];
    assert(zap_astar(&g, a, b, path, 128, &r));
    assert(r.found && r.path_len == 128 && r.total_cost == (96 * 10 + 31 * 14) * 255);
    assert(zap_dijkstra_field(&g, &b, 1, field) && field[0] == r.total_cost);
    mix(field[0]);
    mix(r.nodes_expanded);
    g.height = 33;
    assert(!zap_dijkstra_field(&g, &b, 1, field));
    g.width = 129;
    g.height = 1;
    assert(!zap_dijkstra_field(&g, &a, 1, field));
}

static void bad_inputs(void)
{
    const uint8_t cells[] = {1,1,0};
    struct zap_grid g = {3, 1, cells, false};
    struct zap_coord a = {0,0}, b = {1,0}, bad = {3,0}, out[3];
    struct zap_result r;
    uint32_t field[3], n;
    assert(!zap_astar(NULL, a, b, out, 3, &r));
    assert(!zap_astar(&g, a, b, NULL, 3, &r));
    assert(!zap_astar(&g, a, b, out, 3, NULL));
    assert(!zap_astar(&g, a, b, out, 1, &r));
    assert(!zap_astar(&g, bad, b, out, 3, &r));
    assert(!zap_astar(&g, a, (struct zap_coord){2,0}, out, 3, &r));
    assert(!zap_dijkstra_field(&g, NULL, 1, field));
    assert(!zap_dijkstra_field(&g, &bad, 1, field));
    assert(!zap_dijkstra_field(&g, &a, 0, field));
    assert(!zap_dijkstra_field(&g, &a, 1, NULL));
    assert(!zap_smooth_path(&g, &bad, 1, out, 3, &n));
    assert(!zap_smooth_path(&g, NULL, 1, out, 3, &n));
    assert(!zap_smooth_path(&g, &a, 0, out, 3, &n));
    assert(!zap_smooth_path(&g, &a, 1, out, 3, NULL));
    g.cost_cells = NULL;
    assert(!zap_smooth_path(&g, &a, 1, out, 3, &n));
}

int main(void)
{
    terrain();
    corners();
    field_check(false);
    field_check(true);
    smoothing();
    limits();
    bad_inputs();
    assert(digest == UINT64_C(0x71dba0e48c9141fd));
    printf("zaipath FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
