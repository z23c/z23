/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znb_internal.h"

const int znb_dx[5] = {0, 1, -1, 0, 0};
const int znb_dy[5] = {0, 0, 0, 1, -1};
const int znb_reverse[5] = {0, ZNB_WEST, ZNB_EAST, ZNB_SOUTH, ZNB_NORTH};

typedef struct { int x0, y0, x1, y1; } rect;

static int row_end(const znb_candidate *c, const bool used[ZNVM_SIDE][ZNVM_SIDE],
                   int x0, int y, int limit, int start_y, double climb)
{
    int x = x0;
    for (; x < limit && !used[y][x]; ++x) {
        double floor = c->heights[y][x];
        if (!isfinite(floor))
            break;
        if (x > x0 && !znb_step(floor, c->heights[y][x - 1], climb))
            break;
        if (y > start_y && !znb_step(floor, c->heights[y - 1][x], climb))
            break;
    }
    return x;
}

static rect largest(const znb_candidate *c, const bool used[ZNVM_SIDE][ZNVM_SIDE],
                    int x, int y, double climb)
{
    rect best = {x, y, x + 1, y + 1};
    int area = 1, end = ZNVM_SIDE;
    for (int row = y; row < ZNVM_SIDE; ++row) {
        end = row_end(c, used, x, row, end, y, climb);
        if (end == x)
            break;
        int next = (end - x) * (row - y + 1);
        if (next > area) {
            area = next;
            best = (rect){x, y, end, row + 1};
        }
    }
    return best;
}

static void emit(znvm_tile *t, rect r)
{
    int ox = t->tx * ZNVM_SIDE, oy = t->ty * ZNVM_SIDE;
    znvm_polygon *p = &t->poly[t->count++];
    p->count = 4;
    p->v[0] = (znvm_vec){ox + r.x0, oy + r.y0};
    p->v[1] = (znvm_vec){ox + r.x1, oy + r.y0};
    p->v[2] = (znvm_vec){ox + r.x1, oy + r.y1};
    p->v[3] = (znvm_vec){ox + r.x0, oy + r.y1};
}

znb_status znb_rectangles(znb_candidate *c, double climb)
{
    bool used[ZNVM_SIDE][ZNVM_SIDE] = {0};
    for (int y = 0; y < ZNVM_SIDE; ++y) {
        for (int x = 0; x < ZNVM_SIDE; ++x) {
            if (used[y][x] || !isfinite(c->heights[y][x]))
                continue;
            if (c->tile.count == ZNVM_POLYS)
                return ZNB_NO_SPACE;
            rect r = largest(c, used, x, y, climb);
            for (int row = r.y0; row < r.y1; ++row)
                for (int col = r.x0; col < r.x1; ++col)
                    used[row][col] = true;
            emit(&c->tile, r);
        }
    }
    return ZNB_OK;
}

static rect local(const znvm_tile *t, size_t polygon)
{
    const znvm_vec *v = t->poly[polygon].v;
    int ox = t->tx * ZNVM_SIDE, oy = t->ty * ZNVM_SIDE;
    return (rect){(int)v[0].x - ox, (int)v[0].y - oy,
                  (int)v[2].x - ox, (int)v[2].y - oy};
}

static bool vertical_step(const znb_candidate *c, rect left, rect right, double climb)
{
    for (int y = (int)fmax(left.y0, right.y0); y < (int)fmin(left.y1, right.y1); ++y)
        if (!znb_step(c->heights[y][left.x1 - 1], c->heights[y][right.x0], climb))
            return false;
    return true;
}

static bool horizontal_step(const znb_candidate *c, rect low, rect high, double climb)
{
    for (int x = (int)fmax(low.x0, high.x0); x < (int)fmin(low.x1, high.x1); ++x)
        if (!znb_step(c->heights[low.y1 - 1][x], c->heights[high.y0][x], climb))
            return false;
    return true;
}

static bool interior(const znb_candidate *c, size_t i, size_t j, double climb)
{
    rect a = local(&c->tile, i), b = local(&c->tile, j);
    if (a.x1 == b.x0)
        return vertical_step(c, a, b, climb);
    if (b.x1 == a.x0)
        return vertical_step(c, b, a, climb);
    if (a.y1 == b.y0)
        return horizontal_step(c, a, b, climb);
    return horizontal_step(c, b, a, climb);
}

static bool boundary(const znb_cache *cache, const znvm_tile *a, const znvm_tile *b,
                     size_t i, size_t j, int dir)
{
    rect r = local(a, i), s = local(b, j);
    bool yz = dir == ZNB_EAST || dir == ZNB_WEST;
    int lo = (int)(yz ? fmax(r.y0, s.y0) : fmax(r.x0, s.x0));
    int hi = (int)(yz ? fmin(r.y1, s.y1) : fmin(r.x1, s.x1));
    const double *one = cache->border[znb_slot(a->tx, a->ty)][dir - 1];
    const double *two = cache->border[znb_slot(b->tx, b->ty)][znb_reverse[dir] - 1];
    for (int k = lo; k < hi; ++k)
        if (!znb_step(one[k], two[k], cache->config.max_climb_m))
            return false;
    return true;
}

static void constrain(znb_cache *cache, const znb_candidate *c, size_t slot, int dir)
{
    int tx = c->tile.tx + znb_dx[dir], ty = c->tile.ty + znb_dy[dir];
    if (!znb_inside(cache, tx, ty))
        return;
    size_t neighbor = znb_slot(tx, ty);
    znvm_mesh *m = cache->mesh;
    for (size_t i = 0; i < c->tile.count; ++i) {
        uint8_t *links = m->links[slot * ZNVM_POLYS + i];
        for (size_t j = 0; j < m->tiles[neighbor].count; ++j) {
            if (!(links[dir] & (1u << j)))
                continue;
            bool allowed = dir ? boundary(cache, &c->tile, &m->tiles[neighbor], i, j, dir)
                : interior(c, i, j, cache->config.max_climb_m);
            if (!allowed) {
                links[dir] &= (uint8_t)~(1u << j);
                m->links[neighbor * ZNVM_POLYS + j][znb_reverse[dir]] &= (uint8_t)~(1u << i);
            }
        }
    }
}

static bool same_rectangles(const znvm_tile *a, const znvm_tile *b)
{
    if (a->count != b->count)
        return false;
    for (size_t i = 0; i < a->count; ++i) {
        rect one = local(a, i), two = local(b, i);
        if (one.x0 != two.x0 || one.y0 != two.y0 || one.x1 != two.x1 || one.y1 != two.y1)
            return false;
    }
    return true;
}

static znb_status replace_tile(znvm_mesh *mesh, size_t slot, const znvm_tile *tile)
{
    znvm_tile previous = mesh->tiles[slot];
    uint8_t links[ZNVM_NODES][5];
    /* Detach clears incident links in both directions. Keep the exact links
     * so rejection restores the old climb constraints as well as the tile. */
    if (previous.count) {
        memcpy(links, mesh->links, sizeof links);
        if (znvm_detach(mesh, tile->tx, tile->ty) != ZNVM_OK)
            return ZNB_INVALID;
    }
    if (tile->count && znvm_attach(mesh, tile) != ZNVM_OK) {
        if (previous.count) {
            mesh->tiles[slot] = previous;
            memcpy(mesh->links, links, sizeof links);
        }
        return ZNB_INVALID;
    }
    memset(&mesh->centers[slot * ZNVM_POLYS + tile->count], 0,
           (ZNVM_POLYS - tile->count) * sizeof mesh->centers[0]);
    return ZNB_OK;
}

znb_status znb_install(znb_cache *cache, const znb_candidate *candidate)
{
    const znvm_tile *t = &candidate->tile;
    size_t slot = znb_slot(t->tx, t->ty);
    bool changed = !same_rectangles(t, &cache->mesh->tiles[slot]);
    uint64_t generation = znavgraph_generation(cache->graph);
    znb_status status = replace_tile(cache->mesh, slot, t);
    if (status != ZNB_OK)
        return status;
    if (t->count) {
        for (int i = 0; i < ZNVM_SIDE; ++i) {
            cache->border[slot][ZNB_EAST - 1][i] = candidate->heights[i][ZNVM_SIDE - 1];
            cache->border[slot][ZNB_WEST - 1][i] = candidate->heights[i][0];
            cache->border[slot][ZNB_NORTH - 1][i] = candidate->heights[ZNVM_SIDE - 1][i];
            cache->border[slot][ZNB_SOUTH - 1][i] = candidate->heights[0][i];
        }
        for (int dir = 0; dir < 5; ++dir)
            constrain(cache, candidate, slot, dir);
    } else
        memset(cache->border[slot], 0, sizeof cache->border[slot]);
    znb_graph_sync(cache, t->tx, t->ty);
    /* Polygon IDs can acquire new footprints even with identical graph links. */
    if (changed && generation == znavgraph_generation(cache->graph))
        ++cache->graph->generation;
    zcell_flush(&cache->cells, (zcell_coord){t->tx, t->ty, 0});
    return ZNB_OK;
}
