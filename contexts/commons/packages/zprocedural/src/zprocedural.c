/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zprocedural/zprocedural.h"

#include <string.h>

enum { max_tiles = 8192, max_rooms = 32 };

static bool grid_ok(unsigned w, unsigned h)
{
    return w >= 16 && w <= 128 && h >= 16 && h <= 128 && w * h <= max_tiles;
}

static bool config_ok(const struct zpc_cfg *c, uint32_t cap)
{
    return grid_ok(c->width, c->height) && c->target_rooms >= 2 &&
           c->target_rooms <= max_rooms && c->target_rooms <= cap &&
           c->min_room_dim >= 3 && c->min_room_dim <= c->max_room_dim &&
           c->max_room_dim <= c->width - 2 && c->max_room_dim <= c->height - 2;
}

static unsigned draw(uint64_t *state, unsigned lo, unsigned hi)
{
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return lo + (z ^ (z >> 31)) % (hi - lo + 1);
}

static struct zpc_room room(unsigned x, unsigned y, unsigned w, unsigned h)
{
    return (struct zpc_room){x, y, w, h, x + w / 2, y + h / 2};
}

static bool fits(struct zpc_room r, const struct zpc_room *rooms, unsigned n)
{
    for (unsigned i = 0; i < n; ++i) {
        struct zpc_room p = rooms[i];
        if (r.x <= p.x + p.w && p.x <= r.x + r.w &&
            r.y <= p.y + p.h && p.y <= r.y + r.h)
            return false;
    }
    return true;
}

static unsigned place(const struct zpc_cfg *c, struct zpc_room *rooms, uint64_t *rng)
{
    unsigned n = 0, m = c->min_room_dim;
    for (unsigned k = 0; k < 64u * c->target_rooms && n < c->target_rooms; ++k) {
        unsigned w = draw(rng, m, c->max_room_dim);
        unsigned h = draw(rng, m, c->max_room_dim);
        unsigned x = draw(rng, 1, c->width - w - 1);
        unsigned y = draw(rng, 1, c->height - h - 1);
        struct zpc_room r = room(x, y, w, h);
        if (fits(r, rooms, n))
            rooms[n++] = r;
    }
    /* A central first room can block every feasible second placement. */
    if (n < 2) {
        rooms[0] = room(1, 1, m, m);
        rooms[1] = room(c->width - m - 1, c->height - m - 1, m, m);
        n = fits(rooms[1], rooms, 1) ? 2 : 0;
    }
    return n;
}

static unsigned center(struct zpc_room r, unsigned w)
{
    return r.cy * w + r.cx;
}

static void carve(uint8_t *tiles, int width, struct zpc_room a, struct zpc_room b)
{
    int p = center(a, width), end = center(b, width);
    int bend = a.cy * width + b.cx;
    while (p != end) {
        int step = p % width == b.cx ? width : 1;
        int target = step == width ? end : bend;
        int q = p + (p < target ? step : -step);
        if (tiles[q] == ZPC_TILE_WALL)
            tiles[q] = ZPC_TILE_CORRIDOR;
        if (tiles[p] == ZPC_TILE_FLOOR && tiles[q] == ZPC_TILE_CORRIDOR)
            tiles[p] = ZPC_TILE_DOOR;
        if (tiles[q] == ZPC_TILE_FLOOR && tiles[p] == ZPC_TILE_CORRIDOR)
            tiles[q] = ZPC_TILE_DOOR;
        p = q;
    }
}

static unsigned delta(unsigned a, unsigned b)
{
    return a > b ? a - b : b - a;
}

static void connect_rooms(const struct zpc_cfg *c, uint8_t *tiles,
                          const struct zpc_room *rooms, unsigned n, uint64_t *rng)
{
    bool joined[max_rooms] = {true};
    bool used[max_rooms][max_rooms] = {0};
    for (unsigned edge = 1; edge < n + c->extra_loops; ++edge) {
        unsigned best = UINT16_MAX, a = 0, b = 0;
        for (unsigned i = 0; i < n; ++i) {
            for (unsigned j = i + 1; j < n; ++j) {
                if (used[i][j] || (edge < n && joined[i] == joined[j]))
                    continue;
                unsigned d = delta(rooms[i].cx, rooms[j].cx) +
                             delta(rooms[i].cy, rooms[j].cy);
                if (d < best) {
                    best = d;
                    a = i;
                    b = j;
                }
            }
        }
        if (best == UINT16_MAX)
            break;
        used[a][b] = true;
        joined[a] = joined[b] = true;
        if (draw(rng, 0, 1))
            carve(tiles, c->width, rooms[a], rooms[b]);
        else
            carve(tiles, c->width, rooms[b], rooms[a]);
    }
}

/* Mark on enqueue so each tile occupies at most one queue slot. */
static unsigned bfs(const uint8_t *tiles, unsigned w, unsigned area,
                    unsigned start, uint16_t *dist)
{
    uint16_t queue[max_tiles];
    memset(dist, 0xff, area * sizeof(*dist));
    dist[start] = 0;
    queue[0] = start;
    unsigned tail = 1;
    for (unsigned head = 0; head < tail; ++head) {
        unsigned p = queue[head];
        unsigned next[] = {p - w, p + w, p % w ? p - 1 : area,
                           (p + 1) % w ? p + 1 : area};
        for (unsigned i = 0; i < 4; ++i) {
            unsigned q = next[i];
            if (q < area && tiles[q] != ZPC_TILE_WALL && dist[q] == UINT16_MAX) {
                dist[q] = dist[p] + 1;
                queue[tail++] = q;
            }
        }
    }
    return tail;
}

bool zpc_verify_connected(const uint8_t *tiles, uint16_t width, uint16_t height,
                          bool *out_connected, uint32_t *out_walkable_count)
{
    if (!tiles || !out_connected || !out_walkable_count || !grid_ok(width, height))
        return false;
    unsigned area = width * height, first = area, count = 0;
    for (unsigned i = 0; i < area; ++i) {
        if (tiles[i] != ZPC_TILE_WALL) {
            if (!count)
                first = i;
            ++count;
        }
    }
    uint16_t dist[max_tiles];
    *out_walkable_count = count;
    *out_connected = count && bfs(tiles, width, area, first, dist) == count;
    return true;
}

static bool endpoints(uint8_t *tiles, unsigned w, unsigned area,
                      const struct zpc_room *rooms, struct zpc_result *r)
{
    uint16_t dist[max_tiles];
    for (unsigned i = 0; i + 1 < r->room_count; ++i) {
        unsigned reached = bfs(tiles, w, area, center(rooms[i], w), dist);
        if (reached != r->floor_tiles)
            return false;
        for (unsigned j = i + 1; j < r->room_count; ++j) {
            unsigned d = dist[center(rooms[j], w)];
            if (d > r->spawn_to_exit_steps) {
                r->spawn_room = i;
                r->exit_room = j;
                r->spawn_to_exit_steps = d;
            }
        }
    }
    tiles[center(rooms[r->spawn_room], w)] = ZPC_TILE_SPAWN;
    tiles[center(rooms[r->exit_room], w)] = ZPC_TILE_EXIT;
    return true;
}

bool zpc_generate_dungeon(const struct zpc_cfg *cfg, uint8_t *out_tiles,
                          struct zpc_room *out_rooms, uint32_t room_cap,
                          struct zpc_result *out_res)
{
    if (!cfg || !out_tiles || !out_rooms || !out_res || !config_ok(cfg, room_cap))
        return false;
    uint64_t rng = cfg->seed;
    struct zpc_result r = {.room_count = place(cfg, out_rooms, &rng)};
    if (r.room_count < 2)
        return false;
    unsigned w = cfg->width, area = w * cfg->height;
    memset(out_tiles, ZPC_TILE_WALL, area);
    for (unsigned i = 0; i < r.room_count; ++i) {
        struct zpc_room p = out_rooms[i];
        for (unsigned y = p.y; y < p.y + p.h; ++y)
            memset(out_tiles + y * w + p.x, ZPC_TILE_FLOOR, p.w);
    }
    connect_rooms(cfg, out_tiles, out_rooms, r.room_count, &rng);
    for (unsigned i = 0; i < area; ++i) {
        r.floor_tiles += out_tiles[i] != ZPC_TILE_WALL;
        r.door_count += out_tiles[i] == ZPC_TILE_DOOR;
    }
    if (!endpoints(out_tiles, w, area, out_rooms, &r))
        return false;
    r.layout_digest = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < area; ++i)
        r.layout_digest = (r.layout_digest ^ out_tiles[i]) * UINT64_C(1099511628211);
    *out_res = r;
    return true;
}
