/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zprocedural/zprocedural.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

struct map {
    uint8_t tiles[8192];
    struct zpc_room rooms[32];
    struct zpc_result r;
};

static bool generate(struct zpc_cfg c, struct map *m)
{
    return zpc_generate_dungeon(&c, m->tiles, m->rooms, 32, &m->r);
}

static unsigned center(const struct map *m, unsigned w, unsigned i)
{
    return m->rooms[i].cy * w + m->rooms[i].cx;
}

/* Independent search on maps whose border has already been checked. */
static void distances(const uint8_t *tiles, int w, int start, int *dist)
{
    int queue[8192], tail = 1;
    for (int i = 0; i < 8192; ++i)
        dist[i] = -1;
    queue[0] = start;
    dist[start] = 0;
    const int steps[] = {1, -1, w, -w};
    for (int i = 0; i < tail; ++i) {
        int p = queue[i];
        for (int k = 0; k < 4; ++k) {
            int q = p + steps[k];
            if (tiles[q] && dist[q] < 0) {
                queue[tail++] = q;
                dist[q] = dist[p] + 1;
            }
        }
    }
}

static void check_pair(const struct map *m, unsigned w)
{
    struct zpc_result r = m->r;
    assert(r.spawn_room < r.room_count && r.exit_room < r.room_count);
    assert(r.spawn_room != r.exit_room && r.spawn_to_exit_steps > 0);
    unsigned exit_pos = center(m, w, r.exit_room);
    assert(m->tiles[center(m, w, r.spawn_room)] == ZPC_TILE_SPAWN);
    assert(m->tiles[exit_pos] == ZPC_TILE_EXIT);
    int dist[8192];
    for (unsigned i = 0; i < r.room_count; ++i) {
        distances(m->tiles, w, center(m, w, i), dist);
        if (i == r.spawn_room)
            assert(dist[exit_pos] == (int)r.spawn_to_exit_steps);
        for (unsigned j = i + 1; j < r.room_count; ++j) {
            int d = dist[center(m, w, j)];
            assert(d > 0 && d <= (int)r.spawn_to_exit_steps);
        }
    }
}

static void check_rooms(const struct map *m, struct zpc_cfg c)
{
    assert(m->r.room_count >= 2 && m->r.room_count <= c.target_rooms);
    for (unsigned i = 0; i < m->r.room_count; ++i) {
        struct zpc_room a = m->rooms[i];
        assert(a.x && a.x + a.w < c.width);
        assert(a.y && a.y + a.h < c.height);
        assert(a.w >= c.min_room_dim && a.w <= c.max_room_dim);
        assert(a.h >= c.min_room_dim && a.h <= c.max_room_dim);
        assert(a.cx == a.x + a.w / 2 && a.cy == a.y + a.h / 2);
        for (unsigned j = 0; j < i; ++j) {
            struct zpc_room b = m->rooms[j];
            bool x_gap = a.x + a.w < b.x || b.x + b.w < a.x;
            bool y_gap = a.y + a.h < b.y || b.y + b.h < a.y;
            assert(x_gap || y_gap);
        }
    }
}

static void check_tiles(const struct map *m, struct zpc_cfg c)
{
    unsigned w = c.width, area = w * c.height;
    unsigned counts[6] = {0};
    uint64_t digest = UINT64_C(0xcbf29ce484222325);
    for (unsigned i = 0; i < area; ++i) {
        uint8_t t = m->tiles[i];
        assert(t <= ZPC_TILE_EXIT);
        if (i < w || i >= area - w || i % w == 0 || i % w == w - 1)
            assert(t == ZPC_TILE_WALL);
        if (t == ZPC_TILE_DOOR)
            assert(m->tiles[i - 1] == ZPC_TILE_CORRIDOR ||
                   m->tiles[i + 1] == ZPC_TILE_CORRIDOR ||
                   m->tiles[i - w] == ZPC_TILE_CORRIDOR ||
                   m->tiles[i + w] == ZPC_TILE_CORRIDOR);
        ++counts[t];
        digest = (digest ^ t) * UINT64_C(0x100000001b3);
    }
    assert(counts[ZPC_TILE_SPAWN] == 1 && counts[ZPC_TILE_EXIT] == 1);
    assert(counts[ZPC_TILE_DOOR] == m->r.door_count && m->r.door_count >= 2);
    assert(digest == m->r.layout_digest);
    bool connected;
    uint32_t count;
    assert(zpc_verify_connected(m->tiles, w, c.height, &connected, &count));
    assert(connected && count == m->r.floor_tiles);
    assert(count == area - counts[ZPC_TILE_WALL]);
}

static void check_seeds(void)
{
    struct map a, b;
    struct zpc_cfg c = {0, 64, 32, 14, 3, 9, 3};
    for (c.seed = 260; c.seed < 280; ++c.seed) {
        assert(generate(c, &a));
        check_rooms(&a, c);
        check_tiles(&a, c);
        check_pair(&a, c.width);
        if (c.seed == 260)
            assert(a.r.layout_digest == UINT64_C(0xc7f51f5b143d3f5f));
        assert(generate(c, &b));
        assert(memcmp(a.tiles, b.tiles, c.width * c.height) == 0);
        assert(a.r.layout_digest == b.r.layout_digest);
        printf("%" PRIu64 " %016" PRIx64 "\n", c.seed, a.r.layout_digest);
    }
}

static void check_limits(void)
{
    struct map m;
    struct zpc_cfg c = {0, 128, 64, 32, 3, 6, 0};
    assert(generate(c, &m));
    assert(m.r.room_count == 32);
    check_tiles(&m, c);
    uint32_t tree = m.r.floor_tiles;
    c.extra_loops = UINT16_MAX;
    assert(generate(c, &m));
    assert(m.r.floor_tiles > tree);
    check_tiles(&m, c);
    check_pair(&m, c.width);
    c = (struct zpc_cfg){UINT64_MAX, 16, 16, 2, 6, 14, 0};
    assert(generate(c, &m));
    check_rooms(&m, c);
    check_tiles(&m, c);
    check_pair(&m, c.width);
}

static void check_invalid(void)
{
    struct map m;
    const struct zpc_cfg bad[] = {
        {0, 15, 32, 4, 3, 5, 0}, {0, 32, 129, 4, 3, 5, 0},
        {0, 128, 65, 4, 3, 5, 0}, {0, 32, 32, 1, 3, 5, 0},
        {0, 32, 32, 33, 3, 5, 0}, {0, 32, 32, 4, 2, 5, 0},
        {0, 32, 32, 4, 6, 5, 0}, {0, 32, 32, 4, 3, 31, 0},
        {0, 16, 16, 2, 7, 7, 0}
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        assert(!generate(bad[i], &m));
    struct zpc_cfg c = {0, 32, 32, 4, 3, 5, 0};
    assert(!zpc_generate_dungeon(&c, m.tiles, m.rooms, 3, &m.r));
    assert(!zpc_generate_dungeon(NULL, m.tiles, m.rooms, 32, &m.r));
    assert(!zpc_generate_dungeon(&c, NULL, m.rooms, 32, &m.r));
    assert(!zpc_generate_dungeon(&c, m.tiles, NULL, 32, &m.r));
    assert(!zpc_generate_dungeon(&c, m.tiles, m.rooms, 32, NULL));
}

static void check_verifier(void)
{
    uint8_t t[8192] = {0};
    bool ok;
    uint32_t count;
    assert(!zpc_verify_connected(NULL, 16, 16, &ok, &count));
    assert(!zpc_verify_connected(t, 128, 128, &ok, &count));
    assert(!zpc_verify_connected(t, 16, 16, NULL, &count));
    assert(!zpc_verify_connected(t, 16, 16, &ok, NULL));
    assert(zpc_verify_connected(t, 16, 16, &ok, &count));
    assert(!ok && count == 0);
    t[15] = t[16] = 255;
    assert(zpc_verify_connected(t, 16, 16, &ok, &count));
    assert(!ok && count == 2);
    memset(t, 255, sizeof(t));
    assert(zpc_verify_connected(t, 64, 128, &ok, &count));
    assert(ok && count == 8192);
}

int main(void)
{
    check_invalid();
    check_verifier();
    check_limits();
    check_seeds();
    return 0;
}
