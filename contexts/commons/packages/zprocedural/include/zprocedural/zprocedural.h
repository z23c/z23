/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPROCEDURAL_H
#define ZPROCEDURAL_H

#include <stdint.h>

enum zpc_tile {
    ZPC_TILE_WALL = 0, ZPC_TILE_FLOOR = 1, ZPC_TILE_CORRIDOR = 2,
    ZPC_TILE_DOOR = 3, ZPC_TILE_SPAWN = 4, ZPC_TILE_EXIT = 5
};

struct zpc_room {
    uint16_t x, y, w, h;
    uint16_t cx, cy;
};

struct zpc_cfg {
    uint64_t seed;
    uint16_t width, height; /* 16..128, area up to 8192 */
    uint16_t target_rooms; /* 2..32 */
    uint16_t min_room_dim, max_room_dim;
    uint16_t extra_loops;
};

struct zpc_result {
    uint32_t room_count;
    uint32_t floor_tiles; /* All walkable tiles */
    uint32_t door_count;
    uint16_t spawn_room;
    uint16_t exit_room;
    uint32_t spawn_to_exit_steps;
    uint64_t layout_digest;
};

/* Row-major tiles and room_cap room records. */
bool zpc_generate_dungeon(const struct zpc_cfg *cfg, uint8_t *out_tiles,
                          struct zpc_room *out_rooms, uint32_t room_cap,
                          struct zpc_result *out_res);

bool zpc_verify_connected(const uint8_t *tiles, uint16_t width, uint16_t height,
                          bool *out_connected, uint32_t *out_walkable_count);

#endif
