/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zprocedural/zprocedural.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const struct zpc_cfg cfg = {260, 64, 32, 14, 3, 9, 3};
    uint8_t tiles[64 * 32];
    struct zpc_room rooms[14];
    struct zpc_result result;
    bool connected;
    uint32_t count;
    if (!zpc_generate_dungeon(&cfg, tiles, rooms, 14, &result) ||
        !zpc_verify_connected(tiles, cfg.width, cfg.height, &connected, &count) ||
        !connected || count != result.floor_tiles) {
        fputs("Dungeon generation or connectivity check failed\n", stderr);
        return 1;
    }
    for (unsigned y = 0; y < cfg.height; ++y) {
        for (unsigned x = 0; x < cfg.width; ++x)
            putchar("#.:+SE"[tiles[y * cfg.width + x]]);
        putchar('\n');
    }
    printf("rooms=%" PRIu32 " doors=%" PRIu32 " walkable=%" PRIu32
           " steps=%" PRIu32 " digest=%016" PRIx64 "\n",
           result.room_count, result.door_count, count,
           result.spawn_to_exit_steps, result.layout_digest);
    return 0;
}
