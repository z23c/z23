/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zworldgen — deterministic terrain, procgen layout, world sectors,
 * and a cache-local particle pool. Strict ISO C23. The caller owns
 * every array. This package does not allocate.
 */
#ifndef ZWORLDGEN_H
#define ZWORLDGEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zterrain_biome {
    ZTERRAIN_WATER = 0,
    ZTERRAIN_BEACH = 1,
    ZTERRAIN_GRASS = 2,
    ZTERRAIN_FOREST = 3,
    ZTERRAIN_ROCK = 4,
    ZTERRAIN_SNOW = 5
};

enum {
    ZTERRAIN_SIZE_MIN = 2,
    ZTERRAIN_SIZE_MAX = 128,
    ZTERRAIN_OCTAVES_MIN = 1,
    ZTERRAIN_OCTAVES_MAX = 8
};

/* Vertex grid, row-major, size*size int16 heights.
 * Chunk (chunk_x, chunk_y) and (chunk_x+1, chunk_y) share the edge
 * vertices bit-for-bit. Pure integer value/gradient noise; no libm trig.
 * False when size, octaves, or the destination is unusable. */
bool zterrain_generate_chunk(uint32_t seed, int32_t chunk_x, int32_t chunk_y,
                             int32_t size, int32_t octaves, int16_t *out_heights);

enum zterrain_biome zterrain_biome_at(int16_t height);

/* NUL-terminated JSON object summarizing one generated chunk.
 * Returns bytes written excluding the NUL, or 0 when the buffer or
 * the grid is unusable (buffer left unchanged on failure). */
size_t zterrain_chunk_summary(uint32_t seed, int32_t chunk_x, int32_t chunk_y,
                              int32_t size, int32_t octaves,
                              const int16_t *heights, char *buf, size_t cap);

/* One sector is ZWORLD_SECTOR_UNITS along each axis. local_* is kept
 * in [0, sector) after a successful normalize. */
enum { ZWORLD_SECTOR_UNITS = 1024 };

struct zworld_pos {
    int32_t sector_x, sector_y, sector_z;
    float local_x, local_y, local_z;
};

/* Fold local offsets into sectors. False on NULL, non-finite locals,
 * or a sector that would leave int32 range. */
bool zworld_pos_normalize(struct zworld_pos *p);

/* Relative delta a - b in sector units, after normalizing copies.
 * Exact for nearby sectors, including sector indices around 1e6,
 * because the sector difference is formed in integer arithmetic. */
bool zworld_pos_delta(const struct zworld_pos *a, const struct zworld_pos *b,
                      float *out_dx, float *out_dy, float *out_dz);

struct zprocgen_rect {
    int32_t x, y, w, h;
};

struct zprocgen_layout_out {
    struct zprocgen_rect *rooms;
    uint32_t room_cap;
    uint32_t room_count;
    struct zprocgen_rect *roads;
    uint32_t road_cap;
    uint32_t road_count;
};

/* Axis-aligned rooms inside width*height, plus corridor rects that
 * connect room centers on a deterministic grid. Rooms do not overlap.
 * False on NULL, non-positive or oversized bounds, or short caps. */
bool zprocgen_layout_generate(uint32_t seed, int32_t width, int32_t height,
                              struct zprocgen_layout_out *out);

struct zparticle_soa {
    float *pos_x, *pos_y, *pos_z;
    float *vel_x, *vel_y, *vel_z;
    float *life_ms, *max_life_ms;
    uint8_t *kind;
    uint32_t *rgba;
    uint32_t capacity;
    uint32_t count;
};

/* Record caller storage and set count to 0. False when any channel
 * is NULL or capacity is 0. */
bool zparticle_bind(struct zparticle_soa *pool);

/* O(1) append. False when full, unbound, non-finite, or life is not positive. */
bool zparticle_spawn(struct zparticle_soa *pool, float px, float py, float pz,
                     float vx, float vy, float vz, float life_ms,
                     float max_life_ms, uint8_t kind, uint32_t rgba);

/* Integrate gravity (units/s^2) and linear drag for dt_ms milliseconds.
 * Expired and non-finite particles are swap-and-popped. *expired receives
 * the removal count. False (no write) when arguments are non-finite or NULL. */
bool zparticle_step(struct zparticle_soa *pool, float dt_ms, float gravity,
                    float drag, uint32_t *expired);

#ifdef __cplusplus
}
#endif

#endif /* ZWORLDGEN_H */
