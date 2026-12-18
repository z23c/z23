/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef ZASSET_H
#define ZASSET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZASSET_OK = 0,
    ZASSET_ERR_ARG = -1,
    ZASSET_ERR_FULL = -2,
    ZASSET_ERR_STATE = -3,
    ZASSET_ERR_OVERFLOW = -4,
    ZASSET_ERR_SUPPORT = -5,
    ZASSET_ERR_BOUNDS = -6,
    ZASSET_ERR_OCCUPIED = -7,
    ZASSET_ERR_PINNED = -8,
    ZASSET_ERR_PREREQ = -9,
    ZASSET_ERR_CYCLE = -10
};

enum { ZASSET_SLOT_MAX = 64, ZQUEST_MAX = 64 };

struct zasset_qoi_info {
    uint32_t width;
    uint32_t height;
    uint8_t channels;
    uint8_t colorspace;
};

/* Encode RGBA/RGB into Quite OK Image. On failure *out_len is unchanged. */
int zasset_qoi_encode(const uint8_t *pixels, uint32_t width, uint32_t height,
                      uint8_t channels, uint8_t colorspace, uint8_t *out,
                      size_t out_cap, size_t *out_len);

/* Decode QOI. On failure *info is left untouched. */
int zasset_qoi_decode(const uint8_t *in, size_t in_len, uint8_t *out,
                      size_t out_cap, struct zasset_qoi_info *info);

uint64_t zasset_fnv1a64(const void *data, size_t len);
uint64_t zasset_tag64(const void *data, size_t len);

struct zasset_slot {
    uint64_t hash;
    uint64_t tag;
    uint64_t deps;
    uint32_t size;
    uint32_t refs;
    uint32_t stamp;
    uint8_t used;
    uint8_t pinned;
};

struct zasset_store {
    struct zasset_slot *slots;
    uint8_t *arena;
    uint32_t cap;
    uint32_t stride;
    uint32_t clock;
    uint64_t budget;
    uint64_t used_bytes;
};

int zasset_store_init(struct zasset_store *store, struct zasset_slot *slots,
                      uint32_t cap, uint8_t *arena, uint32_t stride,
                      size_t arena_bytes, uint64_t budget);

int zasset_put(struct zasset_store *store, const void *bytes, uint32_t size,
               uint32_t *out_id);
int zasset_acquire(struct zasset_store *store, uint32_t id);
int zasset_release(struct zasset_store *store, uint32_t id);
int zasset_pin(struct zasset_store *store, uint32_t id);
int zasset_unpin(struct zasset_store *store, uint32_t id);
int zasset_depend(struct zasset_store *store, uint32_t from, uint32_t to);
int zasset_undepend(struct zasset_store *store, uint32_t from, uint32_t to);
int zasset_unload(struct zasset_store *store, uint32_t id);
int zasset_find(const struct zasset_store *store, const void *bytes,
                uint32_t size, uint32_t *out_id);
const uint8_t *zasset_get(struct zasset_store *store, uint32_t id,
                          uint32_t *out_size);

struct zquest_objective {
    uint32_t target_count;
    uint32_t current_count;
    uint64_t prereq_mask;
    uint32_t xp_reward;
    uint8_t complete;
};

struct zquest_log {
    struct zquest_objective obj[ZQUEST_MAX];
    uint32_t count;
    uint64_t xp;
};

int zquest_init(struct zquest_log *log);
int zquest_add(struct zquest_log *log, uint32_t target_count,
               uint64_t prereq_mask, uint32_t xp_reward, uint32_t *out_id);
int zquest_advance(struct zquest_log *log, uint32_t id, uint32_t delta);

struct zbuild_grid {
    uint8_t *cells;
    uint16_t w;
    uint16_t h;
    uint16_t d;
    uint32_t cap;
};

int zbuild_init(struct zbuild_grid *grid, uint8_t *cells, uint32_t cells_len,
                uint16_t w, uint16_t h, uint16_t d);
int zbuild_can_place(const struct zbuild_grid *grid, uint16_t x, uint16_t y,
                     uint16_t z);
int zbuild_place(struct zbuild_grid *grid, uint16_t x, uint16_t y, uint16_t z,
                 uint8_t piece);
int zbuild_remove(struct zbuild_grid *grid, uint16_t x, uint16_t y, uint16_t z);
int zbuild_count_unsupported(const struct zbuild_grid *grid, uint32_t *queue,
                             uint32_t queue_cap, uint8_t *seen, uint32_t seen_len,
                             uint32_t *out_count);
uint64_t zbuild_checksum(const struct zbuild_grid *grid);

#ifdef __cplusplus
}
#endif

#endif
