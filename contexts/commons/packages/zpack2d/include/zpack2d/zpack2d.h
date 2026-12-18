/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPACK2D_H
#define ZPACK2D_H

#include <stdbool.h>
#include <stdint.h>

struct zp2_rect_in {
    uint32_t id;
    uint16_t w, h;
};

struct zp2_rect_out {
    uint32_t id;
    uint16_t x, y, w, h;
    bool rotated;
    bool packed;
    float u0, v0, u1, v1;
};

struct zp2_cfg {
    uint16_t atlas_w, atlas_h;
    uint16_t padding;
    bool allow_rotate;
};

struct zp2_stats {
    uint32_t packed_count;
    uint32_t failed_count;
    uint64_t used_area;
    uint64_t atlas_area;
    float occupancy;
};

/* 1..512 inputs. Output order matches input order. Dimensions include rotation. */
bool zp2_pack(const struct zp2_cfg *cfg, const struct zp2_rect_in *inputs, uint32_t count,
              struct zp2_rect_out *outputs, struct zp2_stats *out_stats);

bool zp2_verify_disjoint(uint16_t atlas_w, uint16_t atlas_h, uint16_t padding,
                         const struct zp2_rect_out *rects, uint32_t count, bool *out_ok);

/* Minimum area for this skyline policy, then shortest maximum edge. */
bool zp2_min_pow2_atlas(const struct zp2_rect_in *inputs, uint32_t count, uint16_t padding,
                        bool allow_rotate, uint16_t max_dim, uint16_t *out_w, uint16_t *out_h);

#endif
