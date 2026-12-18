/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFONTATLAS_H
#define ZFONTATLAS_H

#include <stdint.h>

enum {
    ZFA_OK = 0,
    ZFA_ERR_NULL = 1,
    ZFA_ERR_RANGE = 2,
    ZFA_ERR_OVERFLOW = 3,
    ZFA_ERR_NOSPACE = 4,
    ZFA_ERR_STATE = 5
};

enum {
    ZFA_ALIGN_LEFT = 0,
    ZFA_ALIGN_CENTER = 1,
    ZFA_ALIGN_RIGHT = 2
};

enum { ZFA_REPLACEMENT_CP = 0xFFFDu };

/* Signed distance is sampled at pixel centers. Negative is inside coverage
 * that meets the threshold. spread is the pixel radius that maps to 0 and
 * 255. The contour sits at byte 128. Scratch and dist must not overlap the
 * coverage buffer. The byte buffer may be the coverage buffer. */
uint32_t zfa_sdf_scratch_doubles(uint32_t w, uint32_t h);
uint32_t zfa_sdf_scratch_ints(uint32_t w, uint32_t h);

int zfa_sdf_map(const uint8_t *src, uint32_t w, uint32_t h,
                uint32_t threshold, double spread,
                double *dist, uint8_t *sdf,
                double *scratch, uint32_t scratch_doubles,
                int *ivals, uint32_t ival_count);

typedef struct {
    uint32_t id, w, h;
} zfa_sprite;

typedef struct {
    uint32_t id, x, y, w, h;
} zfa_rect;

typedef struct {
    uint32_t x, y, w;
} zfa_sky_node;

typedef struct {
    uint32_t placed;
    double occupancy;
} zfa_pack_info;

/* Bottom-left skyline. pad is the gutter reserved on the right and bottom
 * of each sprite. node_cap must be at least count + 1 when count > 0.
 * Occupancy is content area divided by atlas area. */
int zfa_skyline_pack(uint32_t atlas_w, uint32_t atlas_h, uint32_t pad,
                     const zfa_sprite *in, uint32_t count,
                     zfa_rect *out, zfa_sky_node *nodes, uint32_t node_cap,
                     zfa_pack_info *info);

/* Decode one sequence. Invalid input yields U+FFFD and advances one byte,
 * never reading past n. At index == n, *adv is 0. */
int zfa_utf8_next(const uint8_t *s, uint32_t n, uint32_t index,
                  uint32_t *cp, uint32_t *adv);

typedef struct {
    uint32_t cp;
    float advance;
} zfa_metric;

typedef struct {
    uint32_t left, right;
    float dx;
} zfa_kern;

typedef struct {
    const zfa_metric *metrics;
    uint32_t metric_count;
    const zfa_kern *kerns;
    uint32_t kern_count;
    uint32_t replacement;
} zfa_font;

typedef struct {
    uint32_t cp;
    float x, y, w;
} zfa_glyph;

typedef struct {
    uint32_t begin, count;
    float y, width;
} zfa_line;

typedef struct {
    float width, height;
    uint32_t glyphs, lines;
} zfa_bounds;

/* metrics sorted by cp, kerns sorted by (left, right). Missing pairs
 * leave *dx at 0. */
int zfa_kern_lookup(const zfa_kern *kerns, uint32_t count,
                    uint32_t left, uint32_t right, float *dx);

/* Greedy wrap on spaces, hard break on U+000A. Alignment shifts each
 * closed line. bounds width is the widest line. Height is lines times
 * line_height. A glyph wider than max_width returns ZFA_ERR_OVERFLOW. */
int zfa_layout(const zfa_font *font, const uint8_t *text, uint32_t text_len,
               float max_width, float line_height, int align,
               zfa_glyph *glyphs, uint32_t glyph_cap,
               zfa_line *lines, uint32_t line_cap,
               zfa_bounds *bounds);

uint64_t zfa_fnv64(uint64_t hash, const void *bytes, uint32_t n);

#endif
