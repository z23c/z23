/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCOLORGRADE_H
#define ZCOLORGRADE_H

#include <stddef.h>
#include <stdint.h>

enum zcg_err {
    ZCG_OK = 0,
    ZCG_INVALID_ARG = 1
};

enum {
    ZCG_DIM_MIN = 2,
    ZCG_DIM_MAX = 33
};

/* Caller-owned grade. Neutral values are an exact identity on [0, 1]. */
struct zcg_params {
    float exposure_ev;     /* [-10, 10], neutral 0 */
    float temperature_k;   /* [2000, 15000], neutral 6500 */
    float tint;            /* [-1, 1], neutral 0; positive moves toward green */
    float contrast;        /* [0.1, 4], neutral 1 */
    float contrast_pivot;  /* (0, 1], neutral 0.18 */
    float saturation;      /* [0, 3], neutral 1 */
    float lift[3];         /* [-0.5, 0.5], neutral 0 */
    float gamma[3];        /* [0.2, 4], neutral 1 */
    float gain[3];         /* [0.1, 4], neutral 1 */
    float shadow_tint[3];  /* [0, 1] */
    float highlight_tint[3]; /* [0, 1] */
    float split_balance;   /* [-1, 1] */
    float split_strength;  /* [0, 1], neutral 0 */
};

/* rgb holds dim^3 samples, R-fastest: ((b * dim + g) * dim + r) * 3. */
struct zcg_lut3d {
    uint32_t dim;
    float *rgb;
};

void zcg_params_neutral(struct zcg_params *out);

/* Bake exposure, Bradford LMS white balance, lift-gamma-gain, log-pivot
 * contrast, Rec.709 saturation, split-tone, then a filmic shoulder into [0, 1].
 * A neutral grade stores the lattice coordinate itself. */
enum zcg_err zcg_lut_bake(const struct zcg_params *params, struct zcg_lut3d *lut);

/* Sample [0, 1]^3. Finite values outside the cube are clamped. NaN and
 * infinity fail closed and leave out unchanged. */
enum zcg_err zcg_eval_tetrahedral(const struct zcg_lut3d *lut, float r, float g, float b,
                                  float out[3]);
enum zcg_err zcg_eval_trilinear(const struct zcg_lut3d *lut, float r, float g, float b,
                                float out[3]);

/* Tetrahedral grade of pixel_count RGB triples. blend 0 keeps the source and
 * blend 1 keeps the graded color. src_rgb and dst_rgb must not overlap. */
enum zcg_err zcg_apply_image(const struct zcg_lut3d *lut, const float *src_rgb,
                             float *dst_rgb, size_t pixel_count, float blend);

/* FNV-1a-64 of samples quantized to 1/4096, with -0 and +0 on the same code. */
enum zcg_err zcg_image_digest(const float *rgb, size_t pixel_count, uint64_t *out_digest);

#endif
