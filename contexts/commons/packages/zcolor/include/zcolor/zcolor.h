/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCOLOR_H
#define ZCOLOR_H

struct zcol_rgb { float r, g, b; };
struct zcol_oklab { float l, a, b; };
enum zcol_tonemap {
    ZCOL_TM_REINHARD = 0,
    ZCOL_TM_ACES_FILMIC = 1,
    ZCOL_TM_CLAMP = 2
};

/* Normalized sRGB and linear RGB channels in [0, 1]. */
bool zcol_srgb_to_linear(struct zcol_rgb srgb, struct zcol_rgb *out_lin);
bool zcol_linear_to_srgb(struct zcol_rgb lin, struct zcol_rgb *out_srgb);
bool zcol_linear_to_oklab(struct zcol_rgb lin, struct zcol_oklab *out_lab);
bool zcol_oklab_to_linear(struct zcol_oklab lab, struct zcol_rgb *out_lin);
bool zcol_mix_oklab(struct zcol_rgb a_srgb, struct zcol_rgb b_srgb, float t,
                    struct zcol_rgb *out_srgb);

/* Nonnegative linear HDR channels and positive exposure multiplier. */
bool zcol_tonemap_hdr(struct zcol_rgb hdr_lin, float exposure, enum zcol_tonemap mode,
                      struct zcol_rgb *out_ldr_lin);
bool zcol_wcag_contrast(struct zcol_rgb fg_srgb, struct zcol_rgb bg_srgb, float *out_ratio);

#endif
