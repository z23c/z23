/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcg_internal.h"

#include <math.h>

static int zcg_dim_ok(uint32_t dim)
{
    return dim >= ZCG_DIM_MIN && dim <= ZCG_DIM_MAX;
}

static size_t zcg_lut_bytes(uint32_t dim)
{
    size_t n = (size_t)dim;
    return n * n * n * 3u * sizeof(float);
}

static int zcg_bake_ok(const struct zcg_params *params, const struct zcg_lut3d *lut)
{
    if (!params || !lut || !lut->rgb || !zcg_dim_ok(lut->dim))
        return 0;
    if (!zcg_params_valid(params))
        return 0;
    return !zcg_overlap(params, sizeof *params, lut->rgb, zcg_lut_bytes(lut->dim));
}

static void zcg_bake_fill(struct zcg_lut3d *lut, const struct zcg_curve *curve)
{
    uint32_t dim = lut->dim;
    float denom = (float)(dim - 1u);
    for (uint32_t b = 0; b < dim; ++b) {
        for (uint32_t g = 0; g < dim; ++g) {
            for (uint32_t r = 0; r < dim; ++r) {
                size_t i = (((size_t)b * dim + g) * dim + r) * 3u;
                zcg_grade_pixel(curve, (float)r / denom, (float)g / denom,
                                (float)b / denom, lut->rgb + i);
            }
        }
    }
}

enum zcg_err zcg_lut_bake(const struct zcg_params *params, struct zcg_lut3d *lut)
{
    struct zcg_curve curve;
    if (!zcg_bake_ok(params, lut))
        return ZCG_INVALID_ARG;
    zcg_curve_build(params, &curve);
    zcg_bake_fill(lut, &curve);
    return ZCG_OK;
}

static int zcg_clamp01(float x, float *out)
{
    if (!isfinite(x))
        return 0;
    if (!(x > 0.0f))
        x = 0.0f;
    if (x > 1.0f)
        x = 1.0f;
    *out = x;
    return 1;
}

static void zcg_axis(float u, uint32_t dim, uint32_t *index, float *frac)
{
    float x = u * (float)(dim - 1u);
    if (!(x > 0.0f)) {
        *index = 0;
        *frac = 0.0f;
        return;
    }
    if (x >= (float)(dim - 1u)) {
        *index = dim - 2u;
        *frac = 1.0f;
        return;
    }
    *index = (uint32_t)x;
    *frac = x - (float)*index;
}

static void zcg_fetch(const struct zcg_lut3d *lut, uint32_t r, uint32_t g, uint32_t b,
                      float out[3])
{
    const float *s = lut->rgb + (((size_t)b * lut->dim + g) * lut->dim + r) * 3u;
    out[0] = s[0];
    out[1] = s[1];
    out[2] = s[2];
}

static void zcg_fetch8(const struct zcg_lut3d *lut, uint32_t r, uint32_t g, uint32_t b,
                       float corner[8][3])
{
    for (int i = 0; i < 8; ++i)
        zcg_fetch(lut, r + (uint32_t)(i & 1), g + (uint32_t)((i >> 1) & 1),
                  b + (uint32_t)((i >> 2) & 1), corner[i]);
}

static int zcg_corners_finite(const float corner[8][3])
{
    for (int i = 0; i < 8; ++i) {
        if (!isfinite(corner[i][0]) || !isfinite(corner[i][1]) || !isfinite(corner[i][2]))
            return 0;
    }
    return 1;
}

static int zcg_prepare(const struct zcg_lut3d *lut, float r, float g, float b, float out[3],
                       float u[3], uint32_t *ir, uint32_t *ig, uint32_t *ib,
                       float *dr, float *dg, float *db, float corner[8][3])
{
    if (!lut || !lut->rgb || !out || !zcg_dim_ok(lut->dim))
        return 0;
    if (zcg_overlap(out, sizeof(float) * 3u, lut->rgb, zcg_lut_bytes(lut->dim)))
        return 0;
    if (!zcg_clamp01(r, &u[0]) || !zcg_clamp01(g, &u[1]) || !zcg_clamp01(b, &u[2]))
        return 0;
    zcg_axis(u[0], lut->dim, ir, dr);
    zcg_axis(u[1], lut->dim, ig, dg);
    zcg_axis(u[2], lut->dim, ib, db);
    zcg_fetch8(lut, *ir, *ig, *ib, corner);
    return zcg_corners_finite(corner);
}

/* Six tetrahedra around the main diagonal. Code bits are dr>=dg, dg>=db, dr>=db. */
static void zcg_tetra_pick(float dr, float dg, float db, int id[4], float w[4])
{
    int code = (dr >= dg) | ((dg >= db) << 1) | ((dr >= db) << 2);
    switch (code) {
    case 7:
        id[0] = 0; id[1] = 1; id[2] = 3; id[3] = 7;
        w[0] = 1.0f - dr; w[1] = dr - dg; w[2] = dg - db; w[3] = db;
        break;
    case 5:
        id[0] = 0; id[1] = 1; id[2] = 5; id[3] = 7;
        w[0] = 1.0f - dr; w[1] = dr - db; w[2] = db - dg; w[3] = dg;
        break;
    case 6:
        id[0] = 0; id[1] = 2; id[2] = 3; id[3] = 7;
        w[0] = 1.0f - dg; w[1] = dg - dr; w[2] = dr - db; w[3] = db;
        break;
    case 2:
        id[0] = 0; id[1] = 2; id[2] = 6; id[3] = 7;
        w[0] = 1.0f - dg; w[1] = dg - db; w[2] = db - dr; w[3] = dr;
        break;
    case 1:
        id[0] = 0; id[1] = 4; id[2] = 5; id[3] = 7;
        w[0] = 1.0f - db; w[1] = db - dr; w[2] = dr - dg; w[3] = dg;
        break;
    default:
        id[0] = 0; id[1] = 4; id[2] = 6; id[3] = 7;
        w[0] = 1.0f - db; w[1] = db - dg; w[2] = dg - dr; w[3] = dr;
        break;
    }
}

static void zcg_blend4(const float corner[8][3], const int id[4], const float w[4],
                       float out[3])
{
    for (int k = 0; k < 3; ++k)
        out[k] = w[0] * corner[id[0]][k] + w[1] * corner[id[1]][k] +
                 w[2] * corner[id[2]][k] + w[3] * corner[id[3]][k];
}

static void zcg_trilinear(const float c[8][3], float dr, float dg, float db, float out[3])
{
    for (int k = 0; k < 3; ++k) {
        float c00 = c[0][k] + (c[1][k] - c[0][k]) * dr;
        float c10 = c[2][k] + (c[3][k] - c[2][k]) * dr;
        float c01 = c[4][k] + (c[5][k] - c[4][k]) * dr;
        float c11 = c[6][k] + (c[7][k] - c[6][k]) * dr;
        float c0 = c00 + (c10 - c00) * dg;
        float c1 = c01 + (c11 - c01) * dg;
        out[k] = c0 + (c1 - c0) * db;
    }
}

enum zcg_err zcg_eval_tetrahedral(const struct zcg_lut3d *lut, float r, float g, float b,
                                  float out[3])
{
    float u[3], dr, dg, db, corner[8][3], w[4];
    uint32_t ir, ig, ib;
    int id[4];
    if (!zcg_prepare(lut, r, g, b, out, u, &ir, &ig, &ib, &dr, &dg, &db, corner))
        return ZCG_INVALID_ARG;
    zcg_tetra_pick(dr, dg, db, id, w);
    zcg_blend4(corner, id, w, out);
    return ZCG_OK;
}

enum zcg_err zcg_eval_trilinear(const struct zcg_lut3d *lut, float r, float g, float b,
                                float out[3])
{
    float u[3], dr, dg, db, corner[8][3];
    uint32_t ir, ig, ib;
    if (!zcg_prepare(lut, r, g, b, out, u, &ir, &ig, &ib, &dr, &dg, &db, corner))
        return ZCG_INVALID_ARG;
    zcg_trilinear(corner, dr, dg, db, out);
    return ZCG_OK;
}
