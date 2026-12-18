/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcg_internal.h"

#include <math.h>
#include <string.h>

static int zcg_in(float x, float lo, float hi)
{
    return isfinite(x) && x >= lo && x <= hi;
}

static int zcg_triple(const float c[3], float lo, float hi)
{
    return zcg_in(c[0], lo, hi) && zcg_in(c[1], lo, hi) && zcg_in(c[2], lo, hi);
}

static int zcg_primary_ok(const struct zcg_params *p)
{
    if (!zcg_in(p->exposure_ev, -10.0f, 10.0f))
        return 0;
    if (!zcg_in(p->temperature_k, 2000.0f, 15000.0f))
        return 0;
    if (!zcg_in(p->tint, -1.0f, 1.0f))
        return 0;
    if (!zcg_in(p->contrast, 0.1f, 4.0f))
        return 0;
    if (!zcg_in(p->saturation, 0.0f, 3.0f))
        return 0;
    return isfinite(p->contrast_pivot) && p->contrast_pivot > 0.0f &&
           p->contrast_pivot <= 1.0f;
}

static int zcg_tone_ok(const struct zcg_params *p)
{
    if (!zcg_triple(p->lift, -0.5f, 0.5f))
        return 0;
    if (!zcg_triple(p->gamma, 0.2f, 4.0f))
        return 0;
    if (!zcg_triple(p->gain, 0.1f, 4.0f))
        return 0;
    if (!zcg_triple(p->shadow_tint, 0.0f, 1.0f))
        return 0;
    if (!zcg_triple(p->highlight_tint, 0.0f, 1.0f))
        return 0;
    if (!zcg_in(p->split_balance, -1.0f, 1.0f))
        return 0;
    return zcg_in(p->split_strength, 0.0f, 1.0f);
}

int zcg_params_valid(const struct zcg_params *params)
{
    if (!params)
        return 0;
    return zcg_primary_ok(params) && zcg_tone_ok(params);
}

void zcg_params_neutral(struct zcg_params *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof *out);
    out->temperature_k = 6500.0f;
    out->contrast = 1.0f;
    out->contrast_pivot = 0.18f;
    out->saturation = 1.0f;
    out->gamma[0] = 1.0f;
    out->gamma[1] = 1.0f;
    out->gamma[2] = 1.0f;
    out->gain[0] = 1.0f;
    out->gain[1] = 1.0f;
    out->gain[2] = 1.0f;
}

static int zcg_lgg_active(const struct zcg_params *p)
{
    for (int i = 0; i < 3; ++i) {
        if (p->lift[i] != 0.0f || p->gamma[i] != 1.0f || p->gain[i] != 1.0f)
            return 1;
    }
    return 0;
}

static void zcg_copy_tone(const struct zcg_params *p, struct zcg_curve *c)
{
    for (int i = 0; i < 3; ++i) {
        c->lift[i] = p->lift[i];
        c->gain[i] = p->gain[i];
        c->inv_gamma[i] = 1.0f / p->gamma[i];
        c->shadow[i] = p->shadow_tint[i];
        c->highlight[i] = p->highlight_tint[i];
    }
    c->contrast = p->contrast;
    c->pivot = p->contrast_pivot;
    c->saturation = p->saturation;
    c->balance = p->split_balance;
    c->strength = p->split_strength;
}

static int zcg_identity_flags(const struct zcg_curve *c)
{
    if (c->exposure != 1.0f)
        return 0;
    if (c->wb_on || c->lgg_on || c->contrast_on || c->sat_on || c->split_on)
        return 0;
    return 1;
}

void zcg_curve_build(const struct zcg_params *params, struct zcg_curve *curve)
{
    memset(curve, 0, sizeof *curve);
    if (params->exposure_ev == 0.0f)
        curve->exposure = 1.0f;
    else
        curve->exposure = (float)zcg_d_exp2((double)params->exposure_ev);
    curve->wb_on = zcg_wb_prepare(params->temperature_k, params->tint, curve->wb);
    curve->lgg_on = zcg_lgg_active(params);
    curve->contrast_on = params->contrast != 1.0f;
    curve->sat_on = params->saturation != 1.0f;
    curve->split_on = params->split_strength != 0.0f;
    zcg_copy_tone(params, curve);
    curve->identity = zcg_identity_flags(curve);
}

static float zcg_filmic(float x)
{
    /* Unit segment is exact. Out-of-range samples pin to the gamut so the
     * shoulder stays inside [0, 1] and does not reverse a rising ramp. */
    if (!(x > 0.0f))
        return 0.0f;
    if (x < 1.0f)
        return x;
    return 1.0f;
}

static float zcg_lgg_one(float x, float lift, float inv_gamma, float gain)
{
    float y = x * gain + lift * (1.0f - x);
    if (!(y > 0.0f))
        return 0.0f;
    if (inv_gamma == 1.0f)
        return y;
    return (float)zcg_d_pow((double)y, (double)inv_gamma);
}

static float zcg_contrast_one(float x, float contrast, float pivot)
{
    if (!(x > 0.0f))
        return 0.0f;
    if (x == pivot)
        return pivot;
    return (float)((double)pivot * zcg_d_pow((double)x / (double)pivot, (double)contrast));
}

static void zcg_wb_apply(const float m[9], float *r, float *g, float *b)
{
    float R = *r, G = *g, B = *b;
    *r = m[0] * R + m[1] * G + m[2] * B;
    *g = m[3] * R + m[4] * G + m[5] * B;
    *b = m[6] * R + m[7] * G + m[8] * B;
}

static void zcg_apply_lgg(const struct zcg_curve *c, float *r, float *g, float *b)
{
    *r = zcg_lgg_one(*r, c->lift[0], c->inv_gamma[0], c->gain[0]);
    *g = zcg_lgg_one(*g, c->lift[1], c->inv_gamma[1], c->gain[1]);
    *b = zcg_lgg_one(*b, c->lift[2], c->inv_gamma[2], c->gain[2]);
}

static void zcg_apply_contrast(const struct zcg_curve *c, float *r, float *g, float *b)
{
    *r = zcg_contrast_one(*r, c->contrast, c->pivot);
    *g = zcg_contrast_one(*g, c->contrast, c->pivot);
    *b = zcg_contrast_one(*b, c->contrast, c->pivot);
}

static float zcg_luma(float r, float g, float b)
{
    return 0.2126f * r + 0.7152f * g + 0.0722f * b;
}

static void zcg_saturate(float *r, float *g, float *b, float sat)
{
    float y = zcg_luma(*r, *g, *b);
    *r = y + sat * (*r - y);
    *g = y + sat * (*g - y);
    *b = y + sat * (*b - y);
}

static float zcg_smooth01(float t)
{
    if (t <= 0.0f)
        return 0.0f;
    if (t >= 1.0f)
        return 1.0f;
    return t * t * (3.0f - 2.0f * t);
}

static float zcg_split_edge(float balance)
{
    float edge = 0.5f + 0.5f * balance;
    if (edge < 0.05f)
        return 0.05f;
    if (edge > 0.95f)
        return 0.95f;
    return edge;
}

static void zcg_split(const struct zcg_curve *c, float *r, float *g, float *b)
{
    float y = zcg_luma(*r, *g, *b);
    float edge, sw, hw;
    if (y < 0.0f)
        y = 0.0f;
    if (y > 1.0f)
        y = 1.0f;
    edge = zcg_split_edge(c->balance);
    sw = c->strength * (1.0f - zcg_smooth01(y / edge));
    hw = c->strength * zcg_smooth01((y - edge) / (1.0f - edge));
    *r = *r + sw * (c->shadow[0] - *r) + hw * (c->highlight[0] - *r);
    *g = *g + sw * (c->shadow[1] - *g) + hw * (c->highlight[1] - *g);
    *b = *b + sw * (c->shadow[2] - *b) + hw * (c->highlight[2] - *b);
}

static void zcg_grade_body(const struct zcg_curve *c, float *r, float *g, float *b)
{
    *r *= c->exposure;
    *g *= c->exposure;
    *b *= c->exposure;
    if (c->wb_on)
        zcg_wb_apply(c->wb, r, g, b);
    if (c->lgg_on)
        zcg_apply_lgg(c, r, g, b);
    if (c->contrast_on)
        zcg_apply_contrast(c, r, g, b);
    if (c->sat_on)
        zcg_saturate(r, g, b, c->saturation);
    if (c->split_on)
        zcg_split(c, r, g, b);
}

void zcg_grade_pixel(const struct zcg_curve *curve, float r, float g, float b, float out[3])
{
    if (curve->identity) {
        out[0] = r;
        out[1] = g;
        out[2] = b;
        return;
    }
    zcg_grade_body(curve, &r, &g, &b);
    out[0] = zcg_filmic(r);
    out[1] = zcg_filmic(g);
    out[2] = zcg_filmic(b);
}
