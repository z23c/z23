/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinshader/zskinshader.h"

#include <math.h>

/* No libm calls: square roots are Newton iterations and every power is an
 * integer power by repeated squaring, so results are reproducible. */

enum { ZSHD_SHIN_MAX = 1024, ZSHD_SHEEN_EXP_MAX = 64 };

static const float k_wrap[3] = {0.6f, 0.3f, 0.1f};      /* scatter width R, G, B */
static const float k_blood[3] = {1.0f, 0.25f, 0.12f};   /* warm terminator tint */
static const float k_hair_tint[3] = {1.0f, 0.78f, 0.5f};

static const float EYE_CORNEA_ROUGHNESS = 0.04f;
static const float EYE_IRIS_WRAP = 0.2f;
static const float HAIR_SHIFT_PRIMARY = -0.2f;
static const float HAIR_SHIFT_SECONDARY = 0.3f;
static const float CLOTH_SHEEN_WEIGHT = 0.5f;

struct frame {
    zshd_vec3 n, v, l, h;
    float nl, nh, vh, bg;
};

static float fclamp(float x, float lo, float hi)
{
    return x < lo ? lo : (x > hi ? hi : x);
}

static float fsat(float x)
{
    return fclamp(x, 0.0f, 1.0f);
}

static float zabs(float x)
{
    return x < 0.0f ? -x : x;
}

static float zshd_sqrt(float x)
{
    if (!isfinite(x) || x <= 0.0f) return 0.0f;
    /* Reduce to [1, 4) so Newton converges even at the float extremes. */
    float scale = 1.0f;
    while (x >= 4.0f) {
        x *= 0.25f;
        scale *= 2.0f;
    }
    while (x < 1.0f) {
        x *= 4.0f;
        scale *= 0.5f;
    }
    float g = 2.0f;
    for (unsigned i = 0; i < 6u; ++i) g = 0.5f * (g + x / g);
    return scale * g;
}

static float ipow(float x, unsigned n)
{
    float r = 1.0f;
    while (n) {
        if (n & 1u) r *= x;
        x *= x;
        n >>= 1;
    }
    return r;
}

static float dot3(zshd_vec3 a, zshd_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static zshd_vec3 add3(zshd_vec3 a, zshd_vec3 b)
{
    return (zshd_vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static zshd_vec3 scale3(zshd_vec3 a, float k)
{
    return (zshd_vec3){a.x * k, a.y * k, a.z * k};
}

/* False for NaN, infinite or near-zero vectors; *v is then left unchanged. */
static bool unit3(zshd_vec3 *v)
{
    /* Bounds the square root's domain; the negated test also rejects NaN. */
    if (!(zabs(v->x) <= 1e8f) || !(zabs(v->y) <= 1e8f) || !(zabs(v->z) <= 1e8f)) return false;
    float d = dot3(*v, *v);
    if (!isfinite(d) || !(d > 1e-12f)) return false;
    *v = scale3(*v, 1.0f / zshd_sqrt(d));
    return true;
}

static float comp(zshd_rgb c, unsigned i)
{
    return i == 0u ? c.r : (i == 1u ? c.g : c.b);
}

static void setc(zshd_rgb *c, unsigned i, float v)
{
    if (i == 0u) c->r = v;
    else if (i == 1u) c->g = v;
    else c->b = v;
}

static bool in_unit(float x)
{
    return x >= 0.0f && x <= 1.0f;
}

static bool radiance_valid(zshd_rgb c)
{
    return isfinite(c.r) && isfinite(c.g) && isfinite(c.b) &&
           c.r >= 0.0f && c.g >= 0.0f && c.b >= 0.0f;
}

static bool inputs_valid(const struct zshd_surface *s)
{
    return in_unit(s->albedo.r) && in_unit(s->albedo.g) && in_unit(s->albedo.b) &&
           radiance_valid(s->light) && radiance_valid(s->bounce) &&
           in_unit(s->roughness) && in_unit(s->f0) && in_unit(s->sss) &&
           in_unit(s->curvature);
}

static bool frame_prepare(const struct zshd_surface *s, struct frame *f)
{
    f->n = s->n;
    f->v = s->v;
    f->l = s->l;
    if (!unit3(&f->n) || !unit3(&f->v) || !unit3(&f->l)) return false;
    zshd_vec3 hv = add3(f->l, f->v);
    if (!unit3(&hv)) hv = f->n; /* L == -V: any unit vector is a safe half-vector */
    f->h = hv;
    f->nl = dot3(f->n, f->l);
    f->bg = 0.0f;
    zshd_vec3 b = s->b;
    if (b.x != 0.0f || b.y != 0.0f || b.z != 0.0f) {
        if (!unit3(&b)) return false;
        f->bg = fsat(dot3(f->n, b));
    }
    f->nh = dot3(f->n, f->h);
    f->vh = dot3(f->v, f->h);
    return true;
}

static float schlick(float f0, float vh)
{
    float m = 1.0f - fsat(vh);
    float m2 = m * m;
    float f = fsat(f0);
    return f + (1.0f - f) * m2 * m2 * m;
}

/* Wrap diffuse, normalized so that w = 0 is plain Lambert. */
static float wrap_term(float nl, float w)
{
    return fsat((nl + w) / (1.0f + w));
}

static unsigned shin_exp(float rough)
{
    float r = fclamp(rough, 0.02f, 1.0f);
    float n = 2.0f / (r * r) - 2.0f;
    return (unsigned)fclamp(n + 0.5f, 1.0f, (float)ZSHD_SHIN_MAX);
}

/* Peak-normalized lobe: equals 1 at N.H = 1. */
static float blinn(float nh, float rough)
{
    return ipow(fsat(nh), shin_exp(rough));
}

static float skin_lobe(float nh, float rough)
{
    float r2 = fsat(rough + 0.35f);
    return 0.6f * blinn(nh, rough) + 0.4f * blinn(nh, r2);
}

/* Energy budget: diffuse weight (1 - F) plus specular weight F, each part
 * at most 1, so the pre-clamp sum is at most the light radiance. */
static zshd_rgb assemble(const struct zshd_surface *s, const struct frame *f,
                         zshd_rgb diff, zshd_rgb spec)
{
    zshd_rgb out = {0};
    for (unsigned i = 0; i < 3u; ++i) {
        /* Guard rounding above unity before multiplying extreme radiance. */
        float gain = comp(diff, i) + comp(spec, i);
        float light = comp(s->light, i);
        float lit = light > 1.0f ? fsat(gain) * light : gain * light;
        float bnc = comp(s->albedo, i) * comp(s->bounce, i) * f->bg;
        setc(&out, i, fsat(fsat(lit) + fsat(bnc)));
    }
    return out;
}

static bool reject(zshd_rgb *out)
{
    if (out) *out = (zshd_rgb){0};
    return false;
}

bool zshd_eval_skin(const struct zshd_surface *s, zshd_rgb *out)
{
    struct frame f;
    zshd_rgb diff = {0}, spec = {0};
    if (!s || !out || !inputs_valid(s) || !frame_prepare(s, &f)) return reject(out);
    float fr = schlick(s->f0, f.vh);
    float lobe = f.nl > 0.0f ? skin_lobe(f.nh, s->roughness) : 0.0f;
    float ks = fsat(s->sss);
    float kc = fsat(s->curvature);
    for (unsigned i = 0; i < 3u; ++i) {
        float wrap = wrap_term(f.nl, k_wrap[i] * (0.5f + kc));
        float scat = wrap - fsat(f.nl);
        setc(&diff, i, (1.0f - fr) * comp(s->albedo, i) * (wrap + ks * k_blood[i] * scat));
        setc(&spec, i, fr * lobe);
    }
    *out = assemble(s, &f, diff, spec);
    return true;
}

bool zshd_eval_eye(const struct zshd_surface *s, zshd_rgb *out)
{
    struct frame f;
    zshd_rgb diff = {0}, spec = {0};
    if (!s || !out || !inputs_valid(s) || !frame_prepare(s, &f)) return reject(out);
    float fr = schlick(s->f0, f.vh);
    float lobe = f.nl > 0.0f ? blinn(f.nh, EYE_CORNEA_ROUGHNESS) : 0.0f;
    for (unsigned i = 0; i < 3u; ++i) {
        setc(&diff, i, (1.0f - fr) * comp(s->albedo, i) * wrap_term(f.nl, EYE_IRIS_WRAP));
        setc(&spec, i, fr * lobe);
    }
    *out = assemble(s, &f, diff, spec);
    return true;
}

bool zshd_eval_hair(const struct zshd_surface *s, zshd_rgb *out)
{
    struct frame f;
    zshd_rgb diff = {0}, spec = {0};
    if (!s || !out || !inputs_valid(s) || !frame_prepare(s, &f)) return reject(out);
    zshd_vec3 t = s->t;
    if (!unit3(&t)) return reject(out);
    zshd_vec3 t1 = add3(t, scale3(f.n, HAIR_SHIFT_PRIMARY));
    zshd_vec3 t2 = add3(t, scale3(f.n, HAIR_SHIFT_SECONDARY));
    if (!unit3(&t1) || !unit3(&t2)) return reject(out);
    float tl = dot3(t, f.l);
    float sin_tl = zshd_sqrt(1.0f - tl * tl);
    float sh1 = zshd_sqrt(1.0f - dot3(t1, f.h) * dot3(t1, f.h));
    float sh2 = zshd_sqrt(1.0f - dot3(t2, f.h) * dot3(t2, f.h));
    float lobe1 = ipow(sh1, shin_exp(s->roughness));
    float lobe2 = ipow(sh2, shin_exp(s->roughness + 0.3f));
    float fr = schlick(s->f0, f.vh);
    float gate = f.nl > 0.0f ? 1.0f : 0.0f;
    for (unsigned i = 0; i < 3u; ++i) {
        setc(&diff, i, (1.0f - fr) * comp(s->albedo, i) * sin_tl);
        setc(&spec, i, fr * gate * (0.5f * lobe1 + 0.5f * lobe2 * k_hair_tint[i]));
    }
    *out = assemble(s, &f, diff, spec);
    return true;
}

bool zshd_eval_cloth(const struct zshd_surface *s, zshd_rgb *out)
{
    struct frame f;
    zshd_rgb diff = {0}, spec = {0};
    if (!s || !out || !inputs_valid(s) || !frame_prepare(s, &f)) return reject(out);
    float r = fclamp(s->roughness, 0.05f, 1.0f);
    unsigned k = (unsigned)fclamp(1.0f / r + 0.5f, 1.0f, (float)ZSHD_SHEEN_EXP_MAX);
    float sin_nh = zshd_sqrt(1.0f - f.nh * f.nh);
    float sheen = f.nl > 0.0f ? ipow(sin_nh, k) : 0.0f;
    for (unsigned i = 0; i < 3u; ++i) {
        float alb = comp(s->albedo, i);
        setc(&diff, i, (1.0f - CLOTH_SHEEN_WEIGHT) * alb * fsat(f.nl));
        setc(&spec, i, CLOTH_SHEEN_WEIGHT * alb * sheen);
    }
    *out = assemble(s, &f, diff, spec);
    return true;
}

static void bake_texel(float nl, float kc, uint8_t *px)
{
    for (unsigned i = 0; i < 3u; ++i) {
        float wrap = wrap_term(nl, k_wrap[i] * (0.5f + kc));
        float v = wrap + k_blood[i] * (wrap - fsat(nl));
        px[i] = (uint8_t)(fsat(v) * 255.0f + 0.5f);
    }
    px[3] = 255u;
}

bool zshd_bake_skin_lut(uint8_t *rgba, size_t capacity)
{
    if (!rgba) return false;
    if (capacity < ZSHD_LUT_BYTES) {
        for (size_t i = 0; i < capacity; ++i) rgba[i] = 0u;
        return false;
    }
    for (unsigned y = 0; y < ZSHD_LUT_HEIGHT; ++y) {
        float kc = (float)y / (float)(ZSHD_LUT_HEIGHT - 1u);
        for (unsigned x = 0; x < ZSHD_LUT_WIDTH; ++x) {
            float nl = -1.0f + 2.0f * (float)x / (float)(ZSHD_LUT_WIDTH - 1u);
            bake_texel(nl, kc, rgba + 4u * (y * ZSHD_LUT_WIDTH + x));
        }
    }
    return true;
}

unsigned zskinshader_value(unsigned x)
{
    return x;
}
