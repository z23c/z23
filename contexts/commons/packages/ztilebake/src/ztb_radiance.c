/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztb_internal.h"

#include <math.h>

static bool finite3(const float v[3])
{
    return isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

static bool nonneg3(const float v[3])
{
    return finite3(v) && v[0] >= 0.f && v[1] >= 0.f && v[2] >= 0.f;
}

static bool color01(const float v[3])
{
    return nonneg3(v) && v[0] <= 1.f && v[1] <= 1.f && v[2] <= 1.f;
}

static bool box_ok(const ztb_aabb *b)
{
    for (int a = 0; a < 3; ++a)
        if (!isfinite(b->min[a]) || !isfinite(b->max[a]) || b->min[a] > b->max[a])
            return false;
    return true;
}

static bool unit_normal(const float n[3])
{
    if (!finite3(n)) return false;
    double l = (double)n[0] * n[0] + (double)n[1] * n[1] + (double)n[2] * n[2];
    return l > 0.99 && l < 1.01;
}

static bool surface_ok(const ztb_surface *s)
{
    return box_ok(&s->box) && color01(s->albedo) && isfinite(s->roughness) &&
           s->roughness >= 0.f && s->roughness <= 1.f && nonneg3(s->emissive);
}

static bool area_ok(const ztb_light *L)
{
    double x = (double)L->edge_u[1] * L->edge_v[2] - (double)L->edge_u[2] * L->edge_v[1];
    double y = (double)L->edge_u[2] * L->edge_v[0] - (double)L->edge_u[0] * L->edge_v[2];
    double z = (double)L->edge_u[0] * L->edge_v[1] - (double)L->edge_u[1] * L->edge_v[0];
    return x * x + y * y + z * z > 1e-16;
}

static bool edges_finite(const ztb_light *L)
{
    return finite3(L->edge_u) && finite3(L->edge_v);
}

static bool light_ok(const ztb_light *L)
{
    if ((L->kind != ZTB_LIGHT_POINT && L->kind != ZTB_LIGHT_AREA) ||
        !finite3(L->position) || !nonneg3(L->radiance) || !edges_finite(L))
        return false;
    return L->kind == ZTB_LIGHT_POINT || area_ok(L);
}

static bool receiver_ok(const ztb_scene *s)
{
    return color01(s->receiver_albedo) && nonneg3(s->receiver_emissive) &&
           isfinite(s->receiver_roughness) && s->receiver_roughness >= 0.f &&
           s->receiver_roughness <= 1.f && finite3(s->receiver_origin) &&
           finite3(s->receiver_u) && finite3(s->receiver_v) &&
           unit_normal(s->receiver_n);
}

static bool scene_ok(const ztb_scene *s)
{
    if (!s || s->surface_count > ZTB_MAX_SURFACES ||
        s->light_count > ZTB_MAX_LIGHTS || !s->tiles_x || !s->tiles_y)
        return false;
    if (!receiver_ok(s) || !nonneg3(s->sky)) return false;
    for (uint32_t i = 0; i < s->surface_count; ++i)
        if (!surface_ok(&s->surfaces[i])) return false;
    for (uint32_t i = 0; i < s->light_count; ++i)
        if (!light_ok(&s->lights[i])) return false;
    return true;
}

static uint64_t sample_seed(const ztb_key *k, uint32_t texel, uint64_t sample)
{
    uint64_t h = UINT64_C(14695981039346656037);
    h = ztb_hash_u64(h, k->world_root_hash);
    h = ztb_hash_u64(h, k->light_config_hash);
    h = ztb_hash_u64(h, k->integrator_version);
    h = ztb_hash_u64(h, k->tile_id);
    h = ztb_hash_u64(h, texel);
    return ztb_hash_u64(h, sample);
}

static void texel_point(const ztb_scene *sc, uint32_t tx, uint32_t ty,
                        uint32_t tw, uint32_t th, uint32_t x, uint32_t y,
                        double p[3])
{
    double aw = (double)sc->tiles_x * (double)tw;
    double ah = (double)sc->tiles_y * (double)th;
    double fu = ((double)((uint64_t)tx * tw + x) + 0.5) / aw;
    double fv = ((double)((uint64_t)ty * th + y) + 0.5) / ah;
    for (int i = 0; i < 3; ++i)
        p[i] = (double)sc->receiver_origin[i] + fu * (double)sc->receiver_u[i] +
               fv * (double)sc->receiver_v[i] + (double)sc->receiver_n[i] * 1e-4;
}

static bool one_sample(const ztb_scene *sc, uint32_t tx, uint32_t ty,
                       uint32_t tw, uint32_t th, uint32_t x, uint32_t y,
                       uint64_t *rng, double rgb[3])
{
    double p[3], n[3] = {sc->receiver_n[0], sc->receiver_n[1], sc->receiver_n[2]};
    texel_point(sc, tx, ty, tw, th, x, y, p);
    rgb[0] = rgb[1] = rgb[2] = 0;
    ztb_transport(sc, rng, p, n, sc->receiver_albedo, sc->receiver_roughness,
                  sc->receiver_emissive, rgb);
    return isfinite(rgb[0]) && isfinite(rgb[1]) && isfinite(rgb[2]) &&
           rgb[0] >= 0 && rgb[1] >= 0 && rgb[2] >= 0;
}

static ztb_status integrate(const ztb_scene *sc, const ztb_key *key,
                            uint32_t tw, uint32_t th, float *out, bool commit)
{
    uint32_t tx = key->tile_id % sc->tiles_x;
    uint32_t ty = key->tile_id / sc->tiles_x;
    for (uint32_t y = 0; y < th; ++y) {
        for (uint32_t x = 0; x < tw; ++x) {
            double sum0 = 0, sum1 = 0, sum2 = 0;
            uint32_t texel = y * tw + x;
            for (uint64_t s = 0; s < key->sample_count; ++s) {
                uint64_t rng = sample_seed(key, texel, key->sample_start + s);
                double rgb[3];
                if (!one_sample(sc, tx, ty, tw, th, x, y, &rng, rgb))
                    return ZTB_ERR_VALUE;
                sum0 += rgb[0];
                sum1 += rgb[1];
                sum2 += rgb[2];
            }
            float m0 = (float)(sum0 / (double)key->sample_count);
            float m1 = (float)(sum1 / (double)key->sample_count);
            float m2 = (float)(sum2 / (double)key->sample_count);
            if (!isfinite(m0) || !isfinite(m1) || !isfinite(m2))
                return ZTB_ERR_VALUE;
            if (!commit) continue;
            size_t i = (size_t)texel * 3;
            out[i] = m0;
            out[i + 1] = m1;
            out[i + 2] = m2;
        }
    }
    return ZTB_OK;
}

static ztb_status trace_shape(const ztb_key *key, uint32_t tw, uint32_t th,
                              size_t cap, uint32_t *texels)
{
    if (!tw || !th) return ZTB_ERR_ARG;
    if (!key->sample_count || key->sample_start > UINT64_MAX - key->sample_count)
        return ZTB_ERR_RANGE;
    if (tw > UINT32_MAX / th) return ZTB_ERR_OVERFLOW;
    uint32_t n = tw * th;
    if (cap / 3 < n) return ZTB_ERR_CAPACITY;
    *texels = n;
    return ZTB_OK;
}

static ztb_status trace_args(const ztb_scene *scene, const ztb_key *key,
                             uint32_t tw, uint32_t th, float *out, size_t cap)
{
    if (!scene || !key || !out) return ZTB_ERR_ARG;
    uint32_t texels = 0;
    ztb_status st = trace_shape(key, tw, th, cap, &texels);
    if (st != ZTB_OK) return st;
    if (!scene_ok(scene)) return ZTB_ERR_VALUE;
    if (key->tile_id / scene->tiles_x >= scene->tiles_y) return ZTB_ERR_TILE;
    size_t bytes = (size_t)texels * 3 * sizeof(float);
    if (ztb_overlap(out, bytes, scene, sizeof *scene) ||
        ztb_overlap(out, bytes, key, sizeof *key))
        return ZTB_ERR_ALIAS;
    return ZTB_OK;
}

ztb_status ztb_trace_unit(const ztb_scene *scene, const ztb_key *key,
                          uint32_t tile_w, uint32_t tile_h, float *out_rgb,
                          size_t out_floats)
{
    ztb_status st = trace_args(scene, key, tile_w, tile_h, out_rgb, out_floats);
    if (st != ZTB_OK) return st;
    st = integrate(scene, key, tile_w, tile_h, out_rgb, false);
    if (st != ZTB_OK) return st;
    return integrate(scene, key, tile_w, tile_h, out_rgb, true);
}

static ztb_status equiv_args(const float *a, const float *b, size_t n,
                             float tol, const float *err)
{
    if (!a || !b || !err || n == 0) return ZTB_ERR_ARG;
    if (n > SIZE_MAX / sizeof(float)) return ZTB_ERR_OVERFLOW;
    if (!isfinite(tol) || tol < 0.f) return ZTB_ERR_VALUE;
    size_t bytes = n * sizeof(float);
    if (ztb_overlap(a, bytes, b, bytes) ||
        ztb_overlap(a, bytes, err, sizeof *err) ||
        ztb_overlap(b, bytes, err, sizeof *err))
        return ZTB_ERR_ALIAS;
    return ZTB_OK;
}

ztb_status ztb_verify_equivalence(const float *single_rgb, const float *dist_rgb,
                                  size_t float_count, float max_abs_tol,
                                  float *out_max_err)
{
    ztb_status st = equiv_args(single_rgb, dist_rgb, float_count, max_abs_tol,
                               out_max_err);
    if (st != ZTB_OK) return st;
    double max_e = 0;
    for (size_t i = 0; i < float_count; ++i) {
        float x = single_rgb[i], y = dist_rgb[i];
        if (!isfinite(x) || !isfinite(y)) return ZTB_ERR_VALUE;
        double d = fabs((double)x - (double)y);
        if (d > max_e) max_e = d;
    }
    if (!(max_e <= (double)max_abs_tol)) {
        *out_max_err = (float)max_e;
        return ZTB_ERR_MISMATCH;
    }
    *out_max_err = (float)max_e;
    return ZTB_OK;
}
