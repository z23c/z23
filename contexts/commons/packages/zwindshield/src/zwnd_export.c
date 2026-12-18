/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwnd_internal.h"

#include <math.h>
#include <string.h>

static double driver_weight(const zwnd_config *c, double u, double v)
{
    if (u < c->driver_u0 || u > c->driver_u1 || v < c->driver_v0 || v > c->driver_v1)
        return 0.0;
    double cu = 0.5 * (c->driver_u0 + c->driver_u1);
    double cv = 0.5 * (c->driver_v0 + c->driver_v1);
    double su = 0.5 * (c->driver_u1 - c->driver_u0);
    double sv = 0.5 * (c->driver_v1 - c->driver_v0);
    double nu = (u - cu) / su;
    double nv = (v - cv) / sv;
    return 0.35 + 0.65 * exp(-0.8 * (nu * nu + nv * nv));
}

void zwnd_update_metrics(zwnd_state *ws)
{
    double sum_vis = 0.0, sum_snow = 0.0, sum_frost = 0.0, sum_slush = 0.0, sum_temp = 0.0;
    double drv_vis = 0.0, drv_w = 0.0;
    uint32_t w = ws->width;
    uint32_t h = ws->height;

    for (uint32_t y = 0; y < h; ++y) {
        double v = ((double)y + 0.5) / (double)h;
        for (uint32_t x = 0; x < w; ++x) {
            double u = ((double)x + 0.5) / (double)w;
            const zwnd_cell *c = &ws->cells[y * w + x];
            double vis = 1.0 - (double)zwnd_cell_opacity(c);
            double wt = driver_weight(&ws->cfg, u, v);
            sum_vis += vis;
            sum_snow += (double)c->snow;
            sum_frost += (double)c->frost;
            sum_slush += (double)c->slush;
            sum_temp += (double)c->temp_c;
            drv_vis += vis * wt;
            drv_w += wt;
        }
    }
    double inv_n = 1.0 / (double)((size_t)w * (size_t)h);
    ws->metrics.mean_visibility = zwnd_clampd(sum_vis * inv_n, 0.0, 1.0);
    ws->metrics.mean_snow = zwnd_clampd(sum_snow * inv_n, 0.0, 1.0);
    ws->metrics.mean_frost = zwnd_clampd(sum_frost * inv_n, 0.0, 1.0);
    ws->metrics.mean_slush = zwnd_clampd(sum_slush * inv_n, 0.0, 1.0);
    ws->metrics.mean_temp_c = sum_temp * inv_n;
    ws->metrics.driver_visibility =
        (drv_w > 0.0) ? zwnd_clampd(drv_vis / drv_w, 0.0, 1.0)
                      : ws->metrics.mean_visibility;
}

static uint8_t to_u8(float v)
{
    float cl = zwnd_clampf(v, 0.0f, 1.0f);
    return (uint8_t)lroundf(cl * 255.0f);
}

enum zcontract_err zwnd_export_rgba(const zwnd_state *ws, uint8_t *rgba_out,
                                    size_t byte_capacity)
{
    size_t n;
    if (!ws || !rgba_out) return ZCONTRACT_INVALID_ARG;
    if (ws->magic != ZWND_MAGIC || !ws->cells) return ZCONTRACT_STALE_HANDLE;
    n = (size_t)ws->width * (size_t)ws->height;
    if (byte_capacity < n * 4u) return ZCONTRACT_CAPACITY;
    for (size_t i = 0; i < n; ++i) {
        const zwnd_cell *c = &ws->cells[i];
        rgba_out[i * 4u + 0u] = to_u8(c->snow);
        rgba_out[i * 4u + 1u] = to_u8(c->frost);
        rgba_out[i * 4u + 2u] = to_u8(c->slush);
        rgba_out[i * 4u + 3u] = to_u8(zwnd_cell_opacity(c));
    }
    return ZCONTRACT_OK;
}

static void digest_u32(struct zcontract_digest *d, uint32_t v)
{
    uint8_t b[4];
    for (int i = 0; i < 4; ++i) b[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    (void)zcontract_digest_update(d, b, sizeof b);
}

static void digest_f32(struct zcontract_digest *d, float v)
{
    uint32_t bits = 0;
    float norm = (v == 0.0f) ? 0.0f : v;
    memcpy(&bits, &norm, sizeof bits);
    digest_u32(d, bits);
}

enum zcontract_err zwnd_digest(const zwnd_state *ws, uint64_t *out)
{
    struct zcontract_digest d;
    size_t n;
    if (!ws || !out) return ZCONTRACT_INVALID_ARG;
    if (ws->magic != ZWND_MAGIC || !ws->cells) return ZCONTRACT_STALE_HANDLE;
    zcontract_digest_init(&d);
    digest_u32(&d, ws->width);
    digest_u32(&d, ws->height);
    digest_u32(&d, (uint32_t)(ws->step_count & 0xffffffffu));
    for (int i = 0; i < ZWND_WIPER_COUNT; ++i)
        digest_f32(&d, (float)ws->wipers[i].angle_rad);
    n = (size_t)ws->width * (size_t)ws->height;
    for (size_t i = 0; i < n; ++i) {
        digest_f32(&d, ws->cells[i].snow);
        digest_f32(&d, ws->cells[i].frost);
        digest_f32(&d, ws->cells[i].slush);
        digest_f32(&d, ws->cells[i].temp_c);
    }
    *out = zcontract_digest_finish(&d);
    return ZCONTRACT_OK;
}
