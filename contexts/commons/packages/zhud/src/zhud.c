/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zhud core: validation, viewport setup, UTF-8 stepping and the replay digest.
 */
#include "zhud_internal.h"

#include <string.h>

#define ZHUD_FNV_BASIS UINT64_C(0xcbf29ce484222325)
#define ZHUD_FNV_PRIME UINT64_C(0x100000001b3)
#define ZHUD_DIGEST_LIMIT 1e12

bool zhud_in_range(double v, double lo, double hi)
{
    return v >= lo && v <= hi;
}

bool zhud_overlaps(const void *a, size_t a_bytes, const void *b,
                   size_t b_bytes)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (a_bytes == 0 || b_bytes == 0)
        return false;
    return x < y ? y - x < a_bytes : x - y < b_bytes;
}

bool zhud_viewport_ok(const zhud_viewport *vp)
{
    if (vp == NULL)
        return false;
    if (!(vp->width > 0.0 && vp->width <= 65536.0 &&
          vp->height > 0.0 && vp->height <= 65536.0))
        return false;
    if (!(vp->scale > 0.0 && vp->scale <= 64.0))
        return false;
    return zhud_in_range(vp->safe_left, 0.0, vp->width) &&
           zhud_in_range(vp->safe_right, 0.0, vp->width) &&
           zhud_in_range(vp->safe_top, 0.0, vp->height) &&
           zhud_in_range(vp->safe_bottom, 0.0, vp->height);
}

zhud_status zhud_viewport_init(zhud_viewport *vp, double width, double height)
{
    if (vp == NULL)
        return ZHUD_ERR_ARG;
    double sx = width / 1280.0;
    double sy = height / 720.0;
    zhud_viewport next = {
        .width = width, .height = height, .scale = sx < sy ? sx : sy
    };
    if (!zhud_viewport_ok(&next))
        return ZHUD_ERR_RANGE;
    *vp = next;
    return ZHUD_OK;
}

static uint32_t utf8_length(uint8_t lead, uint32_t *min, uint32_t *bits)
{
    if (lead < 0x80) {
        *min = 1;
        *bits = lead;
        return 1;
    }
    if (lead >= 0xc0 && lead < 0xe0) {
        *min = 0x80;
        *bits = lead & 0x1fu;
        return 2;
    }
    if (lead >= 0xe0 && lead < 0xf0) {
        *min = 0x800;
        *bits = lead & 0x0fu;
        return 3;
    }
    if (lead >= 0xf0 && lead < 0xf8) {
        *min = 0x10000;
        *bits = lead & 0x07u;
        return 4;
    }
    return 0;
}

uint32_t zhud_utf8_step(const char *s, uint32_t len, uint32_t pos)
{
    uint32_t min = 0, cp = 0;
    uint32_t n = utf8_length((uint8_t)s[pos], &min, &cp);
    if (n == 0 || n > len - pos)
        return 0;
    for (uint32_t i = 1; i < n; ++i) {
        uint8_t c = (uint8_t)s[pos + i];
        if ((c & 0xc0u) != 0x80u)
            return 0;
        cp = (cp << 6) | (c & 0x3fu);
    }
    if (cp < min || cp > 0x10ffffu || (cp >= 0xd800u && cp <= 0xdfffu))
        return 0;
    return n;
}

double zhud_sqrt(double v)
{
    if (!(v > 0.0))
        return 0.0;
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof bits);
    bits = (bits >> 1) + UINT64_C(0x1ff8000000000000);
    double r = 0.0;
    memcpy(&r, &bits, sizeof r);
    for (int i = 0; i < 6; ++i)
        r = 0.5 * (r + v / r);
    return r;
}

/* ---------- digest ---------- */

struct digest {
    uint64_t h;
    bool bad;
};

static void put_u64(struct digest *d, uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        d->h = (d->h ^ ((v >> (8 * i)) & 0xffu)) * ZHUD_FNV_PRIME;
}

static void put_real(struct digest *d, double v)
{
    if (!zhud_in_range(v, -ZHUD_DIGEST_LIMIT, ZHUD_DIGEST_LIMIT)) {
        d->bad = true;
        return;
    }
    double q = v * 1000.0;
    put_u64(d, (uint64_t)(int64_t)(q < 0.0 ? q - 0.5 : q + 0.5));
}

static void put_geometry(struct digest *d, const zhud_frame *f)
{
    put_u64(d, f->rect_count);
    for (uint32_t i = 0; i < f->rect_count; ++i) {
        put_real(d, f->rects[i].x);
        put_real(d, f->rects[i].y);
        put_real(d, f->rects[i].w);
        put_real(d, f->rects[i].h);
    }
    put_u64(d, f->projection_count);
    for (uint32_t i = 0; i < f->projection_count; ++i) {
        const zhud_projection *p = &f->projections[i];
        put_real(d, p->screen_x);
        put_real(d, p->screen_y);
        put_real(d, p->arrow_x);
        put_real(d, p->arrow_y);
        put_u64(d, (p->behind_camera ? 1u : 0u) | (p->off_screen ? 2u : 0u));
    }
}

static void put_content(struct digest *d, const zhud_frame *f)
{
    put_u64(d, f->line_count);
    for (uint32_t i = 0; i < f->line_count; ++i) {
        put_u64(d, f->lines[i].offset);
        put_u64(d, f->lines[i].length);
        put_u64(d, f->lines[i].columns);
    }
    put_u64(d, f->blip_count);
    for (uint32_t i = 0; i < f->blip_count; ++i) {
        put_real(d, f->blips[i].x);
        put_real(d, f->blips[i].y);
        put_real(d, f->blips[i].distance);
        put_u64(d, f->blips[i].clamped ? 1u : 0u);
    }
    put_u64(d, f->popup_count);
    for (uint32_t i = 0; i < f->popup_count; ++i) {
        put_real(d, f->popups[i].x);
        put_real(d, f->popups[i].y);
        put_real(d, f->popups[i].alpha);
        put_u64(d, f->popups[i].color);
    }
}

static bool frame_ok(const zhud_frame *f)
{
    return (f->rect_count == 0 || f->rects != NULL) &&
           (f->projection_count == 0 || f->projections != NULL) &&
           (f->line_count == 0 || f->lines != NULL) &&
           (f->blip_count == 0 || f->blips != NULL) &&
           (f->popup_count == 0 || f->popups != NULL);
}

zhud_status zhud_digest(const zhud_frame *frame, uint64_t *out)
{
    if (frame == NULL || out == NULL || !frame_ok(frame))
        return ZHUD_ERR_ARG;
    struct digest d = { .h = ZHUD_FNV_BASIS };
    put_geometry(&d, frame);
    put_content(&d, frame);
    if (d.bad)
        return ZHUD_ERR_RANGE;
    *out = d.h;
    return ZHUD_OK;
}
