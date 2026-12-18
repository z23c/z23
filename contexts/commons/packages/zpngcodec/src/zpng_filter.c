/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpng_internal.h"

static int iabs(int v)
{
    return v < 0 ? -v : v;
}

static uint8_t paeth(int a, int b, int c)
{
    int p = a + b - c;
    int pa = iabs(p - a);
    int pb = iabs(p - b);
    int pc = iabs(p - c);
    if (pa <= pb && pa <= pc) return (uint8_t)a;
    if (pb <= pc) return (uint8_t)b;
    return (uint8_t)c;
}

static uint8_t left_of(const uint8_t *row, int i, int bpp)
{
    if (i < bpp) return 0;
    return row[i - bpp];
}

static uint8_t up_of(const uint8_t *prev, int i)
{
    if (!prev) return 0;
    return prev[i];
}

static uint8_t up_left(const uint8_t *prev, int i, int bpp)
{
    if (!prev || i < bpp) return 0;
    return prev[i - bpp];
}

static uint8_t predict(int filt, uint8_t a, uint8_t b, uint8_t c)
{
    if (filt == ZPNG_FILT_SUB) return a;
    if (filt == ZPNG_FILT_UP) return b;
    if (filt == ZPNG_FILT_AVG) return (uint8_t)(((unsigned)a + (unsigned)b) / 2u);
    if (filt == ZPNG_FILT_PAETH) return paeth(a, b, c);
    return 0;
}

int zpngi_filter_row(const uint8_t *raw, const uint8_t *prev, int n, int bpp,
                     int filt, uint8_t *dst)
{
    int i;
    if (filt < ZPNG_FILT_NONE || filt > ZPNG_FILT_PAETH) return ZPNG_ERR_FILTER;
    dst[0] = (uint8_t)filt;
    for (i = 0; i < n; i++) {
        uint8_t a = left_of(raw, i, bpp);
        uint8_t b = up_of(prev, i);
        uint8_t c = up_left(prev, i, bpp);
        dst[i + 1] = (uint8_t)(raw[i] - predict(filt, a, b, c));
    }
    return ZPNG_OK;
}

int zpngi_unfilter_row(const uint8_t *src, const uint8_t *prev, int n, int bpp,
                       uint8_t *raw)
{
    int filt = src[0];
    int i;
    if (filt > ZPNG_FILT_PAETH) return ZPNG_ERR_FILTER;
    for (i = 0; i < n; i++) {
        uint8_t a = left_of(raw, i, bpp);
        uint8_t b = up_of(prev, i);
        uint8_t c = up_left(prev, i, bpp);
        raw[i] = (uint8_t)(src[i + 1] + predict(filt, a, b, c));
    }
    return ZPNG_OK;
}

static int score_row(const uint8_t *filt, int n)
{
    int i, s = 0;
    for (i = 0; i < n; i++) {
        int v = filt[i + 1];
        if (v >= 128) v -= 256;
        if (v < 0) v = -v;
        s += v;
    }
    return s;
}

int zpngi_pick_filter(const uint8_t *raw, const uint8_t *prev, int n, int bpp,
                      uint8_t *dst)
{
    uint8_t tmp[ZPNG_MAX_DIM * 4 + 1];
    int best = ZPNG_FILT_NONE;
    int bests = 0x7fffffff;
    int f;
    for (f = ZPNG_FILT_NONE; f <= ZPNG_FILT_PAETH; f++) {
        int s;
        int rc = zpngi_filter_row(raw, prev, n, bpp, f, tmp);
        if (rc) return rc;
        s = score_row(tmp, n);
        if (s < bests) {
            bests = s;
            best = f;
        }
    }
    return zpngi_filter_row(raw, prev, n, bpp, best, dst);
}
