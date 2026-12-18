/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexr_internal.h"

#include <string.h>

enum {
    SEEN_CH = 1u,
    SEEN_COMP = 2u,
    SEEN_DATA = 4u,
    SEEN_DISP = 8u,
    SEEN_LINE = 16u,
    SEEN_ASPECT = 32u,
    SEEN_CENTER = 64u,
    SEEN_SWIDTH = 128u,
    SEEN_ALL = 255u
};

static int mark(uint8_t *seen, uint8_t bit)
{
    if ((*seen & bit) != 0u) return ZEXR_ERR_FORMAT;
    *seen = (uint8_t)(*seen | bit);
    return ZEXR_OK;
}

static int rd_name(struct zexr_rd *r, char *buf, size_t cap, size_t *len)
{
    size_t n = 0;
    while (n + 1u < cap) {
        uint8_t b;
        int rc = zexr_rd_u8(r, &b);
        if (rc != ZEXR_OK) return rc;
        buf[n++] = (char)b;
        if (b == 0u) {
            *len = n - 1u;
            return ZEXR_OK;
        }
    }
    return ZEXR_ERR_FORMAT;
}

static int rd_size(struct zexr_rd *r, uint32_t *sz)
{
    uint32_t n;
    int rc = zexr_rd_u32(r, &n);
    if (rc != ZEXR_OK) return rc;
    if ((size_t)n > r->n - r->i) return ZEXR_ERR_TRUNC;
    *sz = n;
    return ZEXR_OK;
}

static int attr_id(const char *name)
{
    if (strcmp(name, "channels") == 0) return 1;
    if (strcmp(name, "compression") == 0) return 2;
    if (strcmp(name, "dataWindow") == 0) return 3;
    if (strcmp(name, "displayWindow") == 0) return 4;
    if (strcmp(name, "lineOrder") == 0) return 5;
    if (strcmp(name, "pixelAspectRatio") == 0) return 6;
    if (strcmp(name, "screenWindowCenter") == 0) return 7;
    if (strcmp(name, "screenWindowWidth") == 0) return 8;
    return 0;
}

static int parse_flag(struct zexr_rd *r, uint32_t sz, const char *type,
                      const char *want, uint8_t bit, uint8_t *seen)
{
    uint8_t v;
    int rc;
    if (strcmp(type, want) != 0 || sz != 1u) return ZEXR_ERR_FORMAT;
    rc = zexr_rd_u8(r, &v);
    if (rc != ZEXR_OK) return rc;
    if (v != 0u) return ZEXR_ERR_FORMAT;
    return mark(seen, bit);
}

static int parse_box(struct zexr_rd *r, int32_t *x0, int32_t *y0, int32_t *x1,
                     int32_t *y1)
{
    int rc = zexr_rd_i32(r, x0);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_i32(r, y0);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_i32(r, x1);
    if (rc != ZEXR_OK) return rc;
    return zexr_rd_i32(r, y1);
}

static int parse_window(struct zexr_rd *r, struct zexr_view *v, uint8_t *seen,
                        const char *type, uint32_t sz, int data)
{
    int32_t x0, y0, x1, y1;
    int rc;
    if (strcmp(type, "box2i") != 0 || sz != 16u) return ZEXR_ERR_FORMAT;
    rc = parse_box(r, &x0, &y0, &x1, &y1);
    if (rc != ZEXR_OK) return rc;
    if (data) {
        v->data_x0 = x0;
        v->data_y0 = y0;
        v->data_x1 = x1;
        v->data_y1 = y1;
        return mark(seen, SEEN_DATA);
    }
    v->disp_x0 = x0;
    v->disp_y0 = y0;
    v->disp_x1 = x1;
    v->disp_y1 = y1;
    return mark(seen, SEEN_DISP);
}

static int parse_f32(struct zexr_rd *r, uint32_t sz, const char *type, float *o)
{
    uint32_t b;
    int rc;
    if (strcmp(type, "float") != 0 || sz != 4u) return ZEXR_ERR_FORMAT;
    rc = zexr_rd_u32(r, &b);
    if (rc != ZEXR_OK) return rc;
    *o = zexr_bits_f32(b);
    return ZEXR_OK;
}

static int parse_aspect(struct zexr_rd *r, struct zexr_view *v, uint8_t *seen,
                        const char *type, uint32_t sz)
{
    int rc = parse_f32(r, sz, type, &v->pixel_aspect);
    if (rc != ZEXR_OK) return rc;
    return mark(seen, SEEN_ASPECT);
}

static int parse_swidth(struct zexr_rd *r, struct zexr_view *v, uint8_t *seen,
                        const char *type, uint32_t sz)
{
    int rc = parse_f32(r, sz, type, &v->screen_width);
    if (rc != ZEXR_OK) return rc;
    return mark(seen, SEEN_SWIDTH);
}

static int parse_center(struct zexr_rd *r, struct zexr_view *v, uint8_t *seen,
                        const char *type, uint32_t sz)
{
    uint32_t a, b;
    int rc;
    if (strcmp(type, "v2f") != 0 || sz != 8u) return ZEXR_ERR_FORMAT;
    rc = zexr_rd_u32(r, &a);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_u32(r, &b);
    if (rc != ZEXR_OK) return rc;
    v->screen_cx = zexr_bits_f32(a);
    v->screen_cy = zexr_bits_f32(b);
    return mark(seen, SEEN_CENTER);
}

static int rd_u8s(struct zexr_rd *r, uint8_t *a, uint8_t *b, uint8_t *c,
                  uint8_t *d)
{
    int rc = zexr_rd_u8(r, a);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_u8(r, b);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_u8(r, c);
    if (rc != ZEXR_OK) return rc;
    return zexr_rd_u8(r, d);
}

static int channel_ok(uint8_t pl, uint8_t z0, uint8_t z1, uint8_t z2,
                      int32_t xs, int32_t ys, int32_t pt)
{
    if (pl > 1u) return ZEXR_ERR_FORMAT;
    if (z0 != 0u || z1 != 0u || z2 != 0u) return ZEXR_ERR_FORMAT;
    if (xs != 1 || ys != 1) return ZEXR_ERR_FORMAT;
    if (pt != ZEXR_HALF && pt != ZEXR_FLOAT) return ZEXR_ERR_FORMAT;
    return ZEXR_OK;
}

static int channel_tail(struct zexr_rd *r, int32_t *pt)
{
    uint8_t pl, z0, z1, z2;
    int32_t xs, ys;
    int rc = zexr_rd_i32(r, pt);
    if (rc != ZEXR_OK) return rc;
    rc = rd_u8s(r, &pl, &z0, &z1, &z2);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_i32(r, &xs);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_i32(r, &ys);
    if (rc != ZEXR_OK) return rc;
    return channel_ok(pl, z0, z1, z2, xs, ys, *pt);
}

static int take_channel(struct zexr_rd *r, size_t end, char *name, int32_t *pixel,
                        int n)
{
    uint8_t b = 0, z = 0;
    int32_t pt = 0;
    int rc;
    if (r->i >= end) return ZEXR_ERR_FORMAT;
    rc = zexr_rd_u8(r, &b);
    if (rc != ZEXR_OK) return rc;
    *name = (char)b;
    if (b == 0u) return ZEXR_OK;
    if (r->i >= end) return ZEXR_ERR_FORMAT;
    rc = zexr_rd_u8(r, &z);
    if (rc != ZEXR_OK) return rc;
    if (z != 0u) return ZEXR_ERR_FORMAT;
    if (end - r->i < 16u) return ZEXR_ERR_FORMAT;
    rc = channel_tail(r, &pt);
    if (rc != ZEXR_OK) return rc;
    if (n == 0) *pixel = pt;
    else if (pt != *pixel) return ZEXR_ERR_FORMAT;
    return ZEXR_OK;
}

static int names_ok(const char *nm, int n)
{
    const char *want = "BGR";
    int i;
    if (n != 3 && n != 4) return 0;
    if (n == 4) want = "ABGR";
    for (i = 0; i < n; i++) {
        if (nm[i] != want[i]) return 0;
    }
    return 1;
}

static int finish_channels(struct zexr_view *v, uint8_t *seen, const char *nm,
                           int n, int32_t pixel)
{
    if (!names_ok(nm, n)) return ZEXR_ERR_FORMAT;
    v->channels = (uint8_t)n;
    v->pixel = (uint8_t)pixel;
    return mark(seen, SEEN_CH);
}

static int parse_channels(struct zexr_rd *r, struct zexr_view *v, uint8_t *seen,
                          const char *type, uint32_t sz)
{
    size_t end;
    char nm[4];
    int n = 0;
    int32_t pixel = 0;
    int rc;
    if (strcmp(type, "chlist") != 0) return ZEXR_ERR_FORMAT;
    if (sz == 0u) return ZEXR_ERR_FORMAT;
    if ((size_t)sz > r->n - r->i) return ZEXR_ERR_TRUNC;
    end = r->i + sz;
    while (r->i < end) {
        char name = 0;
        rc = take_channel(r, end, &name, &pixel, n);
        if (rc != ZEXR_OK) return rc;
        if (name == 0) {
            if (r->i != end) return ZEXR_ERR_FORMAT;
            return finish_channels(v, seen, nm, n, pixel);
        }
        if (n >= 4) return ZEXR_ERR_FORMAT;
        nm[n++] = name;
    }
    return ZEXR_ERR_FORMAT;
}

static int dispatch(struct zexr_rd *r, struct zexr_view *v, uint8_t *seen,
                    const char *name, const char *type, uint32_t sz)
{
    switch (attr_id(name)) {
    case 1:
        return parse_channels(r, v, seen, type, sz);
    case 2:
        return parse_flag(r, sz, type, "compression", SEEN_COMP, seen);
    case 3:
        return parse_window(r, v, seen, type, sz, 1);
    case 4:
        return parse_window(r, v, seen, type, sz, 0);
    case 5:
        return parse_flag(r, sz, type, "lineOrder", SEEN_LINE, seen);
    case 6:
        return parse_aspect(r, v, seen, type, sz);
    case 7:
        return parse_center(r, v, seen, type, sz);
    case 8:
        return parse_swidth(r, v, seen, type, sz);
    default:
        return ZEXR_ERR_FORMAT;
    }
}

int zexr_read_header(struct zexr_rd *r, struct zexr_view *v)
{
    uint32_t magic = 0, ver = 0;
    uint8_t seen = 0;
    int rc = zexr_rd_u32(r, &magic);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_u32(r, &ver);
    if (rc != ZEXR_OK) return rc;
    if (magic != (uint32_t)ZEXR_MAGIC || ver != (uint32_t)ZEXR_VER)
        return ZEXR_ERR_FORMAT;
    memset(v, 0, sizeof *v);
    for (;;) {
        char name[32], type[32];
        size_t nlen = 0, tlen = 0;
        uint32_t sz = 0;
        rc = rd_name(r, name, sizeof name, &nlen);
        if (rc != ZEXR_OK) return rc;
        if (nlen == 0u) break;
        rc = rd_name(r, type, sizeof type, &tlen);
        if (rc != ZEXR_OK) return rc;
        if (tlen == 0u) return ZEXR_ERR_FORMAT;
        rc = rd_size(r, &sz);
        if (rc != ZEXR_OK) return rc;
        rc = dispatch(r, v, &seen, name, type, sz);
        if (rc != ZEXR_OK) return rc;
    }
    if (seen != SEEN_ALL) return ZEXR_ERR_FORMAT;
    return ZEXR_OK;
}
