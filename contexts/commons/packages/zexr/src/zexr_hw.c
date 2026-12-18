/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexr_internal.h"

#include <string.h>

static void put_cstr(struct zexr_wr *w, const char *s)
{
    zexr_wr_bytes(w, s, strlen(s) + 1u);
}

static void put_head(struct zexr_wr *w, const char *name, const char *type,
                     uint32_t size)
{
    put_cstr(w, name);
    put_cstr(w, type);
    zexr_wr_u32(w, size);
}

static void put_channel(struct zexr_wr *w, char name, int32_t pixel)
{
    char nm[2];
    nm[0] = name;
    nm[1] = 0;
    zexr_wr_bytes(w, nm, 2);
    zexr_wr_i32(w, pixel);
    zexr_wr_u8(w, 0);
    zexr_wr_u8(w, 0);
    zexr_wr_u8(w, 0);
    zexr_wr_u8(w, 0);
    zexr_wr_i32(w, 1);
    zexr_wr_i32(w, 1);
}

static void put_channels(struct zexr_wr *w, const struct zexr_view *v)
{
    static const char order[] = "ABGR";
    uint32_t n = 3u;
    uint32_t i;
    int base = 1;
    if (v->channels == ZEXR_RGBA) {
        n = 4u;
        base = 0;
    }
    put_head(w, "channels", "chlist", n * 18u + 1u);
    for (i = 0; i < n; i++)
        put_channel(w, order[base + (int)i], (int32_t)v->pixel);
    zexr_wr_u8(w, 0);
}

static void put_box(struct zexr_wr *w, const char *name, int32_t x0, int32_t y0,
                    int32_t x1, int32_t y1)
{
    put_head(w, name, "box2i", 16u);
    zexr_wr_i32(w, x0);
    zexr_wr_i32(w, y0);
    zexr_wr_i32(w, x1);
    zexr_wr_i32(w, y1);
}

static void put_u8_attr(struct zexr_wr *w, const char *name, const char *type,
                        uint8_t v)
{
    put_head(w, name, type, 1u);
    zexr_wr_u8(w, v);
}

static void put_f32_attr(struct zexr_wr *w, const char *name, float v)
{
    put_head(w, name, "float", 4u);
    zexr_wr_u32(w, zexr_f32_bits(v));
}

int zexr_write_header(struct zexr_wr *w, const struct zexr_view *v)
{
    zexr_wr_u32(w, (uint32_t)ZEXR_MAGIC);
    zexr_wr_u32(w, (uint32_t)ZEXR_VER);
    put_channels(w, v);
    put_u8_attr(w, "compression", "compression", 0);
    put_box(w, "dataWindow", v->data_x0, v->data_y0, v->data_x1, v->data_y1);
    put_box(w, "displayWindow", v->disp_x0, v->disp_y0, v->disp_x1, v->disp_y1);
    put_u8_attr(w, "lineOrder", "lineOrder", 0);
    put_f32_attr(w, "pixelAspectRatio", v->pixel_aspect);
    put_head(w, "screenWindowCenter", "v2f", 8u);
    zexr_wr_u32(w, zexr_f32_bits(v->screen_cx));
    zexr_wr_u32(w, zexr_f32_bits(v->screen_cy));
    put_f32_attr(w, "screenWindowWidth", v->screen_width);
    zexr_wr_u8(w, 0);
    if (w->err != ZEXR_OK) return w->err;
    return ZEXR_OK;
}
