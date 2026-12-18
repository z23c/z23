/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexr_internal.h"

unsigned zexr_value(unsigned x)
{
    return x;
}

const char *zexr_err_str(int err)
{
    switch (err) {
    case ZEXR_OK: return "ok";
    case ZEXR_ERR_NULL: return "null input";
    case ZEXR_ERR_RANGE: return "range";
    case ZEXR_ERR_FORMAT: return "format";
    case ZEXR_ERR_TRUNC: return "truncated";
    case ZEXR_ERR_OVERFLOW: return "overflow";
    case ZEXR_ERR_SMALL: return "buffer too small";
    case ZEXR_ERR_ALIAS: return "aliased buffers";
    default: return "unknown";
    }
}

int zexr_view_init(struct zexr_view *v, int32_t width, int32_t height,
                   uint8_t channels, uint8_t pixel)
{
    if (v == NULL) return ZEXR_ERR_NULL;
    if (width <= 0 || height <= 0) return ZEXR_ERR_RANGE;
    if (channels != ZEXR_RGB && channels != ZEXR_RGBA) return ZEXR_ERR_RANGE;
    if (pixel != ZEXR_HALF && pixel != ZEXR_FLOAT) return ZEXR_ERR_RANGE;
    v->data_x0 = 0;
    v->data_y0 = 0;
    v->data_x1 = width - 1;
    v->data_y1 = height - 1;
    v->disp_x0 = 0;
    v->disp_y0 = 0;
    v->disp_x1 = width - 1;
    v->disp_y1 = height - 1;
    v->channels = channels;
    v->pixel = pixel;
    v->pixel_aspect = 1.0f;
    v->screen_cx = 0.0f;
    v->screen_cy = 0.0f;
    v->screen_width = 1.0f;
    return ZEXR_OK;
}

static int metrics(const struct zexr_view *v, uint32_t *w, uint32_t *h,
                   uint32_t *row)
{
    uint32_t dw, dh;
    int rc;
    if (v == NULL || w == NULL || h == NULL || row == NULL) return ZEXR_ERR_NULL;
    if (v->channels != ZEXR_RGB && v->channels != ZEXR_RGBA) return ZEXR_ERR_RANGE;
    if (v->pixel != ZEXR_HALF && v->pixel != ZEXR_FLOAT) return ZEXR_ERR_RANGE;
    rc = zexr_box_span(v->data_x0, v->data_x1, &dw);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_box_span(v->data_y0, v->data_y1, &dh);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_box_span(v->disp_x0, v->disp_x1, row);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_box_span(v->disp_y0, v->disp_y1, row);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_row_bytes(dw, v->channels, v->pixel, row);
    if (rc != ZEXR_OK) return rc;
    *w = dw;
    *h = dh;
    return ZEXR_OK;
}

static int emit(struct zexr_wr *w, const float *pix, const struct zexr_view *v,
                uint32_t width, uint32_t height, uint32_t row)
{
    int rc = zexr_write_header(w, v);
    if (rc != ZEXR_OK) return rc;
    return zexr_write_body(w, pix, v, width, height, row);
}

static int open_in(const uint8_t *in, size_t n, struct zexr_view *v, size_t *table,
                   uint32_t *w, uint32_t *h, uint32_t *row)
{
    struct zexr_rd r;
    int rc;
    if (in == NULL || v == NULL || table == NULL) return ZEXR_ERR_NULL;
    r.p = in;
    r.n = n;
    r.i = 0;
    rc = zexr_read_header(&r, v);
    if (rc != ZEXR_OK) return rc;
    rc = metrics(v, w, h, row);
    if (rc != ZEXR_OK) return rc;
    *table = r.i;
    return ZEXR_OK;
}

int zexr_encode(const float *pix, size_t pix_n, const struct zexr_view *view,
                uint8_t *out, size_t cap, size_t *out_len)
{
    struct zexr_wr w;
    uint32_t width, height, row;
    uint64_t need;
    int rc;
    if (pix == NULL || view == NULL || out == NULL || out_len == NULL)
        return ZEXR_ERR_NULL;
    rc = metrics(view, &width, &height, &row);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_float_count(width, height, view->channels, &need);
    if (rc != ZEXR_OK) return rc;
    if (need > pix_n) return ZEXR_ERR_SMALL;
    if (pix_n > SIZE_MAX / sizeof(float)) return ZEXR_ERR_OVERFLOW;
    if (zexr_overlap(pix, pix_n * sizeof(float), out, cap)) return ZEXR_ERR_ALIAS;
    w.p = NULL;
    w.cap = 0;
    w.i = 0;
    w.err = ZEXR_OK;
    rc = emit(&w, pix, view, width, height, row);
    if (rc != ZEXR_OK) return rc;
    if (w.i > cap) return ZEXR_ERR_SMALL;
    w.p = out;
    w.cap = cap;
    w.i = 0;
    w.err = ZEXR_OK;
    rc = emit(&w, pix, view, width, height, row);
    if (rc != ZEXR_OK) return rc;
    *out_len = w.i;
    return ZEXR_OK;
}

int zexr_decode(const uint8_t *in, size_t in_len, float *pix, size_t pix_n,
                struct zexr_view *view)
{
    struct zexr_view tmp;
    size_t table = 0;
    uint32_t w, h, row;
    int rc;
    if (in == NULL || pix == NULL || view == NULL) return ZEXR_ERR_NULL;
    if (pix_n > SIZE_MAX / sizeof(float)) return ZEXR_ERR_OVERFLOW;
    if (zexr_overlap(in, in_len, pix, pix_n * sizeof(float))) return ZEXR_ERR_ALIAS;
    rc = open_in(in, in_len, &tmp, &table, &w, &h, &row);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_load_body(in, in_len, table, pix, pix_n, &tmp, w, h, row);
    if (rc != ZEXR_OK) return rc;
    *view = tmp;
    return ZEXR_OK;
}

int zexr_probe(const uint8_t *in, size_t in_len, struct zexr_view *view)
{
    struct zexr_view tmp;
    size_t table = 0;
    uint32_t w, h, row;
    int rc;
    if (in == NULL || view == NULL) return ZEXR_ERR_NULL;
    rc = open_in(in, in_len, &tmp, &table, &w, &h, &row);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_load_body(in, in_len, table, NULL, 0, &tmp, w, h, row);
    if (rc != ZEXR_OK) return rc;
    *view = tmp;
    return ZEXR_OK;
}
