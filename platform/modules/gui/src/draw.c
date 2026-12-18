/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: clipped XRGB8888 primitives. Antialiasing uses integer 4x4
 * subsampling so output is identical on every compiler and libm. */
#include "gui/draw.h"

#include <stdlib.h>

struct gui_surface gui_surface_from_frame(const struct gui_cpu_frame *f)
{
    struct gui_surface s = { .px = f->pixels, .w = f->width, .h = f->height,
                             .stride = f->stride_px };
    s.clip = (struct gui_rect){ 0, 0, f->width, f->height };
    return s;
}

bool gui_rect_intersect(struct gui_rect a, struct gui_rect b,
                        struct gui_rect *out)
{
    int64_t x0 = a.x > b.x ? a.x : b.x;
    int64_t y0 = a.y > b.y ? a.y : b.y;
    int64_t x1 = (int64_t)a.x + a.w < (int64_t)b.x + b.w ? (int64_t)a.x + a.w
                                                          : (int64_t)b.x + b.w;
    int64_t y1 = (int64_t)a.y + a.h < (int64_t)b.y + b.h ? (int64_t)a.y + a.h
                                                          : (int64_t)b.y + b.h;
    if (a.w <= 0 || a.h <= 0 || b.w <= 0 || b.h <= 0 || x1 <= x0 || y1 <= y0) {
        if (out) *out = (struct gui_rect){ 0, 0, 0, 0 };
        return false;
    }
    if (out) *out = (struct gui_rect){ (int32_t)x0, (int32_t)y0,
                                       (int32_t)(x1 - x0), (int32_t)(y1 - y0) };
    return true;
}

struct gui_rect gui_rect_union(struct gui_rect a, struct gui_rect b)
{
    if (a.w <= 0 || a.h <= 0) return b;
    if (b.w <= 0 || b.h <= 0) return a;
    int32_t x0 = a.x < b.x ? a.x : b.x, y0 = a.y < b.y ? a.y : b.y;
    int32_t x1 = a.x + a.w > b.x + b.w ? a.x + a.w : b.x + b.w;
    int32_t y1 = a.y + a.h > b.y + b.h ? a.y + a.h : b.y + b.h;
    return (struct gui_rect){ x0, y0, x1 - x0, y1 - y0 };
}

bool gui_rect_contains(struct gui_rect r, int32_t x, int32_t y)
{
    return x >= r.x && y >= r.y && x < r.x + r.w && y < r.y + r.h;
}

bool gui_clip_push(struct gui_surface *s, struct gui_rect r)
{
    if (s->depth >= GUI_CLIP_DEPTH) return false;
    s->stack[s->depth++] = s->clip;
    struct gui_rect out;
    if (!gui_rect_intersect(s->clip, r, &out)) out = (struct gui_rect){ 0, 0, 0, 0 };
    s->clip = out;
    return true;
}

void gui_clip_pop(struct gui_surface *s)
{
    if (s->depth > 0) s->clip = s->stack[--s->depth];
}

static uint32_t mix(uint32_t dst, uint32_t src, uint32_t a /* 0..255 */)
{
    uint32_t ia = 255u - a;
    uint32_t r = gui_div255(((dst >> 16) & 255u) * ia + ((src >> 16) & 255u) * a);
    uint32_t g = gui_div255(((dst >> 8) & 255u) * ia + ((src >> 8) & 255u) * a);
    uint32_t b = gui_div255((dst & 255u) * ia + (src & 255u) * a);
    return (r << 16) | (g << 8) | b;
}

static void put_cov(struct gui_surface *s, int32_t x, int32_t y, uint32_t color,
                    uint32_t cov)
{
    if (!cov || !gui_rect_contains(s->clip, x, y)) return;
    uint32_t *p = &s->px[(size_t)y * (size_t)s->stride + (size_t)x];
    *p = cov >= 255u ? color : mix(*p, color, cov);
}

void gui_fill_rect(struct gui_surface *s, struct gui_rect r, uint32_t color)
{
    struct gui_rect c;
    if (!gui_rect_intersect(r, s->clip, &c)) return;
    for (int32_t y = c.y; y < c.y + c.h; y++) {
        uint32_t *row = s->px + (size_t)y * (size_t)s->stride;
        for (int32_t x = c.x; x < c.x + c.w; x++) row[x] = color;
    }
}

void gui_fill_rect_blend(struct gui_surface *s, struct gui_rect r,
                         uint32_t color, uint8_t alpha)
{
    if (alpha == 0) return;
    if (alpha == 255) { gui_fill_rect(s, r, color); return; }
    struct gui_rect c;
    if (!gui_rect_intersect(r, s->clip, &c)) return;
    uint32_t a = alpha, ia = 255u - a;
    uint32_t sr = ((color >> 16) & 255u) * a;
    uint32_t sg = ((color >> 8) & 255u) * a;
    uint32_t sb = (color & 255u) * a;
    for (int32_t y = c.y; y < c.y + c.h; y++) {
        uint32_t *row = s->px + (size_t)y * (size_t)s->stride;
        for (int32_t x = c.x; x < c.x + c.w; x++) {
            uint32_t d = row[x];
            uint32_t rr = gui_div255(((d >> 16) & 255u) * ia + sr);
            uint32_t gg = gui_div255(((d >> 8) & 255u) * ia + sg);
            uint32_t bb = gui_div255((d & 255u) * ia + sb);
            row[x] = (rr << 16) | (gg << 8) | bb;
        }
    }
}

/* Min/max |delta| across the 4 subsample centres of pixel p relative to c4. */
static void sub_span(int32_t p, int32_t c4, int64_t *lo, int64_t *hi)
{
    int64_t d0 = (int64_t)p * 8 + 1 - (int64_t)c4 * 2;
    int64_t d1 = d0 + 6;
    if (d0 >= 0) { *lo = d0; *hi = d1; }
    else if (d1 <= 0) { *lo = -d1; *hi = -d0; }
    else { *lo = 0; *hi = -d0 > d1 ? -d0 : d1; }
}

/* Coverage 0..255 of pixel (px,py) by a disc of radius r centred at (cx,cy)
 * given in quarter pixels. 16 subsamples, exact integer arithmetic. */
static uint32_t disc_cov(int32_t px, int32_t py, int32_t cx4, int32_t cy4,
                         int32_t r4)
{
    int64_t xlo, xhi, ylo, yhi, r2 = (int64_t)r4 * r4 * 4;
    sub_span(px, cx4, &xlo, &xhi);
    sub_span(py, cy4, &ylo, &yhi);
    if (xhi * xhi + yhi * yhi <= r2) return 255u;
    if (xlo * xlo + ylo * ylo > r2) return 0u;
    int32_t in = 0;
    for (int32_t sy = 0; sy < 4; sy++) {
        int64_t dy = (int64_t)(py * 4 + sy) * 2 + 1 - (int64_t)cy4 * 2;
        int64_t dy2 = dy * dy;
        for (int32_t sx = 0; sx < 4; sx++) {
            int64_t dx = (int64_t)(px * 4 + sx) * 2 + 1 - (int64_t)cx4 * 2;
            if (dx * dx + dy2 <= r2) in++;
        }
    }
    return (uint32_t)(in * 255 / 16);
}

static void fill_round_corner(struct gui_surface *s, int32_t ox, int32_t oy,
                              int32_t ccx4, int32_t ccy4, int32_t rad,
                              uint32_t color)
{
    struct gui_rect cb;
    if (!gui_rect_intersect((struct gui_rect){ ox, oy, rad, rad }, s->clip, &cb))
        return;
    int32_t rad4 = rad * 4;
    for (int32_t y = cb.y; y < cb.y + cb.h; y++) {
        uint32_t *row = s->px + (size_t)y * (size_t)s->stride;
        for (int32_t x = cb.x; x < cb.x + cb.w; x++) {
            uint32_t cov = disc_cov(x, y, ccx4, ccy4, rad4);
            if (cov) row[x] = cov >= 255u ? color : mix(row[x], color, cov);
        }
    }
}

void gui_fill_round_rect(struct gui_surface *s, struct gui_rect r,
                         int32_t radius, uint32_t color)
{
    if (r.w <= 0 || r.h <= 0) return;
    int32_t rad = radius;
    if (rad > r.w / 2) rad = r.w / 2;
    if (rad > r.h / 2) rad = r.h / 2;
    if (rad <= 0) { gui_fill_rect(s, r, color); return; }
    gui_fill_rect(s, (struct gui_rect){ r.x, r.y + rad, r.w, r.h - 2 * rad }, color);
    gui_fill_rect(s, (struct gui_rect){ r.x + rad, r.y, r.w - 2 * rad, rad }, color);
    gui_fill_rect(s, (struct gui_rect){ r.x + rad, r.y + r.h - rad, r.w - 2 * rad, rad }, color);
    for (int32_t cy = 0; cy < 2; cy++)
        for (int32_t cx = 0; cx < 2; cx++) {
            int32_t ox = cx ? r.x + r.w - rad : r.x;
            int32_t oy = cy ? r.y + r.h - rad : r.y;
            int32_t ccx4 = (cx ? ox : ox + rad) * 4;
            int32_t ccy4 = (cy ? oy : oy + rad) * 4;
            fill_round_corner(s, ox, oy, ccx4, ccy4, rad, color);
        }
}

void gui_stroke_rect(struct gui_surface *s, struct gui_rect r, int32_t t,
                     uint32_t color)
{
    if (t <= 0 || r.w <= 0 || r.h <= 0) return;
    if (t * 2 >= r.w || t * 2 >= r.h) { gui_fill_rect(s, r, color); return; }
    gui_fill_rect(s, (struct gui_rect){ r.x, r.y, r.w, t }, color);
    gui_fill_rect(s, (struct gui_rect){ r.x, r.y + r.h - t, r.w, t }, color);
    gui_fill_rect(s, (struct gui_rect){ r.x, r.y + t, t, r.h - 2 * t }, color);
    gui_fill_rect(s, (struct gui_rect){ r.x + r.w - t, r.y + t, t, r.h - 2 * t }, color);
}

void gui_line(struct gui_surface *s, int32_t x0, int32_t y0, int32_t x1,
              int32_t y1, uint32_t color)
{
    int32_t dx = abs(x1 - x0), dy = -abs(y1 - y0);
    int32_t sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1;
    int32_t err = dx + dy;
    for (int guard = 0; guard < 1 << 20; guard++) {
        put_cov(s, x0, y0, color, 255u);
        if (x0 == x1 && y0 == y1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) { err += dy; x0 += sx; }
        if (e2 <= dx) { err += dx; y0 += sy; }
    }
}

void gui_fill_circle(struct gui_surface *s, int32_t cx, int32_t cy,
                     int32_t radius, uint32_t color)
{
    if (radius <= 0) return;
    struct gui_rect cb;
    struct gui_rect box = { cx - radius, cy - radius, 2 * radius + 1, 2 * radius + 1 };
    if (!gui_rect_intersect(box, s->clip, &cb)) return;
    int32_t cx4 = cx * 4 + 2, cy4 = cy * 4 + 2, r4 = radius * 4;
    for (int32_t y = cb.y; y < cb.y + cb.h; y++) {
        uint32_t *row = s->px + (size_t)y * (size_t)s->stride;
        for (int32_t x = cb.x; x < cb.x + cb.w; x++) {
            uint32_t cov = disc_cov(x, y, cx4, cy4, r4);
            if (cov) row[x] = cov >= 255u ? color : mix(row[x], color, cov);
        }
    }
}

void gui_blit_mask(struct gui_surface *s, struct gui_rect dst,
                   const uint8_t *mask, int32_t mw, int32_t mh, uint32_t color)
{
    if (!mask || mw <= 0 || mh <= 0 || dst.w <= 0 || dst.h <= 0) return;
    struct gui_rect visible, bounds = {0, 0, s->w, s->h};
    if (!gui_rect_intersect(s->clip, bounds, &visible) ||
        !gui_rect_intersect(dst, visible, &visible)) return;
    /* Clip before walking pixels, but sample relative to the original dst.
     * Widen before subtraction: a visible pixel can be INT32_MAX from dst. */
    for (int32_t y = visible.y; y < visible.y + visible.h; y++) {
        int32_t my = (int32_t)(((int64_t)y - dst.y) * mh / dst.h);
        const uint8_t *mrow = mask + (size_t)my * (size_t)mw;
        uint32_t *drow = s->px + (size_t)y * (size_t)s->stride;
        for (int32_t x = visible.x; x < visible.x + visible.w; x++) {
            int32_t mx = (int32_t)(((int64_t)x - dst.x) * mw / dst.w);
            if (mrow[mx]) drow[x] = color;
        }
    }
}
