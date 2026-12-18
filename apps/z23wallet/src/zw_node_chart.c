/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * NodePage's mining-rate history, drawn from the observed time and rate of each block sample. */
#include "zw.h"
#include "zw_node_chart.h"
#include "zw_node_history.h"
#include "zw_node_tiles.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

enum { LINE = 0x232b26, GREEN = 0x5fd38d, DIM = 0x9aa59d };

struct chart_point { double x, y; };
struct chart_range {
    double low, high, bottom, top;
    int64_t oldest, newest;
};

bool zw_node_chart_available(const struct zw_node_history *h)
{
    if (!h || h->count < 2 || h->count > ZW_NODE_POINTS) return false;
    for (size_t i = 0; i < h->count; i++) {
        const struct zw_node_point *p = &h->points[i];
        if (p->age_seconds < 0 || !isfinite(p->solps) || p->solps < 0) return false;
        if (i && p->age_seconds >= h->points[i - 1].age_seconds) return false;
    }
    return true;
}

static struct chart_range zw_chart_limits(const struct zw_node_history *h)
{
    struct chart_range r = {.low = h->points[0].solps, .high = h->points[0].solps,
                            .oldest = h->points[0].age_seconds, .newest = h->points[h->count - 1].age_seconds};
    for (size_t i = 1; i < h->count; i++) {
        r.low = fmin(r.low, h->points[i].solps);
        r.high = fmax(r.high, h->points[i].solps);
    }
    /* Normalize before adding headroom, including when the high rate is close to DBL_MAX. */
    if (r.high > 0) {
        double low = r.low / r.high;
        double pad = fmax((1.0 - low) * 0.15, 0.02);
        r.bottom = fmax(0, low - pad);
        r.top = 1 + pad;
    }
    return r;
}

static struct chart_point position(struct gui_rect plot, const struct chart_range *r,
                                   const struct zw_node_point *point)
{
    double fx = (double)(r->oldest - point->age_seconds) / (double)(r->oldest - r->newest);
    double fy = r->high > 0 ? (point->solps / r->high - r->bottom) / (r->top - r->bottom) : 0.5;
    return (struct chart_point){plot.x + fx * (plot.w - 1), plot.y + (1.0 - fy) * (plot.h - 1)};
}

static void area(struct gui_surface *s, struct chart_point a, struct chart_point b, int32_t bottom)
{
    int32_t first = (int32_t)fmax(ceil(a.x), s->clip.x);
    int32_t end = (int32_t)fmin(ceil(b.x), s->clip.x + s->clip.w);
    for (int32_t x = first; x < end; x++) {
        double fraction = ((double)x - a.x) / (b.x - a.x);
        int32_t y = (int32_t)lround(a.y + (b.y - a.y) * fraction);
        gui_fill_rect_blend(s, (struct gui_rect){x, y, 1, bottom - y}, GREEN, 38);
    }
}

/* Distance to the finite segment gives a two-logical-pixel stroke and antialiased edge. */
static void stroke(struct gui_surface *s, struct chart_point a, struct chart_point b, double radius)
{
    double dx = b.x - a.x, dy = b.y - a.y, length2 = dx * dx + dy * dy;
    int32_t x0 = (int32_t)floor(fmin(a.x, b.x) - radius), y0 = (int32_t)floor(fmin(a.y, b.y) - radius);
    int32_t x1 = (int32_t)ceil(fmax(a.x, b.x) + radius), y1 = (int32_t)ceil(fmax(a.y, b.y) + radius);
    struct gui_rect region;
    if (!gui_rect_intersect(s->clip, (struct gui_rect){x0,y0,x1-x0+1,y1-y0+1}, &region)) return;
    for (int32_t x = region.x; x < region.x + region.w; x++) {
        for (int32_t y = region.y; y < region.y + region.h; y++) {
            double t = length2 ? ((x - a.x) * dx + (y - a.y) * dy) / length2 : 0;
            t = fmax(0, fmin(1, t));
            double alpha = radius + 0.5 - hypot(x - a.x - t * dx, y - a.y - t * dy);
            if (alpha > 0) gui_fill_rect_blend(s, (struct gui_rect){x,y,1,1}, GREEN,
                                              (uint8_t)lround(255 * fmin(1, alpha)));
        }
    }
}

static void label(struct gui_surface *s, int32_t px, int32_t x, int32_t center, enum gui_align align,
                  const char *text)
{
    size_t n = strlen(text);
    int32_t ascent, height;
    gui_font_metrics(GUI_FONT_TEXT, px, &ascent, NULL, &height);
    int32_t w = gui_text_width(GUI_FONT_TEXT, px, text, n);
    if (align == GUI_ALIGN_CENTER) x -= w / 2;
    if (align == GUI_ALIGN_END) x -= w;
    gui_text_draw(s, GUI_FONT_TEXT, px, x, center - height / 2 + ascent, text, n, DIM);
}

static void labels(struct gui_surface *s, struct gui_rect p, int32_t px, int32_t dy, const struct chart_range *r)
{
    char rate[64], buf[80];
    zw_node_format_rate(r->high, rate, sizeof(rate));
    snprintf(buf, sizeof(buf), "high %s", rate);
    label(s, px, p.x, p.y - dy, GUI_ALIGN_START, buf);
    zw_node_format_rate(r->low, rate, sizeof(rate));
    snprintf(buf, sizeof(buf), "low %s", rate);
    label(s, px, p.x + p.w, p.y - dy, GUI_ALIGN_END, buf);
    zw_node_format_age(r->oldest, buf, sizeof(buf));
    label(s, px, p.x, p.y + p.h + dy, GUI_ALIGN_START, buf);
    if (r->newest > 0) zw_node_format_age(r->newest, buf, sizeof(buf));
    label(s, px, p.x + p.w, p.y + p.h + dy, GUI_ALIGN_END, r->newest > 0 ? buf : "now");
}

static void mark_sample(struct gui_surface *s, struct gui_rect p, struct chart_point pt)
{
    int32_t x = (int32_t)lround(pt.x), y = (int32_t)lround(pt.y);
    gui_line(s, x, p.y, x, p.y + p.h - 1, DIM);
    gui_fill_rect(s, (struct gui_rect){x - 2, y - 2, 5, 5}, GREEN);
}

static void chart(struct gui_surface *s, struct gui_rect frame, float scale, const void *ctx)
{
    const struct zw_node_history *h = ctx;
    int32_t px = (int32_t)lroundf(13 * scale);
    if (!zw_node_chart_available(h)) {
        label(s, px, frame.x + frame.w / 2, frame.y + frame.h / 2, GUI_ALIGN_CENTER, "Not enough hashrate samples");
        return;
    }
    int32_t pad = (int32_t)lroundf(4 * scale), border = (int32_t)lroundf(22 * scale);
    struct gui_rect p = {frame.x + pad, frame.y + border, frame.w - 2 * pad, frame.h - 2 * border};
    if (p.w < 2 || p.h < 2) return;
    struct chart_range r = zw_chart_limits(h);
    struct chart_point pts[ZW_NODE_POINTS];
    int32_t bottom = p.y + p.h - 1;
    gui_line(s, p.x, p.y, p.x + p.w - 1, p.y, LINE);
    gui_line(s, p.x, bottom, p.x + p.w - 1, bottom, LINE);
    for (size_t i = 0; i < h->count; i++) pts[i] = position(p, &r, &h->points[i]);
    for (size_t i = 1; i < h->count; i++) area(s, pts[i-1], pts[i], bottom);
    for (size_t i = 1; i < h->count; i++) stroke(s, pts[i-1], pts[i], (double)scale);
    if (h->selected && h->selected <= h->count) mark_sample(s, p, pts[h->selected - 1]);
    labels(s, p, px, (int32_t)lroundf(12 * scale), &r);
}

void zw_node_chart_build(struct gui_tree *tree, const struct zw_node_history *history)
{
    gui_canvas(tree, "node_chart", chart, history);
    gui_attr(tree, GUI_A_H, 150);
    gui_attr(tree, GUI_A_GROW, 1);
}
