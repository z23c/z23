/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: antialiased UTF-8 text with Inter (stb_truetype), a bounded glyph
 * coverage cache, measuring, fitting and caret hit-testing. Advances are
 * rounded to whole pixels so layout is exact and deterministic. */
#include <limits.h>
#include <math.h>
#include <string.h>

#include "gui/draw.h"

/* Match the wallet's pixel-exact glyph coverage when other builds enable FMA. */
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

/* GCC can fold stb_truetype's `(float)sqrt(double)` into sqrtf and pull a
 * newer libm ABI than the pinned release sysroot; route it through a double
 * sqrt the way the presentation canvas does. */
static double gui_sqrt_compat(double v)
{
    volatile double x = v;
    return sqrt(x);
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdouble-promotion"
#pragma GCC diagnostic ignored "-Wundef"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wstrict-prototypes"
#endif
#define STBTT_STATIC
#define STBTT_sqrt(x) gui_sqrt_compat(x)
#define STBTT_pow(x, y) pow((x), (y))
#define STB_TRUETYPE_IMPLEMENTATION
#include "../../../../vendor/typography/stb_truetype.h"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
#if defined(GUI_PACKED_INTER)
#include <pthread.h>
#include "font_block.h"
#include "wallet_font_bytes.inc"
static_assert(sizeof(gui_font_stream) == (GUI_FONT_STREAM_BITS + 7) / 8);
static uint8_t inter_bytes[GUI_FONT_BYTES];
static bool inter_loaded;
static pthread_once_t inter_once = PTHREAD_ONCE_INIT;

static void unpack_inter(void)
{
    static uint8_t lz4[GUI_FONT_LZ4_BYTES];
    inter_loaded = font_huffman_decode(gui_font_stream, GUI_FONT_STREAM_BITS,
                                       gui_font_counts, gui_font_symbols, lz4, sizeof(lz4)) &&
                   font_block_decode(lz4, sizeof(lz4), inter_bytes, sizeof(inter_bytes));
}

static const uint8_t *font_bytes(int strong)
{
    if (pthread_once(&inter_once, unpack_inter) != 0) return NULL;
    return inter_loaded ? inter_bytes + (strong ? GUI_FONT_MEDIUM_BYTES : 0) : NULL;
}
#else
#include "../../../../vendor/typography/inter_medium_ascii.inc"
#include "../../../../vendor/typography/inter_semibold_ascii.inc"
static const uint8_t *font_bytes(int strong)
{
    return strong ? g_zcl_inter_semibold_ascii : g_zcl_inter_medium_ascii;
}
#endif

#define SLOTS 2048u
#define ARENA_BYTES (1024u * 1024u)
#define MAX_PX 400
#define ASCII_LO 0x20u
#define ASCII_HI 0x7Eu
#define ASCII_COUNT (ASCII_HI - ASCII_LO + 1u)

struct glyph {
    bool used;
    uint8_t font;
    uint16_t px;
    uint32_t cp;
    int16_t xoff, yoff;
    uint16_t w, h;
    int16_t advance;
    uint32_t off;
};

struct font_metrics_entry {
    bool ready;
    int32_t asc, des, lh;
};

struct font_advance_entry {
    bool ready;
    int16_t adv[ASCII_COUNT];
};

static struct glyph g_slots[SLOTS];
static uint8_t g_arena[ARENA_BYTES];
static uint32_t g_arena_used;
static size_t g_used_slots, g_resets;
#ifdef ZCL_TESTING
static size_t g_rasterizations;
size_t gui_text_rasterizations(void) { return g_rasterizations; }
void gui_text_rasterizations_reset(void) { g_rasterizations = 0; }
#endif
static stbtt_fontinfo g_font[2];
static bool g_font_ready[2];
static int g_font_vmetrics[2][3];
static int g_font_raw_adv[2][ASCII_COUNT];
static struct font_metrics_entry g_metrics_cache[2][MAX_PX + 1];
static struct font_advance_entry g_adv_cache[2][MAX_PX + 1];

void gui_text_cache_reset(void)
{
    memset(g_slots, 0, sizeof(g_slots));
    g_arena_used = 0;
    g_used_slots = 0;
    g_resets++;
}
size_t gui_text_cache_resets(void) { return g_resets; }

static stbtt_fontinfo *font_info(enum gui_font f)
{
    int i = f == GUI_FONT_STRONG ? 1 : 0;
    if (!g_font_ready[i]) {
        const unsigned char *d = font_bytes(i);
        if (!d || !stbtt_InitFont(&g_font[i], d, 0)) return NULL;
        stbtt_GetFontVMetrics(&g_font[i], &g_font_vmetrics[i][0],
                              &g_font_vmetrics[i][1], &g_font_vmetrics[i][2]);
        for (uint32_t k = 0; k < ASCII_COUNT; k++) {
            int adv = 0, lsb = 0;
            stbtt_GetCodepointHMetrics(&g_font[i], (int)(ASCII_LO + k), &adv, &lsb);
            g_font_raw_adv[i][k] = adv;
        }
        g_font_ready[i] = true;
    }
    return &g_font[i];
}

static int32_t clamp_px(int32_t px)
{
    return px < 4 ? 4 : px > MAX_PX ? MAX_PX : px;
}

static uint32_t slot_hash(uint8_t font, uint16_t px, uint32_t cp)
{
    uint32_t h = cp * 2654435761u;
    h ^= ((uint32_t)px << 8 | font) * 40503u;
    return h % SLOTS;
}

/* Rasterise one glyph into slot g. Returns false when the cache must reset
 * first (slot table or arena is full) or the font is unusable. */
static bool glyph_render(struct glyph *g, enum gui_font f, uint8_t fi, int32_t px, uint32_t cp)
{
    stbtt_fontinfo *fi_ptr = font_info(f);
    if (!fi_ptr) return false;
    float sc = stbtt_ScaleForPixelHeight(fi_ptr, (float)px);
    int adv, lsb, x0, y0, x1, y1;
    stbtt_GetCodepointHMetrics(fi_ptr, (int)cp, &adv, &lsb);
    stbtt_GetCodepointBitmapBox(fi_ptr, (int)cp, sc, sc, &x0, &y0, &x1, &y1);
    uint32_t bw = (uint32_t)(x1 - x0), bh = (uint32_t)(y1 - y0);
    if (g_used_slots >= SLOTS * 3 / 4 || g_arena_used + bw * bh > ARENA_BYTES) return false;
    *g = (struct glyph){ .used = true, .font = fi, .px = (uint16_t)px,
        .cp = cp, .xoff = (int16_t)x0, .yoff = (int16_t)y0,
        .w = (uint16_t)bw, .h = (uint16_t)bh,
        .advance = (int16_t)lroundf((float)adv * sc), .off = g_arena_used };
    if (bw && bh)
        stbtt_MakeCodepointBitmap(fi_ptr, g_arena + g_arena_used, (int)bw, (int)bh, (int)bw, sc, sc, (int)cp);
#ifdef ZCL_TESTING
    g_rasterizations++;
#endif
    g_arena_used += bw * bh;
    g_used_slots++;
    return true;
}

/* Probe for the glyph; fill the first empty slot on a miss. NULL = reset needed. */
static struct glyph *glyph_probe(enum gui_font f, uint8_t fi, int32_t px, uint32_t cp)
{
    uint32_t h = slot_hash(fi, (uint16_t)px, cp);
    for (uint32_t n = 0; n < SLOTS; n++) {
        struct glyph *g = &g_slots[(h + n) % SLOTS];
        if (g->used && g->font == fi && g->px == px && g->cp == cp) return g;
        if (!g->used) return glyph_render(g, f, fi, px, cp) ? g : NULL;
    }
    return NULL;
}

static struct glyph *glyph_get(enum gui_font f, int32_t px, uint32_t cp)
{
    if (cp < 0x20u || cp > 0x7Eu) cp = '?';
    px = clamp_px(px);
    uint8_t fi = f == GUI_FONT_STRONG ? 1 : 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        struct glyph *g = glyph_probe(f, fi, px, cp);
        if (g) return g;
        gui_text_cache_reset(); /* output stays identical: glyphs re-render */
    }
    return NULL;
}

static int32_t glyph_advance(enum gui_font f, int32_t px, uint32_t cp)
{
    if (cp < ASCII_LO || cp > ASCII_HI) cp = '?';
    px = clamp_px(px);
    int fi = f == GUI_FONT_STRONG ? 1 : 0;
    struct font_advance_entry *e = &g_adv_cache[fi][px];
    if (!e->ready) {
        stbtt_fontinfo *fi_ptr = font_info(f);
        if (!fi_ptr) return 0;
        float sc = stbtt_ScaleForPixelHeight(fi_ptr, (float)px);
        for (uint32_t k = 0; k < ASCII_COUNT; k++)
            e->adv[k] = (int16_t)lroundf((float)g_font_raw_adv[fi][k] * sc);
        e->ready = true;
    }
    return e->adv[cp - ASCII_LO];
}

void gui_font_metrics(enum gui_font f, int32_t px, int32_t *ascent,
                      int32_t *descent, int32_t *line_h)
{
    px = clamp_px(px);
    int fi = f == GUI_FONT_STRONG ? 1 : 0;
    struct font_metrics_entry *m = &g_metrics_cache[fi][px];
    if (!m->ready) {
        stbtt_fontinfo *fi_ptr = font_info(f);
        if (!fi_ptr) {
            if (ascent) *ascent = 0;
            if (descent) *descent = 0;
            if (line_h) *line_h = 0;
            return;
        }
        float sc = stbtt_ScaleForPixelHeight(fi_ptr, (float)px);
        int32_t asc = (int32_t)lroundf((float)g_font_vmetrics[fi][0] * sc);
        int32_t des = (int32_t)lroundf((float)-g_font_vmetrics[fi][1] * sc);
        m->asc = asc;
        m->des = des;
        m->lh = asc + des + (int32_t)lroundf((float)g_font_vmetrics[fi][2] * sc);
        m->ready = true;
    }
    if (ascent) *ascent = m->asc;
    if (descent) *descent = m->des;
    if (line_h) *line_h = m->lh;
}

int32_t gui_text_width(enum gui_font f, int32_t px, const char *utf8, size_t len)
{
    int64_t w = 0;
    size_t i = 0;
    if (!utf8) return 0;
    while (i < len) {
        w += glyph_advance(f, px, gui_utf8_next(utf8, len, &i));
        if (w >= INT32_MAX) return INT32_MAX;
    }
    return (int32_t)w;
}

static void glyph_pixel(uint32_t *p, uint32_t color, uint32_t cov)
{
    if (cov == 255u) { *p = color; return; }
    uint32_t d = *p, ia = 255u - cov;
    uint32_t r = gui_div255(((d >> 16) & 255u) * ia + ((color >> 16) & 255u) * cov);
    uint32_t g = gui_div255(((d >> 8) & 255u) * ia + ((color >> 8) & 255u) * cov);
    uint32_t b = gui_div255((d & 255u) * ia + (color & 255u) * cov);
    *p = (r << 16) | (g << 8) | b;
}

static void glyph_draw(struct gui_surface *s, struct gui_rect clip, const struct glyph *g,
                       int64_t pen, int32_t baseline, uint32_t color)
{
    int64_t y0 = (int64_t)baseline + g->yoff;
    int64_t x0 = pen + g->xoff;
    int64_t clip_x1 = (int64_t)clip.x + clip.w;
    int64_t clip_y1 = (int64_t)clip.y + clip.h;
    if (x0 >= clip_x1 || x0 + g->w <= clip.x || y0 >= clip_y1 || y0 + g->h <= clip.y) return;
    int32_t gy0 = y0 < clip.y ? (int32_t)(clip.y - y0) : 0;
    int32_t gy1 = y0 + g->h > clip_y1 ? (int32_t)(clip_y1 - y0) : (int32_t)g->h;
    int32_t gx0 = x0 < clip.x ? (int32_t)(clip.x - x0) : 0;
    int32_t gx1 = x0 + g->w > clip_x1 ? (int32_t)(clip_x1 - x0) : (int32_t)g->w;
    for (int32_t gy = gy0; gy < gy1; gy++) {
        const uint8_t *row = g_arena + g->off + (size_t)gy * g->w;
        uint32_t *dst = s->px + (size_t)(y0 + gy) * (size_t)s->stride + (size_t)(x0 + gx0);
        for (int32_t gx = gx0; gx < gx1; gx++, dst++) {
            uint32_t cov = row[gx];
            if (cov) glyph_pixel(dst, color, cov);
        }
    }
}

void gui_text_draw(struct gui_surface *s, enum gui_font f, int32_t px,
                   int32_t x, int32_t baseline_y, const char *utf8, size_t len,
                   uint32_t color)
{
    if (!s || !s->px || !utf8 || s->w <= 0 || s->h <= 0 || s->stride < s->w) return;
    struct gui_rect clip;
    if (!gui_rect_intersect(s->clip, (struct gui_rect){ 0, 0, s->w, s->h }, &clip)) return;
    int64_t clip_right_guard = (int64_t)clip.x + clip.w + MAX_PX;
    size_t i = 0;
    int64_t pen = x;
    while (i < len) {
        struct glyph *g = glyph_get(f, px, gui_utf8_next(utf8, len, &i));
        if (!g) continue;
        glyph_draw(s, clip, g, pen, baseline_y, color);
        pen += g->advance;
        if (pen > clip_right_guard || pen > (int64_t)INT32_MAX + MAX_PX) return;
    }
}

size_t gui_text_fit(enum gui_font f, int32_t px, const char *utf8, size_t len,
                    int32_t max_w)
{
    if (!utf8) return 0;
    size_t i = 0, ok = 0;
    int64_t w = 0;
    while (i < len) {
        size_t before = i;
        int32_t adv = glyph_advance(f, px, gui_utf8_next(utf8, len, &i));
        if (w + adv > max_w) return before;
        w += adv;
        ok = i;
    }
    return ok;
}

size_t gui_text_index_at_x(enum gui_font f, int32_t px, const char *utf8,
                           size_t len, int32_t x)
{
    if (!utf8) return 0;
    size_t i = 0;
    int64_t w = 0;
    while (i < len) {
        size_t before = i;
        int32_t adv = glyph_advance(f, px, gui_utf8_next(utf8, len, &i));
        if (x < w + adv / 2) return before;
        w += adv;
    }
    return len;
}
