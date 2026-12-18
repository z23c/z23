/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: rasterize embedded Inter SemiBold/Medium via stb_truetype into mipmapped raylib Font atlases. */
#include "sky_combat/openworld_redshift_font.h"

#include <math.h>
#include <stddef.h>
#include <stdlib.h>

/* GCC 16 can fold stb_truetype's (float)sqrt(double) into a newer sqrtf ABI;
 * route through volatile double sqrt matching gui/draw_text.c. */
static double rs_font_sqrt_compat(double v)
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
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wconversion"
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wduplicated-cond"
#pragma GCC diagnostic ignored "-Wduplicated-branches"
#endif
#endif
#define STBTT_STATIC
#define STBTT_sqrt(x) rs_font_sqrt_compat(x)
#define STBTT_pow(x, y) pow((x), (y))
#define STB_TRUETYPE_IMPLEMENTATION
#include "../../../vendor/typography/stb_truetype.h"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

#include "../../../vendor/typography/inter_medium_ascii.inc"
#include "../../../vendor/typography/inter_semibold_ascii.inc"

enum {
    RS_FONT_BASE_PX = 64,
    RS_FONT_FIRST_CP = 32,
    RS_FONT_GLYPH_COUNT = 95,
    RS_FONT_PAD = 4,
    RS_FONT_ATLAS_W = 1024,
    RS_FONT_ATLAS_H = 512,
};

struct rs_atlas_packer {
    unsigned char *rgba;
    int width;
    int height;
    int pen_x;
    int pen_y;
    int row_h;
};

static Font g_font_medium;
static Font g_font_semibold;
static bool g_font_medium_ready;
static bool g_font_semibold_ready;

static void init_atlas_white_transparent(unsigned char *rgba, int w, int h)
{
    size_t count = (size_t)w * (size_t)h;
    for (size_t i = 0; i < count; i++) {
        rgba[i * 4u + 0u] = 255u;
        rgba[i * 4u + 1u] = 255u;
        rgba[i * 4u + 2u] = 255u;
        rgba[i * 4u + 3u] = 0u;
    }
}

static void blit_glyph_alpha(unsigned char *rgba, int atlas_w, int dst_x, int dst_y,
                             const unsigned char *bmp, int gw, int gh)
{
    for (int y = 0; y < gh; y++) {
        size_t row = ((size_t)(dst_y + y) * (size_t)atlas_w + (size_t)dst_x) * 4u;
        const unsigned char *src = bmp + (size_t)y * (size_t)gw;
        for (int x = 0; x < gw; x++) {
            rgba[row + (size_t)x * 4u + 3u] = src[x];
        }
    }
}

static bool pack_glyph_rect(struct rs_atlas_packer *p, int gw, int gh,
                            int *out_x, int *out_y)
{
    if (p->pen_x + gw + RS_FONT_PAD > p->width) {
        p->pen_x = RS_FONT_PAD;
        p->pen_y += p->row_h + 2 * RS_FONT_PAD;
        p->row_h = 0;
    }
    if (p->pen_x + gw + RS_FONT_PAD > p->width ||
        p->pen_y + gh + RS_FONT_PAD > p->height) {
        return false;
    }
    *out_x = p->pen_x;
    *out_y = p->pen_y;
    p->pen_x += gw + 2 * RS_FONT_PAD;
    if (gh > p->row_h) {
        p->row_h = gh;
    }
    return true;
}

static bool rasterize_glyph(const stbtt_fontinfo *info, float scale, int baseline,
                            int cp, struct rs_atlas_packer *packer,
                            GlyphInfo *glyph, Rectangle *rec)
{
    int adv = 0;
    int lsb = 0;
    stbtt_GetCodepointHMetrics(info, cp, &adv, &lsb);
    glyph->value = cp;
    glyph->advanceX = (int)lroundf((float)adv * scale);
    glyph->offsetX = 0;
    glyph->offsetY = 0;
    glyph->image = (Image){0};
    *rec = (Rectangle){0.0f, 0.0f, 0.0f, 0.0f};

    if (cp == ' ') {
        return true;
    }

    int gw = 0;
    int gh = 0;
    int xoff = 0;
    int yoff = 0;
    unsigned char *bmp = stbtt_GetCodepointBitmap(info, scale, scale, cp,
                                                  &gw, &gh, &xoff, &yoff);
    if (!bmp || gw <= 0 || gh <= 0) {
        if (bmp) {
            stbtt_FreeBitmap(bmp, NULL);
        }
        return true;
    }

    int dst_x = 0;
    int dst_y = 0;
    bool ok = pack_glyph_rect(packer, gw, gh, &dst_x, &dst_y);
    if (ok) {
        blit_glyph_alpha(packer->rgba, packer->width, dst_x, dst_y, bmp, gw, gh);
        glyph->offsetX = xoff;
        glyph->offsetY = baseline + yoff;
        *rec = (Rectangle){(float)dst_x, (float)dst_y, (float)gw, (float)gh};
    }
    stbtt_FreeBitmap(bmp, NULL);
    return ok;
}

static bool rasterize_ascii_atlas(const stbtt_fontinfo *info, unsigned char *rgba,
                                  Rectangle *recs, GlyphInfo *glyphs)
{
    float scale = stbtt_ScaleForPixelHeight(info, (float)RS_FONT_BASE_PX);
    int ascent = 0;
    int descent = 0;
    int line_gap = 0;
    stbtt_GetFontVMetrics(info, &ascent, &descent, &line_gap);
    int baseline = (int)lroundf((float)ascent * scale);

    init_atlas_white_transparent(rgba, RS_FONT_ATLAS_W, RS_FONT_ATLAS_H);
    struct rs_atlas_packer packer = {
        .rgba = rgba,
        .width = RS_FONT_ATLAS_W,
        .height = RS_FONT_ATLAS_H,
        .pen_x = RS_FONT_PAD,
        .pen_y = RS_FONT_PAD,
        .row_h = 0,
    };

    for (int i = 0; i < RS_FONT_GLYPH_COUNT; i++) {
        if (!rasterize_glyph(info, scale, baseline, RS_FONT_FIRST_CP + i,
                             &packer, &glyphs[i], &recs[i])) {
            return false;
        }
    }
    return true;
}

static bool upload_font_texture(unsigned char *rgba, Texture2D *out_tex)
{
    Image img = {
        .data = rgba,
        .width = RS_FONT_ATLAS_W,
        .height = RS_FONT_ATLAS_H,
        .mipmaps = 1,
        .format = PIXELFORMAT_UNCOMPRESSED_R8G8B8A8,
    };
    Texture2D tex = LoadTextureFromImage(img);
    UnloadImage(img);
    if (tex.id == 0u) {
        return false;
    }
    GenTextureMipmaps(&tex);
    SetTextureFilter(tex, TEXTURE_FILTER_TRILINEAR);
    SetTextureWrap(tex, TEXTURE_WRAP_CLAMP);
    *out_tex = tex;
    return true;
}

static bool build_inter_font(const unsigned char *ttf, unsigned int ttf_len,
                             Font *out)
{
    *out = (Font){0};
    if (!ttf || ttf_len == 0u) {
        return false;
    }

    stbtt_fontinfo info = {0};
    int offset = stbtt_GetFontOffsetForIndex(ttf, 0);
    if (offset < 0 || !stbtt_InitFont(&info, ttf, offset)) {
        return false;
    }

    unsigned char *rgba = RL_CALLOC((size_t)RS_FONT_ATLAS_W * RS_FONT_ATLAS_H * 4u, 1u);
    Rectangle *recs = RL_CALLOC(RS_FONT_GLYPH_COUNT, sizeof(*recs));
    GlyphInfo *glyphs = RL_CALLOC(RS_FONT_GLYPH_COUNT, sizeof(*glyphs));
    if (!rgba || !recs || !glyphs) {
        RL_FREE(rgba);
        RL_FREE(recs);
        RL_FREE(glyphs);
        return false;
    }

    if (!rasterize_ascii_atlas(&info, rgba, recs, glyphs)) {
        RL_FREE(rgba);
        RL_FREE(recs);
        RL_FREE(glyphs);
        return false;
    }

    Texture2D tex = {0};
    if (!upload_font_texture(rgba, &tex)) {
        RL_FREE(recs);
        RL_FREE(glyphs);
        return false;
    }

    out->baseSize = RS_FONT_BASE_PX;
    out->glyphCount = RS_FONT_GLYPH_COUNT;
    out->glyphPadding = RS_FONT_PAD;
    out->texture = tex;
    out->recs = recs;
    out->glyphs = glyphs;
    return true;
}

static Font select_font(bool bold)
{
    if (bold && g_font_semibold_ready) {
        return g_font_semibold;
    }
    if (!bold && g_font_medium_ready) {
        return g_font_medium;
    }
    if (g_font_semibold_ready) {
        return g_font_semibold;
    }
    if (g_font_medium_ready) {
        return g_font_medium;
    }
    return GetFontDefault();
}

static float text_spacing(float size)
{
    return size * 0.02f;
}

void rs_ui_font_init(void)
{
    if (!g_font_medium_ready) {
        g_font_medium_ready = build_inter_font(
            g_zcl_inter_medium_ascii, g_zcl_inter_medium_ascii_len,
            &g_font_medium);
    }
    if (!g_font_semibold_ready) {
        g_font_semibold_ready = build_inter_font(
            g_zcl_inter_semibold_ascii, g_zcl_inter_semibold_ascii_len,
            &g_font_semibold);
    }
}

void rs_ui_font_free(void)
{
    if (g_font_medium_ready) {
        UnloadFont(g_font_medium);
        g_font_medium = (Font){0};
        g_font_medium_ready = false;
    }
    if (g_font_semibold_ready) {
        UnloadFont(g_font_semibold);
        g_font_semibold = (Font){0};
        g_font_semibold_ready = false;
    }
}

void rs_ui_draw_text(const char *text, float x, float y, float size,
                     Color color, bool bold)
{
    if (!text || text[0] == '\0' || size <= 0.0f) {
        return;
    }
    Font font = select_font(bold);
    if (font.texture.id == 0u) {
        return;
    }
    DrawTextEx(font, text, (Vector2){x, y}, size, text_spacing(size), color);
}

void rs_ui_draw_text_shadow(const char *text, float x, float y, float size,
                            Color color, bool bold)
{
    if (!text || text[0] == '\0' || size <= 0.0f) {
        return;
    }
    Font font = select_font(bold);
    if (font.texture.id == 0u) {
        return;
    }
    float spacing = text_spacing(size);
    Color shadow = {
        0u,
        0u,
        0u,
        (unsigned char)((float)color.a * 0.65f),
    };
    DrawTextEx(font, text, (Vector2){x + 1.5f, y + 1.5f}, size, spacing, shadow);
    DrawTextEx(font, text, (Vector2){x, y}, size, spacing, color);
}

float rs_ui_measure_text(const char *text, float size, bool bold)
{
    if (!text || text[0] == '\0' || size <= 0.0f) {
        return 0.0f;
    }
    Font font = select_font(bold);
    if (font.texture.id == 0u) {
        return 0.0f;
    }
    Vector2 sz = MeasureTextEx(font, text, size, text_spacing(size));
    return sz.x;
}
