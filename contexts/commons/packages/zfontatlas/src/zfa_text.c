/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfontatlas/zfontatlas.h"

struct zfa_st {
    const zfa_font *font;
    const uint8_t *text;
    zfa_glyph *glyphs;
    zfa_line *lines;
    uint32_t n, i, glyph_n, glyph_cap, line_n, line_cap, line_begin;
    uint32_t prev, break_glyph, break_byte;
    float pen, max_w, line_h, break_w, max_line;
    int align, has_prev, have_break, from_nl;
};

static const zfa_metric *find_cp(const zfa_metric *m, uint32_t n, uint32_t cp)
{
    uint32_t lo = 0;
    uint32_t hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (m[mid].cp < cp)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo < n && m[lo].cp == cp)
        return &m[lo];
    return 0;
}

static int table_sorted(const zfa_metric *m, uint32_t n, const zfa_kern *k,
                        uint32_t kn)
{
    for (uint32_t i = 1; i < n; i++) {
        if (m[i].cp <= m[i - 1].cp)
            return 0;
    }
    for (uint32_t i = 1; i < kn; i++) {
        int less = k[i].left < k[i - 1].left;
        int same = k[i].left == k[i - 1].left && k[i].right <= k[i - 1].right;
        if (!less && same)
            return 0;
        if (k[i].left < k[i - 1].left)
            return 0;
    }
    return 1;
}

int zfa_kern_lookup(const zfa_kern *kerns, uint32_t count,
                    uint32_t left, uint32_t right, float *dx)
{
    uint32_t lo = 0;
    uint32_t hi = count;
    if (!dx)
        return ZFA_ERR_NULL;
    *dx = 0.f;
    if (count == 0)
        return ZFA_OK;
    if (!kerns)
        return ZFA_ERR_NULL;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        int before = kerns[mid].left < left;
        if (!before && kerns[mid].left == left)
            before = kerns[mid].right < right;
        if (before)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo < count && kerns[lo].left == left && kerns[lo].right == right)
        *dx = kerns[lo].dx;
    return ZFA_OK;
}

static const zfa_metric *lookup_cp(const zfa_font *f, uint32_t cp)
{
    const zfa_metric *m = find_cp(f->metrics, f->metric_count, cp);
    if (m)
        return m;
    if (cp == f->replacement)
        return 0;
    return find_cp(f->metrics, f->metric_count, f->replacement);
}

static int layout_ptrs(const zfa_font *font, const uint8_t *text, uint32_t n,
                       const zfa_glyph *glyphs, uint32_t glyph_cap,
                       const zfa_line *lines, uint32_t line_cap,
                       const zfa_bounds *bounds)
{
    if (!font || !bounds)
        return ZFA_ERR_NULL;
    if (n > 0 && !text)
        return ZFA_ERR_NULL;
    if (glyph_cap > 0 && !glyphs)
        return ZFA_ERR_NULL;
    if (line_cap > 0 && !lines)
        return ZFA_ERR_NULL;
    if (font->metric_count > 0 && !font->metrics)
        return ZFA_ERR_NULL;
    if (font->kern_count > 0 && !font->kerns)
        return ZFA_ERR_NULL;
    return ZFA_OK;
}

static int layout_args(const zfa_font *font, uint32_t n, float max_w,
                       float line_h, int align)
{
    if (n > 1000000u || !(max_w > 0.f) || line_h < 0.f)
        return ZFA_ERR_RANGE;
    if (align != ZFA_ALIGN_LEFT && align != ZFA_ALIGN_CENTER
        && align != ZFA_ALIGN_RIGHT)
        return ZFA_ERR_RANGE;
    if (!table_sorted(font->metrics, font->metric_count, font->kerns,
                      font->kern_count))
        return ZFA_ERR_STATE;
    return ZFA_OK;
}

static float align_dx(int align, float max_w, float width)
{
    if (align == ZFA_ALIGN_RIGHT)
        return max_w - width;
    if (align == ZFA_ALIGN_CENTER)
        return (max_w - width) * 0.5f;
    return 0.f;
}

static void layout_open(struct zfa_st *st)
{
    st->line_begin = st->glyph_n;
    st->pen = 0.f;
    st->has_prev = 0;
    st->have_break = 0;
    st->from_nl = 0;
}

static int layout_close(struct zfa_st *st, float width)
{
    uint32_t count = st->glyph_n - st->line_begin;
    float dx = align_dx(st->align, st->max_w, width);
    float y;
    if (st->line_n >= st->line_cap)
        return ZFA_ERR_OVERFLOW;
    y = (float)st->line_n * st->line_h;
    for (uint32_t g = 0; g < count; g++) {
        st->glyphs[st->line_begin + g].x += dx;
        st->glyphs[st->line_begin + g].y = y;
    }
    st->lines[st->line_n].begin = st->line_begin;
    st->lines[st->line_n].count = count;
    st->lines[st->line_n].y = y;
    st->lines[st->line_n].width = width;
    if (width > st->max_line)
        st->max_line = width;
    st->line_n++;
    return ZFA_OK;
}

static int layout_rewind(struct zfa_st *st)
{
    int rc;
    st->glyph_n = st->break_glyph;
    rc = layout_close(st, st->break_w);
    if (rc)
        return rc;
    st->i = st->break_byte;
    layout_open(st);
    return ZFA_OK;
}

static int layout_wrap(struct zfa_st *st, uint32_t cp)
{
    int rc;
    if (cp != 32u && st->have_break)
        return layout_rewind(st);
    rc = layout_close(st, st->pen);
    if (rc)
        return rc;
    layout_open(st);
    return ZFA_OK;
}

static int layout_emit(struct zfa_st *st, uint32_t drawn, float advance,
                       float step, uint32_t adv)
{
    zfa_glyph *g;
    if (st->glyph_n >= st->glyph_cap)
        return ZFA_ERR_OVERFLOW;
    g = &st->glyphs[st->glyph_n];
    g->cp = drawn;
    g->x = st->pen + (step - advance);
    g->y = 0.f;
    g->w = advance;
    if (drawn == 32u) {
        st->have_break = 1;
        st->break_glyph = st->glyph_n;
        st->break_w = st->pen;
        st->break_byte = st->i + adv;
    }
    st->glyph_n++;
    st->pen += step;
    st->prev = drawn;
    st->has_prev = 1;
    st->i += adv;
    return ZFA_OK;
}

static int layout_one(struct zfa_st *st)
{
    uint32_t cp = 0;
    uint32_t adv = 0;
    const zfa_metric *m;
    float kern = 0.f;
    float step;
    int rc = zfa_utf8_next(st->text, st->n, st->i, &cp, &adv);
    if (rc)
        return rc;
    if (adv == 0)
        return ZFA_ERR_STATE;
    if (cp == 10u) {
        rc = layout_close(st, st->pen);
        if (rc)
            return rc;
        st->i += adv;
        layout_open(st);
        st->from_nl = 1;
        return ZFA_OK;
    }
    m = lookup_cp(st->font, cp);
    if (!m)
        return ZFA_ERR_STATE;
    if (st->has_prev) {
        rc = zfa_kern_lookup(st->font->kerns, st->font->kern_count, st->prev,
                             m->cp, &kern);
        if (rc)
            return rc;
    }
    step = m->advance + kern;
    if (cp == 32u && st->glyph_n == st->line_begin) {
        st->i += adv;
        return ZFA_OK;
    }
    if (m->advance > st->max_w)
        return ZFA_ERR_OVERFLOW;
    if (st->pen + step > st->max_w)
        return layout_wrap(st, cp);
    return layout_emit(st, m->cp, m->advance, step, adv);
}

static int layout_finish(struct zfa_st *st)
{
    if (st->glyph_n == st->line_begin && !st->from_nl)
        return ZFA_OK;
    return layout_close(st, st->pen);
}

static void bounds_clear(zfa_bounds *bounds)
{
    bounds->width = 0.f;
    bounds->height = 0.f;
    bounds->glyphs = 0;
    bounds->lines = 0;
}

int zfa_layout(const zfa_font *font, const uint8_t *text, uint32_t text_len,
               float max_width, float line_height, int align,
               zfa_glyph *glyphs, uint32_t glyph_cap,
               zfa_line *lines, uint32_t line_cap,
               zfa_bounds *bounds)
{
    struct zfa_st st;
    uint32_t steps = 0;
    int rc = layout_ptrs(font, text, text_len, glyphs, glyph_cap, lines,
                         line_cap, bounds);
    if (rc)
        return rc;
    bounds_clear(bounds);
    if (text_len == 0)
        return ZFA_OK;
    rc = layout_args(font, text_len, max_width, line_height, align);
    if (rc)
        return rc;
    st.font = font;
    st.text = text;
    st.glyphs = glyphs;
    st.lines = lines;
    st.n = text_len;
    st.i = 0;
    st.glyph_n = 0;
    st.glyph_cap = glyph_cap;
    st.line_n = 0;
    st.line_cap = line_cap;
    st.max_w = max_width;
    st.line_h = line_height;
    st.max_line = 0.f;
    st.align = align;
    layout_open(&st);
    while (st.i < text_len) {
        if (steps > text_len * 4u + 4u)
            return ZFA_ERR_STATE;
        steps++;
        rc = layout_one(&st);
        if (rc)
            return rc;
    }
    rc = layout_finish(&st);
    if (rc)
        return rc;
    bounds->width = st.max_line;
    bounds->height = (float)st.line_n * line_height;
    bounds->glyphs = st.glyph_n;
    bounds->lines = st.line_n;
    return ZFA_OK;
}
