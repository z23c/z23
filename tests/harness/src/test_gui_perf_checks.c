/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable performance and parity checks for GUI zero-rasterization
 * text measurement, binary-search hero fit, O(N) duplicate-ID validation, and
 * cached GUI_COL_FIT table widths. Wired from test_gui() under ONLY=gui. */

#include "gui/draw.h"
#include "gui/ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int32_t gui_ui_run_width(enum gui_font f, int32_t px, const char *s, size_t len);
int32_t gui_ui_fit_px(const struct gui_ui *ui, const struct gui_node *n,
                      const char *s, size_t len, int32_t avail);

static bool gp_check(int *failures, const char *name, bool ok)
{
    printf("gui_perf: %s... %s\n", name, ok ? "OK" : "FAIL");
    if (!ok)
        (*failures)++;
    return ok;
}

static int gp_test_zero_raster_measure(void)
{
    int failures = 0;
    gui_text_cache_reset();
    gui_text_rasterizations_reset();
    size_t resets_before = gui_text_cache_resets();

    const char *sample = "123,456.78901234 ZCL (Shielded)";
    size_t slen = strlen(sample);
    bool monotonic_ok = true;
    int32_t prev_w = 0;
    for (int32_t px = 5; px < 155; px++) {
        int32_t asc = 0, des = 0, lh = 0;
        gui_font_metrics(GUI_FONT_TEXT, px, &asc, &des, &lh);
        gui_font_metrics(GUI_FONT_STRONG, px, &asc, &des, &lh);
        int32_t w = gui_text_width(GUI_FONT_TEXT, px, sample, slen);
        int32_t ws = gui_text_width(GUI_FONT_STRONG, px, sample, slen);
        size_t fit = gui_text_fit(GUI_FONT_TEXT, px, sample, slen, w / 2);
        size_t idx = gui_text_index_at_x(GUI_FONT_TEXT, px, sample, slen, w / 2);
        if (w < prev_w || ws <= 0 || lh <= 0 || fit > slen || idx > slen)
            monotonic_ok = false;
        prev_w = w;
    }

    gp_check(&failures, "measuring 150 sizes triggers 0 rasterizations and 0 cache resets",
             monotonic_ok && gui_text_rasterizations() == 0 &&
             gui_text_cache_resets() == resets_before);

    /* Drawing MUST still rasterize glyphs normally. */
    uint32_t pxbuf[200 * 40] = {0};
    struct gui_surface s = {
        .px = pxbuf, .w = 200, .h = 40, .stride = 200,
        .clip = { 0, 0, 200, 40 }
    };
    gui_text_draw(&s, GUI_FONT_TEXT, 18, 2, 24, "Draw!", 5, 0xFFFFFF);
    gp_check(&failures, "gui_text_draw still rasterizes glyphs",
             gui_text_rasterizations() >= 5);
    return failures;
}

static int32_t gp_linear_fit_oracle(const struct gui_ui *ui,
                                    const struct gui_node *n,
                                    const char *s, size_t len, int32_t avail)
{
    int32_t px = gui_ui_text_px(ui, n->style);
    int32_t floor_px = gui_px(ui, 19);
    enum gui_font font = gui_theme(n->style)->font;
    while (px > floor_px && gui_ui_run_width(font, px, s, len) > avail)
        px--;
    return px;
}

static int gp_test_hero_fit_parity(void)
{
    int failures = 0;
    struct gui_tree *t = gui_tree_new();
    struct gui_ui *ui = gui_ui_new(t);
    if (!gp_check(&failures, "hero fit alloc", t != NULL && ui != NULL)) {
        gui_ui_free(ui);
        gui_tree_free(t);
        return failures;
    }

    struct gui_node node = {0};
    node.kind = GUI_TEXT;
    node.style = GS_HERO;
    const char *txt = "21,000,000.00000000 ZCL";
    size_t len = strlen(txt);

    gui_text_rasterizations_reset();
    bool exact = true;
    float scales[2] = { 1.0f, 2.0f };
    for (int si = 0; si < 2; si++) {
        gui_ui_set_scale(ui, scales[si]);
        for (int32_t avail = 40; avail <= 1200; avail += 17) {
            int32_t got = gui_ui_fit_px(ui, &node, txt, len, avail);
            int32_t want = gp_linear_fit_oracle(ui, &node, txt, len, avail);
            if (got != want)
                exact = false;
        }
    }
    gp_check(&failures, "binary-search gui_ui_fit_px matches linear oracle with 0 rasterizations",
             exact && gui_text_rasterizations() == 0);

    gui_ui_free(ui);
    gui_tree_free(t);
    return failures;
}

static int gp_test_duplicate_ids(void)
{
    int failures = 0;
    struct gui_tree *t = gui_tree_new();
    if (!gp_check(&failures, "tree alloc", t != NULL))
        return failures;

    /* 1000 unique nodes pass O(N) duplicate validation cleanly. */
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    for (int i = 0; i < 999; i++) {
        char id[GUI_ID_MAX];
        snprintf(id, sizeof(id), "node_%d", i);
        gui_text(t, id, GS_BODY, "x");
    }
    gui_end(t);
    char err[96] = "";
    bool ok_unique = gui_tree_end(t, err, sizeof(err));
    gp_check(&failures, "1000 unique node ids pass validation", ok_unique);

    /* Multiple distinct duplicates report the lowest first-occurrence index ("a"). */
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    gui_text(t, "a", GS_BODY, "1");
    gui_text(t, "b", GS_BODY, "2");
    gui_text(t, "b", GS_BODY, "3");
    gui_text(t, "a", GS_BODY, "4");
    gui_end(t);
    err[0] = '\0';
    bool dup_rejected = !gui_tree_end(t, err, sizeof(err));
    gp_check(&failures, "multiple duplicates report earliest first-occurrence id",
             dup_rejected && strcmp(err, "duplicate id a") == 0);

    gui_tree_free(t);
    return failures;
}

struct gp_table_ctx {
    size_t rows;
    size_t cell_calls;
    size_t sort_calls;
};

static size_t gp_tbl_rows(void *ctx)
{
    return ((struct gp_table_ctx *)ctx)->rows;
}

static bool gp_tbl_cell(void *ctx, size_t row, size_t col,
                        char *buf, size_t cap, enum gui_style *style)
{
    struct gp_table_ctx *tc = ctx;
    tc->cell_calls++;
    *style = GS_BODY;
    if (col == 0) snprintf(buf, cap, "Row %zu", row);
    else if (col == 1) snprintf(buf, cap, "%zu.0000 ZCL", row);
    else snprintf(buf, cap, "Memo %zu", row);
    return true;
}

static void gp_tbl_sort(void *ctx, size_t col, bool desc)
{
    (void)col;
    (void)desc;
    ((struct gp_table_ctx *)ctx)->sort_calls++;
}

static int gp_test_table_fit_cache(void)
{
    int failures = 0;
    struct gui_tree *t = gui_tree_new();
    struct gui_ui *ui = gui_ui_new(t);
    uint32_t *fb = calloc(600u * 260u, sizeof(uint32_t));
    if (!gp_check(&failures, "table cache alloc", t && ui && fb)) {
        free(fb);
        gui_ui_free(ui);
        gui_tree_free(t);
        return failures;
    }

    static const struct gui_column cols[3] = {
        { "Type", GUI_COL_FIT, false, true },
        { "Amount", GUI_COL_FIT, true, false },
        { "Memo", 0, false, false },
    };
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    gui_table(t, "tbl", "txs", cols, 3);
    gui_attr(t, GUI_A_GROW, 1);
    gui_end(t);
    char err[96] = "";
    gp_check(&failures, "table tree build", gui_tree_end(t, err, sizeof(err)));

    struct gp_table_ctx tc = { .rows = 64 };
    struct gui_table_source src = {
        .name = "txs", .rows = gp_tbl_rows, .cell = gp_tbl_cell,
        .sort = gp_tbl_sort, .ctx = &tc
    };
    gui_ui_table_source(ui, &src);
    gui_ui_layout(ui, 600, 260);

    struct gui_surface s = {
        .px = fb, .w = 600, .h = 260, .stride = 600,
        .clip = { 0, 0, 600, 260 }
    };
    int tbl_idx = gui_tree_find(t, "tbl");
    struct gui_node *tbl = &t->nodes[tbl_idx];

    /* Paint 1 (cold): 128 fingerprint + 128 fit_width cell calls + visible rows. */
    tc.cell_calls = 0;
    gui_ui_table_paint(ui, &s, tbl);
    size_t cold_calls = tc.cell_calls;

    /* Paint 2 (warm cache hit): fingerprints 128 fit cells, skips all 128 fit_width calls. */
    tc.cell_calls = 0;
    gui_ui_table_paint(ui, &s, tbl);
    size_t warm_calls = tc.cell_calls;
    gp_check(&failures, "warm table paint hits fit_cache (saves 128 fit_width cell calls)",
             cold_calls == warm_calls + 128 && warm_calls > 128 && warm_calls < 168);

    /* Row count change invalidates fit_cache. */
    tc.rows = 65;
    tc.cell_calls = 0;
    gui_ui_table_paint(ui, &s, tbl);
    size_t row_change_calls = tc.cell_calls;
    gp_check(&failures, "row count change invalidates fit_cache",
             row_change_calls >= warm_calls + 128);

    /* Relayout invalidates fit_cache. */
    gui_ui_layout(ui, 600, 260);
    tc.cell_calls = 0;
    gui_ui_table_paint(ui, &s, tbl);
    size_t relayout_calls = tc.cell_calls;
    gp_check(&failures, "gui_ui_layout invalidates fit_cache",
             relayout_calls >= warm_calls + 128);

    /* Re-registering source invalidates fit_cache. */
    gui_ui_table_source(ui, &src);
    tc.cell_calls = 0;
    gui_ui_table_paint(ui, &s, tbl);
    size_t resrc_calls = tc.cell_calls;
    gp_check(&failures, "gui_ui_table_source invalidates fit_cache",
             resrc_calls >= warm_calls + 128);

    free(fb);
    gui_ui_free(ui);
    gui_tree_free(t);
    return failures;
}

struct gp_mut_table_ctx {
    size_t rows;
    char tag[64];
    char amount[64];
    size_t cell_calls;
};

static size_t gp_mut_rows(void *ctx)
{
    return ((struct gp_mut_table_ctx *)ctx)->rows;
}

static bool gp_mut_cell(void *ctx, size_t row, size_t col,
                        char *buf, size_t cap, enum gui_style *style)
{
    struct gp_mut_table_ctx *tc = ctx;
    tc->cell_calls++;
    *style = GS_BODY;
    if (col == 0)
        snprintf(buf, cap, "%s", row == 2 ? tc->tag : "ok");
    else if (col == 1)
        snprintf(buf, cap, "%s", row == 2 ? tc->amount : "1 ZCL");
    else
        snprintf(buf, cap, "Memo %zu", row);
    return true;
}

static bool gp_build_mut_table(struct gui_tree **out_t, struct gui_ui **out_ui,
                               const struct gui_table_source *src)
{
    static const struct gui_column cols[3] = {
        { "Tag", GUI_COL_FIT, false, false },
        { "Amount", GUI_COL_FIT, true, false },
        { "Memo", 0, false, false },
    };
    struct gui_tree *t = gui_tree_new();
    struct gui_ui *ui = gui_ui_new(t);
    if (!t || !ui) {
        gui_ui_free(ui);
        gui_tree_free(t);
        return false;
    }
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    gui_table(t, "tbl", "txs", cols, 3);
    gui_attr(t, GUI_A_GROW, 1);
    gui_end(t);
    char err[96] = "";
    if (!gui_tree_end(t, err, sizeof(err))) {
        gui_ui_free(ui);
        gui_tree_free(t);
        return false;
    }
    gui_ui_table_source(ui, src);
    gui_ui_layout(ui, 600, 260);
    *out_t = t;
    *out_ui = ui;
    return true;
}

static bool gp_paint_fresh_parity(const struct gui_table_source *src,
                                  const uint32_t *fb_got,
                                  const struct gui_table_state *st_got)
{
    struct gui_tree *ft = NULL;
    struct gui_ui *fui = NULL;
    uint32_t *fb_ref = calloc(600u * 260u, sizeof(uint32_t));
    if (!fb_ref || !gp_build_mut_table(&ft, &fui, src)) {
        free(fb_ref);
        gui_ui_free(fui);
        gui_tree_free(ft);
        return false;
    }
    struct gui_surface s = {
        .px = fb_ref, .w = 600, .h = 260, .stride = 600,
        .clip = { 0, 0, 600, 260 }
    };
    int idx = gui_tree_find(ft, "tbl");
    gui_ui_table_paint(fui, &s, &ft->nodes[idx]);
    struct gui_table_state *st_ref = gui_ui_table_find(fui, "tbl");
    bool ok = st_ref != NULL && st_ref->fit_cache.valid &&
              st_got->fit_cache.fit_w[0] == st_ref->fit_cache.fit_w[0] &&
              st_got->fit_cache.fit_w[1] == st_ref->fit_cache.fit_w[1] &&
              st_got->fit_cache.cell_hash == st_ref->fit_cache.cell_hash &&
              memcmp(fb_got, fb_ref, 600u * 260u * sizeof(uint32_t)) == 0;
    free(fb_ref);
    gui_ui_free(fui);
    gui_tree_free(ft);
    return ok;
}

static void gp_check_invalidate_api(int *failures, struct gui_ui *ui,
                                    struct gui_surface *s, struct gui_node *tbl,
                                    struct gui_table_state *st,
                                    struct gp_mut_table_ctx *tc)
{
    gui_ui_table_invalidate(NULL, NULL);
    gui_ui_table_invalidate(ui, "other");
    gp_check(failures, "gui_ui_table_invalidate ignores unrelated bind",
             st->fit_cache.valid);

    gui_ui_table_invalidate(ui, "txs");
    gp_check(failures, "gui_ui_table_invalidate(ui, bind) clears fit_cache.valid",
             !st->fit_cache.valid);

    tc->cell_calls = 0;
    memset(s->px, 0, 600u * 260u * sizeof(uint32_t));
    gui_ui_table_paint(ui, s, tbl);
    size_t remeasure_calls = tc->cell_calls;
    uint64_t hash_after = st->fit_cache.cell_hash;
    int64_t w0_after = st->fit_cache.fit_w[0];
    int64_t w1_after = st->fit_cache.fit_w[1];

    tc->cell_calls = 0;
    memset(s->px, 0, 600u * 260u * sizeof(uint32_t));
    gui_ui_table_paint(ui, s, tbl);
    size_t steady_calls = tc->cell_calls;
    gp_check(failures, "unchanged repaint retains valid cache, fit_w, and cell_hash",
             st->fit_cache.valid && st->fit_cache.cell_hash == hash_after &&
             st->fit_cache.fit_w[0] == w0_after &&
             st->fit_cache.fit_w[1] == w1_after &&
             remeasure_calls == steady_calls + 32);

    gui_ui_table_invalidate(ui, NULL);
    gp_check(failures, "gui_ui_table_invalidate(ui, NULL) clears fit_cache.valid",
             !st->fit_cache.valid);
}

static int gp_test_table_fit_invalidation(void)
{
    int failures = 0;
    struct gp_mut_table_ctx tc = { .rows = 16 };
    snprintf(tc.tag, sizeof(tc.tag), "%s", "iiiiii");
    snprintf(tc.amount, sizeof(tc.amount), "%s", "1 ZCL");
    struct gui_table_source src = {
        .name = "txs", .rows = gp_mut_rows, .cell = gp_mut_cell,
        .sort = NULL, .ctx = &tc
    };
    struct gui_tree *t = NULL;
    struct gui_ui *ui = NULL;
    uint32_t *fb = calloc(600u * 260u, sizeof(uint32_t));
    if (!gp_check(&failures, "mut table alloc", fb && gp_build_mut_table(&t, &ui, &src))) {
        free(fb);
        gui_ui_free(ui);
        gui_tree_free(t);
        return failures;
    }

    struct gui_surface s = {
        .px = fb, .w = 600, .h = 260, .stride = 600,
        .clip = { 0, 0, 600, 260 }
    };
    struct gui_node *tbl = &t->nodes[gui_tree_find(t, "tbl")];
    gui_ui_table_paint(ui, &s, tbl);
    struct gui_table_state *st = gui_ui_table_find(ui, "tbl");
    gp_check(&failures, "initial short paint validates fit_cache",
             st != NULL && st->fit_cache.valid && st->fit_cache.cell_hash != 0);
    if (!st) {
        free(fb);
        gui_ui_free(ui);
        gui_tree_free(t);
        return failures;
    }
    int64_t narrow_tag_w = st->fit_cache.fit_w[0];
    int64_t narrow_amt_w = st->fit_cache.fit_w[1];
    uint64_t initial_hash = st->fit_cache.cell_hash;

    /* In-place widening mutation at identical row count (no source/layout call). */
    snprintf(tc.amount, sizeof(tc.amount), "%s", "123456.78901234 ZCL");
    memset(fb, 0, 600u * 260u * sizeof(uint32_t));
    gui_ui_table_paint(ui, &s, tbl);
    gp_check(&failures, "in-place wider cell widens GUI_COL_FIT to match fresh uncached ui",
             st->fit_cache.valid && st->fit_cache.cell_hash != initial_hash &&
             st->fit_cache.fit_w[1] > narrow_amt_w &&
             gp_paint_fresh_parity(&src, fb, st));

    /* Same-length character change ("iiiiii" -> "WWWWWW") at identical row count. */
    uint64_t hash_before_same_len = st->fit_cache.cell_hash;
    snprintf(tc.tag, sizeof(tc.tag), "%s", "WWWWWW");
    memset(fb, 0, 600u * 260u * sizeof(uint32_t));
    gui_ui_table_paint(ui, &s, tbl);
    gp_check(&failures, "same-length glyph widening widens GUI_COL_FIT to match fresh ui",
             st->fit_cache.valid && st->fit_cache.cell_hash != hash_before_same_len &&
             st->fit_cache.fit_w[0] > narrow_tag_w &&
             gp_paint_fresh_parity(&src, fb, st));

    gp_check_invalidate_api(&failures, ui, &s, tbl, st, &tc);

    free(fb);
    gui_ui_free(ui);
    gui_tree_free(t);
    return failures;
}

int run_gui_perf_checks(void);
int run_gui_perf_checks(void)
{
    int failures = 0;
    failures += gp_test_zero_raster_measure();
    failures += gp_test_hero_fit_parity();
    failures += gp_test_duplicate_ids();
    failures += gp_test_table_fit_cache();
    failures += gp_test_table_fit_invalidation();
    return failures;
}
