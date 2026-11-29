/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: wallet_home group. A click copies the private balance Home
 * already shows. No node, socket, or real key. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../apps/z23wallet/src/zw.h"

static int g_fail;
#define CHECK(name, cond) \
    do { \
        bool ok_ = (cond); \
        printf("  %s... %s\n", (name), ok_ ? "OK" : "FAIL"); \
        if (!ok_) g_fail++; \
    } while (0)

/* Eight decimals, trailing zeros removed, then " ZCL". Not the wallet formatter. */
static void expect_zcl(int64_t zat, char *out, size_t cap)
{
    uint64_t whole = (uint64_t)zat / 100000000u;
    uint64_t frac = (uint64_t)zat % 100000000u;
    char f[16] = "";
    if (frac) {
        snprintf(f, sizeof f, ".%08llu", (unsigned long long)frac);
        size_t n = strlen(f);
        while (n > 1 && f[n - 1] == '0') f[--n] = 0;
    }
    snprintf(out, cap, "%llu%s ZCL", (unsigned long long)whole, f);
}

static bool balance_copies(struct gui_ui *ui, struct gui_tree *t, struct gui_window *win,
                           const char *want)
{
    int at = gui_tree_find(t, "h_hero_amount");
    struct gui_node *n;
    struct gui_action hit;
    struct gui_event click = { .type = GUI_EV_MOUSE_BUTTON };
    struct gui_event key = { .type = GUI_EV_KEY, .mods = GUI_MOD_CTRL };
    char clip[64];
    size_t nclip;
    const char *bound;
    if (at < 0 || !want) {
        printf("    amount node missing\n");
        return false;
    }
    n = &t->nodes[at];
    bound = gui_ui_get(ui, "home.private");
    if (!(n->flags & GUI_F_FOCUSABLE) || !(n->flags & GUI_F_SELECTABLE)) {
        printf("    amount flags %u\n", (unsigned)n->flags);
        return false;
    }
    if (!bound || strcmp(bound, want) != 0 || n->frame.w < 1 || n->frame.h < 1) {
        printf("    amount text '%s' want '%s'\n", bound ? bound : "", want);
        printf("    frame %d %d\n", n->frame.w, n->frame.h);
        return false;
    }
    click.button.x = n->frame.x + n->frame.w / 2;
    click.button.y = n->frame.y + n->frame.h / 2;
    click.button.button = 1;
    click.button.down = true;
    click.button.clicks = 1;
    (void)gui_ui_event(ui, &click, &hit);
    if (strcmp(ui->focus, "h_hero_amount") != 0) {
        printf("    focus '%s'\n", ui->focus);
        return false;
    }
    key.key.key = GUI_KEY_C;
    key.key.down = true;
    (void)gui_ui_event(ui, &key, &hit);
    nclip = gui_clipboard_get_text(win, clip, sizeof clip);
    return nclip == strlen(want) && !strcmp(clip, want);
}

static void test_home_balance(void)
{
    struct zw_model m;
    struct gui_window_desc d = { .title_utf8 = "t", .width = 1100, .height = 720,
                                 .surface = GUI_SURFACE_CPU, .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    struct gui_tree *t;
    struct gui_ui *ui;
    char err[96] = "";
    char want[64];
    const int64_t private_holdings = INT64_C(150000000);
    int32_t w = 0, h = 0;
    zw_model_init(&m, ZW_PROFILE_Z23);
    m.have_wallet = true;
    m.wallet.known = true;
    m.wallet.private_reported = private_holdings;
    m.wallet.spendable = INT64_C(50000000);
    m.wallet.total = private_holdings + INT64_C(100000000);
    m.wallet.publicf = INT64_C(100000000);
    m.now_s = INT64_C(1700000016);
    expect_zcl(private_holdings, want, sizeof want);
    gui_window_open(&d, &win, err, sizeof err);
    t = gui_tree_new();
    ui = t ? gui_ui_new(t) : NULL;
    if (!win || !t || !ui) {
        CHECK("home window", false);
        if (ui) gui_ui_free(ui);
        if (t) gui_tree_free(t);
        if (win) gui_window_close(win);
        zw_model_free(&m);
        return;
    }
    gui_ui_set_window(ui, win);
    gui_headless_set_size(win, 1100, 720, 1.0f);
    gui_ui_set_scale(ui, 1.0f);
    zw_home_sources(ui, &m);
    zw_shell_build(t, &m, ZW_SCREEN_HOME);
    if (!gui_tree_end(t, err, sizeof err)) printf("    tree: %s\n", err);
    gui_ui_rebind(ui);
    zw_model_publish(&m, ui, m.now_s);
    gui_window_size(win, &w, &h, NULL);
    gui_ui_layout(ui, w, h);
    struct gui_cpu_frame frame;
    gui_cpu_acquire(win, &frame);
    struct gui_surface surf = gui_surface_from_frame(&frame);
    gui_ui_paint(ui, &surf, NULL, 0);
    CHECK("clicking the private balance copies it", balance_copies(ui, t, win, want));
    gui_ui_free(ui);
    gui_tree_free(t);
    gui_window_close(win);
    zw_model_free(&m);
}

int test_wallet_home(void)
{
    printf("\n=== wallet_home ===\n");
    g_fail = 0;
    test_home_balance();
    return g_fail;
}
