/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: wallet_book group. A click on the Send Address Book button fills
 * that recipient from the wallet's own addresses. No node, socket, or real
 * key. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../apps/z23wallet/src/zw_send.h"

static const char k_t1[] = "t1KRqwQhktLV4BjbNLiuH6pb3AMoszZKcQB";
static const char k_t2[] = "t1Lz5sUzNoMBWmq8qk1zS4q5A54RgF5e4Ua";
static const char k_z0[] =
    "zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpq6d8g";
static const char k_none[] = "This wallet has no other address to pay.";

static int g_fail;
#define CHECK(name, cond) \
    do { \
        bool ok_ = (cond); \
        printf("  %s... %s\n", (name), ok_ ? "OK" : "FAIL"); \
        if (!ok_) g_fail++; \
    } while (0)

struct book_page {
    struct zw_model m;
    struct zw_send *s;
    struct gui_window *win;
    struct gui_tree *t;
    struct gui_ui *ui;
};

static void add_row(struct zw_balances *b, const char *addr, int64_t zat)
{
    struct zw_bal_row *r = &b->rows[b->n++];
    snprintf(r->addr, sizeof r->addr, "%s", addr);
    r->zat = r->confirmed_zat = zat;
}

/* Skip a blank, a bad address, the pay-from address, and the text already
 * in the box. Text that is not a row starts at row 0. */
static int row_pays(const struct zw_bal_row *r, const char *from, const char *cur)
{
    if (!r->addr[0]) return 0;
    if (zw_addr_check(r->addr) == ZW_AT_INVALID) return 0;
    if (strcmp(r->addr, from) == 0) return 0;
    if (strcmp(r->addr, cur) == 0) return 0;
    return 1;
}

static const char *walk_next(const struct zw_balances *bal, const char *from, const char *cur)
{
    size_t n = bal ? bal->n : 0;
    size_t begin = 0, k, at;
    int found = 0;
    for (k = 0; k < n; k++) {
        if (strcmp(bal->rows[k].addr, cur) != 0) continue;
        found = 1;
        begin = k + 1;
        if (begin == n) begin = 0;
        break;
    }
    if (!found) begin = 0;
    for (k = 0; k < n; k++) {
        at = begin + k;
        if (at >= n) at -= n;
        if (row_pays(&bal->rows[at], from, cur)) return bal->rows[at].addr;
    }
    return NULL;
}

static int page_open(struct book_page *p)
{
    struct gui_window_desc d = { .title_utf8 = "t", .width = 1100, .height = 720,
                                 .surface = GUI_SURFACE_CPU, .backend = GUI_BACKEND_HEADLESS };
    char err[96] = "";
    memset(p, 0, sizeof *p);
    zw_model_init(&p->m, ZW_PROFILE_Z23);
    p->m.now_s = INT64_C(1700000016);
    p->m.bal = calloc(1, sizeof *p->m.bal);
    p->s = zw_send_new();
    gui_window_open(&d, &p->win, err, sizeof err);
    p->t = gui_tree_new();
    p->ui = p->t ? gui_ui_new(p->t) : NULL;
    if (!p->m.bal || !p->s || !p->win || !p->t || !p->ui) {
        printf("    open failed %s\n", err);
        return 0;
    }
    p->m.send = p->s;
    gui_ui_set_window(p->ui, p->win);
    gui_headless_set_size(p->win, 1100, 720, 1.0f);
    gui_ui_set_scale(p->ui, 1.0f);
    zw_home_sources(p->ui, &p->m);
    return 1;
}

static void page_close(struct book_page *p)
{
    if (p->s) zw_send_free(p->s);
    p->m.send = NULL;
    if (p->ui) gui_ui_free(p->ui);
    if (p->t) gui_tree_free(p->t);
    if (p->win) gui_window_close(p->win);
    zw_model_free(&p->m);
}

static int frame_send(struct book_page *p)
{
    struct zw_send_env env = { p->win, p->ui, &p->m, NULL, p->m.now_s };
    char err[96] = "";
    int32_t w = 0, h = 0;
    struct gui_cpu_frame frame;
    struct gui_surface surf;
    zw_send_sync(p->s, &env);
    zw_shell_build(p->t, &p->m, ZW_SCREEN_SEND);
    if (!gui_tree_end(p->t, err, sizeof err)) {
        printf("    tree: %s\n", err);
        return 0;
    }
    gui_ui_rebind(p->ui);
    zw_model_publish(&p->m, p->ui, p->m.now_s);
    gui_window_size(p->win, &w, &h, NULL);
    gui_ui_layout(p->ui, w, h);
    gui_cpu_acquire(p->win, &frame);
    surf = gui_surface_from_frame(&frame);
    gui_ui_paint(p->ui, &surf, NULL, 0);
    return gui_tree_find(p->t, "s_book1") >= 0 && gui_tree_find(p->t, "s_addr1") >= 0;
}

static int click_book(struct book_page *p, struct zw_send_out *out)
{
    int at = gui_tree_find(p->t, "s_book1");
    struct gui_node *n;
    struct gui_event click = { .type = GUI_EV_MOUSE_BUTTON };
    struct gui_action hit;
    struct zw_send_env env = { p->win, p->ui, &p->m, NULL, p->m.now_s };
    if (at < 0) return 0;
    n = &p->t->nodes[at];
    if (n->kind != GUI_BUTTON || n->frame.w < 1 || n->frame.h < 1) {
        printf("    book frame %d %d\n", n->frame.w, n->frame.h);
        return 0;
    }
    click.button.x = n->frame.x + n->frame.w / 2;
    click.button.y = n->frame.y + n->frame.h / 2;
    click.button.button = 1;
    click.button.clicks = 1;
    click.button.down = true;
    if (gui_ui_event(p->ui, &click, &hit)) return 0;
    click.button.down = false;
    if (!gui_ui_event(p->ui, &click, &hit) || strcmp(hit.name, "send.book.1") != 0) {
        printf("    fired '%s'\n", hit.name);
        return 0;
    }
    zw_send_action(p->s, &env, hit.name, out);
    zw_send_sync(p->s, &env);
    return 1;
}

static int box_is(const struct book_page *p, const char *want)
{
    char got[ZW_ADDR_MAX];
    const struct zw_send_plan *f = zw_send_form(p->s);
    if (!want || !gui_ui_input_text(p->ui, "s_addr1", got, sizeof got)) return 0;
    return strcmp(got, want) == 0 && strcmp(f->to[0].addr, want) == 0;
}

static void test_picks(void)
{
    struct book_page p;
    struct zw_send_out out;
    const char *want;
    if (!page_open(&p)) {
        CHECK("address book window", false);
        page_close(&p);
        return;
    }
    add_row(p.m.bal, k_t1, 1);
    add_row(p.m.bal, k_z0, 5);
    add_row(p.m.bal, k_t2, 2);
    CHECK("send page shows the address book", frame_send(&p));
    CHECK("pay-from is the z-address with the most", strcmp(zw_send_form(p.s)->from, k_z0) == 0);
    want = walk_next(p.m.bal, zw_send_form(p.s)->from, zw_send_form(p.s)->to[0].addr);
    CHECK("an empty recipient starts at the first other address", want && strcmp(want, k_t1) == 0);
    CHECK("the first Address Book click fills that address",
          click_book(&p, &out) && box_is(&p, k_t1) && !strstr(out.msg, "later version"));
    CHECK("the page still shows the button", frame_send(&p));
    want = walk_next(p.m.bal, zw_send_form(p.s)->from, zw_send_form(p.s)->to[0].addr);
    CHECK("the next click skips the pay-from address", want && strcmp(want, k_t2) == 0);
    CHECK("the second Address Book click fills that address",
          click_book(&p, &out) && box_is(&p, k_t2));
    CHECK("the page still shows the button after the second fill", frame_send(&p));
    want = walk_next(p.m.bal, zw_send_form(p.s)->from, zw_send_form(p.s)->to[0].addr);
    CHECK("a later click wraps to the first other address", want && strcmp(want, k_t1) == 0);
    CHECK("the third Address Book click fills that address",
          click_book(&p, &out) && box_is(&p, k_t1));
    gui_ui_input_set(p.ui, "s_addr1", "not-in-the-book");
    CHECK("a typed address is on the page", frame_send(&p));
    CHECK("typed text that is not a row stays in the box",
          strcmp(zw_send_form(p.s)->to[0].addr, "not-in-the-book") == 0);
    want = walk_next(p.m.bal, zw_send_form(p.s)->from, zw_send_form(p.s)->to[0].addr);
    CHECK("text outside the book starts at row zero", want && strcmp(want, k_t1) == 0);
    CHECK("that click fills row zero", click_book(&p, &out) && box_is(&p, k_t1));
    page_close(&p);
}

static void test_only_from(void)
{
    struct book_page p;
    struct zw_send_out out;
    const char *want;
    memset(&out, 0, sizeof out);
    if (!page_open(&p)) {
        CHECK("one-address window", false);
        page_close(&p);
        return;
    }
    add_row(p.m.bal, k_z0, 5);
    CHECK("send page shows the address book for one address", frame_send(&p));
    want = walk_next(p.m.bal, zw_send_form(p.s)->from, zw_send_form(p.s)->to[0].addr);
    CHECK("the only address is the pay-from address",
          want == NULL && strcmp(zw_send_form(p.s)->from, k_z0) == 0);
    CHECK("an empty book does not claim a later version",
          click_book(&p, &out) && out.msg_set && strcmp(out.msg, k_none) == 0 &&
          strstr(out.msg, "later version") == NULL && box_is(&p, ""));
    page_close(&p);
}

int test_wallet_book(void)
{
    printf("\n=== wallet_book ===\n");
    g_fail = 0;
    test_picks();
    test_only_from();
    return g_fail;
}
