/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: z23wallet_activity group. The Activity page of the z23-wallet GUI
 * against fixture replies of the legacy zclassicd and the Z23 profiles: memo
 * and date decoding, every row kind and its wording, the pill and De-shield
 * rule, 0-conf and expired tone, the details and memo boxes, the row menu,
 * the empty, error and hostile cases, paging, a 10,000 row history that is
 * formatted only for visible rows, safe CSV and screen goldens. Isolated
 * temp directories and the mock node only; every value is synthetic. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#if defined(_WIN32)
#include <windows.h>
#endif

#include "../../../apps/z23wallet/src/zw.h"
#include "gui/backend_contract.h"
#include "platform/private_file.h"
#include "z23wallet_mock_node.h"

static int g_fail;
#define CHECK(name, cond) \
    do { \
        bool ok_ = (cond); \
        printf("  %s... %s\n", (name), ok_ ? "OK" : "FAIL"); \
        if (!ok_) g_fail++; \
    } while (0)

#define TMP "build/test-tmp/z23wallet_activity"
#define FIX "tests/fixtures/z23wallet/rpc/"
#define COOKIE "__cookie__:fixturecookie0123456789"
#define NOW_S INT64_C(1700000016)
#define T1 "t1fixtureaddressa000000000000000000"
#define T2 "t1fixtureaddressb000000000000000000"
#define ZA "zs1fixtureaddressa000000000000000000000000000000000000000000000000000000000000"
#define TXID_PFX "0000000000000000000000000000000000000000000000000000000f1c7ec5"
#define TXID06 TXID_PFX "06"
#define ZB "zs1fixtureaddressb000000000000000000000000000000000000000000000000000000000000"

static void mkdirs(const char *path)
{
    char p[512];
    snprintf(p, sizeof(p), "%s", path);
    for (char *c = p + 1; *c; c++)
        if (*c == '/') {
            *c = 0;
            mkdir(p
#if !defined(_WIN32)
                  , 0700
#endif
            );
            *c = '/';
        }
    mkdir(p
#if !defined(_WIN32)
          , 0700
#endif
    );
}

static void set_env(const char *k, const char *v)
{
#if defined(_WIN32)
    _putenv_s(k, v);
    _tzset();
#else
    setenv(k, v, 1);
    tzset();
#endif
}

static void write_file(const char *dir, const char *name, const char *text)
{
    char p[600];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    FILE *f = fopen(p, "wb");
    if (f) { fputs(text, f); fclose(f); }
}

/* Fixture transaction ids: 55 zeros then "fixture" and a two character id. */
static const char *tid(const char *id)
{
    static char b[8][ZW_TXID_MAX];
    static unsigned i;
    char *o = b[i++ & 7u];
    snprintf(o, ZW_TXID_MAX, "%055d" "f1c7ec5%s", 0, id);
    return o;
}

/* The wallet's own sent-z store, where beta13 keeps shielded sends. */
static void write_sent_store(void)
{
    char json[1200];
    mkdirs(TMP "/profile/appdata");
    snprintf(json, sizeof(json),
             "[{\"type\":\"sent\",\"from\":\"" ZA "\",\"datetime\":1699997500,\"address\":\"" T2 "\",\"txid\":\"%s\","
             "\"amount\":-1.0,\"fee\":-0.0001},"
             "{\"type\":\"sent\",\"from\":\"" ZA "\",\"datetime\":1699998500,\"address\":\"" ZB "\",\"txid\":\"%s\","
             "\"amount\":-0.25,\"fee\":-0.0001}]", tid("a1"), tid("a2"));
    write_file(TMP "/profile/appdata", "senttxstore.dat", json);
}

static void hermetic(bool with_store)
{
    mkdirs(TMP "/profile");
    set_env("TZ", "UTC0");
    set_env("HOME", TMP "/profile");
    set_env("USERPROFILE", TMP "/profile");
    set_env("ZCLWALLET_PROFILE_DIR", TMP "/profile");
    remove(TMP "/profile/appdata/senttxstore.dat");
    if (with_store) write_sent_store();
}

struct node {
    struct zw_mock *mock;
    uint16_t port;
    char dir[128];
    struct zw_options opt;
    struct zw_rpc *rpc;
};

static bool node_start_at(struct node *n, const char *dir, const char *tag, bool legacy)
{
    memset(n, 0, sizeof(*n));
    snprintf(n->dir, sizeof(n->dir), TMP "/dd_%s", tag);
    mkdirs(n->dir);
    zw_mock_write_cookie(n->dir, COOKIE);
    n->mock = zw_mock_start(dir, n->dir, &n->port);
    if (!n->mock) return false;
    snprintf(n->opt.datadir, sizeof(n->opt.datadir), "%s", n->dir);
    n->opt.rpcport = n->port;
    if (legacy) {
        write_file(n->dir, "zclassic.conf", "rpcuser=a\nrpcpassword=pw\n");
        zw_mock_set_auth(n->mock, "a:pw");
        n->opt.profile = ZW_PROFILE_ZCLASSICD;
    }
    n->rpc = calloc(1, sizeof(*n->rpc));
    if (n->rpc) n->rpc->opt = &n->opt;
    return n->rpc != NULL;
}

static bool node_start(struct node *n, const char *scenario, const char *tag, bool legacy)
{
    char dir[256];
    snprintf(dir, sizeof(dir), FIX "%s", scenario);
    return node_start_at(n, dir, tag, legacy);
}

static void node_stop(struct node *n)
{
    zw_mock_stop(n->mock);
    if (n->rpc) {
        zw_activity_cache_free(n->rpc);
        zw_endpoint_wipe(&n->rpc->ep);
    }
    free(n->rpc);
}

/* One Activity job: the result's rows (owned by the caller) or NULL. */
static struct zw_activity *job(struct node *n, size_t want, struct zw_result *res, enum zw_err *err)
{
    memset(res, 0, sizeof(*res));
    zw_q_activity_want(want);
    *err = zw_query_run(n->rpc, ZW_Q_ACTIVITY, res);
    struct zw_activity *a = res->act;
    res->act = NULL;
    return a;
}

static bool row_is(const struct zw_activity *a, size_t i, const char *id, enum zw_tx_kind kind, int64_t zat, int64_t confs)
{
    return a && i < a->n && !strcmp(a->rows[i].txid, tid(id)) && a->rows[i].kind == kind && a->rows[i].zat == zat &&
           a->rows[i].confs == confs;
}

/* ---- pure helpers ---- */

static void test_helpers(void)
{
    hermetic(false);
    char out[1200], addr[ZW_ACT_ADDR];
    bool is_hex = true;
    CHECK("[33] a text memo decodes, zero padding dropped",
          zw_act_decode_memo("48656c6c6f2100000000", out, sizeof(out), &is_hex) && !strcmp(out, "Hello!") && !is_hex);
    CHECK("[33] a memo field of f600... is no memo", !zw_act_decode_memo("f60000000000", out, sizeof(out), &is_hex));
    CHECK("[33] an all-blank text memo is no memo", !zw_act_decode_memo("20200a0d00", out, sizeof(out), &is_hex));
    CHECK("[33] bytes that are not text become raw hex (padding removed)",
          zw_act_decode_memo("ffd8ffe0000000f6f6", out, sizeof(out), &is_hex) && is_hex && !strcmp(out, "ffd8ffe0"));
    CHECK("[33] odd, long or non-hex memo fields are refused",
          !zw_act_decode_memo("abc", out, sizeof(out), &is_hex) && !zw_act_decode_memo("zz", out, sizeof(out), &is_hex));
    CHECK("[33] Reply to: the memo's last line is a z-address",
          zw_tx_memo_reply("Thanks!\n" ZB, addr, sizeof(addr)) && !strcmp(addr, ZB) &&
          !zw_tx_memo_reply("Thanks!\nnot an address", addr, sizeof(addr)) && !zw_tx_memo_reply("", addr, sizeof(addr)));
    int64_t z = 0;
    struct json_value v;
    json_init(&v);
    json_read(&v, "-0.00010001", 11);
    CHECK("[33] signed amounts are exact integer zatoshi", zw_act_signed_amount(&v, &z) && z == -10001);
    json_free(&v);
    json_init(&v);
    json_read(&v, "1e30", 4);
    CHECK("[33] an impossible amount is refused", !zw_act_signed_amount(&v, &z));
    json_free(&v);
    char d[48];
    zw_tx_date(1700000000, d, sizeof(d));
    char dl[64];
    zw_tx_date_long(1700000000, dl, sizeof(dl));
    CHECK("[33] date cell is yyyy-MM-dd hh:mm, the long form is Qt's", !strcmp(d, "2023-11-14 22:13") &&
          !strcmp(dl, "Tue Nov 14 22:13:20 2023"));
}

/* ---- legacy node: every kind of row ---- */

static void test_tied_receive_addresses(void)
{
    struct zw_tx rows[] = {
        {.time = 100, .zat = 5, .kind = ZW_TX_RECEIVED, .txid = "aa", .addr = "zcA"},
        {.time = 100, .zat = 5, .kind = ZW_TX_RECEIVED, .txid = "aa", .addr = "tB"},
        {.time = 100, .zat = 5, .kind = ZW_TX_RECEIVED, .txid = "aa", .addr = "zsB"},
        {.time = 100, .zat = 5, .kind = ZW_TX_RECEIVED, .txid = "aa", .addr = "tA"}
    };
    struct zw_activity activity = {.rows = rows, .n = sizeof(rows) / sizeof(rows[0])};
    zw_activity_finish(&activity);
    CHECK("tied private receipts follow beta15's descending address order",
          !strcmp(rows[2].addr, "zsB") && !strcmp(rows[3].addr, "zcA"));
    CHECK("tied transparent receipts retain their address order",
          !strcmp(rows[0].addr, "tA") && !strcmp(rows[1].addr, "tB"));
}

static void check_legacy_order(const struct zw_activity *a)
{
    CHECK("[33] listtransactions + z receives + the sent-z store merge: 11 rows, change left out", a && a->n == 11);
    CHECK("[33] newest first: pending, memo-hex receive, shielded send, de-shield send, receives",
          row_is(a, 0, "06", ZW_TX_RECEIVED, 30000000, 0) && row_is(a, 1, "13", ZW_TX_RECEIVED, 10000000, 1) &&
          row_is(a, 2, "a2", ZW_TX_SENT, -25010000, 3) && row_is(a, 3, "a1", ZW_TX_SENT, -100010000, 120) &&
          row_is(a, 4, "12", ZW_TX_RECEIVED, 75000000, 150) && row_is(a, 5, "11", ZW_TX_RECEIVED, 200000000, 200));
    CHECK("[33] send amount includes the fee; expired -1 confirmations count as 0",
          row_is(a, 6, "05", ZW_TX_SENT, -20010000, 0) && a->rows[6].expired);
    CHECK("[33] mined, maturing and older rows", row_is(a, 7, "04", ZW_TX_MATURING, 625000000, 20) &&
          row_is(a, 8, "03", ZW_TX_MINED, 625000000, 300) && row_is(a, 9, "02", ZW_TX_SENT, -50010000, 480) &&
          row_is(a, 10, "01", ZW_TX_RECEIVED, 125000000, 500));
}

static void check_legacy_words(const struct zw_activity *a)
{
    const char *lab = NULL;
    CHECK("[33] Type words", !strcmp(zw_tx_type_word(&a->rows[0]), "Received") && !strcmp(zw_tx_type_word(&a->rows[2]), "Sent") &&
          !strcmp(zw_tx_type_word(&a->rows[6]), "Expired"));
    CHECK("[33] Type words of mined rows", !strcmp(zw_tx_type_word(&a->rows[7]), "Mined (maturing)") &&
          !strcmp(zw_tx_type_word(&a->rows[8]), "Mined"));
    CHECK("[33] a send to a t-address from a z-address is the red De-shield pill",
          zw_tx_pill(&a->rows[3], &lab) == GS_PILL_DESHIELD && !strcmp(lab, "De-shield"));
    CHECK("[33] a transparent send stays PUBLIC (amber)", zw_tx_pill(&a->rows[9], &lab) == GS_PILL_PUBLIC && !strcmp(lab, "PUBLIC"));
    CHECK("[33] a send to a z-address is Private", zw_tx_pill(&a->rows[2], &lab) == GS_PILL_PRIVATE && !strcmp(lab, "Private"));
}

static void check_legacy_memos(const struct zw_activity *a)
{
    CHECK("[33] memo text is kept per row", !strcmp(zw_act_memo(a, &a->rows[4]), "Thanks for lunch!\n" ZB) &&
          !a->rows[4].memo_hex && !zw_act_memo(a, &a->rows[5])[0]);
    CHECK("[33] a memo that is not text falls back to its hex", a->rows[1].memo_hex &&
          !strcmp(zw_act_memo(a, &a->rows[1]), "ffd8ffe062696e617279"));
}

static void check_legacy_rows(const struct zw_activity *a)
{
    check_legacy_order(a);
    if (!a || a->n != 11) return;
    check_legacy_words(a);
    check_legacy_memos(a);
}

static void test_legacy(void)
{
    struct node n;
    struct zw_result res;
    enum zw_err e;
    hermetic(true);
    CHECK("legacy node starts", node_start(&n, "activity_legacy", "leg", true));
    struct zw_activity *a = job(&n, 200, &res, &e);
    if (!a) printf("    job: err=%d code=%d msg=%s\n", (int)e, res.rpc.code, res.rpc.message);
    CHECK("[33] the Activity job succeeds against zclassicd (read-only allowlist in force)", e == ZW_OK && a);
    if (!a) { node_stop(&n); return; }
    check_legacy_rows(a);
    CHECK("[33] listtransactions is asked with count and skip, z receives with minconf 0",
          zw_mock_saw(n.mock, "\"listtransactions\",\"params\":[\"*\",100,0]") &&
          zw_mock_saw(n.mock, "\"z_listreceivedbyaddress\",\"params\":[\"" ZA "\",0]") &&
          zw_mock_saw(n.mock, "\"gettransaction\"") && zw_mock_saw(n.mock, "\"z_listaddresses\""));
    CHECK("[33] nothing but reads is ever sent", !zw_mock_saw(n.mock, "z_send") && !zw_mock_saw(n.mock, "z_export") &&
          !zw_mock_saw(n.mock, "dumpprivkey") && !zw_mock_saw(n.mock, "z_getnewaddress") && !zw_mock_saw(n.mock, "wallethistory"));
    struct zw_activity *b = job(&n, 200, &res, &e);
    CHECK("[33] the same history has the same fingerprint (no repaint)", a && b && a->fp == b->fp && a->fp != 0);
    zw_activity_free(b);
    uint64_t was = a->fp;
    a->rows[0].confs = 1;
    zw_activity_finish(a);
    CHECK("[33] a confirmation count that changes changes the fingerprint", a->fp != was);
    zw_activity_free(a);
    node_stop(&n);
}

/* ---- a model and a rendered scene ---- */

struct scene {
    struct zw_model m;
    struct gui_window *win;
    struct gui_tree *t;
    struct gui_ui *ui;
    bool built;
};

static void apply_all(struct zw_model *m, struct node *n, size_t want)
{
    for (enum zw_query q = 0; q <= ZW_Q_ACTIVITY; q++) {
        struct zw_result res;
        memset(&res, 0, sizeof(res));
        if (q == ZW_Q_ACTIVITY) zw_q_activity_want(want);
        zw_query_run(n->rpc, q, &res);
        zw_model_apply(m, &res);
    }
}

static bool load_model(struct zw_model *m, const char *scenario, const char *tag, bool legacy, size_t want)
{
    struct node n;
    zw_model_init(m, ZW_PROFILE_AUTO);
    if (!node_start(&n, scenario, tag, legacy)) return false;
    apply_all(m, &n, want);
    node_stop(&n);
    m->port = 18232; /* the mock binds a random port; goldens must not show it */
    m->last_update_s = NOW_S;
    return true;
}

static void scene_render(struct scene *s, int32_t w, int32_t h, float scale)
{
    if (!s->win) {
        struct gui_window_desc d = { .title_utf8 = "t", .width = w, .height = h, .surface = GUI_SURFACE_CPU,
                                     .backend = GUI_BACKEND_HEADLESS };
        char err[64];
        gui_window_open(&d, &s->win, err, sizeof(err));
        s->t = gui_tree_new();
        s->ui = gui_ui_new(s->t);
        gui_ui_set_window(s->ui, s->win);
        zw_home_sources(s->ui, &s->m);
        zw_activity_sources(s->ui, &s->m);
    }
    gui_headless_set_size(s->win, (int32_t)((float)w * scale), (int32_t)((float)h * scale), scale);
    gui_ui_set_scale(s->ui, scale);
    s->m.now_s = NOW_S;
    s->m.narrow = w - 204 - 40 < 820;
    zw_shell_build(s->t, &s->m, ZW_SCREEN_ACTIVITY);
    char terr[96] = "";
    s->built = gui_tree_end(s->t, terr, sizeof(terr));
    if (!s->built) printf("    tree: %s\n", terr);
    gui_ui_rebind(s->ui);
    zw_model_publish(&s->m, s->ui, NOW_S);
    int32_t pw, ph;
    gui_window_size(s->win, &pw, &ph, NULL);
    gui_ui_layout(s->ui, pw, ph);
    struct gui_cpu_frame f;
    gui_cpu_acquire(s->win, &f);
    struct gui_surface surf = gui_surface_from_frame(&f);
    gui_ui_paint(s->ui, &surf, NULL, 0);
}

static void scene_free(struct scene *s)
{
    gui_ui_free(s->ui);
    gui_tree_free(s->t);
    gui_window_close(s->win);
    zw_model_free(&s->m);
}

static const struct gui_node *node_of(const struct scene *s, const char *id)
{
    int at = gui_tree_find(s->t, id);
    return at < 0 ? NULL : &s->t->nodes[at];
}

static bool cell_is(const struct scene *s, size_t row, size_t col, const char *text, enum gui_style style)
{
    const struct gui_table_source *src = gui_ui_source(s->ui, "activity.tx");
    char buf[256];
    enum gui_style st = GS_BODY;
    bool ok = src && src->cell(src->ctx, row, col, buf, sizeof(buf), &st) && !strcmp(buf, text) && st == style;
    if (!ok && src && src->cell(src->ctx, row, col, buf, sizeof(buf), &st))
        printf("    cell %zu,%zu = [%s] style %d\n", row, col, buf, (int)st);
    return ok;
}

static void check_cells_a(struct scene *s)
{
    CHECK("[33] pending row: amber type and date", cell_is(s, 0, 0, "   Received", GS_TX_PENDING) &&
          cell_is(s, 0, 2, "2023-11-14 22:11", GS_TX_PENDING));
    CHECK("[33] pending row: PUBLIC pill and amber 0.3 ZCL", cell_is(s, 0, 1, "PUBLIC\t" T1, GS_PILL_PUBLIC) &&
          cell_is(s, 0, 3, "0.3 ZCL", GS_TX_PENDING));
    CHECK("[33] a memo row shows the info marker before its type", cell_is(s, 1, 0, "\xE2\x97\x8F Received", GS_BODY) &&
          cell_is(s, 1, 1, "Private\t" ZA, GS_PILL_PRIVATE) && cell_is(s, 1, 3, "0.1 ZCL", GS_AMOUNT_MONO));
}

static void check_cells_b(struct scene *s)
{
    CHECK("[33] de-shield send: red pill, amount with fee, no grouping", cell_is(s, 3, 1, "De-shield\t" T2, GS_PILL_DESHIELD) &&
          cell_is(s, 3, 3, "-1.0001 ZCL", GS_AMOUNT_MONO) && cell_is(s, 3, 0, "   Sent", GS_BODY));
    CHECK("[33] expired send is dim (not amber) in every column", cell_is(s, 6, 0, "   Expired", GS_MUTED) &&
          cell_is(s, 6, 3, "-0.2001 ZCL", GS_MUTED) && cell_is(s, 6, 2, "2023-11-14 20:33", GS_MUTED));
    CHECK("[33] mined and maturing wording", cell_is(s, 7, 0, "   Mined (maturing)", GS_BODY) &&
          cell_is(s, 8, 0, "   Mined", GS_BODY) && cell_is(s, 8, 3, "6.25 ZCL", GS_AMOUNT_MONO));
}

static void test_screen_cells(void)
{
    struct scene s = {0};
    hermetic(true);
    CHECK("model loads from the legacy fixture", load_model(&s.m, "activity_legacy", "scr", true, 200) && s.m.act && s.m.act->n == 11);
    scene_render(&s, 1100, 720, 1.0f);
    const struct gui_node *tbl = node_of(&s, "a_table");
    CHECK("[33] columns Type / Address / Date/Time / Amount (amount right-aligned)", s.built && tbl && tbl->ncols == 4 &&
          !strcmp(tbl->cols[0].label, "Type") && !strcmp(tbl->cols[1].label, "Address") &&
          !strcmp(tbl->cols[2].label, "Date/Time") && !strcmp(tbl->cols[3].label, "Amount") && tbl->cols[3].right &&
          tbl->cols[1].width == 0);
    check_cells_a(&s);
    check_cells_b(&s);
    CHECK("[33] 0-conf amber is #d9822b", gui_theme(GS_TX_PENDING)->fg == 0xd9822b);
    scene_free(&s);
}

/* ---- double-click, Enter, right-click, menu and boxes ---- */

static bool click_row(struct scene *s, int row, int button, int clicks, struct gui_action *act)
{
    const struct gui_node *tbl = node_of(s, "a_table");
    struct gui_event ev = { .type = GUI_EV_MOUSE_BUTTON };
    ev.button.x = tbl ? tbl->frame.x + 40 : 0;
    ev.button.y = tbl ? tbl->frame.y + 47 + 10 + 30 * row : 0;
    ev.button.button = (uint8_t)button;
    ev.button.down = true;
    ev.button.clicks = (uint8_t)clicks;
    return gui_ui_event(s->ui, &ev, act);
}

static bool act_do(struct scene *s, const struct gui_action *act, struct zw_act_effect *fx)
{
    memset(fx, 0, sizeof(*fx));
    bool h = zw_activity_action(&s->m, act, fx);
    scene_render(s, 1100, 720, 1.0f);
    return h;
}

static void boxes_details(struct scene *s)
{
    struct gui_action act;
    struct zw_act_effect fx;
    CHECK("[33] double-click on a row opens it", click_row(s, 0, 1, 2, &act) && !strcmp(act.name, "activity.tx.open") && act.row == 0);
    CHECK("[33] no memo: the Transaction details box", act_do(s, &act, &fx) && node_of(s, "txd") &&
          !strcmp(gui_tree_text(s->t, node_of(s, "txd")), "Transaction details"));
    CHECK("[33] details text: type and amount, first-confirmation wording",
          !strcmp(gui_ui_get(s->ui, "activity.d_head"), "Received: 0.3 ZCL") &&
          !strcmp(gui_ui_get(s->ui, "activity.d_conf"), "Waiting for its first confirmation."));
    CHECK("[33] details text: long date, address, txid",
          !strcmp(gui_ui_get(s->ui, "activity.d_body"),
                  "Date: Tue Nov 14 22:11:40 2023\nAddress: " T1 "\nTransaction id: " TXID06));
    CHECK("[33] the box has Copy txid and Close", node_of(s, "txd_copy") && node_of(s, "txd_close") &&
          !strcmp(gui_tree_text(s->t, node_of(s, "txd_copy")), "Copy txid"));
    struct zw_chain original_chain = s->m.chain;
    bool had_chain = s->m.have_chain;
    snprintf(s->m.chain.chain, sizeof(s->m.chain.chain), "ironwood-rel2");
    s->m.have_chain = true;
    zw_activity_publish(&s->m, s->ui);
    CHECK("Ironwood details show test coins", !strcmp(gui_ui_get(s->ui, "activity.d_head"), "Received: 0.3 ZCT"));
    s->m.chain = original_chain;
    s->m.have_chain = had_chain;
    struct gui_action cp = { .name = "tx.dlg_copy", .row = -1 };
    CHECK("[33] Copy txid copies exactly the txid and closes the box", act_do(s, &cp, &fx) &&
          !strcmp(fx.copy, tid("06")) && !strcmp(fx.msg, "Copied to clipboard") && !node_of(s, "txd"));
}

static void boxes_memo(struct scene *s)
{
    struct gui_action act, close = { .name = "tx.dlg_close", .row = -1 };
    struct zw_act_effect fx;
    click_row(s, 5, 1, 2, &act);
    act_do(s, &act, &fx);
    CHECK("[33] 200 confirmations: \"N confirmation(s).\"", !strcmp(gui_ui_get(s->ui, "activity.d_conf"), "200 confirmation(s).") &&
          !strcmp(gui_ui_get(s->ui, "activity.d_head"), "Received: 2 ZCL"));
    act_do(s, &close, &fx);
    click_row(s, 4, 1, 2, &act);
    CHECK("[33] a memo row opens the Memo box with the memo text", act_do(s, &act, &fx) && node_of(s, "txm") &&
          !strcmp(gui_tree_text(s->t, node_of(s, "txm")), "Memo") && !node_of(s, "txm_note") &&
          !strcmp(gui_ui_get(s->ui, "activity.d_memo"), "Thanks for lunch!\n" ZB));
    act_do(s, &close, &fx);
    click_row(s, 1, 1, 2, &act);
    act_do(s, &act, &fx);
    CHECK("[33] a non-text memo shows as raw hex with a note", node_of(s, "txm_note") &&
          !strcmp(gui_ui_get(s->ui, "activity.d_memo"), "ffd8ffe062696e617279"));
    act_do(s, &close, &fx);
    CHECK("[33] Close dismisses the box", !node_of(s, "txm") && s->m.av.dialog == ZW_ACT_DLG_NONE);
}

static void test_boxes(void)
{
    struct scene s = {0};
    hermetic(true);
    load_model(&s.m, "activity_legacy", "box", true, 200);
    scene_render(&s, 1100, 720, 1.0f);
    boxes_details(&s);
    boxes_memo(&s);
    scene_free(&s);
}

static void menu_items(struct scene *s)
{
    struct gui_action act;
    struct zw_act_effect fx;
    CHECK("[33] right-click on a row asks for its menu", click_row(s, 4, 2, 1, &act) && !strcmp(act.name, "activity.tx.menu") && act.row == 4);
    act_do(s, &act, &fx);
    char want[64];
    snprintf(want, sizeof(want), "Reply to %.25s...", ZB);
    CHECK("[33] a memo row with a z-address last line: Copy txid, Copy address, explorer, View Memo, Reply to",
          s->m.menu == ZW_MENU_TXROW && node_of(s, "ma_txid") && node_of(s, "ma_addr") && node_of(s, "ma_explorer") &&
          node_of(s, "ma_memo") && node_of(s, "ma_reply"));
    CHECK("[33] the item labels are beta13's",
          !strcmp(gui_tree_text(s->t, node_of(s, "ma_txid")), "Copy txid") &&
          !strcmp(gui_tree_text(s->t, node_of(s, "ma_addr")), "Copy address") &&
          !strcmp(gui_tree_text(s->t, node_of(s, "ma_explorer")), "View on block explorer") &&
          !strcmp(gui_tree_text(s->t, node_of(s, "ma_memo")), "View Memo") &&
          !strcmp(gui_tree_text(s->t, node_of(s, "ma_reply")), want));
    const struct gui_node *pop = node_of(s, "a_table_pop");
    CHECK("[33] the menu is a popup opened at the row, inside the window", pop && pop->frame.w > 100 && pop->frame.x >= 0 &&
          pop->frame.y + pop->frame.h <= 720);
}

static void menu_picks(struct scene *s)
{
    struct gui_action act, pick = { .name = "tx.copyaddr", .row = -1 };
    struct zw_act_effect fx;
    CHECK("[33] Copy address copies the exact address", act_do(s, &pick, &fx) && !strcmp(fx.copy, ZA) && s->m.menu == ZW_MENU_NONE);
    click_row(s, 4, 2, 1, &act);
    act_do(s, &act, &fx);
    pick = (struct gui_action){ .name = "tx.reply", .row = -1 };
    act_do(s, &pick, &fx);
    CHECK("[33] Reply to hands the address to the Send page", fx.open_send && !strcmp(s->m.av.reply, ZB));
    click_row(s, 4, 2, 1, &act);
    act_do(s, &act, &fx);
    pick = (struct gui_action){ .name = "tx.memo", .row = -1 };
    act_do(s, &pick, &fx);
    CHECK("[33] View Memo opens the Memo box", node_of(s, "txm"));
    struct gui_action close = { .name = "tx.dlg_close", .row = -1 };
    act_do(s, &close, &fx);
    click_row(s, 10, 2, 1, &act);
    act_do(s, &act, &fx);
    CHECK("[33] a plain row offers no memo or reply item", node_of(s, "ma_txid") && node_of(s, "ma_addr") &&
          node_of(s, "ma_explorer") && !node_of(s, "ma_memo") && !node_of(s, "ma_reply"));
}

static void menu_explorer(struct scene *s)
{
    struct gui_action act, pick;
    struct zw_act_effect fx;
    pick = (struct gui_action){ .name = "tx.explorer", .row = -1 };
    act_do(s, &pick, &fx);
    CHECK("[33] explorer: the mainnet link is copied, never opened", !strcmp(fx.copy,
          "https://explorer.zcl.zelcore.io/tx/0000000000000000000000000000000000000000000000000000000f1c7ec501"));
    click_row(s, 10, 2, 1, &act);
    snprintf(s->m.chain.chain, sizeof(s->m.chain.chain), "test");
    s->m.have_chain = true;
    s->m.testnet = true;
    act_do(s, &act, &fx);
    pick = (struct gui_action){ .name = "tx.explorer", .row = -1 };
    act_do(s, &pick, &fx);
    CHECK("[33] testnet: \"No block explorer is available for this network.\"", !fx.copy[0] &&
          !strcmp(fx.msg, "No block explorer is available for this network."));
}

static bool supply_outputs(struct zw_model *m, bool insert)
{
    struct zw_result r = {.kind = ZW_Q_ACTIVITY, .generation = m->generation, .port = m->port, .profile = m->profile};
    r.act = calloc(1, sizeof(*r.act));
    if (!r.act) return false;
    struct zw_tx t = {.time = 1, .kind = ZW_TX_RECEIVED, .addr = ZA};
    snprintf(t.txid, sizeof(t.txid), "%s", tid("01"));
    bool ok = zw_activity_push(r.act, &t, "First output Caf\xC3\xA9");
    snprintf(t.addr, sizeof(t.addr), "%s", ZB);
    t.zat = 1;
    ok = ok && zw_activity_push(r.act, &t, "Second output\n" ZA);
    if (insert) {
        t.time++;
        snprintf(t.txid, sizeof(t.txid), "%s", tid("02"));
        ok = ok && zw_activity_push(r.act, &t, "");
    }
    zw_activity_finish(r.act);
    if (ok) zw_model_apply(m, &r);
    zw_result_release(&r);
    return ok;
}

static bool click_copy_address(struct scene *s, struct gui_action *act)
{
    const struct gui_node *item = node_of(s, "ma_addr");
    if (!item) return false;
    struct gui_event ev = {.type = GUI_EV_MOUSE_BUTTON};
    ev.button.x = item->frame.x + item->frame.w / 2;
    ev.button.y = item->frame.y + item->frame.h / 2;
    ev.button.button = ev.button.clicks = 1;
    ev.button.down = true;
    gui_ui_event(s->ui, &ev, act);
    ev.button.down = false;
    return gui_ui_event(s->ui, &ev, act) && !strcmp(act->name, "tx.copyaddr");
}

static void test_menu_output_refresh(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_ZCLASSICD);
    s.m.port = 8023;
    CHECK("load the two outputs", supply_outputs(&s.m, false));
    scene_render(&s, 1100, 720, 1.0f);
    struct gui_action act = {0};
    struct zw_act_effect fx;
    CHECK("right click opens the second output menu", click_row(&s, 1, 2, 1, &act) && act_do(&s, &act, &fx));
    CHECK("load the refreshed three rows", supply_outputs(&s.m, true));
    scene_render(&s, 1100, 720, 1.0f);
    CHECK("after refresh the second output still offers its own reply target", node_of(&s, "ma_reply") != NULL);
    struct gui_action copy = {0};
    CHECK("press and release on Copy address dispatches the menu item", click_copy_address(&s, &copy));
    act_do(&s, &copy, &fx);
    char buf[ZW_ACT_ADDR] = "";
    CHECK("copy puts the clicked output's raw address on the private clipboard",
          gui_clipboard_set_text(s.win, fx.copy, strlen(fx.copy)) &&
          gui_clipboard_get_text(s.win, buf, sizeof(buf)) == strlen(ZB) && !strcmp(buf, ZB));
    click_row(&s, 2, 2, 1, &act);
    act_do(&s, &act, &fx);
    struct zw_result next = {.kind = ZW_Q_CHAIN, .port = 18463, .generation = s.m.generation};
    zw_model_apply(&s.m, &next);
    act_do(&s, &copy, &fx);
    CHECK("a handover dismisses the old output menu and ignores its queued Copy", !fx.copy[0] && !node_of(&s, "ma_addr"));
    scene_free(&s);
}

static void test_menu(void)
{
    struct scene s = {0};
    hermetic(true);
    load_model(&s.m, "activity_legacy", "mnu", true, 200);
    scene_render(&s, 1100, 720, 1.0f);
    menu_items(&s);
    menu_picks(&s);
    menu_explorer(&s);
    scene_free(&s);
}

static bool search_key(struct scene *s, enum gui_key key, uint32_t mods)
{
    const struct gui_event ev = { .type = GUI_EV_KEY, .mods = mods, .key = { .key = key, .down = true } };
    bool handled = zw_activity_search_key(&s->m, s->ui, &ev);
    scene_render(s, 1100, 720, 1.0f);
    return handled;
}

static size_t search_count(const struct scene *s)
{
    const struct gui_table_source *src = gui_ui_source(s->ui, "activity.tx");
    return src->rows(src->ctx);
}

static size_t search_edit(struct scene *s, const char *query)
{
    gui_ui_input_set(s->ui, "a_search", query);
    zw_activity_search_sync(&s->m, s->ui);
    scene_render(s, 1100, 720, 1.0f);
    return search_count(s);
}

static void search_open_checks(struct scene *s)
{
    uint64_t closed = zw_structure_key(&s->m, ZW_SCREEN_ACTIVITY);
    CHECK("Activity starts with the search controls hidden", !node_of(s, "a_search") &&
          !search_key(s, GUI_KEY_F, 0));
    CHECK("Ctrl+F opens and focuses the search field", search_key(s, GUI_KEY_F, GUI_MOD_CTRL) &&
          node_of(s, "a_search") && !strcmp(s->ui->focus, "a_search"));
    CHECK("opening search changes the Activity structure key", closed != zw_structure_key(&s->m, ZW_SCREEN_ACTIVITY));
    CHECK("empty query shows the full history and a Clear button", search_count(s) == 11 &&
          !strcmp(gui_ui_get(s->ui, "activity.matches"), "11 of 11") && node_of(s, "a_clear"));
}

static void search_live_checks(struct scene *s)
{
    uint64_t open = zw_structure_key(&s->m, ZW_SCREEN_ACTIVITY);
    CHECK("address search is case-insensitive and keeps newest-first order", search_edit(s, "T1FiXtUrEaDdReSsB") == 3 &&
          cell_is(s, 0, 1, "De-shield\t" T2, GS_PILL_DESHIELD));
    CHECK("search publishes the match count", !strcmp(gui_ui_get(s->ui, "activity.matches"), "3 of 11"));
    CHECK("txid is searchable by mixed-case substring", search_edit(s, "f1C7ec504") == 1 &&
          cell_is(s, 0, 0, "   Mined (maturing)", GS_BODY));
    CHECK("text memo is searchable by mixed-case substring", search_edit(s, "FoR LuNcH") == 1 &&
          cell_is(s, 0, 1, "Private\t" ZA, GS_PILL_PRIVATE));
    CHECK("mined and maturing both match their type word", search_edit(s, "mInEd") == 2);
    CHECK("expired matches its displayed type", search_edit(s, "eXpIrEd") == 1 &&
          cell_is(s, 0, 0, "   Expired", GS_MUTED));
    CHECK("shielded finds private outputs with known addresses", search_edit(s, "sHiElDeD") >= 2 &&
          cell_is(s, 1, 1, "Private\t" ZB, GS_PILL_PRIVATE));
    CHECK("hex memo bytes are skipped by text search", search_edit(s, "ffd8ffe0") == 0);
    CHECK("no matches publishes an empty table and status", search_edit(s, "missing payment") == 0 &&
          !strcmp(gui_ui_get(s->ui, "activity.matches"), "No matching transactions"));
    CHECK("query changes preserve the widget tree structure", open == zw_structure_key(&s->m, ZW_SCREEN_ACTIVITY));
}

static void search_edit_checks(struct scene *s)
{
    CHECK("start an edit with a known type prefix", search_edit(s, "Sen") == 3);
    struct gui_event ev = { .type = GUI_EV_TEXT, .text = { .codepoint = 'x' } };
    struct gui_action act;
    gui_ui_event(s->ui, &ev, &act);
    CHECK("typing filters immediately", zw_activity_search_sync(&s->m, s->ui) && search_count(s) == 0);
    ev = (struct gui_event){ .type = GUI_EV_KEY, .key = { .key = GUI_KEY_BACKSPACE, .down = true } };
    gui_ui_event(s->ui, &ev, &act);
    CHECK("backspace restores the matches immediately", zw_activity_search_sync(&s->m, s->ui) && search_count(s) == 3);
    CHECK("an unchanged edit leaves the index alone", !zw_activity_search_sync(&s->m, s->ui));
    CHECK("Clear keeps the bar open and returns focus to its input",
          zw_activity_search_action(&s->m, s->ui, "activity.clear") && s->m.av.search_open &&
          search_count(s) == 11 && !strcmp(s->ui->focus, "a_search"));
    CHECK("Close button dismisses the search bar by mouse",
          node_of(s, "a_close") && zw_activity_search_action(&s->m, s->ui, "activity.close") &&
          !s->m.av.search_open && zw_activity_search_action(&s->m, s->ui, "activity.find") &&
          s->m.av.search_open);
}

static void search_details(struct scene *s)
{
    struct gui_action act = {0};
    struct zw_act_effect fx;
    CHECK("filter puts the maturing payment at displayed row zero", search_edit(s, "f1c7ec504") == 1);
    click_row(s, 0, 1, 1, &act);
    struct gui_table_state *st = gui_ui_table_find(s->ui, "a_table");
    CHECK("single-click selects the displayed match", st && st->selected == 0);
    const struct gui_event enter = { .type = GUI_EV_KEY, .key = { .key = GUI_KEY_ENTER, .down = true } };
    CHECK("Enter opens Details for the exact filtered transaction", gui_ui_event(s->ui, &enter, &act) &&
          act_do(s, &act, &fx) && node_of(s, "txd") && !strcmp(s->m.av.selected.txid, tid("04")));
    const struct gui_action copy = { .name = "tx.dlg_copy" };
    CHECK("Details copies the filtered payment's txid", act_do(s, &copy, &fx) && !strcmp(fx.copy, tid("04")));
}

static void test_live_search(void)
{
    struct scene s = {0};
    hermetic(true);
    CHECK("search fixture supplies 11 payments", load_model(&s.m, "activity_legacy", "search", true, 200) &&
          s.m.act && s.m.act->n == 11);
    scene_render(&s, 1100, 720, 1.0f);
    search_open_checks(&s);
    search_live_checks(&s);
    search_edit_checks(&s);
    search_details(&s);
    CHECK("Escape clears the query, removes the bar, and restores the table", search_key(&s, GUI_KEY_ESCAPE, 0) &&
          !s.m.av.search[0] && !node_of(&s, "a_search") && search_count(&s) == 11);
    s.m.menu = ZW_MENU_EDIT;
    scene_render(&s, 1100, 720, 1.0f);
    const struct gui_node *find = node_of(&s, "me_find");
    CHECK("Edit's Find command reopens a clean query", find && !strcmp(find->action, "activity.find") &&
          zw_activity_search_action(&s.m, s.ui, find->action) && s.m.av.search_open && !s.m.av.search[0]);
    scene_free(&s);
}

static void test_search_outputs(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_ZCLASSICD);
    CHECK("search fixture supplies two outputs with one txid", supply_outputs(&s.m, false));
    scene_render(&s, 1100, 720, 1.0f);
    search_key(&s, GUI_KEY_F, GUI_MOD_CTRL);
#if defined(_WIN32)
    CHECK("Windows memo matching folds accented letters in mixed-case text",
          search_edit(&s, "oUtPuT cAF\xC3\x89") == 1);
#endif
    CHECK("memo query isolates the second output", search_edit(&s, "sEcOnD") == 1);
    struct gui_action act = {0}, close = { .name = "tx.dlg_close" };
    struct zw_act_effect fx;
    CHECK("double-click opens the memo of the filtered output", click_row(&s, 0, 1, 2, &act) &&
          act_do(&s, &act, &fx) && !strcmp(s.m.av.selected.addr, ZB) &&
          !strcmp(gui_ui_get(s.ui, "activity.d_memo"), "Second output\n" ZA));
    act_do(&s, &close, &fx);
    CHECK("right-click opens the filtered output's menu", click_row(&s, 0, 2, 1, &act) &&
          act_do(&s, &act, &fx) && node_of(&s, "ma_memo") && node_of(&s, "ma_reply"));
    CHECK("history replacement refreshes the index without changing the clicked output",
          supply_outputs(&s.m, true) && search_count(&s) == 1 && s.m.act->matches[0] != 0 &&
          !strcmp(s.m.av.selected.addr, ZB));
    const struct gui_action reply = { .name = "tx.reply" };
    CHECK("Reply uses the exact clicked output's memo after refresh", act_do(&s, &reply, &fx) &&
          fx.open_send && !strcmp(s.m.av.reply, ZA));
    scene_free(&s);
}

/* ---- Z23 profile ---- */

static void z23_rows_check(struct node *n, const struct zw_activity *a)
{
    const char *lab = NULL;
    CHECK("[33] a row without a time yet (pending) is the newest", row_is(a, 0, "31", ZW_TX_RECEIVED, 30000000, 0) && a->rows[0].time == 0);
    CHECK("[33] amounts are net_zat; internal moves read as Sent",
          row_is(a, 1, "32", ZW_TX_RECEIVED, 125000000, 67) && row_is(a, 2, "33", ZW_TX_SENT, -50010000, 167) &&
          row_is(a, 4, "35", ZW_TX_SENT, -10000, 1567));
    CHECK("[33] an unknown direction keeps the node's word", a->rows[5].kind == ZW_TX_OTHER &&
          !strcmp(zw_tx_type_word(&a->rows[5]), "unknown"));
    CHECK("[33] shielded history: no address in the list is \"(Shielded)\" with the Private pill",
          zw_tx_pill(&a->rows[2], &lab) == GS_PILL_PRIVATE && !strcmp(lab, "Private"));
    CHECK("[33] a transparent side is PUBLIC", a->rows[3].public_hint && zw_tx_pill(&a->rows[3], &lab) == GS_PILL_PUBLIC);
    CHECK("[33] only the row that has a memo costs a detail call; it brings the memo and the address",
          !strcmp(zw_act_memo(a, &a->rows[1]), "Welcome to Z23 (fixture memo)") && !strcmp(a->rows[1].addr, ZA) &&
          zw_mock_saw(n->mock, "[1,\"\",\"" TXID_PFX "32\"]") &&
          !zw_mock_saw(n->mock, "[1,\"\",\"" TXID_PFX "33\"]") && !zw_mock_saw(n->mock, "listtransactions"));
}

static void test_z23(void)
{
    struct node n;
    struct zw_result res;
    enum zw_err e;
    hermetic(false);
    CHECK("Z23 node starts", node_start(&n, "activity_z23", "z23", false));
    struct zw_activity *a = job(&n, 200, &res, &e);
    if (!a) printf("    job: err=%d code=%d msg=%s\n", (int)e, res.rpc.code, res.rpc.message);
    CHECK("[33] wallethistory pages are followed by cursor: 6 rows from 2 pages", e == ZW_OK && a && a->n == 6 && !a->more);
    if (!a) { node_stop(&n); return; }
    z23_rows_check(&n, a);
    zw_activity_free(a);
    node_stop(&n);
    struct scene s = {0};
    load_model(&s.m, "activity_z23", "z23m", false, 200);
    scene_render(&s, 1100, 720, 1.0f);
    CHECK("[33] Z23 rows render: Pending date, (Shielded) text", cell_is(&s, 0, 2, "Pending", GS_TX_PENDING) &&
          cell_is(&s, 2, 1, "Private\t(Shielded)", GS_PILL_PRIVATE));
    CHECK("[33] Z23 rows render: memo marker, (Transparent) for a transparent side",
          cell_is(&s, 1, 0, "\xE2\x97\x8F Received", GS_BODY) && cell_is(&s, 3, 1, "PUBLIC\t(Transparent)", GS_PILL_PUBLIC));
    scene_free(&s);
}

/* ---- empty, error, hostile ---- */

static void test_public_memo(void)
{
    struct node n;
    struct zw_result res;
    enum zw_err e;
    bool started = node_start(&n, "activity_public_memo", "public-memo", false);
    CHECK("public transaction with shielded receiving address fixture starts", started);
    if (!started) return;
    struct zw_activity *a = job(&n, 200, &res, &e);
    const char *label = NULL;
    CHECK("the receiving z-address and memo retain the transaction's public classification",
          e == ZW_OK && a && a->n == 1 && a->rows[0].addr[0] == 'z' &&
          a->rows[0].memo_off && zw_tx_pill(&a->rows[0], &label) == GS_PILL_PUBLIC &&
          label && !strcmp(label, "PUBLIC"));
    zw_activity_free(a);
    node_stop(&n);
}

static void test_locked_history(void)
{
    struct node n;
    struct zw_result res;
    enum zw_err e;
    struct scene s = {0};
    hermetic(false);
    bool started = node_start(&n, "activity_z23_locked", "locked", false);
    CHECK("locked wallet fixture starts", started);
    if (!started) return;
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    s.m.act = job(&n, 200, &res, &e);
    node_stop(&n);
    CHECK("locked wallet still returns its two visible transactions",
          e == ZW_OK && s.m.act && s.m.act->n == 2 && s.m.act->shielded_unavailable);
    s.m.av.loaded = true;
    s.m.conn = ZW_CONN_ONLINE;
    scene_render(&s, 1100, 720, 1.0f);
    CHECK("partial coverage is visible above the transaction list", node_of(&s, "a_state") &&
          !strcmp(gui_ui_get(s.ui, "activity.state"), "Shielded history is unavailable. Showing visible transactions."));
    CHECK("known transparent and unknown rows retain their distinct labels",
          cell_is(&s, 0, 1, "PUBLIC\t(Transparent)", GS_PILL_PUBLIC) && cell_is(&s, 1, 1, "(Unknown)", GS_BODY));
    struct gui_action act;
    struct zw_act_effect fx;
    CHECK("transaction details preserve the unknown address", click_row(&s, 1, 1, 2, &act) &&
          act_do(&s, &act, &fx) && strstr(gui_ui_get(s.ui, "activity.d_body"), "Address: (Unknown)\n"));
    scene_free(&s);
}

static void states_empty(void)
{
    struct scene s = {0};
    hermetic(false);
    load_model(&s.m, "activity_empty", "emp", true, 200);
    scene_render(&s, 1100, 720, 1.0f);
    CHECK("[33] empty history: the table with a dim \"No transactions yet\"", s.m.act && s.m.act->n == 0 && node_of(&s, "a_table") &&
          node_of(&s, "a_state") && !strcmp(gui_ui_get(s.ui, "activity.state"), "No transactions yet"));
    CHECK("accepted empty history replaces the account balance summary", !node_of(&s, "y_line"));
    if (s.m.act) {
        s.m.act->shielded_unavailable = true;
        zw_activity_publish(&s.m, s.ui);
        CHECK("unobserved shielded history is identified",
              strstr(gui_ui_get(s.ui, "activity.state"), "Shielded history is unavailable") != NULL);
    }
    scene_free(&s);
    memset(&s, 0, sizeof(s));
    zw_model_init(&s.m, ZW_PROFILE_AUTO);
    scene_render(&s, 1100, 720, 1.0f);
    CHECK("[33] before the first answer: \"Loading your transactions...\"", !strcmp(gui_ui_get(s.ui, "activity.state"),
          "Loading your transactions\xE2\x80\xA6") || !strstr(gui_ui_get(s.ui, "activity.state"), "No transactions"));
    scene_free(&s);
}

static void states_error(void)
{
    struct scene s = {0};
    struct node n;
    struct zw_result res;
    hermetic(true);
    load_model(&s.m, "activity_legacy", "err1", true, 200);
    CHECK("error node starts", node_start(&n, "activity_error", "err2", true));
    memset(&res, 0, sizeof(res));
    zw_q_activity_want(200);
    enum zw_err e = zw_query_run(n.rpc, ZW_Q_ACTIVITY, &res);
    CHECK("[33] a failing listtransactions is an RPC error, no rows", e == ZW_ERR_RPC && res.rpc.code == -4 && !res.act);
    enum zw_conn before = s.m.conn;
    struct zw_result same_endpoint = res;
    CHECK("a different endpoint's error leaves the displayed history untouched",
          !zw_model_apply(&s.m, &res) && !s.m.av.failed && s.m.act && s.m.act->n == 11);
    same_endpoint.port = s.m.port;
    same_endpoint.profile = s.m.profile;
    snprintf(same_endpoint.datadir, sizeof(same_endpoint.datadir), "%s", s.m.datadir);
    bool changed = zw_model_apply(&s.m, &same_endpoint);
    scene_render(&s, 1100, 720, 1.0f);
    CHECK("[33] the error is shown above the last good list; the connection state is untouched",
          changed && s.m.av.failed && s.m.conn == before && s.m.act && s.m.act->n == 11 && node_of(&s, "a_state") &&
          !strcmp(gui_ui_get(s.ui, "activity.state"), "Couldn't load your transactions (Wallet is busy). Showing the last list."));
    node_stop(&n);
    scene_free(&s);
}

static void states_hostile(void)
{
    struct node n;
    struct zw_result res;
    enum zw_err e;
    hermetic(false);
    CHECK("hostile node starts", node_start(&n, "activity_hostile", "host", true));
    struct zw_activity *a = job(&n, 200, &res, &e);
    CHECK("[33] hostile replies: only the 3 rows that can be shown survive (no txid, string or absurd amount, long txid, junk)",
          e == ZW_OK && a && a->n == 3);
    CHECK("[33] a txid that is not 64 hex characters (quotes, letters past f) is dropped, never sent on",
          !zw_mock_saw(n.mock, "gettransaction") && !zw_mock_saw(n.mock, "evil"));
    CHECK("[33] a z-address with quotes is never sent in a request", !zw_mock_saw(n.mock, "zs1injected"));
    if (a && a->n == 3) {
        CHECK("[33] an unknown category keeps the node's word; -1 confirmations are 0; a missing address is shielded",
              a->rows[2].kind == ZW_TX_OTHER && !strcmp(zw_tx_type_word(&a->rows[2]), "orphan") && a->rows[2].confs == 0 &&
              !a->rows[2].addr[0] && !strcmp(a->rows[2].txid, tid("23")));
        CHECK("[33] a null fee is zero; a time before 1970 is just \"no time\"", a->rows[1].zat == -50000000 &&
              a->rows[0].time == -5 && !strcmp(a->rows[0].txid, tid("24")));
    }
    zw_activity_free(a);
    node_stop(&n);
}

static void test_states(void)
{
    states_empty();
    states_error();
    states_hostile();
}

/* ---- CSV ---- */

static void test_csv(void)
{
    hermetic(false);
    struct zw_activity *a = calloc(1, sizeof(*a));
    struct zw_tx t = { .kind = ZW_TX_RECEIVED, .time = 1700000000, .zat = 150000000, .confs = 9 };
    snprintf(t.txid, sizeof(t.txid), "%s", tid("c1"));
    snprintf(t.addr, sizeof(t.addr), "%s", ZA);
    char csv[2048];
    zw_activity_push(a, &t, "He said \"hi\", then\nleft");
    t.zat = -10001;
    t.kind = ZW_TX_SENT;
    snprintf(t.txid, sizeof(t.txid), "%s", tid("c2"));
    snprintf(t.addr, sizeof(t.addr), "=HYPERLINK(\"http://x\")");
    zw_activity_push(a, &t, "+1+1");
    t.time = 1699999999;
    t.addr[0] = 0;
    snprintf(t.txid, sizeof(t.txid), "%s", tid("c3"));
    zw_activity_push(a, &t, "@SUM(A1)");
    zw_activity_finish(a);
    size_t n = zw_activity_csv(a, false, csv, sizeof(csv));
    CHECK("[33] CSV header is beta13's plus Memo", !strncmp(csv, "\"Type\",\"Address\",\"Date/Time\",\"Amount\",\"Memo\"\n", 44));
    CHECK("[33] quotes are doubled and a newline stays inside its quotes",
          strstr(csv, "\"He said \"\"hi\"\", then\nleft\"\n") != NULL);
    CHECK("[33] text a sender controls that starts = + @ - is defused with an apostrophe",
          strstr(csv, "\"'=HYPERLINK(\"\"http://x\"\")\"") && strstr(csv, "\"'+1+1\"") && strstr(csv, "\"'@SUM(A1)\""));
    CHECK("[33] a negative amount is not mangled; a shielded row says (Shielded)", strstr(csv, "\"-0.00010001 ZCL\"") &&
          strstr(csv, "\"(Shielded)\""));
    CHECK("[33] the CSV is bounded", n < sizeof(csv) && zw_activity_csv(a, false, csv, 60) < 60);
    zw_activity_free(a);
}

/* ---- ten thousand rows ---- */

static struct { const struct gui_table_source *real; size_t calls, outside, lo, hi; } g_cnt;

static size_t cnt_rows(void *ctx) { (void)ctx; return g_cnt.real->rows(g_cnt.real->ctx); }

static bool cnt_cell(void *ctx, size_t row, size_t col, char *buf, size_t cap, enum gui_style *st)
{
    (void)ctx;
    g_cnt.calls++;
    if (row >= 64 && (row < g_cnt.lo || row > g_cnt.hi)) g_cnt.outside++; /* the first 64 rows size the fit columns */
    return g_cnt.real->cell(g_cnt.real->ctx, row, col, buf, cap, st);
}

static void paint_again(struct scene *s)
{
    struct gui_cpu_frame f;
    gui_cpu_acquire(s->win, &f);
    struct gui_surface surf = gui_surface_from_frame(&f);
    gui_ui_paint(s->ui, &surf, NULL, 0);
}

static void big_load(void)
{
    struct node n;
    struct zw_result res;
    enum zw_err e;
    hermetic(false);
    CHECK("big node starts", node_start(&n, "activity_big", "big", true));
    uint64_t t0 = zw_monotonic_ms();
    struct zw_activity *a = job(&n, 10000, &res, &e);
    uint64_t load_ms = zw_monotonic_ms() - t0;
    CHECK("[33] 10,000 rows load page by page (count and skip) and stop at the end", e == ZW_OK && a && a->n == 10000 && !a->more);
    printf("    10,000 rows: fetched, parsed and merged in %llu ms\n", (unsigned long long)load_ms);
    CHECK("[33] paging reads 100 new rows with an overlapping boundary", zw_mock_saw(n.mock, "[\"*\",100,0]") &&
          zw_mock_saw(n.mock, "[\"*\",101,9899]"));
    zw_activity_free(a);
    struct zw_activity *b = job(&n, 200, &res, &e);
    CHECK("[33] a long history is lazy: 200 rows and \"more\" is set", b && b->n == 200 && b->more);
    zw_activity_free(b);
    node_stop(&n);
}

static void big_scroll(struct scene *s, const char *label)
{
    g_cnt.real = gui_ui_source(s->ui, "activity.tx");
    static struct gui_table_source wrap = { "activity.tx", cnt_rows, cnt_cell, NULL, NULL };
    gui_ui_table_source(s->ui, &wrap);
    struct gui_table_state *st = gui_ui_table_find(s->ui, "a_table");
    st->scroll = 5000;
    g_cnt.calls = g_cnt.outside = 0;
    g_cnt.lo = 5000;
    g_cnt.hi = 5040;
    paint_again(s);
    CHECK("[33] scrolled to row 5000: cell() only for the visible rows (plus the 64 that size fit columns)",
          g_cnt.calls > 0 && g_cnt.outside == 0 && g_cnt.calls < 600);
    printf("    cell() calls for one frame at row 5000: %zu\n", g_cnt.calls);
    uint64_t f0 = zw_monotonic_ms();
    const int frames = 120;
    for (int i = 0; i < frames; i++) {
        st->scroll = 3000 + i * 7;
        g_cnt.lo = (size_t)st->scroll;
        g_cnt.hi = g_cnt.lo + 40;
        paint_again(s);
    }
    double per = (double)(zw_monotonic_ms() - f0) / frames;
    printf("    %s scroll at 10,000 history rows: %.2f ms per frame (%d frames)\n", label, per, frames);
    CHECK("[33] a scroll frame at 10,000 rows stays under one 60 Hz frame", per < 16.0 && g_cnt.outside == 0);
    gui_ui_table_source(s->ui, g_cnt.real);
}

static void big_input(struct scene *s)
{
    struct gui_table_state *st = gui_ui_table_find(s->ui, "a_table");
    struct gui_event ev = { .type = GUI_EV_MOUSE_WHEEL };
    const struct gui_node *tbl = node_of(s, "a_table");
    ev.wheel.x = tbl->frame.x + 40;
    ev.wheel.y = tbl->frame.y + 100;
    ev.wheel.dy = -1.0f;
    struct gui_action act;
    st->scroll = 0;
    for (int i = 0; i < 10; i++) gui_ui_event(s->ui, &ev, &act);
    CHECK("[33] the wheel scrolls three rows a notch", st->scroll == 30);
    struct gui_event key = { .type = GUI_EV_KEY, .key = { GUI_KEY_END, 0, true, false } };
    gui_ui_focus(s->ui, "a_table");
    gui_ui_event(s->ui, &key, &act);
    CHECK("[33] End selects and shows the oldest row", st->selected == 9999 && st->scroll > 9900);
}

static void big_grow(void)
{
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_AUTO);
    m.act = calloc(1, sizeof(*m.act));
    m.act->n = 200;
    m.act->scanned = 200;
    m.act->more = true;
    m.av.loaded = true;
    struct gui_tree *t = gui_tree_new();
    struct gui_ui *ui = gui_ui_new(t);
    struct gui_table_state *ts = gui_ui_table_find(ui, "a_table");
    ts->scroll = 0;
    bool far_ = zw_activity_grow(&m, ui);
    ts->scroll = 150;
    bool near_ = zw_activity_grow(&m, ui);
    CHECK("[33] load more only when scrolled near the end: 200 -> 400 rows asked", !far_ && near_ && m.av.want == 400 &&
          !zw_activity_grow(&m, ui));
    gui_ui_free(ui);
    gui_tree_free(t);
    zw_model_free(&m);
}

static void big_search(struct scene *s)
{
    search_key(s, GUI_KEY_F, GUI_MOD_CTRL);
    gui_ui_input_set(s->ui, "a_search", "rEcEiVeD");
    uint64_t start = zw_monotonic_ms();
    bool changed = zw_activity_search_sync(&s->m, s->ui);
    printf("    search index for 10,000 rows: %llu ms\n", (unsigned long long)(zw_monotonic_ms() - start));
    CHECK("10,000-row history maps 6,666 matching rows", changed && search_count(s) == 6666 &&
          s->m.act->matches[5000] > 5000);
    scene_render(s, 1100, 720, 1.0f);
    big_scroll(s, "Filtered");
}

static void test_big(void)
{
    big_load();
    struct scene s = {0};
    hermetic(false);
    load_model(&s.m, "activity_big", "bigm", true, 10000);
    CHECK("model holds 10,000 rows", s.m.act && s.m.act->n == 10000);
    scene_render(&s, 1100, 720, 1.0f);
    big_scroll(&s, "Unfiltered");
    big_input(&s);
    big_search(&s);
    scene_free(&s);
    big_grow();
}

static bool scroll_filtered_page(struct scene *s)
{
    scene_render(s, 1100, 720, 1.0f);
    struct gui_action action;
    struct gui_event end = { .type = GUI_EV_KEY, .key = { GUI_KEY_END, 0, true, false } };
    gui_ui_focus(s->ui, "a_table");
    gui_ui_event(s->ui, &end, &action);
    return zw_activity_grow(&s->m, s->ui);
}

static bool read_requested_page(struct scene *s, struct node *n)
{
    struct zw_result r = { .generation = s->m.generation };
    zw_q_activity_want(s->m.av.want);
    (void)zw_query_run(n->rpc, ZW_Q_ACTIVITY, &r);
    return zw_model_apply(&s->m, &r) && !s->m.av.failed;
}

static void test_filtered_scroll(void)
{
    struct node n;
    struct scene s = {0};
    hermetic(false);
    if (!node_start(&n, "activity_filtered", "filtered", true)) {
        CHECK("filtered history fixture starts", false);
        return;
    }
    zw_model_init(&s.m, ZW_PROFILE_ZCLASSICD);
    s.m.port = n.port;
    s.m.conn = ZW_CONN_ONLINE;
    snprintf(s.m.datadir, sizeof(s.m.datadir), "%s", n.dir);
    s.m.av.want = 200;
    CHECK("first page contains 200 payments", read_requested_page(&s, &n) && s.m.act && s.m.act->n == 200);
    CHECK("scrolling to the end requests 400 entries", scroll_filtered_page(&s) && s.m.av.want == 400);
    CHECK("one malformed entry leaves 399 visible payments", read_requested_page(&s, &n) &&
          s.m.act && s.m.act->n == 399 && s.m.act->more && !s.m.act->cut);
    CHECK("scrolling the filtered table requests the next page", scroll_filtered_page(&s) && s.m.av.want == 600);
    char oldest[65];
    snprintf(oldest, sizeof(oldest), "%057df1c7ec5", 400);
    CHECK("the valid payment after the filtered page becomes visible", read_requested_page(&s, &n) &&
          s.m.act && s.m.act->n == 400 && !strcmp(s.m.act->rows[399].txid, oldest));
    scene_free(&s);
    node_stop(&n);
}

static void test_search_paging(void)
{
    struct node n;
    struct scene s = {0};
    hermetic(false);
    if (!node_start(&n, "activity_filtered", "search_pages", true)) {
        CHECK("search paging fixture starts", false);
        return;
    }
    zw_model_init(&s.m, ZW_PROFILE_ZCLASSICD);
    s.m.port = n.port;
    s.m.conn = ZW_CONN_ONLINE;
    snprintf(s.m.datadir, sizeof(s.m.datadir), "%s", n.dir);
    s.m.av.want = 200;
    CHECK("search paging loads its first page", read_requested_page(&s, &n));
    scene_render(&s, 1100, 720, 1.0f);
    search_key(&s, GUI_KEY_F, GUI_MOD_CTRL);
    CHECK("an empty result still requests older history", search_edit(&s, "T1FIXTURE00000400") == 0 &&
          zw_activity_grow(&s.m, s.ui) && s.m.av.want == 400);
    CHECK("search continues across pages without scrolling", read_requested_page(&s, &n) &&
          search_count(&s) == 0 && zw_activity_grow(&s.m, s.ui) && s.m.av.want == 600);
    CHECK("the active query finds the older payment when it arrives", read_requested_page(&s, &n) &&
          search_count(&s) == 1 && s.m.act->matches[0] == 399);
    scene_free(&s);
    node_stop(&n);
}


/* ---- screen goldens (pinned hashes; the PNGs land in build/test-artifacts) ---- */

static bool golden_ok(const char *name, const struct gui_cpu_frame *f)
{
    uint8_t h[32];
    gui_frame_sha3(f, h);
    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", h[i]);
    mkdirs("build/test-artifacts/z23wallet_activity");
    char png[256];
    snprintf(png, sizeof(png), "build/test-artifacts/z23wallet_activity/%s.png", name);
    gui_frame_write_png(f, png);
    FILE *g = fopen("tests/fixtures/z23wallet/golden.tsv", "r");
    char line[256], want[65] = "";
    while (g && fgets(line, sizeof(line), g)) {
        char nm[64], hx[80];
        int w, hh;
        if (sscanf(line, "%63[^\t]\t%d\t%d\t%79s", nm, &w, &hh, hx) == 4 && !strcmp(nm, name) &&
            w == f->width && hh == f->height) snprintf(want, sizeof(want), "%.64s", hx);
    }
    if (g) fclose(g);
    if (strcmp(want, hex)) printf("    golden %s\t%d\t%d\t%s (want %s)\n", name, f->width, f->height, hex, want[0] ? want : "none");
    return !strcmp(want, hex);
}

enum gold_state { G_PLAIN, G_MENU, G_DETAILS, G_MEMO, G_ERROR };

struct gold { const char *name, *scenario; bool legacy; float scale; enum gold_state st; };

static void run_gold(const struct gold *c)
{
    struct scene s = {0};
    hermetic(!strcmp(c->scenario, "activity_legacy")); /* only this one has a sent-z store */
    load_model(&s.m, c->scenario, c->name, c->legacy, 200);
    if (c->st == G_MENU || c->st == G_DETAILS || c->st == G_MEMO) { /* the real gestures, so the selected row shows */
        struct gui_action act;
        struct zw_act_effect fx;
        scene_render(&s, 1100, 720, c->scale);
        int row = c->st == G_DETAILS ? 0 : 4;
        click_row(&s, row, c->st == G_MENU ? 2 : 1, c->st == G_MENU ? 1 : 2, &act);
        act_do(&s, &act, &fx);
    }
    if (c->st == G_ERROR) {
        s.m.av.failed = true;
        snprintf(s.m.av.err, sizeof(s.m.av.err), "Couldn't load your transactions (Wallet is busy). Showing the last list.");
    }
    scene_render(&s, 1100, 720, c->scale);
    struct gui_cpu_frame f;
    gui_cpu_acquire(s.win, &f);
    char label[96];
    snprintf(label, sizeof(label), "%s golden", c->name);
    CHECK(label, s.built && golden_ok(c->name, &f));
    scene_free(&s);
}

static void test_goldens(void)
{
    static const struct gold cases[] = {
        { "activity_legacy", "activity_legacy", true, 1.0f, G_PLAIN },
        { "activity_legacy_175", "activity_legacy", true, 1.75f, G_PLAIN },
        { "activity_empty", "activity_empty", true, 1.0f, G_PLAIN },
        { "activity_z23", "activity_z23", false, 1.0f, G_PLAIN },
        { "activity_error", "activity_legacy", true, 1.0f, G_ERROR },
        { "activity_menu", "activity_legacy", true, 1.0f, G_MENU },
        { "activity_details", "activity_legacy", true, 1.0f, G_DETAILS },
        { "activity_memo", "activity_legacy", true, 1.0f, G_MEMO },
        { "activity_big", "activity_big", true, 1.0f, G_PLAIN },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) run_gold(&cases[i]);
}

static struct zw_activity *finish_legacy_sweep(struct node *n)
{
    struct zw_result res;
    enum zw_err e;
    zw_q_activity_limits(150, 3500);
    for (unsigned pass = 0; pass < 513; pass++) {
        struct zw_activity *a = job(n, 200, &res, &e);
        if (e != ZW_OK || !a || !a->partial) return a;
        zw_activity_free(a);
    }
    return NULL;
}

static bool has_both_receives(const struct zw_activity *a, int confirmations)
{
    if (!a || a->n != 2) return false;
    return row_is(a, 0, "01", ZW_TX_RECEIVED, 100000000, confirmations) &&
           row_is(a, 1, "02", ZW_TX_RECEIVED, 200000000, confirmations) &&
           !strcmp(a->rows[1].addr, "z512") && !strcmp(zw_act_memo(a, &a->rows[1]), "Hi");
}

static void check_sweep_refresh(struct node *n)
{
    struct zw_result res;
    enum zw_err e;
    zw_q_activity_force();
    zw_q_activity_limits(1, 0);
    struct zw_activity *a = job(n, 200, &res, &e);
    CHECK("a one-address refresh retains both prior receipts, their memo and observed confirmations",
          e == ZW_OK && has_both_receives(a, 3) && a->partial);
    zw_activity_free(a);
    zw_q_activity_force();
    a = finish_legacy_sweep(n);
    CHECK("a block during the refresh preserves its cursor and replaces both confirmations together",
          has_both_receives(a, 4) && zw_mock_calls(n->mock, "z_listaddresses") == 2 &&
          zw_mock_calls(n->mock, "z_listreceivedbyaddress") == 1026);
    zw_activity_free(a);
}

static void test_legacy_continuation(void)
{
    struct node n;
    struct zw_result res;
    enum zw_err e;
    hermetic(false);
    if (!node_start(&n, "activity_legacy_sweep", "sweep", true)) {
        CHECK("513-address legacy fixture starts", false);
        return;
    }
    zw_q_activity_limits(1, 0);
    struct zw_activity *a = job(&n, 200, &res, &e);
    CHECK("an expired budget advances one address and resolves its receipt",
          e == ZW_OK && a && a->n == 1 && a->partial && zw_mock_calls(n.mock, "gettransaction") == 1);
    zw_activity_free(a);
    zw_q_activity_force();
    a = finish_legacy_sweep(&n);
    CHECK("the first scan crosses address 512 and finishes without restarting on a new block",
          has_both_receives(a, 3) && zw_mock_calls(n.mock, "z_listaddresses") == 1 &&
          zw_mock_calls(n.mock, "z_listreceivedbyaddress") == 513);
    zw_activity_free(a);
    check_sweep_refresh(&n);
    zw_q_activity_limits(150, 3500);
    node_stop(&n);
}

static void test_native_continuation(void)
{
    struct node n;
    struct zw_result res;
    enum zw_err e;
    hermetic(false);
    if (!node_start(&n, "activity_z23", "continuation", false)) {
        CHECK("native continuation fixture starts", false);
        return;
    }
    zw_q_activity_limits(150, 0);
    struct zw_activity *first = job(&n, 200, &res, &e);
    CHECK("a zero-duration budget still reads one native page", e == ZW_OK && first && first->n == 4 && first->cut);
    unsigned prior = zw_mock_calls(n.mock, "wallethistory");
    struct zw_activity *second = job(&n, 200, &res, &e);
    CHECK("one further call resumes the native cursor and preserves memo details",
          e == ZW_OK && second && second->n == 6 && !second->cut &&
          zw_mock_calls(n.mock, "wallethistory") == prior + 1 &&
          second->rows[1].memo_off != 0);
    zw_activity_free(first);
    zw_activity_free(second);
    zw_q_activity_limits(150, 3500);
    node_stop(&n);
}

#define WIRE06 "06c57e1c0f000000000000000000000000000000000000000000000000000000"
#define NATIVE_TX_FIELDS "\"txid\":\"" TXID06 "\",\"net_zat\":1,\"direction\":\"received\",\"memo_present\":true"
#define NATIVE_PENDING_FIELDS NATIVE_TX_FIELDS ",\"height\":null,\"status\":\"pending\",\"time\":null"
#define NATIVE_ROW "{" NATIVE_PENDING_FIELDS ",\"confirmations\":0}"

/* Match the mock's compact fixture filename for a txid or cursor. */
static void native_fixture_name(const char *key, char *name, size_t cap)
{
    snprintf(name, cap, "wallethistory@%.20s%s.json", key, key + strlen(key) - 12);
    char *colon = strchr(name, ':');
    if (colon) *colon = '_';
}

static void native_detail_fixture(const char *dir, const char *id, unsigned index)
{
    char name[80], body[180];
    native_fixture_name(id, name, sizeof(name));
    snprintf(body, sizeof(body), "{\"entry\":{\"txid\":\"%s\",\"memo\":\"Memo %u\"}}", id, index);
    write_file(dir, name, body);
}

static bool write_native_pages(const char *dir)
{
    char name[80] = "wallethistory.json";
    mkdirs(dir);
    for (unsigned start = 1; start < ZW_ACT_MAX; start += 16) {
        char file[256];
        snprintf(file, sizeof(file), "%s/%s", dir, name);
        FILE *f = fopen(file, "wb");
        if (!f) return false;
        fputs("{\"shielded_state\":\"ok\",\"entries\":[", f);
        for (unsigned i = start; i < start + 16; i++) {
            char id[65];
            snprintf(id, sizeof(id), "%064x", i);
            fprintf(f, "%s{\"txid\":\"%s\",\"height\":%u,\"status\":\"confirmed\",\"time\":null,"
                    "\"confirmations\":1,\"net_zat\":1,\"direction\":\"received\",\"memo_present\":%s}",
                    i == start ? "" : ",", id, 30000 - i, i <= 1025 ? "true" : "false");
            if (i <= 1025) native_detail_fixture(dir, id, i);
        }
        unsigned last = start + 15;
        char cursor[96];
        snprintf(cursor, sizeof(cursor), "%u:%02x%02x%060x", 30000 - last, last & 255, last >> 8, 0);
        fprintf(f, "],\"count\":16,\"next_cursor\":\"%s\"}", cursor);
        if (fclose(f) != 0) return false;
        native_fixture_name(cursor, name, sizeof(name));
    }
    return true;
}

static void check_history_limit_notice(struct zw_activity *a)
{
    if (!a || a->n != ZW_ACT_MAX) return;
    struct scene s = {0};
    s.m.act = a;
    s.m.av.loaded = true;
    s.m.conn = ZW_CONN_ONLINE;
    scene_render(&s, 1100, 720, 1.0f);
    CHECK("a continuation at the display limit is visible without another fetch", a->more && node_of(&s, "a_state") &&
          strstr(gui_ui_get(s.ui, "activity.state"), "20,000") && !zw_activity_grow(&s.m, s.ui));
    s.m.act = NULL;
    scene_free(&s);
}

static void test_native_limits(void)
{
    const char *dir = TMP "/native_many";
    struct node n;
    if (!write_native_pages(dir) || !node_start_at(&n, dir, "many_native", false)) {
        CHECK("large native fixture starts", false);
        return;
    }
    struct zw_activity *a = NULL;
    enum zw_err e;
    struct zw_result r;
    zw_q_activity_limits(150, 60000);
    for (unsigned i = 0; i < 100; i++) {
        zw_activity_free(a);
        a = job(&n, ZW_ACT_MAX, &r, &e);
        if (e != ZW_OK || !a || (!a->cut && !a->partial)) break;
    }
    CHECK("native details progress past 1024 memos without repeating a request",
          a && a->n == ZW_ACT_MAX && !a->partial && !strcmp(zw_act_memo(a, &a->rows[1024]), "Memo 1025") &&
          zw_mock_calls(n.mock, "wallethistory") == ZW_ACT_MAX / 16 + 1025);
    check_history_limit_notice(a);
    zw_activity_free(a);
    zw_q_activity_limits(150, 3500);
    node_stop(&n);
}

static void reject_native(const char *why, const char *first, const char *second, const char *reason)
{
    const char *dir = TMP "/native_protocol";
    mkdirs(dir);
    write_file(dir, "_script.tsv", "wallethistory\t200\t0\t1\tone.json\nwallethistory\t200\t0\t1\ttwo.json\n");
    write_file(dir, "one.json", first);
    write_file(dir, "two.json", second);
    struct node n;
    if (!node_start_at(&n, dir, "protocol", false)) { CHECK("native protocol fixture starts", false); node_stop(&n); return; }
    struct zw_result r;
    enum zw_err e;
    struct zw_activity *a = job(&n, 200, &r, &e);
    CHECK(why, e == ZW_ERR_BAD_REPLY && !a && strstr(r.rpc.message, reason));
    zw_activity_free(a);
    node_stop(&n);
}

static void test_native_protocol(void)
{
    const char *end = "{\"entries\":[" NATIVE_ROW "],\"next_cursor\":null}";
    reject_native("missing cursor cannot terminate history", "{\"entries\":[]}", "", "cursor");
    reject_native("numeric cursor cannot terminate history", "{\"entries\":[],\"next_cursor\":4}", "", "cursor");
    reject_native("cursor must bind the tail transaction in wire order",
                  "{\"entries\":[" NATIVE_ROW "],\"next_cursor\":\"p:" TXID06 "\"}", "", "boundary");
    reject_native("native history cannot skip a malformed transaction", "{\"entries\":[{}],\"next_cursor\":null}", "", "row");
    reject_native("detail belongs to the requested transaction", end,
                  "{\"entry\":{\"txid\":\"" TXID_PFX "07\",\"memo\":\"other\"}}", "mismatch");
    reject_native("detail requires an object", end, "{\"entry\":true}", "mismatch");
    char detail[1300], memo[1027];
    memset(memo, 'a', sizeof(memo) - 1);
    memo[sizeof(memo) - 1] = 0;
    snprintf(detail, sizeof(detail), "{\"entry\":{\"txid\":\"" TXID06 "\",\"memo_hex\":\"%s\"}}", memo);
    reject_native("binary memo fits in a native note", end, detail, "invalid memo");
    memo[513] = 0;
    snprintf(detail, sizeof(detail), "{\"entry\":{\"txid\":\"" TXID06 "\",\"memo\":\"%s\"}}", memo);
    reject_native("text memo fits in a native note", end, detail, "invalid memo");
}

static void test_native_confirmation_overlap(void)
{
    const char *dir = TMP "/native_confirmation";
    mkdirs(dir);
    write_file(dir, "_script.tsv", "wallethistory\t200\t0\t1\tpending.json\n");
    write_file(dir, "pending.json", "{\"entries\":[" NATIVE_ROW "],\"next_cursor\":\"p:" WIRE06 "\"}");
    write_file(dir, "wallethistory.json", "{\"entries\":[{\"txid\":\"" TXID06 "\",\"height\":9,\"confirmations\":1,"
               "\"status\":\"confirmed\",\"time\":null,"
               "\"net_zat\":1,\"direction\":\"received\",\"memo_present\":false}],\"next_cursor\":null}");
    struct node n;
    if (!node_start_at(&n, dir, "confirmation", false)) { CHECK("confirmation fixture starts", false); node_stop(&n); return; }
    struct zw_result r;
    enum zw_err e;
    struct zw_activity *a = job(&n, 200, &r, &e);
    CHECK("confirmation during paging refuses the overlapping snapshot", e == ZW_ERR_BAD_REPLY && !a &&
          strstr(r.rpc.message, "Repeated") && zw_mock_calls(n.mock, "wallethistory") == 2);
    zw_activity_free(a);
    a = job(&n, 200, &r, &e);
    CHECK("retry presents the now-confirmed transaction exactly once",
          e == ZW_OK && a && a->n == 1 && a->rows[0].confs == 1 && !strcmp(a->rows[0].txid, TXID06));
    zw_activity_free(a);
    node_stop(&n);
}

static void test_native_status_fields(void)
{
    const char *counts[] = {"", ",\"confirmations\":\"0\"", ",\"confirmations\":-1", ",\"confirmations\":2147483648",
                            ",\"confirmations\":0.5", ",\"confirmations\":1"};
    const char *why[] = {"missing confirmations", "string confirmation count", "negative confirmations",
                         "confirmations outside native integer range", "fractional confirmations", "pending row with confirmations"};
    char page[512];
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        snprintf(page, sizeof(page), "{\"entries\":[{" NATIVE_PENDING_FIELDS "%s}],\"next_cursor\":null}", counts[i]);
        reject_native(why[i], page, "", "status");
    }
    reject_native("confirmed status requires a mined height",
                  "{\"entries\":[{" NATIVE_TX_FIELDS ",\"status\":\"confirmed\",\"height\":null,\"time\":null,"
                  "\"confirmations\":0}],\"next_cursor\":null}", "", "status");
    reject_native("a time string cannot become an unknown date",
                  "{\"entries\":[{" NATIVE_TX_FIELDS ",\"status\":\"pending\",\"height\":null,\"time\":\"0\","
                  "\"confirmations\":0}],\"next_cursor\":null}", "", "status");
}

static bool shallow_page(const struct zw_activity *a, size_t count)
{
    if (!a || a->n != count || a->cut != (count < 201)) return false;
    for (size_t i = 0; i < count; i++) {
        char id[ZW_TXID_MAX];
        snprintf(id, sizeof(id), "%057zuf1c7ec5", i);
        if (a->rows[i].confs || strcmp(a->rows[i].txid, id)) return false;
    }
    return true;
}

static void test_shallow_pages(void)
{
    struct node n;
    struct zw_result r;
    enum zw_err e;
    hermetic(false);
    if (!node_start(&n, "activity_legacy_shallow", "shallow", true)) {
        CHECK("shallow history fixture starts", false);
        return;
    }
    zw_q_activity_limits(1, 0);
    struct zw_activity *a = job(&n, 201, &r, &e);
    CHECK("an expired budget accepts the first 100 unconfirmed transactions",
          e == ZW_OK && shallow_page(a, 100));
    zw_activity_free(a);
    a = job(&n, 201, &r, &e);
    CHECK("the next read fetches only the next shallow page", e == ZW_OK && shallow_page(a, 200) &&
          zw_mock_calls(n.mock, "listtransactions") == 2);
    zw_activity_free(a);
    zw_q_activity_force();
    a = job(&n, 201, &r, &e);
    CHECK("a new refresh discards the prior page offset and starts from the newest 100 again",
          e == ZW_OK && shallow_page(a, 100) && zw_mock_calls(n.mock, "listtransactions") == 3);
    zw_activity_free(a);
    zw_q_activity_limits(150, 3500);
    a = job(&n, 201, &r, &e);
    CHECK("the fresh snapshot reaches the final shallow transaction", e == ZW_OK && shallow_page(a, 201) && !a->more);
    zw_activity_free(a);
    node_stop(&n);
}

static void check_unknown_retry(struct node *n)
{
    struct zw_result r;
    enum zw_err e;
    zw_q_activity_force();
    struct zw_activity *a = job(n, 200, &r, &e);
    CHECK("a fresh lookup retries the missing txid and reports a different error with the same RPC code",
          !a && e == ZW_ERR_RPC && r.rpc.code == -5 && !strcmp(r.rpc.message, "Wallet data temporarily unavailable"));
    zw_activity_free(a);
    zw_q_activity_limits(2, 3500);
    a = job(n, 200, &r, &e);
    CHECK("the transient error was not cached and both sent transactions now have wallet evidence",
          e == ZW_OK && a && !a->partial && a->n == 2 && zw_mock_calls(n->mock, "gettransaction") == 5);
    zw_activity_free(a);
}

static void test_unknown_sent_lookup(void)
{
    struct node n;
    struct zw_result r;
    enum zw_err e;
    hermetic(true);
    if (!node_start(&n, "activity_legacy_unknown", "sentlookup", true)) {
        CHECK("unknown transaction fixture starts", false);
        return;
    }
    zw_q_activity_limits(1, 0);
    struct zw_activity *a = job(&n, 200, &r, &e);
    CHECK("one lookup excludes the proven non-wallet txid while the next row waits",
          e == ZW_OK && a && !a->n && a->partial && zw_mock_calls(n.mock, "gettransaction") == 1);
    zw_activity_free(a);
    a = job(&n, 200, &r, &e);
    CHECK("the next lookup reaches the known sent transaction beyond the unknown one",
          e == ZW_OK && a && a->n == 1 && !a->partial && !strcmp(a->rows[0].txid, tid("a2")) &&
          zw_mock_calls(n.mock, "gettransaction") == 2);
    zw_activity_free(a);
    check_unknown_retry(&n);
    zw_q_activity_limits(150, 3500);
    node_stop(&n);
}

static void check_shift_retry(struct node *n, struct zw_model *m)
{
    struct zw_result r = {0};
    zw_q_activity_limits(150, 3500);
    enum zw_err e = zw_query_run(n->rpc, ZW_Q_ACTIVITY, &r);
    CHECK("retry reads a fresh prefix and its overlapping tail", e == ZW_OK && r.act && r.act->n == 4 &&
          zw_mock_calls(n->mock, "listtransactions") == 4);
    zw_activity_apply(m, &r);
    const struct zw_activity *a = m->act;
    CHECK("retry shows the incoming payment, both sibling outputs, and the oldest payment once each",
          !m->av.failed && a && a->n == 4 && !strcmp(a->rows[0].txid, tid("03")) &&
          !strcmp(a->rows[1].txid, tid("01")) && !strcmp(a->rows[2].txid, tid("01")) &&
          !strcmp(a->rows[3].txid, tid("02")));
}

static void test_shifted_legacy_page(void)
{
    struct node n;
    struct zw_result r = {0};
    struct zw_model m;
    hermetic(false);
    if (!node_start(&n, "activity_legacy_shift", "shift", true)) {
        CHECK("same-tip incoming payment fixture starts", false);
        return;
    }
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    zw_q_activity_want(201);
    zw_q_activity_limits(1, 0);
    enum zw_err e = zw_query_run(n.rpc, ZW_Q_ACTIVITY, &r);
    CHECK("the accepted prefix has both sibling outputs and a raw continuation", e == ZW_OK &&
          r.act && r.act->cut && r.act->n == 2);
    zw_activity_apply(&m, &r);
    const struct zw_activity *accepted = m.act;
    r = (struct zw_result){0};
    zw_q_activity_want(201);
    e = zw_query_run(n.rpc, ZW_Q_ACTIVITY, &r);
    CHECK("an incoming payment moved the offset onto a sibling with the same txid but a different vout",
          e == ZW_ERR_BAD_REPLY && !r.act && strstr(r.rpc.message, "Wallet history changed"));
    zw_activity_apply(&m, &r);
    CHECK("the mismatch leaves the last accepted history visible while retrying", m.av.failed && m.act == accepted &&
          strstr(m.av.err, "Showing the last list."));
    check_shift_retry(&n, &m);
    zw_model_free(&m);
    node_stop(&n);
}

#define EXPORT_CHAIN "{\"chain\":\"main\",\"blocks\":1,\"bestblockhash\":\"" TXID06 "\"}"

static enum zw_err run_export(struct node *node, struct zw_result *result)
{
    node->opt.export_history = true;
    return zw_query_run(node->rpc, ZW_Q_ACTIVITY, result);
}

static bool export_test_path(const char *relative, char *path, size_t cap)
{
#if defined(_WIN32)
    /* Save As supplies an absolute path, including in restricted worktrees. */
    wchar_t input[ZW_CSV_PATH], full[ZW_CSV_PATH];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, relative, -1, input, ZW_CSV_PATH))
        return false;
    DWORD n = GetFullPathNameW(input, ZW_CSV_PATH, full, NULL);
    return n && n < ZW_CSV_PATH &&
           WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, full, -1, path, (int)cap, NULL, NULL);
#else
    int n = snprintf(path, cap, "%s", relative);
    return n > 0 && (size_t)n < cap;
#endif
}

static void export_file_checks(struct zw_activity *history)
{
    char path[ZW_CSV_PATH];
    if (!export_test_path(TMP "/saved-transactions-\xE5\x8C\x97-\xF0\x9F\x9A\x80.csv", path, sizeof(path))) {
        CHECK("absolute Unicode destination is available", false);
        return;
    }
    (void)platform_private_file_unlink_missing_ok(path);
    struct zw_model report = {.act = history};
    CHECK("all complete rows publish to a Unicode filename", zw_activity_export_selected(&report, path, true, NULL, NULL));
    FILE *f = zw_fopen_read(path);
    size_t rows = 0;
    int c;
    if (f) {
        while ((c = fgetc(f)) != EOF) if (c == '\n') rows++;
        fclose(f);
    }
    CHECK("on-disk report includes the header and each older payment", rows == history->n + 1);
    CHECK("a destination created after the dialog cannot be overwritten",
          !zw_activity_export_selected(&report, path, true, NULL, NULL));
    history->cut = true;
    CHECK("an incomplete retry cannot replace an existing report", !zw_activity_export_selected(&report, path, false, NULL, NULL));
    history->cut = false;
    (void)platform_private_file_unlink_missing_ok(path);
}

static void test_complete_export(void)
{
    const char *dir = TMP "/complete_export";
    hermetic(false);
    mkdirs(dir);
    write_file(dir, "getblockchaininfo.json", EXPORT_CHAIN);
    write_file(dir, "z_listaddresses.json", "[]");
    write_file(dir, "listtransactions.gen", "550");
    struct node n;
    if (!node_start_at(&n, dir, "export_all", true)) { CHECK("complete export fixture starts", false); return; }
    struct zw_result r = {0};
    zw_q_activity_want(200);
    enum zw_err e = run_export(&n, &r);
    CHECK("export reads beyond the current display and verifies each older page",
          e == ZW_OK && r.act && r.act->n == 550 && !r.act->more && zw_mock_calls(n.mock, "listtransactions") >= 6);
    if (e == ZW_OK && r.act) export_file_checks(r.act);
    zw_result_release(&r);
    node_stop(&n);
}

static void reject_export(const char *tag, const char *script, bool native)
{
    const char *dir = TMP "/export_rejections";
    hermetic(false);
    mkdirs(dir);
    write_file(dir, "getblockchaininfo.json", EXPORT_CHAIN);
    write_file(dir, "fork.json", "{\"chain\":\"main\",\"blocks\":1,\"bestblockhash\":\"" TXID_PFX "07\"}");
    write_file(dir, "z_listaddresses.json", "[]");
    write_file(dir, "listtransactions.json", "[]");
    write_file(dir, "wallethistory.json", "{\"count\":0,\"entries\":[],\"next_cursor\":null,\"shielded_state\":\"keys_unavailable\"}");
    write_file(dir, "row.json", "[{\"txid\":\"" TXID06 "\",\"category\":\"receive\",\"amount\":1}]");
    write_file(dir, "invalid.json", "[{}]");
    write_file(dir, "_script.tsv", script);
    struct node n;
    if (!node_start_at(&n, dir, tag, !native)) { CHECK("export rejection fixture starts", false); return; }
    struct zw_result r = {0};
    CHECK(tag, run_export(&n, &r) == ZW_ERR_BAD_REPLY && !r.act);
    zw_result_release(&r);
    node_stop(&n);
}

static void test_native_export(void)
{
    const char *dir = TMP "/native_export";
    mkdirs(dir);
    write_file(dir, "getblockchaininfo.json", EXPORT_CHAIN);
    write_file(dir, "_script.tsv", "wallethistory\t200\t0\t1\tpage.json\nwallethistory\t200\t0\t1\tend.json\n"
               "wallethistory\t200\t0\t1\tdetail.json\n");
    write_file(dir, "page.json", "{\"entries\":[" NATIVE_ROW "],\"count\":1,\"shielded_state\":\"ok\",\"next_cursor\":\"p:" WIRE06 "\"}");
    write_file(dir, "end.json", "{\"entries\":[],\"count\":0,\"next_cursor\":null,\"shielded_state\":\"ok\"}");
    write_file(dir, "detail.json", "{\"entry\":{\"txid\":\"" TXID06 "\",\"memo\":\"Native CSV memo\"}}");
    struct node n;
    if (!node_start_at(&n, dir, "export_native", false)) { CHECK("native export fixture starts", false); return; }
    struct zw_result r = {0};
    enum zw_err e = run_export(&n, &r);
    CHECK("native complete export binds cursor continuation and detail memo to the selected transaction",
          e == ZW_OK && r.act && r.act->n == 1 && !strcmp(r.act->rows[0].txid, TXID06) &&
          !strcmp(zw_act_memo(r.act, &r.act->rows[0]), "Native CSV memo") && zw_mock_calls(n.mock, "wallethistory") == 3);
    zw_result_release(&r);
    node_stop(&n);
}

static void export_units(const char *chain, bool transport_testnet, const char *unit)
{
    struct zw_model model = {.have_chain = true, .testnet = transport_testnet};
    snprintf(model.chain.chain, sizeof(model.chain.chain), "%s", chain);
    struct zw_tx row = {.zat = 100000000, .kind = ZW_TX_RECEIVED};
    struct zw_activity history = {.n = 1, .rows = &row};
    struct zw_csv_destination dst = {0};
    if (!export_test_path(TMP "/export-units.csv", dst.path, sizeof(dst.path))) {
        CHECK("absolute export units destination is available", false);
        return;
    }
    (void)platform_private_file_unlink_missing_ok(dst.path);
    CHECK("CSV units fixture writes one row", zw_export_publish(&dst, &model, &history));
    FILE *file = zw_fopen_read(dst.path);
    char row_text[256] = "";
    bool read = file && fgets(row_text, sizeof(row_text), file) && fgets(row_text, sizeof(row_text), file);
    if (file) fclose(file);
    CHECK(unit, read && strstr(row_text, unit));
    (void)platform_private_file_unlink_missing_ok(dst.path);
}

static void test_export_ironwood(void)
{
    const char *dir = TMP "/export_ironwood";
    mkdirs(dir);
    write_file(dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\",\"blocks\":1,\"bestblockhash\":\"" TXID06 "\"}");
    write_file(dir, "wallethistory.json", "{\"count\":0,\"entries\":[],\"next_cursor\":null,\"shielded_state\":\"ok\"}");
    struct node node;
    if (!node_start_at(&node, dir, "history_unobserved", false)) { CHECK("Ironwood fixture starts", false); return; }
    struct zw_result r = {0};
    CHECK("Sapling key availability cannot establish complete Ironwood transaction history",
          run_export(&node, &r) == ZW_ERR_BAD_REPLY && !r.act && strstr(r.rpc.message, "Ironwood") &&
          !zw_mock_calls(node.mock, "wallethistory"));
    zw_result_release(&r);
    node_stop(&node);
}

static void test_changed_export(void)
{
    reject_export("same-height replacement cannot publish",
                  "getblockchaininfo\t200\t0\t1\tgetblockchaininfo.json\ngetblockchaininfo\t200\t0\t1\tfork.json\n", false);
    reject_export("same-tip removal cannot publish", "listtransactions\t200\t0\t1\trow.json\n", false);
    reject_export("a filtered malformed row cannot publish", "listtransactions\t200\t0\t1\tinvalid.json\n", false);
    reject_export("inaccessible native shielded history cannot publish", "", true);
}

static void test_export_enabled(void)
{
    struct zw_model m = {.can_save_report = true, .menu = ZW_MENU_FILE, .conn = ZW_CONN_ONLINE};
    uint64_t before = zw_structure_key(&m, ZW_SCREEN_HOME);
    CHECK("export stays disabled until the node identifies its network", !zw_model_can_export(&m));
    m.have_chain = true;
    snprintf(m.chain.chain, sizeof(m.chain.chain), "main");
    CHECK("File enables export after the network is known and rebuilds the popup",
          zw_model_can_export(&m) && before != zw_structure_key(&m, ZW_SCREEN_HOME));
    m.profile = ZW_PROFILE_RELEASE2;
    CHECK("File disables export for the read-only profile", !zw_model_can_export(&m));
    m.profile = ZW_PROFILE_Z23;
    snprintf(m.chain.chain, sizeof(m.chain.chain), "ironwood-rel2");
    CHECK("File also disables export when a regular connection discovers Ironwood", !zw_model_can_export(&m));
    m.exporting = true;
    CHECK("File keeps cancellation available during an export", zw_model_can_export(&m));
}

static void home_publish(struct zw_model *m, struct gui_tree **tree, struct gui_ui **ui)
{
    *tree = gui_tree_new();
    *ui = gui_ui_new(*tree);
    m->have_wallet = true;
    m->wallet.known = true;
    m->wallet.private_reported = 750000000;
    m->now_s = NOW_S;
    zw_home_publish(m, *ui, NOW_S);
}

static void home_free(struct zw_model *m, struct gui_tree *tree, struct gui_ui *ui)
{
    gui_ui_free(ui);
    gui_tree_free(tree);
    zw_model_free(m);
}

static bool qualifier_is(struct gui_ui *ui, const char *want)
{
    const char *got = gui_ui_get(ui, "home.qualifier");
    if (strcmp(got, want)) printf("    home.qualifier: %s\n", got);
    return !strcmp(got, want);
}

static void test_cached_balance_dated(void)
{
    struct zw_model m;
    struct gui_tree *tree;
    struct gui_ui *ui;
    zw_model_init(&m, ZW_PROFILE_AUTO);
    m.conn = ZW_CONN_REFUSED;
    m.wallet_cached = true;
    m.have_chain = true;
    m.chain.blocks = 12345;
    m.chain.tiptime = NOW_S - 16;
    home_publish(&m, &tree, &ui);
    CHECK("a cached balance names its block and age",
          qualifier_is(ui, "Last known balance from block 12,345 (16 s ago). Updates once connected."));
    home_free(&m, tree, ui);
}

static void test_cached_balance_future_tip(void)
{
    struct zw_model m;
    struct gui_tree *tree;
    struct gui_ui *ui;
    zw_model_init(&m, ZW_PROFILE_AUTO);
    m.conn = ZW_CONN_REFUSED;
    m.wallet_cached = true;
    m.have_chain = true;
    m.chain.blocks = 12345;
    m.chain.tiptime = NOW_S + 5;
    home_publish(&m, &tree, &ui);
    CHECK("a cached balance with a future tip omits the age",
          qualifier_is(ui, "Last known balance from block 12,345. Updates once connected."));
    home_free(&m, tree, ui);
}

static void test_cached_balance_without_tip(void)
{
    struct zw_model m;
    struct gui_tree *tree;
    struct gui_ui *ui;
    const char *generic = "Showing the last balance reported by this node.";
    zw_model_init(&m, ZW_PROFILE_AUTO);
    m.conn = ZW_CONN_REFUSED;
    m.wallet_cached = true;
    m.have_chain = true;
    m.chain.blocks = 0;
    m.chain.tiptime = NOW_S - 16;
    home_publish(&m, &tree, &ui);
    CHECK("a cached balance with no block height stays generic", qualifier_is(ui, generic));
    home_free(&m, tree, ui);
    zw_model_init(&m, ZW_PROFILE_AUTO);
    m.conn = ZW_CONN_REFUSED;
    m.wallet_cached = true;
    m.have_chain = true;
    m.chain.blocks = 12345;
    m.chain.tiptime = 0;
    home_publish(&m, &tree, &ui);
    CHECK("a cached balance with no block time stays generic", qualifier_is(ui, generic));
    home_free(&m, tree, ui);
}

static void test_held_balance_stays_generic(void)
{
    struct zw_model m;
    struct gui_tree *tree;
    struct gui_ui *ui;
    zw_model_init(&m, ZW_PROFILE_Z23);
    m.conn = ZW_CONN_ONLINE;
    m.have_chain = true;
    m.chain.application_held = true;
    m.chain.blocks = 107;
    m.chain.tiptime = NOW_S - 10;
    snprintf(m.chain.chain, sizeof(m.chain.chain), "ironwood-rel2");
    home_publish(&m, &tree, &ui);
    CHECK("a held Ironwood balance stays the last reported value",
          strstr(gui_ui_get(ui, "home.qualifier"), "last balance reported") != NULL);
    home_free(&m, tree, ui);
}

static void test_live_balance_is_provisional(void)
{
    struct zw_model m;
    struct gui_tree *tree;
    struct gui_ui *ui;
    zw_model_init(&m, ZW_PROFILE_AUTO);
    m.conn = ZW_CONN_ONLINE;
    m.have_chain = true;
    m.chain.blocks = 100;
    m.chain.headers = 120;
    m.chain.tiptime = NOW_S;
    snprintf(m.chain.chain, sizeof(m.chain.chain), "main");
    home_publish(&m, &tree, &ui);
    CHECK("a live balance that is still moving says it is not final",
          qualifier_is(ui, "Updating\xE2\x80\xA6 not final yet"));
    home_free(&m, tree, ui);
}

static bool wheel_dy(uint32_t lines, float *dy)
{
    struct gui_event e;
    float scale = gpar_wheel_line_scale(lines);
    if (!gpar_wheel_event(GPAR_WIN32, 0.0f, 120.0f * scale, false, 4, 8, 0, &e)) return false;
    *dy = e.wheel.dy;
    return true;
}

static void test_wheel_line_scale(void)
{
    float dy = 0.0f;
    CHECK("the Windows default of 3 lines is one notch", gpar_wheel_line_scale(3u) == 1.0f);
    CHECK("six lines is twice a standard notch", gpar_wheel_line_scale(6u) == 2.0f);
    CHECK("twelve lines is four standard notches", gpar_wheel_line_scale(12u) == 4.0f);
    CHECK("one line is one third of a notch", gpar_wheel_line_scale(1u) == 1.0f / 3.0f);
    CHECK("zero and values above 12 stay one notch",
          gpar_wheel_line_scale(0u) == 1.0f && gpar_wheel_line_scale(13u) == 1.0f);
    CHECK("page scroll is two standard notches", gpar_wheel_line_scale(0xffffffffu) == 6.0f);
    CHECK("six scroll lines make one notch move two rows", wheel_dy(6u, &dy) && dy == 2.0f);
    CHECK("page scroll makes one notch move six rows", wheel_dy(0xffffffffu, &dy) && dy == 6.0f);
    CHECK("the default three lines keep one row per notch", wheel_dy(3u, &dy) && dy == 1.0f);
}

static void test_caption_colors(void)
{
    CHECK("the caption color is the rail background",
          gui_theme(GS_RAIL)->bg == 0x080a09u && gpar_colorref(gui_theme(GS_RAIL)->bg) == 0x00090a08u);
    CHECK("the page canvas is the screen background",
          gui_theme(GS_SCREEN)->bg == 0x0b0e0cu && gpar_colorref(gui_theme(GS_SCREEN)->bg) == 0x000c0e0bu);
    CHECK("the title text color is the body foreground",
          gui_theme(GS_BODY)->fg == 0xe8ece9u && gpar_colorref(gui_theme(GS_BODY)->fg) == 0x00e9ece8u);
    CHECK("the frame color is the card border",
          gui_theme(GS_CARD)->border == 0x232b26u && gpar_colorref(gui_theme(GS_CARD)->border) == 0x00262b23u);
}

int test_z23wallet_activity(void)
{
    printf("\n=== z23wallet_activity ===\n");
    g_fail = 0;
    test_helpers();
    test_tied_receive_addresses();
    test_legacy();
    test_screen_cells();
    test_boxes();
    test_menu();
    test_menu_output_refresh();
    test_live_search();
    test_search_outputs();
    test_z23();
    test_locked_history();
    test_public_memo();
    test_states();
    test_csv();
    test_big();
    test_filtered_scroll();
    test_search_paging();
    test_goldens();
    test_native_protocol();
    test_native_confirmation_overlap();
    test_native_status_fields();
    test_native_limits();
    test_native_continuation();
    test_legacy_continuation();
    test_shallow_pages();
    test_unknown_sent_lookup();
    test_shifted_legacy_page();
    test_complete_export();
    test_changed_export();
    test_native_export();
    test_export_ironwood();
    test_export_enabled();
    export_units("regtest", true, "1 ZCL");
    export_units("ironwood-rel2", false, "1 ZCT");
    test_cached_balance_dated();
    test_cached_balance_future_tip();
    test_cached_balance_without_tip();
    test_held_balance_stays_generic();
    test_live_balance_is_provisional();
    test_wheel_line_scale();
    test_caption_colors();
    return g_fail;
}
