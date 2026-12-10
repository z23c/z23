/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: window open, the event loop, result drain, action dispatch,
 * poll scheduling, the first-result watchdog, menus, scripted headless
 * sessions, --shot and --bench. Edit's Address book switches to Send and
 * runs the fill. The UI thread never blocks on node I/O: it waits on the
 * window with deadlines. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "base/cleanse.h"
#include "base/hex.h"
#include "zw.h"
#include "zw_send.h"

enum { T_POLL = 1, T_BLINK, T_MSG, T_SHOT, T_QA, T_BENCH, T_WATCHDOG, T_TOAST };

#define POLL_SYNCED_MS 10000
#define POLL_SYNCING_MS 2000
#define AUTOBOOT_POLL_MS 500
#define AUTOBOOT_WARM_NS UINT64_C(15000000000)
#define WALLET_REFRESH_MS 30000
#define NET_EVERY_POLLS 3
#define INFO_EVERY_POLLS 6
#define WATCHDOG_MS 6000
#define MSG_MS 6000
#define NARROW_CONTENT_PX 820

enum shield_state { SHIELD_IDLE, SHIELD_WAIT_LIST, SHIELD_WAIT_CREATE, SHIELD_DONE_CREATE };

struct connection_options {
    const struct zw_options *launch;
    struct zw_options alternate, local_zclassicd, public_testnet, mainnet;
};

struct app {
    const struct zw_options *o;
    const struct connection_options *connections;
    struct gui_window *win;
    const char *title;
    struct gui_tree *tree;
    struct gui_ui *ui;
    struct zw_model model;
    char last_view_cache[ZW_VIEW_CACHE_CAP];
    struct zw_phrase_view phrase;
    struct gui_table_source optional_source, tokens_source;
    struct zw_worker *worker, *export_worker;
    struct zw_sse *sse;
    struct zw_options export_options;
    struct zw_csv_destination export_destination;
    uint32_t export_generation;
    struct zw_bench bench;
    zw_autoboot_spawn_fn auto_boot_spawn;
    zw_autoboot_stop_fn auto_boot_stop;
    struct zw_options auto_boot_opts[4];
    size_t auto_boot_count;
    uint64_t auto_boot_until;
    uint8_t auto_boot_probed, auto_booted;
    bool bench_wallet_fresh, uri_requested, uri_bound;
    const char *launch_uri;
    size_t screen;
    uint64_t key;
    uint32_t send_key, receive_generation;
    bool blinking, have_key, running, need_wallet, was_online, bench_data, model_dirty, watchdog_armed;
    enum shield_state shield_state;
    int polls;
    int64_t last_wallet_ns;
    uint64_t faucet_poll_until;
    int64_t faucet_start_total;
    uint64_t toast_until;
    int frames;
    int exit_code;
};

static int64_t wall_s(void) { return (int64_t)time(NULL); }
static const char *wallet_store_dir(const struct app *a)
{
    return a->model.send ? a->model.send->store_dir : "";
}
static void home_shield(struct app *a, const char *issued);
static void set_screen(struct app *a, size_t s);
static bool shield_snapshot(struct app *a);
static bool switch_connection(struct app *a, enum zw_connection_choice choice);
static void page_poll(struct app *a);
static void open_uri(struct app *a);
static void finish_export(struct app *a);
static void cancel_export(struct app *a);
static void set_menu(struct app *a, enum zw_menu m);
static void show_msg(struct app *a, const char *msg);
static void zw_backup_poll(struct app *a);
static void send_action(struct app *a, const char *name);
static void drain_sse(struct app *a);

static unsigned zw_lock_bits(const struct zw_wallet *w)
{
    return (unsigned)w->lock_known | (unsigned)w->encrypted << 1 | (unsigned)w->locked << 2;
}

static void zw_backup_redraw(struct app *a)
{
    a->have_key = false;
    a->model_dirty = true;
}

static void zw_backup_erase_tree(struct gui_tree *t)
{
    for (size_t i = 0; i < t->count; i++) {
        struct gui_node *n = &t->nodes[i];
        if (n->kind != GUI_TEXT || !(n->flags & GUI_F_SECRET)) continue;
        memory_cleanse(t->text + n->text_off, n->text_len);
        n->text_len = 0;
    }
}

static void zw_backup_clear_quiz(struct app *a)
{
    for (size_t i = 0; i < ZW_BACKUP_CHECKS; i++) gui_ui_input_clear(a->ui, zw_backup_quiz_ids[i]);
    a->phrase.checking = false;
    a->phrase.check_error = NULL;
}

static void zw_backup_erase_words(struct app *a)
{
    if (a->phrase.words[0][0]) zw_backup_erase_tree(a->tree);
    memory_cleanse(a->phrase.words, sizeof(a->phrase.words));
    zw_backup_clear_quiz(a);
}

static void zw_backup_erase_input(struct app *a)
{
    gui_ui_input_clear(a->ui, ZW_PHRASE_INPUT);
    a->phrase.restore_words = 0;
}

static void zw_backup_leave(struct app *a)
{
    if (a->phrase.pending == ZW_PHRASE_SHOW) {
        zw_worker_phrase_close(a->worker);
        a->phrase.pending = ZW_PHRASE_IDLE;
    }
    zw_backup_erase_words(a);
    zw_backup_erase_input(a);
    zw_backup_redraw(a);
}

static void zw_backup_reset(struct app *a)
{
    if (!a->model.phrase) return;
    zw_worker_phrase_close(a->worker);
    zw_backup_erase_words(a);
    zw_backup_erase_input(a);
    bool visible = a->screen == ZW_SCREEN_BACKUP || a->model.phrase_supported;
    json_free(&a->phrase.uncovered);
    a->phrase = (struct zw_phrase_view){.info_due = true};
    a->model.phrase_supported = false;
    if (a->model.menu == ZW_MENU_PHRASE || a->model.menu == ZW_MENU_RESTORE) a->model.menu = ZW_MENU_NONE;
    if (visible) zw_backup_redraw(a);
}

static const char *zw_backup_input(struct app *a, const char *id)
{
    const struct gui_input_state *in = gui_ui_input_find(a->ui, id, false, 0);
    return in ? in->buf : "";
}

static void zw_lock_clear(struct app *a)
{
    gui_ui_input_clear(a->ui, ZW_PASS_INPUT);
    gui_ui_input_clear(a->ui, ZW_PASS_CONFIRM);
}

static void zw_backup_sync_count(struct app *a)
{
    if (a->screen != ZW_SCREEN_BACKUP) return;
    const char *s = zw_backup_input(a, ZW_PHRASE_INPUT);
    unsigned count = 0;
    size_t n;
    for (s = zw_backup_next_word(s, &n); n; s = zw_backup_next_word(s + n, &n)) count++;
    if (count == a->phrase.restore_words) return;
    a->phrase.restore_words = count;
    zw_backup_redraw(a);
}

static const char *zw_window_title(const struct zw_model *m)
{
    if (m->requested == ZW_PROFILE_RELEASE2 || zw_ironwood_network_name(m))
        return "IRONWOOD TESTNET - Z23 Wallet v" ZW_VERSION;
    if (m->have_chain && !strcmp(m->chain.chain, "regtest"))
        return "REGTEST - Z23 Wallet v" ZW_VERSION;
    if (zw_test_coin_units(m))
        return "TESTNET - Z23 Wallet v" ZW_VERSION;
    return "Z23 Wallet v" ZW_VERSION;
}

static void update_window_title(struct app *a)
{
    const char *title = zw_window_title(&a->model);
    if (!a->title || strcmp(a->title, title)) {
        gui_window_set_title(a->win, title);
        a->title = title;
    }
}

static void bind_optional_table(struct app *a)
{
    /* Names and token outputs never share a page. Reuse their source slot. */
    if (a->screen == ZW_SCREEN_TOKENS)
        zw_token_output_source(a->ui, &a->optional_source, &a->model);
    else zw_names_source(a->ui, &a->optional_source, &a->model);
}

static bool rebuild(struct app *a)
{
    if (a->screen == ZW_SCREEN_RECEIVE) a->receive_generation = a->model.generation;
    uint64_t key = zw_structure_key(&a->model, a->screen);
    uint32_t skey = a->screen == ZW_SCREEN_SEND ? zw_send_structure_key(a->model.send) : 0;
    /* The startup Activity summary contains the current funded-address count.
     * Rebuild it on model changes until the first history table replaces it. */
    bool cacheable = a->screen != ZW_SCREEN_ACTIVITY || a->model.av.loaded;
    if (cacheable && a->have_key && key == a->key && skey == a->send_key) return true;
    if (!strncmp(a->ui->pressed, "block.copy", 10) && !zw_node_block_copy(&a->model, a->ui, a->ui->pressed))
        a->ui->pressed[0] = 0;
    char err[96];
    if (a->phrase.words[0][0]) zw_backup_erase_tree(a->tree);
    zw_shell_build(a->tree, &a->model, a->screen);
    if (!gui_tree_end(a->tree, err, sizeof(err))) {
        zw_log("screen build failed: %s", err);
        return false;
    }
    a->key = key;
    a->send_key = skey;
    a->have_key = cacheable;
    bind_optional_table(a);
    gui_ui_rebind(a->ui);
    return true;
}

/* Groups stack when the page is narrower than 820 logical px. */
static void update_narrow(struct app *a, int32_t w, float sc)
{
    int32_t content = (int32_t)((float)w / (sc > 0.0f ? sc : 1.0f)) - 204 - 40;
    bool narrow = content < NARROW_CONTENT_PX;
    if (narrow != a->model.narrow) {
        a->model.narrow = narrow;
        a->model_dirty = true;
    }
}

static struct zw_send_env send_env(struct app *a)
{
    return (struct zw_send_env){ a->win, a->ui, &a->model, a->o, wall_s() };
}

static void bench_balance_frame(struct app *a, const struct gui_rect *dirty, size_t n)
{
    const struct zw_model *m = &a->model;
    if (a->bench.first_balance_ms >= 0 || a->screen != ZW_SCREEN_HOME ||
        !a->bench_wallet_fresh || !m->wallet.known || m->wallet.private_reported < 0 || m->about_open || m->menu != ZW_MENU_NONE)
        return;
    int at = gui_tree_find(a->tree, "h_hero_amount");
    if (at < 0) return;
    for (size_t i = 0; i < n; i++) {
        if (gui_rect_intersect(dirty[i], a->tree->nodes[at].frame, NULL)) {
            a->bench.first_balance_ms = zw_process_age_ms();
            return;
        }
    }
}

static void sync_send_before_render(struct app *a)
{
    struct zw_send_env benv = send_env(a);
    if (zw_send_bind(a->model.send, &benv)) { /* a payment of unknown outcome through this node */
        zw_status_message(&a->model, "A payment's outcome is unknown: see the Send page");
        a->model_dirty = true;
    }
    if (a->screen == ZW_SCREEN_SEND && a->model.send) { /* mirror the fields; derive the page */
        struct zw_send_env env = send_env(a);
        a->model.now_s = env.now_s;
        if (zw_send_sync(a->model.send, &env)) a->model_dirty = true;
    }
}

static void sync_receive_request(struct app *a)
{
    if (a->screen != ZW_SCREEN_RECEIVE) return;
    bool ready = zw_receive_request_publish(&a->model, a->ui);
    if (ready != a->model.rcv.request_ready) {
        a->model.rcv.request_ready = ready;
        a->have_key = false;
        a->model_dirty = true;
    }
}

static void layout_wallet(struct app *a, int32_t w, int32_t h, float sc)
{
    gui_ui_set_scale(a->ui, sc);
    if (a->ui->layout_dirty || a->ui->w != w || a->ui->h != h) gui_ui_layout(a->ui, w, h);
    if (a->model.node_blocks_open && zw_node_blocks_fit(&a->model, a->ui)) gui_ui_layout(a->ui, w, h);
}

static void show_lock_or(struct app *a, const char *fallback)
{
    show_msg(a, (a->model.wallet.locked || zw_beta15_locked(&a->model, wall_s()))
                ? "Unlock your wallet first." : fallback);
}

static void render(struct app *a)
{
    drain_sse(a);
    gui_ui_tick(a->ui);
    if (a->ui->toast[0] && a->toast_until != a->ui->toast_until_ns) {
        a->toast_until = a->ui->toast_until_ns;
        gui_window_timer_set(a->win, T_TOAST, 3050, false);
    }
    int32_t w, h;
    float sc;
    gui_window_size(a->win, &w, &h, &sc);
    update_narrow(a, w, sc);
    bool short_window = sc > 0 && (float)h / sc < 620.0f;
    if (a->model.node_short_window != short_window) {
        a->model.node_short_window = short_window;
        a->model_dirty = true;
    }
    sync_send_before_render(a);
    sync_receive_request(a);
    zw_backup_sync_count(a);
    if (a->model_dirty) {
        if (!zw_optional_screen_available(&a->model, a->screen)) {
            if (a->screen == ZW_SCREEN_BACKUP) zw_backup_leave(a);
            a->screen = ZW_SCREEN_HOME;
        }
        update_window_title(a);
        a->model.now_s = wall_s();
        rebuild(a);
        zw_model_publish(&a->model, a->ui, a->model.now_s);
        a->model_dirty = false;
    }
    if (a->screen == ZW_SCREEN_ACTIVITY && zw_activity_grow(&a->model, a->ui)) page_poll(a); /* scrolled near the end: load more */
    layout_wallet(a, w, h, sc);
    struct gui_rect dirty[8];
    size_t n = gui_ui_take_dirty(a->ui, dirty, 8);
    if (!n) return;
    struct gui_cpu_frame f;
    if (!gui_cpu_acquire(a->win, &f)) return;
    struct gui_surface s = gui_surface_from_frame(&f);
    gui_ui_paint(a->ui, &s, dirty, n);
    bool presented = gui_cpu_present(a->win, dirty, n);
    if (presented && a->o->bench[0]) bench_balance_frame(a, dirty, n);
    if (a->frames++ == 0) {
        a->bench.first_frame_ms = zw_process_age_ms();
        zw_log("first frame presented");
    }
}

static void arm_watchdog(struct app *a)
{
    if (a->watchdog_armed) return;
    gui_window_timer_set(a->win, T_WATCHDOG, WATCHDOG_MS, false);
    a->watchdog_armed = true;
}

static void enqueue(struct app *a, enum zw_query q)
{
    if (q == ZW_Q_CHAIN)
        zw_worker_enqueue_chain(a->worker, a->model.generation,
                                (a->model.sse_fields & ZW_SSE_STATUS) && zw_sse_connected(a->sse));
    else zw_worker_enqueue(a->worker, q, a->model.generation);
    arm_watchdog(a);
}


static void enqueue_all(struct app *a)
{
    for (enum zw_query q = 0; q < ZW_Q_ACTIVITY; q++) enqueue(a, q);
    zw_q_activity_force(); /* F5 and reconnects refresh the open history too */
    page_poll(a);
    a->last_wallet_ns = (int64_t)gui_now_ns();
}

static inline bool faucet_poll_active(const struct app *a)
{
    return a->faucet_poll_until && gui_now_ns() < a->faucet_poll_until;
}

static inline void faucet_poll_step(struct app *a)
{
    if (!faucet_poll_active(a)) return;
    if (a->faucet_start_total >= 0 && a->model.have_wallet &&
        a->model.wallet.total > a->faucet_start_total) {
        a->faucet_poll_until = 0;
        return;
    }
    a->need_wallet = true;
}

static bool wallet_startup_loading(const struct zw_model *m)
{
    return (m->conn == ZW_CONN_ONLINE || m->sse_serving) && (!m->bal || !m->have_wallet);
}

static uint32_t poll_delay_ms(const struct app *a)
{
    const struct zw_model *m = &a->model;
    if (m->node_busy) return 500;
    if (faucet_poll_active(a)) return 2000;
    if (wallet_startup_loading(m)) return 1000;
    if (m->sse_serving && zw_sse_connected(a->sse)) return 15000;
    if (m->auto_boot_warming) return AUTOBOOT_POLL_MS;
    if (m->conn == ZW_CONN_WARMING) return 1000;
    if (m->conn != ZW_CONN_ONLINE) return zw_backoff_s(m->fail_count) * 1000u;
    return m->have_chain && m->chain.blocks + 1 < m->chain.headers ? POLL_SYNCING_MS : POLL_SYNCED_MS;
}

static bool autoboot_offline(const struct app *a)
{
    return a->model.conn == ZW_CONN_NOT_FOUND || a->model.conn == ZW_CONN_REFUSED;
}

static void autoboot_warm(struct app *a)
{
    if (!a->model.auto_boot_warming) return;
    if (autoboot_offline(a) && gui_now_ns() < a->auto_boot_until) return;
    a->model.auto_boot_warming = false;
    a->have_key = false;
    a->model_dirty = true;
}

static_assert(ZW_PROFILE_TESTNET < 8);
static uint8_t autoboot_profile_bit(enum zw_profile p)
{
    unsigned slot = p == ZW_PROFILE_Z23 ? (unsigned)ZW_PROFILE_AUTO : (unsigned)p;
    return (uint8_t)(1u << slot);
}

static void autoboot_record(struct app *a, uint8_t bit)
{
    struct zw_options opt = *a->o;
    opt.payment_uri = NULL;
    for (size_t i = 0; i < a->auto_boot_count; i++) {
        if (autoboot_profile_bit(a->auto_boot_opts[i].profile) == bit) {
            a->auto_boot_opts[i] = opt;
            return;
        }
    }
    if (a->auto_boot_count < sizeof(a->auto_boot_opts) / sizeof(*a->auto_boot_opts))
        a->auto_boot_opts[a->auto_boot_count++] = opt;
}

static void autoboot_rearm(struct app *a)
{
    if (!autoboot_offline(a)) return;
    uint8_t bit = autoboot_profile_bit(a->model.requested);
    a->auto_boot_probed &= (uint8_t)~bit;
    a->auto_booted &= (uint8_t)~bit;
}

static size_t autoboot_stop_all(struct app *a)
{
    size_t stopped = 0;
    if (!a->auto_boot_count) return 0;
    if (a->o && a->o->backend == GUI_BACKEND_HEADLESS && !a->auto_boot_stop) {
        a->auto_boot_count = 0;
        return 0;
    }
    for (size_t i = 0; i < a->auto_boot_count; i++)
        if (zw_autoboot_stop(&a->auto_boot_opts[i], a->auto_boot_stop)) stopped++;
    a->auto_boot_count = 0;
    return stopped;
}

static void autoboot_probe(struct app *a)
{
    enum zw_profile profile = a->model.requested;
    uint8_t bit = autoboot_profile_bit(profile);
    if (a->auto_boot_probed & bit) return;
    a->auto_boot_probed |= bit;
    if (!a->o || (a->auto_booted & bit) || !autoboot_offline(a) || zw_sse_connected(a->sse)) return;
    if (a->o->backend == GUI_BACKEND_HEADLESS && !a->auto_boot_spawn) return;
    if (profile == ZW_PROFILE_ZCLASSICD) return;
    a->auto_booted |= bit;
    if (!zw_autoboot_start(a->o, a->auto_boot_spawn)) return;
    autoboot_record(a, bit);
    a->auto_boot_until = gui_now_ns() + AUTOBOOT_WARM_NS;
    a->model.auto_boot_warming = true;
    a->have_key = false;
    a->model_dirty = true;
}

static void poll_tokens(struct app *a)
{
    const struct zw_model *m = &a->model;
    if (!zw_tokens_connected(m)) return;
    bool probe = m->profile == ZW_PROFILE_ZCLASSICD && a->screen != ZW_SCREEN_TOKENS;
    enqueue(a, probe ? ZW_Q_TOKEN_INDEX : ZW_Q_TOKENS);
}

static void poll_node_page(struct app *a)
{
    struct zw_model *m = &a->model;
    if (m->node_blocks_open) {
        uint32_t batch = m->node_blocks.batch;
        zw_node_blocks_poll(a->worker, m);
        if (batch != m->node_blocks.batch) {
            a->have_key = false;
            a->model_dirty = true;
        }
        return;
    }
    uint32_t ticket = m->node_scan.ticket;
    bool completed = m->node_scan.completed;
    zw_node_poll(a->worker, m);
    a->model_dirty |= ticket != m->node_scan.ticket || completed != m->node_scan.completed;
}

static void page_poll(struct app *a)
{
    switch (a->screen) {
    case ZW_SCREEN_TOKENS: poll_tokens(a); break;
    case ZW_SCREEN_SEND: zw_q_send_poll(a->worker, &a->model); break;
    case ZW_SCREEN_RECEIVE: zw_q_receive_poll(a->worker, &a->model); break;
    case ZW_SCREEN_ACTIVITY: zw_q_activity_poll(a->worker, &a->model); break;
    case ZW_SCREEN_NAMES:
        if (zw_names_available(&a->model)) enqueue(a, ZW_Q_NAMES);
        break;
    case ZW_SCREEN_ADVANCED: poll_node_page(a); break;
    default: break;
    }
}

static void poll_tick(struct app *a)
{
    autoboot_warm(a);
    struct zw_model *m = &a->model;
    enqueue(a, ZW_Q_CHAIN);
    if (m->conn == ZW_CONN_ONLINE) {
        int k = a->polls++;
        if (k % NET_EVERY_POLLS == 0 || !m->have_net) enqueue(a, ZW_Q_NET);
        if (k % INFO_EVERY_POLLS == 0 || !m->have_info) enqueue(a, ZW_Q_INFO);
        faucet_poll_step(a);
        bool stale = (int64_t)gui_now_ns() - a->last_wallet_ns >= (int64_t)WALLET_REFRESH_MS * 1000000;
        if (a->need_wallet || !m->have_wallet || !m->bal || stale) {
            enqueue(a, ZW_Q_WALLET);
            enqueue(a, ZW_Q_BALANCES);
            a->last_wallet_ns = (int64_t)gui_now_ns();
            a->need_wallet = false;
        }
        page_poll(a);
    }
    gui_window_timer_set(a->win, T_POLL, poll_delay_ms(a), false);
}

static void invalidate_spend_snapshot(struct app *a, bool keep_choice)
{
    zw_receive_request_clear(a->ui);
    zw_receive_forget(&a->model.rcv, keep_choice);
    a->bench_wallet_fresh = false;
    free(a->model.rcv.list);
    a->model.rcv.list = NULL;
    zw_send_cancel_review(a->model.send, a->ui);
}

static void wallet_handover(struct app *a)
{
    if (a->model.menu >= ZW_MENU_UNLOCK) set_menu(a, ZW_MENU_NONE);
    a->shield_state = SHIELD_IDLE;
    a->model.faucet_pending = false;
    a->model.faucet_status[0] = 0;
    zw_backup_reset(a);
    zw_tokens_clear(&a->model);
    if (a->uri_bound) {
        a->uri_requested = false;
        a->launch_uri = NULL;
    }
    invalidate_spend_snapshot(a, false);
    zw_activity_free(a->model.act);
    a->model.act = NULL;
    a->model.av = (struct zw_act_view){0};
    if (a->model.menu == ZW_MENU_TXROW) a->model.menu = ZW_MENU_NONE;
    zw_q_activity_force();
}

static void update_wallet_freshness(struct app *a, enum zw_query kind, bool current, bool ok, bool changed)
{
    if (a->model.conn != ZW_CONN_ONLINE) a->bench_wallet_fresh = false;
    else if (current && kind == ZW_Q_WALLET) a->bench_wallet_fresh = ok;
    if (current && ok && changed && kind == ZW_Q_BALANCES) {
        if (a->ui && a->screen == ZW_SCREEN_HOME) gui_ui_mark_node(a->ui, "h_balances");
        (void)shield_snapshot(a);
        if (zw_backup_coverage_update(&a->phrase, a->model.bal)) zw_backup_redraw(a);
        else if (a->screen == ZW_SCREEN_BACKUP && a->phrase.coverage.n) zw_backup_redraw(a);
    }
}

static void sse_clear(struct app *a)
{
    struct zw_model *m = &a->model;
    if (!m->sse_fields) return;
    m->sse_fields = 0;
    m->sse_serving = false;
    m->wallet_cached = m->conn != ZW_CONN_ONLINE && m->have_wallet;
    a->model_dirty = true;
}

static void update_connection_view(struct app *a, unsigned lock, enum zw_conn previous)
{
    if (a->model.sse_fields && previous != a->model.conn) a->have_key = false;
    if (lock == zw_lock_bits(&a->model.wallet)) return;
    if (a->model.phrase_supported) a->phrase.info_due = true;
    if (a->model.wallet.locked) {
        a->phrase.available = false;
        zw_backup_leave(a);
    }
    a->have_key = false;
}

static void sse_refresh_backup(struct app *a, const struct zw_sse_batch *b)
{
    struct zw_phrase_view *p = &a->phrase;
    bool known = p->sse_known;
    if (known && p->sse_available == b->phrase_avail && !strcmp(p->sse_fingerprint, b->fingerprint)) return;
    p->sse_known = true;
    p->sse_available = b->phrase_avail;
    zw_copy(p->sse_fingerprint, sizeof(p->sse_fingerprint), b->fingerprint);
    if (!known && p->available == b->phrase_avail && !strcmp(p->fingerprint, b->fingerprint)) return;
    if (p->available || p->pending == ZW_PHRASE_SHOW) zw_backup_leave(a);
    p->available = false;
    p->info_due = true;
    zw_backup_poll(a);
}

static void drain_sse(struct app *a)
{
    if (!a->sse) return;
    struct zw_model *m = &a->model;
    struct zw_sse_batch b = {0};
    zw_sse_take(a->sse, &b);
    bool was_serving = m->sse_serving;
    unsigned lock = zw_lock_bits(&m->wallet);
    unsigned refresh = zw_model_sse(m, &b);
    if (!zw_sse_connected(a->sse)) sse_clear(a);
    if (was_serving != m->sse_serving) gui_window_timer_set(a->win, T_POLL, poll_delay_ms(a), false);
    if (b.events) {
        m->last_update_s = wall_s();
        a->model_dirty = true;
    }
    if (m->sse_serving && (b.events & ZW_SSE_WALLET)) {
        a->bench_wallet_fresh = true;
        update_connection_view(a, lock, m->conn);
        sse_refresh_backup(a, &b);
    }
    if (refresh & ZW_SSE_STATUS) {
        enqueue(a, ZW_Q_CHAIN);
        enqueue(a, ZW_Q_WALLET);
    }
    if (refresh) {
        enqueue(a, ZW_Q_BALANCES);
        zw_q_activity_force();
        zw_q_activity_poll(a->worker, m);
    }
}

static void record_successful_query(struct app *a, enum zw_query kind, int64_t previous_height)
{
    struct zw_model *m = &a->model;
    m->last_update_s = wall_s();
    if (kind == ZW_Q_CHAIN && zw_sync_classify(m, m->now_s) != zw_sync_classify(m, m->last_update_s))
        a->model_dirty = true;
    if (kind == ZW_Q_CHAIN || kind == ZW_Q_WALLET)
        zw_view_cache_save(wallet_store_dir(a), &a->model, a->last_view_cache);
    if (kind == ZW_Q_WALLET) poll_tokens(a);
    if (kind == ZW_Q_CHAIN && a->screen == ZW_SCREEN_ADVANCED) poll_node_page(a);
    if (kind == ZW_Q_CHAIN && a->model.chain.blocks != previous_height) a->need_wallet = true;
    if (!a->bench_data) {
        a->bench_data = true;
        a->bench.first_data_ms = zw_process_age_ms() - a->bench.first_frame_ms;
    }
}

static bool publish_result_change(struct app *a, struct zw_result *r)
{
    bool filtered = r->act && a->model.av.search[0];
    bool had_names = zw_names_available(&a->model);
    bool probe = r->kind == ZW_Q_CHAIN && r->generation == a->model.generation;
    unsigned lock = zw_lock_bits(&a->model.wallet);
    enum zw_conn conn = a->model.conn;
    bool changed = zw_model_apply(&a->model, r);
    if (probe) autoboot_probe(a);
    if (!changed) return false;
    update_connection_view(a, lock, conn);
    bool names_page_changed = a->screen == ZW_SCREEN_NAMES && (r->kind == ZW_Q_NAMES || r->kind == ZW_Q_INFO);
    if (names_page_changed || had_names != zw_names_available(&a->model)) a->have_key = false;
    if (r->kind == ZW_Q_BALANCES && a->model.menu == ZW_MENU_BOOK) a->have_key = false;
    a->model_dirty = true;
    if (a->ui && r->kind == ZW_Q_ACTIVITY && a->screen == ZW_SCREEN_ACTIVITY) {
        if (filtered) zw_activity_search_reset_table(a->ui);
        else gui_ui_mark_node(a->ui, "a_table");
    }
    return true;
}

static void resume_payment_uri(struct app *a)
{
    if (!a->uri_requested) return;
    if (a->model.have_chain) a->uri_bound = true;
    if (zw_send_uri_ready(&a->model)) open_uri(a);
}

static void zw_backup_apply(struct app *a, struct zw_result *r);

static bool drain_page_result(struct app *a, struct zw_result *r)
{
    if (r->kind == ZW_Q_FAUCET) {
        if (r->generation == a->model.generation) {
            a->model.faucet_pending = false;
            zw_copy(a->model.faucet_status, sizeof(a->model.faucet_status), r->faucet_status);
            show_msg(a, r->faucet_status);
            a->model_dirty = true;
            if (r->err == ZW_OK) {
                a->faucet_poll_until = gui_now_ns() + UINT64_C(45000000000);
                a->need_wallet = true;
                enqueue(a, ZW_Q_WALLET);
                enqueue(a, ZW_Q_BALANCES);
                gui_window_timer_set(a->win, T_POLL, 2000, false);
            }
        }
        return true;
    }
    if (r->kind == ZW_Q_PHRASE) {
        zw_backup_apply(a, r);
        memory_cleanse(r->phrase_text, sizeof(r->phrase_text));
        zw_result_release(r);
        return true;
    }
    if (r->kind == ZW_Q_TOKENS || r->kind == ZW_Q_TOKEN_INDEX) {
        a->model_dirty |= zw_model_apply(&a->model, r);
        return true;
    }
    if (r->kind == ZW_Q_NODE_BLOCK || r->kind == ZW_Q_NODE_LOOKUP) {
        if (zw_node_blocks_apply(a->worker, &a->model, r, a->model.node_blocks_open)) {
            a->have_key = false;
            a->model_dirty = true;
        }
        return true;
    }
    if (r->kind == ZW_Q_NODE_SAMPLE) {
        if (zw_node_apply(a->worker, &a->model, r, a->screen == ZW_SCREEN_ADVANCED && !a->model.node_blocks_open)) {
            gui_ui_mark_node(a->ui, "node_chart");
            a->model_dirty = true;
        }
        return true;
    }
    return false;
}

static void zw_backup_queue(struct app *a, enum zw_phrase_op op, const char *params)
{
    a->phrase.pending = op;
    zw_worker_phrase(a->worker, &a->model, op, params);
    arm_watchdog(a);
    if (a->screen == ZW_SCREEN_BACKUP) zw_backup_redraw(a);
}

static void zw_backup_poll(struct app *a)
{
    struct zw_phrase_view *p = &a->phrase;
    if (!p->info_due || p->wait_balances || p->pending || !a->worker ||
        a->model.conn != ZW_CONN_ONLINE) return;
    p->info_due = false;
    p->probed = true;
    zw_backup_queue(a, ZW_PHRASE_INFO, NULL);
}

static void zw_backup_apply_info(struct app *a, struct zw_result *r)
{
    struct zw_phrase_view *p = &a->phrase;
    if (r->err != ZW_OK) {
        if (r->rpc.code == -32601) {
            if (a->model.phrase_supported) zw_backup_reset(a);
            p->info_due = false;
            p->probed = true;
        } else p->probed = false;
        return;
    }
    if (!r->phrase_available || strcmp(p->fingerprint, r->phrase_fingerprint)) {
        zw_backup_erase_words(a);
        p->success = false;
    }
    if (!strncmp(a->ui->pressed, "phrase.move.", 12)) a->ui->pressed[0] = 0;
    zw_copy(p->fingerprint, sizeof(p->fingerprint), r->phrase_fingerprint);
    p->verified = zw_backup_read_written(wallet_store_dir(a), p->fingerprint);
    p->available = r->phrase_available && !a->model.wallet.locked;
    json_free(&p->uncovered);
    p->uncovered = r->phrase_uncovered;
    json_init(&r->phrase_uncovered);
    zw_backup_coverage_update(p, a->model.rcv.fresh ? a->model.bal : NULL);
    a->model.phrase_supported = true;
    if (a->model.menu == ZW_MENU_PHRASE) set_screen(a, ZW_SCREEN_BACKUP);
    zw_backup_redraw(a);
}

static bool zw_backup_letters(const char *word, size_t n)
{
    return strspn(word, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == n;
}

static bool zw_backup_read_words(struct zw_phrase_view *p, const char *s)
{
    size_t n;
    for (size_t i = 0; i < ZW_BACKUP_WORDS; i++, s += n) {
        s = zw_backup_next_word(s, &n);
        if (!n || n >= sizeof(p->words[i]) || !zw_backup_letters(s, n)) return false;
        memcpy(p->words[i], s, n);
    }
    (void)zw_backup_next_word(s, &n);
    return n == 0;
}

static void zw_backup_apply_show(struct app *a, const struct zw_result *r)
{
    if (a->screen != ZW_SCREEN_BACKUP) return;
    struct zw_phrase_view *p = &a->phrase;
    if (r->err == ZW_OK && !strcmp(p->fingerprint, r->phrase_fingerprint) &&
        zw_backup_read_words(p, r->phrase_text)) return;
    zw_backup_erase_words(a);
    zw_copy(p->message, sizeof(p->message), "The recovery phrase could not be shown.");
}

static void zw_backup_apply_restore(struct app *a, const struct zw_result *r)
{
    struct zw_phrase_view *p = &a->phrase;
    zw_backup_erase_input(a);
    if (r->err == ZW_OK)
        snprintf(p->message, sizeof(p->message), "Restore finished: %zu address(es) with history found.", r->phrase_count);
    else zw_copy(p->message, sizeof(p->message), r->rpc.code == -8 ? "Invalid recovery phrase or checksum." :
                  r->rpc.code == -13 ? "Unlock the node's wallet before restoring." : "The node did not confirm the restore.");
    if (a->screen != ZW_SCREEN_BACKUP) show_msg(a, p->message);
    enqueue(a, ZW_Q_WALLET);
    enqueue(a, ZW_Q_BALANCES);
    p->wait_balances = p->info_due = true;
}

static void zw_backup_file_result(struct app *a, const struct zw_result *r)
{
    char *message = a->phrase.file_message;
    size_t cap = sizeof(a->phrase.file_message);
    const char *text = "The node did not confirm the backup.";
    if (r->err == ZW_OK) {
        text = r->phrase_op == ZW_BACKUP_MANAGED ? "Z23 saved a managed wallet backup." : "Wallet file backup saved.";
        if (r->phrase_text[0]) {
            snprintf(message, cap, "Wallet backup saved to %s", r->phrase_text);
            if (a->screen != ZW_SCREEN_BACKUP) show_msg(a, text);
            return;
        }
    } else if (r->rpc.code == -32601) text = "This node does not support saving a wallet file to that destination.";
    else if (r->rpc.code == -8) text = "The node rejected the filename or a backup with that name already exists.";
    else if (r->phrase_op == ZW_BACKUP_MANAGED && r->err == ZW_ERR_RPC)
        text = "Z23 could not save a managed backup. Check the node's wallet backup settings.";
    zw_copy(message, cap, text);
    if (a->screen != ZW_SCREEN_BACKUP) show_msg(a, text);
}

static bool zw_send_locked_dialog(const struct app *a)
{
    return a->screen == ZW_SCREEN_SEND && a->model.send &&
           !strcmp(a->model.send->dlg_body, zw_send_locked_message);
}

static void zw_lock_refresh(struct app *a)
{
    enqueue(a, ZW_Q_WALLET);
    if (a->model.profile == ZW_PROFILE_ZCLASSICD) enqueue(a, ZW_Q_INFO);
}

static void zw_lock_apply(struct app *a, const struct zw_result *r)
{
    zw_lock_refresh(a);
    a->phrase.info_due = true;
    if (r->err == ZW_OK) {
        set_menu(a, ZW_MENU_NONE);
        if (r->phrase_op == ZW_LOCK_UNLOCK && zw_send_locked_dialog(a)) send_action(a, "send.close");
    } else if (r->phrase_op == ZW_LOCK_NOW) show_msg(a, "Could not lock the wallet.");
    else a->model.lock_error = r->phrase_op == ZW_LOCK_UNLOCK ?
        "Could not unlock the wallet. Check your passphrase and try again." : "Could not encrypt the wallet.";
    zw_backup_redraw(a);
}

static void zw_backup_apply(struct app *a, struct zw_result *r)
{
    struct zw_phrase_view *p = &a->phrase;
    if (!a->model.phrase || r->generation != a->model.generation || r->phrase_op != p->pending) return;
    p->pending = ZW_PHRASE_IDLE;
    if (r->phrase_op == ZW_PHRASE_INFO) zw_backup_apply_info(a, r);
    else if (r->phrase_op == ZW_PHRASE_SHOW) zw_backup_apply_show(a, r);
    else if (r->phrase_op == ZW_PHRASE_RESTORE) zw_backup_apply_restore(a, r);
    else if (r->phrase_op >= ZW_BACKUP_FILE) zw_backup_file_result(a, r);
    else zw_lock_apply(a, r);
    if (a->screen == ZW_SCREEN_BACKUP || a->model.menu == ZW_MENU_PHRASE) zw_backup_redraw(a);
}

static void zw_backup_watch_result(struct app *a, const struct zw_result *r)
{
    if (!a->model.phrase || r->generation != a->model.generation) return;
    struct zw_phrase_view *p = &a->phrase;
    if (r->kind == ZW_Q_CHAIN && r->err == ZW_OK && !p->probed) p->info_due = true;
    if (r->kind == ZW_Q_BALANCES) p->wait_balances = false;
}

static bool apply_result_and_handover(struct app *a, struct zw_result *r)
{
    uint32_t generation = a->model.generation;
    uint16_t port = a->model.port;
    enum zw_profile profile = a->model.profile;
    char datadir[ZW_PATH];
    zw_copy(datadir, sizeof(datadir), a->model.datadir);
    if (r->generation == generation && r->datadir[0] && r->profile != ZW_PROFILE_AUTO &&
        zw_sse_set_datadir(a->sse, r->profile == ZW_PROFILE_Z23 ? r->datadir : NULL))
        sse_clear(a);
    zw_backup_watch_result(a, r);
    bool changed = publish_result_change(a, r);
    if (generation != a->model.generation || port != a->model.port || profile != a->model.profile ||
        strcmp(datadir, a->model.datadir)) {
        wallet_handover(a);
    }
    return changed;
}

static inline void resume_home_shield(struct app *a, enum zw_query kind, bool ok)
{
    enum shield_state st = a->shield_state;
    if (st != SHIELD_WAIT_LIST && st != SHIELD_WAIT_CREATE) return;
    if (st == SHIELD_WAIT_LIST && kind != ZW_Q_BALANCES && kind != ZW_Q_RECEIVE) return;
    if (st == SHIELD_WAIT_CREATE && kind != ZW_Q_CREATE_ADDRESS) return;
    a->shield_state = st == SHIELD_WAIT_CREATE ? SHIELD_DONE_CREATE : SHIELD_IDLE;
    if (ok) {
        home_shield(a, NULL);
        return;
    }
    a->shield_state = SHIELD_IDLE;
    show_lock_or(a, "Could not prepare shielding.");
}

static void drain_result(struct app *a, struct zw_result *r)
{
    if (drain_page_result(a, r)) return;
    int64_t before = a->model.chain.blocks;
    bool ok = r->err == ZW_OK;
    enum zw_query kind = r->kind;
    uint32_t generation = a->model.generation;
    bool current = r->generation == generation;
    if (!ok) zw_log("query %d failed: kind=%d code=%d", (int)kind, (int)r->err, r->rpc.code);
    bool changed = apply_result_and_handover(a, r);
    update_wallet_freshness(a, kind, current && generation == a->model.generation, ok, changed);
    if (current && generation == a->model.generation) resume_home_shield(a, kind, ok);
    if (!current || !ok) return;
    resume_payment_uri(a);
    if (kind == ZW_Q_CREATE_ADDRESS && r->additional_private) page_poll(a);
    if (kind == ZW_Q_ACTIVITY && a->model.act && a->model.act->partial)
        page_poll(a);
    record_successful_query(a, kind, before);
}

static void drain(struct app *a)
{
    struct zw_result *r = malloc(16 * sizeof(*r));
    if (!r) { zw_log("drain: out of memory"); return; }
    size_t n, total = 0;
    while ((n = zw_worker_drain(a->worker, r, 16)) > 0)
        for (size_t i = 0; i < n; i++, total++) drain_result(a, &r[i]);
    free(r);
    autoboot_warm(a);
    finish_export(a);
    if (total) { /* a result arrived: the watchdog restarts only if work is still queued */
        gui_window_timer_cancel(a->win, T_WATCHDOG);
        a->watchdog_armed = false;
        if (zw_worker_busy(a->worker)) arm_watchdog(a);
    }
    bool online = a->model.conn == ZW_CONN_ONLINE;
    if (online && !a->was_online) { /* came back: refetch everything */
        a->need_wallet = true;
        enqueue(a, ZW_Q_NET);
        enqueue(a, ZW_Q_INFO);
        enqueue(a, ZW_Q_WALLET);
        enqueue(a, ZW_Q_BALANCES);
        page_poll(a);
    }
    a->was_online = online;
    zw_backup_poll(a);
    if (total || !a->model.sse_serving)
        gui_window_timer_set(a->win, T_POLL, poll_delay_ms(a), false);
}

/* R9: the worker made no progress (no node call finished) for 6 s: a stuck worker or a lost
 * wake. A job of several calls, each with its own 5 s deadline, keeps making progress and
 * is left alone; the timer is re-armed for what remains of the window. */
static void watchdog_fired(struct app *a)
{
    a->watchdog_armed = false;
    if (!zw_worker_busy(a->worker)) return;
    uint32_t left = zw_watchdog_remaining_ms(zw_worker_stall_ms(a->worker), WATCHDOG_MS);
    if (left) {
        gui_window_timer_set(a->win, T_WATCHDOG, left, false);
        a->watchdog_armed = true;
        return;
    }
    char line[160];
    zw_watchdog_line(zw_worker_phase(a->worker), zw_worker_port(a->worker), line, sizeof(line));
    zw_log("%s", line);
    zw_model_watchdog(&a->model, zw_worker_port(a->worker));
    cancel_export(a);
    zw_worker_restart(a->worker);
    wallet_handover(a);
    enqueue_all(a);
    a->model_dirty = true;
}

static void show_timed_msg(struct app *a, const char *text, uint32_t ms)
{
    zw_status_message(&a->model, text);
    if (ms) gui_window_timer_set(a->win, T_MSG, ms, false);
    else gui_window_timer_cancel(a->win, T_MSG);
    a->model_dirty = true;
}

static void show_msg(struct app *a, const char *text)
{
    show_timed_msg(a, text, MSG_MS);
}

static void copy_text(struct app *a, const char *s, const char *msg)
{
    show_msg(a, gui_clipboard_set_text(a->win, s, strlen(s)) ? msg : "Couldn't copy. Try again.");
}

static void copy_receive_address(struct app *a)
{
    if (a->screen != ZW_SCREEN_RECEIVE) return;
    const char *address = zw_receive_address(&a->model);
    const char *shown = gui_ui_get(a->ui, "receive.address");
    if (address && shown && !strcmp(address, shown))
        copy_text(a, address, "Address copied to clipboard");
}

/* What a Send action or send result asks of the window. */
static void send_apply(struct app *a, const struct zw_send_out *out)
{
    if (out->dirty) a->model_dirty = true;
    if (out->msg_set) {
        show_timed_msg(a, out->msg, out->msg_ms);
        a->model.submitted = out->submitted;
        if (out->submitted.txid[0] && !zw_status_tx_current(&a->model)) zw_status_message(&a->model, "");
    }
    if (out->refresh) {
        a->need_wallet = true;
        enqueue(a, ZW_Q_WALLET);
        enqueue(a, ZW_Q_BALANCES);
        zw_q_activity_force();
    }
    if (out->dirty && !a->model.wallet.locked && zw_send_locked_dialog(a)) zw_lock_refresh(a);
    if (out->quit) a->running = false; /* "Close anyway" */
}

static void send_action(struct app *a, const char *name)
{
    struct zw_send_out out;
    struct zw_send_env env = send_env(a);
    a->model.now_s = env.now_s;
    zw_send_action(a->model.send, &env, name, &out);
    send_apply(a, &out);
}

static void send_wake(struct app *a)
{
    struct zw_send_out out = { .dirty = false };
    struct zw_send_env env = send_env(a);
    zw_send_wake(a->model.send, &env, &out);
    send_apply(a, &out);
}

static bool shield_snapshot(struct app *a)
{
    if (!a->model.rcv.fresh) {
        free(a->model.rcv.list);
        a->model.rcv.list = NULL;
        return false;
    }
    struct zw_balances *list = a->model.bal ? malloc(sizeof(*list)) : NULL;
    if (a->model.bal && !list) {
        free(a->model.rcv.list);
        a->model.rcv.list = NULL;
        return false;
    }
    if (list) *list = *a->model.bal;
    free(a->model.rcv.list);
    a->model.rcv.list = list;
    return list != NULL;
}

static bool start_create_address(struct app *a, bool additional)
{
    a->model.now_s = wall_s();
    if (!zw_worker_create_address(a->worker, &a->model, additional)) return false;
    if (a->model.rcv.transparent) a->model.rcv.transparent_address[0] = 0;
    a->model.rcv.creating = true;
    a->model.rcv.create_failed = false;
    a->model_dirty = true;
    return true;
}

static void home_shield_create(struct app *a, bool allow_create)
{
    a->model.rcv.transparent = false;
    a->model.now_s = wall_s();
    if (allow_create && zw_receive_can_create(&a->model) && start_create_address(a, false)) {
        a->shield_state = SHIELD_WAIT_CREATE;
        show_msg(a, "Creating a private address\xE2\x80\xA6");
        return;
    }
    show_lock_or(a, "Could not prepare shielding.");
}

static void open_shield_send(struct app *a, bool review)
{
    set_screen(a, ZW_SCREEN_SEND);
    if (!review || !a->win || !a->ui || !a->tree) return;
    a->have_key = false;
    render(a);
    send_action(a, "send.review");
}

static void home_shield(struct app *a, const char *issued)
{
    enum shield_state prev = a->shield_state;
    a->shield_state = SHIELD_IDLE;
    (void)shield_snapshot(a);
    struct zw_send_env env = send_env(a);
    enum zw_shield_choice c = zw_send_home_shield(a->model.send, &env, issued);
    if (c == ZW_SHIELD_CREATE && !issued && a->model.rcv.lookup_done &&
        zw_addr_check(a->model.rcv.listed_z) == ZW_AT_SAPLING &&
        (zw_receive_chain_index(&a->model) < 0 ||
         zw_receive_address_index(a->model.rcv.listed_z) == zw_receive_chain_index(&a->model)))
        c = zw_send_home_shield(a->model.send, &env, a->model.rcv.listed_z);
    if (c == ZW_SHIELD_READ || (c == ZW_SHIELD_CREATE && !a->model.rcv.lookup_done)) {
        a->shield_state = SHIELD_WAIT_LIST;
        if (c == ZW_SHIELD_READ) enqueue(a, ZW_Q_BALANCES);
        zw_q_receive_poll(a->worker, &a->model);
        show_msg(a, "Preparing shielding\xE2\x80\xA6");
        return;
    }
    switch (c) {
    case ZW_SHIELD_UNAVAILABLE: show_msg(a, "Sapling deposits are unavailable on Ironwood."); break;
    case ZW_SHIELD_WAIT: show_msg(a, "ZClassic is still getting ready. Try again in a moment."); break;
    case ZW_SHIELD_CREATE: home_shield_create(a, prev != SHIELD_DONE_CREATE); break;
    case ZW_SHIELD_BUSY: show_msg(a, "Finish or clear your current payment first."); break;
    default: open_shield_send(a, c == ZW_SHIELD_READY); break;
    }
}

static void close_node_views(struct app *a)
{
    const uint32_t batch = a->model.node_blocks.batch + 1;
    const uint32_t lookup_ticket = a->model.node_blocks.lookup_ticket + 1;
    a->model.node_blocks = (struct zw_node_blocks){.generation = a->model.generation, .batch = batch,
                                                  .lookup_ticket = lookup_ticket};
    a->model.node_chart_open = false;
    a->model.node_blocks_open = false;
    if (zw_worker_drop_node_reads(a->worker)) a->model.node_scan.waiting = false;
}

static void set_screen(struct app *a, size_t s)
{
    if (s >= ZW_SCREEN_COUNT || s == a->screen) return;
    if (!zw_optional_screen_available(&a->model, s)) return;
    if (s == ZW_SCREEN_ADVANCED && a->model.conn != ZW_CONN_ONLINE) { /* the rail check snaps back */
        show_msg(a, "Connect to a node to view Node stats.");
        return;
    }
    a->shield_state = SHIELD_IDLE;
    if (a->screen == ZW_SCREEN_ADVANCED) close_node_views(a);
    if (a->screen == ZW_SCREEN_SEND) zw_send_cancel_review(a->model.send, a->ui);
    if (a->screen == ZW_SCREEN_ACTIVITY) zw_activity_search_close(&a->model, a->ui);
    if (a->screen == ZW_SCREEN_BACKUP) zw_backup_leave(a);
    a->screen = s;
    a->model.menu = ZW_MENU_NONE;
    a->model_dirty = true;
    page_poll(a);
}

/* The close button while a payment is being sent or of unknown outcome:
 * the Send page asks first (a second close closes). */
static bool close_guarded(struct app *a)
{
    set_menu(a, ZW_MENU_NONE);
    zw_backup_reset(a);
    struct zw_send_env env = send_env(a);
    if (!zw_send_close_requested(a->model.send, &env)) return false;
    set_screen(a, ZW_SCREEN_SEND);
    a->model_dirty = true;
    return true;
}

static void refresh_now(struct app *a)
{
    if (a->phrase.pending >= ZW_PHRASE_RESTORE) return;
    zw_backup_leave(a);
    zw_worker_phrase_close(a->worker);
    a->phrase.pending = ZW_PHRASE_IDLE;
    a->phrase.info_due = true;
    a->phrase.wait_balances = true;
    cancel_export(a);
    a->model.generation++;
    a->shield_state = SHIELD_IDLE;
    if (a->model.faucet_pending) {
        a->model.faucet_pending = false;
        a->model.faucet_status[0] = 0;
        a->model_dirty = true;
    }
    a->model.av.search_grow_at = 0;
    zw_names_clear(&a->model);
    a->model_dirty |= a->model.tokens_enabled;
    zw_tokens_clear(&a->model);
    if (a->screen == ZW_SCREEN_NAMES) {
        a->have_key = false;
        a->model_dirty = true;
    }
    if (a->screen == ZW_SCREEN_ADVANCED) {
        bool blocks_open = a->model.node_blocks_open, chart_open = a->model.node_chart_open;
        close_node_views(a);
        a->model.node_blocks_open = blocks_open;
        a->model.node_chart_open = chart_open;
        a->model.node_history = (struct zw_node_history){0};
        a->model.node_scan = (struct zw_node_scan){0};
        a->have_key = false;
        a->model_dirty = true;
    }
    invalidate_spend_snapshot(a, true);
    enqueue_all(a);
}

static bool menu_locks(enum zw_menu menu)
{
    return menu == ZW_MENU_UNLOCK || menu == ZW_MENU_ENCRYPT;
}

static void set_menu(struct app *a, enum zw_menu m)
{
    if (menu_locks(a->model.menu)) zw_lock_clear(a);
    a->model.menu = a->model.menu == m ? ZW_MENU_NONE : m;
    a->model_dirty = true;
}

static void copy_details(struct app *a)
{
    char buf[ZW_TRIED_MAX * (ZW_PATH + 64) + 64];
    zw_connect_paths(&a->model, "-", buf, sizeof(buf));
    if (!buf[0]) zw_connect_text(&a->model, buf, sizeof(buf));
    copy_text(a, buf, "Copied to clipboard");
}

static void copy_row(struct app *a, int64_t row)
{
    char address[100];
    const char *text, *message;
    switch (a->screen) {
    case ZW_SCREEN_HOME:
        if (!zw_home_row_address(&a->model, row, address, sizeof(address))) return;
        text = address;
        message = "Address copied to clipboard";
        break;
    case ZW_SCREEN_ACTIVITY:
        text = zw_activity_row_txid(&a->model, row);
        message = "Transaction id copied to clipboard";
        break;
    case ZW_SCREEN_NAMES: {
        bool has_target = false;
        text = zw_name_row_text(&a->model, row, &has_target);
        message = has_target ? "Address copied to clipboard" : "Name copied to clipboard";
        break;
    }
    case ZW_SCREEN_TOKENS:
        text = zw_token_row_id(&a->model, row);
        message = "Token ID copied to clipboard";
        break;
    default: return;
    }
    if (text && *text) copy_text(a, text, message);
}

static bool dispatch_row(struct app *a, const struct gui_action *act)
{
    char addr[100];
    if (!strcmp(act->name, "home.balances.menu")) {
        if (!zw_home_row_address(&a->model, act->row, addr, sizeof(addr))) return true;
        a->model.menu = ZW_MENU_ROW;
        a->model.menu_row = act->row;
        a->model_dirty = true;
    } else if (!strcmp(act->name, "row.copy")) {
        if (zw_home_row_address(&a->model, a->model.menu_row, addr, sizeof(addr)))
            copy_text(a, addr, "Copied to clipboard");
        a->model.menu = ZW_MENU_NONE;
    } else if (!strcmp(act->name, "row.send") || !strcmp(act->name, "home.balances.open")) {
        int64_t row = !strcmp(act->name, "row.send") ? a->model.menu_row : act->row;
        a->model.menu = ZW_MENU_NONE;
        a->model_dirty = true;
        if (a->model.send && zw_home_row_address(&a->model, row, addr, sizeof(addr)))
            zw_send_prefill_from(a->model.send, addr); /* "Send from <address>" */
        set_screen(a, ZW_SCREEN_SEND);
    } else if ((a->screen == ZW_SCREEN_NAMES && !strcmp(act->name, "names.owned.open")) ||
               (a->screen == ZW_SCREEN_TOKENS && !strcmp(act->name, "wallet.tokens.open"))) {
        copy_row(a, act->row);
    } else {
        return false;
    }
    return true;
}

static bool dispatch_activity(struct app *a, const struct gui_action *act)
{
    if (a->screen == ZW_SCREEN_ACTIVITY && zw_activity_search_action(&a->model, a->ui, act->name)) {
        a->model_dirty = true;
        return true;
    }
    static struct zw_act_effect fx;
    memset(&fx, 0, sizeof(fx));
    if (!zw_activity_action(&a->model, act, &fx)) return false;
    if (fx.copy[0]) copy_text(a, fx.copy, fx.msg);
    else if (fx.msg[0]) show_msg(a, fx.msg);
    if (fx.open_send && !zw_addr_is_z(a->model.av.reply)) {
        show_msg(a, "The memo contains an invalid reply address.");
    } else if (fx.open_send) {
        struct zw_send_env env = send_env(a);
        set_screen(a, ZW_SCREEN_SEND);
        zw_send_sync(a->model.send, &env);
        if (!zw_send_activity_reply(a->model.send, &env))
            show_msg(a, "Finish the current Send action before starting a reply.");
    }
    if (fx.dirty) a->model_dirty = true;
    return true;
}

static void open_uri(struct app *a)
{
    set_menu(a, ZW_MENU_NONE);
    a->uri_bound = a->model.have_chain;
    a->uri_requested = !zw_send_uri_ready(&a->model);
    if (a->uri_requested) {
        show_msg(a, "The payment link editor will open when your wallet balances are available.");
        return;
    }
    struct zw_send_env env = send_env(a);
    if (zw_send_open_uri(a->model.send, &env)) {
        set_screen(a, ZW_SCREEN_SEND);
        if (a->launch_uri) {
            zw_send_seed(a->ui, "s_uri_edit", a->launch_uri, ZW_URI_INPUT_CAP);
            send_action(a, "send.uri.apply");
        }
        a->model_dirty = true;
    } else show_msg(a, "Finish the current Send action before opening a payment link.");
    a->launch_uri = NULL;
}

static void status_action(struct app *a, const char *name)
{
    if (a->model.menu != ZW_MENU_STATUS) return;
    set_menu(a, ZW_MENU_NONE);
    if (!strcmp(name, "status.refresh")) { refresh_now(a); return; }
    if (!zw_status_tx_current(&a->model)) return;
    const struct zw_submitted_tx *tx = &a->model.submitted;
    if (!strcmp(name, "status.copy")) {
        copy_text(a, tx->txid, "Transaction id copied to clipboard");
    } else if (!strcmp(name, "status.explorer")) {
        struct zw_send_env env = send_env(a);
        struct zw_send_out out = {0};
        zw_open_tx_explorer(tx->txid, !strcmp(tx->chain, "main"), &env, &out);
        send_apply(a, &out);
    }
}

static void toggle_custom_fees(struct app *a)
{
    struct zw_send *s = a->model.send;
    if ((a->model.menu != ZW_MENU_EDIT && a->model.menu != ZW_MENU_MORE) ||
        !a->model.owner_interactive || !s || s->dlg != ZW_DLG_NONE) return;
    set_menu(a, ZW_MENU_NONE);
    if (!zw_send_set_custom_fees(s, !s->form.explicit_fee)) {
        show_msg(a, "Could not save the custom fee preference.");
        return;
    }
    zw_send_reset_fee(s, a->ui);
    show_msg(a, s->form.explicit_fee ? "You can edit the network fee on Send." : "Default network fee restored.");
}

static void close_export(struct app *a)
{
    zw_export_close(&a->export_destination);
    zw_worker_stop(a->export_worker);
    a->export_worker = NULL;
    a->model.exporting = false;
    a->have_key = false;
    a->model_dirty = true;
}

static void cancel_export(struct app *a)
{
    if (!a->export_worker) return;
    close_export(a);
    show_msg(a, "Transaction export cancelled.");
}

static bool export_matches(const struct zw_model *m, const struct zw_result *r)
{
    return m->have_chain && !strcmp(m->chain.chain, r->chain.chain) && zw_result_same_endpoint(m, r);
}

static void finish_export(struct app *a)
{
    if (!a->export_worker) return;
    if (a->model.generation != a->export_generation || a->model.conn != ZW_CONN_ONLINE) {
        cancel_export(a);
        return;
    }
    struct zw_result r;
    if (!zw_worker_drain(a->export_worker, &r, 1)) return;
    if (r.err != ZW_OK || !r.act) show_msg(a, "Could not verify the full transaction history. No CSV was saved.");
    else if (!export_matches(&a->model, &r)) show_msg(a, "Wallet connection changed. Export cancelled.");
    else if (zw_export_publish(&a->export_destination, &a->model, r.act)) show_msg(a, "Transactions exported.");
    else show_msg(a, "Could not save the transaction export.");
    close_export(a);
    zw_result_release(&r);
}

static bool launch_export(struct app *a)
{
    /* Use the foreground wallet's explicit endpoint with a fresh read cache. */
    a->export_options = *a->o;
    a->export_options.export_history = true;
    a->export_options.profile = a->model.profile;
    a->export_options.public_testnet = zw_public_testnet(a->o);
    a->export_options.rpcport = a->model.port;
    zw_copy(a->export_options.datadir, sizeof(a->export_options.datadir), a->model.datadir);
    a->export_generation = a->model.generation;
    a->export_worker = zw_worker_start(a->win, &a->export_options);
    return a->export_worker && zw_worker_enqueue(a->export_worker, ZW_Q_ACTIVITY, a->export_generation);
}

static void start_export(struct app *a)
{
    if (!zw_model_can_export(&a->model)) return;
    set_menu(a, ZW_MENU_NONE);
    if (a->export_worker) { cancel_export(a); return; }
    render(a);
    enum zw_csv_selection picked = zw_export_csv_dialog(a->win, &a->export_destination);
    if (picked != ZW_CSV_SELECTED) {
        zw_export_close(&a->export_destination);
        show_msg(a, picked == ZW_CSV_ERROR ? "Could not select an export destination." : "Transaction export cancelled.");
    } else if (!launch_export(a)) {
        close_export(a);
        show_msg(a, "Could not start transaction export.");
    } else {
        a->model.exporting = true;
        show_msg(a, "Reading transaction history. Open More to cancel export.");
    }
}

static void open_send_ready(struct app *a)
{
    set_menu(a, ZW_MENU_NONE);
    set_screen(a, ZW_SCREEN_SEND);
    a->have_key = false;
    render(a);
}

static void open_address_book(struct app *a)
{
    open_send_ready(a);
    send_action(a, "send.book.1");
}

/* The input is bounded by ZW_PHRASE_CAP. Accept ASCII words and normalize
 * spacing and case before sending one JSON string to the node. */
static bool zw_backup_params(const char *s, char *out)
{
    *out++ = '[';
    *out++ = '"';
    size_t n;
    for (unsigned i = 0; i < ZW_BACKUP_WORDS; i++) {
        s = zw_backup_next_word(s, &n);
        if (!n || !zw_backup_letters(s, n)) return false;
        if (i) *out++ = ' ';
        for (size_t j = 0; j < n; j++) *out++ = (char)(*s++ | 32);
    }
    (void)zw_backup_next_word(s, &n);
    memcpy(out, "\"]", 3);
    return n == 0;
}

static void zw_backup_start_quiz(struct app *a)
{
    struct zw_phrase_view *p = &a->phrase;
    uint32_t rng = (uint32_t)zw_monotonic_ms();
    for (const char *s = p->fingerprint; *s; s++) rng = (rng ^ (uint8_t)*s) * 16777619u;
    uint8_t pool[ZW_BACKUP_WORDS];
    for (uint8_t i = 0; i < ZW_BACKUP_WORDS; i++) pool[i] = i;
    uint32_t selected = 0;
    for (unsigned i = 0; i < ZW_BACKUP_CHECKS; i++) {
        rng = rng * 1664525u + 1013904223u;
        unsigned j = (rng >> 8) % (ZW_BACKUP_WORDS - i);
        selected |= 1u << pool[j];
        pool[j] = pool[ZW_BACKUP_WORDS - 1 - i];
    }
    for (unsigned i = 0, j = 0; i < ZW_BACKUP_WORDS; i++)
        if (selected & (1u << i)) p->asked[j++] = (uint8_t)i;
    p->checking = true;
}

static bool zw_backup_word_matches(const char *input, const char *word)
{
    size_t n, extra;
    input = zw_backup_next_word(input, &n);
    (void)zw_backup_next_word(input + n, &extra);
    if (n != strlen(word) || extra) return false;
    for (size_t i = 0; i < n; i++)
        if ((input[i] | 32) != (word[i] | 32)) return false;
    return true;
}

static void zw_backup_check_quiz(struct app *a)
{
    struct zw_phrase_view *p = &a->phrase;
    for (size_t i = 0; i < ZW_BACKUP_CHECKS; i++) {
        if (zw_backup_word_matches(zw_backup_input(a, zw_backup_quiz_ids[i]), p->words[p->asked[i]])) continue;
        p->check_error = "That doesn't match. Look at your paper and try again.";
        return;
    }
    if (!zw_backup_save_written(wallet_store_dir(a), p->fingerprint)) {
        p->check_error = "The words matched, but the verification could not be saved. Try again.";
        return;
    }
    zw_backup_erase_words(a);
    p->verified = p->success = true;
}

static void zw_backup_move(struct app *a, const char *index)
{
    unsigned long i = strtoul(index, NULL, 10);
    const struct zw_backup_coverage *c = &a->phrase.coverage;
    if (!a->model.send || !a->model.rcv.fresh || i >= c->n) return;
    const struct zw_bal_row *row = zw_backup_balance(a->model.bal, c->addresses[i]);
    if (!row) return;
    zw_send_prefill_from(a->model.send, row->addr);
    set_screen(a, ZW_SCREEN_SEND);
}

static void zw_backup_restore(struct app *a)
{
    if (a->model.menu != ZW_MENU_RESTORE) return;
    set_menu(a, ZW_MENU_NONE);
    char params[ZW_PHRASE_CAP + 4];
    bool valid = zw_backup_params(zw_backup_input(a, ZW_PHRASE_INPUT), params);
    zw_backup_erase_input(a);
    if (valid) {
        zw_backup_erase_words(a);
        a->phrase.message[0] = 0;
        a->phrase.success = false;
        zw_backup_queue(a, ZW_PHRASE_RESTORE, params);
    } else zw_copy(a->phrase.message, sizeof(a->phrase.message), "Enter 24 words using letters and spaces.");
    memory_cleanse(params, sizeof(params));
}

static const char *zw_backup_leaf(const char *path)
{
    const char *leaf = path;
    for (const char *p = path; *p; p++)
        if (*p == '/' || *p == '\\') leaf = p + 1;
    const char *allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
    return *leaf && *leaf != '.' && *leaf != '-' && leaf[strspn(leaf, allowed)] == 0 ? leaf : NULL;
}

static bool zw_backup_file_submit(struct app *a, const char *path)
{
    const char *dest = a->model.profile == ZW_PROFILE_ZCLASSICD ? zw_backup_leaf(path) : path;
    if (!dest || !*dest) return false;
    char copy[ZW_PATH];
    zw_copy(copy, sizeof(copy), dest);
    const struct json_value item = {.type = JSON_STR, .val.s = copy};
    char params[ZW_PASS_PARAMS_CAP];
    params[0] = '[';
    size_t len = json_write(&item, params + 1, sizeof(params) - 2);
    if (!len || len + 2 >= sizeof(params)) return false;
    params[1 + len] = ']';
    params[2 + len] = 0;
    zw_copy(a->phrase.file_message, sizeof(a->phrase.file_message), "Creating wallet backup...");
    zw_backup_queue(a, ZW_BACKUP_FILE, params);
    return true;
}

static void zw_backup_choose_file(struct app *a)
{
    zw_backup_leave(a);
    render(a);
    if (a->phrase.pending || a->screen != ZW_SCREEN_BACKUP ||
        !a->model.owner_interactive || !zw_backup_file_available(&a->model)) return;
    char path[ZW_PATH];
    enum zw_csv_selection picked = zw_backup_file_dialog(a->win, path);
    const char *error = NULL;
    if (picked == ZW_CSV_ERROR) error = "Could not open a wallet backup destination.";
    if (picked == ZW_CSV_SELECTED && !zw_backup_file_submit(a, path))
        error = "Use a backup filename with letters, digits, periods, underscores or hyphens.";
    if (error) zw_copy(a->phrase.file_message, sizeof(a->phrase.file_message), error);
}

static bool zw_backup_file_action(struct app *a, const char *name)
{
    bool managed = !strcmp(name, "managed");
    if (!managed && strcmp(name, "file")) return false;
    if (a->phrase.pending || !zw_backup_file_available(&a->model)) return true;
    if (!managed) zw_backup_choose_file(a);
    else if (a->model.profile == ZW_PROFILE_Z23) {
        zw_copy(a->phrase.file_message, sizeof(a->phrase.file_message), "Creating managed backup...");
        zw_backup_queue(a, ZW_BACKUP_MANAGED, NULL);
    }
    zw_backup_redraw(a);
    return true;
}

static bool zw_backup_quiz_action(struct app *a, const char *name)
{
    struct zw_phrase_view *p = &a->phrase;
    if (!strcmp(name, "quiz") && !p->verified && p->words[0][0]) zw_backup_start_quiz(a);
    else if (!strcmp(name, "back") && p->checking) zw_backup_clear_quiz(a);
    else if (!strcmp(name, "check") && p->checking) zw_backup_check_quiz(a);
    else return false;
    return true;
}

static void zw_backup_page_action(struct app *a, const char *name)
{
    struct zw_phrase_view *p = &a->phrase;
    if (!strcmp(name, "hide")) zw_backup_erase_words(a);
    else if (!strncmp(name, "move.", 5)) zw_backup_move(a, name + 5);
    else if (p->pending) return;
    else if (!strcmp(name, "show") && p->available && !a->model.wallet.locked) {
        p->message[0] = 0;
        zw_backup_queue(a, ZW_PHRASE_SHOW, NULL);
    } else if (zw_backup_quiz_action(a, name)) {
    } else if (!strcmp(name, "restore") && p->restore_words == ZW_BACKUP_WORDS) set_menu(a, ZW_MENU_RESTORE);
    else if (!strcmp(name, "confirm")) zw_backup_restore(a);
    zw_backup_redraw(a);
}

static bool zw_backup_action(struct app *a, const char *name)
{
    if (!strcmp(name, "menu.phrase")) {
        if (!a->model.phrase_supported) set_menu(a, ZW_MENU_PHRASE);
        else if (a->screen != ZW_SCREEN_BACKUP) set_screen(a, ZW_SCREEN_BACKUP);
        else set_menu(a, ZW_MENU_NONE);
        return true;
    }
    if (strncmp(name, "phrase.", 7)) return false;
    if (a->screen != ZW_SCREEN_BACKUP || zw_backup_file_action(a, name + 7) ||
        !a->model.phrase_supported) return true;
    zw_backup_page_action(a, name + 7);
    return true;
}

static void zw_lock_start(struct app *a, enum zw_phrase_op op, const char *pass)
{
    if (op != ZW_LOCK_UNLOCK) zw_backup_leave(a);
    zw_worker_phrase_close(a->worker);
    a->model.lock_error = NULL;
    zw_backup_queue(a, op, pass);
}

static void zw_lock_submit(struct app *a)
{
    static const char *const tails[] = {",300]", ",900]", ",3600]"};
    bool encrypt = a->model.menu == ZW_MENU_ENCRYPT;
    enum zw_phrase_op op = encrypt ? ZW_LOCK_ENCRYPT : ZW_LOCK_UNLOCK;
    const struct gui_input_state *input = gui_ui_input_find(a->ui, ZW_PASS_INPUT, false, 0);
    char params[ZW_PASS_PARAMS_CAP];
    size_t len = 0;
    if (op != zw_lock_operation(&a->model))
        a->model.lock_error = "Wallet state changed. Reopen the dialog.";
    else if (!input || !input->len) a->model.lock_error = "Enter your passphrase.";
    else if (encrypt && strcmp(input->buf, zw_backup_input(a, ZW_PASS_CONFIRM)))
        a->model.lock_error = "The passphrases do not match.";
    else {
        const struct json_value pass = {.type = JSON_STR, .val.s = input->buf};
        params[0] = '[';
        len = json_write(&pass, params + 1, sizeof(params) - 1);
    }
    zw_lock_clear(a);
    if (len && len <= 6 * ZW_PASS_CAP + 2) {
        zw_copy(params + 1 + len, sizeof(params) - 1 - len, encrypt ? "]" : tails[a->model.lock_timeout]);
        zw_lock_start(a, op, params);
    } else if (len) a->model.lock_error = "Could not encode the passphrase.";
    memory_cleanse(params, sizeof(params));
    zw_backup_redraw(a);
}

static void zw_lock_dialog_action(struct app *a, const char *name)
{
    if (!strcmp(name, "lock.cancel")) set_menu(a, ZW_MENU_NONE);
    else if (!strcmp(name, "lock.submit")) zw_lock_submit(a);
    else if (name[5] >= '0' && name[5] <= '2' && !name[6]) {
        a->model.lock_timeout = (unsigned)(name[5] - '0');
        zw_backup_redraw(a);
    }
}

static void zw_lock_action(struct app *a, const char *name)
{
    struct zw_model *m = &a->model;
    if (a->phrase.pending >= ZW_PHRASE_RESTORE) return;
    if (menu_locks(m->menu)) {
        zw_lock_dialog_action(a, name);
        return;
    }
    enum zw_phrase_op op = zw_lock_operation(m);
    if (!op || strcmp(name, zw_lock_actions[op - ZW_LOCK_NOW])) return;
    if (op == ZW_LOCK_NOW) {
        set_menu(a, ZW_MENU_NONE);
        zw_lock_start(a, ZW_LOCK_NOW, "[]");
    } else {
        m->lock_timeout = 0;
        m->lock_error = NULL;
        set_menu(a, op == ZW_LOCK_UNLOCK ? ZW_MENU_UNLOCK : ZW_MENU_ENCRYPT);
    }
}

static int book_slot(const char *name, const char *prefix)
{
    size_t n = strlen(prefix);
    if (strncmp(name, prefix, n) || name[n] < '0' || name[n] > '7' || name[n + 1]) return -1;
    return (int)(name[n] - '0');
}

static bool book_row_ok(const struct zw_model *m, int slot)
{
    return slot >= 0 && m->bal && (size_t)slot < m->bal->n && m->bal->rows[slot].addr[0];
}

static void book_copy(struct app *a, int slot)
{
    if (!book_row_ok(&a->model, slot)) return;
    copy_text(a, a->model.bal->rows[slot].addr, "Address copied to clipboard");
}

static void book_fill_send(struct app *a, const char *addr)
{
    struct zw_send_env env;
    if (!a->model.send) return;
    open_send_ready(a);
    env = send_env(a);
    zw_send_sync(a->model.send, &env);
    gui_ui_input_set(a->ui, zw_send_addr_ids[0], addr);
    zw_copy(a->model.send->form.to[0].addr, sizeof(a->model.send->form.to[0].addr), addr);
}

static void book_action(struct app *a, const char *name)
{
    int slot;
    if (!strcmp(name, "book.open")) { set_menu(a, ZW_MENU_BOOK); return; }
    slot = book_slot(name, "book.copy.");
    if (slot >= 0) { book_copy(a, slot); return; }
    slot = book_slot(name, "book.send.");
    if (slot >= 0 && book_row_ok(&a->model, slot)) book_fill_send(a, a->model.bal->rows[slot].addr);
}

static bool dispatch_menu(struct app *a, const char *name)
{
    if (!strncmp(name, "book.", 5)) { book_action(a, name); return true; }
    if (!strcmp(name, "menu.more")) {
        set_menu(a, ZW_MENU_MORE);
        return true;
    }
    int top = zw_choice(name, zw_top_menu_actions, 3);
    if (top >= 0) {
        set_menu(a, (enum zw_menu)(ZW_MENU_FILE + top));
        return true;
    }
    enum { FEES, SHORTCUTS, CLOSE, EMPTY, URI, EXIT, ABOUT, ABOUT_CLOSE, BOOK };
    static const char *const actions[] = {
        [FEES] = "menu.customfees", [SHORTCUTS] = "help.shortcuts",
        [CLOSE] = "menu.close", [EMPTY] = "menu.none", [URI] = "menu.uri", [EXIT] = "app.exit",
        [ABOUT] = "help.about", [ABOUT_CLOSE] = "about.close", [BOOK] = "menu.book",
    };
    switch (zw_choice(name, actions, sizeof(actions) / sizeof(*actions))) {
    case FEES: toggle_custom_fees(a); break;
    case SHORTCUTS: set_menu(a, ZW_MENU_SHORTCUTS); break;
    case CLOSE: case EMPTY: set_menu(a, ZW_MENU_NONE); break;
    case URI: open_uri(a); break;
    case EXIT: a->running = close_guarded(a); break;
    case ABOUT: a->model.about_open = true; set_menu(a, ZW_MENU_NONE); break;
    case ABOUT_CLOSE: a->model.about_open = false; a->model_dirty = true; break;
    case BOOK: open_address_book(a); break;
    default:
        if (strncmp(name, "status.", 7)) return zw_backup_action(a, name);
        status_action(a, name);
        break;
    }
    return true;
}

static inline bool connection_from_card(const struct app *a, const char *action)
{
    if (gui_tree_find(a->tree, "c_local") >= 0 && !strcmp(action, "connection.local")) return true;
    if (gui_tree_find(a->tree, "c_return") < 0) return false;
    return !strcmp(action, "connection.switch") || !strcmp(action, "connection.return");
}

static inline void toggle_testnet_connection(struct app *a)
{
    bool on_testnet = zw_profile_testnet(a->model.requested) ||
                      zw_ironwood_network_name(&a->model) || zw_test_coin_units(&a->model);
    const struct zw_options *launch = a->connections->launch;
    if (!on_testnet) {
        enum zw_connection_choice iw = launch->profile == ZW_PROFILE_RELEASE2
            ? ZW_CONNECTION_LAUNCH : ZW_CONNECTION_ALTERNATE;
        (void)switch_connection(a, iw);
        return;
    }
    bool launch_mainnet = !zw_profile_testnet(launch->profile) && !launch->public_testnet &&
                          a->model.connection_choice != ZW_CONNECTION_LAUNCH;
    enum zw_connection_choice back = launch_mainnet ? ZW_CONNECTION_LAUNCH : ZW_CONNECTION_MAINNET;
    (void)switch_connection(a, back);
}

static void choose_connection(struct app *a, const char *action)
{
    if (!strcmp(action, "connection.toggle")) {
        toggle_testnet_connection(a);
        return;
    }
    if (a->model.menu != ZW_MENU_CONNECTION && !connection_from_card(a, action)) return;
    static const char *const actions[] = {
        [ZW_CONNECTION_LOCAL_ZCLASSICD] = "connection.local", [ZW_CONNECTION_PUBLIC_TESTNET] = "connection.testnet",
        [ZW_CONNECTION_LAUNCH] = "connection.return", [ZW_CONNECTION_ALTERNATE] = "connection.switch",
    };
    int choice = zw_choice(action, actions, sizeof(actions) / sizeof(*actions));
    if (choice == ZW_CONNECTION_ALTERNATE && a->model.connection_choice == ZW_CONNECTION_ALTERNATE)
        choice = ZW_CONNECTION_LAUNCH;
    if (choice >= 0) (void)switch_connection(a, (enum zw_connection_choice)choice);
}

static void home_action(struct app *a, const char *name)
{
    if (!strcmp(name, "home.receive")) set_screen(a, ZW_SCREEN_RECEIVE);
    else if (!strcmp(name, "home.send")) set_screen(a, ZW_SCREEN_SEND);
    else if (!strcmp(name, "home.faucet")) {
        if (a->model.faucet_pending || !zw_worker_faucet(a->worker, &a->model)) return;
        a->model.faucet_pending = true;
        a->faucet_start_total = a->model.have_wallet ? a->model.wallet.total : -1;
        zw_copy(a->model.faucet_status, sizeof(a->model.faucet_status), "Requesting test ZCT\xE2\x80\xA6");
        show_msg(a, "Requesting 1 free test ZCT from public faucet\xE2\x80\xA6");
        a->model_dirty = true;
    }
    else if (!strcmp(name, "home.shield")) home_shield(a, NULL);
    else zw_log("unhandled action %s", name);
}

static bool receive_switch_ready(const struct app *a, bool transparent)
{
    const char *tab = transparent ? "r_tab_transparent" : "r_tab_private";
    return gui_tree_find(a->tree, tab) >= 0 || gui_tree_find(a->tree, "r_kind") >= 0;
}

static void receive_mode(struct app *a, bool transparent)
{
    if (!receive_switch_ready(a, transparent) || a->model.rcv.creating) return;
    if (transparent && !zw_receive_can_issue(&a->model)) {
        show_lock_or(a, "Connect to your node first.");
        return;
    }
    a->model.rcv.transparent = transparent;
    a->model.rcv.create_failed = false;
    a->model.rcv.revision++;
    a->model_dirty = true;
}

static void create_receive_address(struct app *a, const char *name)
{
    bool additional = !strcmp(name, "receive.add_private");
    if (additional) {
        const char *address = zw_receive_address(&a->model);
        const char *shown = gui_ui_get(a->ui, "receive.address");
        if (!address || !shown || strcmp(address, shown) ||
            gui_tree_find(a->tree, "r_add_private") < 0) return;
    } else if (strcmp(name, a->model.rcv.transparent ? "receive.create_public" : "receive.create") ||
               gui_tree_find(a->tree, "r_create") < 0) return;
    (void)start_create_address(a, additional);
}

static void receive_action(struct app *a, const struct gui_action *action)
{
    const char *name = action->name;
    if (a->screen != ZW_SCREEN_RECEIVE) return;
    if (!strcmp(name, "receive.copy")) { copy_receive_address(a); return; }
    if (a->receive_generation != a->model.generation) return;
    if (!strcmp(name, "receive.copy_request")) {
        if (a->model.rcv.request_ready && zw_receive_request_publish(&a->model, a->ui))
            copy_text(a, gui_ui_get(a->ui, "receive.qr"), "Payment request copied to clipboard");
        return;
    }
    if (!strcmp(name, "receive.clear_request")) {
        zw_receive_request_clear(a->ui);
        sync_receive_request(a);
        return;
    }
    if (!strcmp(name, "receive.transparent") || !strcmp(name, "receive.private")) {
        receive_mode(a, !strcmp(name, "receive.transparent"));
        return;
    }
    if (zw_receive_inventory_action(&a->model, a->ui, action)) { a->model_dirty = true; return; }
    create_receive_address(a, name);
}

static void block_action(struct app *a, const char *name)
{
    if (a->screen != ZW_SCREEN_ADVANCED || a->model.conn != ZW_CONN_ONLINE) return;
    if (!strcmp(name, "block.open") || !strcmp(name, "block.back")) {
        close_node_views(a);
        a->model.node_blocks_open = !strcmp(name, "block.open");
        page_poll(a);
    } else if (a->model.node_blocks_open && !strcmp(name, "block.lookup")) {
        char text[100] = "";
        if (gui_ui_input_text(a->ui, "node_lookup", text, sizeof(text)))
            zw_node_lookup(a->worker, &a->model, text);
    } else if (a->model.node_blocks_open) {
        const char *hash = zw_node_block_copy(&a->model, a->ui, name);
        if (hash) copy_text(a, hash, "Copied to clipboard");
    }
    a->have_key = false;
    a->model_dirty = true;
}

static void chart_action(struct app *a, const char *name)
{
    if (a->screen != ZW_SCREEN_ADVANCED || a->model.conn != ZW_CONN_ONLINE) return;
    if (!strcmp(name, "node.chart.sample")) {
        struct zw_node_history *h = &a->model.node_history;
        h->selected = h->selected <= 1 ? h->count : h->selected - 1;
        gui_ui_mark_node(a->ui, "node_chart");
    } else {
        a->model.node_chart_open = !strcmp(name, "node.chart.open");
    }
    a->model_dirty = true;
}

static bool dispatch_node(struct app *a, const struct gui_action *act)
{
    if (!strncmp(act->name, "block.", 6)) block_action(a, act->name);
    else if (!strncmp(act->name, "node.chart.", 11)) chart_action(a, act->name);
    else if (!strcmp(act->name, "node.copy")) {
        char buf[1200];
        zw_diagnostics(&a->model, buf, sizeof(buf));
        copy_text(a, buf, "Copied to clipboard");
    } else return false;
    return true;
}

static void dispatch_nav(struct app *a, const char *name)
{
    if (a->model.menu == ZW_MENU_BOOK) set_menu(a, ZW_MENU_NONE);
    set_screen(a, zw_screen_by_name(name + 4));
}

static void dispatch(struct app *a, const struct gui_action *act)
{
    if (!strncmp(act->name, "lock.", 5)) { zw_lock_action(a, act->name); return; }
    if (dispatch_node(a, act)) return;
    if (!strcmp(act->name, "connection.open")) set_menu(a, ZW_MENU_CONNECTION);
    else if (!strncmp(act->name, "connection.", 11)) choose_connection(a, act->name);
    else if (!strncmp(act->name, "nav.", 4)) dispatch_nav(a, act->name);
    else if (!strncmp(act->name, "send.", 5)) send_action(a, act->name);
    else if (!strcmp(act->name, "menu.export")) start_export(a);
    else if (dispatch_menu(a, act->name) || dispatch_row(a, act) || dispatch_activity(a, act)) return;
    else if (!strncmp(act->name, "receive.", 8)) receive_action(a, act);
    else if (!strncmp(act->name, "home.", 5)) home_action(a, act->name);
    else if (!strcmp(act->name, "connect.retry")) {
        autoboot_rearm(a);
        zw_worker_reset_auth(a->worker);
        a->model.fail_count = 0;
        refresh_now(a);
    } else if (!strcmp(act->name, "connect.copy")) copy_details(a);
    else zw_log("unhandled action %s", act->name);
}

static void write_shot(struct app *a, const char *path)
{
    render(a);
    struct gui_cpu_frame f;
    if (!gui_cpu_acquire(a->win, &f) || !gui_frame_write_png(&f, path)) {
        zw_log("could not write screenshot %s", path);
        a->exit_code = 4;
        return;
    }
    uint8_t h[32];
    char prefix[17];
    gui_frame_sha3(&f, h);
    zcl_hex_encode(h, 8, prefix);
    zw_log("shot %s %dx%d sha3=%s", path, f.width, f.height, prefix);
}

static bool modal_open(const struct app *a)
{
    if (a->model.about_open || a->model.menu == ZW_MENU_CONNECTION || a->model.menu == ZW_MENU_SHORTCUTS ||
        a->model.menu >= ZW_MENU_PHRASE)
        return true;
    if (a->screen == ZW_SCREEN_ACTIVITY && a->model.av.dialog != ZW_ACT_DLG_NONE) return true;
    return a->screen == ZW_SCREEN_SEND && a->model.send && zw_send_dialog_title(a->model.send)[0] != 0;
}

static bool step_top_menu(struct app *a, bool right)
{
    static_assert(ZW_MENU_EDIT == ZW_MENU_FILE + 1 && ZW_MENU_HELP == ZW_MENU_FILE + 2);
    static_assert(ZW_MENU_MORE > ZW_MENU_HELP && ZW_MENU_MORE < ZW_MENU_PHRASE && ZW_MENU_MORE < ZW_MENU_UNLOCK);
    static_assert(ZW_MENU_BOOK > ZW_MENU_ENCRYPT && ZW_MENU_BOOK < 16);
    unsigned index = (unsigned)a->model.menu - ZW_MENU_FILE;
    if (index >= 3) return false;
    set_menu(a, (enum zw_menu)(ZW_MENU_FILE + (index + (right ? 1 : 2)) % 3));
    return true;
}

static bool menubar_switch_click(struct app *a, const struct gui_event *ev)
{
    if (ev->type != GUI_EV_MOUSE_BUTTON || ev->button.button != 1 || !ev->button.down) return false;
    if ((unsigned)a->model.menu - ZW_MENU_FILE >= 3)
        return false;
    for (unsigned i = 0; i < 3; i++) {
        int at = gui_tree_find(a->tree, zw_top_menu_ids[i]);
        if (at >= 0 && gui_rect_contains(a->tree->nodes[at].frame, ev->button.x, ev->button.y)) {
            set_menu(a, (enum zw_menu)(ZW_MENU_FILE + i));
            return true;
        }
    }
    return false;
}

static bool menu_key(struct app *a, const struct gui_event *ev)
{
    enum gui_key k = ev->key.key;
    if ((k == GUI_KEY_LEFT || k == GUI_KEY_RIGHT) && step_top_menu(a, k == GUI_KEY_RIGHT)) return true;
    if (!(ev->mods & GUI_MOD_ALT)) return false;
    switch (k) {
    case GUI_KEY_F: set_menu(a, ZW_MENU_FILE); return true;
    case GUI_KEY_E: set_menu(a, ZW_MENU_EDIT); return true;
    case GUI_KEY_H: set_menu(a, ZW_MENU_HELP); return true;
    default: return false;
    }
}

/* Selectable labels (the private balance, an address, a path) copy through the
 * GUI after this handler returns false. Confirm them here so the status bar
 * matches a table copy. */
static bool copy_selectable(struct app *a)
{
    int at = gui_tree_find(a->tree, a->ui->focus);
    if (at < 0) return false;
    const struct gui_node *n = &a->tree->nodes[at];
    if (n->kind != GUI_TEXT || (n->flags & GUI_F_SELECTABLE) == 0) return false;
    const char *text = n->bind[0] ? gui_ui_get(a->ui, n->bind) : gui_tree_text(a->tree, n);
    if (!text || !text[0]) return false;
    copy_text(a, text, !strcmp(n->id, "h_hero_amount") ? "Balance copied to clipboard"
                                                       : "Copied to clipboard");
    return true;
}

static bool copy_key(struct app *a, uint32_t mods)
{
    if (mods == (GUI_MOD_CTRL | GUI_MOD_SHIFT) && a->screen == ZW_SCREEN_RECEIVE) {
        copy_receive_address(a);
        return true;
    }
    static const char *const table_ids[ZW_SCREEN_COUNT] = {
        [ZW_SCREEN_HOME] = "h_balances", [ZW_SCREEN_ACTIVITY] = "a_table",
        [ZW_SCREEN_NAMES] = "names_table", [ZW_SCREEN_TOKENS] = "tokens_table",
    };
    if (mods != GUI_MOD_CTRL || a->screen >= ZW_SCREEN_COUNT) return false;
    if (copy_selectable(a)) return true;
    const char *id = table_ids[a->screen];
    if (!id || strcmp(id, a->ui->focus)) return false;
    const struct gui_table_state *table = gui_ui_table_find(a->ui, id);
    if (table) copy_row(a, table->selected);
    return true;
}

static void open_block_lookup(struct app *a)
{
    set_screen(a, ZW_SCREEN_ADVANCED);
    if (a->screen != ZW_SCREEN_ADVANCED || a->model.conn != ZW_CONN_ONLINE) return;
    set_menu(a, ZW_MENU_NONE);
    if (!a->model.node_blocks_open) block_action(a, "block.open");
    gui_ui_focus(a->ui, "node_lookup");
}

static bool shortcut_key(struct app *a, const struct gui_event *ev)
{
    enum gui_key k = ev->key.key;
    if (k != GUI_KEY_C && ev->mods != (k == GUI_KEY_F1 ? 0u : GUI_MOD_CTRL)) return false;
    int at = gui_tree_find(a->tree, a->ui->focus);
    if (at >= 0 && a->tree->nodes[at].kind == GUI_INPUT) return false;
    switch (k) {
    case GUI_KEY_F1: set_menu(a, ZW_MENU_SHORTCUTS); return true;
    case GUI_KEY_C: return copy_key(a, ev->mods);
    case GUI_KEY_E:
        if (!ev->key.repeat && !a->model.exporting) start_export(a);
        return true;
    case GUI_KEY_L: open_block_lookup(a); return true;
    default: return false;
    }
}

static bool lookup_enter(const struct app *a, const struct gui_event *ev)
{
    return a->model.node_blocks_open && a->model.menu == ZW_MENU_NONE &&
           !ev->mods && ev->key.key == GUI_KEY_ENTER && !strcmp(a->ui->focus, "node_lookup");
}

/* Keep clipboard scratch for sensitive fields inside the Backup page and wipe
 * it after use. Treat pasted line breaks and tabs as word separators. */
static void zw_backup_paste(struct app *a)
{
    const char *id = a->ui->focus;
    int at = gui_tree_find(a->tree, id);
    struct gui_input_state *in = at >= 0 && a->tree->nodes[at].kind == GUI_INPUT
        ? gui_ui_input_find(a->ui, id, true, (size_t)a->tree->nodes[at].max_bytes) : NULL;
    if (!in || in->cap >= ZW_PHRASE_CAP) return;
    char clip[ZW_PHRASE_CAP + 4], text[ZW_PHRASE_CAP];
    size_t n = gui_clipboard_get_text(a->win, clip, sizeof(clip));
    size_t lo = in->caret < in->anchor ? in->caret : in->anchor;
    size_t hi = in->caret > in->anchor ? in->caret : in->anchor;
    size_t word_bytes = strspn(clip, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ \t\r\n\v\f");
    if (n && n == word_bytes && in->len - (hi - lo) + n <= in->cap) {
        memcpy(text, in->buf, lo);
        for (size_t i = 0; i < n; i++) text[lo + i] = clip[i] < ' ' ? ' ' : clip[i];
        memcpy(text + lo + n, in->buf + hi, in->len - hi + 1);
        gui_ui_input_set(a->ui, id, text);
    } else if (n) gui_ui_toast(a->ui, "Paste words separated by spaces.", 3000);
    memory_cleanse(text, sizeof(text));
    memory_cleanse(clip, sizeof(clip));
}

static bool zw_backup_key(struct app *a, const struct gui_event *ev)
{
    if (a->screen != ZW_SCREEN_BACKUP || a->model.menu >= ZW_MENU_UNLOCK) return false;
    if (ev->key.key == GUI_KEY_ESCAPE) {
        zw_backup_leave(a);
        set_menu(a, ZW_MENU_NONE);
        zw_backup_poll(a);
        return true;
    }
    if (a->model.menu != ZW_MENU_NONE || ev->key.key != GUI_KEY_V || !(ev->mods & GUI_MOD_CTRL)) return false;
    if (!strcmp(a->ui->focus, ZW_PHRASE_INPUT)) {
        if (a->phrase.pending != ZW_PHRASE_RESTORE) zw_backup_paste(a);
        return true;
    }
    for (size_t i = 0; a->phrase.checking && i < ZW_BACKUP_CHECKS; i++) {
        if (strcmp(a->ui->focus, zw_backup_quiz_ids[i])) continue;
        zw_backup_paste(a);
        return true;
    }
    return false;
}

static bool escape_subview(struct app *a, enum gui_key k)
{
    if (k != GUI_KEY_ESCAPE) return false;
    if (a->screen == ZW_SCREEN_RECEIVE && a->model.rcv.choosing) {
        a->model.rcv.choosing = false;
        a->model.rcv.revision++;
    } else if (a->screen == ZW_SCREEN_ADVANCED && (a->model.node_blocks_open || a->model.node_chart_open)) {
        close_node_views(a);
        a->have_key = false;
    } else {
        return false;
    }
    a->model_dirty = true;
    return true;
}

static void nav_key(struct app *a, const struct gui_event *ev)
{
    enum gui_key k = ev->key.key;
    if (k == GUI_KEY_F5 || ((ev->mods & GUI_MOD_CTRL) && k == GUI_KEY_R)) refresh_now(a);
    else if ((ev->mods & GUI_MOD_CTRL) && k >= GUI_KEY_1 && k < GUI_KEY_1 + ZW_SCREEN_COUNT)
        set_screen(a, (size_t)(k - GUI_KEY_1));
}

static bool on_key(struct app *a, const struct gui_event *ev)
{
    if (!ev->key.down) return false;
    if (zw_backup_key(a, ev)) return true;
    if (modal_open(a)) return false;
    if (lookup_enter(a, ev)) {
        block_action(a, "block.lookup");
        return true;
    }
    if (a->screen == ZW_SCREEN_ACTIVITY && zw_activity_search_key(&a->model, a->ui, ev)) {
        a->model_dirty = true;
        return true;
    }
    if (escape_subview(a, ev->key.key)) return true;
    if (menu_key(a, ev)) return false;
    if (shortcut_key(a, ev)) return true;
    nav_key(a, ev);
    return false;
}

static void on_timer(struct app *a, uint32_t id)
{
    switch (id) {
    case T_POLL: poll_tick(a); break;
    case T_BLINK: gui_ui_blink(a->ui); break;
    case T_MSG: zw_status_message(&a->model, ""); a->model_dirty = true; break;
    case T_WATCHDOG: watchdog_fired(a); break;
    case T_TOAST: gui_ui_tick(a->ui); break;
    case T_SHOT:
        write_shot(a, a->o->shot);
        if (a->o->exit_after_shot || a->exit_code) a->running = false;
        break;
    case T_QA:
        gui_ui_mark_rect(a->ui, (struct gui_rect){ 0, 0, a->ui->w, a->ui->h });
        if (a->frames >= a->o->qa_frames) a->running = false;
        break;
    case T_BENCH:
        if (a->o->bench[0]) zw_bench_write(a->o->bench, &a->bench);
        break;
    default: break;
    }
}

static void handle_event(struct app *a, const struct gui_event *ev)
{
    struct gui_action act;
    switch (ev->type) {
    case GUI_EV_CLOSE:
        a->running = close_guarded(a);
        return;
    case GUI_EV_TIMER: on_timer(a, ev->timer.id); return;
    case GUI_EV_WAKE: drain(a); send_wake(a); return;
    case GUI_EV_KEY:
        if (on_key(a, ev)) return;
        break;
    default: break;
    }
    if (menubar_switch_click(a, ev)) return;
    if (gui_ui_event(a->ui, ev, &act)) dispatch(a, &act);
    else if (gui_ui_context_press(a->ui, ev, "statusbar")) set_menu(a, ZW_MENU_STATUS);
    if (a->screen == ZW_SCREEN_ACTIVITY && zw_activity_search_sync(&a->model, a->ui))
        a->model_dirty = true;
    gui_window_set_cursor(a->win, gui_ui_cursor(a->ui));
    bool blink = gui_ui_wants_blink(a->ui);
    if (blink != a->blinking) {
        if (blink) gui_window_timer_set(a->win, T_BLINK, 530, true);
        else gui_window_timer_cancel(a->win, T_BLINK);
        a->blinking = blink;
    }
}

/* Run until the worker is idle and no event is queued (headless settling). */
static void settle(struct app *a)
{
    struct gui_event ev;
    for (int guard = 0; guard < 4000; guard++) {
        gui_headless_set_hold(a->win, zw_worker_busy(a->worker));
        bool got = gui_window_wait(a->win, 0, &ev);
        if (!got && !zw_worker_busy(a->worker)) break;
        if (got || gui_window_wait(a->win, 5, &ev)) {
            handle_event(a, &ev);
            render(a);
        }
    }
    gui_headless_set_hold(a->win, false);
    render(a);
}

static int run_script(struct app *a)
{
    FILE *f = zw_fopen_read(a->o->script);
    if (!f) { zw_log("cannot open script %s", a->o->script); return 2; }
    char *text = malloc(1 << 20);
    size_t n = text ? fread(text, 1, (1 << 20) - 1, f) : 0;
    fclose(f);
    char err[128] = "";
    struct gui_script *s = text ? gui_headless_script_load(text, n, err, sizeof(err)) : NULL;
    free(text);
    if (!s) { zw_log("%s", err[0] ? err : "script load failed"); return 2; }
    char name[64], path[ZW_PATH + 80];
    settle(a);
    enum gui_script_step st;
    while ((st = gui_headless_script_step(a->win, s, name, sizeof(name))) != GUI_SCRIPT_DONE) {
        settle(a);
        if (st == GUI_SCRIPT_SHOT) {
            snprintf(path, sizeof(path), "%s/%s.png", a->o->shot_dir[0] ? a->o->shot_dir : ".", name);
            write_shot(a, path);
        }
    }
    gui_headless_script_free(s);
    return a->exit_code;
}

static bool open_window(struct app *a, char *err, size_t cap)
{
    a->model.requested = a->o->profile;
    a->title = zw_window_title(&a->model);
    struct gui_window_desc d = { .title_utf8 = a->title, .width = a->o->width,
        .height = a->o->height, .min_width = 640, .min_height = 420,
        .flags = GUI_WINDOW_RESIZABLE, .surface = GUI_SURFACE_CPU, .backend = a->o->backend };
    if (!gui_window_open(&d, &a->win, err, cap)) return false;
    if (a->o->backend == GUI_BACKEND_HEADLESS && a->o->scale > 0.0f)
        gui_headless_set_size(a->win, (int32_t)((float)a->o->width * a->o->scale + 0.5f),
                              (int32_t)((float)a->o->height * a->o->scale + 0.5f), a->o->scale);
    return true;
}

/* While Windows owns the thread in its border-drag loop the main loop below does
 * not run; the backend calls this every ~16 ms and at the end so the
 * window keeps rendering at its live size and the app timers keep firing. */
static void live_tick(void *user)
{
    struct app *a = user;
    struct gui_event ev;
    for (int guard = 0; guard < 64 && a->running && gui_window_wait(a->win, 0, &ev); guard++)
        handle_event(a, &ev);
    render(a);
}

static int loop(struct app *a)
{
    struct gui_event ev;
    a->running = true;
    if (a->o->shot[0] && !a->o->script[0]) gui_window_timer_set(a->win, T_SHOT, (uint32_t)a->o->shot_after_ms, false);
    if (a->o->qa_frames > 0) gui_window_timer_set(a->win, T_QA, 30, true);
    if (a->o->bench[0]) gui_window_timer_set(a->win, T_BENCH, 3000, true);
    while (a->running) {
        gui_headless_set_hold(a->win, zw_worker_busy(a->worker));
        if (!gui_window_wait(a->win, -1, &ev)) continue;
        handle_event(a, &ev);
        unsigned burst = 0;
        while (a->running && burst++ < 64 && gui_window_wait(a->win, 0, &ev)) handle_event(a, &ev);
        render(a);
    }
    return a->exit_code;
}

/* One closing line for logs and agents: where the window ended up. Never a
 * balance or an address. */
static void log_exit(const struct app *a)
{
    zw_log("exit: screen=%s conn=%d node=%s status=\"%s\"", zw_screens[a->screen].name, (int)a->model.conn,
           zw_node_kind(&a->model), gui_ui_get(a->ui, "status.label"));
    static const char *const ids[] = { "rail", "nav_brand", "nav_more", "nav_home", "h_summary", "h_hero",
                                       "h_send", "h_addrs", "h_balances", "statusbar", "status_label" };
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        int at = gui_tree_find(a->tree, ids[i]);
        if (at < 0) continue;
        struct gui_rect r = a->tree->nodes[at].frame;
        zw_log("layout: %s %d %d %d %d", ids[i], r.x, r.y, r.w, r.h);
    }
}

static bool prepare_session(struct app *a)
{
    zw_model_init(&a->model, a->o->profile);
#if defined(_WIN32)
    a->model.can_save_report = a->o->backend != GUI_BACKEND_HEADLESS;
#endif
    a->model.launch_profile = a->connections->launch->profile;
    a->tree = gui_tree_new();
    a->ui = a->tree ? gui_ui_new(a->tree) : NULL;
    a->worker = a->ui ? zw_worker_start(a->win, a->o) : NULL;
    return a->worker != NULL;
}

static void start_session(struct app *a, const char *store_dir)
{
    const struct zw_options *o = a->o;
    a->model.phrase = &a->phrase;
    a->phrase.info_due = true;
    a->model.send = zw_send_new(); /* NULL: the Send page says it is unavailable */
    a->model.owner_interactive = zw_receive_owner_mode(o);
    if (store_dir || (!o->script[0] && !o->shot[0] && !o->bench[0] && o->qa_frames <= 0)) {
        zw_send_open_store(a->model.send, store_dir);
        zw_view_cache_load(wallet_store_dir(a), &a->model, a->last_view_cache);
    }
    gui_ui_set_window(a->ui, a->win);
    gui_window_set_live_hook(a->win, live_tick, a);
    zw_home_sources(a->ui, &a->model);
    zw_activity_sources(a->ui, &a->model);
    zw_tokens_source(a->ui, &a->tokens_source, &a->model);
    a->model_dirty = true;
    render(a);
    if (o->backend != GUI_BACKEND_HEADLESS || o->datadir[0])
        a->sse = zw_sse_start(a->win, o);
    enqueue_all(a);
    gui_window_timer_set(a->win, T_POLL, POLL_SYNCED_MS, false);
}

static void release_session(struct app *a)
{
    zw_sse_stop(a->sse);
    zw_lock_clear(a);
    zw_backup_reset(a);
    close_export(a);
    zw_worker_stop(a->worker); /* joins: nothing touches the window after this line */
    zw_send_free(a->model.send); /* joins a send runner the same way */
    a->model.send = NULL;
    gui_ui_free(a->ui);
    gui_tree_free(a->tree);
    free(a->model.rcv.list);
    a->model.rcv.list = NULL;
    zw_model_free(&a->model);
}

static inline const struct zw_options *connection_options_for(const struct connection_options *c,
                                                       enum zw_connection_choice choice)
{
    switch (choice) {
    case ZW_CONNECTION_LAUNCH: return c->launch;
    case ZW_CONNECTION_ALTERNATE: return &c->alternate;
    case ZW_CONNECTION_PUBLIC_TESTNET: return &c->public_testnet;
    case ZW_CONNECTION_MAINNET: return &c->mainnet;
    default: return &c->local_zclassicd;
    }
}

static bool switch_connection(struct app *a, enum zw_connection_choice choice)
{
    if (choice == a->model.connection_choice) return false;
    const struct zw_send *s = a->model.send;
    if (s && (s->pend.active || s->runner || s->checker)) {
        set_menu(a, ZW_MENU_NONE);
        set_screen(a, ZW_SCREEN_SEND);
        show_msg(a, "Resolve the existing payment on this connection before switching.");
        return false;
    }
    struct app *next = calloc(1, sizeof(*next));
    if (!next) {
        show_msg(a, "Could not open the selected connection.");
        return false;
    }
    next->win = a->win;
    next->connections = a->connections;
    next->o = connection_options_for(a->connections, choice);
    next->running = a->running;
    next->frames = a->frames;
    next->bench = a->bench;
    next->auto_boot_spawn = a->auto_boot_spawn;
    next->auto_boot_stop = a->auto_boot_stop;
    next->auto_boot_count = a->auto_boot_count;
    memcpy(next->auto_boot_opts, a->auto_boot_opts, sizeof(next->auto_boot_opts));
    next->auto_boot_probed = a->auto_boot_probed;
    next->auto_booted = a->auto_booted;
    if (!prepare_session(next)) {
        release_session(next);
        free(next);
        show_msg(a, "Could not start the selected connection.");
        return false;
    }
    next->model.connection_choice = choice;
    next->model.generation = a->model.generation + 1;
    gui_window_set_live_hook(a->win, NULL, NULL);
    gui_window_timer_cancel(a->win, T_POLL);
    gui_window_timer_cancel(a->win, T_WATCHDOG);
    gui_window_timer_cancel(a->win, T_MSG);
    gui_window_timer_cancel(a->win, T_BLINK);
    gui_window_timer_cancel(a->win, T_TOAST);
    bool was_exporting = a->model.exporting;
    release_session(a); /* cancel and join before the new worker receives its first request */
    *a = *next;
    free(next);
    start_session(a, NULL);
    if (was_exporting) show_msg(a, "Wallet connection changed. Export cancelled.");
    return true;
}

/* Each preset discovers its own endpoint. Keep the exact launch overrides
 * separately for a return, including from a multi-step sequence of switches. */
static void connection_options_init(struct connection_options *options, const struct zw_options *launch)
{
    options->launch = launch;
    options->alternate = *launch;
    options->alternate.profile = launch->profile == ZW_PROFILE_RELEASE2 ? ZW_PROFILE_AUTO : ZW_PROFILE_RELEASE2;
    options->alternate.datadir[0] = 0;
    options->alternate.rpcport = 0;
    options->alternate.public_testnet = false;
    options->local_zclassicd = options->alternate;
    options->local_zclassicd.profile = ZW_PROFILE_ZCLASSICD;
    options->public_testnet = options->alternate;
    options->public_testnet.profile = ZW_PROFILE_TESTNET;
    options->mainnet = options->alternate;
    options->mainnet.profile = ZW_PROFILE_AUTO;
}

int zw_app_run(const struct zw_options *o)
{
    struct app *a = calloc(1, sizeof(*a));
    if (!a) return 3;
    struct connection_options connections;
    connection_options_init(&connections, o);
    a->bench.first_balance_ms = -1;
    a->o = o;
    a->connections = &connections;
    a->launch_uri = o->payment_uri;
    a->uri_requested = o->payment_uri != NULL;
    char err[160];
    int rc = 3;
    if (!open_window(a, err, sizeof(err))) {
        zw_log("cannot open a window: %s", err);
    } else if (prepare_session(a)) {
        start_session(a, NULL);
        rc = o->script[0] ? run_script(a) : loop(a);
        if (o->bench[0]) zw_bench_write(o->bench, &a->bench);
        log_exit(a);
        gui_window_set_live_hook(a->win, NULL, NULL);
    } else {
        zw_log("start failed");
    }
    release_session(a);
    if (a->win) gui_window_close(a->win);
    size_t stopped = autoboot_stop_all(a);
    if (stopped) zw_log("exit: stopped %u auto-booted node(s)", (unsigned)stopped);
    free(a);
    return rc;
}
