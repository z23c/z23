/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Home, as beta15 draws it: the sync row, a borderless summary
 * column (private-balance hero, Send/Receive, the backup reminder, the
 * amber fix-it card, the unconfirmed warning) and the Address Balances
 * card. A click focuses the private balance so it can be copied. The
 * columns stack under 820 px of content. */
#include <stdio.h>
#include <string.h>

#include "zw.h"

#define DOT "\xE2\x97\x8F"
#define NBSP "\xC2\xA0"
#define MID "\xC2\xB7"
#define DASH "\xE2\x80\x94"
#define ELLIPSIS "\xE2\x80\xA6"

enum hero_state { HERO_UNAVAILABLE, HERO_WARMING, HERO_SYNCED };

static bool known(const struct zw_model *m) { return m->have_wallet && m->wallet.known; }

static enum hero_state hero_state(const struct zw_model *m, int64_t now_s)
{
    if (!known(m)) return HERO_UNAVAILABLE;
    if (m->wallet_cached || !zw_model_synced(m, now_s)) return HERO_WARMING;
    return HERO_SYNCED;
}

static bool empty_wallet(const struct zw_model *m) { return known(m) && m->wallet.total == 0; }

/* ---- table source: home.balances ---- */

static size_t bal_rows(void *ctx)
{
    const struct zw_model *m = ctx;
    if (!m->bal) return m->conn == ZW_CONN_ONLINE ? 1u : 0u; /* "Loading..." */
    return m->bal->n + (m->bal->more ? 1u : 0u);
}

static const char *pill_label(uint8_t kind)
{
    return kind == ZW_ADDR_PUBLIC ? "PUBLIC" : kind == ZW_ADDR_SPROUT ? "Private (legacy)" : "Private";
}

static bool bal_cell(void *ctx, size_t row, size_t col, char *buf, size_t cap, enum gui_style *style)
{
    const struct zw_model *m = ctx;
    if (!m->bal || row >= m->bal->n) {
        if (col == 0 && !m->bal) zw_copy(buf, cap, "Loading...");
        else if (col == 0) snprintf(buf, cap, "+%zu more", m->bal->more);
        else buf[0] = 0;
        *style = GS_MUTED;
        return true;
    }
    const struct zw_bal_row *r = &m->bal->rows[row];
    if (col == 0) {
        snprintf(buf, cap, "%s\t%s", pill_label(r->kind), r->addr);
        *style = r->kind == ZW_ADDR_PUBLIC ? GS_PILL_PUBLIC : GS_PILL_PRIVATE;
    } else {
        zw_amount_format_net(r->zat, buf, cap, zw_test_coin_units(m));
        *style = r->unconfirmed ? GS_WARN_TEXT : GS_AMOUNT_MONO;
    }
    return true;
}

void zw_home_sources(struct gui_ui *ui, const struct zw_model *m)
{
    static struct gui_table_source src = { "home.balances", bal_rows, bal_cell, NULL, NULL };
    src.ctx = (void *)m;
    gui_ui_table_source(ui, &src);
}

bool zw_home_row_address(const struct zw_model *m, int64_t row, char *buf, size_t cap)
{
    buf[0] = 0;
    if (!m->bal || row < 0 || (size_t)row >= m->bal->n) return false;
    zw_copy(buf, cap, m->bal->rows[row].addr);
    return true;
}

/* ---- tree ---- */

static void sync_row(struct gui_tree *t, const struct zw_model *m)
{
    enum zw_sync s = zw_sync_classify(m, m->now_s);
    enum zw_conn conn = zw_display_connection(m);
    if (conn != ZW_CONN_ONLINE && !(conn == ZW_CONN_STARTING && m->wallet_cached)) {
        zw_screen_connect_build(t, m);
        return;
    }
    if (s == ZW_SYNC_SYNCED || s == ZW_SYNC_LOCAL) {
        gui_box(t, "h_syncrow", GUI_ROW, GS_BODY);
        gui_attr(t, GUI_A_PAD, 6);
        gui_attr(t, GUI_A_H, 51); /* beta13: the Summary border sits 80 below the page top */
        gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
        gui_text_bind(t, "h_pill", GS_SYNC_PILL, "home.pill");
        gui_end(t);
        return;
    }
    zw_box_inset(t, "h_banner", GUI_ROW, s == ZW_SYNC_CONNECTING ? GS_BANNER_CONNECTING : GS_BANNER_SYNCING, 10, 10);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    zw_text_bind_wrap(t, "h_banner_text", s == ZW_SYNC_CONNECTING ? GS_BANNER_CONNECTING : GS_BANNER_SYNCING,
                  "home.banner");
    gui_attr(t, GUI_A_GROW, 1);
    if (s == ZW_SYNC_SYNCING || s == ZW_SYNC_FINDING) {
        gui_progress(t, "h_sync_bar", "home.sync_progress");
        gui_attr(t, GUI_A_W, 200);
    }
    gui_end(t);
}

static void hero(struct gui_tree *t, const struct zw_model *m)
{
    enum hero_state hs = hero_state(m, m->now_s);
    zw_box_inset(t, "h_hero", GUI_COL, GS_HERO_CARD, 20, 6);
    bool release2 = zw_ironwood_release2_chain(m);
    if (release2) gui_text_bind(t, "h_hero_caption", GS_HERO_CAPTION, "home.caption");
    else gui_text(t, "h_hero_caption", GS_HERO_CAPTION, "Private balance");
    gui_text_bind(t, "h_hero_amount", hs == HERO_SYNCED ? GS_HERO_AMOUNT_OK : GS_HERO_AMOUNT_WARM, "home.private");
    gui_flag(t, GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    gui_text_bind(t, "h_hero_total", GS_HERO_TOTAL, "home.total");
    if (release2) {
        zw_text_bind_wrap(t, "h_ironwood_coverage", GS_HERO_NOTE, "home.ironwood_coverage");
    }
    if (zw_home_send_limit_visible(m)) {
        zw_text_bind_wrap(t, "h_send_limit", GS_HERO_NOTE, "home.send_limit");
    }
    if (hs != HERO_SYNCED) {
        zw_text_bind_wrap(t, "h_hero_qualifier", GS_HERO_NOTE, "home.qualifier");
    }
    if (!release2 && empty_wallet(m)) {
        const char *helper = zw_faucet_visible(m)
            ? "Your private balance " DASH " get free test ZCT below or receive ZCT to get started."
            : zw_test_coin_units(m)
                ? "Your private balance " DASH " receive ZCT to get started."
                : "Your private balance " DASH " receive ZCL to get started.";
        zw_text_wrap(t, "h_hero_helper", GS_MUTED, helper);
    }
    gui_end(t);
}

static void quick_actions(struct gui_tree *t, const struct zw_model *m)
{
    bool swap = empty_wallet(m); /* total 0: Receive becomes primary and default */
    zw_body_row(t, "h_actions", 10);
    zw_button_height(t, "h_send", swap ? GS_BUTTON_SECONDARY : GS_BUTTON_PRIMARY, "Send", "home.send", 46);
    gui_attr(t, GUI_A_GROW, 1);
    if (!swap) gui_flag(t, GUI_F_DEFAULT);
    zw_button_height(t, "h_receive", swap ? GS_BUTTON_PRIMARY : GS_BUTTON_SECONDARY, "Receive", "home.receive", 46);
    gui_attr(t, GUI_A_GROW, 1);
    if (swap) gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
}

static void zw_faucet_button(struct gui_tree *t, const struct zw_model *m)
{
    zw_box_inset(t, "h_faucet_card", GUI_COL, GS_CARD_AMBER, 12, 8);
    zw_text_wrap(t, "h_faucet_title", GS_AMBER_TEXT,
                 zw_ironwood_release2_chain(m) ? "Ironwood testnet faucet (free ZCT)"
                                               : "Public testnet faucet (free ZCT)");
    gui_box(t, "h_faucet_row", GUI_ROW, GS_AMBER_TEXT);
    gui_attr(t, GUI_A_GAP, 10);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    zw_button_height(t, "h_faucet", GS_BUTTON_AMBER,
                     m->faucet_pending ? "Requesting 1 ZCT\xE2\x80\xA6" : "Get test ZCT",
                     "home.faucet", 36);
    if (m->faucet_pending) gui_flag(t, GUI_F_DISABLED);
    zw_text_bind_wrap(t, "h_faucet_status", GS_AMBER_TEXT, "home.faucet_status");
    gui_attr(t, GUI_A_GROW, 1);
    gui_end(t);
    gui_end(t);
}

static void summary(struct gui_tree *t, const struct zw_model *m)
{
    if (!m->narrow) {
        zw_scroll_column(t, "h_summary", GS_PAGE, 12);
    } else {
        gui_box(t, "h_summary", GUI_COL, GS_PAGE);
        gui_attr(t, GUI_A_GAP, 12);
    }
    hero(t, m);
    quick_actions(t, m);
    if (zw_faucet_visible(m)) zw_faucet_button(t, m);
    if (known(m) && m->wallet.publicf > 10) {
        zw_box_inset(t, "h_fixit", GUI_COL, GS_CARD_AMBER, 12, 8);
        zw_text_bind_wrap(t, "h_fixit_text", GS_AMBER_TEXT, "home.fixit");
        if (!zw_ironwood_chain(m)) {
            gui_box(t, "h_fixit_row", GUI_ROW, GS_BODY);
            gui_button(t, "h_shield", GS_BUTTON_AMBER, "Shield my funds", "home.shield");
            gui_end(t);
        }
        gui_end(t);
    }
    if (zw_backup_reminder(m)) zw_backup_reminder_build(t, m);
    if (m->bal && m->bal->any_unconfirmed)
        gui_text(t, "h_unconfirmed", GS_WARN_TEXT, "Some transactions are not yet confirmed");
    gui_spacer(t, 1);
    gui_end(t);
}

static void balances(struct gui_tree *t)
{
    static const struct gui_column cols[2] = { { "Address", 0, false, false },
                                               { "Amount", GUI_COL_FIT, true, false } };
    zw_box_inset(t, "h_addrs", GUI_COL, GS_CARD, 16, 8);
    gui_attr(t, GUI_A_GROW, 1);
    gui_text(t, "h_addrs_title", GS_BACKUP_CAPTION, "Address Balances");
    gui_table(t, "h_balances", "home.balances", cols, 2);
    gui_attr(t, GUI_A_GROW, 1);
    gui_end(t);
}

void zw_screen_home_build(struct gui_tree *t, const struct zw_model *m)
{
    sync_row(t, m);
    gui_box(t, "h_groups", m->narrow ? GUI_COL : GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GROW, 1);
    gui_attr(t, GUI_A_GAP, 16);
    if (m->narrow) gui_flag(t, GUI_F_SCROLL_Y);
    summary(t, m);
    balances(t);
    gui_end(t);
}

/* ---- bound text ---- */

struct sync_view { enum zw_sync s; const char *ironwood; int64_t tip_age; char h[32], age[32]; };

static void pill_text(const struct sync_view *v, char *t, size_t cap)
{
    if (v->ironwood) snprintf(t, cap, DOT " %s " MID " node tip %s", v->ironwood, v->h);
    else if (v->s == ZW_SYNC_LOCAL) snprintf(t, cap, DOT " Local test network " MID " block %s", v->h);
    else if (v->tip_age >= 0)
        snprintf(t, cap, DOT NBSP NBSP "Synced  " MID "  block %s  " MID "  last block %s ago", v->h, v->age);
    else snprintf(t, cap, DOT NBSP NBSP "Synced  " MID "  block %s", v->h);
}

static void peerless_text(const struct zw_model *m, const struct sync_view *v, char *t, size_t cap)
{
    char tail[160] = "";
    if (v->tip_age >= 0) snprintf(tail, sizeof(tail), "\nYour wallet is at block %s (newest block %s old).", v->h, v->age);
    snprintf(t, cap, "%s%s", m->peerless_polls >= 36
             ? "Still no connection to the ZClassic network " DASH " please check your internet connection and firewall."
             : "Connecting to the ZClassic network" ELLIPSIS " no peers yet", tail);
}

/* The exact beta13 banner strings (pages section B). */
static void banner_text(const struct zw_model *m, const struct sync_view *v, char *t, size_t cap)
{
    bool behind = v->tip_age > 3600;
    switch (v->s) {
    case ZW_SYNC_HELD:
        snprintf(t, cap, "This node cannot apply blocks on this Ironwood network. Node tip %s.", v->h);
        break;
    case ZW_SYNC_SYNCING:
        snprintf(t, cap, "Syncing blockchain\n%s %s%s%s%s", v->ironwood ? "Node tip" : "Validated block",
                 v->h, behind ? " " MID " " : "",
                 behind ? v->age : "", behind ? " behind" : "");
        break;
    case ZW_SYNC_FINDING: zw_copy(t, cap, "Syncing blockchain " DASH " finding the latest blocks" ELLIPSIS); break;
    case ZW_SYNC_STALE:
        snprintf(t, cap, "Waiting for new blocks\nLast block %s ago " DASH " if this stays, check your "
                 "computer's date and time", v->age);
        break;
    case ZW_SYNC_PEERLESS: peerless_text(m, v, t, cap); break;
    case ZW_SYNC_SKEW:
        snprintf(t, cap, "Your computer's date or time looks wrong\nWallet is up to date at block %s, but block "
                 "times look off. Please correct the clock in your system settings.", v->h);
        break;
    default: zw_copy(t, cap, "Connecting to your ZClassic node" ELLIPSIS); break;
    }
}

static void sync_texts(const struct zw_model *m, struct gui_ui *ui, int64_t now_s)
{
    char t[400];
    struct sync_view v = { .s = zw_sync_classify(m, now_s),
                           .ironwood = zw_ironwood_network_name(m) };
    v.tip_age = m->chain.tiptime > 0 ? now_s - m->chain.tiptime : -1;
    zw_fmt_int(m->chain.blocks, v.h, sizeof(v.h));
    zw_fmt_age(v.tip_age, v.age, sizeof(v.age));
    pill_text(&v, t, sizeof(t));
    gui_ui_set(ui, "home.pill", t);
    if (m->conn == ZW_CONN_STARTING && m->wallet_cached)
        snprintf(t, sizeof(t), "Last known block %s", v.h);
    else banner_text(m, &v, t, sizeof(t));
    gui_ui_set(ui, "home.banner", t);
    if (v.s == ZW_SYNC_FINDING) gui_ui_set(ui, "home.sync_progress", "");
    else zw_publish_text(ui, "home.sync_progress", "%d", (int)m->chain.progress_permille);
}


static void publish_send_limit(const struct zw_model *m, struct gui_ui *ui)
{
    char amount[64];
    const struct zw_wallet *w = &m->wallet;
    zw_amount_format_net(w->spendable, amount, sizeof(amount), zw_test_coin_units(m));
    if (w->pending_blocks > 0)
        zw_publish_text(ui, "home.send_limit", "Single-send limit: %s. Next note threshold in %d block%s.",
                 amount, w->pending_blocks, w->pending_blocks == 1 ? "" : "s");
    else zw_publish_text(ui, "home.send_limit", "Single-send limit: %s", amount);
}

static const char *publish_pool_scope(const struct zw_model *m, struct gui_ui *ui)
{
    if (!zw_ironwood_release2_chain(m)) {
        gui_ui_set(ui, "home.caption", "Private balance");
        return "Total";
    }
    enum zw_ownership_coverage coverage = m->wallet_cached ? ZW_OWNERSHIP_UNKNOWN : m->wallet.ironwood_ownership;
    if (coverage == ZW_OWNERSHIP_UNOBSERVED) {
        gui_ui_set(ui, "home.caption", "SAPLING BALANCE");
        gui_ui_set(ui, "home.ironwood_coverage", "Ironwood balance unavailable. This node tracks Sapling funds here.");
        return "Sapling + public";
    }
    gui_ui_set(ui, "home.caption", "REPORTED PRIVATE BALANCE");
    gui_ui_set(ui, "home.ironwood_coverage", coverage == ZW_OWNERSHIP_OBSERVED
               ? "Ironwood notes included. Separate pool balances unavailable."
               : "Ironwood balance unavailable. The node has not reported pool coverage.");
    return "Reported total";
}

/* Dated only when the cache recorded a real tip. A held Ironwood profile, or a
 * cache with no height or time, keeps the generic last-balance sentence. */
static void cached_balance_line(const struct zw_model *m, int64_t now_s, char *buf, size_t cap)
{
    char height[32];
    char age[32];
    zw_fmt_int(m->chain.blocks, height, sizeof(height));
    if (now_s < m->chain.tiptime) {
        snprintf(buf, cap, "Last known balance from block %s. Updates once connected.", height);
        return;
    }
    zw_fmt_age(now_s - m->chain.tiptime, age, sizeof(age));
    snprintf(buf, cap, "Last known balance from block %s (%s ago). Updates once connected.", height, age);
}

static void balance_qualifier(const struct zw_model *m, int64_t now_s, char *buf, size_t cap)
{
    if (m->wallet_cached && m->chain.blocks > 0 && m->chain.tiptime > 0) {
        cached_balance_line(m, now_s, buf, cap);
        return;
    }
    const char *text = "Updating" ELLIPSIS " not final yet";
    if (zw_display_connection(m) != ZW_CONN_ONLINE || m->wallet_cached ||
        zw_sync_classify(m, now_s) == ZW_SYNC_HELD)
        text = "Showing the last balance reported by this node.";
    zw_copy(buf, cap, text);
}

static void hero_texts(const struct zw_model *m, struct gui_ui *ui, int64_t now_s)
{
    char a[64];
    const char *total_label = publish_pool_scope(m, ui);
    enum hero_state hs = hero_state(m, now_s);
    if (hs == HERO_UNAVAILABLE) {
        gui_ui_set(ui, "home.private", DASH);
        int percent = zw_display_progress(m);
        if (percent >= 0) {
            zw_publish_text(ui, "home.total", "Starting node (%d%%)", percent);
            gui_ui_set(ui, "home.qualifier", "Your funds are safe. Your balance will appear automatically "
                       "as soon as Z23 finishes starting.");
            return;
        }
        if (zw_display_connection(m) == ZW_CONN_ONLINE) {
            gui_ui_set(ui, "home.total", "Wallet balance unavailable");
            bool at_genesis = zw_ironwood_release2_chain(m) && m->chain.reports_genesis &&
                              !strcmp(m->wallet.reason, "Chain tip unknown");
            gui_ui_set(ui, "home.qualifier", at_genesis
                       ? "The Ironwood node is at genesis. Wallet balances need a block after genesis."
                       : "The connected node has not reported a wallet balance.");
            return;
        }
        gui_ui_set(ui, "home.total", "Balance unavailable until the node is connected");
        gui_ui_set(ui, "home.qualifier", "Your funds are not affected. The balance is shown once the wallet is "
                   "connected to its node.");
        return;
    }
    if (m->wallet.private_reported >= 0)
        zw_amount_format_net(m->wallet.private_reported, a, sizeof(a), zw_test_coin_units(m));
    gui_ui_set(ui, "home.private", m->wallet.private_reported >= 0 ? a : DASH);
    if (m->wallet.total >= 0) {
        zw_amount_format_net(m->wallet.total, a, sizeof(a), zw_test_coin_units(m));
        zw_publish_text(ui, "home.total", "%s: %s", total_label, a);
    } else zw_publish_text(ui, "home.total", "%s unavailable", total_label);
    if (zw_home_send_limit_visible(m)) publish_send_limit(m, ui);
    char q[160];
    balance_qualifier(m, now_s, q, sizeof(q));
    gui_ui_set(ui, "home.qualifier", q);
}

void zw_home_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s)
{
    char a[64];
    sync_texts(m, ui, now_s);
    if (zw_faucet_visible(m)) gui_ui_set(ui, "home.faucet_status", m->faucet_status);
    hero_texts(m, ui, now_s);
    zw_amount_format_net(m->wallet.publicf, a, sizeof(a), zw_test_coin_units(m));
    zw_publish_text(ui, "home.fixit", "%s is PUBLIC and visible to everyone.", a);
}
