/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Activity, as beta13's transaction table: Type / Address / Date/Time /
 * Amount, newest first, a memo marker, the privacy pill with the De-shield
 * rule, 0-conf amber and expired dim, double-click (memo box, else the
 * Transaction details box), the right-click menu, an empty and an error state.
 * The table is virtual: only the visible rows are formatted, so ten thousand
 * rows scroll as fast as ten. */
#include <stdio.h>
#include <string.h>

#include "zw.h"

#define ELLIPSIS "\xE2\x80\xA6"
#define EXPLORER_TX "https://explorer.zcl.zelcore.io/tx/"
#define NEAR_END_ROWS 80

static const struct zw_tx *tx_at(const struct zw_model *m, int64_t row)
{
    return m->act && row >= 0 && (size_t)row < m->act->n ? &m->act->rows[row] : NULL;
}

/* Menus and dialogs own the clicked output until closed or the node changes. */
static const struct zw_tx *selected(const struct zw_model *m)
{
    return m->av.selected.txid[0] ? &m->av.selected : NULL;
}

/* ---- table source: activity.tx ---- */

static size_t tx_rows(void *ctx)
{
    const struct zw_model *m = ctx;
    return m->act ? m->act->n : 0;
}

static enum gui_style tone(const struct zw_tx *t, enum gui_style normal)
{
    if (t->expired) return GS_MUTED;           /* never mined, never will be: dimmed */
    return t->confs == 0 ? GS_TX_PENDING : normal; /* 0-conf: not final yet */
}

/* A memo shows beta13's info marker (a dot) in the 16 px slot before the type. */
static void type_cell(const struct zw_activity *a, const struct zw_tx *t, char *buf, size_t cap)
{
    bool memo = zw_act_memo(a, t)[0] != 0;
    snprintf(buf, cap, "%s%s", memo ? "\xE2\x97\x8F " : "   ", zw_tx_type_word(t));
}

static const char *display_address(const struct zw_tx *t)
{
    if (t->addr[0]) return t->addr;
    if (t->privacy_unknown) return "(Unknown)";
    return t->public_hint ? "(Transparent)" : "(Shielded)";
}

static void address_cell(const struct zw_tx *t, char *buf, size_t cap, enum gui_style *style)
{
    const char *label = NULL;
    *style = zw_tx_pill(t, &label);
    const char *text = display_address(t);
    if (label) snprintf(buf, cap, "%s\t%s", label, text);
    else snprintf(buf, cap, "%s", text);
}

static bool tx_cell(void *ctx, size_t row, size_t col, char *buf, size_t cap, enum gui_style *style)
{
    const struct zw_model *m = ctx;
    const struct zw_tx *t = tx_at(m, (int64_t)row);
    if (!t) return false;
    switch (col) {
    case 0: type_cell(m->act, t, buf, cap); *style = tone(t, GS_BODY); break;
    case 1: address_cell(t, buf, cap, style); break;
    case 2:
        if (t->time <= 0 && t->confs == 0) snprintf(buf, cap, "Pending");
        else zw_tx_date(t->time, buf, cap);
        *style = tone(t, GS_BODY);
        break;
    default: zw_amount_format_net(t->zat, buf, cap, zw_test_coin_units(m)); *style = tone(t, GS_AMOUNT_MONO); break;
    }
    return true;
}

void zw_activity_sources(struct gui_ui *ui, const struct zw_model *m)
{
    static struct gui_table_source src = { "activity.tx", tx_rows, tx_cell, NULL, NULL };
    src.ctx = (void *)m;
    gui_ui_table_source(ui, &src);
}

/* ---- tree ---- */

static void state_line(struct gui_tree *t)
{
    gui_text_bind(t, "a_state", GS_MUTED, "activity.state");
    gui_flag(t, GUI_F_WRAP);
}

static int funded_addresses(const struct zw_balances *bal)
{
    int n = 0;
    if (!bal) return 0;
    for (size_t i = 0; i < bal->n; i++)
        if (bal->rows[i].zat != 0) n++;
    return n;
}

static void activity_text(const struct zw_model *m, char *out, size_t cap)
{
    if (!m || m->conn != ZW_CONN_ONLINE) {
        snprintf(out, cap, "Connect to your node to see payments.");
        return;
    }
    if (!m->have_wallet || !m->wallet.known) {
        snprintf(out, cap, "Looking up this wallet's payments.");
        return;
    }
    if (m->wallet.total == 0) {
        snprintf(out, cap, "No payments yet.");
        return;
    }
    if (!m->bal) {
        snprintf(out, cap, "This wallet holds funds. Addresses are still loading.");
        return;
    }
    snprintf(out, cap, "%d addresses hold funds.", funded_addresses(m->bal));
}

static void build_account_summary(struct gui_tree *t, const struct zw_model *m)
{
    char line[96];
    activity_text(m, line, sizeof line);
    zw_group_begin(t, "y_group", "Activity", 26, 17, true);
    gui_text(t, "y_line", GS_MUTED, line);
    gui_flag(t, GUI_F_WRAP);
    if (m && (m->av.failed || m->conn == ZW_CONN_ONLINE)) state_line(t);
    gui_spacer(t, 1);
    zw_group_end(t, 25, 12);
}

static bool history_limit(const struct zw_activity *act)
{
    return act && act->more && (act->n == ZW_ACT_MAX || act->scanned == ZW_ACT_MAX);
}

static bool show_state_line(const struct zw_model *m)
{
    return !m->act || m->act->n == 0 || m->act->partial || m->act->shielded_unavailable ||
           m->av.failed || history_limit(m->act);
}

void zw_screen_activity_build(struct gui_tree *t, const struct zw_model *m)
{
    static const struct gui_column cols[4] = { { "Type", GUI_COL_FIT, false, false },
                                               { "Address", 0, false, false },
                                               { "Date/Time", GUI_COL_FIT, false, false },
                                               { "Amount", GUI_COL_FIT, true, false } };
    if (!m || (!m->av.loaded && !m->act)) {
        build_account_summary(t, m);
        return;
    }
    if (show_state_line(m)) state_line(t);
    gui_table(t, "a_table", "activity.tx", cols, 4);
    gui_attr(t, GUI_A_GROW, 1);
}

/* ---- the row menu and the two boxes ---- */

static bool has_reply(const struct zw_act_view *v, char *addr, size_t cap)
{
    return !v->selected.memo_hex && zw_tx_memo_reply(v->selected_memo, addr, cap);
}

void zw_activity_menu(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_tx *tx = selected(m);
    if (!tx) return;
    char reply[ZW_ACT_ADDR], label[64];
    bool memo = m->av.selected_memo[0] != 0;
    gui_menu_begin(t, "a_table", "menu.close");
    gui_menu_item(t, "ma_txid", "Copy txid", "tx.copytxid", true);
    if (tx->addr[0]) gui_menu_item(t, "ma_addr", "Copy address", "tx.copyaddr", true);
    gui_menu_item(t, "ma_explorer", "View on block explorer", "tx.explorer", true);
    if (memo) gui_menu_item(t, "ma_memo", "View Memo", "tx.memo", true);
    if (has_reply(&m->av, reply, sizeof(reply))) {
        snprintf(label, sizeof(label), "Reply to %.25s...", reply);
        gui_menu_item(t, "ma_reply", label, "tx.reply", true);
    }
    gui_menu_end(t);
}

static void details_dialog(struct gui_tree *t)
{
    gui_dialog(t, "txd", "Transaction details", "tx.dlg_close");
    gui_attr(t, GUI_A_W, 480);
    gui_text_bind(t, "txd_head", GS_BODY, "activity.d_head");
    gui_flag(t, GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    gui_text_bind(t, "txd_conf", GS_BODY, "activity.d_conf");
    gui_flag(t, GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    gui_text_bind(t, "txd_body", GS_BODY, "activity.d_body");
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    gui_box(t, "txd_btns", GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_spacer(t, 1);
    gui_button(t, "txd_copy", GS_BUTTON, "Copy txid", "tx.dlg_copy");
    gui_button(t, "txd_close", GS_BUTTON_PRIMARY, "Close", "tx.dlg_close");
    gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
    gui_end(t);
}

static void memo_dialog(struct gui_tree *t, bool hex)
{
    gui_dialog(t, "txm", "Memo", "tx.dlg_close");
    gui_attr(t, GUI_A_W, 480);
    if (hex) {
        gui_text(t, "txm_note", GS_MUTED, "This memo is not text; it is shown as hex.");
        gui_flag(t, GUI_F_WRAP);
    }
    gui_text_bind(t, "txm_text", GS_BODY, "activity.d_memo");
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    gui_box(t, "txm_btns", GUI_ROW, GS_BODY);
    gui_spacer(t, 1);
    gui_button(t, "txm_ok", GS_BUTTON_PRIMARY, "OK", "tx.dlg_close");
    gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
    gui_end(t);
}

void zw_activity_dialogs(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_tx *tx = selected(m);
    if (!tx) return;
    if (m->av.dialog == ZW_ACT_DLG_DETAILS) details_dialog(t);
    else if (m->av.dialog == ZW_ACT_DLG_MEMO) memo_dialog(t, tx->memo_hex);
}

/* Everything the tree's shape depends on beyond the screen: the dialog, the
 * state line and which items the row menu offers (bits 9 and 27 to 31). */
uint32_t zw_activity_key_bits(const struct zw_model *m)
{
    uint32_t k = 0;
    const struct zw_tx *tx = selected(m);
    char reply[ZW_ACT_ADDR];
    if (m->menu == ZW_MENU_TXROW && tx) {
        k |= (tx->addr[0] ? 1u << 9 : 0u) | (m->av.selected_memo[0] ? 1u << 27 : 0u);
        k |= has_reply(&m->av, reply, sizeof(reply)) ? 1u << 28 : 0u;
    }
    if (tx && m->av.dialog == ZW_ACT_DLG_DETAILS) k |= 1u << 29;
    if (tx && m->av.dialog == ZW_ACT_DLG_MEMO) k |= tx->memo_hex ? 3u << 29 : 2u << 29;
    if (show_state_line(m)) k |= 1u << 31;
    return k;
}

/* ---- bound text ---- */

static void details_texts(const struct zw_model *m, struct gui_ui *ui, const struct zw_tx *t)
{
    char amt[48], buf[ZW_ACT_ADDR + ZW_TXID_MAX + 200], date[48];
    zw_amount_format_net(t->zat, amt, sizeof(amt), zw_test_coin_units(m));
    snprintf(buf, sizeof(buf), "%s: %s", zw_tx_type_word(t), amt);
    gui_ui_set(ui, "activity.d_head", buf);
    if (t->confs <= 0) snprintf(buf, sizeof(buf), "Waiting for its first confirmation.");
    else snprintf(buf, sizeof(buf), "%lld confirmation(s).", (long long)t->confs);
    gui_ui_set(ui, "activity.d_conf", buf);
    zw_tx_date_long(t->time, date, sizeof(date));
    snprintf(buf, sizeof(buf), "Date: %s\nAddress: %s\nTransaction id: %s", date,
             display_address(t), t->txid);
    gui_ui_set(ui, "activity.d_body", buf);
    gui_ui_set(ui, "activity.d_memo", m->av.selected_memo);
}

static const char *state_text(const struct zw_model *m)
{
    if (m->av.failed) return m->av.err;
    if (m->conn != ZW_CONN_ONLINE) return "Your transactions appear here once the wallet is connected to its node.";
    if (!m->av.loaded) return "Loading your transactions" ELLIPSIS;
    if (history_limit(m->act))
        return m->act->shielded_unavailable ? "Reached the 20,000-entry history limit. Shielded history is unavailable."
                                            : "Reached the 20,000-entry history limit. Older transactions are available from the node.";
    if (m->act && m->act->shielded_unavailable)
        return m->act->n ? "Shielded history is unavailable. Showing visible transactions."
                         : "No visible transactions. Shielded history is unavailable.";
    if (m->act && m->act->partial) return "Updating transaction history" ELLIPSIS;
    return "No transactions yet";
}

void zw_activity_publish(const struct zw_model *m, struct gui_ui *ui)
{
    gui_ui_set(ui, "activity.state", state_text(m));
    const struct zw_tx *t = selected(m);
    if (t && m->av.dialog != ZW_ACT_DLG_NONE) details_texts(m, ui, t);
}

/* ---- actions ---- */

static void open_for(struct zw_model *m, int64_t row)
{
    const struct zw_tx *t = tx_at(m, row);
    m->av.selected = t ? *t : (struct zw_tx){0};
    m->av.selected.memo_off = 0; /* the history owns its memo pool */
    snprintf(m->av.selected_memo, sizeof(m->av.selected_memo), "%s", t ? zw_act_memo(m->act, t) : "");
}

static void act_copy(struct zw_act_effect *fx, const char *text, const char *msg)
{
    snprintf(fx->copy, sizeof(fx->copy), "%s", text);
    snprintf(fx->msg, sizeof(fx->msg), "%s", msg);
}

static void act_explorer(const struct zw_model *m, const struct zw_tx *t, struct zw_act_effect *fx)
{
    if (!zw_mainnet_explorer(m)) {
        snprintf(fx->msg, sizeof(fx->msg), "No block explorer is available for this network.");
        return;
    }
    char url[sizeof(EXPLORER_TX) + ZW_TXID_MAX];
    snprintf(url, sizeof(url), EXPLORER_TX "%s", t->txid);
    act_copy(fx, url, "Block explorer link copied to clipboard");
}

static bool menu_pick(struct zw_model *m, const char *name, struct zw_act_effect *fx)
{
    if (m->menu != ZW_MENU_TXROW) return true;
    const struct zw_tx *t = selected(m);
    char reply[ZW_ACT_ADDR];
    m->menu = ZW_MENU_NONE;
    fx->dirty = true;
    if (!t) return true;
    if (!strcmp(name, "tx.copytxid")) act_copy(fx, t->txid, "Copied to clipboard");
    else if (!strcmp(name, "tx.copyaddr")) act_copy(fx, t->addr, "Copied to clipboard");
    else if (!strcmp(name, "tx.explorer")) act_explorer(m, t, fx);
    else if (!strcmp(name, "tx.memo")) m->av.dialog = ZW_ACT_DLG_MEMO;
    else if (!strcmp(name, "tx.reply") && has_reply(&m->av, reply, sizeof(reply))) {
        snprintf(m->av.reply, sizeof(m->av.reply), "%s", reply);
        fx->open_send = true;
    }
    return true;
}

/* Handles every "activity.tx.*" and "tx.*" action; false for anything else. */
bool zw_activity_action(struct zw_model *m, const struct gui_action *act, struct zw_act_effect *fx)
{
    const char *n = act->name;
    if (!strcmp(n, "activity.tx.menu")) {
        open_for(m, act->row);
        m->menu = selected(m) ? ZW_MENU_TXROW : ZW_MENU_NONE;
        fx->dirty = true;
    } else if (!strcmp(n, "activity.tx.open")) {
        open_for(m, act->row);
        const struct zw_tx *t = selected(m);
        m->av.dialog = !t ? ZW_ACT_DLG_NONE : m->av.selected_memo[0] ? ZW_ACT_DLG_MEMO : ZW_ACT_DLG_DETAILS;
        fx->dirty = true;
    } else if (!strcmp(n, "tx.dlg_close") || !strcmp(n, "tx.dlg_copy")) {
        const struct zw_tx *t = selected(m);
        if (!strcmp(n, "tx.dlg_copy") && m->av.dialog == ZW_ACT_DLG_DETAILS && t) act_copy(fx, t->txid, "Copied to clipboard");
        m->av.dialog = ZW_ACT_DLG_NONE;
        fx->dirty = true;
    } else if (!strncmp(n, "tx.", 3)) {
        return menu_pick(m, n, fx);
    } else {
        return false;
    }
    return true;
}

/* The table reached its last loaded rows: ask the node for another page. */
bool zw_activity_grow(struct zw_model *m, struct gui_ui *ui)
{
    if (!m->act || !m->act->more || m->act->partial || history_limit(m->act)) return false;
    size_t scanned = m->act->scanned;
    if (m->av.want > scanned) return false; /* a page is already on its way */
    const struct gui_table_state *st = gui_ui_table_find(ui, "a_table");
    if (!st || (size_t)(st->scroll < 0 ? 0 : st->scroll) + NEAR_END_ROWS < m->act->n) return false;
    m->av.want = scanned + ZW_ACT_GROW > ZW_ACT_MAX ? ZW_ACT_MAX : scanned + ZW_ACT_GROW;
    return true;
}
