/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the window shell, as beta15 lays it out: no menu bar (Alt+F/E/H
 * still open File, Edit and Help), a 204px branded navigation rail, the
 * page, and the status bar. More gathers the old menu actions. Edit's
 * Address book stays enabled and names menu.book. The rail Address book
 * opens the address book dialog. Also the group-box helpers every screen uses. */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#include "gui/dialog.h"
#include "zw_send.h"

const struct zw_screen_row zw_screens[ZW_SCREEN_COUNT] = {
#define ZW_SCREEN(id, name, label, build) { name, label, build },
#include "zw_screens.def"
#undef ZW_SCREEN
};

size_t zw_screen_by_name(const char *name)
{
    for (size_t i = 0; i < ZW_SCREEN_COUNT; i++)
        if (!strcmp(zw_screens[i].name, name)) return i;
    return ZW_SCREEN_COUNT;
}

/* ---- group box: title in the border, then an inset body column ---- */

void zw_box_inset(struct gui_tree *t, const char *id, enum gui_dir dir,
                  enum gui_style style, int pad, int gap)
{
    gui_box(t, id, dir, style);
    gui_attr(t, GUI_A_PAD, pad);
    gui_attr(t, GUI_A_GAP, gap);
}

void zw_fixed_spacer(struct gui_tree *t, enum gui_attr axis, int px)
{
    gui_spacer(t, 0);
    gui_attr(t, axis, px);
}

void zw_body_row(struct gui_tree *t, const char *id, int gap)
{
    gui_box(t, id, GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, gap);
}

void zw_grow_box(struct gui_tree *t, const char *id, enum gui_dir dir, enum gui_style style)
{
    gui_box(t, id, dir, style);
    gui_attr(t, GUI_A_GROW, 1);
}

void zw_scroll_column(struct gui_tree *t, const char *id, enum gui_style style, int gap)
{
    zw_grow_box(t, id, GUI_COL, style);
    gui_attr(t, GUI_A_GAP, gap);
    gui_flag(t, GUI_F_SCROLL_Y);
}

void zw_digit_id(char id[GUI_ID_MAX], const char *first, char digit, size_t index)
{
    zw_copy(id, GUI_ID_MAX, first);
    char *at = strchr(id, digit);
    if (at) *at = (char)(digit + index);
}

void zw_suffix_id(char id[GUI_ID_MAX], const char *base, const char *suffix)
{
    size_t n = strnlen(base, 24);
    memcpy(id, base, n);
    zw_copy(id + n, GUI_ID_MAX - n, suffix);
}

void zw_button_height(struct gui_tree *t, const char *id, enum gui_style style,
                      const char *text, const char *action, int height)
{
    gui_button(t, id, style, text, action);
    gui_attr(t, GUI_A_H, height);
}

void zw_group_begin(struct gui_tree *t, const char *id, const char *title, int inset_x, int inset_top, bool grow)
{
    char sub[GUI_ID_MAX];
    gui_box(t, id, GUI_COL, GS_GROUP);
    if (grow) gui_attr(t, GUI_A_GROW, 1);
    zw_suffix_id(sub, id, "_title");
    gui_text(t, sub, GS_GROUP_TITLE, title);
    zw_suffix_id(sub, id, "_row");
    zw_grow_box(t, sub, GUI_ROW, GS_BODY);
    zw_fixed_spacer(t, GUI_A_W, inset_x);
    zw_suffix_id(sub, id, "_body");
    zw_grow_box(t, sub, GUI_COL, GS_BODY);
    gui_attr(t, GUI_A_GAP, 6);
    zw_fixed_spacer(t, GUI_A_H, inset_top - 6);
}

void zw_group_end(struct gui_tree *t, int inset_right, int inset_bottom)
{
    zw_fixed_spacer(t, GUI_A_H, inset_bottom - 6);
    gui_end(t); /* body */
    zw_fixed_spacer(t, GUI_A_W, inset_right);
    gui_end(t); /* row */
    gui_end(t); /* group */
}

void zw_text_wrap(struct gui_tree *t, const char *id, enum gui_style style, const char *text)
{
    gui_text(t, id, style, text);
    gui_flag(t, GUI_F_WRAP);
}

void zw_text_bind_wrap(struct gui_tree *t, const char *id, enum gui_style style, const char *binding)
{
    gui_text_bind(t, id, style, binding);
    gui_flag(t, GUI_F_WRAP);
}

void zw_publish_text(struct gui_ui *ui, const char *key, const char *fmt, ...)
{
    char text[400] = "";
    va_list args;
    va_start(args, fmt);
    vsnprintf(text, sizeof(text), fmt, args);
    va_end(args);
    gui_ui_set(ui, key, text);
}

/* The shared placeholder body the three later screens start from. */
void zw_screen_soon(struct gui_tree *t, const char *prefix, const char *title, const char *body)
{
    char id[GUI_ID_MAX];
    snprintf(id, sizeof(id), "%s_group", prefix);
    zw_group_begin(t, id, title, 26, 17, true);
    snprintf(id, sizeof(id), "%s_soon", prefix);
    zw_text_wrap(t, id, GS_MUTED, body);
    gui_spacer(t, 1);
    zw_group_end(t, 25, 12);
}

/* ---- menu bar and menus ---- */

const char *const zw_top_menu_ids[3] = {"menu_file", "menu_edit", "menu_help"};
const char *const zw_top_menu_actions[3] = {"menu.file", "menu.edit", "menu.help"};
const char zw_unlock_label[] = "Unlock wallet";
const char zw_unlock_action[] = "lock.open.unlock";
const char *const zw_lock_actions[] = {"lock.now", zw_unlock_action, "lock.open.encrypt"};

static void zw_lock_dialog(struct gui_tree *t, const struct zw_model *m)
{
    bool encrypt = m->menu == ZW_MENU_ENCRYPT;
    bool busy = m->phrase && m->phrase->pending >= ZW_LOCK_NOW;
    const char *title = encrypt ? "Encrypt wallet" : zw_unlock_label;
    gui_dialog_open(t, "lk_dialog", title, "lock.cancel", 460);
    if (busy) {
        gui_text(t, NULL, GS_MUTED, "Waiting for the node…");
        gui_dialog_close(t);
        return;
    }
    gui_input(t, ZW_PASS_INPUT, GUI_IN_SECRET, NULL, "Passphrase", ZW_PASS_CAP);
    if (encrypt) {
        gui_input(t, ZW_PASS_CONFIRM, GUI_IN_SECRET, NULL, "Confirm passphrase", ZW_PASS_CAP);
        zw_text_wrap(t, NULL, GS_WARN_TEXT, "If you forget this passphrase, your coins cannot be recovered.");
    } else {
        static const char labels[][8] = {"5 min", "15 min", "60 min"};
        static const char actions[][7] = {"lock.0", "lock.1", "lock.2"};
        zw_body_row(t, NULL, 8);
        for (unsigned i = 0; i < 3; i++)
            gui_button(t, actions[i], i == m->lock_timeout ? GS_BUTTON_PRIMARY : GS_BUTTON, labels[i], actions[i]);
        gui_end(t);
    }
    if (m->lock_error) zw_text_wrap(t, "lk_error", GS_WARN_TEXT, m->lock_error);
    const struct gui_dialog_button buttons[] = {
        {"lk_cancel", "Cancel", "lock.cancel", GS_BUTTON_SECONDARY, false, false},
        {"lk_submit", title, "lock.submit", GS_BUTTON_PRIMARY, true, false},
    };
    gui_dialog_buttons(t, "lk_buttons", buttons, 2);
    gui_dialog_close(t);
}

static void zw_lock_menu(struct gui_tree *t, const struct zw_model *m)
{
    static const char *const labels[] = {"Lock wallet", "Unlock wallet\xE2\x80\xA6", "Encrypt wallet\xE2\x80\xA6"};
    enum zw_phrase_op op = zw_lock_operation(m);
    if (op) gui_menu_item(t, "mf_lock", labels[op - ZW_LOCK_NOW], zw_lock_actions[op - ZW_LOCK_NOW], true);
}

static const char *selected_connection(enum zw_profile profile)
{
    static const char *const labels[] = {
        [ZW_PROFILE_AUTO] = "Selected: automatic node discovery",
        [ZW_PROFILE_Z23] = "Selected: Z23 node",
        [ZW_PROFILE_ZCLASSICD] = "Selected: zclassicd wallet",
        [ZW_PROFILE_RELEASE2] = "Selected: IRONWOOD TESTNET (read-only)",
        [ZW_PROFILE_TESTNET] = "Selected: public ZClassic testnet",
    };
    return (unsigned)profile < sizeof(labels) / sizeof(*labels) ? labels[profile] : "Selected connection unknown";
}

static bool connection_away(const struct zw_model *m)
{
    return m->connection_choice == ZW_CONNECTION_LOCAL_ZCLASSICD ||
           m->connection_choice == ZW_CONNECTION_ALTERNATE ||
           m->connection_choice == ZW_CONNECTION_PUBLIC_TESTNET;
}

static void connection_status(struct gui_tree *t, const struct zw_model *m)
{
    zw_box_inset(t, NULL, GUI_COL, GS_BACKUP_ROW, 12, 0);
    gui_text(t, "connection_current", GS_BODY, selected_connection(m->requested));
    gui_end(t);
}

static void connection_network(struct gui_tree *t, const struct zw_model *m)
{
    bool local = m->connection_choice == ZW_CONNECTION_LOCAL_ZCLASSICD;
    bool alternate = m->connection_choice == ZW_CONNECTION_ALTERNATE;
    bool away = connection_away(m);
    gui_box(t, NULL, GUI_COL, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    if (away) {
        if (alternate)
            zw_button_height(t, "connection_switch", GS_BUTTON_PRIMARY, "Return to launch settings",
                             "connection.switch", 40);
        else
            zw_button_height(t, "connection_return", GS_BUTTON_PRIMARY, "Return to launch settings",
                             "connection.return", 40);
    }
    if (!local)
        zw_button_height(t, "connection_local", away ? GS_BUTTON_SECONDARY : GS_BUTTON_PRIMARY,
                         "Use local zclassicd wallet", "connection.local", 40);
    if (m->requested != ZW_PROFILE_TESTNET)
        zw_button_height(t, "connection_testnet", GS_BUTTON_SECONDARY,
                         "Use public testnet (free ZCT)", "connection.testnet", 40);
    gui_end(t);
}

static void connection_lab(struct gui_tree *t, const struct zw_model *m)
{
    bool release2 = m->launch_profile == ZW_PROFILE_RELEASE2;
    zw_box_inset(t, NULL, GUI_COL, GS_BACKUP_ROW, 12, 6);
    gui_text(t, NULL, GS_BACKUP_CAPTION, "Developer lab (read-only)");
    zw_text_wrap(t, "connection_info", GS_BACKUP_MUTED,
                 "Ironwood testnet needs a separate local Ironwood node running on 127.0.0.1:28123. "
                 "Sending and Sapling migration are unavailable.");
    if (m->connection_choice != ZW_CONNECTION_ALTERNATE)
        zw_button_height(t, "connection_switch", release2 ? GS_BUTTON_PRIMARY : GS_BUTTON_SECONDARY,
                         release2 ? "Find a local node automatically" : "Try Ironwood testnet (local port 28123)",
                         "connection.switch", 40);
    gui_end(t);
}

static void connection_footer(struct gui_tree *t)
{
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_spacer(t, 1);
    zw_button_height(t, "connection_cancel", GS_BUTTON_SECONDARY, "Cancel", "menu.close", 36);
    gui_end(t);
}

static void connection_dialog(struct gui_tree *t, const struct zw_model *m)
{
    gui_dialog_open(t, "connection", "Wallet connection", "menu.close", 520);
    connection_status(t, m);
    connection_network(t, m);
    connection_lab(t, m);
    zw_text_wrap(t, "connection_scope", GS_MUTED, "Switching clears the current draft for this session.");
    connection_footer(t);
    gui_end(t);
}

static void status_menu(struct gui_tree *t, const struct zw_model *m)
{
    gui_dialog(t, "status_menu_pop", "", "menu.close");
    if (zw_status_tx_current(m)) {
        gui_menu_item(t, "ms_copy", "Copy txid", "status.copy", true);
        if (zw_mainnet_explorer(m))
            gui_menu_item(t, "ms_explorer", "View tx on block explorer", "status.explorer", true);
    }
    gui_menu_item(t, "ms_refresh", "Refresh", "status.refresh", true);
    gui_end(t);
}

static void shortcuts_dialog(struct gui_tree *t)
{
    gui_dialog_open(t, "shortcuts", "Keyboard shortcuts", "menu.close", 500);
    static const struct { const char *title, *keys; } groups[] = {
        { "Navigation", "Ctrl+1 to Ctrl+4   Home, Send, Receive, Activity\n"
                        "Ctrl+5   Node   |   Ctrl+8   Backup\n"
                        "Alt+F / E / H   Open menu popups" },
        { "Actions", "F5 / Ctrl+R   Refresh\n"
                     "Ctrl+F   Find in Activity   |   Ctrl+E   Export CSV\n"
                     "Ctrl+L   Latest blocks and lookup\n"
                     "More > Recovery phrase" },
        { "Copy & Edit", "Ctrl+C   Copy selected address, name target, ID, or text\n"
                         "Ctrl+Shift+C   Copy address on Receive\n"
                         "Ctrl+Backspace / Ctrl+Delete   Delete a word\nEsc   Close or clear" },
    };
    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        zw_box_inset(t, NULL, GUI_COL, GS_BACKUP_ROW, 12, 4);
        gui_text(t, NULL, GS_AMOUNT, groups[i].title);
        zw_text_wrap(t, NULL, GS_BACKUP_MUTED, groups[i].keys);
        gui_end(t);
    }
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_spacer(t, 1);
    gui_button(t, "shortcuts_ok", GS_BUTTON_PRIMARY, "OK", "menu.close");
    gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
    gui_end(t);
}

static void menu_open(struct gui_tree *t, const char *id)
{
    gui_dialog(t, id, "", "menu.close");
}

static void menu_more(struct gui_tree *t, const struct zw_model *m, size_t screen)
{
    menu_open(t, "menu_more_pop");
    gui_menu_item(t, "mf_uri", "Pay zclassic URI\xE2\x80\xA6", "menu.uri", m->requested != ZW_PROFILE_RELEASE2);
    gui_menu_item(t, "mf_export", m->exporting ? "Cancel transaction export" : "Export transactions\xE2\x80\xA6",
                  "menu.export", zw_model_can_export(m));
    gui_menu_item(t, "mf_phrase", "Recovery phrase\xE2\x80\xA6", "menu.phrase",
                  m->conn == ZW_CONN_ONLINE && m->requested != ZW_PROFILE_RELEASE2);
    zw_lock_menu(t, m);
    if (screen == ZW_SCREEN_ACTIVITY)
        gui_menu_item(t, "me_find", "Find in Activity", "activity.find", true);
    if (m->send && m->owner_interactive)
        gui_menu_item(t, "me_fees", m->send->form.explicit_fee ? "Use default network fee" : "Allow custom fees",
                      "menu.customfees", true);
    gui_menu_item(t, "mh_shortcuts", "Keyboard shortcuts", "help.shortcuts", true);
    gui_menu_item(t, "mh_about", "About", "help.about", true);
    gui_menu_item(t, "mf_exit", "Exit", "app.exit", true);
    gui_end(t);
}

static void menu_file(struct gui_tree *t, const struct zw_model *m)
{
    menu_open(t, "menu_file_pop");
    gui_menu_item(t, "mf_uri", "Pay zclassic URI\xE2\x80\xA6", "menu.uri", m->requested != ZW_PROFILE_RELEASE2);
    gui_menu_item(t, "mf_phrase", "Recovery phrase\xE2\x80\xA6", "menu.phrase",
                  m->conn == ZW_CONN_ONLINE && m->requested != ZW_PROFILE_RELEASE2);
    gui_menu_item(t, "mf_export", m->exporting ? "Cancel transaction export" : "Export transactions\xE2\x80\xA6",
                  "menu.export", zw_model_can_export(m));
    zw_lock_menu(t, m);
    gui_menu_item(t, "mf_import", "Import private key (coming)", "menu.none", false);
    gui_menu_item(t, "mf_exit", "Exit", "app.exit", true);
    gui_end(t);
}

static void book_row(struct gui_tree *t, const struct zw_model *m, unsigned i)
{
    const struct zw_bal_row *r = &m->bal->rows[i];
    char id[GUI_ID_MAX], elided[48], amount[48];
    bool pub = r->kind == ZW_ADDR_PUBLIC;
    zw_box_inset(t, NULL, GUI_ROW, GS_BACKUP_ROW, 10, 8);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    gui_text(t, NULL, pub ? GS_PILL_PUBLIC : GS_PILL_PRIVATE, pub ? "PUBLIC" : "Private");
    zw_send_elide(r->addr, 8, elided, sizeof(elided));
    gui_text(t, NULL, GS_BODY, elided);
    gui_attr(t, GUI_A_GROW, 1);
    zw_amount_format_net(r->zat, amount, sizeof(amount), zw_test_coin_units(m));
    gui_text(t, NULL, GS_AMOUNT, amount);
    gui_flag(t, GUI_F_RIGHT);
    snprintf(id, sizeof(id), "book.copy.%u", i);
    zw_button_height(t, id, GS_BACKUP_BTN, "Copy", id, 30);
    if (m->requested != ZW_PROFILE_RELEASE2) {
        snprintf(id, sizeof(id), "book.send.%u", i);
        zw_button_height(t, id, GS_BUTTON_SECONDARY, "Send to", id, 30);
    }
    gui_end(t);
}

static void book_list(struct gui_tree *t, const struct zw_model *m)
{
    unsigned n = m->bal ? (unsigned)m->bal->n : 0;
    if (n > 8) n = 8;
    if (!n) {
        zw_text_wrap(t, "book_empty", GS_MUTED,
                     "No addresses with balance yet. Open Receive to view or create a receiving address.");
        gui_button(t, "book_open_receive", GS_BUTTON_SECONDARY, "Open Receive", "nav.receive");
        return;
    }
    gui_box(t, "book_rows", GUI_COL, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_flag(t, GUI_F_SCROLL_Y);
    if (n > 4) gui_attr(t, GUI_A_H, 340);
    for (unsigned i = 0; i < n; i++) book_row(t, m, i);
    gui_end(t);
}

static void book_footer(struct gui_tree *t)
{
    gui_box(t, "book_footer", GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_button(t, "book_receive", GS_BUTTON_SECONDARY, "Open Receive", "nav.receive");
    gui_spacer(t, 1);
    zw_button_height(t, "book_close", GS_BUTTON_PRIMARY, "Close", "menu.close", 36);
    gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
}

static void book_dialog(struct gui_tree *t, const struct zw_model *m)
{
    gui_dialog_open(t, "book_dialog", "Address book", "menu.close", 680);
    book_list(t, m);
    book_footer(t);
    gui_end(t);
}

static void menu_popup(struct gui_tree *t, const struct zw_model *m, size_t screen)
{
    char label[96];
    switch (m->menu) {
    case ZW_MENU_FILE: menu_file(t, m); break;
    case ZW_MENU_EDIT:
        menu_open(t, "menu_edit_pop");
        if (screen == ZW_SCREEN_ACTIVITY)
            gui_menu_item(t, "me_find", "Find in Activity", "activity.find", true);
        gui_menu_item(t, "me_book", "Address book", "menu.book", true);
        gui_menu_item(t, "me_settings", "Wallet connection\xE2\x80\xA6", "connection.open", true);
        if (m->send && m->owner_interactive)
            gui_menu_item(t, "me_fees", m->send->form.explicit_fee ? "Use default network fee" : "Allow custom fees",
                          "menu.customfees", true);
        gui_end(t);
        break;
    case ZW_MENU_MORE: menu_more(t, m, screen); break;
    case ZW_MENU_CONNECTION: connection_dialog(t, m); break;
    case ZW_MENU_HELP:
        menu_open(t, "menu_help_pop");
        gui_menu_item(t, "mh_about", "About", "help.about", true);
        gui_menu_item(t, "mh_shortcuts", "Keyboard shortcuts", "help.shortcuts", true);
        gui_end(t);
        break;
    case ZW_MENU_SHORTCUTS: shortcuts_dialog(t); break;
    case ZW_MENU_ROW:
        menu_open(t, "h_balances_pop");
        gui_menu_item(t, "mr_copy", "Copy address", "row.copy", true);
        char addr[100] = "";
        zw_home_row_address(m, m->menu_row, addr, sizeof(addr));
        snprintf(label, sizeof(label), "Send from %.40s...", addr);
        gui_menu_item(t, "mr_send", label, "row.send", m->requested != ZW_PROFILE_RELEASE2);
        gui_end(t);
        break;
    case ZW_MENU_TXROW: zw_activity_menu(t, m); break;
    case ZW_MENU_STATUS: status_menu(t, m); break;
    case ZW_MENU_BOOK: book_dialog(t, m); break;
    default: break;
    }
}

static bool public_testnet_mode(const struct zw_model *m)
{
    if (m->requested == ZW_PROFILE_RELEASE2 || zw_ironwood_network_name(m)) return false;
    return m->requested == ZW_PROFILE_TESTNET || zw_test_coin_units(m);
}

static void about_dialog(struct gui_tree *t, const struct zw_model *m)
{
    gui_dialog_open(t, "about", "About Z23 Wallet", "about.close", 460);
    zw_text_wrap(t, "about_what", GS_BODY,
                 public_testnet_mode(m)
                     ? "Z23 Wallet \xE2\x80\x94 ZClassic Testnet (ZCT test coins, no real value)"
                     : "Z23 Wallet \xE2\x80\x94 a lightweight wallet window for ZClassic (ZCL)");
    zw_box_inset(t, "about_info", GUI_COL, GS_BACKUP_ROW, 12, 4);
    gui_text_bind(t, "about_version", GS_MUTED, "about.version");
    gui_text_bind(t, "about_node", GS_MUTED, "about.node");
    gui_end(t);
    gui_box(t, "about_btns", GUI_ROW, GS_BODY);
    gui_spacer(t, 1);
    gui_button(t, "about_ok", GS_BUTTON_PRIMARY, "OK", "about.close");
    gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
    gui_end(t);
}

/* ---- rail ---- */

static void rail_btn(struct gui_tree *t, const char *id, const char *label, const char *action,
                     enum gui_style st, int h)
{
    gui_button(t, id, st, label, action);
    gui_attr(t, GUI_A_W, 180);
    gui_attr(t, GUI_A_H, h);
}

static void rail_screen(struct gui_tree *t, size_t screen, size_t i, enum gui_style idle, enum gui_style on, int h)
{
    char id[GUI_ID_MAX], act[GUI_ID_MAX];
    snprintf(id, sizeof(id), "nav_%s", zw_screens[i].name);
    snprintf(act, sizeof(act), "nav.%s", zw_screens[i].name);
    rail_btn(t, id, zw_screens[i].label, act, i == screen ? on : idle, h);
}

static void rail_brand(struct gui_tree *t, const struct zw_model *m)
{
    bool test_net = public_testnet_mode(m);
    gui_box(t, "nav_brand", GUI_ROW, GS_NAV);
    gui_attr(t, GUI_A_H, test_net ? 60 : 52);
    gui_attr(t, GUI_A_PAD, 6);
    gui_attr(t, GUI_A_GAP, 10);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    gui_box(t, "nav_brand_mark", GUI_COL, GS_ICON_OK);
    gui_attr(t, GUI_A_W, 34);
    gui_attr(t, GUI_A_H, 34);
    gui_end(t);
    gui_box(t, "nav_brand_col", GUI_COL, GS_NAV);
    gui_text(t, "nav_brand_name", GS_BRAND_NAME, "ZClassic");
    gui_text(t, "nav_brand_sub", test_net ? GS_PILL_PUBLIC : GS_BRAND_SUB,
             test_net ? "TESTNET ZCT" : "Your money.");
    gui_end(t);
    gui_end(t);
}

static void rail_primary(struct gui_tree *t, size_t screen, const struct zw_model *m)
{
    gui_box(t, "nav_primary", GUI_COL, GS_NAV);
    gui_attr(t, GUI_A_GAP, 4);
    for (size_t i = 0; i < ZW_SCREEN_ADVANCED; i++)
        rail_screen(t, screen, i, GS_NAV_ITEM, GS_NAV_ITEM_ACTIVE, 42);
    if (zw_names_available(m)) rail_screen(t, screen, ZW_SCREEN_NAMES, GS_NAV_ITEM, GS_NAV_ITEM_ACTIVE, 42);
    if (zw_tokens_available(m)) rail_screen(t, screen, ZW_SCREEN_TOKENS, GS_NAV_ITEM, GS_NAV_ITEM_ACTIVE, 42);
    gui_end(t);
}

static void rail_secondary(struct gui_tree *t, size_t screen, const struct zw_model *m)
{
    bool test_net = public_testnet_mode(m);
    gui_box(t, "nav_secondary", GUI_COL, GS_NAV);
    gui_attr(t, GUI_A_GAP, 2);
    rail_btn(t, "nav_net_toggle", test_net ? "Back to Mainnet" : "Testnet (ZCT)",
             "connection.toggle", GS_NAV_ADV, 36);
    rail_btn(t, "nav_book", "Address book", "book.open", GS_NAV_ADV, 36);
    if (zw_optional_screen_available(m, ZW_SCREEN_BACKUP))
        rail_screen(t, screen, ZW_SCREEN_BACKUP, GS_NAV_ADV, GS_NAV_ADV_ACTIVE, 36);
    rail_btn(t, "nav_settings", "Settings", "connection.open", GS_NAV_ADV, 36);
    rail_screen(t, screen, ZW_SCREEN_ADVANCED, GS_NAV_ADV, GS_NAV_ADV_ACTIVE, 36);
    rail_btn(t, "nav_more", "More", "menu.more", GS_NAV_ADV, 36);
    gui_end(t);
}

static void rail(struct gui_tree *t, size_t screen, const struct zw_model *m)
{
    gui_box(t, "rail", GUI_COL, GS_RAIL);
    gui_attr(t, GUI_A_W, 204);
    gui_attr(t, GUI_A_PAD, 12);
    gui_attr(t, GUI_A_GAP, 2);
    rail_brand(t, m);
    rail_primary(t, screen, m);
    gui_spacer(t, 1);
    rail_secondary(t, screen, m);
    gui_end(t);
}

/* ---- status bar ---- */

static enum gui_style status_icon(const struct zw_model *m)
{
    if (zw_display_progress(m) >= 0) return GS_ICON_WARN;
    if (m->sse_fields & ZW_SSE_STATUS)
        return !m->sse_serving || m->sse_peers == 0 ? GS_ICON_WARN : GS_ICON_OK;
    if (m->conn != ZW_CONN_ONLINE)
        return m->conn == ZW_CONN_STARTING || m->auto_boot_warming ? GS_ICON_WARN : GS_ICON_CRIT;
    bool peerless = m->have_net ? m->net.connections == 0 : m->have_info && m->info.connections == 0;
    return peerless ? GS_ICON_WARN : GS_ICON_OK;
}

static void statusbar(struct gui_tree *t, const struct zw_model *m)
{
    gui_box(t, "statusbar", GUI_ROW, GS_STATUSBAR);
    gui_attr(t, GUI_A_H, 30);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    gui_attr(t, GUI_A_GAP, 8);
    zw_fixed_spacer(t, GUI_A_W, 2);
    if (m->msg[0]) gui_text_bind(t, "status_msg", GS_STATUS_MSG, "status.msg");
    gui_spacer(t, 1);
    if (m->requested == ZW_PROFILE_RELEASE2)
        gui_text(t, "status_release2", GS_STATUS_LABEL, "Selected: Ironwood testnet (read-only)");
    gui_text_bind(t, "status_label", GS_STATUS_LABEL, "status.label");
    gui_box(t, "status_icon", GUI_COL, status_icon(m));
    gui_attr(t, GUI_A_W, 16);
    gui_attr(t, GUI_A_H, 16);
    gui_end(t);
    zw_fixed_spacer(t, GUI_A_W, 2);
    gui_end(t);
}

static void testnet_banner(struct gui_tree *t)
{
    zw_box_inset(t, "testnet_banner", GUI_ROW, GS_BANNER_SYNCING, 10, 10);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    zw_text_wrap(t, "testnet_banner_text", GS_BANNER_SYNCING,
                 "TESTNET WARNING \xE2\x80\x94 You are on public testnet (ZCT). "
                 "Test coins have NO real value.");
    gui_attr(t, GUI_A_GROW, 1);
    zw_button_height(t, "testnet_switch", GS_BUTTON_SECONDARY,
                     "Back to Mainnet", "connection.toggle", 32);
    gui_end(t);
}

static void network_banner(struct gui_tree *t, const struct zw_model *m)
{
    if (public_testnet_mode(m)) {
        testnet_banner(t);
        return;
    }
    const char *label = "Selected: IRONWOOD TESTNET  |  Read-only";
    if (m->requested != ZW_PROFILE_RELEASE2) {
        if (m->conn != ZW_CONN_ONLINE || !zw_ironwood_network_name(m)) return;
        label = "Node reported: IRONWOOD TESTNET";
    }
    gui_box(t, "ironwood_banner", GUI_ROW, GS_BANNER_INFO);
    gui_attr(t, GUI_A_PAD, 10);
    zw_text_wrap(t, "ironwood_banner_text", GS_BANNER_INFO, label);
    gui_end(t);
}

bool zw_optional_screen_available(const struct zw_model *m, size_t screen)
{
    if (screen == ZW_SCREEN_NAMES) return zw_names_available(m);
    if (screen == ZW_SCREEN_TOKENS) return zw_tokens_available(m);
    if (screen == ZW_SCREEN_BACKUP) return m->phrase_supported || zw_backup_file_available(m);
    return true;
}

void zw_shell_build(struct gui_tree *t, const struct zw_model *m, size_t screen)
{
    if (screen >= ZW_SCREEN_COUNT || !zw_optional_screen_available(m, screen)) screen = ZW_SCREEN_HOME;
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    zw_grow_box(t, "body", GUI_ROW, GS_SCREEN);
    rail(t, screen, m);
    zw_grow_box(t, "page", GUI_COL, GS_PAGE);
    zw_fixed_spacer(t, GUI_A_H, 16);
    zw_grow_box(t, "page_row", GUI_ROW, GS_PAGE);
    zw_fixed_spacer(t, GUI_A_W, 20);
    zw_grow_box(t, "page_body", GUI_COL, GS_PAGE);
    gui_attr(t, GUI_A_GAP, 8);
    network_banner(t, m);
    zw_screens[screen].build(t, m);
    gui_end(t);
    zw_fixed_spacer(t, GUI_A_W, 20);
    gui_end(t);
    zw_fixed_spacer(t, GUI_A_H, 16);
    gui_end(t);
    gui_end(t);
    statusbar(t, m);
    menu_popup(t, m, screen);
    if (m->menu == ZW_MENU_PHRASE || m->menu == ZW_MENU_RESTORE) zw_backup_dialog(t, m);
    if (m->menu == ZW_MENU_UNLOCK || m->menu == ZW_MENU_ENCRYPT) zw_lock_dialog(t, m);
    if (m->about_open) about_dialog(t, m);
    if (screen == ZW_SCREEN_ACTIVITY) zw_activity_dialogs(t, m);
    gui_end(t);
}

/* ---- bound text: status bar and About ---- */

static const char *offline_label(const struct zw_model *m)
{
    if (m->auto_boot_warming) return ZW_AUTOBOOT_STATUS;
    switch (m->conn) {
    case ZW_CONN_STARTING:
        return m->wallet_cached ? "Connecting\xE2\x80\xA6" : "Looking for your node\xE2\x80\xA6";
    case ZW_CONN_WARMING: return "Starting node";
    case ZW_CONN_NOT_FOUND: case ZW_CONN_REFUSED: return "No Connection";
    default: return "Connection needs attention";
    }
}

static void status_label(const struct zw_model *m, int64_t now_s, char *buf, size_t cap)
{
    int percent = zw_display_progress(m);
    if (percent >= 0) {
        snprintf(buf, cap, "Starting node \xC2\xB7 %d%%", percent);
        return;
    }
    if (zw_display_connection(m) != ZW_CONN_ONLINE) { zw_copy(buf, cap, offline_label(m)); return; }
    if (m->node_busy) { zw_copy(buf, cap, zw_node_busy_text); return; }
    if (!m->have_chain) { zw_copy(buf, cap, "Connected"); return; }
    static const char *const labels[] = {
        [ZW_SYNC_HELD] = "Ironwood validation on hold (block %s)",
        [ZW_SYNC_PEERLESS] = "No peers (block %s)",
        [ZW_SYNC_LOCAL] = "Local test network (block %s)",
        [ZW_SYNC_STALE] = "Waiting for new blocks (%s)",
    };
    enum zw_sync sync = zw_sync_classify(m, now_s);
    const char *fmt = (unsigned)sync < sizeof(labels) / sizeof(*labels) ? labels[sync] : NULL;
    if (fmt || (!m->testnet && sync != ZW_SYNC_SYNCING && sync != ZW_SYNC_FINDING)) {
        char h[32];
        zw_fmt_int(m->chain.blocks, h, sizeof(h));
        snprintf(buf, cap, fmt ? fmt : "Connected (%s)", h);
    } else {
        fmt = sync == ZW_SYNC_SYNCING ? "Syncing (%lld)" :
              sync == ZW_SYNC_FINDING ? "Syncing (block %lld)" : "Connected (testnet:%lld)";
        snprintf(buf, cap, fmt, (long long)m->chain.blocks);
    }
}

void zw_shell_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s)
{
    char t[300];
    status_label(m, now_s, t, sizeof(t));
    gui_ui_set(ui, "status.label", t);
    gui_ui_set(ui, "status.msg", m->msg);
    gui_ui_set(ui, "about.version", "Version " ZW_VERSION " (" ZW_RELEASE_DATE ")");
    zw_node_about(m, t, sizeof(t));
    gui_ui_set(ui, "about.node", t);
}

void zw_model_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s)
{
    char t[1600];
    zw_shell_publish(m, ui, now_s);
    zw_connect_text(m, t, sizeof(t));
    gui_ui_set(ui, "connect.text", t);
    int percent = zw_connect_progress(m);
    if (percent >= 0)
        zw_publish_text(ui, "connect.progress", "%d", percent * 10);
    else gui_ui_set(ui, "connect.progress", "");
    zw_home_publish(m, ui, now_s);
    zw_receive_publish(m, ui);
    zw_advanced_publish(m, ui);
    zw_activity_publish(m, ui);
}
