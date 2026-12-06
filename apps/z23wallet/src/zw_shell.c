/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the window shell, as beta13 lays it out: menu bar (File, Edit,
 * Help) with drop-down menus, the navigation rail (screens from
 * zw_screens.def, Advanced pinned to the bottom behind the gear), the page,
 * and the status bar (transient message left; node label and a 16x16
 * status icon right). Edit's Address book is enabled and names menu.book.
 * Also the group-box helpers every screen uses. */
#include <stdio.h>
#include <string.h>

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

void zw_group_begin(struct gui_tree *t, const char *id, const char *title, int inset_x, int inset_top, bool grow)
{
    char sub[GUI_ID_MAX];
    gui_box(t, id, GUI_COL, GS_GROUP);
    if (grow) gui_attr(t, GUI_A_GROW, 1);
    snprintf(sub, sizeof(sub), "%.24s_title", id);
    gui_text(t, sub, GS_GROUP_TITLE, title);
    snprintf(sub, sizeof(sub), "%.24s_row", id);
    gui_box(t, sub, GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GROW, 1);
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_W, inset_x);
    snprintf(sub, sizeof(sub), "%.24s_body", id);
    gui_box(t, sub, GUI_COL, GS_BODY);
    gui_attr(t, GUI_A_GROW, 1);
    gui_attr(t, GUI_A_GAP, 6);
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_H, inset_top - 6);
}

void zw_group_end(struct gui_tree *t, int inset_right, int inset_bottom)
{
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_H, inset_bottom - 6);
    gui_end(t); /* body */
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_W, inset_right);
    gui_end(t); /* row */
    gui_end(t); /* group */
}

/* The shared placeholder body the three later screens start from. */
void zw_screen_soon(struct gui_tree *t, const char *prefix, const char *title, const char *body)
{
    char id[GUI_ID_MAX];
    snprintf(id, sizeof(id), "%s_group", prefix);
    zw_group_begin(t, id, title, 26, 17, true);
    snprintf(id, sizeof(id), "%s_soon", prefix);
    gui_text(t, id, GS_MUTED, body);
    gui_flag(t, GUI_F_WRAP);
    gui_spacer(t, 1);
    zw_group_end(t, 25, 12);
}

/* ---- menu bar and menus ---- */

static void menubar(struct gui_tree *t)
{
    gui_box(t, "menubar", GUI_ROW, GS_MENUBAR);
    gui_attr(t, GUI_A_H, 31);
    gui_attr(t, GUI_A_GAP, 2);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_W, 2);
    static const char *const ids[3] = { "menu_file", "menu_edit", "menu_help" };
    static const char *const labels[3] = { "File", "Edit", "Help" };
    static const char *const acts[3] = { "menu.file", "menu.edit", "menu.help" };
    for (int i = 0; i < 3; i++) {
        gui_button(t, ids[i], GS_MENUBAR_ITEM, labels[i], acts[i]);
        gui_attr(t, GUI_A_H, 25);
    }
    gui_end(t);
}

static const char *selected_connection(enum zw_profile profile)
{
    switch (profile) {
    case ZW_PROFILE_RELEASE2: return "Selected: IRONWOOD TESTNET (read-only)";
    case ZW_PROFILE_TESTNET: return "Selected: public ZClassic testnet";
    case ZW_PROFILE_ZCLASSICD: return "Selected: zclassicd wallet";
    case ZW_PROFILE_Z23: return "Selected: Z23 node";
    case ZW_PROFILE_AUTO: return "Selected: automatic node discovery";
    }
    return "Selected connection unknown";
}

static void connection_dialog(struct gui_tree *t, const struct zw_model *m)
{
    bool local = m->connection_choice == ZW_CONNECTION_LOCAL_ZCLASSICD;
    bool alternate = m->connection_choice == ZW_CONNECTION_ALTERNATE;
    gui_dialog(t, "connection", "Wallet connection", "menu.close");
    gui_attr(t, GUI_A_W, 480);
    gui_text(t, "connection_current", GS_BODY, selected_connection(m->requested));
    gui_text(t, "connection_info", GS_MUTED, "Ironwood testnet is read-only. Sending and Sapling migration are unavailable.");
    gui_flag(t, GUI_F_WRAP);
    gui_text(t, "connection_scope", GS_MUTED, "Switching clears the current draft for this session.");
    gui_flag(t, GUI_F_WRAP);
    if (!local) gui_button(t, "connection_local", GS_BUTTON, "Use local zclassicd wallet", "connection.local");
    if (m->requested != ZW_PROFILE_TESTNET)
        gui_button(t, "connection_testnet", GS_BUTTON, "Use public testnet", "connection.testnet");
    const char *other = m->launch_profile == ZW_PROFILE_RELEASE2 ? "Find a local node automatically" : "Try Ironwood testnet";
    gui_button(t, "connection_switch", GS_BUTTON_PRIMARY, alternate ? "Return to launch settings" : other, "connection.switch");
    if (local || m->connection_choice == ZW_CONNECTION_PUBLIC_TESTNET)
        gui_button(t, "connection_return", GS_BUTTON, "Return to launch settings", "connection.return");
    gui_button(t, "connection_cancel", GS_BUTTON, "Cancel", "menu.close");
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
    gui_dialog(t, "shortcuts", "Keyboard shortcuts", "menu.close");
    gui_attr(t, GUI_A_W, 500);
    static const struct { const char *title, *keys; } groups[] = {
        { "Navigation", "Ctrl+1 to Ctrl+5   Home, Send, Receive, Activity, Advanced\n"
                        "Alt+F/E/H + arrow keys   Navigate menus" },
        { "Actions", "F5 / Ctrl+R   Refresh\nCtrl+F   Find in Activity\n"
                     "Ctrl+E   Export CSV\nCtrl+L   Open Block Lookup\nFile > Recovery phrase" },
        { "Copy & Edit", "Ctrl+C   Copy selected address, name target, ID, or text\n"
                         "Ctrl+Shift+C   Copy address on Receive\n"
                         "Ctrl+Backspace / Ctrl+Delete   Delete a word\nEsc   Close or clear" },
    };
    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        gui_box(t, NULL, GUI_COL, GS_BODY);
        gui_attr(t, GUI_A_GAP, 4);
        gui_text(t, NULL, GS_AMOUNT, groups[i].title);
        gui_text(t, NULL, GS_MUTED, groups[i].keys);
        gui_flag(t, GUI_F_WRAP);
        gui_end(t);
    }
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_spacer(t, 1);
    gui_button(t, "shortcuts_ok", GS_BUTTON_PRIMARY, "OK", "menu.close");
    gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
    gui_end(t);
}

static void zw_phrase_dialog(struct gui_tree *t, const struct zw_phrase_view *p)
{
    gui_dialog(t, "phrase_dialog", "Recovery phrase", "menu.close");
    gui_attr(t, GUI_A_W, 520);
    if (p->supported) {
        char summary[96];
        snprintf(summary, sizeof(summary), "Seed fingerprint: %s", p->fingerprint[0] ? p->fingerprint : "Unavailable");
        gui_text(t, "phrase_fingerprint", GS_BODY, summary);
        if (p->uncovered)
            snprintf(summary, sizeof(summary), "%zu older/imported address(es) are not covered by this recovery phrase.",
                     p->uncovered);
        gui_text(t, "phrase_coverage", GS_MUTED, p->uncovered ? summary :
                 "All addresses are covered by this recovery phrase.");
        gui_flag(t, GUI_F_WRAP);
        if (p->phrase[0]) {
            gui_text(t, "phrase_words", GS_BODY, p->phrase);
            gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
            gui_button(t, "phrase_hide", GS_BUTTON, "Hide words", "phrase.hide");
        } else {
            gui_button(t, "phrase_show", GS_BUTTON, p->available ? "Show 24-word phrase" : "Recovery phrase unavailable",
                       "phrase.show");
            if (!p->available || p->pending) gui_flag(t, GUI_F_DISABLED);
        }
        gui_text(t, NULL, GS_BODY, "Restore from 24-word phrase");
        gui_input(t, ZW_PHRASE_INPUT, GUI_IN_MEMO, NULL, "Enter 24 space-separated words", ZW_PHRASE_CAP - 1);
        gui_attr(t, GUI_A_H, 62);
        if (p->pending) gui_flag(t, GUI_F_DISABLED);
        gui_button(t, "phrase_restore", GS_BUTTON_PRIMARY, "Restore phrase", "phrase.restore");
        if (p->pending) gui_flag(t, GUI_F_DISABLED);
    }
    const char *message = p->message;
    if (p->pending == ZW_PHRASE_RESTORE) message = "Restoring and rescanning...";
    else if (p->pending && !p->supported) message = "Checking recovery phrase support...";
    gui_text(t, "phrase_status", GS_MUTED, message);
    gui_flag(t, GUI_F_WRAP);
    gui_button(t, "phrase_close", GS_BUTTON, "Close", "menu.close");
    gui_end(t);
}

static void menu_popup(struct gui_tree *t, const struct zw_model *m, size_t screen)
{
    char label[96];
    switch (m->menu) {
    case ZW_MENU_FILE:
        gui_dialog(t, "menu_file_pop", "", "menu.close");
        gui_menu_item(t, "mf_uri", "Pay zclassic URI\xE2\x80\xA6", "menu.uri", m->requested != ZW_PROFILE_RELEASE2);
        gui_menu_item(t, "mf_phrase", "Recovery phrase\xE2\x80\xA6", "menu.phrase",
                      m->conn == ZW_CONN_ONLINE && m->requested != ZW_PROFILE_RELEASE2);
        gui_menu_item(t, "mf_export", m->exporting ? "Cancel transaction export" : "Export transactions\xE2\x80\xA6",
                      "menu.export", zw_model_can_export(m));
        gui_menu_item(t, "mf_import", "Import private key (coming)", "menu.none", false);
        gui_menu_item(t, "mf_exit", "Exit", "app.exit", true);
        gui_end(t);
        break;
    case ZW_MENU_EDIT:
        gui_dialog(t, "menu_edit_pop", "", "menu.close");
        if (screen == ZW_SCREEN_ACTIVITY)
            gui_menu_item(t, "me_find", "Find in Activity", "activity.find", true);
        gui_menu_item(t, "me_book", "Address book", "menu.book", true);
        gui_menu_item(t, "me_settings", "Wallet connection\xE2\x80\xA6", "connection.open", true);
        if (m->send && m->owner_interactive)
            gui_menu_item(t, "me_fees", m->send->form.explicit_fee ? "Use default network fee" : "Allow custom fees",
                          "menu.customfees", true);
        gui_end(t);
        break;
    case ZW_MENU_CONNECTION: connection_dialog(t, m); break;
    case ZW_MENU_HELP:
        gui_dialog(t, "menu_help_pop", "", "menu.close");
        gui_menu_item(t, "mh_about", "About", "help.about", true);
        gui_menu_item(t, "mh_shortcuts", "Keyboard shortcuts", "help.shortcuts", true);
        gui_end(t);
        break;
    case ZW_MENU_SHORTCUTS: shortcuts_dialog(t); break;
    case ZW_MENU_ROW:
        gui_dialog(t, "h_balances_pop", "", "menu.close");
        gui_menu_item(t, "mr_copy", "Copy address", "row.copy", true);
        char addr[100] = "";
        zw_home_row_address(m, m->menu_row, addr, sizeof(addr));
        snprintf(label, sizeof(label), "Send from %.40s...", addr);
        gui_menu_item(t, "mr_send", label, "row.send", m->requested != ZW_PROFILE_RELEASE2);
        gui_end(t);
        break;
    case ZW_MENU_TXROW: zw_activity_menu(t, m); break;
    case ZW_MENU_STATUS: status_menu(t, m); break;
    default: break;
    }
}

static void about_dialog(struct gui_tree *t)
{
    gui_dialog(t, "about", "About Z23 Wallet", "about.close");
    gui_attr(t, GUI_A_W, 460);
    gui_text(t, "about_what", GS_BODY, "Z23 Wallet \xE2\x80\x94 a lightweight wallet window for ZClassic (ZCL)");
    gui_flag(t, GUI_F_WRAP);
    gui_text_bind(t, "about_version", GS_MUTED, "about.version");
    gui_text_bind(t, "about_node", GS_MUTED, "about.node");
    gui_box(t, "about_btns", GUI_ROW, GS_BODY);
    gui_spacer(t, 1);
    gui_button(t, "about_ok", GS_BUTTON_PRIMARY, "OK", "about.close");
    gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
    gui_end(t);
}

/* ---- rail ---- */

static void rail_item(struct gui_tree *t, size_t screen, size_t i)
{
    char id[GUI_ID_MAX], act[GUI_ID_MAX];
    bool adv = i == ZW_SCREEN_ADVANCED, on = i == screen;
    snprintf(id, sizeof(id), "nav_%s", zw_screens[i].name);
    snprintf(act, sizeof(act), "nav.%s", zw_screens[i].name);
    if (adv) gui_spacer(t, 1);
    gui_button(t, id, adv ? (on ? GS_NAV_ADV_ACTIVE : GS_NAV_ADV) : (on ? GS_NAV_ITEM_ACTIVE : GS_NAV_ITEM),
               zw_screens[i].label, act);
    gui_attr(t, GUI_A_W, 152);
    gui_attr(t, GUI_A_H, adv ? 42 : 48);
}

static void rail(struct gui_tree *t, size_t screen, const struct zw_model *m)
{
    gui_box(t, "rail", GUI_COL, GS_RAIL);
    gui_attr(t, GUI_A_W, 168);
    gui_attr(t, GUI_A_PAD, 8);
    gui_attr(t, GUI_A_GAP, 6);
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_H, 2); /* 8 pad + 2 + 6 gap: the first item sits 16 below the top */
    for (size_t i = 0; i < ZW_SCREEN_ADVANCED; i++) rail_item(t, screen, i);
    if (zw_names_available(m)) rail_item(t, screen, ZW_SCREEN_NAMES);
    if (zw_tokens_available(m)) rail_item(t, screen, ZW_SCREEN_TOKENS);
    rail_item(t, screen, ZW_SCREEN_ADVANCED);
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_H, 2);
    gui_end(t);
}

/* ---- status bar ---- */

static enum gui_style status_icon(const struct zw_model *m)
{
    if (m->conn != ZW_CONN_ONLINE) return m->conn == ZW_CONN_STARTING ? GS_ICON_WARN : GS_ICON_CRIT;
    bool peerless = m->have_net ? m->net.connections == 0 : m->have_info && m->info.connections == 0;
    return peerless ? GS_ICON_WARN : GS_ICON_OK;
}

static void statusbar(struct gui_tree *t, const struct zw_model *m)
{
    gui_box(t, "statusbar", GUI_ROW, GS_STATUSBAR);
    gui_attr(t, GUI_A_H, 30);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    gui_attr(t, GUI_A_GAP, 8);
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_W, 2);
    if (m->msg[0]) gui_text_bind(t, "status_msg", GS_STATUS_MSG, "status.msg");
    gui_spacer(t, 1);
    if (m->requested == ZW_PROFILE_RELEASE2)
        gui_text(t, "status_release2", GS_STATUS_LABEL, "Selected: Ironwood testnet (read-only)");
    gui_text_bind(t, "status_label", GS_STATUS_LABEL, "status.label");
    gui_box(t, "status_icon", GUI_COL, status_icon(m));
    gui_attr(t, GUI_A_W, 16);
    gui_attr(t, GUI_A_H, 16);
    gui_end(t);
    gui_spacer(t, 0);
    gui_attr(t, GUI_A_W, 2);
    gui_end(t);
}

static void network_banner(struct gui_tree *t, const struct zw_model *m)
{
    const char *label = "Selected: IRONWOOD TESTNET  |  Read-only";
    if (m->requested != ZW_PROFILE_RELEASE2) {
        if (m->conn != ZW_CONN_ONLINE || !zw_ironwood_network_name(m)) return;
        label = "Node reported: IRONWOOD TESTNET";
    }
    gui_box(t, "ironwood_banner", GUI_ROW, GS_BANNER_INFO);
    gui_attr(t, GUI_A_PAD, 10);
    gui_text(t, "ironwood_banner_text", GS_BANNER_INFO, label);
    gui_flag(t, GUI_F_WRAP);
    gui_end(t);
}

bool zw_optional_screen_available(const struct zw_model *m, size_t screen)
{
    if (screen == ZW_SCREEN_NAMES) return zw_names_available(m);
    if (screen == ZW_SCREEN_TOKENS) return zw_tokens_available(m);
    return true;
}

void zw_shell_build(struct gui_tree *t, const struct zw_model *m, size_t screen)
{
    if (screen >= ZW_SCREEN_COUNT || !zw_optional_screen_available(m, screen)) screen = ZW_SCREEN_HOME;
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    menubar(t);
    gui_box(t, "body", GUI_ROW, GS_SCREEN);
    gui_attr(t, GUI_A_GROW, 1);
    rail(t, screen, m);
    gui_box(t, "page", GUI_COL, GS_PAGE);
    gui_attr(t, GUI_A_GROW, 1);
    gui_attr(t, GUI_A_PAD, 12);
    gui_attr(t, GUI_A_GAP, 8);
    network_banner(t, m);
    zw_screens[screen].build(t, m);
    gui_end(t);
    gui_end(t);
    statusbar(t, m);
    menu_popup(t, m, screen);
    if (m->phrase) zw_phrase_dialog(t, m->phrase);
    if (m->about_open) about_dialog(t);
    if (screen == ZW_SCREEN_ACTIVITY) zw_activity_dialogs(t, m);
    gui_end(t);
}

/* ---- bound text: status bar and About ---- */

static void status_label(const struct zw_model *m, int64_t now_s, char *buf, size_t cap)
{
    char h[32];
    zw_fmt_int(m->chain.blocks, h, sizeof(h));
    switch (m->conn) {
    case ZW_CONN_ONLINE: break;
    case ZW_CONN_STARTING: snprintf(buf, cap, "Looking for your node\xE2\x80\xA6"); return;
    case ZW_CONN_WARMING: snprintf(buf, cap, "Starting node"); return;
    case ZW_CONN_NOT_FOUND: case ZW_CONN_REFUSED: snprintf(buf, cap, "No Connection"); return;
    default: snprintf(buf, cap, "Connection needs attention"); return;
    }
    if (!m->have_chain) { snprintf(buf, cap, "Connected"); return; }
    switch (zw_sync_classify(m, now_s)) {
    case ZW_SYNC_HELD: snprintf(buf, cap, "Ironwood validation on hold (block %s)", h); break;
    case ZW_SYNC_SYNCING: snprintf(buf, cap, "Syncing (%lld)", (long long)m->chain.blocks); break;
    case ZW_SYNC_FINDING: snprintf(buf, cap, "Syncing (block %lld)", (long long)m->chain.blocks); break;
    case ZW_SYNC_PEERLESS: snprintf(buf, cap, "No peers (block %s)", h); break;
    case ZW_SYNC_LOCAL: snprintf(buf, cap, "Local test network (block %s)", h); break;
    case ZW_SYNC_STALE: snprintf(buf, cap, "Waiting for new blocks (%s)", h); break;
    default:
        if (m->testnet) snprintf(buf, cap, "Connected (testnet:%lld)", (long long)m->chain.blocks);
        else snprintf(buf, cap, "Connected (%s)", h);
        break;
    }
}

void zw_shell_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s)
{
    char t[300], ver[48];
    status_label(m, now_s, t, sizeof(t));
    gui_ui_set(ui, "status.label", t);
    gui_ui_set(ui, "status.msg", m->msg);
    gui_ui_set(ui, "about.version", "Version " ZW_VERSION " (" ZW_RELEASE_DATE ")");
    if (m->conn != ZW_CONN_ONLINE) {
        snprintf(t, sizeof(t), "Node: not connected yet");
    } else if (!strcmp(zw_node_kind(m), "zclassicd")) {
        zw_version_decode(m->have_info && m->info.version ? m->info.version : m->net.version, ver, sizeof(ver));
        snprintf(t, sizeof(t), "Node (zclassicd): %s at 127.0.0.1:%u", ver, (unsigned)m->port);
    } else {
        snprintf(t, sizeof(t), "Node (Z23): %s at 127.0.0.1:%u", m->net.subversion[0] ? m->net.subversion : "Z23",
                 (unsigned)m->port);
    }
    gui_ui_set(ui, "about.node", t);
}

void zw_model_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s)
{
    char t[1600];
    zw_shell_publish(m, ui, now_s);
    zw_connect_text(m, t, sizeof(t));
    gui_ui_set(ui, "connect.text", t);
    char pm[16] = "";
    if (m->conn == ZW_CONN_WARMING && m->warm_percent >= 0) snprintf(pm, sizeof(pm), "%d", m->warm_percent * 10);
    gui_ui_set(ui, "connect.progress", pm);
    zw_home_publish(m, ui, now_s);
    zw_receive_publish(m, ui);
    zw_advanced_publish(m, ui);
    zw_activity_publish(m, ui);
}
