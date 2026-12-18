/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Connect card shown at the top of Home until the node answers:
 * STARTING ("Looking for your node..."), NOT_FOUND (every searched folder
 * with its reason, never an empty list), REFUSED (host:port), AUTH (names
 * the credential source, never its value), WARMING and BAD_REPLY. Wording
 * names the node kind the user asked for. The status line is selectable
 * so a click can copy it. */
#include <stdio.h>
#include <string.h>

#include "zw.h"

#define DASH "\xE2\x80\x94"
#define ELLIPSIS "\xE2\x80\xA6"

static const char k_ironwood_down[] =
    "No local Ironwood testnet node is answering at 127.0.0.1:%u. "
    "Start a local Ironwood node, or return to your regular wallet.";

static bool live_warmup(const struct zw_model *m, char *buf, size_t cap)
{
    int percent = zw_display_progress(m);
    if (percent < 0) return false;
    const char *phase = m->sse_fields & ZW_SSE_STATUS ? m->sse_phase : m->warm_phase;
    if (*phase) snprintf(buf, cap, "Starting Z23: %s (%d%%)", phase, percent);
    else snprintf(buf, cap, "Starting node (%d%%)", percent);
    return true;
}

static const char *wanted(const struct zw_model *m)
{
    switch (m->requested) {
    case ZW_PROFILE_ZCLASSICD: return "a ZClassic node (zclassicd)";
    case ZW_PROFILE_Z23: return "a Z23 node";
    case ZW_PROFILE_RELEASE2: return "the private Ironwood testnet node";
    case ZW_PROFILE_TESTNET: return "a public ZClassic testnet node";
    default: return "a Z23 node or a ZClassic node (zclassicd)";
    }
}

size_t zw_connect_paths(const struct zw_model *m, const char *dash, char *buf, size_t cap)
{
    if (!cap) return 0;
    size_t used = 0;
    buf[0] = 0;
    for (size_t i = 0; i < m->report.ntried && used < cap; i++) {
        int n = snprintf(buf + used, cap - used, "%s %s %s\n",
                         m->report.tried[i].path, dash, m->report.tried[i].reason);
        if (n < 0) { buf[used] = 0; return cap; }
        if ((size_t)n >= cap - used) return cap;
        used += (size_t)n;
    }
    return used;
}

static void ironwood_not_found_tail(const struct zw_model *m, char *buf, size_t cap)
{
    int n = snprintf(buf, cap, k_ironwood_down, (unsigned)m->port);
    if (n < 0 || (size_t)n >= cap) return;
    snprintf(buf + n, cap - (size_t)n,
             " For a custom node folder, run z23-wallet --node=ironwood-testnet --datadir=\"<Ironwood data folder>\".");
}

static void not_found_text(const struct zw_model *m, char *buf, size_t cap)
{
    if (!cap) return;
    int r = snprintf(buf, cap, "Couldn't find %s on this computer.\n", wanted(m));
    if (r < 0) { buf[0] = 0; return; }
    if ((size_t)r >= cap) return;
    size_t o = (size_t)r;
    if (m->report.ntried == 0) {
        static const char k_no_dir[] = "No folder could be searched.\n";
        zw_copy(buf + o, cap - o, k_no_dir);
        if (sizeof(k_no_dir) - 1 >= cap - o) return;
        o += sizeof(k_no_dir) - 1;
    }
    size_t paths = zw_connect_paths(m, DASH, buf + o, cap - o);
    if (paths >= cap - o) return;
    o += paths;
    if (m->requested == ZW_PROFILE_RELEASE2) ironwood_not_found_tail(m, buf + o, cap - o);
    else if (m->requested == ZW_PROFILE_TESTNET)
        zw_copy(buf + o, cap - o, "Start your testnet node (-testnet), or choose Wallet connection to switch back.");
    else
        zw_copy(buf + o, cap - o, "Start your node, or run z23-wallet --datadir=<folder>.");
}

static void auth_text(const struct zw_model *m, char *buf, size_t cap)
{
    if (m->cred_src == ZW_CRED_CONF && m->conf_path[0])
        snprintf(buf, cap, "Your node refused the login in %s.", m->conf_path);
    else
        snprintf(buf, cap, "Your node refused this wallet's login. The .cookie in %s may belong to another "
                 "node; check --datadir.", m->datadir[0] ? m->datadir : "the data folder");
}

const char zw_node_busy_text[] = "Node is busy" ELLIPSIS " retrying";

static bool ironwood_offline(const struct zw_model *m, enum zw_conn conn)
{
    return m->requested == ZW_PROFILE_RELEASE2 &&
           (conn == ZW_CONN_NOT_FOUND || conn == ZW_CONN_REFUSED);
}

bool zw_local_switch_visible(const struct zw_model *m)
{
    return m->local_zclassicd && m->requested == ZW_PROFILE_AUTO && m->profile == ZW_PROFILE_Z23 &&
           zw_display_connection(m) == ZW_CONN_WARMING && zw_display_progress(m) >= 0;
}

void zw_connect_text(const struct zw_model *m, char *buf, size_t cap)
{
    if (live_warmup(m, buf, cap)) return;
    if (m->auto_boot_warming) { zw_copy(buf, cap, ZW_AUTOBOOT_STATUS); return; }
    switch (m->conn) {
    case ZW_CONN_STARTING: zw_copy(buf, cap, "Looking for your node" ELLIPSIS); break;
    case ZW_CONN_NOT_FOUND: not_found_text(m, buf, cap); break;
    case ZW_CONN_REFUSED:
        if (m->requested == ZW_PROFILE_RELEASE2)
            snprintf(buf, cap, k_ironwood_down, (unsigned)m->port);
        else
            snprintf(buf, cap, "Your node at 127.0.0.1:%u isn't answering. Retrying in %u s.", (unsigned)m->port,
                     zw_backoff_s(m->fail_count));
        break;
    case ZW_CONN_WARMING: snprintf(buf, cap, "Your node is starting: %s", m->conn_msg); break;
    case ZW_CONN_AUTH: auth_text(m, buf, cap); break;
    case ZW_CONN_ONLINE: zw_copy(buf, cap, m->node_busy ? zw_node_busy_text : ""); break;
    default:
        snprintf(buf, cap, "Your node sent a reply this wallet doesn't understand (%s). Check that "
                 "z23-wallet and the node are from the same release.", m->conn_msg);
        break;
    }
}

void zw_screen_connect_build(struct gui_tree *t, const struct zw_model *m)
{
    enum zw_conn conn = zw_display_connection(m);
    bool live = zw_display_progress(m) >= 0;
    zw_box_inset(t, "c_card", GUI_COL, GS_CARD, 16, 12);
    gui_text_bind(t, "c_text", GS_BODY, "connect.text");
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    if (zw_connect_progress(m) >= 0) gui_progress(t, "c_progress", "connect.progress");
    if (conn != ZW_CONN_STARTING && !m->auto_boot_warming) {
        zw_body_row(t, "c_btns", 8);
        bool iw_off = ironwood_offline(m, conn);
        if (iw_off) {
            gui_button(t, "c_return", GS_BUTTON_PRIMARY, "Return to your wallet",
                       m->launch_profile == ZW_PROFILE_RELEASE2 ? "connection.switch" : "connection.return");
            gui_flag(t, GUI_F_DEFAULT);
        }
        if (!live) {
            gui_button(t, "c_retry", iw_off ? GS_BUTTON_SECONDARY : GS_BUTTON_PRIMARY, "Try again", "connect.retry");
            if (!iw_off) gui_flag(t, GUI_F_DEFAULT);
        }
        gui_button(t, "c_copy", GS_BUTTON, "Copy details", "connect.copy");
        if (zw_local_switch_visible(m))
            gui_button(t, "c_local", GS_BUTTON_SECONDARY, "Use local zclassicd", "connection.local");
        if (m->requested == ZW_PROFILE_RELEASE2 || m->requested == ZW_PROFILE_TESTNET)
            gui_button(t, "c_connection", GS_BUTTON, "Wallet connection", "connection.open");
        gui_end(t);
    }
    gui_end(t);
}
