/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Advanced (beta13's node-stats page, formerly "Node"): the node
 * line naming its kind and port, Connections, Block height, Network
 * solution rate, the P2P line and the diagnostics copy button. The data
 * folder line is selectable so a click can copy it. */
#include <stdio.h>
#include <string.h>

#include "zw.h"
#include "zw_node_chart.h"
#include "zw_node_tiles.h"

#define MID "\xC2\xB7"
#define DASH "\xE2\x80\x94"

static void label_row(struct gui_tree *t, const char *id, const char *label, const char *bind)
{
    char rid[GUI_ID_MAX], lid[GUI_ID_MAX], vid[GUI_ID_MAX];
    snprintf(rid, sizeof(rid), "%.24s_row", id);
    snprintf(lid, sizeof(lid), "%.24s_lbl", id);
    snprintf(vid, sizeof(vid), "%.24s_val", id);
    gui_box(t, rid, GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    if (label[0] == '@') gui_text_bind(t, lid, GS_MUTED, label + 1);
    else gui_text(t, lid, GS_MUTED, label);
    gui_spacer(t, 1);
    gui_text_bind(t, vid, GS_AMOUNT, bind);
    gui_end(t);
}

static void chart_contents(struct gui_tree *t, const struct zw_model *m)
{
    gui_text(t, "node_chart_title", GS_BODY, "Network hashrate over the last day");
    if (!zw_node_chart_available(&m->node_history)) {
        gui_text(t, "node_chart_status", GS_MUTED, m->node_scan.completed ?
                 "Not enough hashrate samples from this node." : "Collecting hashrate samples…");
        return;
    }
    zw_node_chart_build(t, &m->node_history);
    gui_box(t, NULL, GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_button(t, "node_chart_sample", GS_BUTTON_SECONDARY, "Cycle samples", "node.chart.sample");
    gui_text_bind(t, "node_chart_value", GS_MUTED, "adv.sample");
    gui_flag(t, GUI_F_WRAP);
    gui_end(t);
}

static void publish_sample(const struct zw_node_history *h, struct gui_ui *ui)
{
    if (!h->selected || h->selected > h->count) {
        gui_ui_set(ui, "adv.sample", "");
        return;
    }
    const struct zw_node_point *p = &h->points[h->selected - 1];
    char age[48], rate[64], label[128];
    zw_node_format_age(p->age_seconds, age, sizeof(age));
    zw_node_format_rate(p->solps, rate, sizeof(rate));
    snprintf(label, sizeof(label), "%s · %s", p->age_seconds ? age : "Latest", rate);
    gui_ui_set(ui, "adv.sample", label);
}

void zw_screen_advanced_build(struct gui_tree *t, const struct zw_model *m)
{
    bool compact = m->narrow || m->node_short_window;
    zw_group_begin(t, "a_node", "Node", 26, 17, true);
    if (m->node_blocks_open && m->conn == ZW_CONN_ONLINE) {
        gui_button(t, "a_blocks_back", GS_BUTTON_SECONDARY, "Back to node details", "block.back");
        zw_node_blocks_build(t, m);
        zw_group_end(t, 25, 12);
        return;
    }
    if (compact && m->node_chart_open && m->conn == ZW_CONN_ONLINE) {
        gui_button(t, "a_chart_back", GS_BUTTON_SECONDARY, "Back to node details", "node.chart.back");
        chart_contents(t, m);
        zw_group_end(t, 25, 12);
        return;
    }
    gui_text_bind(t, "a_nodeline", GS_BODY, "adv.node");
    gui_flag(t, GUI_F_ELLIPSIS);
    label_row(t, "a_conn", "Connections", "adv.connections");
    label_row(t, "a_height", "@adv.height_label", "adv.height");
    label_row(t, "a_solps", "Network solution rate", "adv.solps");
    gui_text_bind(t, "a_p2p", GS_MUTED, "adv.p2p");
    gui_text_bind(t, "a_datadir", GS_MUTED, "adv.datadir");
    gui_flag(t, GUI_F_ELLIPSIS | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    gui_box(t, "a_btns", GUI_ROW, GS_BODY);
    gui_button(t, "a_copy", GS_BUTTON_SECONDARY, "Copy diagnostics", "node.copy");
    if (compact && m->conn == ZW_CONN_ONLINE && m->node_scan.started)
        gui_button(t, "a_chart", GS_BUTTON_SECONDARY, "Hashrate history", "node.chart.open");
    gui_end(t);
    if (m->conn == ZW_CONN_ONLINE && m->chain.have_tip_hash)
        gui_button(t, "a_blocks", GS_BUTTON_SECONDARY, "Latest blocks and lookup", "block.open");
    if (!compact && m->conn == ZW_CONN_ONLINE && m->node_scan.started) chart_contents(t, m);
    gui_spacer(t, 1);
    zw_group_end(t, 25, 12);
}

static void p2p_text(const struct zw_model *m, int64_t peers, struct gui_ui *ui)
{
    char t[200];
    unsigned p2p = m->testnet ? 18033u : 8033u;
    if (m->have_net && m->net.inbound >= 0)
        snprintf(t, sizeof(t), "P2P: ON " MID " port %u " MID " %lld peers (%lld inbound)", p2p,
                 (long long)m->net.connections, (long long)m->net.inbound);
    else
        snprintf(t, sizeof(t), "P2P: ON " MID " port %u " MID " %lld peers", p2p, (long long)peers);
    gui_ui_set(ui, "adv.p2p", m->have_net || m->have_info ? t : "");
}

static void solps_text(const struct zw_model *m, struct gui_ui *ui)
{
    char t[64], b[40];
    if (m->have_info && m->info.has_solps) {
        zw_fmt_int(m->info.solps, b, sizeof(b));
        snprintf(t, sizeof(t), "%s Sol/s", b);
    } else {
        snprintf(t, sizeof(t), DASH);
    }
    gui_ui_set(ui, "adv.solps", t);
}

void zw_advanced_publish(const struct zw_model *m, struct gui_ui *ui)
{
    if (m->node_blocks_open) zw_node_blocks_publish(m, ui, m->now_s);
    publish_sample(&m->node_history, ui);
    char t[600], a[40];
    zw_node_line(m, t, sizeof(t));
    gui_ui_set(ui, "adv.node", t);
    int64_t peers = m->have_info ? m->info.connections : m->net.connections;
    zw_fmt_int(peers, a, sizeof(a));
    gui_ui_set(ui, "adv.connections", m->have_info || m->have_net ? a : "Loading...");
    bool syncing = m->have_chain && m->chain.blocks + 2 < m->chain.headers;
    gui_ui_set(ui, "adv.height_label", !m->have_chain ? "Starting\xE2\x80\xA6" : syncing ? "Block height (syncing)"
                                                                                   : "Validated block");
    zw_fmt_int(m->chain.blocks, a, sizeof(a));
    gui_ui_set(ui, "adv.height", m->have_chain ? a : "Loading...");
    solps_text(m, ui);
    p2p_text(m, peers, ui);
    snprintf(t, sizeof(t), "Data folder: %s", m->datadir);
    gui_ui_set(ui, "adv.datadir", m->datadir[0] ? t : "");
}
