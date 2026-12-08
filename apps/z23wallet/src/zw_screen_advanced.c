/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Node, as beta15 draws it: three metric cards, the hashrate
 * chart card, then the node line, P2P, data folder and action row. The
 * data folder line is selectable so a click can copy it. */
#include <stdio.h>
#include <string.h>

#include "zw.h"
#include "zw_node_chart.h"
#include "zw_node_tiles.h"

#define MID "\xC2\xB7"
#define DASH "\xE2\x80\x94"

static void chart_contents(struct gui_tree *t, const struct zw_model *m)
{
    gui_text(t, "node_chart_title", GS_BODY, "Network hashrate over the last day");
    if (!zw_node_chart_available(&m->node_history)) {
        gui_text(t, "node_chart_status", GS_MUTED, m->node_scan.completed ?
                 "Not enough hashrate samples from this node." : "Collecting hashrate samples…");
        return;
    }
    zw_node_chart_build(t, &m->node_history);
    zw_body_row(t, NULL, 8);
    gui_button(t, "node_chart_sample", GS_BUTTON_SECONDARY, "Cycle samples", "node.chart.sample");
    zw_text_bind_wrap(t, "node_chart_value", GS_MUTED, "adv.sample");
    gui_end(t);
}

static void publish_sample(const struct zw_node_history *h, struct gui_ui *ui)
{
    if (!h->selected || h->selected > h->count) {
        gui_ui_set(ui, "adv.sample", "");
        return;
    }
    const struct zw_node_point *p = &h->points[h->selected - 1];
    char age[48], rate[64];
    zw_node_format_age(p->age_seconds, age, sizeof(age));
    zw_node_format_rate(p->solps, rate, sizeof(rate));
    zw_publish_text(ui, "adv.sample", "%s · %s", p->age_seconds ? age : "Latest", rate);
}

static void kpi_card(struct gui_tree *t, const char *id, const char *cap, const char *cap_bind,
                     const char *val_bind, enum gui_style val_style)
{
    char cid[GUI_ID_MAX], vid[GUI_ID_MAX];
    gui_box(t, id, GUI_COL, GS_CARD);
    gui_attr(t, GUI_A_GROW, 1);
    gui_attr(t, GUI_A_PAD, 16);
    gui_attr(t, GUI_A_GAP, 4);
    zw_suffix_id(cid, id, "_cap");
    if (cap_bind) gui_text_bind(t, cid, GS_BACKUP_CAPTION, cap_bind);
    else gui_text(t, cid, GS_BACKUP_CAPTION, cap);
    zw_suffix_id(vid, id, "_val");
    gui_text_bind(t, vid, val_style, val_bind);
    gui_end(t);
}

static void node_tiles(struct gui_tree *t)
{
    gui_box(t, "n_tiles", GUI_ROW, GS_PAGE);
    gui_attr(t, GUI_A_GAP, 12);
    kpi_card(t, "n_height", NULL, "adv.height_label", "adv.height", GS_KPI_OK);
    kpi_card(t, "n_conns", "Connections", NULL, "adv.connections", GS_KPI);
    kpi_card(t, "n_solps", "Network solution rate", NULL, "adv.solps", GS_KPI);
    gui_end(t);
}

static void chart_card(struct gui_tree *t, const struct zw_model *m, bool back)
{
    gui_box(t, "n_chart_card", GUI_COL, GS_CARD);
    gui_attr(t, GUI_A_PAD, 16);
    gui_attr(t, GUI_A_GAP, 8);
    if (back) {
        gui_attr(t, GUI_A_GROW, 1);
        gui_button(t, "a_chart_back", GS_BUTTON_SECONDARY, "Back to node details", "node.chart.back");
    }
    chart_contents(t, m);
    gui_end(t);
}

static void node_detail(struct gui_tree *t, const struct zw_model *m, bool compact)
{
    bool online = m->conn == ZW_CONN_ONLINE;
    gui_box(t, "n_group", GUI_COL, GS_CARD);
    gui_attr(t, GUI_A_GROW, 1);
    gui_attr(t, GUI_A_PAD, 16);
    gui_attr(t, GUI_A_GAP, 8);
    gui_text_bind(t, "a_nodeline", GS_BODY, "adv.node");
    gui_flag(t, GUI_F_ELLIPSIS);
    gui_text_bind(t, "a_p2p", GS_MUTED, "adv.p2p");
    gui_text_bind(t, "a_datadir", GS_MUTED, "adv.datadir");
    gui_flag(t, GUI_F_ELLIPSIS | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    gui_box(t, "a_btns", GUI_ROW, GS_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_button(t, "a_copy", GS_BUTTON_SECONDARY, "Copy diagnostics", "node.copy");
    if (compact && online && m->node_scan.started)
        gui_button(t, "a_chart", GS_BUTTON_SECONDARY, "Hashrate history", "node.chart.open");
    if (online && m->chain.have_tip_hash)
        gui_button(t, "a_blocks", GS_BUTTON_SECONDARY, "Latest blocks and lookup", "block.open");
    gui_end(t);
    gui_spacer(t, 1);
    gui_end(t);
}

void zw_screen_advanced_build(struct gui_tree *t, const struct zw_model *m)
{
    bool compact = m->narrow || m->node_short_window;
    bool online = m->conn == ZW_CONN_ONLINE;
    zw_grow_box(t, "n_page", GUI_COL, GS_PAGE);
    gui_attr(t, GUI_A_GAP, 12);
    if (m->node_blocks_open && online) {
        gui_button(t, "a_blocks_back", GS_BUTTON_SECONDARY, "Back to node details", "block.back");
        zw_node_blocks_build(t, m);
        gui_end(t);
        return;
    }
    if (compact && m->node_chart_open && online) {
        chart_card(t, m, true);
        gui_end(t);
        return;
    }
    node_tiles(t);
    if (!compact && online && m->node_scan.started) chart_card(t, m, false);
    node_detail(t, m, compact);
    gui_end(t);
}

/* Status or chain events on the Z23 api.sock feed. Quiet models stay unchanged. */
static bool live_push(const struct zw_model *m)
{
    return m->profile == ZW_PROFILE_Z23 &&
           (m->sse_fields & (ZW_SSE_STATUS | ZW_SSE_CHAIN)) != 0;
}

static const char *live_mark(const struct zw_model *m, bool alone)
{
    if (!live_push(m)) return "";
    return alone ? "Live push (api.sock)" : " " MID " Live push (api.sock)";
}

static void p2p_text(const struct zw_model *m, int64_t peers, struct gui_ui *ui)
{
    unsigned p2p = m->testnet ? 18033u : 8033u;
    if (!m->have_net && !m->have_info) {
        gui_ui_set(ui, "adv.p2p", live_mark(m, true));
        return;
    }
    if (m->have_net && m->net.inbound >= 0)
        zw_publish_text(ui, "adv.p2p", "P2P: ON " MID " port %u " MID " %lld peers (%lld inbound)%s", p2p,
                 (long long)m->net.connections, (long long)m->net.inbound, live_mark(m, false));
    else
        zw_publish_text(ui, "adv.p2p", "P2P: ON " MID " port %u " MID " %lld peers%s", p2p,
                 (long long)peers, live_mark(m, false));
}

static void solps_text(const struct zw_model *m, struct gui_ui *ui)
{
    char b[40];
    if (m->sse_fields & ZW_SSE_CHAIN) {
        zw_node_format_rate(m->sse_solps, b, sizeof(b));
        gui_ui_set(ui, "adv.solps", b);
    } else if (m->have_info && m->info.has_solps) {
        zw_fmt_int(m->info.solps, b, sizeof(b));
        zw_publish_text(ui, "adv.solps", "%s Sol/s", b);
    } else gui_ui_set(ui, "adv.solps", DASH);
}

void zw_advanced_publish(const struct zw_model *m, struct gui_ui *ui)
{
    if (m->node_blocks_open) zw_node_blocks_publish(m, ui, m->now_s);
    publish_sample(&m->node_history, ui);
    char t[600], a[40];
    zw_node_line(m, t, sizeof(t));
    gui_ui_set(ui, "adv.node", t);
    bool live = m->sse_fields & ZW_SSE_CHAIN;
    int64_t peers = live ? m->sse_peers : m->have_info ? m->info.connections : m->net.connections;
    zw_fmt_int(peers, a, sizeof(a));
    gui_ui_set(ui, "adv.connections", live || m->have_info || m->have_net ? a : "Loading...");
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
