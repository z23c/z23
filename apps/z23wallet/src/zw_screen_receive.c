/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Receive address selection, payment requests and the scannable share card. */
#include <string.h>
#include "gui/dialog.h"
#include "zw.h"
#include "zw_send.h"
#include "encoding/qr.h"

static const char *listed_sapling(const struct zw_balances *list, int network)
{
    if (!list) return NULL;
    for (size_t i = 0; i < list->n; i++) {
        const char *addr = list->rows[i].addr;
        if (list->rows[i].kind == ZW_ADDR_SAPLING &&
            zw_receive_address_index(addr) == network)
            return addr;
    }
    return NULL;
}

const char *zw_receive_address(const struct zw_model *m)
{
    if (!m || m->conn != ZW_CONN_ONLINE) return NULL;
    int network = zw_receive_chain_index(m);
    if (network < 0 || m->rcv.creating) return NULL;
    if (m->rcv.transparent) return m->rcv.transparent_confirmed && m->rcv.transparent_address[0] ?
        m->rcv.transparent_address : NULL;
    if (m->rcv.selected[0])
        return zw_receive_roster_has(&m->rcv, m->rcv.selected) ? m->rcv.selected : NULL;
    if (zw_receive_address_index(m->rcv.fresh_z) == network) return m->rcv.fresh_z;
    if (m->rcv.fresh) {
        const char *listed = listed_sapling(m->rcv.list, network);
        if (!listed) listed = listed_sapling(m->bal, network);
        if (listed) return listed;
    }
    return zw_receive_address_index(m->rcv.listed_z) == network ? m->rcv.listed_z : NULL;
}

static const char *transparent_note(const struct zw_model *m, const char *address)
{
    const struct zw_receive *r = &m->rcv;
    if (r->creating) return "Creating your transparent address.";
    if (!address && zw_beta15_locked(m, m->now_s)) return "Your node reports that the wallet is locked.";
    if (r->create_failed) return r->create_locked ? "Your node reports that the wallet is locked." :
        "Could not confirm transparent address creation. Check your wallet before trying again.";
    if (!address && r->transparent_address[0]) return "Checking that this wallet still owns the transparent address.";
    return address ? "Transparent address. Its balance and payments are publicly visible." :
        "Create a transparent address to receive a public payment.";
}

static const char *receive_note(const struct zw_model *m, const char *addr)
{
    if (!m || m->conn != ZW_CONN_ONLINE)
        return "Connect to your node to see a receive address.";
    if (m->rcv.transparent) return transparent_note(m, addr);
    if (zw_ironwood_network_name(m))
        return "An Ironwood private receive address is unavailable in this wallet.";
    if (zw_receive_chain_index(m) < 0) return "Waiting for a supported wallet network.";
    if (m->rcv.creating) return "Creating your private receive address.";
    if (zw_beta15_locked(m, m->now_s) || (m->rcv.create_failed && m->rcv.create_locked)) return "Your node reports that the wallet is locked.";
    if (m->rcv.create_failed) return "Could not confirm address creation. Check your wallet and try again.";
    if (addr) return "Share this private address. A payment to it does not reveal your other funds.";
    if (m->rcv.selected[0]) return "Checking that this wallet owns the selected private address.";
    if (m->rcv.lookup_failed) return "Could not look up your private receive address.";
    if (!m->rcv.lookup_done)
        return "Looking up your receive address.";
    return "This wallet has no private receive address yet.";
}

static bool inventory_available(const struct zw_model *m)
{
    return m && !m->rcv.transparent && m->conn == ZW_CONN_ONLINE && zw_receive_chain_index(m) >= 0 &&
           m->rcv.lookup_done && !m->rcv.lookup_failed && m->rcv.count > 1;
}

static size_t page_count(const struct zw_receive *r)
{
    return 1 + (r->count - 1) / ZW_RECEIVE_PAGE;
}

static const char *page_address(const struct zw_receive *r, size_t row)
{
    size_t index = r->page * ZW_RECEIVE_PAGE + row;
    return index < r->count ? r->roster[index] : NULL;
}

static void row_id(size_t row, char id[GUI_ID_MAX])
{
    snprintf(id, GUI_ID_MAX, "r_private_%zu", row);
}

/* Resolve the address painted on the clicked row again against the current
 * owned roster. An intervening read may have reordered or removed a row. */
static bool choose_row(struct zw_receive *r, const struct gui_ui *ui, const char *node)
{
    for (size_t i = 0; i < ZW_RECEIVE_PAGE; i++) {
        char id[GUI_ID_MAX];
        row_id(i, id);
        if (strcmp(id, node)) continue;
        const char *shown = gui_ui_get(ui, id);
        if (!zw_receive_roster_has(r, shown)) return false;
        zw_copy(r->selected, sizeof(r->selected), shown);
        r->choosing = false;
        return true;
    }
    return false;
}

bool zw_receive_inventory_action(struct zw_model *m, struct gui_ui *ui, const struct gui_action *action)
{
    if (!inventory_available(m)) return false;
    struct zw_receive *r = &m->rcv;
    const char *name = action->name;
    if (!strcmp(name, "receive.choose")) r->choosing = true;
    else if (!r->choosing) return false;
    else if (!strcmp(name, "receive.back")) r->choosing = false;
    else if (!strcmp(name, "receive.prev") && r->page) r->page--;
    else if (!strcmp(name, "receive.next") && r->page + 1 < page_count(r)) r->page++;
    else if (strcmp(name, "receive.select") || !choose_row(r, ui, action->node_id)) return false;
    r->revision++;
    return true;
}

static void inventory_build(struct gui_tree *t, const struct zw_model *m)
{
    const struct zw_receive *r = &m->rcv;
    char caption[80];
    /* Tighter than the card gap so Next stays inside the 640px scroll. */
    gui_box(t, NULL, GUI_COL, GS_BACKUP_BODY);
    gui_attr(t, GUI_A_GAP, 6);
    snprintf(caption, sizeof(caption), "Choose a private address (%zu)", r->count);
    gui_text(t, "r_inventory_title", GS_BACKUP_BODY, caption);
    for (size_t i = 0; i < ZW_RECEIVE_PAGE; i++) {
        const char *addr = page_address(r, i);
        if (!addr) break;
        char id[GUI_ID_MAX], text[100];
        row_id(i, id);
        zw_send_elide(addr, 20, text, sizeof(text));
        gui_button(t, id, GS_BACKUP_BTN, text, "receive.select");
    }
    zw_body_row(t, "r_pager", 8);
    if (page_count(r) > 1) {
        gui_button(t, "r_prev", GS_BACKUP_BTN, "Previous", "receive.prev");
        if (!r->page) gui_flag(t, GUI_F_DISABLED);
        snprintf(caption, sizeof(caption), "Page %zu of %zu", r->page + 1, page_count(r));
        gui_text(t, "r_page", GS_BACKUP_MUTED, caption);
        gui_button(t, "r_next", GS_BACKUP_BTN, "Next", "receive.next");
        if (r->page + 1 == page_count(r)) gui_flag(t, GUI_F_DISABLED);
    }
    gui_spacer(t, 1);
    gui_button(t, "r_back", GS_BACKUP_BTN, "Back", "receive.back");
    gui_end(t);
    gui_end(t);
}

void zw_receive_publish(const struct zw_model *m, struct gui_ui *ui)
{
    const char *addr = zw_receive_address(m);
    if (!ui) return;
    (void)zw_receive_request_publish(m, ui);
    gui_ui_set(ui, "receive.address", addr ? addr : "");
    gui_ui_set(ui, "receive.note", receive_note(m, addr));
    if (inventory_available(m) && m->rcv.choosing) {
        for (size_t i = 0; i < ZW_RECEIVE_PAGE; i++) {
            char id[GUI_ID_MAX];
            row_id(i, id);
            const char *visible = page_address(&m->rcv, i);
            gui_ui_set(ui, id, visible ? visible : "");
        }
    }
}

static void paint_receive_qr(struct gui_surface *surface, struct gui_rect frame, const char *address)
{
    struct qr_matrix code;
    if (!address || !*address || !qr_matrix_encode(address, &code, NULL, 0)) return;
    int32_t width = (int32_t)code.width;
    int32_t available = frame.w < frame.h ? frame.w : frame.h;
    int32_t module = available / (width + 2 * (int32_t)ZCL_QR_QUIET_MODULES);
    int32_t side = module * (width + 2 * (int32_t)ZCL_QR_QUIET_MODULES);
    struct gui_rect card = {frame.x + (frame.w - side) / 2, frame.y + (frame.h - side) / 2, side, side};
    gui_fill_rect(surface, card, 0xffffff);
    int32_t x0 = card.x + module * (int32_t)ZCL_QR_QUIET_MODULES;
    int32_t y0 = card.y + module * (int32_t)ZCL_QR_QUIET_MODULES;
    for (int32_t y = 0; y < width; ++y)
        for (int32_t x = 0; x < width; ++x)
            if (code.modules[y * width + x])
                gui_fill_rect(surface, (struct gui_rect){x0 + x * module, y0 + y * module, module, module}, 0);
    qr_matrix_free(&code);
}

static void request_controls(struct gui_tree *t, const struct zw_model *m)
{
    gui_input(t, "r_amount", GUI_IN_AMOUNT, "", zw_test_coin_units(m) ? "Request amount (ZCT)" : "Request amount (ZCL)", 20);
    gui_attr(t, GUI_A_H, 34);
    gui_last_style(t, GS_BACKUP_INPUT);
    if (!m->rcv.transparent) {
        gui_input(t, "r_memo", GUI_IN_TEXT, "", "Note for the sender (optional)", ZW_MEMO_MAX);
        gui_attr(t, GUI_A_H, 34);
        gui_last_style(t, GS_BACKUP_INPUT);
    }
    if (m->rcv.request_ready) {
        zw_body_row(t, "r_req_btns", 8);
        gui_button(t, "r_copyreq", GS_BUTTON_PRIMARY, "Copy payment request", "receive.copy_request");
        gui_button(t, "r_clearreq", GS_BACKUP_BTN, "Clear", "receive.clear_request");
        gui_spacer(t, 1);
        gui_end(t);
    }
}

static void receive_open(struct gui_tree *t)
{
    zw_scroll_column(t, "r_page_wrap", GS_BACKUP_PAGE, 16);
    gui_attr(t, GUI_A_PAD, 16);
    zw_box_inset(t, "r_group", GUI_COL, GS_BACKUP_CARD, 16, 12);
}

static void receive_close(struct gui_tree *t)
{
    gui_end(t);
    gui_end(t);
}

static void receive_share_open(struct gui_tree *t)
{
    zw_body_row(t, "r_share", 14);
    gui_qr(t, "r_qr", "receive.qr", 196, paint_receive_qr);
    zw_grow_box(t, "r_details", GUI_COL, GS_BACKUP_BODY);
    gui_attr(t, GUI_A_GAP, 6);
}

static bool receive_profile_tabs(const struct zw_model *m)
{
    return m->profile == ZW_PROFILE_ZCLASSICD || m->profile == ZW_PROFILE_Z23;
}

static void receive_tab(struct gui_tree *t, const char *id, const char *label, const char *action, bool on)
{
    gui_button(t, id, on ? GS_BUTTON_PRIMARY : GS_BACKUP_BTN, label, action);
}

static void receive_header(struct gui_tree *t, const struct zw_model *m, bool pill)
{
    bool pub = m->rcv.transparent;
    gui_box(t, "r_head", GUI_ROW, GS_BACKUP_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
    if (receive_profile_tabs(m)) {
        receive_tab(t, "r_tab_private", "Private", "receive.private", !pub);
        receive_tab(t, "r_tab_transparent", "Transparent", "receive.transparent", pub);
    }
    gui_spacer(t, 1);
    if (pill)
        gui_text(t, "r_privacy", pub ? GS_PILL_PUBLIC : GS_PILL_PRIVATE, pub ? "PUBLIC" : "Private");
    gui_end(t);
}

static void receive_new(struct gui_tree *t, const struct zw_model *m)
{
    if (zw_receive_can_create(m))
        gui_button(t, "r_create", GS_BACKUP_BTN, "New address",
                   m->rcv.transparent ? "receive.create_public" : "receive.create");
    else if (zw_receive_can_add_private(m))
        gui_button(t, "r_add_private", GS_BACKUP_BTN, "New address", "receive.add_private");
}

static void receive_action_open(struct gui_tree *t, bool stack)
{
    gui_box(t, "r_actions", stack ? GUI_COL : GUI_ROW, GS_BACKUP_BODY);
    gui_attr(t, GUI_A_GAP, 8);
    gui_attr(t, GUI_A_ALIGN, GUI_ALIGN_CENTER);
}

static void receive_actions(struct gui_tree *t, const struct zw_model *m, bool share)
{
    bool choose = inventory_available(m);
    bool kind = !receive_profile_tabs(m) && (zw_receive_can_issue(m) || (m->rcv.transparent && !m->rcv.creating));
    bool create = zw_receive_can_create(m) || zw_receive_can_add_private(m);
    if (!share && !choose && !create && !kind) return;
    /* Beside the QR the row is clipped at 640px, so a narrow window stacks it. */
    receive_action_open(t, m->narrow);
    if (share) gui_button(t, "r_copy", GS_BUTTON_PRIMARY, "Copy address", "receive.copy");
    receive_new(t, m);
    if (choose) gui_button(t, "r_choose", GS_BACKUP_BTN, "Choose address", "receive.choose");
    if (kind)
        gui_button(t, "r_kind", GS_BACKUP_BTN,
                   m->rcv.transparent ? "Private addresses" : "Transparent addresses",
                   m->rcv.transparent ? "receive.private" : "receive.transparent");
    if (!m->narrow) gui_spacer(t, 1);
    gui_end(t);
}

static void receive_note_line(struct gui_tree *t)
{
    zw_text_bind_wrap(t, "r_note", GS_BACKUP_MUTED, "receive.note");
}

void zw_screen_receive_build(struct gui_tree *t, const struct zw_model *m)
{
    bool choosing = inventory_available(m) && m->rcv.choosing;
    bool share = !choosing && zw_receive_address(m) != NULL;
    bool wide_actions = share && !m->narrow;
    receive_open(t);
    if (choosing) {
        inventory_build(t, m);
        receive_close(t);
        return;
    }
    receive_header(t, m, share);
    /* Narrow windows place stacked actions above the share row so both actions
     * and the QR code stay visible without scrolling at 640x480. */
    if (share && !wide_actions) receive_actions(t, m, share);
    if (share) receive_share_open(t);
    gui_text_bind(t, "r_address", GS_BACKUP_BODY, "receive.address");
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    if (wide_actions) receive_actions(t, m, share);
    if (share) {
        request_controls(t, m);
        receive_note_line(t);
        gui_end(t);
        gui_end(t);
    } else {
        receive_note_line(t);
        receive_actions(t, m, share);
    }
    receive_close(t);
}
