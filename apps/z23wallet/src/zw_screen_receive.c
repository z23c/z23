/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Receive screen. Shows one private address the wallet already
 * holds, with a scannable QR encoding the exact displayed address. */
#include "zw.h"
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
    const char *listed;
    if (!m || m->conn != ZW_CONN_ONLINE) return NULL;
    int network = zw_receive_chain_index(m);
    if (network < 0) return NULL;
    if (zw_receive_address_index(m->rcv.fresh_z) == network) return m->rcv.fresh_z;
    listed = listed_sapling(m->rcv.list, network);
    if (!listed) listed = listed_sapling(m->bal, network);
    if (listed) return listed;
    return zw_receive_address_index(m->rcv.listed_z) == network ? m->rcv.listed_z : NULL;
}

static const char *receive_note(const struct zw_model *m, const char *addr)
{
    if (addr)
        return "Share this private address. A payment to it does not reveal your other funds.";
    if (!m || m->conn != ZW_CONN_ONLINE)
        return "Connect to your node to see a receive address.";
    if (zw_ironwood_network_name(m))
        return "An Ironwood private receive address is unavailable in this wallet.";
    if (zw_receive_chain_index(m) < 0) return "Waiting for a supported wallet network.";
    if (m->rcv.creating) return "Creating your private receive address.";
    if (m->rcv.create_failed && m->rcv.create_locked) return "Your node reports that the wallet is locked.";
    if (m->rcv.create_failed) return "Could not confirm address creation. Check your wallet and try again.";
    if (m->rcv.lookup_failed) return "Could not look up your private receive address.";
    if (!m->rcv.lookup_done)
        return "Looking up your receive address.";
    return "This wallet has no private receive address yet.";
}

void zw_receive_publish(const struct zw_model *m, struct gui_ui *ui)
{
    const char *addr = zw_receive_address(m);
    if (!ui) return;
    gui_ui_set(ui, "receive.address", addr ? addr : "");
    gui_ui_set(ui, "receive.note", receive_note(m, addr));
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

void zw_screen_receive_build(struct gui_tree *t, const struct zw_model *m)
{
    zw_group_begin(t, "r_group", "Receive", 26, 17, true);
    bool share = zw_receive_address(m) != NULL;
    if (share) {
        gui_box(t, "r_share", GUI_ROW, GS_BODY);
        gui_attr(t, GUI_A_GAP, 14);
        gui_qr(t, "r_qr", "receive.address", 196, paint_receive_qr);
        gui_box(t, "r_details", GUI_COL, GS_BODY);
        gui_attr(t, GUI_A_GROW, 1);
        gui_attr(t, GUI_A_GAP, 6);
    }
    gui_text_bind(t, "r_note", GS_MUTED, "receive.note");
    gui_flag(t, GUI_F_WRAP);
    gui_text_bind(t, "r_address", GS_AMOUNT_MONO, "receive.address");
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    if (share) {
        gui_button(t, "r_copy", GS_BUTTON, "Copy address", "receive.copy");
        gui_attr(t, GUI_A_W, 128);
        gui_end(t);
        gui_end(t);
    }
    if (zw_receive_can_create(m))
        gui_button(t, "r_create", GS_BUTTON_PRIMARY, "Create private address", "receive.create");
    gui_spacer(t, 1);
    zw_group_end(t, 25, 12);
}
