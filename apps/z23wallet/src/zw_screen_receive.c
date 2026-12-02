/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Receive screen. Shows one private address the wallet already
 * holds so another person can pay it. Does not create an address, open a
 * socket, or draw a code. */
#include "zw.h"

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

void zw_screen_receive_build(struct gui_tree *t, const struct zw_model *m)
{
    zw_group_begin(t, "r_group", "Receive", 26, 17, true);
    gui_text_bind(t, "r_note", GS_MUTED, "receive.note");
    gui_flag(t, GUI_F_WRAP);
    gui_text_bind(t, "r_address", GS_AMOUNT_MONO, "receive.address");
    gui_flag(t, GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE);
    if (zw_receive_address(m)) {
        gui_button(t, "r_copy", GS_BUTTON, "Copy address", "receive.copy");
        gui_attr(t, GUI_A_W, 128);
    }
    gui_spacer(t, 1);
    zw_group_end(t, 25, 12);
}
