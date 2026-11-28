/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Activity screen. Says whether this wallet has payments,
 * using the balance the node already reported. Does not list transactions,
 * open a socket, or create an address. */
#include "zw.h"

#include <stdio.h>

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

void zw_screen_activity_build(struct gui_tree *t, const struct zw_model *m)
{
    char line[96];
    activity_text(m, line, sizeof line);
    zw_group_begin(t, "y_group", "Activity", 26, 17, true);
    gui_text(t, "y_line", GS_MUTED, line);
    gui_flag(t, GUI_F_WRAP);
    gui_spacer(t, 1);
    zw_group_end(t, 25, 12);
}
