/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: wallet_activity group. The Activity screen reports payments from
 * the balance the wallet already holds. No node, socket, or real key. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../apps/z23wallet/src/zw.h"

static int g_fail;
#define CHECK(name, cond) \
    do { \
        bool ok_ = (cond); \
        printf("  %s... %s\n", (name), ok_ ? "OK" : "FAIL"); \
        if (!ok_) g_fail++; \
    } while (0)

static const char *shown(const struct zw_model *m)
{
    struct gui_tree *t = gui_tree_new();
    char err[96] = "";
    const char *text = "";
    int at;
    if (!t) return "";
    zw_screen_activity_build(t, m);
    if (!gui_tree_end(t, err, sizeof err)) {
        printf("    tree: %s\n", err);
        gui_tree_free(t);
        return "";
    }
    at = gui_tree_find(t, "y_line");
    if (at >= 0) text = gui_tree_text(t, &t->nodes[at]);
    /* The tree owns the bytes. Copy into a static buffer before free. */
    static char keep[96];
    snprintf(keep, sizeof keep, "%s", text);
    gui_tree_free(t);
    return keep;
}

static int count_funded(const struct zw_balances *bal)
{
    int n = 0;
    for (size_t i = 0; i < bal->n; i++)
        if (bal->rows[i].zat != 0) n++;
    return n;
}

static void test_activity_states(void)
{
    struct zw_model m;
    char want[96];
    zw_model_init(&m, ZW_PROFILE_Z23);
    CHECK("offline activity asks for the node",
          !strcmp(shown(NULL), "Connect to your node to see payments.") &&
          !strcmp(shown(&m), "Connect to your node to see payments."));
    m.conn = ZW_CONN_ONLINE;
    CHECK("an unread wallet is still looking up payments",
          !strcmp(shown(&m), "Looking up this wallet's payments."));
    m.have_wallet = true;
    m.wallet.known = true;
    CHECK("a zero total is no payments yet", !strcmp(shown(&m), "No payments yet."));
    m.wallet.total = 1;
    CHECK("funds without an address list are still loading",
          !strcmp(shown(&m), "This wallet holds funds. Addresses are still loading."));
    m.bal = calloc(1, sizeof(*m.bal));
    if (!m.bal) {
        CHECK("activity balance list allocated", false);
        zw_model_free(&m);
        return;
    }
    m.bal->n = 3;
    m.bal->rows[0].zat = 5;
    m.bal->rows[1].zat = 0;
    m.bal->rows[2].zat = 9;
    snprintf(want, sizeof want, "%d addresses hold funds.", count_funded(m.bal));
    CHECK("activity counts the funded addresses it was given",
          !strcmp(shown(&m), want) && strstr(shown(&m), "Coming soon") == NULL);
    zw_model_free(&m);
}

int test_wallet_activity(void)
{
    printf("\n=== wallet_activity ===\n");
    g_fail = 0;
    test_activity_states();
    return g_fail;
}
