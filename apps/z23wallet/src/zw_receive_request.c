/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: build the beta15 payment request shared by Receive's QR and clipboard. */
#include <stdio.h>
#include <string.h>
#include "zw_send.h"

void zw_receive_request_clear(struct gui_ui *ui)
{
    if (!ui) return;
    gui_ui_input_clear(ui, "r_amount");
    gui_ui_input_clear(ui, "r_memo");
}

static bool make_request(const struct zw_model *m, const char *address, const char *amount,
                         const char *memo, char *uri, size_t cap)
{
    int network = zw_receive_chain_index(m);
    int64_t zat = 0;
    if (network < 0 || zw_addr_check(address) == ZW_AT_INVALID ||
        zw_amount_text(amount, &zat) != ZW_AMT_OK || zat > ZW_MAX_MONEY) return false;
    struct zw_rcpt recipient = {0};
    zw_copy(recipient.addr, sizeof(recipient.addr), address);
    zw_copy(recipient.memo, sizeof(recipient.memo), memo);
    char decimal[ZW_AMOUNT_TEXT], hex[2 * ZW_MEMO_MAX + 1];
    zw_decimal(zat, decimal, sizeof(decimal));
    if (!zw_memo_hex(&recipient, hex, sizeof(hex))) return false;
    int n = snprintf(uri, cap, "zclassic:%s?amt=%s%s%s", address, decimal, hex[0] ? "&memo=" : "", hex);
    if (n <= 0 || (size_t)n >= cap) return false;
    if (network >= 3) return true;
    struct zapp_payment parsed;
    return zapp_payment_parse_qt(uri, (size_t)n, (enum zapp_pay_network)network, &parsed) == ZAPP_PAY_OK;
}

bool zw_receive_request_publish(const struct zw_model *m, struct gui_ui *ui)
{
    const char *address = zw_receive_address(m);
    const char *shown = gui_ui_get(ui, "receive.address");
    if (!address || !shown || strcmp(address, shown)) zw_receive_request_clear(ui);
    char amount[ZW_AMOUNT_TEXT] = "", memo[ZW_MEMO_MAX + 1] = "", uri[1200];
    (void)gui_ui_input_text(ui, "r_amount", amount, sizeof(amount));
    (void)gui_ui_input_text(ui, "r_memo", memo, sizeof(memo));
    bool ready = address && amount[0] && make_request(m, address, amount, memo, uri, sizeof(uri));
    const char *payload = ready ? uri : address ? address : "";
    (void)gui_ui_set(ui, "receive.qr", payload);
    const char *bound = gui_ui_get(ui, "receive.qr");
    return ready && bound && !strcmp(bound, uri);
}
