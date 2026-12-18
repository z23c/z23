/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Send page's actions and send results (beta13 sendButton,
 * confirmTx, cancelButton, memoButtonClicked, showSendSuccess and the
 * executeTransaction callbacks). An Address Book click fills that recipient
 * with the next other address this wallet already holds. Every path that
 * sends goes through commit(), which only runs from the confirm dialog (or
 * the de-shield acknowledgement after it) and closes that dialog before it
 * does anything else. Nothing is sent when any validation fails. */
#if defined(_WIN32)
#include <windows.h>
#include <shellapi.h>
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base/safe_alloc.h"
#include "zw_send.h"

#define PARAMS_CAP 8192

static const char k_not_connected[] =
    "Sending needs the ZClassic node, and the wallet is not connected to it yet. If the status bar says it is "
    "starting, wait until it shows that the wallet is connected, then try again. If it says there is a problem, "
    "use the \"Try again\" button on the Home page.";

static void say(struct zw_send_out *out, const char *msg, uint32_t ms)
{
    zw_copy(out->msg, sizeof(out->msg), msg);
    out->submitted = (struct zw_submitted_tx){0};
    out->msg_set = true;
    out->msg_ms = ms;
}

static void open_dlg(struct zw_send *s, enum zw_send_dlg d, const char *title, const char *body)
{
    s->dlg = d;
    zw_copy(s->dlg_title, sizeof(s->dlg_title), title);
    zw_copy(s->dlg_body, sizeof(s->dlg_body), body);
    s->dlg_detail[0] = 0;
}

static void ok_dlg(struct zw_send *s, struct gui_ui *ui, enum zw_send_dlg d, const char *title, const char *body)
{
    open_dlg(s, d, title, body);
    gui_ui_focus(ui, "se_ok");
}

static void close_dlg(struct zw_send *s)
{
    s->dlg = ZW_DLG_NONE;
    s->reply_after_discard = false;
    memset(&s->uri_draft, 0, sizeof(s->uri_draft));
    s->reveal_open = s->details_open = false;
    s->dlg_title[0] = s->dlg_body[0] = s->dlg_detail[0] = 0;
}

static void bind_review(struct zw_send *s, const struct zw_model *m)
{
    s->review_bound = true;
    s->review_generation = m->generation;
    s->review_profile = m->profile;
    s->review_port = m->port;
    zw_copy(s->review_datadir, sizeof(s->review_datadir), m->datadir);
}

bool zw_send_review_current(const struct zw_send *s, const struct zw_model *m)
{
    return !s->review_bound || (s->review_generation == m->generation && s->review_profile == m->profile &&
           s->review_port == m->port && !strcmp(s->review_datadir, m->datadir));
}

void zw_send_cancel_review(struct zw_send *s, struct gui_ui *ui)
{
    if (!s) return;
    s->review_bound = false;
    if (s->dlg == ZW_DLG_URI) gui_ui_input_clear(ui, "s_uri_edit");
    if (s->reply_after_discard || s->uri_draft.addr[0] || s->dlg == ZW_DLG_URI) close_dlg(s);
    if (s->shield_draft) zw_send_clear_form(s, ui);
    if (s->dlg != ZW_DLG_SYNC_GATE && s->dlg != ZW_DLG_CONFIRM && s->dlg != ZW_DLG_DESHIELD) return;
    close_dlg(s);
    memset(&s->pending, 0, sizeof(s->pending));
    s->pending_look[0] = 0;
}

static int64_t peers_of(const struct zw_model *m)
{
    return m->have_net ? m->net.connections : m->have_info ? m->info.connections : 0;
}

static bool local_net(const struct zw_model *m)
{
    return !strcmp(m->chain.chain, "regtest") || zw_sync_classify(m, m->now_s) == ZW_SYNC_LOCAL;
}

bool zw_send_syncing(const struct zw_model *m, int64_t now_s)
{
    if (!zw_model_synced(m, now_s)) return true;
    if (m->profile != ZW_PROFILE_Z23 || !m->have_wallet || !m->wallet.known || m->wallet.current)
        return false;
    if (zw_ironwood_release2_chain(m) && m->wallet.send_allowed && m->wallet.behind <= 0 &&
        m->wallet.ironwood_ownership == ZW_OWNERSHIP_OBSERVED)
        return false;
    return !(m->testnet && m->wallet.send_allowed && m->wallet.behind <= 0 &&
             m->wallet.scanned >= m->chain.blocks);
}
static struct zw_funds funds_of(const struct zw_model *m, const char *addr)
{
    int64_t tot = 0, conf = 0;
    if (!strcmp(addr, "account") && zw_ironwood_private_funds(m, &tot, &conf))
        return (struct zw_funds){ .known = true, .displayed = tot, .confirmed = conf };
    const struct zw_bal_row *r = zw_send_bal_row(m, addr);
    if (!r) return (struct zw_funds){ .known = false };
    return (struct zw_funds){ .known = true, .displayed = r->zat, .confirmed = zw_row_spendable(m, r) };
}

/* removeExtraAddresses: one empty recipient, fee reset, Send all off. */
void zw_send_clear_form(struct zw_send *s, struct gui_ui *ui)
{
    for (size_t i = 0; i < ZW_SEND_RCPT_MAX; i++) {
        gui_ui_input_clear(ui, zw_send_addr_ids[i]);
        gui_ui_input_clear(ui, zw_send_amt_ids[i]);
        memset(&s->form.to[i], 0, sizeof(s->form.to[i]));
    }
    s->shield_draft = false;
    s->shown = s->form.n = 1;
    zw_send_reset_fee(s, ui);
    s->max_on = false;
}

/* ---- the UNKNOWN OUTCOME state ---- */

/* One state owned by the UI thread: pend.active from the confirm until the
 * payment is resolved, pend.finished once the runner's end was handled. The
 * runner's own "finished" flag is never consulted for this, so there is no
 * moment between the runner's end and its wake when a payment is neither
 * being sent nor unknown. */
bool zw_send_unknown(const struct zw_send *s)
{
    return s && s->pend.active && s->pend.finished;
}

static bool unresolved(const struct zw_send *s) { return s->pend.active; } /* being sent, or of unknown outcome */

/* What the wallet knows about the payment, shown whole in the dialog. */
static void unknown_detail(const struct zw_send *s, bool testnet, char *buf, size_t cap)
{
    const struct zw_pending *p = &s->pend;
    char amt[48];
    size_t at = 0;
    at += (size_t)snprintf(buf, cap, "From: %s", p->from[0] ? p->from : "(not recorded)");
    for (size_t i = 0; i < p->n && i < ZW_PENDING_RCPT_MAX && at < cap; i++) {
        zw_money(p->amount[i], testnet, amt, sizeof(amt));
        at += (size_t)snprintf(buf + at, cap - at, "\nTo: %s  %s", p->to[i], amt);
    }
    static const char *const labels[3] = { "Operation id", "Transaction id", "Payment key" };
    const char *vals[3] = { p->opid, p->txid, p->key };
    for (size_t i = 0; i < 3 && at < cap; i++)
        if (vals[i][0]) at += (size_t)snprintf(buf + at, cap - at, "\n%s: %s", labels[i], vals[i]);
}

void zw_send_unknown_text(struct zw_send *s, bool testnet)
{
    open_dlg(s, ZW_DLG_UNKNOWN, "Payment may have been sent", "");
    snprintf(s->dlg_body, sizeof(s->dlg_body), "This payment may have been sent. The wallet will not send it again, and it will "
             "not start a new payment until you have checked.\n\n%s\n\n\"Check again\" asks the node for "
             "evidence for this operation. Choose \"It was not sent\" only when you are sure.", s->pend.reason);
    unknown_detail(s, testnet, s->dlg_detail, sizeof(s->dlg_detail));
}

void zw_send_show_unknown(struct zw_send *s, const struct zw_send_env *env)
{
    zw_send_unknown_text(s, zw_test_coin_units(env->m));
    gui_ui_focus(env->ui, "su_close");
}

static const char k_locked_out[] =
    "Another z23-wallet window is using this node's payment record, so this window does not send, check or "
    "forget payments (two windows could otherwise overwrite each other's record and pay twice). Use the other "
    "window, or close it and reopen this one.";

static bool save_update(struct zw_send *s, struct zw_send_out *out)
{
    s->pending_save_failed = !zw_pending_save(&s->pend, s->store);
    if (s->pending_save_failed) {
        zw_copy(s->pend.reason, sizeof(s->pend.reason),
                "Could not save the updated payment record. Copy the operation and transaction IDs before closing.");
        char message[320];
        snprintf(message, sizeof(message), "Could not save the payment update. Copy before closing: %s %s",
                 s->pend.opid, s->pend.txid);
        say(out, message, 0);
    }
    return !s->pending_save_failed;
}

/* A runner or check result that leaves the payment UNKNOWN: kept on disk. */
static void pend_unknown(struct zw_send *s, const struct zw_send_status *st, struct zw_send_out *out)
{
    struct zw_pending *p = &s->pend;
    p->active = p->finished = true;
    p->keyed = st->keyed;
    if (st->opid[0]) zw_copy(p->opid, sizeof(p->opid), st->opid);
    if (zw_txid_ok(st->txid)) zw_copy(p->txid, sizeof(p->txid), st->txid);
    if (st->text[0]) zw_copy(p->reason, sizeof(p->reason), st->text);
    save_update(s, out);
}

static void check_again(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    if (!zw_send_unknown(s) || s->checker) return;
    if (s->lock == -1 && !s->locked_out) {
        say(out, "The payment record is unlocked. Reopen the wallet on the original node to check it.", 5000);
        return;
    }
    if (s->locked_out) {
        ok_dlg(s, env->ui, ZW_DLG_INFO, "Another wallet window is open", k_locked_out);
        return;
    }
    char id[ZW_NODE_ID_MAX];
    zw_send_node_identity(env->m, id, sizeof(id));
    if (env->m->conn != ZW_CONN_ONLINE || strcmp(id, s->bound) || (s->pend.node[0] && strcmp(s->pend.node, id))) {
        say(out, "Checking needs the node this payment went through: wait until the wallet is connected to it.",
            5000);
        return;
    }
    if (!s->pend.endpoint[0]) {
        say(out, "This older payment record does not identify the full node endpoint. Check its operation and "
                 "transaction details on the original node before clearing it.", 8000);
        return;
    }
    char endpoint[65];
    zw_send_endpoint_identity(env->m, endpoint);
    if (strcmp(s->pend.endpoint, endpoint)) {
        say(out, "Reconnect to the original node and RPC port to check this payment.", 5000);
        return;
    }
    s->checker = zw_sender_check(env->win, env->o, env->m, &s->pend);
    say(out, s->checker ? "Checking what happened to the payment..." : "Couldn't start the check. Try again.", 0);
}

/* ---- review, gate, confirm, commit ---- */

static const char *gate_text(const struct zw_model *m, int64_t now_s)
{
    if (peers_of(m) == 0 && !local_net(m))
        return "Your wallet is not connected to any peers yet, so it cannot tell whether its balance "
               "is current and this transaction could fail.\n\nSend anyway?";
    if (m->last_update_s && now_s - m->last_update_s > 60)
        return "Your wallet hasn't reported sync progress recently. Your balance may be up to date, "
               "or syncing may have paused.\n\nSend anyway?";
    return "Your wallet is still catching up with the network, so your balance may be incomplete "
           "and this transaction could fail.\n\nSend anyway?";
}

static void pending_lookalike(struct zw_send *s, const struct zw_model *m)
{
    s->pending_look[0] = 0;
    for (size_t i = 0; i < s->pending.n && !s->pending_look[0]; i++) {
        char addr[ZW_ADDR_MAX];
        zw_trimmed_copy(s->pending.to[i].addr, addr, sizeof(addr));
        for (size_t k = 0; m->bal && k < m->bal->n && !s->pending_look[0]; k++)
            if (zw_addr_lookalike(addr, m->bal->rows[k].addr))
                snprintf(s->pending_look, sizeof(s->pending_look), "Check recipient %zu: it starts and ends like "
                         "your address %s but is a different address.", i + 1, m->bal->rows[k].addr);
    }
}

static void open_confirm(struct zw_send *s, const struct zw_send_env *env)
{
    if (!s->review_bound) bind_review(s, env->m);
    s->pending = s->form;
    memset(s->memo_page, 0, sizeof(s->memo_page));
    s->review_recipient = 0;
    s->pending_cat = zw_send_category(&s->pending);
    pending_lookalike(s, env->m);
    close_dlg(s);
    s->dlg = ZW_DLG_CONFIRM;
    gui_ui_focus(env->ui, "sc_cancel"); /* never the send button */
}

static bool max_funds_blocked(struct zw_send *s, const struct zw_send_env *env,
                              const struct zw_funds *f, bool syncing)
{
    if (!s->max_on || syncing || !f->known || f->confirmed > s->form.fee) return false;
    ok_dlg(s, env->ui, ZW_DLG_ERROR, "Transaction Error",
           f->displayed > s->form.fee
               ? "Your funds are still confirming. You can send as soon as they confirm."
               : "Not enough confirmed funds to cover the network fee.");
    return true;
}

static bool validate_form(struct zw_send *s, const struct zw_send_env *env)
{
    char err[400];
    struct zw_funds f = funds_of(env->m, s->form.from);
    const char *chain = NULL;
    if (env->m->profile == ZW_PROFILE_ZCLASSICD) {
        if (!env->m->have_chain || zw_receive_network_index(env->m->chain.chain) < 0) {
            ok_dlg(s, env->ui, ZW_DLG_ERROR, "Wallet network unavailable", "Wait for the node to identify its payment network.");
            return false;
        }
        chain = env->m->chain.chain;
    }
    else if (zw_ironwood_release2_chain(env->m)) chain = env->m->chain.chain;
    bool syncing = zw_send_syncing(env->m, env->now_s);
    if (max_funds_blocked(s, env, &f, syncing)) return false;
    if (zw_send_validate(&s->form, &f, syncing, zw_test_coin_units(env->m), chain, err, sizeof(err)))
        return true;
    ok_dlg(s, env->ui, ZW_DLG_ERROR, "Transaction Error", err);
    return false;
}

static const char k_still_sending[] =
    "Wait until the payment in progress has finished (the status bar shows how it is going), then send the next "
    "one.";

/* Shield your mined funds first: a t-address that holds only confirmed
 * coinbase cannot pay from the Send page (beta13's own message). */
/* A reason the page may not start a payment now, opened as a box; false
 * when it may. */
static bool beta15_lock_refused(struct zw_send *s, const struct zw_send_env *env)
{
    if (!env->m->wallet.locked && !zw_beta15_locked(env->m, env->now_s)) return false;
    ok_dlg(s, env->ui, ZW_DLG_INFO, "Wallet locked", zw_send_locked_message);
    return true;
}

static bool review_refused(struct zw_send *s, const struct zw_send_env *env)
{
    if (s->pend.active && s->pend.finished) { /* never a fresh send while a payment's outcome is unknown */
        zw_send_show_unknown(s, env);
        return true;
    }
    const char *title = NULL, *body = NULL;
    if (s->pend.active) { title = "A payment is still being sent"; body = k_still_sending; }
    else if (env->m->conn != ZW_CONN_ONLINE) { title = "Not connected yet"; body = k_not_connected; }
    else if (beta15_lock_refused(s, env)) return true;
    else if (s->locked_out) { title = "Another wallet window is open"; body = k_locked_out; }
    else if (!s->form.from[0]) {
        title = "Nothing to send from yet";
        body = "There is no \"Pay from\" address available yet. ZClassic is still starting or loading your "
               "wallet. Wait until the status bar shows that the wallet is connected and your balance has "
               "appeared, then try again.";
    } else return false;
    ok_dlg(s, env->ui, ZW_DLG_INFO, title, body);
    return true;
}

static void review(struct zw_send *s, const struct zw_send_env *env)
{
    zw_send_sync_fee(s, env);
    bind_review(s, env->m);
    s->from_open = false;
    if (review_refused(s, env) || !validate_form(s, env)) return;
    if (zw_send_syncing(env->m, env->now_s)) {
        open_dlg(s, ZW_DLG_SYNC_GATE, "Wallet still syncing", gate_text(env->m, env->now_s));
        gui_ui_focus(env->ui, "sg_no");
        return;
    }
    open_confirm(s, env);
}

/* The record of the payment being sent, on disk before the first byte goes
 * out and kept until the node resolves it. False (and nothing kept) when it
 * could not be written: then nothing may be sent. */
static bool pend_begin(struct zw_send *s, const struct zw_send_env *env, const char *key)
{
    struct zw_pending *p = &s->pend;
    memset(p, 0, sizeof(*p));
    p->active = p->keyed = true;
    zw_copy(p->chain, sizeof(p->chain), env->m->chain.chain);
    zw_copy(p->node, sizeof(p->node), s->bound);
    zw_copy(p->endpoint, sizeof(p->endpoint), s->bound_endpoint);
    if (!p->endpoint[0]) { memset(p, 0, sizeof(*p)); return false; }
    zw_copy(p->key, sizeof(p->key), key);
    zw_copy(p->from, sizeof(p->from), s->pending.from);
    p->fee = s->pending.fee;
    p->started_s = env->now_s;
    for (size_t i = 0; i < s->pending.n && i < ZW_SEND_RCPT_MAX; i++) {
        zw_trimmed_copy(s->pending.to[i].addr, p->to[i], sizeof(p->to[i]));
        zw_amount_text(s->pending.to[i].amount, &p->amount[i]);
        p->n = i + 1;
    }
    zw_copy(p->reason, sizeof(p->reason), "The wallet was still sending this payment when it stopped. It may have "
            "been sent: check your transactions before sending again.");
    if (zw_pending_save(p, s->store)) return true;
    memset(p, 0, sizeof(*p));
    return false;
}

static bool pend_clear(struct zw_send *s)
{
    if (!zw_pending_erase(s->store)) {
        s->pend.active = s->pend.finished = true;
        zw_copy(s->pend.reason, sizeof(s->pend.reason), "The wallet could not clear the saved payment record.");
        zw_log("send: clear record failed");
        return false;
    }
    memset(&s->pend, 0, sizeof(s->pend));
    return true;
}

static const char k_no_lock[] =
    "The wallet could not write the lock file that keeps a second wallet window from using this node's payment "
    "record (the folder may not support locks, or an earlier window's lock is still being removed). Without it "
    "two windows could overwrite each other's record and pay twice, so nothing was sent. Try again in a moment.";

/* Why the payment's record cannot be written yet; NULL when it can be tried.
 * Sending needs this window to hold the node's lock: a lock that could not be
 * taken is tried once more here, and refuses when it still fails. */
static const char *record_blocked(struct zw_send *s)
{
    if (!s->store_open || !s->store_dir[0])
        return "The wallet keeps a record of every payment on disk before it sends it, so that a closed window or "
               "a crash can never lead to paying twice. It has no folder to keep that record in (the user's "
               "LOCALAPPDATA or HOME is not set), so nothing was sent.";
    if (!s->store[0])
        return "The wallet does not know yet which node and network this payment would go through, so it cannot "
               "record it. Nothing was sent: wait until the wallet is connected, then try again.";
    if (s->locked_out) return k_locked_out;
    bool elsewhere = false;
    if (s->lock == -1 && !zw_send_lock_take(s->store, &s->lock, &elsewhere)) s->locked_out = elsewhere;
    if (s->locked_out) return k_locked_out;
    return s->lock == -1 ? k_no_lock : NULL;
}

/* Runs only from the confirm (or de-shield) dialog. One payment at a time:
 * an unresolved one (being sent or of unknown outcome) refuses a second. */
static bool commit_allowed(struct zw_send *s)
{
    if (unresolved(s)) {
        zw_log("send: duplicate confirm ignored");
        open_dlg(s, ZW_DLG_INFO, "A payment is still being sent", k_still_sending);
        return false;
    }
    const char *blocked = record_blocked(s);
    if (!blocked) return true;
    zw_log("send: record aborted");
    open_dlg(s, ZW_DLG_ERROR, "Couldn't send", blocked);
    return false;
}

static bool start_runner(struct zw_send *s, const struct zw_send_env *env, const char *key, const char *keyed,
                         const char *plain)
{
    if (!pend_begin(s, env, key)) { /* on disk before the first byte goes out, or nothing goes out */
        zw_log("send: record write failed");
        open_dlg(s, ZW_DLG_ERROR, "Couldn't send", "");
        snprintf(s->dlg_body, sizeof(s->dlg_body), "The wallet keeps a record of every payment on disk before it sends it, so that "
                 "a closed window or a crash can never lead to paying twice. It could not write that record to "
                 "%.300s (the folder may be read-only or the disk full), so nothing was sent.", s->store);
        return false;
    }
    zw_sender_free(s->runner);
    s->runner = zw_sender_start(env->win, env->o, env->m, keyed, plain);
    if (s->runner) return true;
    pend_clear(s); /* nothing was sent */
    open_dlg(s, ZW_DLG_ERROR, "Couldn't send", "The wallet could not start sending this payment (out of memory). "
             "Nothing was sent.");
    return false;
}

static void commit(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    if (!zw_send_review_current(s, env->m)) { zw_send_cancel_review(s, env->ui); return; }
    close_dlg(s); /* first: a repeated activation finds no confirm dialog */
    s->review_bound = false;
    if (beta15_lock_refused(s, env) || !commit_allowed(s)) { memset(&s->pending, 0, sizeof(s->pending)); return; }
    char key[ZW_SEND_KEY_MAX];
    char *keyed = zcl_malloc(PARAMS_CAP, "zw_send_params"), *plain = zcl_malloc(PARAMS_CAP, "zw_send_params");
    bool z23 = env->m->profile != ZW_PROFILE_ZCLASSICD;
    bool built = keyed && plain && zw_flow_new_key(key) &&
                 zw_send_params_for(&s->pending, key, z23, keyed, PARAMS_CAP) &&
                 zw_send_params_for(&s->pending, NULL, z23, plain, PARAMS_CAP);
    bool ok = built && start_runner(s, env, key, keyed, plain);
    free(keyed);
    free(plain);
    memset(key, 0, sizeof(key));
    memset(&s->pending, 0, sizeof(s->pending));
    if (!built)
        open_dlg(s, ZW_DLG_ERROR, "Couldn't send", "The wallet could not prepare this payment (out of memory or "
                 "no secure random numbers). Nothing was sent.");
    if (!ok) return;
    zw_log("send: confirmed");
    s->sent_form = s->form; /* put back if the node proves it was not sent */
    s->sent_shown = s->shown;
    zw_send_clear_form(s, env->ui);
    s->card = false;
    say(out, ZW_TXT_SENDING, 0);
}

/* ---- memo dialog ---- */

static void open_memo(struct zw_send *s, const struct zw_send_env *env, size_t i)
{
    const char *a;
    zw_trimmed(s->form.to[i].addr, &a);
    if (a[0] != 'z') {
        if (s->form.to[i].memo[0]) {
            s->form.to[i].memo[0] = 0;
            return;
        }
        ok_dlg(s, env->ui, ZW_DLG_ERROR, "Memos can only be used with z-addresses", "");
        snprintf(s->dlg_body, sizeof(s->dlg_body), "The memo field can only be used with a z-address.\n%.128s\ndoesn't look like "
                 "a z-address", s->form.to[i].addr);
        return;
    }
    close_dlg(s);
    s->dlg = ZW_DLG_MEMO;
    s->memo_for = i;
    s->pending_look[0] = 0;
    /* The editor opens on the current memo; its node exists only after the
     * rebuild, so the field state is seeded directly. */
    gui_ui_input_clear(env->ui, "s_memo_edit");
    zw_send_seed(env->ui, "s_memo_edit", s->form.to[i].memo, ZW_MEMO_EDIT_MAX);
    gui_ui_focus(env->ui, "s_memo_edit");
}

static void memo_ok(struct zw_send *s, const struct zw_send_env *env)
{
    char text[ZW_MEMO_EDIT_MAX + 1];
    if (!gui_ui_input_text(env->ui, "s_memo_edit", text, sizeof(text))) return; /* never a cut memo */
    if (strlen(text) > ZW_MEMO_MAX) return; /* OK is disabled above 512 bytes; the counter is red */
    zw_copy(s->form.to[s->memo_for].memo, sizeof(s->form.to[0].memo), text);
    gui_ui_input_clear(env->ui, "s_memo_edit");
    close_dlg(s);
}

/* fnAddReplyTo: the pay-from z-address, else the first Sapling address. The
 * text is never cut: past 512 bytes the counter turns red and OK is off, as
 * in beta13, so the user shortens the memo and the reply address stays whole. */
static void memo_reply(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    char reply[ZW_ADDR_MAX] = "", text[ZW_MEMO_EDIT_MAX + 1], next[ZW_MEMO_EDIT_MAX + 160];
    if (zw_addr_is_z(s->form.from)) zw_copy(reply, sizeof(reply), s->form.from);
    for (size_t i = 0; !reply[0] && env->m->bal && i < env->m->bal->n; i++)
        if (env->m->bal->rows[i].kind == ZW_ADDR_SAPLING) zw_copy(reply, sizeof(reply), env->m->bal->rows[i].addr);
    if (!reply[0] && zw_addr_is_z(env->m->rcv.listed_z))
        zw_copy(reply, sizeof(reply), env->m->rcv.listed_z);
    if (!reply[0]) {
        say(out, "No private reply address yet.", 6000);
        return;
    }
    if (!gui_ui_input_text(env->ui, "s_memo_edit", text, sizeof(text))) return;
    size_t tl = strlen(text), rl = strlen(reply);
    if (tl >= rl && !strcmp(text + tl - rl, reply)) return;
    int n = snprintf(next, sizeof(next), "%s\nReply to:\n%s", text, reply);
    if (n < 0 || (size_t)n > ZW_MEMO_EDIT_MAX) {
        say(out, "The memo is too long to add the reply address. Shorten it first.", 5000);
        return;
    }
    zw_send_seed(env->ui, "s_memo_edit", next, ZW_MEMO_EDIT_MAX);
}

/* A reply opens an editable memo. Only the ordinary Send review can submit it. */
static void fill_activity_reply(struct zw_send *s, const struct zw_send_env *env)
{
    const struct zw_act_view *av = &env->m->av;
    zw_send_clear_form(s, env->ui);
    struct zw_send_out out = {0};
    zw_copy(s->form.to[0].addr, sizeof(s->form.to[0].addr), av->reply);
    zw_decimal(10000, s->form.to[0].amount, sizeof(s->form.to[0].amount)); /* beta13 reply amount */
    zw_send_seed(env->ui, "s_addr1", av->reply, ZW_PAY_TO_MAX);
    zw_send_seed(env->ui, "s_amt1", s->form.to[0].amount, ZW_AMOUNT_TEXT);
    open_memo(s, env, 0);
    memo_reply(s, env, &out);
    /* Start typing on the blank first line, before the return address. */
    struct gui_input_state *editor = gui_ui_input_find(env->ui, "s_memo_edit", false, 0);
    if (editor) {
        editor->caret = editor->anchor = 0;
        editor->scroll_x = 0;
    }
}

static void ask_discard(struct zw_send *s, const struct zw_send_env *env)
{
    open_dlg(s, ZW_DLG_DISCARD, "Discard this payment?", "Your typed recipients and amounts will be cleared.");
    gui_ui_focus(env->ui, "sx_no");
}

static bool has_recipients(const struct zw_send *s)
{
    for (size_t i = 0; i < s->shown; i++) {
        const struct zw_rcpt *r = &s->form.to[i];
        if (r->addr[0] || r->amount[0] || r->memo[0]) return true;
    }
    return false;
}

bool zw_send_uri_ready(const struct zw_model *m)
{
    return m->conn == ZW_CONN_ONLINE &&
           m->have_chain && m->have_wallet && m->wallet.known &&
           !m->wallet_cached && m->bal;
}

bool zw_send_open_uri(struct zw_send *s, const struct zw_send_env *env)
{
    if (!s || !zw_send_uri_ready(env->m)) return false;
    zw_send_sync(s, env);
    if (unresolved(s) || s->dlg != ZW_DLG_NONE ||
        !gui_ui_input_find(env->ui, "s_uri_edit", true, ZW_URI_INPUT_CAP)) return false;
    gui_ui_input_clear(env->ui, "s_uri_edit");
    bind_review(s, env->m);
    open_dlg(s, ZW_DLG_URI, "Paste ZClassic URI", "");
    gui_ui_focus(env->ui, "s_uri_edit");
    return true;
}

static void fill_uri(struct zw_send *s, const struct zw_send_env *env)
{
    struct gui_ui *ui = env->ui;
    if (!zw_send_uri_ready(env->m) || unresolved(s) || !zw_send_review_current(s, env->m)) { close_dlg(s); return; }
    zw_send_clear_form(s, ui);
    s->form.to[0] = s->uri_draft;
    zw_send_seed(ui, "s_addr1", s->uri_draft.addr, ZW_PAY_TO_MAX);
    struct gui_input_state *address = gui_ui_input_find(ui, "s_addr1", false, 0);
    if (address) address->caret = address->anchor = address->scroll_x = 0;
    zw_send_seed(ui, "s_amt1", s->uri_draft.amount, ZW_AMOUNT_TEXT);
    close_dlg(s);
    if (s->form.to[0].amount[0] && strcmp(s->form.to[0].amount, "0")) review(s, env);
}

static void apply_uri(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    const struct gui_input_state *field = gui_ui_input_find(env->ui, "s_uri_edit", false, 0);
    if (!zw_send_uri_ready(env->m) || unresolved(s)) { say(out,"Wait for the wallet to reconnect.",5000); return; }
    if (!field || !field->len) { close_dlg(s); return; }
    static const enum zapp_pay_network networks[ZW_RECEIVE_NETWORKS] = {
        ZAPP_PAY_MAINNET, ZAPP_PAY_TESTNET, ZAPP_PAY_REGTEST, ZAPP_PAY_TESTNET
    };
    int chain = zw_receive_chain_index(env->m);
    if (chain < 0) { say(out, "Payment links are unavailable on this network.", 5000); return; }
    if (!zw_send_review_current(s, env->m)) { zw_send_cancel_review(s, env->ui); return; }
    struct zapp_payment p;
    enum zapp_pay_refusal r = zapp_payment_parse_qt(field->buf, field->len, networks[chain], &p);
    if (r != ZAPP_PAY_OK || zw_addr_check(p.address) == ZW_AT_INVALID) {
        say(out, "Check the payment link's address, network, amount and memo.", 7000);
        return;
    }
    gui_ui_input_clear(env->ui, "s_uri_edit");
    zw_copy(s->uri_draft.addr, sizeof(s->uri_draft.addr), p.address);
    if (p.has_amount) zw_decimal((int64_t)p.amount_zat, s->uri_draft.amount, sizeof(s->uri_draft.amount));
    if (p.memo_omitted) {
        say(out, "The memo was omitted. Only shielded addresses can receive memos.", 7000);
    } else {
        memcpy(s->uri_draft.memo, p.memo, p.memo_len);
        s->uri_draft.memo[p.memo_len] = 0;
    }
    if (has_recipients(s)) ask_discard(s, env);
    else fill_uri(s, env);
}

bool zw_send_activity_reply(struct zw_send *s, const struct zw_send_env *env)
{
    if (!s || unresolved(s) || s->dlg != ZW_DLG_NONE || !zw_addr_is_z(env->m->av.reply)) return false;
    if (has_recipients(s)) {
        ask_discard(s, env);
        s->reply_after_discard = true;
        return true;
    }
    fill_activity_reply(s, env);
    return true;
}

/* ---- results of the runner ---- */

/* Only for FAILED: the node proved nothing was sent. */
void zw_send_show_failure(struct zw_send *s, struct gui_ui *ui)
{
    const char *humane = zw_flow_humane(s->st.text);
    open_dlg(s, ZW_DLG_FAILED, "Couldn't send", humane);
    if (s->st.opid[0]) snprintf(s->dlg_detail, sizeof(s->dlg_detail), "Operation id: %s\n\n%s", s->st.opid, s->st.raw);
    else zw_copy(s->dlg_detail, sizeof(s->dlg_detail), s->st.raw);
    s->details_open = s->dlg_detail[0] && strstr(humane, "The details are below") != NULL;
    s->fail_pending = false;
    gui_ui_focus(ui, "sf_ok");
}

static void sent_card(struct zw_send *s, const struct zw_model *m, const char *txid)
{
    s->card = true;
    s->card_mainnet = !strcmp(s->pend.chain, "main");
    zw_copy(s->card_txid, sizeof(s->card_txid), zw_txid_ok(txid) ? txid : "");
    if (local_net(m)) {
        zw_copy(s->card_title, sizeof(s->card_title), "Transaction created");
        zw_copy(s->card_text, sizeof(s->card_text), "Transaction created on the local test network");
        zw_copy(s->card_info, sizeof(s->card_info), "It will confirm when a block is mined.");
    } else if (peers_of(m) == 0) {
        zw_copy(s->card_title, sizeof(s->card_title), "Transaction created");
        zw_copy(s->card_text, sizeof(s->card_text), "Transaction created, but not sent to the network yet");
        zw_copy(s->card_info, sizeof(s->card_info), "Your node accepted the transaction, but it is not connected to "
                "any peers right now, so nobody else has seen it. It will be broadcast when the node reconnects "
                "(keep ZClassic open). Your funds are not lost.");
    } else {
        const char *sent = zw_test_coin_units(m) ? "Sent! Your ZCT is on its way"
                                                 : "Sent! Your ZCL is on its way";
        zw_copy(s->card_title, sizeof(s->card_title), sent);
        zw_copy(s->card_text, sizeof(s->card_text), sent);
        zw_copy(s->card_info, sizeof(s->card_info), "Your node accepted the transaction and is sharing it with the "
                "network. It will show as confirmed in your Activity list in a few minutes.");
    }
}

static void announce_sent(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out, const char *txid)
{
    char msg[120], el[40];
    /* The status bar has room for a short txid only; the card holds it whole and copies it. */
    zw_send_elide(zw_txid_ok(txid) ? txid : "", 8, el, sizeof(el));
    snprintf(msg, sizeof(msg), "Tx submitted, txid %s (Copy txid on the Send page)", el);
    say(out, msg, 0);
    sent_card(s, env->m, txid);
    zw_copy(out->submitted.txid, sizeof(out->submitted.txid), s->card_txid);
    zw_copy(out->submitted.chain, sizeof(out->submitted.chain), s->pend.chain);
    zw_copy(out->submitted.endpoint, sizeof(out->submitted.endpoint), s->pend.endpoint);
    out->refresh = true;
    pend_clear(s);
}

/* The fields of a payment the node proved was not sent come back, unless
 * the user has started typing another one. */
static void restore_form(struct zw_send *s, struct gui_ui *ui)
{
    if (!s->sent_shown || s->form.to[0].addr[0] || s->form.to[0].amount[0]) return;
    for (size_t i = 0; i < s->sent_shown && i < ZW_SEND_RCPT_MAX; i++) {
        zw_send_seed(ui, zw_send_addr_ids[i], s->sent_form.to[i].addr, ZW_PAY_TO_MAX);
        zw_send_seed(ui, zw_send_amt_ids[i], s->sent_form.to[i].amount, ZW_AMOUNT_TEXT);
        s->form.to[i] = s->sent_form.to[i];
    }
    s->shown = s->form.n = s->sent_shown;
    s->sent_shown = 0;
}

/* The close warning follows the payment: gone once it is resolved, and
 * reworded once it is of unknown outcome. */
static void quit_dialog(struct zw_send *s, const struct zw_send_env *env)
{
    bool busy = zw_send_busy(s);
    open_dlg(s, ZW_DLG_QUIT, busy ? "A payment is still being sent" : "A payment's outcome is unknown",
             busy ? "The wallet is still sending a payment. If you close it now, the wallet stops following this "
                    "payment and cannot tell you whether it went out. It will show it as of unknown outcome the "
                    "next time it starts.\n\nKeep the wallet open until the payment has finished?"
                  : "A payment may have been sent and has not been checked yet. It stays recorded, and the wallet "
                    "shows it again the next time it starts.\n\nKeep the wallet open?");
    gui_ui_focus(env->ui, "sq_keep");
}

static void runner_failed(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    pend_clear(s);
    if (s->dlg == ZW_DLG_QUIT) close_dlg(s);
    restore_form(s, env->ui);
    say(out, "Transaction couldn't be sent", 15000);
    s->fail_pending = true; /* shown now, or as soon as the open dialog closes */
    if (s->dlg == ZW_DLG_NONE) zw_send_show_failure(s, env->ui);
}

static void runner_progress(struct zw_send *s, struct zw_send_out *out)
{
    if (s->pending_save_failed || (s->st.opid[0] && strcmp(s->st.opid, s->pend.opid)) ||
        (zw_txid_ok(s->st.txid) && !s->pend.txid[0])) {
        if (s->st.opid[0]) zw_copy(s->pend.opid, sizeof(s->pend.opid), s->st.opid);
        if (zw_txid_ok(s->st.txid) && !s->pend.txid[0])
            zw_copy(s->pend.txid, sizeof(s->pend.txid), s->st.txid);
        if (!save_update(s, out)) return;
    }
    say(out, s->st.text, 0);
}

/* The send runner: progress keeps the record current; the end resolves it. */
static void runner_wake(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    out->dirty = true;
    switch (s->st.phase) {
    case ZW_SP_SENT:
        if (s->dlg == ZW_DLG_QUIT) close_dlg(s);
        s->sent_shown = 0;
        announce_sent(s, env, out, s->st.txid);
        break;
    case ZW_SP_FAILED: runner_failed(s, env, out); break;
    case ZW_SP_UNKNOWN:
        pend_unknown(s, &s->st, out);
        s->sent_shown = 0;
        if (!s->pending_save_failed) say(out, "Payment may have been sent: outcome unknown (see the Send page)", 0);
        if (s->dlg == ZW_DLG_QUIT) quit_dialog(s, env);
        else if (s->dlg == ZW_DLG_NONE || s->dlg == ZW_DLG_UNKNOWN) zw_send_show_unknown(s, env);
        break;
    default:
        runner_progress(s, out);
        break;
    }
}

/* "Check again": SENT and FAILED resolve the payment; UNKNOWN keeps it. */
static void checker_wake(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    out->dirty = true;
    struct zw_send_status c = s->chk;
    zw_sender_free(s->checker);
    s->checker = NULL;
    if (c.phase == ZW_SP_SENT) {
        zw_log("send: check sent");
        if (s->dlg == ZW_DLG_UNKNOWN || s->dlg == ZW_DLG_ACK || s->dlg == ZW_DLG_QUIT) close_dlg(s);
        announce_sent(s, env, out, c.txid);
        return;
    }
    if (c.phase == ZW_SP_FAILED) {
        zw_log("send: not sent");
        pend_clear(s);
        open_dlg(s, ZW_DLG_INFO, "This payment was not sent", c.text);
        gui_ui_focus(env->ui, "se_ok");
        say(out, "The payment was not sent", 8000);
        return;
    }
    if (zw_txid_ok(c.txid) && !s->pend.txid[0]) zw_copy(s->pend.txid, sizeof(s->pend.txid), c.txid);
    if (c.text[0]) zw_copy(s->pend.reason, sizeof(s->pend.reason), c.text);
    if (save_update(s, out))
        say(out, "Still unknown: see the Send page for the node's latest result", 8000);
    if (s->dlg == ZW_DLG_UNKNOWN) zw_send_show_unknown(s, env);
}

void zw_send_wake(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    if (!s) return;
    if (s->runner && zw_sender_poll(s->runner, &s->st)) runner_wake(s, env, out);
    if (s->checker && zw_sender_poll(s->checker, &s->chk) && zw_sender_finished(s->checker))
        checker_wake(s, env, out);
}

bool zw_send_close_requested(struct zw_send *s, const struct zw_send_env *env)
{
    if (!s || s->dlg == ZW_DLG_QUIT) return false; /* asked twice: close */
    if (!unresolved(s)) return false;
    zw_log("send: close requested (%s)", s->pend.finished ? "unknown" : "sending");
    quit_dialog(s, env);
    return true;
}

/* ---- explorer link ---- */

bool zw_send_card_explorer(const struct zw_send *s, const struct zw_model *m)
{
    return s && s->card && s->card_mainnet && zw_mainnet_explorer(m);
}

bool zw_status_tx_current(const struct zw_model *m)
{
    if (!zw_txid_ok(m->submitted.txid) || m->conn != ZW_CONN_ONLINE || !m->have_chain ||
        strcmp(m->submitted.chain, m->chain.chain) || !m->submitted.endpoint[0]) return false;
    char endpoint[65];
    zw_send_endpoint_identity(m, endpoint);
    return !strcmp(endpoint, m->submitted.endpoint);
}

void zw_open_tx_explorer(const char *txid, bool mainnet_origin, const struct zw_send_env *env, struct zw_send_out *out)
{
    char url[160];
    if (!mainnet_origin || !zw_mainnet_explorer(env->m)) {
        say(out, "No block explorer is available for this transaction.", 3000);
        return;
    }
    if (!zw_txid_ok(txid)) { say(out, "There is no transaction id to look up.", 3000); return; }
    snprintf(url, sizeof(url), "https://explorer.zcl.zelcore.io/tx/%s", txid);
#if defined(_WIN32)
    wchar_t w[160];
    for (size_t i = 0; i < sizeof(w) / sizeof(w[0]); i++) {
        w[i] = (wchar_t)(unsigned char)url[i];
        if (!url[i]) break;
    }
    if ((INT_PTR)ShellExecuteW(NULL, L"open", w, NULL, NULL, SW_SHOWNORMAL) > 32) return;
#endif
    bool ok = gui_clipboard_set_text(env->win, url, strlen(url));
    say(out, ok ? "Explorer link copied to clipboard" : "Couldn't copy. Try again.", 3000);
}

/* ---- dispatch ---- */

#define ZW_SEND_ACTIONS(X) \
    X(REVIEW_NEXT, "send.review.next") \
    X(REVIEW_PREVIOUS, "send.review.previous") \
    X(CONFIRM_GO, "send.confirm.go") \
    X(DESHIELD_YES, "send.deshield.yes") \
    X(GATE_YES, "send.gate.yes") \
    X(DISCARD_YES, "send.discard.yes") \
    X(UNKNOWN_CHECK, "send.unknown.check") \
    X(UNKNOWN_SHOW, "send.unknown.show") \
    X(UNKNOWN_ACK, "send.unknown.ack") \
    X(ACK_YES, "send.ack.yes") \
    X(QUIT_YES, "send.quit.yes") \
    X(MEMO_OK, "send.memo.ok") \
    X(MEMO_REPLY, "send.memo.reply") \
    X(REVEAL_YES, "send.reveal.yes") \
    X(REVEAL_NO, "send.reveal.no") \
    X(FAIL_DETAILS, "send.fail.details") \
    X(CLOSE, "send.close") \
    X(CARD_COPY, "send.card.copy") \
    X(CARD_EXPLORER, "send.card.explorer") \
    X(CARD_CLOSE, "send.card.close") \
    X(FROM, "send.from") \
    X(FROM_CLOSE, "send.from.close") \
    X(REVIEW, "send.review") \
    X(CANCEL, "send.cancel") \
    X(MAX, "send.max") \
    X(ADD, "send.add") \
    X(URI_APPLY, "send.uri.apply")

enum send_action_code {
    SEND_ACT_UNKNOWN,
#define ACTION(id, text) SEND_ACT_##id,
    ZW_SEND_ACTIONS(ACTION)
#undef ACTION
};

static enum send_action_code send_action_code(const char *name)
{
    static const char *const actions[] = {
#define ACTION(id, text) text,
        ZW_SEND_ACTIONS(ACTION)
#undef ACTION
    };
    return (enum send_action_code)(1 + zw_choice(name, actions, sizeof(actions) / sizeof(*actions)));
}
#undef ZW_SEND_ACTIONS

static size_t index_of(const char *name, const char *prefix, size_t limit)
{
    size_t n = strlen(prefix);
    if (strncmp(name, prefix, n)) return limit;
    if (name[n] < '0' || name[n] > '9') return limit;
    char *end;
    errno = 0;
    unsigned long v = strtoul(name + n, &end, 10);
    return errno == ERANGE || *end || v < 1 || v > limit ? limit : (size_t)v - 1;
}

/* The steps that lead to a send; each acts only from its own dialog. */
static bool review_memo_page(struct zw_send *s, const char *action, enum send_action_code code)
{
    if (s->dlg != ZW_DLG_CONFIRM) return false;
    if (code == SEND_ACT_REVIEW_NEXT) {
        if ((size_t)s->review_recipient + 1 < s->pending.n) s->review_recipient++;
        return true;
    }
    if (code == SEND_ACT_REVIEW_PREVIOUS) {
        if (s->review_recipient) s->review_recipient--;
        return true;
    }
    size_t row = index_of(action, "send.review.next.", s->pending.n);
    bool next = row < s->pending.n;
    if (!next) row = index_of(action, "send.review.prev.", s->pending.n);
    if (row >= s->pending.n) return false;
    const char *text;
    size_t n = zw_trimmed(s->pending.to[row].memo, &text);
    uint8_t *page = &s->memo_page[row];
    if (next && ((size_t)*page + 1) * ZW_REVIEW_MEMO_BYTES < n) (*page)++;
    if (!next && *page) (*page)--;
    return true;
}

static void accept_confirm(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    if (!zw_send_review_current(s, env->m)) { zw_send_cancel_review(s, env->ui); return; }
    if ((size_t)s->review_recipient + 1 < s->pending.n) return;
    if (s->pending_cat == ZW_CAT_DESHIELD) {
        s->dlg = ZW_DLG_DESHIELD;
        gui_ui_focus(env->ui, "sd_no");
    } else {
        commit(s, env, out);
    }
}

static bool act_steps(struct zw_send *s, const struct zw_send_env *env, enum send_action_code code, struct zw_send_out *out)
{
    if (code == SEND_ACT_CONFIRM_GO && s->dlg == ZW_DLG_CONFIRM) {
        accept_confirm(s, env, out);
    } else if (code == SEND_ACT_DESHIELD_YES && s->dlg == ZW_DLG_DESHIELD) {
        commit(s, env, out);
    } else if (code == SEND_ACT_GATE_YES && s->dlg == ZW_DLG_SYNC_GATE) {
        if (!zw_send_review_current(s, env->m)) { zw_send_cancel_review(s, env->ui); return true; }
        close_dlg(s);
        if (validate_form(s, env)) open_confirm(s, env);
    } else if (code == SEND_ACT_DISCARD_YES && s->dlg == ZW_DLG_DISCARD) {
        if (s->uri_draft.addr[0]) fill_uri(s, env);
        else if (s->reply_after_discard) fill_activity_reply(s, env);
        else {
            zw_send_clear_form(s, env->ui);
            close_dlg(s);
        }
    } else {
        return false;
    }
    return true;
}

static bool can_acknowledge(const struct zw_send *s)
{
    return zw_send_unknown(s) && !s->checker && !s->locked_out && s->lock != -1;
}

static void clear_acknowledged(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out)
{
    char endpoint[65];
    zw_send_endpoint_identity(env->m, endpoint);
    if (s->locked_out || s->lock == -1 || !zw_send_unknown(s) || strcmp(s->bound_endpoint, endpoint) ||
        (s->pend.endpoint[0] && strcmp(s->pend.endpoint, endpoint))) {
        close_dlg(s);
        say(out, "Reconnect to the original node and RPC port before clearing this payment.", 5000);
        return;
    }
    zw_log("send: unknown cleared");
    if (!pend_clear(s)) {
        zw_send_show_unknown(s, env);
        return;
    }
    close_dlg(s);
}

/* The UNKNOWN OUTCOME state and the close warning. "It was not sent" is a
 * separate, deliberate step (default No) that ends the state. */
static bool act_unknown(struct zw_send *s, const struct zw_send_env *env, enum send_action_code code, struct zw_send_out *out)
{
    if (code == SEND_ACT_UNKNOWN_CHECK) {
        check_again(s, env, out);
    } else if (code == SEND_ACT_UNKNOWN_SHOW && zw_send_unknown(s)) {
        zw_send_show_unknown(s, env);
    } else if (code == SEND_ACT_UNKNOWN_ACK && can_acknowledge(s)) {
        if (s->pend.endpoint[0] && strcmp(s->pend.endpoint, s->bound_endpoint)) {
            say(out, "Reconnect to the original node and RPC port before clearing this payment.", 5000);
            return true;
        }
        open_dlg(s, ZW_DLG_ACK, "Are you sure this payment was not sent?",
                 "Only continue if you checked your transactions and this payment is not there. If it was sent "
                 "and you send it again, you pay twice.\n\nForget this payment and allow a new one?");
        gui_ui_focus(env->ui, "sk_no");
    } else if (code == SEND_ACT_ACK_YES && s->dlg == ZW_DLG_ACK) {
        clear_acknowledged(s, env, out);
    } else if (code == SEND_ACT_QUIT_YES && s->dlg == ZW_DLG_QUIT) {
        zw_log("send: closing (%s)", s->pend.active ? "record kept" : "idle");
        close_dlg(s);
        out->quit = true;
    } else {
        return false;
    }
    return true;
}

static bool act_memo(struct zw_send *s, const struct zw_send_env *env, enum send_action_code code, struct zw_send_out *out)
{
    bool memo = s->dlg == ZW_DLG_MEMO;
    if (code == SEND_ACT_MEMO_OK && memo) {
        memo_ok(s, env);
    } else if (code == SEND_ACT_MEMO_REPLY && memo) {
        if (s->reply_warned) memo_reply(s, env, out);
        else s->reveal_open = true; /* "Reveal your address to the recipient?" first */
    } else if (code == SEND_ACT_REVEAL_YES && s->reveal_open) {
        s->reveal_open = false;
        s->reply_warned = true;
        memo_reply(s, env, out);
    } else if (code == SEND_ACT_REVEAL_NO) {
        s->reveal_open = false;
    } else {
        return false;
    }
    return true;
}

static bool act_close(struct zw_send *s, const struct zw_send_env *env, const char *a, enum send_action_code code)
{
    if (code == SEND_ACT_FAIL_DETAILS) {
        s->details_open = !s->details_open;
        return true;
    }
    if (code != SEND_ACT_CLOSE && strncmp(a, "send.close.", 11)) return false;
    s->review_bound = false;
    if (s->dlg == ZW_DLG_URI) gui_ui_input_clear(env->ui, "s_uri_edit");
    if (s->dlg == ZW_DLG_MEMO) gui_ui_input_clear(env->ui, "s_memo_edit");
    if (s->dlg == ZW_DLG_DESHIELD || s->dlg == ZW_DLG_CONFIRM) memset(&s->pending, 0, sizeof(s->pending));
    close_dlg(s);
    return true;
}

static bool act_card(struct zw_send *s, const struct zw_send_env *env, enum send_action_code code, struct zw_send_out *out)
{
    if (code == SEND_ACT_CARD_COPY) {
        bool ok = zw_txid_ok(s->card_txid) && gui_clipboard_set_text(env->win, s->card_txid, strlen(s->card_txid));
        say(out, ok ? "Copied to clipboard" : "Couldn't copy. Try again.", 3000);
    } else if (code == SEND_ACT_CARD_EXPLORER) {
        zw_open_tx_explorer(s->card_txid, s->card && s->card_mainnet, env, out);
    } else if (code == SEND_ACT_CARD_CLOSE) {
        s->card = false;
    } else {
        return false;
    }
    return true;
}

/* cancelButton: typed input asks first (default No); an empty form clears. */
static void cancel(struct zw_send *s, const struct zw_send_env *env)
{
    if (has_recipients(s)) {
        ask_discard(s, env);
    } else {
        zw_send_clear_form(s, env->ui);
    }
}

/* A balance row the recipient box can take: present, checksum-valid, not the
 * pay-from address, and not the text already in the box. */
static bool addr_can_pay(const char *addr, const char *from, const char *cur)
{
    return addr[0] && zw_addr_check(addr) != ZW_AT_INVALID &&
           strcmp(addr, from) != 0 && strcmp(addr, cur) != 0;
}

/* The next balance row after cur. Text that is not one of those rows starts
 * at row 0, so the first address is not skipped. */
static const char *book_pick(const struct zw_balances *bal, const char *from, const char *cur)
{
    size_t n, begin, k, at;
    if (!bal || !bal->n || !from || !cur) return NULL;
    n = bal->n;
    begin = 0;
    for (k = 0; k < n; k++) {
        if (strcmp(bal->rows[k].addr, cur) != 0) continue;
        begin = k + 1;
        if (begin == n) begin = 0;
        break;
    }
    for (k = 0; k < n; k++) {
        at = begin + k;
        if (at >= n) at -= n;
        if (addr_can_pay(bal->rows[at].addr, from, cur)) return bal->rows[at].addr;
    }
    return NULL;
}

static void act_book(struct zw_send *s, const struct zw_send_env *env, size_t i,
                     struct zw_send_out *out)
{
    const struct zw_balances *bal = env->m ? env->m->bal : NULL;
    const char *pick;
    if (i >= s->shown) return;
    pick = book_pick(bal, s->form.from, s->form.to[i].addr);
    if (!pick && env->m && addr_can_pay(env->m->rcv.listed_z, s->form.from, s->form.to[i].addr))
        pick = env->m->rcv.listed_z;
    if (!pick && env->m && addr_can_pay(env->m->rcv.transparent_address, s->form.from, s->form.to[i].addr))
        pick = env->m->rcv.transparent_address;
    if (!pick) {
        say(out, "This wallet has no other address to pay.", 6000);
        return;
    }
    gui_ui_input_set(env->ui, zw_send_addr_ids[i], pick);
    zw_copy(s->form.to[i].addr, sizeof(s->form.to[i].addr), pick);
}

static bool act_from(struct zw_send *s, const char *a, enum send_action_code code)
{
    size_t i;
    if (code == SEND_ACT_FROM) s->from_open = !s->from_open;
    else if (code == SEND_ACT_FROM_CLOSE) s->from_open = false;
    else if ((i = index_of(a, "send.from.", ZW_FROM_ITEMS)) < ZW_FROM_ITEMS && s->from_addr[i][0]) {
        zw_send_prefill_from(s, s->from_addr[i]);
        s->from_open = false;
    } else {
        return false;
    }
    return true;
}

static void remove_rcpt(struct zw_send *s, const struct zw_send_env *env, size_t i)
{
    if (s->shown <= 1 || i >= s->shown) return;
    for (size_t k = i; k + 1 < s->shown; k++) {
        s->form.to[k] = s->form.to[k + 1];
        zw_send_seed(env->ui, zw_send_addr_ids[k], s->form.to[k].addr, ZW_PAY_TO_MAX);
        zw_send_seed(env->ui, zw_send_amt_ids[k], s->form.to[k].amount, ZW_AMOUNT_TEXT);
    }
    size_t last = --s->shown;
    memset(&s->form.to[last], 0, sizeof(s->form.to[last]));
    gui_ui_input_clear(env->ui, zw_send_addr_ids[last]);
    gui_ui_input_clear(env->ui, zw_send_amt_ids[last]);
    s->form.n = s->shown;
    gui_ui_focus(env->ui, zw_send_addr_ids[i < s->shown ? i : s->shown - 1]);
}

static void act_page(struct zw_send *s, const struct zw_send_env *env, const char *a,
                     enum send_action_code code, struct zw_send_out *out)
{
    size_t i;
    if (code == SEND_ACT_REVIEW) review(s, env);
    else if (code == SEND_ACT_CANCEL) cancel(s, env);
    else if (act_from(s, a, code)) return;
    else if (code == SEND_ACT_MAX) s->max_on = !s->max_on;
    else if (code == SEND_ACT_ADD && s->shown < ZW_SEND_RCPT_MAX) {
        gui_ui_focus(env->ui, zw_send_addr_ids[s->shown++]);
    } else if ((i = index_of(a, "send.remove.", ZW_SEND_RCPT_MAX)) < ZW_SEND_RCPT_MAX) remove_rcpt(s, env, i);
    else if ((i = index_of(a, "send.memo.", ZW_SEND_RCPT_MAX)) < ZW_SEND_RCPT_MAX) open_memo(s, env, i);
    else if ((i = index_of(a, "send.book.", ZW_SEND_RCPT_MAX)) < ZW_SEND_RCPT_MAX)
        act_book(s, env, i, out);
}

void zw_send_action(struct zw_send *s, const struct zw_send_env *env, const char *name, struct zw_send_out *out)
{
    memset(out, 0, sizeof(*out));
    if (!s) return;
    out->dirty = true;
    enum send_action_code code = send_action_code(name);
    if (s->dlg == ZW_DLG_URI && code == SEND_ACT_URI_APPLY) { apply_uri(s, env, out); return; }
    if (review_memo_page(s, name, code) || act_steps(s, env, code, out) || act_unknown(s, env, code, out) || act_memo(s, env, code, out) ||
        act_close(s, env, name, code) || act_card(s, env, code, out))
        return;
    if (s->dlg != ZW_DLG_NONE) return;
    act_page(s, env, name, code, out);
}
