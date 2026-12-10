/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Send page state (beta13 sendtab.cpp): the fields are mirrored
 * after every event and the view (badge, pay-from list and default,
 * available-to-send, totals, field borders, memo buttons, look-alike
 * warnings, "Send all") is derived from them and the model. Edit's Address
 * book opens this page and runs the Send button's fill. The actions and
 * send results are in zw_send_act.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base/safe_alloc.h"
#include "zw_send.h"

struct zw_send *zw_send_new(void)
{
    struct zw_send *s = zcl_calloc(1, sizeof(*s), "zw_send");
    if (!s) return NULL;
    s->shown = 1;
    s->form.n = 1;
    s->default_fee = ZW_DEFAULT_FEE;
    s->form.fee = s->default_fee;
    s->lock = -1;
    return s;
}

void zw_send_free(struct zw_send *s)
{
    if (!s) return;
    if (zw_send_busy(s)) /* a payment is only ever sent after its record is on disk */
        zw_log("send: closing mid-send");
    zw_sender_free(s->runner);
    zw_sender_free(s->checker);
    zw_send_lock_drop(&s->lock, s->store);
    memset(&s->pend, 0, sizeof(s->pend));
    free(s);
}

/* ---- binding the record store to the node ---- */

/* The node changed: an unresolved payment of the old node stays in that
 * node's record and is shown again when the wallet is back on it. */
static void leave_node(struct zw_send *s)
{
    if (s->pend.active) zw_log("send: node changed; record kept");
    memset(&s->pend, 0, sizeof(s->pend));
    if (s->dlg == ZW_DLG_UNKNOWN || s->dlg == ZW_DLG_ACK || s->dlg == ZW_DLG_QUIT) {
        s->dlg = ZW_DLG_NONE;
        s->dlg_title[0] = s->dlg_body[0] = s->dlg_detail[0] = 0;
    }
    zw_send_lock_drop(&s->lock, s->store);
    s->store[0] = s->bound[0] = s->other_note[0] = s->held_note[0] = 0;
    s->locked_out = false;
}

/* The node changed while a payment is being sent: the binding and the record
 * stay with the node it went through until its end is handled. */
static void hold_node(struct zw_send *s)
{
    if (s->held_note[0]) return;
    zw_copy(s->held_note, sizeof(s->held_note), "The wallet is now connected to another node. The payment being "
            "sent stays with the node it went through, and this page moves to the new node once that payment "
            "has finished.");
    zw_log("send: node changed mid-send");
}

/* Take the node's lock; a second window on the same node may only look. */
static void lock_node(struct zw_send *s)
{
    bool elsewhere = false;
    if (zw_send_lock_take(s->store, &s->lock, &elsewhere)) return;
    s->locked_out = elsewhere;
    zw_log(elsewhere ? "send: record locked elsewhere" : "send: record lock failed");
}

static bool can_leave_node(struct zw_send *s)
{
    if (s->pending_save_failed && s->pend.active) {
        zw_copy(s->held_note, sizeof(s->held_note), "Copy the payment identifiers before changing nodes. "
                "The latest payment record could not be saved.");
        if (!zw_pending_save(&s->pend, s->store)) return false;
        s->pending_save_failed = false;
    }
    if (zw_send_busy(s)) { hold_node(s); return false; } /* UI-thread state: a runner stays with its node */
    if (s->checker) return false;                          /* cleared only by its own handled wake */
    return true;
}

bool zw_send_bind(struct zw_send *s, const struct zw_send_env *env)
{
    const struct zw_model *m = env->m;
    if (!s || !s->store_open || m->conn != ZW_CONN_ONLINE || !m->have_chain || !m->chain.chain[0]) return false;
    char id[ZW_NODE_ID_MAX];
    zw_send_node_identity(m, id, sizeof(id));
    if (!strcmp(id, s->bound) && s->bound_port == m->port && !strcmp(s->bound_datadir, m->datadir)) {
        s->held_note[0] = 0;
        return false;
    }
    if (!can_leave_node(s)) return false;
    if (s->bound[0]) leave_node(s);
    zw_copy(s->bound, sizeof(s->bound), id);
    s->bound_port = m->port;
    zw_copy(s->bound_datadir, sizeof(s->bound_datadir), m->datadir);
    zw_send_endpoint_identity(m, s->bound_endpoint);
    if (!zw_send_store_path(s->store_dir, id, s->store, sizeof(s->store))) return false;
    lock_node(s);
    zw_send_other_records(s->store_dir, s->store, s->other_note, sizeof(s->other_note));
    if (s->other_note[0]) zw_log("send: other node record kept");
    struct zw_pending p;
    if (!zw_pending_load(&p, s->store)) return false;
    s->pend = p;
    if (s->dlg == ZW_DLG_NONE) { /* shown, with its text, when the Send page opens */
        zw_send_unknown_text(s, zw_test_coin_units(m));
        s->focus_unknown = true;
    }
    zw_log("send: unknown payment pending");
    return true;
}

const struct zw_send_plan *zw_send_form(const struct zw_send *s) { return &s->form; }
bool zw_send_busy(const struct zw_send *s) { return s && s->pend.active && !s->pend.finished; }

const char *zw_send_dialog_title(const struct zw_send *s)
{
    if (s->dlg == ZW_DLG_CONFIRM) return zw_send_confirm_title(s->pending_cat);
    if (s->dlg == ZW_DLG_DESHIELD) return "De-shield to a public address?";
    if (s->dlg == ZW_DLG_MEMO) return "Memo";
    return s->dlg == ZW_DLG_NONE ? "" : s->dlg_title;
}

void zw_send_prefill_from(struct zw_send *s, const char *addr)
{
    zw_copy(s->form.from, sizeof(s->form.from), addr);
    s->from_user = true;
}

/* ---- model facts ---- */

const struct zw_bal_row *zw_send_bal_row(const struct zw_model *m, const char *addr)
{
    for (size_t i = 0; m->bal && i < m->bal->n; i++)
        if (!strcmp(m->bal->rows[i].addr, addr)) return &m->bal->rows[i];
    return NULL;
}

int64_t zw_row_spendable(const struct zw_model *m, const struct zw_bal_row *r)
{
    if (!r) return 0;
    int64_t spend = r->confirmed_zat;
    if (r->kind != ZW_ADDR_PUBLIC && m && !m->wallet.legacy && m->have_wallet &&
        m->wallet.known && spend > m->wallet.spendable)
        spend = m->wallet.spendable;
    return spend;
}

/* spendableOrFallback: the confirmed spendable part once the unspent lists
 * are loaded, capped by Z23 walletsummary.spendable for shielded rows. */
static int64_t sat_add_cap(int64_t acc, int64_t v)
{
    return v > 0 && acc <= ZW_MAX_MONEY - v ? acc + v : acc;
}

bool zw_ironwood_private_funds(const struct zw_model *m, int64_t *total_out, int64_t *conf_out)
{
    if (!m || !zw_ironwood_release2_chain(m) || !m->bal) return false;
    int64_t total = 0, conf = 0;
    bool any = false;
    for (size_t i = 0; i < m->bal->n; i++) {
        const struct zw_bal_row *r = &m->bal->rows[i];
        if (r->kind != ZW_ADDR_SAPLING || r->zat <= 0) continue;
        total = sat_add_cap(total, r->zat);
        conf = sat_add_cap(conf, r->confirmed_zat);
        any = true;
    }
    if (!any) return false;
    int64_t cap = (!m->wallet.legacy && m->have_wallet && m->wallet.known) ? m->wallet.spendable : conf;
    if (conf > cap) conf = cap;
    if (total_out) *total_out = total;
    if (conf_out) *conf_out = conf;
    return true;
}

static int64_t spendable_of(const struct zw_model *m, const char *addr)
{
    int64_t conf = 0;
    if (!strcmp(addr, "account") && zw_ironwood_private_funds(m, NULL, &conf)) return conf;
    return zw_row_spendable(m, zw_send_bal_row(m, addr));
}

/* setDefaultPayFrom: on Ironwood prefer All private funds; else largest z then largest transparent. */
static void default_from(struct zw_send *s, const struct zw_model *m)
{
    if (zw_ironwood_private_funds(m, NULL, NULL)) {
        zw_copy(s->form.from, sizeof(s->form.from), "account");
        return;
    }
    const struct zw_bal_row *best = NULL;
    for (int pass = 0; pass < 2 && !best; pass++)
        for (size_t i = 0; m->bal && i < m->bal->n; i++) {
            const struct zw_bal_row *r = &m->bal->rows[i];
            if (pass ? !zw_addr_is_t(r->addr) : (r->addr[0] != 'z')) continue;
            if (!best || r->zat > best->zat) best = r;
        }
    if (!best && m->bal && m->bal->n) best = &m->bal->rows[0];
    zw_copy(s->form.from, sizeof(s->form.from), best ? best->addr : "");
}

/* ---- mirroring the fields ---- */

static void read_fields(struct zw_send *s, struct gui_ui *ui)
{
    for (size_t i = 0; i < s->shown; i++) {
        if (!gui_ui_input_text(ui, zw_send_addr_ids[i], s->form.to[i].addr, sizeof(s->form.to[i].addr)))
            s->form.to[i].addr[0] = 0;
        if (!gui_ui_input_text(ui, zw_send_amt_ids[i], s->form.to[i].amount, sizeof(s->form.to[i].amount)))
            s->form.to[i].amount[0] = 0;
    }
    s->form.n = s->shown;
}

/* recomputeMaxIfChecked: spendable minus the other amounts and the fee. */
static void apply_max(struct zw_send *s, const struct zw_send_env *env)
{
    if (!s->max_on || s->form.fee < 0) return;
    int64_t others = s->form.fee;
    for (size_t i = 1; i < s->form.n; i++) {
        int64_t z;
        if (zw_amount_text(s->form.to[i].amount, &z) == ZW_AMT_OK) others += z;
    }
    int64_t max = spendable_of(env->m, s->form.from) - others;
    char d[40];
    zw_decimal(max < 0 ? 0 : max, d, sizeof(d));
    if (strcmp(d, s->form.to[0].amount)) {
        gui_ui_input_set(env->ui, "s_amt1", d);
        zw_copy(s->form.to[0].amount, sizeof(s->form.to[0].amount), d);
    }
}

/* ---- the view ---- */

void zw_send_elide(const char *a, size_t keep, char *out, size_t cap)
{
    size_t n = strlen(a);
    if (n <= 2 * keep + 2) zw_copy(out, cap, a);
    else snprintf(out, cap, "%.*s\xE2\x80\xA6%s", (int)keep, a, a + n - keep);
}

static void view_from(struct zw_send *s, const struct zw_model *m, struct zw_send_view *v)
{
    char d[40], el[64];
    char unit[sizeof v->unit];
    memcpy(unit, v->unit, sizeof unit);
    int64_t iw_total = 0;
    if (zw_ironwood_private_funds(m, &iw_total, NULL)) {
        zw_decimal(iw_total, d, sizeof(d));
        snprintf(v->from_items[v->nfrom], sizeof(v->from_items[0]), "All private funds (%s %s)", d, unit);
        zw_copy(s->from_addr[v->nfrom], sizeof(s->from_addr[0]), "account");
        if (!strcmp(s->form.from, "account")) zw_copy(v->from_label, sizeof(v->from_label), v->from_items[v->nfrom]);
        v->nfrom++;
    }
    for (size_t i = 0; m->bal && i < m->bal->n; i++) {
        const struct zw_bal_row *r = &m->bal->rows[i];
        if (v->nfrom == ZW_FROM_ITEMS) { v->from_more++; continue; }
        zw_decimal(r->zat, d, sizeof(d));
        zw_send_elide(r->addr, 16, el, sizeof(el));
        snprintf(v->from_items[v->nfrom], sizeof(v->from_items[0]), "%s (%s %s)", el, d, unit);
        zw_copy(s->from_addr[v->nfrom], sizeof(s->from_addr[0]), r->addr);
        if (!strcmp(r->addr, s->form.from)) zw_copy(v->from_label, sizeof(v->from_label), v->from_items[v->nfrom]);
        v->nfrom++;
    }
    if (!v->from_label[0] && s->form.from[0]) zw_send_elide(s->form.from, 16, v->from_label, sizeof(v->from_label));
}

static void view_avail(const struct zw_send *s, const struct zw_model *m, struct zw_send_view *v)
{
    const struct zw_bal_row *r = zw_send_bal_row(m, s->form.from);
    int64_t tot = 0, spend = 0, pending = 0;
    bool is_acct = !strcmp(s->form.from, "account") && zw_ironwood_private_funds(m, &tot, &spend);
    if (is_acct) pending = tot > spend ? tot - spend : 0;
    else { spend = zw_row_spendable(m, r); pending = r ? r->zat - spend : 0; }
    char a[48], p[48];
    zw_amount_format_net(spend, a, sizeof(a), zw_test_coin_units(m));
    if (pending > 0) {
        zw_amount_format_net(pending, p, sizeof(p), zw_test_coin_units(m));
        int b = (is_acct || (r && r->kind != ZW_ADDR_PUBLIC)) ? m->wallet.pending_blocks : 0;
        if (b > 0)
            snprintf(v->avail, sizeof(v->avail), "%s (+%s confirming, %d %s)", a, p, b, b == 1 ? "block" : "blocks");
        else
            snprintf(v->avail, sizeof(v->avail), "%s (+%s confirming)", a, p);
    } else {
        zw_copy(v->avail, sizeof(v->avail), a);
    }
}

static void view_lookalike(const struct zw_model *m, const char *addr, char *out, size_t cap)
{
    out[0] = 0;
    for (size_t i = 0; m->bal && i < m->bal->n && !out[0]; i++)
        if (zw_addr_lookalike(addr, m->bal->rows[i].addr))
            snprintf(out, cap, "Check this address: it starts and ends like your address %s but is a different "
                     "address.", m->bal->rows[i].addr);
}

/* The memo whole, or cut before a UTF-8 lead byte with "..." when long. */
static void memo_preview(const char *memo, char *out, size_t cap)
{
    size_t n = strlen(memo);
    if (n < cap) { memcpy(out, memo, n + 1); return; }
    size_t cut = cap - 4;
    while (cut > 0 && ((unsigned char)memo[cut] & 0xC0) == 0x80) cut--;
    memcpy(out, memo, cut);
    memcpy(out + cut, "...", 4);
}

static void view_recipient(const struct zw_send *s, const struct zw_model *m, size_t i, struct zw_send_view *v)
{
    const struct zw_rcpt *r = &s->form.to[i];
    char addr[ZW_ADDR_MAX];
    zw_trimmed_copy(r->addr, addr, sizeof(addr));
    const char *chain = zw_receive_chain_index(m) >= 0 || m->profile == ZW_PROFILE_ZCLASSICD ?
                        m->chain.chain : NULL;
    v->addr_state[i] = !addr[0] ? ZW_FIELD_EMPTY : zw_send_address_valid(addr, chain) ? ZW_FIELD_VALID : ZW_FIELD_INVALID;
    int64_t z;
    enum zw_amt k = zw_amount_text(r->amount, &z);
    v->amt_state[i] = k == ZW_AMT_EMPTY ? ZW_FIELD_EMPTY : k == ZW_AMT_OK ? ZW_FIELD_VALID : ZW_FIELD_INVALID;
    v->memo_on[i] = addr[0] == 'z';
    /* A memo typed for a z-address stays in the field when the address
     * becomes a t-address, but it is not sent: say so instead of hiding it. */
    v->memo_dropped[i] = r->memo[0] && !v->memo_on[i];
    char preview[96];
    memo_preview(r->memo, preview, sizeof(preview));
    snprintf(v->memo_preview[i], sizeof(v->memo_preview[i]), "%s%s",
             v->memo_dropped[i] ? "Not sent: memos only go to z-addresses. Memo: " : "", preview);
    if (addr[0]) view_lookalike(m, addr, v->look[i], sizeof(v->look[i]));
}

static uint32_t fnv(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = p;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 16777619u;
    return h;
}

static uint32_t compute_key(const struct zw_send *s)
{
    uint32_t h = fnv(2166136261u, &s->view, sizeof(s->view));
    uint8_t flags[4] = { (uint8_t)s->dlg, s->reveal_open, s->details_open, (uint8_t)s->memo_for };
    h = fnv(h, flags, sizeof(flags));
    h = fnv(h, s->memo_page, sizeof(s->memo_page));
    h = fnv(h, &s->review_recipient, sizeof(s->review_recipient));
    h = fnv(h, s->dlg_title, strlen(s->dlg_title));
    h = fnv(h, s->dlg_body, strlen(s->dlg_body));
    h = fnv(h, s->card_txid, strlen(s->card_txid));
    h = fnv(h, s->pend.reason, strlen(s->pend.reason));
    return fnv(h, s->dlg_detail, strlen(s->dlg_detail));
}

/* The memo editor's byte count: the N / 512 counter, red and OK off above. */
static void view_memo(const struct zw_send *s, struct gui_ui *ui, struct zw_send_view *v)
{
    const struct gui_input_state *st = s->dlg == ZW_DLG_MEMO ? gui_ui_input_find(ui, "s_memo_edit", false, 0) : NULL;
    size_t len = st ? st->len : 0;
    v->memo_len = (uint16_t)(len < UINT16_MAX ? len : UINT16_MAX);
    v->memo_over = len > ZW_MEMO_MAX;
}

static void make_view(struct zw_send *s, const struct zw_model *m, struct gui_ui *ui)
{
    struct zw_send_view *v = &s->view;
    memset(v, 0, sizeof(*v));
    v->card_explorer = zw_send_card_explorer(s, m);
    zw_copy(v->unit, sizeof(v->unit), zw_test_coin_units(m) ? "ZCT" : "ZCL");
    enum gui_style bs;
    zw_copy(v->badge, sizeof(v->badge), zw_send_badge(&s->form, &bs));
    v->badge_style = (uint8_t)bs;
    zw_copy(v->other, sizeof(v->other), s->held_note[0] ? s->held_note : s->other_note);
    view_from(s, m, v);
    view_avail(s, m, v);
    zw_send_totals(&s->form, zw_test_coin_units(m), v->totals, sizeof(v->totals));
    v->custom_fee = s->form.explicit_fee;
    zw_decimal(s->form.fee, v->fee, sizeof(v->fee));
    v->nrcpt = (uint8_t)s->shown;
    for (size_t i = 0; i < s->shown; i++) view_recipient(s, m, i, v);
    v->max_on = s->max_on;
    v->from_open = s->from_open;
    v->can_add = s->shown < ZW_SEND_RCPT_MAX;
    v->card = s->card;
    v->connected = m->conn == ZW_CONN_ONLINE;
    v->unknown = zw_send_unknown(s);
    v->checking = s->checker != NULL;
    view_memo(s, ui, v);
    s->key = compute_key(s);
}

uint32_t zw_send_structure_key(const struct zw_send *s) { return s ? s->key : 0; }

/* Set a field's text before or without its node (a read-only field, or an
 * editor that opens on a value). */
void zw_send_seed(struct gui_ui *ui, const char *id, const char *text, size_t cap)
{
    struct gui_input_state *st = gui_ui_input_find(ui, id, true, cap);
    size_t l = strlen(text);
    if (!st || l > st->cap || (st->len == l && !memcmp(st->buf, text, l))) return;
    memcpy(st->buf, text, l + 1);
    st->len = st->caret = st->anchor = l;
    gui_ui_mark_node(ui, id);
}

int64_t zw_send_default_fee(const struct zw_model *m)
{
    if (m && m->info.has_paytxfee && m->info.paytxfee > 0) return m->info.paytxfee;
    return m && zw_ironwood_release2_chain(m) ? 100 : ZW_DEFAULT_FEE;
}

void zw_send_reset_fee(struct zw_send *s, struct gui_ui *ui)
{
    char text[ZW_AMOUNT_TEXT];
    s->form.fee = s->default_fee;
    zw_decimal(s->form.fee, text, sizeof(text));
    zw_send_seed(ui, "s_fee", text, ZW_AMOUNT_TEXT - 6);
}

static void sync_fee(struct zw_send *s, struct gui_ui *ui)
{
    char text[ZW_AMOUNT_TEXT];
    if (!s->form.explicit_fee || !gui_ui_input_find(ui, "s_fee", false, 0)) {
        zw_send_reset_fee(s, ui);
        return;
    }
    if (!gui_ui_input_text(ui, "s_fee", text, sizeof(text)) ||
        !zw_amount_parse(text, strlen(text), &s->form.fee))
        s->form.fee = -1;
}

void zw_send_sync_fee(struct zw_send *s, const struct zw_send_env *env)
{
    s->default_fee = zw_send_default_fee(env->m);
    sync_fee(s, env->ui);
    apply_max(s, env);
}

bool zw_send_sync(struct zw_send *s, const struct zw_send_env *env)
{
    if (!s) return false;
    uint32_t old = s->key;
    if (!zw_send_review_current(s, env->m)) zw_send_cancel_review(s, env->ui);
    if (s->shield_draft && env->m->bal && !zw_send_bal_row(env->m, s->form.from)) {
        zw_send_clear_form(s, env->ui);
        s->from_user = false;
    }
    zw_send_bind(s, env);
    read_fields(s, env->ui);
    bool from_ok = !strcmp(s->form.from, "account") ? zw_ironwood_private_funds(env->m, NULL, NULL)
                                                    : zw_send_bal_row(env->m, s->form.from) != NULL;
    if (s->from_user && env->m->bal && !from_ok) s->from_user = false;
    if (!s->from_user) default_from(s, env->m);
    zw_send_sync_fee(s, env);
    if (s->fail_pending && s->dlg == ZW_DLG_NONE) zw_send_show_failure(s, env->ui);
    if (s->focus_unknown && s->dlg == ZW_DLG_UNKNOWN) gui_ui_focus(env->ui, "su_close"); /* loaded by zw_send_bind */
    s->focus_unknown = false;
    make_view(s, env->m, env->ui);
    return s->key != old;
}

/* The Edit menu names menu.book. Rebuild Send, then the button's own fill. */
bool zw_send_menu_book(struct zw_model *m, struct gui_tree *t, struct gui_ui *ui,
                       struct gui_window *win, const struct zw_options *o,
                       const char *action, struct zw_send_out *out)
{
    char err[96];
    struct zw_send_env env;
    if (!m || !t || !ui || !out || !action) return false;
    if (strcmp(action, "menu.book") != 0) return false;
    m->menu = ZW_MENU_NONE;
    if (!m->send) return false;
    env = (struct zw_send_env){ win, ui, m, o, m->now_s };
    zw_send_sync(m->send, &env);
    zw_shell_build(t, m, ZW_SCREEN_SEND);
    if (!gui_tree_end(t, err, sizeof err)) return false;
    gui_ui_rebind(ui);
    zw_model_publish(m, ui, m->now_s);
    zw_send_action(m->send, &env, "send.book.1", out);
    return true;
}
