/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Send screen's node work. zw_q_send_poll keeps the pay-from
 * balances fresh while Send is shown. The send runner is one short-lived
 * thread per confirmed payment, with its own RPC client pinned to the node
 * the page shows (no auto hand-over to another node mid-send), so a slow
 * send never stalls the read worker or trips its watchdog. It carries out
 * beta13's RPC::executeTransaction: keyed z_sendmany, the same key again
 * after an unanswered call (1, 2, 4, 8, then every 15 s, at most 40 calls),
 * the unkeyed form only for a node that rejects the key on the first call,
 * then z_getoperationstatus polling (at once, then backing off to beta13's
 * 5 s quickUpdateSpeed, no time limit) with z_listsendjournal when the queue
 * alone cannot decide. A keyed Z23 node answers the send synchronously. Every reply the wallet
 * cannot classify as "nothing was sent" ends UNKNOWN, never FAILED. The
 * check runner ("Check again") reads status only: its client may not send.
 * The UI thread reads the status after a window wake. Logs carry no
 * address, amount, memo, key, operation id or txid. */
#if defined(_WIN32)
#include <windows.h>
#endif
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "base/safe_alloc.h"
#include "zw_send.h"

void zw_q_send_poll(struct zw_worker *w, const struct zw_model *m)
{
    if (m->conn == ZW_CONN_ONLINE) zw_worker_enqueue(w, ZW_Q_BALANCES, m->generation);
}

static struct zw_sender_timing g_timing = { 1000, 5000, 60000, 300000 };

void zw_sender_set_timing(const struct zw_sender_timing *t) { g_timing = *t; }

struct zw_sender {
    pthread_t thread;
    pthread_mutex_t mu;
    struct gui_window *win;
    struct zw_options opt; /* a copy, pinned to one node and one profile */
    struct zw_rpc rpc;
    struct zw_cancel *cancel;
    char *keyed, *plain;
    struct zw_pending pend; /* the check runner's subject */
    bool z23, stop, finished, started;
    struct zw_send_status st;
    bool conflicting_status;
    const char *missing_status; /* Worker-only, a locally selected RPC method. */
    uint32_t read_seq;
};

static bool stopping(struct zw_sender *s)
{
    pthread_mutex_lock(&s->mu);
    bool st = s->stop;
    pthread_mutex_unlock(&s->mu);
    return st;
}

static void nap_ms(uint32_t ms)
{
#if defined(_WIN32)
    Sleep(ms);
#else
    struct timespec ts = { (time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L };
    nanosleep(&ts, NULL);
#endif
}

/* Wait ms in short slices unless asked to stop; true when it ran out normally. */
static bool wait_ms(struct zw_sender *s, uint32_t ms)
{
    uint64_t end = zw_monotonic_ms() + ms;
    while (!stopping(s)) {
        uint64_t now = zw_monotonic_ms();
        if (now >= end) return true;
        nap_ms(end - now < 20 ? (uint32_t)(end - now) : 20);
    }
    return false;
}

static void publish(struct zw_sender *s, enum zw_send_phase ph, const char *opid, const char *txid,
                    const char *text, const char *raw)
{
    pthread_mutex_lock(&s->mu);
    s->st.phase = ph;
    if (opid) snprintf(s->st.opid, sizeof(s->st.opid), "%s", opid);
    if (txid) snprintf(s->st.txid, sizeof(s->st.txid), "%s", zw_txid_ok(txid) ? txid : "");
    if (text) snprintf(s->st.text, sizeof(s->st.text), "%s", text);
    if (raw) snprintf(s->st.raw, sizeof(s->st.raw), "%s", raw);
    s->st.seq++;
    if (ph == ZW_SP_SENT || ph == ZW_SP_FAILED || ph == ZW_SP_UNKNOWN) s->finished = true;
    pthread_mutex_unlock(&s->mu);
    gui_window_wake(s->win);
}

static void set_keyed(struct zw_sender *s, bool keyed)
{
    pthread_mutex_lock(&s->mu);
    s->st.keyed = keyed;
    pthread_mutex_unlock(&s->mu);
}

/* The node proved nothing was sent. */
static void fail(struct zw_sender *s, const char *text)
{
    zw_log("send: not sent; the page explains it");
    publish(s, ZW_SP_FAILED, NULL, NULL, text, text);
}

/* The payment may have been sent: the page must not offer it again. */
static void unknown(struct zw_sender *s, const char *txid, const char *text, const char *raw)
{
    zw_log("send: outcome unknown; the wallet will not send it again");
    publish(s, ZW_SP_UNKNOWN, NULL, txid, text, raw ? raw : text);
}

/* ---- the answer to z_sendmany ---- */

enum answer { A_DONE, A_POLL, A_REPEAT };

static enum answer on_z23_state(struct zw_sender *s, const struct json_value *res)
{
    struct zw_verdict v;
    zw_flow_z23_state(res, &v);
    switch (v.state) {
    case ZW_FLOW_SENT:
        zw_log("send: the node committed the transaction");
        publish(s, ZW_SP_SENT, NULL, v.txid, "", NULL);
        return A_DONE;
    case ZW_FLOW_SENDING:
        publish(s, ZW_SP_PROGRESS, NULL, NULL, ZW_TXT_SENDING, NULL);
        return A_REPEAT;
    case ZW_FLOW_FAILED: fail(s, v.text); return A_DONE;
    default: unknown(s, v.txid, v.text, NULL); return A_DONE;
    }
}

static enum answer on_answer(struct zw_sender *s, const struct json_value *res, char *opid, size_t cap)
{
    if (res->type == JSON_STR) {
        const char *v = json_get_str(res);
        if (zw_txid_ok(v)) { /* a node that sends synchronously and returns the txid */
            zw_log("send: the node returned the transaction");
            publish(s, ZW_SP_SENT, NULL, v, "", NULL);
            return A_DONE;
        }
        if (zw_opid_ok(v)) {
            snprintf(opid, cap, "%s", v);
            zw_log("send: submitted; polling the operation");
            publish(s, ZW_SP_PROGRESS, v, NULL, ZW_TXT_SENDING, NULL);
            return A_POLL;
        }
    }
    if (res->type == JSON_OBJ && json_get(res, "state")) return on_z23_state(s, res);
    /* Neither a txid, an operation id nor a send state: the node may already
     * have queued it, so this is an unknown outcome, never "try again". */
    unknown(s, NULL, zw_flow_not_understood_text(), NULL);
    return A_DONE;
}

/* One failed call: true to call again (after the delay it waited). */
static bool on_error(struct zw_sender *s, enum zw_err err, const struct zw_rpc_error *e, bool *keyed, int attempts)
{
    char msg[256], text[400];
    switch (zw_flow_classify(err, e, *keyed, attempts == 1, msg, sizeof(msg))) {
    case ZW_CALL_DEFINITIVE:
        if (attempts > 1) { /* the refusal says nothing about the earlier, unanswered call */
            zw_flow_retry_refused(msg, text, sizeof(text));
            unknown(s, NULL, text, msg);
        } else {
            fail(s, msg);
        }
        return false;
    case ZW_CALL_KEY_UNSUPPORTED: /* first call only (zw_flow_classify) */
        zw_log("send: the node does not take a send key; sending without one");
        *keyed = false;
        set_keyed(s, false);
        return true;
    default:
        break;
    }
    if (!*keyed) { unknown(s, NULL, zw_flow_old_node_text(), NULL); return false; }
    if (attempts >= ZW_SEND_MAX_ATTEMPTS) { unknown(s, NULL, zw_flow_gave_up_text(), NULL); return false; }
    zw_log("send: no answer from the node (attempt %d); asking again with the same key", attempts);
    publish(s, ZW_SP_PROGRESS, NULL, NULL, ZW_TXT_UNKNOWN, NULL);
    return wait_ms(s, zw_flow_retry_delay_ms(attempts, g_timing.retry_base_ms));
}

/* ---- operation status ---- */

static bool journal_of(struct zw_sender *s, const char *opid, struct zw_journal_entry *j)
{
    struct json_value r;
    struct zw_rpc_error e;
    json_init(&r);
    bool ok = zw_rpc_call(&s->rpc, "z_listsendjournal", "[]", &r, &e) == ZW_OK && zw_flow_journal_find(&r, opid, j);
    if (e.code == -32601) s->missing_status = "z_listsendjournal";
    json_free(&r);
    return ok;
}

static bool queue_of(struct zw_sender *s, const char *opid, struct zw_queue_entry *q)
{
    char p[160];
    struct json_value r;
    struct zw_rpc_error e;
    snprintf(p, sizeof(p), "[[\"%s\"]]", opid);
    json_init(&r);
    bool ok = zw_rpc_call(&s->rpc, "z_getoperationstatus", p, &r, &e) == ZW_OK && zw_flow_queue_find(&r, opid, q);
    if (e.code == -32601) s->missing_status = "z_getoperationstatus";
    json_free(&r);
    return ok;
}

static bool status_conflicts(const struct zw_queue_entry *q, const struct zw_journal_entry *j, struct zw_verdict *v)
{
    bool released = j->present && (!strcmp(j->state, "released") || !strcmp(j->state, "expired"));
    bool different = q->txid[0] && j->txid[0] && strcmp(q->txid, j->txid);
    if (different || (released && (q->txid[0] || j->txid[0]))) {
        if (!different) snprintf(v->txid, sizeof(v->txid), "%s", q->txid[0] ? q->txid : j->txid);
        snprintf(v->text, sizeof(v->text), "The node returned conflicting payment records. The outcome is unknown.");
        return true;
    }
    return false;
}

/* One read of the queue (and the journal when it decides): false when the
 * node could not be asked. check: the verdict of "Check again" on a stored
 * record, where a missing entry or row proves nothing. */
static bool status_of(struct zw_sender *s, const char *opid, bool keyed, bool unknown_before, bool check,
                      struct zw_verdict *v, bool *present)
{
    s->missing_status = NULL;
    s->conflicting_status = false;
    memset(v, 0, sizeof(*v));
    struct zw_queue_entry q;
    struct zw_journal_entry j = { .present = false };
    if (!queue_of(s, opid, &q)) return false;
    bool jk = false;
    if (zw_flow_needs_journal(keyed, &q, unknown_before)) {
        if (!journal_of(s, opid, &j)) {
            if (zw_txid_ok(q.txid)) snprintf(v->txid, sizeof(v->txid), "%s", q.txid);
            return false;
        }
        jk = true;
    }
    s->conflicting_status = status_conflicts(&q, &j, v);
    if (s->conflicting_status) return false;
    *present = q.present;
    if (check) zw_flow_resolve_check(&q, jk, &j, v);
    else zw_flow_resolve(keyed, &q, jk, &j, v);
    return true;
}

static const char k_lost_link[] =
    "Sending... the connection to the node was lost. The wallet keeps asking about this payment and will not send "
    "it again.";

static void missing_status_text(const char *method, char *out, size_t cap)
{
    snprintf(out, cap, "The node accepted the payment request. Its outcome is unknown because "
             "%s is unavailable (RPC -32601). The wallet will not send it again.", method);
}

static bool poll_unavailable(struct zw_sender *s, const struct zw_verdict *v)
{
    if (s->conflicting_status) {
        unknown(s, v->txid[0] ? v->txid : NULL, v->text, NULL);
        return false;
    }
    if (s->missing_status) {
        char reason[224];
        missing_status_text(s->missing_status, reason, sizeof(reason));
        unknown(s, v->txid[0] ? v->txid : NULL, reason, NULL);
        return false;
    }
    if (strcmp(s->st.text, k_lost_link)) publish(s, ZW_SP_PROGRESS, NULL, NULL, k_lost_link, NULL);
    return true;
}

/* One poll: true while the operation is still open. */
static bool poll_once(struct zw_sender *s, const char *opid, bool keyed, bool *was_unknown, int *missed)
{
    struct zw_verdict v;
    bool present = false;
    if (!status_of(s, opid, keyed, *was_unknown, false, &v, &present)) return poll_unavailable(s, &v);
    if (present) *missed = 0;
    else if (!keyed && ++*missed < 2) return true; /* an older node: two misses in a row */
    /* SENDING, and UNKNOWN of a keyed send (its journal can still decide), poll on. */
    if (v.state == ZW_FLOW_SENDING || (v.state == ZW_FLOW_UNKNOWN && keyed)) {
        *was_unknown = v.state == ZW_FLOW_UNKNOWN;
        if (strcmp(v.text, s->st.text)) publish(s, ZW_SP_PROGRESS, NULL, v.txid[0] ? v.txid : NULL, v.text, NULL);
        return true;
    }
    if (v.state == ZW_FLOW_SENT) {
        zw_log("send: the operation finished and the transaction was sent");
        publish(s, ZW_SP_SENT, NULL, v.txid, "", NULL);
    } else if (v.state == ZW_FLOW_FAILED || v.state == ZW_FLOW_EXPIRED) {
        fail(s, v.text);
    } else {
        unknown(s, v.txid, v.text, NULL);
    }
    return false;
}

uint32_t zw_send_poll_delay_ms(int n, uint32_t poll_ms)
{
    if (n <= 0) return 0;
    uint32_t d = 250u << (n - 1 < 5 ? n - 1 : 5);
    return d < poll_ms ? d : poll_ms;
}

/* The first poll at once (a fast operation shows its result without a 5 s
 * wait), then backing off to beta13's quickUpdateSpeed; no time limit. */
static void poll_operation(struct zw_sender *s, const char *opid, bool keyed)
{
    bool was_unknown = false;
    int missed = 0;
    s->rpc.deadline_ms = 5000;
    for (int n = 0; wait_ms(s, zw_send_poll_delay_ms(n, g_timing.poll_ms)); n++)
        if (!poll_once(s, opid, keyed, &was_unknown, &missed)) return;
}

void zw_q_send_on_block(struct zw_worker *w, const struct zw_model *m)
{
    if (m->conn != ZW_CONN_ONLINE) return;
    zw_worker_enqueue(w, ZW_Q_WALLET, m->generation);
    zw_worker_enqueue(w, ZW_Q_BALANCES, m->generation);
}

static void *sender_main(void *arg)
{
    struct zw_sender *s = arg;
    bool keyed = true;
    char opid[128] = "";
    for (int attempts = 1; !stopping(s); attempts++) {
        struct json_value res;
        struct zw_rpc_error e;
        json_init(&res);
        s->rpc.deadline_ms = s->z23 ? g_timing.z23_deadline_ms : g_timing.legacy_deadline_ms;
        enum zw_err err = zw_rpc_call(&s->rpc, "z_sendmany", keyed ? s->keyed : s->plain, &res, &e);
        if (err != ZW_OK) {
            json_free(&res);
            if (!on_error(s, err, &e, &keyed, attempts)) break;
            continue;
        }
        enum answer a = on_answer(s, &res, opid, sizeof(opid));
        json_free(&res);
        if (a == A_POLL) poll_operation(s, opid, keyed);
        if (a != A_REPEAT) break;
        /* in_progress: the node is still on it; the same key reads its result */
        if (attempts >= ZW_SEND_MAX_ATTEMPTS) { unknown(s, NULL, zw_flow_still_working_text(), NULL); break; }
        if (!wait_ms(s, zw_flow_retry_delay_ms(attempts, g_timing.retry_base_ms))) break;
    }
    return NULL;
}

/* ---- "Check again": status reads only ---- */

static const char *str_of(const struct json_value *o, const char *k)
{
    const struct json_value *v = json_get(o, k);
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

/* The node's own word that the transaction left the wallet: in a block
 * (gettransaction confirmations >= 1 with its block hash) or in the mempool
 * (getrawmempool lists it). A built transaction the wallet merely holds
 * (confirmations 0, not in the mempool) may still expire unsent. */
static bool in_block(struct zw_sender *s, const char *txid)
{
    char p[100];
    struct json_value r;
    struct zw_rpc_error e;
    snprintf(p, sizeof(p), "[\"%s\"]", txid);
    json_init(&r);
    bool ok = zw_rpc_call(&s->rpc, "gettransaction", p, &r, &e) == ZW_OK && r.type == JSON_OBJ;
    const struct json_value *c = ok ? json_get(&r, "confirmations") : NULL;
    const char *t = ok ? str_of(&r, "txid") : NULL, *bh = ok ? str_of(&r, "blockhash") : NULL;
    ok = t && !strcmp(t, txid) && c && c->type == JSON_INT && c->val.i >= 1 && bh && zw_txid_ok(bh);
    json_free(&r);
    return ok;
}

static bool in_mempool(struct zw_sender *s, const char *txid)
{
    struct json_value r;
    struct zw_rpc_error e;
    bool found = false;
    json_init(&r);
    if (zw_rpc_call(&s->rpc, "getrawmempool", "[]", &r, &e) == ZW_OK && r.type == JSON_ARR)
        for (size_t i = 0, n = json_size(&r); i < n && !found; i++) {
            const struct json_value *it = json_at(&r, i);
            found = it && it->type == JSON_STR && !strcmp(json_get_str(it), txid);
        }
    json_free(&r);
    return found;
}

static bool left_the_wallet(struct zw_sender *s, const char *txid)
{
    return zw_txid_ok(txid) && !stopping(s) && (in_block(s, txid) || in_mempool(s, txid));
}

/* The operation's own status: true when it decided the payment. */
static bool check_operation(struct zw_sender *s, char *txid, size_t cap)
{
    const struct zw_pending *p = &s->pend;
    struct zw_verdict v;
    bool present = false;
    if (!zw_opid_ok(p->opid)) return false;
    if (!status_of(s, p->opid, p->keyed, true, true, &v, &present)) {
        if (s->conflicting_status) {
            unknown(s, !p->txid[0] && v.txid[0] ? v.txid : NULL, v.text, NULL);
            return true;
        }
        if (zw_txid_ok(v.txid)) snprintf(txid, cap, "%s", v.txid);
        return false;
    }

    if ((v.state == ZW_FLOW_FAILED || v.state == ZW_FLOW_EXPIRED) &&
        !zw_txid_ok(p->txid) && !zw_txid_ok(v.txid)) {
        fail(s, v.text);
        return true;
    }
    if (zw_txid_ok(v.txid)) snprintf(txid, cap, "%s", v.txid);
    return false;
}

static void *check_main(void *arg)
{
    struct zw_sender *s = arg;
    char txid[80] = "";
    s->rpc.deadline_ms = 10000;
    if (check_operation(s, txid, sizeof(txid))) return NULL;
    if (txid[0] && zw_txid_ok(s->pend.txid) && strcmp(s->pend.txid, txid)) {
        unknown(s, NULL, "The node reports a different transaction ID for this operation. Its outcome is unknown.", NULL);
        return NULL;
    }
    if (!txid[0] && zw_txid_ok(s->pend.txid)) snprintf(txid, sizeof(txid), "%s", s->pend.txid);
    if (left_the_wallet(s, txid)) { publish(s, ZW_SP_SENT, NULL, txid, "", NULL); return NULL; }
    if (s->missing_status) {
        char reason[224];
        missing_status_text(s->missing_status, reason, sizeof(reason));
        unknown(s, txid[0] ? txid : NULL, reason, NULL);
        return NULL;
    }
    publish(s, ZW_SP_UNKNOWN, NULL, txid[0] ? txid : NULL,
            "The node has not confirmed this operation or a matching transaction in a block or the mempool. "
            "It may still have been sent.", NULL);
    return NULL;
}

/* ---- lifecycle ---- */

static struct zw_sender *sender_new(struct gui_window *win, const struct zw_options *o, const struct zw_model *m)
{
    struct zw_sender *s = zcl_calloc(1, sizeof(*s), "zw_sender");
    if (!s) return NULL;
    s->opt = *o;
    s->opt.public_testnet = zw_public_testnet(o);
    s->opt.profile = m->profile == ZW_PROFILE_ZCLASSICD ? ZW_PROFILE_ZCLASSICD : ZW_PROFILE_Z23;
    if (m->requested == ZW_PROFILE_RELEASE2) s->opt.profile = ZW_PROFILE_RELEASE2;
    if (m->datadir[0]) snprintf(s->opt.datadir, sizeof(s->opt.datadir), "%s", m->datadir);
    if (m->port) s->opt.rpcport = m->port;
    s->z23 = s->opt.profile == ZW_PROFILE_Z23;
    s->cancel = zw_cancel_new();
    s->win = win;
    s->rpc.opt = &s->opt;
    s->rpc.cancel = s->cancel;
    s->st.phase = ZW_SP_SUBMITTING;
    s->st.keyed = true;
    return s;
}

static void sender_drop(struct zw_sender *s)
{
    zw_cancel_free(s->cancel);
    free(s->keyed);
    free(s->plain);
    memset(&s->pend, 0, sizeof(s->pend));
    free(s);
}

static struct zw_sender *sender_run(struct zw_sender *s, void *(*fn)(void *))
{
    pthread_mutex_init(&s->mu, NULL);
    if (pthread_create(&s->thread, NULL, fn, s) != 0) {
        zw_log("send: cannot start the send thread");
        pthread_mutex_destroy(&s->mu);
        sender_drop(s);
        return NULL;
    }
    s->started = true;
    return s;
}

struct zw_sender *zw_sender_start(struct gui_window *win, const struct zw_options *o, const struct zw_model *m,
                                  const char *params_keyed, const char *params_plain)
{
    struct zw_sender *s = sender_new(win, o, m);
    if (!s) return NULL;
    s->keyed = zcl_strdup(params_keyed, "zw_send_params");
    s->plain = zcl_strdup(params_plain, "zw_send_params");
    if (!s->keyed || !s->plain || !s->cancel) { sender_drop(s); return NULL; }
    s->rpc.may_send = s->rpc.send_flow = true;
    snprintf(s->st.text, sizeof(s->st.text), "%s", ZW_TXT_SENDING);
    return sender_run(s, sender_main);
}

struct zw_sender *zw_sender_check(struct gui_window *win, const struct zw_options *o, const struct zw_model *m,
                                  const struct zw_pending *p)
{
    struct zw_sender *s = sender_new(win, o, m);
    if (!s) return NULL;
    if (!s->cancel) { sender_drop(s); return NULL; }
    s->pend = *p;
    s->rpc.may_send = false; /* a check never sends */
    s->rpc.send_flow = true; /* but reads the send's status, journal and the mempool */
    s->st.keyed = p->keyed;
    snprintf(s->st.text, sizeof(s->st.text), "Checking what happened to this payment...");
    return sender_run(s, check_main);
}

bool zw_sender_poll(struct zw_sender *s, struct zw_send_status *out)
{
    pthread_mutex_lock(&s->mu);
    bool changed = s->st.seq != s->read_seq;
    *out = s->st;
    s->read_seq = s->st.seq;
    pthread_mutex_unlock(&s->mu);
    return changed;
}

bool zw_sender_finished(struct zw_sender *s)
{
    pthread_mutex_lock(&s->mu);
    bool f = s->finished;
    pthread_mutex_unlock(&s->mu);
    return f;
}

void zw_sender_free(struct zw_sender *s)
{
    if (!s) return;
    pthread_mutex_lock(&s->mu);
    s->stop = true;
    pthread_mutex_unlock(&s->mu);
    zw_cancel_fire(s->cancel); /* a request in flight ends within one wait slice */
    pthread_join(s->thread, NULL);
    pthread_mutex_destroy(&s->mu);
    zw_endpoint_wipe(&s->rpc.ep);
    sender_drop(s);
}
