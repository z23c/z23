/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Activity screen's node queries. Against zclassicd exactly what
 * beta13's rpc.cpp asks, plus paging: listtransactions ["*", count, skip],
 * z_listaddresses, z_listreceivedbyaddress [z, 0] and gettransaction, merged
 * with the read-only sent-z store. Against Z23: wallethistory pages (and one
 * detail call for each memo). Reads only; every reply is untrusted: each
 * count, index, length and string that comes from a reply is checked before
 * use (a page larger than asked is refused, ids and cursors are charset
 * checked before they reach a request). The worker runs one job at a time: a
 * job stops early (partial or cut) before the UI watchdog could mistake it
 * for a stuck node, and the next job resumes from what this one learned. */
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base/safe_alloc.h"
#include "base/hex.h"
#include "zw.h"
#include "zw_send.h"

#define RPC_METHOD_NOT_FOUND (-32601)
#define JOB_BUDGET_MS 3500u    /* well under the 6 s watchdog */
#define TX_LOOKUPS_PER_JOB 150 /* uncached gettransaction calls in one phase of a job */
#define STALE_MS 60000u
#define INFLIGHT_MS 10000u
#define Z23_PAGE 16            /* wallethistory's maximum limit */
#define Z23_DETAILS_PER_JOB 40
#define STORE_MAX (4u << 20)
#define CURSOR_MAX 96

static atomic_size_t g_want = ZW_ACT_GROW;
static atomic_uint_fast64_t g_known_fp;
static atomic_uint_fast64_t g_stamp = 1; /* bumped when a fresh look at the node is wanted */
static atomic_int g_lookups = TX_LOOKUPS_PER_JOB;
static atomic_uint_fast32_t g_job_ms = JOB_BUDGET_MS;
static atomic_bool g_force;
static int64_t g_tip = -1;       /* UI thread only below */
static uint64_t g_enq_ms, g_last_ms;
static size_t g_want_sent;
static bool g_inflight;
static uint32_t g_generation;

/* ---- UI side: when to ask ---- */

void zw_q_activity_force(void)
{
    atomic_store(&g_force, true);
    atomic_fetch_add(&g_stamp, 1);
}

void zw_q_activity_done(uint32_t generation)
{
    if (g_generation == generation) g_inflight = false;
}

/* The most rows the next job may load (the poll sets it; tests set it directly). */
void zw_q_activity_want(size_t n) { atomic_store(&g_want, n); }

/* A job that ran out of time loaded fewer rows than asked: ask for what it
 * got, so the next scroll near the end asks for a page more and goes on. */
void zw_q_activity_sync_want(size_t n) { g_want_sent = n; }

/* Test hook: the lookups one phase may spend and the milliseconds one job may run. */
void zw_q_activity_limits(int lookups, uint32_t job_ms)
{
    atomic_store(&g_lookups, lookups);
    atomic_store(&g_job_ms, job_ms);
}

static bool history_refresh_due(const struct zw_model *m, uint64_t now)
{
    bool tip = m->have_chain && m->chain.blocks != g_tip;
    return atomic_load(&g_force) || !m->av.loaded || tip || now - g_last_ms >= STALE_MS;
}

/* Beta13 refreshes on a new block, on demand and on a timer; the fingerprint
 * (sent along) lets the worker answer "unchanged" without a single row. */
void zw_q_activity_poll(struct zw_worker *w, const struct zw_model *m)
{
    if (m->conn != ZW_CONN_ONLINE) return;
    uint64_t now = zw_monotonic_ms();
    size_t want = m->av.want ? m->av.want : ZW_ACT_GROW;
    if (g_inflight && g_generation == m->generation && now - g_enq_ms < INFLIGHT_MS) return;
    bool partial = m->act && m->act->partial;
    bool fresh = history_refresh_due(m, now);
    if (!(fresh || partial || want != g_want_sent)) return;
    if (fresh) atomic_fetch_add(&g_stamp, 1); /* shallow transactions are looked up anew */
    zw_q_activity_want(want);
    atomic_store(&g_known_fp, m->act ? m->act->fp : 0u);
    atomic_store(&g_force, false);
    g_want_sent = want;
    g_tip = m->chain.blocks;
    g_enq_ms = g_last_ms = now;
    g_generation = m->generation;
    g_inflight = true;
    zw_worker_enqueue(w, ZW_Q_ACTIVITY, m->generation);
}

/* ---- reply helpers ---- */

static const char *jstr(const struct json_value *o, const char *k)
{
    const struct json_value *v = json_get(o, k);
    return v && v->type == JSON_STR && v->val.s ? v->val.s : "";
}

static bool flag(const struct json_value *o, const char *k)
{
    const struct json_value *v = json_get(o, k);
    return v && v->type == JSON_BOOL && v->val.b;
}

/* beta13 confirmationsOf: the node's -1 (neither in a block nor the mempool) is 0. */
static int64_t confs_of(const struct json_value *o)
{
    int64_t c = zw_geti(o, "confirmations", 0);
    return c < 0 ? 0 : c;
}

static bool all_chars(const char *s, bool (*ok)(char))
{
    for (; *s; s++)
        if (!ok(*s)) return false;
    return true;
}

static bool is_hex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

static bool is_alnum(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

/* A txid is 64 hex characters: nothing else is ever pasted into a request. */
static bool txid_ok(const char *s) { return strlen(s) == 64 && all_chars(s, is_hex); }

/* A z-address (bech32 or base58) is letters and digits, and fits the row. */
static bool zaddr_ok(const char *s) { return s[0] && strlen(s) < ZW_ACT_ADDR && all_chars(s, is_alnum); }

/* Copies node text into a fixed field, cut at a character boundary. */
static void cpy(char *dst, size_t cap, const char *src)
{
    snprintf(dst, cap, "%s", src);
    size_t n = strlen(dst);
    while (n && !gui_utf8_valid(dst, n)) dst[--n] = 0;
}

static enum zw_err bad(struct zw_result *out, const char *what)
{
    snprintf(out->rpc.message, sizeof(out->rpc.message), "%s", what);
    return ZW_ERR_BAD_REPLY;
}

static enum zw_err call_arr(struct zw_rpc *r, const char *method, const char *params, struct json_value *v,
                            struct zw_result *out)
{
    json_init(v);
    enum zw_err e = zw_rpc_call(r, method, params, v, &out->rpc);
    if (e == ZW_OK && v->type != JSON_ARR) {
        json_free(v);
        json_init(v);
        return bad(out, method);
    }
    return e;
}

/* One job: the connection, where its result goes and what it may still spend. */
struct job { struct zw_rpc *r; struct zw_result *out; uint64_t t0; int budget; bool exporting; };

static bool time_up(const struct job *j)
{
    return zw_monotonic_ms() - j->t0 >= (j->exporting ? 60000u : atomic_load(&g_job_ms));
}

static int lookup_budget(const struct job *j)
{
    return j->exporting ? (int)ZW_ACT_MAX : atomic_load(&g_lookups);
}

static uint64_t history_stamp(const struct job *j)
{
    return j->exporting ? 1 : atomic_load(&g_stamp);
}

/* Who answers: a cache entry made against another node, profile or network is not ours. */
static uint32_t ep_ident(const struct zw_rpc *r)
{
    return ((uint32_t)r->ep.port << 8) ^ ((uint32_t)r->ep.profile << 2) ^ (r->ep.testnet ? 1u : 0u) ^
           (r->ep.regtest ? 2u : 0u);
}

/* ---- legacy: listtransactions ---- */

static void classify(struct zw_tx *t, const char *cat)
{
    snprintf(t->cat, sizeof(t->cat), "%s", cat);
    if (strstr(cat, "send") || strstr(cat, "sent")) t->kind = ZW_TX_SENT;
    else if (strstr(cat, "receive")) t->kind = ZW_TX_RECEIVED;
    else if (strstr(cat, "immature")) t->kind = ZW_TX_MATURING;
    else if (strstr(cat, "generate")) t->kind = ZW_TX_MINED;
    else t->kind = ZW_TX_OTHER;
}

static bool parse_listed(const struct json_value *e, struct zw_tx *t)
{
    if (e->type != JSON_OBJ || !txid_ok(jstr(e, "txid"))) return false;
    int64_t amount = 0, fee = 0;
    if (!zw_act_signed_amount(json_get(e, "amount"), &amount)) return false;
    const struct json_value *f = json_get(e, "fee");
    if (f && !json_is_null(f) && !zw_act_signed_amount(f, &fee)) return false;
    memset(t, 0, sizeof(*t));
    classify(t, jstr(e, "category"));
    snprintf(t->txid, sizeof(t->txid), "%s", jstr(e, "txid"));
    cpy(t->addr, sizeof(t->addr), jstr(e, "address")); /* null or missing: shielded */
    t->time = zw_geti(e, "time", 0);
    t->zat = amount + fee;
    t->confs = confs_of(e);
    t->expired = !strcmp(jstr(e, "status"), "expired");
    return true;
}

/* The rows listtransactions gave, newest first, each with the position it has
 * counting back from the latest ("skip"): what the next job can resume from. */
struct hist { struct zw_tx *rows; uint32_t *pos; char *boundary; size_t n, cap, raw; bool end; uint64_t stamp; };
struct zw_history_cache {
    struct hist history;
    struct tx_info *facts;
    struct native_history *native;
    struct shielded_sweep *sweep;
    uint32_t endpoint, generation;
    char datadir[ZW_PATH];
};

static void hist_free(struct hist *h)
{
    free(h->rows);
    free(h->pos);
    free(h->boundary);
    memset(h, 0, sizeof(*h));
}

static bool hist_reserve(struct hist *h, size_t need)
{
    if (need <= h->cap) return true;
    size_t cap = h->cap ? h->cap : 128;
    while (cap < need) cap *= 2;
    struct zw_tx *r = zcl_realloc(h->rows, cap * sizeof(*r), "zw_act_hist");
    if (!r) return false;
    h->rows = r;
    uint32_t *p = zcl_realloc(h->pos, cap * sizeof(*p), "zw_act_hist_pos");
    if (!p) return false;
    h->pos = p;
    h->cap = cap;
    return true;
}


/* Save the full raw boundary row, including vout and any fields the table filters.
 * listtransactions returns the requested slice oldest first. Its last entry on
 * the next page must be the same output that ended our accepted prefix. */
static char *boundary_row(const struct json_value *row)
{
    size_t len = json_write(row, NULL, 0);
    char *encoded = zcl_malloc(len + 1, "zw_activity_boundary");
    if (encoded) json_write(row, encoded, len + 1);
    return encoded;
}

static enum zw_err check_boundary(struct job *j, struct hist *h, const struct json_value *page)
{
    if (!h->raw) return ZW_OK;
    size_t n = json_size(page);
    char *last = n ? boundary_row(json_at(page, n - 1)) : NULL;
    if (n && !last) return ZW_ERR_NOMEM;
    bool matched = last && !strcmp(last, h->boundary);
    free(last);
    if (matched) return ZW_OK;
    hist_free(h);
    return bad(j->out, "Wallet history changed while reading pages. Refreshing the list");
}

/* Append new rows in newest-first order. Save the raw boundary before changing
 * the prefix, so allocation failure leaves the preceding page available. */
static enum zw_err append_page(struct hist *h, const struct json_value *page, size_t n)
{
    if (!n) return ZW_OK;
    if (!hist_reserve(h, h->n + n)) return ZW_ERR_NOMEM;
    char *boundary = boundary_row(json_at(page, 0));
    if (!boundary) return ZW_ERR_NOMEM;
    for (size_t i = n; i-- > 0;) {
        if (!parse_listed(json_at(page, i), &h->rows[h->n])) continue;
        h->pos[h->n++] = (uint32_t)(h->raw + n - 1 - i);
    }
    free(h->boundary);
    h->boundary = boundary;
    h->raw += n;
    return ZW_OK;
}

/* Ask for up to take new rows and overlap the preceding raw row in the same
 * RPC so an insertion between requests cannot silently move the offset. */
static enum zw_err fetch_page(struct job *j, struct hist *h, size_t take)
{
    size_t overlap = h->raw ? 1 : 0;
    char params[64];
    snprintf(params, sizeof(params), "[\"*\",%zu,%zu]", take + overlap, h->raw - overlap);
    struct json_value v;
    enum zw_err e = call_arr(j->r, "listtransactions", params, &v, j->out);
    size_t n = json_size(&v);
    if (e == ZW_OK && n > take + overlap) e = bad(j->out, "listtransactions page too large");
    if (e == ZW_OK) e = check_boundary(j, h, &v);
    size_t previous = h->n;
    if (e == ZW_OK) e = append_page(h, &v, n - overlap);
    if (e == ZW_OK && j->exporting && h->n - previous != n - overlap) e = bad(j->out, "Invalid transaction history row");
    if (e == ZW_OK) h->end = n < take + overlap;
    json_free(&v);
    return e;
}

/* Resume at the raw RPC offset, including filtered entries, within one refresh.
 * Each job gets at least one new page even when its time budget is exhausted. */
static enum zw_err list_rows(struct job *j, size_t want, struct hist *h, bool *cut)
{
    while (!h->end && h->raw < want) {
        size_t left = want - h->raw;
        size_t take = left < ZW_ACT_PAGE ? left : ZW_ACT_PAGE;
        enum zw_err e = fetch_page(j, h, take);
        if (e != ZW_OK) return e;
        if (time_up(j) && !h->end && h->raw < want) { *cut = true; break; }
    }
    if (!h->end && h->raw == want) return fetch_page(j, h, 1);
    return ZW_OK;
}

/* The listed rows into act; returns the oldest time among them. */
static int64_t hist_to_act(const struct hist *h, size_t want, struct zw_activity *act, bool *nomem)
{
    int64_t oldest = INT64_MAX;
    for (size_t i = 0; i < h->n && h->pos[i] < want; i++) {
        if (h->rows[i].time > 0 && h->rows[i].time < oldest) oldest = h->rows[i].time;
        if (!zw_activity_push(act, &h->rows[i], "")) { *nomem = true; break; }
    }
    return oldest;
}

static enum zw_err list_phase(struct job *j, size_t want, struct zw_activity *act, int64_t *oldest)
{
    struct hist *h = &j->r->history_cache->history;
    uint64_t stamp = history_stamp(j);
    if (h->stamp != stamp) {
        hist_free(h);
        h->stamp = stamp;
    }
    bool cut = false, nomem = false;
    enum zw_err e = list_rows(j, want, h, &cut);
    if (e != ZW_OK) return e;
    *oldest = hist_to_act(h, want, act, &nomem);
    act->scanned = h->raw < want ? h->raw : want;
    act->more = !h->end || h->raw > want;
    act->cut = cut;
    return nomem ? ZW_ERR_NOMEM : ZW_OK;
}

/* ---- gettransaction facts for this wallet and refresh ---- */

struct tx_info { char txid[ZW_TXID_MAX]; int64_t time, confs; uint64_t stamp; bool used, expired, unknown; };
#define CACHE_SLOTS 32768u
#define FACT_SLOTS (2u * CACHE_SLOTS)
static_assert(FACT_SLOTS > 2u * ZW_ACT_MAX); /* shielded receives and legacy sent-store entries */


static uint32_t txid_hash(uint32_t ident, const char *txid)
{
    uint32_t h = 2166136261u ^ ident;
    for (const char *c = txid; *c; c++) h = (h ^ (unsigned char)*c) * 16777619u;
    return h;
}

static struct tx_info *cache_slot(struct zw_history_cache *cache, uint64_t stamp, const char *txid)
{
    if (!cache->facts) {
        cache->facts = zcl_calloc(FACT_SLOTS, sizeof(*cache->facts), "zw_act_cache");
        if (!cache->facts) return NULL;
    }
    uint32_t h = txid_hash(0, txid);
    for (uint32_t i = 0; i < FACT_SLOTS; i++) {
        struct tx_info *s = &cache->facts[(h + i) % FACT_SLOTS];
        if (!s->used || s->stamp != stamp || !strcmp(s->txid, txid)) return s;
    }
    return NULL;
}

/* gettransaction: time (else blocktime), confirmations, expired. */
static enum zw_err lookup_tx(struct job *j, const char *txid, uint64_t stamp, struct tx_info *info)
{
    char params[ZW_TXID_MAX + 8];
    snprintf(params, sizeof(params), "[\"%s\"]", txid);
    struct json_value v;
    json_init(&v);
    enum zw_err e = zw_rpc_call(j->r, "gettransaction", params, &v, &j->out->rpc);
    if (e == ZW_OK && v.type != JSON_OBJ) e = bad(j->out, "gettransaction");
    if (e == ZW_OK) {
        info->time = zw_geti(&v, "time", zw_geti(&v, "blocktime", 0));
        info->confs = confs_of(&v);
        info->expired = !strcmp(jstr(&v, "status"), "expired");
        info->unknown = false;
    } else if (!j->exporting && e == ZW_ERR_RPC && j->out->rpc.code == -5 &&
               !strcmp(j->out->rpc.message, "Invalid or non-wallet transaction id")) {
        info->unknown = true;
        j->out->rpc = (struct zw_rpc_error){0};
        e = ZW_OK;
    }
    if (e == ZW_OK) {
        snprintf(info->txid, sizeof(info->txid), "%s", txid);
        info->stamp = stamp;
        info->used = true;
    }
    json_free(&v);
    return e;
}

/* The cached or freshly looked up facts of one txid; j->budget counts lookups
 * left in this phase. NULL with *e == ZW_OK: out of budget or time (the row
 * waits for the next job, which finds everything this one cached). */
static const struct tx_info *tx_facts(struct job *j, const char *txid, bool *unknown,
                                      enum zw_err *e)
{
    uint64_t stamp = history_stamp(j);
    struct tx_info *c = cache_slot(j->r->history_cache, stamp, txid);
    if (!c) { *e = ZW_ERR_NOMEM; return NULL; }
    if (!c->used || c->stamp != stamp) {
        if (j->budget <= 0 || (j->budget < lookup_budget(j) && time_up(j))) return NULL;
        j->budget--;
        *e = lookup_tx(j, txid, stamp, c);
        if (*e != ZW_OK) return NULL;
    }
    *unknown = c->unknown;
    return c->unknown ? NULL : c;
}

/* ---- legacy: shielded receives ---- */

struct z_recv {
    char zaddr[ZW_ACT_ADDR], txid[ZW_TXID_MAX];
    int64_t zat, time, confs;
    uint32_t memo_off;
    bool memo_hex, known, expired;
};
struct z_list { struct z_recv *e; size_t n, cap; struct zw_activity memos; bool limited; };
struct shielded_sweep {
    struct z_list receives, previous;
    struct json_value addresses;
    size_t next, resolved;
    uint64_t stamp;
    bool done, missing, have_previous, previous_missing;
};

static void z_list_free(struct z_list *l)
{
    free(l->e);
    free(l->memos.pool);
}

static void sweep_free(struct shielded_sweep *s)
{
    if (!s) return;
    z_list_free(&s->receives);
    z_list_free(&s->previous);
    json_free(&s->addresses);
    free(s);
}

static bool z_add(struct z_list *l, const char *zaddr, const struct json_value *it, bool strict)
{
    if (it->type != JSON_OBJ || !txid_ok(jstr(it, "txid"))) return !strict;
    if (flag(it, "change")) return true; /* change is not a payment to you */
    int64_t zat = 0;
    if (!zw_act_signed_amount(json_get(it, "amount"), &zat)) return !strict;
    if (l->n >= ZW_ACT_MAX) { l->limited = true; return true; }
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        struct z_recv *ne = zcl_realloc(l->e, cap * sizeof(*ne), "zw_z_list");
        if (!ne) return false;
        l->e = ne;
        l->cap = cap;
    }
    struct z_recv *z = &l->e[l->n++];
    memset(z, 0, sizeof(*z));
    snprintf(z->zaddr, sizeof(z->zaddr), "%s", zaddr);
    snprintf(z->txid, sizeof(z->txid), "%s", jstr(it, "txid"));
    z->zat = zat;
    char text[ZW_ACT_MEMO_TEXT];
    if (zw_act_decode_memo(jstr(it, "memo"), text, sizeof(text), &z->memo_hex)) {
        z->memo_off = zw_activity_memo_add(&l->memos, text);
        if (!z->memo_off) return false;
    }
    return true;
}

static enum zw_err z_one(struct job *j, struct z_list *l, const char *zaddr)
{
    char params[ZW_ACT_ADDR + 16];
    snprintf(params, sizeof(params), "[\"%s\",0]", zaddr);
    struct json_value v;
    enum zw_err e = call_arr(j->r, "z_listreceivedbyaddress", params, &v, j->out);
    size_t start = l->n, pool_start = l->memos.pool_used;
    for (size_t k = 0; e == ZW_OK && k < json_size(&v); k++)
        if (!z_add(l, zaddr, json_at(&v, k), j->exporting)) e = ZW_ERR_NOMEM;
    if (e != ZW_OK) {
        l->n = start;
        l->memos.pool_used = pool_start;
    }
    json_free(&v);
    return e;
}

static enum zw_err sweep_start(struct job *j, struct shielded_sweep **slot)
{
    struct shielded_sweep *s = zcl_calloc(1, sizeof(*s), "zw_shielded_sweep");
    if (!s) return ZW_ERR_NOMEM;
    s->stamp = history_stamp(j);
    enum zw_err e = call_arr(j->r, "z_listaddresses", "[]", &s->addresses, j->out);
    if (e != ZW_OK) { sweep_free(s); return e; }
    if (*slot) {
        s->previous = (*slot)->receives;
        (*slot)->receives = (struct z_list){0};
        s->previous_missing = (*slot)->missing;
        s->have_previous = true;
        sweep_free(*slot);
    }
    *slot = s;
    return ZW_OK;
}

static enum zw_err z_collect(struct job *j, struct shielded_sweep *s)
{
    size_t n = json_size(&s->addresses);
    while (s->next < n) {
        const struct json_value *a = json_at(&s->addresses, s->next);
        if (a && a->type == JSON_STR && zaddr_ok(a->val.s)) {
            enum zw_err e = z_one(j, &s->receives, a->val.s);
            if (!j->exporting && e == ZW_ERR_RPC) s->missing = true;
            else if (e != ZW_OK) return e;
        } else if (j->exporting) return bad(j->out, "Invalid shielded address in wallet list");
        s->next++;
        if (time_up(j)) break;
    }
    s->done = s->next == n;
    return ZW_OK;
}

static enum zw_err resolve_receives(struct job *j, struct shielded_sweep *s)
{
    j->budget = lookup_budget(j);
    while (s->resolved < s->receives.n) {
        struct z_recv *z = &s->receives.e[s->resolved];
        bool unknown = false;
        enum zw_err e = ZW_OK;
        const struct tx_info *c = tx_facts(j, z->txid, &unknown, &e);
        if (e != ZW_OK || (!c && !unknown)) return e;
        if (c) {
            z->known = true;
            z->time = c->time;
            z->confs = c->confs;
            z->expired = c->expired;
        }
        s->resolved++;
    }
    return ZW_OK;
}

static enum zw_err shielded_rows(struct zw_activity *act, const struct z_list *l, size_t resolved, int64_t oldest)
{
    for (size_t i = 0; i < resolved; i++) {
        const struct z_recv *z = &l->e[i];
        if (!z->known || (act->more && z->time > 0 && z->time < oldest)) continue;
        struct zw_tx t = { .kind = ZW_TX_RECEIVED, .time = z->time, .zat = z->zat, .confs = z->confs,
                           .expired = z->expired, .memo_hex = z->memo_hex };
        snprintf(t.txid, sizeof(t.txid), "%s", z->txid);
        snprintf(t.addr, sizeof(t.addr), "%s", z->zaddr);
        if (!zw_activity_push(act, &t, zw_act_memo(&l->memos, &(struct zw_tx){ .memo_off = z->memo_off }))) return ZW_ERR_NOMEM;
    }
    return ZW_OK;
}

static bool sweep_complete(const struct shielded_sweep *s) { return s->done && s->resolved == s->receives.n; }

static enum zw_err z_rows(struct job *j, struct zw_activity *act, int64_t oldest)
{
    struct shielded_sweep **slot = &j->r->history_cache->sweep;
    bool refresh = *slot && sweep_complete(*slot) && (*slot)->stamp != history_stamp(j);
    enum zw_err e = !*slot || refresh ? sweep_start(j, slot) : ZW_OK;
    if (e != ZW_OK) return e;
    struct shielded_sweep *s = *slot;
    if (!s->done) e = z_collect(j, s);
    if (e == ZW_OK) e = resolve_receives(j, s);
    if (e != ZW_OK) return e;
    act->partial = !sweep_complete(s);
    if (act->partial && s->have_previous) {
        act->shielded_unavailable = s->previous_missing || s->previous.limited;
        return shielded_rows(act, &s->previous, s->previous.n, oldest);
    }
    act->shielded_unavailable = s->missing || s->receives.limited;
    return shielded_rows(act, &s->receives, s->resolved, oldest);
}

/* ---- legacy: the wallet's own sent-z store (read only) ---- */

static bool store_path(bool testnet, char *out, size_t cap)
{
    const char *name = testnet ? "testnet-senttxstore.dat" : "senttxstore.dat";
    const char *key, *suffix;
    /* A set but empty profile must never fall back to the real profile. */
#if defined(_WIN32)
    bool explicit_profile = _wgetenv(L"ZCLWALLET_PROFILE_DIR") != NULL;
#else
    bool explicit_profile = getenv("ZCLWALLET_PROFILE_DIR") != NULL;
#endif
    if (explicit_profile) {
        key = "ZCLWALLET_PROFILE_DIR";
        suffix = "/appdata";
    } else {
#if defined(_WIN32)
        key = "APPDATA";
        suffix = "/zcl-qt-wallet-org/zcl-qt-wallet";
#elif defined(__APPLE__)
        key = "HOME";
        suffix = "/Library/Application Support/zcl-qt-wallet-org/zcl-qt-wallet";
#else
        const char *xdg = getenv("XDG_DATA_HOME");
        bool xdg_set = xdg && *xdg;
        key = xdg_set ? "XDG_DATA_HOME" : "HOME";
        suffix = xdg_set ? "/zcl-qt-wallet-org/zcl-qt-wallet" : "/.local/share/zcl-qt-wallet-org/zcl-qt-wallet";
#endif
    }
    char base[ZW_PATH];
    if (!zw_env_utf8(key, base, sizeof(base))[0]) return false;
    int n = snprintf(out, cap, "%s%s/%s", base, suffix, name);
    return n > 0 && (size_t)n < cap;
}

static enum zw_err read_store(const char *path, char **buf, size_t *len)
{
    errno = 0;
    FILE *f = zw_fopen_read(path);
    if (!f) return errno == ENOENT ? ZW_OK : ZW_ERR_IO;
    *buf = zcl_malloc(STORE_MAX + 1, "zw_sentstore");
    if (!*buf) { fclose(f); return ZW_ERR_NOMEM; }
    *len = fread(*buf, 1, STORE_MAX + 1, f);
    bool ok = !ferror(f) && *len <= STORE_MAX;
    fclose(f);
    if (ok) (*buf)[*len] = 0;
    return ok ? ZW_OK : ZW_ERR_IO;
}

static bool sent_row(const struct json_value *e, struct zw_tx *t)
{
    memset(t, 0, sizeof(*t));
    t->kind = ZW_TX_SENT;
    snprintf(t->cat, sizeof(t->cat), "send");
    snprintf(t->txid, sizeof(t->txid), "%s", jstr(e, "txid"));
    cpy(t->addr, sizeof(t->addr), jstr(e, "address"));
    t->time = zw_geti(e, "datetime", 0);
    int64_t amount = 0, fee = 0;
    bool amount_ok = zw_act_signed_amount(json_get(e, "amount"), &amount);
    bool fee_ok = zw_act_signed_amount(json_get(e, "fee"), &fee);
    t->zat = amount + fee;
    t->from_known = true;
    t->from_shielded = jstr(e, "from")[0] == 'z';
    return amount_ok && fee_ok && strlen(jstr(e, "address")) < sizeof(t->addr);
}

/* One store entry: its facts from the node, then its row. */
static enum zw_err sent_one(struct job *j, struct zw_activity *act, const struct json_value *it)
{
    struct zw_tx t;
    enum zw_err e = ZW_OK;
    bool unknown = false;
    if (!it || it->type != JSON_OBJ || !txid_ok(jstr(it, "txid")))
        return j->exporting ? bad(j->out, "Invalid entry in local transaction history") : ZW_OK;
    if (!sent_row(it, &t) && j->exporting) return bad(j->out, "Invalid local payment amount or address");
    const struct tx_info *c = tx_facts(j, t.txid, &unknown, &e);
    if (!c) {
        if (e == ZW_OK && !unknown) act->partial = true;
        return e;
    }
    t.confs = c->confs;
    t.expired = c->expired;
    return zw_activity_push(act, &t, "") ? ZW_OK : ZW_ERR_NOMEM;
}

static enum zw_err sent_rows(struct job *j, struct zw_activity *act)
{
    char path[ZW_PATH], *text = NULL;
    size_t len = 0;
    if (!store_path(j->r->ep.testnet || j->r->ep.regtest, path, sizeof(path)))
        return j->exporting ? bad(j->out, "Local transaction history path unavailable") : ZW_OK;
    enum zw_err e = read_store(path, &text, &len);
    if (e != ZW_OK || !text) { free(text); return j->exporting ? e : ZW_OK; }
    struct json_value v = {0};
    j->budget = lookup_budget(j);
    if (!json_read(&v, text, len) || v.type != JSON_ARR || (j->exporting && json_size(&v) > ZW_ACT_MAX))
        e = j->exporting ? bad(j->out, "Invalid local transaction history") : ZW_OK;
    else for (size_t i = 0; e == ZW_OK && i < json_size(&v) && i < ZW_ACT_MAX; i++)
        e = sent_one(j, act, json_at(&v, i));
    json_free(&v);
    free(text);
    return e;
}

/* Re-read every offset against the original row. A replacement inside a
 * previously returned page leaves the overlap with its neighbour unchanged. */
static enum zw_err verify_legacy_pages(struct job *j)
{
    const struct hist *first = &j->r->history_cache->history;
    struct hist second = {0};
    enum zw_err e = ZW_OK;
    while (e == ZW_OK && !second.end) {
        size_t start = second.raw;
        second.n = 0; /* reuse one page of storage while retaining its raw boundary */
        if (time_up(j)) { e = bad(j->out, "Timed out verifying transaction history"); break; }
        e = fetch_page(j, &second, ZW_ACT_PAGE);
        if (e == ZW_OK && (second.raw > first->n ||
            (second.n && memcmp(second.rows, first->rows + start, second.n * sizeof(*first->rows)))))
            e = bad(j->out, "Wallet history changed while exporting");
    }
    if (e == ZW_OK && second.raw != first->n) e = bad(j->out, "Wallet history changed while exporting");
    hist_free(&second);
    return e;
}

static enum zw_err legacy_history(struct job *j, struct zw_activity *act)
{
    size_t want = j->exporting ? ZW_ACT_MAX : atomic_load(&g_want);
    want = want < ZW_ACT_PAGE ? ZW_ACT_PAGE : want > ZW_ACT_MAX ? ZW_ACT_MAX : want;
    int64_t oldest = INT64_MAX;
    enum zw_err e = list_phase(j, want, act, &oldest);
    if (e == ZW_OK) e = z_rows(j, act, oldest);
    if (e == ZW_OK && j->r->ep.profile == ZW_PROFILE_ZCLASSICD) e = sent_rows(j, act);
    if (e == ZW_OK && j->exporting && !act->more && !act->cut) e = verify_legacy_pages(j);
    return e;
}

/* ---- Z23: wallethistory ---- */

static void z23_row(const struct json_value *e, struct zw_tx *t)
{
    memset(t, 0, sizeof(*t));
    const char *dir = jstr(e, "direction");
    if (!strcmp(dir, "received")) t->kind = ZW_TX_RECEIVED;
    else if (!strcmp(dir, "sent") || !strcmp(dir, "internal")) t->kind = ZW_TX_SENT;
    else { t->kind = ZW_TX_OTHER; snprintf(t->cat, sizeof(t->cat), "%.11s", dir[0] ? dir : "unknown"); }
    snprintf(t->txid, sizeof(t->txid), "%s", jstr(e, "txid"));
    t->time = zw_geti(e, "time", 0);
    t->zat = zw_geti(e, "net_zat", 0);
    t->confs = confs_of(e);
    const struct json_value *fs = json_get(e, "fully_shielded");
    t->privacy_unknown = !fs || fs->type != JSON_BOOL;
    t->public_hint = !t->privacy_unknown && !fs->val.b;
}

struct native_history {
    struct zw_activity page;
    bool *needs_detail;
    uint32_t index[CACHE_SLOTS]; /* row index + 1, zero denotes an unused slot */
    char cursor[CURSOR_MAX];
    uint64_t stamp;
    size_t detail;
    bool started, end;
};

static void native_free(struct native_history *h)
{
    if (!h) return;
    free(h->page.rows);
    free(h->page.pool);
    free(h->needs_detail);
    free(h);
}

/* The native controller writes either UTF-8 text or an even-length hex memo. */
static bool valid_memo_field(const struct json_value *field, bool hex)
{
    if (!field) return true;
    if (field->type != JSON_STR || !field->val.s) return false;
    size_t n = strlen(field->val.s);
    if (!hex) return n <= ZW_MEMO_MAX && gui_utf8_valid(field->val.s, n);
    return n <= 2 * ZW_MEMO_MAX && n % 2 == 0 && all_chars(field->val.s, is_hex);
}

static enum zw_err read_detail(struct zw_activity *page, struct zw_tx *row,
                               const struct json_value *entry, struct zw_result *out)
{
    if (!entry || entry->type != JSON_OBJ || strcmp(jstr(entry, "txid"), row->txid))
        return bad(out, "wallethistory detail transaction mismatch");
    const struct json_value *text = json_get(entry, "memo"), *hex = json_get(entry, "memo_hex");
    if ((text && hex) || !valid_memo_field(text, false) || !valid_memo_field(hex, true))
        return bad(out, "wallethistory invalid memo");
    const char *addr = jstr(entry, "address");
    if (strlen(addr) >= sizeof(row->addr)) return bad(out, "wallethistory invalid address");
    cpy(row->addr, sizeof(row->addr), addr);
    const char *memo = text ? text->val.s : hex ? hex->val.s : "";
    row->memo_hex = hex != NULL;
    row->memo_off = memo[0] ? zw_activity_memo_add(page, memo) : 0;
    return memo[0] && !row->memo_off ? ZW_ERR_NOMEM : ZW_OK;
}

/* wallethistory [1, "", txid]: the detail entry carries the memo and the address. */
static enum zw_err z23_detail(struct job *j, struct zw_activity *page, size_t index)
{
    struct zw_tx *row = &page->rows[index];
    char params[ZW_TXID_MAX + 16];
    snprintf(params, sizeof(params), "[1,\"\",\"%s\"]", row->txid);
    struct json_value v;
    json_init(&v);
    enum zw_err e = zw_rpc_call(j->r, "wallethistory", params, &v, &j->out->rpc);
    if (e == ZW_OK) e = read_detail(page, row, json_get(&v, "entry"), j->out);
    else if (e == ZW_ERR_RPC && j->out->rpc.code == RPC_METHOD_NOT_FOUND)
        e = bad(j->out, "wallethistory detail unavailable");
    json_free(&v);
    return e;
}

static enum zw_err z23_attach_memos(struct job *j, struct native_history *h)
{
    int limit = j->exporting ? (int)ZW_ACT_MAX : Z23_DETAILS_PER_JOB;
    int budget = limit;
    while (h->detail < h->page.n) {
        if (h->needs_detail[h->detail]) {
            if (budget == 0 || (budget < limit && time_up(j))) break;
            enum zw_err e = z23_detail(j, &h->page, h->detail);
            if (e != ZW_OK) return e;
            budget--;
        }
        h->detail++;
    }
    return ZW_OK;
}

/* The rows of one wallethistory page into act. A page never holds more than
 * the limit asked for, and has_memo (cap entries) is never written past its end. */
static bool native_id_new(struct native_history *h, const char *id)
{
    static_assert(CACHE_SLOTS > ZW_ACT_MAX);
    uint32_t i = txid_hash(0, id) % CACHE_SLOTS;
    while (h->index[i]) {
        if (!strcmp(h->page.rows[h->index[i] - 1].txid, id)) return false;
        i = (i + 1) % CACHE_SLOTS;
    }
    h->index[i] = (uint32_t)h->page.n + 1;
    return true;
}

static bool int_in_range(const struct json_value *v, int64_t min, int64_t max)
{
    return v && v->type == JSON_INT && v->val.i >= min && v->val.i <= max;
}

static bool native_row_valid(const struct json_value *entry)
{
    uint8_t bytes[32];
    const struct json_value *amount = json_get(entry, "net_zat"), *memo = json_get(entry, "memo_present");
    return zcl_hex_decode_lower(jstr(entry, "txid"), bytes, sizeof(bytes)) &&
           int_in_range(amount, -ZW_MAX_MONEY, ZW_MAX_MONEY) &&
           memo && memo->type == JSON_BOOL && jstr(entry, "direction")[0];
}

static bool native_status_valid(const struct json_value *entry)
{
    const struct json_value *confs = json_get(entry, "confirmations");
    if (!int_in_range(confs, 0, INT32_MAX)) return false;
    const struct json_value *time = json_get(entry, "time");
    if (!time || (time->type != JSON_NULL && !int_in_range(time, 1, INT64_MAX))) return false;
    const struct json_value *height = json_get(entry, "height");
    if (!height) return false;
    const char *status = jstr(entry, "status");
    if (height->type == JSON_NULL) return !strcmp(status, "pending") && confs->val.i == 0;
    return int_in_range(height, 1, INT32_MAX) && !strcmp(status, "confirmed");
}

static enum zw_err z23_rows_of(struct native_history *h, const struct json_value *list, size_t limit, struct zw_result *out)
{
    size_t n = json_size(list);
    if (n > limit) return bad(out, "wallethistory page too large");
    for (size_t i = 0; i < n; i++) {
        const struct json_value *it = json_at(list, i);
        struct zw_tx t;
        if (!native_row_valid(it)) return bad(out, "Invalid native transaction history row");
        if (!native_status_valid(it)) return bad(out, "Invalid native transaction status");
        z23_row(it, &t);
        if (!native_id_new(h, t.txid)) return bad(out, "Repeated native history transaction");
        h->needs_detail[h->page.n] = flag(it, "memo_present");
        if (!zw_activity_push(&h->page, &t, "")) return ZW_ERR_NOMEM;
    }
    return ZW_OK;
}

/* Native cursors use the internal txid byte order. Pending rows precede
 * confirmed rows, then heights decrease and txids increase within a height. */
static int64_t cursor_height(const char *cursor)
{
    if (!strncmp(cursor, "p:", 2)) return INT32_MAX;
    if (*cursor < '1' || *cursor > '9') return 0;
    char *end;
    errno = 0;
    int64_t height = strtoll(cursor, &end, 10);
    if (errno == ERANGE || height <= 0 || height >= INT32_MAX) return 0;
    return *end == ':' ? height : 0;
}

static bool cursor_advances(const char *prior, const char *next)
{
    int64_t height = cursor_height(next);
    const char *id = strchr(next, ':');
    uint8_t bytes[32];
    if (!height || !id || !zcl_hex_decode_lower(id + 1, bytes, sizeof(bytes))) return false;
    if (!prior[0]) return true;
    int64_t previous = cursor_height(prior);
    return height < previous || (height == previous && strcmp(id + 1, strchr(prior, ':') + 1) > 0);
}

static bool cursor_matches_tail(const char *next, const struct json_value *list)
{
    size_t n = json_size(list);
    if (!n) return false;
    const struct json_value *last = json_at(list, n - 1);
    const struct json_value *height = json_get(last, "height");
    if (!height) return false;
    if (next[0] == 'p') {
        if (height->type != JSON_NULL) return false;
    } else if (height->type != JSON_INT || height->val.i != cursor_height(next)) return false;
    const char *display = jstr(last, "txid");
    if (!txid_ok(display)) return false;
    const char *wire = strchr(next, ':') + 1;
    for (size_t i = 0; i < 32; i++)
        if (memcmp(wire + 2 * i, display + 2 * (31 - i), 2)) return false;
    return true;
}

static enum zw_err advance_cursor(const struct json_value *v, char *cursor, struct zw_result *out)
{
    const struct json_value *token = json_get(v, "next_cursor");
    if (token && token->type == JSON_NULL) {
        cursor[0] = 0;
        return ZW_OK;
    }
    const char *next = jstr(v, "next_cursor");
    if (strlen(next) >= CURSOR_MAX || !cursor_advances(cursor, next))
        return bad(out, "Invalid or nonadvancing wallethistory cursor");
    if (!cursor_matches_tail(next, json_get(v, "entries")))
        return bad(out, "History cursor does not match page boundary");
    snprintf(cursor, CURSOR_MAX, "%s", next);
    return ZW_OK;
}

/* One wallethistory page into act; cursor becomes the next one ("" at the end). */
static enum zw_err z23_page(struct job *j, struct native_history *h)
{
    size_t left = ZW_ACT_MAX - h->page.n;
    size_t limit = left < Z23_PAGE ? left : Z23_PAGE;
    char params[CURSOR_MAX + 32];
    snprintf(params, sizeof(params), "[%zu,\"%s\"]", limit, h->cursor);
    struct json_value v;
    json_init(&v);
    enum zw_err e = zw_rpc_call(j->r, "wallethistory", params, &v, &j->out->rpc);
    const struct json_value *list = e == ZW_OK ? json_get(&v, "entries") : NULL;
    if (e == ZW_OK && !strcmp(jstr(&v, "shielded_state"), "keys_unavailable"))
        h->page.shielded_unavailable = true;
    if (e == ZW_OK && (!list || list->type != JSON_ARR)) e = bad(j->out, "wallethistory");
    if (e == ZW_OK && j->exporting && (strcmp(jstr(&v, "shielded_state"), "ok") ||
        !int_in_range(json_get(&v, "count"), (int64_t)json_size(list), (int64_t)json_size(list))))
        e = bad(j->out, "Cannot verify native transaction history coverage");
    if (e == ZW_OK) e = z23_rows_of(h, list, limit, j->out);
    if (e == ZW_OK) e = advance_cursor(&v, h->cursor, j->out);
    json_free(&v);
    return e;
}

static enum zw_err native_read(struct job *j, struct native_history *h, size_t want)
{
    while (!h->end && h->page.n < want) {
        enum zw_err e = z23_page(j, h);
        if (e != ZW_OK) {
            if (h->started && e == ZW_ERR_RPC && j->out->rpc.code == RPC_METHOD_NOT_FOUND)
                return bad(j->out, "wallethistory continuation unavailable");
            return e;
        }
        h->started = true;
        h->end = !h->cursor[0];
        if (time_up(j)) break;
    }
    return z23_attach_memos(j, h);
}

static enum zw_err z23_history(struct job *j, struct zw_activity *act)
{
    size_t want = j->exporting ? ZW_ACT_MAX : atomic_load(&g_want);
    want = want < Z23_PAGE ? Z23_PAGE : want > ZW_ACT_MAX ? ZW_ACT_MAX : want;
    struct zw_history_cache *cache = j->r->history_cache;
    uint64_t stamp = history_stamp(j);
    struct native_history *h = cache->native;
    if (h && h->stamp != stamp) {
        native_free(h);
        cache->native = h = NULL;
    }
    if (!h) {
        cache->native = h = zcl_calloc(1, sizeof(*h), "zw_native_history");
        if (!h) return ZW_ERR_NOMEM;
        h->stamp = stamp;
        h->needs_detail = zcl_calloc(ZW_ACT_MAX, sizeof(bool), "zw_history_details");
        if (!h->needs_detail) goto nomem;
    }
    enum zw_err e = native_read(j, h, want);
    if (e != ZW_OK) {
        native_free(h);
        cache->native = NULL;
        return e;
    }
    for (size_t i = 0; i < h->page.n; i++) {
        const struct zw_tx *row = &h->page.rows[i];
        if (!zw_activity_push(act, row, zw_act_memo(&h->page, row))) goto nomem;
    }
    act->shielded_unavailable = h->page.shielded_unavailable;
    act->scanned = h->page.n;
    act->more = !h->end;
    act->cut = act->more && h->page.n < want;
    act->partial = h->detail < h->page.n;
    return ZW_OK;
nomem:
    native_free(h);
    cache->native = NULL;
    return ZW_ERR_NOMEM;
}

/* ---- the job ---- */

static enum zw_err history(struct job *j, struct zw_activity **act)
{
    if (j->r->ep.profile == ZW_PROFILE_ZCLASSICD) return legacy_history(j, *act);
    enum zw_err e = z23_history(j, *act);
    if (e == ZW_ERR_RPC && j->out->rpc.code == RPC_METHOD_NOT_FOUND) { /* a Z23 node without wallethistory */
        zw_activity_free(*act);
        *act = zcl_calloc(1, sizeof(**act), "zw_activity");
        return *act ? legacy_history(j, *act) : ZW_ERR_NOMEM;
    }
    return e;
}

void zw_activity_cache_free(struct zw_rpc *r)
{
    struct zw_history_cache *cache = r->history_cache;
    if (!cache) return;
    hist_free(&cache->history);
    free(cache->facts);
    native_free(cache->native);
    sweep_free(cache->sweep);
    free(cache);
    r->history_cache = NULL;
}

static bool cache_matches(const struct zw_rpc *r, uint32_t generation)
{
    const struct zw_history_cache *cache = r->history_cache;
    return cache && cache->endpoint == ep_ident(r) && cache->generation == generation &&
           !strcmp(cache->datadir, r->ep.datadir);
}

static bool prepare_cache(struct zw_rpc *r, uint32_t generation)
{
    if (cache_matches(r, generation)) return true;
    zw_activity_cache_free(r);
    r->history_cache = zcl_calloc(1, sizeof(*r->history_cache), "zw_history_cache");
    if (!r->history_cache) return false;
    r->history_cache->generation = generation;
    r->history_cache->endpoint = ep_ident(r);
    cpy(r->history_cache->datadir, sizeof(r->history_cache->datadir), r->ep.datadir);
    return true;
}

static enum zw_err read_activity(struct zw_rpc *r, struct zw_result *out, bool exporting)
{
    if (!prepare_cache(r, out->generation)) return ZW_ERR_NOMEM;
    struct zw_activity *act = zcl_calloc(1, sizeof(*act), "zw_activity");
    if (!act) return ZW_ERR_NOMEM;
    struct job j = { .r = r, .out = out, .t0 = zw_monotonic_ms(), .exporting = exporting };
    j.budget = lookup_budget(&j);
    enum zw_err e = history(&j, &act);
    if (!cache_matches(r, out->generation)) {
        zw_activity_cache_free(r);
        e = bad(out, "wallet connection changed while reading activity");
    }
    if (exporting && e == ZW_OK && !zw_activity_complete(act))
        e = bad(out, "Full transaction history is unavailable");
    if (e != ZW_OK) { zw_activity_free(act); return e; }
    zw_activity_finish(act);
    if (!exporting && act->fp == (uint64_t)atomic_load(&g_known_fp) && !act->partial && !act->cut) {
        zw_activity_free(act);
        out->act_same = true;
        return ZW_OK;
    }
    out->act = act;
    return ZW_OK;
}

struct export_tip {
    char chain[sizeof(((struct zw_chain *)0)->chain)];
    uint8_t hash[32];
    int64_t blocks, time;
};

static enum zw_err read_export_tip(struct zw_rpc *r, struct zw_result *out, struct export_tip *tip)
{
    struct json_value reply = {0};
    enum zw_err e = zw_rpc_call(r, "getblockchaininfo", "[]", &reply, &out->rpc);
    const char *chain = jstr(&reply, "chain");
    const struct json_value *blocks = json_get(&reply, "blocks");
    if (e == ZW_OK && (!chain[0] || strlen(chain) >= sizeof(tip->chain) ||
        !int_in_range(blocks, 0, INT64_MAX) ||
        !zcl_hex_decode(jstr(&reply, "bestblockhash"), tip->hash, sizeof(tip->hash))))
        e = bad(out, "Node did not identify the chain tip for export");
    if (e == ZW_OK) {
        memcpy(tip->chain, chain, strlen(chain) + 1);
        tip->blocks = blocks->val.i;
        tip->time = zw_geti(&reply, "tiptime", zw_geti(&reply, "mediantime", 0));
    }
    json_free(&reply);
    return e;
}

static enum zw_err read_export(struct zw_rpc *r, struct zw_result *out)
{
    struct export_tip first, last;
    enum zw_err e = read_export_tip(r, out, &first);
    if (e != ZW_OK) return e;
    out->chain = (struct zw_chain){0};
    memcpy(out->chain.chain, first.chain, strlen(first.chain) + 1);
    const struct zw_model network = {.have_chain = true, .chain = out->chain, .requested = r->opt->profile};
    if (network.requested == ZW_PROFILE_RELEASE2 || zw_ironwood_network_name(&network))
        return bad(out, "Full Ironwood transaction history is unavailable");
    zw_activity_cache_free(r);
    e = read_activity(r, out, true);
    if (e != ZW_OK) return e;
    e = read_export_tip(r, out, &last);
    if (e == ZW_OK && (strcmp(first.chain, last.chain) || first.blocks != last.blocks ||
        first.time != last.time || memcmp(first.hash, last.hash, sizeof(first.hash)) ||
        !cache_matches(r, out->generation)))
        e = bad(out, "Wallet chain changed while exporting");
    if (e != ZW_OK) zw_result_release(out);
    return e;
}

enum zw_err zw_q_activity_run(struct zw_rpc *r, struct zw_result *out)
{
    if (!zw_rpc_ensure(r)) { out->rpc.kind = ZW_ERR_SEARCHING; return ZW_ERR_SEARCHING; }
    if (r->opt->export_history) return read_export(r, out);
    return read_activity(r, out, false);
}
