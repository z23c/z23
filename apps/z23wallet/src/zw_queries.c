/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the query table: each abstract query maps to Z23 methods first
 * and legacy zclassicd methods second, and parses replies into plain
 * structs with integer zatoshi. Node replies are untrusted: every field is
 * type-checked and bounded. Reads only; nothing here can spend. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base/safe_alloc.h"
#include "base/hex.h"
#include "zw.h"

#define RPC_METHOD_NOT_FOUND (-32601)

int64_t zw_geti(const struct json_value *o, const char *k, int64_t dflt)
{
    const struct json_value *v = json_get(o, k);
    if (!v) return dflt;
    if (v->type == JSON_INT) return v->val.i;
    /* The node is untrusted: a NaN or out-of-range double is not convertible. */
    if (v->type == JSON_REAL) return v->val.d > -9e15 && v->val.d < 9e15 ? (int64_t)v->val.d : dflt;
    return dflt;
}

void zw_json_copy(char *dst, size_t cap, const struct json_value *o, const char *k)
{
    zw_copy(dst, cap, json_get_str(json_get(o, k)));
}

bool zw_json_flag(const struct json_value *r, const char *k)
{
    return json_get_bool(json_get(r, k));
}

/* A positive integral RPC count is required before the send screen uses a row. */
static bool has_confirmations(const struct json_value *row)
{
    const struct json_value *v = json_get(row, "confirmations");
    if (!v) return false;
    if (v->type == JSON_INT) return v->val.i > 0 && v->val.i <= INT32_MAX;
    return v->type == JSON_REAL && v->val.d >= 1 && v->val.d <= INT32_MAX &&
           v->val.d == trunc(v->val.d);
}

static bool parse_chain(const struct json_value *r, struct zw_chain *c)
{
    const struct json_value *height = json_get(r, "blocks");
    if (!height) return false;
    c->reports_genesis = height->type == JSON_INT && json_get_int(height) == 0;
    c->blocks = zw_geti(r, "blocks", 0);
    c->have_tip_hash = zcl_hex_decode(json_get_str(json_get(r, "bestblockhash")), c->tip_hash, sizeof(c->tip_hash));
    c->headers = zw_geti(r, "headers", c->blocks);
    c->tiptime = zw_geti(r, "tiptime", zw_geti(r, "mediantime", 0));
    c->ibd = zw_json_flag(r, "initialblockdownload");
    zw_json_copy(c->chain, sizeof(c->chain), r, "chain");
    c->application_held = !strcmp(json_get_str(json_get(r, "ironwood_block_application")), "held");
    const struct json_value *p = json_get(r, "verificationprogress");
    double d = p && p->type == JSON_REAL ? p->val.d : p && p->type == JSON_INT ? (double)p->val.i : 0.0;
    c->progress_permille = (int32_t)lround((d < 0 ? 0 : d > 1 ? 1 : d) * 1000.0);
    const struct json_value *bv = json_get(r, "bootstrap_validation");
    const struct json_value *pv = bv && bv->type == JSON_OBJ ? json_get(bv, "provisional") : NULL;
    c->provisional = pv && pv->type == JSON_BOOL && pv->val.b;
    return c->blocks >= 0 && c->headers >= 0;
}

static bool parse_net(const struct json_value *r, struct zw_net *n)
{
    if (r->type != JSON_OBJ || !json_get(r, "connections")) return false;
    n->connections = zw_geti(r, "connections", 0);
    n->inbound = zw_geti(r, "inbound_connections", -1);
    n->outbound = zw_geti(r, "outbound_connections", -1);
    n->version = zw_geti(r, "version", 0);
    zw_json_copy(n->subversion, sizeof(n->subversion), r, "subversion");
    return true;
}

static int64_t zatoshi_or(const struct json_value *r, const char *k, int64_t fallback)
{
    const struct json_value *v = json_get(r, k);
    return v && v->type == JSON_INT && v->val.i >= 0 && v->val.i <= ZW_MAX_MONEY ? v->val.i : fallback;
}

static int64_t balance_sum(int64_t a, int64_t b)
{
    return a >= 0 && b >= 0 && b <= ZW_MAX_MONEY - a ? a + b : -1;
}

/* The native classifier counts each unspent note once. Reconciled spends
 * and funds already used by a pending transaction belong to none of these
 * three buckets. spendable_zat is a per-send cap, not a balance bucket. */
static void native_holdings(const struct json_value *r, struct zw_wallet *w)
{
    int64_t ready = zatoshi_or(r, "spendable_total_zat", -1);
    int64_t pending = zatoshi_or(r, "pending_zat", -1);
    int64_t unready = zatoshi_or(r, "unready_zat", -1);
    w->private_reported = ready < w->spendable ? -1 : balance_sum(balance_sum(ready, pending), unready);
    w->total = balance_sum(w->private_reported, zatoshi_or(r, "public_zat", -1));
    int64_t blocks = zatoshi_or(r, "pending_min_confirmations_needed", -1);
    if (pending > 0 && blocks > 0 && blocks <= INT32_MAX) w->pending_blocks = (int)blocks;
}

static enum zw_ownership_coverage ironwood_ownership(const struct json_value *summary)
{
    const struct json_value *schema = json_get(summary, "schema");
    const struct json_value *seen = json_get(summary, "ironwood_ownership_observed");
    if (!schema || schema->type != JSON_STR || strcmp(json_get_str(schema), "zcl.wallet_summary.v1"))
        return ZW_OWNERSHIP_UNKNOWN;
    if (!seen || seen->type != JSON_BOOL) return ZW_OWNERSHIP_UNKNOWN;
    return seen->val.b ? ZW_OWNERSHIP_OBSERVED : ZW_OWNERSHIP_UNOBSERVED;
}

static void parse_lock(const struct json_value *r, struct zw_wallet *w)
{
    const struct json_value *encrypted = json_get(r, "encrypted"), *locked = json_get(r, "locked");
    w->lock_known = encrypted && encrypted->type == JSON_BOOL && locked && locked->type == JSON_BOOL;
    w->encrypted = json_get_bool(encrypted);
    w->locked = json_get_bool(locked);
}

static bool parse_summary(const struct json_value *r, struct zw_wallet *w)
{
    if (r->type != JSON_OBJ || !json_get(r, "schema")) return false;
    w->ironwood_ownership = ironwood_ownership(r);
    const struct json_value *ba = json_get(r, "balance_available");
    w->known = !ba || (ba->type == JSON_BOOL && ba->val.b);
    w->spendable = zatoshi_or(r, "spendable_zat", -1);
    if (w->spendable < 0) {
        w->known = false;
        w->spendable = 0;
    }
    w->pending = zatoshi_or(r, "pending_zat", 0);
    w->publicf = zatoshi_or(r, "public_zat", 0);
    w->immature = zatoshi_or(r, "immature_zat", 0);
    native_holdings(r, w);
    w->scanned = zw_geti(r, "scanned_through_height", -1);
    w->behind = zw_geti(r, "blocks_behind", 0);
    w->current = zw_json_flag(r, "current");
    parse_lock(r, w);
    w->send_allowed = zw_json_flag(r, "send_allowed");
    zw_json_copy(w->reason, sizeof(w->reason), r, "send_blocked_reason");
    return true;
}

/* Legacy totals and unspent amounts are in coins, including integral JSON values. */
static bool coin_amount_key(const struct json_value *r, const char *key, int64_t *out)
{
    const struct json_value *v = json_get(r, key);
    if (v && v->type == JSON_INT) {
        if (v->val.i < 0 || v->val.i > ZW_MAX_MONEY / 100000000) return false;
        *out = v->val.i * 100000000;
        return true;
    }
    return zw_amount_from_json(v, out);
}

/* getwalletsummary [0] and z_gettotalbalance [0] share these three fields. */
static bool parse_legacy_total(const struct json_value *r, struct zw_wallet *w)
{
    if (r->type != JSON_OBJ) return false;
    int64_t t = 0, p = 0, total = 0;
    if (!coin_amount_key(r, "private", &p) || !coin_amount_key(r, "transparent", &t)) return false;
    if (!json_get(r, "total") && !json_get(r, "encumbered")) total = balance_sum(p, t);
    else if (!coin_amount_key(r, "total", &total)) total = -1;
    w->private_reported = p;
    w->ironwood_ownership = ZW_OWNERSHIP_UNKNOWN;
    w->spendable = p;
    w->publicf = t;
    w->total = total;
    w->known = true;
    w->legacy = true;
    w->current = true;
    w->scanned = -1;
    zw_copy(w->reason, sizeof(w->reason),
            "Sending through zclassicd isn't supported here. Use the ZClassic wallet, "
            "or connect to a Z23 node.");
    return true;
}

static enum zw_err call_parse(struct zw_rpc *r, const char *method, const char *params, struct zw_result *out,
                              bool (*parse)(const struct json_value *, struct zw_wallet *))
{
    struct json_value v;
    enum zw_err e = zw_rpc_call_init(r, method, params, &v, &out->rpc);
    if (e == ZW_OK && !parse(&v, &out->wallet)) {
        e = ZW_ERR_BAD_REPLY;
        zw_copy(out->rpc.message, sizeof(out->rpc.message), method);
    }
    json_free(&v);
    return e;
}

static enum zw_err legacy_wallet(struct zw_rpc *r, struct zw_result *out)
{
    out->profile = ZW_PROFILE_ZCLASSICD;
    if (!r->missing_getwalletsummary) {
        enum zw_err e = call_parse(r, "getwalletsummary", "[0]", out, parse_legacy_total);
        if (!(e == ZW_ERR_RPC && out->rpc.code == RPC_METHOD_NOT_FOUND)) return e;
        r->missing_getwalletsummary = true; /* latched for the session */
        zw_log("rpc: getwalletsummary missing; using z_gettotalbalance");
    }
    return call_parse(r, "z_gettotalbalance", "[0]", out, parse_legacy_total);
}

static enum zw_err wallet_query(struct zw_rpc *r, struct zw_result *out)
{
    bool legacy = zw_rpc_ensure(r) && r->ep.profile == ZW_PROFILE_ZCLASSICD;
    if (!legacy && !r->missing_walletsummary) {
        enum zw_err e = call_parse(r, "walletsummary", "[]", out, parse_summary);
        if (!(e == ZW_ERR_RPC && out->rpc.code == RPC_METHOD_NOT_FOUND)) {
            if (e == ZW_OK) out->profile = ZW_PROFILE_Z23;
            return e;
        }
        r->missing_walletsummary = true; /* latched for the session */
    }
    return legacy_wallet(r, out);
}

/* ---- per-address balances: listunspent [0] + z_listunspent [0] ---- */

enum zw_addr_kind zw_addr_kind_of(const char *a)
{
    if (a[0] != 'z') return ZW_ADDR_PUBLIC;
    if (!strncmp(a, "zs", 2) || !strncmp(a, "ztestsapling", 12) || !strncmp(a, "zregtestsapling", 15) ||
        !strncmp(a, "ziron1", 6) || !strncmp(a, "zironsapling1", sizeof("zironsapling1") - 1))
        return ZW_ADDR_SAPLING;
    return ZW_ADDR_SPROUT;
}

static int row_cmp(const void *a, const void *b)
{
    return strcmp(((const struct zw_bal_row *)a)->addr, ((const struct zw_bal_row *)b)->addr);
}

struct bal_acc { struct zw_bal_row *rows; size_t n, cap; };

/* The confirmed, spendable part of one unspent output (beta13 confirmedSpendableZat). */
static int64_t confirmed_part(const struct json_value *u, int64_t zat, bool unconfirmed)
{
    const struct json_value *spendable = json_get(u, "spendable");
    if (unconfirmed || (spendable && (spendable->type != JSON_BOOL || !spendable->val.b))) return 0;
    return zat;
}

static bool acc_unspent(struct bal_acc *acc, const struct json_value *arr)
{
    if (arr->type != JSON_ARR) return false;
    size_t n = json_size(arr);
    for (size_t i = 0; i < n; i++) {
        const struct json_value *u = json_at(arr, i), *a = u ? json_get(u, "address") : NULL;
        int64_t zat = 0;
        if (!u || !coin_amount_key(u, "amount", &zat)) return false;
        /* listunspent leaves "address" out when the script has no single
         * destination (multisig, nonstandard): that row has nothing to show. */
        if (!a || a->type != JSON_STR) continue;
        const char *s = json_get_str(a);
        if (!s[0] || strlen(s) >= sizeof(acc->rows[0].addr)) continue; /* not an address we can show */
        if (acc->n == acc->cap) {
            size_t cap = acc->cap ? acc->cap * 2 : 64;
            struct zw_bal_row *nr = zcl_realloc(acc->rows, cap * sizeof(*nr), "zw_bal_rows");
            if (!nr) return false;
            acc->rows = nr;
            acc->cap = cap;
        }
        struct zw_bal_row *r = &acc->rows[acc->n++];
        zw_copy(r->addr, sizeof(r->addr), s);
        r->zat = zat;
        r->unconfirmed = !has_confirmations(u);
        r->confirmed_zat = confirmed_part(u, zat, r->unconfirmed);
        r->kind = (uint8_t)zw_addr_kind_of(s);
    }
    return true;
}

/* Sort by address (QMap order), sum duplicates, keep rows with a balance. */
static void acc_publish(struct bal_acc *acc, struct zw_balances *b)
{
    if (acc->n) qsort(acc->rows, acc->n, sizeof(*acc->rows), row_cmp);
    for (size_t i = 0; i < acc->n;) {
        struct zw_bal_row sum = acc->rows[i];
        size_t j = i + 1;
        for (; j < acc->n && !strcmp(acc->rows[j].addr, sum.addr); j++) {
            if (sum.zat <= ZW_MAX_MONEY) sum.zat += acc->rows[j].zat;
            if (sum.confirmed_zat <= ZW_MAX_MONEY) sum.confirmed_zat += acc->rows[j].confirmed_zat;
            sum.unconfirmed = sum.unconfirmed || acc->rows[j].unconfirmed;
        }
        i = j;
        if (sum.unconfirmed) b->any_unconfirmed = true;
        if (sum.zat <= 0) continue;
        if (b->n < ZW_BAL_MAX) b->rows[b->n++] = sum;
        else b->more++;
    }
}

static enum zw_err list_into(struct zw_rpc *r, const char *method, struct bal_acc *acc, struct zw_result *out)
{
    struct json_value v;
    enum zw_err e = zw_rpc_call_init(r, method, "[0]", &v, &out->rpc);
    if (e == ZW_OK && !acc_unspent(acc, &v)) {
        e = ZW_ERR_BAD_REPLY;
        zw_copy(out->rpc.message, sizeof(out->rpc.message), method);
    }
    json_free(&v);
    return e;
}

/* Both lists must answer from one endpoint or nothing is published (no partial or mixed table). */
static enum zw_err balances_query(struct zw_rpc *r, struct zw_result *out)
{
    struct bal_acc acc = {0};
    enum zw_err e = list_into(r, "listunspent", &acc, out);
    enum zw_profile profile = r->ep.profile;
    uint16_t port = r->ep.port;
    char datadir[ZW_PATH];
    zw_copy(datadir, sizeof(datadir), r->ep.datadir);
    if (e == ZW_OK) e = list_into(r, "z_listunspent", &acc, out);
    if (e == ZW_OK && !zw_endpoint_matches(&r->ep, profile, port, datadir)) {
        e = ZW_ERR_REFUSED;
        out->rpc.kind = e;
        zw_copy(out->rpc.message, sizeof(out->rpc.message), "wallet changed during balance query");
    }
    if (e == ZW_OK) {
        out->bal = zcl_calloc(1, sizeof(*out->bal), "zw_balances");
        if (out->bal) acc_publish(&acc, out->bal);
        else e = ZW_ERR_NOMEM;
    }
    free(acc.rows);
    return e;
}

static void read_info(const struct json_value *v, enum zw_profile profile, struct zw_result *out)
{
    out->info.connections = zw_geti(v, "connections", 0);
    out->info.version = zw_geti(v, "version", 0);
    const struct json_value *until = json_get(v, "unlocked_until");
    out->info.reports_encryption = until != NULL;
    out->info.unlocked_until = until && until->type == JSON_INT ? until->val.i : 0;
    if (profile == ZW_PROFILE_ZCLASSICD) {
        out->info.lock_known = !until || zw_rpc_int_in_range(until, 0, INT64_MAX);
        zw_lock_apply_legacy(&out->wallet, &out->info);
    }
}

static void read_z23_fee(struct zw_rpc *r, struct zw_info *info)
{
    if (r->ep.profile != ZW_PROFILE_Z23) return;
    struct json_value v;
    struct zw_rpc_error se;
    int64_t fee = 0;
    if (zw_rpc_call_init(r, "getwalletinfo", "[]", &v, &se) == ZW_OK &&
        v.type == JSON_OBJ && coin_amount_key(&v, "paytxfee", &fee) && fee > 0) {
        info->paytxfee = fee;
        info->has_paytxfee = true;
    }
    json_free(&v);
}

/* getinfo (connections, version) and getnetworksolps; neither is required. */
static enum zw_err info_query(struct zw_rpc *r, struct zw_result *out)
{
    struct json_value v;
    enum zw_err e = zw_rpc_call_init(r, "getinfo", "[]", &v, &out->rpc);
    if (e == ZW_OK && v.type != JSON_OBJ) {
        e = ZW_ERR_BAD_REPLY;
        zw_copy(out->rpc.message, sizeof(out->rpc.message), "getinfo");
    }
    if (e == ZW_OK) read_info(&v, r->ep.profile, out);
    json_free(&v);
    if (e != ZW_OK) return e;
    struct zw_rpc_error se;
    if (zw_rpc_call_init(r, "getnetworksolps", "[]", &v, &se) == ZW_OK) {
        bool real_ok = v.type == JSON_REAL && v.val.d > -9e15 && v.val.d < 9e15; /* untrusted: NaN and huge reals are no number */
        out->info.solps = v.type == JSON_INT ? v.val.i : real_ok ? (int64_t)llround(v.val.d) : 0;
        out->info.has_solps = v.type == JSON_INT || real_ok;
    }
    json_free(&v);
    read_z23_fee(r, &out->info);
    zw_names_probe(r, &out->info);
    return ZW_OK;
}

static enum zw_err simple_query(struct zw_rpc *r, enum zw_query q, struct zw_result *out)
{
    struct json_value v;
    const char *method = q == ZW_Q_CHAIN ? "getblockchaininfo" : "getnetworkinfo";
    enum zw_err e = zw_rpc_call_init(r, method, "[]", &v, &out->rpc);
    bool ok = e != ZW_OK || (q == ZW_Q_CHAIN ? parse_chain(&v, &out->chain) : parse_net(&v, &out->net));
    if (!ok) {
        e = ZW_ERR_BAD_REPLY;
        zw_copy(out->rpc.message, sizeof(out->rpc.message), method);
    }
    json_free(&v);
    if (q == ZW_Q_CHAIN && e == ZW_ERR_RPC && out->rpc.code == RPC_WARMING &&
        r->ep.profile == ZW_PROFILE_Z23 && r->ep.port && !r->chain_has_sse)
        zw_http_warmup(r, out);
    return e;
}

void zw_result_release(struct zw_result *r)
{
    free(r->tokens);
    r->tokens = NULL;
    json_set_null(&r->name_rows);
    json_set_null(&r->phrase_uncovered);
    free(r->receive_roster);
    r->receive_roster = NULL;
    r->receive_count = 0;
    free(r->bal);
    r->bal = NULL;
    zw_activity_free(r->act);
    r->act = NULL;
}

enum zw_err zw_query_run(struct zw_rpc *r, enum zw_query q, struct zw_result *out)
{
    out->kind = q;
    out->warmup_progress = -1;
    out->warmup_phase[0] = 0;
    enum zw_err e;
    switch (q) {
    case ZW_Q_CHAIN:
    case ZW_Q_NET: e = simple_query(r, q, out); break;
    case ZW_Q_BALANCES: e = balances_query(r, out); break;
    case ZW_Q_INFO: e = info_query(r, out); break;
    case ZW_Q_ACTIVITY: e = zw_q_activity_run(r, out); break;
    case ZW_Q_NAMES: e = zw_names_read(r, out); break;
    case ZW_Q_TOKEN_INDEX:
    case ZW_Q_TOKENS: e = zw_tokens_query(r, out); break;
    case ZW_Q_NODE_BLOCK:
    case ZW_Q_NODE_LOOKUP: e = zw_q_block(r, out); break;
    case ZW_Q_NODE_SAMPLE: e = zw_node_query(r, out); break;
    case ZW_Q_RECEIVE: e = zw_q_receive_run(r, out); break;
    default: e = wallet_query(r, out); break;
    }
    out->err = e;
    out->port = r->ep.port;
    out->testnet = r->ep.testnet || r->ep.regtest;
    out->regtest = r->ep.regtest;
    out->cred_src = r->ep.cred_src;
    out->report = r->report;
    zw_copy(out->datadir, sizeof(out->datadir), r->ep.datadir);
    zw_copy(out->conf_path, sizeof(out->conf_path), r->ep.conf_path);
    if (out->profile == ZW_PROFILE_AUTO) out->profile = r->ep.profile;
    return e;
}
