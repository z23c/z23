/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: connection state machine, model update from worker results, the
 * beta13 sync verdict (SyncState::classify) and the structure key that says
 * when the widget tree must be rebuilt. Display strings are published by the
 * shell and screen files. Amounts stay int64 zatoshi. */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zw.h"
#include "zw_node_chart.h"
#include "zw_send.h"

#define FRESH_TIP_S 7200
#define CLOCK_SKEW_S 7200

void zw_model_init(struct zw_model *m, enum zw_profile requested)
{
    memset(m, 0, sizeof(*m));
    m->conn = ZW_CONN_STARTING;
    m->requested = requested;
    m->profile = requested;
    m->menu_row = -1;
    m->warm_percent = -1;
    m->local_zclassicd = zw_zclassicd_local_present();
}

void zw_model_free(struct zw_model *m)
{
    zw_names_clear(m);
    zw_tokens_clear(m);
    free(m->bal);
    m->bal = NULL;
    zw_receive_forget(&m->rcv, false);
    zw_activity_free(m->act);
    m->act = NULL;
}

void zw_status_message(struct zw_model *m, const char *text)
{
    zw_copy(m->msg, sizeof(m->msg), text);
    m->submitted = (struct zw_submitted_tx){0};
    if (m->menu == ZW_MENU_STATUS) m->menu = ZW_MENU_NONE;
}

static void retire_submitted(struct zw_model *m)
{
    if (m->submitted.txid[0]) zw_status_message(m, "");
}

static void retire_endpoint_observations(struct zw_model *m)
{
    m->wallet.lock_known = m->info.lock_known = false;
    m->info.names_enabled = m->info.names_synced = false;
    zw_names_clear(m);
    zw_tokens_clear(m);
    zw_receive_forget(&m->rcv, false);
    m->node_blocks_open = false;
    m->node_chart_open = false;
    m->node_blocks = (struct zw_node_blocks){0};
    m->node_history = (struct zw_node_history){0};
    m->node_scan = (struct zw_node_scan){0};
}

/* R9 watchdog: no result for 6 s. A node that was (or was about to be) online
 * is shown as unreachable on its port, and the generation moves on so a late
 * reply of the stuck request is dropped instead of applied. */
void zw_model_watchdog(struct zw_model *m, uint16_t port)
{
    m->node_busy = false;
    retire_endpoint_observations(m);
    retire_submitted(m);
    if (m->conn == ZW_CONN_STARTING || m->conn == ZW_CONN_ONLINE) {
        m->conn = ZW_CONN_REFUSED;
        m->port = port;
        m->fail_count++;
    }
    m->wallet_cached = m->have_wallet;
    m->generation++;
}

uint32_t zw_backoff_s(int fail_count)
{
    static const uint32_t k[] = { 1, 2, 4, 8, 15 };
    if (fail_count <= 1) return k[0];
    size_t i = (size_t)fail_count - 1;
    return i >= sizeof(k) / sizeof(k[0]) ? 15u : k[i];
}

static int percent_value(const char *d, const char *delimiter)
{
    char *end;
    errno = 0;
    long v = strtol(d, &end, 10);
    if (errno == ERANGE || end != delimiter || v < 0 || v > INT_MAX) return -1;
    return (int)v;
}

static int percent_in(const char *msg)
{
    const char *p = strchr(msg, '%');
    if (!p || p == msg) return -1;
    const char *d = p;
    while (d > msg && d[-1] >= '0' && d[-1] <= '9') d--;
    if (d == p) return -1;
    if (d > msg && (d[-1] == '-' || d[-1] == '+')) return -1;
    return percent_value(d, p);
}

/* An RPC error that only concerns one query; the node still answers. */
static bool soft_rpc_error(struct zw_model *m, const struct zw_result *r)
{
    if (r->kind == ZW_Q_INFO || r->kind == ZW_Q_BALANCES) return true; /* keep the last values */
    if (r->kind != ZW_Q_WALLET) return false;
    if (m->sse_fields & ZW_SSE_WALLET) return true;
    m->have_wallet = true;
    m->wallet = (struct zw_wallet){0};
    snprintf(m->wallet.reason, sizeof(m->wallet.reason), "%.111s", r->rpc.message);
    return true;
}

static void apply_warming(struct zw_model *m, const struct zw_result *r)
{
    if (m->conn != ZW_CONN_WARMING || r->kind == ZW_Q_CHAIN || !m->warm_phase[0]) {
        zw_copy(m->warm_phase, sizeof(m->warm_phase), r->warmup_phase);
        m->warm_percent = m->warm_phase[0] ? r->warmup_progress : percent_in(r->rpc.message);
    }
    m->conn = ZW_CONN_WARMING;
    m->fail_count = 0;
    if (m->requested == ZW_PROFILE_AUTO && r->profile == ZW_PROFILE_Z23)
        m->profile = ZW_PROFILE_Z23;
}

static void apply_error(struct zw_model *m, const struct zw_result *r)
{
    zw_copy(m->conn_msg, sizeof(m->conn_msg), r->rpc.message);
    switch (r->err) {
    case ZW_ERR_SEARCHING:
        m->conn = ZW_CONN_NOT_FOUND;
        m->report = r->report;
        break;
    case ZW_ERR_AUTH: m->conn = ZW_CONN_AUTH; break;
    case ZW_ERR_BAD_REPLY:
        if (r->kind == ZW_Q_INFO || r->kind == ZW_Q_BALANCES) return;
        m->conn = ZW_CONN_BAD_REPLY;
        break;
    case ZW_ERR_RPC:
        if (r->rpc.code == RPC_WARMING) {
            apply_warming(m, r);
            return;
        }
        if (soft_rpc_error(m, r)) return;
        m->conn = ZW_CONN_BAD_REPLY;
        break;
    default: m->conn = ZW_CONN_REFUSED; break;
    }
    m->fail_count++;
}

bool zw_view_cache_network_matches(const struct zw_model *m)
{
    return !m->regtest && strcmp(m->chain.chain, "regtest") &&
           zw_test_coin_units(m) == zw_profile_testnet(m->requested);
}

static void apply_chain(struct zw_model *m, const struct zw_chain *chain)
{
    bool starting_from_disk = !m->have_chain && m->wallet_cached;
    zw_tokens_tip_changed(m, chain);
    m->chain = *chain;
    m->have_chain = true;
    if (starting_from_disk && !zw_view_cache_network_matches(m)) {
        m->have_wallet = m->wallet_cached = false;
        m->wallet = (struct zw_wallet){0};
    }
    if (chain->blocks + 2 >= chain->headers && !chain->ibd && chain->headers > 0) m->ever_synced = true;
}

static bool sse_wallet_fields(struct zw_wallet *w, const struct zw_wallet *delta)
{
    bool changed = !w->known || w->private_reported != delta->private_reported ||
                   w->publicf != delta->publicf || w->pending != delta->pending;
    w->private_reported = delta->private_reported;
    w->publicf = delta->publicf;
    w->pending = delta->pending;
    w->locked = delta->locked;
    w->scanned = delta->scanned;
    w->known = true;
    w->total = w->private_reported + w->publicf;
    return changed;
}

static bool sse_chain_fields(struct zw_model *m, const struct zw_sse_batch *b)
{
    struct zw_chain chain = m->chain;
    bool advanced = b->chain.blocks > chain.blocks;
    chain.have_tip_hash &= b->chain.blocks == chain.blocks && !strcmp(chain.chain, b->chain.chain);
    chain.blocks = b->chain.blocks;
    chain.headers = b->chain.headers;
    chain.tiptime = b->chain.tiptime;
    chain.ibd = b->chain.ibd;
    zw_copy(chain.chain, sizeof(chain.chain), b->chain.chain);
    apply_chain(m, &chain);
    m->sse_peers = b->peers;
    m->sse_solps = b->solps;
    m->sse_difficulty = b->difficulty;
    return advanced;
}

unsigned zw_model_sse(struct zw_model *m, const struct zw_sse_batch *b)
{
    unsigned refresh = b->events & ZW_SSE_TX;
    if (b->events & ZW_SSE_STATUS) {
        if (!m->sse_serving && b->serving) refresh |= ZW_SSE_STATUS;
        m->sse_serving = b->serving;
        m->sse_percent = b->percent;
        zw_copy(m->sse_phase, sizeof(m->sse_phase), b->phase);
        if (!b->serving) m->sse_fields = 0;
        m->sse_fields |= ZW_SSE_STATUS;
    }
    if (!m->sse_serving) return 0;
    if ((b->events & ZW_SSE_CHAIN) && sse_chain_fields(m, b)) refresh |= ZW_SSE_CHAIN;
    if (b->events & ZW_SSE_WALLET) {
        bool changed = sse_wallet_fields(&m->wallet, &b->wallet);
        if (changed || m->sse_tx_count != b->tx_count) refresh |= ZW_SSE_WALLET;
        m->sse_tx_count = b->tx_count;
        m->have_wallet = true;
        m->wallet_cached = false;
    }
    m->sse_fields |= b->events;
    if (b->events & ZW_SSE_STATUS) m->chain.progress_permille = m->sse_percent * 10;
    return refresh;
}

enum zw_conn zw_display_connection(const struct zw_model *m)
{
    if (!(m->sse_fields & ZW_SSE_STATUS)) return m->conn;
    return m->sse_serving ? ZW_CONN_ONLINE : ZW_CONN_WARMING;
}

int zw_display_progress(const struct zw_model *m)
{
    if (zw_display_connection(m) != ZW_CONN_WARMING) return -1;
    if (m->sse_fields & ZW_SSE_STATUS) return m->sse_percent;
    return m->warm_phase[0] ? m->warm_percent : -1;
}

int zw_connect_progress(const struct zw_model *m)
{
    int live = zw_display_progress(m);
    /* Older RPC messages can contain a percentage without a live status feed. */
    return live < 0 && m->conn == ZW_CONN_WARMING ? m->warm_percent : live;
}

void zw_lock_apply_legacy(struct zw_wallet *w, const struct zw_info *info)
{
    w->lock_known = info->lock_known;
    w->encrypted = info->reports_encryption;
    w->locked = w->encrypted && info->unlocked_until == 0;
}

enum zw_phrase_op zw_lock_operation(const struct zw_model *m)
{
    if (!m->owner_interactive || m->conn != ZW_CONN_ONLINE || !m->wallet.lock_known) return ZW_PHRASE_IDLE;
    if (!m->wallet.encrypted) return ZW_LOCK_ENCRYPT;
    return m->wallet.locked ? ZW_LOCK_UNLOCK : ZW_LOCK_NOW;
}

static void apply_wallet(struct zw_model *m, const struct zw_wallet *w)
{
    struct zw_wallet previous = m->wallet;
    m->wallet_cached = false;
    m->wallet = *w;
    m->have_wallet = true;
    if (w->legacy) zw_lock_apply_legacy(&m->wallet, &m->info);
    else if (m->sse_fields & ZW_SSE_WALLET) sse_wallet_fields(&m->wallet, &previous);
}

static void apply_ok(struct zw_model *m, struct zw_result *r)
{
    m->conn = ZW_CONN_ONLINE;
    m->fail_count = 0;
    m->testnet = r->testnet;
    m->regtest = r->regtest;
    if (r->profile != ZW_PROFILE_AUTO) m->profile = r->profile;
    switch (r->kind) {
    case ZW_Q_CHAIN: apply_chain(m, &r->chain); break;
    case ZW_Q_NET:
        m->net = r->net;
        m->have_net = true;
        m->peerless_polls = r->net.connections == 0 ? m->peerless_polls + 1 : 0;
        break;
    case ZW_Q_INFO:
        m->info = r->info;
        m->have_info = true;
        if (r->profile == ZW_PROFILE_ZCLASSICD) zw_lock_apply_legacy(&m->wallet, &m->info);
        break;
    case ZW_Q_BALANCES:
        free(m->bal);
        m->bal = r->bal;
        r->bal = NULL;
        m->rcv.fresh = m->bal != NULL;
        break;
    default: apply_wallet(m, &r->wallet); break;
    }
}

/* Activity owns the page state. Home owns the connection state. */
bool zw_result_same_endpoint(const struct zw_model *m, const struct zw_result *r)
{
    return r->port == m->port && !strcmp(r->datadir, m->datadir) && r->profile == m->profile &&
           r->testnet == m->testnet && r->regtest == m->regtest;
}

static bool apply_public_ownership(struct zw_receive *receive, const struct zw_result *r)
{
    if (!r->checked_transparent[0] || strcmp(r->checked_transparent, receive->transparent_address)) return false;
    bool before = receive->transparent_confirmed;
    receive->transparent_confirmed = r->public_list_read && r->public_address_owned;
    if (r->public_list_read && !r->public_address_owned) {
        receive->transparent_address[0] = 0;
        return true;
    }
    return before != receive->transparent_confirmed;
}

static bool finish_issuance(struct zw_receive *receive, const struct zw_result *r, int network)
{
    receive->creating = false;
    receive->create_failed = r->err != ZW_OK;
    receive->create_locked = r->err == ZW_ERR_RPC && r->rpc.code == -13;
    if (receive->create_failed) return true;
    if (r->additional_private) {
        zw_copy(receive->selected, sizeof(receive->selected), r->receive_addresses[network]);
        receive->choosing = false;
        receive->revision++;
        return true;
    }
    if (!r->transparent_request) return false;
    zw_copy(receive->transparent_address, sizeof(receive->transparent_address), r->issued_transparent);
    receive->transparent_confirmed = true;
    return true;
}

static bool apply_receive_result(struct zw_model *m, struct zw_result *r)
{
    int network = zw_receive_chain_index(m);
    if (!zw_result_same_endpoint(m, r)) return false;
    if (m->conn != ZW_CONN_ONLINE || network < 0) {
        if (r->kind != ZW_Q_CREATE_ADDRESS || !m->rcv.creating) return false;
        m->rcv.creating = false;
        m->rcv.lookup_done = false;
        return true;
    }
    if (r->kind == ZW_Q_CREATE_ADDRESS && finish_issuance(&m->rcv, r, network)) return true;
    bool public_changed = apply_public_ownership(&m->rcv, r);
    bool roster_changed = r->kind == ZW_Q_RECEIVE && zw_receive_apply_roster(&m->rcv, r, network);
    bool failed = r->err != ZW_OK;
    const char *address = failed ? "" : r->receive_addresses[network];
    bool changed = roster_changed || !m->rcv.lookup_done || m->rcv.lookup_failed != failed || strcmp(m->rcv.listed_z, address);
    zw_copy(m->rcv.listed_z, sizeof(m->rcv.listed_z), address);
    m->rcv.lookup_done = true;
    m->rcv.lookup_failed = failed;
    return changed || public_changed;
}

static bool apply_activity_result(struct zw_model *m, struct zw_result *r)
{
    if (!zw_result_same_endpoint(m, r)) {
        zw_q_activity_done(r->generation);
        zw_q_activity_force();
        zw_result_release(r);
        return false;
    }
    bool changed = zw_activity_apply(m, r);
    zw_result_release(r);
    return changed;
}

static bool node_changed(const struct zw_model *m, const struct zw_result *r)
{
    if (m->port && r->port && m->port != r->port) return true;
    if (m->datadir[0] && r->datadir[0] && strcmp(m->datadir, r->datadir)) return true;
    if (r->err != ZW_OK) return false;
    if (m->port && (r->testnet != m->testnet || r->regtest != m->regtest)) return true;
    return m->have_chain && r->kind == ZW_Q_CHAIN && m->chain.chain[0] && r->chain.chain[0] &&
           strcmp(m->chain.chain, r->chain.chain);
}

static void retire_network(struct zw_model *m)
{
    retire_endpoint_observations(m);
    retire_submitted(m);
    m->warm_phase[0] = 0;
    m->generation++;
    m->have_chain = m->have_net = m->have_wallet = m->have_info = false;
    m->wallet_cached = m->ever_synced = false;
    m->wallet = (struct zw_wallet){0};
    m->chain = (struct zw_chain){0};
    free(m->bal);
    m->bal = NULL;
    zw_activity_free(m->act);
    m->act = NULL;
    m->av = (struct zw_act_view){0};
    if (m->menu == ZW_MENU_TXROW) m->menu = ZW_MENU_NONE;
    zw_q_activity_force();
}

static void update_offline_wallet(struct zw_model *m, const struct zw_model *before)
{
    if (m->conn == ZW_CONN_ONLINE) return;
    m->info.names_enabled = m->info.names_synced = false;
    m->wallet_cached = m->have_wallet && !(m->sse_fields & ZW_SSE_WALLET);
    retire_submitted(m);
    if (before->conn == ZW_CONN_ONLINE && before->generation == m->generation) {
        retire_endpoint_observations(m);
        m->generation++;
    }
}

static bool balance_row_equal(const struct zw_bal_row *a, const struct zw_bal_row *b)
{
    return a->zat == b->zat && a->confirmed_zat == b->confirmed_zat &&
           a->unconfirmed == b->unconfirmed && a->kind == b->kind && !strcmp(a->addr, b->addr);
}

static bool balances_equal(const struct zw_balances *a, const struct zw_balances *b)
{
    if (!a || !b) return a == b;
    if (a->n != b->n || a->more != b->more || a->any_unconfirmed != b->any_unconfirmed) return false;
    for (size_t i = 0; i < a->n; i++)
        if (!balance_row_equal(&a->rows[i], &b->rows[i])) return false;
    return true;
}

static int peerless_stage(int polls)
{
    return polls >= 36 ? 2 : polls >= 3 ? 1 : 0;
}

static bool tolerate_timeout(const struct zw_model *m, const struct zw_result *r)
{
    return r->err == ZW_ERR_TIMEOUT && m->conn == ZW_CONN_ONLINE && !m->node_busy;
}

static bool apply_connection_result(struct zw_model *m, struct zw_result *r)
{
    struct zw_model before = *m;
    bool handover = node_changed(m, r);
    if (handover) retire_network(m);
    else if (tolerate_timeout(m, r)) {
        m->node_busy = true;
        zw_result_release(r);
        return true;
    }
    m->node_busy = false;
    bool ok = r->err == ZW_OK;
    bool bal_changed = r->kind == ZW_Q_BALANCES && ok && !balances_equal(m->bal, r->bal);
    if (ok || r->port) m->port = r->port;
    if (ok || r->datadir[0]) zw_copy(m->datadir, sizeof(m->datadir), r->datadir);
    zw_copy(m->conf_path, sizeof(m->conf_path), r->conf_path);
    m->cred_src = r->cred_src;
    if (ok) apply_ok(m, r);
    else apply_error(m, r);
    if (!zw_names_available(m) || !m->info.names_synced) zw_names_clear(m);
    update_offline_wallet(m, &before);
    zw_result_release(r);
    before.bal = m->bal; /* the table pointer alone is compared by bal_changed */
    if (peerless_stage(before.peerless_polls) == peerless_stage(m->peerless_polls))
        before.peerless_polls = m->peerless_polls;
    return bal_changed || memcmp(&before, m, sizeof(*m)) != 0;
}

bool zw_model_apply(struct zw_model *m, struct zw_result *r)
{
    if (r->kind == ZW_Q_TOKENS || r->kind == ZW_Q_TOKEN_INDEX) return zw_tokens_apply(m, r);
    if (r->generation != m->generation) { /* stale after a reconnect */
        if (r->kind == ZW_Q_ACTIVITY) zw_q_activity_done(r->generation);
        zw_result_release(r);
        return false;
    }
    if (r->kind == ZW_Q_NAMES) return zw_names_apply(m, r);
    if (r->kind == ZW_Q_ACTIVITY) return apply_activity_result(m, r);
    if (r->kind == ZW_Q_RECEIVE || r->kind == ZW_Q_CREATE_ADDRESS) {
        bool changed = apply_receive_result(m, r);
        zw_result_release(r);
        return changed;
    }
    return apply_connection_result(m, r);
}

/* ---- sync verdict ---- */

static int64_t peers_of(const struct zw_model *m)
{
    if (m->sse_fields & ZW_SSE_CHAIN) return m->sse_peers;
    if (m->have_net) return m->net.connections;
    return m->have_info ? m->info.connections : -1;
}

static enum zw_sync chain_sync_progress(const struct zw_model *m, int64_t now_s)
{
    const struct zw_chain *c = &m->chain;
    int64_t age = c->tiptime > 0 ? now_s - c->tiptime : -1;
    int64_t peers = peers_of(m);
    if (c->tiptime > 0 && age < -CLOCK_SKEW_S) return ZW_SYNC_SKEW;
    if (peers == 0 && m->peerless_polls >= 3) return ZW_SYNC_PEERLESS;
    if (c->headers <= 0) return ZW_SYNC_FINDING;
    if (c->blocks + 2 < c->headers) return ZW_SYNC_SYNCING;
    if (c->ibd || age > FRESH_TIP_S) return m->ever_synced && peers > 0 ? ZW_SYNC_STALE : ZW_SYNC_SYNCING;
    return ZW_SYNC_SYNCED;
}

enum zw_sync zw_sync_classify(const struct zw_model *m, int64_t now_s)
{
    if (zw_display_connection(m) != ZW_CONN_ONLINE || !m->have_chain) return ZW_SYNC_CONNECTING;
    if (m->chain.application_held && zw_ironwood_network_name(m)) return ZW_SYNC_HELD;
    if (!strcmp(m->chain.chain, "regtest")) return ZW_SYNC_LOCAL;
    return chain_sync_progress(m, now_s);
}

/* beta15 omits unlocked_until for unencrypted wallets and reports zero when locked. */
bool zw_beta15_locked(const struct zw_model *m, int64_t now_s)
{
    return m->profile == ZW_PROFILE_ZCLASSICD && m->have_info && m->info.reports_encryption &&
           (m->info.unlocked_until <= 0 || m->info.unlocked_until <= now_s);
}

bool zw_model_synced(const struct zw_model *m, int64_t now_s)
{
    enum zw_sync s = zw_sync_classify(m, now_s);
    return s == ZW_SYNC_SYNCED || s == ZW_SYNC_LOCAL;
}

bool zw_ironwood_chain(const struct zw_model *m)
{
    return m->have_chain && !strcmp(m->chain.chain, "ironwood");
}

bool zw_ironwood_release2_chain(const struct zw_model *m)
{
    return m->have_chain && !strcmp(m->chain.chain, "ironwood-rel2");
}

const char *zw_ironwood_network_name(const struct zw_model *m)
{
    if (zw_ironwood_chain(m)) return "Ironwood testnet";
    if (zw_ironwood_release2_chain(m)) return "Ironwood testnet";
    return NULL;
}

bool zw_mainnet_explorer(const struct zw_model *m)
{
    return m->requested != ZW_PROFILE_RELEASE2 && m->have_chain && !strcmp(m->chain.chain, "main");
}

bool zw_model_can_export(const struct zw_model *m)
{
    return m->can_save_report && (m->exporting ||
           (m->conn == ZW_CONN_ONLINE && m->have_chain && m->requested != ZW_PROFILE_RELEASE2 &&
            m->profile != ZW_PROFILE_RELEASE2 && !zw_ironwood_network_name(m)));
}

bool zw_test_coin_units(const struct zw_model *m)
{
    /* Legacy getinfo.testnet is false for main and regtest, true for test. */
    if (m->have_chain) {
        const char *chain = m->chain.chain;
        if (!strcmp(chain, "test") || zw_ironwood_network_name(m)) return true;
        if (!strcmp(chain, "main") || !strcmp(chain, "regtest")) return false;
    }
    return m->testnet;
}

const char *zw_node_kind(const struct zw_model *m)
{
    enum zw_profile p = m->profile != ZW_PROFILE_AUTO ? m->profile : m->requested;
    return p == ZW_PROFILE_ZCLASSICD ? "zclassicd" : "Z23";
}

/* zclassicd CLIENT_VERSION: major*1e6 + minor*1e4 + revision*100 + build. */
void zw_version_decode(int64_t v, char *buf, size_t cap)
{
    if (v <= 0) { zw_copy(buf, cap, "unknown"); return; }
    long long major = v / 1000000, minor = (v / 10000) % 100, rev = (v / 100) % 100, b = v % 100;
    if (b == 50) {
        snprintf(buf, cap, "v%lld.%lld.%lld", major, minor, rev);
        return;
    }
    const char *stage = b < 25 ? "beta" : b < 50 ? "rc" : "";
    long long number = b < 25 ? b + 1 : b < 50 ? b - 24 : b - 50;
    snprintf(buf, cap, "v%lld.%lld.%lld-%s%lld", major, minor, rev, stage, number);
}

static void node_line(const struct zw_model *m, bool about, char *buf, size_t cap)
{
    if (m->conn != ZW_CONN_ONLINE) { zw_copy(buf, cap, "Node: not connected yet"); return; }
    const char *label, *detail;
    char ver[48];
    if (!strcmp(zw_node_kind(m), "zclassicd")) {
        label = about ? "Node (zclassicd): " : "Node: zclassicd ";
        zw_version_decode(m->have_info && m->info.version ? m->info.version : m->net.version, ver, sizeof(ver));
        detail = ver;
    } else {
        label = about ? "Node (Z23): " : "Node: Z23";
        detail = about ? (m->net.subversion[0] ? m->net.subversion : "Z23") : "";
    }
    snprintf(buf, cap, "%s%s at 127.0.0.1:%u", label, detail, (unsigned)m->port);
}

void zw_node_line(const struct zw_model *m, char *buf, size_t cap) { node_line(m, false, buf, cap); }
void zw_node_about(const struct zw_model *m, char *buf, size_t cap) { node_line(m, true, buf, cap); }

/* ---- structure key: everything the tree shape depends on ---- */

static uint32_t bit(bool v, unsigned n) { return v ? 1u << n : 0u; }

bool zw_home_send_limit_visible(const struct zw_model *m)
{
    return m->conn == ZW_CONN_ONLINE && !m->wallet_cached && m->have_wallet && m->wallet.known &&
           !m->wallet.legacy && (zw_ironwood_network_name(m) || m->wallet.spendable != m->wallet.private_reported);
}

static uint32_t home_bits(const struct zw_model *m)
{
    const struct zw_wallet *w = &m->wallet;
    bool known = m->have_wallet && w->known;
    bool synced = !m->wallet_cached && zw_model_synced(m, m->now_s);
    return bit(known, 10) | bit(known && w->total == 0, 11) | bit(known && w->publicf > 10, 12) |
           bit(m->bal && m->bal->any_unconfirmed, 13) | bit(synced, 14) |
           bit(m->have_wallet && m->have_chain, 15);
}

static uint64_t node_view_bits(const struct zw_model *m, size_t screen)
{
    if (screen != ZW_SCREEN_ADVANCED) return 0;
    return ((uint64_t)m->node_scan.started << 34) |
           ((uint64_t)m->node_scan.completed << 35) |
           ((uint64_t)zw_node_chart_available(&m->node_history) << 36) |
           ((uint64_t)m->node_chart_open << 37) |
           ((uint64_t)m->node_short_window << 38) |
           ((uint64_t)m->chain.have_tip_hash << 39);
}

static uint64_t token_view_bits(const struct zw_model *m, size_t screen)
{
    return ((uint64_t)zw_tokens_available(m) << 48) |
           (screen == ZW_SCREEN_TOKENS ? (uint64_t)(m->tokens_revision & 0x3fffu) << 49 : 0);
}

static bool export_menu(const struct zw_model *m)
{
    return m->menu == ZW_MENU_FILE || m->menu == ZW_MENU_MORE;
}

/* Address-book rows use free bits 29, 45 and 47. Bit 46 stays the local-switch bit. */
static uint64_t book_shape(const struct zw_model *m)
{
    unsigned n;
    if (m->menu != ZW_MENU_BOOK) return 0;
    n = m->bal ? (unsigned)m->bal->n : 0;
    if (n > 7) n = 7;
    return ((uint64_t)(n & 1u) << 29) | ((uint64_t)((n >> 1) & 1u) << 45) |
           ((uint64_t)((n >> 2) & 1u) << 47);
}

uint64_t zw_structure_key(const struct zw_model *m, size_t screen)
{
    /* Menu uses bits 6-9. STATUS is bit 9 alone. Activity ORs bit 9 only
     * while TXROW already sets bits 6-8, so the two shapes stay distinct.
     * Address book row count uses bits 29, 45 and 47. Public testnet
     * selection uses bit 63 (tokens_revision is masked to 14 bits: 49..62). */
    enum zw_conn display = zw_display_connection(m);
    bool file_menu = export_menu(m);
    uint32_t k = (uint32_t)display | (uint32_t)screen << 3 | (uint32_t)m->menu << 6 | home_bits(m);
    k |= bit(display != ZW_CONN_ONLINE && (m->have_wallet || m->have_chain), 16);
    k |= bit(zw_display_progress(m) >= 0, 17);
    k |= bit(m->profile == ZW_PROFILE_ZCLASSICD, 18);
    k |= bit(m->narrow, 19) | bit(m->about_open, 20) | bit(m->msg[0] != 0, 21);
    k |= bit(peers_of(m) == 0, 22) | bit(m->have_info && m->info.has_solps, 23);
    uint64_t sync_key = (uint64_t)zw_sync_classify(m, m->now_s) << 40;
    if (screen == ZW_SCREEN_ACTIVITY) k |= zw_activity_key_bits(m);
    return sync_key | k | bit(zw_test_coin_units(m), 27) | bit(zw_home_send_limit_visible(m), 28) |
           bit(file_menu && zw_model_can_export(m), 24) |
           bit(file_menu && m->exporting, 25) |
           bit(zw_backup_file_available(m), 26) |
           bit(screen == ZW_SCREEN_HOME && zw_ironwood_release2_chain(m), 30) |
           bit(screen == ZW_SCREEN_RECEIVE && zw_receive_address(m), 31) |
           ((uint64_t)(zw_ironwood_network_name(m) != NULL) << 32) |
           ((uint64_t)(screen == ZW_SCREEN_RECEIVE && zw_receive_can_create(m)) << 33) |
           ((uint64_t)(screen == ZW_SCREEN_RECEIVE && zw_receive_can_issue(m)) << 34) |
           ((uint64_t)(screen == ZW_SCREEN_HOME && zw_faucet_visible(m)) << 33) |
           ((uint64_t)(screen == ZW_SCREEN_HOME && m->faucet_pending) << 34) |
           ((uint64_t)(screen == ZW_SCREEN_HOME && zw_connect_progress(m) >= 0) << 44) |
           (screen == ZW_SCREEN_RECEIVE ? (uint64_t)m->rcv.revision << 35 : 0) |
           node_view_bits(m, screen) | token_view_bits(m, screen) |
           ((uint64_t)zw_local_switch_visible(m) << 46) |
           ((uint64_t)(m->requested == ZW_PROFILE_TESTNET) << 63) | book_shape(m);
}

void zw_diagnostics(const struct zw_model *m, char *buf, size_t cap)
{
    snprintf(buf, cap,
             "z23-wallet diagnostics\nnode: %s\nblocks: %lld\nheaders: %lld\nchain: %s\n"
             "peers: %lld\nversion: %s\nport: %u\ndatadir: %s\n",
             zw_node_kind(m), (long long)m->chain.blocks, (long long)m->chain.headers,
             m->chain.chain, (long long)m->net.connections, m->net.subversion, (unsigned)m->port,
             m->datadir);
}
