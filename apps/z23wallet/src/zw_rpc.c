/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: JSON-RPC over the loopback HTTP client: endpoint location, the
 * zclassicd allowlist (refused calls send no bytes), the 401
 * cookie re-read (cookie credentials only), the auto profile's fall back
 * from an unreachable Z23 port to zclassicd, error mapping (-28 warming,
 * -32601 missing method) and strict reply validation. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zw.h"

/* Read-only calls permitted on legacy nodes. */
static const char *const k_legacy_allow[] = {
    "getinfo", "getblockchaininfo", "getnetworkinfo", "getpeerinfo", "getnetworksolps",
    "getwalletinfo", "getwalletsummary", "z_gettotalbalance", "listunspent", "z_listunspent",
    "z_listaddresses", "getaddressesbyaccount", "listtransactions", "z_listreceivedbyaddress",
    "gettransaction", "getblock",
};

static bool common_read(const char *method)
{
    for (size_t i = 0; i < sizeof(k_legacy_allow) / sizeof(k_legacy_allow[0]); i++)
        if (!strcmp(method, k_legacy_allow[i])) return true;
    return false;
}

bool zw_rpc_legacy_allowed(const char *method)
{
    return common_read(method) || !strcmp(method, "znam_getindexinfo") || !strcmp(method, "znam_listmine") ||
           !strcmp(method, "zslp_getindexinfo") || !strcmp(method, "zslp_listunspent");
}

void zw_rpc_progress(struct zw_rpc *r) { atomic_store(&r->progress_ms, (long long)zw_monotonic_ms()); }

static const char *const k_send_flow[] = { "z_sendmany", "z_getoperationstatus", "z_listsendjournal",
                                           "getrawmempool" };

bool zw_rpc_send_flow_method(const char *method)
{
    for (size_t i = 0; i < sizeof(k_send_flow) / sizeof(k_send_flow[0]); i++)
        if (!strcmp(method, k_send_flow[i])) return true;
    return false;
}

bool zw_rpc_send_flow_allowed(const char *method, bool may_send, bool send_flow)
{
    if (!strcmp(method, "z_sendmany")) return may_send;
    return send_flow && zw_rpc_send_flow_method(method);
}

static void set_err(struct zw_rpc_error *e, enum zw_err kind, int code, const char *msg)
{
    e->kind = kind;
    e->code = code;
    snprintf(e->message, sizeof(e->message), "%s", msg ? msg : "");
}

static bool release2_requested(const struct zw_rpc *r)
{
    return r->opt && r->opt->profile == ZW_PROFILE_RELEASE2;
}

/* One POST; a 401 re-reads the cookie once, but only when the cookie supplied
 * the credentials: conf credentials are never replaced by a (stale) cookie. */
static enum zw_err post_with_auth_retry(struct zw_rpc *r, const char *body, size_t len,
                                        struct zw_buf *reply, int *status)
{
    enum zw_err e = zw_http_post(&r->ep, body, len, reply, r->deadline_ms, status, &r->phase, r->cancel);
    zw_rpc_progress(r);
    if (e != ZW_OK || *status != 401) return e;
    if (release2_requested(r) || r->ep.cred_src != ZW_CRED_COOKIE) return ZW_ERR_AUTH;
    zw_log("rpc: 401, re-reading the cookie once");
    zw_buf_free(reply);
    if (zw_cookie_load(&r->ep))
        e = zw_http_post(&r->ep, body, len, reply, r->deadline_ms, status, &r->phase, r->cancel);
    zw_rpc_progress(r);
    return e == ZW_OK && *status == 401 ? ZW_ERR_AUTH : e;
}

static enum zw_err parse_envelope(const char *method, struct zw_buf *reply, struct json_value *result,
                                  struct zw_rpc_error *e)
{
    struct json_value root;
    json_init(&root);
    if (!reply->data || !json_read(&root, reply->data, reply->len) || root.type != JSON_OBJ) {
        json_free(&root);
        set_err(e, ZW_ERR_BAD_REPLY, 0, method);
        return ZW_ERR_BAD_REPLY;
    }
    const struct json_value *err = json_get(&root, "error");
    const struct json_value *res = json_get(&root, "result");
    enum zw_err out = ZW_OK;
    if (err && !json_is_null(err)) {
        const struct json_value *c = json_get(err, "code");
        const struct json_value *m = err->type == JSON_STR ? err : json_get(err, "message");
        set_err(e, ZW_ERR_RPC, c ? (int)json_get_int(c) : 0,
                json_get_str(m));
        if (e->code == -32601) {
            size_t len = strspn(method, "abcdefghijklmnopqrstuvwxyz0123456789_");
            const char *name = len && len < 48 && !method[len] ? method : "the requested method";
            snprintf(e->message, sizeof(e->message), "RPC -32601: the node does not support %s.", name);
        }
        out = ZW_ERR_RPC;
    } else if (!res) {
        set_err(e, ZW_ERR_BAD_REPLY, 0, method);
        out = ZW_ERR_BAD_REPLY;
    } else if (result) {
        json_copy(result, res);
    }
    json_free(&root);
    return out;
}

/* Locate; in auto mode a Z23 node that refused hands over to zclassicd. */
bool zw_rpc_ensure(struct zw_rpc *r)
{
    if (r->ep.valid) return true;
    atomic_store(&r->phase, ZW_PHASE_LOCATE);
    if (r->opt->profile == ZW_PROFILE_AUTO && r->z23_refused) {
        struct zw_options legacy = *r->opt;
        legacy.profile = ZW_PROFILE_ZCLASSICD;
        legacy.datadir[0] = 0; /* --datadir named the Z23 folder */
        if (zw_locate(&legacy, &r->ep, &r->report)) return true;
        r->z23_refused = false; /* nothing legacy either: look for Z23 again next time */
    }
    return zw_locate(r->opt, &r->ep, &r->report);
}

/* Nobody is listening on the port. A loopback connect that does not finish
 * within the connect cap counts too: Windows retries the SYN after a reset and
 * reports "refused" only after about 2 s, past the cap (R7: a Z23 node is
 * preferred only if its port answers). */
bool zw_rpc_unreachable(enum zw_err err, int fail_phase)
{
    return err == ZW_ERR_REFUSED || (err == ZW_ERR_TIMEOUT && fail_phase == ZW_PHASE_CONNECT);
}

/* A failure decides where the next call looks for the node. True when this
 * failure just handed the auto profile over from Z23 to zclassicd. */
static bool after_failure(struct zw_rpc *r, enum zw_err err, int fail_phase)
{
    bool handover = zw_rpc_unreachable(err, fail_phase) && r->ep.profile == ZW_PROFILE_Z23 &&
                    r->opt->profile == ZW_PROFILE_AUTO && !r->z23_refused;
    if (handover) r->z23_refused = true;
    if (err == ZW_ERR_REFUSED || err == ZW_ERR_AUTH || err == ZW_ERR_TIMEOUT) r->ep.valid = false; /* locate again */
    return handover;
}

static bool release2_read_allowed(const char *method)
{
    return common_read(method) || !strcmp(method, "walletsummary") ||
           !strcmp(method, "wallethistory") || !strcmp(method, "getblockhash") ||
           !strcmp(method, "zslp_wallet_inventory");
}

/* SEARCHING, a z_sendmany outside the send runner, or the client-side
 * refusal of a non-allowlisted zclassicd call. */
static enum zw_err precheck(struct zw_rpc *r, const char *method, struct zw_rpc_error *e)
{
    if (release2_requested(r) && !release2_read_allowed(method)) {
        set_err(e, ZW_ERR_RPC, 0, "The Ironwood testnet wallet connection supports reads only");
        return ZW_ERR_RPC;
    }
    bool send_call = zw_rpc_send_flow_method(method);
    if (send_call && !zw_rpc_send_flow_allowed(method, r->may_send, r->send_flow)) { /* no bytes leave */
        char m[150];
        snprintf(m, sizeof(m), "%.24s is not allowed against zclassicd (or any node) outside a payment confirmed in Send",
                 method);
        zw_log("rpc: refused %s outside the confirmed send flow", method);
        set_err(e, ZW_ERR_RPC, 0, m);
        return ZW_ERR_RPC;
    }
    bool found = zw_rpc_ensure(r);
    zw_rpc_progress(r);
    if (!found) {
        atomic_store(&r->phase, ZW_PHASE_IDLE);
        set_err(e, ZW_ERR_SEARCHING, 0, "no node found");
        return ZW_ERR_SEARCHING;
    }
    if (r->send_flow && (r->ep.profile != r->opt->profile || !r->opt->rpcport ||
                         r->ep.port != r->opt->rpcport || !r->opt->datadir[0] ||
                         strcmp(r->ep.datadir, r->opt->datadir))) {
        zw_endpoint_wipe(&r->ep);
        r->ep.valid = false;
        atomic_store(&r->phase, ZW_PHASE_IDLE);
        set_err(e, ZW_ERR_SEARCHING, 0, "the original payment endpoint is unavailable");
        return ZW_ERR_SEARCHING;
    }
    if (r->ep.profile == ZW_PROFILE_ZCLASSICD && !send_call && !zw_rpc_legacy_allowed(method)) {
        char m[160];
        snprintf(m, sizeof(m), "%.64s is not allowed against zclassicd", method);
        zw_log("rpc: refused %s (not on the zclassicd allowlist)", method);
        set_err(e, ZW_ERR_RPC, 0, m);
        return ZW_ERR_RPC;
    }
    return ZW_OK;
}

static enum zw_err exchange(struct zw_rpc *r, const char *method, const char *params_json,
                            struct json_value *result, struct zw_rpc_error *e)
{
    const char *params = params_json ? params_json : "[]";
    size_t cap = strlen(params) + strlen(method) + 96; /* a send with memos is a few KiB */
    char *body = cap <= 65536 ? malloc(cap) : NULL;
    if (!body) {
        set_err(e, ZW_ERR_IO, 0, "request too large");
        return ZW_ERR_IO;
    }
    int n = snprintf(body, cap, "{\"jsonrpc\":\"1.0\",\"id\":%u,\"method\":\"%s\",\"params\":%s}",
                     (unsigned)++r->next_id, method, params);
    struct zw_buf reply = {0};
    int status = 0;
    enum zw_err err;
    if (!strcmp(method, "z_getnewaddress") || !strcmp(method, "getnewaddress")) {
        err = zw_http_post(&r->ep, body, (size_t)n, &reply, r->deadline_ms, &status, &r->phase, r->cancel);
        zw_rpc_progress(r);
        if (err == ZW_OK && status == 401) err = ZW_ERR_AUTH;
    } else err = post_with_auth_retry(r, body, (size_t)n, &reply, &status);
    free(body);
    if (err == ZW_OK) {
        err = parse_envelope(method, &reply, result, e);
        if (err == ZW_ERR_BAD_REPLY && status == 403) err = ZW_ERR_AUTH;
    }
    zw_buf_free(&reply);
    return err;
}

/* A click binds the read worker's current legacy endpoint. A fresh chain and
 * owned-address list are read before the single issuance request. */
static bool receive_endpoint(const struct zw_rpc *r, const struct zw_receive_request *req)
{
    return r->ep.valid && r->ep.profile == ZW_PROFILE_ZCLASSICD &&
           r->ep.port == req->port && !strcmp(r->ep.datadir, req->datadir) &&
           r->ep.regtest == req->regtest && (r->ep.testnet || r->ep.regtest) == req->testnet;
}

static enum zw_err confirm_receive_chain(struct zw_rpc *r, const char *expected, struct zw_rpc_error *error)
{
    struct json_value v = {0};
    enum zw_err e = exchange(r, "getblockchaininfo", "[]", &v, error);
    const char *chain = json_get_str(json_get(&v, "chain"));
    if (e == ZW_OK && (!chain || strcmp(chain, expected))) e = ZW_ERR_BAD_REPLY;
    json_free(&v);
    return e;
}

static enum zw_err issue_address(struct zw_rpc *r, int network, struct zw_result *out)
{
    struct json_value v = {0};
    bool transparent = out->transparent_request;
    enum zw_err e = exchange(r, transparent ? "getnewaddress" : "z_getnewaddress",
                             transparent ? "[]" : "[\"sapling\"]", &v, &out->rpc);
    const char *addr = json_get_str(&v);
    if (e == ZW_OK && transparent) {
        if (zw_receive_transparent_valid(addr, out->testnet))
            snprintf(out->issued_transparent, sizeof(out->issued_transparent), "%s", addr);
        else e = ZW_ERR_BAD_REPLY;
    } else if (e == ZW_OK) {
        if (zw_receive_address_index(addr) == network)
            snprintf(out->receive_addresses[network], sizeof(out->receive_addresses[0]), "%s", addr);
        else e = ZW_ERR_BAD_REPLY;
    }
    json_free(&v);
    return e;
}

static enum zw_err issue_after_chain_check(struct zw_rpc *r, const struct zw_receive_request *req,
                                           int network, struct zw_result *out)
{
    if (out->additional_private && (req->transparent || zw_receive_address_index(req->previous_private) != network))
        return ZW_ERR_BAD_REPLY;
    if (!req->transparent) {
        enum zw_err e = zw_q_receive_before_create(r, network, req->previous_private, out);
        if (e != ZW_OK) return e;
    }
    if (!receive_endpoint(r, req)) return ZW_ERR_SEARCHING;
    if (!req->transparent && !out->additional_private && out->receive_addresses[network][0]) return ZW_OK;
    enum zw_err e = issue_address(r, network, out);
    if (e == ZW_OK && out->additional_private && zw_receive_result_has(out, out->receive_addresses[network]))
        return ZW_ERR_BAD_REPLY;
    return e;
}

void zw_create_address_run(struct zw_rpc *r, const struct zw_receive_request *req, struct zw_result *out)
{
    out->kind = ZW_Q_CREATE_ADDRESS;
    out->profile = ZW_PROFILE_ZCLASSICD;
    out->port = req->port;
    out->testnet = req->testnet;
    out->regtest = req->regtest;
    out->transparent_request = req->transparent;
    out->additional_private = req->previous_private[0] != 0;
    out->issued_transparent[0] = 0;
    snprintf(out->datadir, sizeof(out->datadir), "%s", req->datadir);
    out->err = ZW_ERR_SEARCHING;
    if (!zw_receive_owner_mode(r->opt) || !receive_endpoint(r, req)) return;
    int network = zw_receive_network_index(req->chain);
    const char *configured = req->regtest ? "regtest" : req->testnet ? "test" : "main";
    if (network < 0 || strcmp(req->chain, configured)) return;
    out->err = confirm_receive_chain(r, req->chain, &out->rpc);
    if (out->err == ZW_OK) out->err = issue_after_chain_check(r, req, network, out);
    atomic_store(&r->phase, ZW_PHASE_IDLE);
}

/* The release shares genesis with original Ironwood. Require both facts before
 * each read, including after the authenticated loopback service restarts. */
static enum zw_err verify_release2(struct zw_rpc *r, struct json_value *chain_result,
                                   struct zw_rpc_error *e)
{
    static const char genesis[] = "0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7";
    struct json_value info = {0}, hash = {0};
    enum zw_err err = exchange(r, "getblockchaininfo", "[]", &info, e);
    const struct json_value *chain = json_get(&info, "chain");
    if (err == ZW_OK && (!chain || chain->type != JSON_STR || strcmp(json_get_str(chain), "ironwood-rel2")))
        err = ZW_ERR_BAD_REPLY;
    if (err == ZW_OK) {
        err = exchange(r, "getblockhash", "[0]", &hash, e);
        if (err == ZW_OK && (hash.type != JSON_STR || strcmp(json_get_str(&hash), genesis)))
            err = ZW_ERR_BAD_REPLY;
    }
    if (err == ZW_ERR_BAD_REPLY) set_err(e, err, 0, "Expected the Ironwood testnet chain and genesis");
    if (err == ZW_OK && chain_result) {
        json_free(chain_result);
        *chain_result = info;
        json_init(&info);
    }
    json_free(&hash);
    json_free(&info);
    return err;
}

static enum zw_err rpc_call_once(struct zw_rpc *r, const char *method, const char *params_json,
                             struct json_value *result, struct zw_rpc_error *e, bool *handover)
{
    set_err(e, ZW_OK, 0, "");
    enum zw_err err = precheck(r, method, e);
    if (err != ZW_OK) return err;
    bool release2 = release2_requested(r);
    bool chain = release2 && !strcmp(method, "getblockchaininfo");
    if (release2) err = verify_release2(r, chain ? result : NULL, e);
    if (err == ZW_OK && !chain) err = exchange(r, method, params_json, result, e);
    int fail_phase = atomic_exchange(&r->phase, ZW_PHASE_IDLE);
    if (err != ZW_OK && e->kind == ZW_OK) set_err(e, err, 0, method);
    *handover = after_failure(r, err, fail_phase);
    return err;
}

enum zw_err zw_rpc_inventory_read(struct zw_rpc *r, const char *method, const char *params,
                                  struct json_value *v, struct zw_rpc_error *e)
{
    if (strcmp(method, "zslp_wallet_inventory") && strcmp(method, "zslp_getindexinfo") &&
        strcmp(method, "zslp_listunspent")) {
        set_err(e, ZW_ERR_RPC, 0, "Unknown token inventory read");
        return ZW_ERR_RPC;
    }
    /* Keep an inventory read on the endpoint selected by the wallet query. */
    bool handover = false;
    return rpc_call_once(r, method, params, v, e, &handover);
}

/* When the auto profile's Z23 port turns out dead, the same call is asked of
 * zclassicd at once (still under its read-only allowlist), so Home does not
 * wait a poll interval for the fall back. */
enum zw_err zw_rpc_call(struct zw_rpc *r, const char *method, const char *params_json,
                        struct json_value *result, struct zw_rpc_error *e)
{
    if (!strcmp(method, "z_getnewaddress") || !strcmp(method, "getnewaddress")) {
        set_err(e, ZW_ERR_RPC, 0, "Create addresses on the Receive screen");
        return ZW_ERR_RPC;
    }
    bool handover = false;
    enum zw_err err = rpc_call_once(r, method, params_json, result, e, &handover);
    if (!handover) return err;
    zw_log("rpc: Z23 port did not answer; trying zclassicd");
    return rpc_call_once(r, method, params_json, result, e, &handover);
}
