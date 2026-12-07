/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: JSON-RPC over the loopback HTTP client: endpoint location, the
 * zclassicd allowlist (refused calls send no bytes), the 401
 * cookie re-read (cookie credentials only), the auto profile's fall back
 * from an unreachable Z23 port to zclassicd, error mapping (-28 warming,
 * -32601 missing method) and strict reply validation. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base/cleanse.h"
#include "zw.h"

static const char *const zw_phrase_methods[] = {
    "", "z_getphraseinfo", "z_getrecoveryphrase", "z_restorefromphrase",
    "walletlock", "walletunlock", "walletencrypt", "backupwallet", "walletbackupnow"
};
static const char *const zw_legacy_pass_methods[] = {"walletpassphrase", "encryptwallet"};

/* Read-only calls permitted on legacy nodes. */
static const char *const k_legacy_allow[] = {
    "getinfo", "getblockchaininfo", "getnetworkinfo", "getpeerinfo", "getnetworksolps",
    "getwalletinfo", "getwalletsummary", "z_gettotalbalance", "listunspent", "z_listunspent",
    "z_listaddresses", "getaddressesbyaccount", "listtransactions", "z_listreceivedbyaddress",
    "gettransaction", "getblock",
};

static bool method_in(const char *method, const char *const methods[], size_t count)
{
    return zw_choice(method, methods, count) >= 0;
}

static bool common_read(const char *method)
{
    return method_in(method, k_legacy_allow, sizeof(k_legacy_allow) / sizeof(*k_legacy_allow));
}

bool zw_rpc_legacy_allowed(const char *method)
{
    static const char *const names[] = {"znam_getindexinfo", "znam_listmine", "zslp_getindexinfo", "zslp_listunspent"};
    return common_read(method) || method_in(method, names, sizeof(names) / sizeof(*names));
}

void zw_rpc_progress(struct zw_rpc *r) { atomic_store(&r->progress_ms, (long long)zw_monotonic_ms()); }

static const char *const k_send_flow[] = { "z_sendmany", "z_getoperationstatus", "z_listsendjournal",
                                           "getrawmempool" };

bool zw_rpc_send_flow_method(const char *method)
{
    return method_in(method, k_send_flow, sizeof(k_send_flow) / sizeof(*k_send_flow));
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
    zw_copy(e->message, sizeof(e->message), msg ? msg : "");
}

static bool release2_requested(const struct zw_rpc *r)
{
    return r->opt && r->opt->profile == ZW_PROFILE_RELEASE2;
}

bool zw_endpoint_matches(const struct zw_endpoint *ep, enum zw_profile profile, uint16_t port, const char *datadir)
{
    return ep->profile == profile && ep->port == port && !strcmp(ep->datadir, datadir);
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

static void zw_phrase_json_free(struct json_value *v)
{
    json_cleanse_strings(v);
    json_free(v);
}

bool zw_rpc_int_in_range(const struct json_value *v, int64_t min, int64_t max)
{
    return v && v->type == JSON_INT && v->val.i >= min && v->val.i <= max;
}

static void zw_backup_envelope_error(const char *method, const struct json_value *err, bool sensitive,
                                     struct zw_rpc_error *e)
{
    const struct json_value *c = json_get(err, "code");
    const struct json_value *m = err->type == JSON_STR ? err : json_get(err, "message");
    set_err(e, ZW_ERR_RPC, c ? (int)json_get_int(c) : 0, sensitive ? NULL : json_get_str(m));
    if (e->code == -32601) {
        size_t len = strspn(method, "abcdefghijklmnopqrstuvwxyz0123456789_");
        const char *name = len && len < 48 && !method[len] ? method : "the requested method";
        snprintf(e->message, sizeof(e->message), "RPC -32601: the node does not support %s.", name);
    }
}

static enum zw_err parse_envelope(const char *method, struct zw_buf *reply, struct json_value *result,
                                  struct zw_rpc_error *e)
{
    struct json_value root;
    json_init(&root);
    if (!reply->data || !json_read(&root, reply->data, reply->len) || root.type != JSON_OBJ) {
        zw_phrase_json_free(&root);
        set_err(e, ZW_ERR_BAD_REPLY, 0, method);
        return ZW_ERR_BAD_REPLY;
    }
    const struct json_value *err = json_get(&root, "error");
    struct json_value *res = json_get_mut(&root, "result");
    enum zw_err out = ZW_OK;
    if (err && !json_is_null(err)) {
        zw_backup_envelope_error(method, err, reply->sensitive, e);
        out = ZW_ERR_RPC;
    } else if (!res) {
        set_err(e, ZW_ERR_BAD_REPLY, 0, method);
        out = ZW_ERR_BAD_REPLY;
    } else if (result) {
        json_free(result);
        *result = *res;
        json_init(res);
    }
    if (reply->sensitive) zw_phrase_json_free(&root);
    else json_free(&root);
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
    static const char *const names[] = {"walletsummary", "wallethistory", "getblockhash", "zslp_wallet_inventory"};
    return common_read(method) || method_in(method, names, sizeof(names) / sizeof(*names));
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
    if (r->send_flow && (!r->opt->rpcport || !r->opt->datadir[0] ||
                         !zw_endpoint_matches(&r->ep, r->opt->profile, r->opt->rpcport, r->opt->datadir))) {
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

static enum zw_err exchange_sensitive(struct zw_rpc *r, const char *method, const char *params_json,
                                       struct json_value *result, struct zw_rpc_error *e, bool sensitive)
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
    struct zw_buf reply = {.sensitive = sensitive};
    int status = 0;
    enum zw_err err;
    if ((sensitive && params_json) || !strcmp(method, "z_getnewaddress") || !strcmp(method, "getnewaddress")) {
        err = zw_http_post(&r->ep, body, (size_t)n, &reply, r->deadline_ms, &status, &r->phase, r->cancel);
        zw_rpc_progress(r);
        if (err == ZW_OK && status == 401) err = ZW_ERR_AUTH;
    } else err = post_with_auth_retry(r, body, (size_t)n, &reply, &status);
    if (sensitive) memory_cleanse(body, cap);
    free(body);
    if (err == ZW_OK) {
        err = parse_envelope(method, &reply, result, e);
        if (err == ZW_ERR_BAD_REPLY && status == 403) err = ZW_ERR_AUTH;
    }
    zw_buf_free(&reply);
    return err;
}

static enum zw_err exchange(struct zw_rpc *r, const char *method, const char *params_json,
                            struct json_value *result, struct zw_rpc_error *e)
{
    return exchange_sensitive(r, method, params_json, result, e, false);
}

static bool receive_profile_ok(enum zw_profile profile)
{
    return profile == ZW_PROFILE_ZCLASSICD || profile == ZW_PROFILE_Z23;
}

/* A click binds the worker's current Z23 or zclassicd endpoint. A profile
 * change between the click and this call is refused. A fresh chain and
 * owned-address list are read before the single issuance request. */
static bool receive_endpoint(const struct zw_rpc *r, const struct zw_receive_request *req)
{
    return r->ep.valid && receive_profile_ok(req->profile) &&
           zw_endpoint_matches(&r->ep, req->profile, req->port, req->datadir) &&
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

/* Z23 reports a locked wallet as a success string, not RPC -13. */
static bool wallet_locked_text(const char *text)
{
    return text && strstr(text, "wallet is locked");
}

static enum zw_err issue_address(struct zw_rpc *r, int network, struct zw_result *out)
{
    struct json_value v = {0};
    bool transparent = out->transparent_request;
    enum zw_err e = exchange(r, transparent ? "getnewaddress" : "z_getnewaddress",
                             transparent ? "[]" : "[\"sapling\"]", &v, &out->rpc);
    const char *addr = json_get_str(&v);
    if (e == ZW_OK && wallet_locked_text(addr)) {
        set_err(&out->rpc, ZW_ERR_RPC, -13, addr);
        e = ZW_ERR_RPC;
    } else if (e == ZW_OK && transparent) {
        if (zw_receive_transparent_valid(addr, out->testnet))
            zw_copy(out->issued_transparent, sizeof(out->issued_transparent), addr);
        else e = ZW_ERR_BAD_REPLY;
    } else if (e == ZW_OK) {
        if (zw_receive_address_index(addr) == network)
            zw_copy(out->receive_addresses[network], sizeof(out->receive_addresses[0]), addr);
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

bool zw_faucet_address(struct zw_rpc *r, struct zw_faucet_job *job, struct zw_result *out)
{
    if (!r->ep.valid || !zw_endpoint_matches(&r->ep, job->profile, job->port, job->datadir)) return false;
    if (confirm_receive_chain(r, job->regtest ? "regtest" : "test", &out->rpc) != ZW_OK) return false;
    if (job->address[0]) return true;
    out->transparent_request = out->testnet = true;
    if (issue_address(r, 0, out) != ZW_OK) return false;
    memcpy(job->address, out->issued_transparent, sizeof(job->address));
    return true;
}

void zw_create_address_run(struct zw_rpc *r, const struct zw_receive_request *req, struct zw_result *out)
{
    out->kind = ZW_Q_CREATE_ADDRESS;
    out->profile = r->ep.profile;
    out->port = req->port;
    out->testnet = req->testnet;
    out->regtest = req->regtest;
    out->transparent_request = req->transparent;
    out->additional_private = req->previous_private[0] != 0;
    out->issued_transparent[0] = 0;
    zw_copy(out->datadir, sizeof(out->datadir), req->datadir);
    out->err = ZW_ERR_SEARCHING;
    if (!zw_receive_owner_mode(r->opt) || !receive_endpoint(r, req)) return;
    int network = zw_receive_network_index(req->chain);
    const char *configured = req->regtest ? "regtest" : req->testnet ? "test" : "main";
    if (network < 0 || strcmp(req->chain, configured)) return;
    out->err = confirm_receive_chain(r, req->chain, &out->rpc);
    if (out->err == ZW_OK) out->err = issue_after_chain_check(r, req, network, out);
    atomic_store(&r->phase, ZW_PHASE_IDLE);
}

/* Check the live chain before using a testnet endpoint. Ironwood also
 * requires its genesis because both Ironwood releases share that block. */
static enum zw_err zw_verify_testnet(struct zw_rpc *r, bool release2, struct json_value *chain_result,
                                    struct zw_rpc_error *e)
{
    static const char genesis[] = "0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7";
    struct json_value info = {0}, hash = {0};
    enum zw_err err = exchange(r, "getblockchaininfo", "[]", &info, e);
    const struct json_value *chain = json_get(&info, "chain");
    if (err == ZW_OK && (!chain || chain->type != JSON_STR ||
                         strcmp(json_get_str(chain), release2 ? "ironwood-rel2" : "test")))
        err = ZW_ERR_BAD_REPLY;
    if (err == ZW_OK && release2) {
        err = exchange(r, "getblockhash", "[0]", &hash, e);
        if (err == ZW_OK && (hash.type != JSON_STR || strcmp(json_get_str(&hash), genesis)))
            err = ZW_ERR_BAD_REPLY;
    }
    if (err == ZW_ERR_BAD_REPLY) set_err(e, err, 0, release2 ?
        "Expected the Ironwood testnet chain and genesis" : "Expected the public ZClassic testnet chain");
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
    bool verify = release2 || zw_public_testnet(r->opt);
    bool chain = verify && !strcmp(method, "getblockchaininfo");
    if (verify) err = zw_verify_testnet(r, release2, chain ? result : NULL, e);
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
    if (method_in(method, zw_phrase_methods + ZW_PHRASE_SHOW, ZW_BACKUP_MANAGED - ZW_PHRASE_SHOW + 1) ||
        method_in(method, zw_legacy_pass_methods, 2)) {
        set_err(e, ZW_ERR_RPC, 0, "Use the wallet's security controls");
        return ZW_ERR_RPC;
    }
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

enum zw_err zw_rpc_call_init(struct zw_rpc *r, const char *method, const char *params_json,
                             struct json_value *result, struct zw_rpc_error *e)
{
    json_init(result);
    return zw_rpc_call(r, method, params_json, result, e);
}

static bool zw_backup_read_info(struct zw_result *out, struct json_value *v)
{
    const struct json_value *a = json_get(v, "available");
    struct json_value *n = json_get_mut(v, "not_covered");
    if (!a || a->type != JSON_BOOL || !n || n->type != JSON_ARR) return false;
    out->phrase_available = json_get_bool(a);
    for (size_t i = 0; i < json_size(n); i++) {
        const char *addr = json_get_str(json_at(n, i));
        if (!addr || !*addr) return false;
    }
    out->phrase_uncovered = *n;
    json_init(n);
    return true;
}

static bool zw_backup_read_result(struct zw_result *out, struct json_value *v,
                                  const struct zw_phrase_job *job)
{
    if (job->op == ZW_PHRASE_RESTORE) {
        const struct json_value *t = json_get(v, "transparent"), *z = json_get(v, "sapling");
        out->phrase_count = json_size(t) + json_size(z);
        return t && t->type == JSON_ARR && z && z->type == JSON_ARR;
    }
    const char *fp = json_get_str(json_get(v, "fingerprint"));
    if (!fp || (*fp ? !zw_backup_fingerprint(fp) : job->op != ZW_PHRASE_INFO)) return false;
    zw_copy(out->phrase_fingerprint, sizeof(out->phrase_fingerprint), fp);
    if (job->op == ZW_PHRASE_INFO)
        return zw_backup_read_info(out, v) && (!out->phrase_available || *fp);
    const char *text = json_get_str(json_get(v, "phrase"));
    if (!text || !*text) return false;
    size_t len = strlen(text);
    if (len >= sizeof(out->phrase_text)) return false;
    memcpy(out->phrase_text, text, len + 1);
    return true;
}

static void zw_backup_file_exchange(struct zw_rpc *r, const struct zw_phrase_job *job, struct zw_result *out)
{
    bool managed = job->op == ZW_BACKUP_MANAGED;
    struct json_value v = {0};
    uint32_t deadline = r->deadline_ms;
    r->deadline_ms = 60000;
    out->err = exchange_sensitive(r, zw_phrase_methods[job->op], managed ? "[]" : job->params, &v, &out->rpc, true);
    r->deadline_ms = deadline;
    if (out->err == ZW_OK && managed && !json_get_bool(json_get(&v, "ok")))
        set_err(&out->rpc, out->err = ZW_ERR_RPC, 0, "Check the node's wallet backup settings.");
    if (out->err == ZW_OK && r->ep.profile == ZW_PROFILE_ZCLASSICD) {
        const char *path = json_get_str(&v);
        if (path && *path) zw_copy(out->phrase_text, sizeof(out->phrase_text), path);
        else out->err = ZW_ERR_BAD_REPLY;
    }
    json_free(&v);
}

static void zw_phrase_exchange(struct zw_rpc *r, const struct zw_phrase_job *job, struct zw_result *out)
{
    if (job->op >= ZW_BACKUP_FILE) {
        zw_backup_file_exchange(r, job, out);
        return;
    }
    bool restore = job->op == ZW_PHRASE_RESTORE;
    bool lock = job->op >= ZW_LOCK_NOW;
    const char *method = zw_phrase_methods[job->op];
    if (r->ep.profile == ZW_PROFILE_ZCLASSICD && job->op >= ZW_LOCK_UNLOCK)
        method = zw_legacy_pass_methods[job->op - ZW_LOCK_UNLOCK];
    uint32_t deadline = r->deadline_ms;
    if (restore) r->deadline_ms = 30 * 60 * 1000; /* Beta15 scans from genesis. */
    struct json_value v = {0};
    out->err = exchange_sensitive(r, method, job->op >= ZW_PHRASE_RESTORE ? job->params : NULL, lock ? NULL : &v,
                                   &out->rpc, job->op != ZW_PHRASE_INFO);
    r->deadline_ms = deadline;
    if (lock) return;
    if (out->err == ZW_OK && !zw_backup_read_result(out, &v, job)) out->err = ZW_ERR_BAD_REPLY;
    if (job->op == ZW_PHRASE_INFO) json_free(&v);
    else zw_phrase_json_free(&v);
}

void zw_phrase_rpc(struct zw_rpc *r, const struct zw_phrase_job *job, struct zw_result *out)
{
    out->kind = ZW_Q_PHRASE;
    out->phrase_op = job->op;
    out->err = ZW_ERR_SEARCHING;
    if (job->op >= ZW_LOCK_NOW && !zw_receive_owner_mode(r->opt)) return;
    if (release2_requested(r) || !zw_rpc_ensure(r) ||
        !zw_endpoint_matches(&r->ep, job->profile, job->port, job->datadir)) {
        atomic_store(&r->phase, ZW_PHASE_IDLE);
        return;
    }
    out->err = zw_public_testnet(r->opt) ? zw_verify_testnet(r, false, NULL, &out->rpc) : ZW_OK;
    if (out->err == ZW_OK) zw_phrase_exchange(r, job, out);
    int phase = atomic_exchange(&r->phase, ZW_PHASE_IDLE);
    (void)after_failure(r, out->err, phase);
}
