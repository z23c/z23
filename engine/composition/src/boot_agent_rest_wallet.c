/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Project private, read-only wallet and node state for Agent REST. */

#include "config/boot_agent_rest.h"
#include "encoding/utilstrencodings.h"
#include "wallet/wallet_phrase.h"

#include <math.h>
#include <string.h>

bool boot_agent_rest_snapshot_rpc(const struct rpc_http_rest_request *req, const char *method,
                                 struct json_value *result, enum json_type type)
{
    struct json_value params = {0};
    json_set_array(&params);
    bool ok = req->rpc_table && rpc_table_execute(req->rpc_table, method, &params, result)
        && result->type == type;
    json_free(&params);
    if (!ok)
        json_set_null(result);
    return ok;
}

static int64_t snapshot_count(const struct json_value *value)
{
    int64_t count = json_get_int(value);
    return count > 0 ? count : 0;
}

static int64_t snapshot_amount(const struct json_value *object, const char *key)
{
    int64_t amount;
    return ParseFixedPoint(json_get_str(json_get(object, key)), 8, &amount) && amount >= 0
        ? amount : 0;
}

static double snapshot_number(const struct json_value *value)
{
    double number = json_get_real(value);
    return isfinite(number) && number > 0 ? number : 0.0;
}

static int snapshot_warmup_progress(char *phase)
{
    static const struct { const char *name; int percent; } stages[] = {
        {"Opening database", 5},
        {"Loading wallet", 20},
        {"Loading Sapling parameters", 40},
        {"Loading block index", 65},
        {"Restoring chain state", 85},
        {"Starting services", 95},
    };
    bool visible = false;
    for (char *p = phase; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c < 32 || c > 126)
            *p = ' ';
        visible |= *p != ' ';
    }
    if (!visible)
        memcpy(phase, "starting", sizeof("starting"));
    for (size_t i = 0; i < sizeof(stages) / sizeof(*stages); ++i)
        if (strcmp(phase, stages[i].name) == 0)
            return stages[i].percent;
    return 10;
}

bool boot_agent_rest_snapshot_status(struct json_value *out, char *warmup,
                                     bool serving, bool ibd, const struct json_value *chain)
{
    double progress = snapshot_number(json_get(chain, "verificationprogress"));
    int percent = 0;
    const char *phase = "starting";
    if (warmup) {
        percent = snapshot_warmup_progress(warmup);
        phase = warmup;
    } else if (serving) {
        phase = ibd ? "syncing" : "ready";
        percent = !ibd ? 100 : progress >= 0.99 ? 99 : (int)(progress * 100);
    }
    return json_push_kv_bool(out, "serving", serving && !warmup) &&
        json_push_kv_str(out, "phase", phase) &&
        json_push_kv_int(out, "progress_pct", percent);
}

static bool snapshot_chain(const struct rpc_http_rest_request *req, struct json_value *out,
                           const struct json_value *chain, bool ibd)
{
    struct json_value peers = {0}, rate = {0};
    if (chain->type == JSON_OBJ) {
        (void)boot_agent_rest_snapshot_rpc(req, "getconnectioncount", &peers, JSON_INT);
        (void)boot_agent_rest_snapshot_rpc(req, "getnetworksolps", &rate, JSON_INT);
    }
    json_set_object(out);
    bool ok = json_push_kv_str(out, "chain", json_get_str(json_get(chain, "chain"))) &&
        json_push_kv_int(out, "blocks", snapshot_count(json_get(chain, "blocks"))) &&
        json_push_kv_int(out, "headers", snapshot_count(json_get(chain, "headers"))) &&
        json_push_kv_int(out, "best_time", snapshot_count(json_get(chain, "tiptime"))) &&
        json_push_kv_bool(out, "ibd", ibd) &&
        json_push_kv_int(out, "peers", snapshot_count(&peers)) &&
        json_push_kv_real(out, "solps", snapshot_number(&rate)) &&
        json_push_kv_real(out, "difficulty", snapshot_number(json_get(chain, "difficulty")));
    json_free(&peers);
    json_free(&rate);
    return ok;
}

static bool snapshot_wallet(const struct rpc_http_rest_request *req, struct json_value *out,
                            const struct json_value *wallet)
{
    struct json_value balance = {0}, phrase = {0};
    bool totals = wallet->type == JSON_OBJ &&
        boot_agent_rest_snapshot_rpc(req, "z_gettotalbalance", &balance, JSON_OBJ);
    int64_t transparent = totals ? snapshot_amount(&balance, "transparent") :
        snapshot_amount(wallet, "balance");
    if (wallet->type == JSON_OBJ)
        (void)boot_agent_rest_snapshot_rpc(req, "z_getphraseinfo", &phrase, JSON_OBJ);
    bool available = json_get_bool(json_get(&phrase, "available"));
    const char *fingerprint = json_get_str(json_get(&phrase, "fingerprint"));
    bool valid = available && strlen(fingerprint) == WALLET_PHRASE_FINGERPRINT_SIZE - 1 &&
        IsHex(fingerprint);
    json_set_object(out);
    bool ok = json_push_kv_int(out, "private_zat", snapshot_amount(&balance, "private")) &&
        json_push_kv_int(out, "transparent_zat", transparent) &&
        json_push_kv_int(out, "pending_zat", snapshot_amount(wallet, "unconfirmed_balance")) &&
        json_push_kv_int(out, "tx_count", snapshot_count(json_get(wallet, "txcount"))) &&
        json_push_kv_bool(out, "locked", json_get_bool(json_get(json_get(wallet, "lock"), "locked"))) &&
        json_push_kv_int(out, "scanned_height",
            snapshot_count(json_get(json_get(wallet, "scan"), "scanned_through"))) &&
        json_push_kv_bool(out, "phrase_avail", available) &&
        json_push_kv_str(out, "phrase_fp", valid ? fingerprint : "");
    json_free(&phrase);
    json_free(&balance);
    return ok;
}

bool boot_agent_rest_snapshot(const struct rpc_http_rest_request *req,
                             bool include_wallet, struct json_value *out)
{
    struct json_value chain = {0}, wallet = {0}, status = {0};
    struct json_value chain_view = {0}, wallet_view = {0};
    char phase[256];
    bool warming = rpc_is_in_warmup(phase, sizeof(phase));
    bool chain_ready = !warming && boot_agent_rest_snapshot_rpc(req, "getblockchaininfo", &chain, JSON_OBJ);
    bool serving = chain_ready && (!include_wallet ||
        boot_agent_rest_snapshot_rpc(req, "getwalletinfo", &wallet, JSON_OBJ));
    bool ibd = !chain_ready || json_get_bool(json_get(&chain, "initialblockdownload"));
    json_set_object(out);
    json_set_object(&status);
    bool ok = boot_agent_rest_snapshot_status(&status, warming ? phase : NULL,
                                              serving, ibd, &chain) &&
        snapshot_chain(req, &chain_view, &chain, ibd) &&
        json_push_kv(out, "status", &status) &&
        json_push_kv(out, "chain", &chain_view) &&
        (!include_wallet || (snapshot_wallet(req, &wallet_view, &wallet) &&
                             json_push_kv(out, "wallet", &wallet_view)));
    json_free(&wallet_view);
    json_free(&chain_view);
    json_free(&status);
    json_free(&wallet);
    json_free(&chain);
    return ok;
}

bool boot_agent_rest_wallet(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp)
{
    if (strcmp(req->path, BOOT_AGENT_REST_WALLET_SNAPSHOT) != 0)
        return false;
    if (req->principal == RPC_REST_PRINCIPAL_PUBLIC)
        return boot_agent_rest_auth_required(resp);
    if (strcmp(req->method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Use GET for this route");
    if (!(req->caps & RPC_REST_CAP_OPERATOR_READ))
        return boot_agent_rest_require_denied(req, resp, "operator_read");
    struct json_value out = {0};
    resp->content_type = "application/json";
    bool answered = boot_agent_rest_snapshot(req, true, &out)
        ? boot_agent_rest_json(resp, 200, &out)
        : boot_agent_rest_error(resp, 500, "RESPONSE_FAILED", "Could not build wallet snapshot");
    json_free(&out);
    return answered;
}
