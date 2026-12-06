/* Copyright (c) 2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "rpc/client.h"
#include "controllers/rpc_client.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "encoding/utilstrencodings.h"
#include "platform/socket_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

struct convert_param {
    const char *method;
    int idx;
};

static const struct convert_param convert_table[] = {
    { "stop", 0 },
    { "setmocktime", 0 },
    { "getaddednodeinfo", 0 },
    { "setgenerate", 0 },
    { "setgenerate", 1 },
    { "generate", 0 },
    { "generatetoaddress", 0 },
    { "generatetoaddress", 2 },
    { "getnetworkhashps", 0 },
    { "getnetworkhashps", 1 },
    { "getnetworksolps", 0 },
    { "getnetworksolps", 1 },
    { "sendtoaddress", 1 },
    { "sendtoaddress", 4 },
    { "settxfee", 0 },
    { "getreceivedbyaddress", 1 },
    { "listreceivedbyaddress", 0 },
    { "listreceivedbyaddress", 1 },
    { "listreceivedbyaddress", 2 },
    { "getbalance", 1 },
    { "getbalance", 2 },
    { "getblockhash", 0 },
    { "move", 2 },
    { "move", 3 },
    { "sendfrom", 2 },
    { "sendfrom", 3 },
    { "listtransactions", 1 },
    { "listtransactions", 2 },
    { "listtransactions", 3 },
    { "walletpassphrase", 1 },
    { "getblocktemplate", 0 },
    { "getballotcatalog", 1 },
    { "getballotcatalog", 2 },
    { "getballotcatalog", 3 },
    { "getballotcatalog", 4 },
    { "getballotstatus", 1 },
    { "getballotstatus", 2 },
    { "getballotstatus", 3 },
    { "getballotstatus", 4 },
    { "listsinceblock", 1 },
    { "listsinceblock", 2 },
    { "sendmany", 1 },
    { "sendmany", 2 },
    { "sendmany", 4 },
    { "addmultisigaddress", 0 },
    { "addmultisigaddress", 1 },
    { "createmultisig", 0 },
    { "createmultisig", 1 },
    { "listunspent", 0 },
    { "listunspent", 1 },
    { "listunspent", 2 },
    { "getblock", 1 },
    { "getblockheader", 1 },
    { "gettransaction", 1 },
    { "getrawtransaction", 1 },
    { "createrawtransaction", 0 },
    { "createrawtransaction", 1 },
    { "createrawtransaction", 2 },
    { "createrawtransaction", 3 },
    { "signrawtransaction", 1 },
    { "signrawtransaction", 2 },
    { "sendrawtransaction", 1 },
    { "fundrawtransaction", 1 },
    { "gettxout", 1 },
    { "gettxout", 2 },
    { "gettxoutproof", 0 },
    { "lockunspent", 0 },
    { "lockunspent", 1 },
    { "importprivkey", 2 },
    { "importprivkey", 3 },
    { "rescanblockchain", 0 },
    { "rescanblockchain", 1 },
    { "importaddress", 2 },
    { "verifychain", 0 },
    { "verifychain", 1 },
    { "keypoolrefill", 0 },
    { "getrawmempool", 0 },
    { "estimatefee", 0 },
    { "estimatepriority", 0 },
    { "prioritisetransaction", 1 },
    { "prioritisetransaction", 2 },
    { "setban", 2 },
    { "setban", 3 },
    { "getblocksubsidy", 0 },
    { "z_listaddresses", 0 },
    { "z_listreceivedbyaddress", 1 },
    { "z_listunspent", 0 },
    { "z_listunspent", 1 },
    { "z_listunspent", 2 },
    { "z_listunspent", 3 },
    { "z_getbalance", 1 },
    { "z_gettotalbalance", 0 },
    { "z_gettotalbalance", 1 },
    { "z_gettotalbalance", 2 },
    { "z_mergetoaddress", 0 },
    { "z_mergetoaddress", 2 },
    { "z_mergetoaddress", 3 },
    { "z_mergetoaddress", 4 },
    { "z_sendmany", 1 },
    { "z_sendmany", 2 },
    { "z_sendmany", 3 },
    { "z_shieldcoinbase", 2 },
    { "z_shieldcoinbase", 3 },
    { "z_getoperationstatus", 0 },
    { "z_getoperationresult", 0 },
    { "z_importkey", 2 },
    { "z_restorefromphrase", 1 },
    { "z_importviewingkey", 2 },
    { "z_getpaymentdisclosure", 1 },
    { "z_getpaymentdisclosure", 2 },
    /* Agent-session actions take a structured policy/custody object as their
     * second argument.  Without this row zclassic-cli quoted the JSON and the
     * node correctly refused it as "second param must be an object", forcing
     * agents to bypass the supported client for custody discovery. */
    { "agentsession", 1 },
    /* msg_send's first argument is a numeric peer ID on the default p2p
     * channel. rpc_msg_send() in messaging_controller.c reads it with
     * json_get_int(), which silently returns 0 for a JSON string, so
     * without this row `z23 msg_send <peer_id> "text"` looked up
     * peer 0 for every peer ID and always failed with "Peer not found or
     * disconnected". The onchain channel's recipient (a z-address string)
     * is excluded from this conversion in rpc_convert_values() below,
     * which can see the "onchain" channel argument this static table
     * cannot. */
    { "msg_send", 0 },
    /* msg_inbox / msg_inbox_index take one truthiness argument, and both
     * handlers read it with json_get_int(...) != 0 (msg_inbox_unread_only
     * in messaging_controller.c), not json_get_bool(). Without these rows
     * the argument was sent as a JSON string, json_get_int() returned 0
     * for it regardless of value, and `unread_only` could never be set
     * from the command line. */
    { "msg_inbox", 0 },
    { "msg_inbox_index", 0 }
};

#define NUM_CONVERT_PARAMS \
    (sizeof(convert_table) / sizeof(convert_table[0]))

bool rpc_should_convert_param(const char *method, int param_idx)
{
    for (size_t i = 0; i < NUM_CONVERT_PARAMS; i++)
        if (convert_table[i].idx == param_idx &&
            strcmp(convert_table[i].method, method) == 0)
            return true;
    return false;
}

/* msg_send's recipient (argument 0) is numeric only on the default p2p
 * channel; on the onchain channel (argument 2 == "onchain") it is a
 * z-address string. json_read() requires JSON syntax, so converting an
 * unquoted address would refuse every onchain send with "Failed to parse
 * parameters". The (method, idx) table above cannot see argument 2, so the
 * exclusion lives here where the whole argument list is visible. */
static bool rpc_msg_send_recipient_is_onchain_string(const char *method,
                                                     const char **str_params,
                                                     size_t num_params)
{
    return strcmp(method, "msg_send") == 0 && num_params >= 3 &&
           str_params[2] != NULL && strcmp(str_params[2], "onchain") == 0;
}

static bool rpc_push_string_param(struct json_value *result, const char *arg,
                                  size_t index)
{
    struct json_value sv;
    json_init(&sv);
    /* json_heap_strdup consults the fault hook itself: no modeled refusal
     * here, or one armed fire would be consumed twice and invert which
     * parameter fails. */
    json_set_str(&sv, arg);
    /* NULL caller arguments retain the existing JSON null policy. */
    if (arg && sv.type != JSON_STR) {
        json_free(&sv);
        LOG_FAIL("rpc", "string parameter allocation failed at index %zu", index);
    }
    bool appended = json_push_back(result, &sv);
    json_free(&sv);
    if (!appended) LOG_FAIL("rpc", "string parameter append failed at index %zu", index);
    return true;
}

/* The slot-only and raw schedules start with integers. The five-argument
 * form starts with a fork ID, even when every digit is decimal. */
static bool rpc_ballot_starts_with_integer(const char *method, size_t count)
{
    return strcmp(method, "getballotstatus") == 0 && (count == 1 || count == 6);
}

bool rpc_convert_values(const char *method, const char **str_params,
                        size_t num_params, struct json_value *result)
{
    json_init(result);
    json_set_array(result);

    bool msg_send_onchain =
        rpc_msg_send_recipient_is_onchain_string(method, str_params,
                                                 num_params);

    bool ballot_starts_with_integer = rpc_ballot_starts_with_integer(method, num_params);
    for (size_t i = 0; i < num_params; i++) {
        bool convert = rpc_should_convert_param(method, (int)i) ||
                       (i == 0 && ballot_starts_with_integer);
        if (convert && i == 0 && msg_send_onchain)
            convert = false;
        if (!convert) {
            if (!rpc_push_string_param(result, str_params[i], i))
                return false;
        } else {
            struct json_value parsed;
            size_t len = strlen(str_params[i]);
            char *wrapped = zcl_malloc(len + 3, "rpc_wrapped_param");
            if (!wrapped) return false;
            wrapped[0] = '[';
            memcpy(wrapped + 1, str_params[i], len);
            wrapped[len + 1] = ']';
            wrapped[len + 2] = '\0';
            if (!json_read(&parsed, wrapped, len + 2) ||
                parsed.type != JSON_ARR || json_size(&parsed) != 1) {
                free(wrapped);
                json_free(&parsed);
                return false;
            }
            bool appended = json_push_back(result, json_at(&parsed, 0));
            json_free(&parsed);
            free(wrapped);
            if (!appended) LOG_FAIL("rpc", "converted parameter append failed at index %zu", i);
        }
    }
    return true;
}

static int rpc_cli_print_json_value(const struct json_value *value,
                                    FILE *out, FILE *err)
{
    size_t cap = 4096;
    char *buf = zcl_malloc(cap, "rpc_cli_json_result");
    if (!buf) {
        fprintf(err, "Error: failed to allocate RPC result buffer; not enough memory to display the reply. Close other applications to free memory.\n");
        return 1;
    }

    size_t n = json_write(value, buf, cap);
    if (n >= cap) {
        if (n == (size_t)-1) {
            free(buf);
            fprintf(err, "Error: failed to serialize RPC result; the reply could not be displayed as JSON. Report the command name and this error for diagnosis.\n");
            return 1;
        }
        cap = n + 1;
        char *wide = zcl_malloc(cap, "rpc_cli_json_result_wide");
        if (!wide) {
            free(buf);
            fprintf(err, "Error: failed to allocate RPC result buffer; not enough memory to display the reply. Close other applications to free memory.\n");
            return 1;
        }
        free(buf);
        buf = wide;
        n = json_write(value, buf, cap);
        if (n >= cap) {
            free(buf);
            fprintf(err, "Error: failed to serialize RPC result; the reply could not be displayed as JSON. Report the command name and this error for diagnosis.\n");
            return 1;
        }
    }

    fprintf(out, "%s\n", buf);
    free(buf);
    return 0;
}

/* Prints one JSON-RPC result value: scalar types map to plain text, every
 * other type falls back to serialized JSON via rpc_cli_print_json_value. */
static int rpc_cli_print_result_value(const struct json_value *res,
                                      FILE *out, FILE *err)
{
    if (res->type == JSON_STR) {
        fprintf(out, "%s\n", json_get_str(res));
    } else if (res->type == JSON_INT) {
        fprintf(out, "%lld\n", (long long)json_get_int(res));
    } else if (res->type == JSON_REAL) {
        if (res->has_fixed8) return rpc_cli_print_json_value(res, out, err);
        fprintf(out, "%.8f\n", json_get_real(res));
    } else if (res->type == JSON_BOOL) {
        fprintf(out, "%s\n", json_get_bool(res) ? "true" : "false");
    } else if (res->type == JSON_NULL) {
        fprintf(out, "null\n");
    } else {
        return rpc_cli_print_json_value(res, out, err);
    }
    return 0;
}

int rpc_cli_print_json_result(const char *json_str, FILE *out, FILE *err)
{
    if (!out)
        out = stdout;
    if (!err)
        err = stderr;
    if (!json_str || json_str[0] == '\0') {
        fprintf(err, "Error: empty RPC response; the node returned no reply. Check the node logs and connection settings before trying again.\n");
        return 1;
    }

    struct json_value v;
    if (!json_read_fixed8(&v, json_str, strlen(json_str))) {
        fprintf(err, "Error: invalid JSON-RPC response: %.200s. Check that the configured RPC address and port belong to a Z23 node.\n",
                json_str);
        return 1;
    }

    const struct json_value *rpc_err = json_get(&v, "error");
    const struct json_value *res = json_get(&v, "result");

    if (rpc_err && rpc_err->type != JSON_NULL) {
        const struct json_value *msg = json_get(rpc_err, "message");
        if (msg && msg->type == JSON_STR) {
            fprintf(err, "Error: %s\n", json_get_str(msg));
        } else {
            fprintf(err, "Error: ");
            rpc_cli_print_json_value(rpc_err, err, err);
        }
        json_free(&v);
        return 1;
    }

    if (!res) {
        fprintf(err, "Error: missing result in JSON-RPC response; the reply contains no result to display. Check the node logs for details.\n");
        json_free(&v);
        return 1;
    }

    int rc = rpc_cli_print_result_value(res, out, err);
    json_free(&v);
    return rc;
}

/* True when rpc_call_local's arguments fall outside the ranges the local
 * HTTP request path can handle. */
static bool rpc_call_local_args_invalid(int port, const char *creds,
                                        const char *method,
                                        const char *params_json, char *out,
                                        size_t outmax)
{
    return port < 1 || port > UINT16_MAX || !creds || !method ||
           !params_json || !out || outmax == 0;
}

/* Opens and connects a TCP socket to the local node's RPC port, with the
 * receive/send timeouts rpc_call_local has always used. Returns
 * PLATFORM_SOCKET_INVALID on failure, after closing the socket itself. */
static platform_socket_t rpc_connect_local_socket(int port)
{
    platform_socket_t sock = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                   true, false);
    if (sock == PLATFORM_SOCKET_INVALID) return PLATFORM_SOCKET_INVALID;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (platform_socket_parse_address(AF_INET, "127.0.0.1",
                                      &addr.sin_addr) != 1) {
        platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    addr.sin_port = htons((uint16_t)port);

    if (platform_socket_set_receive_timeout(sock, 30000) != 0 ||
        platform_socket_set_send_timeout(sock, 30000) != 0) {
        platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }

    if (platform_socket_connect(sock, (struct sockaddr *)&addr,
                                sizeof(addr)) != 0) {
        platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    return sock;
}

/* ── Shared RPC caller for local node communication ────────────── */

int rpc_call_local(int port, const char *creds,
                   const char *method, const char *params_json,
                   char *out, size_t outmax)
{
    if (rpc_call_local_args_invalid(port, creds, method, params_json, out,
                                    outmax))
        return -1;

    char *body = zcl_malloc(RPC_CLIENT_MAX_REQUEST_BODY_BYTES,
                            "rpc local request body");
    if (!body) {
        LOG_ERR("rpc", "could not allocate local RPC request body");
        return -1;
    }
    int blen = snprintf(body, RPC_CLIENT_MAX_REQUEST_BODY_BYTES,
        "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"%s\",\"params\":%s}",
        method, params_json);
    if (blen < 0 || (size_t)blen >= RPC_CLIENT_MAX_REQUEST_BODY_BYTES) {
        LOG_ERR("rpc", "JSON-RPC request too large: len=%d cap=%u",
                blen, (unsigned)RPC_CLIENT_MAX_REQUEST_BODY_BYTES);
        free(body);
        return -1;
    }

    platform_socket_t sock = rpc_connect_local_socket(port);
    if (sock == PLATFORM_SOCKET_INVALID) {
        free(body);
        return -1;
    }

    /* HTTP Basic auth: base64("user:pass") */
    char auth_b64[256];
    size_t creds_len = strlen(creds);
    size_t auth_len = EncodeBase64((const unsigned char *)creds, creds_len,
                                   auth_b64, sizeof(auth_b64));
    if (auth_len != ((creds_len + 2) / 3) * 4) {
        memset(auth_b64, 0, sizeof(auth_b64));
        platform_socket_close(sock);
        free(body);
        return -1;
    }

    char header[1024];
    int hlen = snprintf(header, sizeof(header),
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Basic %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n",
        auth_b64, blen);
    memset(auth_b64, 0, sizeof(auth_b64));
    if (hlen <= 0 || (size_t)hlen >= sizeof(header)) {
        platform_socket_close(sock);
        free(body);
        return -1;
    }

    bool sent = platform_socket_send_all(sock, header, (size_t)hlen) &&
                platform_socket_send_all(sock, body, (size_t)blen);
    free(body);
    if (!sent) {
        platform_socket_close(sock);
        return -1;
    }

    size_t total = 0;
    while (total < outmax - 1) {
        int r = platform_socket_receive(sock, out + total,
                                        outmax - 1 - total);
        if (r <= 0) break;
        total += (size_t)r;
    }
    out[total] = '\0';
    platform_socket_close(sock);
    return (int)total;
}

const char *rpc_http_body(const char *response)
{
    const char *p = strstr(response, "\r\n\r\n");
    return p ? p + 4 : response;
}
