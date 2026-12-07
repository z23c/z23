/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Stream fixed read-only node and authorized wallet deltas. */

#include "config/boot_agent_rest.h"
#include "encoding/utilstrencodings.h"
#include "platform/time_compat.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { EVENT_DATA_CAP = 1024, EVENT_TICK_MS = 250, EVENT_KEEPALIVE_MS = 15000 };

struct event_state {
    const struct rpc_http_rest_stream *stream;
    uint64_t next_id;
    unsigned remaining;
    int64_t expires_at;
    int64_t last_write;
    char previous[3][EVENT_DATA_CAP];
    struct json_value transactions;
};

static bool event_active(const struct event_state *state)
{
    return state->remaining && state->stream->alive(state->stream->ctx) &&
        (!state->expires_at || platform_time_wall_unix() <= state->expires_at);
}

static bool event_write(struct event_state *state, const char *data, size_t len)
{
    return event_active(state) && state->stream->write(state->stream->ctx, data, len);
}

static bool event_emit(struct event_state *state, const char *name, const char *data)
{
    char frame[EVENT_DATA_CAP + 96];
    int n = snprintf(frame, sizeof(frame), "id: %" PRIu64 "\nevent: %s\ndata: %s\n\n",
                     state->next_id, name, data);
    if (n < 0 || (size_t)n >= sizeof(frame) || !event_write(state, frame, (size_t)n))
        return false;
    state->next_id++;
    if (state->remaining != UINT32_MAX)
        state->remaining--;
    state->last_write = platform_time_monotonic_ms();
    return true;
}

static bool event_snapshot(struct event_state *state, const struct json_value *snapshot,
                           bool include_wallet)
{
    static const char *const names[] = {"status", "chain", "wallet"};
    for (size_t i = 0; i < (include_wallet ? 3u : 2u) && state->remaining; i++) {
        char data[EVENT_DATA_CAP];
        size_t len = json_write(json_get(snapshot, names[i]), data, sizeof(data));
        if (len >= sizeof(data))
            return false;
        if (strcmp(data, state->previous[i]) == 0)
            continue;
        if (!event_emit(state, names[i], data))
            return false;
        memcpy(state->previous[i], data, len + 1);
    }
    return true;
}

static const char *event_txid(const struct json_value *row)
{
    return json_get_str(json_get(row, "txid"));
}

static bool event_tx_seen(const struct json_value *rows, size_t count, const char *id)
{
    for (size_t i = 0; i < count; i++) {
        if (strcmp(event_txid(json_at(rows, i)), id) == 0)
            return true;
    }
    return false;
}

static int64_t event_delta(const struct json_value *row)
{
    const struct json_value *delta = json_get(row, "delta_zat");
    if (delta && delta->type == JSON_INT)
        return json_get_int(delta);
    const struct json_value *amount = json_get(row, "amount");
    if (amount && amount->type == JSON_REAL && amount->has_fixed8)
        return amount->fixed8;
    int64_t fixed;
    if (amount && amount->type == JSON_STR)
        return ParseFixedPoint(json_get_str(amount), 8, &fixed) ? fixed : 0;
    double scaled = round(json_get_real(amount) * 100000000.0);
    return scaled >= -0x1p63 && scaled < 0x1p63 ? (int64_t)scaled : 0;
}

static int64_t event_tx_sum(const struct json_value *rows, size_t start, const char *id)
{
    int64_t total = 0;
    for (size_t i = start; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        if (strcmp(event_txid(row), id) != 0)
            continue;
        int64_t delta = event_delta(row);
        if ((delta > 0 && total > INT64_MAX - delta) ||
            (delta < 0 && total < INT64_MIN - delta))
            return 0;
        total += delta;
    }
    return total;
}

static bool event_tx_emit(struct event_state *state, const struct json_value *rows,
                          size_t index, int64_t tip)
{
    const struct json_value *row = json_at(rows, index);
    const char *id = event_txid(row);
    const struct json_value *conf = json_get(row, "confs");
    const struct json_value *height = json_get(row, "height");
    int64_t confs = json_get_int(conf ? conf : json_get(row, "confirmations"));
    int64_t block = height ? json_get_int(height) :
        (confs > 0 && tip >= confs - 1 ? tip - (confs - 1) : 0);
    char data[EVENT_DATA_CAP];
    int n = snprintf(data, sizeof(data),
        "{\"txid\":\"%s\",\"height\":%" PRId64 ",\"delta_zat\":%" PRId64
        ",\"confs\":%" PRId64 ",\"shielded\":%s}",
        id, block, event_tx_sum(rows, index, id), confs,
        json_get_bool(json_get(row, "shielded")) ? "true" : "false");
    return n > 0 && (size_t)n < sizeof(data) && event_emit(state, "tx", data);
}

static bool event_transactions(struct event_state *state, const struct json_value *rows,
                               int64_t tip)
{
    if (state->transactions.type != JSON_ARR)
        return true; /* Establish the recent history baseline before sending deltas. */
    for (size_t i = 0; i < json_size(rows) && state->remaining; i++) {
        const char *id = event_txid(json_at(rows, i));
        if (strspn(id, "0123456789abcdefABCDEF") != 64 || id[64] ||
            event_tx_seen(rows, i, id) ||
            event_tx_seen(&state->transactions, json_size(&state->transactions), id))
            continue;
        if (!event_tx_emit(state, rows, i, tip))
            return false;
    }
    return true;
}

static bool event_tick(const struct rpc_http_rest_request *req, struct event_state *state,
                       bool include_wallet)
{
    struct json_value snapshot = {0}, rows = {0};
    bool ok = boot_agent_rest_snapshot(req, include_wallet, &snapshot);
    bool have_rows = ok && include_wallet && event_active(state) &&
        json_get_bool(json_get(json_get(&snapshot, "status"), "serving")) &&
        boot_agent_rest_snapshot_rpc(req, "listtransactions", &rows, JSON_ARR);
    int64_t tip = json_get_int(json_get(json_get(&snapshot, "chain"), "blocks"));
    ok = ok && event_snapshot(state, &snapshot, include_wallet) &&
        (!have_rows || event_transactions(state, &rows, tip));
    if (have_rows) {
        json_free(&state->transactions);
        state->transactions = rows;
    } else {
        json_free(&rows);
    }
    json_free(&snapshot);
    return ok;
}

static unsigned event_limit(const char *query)
{
    struct json_value params = {0};
    unsigned limit = 0;
    if (boot_agent_rest_query(query, &params)) {
        const char *s = json_get_str(json_get(&params, "max_events"));
        if (*s && !s[strspn(s, "0123456789")]) {
            unsigned long value = strtoul(s, NULL, 10);
            limit = value > 1000 ? 1000u : (unsigned)value;
        }
    }
    json_free(&params);
    return limit ? limit : UINT32_MAX;
}

static bool event_keepalive(struct event_state *state)
{
    static const char ping[] = ": keepalive\n\n";
    if (platform_time_monotonic_ms() - state->last_write < EVENT_KEEPALIVE_MS)
        return true;
    if (!event_write(state, ping, sizeof(ping) - 1))
        return false;
    state->last_write = platform_time_monotonic_ms();
    return true;
}

static void event_run(const struct rpc_http_rest_request *req,
                      const struct rpc_http_rest_stream *stream)
{
    static const char headers[] = "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache\r\n"
        "Connection: close\r\n"
        "X-Content-Type-Options: nosniff\r\n\r\n";
    struct event_state state = {
        .stream = stream,
        .next_id = (uint64_t)req->last_event_id + 1,
        .remaining = event_limit(req->query),
        .expires_at = req->capability_expires_at,
    };
    bool include_wallet = req->principal != RPC_REST_PRINCIPAL_PUBLIC &&
        (req->caps & RPC_REST_CAP_OPERATOR_READ);
    if (event_write(&state, headers, sizeof(headers) - 1)) {
        state.last_write = platform_time_monotonic_ms();
        while (event_active(&state) && event_tick(req, &state, include_wallet)) {
            if (!event_active(&state) || !event_keepalive(&state))
                break;
            platform_sleep_ms(EVENT_TICK_MS);
        }
    }
    json_free(&state.transactions);
}

bool boot_agent_rest_events(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp)
{
    if (strcmp(req->path, RPC_HTTP_REST_EVENTS) != 0)
        return false;
    if (strcmp(req->method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Use GET for this route");
    if (!(req->caps & (RPC_REST_CAP_PUBLIC_READ | RPC_REST_CAP_OPERATOR_READ)))
        return boot_agent_rest_require_denied(req, resp, "public_read");
    resp->stream = event_run;
    return true;
}
