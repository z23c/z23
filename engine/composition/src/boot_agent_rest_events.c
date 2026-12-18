/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Stream fixed read-only node, wallet, and contributor verdict deltas. */

#include "config/boot_agent_rest.h"
#include "config/boot_agent_rest_contrib_sse.h"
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
    uint64_t contrib_after;
    char key[65];
    bool want_contrib;
};

struct event_sel {
    char key[65];
    uint64_t after_seq;
    bool contrib;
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

static bool event_hex64(const char *text)
{
    return text && strlen(text) == 64 && strspn(text, "0123456789abcdef") == 64;
}

static bool event_u64(const char *text, uint64_t *out)
{
    uint64_t value = 0;
    if (!text || !text[0])
        return false;
    for (size_t i = 0; text[i]; i++) {
        if (text[i] < '0' || text[i] > '9')
            return false;
        uint64_t digit = (uint64_t)(text[i] - '0');
        if (value > (UINT64_MAX - digit) / 10)
            return false;
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

static int event_param_count(const char *query, const char *name)
{
    size_t nlen = strlen(name);
    int count = 0;
    while (query && *query) {
        size_t len = strcspn(query, "&");
        const char *eq = memchr(query, '=', len);
        size_t klen = eq ? (size_t)(eq - query) : len;
        if (klen == nlen && memcmp(query, name, nlen) == 0)
            count++;
        query += len;
        if (*query)
            query++;
    }
    return count;
}

static bool event_raw_copy(const char *query, const char *name, char *value, size_t cap)
{
    size_t nlen = strlen(name);
    bool saw = false;
    value[0] = '\0';
    while (query && *query) {
        size_t len = strcspn(query, "&");
        const char *eq = memchr(query, '=', len);
        if (eq && (size_t)(eq - query) == nlen && memcmp(query, name, nlen) == 0) {
            size_t vlen = len - (nlen + 1);
            if (vlen >= cap)
                return false;
            memcpy(value, eq + 1, vlen);
            value[vlen] = '\0';
            saw = true;
        }
        query += len;
        if (*query)
            query++;
    }
    return saw;
}

static bool event_raw_hex_key(const char *query)
{
    char value[80];
    return event_raw_copy(query, "key", value, sizeof value) && event_hex64(value);
}

static bool event_raw_after(const char *query)
{
    char value[32];
    uint64_t parsed = 0;
    return event_raw_copy(query, "after_seq", value, sizeof value) &&
        event_u64(value, &parsed);
}

static int event_kind(const struct json_value *params, struct event_sel *sel)
{
    const char *key = json_get_str(json_get(params, "key"));
    const char *after = json_get_str(json_get(params, "after_seq"));
    const char *event = json_get_str(json_get(params, "event"));
    if (key[0] && !event_hex64(key))
        return 3;
    if (after[0] && !event_u64(after, &sel->after_seq))
        return 4;
    if (key[0]) {
        memcpy(sel->key, key, 64);
        sel->key[64] = '\0';
    }
    sel->contrib = event[0] == '\0' || strcmp(event, "contrib_verdict") == 0;
    return 0;
}

static int event_problem(const char *query, struct event_sel *sel)
{
    struct json_value params = {0};
    int problem = 0;
    if (event_param_count(query, "key") > 1 || event_param_count(query, "after_seq") > 1)
        problem = 1;
    else if (boot_agent_rest_query(query, &params))
        problem = event_kind(&params, sel);
    else if (event_param_count(query, "after_seq") == 1 && !event_raw_after(query))
        problem = 4;
    else if (event_param_count(query, "key") == 1 && !event_raw_hex_key(query))
        problem = 3;
    json_free(&params);
    return problem;
}

static const char *event_problem_text(int problem)
{
    if (problem == 1)
        return "duplicate query parameter";
    if (problem == 4)
        return "after_seq must be a non-negative integer";
    return "key must be 64 lowercase hex characters";
}

static bool event_rejected(const struct rpc_http_rest_request *req,
                           struct rpc_http_rest_response *resp)
{
    struct event_sel sel = {0};
    int problem = event_problem(req->query, &sel);
    if (!problem)
        return false;
    return boot_agent_rest_error(resp, 400, "INVALID_QUERY", event_problem_text(problem));
}

static void event_load_contrib(const struct rpc_http_rest_request *req,
                               struct event_state *state)
{
    struct event_sel sel = {0};
    sel.after_seq = req->last_event_id > 0 ? (uint64_t)req->last_event_id : 0;
    sel.contrib = true;
    if (event_problem(req->query, &sel))
        return;
    memcpy(state->key, sel.key, sizeof state->key);
    state->contrib_after = sel.after_seq;
    state->want_contrib = sel.contrib;
}

static bool event_contrib_one(struct event_state *state,
                              const struct boot_contrib_verdict_frame *frame)
{
    char data[1600];
    char body[1800];
    if (!boot_contrib_sse_format_data(frame, data, sizeof data))
        return false;
    int wrote = snprintf(body, sizeof body,
        "id: %" PRIu64 "\nevent: contrib_verdict\ndata: %s\n\n", frame->seq, data);
    if (wrote < 0 || (size_t)wrote >= sizeof body ||
        !event_write(state, body, (size_t)wrote))
        return false;
    if (state->remaining != UINT32_MAX)
        state->remaining--;
    state->last_write = platform_time_monotonic_ms();
    state->contrib_after = frame->seq;
    return true;
}

static bool event_contrib(const struct rpc_http_rest_request *req, struct event_state *state)
{
    char path[1024];
    struct boot_contrib_verdict_frame got[8];
    size_t count = 0;
    const char *env = getenv("Z23_CONTRIB_VERDICTS_FILE");
    int wrote;
    if (!state->want_contrib || !state->remaining)
        return true;
    if (env && env[0])
        wrote = snprintf(path, sizeof path, "%s", env);
    else if (!req->datadir || !req->datadir[0])
        return true;
    else
        wrote = snprintf(path, sizeof path, "%s/contrib/verdicts.jsonl", req->datadir);
    if (wrote < 0 || (size_t)wrote >= sizeof path)
        return true;
    (void)boot_contrib_sse_poll_verdicts_file(path, NULL);
    size_t max_out = state->remaining > 8 ? 8 : state->remaining;
    const char *key = state->key[0] ? state->key : NULL;
    if (!boot_contrib_sse_drain(state->contrib_after, key, got, max_out, &count))
        return true;
    for (size_t i = 0; i < count; i++) {
        if (!event_contrib_one(state, &got[i]))
            return false;
    }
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
    event_load_contrib(req, &state);
    if (event_write(&state, headers, sizeof(headers) - 1)) {
        state.last_write = platform_time_monotonic_ms();
        while (event_active(&state)) {
            if (!event_contrib(req, &state) || !event_tick(req, &state, include_wallet))
                break;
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
    if (event_rejected(req, resp))
        return true;
    resp->stream = event_run;
    return true;
}
