/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * `z23 fleet link route` — read-only evaluation of directlink_route_select.
 * Observations and monotonic time come from the caller. The leaf writes
 * nothing, opens no socket, and contacts no peer.
 *
 * Omitted policy is onion_only (DIRECTLINK_SETTING_OFF). A faster direct
 * sample must not become the selected transport under that default. */

#include "command/native_command.h"
#include "command/native_fleet.h"
#include "gamelink/directlink_route.h"

#include <stdio.h>
#include <string.h>

enum {
    ROUTE_DEFAULT_NOW_MS = 10000,
    ROUTE_SAMPLE_MAX = 32,
    ROUTE_FAILURE_MAX = 32,
    ROUTE_LOSS_MAX = 10000
};

static const struct json_value route_empty = { .type = JSON_OBJ };

static bool route_note(char *why, size_t why_n, const char *text)
{
    if (why && why_n)
        snprintf(why, why_n, "%s", text);
    return false;
}

static void route_fail(struct zcl_command_reply *reply,
                       enum zcl_command_exit exit_code, const char *code,
                       const char *phase, const char *message)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, exit_code, code,
                           phase, false, false, message, "fleet.link.route");
}

static int route_named(const char *text, const char *const *names, int count)
{
    if (!text)
        return -1;
    for (int i = 0; i < count; i++)
        if (strcmp(text, names[i]) == 0)
            return i;
    return -1;
}

static bool route_object_keys(const struct json_value *obj,
                              const char *const *names, int count,
                              char *why, size_t why_n)
{
    if (!obj || obj->type != JSON_OBJ)
        return route_note(why, why_n, "expected an object");
    for (size_t i = 0; i < obj->num_children; i++) {
        const char *key = obj->keys ? obj->keys[i] : NULL;
        if (!key || route_named(key, names, count) < 0)
            return route_note(why, why_n, "unknown key");
        for (size_t j = 0; j < i; j++)
            if (obj->keys[j] && strcmp(key, obj->keys[j]) == 0)
                return route_note(why, why_n, "duplicate key");
    }
    return true;
}

static bool route_flag(const struct json_value *v, bool fallback, bool *out,
                       char *why, size_t why_n)
{
    if (!v) {
        *out = fallback;
        return true;
    }
    if (v->type != JSON_BOOL)
        return route_note(why, why_n, "expected a boolean");
    *out = json_get_bool(v);
    return true;
}

static bool route_i64(const struct json_value *v, int64_t lo, int64_t hi,
                      int64_t *out, char *why, size_t why_n)
{
    if (!v)
        return true;
    if (v->type != JSON_INT || v->val.i < lo || v->val.i > hi)
        return route_note(why, why_n, "integer is out of range");
    *out = v->val.i;
    return true;
}

static bool route_policy(const struct json_value *v,
                         enum directlink_setting *out, char *why, size_t why_n)
{
    static const char *const names[] = { "onion_only", "direct_allowed" };
    int which;
    if (!v) {
        *out = DIRECTLINK_SETTING_OFF;
        return true;
    }
    if (v->type != JSON_STR)
        return route_note(why, why_n, "policy must be a string");
    which = route_named(json_get_str(v), names, 2);
    if (which < 0)
        return route_note(why, why_n, "unknown policy");
    *out = which == 0 ? DIRECTLINK_SETTING_OFF
                      : DIRECTLINK_SETTING_DIRECT_ALLOWED;
    return true;
}

static bool route_scope(const struct json_value *v, enum directlink_scope *out,
                        char *why, size_t why_n)
{
    static const char *const names[] = { "intra_fleet", "inter_fleet" };
    int which;
    if (!v) {
        *out = DIRECTLINK_SCOPE_INTRA_FLEET;
        return true;
    }
    if (v->type != JSON_STR)
        return route_note(why, why_n, "scope must be a string");
    which = route_named(json_get_str(v), names, 2);
    if (which < 0)
        return route_note(why, why_n, "unknown scope");
    *out = (enum directlink_scope)which;
    return true;
}

static bool route_transport(const struct json_value *v,
                            enum directlink_transport *out, char *why,
                            size_t why_n)
{
    static const char *const names[] = {
        "direct_udp", "direct_tcp", "relay", "onion"
    };
    int which;
    if (!v || v->type != JSON_STR)
        return route_note(why, why_n, "transport must be a string");
    which = route_named(json_get_str(v), names, 4);
    if (which < 0)
        return route_note(why, why_n, "unknown transport");
    *out = (enum directlink_transport)which;
    return true;
}

static bool route_metrics(const struct json_value *row,
                          struct directlink_route_sample *sample, char *why,
                          size_t why_n)
{
    const struct json_value *reachable = json_get(row, "reachable");
    const struct json_value *rtt = json_get(row, "rtt_us");
    const struct json_value *loss = json_get(row, "loss_pct_x100");
    if (!reachable || reachable->type != JSON_BOOL || !rtt ||
        rtt->type != JSON_INT || rtt->val.i < 0 || !loss ||
        loss->type != JSON_INT || loss->val.i < 0 || loss->val.i > ROUTE_LOSS_MAX)
        return route_note(why, why_n, "sample metrics are malformed");
    sample->reachable = json_get_bool(reachable);
    sample->rtt_us = (uint64_t)rtt->val.i;
    sample->loss_pct_x100 = (uint32_t)loss->val.i;
    sample->available = true;
    return true;
}

static bool route_observed(const struct json_value *row, uint64_t now,
                           uint64_t *at, char *why, size_t why_n)
{
    const struct json_value *v = json_get(row, "observed_at_ms");
    if (!v) {
        *at = now;
        return true;
    }
    if (v->type != JSON_INT || v->val.i < 0 || (uint64_t)v->val.i > now)
        return route_note(why, why_n, "observed_at_ms is out of range");
    *at = (uint64_t)v->val.i;
    return true;
}

static bool route_failures(const struct json_value *row, int *count, char *why,
                           size_t why_n)
{
    const struct json_value *v = json_get(row, "failures");
    if (!v) {
        *count = 0;
        return true;
    }
    if (v->type != JSON_INT || v->val.i < 0 || v->val.i > ROUTE_FAILURE_MAX)
        return route_note(why, why_n, "failures is out of range");
    *count = (int)v->val.i;
    return true;
}

static bool route_one(struct directlink_route_tracker *tr,
                      const struct json_value *row, uint64_t now, char *why,
                      size_t why_n)
{
    static const char *const names[] = {
        "transport", "reachable", "rtt_us", "loss_pct_x100", "observed_at_ms",
        "failures"
    };
    enum directlink_transport transport;
    struct directlink_route_sample sample;
    int failures = 0;
    uint64_t at = now;
    if (!route_object_keys(row, names, 6, why, why_n))
        return false;
    if (!route_transport(json_get(row, "transport"), &transport, why, why_n))
        return false;
    memset(&sample, 0, sizeof sample);
    if (!route_metrics(row, &sample, why, why_n))
        return false;
    if (!route_observed(row, now, &at, why, why_n))
        return false;
    sample.observed_at_ms = at;
    if (!route_failures(row, &failures, why, why_n))
        return false;
    directlink_route_record_sample(tr, transport, &sample);
    for (int i = 0; i < failures; i++)
        directlink_route_record_failure(tr, transport, now);
    return true;
}

static bool route_samples_array(struct directlink_route_tracker *tr,
                                const struct json_value *arr, uint64_t now,
                                char *why, size_t why_n)
{
    if (!arr || arr->type != JSON_ARR || arr->num_children > (size_t)ROUTE_SAMPLE_MAX)
        return route_note(why, why_n, "samples must be an array of at most 32 objects");
    for (size_t i = 0; i < arr->num_children; i++)
        if (!route_one(tr, json_at(arr, i), now, why, why_n))
            return false;
    return true;
}

static bool route_samples(struct directlink_route_tracker *tr,
                          const struct json_value *value, uint64_t now,
                          char *why, size_t why_n)
{
    struct json_value parsed;
    const char *text;
    bool ok;
    if (!value)
        return true;
    if (value->type == JSON_ARR)
        return route_samples_array(tr, value, now, why, why_n);
    if (value->type != JSON_STR)
        return route_note(why, why_n, "samples must be an array or a JSON string");
    text = json_get_str(value);
    if (!text || !text[0])
        return route_note(why, why_n, "samples string is empty");
    json_init(&parsed);
    ok = json_read(&parsed, text, strlen(text));
    if (ok)
        ok = route_samples_array(tr, &parsed, now, why, why_n);
    else
        (void)route_note(why, why_n, "samples string is not JSON");
    json_free(&parsed);
    return ok;
}

static bool route_read(const struct json_value *input,
                       struct directlink_route_tracker *tr,
                       struct directlink_policy *policy,
                       struct directlink_peer *peer, uint64_t *now_ms,
                       char *why, size_t why_n)
{
    static const char *const keys[] = {
        "policy", "scope", "paired", "join_in_progress", "now_ms", "samples"
    };
    enum directlink_setting setting = DIRECTLINK_SETTING_OFF;
    enum directlink_scope scope = DIRECTLINK_SCOPE_INTRA_FLEET;
    bool paired = true;
    bool join = false;
    int64_t now = ROUTE_DEFAULT_NOW_MS;
    uint8_t id[32];

    if (!input || input->type != JSON_OBJ)
        return route_note(why, why_n, "input must be one JSON object");
    if (!route_object_keys(input, keys, 6, why, why_n) ||
        !route_policy(json_get(input, "policy"), &setting, why, why_n) ||
        !route_scope(json_get(input, "scope"), &scope, why, why_n) ||
        !route_flag(json_get(input, "paired"), true, &paired, why, why_n) ||
        !route_flag(json_get(input, "join_in_progress"), false, &join, why, why_n) ||
        !route_i64(json_get(input, "now_ms"), 1, INT64_MAX, &now, why, why_n))
        return false;
    directlink_policy_default(policy);
    policy->scope_setting[scope] = setting;
    memset(id, 1, sizeof id);
    memset(peer, 0, sizeof *peer);
    memcpy(peer->identity, id, sizeof id);
    peer->scope = scope;
    peer->paired = paired;
    peer->join_in_progress = join;
    directlink_route_tracker_init(tr, NULL, id);
    *now_ms = (uint64_t)now;
    return route_samples(tr, json_get(input, "samples"), *now_ms, why, why_n);
}

static bool route_emit_transport(struct json_value *obj, const char *key,
                                 enum directlink_transport transport, bool present)
{
    struct json_value value;
    json_init(&value);
    if (present && transport != DIRECTLINK_TRANSPORT_COUNT)
        json_set_str(&value, directlink_transport_label(transport));
    else
        json_set_null(&value);
    bool ok = json_push_kv(obj, key, &value);
    json_free(&value);
    return ok;
}

static bool route_emit(struct zcl_command_reply *reply,
                       const struct directlink_route_decision *decision)
{
    uint64_t next = decision->next_probe_at_ms;
    int64_t next_ms = next > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)next;
    bool ok = json_push_kv_str(&reply->data, "schema", "zcl.fleet_link_route.v1");
    ok = ok && route_emit_transport(&reply->data, "selected", decision->selected,
                                   decision->has_route);
    ok = ok && json_push_kv_bool(&reply->data, "has_route", decision->has_route);
    ok = ok && json_push_kv_str(&reply->data, "reason",
                               directlink_route_reason_label(decision->reason));
    ok = ok && json_push_kv_str(&reply->data, "policy_refusal",
                               directlink_refusal_label(decision->policy_refusal));
    ok = ok && json_push_kv_bool(&reply->data, "onion_only_enforced",
                                decision->policy_refusal != DIRECTLINK_ALLOW);
    ok = ok && json_push_kv_bool(&reply->data, "probe_due", decision->probe_due);
    ok = ok && route_emit_transport(&reply->data, "probe_transport",
                                   decision->probe_transport,
                                   decision->probe_due &&
                                   decision->probe_transport != DIRECTLINK_TRANSPORT_COUNT);
    ok = ok && json_push_kv_int(&reply->data, "next_probe_at_ms", next_ms);
    return ok;
}

void zcl_native_handle_fleet_link_route(const struct zcl_command_request *request,
                                        struct zcl_command_reply *reply)
{
    char why[160];
    struct directlink_policy policy;
    struct directlink_peer peer;
    struct directlink_route_tracker tracker;
    struct directlink_route_decision decision;
    uint64_t now = ROUTE_DEFAULT_NOW_MS;
    const struct json_value *input;

    if (!reply)
        return;
    why[0] = '\0';
    input = request && request->input ? request->input : &route_empty;
    if (!route_read(input, &tracker, &policy, &peer, &now, why, sizeof why)) {
        route_fail(reply, ZCL_COMMAND_EXIT_INVALID, "INVALID_INPUT", "input",
                   why[0] ? why : "invalid input");
        return;
    }
    decision = directlink_route_select(&tracker, &policy, &peer, now);
    if (decision.reason == DIRECTLINK_ROUTE_INVALID) {
        route_fail(reply, ZCL_COMMAND_EXIT_INVALID, "INVALID_INPUT", "input",
                   "route selection refused the observation");
        return;
    }
    reply->data_schema = "zcl.fleet_link_route.v1";
    if (!route_emit(reply, &decision))
        route_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "INTERNAL", "reply",
                   "route reply could not be built");
}
