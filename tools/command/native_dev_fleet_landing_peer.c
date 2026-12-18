/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: fixed read-only peer landing status with bounded typed output. */
#include "command/native_dev_fleet_landing_peer.h"
#include "base/frame.h"
#include "base/hex.h"
#include "base/result.h"
#include "json/json.h"
#include "util/spawn.h"
#include <stdio.h>
#include <string.h>

enum { FLP_OUTPUT_MAX = 65536, FLP_TIMEOUT_MS = 15000, FLP_KEYS_MAX = 64 };

#if defined(ZCL_TESTING)
static zcl_fleet_landing_peer_test_transport flp_test_transport;
void zcl_fleet_landing_peer_set_test_transport(zcl_fleet_landing_peer_test_transport fn)
{
    flp_test_transport = fn;
}
#endif

static bool flp_atom(const char *s, size_t max)
{
    if (!s || !s[0] || s[0] == '-' || strlen(s) > max) return false;
    return strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == strlen(s);
}

static bool flp_path_part(const char *part, size_t n)
{
    if (!n || n > 255 || part[0] == '-' || (n == 1 && part[0] == '.') ||
        (n == 2 && part[0] == '.' && part[1] == '.')) return false;
    return strspn(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") >= n;
}

static bool flp_binary(const char *s)
{
    if (!s || !s[0]) return true;
    if (s[0] != '/' || strlen(s) >= 1024) return false;
    const char *part = s + 1;
    for (;;) {
        const char *end = strchr(part, '/');
        size_t n = end ? (size_t)(end - part) : strlen(part);
        if (!flp_path_part(part, n)) return false;
        if (!end) return n == 7 && !memcmp(part, "z23-dev", 7);
        part = end + 1;
    }
}

static bool flp_unique(const struct json_value *obj)
{
    if (!obj || obj->type != JSON_OBJ || obj->num_children > FLP_KEYS_MAX ||
        (obj->num_children && !obj->keys)) return false;
    for (size_t i = 0; i < obj->num_children; ++i) {
        if (!obj->keys[i]) return false;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(obj->keys[i], obj->keys[j])) return false;
    }
    return true;
}

static bool flp_safe(const char *s, size_t max, bool nonempty)
{
    if (!s) return false;
    size_t n = strlen(s);
    if (n > max || (nonempty && !n)) return false;
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)s[i] < 32 || (unsigned char)s[i] == 127) return false;
    return true;
}

static bool flp_text(struct json_value *dst, const struct json_value *src,
                     const char *key, size_t max, bool required)
{
    const struct json_value *v = json_get(src, key);
    if (!v) return !required;
    if (v->type != JSON_STR) return false;
    const char *s = json_get_str(v);
    return flp_safe(s, max, required) && json_push_kv_str(dst, key, s);
}

static bool flp_number(struct json_value *dst, const struct json_value *src,
                       const char *key, int64_t min, int64_t max, bool required)
{
    const struct json_value *v = json_get(src, key);
    if (!v) return !required;
    int64_t n = json_get_int(v);
    return v->type == JSON_INT && n >= min && n <= max && json_push_kv_int(dst, key, n);
}

static bool flp_sha(const char *s)
{
    uint8_t bytes[20];
    return s && zcl_hex_decode_lower(s, bytes, sizeof(bytes));
}

static bool flp_publication(struct json_value *mine, const struct json_value *src)
{
    const struct json_value *p = json_get(src, "train_publication");
    if (!p) return true;
    if (!flp_unique(p)) return false;
    const char *state = json_get_str(json_get(p, "state"));
    const char *receipt = json_get_str(json_get(p, "member_receipt"));
    const char *tip = json_get_str(json_get(p, "published_tip"));
    struct json_value obj = {0}; json_set_object(&obj);
    bool ok = !strcmp(state, "recorded_published") && !strcmp(receipt, "pending") && flp_sha(tip) &&
        json_push_kv_str(&obj, "state", state) && flp_number(&obj, p, "via_seq", 1, 1000000000, true) &&
        json_push_kv_str(&obj, "published_tip", tip) && json_push_kv_str(&obj, "member_receipt", receipt) &&
        json_push_kv(mine, "train_publication", &obj);
    json_free(&obj); return ok;
}

static bool flp_proof_values(const struct json_value *p, const struct json_value *in)
{
    if (!flp_unique(p) || json_size(p) != 2 || !flp_unique(in) || json_size(in) != 3 ||
        strcmp(json_get_str(json_get(p, "command")), "dev.proof.status")) return false;
    const char *root = json_get_str(json_get(in, "root"));
    return flp_safe(root, 1023, true) && root[0] == '/' &&
           flp_sha(json_get_str(json_get(in, "local_commit"))) &&
           flp_sha(json_get_str(json_get(in, "remote_base")));
}

static bool flp_proof(struct json_value *mine, const struct json_value *src)
{
    const struct json_value *p = json_get(src, "proof_status_request");
    if (!p) return true;
    const struct json_value *in = json_get(p, "input");
    if (!flp_proof_values(p, in)) return false;
    const char *root = json_get_str(json_get(in, "root"));
    const char *commit = json_get_str(json_get(in, "local_commit"));
    const char *base = json_get_str(json_get(in, "remote_base"));
    struct json_value obj = {0}, args = {0}; json_set_object(&obj); json_set_object(&args);
    bool ok = json_push_kv_str(&args, "root", root) && json_push_kv_str(&args, "local_commit", commit) &&
        json_push_kv_str(&args, "remote_base", base) && json_push_kv_str(&obj, "command", "dev.proof.status") &&
        json_push_kv(&obj, "input", &args) && json_push_kv(mine, "proof_status_request", &obj);
    json_free(&args); json_free(&obj); return ok;
}

static bool flp_where(const char *where)
{
    return !strcmp(where, "queued") || !strcmp(where, "in_flight") ||
        !strcmp(where, "outcome") || !strcmp(where, "unknown");
}

static bool flp_mine_valid(const struct json_value *mine, int64_t seq)
{
    if (!flp_unique(mine)) return false;
    const struct json_value *n = json_get(mine, "seq");
    if (!n || n->type != JSON_INT || json_get_int(n) != seq) return false;
    const char *where = json_get_str(json_get(mine, "where"));
    const char *state = json_get_str(json_get(mine, "state"));
    if (!flp_where(where)) return false;
    if (!flp_safe(state, 63, true) || (!strcmp(where, "unknown") && strcmp(state, "unknown"))) return false;
    const struct json_value *tip = json_get(mine, "tip_pushed");
    if (tip && (tip->type != JSON_STR || !flp_sha(json_get_str(tip)))) return false;
    if (strcmp(where, "outcome") == 0) return true;
    return strcmp(state, "landed") && !tip;
}

static bool flp_mine_context(struct json_value *dst, const struct json_value *mine)
{
    const char *where = json_get_str(json_get(mine, "where"));
    if (json_get(mine, "train_publication") && strcmp(where, "queued")) return false;
    return flp_number(dst, mine, "train_head_seq", 1, 1000000000, false) &&
        flp_text(dst, mine, "train_phase", 63, false) &&
        flp_number(dst, mine, "in_flight_seq", 1, 1000000000, false) &&
        flp_text(dst, mine, "in_flight_phase", 63, false) && flp_publication(dst, mine);
}

static bool flp_mine(struct json_value *dst, const struct json_value *mine, int64_t seq)
{
    if (!flp_mine_valid(mine, seq)) return false;
    const char *where = json_get_str(json_get(mine, "where"));
    const char *state = json_get_str(json_get(mine, "state"));
    return json_push_kv_int(dst, "seq", seq) && json_push_kv_str(dst, "where", where) &&
        json_push_kv_str(dst, "state", state) && flp_text(dst, mine, "hint", 511, false) &&
        flp_text(dst, mine, "next_action", 127, false) && flp_text(dst, mine, "detail", 1023, false) &&
        flp_text(dst, mine, "outcome_action", 511, false) &&
        flp_text(dst, mine, "tip_pushed", 40, false) && flp_mine_context(dst, mine) && flp_proof(dst, mine);
}

static bool flp_flight(struct json_value *dst, const struct json_value *data)
{
    const struct json_value *flight = json_get(data, "in_flight");
    if (!flight || flight->type == JSON_NULL) return true;
    if (!flp_unique(flight)) return false;
    struct json_value obj = {0}; json_set_object(&obj);
    bool ok = flp_number(&obj, flight, "seq", 1, 1000000000, true) &&
        flp_text(&obj, flight, "phase", 63, true) &&
        flp_number(&obj, flight, "elapsed_s", 0, INT64_MAX, false) && json_push_kv(dst, "in_flight", &obj);
    json_free(&obj); return ok;
}

static bool flp_header(const struct json_value *root)
{
    const struct json_value *ok = json_get(root, "ok");
    return flp_unique(root) && ok && ok->type == JSON_BOOL &&
        !strcmp(json_get_str(json_get(root, "schema")), "zcl.result.v1") &&
        !strcmp(json_get_str(json_get(root, "command")), "dev.land.status");
}

static bool flp_refusal(struct json_value *out, const struct json_value *root)
{
    const struct json_value *err = json_get(root, "error"), *mut = json_get(err, "mutated");
    const char *status = json_get_str(json_get(root, "status"));
    if (!flp_unique(err) || !mut || mut->type != JSON_BOOL || json_get_bool(mut) ||
        (strcmp(status, "failed") && strcmp(status, "blocked"))) return false;
    return flp_text(out, err, "code", 63, true) && flp_text(out, err, "message", 255, true);
}

static bool flp_observation(struct json_value *out, const struct json_value *root, int64_t seq)
{
    const struct json_value *data = json_get(root, "data"), *mine = json_get(data, "mine");
    if (strcmp(json_get_str(json_get(root, "status")), "passed") ||
        strcmp(json_get_str(json_get(root, "data_schema")), "zcl.land.v1") || !flp_unique(data)) return false;
    if (json_get(mine, "proof_status_request")) {
        const struct json_value *flight = json_get(data, "in_flight");
        const struct json_value *n = json_get(flight, "seq");
        if (strcmp(json_get_str(json_get(mine, "where")), "in_flight") || !n ||
            n->type != JSON_INT || json_get_int(n) != seq) return false;
    }
    struct json_value obj = {0}; json_set_object(&obj);
    bool ok = flp_mine(&obj, mine, seq) && json_push_kv_str(out, "schema", "zcl.fleet_landing_observation.v1") &&
        json_push_kv(out, "mine", &obj) && flp_flight(out, data) &&
        flp_number(out, data, "queued_count", 0, INT64_MAX, false);
    json_free(&obj); return ok;
}

static bool flp_complete(const struct zcl_spawn_binary_observation *o, size_t cap)
{
    return o->exit_observed && o->exit_code >= 0 && o->exit_code != 255 && o->eof &&
           !o->overflow && !o->timed_out && o->output_len > 0 && o->output_len <= cap;
}

static enum zcl_fleet_landing_peer_result flp_decode(
    char *wire, const struct zcl_spawn_binary_observation *obs, int64_t seq, struct json_value *out)
{
    wire[obs->output_len] = 0;
    struct json_value root = {0}, result = {0}; json_set_object(&result);
    bool parsed = !memchr(wire, 0, obs->output_len) && !strstr(wire, "\\u0000") &&
                  json_read(&root, wire, obs->output_len) && flp_header(&root);
    enum zcl_fleet_landing_peer_result status = ZCL_FLEET_LANDING_PEER_BAD_REPLY;
    if (parsed && !json_get_bool(json_get(&root, "ok"))) {
        if (flp_refusal(&result, &root)) status = ZCL_FLEET_LANDING_PEER_REFUSED;
    } else if (parsed && obs->exit_code == 0 && flp_observation(&result, &root, seq)) {
        status = ZCL_FLEET_LANDING_PEER_OK;
    }
    if ((status == ZCL_FLEET_LANDING_PEER_OK || status == ZCL_FLEET_LANDING_PEER_REFUSED) &&
        !json_copy_checked(out, &result)) {
        json_set_object(out);
        status = ZCL_FLEET_LANDING_PEER_NO_MEMORY;
    }
    json_free(&result); json_free(&root); return status;
}

static bool flp_capture(const char *const *argv, char *wire, struct zcl_spawn_binary_observation *obs)
{
#if defined(ZCL_TESTING)
    if (flp_test_transport) return flp_test_transport(argv, wire, FLP_OUTPUT_MAX, FLP_TIMEOUT_MS, obs) == 0;
#endif
    return zcl_result_is_ok(zcl_spawn_capture_binary(argv, wire, FLP_OUTPUT_MAX, FLP_TIMEOUT_MS, obs));
}

enum zcl_fleet_landing_peer_result zcl_fleet_landing_peer_read(
    const char *peer, const char *peer_binary, int64_t seq, struct json_value *out)
{
    if (!out) return ZCL_FLEET_LANDING_PEER_BAD_INPUT;
    json_set_object(out);
    if (!flp_atom(peer, 64) || !flp_binary(peer_binary) || seq < 1 || seq > 1000000000)
        return ZCL_FLEET_LANDING_PEER_BAD_INPUT;
    char arg[40];
    int n = snprintf(arg, sizeof(arg), "--seq=%lld", (long long)seq);
    if (n <= 0 || (size_t)n >= sizeof(arg)) return ZCL_FLEET_LANDING_PEER_BAD_INPUT;
    const char *binary = peer_binary && peer_binary[0] ? peer_binary : "z23-dev";
    const char *argv[] = {"ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "--", peer,
        binary, "dev", "land", "status", arg, "--poll=true", "--json", NULL};
    struct zcl_frame frame = {0};
    char *wire = zcl_frame_alloc(&frame, FLP_OUTPUT_MAX + 1u, "fleet_landing.stdout");
    if (!wire) { zcl_frame_free(&frame); return ZCL_FLEET_LANDING_PEER_NO_MEMORY; }
    struct zcl_spawn_binary_observation obs = {0};
    bool transport_ok = flp_capture(argv, wire, &obs);
    enum zcl_fleet_landing_peer_result status = ZCL_FLEET_LANDING_PEER_TRANSPORT;
    if (flp_complete(&obs, FLP_OUTPUT_MAX) && (transport_ok || obs.exit_code != 0))
        status = flp_decode(wire, &obs, seq, out);
    zcl_frame_free(&frame); return status;
}
