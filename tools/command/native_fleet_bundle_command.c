/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The `fleet bundle` leaves — hand one bounded file (a git bundle,
 *          1 B to 5 MiB) to another Z23 node over the package swarm instead
 *          of scp+ssh, so a contributor with no ssh can land a commit.
 *
 *   fleet bundle offer   put the file in this node's package store (pinned,
 *                        never evicting), announce it, and report the root,
 *                        the sha256 of the file bytes, the size and (when
 *                        known) this node's own onion name.
 *   fleet bundle fetch   ask the swarm for a root, wait a bounded time,
 *                        recompute the sha256, and only on a match create
 *                        --out (0600, never overwriting).
 *
 * WHERE IT RUNS. The store and the swarm engine are in the node, so the
 * one-shot CLI forwards each step over the node RPC (fleet_bundle_offer,
 * fleet_bundle_fetch) and the node runs the same handler against its
 * resident store. The fetch step is non-blocking in the node; the CLI polls
 * it until the file is written or the bounded wait ends. The bytes are never
 * executed here: `dev land receive --bundle=<out>` is the next, separate
 * step. The core is native_fleet_bundle.c. */

#include "command/native_command.h"
#include "command/native_fleet_bundle.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "config/boot_zcode_swarm.h"
#include "controllers/rpc_client.h"
#include "controllers/rpc_params.h"
#include "json/json.h"
#include "net/tor_integration.h"
#include "platform/private_file.h"
#include "platform/socket_compat.h" /* supplies inet_pton via arpa/inet.h (POSIX) / ws2tcpip.h (Win32) */
#include "platform/time_compat.h"
#include "rpc/protocol.h"
#include "session/fleet_board_proto.h"
#include "util/log_macros.h"
#include "platform/path_compat.h"
#include "vcs/bundle_carry.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm_node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FBC_TIMEOUT_DEFAULT_S 300
#define FBC_TIMEOUT_MAX_S 1800
#define FBC_POLL_MS 2000
#define FBC_BOUND_PEERS_MAX 8u
#define FBC_OFFER_CMD "fleet.bundle.offer"
#define FBC_FETCH_CMD "fleet.bundle.fetch"

static const char *fbc_str(const struct json_value *input, const char *key)
{
    const struct json_value *v = json_get(input, key);
    return v ? json_get_str(v) : NULL;
}

static void fbc_fail(struct zcl_command_reply *reply, const char *code,
                     const char *message, bool retryable, bool mutated,
                     const char *command)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           retryable ? ZCL_COMMAND_EXIT_TRANSIENT
                                     : ZCL_COMMAND_EXIT_INVALID,
                           code, "execute", retryable, mutated, message,
                           command);
}

static bool fbc_request_too_large(const struct json_value *body)
{
    static const char reason[] = "JSON-RPC request too large";
    const struct json_value *err = json_get(body, "error");
    const struct json_value *obj =
        (err && err->type == JSON_OBJ) ? err : body;
    const struct json_value *code = json_get(obj, "code");
    const char *message = json_get_str(json_get(obj, "message"));
    return code && code->type == JSON_INT &&
           json_get_int(code) == RPC_INTERNAL_ERROR && message &&
           strncmp(message, reason, sizeof(reason) - 1) == 0;
}

static void fbc_request_too_large_reply(struct zcl_command_reply *reply,
                                        const char *command)
{
    char message[256];
    (void)snprintf(message, sizeof(message),
        "the serialized bundle request exceeds the %u-byte JSON-RPC client "
        "buffer. Use a smaller request. No request was sent.",
        (unsigned)RPC_CLIENT_MAX_REQUEST_BODY_BYTES);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, "REQUEST_TOO_LARGE",
                           "dispatch", false, false, message, command);
}

static bool fbc_port_ok(const char *s)
{
    if (!s || *s < '1' || *s > '9') return false;
    unsigned port = 0;
    size_t digits = 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9' || ++digits > 5u) return false;
        port = port * 10u + (unsigned)(*s - '0');
        if (port > 65535u) return false;
    }
    return port != 0;
}

static bool fbc_address_spelling_ok(const char *address)
{
    /* Reject spellings that some inet_pton implementations accept. */
    if (strchr(address, '%')) return false;

    const char *colon = strrchr(address, ':');
    const char *ipv4 = colon ? colon + 1 : address;
    if (!strchr(ipv4, '.')) return true;

    for (const char *octet = ipv4; octet;) {
        if (octet[0] == '0' && octet[1] >= '0' && octet[1] <= '9') return false;
        const char *dot = strchr(octet, '.');
        octet = dot ? dot + 1 : nullptr;
    }
    return true;
}

static bool fbc_endpoint_ok(const char *s)
{
    if (!s || !*s) return false;
    bool v6 = *s == '[';
    const char *host = v6 ? s + 1 : s;
    const char *end = strchr(host, v6 ? ']' : ':');
    char address[INET6_ADDRSTRLEN];
    if (!end || (size_t)(end - host) >= sizeof(address)) return false;
    const char *colon = v6 ? end + 1 : end;
    if (*colon != ':' || !fbc_port_ok(colon + 1)) return false;
    memcpy(address, host, (size_t)(end - host));
    address[end - host] = '\0';
    if (!fbc_address_spelling_ok(address)) return false;
    if (v6) {
        struct in6_addr ip;
        return inet_pton(AF_INET6, address, &ip) == 1 && !IN6_IS_ADDR_UNSPECIFIED(&ip);
    }
    struct in_addr ip;
    return inet_pton(AF_INET, address, &ip) == 1 && ip.s_addr != 0;
}

static bool fbc_parse_endpoint(const struct json_value *input, const char **endpoint,
                               struct zcl_command_reply *reply, const char *command)
{
    *endpoint = fbc_str(input, "endpoint");
    if (!json_get(input, "endpoint") || fbc_endpoint_ok(*endpoint)) return true;
    fbc_fail(reply, "BAD_ENDPOINT", "endpoint must be a numeric IP address and port",
             false, false, command);
    return false;
}

static void fbc_fail_outcome(struct zcl_command_reply *reply,
                             const struct zcl_fleet_bundle_outcome *o,
                             const char *command)
{
    fbc_fail(reply, o->code, o->message, o->retryable, o->mutated, command);
}

static void fbc_push_hex(struct json_value *obj, const char *key,
                         const uint8_t bytes[32])
{
    char hex[65];
    zcl_hex_encode(bytes, 32, hex);
    (void)json_push_kv_str(obj, key, hex);
}

/* ── forwarding to the node ──────────────────────────────────────── */

static void fbc_fetch_observation_next(struct zcl_command_reply *reply,
                                       const char *root, const char *reason);

static bool fbc_refusal_fields_once(const struct json_value *body)
{
    static const char *const fields[] = {"ok", "code", "message", "retryable", "mutated"};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        size_t count = 0;
        for (size_t j = 0; j < json_size(body); ++j)
            if (!strcmp(body->keys[j], fields[i])) ++count;
        if (count != 1) return false;
    }
    return true;
}

static bool fbc_unmutated_refusal(const struct json_value *body, bool can_retry)
{
    const struct json_value *ok = json_get(body, "ok");
    const struct json_value *retryable = json_get(body, "retryable");
    const struct json_value *mutated = json_get(body, "mutated");
    return fbc_refusal_fields_once(body) && ok && ok->type == JSON_BOOL && !json_get_bool(ok) &&
        retryable && retryable->type == JSON_BOOL && json_get_bool(retryable) == can_retry &&
        mutated && mutated->type == JSON_BOOL && !json_get_bool(mutated);
}

static bool fbc_resident_noise_refusal(const char *method, const char *peer,
                                      const struct json_value *body)
{
    const char *code = fbc_str(body, "code"), *message = fbc_str(body, "message");
    return !strcmp(method, "fleet_bundle_fetch") && fbc_unmutated_refusal(body, false) &&
        zcl_fleet_bundle_peer_is_noise(peer, NULL) &&
        code && !strcmp(code, "BAD_PEER") && message && message[0];
}

/* BAD_PEER identifies the resident's refusal, not its version or capabilities. */
static void fbc_resident_selector_hint(const char *method, const char *peer, const char *root,
                                       const struct json_value *body,
                                       struct zcl_command_reply *reply)
{
    if (!fbc_resident_noise_refusal(method, peer, body)) return;
    struct json_value facts = {0}; json_set_object(&facts);
    bool ok = json_push_kv_str(&facts, "refusal_source", "resident-rpc") &&
        json_push_kv_str(&facts, "rpc_method", method) &&
        json_push_kv_str(&facts, "selector_kind", "noise") &&
        json_push_kv_bool(&facts, "local_selector_valid", true) &&
        json_push_kv_str(&facts, "resident_selector_support", "unobserved") &&
        json_push_kv(&reply->data, "failure_facts", &facts);
    if (!ok) LOG_WARN("fleet.bundle", "cannot attach resident selector refusal observations");
    json_free(&facts);
    fbc_fetch_observation_next(reply, root,
        "resident rejected a locally valid Noise selector; inspect this root's observations");
}

static bool fbc_waiting_for_noise(const struct json_value *body)
{
    const char *code = fbc_str(body, "code"), *message = fbc_str(body, "message");
    return code && !strcmp(code, "NO_NOISE_PEER") && message && *message &&
        fbc_unmutated_refusal(body, true);
}

static void fbc_forward_refusal(const char *method, const struct json_value *fwd,
                                const struct json_value *body, struct zcl_command_reply *reply,
                                const char *command)
{
    const char *code = fbc_str(body, "code"), *message = fbc_str(body, "message");
    fbc_fail(reply, code && *code ? code : "NODE_REFUSED",
             message && *message ? message : "The node refused this step without an explanation. Check the node logs for details.",
             json_get_bool_or(body, "retryable", false),
             json_get_bool_or(body, "mutated", false), command);
    fbc_resident_selector_hint(method, fbc_str(fwd, "peer"), fbc_str(fwd, "root"), body, reply);
}

/* A waiting response leaves the reply clean so the exact request can be retried. */
static bool fbc_forward(const char *method, const struct json_value *fwd,
                        struct zcl_command_reply *reply, struct json_value *data,
                        const char *command, bool *waiting)
{
    struct rpc_arg_builder args;
    rpc_arg_builder_init(&args);
    rpc_arg_builder_push_value(&args, fwd);
    char *params = rpc_arg_builder_to_json(&args);
    if (!params) {
        fbc_fail(reply, "ARG_BUILD_FAILED", "could not encode the request",
                 false, false, command);
        return false;
    }
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call(method, params);
    free(params);
    struct json_value body;
    json_init(&body);
    bool decoded = raw && json_read(&body, raw, strlen(raw)) &&
                   body.type == JSON_OBJ;
    bool too_large = decoded && fbc_request_too_large(&body);
    bool parsed = decoded && json_get(&body, "ok");
    free(raw);
    if (!parsed) {
        json_free(&body);
        if (too_large) {
            fbc_request_too_large_reply(reply, command);
        } else {
            fbc_fail(reply, "NODE_UNAVAILABLE",
                     "the node did not answer (is it running with "
                     "-packagehost=1?)", true, false, command);
        }
        return false;
    }
    const struct json_value *d = json_get(&body, "data");
    if (json_get_bool_or(&body, "ok", false) && d && d->type == JSON_OBJ) {
        json_init(data);
        json_copy(data, d);
        json_free(&body);
        return true;
    }
    if (waiting && fbc_waiting_for_noise(&body)) {
        *waiting = true;
        json_free(&body);
        return false;
    }
    fbc_forward_refusal(method, fwd, &body, reply, command);
    json_free(&body);
    return false;
}

/* ── offer ───────────────────────────────────────────────────────── */

static bool fbc_parse_hex32(const struct json_value *input, const char *key,
                            uint8_t out[32]);

static bool fbc_offer_coordinates(const struct json_value *data)
{
    uint8_t hash[32];
    const struct json_value *size = json_get(data, "size");
    const struct json_value *pinned = json_get(data, "pinned");
    return fbc_parse_hex32(data, "root", hash) && fbc_parse_hex32(data, "sha256", hash) &&
        size && size->type == JSON_INT && json_get_int(size) > 0 &&
        json_get_int(size) <= VCS_BUNDLE_MAX_BYTES &&
        pinned && pinned->type == JSON_BOOL && json_get_bool(pinned);
}

static void fbc_offer_board_next(struct zcl_command_reply *reply, const char *peer,
                                 const char *endpoint)
{
    if (!fbc_offer_coordinates(&reply->data)) return;
    char input[512];
    int n = snprintf(input, sizeof(input),
        "{\"kind\":\"offer\",\"scope\":\"fleet\",\"text\":\"READY root=%s sha256=%s size=%lld%s%s%s%s\"}",
        fbc_str(&reply->data, "root"), fbc_str(&reply->data, "sha256"),
        (long long)json_get_int(json_get(&reply->data, "size")),
        peer ? " peer=" : "", peer ? peer : "",
        endpoint ? " endpoint=" : "", endpoint ? endpoint : "");
    if (n <= 0 || (size_t)n >= sizeof(input) ||
        !zcl_command_reply_add_next(reply, "fleet.board.post", input,
            "share these pinned bytes on the private fleet board; add your agent identity if required"))
        LOG_WARN("fleet.bundle", "cannot attach pinned offer board suggestion");
}

static bool fbc_offer_string(struct json_value *data, const char *key, const char *value)
{
    /* A forwarding CLI can receive route aliases from an older resident. */
    for (size_t i = 0; i < data->num_children; i++) {
        if (strcmp(data->keys[i], key)) continue;
        if (!value) json_set_null(&data->children[i]);
        else json_set_str(&data->children[i], value);
        return !value || data->children[i].type == JSON_STR;
    }
    const struct json_value none = {0};
    return value ? json_push_kv_str(data, key, value) : json_push_kv(data, key, &none);
}

static bool fbc_offer_aliases(struct json_value *data, const char *noise)
{
    return json_push_kv_str(data, "package_root", fbc_str(data, "root")) &&
        json_push_kv_str(data, "file_sha256", fbc_str(data, "sha256")) &&
        json_push_kv_int(data, "file_size_bytes", json_get_int(json_get(data, "size"))) &&
        json_push_kv_int(data, "announce_frames_queued", json_get_int(json_get(data, "announced"))) &&
        fbc_offer_string(data, "peer_identity", noise);
}

static void fbc_offer_finish(struct zcl_command_reply *reply, const char *endpoint)
{
    struct json_value *data = &reply->data;
    const char *noise = fbc_str(data, "noise_peer"), *onion = fbc_str(data, "onion");
    if (!zcl_fleet_bundle_peer_is_noise(noise, NULL)) noise = NULL;
    if (!zcl_fleet_bundle_peer_is_onion(onion)) onion = NULL;
    /* A Noise fingerprint identifies a provider but cannot dial a cold peer. */
    const char *direct = noise ? endpoint : NULL;
    const char *peer = onion && !direct ? onion : noise;
    const char *transport = direct ? "direct_tcp" : onion ? "onion" : "unspecified";
    if ((!json_get(data, "package_root") && !fbc_offer_aliases(data, noise)) ||
        !fbc_offer_string(data, "endpoint", direct) || !fbc_offer_string(data, "transport", transport)) {
        fbc_fail(reply, "RESULT_BUILD_FAILED", "could not encode the offer", false, true, FBC_OFFER_CMD);
        return;
    }
    fbc_offer_board_next(reply, peer, direct);
}

static void fbc_offer_local_identity(struct json_value *data)
{
    const char *onion = tor_integration_get_onion_address();
    if (onion && *onion) json_push_kv_str(data, "onion", onion);
    char noise[71]; uint8_t fp[32];
    if (boot_zcode_swarm_local_noise_fingerprint(fp)) {
        memcpy(noise, "noise:", 6);
        zcl_hex_encode(fp, sizeof(fp), noise + 6);
        json_push_kv_str(data, "noise_peer", noise);
    }
}

static void fbc_offer(const char *file, const char *endpoint, const uint8_t *expected,
                      struct zcl_command_reply *reply)
{
    if (!platform_path_is_absolute(file)) {
        fbc_fail(reply, "MISSING_FILE",
                 "file is required and must be an absolute path", false,
                 false, FBC_OFFER_CMD);
        return;
    }
    struct vcs_package_store *store = vcs_package_store_global();
    if (!store) {
        struct json_value fwd, data;
        json_init(&fwd);
        json_set_object(&fwd);
        char sha256[65];
        if (expected) zcl_hex_encode(expected, 32, sha256);
        if (!json_push_kv_str(&fwd, "file", file) ||
            (expected && !json_push_kv_str(&fwd, "sha256", sha256)) ||
            (endpoint && !json_push_kv_str(&fwd, "endpoint", endpoint))) {
            json_free(&fwd);
            fbc_fail(reply, "ARG_BUILD_FAILED", "could not encode the offer", false, false, FBC_OFFER_CMD);
            return;
        }
        bool ok = fbc_forward(expected ? "fleet_bundle_offer_checked" : "fleet_bundle_offer", &fwd, reply, &data,
                              FBC_OFFER_CMD, NULL);
        json_free(&fwd);
        if (!ok)
            return;
        json_copy(&reply->data, &data);
        json_free(&data);
        fbc_offer_finish(reply, endpoint);
        return;
    }
    struct zcl_fleet_bundle_outcome o;
    if (zcl_fleet_bundle_offer_checked(store, vcs_swarm_engine_global(), file, expected, &o) !=
        ZCL_FLEET_BUNDLE_DONE) {
        fbc_fail_outcome(reply, &o, FBC_OFFER_CMD);
        return;
    }
    fbc_push_hex(&reply->data, "root", o.root);
    fbc_push_hex(&reply->data, "sha256", o.sha256);
    (void)json_push_kv_int(&reply->data, "size", (int64_t)o.size);
    (void)json_push_kv_int(&reply->data, "announced", (int64_t)o.announced);
    (void)json_push_kv_bool(&reply->data, "pinned", true);
    fbc_offer_local_identity(&reply->data);
    fbc_offer_finish(reply, endpoint);
}

void zcl_native_handle_fleet_bundle_offer(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!request || !reply) return;
    const char *endpoint;
    if (fbc_parse_endpoint(request->input, &endpoint, reply, FBC_OFFER_CMD))
        fbc_offer(fbc_str(request->input, "file"), endpoint, NULL, reply);
}

void zcl_native_fleet_bundle_offer_checked(const char *file, const char *sha256,
                                           struct zcl_command_reply *reply)
{
    uint8_t expected[32];
    if (!sha256 || strlen(sha256) != 64 || !zcl_hex_decode_lower(sha256, expected, 32)) {
        fbc_fail(reply, "BAD_SHA256", "sha256 must be 64 lowercase hex chars",
                 false, false, FBC_OFFER_CMD);
        return;
    }
    fbc_offer(file, NULL, expected, reply);
}

/* Fetch */

struct fbc_endpoint_list {
    size_t count;
    const char *raw[ZCL_FLEET_BUNDLE_PEERS_MAX];
};

struct fbc_fetch_in {
    struct zcl_fleet_bundle_fetch_args args;
    const char *peer, *endpoint;
    bool peer_is_noise;
    uint8_t peer_noise_fp[32];
    struct zcl_fleet_bundle_peer_list extra_peers;
    struct fbc_endpoint_list extra_endpoints;
    int64_t timeout_s, provider_hint_count;
};

static bool fbc_parse_hex32(const struct json_value *input, const char *key,
                            uint8_t out[32])
{
    const char *hex = fbc_str(input, key);
    return hex && strlen(hex) == 64u && zcl_hex_decode_lower(hex, out, 32);
}

static bool fbc_parse_timeout(const struct json_value *input,
                              struct fbc_fetch_in *in)
{
    const struct json_value *t = json_get(input, "timeout_s");
    in->timeout_s = FBC_TIMEOUT_DEFAULT_S;
    if (!t)
        return true;
    if (t->type != JSON_INT || json_get_int(t) < 1 ||
        json_get_int(t) > FBC_TIMEOUT_MAX_S)
        return false;
    in->timeout_s = json_get_int(t);
    return true;
}

static bool fbc_endpoint_list_has(const struct fbc_endpoint_list *list,
                                  const char *ep)
{
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->raw[i], ep) == 0)
            return true;
    }
    return false;
}

static bool fbc_has_any_noise_peer(const struct fbc_fetch_in *in)
{
    if (in->peer_is_noise)
        return true;
    for (size_t i = 0; i < in->extra_peers.count; i++) {
        if (in->extra_peers.is_noise[i])
            return true;
    }
    return false;
}

static bool fbc_parse_endpoints(const struct json_value *input,
                                struct zcl_command_reply *reply,
                                struct fbc_fetch_in *in)
{
    const struct json_value *arr = input ? json_get(input, "endpoints") : NULL;
    if (!arr)
        return true;
    size_t n = (arr->type == JSON_ARR) ? json_size(arr) : 0;
    if (arr->type != JSON_ARR || n == 0 || n > ZCL_FLEET_BUNDLE_PEERS_MAX) {
        fbc_fail(reply, "BAD_ENDPOINT",
                 "endpoints must be 1..8 numeric IP:port addresses",
                 false, false, FBC_FETCH_CMD);
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        const struct json_value *it = json_at(arr, i);
        const char *ep = (it && it->type == JSON_STR) ? json_get_str(it) : NULL;
        if (!ep || !fbc_endpoint_ok(ep)) {
            fbc_fail(reply, "BAD_ENDPOINT",
                     "endpoints must be numeric IP:port addresses",
                     false, false, FBC_FETCH_CMD);
            return false;
        }
        if (!fbc_endpoint_list_has(&in->extra_endpoints, ep))
            in->extra_endpoints.raw[in->extra_endpoints.count++] = ep;
    }
    if (!fbc_has_any_noise_peer(in)) {
        fbc_fail(reply, "BAD_ENDPOINT",
                 "endpoints requires at least one paired noise:<64 lowercase hex> peer",
                 false, false, FBC_FETCH_CMD);
        return false;
    }
    return true;
}

static bool fbc_parse_selector(const struct json_value *input, struct zcl_command_reply *reply,
                               struct fbc_fetch_in *in)
{
    in->peer = fbc_str(input, "peer");
    in->peer_is_noise = zcl_fleet_bundle_peer_is_noise(in->peer, in->peer_noise_fp);
    if (!fbc_parse_endpoint(input, &in->endpoint, reply, FBC_FETCH_CMD)) return false;
    if (in->endpoint && !in->peer_is_noise) {
        fbc_fail(reply, "BAD_ENDPOINT", "endpoint requires a paired noise:<64 lowercase hex> peer",
                 false, false, FBC_FETCH_CMD);
        return false;
    }
    if (in->peer && !in->peer_is_noise && !zcl_fleet_bundle_peer_is_onion(in->peer)) {
        fbc_fail(reply, "BAD_PEER", "peer must be a v3 .onion name or noise:<64 lowercase hex>",
                 false, false, FBC_FETCH_CMD);
        return false;
    }
    if (!zcl_fleet_bundle_parse_peers(input, &in->extra_peers)) {
        fbc_fail(reply, "BAD_PEER", "peers must be 1..8 v3 .onion or noise:<64 lowercase hex> selectors",
                 false, false, FBC_FETCH_CMD);
        return false;
    }
    return fbc_parse_endpoints(input, reply, in);
}

/* Validate every field before anything is contacted. */
static bool fbc_parse_fetch(const struct json_value *input,
                            struct zcl_command_reply *reply,
                            struct fbc_fetch_in *in)
{
    memset(in, 0, sizeof(*in));
    in->provider_hint_count = -1;
    if (!fbc_parse_hex32(input, "root", in->args.root)) {
        fbc_fail(reply, "BAD_ROOT", "root must be 64 lowercase hex chars",
                 false, false, FBC_FETCH_CMD);
        return false;
    }
    if (!fbc_parse_hex32(input, "sha256", in->args.sha256)) {
        fbc_fail(reply, "BAD_SHA256",
                 "sha256 must be 64 lowercase hex chars", false, false,
                 FBC_FETCH_CMD);
        return false;
    }
    const struct json_value *size = json_get(input, "size");
    if (!size || size->type != JSON_INT || json_get_int(size) < 1 ||
        json_get_int(size) > (int64_t)VCS_BUNDLE_MAX_BYTES) {
        fbc_fail(reply, "BAD_SIZE",
                 "size must be 1 to 5242880 bytes: the bundle file's exact "
                 "byte count the offer reports (fleet bundle offer)", false,
                 false, FBC_FETCH_CMD);
        return false;
    }
    in->args.size = (uint64_t)json_get_int(size);
    in->args.out_path = fbc_str(input, "out");
    if (!platform_path_is_absolute(in->args.out_path)) {
        fbc_fail(reply, "MISSING_OUT",
                 "out is required and must be an absolute path", false,
                 false, FBC_FETCH_CMD);
        return false;
    }
    if (!fbc_parse_selector(input, reply, in)) return false;
    if (!fbc_parse_timeout(input, in)) {
        fbc_fail(reply, "BAD_TIMEOUT", "timeout_s must be 1 to 1800", false,
                 false, FBC_FETCH_CMD);
        return false;
    }
    return true;
}

static void fbc_render_step(struct zcl_command_reply *reply,
                            const struct zcl_fleet_bundle_fetch_args *a,
                            const struct zcl_fleet_bundle_outcome *o)
{
    bool done = o->status == ZCL_FLEET_BUNDLE_DONE;
    (void)json_push_kv_str(&reply->data, "state",
                           done ? "complete" : "pending");
    fbc_push_hex(&reply->data, "root", a->root);
    if (done) {
        (void)json_push_kv_str(&reply->data, "path", a->out_path);
        fbc_push_hex(&reply->data, "sha256", o->sha256);
        (void)json_push_kv_int(&reply->data, "size", (int64_t)o->size);
        return;
    }
    (void)json_push_kv_int(&reply->data, "present_chunks",
                           (int64_t)o->present_chunks);
    (void)json_push_kv_int(&reply->data, "total_chunks",
                           (int64_t)o->total_chunks);
}

/* Dial the supplied route through the node's addnode RPC (the same call
 * `network peer add` makes). */
static bool fbc_add_peer(const char *peer, struct zcl_command_reply *reply)
{
    struct rpc_arg_builder args;
    rpc_arg_builder_init(&args);
    rpc_arg_builder_push_str(&args, peer);
    rpc_arg_builder_push_str(&args, "add");
    char *params = rpc_arg_builder_to_json(&args);
    if (!params) {
        fbc_fail(reply, "ARG_BUILD_FAILED", "could not encode addnode",
                 false, false, FBC_FETCH_CMD);
        return false;
    }
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call("addnode", params);
    free(params);
    struct json_value body;
    json_init(&body);
    bool parsed = raw && json_read(&body, raw, strlen(raw));
    free(raw);
    bool refused = !parsed;
    if (parsed && body.type == JSON_STR)
        refused = true;
    if (parsed && body.type == JSON_OBJ) {
        const struct json_value *err = json_get(&body, "error");
        refused = (err && !json_is_null(err)) ||
                  (json_get(&body, "code") && json_get(&body, "message"));
    }
    json_free(&body);
    if (refused)
        fbc_fail(reply, "PEER_ADD_REFUSED",
                 "the node did not accept the peer address", true, false,
                 FBC_FETCH_CMD);
    return !refused;
}

static size_t fbc_resolve_selector(const char *peer, bool is_noise, const uint8_t fp[32],
                                   uint64_t *bound, size_t count)
{
    uint64_t tmp[FBC_BOUND_PEERS_MAX];
    size_t got = is_noise
        ? boot_zcode_swarm_peers_for_noise(fp, tmp, FBC_BOUND_PEERS_MAX)
        : boot_zcode_swarm_peers_for_onion(peer, tmp, FBC_BOUND_PEERS_MAX);
    return zcl_fleet_bundle_append_providers(bound, count, FBC_BOUND_PEERS_MAX, tmp, got);
}

static void fbc_bind_providers(struct fbc_fetch_in *in, uint64_t bound[FBC_BOUND_PEERS_MAX])
{
    if (in->args.local_only || (!in->peer && in->extra_peers.count == 0)) return;
    size_t n = 0;
    bool any_onion = (in->peer && !in->peer_is_noise);
    if (in->peer) n = fbc_resolve_selector(in->peer, in->peer_is_noise, in->peer_noise_fp, bound, n);
    for (size_t i = 0; i < in->extra_peers.count; i++) {
        if (!in->extra_peers.is_noise[i]) any_onion = true;
        n = fbc_resolve_selector(in->extra_peers.raw[i], in->extra_peers.is_noise[i],
                                 in->extra_peers.noise_fp[i], bound, n);
    }
    in->args.providers = bound;
    in->args.provider_count = n;
    in->args.providers_required = !any_onion;
}

static void fbc_fetch_resident(struct vcs_package_store *store,
                               struct fbc_fetch_in *in,
                               struct zcl_command_reply *reply)
{
    in->args.now = (uint64_t)platform_time_wall_unix();
    in->args.day = (int64_t)(in->args.now / 86400u);
    uint64_t bound[FBC_BOUND_PEERS_MAX];
    fbc_bind_providers(in, bound);
    struct zcl_fleet_bundle_outcome o;
    if (zcl_fleet_bundle_fetch_step(store, vcs_swarm_engine_global(),
                                    &in->args, &o) ==
        ZCL_FLEET_BUNDLE_REFUSED) {
        fbc_fail_outcome(reply, &o, FBC_FETCH_CMD);
        return;
    }
    fbc_render_step(reply, &in->args, &o);
    if (in->peer && o.status == ZCL_FLEET_BUNDLE_PENDING) {
        struct json_value hint;
        json_init(&hint); json_set_object(&hint);
        (void)json_push_kv_str(&hint, "peer", in->peer);
        (void)json_push_kv_int(&hint, "count", (int64_t)in->args.provider_count);
        (void)json_push_kv(&reply->data, "provider_hint", &hint);
        json_free(&hint);
    }
}

/* These fields identify and verify the local bytes. The peer only selects
 * a source when a network fetch is needed. */
static bool fbc_fwd_object(const struct fbc_fetch_in *in,
                           struct json_value *fwd)
{
    json_init(fwd);
    json_set_object(fwd);
    char hex[65];
    zcl_hex_encode(in->args.root, 32, hex);
    bool ok = json_push_kv_str(fwd, "root", hex);
    zcl_hex_encode(in->args.sha256, 32, hex);
    ok = ok && json_push_kv_str(fwd, "sha256", hex);
    ok = ok && json_push_kv_int(fwd, "size", (int64_t)in->args.size);
    ok = ok && json_push_kv_str(fwd, "out", in->args.out_path);
    return ok;
}

enum fbc_local_result { FBC_LOCAL_ERROR, FBC_LOCAL_MISS, FBC_LOCAL_DONE };

static bool fbc_local_complete(const struct json_value *data, const struct fbc_fetch_in *in)
{
    char root[65], sha[65];
    zcl_hex_encode(in->args.root, 32, root); zcl_hex_encode(in->args.sha256, 32, sha);
    const char *state = fbc_str(data, "state"), *r = fbc_str(data, "root");
    const char *s = fbc_str(data, "sha256"), *path = fbc_str(data, "path");
    const struct json_value *size = json_get(data, "size");
    return data && data->type == JSON_OBJ && state && !strcmp(state, "complete") &&
        r && !strcmp(r, root) && s && !strcmp(s, sha) && path && !strcmp(path, in->args.out_path) &&
        size && size->type == JSON_INT && json_get_int(size) == (int64_t)in->args.size;
}

static bool fbc_local_old_node(const struct json_value *body)
{
    const struct json_value *legacy_code = json_get(body, "code");
    const char *method = fbc_str(body, "method");
    const char *legacy_message = fbc_str(body, "message");
    return legacy_code && legacy_code->type == JSON_INT &&
        json_get_int(legacy_code) == RPC_METHOD_NOT_FOUND && method &&
        !strcmp(method, "fleet_bundle_fetch_local") && legacy_message &&
        !strcmp(legacy_message, "Method not found");
}

static enum fbc_local_result fbc_local_invalid(struct zcl_command_reply *reply)
{
    fbc_fail(reply, "NODE_UNAVAILABLE", "the local bundle check returned an invalid response", true, true, FBC_FETCH_CMD);
    return FBC_LOCAL_ERROR;
}

static enum fbc_local_result fbc_local_refusal(const struct json_value *body,
                                                struct zcl_command_reply *reply)
{
    const char *code = fbc_str(body, "code"), *message = fbc_str(body, "message");
    const struct json_value *retryable = json_get(body, "retryable"), *mutated = json_get(body, "mutated");
    if (!code || !message || (retryable && retryable->type != JSON_BOOL) ||
        (mutated && mutated->type != JSON_BOOL)) return fbc_local_invalid(reply);
    if (!strcmp(code, "LOCAL_MISS") && retryable && mutated &&
        !json_get_bool(retryable) && !json_get_bool(mutated))
        return FBC_LOCAL_MISS;
    fbc_fail(reply, code, message, retryable && json_get_bool(retryable),
             mutated && json_get_bool(mutated), FBC_FETCH_CMD);
    return FBC_LOCAL_ERROR;
}

static enum fbc_local_result fbc_local_response(const struct json_value *body,
    const struct fbc_fetch_in *in, struct zcl_command_reply *reply)
{
    if (!body || body->type != JSON_OBJ) return fbc_local_invalid(reply);
    const struct json_value *ok = json_get(body, "ok");
    if (!ok && fbc_local_old_node(body)) return FBC_LOCAL_MISS;
    if (!ok || ok->type != JSON_BOOL) return fbc_local_invalid(reply);
    if (!json_get_bool(ok)) return fbc_local_refusal(body, reply);
    const struct json_value *data = json_get(body, "data");
    if (!fbc_local_complete(data, in) || !json_copy_checked(&reply->data, data))
        return fbc_local_invalid(reply);
    return FBC_LOCAL_DONE;
}

static enum fbc_local_result fbc_check_local(const struct fbc_fetch_in *in,
                                              struct zcl_command_reply *reply)
{
    struct json_value fwd, body, args; bool built = fbc_fwd_object(in, &fwd);
    json_init(&body); json_init(&args); json_set_array(&args);
    built = built && json_push_kv_bool(&fwd, "local_only", true) && json_push_back(&args, &fwd);
    size_t need = built ? json_write(&args, NULL, 0) : 0;
    char *params = need && need <= 32768u ? zcl_malloc(need + 1u, "bundle-local-rpc") : NULL;
    if (params && json_write(&args, params, need + 1u) != need) { free(params); params = NULL; }
    char *raw = NULL;
    if (params) { zcl_native_bridge_ensure_rpc(); raw = node_rpc_call("fleet_bundle_fetch_local", params); }
    enum fbc_local_result result = FBC_LOCAL_ERROR;
    if (raw && json_read(&body, raw, strlen(raw))) result = fbc_local_response(&body, in, reply);
    else if (params) fbc_fail(reply, "NODE_UNAVAILABLE", "the local bundle check did not answer", true, true, FBC_FETCH_CMD);
    else fbc_fail(reply, "ARG_BUILD_FAILED", "could not encode the local bundle check", false, false, FBC_FETCH_CMD);
    free(raw); free(params); json_free(&args); json_free(&body); json_free(&fwd); return result;
}

/* Read the node's peer list once and say whether the named onion is in it.
 * `count` gets the number of connected peers when the list was read. */
static enum zcl_fleet_bundle_peer_state fbc_probe_peer(const char *peer,
                                                       size_t *count)
{
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call("getpeerinfo", "[]");
    if (!raw)
        return ZCL_FLEET_PEER_UNKNOWN;
    struct json_value peers;
    json_init(&peers);
    bool parsed = json_read(&peers, raw, strlen(raw));
    free(raw);
    const struct json_value *arr = &peers;
    if (parsed && peers.type == JSON_OBJ && json_get(&peers, "result"))
        arr = json_get(&peers, "result");
    enum zcl_fleet_bundle_peer_state state = ZCL_FLEET_PEER_UNKNOWN;
    if (parsed && arr->type == JSON_ARR) {
        state = ZCL_FLEET_PEER_ABSENT;
        *count = json_size(arr);
        for (size_t i = 0; i < *count; i++) {
            const struct json_value *entry = json_at(arr, i);
            const char *addr = json_get_str(json_get(entry, "addr"));
            const char *fp = json_get_str(
                json_get(entry, "noise_peer_fingerprint_sha3"));
            if (zcl_fleet_bundle_addr_is_peer(peer, addr) ||
                zcl_fleet_bundle_noise_fp_is_peer(peer, fp)) {
                state = ZCL_FLEET_PEER_CONNECTED;
                break;
            }
        }
    }
    json_free(&peers);
    return state;
}

/* The FETCH_TIMEOUT reply. With --peer the peer's state goes in
 * data.failure_facts (the only data a failed envelope exports); the full
 * detail lives there because error.message is capped at 192 bytes. */
static void fbc_timeout_hint_facts(struct json_value *facts, int64_t selected)
{
    (void)json_push_kv_str(facts, "swarm_peer_hint",
                           selected < 0 ? "unknown" : selected ? "selected" : "none-eligible");
    (void)json_push_kv_str(facts, "request_delivery", "unobserved");
    if (selected < 0) return;
    (void)json_push_kv_str(facts, "selection_basis", "last-resident-fetch-step");
    (void)json_push_kv_int(facts, "provider_hint_count", selected);
    /* This records the call made, not the persisted download restriction:
     * an ordinary continuation can retain an earlier provider binding. */
    (void)json_push_kv_bool(facts, "ordinary_fetch_fallback", selected == 0);
}

static void fbc_fetch_observation_next(struct zcl_command_reply *reply,
                                       const char *root, const char *reason)
{
    uint8_t decoded[32];
    if (!root || strlen(root) != 64 || !zcl_hex_decode_lower(root, decoded, sizeof(decoded))) return;
    char input[80];
    (void)snprintf(input, sizeof(input), "{\"root\":\"%s\"}", root);
    if (zcl_command_reply_add_next(reply, "zcode.package.peers", input, reason))
        (void)zcl_command_reply_add_next(reply, "discover.describe",
            "{\"path\":\"fleet.bundle.fetch\"}",
            "inspect this command's contract and availability");
}

static void fbc_timeout_reply(
    struct zcl_command_reply *reply, const char *peer,
    enum zcl_fleet_bundle_peer_state state, size_t count, const char *root,
    int64_t selected)
{
    char summary[192];
    char detail[512];
    if (!zcl_fleet_bundle_timeout_summary(summary, sizeof(summary), peer,
                                          state))
        (void)snprintf(summary, sizeof(summary),
                       "the bundle did not arrive within timeout_s");
    if (peer && zcl_fleet_bundle_timeout_message(detail, sizeof(detail), peer,
                                                 state, root)) {
        struct json_value facts;
        json_init(&facts);
        json_set_object(&facts);
        (void)json_push_kv_str(&facts, "peer", peer);
        (void)json_push_kv_str(&facts, "detail", detail);
        (void)json_push_kv_str(&facts, "network_address_observation",
                               state == ZCL_FLEET_PEER_UNKNOWN ? "unknown" :
                               state == ZCL_FLEET_PEER_CONNECTED ? "present" : "absent");
        (void)json_push_kv_str(&facts, "network_address_basis", "getpeerinfo-at-timeout");
        fbc_timeout_hint_facts(&facts, selected);
        if (state != ZCL_FLEET_PEER_UNKNOWN) {
            (void)json_push_kv_bool(&facts, "peer_connected",
                                    state == ZCL_FLEET_PEER_CONNECTED);
            (void)json_push_kv_int(&facts, "peers_connected",
                                   (int64_t)count);
        }
        (void)json_push_kv(&reply->data, "failure_facts", &facts);
        json_free(&facts);
    }
    fbc_fail(reply, "FETCH_TIMEOUT", summary, true, false, FBC_FETCH_CMD);
    fbc_fetch_observation_next(reply, root,
        "inspect this root's current download and peer observations");
}

void zcl_native_fleet_bundle_timeout_reply(
    struct zcl_command_reply *reply, const char *peer,
    enum zcl_fleet_bundle_peer_state state, size_t count, const char *root)
{
    fbc_timeout_reply(reply, peer, state, count, root, -1);
}

static void fbc_fail_timeout(const struct fbc_fetch_in *in,
                             struct zcl_command_reply *reply)
{
    enum zcl_fleet_bundle_peer_state state = ZCL_FLEET_PEER_UNKNOWN;
    size_t count = 0;
    if (in->peer)
        state = fbc_probe_peer(in->peer, &count);
    char root[65];
    zcl_hex_encode(in->args.root, 32, root);
    fbc_timeout_reply(reply, in->peer, state, count, root, in->provider_hint_count);
}

/* Only an exact successful resident step can supply a provider hint. Old
 * residents and malformed or unrelated observations remain unknown. */
static void fbc_observe_hint(struct fbc_fetch_in *in, const struct json_value *data)
{
    in->provider_hint_count = -1;
    if (!in->peer) return;
    const struct json_value *hint = json_get(data, "provider_hint");
    const struct json_value *count = json_get(hint, "count");
    const char *peer = fbc_str(hint, "peer"), *root = fbc_str(data, "root");
    char expected[65];
    zcl_hex_encode(in->args.root, 32, expected);
    if (peer && !strcmp(peer, in->peer) && root && !strcmp(root, expected) &&
        count && count->type == JSON_INT && json_get_int(count) >= 0 &&
        json_get_int(count) <= FBC_BOUND_PEERS_MAX)
        in->provider_hint_count = json_get_int(count);
}

static bool fbc_poll_again(struct fbc_fetch_in *in, struct json_value *fwd,
                           struct zcl_command_reply *reply)
{
    struct json_value data;
    bool waiting = false;
    if (!fbc_forward("fleet_bundle_fetch", fwd, reply, &data, FBC_FETCH_CMD,
                     (in->endpoint || in->extra_endpoints.count > 0) ? &waiting : NULL))
        return waiting;
    const char *state = fbc_str(&data, "state");
    bool complete = state && !strcmp(state, "complete");
    if (complete) json_copy(&reply->data, &data);
    else fbc_observe_hint(in, &data);
    json_free(&data);
    if (complete) return false;
    if (!json_get(fwd, "continuation") && !json_push_kv_bool(fwd, "continuation", true)) {
        fbc_fail(reply, "ARG_BUILD_FAILED", "could not encode continuation", false, false, FBC_FETCH_CMD);
        return false;
    }
    return true;
}

/* One-shot CLI: poll the node's non-blocking step until complete or the
 * bounded wait ends. */
static void fbc_fetch_poll(struct fbc_fetch_in *in,
                           struct zcl_command_reply *reply)
{
    struct json_value fwd;
    if (!fbc_fwd_object(in, &fwd) ||
        (in->peer && !json_push_kv_str(&fwd, "peer", in->peer)) ||
        !zcl_fleet_bundle_push_peers_json(&fwd, &in->extra_peers)) {
        json_free(&fwd);
        fbc_fail(reply, "ARG_BUILD_FAILED", "could not encode the request", false, false, FBC_FETCH_CMD);
        return;
    }
    int64_t deadline = platform_time_monotonic_ms() + in->timeout_s * 1000;
    while (fbc_poll_again(in, &fwd, reply)) {
        int64_t remaining = deadline - platform_time_monotonic_ms();
        if (remaining > 0)
            platform_sleep_ms(remaining < FBC_POLL_MS ? (int)remaining : FBC_POLL_MS);
        if (platform_time_monotonic_ms() >= deadline) {
            fbc_fail_timeout(in, reply);
            break;
        }
    }
    json_free(&fwd);
}

/* Ask the local node's board for a held bundle post with this sha256 and
 * size. A miss, an old node and no node at all are the same answer here, so
 * the refusal goes to a scratch reply and the caller's reply stays clean. */
static bool fbc_board_inline_ask(const struct fbc_fetch_in *in,
                                 struct json_value *body)
{
    struct json_value q;
    json_init(&q); json_set_object(&q);
    char hex[65];
    zcl_hex_encode(in->args.sha256, 32, hex);
    struct zcl_command_reply scratch;
    zcl_command_reply_init(&scratch, "zcl.fleet_bundle_fetch.v1");
    bool ok = json_push_kv_str(&q, "op", "bundle_find") &&
              json_push_kv_str(&q, "sha256", hex) &&
              json_push_kv_int(&q, "size", (int64_t)in->args.size) &&
              zcl_native_fleet_board_call(&q, body, &scratch);
    zcl_command_reply_free(&scratch);
    json_free(&q);
    return ok;
}

/* Check the decoded bytes and write `out`. True when the reply is final. */
static bool fbc_board_inline_write(const struct fbc_fetch_in *in,
                                   const uint8_t *bytes, size_t len,
                                   const char *id,
                                   struct zcl_command_reply *reply)
{
    struct zcl_fleet_bundle_outcome o;
    if (zcl_fleet_bundle_write_inline(&in->args, bytes, len, &o) ==
        ZCL_FLEET_BUNDLE_DONE) {
        fbc_render_step(reply, &in->args, &o);
        (void)json_push_kv_str(&reply->data, "source", "board_post");
        (void)json_push_kv_str(&reply->data, "post_id", id);
        return true;
    }
    if (!strcmp(o.code, "SIZE_MISMATCH") || !strcmp(o.code, "SHA256_MISMATCH"))
        return false;
    fbc_fail_outcome(reply, &o, FBC_FETCH_CMD);
    return true;
}

/* A bundle of at most FLEET_BOARD_BUNDLE_RAW_MAX bytes may be held on this
 * node's board inside a signed bundle post. Ask the node for one with this
 * sha256 and size; on a hit, check both again here and write `out`. True
 * means the reply is final (written, or a write refusal). False means no
 * usable inline copy: an old node, a miss or a mismatch all fall through to
 * the swarm fetch, which makes its own checks. */
static bool fbc_board_inline(const struct fbc_fetch_in *in,
                             struct zcl_command_reply *reply)
{
    if (in->args.size > (uint64_t)FLEET_BOARD_BUNDLE_RAW_MAX)
        return false;
    uint8_t *bytes =
        zcl_reply_alloc(reply, FLEET_BOARD_BUNDLE_RAW_MAX, "bundle-inline");
    struct json_value body;
    json_init(&body);
    size_t len = 0;
    const char *text = NULL, *id = NULL;
    bool hit = bytes && fbc_board_inline_ask(in, &body) &&
               body.type == JSON_OBJ && json_get_bool_or(&body, "ok", false) &&
               (text = fbc_str(&body, "text")) != NULL &&
               (id = fbc_str(&body, "id")) != NULL &&
               fleet_board_bundle_decode(text, strlen(text), bytes,
                                         FLEET_BOARD_BUNDLE_RAW_MAX, &len);
    bool final = hit && fbc_board_inline_write(in, bytes, len, id, reply);
    json_free(&body);
    return final;
}

static void fbc_try_add_extra_route(const char *route)
{
    if (!route || !route[0])
        return;
    struct zcl_command_reply ignore;
    zcl_command_reply_init(&ignore, "zcl.fleet_bundle_fetch.v1");
    (void)fbc_add_peer(route, &ignore);
    zcl_command_reply_free(&ignore);
}

static void fbc_add_extra_routes(const struct fbc_fetch_in *in)
{
    for (size_t i = 0; i < in->extra_peers.count; i++) {
        const char *p = in->extra_peers.raw[i];
        if (!in->extra_peers.is_noise[i] &&
            (!in->peer || strcmp(p, in->peer) != 0))
            fbc_try_add_extra_route(p);
    }
    for (size_t i = 0; i < in->extra_endpoints.count; i++) {
        const char *ep = in->extra_endpoints.raw[i];
        if (!in->endpoint || strcmp(ep, in->endpoint) != 0)
            fbc_try_add_extra_route(ep);
    }
}

static void fbc_fetch_remote(struct fbc_fetch_in *in,
                             struct zcl_command_reply *reply,
                             bool continuation)
{
    if (!platform_private_path_absent(in->args.out_path)) {
        fbc_fail(reply, "OUT_EXISTS",
                 "out already exists (or cannot be checked); pick a path that does not exist",
                 false, false, FBC_FETCH_CMD);
        return;
    }
    if ((in->peer || in->extra_peers.count > 0) && fbc_check_local(in, reply) != FBC_LOCAL_MISS)
        return;
    if (!continuation && !in->endpoint && fbc_board_inline(in, reply))
        return;
    if (in->peer) {
        const char *route = in->peer_is_noise ? in->endpoint : in->peer;
        if (route && !fbc_add_peer(route, reply)) return;
    }
    fbc_add_extra_routes(in);
    fbc_fetch_poll(in, reply);
}

static void fbc_fetch(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply, bool continuation, bool local_only)
{
    if (!request || !reply)
        return;
    struct fbc_fetch_in in;
    if (!fbc_parse_fetch(request->input, reply, &in))
        return;
    in.args.continuation = continuation;
    in.args.local_only = local_only;
    struct vcs_package_store *store = vcs_package_store_global();
    if (store) {
        fbc_fetch_resident(store, &in, reply);
        return;
    }
    if (local_only) {
        fbc_fail(reply, "HOSTING_DISABLED", "package hosting is disabled on this node", false, false, FBC_FETCH_CMD);
        return;
    }
    fbc_fetch_remote(&in, reply, continuation);
}

void zcl_native_handle_fleet_bundle_fetch(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    fbc_fetch(request, reply, false, false);
}

void zcl_native_fleet_bundle_fetch_continue(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    fbc_fetch(request, reply, true, false);
}

void zcl_native_fleet_bundle_fetch_local(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    fbc_fetch(request, reply, false, true);
}
