/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * `fleet board *` and `fleet wiki *` — the CLI half of the fleet AI message
 * board and wiki.
 *
 * These leaves run in a one-shot process launched from a checkout, which
 * holds no node state and no host identity. Every one of them therefore asks
 * the LOCAL RUNNING NODE over the `fleet_board` RPC method and FAILS CLOSED
 * when no node answers, guiding explicit instance selection. It never
 * falls back to a private file: a board only one process can see is a
 * notebook, and two agents keeping private notebooks is precisely the problem
 * this branch exists to remove.
 *
 * Bound by engine/composition/commands/fleet_board.def.
 */

#include "command/native_command.h"
#include "command/native_fleet_contrib.h"
#include "command/native_fleet.h"
#include "config/boot_fleet_board.h"
#include "config/command_catalog.h"

#include "controllers/rpc_client.h"
#include "base/safe_alloc.h"
#include "base/hex.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/time_compat.h"
#include "rpc/protocol.h"
#include "session/fleet_board_proto.h"
#include "session/fleet_wiki_entry.h"
#include "sha3/sha3.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Windows C runtimes lack both flags; zero leaves the open unchanged. */
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 0
#endif

/* Environment the interim shell tool honoured, kept so existing agent scripts
 * swap to this command without edits. An explicit input key always wins: the
 * environment is a default, never an override. */
#define FLEET_BOARD_AGENT_ENV "BOARD_AGENT"
#define FLEET_BOARD_REF_ENV "BOARD_REF"

static void fb_fail(struct zcl_command_reply *reply,
                    enum zcl_command_status status,
                    enum zcl_command_exit exit_code, const char *code,
                    const char *stage, bool retryable, const char *message,
                    const char *evidence)
{
    zcl_command_reply_fail(reply, status, exit_code, code, stage, retryable,
                           false, message, evidence ? evidence : "fleet.board");
}

/* A failed selected endpoint does not establish that every local node is
 * stopped. Guide discovery before any separately authorized startup. */
static void fb_no_node(struct zcl_command_reply *reply)
{
    fb_fail(reply, ZCL_COMMAND_STATUS_BLOCKED, ZCL_COMMAND_EXIT_TRANSIENT,
            "NODE_UNAVAILABLE", "dispatch", true,
            "the selected local node did not answer the board call. Run "
            "`z23-dev status` to inspect local instances, then retry with "
            "explicit -rpcport=<PORT> and -datadir=<DIR> for the intended "
            "instance. Check its RPC authentication if it is running. "
            "The board never writes a private copy.",
            "fleet.board");
    (void)zcl_command_reply_add_next(reply, "core.status", "{}",
                                     "inspect the selected node and local instances");
}

/* A node ANSWERED (it is up, reachable, and its auth cookie was accepted)
 * but its JSON-RPC error names -32601 "method not found": the running
 * binary predates the fleet_board RPC. That is generation skew on a live
 * node, never an unreachable one, so it must never render as
 * NODE_UNAVAILABLE nor suggest starting anything. The body can arrive
 * either bare (node_rpc_call already unwrapped the JSON-RPC envelope and
 * handed back just the error object) or enveloped (a raw
 * `{"result":...,"error":{...},"id":...}` reply, as a stubbed test or a
 * transport that did not unwrap it), so check both shapes the same way. */
static bool fb_method_not_found(const struct json_value *body, char *message,
                                size_t message_len)
{
    if (message && message_len)
        message[0] = '\0';
    const struct json_value *err = json_get(body, "error");
    const struct json_value *obj =
        (err && err->type == JSON_OBJ) ? err : body;
    const struct json_value *code_v = json_get(obj, "code");
    if (!code_v || code_v->type != JSON_INT)
        return false;
    if (json_get_int(code_v) != RPC_METHOD_NOT_FOUND)
        return false;
    const char *msg = json_get_str(json_get(obj, "message"));
    if (message && message_len && msg && msg[0])
        snprintf(message, message_len, "%s", msg);
    return true;
}

static bool fb_request_too_large(const struct json_value *body)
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

static void fb_request_too_large_reply(struct zcl_command_reply *reply)
{
    char message[256];
    (void)snprintf(message, sizeof(message),
        "the serialized board request exceeds the %u-byte JSON-RPC client "
        "buffer. Reduce the inline content or wiki body and retry with "
        "smaller parameters. No request was sent.",
        (unsigned)RPC_CLIENT_MAX_REQUEST_BODY_BYTES);
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "REQUEST_TOO_LARGE", "dispatch", false, message, "fleet.board");
}

/* The node answered but its running image has no fleet_board RPC — a
 * generation-skew node, not an unreachable one. Name the cause, carry the
 * node's own -32601 message as evidence, and point at redeploying THAT
 * node, never at starting one. */
static void fb_rpc_unsupported(struct zcl_command_reply *reply,
                               const char *node_message)
{
    char message[416];
    (void)snprintf(message, sizeof(message),
        "the selected node answered but its running image has no "
        "fleet_board RPC method (JSON-RPC -32601: %s) — this is a node "
        "running an older build (generation skew), not an unreachable "
        "node. Redeploy or upgrade that node's running image, then retry. "
        "`z23-dev status` will not fix this.",
        node_message && node_message[0] ? node_message : "Method not found");
    fb_fail(reply, ZCL_COMMAND_STATUS_BLOCKED, ZCL_COMMAND_EXIT_INVALID,
            "BOARD_RPC_UNSUPPORTED", "dispatch", false, message,
            "fleet.board");
    (void)zcl_command_reply_add_next(reply, "core.status", "{}",
        "identify the selected node's running build so it can be "
        "redeployed/upgraded to a build with the fleet_board RPC");
}

/* Transport-shaped errors never reached the board handler. Keep their typed
 * classification separate from board refusals in fb_handle_no_answer. */
/* The menu leaf for a board RPC op. fleet.board.wait sends inbox_wait. */
static const char *fb_menu_leaf(const char *op)
{
    if (op && strcmp(op, "inbox_wait") == 0)
        return "wait";
    return op;
}

/* A ready menu leaf whose node has no such op. The catalog is the menu:
 * fleet.board.<leaf>, or fleet.wiki.<leaf> when the op is wiki_<leaf>.
 * The sentence names that leaf, so inbox_wait says wait. */
static bool fb_menu_ready_op(const char *op)
{
    char path[96];
    const char *root = "fleet.board.";
    const char *leaf;
    size_t n;
    if (!op || !op[0])
        return false;
    n = strlen(op);
    if (n > 64 || strchr(op, '.') || strchr(op, '/'))
        return false;
    leaf = fb_menu_leaf(op);
    if (n > 5 && strncmp(op, "wiki_", 5) == 0) {
        root = "fleet.wiki.";
        leaf = op + 5;
    }
    if (!leaf[0] || snprintf(path, sizeof(path), "%s%s", root, leaf) >= (int)sizeof(path))
        return false;
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    return spec && spec->availability == ZCL_COMMAND_READY && spec->handler;
}

static void fb_peer_lacks_op(struct zcl_command_reply *reply, const char *op)
{
    char message[128];
    (void)snprintf(message, sizeof(message), "peer lacks op %.64s, restart node", op);
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "PEER_LACKS_OP", "execute", false, message, "fleet.board");
}

/* The RPC op a catalog leaf sends. Unmapped paths stay on the menu. */
static bool fb_menu_op_of(const char *path, char *op, size_t cap)
{
    const char *leaf;
    int n;
    if (!path)
        return false;
    if (strncmp(path, "fleet.board.", 12) == 0) {
        leaf = path + 12;
        if (strchr(leaf, '.') != NULL)
            return false;
        if (strcmp(leaf, "wait") == 0)
            leaf = "inbox_wait";
        n = snprintf(op, cap, "%s", leaf);
        return n > 0 && (size_t)n < cap;
    }
    if (strncmp(path, "fleet.wiki.", 11) != 0)
        return false;
    leaf = path + 11;
    if (leaf[0] == '\0' || strchr(leaf, '.') != NULL)
        return false;
    n = snprintf(op, cap, "wiki_%s", leaf);
    return n > 0 && (size_t)n < cap;
}

static bool fb_menu_ops_has(const struct json_value *ops, const char *op)
{
    if (!ops || ops->type != JSON_ARR)
        return false;
    for (size_t i = 0; i < ops->num_children; i++) {
        const char *s = json_get_str(json_at(ops, i));
        if (s && strcmp(s, op) == 0)
            return true;
    }
    return false;
}

static bool fb_menu_drop(const struct json_value *child,
                         const struct json_value *ops)
{
    char op[64];
    const char *path = json_get_str(json_get(child, "path"));
    if (!fb_menu_op_of(path, op, sizeof op))
        return false;
    return !fb_menu_ops_has(ops, op);
}

static bool fb_menu_copy_str(struct json_value *dst, const char *key,
                             const struct json_value *src)
{
    const char *s = json_get_str(json_get(src, key));
    return s && json_push_kv_str(dst, key, s);
}

static bool fb_menu_next(struct json_value *dst, const struct json_value *child)
{
    struct json_value next, input;
    const char *path = json_get_str(json_get(child, "path"));
    json_init(&next);
    json_init(&input);
    json_set_object(&next);
    json_set_object(&input);
    bool ok = path &&
              json_push_kv_str(&next, "command", "discover.describe") &&
              json_push_kv_str(&input, "path", path) &&
              json_push_kv(&next, "input", &input) &&
              json_push_kv(dst, "next", &next);
    json_free(&input);
    json_free(&next);
    return ok;
}

static bool fb_menu_collect(const struct json_value *children,
                            const struct json_value *ops,
                            struct json_value *kept, size_t *dropped)
{
    bool ok = true;
    *dropped = 0;
    json_set_array(kept);
    for (size_t i = 0; ok && i < children->num_children; i++) {
        const struct json_value *child = json_at(children, i);
        if (fb_menu_drop(child, ops)) {
            (*dropped)++;
            continue;
        }
        ok = json_push_back(kept, child);
    }
    return ok;
}

static size_t fb_menu_write(const struct json_value *doc,
                            const struct json_value *kept, char *out,
                            size_t cap)
{
    struct json_value fresh;
    json_init(&fresh);
    json_set_object(&fresh);
    bool ok = fb_menu_copy_str(&fresh, "schema", doc) &&
              fb_menu_copy_str(&fresh, "path", doc) &&
              fb_menu_copy_str(&fresh, "summary", doc) &&
              fb_menu_copy_str(&fresh, "registry_digest", doc) &&
              json_push_kv(&fresh, "children", kept);
    if (ok && kept->num_children > 0)
        ok = fb_menu_next(&fresh, json_at(kept, 0));
    size_t n = ok ? json_write(&fresh, out, cap) : 0;
    json_free(&fresh);
    if (n == 0 || n >= cap)
        return 0;
    return n;
}

size_t zcl_native_fleet_board_menu_filter(const char *menu, size_t menu_n,
                                         const struct json_value *ops,
                                         char *out, size_t out_cap)
{
    struct json_value doc, kept;
    const struct json_value *children;
    size_t dropped = 0;
    size_t n = 0;
    if (!menu || !ops || ops->type != JSON_ARR || !out || out_cap == 0)
        return 0;
    json_init(&doc);
    json_init(&kept);
    if (json_read(&doc, menu, menu_n) && doc.type == JSON_OBJ) {
        children = json_get(&doc, "children");
        if (children && children->type == JSON_ARR &&
            fb_menu_collect(children, ops, &kept, &dropped) && dropped > 0)
            n = fb_menu_write(&doc, &kept, out, out_cap);
    }
    json_free(&kept);
    json_free(&doc);
    return n;
}

/* One ops answer per process. A miss is cached too: the menu must not
 * wait on a node that already said it has no list. */
static struct json_value g_menu_ops;
static int g_menu_ops_state;

static const struct json_value *fb_menu_ops_cached(void)
{
    char *raw;
    const struct json_value *ok;
    const struct json_value *ops;
    if (g_menu_ops_state != 0)
        return g_menu_ops_state == 1 ? json_get(&g_menu_ops, "ops") : NULL;
    g_menu_ops_state = -1;
    raw = node_rpc_call_deadline("fleet_board", "[{\"op\":\"ops\"}]", 200, 400);
    if (!raw)
        return NULL;
    json_init(&g_menu_ops);
    if (!json_read(&g_menu_ops, raw, strlen(raw))) {
        free(raw);
        json_free(&g_menu_ops);
        return NULL;
    }
    free(raw);
    ok = json_get(&g_menu_ops, "ok");
    ops = json_get(&g_menu_ops, "ops");
    if (!ok || ok->type != JSON_BOOL || !ok->val.b || !ops ||
        ops->type != JSON_ARR) {
        json_free(&g_menu_ops);
        return NULL;
    }
    g_menu_ops_state = 1;
    return ops;
}

size_t zcl_native_fleet_board_menu_for_node(const char *menu, size_t menu_n,
                                           char *out, size_t out_cap)
{
    const struct json_value *ops = fb_menu_ops_cached();
    if (!ops)
        return 0;
    return zcl_native_fleet_board_menu_filter(menu, menu_n, ops, out, out_cap);
}

#ifdef ZCL_TESTING
void zcl_native_fleet_board_menu_test_reset(void)
{
    if (g_menu_ops_state == 1)
        json_free(&g_menu_ops);
    g_menu_ops_state = 0;
}
#endif

static void fb_budget_exhausted(struct zcl_command_reply *reply)
{
    fb_fail(reply, ZCL_COMMAND_STATUS_BLOCKED, ZCL_COMMAND_EXIT_TRANSIENT,
        "BOARD_OBSERVATION_BUDGET_EXHAUSTED", "dispatch", true,
        "the brief's board observation budget is exhausted; board evidence "
        "remains unknown", "fleet.board");
}

/* The transport's own enveloped refusal: the absolute deadline passed before
 * any request byte was sent. A node's answer arrives unwrapped, never in this
 * shape. */
static bool fb_deadline_expired(const struct json_value *body)
{
    const struct json_value *err = json_get(body, "error");
    const struct json_value *code =
        err && err->type == JSON_OBJ ? json_get(err, "code") : NULL;
    return code && code->type == JSON_INT &&
           json_get_int(code) == NODE_RPC_DEADLINE_EXPIRED;
}

static void fb_handle_no_answer(struct zcl_command_reply *reply,
                                const struct json_value *body, const char *op)
{
    char node_message[320];
    if (fb_request_too_large(body)) {
        fb_request_too_large_reply(reply);
        return;
    }
    if (fb_deadline_expired(body)) {
        fb_budget_exhausted(reply);
        return;
    }
    if (fb_method_not_found(body, node_message, sizeof(node_message))) {
        if (fb_menu_ready_op(op))
            fb_peer_lacks_op(reply, fb_menu_leaf(op));
        else
            fb_rpc_unsupported(reply, node_message);
    } else {
        fb_no_node(reply);
    }
}

/* Serialize one JSON object as the single RPC parameter. The array brackets
 * are written around the object rather than by building a wrapper array, so
 * the whole request is one bounded buffer with no allocation to leak on a
 * refusal path. */
static bool fb_params(const struct json_value *obj, char *out, size_t cap)
{
    if (cap < 3)
        return false;
    out[0] = '[';
    size_t n = json_write(obj, out + 1, cap - 2);
    if (n == 0 || n >= cap - 2)
        return false;
    out[1 + n] = ']';
    out[2 + n] = '\0';
    return true;
}

static void fb_board_refusal(struct zcl_command_reply *reply,
                             const struct json_value *body, const char *op)
{
    const char *code = json_get_str(json_get(body, "code"));
    const char *msg = json_get_str(json_get(body, "message"));
    if (code && strcmp(code, "UNKNOWN_OP") == 0 && fb_menu_ready_op(op)) {
        fb_peer_lacks_op(reply, fb_menu_leaf(op));
        return;
    }
    bool unavailable = code && strcmp(code, "OBSERVATION_UNAVAILABLE") == 0;
    bool retryable = unavailable || (code && strcmp(code, "BOARD_BUSY") == 0);
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            retryable ? ZCL_COMMAND_EXIT_TRANSIENT : ZCL_COMMAND_EXIT_INVALID,
            code && code[0] ? code : "BOARD_REFUSED", "execute", retryable,
            msg && msg[0] ? msg : "the board refused this request",
            "fleet.board");
    if (unavailable)
        (void)zcl_command_reply_add_next(reply, "core.status", "{}",
                                        "inspect the selected node before retrying");
}

#ifdef ZCL_TESTING
/* Lets a registered test model a slow endpoint bootstrap, which is otherwise
 * too fast to observe consuming an allowance. NULL restores the real one. */
static void (*g_fb_bootstrap_hook)(void);

void zcl_native_fleet_board_test_set_bootstrap(void (*fn)(void))
{
    g_fb_bootstrap_hook = fn;
}
#endif

static void fb_bootstrap(void)
{
#ifdef ZCL_TESTING
    if (g_fb_bootstrap_hook) {
        g_fb_bootstrap_hook();
        return;
    }
#endif
    zcl_native_bridge_ensure_rpc();
}

/* A composed observation may spend only its remaining monotonic budget.
 * Zero retains the direct board leaf's ordinary RPC timeout. No global RPC
 * state or environment is changed, and an exhausted observation does no I/O.
 * The observation is capped to FAST once, here, so the one absolute deadline
 * handed to the transport is not pushed later by endpoint bootstrap. */
static bool fb_observation_deadline(struct zcl_command_reply *reply,
                                    int64_t deadline_ms, int64_t *until_ms)
{
    *until_ms = 0;
    if (deadline_ms == 0)
        return true;
    int64_t now = platform_time_monotonic_ms();
    if (deadline_ms <= now) {
        fb_budget_exhausted(reply);
        return false;
    }
    int64_t cap;
    if (__builtin_add_overflow(now, ZCL_COMMAND_LATENCY_BUDGET_FAST_MS, &cap))
        cap = INT64_MAX;
    *until_ms = deadline_ms < cap ? deadline_ms : cap;
    return true;
}

static char *fb_rpc_call(struct zcl_command_reply *reply, const char *params,
                         int64_t deadline_ms)
{
    int64_t until_ms;
    struct zcl_native_rpc_target target;
    char *raw;
    /* Expired observations must not initialize or contact the endpoint. */
    if (!fb_observation_deadline(reply, deadline_ms, &until_ms))
        return NULL;
    /* The board is carried by the release node (native_command.h). This
     * leaf carries rows, so a process with nothing bound is left alone. */
    zcl_native_rpc_target_enter(&target, ZCL_NATIVE_RPC_CARRY);
    fb_bootstrap();
    if (deadline_ms == 0) {
        raw = node_rpc_call("fleet_board", params);
    } else if (until_ms <= platform_time_monotonic_ms()) {
        /* Bootstrap consumed the whole allowance: no request at all. */
        zcl_native_rpc_target_leave(&target);
        fb_budget_exhausted(reply);
        return NULL;
    } else {
        /* The transport re-checks the same deadline around the cookie read
         * and before connect/transmit rather than restarting it. */
        raw = node_rpc_call_until("fleet_board", params,
                                  ZCL_COMMAND_LATENCY_BUDGET_FAST_MS, until_ms);
    }
    zcl_native_rpc_target_leave(&target);
    if (!raw)
        fb_no_node(reply);
    return raw;
}

/* One round trip. On success `body` holds the node's reply object and the
 * caller owns it; on failure the reply is already filled in. */
static bool fb_body_transport_error(const struct json_value *body)
{
    const struct json_value *err = json_get(body, "error");
    const struct json_value *code = json_get(body, "code");
    const struct json_value *msg = json_get(body, "message");
    return (err && !json_is_null(err)) ||
        (code && code->type == JSON_INT && msg && msg->type == JSON_STR);
}

static bool fb_body_accepted(struct zcl_command_reply *reply, struct json_value *body,
                             const char *op)
{
    const struct json_value *ok = json_get(body, "ok");
    bool board_answered = ok && ok->type == JSON_BOOL;
    bool transport_error = fb_body_transport_error(body);
    if (!board_answered && transport_error) {
        fb_handle_no_answer(reply, body, op);
        json_free(body);
        return false;
    }
    if (transport_error) {
        const struct json_value *err = json_get(body, "error");
        const char *msg = err && err->type == JSON_OBJ ? json_get_str(json_get(err, "message")) : NULL;
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "BOARD_RPC_ERROR", "execute", false,
            msg && msg[0] ? msg : "the node reported an error", "fleet.board");
        json_free(body);
        return false;
    }
    if (ok && ok->type == JSON_BOOL && !json_get_bool(ok)) {
        fb_board_refusal(reply, body, op);
        json_free(body);
        return false;
    }
    return true;
}

static bool fb_call_bounded(struct zcl_command_reply *reply, struct json_value *in,
                    struct json_value *body, int64_t deadline_ms, size_t capacity)
{
    static const char empty_request[] =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"fleet_board\",\"params\":[]}";
    size_t serialized = json_write(in, NULL, 0);
    const size_t envelope = sizeof(empty_request) - 1;
    if (serialized != SIZE_MAX &&
        serialized >= RPC_CLIENT_MAX_REQUEST_BODY_BYTES - envelope) {
        fb_request_too_large_reply(reply);
        return false;
    }
    char *params = zcl_malloc(capacity, "fleet_board_rpc_params");
    if (!params) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "RPC_INPUT_ALLOC", "prepare", false, "bounded board RPC input allocation failed", "fleet.board");
        return false;
    }
    if (!fb_params(in, params, capacity)) {
        free(params);
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "INPUT_TOO_LARGE", "normalize", false,
                "the request does not fit one board call; a wiki page is "
                "capped at 16 KiB and a post at 2 KiB", "fleet.board");
        return false;
    }
    char *raw = fb_rpc_call(reply, params, deadline_ms);
    free(params);
    if (!raw)
        return false;
    if (!json_read(body, raw, strlen(raw)) || body->type != JSON_OBJ) {
        json_free(body);
        free(raw);
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                "BAD_BOARD_BODY", "serialize", false,
                "the node returned a non-object board body", "fleet.board");
        return false;
    }
    free(raw);

    /* A JSON-RPC transport error and a board refusal are different failures
     * and must not be collapsed: the first means the node did not run the
     * call, the second means it ran it and said no. An error body without an
     * `ok` field needs its typed transport classification, not a generic
     * endpoint diagnosis. */
    const char *op = json_get_str(json_get(in, "op"));
    return fb_body_accepted(reply, body, op ? op : "");
}

static bool fb_call(struct zcl_command_reply *reply, struct json_value *in,
                    struct json_value *body, int64_t deadline_ms)
{
    return fb_call_bounded(reply, in, body, deadline_ms, FLEET_BOARD_RPC_PARAMS_MAX);
}

bool zcl_contrib_board_call(struct zcl_command_reply *reply,
                            struct json_value *input, struct json_value *body)
{
    return fb_call(reply, input, body, 0);
}

/* Copy `key` from the request input into the outgoing object, falling back to
 * an environment default and then to nothing. */
static bool fb_forward_str(struct json_value *out,
                           const struct json_value *in, const char *key,
                           const char *env_name)
{
    const char *v = json_get_str(json_get(in, key));
    if ((!v || !v[0]) && env_name)
        v = getenv(env_name);
    return !v || !v[0] || json_push_kv_str(out, key, v);
}

static bool fb_forward_int(struct json_value *out,
                           const struct json_value *in, const char *key)
{
    const struct json_value *v = json_get(in, key);
    if (v && v->type == JSON_INT)
        return json_push_kv_int(out, key, json_get_int(v));
    /* A shell caller who typed --ttl=3600 arrives as a string; accept that
     * rather than silently ignoring the flag the caller clearly meant. */
    else if (v && v->type == JSON_STR) {
        const char *s = json_get_str(v);
        if (s && s[0])
            return json_push_kv_int(out, key, (int64_t)strtoll(s, NULL, 10));
    }
    return true;
}

/* A wiki index row has no body; its line reads "slug — summary". */
static const char *fb_index_text(const struct json_value *post, char *buf, size_t cap)
{
    (void)snprintf(buf, cap, "%s \xE2\x80\x94 %s", json_get_str(json_get(post, "slug")),
                   json_get_str(json_get(post, "summary")));
    return buf;
}

/* The line an agent's script greps, one per post:
 *   <ts> <host12> [<kind>] <agent>: <text>  (id <64-hex id>) re:<64-hex ref>
 * The renderer prints a scalar array one entry per line, so pushing this as
 * the FIRST key of a list reply gives a line-oriented reading of the board
 * without a second output mode to keep in step. */
static void fb_post_line(const struct json_value *post, char *out, size_t cap)
{
    const char *host = json_get_str(json_get(post, "host"));
    const char *kind = json_get_str(json_get(post, "kind"));
    const char *agent = json_get_str(json_get(post, "agent"));
    const char *text = json_get_str(json_get(post, "text"));
    char index_text[FLEET_BOARD_LINE_MAX];
    if (json_get(post, "summary")) text = fb_index_text(post, index_text, sizeof(index_text));
    const char *id = json_get_str(json_get(post, "id"));
    const struct json_value *ts = json_get(post, "created_at");
    const char *ref = json_get_str(json_get(post, "ref"));
    static const char k_no_ref[] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    bool has_ref = ref && strcmp(ref, k_no_ref) != 0;
    (void)snprintf(out, cap, "%lld %.12s [%s] %s: %s  (id %s)%s%s",
                   ts && ts->type == JSON_INT ? (long long)json_get_int(ts) : 0,
                   host ? host : "", kind ? kind : "?",
                   agent && agent[0] ? agent : "-", text ? text : "",
                   id ? id : "", has_ref ? " re:" : "",
                   has_ref ? ref : "");
}

static size_t fb_compact_line_len(const char *s, size_t max);

/* A preview is not a signed post: keep its exact readback identity and cursor,
 * but bound text to one UTF-8 line and omit the signature and duplicate line. */
static bool fb_post_preview(const struct json_value *post, struct json_value *out)
{
    static const char *const keys[] = {
        "id", "arrival", "created_at", "kind", "agent", "host", "scope", "room", "ref"
    };
    const char *text = json_get_str(json_get(post, "text"));
    char summary[161];
    size_t n = text ? fb_compact_line_len(text, sizeof(summary) - 1) : 0;
    memcpy(summary, text ? text : "", n);
    summary[n] = '\0';
    json_set_object(out);
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        const struct json_value *value = json_get(post, keys[i]);
        if (value && !json_push_kv(out, keys[i], value)) return false;
    }
    return json_push_kv_str(out, "summary", summary) &&
        json_push_kv_bool(out, "summary_truncated", text && text[n]);
}

static bool fb_page_rows(const struct json_value *posts, struct json_value *rows,
                         bool compact)
{
    json_set_array(rows);
    if (!posts || posts->type != JSON_ARR) return true;
    for (size_t i = 0; i < json_size(posts); i++) {
        char line[FLEET_BOARD_LINE_MAX];
        if (!compact) fb_post_line(json_at(posts, i), line, sizeof(line));
        struct json_value item, preview;
        json_init(&item); json_set_object(&item);
        json_init(&preview);
        bool ok = (!compact || fb_post_preview(json_at(posts, i), &preview)) &&
                  (compact || json_push_kv_str(&item, "line", line)) &&
                  json_push_kv(&item, "post", compact ? &preview : json_at(posts, i)) &&
                  json_push_back(rows, &item);
        json_free(&preview);
        json_free(&item);
        if (!ok) return false;
    }
    return true;
}

static bool fb_page_projection_valid(const struct json_value *posts,
                                     const struct json_value *items,
                                     const struct json_value *page)
{
    const struct json_value *truncated = json_get(page, "truncated");
    const struct json_value *included = json_get(page, "included");
    return items && items->type == JSON_ARR && page && page->type == JSON_OBJ &&
        truncated && truncated->type == JSON_BOOL && included &&
        included->type == JSON_INT && json_get_int(included) >= 0 &&
        (size_t)json_get_int(included) == json_size(items) &&
        (json_get_bool(truncated) || json_size(items) == json_size(posts));
}

static bool fb_page_selected(const struct json_value *items, struct json_value *data,
                             struct json_value *selected, bool compact)
{
    struct json_value lines;
    json_init(&lines); json_set_array(&lines); json_set_array(selected);
    bool ok = true;
    for (size_t i = 0; ok && i < json_size(items); i++) {
        const struct json_value *item = json_at(items, i);
        ok = (compact || json_push_back(&lines, json_get(item, "line"))) &&
             json_push_back(selected, json_get(item, "post"));
    }
    ok = ok && (compact || json_push_kv(data, "lines", &lines)) &&
         json_push_kv(data, "posts", selected) &&
         json_push_kv_int(data, "returned", (int64_t)json_size(selected));
    json_free(&lines);
    return ok;
}

static bool fb_page_cursor(const struct zcl_command_request *request,
                           const struct json_value *last, struct json_value *data)
{
    const struct json_value *when = json_get(last, "created_at");
    const char *next_id = json_get_str(json_get(last, "id"));
    const struct json_value *prior = json_get(request->input, "before_created_at");
    const char *prior_id = json_get_str(json_get(request->input, "before_id"));
    uint8_t parsed[32], previous[32];
    return when && when->type == JSON_INT && json_get_int(when) > 0 &&
        zcl_hex_decode_lower(next_id, parsed, 32) &&
        (!prior || (zcl_hex_decode_lower(prior_id, previous, 32) &&
         (json_get_int(when) < json_get_int(prior) ||
          (json_get_int(when) == json_get_int(prior) && memcmp(parsed, previous, 32) < 0)))) &&
        json_push_kv(data, "next_created_at", when) &&
        json_push_kv_str(data, "next_id", next_id) &&
        json_push_kv_str(data, "next_before", next_id);
}

/* The forward walk's cursor: the arrival number of the last row returned, or,
 * when the page is empty, the mark the caller passed (so a poll that found
 * nothing new keeps its place). It must advance past the caller's mark. */
static bool fb_page_after_cursor(const struct zcl_command_request *request,
                                 const struct json_value *body,
                                 const struct json_value *last,
                                 struct json_value *data)
{
    const struct json_value *arrival = last ? json_get(last, "arrival")
                                            : json_get(body, "next_after");
    const struct json_value *prior = json_get(request->input, "after");
    if (!arrival || arrival->type != JSON_INT || json_get_int(arrival) < 0)
        return false;
    if (last && prior && prior->type == JSON_INT &&
        json_get_int(arrival) <= json_get_int(prior))
        return false;
    return json_push_kv(data, "next_after", arrival);
}

enum { FB_PAGE_META_RESERVE = 1024 };

static size_t fb_wiki_response_cap(const struct zcl_command_request *request);

/* Say how the page ended and what was asked: the limit as typed and as
 * applied, rows the node returned and rows kept, and `stopped_by` — `end`
 * (nothing further matches), `limit` (the row limit was reached) or
 * `byte_budget` (the reply budget cut the page short of the limit). */
static bool fb_page_describe(const struct zcl_command_request *request,
                             const struct json_value *body, bool node_more,
                             bool budget_cut, struct json_value *data)
{
    static const char *const keys[] = {"limit", "limit_applied", "limit_max",
                                       "head_arrival", "order", "excluded_room"};
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(keys) / sizeof(keys[0]); i++)
        if (json_get(body, keys[i]))
            ok = json_push_kv(data, keys[i], json_get(body, keys[i]));
    ok = ok &&
         json_push_kv_str(data, "stopped_by", budget_cut ? "byte_budget" : node_more ? "limit" : "end") &&
         json_push_kv_bool(data, "truncated_by_budget", budget_cut) &&
         json_push_kv_int(data, "byte_budget", (int64_t)fb_wiki_response_cap(request)) &&
         json_push_kv_int(data, "node_returned", (int64_t)json_size(json_get(body, "posts")));
    if (budget_cut)
        ok = ok && json_push_kv_str(data, "notice",
            "The reply byte budget cut this page before the row limit; the rows are in order, nothing is skipped. Continue with next_before (or next_after).");
    return ok;
}

/* The cursor that continues this page: forward reads always carry one (an
 * empty page keeps the caller's mark), backward reads only while more remain. */
static bool fb_page_continue(const struct zcl_command_request *request,
                             const struct json_value *body,
                             const struct json_value *selected, bool has_more,
                             struct json_value *data)
{
    const char *order = json_get_str(json_get(body, "order"));
    size_t count = json_size(selected);
    const struct json_value *last = count ? json_at(selected, count - 1) : NULL;
    if (order && !strcmp(order, "oldest_first"))
        return fb_page_after_cursor(request, body, last, data);
    return !(has_more && last) || fb_page_cursor(request, last, data);
}

static bool fb_page_finish(const struct zcl_command_request *request,
                           const struct json_value *body,
                           const struct json_value *truncation,
                           const struct json_value *selected,
                           struct json_value *data, struct zcl_command_reply *reply)
{
    bool node_more = json_get_bool(json_get(body, "has_more"));
    bool has_more = node_more || json_get_bool(truncation);
    bool summary = request->view && !strcmp(request->view, "summary");
    if (has_more && json_size(selected) == 0 && !summary) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                "BOARD_PAGE_BUDGET", "serialize", false,
                "the first post does not fit the response budget", "fleet.board.list");
        return false;
    }
    bool ok = json_push_kv_bool(data, "has_more", has_more) &&
              fb_page_describe(request, body, node_more,
                               !summary && json_get_bool(truncation), data) &&
              fb_page_continue(request, body, selected, has_more, data);
    if (ok && summary && has_more)
        ok = json_push_kv_str(data, "notice",
            "Repeat in normal view with the same filters to read posts.");
    if (!ok)
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                "BOARD_PAGE_ALLOC_FAILED", "serialize", false,
                "the board page continuation is invalid or unavailable", "fleet.board.list");
    return ok;
}

static bool fb_is_board_list(const struct zcl_command_request *request)
{
    return request->spec && request->spec->path &&
           strcmp(request->spec->path, "fleet.board.list") == 0;
}

static bool fb_page_body_valid(const struct json_value *posts,
                               const struct json_value *more,
                               struct zcl_command_reply *reply)
{
    if (posts && posts->type == JSON_ARR) {
        if (more && more->type == JSON_BOOL) return true;
        if (!more) {
            fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                    "BOARD_PAGE_METADATA_MISSING", "serialize", false,
                    "board reply lacks has_more; completeness is unknown. Check the node version and use the reviewed deployment workflow to upgrade it.",
                    "fleet.board.list");
            return false;
        }
    }
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "BAD_TOOL_BODY", "serialize", false,
            "board page response is malformed", "fleet.board.list");
    return false;
}

/* Project a node list reply into the command reply, lines first. */
static void fb_project_list(
    const struct zcl_command_request *request,
    const struct json_value *body, struct zcl_command_reply *reply, bool compact)
{
    const struct json_value *posts = json_get(body, "posts");
    bool board_list = fb_is_board_list(request);
    const struct json_value *more = json_get(body, "has_more");
    if (board_list && !fb_page_body_valid(posts, more, reply)) return;
    struct json_value rows;
    json_init(&rows);
    if (!fb_page_rows(posts, &rows, compact)) {
        json_free(&rows);
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                "BOARD_PAGE_ALLOC_FAILED", "serialize", false,
                "the board page could not be allocated", "fleet.board.list");
        return;
    }
    /* Budget both representations together; paging them independently would
     * disconnect a human-readable line from its signed post. */
    size_t prior_next = reply->next_count;
    struct zcl_command_request projected = *request;
    if (board_list) {
        projected.input = NULL;
        /* The paging fields added below (stopped_by, notice, cursors) share
         * the reply budget with the rows; leave them room. */
        size_t cap = fb_wiki_response_cap(request);
        if (cap > 2u * FB_PAGE_META_RESERVE)
            projected.budget_bytes = cap - FB_PAGE_META_RESERVE;
    }
    zcl_native_bridge_project(&projected, &rows, reply);
    if (board_list) reply->next_count = prior_next;
    json_free(&rows);
    const struct json_value *items = json_get(&reply->data, "items");
    const struct json_value *page = json_get(&reply->data, "_page");
    const struct json_value *truncation = json_get(page, "truncated");
    if (board_list && !fb_page_projection_valid(posts, items, page)) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                "BOARD_PAGE_ALLOC_FAILED", "serialize", false,
                "the projected board page is incomplete", "fleet.board.list");
        return;
    }
    struct json_value data, selected;
    json_init(&data);
    json_set_object(&data);
    json_init(&selected);
    if (!fb_page_selected(items, &data, &selected, compact) ||
        (compact && !json_push_kv_bool(&data, "compact", true))) {
        json_free(&selected); json_free(&data);
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                "BOARD_PAGE_ALLOC_FAILED", "serialize", false,
                "the projected board page could not be allocated", "fleet.board.list");
        return;
    }
    if (board_list) {
        if (!fb_page_finish(request, body, truncation, &selected, &data, reply)) {
            json_free(&selected); json_free(&data);
            return;
        }
    } else {
        (void)json_push_kv(&data, "_page", json_get(&reply->data, "_page"));
    }
    json_free(&selected);
    json_free(&reply->data);
    reply->data = data;
}

void zcl_native_fleet_board_project_list(
    const struct zcl_command_request *request,
    const struct json_value *body, struct zcl_command_reply *reply)
{
    fb_project_list(request, body, reply, false);
}

/* Copy every key of the node's reply except its transport envelope. */
static void fb_project_object(struct zcl_command_reply *reply,
                              const struct json_value *body)
{
    if (!body->keys)
        return;
    for (size_t i = 0; i < body->num_children; i++) {
        const char *key = body->keys[i];
        if (!key || strcmp(key, "ok") == 0)
            continue;
        if (!json_push_kv(&reply->data, key, &body->children[i])) {
            json_free(&reply->data); json_init(&reply->data); json_set_object(&reply->data);
            fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "BOARD_PROJECTION_FAILED", "execute", false,
                "cannot faithfully copy the signed board response", "fleet.board");
            return;
        }
    }
}

/* One `kind=note` post over the same `fleet_board` RPC method the CLI leaf
 * below uses — a native in-process call, never a shelled-out
 * `z23-dev fleet board post`. Used by the trigger board_post action
 * (tools/command/native_fleet_triggers_eval.c) so a fired trigger reaches
 * the board through the identical fail-closed path a human's own `fleet
 * board post` command would take. */
bool zcl_native_fleet_board_post_note(const char *text, char *why,
                                      size_t why_cap)
{
    if (why && why_cap)
        why[0] = 0;
    if (!text || !text[0]) {
        if (why)
            (void)snprintf(why, why_cap, "The board post is empty. Add text and try again.");
        return false;
    }
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    (void)json_push_kv_str(&out, "op", "post");
    (void)json_push_kv_str(&out, "kind", "note");
    (void)json_push_kv_str(&out, "text", text);

    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.fleet_triggers_board_post.v1");
    struct json_value body;
    json_init(&body);
    bool ok = fb_call(&reply, &out, &body, 0);
    json_free(&out);
    if (ok)
        json_free(&body);
    if (!ok && why)
        (void)snprintf(why, why_cap, "%s",
                       reply.error.message[0] ? reply.error.message
                                              : "the board post was refused");
    zcl_command_reply_free(&reply);
    return ok;
}

/* ── fleet board post ───────────────────────────────────────────────── */
static bool fb_post_build(struct json_value *out, const struct json_value *in,
                          const char *kind, const char *text)
{
    return json_push_kv_str(out, "op", "post") &&
        json_push_kv_str(out, "kind", kind) && json_push_kv_str(out, "text", text) &&
        fb_forward_str(out, in, "agent", FLEET_BOARD_AGENT_ENV) &&
        fb_forward_str(out, in, "ref", FLEET_BOARD_REF_ENV) &&
        fb_forward_str(out, in, "receipt", NULL) &&
        fb_forward_str(out, in, "scope", NULL) &&
        fb_forward_str(out, in, "room", NULL) && fb_forward_int(out, in, "ttl");
}

void zcl_native_handle_fleet_board_post(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    const char *kind = json_get_str(json_get(in, "kind"));
    const char *text = json_get_str(json_get(in, "text"));
    if (!kind || !kind[0] || !text || !text[0]) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "MISSING_ARGS", "normalize", false,
                "usage: fleet board post <kind> <text> — kind is one of "
                "problem, need, offer, claim, result, note, bundle", "kind,text");
        return;
    }
    const struct json_value *scope = json_get(in, "scope");
    uint8_t scope_value;
    if (scope && (scope->type != JSON_STR ||
                  !fleet_board_scope_from_name(json_get_str(scope), &scope_value))) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "BAD_SCOPE", "normalize", false,
                "scope must be public or fleet; omit it for the default", "scope");
        return;
    }
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    if (!fb_post_build(&out, in, kind, text)) {
        json_free(&out);
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                "BOARD_POST_INPUT_ALLOC", "prepare", false,
                "could not build the complete board post; retry", "fleet.board.post");
        return;
    }

    struct json_value body;
    json_init(&body);
    bool ok = fb_call(reply, &out, &body, 0);
    json_free(&out);
    if (!ok)
        return;
    fb_project_object(reply, &body);
    json_free(&body);
}

/* ── fleet board list ───────────────────────────────────────────────── */
static bool fb_list_cursor_valid(const struct zcl_command_request *request)
{
    const struct json_value *in = request->input;
    if (request->cursor && request->cursor[0] && strcmp(request->cursor, "0")) {
        return false;
    }
    const struct json_value *before_time = json_get(in, "before_created_at");
    const struct json_value *before_id = json_get(in, "before_id");
    uint8_t id[32];
    if ((before_time != NULL) != (before_id != NULL) ||
        (before_time && (before_time->type != JSON_INT ||
         json_get_int(before_time) <= 0 || before_id->type != JSON_STR ||
         !zcl_hex_decode_lower(json_get_str(before_id), id, 32)))) {
        return false;
    }
    return true;
}

/* A readback must name a post that survived the response projection. */
static void fb_list_read_hint(struct zcl_command_reply *reply)
{
    if (reply->status != ZCL_COMMAND_STATUS_PASSED) return;
    const struct json_value *posts = json_get(&reply->data, "posts");
    const char *id = json_get_str(json_get(json_at(posts, 0), "id"));
    uint8_t decoded[32];
    if (!id || !zcl_hex_decode_lower(id, decoded, sizeof(decoded))) return;
    char input[80];
    (void)snprintf(input, sizeof(input), "{\"id\":\"%s\"}", id);
    (void)zcl_command_reply_add_next(reply, "fleet.board.show", input,
                                     "read one post whole, including its receipt");
}

static bool fb_list_filter_row(const char *agent, const uint8_t *ref, const struct json_value *row)
{
    if (agent && agent[0]) {
        const char *actual = json_get_str(json_get(row, "agent"));
        if (!actual || strcmp(agent, actual)) return false;
    }
    if (ref) {
        const char *actual = json_get_str(json_get(row, "ref"));
        uint8_t actual_id[32];
        if (!actual || !fleet_board_id_from_hex(actual, actual_id) ||
            memcmp(ref, actual_id, sizeof(actual_id))) return false;
    }
    return true;
}

static bool fb_list_filter_rows(const char *agent, const char *ref, const struct json_value *body)
{
    if (!agent[0] && !ref[0]) return true;
    const struct json_value *posts = json_get(body, "posts");
    if (!posts || posts->type != JSON_ARR) return true;
    uint8_t expected_id[32];
    if (ref[0] && !fleet_board_id_from_hex(ref, expected_id)) return false;
    for (size_t i = 0; i < json_size(posts); i++)
        if (!fb_list_filter_row(agent, ref[0] ? expected_id : NULL, json_at(posts, i))) return false;
    return true;
}

static void fb_list(const struct zcl_command_request *request,
                     struct zcl_command_reply *reply, int64_t deadline_ms, bool compact,
                     const char *agent, const char *ref)
{
    const struct json_value *in = request->input;
    if (!fb_list_cursor_valid(request)) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "BAD_CURSOR", "normalize", false,
                "use a positive timestamp and 64-character post id together, without an offset", "fleet.board.list");
        return;
    }
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    (void)json_push_kv_str(&out, "op", "list");
    fb_forward_str(&out, in, "kind", NULL);
    fb_forward_str(&out, in, "host", NULL);
    fb_forward_str(&out, in, "scope", NULL);
    fb_forward_str(&out, in, "room", NULL);
    fb_forward_int(&out, in, "since");
    fb_forward_int(&out, in, "limit");
    fb_forward_int(&out, in, "before_created_at");
    fb_forward_str(&out, in, "before_id", NULL);
    fb_forward_str(&out, in, "before", NULL);
    fb_forward_int(&out, in, "after");
    fb_forward_str(&out, in, "agent", NULL);
    fb_forward_str(&out, in, "ref", NULL);
    fb_forward_str(&out, in, "exclude_kind", NULL);
    fb_forward_str(&out, in, "exclude_agent", NULL);
    fb_forward_str(&out, in, "exclude_room", NULL);
    const struct json_value *open = json_get(in, "open");
    if (open && ((open->type == JSON_BOOL && json_get_bool(open)) ||
                 open->type == JSON_STR))
        (void)json_push_kv_bool(&out, "open", true);

    struct json_value body;
    json_init(&body);
    bool ok = fb_call(reply, &out, &body, deadline_ms);
    json_free(&out);
    if (!ok)
        return;
    if (!fb_list_filter_rows(agent, ref, &body)) {
        json_free(&body);
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_TRANSIENT,
                "BOARD_FILTER_UNSUPPORTED", "execute", false,
                "The selected node returned a post outside the requested agent or ref filter. Check its version.",
                "fleet.board.list");
        return;
    }
    fb_project_list(request, &body, reply, compact);
    json_free(&body);
    fb_list_read_hint(reply);
}

void zcl_native_handle_fleet_board_list(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    fb_list(request, reply, 0, json_get_bool(json_get(request->input, "compact")),
            json_get_str(json_get(request->input, "agent")),
            json_get_str(json_get(request->input, "ref")));
}

void zcl_native_fleet_board_list_until(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply, int64_t deadline_ms)
{
    /* Unlike the direct leaf, this entry must never select generic defaults. */
    fb_list(request, reply, deadline_ms > 0 ? deadline_ms : -1, false, "", "");
}

/* ── fleet board show ───────────────────────────────────────────────── */
void zcl_native_handle_fleet_board_show(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const char *id = json_get_str(json_get(request->input, "id"));
    if (!id || !id[0]) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "MISSING_ID", "normalize", false,
                "usage: fleet board show <id>", "id");
        return;
    }
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    (void)json_push_kv_str(&out, "op", "show");
    (void)json_push_kv_str(&out, "id", id);

    struct json_value body;
    json_init(&body);
    bool ok = fb_call(reply, &out, &body, 0);
    json_free(&out);
    if (!ok)
        return;
    fb_project_object(reply, &body);
    json_free(&body);
}

/* ── fleet board status ─────────────────────────────────────────────── */
static bool fb_status_filter(const struct json_value *input,
                             struct zcl_command_reply *reply,
                             struct json_value *out, bool *filtered)
{
    const struct json_value *peer = json_get(input, "peer");
    const struct json_value *post = json_get(input, "post");
    *filtered = peer || post;
    if (!*filtered) return true;
    uint8_t id[32];
    if (!peer || !post || peer->type != JSON_STR || post->type != JSON_STR ||
        !fleet_board_id_from_hex(json_get_str(peer), id) ||
        !fleet_board_id_from_hex(json_get_str(post), id)) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "INVALID_FILTER", "normalize", false,
                "provide both --peer=<paired-master-key> and --post=<post-id>. Each must be 32-byte hex",
                "fleet.board.status");
        return false;
    }
    if (!json_push_kv(out, "peer", peer) || !json_push_kv(out, "post", post)) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "BOARD_PROJECTION_FAILED", "prepare", false,
                "cannot build the board observation request", "fleet.board.status");
        return false;
    }
    return true;
}

static bool fb_status_only(const struct json_value *input, struct json_value *out,
                           struct zcl_command_reply *reply, bool filtered, bool *requested)
{
    const struct json_value *v = json_get(input, "observations_only");
    *requested = false;
    if (!v) return true;
    if (v->type != JSON_BOOL || (json_get_bool(v) && !filtered)) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "INVALID_FILTER", "normalize", false,
                "observations_only must be boolean. True requires both peer and post", "fleet.board.status");
        return false;
    }
    *requested = json_get_bool(v);
    if (!*requested || json_push_kv_bool(out, "observations_only", true)) return true;
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "BOARD_PROJECTION_FAILED", "prepare", false,
            "cannot build the board observation request", "fleet.board.status");
    return false;
}

static bool fb_status_string(const struct json_value *object, const char *key)
{
    const struct json_value *v = json_get(object, key);
    return v && v->type == JSON_STR && json_get_str(v)[0];
}

static bool fb_status_nonnegative(const struct json_value *object, const char *key)
{
    const struct json_value *v = json_get(object, key);
    return v && v->type == JSON_INT && json_get_int(v) >= 0;
}

static bool fb_status_attempt_fields(const struct json_value *row, const char *phase)
{
    if (!strcmp(phase, "ingest")) return false;
    if (!strcmp(phase, "gate_refusal")) return fb_status_string(row, "reason");
    if (!strcmp(phase, "open_attempt")) return fb_status_nonnegative(row, "after");
    if (!strcmp(phase, "open_failure") || !strcmp(phase, "close") ||
        !strcmp(phase, "answer_refused") || !strcmp(phase, "answer_deferred") ||
        !strcmp(phase, "cursor_reset"))
        return fb_status_nonnegative(row, "after") && fb_status_string(row, "reason");
    return true; /* a later node may add an attempt phase */
}

static bool fb_status_ingest_fields(const struct json_value *row, const char *phase)
{
    return !strcmp(phase, "ingest") && fb_status_nonnegative(row, "after") &&
           /* Zero is the pinned roster-head arrival, not a missing row. */
           fb_status_nonnegative(row, "arrival") &&
           fb_status_string(row, "disposition") && fb_status_string(row, "result");
}

static bool fb_status_row(const struct json_value *row, bool ingest)
{
    if (!row || row->type != JSON_OBJ) return false;
    const struct json_value *observed = json_get(row, "observed");
    if (!observed || observed->type != JSON_BOOL) return false;
    if (!json_get_bool(observed)) return true;
    const struct json_value *seq = json_get(row, "sequence");
    if (!seq || seq->type != JSON_INT || json_get_int(seq) <= 0 ||
        !fb_status_string(row, "phase")) return false;
    const struct json_value *epoch = json_get(row, "epoch");
    uint8_t bytes[FLEET_BOARD_FLEET_EPOCH_BYTES];
    if (epoch && (epoch->type != JSON_STR ||
        !zcl_hex_decode(json_get_str(epoch), bytes, sizeof bytes))) return false;
    const char *phase = json_get_str(json_get(row, "phase"));
    return ingest ? fb_status_ingest_fields(row, phase)
                  : fb_status_attempt_fields(row, phase);
}

static bool fb_status_observation(const struct json_value *body,
                                  struct zcl_command_reply *reply)
{
    const struct json_value *peer = json_get(body, "peer_attempt");
    const struct json_value *post = json_get(body, "post_ingest");
    const struct json_value *unavailable = json_get(body, "observation_unavailable");
    if (!unavailable && !peer && !post) {
        fb_fail(reply, ZCL_COMMAND_STATUS_BLOCKED, ZCL_COMMAND_EXIT_INVALID,
                "BOARD_OBSERVATION_UNSUPPORTED", "execute", false,
                "the selected node does not provide filtered board observations. "
                "inspect its running image with core.status", "fleet.board.status");
        (void)zcl_command_reply_add_next(reply, "core.status", "{}",
                                        "identify the selected node's running image");
        return false;
    }
    if (unavailable || !fb_status_row(peer, false) || !fb_status_row(post, true)) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_TRANSIENT,
                "BOARD_OBSERVATION_UNAVAILABLE", "execute", true,
                "the node returned an unavailable or incomplete board observation. Retry later",
                "fleet.board.status");
        return false;
    }
    return true;
}

/* An unmarked legacy response is usable only if it is a real full status. */
static bool fb_status_projection(const struct json_value *body,
                                 struct zcl_command_reply *reply, bool *fallback)
{
    const struct json_value *marker = json_get(body, "projection");
    *fallback = marker == NULL;
    if (marker && marker->type == JSON_STR &&
        !strcmp(json_get_str(marker), "observations_only")) return true;
    const struct json_value *posts = json_get(body, "posts");
    const struct json_value *checked = json_get(body, "chain_checked");
    const struct json_value *intact = json_get(body, "chain_intact");
    if (!marker && posts && posts->type == JSON_INT && checked && checked->type == JSON_INT &&
        intact && intact->type == JSON_BOOL) return true;
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_TRANSIENT,
            "BOARD_OBSERVATION_UNAVAILABLE", "execute", true,
            "the node returned an unrecognized or incomplete status projection. Inspect the selected node", "fleet.board.status");
    (void)zcl_command_reply_add_next(reply, "core.status", "{}",
                                    "identify the selected node's running image");
    return false;
}

void zcl_native_handle_fleet_board_status(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    bool filtered = false;
    bool ready = json_push_kv_str(&out, "op", "status");
    if (!ready)
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "BOARD_PROJECTION_FAILED", "prepare", false,
                "cannot build the board status request", "fleet.board.status");
    if (ready) ready = fb_status_filter(request->input, reply, &out, &filtered);
    bool only = false;
    if (ready) ready = fb_status_only(request->input, &out, reply, filtered, &only);
    struct json_value body;
    json_init(&body);
    bool ok = ready && fb_call(reply, &out, &body, 0);
    json_free(&out);
    if (!ok) return;
    bool fallback = false;
    if ((!filtered || fb_status_observation(&body, reply)) &&
        (!only || fb_status_projection(&body, reply, &fallback))) {
        fb_project_object(reply, &body);
        if (fallback && reply->status == ZCL_COMMAND_STATUS_PASSED &&
            !json_push_kv_str(&reply->data, "projection", "full_status_fallback"))
            fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                    "BOARD_PROJECTION_FAILED", "execute", false,
                    "cannot describe the legacy full-status fallback", "fleet.board.status");
    }
    json_free(&body);
}

/* ── fleet wiki write ───────────────────────────────────────────────── */
static void fb_wiki_hash_str(struct sha3_256_ctx *ctx, const char *s)
{
    sha3_256_write(ctx, (const unsigned char *)s, strlen(s) + 1);
}

/* The plan id binds every field the write forwards, so any change between
 * the plan call and the confirmed call makes the old id stale. */
static void fb_wiki_plan_id(const struct json_value *in, char out[65])
{
    static const char tag[] = "z23.fleet_wiki_write.plan.v1";
    static const char *const keys[] = {"slug", "title", "text", "supersedes",
                                       "format"};
    struct sha3_256_ctx ctx;
    unsigned char d[32];
    char ttl[32] = "";
    const struct json_value *t = json_get(in, "ttl");
    const char *agent = json_get_str(json_get(in, "agent"));
    if (!agent[0] && getenv(FLEET_BOARD_AGENT_ENV))
        agent = getenv(FLEET_BOARD_AGENT_ENV);
    if (t && t->type == JSON_INT)
        (void)snprintf(ttl, sizeof(ttl), "%lld", (long long)json_get_int(t));
    else if (t && t->type == JSON_STR)
        (void)snprintf(ttl, sizeof(ttl), "%s", json_get_str(t));
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)tag, sizeof(tag));
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        fb_wiki_hash_str(&ctx, json_get_str(json_get(in, keys[i])));
    fb_wiki_hash_str(&ctx, agent);
    fb_wiki_hash_str(&ctx, ttl);
    /* A plan made for the public page cannot be confirmed as a fleet write.
     * Public (or absent) hashes nothing, so its plan ids are unchanged. */
    if (!strcmp(json_get_str(json_get(in, "scope")), "fleet"))
        fb_wiki_hash_str(&ctx, "scope=fleet");
    sha3_256_finalize(&ctx, d);
    for (size_t i = 0; i < 32; i++)
        (void)snprintf(out + 2 * i, 3, "%02x", d[i]);
}

static bool fb_wiki_plan_entry(const struct json_value *in,
                               struct zcl_command_reply *reply)
{
    if (strcmp(json_get_str(json_get(in, "format")), "entry"))
        return true;
    const char *text = json_get_str(json_get(in, "text"));
    size_t len = strlen(text);
    if (len > fleet_board_text_max(FLEET_BOARD_KIND_WIKI)) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "TEXT_TOO_LONG", "plan", false, "text is over this kind's signed byte limit", "text");
        return false;
    }
    const char *why = NULL;
    struct json_value entry;
    if (!fleet_wiki_entry_parse(text, len, &entry, &why)) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "BAD_ENTRY", "plan", false, why, "text");
        return false;
    }
    json_free(&entry);
    return true;
}

/* MCP only: plan without writing, then write on a matching plan_id and
 * confirm:true. Returns true when the write may proceed. */
static bool fb_wiki_write_authorised(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    const char *given = json_get_str(json_get(in, "plan_id"));
    char want[65];
    if (!request->context || !request->context->plan_first)
        return true;
    fb_wiki_plan_id(in, want);
    if (!json_get_bool(json_get(in, "confirm"))) {
        if (given[0]) {
            fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                    "CONFIRM_REQUIRED", "confirm", false,
                    "a plan_id commits only with confirm:true", "confirm");
            return false;
        }
        if (!fb_wiki_plan_entry(in, reply))
            return false;
        (void)json_push_kv_str(&reply->data, "plan_id", want);
        (void)json_push_kv_str(&reply->data, "slug",
                               json_get_str(json_get(in, "slug")));
        (void)json_push_kv_str(&reply->data, "title",
                               json_get_str(json_get(in, "title")));
        (void)json_push_kv_int(&reply->data, "bytes",
            (int64_t)strlen(json_get_str(json_get(in, "text"))));
        (void)json_push_kv_str(&reply->data, "supersedes",
                               json_get_str(json_get(in, "supersedes")));
        (void)json_push_kv_str(&reply->data, "scope",
            strcmp(json_get_str(json_get(in, "scope")), "fleet") ? "public" : "fleet");
        (void)json_push_kv_bool(&reply->data, "mutated", false);
        (void)json_push_kv_str(&reply->data, "next",
            "repeat the same call with this plan_id and confirm:true to write");
        return false;
    }
    if (strcmp(given, want) != 0) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "PLAN_MISMATCH", "confirm", false,
                "plan_id is missing or stale for these inputs; request a new "
                "plan without confirm", "plan_id");
        return false;
    }
    return true;
}

enum fb_body_file_result {
    FB_BODY_FILE_OK,
    FB_BODY_FILE_INVALID,
    FB_BODY_FILE_NOT_REGULAR,
};

/* Classify a failed open of the body path: a UNIX socket opens with ENXIO
 * before fstat (Darwin: EOPNOTSUPP) and is not a regular file. */
static enum fb_body_file_result fb_open_failure(int err)
{
    bool not_regular = err == ENXIO;
#if defined(__APPLE__)
    not_regular = not_regular || err == EOPNOTSUPP;
#endif
    return not_regular ? FB_BODY_FILE_NOT_REGULAR : FB_BODY_FILE_INVALID;
}

/* Reads the body through the fd that fstat checked, so the type test and the
 * read see the same object. O_NONBLOCK stops open() from waiting for a FIFO
 * writer; it does not change reads from a regular file. */
static enum fb_body_file_result fb_read_body_file(const char *path, char **body,
                                                  size_t *len)
{
    *body = NULL;
    *len = 0;
    /* A UNIX socket opens with ENXIO, before fstat: it is not a regular file.
     * Darwin refuses the same open with EOPNOTSUPP. */
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return fb_open_failure(errno);
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return FB_BODY_FILE_INVALID;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return FB_BODY_FILE_NOT_REGULAR;
    }
    char *buf = zcl_malloc(FLEET_BOARD_WIKI_TEXT_MAX + 1,
                           "fleet.wiki.write body file");
    if (!buf) {
        close(fd);
        return FB_BODY_FILE_INVALID;
    }
    /* One byte past the limit is read so a file that grows after fstat is
     * still refused. */
    size_t n = 0;
    bool io_ok = true;
    while (n <= FLEET_BOARD_WIKI_TEXT_MAX) {
        ssize_t got = read(fd, buf + n, FLEET_BOARD_WIKI_TEXT_MAX + 1 - n);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0) {
            io_ok = false;
            break;
        }
        if (got == 0)
            break;
        n += (size_t)got;
    }
    close(fd);
    if (!io_ok || n == 0 || n > FLEET_BOARD_WIKI_TEXT_MAX ||
        memchr(buf, '\0', n) != NULL) {
        free(buf);
        return FB_BODY_FILE_INVALID;
    }
    buf[n] = '\0';
    *body = buf;
    *len = n;
    return FB_BODY_FILE_OK;
}

/* CLI only: `@path` makes the body the bytes of that regular file, bounded by
 * the wiki text limit. MCP (plan_first) keeps `@path` literal, so a remote
 * caller cannot publish a local file under this node's signature. */
static bool fb_wiki_body_from_file(const char *arg, char **body, size_t *len,
                                   struct zcl_command_reply *reply)
{
    /* The error message holds 192 bytes: keep the end of a long path, where
     * the file name is. */
    size_t n = strlen(arg + 1);
    const char *shown = n > 100 ? arg + 1 + (n - 100) : arg + 1;
    char msg[192];
    switch (fb_read_body_file(arg + 1, body, len)) {
    case FB_BODY_FILE_OK:
        return true;
    case FB_BODY_FILE_NOT_REGULAR:
        (void)snprintf(msg, sizeof(msg),
                       "body file %s%s: not a regular file (FIFO, device, "
                       "directory or socket)",
                       n > 100 ? "..." : "", shown);
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "BODY_FILE_TYPE", "normalize", false, msg, "text");
        return false;
    case FB_BODY_FILE_INVALID:
        break;
    }
    (void)snprintf(msg, sizeof(msg),
                   "body file %s%s: not a non-empty regular file of at most "
                   "%d bytes without NUL",
                   n > 100 ? "..." : "", shown, FLEET_BOARD_WIKI_TEXT_MAX);
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BODY_FILE", "normalize", false, msg, "text");
    return false;
}

void zcl_native_handle_fleet_wiki_write(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    const char *slug = json_get_str(json_get(in, "slug"));
    const char *title = json_get_str(json_get(in, "title"));
    const char *text = json_get_str(json_get(in, "text"));
    if (!slug || !slug[0] || !title || !title[0] || !text || !text[0]) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "MISSING_ARGS", "normalize", false,
                "usage: fleet wiki write <slug> <title> <body> — slug is "
                "lowercase [a-z0-9-]", "slug,title,text");
        return;
    }
    if (!fb_wiki_write_authorised(request, reply))
        return;
    char *file_body = NULL;
    size_t file_len = 0;
    if (text[0] == '@' && !(request->context && request->context->plan_first)) {
        if (text[1] == '@') {
            text++;
        } else {
            if (!fb_wiki_body_from_file(text, &file_body, &file_len, reply))
                return;
            text = file_body;
        }
    }
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    (void)json_push_kv_str(&out, "op", "post");
    (void)json_push_kv_str(&out, "kind", "wiki");
    (void)json_push_kv_str(&out, "slug", slug);
    (void)json_push_kv_str(&out, "title", title);
    (void)json_push_kv_str(&out, "text", text);
    fb_forward_str(&out, in, "agent", FLEET_BOARD_AGENT_ENV);
    fb_forward_str(&out, in, "supersedes", NULL);
    fb_forward_int(&out, in, "ttl");
    fb_forward_str(&out, in, "format", NULL);
    fb_forward_str(&out, in, "scope", NULL);

    struct json_value body;
    json_init(&body);
    bool ok = fb_call(reply, &out, &body, 0);
    json_free(&out);
    free(file_body);
    if (!ok)
        return;
    fb_project_object(reply, &body);
    json_free(&body);
}

/* ── fleet wiki read ────────────────────────────────────────────────── */
static bool fb_chunk_values(const struct json_value *input,
                            int64_t *offset, int64_t *bytes)
{
    const struct json_value *o = json_get(input, "offset");
    const struct json_value *n = json_get(input, "bytes");
    if ((o && o->type != JSON_INT) || (n && n->type != JSON_INT))
        return false;
    *offset = o ? json_get_int(o) : 0;
    *bytes = n ? json_get_int(n) : 1024;
    return *offset >= 0 && *offset <= 16384 && *bytes >= 1 && *bytes <= 1024;
}

static size_t fb_wiki_response_cap(const struct zcl_command_request *request)
{
    size_t cap = request->spec && request->spec->budget_bytes > 0
        ? (size_t)request->spec->budget_bytes : ZCL_COMMAND_RESULT_BUDGET;
    if (request->budget_bytes && request->budget_bytes < cap)
        cap = request->budget_bytes;
    return cap;
}

/* A truncated slug read names the exact chunk route that resumes it. The
 * registry refuses a self-referential next entry, so the hint is data. */
static bool fb_wiki_read_hint(const char *id, int64_t offset,
                              struct json_value *cont)
{
    struct json_value input;
    json_init(cont);
    json_init(&input);
    json_set_object(cont);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "id", id) &&
        json_push_kv_int(&input, "offset", offset) &&
        json_push_kv_int(&input, "bytes", 1024) &&
        json_push_kv_str(cont, "command", "fleet.wiki.read") &&
        json_push_kv(cont, "input", &input);
    json_free(&input);
    return ok;
}

static void fb_wiki_read_next(struct zcl_command_reply *reply)
{
    const struct json_value *t = json_get(&reply->data, "truncated");
    if (!t || !json_get_bool(t))
        return;
    struct json_value cont;
    bool ok = fb_wiki_read_hint(json_get_str(json_get(&reply->data, "id")),
        json_get_int(json_get(&reply->data, "next_offset")), &cont) &&
        json_push_kv(&reply->data, "continue", &cont);
    json_free(&cont);
    if (!ok)
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "BOARD_PROJECTION_FAILED", "execute", false,
            "cannot faithfully build the continuation hint", "fleet.board");
}

/* Bytes the continuation hint adds to a truncated reply, measured at the
 * largest allowed offset. Replacing {} with a field in nonempty data adds a
 * comma: subtract one byte, not two. Escaping is measured by json_write. */
static bool fb_wiki_continue_bytes(size_t *out)
{
    static const char id[] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    struct json_value cont, extra;
    json_init(&extra); json_set_object(&extra);
    bool ok = fb_wiki_read_hint(id, 16384, &cont) &&
        json_push_kv(&extra, "continue", &cont);
    if (ok) *out = json_write(&extra, NULL, 0) - 1;
    json_free(&cont);
    json_free(&extra);
    return ok;
}

/* Measure the actual continuation representation at the largest allowed
 * byte offset. Full replies need none of this reservation. */
static bool fb_wiki_read_allowance(const struct zcl_command_request *request,
                                   struct json_value *out)
{
    /* Direct-handler callers have no registry envelope observation. Preserve
     * their existing conservative RPC reservation rather than invent one. */
    if (!request->success_data_budget_provided)
        return true;
    if (!request->success_data_budget)
        return false;
    size_t extra;
    return fb_wiki_continue_bytes(&extra) &&
        json_push_kv_int(out, "data_budget", (int64_t)request->success_data_budget) &&
        json_push_kv_int(out, "continuation_bytes", (int64_t)extra);
}

static bool fb_wiki_body_key(const char *key)
{
    return !strcmp(key, "text") || !strcmp(key, "entry") ||
        !strcmp(key, "truncated") || !strcmp(key, "next_offset") ||
        !strcmp(key, "continue");
}

/* Metadata of the reply without any body field; false on allocation failure. */
static bool fb_wiki_metadata(const struct json_value *data, struct json_value *meta)
{
    json_init(meta);
    json_set_object(meta);
    for (size_t i = 0; i < data->num_children; i++)
        if (data->keys[i] && !fb_wiki_body_key(data->keys[i]) &&
            !json_push_kv(meta, data->keys[i], &data->children[i]))
            return false;
    return true;
}

/* One trial reply: metadata plus the first n bytes of text, marked partial. */
static bool fb_wiki_prefix_trial(const struct json_value *meta, char *copy,
                                 size_t n, bool partial, struct json_value *trial)
{
    char saved = copy[n];
    copy[n] = 0;
    json_init(trial);
    bool ok = json_copy_checked(trial, meta) &&
        json_push_kv_str(trial, "text", copy) &&
        (!partial || (json_push_kv_bool(trial, "truncated", true) &&
                      json_push_kv_int(trial, "next_offset", (int64_t)n)));
    copy[n] = saved;
    if (!ok) {
        json_free(trial);
        json_init(trial);
    }
    return ok;
}

/* Largest UTF-8-aligned prefix whose reply, with the continuation hint still
 * to be added, fits room. Zero when not even one whole character fits. */
static bool fb_wiki_prefix_search(const struct json_value *meta, char *copy,
                                  size_t len, size_t room, size_t *best)
{
    size_t low = 1, high = len - 1;
    *best = 0;
    while (low <= high) {
        size_t mid = low + (high - low) / 2, n = mid;
        while (n > 0 && ((uint8_t)copy[n] & 0xC0) == 0x80) n--;
        struct json_value trial;
        bool ok = n > 0 && fb_wiki_prefix_trial(meta, copy, n, true, &trial);
        bool fits = ok && json_write(&trial, NULL, 0) <= room;
        if (ok) json_free(&trial);
        else if (n > 0) return false;
        if (fits) { *best = n; low = mid + 1; }
        else high = mid - 1;
    }
    return true;
}

/* A node that predates bounded slug reads answers with the whole page. Fit it
 * to the data budget here: drop the parsed entry, keep the longest whole-
 * character prefix of the raw text (the whole text when it fits), and let
 * fb_wiki_read_next add the exact chunk route for the rest. */
static void fb_wiki_read_clamp(const struct zcl_command_request *request,
                               struct zcl_command_reply *reply)
{
    size_t room = request->success_data_budget;
    if (!request->success_data_budget_provided ||
        json_write(&reply->data, NULL, 0) <= room)
        return;
    const char *text = json_get_str(json_get(&reply->data, "text"));
    size_t extra, best = 0, len = text ? strlen(text) : 0;
    struct json_value meta, trial;
    json_init(&meta);
    json_init(&trial);
    char *copy = len > 1 ? zcl_malloc(len + 1, "fleet_board.wiki_clamp") : NULL;
    bool ok = copy && fb_wiki_continue_bytes(&extra) && extra < room &&
        fb_wiki_metadata(&reply->data, &meta);
    if (ok) {
        memcpy(copy, text, len + 1);
        /* Without the parsed entry the raw body may fit whole. */
        ok = fb_wiki_prefix_trial(&meta, copy, len, false, &trial);
        if (ok && json_write(&trial, NULL, 0) > room) {
            json_free(&trial);
            json_init(&trial);
            ok = fb_wiki_prefix_search(&meta, copy, len, room - extra, &best) &&
                best > 0 && fb_wiki_prefix_trial(&meta, copy, best, true, &trial);
        }
    }
    if (ok) {
        json_free(&reply->data);
        reply->data = trial;
    } else {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "READ_BUDGET", "execute", false,
            "page metadata and a whole body character do not fit the response budget",
            "fleet.wiki.read");
        json_free(&trial);
    }
    json_free(&meta);
    free(copy);
}

static bool fb_wiki_chunk_request(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply,
                                  struct json_value *out)
{
    int64_t offset, bytes;
    size_t cap = fb_wiki_response_cap(request);
    if (!fb_chunk_values(request->input, &offset, &bytes) || cap < 2048 ||
        json_get(request->input, "slug")) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BAD_CHUNK", "normalize", false,
            "offset must be 0..16384, bytes 1..1024; chunks require a response budget of at least 2048", "id,offset,bytes");
        return false;
    }
    fb_forward_str(out, request->input, "id", NULL);
    (void)json_push_kv_int(out, "offset", offset);
    (void)json_push_kv_int(out, "bytes", bytes);
    (void)json_push_kv_int(out, "response_budget", (int64_t)cap);
    return true;
}

/* The node request for a read by slug; false when the reply already failed. */
static bool fb_wiki_slug_request(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply,
                                 const char *slug, struct json_value *out)
{
    if (json_get(request->input, "offset") || json_get(request->input, "bytes")) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "MISSING_ID", "normalize", false,
            "byte chunks require an exact revision id", "id");
        return false;
    }
    bool prepared = json_push_kv_str(out, "slug", slug) &&
        json_push_kv_int(out, "response_budget", (int64_t)fb_wiki_response_cap(request)) &&
        fb_wiki_read_allowance(request, out);
    if (!prepared)
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "BOARD_PROJECTION_FAILED", "prepare", false,
            "cannot faithfully build the wiki read request", "fleet.board");
    return prepared;
}

void zcl_native_handle_fleet_wiki_read(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const char *slug = json_get_str(json_get(request->input, "slug"));
    bool chunk = json_get(request->input, "id") != NULL;
    if (!chunk && (!slug || !slug[0])) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "MISSING_SLUG", "normalize", false,
                "usage: fleet wiki read <slug>", "slug");
        return;
    }
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    bool ready = json_push_kv_str(&out, "op", "wiki_read") &&
        (chunk ? fb_wiki_chunk_request(request, reply, &out)
               : fb_wiki_slug_request(request, reply, slug, &out));
    if (ready)
        fb_forward_str(&out, request->input, "scope", NULL);
    if (!ready) {
        if (reply->status == ZCL_COMMAND_STATUS_PASSED)
            fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "BOARD_PROJECTION_FAILED", "prepare", false,
                "cannot faithfully build the wiki read request", "fleet.board");
        json_free(&out);
        return;
    }

    struct json_value body;
    json_init(&body);
    bool ok = fb_call(reply, &out, &body, 0);
    json_free(&out);
    if (!ok)
        return;
    fb_project_object(reply, &body);
    if (!chunk && reply->status == ZCL_COMMAND_STATUS_PASSED) {
        fb_wiki_read_clamp(request, reply);
        if (reply->status == ZCL_COMMAND_STATUS_PASSED)
            fb_wiki_read_next(reply);
    }
    json_free(&body);
}

void zcl_native_fleet_wiki_write_rpc(const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    struct json_value input, body;
    json_init(&input);
    json_init(&body);
    if (!json_copy_checked(&input, request->input) ||
        !json_push_kv_str(&input, "op", "wiki_write")) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "WIKI_PREPARE", "prepare", false, "wiki request projection failed", "json");
    } else if (fb_call_bounded(reply, &input, &body, 0,
        zcl_command_registry_input_budget_bytes(request->spec))) {
        bool replayed = false;
        bool verified = zcl_native_fleet_wiki_receipt_matches(&body, &input, &replayed);
        fb_project_object(reply, &body);
        if (verified) {
            reply->error.mutated = !replayed;
            (void)snprintf(reply->error.current_state, sizeof(reply->error.current_state),
                "%s", replayed ? "retained_replay" : "committed");
        }
    }
    json_free(&body);
    json_free(&input);
}

/* ── fleet wiki list ────────────────────────────────────────────────── */
/* Index pages the node serves per call. The node stores at most 10000 posts,
 * so this bound is never reached by a well-formed board; reaching it is an
 * explicit error, never a silently shorter index. */
enum { FB_WIKI_LIST_CALLS_MAX = 64 };

#ifdef ZCL_TESTING
static int g_fb_list_calls_max = FB_WIKI_LIST_CALLS_MAX;

void zcl_native_fleet_wiki_list_test_set_calls_max(int max)
{
    g_fb_list_calls_max = max > 0 ? max : FB_WIKI_LIST_CALLS_MAX;
}
#define FB_LIST_CALLS_MAX g_fb_list_calls_max
#else
#define FB_LIST_CALLS_MAX FB_WIKI_LIST_CALLS_MAX
#endif

/* Append every post of `page` to `all`; false on allocation failure. */
static bool fb_wiki_list_append(struct json_value *all, const struct json_value *page)
{
    const struct json_value *posts = json_get(page, "posts");
    for (size_t i = 0; posts && posts->type == JSON_ARR && i < json_size(posts); i++)
        if (!json_push_back(all, json_at(posts, i)))
            return false;
    return true;
}

/* Judge one node page: does it say whether more follows, and from where?
 * A node that does not has no paging and its list may be cut short. */
static bool fb_wiki_list_page_more(struct zcl_command_reply *reply,
                                   const struct json_value *page,
                                   const char *after, bool *more)
{
    const struct json_value *field = json_get(page, "more");
    const char *last = json_get_str(json_get(page, "after_slug"));
    *more = field && json_get_bool(field);
    if (field && (!*more || (last && strcmp(last, after) > 0)))
        return true;
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
        "NODE_VERSION_SKEW", "execute", false,
        "the node answered the wiki index without a usable more/after_slug, so it "
        "predates paged wiki lists and its list may be cut at 256 pages; upgrade the "
        "node, or walk pages with fleet wiki find", "fleet.wiki.find");
    return false;
}

/* One node call for the batch after `after`; false when the reply failed. */
static bool fb_wiki_list_fetch(struct zcl_command_reply *reply,
                               const struct json_value *in, const char *after,
                               struct json_value *page)
{
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    bool ok = json_push_kv_str(&out, "op", "wiki_list") &&
        (!after[0] || json_push_kv_str(&out, "after_slug", after));
    fb_forward_str(&out, in, "scope", NULL);
    ok = ok && fb_call(reply, &out, page, 0);
    json_free(&out);
    return ok;
}

/* Fetch the whole index into body.posts, one node call per slug-ordered batch,
 * so every page is reachable through the command's own --cursor. */
static bool fb_wiki_list_collect(struct zcl_command_reply *reply,
                                 const struct json_value *in, struct json_value *body)
{
    struct json_value all, after, page;
    json_init(&all); json_set_array(&all);
    json_init(&after); json_set_str(&after, "");
    bool ok = true, more = true;
    for (int call = 0; ok && more; call++) {
        json_init(&page);
        ok = fb_wiki_list_fetch(reply, in, json_get_str(&after), &page) &&
            fb_wiki_list_page_more(reply, &page, json_get_str(&after), &more);
        if (ok && !fb_wiki_list_append(&all, &page)) {
            fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "BOARD_PROJECTION_FAILED", "execute", false,
                "cannot faithfully collect the wiki index", "fleet.board");
            ok = false;
        } else if (ok && more && call + 1 >= FB_LIST_CALLS_MAX) {
            fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "WIKI_INDEX_TOO_LARGE", "execute", false,
                "the wiki index needs more node calls than one list allows; "
                "use fleet wiki find --after_slug to walk it", "fleet.wiki.find");
            ok = false;
        } else if (ok && more) {
            json_set_str(&after, json_get_str(json_get(&page, "after_slug")));
        }
        json_free(&page);
    }
    if (ok) {
        json_set_object(body);
        ok = json_push_kv(body, "posts", &all);
    }
    json_free(&all);
    json_free(&after);
    return ok;
}

void zcl_native_handle_fleet_wiki_list(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    struct json_value body;
    json_init(&body);
    if (!fb_wiki_list_collect(reply, request->input, &body)) {
        json_free(&body);
        return;
    }
    zcl_native_fleet_board_project_list(request, &body, reply);
    json_free(&body);
    (void)zcl_command_reply_add_next(reply, "fleet.wiki.read", "{}",
                                     "read one page in full");
}

/* ── fleet wiki history ─────────────────────────────────────────────── */
void zcl_native_handle_fleet_wiki_history(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (json_get(request->input, "target")) {
        struct json_value out, body;
        json_init(&out); json_set_object(&out); json_init(&body);
        const char *target = json_get_str(json_get(request->input, "target"));
        const struct json_value *cursor = json_get(request->input, "after_id");
        bool prepared = json_push_kv_str(&out, "op", "wiki_history") &&
            target && json_push_kv_str(&out, "target", target);
        if (prepared && cursor)
            prepared = cursor->type == JSON_STR && json_push_kv_str(&out, "after_id", cursor->val.s);
        size_t cap = fb_wiki_response_cap(request);
        fb_forward_str(&out, request->input, "scope", NULL);
        prepared = prepared && json_push_kv_int(&out, "response_budget", (int64_t)cap);
        if (prepared && request->success_data_budget_provided)
            prepared = json_push_kv_int(&out, "data_budget", (int64_t)request->success_data_budget);
        if (!prepared)
            fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "REVIEW_REQUEST_FAILED", "prepare", false,
                "cannot faithfully construct target and continuation request", "fleet.wiki.history");
        else if (fb_call(reply, &out, &body, 0)) fb_project_object(reply, &body);
        json_free(&body); json_free(&out);
        return;
    }
    const char *slug = json_get_str(json_get(request->input, "slug"));
    if (!slug || !slug[0]) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "MISSING_SLUG", "normalize", false,
                "usage: fleet wiki history <slug>", "slug");
        return;
    }
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    (void)json_push_kv_str(&out, "op", "wiki_history");
    (void)json_push_kv_str(&out, "slug", slug);
    fb_forward_str(&out, request->input, "scope", NULL);

    struct json_value body;
    json_init(&body);
    bool ok = fb_call(reply, &out, &body, 0);
    json_free(&out);
    if (!ok)
        return;
    zcl_native_fleet_board_project_list(request, &body, reply);
    json_free(&body);
}

/* ── fleet wiki find ────────────────────────────────────────────────── */
/* The compact view an agent reads by default: per hit the slug, kind, author_role, topic, a
 * one-line summary and which fields matched. The full entry
 * (rules, ids, hosts, times) stays behind --view=normal or fleet wiki read. */
#define FB_COMPACT_SUMMARY_MAX 100

static size_t fb_compact_line_len(const char *s, size_t max)
{
    size_t n = 0;
    while (s[n] && s[n] != '\n' && s[n] != '\r')
        n++;
    if (n > max) {
        n = max;
        while (n > 0 && ((unsigned char)s[n] & 0xC0u) == 0x80u)
            n--;
    }
    return n;
}

/* Who signed it and what it is: a reader must not present a page whose
 * author_role is false as project guidance, so the compact view keeps it. */
static bool fb_compact_identity(struct json_value *hit, const struct json_value *e)
{
    const char *topic = json_get_str(json_get(e, "topic"));
    const char *kind = json_get_str(json_get(e, "kind"));
    const struct json_value *role = json_get(e, "author_role");
    return json_push_kv_str(hit, "slug", json_get_str(json_get(e, "slug"))) &&
        (!kind || !kind[0] || json_push_kv_str(hit, "kind", kind)) &&
        (!role || json_push_kv_bool(hit, "author_role", json_get_bool(role))) &&
        (!topic || !topic[0] || json_push_kv_str(hit, "topic", topic));
}

/* The one-line summary (and the node's own omitted-summary flag) and the
 * fields that matched. */
static bool fb_compact_text(struct json_value *hit, const struct json_value *e)
{
    const char *summary = json_get_str(json_get(e, "summary"));
    const struct json_value *matched = json_get(e, "matched");
    char line[FB_COMPACT_SUMMARY_MAX + 1];
    size_t n = summary ? fb_compact_line_len(summary, FB_COMPACT_SUMMARY_MAX) : 0;
    memcpy(line, summary ? summary : "", n);
    line[n] = '\0';
    return (!n || json_push_kv_str(hit, "summary", line)) &&
        (!json_get_bool(json_get(e, "summary_omitted")) ||
            json_push_kv_bool(hit, "summary_omitted", true)) &&
        (!json_size(matched) || json_push_kv(hit, "matched", matched));
}

static bool fb_compact_hit(struct json_value *hit, const struct json_value *e)
{
    json_set_object(hit);
    return fb_compact_identity(hit, e) && fb_compact_text(hit, e);
}

static bool fb_compact_entries(struct json_value *out, const struct json_value *full)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    const struct json_value *entries = json_get(full, "entries");
    bool ok = true;
    for (size_t i = 0; ok && i < json_size(entries); i++) {
        struct json_value hit;
        json_init(&hit);
        ok = fb_compact_hit(&hit, json_at(entries, i)) && json_push_back(&arr, &hit);
        json_free(&hit);
    }
    ok = ok && json_push_kv(out, "entries", &arr);
    json_free(&arr);
    return ok;
}

static bool fb_compact_cursor(struct json_value *out, const struct json_value *full)
{
    const char *after = json_get_str(json_get(full, "after_slug"));
    const char *blocked = json_get_str(json_get(full, "blocked_slug"));
    return (!after || !after[0] || json_push_kv_str(out, "after_slug", after)) &&
        (!blocked || !blocked[0] || json_push_kv_str(out, "blocked_slug", blocked));
}

/* Why the scan stopped: a live query can answer {"entries":[],"incomplete":true}
 * which must never read as "nothing found". */
static bool fb_compact_flags(struct json_value *out, const struct json_value *full)
{
    const char *blocked = json_get_str(json_get(full, "blocked_slug"));
    const char *reason = json_get_str(json_get(full, "reason"));
    bool incomplete = json_get_bool(json_get(full, "incomplete"));
    bool stopped = incomplete || (blocked && blocked[0]);
    return (!json_get_bool(json_get(full, "truncated")) ||
            json_push_kv_bool(out, "truncated", true)) &&
        (!incomplete || json_push_kv_bool(out, "incomplete", true)) &&
        fb_compact_cursor(out, full) &&
        (!stopped || !reason || !reason[0] || json_push_kv_str(out, "reason", reason));
}

/* Replace reply->data with the compact projection; on any failure the full
 * data stays, so a caller never receives a half-built answer. */
static void fb_wiki_find_compact(struct zcl_command_reply *reply)
{
    struct json_value out;
    if (!json_get(&reply->data, "entries"))
        return;
    json_init(&out);
    json_set_object(&out);
    if (fb_compact_entries(&out, &reply->data) &&
        fb_compact_flags(&out, &reply->data) &&
        json_push_kv_str(&out, "more", "--view=normal adds rules and ids; "
                                       "fleet wiki read <slug> reads one")) {
        json_free(&reply->data);
        reply->data = out;
        return;
    }
    json_free(&out);
}

static bool fb_wiki_find_filter_valid(const struct json_value *input,
                                      const char *key,
                                      struct zcl_command_reply *reply)
{
    const struct json_value *value = json_get(input, key);
    if (!value)
        return true;
    if (value->type == JSON_STR && value->val.s && value->val.s[0])
        return true;
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BAD_QUERY", "normalize", false,
            "a supplied topic or applies_to must be a nonempty string", key);
    return false;
}

static bool fb_wiki_find_fields(struct json_value *out,
                                const struct json_value *input, size_t budget)
{
    static const char *const keys[] = {
        "q", "topic", "applies_to", "after_slug", "scope"
    };
    if (!json_push_kv_str(out, "op", "wiki_find"))
        return false;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (!fb_forward_str(out, input, keys[i], NULL))
            return false;
    }
    return json_push_kv_int(out, "response_budget", (int64_t)budget);
}

static bool fb_wiki_find_request(const struct zcl_command_request *request,
    struct zcl_command_reply *reply, struct json_value *out)
{
    size_t budget = request->budget_bytes ? request->budget_bytes : 4096;
    if (budget > 8192) budget = 8192;
    if (budget < 2048) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "QUERY_BUDGET", "normalize", false,
            "wiki queries require at least 2048 response bytes", "budget_bytes");
        return false;
    }
    if (!fb_wiki_find_filter_valid(request->input, "applies_to", reply) ||
        !fb_wiki_find_filter_valid(request->input, "topic", reply))
        return false;
    if (fb_wiki_find_fields(out, request->input, budget))
        return true;
    fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "WIKI_PREPARE", "prepare", false,
            "cannot build the wiki find request", "fleet.wiki.find");
    return false;
}

/* Point at the exact revision of the first hit (the full view only: the compact
 * view carries no ids). */
static void fb_wiki_find_read_hint(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    const char *id = json_get_str(json_get(json_at(json_get(&reply->data,
        "entries"), 0), "id"));
    bool valid_id = strlen(id) == 64;
    for (size_t i = 0; valid_id && i < 64; i++)
        valid_id = (id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f');
    if (valid_id) {
        char input[128];
        bool fleet = !strcmp(json_get_str(json_get(request->input, "scope")), "fleet");
        (void)snprintf(input, sizeof(input), "{\"id\":\"%s\"%s}", id,
                       fleet ? ",\"scope\":\"fleet\"" : "");
        (void)zcl_command_reply_add_next(reply, "fleet.wiki.read", input,
            "read exact revision body chunks and verify the reconstructed post");
    }
}

static void fb_wiki_find(const struct zcl_command_request *request,
                         struct zcl_command_reply *reply, int64_t deadline_ms)
{
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    if (!fb_wiki_find_request(request, reply, &out)) {
        json_free(&out);
        return;
    }

    struct json_value body;
    json_init(&body);
    bool ok = fb_call(reply, &out, &body, deadline_ms);
    json_free(&out);
    if (!ok)
        return;
    bool advanced = json_get(request->input, "topic") ||
        json_get(request->input, "applies_to") || json_get(request->input, "after_slug");
    if (advanced && strcmp(json_get_str(json_get(&body, "query_schema")),
                            "zcl.fleet_wiki_query.v1")) {
        fb_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "WIKI_QUERY_UNAVAILABLE", "execute", false,
            "the selected node does not report the bounded query contract", "query_schema");
        json_free(&body);
        return;
    }
    fb_project_object(reply, &body);
    json_free(&body);
    if (request->view && !strcmp(request->view, "summary"))
        fb_wiki_find_compact(reply); /* names fleet wiki read <slug> itself */
    else
        fb_wiki_find_read_hint(request, reply);
}

void zcl_native_handle_fleet_wiki_find(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    fb_wiki_find(request, reply, 0);
}

void zcl_native_fleet_wiki_find_until(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply, int64_t deadline_ms)
{
    /* Like the board list: an unset deadline must never select defaults. */
    fb_wiki_find(request, reply, deadline_ms > 0 ? deadline_ms : -1);
}

/* One raw `fleet_board` RPC round trip for another native leaf that reads the
 * board (work.list, work.show). `in` is the RPC's input object. On success
 * `body` holds the node's reply; on failure `reply` already carries the same
 * fail-closed refusal the board leaves give. */
bool zcl_native_fleet_board_call(struct json_value *in, struct json_value *body,
                                 struct zcl_command_reply *reply)
{
    return fb_call(reply, in, body, 0);
}
