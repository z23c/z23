/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: typed development jobs over an authorized SSH peer or, with
 * transport=tunnel, over the zero-SSH paired PSK device-host tunnel, plus
 * the read-only place ranking of candidate machines. */
#include "command/native_command.h"
#include "command/native_dev_job.h"
#include "command/native_host_compute_policy.h"
#include "command/native_pair_common.h"
#include "command/native_contrib_host_guard.h"
#include "base/hex.h"
#include "config/command_catalog.h"
#include "native_dev_fleet_job.h"
#include "native_dev_job_adapter.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "util/spawn.h"
#include "../dev/test_group_catalog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(ZCL_TESTING)
static zcl_fleet_job_test_transport fj_transport;
void zcl_fleet_job_set_test_transport(zcl_fleet_job_test_transport fn) { fj_transport = fn; }
#endif

static const char *fj_str(const struct json_value *o, const char *key)
{
    const char *value = zcl_dev_job_str(json_get(o, key));
    return value ? value : "";
}

static bool fj_token(const char *s, size_t max)
{
    size_t n = strlen(s);
    if (!n || n > max || s[0] == '-') return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return false;
    }
    return true;
}

static bool fj_path(const char *s)
{
    if (*s != '/' || strlen(s) >= 1024) return false;
    for (const char *p = s + 1; *p;) {
        const char *end = strchr(p, '/');
        size_t n = end ? (size_t)(end - p) : strlen(p);
        if (!n || n > 255 || (n == 1 && p[0] == '.') ||
            (n == 2 && p[0] == '.' && p[1] == '.')) return false;
        char item[256]; memcpy(item, p, n); item[n] = 0;
        if (!fj_token(item, 255)) return false;
        if (!end) return true;
        p = end + 1;
    }
    return false;
}

static bool fj_head(const char *s)
{
    uint8_t bytes[20];
    return zcl_hex_decode_lower(s, bytes, sizeof bytes);
}

static void fj_fail(struct zcl_command_reply *reply, const char *code, const char *why)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                           code, "validate", false, false, why, "dev.fleet.job");
}

/* transport is "ssh" (the default) or "tunnel"; anything else is refused
 * before any other input is interpreted. */
static bool fj_transport_mode(const struct json_value *in, bool *tunnel,
                              struct zcl_command_reply *reply)
{
    const char *transport = fj_str(in, "transport");
    if (!*transport || !strcmp(transport, "ssh")) *tunnel = false;
    else if (!strcmp(transport, "tunnel")) *tunnel = true;
    else {
        fj_fail(reply, "INVALID_TRANSPORT", "transport must be ssh or tunnel");
        return false;
    }
    return true;
}

/* bundle_sha256 (64 lowercase hex) is the content address of the exact
 * commit: valid for a start, and on a dispatch only with the tunnel
 * transport. A local start verifies it against this checkout. */
static bool fj_bundle_input(const struct json_value *in, const char *op,
                            const char *peer, bool automatic, bool tunnel,
                            struct zcl_command_reply *reply)
{
    const char *bundle = fj_str(in, "bundle_sha256");
    uint8_t raw[32];
    if (!*bundle) return true;
    if (strlen(bundle) != 64 || !zcl_hex_decode_lower(bundle, raw, sizeof raw)) {
        fj_fail(reply, "INVALID_INPUT", "bundle_sha256 must be 64 lowercase hex");
        return false;
    }
    if (strcmp(op, "start")) {
        fj_fail(reply, "INVALID_INPUT", "bundle_sha256 is only valid when starting");
        return false;
    }
    if (!tunnel && (*peer || automatic)) {
        fj_fail(reply, "INVALID_INPUT", "bundle_sha256 needs the tunnel transport on a dispatch");
        return false;
    }
    return true;
}

static bool fj_wants_tunnel(const struct json_value *in)
{
    return !strcmp(fj_str(in, "transport"), "tunnel");
}

static bool fj_check_source(const char *cwd, const char *head)
{
    const char *rev[] = {"git", "rev-parse", "HEAD", NULL};
    const char *status[] = {"git", "status", "--porcelain", "--untracked-files=no", NULL};
    char text[1024];
    if (zcl_spawn_capture_in_dir_observed(rev, cwd, text, sizeof text, 15000, NULL) != 0) return false;
    text[strcspn(text, "\r\n")] = 0;
    if (strcmp(text, head)) return false;
    if (zcl_spawn_capture_in_dir_observed(status, cwd, text, sizeof text, 15000, NULL) != 0) return false;
    return text[0] == 0;
}

static bool fj_add_arg(struct json_value *arr, const char *text)
{
    struct json_value v; json_init(&v); json_set_str(&v, text);
    bool ok = json_push_back(arr, &v); json_free(&v); return ok;
}

/* A typed subcommand has its own input contract. Never pass the fleet
 * request through to the broader local job handler. */
static void fj_job_invoke(const struct zcl_command_request *parent,
                          const struct json_value *input,
                          struct zcl_command_reply *reply, const char *path,
                          zcl_command_handler_fn handler)
{
    struct zcl_command_request local = *parent;
    char why[256];
    local.input = input;
    local.spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    if (!local.spec ||
        !zcl_command_registry_input_validate(local.spec, input, why, sizeof why)) {
        fj_fail(reply, "JOB_INPUT_FAILED", "local job input contract is unavailable or rejected");
        return;
    }
    handler(&local, reply);
}

static bool fj_test_args(struct json_value *args, const char *group, bool no_cache)
{
    char only[256];
    int n = snprintf(only, sizeof only, "ONLY=%s", group);
    bool ok = n > 0 && (size_t)n < sizeof only &&
        fj_add_arg(args, "t-fast-exact") && fj_add_arg(args, only);
    return ok && (!no_cache || fj_add_arg(args, "T_FAST_EXACT_ARGS=--no-cache"));
}

static const char *fj_make_goal(const char *task)
{
    if (!strcmp(task, "build")) return "z23";
    if (!strcmp(task, "lint")) return "lint";
    if (!strcmp(task, "dev-bin")) return "dev-bin";
    if (!strcmp(task, "lint-fast-preflight")) return "lint-fast-preflight";
    return NULL;
}

static bool fj_bundle_matches(const char *cwd, const char *head, const char *bundle)
{
    char digest[65];
    return !*bundle || (zcl_fleet_job_bundle_digest(cwd, head, digest) && !strcmp(digest, bundle));
}

/* The receiver-side compute policy gate: a machine whose owner wrote a
 * host compute policy file (ops.host.policy) admits an incoming start
 * only under it -- paused, task allowlist, concurrent capacity, then the
 * shared host guard's quiet-hours, battery, load and RAM floors. With no
 * policy file the machine keeps its pre-policy behavior; an unreadable
 * one refuses (fail closed). */
static bool fj_policy_gate(const char *task, struct zcl_command_reply *reply)
{
    struct zcl_host_compute_policy pol;
    struct zcl_host_compute_snapshot snap;
    struct zcl_contrib_host_snapshot guard;
    char code[40], msg[ZCL_HOST_POLICY_MSG_MAX];
    bool exists = false;
    if (!zcl_host_compute_policy_load(&pol, &exists)) {
        fj_fail(reply, "POLICY_UNREADABLE",
                "the host compute policy file is unreadable");
        return false;
    }
    if (!exists)
        return true;
    zcl_contrib_host_guard_sample(NULL, &guard);
    snap.running_jobs = zcl_host_compute_running_jobs();
    snap.local_minute_of_day = guard.local_minute_of_day;
    snap.on_battery = guard.on_battery;
    snap.host_load_pct = guard.host_load_pct;
    snap.ram_avail_mb = guard.ram_avail_mb;
    snap.disk_free_gb = guard.disk_free_gb;
    if (zcl_host_compute_admit(&pol, &snap, task, code, sizeof code,
                               msg, sizeof msg))
        return true;
    fj_fail(reply, code, msg);
    return false;
}

static void fj_local_start(const struct zcl_command_request *request,
                           struct zcl_command_reply *reply, const char *cwd,
                           const char *head, const char *task, const char *group, bool no_cache)
{
    const char *bundle = fj_str(request->input, "bundle_sha256");
    if (!fj_policy_gate(task, reply)) return;
    if (!fj_check_source(cwd, head)) { fj_fail(reply, "SOURCE_MISMATCH", "HEAD differs or tracked files are dirty"); return; }
    if (!fj_bundle_matches(cwd, head, bundle)) {
        fj_fail(reply, "BUNDLE_MISMATCH", "the source bundle digest does not match this checkout at the expected head"); return;
    }
    struct json_value input, args; json_init(&input); json_set_object(&input);
    json_init(&args); json_set_array(&args);
    bool ok = fj_add_arg(&args, "devbuild") && fj_add_arg(&args, "--wait") && fj_add_arg(&args, "make");
    if (!strcmp(task, "test")) ok = ok && fj_test_args(&args, group, no_cache);
    else { const char *goal = fj_make_goal(task); ok = ok && goal && fj_add_arg(&args, goal); }
    ok = ok && json_push_kv(&input, "argv", &args) && json_push_kv_str(&input, "cwd", cwd);
    json_free(&args);
    if (!ok) { json_free(&input); fj_fail(reply, "JOB_INPUT_FAILED", "could not construct job"); return; }
    fj_job_invoke(request, &input, reply, "dev.loop.job.start", zcl_native_handle_dev_job_start);
    if (reply->status == ZCL_COMMAND_STATUS_PASSED) {
        (void)json_push_kv_str(&reply->data, "preflight_head", head);
        if (*bundle) (void)json_push_kv_str(&reply->data, "bundle_sha256", bundle);
    }
    json_free(&input);
}

static void fj_local_wait(const struct zcl_command_request *request,
                          struct zcl_command_reply *reply, const char *id, int64_t timeout)
{
    struct json_value input; json_init(&input); json_set_object(&input);
    bool ok = json_push_kv_str(&input, "job_id", id) && json_push_kv_int(&input, "timeout_s", timeout);
    if (!ok) { json_free(&input); fj_fail(reply, "JOB_INPUT_FAILED", "could not construct wait"); return; }
    fj_job_invoke(request, &input, reply, "dev.loop.job.wait",
                  zcl_native_handle_dev_job_wait);
    json_free(&input);
}

static bool fj_remote_state(const char *op, const char *state)
{
    if (!strcmp(op, "start"))
        return !strcmp(state, "started") || !strcmp(state, "attached");
    if (!strcmp(op, "cancel"))
        return !strcmp(state, "cancelled") || !strcmp(state, "already_finished");
    return !strcmp(state, "running") || !strcmp(state, "passed") ||
           !strcmp(state, "failed") || !strcmp(state, "lost");
}

static bool fj_remote_valid(const struct json_value *root, const char *op,
                            const char *head, const char *id, const char *bundle)
{
    const struct json_value *v = json_get(root, "ok");
    const struct json_value *data = json_get(root, "data");
    if (!v || v->type != JSON_BOOL || !json_get_bool(v) || !data || data->type != JSON_OBJ)
        return false;
    if (strcmp(fj_str(root, "schema"), "zcl.result.v1") ||
        strcmp(fj_str(root, "command"), "dev.fleet.job") ||
        !fj_token(fj_str(data, "job_id"), 64) || !fj_remote_state(op, fj_str(data, "state")))
        return false;
    if (*bundle && strcmp(fj_str(data, "bundle_sha256"), bundle)) return false;
    return !strcmp(op, "start") ? !strcmp(fj_str(data, "preflight_head"), head)
                                : !strcmp(fj_str(data, "job_id"), id);
}

/* A native refusal is distinguishable from an unknown transport outcome. */
static bool fj_refusal_unmutated(const struct json_value *root,
                                 const struct json_value *error)
{
    const char *status = fj_str(root, "status");
    const struct json_value *mutated = json_get(error, "mutated");
    return (!strcmp(status, "failed") || !strcmp(status, "blocked")) &&
           mutated && mutated->type == JSON_BOOL && !json_get_bool(mutated);
}

static bool fj_remote_refused(struct zcl_command_reply *reply,
                              const struct json_value *root)
{
    const struct json_value *ok = json_get(root, "ok");
    const struct json_value *error = json_get(root, "error");
    if (!ok || ok->type != JSON_BOOL || json_get_bool(ok) || !error || error->type != JSON_OBJ ||
        strcmp(fj_str(root, "schema"), "zcl.result.v1") ||
        strcmp(fj_str(root, "command"), "dev.fleet.job")) return false;
    if (!fj_refusal_unmutated(root, error)) return false;
    const char *code = fj_str(error, "code"), *message = fj_str(error, "message");
    if (!*code || !*message) return false;
    char evidence[256];
    (void)snprintf(evidence, sizeof evidence, "peer code=%.63s message=%.160s", code, message);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                           "PEER_REFUSED", "peer", false, false,
                           "peer returned a refusal; reconcile before retry", evidence);
    return true;
}

/* Peer replies may contain a local-only placeholder; retain the caller routing. */
static bool fj_peer_data(struct json_value *out, const struct json_value *data,
                         const char *peer, const char *slot,
                         const struct json_value *placement)
{
    json_set_object(out);
    for (size_t i = 0; i < data->num_children; ++i) {
        const char *key = data->keys[i];
        if (!strcmp(key, "next") || !strcmp(key, "next_unavailable") || !strcmp(key, "peer") || !strcmp(key, "peer_binary")) continue;
        if (placement && !strcmp(key, "placement")) continue;
        if (!json_push_kv(out, key, &data->children[i])) return false;
    }
    return json_push_kv_str(out, "peer", peer) && json_push_kv_str(out, "peer_binary", slot) &&
           (!placement || json_push_kv(out, "placement", placement));
}

/* The receipt facts a dispatch binds: the transport that carried the job
 * and, on the tunnel lane, the exact task, group and source bundle. */
struct fj_receipt {
    const char *transport; /* "ssh" or "tunnel" */
    const char *task;      /* "" when the receipt does not bind it */
    const char *group;     /* "" when absent */
    const char *bundle;    /* "" when no content address was used */
};

static bool fj_peer_followup(struct zcl_command_reply *reply, const char *op,
                             const char *peer, const char *slot, bool tunnel)
{
    const char *state = fj_str(&reply->data, "state");
    if (strcmp(op, "start") && strcmp(state, "running")) return true;
    char input[512];
    int n = snprintf(input, sizeof input,
        "{\"operation\":\"wait\",\"peer\":\"%s\",\"peer_binary\":\"%s\",\"job_id\":\"%s\"%s}",
        peer, slot, fj_str(&reply->data, "job_id"), tunnel ? ",\"transport\":\"tunnel\"" : "");
    if (n > 0 && (size_t)n < sizeof input &&
        zcl_command_reply_add_next(reply, "dev.fleet.job", input, "wait for this peer job")) return true;
    (void)json_push_kv_str(&reply->data, "next_unavailable",
                           "Use peer, peer_binary and job_id to wait; the typed follow-up exceeded its limit.");
    return true;
}

static bool fj_peer_valid(const char *peer, const char *slot);
static bool fj_start_valid(const char *cwd, const char *head, const char *task,
                           const char *group);
static bool fj_wait_valid(const char *id, int64_t timeout);

static bool fj_dispatch_valid(const char *peer, const char *slot, const char *op,
                              const char *cwd, const char *head, const char *task,
                              const char *group, const char *id, int64_t timeout,
                              bool no_cache)
{
    if (!*peer || !fj_peer_valid(peer, slot)) return false;
    if (!strcmp(op, "wait")) return !no_cache && fj_wait_valid(id, timeout);
    if (!strcmp(op, "cancel")) return !no_cache && fj_token(id, 64);
    return !strcmp(op, "start") && fj_start_valid(cwd, head, task, group) &&
           (!no_cache || !strcmp(task, "test"));
}

static bool fj_bind_receipt_meta(struct json_value *data, const struct fj_receipt *meta)
{
    if (!json_push_kv_str(data, "transport", meta->transport)) return false;
    if (*meta->task && (!json_push_kv_str(data, "task", meta->task) ||
                        (*meta->group && !json_push_kv_str(data, "group", meta->group)))) return false;
    return !*meta->bundle || json_push_kv_str(data, "bundle_sha256", meta->bundle);
}

static void fj_dispatch_reply(struct zcl_command_reply *reply, const char *output,
                              int rc, bool timed_out, const char *op,
                              const char *peer, const char *slot, const char *head,
                              const char *id, const struct fj_receipt *meta,
                              const struct json_value *placement)
{
    struct json_value root; json_init(&root);
    const char *start_json = strchr(output, '{');
    bool parsed = !timed_out && rc >= 0 && start_json && json_read(&root, start_json, strlen(start_json));
    if (parsed && fj_remote_refused(reply, &root)) { json_free(&root); return; }
    bool ok = parsed && rc == 0 && fj_remote_valid(&root, op, head, id, meta->bundle);
    if (ok) {
        json_free(&reply->data);
        ok = fj_peer_data(&reply->data, json_get(&root, "data"), peer, slot, placement) &&
             fj_bind_receipt_meta(&reply->data, meta) &&
             fj_peer_followup(reply, op, peer, slot, !strcmp(meta->transport, "tunnel"));
    }
    if (!ok)
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "PEER_OUTCOME_UNKNOWN", "peer", false, !strcmp(op, "start"),
            "peer outcome unknown; execution may have started; reconcile before retry", "dev.fleet.job");
    json_free(&root);
}

static void fj_remote(struct zcl_command_reply *reply, const char *peer,
                      const char *slot, const char *op, const char *cwd,
                      const char *head, const char *task, const char *group,
                      const char *id, int64_t timeout, bool no_cache,
                      const struct json_value *placement)
{
    /* SSH joins remote argv with spaces. Validate every variable word
     * before it can reach the remote login shell. */
    if (!fj_dispatch_valid(peer, slot, op, cwd, head, task, group, id,
                           timeout, no_cache)) {
        fj_fail(reply, "INVALID_INPUT", "invalid remote job arguments");
        return;
    }
    char a[32], b[1040], c[64], d[64], e[112], t[64], j[80];
    char output[65536] = {0};
    snprintf(a, sizeof a, "--operation=%s", op);
    const char *argv[20] = {"ssh", "-o", "BatchMode=yes", "-o",
                            "StrictHostKeyChecking=yes", "--", peer, slot,
                            "dev", "fleet", "job", a};
    size_t n = 12;
    if (!strcmp(op, "wait")) {
        snprintf(j, sizeof j, "--job_id=%s", id);
        snprintf(t, sizeof t, "--timeout_s=%lld", (long long)timeout);
        argv[n++] = j;
        argv[n++] = t;
    } else if (!strcmp(op, "cancel")) {
        snprintf(j, sizeof j, "--job_id=%s", id);
        argv[n++] = j;
    } else {
        snprintf(b, sizeof b, "--cwd=%s", cwd);
        snprintf(c, sizeof c, "--expected_head=%s", head);
        snprintf(d, sizeof d, "--task=%s", task);
        argv[n++] = b;
        argv[n++] = c;
        argv[n++] = d;
        if (*group) {
            snprintf(e, sizeof e, "--group=%s", group);
            argv[n++] = e;
        }
        if (no_cache) argv[n++] = "--no_cache=true";
    }
    argv[n++] = "--json";
    argv[n] = NULL;
    bool timed_out = false;
    int rc;
#if defined(ZCL_TESTING)
    if (fj_transport) rc = fj_transport(argv, output, sizeof output, 250000, &timed_out);
    else
#endif
        rc = zcl_spawn_capture_observed(argv, output, sizeof output, 250000, &timed_out);
    struct fj_receipt meta = {"ssh", "", "", ""};
    fj_dispatch_reply(reply, output, rc, timed_out, op, peer, slot, head,
                      id, &meta, placement);
}

static bool fj_start_valid(const char *cwd, const char *head, const char *task,
                           const char *group)
{
    if (!fj_path(cwd) || !fj_head(head)) return false;
    if (strcmp(task, "test") && !fj_make_goal(task)) return false;
    if (strcmp(task, "test")) return !*group;
    char full[ZCL_TEST_GROUP_FULL_MAX];
    return fj_token(group, 95) && zcl_test_group_resolve_exact(group, full);
}

static bool fj_tunnel_job_start_fields(struct json_value *req, const char *cwd,
                                       const char *head, const char *task,
                                       const char *group, const char *bundle,
                                       bool no_cache)
{
    if (!json_push_kv_str(req, "cwd", cwd) ||
        !json_push_kv_str(req, "expected_head", head) ||
        !json_push_kv_str(req, "task", task))
        return false;
    if (*group && !json_push_kv_str(req, "group", group)) return false;
    if (*bundle && !json_push_kv_str(req, "bundle_sha256", bundle)) return false;
    return !no_cache || json_push_kv_bool(req, "no_cache", true);
}

static bool fj_tunnel_job_req_json(char *out, size_t cap, const char *op,
                                   const char *cwd, const char *head,
                                   const char *task, const char *group,
                                   const char *bundle, const char *id,
                                   int64_t timeout, bool no_cache)
{
    struct json_value req;
    json_init(&req);
    json_set_object(&req);
    bool ok = json_push_kv_str(&req, "operation", op);
    if (ok && !strcmp(op, "start"))
        ok = fj_tunnel_job_start_fields(&req, cwd, head, task, group, bundle, no_cache);
    else if (ok && !strcmp(op, "wait"))
        ok = json_push_kv_str(&req, "job_id", id) &&
             json_push_kv_int(&req, "timeout_s", timeout);
    else if (ok && !strcmp(op, "cancel"))
        ok = json_push_kv_str(&req, "job_id", id);
    size_t n = ok ? json_write(&req, out, cap) : 0;
    json_free(&req);
    return n > 0 && n < cap;
}

static bool fj_tunnel_try_job_svc(struct zcl_command_reply *reply,
                                  const char *carrier, const char *route,
                                  const char *peer, const char *slot,
                                  const char *op, const char *cwd,
                                  const char *head, const char *task,
                                  const char *group, const char *bundle,
                                  const char *id, int64_t timeout,
                                  bool no_cache, const struct fj_receipt *meta,
                                  const struct json_value *placement)
{
    char job_key[PAIR_PATH_MAX], req_json[4096], output[65536] = {0};
    if (!zcl_fleet_job_tunnel_job_key(route, job_key, sizeof job_key) ||
        !zcl_fleet_job_tunnel_key_available(job_key))
        return false;
    bool timed_out = false;
    int rc;
    if (!strcmp(op, "wait")) {
        rc = zcl_fj_svc_tunnel_wait_rpc(carrier, route, job_key, id, timeout,
                                        output, sizeof output, &timed_out);
    } else {
        if (!fj_tunnel_job_req_json(req_json, sizeof req_json, op, cwd, head, task,
                                    group, bundle, id, timeout, no_cache)) {
            fj_fail(reply, "INVALID_INPUT", "the tunnel job request could not be serialized");
            return true;
        }
        rc = zcl_fj_svc_tunnel_rpc(carrier, route, job_key, req_json, output,
                                   sizeof output, 250000, &timed_out);
    }
    fj_dispatch_reply(reply, output, rc, timed_out, op, peer, slot, head,
                      id, meta, placement);
    return true;
}

/* The zero-SSH dispatch: prefers the dedicated typed job service (`job.key`)
 * over the paired PSK device-host tunnel when provisioned; otherwise falls back
 * to the legacy mesh terminal carrier (`terminal.key`). No ssh binary is ever
 * invoked, and the active pairing route is verified before any dispatch. */
static void fj_tunnel(struct zcl_command_reply *reply, const char *peer,
                      const char *slot, const char *op, const char *cwd,
                      const char *head, const char *task, const char *group,
                      const char *bundle, const char *id, int64_t timeout,
                      bool no_cache, const struct json_value *placement)
{
    struct fj_receipt meta = {"tunnel", task, group, bundle};
    char route[PAIR_PATH_MAX], key[PAIR_PATH_MAX];
    char carrier[1024], exec[2016];
    char a[PAIR_PATH_MAX + 16], b[PAIR_PATH_MAX + 16], c[80], d[2048];
    char output[65536] = {0};
    const char *argv[10];
    size_t n = 0;
    bool timed_out = false;
    int rc = -1;
    if (!fj_dispatch_valid(peer, slot, op, cwd, head, task, group, id,
                           timeout, no_cache)) {
        fj_fail(reply, "INVALID_INPUT", "invalid remote job arguments");
        return;
    }
    if (!zcl_fleet_job_tunnel_route(peer, route, sizeof route)) {
        fj_fail(reply, "TUNNEL_PEER_UNPAIRED",
                "no active pairing route names that peer; pair the machines first");
        return;
    }
    if (!zcl_fleet_job_tunnel_carrier(carrier, sizeof carrier)) {
        fj_fail(reply, "TUNNEL_CARRIER_UNAVAILABLE",
                "the local tunnel carrier or the peer route could not be resolved");
        return;
    }
#if defined(ZCL_TESTING)
    if (!fj_transport)
#endif
    if (fj_tunnel_try_job_svc(reply, carrier, route, peer, slot, op, cwd, head,
                              task, group, bundle, id, timeout, no_cache, &meta,
                              placement))
        return;
    if (!zcl_fleet_job_tunnel_exec(exec, sizeof exec, slot, op, cwd, head, task,
                                   group, bundle, id, timeout, no_cache)) {
        fj_fail(reply, "INVALID_INPUT", "the tunnel job request exceeds the carrier budget");
        return;
    }
    if (!zcl_fleet_job_tunnel_key(route, key, sizeof key)) {
        fj_fail(reply, "TUNNEL_CARRIER_UNAVAILABLE",
                "the local tunnel carrier or the peer route could not be resolved");
        return;
    }
    snprintf(a, sizeof a, "--key_file=%s", key);
    snprintf(b, sizeof b, "--route_input=%s", route);
    snprintf(c, sizeof c, "--name=%s", peer);
    snprintf(d, sizeof d, "--exec=%s", exec);
    argv[n++] = carrier; argv[n++] = "ops"; argv[n++] = "mesh"; argv[n++] = "terminal";
    argv[n++] = "connect"; argv[n++] = a; argv[n++] = b; argv[n++] = c; argv[n++] = d;
    argv[n] = NULL;
#if defined(ZCL_TESTING)
    if (fj_transport) rc = fj_transport(argv, output, sizeof output, 250000, &timed_out);
    else
#endif
    {
        if (!zcl_fleet_job_tunnel_key_available(key)) {
            fj_fail(reply, "TUNNEL_KEY_UNAVAILABLE",
                    "the peer's terminal key is missing beside its route file");
            return;
        }
        rc = zcl_spawn_capture_observed(argv, output, sizeof output, 250000, &timed_out);
    }
    fj_dispatch_reply(reply, output, rc, timed_out, op, peer, slot, head,
                      id, &meta, placement);
}

static bool fj_host_alnum(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

static bool fj_host_valid(const char *peer)
{
    if (strlen(peer) > 64) return false;
    const char *label = peer;
    for (const char *p = peer;; p++) {
        if (*p == '.' || *p == '\0') {
            if (p == label || p - label > 63 ||
                !fj_host_alnum(*label) || !fj_host_alnum(p[-1])) return false;
            if (!*p) return true;
            label = p + 1;
        } else if (!fj_host_alnum(*p) && *p != '-') {
            return false;
        }
    }
}

/* A remote executable and alias are data, never shell syntax. */
static bool fj_peer_valid(const char *peer, const char *slot)
{
    if (!*peer) return true;
    const char *leaf = strrchr(slot, '/');
    return fj_host_valid(peer) && fj_path(slot) && leaf && !strcmp(leaf + 1, "z23-dev");
}

static bool fj_wait_valid(const char *id, int64_t timeout)
{
    return fj_token(id, 64) && timeout >= 1 && timeout <= 230;
}

/* ── place: deterministic fastest-peer placement (read-only) ──────────
 * Ranks caller-supplied candidates or live roster vitals and names the
 * machine expected to finish a development workload soonest. Nothing is
 * spawned and nothing is mutated. */

enum { FJ_PLACE_MAX = 16, FJ_PLACE_MEM_FLOOR_MIB = 512,
       FJ_PLACE_RTT_PENALTY_MAX = 500, FJ_PLACE_SPARE_ABS_MAX = 1000000,
       FJ_PLACE_JOBS_MAX = 1000000, FJ_PLACE_MEM_MAX_MIB = 1000000000,
       FJ_PLACE_RTT_MAX_MS = 3600000 };

struct fj_row {
    char peer[65];
    char target[65];
    char slot[1024];
    const char *dispatch_error;
    const char *capacity_error;
    char arch[64];
    int64_t spare;
    int64_t queued;
    int64_t running;
    int64_t mem_mib; /* INT64_MIN when the row did not report memory */
    int64_t rtt_ms;
    int64_t gpu_count;
    int64_t gpu_available;
    int64_t gpu_vram_mb;
    int64_t score;
    size_t index;
    bool reachable;
    bool is_local;
    bool no_route;
    bool eligible;
    bool has_gpu_count;
    bool has_gpu_available;
    bool has_gpu_vram;
    const char *exclude;
};

/* One row string field: NULL when absent or empty, a wrong type is
 * malformed. The caller pre-sets *ok and checks it after the call. */
static const char *fj_row_str(const struct json_value *row, const char *key,
                              bool *ok)
{
    const struct json_value *v = json_get(row, key);
    if (!v || v->type == JSON_NULL) return NULL;
    if (v->type != JSON_STR) { *ok = false; return NULL; }
    const char *s = json_get_str(v);
    return s[0] ? s : NULL;
}

/* The machine name: "peer" or "label"; two conflicting names are malformed. */
static bool fj_place_name(const struct json_value *row, char *peer, size_t cap)
{
    bool ok = true;
    const char *a = fj_row_str(row, "peer", &ok);
    const char *b = fj_row_str(row, "label", &ok);
    const char *name = a ? a : b;
    if (!ok || (a && b && strcmp(a, b) != 0)) return false;
    if (!name || !fj_token(name, 64) || strlen(name) >= cap) return false;
    (void)snprintf(peer, cap, "%s", name);
    return true;
}

/* The remote executable: "peer_binary" or "slot"; conflicts are malformed. */
static bool fj_place_slot(const struct json_value *row, char *slot, size_t cap)
{
    bool ok = true;
    const char *a = fj_row_str(row, "peer_binary", &ok);
    const char *b = fj_row_str(row, "slot", &ok);
    const char *path = a ? a : b;
    if (!ok || (a && b && strcmp(a, b) != 0)) return false;
    if (!path) return true;
    if (!fj_path(path) || strlen(path) >= cap) return false;
    (void)snprintf(slot, cap, "%s", path);
    return true;
}

static const char *fj_dispatch_route(const struct json_value *row, struct fj_row *m,
                                     const char *fallback)
{
    const struct json_value *alias = json_get(row, "host_alias");
    const char *target = alias ? json_get_str(alias) : m->peer;
    const char *slot = m->slot[0] ? m->slot : fallback;
    if (!*slot) return "no_dispatch_slot";
    if (!target || !*target || !fj_peer_valid(target, slot))
        return "invalid_dispatch_route";
    snprintf(m->target, sizeof m->target, "%s", target);
    if (!m->slot[0]) snprintf(m->slot, sizeof m->slot, "%s", slot);
    return NULL;
}

static bool fj_place_arch(const struct json_value *row, char *arch, size_t cap)
{
    bool ok = true;
    const char *s = fj_row_str(row, "arch", &ok);
    if (!ok || !s) return ok;
    if (strlen(s) >= cap) return false;
    (void)snprintf(arch, cap, "%s", s);
    return true;
}

/* An optional measured integer: null means the row did not measure it. */
static bool fj_place_int(const struct json_value *row, const char *key,
                         int64_t lo, int64_t hi, int64_t *out)
{
    const struct json_value *v = json_get(row, key);
    if (!v || v->type == JSON_NULL) return true;
    if (v->type != JSON_INT) return false;
    int64_t n = json_get_int(v);
    if (n < lo || n > hi) return false;
    *out = n;
    return true;
}

static bool fj_place_bool(const struct json_value *row, const char *key,
                          bool *out)
{
    const struct json_value *v = json_get(row, key);
    if (!v || v->type == JSON_NULL) return true;
    if (v->type != JSON_BOOL) return false;
    *out = json_get_bool(v);
    return true;
}

/* A real fleet.vitals.table no-route row: either the explicit
 * "no_route":true flag or "source":"no_route" (its reachable is false).
 * Either form excludes the row from placement. */
static bool fj_place_no_route(const struct json_value *row, bool *out)
{
    if (!fj_place_bool(row, "no_route", out)) return false;
    const struct json_value *v = json_get(row, "source");
    if (!v || v->type == JSON_NULL) return true;
    if (v->type != JSON_STR) return false;
    if (strcmp(json_get_str(v), "no_route") == 0) *out = true;
    return true;
}

/* fleet.vitals.table emits both spare and rank as explicit nulls when it
 * cannot rank a reachable machine. Keep malformed raw candidates distinct. */
static bool fj_unranked_table_row(const struct json_value *row)
{
    const char *source = fj_str(row, "source");
    const char *label = fj_str(row, "label");
    const struct json_value *host = json_get(row, "host");
    const struct json_value *spare = json_get(row, "spare_cores_centi");
    const struct json_value *rank = json_get(row, "spare_rank");
    return (!strcmp(source, "live") || !strcmp(source, "local")) &&
           !json_get(row, "peer") && label[0] && strlen(label) <= 16 &&
           !label[strspn(label, "abcdefghijklmnopqrstuvwxyz0123456789-")] &&
           host && host->type == JSON_STR && spare && spare->type == JSON_NULL &&
           rank && rank->type == JSON_NULL;
}

static const char *fj_unranked_reason(const struct json_value *row)
{
    int64_t age = -1, cpus = -1, load = -1;
    const int64_t max = INT64_C(999999999999999); /* fleet.vitals.table vt_field */
    if (!fj_unranked_table_row(row) || !json_get(row, "cpus") ||
        !json_get(row, "load1_centi") ||
        !fj_place_int(row, "age_s", 0, max, &age) || age < 0 ||
        !fj_place_int(row, "cpus", 0, max, &cpus) ||
        !fj_place_int(row, "load1_centi", 0, max, &load))
        return NULL;
    if (age > 0) return "stale";
    if (cpus <= 0 || load < 0) return "capacity_unknown";
    return NULL; /* live CPU and load readings would have supplied spare */
}

static bool fj_place_spare(const struct json_value *row, struct fj_row *m)
{
    if (!fj_place_int(row, "spare_cores_centi", -FJ_PLACE_SPARE_ABS_MAX,
                     FJ_PLACE_SPARE_ABS_MAX, &m->spare))
        return false;
    if (m->spare != INT64_MIN) return true;
    if (m->reachable && !m->no_route) {
        m->capacity_error = fj_unranked_reason(row);
        return m->capacity_error != NULL;
    }
    m->spare = 0;
    return true;
}

static bool fj_place_gpu(const struct json_value *row, struct fj_row *m)
{
    const struct json_value *count = json_get(row, "gpu_count");
    const struct json_value *available = json_get(row, "gpu_available");
    const struct json_value *vram = json_get(row, "gpu_vram_mb");
    m->has_gpu_count = count && count->type != JSON_NULL;
    m->has_gpu_available = available && available->type != JSON_NULL;
    m->has_gpu_vram = vram && vram->type != JSON_NULL;
    if (available && available->type != JSON_NULL && available->type != JSON_BOOL)
        return false;
    bool gpu_available = available && available->type == JSON_BOOL && json_get_bool(available);
    m->gpu_available = gpu_available ? 1 : 0;
    if (!fj_place_int(row, "gpu_count", 0, 256, &m->gpu_count) ||
        !fj_place_int(row, "gpu_vram_mb", 0, 16777216, &m->gpu_vram_mb))
        return false;
    if (gpu_available != (m->gpu_count > 0) ||
        (m->gpu_vram_mb > 0 && m->gpu_count == 0))
        return false;
    return true;
}

static bool fj_place_route(const struct json_value *row, struct fj_row *m,
                           const char *fallback)
{
    if (m->is_local) return true;
    bool slot_ok = fj_place_slot(row, m->slot, sizeof m->slot);
    if (!fallback) return slot_ok;
    m->dispatch_error = slot_ok ? fj_dispatch_route(row, m, fallback) : "invalid_dispatch_route";
    return true;
}

/* One candidate row, validated strictly into a fixed shape. Unknown row
 * fields (the rest of a fleet.vitals.table row) are ignored. */
static bool fj_place_row(const struct json_value *row, struct fj_row *m,
                         bool is_local, const char *fallback)
{
    const struct json_value *reach = json_get(row, "reachable");
    if (row->type != JSON_OBJ || !reach || reach->type != JSON_BOOL) return false;
    memset(m, 0, sizeof *m);
    m->is_local = is_local;
    m->spare = INT64_MIN;
    m->mem_mib = INT64_MIN;
    if (!fj_place_no_route(row, &m->no_route)) return false;
    m->reachable = json_get_bool(reach);
    if (!fj_place_spare(row, m)) return false;
    if (!fj_place_name(row, m->peer, sizeof m->peer)) return false;
    if (!fj_place_route(row, m, fallback)) return false;
    if (!fj_place_arch(row, m->arch, sizeof m->arch) || !fj_place_gpu(row, m)) return false;
    return fj_place_int(row, "jobs_running", 0, FJ_PLACE_JOBS_MAX, &m->running) &&
           fj_place_int(row, "jobs_queued", 0, FJ_PLACE_JOBS_MAX, &m->queued) &&
           fj_place_int(row, "mem_avail_mib", -1, FJ_PLACE_MEM_MAX_MIB, &m->mem_mib) &&
           fj_place_int(row, "rtt_ms", 0, FJ_PLACE_RTT_MAX_MS, &m->rtt_ms);
}

/* The candidates input: a JSON array, or JSON text holding one. */
static bool fj_place_parse(const struct json_value *cand, struct fj_row *m,
                           size_t *count, bool roster, bool include_local, const char *fallback)
{
    struct json_value text;
    json_init(&text);
    const struct json_value *arr = cand;
    if (cand && cand->type == JSON_STR) {
        const char *raw = json_get_str(cand);
        if (!json_read(&text, raw, strlen(raw))) return false;
        arr = &text;
    }
    if (!arr || arr->type != JSON_ARR || (!roster && !arr->num_children) ||
        arr->num_children > FJ_PLACE_MAX) {
        json_free(&text);
        return false;
    }
    bool ok = true;
    size_t n = 0;
    for (size_t i = 0; ok && i < arr->num_children; i++) {
        const struct json_value *row = json_at(arr, i);
        bool is_local = roster && !strcmp(fj_str(row, "source"), "local");
        if (is_local && !include_local) continue;
        ok = fj_place_row(row, &m[n++], is_local, fallback);
    }
    json_free(&text);
    if (ok) *count = n;
    return ok;
}

/* The integer score: spare centi-cores minus one core per queued job
 * minus a bounded latency penalty. Reproducible integer arithmetic. */
static void fj_place_score(struct fj_row *m)
{
    int64_t base = m->spare > 0 ? m->spare : 0;
    int64_t queue = m->queued > 0 ? m->queued * 100 : 0;
    int64_t latency = m->rtt_ms > 0 ? m->rtt_ms / 5 : 0;
    if (latency > FJ_PLACE_RTT_PENALTY_MAX) latency = FJ_PLACE_RTT_PENALTY_MAX;
    m->score = base - queue - latency;
}

/* Eligibility under the owner-authorized peer policies, with the exact
 * exclusion reason carried per row. no_route is named before
 * unreachable: a real fleet.vitals.table no-route row carries both
 * source "no_route" and reachable false, and no_route is the honest
 * reason. */
static void fj_place_filter(struct fj_row *m, const char *required_arch,
                            bool require_gpu, int64_t min_vram_mb)
{
    if (m->no_route) m->exclude = "no_route";
    else if (!m->reachable) m->exclude = "unreachable";
    else if (m->capacity_error) m->exclude = m->capacity_error;
    else if (*required_arch && strcmp(m->arch, required_arch))
        m->exclude = "arch_mismatch";
    else if (m->mem_mib >= 0 && m->mem_mib < FJ_PLACE_MEM_FLOOR_MIB)
        m->exclude = "insufficient_memory";
    else if (m->dispatch_error) m->exclude = m->dispatch_error;
    else if ((require_gpu || min_vram_mb > 0) &&
             (m->gpu_available == 0 || m->gpu_count == 0)) m->exclude = "no_gpu";
    else if (min_vram_mb > 0 && m->gpu_vram_mb < min_vram_mb)
        m->exclude = "insufficient_vram";
    else m->eligible = true;
}

/* Best-first order: score, then spare cores, queue depth, rtt, input
 * order. Deterministic on every platform: no floats, no clock. */
static bool fj_place_before(const struct fj_row *a, const struct fj_row *b)
{
    if (a->score != b->score) return a->score > b->score;
    if (a->spare != b->spare) return a->spare > b->spare;
    if (a->queued != b->queued) return a->queued < b->queued;
    if (a->rtt_ms != b->rtt_ms) return a->rtt_ms < b->rtt_ms;
    return a->index < b->index;
}

/* Eligible rows best-first, then excluded rows in input order; returns
 * the eligible count. */
static size_t fj_place_order(const struct fj_row *m, size_t count,
                             size_t *order)
{
    size_t n = 0, eligible;
    for (size_t i = 0; i < count; i++)
        if (m[i].eligible) order[n++] = i;
    eligible = n;
    for (size_t i = 0; i < count; i++)
        if (!m[i].eligible) order[n++] = i;
    for (size_t i = 1; i < eligible; i++) {
        size_t key = order[i], j = i;
        while (j > 0 && fj_place_before(&m[key], &m[order[j - 1]])) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = key;
    }
    return eligible;
}

static bool fj_place_gpu_summary(struct json_value *row, const struct fj_row *m,
                                 bool constrained)
{
    if (!constrained && !m->has_gpu_count && !m->has_gpu_available && !m->has_gpu_vram)
        return true;
    return json_push_kv_int(row, "gpu_count", m->gpu_count) &&
           json_push_kv_bool(row, "gpu_available", m->gpu_available != 0) &&
           json_push_kv_int(row, "gpu_vram_mb", m->gpu_vram_mb);
}

static bool fj_place_rank_row(struct json_value *arr, const struct fj_row *m,
                              bool constrained)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "peer", m->peer) &&
              json_push_kv_bool(&row, "eligible", m->eligible) &&
              json_push_kv_int_or_null(&row, "spare_cores_centi",
                                       m->spare != INT64_MIN, m->spare) &&
              json_push_kv_int(&row, "jobs_queued", m->queued) &&
              json_push_kv_int(&row, "rtt_ms", m->rtt_ms) &&
              fj_place_gpu_summary(&row, m, constrained);
    if (ok && m->arch[0]) ok = json_push_kv_str(&row, "arch", m->arch);
    if (ok && m->eligible) ok = json_push_kv_int(&row, "score", m->score);
    if (ok && !m->eligible) ok = json_push_kv_str(&row, "exclude_reason", m->exclude);
    if (ok) ok = json_push_back(arr, &row);
    json_free(&row);
    return ok;
}

static void fj_place_reason(char reason[160], const struct fj_row *m)
{
    (void)snprintf(reason, 160,
        "score %lld: %lld spare centi-cores, %lld queued, %lld ms rtt",
        (long long)m->score, (long long)m->spare, (long long)m->queued,
        (long long)m->rtt_ms);
}

static bool fj_place_selected(struct zcl_command_reply *reply, const struct fj_row *m,
                              bool constrained)
{
    char reason[160];
    fj_place_reason(reason, m);
    struct json_value sel;
    json_init(&sel);
    json_set_object(&sel);
    bool ok = json_push_kv_str(&sel, "peer", m->peer) &&
              json_push_kv_str(&sel, "peer_binary", m->slot) &&
              json_push_kv_int(&sel, "score", m->score) &&
              json_push_kv_int(&sel, "spare_cores_centi", m->spare) &&
              json_push_kv_int(&sel, "jobs_queued", m->queued) &&
              json_push_kv_int(&sel, "rtt_ms", m->rtt_ms) &&
              fj_place_gpu_summary(&sel, m, constrained) &&
              json_push_kv_str(&sel, "reason", reason);
    if (ok && m->arch[0]) ok = json_push_kv_str(&sel, "arch", m->arch);
    if (ok) ok = json_push_kv(&reply->data, "selected", &sel);
    json_free(&sel);
    return ok;
}

/* The whole reply: counts, the full best-first ranking, the selected
 * machine, and the no-eligible answer. */
static bool fj_place_reply(struct zcl_command_reply *reply,
                           const struct fj_row *m, size_t count,
                           const size_t *order, size_t eligible, bool constrained)
{
    struct json_value ranking, null;
    json_init(&ranking);
    json_set_array(&ranking);
    json_init(&null);
    json_set_null(&null);
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++)
        ok = fj_place_rank_row(&ranking, &m[order[i]], constrained);
    ok = ok && json_push_kv_int(&reply->data, "candidate_count", (int64_t)count) &&
         json_push_kv_int(&reply->data, "eligible_count", (int64_t)eligible) &&
         json_push_kv(&reply->data, "ranking", &ranking);
    if (ok && eligible) ok = fj_place_selected(reply, &m[order[0]], constrained);
    if (ok && !eligible)
        ok = json_push_kv(&reply->data, "selected", &null) &&
             json_push_kv_str(&reply->data, "advice", "no eligible peer available");
    json_free(&null);
    json_free(&ranking);
    return ok;
}

/* place reads only placement keys; start and wait keys are refused. */
static bool fj_place_keys_clean(const struct json_value *input,
                                struct zcl_command_reply *reply)
{
    static const char *const rejected[] = {
        "peer", "peer_binary", "cwd", "expected_head",
        "task", "group", "job_id", "timeout_s"
    };
    for (size_t i = 0; i < sizeof rejected / sizeof rejected[0]; i++) {
        if (json_get(input, rejected[i])) {
            fj_fail(reply, "INVALID_INPUT",
                    "place takes only placement constraint keys");
            return false;
        }
    }
    return true;
}

struct fj_placement {
    struct fj_row rows[FJ_PLACE_MAX];
    size_t count, eligible, order[FJ_PLACE_MAX];
};

static bool fj_gpu_constrained(const struct json_value *input)
{
    const struct json_value *require = json_get(input, "require_gpu");
    const struct json_value *vram = json_get(input, "min_vram_mb");
    return (require && json_get_bool(require)) || (vram && json_get_int(vram) > 0);
}

static bool fj_evaluate(const struct json_value *input, const struct json_value *candidates,
                        bool roster, const char *fallback, struct fj_placement *p,
                        struct zcl_command_reply *reply)
{
    bool include_local = json_get_bool(json_get(input, "include_local"));
    if (!fj_place_parse(candidates, p->rows, &p->count, roster, include_local, fallback)) {
        fj_fail(reply, roster ? "VITALS_UNAVAILABLE" : "INVALID_CANDIDATES",
                roster ? "roster vitals did not return valid machine rows" :
                "candidates must be a JSON array (or JSON text of one) of 1..16 machine rows "
                "with peer or label and reachable. Provide spare_cores_centi on reachable, "
                "routed rows or supply complete unranked fleet.vitals.table rows.");
        return false;
    }
    const char *arch = fj_str(input, "required_arch");
    const struct json_value *require = json_get(input, "require_gpu");
    const struct json_value *vram = json_get(input, "min_vram_mb");
    bool require_gpu = require && json_get_bool(require);
    int64_t min_vram_mb = vram ? json_get_int(vram) : 0;
    for (size_t i = 0; i < p->count; i++) {
        p->rows[i].index = i;
        fj_place_score(&p->rows[i]);
        fj_place_filter(&p->rows[i], arch, require_gpu, min_vram_mb);
    }
    p->eligible = fj_place_order(p->rows, p->count, p->order);
    return true;
}

static bool fj_roster_candidates(const struct json_value *input)
{
    const struct json_value *candidates = json_get(input, "candidates");
    return candidates && candidates->type == JSON_STR &&
           !strcmp(json_get_str(candidates), "roster");
}

static bool fj_auto_evaluate(const struct zcl_command_request *request, const char *fallback,
                             struct fj_placement *p, struct zcl_command_reply *reply);

static void fj_place(const struct zcl_command_request *request,
                     struct zcl_command_reply *reply)
{
    if (!fj_place_keys_clean(request->input, reply)) return;
    struct fj_placement p = {0};
    bool roster = fj_roster_candidates(request->input);
    bool evaluated = roster ? fj_auto_evaluate(request, NULL, &p, reply) :
        fj_evaluate(request->input, json_get(request->input, "candidates"), false, NULL, &p, reply);
    if (!evaluated) return;
    bool constrained = fj_gpu_constrained(request->input);
    if (!fj_place_reply(reply, p.rows, p.count, p.order, p.eligible, constrained) ||
        (roster && !json_push_kv_str(&reply->data, "candidates_source", "roster"))) {
        fj_fail(reply, "PLACE_REPLY_FAILED", "could not build the placement reply");
        return;
    }
    if (constrained && !p.eligible) {
        fj_fail(reply, "NO_ELIGIBLE_PEER", "no eligible peer available");
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

static bool fj_auto_evaluate(const struct zcl_command_request *request, const char *fallback,
                             struct fj_placement *p, struct zcl_command_reply *reply)
{
    const struct json_value *candidates = json_get(request->input, "candidates");
    if (candidates && !fj_roster_candidates(request->input))
        return fj_evaluate(request->input, candidates, false, fallback, p, reply);

    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), "fleet.vitals.table", NULL);
    struct json_value input = {0};
    json_set_object(&input);
    if (!spec || !spec->handler || !json_push_kv_str(&input, "machines", "roster")) {
        json_free(&input);
        fj_fail(reply, "VITALS_UNAVAILABLE", "could not prepare roster vitals request");
        return false;
    }
    struct zcl_command_reply vitals;
    struct zcl_command_request probe = *request;
    probe.input = &input;
    probe.spec = spec;
    probe.invoked_name = spec->path;
    spec->handler(&probe, &vitals);
    bool ok = vitals.status == ZCL_COMMAND_STATUS_PASSED;
    if (ok)
        ok = fj_evaluate(request->input, json_get(&vitals.data, "rows"), true, fallback, p, reply);
    else
        fj_fail(reply, "VITALS_UNAVAILABLE", "could not read roster vitals");
    zcl_command_reply_free(&vitals);
    json_free(&input);
    return ok;
}

static bool fj_auto_summary(struct json_value *summary, const struct fj_placement *p,
                            const struct fj_row *m, bool constrained)
{
    char reason[160];
    fj_place_reason(reason, m);
    json_set_object(summary);
    bool ok = json_push_kv_bool(summary, "auto_selected", true) &&
              json_push_kv_str(summary, "selected_peer", m->peer) &&
              json_push_kv_int(summary, "score", m->score) &&
              json_push_kv_str(summary, "reason", reason) &&
              fj_place_gpu_summary(summary, m, constrained) &&
              json_push_kv_int(summary, "eligible_count", (int64_t)p->eligible) &&
              json_push_kv_int(summary, "considered_count", (int64_t)p->count);
    if (ok && m->arch[0]) ok = json_push_kv_str(summary, "arch", m->arch);
    return ok;
}

static void fj_auto_start(const struct zcl_command_request *request,
                          struct zcl_command_reply *reply, const char *slot,
                          const char *cwd, const char *head, const char *task,
                          const char *group, bool no_cache)
{
    struct fj_placement p = {0};
    if (!fj_auto_evaluate(request, slot, &p, reply)) return;
    bool constrained = fj_gpu_constrained(request->input);
    if (!p.eligible) {
        bool ok = fj_place_reply(reply, p.rows, p.count, p.order, 0, constrained);
        fj_fail(reply, ok ? "NO_ELIGIBLE_PEER" : "PLACE_REPLY_FAILED",
                ok ? "no eligible peer available" : "could not build the placement reply");
        return;
    }
    const struct fj_row *m = &p.rows[p.order[0]];
    struct json_value summary = {0};
    if (!fj_auto_summary(&summary, &p, m, constrained)) {
        fj_fail(reply, "PLACE_REPLY_FAILED", "could not build the placement summary");
    } else if (m->is_local) {
        fj_local_start(request, reply, cwd, head, task, group, no_cache);
        if (reply->status == ZCL_COMMAND_STATUS_PASSED &&
            !json_push_kv(&reply->data, "placement", &summary))
            zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                                   "PLACE_REPLY_FAILED", "start", true, false,
                                   "job started but placement summary could not be attached", "dev.fleet.job");
    } else {
        if (fj_wants_tunnel(request->input))
            fj_tunnel(reply, m->target, m->slot, "start", cwd, head, task, group,
                      fj_str(request->input, "bundle_sha256"), "", 60, no_cache, &summary);
        else
            fj_remote(reply, m->target, m->slot, "start", cwd, head, task, group, "", 60, no_cache, &summary);
    }
    json_free(&summary);
}

/* Optional fields must not silently become absent when malformed. */
static bool fj_input_shape(const struct json_value *input)
{
    static const char *const strings[] = {
        "operation", "peer", "peer_binary", "cwd", "expected_head", "task",
        "group", "job_id", "required_arch", "transport", "bundle_sha256"
    };
    if (!input || input->type != JSON_OBJ) return false;
    for (size_t i = 0; i < sizeof strings / sizeof strings[0]; i++) {
        const struct json_value *v = json_get(input, strings[i]);
        if (v && (v->type != JSON_STR || !json_get_str(v)[0])) return false;
    }
    const struct json_value *cache = json_get(input, "no_cache");
    if (cache && cache->type != JSON_BOOL) return false;
    const struct json_value *include_local = json_get(input, "include_local");
    if (include_local && include_local->type != JSON_BOOL) return false;
    const struct json_value *timeout = json_get(input, "timeout_s");
    if (timeout && timeout->type != JSON_INT) return false;
    return !json_get(input, "peer_binary") || json_get(input, "peer");
}

static bool fj_gpu_input_valid(const struct json_value *input)
{
    const struct json_value *require = json_get(input, "require_gpu");
    const struct json_value *vram = json_get(input, "min_vram_mb");
    if (require && require->type != JSON_BOOL) return false;
    if (vram && (vram->type != JSON_INT || json_get_int(vram) < 0 ||
                 json_get_int(vram) > 1048576)) return false;
    return true;
}

static bool fj_placement_keys_valid(const struct json_value *input, const char *op,
                                    bool automatic, struct zcl_command_reply *reply)
{
    static const char *const keys[] = {
        "candidates", "required_arch", "require_gpu", "min_vram_mb", "include_local"
    };
    if (!strcmp(op, "place") || automatic) return true;
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
        if (json_get(input, keys[i])) {
            fj_fail(reply, "INVALID_INPUT", "placement constraints are only valid when placing");
            return false;
        }
    }
    return true;
}

static bool fj_operation_valid(const struct json_value *input, const char *op,
                               const char *task, bool automatic, struct zcl_command_reply *reply)
{
    if (!fj_gpu_input_valid(input)) {
        fj_fail(reply, "INVALID_INPUT", "invalid GPU placement constraint"); return false;
    }
    if (!fj_placement_keys_valid(input, op, automatic, reply)) return false;
    if (json_get(input, "no_cache") && (strcmp(op, "start") || strcmp(task, "test"))) {
        fj_fail(reply, "INVALID_INPUT", "no_cache is only valid when starting a test"); return false;
    }
    if (strcmp(op, "start") && strcmp(op, "wait") && strcmp(op, "cancel") &&
        strcmp(op, "place")) {
        fj_fail(reply, "INVALID_INPUT", "operation must be start, wait, cancel or place"); return false;
    }
    return true;
}

static void fj_start(const struct zcl_command_request *request, struct zcl_command_reply *reply,
                     const char *peer, const char *slot, const char *task, bool automatic)
{
    const struct json_value *in = request->input;
    const char *cwd = fj_str(in, "cwd"), *head = fj_str(in, "expected_head"), *group = fj_str(in, "group");
    bool no_cache = json_get_bool(json_get(in, "no_cache"));
    if (!fj_start_valid(cwd, head, task, group)) {
        fj_fail(reply, "INVALID_INPUT", "invalid workspace, head, task or test group");
        return;
    }
    if (automatic) fj_auto_start(request, reply, slot, cwd, head, task, group, no_cache);
    else if (*peer) {
        if (fj_wants_tunnel(request->input))
            fj_tunnel(reply, peer, slot, "start", cwd, head, task, group,
                      fj_str(request->input, "bundle_sha256"), "", 60, no_cache, NULL);
        else fj_remote(reply, peer, slot, "start", cwd, head, task, group, "", 60, no_cache, NULL);
    }
    else fj_local_start(request, reply, cwd, head, task, group, no_cache);
}

static void fj_handle_wait(const struct zcl_command_request *request,
                           struct zcl_command_reply *reply, const char *peer,
                           const char *slot, bool tunnel)
{
    const char *id = fj_str(request->input, "job_id");
    const struct json_value *tv = json_get(request->input, "timeout_s");
    int64_t timeout = tv ? json_get_int(tv) : 60;
    if (!fj_wait_valid(id, timeout)) { fj_fail(reply, "INVALID_INPUT", "invalid job id or timeout"); return; }
    if (!*peer) { fj_local_wait(request, reply, id, timeout); return; }
    if (tunnel) fj_tunnel(reply, peer, slot, "wait", "", "", "", "", "", id, timeout, false, NULL);
    else fj_remote(reply, peer, slot, "wait", "", "", "", "", id, timeout, false, NULL);
}

/* A typed cancel rides the local dev.loop.job.cancel contract; a remote
 * one is dispatched over ssh or transport=tunnel. */
static void fj_local_cancel(const struct zcl_command_request *request,
                            struct zcl_command_reply *reply, const char *id)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    if (!json_push_kv_str(&input, "job_id", id)) {
        json_free(&input);
        fj_fail(reply, "JOB_INPUT_FAILED", "could not construct cancel");
        return;
    }
    fj_job_invoke(request, &input, reply, "dev.loop.job.cancel",
                  zcl_native_handle_dev_loop_job_cancel);
    json_free(&input);
}

static void fj_handle_cancel(const struct zcl_command_request *request,
                             struct zcl_command_reply *reply, const char *peer,
                             const char *slot, bool tunnel)
{
    const char *id = fj_str(request->input, "job_id");
    if (!fj_token(id, 64)) { fj_fail(reply, "INVALID_INPUT", "invalid job id"); return; }
    if (!*peer) {
        if (tunnel) {
            fj_fail(reply, "INVALID_INPUT", "transport=tunnel requires a peer");
            return;
        }
        fj_local_cancel(request, reply, id);
        return;
    }
    if (tunnel) fj_tunnel(reply, peer, slot, "cancel", "", "", "", "", "", id, 60, false, NULL);
    else fj_remote(reply, peer, slot, "cancel", "", "", "", "", id, 60, false, NULL);
}

void zcl_native_handle_dev_fleet_job(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    if (!reply) return;
    if (!request || !fj_input_shape(request->input)) { fj_fail(reply, "INVALID_INPUT", "invalid input field shape"); return; }
    const struct json_value *in = request->input;
    const char *op = fj_str(in, "operation"), *peer = fj_str(in, "peer"), *slot = fj_str(in, "peer_binary"), *task = fj_str(in, "task");
    bool automatic = !strcmp(op, "start") && !strcmp(peer, "auto"), tunnel = false;
    if (!fj_transport_mode(in, &tunnel, reply)) return;
    if (tunnel && !strcmp(op, "place")) { fj_fail(reply, "INVALID_INPUT", "transport is only valid when dispatching a job"); return; }
    if (!fj_operation_valid(in, op, task, automatic, reply) || !fj_bundle_input(in, op, peer, automatic, tunnel, reply)) return;
    if (!strcmp(op, "place")) { fj_place(request, reply); return; }
    if (!automatic && !fj_peer_valid(peer, slot)) { fj_fail(reply, "INVALID_INPUT", "invalid peer or executable path"); return; }
    if (!strcmp(op, "wait")) { fj_handle_wait(request, reply, peer, slot, tunnel); return; }
    if (!strcmp(op, "cancel")) { fj_handle_cancel(request, reply, peer, slot, tunnel); return; }
    fj_start(request, reply, peer, slot, task, automatic);
}
