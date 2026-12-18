/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * The only lib/net-to-swarm adapter; see config/boot_zcode_swarm.h. */
#include "config/flysync_island.h"
#include "config/state_offer_service.h"
#include "config/state_offer_peer.h"
#include "config/boot_plugin_fetch.h"
#include "config/boot_zcode_swarm.h"
#include "config/boot_zcode_reviewer.h"
#include "config/boot_zcode_swarm_membership.h"
#include "config/boot_zcode_swarm_receipt.h"
#include "config/boot_zcode_dht.h"
#include "config/boot_internal.h"
#include "config/boot_fleet_board.h"
#include "config/boot_mesh_buffer_budget.h"
#include "config/boot_mesh_status.h"
#include "config/boot_mesh_drop.h"
#include "config/boot_mesh_game.h"
#include "config/boot_mesh_terminal.h"
#include "config/boot_fleet_ledger.h"
#include "config/mesh_stream.h"
#include "config/mesh_tunnel.h"
#include "config/mesh_vpn.h"
#include "config/runtime.h"
#include "config/boot_zcode_async_proof.h"
#include "config/boot_zcode_work_perf.h"
#include "config/boot_zcode_work_progress.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "codec/cursor.h"
#include "vcs/package_reward.h"
#include "vcs/package_service.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm_node.h"
#include "vcs/build_action.h"
#include "vcs/build_artifact_manifest.h"
#include "vcs/zcode_action_input.h"
#include "vcs/zcode_work_node.h"
#include "vcs/zcode_work_context.h"
#include "vcs/zcode_work_review_output.h"
#include "vcs/vcs_object.h"
#include "vcs/vcs.h"
#include "vcs/zcode_write_scope.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "event/event.h"
#include "net/fast_sync.h"
#include "net/net.h"
#include "net/peer_identity.h"
#include "net/peer_scoring.h"
#include "net/v2_identity.h"
#include "support/log_throttle.h"
#include "platform/time_compat.h"
#include "platform/temp_directory.h"
#include "platform/private_directory.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/sync.h"
#include "util/util.h"
#include "services/build_fabric_worker.h"
#include "services/build_fabric_runtime.h"
#include "services/build_fabric_service.h"
#include "services/build_fabric_cache.h"
#include "supervisors/domains.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "boot_zcode_swarm_internal.h"
#define ZCODE_SWARM_SYNC_PERIOD_SEC 15
#define ZCODE_SWARM_TICK_PERIOD_SEC 1
static_assert(VCS_ZCODE_TASK_MAX_OUTPUT_BYTES <= UINT64_MAX - 32u,
              "signed output limit must leave room for action binding");
zcl_mutex_t zcode_swarm_lock_state;
static atomic_bool s_lock_init;
static zcl_once_t s_lock_once = ZCL_ONCE_INIT;
static struct vcs_swarm_engine *s_engine;   /* owned here */
static struct boot_mesh_buffer_budget_ref *s_engine_budget;
struct vcs_zcode_work_node *zcode_swarm_work;  /* owned work adapter */
static struct vcs_service_book *s_book;     /* owned here */
static struct vcs_reward_ledger *s_ledger;  /* owned; may be NULL */
static char s_zcode_dir[4400];
static int64_t s_last_sync;                 /* wall seconds */
static int64_t s_last_tick;
uint8_t zcode_swarm_secret[32];
uint8_t zcode_swarm_pubkey[32];
bool zcode_swarm_key_ready;
static int64_t s_work_capability_expires;
char zcode_swarm_workspace[4096];
struct boot_review_slot zcode_swarm_review_slot;
struct boot_review_pending_result
    zcode_swarm_review_pending[VCS_ZCODE_WORK_NODE_MAX_RESULTS];
struct boot_svc_ctx *zcode_swarm_svc;          /* borrowed; set by wire() */
static struct liveness_contract s_timer_contract;
static _Atomic supervisor_child_id s_timer_child = SUPERVISOR_INVALID_ID;
static _Atomic bool s_work_wake_pending;
static _Atomic bool s_frontend_ready;
static pthread_mutex_t s_callback_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_callback_done = PTHREAD_COND_INITIALIZER;
static unsigned s_callbacks;
static struct boot_svc_ctx *s_callback_svc; /* hooks stay callable after stop */
static struct msg_processor *s_callback_mp;

static bool boot_zcode_callback_enter(struct msg_processor *mp, void *ctx)
{
    pthread_mutex_lock(&s_callback_lock);
    bool active = s_callback_svc && (!mp || mp == s_callback_mp) &&
                  (!ctx || ctx == s_callback_svc);
    if (active) ++s_callbacks;
    pthread_mutex_unlock(&s_callback_lock);
    return active;
}

static void boot_zcode_callback_leave(void)
{
    pthread_mutex_lock(&s_callback_lock);
    if (--s_callbacks == 0) pthread_cond_broadcast(&s_callback_done);
    pthread_mutex_unlock(&s_callback_lock);
}

static void boot_zcode_callbacks_stop(void)
{
    pthread_mutex_lock(&s_callback_lock);
    s_callback_svc = NULL;
    s_callback_mp = NULL;
    while (s_callbacks) pthread_cond_wait(&s_callback_done, &s_callback_lock);
    pthread_mutex_unlock(&s_callback_lock);
}

static uint64_t s_frames_sent;              /* supervisor progress marker */
static size_t boot_zcode_swarm_drain_node(
    struct msg_processor *mp, struct vcs_swarm_engine *engine,
    struct p2p_node *node);
bool boot_zcode_work_workspace(void)
{
    if (zcode_swarm_workspace[0]) return true;
    return getcwd(zcode_swarm_workspace, sizeof(zcode_swarm_workspace)) != NULL;
}
static bool boot_zcode_work_active_state(const char *state)
{
    return state && (strcmp(state, "QUEUED") == 0 ||
                     strcmp(state, "CLAIMED") == 0 ||
                     strcmp(state, "RUNNING") == 0 ||
                     strcmp(state, "VERIFYING") == 0 ||
                     strcmp(state, "ACCEPTED") == 0 ||
                     strcmp(state, "CACHE_HIT") == 0);
}
static const char *boot_zcode_work_action_kind(uint8_t work_kind, const uint8_t *input, size_t input_len)
{
    struct vcs_zcode_package_action_input_v1 package_input;
    if (work_kind == VCS_ZCODE_WORK_BUILD &&
        vcs_zcode_package_action_input_parse(input, input_len, &package_input) == VCS_ZCODE_ACTION_INPUT_OK)
        return VCS_BUILD_ACTION_KIND_PACKAGE_V1;
    if (work_kind == VCS_ZCODE_WORK_BUILD) return VCS_BUILD_ACTION_KIND_V1;
    if (work_kind == VCS_ZCODE_WORK_TEST)
        return VCS_BUILD_ACTION_KIND_TEST_V1;
    if (work_kind == VCS_ZCODE_WORK_FUZZ)
        return VCS_BUILD_ACTION_KIND_FUZZ_V1;
    if (work_kind == VCS_ZCODE_WORK_REVIEW)
        return VCS_BUILD_ACTION_KIND_REVIEW_V1;
    return NULL;
}
struct boot_zcode_work_preflight {
    const char *action_kind;
    uint8_t action[32], input[32], task[32], candidate[32], policy[32];
};
static bool boot_zcode_work_preflight_current(
    const struct vcs_zcode_work_context_v1 *context,
    const struct vcs_zcode_work_request_v1 *request, int64_t now,
    struct boot_zcode_work_preflight *bound)
{
    memset(bound, 0, sizeof(*bound));
    bound->action_kind = boot_zcode_work_action_kind(
        request->work_kind, context->fixed_input, context->fixed_input_len);
    if (!bound->action_kind ||
        vcs_zcode_work_context_action_root_for_kind(
            context, bound->action_kind, now, bound->action,
            bound->input) != VCS_ZCODE_WORK_CONTEXT_OK)
        return false;
    return vcs_zcode_task_root(&context->task, bound->task) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(&context->candidate, bound->candidate) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_proof_policy_root(&context->proof_policy, bound->policy) ==
            VCS_ZCODE_DEV_OK &&
        memcmp(bound->action, request->action_root, 32) == 0 &&
        memcmp(bound->input, request->input_root, 32) == 0 &&
        memcmp(bound->task, request->task_root, 32) == 0 &&
        memcmp(bound->candidate, request->candidate_root, 32) == 0 &&
        memcmp(bound->policy, request->proof_policy_root, 32) == 0 &&
        memcmp(context->task.toolchain_capsule_root,
               request->toolchain_capsule_root, 32) == 0 &&
        request->max_cpu_seconds <= context->task.max_cpu_seconds &&
        request->max_memory_bytes <= context->task.max_memory_bytes &&
        request->max_output_bytes <= context->task.max_output_bytes;
}
/* Verify the selected result of an already-admitted physical run. This is
 * never sufficient authority to admit a new request for completed work:
 * the current toolchain capsule does not bind every executable tool byte. */
static struct zcl_result boot_zcode_work_replay_current(
    struct node_db *ndb, struct vcs_package_store *store,
    const struct db_build_job *job, const struct db_build_action *action,
    const struct vcs_zcode_work_request_v1 *request, int64_t now,
    uint64_t *verified_bytes, uint8_t receipt_root[32])
{
    if (request->work_kind != VCS_ZCODE_WORK_BUILD ||
        strcmp(action->kind, VCS_BUILD_ACTION_KIND_V1) != 0)
        return ZCL_ERR(-1, "completed attachment requires fresh execution");
    bool hit = false;
    uint64_t bytes = 0;
    struct vcs_zcode_work_receipt_v1 receipt;
    struct zcl_result replay = build_fabric_cache_replay_receipt(
        ndb, zcode_swarm_workspace, store, job, action, now, &hit,
        &receipt, &bytes);
    if (!replay.ok) return replay;
    if (!hit || bytes > request->max_output_bytes ||
        memcmp(receipt.signer_pubkey, zcode_swarm_pubkey, 32) != 0)
        return ZCL_ERR(-1, "completed build lacks current exact proof");
    if (receipt_root && vcs_zcode_work_receipt_id(
            &receipt, receipt_root) != VCS_ZCODE_DEV_OK)
        return ZCL_ERR(-1, "completed build receipt root is invalid");
    if (verified_bytes) *verified_bytes = bytes;
    return ZCL_OK;
}
static struct zcl_result boot_zcode_work_admit_planned(
    struct node_db *ndb, const struct db_build_job *job,
    const struct db_build_action *current, int64_t now)
{
    if (strcmp(current->state, "ACCEPTED") == 0 ||
        strcmp(current->state, "CACHE_HIT") == 0)
        return ZCL_ERR(-1,
                       "completed work lacks authenticated toolchain closure");
    if (strcmp(current->state, "SNAPSHOTTED") == 0)
        return build_fabric_submit(ndb, job->job_id, now);
    if (!boot_zcode_work_active_state(current->state))
        return ZCL_ERR(-1, "remote action is terminal: %s", current->state);
    return ZCL_OK;
}
static bool boot_zcode_work_restore_exact(
    struct vcs_package_store *store,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_context_v1 *context,
    const struct boot_zcode_work_preflight *preflight, int64_t now,
    struct vcs_zcode_work_context_roots *restored)
{
    enum vcs_zcode_work_context_result loaded =
        vcs_zcode_work_context_restore_for_kind(
            store, request->context_root, zcode_swarm_workspace,
            preflight->action_kind, now,
            restored);
    return loaded == VCS_ZCODE_WORK_CONTEXT_OK &&
        memcmp(restored->action_root, preflight->action, 32) == 0 &&
        memcmp(restored->input_root, preflight->input, 32) == 0 &&
        memcmp(restored->source_manifest_id, context->source_sha256, 32) == 0 &&
        memcmp(restored->source_root,
               context->candidate.candidate_source_root, 32) == 0;
}

/* Fill the PLANNED job and SNAPSHOTTED action; false if the fixed action
 * descriptor is gone. */
static bool boot_zcode_work_fill_plan(
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_context_v1 *context,
    const struct boot_zcode_work_preflight *preflight,
    const struct vcs_zcode_work_context_roots *restored, int64_t now,
    struct db_build_job *job, struct db_build_action *action)
{
    zcl_hex_encode(context->source_sha256, 32, job->source_sha256);
    zcl_hex_encode(context->candidate.candidate_source_root, 32,
                   job->source_cas_sha3);
    zcl_hex_encode(context->task.toolchain_capsule_root, 32,
                   job->toolchain_sha3);
    (void)snprintf(job->profile, sizeof(job->profile), "%s", context->profile);
    (void)snprintf(job->state, sizeof(job->state), "PLANNED");
    job->created_at = job->updated_at = now;
    action->sequence = 0;
    (void)snprintf(action->kind, sizeof(action->kind), "%s",
                   preflight->action_kind);
    (void)snprintf(action->state, sizeof(action->state), "SNAPSHOTTED");
    zcl_hex_encode(restored->input_root, 32, action->input_root_sha3);
    zcl_hex_encode(preflight->task, 32, action->task_root_sha3);
    zcl_hex_encode(preflight->candidate, 32, action->candidate_root_sha3);
    zcl_hex_encode(preflight->policy, 32, action->proof_policy_root_sha3);
    zcl_hex_encode(request->context_root, 32, action->context_root_sha3);
    (void)snprintf(action->target, sizeof(action->target), "%s",
                   VCS_BUILD_TARGET_V1);
    uint8_t fixed_flags[32], fixed_environment[32];
    const char *workdir = NULL, *output = NULL, *resource = NULL;
    if (!vcs_build_action_v1_descriptors(
            preflight->action_kind, &workdir, &output, &resource) ||
        !vcs_build_action_v1_fixed_flags_root_for_kind(
            preflight->action_kind, fixed_flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(
            preflight->action_kind, fixed_environment))
        return false;
    zcl_hex_encode(fixed_flags, 32, action->flags_sha3);
    zcl_hex_encode(fixed_environment, 32, action->environment_sha3);
    (void)snprintf(action->virtual_workdir, sizeof(action->virtual_workdir),
                   "%s", workdir);
    (void)snprintf(action->declared_outputs, sizeof(action->declared_outputs),
                   "%s", output);
    (void)snprintf(action->resource_policy, sizeof(action->resource_policy),
                   "%s", resource);
    action->created_at = action->updated_at = now;
    return true;
}

static struct zcl_result boot_zcode_work_plan_ids(
    const struct vcs_zcode_work_request_v1 *request,
    struct db_build_job *job, struct db_build_action *action)
{
    struct zcl_result ids = build_fabric_action_id(
        job, action, action->action_id);
    if (ids.ok && strcmp(action->action_id, "") != 0) {
        uint8_t checked[32];
        ids.ok = zcl_hex_decode_lower(action->action_id, checked, 32) &&
                 memcmp(checked, request->action_root, 32) == 0;
    }
    if (ids.ok)
        ids = build_fabric_job_id(job, action->action_id, job->job_id);
    if (ids.ok)
        (void)snprintf(action->job_id, sizeof(action->job_id), "%s",
                       job->job_id);
    return ids;
}

static struct zcl_result boot_zcode_work_admit_review(
    const struct vcs_zcode_work_request_v1 *request, uint64_t peer,
    struct vcs_zcode_work_context_v1 *context, int64_t now)
{
    struct build_fabric_review_summary summary;
    bool valid = boot_zcode_work_review_context_valid(context, now, &summary);
    bool assigned = valid && boot_review_assign(peer, request, context,
                                                 &summary, now);
    vcs_zcode_work_context_free(context);
    return assigned ? ZCL_OK : ZCL_ERR(-1, valid
        ? "manual reviewer slot unavailable" : "review proof closure refused");
}

/* Rebuild content.v2 into the fixed action; only ZBuild state is mutable. */
static struct zcl_result boot_zcode_work_admit(
    const struct vcs_zcode_work_request_v1 *request, uint64_t peer, int64_t now)
{
    struct vcs_package_store *store = vcs_package_store_global();
    struct node_db *ndb = app_runtime_node_db();
    if (!request || !store || !ndb || !ndb->open ||
        !boot_zcode_work_workspace())
        return ZCL_ERR(-1, "work admission owners unavailable");
    struct vcs_zcode_work_context_v1 context;
    enum vcs_zcode_work_context_result loaded =
        vcs_zcode_work_context_get(store, request->context_root, now,
                                   &context);
    if (loaded != VCS_ZCODE_WORK_CONTEXT_OK)
        return ZCL_ERR(-1, "context: %s",
                       vcs_zcode_work_context_result_string(loaded));
    struct boot_zcode_work_preflight preflight;
    if (!boot_zcode_work_preflight_current(
            &context, request, now, &preflight)) {
        vcs_zcode_work_context_free(&context);
        return ZCL_ERR(-1, "context does not reconstruct the signed request");
    }
    struct vcs_zcode_work_context_roots restored;
    if (!boot_zcode_work_restore_exact(store, request, &context, &preflight,
                                       now, &restored)) {
        vcs_zcode_work_context_free(&context);
        return ZCL_ERR(-1, "context source closure could not be restored");
    }
    if (request->work_kind == VCS_ZCODE_WORK_REVIEW)
        return boot_zcode_work_admit_review(request, peer, &context, now);
    struct db_build_job job = {0};
    struct db_build_action action = {0};
    if (!boot_zcode_work_fill_plan(request, &context, &preflight, &restored,
                                   now, &job, &action)) {
        vcs_zcode_work_context_free(&context);
        return ZCL_ERR(-1, "fixed action descriptor disappeared");
    }
    struct zcl_result ids = boot_zcode_work_plan_ids(request, &job, &action);
    vcs_zcode_work_context_free(&context);
    if (!ids.ok) return ZCL_ERR(-1, "context action identity mismatch");
    ZCL_CHECK(build_fabric_plan(ndb, &job, &action));
    struct db_build_action current;
    if (!db_build_action_find(ndb, action.action_id, &current))
        return ZCL_ERR(-1, "planned remote action disappeared");
    return boot_zcode_work_admit_planned(ndb, &job, &current, now);
}
static struct zcl_result boot_zcode_work_attached_admit(
    const struct vcs_zcode_work_request_v1 *request, int64_t now)
{
    if (request && request->work_kind == VCS_ZCODE_WORK_REVIEW)
        return ZCL_ERR(-1, "manual review attachment requires a fresh slot");
    struct node_db *ndb = app_runtime_node_db();
    struct vcs_package_store *store = vcs_package_store_global();
    if (!request || !ndb || !ndb->open || !store ||
        !boot_zcode_work_workspace())
        return ZCL_ERR(-1, "attached work owners unavailable");
    /* A ready physical slot proves prior admission, not current authority
     * for this new subscriber. Recheck the signed context at this request's
     * admission time, including task expiry and its exact action closure. */
    struct vcs_zcode_work_context_v1 context;
    enum vcs_zcode_work_context_result loaded =
        vcs_zcode_work_context_get(store, request->context_root, now,
                                   &context);
    if (loaded != VCS_ZCODE_WORK_CONTEXT_OK)
        return ZCL_ERR(-1, "attached context: %s",
                       vcs_zcode_work_context_result_string(loaded));
    struct boot_zcode_work_preflight preflight;
    bool bound = boot_zcode_work_preflight_current(
        &context, request, now, &preflight);
    vcs_zcode_work_context_free(&context);
    if (!bound)
        return ZCL_ERR(-1, "attached context does not bind the request");
    char action_id[65];
    zcl_hex_encode(request->action_root, 32, action_id);
    struct db_build_action action;
    struct db_build_job job;
    if (!db_build_action_find(ndb, action_id, &action) ||
        !db_build_job_find(ndb, action.job_id, &job))
        return ZCL_ERR(-1, "attached action is unavailable");
    bool completed = strcmp(action.state, "ACCEPTED") == 0 ||
        strcmp(action.state, "CACHE_HIT") == 0;
    if (!completed)
        return boot_zcode_work_active_state(action.state) ? ZCL_OK :
            ZCL_ERR(-1, "attached action is terminal: %s", action.state);
    return ZCL_ERR(-1,
                   "completed attachment lacks authenticated toolchain closure");
}
static bool boot_zcode_work_context_available(
    const struct vcs_zcode_work_request_v1 *request, uint64_t peer,
    int64_t now, struct vcs_package_store_status *status,
    bool *reused, uint64_t *reused_bytes)
{
    *reused = vcs_zcode_work_node_action_ready(
        zcode_swarm_work, peer, request->request_id, now, reused_bytes);
    if (*reused) return true;
    struct vcs_package_store *store = vcs_package_store_global();
    return store && vcs_package_store_package_status(
        store, request->context_root, status) && status->complete;
}

static bool boot_zcode_work_admission_success(
    const struct vcs_zcode_work_request_v1 *request, uint64_t peer,
    int64_t now, const struct vcs_package_store_status *status,
    bool reused, uint64_t reused_bytes, int64_t admission_us)
{
    bool marked = vcs_zcode_work_node_mark_action_ready(
        zcode_swarm_work, peer, request->request_id, now,
        reused ? reused_bytes : status->total_bytes);
    if (!marked) {
        LOG_WARN("net.zcode_swarm", "admitted request lost its worker slot");
        return false;
    }
    if (reused) {
        char action_id[65];
        zcl_hex_encode(request->action_root, 32, action_id);
        LOG_INFO("zcode.proof_perf",
                 "schema=zcl.async_proof_perf.v1 action=%s "
                 "stage=remote_attach at_unix_us=%lld admission_us=%lld "
                 "verified_context_bytes_reused=%llu "
                 "context_restore_avoided=1 inflight_attachment=1",
                 action_id, (long long)platform_time_realtime_us(),
                 (long long)(admission_us < 0 ? 0 : admission_us),
                 (unsigned long long)reused_bytes);
    } else {
        boot_zcode_work_perf_admission(
            request, status, s_engine, admission_us);
    }
    bool context_ready = boot_zcode_work_progress_context_ready(
        zcode_swarm_work, peer, request, zcode_swarm_secret, zcode_swarm_pubkey, now);
    if (request->work_kind != VCS_ZCODE_WORK_REVIEW) return true;
    return context_ready && boot_zcode_work_progress_review_started(
        zcode_swarm_work, peer, request, zcode_swarm_secret, zcode_swarm_pubkey, now);
}
static bool boot_zcode_work_resolve_admission(
    const struct vcs_zcode_work_request_v1 *request, uint64_t peer,
    int64_t now, const struct vcs_package_store_status *status,
    bool reused, uint64_t reused_bytes, int64_t admission_us,
    struct zcl_result admitted)
{
    if (admitted.ok && boot_zcode_work_admission_success(
            request, peer, now, status, reused, reused_bytes, admission_us))
        return true;
    if (request->work_kind == VCS_ZCODE_WORK_REVIEW &&
        zcode_swarm_review_slot.status == BOOT_REVIEW_ASSIGNED &&
        zcode_swarm_review_slot.peer == peer &&
        zcode_swarm_review_slot.request.request_id == request->request_id)
        zcode_swarm_review_slot.status = BOOT_REVIEW_STALE;
    if (!vcs_zcode_work_node_refuse_inbound(zcode_swarm_work, peer, request->request_id)) {
        LOG_ERROR("net.zcode_swarm",
                  "request %llu terminal refusal could not be queued",
                  (unsigned long long)request->request_id);
        return false;
    }
    if (!admitted.ok)
        LOG_WARN("net.zcode_swarm", "request %llu refused: %s",
                 (unsigned long long)request->request_id, admitted.message);
    return true;
}
enum boot_zcode_work_drain_step {
    BOOT_ZCODE_WORK_STOP = 0,
    BOOT_ZCODE_WORK_DEFERRED,
    BOOT_ZCODE_WORK_HANDLED,
};

static enum boot_zcode_work_drain_step boot_zcode_work_drain_one(
    const struct vcs_zcode_work_request_v1 *request, uint64_t peer, int64_t now)
{
    uint64_t reused_bytes = 0;
    bool reused = false;
    struct vcs_package_store_status status = {0};
    if (!boot_zcode_work_context_available(
            request, peer, now, &status, &reused, &reused_bytes))
        return vcs_zcode_work_node_defer_request(
            zcode_swarm_work, peer, request->request_id)
            ? BOOT_ZCODE_WORK_DEFERRED : BOOT_ZCODE_WORK_STOP;
    int64_t admission_us = platform_time_monotonic_us();
    struct zcl_result admitted = reused
        ? boot_zcode_work_attached_admit(request, now)
        : boot_zcode_work_admit(request, peer, now);
    admission_us = platform_time_monotonic_us() - admission_us;
    if (!boot_zcode_work_resolve_admission(
            request, peer, now, &status, reused, reused_bytes,
            admission_us, admitted)) return BOOT_ZCODE_WORK_STOP;
    uint64_t drained_peer = 0;
    struct vcs_zcode_work_request_v1 drained;
    if (!vcs_zcode_work_node_next_request(
            zcode_swarm_work, &drained_peer, &drained) || drained_peer != peer ||
        drained.request_id != request->request_id) {
        LOG_ERROR("net.zcode_swarm", "work admission FIFO changed");
        return BOOT_ZCODE_WORK_STOP;
    }
    return BOOT_ZCODE_WORK_HANDLED;
}

static void boot_zcode_work_drain_admissions(int64_t now)
{
    if (!zcode_swarm_work || !zcode_swarm_svc || !zcode_swarm_svc->app_ctx || !zcode_swarm_svc->app_ctx->build_worker) return;
    uint64_t first_peer = 0, first_id = 0;
    for (size_t attempt = 0; attempt < VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
         attempt++) {
        uint64_t peer = 0;
        struct vcs_zcode_work_request_v1 request;
        if (!vcs_zcode_work_node_peek_request(zcode_swarm_work, &peer, &request)) break;
        if (first_id && peer == first_peer && request.request_id == first_id)
            break;
        if (!first_id) {
            first_peer = peer;
            first_id = request.request_id;
        }
        enum boot_zcode_work_drain_step step =
            boot_zcode_work_drain_one(&request, peer, now);
        if (step == BOOT_ZCODE_WORK_STOP) break;
        if (step == BOOT_ZCODE_WORK_HANDLED) first_id = 0;
    }
}
static void boot_zcode_work_drain_cancels(int64_t now)
{
    struct node_db *ndb = app_runtime_node_db();
    if (!zcode_swarm_work || !ndb || !ndb->open) return;
    uint64_t peer = 0;
    struct vcs_zcode_work_cancel_v1 cancel;
    while (vcs_zcode_work_node_next_cancel(zcode_swarm_work, &peer, &cancel)) {
        struct vcs_zcode_work_request_v1 request;
        bool cancelled = false;
        if (!vcs_zcode_work_node_inbound_request(
                zcode_swarm_work, peer, cancel.request_id, &request, &cancelled) ||
            !cancelled)
            continue;
        if (!vcs_zcode_work_node_cancel_still_current(
                zcode_swarm_work, peer, cancel.request_id, request.action_root))
            continue;
        char action_id[65];
        zcl_hex_encode(request.action_root, 32, action_id);
        struct db_build_action action;
        if (db_build_action_find(ndb, action_id, &action)) {
            struct zcl_result result = build_fabric_cancel(
                ndb, action.job_id, now);
            if (!result.ok)
                LOG_WARN("net.zcode_swarm", "cancel %llu: %s",
                         (unsigned long long)cancel.request_id,
                         result.message);
        }
    }
}
static bool boot_zcode_work_result_state(const char *state)
{
    return strcmp(state, "ACCEPTED") == 0 ||
        strcmp(state, "CACHE_HIT") == 0 || strcmp(state, "FAILED") == 0;
}

static bool boot_zcode_work_exact_result_current(
    struct node_db *ndb, const struct db_build_action *action,
    const struct vcs_zcode_work_request_v1 *request, int64_t now,
    bool *exact_positive, uint8_t receipt_root[32])
{
    *exact_positive = request->work_kind == VCS_ZCODE_WORK_BUILD &&
        strcmp(action->kind, VCS_BUILD_ACTION_KIND_V1) == 0 &&
        (strcmp(action->state, "ACCEPTED") == 0 ||
         strcmp(action->state, "CACHE_HIT") == 0);
    if (!*exact_positive) return true;
    struct db_build_job job;
    struct vcs_package_store *store = vcs_package_store_global();
    if (!store || !db_build_job_find(ndb, action->job_id, &job))
        return false;
    return boot_zcode_work_replay_current(
        ndb, store, &job, action, request, now,
        NULL, receipt_root).ok;
}

static bool boot_zcode_work_result_publishable(
    struct node_db *ndb, const struct db_build_action *action,
    const struct vcs_zcode_work_request_v1 *request, int64_t now,
    bool *exact_positive, uint8_t receipt_root[32])
{
    if (!boot_zcode_work_result_state(action->state)) return false;
    if (boot_zcode_work_exact_result_current(
            ndb, action, request, now, exact_positive, receipt_root))
        return true;
    LOG_WARN("net.zcode_swarm",
             "request %llu current exact result refused",
             (unsigned long long)request->request_id);
    return false;
}

static size_t boot_zcode_work_skip_published_siblings(
    struct vcs_zcode_work_request_v1 *requests, uint64_t *peers,
    size_t *count, size_t source)
{
    size_t kept = source + 1;
    for (size_t i = kept; i < *count; i++) {
        if (memcmp(requests[i].action_root, requests[source].action_root,
                   sizeof(requests[i].action_root)) == 0)
            continue;
        requests[kept] = requests[i];
        peers[kept] = peers[i];
        kept++;
    }
    /* One physical slot published a separately bound RESULT for every
     * admitted subscriber. Remove its siblings from this snapshot. */
    size_t skipped = *count - kept;
    *count = kept;
    return skipped;
}

/* Load, parse and verify the stored receipt as a signed RESULT for request. */
static bool boot_zcode_work_result_from_receipt(
    const struct db_build_receipt *stored,
    const struct vcs_zcode_work_request_v1 *request, bool exact_positive,
    const uint8_t current_receipt_root[32],
    struct vcs_zcode_work_result_v1 *out)
{
    uint8_t receipt_root[32]; uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (!zcl_hex_decode_lower(stored->work_receipt_sha3,
                              receipt_root, 32) ||
        (exact_positive && memcmp(
            receipt_root, current_receipt_root, 32) != 0) ||
        vcs_object_load_raw(zcode_swarm_workspace, receipt_root, &wire,
                            &wire_len) != 0)
        return false;
    struct vcs_zcode_work_result_v1 result = {
        .request_id = request->request_id,
    };
    memcpy(result.task_root, request->task_root, 32);
    memcpy(result.candidate_root, request->candidate_root, 32);
    memcpy(result.action_root, request->action_root, 32);
    bool parsed = vcs_zcode_work_receipt_parse(
        wire, wire_len, &result.receipt) == VCS_ZCODE_DEV_OK;
    free(wire);
    if (!parsed) return false;
    memcpy(result.output_root, result.receipt.output_root, 32);
    if (!vcs_zcode_work_result_verify(request, &result, zcode_swarm_pubkey))
        return false;
    *out = result;
    return true;
}

static void boot_zcode_work_publish_results(int64_t now)
{
    struct node_db *ndb = app_runtime_node_db();
    if (!zcode_swarm_work || !ndb || !ndb->open || !zcode_swarm_key_ready ||
        !boot_zcode_work_workspace())
        return;
    uint64_t peers[VCS_ZCODE_WORK_NODE_MAX_REQUESTS];
    struct vcs_zcode_work_request_v1 requests[
        VCS_ZCODE_WORK_NODE_MAX_REQUESTS];
    size_t count = vcs_zcode_work_node_inbound_requests(
        zcode_swarm_work, peers, requests, VCS_ZCODE_WORK_NODE_MAX_REQUESTS);
    for (size_t i = 0; i < count; i++) {
        char action_id[65];
        zcl_hex_encode(requests[i].action_root, 32, action_id);
        struct db_build_action action;
        if (!db_build_action_find(ndb, action_id, &action)) continue;
        boot_zcode_work_progress_execution_started(
            zcode_swarm_work, peers[i], &requests[i], &action,
            zcode_swarm_secret, zcode_swarm_pubkey);
        bool exact_positive = false;
        uint8_t current_receipt_root[32] = {0};
        if (!boot_zcode_work_result_publishable(
                ndb, &action, &requests[i], now, &exact_positive,
                current_receipt_root))
            continue;
        struct db_build_receipt receipts[8];
        int receipt_count = db_build_job_receipts(
            ndb, action.job_id, receipts, 8);
        for (int j = 0; j < receipt_count; j++) {
            if (strcmp(receipts[j].action_id, action_id) != 0) continue;
            struct vcs_zcode_work_result_v1 result;
            if (!boot_zcode_work_result_from_receipt(
                    &receipts[j], &requests[i], exact_positive,
                    current_receipt_root, &result))
                continue;
            /* ANNOUNCE before RESULT: package frames drain first, so the
             * result-triggered fetch already knows its exact provider. */
            (void)vcs_swarm_engine_announce_to(s_engine, peers[i]);
            size_t result_requests_queued = 0;
            enum vcs_zcode_work_node_result published =
                vcs_zcode_work_node_publish_result(
                    zcode_swarm_work, peers[i], &result, &result_requests_queued);
            if (published == VCS_ZCODE_WORK_NODE_OK) {
                size_t scans_avoided =
                    boot_zcode_work_skip_published_siblings(
                        requests, peers, &count, i);
                struct vcs_zcode_work_swarm_message message = {
                    .type = VCS_ZCODE_WORK_SWARM_RESULT,
                    .body.result = result,
                };
                LOG_INFO("zcode.proof_perf",
                         "schema=zcl.async_proof_perf.v1 action=%s "
                         "stage=worker_result_publish at_unix_us=%lld "
                         "result_wire_bytes=%zu result_requests_queued=%zu "
                         "extra_result_requests_queued=%zu "
                         "duplicate_result_scans_avoided=%zu",
                         action_id, (long long)platform_time_realtime_us(),
                         vcs_zcode_work_swarm_wire_size(&message),
                         result_requests_queued,
                         result_requests_queued - 1, scans_avoided);
                /* publish_result released the physical worker slot. A
                 * requester that observed signed BUSY must see a strictly
                 * newer signed capacity fact now; waiting for the periodic
                 * refresh can strand work beyond its immutable deadline. */
                if (!boot_zcode_work_refresh(zcode_swarm_svc, now))
                    LOG_WARN("net.zcode_swarm",
                             "released worker slot was not advertised");
            }
            if (published != VCS_ZCODE_WORK_NODE_OK)
                LOG_WARN("net.zcode_swarm", "result %llu: %s",
                         (unsigned long long)requests[i].request_id,
                         vcs_zcode_work_node_result_string(published));
            break;
        }
    }
    (void)vcs_zcode_work_node_requeue_results(zcode_swarm_work, now);
}
static bool boot_zcode_work_prepare_cap(const char *datadir, int64_t wall,
    uint32_t slots, struct vcs_zcode_work_capability_v1 *cap)
{
    if (!zcode_swarm_key_ready) {
        struct db_build_worker worker;
        struct zcl_result loaded = build_fabric_worker_identity_load(
            datadir, &worker, zcode_swarm_secret, zcode_swarm_pubkey);
        if (!loaded.ok) LOG_FAIL("net.zcode_swarm", "work identity: %s", loaded.message);
        zcode_swarm_key_ready = true;
    }
    struct vcs_toolchain_capsule_v1 capsule;
    *cap = (struct vcs_zcode_work_capability_v1){
        .work_kinds = (UINT32_C(1) << VCS_ZCODE_WORK_BUILD) |
            (UINT32_C(1) << VCS_ZCODE_WORK_TEST) | (UINT32_C(1) << VCS_ZCODE_WORK_FUZZ),
        .target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3,
        .confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK,
        .max_cpu_seconds = 580, .max_lease_seconds = 600,
        .max_memory_bytes = UINT64_C(2) * 1024u * 1024u * 1024u,
        .max_output_bytes = VCS_BUILD_ARTIFACT_MAX_BYTES,
        .slots = (uint16_t)slots, .queue_headroom = (uint16_t)slots,
        .expires_unix = wall + 600,
    };
    if (!vcs_toolchain_capsule_v1_capture(&capsule) ||
        !vcs_toolchain_capsule_v1_root(&capsule, cap->toolchain_capsule_root))
        LOG_FAIL("net.zcode_swarm", "work toolchain capture failed");
    if (zcode_swarm_review_slot.status == BOOT_REVIEW_WAITING &&
        wall < zcode_swarm_review_slot.open_deadline)
        cap->work_kinds |= UINT32_C(1) << VCS_ZCODE_WORK_REVIEW;
    if (cap->expires_unix <= s_work_capability_expires)
        cap->expires_unix = s_work_capability_expires + 1;
    return true;
}
bool boot_zcode_work_refresh(struct boot_svc_ctx *svc, int64_t wall)
{
    if (!zcode_swarm_work || !svc || !svc->app_ctx || !svc->app_ctx->build_worker) return true;
    uint32_t slots = build_fabric_runtime_worker_slots();
    if (slots == 0u || !build_fabric_runtime_worker_ready()) { build_fabric_runtime_withdraw_work_capability(zcode_swarm_work); return true; }
    if (slots > BUILD_FABRIC_RUNTIME_MAX_SLOTS) slots = BUILD_FABRIC_RUNTIME_MAX_SLOTS;
    struct vcs_zcode_work_capability_v1 capability;
    if (!boot_zcode_work_prepare_cap(svc->datadir, wall, slots, &capability)) return false;
    if (!vcs_zcode_work_capability_seal(&capability, zcode_swarm_secret, zcode_swarm_pubkey) ||
        !build_fabric_runtime_publish_work_capability(zcode_swarm_work, zcode_swarm_secret, zcode_swarm_pubkey, &capability).ok)
        LOG_FAIL("net.zcode_swarm", "work capability signing failed");
    s_work_capability_expires = capability.expires_unix;
    return true;
}
static void boot_zcode_swarm_lock_init(void)
{ zcl_mutex_init(&zcode_swarm_lock_state); atomic_store(&s_lock_init, true); }
void boot_zcode_swarm_lock(void)
{ (void)zcl_once_call(&s_lock_once, boot_zcode_swarm_lock_init); zcl_mutex_lock(&zcode_swarm_lock_state); }
/* score_fn for the engine: earned score from the reward ledger. Pseudo-
 * keys never appear there (zero today); a future authenticated-key swap
 * then needs no engine change. */
static uint64_t boot_zcode_swarm_score(const uint8_t contributor[33],
                                       void *ctx)
{
    (void)ctx;
    if (!s_ledger)
        return 0;
    struct vcs_reward_contributor_totals t;
    memset(&t, 0, sizeof(t));
    vcs_reward_contributor_totals(s_ledger, contributor, &t);
    return t.earned_score;
}

/* Lazily create the node-global engine under zcode_swarm_lock_state.
 * Hosting off or setup failure leaves the swarm off for this frame/tick. */
static struct vcs_swarm_engine *boot_zcode_swarm_ensure(
    struct boot_svc_ctx *svc)
{
    if (s_engine)
        return s_engine;
    if (!svc || !svc->datadir)
        return NULL;
    if (!GetBoolArg("-packagehost", false))
        return NULL;
    struct vcs_package_store *store = vcs_package_store_global();
    if (!store)
        return NULL;
    int n = snprintf(s_zcode_dir, sizeof(s_zcode_dir), "%s/zcode",
                     svc->datadir);
    if (n < 0 || (size_t)n >= sizeof(s_zcode_dir))
        LOG_NULL("net.zcode_swarm", "datadir path too long");
    s_book = vcs_service_book_load(s_zcode_dir);
    if (!s_book)
        LOG_NULL("net.zcode_swarm",
                 "service book unavailable; swarm off");
    /* The ledger is optional: tier resolution degrades to NEW_USER. */
    s_ledger = vcs_reward_ledger_load(s_zcode_dir);
    s_engine = vcs_swarm_engine_create(store, s_book, s_zcode_dir,
                                       boot_zcode_swarm_score, NULL);
    const char *failure = NULL;
    if (!s_engine || !(s_engine_budget = boot_mesh_buffer_budget_attach_swarm(s_engine)))
        failure = "engine setup failed";
    else if (!(zcode_swarm_work = vcs_zcode_work_node_create()))
        failure = "work adapter create failed";
    else if (!boot_zcode_work_refresh(svc, (int64_t)platform_time_wall_time_t()))
        failure = "work capability failed";
    if (failure) {
        if (zcode_swarm_work) { build_fabric_runtime_withdraw_work_capability(zcode_swarm_work); vcs_zcode_work_node_free(zcode_swarm_work); zcode_swarm_work = NULL; }
        vcs_swarm_engine_free(s_engine); s_engine = NULL;
        boot_mesh_buffer_budget_release(&s_engine_budget);
        vcs_reward_ledger_free(s_ledger); s_ledger = NULL;
        vcs_service_book_free(s_book); s_book = NULL;
        LOG_NULL("net.zcode_swarm", "%s; swarm off", failure);
    }
    vcs_zcode_work_node_set_global(zcode_swarm_work);
    vcs_swarm_engine_set_global(s_engine);
    return s_engine;
}

static const uint8_t *boot_zcode_work_request_context_root(
    const struct vcs_zcode_work_request_v1 *request,
    uint64_t peer, int64_t now)
{
    struct vcs_zcode_work_request_v1 tracked;
    bool cancelled = false;
    if (!vcs_zcode_work_node_inbound_request(
            zcode_swarm_work, peer, request->request_id, &tracked, &cancelled) ||
        cancelled || memcmp(tracked.signature, request->signature, 64) != 0)
        return NULL;
    return vcs_zcode_work_node_action_ready(
        zcode_swarm_work, peer, request->request_id, now, NULL)
            ? NULL : request->context_root;
}

static uint64_t boot_zcode_work_fetch_limit(
    const struct vcs_zcode_work_swarm_message *message, uint64_t peer)
{
    if (message->type == VCS_ZCODE_WORK_SWARM_REQUEST)
        return VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES;
    if (message->type != VCS_ZCODE_WORK_SWARM_RESULT &&
        message->type != VCS_ZCODE_WORK_SWARM_REVIEW_RESULT)
        return 0;
    uint64_t request_id = message->type == VCS_ZCODE_WORK_SWARM_REVIEW_RESULT
        ? message->body.review_result.result.request_id
        : message->body.result.request_id;
    struct vcs_zcode_work_request_v1 request;
    if (!vcs_zcode_work_node_outbound_request(
            zcode_swarm_work, peer, request_id, &request))
        return 0;
    if (request.work_kind == VCS_ZCODE_WORK_REVIEW &&
        message->type != VCS_ZCODE_WORK_SWARM_REVIEW_RESULT)
        return 0;
    /* The signed request is validated at <= 4 GiB, leaving ample room for
     * the output carrier's 32-byte action root in this uint64_t sum. */
    uint64_t limit = request.max_output_bytes + 32u;
    return limit < VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES
        ? limit : VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES;
}

static void boot_zcode_work_fetch(
    struct vcs_swarm_engine *engine,
    const struct vcs_zcode_work_swarm_message *message,
    const uint8_t wanted[32], uint64_t peer, int64_t day, uint64_t now)
{
    uint64_t limit = boot_zcode_work_fetch_limit(message, peer);
    enum vcs_swarm_fetch_result fetched = limit
        ? vcs_swarm_engine_fetch_from_bounded(
            engine, wanted, day, now, &peer, 1, limit)
        : VCS_SWARM_FETCH_BAD_INPUT;
    if (fetched == VCS_SWARM_FETCH_OK ||
        fetched == VCS_SWARM_FETCH_ALREADY_COMPLETE) {
        vcs_swarm_engine_schedule_ready(engine, day, now);
        return;
    }
    char wanted_hex[65];
    zcl_hex_encode(wanted, 32, wanted_hex);
    LOG_WARN("net.zcode_swarm", "work root %s fetch refused: %s limit=%llu",
             wanted_hex, vcs_swarm_fetch_result_string(fetched),
             (unsigned long long)limit);
}

static bool boot_zcode_swarm_unhosted_frame(
    struct msg_processor *mp, struct p2p_node *node,
    const uint8_t *payload, size_t payload_len, void *ctx)
{
    /* Preserve first-handler precedence. Stream OPEN relies on pairing alone. */
    if (state_offer_peer_frame(mp, node, payload, payload_len) ||
        boot_zcode_dht_frame(mp, node, payload, payload_len, ctx) ||
        boot_mesh_status_frame(mp, node, payload, payload_len, ctx))
        return true;
    if (boot_fleet_board_frame(mp, node, payload, payload_len, ctx))
        return true;
    return mesh_stream_frame(mp, node, payload, payload_len, ctx);
}

/* Caller holds zcode_swarm_lock_state. */
static void boot_zcode_work_frame_accepted(
    struct msg_processor *mp, struct p2p_node *node,
    struct vcs_swarm_engine *engine, const uint8_t *payload,
    size_t payload_len, uint64_t peer_id, int64_t day, uint64_t now)
{
    struct vcs_zcode_work_swarm_message message;
    if (!vcs_zcode_work_swarm_parse(payload, payload_len, &message))
        return;
    const uint8_t *wanted = message.type == VCS_ZCODE_WORK_SWARM_REQUEST
        ? boot_zcode_work_request_context_root(
            &message.body.request, peer_id, (int64_t)now)
        : message.type == VCS_ZCODE_WORK_SWARM_RESULT
        ? message.body.result.output_root
        : message.type == VCS_ZCODE_WORK_SWARM_REVIEW_RESULT
        ? message.body.review_result.carrier_root : NULL;
    /* The accepted signed frame binds this root to the
     * authenticated sender; the fetch remains asynchronous. */
    if (wanted)
        boot_zcode_work_fetch(engine, &message, wanted,
                              peer_id, day, now);
    /* Network callbacks may advance only the in-memory swarm.
     * SQLite-backed admission/projection remains owned by the
     * periodic service lane; doing it here races foreground
     * requester transactions on the canonical node handle. */
    (void)boot_zcode_swarm_drain_node(mp, engine, node);
}

static void boot_zcode_work_frame_score(
    struct msg_processor *mp, struct p2p_node *node,
    enum vcs_zcode_work_node_result wr)
{
    if (wr != VCS_ZCODE_WORK_NODE_MALFORMED &&
        wr != VCS_ZCODE_WORK_NODE_REPLAY &&
        wr != VCS_ZCODE_WORK_NODE_UNREQUESTED &&
        wr != VCS_ZCODE_WORK_NODE_BINDING)
        return;
    char context[96];
    (void)snprintf(context, sizeof(context), "zcode work: %s",
                   vcs_zcode_work_node_result_string(wr));
    if (mp->net_mgr)
        peer_scoring_record(mp->net_mgr, node,
                            PEER_OFFENCE_INVALID_PAYLOAD, context);
}

static void boot_zcode_swarm_finish_frame(
    struct msg_processor *mp, struct p2p_node *node,
    struct vcs_swarm_frame_result *ev)
{
    if (ev->penalty != VCS_SWARM_PENALTY_NONE && mp->net_mgr) {
        char context[96];
        (void)snprintf(context, sizeof(context), "zcode swarm: %s",
                       ev->rule ? ev->rule : "penalty");
        peer_scoring_record(mp->net_mgr, node,
                            boot_zcode_swarm_offence(ev->penalty), context);
    }
    if (ev->reply) {
        if (ev->reply_len > 0 && !atomic_load(&node->disconnect))
            boot_zcode_swarm_send(mp, node, ev->reply, ev->reply_len);
        free(ev->reply);
    }
    if (ev->disconnect_peer)
        (void)p2p_node_request_disconnect(
            node, P2P_DISCONNECT_APPLICATION,
            P2P_DISCONNECT_SOURCE_APPLICATION, node->endpoint_generation);
}

/* A swarm frame the glue drops without an offence still names its reason
 * in the log, once per window per reason. */
static struct log_throttle s_drop_off_log;
static struct log_throttle s_drop_key_log;

static void boot_zcode_swarm_drop_log(struct log_throttle *t,
                                      const char *reason)
{
    uint64_t suppressed = 0;
    if (log_throttle_should_emit(t, 1, (int64_t)platform_time_wall_time_t(),
                                 300, &suppressed))
        LOG_WARN("net.zcode_swarm", "frame dropped: %s (repeats folded: "
                 "%llu)", reason, (unsigned long long)suppressed);
}

/* Swarm handles of the connected, swarm-eligible peers matching either an
 * onion address or a Noise static identity fingerprint. Registered with the
 * engine on the spot so a fetch can bind before the next membership sync. */
static size_t boot_zcode_swarm_find_peers(const char *onion,
                                          const uint8_t *noise_fp,
                                          uint64_t *ids, size_t max)
{
    if (!ids || max == 0 || !atomic_load(&s_lock_init))
        return 0;
    boot_zcode_swarm_lock();
    struct net_manager *nm = zcode_swarm_svc && zcode_swarm_svc->msg_processor
        ? zcode_swarm_svc->msg_processor->net_mgr : NULL;
    size_t n = 0;
    if (nm && s_engine && zcode_swarm_work) {
        zcl_mutex_lock(&nm->cs_nodes);
        n = noise_fp
            ? boot_zcode_swarm_noise_peers(nm, s_engine, zcode_swarm_work, noise_fp,
                                           ids, max)
            : boot_zcode_swarm_onion_peers(nm, s_engine, zcode_swarm_work, onion, ids,
                                           max);
        zcl_mutex_unlock(&nm->cs_nodes);
    }
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return n;
}

size_t boot_zcode_swarm_peers_for_onion(const char *onion, uint64_t *ids,
                                        size_t max)
{
    return onion ? boot_zcode_swarm_find_peers(onion, NULL, ids, max) : 0;
}

size_t boot_zcode_swarm_peers_for_noise(const uint8_t fingerprint[32],
                                        uint64_t *ids, size_t max)
{
    return fingerprint
        ? boot_zcode_swarm_find_peers(NULL, fingerprint, ids, max) : 0;
}

bool boot_zcode_swarm_local_noise_fingerprint(uint8_t out[32])
{
    if (!out || !atomic_load(&s_lock_init))
        return false;
    boot_zcode_swarm_lock();
    struct net_manager *nm = zcode_swarm_svc && zcode_swarm_svc->msg_processor
        ? zcode_swarm_svc->msg_processor->net_mgr : NULL;
    bool ok = nm && nm->noise_enabled &&
              v2_identity_public_fingerprint(nm->identity_pub, out);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return ok;
}

bool boot_zcode_swarm_frame(struct msg_processor *mp, struct p2p_node *node,
                            const uint8_t *payload, size_t payload_len,
                            void *ctx)
{
    if (!mp || !node || !payload)
        LOG_FAIL("net.zcode_swarm", "null mp/node/payload");
    if (boot_zcode_swarm_unhosted_frame(mp, node, payload, payload_len, ctx))
        return true;
    boot_zcode_swarm_lock();
    struct vcs_swarm_engine *engine = boot_zcode_swarm_ensure(ctx);
    if (!engine) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        boot_zcode_swarm_drop_log(&s_drop_off_log, "engine not running "
            "(-packagehost off, no package store, or setup failed)");
        return true; /* hosting off: never an offence */
    }
    uint8_t key[33];
    if (!boot_zcode_swarm_peer_key(node, key)) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        boot_zcode_swarm_drop_log(&s_drop_key_log, "peer has no usable "
            "host identity");
        return true; /* never an offence */
    }
    uint64_t peer_id = boot_zcode_swarm_peer_id(node);
    (void)vcs_swarm_engine_peer_add(engine, peer_id, key);
    uint64_t now = (uint64_t)platform_time_wall_time_t();
    int64_t day = (int64_t)now / 86400;
    (void)vcs_zcode_work_node_peer_add(zcode_swarm_work, peer_id);
    if (boot_zcode_swarm_receipt_frame(mp, node, engine, s_book, s_zcode_dir,
                                       payload, payload_len, day)) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return true;
    }
    if (payload_len >= 4 && memcmp(payload, "ZCWS", 4) == 0) {
        enum vcs_zcode_work_node_result wr =
            vcs_zcode_work_node_handle_frame(zcode_swarm_work, peer_id, payload,
                                              payload_len, (int64_t)now);
        if (wr == VCS_ZCODE_WORK_NODE_OK)
            boot_zcode_work_frame_accepted(mp, node, engine, payload,
                                           payload_len, peer_id, day, now);
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        if (wr == VCS_ZCODE_WORK_NODE_OK)
            boot_zcode_swarm_request_tick();
        if (wr != VCS_ZCODE_WORK_NODE_OK)
            LOG_WARN("net.zcode_swarm", "peer %llu work frame refused: %s",
                     (unsigned long long)peer_id, vcs_zcode_work_node_result_string(wr));
        boot_zcode_work_frame_score(mp, node, wr);
        return true;
    }
    struct vcs_swarm_frame_result ev = vcs_swarm_engine_handle_frame(
        engine, peer_id, payload, payload_len, day, now);
    vcs_swarm_engine_schedule_ready(engine, day, now);
    (void)boot_zcode_swarm_drain_node(mp, engine, node);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    boot_zcode_swarm_request_tick();

    boot_zcode_swarm_finish_frame(mp, node, &ev);
    return true;
}

/* The message and timer ticks share throttled work under zcode_swarm_lock_state. */
static void boot_zcode_swarm_periodic(struct msg_processor *mp,
                                      struct vcs_swarm_engine *engine,
                                      struct boot_svc_ctx *svc, int64_t wall)
{
    if (wall - s_last_sync >= ZCODE_SWARM_SYNC_PERIOD_SEC) {
        s_last_sync = wall;
        boot_zcode_swarm_sync_membership(mp, engine, zcode_swarm_work);
    }
    bool due = wall - s_last_tick >= ZCODE_SWARM_TICK_PERIOD_SEC;
    bool woken = atomic_exchange(&s_work_wake_pending, false);
    if (due || woken) {
        if (due) s_last_tick = wall;
        vcs_swarm_engine_tick(engine, wall / 86400, (uint64_t)wall);
        vcs_zcode_work_node_tick(zcode_swarm_work, wall);
        boot_zcode_async_proof_tick(svc, zcode_swarm_work, wall);
        boot_zcode_async_proof_drain_admissions(zcode_swarm_work, wall);
        boot_zcode_work_drain_admissions(wall);
        boot_zcode_work_drain_cancels(wall);
        boot_zcode_work_publish_results(wall);
        boot_zcode_work_observe_results(wall);
        /* Project newly observed RECEIPT_VERIFIED rows in the same tick. */
        boot_zcode_async_proof_tick(svc, zcode_swarm_work, wall);
        if (svc->app_ctx && svc->app_ctx->build_worker && wall + 60 >= s_work_capability_expires)
            (void)boot_zcode_work_refresh(svc, wall);
    }
}

void boot_zcode_swarm_request_tick(void)
{
    atomic_store(&s_work_wake_pending, true);
    if (s_timer_child != SUPERVISOR_INVALID_ID)
        supervisor_request_tick(s_timer_child);
}

/* Under zcode_swarm_lock_state, keep each connection's turn and refused frame. */
struct boot_swarm_drain {
    uint64_t peer;
    bool work;
    size_t len;
    uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
};
static_assert(VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES >= VCS_SWARM_OUTBOUND_FRAME_MAX);
static struct boot_swarm_drain s_drains[VCS_SWARM_MAX_PEERS + VCS_ZCODE_WORK_NODE_MAX_PEERS];
#ifdef ZCL_TESTING
/* Set by the isolated synchronous dispatch fixture. */
extern void (*boot_zcode_swarm_test_before_enqueue)(struct p2p_node *);
void (*boot_zcode_swarm_test_before_enqueue)(struct p2p_node *);
#endif
static struct boot_swarm_drain *boot_swarm_drain_for(
    struct vcs_swarm_engine *engine, uint64_t peer)
{
    struct boot_swarm_drain *slot = NULL;
    for (size_t i = 0; i < sizeof(s_drains) / sizeof(s_drains[0]); ++i) {
        if (s_drains[i].peer == peer) return &s_drains[i];
        if (!s_drains[i].peer) { slot = &s_drains[i]; break; }
    }
    /* Recycle only sessions retired by both membership tables. */
    for (size_t i = 0; !slot && i < sizeof(s_drains) / sizeof(s_drains[0]); ++i)
        if (!vcs_swarm_engine_peer_known(engine, s_drains[i].peer) &&
            !vcs_zcode_work_node_peer_present(zcode_swarm_work, s_drains[i].peer))
            slot = &s_drains[i];
    if (slot) *slot = (struct boot_swarm_drain){.peer = peer};
    return slot;
}

static bool boot_zcode_can_drain(struct p2p_node *node)
{
    zcl_mutex_lock(&node->cs_send);
    bool ready = !net_send_over_budget(node) && !atomic_load(&node->disconnect);
    zcl_mutex_unlock(&node->cs_send); return ready;
}
static bool boot_swarm_take(struct boot_swarm_drain *d, struct vcs_swarm_engine *engine)
{
    uint64_t peer = 0; size_t len = 0;
    bool got = d->work
        ? vcs_zcode_work_node_next_outbound(zcode_swarm_work, d->peer, &peer, d->frame, &len)
        : vcs_swarm_engine_next_outbound(engine, d->peer, &peer, d->frame, &len);
    d->len = got && peer == d->peer ? len : 0; return d->len != 0;
}

struct boot_swarm_send_ctx { struct msg_processor *mp; struct p2p_node *node; const struct boot_swarm_drain *d; };
static bool boot_swarm_enqueue_frame(void *opaque)
{
    const struct boot_swarm_send_ctx *c = opaque;
    if (!p2p_node_begin_message_sized(c->node, "zpkgswm", c->mp->params->pchMessageStart, c->d->len)) return false;
    p2p_node_write_message_data(c->node, c->d->frame, c->d->len);
    return p2p_node_end_message(c->node);
}
static int boot_swarm_drain_send(struct msg_processor *mp, struct p2p_node *node, struct boot_swarm_drain *d)
{
    struct vcs_zcode_work_swarm_message msg;
    struct boot_swarm_send_ctx sc = {mp, node, d};
    bool is_cap = d->work && d->len && vcs_zcode_work_swarm_parse(d->frame, d->len, &msg) &&
                  msg.type == VCS_ZCODE_WORK_SWARM_CAPABILITY;
    if (!is_cap) return boot_swarm_enqueue_frame(&sc) ? 1 : 0;
    bool ok = false, withdrawn = false, drop_unsent = false;
    build_fabric_runtime_send_if_cap_active(zcode_swarm_work, boot_swarm_enqueue_frame, &sc, &ok, &withdrawn, &drop_unsent);
    if (withdrawn) { d->len = 0; d->work = !d->work; return -1; }
    if (!ok && drop_unsent) { d->len = 0; d->work = !d->work; }
    return ok ? 1 : 0;
}
static size_t boot_zcode_swarm_drain_node(struct msg_processor *mp, struct vcs_swarm_engine *engine, struct p2p_node *node)
{
    if (!mp->params || !boot_zcode_swarm_eligible(node)) return 0;
    struct boot_swarm_drain *d = boot_swarm_drain_for(engine, boot_zcode_swarm_peer_id(node));
    if (!d) return 0;
    size_t sent = 0; unsigned empty = 0;
    while (boot_zcode_can_drain(node)) {
        if (!d->len && !boot_swarm_take(d, engine)) { d->work = !d->work; if (++empty == 2) break; continue; }
#ifdef ZCL_TESTING
        if (boot_zcode_swarm_test_before_enqueue) boot_zcode_swarm_test_before_enqueue(node);
#endif
        int rc = boot_swarm_drain_send(mp, node, d);
        if (rc < 0) continue;
        if (rc == 0) return sent;
        d->len = 0; d->work = !d->work; empty = 0; sent++;
    }
    if (empty != 2) return sent;
    return sent + boot_zcode_swarm_receipt_drain(mp, node, engine, s_zcode_dir, (int64_t)platform_time_wall_time_t() / 86400);
}

void boot_zcode_swarm_tick(struct msg_processor *mp, struct p2p_node *node,
                           void *ctx)
{
    if (!mp || !node)
        return;
    boot_fleet_board_tick(mp, node, ctx);
    /* ZRC-0011: a live peer can supply a first-boot state offer asynchronously. */
    state_offer_service_tick();
    flysync_island_tick();
    state_offer_peer_tick(mp, node);
    int64_t wall = (int64_t)platform_time_wall_time_t();
    boot_zcode_swarm_lock();
    struct vcs_swarm_engine *engine = boot_zcode_swarm_ensure(ctx);
    if (engine) {
        /* Register the authenticated session before periodic membership sync. */
        (void)boot_zcode_swarm_add_peer(engine, zcode_swarm_work, node, false);
        boot_zcode_swarm_periodic(mp, engine, ctx, wall);
        (void)boot_zcode_swarm_drain_node(mp, engine, node);
    }
    zcl_mutex_unlock(&zcode_swarm_lock_state);
}

/* Keep idle peers moving. Active downloads without progress must trip NO_PROGRESS. */
static void boot_zcode_swarm_timer_body(struct liveness_contract *self)
{
    (void)self;
    boot_zcode_swarm_lock();
    struct boot_svc_ctx *svc = zcode_swarm_svc;
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    if (!svc || !svc->msg_processor)
        return; /* not wired: nothing legitimate to report */
    struct msg_processor *mp = svc->msg_processor;
    boot_zcode_dht_periodic(mp, svc);
    int64_t wall = (int64_t)platform_time_wall_time_t();
    boot_zcode_swarm_lock();
    if (svc != zcode_swarm_svc) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return; /* shutdown raced us */
    }
    state_offer_peer_pump(mp);
    struct vcs_swarm_engine *engine = boot_zcode_swarm_ensure(svc);
    if (!engine) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        /* Hosting off is a legitimate nothing-to-do; an ensure FAILURE
         * (store closed, alloc) is already logged and is not idleness. */
        if (!GetBoolArg("-packagehost", false))
            supervisor_progress_idle(s_timer_child);
        return;
    }
    boot_zcode_swarm_periodic(mp, engine, svc, wall);
    /* Pin under cs_nodes after the swarm lock, then send outside cs_nodes. */
    size_t sent = 0;
    struct net_manager *nm = mp->net_mgr;
    if (nm) {
        size_t snap_count = 0;
        zcl_mutex_lock(&nm->cs_nodes);
        size_t num = nm->num_nodes;
        struct p2p_node **snap = num ? zcl_malloc(num * sizeof(*snap), "zcode_swarm_snap") : NULL;
        for (size_t i = 0; snap && i < num; i++) {
            struct p2p_node *node = nm->nodes[i];
            if (!node || atomic_load(&node->disconnect))
                continue;
            p2p_node_add_ref(node);
            snap[snap_count++] = node;
        }
        zcl_mutex_unlock(&nm->cs_nodes);
        for (size_t i = 0; i < snap_count; i++) {
            sent += boot_zcode_swarm_drain_node(mp, engine, snap[i]);
            p2p_node_release(snap[i]);
        }
        free(snap);
    }
    size_t active = vcs_swarm_engine_active_downloads(engine);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    /* Finished plugin fetch jobs verify and install here, outside every swarm lock. */
    boot_plugin_fetch_tick();
    if (sent > 0) {
        s_frames_sent += sent;
        supervisor_progress(s_timer_child, (int64_t)s_frames_sent);
    } else if (active == 0) {
        supervisor_progress_idle(s_timer_child);
    }
}

static void boot_zcode_swarm_timer_tick(struct liveness_contract *self)
{
    if (!boot_zcode_callback_enter(NULL, NULL)) return;
    boot_zcode_swarm_timer_body(self);
    boot_zcode_callback_leave();
}

static bool boot_zcode_network_frame(struct msg_processor *mp,
    struct p2p_node *node, const uint8_t *payload, size_t len, void *ctx)
{
    if (!mp || !ctx || !node || atomic_load(&node->disconnect) ||
        !boot_zcode_callback_enter(mp, ctx)) return true;
    bool ok = true;
    if (atomic_load(&s_frontend_ready))
        ok = boot_zcode_swarm_frame(mp, node, payload, len, ctx);
    else (void)state_offer_peer_frame(mp, node, payload, len);
    boot_zcode_callback_leave();
    return ok;
}

static void boot_zcode_network_tick(struct msg_processor *mp,
    struct p2p_node *node, void *ctx)
{
    if (!mp || !ctx || !node || atomic_load(&node->disconnect) ||
        !boot_zcode_callback_enter(mp, ctx)) return;
    if (atomic_load(&s_frontend_ready))
        boot_zcode_swarm_tick(mp, node, ctx);
    boot_zcode_callback_leave();
}

bool boot_zcode_swarm_send_board_catchup(struct msg_processor *mp, struct p2p_node *node)
{
    bool go = atomic_load_explicit(&s_frontend_ready, memory_order_acquire) && mp && node && boot_zcode_swarm_eligible(node);
    if (go) boot_fleet_board_tick(mp, node, NULL);
    return go;
}
#ifdef ZCL_TESTING
void boot_zcode_swarm_test_set_frontend_ready(bool ready)
{ atomic_store_explicit(&s_frontend_ready, ready, memory_order_release); }
bool boot_zcode_swarm_test_work_step(struct boot_svc_ctx *svc, int64_t now, bool refresh)
{
    boot_zcode_swarm_lock();
    zcode_swarm_svc = svc;
    if (svc && svc->datadir && !zcode_swarm_workspace[0])
        (void)snprintf(zcode_swarm_workspace, sizeof(zcode_swarm_workspace), "%s", svc->datadir);
    bool ok = boot_zcode_swarm_ensure(svc) != NULL;
    if (ok && refresh) ok = boot_zcode_work_refresh(svc, now);
    if (ok) { boot_zcode_work_drain_admissions(now); boot_zcode_work_publish_results(now); }
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return ok;
}
#endif
bool boot_zcode_swarm_send_messages(void *ctx, struct p2p_node *node, bool trickle)
{
    bool ok = msg_send_messages(ctx, node, trickle);
    if (!boot_zcode_callback_enter(ctx, NULL)) return ok;
    if (node && boot_zcode_swarm_eligible(node)) {
        state_offer_service_tick();
        flysync_island_tick();
        state_offer_peer_tick(ctx, node);
    }
    (void)boot_zcode_swarm_send_board_catchup((struct msg_processor *)ctx, node);
    boot_zcode_callback_leave();
    return ok;
}

void boot_zcode_swarm_wire_network(struct boot_svc_ctx *svc)
{
    if (!svc || !svc->msg_processor) return;
    boot_zcode_swarm_lock();
    boot_mesh_buffer_budget_start();
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    atomic_store_explicit(&s_frontend_ready, false, memory_order_release);
    pthread_mutex_lock(&s_callback_lock);
    s_callback_svc = svc;
    s_callback_mp = svc->msg_processor;
    pthread_mutex_unlock(&s_callback_lock);
    if (svc->msg_processor->net_mgr)
        svc->msg_processor->net_mgr->local_services |= NODE_STATE_OFFER_LINK;
    msg_processor_set_zcode_swarm(svc->msg_processor,
                                  boot_zcode_network_frame,
                                  boot_zcode_network_tick, svc);
}

void boot_zcode_swarm_wire(struct boot_svc_ctx *svc)
{
    if (!svc || !svc->msg_processor) {
        LOG_ERROR("net.zcode_swarm", "wire: null svc/msg_processor");
        return;
    }
    boot_zcode_swarm_lock();
    boot_mesh_buffer_budget_start();
    zcode_swarm_svc = svc;
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    boot_mesh_status_wire(svc);
    boot_fleet_board_wire(svc);
    mesh_stream_wire(svc);
    boot_mesh_drop_wire(svc);
    boot_mesh_terminal_wire(svc);
    mesh_tunnel_wire(svc); mesh_vpn_wire(svc);
    boot_mesh_game_wire(svc);
    boot_fleet_ledger_wire(svc);
    boot_fleet_board_fleet_wire(svc);
    atomic_store_explicit(&s_frontend_ready, true, memory_order_release);
    liveness_contract_init(&s_timer_contract, "net.zcode_swarm");
    s_timer_contract.on_tick = boot_zcode_swarm_timer_tick;
    supervisor_domains_init();
    s_timer_child = supervisor_register_in_domain(g_net_sup,
                                                  &s_timer_contract);
    if (s_timer_child == SUPERVISOR_INVALID_ID) {
        LOG_ERROR("net.zcode_swarm",
                  "supervisor register failed; swarm is message-driven only");
        return;
    }
    supervisor_set_period(s_timer_child, ZCODE_SWARM_TICK_PERIOD_SEC);
    supervisor_set_deadline(s_timer_child, 30);
    /* A quiet seeder reports idle. Allow a downloader 30 minutes of silence. */
    supervisor_set_progress_max_quiet(s_timer_child, 1800000000);
}

bool boot_zcode_swarm_shutdown(void)
{
    boot_zcode_callbacks_stop();
    atomic_store_explicit(&s_frontend_ready, false, memory_order_release);
    boot_zcode_swarm_lock();
    zcode_swarm_svc = NULL;
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    if (s_timer_child != SUPERVISOR_INVALID_ID) {
        supervisor_unregister(s_timer_child);
        s_timer_child = SUPERVISOR_INVALID_ID;
    }
    boot_zcode_dht_shutdown(); boot_mesh_status_shutdown();
    state_offer_service_shutdown(); boot_fleet_board_shutdown();
    boot_mesh_game_shutdown(); boot_fleet_ledger_shutdown();
    boot_fleet_board_fleet_shutdown(); boot_mesh_terminal_shutdown();
    mesh_vpn_shutdown(); mesh_tunnel_shutdown();
    boot_mesh_drop_shutdown(); mesh_stream_shutdown();
    boot_zcode_swarm_lock();
    vcs_swarm_engine_set_global(NULL); vcs_zcode_work_node_set_global(NULL);
    if (zcode_swarm_work) { build_fabric_runtime_withdraw_work_capability(zcode_swarm_work); vcs_zcode_work_node_free(zcode_swarm_work); zcode_swarm_work = NULL; }
    if (s_engine) { vcs_swarm_engine_free(s_engine); s_engine = NULL; }
    boot_mesh_buffer_budget_release(&s_engine_budget);
    bool budget_drained = boot_mesh_buffer_budget_stop();
    if (s_book) { vcs_service_book_free(s_book); s_book = NULL; }
    if (s_ledger) { vcs_reward_ledger_free(s_ledger); s_ledger = NULL; }
    boot_zcode_swarm_receipt_close();
    s_last_sync = 0; s_last_tick = 0; s_frames_sent = 0;
    memset(s_drains, 0, sizeof(s_drains));
    memset(zcode_swarm_secret, 0, sizeof(zcode_swarm_secret));
    memset(zcode_swarm_pubkey, 0, sizeof(zcode_swarm_pubkey));
    zcode_swarm_key_ready = false; s_work_capability_expires = 0;
    memset(zcode_swarm_workspace, 0, sizeof(zcode_swarm_workspace));
    memset(&zcode_swarm_review_slot, 0, sizeof(zcode_swarm_review_slot));
    memset(zcode_swarm_review_pending, 0, sizeof(zcode_swarm_review_pending));
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return budget_drained;
}
