/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Independent-worker selection for async proof dispatch. */

#include "config/boot_zcode_async_select.h"

#include "base/hex.h"
#include "crypto/common.h"
#include "crypto/sha3.h"
#include "models/build_fabric.h"
#include "models/build_proof_event.h"
#include "util/log_macros.h"
#include "vcs/zcode_work_node.h"

#include <limits.h>
#include <string.h>

#define ASYNC_SELECT_HRW_DOMAIN "zcl.zcode.async_select.hrw.v1"
#define ASYNC_SELECT_RTT_BUCKET_US INT64_C(10000) /* 10 ms locality bucket */
#define ASYNC_SELECT_CAP_CLAMP 64u                /* cap untrusted headroom/slots */

static bool async_capability_allows(
    const struct vcs_zcode_work_capability_v1 *capability,
    const struct db_build_job *job, uint8_t work_kind)
{
    uint8_t toolchain[32];
    return capability &&
        zcl_hex_decode_lower(job->toolchain_sha3, toolchain, 32) &&
        capability->queue_headroom > 0 &&
        capability->max_lease_seconds > 0 &&
        capability->target == VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3 &&
        (capability->work_kinds & (UINT32_C(1) << work_kind)) != 0 &&
        (capability->confinement & VCS_ZCODE_WORK_CONFINEMENT_V1_MASK) ==
            VCS_ZCODE_WORK_CONFINEMENT_V1_MASK &&
        memcmp(capability->toolchain_capsule_root, toolchain, 32) == 0;
}

bool boot_zcode_async_session_lost(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event)
{
    return work && event && event->peer_id != 0 &&
        !vcs_zcode_work_node_peer_present(work, event->peer_id);
}

/* A request whose session dropped is retried like an expired one: its worker
 * may have finished and queued the RESULT to the dead session. */
bool boot_zcode_async_needs_retry(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event, int64_t now)
{
    return (event->deadline_at > 0 && now >= event->deadline_at) ||
        boot_zcode_async_session_lost(work, event);
}

static bool async_peer_encrypted(uint64_t peer_id,
                                 boot_zcode_peer_physics_fn physics_fn,
                                 void *physics_ctx,
                                 struct boot_zcode_peer_physics *phys_out)
{
    memset(phys_out, 0, sizeof(*phys_out));
    if (!physics_fn || !physics_fn(peer_id, physics_ctx, phys_out) ||
        !phys_out->known)
        return false;
    return phys_out->noise_established;
}

static bool async_select_keep_assigned_peer(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event,
    const struct db_build_job *job, uint8_t work_kind, int64_t now,
    bool retry, boot_zcode_peer_physics_fn physics_fn, void *physics_ctx,
    uint64_t *peer_out,
    struct vcs_zcode_work_capability_v1 *capability_out)
{
    struct vcs_zcode_work_capability_v1 cap;
    if (event->peer_id && !retry &&
        vcs_zcode_work_node_peer_capability(work, event->peer_id, now, &cap)) {
        struct boot_zcode_peer_physics phys;
        if (!async_peer_encrypted(event->peer_id, physics_fn, physics_ctx,
                                  &phys))
            return false;
        /* This request already consumed its peer slot. Zero advertised
         * headroom prevents a new lease; it must not evict the live one. */
        uint16_t headroom = cap.queue_headroom;
        if (headroom == 0) cap.queue_headroom = 1;
        bool still_eligible = async_capability_allows(&cap, job, work_kind);
        cap.queue_headroom = headroom;
        if (still_eligible) {
            *peer_out = event->peer_id;
            *capability_out = cap;
            return true;
        }
    }
    return false;
}

struct async_peer_rank {
    int transport_tier; /* 2=direct Noise/TCP, 1=Noise/Tor or unknown */
    int64_t rtt_bucket; /* lower is better; INT64_MAX when unknown */
    uint16_t headroom;  /* clamped [0..64], higher is better */
    uint16_t slots;     /* clamped [0..64], higher is better */
    uint8_t hrw[32];    /* SHA3-256 rendezvous tie-break, higher wins */
};

static uint16_t async_clamp_cap(uint16_t v)
{
    return v > ASYNC_SELECT_CAP_CLAMP ? (uint16_t)ASYNC_SELECT_CAP_CLAMP : v;
}

static void async_compute_rank(
    const char *action_id, uint64_t peer_id,
    const struct vcs_zcode_work_capability_v1 *cap,
    const struct boot_zcode_peer_physics *phys,
    struct async_peer_rank *out)
{
    memset(out, 0, sizeof(*out));
    out->transport_tier = 1;
    out->rtt_bucket = INT64_MAX;
    if (phys && phys->known) {
        out->transport_tier = phys->via_tor ? 1 : 2;
        if (phys->rtt_us > 0)
            out->rtt_bucket = phys->rtt_us / ASYNC_SELECT_RTT_BUCKET_US;
    }
    out->headroom = async_clamp_cap(cap->queue_headroom);
    out->slots = async_clamp_cap(cap->slots);
    uint8_t peer_le[8];
    WriteLE64(peer_le, peer_id);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)ASYNC_SELECT_HRW_DOMAIN,
                   strlen(ASYNC_SELECT_HRW_DOMAIN));
    if (action_id && action_id[0])
        sha3_256_write(&ctx, (const uint8_t *)action_id, strlen(action_id));
    sha3_256_write(&ctx, peer_le, sizeof(peer_le));
    sha3_256_finalize(&ctx, out->hrw);
}

static bool async_rank_better(const struct async_peer_rank *cand,
                              const struct async_peer_rank *best)
{
    if (cand->transport_tier != best->transport_tier)
        return cand->transport_tier > best->transport_tier;
    if (cand->rtt_bucket != best->rtt_bucket)
        return cand->rtt_bucket < best->rtt_bucket;
    if (cand->headroom != best->headroom)
        return cand->headroom > best->headroom;
    if (cand->slots != best->slots)
        return cand->slots > best->slots;
    return memcmp(cand->hrw, best->hrw, sizeof(cand->hrw)) > 0;
}

static bool async_peer_pass_eligible(
    const struct db_build_proof_event *event,
    const struct db_build_job *job, uint8_t work_kind,
    bool retry, size_t pass, uint64_t peer_id,
    struct vcs_zcode_work_capability_v1 *cap)
{
    if (retry && peer_id == event->peer_id)
        return false;
    /* Prefer signed free headroom. On the second retry pass, a different peer
     * may be probed despite stale signed zero headroom (grants no authority). */
    uint16_t headroom = cap->queue_headroom;
    if (retry && pass == 1 && headroom == 0)
        cap->queue_headroom = 1;
    bool eligible = async_capability_allows(cap, job, work_kind);
    cap->queue_headroom = headroom;
    return eligible;
}

static bool async_select_from_capable_peers(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event,
    const struct db_build_job *job, uint8_t work_kind, int64_t now,
    bool retry, boot_zcode_peer_physics_fn physics_fn, void *physics_ctx,
    uint64_t *peer_out, struct vcs_zcode_work_capability_v1 *capability_out)
{
    uint64_t peers[VCS_ZCODE_WORK_NODE_MAX_PEERS];
    struct vcs_zcode_work_capability_v1 capabilities[
        VCS_ZCODE_WORK_NODE_MAX_PEERS];
    size_t count = vcs_zcode_work_node_capable_peers(
        work, now, peers, capabilities, VCS_ZCODE_WORK_NODE_MAX_PEERS);
    size_t passes = retry ? 2 : 1;
    for (size_t pass = 0; pass < passes; pass++) {
        bool found = false;
        size_t best_idx = 0;
        struct async_peer_rank best_rank;
        for (size_t i = 0; i < count; i++) {
            struct boot_zcode_peer_physics phys;
            if (!async_peer_pass_eligible(event, job, work_kind, retry, pass,
                                          peers[i], &capabilities[i]) ||
                !async_peer_encrypted(peers[i], physics_fn, physics_ctx, &phys))
                continue;
            struct async_peer_rank rank;
            async_compute_rank(event->action_id, peers[i], &capabilities[i],
                               &phys, &rank);
            if (!found || async_rank_better(&rank, &best_rank)) {
                found = true;
                best_idx = i;
                best_rank = rank;
            }
        }
        if (found) {
            *peer_out = peers[best_idx];
            *capability_out = capabilities[best_idx];
            return true;
        }
    }
    return false;
}

static void async_clear_outputs(
    uint64_t *peer_out, struct vcs_zcode_work_capability_v1 *capability_out)
{
    if (peer_out)
        *peer_out = 0u;
    if (capability_out)
        memset(capability_out, 0, sizeof(*capability_out));
}

bool boot_zcode_async_select_peer_scored(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event,
    const struct db_build_job *job, uint8_t work_kind, int64_t now,
    boot_zcode_peer_physics_fn physics_fn, void *physics_ctx,
    uint64_t *peer_out, struct vcs_zcode_work_capability_v1 *capability_out)
{
    async_clear_outputs(peer_out, capability_out);
    if (!work || !event || !job || !physics_fn || !peer_out || !capability_out)
        return false;
    bool retry = boot_zcode_async_needs_retry(work, event, now);
    if (async_select_keep_assigned_peer(
            work, event, job, work_kind, now, retry, physics_fn, physics_ctx,
            peer_out, capability_out))
        return true;
    return async_select_from_capable_peers(
        work, event, job, work_kind, now, retry, physics_fn, physics_ctx,
        peer_out, capability_out);
}

static bool async_offline_unscored_physics(
    uint64_t peer_id, void *ctx, struct boot_zcode_peer_physics *out)
{
    (void)peer_id;
    (void)ctx;
    memset(out, 0, sizeof(*out));
    out->known = true;
    out->noise_established = true;
    out->via_tor = true;
    return true;
}

bool boot_zcode_async_select_peer(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event,
    const struct db_build_job *job, uint8_t work_kind, int64_t now,
    uint64_t *peer_out, struct vcs_zcode_work_capability_v1 *capability_out)
{
    return boot_zcode_async_select_peer_scored(
        work, event, job, work_kind, now, async_offline_unscored_physics, NULL,
        peer_out, capability_out);
}

const char *boot_zcode_async_log_no_peer(
    struct vcs_zcode_work_node *work, const struct db_build_job *job,
    const char *action_id, int64_t now)
{
    uint64_t peers[VCS_ZCODE_WORK_NODE_MAX_PEERS];
    struct vcs_zcode_work_capability_v1 caps[VCS_ZCODE_WORK_NODE_MAX_PEERS];
    size_t capable = vcs_zcode_work_node_capable_peers(
        work, now, peers, caps, VCS_ZCODE_WORK_NODE_MAX_PEERS);
    char peer_toolchain[65];
    peer_toolchain[0] = '\0';
    bool toolchain_match = false;
    const char *job_toolchain =
        job && job->toolchain_sha3[0] ? job->toolchain_sha3 : "none";
    if (capable > 0)
        zcl_hex_encode(caps[0].toolchain_capsule_root, 32, peer_toolchain);
    for (size_t i = 0; i < capable; i++) {
        char hex[65];
        zcl_hex_encode(caps[i].toolchain_capsule_root, 32, hex);
        if (strcmp(hex, job_toolchain) == 0) {
            toolchain_match = true;
            break;
        }
    }
    const char *reason = capable == 0 ? "no-capable-worker" :
        toolchain_match ? "worker-busy-or-target-mismatch" :
        "toolchain-capsule-mismatch";
    const char *next = capable == 0
        ? "z23 join"
        : "run zcode work toolchain here and on the proving node";
    LOG_WARN("net.zcode_async",
             "Work was not sent: no suitable worker is available. "
             "Follow next_action below. action=%s stage=peer_selection "
             "reason=%s capable=%zu job_toolchain=%s "
             "peer0_toolchain=%s next_action=%s",
             action_id, reason, capable, job_toolchain,
             peer_toolchain[0] ? peer_toolchain : "none", next);
    return next;
}
