/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * vcs_devloop_publication: the publication advance state machine's
 * artifact phases, one function per phase transition
 * (waiting-acceptance through workspace-published), each idempotent and
 * re-derivable from the receipt chain alone. The network tail of the
 * machine (provider announcement, storage acks, and the
 * source-reproduction ack) lives in vcs_devloop_publication_acks.c;
 * both translation units share their queue/lock/receipt-publish tail
 * through vcs_devloop_publication_priv.h. See vcs/vcs_devloop.h for the
 * public contract; vcs_devloop.c owns the job queue, the receipt codec,
 * and chain reconstruction that these steps call through
 * vcs_devloop_priv.h. */

#define _GNU_SOURCE

#include "vcs/vcs_devloop.h"
#include "vcs_devloop_priv.h"
#include "vcs_devloop_publication_priv.h"
#include "base/bytes.h"
#include "vcs/vcs.h"
#include "vcs/vcs_commit.h"
#include "vcs/vcs_index.h"
#include "vcs/vcs_manifest.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_lane.h"
#include "vcs/zcode_accepted_work.h"
#include "vcs/zcode_accepted_work_bundle.h"
#include "vcs/package_mapping.h"
#include "vcs/package_release.h"
#include "vcs/zcode_commons.h"
#include "vcs/zcode_dht_record.h"
#include "vcs/build_action.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "platform/directory_compat.h"
#include "platform/private_file.h"
#include "platform/process_lock.h"
#include "platform/time_compat.h"
#include "storage/event_log.h"
#include "util/log_macros.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Resolve the two well-known queue paths and take the publication queue
 * lock in one step. Declared in vcs_devloop_publication_priv.h: the
 * acks TU's advance_* steps share this prologue. */
bool publication_queue_open(const char *repo_root,
                                   char lock_path[PATH_MAX],
                                   char log_path[PATH_MAX],
                                   struct platform_process_lock *queue_lock)
{
    return publication_queue_path(repo_root, "publication.lock", lock_path,
                                  PATH_MAX) &&
           publication_queue_path(repo_root, "publication.receipts.log",
                                  log_path, PATH_MAX) &&
           publication_queue_lock_acquire(queue_lock, lock_path);
}

/* The publication phase enum is one linear progression
 * (WAITING_ACCEPTANCE=1..SOURCE_REPRODUCED=9): "at or past phase X" is a
 * numeric range test. Declared in vcs_devloop_publication_priv.h: the
 * acks TU's phase guards share this test. */
bool
publication_phase_between(enum vcs_devloop_publication_phase phase,
                          enum vcs_devloop_publication_phase lo,
                          enum vcs_devloop_publication_phase hi)
{
    return phase >= lo && phase <= hi;
}

bool
publication_receipt_phase_known(enum vcs_devloop_publication_phase phase)
{
    return publication_phase_between(
        phase, VCS_DEVLOOP_PUBLICATION_PHASE_WAITING_ACCEPTANCE,
        VCS_DEVLOOP_PUBLICATION_PHASE_SOURCE_REPRODUCED);
}

/* Serialize, store, and append-to-log a freshly built publication receipt.
 * Every advance_* step ends this same way: seal the receipt as an object,
 * then make it discoverable in the append-only receipts log. Declared in
 * vcs_devloop_publication_priv.h: the acks TU's advance_* steps share
 * this tail. */
bool publication_receipt_publish(
    const char *repo_root, const char *log_path,
    const struct vcs_devloop_publication_receipt *receipt,
    uint8_t receipt_root_out[32])
{
    uint8_t wire[VCS_DEV_PUBLICATION_RECEIPT_WIRE_BYTES];
    bool ok = publication_receipt_serialize(receipt, wire) &&
              vcs_object_put_repair(repo_root, wire, sizeof(wire),
                                    VCS_TAG_PUBLICATION_RECEIPT,
                                    receipt_root_out, NULL);
    event_log_t *log = ok ? event_log_open(log_path) : NULL;
    if (ok)
        ok = log && event_log_append(log, EV_VCS_PUBLICATION_RECEIPT,
                                     receipt_root_out, 32) != UINT64_MAX;
    if (log)
        event_log_close(log);
    return ok;
}

bool vcs_devloop_publication_advance_waiting_acceptance(
    const char *repo_root, const uint8_t job_root[32],
    uint8_t receipt_root_out[32], bool *reused_out)
{
    if (reused_out)
        *reused_out = false;
    if (!repo_root || !repo_root[0] || !job_root || !receipt_root_out)
        return false;
    struct vcs_devloop_publication_job job;
    if (!vcs_devloop_publication_job_load(repo_root, job_root, &job) ||
        !vcs_devloop_publication_job_is_queued(repo_root, job_root))
        return false;
    char lock_path[PATH_MAX], log_path[PATH_MAX];
    if (!publication_queue_path(repo_root, "publication.lock", lock_path,
                                sizeof(lock_path)) ||
        !publication_queue_path(repo_root, "publication.receipts.log",
                                log_path, sizeof(log_path)))
        return false;
    struct platform_process_lock queue_lock;
    if (!publication_queue_lock_acquire(&queue_lock, lock_path)) {
        return false;
    }
    struct vcs_devloop_publication_receipt current;
    uint8_t current_root[32];
    bool have_current = vcs_devloop_publication_progress_load(
        repo_root, job_root, &current, current_root);
    if (have_current && publication_receipt_phase_known(current.phase)) {
        memcpy(receipt_root_out, current_root, 32);
        if (reused_out)
            *reused_out = true;
        platform_process_lock_release(&queue_lock);
        return true;
    }
    struct vcs_devloop_publication_receipt receipt = {
        .version = VCS_DEVLOOP_PUBLICATION_RECEIPT_VERSION,
        .phase = VCS_DEVLOOP_PUBLICATION_PHASE_WAITING_ACCEPTANCE,
    };
    memcpy(receipt.job_root, job_root, 32);
    if (have_current)
        memcpy(receipt.predecessor_receipt_root, current_root, 32);
    bool ok = publication_receipt_publish(repo_root, log_path, &receipt,
                                          receipt_root_out);
    platform_process_lock_release(&queue_lock);
    return ok;
}

/* Commit the reused receipt root (when the candidate matched) and release
 * this advance_* call's queue lock -- the shared tail of a reuse branch that
 * holds no mapping set. */
static bool publication_reuse_exit(bool same, uint8_t receipt_root_out[32],
                                   const uint8_t current_root[32],
                                   bool *reused_out,
                                   struct platform_process_lock *queue_lock)
{
    if (same) {
        memcpy(receipt_root_out, current_root, 32);
        if (reused_out)
            *reused_out = true;
    }
    platform_process_lock_release(queue_lock);
    return same;
}

static bool
publication_proven_work_matches_mapping(const char *repo_root,
                                        const uint8_t mapping_set_root[32],
                                        const uint8_t accepted_work_root[32])
{
    struct vcs_package_mapping_set set;
    bool same =
        vcs_package_mapping_set_load(repo_root, mapping_set_root, &set) &&
        memcmp(set.lane_receipt_root, accepted_work_root, 32) == 0;
    vcs_package_mapping_set_free(&set);
    return same;
}

static bool publication_proven_work_matches_release(
    const char *repo_root,
    const struct vcs_devloop_publication_receipt *current,
    const uint8_t accepted_work_root[32])
{
    struct publication_artifact_chain chain;
    return publication_artifact_chain_load(repo_root, current, &chain) &&
           chain.release_published && chain.mapping_ready &&
           publication_proven_work_matches_mapping(
               repo_root, chain.mapping.artifact_root, accepted_work_root);
}

static bool publication_advance_proven_work_args_valid(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t accepted_work_root[32], const uint8_t *receipt_root_out,
    struct vcs_devloop_publication_job *job, int64_t now_unix)
{
    return repo_root && repo_root[0] && job_root && accepted_work_root &&
           receipt_root_out &&
           vcs_devloop_publication_job_load(repo_root, job_root, job) &&
           vcs_devloop_publication_job_is_queued(repo_root, job_root) &&
           publication_accepted_work_valid(repo_root, job, accepted_work_root,
                                           now_unix);
}

bool vcs_devloop_publication_advance_proven_work(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t accepted_work_root[32], int64_t now_unix,
    uint8_t receipt_root_out[32], bool *reused_out)
{
    if (reused_out)
        *reused_out = false;
    struct vcs_devloop_publication_job job;
    if (!publication_advance_proven_work_args_valid(
            repo_root, job_root, accepted_work_root, receipt_root_out, &job,
            now_unix))
        return false;
    char lock_path[PATH_MAX], log_path[PATH_MAX];
    struct platform_process_lock queue_lock;
    if (!publication_queue_open(repo_root, lock_path, log_path, &queue_lock))
        return false;
    struct vcs_devloop_publication_receipt current;
    uint8_t current_root[32];
    bool have_current = vcs_devloop_publication_progress_load(
        repo_root, job_root, &current, current_root);
    if (have_current &&
        publication_phase_between(
            current.phase, VCS_DEVLOOP_PUBLICATION_PHASE_RELEASE_PUBLISHED,
            VCS_DEVLOOP_PUBLICATION_PHASE_SOURCE_REPRODUCED)) {
        bool same = publication_proven_work_matches_release(
            repo_root, &current, accepted_work_root);
        return publication_reuse_exit(same, receipt_root_out, current_root,
                                      reused_out, &queue_lock);
    }
    if (have_current &&
        current.phase ==
            VCS_DEVLOOP_PUBLICATION_PHASE_PACKAGE_MAPPING_READY) {
        bool same = publication_proven_work_matches_mapping(
            repo_root, current.artifact_root, accepted_work_root);
        return publication_reuse_exit(same, receipt_root_out, current_root,
                                      reused_out, &queue_lock);
    }
    if (have_current &&
        current.phase == VCS_DEVLOOP_PUBLICATION_PHASE_ACCEPTED_LANE_BOUND) {
        bool same =
            memcmp(current.artifact_root, accepted_work_root, 32) == 0;
        return publication_reuse_exit(same, receipt_root_out, current_root,
                                      reused_out, &queue_lock);
    }
    if (!have_current ||
        current.phase != VCS_DEVLOOP_PUBLICATION_PHASE_WAITING_ACCEPTANCE) {
        platform_process_lock_release(&queue_lock);
        return false;
    }
    struct vcs_devloop_publication_receipt receipt = {
        .version = VCS_DEVLOOP_PUBLICATION_RECEIPT_VERSION,
        .phase = VCS_DEVLOOP_PUBLICATION_PHASE_ACCEPTED_LANE_BOUND,
    };
    memcpy(receipt.job_root, job_root, 32);
    memcpy(receipt.predecessor_receipt_root, current_root, 32);
    memcpy(receipt.artifact_root, accepted_work_root, 32);
    bool ok = publication_receipt_publish(repo_root, log_path, &receipt,
                                          receipt_root_out);
    platform_process_lock_release(&queue_lock);
    return ok;
}

/* Commit the reused receipt root (when the candidate matched) and release
 * this advance_* call's queue lock and mapping set -- the shared tail of
 * every reuse branch in advance_package_mapping. */
static bool publication_mapping_reuse_exit(
    bool same, uint8_t receipt_root_out[32], const uint8_t current_root[32],
    bool *reused_out, struct platform_process_lock *queue_lock,
    struct vcs_package_mapping_set *set)
{
    if (same) {
        memcpy(receipt_root_out, current_root, 32);
        if (reused_out)
            *reused_out = true;
    }
    platform_process_lock_release(queue_lock);
    vcs_package_mapping_set_free(set);
    return same;
}

static bool publication_advance_mapping_args_valid(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], const uint8_t *receipt_root_out,
    struct vcs_devloop_publication_job *job,
    struct vcs_package_mapping_set *set)
{
    return repo_root && repo_root[0] && job_root && mapping_set_root &&
           receipt_root_out &&
           vcs_devloop_publication_job_load(repo_root, job_root, job) &&
           vcs_devloop_publication_job_is_queued(repo_root, job_root) &&
           publication_mapping_valid(repo_root, job, mapping_set_root, set);
}

static bool publication_mapping_matches_current_release(
    const char *repo_root,
    const struct vcs_devloop_publication_receipt *current,
    const uint8_t mapping_set_root[32])
{
    struct publication_artifact_chain chain;
    return publication_artifact_chain_load(repo_root, current, &chain) &&
           chain.release_published && chain.mapping_ready &&
           memcmp(chain.mapping.artifact_root, mapping_set_root, 32) == 0;
}

static bool publication_mapping_accepted_lane_bound(
    const struct vcs_devloop_publication_receipt *current, bool have_current,
    const struct vcs_package_mapping_set *set)
{
    return have_current &&
           current->phase ==
               VCS_DEVLOOP_PUBLICATION_PHASE_ACCEPTED_LANE_BOUND &&
           memcmp(current->artifact_root, set->lane_receipt_root, 32) == 0;
}

bool vcs_devloop_publication_advance_package_mapping(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], uint64_t bytes_scanned,
    uint32_t new_chunks, uint32_t reused_chunks, uint8_t receipt_root_out[32],
    bool *reused_out)
{
    if (reused_out)
        *reused_out = false;
    struct vcs_devloop_publication_job job;
    struct vcs_package_mapping_set set;
    if (!publication_advance_mapping_args_valid(repo_root, job_root,
                                                mapping_set_root,
                                                receipt_root_out, &job, &set))
        return false;
    char lock_path[PATH_MAX], log_path[PATH_MAX];
    struct platform_process_lock queue_lock;
    if (!publication_queue_open(repo_root, lock_path, log_path,
                                &queue_lock)) {
        vcs_package_mapping_set_free(&set);
        return false;
    }
    struct vcs_devloop_publication_receipt current;
    uint8_t current_root[32];
    bool have_current = vcs_devloop_publication_progress_load(
        repo_root, job_root, &current, current_root);
    if (have_current &&
        publication_phase_between(
            current.phase, VCS_DEVLOOP_PUBLICATION_PHASE_RELEASE_PUBLISHED,
            VCS_DEVLOOP_PUBLICATION_PHASE_SOURCE_REPRODUCED)) {
        bool same = publication_mapping_matches_current_release(
            repo_root, &current, mapping_set_root);
        return publication_mapping_reuse_exit(same, receipt_root_out,
                                              current_root, reused_out,
                                              &queue_lock, &set);
    }
    if (have_current &&
        current.phase ==
            VCS_DEVLOOP_PUBLICATION_PHASE_PACKAGE_MAPPING_READY) {
        bool same = memcmp(current.artifact_root, mapping_set_root, 32) == 0;
        return publication_mapping_reuse_exit(same, receipt_root_out,
                                              current_root, reused_out,
                                              &queue_lock, &set);
    }
    if (!publication_mapping_accepted_lane_bound(&current, have_current,
                                                 &set)) {
        platform_process_lock_release(&queue_lock);
        vcs_package_mapping_set_free(&set);
        return false;
    }
    struct vcs_devloop_publication_receipt receipt = {
        .version = VCS_DEVLOOP_PUBLICATION_RECEIPT_VERSION,
        .phase = VCS_DEVLOOP_PUBLICATION_PHASE_PACKAGE_MAPPING_READY,
        .bytes_scanned = bytes_scanned,
        .new_chunks = new_chunks,
        .reused_chunks = reused_chunks,
    };
    memcpy(receipt.job_root, job_root, 32);
    memcpy(receipt.predecessor_receipt_root, current_root, 32);
    memcpy(receipt.artifact_root, mapping_set_root, 32);
    bool ok = publication_receipt_publish(repo_root, log_path, &receipt,
                                          receipt_root_out);
    platform_process_lock_release(&queue_lock);
    vcs_package_mapping_set_free(&set);
    return ok;
}

static bool publication_release_matches_current(
    const char *repo_root,
    const struct vcs_devloop_publication_receipt *current,
    const uint8_t release_root[32], const uint8_t mapping_set_root[32])
{
    struct publication_artifact_chain chain;
    return publication_artifact_chain_load(repo_root, current, &chain) &&
           chain.release_published && chain.mapping_ready &&
           memcmp(chain.release.artifact_root, release_root, 32) == 0 &&
           memcmp(chain.mapping.artifact_root, mapping_set_root, 32) == 0;
}

static bool publication_advance_release_args_valid(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], const uint8_t release_root[32],
    const uint8_t receipt_root_out[32],
    struct vcs_devloop_publication_job *job,
    struct vcs_package_mapping_set *set)
{
    return repo_root && repo_root[0] && job_root && mapping_set_root &&
           release_root && receipt_root_out &&
           zcl_bytes_any_set(release_root, 32) &&
           vcs_devloop_publication_job_load(repo_root, job_root, job) &&
           vcs_devloop_publication_job_is_queued(repo_root, job_root) &&
           publication_mapping_valid(repo_root, job, mapping_set_root, set);
}

bool vcs_devloop_publication_advance_release(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], const uint8_t release_root[32],
    uint8_t receipt_root_out[32], bool *reused_out)
{
    if (reused_out)
        *reused_out = false;
    struct vcs_devloop_publication_job job;
    struct vcs_package_mapping_set set;
    if (!publication_advance_release_args_valid(
            repo_root, job_root, mapping_set_root, release_root,
            receipt_root_out, &job, &set))
        return false;
    char lock_path[PATH_MAX], log_path[PATH_MAX];
    struct platform_process_lock queue_lock;
    if (!publication_queue_open(repo_root, lock_path, log_path,
                                &queue_lock)) {
        vcs_package_mapping_set_free(&set);
        return false;
    }
    struct vcs_devloop_publication_receipt current;
    uint8_t current_root[32];
    bool have_current = vcs_devloop_publication_progress_load(
        repo_root, job_root, &current, current_root);
    if (have_current &&
        publication_phase_between(
            current.phase, VCS_DEVLOOP_PUBLICATION_PHASE_RELEASE_PUBLISHED,
            VCS_DEVLOOP_PUBLICATION_PHASE_SOURCE_REPRODUCED)) {
        bool same = publication_release_matches_current(
            repo_root, &current, release_root, mapping_set_root);
        if (same) {
            memcpy(receipt_root_out, current_root, 32);
            if (reused_out)
                *reused_out = true;
        }
        platform_process_lock_release(&queue_lock);
        vcs_package_mapping_set_free(&set);
        return same;
    }
    bool mapped = have_current &&
                  current.phase ==
                      VCS_DEVLOOP_PUBLICATION_PHASE_PACKAGE_MAPPING_READY &&
                  memcmp(current.artifact_root, mapping_set_root, 32) == 0;
    if (!mapped) {
        platform_process_lock_release(&queue_lock);
        vcs_package_mapping_set_free(&set);
        return false;
    }
    struct vcs_devloop_publication_receipt receipt = {
        .version = VCS_DEVLOOP_PUBLICATION_RECEIPT_VERSION,
        .phase = VCS_DEVLOOP_PUBLICATION_PHASE_RELEASE_PUBLISHED,
        .bytes_scanned = current.bytes_scanned,
        .new_chunks = current.new_chunks,
        .reused_chunks = current.reused_chunks,
    };
    memcpy(receipt.job_root, job_root, 32);
    memcpy(receipt.predecessor_receipt_root, current_root, 32);
    memcpy(receipt.artifact_root, release_root, 32);
    bool ok = publication_receipt_publish(repo_root, log_path, &receipt,
                                          receipt_root_out);
    platform_process_lock_release(&queue_lock);
    vcs_package_mapping_set_free(&set);
    return ok;
}

static bool publication_advance_passport_args_valid(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], const uint8_t release_root[32],
    const uint8_t passport_root[32], const uint8_t *receipt_root_out,
    struct vcs_devloop_publication_job *job,
    struct vcs_package_mapping_set *set)
{
    return repo_root && repo_root[0] && job_root && mapping_set_root &&
           release_root && passport_root && receipt_root_out &&
           zcl_bytes_any_set(release_root, 32) &&
           zcl_bytes_any_set(passport_root, 32) &&
           vcs_devloop_publication_job_load(repo_root, job_root, job) &&
           vcs_devloop_publication_job_is_queued(repo_root, job_root) &&
           publication_mapping_valid(repo_root, job, mapping_set_root, set);
}

static bool publication_passport_matches_current(
    const char *repo_root,
    const struct vcs_devloop_publication_receipt *current,
    const uint8_t passport_root[32], const uint8_t release_root[32],
    const uint8_t mapping_set_root[32])
{
    struct publication_artifact_chain chain;
    return publication_artifact_chain_load(repo_root, current, &chain) &&
           chain.passport_published && chain.release_published &&
           chain.mapping_ready &&
           memcmp(chain.passport.artifact_root, passport_root, 32) == 0 &&
           memcmp(chain.release.artifact_root, release_root, 32) == 0 &&
           memcmp(chain.mapping.artifact_root, mapping_set_root, 32) == 0;
}

/* The predecessor receipt for a passport advance must be the release
 * receipt for this exact release, itself chained to this exact mapping. */
static bool publication_passport_release_ready(
    const char *repo_root,
    const struct vcs_devloop_publication_receipt *current, bool have_current,
    const uint8_t release_root[32], const uint8_t mapping_set_root[32])
{
    struct vcs_devloop_publication_receipt mapping_receipt;
    return have_current &&
           current->phase ==
               VCS_DEVLOOP_PUBLICATION_PHASE_RELEASE_PUBLISHED &&
           memcmp(current->artifact_root, release_root, 32) == 0 &&
           vcs_devloop_publication_receipt_load(
               repo_root, current->predecessor_receipt_root,
               &mapping_receipt) &&
           mapping_receipt.phase ==
               VCS_DEVLOOP_PUBLICATION_PHASE_PACKAGE_MAPPING_READY &&
           memcmp(mapping_receipt.artifact_root, mapping_set_root, 32) == 0;
}

bool vcs_devloop_publication_advance_passport(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], const uint8_t release_root[32],
    const uint8_t passport_root[32], uint8_t receipt_root_out[32],
    bool *reused_out)
{
    if (reused_out)
        *reused_out = false;
    struct vcs_devloop_publication_job job;
    struct vcs_package_mapping_set set;
    if (!publication_advance_passport_args_valid(
            repo_root, job_root, mapping_set_root, release_root,
            passport_root, receipt_root_out, &job, &set))
        return false;
    char lock_path[PATH_MAX], log_path[PATH_MAX];
    struct platform_process_lock queue_lock;
    if (!publication_queue_open(repo_root, lock_path, log_path,
                                &queue_lock)) {
        vcs_package_mapping_set_free(&set);
        return false;
    }
    struct vcs_devloop_publication_receipt current;
    uint8_t current_root[32];
    bool have_current = vcs_devloop_publication_progress_load(
        repo_root, job_root, &current, current_root);
    if (have_current &&
        publication_phase_between(
            current.phase, VCS_DEVLOOP_PUBLICATION_PHASE_PASSPORT_PUBLISHED,
            VCS_DEVLOOP_PUBLICATION_PHASE_SOURCE_REPRODUCED)) {
        bool same = publication_passport_matches_current(
            repo_root, &current, passport_root, release_root,
            mapping_set_root);
        return publication_mapping_reuse_exit(same, receipt_root_out,
                                              current_root, reused_out,
                                              &queue_lock, &set);
    }
    if (!publication_passport_release_ready(repo_root, &current, have_current,
                                            release_root, mapping_set_root)) {
        platform_process_lock_release(&queue_lock);
        vcs_package_mapping_set_free(&set);
        return false;
    }
    struct vcs_devloop_publication_receipt receipt = {
        .version = VCS_DEVLOOP_PUBLICATION_RECEIPT_VERSION,
        .phase = VCS_DEVLOOP_PUBLICATION_PHASE_PASSPORT_PUBLISHED,
        .bytes_scanned = current.bytes_scanned,
        .new_chunks = current.new_chunks,
        .reused_chunks = current.reused_chunks,
    };
    memcpy(receipt.job_root, job_root, 32);
    memcpy(receipt.predecessor_receipt_root, current_root, 32);
    memcpy(receipt.artifact_root, passport_root, 32);
    bool ok = publication_receipt_publish(repo_root, log_path, &receipt,
                                          receipt_root_out);
    platform_process_lock_release(&queue_lock);
    vcs_package_mapping_set_free(&set);
    return ok;
}

static bool publication_advance_workspace_args_valid(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], const uint8_t release_root[32],
    const uint8_t passport_root[32], const uint8_t workspace_root[32],
    uint8_t receipt_root_out[32])
{
    return repo_root && repo_root[0] && job_root && mapping_set_root &&
           release_root && passport_root && workspace_root &&
           receipt_root_out && zcl_bytes_any_set(release_root, 32) &&
           zcl_bytes_any_set(passport_root, 32) &&
           zcl_bytes_any_set(workspace_root, 32);
}

static bool publication_workspace_chain_same(
    const struct publication_artifact_chain *chain,
    const uint8_t workspace_root[32], const uint8_t passport_root[32],
    const uint8_t release_root[32], const uint8_t mapping_set_root[32])
{
    return chain->workspace_published && chain->passport_published &&
           chain->release_published && chain->mapping_ready &&
           memcmp(chain->workspace.artifact_root, workspace_root, 32) == 0 &&
           memcmp(chain->passport.artifact_root, passport_root, 32) == 0 &&
           memcmp(chain->release.artifact_root, release_root, 32) == 0 &&
           memcmp(chain->mapping.artifact_root, mapping_set_root, 32) == 0;
}

static bool publication_workspace_chain_passported(
    const struct publication_artifact_chain *chain,
    const uint8_t passport_root[32], const uint8_t release_root[32],
    const uint8_t mapping_set_root[32])
{
    return chain->passport_published && chain->release_published &&
           chain->mapping_ready &&
           memcmp(chain->passport.artifact_root, passport_root, 32) == 0 &&
           memcmp(chain->release.artifact_root, release_root, 32) == 0 &&
           memcmp(chain->mapping.artifact_root, mapping_set_root, 32) == 0;
}

static bool publication_advance_workspace_publish_locked(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], const uint8_t release_root[32],
    const uint8_t passport_root[32], const uint8_t workspace_root[32],
    const char *log_path, struct platform_process_lock *queue_lock,
    uint8_t receipt_root_out[32], bool *reused_out)
{
    struct vcs_devloop_publication_receipt current;
    uint8_t current_root[32];
    bool have_current = vcs_devloop_publication_progress_load(
        repo_root, job_root, &current, current_root);
    struct publication_artifact_chain chain;
    bool chained = have_current && publication_artifact_chain_load(
                                       repo_root, &current, &chain);
    if (chained &&
        publication_phase_between(
            current.phase, VCS_DEVLOOP_PUBLICATION_PHASE_WORKSPACE_PUBLISHED,
            VCS_DEVLOOP_PUBLICATION_PHASE_SOURCE_REPRODUCED)) {
        bool same = publication_workspace_chain_same(&chain, workspace_root,
            passport_root, release_root, mapping_set_root);
        if (same) {
            memcpy(receipt_root_out, current_root, 32);
            if (reused_out)
                *reused_out = true;
        }
        platform_process_lock_release(queue_lock);
        return same;
    }
    bool passported =
        chained &&
        current.phase == VCS_DEVLOOP_PUBLICATION_PHASE_PASSPORT_PUBLISHED &&
        publication_workspace_chain_passported(&chain, passport_root,
                                               release_root, mapping_set_root);
    if (!passported) {
        platform_process_lock_release(queue_lock);
        return false;
    }
    struct vcs_devloop_publication_receipt receipt = {
        .version = VCS_DEVLOOP_PUBLICATION_RECEIPT_VERSION,
        .phase = VCS_DEVLOOP_PUBLICATION_PHASE_WORKSPACE_PUBLISHED,
        .bytes_scanned = current.bytes_scanned,
        .new_chunks = current.new_chunks,
        .reused_chunks = current.reused_chunks,
    };
    memcpy(receipt.job_root, job_root, 32);
    memcpy(receipt.predecessor_receipt_root, current_root, 32);
    memcpy(receipt.artifact_root, workspace_root, 32);
    bool ok = publication_receipt_publish(repo_root, log_path, &receipt,
                                          receipt_root_out);
    platform_process_lock_release(queue_lock);
    return ok;
}

bool vcs_devloop_publication_advance_workspace(
    const char *repo_root, const uint8_t job_root[32],
    const uint8_t mapping_set_root[32], const uint8_t release_root[32],
    const uint8_t passport_root[32], const uint8_t workspace_root[32],
    uint8_t receipt_root_out[32], bool *reused_out)
{
    if (reused_out)
        *reused_out = false;
    struct vcs_devloop_publication_job job;
    struct vcs_package_mapping_set set;
    if (!publication_advance_workspace_args_valid(
            repo_root, job_root, mapping_set_root, release_root, passport_root,
            workspace_root, receipt_root_out) ||
        !vcs_devloop_publication_job_load(repo_root, job_root, &job) ||
        !vcs_devloop_publication_job_is_queued(repo_root, job_root) ||
        !publication_mapping_valid(repo_root, &job, mapping_set_root, &set))
        return false;
    char lock_path[PATH_MAX], log_path[PATH_MAX];
    struct platform_process_lock queue_lock;
    if (!publication_queue_open(repo_root, lock_path, log_path, &queue_lock)) {
        vcs_package_mapping_set_free(&set);
        return false;
    }
    bool ok = publication_advance_workspace_publish_locked(
        repo_root, job_root, mapping_set_root, release_root, passport_root,
        workspace_root, log_path, &queue_lock, receipt_root_out, reused_out);
    vcs_package_mapping_set_free(&set);
    return ok;
}

/* A publication-eligible verdict must be a complete "verify" proof with a
 * boundable phase/scope and decodable source identity and CAS roots. */
bool publication_enqueue_proof_basis_valid(
    const struct vcs_devloop_verdict *verdict, uint8_t source_identity[32],
    uint8_t source_cas[32])
{
    size_t phase_len = verdict->phase ? strlen(verdict->phase) : 0;
    size_t scope_len =
        verdict->proof_scope ? strlen(verdict->proof_scope) : 0;
    return verdict->proof_complete && phase_len != 0 &&
           strcmp(verdict->phase, "verify") == 0 && phase_len < 24 &&
           scope_len != 0 && scope_len < 64 &&
           vcs_devloop_hex32_decode(verdict->source_identity_hex,
                                    source_identity) &&
           vcs_devloop_hex32_decode(verdict->source_cas_hex, source_cas);
}
