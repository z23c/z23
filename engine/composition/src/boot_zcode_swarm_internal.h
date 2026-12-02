/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Internal resident swarm state shared with manual review. */
#ifndef ZCL_BOOT_ZCODE_SWARM_INTERNAL_H
#define ZCL_BOOT_ZCODE_SWARM_INTERNAL_H

struct vcs_zcode_work_context_v1;
struct build_fabric_review_summary;

struct boot_review_slot {
    enum boot_review_status status;
    struct boot_review_view view;
    struct vcs_zcode_work_request_v1 request;
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    uint64_t peer;
    int64_t open_deadline;
    int64_t assigned_at;
    char scratch_root[4096];
    uint8_t evidence_sha3[32];
    uint8_t submitted_findings_root[32];
    uint8_t submitted_verdict;
};
struct boot_review_pending_result {
    bool used;
    bool imported;
    char workspace[4096];
    uint64_t peer;
    int64_t expires_at;
    struct vcs_zcode_work_review_result_v1 result;
};
/* Retained review envelopes are canonical signed frames in node_state. */
int boot_review_recovery_store(struct node_db *ndb, uint64_t peer, int64_t observed_at,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result);
int boot_review_recovery_load(struct node_db *ndb, unsigned slot,
    uint64_t *peer, int64_t *observed_at, struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission,
    struct vcs_zcode_work_review_result_v1 *result);
bool boot_review_recovery_clear(struct node_db *ndb, unsigned slot);
bool boot_review_recovery_reconcile(struct node_db *ndb, unsigned slot);
int boot_review_recovery_archive_terminal(struct node_db *ndb, unsigned slot);
bool boot_review_recovery_on_time(
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result, int64_t observed_at,
    int64_t event_deadline);

extern zcl_mutex_t zcode_swarm_lock_state;
extern struct vcs_zcode_work_node *zcode_swarm_work;
extern uint8_t zcode_swarm_secret[32], zcode_swarm_pubkey[32];
extern bool zcode_swarm_key_ready;
extern char zcode_swarm_workspace[4096];
extern struct boot_review_slot zcode_swarm_review_slot;
extern struct boot_review_pending_result
    zcode_swarm_review_pending[VCS_ZCODE_WORK_NODE_MAX_RESULTS];
extern struct boot_svc_ctx *zcode_swarm_svc;
void boot_zcode_swarm_lock(void);
bool boot_zcode_work_workspace(void);
bool boot_zcode_work_refresh(struct boot_svc_ctx *svc, int64_t wall);
bool boot_review_assign(uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_context_v1 *context,
    const struct build_fabric_review_summary *summary, int64_t now);
bool boot_zcode_work_review_context_valid(
    const struct vcs_zcode_work_context_v1 *context, int64_t now,
    struct build_fabric_review_summary *summary);
void boot_zcode_work_observe_results(int64_t now);
#endif
