/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded requester-owned ZCODE work state over package peers. */

#ifndef ZCL_VCS_ZCODE_WORK_NODE_H
#define ZCL_VCS_ZCODE_WORK_NODE_H

#include "vcs/zcode_work_swarm.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_WORK_NODE_MAX_PEERS 64u
#define VCS_ZCODE_WORK_NODE_MAX_REQUESTS 32u
#define VCS_ZCODE_WORK_NODE_MAX_RESULTS 64u
#define VCS_ZCODE_WORK_NODE_MAX_OUTBOUND 128u
#define VCS_ZCODE_WORK_NODE_NO_SLOT UINT16_MAX

struct vcs_zcode_work_node;

enum vcs_zcode_work_node_result {
    VCS_ZCODE_WORK_NODE_OK = 0,
    VCS_ZCODE_WORK_NODE_MALFORMED,
    VCS_ZCODE_WORK_NODE_UNKNOWN_PEER,
    VCS_ZCODE_WORK_NODE_CAPABILITY_STALE,
    VCS_ZCODE_WORK_NODE_LEASE_EXPIRED,
    VCS_ZCODE_WORK_NODE_CAPABILITY_MISMATCH,
    VCS_ZCODE_WORK_NODE_REPLAY,
    VCS_ZCODE_WORK_NODE_UNREQUESTED,
    VCS_ZCODE_WORK_NODE_BINDING,
    VCS_ZCODE_WORK_NODE_FULL,
    VCS_ZCODE_WORK_NODE_NOT_LOCAL_WORKER,
};

const char *vcs_zcode_work_node_result_string(
    enum vcs_zcode_work_node_result result);

struct vcs_zcode_work_node *vcs_zcode_work_node_create(void);
void vcs_zcode_work_node_free(struct vcs_zcode_work_node *node);
void vcs_zcode_work_node_set_global(struct vcs_zcode_work_node *node);
struct vcs_zcode_work_node *vcs_zcode_work_node_global(void);

/* Reentrant diagnostic snapshot for the native agent status instrument.
 * Reports bounded counts, enablement, and fresh signature-verified worker
 * capability projections. Public signers are domain-separated fingerprints;
 * no request, signature, key material, or action root leaves this boundary. */
struct json_value;
bool vcs_zcode_work_node_dump_state_json(struct json_value *out,
                                         const char *key);

bool vcs_zcode_work_node_peer_add(struct vcs_zcode_work_node *node,
                                  uint64_t peer);
void vcs_zcode_work_node_peer_drop(struct vcs_zcode_work_node *node,
                                   uint64_t peer);
/* True while this transport session is a live work peer. A session that
 * dropped never returns: every reconnect is a new session id. */
bool vcs_zcode_work_node_peer_present(struct vcs_zcode_work_node *node,
                                      uint64_t peer);
/* Expire unfinished signed requests and release their bounded headroom.
 * Their immutable binding remains as a bounded tombstone until a late local
 * result is explicitly refused as WORK_LEASE_EXPIRED (or the peer drops). */
void vcs_zcode_work_node_tick(struct vcs_zcode_work_node *node, int64_t now);

/* The caller seals this capability before installation. Setting it queues an
 * advertisement to every current peer; peer_add queues it for the new peer. */
bool vcs_zcode_work_node_set_local_capability(
    struct vcs_zcode_work_node *node,
    const struct vcs_zcode_work_capability_v1 *capability);
/* Withdraws the installed local capability and drops any queued outbound
 * capability frames so existing or newly added peers never receive a stale
 * advertisement after the worker pool stops. */
void vcs_zcode_work_node_clear_local_capability(
    struct vcs_zcode_work_node *node);
bool vcs_zcode_work_node_has_local_capability(
    struct vcs_zcode_work_node *node);
/* Installs the worker-local signing identity used only for signed admission
 * control messages. The key must match every installed local capability. */
bool vcs_zcode_work_node_set_local_signer(
    struct vcs_zcode_work_node *node, const uint8_t secret[32],
    const uint8_t pubkey[32]);

bool vcs_zcode_work_node_peer_capability(
    struct vcs_zcode_work_node *node, uint64_t peer, int64_t now,
    struct vcs_zcode_work_capability_v1 *out);
size_t vcs_zcode_work_node_capable_peers(
    struct vcs_zcode_work_node *node, int64_t now, uint64_t *peers,
    struct vcs_zcode_work_capability_v1 *capabilities, size_t max);

/* Requester coordination. No automatic peer selection exists: the requester
 * chooses one advertised peer and owns its deadline, cancellation, and quorum. */
enum vcs_zcode_work_node_result vcs_zcode_work_node_submit(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request, int64_t now);
enum vcs_zcode_work_node_result vcs_zcode_work_node_cancel(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_cancel_v1 *cancel);

/* Worker response for a request previously drained from next_request.
 * result_requests_queued counts worker-local RESULT frames queued for distinct
 * admitted requests. It proves neither delivery nor requester acceptance;
 * it is zero on refusal and may be NULL. */
enum vcs_zcode_work_node_result vcs_zcode_work_node_publish_result(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_result_v1 *result,
    size_t *result_requests_queued);
/* RESULT has no transport acknowledgement. Retain the exact verified frame
 * and requeue it at a bounded interval until the request's signed deadline;
 * the requester accepts an exact duplicate idempotently. */
bool vcs_zcode_work_node_review_admission(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    int64_t now, struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission);
bool vcs_zcode_work_node_request_admission(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission);
enum vcs_zcode_work_node_result vcs_zcode_work_node_publish_review_result(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_review_result_v1 *result,
    int64_t now, size_t *result_requests_queued);
size_t vcs_zcode_work_node_requeue_results(
    struct vcs_zcode_work_node *node, int64_t now);
enum vcs_zcode_work_node_result vcs_zcode_work_node_publish_progress(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_progress_v1 *progress);

/* Deliver one authenticated ZCWS frame from an existing package-swarm peer. */
enum vcs_zcode_work_node_result vcs_zcode_work_node_handle_frame(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const uint8_t *wire, size_t wire_len, int64_t now);

/* Transport and application drains. All are bounded FIFO operations. */
bool vcs_zcode_work_node_next_outbound(
    struct vcs_zcode_work_node *node, uint64_t peer_filter,
    uint64_t *peer_out, uint8_t out[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES],
    size_t *out_len);
bool vcs_zcode_work_node_next_request(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_request_v1 *out);
/* Inspect the FIFO head without consuming it, so the transport glue can wait
 * for its content.v2 context to become complete. */
bool vcs_zcode_work_node_peek_request(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_request_v1 *out);
/* A context fetch is pending: retain the exact signed request and let the
 * next queued request reach admission during this service tick. */
bool vcs_zcode_work_node_defer_request(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id);
/* Mark one exact inbound action ready only after the caller has verified its
 * context and committed the build-fabric admission. Attached requesters can
 * then reuse that action without transferring or restoring context again. */
bool vcs_zcode_work_node_mark_action_ready(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    int64_t now, uint64_t context_bytes);
/* The receiver rejected a request after the transport reserved a slot.
 * Send a signed terminal refusal so the requester does not retain a live
 * GRANTED/ATTACHED admission until its lease expires. */
bool vcs_zcode_work_node_refuse_inbound(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id);
bool vcs_zcode_work_node_action_ready(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    int64_t now, uint64_t *context_bytes);
/* Snapshot unfinished inbound tracks. The request remains tracked after its
 * admission event is drained, allowing a durable ZBuild result to be returned. */
size_t vcs_zcode_work_node_inbound_requests(
    struct vcs_zcode_work_node *node, uint64_t *peers,
    struct vcs_zcode_work_request_v1 *requests, size_t max);
bool vcs_zcode_work_node_inbound_request(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    struct vcs_zcode_work_request_v1 *out, bool *cancelled);
/* A drained cancellation applies only to its cancelled lease. A later live
 * lease for the same immutable action supersedes it before ZBuild is touched. */
bool vcs_zcode_work_node_cancel_still_current(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    const uint8_t action_root[32]);
bool vcs_zcode_work_node_outbound_request(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    struct vcs_zcode_work_request_v1 *out);
bool vcs_zcode_work_node_next_cancel(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_cancel_v1 *out);
enum vcs_zcode_work_review_defer {
    VCS_ZCODE_WORK_REVIEW_DEFER_STALE = 0,
    VCS_ZCODE_WORK_REVIEW_DEFER_ALONE,
    VCS_ZCODE_WORK_REVIEW_DEFER_MOVED,
};
size_t vcs_zcode_work_node_result_count(struct vcs_zcode_work_node *node);
enum vcs_zcode_work_review_defer vcs_zcode_work_node_defer_review_result(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_review_result_v1 *expected);
bool vcs_zcode_work_node_peek_review_result(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_review_result_v1 *out);
bool vcs_zcode_work_node_next_review_result(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_review_result_v1 *out);
bool vcs_zcode_work_node_next_result(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_result_v1 *out);
bool vcs_zcode_work_node_next_admission(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_admission_v1 *out);
bool vcs_zcode_work_node_peek_result(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_result_v1 *out);
bool vcs_zcode_work_node_next_progress(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_progress_v1 *out);

#endif /* ZCL_VCS_ZCODE_WORK_NODE_H */
