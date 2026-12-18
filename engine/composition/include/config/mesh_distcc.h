/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: "c23cc" mesh stream service, outbound remote compile client,
 * and local Unix-domain IPC bridge for distributed C23 compilation. */
#ifndef ZCL_CONFIG_MESH_DISTCC_H
#define ZCL_CONFIG_MESH_DISTCC_H

#include "platform/toolchain.h"
#include "vcs/dist_compile_wire.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;
struct mesh_distcc_session;

/* The origin stays fixed for the lifetime of the session. Direct ingress
 * authenticates it with Noise. Relay ingress supplies a claimed origin. */
struct mesh_distcc_session *mesh_distcc_server_session_new(const uint8_t origin[32]);
const uint8_t *mesh_distcc_server_session_origin(const struct mesh_distcc_session *s);
bool mesh_distcc_server_session_continued(const struct mesh_distcc_session *s);
/* Caller holds the session mutex. */
bool mesh_distcc_server_response_is_miss(const struct mesh_distcc_session *s);
bool mesh_distcc_cache_lookup_legacy(const uint8_t key[32], uint8_t **wire_out,
                                     size_t *wire_len_out);

#define MESH_DISTCC_SERVICE_NAME "c23cc"
#define MESH_DISTCC_MAX_INFLIGHT 32u

/* Owned result from mesh_distcc_compile_remote. Call
 * mesh_distcc_remote_result_free() to release heap buffers. */
struct mesh_distcc_remote_result {
    bool transport_ok;
    enum vcs_dist_wire_status status;
    int32_t exit_code;
    uint64_t elapsed_ms;
    uint32_t confinement_mask;
    uint8_t object_sha3[32];
    uint8_t stderr_sha3[32];
    uint8_t *obj_bytes;
    size_t obj_len;
    uint8_t *stderr_bytes;
    size_t stderr_len;
    char error[128];
};

void mesh_distcc_remote_result_free(struct mesh_distcc_remote_result *res);

/* Register/unregister the "c23cc" mesh stream service (gated by
 * MESH_PAIRING_CAP_COMPILE). */
void mesh_distcc_wire(struct boot_svc_ctx *svc);
void mesh_distcc_shutdown(void);

/* Compute (and cache) this host's path-free vcs_dist_toolchain_fingerprint.
 * Returns false on probe failure. */
bool mesh_distcc_local_toolchain_fp(uint8_t out_fp[32]);

/* Return the fingerprint and the resolved driver it identifies together.
 * A test fingerprint override has no driver. */
bool mesh_distcc_local_toolchain_fp_with_driver(
    uint8_t out_fp[32], char driver[ZCL_TOOLCHAIN_PATH_SIZE]);

/* Open a "c23cc" stream to an established Noise peer, stream a raw v1
 * compile request, and wait up to timeout_ms for the decoded response.
 * Fails immediately on disconnect, refusal, or malformed response so
 * callers can fall back to local compilation. Automatically records
 * VCS_DIST_STATUS_TOOLCHAIN_MISMATCH in the shared quarantine table.
 * A worker's HOST_BUSY response is returned normally. During its cooldown,
 * returns HOST_BUSY with transport_ok=false without opening a stream. */
bool mesh_distcc_compile_remote(const uint8_t peer_noise_static[32],
                                const struct vcs_dist_wire_req *req,
                                uint32_t timeout_ms,
                                struct mesh_distcc_remote_result *out);

/* Shared peer+toolchain quarantine queries (thread-safe). */
bool mesh_distcc_peer_is_quarantined(const uint8_t peer_id[32],
                                     const uint8_t toolchain_fp[32]);
void mesh_distcc_quarantine_reset(void);

/* Optional custom handler for the local Unix socket IPC bridge. When NULL,
 * the bridge selects a connected remote peer or returns HOST_BUSY. */
typedef bool (*mesh_distcc_ipc_handler_fn)(
    const struct vcs_dist_wire_req *req,
    uint8_t **resp_wire_out,
    size_t *resp_wire_len_out,
    void *ctx);

/* Start/stop the POSIX-only owner-private (0600, same-UID) Unix socket
 * listener that tools/zcc.c connects to under ZCL_DISTCC=1. No-op
 * returning false on Windows. */
bool mesh_distcc_ipc_start(const char *sock_path,
                           mesh_distcc_ipc_handler_fn handler,
                           void *handler_ctx);
void mesh_distcc_ipc_stop(void);

/* Targeted local proof exchange. A confirmed reply borrows the caller's
 * response buffer. The regular zcc exchange keeps its original framing. */
enum mesh_distcc_proof_result {
    MESH_DISTCC_PROOF_UNAVAILABLE,
    MESH_DISTCC_PROOF_REFUSED,
    MESH_DISTCC_PROOF_REMOTE,
    MESH_DISTCC_PROOF_LOCAL_FALLBACK,
};
enum mesh_distcc_proof_result mesh_distcc_ipc_proof(
    const char *path, const uint8_t peer[32], const struct vcs_dist_wire_req *req,
    uint8_t *buffer, size_t capacity, struct vcs_dist_wire_resp *response);

/* Snapshot of local distcc IPC bridge dispatch telemetry (thread-safe). */
typedef struct mesh_distcc_ipc_stats {
    uint64_t dispatched;
    uint64_t remote_ok;
    uint64_t remote_fail;
    uint64_t remote_obj_bytes;
    uint64_t remote_compile_ms_total;
    uint64_t remote_net_ms_total;
    uint64_t shadow_would_offload;
    uint64_t shadow_would_local;
    uint64_t skipped_local_faster;
    uint32_t active_inflight;
    uint64_t local_obs_count;
    uint32_t local_ewma_ms[4];
    /* Extrema across the tracked peer size buckets. Cold EWMA is zero
     * until a cold compile is observed. */
    uint32_t max_peer_hit_ewma_pct;
    uint32_t min_peer_cold_ewma_ms;
    uint64_t skipped_busy_cooldown;
} mesh_distcc_status_t;
void mesh_distcc_ipc_get_stats(mesh_distcc_status_t *out);

/* Snapshot of worker-side exact compilation reuse cache & host-admission
 * telemetry (thread-safe). */
struct mesh_distcc_worker_stats {
    uint64_t cache_hits;
    uint64_t cache_misses;
    uint64_t cache_bytes;
    uint64_t admit_busy;
    uint64_t single_flight_coalesced;
    uint32_t cache_entries;
};
void mesh_distcc_worker_get_stats(struct mesh_distcc_worker_stats *out);

/* Legacy 3-outparam snapshot of worker-side exact compilation reuse cache. */
void mesh_distcc_worker_cache_stats(uint64_t *hits_out, uint64_t *misses_out,
                                    uint64_t *bytes_out);

#ifdef ZCL_TESTING
bool mesh_distcc_test_bind(struct boot_svc_ctx *svc);
void mesh_distcc_test_set_toolchain_fp(const uint8_t fp[32]);
void mesh_distcc_test_clear_toolchain_fp(void);
void mesh_distcc_test_reset_toolchain_cache(void);
void mesh_distcc_test_set_verifier_path(const char *path);
#if !defined(_WIN32)
void mesh_distcc_test_pause_flight_leaders(bool paused);
void mesh_distcc_test_release_flight_leader(void);
bool mesh_distcc_test_wait_flights(uint32_t leaders, uint32_t subscribers,
                                    uint32_t timeout_ms);
#endif
void mesh_distcc_test_set_admit_policy(const char *admit_dir,
                                       uint32_t max_slots);
void mesh_distcc_test_tick(void);
bool mesh_distcc_test_wait_idle(uint32_t timeout_ms);
bool mesh_distcc_test_request_status(const uint8_t *wire, size_t wire_len,
                                      enum vcs_dist_wire_status *status_out,
                                      bool *dispatched_out);
bool mesh_distcc_test_request(const uint8_t *wire, size_t wire_len,
                               uint8_t **resp_out, size_t *resp_len_out,
                               bool *dispatched_out);
bool mesh_distcc_test_request_from(const uint8_t *wire, size_t wire_len,
                                    const uint8_t origin[32], uint8_t **resp_out,
                                    size_t *resp_len_out, bool *dispatched_out);
/* Per-thread fixture transport. The returned response is owned by the client. */
typedef bool (*mesh_distcc_test_exchange_fn)(const uint8_t *, size_t,
                                             uint8_t **, size_t *, void *);
void mesh_distcc_test_set_exchange(mesh_distcc_test_exchange_fn exchange,
                                    void *ctx);
void mesh_distcc_test_set_ipc_timeouts(uint32_t total_ms, uint32_t peer_ms);
void mesh_distcc_test_set_busy_clock(int64_t now_ms);
void mesh_distcc_test_record_busy_result(const uint8_t peer_pk[32],
                                         bool busy);
void mesh_distcc_test_ipc_peer_begin(const uint8_t peer_pk[32]);
void mesh_distcc_test_ipc_peer_end(const uint8_t peer_pk[32], bool ok,
                                   uint64_t elapsed_ms, size_t obj_bytes);
void mesh_distcc_test_ipc_record_shadow(const uint8_t peer_pk[32],
                                        size_t preproc_bytes,
                                        size_t obj_bytes,
                                        uint64_t wall_ms,
                                        uint64_t remote_compile_ms,
                                        uint32_t local_queue_depth,
                                        bool *would_offload_out);
void mesh_distcc_test_ipc_rank_peers(uint8_t peers[][32], size_t count,
                                     uint32_t ticket);
bool mesh_distcc_test_ipc_adaptive_should_try(const uint8_t peer_pk[32],
                                              size_t preproc_bytes,
                                              uint32_t local_queue_depth,
                                              uint32_t ticket);
bool mesh_distcc_test_ipc_reserve(const uint8_t peer_pk[32], size_t bytes,
                                  uint32_t ticket, const char *value, bool verified);
void mesh_distcc_test_ipc_reset_calibration(void);
void mesh_distcc_test_ipc_record_local_obs(size_t preproc_bytes,
                                           uint32_t elapsed_ms,
                                           uint32_t active_local);
void mesh_distcc_test_set_cache_dir(const char *dir);
void mesh_distcc_test_clear_ram_cache(void);
#endif

#endif /* ZCL_CONFIG_MESH_DISTCC_H */
