/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: internal shared structures and helpers across mesh_distcc.c,
 * mesh_distcc_worker.c, and mesh_distcc_client.c. */
#ifndef ZCL_MESH_DISTCC_INTERNAL_H
#define ZCL_MESH_DISTCC_INTERNAL_H

#include "config/mesh_distcc.h"
#include "config/mesh_stream.h"
#include "platform/time_compat.h"
#include "util/sync.h"

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef ZCL_TESTING
#include <stdatomic.h>
void mesh_distcc_test_set_close_wait_flag(_Atomic bool *flag);
#endif

/* Keep each DATA frame well below both MESH_STREAM_PAYLOAD_MAX (65280) and
 * the loopback test harness ceiling MESH_LOOP_WIRE_MAX (16384). */
#define MESH_DISTCC_CHUNK_MAX 12288u
#define MESH_DISTCC_COMPILE_TIMEOUT_MS 60000
#define MESH_DISTCC_CACHE_MAX_ITEM_BYTES (4u * 1024u * 1024u)

enum mesh_distcc_role {
    MESH_DISTCC_ROLE_SERVER = 0,
    MESH_DISTCC_ROLE_CLIENT = 1,
};

struct mesh_distcc_session {
    enum mesh_distcc_role role;
    zcl_mutex_t mu;
    zcl_cond_t cv;
    uint32_t refcount;

    /* Inbound stream reassembly buffer (request on server, response on client). */
    uint8_t *in_buf;
    size_t in_len;
    size_t in_cap;
    size_t in_expected;
    bool in_header_checked;

    /* Outbound stream send buffer (response on server, request on client). */
    uint8_t *out_buf;
    size_t out_len;
    size_t out_sent;

    /* Lifecycle state. */
    bool worker_started;
    bool response_ready;
    bool stream_gone;
    bool client_done;
    bool cancelled;
    enum mesh_stream_refusal close_reason;
    uint32_t relay_handle;
    bool relay_flushing;
    bool relay_flush_again;
    bool relay_close_sent;
};

/* Portable timed wait on zcl_cond_t (returns false on timeout). */
static inline bool mesh_distcc_cond_wait_ms(zcl_cond_t *cv, zcl_mutex_t *mu,
                                            uint32_t wait_ms)
{
#if defined(_WIN32)
    return SleepConditionVariableCS(cv, mu, (DWORD)wait_ms) != 0;
#else
    struct timespec dl;
    if (platform_time_realtime_timespec(&dl) != 0)
        return false;
    int64_t add_ns = (int64_t)wait_ms * INT64_C(1000000);
    int64_t total_ns = (int64_t)dl.tv_nsec + (add_ns % INT64_C(1000000000));
    dl.tv_sec += (time_t)(add_ns / INT64_C(1000000000)) +
                 (time_t)(total_ns / INT64_C(1000000000));
    dl.tv_nsec = (long)(total_ns % INT64_C(1000000000));
    return pthread_cond_timedwait(cv, mu, &dl) == 0;
#endif
}

struct mesh_distcc_session *mesh_distcc_session_new(enum mesh_distcc_role role,
                                                    uint32_t initial_refs);
void mesh_distcc_session_unref(struct mesh_distcc_session *s);

/* Allocate and encode a small refusal/status response into s->out_buf. */
bool mesh_distcc_encode_status_resp(enum vcs_dist_wire_status status,
                                    int32_t exit_code,
                                    uint64_t elapsed_ms,
                                    const uint8_t *err_bytes,
                                    size_t err_len,
                                    uint8_t **wire_out,
                                    size_t *wire_len_out);

/* Worker subsystem (mesh_distcc_worker.c) and exact-compile cache
 * (mesh_distcc_cache.c). */
void mesh_distcc_worker_init(void);
void mesh_distcc_worker_shutdown(void);
bool mesh_distcc_worker_dispatch(struct mesh_distcc_session *s);
bool mesh_distcc_worker_wait_idle(uint32_t timeout_ms);
#if defined(ZCL_TESTING) && !defined(_WIN32)
void mesh_distcc_test_pause_workers(bool paused);
#endif
void mesh_distcc_cache_set_dir(const char *dir);
bool mesh_distcc_cache_lookup(const uint8_t key[32], uint8_t **wire_out,
                              size_t *wire_len_out);
void mesh_distcc_cache_store(const uint8_t key[32], uint8_t *wire,
                             size_t wire_len);
void mesh_distcc_cache_clear_ram(void);
void mesh_distcc_cache_clear_all(void);
void mesh_distcc_cache_get_stats(uint64_t *hits_out, uint64_t *misses_out,
                                 uint64_t *bytes_out, uint32_t *entries_out);

/* Stream-drain and framing helpers shared by direct and relayed sessions. */
void mesh_distcc_flush_outbound(struct mesh_stream *st,
                                struct mesh_distcc_session *s,
                                bool close_when_done);
void mesh_distcc_server_accept_bytes(struct mesh_stream *st,
                                     struct mesh_distcc_session *s,
                                     const uint8_t *payload, size_t len);
void mesh_distcc_client_accept_bytes(struct mesh_stream *st,
                                     struct mesh_distcc_session *s,
                                     const uint8_t *payload, size_t len);

/* 1-hop "Z23C" relay fallback bridge (mesh_distcc_relay.c). */
bool mesh_distcc_relay_register(void);
void mesh_distcc_relay_unregister(void);
enum mesh_stream_refusal mesh_distcc_relay_open_client(
    const uint8_t peer_noise_static[32], struct mesh_distcc_session *s);
void mesh_distcc_relay_flush(struct mesh_distcc_session *s,
                             bool close_when_done);
void mesh_distcc_relay_close_client(struct mesh_distcc_session *s);

/* Service context accessor, active-client cancel, and quarantine
 * (mesh_distcc.c / mesh_distcc_client.c). */
struct boot_svc_ctx *mesh_distcc_service_ctx(void);
void mesh_distcc_record_quarantine(const uint8_t peer_id[32],
                                   const uint8_t toolchain_fp[32]);
void mesh_distcc_client_cancel_inflight(void);
bool mesh_distcc_peer_skip_busy(const uint8_t peer_pk[32]);
void mesh_distcc_peer_record_busy_result(const uint8_t peer_pk[32], bool busy,
                                         const struct vcs_dist_wire_req *refused);
enum mesh_distcc_attempt {
    MESH_DISTCC_DIRECT,
    MESH_DISTCC_RESERVED,
    MESH_DISTCC_CACHE_ONLY,
};
/* Only the socket decoder owns a verified probe. Both pointers borrow the
 * same immutable request for the duration of synchronous IPC dispatch. */
struct mesh_distcc_ipc_probe;
struct mesh_distcc_client_request {
    const struct vcs_dist_wire_req *req;
    const struct mesh_distcc_ipc_probe *ipc_probe;
    const uint8_t *proof_peer;
};

/* Owner-private IPC only. A proof prefix wraps a regular v1 frame with an
 * 8-byte placement tag and 32-byte Noise key (all zeros for local fallback).
 * Request version 02 requires fresh-mode dispatch. Older daemons refuse it.
 * The daemon issues the remote tag after dispatch to the requested peer. */
#define MESH_DISTCC_IPC_PROOF_MAGIC "Z23CCP02"
#define MESH_DISTCC_IPC_REMOTE_MAGIC "Z23CCR01"
#define MESH_DISTCC_IPC_FALLBACK_MAGIC "Z23CCL01"
#define MESH_DISTCC_IPC_PROOF_PREFIX_LEN 40u
bool mesh_distcc_ipc_copy_probe(const struct mesh_distcc_client_request *request,
                                uint8_t *wire, size_t cap, size_t *len);
bool mesh_distcc_compile_remote_impl(
    const uint8_t peer_pk[32], struct mesh_distcc_client_request request,
    uint32_t timeout_ms, enum mesh_distcc_attempt attempt,
    struct mesh_distcc_remote_result *out);

/* Local-only 24-byte observation frame accepted on distcc.sock so zcc local
 * fallback compilations feed real local compile timing into adaptive offload. */
#define MESH_DISTCC_IPC_OBS_MAGIC "Z23COBS\0"
#define MESH_DISTCC_IPC_OBS_LEN 24u

/* IPC server stop flag (mesh_distcc_ipc_server.c). */
bool mesh_distcc_ipc_is_stopping(void);

/* Daemon IPC bridge startup and bounded-deadline peer dispatcher
 * (mesh_distcc_ipc_dispatch.c). */
void mesh_distcc_ipc_daemon_start(struct boot_svc_ctx *svc);
void mesh_distcc_ipc_cooldown_reset(void);
void mesh_distcc_ipc_record_local_obs(size_t preproc_bytes,
                                      uint32_t elapsed_ms,
                                      uint32_t active_local);
uint32_t mesh_distcc_ipc_total_budget_ms(void);
uint32_t mesh_distcc_ipc_peer_timeout_ms(void);
bool mesh_distcc_daemon_ipc_dispatch_until(
    struct mesh_distcc_client_request request,
    int64_t deadline_ms,
    uint8_t **resp_wire_out,
    size_t *resp_wire_len_out,
    void *ctx);
bool mesh_distcc_daemon_ipc_handler(const struct vcs_dist_wire_req *req,
                                    uint8_t **resp_wire_out,
                                    size_t *resp_wire_len_out,
                                    void *ctx);
#ifdef ZCL_TESTING
size_t mesh_distcc_test_ipc_rank_request(uint8_t peers[][32], size_t count,
                                         uint32_t ticket,
                                         const struct vcs_dist_wire_req *req,
                                         bool reserve);
#endif

#endif /* ZCL_MESH_DISTCC_INTERNAL_H */
