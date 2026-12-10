/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: dedicated loopback typed loopback job adapter and client
 * (distinct from the confined interactive mesh terminal shell). */
#ifndef ZCL_NATIVE_DEV_FLEET_JOB_SVC_H
#define ZCL_NATIVE_DEV_FLEET_JOB_SVC_H

#include "base/serialize_le.h"
#include "command/native_command.h"
#include "json/json.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FJ_SVC_DOMAIN "z23.fleet.job.svc.v1"
#define FJ_SVC_KEY_BYTES 32u
#define FJ_SVC_NONCE_BYTES 32u
#define FJ_SVC_MAC_BYTES 32u
#define FJ_SVC_HDR_BYTES 5u
#define FJ_SVC_REQUEST_MAX 8192u
#define FJ_SVC_MAX_PEERS 8u
#define FJ_SVC_MAX_JOBS 64u
#define FJ_SVC_FRAME_MAX 65536u
#define FJ_SVC_HANDSHAKE_MS 5000
#define FJ_SVC_WAIT_SLICE_MAX_S 2
#define FJ_SVC_DEFAULT_ACTIVE 2u
#define FJ_SVC_ACTIVE_CAP 8u

enum fj_svc_frame_type {
    FJ_SVC_FRAME_CHALLENGE = 0x01,
    FJ_SVC_FRAME_REQUEST = 0x02,
    FJ_SVC_FRAME_RESPONSE = 0x03
};

static inline void zcl_fj_svc_frame_header(uint8_t hdr[FJ_SVC_HDR_BYTES],
                                           uint8_t type, uint32_t len)
{
    hdr[0] = type;
    zcl_write_u32_be(hdr + 1, len);
}

static inline uint32_t zcl_fj_svc_frame_length(const uint8_t hdr[FJ_SVC_HDR_BYTES])
{
    return zcl_read_u32_be(hdr + 1);
}

struct fj_svc_peer {
    char id[33];
    uint8_t key[FJ_SVC_KEY_BYTES];
};

struct fj_svc_job {
    bool used;
    bool active;
    char job_id[65];
    char owner_id[33];
    int64_t pid;
    char log[512];
};

typedef void (*fj_svc_exec_fn)(const struct json_value *input,
                               struct zcl_command_reply *reply, void *ctx);

struct fj_svc_state {
    char repo[1024];
    char audit_file[1024];
    unsigned max_active;
    size_t peer_count;
    struct fj_svc_peer peers[FJ_SVC_MAX_PEERS];
    struct fj_svc_job jobs[FJ_SVC_MAX_JOBS];
    uint64_t sessions_total;
    uint64_t auth_refused;
    uint64_t owner_refused;
    uint64_t capacity_refused;
    fj_svc_exec_fn exec_fn;
    void *exec_ctx;
    uint8_t io_buf[FJ_SVC_FRAME_MAX];
};

/* Domain-separated SHA3-256 MAC over key || nonce || json_bytes. */
void zcl_fj_svc_mac(const uint8_t key[FJ_SVC_KEY_BYTES],
                    const uint8_t nonce[FJ_SVC_NONCE_BYTES],
                    const uint8_t *payload, size_t payload_len,
                    uint8_t out[FJ_SVC_MAC_BYTES]);

/* Caller supplies room for the MAC followed by the exact JSON bytes. */
void zcl_fj_svc_sign_request(uint8_t *payload, const uint8_t key[FJ_SVC_KEY_BYTES],
                             const uint8_t nonce[FJ_SVC_NONCE_BYTES],
                             const char *json, size_t len);

/* Framed I/O over any stream fd (loopback TCP, tunnel pipe, or socketpair). */
bool zcl_fj_svc_write_frame(int fd, uint8_t type, const uint8_t *data,
                            size_t len, int timeout_ms);
bool zcl_fj_svc_read_frame(int fd, uint8_t *type_out, uint8_t *buf, size_t cap,
                           size_t *len_out, int timeout_ms);

/* Handle one accepted client stream connection end-to-end. */
bool zcl_fj_svc_handle_conn(struct fj_svc_state *st, int fd);

/* Cancel all active owned jobs on service shutdown; returns count cancelled. */
size_t zcl_fj_svc_cleanup_all(struct fj_svc_state *st);

/* Client RPC over an already-connected stream fd (socketpair or loopback). */
int zcl_fj_svc_client_rpc_fd(int fd, const uint8_t key[FJ_SVC_KEY_BYTES],
                             const char *req_json, char *resp_buf,
                             size_t resp_cap, int timeout_ms, bool *timed_out);

/* Client RPC over the existing zero-SSH PSK device-host tunnel client. */
int zcl_fj_svc_tunnel_rpc(const char *carrier, const char *route_file,
                          const char *key_file, const char *req_json,
                          char *resp_buf, size_t resp_cap, int timeout_ms,
                          bool *timed_out);

bool zcl_fj_svc_resp_is_ok(const char *resp_buf, size_t resp_len);

#if defined(_WIN32)
int zcl_fj_svc_windows_rpc(const char *route_file, const char *key_file,
                           const char *req_json, char *resp_buf, size_t resp_cap,
                           int timeout_ms, bool *timed_out);
#endif

/* Bounded-slice wait loop over the PSK tunnel so long waits never starve cancel. */
int zcl_fj_svc_tunnel_wait_rpc(const char *carrier, const char *route_file,
                               const char *key_file, const char *job_id,
                               int64_t total_timeout_s, char *resp_buf,
                               size_t resp_cap, bool *timed_out);

/* Raw CLI intercept for `z23-dev dev fleet job serve ...`. */
bool zcl_native_dev_job_adapter_try_serve(const char *const *words,
                                            size_t count, size_t consumed,
                                            int *rc);

#endif
