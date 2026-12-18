/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: distributed compile wire framing, earliest-completion offload
 * cost model, and peer+toolchain quarantine table for distributed C23
 * compilation over the "c23cc" mesh stream service and local IPC bridge. */
#ifndef ZCL_VCS_DIST_COMPILE_WIRE_H
#define ZCL_VCS_DIST_COMPILE_WIRE_H

#include "vcs/dist_compile.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    VCS_DIST_WIRE_MAGIC_LEN = 8u,
    VCS_DIST_WIRE_VERSION = 1u,
    VCS_DIST_WIRE_MESH_VERSION = 2u,
    VCS_DIST_WIRE_REQ_FP_OFFSET = 20u,
    VCS_DIST_WIRE_REQ_HDR_LEN = 116u,
    VCS_DIST_WIRE_MESH_HDR_LEN = 124u,
    VCS_DIST_WIRE_RESP_HDR_LEN = 200u,
    VCS_DIST_WIRE_MAX_FLAGS = VCS_DIST_FLAGS_TEXT_MAX,
    VCS_DIST_WIRE_MAX_PREPROC = 16u * 1024u * 1024u,
    VCS_DIST_WIRE_MAX_OBJECT = 16u * 1024u * 1024u,
    VCS_DIST_WIRE_MAX_STDERR = 256u * 1024u,
    VCS_DIST_QUARANTINE_MAX = 64u,
};

#define VCS_DIST_WIRE_REQ_MAGIC "Z23CC01\0"
#define VCS_DIST_WIRE_RESP_MAGIC "Z23CO01\0"

enum vcs_dist_wire_status {
    VCS_DIST_STATUS_OK = 0,
    VCS_DIST_STATUS_TOOLCHAIN_MISMATCH = 1,
    VCS_DIST_STATUS_DISALLOWED_FLAGS = 2,
    VCS_DIST_STATUS_OVERSIZED = 3,
    VCS_DIST_STATUS_CONFINEMENT_FAILED = 4,
    VCS_DIST_STATUS_COMPILE_FAILED = 5,
    VCS_DIST_STATUS_HOST_BUSY = 6,
    VCS_DIST_STATUS_MALFORMED = 7,
    VCS_DIST_STATUS_INTERNAL_ERROR = 8,
    VCS_DIST_STATUS_CACHE_MISS = 9,
};

enum vcs_dist_wire_req_mode {
    VCS_DIST_REQ_RAW = 0u,
    VCS_DIST_REQ_ZLIB = 1u << 0,
    VCS_DIST_REQ_CACHE_PROBE = 1u << 1,
    VCS_DIST_REQ_FRESH = 1u << 2,
};

enum vcs_dist_confinement_bits {
    VCS_DIST_CONFINE_LANDLOCK = 1u << 0,
    VCS_DIST_CONFINE_SECCOMP = 1u << 1,
    VCS_DIST_CONFINE_RLIMITS = 1u << 2,
    VCS_DIST_CONFINE_NO_NET = 1u << 3,
    VCS_DIST_CONFINE_SEATBELT = 1u << 4,
};

const char *vcs_dist_wire_status_string(enum vcs_dist_wire_status status);

/* Compile request metadata. v1 decode borrows both byte arrays from the
 * frame. A v2 probe or compressed frame leaves preproc_bytes NULL. */
struct vcs_dist_wire_req {
    uint32_t version;
    uint32_t flags_len;
    uint32_t preproc_len;
    uint8_t toolchain_fp[32];
    uint8_t flags_sha3[32];
    uint8_t preproc_sha3[32];
    const uint8_t *flags_bytes;
    const uint8_t *preproc_bytes;
};

/* Raw v1 compile response (uncompressed). During decode, obj_bytes and
 * stderr_bytes point directly into the caller's input buffer. */
struct vcs_dist_wire_resp {
    uint32_t version;
    uint32_t status;
    int32_t exit_code;
    uint64_t elapsed_ms;
    uint32_t confinement_mask;
    uint32_t obj_len;
    uint32_t stderr_len;
    uint8_t object_sha3[32];
    uint8_t stderr_sha3[32];
    uint8_t worker_pubkey[32];
    uint8_t signature[64];
    const uint8_t *obj_bytes;
    const uint8_t *stderr_bytes;
};

/* Exact encoded size, or 0 when lengths exceed hard caps. */
size_t vcs_dist_wire_req_encoded_size(uint32_t flags_len, uint32_t preproc_len);
size_t vcs_dist_wire_resp_encoded_size(uint32_t obj_len, uint32_t stderr_len);

/* Inspect the fixed header of a streamed frame to determine its total
 * wire length before buffering the full body. Sets *err_out to
 * VCS_DIST_STATUS_OVERSIZED or VCS_DIST_STATUS_MALFORMED on refusal. */
bool vcs_dist_wire_req_peek_total(const uint8_t *buf, size_t len,
                                  size_t *total_out,
                                  enum vcs_dist_wire_status *err_out);
bool vcs_dist_wire_resp_peek_total(const uint8_t *buf, size_t len,
                                   size_t *total_out,
                                   enum vcs_dist_wire_status *err_out);

/* Encode/decode raw v1 request frames. Encode fills zeroed payload SHA3
 * fields automatically and rejects non-zero digests that disagree with
 * the payload bytes. Decode fails closed on truncated, trailing,
 * oversized, bad magic/version, or mismatched SHA3 digests. */
bool vcs_dist_wire_req_encode(const struct vcs_dist_wire_req *req,
                              uint8_t *out, size_t out_cap, size_t *out_len);
bool vcs_dist_wire_req_decode(const uint8_t *buf, size_t len,
                              struct vcs_dist_wire_req *out);

/* Verify a complete v1 frame and also prepare a v2 cache probe header.
 * Append out->flags_bytes to that header. An empty TU has no probe and
 * leaves the header zeroed. The decoded payloads borrow the input frame. */
bool vcs_dist_wire_req_decode_probe(
    const uint8_t *buf, size_t len, struct vcs_dist_wire_req *out,
    uint8_t probe_header[VCS_DIST_WIRE_MESH_HDR_LEN]);

/* Mesh-only v2 requests keep the v1 magic and digest offsets. At offset 16
 * v2 carries wire payload length. Offsets 116 and 120 carry mode and
 * uncompressed TU length. Both versions use the v1 response envelope.
 * Probe encoding needs header + flags space. Zlib encoding needs capacity
 * for a raw v2 frame and emits it when compression would not shrink. */
bool vcs_dist_wire_mesh_req_encode(const struct vcs_dist_wire_req *req,
                                   enum vcs_dist_wire_req_mode mode,
                                   uint8_t *out, size_t out_cap, size_t *out_len);
bool vcs_dist_wire_mesh_req_peek_total(const uint8_t *buf, size_t len,
                                       size_t *total_out,
                                       enum vcs_dist_wire_status *err_out);

/* Borrow frame metadata and the compressed bytes, if present. Zlib
 * requests require successful inflate and digest verification before use. */
struct vcs_dist_wire_mesh_req {
    struct vcs_dist_wire_req req;
    enum vcs_dist_wire_req_mode mode;
    const uint8_t *compressed;
    uint32_t compressed_len;
};

bool vcs_dist_wire_mesh_req_decode(const uint8_t *buf, size_t len,
                                   struct vcs_dist_wire_mesh_req *out);
bool vcs_dist_wire_req_inflate(const struct vcs_dist_wire_mesh_req *mesh,
                               uint8_t *out, size_t out_cap);

/* Encode/decode raw v1 response frames with identical fail-closed rules. */
bool vcs_dist_wire_resp_encode(const struct vcs_dist_wire_resp *resp,
                               uint8_t *out, size_t out_cap, size_t *out_len);
/* Optional cache_out is a separate buffer of the same capacity as out.
 * For unsigned, confined successes only, it receives the same encoded
 * response with elapsed_ms zeroed. The worker decides cache eligibility. */
bool vcs_dist_wire_resp_encode_with_cache(const struct vcs_dist_wire_resp *resp,
                                         uint8_t *out, size_t out_cap,
                                         size_t *out_len, uint8_t *cache_out);
bool vcs_dist_wire_resp_decode(const uint8_t *buf, size_t len,
                               struct vcs_dist_wire_resp *out);

/* Earliest-completion cost model inputs for one peer + TU cohort. */
struct vcs_dist_sched_est {
    uint64_t local_p50_ms;
    uint64_t local_p90_ms;
    uint64_t remote_p50_ms;
    uint64_t remote_p90_ms;
    uint64_t local_queue_ms;
    uint64_t remote_queue_ms;
    uint64_t rtt_ms;
    uint64_t up_bps;    /* bytes per second (B/s) */
    uint64_t down_bps;  /* bytes per second (B/s) */
    uint64_t verify_ms;
    bool peer_quarantined;
};

/* Returns true ONLY when R + max(50, L/5) < L, the peer is not
 * quarantined, bandwidths are non-zero, and input_bytes <= hard cap. */
bool vcs_dist_should_offload(const struct vcs_dist_sched_est *est,
                             size_t input_bytes,
                             size_t predicted_obj_bytes);

/* Bounded peer + toolchain cohort quarantine table. */
struct vcs_dist_quarantine_entry {
    bool used;
    uint8_t peer_id[32];
    uint8_t toolchain_fp[32];
    uint32_t mismatch_count;
};

struct vcs_dist_quarantine_table {
    struct vcs_dist_quarantine_entry entries[VCS_DIST_QUARANTINE_MAX];
    size_t count;
    size_t next_evict;
};

void vcs_dist_quarantine_init(struct vcs_dist_quarantine_table *table);
bool vcs_dist_quarantine_record_mismatch(
    struct vcs_dist_quarantine_table *table,
    const uint8_t peer_id[32],
    const uint8_t toolchain_fp[32]);
bool vcs_dist_quarantine_is_quarantined(
    const struct vcs_dist_quarantine_table *table,
    const uint8_t peer_id[32],
    const uint8_t toolchain_fp[32]);
void vcs_dist_quarantine_clear(
    struct vcs_dist_quarantine_table *table,
    const uint8_t peer_id[32],
    const uint8_t toolchain_fp[32]);

#endif /* ZCL_VCS_DIST_COMPILE_WIRE_H */
