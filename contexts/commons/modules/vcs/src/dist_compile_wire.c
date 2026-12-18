/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: distributed C23 wire codec, earliest-completion offload
 * scheduler, and peer+toolchain quarantine table. */

#include "vcs/dist_compile_wire.h"

#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <limits.h>
#include <string.h>
#include <zlib.h>

static const uint8_t k_req_magic[VCS_DIST_WIRE_MAGIC_LEN] = {
    'Z', '2', '3', 'C', 'C', '0', '1', '\0'
};
static const uint8_t k_resp_magic[VCS_DIST_WIRE_MAGIC_LEN] = {
    'Z', '2', '3', 'C', 'O', '0', '1', '\0'
};

static bool dw_all_zero(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (p[i] != 0)
            return false;
    }
    return true;
}

static bool dw_resolve_digest(const uint8_t *bytes, size_t len,
                              const uint8_t given[32], uint8_t out[32])
{
    uint8_t actual[32];
    zcl_sha3_256(len ? bytes : (const uint8_t *)"", len, actual);
    if (!dw_all_zero(given, 32) && memcmp(given, actual, 32) != 0)
        return false;
    memcpy(out, actual, 32);
    return true;
}

static bool dw_verify_digest(const uint8_t *bytes, size_t len,
                             const uint8_t expected[32])
{
    uint8_t actual[32];
    zcl_sha3_256(len ? bytes : (const uint8_t *)"", len, actual);
    return memcmp(actual, expected, 32) == 0;
}

const char *vcs_dist_wire_status_string(enum vcs_dist_wire_status status)
{
    static const char *const k_names[] = {
        "ok",
        "toolchain_mismatch",
        "disallowed_flags",
        "oversized",
        "confinement_failed",
        "compile_failed",
        "host_busy",
        "malformed",
        "internal_error",
        "cache_miss",
    };
    unsigned idx = (unsigned)status;
    return idx < (sizeof(k_names) / sizeof(k_names[0]))
           ? k_names[idx] : "unknown";
}

size_t vcs_dist_wire_req_encoded_size(uint32_t flags_len, uint32_t preproc_len)
{
    if (flags_len > VCS_DIST_WIRE_MAX_FLAGS ||
        preproc_len > VCS_DIST_WIRE_MAX_PREPROC)
        return 0;
    return (size_t)VCS_DIST_WIRE_REQ_HDR_LEN +
           (size_t)flags_len + (size_t)preproc_len;
}

size_t vcs_dist_wire_resp_encoded_size(uint32_t obj_len, uint32_t stderr_len)
{
    if (obj_len > VCS_DIST_WIRE_MAX_OBJECT ||
        stderr_len > VCS_DIST_WIRE_MAX_STDERR)
        return 0;
    return (size_t)VCS_DIST_WIRE_RESP_HDR_LEN +
           (size_t)obj_len + (size_t)stderr_len;
}

static bool dw_peek_total(const uint8_t *buf, size_t len,
                          const uint8_t magic[VCS_DIST_WIRE_MAGIC_LEN],
                          size_t hdr_len, size_t off1, size_t off2,
                          uint32_t max1, uint32_t max2,
                          size_t *total_out,
                          enum vcs_dist_wire_status *err_out)
{
    if (err_out)
        *err_out = VCS_DIST_STATUS_MALFORMED;
    if (!buf || !total_out || len < hdr_len)
        return false;
    if (memcmp(buf, magic, VCS_DIST_WIRE_MAGIC_LEN) != 0 ||
        zcl_read_u32_le(buf + 8) != VCS_DIST_WIRE_VERSION)
        return false;
    uint32_t n1 = zcl_read_u32_le(buf + off1);
    uint32_t n2 = zcl_read_u32_le(buf + off2);
    if (n1 > max1 || n2 > max2) {
        if (err_out)
            *err_out = VCS_DIST_STATUS_OVERSIZED;
        return false;
    }
    *total_out = hdr_len + (size_t)n1 + (size_t)n2;
    if (err_out)
        *err_out = VCS_DIST_STATUS_OK;
    return true;
}

bool vcs_dist_wire_req_peek_total(const uint8_t *buf, size_t len,
                                  size_t *total_out,
                                  enum vcs_dist_wire_status *err_out)
{
    return dw_peek_total(buf, len, k_req_magic, VCS_DIST_WIRE_REQ_HDR_LEN,
                         12u, 16u, VCS_DIST_WIRE_MAX_FLAGS,
                         VCS_DIST_WIRE_MAX_PREPROC, total_out, err_out);
}

bool vcs_dist_wire_resp_peek_total(const uint8_t *buf, size_t len,
                                   size_t *total_out,
                                   enum vcs_dist_wire_status *err_out)
{
    return dw_peek_total(buf, len, k_resp_magic, VCS_DIST_WIRE_RESP_HDR_LEN,
                         32u, 36u, VCS_DIST_WIRE_MAX_OBJECT,
                         VCS_DIST_WIRE_MAX_STDERR, total_out, err_out);
}

static bool dw_payload_check(uint32_t version, uint32_t len1, const uint8_t *p1,
                             uint32_t len2, const uint8_t *p2, size_t total,
                             size_t out_cap, uint32_t *ver_out)
{
    uint32_t ver = version ? version : VCS_DIST_WIRE_VERSION;
    if ((len1 && !p1) || (len2 && !p2) ||
        ver != VCS_DIST_WIRE_VERSION || total == 0 || total > out_cap)
        return false;
    *ver_out = ver;
    return true;
}

static void dw_write_req_header(const struct vcs_dist_wire_req *req,
                                 uint32_t version, uint32_t payload_len,
                                 const uint8_t flags_sha3[32],
                                 const uint8_t preproc_sha3[32], uint8_t *out)
{
    memcpy(out, k_req_magic, VCS_DIST_WIRE_MAGIC_LEN);
    zcl_write_u32_le(out + 8, version);
    zcl_write_u32_le(out + 12, req->flags_len);
    zcl_write_u32_le(out + 16, payload_len);
    memcpy(out + VCS_DIST_WIRE_REQ_FP_OFFSET, req->toolchain_fp, 32);
    memcpy(out + 52, flags_sha3, 32);
    memcpy(out + 84, preproc_sha3, 32);
}

bool vcs_dist_wire_req_encode(const struct vcs_dist_wire_req *req,
                              uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!req || !out || !out_len)
        return false;
    uint32_t ver = 0;
    size_t total = vcs_dist_wire_req_encoded_size(req->flags_len,
                                                  req->preproc_len);
    if (!dw_payload_check(req->version, req->flags_len, req->flags_bytes,
                          req->preproc_len, req->preproc_bytes, total,
                          out_cap, &ver))
        return false;
    uint8_t flags_sha3[32], preproc_sha3[32];
    if (!dw_resolve_digest(req->flags_bytes, req->flags_len,
                           req->flags_sha3, flags_sha3) ||
        !dw_resolve_digest(req->preproc_bytes, req->preproc_len,
                           req->preproc_sha3, preproc_sha3))
        return false;
    dw_write_req_header(req, ver, req->preproc_len, flags_sha3, preproc_sha3, out);
    size_t off = VCS_DIST_WIRE_REQ_HDR_LEN;
    if (req->flags_len) {
        memcpy(out + off, req->flags_bytes, req->flags_len);
        off += req->flags_len;
    }
    if (req->preproc_len)
        memcpy(out + off, req->preproc_bytes, req->preproc_len);
    *out_len = total;
    return true;
}

bool vcs_dist_wire_req_decode(const uint8_t *buf, size_t len,
                              struct vcs_dist_wire_req *out)
{
    if (!buf || !out)
        return false;
    size_t total = 0;
    if (!vcs_dist_wire_req_peek_total(buf, len, &total, NULL) || total != len)
        return false;
    uint32_t flags_len = zcl_read_u32_le(buf + 12);
    uint32_t preproc_len = zcl_read_u32_le(buf + 16);
    const uint8_t *flags_p = buf + VCS_DIST_WIRE_REQ_HDR_LEN;
    const uint8_t *preproc_p = flags_p + flags_len;
    if (!dw_verify_digest(flags_p, flags_len, buf + 52) ||
        !dw_verify_digest(preproc_p, preproc_len, buf + 84))
        return false;
    out->version = VCS_DIST_WIRE_VERSION;
    out->flags_len = flags_len;
    out->preproc_len = preproc_len;
    memcpy(out->toolchain_fp, buf + VCS_DIST_WIRE_REQ_FP_OFFSET, 32);
    memcpy(out->flags_sha3, buf + 52, 32);
    memcpy(out->preproc_sha3, buf + 84, 32);
    out->flags_bytes = flags_len ? flags_p : NULL;
    out->preproc_bytes = preproc_len ? preproc_p : NULL;
    return true;
}

static void dw_write_mesh_header(const struct vcs_dist_wire_req *req,
                                 enum vcs_dist_wire_req_mode mode,
                                 uint32_t payload_len,
                                 const uint8_t flags_sha3[32],
                                 const uint8_t preproc_sha3[32], uint8_t *out)
{
    dw_write_req_header(req, VCS_DIST_WIRE_MESH_VERSION, payload_len,
                        flags_sha3, preproc_sha3, out);
    zcl_write_u32_le(out + 116, mode);
    zcl_write_u32_le(out + 120, req->preproc_len);
}

bool vcs_dist_wire_req_decode_probe(
    const uint8_t *buf, size_t len, struct vcs_dist_wire_req *out,
    uint8_t probe_header[VCS_DIST_WIRE_MESH_HDR_LEN])
{
    if (!probe_header || !vcs_dist_wire_req_decode(buf, len, out))
        return false;
    if (out->preproc_len)
        dw_write_mesh_header(out, VCS_DIST_REQ_CACHE_PROBE, 0,
                             out->flags_sha3, out->preproc_sha3, probe_header);
    else
        memset(probe_header, 0, VCS_DIST_WIRE_MESH_HDR_LEN);
    return true;
}

static bool dw_encode_mesh_payload(const struct vcs_dist_wire_req *req,
                                    enum vcs_dist_wire_req_mode *mode,
                                    uint8_t *out, size_t cap, uLongf *len)
{
    if (*mode == VCS_DIST_REQ_CACHE_PROBE)
        return true;
    if (cap < req->preproc_len)
        return false;
    if (*mode == VCS_DIST_REQ_ZLIB) {
        *len = req->preproc_len - 1u;
        if (compress2(out, len, req->preproc_bytes,
                      req->preproc_len, Z_BEST_SPEED) == Z_OK)
            return true;
        *mode = VCS_DIST_REQ_RAW;
    } else if (*mode != VCS_DIST_REQ_FRESH) {
        return false;
    }
    *len = req->preproc_len;
    memcpy(out, req->preproc_bytes, *len);
    return true;
}

bool vcs_dist_wire_mesh_req_encode(const struct vcs_dist_wire_req *req,
                                   enum vcs_dist_wire_req_mode mode,
                                   uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!req || !out || !out_len)
        return false;
    if (mode == VCS_DIST_REQ_RAW)
        return vcs_dist_wire_req_encode(req, out, out_cap, out_len);
    size_t raw_size = vcs_dist_wire_req_encoded_size(req->flags_len,
                                                     req->preproc_len);
    size_t prefix = VCS_DIST_WIRE_MESH_HDR_LEN + (size_t)req->flags_len;
    uint32_t version;
    if (out_cap < prefix || !req->preproc_len ||
        !dw_payload_check(req->version, req->flags_len, req->flags_bytes,
                          req->preproc_len, req->preproc_bytes, raw_size,
                          SIZE_MAX, &version))
        return false;
    uLongf payload_len = 0;
    if (!dw_encode_mesh_payload(req, &mode, out + prefix, out_cap - prefix, &payload_len))
        return false;

    uint8_t flags_sha3[32], preproc_sha3[32];
    if (!dw_resolve_digest(req->flags_bytes, req->flags_len,
                           req->flags_sha3, flags_sha3) ||
        !dw_resolve_digest(req->preproc_bytes, req->preproc_len,
                           req->preproc_sha3, preproc_sha3))
        return false;

    dw_write_mesh_header(req, mode, (uint32_t)payload_len,
                         flags_sha3, preproc_sha3, out);
    if (req->flags_len)
        memcpy(out + VCS_DIST_WIRE_MESH_HDR_LEN, req->flags_bytes, req->flags_len);
    *out_len = prefix + (size_t)payload_len;
    return true;
}

bool vcs_dist_wire_mesh_req_peek_total(const uint8_t *buf, size_t len,
                                       size_t *total_out,
                                       enum vcs_dist_wire_status *err_out)
{
    if (!buf || len < VCS_DIST_WIRE_REQ_HDR_LEN ||
        zcl_read_u32_le(buf + 8) != VCS_DIST_WIRE_MESH_VERSION)
        return vcs_dist_wire_req_peek_total(buf, len, total_out, err_out);
    if (err_out)
        *err_out = VCS_DIST_STATUS_MALFORMED;
    if (!total_out || memcmp(buf, k_req_magic, VCS_DIST_WIRE_MAGIC_LEN) != 0)
        return false;

    uint32_t flags_len = zcl_read_u32_le(buf + 12);
    uint32_t payload_len = zcl_read_u32_le(buf + 16);
    if (flags_len > VCS_DIST_WIRE_MAX_FLAGS ||
        payload_len > VCS_DIST_WIRE_MAX_PREPROC) {
        if (err_out)
            *err_out = VCS_DIST_STATUS_OVERSIZED;
        return false;
    }
    *total_out = VCS_DIST_WIRE_MESH_HDR_LEN + (size_t)flags_len + payload_len;
    if (err_out)
        *err_out = VCS_DIST_STATUS_OK;
    return true;
}

static bool dw_decode_mesh_v2(const uint8_t *buf,
                              struct vcs_dist_wire_mesh_req *out)
{
    uint32_t mode = zcl_read_u32_le(buf + 116);
    uint32_t preproc_len = zcl_read_u32_le(buf + 120);
    uint32_t flags_len = zcl_read_u32_le(buf + 12);
    uint32_t payload_len = zcl_read_u32_le(buf + 16);
    const uint8_t *flags = buf + VCS_DIST_WIRE_MESH_HDR_LEN;
    if (!preproc_len || preproc_len > VCS_DIST_WIRE_MAX_PREPROC ||
        !dw_verify_digest(flags, flags_len, buf + 52))
        return false;
    switch (mode) {
    case VCS_DIST_REQ_RAW:
    case VCS_DIST_REQ_FRESH:
        if (payload_len != preproc_len ||
            !dw_verify_digest(flags + flags_len, payload_len, buf + 84))
            return false;
        out->req.preproc_bytes = flags + flags_len;
        break;
    case VCS_DIST_REQ_CACHE_PROBE:
        if (payload_len || dw_all_zero(buf + 84, 32))
            return false;
        break;
    case VCS_DIST_REQ_ZLIB:
        if (!payload_len || payload_len >= preproc_len)
            return false;
        out->compressed = flags + flags_len;
        out->compressed_len = payload_len;
        break;
    default:
        return false;
    }
    out->mode = mode;
    out->req.version = VCS_DIST_WIRE_MESH_VERSION;
    out->req.flags_len = flags_len;
    out->req.preproc_len = preproc_len;
    memcpy(out->req.toolchain_fp, buf + VCS_DIST_WIRE_REQ_FP_OFFSET, 32);
    memcpy(out->req.flags_sha3, buf + 52, 32);
    memcpy(out->req.preproc_sha3, buf + 84, 32);
    out->req.flags_bytes = flags_len ? flags : NULL;
    return true;
}

bool vcs_dist_wire_mesh_req_decode(const uint8_t *buf, size_t len,
                                   struct vcs_dist_wire_mesh_req *out)
{
    size_t total = 0;
    if (!out || !vcs_dist_wire_mesh_req_peek_total(buf, len, &total, NULL) ||
        total != len)
        return false;
    *out = (struct vcs_dist_wire_mesh_req){0};
    if (zcl_read_u32_le(buf + 8) == VCS_DIST_WIRE_VERSION)
        return vcs_dist_wire_req_decode(buf, len, &out->req);
    return dw_decode_mesh_v2(buf, out);
}

bool vcs_dist_wire_req_inflate(const struct vcs_dist_wire_mesh_req *mesh,
                               uint8_t *out, size_t out_cap)
{
    if (!mesh || mesh->mode != VCS_DIST_REQ_ZLIB || !mesh->compressed ||
        !out || !mesh->req.preproc_len ||
        mesh->req.preproc_len > VCS_DIST_WIRE_MAX_PREPROC ||
        mesh->req.preproc_len > out_cap ||
        !mesh->compressed_len || mesh->compressed_len >= mesh->req.preproc_len)
        return false;
    z_stream z = {
        .next_in = (z_const Bytef *)mesh->compressed,
        .avail_in = mesh->compressed_len,
        .next_out = out,
        .avail_out = mesh->req.preproc_len,
    };
    if (inflateInit2(&z, MAX_WBITS) != Z_OK)
        return false;
    int rc = inflate(&z, Z_FINISH);
    bool exact = rc == Z_STREAM_END && z.avail_in == 0 && z.avail_out == 0;
    (void)inflateEnd(&z);
    return exact && dw_verify_digest(out, mesh->req.preproc_len,
                                     mesh->req.preproc_sha3);
}

enum { DW_RESP_ELAPSED_OFFSET = 20u };

bool vcs_dist_wire_resp_encode(const struct vcs_dist_wire_resp *resp,
                               uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!resp || !out || !out_len)
        return false;
    uint32_t ver = 0;
    size_t total = vcs_dist_wire_resp_encoded_size(resp->obj_len,
                                                   resp->stderr_len);
    if (!dw_payload_check(resp->version, resp->obj_len, resp->obj_bytes,
                          resp->stderr_len, resp->stderr_bytes, total,
                          out_cap, &ver))
        return false;
    uint8_t obj_sha3[32], err_sha3[32];
    if (!dw_resolve_digest(resp->obj_bytes, resp->obj_len,
                           resp->object_sha3, obj_sha3) ||
        !dw_resolve_digest(resp->stderr_bytes, resp->stderr_len,
                           resp->stderr_sha3, err_sha3))
        return false;
    memcpy(out, k_resp_magic, VCS_DIST_WIRE_MAGIC_LEN);
    zcl_write_u32_le(out + 8, ver);
    zcl_write_u32_le(out + 12, resp->status);
    zcl_write_u32_le(out + 16, (uint32_t)resp->exit_code);
    zcl_write_u64_le(out + DW_RESP_ELAPSED_OFFSET, resp->elapsed_ms);
    zcl_write_u32_le(out + 28, resp->confinement_mask);
    zcl_write_u32_le(out + 32, resp->obj_len);
    zcl_write_u32_le(out + 36, resp->stderr_len);
    memcpy(out + 40, obj_sha3, 32);
    memcpy(out + 72, err_sha3, 32);
    memcpy(out + 104, resp->worker_pubkey, 32);
    memcpy(out + 136, resp->signature, 64);
    size_t off = VCS_DIST_WIRE_RESP_HDR_LEN;
    if (resp->obj_len) {
        memcpy(out + off, resp->obj_bytes, resp->obj_len);
        off += resp->obj_len;
    }
    if (resp->stderr_len)
        memcpy(out + off, resp->stderr_bytes, resp->stderr_len);
    *out_len = total;
    return true;
}

bool vcs_dist_wire_resp_encode_with_cache(const struct vcs_dist_wire_resp *resp,
                                         uint8_t *out, size_t out_cap,
                                         size_t *out_len, uint8_t *cache_out)
{
    if (cache_out && (!resp || cache_out == out ||
                      resp->status != VCS_DIST_STATUS_OK || resp->exit_code != 0 ||
                      !resp->confinement_mask ||
                      !dw_all_zero(resp->worker_pubkey, sizeof(resp->worker_pubkey)) ||
                      !dw_all_zero(resp->signature, sizeof(resp->signature))))
        return false;
    if (!vcs_dist_wire_resp_encode(resp, out, out_cap, out_len))
        return false;
    if (cache_out) {
        /* Only the freshly encoded payload digests are reused. */
        memcpy(cache_out, out, *out_len);
        zcl_write_u64_le(cache_out + DW_RESP_ELAPSED_OFFSET, 0);
    }
    return true;
}

bool vcs_dist_wire_resp_decode(const uint8_t *buf, size_t len,
                               struct vcs_dist_wire_resp *out)
{
    if (!buf || !out)
        return false;
    size_t total = 0;
    if (!vcs_dist_wire_resp_peek_total(buf, len, &total, NULL) || total != len)
        return false;
    uint32_t obj_len = zcl_read_u32_le(buf + 32);
    uint32_t stderr_len = zcl_read_u32_le(buf + 36);
    const uint8_t *obj_p = buf + VCS_DIST_WIRE_RESP_HDR_LEN;
    const uint8_t *err_p = obj_p + obj_len;
    if (!dw_verify_digest(obj_p, obj_len, buf + 40) ||
        !dw_verify_digest(err_p, stderr_len, buf + 72))
        return false;
    out->version = VCS_DIST_WIRE_VERSION;
    out->status = zcl_read_u32_le(buf + 12);
    out->exit_code = (int32_t)zcl_read_u32_le(buf + 16);
    out->elapsed_ms = zcl_read_u64_le(buf + DW_RESP_ELAPSED_OFFSET);
    out->confinement_mask = zcl_read_u32_le(buf + 28);
    out->obj_len = obj_len;
    out->stderr_len = stderr_len;
    memcpy(out->object_sha3, buf + 40, 32);
    memcpy(out->stderr_sha3, buf + 72, 32);
    memcpy(out->worker_pubkey, buf + 104, 32);
    memcpy(out->signature, buf + 136, 64);
    out->obj_bytes = obj_len ? obj_p : NULL;
    out->stderr_bytes = stderr_len ? err_p : NULL;
    return true;
}

static bool dw_add_u64(uint64_t a, uint64_t b, uint64_t *out)
{
    if (UINT64_MAX - a < b)
        return false;
    *out = a + b;
    return true;
}

static bool dw_xfer_ms(size_t bytes, uint64_t bps, uint64_t *out)
{
    if (bps == 0)
        return false;
    uint64_t b = (uint64_t)bytes;
    if (b > UINT64_MAX / UINT64_C(1000))
        return false;
    *out = (b * UINT64_C(1000)) / bps;
    return true;
}

static bool dw_remote_cost_ms(const struct vcs_dist_sched_est *est,
                              size_t input_bytes, size_t predicted_obj_bytes,
                              uint64_t remote_c, uint64_t *r_out)
{
    uint64_t up_ms = 0, down_ms = 0, acc = 0;
    if (!dw_xfer_ms(input_bytes, est->up_bps, &up_ms) ||
        !dw_xfer_ms(predicted_obj_bytes, est->down_bps, &down_ms))
        return false;
    uint64_t parts[6] = {
        est->rtt_ms, up_ms, est->remote_queue_ms,
        remote_c, down_ms, est->verify_ms
    };
    for (size_t i = 0; i < 6; i++) {
        if (!dw_add_u64(acc, parts[i], &acc))
            return false;
    }
    *r_out = acc;
    return true;
}

bool vcs_dist_should_offload(const struct vcs_dist_sched_est *est,
                             size_t input_bytes,
                             size_t predicted_obj_bytes)
{
    if (!est || est->peer_quarantined ||
        input_bytes == 0 || input_bytes > VCS_DIST_WIRE_MAX_PREPROC ||
        predicted_obj_bytes > VCS_DIST_WIRE_MAX_OBJECT)
        return false;
    uint64_t local_c = est->local_p50_ms ? est->local_p50_ms : est->local_p90_ms;
    uint64_t remote_c = est->remote_p50_ms ? est->remote_p50_ms : est->remote_p90_ms;
    uint64_t l_ms = 0, r_ms = 0;
    if (local_c == 0 || remote_c == 0 ||
        !dw_add_u64(est->local_queue_ms, local_c, &l_ms) ||
        !dw_remote_cost_ms(est, input_bytes, predicted_obj_bytes,
                           remote_c, &r_ms))
        return false;
    uint64_t pct = l_ms / UINT64_C(5);
    uint64_t margin = pct > UINT64_C(50) ? pct : UINT64_C(50);
    uint64_t r_with_margin = 0;
    return dw_add_u64(r_ms, margin, &r_with_margin) && r_with_margin < l_ms;
}

void vcs_dist_quarantine_init(struct vcs_dist_quarantine_table *table)
{
    if (!table)
        return;
    memset(table, 0, sizeof(*table));
}

static size_t dw_find_slot(const struct vcs_dist_quarantine_table *table,
                           const uint8_t peer_id[32],
                           const uint8_t toolchain_fp[32])
{
    for (size_t i = 0; i < VCS_DIST_QUARANTINE_MAX; i++) {
        const struct vcs_dist_quarantine_entry *e = &table->entries[i];
        if (e->used && memcmp(e->peer_id, peer_id, 32) == 0 &&
            memcmp(e->toolchain_fp, toolchain_fp, 32) == 0)
            return i;
    }
    return VCS_DIST_QUARANTINE_MAX;
}

bool vcs_dist_quarantine_record_mismatch(
    struct vcs_dist_quarantine_table *table,
    const uint8_t peer_id[32],
    const uint8_t toolchain_fp[32])
{
    if (!table || !peer_id || !toolchain_fp)
        return false;
    size_t existing = dw_find_slot(table, peer_id, toolchain_fp);
    if (existing < VCS_DIST_QUARANTINE_MAX) {
        struct vcs_dist_quarantine_entry *e = &table->entries[existing];
        if (e->mismatch_count < UINT32_MAX)
            e->mismatch_count++;
        return true;
    }
    size_t slot = VCS_DIST_QUARANTINE_MAX;
    for (size_t i = 0; i < VCS_DIST_QUARANTINE_MAX; i++) {
        if (!table->entries[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == VCS_DIST_QUARANTINE_MAX) {
        slot = table->next_evict % VCS_DIST_QUARANTINE_MAX;
        table->next_evict = (slot + 1u) % VCS_DIST_QUARANTINE_MAX;
    } else {
        table->count++;
    }
    struct vcs_dist_quarantine_entry *e = &table->entries[slot];
    e->used = true;
    memcpy(e->peer_id, peer_id, 32);
    memcpy(e->toolchain_fp, toolchain_fp, 32);
    e->mismatch_count = 1;
    return true;
}

bool vcs_dist_quarantine_is_quarantined(
    const struct vcs_dist_quarantine_table *table,
    const uint8_t peer_id[32],
    const uint8_t toolchain_fp[32])
{
    if (!table || !peer_id || !toolchain_fp)
        return false;
    return dw_find_slot(table, peer_id, toolchain_fp) < VCS_DIST_QUARANTINE_MAX;
}

void vcs_dist_quarantine_clear(
    struct vcs_dist_quarantine_table *table,
    const uint8_t peer_id[32],
    const uint8_t toolchain_fp[32])
{
    if (!table || !peer_id || !toolchain_fp)
        return;
    size_t idx = dw_find_slot(table, peer_id, toolchain_fp);
    if (idx >= VCS_DIST_QUARANTINE_MAX)
        return;
    memset(&table->entries[idx], 0, sizeof(table->entries[idx]));
    if (table->count > 0)
        table->count--;
}
