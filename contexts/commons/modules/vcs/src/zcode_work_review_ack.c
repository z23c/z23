/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Canonical signed acknowledgement of committed review evidence. */
#include "vcs/zcode_work_review_ack.h"
#include "base/bytes.h"
#include "crypto/sha3.h"
#include "vcs/signed_evidence.h"
#include <string.h>

static const uint8_t ack_magic[8] = { 'Z', 'C', 'R', 'A', 'C', 'K', '1', '\n' };
static const char ack_domain[] = "zcl.zcode.review.committed_ack.v1";
static const char key_domain[] = "zcl.zcode.review.committed_ack_key.v1";

static bool ack_root(const struct vcs_zcode_work_review_ack_v1 *ack, uint8_t out[32])
{
    uint8_t body[160];
    memcpy(body, ack->request_root, 32);
    memcpy(body + 32, ack->admission_root, 32);
    memcpy(body + 64, ack->result_root, 32);
    memcpy(body + 96, ack->receipt_root, 32);
    memcpy(body + 128, ack->requester_pubkey, 32);
    return vcs_signed_evidence_root(ack_domain, sizeof(ack_domain), body, sizeof(body), out);
}

static bool ack_message_root(uint8_t type, const void *object, uint8_t out[32])
{
    struct vcs_zcode_work_swarm_message message = { .type = type };
    if (type == VCS_ZCODE_WORK_SWARM_ADMISSION)
        message.body.admission = *(const struct vcs_zcode_work_admission_v1 *)object;
    else if (type == VCS_ZCODE_WORK_SWARM_REVIEW_RESULT)
        message.body.review_result = *(const struct vcs_zcode_work_review_result_v1 *)object;
    else return false;
    uint8_t wire[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
    size_t len = 0;
    if (!vcs_zcode_work_swarm_serialize(&message, wire, sizeof(wire), &len)) return false;
    sha3_256(wire, len, out);
    return true;
}

static bool ack_bind(const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result,
    struct vcs_zcode_work_review_ack_v1 *out)
{
    uint8_t lease[32];
    if (!request || !admission || !result || !out ||
        !vcs_zcode_work_review_lease_id(request, admission, admission->worker_signer, lease) ||
        !vcs_zcode_work_review_result_verify(request, result, admission->worker_signer) ||
        memcmp(lease, result->result.receipt.lease_id, 32) != 0 ||
        !vcs_zcode_work_review_request_root(request, out->request_root) ||
        !ack_message_root(VCS_ZCODE_WORK_SWARM_ADMISSION, admission, out->admission_root) ||
        !ack_message_root(VCS_ZCODE_WORK_SWARM_REVIEW_RESULT, result, out->result_root) ||
        vcs_zcode_work_receipt_id(&result->result.receipt, out->receipt_root) != VCS_ZCODE_DEV_OK)
        return false;
    memcpy(out->requester_pubkey, request->requester_pubkey, 32);
    return true;
}

bool vcs_zcode_work_review_ack_lookup(const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result, uint8_t out[32])
{
    struct vcs_zcode_work_review_ack_v1 ack = {0};
    uint8_t root[32];
    return out && ack_bind(request, admission, result, &ack) && ack_root(&ack, root) &&
        vcs_signed_evidence_root(key_domain, sizeof(key_domain), root, sizeof(root), out);
}

bool vcs_zcode_work_review_ack_seal(const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result,
    const uint8_t secret[32], const uint8_t pubkey[32],
    struct vcs_zcode_work_review_ack_v1 *out)
{
    if (!out || !secret || !pubkey) return false;
    memset(out, 0, sizeof(*out));
    uint8_t root[32];
    return ack_bind(request, admission, result, out) &&
        memcmp(out->requester_pubkey, pubkey, 32) == 0 && ack_root(out, root) &&
        vcs_signed_evidence_seal_root(root, secret, pubkey, out->signature);
}

bool vcs_zcode_work_review_ack_verify(const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result,
    const struct vcs_zcode_work_review_ack_v1 *ack)
{
    struct vcs_zcode_work_review_ack_v1 expected = {0};
    uint8_t root[32];
    return ack && ack_bind(request, admission, result, &expected) &&
        memcmp(ack->request_root, expected.request_root, 32) == 0 &&
        memcmp(ack->admission_root, expected.admission_root, 32) == 0 &&
        memcmp(ack->result_root, expected.result_root, 32) == 0 &&
        memcmp(ack->receipt_root, expected.receipt_root, 32) == 0 &&
        memcmp(ack->requester_pubkey, expected.requester_pubkey, 32) == 0 &&
        ack_root(ack, root) && vcs_signed_evidence_verify_root(root, ack->signature,
            ack->requester_pubkey, request->requester_pubkey);
}

bool vcs_zcode_work_review_ack_serialize(const struct vcs_zcode_work_review_ack_v1 *ack,
    uint8_t out[VCS_ZCODE_WORK_REVIEW_ACK_WIRE_BYTES])
{
    if (!ack || !out) return false;
    memcpy(out, ack_magic, 8);
    memcpy(out + 8, ack->request_root, 32);
    memcpy(out + 40, ack->admission_root, 32);
    memcpy(out + 72, ack->result_root, 32);
    memcpy(out + 104, ack->receipt_root, 32);
    memcpy(out + 136, ack->requester_pubkey, 32);
    memcpy(out + 168, ack->signature, 64);
    return true;
}

bool vcs_zcode_work_review_ack_parse(const uint8_t *wire, size_t len,
    struct vcs_zcode_work_review_ack_v1 *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!wire || len != VCS_ZCODE_WORK_REVIEW_ACK_WIRE_BYTES || memcmp(wire, ack_magic, 8) != 0)
        return false;
    memcpy(out->request_root, wire + 8, 32);
    memcpy(out->admission_root, wire + 40, 32);
    memcpy(out->result_root, wire + 72, 32);
    memcpy(out->receipt_root, wire + 104, 32);
    memcpy(out->requester_pubkey, wire + 136, 32);
    memcpy(out->signature, wire + 168, 64);
    uint8_t root[32];
    return zcl_bytes_any_set(out->request_root, 32) && zcl_bytes_any_set(out->admission_root, 32) &&
        zcl_bytes_any_set(out->result_root, 32) && zcl_bytes_any_set(out->receipt_root, 32) &&
        ack_root(out, root) && vcs_signed_evidence_verify_root(root, out->signature,
            out->requester_pubkey, out->requester_pubkey);
}
