/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Requester-signed acknowledgement of an exact committed review. */
#ifndef ZCL_VCS_ZCODE_WORK_REVIEW_ACK_H
#define ZCL_VCS_ZCODE_WORK_REVIEW_ACK_H
#include "vcs/zcode_work_swarm.h"
#define VCS_ZCODE_WORK_REVIEW_ACK_WIRE_BYTES 232u
struct vcs_zcode_work_review_ack_v1 {
    uint8_t request_root[32];
    uint8_t admission_root[32];
    uint8_t result_root[32];
    uint8_t receipt_root[32];
    uint8_t requester_pubkey[32];
    uint8_t signature[64];
};
bool vcs_zcode_work_review_ack_lookup(
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result, uint8_t out[32]);
bool vcs_zcode_work_review_ack_seal(
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result,
    const uint8_t secret[32], const uint8_t pubkey[32],
    struct vcs_zcode_work_review_ack_v1 *out);
bool vcs_zcode_work_review_ack_verify(
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result,
    const struct vcs_zcode_work_review_ack_v1 *ack);
/* Parsing proves a self-consistent signature only. Authorization requires
 * verify against the exact locally retained request, admission and result. */
bool vcs_zcode_work_review_ack_serialize(
    const struct vcs_zcode_work_review_ack_v1 *ack,
    uint8_t out[VCS_ZCODE_WORK_REVIEW_ACK_WIRE_BYTES]);
bool vcs_zcode_work_review_ack_parse(const uint8_t *wire, size_t len,
    struct vcs_zcode_work_review_ack_v1 *out);
#endif
