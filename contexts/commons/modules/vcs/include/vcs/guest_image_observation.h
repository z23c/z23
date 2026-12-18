/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * guest_image_observation — unsigned copied-byte identities, never execution authority. */
#ifndef ZCL_VCS_GUEST_IMAGE_OBSERVATION_H
#define ZCL_VCS_GUEST_IMAGE_OBSERVATION_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define VCS_GUEST_IMAGE_WIRE_BYTES 208u
#define VCS_GUEST_IMAGE_MAX_BYTES (64u * 1024u * 1024u)
#define VCS_GUEST_EVIDENCE_MAX_BYTES (1024u * 1024u)
#define VCS_GUEST_IMAGE_EVIDENCE_COUNT 3u
struct vcs_guest_image_blob { uint8_t root[32]; uint64_t bytes; };
struct vcs_guest_image_observation {
    struct vcs_guest_image_blob image;
    uint8_t image_sha256[32];
    /* Original provenance, license inventory, source inventory; opaque. */
    struct vcs_guest_image_blob evidence[VCS_GUEST_IMAGE_EVIDENCE_COUNT];
};
/* Fixed v1 COPIED_BYTES_ONLY/RV64LE; exact length and reserved bytes required. */
bool vcs_guest_image_observation_encode(const struct vcs_guest_image_observation *o,
                                       uint8_t out[VCS_GUEST_IMAGE_WIRE_BYTES]);
bool vcs_guest_image_observation_decode(const uint8_t *wire, size_t bytes,
                                       struct vcs_guest_image_observation *out);
/* Checked complete load demand, including observation208; before payload reads. */
bool vcs_guest_image_observation_budget(const struct vcs_guest_image_observation *o,
                                       uint64_t max_image, uint64_t max_total);

#define VCS_GUEST_IMAGE_OBS_PQ_DOMAIN "z23.commons.guest_image_obs.pq.v1"
#define VCS_GUEST_IMAGE_OBS_PQ_PAYLOAD_BYTES 308u
#define VCS_GUEST_IMAGE_OBS_PQ_SIGNATURE_BYTES 16224u
#define VCS_GUEST_IMAGE_OBS_PQ_WIRE_BYTES 16532u
/* Signed claims about confined copied bytes; no execution or policy authority.
 * All flags are opaque signed claims, not permissions. */
struct vcs_guest_image_obs_pq {
    uint8_t image_sha3[32], policy_root[32], proof_root[32], observer_pk[48];
    uint64_t observed_at_unix, image_bytes;
    uint32_t obs_flags;
    char target_triple[64], image_slug[64];
};
/* Allocation-free, fixed wire format. All argument extents must be valid and
 * pairwise disjoint, including read-only inputs, full out_cap and out_len.
 * Failure preserves outputs, except a disjoint sign out_len becomes zero.
 * Sign self-verifies before publishing. Secret keys are exactly 96 bytes.
 * Strings must be nonempty, NUL-terminated and zero-padded. Target components
 * are nonempty and hyphen-separated. Integers are little endian on wire. */
bool vcs_guest_image_obs_pq_sign(const struct vcs_guest_image_obs_pq *o,
    const uint8_t *sk, size_t sk_len, uint8_t *out, size_t out_cap,
    size_t *out_len);
/* pin may be NULL; otherwise exactly 48 bytes, checked before signature work.
 * Parsed output is published only after authentication succeeds. */
bool vcs_guest_image_obs_pq_verify(const uint8_t *wire, size_t bytes,
    const uint8_t *observer_pin, struct vcs_guest_image_obs_pq *out);
/* Checks exact length and SHA3-256; caller must authenticate o separately. */
bool vcs_guest_image_obs_pq_matches_image(const struct vcs_guest_image_obs_pq *o,
    const uint8_t *image, size_t bytes);
#endif
