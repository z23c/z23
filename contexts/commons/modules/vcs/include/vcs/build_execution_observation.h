/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Canonical physical observations for one immutable build action. */

#ifndef ZCL_VCS_BUILD_EXECUTION_OBSERVATION_H
#define ZCL_VCS_BUILD_EXECUTION_OBSERVATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_BUILD_EXECUTION_OBSERVATION_VERSION 1u
#define VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES 456u

enum vcs_build_execution_observation_flags {
    VCS_BUILD_OBS_FULL_ISOLATION = 1u << 0,
    VCS_BUILD_OBS_NETWORK_DENIED = 1u << 1,
    VCS_BUILD_OBS_FRESH_SCRATCH = 1u << 2,
    VCS_BUILD_OBS_INPUT_READ_ONLY = 1u << 3,
    VCS_BUILD_OBS_ENVIRONMENT_SCRUBBED = 1u << 4,
    VCS_BUILD_OBS_OUTPUT_BOUNDED = 1u << 5,
    VCS_BUILD_OBS_READ_SET_COMPLETE = 1u << 6,
    VCS_BUILD_OBS_WRITE_SET_COMPLETE = 1u << 7,
};

#define VCS_BUILD_OBS_REQUIRED_FLAGS \
    (VCS_BUILD_OBS_FULL_ISOLATION | VCS_BUILD_OBS_NETWORK_DENIED | \
     VCS_BUILD_OBS_FRESH_SCRATCH | VCS_BUILD_OBS_INPUT_READ_ONLY | \
     VCS_BUILD_OBS_ENVIRONMENT_SCRUBBED | VCS_BUILD_OBS_OUTPUT_BOUNDED | \
     VCS_BUILD_OBS_READ_SET_COMPLETE | VCS_BUILD_OBS_WRITE_SET_COMPLETE)

struct vcs_build_execution_observation_v1 {
    uint16_t schema_version;
    uint16_t flags;
    int32_t exit_status;
    uint8_t action_root[32];
    uint8_t action_input_root[32];
    uint8_t observed_input_bytes_root[32];
    uint8_t artifact_root[32];
    uint8_t output_bytes_root[32];
    uint8_t toolchain_root[32];
    uint8_t flags_root[32];
    uint8_t environment_root[32];
    uint8_t declared_reads_root[32];
    uint8_t observed_reads_root[32];
    uint8_t declared_writes_root[32];
    uint8_t observed_writes_root[32];
    uint64_t cpu_seconds_limit;
    uint64_t memory_bytes_limit;
    uint64_t process_limit;
    uint64_t file_limit;
    uint64_t file_bytes_limit;
    uint64_t output_bytes_limit;
    uint64_t wall_millis_limit;
};

bool vcs_build_execution_observation_v1_valid(
    const struct vcs_build_execution_observation_v1 *observation);
bool vcs_build_execution_observation_v1_serialize(
    const struct vcs_build_execution_observation_v1 *observation,
    uint8_t out[VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES]);
bool vcs_build_execution_observation_v1_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_build_execution_observation_v1 *out);
bool vcs_build_execution_observation_v1_root(
    const struct vcs_build_execution_observation_v1 *observation,
    uint8_t out[32]);

void vcs_build_execution_read_set_root(
    const uint8_t action_input_root[32],
    const uint8_t observed_input_bytes_root[32],
    const uint8_t toolchain_root[32],
    uint8_t out[32]);
void vcs_build_execution_declared_write_set_root(
    const char *declared_output, uint8_t out[32]);
void vcs_build_execution_observed_write_set_root(
    const char *observed_output, const uint8_t output_bytes_root[32],
    uint8_t out[32]);

/* Independent PQ build evidence; never authorizes artifact execution. */
#define ZCL_BUILD_OBS_PQ_VERSION 1u
#define ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES 240u
#define ZCL_BUILD_OBS_PQ_SIG_BYTES 16224u
#define ZCL_BUILD_OBS_PQ_WIRE_BYTES 16464u

struct zcl_build_obs_pq {
    uint8_t source_root[32];
    uint8_t recipe_lock_root[32];
    uint8_t artifact_sha3[32];
    char target_triple[64];
    int32_t exit_code;
    uint64_t elapsed_ms;
    uint64_t built_at_unix;
    uint8_t builder_pk[48];
};

/* All buffers must be pairwise disjoint, including input buffers. Failure
 * leaves every caller buffer unchanged. expected_pk may be NULL. Targets
 * contain at least two nonempty hyphen-separated components, each using
 * lowercase ASCII letters, digits, dot, underscore and plus, with a NUL
 * terminator and zero padding in observations. matches requires exit zero.
 * Domain z23.commons.build_observation.pq.v1, SLH-DSA-SHAKE-192s;
 * 240 payload bytes followed by the 16224-byte envelope signature.
 * Wire: ZBOBPQ1\0, le16 version, le16 envelope algorithm, roots, target,
 * le32 exit, le64 elapsed, le64 built-at, builder key, envelope signature. */
bool zcl_build_obs_pq_sign(const struct zcl_build_obs_pq *observation,
    const uint8_t pk[48], const uint8_t sk[96],
    uint8_t out[ZCL_BUILD_OBS_PQ_WIRE_BYTES]);
bool zcl_build_obs_pq_verify(const uint8_t *wire, size_t wire_len,
    const uint8_t expected_pk[48], struct zcl_build_obs_pq *out);
bool zcl_build_obs_pq_matches(const struct zcl_build_obs_pq *observation,
    const uint8_t source_root[32], const uint8_t recipe_lock_root[32],
    const char *target_triple);

#endif /* ZCL_VCS_BUILD_EXECUTION_OBSERVATION_H */
