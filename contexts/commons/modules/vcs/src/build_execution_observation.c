/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Canonical physical observations for one immutable build action. */

#include "vcs/build_execution_observation.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa_envelope.h"

#include <string.h>

static const uint8_t k_magic[8] = {'Z','B','O','B','S','V','1','\0'};

static void obs_hash_text(struct sha3_256_ctx *sha, const char *text)
{
    uint64_t len = text ? strlen(text) : 0;
    uint8_t le[8];
    zcl_write_u64_le(le, len);
    sha3_256_write(sha, le, sizeof(le));
    if (len) sha3_256_write(sha, (const uint8_t *)text, (size_t)len);
}

/* True when schema_version, flags or exit_status is invalid. */
static bool obs_header_fields_invalid(
    const struct vcs_build_execution_observation_v1 *o)
{
    return o->schema_version != VCS_BUILD_EXECUTION_OBSERVATION_VERSION ||
        (o->flags & VCS_BUILD_OBS_REQUIRED_FLAGS) !=
            VCS_BUILD_OBS_REQUIRED_FLAGS ||
        (o->flags & ~VCS_BUILD_OBS_REQUIRED_FLAGS) != 0 ||
        o->exit_status < 0 || o->exit_status > 255;
}

/* True when any of the 12 hash-root fields is all zero. */
static bool obs_roots_any_unset(
    const struct vcs_build_execution_observation_v1 *o)
{
    const uint8_t *roots[] = {
        o->action_root, o->action_input_root,
        o->observed_input_bytes_root, o->artifact_root,
        o->output_bytes_root, o->toolchain_root, o->flags_root,
        o->environment_root, o->declared_reads_root,
        o->observed_reads_root, o->declared_writes_root,
        o->observed_writes_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        if (!zcl_bytes_any_set(roots[i], 32)) return true;
    }
    return false;
}

/* True when any of the seven limit fields is zero. */
static bool obs_limits_any_zero(
    const struct vcs_build_execution_observation_v1 *o)
{
    return o->cpu_seconds_limit == 0 || o->memory_bytes_limit == 0 ||
        o->process_limit == 0 || o->file_limit == 0 ||
        o->file_bytes_limit == 0 || o->output_bytes_limit == 0 ||
        o->wall_millis_limit == 0;
}

bool vcs_build_execution_observation_v1_valid(
    const struct vcs_build_execution_observation_v1 *o)
{
    if (!o || obs_header_fields_invalid(o) || obs_roots_any_unset(o) ||
        obs_limits_any_zero(o))
        return false;
    return memcmp(o->declared_reads_root, o->observed_reads_root, 32) == 0;
}

bool vcs_build_execution_observation_v1_serialize(
    const struct vcs_build_execution_observation_v1 *o,
    uint8_t out[VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES])
{
    if (!vcs_build_execution_observation_v1_valid(o) || !out) return false;
    memset(out, 0, VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES);
    memcpy(out, k_magic, sizeof(k_magic));
    zcl_write_u16_le(out + 8, o->schema_version);
    zcl_write_u16_le(out + 10, o->flags);
    zcl_write_u32_le(out + 12, (uint32_t)o->exit_status);
    size_t at = 16;
    const uint8_t *roots[] = {
        o->action_root, o->action_input_root,
        o->observed_input_bytes_root, o->artifact_root,
        o->output_bytes_root, o->toolchain_root, o->flags_root,
        o->environment_root, o->declared_reads_root,
        o->observed_reads_root, o->declared_writes_root,
        o->observed_writes_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        memcpy(out + at, roots[i], 32);
        at += 32;
    }
    const uint64_t limits[] = {
        o->cpu_seconds_limit, o->memory_bytes_limit, o->process_limit,
        o->file_limit, o->file_bytes_limit, o->output_bytes_limit,
        o->wall_millis_limit,
    };
    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        zcl_write_u64_le(out + at, limits[i]);
        at += 8;
    }
    return at == VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES;
}

bool vcs_build_execution_observation_v1_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_build_execution_observation_v1 *out)
{
    if (!wire || !out ||
        wire_len != VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES ||
        memcmp(wire, k_magic, sizeof(k_magic)) != 0)
        return false;
    memset(out, 0, sizeof(*out));
    out->schema_version = zcl_read_u16_le(wire + 8);
    out->flags = zcl_read_u16_le(wire + 10);
    out->exit_status = (int32_t)zcl_read_u32_le(wire + 12);
    size_t at = 16;
    uint8_t *roots[] = {
        out->action_root, out->action_input_root,
        out->observed_input_bytes_root, out->artifact_root,
        out->output_bytes_root, out->toolchain_root, out->flags_root,
        out->environment_root, out->declared_reads_root,
        out->observed_reads_root, out->declared_writes_root,
        out->observed_writes_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        memcpy(roots[i], wire + at, 32);
        at += 32;
    }
    uint64_t *limits[] = {
        &out->cpu_seconds_limit, &out->memory_bytes_limit,
        &out->process_limit, &out->file_limit, &out->file_bytes_limit,
        &out->output_bytes_limit, &out->wall_millis_limit,
    };
    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        *limits[i] = zcl_read_u64_le(wire + at);
        at += 8;
    }
    return at == wire_len && vcs_build_execution_observation_v1_valid(out);
}

bool vcs_build_execution_observation_v1_root(
    const struct vcs_build_execution_observation_v1 *observation,
    uint8_t out[32])
{
    uint8_t wire[VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES];
    if (!out || !vcs_build_execution_observation_v1_serialize(
                    observation, wire))
        return false;
    static const char domain[] = "zcl.build_execution_observation.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, wire, sizeof(wire));
    sha3_256_finalize(&sha, out);
    return true;
}

void vcs_build_execution_read_set_root(
    const uint8_t action_input_root[32],
    const uint8_t observed_input_bytes_root[32],
    const uint8_t toolchain_root[32],
    uint8_t out[32])
{
    static const char domain[] = "zcl.build_execution.read_set.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, action_input_root, 32);
    sha3_256_write(&sha, observed_input_bytes_root, 32);
    sha3_256_write(&sha, toolchain_root, 32);
    sha3_256_finalize(&sha, out);
}

void vcs_build_execution_declared_write_set_root(
    const char *declared_output, uint8_t out[32])
{
    static const char domain[] = "zcl.build_execution.declared_writes.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    obs_hash_text(&sha, declared_output);
    sha3_256_finalize(&sha, out);
}

void vcs_build_execution_observed_write_set_root(
    const char *observed_output, const uint8_t output_bytes_root[32],
    uint8_t out[32])
{
    static const char domain[] = "zcl.build_execution.observed_writes.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    obs_hash_text(&sha, observed_output);
    sha3_256_write(&sha, output_bytes_root, 32);
    sha3_256_finalize(&sha, out);
}

/* PQ evidence is separate from the existing physical-observation schema. */

static const uint8_t pq_obs_magic[8] = {'Z','B','O','B','P','Q','1','\0'};
static const char pq_obs_domain[] = "z23.commons.build_observation.pq.v1";

static bool pq_obs_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    if (!an || !bn) return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (x > UINTPTR_MAX - an || y > UINTPTR_MAX - bn) return true;
    return x < y + bn && y < x + an;
}

static bool pq_obs_disjoint(const void *const *buffers, const size_t *sizes,
    size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        for (size_t j = i + 1; j < count; ++j) {
            if (pq_obs_overlap(buffers[i], sizes[i], buffers[j], sizes[j]))
                return false;
        }
    }
    return true;
}

static bool pq_obs_target_byte(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
        c == '-' || c == '_' || c == '.' || c == '+';
}

static bool pq_obs_target_segments(const char *target, size_t len)
{
    if (!len || target[0] == '-' || target[len - 1] == '-') return false;
    size_t separators = 0;
    for (size_t i = 1; i < len; ++i) {
        if (target[i] != '-') continue;
        if (target[i - 1] == '-') return false;
        ++separators;
    }
    return separators > 0;
}

static size_t pq_obs_target_len(const char *target)
{
    if (!target) return 0;
    for (size_t i = 0; i < 64; ++i) {
        if (!target[i]) return pq_obs_target_segments(target, i) ? i : 0;
        if (!pq_obs_target_byte((unsigned char)target[i])) return 0;
    }
    return 0;
}

static bool pq_obs_valid(const struct zcl_build_obs_pq *o)
{
    if (!o) return false;
    size_t len = pq_obs_target_len(o->target_triple);
    if (!len || zcl_bytes_any_set((const uint8_t *)o->target_triple + len,
                                  64 - len)) return false;
    if (!zcl_bytes_any_set(o->source_root, 32) ||
        !zcl_bytes_any_set(o->recipe_lock_root, 32) ||
        !zcl_bytes_any_set(o->builder_pk, 48)) return false;
    return o->exit_code != 0 || zcl_bytes_any_set(o->artifact_sha3, 32);
}

static void pq_obs_encode(const struct zcl_build_obs_pq *o, uint8_t *wire)
{
    memcpy(wire, pq_obs_magic, 8);
    zcl_write_u16_le(wire + 8, ZCL_BUILD_OBS_PQ_VERSION);
    zcl_write_u16_le(wire + 10, ZCL_SLHDSA_ENV_SHAKE_192S);
    memcpy(wire + 12, o->source_root, 32);
    memcpy(wire + 44, o->recipe_lock_root, 32);
    memcpy(wire + 76, o->artifact_sha3, 32);
    memcpy(wire + 108, o->target_triple, 64);
    zcl_write_u32_le(wire + 172, (uint32_t)o->exit_code);
    zcl_write_u64_le(wire + 176, o->elapsed_ms);
    zcl_write_u64_le(wire + 184, o->built_at_unix);
    memcpy(wire + 192, o->builder_pk, 48);
}

static void pq_obs_decode(const uint8_t *wire, struct zcl_build_obs_pq *o)
{
    memcpy(o->source_root, wire + 12, 32);
    memcpy(o->recipe_lock_root, wire + 44, 32);
    memcpy(o->artifact_sha3, wire + 76, 32);
    memcpy(o->target_triple, wire + 108, 64);
    uint32_t code = zcl_read_u32_le(wire + 172);
    /* Avoid an implementation-defined unsigned-to-signed conversion. */
    o->exit_code = code <= INT32_MAX ? (int32_t)code :
        -1 - (int32_t)(UINT32_MAX - code);
    o->elapsed_ms = zcl_read_u64_le(wire + 176);
    o->built_at_unix = zcl_read_u64_le(wire + 184);
    memcpy(o->builder_pk, wire + 192, 48);
}

static bool pq_obs_header_valid(const uint8_t *wire)
{
    return memcmp(wire, pq_obs_magic, 8) == 0 &&
        zcl_read_u16_le(wire + 8) == ZCL_BUILD_OBS_PQ_VERSION &&
        zcl_read_u16_le(wire + 10) == ZCL_SLHDSA_ENV_SHAKE_192S;
}

bool zcl_build_obs_pq_sign(const struct zcl_build_obs_pq *o,
    const uint8_t pk[48], const uint8_t sk[96],
    uint8_t out[ZCL_BUILD_OBS_PQ_WIRE_BYTES])
{
    if (!o || !pk || !sk || !out) return false;
    const void *buffers[] = {o, pk, sk, out};
    const size_t sizes[] = {sizeof(*o), 48, 96, ZCL_BUILD_OBS_PQ_WIRE_BYTES};
    if (!pq_obs_disjoint(buffers, sizes, 4) || !pq_obs_valid(o)) return false;
    if (memcmp(pk, sk + 48, 48) || memcmp(pk, o->builder_pk, 48)) return false;
    uint8_t wire[ZCL_BUILD_OBS_PQ_WIRE_BYTES] = {0};
    size_t sig_len = 0;
    pq_obs_encode(o, wire);
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        pq_obs_domain, wire, ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES, sk, 96,
        wire + ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES, ZCL_BUILD_OBS_PQ_SIG_BYTES,
        &sig_len);
    if (ok && sig_len == ZCL_BUILD_OBS_PQ_SIG_BYTES) {
        ok = zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            pq_obs_domain, wire, ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES, pk, 48,
            wire + ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES, sig_len);
    } else {
        ok = false;
    }
    if (ok) memcpy(out, wire, sizeof(wire));
    memory_cleanse(wire, sizeof(wire));
    memory_cleanse(&sig_len, sizeof(sig_len));
    return ok;
}

bool zcl_build_obs_pq_verify(const uint8_t *wire, size_t wire_len,
    const uint8_t expected_pk[48], struct zcl_build_obs_pq *out)
{
    if (!wire || !out || wire_len != ZCL_BUILD_OBS_PQ_WIRE_BYTES)
        return false;
    const void *buffers[] = {wire, expected_pk, out};
    const size_t sizes[] = {wire_len, expected_pk ? 48 : 0, sizeof(*out)};
    if (!pq_obs_disjoint(buffers, sizes, 3)) return false;
    if (!pq_obs_header_valid(wire)) return false;
    struct zcl_build_obs_pq decoded = {0};
    pq_obs_decode(wire, &decoded);
    bool ok = pq_obs_valid(&decoded);
    if (expected_pk && memcmp(expected_pk, decoded.builder_pk, 48)) ok = false;
    if (ok) {
        ok = zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            pq_obs_domain, wire, ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES,
            decoded.builder_pk, 48, wire + ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES,
            ZCL_BUILD_OBS_PQ_SIG_BYTES);
    }
    if (ok) memcpy(out, &decoded, sizeof(decoded));
    memory_cleanse(&decoded, sizeof(decoded));
    return ok;
}

bool zcl_build_obs_pq_matches(const struct zcl_build_obs_pq *o,
    const uint8_t source_root[32], const uint8_t recipe_lock_root[32],
    const char *target_triple)
{
    if (!pq_obs_valid(o) || !source_root || !recipe_lock_root) return false;
    if (o->exit_code != 0) return false;
    size_t len = pq_obs_target_len(target_triple);
    if (!len || len != pq_obs_target_len(o->target_triple)) return false;
    return memcmp(o->source_root, source_root, 32) == 0 &&
        memcmp(o->recipe_lock_root, recipe_lock_root, 32) == 0 &&
        memcmp(o->target_triple, target_triple, len) == 0;
}
