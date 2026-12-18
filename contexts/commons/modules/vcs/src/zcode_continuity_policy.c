/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical continuity policies, v1 simulation-only and PQ-signed. */
#include "vcs/zcode_continuity_policy.h"

#include "base/bytes.h"
#include "base/checked.h"
#include "codec/cursor.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/signed_evidence.h"

#include <stdbool.h>
#include <string.h>

static_assert(ZCODE_CONTINUITY_POLICY_PQ_MAGIC_BYTES ==
                  sizeof(ZCODE_CONTINUITY_POLICY_PQ_MAGIC) - 1u,
              "the PQ wire magic is its 8 spelled bytes");
static_assert((enum zcl_slhdsa_envelope_alg)ZCODE_CONTINUITY_POLICY_PQ_ALG ==
                  ZCL_SLHDSA_ENV_SHAKE_192S,
              "the PQ wire algorithm is SLH-DSA-SHAKE-192s");
static_assert(ZCODE_CONTINUITY_POLICY_PQ_PK_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
              "the PQ public key has the FIPS 205 size");
static_assert(ZCODE_CONTINUITY_POLICY_PQ_SK_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
              "the PQ secret key has the FIPS 205 size");
static_assert(ZCODE_CONTINUITY_POLICY_PQ_SIG_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
              "the PQ signature has the FIPS 205 size");
/* The body is the header followed by the struct's fields in declaration
 * order, so no field can move without moving its wire offset. */
static_assert(offsetof(struct zcode_continuity_policy_pq, signature) +
                  ZCODE_CONTINUITY_POLICY_PQ_HEADER_BYTES ==
              ZCODE_CONTINUITY_POLICY_PQ_BODY_BYTES,
              "the PQ body ends where the signature field begins");

static const uint8_t continuity_magic[8] =
    {'Z','C','C','O','N','T','\r','\n'};

/* All-zero root used as the empty side of a transition. It has static
 * storage because the event-key shape keeps pointers to it. */
static const uint8_t continuity_zero_root[32];

static const char *const continuity_error_names[] = {
    [VCS_ZCODE_CONTINUITY_OK] = "ok",
    [VCS_ZCODE_CONTINUITY_NULL] = "null-argument",
    [VCS_ZCODE_CONTINUITY_WIRE_SIZE] = "wire-size",
    [VCS_ZCODE_CONTINUITY_MAGIC] = "wire-magic",
    [VCS_ZCODE_CONTINUITY_VERSION] = "schema-version",
    [VCS_ZCODE_CONTINUITY_EVENT_MASK] = "closed-event-mask",
    [VCS_ZCODE_CONTINUITY_FLAGS] = "authority-or-simulation-flags",
    [VCS_ZCODE_CONTINUITY_ROOT] = "required-root",
    [VCS_ZCODE_CONTINUITY_TRANSITION] = "capsule-transition",
    [VCS_ZCODE_CONTINUITY_CAP] = "cycle-or-amount-cap",
    [VCS_ZCODE_CONTINUITY_TIME] = "time-order",
    [VCS_ZCODE_CONTINUITY_SEQUENCE] = "sequence",
    [VCS_ZCODE_CONTINUITY_SIGNATURE] = "signature",
    [VCS_ZCODE_CONTINUITY_CONTEXT] = "validation-context",
    [VCS_ZCODE_CONTINUITY_CAS] = "canonical-cas",
    [VCS_ZCODE_CONTINUITY_NETWORK] = "network-mismatch",
    [VCS_ZCODE_CONTINUITY_CONTRIBUTOR] = "contributor-binding",
    [VCS_ZCODE_CONTINUITY_PACKAGE] = "package-binding",
    [VCS_ZCODE_CONTINUITY_RELEASE] = "release-binding",
    [VCS_ZCODE_CONTINUITY_PROOF_POLICY] = "proof-policy-binding",
};

const char *vcs_zcode_continuity_error_string(
    enum vcs_zcode_continuity_error error)
{
    size_t count = sizeof(continuity_error_names) /
                   sizeof(continuity_error_names[0]);
    if ((size_t)error < count && continuity_error_names[error] != NULL)
        return continuity_error_names[error];
    return "unknown";
}

static enum vcs_zcode_continuity_error continuity_check_header(
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    if (policy->schema_version != VCS_ZCODE_CONTINUITY_POLICY_VERSION)
        return VCS_ZCODE_CONTINUITY_VERSION;
    if (policy->event_mask == 0 ||
        (policy->event_mask & ~VCS_ZCODE_CONTINUITY_ALLOWED_EVENT_MASK) != 0)
        return VCS_ZCODE_CONTINUITY_EVENT_MASK;
    uint8_t required = VCS_ZCODE_CONTINUITY_NO_AUTHORITY |
                       VCS_ZCODE_CONTINUITY_SIMULATION_ONLY;
    uint8_t allowed = required | VCS_ZCODE_CONTINUITY_ANONYMOUS_DISPLAY;
    if ((policy->flags & required) != required ||
        (policy->flags & ~allowed) != 0)
        return VCS_ZCODE_CONTINUITY_FLAGS;
    return VCS_ZCODE_CONTINUITY_OK;
}

static enum vcs_zcode_continuity_error continuity_check_roots(
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    const uint8_t *roots[] = {
        policy->network_genesis_root,
        policy->zc23_token_or_simulation_root,
        policy->patron_contributor_binding_root, policy->patron_zid_pubkey,
        policy->package_root, policy->current_release_root,
        policy->from_capsule_root, policy->to_capsule_root,
        policy->proof_policy_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        if (!zcl_bytes_any_set(roots[i], 32))
            return VCS_ZCODE_CONTINUITY_ROOT;
    if (memcmp(policy->from_capsule_root, policy->to_capsule_root, 32) == 0)
        return VCS_ZCODE_CONTINUITY_TRANSITION;
    return VCS_ZCODE_CONTINUITY_OK;
}

static enum vcs_zcode_continuity_error continuity_check_caps(
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    uint64_t maximum_total = 0;
    if (policy->maximum_cycles == 0 || policy->per_cycle_cap_atoms == 0 ||
        policy->total_cap_atoms < policy->per_cycle_cap_atoms ||
        !zcl_u64_mul(policy->maximum_cycles, policy->per_cycle_cap_atoms,
                     &maximum_total) ||
        policy->total_cap_atoms > maximum_total)
        return VCS_ZCODE_CONTINUITY_CAP;
    return VCS_ZCODE_CONTINUITY_OK;
}

static enum vcs_zcode_continuity_error continuity_check_time_sequence(
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    if (policy->created_unix <= 0 ||
        policy->expires_unix <= policy->created_unix)
        return VCS_ZCODE_CONTINUITY_TIME;
    if (policy->sequence == 0) return VCS_ZCODE_CONTINUITY_SEQUENCE;
    return VCS_ZCODE_CONTINUITY_OK;
}

static enum vcs_zcode_continuity_error continuity_fields(
    const struct vcs_zcode_continuity_policy_v1 *policy, bool signed_wire)
{
    if (!policy) return VCS_ZCODE_CONTINUITY_NULL;
    enum vcs_zcode_continuity_error error = continuity_check_header(policy);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    error = continuity_check_roots(policy);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    error = continuity_check_caps(policy);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    error = continuity_check_time_sequence(policy);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    if (signed_wire && !zcl_bytes_any_set(policy->signature, 32))
        return VCS_ZCODE_CONTINUITY_SIGNATURE;
    return VCS_ZCODE_CONTINUITY_OK;
}

enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_validate(
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    return continuity_fields(policy, true);
}

static bool continuity_write_head(struct zcl_codec_writer *writer,
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    return zcl_codec_write_bytes(writer, continuity_magic, 8) &&
        zcl_codec_write_u16le(writer, policy->schema_version) &&
        zcl_codec_write_u16le(writer, policy->event_mask) &&
        zcl_codec_write_u8(writer, policy->flags) &&
        zcl_codec_write_u8(writer, 0) &&
        zcl_codec_write_u16le(writer, 0);
}

static bool continuity_write_roots(struct zcl_codec_writer *writer,
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    return zcl_codec_write_bytes(writer, policy->network_genesis_root, 32) &&
        zcl_codec_write_bytes(writer,
            policy->zc23_token_or_simulation_root, 32) &&
        zcl_codec_write_bytes(writer,
            policy->patron_contributor_binding_root, 32) &&
        zcl_codec_write_bytes(writer, policy->patron_zid_pubkey, 32) &&
        zcl_codec_write_bytes(writer, policy->package_root, 32) &&
        zcl_codec_write_bytes(writer, policy->current_release_root, 32) &&
        zcl_codec_write_bytes(writer, policy->from_capsule_root, 32) &&
        zcl_codec_write_bytes(writer, policy->to_capsule_root, 32) &&
        zcl_codec_write_bytes(writer, policy->proof_policy_root, 32);
}

static bool continuity_write_tail(struct zcl_codec_writer *writer,
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    return zcl_codec_write_u32le(writer, policy->maximum_cycles) &&
        zcl_codec_write_u32le(writer, 0) &&
        zcl_codec_write_u64le(writer, policy->per_cycle_cap_atoms) &&
        zcl_codec_write_u64le(writer, policy->total_cap_atoms) &&
        zcl_codec_write_i64le(writer, policy->created_unix) &&
        zcl_codec_write_i64le(writer, policy->expires_unix) &&
        zcl_codec_write_u64le(writer, policy->sequence);
}

static enum vcs_zcode_continuity_error continuity_body(
    const struct vcs_zcode_continuity_policy_v1 *policy,
    uint8_t out[VCS_ZCODE_CONTINUITY_POLICY_BODY_BYTES])
{
    enum vcs_zcode_continuity_error error =
        continuity_fields(policy, false);
    if (error != VCS_ZCODE_CONTINUITY_OK || !out)
        return out ? error : VCS_ZCODE_CONTINUITY_NULL;
    struct zcl_codec_writer writer;
    zcl_codec_writer_init(&writer, out,
                          VCS_ZCODE_CONTINUITY_POLICY_BODY_BYTES);
    bool ok = continuity_write_head(&writer, policy) &&
        continuity_write_roots(&writer, policy) &&
        continuity_write_tail(&writer, policy);
    size_t written = 0;
    return ok && zcl_codec_writer_finish(&writer, &written) &&
           written == VCS_ZCODE_CONTINUITY_POLICY_BODY_BYTES
        ? VCS_ZCODE_CONTINUITY_OK : VCS_ZCODE_CONTINUITY_WIRE_SIZE;
}

static enum vcs_zcode_continuity_error continuity_signing_root(
    const struct vcs_zcode_continuity_policy_v1 *policy, uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!out) return VCS_ZCODE_CONTINUITY_NULL;
    uint8_t body[VCS_ZCODE_CONTINUITY_POLICY_BODY_BYTES];
    enum vcs_zcode_continuity_error error = continuity_body(policy, body);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    static const char domain[] = VCS_ZCODE_CONTINUITY_POLICY_DOMAIN;
    return vcs_signed_evidence_root(
               domain, sizeof(domain), body, sizeof(body), out)
        ? VCS_ZCODE_CONTINUITY_OK : VCS_ZCODE_CONTINUITY_NULL;
}

enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_serialize(
    const struct vcs_zcode_continuity_policy_v1 *policy,
    uint8_t out[VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES])
{
    if (!out) return VCS_ZCODE_CONTINUITY_NULL;
    enum vcs_zcode_continuity_error error = continuity_fields(policy, true);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    error = continuity_body(policy, out);
    if (error == VCS_ZCODE_CONTINUITY_OK)
        memcpy(out + VCS_ZCODE_CONTINUITY_POLICY_BODY_BYTES,
               policy->signature, 64);
    return error;
}

static bool continuity_read_head(struct zcl_codec_reader *reader,
    uint8_t magic[8], struct vcs_zcode_continuity_policy_v1 *out,
    uint8_t *reserved8, uint16_t *reserved16)
{
    return zcl_codec_read_bytes(reader, magic, 8) &&
        zcl_codec_read_u16le(reader, &out->schema_version) &&
        zcl_codec_read_u16le(reader, &out->event_mask) &&
        zcl_codec_read_u8(reader, &out->flags) &&
        zcl_codec_read_u8(reader, reserved8) &&
        zcl_codec_read_u16le(reader, reserved16);
}

static bool continuity_read_roots(struct zcl_codec_reader *reader,
    struct vcs_zcode_continuity_policy_v1 *out)
{
    return zcl_codec_read_bytes(reader, out->network_genesis_root, 32) &&
        zcl_codec_read_bytes(reader,
            out->zc23_token_or_simulation_root, 32) &&
        zcl_codec_read_bytes(reader,
            out->patron_contributor_binding_root, 32) &&
        zcl_codec_read_bytes(reader, out->patron_zid_pubkey, 32) &&
        zcl_codec_read_bytes(reader, out->package_root, 32) &&
        zcl_codec_read_bytes(reader, out->current_release_root, 32) &&
        zcl_codec_read_bytes(reader, out->from_capsule_root, 32) &&
        zcl_codec_read_bytes(reader, out->to_capsule_root, 32) &&
        zcl_codec_read_bytes(reader, out->proof_policy_root, 32);
}

static bool continuity_read_tail(struct zcl_codec_reader *reader,
    struct vcs_zcode_continuity_policy_v1 *out, uint32_t *reserved32)
{
    return zcl_codec_read_u32le(reader, &out->maximum_cycles) &&
        zcl_codec_read_u32le(reader, reserved32) &&
        zcl_codec_read_u64le(reader, &out->per_cycle_cap_atoms) &&
        zcl_codec_read_u64le(reader, &out->total_cap_atoms) &&
        zcl_codec_read_i64le(reader, &out->created_unix) &&
        zcl_codec_read_i64le(reader, &out->expires_unix) &&
        zcl_codec_read_u64le(reader, &out->sequence) &&
        zcl_codec_read_bytes(reader, out->signature, 64) &&
        zcl_codec_reader_finish(reader);
}

enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_continuity_policy_v1 *out)
{
    if (!wire || !out) return VCS_ZCODE_CONTINUITY_NULL;
    memset(out, 0, sizeof(*out));
    if (wire_len != VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES)
        return VCS_ZCODE_CONTINUITY_WIRE_SIZE;
    struct zcl_codec_reader reader;
    uint8_t magic[8], reserved8 = 0;
    uint16_t reserved16 = 0;
    uint32_t reserved32 = 0;
    zcl_codec_reader_init(&reader, wire, wire_len);
    bool ok = continuity_read_head(&reader, magic, out, &reserved8,
                                   &reserved16) &&
        continuity_read_roots(&reader, out) &&
        continuity_read_tail(&reader, out, &reserved32);
    enum vcs_zcode_continuity_error error = !ok
        ? VCS_ZCODE_CONTINUITY_WIRE_SIZE
        : memcmp(magic, continuity_magic, 8) != 0
            ? VCS_ZCODE_CONTINUITY_MAGIC
            : reserved8 || reserved16 || reserved32
                ? VCS_ZCODE_CONTINUITY_FLAGS
                : continuity_fields(out, true);
    if (error != VCS_ZCODE_CONTINUITY_OK) memset(out, 0, sizeof(*out));
    return error;
}

enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_root(
    const struct vcs_zcode_continuity_policy_v1 *policy, uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!out) return VCS_ZCODE_CONTINUITY_NULL;
    uint8_t wire[VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES];
    enum vcs_zcode_continuity_error error =
        vcs_zcode_continuity_policy_serialize(policy, wire);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    static const char domain[] = VCS_ZCODE_CONTINUITY_POLICY_ROOT_DOMAIN;
    return vcs_signed_evidence_root(
               domain, sizeof(domain), wire, sizeof(wire), out)
        ? VCS_ZCODE_CONTINUITY_OK : VCS_ZCODE_CONTINUITY_NULL;
}

enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_seal(
    struct vcs_zcode_continuity_policy_v1 *policy,
    const uint8_t secret[32], const uint8_t pubkey[32])
{
    if (!policy || !secret || !pubkey) return VCS_ZCODE_CONTINUITY_NULL;
    if (memcmp(policy->patron_zid_pubkey, pubkey, 32) != 0)
        return VCS_ZCODE_CONTINUITY_SIGNATURE;
    uint8_t root[32];
    enum vcs_zcode_continuity_error error =
        continuity_signing_root(policy, root);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    return vcs_signed_evidence_seal_root(
               root, secret, pubkey, policy->signature)
        ? VCS_ZCODE_CONTINUITY_OK : VCS_ZCODE_CONTINUITY_NULL;
}

enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_verify(
    const struct vcs_zcode_continuity_policy_v1 *policy, int64_t now_unix)
{
    enum vcs_zcode_continuity_error error = continuity_fields(policy, true);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    if (now_unix < policy->created_unix || now_unix >= policy->expires_unix)
        return VCS_ZCODE_CONTINUITY_TIME;
    uint8_t root[32];
    error = continuity_signing_root(policy, root);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    return vcs_signed_evidence_verify_root(
               root, policy->signature, policy->patron_zid_pubkey,
               policy->patron_zid_pubkey)
        ? VCS_ZCODE_CONTINUITY_OK : VCS_ZCODE_CONTINUITY_SIGNATURE;
}

/* Maps a creation category to its event class and score unit. Shared by the
 * continuity and creation event keys so the two cannot drift apart. */
static bool creation_event_class(uint16_t category, uint8_t *event_class,
    uint8_t *score_unit)
{
    switch (category) {
    case VCS_ZCODE_CREATION_BORN_RED_FIX:
    case VCS_ZCODE_CREATION_SECURITY_FIX:
        *event_class = 1;
        *score_unit = VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST;
        return true;
    case VCS_ZCODE_CREATION_INDEPENDENT_REPRODUCTION:
        *event_class = 2;
        *score_unit = VCS_ZCODE_SCORE_INDEPENDENT_REPRODUCTION;
        return true;
    case VCS_ZCODE_CREATION_COMPATIBILITY:
        *event_class = 3;
        *score_unit = VCS_ZCODE_SCORE_COMPATIBILITY_MAINTENANCE;
        return true;
    case VCS_ZCODE_CREATION_PRESERVATION:
        *event_class = 4;
        *score_unit = VCS_ZCODE_SCORE_COMPATIBILITY_MAINTENANCE;
        return true;
    default:
        return false;
    }
}

static bool continuity_score_matches(
    const struct vcs_zcode_score_receipt_v1 *score,
    const struct vcs_zcode_creation_attribution_v1 *attribution)
{
    return vcs_zcode_score_receipt_verify(score) == VCS_ZCODE_SCORE_OK &&
        memcmp(score->task_root, attribution->task_root, 32) == 0 &&
        memcmp(score->candidate_root, attribution->candidate_root, 32) == 0 &&
        memcmp(score->package_root, attribution->package_root, 32) == 0 &&
        memcmp(score->release_root, attribution->release_root, 32) == 0;
}

static bool continuity_score_awarded(
    const struct vcs_zcode_score_receipt_v1 *score, uint8_t score_unit)
{
    return (score->awarded_mask & (UINT8_C(1) << score_unit)) != 0 &&
        zcl_bytes_any_set(score->evidence_roots[score_unit], 32);
}

static enum vcs_zcode_continuity_error continuity_event_lineage_check(
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    const struct vcs_zcode_continuity_policy_v1 *policy)
{
    if (vcs_zcode_creation_attribution_validate(attribution) !=
            VCS_ZCODE_CREATION_OK ||
        attribution->category == VCS_ZCODE_CREATION_PUBLIC_SOURCE ||
        attribution->lineage_kind !=
            VCS_ZCODE_CREATION_LINEAGE_CONTINUITY_POLICY)
        return VCS_ZCODE_CONTINUITY_EVENT_MASK;
    if (vcs_zcode_continuity_policy_verify(
            policy, attribution->created_unix) != VCS_ZCODE_CONTINUITY_OK)
        return VCS_ZCODE_CONTINUITY_SIGNATURE;
    uint8_t policy_root[32];
    if (vcs_zcode_continuity_policy_root(policy, policy_root) !=
            VCS_ZCODE_CONTINUITY_OK ||
        memcmp(policy_root, attribution->lineage_root, 32) != 0)
        return VCS_ZCODE_CONTINUITY_ROOT;
    return VCS_ZCODE_CONTINUITY_OK;
}

static enum vcs_zcode_continuity_error continuity_event_binding_check(
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    const struct vcs_zcode_continuity_policy_v1 *policy,
    const struct vcs_zcode_task_v1 *task)
{
    if (memcmp(policy->package_root, attribution->package_root, 32) != 0 ||
        memcmp(policy->current_release_root,
               attribution->release_root, 32) != 0)
        return VCS_ZCODE_CONTINUITY_PACKAGE;
    if (memcmp(policy->proof_policy_root,
               attribution->proof_policy_root, 32) != 0 ||
        memcmp(task->proof_policy_root,
               attribution->proof_policy_root, 32) != 0)
        return VCS_ZCODE_CONTINUITY_PROOF_POLICY;
    if (memcmp(task->toolchain_capsule_root,
               policy->to_capsule_root, 32) != 0)
        return VCS_ZCODE_CONTINUITY_TRANSITION;
    if (attribution->award_atoms > policy->per_cycle_cap_atoms)
        return VCS_ZCODE_CONTINUITY_CAP;
    return VCS_ZCODE_CONTINUITY_OK;
}

/* The event shape: class, score unit and the three hashed roots. */
struct continuity_event_shape {
    uint8_t event_class;
    uint8_t score_unit;
    const uint8_t *subject;
    const uint8_t *from;
    const uint8_t *to;
};

static enum vcs_zcode_continuity_error continuity_event_shape(
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    const struct vcs_zcode_continuity_policy_v1 *policy,
    const struct vcs_zcode_score_receipt_v1 *score,
    struct continuity_event_shape *shape)
{
    if (!creation_event_class(attribution->category, &shape->event_class,
                              &shape->score_unit))
        return VCS_ZCODE_CONTINUITY_EVENT_MASK;
    switch (shape->event_class) {
    case 1:
        if ((policy->event_mask & VCS_ZCODE_CONTINUITY_BORN_RED_FIX) == 0)
            return VCS_ZCODE_CONTINUITY_EVENT_MASK;
        shape->subject = score->evidence_roots[shape->score_unit];
        shape->from = continuity_zero_root;
        shape->to = continuity_zero_root;
        break;
    case 2:
        if ((policy->event_mask &
             VCS_ZCODE_CONTINUITY_INDEPENDENT_REPRODUCTION) == 0)
            return VCS_ZCODE_CONTINUITY_EVENT_MASK;
        shape->subject = attribution->release_root;
        shape->from = continuity_zero_root;
        shape->to = policy->to_capsule_root;
        break;
    case 3:
        if ((policy->event_mask & VCS_ZCODE_CONTINUITY_COMPATIBILITY) == 0)
            return VCS_ZCODE_CONTINUITY_EVENT_MASK;
        shape->subject = attribution->package_root;
        shape->from = policy->from_capsule_root;
        shape->to = policy->to_capsule_root;
        break;
    case 4:
        if ((policy->event_mask & VCS_ZCODE_CONTINUITY_PRESERVATION) == 0)
            return VCS_ZCODE_CONTINUITY_EVENT_MASK;
        shape->subject = attribution->release_root;
        shape->from = policy->from_capsule_root;
        shape->to = policy->to_capsule_root;
        break;
    }
    return VCS_ZCODE_CONTINUITY_OK;
}

enum vcs_zcode_continuity_error vcs_zcode_continuity_event_key(
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    const struct vcs_zcode_continuity_policy_v1 *policy,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_score_receipt_v1 *score, uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!attribution || !policy || !task || !score || !out)
        return VCS_ZCODE_CONTINUITY_NULL;
    enum vcs_zcode_continuity_error error =
        continuity_event_lineage_check(attribution, policy);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    error = continuity_event_binding_check(attribution, policy, task);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    if (!continuity_score_matches(score, attribution))
        return VCS_ZCODE_CONTINUITY_CAS;

    struct continuity_event_shape shape = {0};
    error = continuity_event_shape(attribution, policy, score, &shape);
    if (error != VCS_ZCODE_CONTINUITY_OK) return error;
    if (!continuity_score_awarded(score, shape.score_unit))
        return VCS_ZCODE_CONTINUITY_CAS;

    struct sha3_256_ctx sha;
    static const char domain[] = VCS_ZCODE_CONTINUITY_EVENT_KEY_DOMAIN;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, &shape.event_class, sizeof(shape.event_class));
    sha3_256_write(&sha, shape.subject, 32);
    sha3_256_write(&sha, shape.from, 32);
    sha3_256_write(&sha, shape.to, 32);
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_CONTINUITY_OK;
}

enum vcs_zcode_continuity_error vcs_zcode_creation_event_key(
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_score_receipt_v1 *score, uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!attribution || !task || !score || !out)
        return VCS_ZCODE_CONTINUITY_NULL;
    if (vcs_zcode_creation_attribution_validate(attribution) !=
            VCS_ZCODE_CREATION_OK ||
        attribution->category == VCS_ZCODE_CREATION_PUBLIC_SOURCE)
        return VCS_ZCODE_CONTINUITY_EVENT_MASK;
    if (!continuity_score_matches(score, attribution) ||
        memcmp(task->proof_policy_root,
               attribution->proof_policy_root, 32) != 0)
        return VCS_ZCODE_CONTINUITY_CAS;

    uint8_t event_class = 0, score_unit = 0;
    if (!creation_event_class(attribution->category, &event_class,
                              &score_unit))
        return VCS_ZCODE_CONTINUITY_EVENT_MASK;
    if (!continuity_score_awarded(score, score_unit))
        return VCS_ZCODE_CONTINUITY_CAS;

    struct sha3_256_ctx sha;
    static const char domain[] = VCS_ZCODE_CREATION_EVENT_KEY_DOMAIN;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, &event_class, sizeof(event_class));
    sha3_256_write(&sha, score->evidence_roots[score_unit], 32);
    sha3_256_write(&sha, attribution->package_root, 32);
    sha3_256_write(&sha, attribution->release_root, 32);
    sha3_256_write(&sha, task->toolchain_capsule_root, 32);
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_CONTINUITY_OK;
}

/* ── Signed decentralized continuity policy (SLH-DSA-SHAKE-192s) ───────── */

#define CONTINUITY_PQ_BODY ZCODE_CONTINUITY_POLICY_PQ_BODY_BYTES
#define CONTINUITY_PQ_WIRE ZCODE_CONTINUITY_POLICY_PQ_WIRE_BYTES
#define CONTINUITY_PQ_SIG ZCODE_CONTINUITY_POLICY_PQ_SIG_BYTES
#define CONTINUITY_PQ_PK ZCODE_CONTINUITY_POLICY_PQ_PK_BYTES
#define CONTINUITY_PQ_SK ZCODE_CONTINUITY_POLICY_PQ_SK_BYTES
#define CONTINUITY_PQ_SLUG ZCODE_CONTINUITY_POLICY_PQ_SLUG_BYTES
#define CONTINUITY_PQ_ALG \
    ((enum zcl_slhdsa_envelope_alg)ZCODE_CONTINUITY_POLICY_PQ_ALG)

static const char *const continuity_pq_error_names[] = {
    [ZCODE_CONTINUITY_POLICY_PQ_OK] = "ok",
    [ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR] = "null-argument",
    [ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR] =
        "overlapping-or-wrapping-buffer",
    [ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR] = "wire-size",
    [ZCODE_CONTINUITY_POLICY_PQ_MAGIC_ERROR] = "wire-magic",
    [ZCODE_CONTINUITY_POLICY_PQ_VERSION_ERROR] = "schema-version",
    [ZCODE_CONTINUITY_POLICY_PQ_ALG_ERROR] = "signature-algorithm",
    [ZCODE_CONTINUITY_POLICY_PQ_ROOT_ERROR] = "required-root",
    [ZCODE_CONTINUITY_POLICY_PQ_CUSTODIAN_ERROR] = "recovery-custodian",
    [ZCODE_CONTINUITY_POLICY_PQ_TIME_ERROR] = "time-order",
    [ZCODE_CONTINUITY_POLICY_PQ_QUORUM_ERROR] = "mirror-quorum",
    [ZCODE_CONTINUITY_POLICY_PQ_STALE_ERROR] = "mirror-staleness",
    [ZCODE_CONTINUITY_POLICY_PQ_FLAGS_ERROR] = "unknown-continuity-flags",
    [ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR] = "policy-slug",
    [ZCODE_CONTINUITY_POLICY_PQ_KEY_ERROR] = "signing-key",
    [ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR] = "custodian-pin",
    [ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR] = "signature",
    [ZCODE_CONTINUITY_POLICY_PQ_NOT_YET_EFFECTIVE_ERROR] = "not-yet-effective",
    [ZCODE_CONTINUITY_POLICY_PQ_EXPIRED_ERROR] = "expired",
};

const char *zcode_continuity_policy_pq_error_string(
    enum zcode_continuity_policy_pq_error error)
{
    size_t count = sizeof(continuity_pq_error_names) /
                   sizeof(continuity_pq_error_names[0]);
    if ((size_t)error < count && continuity_pq_error_names[error] != NULL)
        return continuity_pq_error_names[error];
    return "unknown";
}

struct continuity_pq_span {
    const void *base;
    size_t len;
};

/* Half-open ranges. An empty range is an absent optional buffer and never
 * overlaps. */
static bool continuity_pq_overlaps(const struct continuity_pq_span *a,
                                   const struct continuity_pq_span *b)
{
    uintptr_t x = (uintptr_t)a->base, y = (uintptr_t)b->base;
    if (!a->len || !b->len) return false;
    return x <= y ? y - x < a->len : x - y < b->len;
}

/* Every buffer must end inside the address space and share no byte with
 * another. This runs before any buffer is read, so a length that would wrap
 * is refused, never dereferenced. */
static bool continuity_pq_spans_disjoint(
    const struct continuity_pq_span *spans, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        uintptr_t base = (uintptr_t)spans[i].base;
        if (base + spans[i].len < base)
            return false;
        for (size_t j = i + 1; j < count; j++)
            if (continuity_pq_overlaps(&spans[i], &spans[j]))
                return false;
    }
    return true;
}

/* 1..63 bytes of [a-z0-9._-], a terminator, then nothing but zeros. */
static bool continuity_pq_slug_valid(
    const char slug[CONTINUITY_PQ_SLUG])
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789._-";
    const char *nul = memchr(slug, '\0', CONTINUITY_PQ_SLUG);
    if (!nul || nul == slug) return false;
    for (const char *p = slug; p < nul; p++)
        if (!strchr(alphabet, (unsigned char)*p)) return false;
    return zcl_bytes_all_zero((const uint8_t *)nul + 1,
                              CONTINUITY_PQ_SLUG - (size_t)(nul - slug) - 1u);
}

static enum zcode_continuity_policy_pq_error continuity_pq_roots_check(
    const struct zcode_continuity_policy_pq *policy)
{
    return zcl_bytes_any_set(policy->policy_root, 32) &&
                   zcl_bytes_any_set(policy->recovery_manifest_root, 32)
               ? ZCODE_CONTINUITY_POLICY_PQ_OK
               : ZCODE_CONTINUITY_POLICY_PQ_ROOT_ERROR;
}

/* The backup custodian is a recovery path only when it is another key. */
static enum zcode_continuity_policy_pq_error continuity_pq_custodians_check(
    const struct zcode_continuity_policy_pq *policy)
{
    if (!zcl_bytes_any_set(policy->custodian_pk, CONTINUITY_PQ_PK) ||
        !zcl_bytes_any_set(policy->backup_pk, CONTINUITY_PQ_PK) ||
        memcmp(policy->custodian_pk, policy->backup_pk, CONTINUITY_PQ_PK) == 0)
        return ZCODE_CONTINUITY_POLICY_PQ_CUSTODIAN_ERROR;
    return ZCODE_CONTINUITY_POLICY_PQ_OK;
}

static enum zcode_continuity_policy_pq_error continuity_pq_limits_check(
    const struct zcode_continuity_policy_pq *policy)
{
    if (policy->effective_at_unix <= 0 ||
        policy->expires_at_unix < policy->effective_at_unix)
        return ZCODE_CONTINUITY_POLICY_PQ_TIME_ERROR;
    if (policy->min_mirror_quorum == 0)
        return ZCODE_CONTINUITY_POLICY_PQ_QUORUM_ERROR;
    if (policy->max_stale_seconds == 0)
        return ZCODE_CONTINUITY_POLICY_PQ_STALE_ERROR;
    if ((policy->continuity_flags &
         ~ZCODE_CONTINUITY_POLICY_PQ_KNOWN_FLAGS) != 0)
        return ZCODE_CONTINUITY_POLICY_PQ_FLAGS_ERROR;
    return continuity_pq_slug_valid(policy->policy_slug)
               ? ZCODE_CONTINUITY_POLICY_PQ_OK
               : ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR;
}

/* The wire rules for every field except the signature. Sign and verify both
 * call this, so a policy verify refuses can never be signed. */
static enum zcode_continuity_policy_pq_error continuity_pq_fields(
    const struct zcode_continuity_policy_pq *policy)
{
    enum zcode_continuity_policy_pq_error error =
        continuity_pq_roots_check(policy);
    if (error == ZCODE_CONTINUITY_POLICY_PQ_OK)
        error = continuity_pq_custodians_check(policy);
    return error == ZCODE_CONTINUITY_POLICY_PQ_OK
               ? continuity_pq_limits_check(policy) : error;
}

static bool continuity_pq_write_keys(struct zcl_codec_writer *writer,
    const struct zcode_continuity_policy_pq *policy)
{
    return zcl_codec_write_bytes(writer, policy->policy_root, 32) &&
           zcl_codec_write_bytes(writer, policy->recovery_manifest_root, 32) &&
           zcl_codec_write_bytes(writer, policy->custodian_pk,
                                 CONTINUITY_PQ_PK) &&
           zcl_codec_write_bytes(writer, policy->backup_pk, CONTINUITY_PQ_PK);
}

static bool continuity_pq_write_limits(struct zcl_codec_writer *writer,
    const struct zcode_continuity_policy_pq *policy)
{
    return zcl_codec_write_i64le(writer, policy->effective_at_unix) &&
           zcl_codec_write_i64le(writer, policy->expires_at_unix) &&
           zcl_codec_write_u32le(writer, policy->min_mirror_quorum) &&
           zcl_codec_write_u32le(writer, policy->max_stale_seconds) &&
           zcl_codec_write_u32le(writer, policy->continuity_flags) &&
           zcl_codec_write_bytes(writer, policy->policy_slug,
                                 CONTINUITY_PQ_SLUG);
}

static bool continuity_pq_body_write(
    const struct zcode_continuity_policy_pq *policy,
    uint8_t body[CONTINUITY_PQ_BODY])
{
    struct zcl_codec_writer writer;
    size_t written = 0;
    zcl_codec_writer_init(&writer, body, CONTINUITY_PQ_BODY);
    return zcl_codec_write_bytes(&writer, ZCODE_CONTINUITY_POLICY_PQ_MAGIC,
                                 ZCODE_CONTINUITY_POLICY_PQ_MAGIC_BYTES) &&
           zcl_codec_write_u8(&writer, ZCODE_CONTINUITY_POLICY_PQ_VERSION) &&
           zcl_codec_write_u8(&writer, ZCODE_CONTINUITY_POLICY_PQ_ALG) &&
           continuity_pq_write_keys(&writer, policy) &&
           continuity_pq_write_limits(&writer, policy) &&
           zcl_codec_writer_finish(&writer, &written) &&
           written == CONTINUITY_PQ_BODY;
}

static enum zcode_continuity_policy_pq_error continuity_pq_read_header(
    struct zcl_codec_reader *reader)
{
    const uint8_t *magic =
        zcl_codec_take(reader, ZCODE_CONTINUITY_POLICY_PQ_MAGIC_BYTES);
    uint8_t version = 0, alg = 0;
    if (!magic || memcmp(magic, ZCODE_CONTINUITY_POLICY_PQ_MAGIC,
                         ZCODE_CONTINUITY_POLICY_PQ_MAGIC_BYTES) != 0)
        return ZCODE_CONTINUITY_POLICY_PQ_MAGIC_ERROR;
    if (!zcl_codec_read_u8(reader, &version) ||
        !zcl_codec_read_u8(reader, &alg))
        return ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR;
    if (version != ZCODE_CONTINUITY_POLICY_PQ_VERSION)
        return ZCODE_CONTINUITY_POLICY_PQ_VERSION_ERROR;
    if (alg != ZCODE_CONTINUITY_POLICY_PQ_ALG)
        return ZCODE_CONTINUITY_POLICY_PQ_ALG_ERROR;
    return ZCODE_CONTINUITY_POLICY_PQ_OK;
}

static bool continuity_pq_read_keys(struct zcl_codec_reader *reader,
    struct zcode_continuity_policy_pq *policy)
{
    return zcl_codec_read_bytes(reader, policy->policy_root, 32) &&
           zcl_codec_read_bytes(reader, policy->recovery_manifest_root, 32) &&
           zcl_codec_read_bytes(reader, policy->custodian_pk,
                                CONTINUITY_PQ_PK) &&
           zcl_codec_read_bytes(reader, policy->backup_pk, CONTINUITY_PQ_PK);
}

static bool continuity_pq_read_limits(struct zcl_codec_reader *reader,
    struct zcode_continuity_policy_pq *policy)
{
    return zcl_codec_read_i64le(reader, &policy->effective_at_unix) &&
           zcl_codec_read_i64le(reader, &policy->expires_at_unix) &&
           zcl_codec_read_u32le(reader, &policy->min_mirror_quorum) &&
           zcl_codec_read_u32le(reader, &policy->max_stale_seconds) &&
           zcl_codec_read_u32le(reader, &policy->continuity_flags) &&
           zcl_codec_read_bytes(reader, policy->policy_slug,
                                CONTINUITY_PQ_SLUG);
}

/* Header first, then the keys, then the pin: a policy from a custodian this
 * caller never listed answers PIN before its fields are judged or its
 * signature is verified. */
static enum zcode_continuity_policy_pq_error continuity_pq_decode(
    const uint8_t wire[CONTINUITY_PQ_BODY],
    struct zcode_continuity_policy_pq *policy,
    const uint8_t expected_custodian_pk[CONTINUITY_PQ_PK])
{
    struct zcl_codec_reader reader;
    zcl_codec_reader_init(&reader, wire, CONTINUITY_PQ_BODY);
    enum zcode_continuity_policy_pq_error error =
        continuity_pq_read_header(&reader);
    if (error == ZCODE_CONTINUITY_POLICY_PQ_OK &&
        (!continuity_pq_read_keys(&reader, policy) ||
         !continuity_pq_read_limits(&reader, policy)))
        error = ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR;
    if (error == ZCODE_CONTINUITY_POLICY_PQ_OK && expected_custodian_pk &&
        memcmp(policy->custodian_pk, expected_custodian_pk,
               CONTINUITY_PQ_PK) != 0)
        error = ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR;
    return error == ZCODE_CONTINUITY_POLICY_PQ_OK
               ? continuity_pq_fields(policy) : error;
}

/* A FIPS 205 secret key ends with its own public key, so the caller's key
 * must carry the policy's custodian. */
static enum zcode_continuity_policy_pq_error continuity_pq_signer(
    const struct zcode_continuity_policy_pq *policy,
    const uint8_t custodian_sk[CONTINUITY_PQ_SK])
{
    enum zcode_continuity_policy_pq_error error =
        continuity_pq_fields(policy);
    if (error == ZCODE_CONTINUITY_POLICY_PQ_OK &&
        memcmp(custodian_sk + CONTINUITY_PQ_PK, policy->custodian_pk,
               CONTINUITY_PQ_PK) != 0)
        return ZCODE_CONTINUITY_POLICY_PQ_KEY_ERROR;
    return error;
}

/* Sign the body into wire, then run the public verify on the result, so the
 * buffer only ever holds a complete envelope that has already verified. */
static bool continuity_pq_produce(
    const struct zcode_continuity_policy_pq *policy,
    const uint8_t custodian_sk[CONTINUITY_PQ_SK],
    uint8_t wire[CONTINUITY_PQ_WIRE])
{
    size_t sig_len = 0;
    return continuity_pq_body_write(policy, wire) &&
           zcl_slhdsa_envelope_sign(
               CONTINUITY_PQ_ALG, ZCODE_CONTINUITY_POLICY_PQ_DOMAIN, wire,
               CONTINUITY_PQ_BODY, custodian_sk, CONTINUITY_PQ_SK,
               wire + CONTINUITY_PQ_BODY, CONTINUITY_PQ_SIG, &sig_len) &&
           zcode_continuity_policy_pq_verify(wire, CONTINUITY_PQ_WIRE, NULL,
                                             NULL) ==
               ZCODE_CONTINUITY_POLICY_PQ_OK;
}

enum zcode_continuity_policy_pq_error zcode_continuity_policy_pq_sign(
    const struct zcode_continuity_policy_pq *policy,
    const uint8_t custodian_sk[CONTINUITY_PQ_SK],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    const struct continuity_pq_span spans[] = {
        {policy, sizeof *policy},
        {custodian_sk, CONTINUITY_PQ_SK},
        {out, out_cap},
        {out_len, sizeof *out_len},
    };
    if (!policy || !custodian_sk || !out || !out_len)
        return ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR;
    if (!continuity_pq_spans_disjoint(spans, sizeof spans / sizeof spans[0]))
        return ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR;
    *out_len = 0;
    if (out_cap < CONTINUITY_PQ_WIRE)
        return ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR;
    enum zcode_continuity_policy_pq_error error =
        continuity_pq_signer(policy, custodian_sk);
    if (error != ZCODE_CONTINUITY_POLICY_PQ_OK) return error;

    uint8_t wire[CONTINUITY_PQ_WIRE];
    if (!continuity_pq_produce(policy, custodian_sk, wire))
        return ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR;
    memcpy(out, wire, sizeof wire);
    *out_len = sizeof wire;
    return ZCODE_CONTINUITY_POLICY_PQ_OK;
}

enum zcode_continuity_policy_pq_error zcode_continuity_policy_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_custodian_pk[CONTINUITY_PQ_PK],
    struct zcode_continuity_policy_pq *out)
{
    const struct continuity_pq_span spans[] = {
        {wire, wire_len},
        {expected_custodian_pk, expected_custodian_pk ? CONTINUITY_PQ_PK : 0},
        {out, out ? sizeof *out : 0},
    };
    if (!wire) return ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR;
    if (!continuity_pq_spans_disjoint(spans, sizeof spans / sizeof spans[0]))
        return ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR;
    if (out) memset(out, 0, sizeof *out);
    if (wire_len != CONTINUITY_PQ_WIRE)
        return ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR;

    struct zcode_continuity_policy_pq policy;
    memset(&policy, 0, sizeof policy);
    enum zcode_continuity_policy_pq_error error =
        continuity_pq_decode(wire, &policy, expected_custodian_pk);
    if (error == ZCODE_CONTINUITY_POLICY_PQ_OK &&
        !zcl_slhdsa_envelope_verify(
            CONTINUITY_PQ_ALG, ZCODE_CONTINUITY_POLICY_PQ_DOMAIN, wire,
            CONTINUITY_PQ_BODY, policy.custodian_pk, CONTINUITY_PQ_PK,
            wire + CONTINUITY_PQ_BODY, CONTINUITY_PQ_SIG))
        error = ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR;
    if (error != ZCODE_CONTINUITY_POLICY_PQ_OK || !out) return error;
    memcpy(policy.signature, wire + CONTINUITY_PQ_BODY, CONTINUITY_PQ_SIG);
    *out = policy;
    return ZCODE_CONTINUITY_POLICY_PQ_OK;
}

enum zcode_continuity_policy_pq_error zcode_continuity_policy_pq_active(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_custodian_pk[CONTINUITY_PQ_PK],
    int64_t now_unix, struct zcode_continuity_policy_pq *out)
{
    struct zcode_continuity_policy_pq local;
    struct zcode_continuity_policy_pq *policy = out ? out : &local;
    enum zcode_continuity_policy_pq_error error =
        zcode_continuity_policy_pq_verify(wire, wire_len,
                                          expected_custodian_pk, policy);
    bool verified = error == ZCODE_CONTINUITY_POLICY_PQ_OK;
    if (verified && now_unix < policy->effective_at_unix)
        error = ZCODE_CONTINUITY_POLICY_PQ_NOT_YET_EFFECTIVE_ERROR;
    if (error == ZCODE_CONTINUITY_POLICY_PQ_OK &&
        now_unix >= policy->expires_at_unix)
        error = ZCODE_CONTINUITY_POLICY_PQ_EXPIRED_ERROR;
    if (out && verified && error != ZCODE_CONTINUITY_POLICY_PQ_OK)
        memset(out, 0, sizeof *out);
    return error;
}
