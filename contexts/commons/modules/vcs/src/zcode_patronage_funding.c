/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical fully simulated ZC23 patronage funding receipts. */
#include "vcs/zcode_patronage_funding.h"

#include "base/bytes.h"
#include "base/serialize_le.h"
#include "codec/cursor.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/signed_evidence.h"
#include "vcs/vcs_object.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t funding_magic[8] =
    {'Z','C','P','F','U','N','\r','\n'};

const char *vcs_zcode_patronage_funding_error_string(
    enum vcs_zcode_patronage_funding_error error)
{
    switch (error) {
    case VCS_ZCODE_PATRONAGE_FUNDING_OK: return "ok";
    case VCS_ZCODE_PATRONAGE_FUNDING_NULL: return "null-argument";
    case VCS_ZCODE_PATRONAGE_FUNDING_WIRE_SIZE: return "wire-size";
    case VCS_ZCODE_PATRONAGE_FUNDING_MAGIC: return "wire-magic";
    case VCS_ZCODE_PATRONAGE_FUNDING_SHAPE: return "simulation-shape";
    case VCS_ZCODE_PATRONAGE_FUNDING_ROOT: return "required-root";
    case VCS_ZCODE_PATRONAGE_FUNDING_AMOUNT: return "amount-mismatch";
    case VCS_ZCODE_PATRONAGE_FUNDING_TIME: return "time-order";
    case VCS_ZCODE_PATRONAGE_FUNDING_SIGNATURE: return "signature";
    case VCS_ZCODE_PATRONAGE_FUNDING_INTENT: return "intent-mismatch";
    case VCS_ZCODE_PATRONAGE_FUNDING_CONTEXT: return "validation-context";
    }
    return "unknown";
}

enum vcs_zcode_patronage_funding_error
vcs_zcode_patronage_simulation_plan_root(
    const uint8_t patronage_intent_root[32], uint64_t amount_atoms,
    uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!patronage_intent_root || !out)
        return VCS_ZCODE_PATRONAGE_FUNDING_NULL;
    if (!zcl_bytes_any_set(patronage_intent_root, 32))
        return VCS_ZCODE_PATRONAGE_FUNDING_ROOT;
    if (amount_atoms == 0) return VCS_ZCODE_PATRONAGE_FUNDING_AMOUNT;
    uint8_t amount[8]; zcl_write_u64_le(amount, amount_atoms);
    struct sha3_256_ctx sha;
    static const char domain[] = VCS_ZCODE_PATRONAGE_SIMULATION_PLAN_DOMAIN;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, patronage_intent_root, 32);
    sha3_256_write(&sha, amount, sizeof(amount));
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_PATRONAGE_FUNDING_OK;
}

static bool funding_shape_ok(
    const struct vcs_zcode_patronage_funding_v1 *funding)
{
    return funding->schema_version == VCS_ZCODE_PATRONAGE_FUNDING_VERSION &&
        funding->funding_kind ==
            VCS_ZCODE_PATRONAGE_FUNDING_FULLY_SIMULATED &&
        funding->flags == (VCS_ZCODE_PATRONAGE_FUNDING_NO_LIVE_FUNDS |
                           VCS_ZCODE_PATRONAGE_FUNDING_NO_TRANSACTION_BYTES);
}

static enum vcs_zcode_patronage_funding_error funding_fields(
    const struct vcs_zcode_patronage_funding_v1 *funding, bool signed_wire)
{
    if (!funding) return VCS_ZCODE_PATRONAGE_FUNDING_NULL;
    if (!funding_shape_ok(funding))
        return VCS_ZCODE_PATRONAGE_FUNDING_SHAPE;
    const uint8_t *roots[] = {
        funding->network_genesis_root, funding->patronage_intent_root,
        funding->simulation_plan_root,
        funding->funder_contributor_binding_root, funding->funder_zid_pubkey,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        if (!zcl_bytes_any_set(roots[i], 32))
            return VCS_ZCODE_PATRONAGE_FUNDING_ROOT;
    if (funding->amount_atoms == 0)
        return VCS_ZCODE_PATRONAGE_FUNDING_AMOUNT;
    if (funding->created_unix <= 0 || funding->sequence == 0)
        return VCS_ZCODE_PATRONAGE_FUNDING_TIME;
    uint8_t expected[32];
    if (vcs_zcode_patronage_simulation_plan_root(
            funding->patronage_intent_root, funding->amount_atoms,
            expected) != VCS_ZCODE_PATRONAGE_FUNDING_OK ||
        memcmp(expected, funding->simulation_plan_root, 32) != 0)
        return VCS_ZCODE_PATRONAGE_FUNDING_ROOT;
    if (signed_wire && !zcl_bytes_any_set(funding->signature, 32))
        return VCS_ZCODE_PATRONAGE_FUNDING_SIGNATURE;
    return VCS_ZCODE_PATRONAGE_FUNDING_OK;
}

enum vcs_zcode_patronage_funding_error
vcs_zcode_patronage_funding_validate(
    const struct vcs_zcode_patronage_funding_v1 *funding)
{
    return funding_fields(funding, true);
}

static bool funding_write_prefix(
    struct zcl_codec_writer *writer,
    const struct vcs_zcode_patronage_funding_v1 *funding)
{
    return zcl_codec_write_bytes(writer, funding_magic, 8) &&
        zcl_codec_write_u16le(writer, funding->schema_version) &&
        zcl_codec_write_u8(writer, funding->funding_kind) &&
        zcl_codec_write_u8(writer, funding->flags) &&
        zcl_codec_write_u32le(writer, 0) &&
        zcl_codec_write_bytes(writer, funding->network_genesis_root, 32) &&
        zcl_codec_write_bytes(writer, funding->patronage_intent_root, 32);
}

static bool funding_write_plan(
    struct zcl_codec_writer *writer,
    const struct vcs_zcode_patronage_funding_v1 *funding)
{
    return zcl_codec_write_bytes(writer, funding->simulation_plan_root, 32) &&
        zcl_codec_write_bytes(writer,
            funding->funder_contributor_binding_root, 32);
}

static bool funding_write_payer(
    struct zcl_codec_writer *writer,
    const struct vcs_zcode_patronage_funding_v1 *funding)
{
    return zcl_codec_write_bytes(writer, funding->funder_zid_pubkey, 32) &&
        zcl_codec_write_u64le(writer, funding->amount_atoms);
}

static bool funding_write_clock(
    struct zcl_codec_writer *writer,
    const struct vcs_zcode_patronage_funding_v1 *funding)
{
    return zcl_codec_write_i64le(writer, funding->created_unix) &&
        zcl_codec_write_u64le(writer, funding->sequence);
}

static bool funding_write_fields(
    struct zcl_codec_writer *writer,
    const struct vcs_zcode_patronage_funding_v1 *funding)
{
    return funding_write_prefix(writer, funding) &&
        funding_write_plan(writer, funding) &&
        funding_write_payer(writer, funding) &&
        funding_write_clock(writer, funding);
}

static enum vcs_zcode_patronage_funding_error funding_body(
    const struct vcs_zcode_patronage_funding_v1 *funding,
    uint8_t out[VCS_ZCODE_PATRONAGE_FUNDING_BODY_BYTES])
{
    enum vcs_zcode_patronage_funding_error error =
        funding_fields(funding, false);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK || !out)
        return out ? error : VCS_ZCODE_PATRONAGE_FUNDING_NULL;
    struct zcl_codec_writer writer;
    zcl_codec_writer_init(&writer, out, VCS_ZCODE_PATRONAGE_FUNDING_BODY_BYTES);
    bool ok = funding_write_fields(&writer, funding);
    size_t written = 0;
    return ok && zcl_codec_writer_finish(&writer, &written) &&
           written == VCS_ZCODE_PATRONAGE_FUNDING_BODY_BYTES
        ? VCS_ZCODE_PATRONAGE_FUNDING_OK
        : VCS_ZCODE_PATRONAGE_FUNDING_WIRE_SIZE;
}

static enum vcs_zcode_patronage_funding_error funding_signing_root(
    const struct vcs_zcode_patronage_funding_v1 *funding, uint8_t out[32])
{
    uint8_t body[VCS_ZCODE_PATRONAGE_FUNDING_BODY_BYTES];
    enum vcs_zcode_patronage_funding_error error =
        funding_body(funding, body);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK || !out)
        return out ? error : VCS_ZCODE_PATRONAGE_FUNDING_NULL;
    static const char domain[] = VCS_ZCODE_PATRONAGE_FUNDING_DOMAIN;
    return vcs_signed_evidence_root(
               domain, sizeof(domain), body, sizeof(body), out)
        ? VCS_ZCODE_PATRONAGE_FUNDING_OK
        : VCS_ZCODE_PATRONAGE_FUNDING_NULL;
}

enum vcs_zcode_patronage_funding_error
vcs_zcode_patronage_funding_serialize(
    const struct vcs_zcode_patronage_funding_v1 *funding,
    uint8_t out[VCS_ZCODE_PATRONAGE_FUNDING_WIRE_BYTES])
{
    if (!out) return VCS_ZCODE_PATRONAGE_FUNDING_NULL;
    enum vcs_zcode_patronage_funding_error error =
        funding_fields(funding, true);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK) return error;
    error = funding_body(funding, out);
    if (error == VCS_ZCODE_PATRONAGE_FUNDING_OK)
        memcpy(out + VCS_ZCODE_PATRONAGE_FUNDING_BODY_BYTES,
               funding->signature, 64);
    return error;
}

static bool funding_read_prefix(
    struct zcl_codec_reader *reader,
    struct vcs_zcode_patronage_funding_v1 *out,
    uint8_t magic[8], uint32_t *reserved)
{
    return zcl_codec_read_bytes(reader, magic, 8) &&
        zcl_codec_read_u16le(reader, &out->schema_version) &&
        zcl_codec_read_u8(reader, &out->funding_kind) &&
        zcl_codec_read_u8(reader, &out->flags) &&
        zcl_codec_read_u32le(reader, reserved);
}

static bool funding_read_intent(
    struct zcl_codec_reader *reader,
    struct vcs_zcode_patronage_funding_v1 *out)
{
    return zcl_codec_read_bytes(reader, out->network_genesis_root, 32) &&
        zcl_codec_read_bytes(reader, out->patronage_intent_root, 32);
}

static bool funding_read_plan(
    struct zcl_codec_reader *reader,
    struct vcs_zcode_patronage_funding_v1 *out)
{
    return zcl_codec_read_bytes(reader, out->simulation_plan_root, 32) &&
        zcl_codec_read_bytes(reader,
            out->funder_contributor_binding_root, 32);
}

static bool funding_read_payer(
    struct zcl_codec_reader *reader,
    struct vcs_zcode_patronage_funding_v1 *out)
{
    return zcl_codec_read_bytes(reader, out->funder_zid_pubkey, 32);
}

static bool funding_read_tail(
    struct zcl_codec_reader *reader,
    struct vcs_zcode_patronage_funding_v1 *out)
{
    return zcl_codec_read_u64le(reader, &out->amount_atoms) &&
        zcl_codec_read_i64le(reader, &out->created_unix) &&
        zcl_codec_read_u64le(reader, &out->sequence) &&
        zcl_codec_read_bytes(reader, out->signature, 64) &&
        zcl_codec_reader_finish(reader);
}

static bool funding_read_fields(
    struct zcl_codec_reader *reader,
    struct vcs_zcode_patronage_funding_v1 *out,
    uint8_t magic[8], uint32_t *reserved)
{
    return funding_read_prefix(reader, out, magic, reserved) &&
        funding_read_intent(reader, out) &&
        funding_read_plan(reader, out) &&
        funding_read_payer(reader, out) &&
        funding_read_tail(reader, out);
}

enum vcs_zcode_patronage_funding_error vcs_zcode_patronage_funding_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_patronage_funding_v1 *out)
{
    if (!wire || !out) return VCS_ZCODE_PATRONAGE_FUNDING_NULL;
    memset(out, 0, sizeof(*out));
    if (wire_len != VCS_ZCODE_PATRONAGE_FUNDING_WIRE_BYTES)
        return VCS_ZCODE_PATRONAGE_FUNDING_WIRE_SIZE;
    struct zcl_codec_reader reader;
    uint8_t magic[8]; uint32_t reserved = 0;
    zcl_codec_reader_init(&reader, wire, wire_len);
    bool ok = funding_read_fields(&reader, out, magic, &reserved);
    enum vcs_zcode_patronage_funding_error error = !ok
        ? VCS_ZCODE_PATRONAGE_FUNDING_WIRE_SIZE
        : memcmp(magic, funding_magic, 8) != 0
            ? VCS_ZCODE_PATRONAGE_FUNDING_MAGIC
            : reserved != 0 ? VCS_ZCODE_PATRONAGE_FUNDING_SHAPE
                            : funding_fields(out, true);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK)
        memset(out, 0, sizeof(*out));
    return error;
}

enum vcs_zcode_patronage_funding_error vcs_zcode_patronage_funding_root(
    const struct vcs_zcode_patronage_funding_v1 *funding, uint8_t out[32])
{
    if (!out) return VCS_ZCODE_PATRONAGE_FUNDING_NULL;
    uint8_t wire[VCS_ZCODE_PATRONAGE_FUNDING_WIRE_BYTES];
    enum vcs_zcode_patronage_funding_error error =
        vcs_zcode_patronage_funding_serialize(funding, wire);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK) return error;
    static const char domain[] = VCS_ZCODE_PATRONAGE_FUNDING_ROOT_DOMAIN;
    return vcs_signed_evidence_root(
               domain, sizeof(domain), wire, sizeof(wire), out)
        ? VCS_ZCODE_PATRONAGE_FUNDING_OK
        : VCS_ZCODE_PATRONAGE_FUNDING_NULL;
}

enum vcs_zcode_patronage_funding_error vcs_zcode_patronage_funding_seal(
    struct vcs_zcode_patronage_funding_v1 *funding,
    const uint8_t secret[32], const uint8_t pubkey[32])
{
    if (!funding || !secret || !pubkey)
        return VCS_ZCODE_PATRONAGE_FUNDING_NULL;
    if (memcmp(funding->funder_zid_pubkey, pubkey, 32) != 0)
        return VCS_ZCODE_PATRONAGE_FUNDING_SIGNATURE;
    uint8_t root[32];
    enum vcs_zcode_patronage_funding_error error =
        funding_signing_root(funding, root);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK) return error;
    return vcs_signed_evidence_seal_root(
               root, secret, pubkey, funding->signature)
        ? VCS_ZCODE_PATRONAGE_FUNDING_OK
        : VCS_ZCODE_PATRONAGE_FUNDING_NULL;
}

enum vcs_zcode_patronage_funding_error vcs_zcode_patronage_funding_verify(
    const struct vcs_zcode_patronage_funding_v1 *funding)
{
    enum vcs_zcode_patronage_funding_error error =
        funding_fields(funding, true);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK) return error;
    uint8_t root[32];
    error = funding_signing_root(funding, root);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK) return error;
    return vcs_signed_evidence_verify_root(
               root, funding->signature, funding->funder_zid_pubkey,
               funding->funder_zid_pubkey)
        ? VCS_ZCODE_PATRONAGE_FUNDING_OK
        : VCS_ZCODE_PATRONAGE_FUNDING_SIGNATURE;
}

static enum vcs_zcode_patronage_funding_error funding_check_intent(
    const struct vcs_zcode_patronage_funding_v1 *funding,
    const struct vcs_zcode_patronage_intent_v1 *intent)
{
    if (intent->settlement_trust_mode !=
            VCS_ZCODE_PATRONAGE_SIMULATED_FUNDING ||
        memcmp(intent->network_genesis_root,
               funding->network_genesis_root, 32) != 0 ||
        memcmp(intent->patron_contributor_binding_root,
               funding->funder_contributor_binding_root, 32) != 0 ||
        memcmp(intent->patron_zid_pubkey,
               funding->funder_zid_pubkey, 32) != 0)
        return VCS_ZCODE_PATRONAGE_FUNDING_INTENT;
    if (intent->amount_atoms != funding->amount_atoms)
        return VCS_ZCODE_PATRONAGE_FUNDING_AMOUNT;
    if (funding->created_unix < intent->created_unix ||
        funding->created_unix >= intent->expires_unix)
        return VCS_ZCODE_PATRONAGE_FUNDING_TIME;
    return VCS_ZCODE_PATRONAGE_FUNDING_OK;
}

enum vcs_zcode_patronage_funding_error
vcs_zcode_patronage_funding_verify_cas(
    const struct vcs_zcode_patronage_funding_v1 *funding,
    const struct vcs_zcode_patronage_validation_context *context)
{
    enum vcs_zcode_patronage_funding_error error =
        vcs_zcode_patronage_funding_verify(funding);
    if (error != VCS_ZCODE_PATRONAGE_FUNDING_OK) return error;
    if (!context || !context->workspace ||
        !context->expected_network_genesis_root || context->now_unix <= 0)
        return VCS_ZCODE_PATRONAGE_FUNDING_CONTEXT;
    if (funding->created_unix > context->now_unix)
        return VCS_ZCODE_PATRONAGE_FUNDING_TIME;
    uint8_t *wire = NULL, derived[32]; size_t wire_len = 0;
    struct vcs_zcode_patronage_intent_v1 intent;
    if (vcs_object_load_raw_bounded(
            context->workspace, funding->patronage_intent_root,
            VCS_ZCODE_PATRONAGE_INTENT_WIRE_BYTES,
            &wire, &wire_len) != 0 ||
        vcs_zcode_patronage_intent_parse(wire, wire_len, &intent) !=
            VCS_ZCODE_PATRONAGE_OK ||
        vcs_zcode_patronage_intent_root(&intent, derived) !=
            VCS_ZCODE_PATRONAGE_OK ||
        memcmp(derived, funding->patronage_intent_root, 32) != 0 ||
        vcs_zcode_patronage_intent_verify_cas(&intent, context) !=
            VCS_ZCODE_PATRONAGE_OK) {
        free(wire);
        return VCS_ZCODE_PATRONAGE_FUNDING_INTENT;
    }
    free(wire);
    return funding_check_intent(funding, &intent);
}

/* S400 uses only the platform's FIPS 205 hash-based envelope authority. */
struct funding_pq_range {
    const void *data;
    size_t size;
};

static bool funding_pq_disjoint(const struct funding_pq_range *ranges,
                                size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t start = (uintptr_t)ranges[i].data;
        if (!ranges[i].data || ranges[i].size > UINTPTR_MAX - start)
            return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t other = (uintptr_t)ranges[j].data;
            if (ranges[i].size && ranges[j].size &&
                start < other + ranges[j].size &&
                other < start + ranges[i].size)
                return false;
        }
    }
    return true;
}

static bool funding_pq_fields(const struct zcode_patronage_funding_pq *p)
{
    return p->amount_zatoshis > 0 &&
        p->amount_zatoshis <= ZCODE_PATRONAGE_FUNDING_PQ_MAX_MONEY &&
        p->pledged_at_unix <= p->expires_at_unix;
}

static void funding_pq_encode(const struct zcode_patronage_funding_pq *p,
                              uint8_t body[ZCODE_PATRONAGE_FUNDING_PQ_PAYLOAD_BYTES])
{
    memcpy(body, p->goal_root, 32);
    memcpy(body + 32, p->policy_root, 32);
    memcpy(body + 64, p->sponsor_pk, 48);
    zcl_write_u64_le(body + 112, p->amount_zatoshis);
    zcl_write_u64_le(body + 120, p->pledged_at_unix);
    zcl_write_u64_le(body + 128, p->expires_at_unix);
    zcl_write_u32_le(body + 136, p->funding_flags);
    memcpy(body + 140, p->pledge_label, 64);
}

static void funding_pq_decode(const uint8_t *body,
                              struct zcode_patronage_funding_pq *p)
{
    memcpy(p->goal_root, body, 32);
    memcpy(p->policy_root, body + 32, 32);
    memcpy(p->sponsor_pk, body + 64, 48);
    p->amount_zatoshis = zcl_read_u64_le(body + 112);
    p->pledged_at_unix = zcl_read_u64_le(body + 120);
    p->expires_at_unix = zcl_read_u64_le(body + 128);
    p->funding_flags = zcl_read_u32_le(body + 136);
    memcpy(p->pledge_label, body + 140, 64);
}

bool zcode_patronage_funding_pq_sign(
    const struct zcode_patronage_funding_pq *pledge,
    const uint8_t *sk, size_t sk_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    const struct funding_pq_range ranges[] = {
        {pledge, sizeof(*pledge)}, {sk, sk_len},
        {out, out_cap}, {out_len, sizeof(*out_len)},
    };
    if (!funding_pq_disjoint(ranges, sizeof(ranges) / sizeof(ranges[0])))
        return false;
    *out_len = 0;
    if (sk_len != 96 || out_cap < ZCODE_PATRONAGE_FUNDING_PQ_WIRE_BYTES)
        return false;
    if (!funding_pq_fields(pledge) || memcmp(pledge->sponsor_pk, sk + 48, 48))
        return false;
    uint8_t wire[ZCODE_PATRONAGE_FUNDING_PQ_WIRE_BYTES];
    funding_pq_encode(pledge, wire);
    size_t sig_len = 0;
    uint8_t *sig = wire + ZCODE_PATRONAGE_FUNDING_PQ_PAYLOAD_BYTES;
    if (!zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
            ZCODE_PATRONAGE_FUNDING_PQ_DOMAIN, wire,
            ZCODE_PATRONAGE_FUNDING_PQ_PAYLOAD_BYTES, sk, sk_len,
            sig, ZCODE_PATRONAGE_FUNDING_PQ_SIGNATURE_BYTES, &sig_len))
        return false;
    if (sig_len != ZCODE_PATRONAGE_FUNDING_PQ_SIGNATURE_BYTES ||
        !zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            ZCODE_PATRONAGE_FUNDING_PQ_DOMAIN, wire,
            ZCODE_PATRONAGE_FUNDING_PQ_PAYLOAD_BYTES, pledge->sponsor_pk, 48,
            sig, sig_len))
        return false;
    memcpy(out, wire, sizeof(wire));
    *out_len = sizeof(wire);
    return true;
}

bool zcode_patronage_funding_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t *expected_sponsor_pk,
    struct zcode_patronage_funding_pq *out)
{
    const struct funding_pq_range ranges[] = {
        {wire, wire_len}, {out, sizeof(*out)}, {expected_sponsor_pk, 48},
    };
    size_t count = expected_sponsor_pk ? 3 : 2;
    if (!funding_pq_disjoint(ranges, count)) return false;
    if (wire_len != ZCODE_PATRONAGE_FUNDING_PQ_WIRE_BYTES) return false;
    struct zcode_patronage_funding_pq parsed = {0};
    funding_pq_decode(wire, &parsed);
    if (!funding_pq_fields(&parsed)) return false;
    if (expected_sponsor_pk &&
        memcmp(expected_sponsor_pk, parsed.sponsor_pk, 48) != 0)
        return false;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            ZCODE_PATRONAGE_FUNDING_PQ_DOMAIN, wire,
            ZCODE_PATRONAGE_FUNDING_PQ_PAYLOAD_BYTES, parsed.sponsor_pk, 48,
            wire + ZCODE_PATRONAGE_FUNDING_PQ_PAYLOAD_BYTES,
            ZCODE_PATRONAGE_FUNDING_PQ_SIGNATURE_BYTES))
        return false;
    *out = parsed;
    return true;
}

bool zcode_patronage_funding_pq_active(
    const struct zcode_patronage_funding_pq *pledge, uint64_t now_unix)
{
    const struct funding_pq_range range = {pledge, sizeof(*pledge)};
    if (!funding_pq_disjoint(&range, 1)) return false;
    return funding_pq_fields(pledge) &&
        pledge->pledged_at_unix <= now_unix && now_unix < pledge->expires_at_unix;
}
