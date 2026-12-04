/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical signed ZC23 creation claim objects (v2 and FIPS 205 pq.v1). */
#include "vcs/zcode_creation_claim.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/ed25519.h"
#include "vcs/signed_evidence.h"

#include <stdbool.h>
#include <string.h>

static const uint8_t claim_magic[8] =
    {'Z','C','C','L','M','2',0,0};

static enum vcs_zcode_creation_claim_error claim_shape(
    const struct vcs_zcode_creation_claim_wire_v2 *claim,
    bool require_signature)
{
    const uint16_t allowed_flags =
        VCS_ZCODE_CLAIM_V2_REQUIRED_FLAGS |
        VCS_ZCODE_CLAIM_V2_INVALIDATING_FLAGS;
    if (!claim) return VCS_ZCODE_CREATION_CLAIM_NULL;
    if (claim->schema_version != VCS_ZCODE_CREATION_CLAIM_V2_VERSION)
        return VCS_ZCODE_CREATION_CLAIM_V2_VERSION_ERROR;
    if ((claim->flags & (uint16_t)~allowed_flags) != 0)
        return VCS_ZCODE_CREATION_CLAIM_FLAGS;
    if (claim->category >= VCS_ZCODE_COMMONS_CATEGORY_COUNT ||
        claim->reserved != 0)
        return VCS_ZCODE_CREATION_CLAIM_ENUM;
    const uint8_t *roots[] = {
        claim->recipient_binding_root, claim->workspace_lineage_root,
        claim->semantic_lineage_root, claim->evidence_root,
        claim->commons_admission_root, claim->signer_pubkey,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        if (!zcl_bytes_any_set(roots[i], 32))
            return VCS_ZCODE_CREATION_CLAIM_ROOT;
    if (claim->maturity_height == 0 || claim->maturity_mtp <= 0)
        return VCS_ZCODE_CREATION_CLAIM_TIME;
    if (require_signature && !zcl_bytes_any_set(claim->signature, 64))
        return VCS_ZCODE_CREATION_CLAIM_SIGNATURE;
    return VCS_ZCODE_CREATION_CLAIM_OK;
}

static size_t claim_write_unsigned(
    const struct vcs_zcode_creation_claim_wire_v2 *claim,
    uint8_t wire[VCS_ZCODE_CREATION_CLAIM_UNSIGNED_BYTES])
{
    size_t off = 0;
    memcpy(wire + off, claim_magic, sizeof(claim_magic)); off += 8;
    zcl_write_u16_le(wire + off, claim->schema_version); off += 2;
    zcl_write_u16_le(wire + off, claim->flags); off += 2;
    zcl_write_u16_le(wire + off, claim->category); off += 2;
    zcl_write_u16_le(wire + off, claim->reserved); off += 2;
    memcpy(wire + off, claim->recipient_binding_root, 32); off += 32;
    memcpy(wire + off, claim->workspace_lineage_root, 32); off += 32;
    memcpy(wire + off, claim->semantic_lineage_root, 32); off += 32;
    memcpy(wire + off, claim->evidence_root, 32); off += 32;
    memcpy(wire + off, claim->commons_admission_root, 32); off += 32;
    zcl_write_u64_le(wire + off, claim->maturity_height); off += 8;
    zcl_write_u64_le(wire + off, (uint64_t)claim->maturity_mtp); off += 8;
    memcpy(wire + off, claim->signer_pubkey, 32); off += 32;
    return off;
}

static enum vcs_zcode_creation_claim_error claim_signing_root(
    const struct vcs_zcode_creation_claim_wire_v2 *claim, uint8_t out[32])
{
    enum vcs_zcode_creation_claim_error error = claim_shape(claim, false);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK) return error;
    uint8_t wire[VCS_ZCODE_CREATION_CLAIM_UNSIGNED_BYTES];
    size_t wire_len = claim_write_unsigned(claim, wire);
    if (wire_len != sizeof(wire)) return VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE;
    static const char domain[] = VCS_ZCODE_CREATION_CLAIM_SIGNING_DOMAIN;
    return vcs_signed_evidence_root(
               domain, sizeof(domain), wire, wire_len, out)
        ? VCS_ZCODE_CREATION_CLAIM_OK : VCS_ZCODE_CREATION_CLAIM_NULL;
}

enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_validate(
    const struct vcs_zcode_creation_claim_wire_v2 *claim)
{
    enum vcs_zcode_creation_claim_error error = claim_shape(claim, true);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK) return error;
    uint8_t root[32];
    error = claim_signing_root(claim, root);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK) return error;
    bool valid = vcs_signed_evidence_verify_root(
        root, claim->signature, claim->signer_pubkey,
        claim->signer_pubkey);
    memory_cleanse(root, sizeof(root));
    return valid ? VCS_ZCODE_CREATION_CLAIM_OK
                 : VCS_ZCODE_CREATION_CLAIM_SIGNATURE;
}

enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_sign(
    struct vcs_zcode_creation_claim_wire_v2 *claim,
    const uint8_t signer_seed[32])
{
    if (!claim || !signer_seed) return VCS_ZCODE_CREATION_CLAIM_NULL;
    uint8_t secret[32], root[32];
    ed25519_keypair(claim->signer_pubkey, secret, signer_seed);
    memset(claim->signature, 0, sizeof(claim->signature));
    enum vcs_zcode_creation_claim_error error =
        claim_signing_root(claim, root);
    if (error == VCS_ZCODE_CREATION_CLAIM_OK &&
        !vcs_signed_evidence_seal_root(
            root, secret, claim->signer_pubkey, claim->signature))
        error = VCS_ZCODE_CREATION_CLAIM_NULL;
    memory_cleanse(secret, sizeof(secret));
    memory_cleanse(root, sizeof(root));
    return error == VCS_ZCODE_CREATION_CLAIM_OK
        ? vcs_zcode_creation_claim_wire_v2_validate(claim) : error;
}

enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_encode(
    const struct vcs_zcode_creation_claim_wire_v2 *claim,
    uint8_t *wire, size_t wire_capacity, size_t *wire_len)
{
    if (wire_len) *wire_len = 0;
    if (!wire || !wire_len) return VCS_ZCODE_CREATION_CLAIM_NULL;
    enum vcs_zcode_creation_claim_error error =
        vcs_zcode_creation_claim_wire_v2_validate(claim);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK) return error;
    if (wire_capacity < VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES)
        return VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE;
    size_t off = claim_write_unsigned(claim, wire);
    memcpy(wire + off, claim->signature, 64); off += 64;
    if (off != VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES)
        return VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE;
    *wire_len = off;
    return VCS_ZCODE_CREATION_CLAIM_OK;
}

enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_decode(
    struct vcs_zcode_creation_claim_wire_v2 *out,
    const uint8_t *wire, size_t wire_len)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!out || !wire) return VCS_ZCODE_CREATION_CLAIM_NULL;
    if (wire_len != VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES)
        return VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE;
    if (memcmp(wire, claim_magic, sizeof(claim_magic)) != 0)
        return VCS_ZCODE_CREATION_CLAIM_MAGIC_ERROR;
    struct vcs_zcode_creation_claim_wire_v2 decoded = {0};
    size_t off = 8;
    decoded.schema_version = zcl_read_u16_le(wire + off); off += 2;
    decoded.flags = zcl_read_u16_le(wire + off); off += 2;
    decoded.category = zcl_read_u16_le(wire + off); off += 2;
    decoded.reserved = zcl_read_u16_le(wire + off); off += 2;
    memcpy(decoded.recipient_binding_root, wire + off, 32); off += 32;
    memcpy(decoded.workspace_lineage_root, wire + off, 32); off += 32;
    memcpy(decoded.semantic_lineage_root, wire + off, 32); off += 32;
    memcpy(decoded.evidence_root, wire + off, 32); off += 32;
    memcpy(decoded.commons_admission_root, wire + off, 32); off += 32;
    decoded.maturity_height = zcl_read_u64_le(wire + off); off += 8;
    decoded.maturity_mtp = (int64_t)zcl_read_u64_le(wire + off); off += 8;
    memcpy(decoded.signer_pubkey, wire + off, 32); off += 32;
    memcpy(decoded.signature, wire + off, 64); off += 64;
    enum vcs_zcode_creation_claim_error error =
        off == wire_len ? vcs_zcode_creation_claim_wire_v2_validate(&decoded)
                        : VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE;
    if (error != VCS_ZCODE_CREATION_CLAIM_OK) return error;
    *out = decoded;
    return VCS_ZCODE_CREATION_CLAIM_OK;
}

enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_root(
    const struct vcs_zcode_creation_claim_wire_v2 *claim, uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!claim || !out) return VCS_ZCODE_CREATION_CLAIM_NULL;
    uint8_t wire[VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES];
    size_t wire_len = 0;
    enum vcs_zcode_creation_claim_error error =
        vcs_zcode_creation_claim_wire_v2_encode(
            claim, wire, sizeof(wire), &wire_len);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK) return error;
    static const char domain[] = VCS_ZCODE_CREATION_CLAIM_V2_DOMAIN;
    return vcs_signed_evidence_root(domain, sizeof(domain), wire, wire_len,
                                    out)
               ? VCS_ZCODE_CREATION_CLAIM_OK
               : VCS_ZCODE_CREATION_CLAIM_NULL;
}

void vcs_zcode_creation_claim_wire_v2_selection(
    const struct vcs_zcode_creation_claim_wire_v2 *claim,
    const uint8_t claim_root[32], struct vcs_zcode_creation_claim_v2 *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!claim || !claim_root) return;
    out->schema_version = VCS_ZCODE_CREATION_CLAIM_V2_VERSION;
    out->flags = claim->flags;
    out->category = claim->category;
    memcpy(out->claim_root, claim_root, 32);
    memcpy(out->recipient_binding_root, claim->recipient_binding_root, 32);
    memcpy(out->workspace_lineage_root, claim->workspace_lineage_root, 32);
    memcpy(out->semantic_lineage_root, claim->semantic_lineage_root, 32);
    memcpy(out->evidence_root, claim->evidence_root, 32);
    memcpy(out->commons_admission_root, claim->commons_admission_root, 32);
    out->maturity_height = claim->maturity_height;
    out->maturity_mtp = claim->maturity_mtp;
}

/* ── FIPS 205 SLH-DSA-SHAKE-192s signed creation claim (pq.v1) ─────────── */

static_assert(ZCL_SLHDSA_ENV_SHAKE_192S == 1 &&
                  ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE == 48 &&
                  ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE == 96 &&
                  ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE == 16224,
              "pq.v1 fixes the SLH-DSA-SHAKE-192s tag and sizes on the wire");
static_assert(VCS_ZCODE_CREATION_CLAIM_PQ_BODY_BYTES == 236u &&
                  VCS_ZCODE_CREATION_CLAIM_PQ_WIRE_BYTES == 16460u,
              "pq.v1 fixes the wire length");

enum {
    CLAIM_PQ_HEADER = VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC_BYTES + 2u,
    CLAIM_PQ_ROOT = VCS_ZCODE_CREATION_CLAIM_PQ_ROOT_BYTES,
    CLAIM_PQ_PK = ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
    CLAIM_PQ_SK = ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
    CLAIM_PQ_SIG = ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
    CLAIM_PQ_SLUG = VCS_ZCODE_CREATION_CLAIM_PQ_SLUG_BYTES,
    CLAIM_PQ_BODY = VCS_ZCODE_CREATION_CLAIM_PQ_BODY_BYTES,
    CLAIM_PQ_WIRE = VCS_ZCODE_CREATION_CLAIM_PQ_WIRE_BYTES
};

struct claim_pq_span {
    const void *base;
    size_t len;
};

/* True when a span would run past the top of the address space or any two
 * spans intersect. Address subtraction cannot overflow, and a wrapping span is
 * reported before anything reads it. */
static bool claim_pq_spans_alias(const struct claim_pq_span *spans,
                                 size_t count)
{
    for (size_t i = 0; i < count; i++) {
        uintptr_t a = (uintptr_t)spans[i].base;
        if (spans[i].len > UINTPTR_MAX - a)
            return true;
        for (size_t j = i + 1; j < count; j++) {
            uintptr_t b = (uintptr_t)spans[j].base;
            if (a <= b ? b - a < spans[i].len : a - b < spans[j].len)
                return true;
        }
    }
    return false;
}

static bool claim_pq_slug_valid(const char slug[CLAIM_PQ_SLUG])
{
    if (memchr(slug, '\0', CLAIM_PQ_SLUG) == NULL)
        return false;
    size_t len = strspn(slug, "abcdefghijklmnopqrstuvwxyz0123456789._-");
    return slug[0] != '\0' && slug[len] == '\0' &&
           zcl_bytes_all_zero((const uint8_t *)slug + len,
                              CLAIM_PQ_SLUG - len);
}

static enum vcs_zcode_creation_claim_error claim_pq_fields(
    const struct vcs_zcode_creation_claim_pq *claim)
{
    if (!zcl_bytes_any_set(claim->work_root, CLAIM_PQ_ROOT) ||
        !zcl_bytes_any_set(claim->license_root, CLAIM_PQ_ROOT) ||
        !zcl_bytes_any_set(claim->creator_pk, CLAIM_PQ_PK))
        return VCS_ZCODE_CREATION_CLAIM_ROOT;
    if ((claim->claim_flags &
         (uint32_t)~VCS_ZCODE_CREATION_CLAIM_PQ_KNOWN_FLAGS) != 0)
        return VCS_ZCODE_CREATION_CLAIM_FLAGS;
    if (claim->claimed_at_unix == 0)
        return VCS_ZCODE_CREATION_CLAIM_TIME;
    return claim_pq_slug_valid(claim->work_slug)
               ? VCS_ZCODE_CREATION_CLAIM_OK
               : VCS_ZCODE_CREATION_CLAIM_SLUG_ERROR;
}

/* FIPS 205 SK layout: SK.seed || SK.prf || PK.seed || PK.root. The public key
 * is the trailing 2n bytes. */
static bool claim_pq_keys_bind(const uint8_t creator_pk[CLAIM_PQ_PK],
                               const uint8_t pk[CLAIM_PQ_PK],
                               const uint8_t sk[CLAIM_PQ_SK])
{
    return memcmp(creator_pk, pk, CLAIM_PQ_PK) == 0 &&
           memcmp(pk, sk + CLAIM_PQ_PK, CLAIM_PQ_PK) == 0;
}

static size_t claim_pq_write_body(
    const struct vcs_zcode_creation_claim_pq *claim,
    uint8_t wire[CLAIM_PQ_BODY])
{
    size_t off = 0;
    memcpy(wire + off, VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC,
           VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC_BYTES);
    off += VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC_BYTES;
    wire[off++] = VCS_ZCODE_CREATION_CLAIM_PQ_VERSION;
    wire[off++] = VCS_ZCODE_CREATION_CLAIM_PQ_ALG;
    memcpy(wire + off, claim->work_root, CLAIM_PQ_ROOT);
    off += CLAIM_PQ_ROOT;
    memcpy(wire + off, claim->parent_work_root, CLAIM_PQ_ROOT);
    off += CLAIM_PQ_ROOT;
    memcpy(wire + off, claim->license_root, CLAIM_PQ_ROOT);
    off += CLAIM_PQ_ROOT;
    memcpy(wire + off, claim->creator_pk, CLAIM_PQ_PK);
    off += CLAIM_PQ_PK;
    zcl_write_u64_le(wire + off, claim->epoch_index); off += 8;
    zcl_write_u64_le(wire + off, claim->claimed_at_unix); off += 8;
    zcl_write_u32_le(wire + off, claim->claim_flags); off += 4;
    memcpy(wire + off, claim->work_slug, CLAIM_PQ_SLUG);
    off += CLAIM_PQ_SLUG;
    return off;
}

static void claim_pq_read_body(const uint8_t *wire,
                               struct vcs_zcode_creation_claim_pq *claim)
{
    size_t off = CLAIM_PQ_HEADER;
    memcpy(claim->work_root, wire + off, CLAIM_PQ_ROOT);
    off += CLAIM_PQ_ROOT;
    memcpy(claim->parent_work_root, wire + off, CLAIM_PQ_ROOT);
    off += CLAIM_PQ_ROOT;
    memcpy(claim->license_root, wire + off, CLAIM_PQ_ROOT);
    off += CLAIM_PQ_ROOT;
    memcpy(claim->creator_pk, wire + off, CLAIM_PQ_PK);
    off += CLAIM_PQ_PK;
    claim->epoch_index = zcl_read_u64_le(wire + off); off += 8;
    claim->claimed_at_unix = zcl_read_u64_le(wire + off); off += 8;
    claim->claim_flags = zcl_read_u32_le(wire + off); off += 4;
    memcpy(claim->work_slug, wire + off, CLAIM_PQ_SLUG);
}

static enum vcs_zcode_creation_claim_error claim_pq_header(const uint8_t *wire)
{
    const uint8_t *head = wire + VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC_BYTES;
    if (memcmp(wire, VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC,
               VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC_BYTES) != 0)
        return VCS_ZCODE_CREATION_CLAIM_MAGIC_ERROR;
    if (head[0] != VCS_ZCODE_CREATION_CLAIM_PQ_VERSION)
        return VCS_ZCODE_CREATION_CLAIM_PQ_VERSION_ERROR;
    return head[1] == VCS_ZCODE_CREATION_CLAIM_PQ_ALG
               ? VCS_ZCODE_CREATION_CLAIM_OK
               : VCS_ZCODE_CREATION_CLAIM_PQ_ALG_ERROR;
}

/* Everything that refuses a sign before any signing work. */
static enum vcs_zcode_creation_claim_error claim_pq_sign_gate(
    const struct vcs_zcode_creation_claim_pq *claim,
    const uint8_t pk[CLAIM_PQ_PK], const uint8_t sk[CLAIM_PQ_SK],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!claim || !pk || !sk || !out || !out_len)
        return VCS_ZCODE_CREATION_CLAIM_NULL;
    const struct claim_pq_span spans[] = {
        {claim, sizeof *claim}, {pk, CLAIM_PQ_PK}, {sk, CLAIM_PQ_SK},
        {out, out_cap}, {out_len, sizeof *out_len},
    };
    if (claim_pq_spans_alias(spans, sizeof spans / sizeof spans[0]))
        return VCS_ZCODE_CREATION_CLAIM_OVERLAP_ERROR;
    if (out_cap < CLAIM_PQ_WIRE)
        return VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE;
    enum vcs_zcode_creation_claim_error error = claim_pq_fields(claim);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK)
        return error;
    if (!zcl_bytes_all_zero(claim->signature, CLAIM_PQ_SIG))
        return VCS_ZCODE_CREATION_CLAIM_SIGNATURE;
    return claim_pq_keys_bind(claim->creator_pk, pk, sk)
               ? VCS_ZCODE_CREATION_CLAIM_OK
               : VCS_ZCODE_CREATION_CLAIM_KEY_ERROR;
}

/* Signs the canonical body in place at wire[0..CLAIM_PQ_BODY) and proves the
 * result under pk. Unless the wire verifies, wire is cleansed. */
static bool claim_pq_seal(const struct vcs_zcode_creation_claim_pq *claim,
                          const uint8_t pk[CLAIM_PQ_PK],
                          const uint8_t sk[CLAIM_PQ_SK],
                          uint8_t wire[CLAIM_PQ_WIRE])
{
    size_t body_len = claim_pq_write_body(claim, wire);
    size_t sig_len = 0;
    bool sealed = body_len == CLAIM_PQ_BODY;
    if (sealed)
        sealed = zcl_slhdsa_envelope_sign(
                     ZCL_SLHDSA_ENV_SHAKE_192S,
                     VCS_ZCODE_CREATION_CLAIM_PQ_DOMAIN, wire, CLAIM_PQ_BODY,
                     sk, CLAIM_PQ_SK, wire + CLAIM_PQ_BODY, CLAIM_PQ_SIG,
                     &sig_len) &&
                 sig_len == CLAIM_PQ_SIG &&
                 zcl_slhdsa_envelope_verify(
                     ZCL_SLHDSA_ENV_SHAKE_192S,
                     VCS_ZCODE_CREATION_CLAIM_PQ_DOMAIN, wire, CLAIM_PQ_BODY,
                     pk, CLAIM_PQ_PK, wire + CLAIM_PQ_BODY, CLAIM_PQ_SIG);
    if (!sealed)
        memory_cleanse(wire, CLAIM_PQ_WIRE);
    return sealed;
}

enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_pq_sign(
    const struct vcs_zcode_creation_claim_pq *claim,
    const uint8_t pk[CLAIM_PQ_PK], const uint8_t sk[CLAIM_PQ_SK],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    enum vcs_zcode_creation_claim_error error =
        claim_pq_sign_gate(claim, pk, sk, out, out_cap, out_len);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK)
        return error;
    uint8_t wire[CLAIM_PQ_WIRE];
    if (!claim_pq_seal(claim, pk, sk, wire))
        return VCS_ZCODE_CREATION_CLAIM_SIGNATURE;
    memcpy(out, wire, sizeof wire);
    *out_len = sizeof wire;
    memory_cleanse(wire, sizeof wire);
    return VCS_ZCODE_CREATION_CLAIM_OK;
}

static bool claim_pq_signature_valid(
    const uint8_t wire[CLAIM_PQ_WIRE], const uint8_t creator_pk[CLAIM_PQ_PK])
{
    const uint8_t *sig = wire + CLAIM_PQ_BODY;
    if (zcl_bytes_all_zero(sig, CLAIM_PQ_SIG))
        return false;
    return zcl_slhdsa_envelope_verify(
        ZCL_SLHDSA_ENV_SHAKE_192S, VCS_ZCODE_CREATION_CLAIM_PQ_DOMAIN, wire,
        CLAIM_PQ_BODY, creator_pk, CLAIM_PQ_PK, sig, CLAIM_PQ_SIG);
}

enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_creator_pk_opt[CLAIM_PQ_PK],
    struct vcs_zcode_creation_claim_pq *out)
{
    if (!wire || !out)
        return VCS_ZCODE_CREATION_CLAIM_NULL;
    const struct claim_pq_span spans[] = {
        {wire, wire_len},
        {expected_creator_pk_opt,
         expected_creator_pk_opt ? CLAIM_PQ_PK : 0u},
        {out, sizeof *out},
    };
    if (claim_pq_spans_alias(spans, sizeof spans / sizeof spans[0]))
        return VCS_ZCODE_CREATION_CLAIM_OVERLAP_ERROR;
    if (wire_len != CLAIM_PQ_WIRE)
        return VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE;
    enum vcs_zcode_creation_claim_error error = claim_pq_header(wire);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK)
        return error;
    /* Cleared byte for byte, padding included, so equal wires give equal
     * structs. */
    struct vcs_zcode_creation_claim_pq parsed;
    memset(&parsed, 0, sizeof(parsed));
    claim_pq_read_body(wire, &parsed);
    error = claim_pq_fields(&parsed);
    if (error != VCS_ZCODE_CREATION_CLAIM_OK)
        return error;
    if (expected_creator_pk_opt &&
        memcmp(expected_creator_pk_opt, parsed.creator_pk, CLAIM_PQ_PK) != 0)
        return VCS_ZCODE_CREATION_CLAIM_PIN_ERROR;
    if (!claim_pq_signature_valid(wire, parsed.creator_pk))
        return VCS_ZCODE_CREATION_CLAIM_SIGNATURE;
    memcpy(parsed.signature, wire + CLAIM_PQ_BODY, CLAIM_PQ_SIG);
    memcpy(out, &parsed, sizeof parsed);
    return VCS_ZCODE_CREATION_CLAIM_OK;
}

bool vcs_zcode_creation_claim_pq_matches_work(
    const struct vcs_zcode_creation_claim_pq *claim,
    const uint8_t expected_work_root[CLAIM_PQ_ROOT],
    const uint8_t expected_license_root[CLAIM_PQ_ROOT])
{
    if (!claim || !expected_work_root || !expected_license_root)
        return false;
    return zcl_bytes_any_set(expected_work_root, CLAIM_PQ_ROOT) &&
           zcl_bytes_any_set(expected_license_root, CLAIM_PQ_ROOT) &&
           memcmp(claim->work_root, expected_work_root, CLAIM_PQ_ROOT) == 0 &&
           memcmp(claim->license_root, expected_license_root,
                  CLAIM_PQ_ROOT) == 0;
}
