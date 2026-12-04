/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical simulation-only epoch proposal over signed v2 claims,
 * and an allocation-free SLH-DSA-SHAKE-192s claim-epoch envelope. */

#include "vcs/zcode_claim_epoch.h"

#include "base/bytes.h"
#include "base/checked.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t claim_epoch_magic[8] =
    {'Z','C','C','E','P','2',0,0};

const char *vcs_zcode_claim_epoch_error_string(
    enum vcs_zcode_claim_epoch_error error)
{
    switch (error) {
    case VCS_ZCODE_CLAIM_EPOCH_OK: return "ok";
    case VCS_ZCODE_CLAIM_EPOCH_NULL: return "null-argument";
    case VCS_ZCODE_CLAIM_EPOCH_ALLOC: return "allocation";
    case VCS_ZCODE_CLAIM_EPOCH_SIZE: return "wire-size";
    case VCS_ZCODE_CLAIM_EPOCH_MAGIC: return "wire-magic";
    case VCS_ZCODE_CLAIM_EPOCH_VERSION_ERROR: return "schema-version";
    case VCS_ZCODE_CLAIM_EPOCH_FLAGS: return "flags";
    case VCS_ZCODE_CLAIM_EPOCH_RESERVED: return "reserved";
    case VCS_ZCODE_CLAIM_EPOCH_ROOT: return "root";
    case VCS_ZCODE_CLAIM_EPOCH_TIME: return "cutoff";
    case VCS_ZCODE_CLAIM_EPOCH_COUNT: return "count";
    case VCS_ZCODE_CLAIM_EPOCH_SUM: return "accounting-sum";
    case VCS_ZCODE_CLAIM_EPOCH_DUPLICATE: return "duplicate-claim";
    case VCS_ZCODE_CLAIM_EPOCH_SELECTION: return "selection";
    }
    return "unknown-claim-epoch-error";
}

void vcs_zcode_claim_epoch_init(
    struct vcs_zcode_claim_epoch_proposal_v2 *proposal)
{
    if (proposal) memset(proposal, 0, sizeof(*proposal));
}

void vcs_zcode_claim_epoch_free(
    struct vcs_zcode_claim_epoch_proposal_v2 *proposal)
{
    if (!proposal) return;
    free(proposal->selected_claim_roots);
    memset(proposal, 0, sizeof(*proposal));
}

static enum vcs_zcode_claim_epoch_error claim_epoch_validate_header(
    const struct vcs_zcode_claim_epoch_proposal_v2 *proposal)
{
    if (!proposal) return VCS_ZCODE_CLAIM_EPOCH_NULL;
    if (proposal->schema_version != VCS_ZCODE_CLAIM_EPOCH_VERSION)
        return VCS_ZCODE_CLAIM_EPOCH_VERSION_ERROR;
    if (proposal->flags != VCS_ZCODE_COMMONS_REQUIRED_FLAGS)
        return VCS_ZCODE_CLAIM_EPOCH_FLAGS;
    if (proposal->epoch == 0 || proposal->cutoff_height == 0 ||
        proposal->cutoff_mtp <= 0 || proposal->epoch_capacity_atoms == 0)
        return VCS_ZCODE_CLAIM_EPOCH_TIME;
    if (proposal->claim_count > VCS_ZCODE_COMMONS_MAX_CLAIMS ||
        proposal->selected_count > proposal->claim_count ||
        proposal->selected_count > VCS_ZCODE_CLAIM_EPOCH_MAX_SELECTED ||
        (proposal->selected_count != 0 &&
         !proposal->selected_claim_roots))
        return VCS_ZCODE_CLAIM_EPOCH_COUNT;
    uint64_t classified = (uint64_t)proposal->selected_count +
                          proposal->deferred_count + proposal->invalid_count;
    if (classified != proposal->claim_count)
        return VCS_ZCODE_CLAIM_EPOCH_COUNT;
    return VCS_ZCODE_CLAIM_EPOCH_OK;
}

static enum vcs_zcode_claim_epoch_error claim_epoch_validate_accounting(
    const struct vcs_zcode_claim_epoch_proposal_v2 *proposal)
{
    uint64_t accounted = 0;
    if (!zcl_u64_add(proposal->selected_atoms,
                     proposal->expired_capacity_atoms, &accounted) ||
        accounted != proposal->epoch_capacity_atoms ||
        (proposal->selected_count == 0) != (proposal->selected_atoms == 0))
        return VCS_ZCODE_CLAIM_EPOCH_SUM;
    if (proposal->recipient_cap_atoms == 0 ||
        proposal->recipient_cap_atoms > proposal->epoch_capacity_atoms ||
        proposal->lineage_cap_atoms != proposal->recipient_cap_atoms ||
        proposal->first_category >= VCS_ZCODE_COMMONS_CATEGORY_COUNT)
        return VCS_ZCODE_CLAIM_EPOCH_SELECTION;
    return VCS_ZCODE_CLAIM_EPOCH_OK;
}

enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_validate(
    const struct vcs_zcode_claim_epoch_proposal_v2 *proposal)
{
    enum vcs_zcode_claim_epoch_error error =
        claim_epoch_validate_header(proposal);
    if (error != VCS_ZCODE_CLAIM_EPOCH_OK) return error;
    error = claim_epoch_validate_accounting(proposal);
    if (error != VCS_ZCODE_CLAIM_EPOCH_OK) return error;
    if (!zcl_bytes_any_set(proposal->policy_root, 32) ||
        !zcl_bytes_any_set(proposal->claim_projection_root, 32) ||
        !zcl_bytes_any_set(proposal->epoch_selection_root, 32))
        return VCS_ZCODE_CLAIM_EPOCH_ROOT;
    for (size_t i = 0; i < proposal->selected_count; i++) {
        if (!zcl_bytes_any_set(proposal->selected_claim_roots[i], 32))
            return VCS_ZCODE_CLAIM_EPOCH_ROOT;
        for (size_t j = 0; j < i; j++)
            if (memcmp(proposal->selected_claim_roots[i],
                       proposal->selected_claim_roots[j], 32) == 0)
                return VCS_ZCODE_CLAIM_EPOCH_DUPLICATE;
    }
    return VCS_ZCODE_CLAIM_EPOCH_OK;
}

enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_encode(
    const struct vcs_zcode_claim_epoch_proposal_v2 *proposal,
    uint8_t **wire_out, size_t *wire_len_out)
{
    if (wire_out) *wire_out = NULL;
    if (wire_len_out) *wire_len_out = 0;
    if (!wire_out || !wire_len_out)
        return VCS_ZCODE_CLAIM_EPOCH_NULL;
    enum vcs_zcode_claim_epoch_error error =
        vcs_zcode_claim_epoch_validate(proposal);
    if (error != VCS_ZCODE_CLAIM_EPOCH_OK) return error;
    size_t wire_len = VCS_ZCODE_CLAIM_EPOCH_HEADER_BYTES +
                      (size_t)proposal->selected_count * 32u;
    uint8_t *wire = zcl_calloc(wire_len, 1, "ZCODE_claim_epoch_wire");
    if (!wire) return VCS_ZCODE_CLAIM_EPOCH_ALLOC;
    size_t off = 0;
    memcpy(wire + off, claim_epoch_magic, 8); off += 8;
    zcl_write_u16_le(wire + off, proposal->schema_version); off += 2;
    zcl_write_u16_le(wire + off, proposal->flags); off += 2;
    zcl_write_u64_le(wire + off, proposal->epoch); off += 8;
    zcl_write_u64_le(wire + off, proposal->cutoff_height); off += 8;
    zcl_write_u64_le(wire + off, (uint64_t)proposal->cutoff_mtp); off += 8;
    zcl_write_u64_le(wire + off, proposal->epoch_capacity_atoms); off += 8;
    zcl_write_u64_le(wire + off, proposal->selected_atoms); off += 8;
    zcl_write_u64_le(wire + off, proposal->expired_capacity_atoms); off += 8;
    zcl_write_u64_le(wire + off, proposal->recipient_cap_atoms); off += 8;
    zcl_write_u64_le(wire + off, proposal->lineage_cap_atoms); off += 8;
    zcl_write_u32_le(wire + off, proposal->claim_count); off += 4;
    zcl_write_u32_le(wire + off, proposal->selected_count); off += 4;
    zcl_write_u32_le(wire + off, proposal->deferred_count); off += 4;
    zcl_write_u32_le(wire + off, proposal->invalid_count); off += 4;
    wire[off++] = proposal->first_category;
    off += 7; /* reserved, already zero from calloc */
    memcpy(wire + off, proposal->previous_epoch_root, 32); off += 32;
    memcpy(wire + off, proposal->policy_root, 32); off += 32;
    memcpy(wire + off, proposal->claim_projection_root, 32); off += 32;
    memcpy(wire + off, proposal->epoch_selection_root, 32); off += 32;
    for (size_t i = 0; i < proposal->selected_count; i++) {
        memcpy(wire + off, proposal->selected_claim_roots[i], 32);
        off += 32;
    }
    if (off != wire_len) {
        free(wire);
        return VCS_ZCODE_CLAIM_EPOCH_SIZE;
    }
    *wire_out = wire;
    *wire_len_out = wire_len;
    return VCS_ZCODE_CLAIM_EPOCH_OK;
}

static enum vcs_zcode_claim_epoch_error claim_epoch_decode_fields(
    struct vcs_zcode_claim_epoch_proposal_v2 *decoded,
    const uint8_t *wire, size_t wire_len, size_t *off_out)
{
    size_t off = 8;
    decoded->schema_version = zcl_read_u16_le(wire + off); off += 2;
    decoded->flags = zcl_read_u16_le(wire + off); off += 2;
    decoded->epoch = zcl_read_u64_le(wire + off); off += 8;
    decoded->cutoff_height = zcl_read_u64_le(wire + off); off += 8;
    decoded->cutoff_mtp = (int64_t)zcl_read_u64_le(wire + off); off += 8;
    decoded->epoch_capacity_atoms = zcl_read_u64_le(wire + off); off += 8;
    decoded->selected_atoms = zcl_read_u64_le(wire + off); off += 8;
    decoded->expired_capacity_atoms = zcl_read_u64_le(wire + off); off += 8;
    decoded->recipient_cap_atoms = zcl_read_u64_le(wire + off); off += 8;
    decoded->lineage_cap_atoms = zcl_read_u64_le(wire + off); off += 8;
    decoded->claim_count = zcl_read_u32_le(wire + off); off += 4;
    decoded->selected_count = zcl_read_u32_le(wire + off); off += 4;
    decoded->deferred_count = zcl_read_u32_le(wire + off); off += 4;
    decoded->invalid_count = zcl_read_u32_le(wire + off); off += 4;
    decoded->first_category = wire[off++];
    for (size_t i = 0; i < 7; i++)
        if (wire[off + i] != 0)
            return VCS_ZCODE_CLAIM_EPOCH_RESERVED;
    off += 7;
    memcpy(decoded->previous_epoch_root, wire + off, 32); off += 32;
    memcpy(decoded->policy_root, wire + off, 32); off += 32;
    memcpy(decoded->claim_projection_root, wire + off, 32); off += 32;
    memcpy(decoded->epoch_selection_root, wire + off, 32); off += 32;
    size_t expected = VCS_ZCODE_CLAIM_EPOCH_HEADER_BYTES +
                      (size_t)decoded->selected_count * 32u;
    if (decoded->selected_count > VCS_ZCODE_CLAIM_EPOCH_MAX_SELECTED ||
        expected != wire_len)
        return VCS_ZCODE_CLAIM_EPOCH_SIZE;
    if (decoded->selected_count != 0) {
        decoded->selected_claim_roots = zcl_calloc(
            decoded->selected_count, sizeof(*decoded->selected_claim_roots),
            "ZCODE_claim_epoch_roots");
        if (!decoded->selected_claim_roots)
            return VCS_ZCODE_CLAIM_EPOCH_ALLOC;
        memcpy(decoded->selected_claim_roots, wire + off,
               (size_t)decoded->selected_count * 32u);
        off += (size_t)decoded->selected_count * 32u;
    }
    *off_out = off;
    return VCS_ZCODE_CLAIM_EPOCH_OK;
}

enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_decode(
    struct vcs_zcode_claim_epoch_proposal_v2 *out,
    const uint8_t *wire, size_t wire_len)
{
    if (out) vcs_zcode_claim_epoch_init(out);
    if (!out || !wire) return VCS_ZCODE_CLAIM_EPOCH_NULL;
    if (wire_len < VCS_ZCODE_CLAIM_EPOCH_HEADER_BYTES ||
        wire_len > VCS_ZCODE_CLAIM_EPOCH_MAX_WIRE_BYTES)
        return VCS_ZCODE_CLAIM_EPOCH_SIZE;
    if (memcmp(wire, claim_epoch_magic, 8) != 0)
        return VCS_ZCODE_CLAIM_EPOCH_MAGIC;
    struct vcs_zcode_claim_epoch_proposal_v2 decoded;
    vcs_zcode_claim_epoch_init(&decoded);
    size_t off = 0;
    enum vcs_zcode_claim_epoch_error error =
        claim_epoch_decode_fields(&decoded, wire, wire_len, &off);
    if (error != VCS_ZCODE_CLAIM_EPOCH_OK) return error;
    error = vcs_zcode_claim_epoch_validate(&decoded);
    if (error != VCS_ZCODE_CLAIM_EPOCH_OK || off != wire_len) {
        vcs_zcode_claim_epoch_free(&decoded);
        return error != VCS_ZCODE_CLAIM_EPOCH_OK
            ? error : VCS_ZCODE_CLAIM_EPOCH_SIZE;
    }
    *out = decoded;
    return VCS_ZCODE_CLAIM_EPOCH_OK;
}

enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_root(
    const struct vcs_zcode_claim_epoch_proposal_v2 *proposal,
    uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!out) return VCS_ZCODE_CLAIM_EPOCH_NULL;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    enum vcs_zcode_claim_epoch_error error =
        vcs_zcode_claim_epoch_encode(proposal, &wire, &wire_len);
    if (error != VCS_ZCODE_CLAIM_EPOCH_OK) return error;
    struct sha3_256_ctx sha;
    static const char domain[] = VCS_ZCODE_CLAIM_EPOCH_DOMAIN;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, wire, wire_len);
    sha3_256_finalize(&sha, out);
    free(wire);
    return VCS_ZCODE_CLAIM_EPOCH_OK;
}

static enum vcs_zcode_claim_epoch_error claim_epoch_copy_selection(
    const struct vcs_zcode_epoch_selection_v2 *input,
    const uint8_t policy_root[32],
    const uint8_t claim_projection_root[32],
    const struct vcs_zcode_epoch_selection_result_v2 *result,
    struct vcs_zcode_claim_epoch_proposal_v2 *out)
{
    out->schema_version = VCS_ZCODE_CLAIM_EPOCH_VERSION;
    out->flags = VCS_ZCODE_COMMONS_REQUIRED_FLAGS;
    out->epoch = input->epoch;
    out->cutoff_height = input->cutoff_height;
    out->cutoff_mtp = input->cutoff_mtp;
    out->epoch_capacity_atoms = input->epoch_capacity_atoms;
    out->selected_atoms = result->selected_atoms;
    out->expired_capacity_atoms = result->expired_capacity_atoms;
    out->recipient_cap_atoms = result->recipient_cap_atoms;
    out->lineage_cap_atoms = result->lineage_cap_atoms;
    out->claim_count = (uint32_t)input->claim_count;
    out->selected_count = (uint32_t)result->selected_count;
    out->deferred_count = (uint32_t)result->deferred_count;
    out->invalid_count = (uint32_t)result->invalid_count;
    out->first_category = result->first_category;
    memcpy(out->previous_epoch_root, input->previous_epoch_root, 32);
    memcpy(out->policy_root, policy_root, 32);
    memcpy(out->claim_projection_root, claim_projection_root, 32);
    memcpy(out->epoch_selection_root, result->epoch_creation_root, 32);
    if (out->selected_count != 0) {
        out->selected_claim_roots = zcl_calloc(
            out->selected_count, sizeof(*out->selected_claim_roots),
            "ZCODE_claim_epoch_selected");
        if (!out->selected_claim_roots) {
            vcs_zcode_claim_epoch_free(out);
            return VCS_ZCODE_CLAIM_EPOCH_ALLOC;
        }
        for (size_t i = 0; i < result->selected_count; i++) {
            size_t selected = result->selected_indices[i];
            if (selected >= input->claim_count) {
                vcs_zcode_claim_epoch_free(out);
                return VCS_ZCODE_CLAIM_EPOCH_SELECTION;
            }
            memcpy(out->selected_claim_roots[i],
                   input->claims[selected].claim_root, 32);
        }
    }
    enum vcs_zcode_claim_epoch_error error =
        vcs_zcode_claim_epoch_validate(out);
    if (error != VCS_ZCODE_CLAIM_EPOCH_OK)
        vcs_zcode_claim_epoch_free(out);
    return error;
}

enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_from_selection(
    const struct vcs_zcode_epoch_selection_v2 *input,
    const uint8_t policy_root[32],
    const uint8_t claim_projection_root[32],
    const struct vcs_zcode_epoch_selection_result_v2 *result,
    struct vcs_zcode_claim_epoch_proposal_v2 *out)
{
    if (out) vcs_zcode_claim_epoch_init(out);
    if (!input || !policy_root || !claim_projection_root || !result || !out ||
        (input->claim_count != 0 && !input->claims) ||
        input->claim_count > UINT32_MAX ||
        result->selected_count > UINT32_MAX ||
        result->deferred_count > UINT32_MAX ||
        result->invalid_count > UINT32_MAX)
        return VCS_ZCODE_CLAIM_EPOCH_NULL;
    return claim_epoch_copy_selection(input, policy_root,
                                      claim_projection_root, result, out);
}

static_assert(VCS_CLAIM_EPOCH_PQ_BODY_BYTES == 240u, "claim epoch body");
static_assert(VCS_CLAIM_EPOCH_PQ_PK_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
              "SLH-DSA-SHAKE-192s public key");
static_assert(VCS_CLAIM_EPOCH_PQ_SK_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
              "SLH-DSA-SHAKE-192s secret key");
static_assert(VCS_CLAIM_EPOCH_PQ_SIG_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
              "SLH-DSA-SHAKE-192s signature");
static_assert(VCS_CLAIM_EPOCH_PQ_PK_OFFSET + VCS_CLAIM_EPOCH_PQ_PK_BYTES ==
                  VCS_CLAIM_EPOCH_PQ_SK_BYTES,
              "public key is the second half of the secret key");
static_assert(sizeof(size_t) == sizeof(uintptr_t), "address span");
static_assert(offsetof(struct vcs_claim_epoch_pq, signature) ==
                  VCS_CLAIM_EPOCH_PQ_BODY_BYTES,
              "signature follows the signed body");
static_assert(sizeof(struct vcs_claim_epoch_pq) ==
                  VCS_CLAIM_EPOCH_PQ_BODY_BYTES + VCS_CLAIM_EPOCH_PQ_SIG_BYTES,
              "record is body || signature");

/* A span that wraps the address space still counts. Unsigned wrap is defined.
 * Empty spans and NULL do not overlap anything. */
static bool cepq_contains(uintptr_t base, size_t len, uintptr_t point)
{
    uintptr_t span = (uintptr_t)len;
    uintptr_t end = base + span;
    if (base > UINTPTR_MAX - span)
        return point >= base || point < end;
    return point >= base && point < end;
}

static bool cepq_overlap(const void *a, size_t a_len,
                         const void *b, size_t b_len)
{
    uintptr_t a0;
    uintptr_t b0;
    if (a == NULL || b == NULL || a_len == 0 || b_len == 0)
        return false;
    a0 = (uintptr_t)a;
    b0 = (uintptr_t)b;
    if (cepq_contains(a0, a_len, b0))
        return true;
    return cepq_contains(b0, b_len, a0);
}

static bool cepq_pk_match(const uint8_t *a, const uint8_t *b)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < VCS_CLAIM_EPOCH_PQ_PK_BYTES; i++)
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    return diff == 0;
}

static bool cepq_slug_char(unsigned char c)
{
    if (c >= 'a' && c <= 'z')
        return true;
    if (c >= '0' && c <= '9')
        return true;
    return c == '.' || c == '_' || c == '/' || c == '-';
}

static bool cepq_slug_ok(const char slug[VCS_CLAIM_EPOCH_PQ_SLUG_BYTES])
{
    size_t i = 0;
    if (slug[0] == '\0')
        return false;
    while (i < VCS_CLAIM_EPOCH_PQ_SLUG_BYTES && slug[i] != '\0') {
        bool ok = cepq_slug_char((unsigned char)slug[i]);
        if (!ok)
            return false;
        i++;
    }
    if (i == VCS_CLAIM_EPOCH_PQ_SLUG_BYTES)
        return false;
    while (i < VCS_CLAIM_EPOCH_PQ_SLUG_BYTES) {
        if (slug[i] != '\0')
            return false;
        i++;
    }
    return true;
}

static bool cepq_record_ok(const struct vcs_claim_epoch_pq *epoch)
{
    bool slug;
    if (epoch == NULL)
        return false;
    slug = cepq_slug_ok(epoch->epoch_slug);
    if (!slug)
        return false;
    return epoch->opened_at_unix <= epoch->closes_at_unix;
}

static void cepq_write_body(uint8_t *body, const struct vcs_claim_epoch_pq *epoch)
{
    size_t off = 0;
    memcpy(body + off, epoch->epoch_root, VCS_CLAIM_EPOCH_PQ_ROOT_BYTES);
    off += VCS_CLAIM_EPOCH_PQ_ROOT_BYTES;
    memcpy(body + off, epoch->prev_epoch_root, VCS_CLAIM_EPOCH_PQ_ROOT_BYTES);
    off += VCS_CLAIM_EPOCH_PQ_ROOT_BYTES;
    memcpy(body + off, epoch->claims_merkle_root, VCS_CLAIM_EPOCH_PQ_ROOT_BYTES);
    off += VCS_CLAIM_EPOCH_PQ_ROOT_BYTES;
    memcpy(body + off, epoch->steward_pk, VCS_CLAIM_EPOCH_PQ_PK_BYTES);
    off += VCS_CLAIM_EPOCH_PQ_PK_BYTES;
    zcl_write_u64_le(body + off, epoch->epoch_number);
    off += 8u;
    zcl_write_i64_le(body + off, epoch->opened_at_unix);
    off += 8u;
    zcl_write_i64_le(body + off, epoch->closes_at_unix);
    off += 8u;
    zcl_write_u32_le(body + off, epoch->claim_count);
    off += 4u;
    zcl_write_u32_le(body + off, epoch->epoch_flags);
    off += 4u;
    memcpy(body + off, epoch->epoch_slug, VCS_CLAIM_EPOCH_PQ_SLUG_BYTES);
}

static void cepq_read_body(struct vcs_claim_epoch_pq *epoch, const uint8_t *body)
{
    size_t off = 0;
    memcpy(epoch->epoch_root, body + off, VCS_CLAIM_EPOCH_PQ_ROOT_BYTES);
    off += VCS_CLAIM_EPOCH_PQ_ROOT_BYTES;
    memcpy(epoch->prev_epoch_root, body + off, VCS_CLAIM_EPOCH_PQ_ROOT_BYTES);
    off += VCS_CLAIM_EPOCH_PQ_ROOT_BYTES;
    memcpy(epoch->claims_merkle_root, body + off, VCS_CLAIM_EPOCH_PQ_ROOT_BYTES);
    off += VCS_CLAIM_EPOCH_PQ_ROOT_BYTES;
    memcpy(epoch->steward_pk, body + off, VCS_CLAIM_EPOCH_PQ_PK_BYTES);
    off += VCS_CLAIM_EPOCH_PQ_PK_BYTES;
    epoch->epoch_number = zcl_read_u64_le(body + off);
    off += 8u;
    epoch->opened_at_unix = zcl_read_i64_le(body + off);
    off += 8u;
    epoch->closes_at_unix = zcl_read_i64_le(body + off);
    off += 8u;
    epoch->claim_count = zcl_read_u32_le(body + off);
    off += 4u;
    epoch->epoch_flags = zcl_read_u32_le(body + off);
    off += 4u;
    memcpy(epoch->epoch_slug, body + off, VCS_CLAIM_EPOCH_PQ_SLUG_BYTES);
}

static bool cepq_sign_alias(const struct vcs_claim_epoch_pq *epoch,
                            const uint8_t *sk, const uint8_t *out,
                            size_t out_cap, const size_t *out_len)
{
    size_t es = sizeof(*epoch);
    size_t ss = VCS_CLAIM_EPOCH_PQ_SK_BYTES;
    size_t ls = sizeof(*out_len);
    if (cepq_overlap(epoch, es, sk, ss))
        return true;
    if (cepq_overlap(epoch, es, out, out_cap))
        return true;
    if (cepq_overlap(epoch, es, out_len, ls))
        return true;
    if (cepq_overlap(sk, ss, out, out_cap))
        return true;
    if (cepq_overlap(sk, ss, out_len, ls))
        return true;
    return cepq_overlap(out, out_cap, out_len, ls);
}

static bool cepq_sign_commit(const struct vcs_claim_epoch_pq *epoch,
                             const uint8_t *sk, uint8_t *out, size_t *out_len)
{
    uint8_t scratch[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES];
    uint8_t *body = scratch + VCS_CLAIM_EPOCH_PQ_BODY_OFFSET;
    uint8_t *sig = scratch + VCS_CLAIM_EPOCH_PQ_SIG_OFFSET;
    size_t sig_len = 0;
    bool signed_ok;
    bool verified = false;
    memset(scratch, 0, sizeof scratch);
    cepq_write_body(body, epoch);
    signed_ok = zcl_slhdsa_envelope_sign(
        ZCL_SLHDSA_ENV_SHAKE_192S, VCS_CLAIM_EPOCH_PQ_DOMAIN,
        body, VCS_CLAIM_EPOCH_PQ_BODY_BYTES,
        sk, VCS_CLAIM_EPOCH_PQ_SK_BYTES,
        sig, VCS_CLAIM_EPOCH_PQ_SIG_BYTES, &sig_len);
    if (signed_ok && sig_len == VCS_CLAIM_EPOCH_PQ_SIG_BYTES)
        verified = zcl_slhdsa_envelope_verify(
            ZCL_SLHDSA_ENV_SHAKE_192S, VCS_CLAIM_EPOCH_PQ_DOMAIN,
            body, VCS_CLAIM_EPOCH_PQ_BODY_BYTES,
            epoch->steward_pk, VCS_CLAIM_EPOCH_PQ_PK_BYTES,
            sig, sig_len);
    if (verified) {
        memcpy(scratch, VCS_CLAIM_EPOCH_PQ_DOMAIN,
               sizeof VCS_CLAIM_EPOCH_PQ_DOMAIN);
        memcpy(out, scratch, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES);
        *out_len = VCS_CLAIM_EPOCH_PQ_WIRE_BYTES;
    }
    memory_cleanse(scratch, sizeof scratch);
    return verified;
}

bool vcs_claim_epoch_pq_sign(const struct vcs_claim_epoch_pq *epoch,
                             const uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES],
                             uint8_t *out, size_t out_cap, size_t *out_len)
{
    bool ptrs;
    bool alias;
    bool shaped;
    bool pk_ok;
    ptrs = epoch != NULL && sk != NULL && out != NULL && out_len != NULL;
    if (!ptrs)
        return false;
    alias = cepq_sign_alias(epoch, sk, out, out_cap, out_len);
    if (alias)
        return false;
    *out_len = 0;
    shaped = out_cap >= VCS_CLAIM_EPOCH_PQ_WIRE_BYTES && cepq_record_ok(epoch);
    if (!shaped)
        return false;
    pk_ok = cepq_pk_match(sk + VCS_CLAIM_EPOCH_PQ_PK_OFFSET, epoch->steward_pk);
    if (!pk_ok)
        return false;
    return cepq_sign_commit(epoch, sk, out, out_len);
}

static bool cepq_verify_alias(const uint8_t *wire, size_t wire_len,
                              const uint8_t *pin,
                              const struct vcs_claim_epoch_pq *out)
{
    bool wire_out;
    bool wire_pin;
    bool out_pin;
    wire_out = out != NULL &&
               cepq_overlap(wire, wire_len, out, sizeof(*out));
    wire_pin = pin != NULL &&
               cepq_overlap(wire, wire_len, pin, VCS_CLAIM_EPOCH_PQ_PK_BYTES);
    out_pin = out != NULL && pin != NULL &&
              cepq_overlap(out, sizeof(*out), pin, VCS_CLAIM_EPOCH_PQ_PK_BYTES);
    return wire_out || wire_pin || out_pin;
}

static void cepq_wipe_out(const uint8_t *wire, size_t wire_len,
                          const uint8_t *pin,
                          struct vcs_claim_epoch_pq *out)
{
    bool safe;
    if (out == NULL)
        return;
    safe = cepq_overlap(wire, wire_len, out, sizeof(*out)) == false &&
           cepq_overlap(pin, VCS_CLAIM_EPOCH_PQ_PK_BYTES,
                        out, sizeof(*out)) == false;
    if (safe)
        memset(out, 0, sizeof(*out));
}

static bool cepq_verify_crypto(const uint8_t *body, const uint8_t *sig,
                               const uint8_t *pin,
                               const struct vcs_claim_epoch_pq *decoded)
{
    bool pin_ok = pin == NULL ||
                  cepq_pk_match(pin, decoded->steward_pk);
    if (!pin_ok)
        return false;
    return zcl_slhdsa_envelope_verify(
        ZCL_SLHDSA_ENV_SHAKE_192S, VCS_CLAIM_EPOCH_PQ_DOMAIN,
        body, VCS_CLAIM_EPOCH_PQ_BODY_BYTES,
        decoded->steward_pk, VCS_CLAIM_EPOCH_PQ_PK_BYTES,
        sig, VCS_CLAIM_EPOCH_PQ_SIG_BYTES);
}

static bool cepq_verify_decode(const uint8_t *wire, const uint8_t *pin,
                               struct vcs_claim_epoch_pq *decoded)
{
    const uint8_t *body = wire + VCS_CLAIM_EPOCH_PQ_BODY_OFFSET;
    const uint8_t *sig = wire + VCS_CLAIM_EPOCH_PQ_SIG_OFFSET;
    bool magic;
    bool shaped;
    magic = memcmp(wire, VCS_CLAIM_EPOCH_PQ_DOMAIN,
                   sizeof VCS_CLAIM_EPOCH_PQ_DOMAIN) == 0;
    if (!magic)
        return false;
    cepq_read_body(decoded, body);
    memcpy(decoded->signature, sig, VCS_CLAIM_EPOCH_PQ_SIG_BYTES);
    shaped = cepq_record_ok(decoded);
    if (!shaped)
        return false;
    return cepq_verify_crypto(body, sig, pin, decoded);
}

bool vcs_claim_epoch_pq_verify(const uint8_t *wire, size_t wire_len,
                               const uint8_t *steward_pin,
                               struct vcs_claim_epoch_pq *out)
{
    struct vcs_claim_epoch_pq decoded;
    bool sized;
    bool alias;
    bool ok;
    sized = wire != NULL && wire_len == VCS_CLAIM_EPOCH_PQ_WIRE_BYTES;
    alias = cepq_verify_alias(wire, wire_len, steward_pin, out);
    if (!sized || alias) {
        cepq_wipe_out(wire, wire_len, steward_pin, out);
        return false;
    }
    memset(&decoded, 0, sizeof decoded);
    ok = cepq_verify_decode(wire, steward_pin, &decoded);
    if (ok && out != NULL)
        memcpy(out, &decoded, sizeof decoded);
    memory_cleanse(&decoded, sizeof decoded);
    if (!ok)
        cepq_wipe_out(wire, wire_len, steward_pin, out);
    return ok;
}

bool vcs_claim_epoch_pq_active(const struct vcs_claim_epoch_pq *epoch,
                               int64_t now_unix)
{
    bool shaped = cepq_record_ok(epoch);
    if (!shaped)
        return false;
    if (now_unix < epoch->opened_at_unix)
        return false;
    return now_unix <= epoch->closes_at_unix;
}
