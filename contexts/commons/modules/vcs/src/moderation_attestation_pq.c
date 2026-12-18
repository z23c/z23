/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: FIPS 205 SLH-DSA-SHAKE-192s signed moderation attestation envelope
 * (z23.commons.moderation_attest.pq.v1) -- one moderator's self-contained
 * sign-off, with no allocation and no secret retained.
 *
 * Shape rules live in ONE function (pq_shape) that sign and verify both
 * call, so a statement verify would refuse can never be produced by signing.
 * Sign builds the envelope in private storage and runs the public verify on
 * the result before one byte reaches the caller: a caller's buffer only ever
 * receives an envelope that has already verified. */

#include "vcs/moderation_attestation.h"

#include "base/bytes.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa_envelope.h"

#include <stddef.h>
#include <string.h>

#define PQ_ROOT_BYTES VCS_MODERATION_ATTEST_PQ_ROOT_BYTES
#define PQ_SLUG_BYTES VCS_MODERATION_ATTEST_PQ_SLUG_BYTES
#define PQ_KEY_BYTES VCS_MODERATION_ATTEST_PQ_PUBLIC_KEY_BYTES
#define PQ_SK_BYTES VCS_MODERATION_ATTEST_PQ_SECRET_KEY_BYTES
#define PQ_SIG_BYTES VCS_MODERATION_ATTEST_PQ_SIGNATURE_BYTES
#define PQ_PAYLOAD_BYTES VCS_MODERATION_ATTEST_PQ_PAYLOAD_BYTES
#define PQ_PIN_BYTES 32u

/* Offset of one envelope field, which is its offset in the payload. */
#define PQ_AT(field) offsetof(struct vcs_moderation_attest_pq, field)

/* One slug byte: a lowercase letter or a digit anywhere, and one of
 * . _ - after the first byte. */
static bool pq_slug_byte(unsigned char c, bool first)
{
    const bool letter = c >= 'a' && c <= 'z';
    const bool digit = c >= '0' && c <= '9';
    return letter || digit || (!first && (c == '.' || c == '_' || c == '-'));
}

/* Length of a well-formed slug held in a PQ_SLUG_BYTES field, else 0. Only
 * the bytes through the terminating NUL are read. */
static size_t pq_slug_length(const char slug[PQ_SLUG_BYTES])
{
    const char *nul = memchr(slug, '\0', PQ_SLUG_BYTES);
    if (!nul || nul == slug) return 0;
    for (size_t i = 0; i < (size_t)(nul - slug); i++)
        if (!pq_slug_byte((unsigned char)slug[i], i == 0)) return 0;
    return (size_t)(nul - slug);
}

/* A slug is canonical when well-formed AND zero-padded after its NUL: two
 * byte images of one reason never both verify. */
static bool pq_slug_shape(const char slug[PQ_SLUG_BYTES])
{
    const size_t length = pq_slug_length(slug);
    return length != 0 &&
           zcl_bytes_all_zero((const uint8_t *)slug + length + 1u,
                              PQ_SLUG_BYTES - length - 1u);
}

/* Subtraction against the cap, never addition to the issue time: a hostile
 * pair near INT64_MAX cannot overflow the check itself. */
static bool pq_window_shape(int64_t issued_at_unix, int64_t expires_at_unix)
{
    return issued_at_unix > 0 && expires_at_unix > issued_at_unix &&
           expires_at_unix - issued_at_unix <=
               ZCL_MODERATION_MAX_LIFETIME_SECS;
}

/* THE SHAPE AUTHORITY. The first failing check names the status. */
static enum vcs_moderation_attest_pq_status pq_shape(
    const struct vcs_moderation_attest_pq *envelope)
{
    if (envelope->schema_version != VCS_MODERATION_ATTEST_PQ_VERSION)
        return VCS_MODERATION_ATTEST_PQ_SCHEMA;
    if (!zcl_bytes_any_set(envelope->subject_root, PQ_ROOT_BYTES) ||
        !zcl_bytes_any_set(envelope->evidence_root, PQ_ROOT_BYTES) ||
        !zcl_bytes_any_set(envelope->policy_root, PQ_ROOT_BYTES))
        return VCS_MODERATION_ATTEST_PQ_ROOT;
    if (!pq_window_shape(envelope->issued_at_unix, envelope->expires_at_unix))
        return VCS_MODERATION_ATTEST_PQ_TIME;
    if (envelope->verdict_code == 0 ||
        envelope->verdict_code >= VCS_MODERATION_ATTEST_PQ_VERDICT_COUNT)
        return VCS_MODERATION_ATTEST_PQ_VERDICT;
    if (!pq_slug_shape(envelope->reason_slug))
        return VCS_MODERATION_ATTEST_PQ_SLUG;
    if (!zcl_bytes_any_set(envelope->moderator_pk, PQ_KEY_BYTES))
        return VCS_MODERATION_ATTEST_PQ_KEY;
    return VCS_MODERATION_ATTEST_PQ_OK;
}

/* The canonical payload: exactly what FIPS 205 signs. Written field by
 * field, never copied as a struct image, so the bytes are the same on every
 * host. */
static void pq_write_payload(
    const struct vcs_moderation_attest_pq *envelope,
    uint8_t out[PQ_PAYLOAD_BYTES])
{
    memcpy(out + PQ_AT(subject_root), envelope->subject_root, PQ_ROOT_BYTES);
    memcpy(out + PQ_AT(evidence_root), envelope->evidence_root,
           PQ_ROOT_BYTES);
    memcpy(out + PQ_AT(policy_root), envelope->policy_root, PQ_ROOT_BYTES);
    memcpy(out + PQ_AT(moderator_pk), envelope->moderator_pk, PQ_KEY_BYTES);
    zcl_write_u64_le(out + PQ_AT(issued_at_unix),
                     (uint64_t)envelope->issued_at_unix);
    zcl_write_u64_le(out + PQ_AT(expires_at_unix),
                     (uint64_t)envelope->expires_at_unix);
    zcl_write_u32_le(out + PQ_AT(schema_version), envelope->schema_version);
    zcl_write_u32_le(out + PQ_AT(verdict_code), envelope->verdict_code);
    memcpy(out + PQ_AT(reason_slug), envelope->reason_slug, PQ_SLUG_BYTES);
}

static void pq_pin_digest(const uint8_t moderator_pk[PQ_KEY_BYTES],
                          uint8_t out_pin[PQ_PIN_BYTES])
{
    /* sizeof keeps the domain's NUL as the separator; the key follows it. */
    uint8_t identity[sizeof VCS_MODERATION_ATTEST_PQ_PIN_DOMAIN +
                     PQ_KEY_BYTES] = VCS_MODERATION_ATTEST_PQ_PIN_DOMAIN;
    memcpy(identity + sizeof VCS_MODERATION_ATTEST_PQ_PIN_DOMAIN,
           moderator_pk, PQ_KEY_BYTES);
    zcl_sha3_256(identity, sizeof identity, out_pin);
}

/* True when [a, a + a_bytes) and [b, b + b_bytes) share a byte. Both
 * distances are unsigned wrap-around subtractions, so the answer is the same
 * whichever range sits above the other and holds for a range that ends past
 * the top of the address space; ordering the two addresses first and taking
 * one distance would lose that second case. An empty range overlaps
 * nothing. */
static bool pq_overlap(const void *a, size_t a_bytes, const void *b,
                       size_t b_bytes)
{
    const uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a_bytes != 0 && b_bytes != 0 &&
           (y - x < a_bytes || x - y < b_bytes);
}

struct pq_span {
    const void *base;
    size_t bytes;
};

/* Every pair, outputs and inputs alike. */
static bool pq_any_alias(const struct pq_span *spans, size_t count)
{
    for (size_t i = 0; i < count; i++)
        for (size_t j = i + 1u; j < count; j++)
            if (pq_overlap(spans[i].base, spans[i].bytes, spans[j].base,
                           spans[j].bytes))
                return true;
    return false;
}

/* NULL, then capacity, then alias. The slug is the one input read before the
 * alias check, to learn where it ends: a short slug that merely sits next to
 * another buffer is not an alias. The output counts for out_cap bytes, so a
 * caller that declares room it does not have is refused before anything is
 * written. */
static enum vcs_moderation_attest_pq_status pq_admit_sign(
    struct vcs_moderation_attest_pq *out, size_t out_cap,
    const uint8_t subject_root[PQ_ROOT_BYTES],
    const uint8_t evidence_root[PQ_ROOT_BYTES],
    const uint8_t policy_root[PQ_ROOT_BYTES],
    const uint8_t moderator_sk[PQ_SK_BYTES], const char *reason_slug,
    size_t *slug_bytes)
{
    if (!out || !subject_root || !evidence_root || !policy_root ||
        !moderator_sk || !reason_slug)
        return VCS_MODERATION_ATTEST_PQ_ARGUMENT;
    if (out_cap < sizeof *out) return VCS_MODERATION_ATTEST_PQ_CAPACITY;
    size_t length = 0;
    while (length < PQ_SLUG_BYTES && reason_slug[length] != '\0') length++;
    if (length == PQ_SLUG_BYTES) return VCS_MODERATION_ATTEST_PQ_SLUG;
    *slug_bytes = length + 1u;
    const struct pq_span spans[] = {
        {out, out_cap},
        {subject_root, PQ_ROOT_BYTES},
        {evidence_root, PQ_ROOT_BYTES},
        {policy_root, PQ_ROOT_BYTES},
        {moderator_sk, PQ_SK_BYTES},
        {reason_slug, *slug_bytes},
    };
    return pq_any_alias(spans, sizeof spans / sizeof spans[0])
               ? VCS_MODERATION_ATTEST_PQ_ALIAS
               : VCS_MODERATION_ATTEST_PQ_OK;
}

/* Every field but the signature. *envelope arrives zeroed, which is what
 * makes the slug canonical: only the slug through its NUL is copied. */
static enum vcs_moderation_attest_pq_status pq_fill(
    struct vcs_moderation_attest_pq *envelope,
    const uint8_t subject_root[PQ_ROOT_BYTES],
    const uint8_t evidence_root[PQ_ROOT_BYTES],
    const uint8_t policy_root[PQ_ROOT_BYTES],
    const uint8_t moderator_sk[PQ_SK_BYTES], int64_t issued_at_unix,
    int64_t expires_at_unix, uint32_t verdict_code, const char *reason_slug,
    size_t slug_bytes)
{
    memcpy(envelope->subject_root, subject_root, PQ_ROOT_BYTES);
    memcpy(envelope->evidence_root, evidence_root, PQ_ROOT_BYTES);
    memcpy(envelope->policy_root, policy_root, PQ_ROOT_BYTES);
    /* FIPS 205: a secret key is SK.seed || SK.prf || PK.seed || PK.root, so
     * its public half is its last 2n bytes. */
    memcpy(envelope->moderator_pk, moderator_sk + PQ_SK_BYTES - PQ_KEY_BYTES,
           PQ_KEY_BYTES);
    envelope->issued_at_unix = issued_at_unix;
    envelope->expires_at_unix = expires_at_unix;
    envelope->schema_version = VCS_MODERATION_ATTEST_PQ_VERSION;
    envelope->verdict_code = verdict_code;
    memcpy(envelope->reason_slug, reason_slug, slug_bytes);
    return pq_shape(envelope);
}

enum vcs_moderation_attest_pq_status vcs_moderation_attest_pq_moderator_pin(
    const uint8_t moderator_pk[PQ_KEY_BYTES], uint8_t out_pin[PQ_PIN_BYTES])
{
    if (!out_pin) return VCS_MODERATION_ATTEST_PQ_ARGUMENT;
    /* Refused before anything is cleared: an aliased output is part of the
     * key the caller still holds. */
    if (moderator_pk &&
        pq_overlap(moderator_pk, PQ_KEY_BYTES, out_pin, PQ_PIN_BYTES))
        return VCS_MODERATION_ATTEST_PQ_ALIAS;
    memset(out_pin, 0, PQ_PIN_BYTES);
    if (!moderator_pk) return VCS_MODERATION_ATTEST_PQ_ARGUMENT;
    if (!zcl_bytes_any_set(moderator_pk, PQ_KEY_BYTES))
        return VCS_MODERATION_ATTEST_PQ_KEY;
    pq_pin_digest(moderator_pk, out_pin);
    return VCS_MODERATION_ATTEST_PQ_OK;
}

enum vcs_moderation_attest_pq_status vcs_moderation_attest_pq_verify(
    const struct vcs_moderation_attest_pq *attestation,
    const uint8_t moderator_pin[PQ_PIN_BYTES])
{
    if (!attestation) return VCS_MODERATION_ATTEST_PQ_ARGUMENT;
    if (moderator_pin &&
        pq_overlap(attestation, sizeof *attestation, moderator_pin,
                   PQ_PIN_BYTES))
        return VCS_MODERATION_ATTEST_PQ_ALIAS;
    enum vcs_moderation_attest_pq_status status = pq_shape(attestation);
    if (status != VCS_MODERATION_ATTEST_PQ_OK) return status;
    if (!zcl_bytes_any_set(attestation->signature, PQ_SIG_BYTES))
        return VCS_MODERATION_ATTEST_PQ_SIGNATURE;
    /* The reader's own list, before any signature arithmetic: a moderator it
     * never pinned costs one hash. */
    if (moderator_pin) {
        uint8_t pinned[PQ_PIN_BYTES];
        pq_pin_digest(attestation->moderator_pk, pinned);
        if (memcmp(pinned, moderator_pin, PQ_PIN_BYTES) != 0)
            return VCS_MODERATION_ATTEST_PQ_PIN;
    }
    uint8_t payload[PQ_PAYLOAD_BYTES];
    pq_write_payload(attestation, payload);
    const bool authentic = zcl_slhdsa_envelope_verify(
        ZCL_SLHDSA_ENV_SHAKE_192S, VCS_MODERATION_ATTEST_PQ_DOMAIN, payload,
        sizeof payload, attestation->moderator_pk, PQ_KEY_BYTES,
        attestation->signature, PQ_SIG_BYTES);
    return authentic ? VCS_MODERATION_ATTEST_PQ_OK
                     : VCS_MODERATION_ATTEST_PQ_SIGNATURE;
}

enum vcs_moderation_attest_pq_status vcs_moderation_attest_pq_sign(
    struct vcs_moderation_attest_pq *out, size_t out_cap,
    const uint8_t subject_root[PQ_ROOT_BYTES],
    const uint8_t evidence_root[PQ_ROOT_BYTES],
    const uint8_t policy_root[PQ_ROOT_BYTES],
    const uint8_t moderator_sk[PQ_SK_BYTES], int64_t issued_at_unix,
    int64_t expires_at_unix, uint32_t verdict_code, const char *reason_slug)
{
    size_t slug_bytes = 0;
    enum vcs_moderation_attest_pq_status status = pq_admit_sign(
        out, out_cap, subject_root, evidence_root, policy_root, moderator_sk,
        reason_slug, &slug_bytes);
    if (status != VCS_MODERATION_ATTEST_PQ_OK) return status;
    /* Private until it has verified. Nothing below writes through out. */
    struct vcs_moderation_attest_pq built = {0};
    status = pq_fill(&built, subject_root, evidence_root, policy_root,
                     moderator_sk, issued_at_unix, expires_at_unix,
                     verdict_code, reason_slug, slug_bytes);
    if (status != VCS_MODERATION_ATTEST_PQ_OK) return status;

    uint8_t payload[PQ_PAYLOAD_BYTES];
    size_t signature_bytes = 0;
    pq_write_payload(&built, payload);
    const bool produced = zcl_slhdsa_envelope_sign(
        ZCL_SLHDSA_ENV_SHAKE_192S, VCS_MODERATION_ATTEST_PQ_DOMAIN, payload,
        sizeof payload, moderator_sk, PQ_SK_BYTES, built.signature,
        sizeof built.signature, &signature_bytes);
    if (!produced || signature_bytes != sizeof built.signature ||
        vcs_moderation_attest_pq_verify(&built, nullptr) !=
            VCS_MODERATION_ATTEST_PQ_OK)
        return VCS_MODERATION_ATTEST_PQ_SIGNATURE;
    memcpy(out, &built, sizeof built);
    return VCS_MODERATION_ATTEST_PQ_OK;
}

bool vcs_moderation_attest_pq_active(
    const struct vcs_moderation_attest_pq *attestation, int64_t now_unix)
{
    if (!attestation || pq_shape(attestation) != VCS_MODERATION_ATTEST_PQ_OK)
        return false;
    return zcl_bytes_any_set(attestation->signature, PQ_SIG_BYTES) &&
           attestation->issued_at_unix <= now_unix &&
           now_unix < attestation->expires_at_unix;
}
