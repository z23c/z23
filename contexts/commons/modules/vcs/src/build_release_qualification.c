/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Canonical human confirmation and inert build-release evidence. */

#include "vcs/build_release_qualification.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa_envelope.h"

#include <string.h>

static const uint8_t k_confirmation_magic[8] = {
    'Z', 'B', 'R', 'C', 'F', 'M', '2', '\0'
};
static const uint8_t k_qualification_magic[8] = {
    'Z', 'B', 'R', 'Q', 'U', 'A', '2', '\0'
};

static bool brq_distinct3(const uint8_t a[32], const uint8_t b[32],
                          const uint8_t c[32])
{
    return memcmp(a, b, 32) != 0 && memcmp(a, c, 32) != 0 &&
           memcmp(b, c, 32) != 0;
}

static enum vcs_build_release_evidence_error brq_confirmation_valid(
    const struct vcs_build_release_confirmation_v2 *c)
{
    if (!c) return VCS_BUILD_RELEASE_EVIDENCE_NULL;
    if (c->schema_version != VCS_BUILD_RELEASE_CONFIRMATION_VERSION)
        return VCS_BUILD_RELEASE_EVIDENCE_VERSION;
    if (c->flags != VCS_BUILD_RELEASE_CONFIRM_REQUIRED_FLAGS)
        return VCS_BUILD_RELEASE_EVIDENCE_FLAGS;
    if (c->decision != VCS_BUILD_RELEASE_DECISION_CONFIRM &&
        c->decision != VCS_BUILD_RELEASE_DECISION_CANCEL)
        return VCS_BUILD_RELEASE_EVIDENCE_DECISION;
    const uint8_t *const roots[] = {
        c->action_root, c->artifact_root, c->candidate_receipt_root,
        c->shadow_receipt_root, c->reproduction_receipt_root,
        c->candidate_machine_evidence_root,
        c->shadow_machine_evidence_root,
        c->reproduction_machine_evidence_root,
        c->regression_action_root, c->regression_proof_set_root,
        c->confirmer_pubkey,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        if (!zcl_bytes_any_set(roots[i], 32))
            return VCS_BUILD_RELEASE_EVIDENCE_ROOT;
    if (!brq_distinct3(c->candidate_receipt_root, c->shadow_receipt_root,
                       c->reproduction_receipt_root) ||
        !brq_distinct3(c->candidate_machine_evidence_root,
                       c->shadow_machine_evidence_root,
                       c->reproduction_machine_evidence_root))
        return VCS_BUILD_RELEASE_EVIDENCE_DUPLICATE;
    return c->confirmed_unix > 0 ? VCS_BUILD_RELEASE_EVIDENCE_OK
                                 : VCS_BUILD_RELEASE_EVIDENCE_TIME;
}

void vcs_build_release_confirmation_v2_init(
    struct vcs_build_release_confirmation_v2 *confirmation)
{
    if (!confirmation) return;
    memset(confirmation, 0, sizeof(*confirmation));
    confirmation->schema_version = VCS_BUILD_RELEASE_CONFIRMATION_VERSION;
    confirmation->flags = VCS_BUILD_RELEASE_CONFIRM_REQUIRED_FLAGS;
}

static enum vcs_build_release_evidence_error brq_confirmation_encode(
    const struct vcs_build_release_confirmation_v2 *c,
    uint8_t out[VCS_BUILD_RELEASE_CONFIRMATION_WIRE_BYTES])
{
    enum vcs_build_release_evidence_error error = brq_confirmation_valid(c);
    if (error != VCS_BUILD_RELEASE_EVIDENCE_OK || !out)
        return out ? error : VCS_BUILD_RELEASE_EVIDENCE_NULL;
    memset(out, 0, VCS_BUILD_RELEASE_CONFIRMATION_WIRE_BYTES);
    memcpy(out, k_confirmation_magic, 8);
    zcl_write_u16_le(out + 8, c->schema_version);
    zcl_write_u16_le(out + 10, c->flags);
    out[12] = c->decision;
    size_t at = 16;
    const uint8_t *const roots[] = {
        c->action_root, c->artifact_root, c->candidate_receipt_root,
        c->shadow_receipt_root, c->reproduction_receipt_root,
        c->candidate_machine_evidence_root,
        c->shadow_machine_evidence_root,
        c->reproduction_machine_evidence_root,
        c->regression_action_root, c->regression_proof_set_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        memcpy(out + at, roots[i], 32);
        at += 32;
    }
    zcl_write_i64_le(out + at, c->confirmed_unix);
    at += 8;
    memcpy(out + at, c->confirmer_pubkey, 32);
    at += 32;
    memcpy(out + at, c->signature, 64);
    return at + 64 == 440 ? VCS_BUILD_RELEASE_EVIDENCE_OK
                          : VCS_BUILD_RELEASE_EVIDENCE_WIRE;
}

enum vcs_build_release_evidence_error
vcs_build_release_confirmation_v2_serialize(
    const struct vcs_build_release_confirmation_v2 *confirmation,
    uint8_t out[VCS_BUILD_RELEASE_CONFIRMATION_WIRE_BYTES])
{
    return brq_confirmation_encode(confirmation, out);
}

enum vcs_build_release_evidence_error vcs_build_release_confirmation_v2_root(
    const struct vcs_build_release_confirmation_v2 *confirmation,
    uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!confirmation || !out) return VCS_BUILD_RELEASE_EVIDENCE_NULL;
    uint8_t wire[VCS_BUILD_RELEASE_CONFIRMATION_WIRE_BYTES];
    enum vcs_build_release_evidence_error error =
        brq_confirmation_encode(confirmation, wire);
    if (error != VCS_BUILD_RELEASE_EVIDENCE_OK) return error;
    static const char domain[] = "zcl.build_release_confirmation.v2";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    /* Signature and the trailing reserved bytes are not the signed preimage. */
    sha3_256_write(&sha, wire, 376);
    sha3_256_finalize(&sha, out);
    return VCS_BUILD_RELEASE_EVIDENCE_OK;
}

enum vcs_build_release_evidence_error vcs_build_release_confirmation_v2_seal(
    struct vcs_build_release_confirmation_v2 *confirmation,
    const uint8_t secret[32], const uint8_t pubkey[32])
{
    if (!confirmation || !secret || !pubkey)
        return VCS_BUILD_RELEASE_EVIDENCE_NULL;
    memcpy(confirmation->confirmer_pubkey, pubkey, 32);
    uint8_t root[32];
    enum vcs_build_release_evidence_error error =
        vcs_build_release_confirmation_v2_root(confirmation, root);
    if (error != VCS_BUILD_RELEASE_EVIDENCE_OK) return error;
    ed25519_sign(confirmation->signature, root, sizeof(root), secret, pubkey);
    return ed25519_verify(confirmation->signature, root, sizeof(root), pubkey)
        ? VCS_BUILD_RELEASE_EVIDENCE_OK
        : VCS_BUILD_RELEASE_EVIDENCE_SIGNATURE;
}

enum vcs_build_release_evidence_error vcs_build_release_confirmation_v2_verify(
    const struct vcs_build_release_confirmation_v2 *confirmation)
{
    uint8_t root[32];
    enum vcs_build_release_evidence_error error =
        vcs_build_release_confirmation_v2_root(confirmation, root);
    if (error != VCS_BUILD_RELEASE_EVIDENCE_OK) return error;
    return ed25519_verify(confirmation->signature, root, sizeof(root),
                          confirmation->confirmer_pubkey)
        ? VCS_BUILD_RELEASE_EVIDENCE_OK
        : VCS_BUILD_RELEASE_EVIDENCE_SIGNATURE;
}

enum vcs_build_release_evidence_error vcs_build_release_confirmation_v2_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_build_release_confirmation_v2 *out)
{
    if (!wire || !out) return VCS_BUILD_RELEASE_EVIDENCE_NULL;
    memset(out, 0, sizeof(*out));
    if (wire_len != VCS_BUILD_RELEASE_CONFIRMATION_WIRE_BYTES)
        return VCS_BUILD_RELEASE_EVIDENCE_WIRE;
    if (memcmp(wire, k_confirmation_magic, 8) != 0)
        return VCS_BUILD_RELEASE_EVIDENCE_MAGIC;
    if (memcmp(wire + 13, (const uint8_t[3]){0}, 3) != 0 ||
        memcmp(wire + 440, (const uint8_t[8]){0}, 8) != 0)
        return VCS_BUILD_RELEASE_EVIDENCE_WIRE;
    out->schema_version = zcl_read_u16_le(wire + 8);
    out->flags = zcl_read_u16_le(wire + 10);
    out->decision = wire[12];
    size_t at = 16;
    uint8_t *const roots[] = {
        out->action_root, out->artifact_root,
        out->candidate_receipt_root, out->shadow_receipt_root,
        out->reproduction_receipt_root,
        out->candidate_machine_evidence_root,
        out->shadow_machine_evidence_root,
        out->reproduction_machine_evidence_root,
        out->regression_action_root, out->regression_proof_set_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        memcpy(roots[i], wire + at, 32);
        at += 32;
    }
    out->confirmed_unix = zcl_read_i64_le(wire + at);
    at += 8;
    memcpy(out->confirmer_pubkey, wire + at, 32);
    at += 32;
    memcpy(out->signature, wire + at, 64);
    enum vcs_build_release_evidence_error error = brq_confirmation_valid(out);
    if (error != VCS_BUILD_RELEASE_EVIDENCE_OK) memset(out, 0, sizeof(*out));
    return error;
}

static enum vcs_build_release_evidence_error brq_qualification_valid(
    const struct vcs_build_release_qualification_v2 *q)
{
    if (!q) return VCS_BUILD_RELEASE_EVIDENCE_NULL;
    if (q->schema_version != VCS_BUILD_RELEASE_QUALIFICATION_VERSION)
        return VCS_BUILD_RELEASE_EVIDENCE_VERSION;
    if (q->flags != VCS_BUILD_RELEASE_QUAL_REQUIRED_FLAGS)
        return VCS_BUILD_RELEASE_EVIDENCE_FLAGS;
    const uint8_t *const roots[] = {
        q->action_root, q->artifact_root, q->observation_root,
        q->candidate_receipt_root, q->shadow_receipt_root,
        q->reproduction_receipt_root, q->confirmation_root,
        q->proof_set_root,
        q->regression_action_root, q->regression_proof_set_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        if (!zcl_bytes_any_set(roots[i], 32))
            return VCS_BUILD_RELEASE_EVIDENCE_ROOT;
    if (!brq_distinct3(q->candidate_receipt_root, q->shadow_receipt_root,
                       q->reproduction_receipt_root))
        return VCS_BUILD_RELEASE_EVIDENCE_DUPLICATE;
    return q->qualified_unix > 0 ? VCS_BUILD_RELEASE_EVIDENCE_OK
                                 : VCS_BUILD_RELEASE_EVIDENCE_TIME;
}

enum vcs_build_release_evidence_error
vcs_build_release_qualification_v2_serialize(
    const struct vcs_build_release_qualification_v2 *q,
    uint8_t out[VCS_BUILD_RELEASE_QUALIFICATION_WIRE_BYTES])
{
    enum vcs_build_release_evidence_error error = brq_qualification_valid(q);
    if (error != VCS_BUILD_RELEASE_EVIDENCE_OK || !out)
        return out ? error : VCS_BUILD_RELEASE_EVIDENCE_NULL;
    memset(out, 0, VCS_BUILD_RELEASE_QUALIFICATION_WIRE_BYTES);
    memcpy(out, k_qualification_magic, 8);
    zcl_write_u16_le(out + 8, q->schema_version);
    zcl_write_u16_le(out + 10, q->flags);
    size_t at = 16;
    const uint8_t *const roots[] = {
        q->action_root, q->artifact_root, q->observation_root,
        q->candidate_receipt_root, q->shadow_receipt_root,
        q->reproduction_receipt_root, q->confirmation_root,
        q->proof_set_root,
        q->regression_action_root, q->regression_proof_set_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        memcpy(out + at, roots[i], 32);
        at += 32;
    }
    zcl_write_i64_le(out + at, q->qualified_unix);
    return at + 8 == 344 ? VCS_BUILD_RELEASE_EVIDENCE_OK
                         : VCS_BUILD_RELEASE_EVIDENCE_WIRE;
}

enum vcs_build_release_evidence_error
vcs_build_release_qualification_v2_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_build_release_qualification_v2 *out)
{
    if (!wire || !out) return VCS_BUILD_RELEASE_EVIDENCE_NULL;
    memset(out, 0, sizeof(*out));
    if (wire_len != VCS_BUILD_RELEASE_QUALIFICATION_WIRE_BYTES)
        return VCS_BUILD_RELEASE_EVIDENCE_WIRE;
    if (memcmp(wire, k_qualification_magic, 8) != 0)
        return VCS_BUILD_RELEASE_EVIDENCE_MAGIC;
    if (memcmp(wire + 12, (const uint8_t[4]){0}, 4) != 0 ||
        memcmp(wire + 344, (const uint8_t[24]){0}, 24) != 0)
        return VCS_BUILD_RELEASE_EVIDENCE_WIRE;
    out->schema_version = zcl_read_u16_le(wire + 8);
    out->flags = zcl_read_u16_le(wire + 10);
    size_t at = 16;
    uint8_t *const roots[] = {
        out->action_root, out->artifact_root, out->observation_root,
        out->candidate_receipt_root, out->shadow_receipt_root,
        out->reproduction_receipt_root, out->confirmation_root,
        out->proof_set_root,
        out->regression_action_root, out->regression_proof_set_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        memcpy(roots[i], wire + at, 32);
        at += 32;
    }
    out->qualified_unix = zcl_read_i64_le(wire + at);
    enum vcs_build_release_evidence_error error = brq_qualification_valid(out);
    if (error != VCS_BUILD_RELEASE_EVIDENCE_OK) memset(out, 0, sizeof(*out));
    return error;
}

enum vcs_build_release_evidence_error vcs_build_release_qualification_v2_root(
    const struct vcs_build_release_qualification_v2 *qualification,
    uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!qualification || !out) return VCS_BUILD_RELEASE_EVIDENCE_NULL;
    uint8_t wire[VCS_BUILD_RELEASE_QUALIFICATION_WIRE_BYTES];
    enum vcs_build_release_evidence_error error =
        vcs_build_release_qualification_v2_serialize(qualification, wire);
    if (error != VCS_BUILD_RELEASE_EVIDENCE_OK) return error;
    static const char domain[] = "zcl.build_release_qualification.v2";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, wire, sizeof(wire));
    sha3_256_finalize(&sha, out);
    return VCS_BUILD_RELEASE_EVIDENCE_OK;
}

/* PQ qualification v1: fixed fields, little-endian integers, then signature. */
struct brqp_span { const void *p; size_t n; };

static bool brqp_disjoint(const struct brqp_span *s, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t a = (uintptr_t)s[i].p;
        if (!s[i].p || s[i].n > UINTPTR_MAX - a) return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)s[j].p;
            if (a < b + s[j].n && b < a + s[i].n) return false;
        }
    }
    return true;
}

static bool brqp_character(unsigned char c, bool target)
{
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    if (c == '_' || c == '-') return true;
    return !target && ((c >= 'A' && c <= 'Z') || c == '.');
}

static bool brqp_target_components(const char *s, const char *end)
{
    bool hyphen = false;
    for (const char *p = s; p < end; ++p) {
        if (*p != '-') continue;
        if (p == s || p + 1 == end || p[-1] == '-') return false;
        hyphen = true;
    }
    return hyphen;
}

static bool brqp_text(const char *s, size_t cap, bool target)
{
    const char *end = memchr(s, 0, cap);
    if (!end || end == s) return false;
    for (const char *p = s; p < end; ++p)
        if (!brqp_character((unsigned char)*p, target)) return false;
    if (target && !brqp_target_components(s, end)) return false;
    for (const char *p = end; p < s + cap; ++p)
        if (*p) return false;
    return true;
}

static bool brqp_valid(const struct vcs_build_release_qual_pq *q)
{
    const uint8_t *roots[] = {q->release_root, q->manifest_root, q->proof_root};
    for (size_t i = 0; i < 3; ++i)
        if (!zcl_bytes_any_set(roots[i], 32)) return false;
    if (!zcl_bytes_any_set(q->qualifier_pk, 48)) return false;
    if (!q->qualified_at_unix || !q->repro_quorum || !q->check_count)
        return false;
    return brqp_text(q->release_tag, 32, false) &&
           brqp_text(q->target_triple, 64, true);
}

static void brqp_encode(const struct vcs_build_release_qual_pq *q, uint8_t *p)
{
    memcpy(p, q->release_root, 32);
    memcpy(p + 32, q->manifest_root, 32);
    memcpy(p + 64, q->proof_root, 32);
    memcpy(p + 96, q->qualifier_pk, 48);
    zcl_write_u64_le(p + 144, q->qualified_at_unix);
    zcl_write_u32_le(p + 152, q->repro_quorum);
    zcl_write_u32_le(p + 156, q->check_count);
    zcl_write_u32_le(p + 160, q->qual_flags);
    memcpy(p + 164, q->release_tag, 32);
    memcpy(p + 196, q->target_triple, 64);
}

static void brqp_decode(const uint8_t *p, struct vcs_build_release_qual_pq *q)
{
    memset(q, 0, sizeof *q);
    memcpy(q->release_root, p, 32);
    memcpy(q->manifest_root, p + 32, 32);
    memcpy(q->proof_root, p + 64, 32);
    memcpy(q->qualifier_pk, p + 96, 48);
    q->qualified_at_unix = zcl_read_u64_le(p + 144);
    q->repro_quorum = zcl_read_u32_le(p + 152);
    q->check_count = zcl_read_u32_le(p + 156);
    q->qual_flags = zcl_read_u32_le(p + 160);
    memcpy(q->release_tag, p + 164, 32);
    memcpy(q->target_triple, p + 196, 64);
}

static bool brqp_signature(const uint8_t *wire, const uint8_t *pk)
{
    return zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_BUILD_RELEASE_QUAL_PQ_DOMAIN, wire,
        VCS_BUILD_RELEASE_QUAL_PQ_PAYLOAD_BYTES, pk, 48,
        wire + VCS_BUILD_RELEASE_QUAL_PQ_PAYLOAD_BYTES, 16224);
}

bool vcs_build_release_qual_pq_sign(const struct vcs_build_release_qual_pq *q,
    const uint8_t sk[96], uint8_t *out, size_t out_cap, size_t *out_len)
{
    const struct brqp_span spans[] = {
        {q, sizeof *q}, {sk, 96}, {out, out_cap}, {out_len, sizeof *out_len}
    };
    if (!brqp_disjoint(spans, 4)) return false;
    if (out_cap < VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES) return false;
    if (!brqp_valid(q) || memcmp(sk + 48, q->qualifier_pk, 48)) return false;
    uint8_t wire[VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES];
    brqp_encode(q, wire);
    size_t sig_len = 0;
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_BUILD_RELEASE_QUAL_PQ_DOMAIN, wire,
        VCS_BUILD_RELEASE_QUAL_PQ_PAYLOAD_BYTES, sk, 96,
        wire + VCS_BUILD_RELEASE_QUAL_PQ_PAYLOAD_BYTES, 16224, &sig_len);
    if (ok) ok = sig_len == 16224 && brqp_signature(wire, q->qualifier_pk);
    if (ok) {
        memcpy(out, wire, sizeof wire);
        *out_len = sizeof wire;
    }
    memory_cleanse(wire, sizeof wire);
    return ok;
}

bool vcs_build_release_qual_pq_verify(const uint8_t *wire, size_t wire_len,
    const uint8_t *optional_qualifier_pin, struct vcs_build_release_qual_pq *out)
{
    const struct brqp_span spans[] = {
        {wire, wire_len}, {out, sizeof *out}, {optional_qualifier_pin, 48}
    };
    size_t count = optional_qualifier_pin ? 3 : 2;
    if (!brqp_disjoint(spans, count)) return false;
    if (wire_len != VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES) return false;
    struct vcs_build_release_qual_pq q;
    brqp_decode(wire, &q);
    if (!brqp_valid(&q)) return false;
    if (optional_qualifier_pin && memcmp(optional_qualifier_pin, q.qualifier_pk, 48))
        return false;
    if (!brqp_signature(wire, q.qualifier_pk)) return false;
    *out = q;
    return true;
}

static size_t brqp_input_text_size(const char *s, size_t cap)
{
    if (!s || (uintptr_t)s > UINTPTR_MAX - cap) return 0;
    const char *end = memchr(s, 0, cap);
    return end ? (size_t)(end - s) + 1 : 0;
}

bool vcs_build_release_qual_pq_matches_release(
    const struct vcs_build_release_qual_pq *q, const uint8_t release_root[32],
    const uint8_t manifest_root[32], const char *release_tag,
    const char *target_triple)
{
    size_t tag_n = brqp_input_text_size(release_tag, 32);
    size_t target_n = brqp_input_text_size(target_triple, 64);
    const struct brqp_span spans[] = {
        {q, sizeof *q}, {release_root, 32}, {manifest_root, 32},
        {release_tag, tag_n}, {target_triple, target_n}
    };
    if (!brqp_disjoint(spans, 5) || !tag_n || !target_n) return false;
    if (!brqp_valid(q)) return false;
    return !memcmp(q->release_root, release_root, 32) &&
           !memcmp(q->manifest_root, manifest_root, 32) &&
           !strcmp(q->release_tag, release_tag) &&
           !strcmp(q->target_triple, target_triple);
}
