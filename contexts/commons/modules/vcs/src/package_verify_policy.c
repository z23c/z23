/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_verify_policy — implementation of the approved-verifier
 * allowlist and quorum rule declared in vcs/package_verify_policy.h. Pure
 * evaluation over parsed attestations plus one bounded local-file read;
 * no network, no compiler, no execution. */

#include "vcs/package_verify_policy.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <secp256k1.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POLICY_LOG "vcs.verify_policy"

/* Verify-only context for allowlist on-curve checks. The vendored archive
 * does not export secp256k1_context_static. Build it on first use so guest
 * boot does not pay the precomputation. */
static secp256k1_context *policy_ctx_slot;
static pthread_once_t policy_ctx_once = PTHREAD_ONCE_INIT;

static void policy_ctx_init(void)
{
    policy_ctx_slot = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
}

static secp256k1_context *policy_ctx_get(void)
{
    pthread_once(&policy_ctx_once, policy_ctx_init);
    return policy_ctx_slot;
}

__attribute__((destructor))
static void policy_ctx_destroy(void)
{
    if (policy_ctx_slot)
        secp256k1_context_destroy(policy_ctx_slot);
}

const char *vcs_verifier_policy_error_string(
    enum vcs_verifier_policy_error error)
{
    switch (error) {
    case VCS_VERIFIER_POLICY_OK: return "ok";
    case VCS_VERIFIER_POLICY_ERR_NULL: return "null-argument";
    case VCS_VERIFIER_POLICY_ERR_IO: return "policy-file-io";
    case VCS_VERIFIER_POLICY_ERR_KEY_GRAMMAR: return "key-not-66-hex";
    case VCS_VERIFIER_POLICY_ERR_KEY_OFFCURVE: return "key-off-curve";
    case VCS_VERIFIER_POLICY_ERR_DUPLICATE: return "duplicate-key";
    case VCS_VERIFIER_POLICY_ERR_TOO_MANY: return "too-many-keys";
    }
    return "unknown-error";
}

const char *vcs_verify_row_rule_string(enum vcs_verify_row_rule rule)
{
    switch (rule) {
    case VCS_VERIFY_ROW_COUNTED: return "counted";
    case VCS_VERIFY_ROW_ATTESTATION_INVALID: return "attestation-invalid";
    case VCS_VERIFY_ROW_PACKAGE_ROOT_MISMATCH:
        return "package-root-mismatch";
    case VCS_VERIFY_ROW_RECIPE_ROOT_MISMATCH:
        return "recipe-root-mismatch";
    case VCS_VERIFY_ROW_SIGNER_NOT_APPROVED: return "signer-not-approved";
    case VCS_VERIFY_ROW_SELF_VERIFICATION: return "self-verification";
    case VCS_VERIFY_ROW_DUPLICATE_SIGNER: return "duplicate-signer";
    case VCS_VERIFY_ROW_RELEASE_ID_MISMATCH: return "release-id-mismatch";
    }
    return "unknown-rule";
}

/* ── allowlist ──────────────────────────────────────────────────────── */

void vcs_verifier_policy_init(struct vcs_verifier_policy *policy)
{
    memset(policy, 0, sizeof(*policy));
}

bool vcs_verifier_policy_add(struct vcs_verifier_policy *policy,
                             const uint8_t pubkey[33],
                             enum vcs_verifier_policy_error *err_out)
{
    if (!policy || !pubkey) {
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_NULL;
        return false;
    }
    secp256k1_pubkey parsed;
    if (!secp256k1_ec_pubkey_parse(policy_ctx_get(), &parsed, pubkey, 33)) {
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_KEY_OFFCURVE;
        return false;
    }
    if (vcs_verifier_policy_contains(policy, pubkey)) {
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_DUPLICATE;
        return false;
    }
    if (policy->count >= VCS_VERIFIER_POLICY_MAX_KEYS) {
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_TOO_MANY;
        return false;
    }
    memcpy(policy->keys[policy->count++], pubkey, 33);
    return true;
}

bool vcs_verifier_policy_contains(const struct vcs_verifier_policy *policy,
                                  const uint8_t pubkey[33])
{
    if (!policy || !pubkey)
        return false;
    for (size_t i = 0; i < policy->count; i++)
        if (memcmp(policy->keys[i], pubkey, 33) == 0)
            return true;
    return false;
}

static size_t vcs_verifier_policy_scan_line(const char *text,
                                            size_t text_len, size_t *pos)
{
    size_t start = *pos;
    size_t i = start;
    while (i < text_len && text[i] != '\n')
        i++;
    size_t len = i - start;
    if (len > 0 && text[start + len - 1] == '\r')
        len--;
    if (i < text_len)
        i++; /* consume the newline */
    *pos = i;
    return len;
}

static enum vcs_verifier_policy_error vcs_verifier_policy_add_text_key(
    struct vcs_verifier_policy *policy, const char *line, size_t len)
{
    if (len != 66)
        return VCS_VERIFIER_POLICY_ERR_KEY_GRAMMAR;
    uint8_t key[33];
    for (size_t b = 0; b < 33; b++) {
        int hi = zcl_hex_nibble(line[2 * b], true);
        int lo = zcl_hex_nibble(line[2 * b + 1], true);
        if (hi < 0 || lo < 0)
            return VCS_VERIFIER_POLICY_ERR_KEY_GRAMMAR;
        key[b] = (uint8_t)((hi << 4) | lo);
    }
    enum vcs_verifier_policy_error aerr = VCS_VERIFIER_POLICY_OK;
    if (!vcs_verifier_policy_add(policy, key, &aerr))
        return aerr;
    return VCS_VERIFIER_POLICY_OK;
}

bool vcs_verifier_policy_parse_text(struct vcs_verifier_policy *policy,
                                    const char *text, size_t text_len,
                                    enum vcs_verifier_policy_error *err_out,
                                    size_t *line_out)
{
    if (!policy || (!text && text_len > 0)) {
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_NULL;
        return false;
    }
    size_t line = 1;
    size_t i = 0;
    while (i < text_len) {
        size_t start = i;
        size_t len = vcs_verifier_policy_scan_line(text, text_len, &i);
        if (len == 0 || text[start] == '#') {
            line++;
            continue;
        }
        enum vcs_verifier_policy_error kerr =
            vcs_verifier_policy_add_text_key(policy, text + start, len);
        if (kerr != VCS_VERIFIER_POLICY_OK) {
            if (err_out)
                *err_out = kerr;
            if (line_out)
                *line_out = line;
            return false;
        }
        line++;
    }
    return true;
}

bool vcs_verifier_policy_load(struct vcs_verifier_policy *policy,
                              const char *path,
                              enum vcs_verifier_policy_error *err_out)
{
    if (!policy || !path) {
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_NULL;
        return false;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_IO;
        return false;
    }
    char *text = zcl_malloc(VCS_VERIFIER_POLICY_MAX_FILE_BYTES + 1u,
                            "verifier_policy_text");
    if (!text) {
        fclose(f);
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_IO;
        LOG_FAIL(POLICY_LOG, "Not enough memory to read verifier policy %s. Close other applications and try again.", path);
    }
    size_t len = fread(text, 1, VCS_VERIFIER_POLICY_MAX_FILE_BYTES, f);
    bool bad = ferror(f) || !feof(f); /* !feof: longer than the bound */
    fclose(f);
    if (bad) {
        free(text);
        if (err_out)
            *err_out = VCS_VERIFIER_POLICY_ERR_IO;
        return false;
    }
    bool ok = vcs_verifier_policy_parse_text(policy, text, len, err_out,
                                             NULL);
    free(text);
    return ok;
}

/* ── quorum evaluation ──────────────────────────────────────────────── */

static void quorum_row(struct vcs_verify_quorum *out,
                       const struct vcs_verify_row *row)
{
    if (out->row_count < VCS_VERIFY_MAX_ROWS) {
        out->rows[out->row_count++] = *row;
    } else {
        out->rows_truncated = true;
    }
}

static enum vcs_verify_row_rule vcs_verify_candidate_rule(
    const struct vcs_package_attest *a, const uint8_t package_root[32],
    const uint8_t release_id[32],
    const uint8_t recipe_root[32], const uint8_t publisher_pubkey[33],
    const struct vcs_verifier_policy *policy,
    uint8_t(*signer_store)[VCS_PACKAGE_ATTEST_PUBKEY_BYTES],
    size_t store_used)
{
    if (vcs_package_attest_verify(a) != VCS_PACKAGE_ATTEST_OK)
        return VCS_VERIFY_ROW_ATTESTATION_INVALID;
    if (memcmp(a->package_root, package_root, 32) != 0)
        return VCS_VERIFY_ROW_PACKAGE_ROOT_MISMATCH;
    if (memcmp(a->release_id, release_id, 32) != 0)
        return VCS_VERIFY_ROW_RELEASE_ID_MISMATCH;
    if (memcmp(a->recipe_root, recipe_root, 32) != 0)
        return VCS_VERIFY_ROW_RECIPE_ROOT_MISMATCH;
    if (memcmp(a->verifier_pubkey, publisher_pubkey, 33) == 0)
        return VCS_VERIFY_ROW_SELF_VERIFICATION;
    if (!vcs_verifier_policy_contains(policy, a->verifier_pubkey))
        return VCS_VERIFY_ROW_SIGNER_NOT_APPROVED;
    /* A signer counts at most once TOTAL: the first eligible
     * attestation stands and any later one by the same key is a named
     * duplicate (an equivocating signer cannot fill two class buckets
     * either). */
    bool seen = false;
    for (size_t s = 0; s < store_used; s++)
        if (memcmp(signer_store[s], a->verifier_pubkey, 33) == 0) {
            seen = true;
            break;
        }
    if (seen)
        return VCS_VERIFY_ROW_DUPLICATE_SIGNER;
    return VCS_VERIFY_ROW_COUNTED;
}

static uint8_t vcs_verify_pick_best_class(const size_t class_counts[6],
                                          size_t *best_out)
{
    /* The class with the most distinct signers wins; ties break low. */
    uint8_t best_class = 0;
    size_t best = 0;
    for (uint8_t cls = VCS_PACKAGE_ATTEST_RESULT_BUILD_PASS;
         cls <= VCS_PACKAGE_ATTEST_RESULT_SANITIZER_FAIL; cls++) {
        if (class_counts[cls] > best) {
            best = class_counts[cls];
            best_class = cls;
        }
    }
    *best_out = best;
    return best_class;
}

void vcs_verify_evaluate(const struct vcs_verify_candidate *candidates,
                         size_t candidate_count,
                         const uint8_t package_root[32],
                         const uint8_t release_id[32],
                         const uint8_t recipe_root[32],
                         const uint8_t publisher_pubkey[33],
                         const struct vcs_verifier_policy *policy,
                         struct vcs_verify_quorum *out)
{
    memset(out, 0, sizeof(*out));
    if (!candidates || !package_root || !release_id || !recipe_root ||
        !publisher_pubkey || !policy)
        return;
    out->candidates = (uint32_t)candidate_count;

    /* Per-class distinct-signer counts (index = result class byte). The
     * distinct-signer set itself is the shared signer_store below (a key
     * enters it only when COUNTED, so every entry belongs to exactly one
     * class — the per-class count cannot double-count a key). */
    size_t class_counts[6] = { 0 };
    uint8_t(*signer_store)[VCS_PACKAGE_ATTEST_PUBKEY_BYTES] = NULL;
    if (candidate_count > 0) {
        signer_store = zcl_malloc(
            candidate_count * sizeof(*signer_store), "verify_signers");
        if (!signer_store) {
            /* Cannot track distinct signers: no honest quorum is possible,
             * so evaluate nothing (out stays zeroed) rather than risk a
             * duplicate-inflated count. */
            LOG_ERROR(POLICY_LOG, "alloc %zu signer slots", candidate_count);
            return;
        }
    }
    size_t store_used = 0;

    for (size_t i = 0; i < candidate_count; i++) {
        const struct vcs_verify_candidate *cand = &candidates[i];
        struct vcs_verify_row row;
        memset(&row, 0, sizeof(row));
        if (!cand->parsed) {
            row.rule = VCS_VERIFY_ROW_ATTESTATION_INVALID;
            quorum_row(out, &row);
            continue;
        }
        const struct vcs_package_attest *a = &cand->attestation;
        memcpy(row.verifier_pubkey, a->verifier_pubkey, 33);
        row.has_pubkey = true;
        row.result_class = a->result_class;
        enum vcs_verify_row_rule rule = vcs_verify_candidate_rule(
            a, package_root, release_id, recipe_root, publisher_pubkey, policy,
            signer_store, store_used);
        if (rule != VCS_VERIFY_ROW_COUNTED) {
            row.rule = rule;
            quorum_row(out, &row);
            continue;
        }
        memcpy(signer_store[store_used++], a->verifier_pubkey, 33);
        class_counts[a->result_class]++;
        row.rule = VCS_VERIFY_ROW_COUNTED;
        out->counted++;
        quorum_row(out, &row);
    }

    size_t best = 0;
    uint8_t best_class = vcs_verify_pick_best_class(class_counts, &best);
    out->quorum_signers = (uint32_t)best;
    out->quorum_reached = best >= VCS_VERIFY_QUORUM_REQUIRED;
    out->quorum_class = out->quorum_reached ? best_class : 0;
    out->verified = out->quorum_reached &&
                    vcs_package_attest_result_is_pass(best_class);
    free(signer_store);
}

/* ── FIPS 205 SLH-DSA-SHAKE-192s signed verify policy ──────────────── */

static_assert(VCS_VERIFY_POLICY_PQ_PK_BYTES ==
                  ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
              "the policy authority key is a SLH-DSA-SHAKE-192s public key");
static_assert(VCS_VERIFY_POLICY_PQ_SK_BYTES ==
                  ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
              "the signing key is a SLH-DSA-SHAKE-192s secret key");
static_assert(VCS_VERIFY_POLICY_PQ_SIG_BYTES ==
                  ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
              "the policy signature is a SLH-DSA-SHAKE-192s signature");
static_assert(VCS_VERIFY_POLICY_PQ_ALG_SLHDSA_SHAKE_192S ==
                  (uint32_t)ZCL_SLHDSA_ENV_SHAKE_192S,
              "the wire alg byte is the envelope parameter set");
static_assert(VCS_VERIFY_POLICY_PQ_BODY_BYTES ==
                  VCS_VERIFY_POLICY_PQ_MAGIC_BYTES + 2u +
                      2u * VCS_VERIFY_POLICY_PQ_ROOT_BYTES +
                      VCS_VERIFY_POLICY_PQ_PK_BYTES + 2u * 4u + 3u * 8u +
                      4u + VCS_VERIFY_POLICY_PQ_NAME_BYTES,
              "the body is exactly the documented fields");
static_assert(sizeof(VCS_VERIFY_POLICY_PQ_DOMAIN) - 1u <= 64u,
              "the domain fits the envelope limit");

/* Wire offsets of the body fields. */
enum {
    PQ_OFF_VERSION = 6,
    PQ_OFF_ALG = 7,
    PQ_OFF_POLICY_ROOT = 8,
    PQ_OFF_TOOLCHAIN_ROOT = 40,
    PQ_OFF_AUTHORITY_PK = 72,
    PQ_OFF_MIN_REPRODUCERS = 120,
    PQ_OFF_MIN_REVIEWERS = 124,
    PQ_OFF_MAX_ARTIFACT = 128,
    PQ_OFF_EFFECTIVE = 136,
    PQ_OFF_EXPIRES = 144,
    PQ_OFF_FLAGS = 152,
    PQ_OFF_NAME = 156,
};

const char *vcs_verify_policy_pq_error_string(
    enum vcs_verify_policy_pq_error error)
{
    static const char *const names[] = {
        [VCS_VERIFY_POLICY_PQ_OK] = "ok",
        [VCS_VERIFY_POLICY_PQ_ERR_NULL] = "null-argument",
        [VCS_VERIFY_POLICY_PQ_ERR_ALIAS] = "alias-or-address-wrap",
        [VCS_VERIFY_POLICY_PQ_ERR_CAPACITY] = "output-capacity",
        [VCS_VERIFY_POLICY_PQ_ERR_KEY] = "authority-key",
        [VCS_VERIFY_POLICY_PQ_ERR_WIRE] = "wire",
        [VCS_VERIFY_POLICY_PQ_ERR_FIELD] = "policy-field",
        [VCS_VERIFY_POLICY_PQ_ERR_FLAGS] = "policy-flags",
        [VCS_VERIFY_POLICY_PQ_ERR_NAME] = "policy-name",
        [VCS_VERIFY_POLICY_PQ_ERR_PIN] = "authority-pin",
        [VCS_VERIFY_POLICY_PQ_ERR_FRESHNESS] = "freshness",
        [VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE] = "signature-invalid",
    };
    size_t index = (size_t)error;
    if (index >= sizeof names / sizeof names[0] || !names[index])
        return "unknown-error";
    return names[index];
}

/* One buffer extent. An empty extent takes part in no overlap. */
struct pq_span {
    const void *base;
    size_t len;
};

/* False when an extent would wrap the address space or two non-empty
 * extents share a byte. */
static bool pq_spans_disjoint(const struct pq_span *spans, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        const uintptr_t a = (uintptr_t)spans[i].base;
        if (a > UINTPTR_MAX - spans[i].len)
            return false;
        for (size_t j = 0; j < i; j++) {
            const uintptr_t b = (uintptr_t)spans[j].base;
            if (spans[i].len == 0u || spans[j].len == 0u)
                continue;
            if (a < b + spans[j].len && b < a + spans[i].len)
                return false;
        }
    }
    return true;
}

static bool pq_nonzero(const uint8_t *bytes, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++)
        acc |= bytes[i];
    return acc != 0;
}

static bool pq_name_valid(const char name[VCS_VERIFY_POLICY_PQ_NAME_BYTES])
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789._-";
    const char *nul = memchr(name, '\0', VCS_VERIFY_POLICY_PQ_NAME_BYTES);
    const char *end = name + VCS_VERIFY_POLICY_PQ_NAME_BYTES;
    if (nul == NULL || nul == name)
        return false;
    if (strspn(name, alphabet) != (size_t)(nul - name))
        return false;
    for (const char *c = nul + 1; c != end; c++)
        if (*c != '\0')
            return false;
    return true;
}

static enum vcs_verify_policy_pq_error pq_validate(
    const struct vcs_verify_policy_pq *p)
{
    if (!pq_nonzero(p->policy_root, VCS_VERIFY_POLICY_PQ_ROOT_BYTES) ||
        !pq_nonzero(p->allowed_toolchain_root,
                    VCS_VERIFY_POLICY_PQ_ROOT_BYTES) ||
        !pq_nonzero(p->authority_pk, VCS_VERIFY_POLICY_PQ_PK_BYTES) ||
        p->min_reproducers == 0u || p->min_reviewers == 0u ||
        p->max_artifact_bytes == 0u ||
        p->effective_at_unix > p->expires_at_unix)
        return VCS_VERIFY_POLICY_PQ_ERR_FIELD;
    if ((p->policy_flags & ~VCS_VERIFY_POLICY_PQ_FLAG_KNOWN) != 0u)
        return VCS_VERIFY_POLICY_PQ_ERR_FLAGS;
    return pq_name_valid(p->policy_name)
               ? VCS_VERIFY_POLICY_PQ_OK
               : VCS_VERIFY_POLICY_PQ_ERR_NAME;
}

static void pq_write_body(const struct vcs_verify_policy_pq *p,
                          uint8_t *b)
{
    memcpy(b, VCS_VERIFY_POLICY_PQ_MAGIC, VCS_VERIFY_POLICY_PQ_MAGIC_BYTES);
    b[PQ_OFF_VERSION] = VCS_VERIFY_POLICY_PQ_VERSION;
    b[PQ_OFF_ALG] = VCS_VERIFY_POLICY_PQ_ALG_SLHDSA_SHAKE_192S;
    memcpy(b + PQ_OFF_POLICY_ROOT, p->policy_root,
           VCS_VERIFY_POLICY_PQ_ROOT_BYTES);
    memcpy(b + PQ_OFF_TOOLCHAIN_ROOT, p->allowed_toolchain_root,
           VCS_VERIFY_POLICY_PQ_ROOT_BYTES);
    memcpy(b + PQ_OFF_AUTHORITY_PK, p->authority_pk,
           VCS_VERIFY_POLICY_PQ_PK_BYTES);
    zcl_write_u32_le(b + PQ_OFF_MIN_REPRODUCERS, p->min_reproducers);
    zcl_write_u32_le(b + PQ_OFF_MIN_REVIEWERS, p->min_reviewers);
    zcl_write_u64_le(b + PQ_OFF_MAX_ARTIFACT, p->max_artifact_bytes);
    zcl_write_u64_le(b + PQ_OFF_EFFECTIVE, p->effective_at_unix);
    zcl_write_u64_le(b + PQ_OFF_EXPIRES, p->expires_at_unix);
    zcl_write_u32_le(b + PQ_OFF_FLAGS, p->policy_flags);
    memcpy(b + PQ_OFF_NAME, p->policy_name, VCS_VERIFY_POLICY_PQ_NAME_BYTES);
}

static void pq_read_body(const uint8_t *b, struct vcs_verify_policy_pq *p)
{
    memcpy(p->policy_root, b + PQ_OFF_POLICY_ROOT,
           VCS_VERIFY_POLICY_PQ_ROOT_BYTES);
    memcpy(p->allowed_toolchain_root, b + PQ_OFF_TOOLCHAIN_ROOT,
           VCS_VERIFY_POLICY_PQ_ROOT_BYTES);
    memcpy(p->authority_pk, b + PQ_OFF_AUTHORITY_PK,
           VCS_VERIFY_POLICY_PQ_PK_BYTES);
    p->min_reproducers = zcl_read_u32_le(b + PQ_OFF_MIN_REPRODUCERS);
    p->min_reviewers = zcl_read_u32_le(b + PQ_OFF_MIN_REVIEWERS);
    p->max_artifact_bytes = zcl_read_u64_le(b + PQ_OFF_MAX_ARTIFACT);
    p->effective_at_unix = zcl_read_u64_le(b + PQ_OFF_EFFECTIVE);
    p->expires_at_unix = zcl_read_u64_le(b + PQ_OFF_EXPIRES);
    p->policy_flags = zcl_read_u32_le(b + PQ_OFF_FLAGS);
    memcpy(p->policy_name, b + PQ_OFF_NAME, VCS_VERIFY_POLICY_PQ_NAME_BYTES);
}

/* Header, fields and every field rule, without the signature. */
static enum vcs_verify_policy_pq_error pq_parse(
    const uint8_t *wire, struct vcs_verify_policy_pq *out)
{
    const uint8_t version = VCS_VERIFY_POLICY_PQ_VERSION;
    const uint8_t alg = VCS_VERIFY_POLICY_PQ_ALG_SLHDSA_SHAKE_192S;
    if (memcmp(wire, VCS_VERIFY_POLICY_PQ_MAGIC,
               VCS_VERIFY_POLICY_PQ_MAGIC_BYTES) != 0 ||
        wire[PQ_OFF_VERSION] != version || wire[PQ_OFF_ALG] != alg)
        return VCS_VERIFY_POLICY_PQ_ERR_WIRE;
    pq_read_body(wire, out);
    return pq_validate(out);
}

/* The authority pin (NULL skips it) and the validity window. */
static enum vcs_verify_policy_pq_error pq_gate(
    const struct vcs_verify_policy_pq *p, const uint8_t *pin,
    uint64_t now_unix)
{
    if (pin &&
        memcmp(pin, p->authority_pk, VCS_VERIFY_POLICY_PQ_PK_BYTES) != 0)
        return VCS_VERIFY_POLICY_PQ_ERR_PIN;
    if (now_unix < p->effective_at_unix || now_unix > p->expires_at_unix)
        return VCS_VERIFY_POLICY_PQ_ERR_FRESHNESS;
    return VCS_VERIFY_POLICY_PQ_OK;
}

static enum vcs_verify_policy_pq_error pq_sign_args_ok(
    const struct vcs_verify_policy_pq *policy, const uint8_t *pk,
    size_t pk_len, const uint8_t *sk, size_t sk_len, uint8_t *out,
    size_t out_cap, const size_t *out_len)
{
    if (!policy || !pk || !sk || !out || !out_len)
        return VCS_VERIFY_POLICY_PQ_ERR_NULL;
    const struct pq_span spans[] = {
        { policy, sizeof *policy }, { pk, pk_len }, { sk, sk_len },
        { out, out_cap },           { out_len, sizeof *out_len },
    };
    if (!pq_spans_disjoint(spans, 5u))
        return VCS_VERIFY_POLICY_PQ_ERR_ALIAS;
    if (out_cap < VCS_VERIFY_POLICY_PQ_WIRE_BYTES)
        return VCS_VERIFY_POLICY_PQ_ERR_CAPACITY;
    return VCS_VERIFY_POLICY_PQ_OK;
}

/* pk is the policy's authority and the public key embedded in sk. */
static enum vcs_verify_policy_pq_error pq_sign_keys_ok(
    const struct vcs_verify_policy_pq *policy, const uint8_t *pk,
    size_t pk_len, const uint8_t *sk, size_t sk_len)
{
    if (pk_len != VCS_VERIFY_POLICY_PQ_PK_BYTES ||
        sk_len != VCS_VERIFY_POLICY_PQ_SK_BYTES ||
        memcmp(policy->authority_pk, pk, VCS_VERIFY_POLICY_PQ_PK_BYTES) != 0 ||
        memcmp(pk, sk + VCS_VERIFY_POLICY_PQ_PK_BYTES,
               VCS_VERIFY_POLICY_PQ_PK_BYTES) != 0)
        return VCS_VERIFY_POLICY_PQ_ERR_KEY;
    return VCS_VERIFY_POLICY_PQ_OK;
}

enum vcs_verify_policy_pq_error vcs_verify_policy_pq_sign(
    const struct vcs_verify_policy_pq *policy,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *sk, size_t sk_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    enum vcs_verify_policy_pq_error err =
        pq_sign_args_ok(policy, pk, pk_len, sk, sk_len, out, out_cap, out_len);
    if (err != VCS_VERIFY_POLICY_PQ_OK)
        return err;
    err = pq_validate(policy);
    if (err != VCS_VERIFY_POLICY_PQ_OK)
        return err;
    err = pq_sign_keys_ok(policy, pk, pk_len, sk, sk_len);
    if (err != VCS_VERIFY_POLICY_PQ_OK)
        return err;

    uint8_t body[VCS_VERIFY_POLICY_PQ_BODY_BYTES];
    uint8_t sig[VCS_VERIFY_POLICY_PQ_SIG_BYTES];
    size_t sig_len = 0;
    pq_write_body(policy, body);
    const bool ok =
        zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
                                 VCS_VERIFY_POLICY_PQ_DOMAIN, body,
                                 sizeof body, sk, sk_len, sig, sizeof sig,
                                 &sig_len) &&
        sig_len == sizeof sig &&
        zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                                   VCS_VERIFY_POLICY_PQ_DOMAIN, body,
                                   sizeof body, pk, pk_len, sig, sig_len);
    if (ok) {
        memcpy(out, body, sizeof body);
        memcpy(out + sizeof body, sig, sizeof sig);
        *out_len = VCS_VERIFY_POLICY_PQ_WIRE_BYTES;
    }
    memory_cleanse(body, sizeof body);
    memory_cleanse(sig, sizeof sig);
    return ok ? VCS_VERIFY_POLICY_PQ_OK : VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE;
}

enum vcs_verify_policy_pq_error vcs_verify_policy_pq_verify(
    const uint8_t *wire, size_t wire_len, uint64_t now_unix,
    const uint8_t *expected_authority_pk_opt,
    struct vcs_verify_policy_pq *out)
{
    if (!wire || !out)
        return VCS_VERIFY_POLICY_PQ_ERR_NULL;
    const struct pq_span spans[] = {
        { wire, wire_len },
        { expected_authority_pk_opt,
          expected_authority_pk_opt ? VCS_VERIFY_POLICY_PQ_PK_BYTES : 0u },
        { out, sizeof *out },
    };
    if (!pq_spans_disjoint(spans, 3u))
        return VCS_VERIFY_POLICY_PQ_ERR_ALIAS;
    if (wire_len != VCS_VERIFY_POLICY_PQ_WIRE_BYTES)
        return VCS_VERIFY_POLICY_PQ_ERR_WIRE;
    struct vcs_verify_policy_pq parsed;
    memset(&parsed, 0, sizeof parsed);
    enum vcs_verify_policy_pq_error err = pq_parse(wire, &parsed);
    if (err != VCS_VERIFY_POLICY_PQ_OK)
        return err;
    err = pq_gate(&parsed, expected_authority_pk_opt, now_unix);
    if (err != VCS_VERIFY_POLICY_PQ_OK)
        return err;
    const uint8_t *sig = wire + VCS_VERIFY_POLICY_PQ_BODY_BYTES;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                                    VCS_VERIFY_POLICY_PQ_DOMAIN, wire,
                                    VCS_VERIFY_POLICY_PQ_BODY_BYTES,
                                    parsed.authority_pk,
                                    VCS_VERIFY_POLICY_PQ_PK_BYTES, sig,
                                    VCS_VERIFY_POLICY_PQ_SIG_BYTES))
        return VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE;
    /* Zero first: a struct copy may leave padding alone, and a verified
     * policy must not carry indeterminate bytes. */
    memset(out, 0, sizeof *out);
    *out = parsed;
    return VCS_VERIFY_POLICY_PQ_OK;
}

bool vcs_verify_policy_pq_allows_build(
    const struct vcs_verify_policy_pq *policy,
    const uint8_t toolchain_root[VCS_VERIFY_POLICY_PQ_ROOT_BYTES],
    uint32_t reproducers, uint32_t reviewers, uint64_t artifact_bytes,
    uint64_t now_unix)
{
    if (!policy || !toolchain_root)
        return false;
    if (memcmp(policy->allowed_toolchain_root, toolchain_root,
               VCS_VERIFY_POLICY_PQ_ROOT_BYTES) != 0)
        return false;
    return pq_validate(policy) == VCS_VERIFY_POLICY_PQ_OK &&
           policy->effective_at_unix <= now_unix &&
           now_unix <= policy->expires_at_unix &&
           reproducers >= policy->min_reproducers &&
           reviewers >= policy->min_reviewers &&
           artifact_bytes <= policy->max_artifact_bytes;
}
