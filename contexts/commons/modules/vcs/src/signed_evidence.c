/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Stateless domain-rooted signatures shared by VCS evidence codecs. */

#include "vcs/signed_evidence.h"

#include "base/cleanse.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "platform/rng.h"

#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

static _Atomic uint32_t g_se_policy = VCS_SIGNED_EVIDENCE_POLICY_COMPAT;

static enum vcs_signed_evidence_policy se_normalize_policy(
    enum vcs_signed_evidence_policy policy)
{
    return policy == VCS_SIGNED_EVIDENCE_POLICY_COMPAT
               ? VCS_SIGNED_EVIDENCE_POLICY_COMPAT
               : VCS_SIGNED_EVIDENCE_POLICY_PQ_ONLY;
}

void vcs_signed_evidence_policy_set(enum vcs_signed_evidence_policy policy)
{
    atomic_store_explicit(&g_se_policy, (uint32_t)se_normalize_policy(policy),
                          memory_order_release);
}

enum vcs_signed_evidence_policy vcs_signed_evidence_policy_get(void)
{
    uint32_t raw = atomic_load_explicit(&g_se_policy, memory_order_acquire);
    return se_normalize_policy((enum vcs_signed_evidence_policy)raw);
}

static bool se_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static bool se_ranges_overlap(const void *a, size_t a_len, const void *b,
                              size_t b_len)
{
    if (a_len == 0 || b_len == 0)
        return false;
    uintptr_t sa = (uintptr_t)a;
    uintptr_t sb = (uintptr_t)b;
    if (sa > UINTPTR_MAX - a_len || sb > UINTPTR_MAX - b_len)
        return true;
    uintptr_t ea = sa + a_len;
    uintptr_t eb = sb + b_len;
    return sa < eb && sb < ea;
}

static bool se_slhdsa_rng(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    return rng_fill(out, len);
}

static bool se_slhdsa_ctx_ok(const uint8_t *ctx, size_t ctx_len)
{
    return ctx_len <= ZCL_SLHDSA_MAX_CONTEXT_SIZE &&
           (ctx_len == 0 || ctx != nullptr);
}

static bool se_slhdsa_seal_inputs_ok(enum zcl_slhdsa_param param,
                                     const uint8_t *root, const uint8_t *ctx,
                                     size_t ctx_len, const uint8_t *secret,
                                     size_t secret_len,
                                     const uint8_t *signature,
                                     size_t signature_len)
{
    size_t sk_need = zcl_slhdsa_secret_key_size(param);
    size_t sig_need = zcl_slhdsa_signature_size(param);
    if (sk_need == 0 || sig_need == 0)
        return false;
    if (!root || !secret || !signature || !se_slhdsa_ctx_ok(ctx, ctx_len))
        return false;
    if (secret_len != sk_need || signature_len != sig_need)
        return false;
    return !se_ranges_overlap(signature, signature_len, secret, secret_len) &&
           !se_ranges_overlap(signature, signature_len, root, 32u) &&
           !se_ranges_overlap(signature, signature_len, ctx, ctx_len);
}

static bool se_slhdsa_verify_inputs_ok(enum zcl_slhdsa_param param,
                                       const uint8_t *root, const uint8_t *ctx,
                                       size_t ctx_len,
                                       const uint8_t *signature,
                                       size_t signature_len,
                                       const uint8_t *signer_pubkey,
                                       const uint8_t *expected_signer,
                                       size_t pubkey_len)
{
    size_t pk_need = zcl_slhdsa_public_key_size(param);
    size_t sig_need = zcl_slhdsa_signature_size(param);
    if (pk_need == 0 || sig_need == 0)
        return false;
    if (!root || !signature || !signer_pubkey || !expected_signer)
        return false;
    if (!se_slhdsa_ctx_ok(ctx, ctx_len))
        return false;
    return pubkey_len == pk_need && signature_len == sig_need;
}

bool vcs_signed_evidence_root(const char *domain, size_t domain_len,
                              const uint8_t *body, size_t body_len,
                              uint8_t out[32])
{
    if (!domain || domain_len == 0 || (!body && body_len != 0) || !out)
        return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, domain_len);
    if (body_len != 0) sha3_256_write(&sha, body, body_len);
    sha3_256_finalize(&sha, out);
    return true;
}

bool vcs_signed_evidence_seal_root(const uint8_t root[32],
                                   const uint8_t secret[32],
                                   const uint8_t pubkey[32],
                                   uint8_t signature[64])
{
    if (vcs_signed_evidence_policy_get() != VCS_SIGNED_EVIDENCE_POLICY_COMPAT)
        return false;
    if (!root || !secret || !pubkey || !signature) return false;
    ed25519_sign(signature, root, 32, secret, pubkey);
    return true;
}

bool vcs_signed_evidence_verify_root(const uint8_t root[32],
                                     const uint8_t signature[64],
                                     const uint8_t signer_pubkey[32],
                                     const uint8_t expected_signer[32])
{
    if (vcs_signed_evidence_policy_get() != VCS_SIGNED_EVIDENCE_POLICY_COMPAT)
        return false;
    return root && signature && signer_pubkey && expected_signer &&
           se_ct_equal(signer_pubkey, expected_signer, 32) &&
           ed25519_verify(signature, root, 32, signer_pubkey);
}

bool vcs_signed_evidence_keygen_slhdsa(enum zcl_slhdsa_param param,
                                       uint8_t *pubkey, size_t pubkey_len,
                                       uint8_t *secret, size_t secret_len)
{
    size_t pk_need = zcl_slhdsa_public_key_size(param);
    size_t sk_need = zcl_slhdsa_secret_key_size(param);
    if (pk_need == 0 || sk_need == 0 || !pubkey || !secret)
        return false;
    if (pubkey_len != pk_need || secret_len != sk_need)
        return false;
    if (se_ranges_overlap(pubkey, pubkey_len, secret, secret_len))
        return false;
    if (zcl_slhdsa_keygen(param, se_slhdsa_rng, nullptr, pubkey, pubkey_len,
                          secret, secret_len) != ZCL_SLHDSA_OK) {
        memory_cleanse(secret, secret_len);
        memory_cleanse(pubkey, pubkey_len);
        return false;
    }
    return true;
}

bool vcs_signed_evidence_seal_root_slhdsa(enum zcl_slhdsa_param param,
                                          const uint8_t root[32],
                                          const uint8_t *ctx, size_t ctx_len,
                                          const uint8_t *secret,
                                          size_t secret_len,
                                          uint8_t *signature,
                                          size_t signature_len)
{
    if (!se_slhdsa_seal_inputs_ok(param, root, ctx, ctx_len, secret,
                                  secret_len, signature, signature_len))
        return false;
    if (zcl_slhdsa_sign(param, secret, secret_len, root, 32u, ctx, ctx_len,
                        se_slhdsa_rng, nullptr, signature,
                        signature_len) != ZCL_SLHDSA_OK) {
        memory_cleanse(signature, signature_len);
        return false;
    }
    return true;
}

bool vcs_signed_evidence_verify_root_slhdsa(enum zcl_slhdsa_param param,
                                            const uint8_t root[32],
                                            const uint8_t *ctx, size_t ctx_len,
                                            const uint8_t *signature,
                                            size_t signature_len,
                                            const uint8_t *signer_pubkey,
                                            const uint8_t *expected_signer,
                                            size_t pubkey_len)
{
    if (!se_slhdsa_verify_inputs_ok(param, root, ctx, ctx_len, signature,
                                    signature_len, signer_pubkey,
                                    expected_signer, pubkey_len))
        return false;
    if (!se_ct_equal(signer_pubkey, expected_signer, pubkey_len))
        return false;
    return zcl_slhdsa_verify(param, signer_pubkey, pubkey_len, root, 32u, ctx,
                             ctx_len, signature, signature_len) ==
           ZCL_SLHDSA_OK;
}
