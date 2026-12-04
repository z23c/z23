/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Verified-signature memo for proof tickets and checkpoints.
 *          See vcs/proof_signature.h. */

#include "vcs/proof_signature.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "platform/rng.h"
#include "util/sync.h"

#include <stdatomic.h>
#include <string.h>

#define PSIG_LOG "vcs.proof_signature"
#define PSIG_SLOTS (1u << 17)
#define PSIG_CLEAR_AT (PSIG_SLOTS / 4u * 3u)
#define PSIG_ALG_ED25519 0x01u
#define PSIG_ALG_SLHDSA 0x02u

static const char psig_domain[] = "zcl.proof_signature_memo.v1";

/* Open addressing over salted keys; an all-zero key marks an empty slot. */
struct psig_memo {
    zcl_mutex_t lock;
    uint8_t salt[32];
    bool salted;
    uint8_t (*keys)[32];
    size_t count;
};

static struct psig_memo g_psig;
static zcl_once_t g_psig_once = ZCL_ONCE_INIT;
static _Atomic uint64_t g_psig_verified;
static _Atomic uint64_t g_psig_refused;
static _Atomic uint64_t g_psig_reused;
static _Atomic int g_psig_policy = VCS_CRYPTO_POLICY_COMPAT;

void vcs_proof_signature_policy_set(enum vcs_crypto_policy policy)
{
    int next = (policy == VCS_CRYPTO_POLICY_COMPAT)
                   ? VCS_CRYPTO_POLICY_COMPAT
                   : VCS_CRYPTO_POLICY_PQ_ONLY;
    atomic_store(&g_psig_policy, next);
}

enum vcs_crypto_policy vcs_proof_signature_policy_get(void)
{
    int v = atomic_load(&g_psig_policy);
    return v == VCS_CRYPTO_POLICY_COMPAT
               ? VCS_CRYPTO_POLICY_COMPAT
               : VCS_CRYPTO_POLICY_PQ_ONLY;
}

static bool psig_rng_cb(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    return rng_fill(out, len);
}

static bool psig_ranges_overlap(const void *a, size_t alen,
                                const void *b, size_t blen)
{
    if (!a || !b || alen == 0 || blen == 0)
        return false;
    uintptr_t a0 = (uintptr_t)a, b0 = (uintptr_t)b;
    return a0 < b0 ? (b0 - a0) < alen : (a0 - b0) < blen;
}

static void psig_sha3_write_lp(struct sha3_256_ctx *sha,
                               const uint8_t *buf, size_t len)
{
    uint8_t le[8];
    zcl_write_u64_le(le, (uint64_t)len);
    sha3_256_write(sha, le, sizeof(le));
    if (len) sha3_256_write(sha, buf, len);
}

static void psig_init(void)
{
    zcl_mutex_init(&g_psig.lock);
    g_psig.salted = rng_fill(g_psig.salt, sizeof(g_psig.salt));
    if (!g_psig.salted)
        LOG_WARN(PSIG_LOG, "no salt: every proof signature is verified");
}

static bool psig_ready(void)
{
    return zcl_once_call(&g_psig_once, psig_init) && g_psig.salted;
}

/* False only for the all-zero key, which cannot be stored. */
static bool psig_key_ed25519(const uint8_t sig[64], const uint8_t *msg,
                             size_t msg_len, const uint8_t pubkey[32],
                             uint8_t key[32])
{
    uint8_t alg = PSIG_ALG_ED25519;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)psig_domain, sizeof(psig_domain));
    sha3_256_write(&sha, g_psig.salt, sizeof(g_psig.salt));
    sha3_256_write(&sha, &alg, 1u);
    sha3_256_write(&sha, pubkey, 32);
    sha3_256_write(&sha, sig, 64);
    if (msg_len) sha3_256_write(&sha, msg, msg_len);
    sha3_256_finalize(&sha, key);
    return zcl_bytes_any_set(key, 32);
}

static bool psig_key_slhdsa(enum zcl_slhdsa_param param,
                            const uint8_t *sig, size_t sig_len,
                            const uint8_t *ctx, size_t ctx_len,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *pk, size_t pk_len,
                            uint8_t key[32])
{
    uint8_t hdr[2] = { PSIG_ALG_SLHDSA, (uint8_t)param };
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)psig_domain, sizeof(psig_domain));
    sha3_256_write(&sha, g_psig.salt, sizeof(g_psig.salt));
    sha3_256_write(&sha, hdr, sizeof(hdr));
    psig_sha3_write_lp(&sha, pk, pk_len);
    psig_sha3_write_lp(&sha, sig, sig_len);
    psig_sha3_write_lp(&sha, ctx, ctx_len);
    psig_sha3_write_lp(&sha, msg, msg_len);
    sha3_256_finalize(&sha, key);
    return zcl_bytes_any_set(key, 32);
}

/* The slot holding `key`, or the empty slot where it belongs. The table is
 * never more than three-quarters full, so the probe ends. */
static size_t psig_slot_locked(const uint8_t key[32])
{
    size_t slot = (size_t)(zcl_read_u64_le(key) & (PSIG_SLOTS - 1u));
    while (zcl_bytes_any_set(g_psig.keys[slot], 32) &&
           memcmp(g_psig.keys[slot], key, 32) != 0)
        slot = (slot + 1u) & (PSIG_SLOTS - 1u);
    return slot;
}

static bool psig_seen(const uint8_t key[32])
{
    zcl_mutex_lock(&g_psig.lock);
    bool seen = g_psig.keys &&
                zcl_bytes_any_set(g_psig.keys[psig_slot_locked(key)], 32);
    zcl_mutex_unlock(&g_psig.lock);
    return seen;
}

static void psig_remember(const uint8_t key[32])
{
    zcl_mutex_lock(&g_psig.lock);
    if (!g_psig.keys) {
        g_psig.keys = zcl_calloc(PSIG_SLOTS, sizeof(*g_psig.keys),
                                 "proof_signature_memo");
        if (!g_psig.keys)
            LOG_WARN(PSIG_LOG, "memo allocation failed; verifying again");
    }
    if (g_psig.keys && g_psig.count >= PSIG_CLEAR_AT) {
        memset(g_psig.keys, 0, PSIG_SLOTS * sizeof(*g_psig.keys));
        g_psig.count = 0;
    }
    if (g_psig.keys) {
        size_t slot = psig_slot_locked(key);
        if (!zcl_bytes_any_set(g_psig.keys[slot], 32)) {
            memcpy(g_psig.keys[slot], key, 32);
            g_psig.count++;
        }
    }
    zcl_mutex_unlock(&g_psig.lock);
}

bool vcs_proof_signature_verify(const uint8_t sig[64], const uint8_t *msg,
                                size_t msg_len, const uint8_t pubkey[32])
{
    if (!sig || !pubkey || (!msg && msg_len))
        LOG_RETURN(false, PSIG_LOG, "signature check: null argument");
    if (vcs_proof_signature_policy_get() != VCS_CRYPTO_POLICY_COMPAT) {
        atomic_fetch_add(&g_psig_refused, 1u);
        LOG_RETURN(false, PSIG_LOG,
                   "PQ-only policy refuses ECC/Ed25519 proof signature");
    }
    uint8_t key[32];
    bool memo = psig_ready() && psig_key_ed25519(sig, msg, msg_len, pubkey, key);
    if (memo && psig_seen(key)) {
        atomic_fetch_add(&g_psig_reused, 1u);
        return true;
    }
    bool ok = ed25519_verify(sig, msg, msg_len, pubkey);
    atomic_fetch_add(ok ? &g_psig_verified : &g_psig_refused, 1u);
    if (ok && memo) psig_remember(key);
    return ok;
}

static bool psig_slhdsa_sign_inputs_ok(enum zcl_slhdsa_param param,
                                       const uint8_t *sk, size_t sk_len,
                                       const uint8_t *ctx, size_t ctx_len,
                                       const uint8_t *msg, size_t msg_len,
                                       const uint8_t *sig, size_t sig_len)
{
    size_t want_sk = zcl_slhdsa_secret_key_size(param);
    size_t want_sig = zcl_slhdsa_signature_size(param);
    if (!sk || !sig || (!msg && msg_len) || (!ctx && ctx_len))
        return false;
    if (want_sk == 0 || sk_len != want_sk || sig_len != want_sig
        || ctx_len > ZCL_SLHDSA_MAX_CONTEXT_SIZE)
        return false;
    return !psig_ranges_overlap(sig, sig_len, sk, sk_len)
           && !psig_ranges_overlap(sig, sig_len, ctx, ctx_len)
           && !psig_ranges_overlap(sig, sig_len, msg, msg_len);
}

bool vcs_proof_signature_keygen_slhdsa(enum zcl_slhdsa_param param,
                                       uint8_t *pk, size_t pk_len,
                                       uint8_t *sk, size_t sk_len)
{
    size_t want_pk = zcl_slhdsa_public_key_size(param);
    size_t want_sk = zcl_slhdsa_secret_key_size(param);
    if (!pk || !sk || want_pk == 0 || pk_len != want_pk || sk_len != want_sk
        || psig_ranges_overlap(pk, pk_len, sk, sk_len))
        LOG_RETURN(false, PSIG_LOG, "SLH-DSA keygen: invalid buffer or param");
    enum zcl_slhdsa_status st = zcl_slhdsa_keygen(param, psig_rng_cb, NULL,
                                                  pk, pk_len, sk, sk_len);
    if (st != ZCL_SLHDSA_OK) {
        memset(pk, 0, pk_len);
        memory_cleanse(sk, sk_len);
        LOG_RETURN(false, PSIG_LOG, "SLH-DSA keygen failed: status=%d", (int)st);
    }
    return true;
}

bool vcs_proof_signature_sign_slhdsa(enum zcl_slhdsa_param param,
                                     const uint8_t *sk, size_t sk_len,
                                     const uint8_t *ctx, size_t ctx_len,
                                     const uint8_t *msg, size_t msg_len,
                                     uint8_t *sig, size_t sig_len)
{
    if (!psig_slhdsa_sign_inputs_ok(param, sk, sk_len, ctx, ctx_len,
                                    msg, msg_len, sig, sig_len))
        LOG_RETURN(false, PSIG_LOG, "Cannot sign the proof with SLH-DSA: check the key, context, message and signature buffer against the selected parameter set.");
    enum zcl_slhdsa_status st = zcl_slhdsa_sign(param, sk, sk_len, msg, msg_len,
                                                ctx, ctx_len, psig_rng_cb, NULL,
                                                sig, sig_len);
    if (st != ZCL_SLHDSA_OK) {
        memset(sig, 0, sig_len);
        LOG_RETURN(false, PSIG_LOG, "Could not sign the proof with SLH-DSA (status=%d); the signature buffer has been cleared. Check the signing status before retrying.", (int)st);
    }
    return true;
}

static bool psig_slhdsa_verify_lengths_ok(enum zcl_slhdsa_param param,
                                          size_t pk_len, size_t sig_len,
                                          size_t ctx_len)
{
    size_t want_pk = zcl_slhdsa_public_key_size(param);
    size_t want_sig = zcl_slhdsa_signature_size(param);
    return want_pk != 0 && pk_len == want_pk && sig_len == want_sig
           && ctx_len <= ZCL_SLHDSA_MAX_CONTEXT_SIZE;
}

bool vcs_proof_signature_verify_slhdsa(enum zcl_slhdsa_param param,
                                       const uint8_t *sig, size_t sig_len,
                                       const uint8_t *ctx, size_t ctx_len,
                                       const uint8_t *msg, size_t msg_len,
                                       const uint8_t *pk, size_t pk_len)
{
    if (!sig || !pk || (!msg && msg_len) || (!ctx && ctx_len))
        LOG_RETURN(false, PSIG_LOG, "SLH-DSA verify: null argument");
    if (!psig_slhdsa_verify_lengths_ok(param, pk_len, sig_len, ctx_len)) {
        atomic_fetch_add(&g_psig_refused, 1u);
        return false;
    }
    uint8_t key[32];
    bool memo = psig_ready()
                && psig_key_slhdsa(param, sig, sig_len, ctx, ctx_len,
                                   msg, msg_len, pk, pk_len, key);
    if (memo && psig_seen(key)) {
        atomic_fetch_add(&g_psig_reused, 1u);
        return true;
    }
    enum zcl_slhdsa_status st = zcl_slhdsa_verify(param, pk, pk_len,
                                                  msg, msg_len, ctx, ctx_len,
                                                  sig, sig_len);
    bool ok = (st == ZCL_SLHDSA_OK);
    atomic_fetch_add(ok ? &g_psig_verified : &g_psig_refused, 1u);
    if (ok && memo) psig_remember(key);
    return ok;
}

void vcs_proof_signature_stats(struct vcs_proof_signature_stats *out)
{
    if (!out) return;
    out->verified = atomic_load(&g_psig_verified);
    out->refused = atomic_load(&g_psig_refused);
    out->reused = atomic_load(&g_psig_reused);
}

void vcs_proof_signature_forget(void)
{
    if (!zcl_once_call(&g_psig_once, psig_init)) return;
    zcl_mutex_lock(&g_psig.lock);
    if (g_psig.keys)
        memset(g_psig.keys, 0, PSIG_SLOTS * sizeof(*g_psig.keys));
    g_psig.count = 0;
    zcl_mutex_unlock(&g_psig.lock);
}
