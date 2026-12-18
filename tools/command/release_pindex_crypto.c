/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: HASH_PQ_ONLY real FIPS 205 SLH-DSA-SHAKE-128s + SHA3-512 signing,
 *          formatting, and verification bridge over canonical z23-pindex-v1
 *          multi-platform release indices. */

#include "command/release_pindex_crypto.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "codec/cursor.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

static void rpindex_bind_digest(const char *domain,
                                const uint8_t pk[FD_PINDEX_ED_PK_LEN],
                                const uint8_t *msg, size_t msg_len,
                                uint8_t out[SHA3_512_OUTPUT_SIZE])
{
    static const unsigned char sep = 0x00;
    struct sha3_512_ctx ctx;
    sha3_512_init(&ctx);
    sha3_512_write(&ctx, (const unsigned char *)domain, strlen(domain));
    sha3_512_write(&ctx, &sep, 1u);
    sha3_512_write(&ctx, pk, FD_PINDEX_ED_PK_LEN);
    if (msg_len > 0)
        sha3_512_write(&ctx, msg, msg_len);
    sha3_512_finalize(&ctx, out);
}

bool release_pindex_hash_bind_verify(const char *domain, const uint8_t *msg,
                                     size_t msg_len,
                                     const uint8_t pk[FD_PINDEX_ED_PK_LEN],
                                     const uint8_t sig[FD_PINDEX_ED_SIG_LEN],
                                     void *ctx)
{
    (void)ctx;
    if (!domain || !*domain || (!msg && msg_len > 0) || !pk || !sig)
        return false;
    uint8_t want[SHA3_512_OUTPUT_SIZE];
    rpindex_bind_digest(domain, pk, msg, msg_len, want);
    uint8_t diff[SHA3_512_OUTPUT_SIZE];
    for (size_t i = 0; i < sizeof(diff); i++)
        diff[i] = (uint8_t)(want[i] ^ sig[i]);
    return zcl_bytes_all_zero(diff, sizeof(diff));
}

bool release_pindex_pq_verify(const char *domain, const uint8_t *msg,
                              size_t msg_len,
                              const uint8_t pk[FD_PINDEX_PQ_PK_LEN],
                              const uint8_t sig[FD_PINDEX_PQ_SIG_LEN],
                              void *ctx)
{
    (void)ctx;
    if (!domain || !*domain || (!msg && msg_len > 0) || !pk || !sig)
        return false;
    size_t dlen = strlen(domain);
    if (dlen > ZCL_SLHDSA_MAX_CONTEXT_SIZE)
        return false;
    return zcl_slhdsa_verify(ZCL_SLHDSA_SHAKE_128S,
                             pk, FD_PINDEX_PQ_PK_LEN,
                             msg, msg_len,
                             (const uint8_t *)domain, dlen,
                             sig, FD_PINDEX_PQ_SIG_LEN) == ZCL_SLHDSA_OK;
}

static bool rpindex_seed_draw(void *ctx, uint8_t *out, size_t n)
{
    return zcl_codec_read_bytes((struct zcl_codec_reader *)ctx, out, n);
}

static bool rpindex_is_canonical(const char *text, size_t len)
{
    struct fd_platform_index idx;
    enum fd_pindex_err err = FD_PINDEX_OK;
    if (!fd_pindex_parse(text, len, &idx, &err))
        return false;
    char canon[FD_PINDEX_TEXT_MAX];
    size_t clen = 0;
    if (!fd_pindex_format(&idx, canon, sizeof(canon), &clen, &err))
        return false;
    return clen == len && memcmp(canon, text, len) == 0;
}

bool release_pindex_sign_pq(
    const char *canonical_text, size_t canonical_len,
    const uint8_t pair_key_id[FD_PINDEX_ED_PK_LEN],
    const uint8_t pq_seed[ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE],
    struct fd_pindex_sig *out_sig)
{
    if (!out_sig)
        return false;
    memset(out_sig, 0, sizeof(*out_sig));
    if (!canonical_text || canonical_len == 0 || !pair_key_id || !pq_seed ||
        zcl_bytes_all_zero(pair_key_id, FD_PINDEX_ED_PK_LEN) ||
        !rpindex_is_canonical(canonical_text, canonical_len))
        return false;

    memcpy(out_sig->ed_pk, pair_key_id, FD_PINDEX_ED_PK_LEN);
    rpindex_bind_digest(FD_PINDEX_SIG_DOMAIN, pair_key_id,
                        (const uint8_t *)canonical_text, canonical_len,
                        out_sig->ed_sig);

    uint8_t pq_sk[ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE];
    memset(pq_sk, 0, sizeof(pq_sk));
    struct zcl_codec_reader cur;
    zcl_codec_reader_init(&cur, pq_seed, ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE);
    bool ok = zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_128S, rpindex_seed_draw, &cur,
                                out_sig->pq_pk, FD_PINDEX_PQ_PK_LEN,
                                pq_sk, sizeof(pq_sk)) == ZCL_SLHDSA_OK;
    if (ok) {
        const char *dom = FD_PINDEX_SIG_DOMAIN;
        ok = zcl_slhdsa_sign_deterministic(
                 ZCL_SLHDSA_SHAKE_128S, pq_sk, sizeof(pq_sk),
                 (const uint8_t *)canonical_text, canonical_len,
                 (const uint8_t *)dom, strlen(dom),
                 out_sig->pq_sig, FD_PINDEX_PQ_SIG_LEN) == ZCL_SLHDSA_OK;
    }
    memory_cleanse(pq_sk, sizeof(pq_sk));
    if (!ok) {
        memset(out_sig, 0, sizeof(*out_sig));
        return false;
    }
    return true;
}

bool release_pindex_sig_format(const struct fd_pindex_sig *sig,
                               char *out, size_t cap, size_t *written)
{
    if (written)
        *written = 0;
    if (!sig || !out || cap == 0)
        return false;
    out[0] = '\0';

    char ed_pk_hex[FD_PINDEX_ED_PK_LEN * 2u + 1u];
    char pq_pk_hex[FD_PINDEX_PQ_PK_LEN * 2u + 1u];
    char ed_sig_hex[FD_PINDEX_ED_SIG_LEN * 2u + 1u];
    zcl_hex_encode(sig->ed_pk, FD_PINDEX_ED_PK_LEN, ed_pk_hex);
    zcl_hex_encode(sig->pq_pk, FD_PINDEX_PQ_PK_LEN, pq_pk_hex);
    zcl_hex_encode(sig->ed_sig, FD_PINDEX_ED_SIG_LEN, ed_sig_hex);

    int n = snprintf(out, cap,
                     "%s\nparam=0\ned_pk=%s\npq_pk=%s\ned_sig=%s\npq_sig=",
                     FD_PINDEX_SIG_VERSION, ed_pk_hex, pq_pk_hex, ed_sig_hex);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return false;
    }
    size_t off = (size_t)n;
    size_t pq_hex_len = FD_PINDEX_PQ_SIG_LEN * 2u;
    if (pq_hex_len + 2u > cap - off || off + pq_hex_len + 1u > FD_PINDEX_SIG_TEXT_MAX) {
        out[0] = '\0';
        return false;
    }
    zcl_hex_encode(sig->pq_sig, FD_PINDEX_PQ_SIG_LEN, out + off);
    off += pq_hex_len;
    out[off++] = '\n';
    out[off] = '\0';
    if (written)
        *written = off;
    return true;
}

bool release_pindex_verify_real(const char *index_text, size_t index_len,
                                const struct fd_pindex_pin_set *pins,
                                const struct fd_pindex_sig *sigs,
                                size_t sig_count,
                                uint64_t now_unix, uint64_t min_seq,
                                struct fd_platform_index *out_index,
                                size_t *out_matched,
                                enum fd_pindex_auth_err *auth_err,
                                enum fd_pindex_err *policy_err)
{
    if (auth_err)
        *auth_err = FD_PINDEX_AUTH_OK;
    if (policy_err)
        *policy_err = FD_PINDEX_OK;
    if (out_matched)
        *out_matched = 0;
    if (out_index)
        memset(out_index, 0, sizeof(*out_index));

    struct fd_platform_index idx;
    if (!fd_pindex_verify_authority(index_text, index_len, pins, sigs, sig_count,
                                    release_pindex_hash_bind_verify, NULL,
                                    release_pindex_pq_verify, NULL,
                                    &idx, out_matched, auth_err))
        return false;
    if (!fd_pindex_check_policy(&idx, now_unix, min_seq, policy_err)) {
        if (out_matched)
            *out_matched = 0;
        return false;
    }
    if (out_index)
        *out_index = idx;
    return true;
}
