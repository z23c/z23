/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: domain-separated SHA3-256 envelopes signed with FIPS 205 SHAKE. */
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa.h"
#include "sha3/sha3.h"
#include "base/serialize_le.h"

#include <string.h>

static bool envelope_alg_valid(enum zcl_slhdsa_envelope_alg alg)
{
    return alg == ZCL_SLHDSA_ENV_SHAKE_192S || alg == ZCL_SLHDSA_ENV_SHAKE_256S;
}

static bool envelope_domain_byte(unsigned char c)
{
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    return c == '.' || c == '_' || c == ':' || c == '-';
}

bool zcl_slhdsa_envelope_domain_valid(const char *domain)
{
    if (domain == nullptr) return false;
    for (size_t i = 0; i <= 64; ++i) {
        if (domain[i] == '\0') return i != 0;
        if (i == 64 || !envelope_domain_byte((unsigned char)domain[i])) return false;
    }
    return false;
}

size_t zcl_slhdsa_envelope_pk_len(enum zcl_slhdsa_envelope_alg alg)
{
    if (!envelope_alg_valid(alg)) return 0;
    return zcl_slhdsa_public_key_size((enum zcl_slhdsa_param)alg);
}

size_t zcl_slhdsa_envelope_sk_len(enum zcl_slhdsa_envelope_alg alg)
{
    if (!envelope_alg_valid(alg)) return 0;
    return zcl_slhdsa_secret_key_size((enum zcl_slhdsa_param)alg);
}

size_t zcl_slhdsa_envelope_sig_len(enum zcl_slhdsa_envelope_alg alg)
{
    if (!envelope_alg_valid(alg)) return 0;
    return zcl_slhdsa_signature_size((enum zcl_slhdsa_param)alg);
}

bool zcl_slhdsa_envelope_digest(enum zcl_slhdsa_envelope_alg alg,
    const char *domain, const uint8_t *payload, size_t payload_len,
    uint8_t out_digest[32])
{
    if (out_digest == nullptr) return false;
    memset(out_digest, 0, 32);
    if (!envelope_alg_valid(alg) || !zcl_slhdsa_envelope_domain_valid(domain)) return false;
    if (payload == nullptr && payload_len != 0) return false;
    uint8_t hash[32], length[8];
    const size_t dl = strlen(domain);
    const uint8_t header[2] = {(uint8_t)alg, (uint8_t)dl};
    zcl_write_u64_le(length, (uint64_t)payload_len);
    zcl_sha3_256(payload, payload_len, hash);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    /* sizeof includes exactly the framing's single NUL separator. */
    static const uint8_t prefix[] = "z23.slhdsa.env.v1";
    sha3_256_write(&ctx, prefix, sizeof prefix);
    sha3_256_write(&ctx, header, sizeof header);
    sha3_256_write(&ctx, (const uint8_t *)domain, dl);
    sha3_256_write(&ctx, length, sizeof length);
    sha3_256_write(&ctx, hash, sizeof hash);
    sha3_256_finalize(&ctx, out_digest);
    return true;
}

bool zcl_slhdsa_envelope_sign(enum zcl_slhdsa_envelope_alg alg,
    const char *domain, const uint8_t *payload, size_t payload_len,
    const uint8_t *sk, size_t sk_len, uint8_t *sig_out, size_t sig_cap,
    size_t *sig_len_out)
{
    const size_t expected = zcl_slhdsa_envelope_sig_len(alg);
    if (sig_len_out != nullptr) *sig_len_out = 0;
    if (sig_out != nullptr) memset(sig_out, 0, sig_cap < expected ? sig_cap : expected);
    if (expected == 0 || sig_out == nullptr || sig_len_out == nullptr) return false;
    if (sk == nullptr || sk_len != zcl_slhdsa_envelope_sk_len(alg) || sig_cap < expected) return false;
    uint8_t digest[32];
    if (!zcl_slhdsa_envelope_digest(alg, domain, payload, payload_len, digest)) return false;
    if (zcl_slhdsa_sign_deterministic((enum zcl_slhdsa_param)alg, sk, sk_len,
        digest, sizeof digest, nullptr, 0, sig_out, expected) != ZCL_SLHDSA_OK) return false;
    *sig_len_out = expected;
    return true;
}

bool zcl_slhdsa_envelope_verify(enum zcl_slhdsa_envelope_alg alg,
    const char *domain, const uint8_t *payload, size_t payload_len,
    const uint8_t *pk, size_t pk_len, const uint8_t *sig, size_t sig_len)
{
    if (!envelope_alg_valid(alg)) return false;
    if (pk == nullptr || sig == nullptr) return false;
    if (pk_len != zcl_slhdsa_envelope_pk_len(alg) || sig_len != zcl_slhdsa_envelope_sig_len(alg)) return false;
    uint8_t digest[32];
    if (!zcl_slhdsa_envelope_digest(alg, domain, payload, payload_len, digest)) return false;
    return zcl_slhdsa_verify((enum zcl_slhdsa_param)alg, pk, pk_len,
        digest, sizeof digest, nullptr, 0, sig, sig_len) == ZCL_SLHDSA_OK;
}
