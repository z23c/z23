/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: End-to-end HASH_PQ_ONLY real FIPS 205 SLH-DSA-SHAKE-128s acceptance
 *          tests for z23-pindex-v1 signing, signature envelope round-trip,
 *          k-of-n quorum verification, tamper/policy refusal, and mirror fetch. */

#include "command/release_pindex_crypto.h"
#include "base/hex.h"
#include "crypto/sha256.h"

#include <stdio.h>
#include <string.h>

#define RPC_CHECK(label, cond)                                            \
    do {                                                                  \
        if (!(cond)) {                                                    \
            fprintf(stderr, "z23_front_door(crypto): FAIL: %s\n", label); \
            failures++;                                                   \
        }                                                                 \
    } while (0)

static const char k_real_pindex[] =
    "z23-pindex-v1\n"
    "release=z23-real-crypto-1\n"
    "seq=77\n"
    "issued=1796700000\n"
    "expires=1799300000\n"
    "mirror=https://z23.sh\n"
    "mirror=https://mirror2.z23.example\n"
    "platform=linux-x86_64:"
    "1111111111111111111111111111111111111111111111111111111111111111:"
    "2222222222222222222222222222222222222222222222222222222222222222:"
    "3333333333333333333333333333333333333333333333333333333333333333\n"
    "platform=windows-x86_64:"
    "7777777777777777777777777777777777777777777777777777777777777777:"
    "8888888888888888888888888888888888888888888888888888888888888888:"
    "9999999999999999999999999999999999999999999999999999999999999999\n";

static void rpc_fill_seed(uint8_t *buf, size_t len, uint8_t tag)
{
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)(tag ^ (uint8_t)(i * 19u + 7u));
}

static void rpc_build_pins_text(const struct fd_pindex_sig *s0,
                                const struct fd_pindex_sig *s1,
                                bool threshold2, char *out, size_t cap)
{
    char e0[65], p0[65], e1[65], p1[65];
    zcl_hex_encode(s0->ed_pk, 32u, e0);
    zcl_hex_encode(s0->pq_pk, 32u, p0);
    zcl_hex_encode(s1->ed_pk, 32u, e1);
    zcl_hex_encode(s1->pq_pk, 32u, p1);
    (void)snprintf(out, cap, "%s\nzrs1 %s 0 %s\nzrs1 %s 0 %s\n",
                   threshold2 ? "threshold 2" : "require-pq",
                   e0, p0, e1, p1);
}

static int rpc_verify_quorums(const struct fd_pindex_pin_set *pins1,
                              const struct fd_pindex_pin_set *pins2,
                              const struct fd_pindex_sig sigs[2])
{
    int failures = 0;
    const size_t ilen = sizeof(k_real_pindex) - 1u;
    struct fd_platform_index idx;
    size_t matched = 0;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    enum fd_pindex_err perr = FD_PINDEX_OK;

    bool ok1 = release_pindex_verify_real(k_real_pindex, ilen, pins1,
                                          &sigs[0], 1u, 1796800000u, 77u,
                                          &idx, &matched, &aerr, &perr);
    RPC_CHECK("real SLH-DSA-SHAKE-128s 1-of-2 verifies and resolves windows-x86_64",
              ok1 && aerr == FD_PINDEX_AUTH_OK && perr == FD_PINDEX_OK &&
              matched == 1u && fd_pindex_find_platform(&idx, "windows-x86_64") != NULL);

    bool ok2 = release_pindex_verify_real(k_real_pindex, ilen, pins2,
                                          sigs, 2u, 1796800000u, 77u,
                                          &idx, &matched, &aerr, &perr);
    RPC_CHECK("real SLH-DSA-SHAKE-128s 2-of-2 quorum verifies cleanly",
              ok2 && aerr == FD_PINDEX_AUTH_OK && perr == FD_PINDEX_OK &&
              matched == 2u);

    bool exp = !release_pindex_verify_real(k_real_pindex, ilen, pins1,
                                           &sigs[0], 1u, 1799300001u, 77u,
                                           &idx, &matched, &aerr, &perr);
    RPC_CHECK("expired signed index is refused after crypto check",
              exp && perr == FD_PINDEX_ERR_EXPIRED && idx.platform_count == 0u);

    bool rb = !release_pindex_verify_real(k_real_pindex, ilen, pins1,
                                          &sigs[0], 1u, 1796800000u, 78u,
                                          &idx, &matched, &aerr, &perr);
    RPC_CHECK("rollback seq below min_seq is refused",
              rb && perr == FD_PINDEX_ERR_ROLLBACK && idx.platform_count == 0u);
    return failures;
}

static int rpc_verify_tampers(const struct fd_pindex_pin_set *pins1,
                              const struct fd_pindex_sig *sig0)
{
    int failures = 0;
    const size_t ilen = sizeof(k_real_pindex) - 1u;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    enum fd_pindex_err perr = FD_PINDEX_OK;

    char tampered[sizeof(k_real_pindex)];
    memcpy(tampered, k_real_pindex, sizeof(k_real_pindex));
    char *win = strstr(tampered, "7777");
    if (win)
        win[0] = '6';
    RPC_CHECK("single-byte index digest tamper fails verification",
              !release_pindex_verify_real(tampered, ilen, pins1, sig0, 1u,
                                          1796800000u, 77u, NULL, NULL,
                                          &aerr, &perr) &&
              aerr == FD_PINDEX_AUTH_BAD_ED_SIG);

    struct fd_pindex_sig flip_ed = *sig0;
    flip_ed.ed_sig[31] ^= 0x01u;
    RPC_CHECK("single-bit SHA3-512 binding flip fails verification",
              !release_pindex_verify_real(k_real_pindex, ilen, pins1, &flip_ed, 1u,
                                          1796800000u, 77u, NULL, NULL,
                                          &aerr, &perr) &&
              aerr == FD_PINDEX_AUTH_BAD_ED_SIG);

    struct fd_pindex_sig flip_pq = *sig0;
    flip_pq.pq_sig[FD_PINDEX_PQ_SIG_LEN - 1u] ^= 0x01u;
    RPC_CHECK("single-bit SLH-DSA signature flip fails real FIPS 205 verification",
              !release_pindex_verify_real(k_real_pindex, ilen, pins1, &flip_pq, 1u,
                                          1796800000u, 77u, NULL, NULL,
                                          &aerr, &perr) &&
              aerr == FD_PINDEX_AUTH_BAD_PQ_SIG);
    return failures;
}

int case_pindex_real_crypto(void)
{
    int failures = 0;
    const size_t ilen = sizeof(k_real_pindex) - 1u;
    uint8_t ed0[32], ed1[32], pq0[48], pq1[48];
    rpc_fill_seed(ed0, sizeof(ed0), 0x11u);
    rpc_fill_seed(pq0, sizeof(pq0), 0x22u);
    rpc_fill_seed(ed1, sizeof(ed1), 0x33u);
    rpc_fill_seed(pq1, sizeof(pq1), 0x44u);

    static struct fd_pindex_sig sigs[2];
    bool signed_ok = release_pindex_sign_pq(k_real_pindex, ilen, ed0, pq0, &sigs[0]) &&
                     release_pindex_sign_pq(k_real_pindex, ilen, ed1, pq1, &sigs[1]);
    RPC_CHECK("real HASH_PQ_ONLY SLH-DSA-SHAKE-128s sign succeeds for two owners",
              signed_ok);
    if (!signed_ok)
        return failures;

    static char env_text[FD_PINDEX_SIG_TEXT_MAX];
    size_t env_len = 0;
    static struct fd_pindex_sig reparsed;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    bool rt = release_pindex_sig_format(&sigs[0], env_text, sizeof(env_text), &env_len) &&
              fd_pindex_sig_parse(env_text, env_len, &reparsed, &aerr) &&
              memcmp(&reparsed, &sigs[0], sizeof(reparsed)) == 0;
    RPC_CHECK("formatted real z23-pindex-sig-v1 round-trips byte-for-byte", rt);

    char ptxt1[512], ptxt2[512];
    rpc_build_pins_text(&sigs[0], &sigs[1], false, ptxt1, sizeof(ptxt1));
    rpc_build_pins_text(&sigs[0], &sigs[1], true, ptxt2, sizeof(ptxt2));
    struct fd_pindex_pin_set pins1, pins2;
    bool pok = fd_pindex_pins_parse(ptxt1, strlen(ptxt1), &pins1, &aerr) &&
               fd_pindex_pins_parse(ptxt2, strlen(ptxt2), &pins2, &aerr);
    RPC_CHECK("generated zrs1 pin files parse cleanly", pok);
    if (!pok)
        return failures;

    failures += rpc_verify_quorums(&pins1, &pins2, sigs);
    failures += rpc_verify_tampers(&pins1, &sigs[0]);
    return failures;
}
