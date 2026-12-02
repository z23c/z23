/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Verification, independent OpenSSL SHA3-256 + Ed25519 KATs,
 *          adversarial quorum/divergence/boundary tests, and latency
 *          benchmarks for vcs/zcode_merkle_memo.h. */

#include "base/hex.h"
#include "crypto/common.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "platform/clock.h"
#include "vcs/zcode_merkle_memo.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#define ZM_CHECK(name, expr) do {                                      \
    if (expr) { printf("  zcode_merkle_memo: %s... OK\n", (name)); }   \
    else { printf("  zcode_merkle_memo: %s... FAIL\n", (name)); failures++; } \
} while (0)

/* Independent OpenSSL SHA3-256 + Ed25519 frozen golden KAT vectors. */
#define ZMEMO_KAT_F0_HEX \
    "60528065f5e315d8a33494fc16ee1ac2716574b808ea405abc5d25d49c714ebd"
#define ZMEMO_KAT_F1_HEX \
    "63e7beff4b5beb1ac01a73fc3e6ca0536ab43cbbab51bd4c9e976df31e9e82d9"
#define ZMEMO_KAT_F3_HEX \
    "64c1d5b279530e96e13dd7716e23e2221eff01b1ee30f6cd59e6cf18f2ebc125"
#define ZMEMO_KAT_F4_HEX \
    "a4453500cd5c6327eb77e6f46a9c88b59f29e29c51f97f9f63b0d10f1cd624fe"
#define ZMEMO_KAT_F5_HEX \
    "ca5f6fbf5da04c3e214905725241b0933e7fed10f7c7052d781f44567838a6f2"
#define ZMEMO_KAT_KEY_HEX \
    "916fbe139096e4c5fa4946c410ba5559699538b287d027fcd6e58788096d9679"
#define ZMEMO_KAT_ED_PUB_HEX \
    "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
#define ZMEMO_KAT_ED_SIG_HEX \
    "353dce1a6960febee58e0e18d794194ec9eabdaca089e10f978642ed3bf59580" \
    "693b5de8167441aad3ed29e51ebd8cf8d352bd2d30a5ff884f3a0a9d89b92501"

static void zm_seed(uint8_t out[32], uint8_t tag)
{
    for (size_t i = 0u; i < 32u; i++)
        out[i] = (uint8_t)(tag ^ (uint8_t)(i * 13u + 7u));
}

static void zm_pub(const uint8_t seed[32], uint8_t pub[32])
{
    uint8_t sk[32];
    ed25519_keypair(pub, sk, seed);
    memset(sk, 0, sizeof(sk));
}

static bool zm_all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0u; i < n; i++)
        if (p[i] != 0u)
            return false;
    return true;
}

static bool zm_make_receipt(struct vcs_zcode_memo_receipt_v1 *r,
                            const uint8_t memo_key[32], uint8_t verdict,
                            uint8_t art_byte, int64_t obs_unix,
                            const uint8_t seed[32],
                            uint8_t wire_out[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES])
{
    memset(r, 0, sizeof(*r));
    r->schema_version = VCS_ZCODE_MEMO_VERSION;
    r->verdict = verdict;
    memcpy(r->memo_key, memo_key, 32u);
    memset(r->output_artifact_root, art_byte, 32u);
    r->elapsed_us = 1420u;
    r->observed_at_unix = obs_unix;
    return vcs_zcode_memo_receipt_sign(r, seed, wire_out) == VCS_ZCODE_MEMO_OK;
}

/* Independent recursive reference for exact binary-tree peak-folded frontier. */
static void zm_ref_subtree(const struct vcs_zcode_memo_input_v1 *in,
                           size_t start, size_t count, uint8_t out[32])
{
    static const uint8_t idom[] = "zcl.memo.input.v1";
    static const uint8_t ndom[] = "zcl.memo.node.v1";
    if (count == 1u) {
        size_t plen = strlen(in[start].rel_path);
        uint8_t ple[2];
        WriteLE16(ple, (uint16_t)plen);
        struct sha3_256_ctx ctx;
        sha3_256_init(&ctx);
        sha3_256_write(&ctx, idom, sizeof(idom));
        sha3_256_write(&ctx, ple, 2u);
        sha3_256_write(&ctx, (const uint8_t *)in[start].rel_path, plen);
        sha3_256_write(&ctx, in[start].content_sha3, 32u);
        sha3_256_finalize(&ctx, out);
        return;
    }
    size_t left = 1u;
    while ((left << 1u) < count)
        left <<= 1u;
    uint8_t l[32], r[32];
    zm_ref_subtree(in, start, left, l);
    zm_ref_subtree(in, start + left, count - left, r);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, ndom, sizeof(ndom));
    sha3_256_write(&ctx, l, 32u);
    sha3_256_write(&ctx, r, 32u);
    sha3_256_finalize(&ctx, out);
}

static void zm_ref_frontier(const struct vcs_zcode_memo_input_v1 *in,
                            size_t count, uint8_t out[32])
{
    static const uint8_t fdom[] = "zcl.memo.frontier.v1";
    uint8_t top[32] = {0}, cnt_le[8];
    if (count > 0u)
        zm_ref_subtree(in, 0u, count, top);
    WriteLE64(cnt_le, (uint64_t)count);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, fdom, sizeof(fdom));
    sha3_256_write(&ctx, cnt_le, 8u);
    sha3_256_write(&ctx, top, 32u);
    sha3_256_finalize(&ctx, out);
}

static int zm_case_kats_and_key_binding(void)
{
    int failures = 0;
    uint8_t root[32], key_out[32], key_mut[32];
    char hex[65];
    static const char *const k_p5[5] = { "a.c", "b.c", "c.c", "d.c", "e.c" };
    struct vcs_zcode_memo_input_v1 in5[5];
    for (size_t i = 0u; i < 5u; i++) {
        in5[i].rel_path = k_p5[i];
        memset(in5[i].content_sha3, (int)(0x11u + i), 32u);
    }
    bool ok = true;
    ok &= vcs_zcode_memo_frontier_root(NULL, 0u, root) == VCS_ZCODE_MEMO_OK;
    zcl_hex_encode(root, 32u, hex); ok &= strcmp(hex, ZMEMO_KAT_F0_HEX) == 0;
    ok &= vcs_zcode_memo_frontier_root(in5, 1u, root) == VCS_ZCODE_MEMO_OK;
    zcl_hex_encode(root, 32u, hex); ok &= strcmp(hex, ZMEMO_KAT_F1_HEX) == 0;
    uint8_t f1[32];
    memcpy(f1, root, 32u);
    ok &= vcs_zcode_memo_frontier_root(in5, 3u, root) == VCS_ZCODE_MEMO_OK;
    zcl_hex_encode(root, 32u, hex); ok &= strcmp(hex, ZMEMO_KAT_F3_HEX) == 0;
    ok &= vcs_zcode_memo_frontier_root(in5, 4u, root) == VCS_ZCODE_MEMO_OK;
    zcl_hex_encode(root, 32u, hex); ok &= strcmp(hex, ZMEMO_KAT_F4_HEX) == 0;
    ok &= vcs_zcode_memo_frontier_root(in5, 5u, root) == VCS_ZCODE_MEMO_OK;
    zcl_hex_encode(root, 32u, hex); ok &= strcmp(hex, ZMEMO_KAT_F5_HEX) == 0;

    struct vcs_zcode_memo_key_v1 k;
    memset(&k, 0, sizeof(k));
    k.schema_version = VCS_ZCODE_MEMO_VERSION;
    k.kind = VCS_ZCODE_MEMO_KIND_LINT_GATE;
    memset(k.tool_binary_sha3, 0x22, 32u);
    memset(k.platform_abi_root, 0x33, 32u);
    memcpy(k.input_frontier_root, f1, 32u);
    memcpy(k.target_name, "lint:s26", 8u);
    ok &= vcs_zcode_memo_key_compute(&k, key_out) == VCS_ZCODE_MEMO_OK;
    zcl_hex_encode(key_out, 32u, hex);
    ok &= strcmp(hex, ZMEMO_KAT_KEY_HEX) == 0;
    ZM_CHECK("frozen OpenSSL SHA3-256 KATs match counts 0,1,3,4,5 and memo key", ok);

    /* Mutating every individual memo-key field must change memo_key. */
    bool mut_ok = true;
    struct vcs_zcode_memo_key_v1 m = k;
    m.kind = VCS_ZCODE_MEMO_KIND_TEST_GROUP;
    mut_ok &= vcs_zcode_memo_key_compute(&m, key_mut) == VCS_ZCODE_MEMO_OK;
    mut_ok &= memcmp(key_mut, key_out, 32u) != 0;
    m = k; m.tool_binary_sha3[0] ^= 1u;
    mut_ok &= vcs_zcode_memo_key_compute(&m, key_mut) == VCS_ZCODE_MEMO_OK;
    mut_ok &= memcmp(key_mut, key_out, 32u) != 0;
    m = k; m.platform_abi_root[0] ^= 1u;
    mut_ok &= vcs_zcode_memo_key_compute(&m, key_mut) == VCS_ZCODE_MEMO_OK;
    mut_ok &= memcmp(key_mut, key_out, 32u) != 0;
    m = k; m.input_frontier_root[0] ^= 1u;
    mut_ok &= vcs_zcode_memo_key_compute(&m, key_mut) == VCS_ZCODE_MEMO_OK;
    mut_ok &= memcmp(key_mut, key_out, 32u) != 0;
    m = k; m.target_name[0] = 'x';
    mut_ok &= vcs_zcode_memo_key_compute(&m, key_mut) == VCS_ZCODE_MEMO_OK;
    mut_ok &= memcmp(key_mut, key_out, 32u) != 0;
    m = k; m.schema_version = 2u;
    memset(key_mut, 0xaa, 32u);
    mut_ok &= vcs_zcode_memo_key_compute(&m, key_mut) == VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    mut_ok &= zm_all_zero(key_mut, 32u);
    ZM_CHECK("every memo-key field alters key and bad schema_version fails closed", mut_ok);
    return failures;
}

static int zm_case_frontier_shapes_and_refusals(void)
{
    int failures = 0;
    char paths[17][24];
    struct vcs_zcode_memo_input_v1 ins[17];
    for (size_t i = 0u; i < 17u; i++) {
        (void)snprintf(paths[i], sizeof(paths[i]), "src/f_%02zu.c", i);
        ins[i].rel_path = paths[i];
        memset(ins[i].content_sha3, (int)(i + 1u), 32u);
    }
    bool shapes_ok = true;
    for (size_t n = 0u; shapes_ok && n <= 17u; n++) {
        uint8_t got[32], ref[32];
        shapes_ok &= vcs_zcode_memo_frontier_root(ins, n, got) == VCS_ZCODE_MEMO_OK;
        zm_ref_frontier(ins, n, ref);
        shapes_ok &= memcmp(got, ref, 32u) == 0;
    }
    ZM_CHECK("iterative 64-level frontier matches recursive reference across all counts 0..17",
             shapes_ok);

    struct vcs_zcode_memo_input_v1 unsorted[2] = { { .rel_path = "b.c" }, { .rel_path = "a.c" } };
    struct vcs_zcode_memo_input_v1 dup[2] = { { .rel_path = "a.c" }, { .rel_path = "a.c" } };
    struct vcs_zcode_memo_input_v1 badp = { .rel_path = "../escape.c" };
    struct vcs_zcode_memo_input_v1 absp = { .rel_path = "/abs/a.c" };
    struct vcs_zcode_memo_input_v1 zero_h = { .rel_path = "a.c" };
    memset(unsorted[0].content_sha3, 1, 32u); memset(unsorted[1].content_sha3, 2, 32u);
    memset(dup[0].content_sha3, 1, 32u); memset(dup[1].content_sha3, 1, 32u);
    memset(badp.content_sha3, 1, 32u); memset(absp.content_sha3, 1, 32u);
    uint8_t out[32];
    bool ref_ok = true;
    memset(out, 0xaa, 32u);
    ref_ok &= vcs_zcode_memo_frontier_root(unsorted, 2u, out) == VCS_ZCODE_MEMO_ERR_UNSORTED;
    ref_ok &= zm_all_zero(out, 32u);
    memset(out, 0xaa, 32u);
    ref_ok &= vcs_zcode_memo_frontier_root(dup, 2u, out) == VCS_ZCODE_MEMO_ERR_UNSORTED;
    ref_ok &= zm_all_zero(out, 32u);
    memset(out, 0xaa, 32u);
    ref_ok &= vcs_zcode_memo_frontier_root(&badp, 1u, out) == VCS_ZCODE_MEMO_ERR_BAD_PATH;
    ref_ok &= zm_all_zero(out, 32u);
    ref_ok &= vcs_zcode_memo_frontier_root(&absp, 1u, out) == VCS_ZCODE_MEMO_ERR_BAD_PATH;
    ref_ok &= vcs_zcode_memo_frontier_root(&zero_h, 1u, out) == VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    ref_ok &= vcs_zcode_memo_frontier_root(NULL, 1u, out) == VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    ZM_CHECK("frontier rejects unsorted, duplicate, traversal, absolute, and zero-hash inputs",
             ref_ok);
    return failures;
}

static bool zm_reject_bad_pk(
    const uint8_t valid_wire[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES],
    const uint8_t bad_pk[32])
{
    uint8_t w[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES];
    struct vcs_zcode_memo_receipt_v1 parsed;
    memcpy(w, valid_wire, sizeof(w));
    memcpy(w + 88u, bad_pk, 32u);
    memset(&parsed, 0xaa, sizeof(parsed));
    return vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE &&
           zm_all_zero((const uint8_t *)&parsed, sizeof(parsed));
}

static bool zm_check_bad_pubkeys_and_noncanon_s(
    const uint8_t valid_wire[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES])
{
    static const uint8_t k_small_order[7][32] = {
        {0x00},
        {0x01},
        {0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,
         0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x05},
        {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,
         0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0x7a},
        {0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
        {0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
        {0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
    };
    static const uint8_t k_ed25519_order_l[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10
    };
    bool ok = true;
    uint8_t pk[32];
    for (size_t i = 0u; i < 7u; i++) {
        memcpy(pk, k_small_order[i], 32u);
        ok &= zm_reject_bad_pk(valid_wire, pk);
        pk[31] |= 0x80u;
        ok &= zm_reject_bad_pk(valid_wire, pk);
    }
    memset(pk, 0xff, 32u);
    for (unsigned b0 = 0xedu; b0 <= 0xffu; b0++) {
        pk[0] = (uint8_t)b0;
        pk[31] = 0x7fu;
        ok &= zm_reject_bad_pk(valid_wire, pk);
        pk[31] = 0xffu;
        ok &= zm_reject_bad_pk(valid_wire, pk);
    }
    uint8_t w[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES];
    struct vcs_zcode_memo_receipt_v1 parsed;
    memcpy(w, valid_wire, sizeof(w));
    memcpy(w + VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES + 32u, k_ed25519_order_l, 32u);
    memset(&parsed, 0xaa, sizeof(parsed));
    ok &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_SIGNATURE;
    ok &= zm_all_zero((const uint8_t *)&parsed, sizeof(parsed));
    return ok;
}

static int zm_case_receipt_ed25519_kat_and_refusals(void)
{
    int failures = 0;
    uint8_t seed[32], mkey[32], wire[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES];
    uint8_t wire2[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES];
    memset(seed, 0x01, 32u);
    memset(mkey, 0x77, 32u);
    struct vcs_zcode_memo_receipt_v1 orig, parsed;
    char phex[65], shex[129];

    bool ok = zm_make_receipt(&orig, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0x55u,
                              1796233000, seed, wire);
    zcl_hex_encode(orig.host_pubkey, 32u, phex);
    zcl_hex_encode(orig.signature, 64u, shex);
    ok &= strcmp(phex, ZMEMO_KAT_ED_PUB_HEX) == 0;
    ok &= strcmp(shex, ZMEMO_KAT_ED_SIG_HEX) == 0;
    ok &= vcs_zcode_memo_receipt_verify(&orig) == VCS_ZCODE_MEMO_OK;
    ok &= vcs_zcode_memo_receipt_parse_verify(wire, sizeof(wire), &parsed) == VCS_ZCODE_MEMO_OK;
    ok &= memcmp(&orig, &parsed, sizeof(orig)) == 0;
    ok &= vcs_zcode_memo_receipt_serialize(&parsed, wire2) == VCS_ZCODE_MEMO_OK;
    ok &= memcmp(wire, wire2, sizeof(wire)) == 0;
    ZM_CHECK("independent OpenSSL Ed25519 receipt KAT & 184B canonical wire round-trip", ok);

    /* Tamper, bad magic/version/verdict/timestamp/weak-key, and output clearing. */
    bool bad = true;
    uint8_t w[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES];
    memcpy(w, wire, sizeof(w)); w[0] ^= 1u;
    memset(&parsed, 0xaa, sizeof(parsed));
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    bad &= zm_all_zero((const uint8_t *)&parsed, sizeof(parsed));
    memcpy(w, wire, sizeof(w)); w[4] = 2u; /* bad version */
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    memcpy(w, wire, sizeof(w)); w[6] = 9u; /* bad verdict */
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    memcpy(w, wire, sizeof(w)); w[7] = 1u; /* non-zero reserved */
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    memcpy(w, wire, sizeof(w)); WriteLE64(w + 80u, 0u); /* ts==0 */
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    memcpy(w, wire, sizeof(w)); WriteLE64(w + 80u, (uint64_t)INT64_MAX + 1u); /* > INT64_MAX */
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    memcpy(w, wire, sizeof(w)); memset(w + 88u, 0, 32u); /* weak/zero pubkey */
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    memcpy(w, wire, sizeof(w)); w[42] ^= 2u; /* tampered artifact root */
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_SIGNATURE;
    memcpy(w, wire, sizeof(w)); w[sizeof(w) - 1u] ^= 0x80u; /* tampered sig */
    bad &= vcs_zcode_memo_receipt_parse_verify(w, sizeof(w), &parsed) == VCS_ZCODE_MEMO_ERR_BAD_SIGNATURE;
    bad &= vcs_zcode_memo_receipt_parse_verify(wire, sizeof(wire) - 1u, &parsed) == VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    bad &= zm_check_bad_pubkeys_and_noncanon_s(wire);
    /* Failed re-sign clears stale pubkey/signature/wire_out. */
    struct vcs_zcode_memo_receipt_v1 stale = orig;
    memset(w, 0xaa, sizeof(w));
    bad &= vcs_zcode_memo_receipt_sign(&stale, NULL, w) == VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    bad &= zm_all_zero(stale.host_pubkey, 32u);
    bad &= zm_all_zero(stale.signature, 64u);
    bad &= zm_all_zero(w, sizeof(w));
    ZM_CHECK("receipt codec rejects bad magic/ver/verdict/ts/weak-key/tamper and clears outputs", bad);
    return failures;
}

static int zm_case_quorum_divergence_and_audit(void)
{
    int failures = 0;
    uint8_t s1[32], s2[32], s3[32], s_rogue[32], mkey[32], other_key[32];
    uint8_t allowed[3][32];
    zm_seed(s1, 0x11u); zm_seed(s2, 0x22u); zm_seed(s3, 0x33u); zm_seed(s_rogue, 0x99u);
    zm_pub(s1, allowed[0]); zm_pub(s2, allowed[1]); zm_pub(s3, allowed[2]);
    memset(mkey, 0x44, 32u); memset(other_key, 0x45, 32u);

    const int64_t now = 1796233500;
    struct vcs_zcode_memo_policy_v1 pol = {
        .allowed_hosts = allowed, .allowed_host_count = 3u,
        .quorum_k = 2u, .now_unix = now, .max_age_sec = 600,
        .max_future_skew_sec = 30, .audit_bps = 0u,
    };
    memset(pol.audit_nonce, 0xab, 32u);

    struct vcs_zcode_memo_receipt_v1 r1, r1_dup, r2_edge_old, r2_edge_fut, r_too_old, r_too_fut, r_rogue, r_wrong, r_unobs;
    bool built = true;
    built &= zm_make_receipt(&r1, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, now - 10, s1, NULL);
    built &= zm_make_receipt(&r1_dup, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, now - 5, s1, NULL);
    built &= zm_make_receipt(&r2_edge_old, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, now - 600, s2, NULL);
    built &= zm_make_receipt(&r2_edge_fut, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, now + 30, s2, NULL);
    built &= zm_make_receipt(&r_too_old, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, now - 601, s3, NULL);
    built &= zm_make_receipt(&r_too_fut, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, now + 31, s3, NULL);
    built &= zm_make_receipt(&r_rogue, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, now - 1, s_rogue, NULL);
    built &= zm_make_receipt(&r_wrong, other_key, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, now - 1, s3, NULL);
    built &= zm_make_receipt(&r_unobs, mkey, VCS_ZCODE_MEMO_VERDICT_UNOBSERVED, 0xaa, now - 1, s3, NULL);

    struct vcs_zcode_memo_receipt_v1 miss_set[7] = { r1, r1_dup, r_too_old, r_too_fut, r_rogue, r_wrong, r_unobs };
    struct vcs_zcode_memo_eval_v1 ev;
    bool q_ok = built;
    q_ok &= vcs_zcode_memo_evaluate(mkey, miss_set, 7u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    q_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_MISS;
    q_ok &= ev.valid_pass_hosts == 1u;
    q_ok &= ev.ignored_receipts == 5u;

    /* Exact age==max_age AND future==max_future_skew admitted; exact intermediate audit threshold! */
    struct vcs_zcode_memo_receipt_v1 edge_old[2] = { r1, r2_edge_old };
    q_ok &= vcs_zcode_memo_evaluate(mkey, edge_old, 2u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    q_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_REUSE_OK;
    uint16_t roll = ev.audit_roll_bps;
    struct vcs_zcode_memo_receipt_v1 edge_fut[2] = { r1, r2_edge_fut };
    pol.audit_bps = roll; /* roll < audit_bps is false -> still REUSE_OK */
    q_ok &= vcs_zcode_memo_evaluate(mkey, edge_fut, 2u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    q_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_REUSE_OK;
    pol.audit_bps = (uint16_t)(roll + 1u); /* roll < roll+1 -> AUDIT_RECOMPUTE */
    q_ok &= vcs_zcode_memo_evaluate(mkey, edge_fut, 2u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    q_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_AUDIT_RECOMPUTE;
    pol.audit_bps = 0u;

    /* INT64_MAX timestamp boundary (no signed overflow). */
    struct vcs_zcode_memo_receipt_v1 r_max;
    q_ok &= zm_make_receipt(&r_max, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xaa, INT64_MAX, s1, NULL);
    pol.now_unix = INT64_MAX; pol.quorum_k = 1u;
    q_ok &= vcs_zcode_memo_evaluate(mkey, &r_max, 1u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    q_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_REUSE_OK;
    pol.now_unix = now; pol.quorum_k = 2u;
    ZM_CHECK("K-of-N quorum, exact expiry/skew/INT64_MAX boundaries, and intermediate audit threshold", q_ok);

    /* Cross-host artifact divergence, same-host artifact self-equivocation, PASS-vs-FAIL, FAIL_RECORDED. */
    struct vcs_zcode_memo_receipt_v1 r1_diff, r2_diff, r2_fail, r1_fail;
    bool div_ok = true;
    div_ok &= zm_make_receipt(&r1_diff, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xbb, now - 2, s1, NULL);
    div_ok &= zm_make_receipt(&r2_diff, mkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xbb, now - 2, s2, NULL);
    div_ok &= zm_make_receipt(&r2_fail, mkey, VCS_ZCODE_MEMO_VERDICT_FAIL, 0x00, now - 2, s2, NULL);
    div_ok &= zm_make_receipt(&r1_fail, mkey, VCS_ZCODE_MEMO_VERDICT_FAIL, 0x00, now - 2, s1, NULL);

    struct vcs_zcode_memo_receipt_v1 s_eq_art[2] = { r1, r1_diff };
    div_ok &= vcs_zcode_memo_evaluate(mkey, s_eq_art, 2u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    div_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_DIVERGENCE;

    struct vcs_zcode_memo_receipt_v1 c_div[2] = { r1, r2_diff };
    div_ok &= vcs_zcode_memo_evaluate(mkey, c_div, 2u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    div_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_DIVERGENCE;

    struct vcs_zcode_memo_receipt_v1 pf_div[2] = { r1, r2_fail };
    div_ok &= vcs_zcode_memo_evaluate(mkey, pf_div, 2u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    div_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_DIVERGENCE;

    struct vcs_zcode_memo_receipt_v1 fail_only[2] = { r1_fail, r2_fail };
    div_ok &= vcs_zcode_memo_evaluate(mkey, fail_only, 2u, &pol, &ev) == VCS_ZCODE_MEMO_OK;
    div_ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_FAIL_RECORDED;
    div_ok &= ev.valid_fail_hosts == 2u;
    ZM_CHECK("artifact/PASS-vs-FAIL/self-equivocation divergence and FAIL_RECORDED fail closed", div_ok);
    return failures;
}

static int zm_case_capacity_and_benchmark(void)
{
    int failures = 0;
    /* 65 distinct hosts exceeds VCS_ZCODE_MEMO_MAX_HOSTS (64) -> ERR_CAPACITY. */
    uint8_t allow65[65][32], mkey[32];
    struct vcs_zcode_memo_receipt_v1 rs65[65];
    memset(mkey, 0x66, 32u);
    bool cap_ok = true;
    for (size_t i = 0u; i < 65u; i++) {
        uint8_t sd[32];
        zm_seed(sd, (uint8_t)(i + 1u));
        zm_pub(sd, allow65[i]);
        cap_ok &= zm_make_receipt(&rs65[i], mkey, VCS_ZCODE_MEMO_VERDICT_PASS,
                                  0xdd, 1796233600, sd, NULL);
    }
    struct vcs_zcode_memo_policy_v1 pol65 = {
        .allowed_hosts = allow65, .allowed_host_count = 65u,
        .quorum_k = 2u, .now_unix = 1796233605, .max_age_sec = 3600,
        .max_future_skew_sec = 30, .audit_bps = 0u,
    };
    struct vcs_zcode_memo_eval_v1 ev;
    memset(&ev, 0xaa, sizeof(ev));
    cap_ok &= vcs_zcode_memo_evaluate(mkey, rs65, 65u, &pol65, &ev) == VCS_ZCODE_MEMO_ERR_CAPACITY;
    cap_ok &= zm_all_zero((const uint8_t *)&ev, sizeof(ev));
    ZM_CHECK("65 distinct hosts triggers VCS_ZCODE_MEMO_ERR_CAPACITY with cleared eval_out", cap_ok);

    /* 128-file Merkle frontier (verified against recursive reference) + 2-of-2 Ed25519 eval benchmark. */
    char paths[128][32];
    struct vcs_zcode_memo_input_v1 inputs[128];
    for (size_t i = 0u; i < 128u; i++) {
        (void)snprintf(paths[i], sizeof(paths[i]), "src/mod_%03zu.c", i);
        inputs[i].rel_path = paths[i];
        memset(inputs[i].content_sha3, (int)(i + 1u), 32u);
    }
    uint8_t froot[32], fref[32], bkey[32];
    int64_t t0 = clock_now_monotonic_ns();
    bool ok = vcs_zcode_memo_frontier_root(inputs, 128u, froot) == VCS_ZCODE_MEMO_OK;
    struct vcs_zcode_memo_key_v1 k;
    memset(&k, 0, sizeof(k));
    k.schema_version = VCS_ZCODE_MEMO_VERSION;
    k.kind = VCS_ZCODE_MEMO_KIND_TEST_GROUP;
    memset(k.tool_binary_sha3, 0x51, 32u);
    memset(k.platform_abi_root, 0x62, 32u);
    memcpy(k.input_frontier_root, froot, 32u);
    memcpy(k.target_name, "test_zcode_store", 16u);
    ok &= vcs_zcode_memo_key_compute(&k, bkey) == VCS_ZCODE_MEMO_OK;
    int64_t t1 = clock_now_monotonic_ns();
    zm_ref_frontier(inputs, 128u, fref);
    ok &= memcmp(froot, fref, 32u) == 0;

    struct vcs_zcode_memo_receipt_v1 brs[2];
    uint8_t s1[32], s2[32];
    zm_seed(s1, 1u); zm_seed(s2, 2u);
    ok &= zm_make_receipt(&brs[0], bkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xcc, 1796233600, s1, NULL);
    ok &= zm_make_receipt(&brs[1], bkey, VCS_ZCODE_MEMO_VERDICT_PASS, 0xcc, 1796233600, s2, NULL);
    int64_t t2 = clock_now_monotonic_ns();
    ok &= vcs_zcode_memo_evaluate(bkey, brs, 2u, &pol65, &ev) == VCS_ZCODE_MEMO_OK;
    int64_t t3 = clock_now_monotonic_ns();
    ok &= ev.decision == VCS_ZCODE_MEMO_DECISION_REUSE_OK;
    ok &= strcmp(vcs_zcode_memo_result_string(VCS_ZCODE_MEMO_OK), "ok") == 0;
    ok &= strcmp(vcs_zcode_memo_decision_string(VCS_ZCODE_MEMO_DECISION_REUSE_OK), "reuse-ok") == 0;
    printf("  zcode_merkle_memo: 128-file frontier+key=%.1fus, 2-of-2 Ed25519 quorum eval=%.1fus\n",
           (double)(t1 - t0) / 1000.0, (double)(t3 - t2) / 1000.0);
    ZM_CHECK("128-file reference-verified Merkle frontier + 2-of-2 Ed25519 quorum benchmark", ok);
    return failures;
}

int t_zcode_merkle_memo(void)
{
    int failures = 0;
    failures += zm_case_kats_and_key_binding();
    failures += zm_case_frontier_shapes_and_refusals();
    failures += zm_case_receipt_ed25519_kat_and_refusals();
    failures += zm_case_quorum_divergence_and_audit();
    failures += zm_case_capacity_and_benchmark();
    return failures;
}
