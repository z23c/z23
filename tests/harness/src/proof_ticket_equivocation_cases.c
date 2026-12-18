/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Portable signed equivocation fraud-proof export, standalone
 *          verification and peer quarantine cases for proof_ticket_reuse. */

#include "test/test_core.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "test/proof_ticket_fixture.h"
#include "vcs/proof_reuse.h"
#include "vcs/proof_ticket.h"

#include <stdio.h>
#include <string.h>

/* Canonical v1 wires signed and hashed independently with OpenSSL and SHA3. */
static const char peq_kat_ticket[] =
    "5a3233504551310001000000010000005a323350544b31000100000001010200"
    "0101010101010101010101010101010101010101010101010101010101010101"
    "0202020202020202020202020202020202020202020202020202020202020202"
    "0303030303030303030303030303030303030303030303030303030303030303"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0505050505050505050505050505050505050505050505050505050505050505"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0200000002000000010000000000000002000000000000000300000000000000"
    "0400000000000000803bb16a00000000070000000000000079b5562e8fe654f9"
    "4078b112e8a98ba7901f853ae695bed7e0e3910bad04966445b645b087633427"
    "8c58cd3245543ee903004970d7407612e8c65d6fb9d43668a4051d2ab5871f57"
    "fb26326f5f21a4c8ef39780be7dc45a893a6425865b923045a323350544b3100"
    "0100000001010200010101010101010101010101010101010101010101010101"
    "0101010101010101020202020202020202020202020202020202020202020202"
    "0202020202020202030303030303030303030303030303030303030303030303"
    "0303030303030303000000000000000000000000000000000000000000000000"
    "0000000000000000040404040404040404040404040404040404040404040404"
    "0404040404040404000000000000000000000000000000000000000000000000"
    "0000000000000000020000000200000001000000000000000200000000000000"
    "03000000000000000400000000000000803bb16a000000000700000000000000"
    "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
    "d558879aca8f002ea91b12caf9d7e752781ed997a577bb06485003232e5b3268"
    "c4d6d34dc9de6294d8d065b99cea56ef1037fec51ac0a3ebadbd4b9c7e09f30f"
    ;

static const char peq_kat_checkpoint[] =
    "5a3233504551310001000000020000005a323350434b31000100000000000000"
    "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
    "0700000000000000020202020202020202020202020202020202020202020202"
    "0202020202020202030303030303030303030303030303030303030303030303"
    "0303030303030303040404040404040404040404040404040404040404040404"
    "0404040404040404803bb16a00000000277aadac1f96ebf494c2e2be93e27704"
    "29a8696dbef4bcdd492e202ab2d43b373e315182ca5e4bc5e484e2aa4c1eab14"
    "3da1625ed9aa27362279f1a18847b3005a323350434b31000100000000000000"
    "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
    "0700000000000000010101010101010101010101010101010101010101010101"
    "0101010101010101030303030303030303030303030303030303030303030303"
    "0303030303030303040404040404040404040404040404040404040404040404"
    "0404040404040404803bb16a00000000a02595a560aea467a93157646fbd23ca"
    "dd7abcb94548bd180eceef5cdb36b651ff74c1b57187a90a8c0c3e4664ae0012"
    "8d94288010b00a34ca183c4652b30e07"
    ;

#define PEQ_CLASS_CAP 16u
#define PEQ_HDR VCS_PROOF_EQUIVOCATION_HEADER_BYTES
#define PEQ_T_LEN VCS_PROOF_TICKET_WIRE_BYTES
#define PEQ_C_LEN VCS_PROOF_CHECKPOINT_WIRE_BYTES
#define PEQ_T_WIRE VCS_PROOF_EQUIVOCATION_TICKET_WIRE_BYTES
#define PEQ_C_WIRE VCS_PROOF_EQUIVOCATION_CHECKPOINT_WIRE_BYTES

static struct ptf g_eq;

static bool peq_fresh(void)
{
    ptf_free(&g_eq);
    return ptf_init(&g_eq);
}

static void peq_build_raw(uint8_t out[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES],
                          uint8_t kind, const uint8_t *a, const uint8_t *b,
                          size_t item_len)
{
    memset(out, 0, VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES);
    memcpy(out, "Z23PEQ1\0", 8);
    zcl_write_u32_le(out + 8, 1u);
    out[12] = kind;
    memcpy(out + PEQ_HDR, a, item_len);
    memcpy(out + PEQ_HDR + item_len, b, item_len);
}

static bool peq_make_signed_ticket(int signer, uint64_t seq, const char *unit,
                                   uint8_t wire[PEQ_T_LEN],
                                   uint8_t root[VCS_PROOF_ROOT_BYTES])
{
    struct vcs_component_proof_key_v1 k = g_eq.base;
    ptf_root(VCS_CPK_UNIT_ID, unit, k.roots[VCS_CPK_UNIT_ID]);
    uint8_t tmp[PEQ_T_LEN];
    struct vcs_proof_ticket_v1 t;
    if (!ptf_emit(&g_eq, signer, &k, ptf_pass(), tmp, NULL) ||
        !vcs_proof_ticket_decode(tmp, sizeof(tmp), &t))
        return false;
    t.issuer_seq = seq;
    return vcs_proof_ticket_sign(&t, g_eq.seed[signer]) &&
           vcs_proof_ticket_encode(&t, wire) &&
           vcs_proof_ticket_observation_root(wire, PEQ_T_LEN, root);
}

/* Fixed external bytes and digests prevent a matching encoder/verifier error
 * from making an internally generated round-trip appear interoperable. */
static bool peq_kat_ingest(const uint8_t *wire, size_t len, const uint8_t issuer[32],
                           const uint8_t fraud[32])
{
    uint8_t exported[PEQ_T_WIRE], ingest_root[32], export_root[32], ingest_issuer[32];
    size_t exported_len = 0;
    struct vcs_proof_receiver *receiver = vcs_proof_receiver_new();
    if (!receiver) return false;
    bool ok = vcs_proof_receiver_ingest_equivocation(receiver, wire, len, ingest_issuer, ingest_root) &&
        memcmp(ingest_issuer, issuer, 32) == 0 && memcmp(ingest_root, fraud, 32) == 0 &&
        vcs_proof_receiver_issuer_equivocating(receiver, issuer) &&
        vcs_proof_receiver_export_equivocation(receiver, issuer, exported, &exported_len, export_root) &&
        exported_len == len && memcmp(exported, wire, len) == 0 && memcmp(export_root, fraud, 32) == 0;
    vcs_proof_receiver_free(receiver);
    return ok;
}

static bool peq_kat_check(const char *hex, size_t len, enum vcs_proof_equivocation_kind kind,
                          const char *first_hex, const char *second_hex, const char *fraud_hex)
{
    static const char issuer_hex[] = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    uint8_t wire[PEQ_T_WIRE], issuer[32], first[32], second[32], fraud[32], verified_root[32];
    struct vcs_proof_equivocation_v1 parsed;
    if (!zcl_hex_decode_lower(hex, wire, len) ||
        !zcl_hex_decode_lower(issuer_hex, issuer, sizeof issuer) ||
        !zcl_hex_decode_lower(first_hex, first, sizeof first) ||
        !zcl_hex_decode_lower(second_hex, second, sizeof second) ||
        !zcl_hex_decode_lower(fraud_hex, fraud, sizeof fraud)) return false;
    bool ok = vcs_proof_equivocation_verify_wire(wire, len, &parsed, verified_root) &&
        parsed.kind == kind && memcmp(parsed.issuer_pubkey, issuer, 32) == 0 &&
        memcmp(parsed.first_root, first, 32) == 0 && memcmp(parsed.second_root, second, 32) == 0 &&
        memcmp(verified_root, fraud, 32) == 0;
    ok = ok && peq_kat_ingest(wire, len, issuer, fraud);
    wire[len - 1] ^= 1u;
    ok = ok && !vcs_proof_equivocation_verify_wire(wire, len, NULL, NULL);
    return ok;
}

static int peq_case_portable_kat(void)
{
    int failures = 0;
    TEST_CASE("proof_equivocation: independent signed ticket and checkpoint vectors") {
        ASSERT(peq_kat_check(peq_kat_ticket, PEQ_T_WIRE, VCS_PROOF_EQUIVOCATION_TICKET_SEQ,
            "9d2a1e201633a0e2434c545b6e4a37e7d72a4cdcc3f386a8933be10a75a5383f",
            "c33d1f2855d54d5c9f3f101d5d0102afac723417c4d0949fcff28c7509c0af29",
            "81c2294e2b0b268ded8e53aa7a1d66fa7b66b58e50ebd800fcf2f5f0a14cfadc"));
        ASSERT(peq_kat_check(peq_kat_checkpoint, PEQ_C_WIRE, VCS_PROOF_EQUIVOCATION_CHECKPOINT_FORK,
            "19a608b8db95829716b46a9ac57005b674e561dfdf2eae7b94c5ebf1ad3e7fca",
            "ffd008b33c117b7c39bfd0f6467c6b1246286131b1f5a89ff626a05b2b119621",
            "c345aa458b4fb4f5f41b6050015769917c512ef4086bfa749d25797ecb54e861"));
    } TEST_END
    return failures;
}

static int peq_case_ticket_gossip_quarantine(void)
{
    int failures = 0;
    TEST_CASE("proof_equivocation: ticket-seq fork exports and quarantines peer") {
        ASSERT(peq_fresh());
        /* Peer 1 (g_eq.rx) trusts A+B and reaches quorum 2 HIT_PASS. */
        ASSERT(ptf_emit(&g_eq, PTF_A, &g_eq.base, ptf_pass(), NULL, NULL));
        ASSERT(ptf_emit(&g_eq, PTF_B, &g_eq.base, ptf_pass(), NULL, NULL));
        struct vcs_proof_sync_report rep;
        ASSERT(ptf_sync(&g_eq, PTF_A, 1790000010u, &rep));
        ASSERT(ptf_sync(&g_eq, PTF_B, 1790000011u, &rep));
        struct vcs_proof_ticket_class cls[PEQ_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptf_decide(&g_eq, &g_eq.base, VCS_PROOF_ACTION_CHECK, NULL, cls,
                          PEQ_CLASS_CAP, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_HIT_PASS);
        /* Honest issuer A cannot export fraud proof. */
        uint8_t wire[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES];
        size_t wire_len = 0;
        uint8_t root1[32], root2[32], got_issuer[32];
        ASSERT(!vcs_proof_receiver_export_equivocation(
            g_eq.rx, g_eq.pub[PTF_A], wire, &wire_len, root1));
        /* Observer catches A signing a second distinct ticket at seq 0. */
        struct vcs_proof_receiver *obs = vcs_proof_receiver_new();
        ASSERT(obs != NULL);
        uint8_t t0[PEQ_T_LEN], t1[PEQ_T_LEN], r0[32], r1[32];
        ASSERT(peq_make_signed_ticket(PTF_A, 0, "fork/side-a", t0, r0));
        ASSERT(peq_make_signed_ticket(PTF_A, 0, "fork/side-b", t1, r1));
        ASSERT(vcs_proof_receiver_add_ticket(obs, t0, sizeof(t0), NULL));
        ASSERT(vcs_proof_receiver_add_ticket(obs, t1, sizeof(t1), NULL));
        ASSERT(vcs_proof_receiver_issuer_equivocating(obs, g_eq.pub[PTF_A]));
        ASSERT(vcs_proof_receiver_export_equivocation(
            obs, g_eq.pub[PTF_A], wire, &wire_len, root1));
        ASSERT_EQ(wire_len, PEQ_T_WIRE);
        /* Standalone verification succeeds and exposes canonical roots. */
        struct vcs_proof_equivocation_v1 parsed;
        ASSERT(vcs_proof_equivocation_verify_wire(wire, wire_len, &parsed,
                                                  root2));
        ASSERT_EQ(parsed.kind, VCS_PROOF_EQUIVOCATION_TICKET_SEQ);
        ASSERT_EQ(parsed.item_len, PEQ_T_LEN);
        ASSERT(memcmp(parsed.issuer_pubkey, g_eq.pub[PTF_A], 32) == 0);
        ASSERT(memcmp(parsed.first_root, parsed.second_root, 32) < 0);
        ASSERT(memcmp(root1, root2, 32) == 0);
        /* Gossip wire to Peer 1 -> immediate quarantine & reuse refusal. */
        ASSERT(vcs_proof_receiver_ingest_equivocation(
            g_eq.rx, wire, wire_len, got_issuer, root2));
        ASSERT(memcmp(got_issuer, g_eq.pub[PTF_A], 32) == 0);
        ASSERT(memcmp(root1, root2, 32) == 0);
        ASSERT(vcs_proof_receiver_issuer_equivocating(g_eq.rx, g_eq.pub[PTF_A]));
        ASSERT(ptf_decide(&g_eq, &g_eq.base, VCS_PROOF_ACTION_CHECK, NULL, cls,
                          PEQ_CLASS_CAP, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
        ASSERT_STR_EQ(d.reason, VCS_PROOF_REUSE_WHY_QUORUM);
        /* Peer 1 can re-export the exact same canonical fraud wire. */
        uint8_t wire_again[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES];
        size_t len_again = 0;
        ASSERT(vcs_proof_receiver_export_equivocation(
            g_eq.rx, g_eq.pub[PTF_A], wire_again, &len_again, root2));
        ASSERT_EQ(len_again, PEQ_T_WIRE);
        ASSERT(memcmp(wire_again, wire, PEQ_T_WIRE) == 0);
        ASSERT(memcmp(root2, root1, 32) == 0);
        vcs_proof_receiver_free(obs);
    } TEST_END
    return failures;
}

static int peq_case_checkpoint_canonical_order(void)
{
    int failures = 0;
    TEST_CASE("proof_equivocation: checkpoint fork is order-invariant across peers") {
        ASSERT(peq_fresh());
        /* Build two conflicting genesis checkpoints from issuer A. */
        struct vcs_proof_issuer_log *log1 =
            vcs_proof_issuer_log_new(g_eq.seed[PTF_A]);
        struct vcs_proof_issuer_log *log2 =
            vcs_proof_issuer_log_new(g_eq.seed[PTF_A]);
        ASSERT(log1 && log2);
        uint8_t t1[PEQ_T_LEN], t2[PEQ_T_LEN], r1[32], r2[32];
        ASSERT(peq_make_signed_ticket(PTF_A, 0, "cp/branch-1", t1, r1));
        ASSERT(peq_make_signed_ticket(PTF_A, 0, "cp/branch-2", t2, r2));
        struct vcs_proof_ticket_v1 dec1, dec2;
        ASSERT(vcs_proof_ticket_decode(t1, sizeof(t1), &dec1));
        ASSERT(vcs_proof_ticket_decode(t2, sizeof(t2), &dec2));
        uint8_t w1[PEQ_T_LEN], w2[PEQ_T_LEN];
        ASSERT(vcs_proof_issuer_log_append(log1, &dec1, w1));
        ASSERT(vcs_proof_issuer_log_append(log2, &dec2, w2));
        uint8_t cp1[PEQ_C_LEN], cp2[PEQ_C_LEN];
        ASSERT(vcs_proof_issuer_log_checkpoint(log1, 1790000100u, cp1));
        ASSERT(vcs_proof_issuer_log_checkpoint(log2, 1790000101u, cp2));
        /* Peer 1 syncs cp1 then cp2; Peer 2 syncs cp2 then cp1. */
        struct vcs_proof_receiver *p1 = vcs_proof_receiver_new();
        struct vcs_proof_receiver *p2 = vcs_proof_receiver_new();
        struct vcs_proof_receiver *p3 = vcs_proof_receiver_new();
        ASSERT(p1 && p2 && p3);
        const uint8_t *d1[1] = {w1}, *d2[1] = {w2};
        size_t l1[1] = {PEQ_T_LEN}, l2[1] = {PEQ_T_LEN};
        struct vcs_proof_sync_report rep;
        ASSERT(vcs_proof_receiver_sync(p1, cp1, PEQ_C_LEN, d1, l1, 1, &rep));
        ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_ADVANCED);
        ASSERT(vcs_proof_receiver_sync(p1, cp2, PEQ_C_LEN, d2, l2, 1, &rep));
        ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_EQUIVOCATION);
        ASSERT(vcs_proof_receiver_sync(p2, cp2, PEQ_C_LEN, d2, l2, 1, &rep));
        ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_ADVANCED);
        ASSERT(vcs_proof_receiver_sync(p2, cp1, PEQ_C_LEN, d1, l1, 1, &rep));
        ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_EQUIVOCATION);
        uint8_t e1[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES];
        uint8_t e2[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES];
        size_t n1 = 0, n2 = 0;
        uint8_t fr1[32], fr2[32], fr3[32], pub[32];
        ASSERT(vcs_proof_receiver_export_equivocation(
            p1, g_eq.pub[PTF_A], e1, &n1, fr1));
        ASSERT(vcs_proof_receiver_export_equivocation(
            p2, g_eq.pub[PTF_A], e2, &n2, fr2));
        ASSERT_EQ(n1, PEQ_C_WIRE);
        ASSERT_EQ(n2, PEQ_C_WIRE);
        ASSERT(memcmp(e1, e2, PEQ_C_WIRE) == 0);
        ASSERT(memcmp(fr1, fr2, 32) == 0);
        /* Fresh Peer 3 ingests the 464-byte proof without any history. */
        ASSERT(vcs_proof_receiver_ingest_equivocation(p3, e1, n1, pub, fr3));
        ASSERT(memcmp(pub, g_eq.pub[PTF_A], 32) == 0);
        ASSERT(memcmp(fr3, fr1, 32) == 0);
        ASSERT(vcs_proof_receiver_issuer_equivocating(p3, g_eq.pub[PTF_A]));
        ASSERT_EQ(vcs_proof_receiver_issuer_checkpoints(p3, g_eq.pub[PTF_A]),
                  2u);
        vcs_proof_receiver_free(p1);
        vcs_proof_receiver_free(p2);
        vcs_proof_receiver_free(p3);
        vcs_proof_issuer_log_free(log1);
        vcs_proof_issuer_log_free(log2);
    } TEST_END
    return failures;
}

static int peq_case_refusals(void)
{
    int failures = 0;
    TEST_CASE("proof_equivocation: forged, honest and non-canonical wires refuse") {
        ASSERT(peq_fresh());
        uint8_t t0[PEQ_T_LEN], t1_same[PEQ_T_LEN], t1_diff[PEQ_T_LEN];
        uint8_t tb0[PEQ_T_LEN], r0[32], r1s[32], r1d[32], rb0[32];
        ASSERT(peq_make_signed_ticket(PTF_A, 0, "ref/a0", t0, r0));
        ASSERT(peq_make_signed_ticket(PTF_A, 0, "ref/a0-alt", t1_same, r1s));
        ASSERT(peq_make_signed_ticket(PTF_A, 1, "ref/a1", t1_diff, r1d));
        ASSERT(peq_make_signed_ticket(PTF_B, 0, "ref/b0", tb0, rb0));
        const uint8_t *lo = memcmp(r0, r1s, 32) < 0 ? t0 : t1_same;
        const uint8_t *hi = lo == t0 ? t1_same : t0;
        uint8_t wire[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES];
        struct vcs_proof_equivocation_v1 parsed;
        uint8_t froot[32];
        /* 1. Unsorted order (hi before lo) must refuse. */
        peq_build_raw(wire, VCS_PROOF_EQUIVOCATION_TICKET_SEQ, hi, lo,
                      PEQ_T_LEN);
        ASSERT(!vcs_proof_equivocation_verify_wire(wire, PEQ_T_WIRE, &parsed,
                                                   froot));
        /* 2. Duplicate identical item must refuse. */
        peq_build_raw(wire, VCS_PROOF_EQUIVOCATION_TICKET_SEQ, lo, lo,
                      PEQ_T_LEN);
        ASSERT(!vcs_proof_equivocation_verify_wire(wire, PEQ_T_WIRE, &parsed,
                                                   froot));
        /* 3. Honest distinct sequences (seq 0 vs seq 1) must refuse. */
        const uint8_t *hlo = memcmp(r0, r1d, 32) < 0 ? t0 : t1_diff;
        const uint8_t *hhi = hlo == t0 ? t1_diff : t0;
        peq_build_raw(wire, VCS_PROOF_EQUIVOCATION_TICKET_SEQ, hlo, hhi,
                      PEQ_T_LEN);
        ASSERT(!vcs_proof_receiver_ingest_equivocation(g_eq.rx, wire,
                                                       PEQ_T_WIRE, NULL, NULL));
        ASSERT(!vcs_proof_receiver_issuer_equivocating(g_eq.rx,
                                                       g_eq.pub[PTF_A]));
        /* 4. Cross-issuer pair (A + B at seq 0) must refuse. */
        const uint8_t *clo = memcmp(r0, rb0, 32) < 0 ? t0 : tb0;
        const uint8_t *chi = clo == t0 ? tb0 : t0;
        peq_build_raw(wire, VCS_PROOF_EQUIVOCATION_TICKET_SEQ, clo, chi,
                      PEQ_T_LEN);
        ASSERT(!vcs_proof_receiver_ingest_equivocation(g_eq.rx, wire,
                                                       PEQ_T_WIRE, NULL, NULL));
        /* 5. Tampered signature (sorted canonically so signature check fires),
         *    reserved byte, and wrong length must refuse. */
        uint8_t bad_sig[PEQ_T_LEN], rbad[32];
        memcpy(bad_sig, t0, PEQ_T_LEN);
        bad_sig[PEQ_T_LEN - 1u] ^= 0x01u;
        ASSERT(vcs_proof_ticket_observation_root(bad_sig, PEQ_T_LEN, rbad));
        const uint8_t *slo = memcmp(rbad, r1s, 32) < 0 ? bad_sig : t1_same;
        const uint8_t *shi = slo == bad_sig ? t1_same : bad_sig;
        peq_build_raw(wire, VCS_PROOF_EQUIVOCATION_TICKET_SEQ, slo, shi,
                      PEQ_T_LEN);
        ASSERT(!vcs_proof_receiver_ingest_equivocation(g_eq.rx, wire,
                                                       PEQ_T_WIRE, NULL, NULL));
        peq_build_raw(wire, VCS_PROOF_EQUIVOCATION_TICKET_SEQ, lo, hi,
                      PEQ_T_LEN);
        wire[13] = 1u;
        ASSERT(!vcs_proof_equivocation_verify_wire(wire, PEQ_T_WIRE, NULL,
                                                   NULL));
        wire[13] = 0u;
        ASSERT(!vcs_proof_equivocation_verify_wire(wire, PEQ_T_WIRE - 1u, NULL,
                                                   NULL));
        /* 6. Honest linear checkpoint chain (1 leaf -> 2 leaves) AND honest
         *    consecutive no-growth checkpoints (same leaf_count, same MMR
         *    root, chained via prev_checkpoint_root) both refuse. */
        struct vcs_proof_issuer_log *honest =
            vcs_proof_issuer_log_new(g_eq.seed[PTF_B]);
        ASSERT(honest != NULL);
        struct vcs_proof_ticket_v1 dec;
        uint8_t dummy[PEQ_T_LEN], cpa[PEQ_C_LEN], cpa_same[PEQ_C_LEN];
        uint8_t cpb[PEQ_C_LEN], cra[32], cras[32], crb[32];
        ASSERT(vcs_proof_ticket_decode(tb0, sizeof(tb0), &dec));
        ASSERT(vcs_proof_issuer_log_append(honest, &dec, dummy));
        ASSERT(vcs_proof_issuer_log_checkpoint(honest, 1790000200u, cpa));
        ASSERT(vcs_proof_issuer_log_checkpoint(honest, 1790000201u, cpa_same));
        ASSERT(vcs_proof_issuer_log_append(honest, &dec, dummy));
        ASSERT(vcs_proof_issuer_log_checkpoint(honest, 1790000202u, cpb));
        ASSERT(vcs_proof_checkpoint_root(cpa, PEQ_C_LEN, cra));
        ASSERT(vcs_proof_checkpoint_root(cpa_same, PEQ_C_LEN, cras));
        ASSERT(vcs_proof_checkpoint_root(cpb, PEQ_C_LEN, crb));
        const uint8_t *nglo = memcmp(cra, cras, 32) < 0 ? cpa : cpa_same;
        const uint8_t *nghi = nglo == cpa ? cpa_same : cpa;
        peq_build_raw(wire, VCS_PROOF_EQUIVOCATION_CHECKPOINT_FORK, nglo, nghi,
                      PEQ_C_LEN);
        ASSERT(!vcs_proof_receiver_ingest_equivocation(g_eq.rx, wire,
                                                       PEQ_C_WIRE, NULL, NULL));
        ASSERT(!vcs_proof_receiver_issuer_equivocating(g_eq.rx,
                                                       g_eq.pub[PTF_B]));
        const uint8_t *cplo = memcmp(cra, crb, 32) < 0 ? cpa : cpb;
        const uint8_t *cphi = cplo == cpa ? cpb : cpa;
        peq_build_raw(wire, VCS_PROOF_EQUIVOCATION_CHECKPOINT_FORK, cplo, cphi,
                      PEQ_C_LEN);
        ASSERT(!vcs_proof_receiver_ingest_equivocation(g_eq.rx, wire,
                                                       PEQ_C_WIRE, NULL, NULL));
        ASSERT(!vcs_proof_receiver_issuer_equivocating(g_eq.rx,
                                                       g_eq.pub[PTF_B]));
        vcs_proof_issuer_log_free(honest);
    } TEST_END
    return failures;
}

static int peq_case_replay_at_capacity(void)
{
    int failures = 0;
    TEST_CASE("proof_equivocation: duplicate replay at capacity stays idempotent") {
        ASSERT(peq_fresh());
        struct vcs_proof_receiver *rx = vcs_proof_receiver_new();
        struct vcs_proof_receiver *rx_cp = vcs_proof_receiver_new();
        ASSERT(rx != NULL && rx_cp != NULL);
        /* Fill ticket array to exact initial capacity boundary (64 entries). */
        uint8_t t0[PEQ_T_LEN], t1[PEQ_T_LEN], r0[32], r1[32];
        ASSERT(peq_make_signed_ticket(PTF_A, 0, "cap/a0", t0, r0));
        ASSERT(peq_make_signed_ticket(PTF_A, 0, "cap/a0-alt", t1, r1));
        ASSERT(vcs_proof_receiver_add_ticket(rx, t0, PEQ_T_LEN, NULL));
        ASSERT(vcs_proof_receiver_add_ticket(rx, t1, PEQ_T_LEN, NULL));
        for (uint64_t seq = 1; seq < 63u; seq++) {
            char unit[32];
            snprintf(unit, sizeof(unit), "cap/pad-%llu",
                     (unsigned long long)seq);
            uint8_t pad[PEQ_T_LEN], rpad[32];
            ASSERT(peq_make_signed_ticket(PTF_C, seq, unit, pad, rpad));
            ASSERT(vcs_proof_receiver_add_ticket(rx, pad, PEQ_T_LEN, NULL));
        }
        ASSERT_EQ(vcs_proof_receiver_ticket_count(rx), 64u);
        uint8_t twire[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES];
        size_t tlen = 0;
        uint8_t tfroot[32], tfroot2[32], got_pub[32];
        ASSERT(vcs_proof_receiver_export_equivocation(
            rx, g_eq.pub[PTF_A], twire, &tlen, tfroot));
        ASSERT_EQ(tlen, PEQ_T_WIRE);
        /* Arm allocator fault: duplicate replay must not allocate/grow. */
        zcl_alloc_fault_fail_next("proof_receiver_entries");
        ASSERT(vcs_proof_receiver_ingest_equivocation(
            rx, twire, tlen, got_pub, tfroot2));
        ASSERT(zcl_alloc_fault_armed_label() != NULL);
        zcl_alloc_fault_clear();
        ASSERT_EQ(vcs_proof_receiver_ticket_count(rx), 64u);
        ASSERT(vcs_proof_receiver_issuer_equivocating(rx, g_eq.pub[PTF_A]));
        ASSERT(memcmp(got_pub, g_eq.pub[PTF_A], 32) == 0);
        ASSERT(memcmp(tfroot2, tfroot, 32) == 0);
        /* Fresh receiver: fill issuer B checkpoints to exact capacity (8). */
        struct vcs_proof_issuer_log *lb1 =
            vcs_proof_issuer_log_new(g_eq.seed[PTF_B]);
        struct vcs_proof_issuer_log *lb2 =
            vcs_proof_issuer_log_new(g_eq.seed[PTF_B]);
        ASSERT(lb1 && lb2);
        struct vcs_proof_ticket_v1 dec;
        uint8_t wtmp[PEQ_T_LEN], cp[PEQ_C_LEN];
        for (uint64_t i = 0; i < 7u; i++) {
            uint8_t ti[PEQ_T_LEN], ri[32];
            char unit[32];
            snprintf(unit, sizeof(unit), "cap/b-%llu", (unsigned long long)i);
            ASSERT(peq_make_signed_ticket(PTF_B, i, unit, ti, ri));
            ASSERT(vcs_proof_ticket_decode(ti, PEQ_T_LEN, &dec));
            ASSERT(vcs_proof_issuer_log_append(lb1, &dec, wtmp));
            ASSERT(vcs_proof_issuer_log_checkpoint(lb1, 1790000300u + i, cp));
            const uint8_t *d[1] = {wtmp};
            size_t dl[1] = {PEQ_T_LEN};
            struct vcs_proof_sync_report rep;
            ASSERT(vcs_proof_receiver_sync(rx_cp, cp, PEQ_C_LEN, d, dl, 1,
                                           &rep));
            ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_ADVANCED);
        }
        uint8_t fork_t[PEQ_T_LEN], rfork[32], cp_fork[PEQ_C_LEN];
        ASSERT(peq_make_signed_ticket(PTF_B, 0, "cap/b-fork", fork_t, rfork));
        ASSERT(vcs_proof_ticket_decode(fork_t, PEQ_T_LEN, &dec));
        ASSERT(vcs_proof_issuer_log_append(lb2, &dec, wtmp));
        ASSERT(vcs_proof_issuer_log_checkpoint(lb2, 1790000399u, cp_fork));
        const uint8_t *df[1] = {wtmp};
        size_t dfl[1] = {PEQ_T_LEN};
        struct vcs_proof_sync_report rep;
        ASSERT(vcs_proof_receiver_sync(rx_cp, cp_fork, PEQ_C_LEN, df, dfl, 1,
                                       &rep));
        ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_EQUIVOCATION);
        ASSERT_EQ(vcs_proof_receiver_issuer_checkpoints(rx_cp, g_eq.pub[PTF_B]),
                  8u);
        uint8_t cwire[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES];
        size_t clen = 0;
        uint8_t cfroot[32], cfroot2[32];
        ASSERT(vcs_proof_receiver_export_equivocation(
            rx_cp, g_eq.pub[PTF_B], cwire, &clen, cfroot));
        ASSERT_EQ(clen, PEQ_C_WIRE);
        zcl_alloc_fault_fail_next("proof_checkpoints");
        ASSERT(vcs_proof_receiver_ingest_equivocation(
            rx_cp, cwire, clen, got_pub, cfroot2));
        ASSERT(zcl_alloc_fault_armed_label() != NULL);
        zcl_alloc_fault_clear();
        ASSERT_EQ(vcs_proof_receiver_issuer_checkpoints(rx_cp, g_eq.pub[PTF_B]),
                  8u);
        ASSERT(vcs_proof_receiver_issuer_equivocating(rx_cp, g_eq.pub[PTF_B]));
        ASSERT(memcmp(got_pub, g_eq.pub[PTF_B], 32) == 0);
        ASSERT(memcmp(cfroot2, cfroot, 32) == 0);
        vcs_proof_issuer_log_free(lb1);
        vcs_proof_issuer_log_free(lb2);
        vcs_proof_receiver_free(rx_cp);
        vcs_proof_receiver_free(rx);
    } TEST_END
    return failures;
}

int ptf_equivocation_cases(void)
{
    int failures = 0;
    failures += peq_case_portable_kat();
    failures += peq_case_ticket_gossip_quarantine();
    failures += peq_case_checkpoint_canonical_order();
    failures += peq_case_refusals();
    failures += peq_case_replay_at_capacity();
    ptf_free(&g_eq);
    return failures;
}
