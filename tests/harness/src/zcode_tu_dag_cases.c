/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Unit and adversarial tests for distributed C23 translation-unit
 *          DAG partitioning, Ed25519 TU receipts, commutative Merkle build
 *          proofs, and reproducibility divergence detection. */

#include "test/test_core.h"

#include "crypto/ed25519.h"
#include "vcs/zcode_tu_dag.h"

#include <stdio.h>
#include <string.h>

static void ztd_fill32(uint8_t out[32], uint8_t tag)
{
    for (size_t i = 0; i < 32u; i++)
        out[i] = (uint8_t)(tag ^ (uint8_t)(i * 31u + 11u));
}

static struct vcs_zcode_tu_action_v1 ztd_make_action(
    uint8_t tc_tag, uint8_t src_tag, const char *path)
{
    struct vcs_zcode_tu_action_v1 a;
    memset(&a, 0, sizeof(a));
    a.schema_version = VCS_ZCODE_TU_DAG_VERSION;
    ztd_fill32(a.toolchain_capsule_root, tc_tag);
    ztd_fill32(a.flags_root, 0x20);
    ztd_fill32(a.source_sha3, src_tag);
    ztd_fill32(a.header_closure_root, 0x30);
    (void)snprintf(a.rel_path, sizeof(a.rel_path), "%s", path);
    return a;
}

static bool ztd_sign_receipt(const struct vcs_zcode_tu_action_v1 *a,
                             uint8_t obj_tag, uint64_t obj_bytes,
                             int64_t at_unix, const uint8_t sec[32],
                             const uint8_t pub[32],
                             struct vcs_zcode_tu_receipt_v1 *out)
{
    memset(out, 0, sizeof(*out));
    out->schema_version = VCS_ZCODE_TU_DAG_VERSION;
    if (vcs_zcode_tu_action_root(a, out->tu_action_root) != VCS_ZCODE_TU_OK)
        return false;
    memcpy(out->toolchain_capsule_root, a->toolchain_capsule_root, 32u);
    ztd_fill32(out->obj_sha3, obj_tag);
    out->obj_bytes = obj_bytes;
    out->compile_us = 12500;
    out->compiled_unix = at_unix;
    return vcs_zcode_tu_receipt_seal(out, sec, pub) == VCS_ZCODE_TU_OK;
}

static int ztd_case_encrypted_sticky_hrw(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: encrypted sticky HRW excludes plaintext, prefers direct Noise, keeps cache affinity") {
        struct vcs_zcode_tu_action_v1 acts[16];
        for (size_t i = 0; i < 16u; i++) {
            char p[64];
            (void)snprintf(p, sizeof(p), "engine/src/unit_%02zu.c", i);
            acts[i] = ztd_make_action(0x10, (uint8_t)(0x40 + i), p);
        }

        /* Plaintext-only workers must fail closed. */
        struct vcs_zcode_tu_worker_v1 plain[1];
        memset(plain, 0, sizeof(plain));
        ztd_fill32(plain[0].worker_pubkey, 0x01);
        ztd_fill32(plain[0].noise_fingerprint, 0x02);
        plain[0].noise_established = false;
        plain[0].rtt_us = 200;
        plain[0].weight = 32;
        size_t assigned[16];
        ASSERT_EQ(vcs_zcode_tu_plan_assign(acts, 16u, plain, 1u, assigned),
                  VCS_ZCODE_TU_NO_ENCRYPTED_WORKER);

        /* Mix: plaintext LAN (idx 0), Tor Noise (idx 1), two direct Noise LAN (idx 2, 3). */
        struct vcs_zcode_tu_worker_v1 workers[4];
        memset(workers, 0, sizeof(workers));
        workers[0] = plain[0];
        ztd_fill32(workers[1].worker_pubkey, 0x11);
        ztd_fill32(workers[1].noise_fingerprint, 0x12);
        workers[1].noise_established = true;
        workers[1].via_tor = true;
        workers[1].rtt_us = 200000;
        workers[1].weight = 64;
        ztd_fill32(workers[2].worker_pubkey, 0x21);
        ztd_fill32(workers[2].noise_fingerprint, 0x22);
        workers[2].noise_established = true;
        workers[2].rtt_us = 400;
        workers[2].weight = 32;
        ztd_fill32(workers[3].worker_pubkey, 0x31);
        ztd_fill32(workers[3].noise_fingerprint, 0x32);
        workers[3].noise_established = true;
        workers[3].rtt_us = 700;
        workers[3].weight = 32;

        ASSERT_EQ(vcs_zcode_tu_plan_assign(acts, 16u, workers, 4u, assigned),
                  VCS_ZCODE_TU_OK);
        unsigned c2 = 0, c3 = 0;
        for (size_t i = 0; i < 16u; i++) {
            ASSERT(assigned[i] == 2u || assigned[i] == 3u);
            if (assigned[i] == 2u) c2++; else c3++;
        }
        ASSERT(c2 > 0 && c3 > 0);

        /* Editing source bytes keeps every .c file sticky to its hot-cache worker! */
        struct vcs_zcode_tu_action_v1 edited[16];
        for (size_t i = 0; i < 16u; i++) {
            edited[i] = acts[i];
            edited[i].source_sha3[0] ^= 0xffu;
        }
        size_t assigned_edited[16];
        ASSERT_EQ(vcs_zcode_tu_plan_assign(edited, 16u, workers, 4u,
                                           assigned_edited),
                  VCS_ZCODE_TU_OK);
        for (size_t i = 0; i < 16u; i++)
            ASSERT_EQ(assigned_edited[i], assigned[i]);

        /* Reversing worker array order yields the exact same worker pubkeys. */
        struct vcs_zcode_tu_worker_v1 rev[4] = {
            workers[3], workers[2], workers[1], workers[0]
        };
        size_t assigned_rev[16];
        ASSERT_EQ(vcs_zcode_tu_plan_assign(acts, 16u, rev, 4u, assigned_rev),
                  VCS_ZCODE_TU_OK);
        for (size_t i = 0; i < 16u; i++)
            ASSERT(memcmp(workers[assigned[i]].noise_fingerprint,
                          rev[assigned_rev[i]].noise_fingerprint, 32u) == 0);
    } TEST_END
    return failures;
}

static int ztd_case_receipt_wire_and_commutative_proof(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: 224-byte receipt wire & commutative 2-worker build proof") {
        uint8_t s1[32], sec1[32], pub1[32], s2[32], sec2[32], pub2[32];
        ztd_fill32(s1, 0x51); ed25519_keypair(pub1, sec1, s1);
        ztd_fill32(s2, 0x52); ed25519_keypair(pub2, sec2, s2);
        const int64_t now = 1796200000;

        struct vcs_zcode_tu_action_v1 acts[2] = {
            ztd_make_action(0x10, 0x61, "core/a.c"),
            ztd_make_action(0x10, 0x62, "engine/b.c"),
        };
        struct vcs_zcode_tu_receipt_v1 r0_w1, r0_w2, r1_w1, r1_w2;
        ASSERT(ztd_sign_receipt(&acts[0], 0x81, 4096, now - 5, sec1, pub1, &r0_w1));
        ASSERT(ztd_sign_receipt(&acts[0], 0x81, 4096, now - 4, sec2, pub2, &r0_w2));
        ASSERT(ztd_sign_receipt(&acts[1], 0x82, 8192, now - 3, sec1, pub1, &r1_w1));
        ASSERT(ztd_sign_receipt(&acts[1], 0x82, 8192, now - 2, sec2, pub2, &r1_w2));

        /* Wire roundtrip + forged signature refusal. */
        uint8_t wire[VCS_ZCODE_TU_RECEIPT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_tu_receipt_serialize(&r0_w1, wire), VCS_ZCODE_TU_OK);
        struct vcs_zcode_tu_receipt_v1 parsed;
        ASSERT_EQ(vcs_zcode_tu_receipt_parse(wire, sizeof(wire), &parsed),
                  VCS_ZCODE_TU_OK);
        ASSERT_EQ(parsed.obj_bytes, 4096u);
        wire[sizeof(wire) - 1u] ^= 1u;
        ASSERT_EQ(vcs_zcode_tu_receipt_parse(wire, sizeof(wire), &parsed),
                  VCS_ZCODE_TU_BAD_SIGNATURE);

        uint8_t allowed[2][32];
        memcpy(allowed[0], pub1, 32u);
        memcpy(allowed[1], pub2, 32u);
        struct vcs_zcode_tu_assembly_policy_v1 pol = {
            .min_matching_workers = 2,
            .max_receipt_age_seconds = 600,
            .require_allowlist = true,
            .allowed_workers = allowed,
            .allowed_worker_count = 2,
        };

        /* Duplicate replay from worker 1 alone counts once -> INCOMPLETE. */
        struct vcs_zcode_tu_receipt_v1 dup[3] = { r0_w1, r0_w1, r1_w1 };
        struct vcs_zcode_tu_build_proof_v1 p_inc;
        ASSERT_EQ(vcs_zcode_tu_build_assemble(acts, 2u, dup, 3u, &pol, now,
                                              &p_inc),
                  VCS_ZCODE_TU_INCOMPLETE);
        ASSERT_EQ(p_inc.missing_actions, 2u);

        /* Two arrival orders + reversed action order give identical proof root! */
        struct vcs_zcode_tu_receipt_v1 ord1[4] = { r0_w1, r0_w2, r1_w1, r1_w2 };
        struct vcs_zcode_tu_receipt_v1 ord2[4] = { r1_w2, r0_w2, r1_w1, r0_w1 };
        struct vcs_zcode_tu_action_v1 acts_rev[2] = { acts[1], acts[0] };
        struct vcs_zcode_tu_build_proof_v1 p1, p2;
        ASSERT_EQ(vcs_zcode_tu_build_assemble(acts, 2u, ord1, 4u, &pol, now, &p1),
                  VCS_ZCODE_TU_OK);
        ASSERT_EQ(vcs_zcode_tu_build_assemble(acts_rev, 2u, ord2, 4u, &pol, now,
                                              &p2),
                  VCS_ZCODE_TU_OK);
        ASSERT_EQ(p1.satisfied_actions, 2u);
        ASSERT_EQ(p1.missing_actions, 0u);
        ASSERT(memcmp(p1.build_proof_root, p2.build_proof_root, 32u) == 0);
    } TEST_END
    return failures;
}

static int ztd_case_divergence_and_equivocation(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: cross-worker divergence and single-worker equivocation fail closed") {
        uint8_t s1[32], sec1[32], pub1[32], s2[32], sec2[32], pub2[32];
        ztd_fill32(s1, 0x71); ed25519_keypair(pub1, sec1, s1);
        ztd_fill32(s2, 0x72); ed25519_keypair(pub2, sec2, s2);
        const int64_t now = 1796200000;

        struct vcs_zcode_tu_action_v1 a = ztd_make_action(0x10, 0x91, "core/x.c");
        struct vcs_zcode_tu_receipt_v1 r_w1, r_w2_diff, r_w1_fork;
        ASSERT(ztd_sign_receipt(&a, 0xa1, 4096, now - 5, sec1, pub1, &r_w1));
        ASSERT(ztd_sign_receipt(&a, 0xa2, 4096, now - 4, sec2, pub2, &r_w2_diff));
        ASSERT(ztd_sign_receipt(&a, 0xa3, 4096, now - 3, sec1, pub1, &r_w1_fork));

        struct vcs_zcode_tu_assembly_policy_v1 pol = {
            .min_matching_workers = 1,
            .max_receipt_age_seconds = 600,
        };

        /* Two workers disagreeing on .o bytes -> VCS_ZCODE_TU_DIVERGENCE + witness! */
        struct vcs_zcode_tu_receipt_v1 div_in[2] = { r_w1, r_w2_diff };
        struct vcs_zcode_tu_build_proof_v1 p_div;
        ASSERT_EQ(vcs_zcode_tu_build_assemble(&a, 1u, div_in, 2u, &pol, now,
                                              &p_div),
                  VCS_ZCODE_TU_DIVERGENCE);
        ASSERT(memcmp(p_div.divergence.worker_a_pubkey, pub1, 32u) == 0);
        ASSERT(memcmp(p_div.divergence.worker_b_pubkey, pub2, 32u) == 0);
        ASSERT(memcmp(p_div.divergence.obj_a_sha3, p_div.divergence.obj_b_sha3,
                      32u) != 0);

        /* Same worker signing two distinct .o hashes -> WORKER_EQUIVOCATION! */
        struct vcs_zcode_tu_receipt_v1 eq_in[2] = { r_w1, r_w1_fork };
        struct vcs_zcode_tu_build_proof_v1 p_eq;
        ASSERT_EQ(vcs_zcode_tu_build_assemble(&a, 1u, eq_in, 2u, &pol, now,
                                              &p_eq),
                  VCS_ZCODE_TU_WORKER_EQUIVOCATION);
        ASSERT(memcmp(p_eq.divergence.worker_a_pubkey, pub1, 32u) == 0);
        ASSERT(memcmp(p_eq.divergence.worker_b_pubkey, pub1, 32u) == 0);
    } TEST_END
    return failures;
}

static int ztd_case_hardening_identity_3way_and_clear(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: small-order identity refused, 3-receipt equivocation, clear") {
        uint8_t seed_a[32], pub_a[32], sec_a[32];
        uint8_t seed_b[32], pub_b[32], sec_b[32];
        ztd_fill32(seed_a, 0x81u);
        ztd_fill32(seed_b, 0x82u);
        ed25519_keypair(pub_a, sec_a, seed_a);
        ed25519_keypair(pub_b, sec_b, seed_b);
        const int64_t now = 1796200000;

        struct vcs_zcode_tu_action_v1 a = ztd_make_action(0x71u, 0x31u,
                                                          "engine/src/hard.c");
        struct vcs_zcode_tu_receipt_v1 r_ax, r_bx, r_by;
        ASSERT(ztd_sign_receipt(&a, 0xA1u, 4096u, now - 5, sec_a, pub_a, &r_ax));
        ASSERT(ztd_sign_receipt(&a, 0xA1u, 4096u, now - 4, sec_b, pub_b, &r_bx));
        ASSERT(ztd_sign_receipt(&a, 0xB2u, 4096u, now - 3, sec_b, pub_b, &r_by));

        /* 1. Small-order Ed25519 identity pubkey (01 00..00) with R=01.., S=0
         * must be rejected by both single verify and batch assembly. */
        struct vcs_zcode_tu_receipt_v1 forged = r_ax;
        memset(forged.worker_pubkey, 0, 32u);
        forged.worker_pubkey[0] = 0x01u;
        memset(forged.signature, 0, 64u);
        forged.signature[0] = 0x01u;
        ASSERT_EQ(vcs_zcode_tu_receipt_verify(&forged), VCS_ZCODE_TU_BAD_INPUT);
        struct vcs_zcode_tu_assembly_policy_v1 open_pol = {
            .min_matching_workers = 1u,
            .max_receipt_age_seconds = 3600u,
            .require_allowlist = false,
        };
        struct vcs_zcode_tu_build_proof_v1 proof;
        ASSERT_EQ(vcs_zcode_tu_build_assemble(&a, 1u, &forged, 1u, &open_pol,
                                              now, &proof),
                  VCS_ZCODE_TU_BAD_INPUT);

        /* 2. Three-receipt equivocation [A:X, B:X, B:Y] must accuse B vs B
         * (never A vs B). */
        struct vcs_zcode_tu_receipt_v1 three[3] = { r_ax, r_bx, r_by };
        ASSERT_EQ(vcs_zcode_tu_build_assemble(&a, 1u, three, 3u, &open_pol,
                                              now, &proof),
                  VCS_ZCODE_TU_WORKER_EQUIVOCATION);
        ASSERT(memcmp(proof.divergence.worker_a_pubkey, pub_b, 32u) == 0);
        ASSERT(memcmp(proof.divergence.worker_b_pubkey, pub_b, 32u) == 0);

        /* 3. Failure paths clear outputs (no stale roots or partial assigns). */
        uint8_t root[32], zero32[32] = {0};
        memset(root, 0xEE, sizeof(root));
        struct vcs_zcode_tu_action_v1 bad_a = a;
        bad_a.schema_version = 99u;
        ASSERT_EQ(vcs_zcode_tu_action_root(&bad_a, root),
                  VCS_ZCODE_TU_BAD_ACTION);
        ASSERT(memcmp(root, zero32, 32u) == 0);

        memset(root, 0xEE, sizeof(root));
        ASSERT_EQ(vcs_zcode_tu_receipt_root(&forged, root),
                  VCS_ZCODE_TU_BAD_INPUT);
        ASSERT(memcmp(root, zero32, 32u) == 0);

        struct vcs_zcode_tu_action_v1 pair_a[2] = { a, bad_a };
        struct vcs_zcode_tu_worker_v1 w;
        memset(&w, 0, sizeof(w));
        memcpy(w.worker_pubkey, pub_a, 32u);
        ztd_fill32(w.noise_fingerprint, 0x55u);
        w.noise_established = true;
        w.rtt_us = 1000u;
        w.weight = 16u;
        size_t assigned[2] = { 77u, 88u };
        ASSERT_EQ(vcs_zcode_tu_plan_assign(pair_a, 2u, &w, 1u, assigned),
                  VCS_ZCODE_TU_BAD_ACTION);
        ASSERT_EQ(assigned[0], 0u);
        ASSERT_EQ(assigned[1], 0u);

        memset(&proof, 0xCC, sizeof(proof));
        ASSERT_EQ(vcs_zcode_tu_build_assemble(&a, 1u, NULL, 1u, &open_pol,
                                              now, &proof),
                  VCS_ZCODE_TU_BAD_INPUT);
        ASSERT(memcmp(proof.build_proof_root, zero32, 32u) == 0);
    } TEST_END
    return failures;
}

struct ztd_fleet {
    struct vcs_zcode_tu_action_v1 actions[6];
    struct vcs_zcode_tu_cost_v1 costs[6];
    struct vcs_zcode_tu_worker_v1 workers[3];
    struct vcs_zcode_tu_load_v1 loads[3];
    uint8_t keys[3][32], secrets[3][32];
    struct vcs_zcode_tu_assembly_policy_v1 policy;
    struct vcs_zcode_tu_batch_v1 batch;
    struct vcs_zcode_tu_plan_v1 plan;
};

static void ztd_fleet_init(struct ztd_fleet *f, size_t count)
{
    memset(f, 0, sizeof(*f));
    /* RFC 8032 section 7.1 vectors 1 and 2, as used by test_zid. */
    test_hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                      f->secrets[0], 32);
    test_hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                      f->keys[0], 32);
    test_hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                      f->secrets[1], 32);
    test_hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                      f->keys[1], 32);
    ztd_fill32(f->keys[2], 0x22u); /* placement only */
    const uint16_t weights[] = {32, 10, 1};
    const int64_t rtts[] = {100, 10100, 200000};
    for (size_t j = 0; j < 3u; j++) {
        struct vcs_zcode_tu_worker_v1 *w = &f->workers[j];
        memcpy(w->worker_pubkey, f->keys[j], 32u);
        ztd_fill32(w->noise_fingerprint, (uint8_t)(0x40u + j));
        w->noise_established = true;
        w->via_tor = j == 2u;
        w->rtt_us = rtts[j];
        w->weight = weights[j];
        f->loads[j] = (struct vcs_zcode_tu_load_v1){
            .healthy = true, .reachable = true, .available_ram_mib = 4096,
            .capacity = 8, .bytes_per_second = 1000000,
        };
    }
    for (size_t i = 0; i < count; i++) {
        char path[] = "unit0.c";
        path[4] = (char)('0' + i);
        f->actions[i] = ztd_make_action(1, (uint8_t)(i + 1u), path);
        f->costs[i].cpu_us = (uint32_t)(i + 1u) * 320000u;
        f->costs[i].required_ram_mib = 1024;
    }
    f->policy = (struct vcs_zcode_tu_assembly_policy_v1){
        .min_matching_workers = 1, .require_allowlist = true,
        .allowed_workers = f->keys, .allowed_worker_count = 3,
        .max_receipt_age_seconds = 60,
    };
    f->batch = (struct vcs_zcode_tu_batch_v1){
        .actions = f->actions, .costs = f->costs, .action_count = count,
        .workers = f->workers, .loads = f->loads, .worker_count = 3,
        .policy = &f->policy,
    };
}

/* Independent serial-queue simulation. All six CPU costs divide exactly
 * by each worker weight, and these TUs have no payload transfer cost. */
static uint64_t ztd_makespan(const struct ztd_fleet *f, const size_t *indices)
{
    uint64_t finish[3] = {0};
    uint64_t longest = 0;
    for (size_t i = 0; i < f->batch.action_count; i++) {
        size_t j = indices[i];
        finish[j] += f->costs[i].cpu_us / f->workers[j].weight +
                     (uint64_t)f->workers[j].rtt_us;
        if (finish[j] > longest)
            longest = finish[j];
    }
    return longest;
}

static int ztd_case_makespan(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: longest first and predicted finish beat HRW and round robin") {
        struct ztd_fleet f;
        ztd_fleet_init(&f, 6u);
        size_t hrw[6], predicted[6], round_robin[] = {0, 1, 2, 0, 1, 2};
        ASSERT_EQ(vcs_zcode_tu_plan_assign(f.actions, 6u, f.workers, 3u, hrw),
                  VCS_ZCODE_TU_OK);
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.order_count, 6u);
        for (size_t i = 0; i < 6u; i++) {
            ASSERT_EQ(f.plan.order[i], 5u - i);
            predicted[i] = f.plan.placements[i].ranked[0];
            ASSERT(predicted[i] < 2u);
        }
        uint64_t span = ztd_makespan(&f, predicted);
        ASSERT_EQ(span, 170500u);
        ASSERT_EQ(f.plan.placements[0].predicted_completion_us, span);
        ASSERT_EQ(ztd_makespan(&f, hrw), 210600u);
        ASSERT_EQ(ztd_makespan(&f, round_robin), 3280000u);
        ASSERT(span < ztd_makespan(&f, hrw));
        ASSERT(span < ztd_makespan(&f, round_robin));
    } TEST_END
    return failures;
}

static int ztd_case_locality(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: warm input saves transfer, result and RTT still charged") {
        struct ztd_fleet f;
        ztd_fleet_init(&f, 1u);
        f.workers[0].weight = 11;
        f.costs[0].input_bytes = 100000;
        f.costs[0].result_bytes = 2000;
        f.costs[0].warm_workers = 2u;
        f.loads[1].queue_delay_us = 500;
        f.loads[1].bytes_per_second = 500000;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.placements[0].ranked[0], 1u);
        ASSERT_EQ(f.plan.placements[0].predicted_completion_us, 46600u);
        memset(&f.plan, 0, sizeof(f.plan));
        f.costs[0].warm_workers = 0;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.placements[0].ranked[0], 0u);
        ASSERT_EQ(f.plan.placements[0].predicted_completion_us, 131191u);
    } TEST_END
    return failures;
}

static int ztd_case_backoff(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: refuse unsafe, overloaded, unreachable and unauthorized peers") {
        struct ztd_fleet f;
        ztd_fleet_init(&f, 1u);
        f.loads[0].thermally_throttled = true;
        f.loads[1].available_ram_mib = 1023;
        f.loads[2].in_flight = f.loads[2].capacity;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_INCOMPLETE);
        ASSERT_EQ(f.plan.order_count, 0u);
        f.loads[0].thermally_throttled = false;
        f.workers[0].noise_established = false;
        f.loads[1].available_ram_mib = 1024;
        f.loads[1].reachable = false;
        f.loads[2].in_flight = 0;
        f.policy.allowed_worker_count = 2;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 101, &f.plan), VCS_ZCODE_TU_INCOMPLETE);
        f.policy.allowed_worker_count = 3;
        f.loads[1].reachable = true;
        f.loads[1].queue_delay_us = 477900; /* tie Tor at 520000 us */
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 102, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.placements[0].ranked_count, 2u);
        ASSERT_EQ(f.plan.placements[0].ranked[0], 1u);
        ASSERT_EQ(f.plan.placements[0].predicted_completion_us, 520000u);
        f.loads[1].reachable = false;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 103, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.placements[0].ranked[0], 2u);
    } TEST_END
    return failures;
}

static int ztd_case_refresh(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: refresh filters backups and retires RAM-starved primary") {
        struct ztd_fleet f;
        ztd_fleet_init(&f, 1u);
        struct vcs_zcode_tu_placement_v1 *p = &f.plan.placements[0];
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(p->ranked_count, 3u);
        ASSERT_EQ(p->ranked[0], 0u);
        f.loads[1].reachable = false;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 101, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.order_count, 0u);
        ASSERT_EQ(p->ranked_count, 2u);
        ASSERT_EQ(p->ranked[1], 2u);
        f.loads[0].available_ram_mib = 1023;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 102, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.order_count, 1u);
        ASSERT_EQ(p->ranked_count, 1u);
        ASSERT_EQ(p->ranked[0], 2u);
        f.loads[2].in_flight = f.loads[2].capacity;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 103, &f.plan), VCS_ZCODE_TU_INCOMPLETE);
        ASSERT_EQ(p->ranked_count, 0u);
    } TEST_END
    return failures;
}

static int ztd_case_transport(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: fast Tor beats queued direct, direct wins equal finish") {
        struct ztd_fleet f;
        ztd_fleet_init(&f, 1u);
        f.loads[0].queue_delay_us = 2000000;
        f.loads[1].queue_delay_us = 1000000;
        struct vcs_zcode_tu_placement_v1 *p = &f.plan.placements[0];
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(p->ranked[0], 2u);
        ASSERT_EQ(p->predicted_completion_us, 520000u);
        memset(&f.plan, 0, sizeof(f.plan));
        f.loads[1].queue_delay_us = 477900;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 101, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(p->ranked[0], 1u);
        ASSERT_EQ(p->predicted_completion_us, 520000u);
    } TEST_END
    return failures;
}

static int ztd_case_retired(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: retired observations fence conflicting replacements") {
        const struct {
            int64_t compiled, max_age;
            bool revoked;
        } cases[] = {
            {101, 60, false}, {103, 60, false},
            {101, 1, false}, {101, 60, true},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct ztd_fleet f;
            ztd_fleet_init(&f, 1u);
            struct vcs_zcode_tu_receipt_v1 old, next;
            struct vcs_zcode_tu_divergence_v1 w;
            struct vcs_zcode_tu_placement_v1 *p = &f.plan.placements[0];
            /* Neither an outsider nor a ranked backup has been assigned this TU. */
            ASSERT(ztd_sign_receipt(f.actions, 4, 66, 101, f.secrets[1], f.keys[1], &next));
            f.batch.worker_count = 1;
            f.policy.allowed_worker_count = 1;
            ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_OK);
            ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 101, &f.plan, 0, &next, &w),
                      VCS_ZCODE_TU_UNAUTHORIZED_WORKER);
            ASSERT(!p->observed.schema_version && !p->observed_workers && !p->conflict);
            ztd_fleet_init(&f, 1u);
            ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_OK);
            f.policy.allowed_worker_count = 1;
            ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 101, &f.plan, 0, &next, &w),
                      VCS_ZCODE_TU_UNAUTHORIZED_WORKER);
            ASSERT(!p->observed.schema_version && !p->observed_workers && !p->conflict);
            f.policy.allowed_worker_count = 3;
            f.loads[0].reachable = false;
            ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 102, &f.plan), VCS_ZCODE_TU_OK);
            ASSERT_EQ(p->ranked[0], 1u);
            f.policy.max_receipt_age_seconds = cases[i].max_age;
            if (cases[i].revoked) {
                f.policy.allowed_workers = &f.keys[1];
                f.policy.allowed_worker_count = 2;
            }
            ASSERT(ztd_sign_receipt(f.actions, 2, 64, cases[i].compiled,
                                    f.secrets[0], f.keys[0], &old));
            ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &old, &w),
                      cases[i].revoked ? VCS_ZCODE_TU_UNAUTHORIZED_WORKER
                                       : VCS_ZCODE_TU_STALE_RECEIPT);
            ASSERT_EQ(p->observed_workers, 1u);
            ASSERT(!p->complete);
            ASSERT(ztd_sign_receipt(f.actions, 3, 65, 104, f.secrets[1], f.keys[1], &next));
            ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 104, &f.plan, 0, &next, &w),
                      VCS_ZCODE_TU_DIVERGENCE);
            ASSERT(!memcmp(w.tu_action_root, p->action_root, 32u));
            ASSERT(!memcmp(w.worker_a_pubkey, f.keys[0], 32u));
            ASSERT(!memcmp(w.worker_b_pubkey, f.keys[1], 32u));
            ASSERT(!memcmp(w.obj_a_sha3, old.obj_sha3, 32u));
            ASSERT(!memcmp(w.obj_b_sha3, next.obj_sha3, 32u));
            ASSERT_EQ(w.obj_a_bytes, 64u);
            ASSERT_EQ(w.obj_b_bytes, 65u);
            ASSERT(ztd_sign_receipt(f.actions, 2, 64, 105, f.secrets[1], f.keys[1], &next));
            ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 105, &f.plan, 0, &next, &w),
                      VCS_ZCODE_TU_DIVERGENCE);
            ASSERT(!p->complete);
        }
    } TEST_END
    return failures;
}

static int ztd_case_recovery(void)
{
    int failures = 0;
    TEST_CASE("zcode_tu_dag: partition retries only interrupted TU and fences retired signer") {
        struct ztd_fleet f;
        ztd_fleet_init(&f, 2u);
        struct vcs_zcode_tu_receipt_v1 done, late, backup;
        struct vcs_zcode_tu_divergence_v1 witness;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 100, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.placements[0].ranked[0], 0u);
        ASSERT_EQ(f.plan.placements[0].ranked[1], 1u);
        ASSERT(ztd_sign_receipt(&f.actions[1], 1, 64, 101, f.secrets[0], f.keys[0], &done));
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 101, &f.plan, 1, &done, &witness),
                  VCS_ZCODE_TU_OK);
        f.loads[0].reachable = false;
        ASSERT_EQ(vcs_zcode_tu_dispatch(&f.batch, 102, &f.plan), VCS_ZCODE_TU_OK);
        ASSERT_EQ(f.plan.order_count, 1u);
        ASSERT_EQ(f.plan.order[0], 0u);
        ASSERT_EQ(f.plan.placements[0].ranked[0], 1u);
        struct vcs_zcode_tu_placement_v1 before_receipts = f.plan.placements[0];
        f.loads[0].reachable = true;
        ASSERT(ztd_sign_receipt(&f.actions[0], 2, 64, 103, f.secrets[0], f.keys[0], &late));
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &late, &witness),
                  VCS_ZCODE_TU_STALE_RECEIPT);
        ASSERT(ztd_sign_receipt(&f.actions[0], 2, 64, 101, f.secrets[1], f.keys[1], &backup));
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &backup, &witness),
                  VCS_ZCODE_TU_STALE_RECEIPT);
        ASSERT(ztd_sign_receipt(&f.actions[0], 2, 64, 103, f.secrets[1], f.keys[1], &backup));
        f.policy.allowed_worker_count = 1;
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &backup, &witness),
                  VCS_ZCODE_TU_UNAUTHORIZED_WORKER);
        f.policy.allowed_worker_count = 3;
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &backup, &witness),
                  VCS_ZCODE_TU_OK);
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &backup, &witness),
                  VCS_ZCODE_TU_STALE_RECEIPT);
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &late, &witness),
                  VCS_ZCODE_TU_STALE_RECEIPT);
        ASSERT(ztd_sign_receipt(&f.actions[0], 3, 64, 103, f.secrets[1], f.keys[1], &backup));
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &backup, &witness),
                  VCS_ZCODE_TU_WORKER_EQUIVOCATION);
        ASSERT(!memcmp(witness.worker_a_pubkey, f.keys[1], 32u));
        ASSERT(ztd_sign_receipt(&f.actions[0], 3, 64, 103, f.secrets[0], f.keys[0], &late));
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &late, &witness),
                  VCS_ZCODE_TU_WORKER_EQUIVOCATION);
        ASSERT(!memcmp(witness.worker_a_pubkey, f.keys[0], 32u));

        /* Independent ordering: replacement accepted before the retired
         * signer's first receipt, compiled before reassignment. */
        f.plan.placements[0] = before_receipts;
        ASSERT(ztd_sign_receipt(&f.actions[0], 2, 64, 103, f.secrets[1], f.keys[1], &backup));
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &backup, &witness),
                  VCS_ZCODE_TU_OK);
        ASSERT(ztd_sign_receipt(&f.actions[0], 3, 64, 101, f.secrets[0], f.keys[0], &late));
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &late, &witness),
                  VCS_ZCODE_TU_DIVERGENCE);
        struct vcs_zcode_tu_receipt_v1 accepted[] = {
            f.plan.placements[0].accepted, f.plan.placements[1].accepted,
        };
        struct vcs_zcode_tu_build_proof_v1 proof;
        ASSERT_EQ(vcs_zcode_tu_build_assemble(f.actions, 2u, accepted, 2u,
                  &f.policy, 103, &proof), VCS_ZCODE_TU_OK);
        ASSERT_EQ(proof.verified_receipts, 2u);
        /* Full revocation still permits evidence from a retired signer. */
        f.plan.placements[0] = before_receipts;
        f.policy.allowed_worker_count = 0;
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &backup, &witness),
                  VCS_ZCODE_TU_UNAUTHORIZED_WORKER);
        f.policy.allowed_workers = NULL;
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &late, &witness),
                  VCS_ZCODE_TU_DIVERGENCE);
        ASSERT(!memcmp(witness.worker_b_pubkey, f.keys[0], 32u));
        ASSERT(!f.plan.placements[0].complete);
        f.plan.placements[0] = before_receipts;
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &late, &witness),
                  VCS_ZCODE_TU_UNAUTHORIZED_WORKER);
        ASSERT(ztd_sign_receipt(&f.actions[0], 2, 64, 101, f.secrets[0], f.keys[0], &late));
        ASSERT_EQ(vcs_zcode_tu_accept(&f.batch, 103, &f.plan, 0, &late, &witness),
                  VCS_ZCODE_TU_WORKER_EQUIVOCATION);
        ASSERT(!f.plan.placements[0].complete);
    } TEST_END
    return failures;
}

int test_zcode_tu_dag_cases(void)
{
    int failures = 0;
    failures += ztd_case_encrypted_sticky_hrw();
    failures += ztd_case_receipt_wire_and_commutative_proof();
    failures += ztd_case_divergence_and_equivocation();
    failures += ztd_case_hardening_identity_3way_and_clear();
    failures += ztd_case_makespan();
    failures += ztd_case_locality();
    failures += ztd_case_backoff();
    failures += ztd_case_refresh();
    failures += ztd_case_transport();
    failures += ztd_case_retired();
    failures += ztd_case_recovery();
    return failures;
}
