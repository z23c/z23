/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the ZC23 continuity policy codec, the unique
 * continuity-event key derivation and the SLH-DSA-SHAKE-192s signed
 * continuity policy fail closed on every non-canonical input. */
#include "test/test_core.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "crypto/ed25519.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_continuity_policy.h"
#include "vcs/zcode_creation_attribution.h"
#include "vcs/zcode_dev.h"
#include "vcs/zcode_score_receipt.h"

#include <string.h>

static void continuity_fill(uint8_t out[32], uint8_t value)
{
    memset(out, value, 32);
}

static void continuity_policy_fixture(
    struct vcs_zcode_continuity_policy_v1 *policy,
    const uint8_t patron_pubkey[32])
{
    memset(policy, 0, sizeof(*policy));
    policy->schema_version = VCS_ZCODE_CONTINUITY_POLICY_VERSION;
    policy->event_mask = VCS_ZCODE_CONTINUITY_ALLOWED_EVENT_MASK;
    policy->flags = VCS_ZCODE_CONTINUITY_NO_AUTHORITY |
                    VCS_ZCODE_CONTINUITY_SIMULATION_ONLY;
    continuity_fill(policy->network_genesis_root, 91);
    continuity_fill(policy->zc23_token_or_simulation_root, 92);
    continuity_fill(policy->patron_contributor_binding_root, 93);
    memcpy(policy->patron_zid_pubkey, patron_pubkey, 32);
    continuity_fill(policy->package_root, 95);
    continuity_fill(policy->current_release_root, 96);
    continuity_fill(policy->from_capsule_root, 97);
    continuity_fill(policy->to_capsule_root, 98);
    continuity_fill(policy->proof_policy_root, 99);
    policy->maximum_cycles = 3;
    policy->per_cycle_cap_atoms = UINT64_C(100000000);
    policy->total_cap_atoms = UINT64_C(300000000);
    policy->created_unix = 1000;
    policy->expires_unix = 700000;
    policy->sequence = 1;
}

/* Attribution bound to the policy: challenge timing is exact, lineage is the
 * policy root, and package/release/proof-policy roots mirror the policy. */
static void continuity_attribution_fixture(
    struct vcs_zcode_creation_attribution_v1 *a,
    const struct vcs_zcode_continuity_policy_v1 *policy,
    const uint8_t policy_root[32], uint16_t category)
{
    memset(a, 0, sizeof(*a));
    a->schema_version = VCS_ZCODE_CREATION_ATTRIBUTION_VERSION;
    a->category = category;
    a->lineage_kind = VCS_ZCODE_CREATION_LINEAGE_CONTINUITY_POLICY;
    a->epoch = 7;
    a->award_atoms = UINT64_C(100000000);
    a->challenge_opening_height = 100;
    continuity_fill(a->challenge_opening_hash, 1);
    a->challenge_opening_mtp = 1000;
    a->challenge_maturity_height = 8164;
    a->challenge_maturity_mtp = 605800;
    a->created_unix = 605801;
    memcpy(a->network_genesis_root, policy->network_genesis_root, 32);
    memcpy(a->zc23_policy_root, policy->zc23_token_or_simulation_root, 32);
    continuity_fill(a->contributor_binding_root, 4);
    continuity_fill(a->task_root, 5);
    continuity_fill(a->candidate_root, 6);
    memcpy(a->proof_policy_root, policy->proof_policy_root, 32);
    continuity_fill(a->proof_set_root, 8);
    continuity_fill(a->proven_lane_root, 9);
    continuity_fill(a->score_receipt_root, 10);
    memcpy(a->package_root, policy->package_root, 32);
    memcpy(a->release_root, policy->current_release_root, 32);
    continuity_fill(a->license_evidence_root, 13);
    memcpy(a->lineage_root, policy_root, 32);
}

static bool continuity_score_fixture(
    struct vcs_zcode_score_receipt_v1 *score,
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    enum vcs_zcode_score_unit unit, uint8_t evidence_fill)
{
    memset(score, 0, sizeof(*score));
    score->schema_version = VCS_ZCODE_SCORE_VERSION;
    score->awarded_mask = (uint8_t)(UINT8_C(1) << unit);
    score->score = 1;
    memcpy(score->task_root, attribution->task_root, 32);
    memcpy(score->candidate_root, attribution->candidate_root, 32);
    memcpy(score->proof_policy_root, attribution->proof_policy_root, 32);
    memcpy(score->proof_set_root, attribution->proof_set_root, 32);
    memcpy(score->proven_lane_root, attribution->proven_lane_root, 32);
    memcpy(score->package_root, attribution->package_root, 32);
    memcpy(score->release_root, attribution->release_root, 32);
    continuity_fill(score->recipe_root, 51);
    continuity_fill(score->dependency_lock_root, 52);
    continuity_fill(score->api_capsule_root, 53);
    continuity_fill(score->evidence_roots[unit], evidence_fill);
    uint8_t seed[32], secret[32], pubkey[32];
    memset(seed, 0x61, sizeof(seed));
    zcl_ed25519_keypair(pubkey, secret, seed);
    memcpy(score->lane_signer, pubkey, 32);
    return vcs_zcode_score_receipt_seal(score, secret, pubkey) ==
           VCS_ZCODE_SCORE_OK;
}

static int continuity_policy_codec_test(void)
{
    int failures = 0;
    TEST("ZC23 continuity policy: canonical wire round-trip and rejection") {
        uint8_t seed[32], secret[32], pubkey[32];
        memset(seed, 64, sizeof(seed));
        zcl_ed25519_keypair(pubkey, secret, seed);
        struct vcs_zcode_continuity_policy_v1 policy, parsed, zero;
        memset(&zero, 0, sizeof(zero));
        continuity_policy_fixture(&policy, pubkey);
        ASSERT_EQ(vcs_zcode_continuity_policy_seal(&policy, secret, pubkey),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT_EQ(vcs_zcode_continuity_policy_verify(&policy, 999),
                  VCS_ZCODE_CONTINUITY_TIME);
        ASSERT_EQ(vcs_zcode_continuity_policy_verify(&policy, 1000),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT_EQ(vcs_zcode_continuity_policy_verify(&policy, 699999),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT_EQ(vcs_zcode_continuity_policy_verify(&policy, 700000),
                  VCS_ZCODE_CONTINUITY_TIME);

        uint8_t wire[VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES];
        uint8_t second[VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_continuity_policy_serialize(&policy, wire),
                  VCS_ZCODE_CONTINUITY_OK);
        static const uint8_t prefix_kat[24] = {
            'Z','C','C','O','N','T','\r','\n',
            0x01, 0x00, 0x1f, 0x00, 0x03, 0x00, 0x00, 0x00,
            91, 91, 91, 91, 91, 91, 91, 91,
        };
        ASSERT(memcmp(wire, prefix_kat, sizeof(prefix_kat)) == 0);
        ASSERT_EQ(vcs_zcode_continuity_policy_parse(wire, sizeof(wire),
                                                    &parsed),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT_EQ(vcs_zcode_continuity_policy_serialize(&parsed, second),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(wire, second, sizeof(wire)) == 0);
        uint8_t root_a[32], root_b[32];
        ASSERT_EQ(vcs_zcode_continuity_policy_root(&policy, root_a),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT_EQ(vcs_zcode_continuity_policy_root(&parsed, root_b),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(root_a, root_b, 32) == 0);

        for (size_t cut = 0; cut < sizeof(wire); cut++) {
            ASSERT_EQ(vcs_zcode_continuity_policy_parse(wire, cut, &parsed),
                      VCS_ZCODE_CONTINUITY_WIRE_SIZE);
            ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        }
        uint8_t malformed[VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES + 1];
        memcpy(malformed, wire, sizeof(wire));
        malformed[sizeof(wire)] = 0;
        ASSERT_EQ(vcs_zcode_continuity_policy_parse(
                      malformed, sizeof(malformed), &parsed),
                  VCS_ZCODE_CONTINUITY_WIRE_SIZE);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        malformed[0] ^= 1;
        ASSERT_EQ(vcs_zcode_continuity_policy_parse(
                      malformed, sizeof(wire), &parsed),
                  VCS_ZCODE_CONTINUITY_MAGIC);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        memcpy(malformed, wire, sizeof(wire));
        malformed[8] = 2; /* unknown schema version */
        ASSERT_EQ(vcs_zcode_continuity_policy_parse(
                      malformed, sizeof(wire), &parsed),
                  VCS_ZCODE_CONTINUITY_VERSION);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        memcpy(malformed, wire, sizeof(wire));
        malformed[13] = 1; /* reserved byte must stay zero */
        ASSERT_EQ(vcs_zcode_continuity_policy_parse(
                      malformed, sizeof(wire), &parsed),
                  VCS_ZCODE_CONTINUITY_FLAGS);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        memcpy(malformed, wire, sizeof(wire));
        malformed[sizeof(wire) - 1] ^= 1;
        ASSERT_EQ(vcs_zcode_continuity_policy_parse(
                      malformed, sizeof(wire), &parsed),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT_EQ(vcs_zcode_continuity_policy_verify(&parsed, 1500),
                  VCS_ZCODE_CONTINUITY_SIGNATURE);

        /* Field validation: closed event mask, simulation flags, roots,
         * transition, caps, time order, and sequence all fail closed. */
        continuity_policy_fixture(&policy, pubkey);
        policy.event_mask = 0;
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_EVENT_MASK);
        continuity_policy_fixture(&policy, pubkey);
        policy.event_mask |= UINT16_C(0x8000);
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_EVENT_MASK);
        continuity_policy_fixture(&policy, pubkey);
        policy.flags &= (uint8_t)~VCS_ZCODE_CONTINUITY_NO_AUTHORITY;
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_FLAGS);
        continuity_policy_fixture(&policy, pubkey);
        memset(policy.package_root, 0, 32);
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_ROOT);
        continuity_policy_fixture(&policy, pubkey);
        memcpy(policy.to_capsule_root, policy.from_capsule_root, 32);
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_TRANSITION);
        continuity_policy_fixture(&policy, pubkey);
        policy.total_cap_atoms = policy.per_cycle_cap_atoms - 1;
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_CAP);
        continuity_policy_fixture(&policy, pubkey);
        policy.maximum_cycles = 0;
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_CAP);
        continuity_policy_fixture(&policy, pubkey);
        policy.expires_unix = policy.created_unix;
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_TIME);
        continuity_policy_fixture(&policy, pubkey);
        policy.sequence = 0;
        ASSERT_EQ(vcs_zcode_continuity_policy_validate(&policy),
                  VCS_ZCODE_CONTINUITY_SEQUENCE);
        PASS();
    } _test_next:;
    return failures;
}

static int continuity_verify_cas_test(void)
{
    int failures = 0;
    TEST("ZC23 continuity policy: CAS authority fails closed without evidence") {
        uint8_t seed[32], secret[32], pubkey[32];
        memset(seed, 64, sizeof(seed));
        zcl_ed25519_keypair(pubkey, secret, seed);
        struct vcs_zcode_continuity_policy_v1 policy;
        continuity_policy_fixture(&policy, pubkey);
        ASSERT_EQ(vcs_zcode_continuity_policy_seal(&policy, secret, pubkey),
                  VCS_ZCODE_CONTINUITY_OK);

        char workspace[256];
        test_make_tmpdir(workspace, sizeof(workspace),
                         "zcode_continuity", "empty");
        ASSERT(vcs_object_store_init(workspace));
        ASSERT_EQ(vcs_zcode_continuity_policy_verify_cas(&policy, NULL),
                  VCS_ZCODE_CONTINUITY_TIME);
        struct vcs_zcode_patronage_validation_context context = {
            .workspace = NULL,
            .expected_network_genesis_root = policy.network_genesis_root,
            .now_unix = 1500,
        };
        ASSERT_EQ(vcs_zcode_continuity_policy_verify_cas(&policy, &context),
                  VCS_ZCODE_CONTINUITY_CONTEXT);
        uint8_t other_network[32];
        continuity_fill(other_network, 0xc2);
        context.workspace = workspace;
        context.expected_network_genesis_root = other_network;
        ASSERT_EQ(vcs_zcode_continuity_policy_verify_cas(&policy, &context),
                  VCS_ZCODE_CONTINUITY_NETWORK);
        context.expected_network_genesis_root = policy.network_genesis_root;
        ASSERT_EQ(vcs_zcode_continuity_policy_verify_cas(&policy, &context),
                  VCS_ZCODE_CONTINUITY_CONTRIBUTOR);
        test_rm_rf(workspace);
        PASS();
    } _test_next:;
    return failures;
}

static int continuity_event_key_test(void)
{
    int failures = 0;
    TEST("ZC23 continuity event: unique key derivation fails closed") {
        uint8_t seed[32], secret[32], pubkey[32];
        memset(seed, 64, sizeof(seed));
        zcl_ed25519_keypair(pubkey, secret, seed);
        struct vcs_zcode_continuity_policy_v1 policy;
        continuity_policy_fixture(&policy, pubkey);
        ASSERT_EQ(vcs_zcode_continuity_policy_seal(&policy, secret, pubkey),
                  VCS_ZCODE_CONTINUITY_OK);
        uint8_t policy_root[32];
        ASSERT_EQ(vcs_zcode_continuity_policy_root(&policy, policy_root),
                  VCS_ZCODE_CONTINUITY_OK);

        struct vcs_zcode_creation_attribution_v1 attribution;
        continuity_attribution_fixture(&attribution, &policy, policy_root,
                                       VCS_ZCODE_CREATION_SECURITY_FIX);
        ASSERT_EQ(vcs_zcode_creation_attribution_validate(&attribution),
                  VCS_ZCODE_CREATION_OK);
        struct vcs_zcode_task_v1 task;
        memset(&task, 0, sizeof(task));
        memcpy(task.proof_policy_root, policy.proof_policy_root, 32);
        memcpy(task.toolchain_capsule_root, policy.to_capsule_root, 32);
        struct vcs_zcode_score_receipt_v1 score;
        ASSERT(continuity_score_fixture(
                   &score, &attribution,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 54));

        uint8_t key_a[32], key_b[32];
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task, &score, key_a),
                  VCS_ZCODE_CONTINUITY_OK);
        uint8_t zero_root[32] = {0};
        ASSERT(memcmp(key_a, zero_root, 32) != 0);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, key_b, 32) == 0);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      NULL, &policy, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_NULL);
        ASSERT(memcmp(key_b, zero_root, 32) == 0);

        /* Every authority mismatch has its own typed rejection. */
        struct vcs_zcode_creation_attribution_v1 mutated = attribution;
        mutated.category = VCS_ZCODE_CREATION_PUBLIC_SOURCE;
        mutated.lineage_kind = VCS_ZCODE_CREATION_LINEAGE_NONE;
        memset(mutated.lineage_root, 0, 32);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &mutated, &policy, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_EVENT_MASK);
        mutated = attribution;
        continuity_fill(mutated.lineage_root, 77);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &mutated, &policy, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_ROOT);
        mutated = attribution;
        continuity_fill(mutated.package_root, 78);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &mutated, &policy, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_PACKAGE);
        mutated = attribution;
        mutated.award_atoms = UINT64_C(200000000); /* above per-cycle cap */
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &mutated, &policy, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_CAP);

        struct vcs_zcode_continuity_policy_v1 policy_mutated = policy;
        policy_mutated.expires_unix = 2000; /* expired at attribution time */
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy_mutated, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_SIGNATURE);
        /* The two defect-fix classes share the born-red mask bit: clearing
         * only the security bit leaves the class open; clearing the born-red
         * bit closes it. */
        policy_mutated = policy;
        policy_mutated.event_mask &=
            (uint16_t)~VCS_ZCODE_CONTINUITY_SECURITY_FIX;
        ASSERT_EQ(vcs_zcode_continuity_policy_seal(
                      &policy_mutated, secret, pubkey),
                  VCS_ZCODE_CONTINUITY_OK);
        uint8_t mutated_root[32];
        ASSERT_EQ(vcs_zcode_continuity_policy_root(
                      &policy_mutated, mutated_root),
                  VCS_ZCODE_CONTINUITY_OK);
        mutated = attribution;
        memcpy(mutated.lineage_root, mutated_root, 32);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &mutated, &policy_mutated, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_OK);
        policy_mutated = policy;
        policy_mutated.event_mask &=
            (uint16_t)~VCS_ZCODE_CONTINUITY_BORN_RED_FIX;
        ASSERT_EQ(vcs_zcode_continuity_policy_seal(
                      &policy_mutated, secret, pubkey),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT_EQ(vcs_zcode_continuity_policy_root(
                      &policy_mutated, mutated_root),
                  VCS_ZCODE_CONTINUITY_OK);
        mutated = attribution;
        memcpy(mutated.lineage_root, mutated_root, 32);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &mutated, &policy_mutated, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_EVENT_MASK);

        struct vcs_zcode_task_v1 task_mutated = task;
        continuity_fill(task_mutated.proof_policy_root, 79);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task_mutated, &score, key_b),
                  VCS_ZCODE_CONTINUITY_PROOF_POLICY);
        task_mutated = task;
        continuity_fill(task_mutated.toolchain_capsule_root, 80);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task_mutated, &score, key_b),
                  VCS_ZCODE_CONTINUITY_TRANSITION);

        struct vcs_zcode_score_receipt_v1 score_mutated;
        ASSERT(continuity_score_fixture(
                   &score_mutated, &attribution,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 54));
        score_mutated.awarded_mask = 0;
        score_mutated.score = 0;
        uint8_t lane_seed[32], lane_secret[32], lane_pubkey[32];
        memset(lane_seed, 0x61, sizeof(lane_seed));
        zcl_ed25519_keypair(lane_pubkey, lane_secret, lane_seed);
        ASSERT_EQ(vcs_zcode_score_receipt_seal(
                      &score_mutated, lane_secret, lane_pubkey),
                  VCS_ZCODE_SCORE_OK);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task, &score_mutated, key_b),
                  VCS_ZCODE_CONTINUITY_CAS);
        ASSERT(continuity_score_fixture(
                   &score_mutated, &attribution,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 54));
        score_mutated.signature[63] ^= 1;
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task, &score_mutated, key_b),
                  VCS_ZCODE_CONTINUITY_CAS);
        ASSERT(continuity_score_fixture(
                   &score_mutated, &attribution,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 54));
        continuity_fill(score_mutated.task_root, 81);
        ASSERT_EQ(vcs_zcode_score_receipt_seal(
                      &score_mutated, lane_secret, lane_pubkey),
                  VCS_ZCODE_SCORE_OK);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task, &score_mutated, key_b),
                  VCS_ZCODE_CONTINUITY_CAS);

        /* Score receipts structurally cannot award independent reproduction,
         * so that event class fails closed even when the policy allows it. */
        struct vcs_zcode_creation_attribution_v1 reproduction = attribution;
        reproduction.category = VCS_ZCODE_CREATION_INDEPENDENT_REPRODUCTION;
        struct vcs_zcode_score_receipt_v1 reproduction_score;
        ASSERT(continuity_score_fixture(
                   &reproduction_score, &reproduction,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 55));
        reproduction_score.awarded_mask =
            (uint8_t)(UINT8_C(1) << VCS_ZCODE_SCORE_INDEPENDENT_REPRODUCTION);
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &reproduction, &policy, &task, &reproduction_score,
                      key_b),
                  VCS_ZCODE_CONTINUITY_CAS);

        /* Uniqueness: distinct subjects give distinct keys; the two
         * defect-fix classes deliberately share one key space; a different
         * event class gives a different key. */
        struct vcs_zcode_score_receipt_v1 other_evidence;
        ASSERT(continuity_score_fixture(
                   &other_evidence, &attribution,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 90));
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task, &other_evidence, key_b),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, key_b, 32) != 0);
        struct vcs_zcode_creation_attribution_v1 born_red = attribution;
        born_red.category = VCS_ZCODE_CREATION_BORN_RED_FIX;
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &born_red, &policy, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, key_b, 32) == 0);
        struct vcs_zcode_creation_attribution_v1 compatibility = attribution;
        compatibility.category = VCS_ZCODE_CREATION_COMPATIBILITY;
        struct vcs_zcode_score_receipt_v1 compatibility_score;
        ASSERT(continuity_score_fixture(
                   &compatibility_score, &compatibility,
                   VCS_ZCODE_SCORE_COMPATIBILITY_MAINTENANCE, 56));
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &compatibility, &policy, &task, &compatibility_score,
                      key_b),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, key_b, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int continuity_creation_event_key_test(void)
{
    int failures = 0;
    TEST("ZC23 creation event key: policy-free derivation fails closed") {
        uint8_t seed[32], secret[32], pubkey[32];
        memset(seed, 64, sizeof(seed));
        zcl_ed25519_keypair(pubkey, secret, seed);
        struct vcs_zcode_continuity_policy_v1 policy;
        continuity_policy_fixture(&policy, pubkey);
        ASSERT_EQ(vcs_zcode_continuity_policy_seal(&policy, secret, pubkey),
                  VCS_ZCODE_CONTINUITY_OK);
        uint8_t policy_root[32];
        ASSERT_EQ(vcs_zcode_continuity_policy_root(&policy, policy_root),
                  VCS_ZCODE_CONTINUITY_OK);

        struct vcs_zcode_creation_attribution_v1 attribution;
        continuity_attribution_fixture(&attribution, &policy, policy_root,
                                       VCS_ZCODE_CREATION_SECURITY_FIX);
        struct vcs_zcode_task_v1 task;
        memset(&task, 0, sizeof(task));
        memcpy(task.proof_policy_root, policy.proof_policy_root, 32);
        memcpy(task.toolchain_capsule_root, policy.to_capsule_root, 32);
        struct vcs_zcode_score_receipt_v1 score;
        ASSERT(continuity_score_fixture(
                   &score, &attribution,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 54));

        uint8_t key_a[32], key_b[32], zero_root[32] = {0};
        ASSERT_EQ(vcs_zcode_creation_event_key(
                      &attribution, &task, &score, key_a),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, zero_root, 32) != 0);
        ASSERT_EQ(vcs_zcode_creation_event_key(
                      &attribution, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, key_b, 32) == 0);
        ASSERT_EQ(vcs_zcode_creation_event_key(NULL, &task, &score, key_b),
                  VCS_ZCODE_CONTINUITY_NULL);
        ASSERT(memcmp(key_b, zero_root, 32) == 0);

        /* The policy-free key is a different commitment from the
         * policy-bound continuity event key over the same evidence. */
        uint8_t policy_key[32];
        ASSERT_EQ(vcs_zcode_continuity_event_key(
                      &attribution, &policy, &task, &score, policy_key),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, policy_key, 32) != 0);

        struct vcs_zcode_creation_attribution_v1 mutated = attribution;
        mutated.category = VCS_ZCODE_CREATION_PUBLIC_SOURCE;
        mutated.lineage_kind = VCS_ZCODE_CREATION_LINEAGE_NONE;
        memset(mutated.lineage_root, 0, 32);
        ASSERT_EQ(vcs_zcode_creation_event_key(&mutated, &task, &score,
                                               key_b),
                  VCS_ZCODE_CONTINUITY_EVENT_MASK);

        struct vcs_zcode_task_v1 task_mutated = task;
        continuity_fill(task_mutated.proof_policy_root, 79);
        ASSERT_EQ(vcs_zcode_creation_event_key(
                      &attribution, &task_mutated, &score, key_b),
                  VCS_ZCODE_CONTINUITY_CAS);
        struct vcs_zcode_score_receipt_v1 score_mutated;
        ASSERT(continuity_score_fixture(
                   &score_mutated, &attribution,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 54));
        score_mutated.signature[63] ^= 1;
        ASSERT_EQ(vcs_zcode_creation_event_key(
                      &attribution, &task, &score_mutated, key_b),
                  VCS_ZCODE_CONTINUITY_CAS);
        ASSERT(continuity_score_fixture(
                   &score_mutated, &attribution,
                   VCS_ZCODE_SCORE_BORN_RED_DEFECT_TEST, 54));
        score_mutated.awarded_mask = 0;
        score_mutated.score = 0;
        uint8_t lane_seed[32], lane_secret[32], lane_pubkey[32];
        memset(lane_seed, 0x61, sizeof(lane_seed));
        zcl_ed25519_keypair(lane_pubkey, lane_secret, lane_seed);
        ASSERT_EQ(vcs_zcode_score_receipt_seal(
                      &score_mutated, lane_secret, lane_pubkey),
                  VCS_ZCODE_SCORE_OK);
        ASSERT_EQ(vcs_zcode_creation_event_key(
                      &attribution, &task, &score_mutated, key_b),
                  VCS_ZCODE_CONTINUITY_CAS);

        /* Same event class and evidence give the same key for both defect
         * categories; a different class gives a different key. */
        struct vcs_zcode_creation_attribution_v1 born_red = attribution;
        born_red.category = VCS_ZCODE_CREATION_BORN_RED_FIX;
        ASSERT_EQ(vcs_zcode_creation_event_key(&born_red, &task, &score,
                                               key_b),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, key_b, 32) == 0);
        struct vcs_zcode_creation_attribution_v1 compatibility = attribution;
        compatibility.category = VCS_ZCODE_CREATION_COMPATIBILITY;
        struct vcs_zcode_score_receipt_v1 compatibility_score;
        ASSERT(continuity_score_fixture(
                   &compatibility_score, &compatibility,
                   VCS_ZCODE_SCORE_COMPATIBILITY_MAINTENANCE, 56));
        ASSERT_EQ(vcs_zcode_creation_event_key(
                      &compatibility, &task, &compatibility_score, key_b),
                  VCS_ZCODE_CONTINUITY_OK);
        ASSERT(memcmp(key_a, key_b, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Signed decentralized continuity policy (SLH-DSA-SHAKE-192s) ───────── */

#define CONTINUITY_PQ_WIRE ZCODE_CONTINUITY_POLICY_PQ_WIRE_BYTES
#define CONTINUITY_PQ_BODY ZCODE_CONTINUITY_POLICY_PQ_BODY_BYTES
#define CONTINUITY_PQ_SIG ZCODE_CONTINUITY_POLICY_PQ_SIG_BYTES
#define CONTINUITY_PQ_PK ZCODE_CONTINUITY_POLICY_PQ_PK_BYTES
#define CONTINUITY_PQ_SK ZCODE_CONTINUITY_POLICY_PQ_SK_BYTES
#define CONTINUITY_PQ_SLUG ZCODE_CONTINUITY_POLICY_PQ_SLUG_BYTES
#define CONTINUITY_PQ_SEED 32u
#define CONTINUITY_PQ_FIELDS \
    offsetof(struct zcode_continuity_policy_pq, signature)

static bool continuity_pq_zero(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != 0) return false;
    return true;
}

static bool continuity_pq_hash_is(const uint8_t *bytes, size_t len,
                                  const char *hex)
{
    uint8_t digest[SHA3_256_OUTPUT_SIZE], expected[SHA3_256_OUTPUT_SIZE];
    zcl_sha3_256(bytes, len, digest);
    return zcl_hex_decode_lower(hex, expected, sizeof expected) &&
           memcmp(digest, expected, sizeof digest) == 0;
}

/* Little-endian by hand, so no expectation below is read back from the codec
 * under test. */
static void continuity_pq_put_le(uint8_t *wire, size_t at, uint64_t value,
                                 size_t len)
{
    for (size_t i = 0; i < len; i++)
        wire[at + i] = (uint8_t)(value >> (8 * i));
}

/* Deterministic random source for the second fixture key: the seed repeats. */
static bool continuity_pq_test_random(void *context, uint8_t *out, size_t len)
{
    const uint8_t *seed = context;
    for (size_t i = 0; i < len; i++)
        out[i] = seed[i % CONTINUITY_PQ_SEED];
    return true;
}

struct continuity_pq_keys {
    uint8_t custodian_sk[CONTINUITY_PQ_SK];
    uint8_t backup_sk[CONTINUITY_PQ_SK];
};

/* Public test material: the ACVP keyGen SHAKE-192s tcId 51 key shared with
 * test_appb_bundle.c is the custodian. A FIPS 205 secret key ends with its
 * own public key. */
static bool continuity_pq_custodian_key(uint8_t sk[CONTINUITY_PQ_SK])
{
    return zcl_hex_decode_lower(
        "8732621860e9a6e1887be55f7af692b98eb4c10b2599f94a"
        "d5cc9d6470d8b21136158e8b1710f1fbe03eced37ed4ac68"
        "53fc64d46d7e1653ebbb36ed5fbc12c6e7cef3cb756482c8"
        "c620452e864e8497e1b38a7b04449219acd9e4393f9c88ef",
        sk, CONTINUITY_PQ_SK);
}

/* A seeded key is the backup custodian. */
static bool continuity_pq_backup_key(uint8_t sk[CONTINUITY_PQ_SK])
{
    uint8_t seed[CONTINUITY_PQ_SEED];
    memset(seed, 0x5a, sizeof(seed));
    return zcl_slhdsa_keygen(
               ZCL_SLHDSA_SHAKE_192S, continuity_pq_test_random, seed,
               sk + CONTINUITY_PQ_PK, CONTINUITY_PQ_PK, sk,
               CONTINUITY_PQ_SK) == ZCL_SLHDSA_OK;
}

static void continuity_pq_fixture(
    struct zcode_continuity_policy_pq *policy,
    const uint8_t custodian_pk[CONTINUITY_PQ_PK],
    const uint8_t backup_pk[CONTINUITY_PQ_PK])
{
    memset(policy, 0, sizeof(*policy));
    continuity_fill(policy->policy_root, 0x11);
    continuity_fill(policy->recovery_manifest_root, 0x22);
    memcpy(policy->custodian_pk, custodian_pk, CONTINUITY_PQ_PK);
    memcpy(policy->backup_pk, backup_pk, CONTINUITY_PQ_PK);
    policy->effective_at_unix = 1000;
    policy->expires_at_unix = 700000;
    policy->min_mirror_quorum = 3;
    policy->max_stale_seconds = 86400;
    strcpy(policy->policy_slug, "zclassic23.continuity-v1");
}

struct continuity_pq_shared {
    struct zcode_continuity_policy_pq policy;
    uint8_t wire[CONTINUITY_PQ_WIRE];
    uint8_t custodian_pk[CONTINUITY_PQ_PK];
    uint8_t backup_pk[CONTINUITY_PQ_PK];
    uint8_t after_wire, last_room;
};

/* The fixture policy and its signed wire, made once per process; every other
 * test copies them. Signing costs about a second, so the whole file signs
 * three times. The signature slot is not signed: the fixture is signed with
 * stale bytes there and into a buffer 64 bytes larger than the wire. The
 * signing keys exist only inside this function. */
static const struct continuity_pq_shared *continuity_pq_shared(void)
{
    static struct continuity_pq_shared shared;
    static bool ready;
    if (!ready) {
        struct continuity_pq_keys keys;
        uint8_t room[CONTINUITY_PQ_WIRE + 64];
        size_t wire_len = 0;
        bool ok;
        memset(&keys, 0, sizeof(keys));
        ok = continuity_pq_custodian_key(keys.custodian_sk) &&
             continuity_pq_backup_key(keys.backup_sk);
        if (ok) {
            /* The public halves leave the key struct before it is wiped. */
            memcpy(shared.custodian_pk, keys.custodian_sk + CONTINUITY_PQ_PK,
                   CONTINUITY_PQ_PK);
            memcpy(shared.backup_pk, keys.backup_sk + CONTINUITY_PQ_PK,
                   CONTINUITY_PQ_PK);
            continuity_pq_fixture(&shared.policy, shared.custodian_pk,
                                  shared.backup_pk);
            memset(shared.policy.signature, 0xa5,
                   sizeof(shared.policy.signature));
            memset(room, 0xa5, sizeof(room));
            ok = zcode_continuity_policy_pq_sign(&shared.policy,
                         keys.custodian_sk, room, sizeof room, &wire_len) ==
                         ZCODE_CONTINUITY_POLICY_PQ_OK &&
                     wire_len == sizeof(shared.wire);
        }
        memory_cleanse(&keys, sizeof(keys));
        if (ok) {
            memcpy(shared.wire, room, sizeof(shared.wire));
            shared.after_wire = room[sizeof(shared.wire)];
            shared.last_room = room[sizeof(room) - 1];
        }
        ready = ok;
    }
    return ready ? &shared : NULL;
}

/* A case that signs runs with the fixture keys and they are wiped on every
 * path, a failed assertion included. */
static int continuity_pq_with_keys(
    bool backup, int (*issue)(const struct continuity_pq_keys *keys))
{
    struct continuity_pq_keys keys;
    int failures = 1;
    memset(&keys, 0, sizeof(keys));
    if (continuity_pq_custodian_key(keys.custodian_sk) &&
        (!backup || continuity_pq_backup_key(keys.backup_sk)))
        failures = issue(&keys);
    else
        printf("FAIL at %s:%d (continuity policy PQ fixture keys)\n",
               __FILE__, __LINE__);
    memory_cleanse(&keys, sizeof(keys));
    return failures;
}

static int continuity_pq_sign_verify_test(void)
{
    int failures = 0;
    TEST("ZC23 continuity policy PQ: canonical wire layout and regression pins") {
        static const uint8_t head[10] =
            {'Z','C','C','P','P','Q','\r','\n',1,1};
        static const uint8_t effective_le[8] = {0xe8,0x03,0,0,0,0,0,0};
        static const uint8_t expires_le[8] = {0x60,0xae,0x0a,0,0,0,0,0};
        static const uint8_t limits_le[12] = {3,0,0,0, 0x80,0x51,1,0, 0,0,0,0};
        const struct continuity_pq_shared *s = continuity_pq_shared();
        struct zcode_continuity_policy_pq decoded;
        ASSERT(s != NULL);

        /* One policy is one wire: SHA3-256 of the body, of the signature and
         * of the whole wire. */
        ASSERT(continuity_pq_hash_is(s->wire, CONTINUITY_PQ_BODY,
            "e17429bf35618ea66f1dacc9b11586a685f41f59abe336baadee551641e27405"));
        ASSERT(continuity_pq_hash_is(s->wire + CONTINUITY_PQ_BODY,
            CONTINUITY_PQ_SIG,
            "c8ed8ea7b5f8853cecad1787928411fd6966a74cc8ffdce067518cfdfe72b9da"));
        ASSERT(continuity_pq_hash_is(s->wire, sizeof s->wire,
            "20229b6922fbf3c5b3de24a564deeca3cfb8f1aa6847aaf127976a08c4a1f969"));

        /* The same bytes, field by field: offsets and little-endian values
         * are spelled out by hand, not read back from the encoder. */
        ASSERT(memcmp(s->wire, head, sizeof head) == 0);
        ASSERT(memcmp(s->wire + 10, s->policy.policy_root, 32) == 0);
        ASSERT(memcmp(s->wire + 42, s->policy.recovery_manifest_root, 32) == 0);
        ASSERT(memcmp(s->wire + 74, s->custodian_pk, CONTINUITY_PQ_PK) == 0);
        ASSERT(memcmp(s->wire + 122, s->backup_pk, CONTINUITY_PQ_PK) == 0);
        ASSERT(memcmp(s->wire + 170, effective_le, sizeof effective_le) == 0);
        ASSERT(memcmp(s->wire + 178, expires_le, sizeof expires_le) == 0);
        ASSERT(memcmp(s->wire + 186, limits_le, sizeof limits_le) == 0);
        ASSERT(memcmp(s->wire + 198, "zclassic23.continuity-v1", 24u) == 0);
        ASSERT(continuity_pq_zero(s->wire + 222, 40u));
        ASSERT(!continuity_pq_zero(s->wire + CONTINUITY_PQ_BODY,
                                   CONTINUITY_PQ_SIG));
        ASSERT_EQ(CONTINUITY_PQ_FIELDS, 252u);
        /* Stale signature bytes changed nothing and the larger buffer kept
         * its canary. */
        ASSERT_EQ(s->policy.signature[0], 0xa5u);
        ASSERT_EQ(s->after_wire, 0xa5u);
        ASSERT_EQ(s->last_room, 0xa5u);

        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(zcode_continuity_policy_pq_verify(s->wire, sizeof s->wire,
                                                    NULL, &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_OK);
        ASSERT(memcmp(&decoded, &s->policy, CONTINUITY_PQ_FIELDS) == 0);
        ASSERT(memcmp(decoded.signature, s->wire + CONTINUITY_PQ_BODY,
                      CONTINUITY_PQ_SIG) == 0);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(s->wire, sizeof s->wire,
                                                    s->custodian_pk, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_OK);
        PASS();
    } _test_next:;
    return failures;
}

/* One table drives both levels: a patch to the policy struct is refused by
 * sign, and the same patch ten bytes later, after the header, by verify. */
struct continuity_pq_patch {
    size_t at;
    uint8_t byte;
    size_t len;
    enum zcode_continuity_policy_pq_error error;
};

#define CONTINUITY_PQ_FIELD(name) \
    offsetof(struct zcode_continuity_policy_pq, name)

static const struct continuity_pq_patch continuity_pq_bad_fields[] = {
    {CONTINUITY_PQ_FIELD(policy_root), 0, 32,
     ZCODE_CONTINUITY_POLICY_PQ_ROOT_ERROR},
    {CONTINUITY_PQ_FIELD(recovery_manifest_root), 0, 32,
     ZCODE_CONTINUITY_POLICY_PQ_ROOT_ERROR},
    {CONTINUITY_PQ_FIELD(custodian_pk), 0, CONTINUITY_PQ_PK,
     ZCODE_CONTINUITY_POLICY_PQ_CUSTODIAN_ERROR},
    {CONTINUITY_PQ_FIELD(backup_pk), 0, CONTINUITY_PQ_PK,
     ZCODE_CONTINUITY_POLICY_PQ_CUSTODIAN_ERROR},
    {CONTINUITY_PQ_FIELD(effective_at_unix), 0, sizeof(int64_t),
     ZCODE_CONTINUITY_POLICY_PQ_TIME_ERROR},
    {CONTINUITY_PQ_FIELD(effective_at_unix), 0xff, sizeof(int64_t),
     ZCODE_CONTINUITY_POLICY_PQ_TIME_ERROR},
    {CONTINUITY_PQ_FIELD(expires_at_unix), 0, sizeof(int64_t),
     ZCODE_CONTINUITY_POLICY_PQ_TIME_ERROR},
    {CONTINUITY_PQ_FIELD(min_mirror_quorum), 0, sizeof(uint32_t),
     ZCODE_CONTINUITY_POLICY_PQ_QUORUM_ERROR},
    {CONTINUITY_PQ_FIELD(max_stale_seconds), 0, sizeof(uint32_t),
     ZCODE_CONTINUITY_POLICY_PQ_STALE_ERROR},
    {CONTINUITY_PQ_FIELD(continuity_flags), 1, sizeof(uint32_t),
     ZCODE_CONTINUITY_POLICY_PQ_FLAGS_ERROR},
    {CONTINUITY_PQ_FIELD(continuity_flags), 0x80, sizeof(uint32_t),
     ZCODE_CONTINUITY_POLICY_PQ_FLAGS_ERROR},
    {CONTINUITY_PQ_FIELD(policy_slug), 0, CONTINUITY_PQ_SLUG,
     ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR},
    {CONTINUITY_PQ_FIELD(policy_slug), 'A', 1,
     ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR},
    {CONTINUITY_PQ_FIELD(policy_slug), '/', 1,
     ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR},
    {CONTINUITY_PQ_FIELD(policy_slug), ' ', 1,
     ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR},
    {CONTINUITY_PQ_FIELD(policy_slug) + 40, 'x', 1,
     ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR},
    {CONTINUITY_PQ_FIELD(policy_slug), 'a', CONTINUITY_PQ_SLUG,
     ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR},
};

static int continuity_pq_field_case(const struct continuity_pq_keys *keys)
{
    int failures = 0;
    TEST("ZC23 continuity policy PQ: every field rule fails closed at sign and verify") {
        /* Wire offsets of fields whose least value and greatest value are
         * both canonical beside the fixture's other fields. */
        static const struct {
            size_t at;
            uint64_t low, high;
            size_t len;
        } range[] = {
            {186, 1, UINT64_C(0xffffffff), 4},   /* mirror quorum */
            {190, 1, UINT64_C(0xffffffff), 4},   /* stale mirror, seconds */
            {170, 1, 700000, 8},                 /* effective: first second,
                                                    and equal to expiry */
            {178, 1000, INT64_MAX, 8},           /* expires: equal to the
                                                    effective second, and last */
        };
        const struct continuity_pq_shared *s = continuity_pq_shared();
        uint8_t out[CONTINUITY_PQ_WIRE], before[CONTINUITY_PQ_WIRE];
        uint8_t corrupt[CONTINUITY_PQ_WIRE];
        struct zcode_continuity_policy_pq decoded;
        size_t out_len = 77;
        ASSERT(s != NULL);
        memset(out, 0xa5, sizeof(out));
        memcpy(before, out, sizeof(before));

        for (size_t i = 0; i < sizeof continuity_pq_bad_fields /
                               sizeof continuity_pq_bad_fields[0]; i++) {
            const struct continuity_pq_patch *patch = &continuity_pq_bad_fields[i];
            struct zcode_continuity_policy_pq bad = s->policy;
            memset((uint8_t *)&bad + patch->at, patch->byte, patch->len);
            ASSERT_EQ(zcode_continuity_policy_pq_sign(&bad, keys->custodian_sk,
                                                      out, sizeof(out), &out_len),
                      patch->error);
            ASSERT_EQ(out_len, 0u);

            /* The rule is judged before the signature. The patch also breaks
             * the signature, and the refusal is still the field's own. */
            memcpy(corrupt, s->wire, sizeof(corrupt));
            memset(corrupt + ZCODE_CONTINUITY_POLICY_PQ_HEADER_BYTES + patch->at,
                   patch->byte, patch->len);
            memset(&decoded, 0xa5, sizeof(decoded));
            ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt,
                                                        sizeof(corrupt), NULL,
                                                        &decoded),
                      patch->error);
            ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
            ASSERT_EQ(zcode_continuity_policy_pq_active(corrupt,
                                                        sizeof(corrupt), NULL,
                                                        1500, &decoded),
                      patch->error);
            ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
        }
        ASSERT(memcmp(out, before, sizeof(out)) == 0);

        /* The backup custodian is a recovery path only as another key. */
        struct zcode_continuity_policy_pq twin = s->policy;
        memcpy(twin.backup_pk, twin.custodian_pk, CONTINUITY_PQ_PK);
        out_len = 77;
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&twin, keys->custodian_sk,
                                                  out, sizeof(out), &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_CUSTODIAN_ERROR);
        ASSERT_EQ(out_len, 0u);
        memcpy(corrupt, s->wire, sizeof(corrupt));
        memcpy(corrupt + 122, corrupt + 74, CONTINUITY_PQ_PK);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_CUSTODIAN_ERROR);

        /* Both ends of every range are canonical on the verify path: the
         * field rules let them past and only the signature, now stale,
         * refuses. */
        for (size_t i = 0; i < sizeof(range) / sizeof(range[0]); i++) {
            const uint64_t ends[2] = {range[i].low, range[i].high};
            for (size_t end = 0; end < 2; end++) {
                memcpy(corrupt, s->wire, sizeof(corrupt));
                continuity_pq_put_le(corrupt, range[i].at, ends[end],
                                     range[i].len);
                ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt,
                                                            sizeof(corrupt),
                                                            NULL, NULL),
                          ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);
            }
        }
        /* A window at the very top of the clock is canonical too, and so are
         * the shortest slug and the longest. */
        memcpy(corrupt, s->wire, sizeof(corrupt));
        continuity_pq_put_le(corrupt, 170, (uint64_t)INT64_MAX, 8);
        continuity_pq_put_le(corrupt, 178, (uint64_t)INT64_MAX, 8);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);
        memcpy(corrupt, s->wire, sizeof(corrupt));
        memset(corrupt + 198, 0, CONTINUITY_PQ_SLUG);
        corrupt[198] = 'a';
        ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);
        memcpy(corrupt, s->wire, sizeof(corrupt));
        memset(corrupt + 198, 'a', CONTINUITY_PQ_SLUG - 1);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);
        PASS();
    } _test_next:;
    return failures;
}

static int continuity_pq_field_test(void)
{
    return continuity_pq_with_keys(false, continuity_pq_field_case);
}

/* Verify and active refuse a short wire without reading past it: cut is
 * exactly as long as the length passed, so a sanitizer sees any over-read. */
static bool continuity_pq_short_refused(const uint8_t *wire, uint8_t *cut,
                                        size_t len)
{
    memcpy(cut, wire, len);
    return zcode_continuity_policy_pq_verify(cut, len, NULL, NULL) ==
               ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR &&
           zcode_continuity_policy_pq_active(cut, len, NULL, 1500, NULL) ==
               ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR;
}

static int continuity_pq_wire_test(void)
{
    int failures = 0;
    TEST("ZC23 continuity policy PQ: wire length and header fail closed") {
        static const struct {
            size_t at;
            uint8_t byte;
            enum zcode_continuity_policy_pq_error error;
        } header[] = {
            {8, 0, ZCODE_CONTINUITY_POLICY_PQ_VERSION_ERROR},
            {8, 2, ZCODE_CONTINUITY_POLICY_PQ_VERSION_ERROR},
            {8, 255, ZCODE_CONTINUITY_POLICY_PQ_VERSION_ERROR},
            {9, 0, ZCODE_CONTINUITY_POLICY_PQ_ALG_ERROR},
            {9, 2, ZCODE_CONTINUITY_POLICY_PQ_ALG_ERROR},
            {9, 255, ZCODE_CONTINUITY_POLICY_PQ_ALG_ERROR},
        };
        const struct continuity_pq_shared *s = continuity_pq_shared();
        uint8_t cut1[1], cut9[9], cut10[10], cut74[74], cut122[122];
        uint8_t cut170[170], cut263[263], cut_body[CONTINUITY_PQ_BODY];
        uint8_t cut_last[CONTINUITY_PQ_WIRE - 1];
        uint8_t over[CONTINUITY_PQ_WIRE + 8], corrupt[CONTINUITY_PQ_WIRE];
        uint8_t not_a_key[CONTINUITY_PQ_SK], out[CONTINUITY_PQ_WIRE];
        struct zcode_continuity_policy_pq decoded;
        size_t out_len = 5;
        ASSERT(s != NULL);
        /* Never read: every call below refuses before the signing key. */
        memset(not_a_key, 0x33, sizeof(not_a_key));

        ASSERT_EQ(zcode_continuity_policy_pq_verify(NULL, 0, NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(NULL, sizeof s->wire,
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_active(NULL, sizeof s->wire,
                                                    NULL, 1500, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(NULL, not_a_key,
                                                  out, sizeof out, &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, NULL,
                                                  out, sizeof out, &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, not_a_key,
                                                  NULL, sizeof out, &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, not_a_key,
                                                  out, sizeof out, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR);
        ASSERT_EQ(out_len, 5u);

        /* Every length but the exact wire size; the output is cleared. */
        memcpy(over, s->wire, sizeof(s->wire));
        memset(over + sizeof(s->wire), 0, sizeof(over) - sizeof(s->wire));
        for (size_t len = 0; len < sizeof(over); len++) {
            memset(&decoded, 0xa5, sizeof(decoded));
            if (len == sizeof(s->wire)) {
                ASSERT_EQ(zcode_continuity_policy_pq_verify(over, len, NULL,
                                                            &decoded),
                          ZCODE_CONTINUITY_POLICY_PQ_OK);
                continue;
            }
            ASSERT_EQ(zcode_continuity_policy_pq_verify(over, len, NULL,
                                                        &decoded),
                      ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR);
            ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
            ASSERT_EQ(zcode_continuity_policy_pq_active(over, len, NULL, 1500,
                                                        &decoded),
                      ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR);
            ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
        }
        ASSERT(continuity_pq_short_refused(s->wire, cut1, sizeof(cut1)));
        ASSERT(continuity_pq_short_refused(s->wire, cut9, sizeof(cut9)));
        ASSERT(continuity_pq_short_refused(s->wire, cut10, sizeof(cut10)));
        ASSERT(continuity_pq_short_refused(s->wire, cut74, sizeof(cut74)));
        ASSERT(continuity_pq_short_refused(s->wire, cut122, sizeof(cut122)));
        ASSERT(continuity_pq_short_refused(s->wire, cut170, sizeof(cut170)));
        ASSERT(continuity_pq_short_refused(s->wire, cut_body, sizeof(cut_body)));
        ASSERT(continuity_pq_short_refused(s->wire, cut263, sizeof(cut263)));
        ASSERT(continuity_pq_short_refused(s->wire, cut_last, sizeof(cut_last)));

        for (size_t at = 0; at < ZCODE_CONTINUITY_POLICY_PQ_MAGIC_BYTES; at++) {
            memcpy(corrupt, s->wire, sizeof(corrupt));
            corrupt[at] ^= 0x20;
            ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                        NULL, NULL),
                      ZCODE_CONTINUITY_POLICY_PQ_MAGIC_ERROR);
        }
        for (size_t i = 0; i < sizeof(header) / sizeof(header[0]); i++) {
            memcpy(corrupt, s->wire, sizeof(corrupt));
            corrupt[header[i].at] = header[i].byte;
            ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                        NULL, NULL),
                      header[i].error);
            ASSERT_EQ(zcode_continuity_policy_pq_active(corrupt, sizeof(corrupt),
                                                        NULL, 1500, NULL),
                      header[i].error);
        }

        /* A capacity below the wire size writes nothing and still clears the
         * length. */
        memset(out, 0xa5, sizeof(out));
        out_len = 42;
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, not_a_key,
                   out, sizeof(out) - 1, &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR);
        ASSERT_EQ(out_len, 0u);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, not_a_key,
                                                  out, 1, &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR);
        for (size_t i = 0; i < sizeof(out); i++)
            ASSERT_EQ(out[i], 0xa5u);
        PASS();
    } _test_next:;
    return failures;
}

static int continuity_pq_signature_case(const struct continuity_pq_keys *keys)
{
    int failures = 0;
    TEST("ZC23 continuity policy PQ: the signature binds every byte and the pin precedes it") {
        const struct continuity_pq_shared *s = continuity_pq_shared();
        const uint8_t *custodian_pk = keys->custodian_sk + CONTINUITY_PQ_PK;
        const uint8_t *backup_pk = keys->backup_sk + CONTINUITY_PQ_PK;
        uint8_t corrupt[CONTINUITY_PQ_WIRE], other[CONTINUITY_PQ_WIRE];
        uint8_t pin[CONTINUITY_PQ_PK], skewed[CONTINUITY_PQ_SK];
        struct zcode_continuity_policy_pq decoded;
        size_t out_len = 0, survived = SIZE_MAX;
        ASSERT(s != NULL);

        /* A flipped high bit in any byte of the body is refused: by a field
         * rule or by the signature, never accepted. */
        for (size_t at = 10; at < CONTINUITY_PQ_BODY; at++) {
            memcpy(corrupt, s->wire, sizeof(corrupt));
            corrupt[at] ^= 0x80;
            if (zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                  NULL, NULL) ==
                ZCODE_CONTINUITY_POLICY_PQ_OK) {
                survived = at;
                break;
            }
        }
        ASSERT_EQ(survived, SIZE_MAX);
        /* Where no field rule can notice the bit, only the signature is left
         * to refuse it: the ends of both roots and both keys, the window's
         * low bytes and the ends of both counters. */
        static const size_t signed_only[] = {10, 41, 73, 74, 121, 122, 169,
                                             170, 178, 186, 189, 190, 193};
        for (size_t i = 0; i < sizeof(signed_only) / sizeof(signed_only[0]); i++) {
            memcpy(corrupt, s->wire, sizeof(corrupt));
            corrupt[signed_only[i]] ^= 0x80;
            ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                        NULL, NULL),
                      ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);
        }
        /* First, last and a stride of the signature's own bytes. */
        for (size_t at = CONTINUITY_PQ_BODY; at < sizeof(corrupt); at += 997) {
            memcpy(corrupt, s->wire, sizeof(corrupt));
            corrupt[at] ^= 1;
            if (zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                  NULL, NULL) !=
                ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR) {
                survived = at;
                break;
            }
        }
        ASSERT_EQ(survived, SIZE_MAX);
        memcpy(corrupt, s->wire, sizeof(corrupt));
        corrupt[sizeof(corrupt) - 1] ^= 1;
        ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);

        /* The pin is the custodian's key. The backup custodian, a near miss
         * and an all-zero pin are refused, and so is a broken wire from an
         * unpinned custodian before its bytes are judged. */
        ASSERT_EQ(zcode_continuity_policy_pq_verify(s->wire, sizeof(s->wire),
                                                    backup_pk, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR);
        memcpy(pin, custodian_pk, sizeof(pin));
        pin[sizeof(pin) - 1] ^= 1;
        ASSERT_EQ(zcode_continuity_policy_pq_verify(s->wire, sizeof(s->wire),
                                                    pin, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR);
        memset(pin, 0, sizeof(pin));
        ASSERT_EQ(zcode_continuity_policy_pq_verify(s->wire, sizeof(s->wire),
                                                    pin, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR);
        memcpy(corrupt, s->wire, sizeof(corrupt));
        corrupt[198] = 'A';
        corrupt[sizeof(corrupt) - 1] ^= 1;
        ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                    backup_pk, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_active(corrupt, sizeof(corrupt),
                                                    backup_pk, 1500, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR);

        /* The backup custodian cannot sign this policy: its key does not
         * carry the policy's custodian. Neither does the custodian's own key
         * once its embedded public key differs in so much as its last byte,
         * and that refusal comes before any signing. */
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, keys->backup_sk,
                                                  corrupt, sizeof(corrupt),
                                                  &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_KEY_ERROR);
        ASSERT_EQ(out_len, 0u);
        memcpy(skewed, keys->custodian_sk, sizeof(skewed));
        skewed[sizeof(skewed) - 1] ^= 1;
        out_len = 99;
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, skewed, corrupt,
                                                  sizeof(corrupt), &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_KEY_ERROR);
        ASSERT_EQ(out_len, 0u);

        /* A boundary policy the backup custodian signs as its own: an empty
         * window at the last representable second, unit counters and a
         * 63-byte slug over the whole alphabet. It verifies alone and under
         * its signer, never under the first custodian. */
        struct zcode_continuity_policy_pq boundary;
        continuity_pq_fixture(&boundary, backup_pk, custodian_pk);
        boundary.effective_at_unix = INT64_MAX;
        boundary.expires_at_unix = INT64_MAX;
        boundary.min_mirror_quorum = 1;
        boundary.max_stale_seconds = 1;
        memset(boundary.policy_slug, 'a', CONTINUITY_PQ_SLUG - 1);
        boundary.policy_slug[0] = 'z';
        boundary.policy_slug[1] = '9';
        boundary.policy_slug[2] = '.';
        boundary.policy_slug[3] = '_';
        boundary.policy_slug[4] = '-';
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&boundary, keys->backup_sk,
                                                  other, sizeof(other), &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_OK);
        ASSERT_EQ(out_len, sizeof(other));
        ASSERT(memcmp(other, s->wire, CONTINUITY_PQ_BODY) != 0);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(other, sizeof(other),
                                                    NULL, &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_OK);
        ASSERT(memcmp(&decoded, &boundary, CONTINUITY_PQ_FIELDS) == 0);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(other, sizeof(other),
                                                    custodian_pk, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(other, sizeof(other),
                                                    backup_pk, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_OK);
        ASSERT_EQ(zcode_continuity_policy_pq_active(other, sizeof(other),
                                                    backup_pk, INT64_MAX - 1,
                                                    NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_NOT_YET_EFFECTIVE_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_active(other, sizeof(other),
                                                    backup_pk, INT64_MAX,
                                                    &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_EXPIRED_ERROR);
        ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
        /* Neither policy's signature fits the other's body. */
        memcpy(corrupt, s->wire, sizeof(corrupt));
        memcpy(corrupt + CONTINUITY_PQ_BODY, other + CONTINUITY_PQ_BODY,
               CONTINUITY_PQ_SIG);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(corrupt, sizeof(corrupt),
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);
        memcpy(other + CONTINUITY_PQ_BODY, s->wire + CONTINUITY_PQ_BODY,
               CONTINUITY_PQ_SIG);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(other, sizeof(other),
                                                    NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);

        /* A different seed under the same public key still signs; the
         * self-check refuses the result before one byte reaches out. */
        memcpy(skewed, keys->custodian_sk, sizeof(skewed));
        skewed[0] ^= 1;
        memset(corrupt, 0xa5, sizeof(corrupt));
        out_len = 99;
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, skewed, corrupt,
                                                  sizeof(corrupt), &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);
        ASSERT_EQ(out_len, 0u);
        for (size_t i = 0; i < sizeof(corrupt); i++)
            ASSERT_EQ(corrupt[i], 0xa5u);
        PASS();
    } _test_next:;
    return failures;
}

static int continuity_pq_signature_test(void)
{
    return continuity_pq_with_keys(true, continuity_pq_signature_case);
}

static int continuity_pq_alias_case(const struct continuity_pq_keys *keys)
{
    int failures = 0;
    TEST("ZC23 continuity policy PQ: overlapping and wrapping buffers are refused untouched") {
        /* Every aliased pointer comes from a buffer at least as large as the
         * span it is passed as, so no fixture object is smaller than a read. */
        union {
            struct zcode_continuity_policy_pq policy;
            uint8_t bytes[CONTINUITY_PQ_WIRE];
            size_t words[CONTINUITY_PQ_WIRE / sizeof(size_t)];
        } storage;
        union {
            uint8_t bytes[CONTINUITY_PQ_WIRE + 64];
            size_t words[(CONTINUITY_PQ_WIRE + 64) / sizeof(size_t)];
        } room;
        union {
            uint8_t bytes[CONTINUITY_PQ_SK];
            size_t word;
        } key;
        const struct continuity_pq_shared *s = continuity_pq_shared();
        const uint8_t *sk = keys->custodian_sk;
        const uint8_t *pin = s ? s->custodian_pk : NULL;
        struct zcode_continuity_policy_pq decoded;
        uint8_t snapshot[sizeof(storage)], room_before[sizeof(room)];
        size_t out_len = 11;
        ASSERT(s != NULL);
        /* The unions are a little larger than their byte arrays: every byte,
         * padding included, starts from a known value. */
        memset(&storage, 0, sizeof(storage));
        memcpy(storage.bytes, s->wire, sizeof(s->wire));
        memset(&room, 0x3c, sizeof(room));
        memcpy(&key, sk, sizeof(key.bytes));
        memcpy(snapshot, &storage, sizeof(snapshot));
        memcpy(room_before, &room, sizeof(room_before));
        /* Inside storage: the policy's backup key, and a word of its slug. */
        const uint8_t *in_policy = (const uint8_t *)&storage.policy + 112;
        size_t *policy_word = &storage.words[24];
        /* Inside room: a secret key, and a length word past the bytes a wire
         * would occupy. */
        const uint8_t *in_room = room.bytes + 100;
        size_t *room_word = &room.words[(CONTINUITY_PQ_WIRE + 8) / sizeof(size_t)];

        ASSERT_EQ(zcode_continuity_policy_pq_sign(&storage.policy, sk,
                                                  storage.bytes,
                                                  sizeof(storage.bytes),
                                                  &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&storage.policy, in_policy,
                                                  room.bytes, sizeof(room.bytes),
                                                  &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, in_room,
                                                  room.bytes, sizeof(room.bytes),
                                                  &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        /* The whole declared capacity counts, not only the bytes written. */
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, sk, room.bytes,
                                                  sizeof(room.bytes), room_word),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&storage.policy, sk,
                                                  room.bytes, sizeof(room.bytes),
                                                  policy_word),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, key.bytes,
                                                  room.bytes, sizeof(room.bytes),
                                                  &key.word),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        /* A span that would run past the top of the address space is refused
         * before it is touched. */
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, sk,
                   (uint8_t *)(uintptr_t)(UINTPTR_MAX - 40),
                   CONTINUITY_PQ_WIRE, &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy,
                   (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 47), room.bytes,
                   sizeof(room.bytes), &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, sk, room.bytes,
                   SIZE_MAX - (uintptr_t)room.bytes + 1, room_word),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        /* The top itself is representable: an output that ends exactly there
         * is only too small. */
        ASSERT_EQ(zcode_continuity_policy_pq_sign(&s->policy, sk,
                   (uint8_t *)(uintptr_t)(UINTPTR_MAX - 32), 32, &out_len),
                  ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR);
        ASSERT_EQ(out_len, 0u);
        out_len = 11;

        ASSERT_EQ(zcode_continuity_policy_pq_verify(storage.bytes,
                                                    sizeof(storage.bytes), NULL,
                                                    &storage.policy),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(storage.bytes,
                   sizeof(storage.bytes), storage.bytes + 74, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(storage.bytes,
                   sizeof(storage.bytes), in_policy, &storage.policy),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(storage.bytes,
                   sizeof(storage.bytes),
                   (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 47), NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_verify(storage.bytes, SIZE_MAX,
                                                    pin, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_active(storage.bytes, SIZE_MAX,
                                                    NULL, 1500, &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_active(storage.bytes,
                   sizeof(storage.bytes), NULL, 1500, &storage.policy),
                  ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR);
        /* A length that ends exactly at the top is representable, and is
         * then only the wrong size. */
        ASSERT_EQ(zcode_continuity_policy_pq_verify(storage.bytes,
                   SIZE_MAX - (uintptr_t)storage.bytes, NULL, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR);

        ASSERT(memcmp(&storage, snapshot, sizeof(snapshot)) == 0);
        ASSERT(memcmp(&room, room_before, sizeof(room)) == 0);
        ASSERT_EQ(out_len, 11u);
        memory_cleanse(&key, sizeof(key));
        PASS();
    } _test_next:;
    return failures;
}

static int continuity_pq_alias_test(void)
{
    return continuity_pq_with_keys(false, continuity_pq_alias_case);
}

static int continuity_pq_active_test(void)
{
    int failures = 0;
    TEST("ZC23 continuity policy PQ: active is a half-open window over a verified policy") {
        const struct continuity_pq_shared *s = continuity_pq_shared();
        struct zcode_continuity_policy_pq decoded;
        uint8_t corrupt[CONTINUITY_PQ_WIRE];
        ASSERT(s != NULL);

        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(zcode_continuity_policy_pq_active(s->wire, sizeof(s->wire),
                                                    s->custodian_pk, 999,
                                                    &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_NOT_YET_EFFECTIVE_ERROR);
        ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
        ASSERT_EQ(zcode_continuity_policy_pq_active(s->wire, sizeof(s->wire),
                                                    s->custodian_pk, 1000,
                                                    &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_OK);
        ASSERT(memcmp(&decoded, &s->policy, CONTINUITY_PQ_FIELDS) == 0);
        ASSERT(memcmp(decoded.signature, s->wire + CONTINUITY_PQ_BODY,
                      CONTINUITY_PQ_SIG) == 0);
        ASSERT_EQ(zcode_continuity_policy_pq_active(s->wire, sizeof(s->wire),
                                                    NULL, 699999, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_OK);
        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(zcode_continuity_policy_pq_active(s->wire, sizeof(s->wire),
                                                    NULL, 700000, &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_EXPIRED_ERROR);
        ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
        ASSERT_EQ(zcode_continuity_policy_pq_active(s->wire, sizeof(s->wire),
                                                    NULL, INT64_MAX, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_EXPIRED_ERROR);
        ASSERT_EQ(zcode_continuity_policy_pq_active(s->wire, sizeof(s->wire),
                                                    NULL, INT64_MIN, NULL),
                  ZCODE_CONTINUITY_POLICY_PQ_NOT_YET_EFFECTIVE_ERROR);

        /* Every verify refusal is the answer, with nothing decoded. */
        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(zcode_continuity_policy_pq_active(s->wire, sizeof(s->wire),
                   s->backup_pk, 1500, &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR);
        ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(zcode_continuity_policy_pq_active(s->wire,
                                                    sizeof(s->wire) - 1,
                                                    s->custodian_pk, 1500,
                                                    &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR);
        ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
        memcpy(corrupt, s->wire, sizeof(corrupt));
        corrupt[sizeof(corrupt) - 1] ^= 1;
        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(zcode_continuity_policy_pq_active(corrupt, sizeof(corrupt),
                                                    s->custodian_pk, 1500,
                                                    &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR);
        ASSERT(continuity_pq_zero((const uint8_t *)&decoded, sizeof(decoded)));
        /* A NULL wire is refused before the output is a known-safe span, so
         * the output keeps its bytes. */
        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(zcode_continuity_policy_pq_active(NULL, sizeof(corrupt),
                                                    s->custodian_pk, 1500,
                                                    &decoded),
                  ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR);
        ASSERT_EQ(decoded.signature[0], 0xa5u);

        /* Every refusal has its own name, and an unknown code has one. */
        for (int code = 0; code <= ZCODE_CONTINUITY_POLICY_PQ_EXPIRED_ERROR;
             code++) {
            const char *name = zcode_continuity_policy_pq_error_string(
                (enum zcode_continuity_policy_pq_error)code);
            ASSERT(strcmp(name, "unknown") != 0);
            for (int other = 0; other < code; other++)
                ASSERT(strcmp(name, zcode_continuity_policy_pq_error_string(
                               (enum zcode_continuity_policy_pq_error)other)) != 0);
        }
        ASSERT_STR_EQ(zcode_continuity_policy_pq_error_string(
                          (enum zcode_continuity_policy_pq_error)999),
                      "unknown");
        ASSERT_STR_EQ(zcode_continuity_policy_pq_error_string(
                          ZCODE_CONTINUITY_POLICY_PQ_OK),
                      "ok");
        PASS();
    } _test_next:;
    return failures;
}

int test_zcode_continuity(void)
{
    return continuity_policy_codec_test() + continuity_verify_cas_test() +
           continuity_event_key_test() + continuity_creation_event_key_test() +
           continuity_pq_sign_verify_test() + continuity_pq_field_test() +
           continuity_pq_wire_test() + continuity_pq_signature_test() +
           continuity_pq_alias_test() + continuity_pq_active_test();
}
