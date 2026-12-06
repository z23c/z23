/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: simulation-only ZC23 policy and approved-reproducer-set proofs. */
#include "test/test_core.h"

#include "base/hex.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa_kat.h"
#include "slhdsa/slhdsa_envelope.h"
#include "command/native_command.h"
#include "json/json.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_score_receipt.h"
#include "vcs/zcode_reproduction_request.h"
#include "vcs/zcode_shadow_policy.h"

#include <string.h>

static void shadow_fill(uint8_t out[32], uint8_t value)
{
    memset(out, value, 32);
}

static void shadow_entry(struct vcs_zcode_approved_reproducer_entry_v1 *entry,
                         uint8_t signer)
{
    memset(entry, 0, sizeof(*entry));
    shadow_fill(entry->signer_pubkey, signer);
    shadow_fill(entry->contributor_binding_root, (uint8_t)(signer + 1u));
    shadow_fill(entry->operator_group_root, (uint8_t)(signer + 2u));
    vcs_zcode_score_action_root(VCS_ZCODE_SCORE_INDEPENDENT_REPRODUCTION,
                                entry->action_root);
    entry->valid_from_epoch = 2;
    entry->valid_through_epoch = 8;
    entry->valid_from_unix = 1000;
    entry->valid_through_unix = 9000;
}

static bool shadow_set(struct vcs_zcode_approved_reproducer_set_v1 *set)
{
    struct vcs_zcode_approved_reproducer_entry_v1 high, low;
    vcs_zcode_approved_reproducer_set_init(set);
    shadow_fill(set->network_genesis_root, 11);
    set->sequence = 1;
    shadow_entry(&high, 40);
    shadow_entry(&low, 20);
    return vcs_zcode_approved_reproducer_set_add(set, &high) ==
               VCS_ZCODE_SHADOW_OK &&
           vcs_zcode_approved_reproducer_set_add(set, &low) ==
               VCS_ZCODE_SHADOW_OK;
}

static bool shadow_policy(struct vcs_zcode_policy_candidate_v1 *policy,
                          const struct vcs_zcode_approved_reproducer_set_v1 *set)
{
    uint8_t set_root[32], network[32], covenant[32];
    shadow_fill(network, 11);
    shadow_fill(covenant, 12);
    if (vcs_zcode_approved_reproducer_set_root(set, set_root) !=
        VCS_ZCODE_SHADOW_OK)
        return false;
    vcs_zcode_policy_candidate_init(policy, network, set_root, covenant);
    return true;
}

static int shadow_set_codec_test(void)
{
    int failures = 0;
    TEST("ZC23 approved reproducer set: canonical order, exact wire and root") {
        struct vcs_zcode_approved_reproducer_set_v1 set, parsed, zero;
        uint8_t wire[VCS_ZCODE_APPROVED_REPRODUCER_SET_MAX_WIRE_BYTES];
        uint8_t second[VCS_ZCODE_APPROVED_REPRODUCER_SET_MAX_WIRE_BYTES];
        uint8_t root_a[32], root_b[32];
        size_t wire_len = 0, second_len = 0;
        ASSERT(shadow_set(&set));
        ASSERT(set.entry_count == 2);
        ASSERT(set.entries[0].signer_pubkey[0] == 20);
        ASSERT(vcs_zcode_approved_reproducer_set_serialize(
                   &set, wire, sizeof(wire), &wire_len) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(wire_len == VCS_ZCODE_APPROVED_REPRODUCER_SET_HEADER_BYTES +
                           2u * VCS_ZCODE_APPROVED_REPRODUCER_ENTRY_BYTES);
        ASSERT(vcs_zcode_approved_reproducer_set_parse(
                   wire, wire_len, &parsed) == VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_approved_reproducer_set_serialize(
                   &parsed, second, sizeof(second), &second_len) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(second_len == wire_len && memcmp(wire, second, wire_len) == 0);
        ASSERT(vcs_zcode_approved_reproducer_set_root(&set, root_a) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_approved_reproducer_set_root(&parsed, root_b) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(memcmp(root_a, root_b, 32) == 0);
        static const uint8_t root_kat[32] = {
            0x37, 0xf5, 0x3a, 0x1b, 0xa3, 0x1d, 0x9f, 0xd5,
            0x97, 0xfb, 0x57, 0x6d, 0xa9, 0x41, 0x57, 0x3f,
            0x11, 0x9f, 0x5c, 0x2c, 0x53, 0xb7, 0x12, 0xa5,
            0xae, 0xa3, 0x65, 0xc6, 0xba, 0x33, 0x3c, 0xf1,
        };
        ASSERT(memcmp(root_a, root_kat, sizeof(root_kat)) == 0);

        memset(&zero, 0, sizeof(zero));
        for (size_t cut = 0; cut < wire_len; cut++) {
            ASSERT(vcs_zcode_approved_reproducer_set_parse(
                       wire, cut, &parsed) != VCS_ZCODE_SHADOW_OK);
            ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        }
        wire[wire_len] = 0;
        ASSERT(vcs_zcode_approved_reproducer_set_parse(
                   wire, wire_len + 1u, &parsed) != VCS_ZCODE_SHADOW_OK);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        ASSERT(vcs_zcode_approved_reproducer_set_serialize(
                   &set, wire, sizeof(wire), &wire_len) ==
               VCS_ZCODE_SHADOW_OK);
        wire[0] ^= 1u;
        ASSERT(vcs_zcode_approved_reproducer_set_parse(
                   wire, wire_len, &parsed) == VCS_ZCODE_SHADOW_MAGIC);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        ASSERT(vcs_zcode_approved_reproducer_set_serialize(
                   &set, wire, sizeof(wire), &wire_len) ==
               VCS_ZCODE_SHADOW_OK);
        wire[8] = 2;
        ASSERT(vcs_zcode_approved_reproducer_set_parse(
                   wire, wire_len, &parsed) == VCS_ZCODE_SHADOW_VERSION);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        ASSERT(vcs_zcode_approved_reproducer_set_serialize(
                   &set, wire, sizeof(wire), &wire_len) ==
               VCS_ZCODE_SHADOW_OK);
        wire[12] = 1;
        ASSERT(vcs_zcode_approved_reproducer_set_parse(
                   wire, wire_len, &parsed) == VCS_ZCODE_SHADOW_RESERVED);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int shadow_set_rejection_test(void)
{
    int failures = 0;
    TEST("ZC23 approved reproducer set: duplicates, stale grants and actions fail closed") {
        struct vcs_zcode_approved_reproducer_set_v1 set, other;
        struct vcs_zcode_approved_reproducer_entry_v1 entry, found;
        ASSERT(shadow_set(&set));
        entry = set.entries[0];
        shadow_fill(entry.operator_group_root, 99);
        ASSERT(vcs_zcode_approved_reproducer_set_add(&set, &entry) ==
               VCS_ZCODE_SHADOW_DUPLICATE);
        shadow_entry(&entry, 60);
        memset(entry.action_root, 0, 32);
        ASSERT(vcs_zcode_approved_reproducer_set_add(&set, &entry) ==
               VCS_ZCODE_SHADOW_ACTION);
        shadow_entry(&entry, 60);
        entry.valid_from_epoch = entry.valid_through_epoch + 1u;
        ASSERT(vcs_zcode_approved_reproducer_set_add(&set, &entry) ==
               VCS_ZCODE_SHADOW_TIME);

        ASSERT(vcs_zcode_approved_reproducer_set_find(
                   &set, set.entries[0].signer_pubkey,
                   set.entries[0].action_root, 4, 4000, &found) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_approved_reproducer_set_find(
                   &set, set.entries[0].signer_pubkey,
                   set.entries[0].action_root, 9, 4000, &found) ==
               VCS_ZCODE_SHADOW_EPOCH);
        ASSERT(vcs_zcode_approved_reproducer_set_find(
                   &set, set.entries[0].signer_pubkey,
                   set.entries[0].action_root, 4, 999, &found) ==
               VCS_ZCODE_SHADOW_TIME);
        uint8_t wrong_action[32]; shadow_fill(wrong_action, 77);
        ASSERT(vcs_zcode_approved_reproducer_set_find(
                   &set, set.entries[0].signer_pubkey, wrong_action,
                   4, 4000, &found) == VCS_ZCODE_SHADOW_ACTION);

        other = set;
        other.flags &= (uint16_t)~VCS_ZCODE_SHADOW_NOT_OWNER_APPROVED;
        ASSERT(vcs_zcode_approved_reproducer_set_validate(&other) ==
               VCS_ZCODE_SHADOW_FLAGS);
        ASSERT(!vcs_zcode_score_offhost_reproducer_approved(
            set.entries[0].signer_pubkey));
        PASS();
    } _test_next:;
    return failures;
}

static int shadow_policy_codec_test(void)
{
    int failures = 0;
    TEST("ZC23 policy candidate: fixed simulation covenant and award table") {
        struct vcs_zcode_approved_reproducer_set_v1 set, wrong_set;
        struct vcs_zcode_policy_candidate_v1 policy, parsed, zero, changed;
        uint8_t wire[VCS_ZCODE_POLICY_CANDIDATE_WIRE_BYTES];
        uint8_t wire2[VCS_ZCODE_POLICY_CANDIDATE_WIRE_BYTES];
        uint8_t root_a[32], root_b[32];
        uint64_t award = UINT64_MAX;
        ASSERT(shadow_set(&set));
        memset(&policy, 0, sizeof(policy));
        ASSERT(shadow_policy(&policy, &set));
        ASSERT(vcs_zcode_policy_candidate_validate(&policy) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_policy_candidate_validate_set(&policy, &set) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_policy_candidate_serialize(&policy, wire) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_policy_candidate_parse(wire, sizeof(wire), &parsed) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_policy_candidate_serialize(&parsed, wire2) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(memcmp(wire, wire2, sizeof(wire)) == 0);
        ASSERT(vcs_zcode_policy_candidate_root(&policy, root_a) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_policy_candidate_root(&parsed, root_b) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(memcmp(root_a, root_b, 32) == 0);
        static const uint8_t root_kat[32] = {
            0xe6, 0x0c, 0xca, 0xb1, 0x2c, 0x6e, 0xbe, 0x6f,
            0xc5, 0x90, 0x8e, 0x39, 0x7b, 0x09, 0xb1, 0x84,
            0x7f, 0x44, 0x08, 0x84, 0x77, 0x78, 0xf3, 0xf4,
            0x22, 0xaf, 0x5e, 0x77, 0x76, 0xce, 0xdf, 0x77,
        };
        ASSERT(memcmp(root_a, root_kat, sizeof(root_kat)) == 0);
        ASSERT(vcs_zcode_policy_candidate_award_atoms(
                   &policy, VCS_ZCODE_CREATION_PUBLIC_SOURCE, &award) ==
               VCS_ZCODE_SHADOW_OK &&
               award == VCS_ZC23_SHADOW_PUBLIC_SOURCE_ATOMS);
        ASSERT(vcs_zcode_policy_candidate_award_atoms(
                   &policy, VCS_ZCODE_CREATION_SECURITY_FIX, &award) ==
               VCS_ZCODE_SHADOW_OK &&
               award == VCS_ZC23_SHADOW_BORN_RED_ATOMS);

        changed = policy;
        changed.flags &= (uint16_t)~VCS_ZCODE_SHADOW_SIMULATION_ONLY;
        ASSERT(vcs_zcode_policy_candidate_validate(&changed) ==
               VCS_ZCODE_SHADOW_FLAGS);
        changed = policy;
        changed.award_atoms[VCS_ZCODE_CREATION_PUBLIC_SOURCE - 1u]++;
        ASSERT(vcs_zcode_policy_candidate_validate(&changed) ==
               VCS_ZCODE_SHADOW_AMOUNT);
        wrong_set = set;
        shadow_fill(wrong_set.network_genesis_root, 91);
        ASSERT(vcs_zcode_policy_candidate_validate_set(&policy, &wrong_set) ==
               VCS_ZCODE_SHADOW_NETWORK);
        wrong_set = set;
        wrong_set.entries[0].operator_group_root[0] ^= 1u;
        ASSERT(vcs_zcode_policy_candidate_validate_set(&policy, &wrong_set) ==
               VCS_ZCODE_SHADOW_POLICY);

        memset(&zero, 0, sizeof(zero));
        for (size_t cut = 0; cut < sizeof(wire); cut++) {
            ASSERT(vcs_zcode_policy_candidate_parse(wire, cut, &parsed) !=
                   VCS_ZCODE_SHADOW_OK);
            ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        }
        ASSERT(vcs_zcode_policy_candidate_parse(wire, sizeof(wire) - 1u,
                                                &parsed) !=
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_policy_candidate_serialize(&policy, wire) ==
               VCS_ZCODE_SHADOW_OK);
        wire[0] ^= 1u;
        ASSERT(vcs_zcode_policy_candidate_parse(wire, sizeof(wire), &parsed) ==
               VCS_ZCODE_SHADOW_MAGIC);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        ASSERT(vcs_zcode_policy_candidate_serialize(&policy, wire) ==
               VCS_ZCODE_SHADOW_OK);
        wire[8] = 2;
        ASSERT(vcs_zcode_policy_candidate_parse(wire, sizeof(wire), &parsed) ==
               VCS_ZCODE_SHADOW_VERSION);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        ASSERT(vcs_zcode_policy_candidate_serialize(&policy, wire) ==
               VCS_ZCODE_SHADOW_OK);
        wire[224] = 1;
        ASSERT(vcs_zcode_policy_candidate_parse(wire, sizeof(wire), &parsed) ==
               VCS_ZCODE_SHADOW_RESERVED);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static void reproduction_request_fixture(
    struct vcs_zcode_reproduction_request_v1 *request)
{
    vcs_zcode_reproduction_request_init(request);
    uint8_t value = 1;
    shadow_fill(request->network_genesis_root, value++);
    shadow_fill(request->zc23_policy_root, value++);
    shadow_fill(request->task_root, value++);
    shadow_fill(request->candidate_root, value++);
    shadow_fill(request->package_root, value++);
    shadow_fill(request->release_root, value++);
    shadow_fill(request->recipe_root, value++);
    shadow_fill(request->dependency_lock_root, value++);
    shadow_fill(request->toolchain_capsule_root, value++);
    shadow_fill(request->reference_build_root, value++);
    shadow_fill(request->output_manifest_root, value++);
    vcs_zcode_score_action_root(VCS_ZCODE_SCORE_INDEPENDENT_REPRODUCTION,
                                request->action_root);
    shadow_fill(request->challenge_nonce, value++);
    shadow_fill(request->requester_contributor_binding_root, value++);
    request->created_unix = 1000;
    request->expires_unix = 4600;
    request->max_cpu_seconds = 600;
    request->max_processes = 8;
    request->max_memory_bytes = UINT64_C(1073741824);
    request->max_output_bytes = UINT64_C(67108864);
}

static int reproduction_request_codec_test(void)
{
    int failures = 0;
    TEST("ZC23 reproduction request: portable exact wire fails closed") {
        struct vcs_zcode_reproduction_request_v1 request, parsed, zero;
        uint8_t wire[VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES];
        uint8_t second[VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES];
        uint8_t root_a[32], root_b[32];
        reproduction_request_fixture(&request);
        ASSERT(vcs_zcode_reproduction_request_validate(&request) ==
               VCS_ZCODE_REPRODUCTION_OK);
        ASSERT(vcs_zcode_reproduction_request_serialize(&request, wire) ==
               VCS_ZCODE_REPRODUCTION_OK);
        ASSERT(vcs_zcode_reproduction_request_parse(wire, sizeof(wire),
                                                    &parsed) ==
               VCS_ZCODE_REPRODUCTION_OK);
        ASSERT(vcs_zcode_reproduction_request_serialize(&parsed, second) ==
               VCS_ZCODE_REPRODUCTION_OK);
        ASSERT(memcmp(wire, second, sizeof(wire)) == 0);
        ASSERT(vcs_zcode_reproduction_request_root(&request, root_a) ==
               VCS_ZCODE_REPRODUCTION_OK);
        ASSERT(vcs_zcode_reproduction_request_root(&parsed, root_b) ==
               VCS_ZCODE_REPRODUCTION_OK);
        ASSERT(memcmp(root_a, root_b, 32) == 0);
        static const uint8_t root_kat[32] = {
            0x84, 0x8a, 0xf5, 0xd5, 0xf2, 0x9c, 0x50, 0x59,
            0x18, 0x40, 0x3a, 0x2d, 0xaf, 0x61, 0xfa, 0x86,
            0x4b, 0xbe, 0x36, 0x78, 0x7b, 0x39, 0x48, 0xd0,
            0xbb, 0xa7, 0xe5, 0xbe, 0x05, 0x92, 0xea, 0xbb,
        };
        ASSERT(memcmp(root_a, root_kat, sizeof(root_kat)) == 0);

        memset(&zero, 0, sizeof(zero));
        for (size_t cut = 0; cut < sizeof(wire); cut++) {
            ASSERT(vcs_zcode_reproduction_request_parse(wire, cut, &parsed) !=
                   VCS_ZCODE_REPRODUCTION_OK);
            ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        }
        uint8_t malformed[VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES + 1u];
        memcpy(malformed, wire, sizeof(wire)); malformed[sizeof(wire)] = 0;
        ASSERT(vcs_zcode_reproduction_request_parse(
                   malformed, sizeof(malformed), &parsed) ==
               VCS_ZCODE_REPRODUCTION_WIRE_SIZE);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        memcpy(malformed, wire, sizeof(wire)); malformed[0] ^= 1u;
        ASSERT(vcs_zcode_reproduction_request_parse(
                   malformed, sizeof(wire), &parsed) ==
               VCS_ZCODE_REPRODUCTION_MAGIC);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        memcpy(malformed, wire, sizeof(wire)); malformed[13] = 1u;
        ASSERT(vcs_zcode_reproduction_request_parse(
                   malformed, sizeof(wire), &parsed) ==
               VCS_ZCODE_REPRODUCTION_RESERVED);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        request.flags &= (uint16_t)~VCS_ZCODE_REPRODUCTION_SIMULATION_ONLY;
        ASSERT(vcs_zcode_reproduction_request_validate(&request) ==
               VCS_ZCODE_REPRODUCTION_FLAGS);
        reproduction_request_fixture(&request);
        memset(request.challenge_nonce, 0, 32);
        ASSERT(vcs_zcode_reproduction_request_validate(&request) ==
               VCS_ZCODE_REPRODUCTION_ROOT);
        reproduction_request_fixture(&request);
        request.action_root[0] ^= 1u;
        ASSERT(vcs_zcode_reproduction_request_validate(&request) ==
               VCS_ZCODE_REPRODUCTION_ACTION);
        reproduction_request_fixture(&request);
        request.confinement = 1;
        ASSERT(vcs_zcode_reproduction_request_validate(&request) ==
               VCS_ZCODE_REPRODUCTION_CONFINEMENT);
        reproduction_request_fixture(&request);
        request.max_memory_bytes = UINT64_MAX;
        ASSERT(vcs_zcode_reproduction_request_validate(&request) ==
               VCS_ZCODE_REPRODUCTION_BUDGET);
        reproduction_request_fixture(&request);
        request.expires_unix = request.created_unix;
        ASSERT(vcs_zcode_reproduction_request_validate(&request) ==
               VCS_ZCODE_REPRODUCTION_TIME);
        PASS();
    } _test_next:;
    return failures;
}

static int reproduction_request_command_test(void)
{
    int failures = 0;
    TEST("ZC23 reproduction challenge: plan is noncreating and commit is idempotent") {
        struct vcs_zcode_reproduction_request_v1 request;
        uint8_t wire[VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES];
        char hex[VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES * 2u + 1u];
        char workspace[256];
        reproduction_request_fixture(&request);
        ASSERT(vcs_zcode_reproduction_request_serialize(&request, wire) ==
               VCS_ZCODE_REPRODUCTION_OK);
        zcl_hex_encode(wire, sizeof(wire), hex);
        test_fmt_tmpdir(workspace, sizeof(workspace), "zcode_reproduction",
                        "scratch");
        test_rm_rf(workspace);

        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "workspace", workspace));
        ASSERT(json_push_kv_str(&input, "request_hex", hex));
        ASSERT(json_push_kv_int(&input, "now_unix", 1200));
        struct zcl_command_request command = {.input = &input};
        struct zcl_command_reply plan, commit, repeated;
        zcl_command_reply_init(&plan, "zcl.test.reproduction.v1");
        zcl_native_handle_zcode_reproduction_challenge_plan(&command, &plan);
        ASSERT(plan.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(!json_get_bool(json_get(&plan.data, "persisted")));
        ASSERT(!json_get_bool(json_get(&plan.data, "token_exists")));
        ASSERT(access(workspace, F_OK) != 0);

        zcl_command_reply_init(&commit, "zcl.test.reproduction.v1");
        zcl_native_handle_zcode_reproduction_challenge_commit(
            &command, &commit);
        ASSERT(commit.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&commit.data, "persisted")));
        ASSERT(!json_get_bool(json_get(&commit.data, "funds_moved")));
        ASSERT(!json_get_bool(json_get(&commit.data, "custody_used")));
        ASSERT(access(workspace, F_OK) == 0);
        zcl_command_reply_init(&repeated, "zcl.test.reproduction.v1");
        zcl_native_handle_zcode_reproduction_challenge_commit(
            &command, &repeated);
        ASSERT(repeated.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(strcmp(json_get_str(json_get(&commit.data,
                                            "reproduction_request_root")),
                      json_get_str(json_get(&repeated.data,
                                            "reproduction_request_root"))) == 0);

        zcl_command_reply_free(&repeated);
        zcl_command_reply_free(&commit);
        zcl_command_reply_free(&plan);
        json_free(&input);
        test_rm_rf(workspace);
        PASS();
    } _test_next:;
    return failures;
}


enum { PQ_TEST_BODY = 240, PQ_TEST_WIRE = 16464 };
struct shadow_pq_fixture {
    struct zcode_reproduction_request_pq request;
    uint8_t pk[48], sk[96], wire[PQ_TEST_WIRE + 1u];
    size_t wire_len;
};

static bool shadow_pq_init(struct shadow_pq_fixture *f)
{
    uint8_t seed[72];
    memset(f, 0, sizeof(*f));
    memset(seed, 37, sizeof(seed));
    enum zcl_slhdsa_status status = zcl_slhdsa_keygen_internal(
        ZCL_SLHDSA_SHAKE_192S, seed, sizeof(seed), f->pk, sizeof(f->pk),
        f->sk, sizeof(f->sk));
    memory_cleanse(seed, sizeof(seed));
    if (status != ZCL_SLHDSA_OK) return false;
    shadow_fill(f->request.source_root, 1);
    shadow_fill(f->request.recipe_lock_root, 2);
    shadow_fill(f->request.expected_artifact_root, 3);
    memcpy(f->request.requester_pk, f->pk, sizeof(f->pk));
    f->request.requested_at_unix = 1000;
    f->request.deadline_unix = 2000;
    f->request.min_distinct_reproducers = 2;
    strcpy(f->request.target_triple, "x86_64-linux-gnu");
    return zcode_reproduction_request_pq_sign(&f->request, f->pk, f->sk,
        f->wire, PQ_TEST_WIRE, &f->wire_len);
}

static bool shadow_pq_rejected(const struct shadow_pq_fixture *f,
                               const uint8_t *wire, size_t len,
                               uint64_t now, const uint8_t *pin)
{
    struct zcode_reproduction_request_pq out, before;
    memset(&out, 0xa5, sizeof(out));
    before = out;
    return !zcode_reproduction_request_pq_verify(wire, len, now, pin, &out) &&
           memcmp(&out, &before, sizeof(out)) == 0 && f->wire_len == PQ_TEST_WIRE;
}

static int shadow_pq_roundtrip(struct shadow_pq_fixture *f)
{
    int failures = 0;
    TEST("S378 PQ request: exact roundtrip, pin, freshness and active binding") {
        struct zcode_reproduction_request_pq out;
        uint8_t wrong[48];
        memcpy(wrong, f->pk, sizeof(wrong)); wrong[0] ^= 1;
        ASSERT(f->wire_len == PQ_TEST_WIRE);
        ASSERT(!f->request.verified);
        ASSERT(!zcode_reproduction_request_pq_active(&f->request,
            f->request.source_root, f->request.recipe_lock_root, 1500));
        ASSERT(zcode_reproduction_request_pq_verify(f->wire, f->wire_len,
                                                   1000, f->pk, &out));
        ASSERT(out.verified);
        uint8_t second[PQ_TEST_WIRE];
        size_t second_len = 0;
        ASSERT(zcode_reproduction_request_pq_sign(&out, f->pk, f->sk,
            second, sizeof(second), &second_len));
        ASSERT(second_len == f->wire_len &&
               memcmp(second, f->wire, second_len) == 0);
        ASSERT(memcmp(out.source_root, f->request.source_root, 32) == 0);
        ASSERT(memcmp(out.recipe_lock_root, f->request.recipe_lock_root, 32) == 0);
        ASSERT(memcmp(out.expected_artifact_root,
                      f->request.expected_artifact_root, 32) == 0);
        ASSERT(memcmp(out.requester_pk, f->pk, 48) == 0);
        ASSERT(out.requested_at_unix == 1000 && out.deadline_unix == 2000);
        ASSERT(out.min_distinct_reproducers == 2);
        ASSERT(strcmp(out.target_triple, f->request.target_triple) == 0);
        ASSERT(zcode_reproduction_request_pq_active(&out, out.source_root,
                                                   out.recipe_lock_root, 2000));
        ASSERT(!zcode_reproduction_request_pq_active(&out, wrong,
                                                    out.recipe_lock_root, 1500));
        ASSERT(!zcode_reproduction_request_pq_active(&out, out.source_root,
                                                    wrong, 1500));
        ASSERT(!zcode_reproduction_request_pq_active(&out, out.source_root,
                                                    out.recipe_lock_root, 999));
        ASSERT(!zcode_reproduction_request_pq_active(&out, out.source_root,
                                                    out.recipe_lock_root, 2001));
        ASSERT(shadow_pq_rejected(f, f->wire, f->wire_len, 1500, wrong));
        ASSERT(shadow_pq_rejected(f, f->wire, f->wire_len, 999, f->pk));
        ASSERT(shadow_pq_rejected(f, f->wire, f->wire_len, 2001, f->pk));
        PASS();
    } _test_next:;
    return failures;
}

static int shadow_pq_wire_rejections(struct shadow_pq_fixture *f)
{
    int failures = 0;
    TEST("S378 PQ request: tamper, truncation, trailing bytes and domain replay") {
        uint8_t changed[PQ_TEST_WIRE + 1u];
        for (size_t cut = 0; cut < f->wire_len; ++cut)
            ASSERT(shadow_pq_rejected(f, f->wire, cut, 1500, f->pk));
        memcpy(changed, f->wire, f->wire_len); changed[PQ_TEST_WIRE] = 0;
        ASSERT(shadow_pq_rejected(f, changed, sizeof(changed), 1500, f->pk));
        static const size_t offsets[] = {0, 8, 10, 12, 44, 76, 108, 156,
                                         164, 172, 176, 239, 240, 16463};
        for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
            memcpy(changed, f->wire, f->wire_len); changed[offsets[i]] ^= 1;
            ASSERT(shadow_pq_rejected(f, changed, f->wire_len, 1500, f->pk));
        }
        memcpy(changed, f->wire, f->wire_len);
        size_t sig_len = 0;
        ASSERT(zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.zcode.reproduction_request.pq.v0", changed, PQ_TEST_BODY,
            f->sk, sizeof(f->sk), changed + PQ_TEST_BODY,
            PQ_TEST_WIRE-PQ_TEST_BODY, &sig_len));
        ASSERT(shadow_pq_rejected(f, changed, f->wire_len, 1500, f->pk));
        PASS();
    } _test_next:;
    return failures;
}

static bool shadow_pq_sign_refused(struct shadow_pq_fixture *f,
                                  struct zcode_reproduction_request_pq *request)
{
    uint8_t out[PQ_TEST_WIRE], before[PQ_TEST_WIRE];
    size_t len = 777;
    memset(out, 0x5a, sizeof(out)); memcpy(before, out, sizeof(out));
    return !zcode_reproduction_request_pq_sign(request, f->pk, f->sk,
        out, sizeof(out), &len) && len == 777 &&
        memcmp(out, before, sizeof(out)) == 0;
}

static int shadow_pq_fields(struct shadow_pq_fixture *f)
{
    int failures = 0;
    TEST("S378 PQ request: zero required fields and noncanonical triples") {
        struct zcode_reproduction_request_pq r;
        for (size_t i = 0; i < 4; ++i) {
            r = f->request;
            uint8_t *roots[] = {r.source_root, r.recipe_lock_root,
                               r.expected_artifact_root, r.requester_pk};
            memset(roots[i], 0, i == 3 ? 48 : 32);
            ASSERT(shadow_pq_sign_refused(f, &r));
        }
        r = f->request; r.requester_pk[0] ^= 1;
        ASSERT(shadow_pq_sign_refused(f, &r));
        r = f->request; r.deadline_unix = 0;
        ASSERT(shadow_pq_sign_refused(f, &r));
        r = f->request; r.deadline_unix = r.requested_at_unix - 1;
        ASSERT(shadow_pq_sign_refused(f, &r));
        r = f->request; r.min_distinct_reproducers = 0;
        ASSERT(shadow_pq_sign_refused(f, &r));
        static const char *const bad[] = {"", " x86_64-linux-gnu",
            "x86_64-linux-gnu ", "x86_64/linux/gnu", "x86_64\nlinux-gnu", "X86_64-linux-gnu", "x86.64-linux-gnu",
            "x86_64--gnu", "-linux-gnu", "x86_64-linux-"};
        for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
            r = f->request; memset(r.target_triple, 0, sizeof(r.target_triple));
            strcpy(r.target_triple, bad[i]);
            ASSERT(shadow_pq_sign_refused(f, &r));
        }
        r = f->request; memset(r.target_triple, 'a', sizeof(r.target_triple));
        ASSERT(shadow_pq_sign_refused(f, &r));
        r = f->request; r.target_triple[63] = 'x';
        ASSERT(shadow_pq_sign_refused(f, &r));
        PASS();
    } _test_next:;
    return failures;
}

static bool shadow_pq_sign_alias(struct shadow_pq_fixture *f, size_t a, size_t b)
{
    union { max_align_t align; uint8_t bytes[PQ_TEST_WIRE + 2048]; } arena;
    uint8_t before[sizeof(arena.bytes)];
    size_t offsets[] = {0, 512, 640, 1024, 768};
    offsets[b] = offsets[a];
    memset(arena.bytes, 0x5a, sizeof(arena.bytes));
    memcpy(arena.bytes, &f->request, sizeof(f->request));
    memcpy(arena.bytes + 512, f->pk, 48);
    memcpy(arena.bytes + 640, f->sk, 96);
    memcpy(before, arena.bytes, sizeof(before));
    bool ok = zcode_reproduction_request_pq_sign(
        (const void *)(arena.bytes + offsets[0]), arena.bytes + offsets[1],
        arena.bytes + offsets[2], arena.bytes + offsets[3], PQ_TEST_WIRE,
        (void *)(arena.bytes + offsets[4]));
    bool unchanged = !ok && memcmp(arena.bytes, before, sizeof(before)) == 0;
    memory_cleanse(arena.bytes, sizeof(arena.bytes));
    memory_cleanse(before, sizeof(before));
    return unchanged;
}

static int shadow_pq_aliases(struct shadow_pq_fixture *f)
{
    int failures = 0;
    TEST("S378 PQ request: every pointer pair and complete output capacity alias") {
        for (size_t a = 0; a < 5; ++a)
            for (size_t b = a + 1; b < 5; ++b)
                ASSERT(shadow_pq_sign_alias(f, a, b));
        uint8_t wire[PQ_TEST_WIRE + 1024], before[sizeof(wire)];
        memcpy(wire, f->wire, PQ_TEST_WIRE);
        memset(wire + PQ_TEST_WIRE, 0x5a, 1024);
        memcpy(before, wire, sizeof(wire));
        ASSERT(!zcode_reproduction_request_pq_verify(wire, PQ_TEST_WIRE,
            1500, f->pk, (void *)wire));
        ASSERT(memcmp(wire, before, sizeof(wire)) == 0);
        ASSERT(!zcode_reproduction_request_pq_verify(wire, PQ_TEST_WIRE,
            1500, wire + 108, (void *)(wire + PQ_TEST_WIRE)));
        ASSERT(memcmp(wire, before, sizeof(wire)) == 0);
        struct zcode_reproduction_request_pq out, saved;
        memset(&out, 0x5a, sizeof(out)); saved = out;
        ASSERT(!zcode_reproduction_request_pq_verify(wire, PQ_TEST_WIRE,
            1500, (const void *)&out, &out));
        ASSERT(memcmp(&out, &saved, sizeof(out)) == 0);
        size_t len = 888;
        ASSERT(!zcode_reproduction_request_pq_sign(&f->request, f->pk,
            f->sk, wire, PQ_TEST_WIRE - 1u, &len));
        ASSERT(len == 888 && memcmp(wire, before, sizeof(wire)) == 0);
        /* out_len lies beyond the wire but within the declared capacity. */
        ASSERT(!zcode_reproduction_request_pq_sign(&f->request, f->pk,
            f->sk, wire, sizeof(wire), (void *)(wire + PQ_TEST_WIRE)));
        ASSERT(memcmp(wire, before, sizeof(wire)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool shadow_pq_bad_secret(struct shadow_pq_fixture *f, size_t offset)
{
    uint8_t sk[96], out[PQ_TEST_WIRE], before[PQ_TEST_WIRE];
    size_t len = 777;
    memcpy(sk, f->sk, sizeof(sk)); sk[offset] ^= 1;
    memset(out, 0xa5, sizeof(out)); memcpy(before, out, sizeof(before));
    bool refused = !zcode_reproduction_request_pq_sign(&f->request,
        f->pk, sk, out, sizeof(out), &len) && len == 777 &&
        memcmp(out, before, sizeof(out)) == 0;
    memory_cleanse(sk, sizeof(sk));
    return refused;
}

static int shadow_pq_signed_fields(struct shadow_pq_fixture *f)
{
    int failures = 0;
    TEST("S378 PQ request: authenticated malformed fields and inconsistent secrets") {
        uint8_t changed[PQ_TEST_WIRE];
        static const size_t offsets[] = {12, 44, 76, 172, 176};
        static const size_t lengths[] = {32, 32, 32, 4, 64};
        for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
            size_t sig_len = 0;
            memcpy(changed, f->wire, sizeof(changed));
            memset(changed + offsets[i], 0, lengths[i]);
            ASSERT(zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
                ZCODE_REPRODUCTION_REQUEST_PQ_DOMAIN, changed, PQ_TEST_BODY,
                f->sk, sizeof(f->sk), changed + PQ_TEST_BODY,
                PQ_TEST_WIRE-PQ_TEST_BODY, &sig_len));
            ASSERT(shadow_pq_rejected(f, changed, sizeof(changed), 1500, f->pk));
        }
        ASSERT(shadow_pq_bad_secret(f, 48));
        ASSERT(shadow_pq_bad_secret(f, 0));
        struct zcode_reproduction_request_pq r = f->request, out;
        size_t len = 0;
        r.requested_at_unix = 0; r.deadline_unix = 0;
        ASSERT(zcode_reproduction_request_pq_sign(&r, f->pk, f->sk,
                                                 changed, sizeof(changed), &len));
        ASSERT(zcode_reproduction_request_pq_verify(changed, len, 0, NULL, &out));
        ASSERT(out.verified && out.requested_at_unix == 0);
        r.deadline_unix = UINT64_MAX;
        ASSERT(zcode_reproduction_request_pq_sign(&r, f->pk, f->sk,
                                                 changed, sizeof(changed), &len));
        ASSERT(zcode_reproduction_request_pq_verify(changed, len, UINT64_MAX,
                                                    NULL, &out));
        PASS();
    } _test_next:;
    return failures;
}

static int shadow_pq_tests(void)
{
    struct shadow_pq_fixture fixture;
    bool ready = shadow_pq_init(&fixture);
    int failures = 0;
    if (ready) {
        failures += shadow_pq_roundtrip(&fixture);
        failures += shadow_pq_wire_rejections(&fixture);
        failures += shadow_pq_fields(&fixture);
        failures += shadow_pq_signed_fields(&fixture);
        failures += shadow_pq_aliases(&fixture);
    } else {
        failures++;
        fprintf(stderr, "S378 deterministic PQ fixture initialization failed\n");
    }
    memory_cleanse(fixture.sk, sizeof(fixture.sk));
    return failures;
}

#include "vcs/zcode_shadow_election.h"

#include "core/uint256.h"
#include "crypto/sha3.h"
#include "keys/key.h"
#include "keys/pubkey.h"
#include "vcs/package_manifest.h"
#include "vcs/package_release.h"
#include "vcs/zcode_contributor_binding.h"
#include "vcs/zcode_continuity_policy.h"
#include "vcs/zcode_shadow_simulation.h"

#include <stdlib.h>

struct shadow_vertical_roots {
    uint8_t task[32], candidate[32], proof_policy[32], proof_set[32];
    uint8_t lane[32], score[32], package[32], release[32], license[32];
    uint8_t binding[32], continuity[32];
};

struct shadow_work_fixture {
    struct vcs_zcode_work_receipt_v1 receipt;
    uint8_t root[32];
};

struct shadow_score_fixture {
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_zcode_proof_policy_v1 policy;
    struct vcs_zcode_lane_receipt_v1 lane;
    struct shadow_work_fixture works[VCS_ZCODE_SCORE_UNITS];
    uint8_t lane_secret[32], lane_pubkey[32];
};

static const uint8_t shadow_author_pubkey[32] = {
    0xdb, 0x99, 0x5f, 0xe2, 0x51, 0x69, 0xd1, 0x41,
    0xca, 0xb9, 0xbb, 0xba, 0x92, 0xba, 0xa0, 0x1f,
    0x9f, 0x2e, 0x1e, 0xce, 0x7d, 0xf4, 0xcb, 0x2a,
    0xc0, 0x51, 0x90, 0xf3, 0x7f, 0xcc, 0x1f, 0x9d,
};

static const uint8_t shadow_work_pubkeys[VCS_ZCODE_SCORE_UNITS][32] = {
    {0xee, 0x93, 0xa4, 0xf6, 0x6f, 0x8d, 0x16, 0xb8,
     0x19, 0xbb, 0x9b, 0xeb, 0x9f, 0xfc, 0xcd, 0xfc,
     0xdc, 0x14, 0x12, 0xe8, 0x7f, 0xee, 0x6a, 0x32,
     0x4c, 0x2a, 0x99, 0xa1, 0xe0, 0xe6, 0x71, 0x48},
    {0xe2, 0x8a, 0x89, 0x70, 0x75, 0x33, 0x32, 0xbd,
     0x72, 0xfe, 0xf4, 0x13, 0xe6, 0xb0, 0xb2, 0xef,
     0x1b, 0x4a, 0xad, 0xda, 0x7a, 0xa2, 0xc1, 0x41,
     0xf2, 0x33, 0x71, 0x2a, 0x68, 0x76, 0xb3, 0x51},
    {0xd4, 0xee, 0xc1, 0x86, 0x9f, 0xb1, 0xb8, 0xa4,
     0xe8, 0x17, 0x51, 0x6a, 0xd5, 0xa9, 0x31, 0x55,
     0x7c, 0xb5, 0x68, 0x05, 0xc3, 0xeb, 0x16, 0xe8,
     0xf3, 0xa8, 0x03, 0xd6, 0x47, 0xdf, 0x78, 0x69},
    {0x77, 0x2c, 0x8a, 0x44, 0x2b, 0x7d, 0xb0, 0x6e,
     0x16, 0x6c, 0xfb, 0xc1, 0xcc, 0xbc, 0xbc, 0xde,
     0x6f, 0x3e, 0xba, 0x76, 0xa4, 0xe9, 0x8e, 0xf3,
     0xff, 0xc5, 0x19, 0x50, 0x22, 0x37, 0xd6, 0xef},
    {0x35, 0x3c, 0x8a, 0x7f, 0xee, 0xca, 0x38, 0xb2,
     0xc4, 0x53, 0x6e, 0x0b, 0xd2, 0x58, 0x6f, 0xdb,
     0x18, 0xd0, 0x70, 0xe5, 0x0e, 0x05, 0x9f, 0x1d,
     0x43, 0xf8, 0xbf, 0xef, 0xb9, 0x7a, 0x7c, 0xe1},
};

static const uint8_t shadow_lane_pubkey[32] = {
    0x6b, 0x73, 0x4a, 0x8e, 0xff, 0x24, 0x6f, 0xe7,
    0x34, 0xb3, 0x8d, 0x40, 0x46, 0xc1, 0x48, 0xee,
    0xe5, 0xf0, 0x4f, 0xe8, 0x7b, 0x3a, 0x0a, 0x42,
    0x39, 0x55, 0xa7, 0x79, 0x56, 0xde, 0x06, 0x6b,
};

static int shadow_work_compare(const void *left, const void *right)
{
    const struct shadow_work_fixture *a = left, *b = right;
    return memcmp(a->root, b->root, 32);
}

static bool shadow_release_store(const char *workspace,
                                 struct shadow_vertical_roots *roots)
{
    struct privkey secret = {.fValid = true, .fCompressed = true};
    struct pubkey publisher;
    memset(secret.vch, 0x31, 32);
    if (!privkey_get_pubkey(&secret, &publisher)) return false;
    struct vcs_package_release release;
    memset(&release, 0, sizeof(release));
    release.schema_version = VCS_PACKAGE_RELEASE_VERSION;
    strcpy(release.name, "commons/work");
    strcpy(release.semver, "0.1.0");
    memcpy(release.package_root, roots->package, 32);
    memcpy(release.publisher_pubkey, publisher.vch, 33);
    release.publisher_sequence = 1;
    strcpy(release.license, "MIT");
    shadow_fill(release.recipe_root, 0x51);
    strcpy(release.chain_id, "zclassic-main");
    uint8_t id[32];
    struct uint256 hash;
    unsigned char compact[COMPACT_SIGNATURE_SIZE];
    if (vcs_package_release_id(&release, id) != VCS_PACKAGE_RELEASE_OK)
        return false;
    memcpy(hash.data, id, 32);
    if (!privkey_sign_compact(&secret, &hash, compact)) return false;
    memcpy(release.signature, compact + 1, 64);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool ok = vcs_package_release_verify(&release) == VCS_PACKAGE_RELEASE_OK &&
        vcs_package_release_serialize(&release, &wire, &wire_len) ==
            VCS_PACKAGE_RELEASE_OK &&
        vcs_package_release_id(&release, roots->release) ==
            VCS_PACKAGE_RELEASE_OK;
    ok = ok && vcs_object_put_addressed(workspace, roots->release,
                                        wire, wire_len);
    free(wire);
    return ok;
}

static bool shadow_package_store(const char *workspace,
                                 struct shadow_vertical_roots *roots)
{
    static const uint8_t license[] = "MIT\n";
    uint8_t chunk_hash[32], *wire = NULL;
    size_t wire_len = 0;
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    bool ok = vcs_package_chunk_hash(license, sizeof(license) - 1u,
                                     chunk_hash) &&
        vcs_package_manifest_add(&manifest, "LICENSE", VCS_PACKAGE_MODE_FILE,
                                 sizeof(license) - 1u, chunk_hash, 1) &&
        vcs_package_manifest_root(&manifest, roots->package) &&
        vcs_package_file_hash(&manifest.files[0], roots->license) &&
        vcs_package_manifest_serialize(&manifest, &wire, &wire_len);
    ok = ok && vcs_object_put_addressed(workspace, roots->package,
                                        wire, wire_len) &&
        vcs_object_put_addressed(workspace, chunk_hash,
                                 license, sizeof(license) - 1u);
    free(wire);
    vcs_package_manifest_free(&manifest);
    return ok && shadow_release_store(workspace, roots);
}

static bool shadow_binding_store(
    const char *workspace, const uint8_t network[32],
    const uint8_t author_pubkey[32], const uint8_t author_secret[32],
    struct shadow_vertical_roots *roots)
{
    uint8_t zcl_secret[32];
    memset(zcl_secret, 0x42, sizeof(zcl_secret));
    struct privkey secret = {.fValid = true, .fCompressed = true};
    struct pubkey pubkey;
    memcpy(secret.vch, zcl_secret, 32);
    if (!privkey_get_pubkey(&secret, &pubkey)) return false;
    struct vcs_zcode_contributor_binding_v1 binding;
    memset(&binding, 0, sizeof(binding));
    binding.schema_version = VCS_ZCODE_CONTRIBUTOR_BINDING_VERSION;
    memcpy(binding.network_genesis_root, network, 32);
    memcpy(binding.zid_pubkey, author_pubkey, 32);
    memcpy(binding.zcl_pubkey, pubkey.vch, 33);
    struct key_id key_id = pubkey_get_id(&pubkey);
    memcpy(binding.zcl_key_id, key_id.id.data, 20);
    binding.sequence = 1;
    binding.issued_unix = 100;
    binding.expires_unix = 1000000;
    binding.operation = VCS_ZCODE_BINDING_ACTIVE;
    uint8_t wire[VCS_ZCODE_CONTRIBUTOR_BINDING_WIRE_BYTES];
    return vcs_zcode_contributor_binding_seal(
               &binding, author_secret, author_pubkey, zcl_secret) ==
            VCS_ZCODE_BINDING_OK &&
        vcs_zcode_contributor_binding_root(&binding, roots->binding) ==
            VCS_ZCODE_BINDING_OK &&
        vcs_zcode_contributor_binding_serialize(&binding, wire) ==
            VCS_ZCODE_BINDING_OK &&
        vcs_object_put_addressed(workspace, roots->binding, wire, sizeof(wire));
}

static bool shadow_continuity_policy_store(
    const char *workspace, const uint8_t network[32],
    const uint8_t author_pubkey[32], const uint8_t author_secret[32],
    struct shadow_vertical_roots *roots)
{
    struct vcs_zcode_continuity_policy_v1 policy;
    memset(&policy, 0, sizeof(policy));
    policy.schema_version = VCS_ZCODE_CONTINUITY_POLICY_VERSION;
    policy.event_mask = VCS_ZCODE_CONTINUITY_BORN_RED_FIX |
        VCS_ZCODE_CONTINUITY_SECURITY_FIX;
    policy.flags = VCS_ZCODE_CONTINUITY_NO_AUTHORITY |
        VCS_ZCODE_CONTINUITY_SIMULATION_ONLY;
    memcpy(policy.network_genesis_root, network, 32);
    shadow_fill(policy.zc23_token_or_simulation_root, 0xe1);
    memcpy(policy.patron_contributor_binding_root, roots->binding, 32);
    memcpy(policy.patron_zid_pubkey, author_pubkey, 32);
    memcpy(policy.package_root, roots->package, 32);
    memcpy(policy.current_release_root, roots->release, 32);
    shadow_fill(policy.from_capsule_root, 0xe2);
    shadow_fill(policy.to_capsule_root, 0x53);
    memcpy(policy.proof_policy_root, roots->proof_policy, 32);
    policy.maximum_cycles = 3;
    policy.per_cycle_cap_atoms = UINT64_C(250000000);
    policy.total_cap_atoms = UINT64_C(750000000);
    policy.created_unix = 1000;
    policy.expires_unix = 800000;
    policy.sequence = 1;
    uint8_t wire[VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES];
    return vcs_zcode_continuity_policy_seal(
               &policy, author_secret, author_pubkey) ==
            VCS_ZCODE_CONTINUITY_OK &&
        vcs_zcode_continuity_policy_root(&policy, roots->continuity) ==
            VCS_ZCODE_CONTINUITY_OK &&
        vcs_zcode_continuity_policy_serialize(&policy, wire) ==
            VCS_ZCODE_CONTINUITY_OK &&
        vcs_object_put_addressed(workspace, roots->continuity,
                                 wire, sizeof(wire));
}

static void shadow_proof_policy_fill(struct vcs_zcode_proof_policy_v1 *policy)
{
    memset(policy, 0, sizeof(*policy));
    policy->schema_version = VCS_ZCODE_DEV_VERSION;
    policy->required_proofs = VCS_ZCODE_PROOF_COMPILE |
        VCS_ZCODE_PROOF_TEST | VCS_ZCODE_PROOF_FUZZ |
        VCS_ZCODE_PROOF_REVIEW | VCS_ZCODE_PROOF_LOCAL_REPRODUCTION;
    policy->minimum_compile_receipts = 1;
    policy->minimum_test_receipts = 1;
    policy->minimum_fuzz_receipts = 1;
    policy->minimum_reviews = 1;
    policy->minimum_matching_receipts = 1;
    policy->flags = VCS_ZCODE_POLICY_INDEPENDENT_SIGNERS |
        VCS_ZCODE_POLICY_RELEASE_BYTE_IDENTITY;
    policy->deterministic_fuzz_seeds = 1;
    policy->audit_basis_points = 100;
    policy->maximum_proof_age_seconds = 3600;
}

static bool shadow_score_build(struct shadow_vertical_roots *roots,
                               const uint8_t author_pubkey[32],
                               struct shadow_score_fixture *fixture)
{
    memset(fixture, 0, sizeof(*fixture));
    shadow_proof_policy_fill(&fixture->policy);
    if (vcs_zcode_proof_policy_root(&fixture->policy, roots->proof_policy) !=
        VCS_ZCODE_DEV_OK) return false;
    fixture->task.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(fixture->task.source_root, roots->package, 32);
    shadow_fill(fixture->task.dependency_lock_root, 0x52);
    shadow_fill(fixture->task.toolchain_capsule_root, 0x53);
    shadow_fill(fixture->task.write_scope_root, 4);
    shadow_fill(fixture->task.acceptance_tests_root, 5);
    memcpy(fixture->task.proof_policy_root, roots->proof_policy, 32);
    shadow_fill(fixture->task.model_policy_root, 7);
    shadow_fill(fixture->task.goal_root, 8);
    fixture->task.capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    fixture->task.max_changed_files = 8;
    fixture->task.max_patch_bytes = 4096;
    fixture->task.max_context_bytes = 4096;
    fixture->task.max_cpu_seconds = 60;
    fixture->task.max_memory_bytes = 1024 * 1024;
    fixture->task.max_output_bytes = 1024 * 1024;
    fixture->task.expires_unix = 5000;
    if (vcs_zcode_task_root(&fixture->task, roots->task) != VCS_ZCODE_DEV_OK)
        return false;
    fixture->candidate.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(fixture->candidate.task_root, roots->task, 32);
    memcpy(fixture->candidate.base_source_root, roots->package, 32);
    shadow_fill(fixture->candidate.patch_root, 9);
    memcpy(fixture->candidate.candidate_source_root, roots->package, 32);
    shadow_fill(fixture->candidate.adapter_policy_root, 11);
    memcpy(fixture->candidate.author_pubkey, author_pubkey, 32);
    fixture->candidate.sequence = 1;
    fixture->candidate.created_unix = 1000;
    if (vcs_zcode_candidate_root(&fixture->candidate, roots->candidate) !=
        VCS_ZCODE_DEV_OK) return false;
    for (size_t i = 0; i < VCS_ZCODE_SCORE_UNITS; i++) {
        struct vcs_zcode_work_receipt_v1 *work = &fixture->works[i].receipt;
        work->schema_version = VCS_ZCODE_DEV_VERSION;
        memcpy(work->task_root, roots->task, 32);
        memcpy(work->candidate_root, roots->candidate, 32);
        vcs_zcode_score_action_root((enum vcs_zcode_score_unit)i,
                                    work->action_root);
        shadow_fill(work->input_root, (uint8_t)(20 + i));
        shadow_fill(work->output_root, (uint8_t)(30 + i));
        memcpy(work->proof_policy_root, roots->proof_policy, 32);
        memcpy(work->toolchain_capsule_root,
               fixture->task.toolchain_capsule_root, 32);
        shadow_fill(work->lease_id, (uint8_t)(40 + i));
        struct sha3_256_ctx sha;
        static const char domain[] = "zcl.zcode.selfhost_vertical_evidence.v1";
        sha3_256_init(&sha);
        sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
        sha3_256_write(&sha, roots->package, 32);
        sha3_256_write(&sha, work->action_root, 32);
        sha3_256_finalize(&sha, work->evidence_root);
        shadow_fill(work->confinement_root, (uint8_t)(60 + i));
        static const uint8_t kinds[VCS_ZCODE_SCORE_UNITS] = {
            VCS_ZCODE_WORK_REVIEW, VCS_ZCODE_WORK_TEST,
            VCS_ZCODE_WORK_REPRODUCE, VCS_ZCODE_WORK_BUILD,
            VCS_ZCODE_WORK_BUILD,
        };
        work->work_kind = kinds[i];
        work->status = VCS_ZCODE_WORK_PASS;
        work->started_unix = 1100 + (int64_t)i;
        work->finished_unix = 1200 + (int64_t)i;
        uint8_t secret[32];
        shadow_fill(secret, (uint8_t)(70 + i));
        if (vcs_zcode_work_receipt_seal(
                work, secret, shadow_work_pubkeys[i]) != VCS_ZCODE_DEV_OK ||
            vcs_zcode_work_receipt_id(work, fixture->works[i].root) !=
                VCS_ZCODE_DEV_OK) return false;
    }
    qsort(fixture->works, VCS_ZCODE_SCORE_UNITS,
          sizeof(fixture->works[0]), shadow_work_compare);
    uint8_t proof_roots[VCS_ZCODE_SCORE_UNITS][32];
    for (size_t i = 0; i < VCS_ZCODE_SCORE_UNITS; i++)
        memcpy(proof_roots[i], fixture->works[i].root, 32);
    if (vcs_zcode_proof_set_root(proof_roots, VCS_ZCODE_SCORE_UNITS,
                                 roots->proof_set) != VCS_ZCODE_DEV_OK)
        return false;
    fixture->lane.schema_version = VCS_ZCODE_DEV_VERSION;
    fixture->lane.lane = VCS_ZCODE_LANE_PROVEN;
    memcpy(fixture->lane.source_root, roots->package, 32);
    memcpy(fixture->lane.task_root, roots->task, 32);
    memcpy(fixture->lane.candidate_root, roots->candidate, 32);
    memcpy(fixture->lane.proof_policy_root, roots->proof_policy, 32);
    memcpy(fixture->lane.proof_set_root, roots->proof_set, 32);
    shadow_fill(fixture->lane.prior_receipt_root, 90);
    fixture->lane.created_unix = 1400;
    shadow_fill(fixture->lane_secret, 91);
    memcpy(fixture->lane_pubkey, shadow_lane_pubkey, 32);
    return vcs_zcode_lane_receipt_seal(
               &fixture->lane, fixture->lane_secret, fixture->lane_pubkey) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_id(&fixture->lane, roots->lane) ==
            VCS_ZCODE_DEV_OK;
}

struct shadow_score_encoding {
    uint8_t proof_roots[VCS_ZCODE_SCORE_UNITS][32];
    struct vcs_zcode_work_receipt_v1 receipts[VCS_ZCODE_SCORE_UNITS];
    uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
    uint8_t candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
    uint8_t lane_wire[VCS_ZCODE_LANE_WIRE_BYTES];
    uint8_t proof_wire[VCS_ZCODE_PROOF_SET_WIRE_MAX];
    uint8_t score_wire[VCS_ZCODE_SCORE_WIRE_BYTES];
    size_t proof_len;
};

static bool shadow_score_encode(
    struct shadow_vertical_roots *roots,
    const struct shadow_score_fixture *fixture,
    struct shadow_score_encoding *encoding)
{
    memset(encoding, 0, sizeof(*encoding));
    for (size_t i = 0; i < VCS_ZCODE_SCORE_UNITS; i++) {
        memcpy(encoding->proof_roots[i], fixture->works[i].root, 32);
        encoding->receipts[i] = fixture->works[i].receipt;
    }
    uint8_t recipe[32];
    shadow_fill(recipe, 0x51);
    struct vcs_zcode_score_plan_input input = {
        .task = &fixture->task, .candidate = &fixture->candidate,
        .proof_policy = &fixture->policy, .proven_lane = &fixture->lane,
        .proof_receipt_roots = encoding->proof_roots,
        .work_receipts = encoding->receipts,
        .work_receipt_count = VCS_ZCODE_SCORE_UNITS,
        .package_root = roots->package, .release_root = roots->release,
        .recipe_root = recipe,
        .dependency_lock_root = fixture->task.dependency_lock_root,
        .api_capsule_root = fixture->task.toolchain_capsule_root,
    };
    struct vcs_zcode_score_receipt_v1 score;
    bool ok = vcs_zcode_score_plan(&input, &score) == VCS_ZCODE_SCORE_OK &&
        vcs_zcode_score_receipt_seal(&score, fixture->lane_secret,
                                     fixture->lane_pubkey) ==
            VCS_ZCODE_SCORE_OK &&
        vcs_zcode_score_receipt_id(&score, roots->score) == VCS_ZCODE_SCORE_OK;
    ok = ok && vcs_zcode_task_serialize(
            &fixture->task, encoding->task_wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_serialize(
            &fixture->candidate, encoding->candidate_wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_proof_policy_serialize(
            &fixture->policy, encoding->policy_wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_serialize(
            &fixture->lane, encoding->lane_wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_proof_set_serialize(
            encoding->proof_roots, VCS_ZCODE_SCORE_UNITS,
            encoding->proof_wire, sizeof(encoding->proof_wire),
            &encoding->proof_len) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_score_receipt_serialize(&score, encoding->score_wire) ==
            VCS_ZCODE_SCORE_OK;
    return ok;
}

static bool shadow_score_store(const char *workspace,
                               struct shadow_vertical_roots *roots,
                               const struct shadow_score_fixture *fixture)
{
    struct shadow_score_encoding encoding;
    bool ok = shadow_score_encode(roots, fixture, &encoding);
    ok = ok && vcs_object_put_addressed(
            workspace, roots->task, encoding.task_wire,
            sizeof(encoding.task_wire)) &&
        vcs_object_put_addressed(
            workspace, roots->candidate, encoding.candidate_wire,
            sizeof(encoding.candidate_wire)) &&
        vcs_object_put_addressed(
            workspace, roots->proof_policy, encoding.policy_wire,
            sizeof(encoding.policy_wire)) &&
        vcs_object_put_addressed(workspace, roots->proof_set,
                                 encoding.proof_wire, encoding.proof_len) &&
        vcs_object_put_addressed(workspace, roots->lane,
                                 encoding.lane_wire, sizeof(encoding.lane_wire)) &&
        vcs_object_put_addressed(workspace, roots->score,
                                 encoding.score_wire,
                                 sizeof(encoding.score_wire));
    for (size_t i = 0; ok && i < VCS_ZCODE_SCORE_UNITS; i++) {
        uint8_t work_wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        ok = vcs_zcode_work_receipt_serialize(
                &encoding.receipts[i], work_wire) == VCS_ZCODE_DEV_OK &&
            vcs_object_put_addressed(workspace, encoding.proof_roots[i],
                                     work_wire, sizeof(work_wire));
    }
    return ok;
}

static bool shadow_continuity_store(
    const char *workspace,
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_CREATION_ATTRIBUTION_WIRE_BYTES];
    return vcs_zcode_creation_attribution_serialize(attribution, wire) ==
            VCS_ZCODE_CREATION_OK &&
        vcs_zcode_creation_attribution_root(attribution, root) ==
            VCS_ZCODE_CREATION_OK &&
        vcs_object_put_addressed(workspace, root, wire, sizeof(wire));
}

static bool shadow_attribution_fill(
    struct vcs_zcode_creation_attribution_v1 *attribution,
    const struct vcs_zcode_policy_candidate_v1 *policy,
    const uint8_t policy_root[32], const uint8_t branch_root[32],
    const struct shadow_vertical_roots *roots)
{
    memset(attribution, 0, sizeof(*attribution));
    attribution->schema_version = VCS_ZCODE_CREATION_ATTRIBUTION_VERSION;
    attribution->category = VCS_ZCODE_CREATION_SECURITY_FIX;
    attribution->lineage_kind = VCS_ZCODE_CREATION_LINEAGE_CONTINUITY_POLICY;
    memcpy(attribution->lineage_root, roots->continuity, 32);
    attribution->epoch = 0;
    attribution->challenge_opening_height = 0;
    attribution->challenge_maturity_height = VCS_ZC23_CHALLENGE_BLOCKS;
    attribution->challenge_opening_mtp = 1000;
    attribution->challenge_maturity_mtp = 1000 + VCS_ZC23_CHALLENGE_SECONDS;
    attribution->created_unix = attribution->challenge_maturity_mtp;
    memcpy(attribution->network_genesis_root, policy->network_genesis_root, 32);
    memcpy(attribution->zc23_policy_root, policy_root, 32);
    memcpy(attribution->contributor_binding_root, roots->binding, 32);
    memcpy(attribution->task_root, roots->task, 32);
    memcpy(attribution->candidate_root, roots->candidate, 32);
    memcpy(attribution->proof_policy_root, roots->proof_policy, 32);
    memcpy(attribution->proof_set_root, roots->proof_set, 32);
    memcpy(attribution->proven_lane_root, roots->lane, 32);
    memcpy(attribution->score_receipt_root, roots->score, 32);
    memcpy(attribution->package_root, roots->package, 32);
    memcpy(attribution->release_root, roots->release, 32);
    memcpy(attribution->license_evidence_root, roots->license, 32);
    return vcs_zcode_policy_candidate_award_atoms(
               policy, attribution->category, &attribution->award_atoms) ==
            VCS_ZCODE_SHADOW_OK &&
        vcs_zcode_shadow_fixture_anchor_root(
            policy_root, branch_root, 0, 1,
            attribution->challenge_opening_hash);
}

static int shadow_continuity_regression_test(void)
{
    int failures = 0;
    TEST("shadow epoch: canonical continuity equivocation fails closed") {
        char workspace[256];
        test_make_tmpdir(workspace, sizeof(workspace),
                         "zcode_shadow_continuity", "cas");
        ASSERT(vcs_object_store_init(workspace));
        struct vcs_zcode_approved_reproducer_set_v1 set;
        struct vcs_zcode_policy_candidate_v1 policy;
        ASSERT(shadow_set(&set));
        ASSERT(shadow_policy(&policy, &set));
        uint8_t policy_root[32], branch_root[32];
        uint8_t policy_wire[VCS_ZCODE_POLICY_CANDIDATE_WIRE_BYTES];
        ASSERT(vcs_zcode_policy_candidate_root(&policy, policy_root) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_zcode_policy_candidate_serialize(&policy, policy_wire) ==
               VCS_ZCODE_SHADOW_OK);
        ASSERT(vcs_object_put_addressed(workspace, policy_root,
                                        policy_wire, sizeof(policy_wire)));
        shadow_fill(branch_root, 0xd1);
        uint8_t author_secret[32], author_pubkey[32];
        shadow_fill(author_secret, 0x41);
        memcpy(author_pubkey, shadow_author_pubkey, 32);
        struct shadow_vertical_roots roots;
        memset(&roots, 0, sizeof(roots));
        ASSERT(shadow_package_store(workspace, &roots));
        ASSERT(shadow_binding_store(workspace, policy.network_genesis_root,
                                    author_pubkey, author_secret, &roots));
        struct shadow_score_fixture fixture;
        ASSERT(shadow_score_build(&roots, author_pubkey, &fixture));
        ASSERT(shadow_continuity_policy_store(
            workspace, policy.network_genesis_root,
            author_pubkey, author_secret, &roots));
        ASSERT(shadow_score_store(workspace, &roots, &fixture));
        struct vcs_zcode_creation_attribution_v1 second;
        ASSERT(shadow_attribution_fill(&second, &policy, policy_root,
                                       branch_root, &roots));
        uint8_t second_root[32];
        ASSERT_EQ(vcs_zcode_creation_attribution_validate(&second),
                  VCS_ZCODE_CREATION_OK);
        ASSERT(shadow_continuity_store(workspace, &second, second_root));
        struct vcs_zcode_shadow_epoch_input input = {
            .workspace = workspace, .policy_candidate_root = policy_root,
            .attribution_root = second_root, .fixture_branch_root = branch_root,
            .previous_epoch_creation_root = (const uint8_t[32]){0},
            .now_unix = second.created_unix,
        };
        struct vcs_zcode_shadow_epoch_plan unique_plan, equivocation_plan;
        enum vcs_zcode_shadow_simulation_error unique_error =
            vcs_zcode_shadow_epoch_plan_cas(&input, &unique_plan);
        vcs_zcode_shadow_epoch_plan_free(&unique_plan);
        struct vcs_zcode_creation_attribution_v1 first = second;
        first.category = VCS_ZCODE_CREATION_BORN_RED_FIX;
        shadow_fill(first.candidate_root, 0xe6);
        uint8_t first_root[32];
        ASSERT(shadow_continuity_store(workspace, &first, first_root));
        enum vcs_zcode_shadow_simulation_error equivocation_error =
            vcs_zcode_shadow_epoch_plan_cas(&input, &equivocation_plan);
        vcs_zcode_shadow_epoch_plan_free(&equivocation_plan);
        test_rm_rf(workspace);
        ASSERT_EQ(unique_error, VCS_ZCODE_SHADOW_SIMULATION_OK);
        ASSERT_EQ(equivocation_error, VCS_ZCODE_SHADOW_SIMULATION_DUPLICATE);
        PASS();
    } _test_next:;
    return failures;
}

static int shadow_election_capacity_regression_test(void)
{
    int failures = 0;
    TEST("shadow election: overflowing seat capacity is rejected before clearing") {
        struct vcs_c23_shadow_election_seat seat;
        struct vcs_c23_shadow_election_v1 election;
        size_t capacity = SIZE_MAX / sizeof(seat) + 1u;
        ASSERT_EQ(vcs_c23_shadow_election_build(
                      NULL, &seat, capacity, &election),
                  VCS_C23_SHADOW_ELECTION_LIMIT);
        PASS();
    } _test_next:;
    return failures;
}

int test_zcode_shadow_policy(void)
{
    int failures = 0;
    failures += shadow_set_codec_test();
    failures += shadow_set_rejection_test();
    failures += shadow_policy_codec_test();
    failures += reproduction_request_codec_test();
    failures += reproduction_request_command_test();
    failures += shadow_pq_tests();
    failures += shadow_continuity_regression_test();
    failures += shadow_election_capacity_regression_test();
    return failures;
}
