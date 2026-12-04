/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove ZC23 epoch creation-set accounting and byte-identical
 * rebuild-from-CAS of the Living Commons projection. */
#include "test/test_core.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_claim_epoch.h"
#include "vcs/zcode_commons_projection.h"
#include "vcs/zcode_creation_claim.h"
#include "vcs/zcode_creation_attribution.h"
#include "vcs/zcode_epoch_creation.h"
#include "slhdsa/slhdsa_envelope.h"
#include <stddef.h>
#include <string.h>
static void commons_fill(uint8_t out[32], uint8_t value)
{
    memset(out, value, 32);
}
/* A valid standalone attribution: exact challenge timing, policy-epoch 1. */
static void commons_attribution_fixture(
    struct vcs_zcode_creation_attribution_v1 *a, uint8_t fill_base,
    uint64_t award_atoms)
{
    memset(a, 0, sizeof(*a));
    a->schema_version = VCS_ZCODE_CREATION_ATTRIBUTION_VERSION;
    a->category = VCS_ZCODE_CREATION_PUBLIC_SOURCE;
    a->lineage_kind = VCS_ZCODE_CREATION_LINEAGE_NONE;
    a->epoch = 1;
    a->award_atoms = award_atoms;
    a->challenge_opening_height = 100;
    commons_fill(a->challenge_opening_hash, fill_base);
    a->challenge_opening_mtp = 1000;
    a->challenge_maturity_height = 8164;
    a->challenge_maturity_mtp = 605800;
    a->created_unix = 605801;
    commons_fill(a->network_genesis_root, (uint8_t)(fill_base + 1));
    commons_fill(a->zc23_policy_root, (uint8_t)(fill_base + 2));
    commons_fill(a->contributor_binding_root, (uint8_t)(fill_base + 3));
    commons_fill(a->task_root, (uint8_t)(fill_base + 4));
    commons_fill(a->candidate_root, (uint8_t)(fill_base + 5));
    commons_fill(a->proof_policy_root, (uint8_t)(fill_base + 6));
    commons_fill(a->proof_set_root, (uint8_t)(fill_base + 7));
    commons_fill(a->proven_lane_root, (uint8_t)(fill_base + 8));
    commons_fill(a->score_receipt_root, (uint8_t)(fill_base + 9));
    commons_fill(a->package_root, (uint8_t)(fill_base + 10));
    commons_fill(a->release_root, (uint8_t)(fill_base + 11));
    commons_fill(a->license_evidence_root, (uint8_t)(fill_base + 12));
}
static void commons_epoch_fixture(
    struct vcs_zcode_epoch_creation_set_v1 *set, uint64_t epoch,
    uint8_t previous_fill, uint8_t roots[][32], size_t count, uint64_t mint)
{
    vcs_zcode_epoch_creation_init(set);
    set->schema_version = VCS_ZCODE_EPOCH_CREATION_VERSION;
    set->epoch = epoch;
    set->emission_cap_atoms = UINT64_C(5000000000000); /* era-0 cap */
    set->actual_mint_atoms = mint;
    set->unissued_atoms = set->emission_cap_atoms - mint;
    commons_fill(set->network_genesis_root, 21);
    commons_fill(set->zc23_policy_root, 22);
    commons_fill(set->previous_epoch_creation_root, previous_fill);
    commons_fill(set->committee_evidence_snapshot_root, 24);
    set->opening_height = 100;
    commons_fill(set->opening_hash, 25);
    set->opening_mtp = 1000;
    set->maturity_height = 8164;
    commons_fill(set->maturity_hash, 26);
    set->maturity_mtp = 605800;
    set->attribution_roots = roots;
    set->attribution_count = count;
}
static bool commons_store_attribution(
    const char *workspace,
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    uint8_t root_out[32])
{
    uint8_t wire[VCS_ZCODE_CREATION_ATTRIBUTION_WIRE_BYTES];
    if (vcs_zcode_creation_attribution_serialize(attribution, wire) !=
            VCS_ZCODE_CREATION_OK ||
        vcs_zcode_creation_attribution_root(attribution, root_out) !=
            VCS_ZCODE_CREATION_OK)
        return false;
    return vcs_object_put_addressed(workspace, root_out, wire, sizeof(wire));
}
static bool commons_store_epoch(
    const char *workspace, struct vcs_zcode_epoch_creation_set_v1 *set,
    uint8_t root_out[32])
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_zcode_epoch_creation_serialize(set, &wire, &wire_len) !=
            VCS_ZCODE_EPOCH_CREATION_OK ||
        vcs_zcode_epoch_creation_root(set, root_out) !=
            VCS_ZCODE_EPOCH_CREATION_OK) {
        free(wire);
        return false;
    }
    bool stored = vcs_object_put_addressed(workspace, root_out, wire,
                                           wire_len);
    free(wire);
    return stored;
}
static void commons_claim_fixture(
    struct vcs_zcode_creation_claim_wire_v2 *claim, uint8_t value,
    uint64_t maturity_height, int64_t maturity_mtp, uint16_t flags)
{
    uint8_t seed[32];
    memset(claim, 0, sizeof(*claim));
    memset(seed, (uint8_t)(value + 31u), sizeof(seed));
    claim->schema_version = VCS_ZCODE_CREATION_CLAIM_V2_VERSION;
    claim->flags = flags;
    claim->category = value % VCS_ZCODE_COMMONS_CATEGORY_COUNT;
    commons_fill(claim->recipient_binding_root, value);
    commons_fill(claim->workspace_lineage_root, (uint8_t)(value + 1u));
    commons_fill(claim->semantic_lineage_root, (uint8_t)(value + 2u));
    commons_fill(claim->evidence_root, (uint8_t)(value + 3u));
    commons_fill(claim->commons_admission_root, (uint8_t)(value + 4u));
    claim->maturity_height = maturity_height;
    claim->maturity_mtp = maturity_mtp;
    (void)vcs_zcode_creation_claim_wire_v2_sign(claim, seed);
}
static bool commons_store_claim(
    const char *workspace,
    const struct vcs_zcode_creation_claim_wire_v2 *claim,
    uint8_t root_out[32])
{
    uint8_t wire[VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES];
    size_t wire_len = 0;
    return vcs_zcode_creation_claim_wire_v2_encode(
               claim, wire, sizeof(wire), &wire_len) ==
               VCS_ZCODE_CREATION_CLAIM_OK &&
           vcs_zcode_creation_claim_wire_v2_root(claim, root_out) ==
               VCS_ZCODE_CREATION_CLAIM_OK &&
           vcs_object_put_addressed(workspace, root_out, wire, wire_len);
}
static int creation_claim_object_test(void)
{
    int failures = 0;
    TEST("signed creation claim has canonical bytes and fails closed") {
        struct vcs_zcode_creation_claim_wire_v2 claim;
        commons_claim_fixture(&claim, 9, 1234, 5678,
                              VCS_ZCODE_CLAIM_V2_REQUIRED_FLAGS);
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_validate(&claim),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        uint8_t first[VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES];
        uint8_t second[VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES];
        size_t first_len = 0, second_len = 0;
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_encode(
                      &claim, first, sizeof(first), &first_len),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        ASSERT_EQ(first_len, VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES);
        struct vcs_zcode_creation_claim_wire_v2 parsed;
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_decode(
                      &parsed, first, first_len),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_encode(
                      &parsed, second, sizeof(second), &second_len),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        ASSERT(first_len == second_len &&
               memcmp(first, second, first_len) == 0);
        uint8_t root_a[32], root_b[32];
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_root(&claim, root_a),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_root(&parsed, root_b),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        ASSERT(memcmp(root_a, root_b, sizeof(root_a)) == 0);
        uint8_t expected_root[32];
        char claim_root_hex[65];
        zcl_hex_encode(root_a, sizeof(root_a), claim_root_hex);
        printf("creation_claim.v2=%s\n", claim_root_hex);
        ASSERT(zcl_hex_decode(VCS_ZCODE_CREATION_CLAIM_KAT_ROOT,
                              expected_root, sizeof(expected_root)));
        ASSERT(memcmp(root_a, expected_root, sizeof(root_a)) == 0);
        for (size_t cut = 0; cut < first_len; cut++)
            ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_decode(
                          &parsed, first, cut),
                      VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE);
        first[first_len - 1u] ^= 1u;
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_decode(
                      &parsed, first, first_len),
                  VCS_ZCODE_CREATION_CLAIM_SIGNATURE);
        struct vcs_zcode_creation_claim_wire_v2 zero = {0};
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        PASS();
    } _test_next:;
    return failures;
}
static int claim_epoch_object_test(void)
{
    int failures = 0;
    TEST("signed-claim epoch proposal has canonical fail-closed bytes") {
        struct vcs_zcode_creation_claim_wire_v2 wires[2];
        struct vcs_zcode_creation_claim_v2 claims[2];
        uint8_t claim_roots[2][32];
        for (size_t i = 0; i < 2; i++) {
            commons_claim_fixture(&wires[i], (uint8_t)(9u + i),
                                  (uint64_t)(100u + i), 1000 + (int64_t)i,
                                  VCS_ZCODE_CLAIM_V2_REQUIRED_FLAGS);
            ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_root(
                          &wires[i], claim_roots[i]),
                      VCS_ZCODE_CREATION_CLAIM_OK);
            vcs_zcode_creation_claim_wire_v2_selection(
                &wires[i], claim_roots[i], &claims[i]);
        }
        uint8_t policy_inputs[4][32];
        for (size_t i = 0; i < 4; i++)
            commons_fill(policy_inputs[i], (uint8_t)(0xd0u + i));
        struct vcs_zcode_policy_candidate_v2 policy;
        vcs_zcode_policy_candidate_v2_init(
            &policy, policy_inputs[0], policy_inputs[1], policy_inputs[2],
            policy_inputs[3]);
        uint8_t projection_root[32];
        commons_fill(projection_root, 0xe1);
        struct vcs_zcode_epoch_selection_v2 input = {
            .epoch = 1,
            .cutoff_height = 500,
            .cutoff_mtp = 5000,
            .epoch_capacity_atoms = 1000000000,
            .claims = claims,
            .claim_count = 2,
        };
        struct vcs_zcode_epoch_selection_result_v2 result;
        ASSERT_EQ(vcs_zcode_epoch_select_v2(&input, &policy, &result),
                  VCS_ZCODE_COMMONS_OK);
        ASSERT_EQ(result.selected_count, 2);
        uint8_t policy_root[32];
        ASSERT_EQ(vcs_zcode_policy_candidate_v2_root(&policy, policy_root),
                  VCS_ZCODE_COMMONS_OK);
        struct vcs_zcode_claim_epoch_proposal_v2 proposal;
        ASSERT_EQ(vcs_zcode_claim_epoch_from_selection(
                      &input, policy_root, projection_root, &result, &proposal),
                  VCS_ZCODE_CLAIM_EPOCH_OK);
        ASSERT_EQ(vcs_zcode_claim_epoch_validate(&proposal),
                  VCS_ZCODE_CLAIM_EPOCH_OK);
        uint8_t *wire = NULL, *second = NULL;
        size_t wire_len = 0, second_len = 0;
        ASSERT_EQ(vcs_zcode_claim_epoch_encode(&proposal, &wire, &wire_len),
                  VCS_ZCODE_CLAIM_EPOCH_OK);
        ASSERT_EQ(wire_len, VCS_ZCODE_CLAIM_EPOCH_HEADER_BYTES + 64u);
        struct vcs_zcode_claim_epoch_proposal_v2 parsed, zero;
        vcs_zcode_claim_epoch_init(&zero);
        for (size_t cut = 0; cut < wire_len; cut++) {
            ASSERT(vcs_zcode_claim_epoch_decode(&parsed, wire, cut) !=
                   VCS_ZCODE_CLAIM_EPOCH_OK);
            ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        }
        ASSERT_EQ(vcs_zcode_claim_epoch_decode(&parsed, wire, wire_len),
                  VCS_ZCODE_CLAIM_EPOCH_OK);
        ASSERT_EQ(vcs_zcode_claim_epoch_encode(&parsed, &second, &second_len),
                  VCS_ZCODE_CLAIM_EPOCH_OK);
        ASSERT(second_len == wire_len && memcmp(second, wire, wire_len) == 0);
        uint8_t root_a[32], root_b[32]; char root_hex[65];
        ASSERT_EQ(vcs_zcode_claim_epoch_root(&proposal, root_a),
                  VCS_ZCODE_CLAIM_EPOCH_OK);
        ASSERT_EQ(vcs_zcode_claim_epoch_root(&parsed, root_b),
                  VCS_ZCODE_CLAIM_EPOCH_OK);
        ASSERT(memcmp(root_a, root_b, 32) == 0);
        zcl_hex_encode(root_a, sizeof(root_a), root_hex);
        printf("claim_epoch_proposal.v2=%s\n", root_hex);
        uint8_t kat_root[32];
        ASSERT(zcl_hex_decode_lower(VCS_ZCODE_CLAIM_EPOCH_KAT_ROOT,
                                    kat_root, sizeof(kat_root)));
        ASSERT(memcmp(root_a, kat_root, sizeof(root_a)) == 0);
        wire[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_claim_epoch_decode(&zero, wire, wire_len),
                  VCS_ZCODE_CLAIM_EPOCH_MAGIC);
        wire[0] ^= 1u;
        wire[93] = 1u;
        ASSERT_EQ(vcs_zcode_claim_epoch_decode(&zero, wire, wire_len),
                  VCS_ZCODE_CLAIM_EPOCH_RESERVED);
        wire[93] = 0;
        struct vcs_zcode_claim_epoch_proposal_v2 mutated = proposal;
        memcpy(mutated.selected_claim_roots[1],
               mutated.selected_claim_roots[0], 32);
        ASSERT_EQ(vcs_zcode_claim_epoch_validate(&mutated),
                  VCS_ZCODE_CLAIM_EPOCH_DUPLICATE);
        memcpy(mutated.selected_claim_roots[1], claim_roots[1], 32);
        mutated.invalid_count++;
        ASSERT_EQ(vcs_zcode_claim_epoch_validate(&mutated),
                  VCS_ZCODE_CLAIM_EPOCH_COUNT);
        free(second);
        free(wire);
        vcs_zcode_claim_epoch_free(&parsed);
        vcs_zcode_claim_epoch_free(&proposal);
        PASS();
    } _test_next:;
    return failures;
}
static int commons_claim_projection_test(void)
{
    int failures = 0;
    TEST("signed claim projection rebuilds, orders and filters by cutoff") {
        char workspace[256];
        test_make_tmpdir(workspace, sizeof(workspace),
                         "zcode_commons_scratch_claim_projection", "valid");
        ASSERT(vcs_object_store_init(workspace));
        struct vcs_zcode_creation_claim_wire_v2 mature, future, retracted;
        commons_claim_fixture(&future, 12, 300, 3000,
                              VCS_ZCODE_CLAIM_V2_REQUIRED_FLAGS);
        commons_claim_fixture(&mature, 11, 100, 1000,
                              VCS_ZCODE_CLAIM_V2_REQUIRED_FLAGS);
        commons_claim_fixture(&retracted, 13, 200, 2000,
                              VCS_ZCODE_CLAIM_V2_REQUIRED_FLAGS |
                              VCS_ZCODE_CLAIM_V2_RETRACTED);
        uint8_t command_wire[VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES];
        size_t command_wire_len = 0;
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_encode(
                      &mature, command_wire, sizeof(command_wire),
                      &command_wire_len),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        char command_hex[VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES * 2u + 1u];
        zcl_hex_encode(command_wire, command_wire_len, command_hex);
        struct json_value claim_input;
        json_init(&claim_input);
        json_set_object(&claim_input);
        json_push_kv_str(&claim_input, "workspace", workspace);
        json_push_kv_str(&claim_input, "claim", command_hex);
        const struct zcl_command_spec *claim_plan_spec =
            zcl_command_registry_find(zcl_command_catalog(),
                                      "zcode.commons.claim.plan", NULL);
        char claim_why[160] = {0};
        ASSERT(claim_plan_spec);
        ASSERT(zcl_command_registry_input_validate(
            claim_plan_spec, &claim_input, claim_why, sizeof(claim_why)));
        struct zcl_command_request claim_request = {.input = &claim_input};
        struct zcl_command_reply claim_reply;
        zcl_command_reply_init(&claim_reply, "zcl.test.commons_claim.v2");
        zcl_native_handle_zcode_commons_claim_plan(
            &claim_request, &claim_reply);
        ASSERT_EQ(claim_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(!json_get_bool(json_get(&claim_reply.data, "persisted")));
        ASSERT(json_get_bool(json_get(&claim_reply.data,
                                      "signature_verified")));
        ASSERT_STR_EQ(json_get_str(json_get(&claim_reply.data,
                                            "next_command")),
                      "zcode commons claim commit");
        const char *planned_root =
            json_get_str(json_get(&claim_reply.data, "claim_root"));
        ASSERT(planned_root && strlen(planned_root) == 64);
        char planned_root_copy[65];
        memcpy(planned_root_copy, planned_root, sizeof(planned_root_copy));
        zcl_command_reply_free(&claim_reply);
        zcl_command_reply_init(&claim_reply, "zcl.test.commons_claim.v2");
        zcl_native_handle_zcode_commons_claim_commit(
            &claim_request, &claim_reply);
        ASSERT_EQ(claim_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&claim_reply.data, "persisted")));
        ASSERT(!json_get_bool(json_get(&claim_reply.data,
                                       "issuance_enabled")));
        ASSERT_STR_EQ(json_get_str(json_get(&claim_reply.data,
                                            "next_command")),
                      "zcode commons backlog");
        zcl_command_reply_free(&claim_reply);
        json_free(&claim_input);
        json_init(&claim_input);
        json_set_object(&claim_input);
        json_push_kv_str(&claim_input, "workspace", workspace);
        json_push_kv_str(&claim_input, "root", planned_root_copy);
        claim_request.input = &claim_input;
        zcl_command_reply_init(&claim_reply, "zcl.test.commons_claim.v2");
        zcl_native_handle_zcode_commons_claim_show(
            &claim_request, &claim_reply);
        ASSERT_EQ(claim_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&claim_reply.data, "persisted")));
        ASSERT(json_get_bool(json_get(&claim_reply.data,
                                      "selection_flags_eligible")));
        ASSERT_STR_EQ(json_get_str(json_get(&claim_reply.data, "claim_root")),
                      planned_root_copy);
        zcl_command_reply_free(&claim_reply);
        json_free(&claim_input);
        uint8_t roots[3][32];
        ASSERT(commons_store_claim(workspace, &future, roots[0]));
        ASSERT(commons_store_claim(workspace, &mature, roots[1]));
        ASSERT(commons_store_claim(workspace, &retracted, roots[2]));
        struct vcs_zcode_commons_projection *first =
            vcs_zcode_commons_projection_build(workspace);
        ASSERT(first);
        ASSERT(vcs_zcode_commons_claim_projection_ready(first));
        ASSERT_EQ(vcs_zcode_commons_projection_claim_count(first), 3);
        ASSERT_EQ(vcs_zcode_commons_projection_eligible_claim_count(
                      first, 250, 2500), 1);
        ASSERT_EQ(vcs_zcode_commons_projection_claim_at(first, 0)
                      ->maturity_height, 100);
        ASSERT_EQ(vcs_zcode_commons_projection_claim_at(first, 1)
                      ->maturity_height, 200);
        ASSERT_EQ(vcs_zcode_commons_projection_claim_at(first, 2)
                      ->maturity_height, 300);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        json_push_kv_str(&input, "workspace", workspace);
        json_push_kv_int(&input, "cutoff_height", 250);
        json_push_kv_int(&input, "cutoff_mtp", 2500);
        const struct zcl_command_spec *backlog_spec =
            zcl_command_registry_find(zcl_command_catalog(),
                                      "zcode.commons.backlog", NULL);
        char input_why[160] = {0};
        ASSERT(backlog_spec);
        ASSERT(zcl_command_registry_input_validate(
            backlog_spec, &input, input_why, sizeof(input_why)));
        struct zcl_command_request request = {.input = &input};
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.test.commons_backlog.v2");
        zcl_native_handle_zcode_commons_backlog(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "projection_ready")));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "claim_count")), 3);
        ASSERT_EQ(json_get_int(json_get(&reply.data,
                                        "eligible_claim_count")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data,
                                            "backlog_readiness")),
                      "ready:epoch_plan");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "next_command")),
                      "zcode commons schedule claim plan");
        ASSERT(!json_get_bool(json_get(&reply.data, "issuance_enabled")));
        ASSERT(!json_get_bool(json_get(&reply.data, "funds_moved")));
        zcl_command_reply_free(&reply);
        json_free(&input);
        /* The next action consumes these exact signed claims through the pure
         * v2 selector. It remains a plan: no CAS object or wallet state is
         * written, and future/retracted claims are named as invalid. */
        char root_hex[5][65];
        uint8_t policy_inputs[4][32];
        memset(root_hex[0], '0', 64); root_hex[0][64] = 0;
        for (size_t i = 0; i < 4; i++) {
            commons_fill(policy_inputs[i], (uint8_t)(0x70u + i));
            zcl_hex_encode(policy_inputs[i], 32, root_hex[i + 1u]);
        }
        json_init(&input); json_set_object(&input);
        json_push_kv_str(&input, "workspace", workspace);
        json_push_kv_int(&input, "epoch", 1);
        json_push_kv_int(&input, "cutoff_height", 250);
        json_push_kv_int(&input, "cutoff_mtp", 2500);
        json_push_kv_int(&input, "epoch_capacity_atoms", 1000000000);
        json_push_kv_str(&input, "previous_epoch_root", root_hex[0]);
        json_push_kv_str(&input, "network_genesis_root", root_hex[1]);
        json_push_kv_str(&input, "moderation_policy_root", root_hex[2]);
        json_push_kv_str(&input, "qualification_predicates_root",
                         root_hex[3]);
        json_push_kv_str(&input, "backlog_algorithm_root", root_hex[4]);
        const struct zcl_command_spec *epoch_plan_spec =
            zcl_command_registry_find(
                zcl_command_catalog(),
                "zcode.commons.schedule.claim.plan", NULL);
        memset(input_why, 0, sizeof(input_why));
        ASSERT(epoch_plan_spec);
        ASSERT(zcl_command_registry_input_validate(
            epoch_plan_spec, &input, input_why, sizeof(input_why)));
        request.input = &input;
        zcl_command_reply_init(&reply, "zcl.test.commons_claim_epoch.v2");
        zcl_native_handle_zcode_commons_schedule_claim_plan(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "pure_calculation")));
        ASSERT(json_get_bool(json_get(&reply.data, "simulation_only")));
        ASSERT(!json_get_bool(json_get(&reply.data, "persisted")));
        ASSERT(!json_get_bool(json_get(&reply.data, "issuance_enabled")));
        ASSERT(!json_get_bool(json_get(&reply.data, "wallet_used")));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "claim_count")), 3);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "selected_count")), 1);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "invalid_count")), 2);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "selected_atoms")),
                  25000000);
        ASSERT_EQ(json_get_int(json_get(&reply.data,
                                        "expired_capacity_atoms")),
                  975000000);
        ASSERT(json_get_bool(json_get(&reply.data,
                                      "selected_claims_complete")));
        ASSERT(strlen(json_get_str(json_get(&reply.data,
                                            "epoch_selection_root"))) == 64);
        ASSERT(strlen(json_get_str(json_get(&reply.data,
                                        "claim_epoch_proposal_root"))) == 64);
        char epoch_proposal_root_hex[65];
        memcpy(epoch_proposal_root_hex,
               json_get_str(json_get(&reply.data,
                                     "claim_epoch_proposal_root")),
               sizeof(epoch_proposal_root_hex));
        ASSERT_EQ(json_get_int(json_get(
                      &reply.data, "claim_epoch_proposal_bytes")),
                  VCS_ZCODE_CLAIM_EPOCH_HEADER_BYTES + 32);
        const struct json_value *selected =
            json_get(&reply.data, "selected_claims");
        ASSERT(selected && selected->type == JSON_ARR &&
               selected->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(selected, 0),
                                            "claim_root")),
                      planned_root_copy);
        zcl_command_reply_free(&reply);
        const struct zcl_command_spec *epoch_commit_spec =
            zcl_command_registry_find(
                zcl_command_catalog(),
                "zcode.commons.schedule.claim.commit", NULL);
        ASSERT(epoch_commit_spec);
        ASSERT(zcl_command_registry_input_validate(
            epoch_commit_spec, &input, input_why, sizeof(input_why)));
        zcl_command_reply_init(&reply, "zcl.test.commons_claim_epoch.v2");
        zcl_native_handle_zcode_commons_schedule_claim_commit(
            &request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "persisted")));
        ASSERT(!json_get_bool(json_get(&reply.data, "issuance_enabled")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &reply.data, "claim_epoch_proposal_root")),
                      epoch_proposal_root_hex);
        uint8_t epoch_proposal_root[32];
        ASSERT(zcl_hex_decode_lower(epoch_proposal_root_hex,
                                    epoch_proposal_root, 32));
        ASSERT(vcs_object_has(workspace, epoch_proposal_root));
        zcl_command_reply_free(&reply);
        struct json_value show_input;
        json_init(&show_input); json_set_object(&show_input);
        json_push_kv_str(&show_input, "workspace", workspace);
        json_push_kv_str(&show_input, "root", epoch_proposal_root_hex);
        const struct zcl_command_spec *epoch_show_spec =
            zcl_command_registry_find(
                zcl_command_catalog(),
                "zcode.commons.schedule.claim.show", NULL);
        ASSERT(epoch_show_spec);
        ASSERT(zcl_command_registry_input_validate(
            epoch_show_spec, &show_input, input_why, sizeof(input_why)));
        request.input = &show_input;
        zcl_command_reply_init(&reply, "zcl.test.commons_claim_epoch_show.v2");
        zcl_native_handle_zcode_commons_schedule_claim_show(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "pure_calculation")));
        ASSERT(json_get_bool(json_get(&reply.data, "canonical_proposal")));
        ASSERT(!json_get_bool(json_get(&reply.data,
                                       "current_selection_verified")));
        ASSERT(!json_get_bool(json_get(&reply.data, "issuance_enabled")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data,
                                            "verification_state")),
                      "canonical:selection_not_reconstructed");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "next_command")),
                      "zcode commons schedule claim verify");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &reply.data, "claim_epoch_proposal_root")),
                      epoch_proposal_root_hex);
        zcl_command_reply_free(&reply);
        json_free(&show_input);
        /* Verification reloads the committed bytes and reproduces every
         * projection, policy and selection binding from current CAS state. */
        struct json_value verify_input;
        json_init(&verify_input); json_set_object(&verify_input);
        json_push_kv_str(&verify_input, "workspace", workspace);
        json_push_kv_str(&verify_input, "proposal_root",
                         epoch_proposal_root_hex);
        json_push_kv_str(&verify_input, "network_genesis_root", root_hex[1]);
        json_push_kv_str(&verify_input, "moderation_policy_root", root_hex[2]);
        json_push_kv_str(&verify_input, "qualification_predicates_root",
                         root_hex[3]);
        json_push_kv_str(&verify_input, "backlog_algorithm_root", root_hex[4]);
        const struct zcl_command_spec *epoch_verify_spec =
            zcl_command_registry_find(
                zcl_command_catalog(),
                "zcode.commons.schedule.claim.verify", NULL);
        ASSERT(epoch_verify_spec);
        ASSERT(zcl_command_registry_input_validate(
            epoch_verify_spec, &verify_input, input_why, sizeof(input_why)));
        request.input = &verify_input;
        zcl_command_reply_init(&reply, "zcl.test.commons_claim_epoch_verify.v2");
        zcl_native_handle_zcode_commons_schedule_claim_verify(
            &request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "verified")));
        ASSERT(json_get_bool(json_get(&reply.data,
                                      "current_selection_verified")));
        ASSERT(json_get_bool(json_get(&reply.data, "canonical_proposal")));
        ASSERT(!json_get_bool(json_get(&reply.data, "issuance_enabled")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data,
                                            "verification_state")),
                      "verified:current_selection");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "next_command")),
                      "zcode commons backlog");
        ASSERT(json_get_bool(json_get(&reply.data,
                                      "restart_reconstructed")));
        ASSERT(json_get_bool(json_get(&reply.data, "bounded_load")));
        ASSERT(!json_get_bool(json_get(&reply.data, "issuance_enabled")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &reply.data, "claim_epoch_proposal_root")),
                      epoch_proposal_root_hex);
        zcl_command_reply_free(&reply);
        json_set_str((struct json_value *)json_get(
                         &verify_input, "moderation_policy_root"),
                     root_hex[1]);
        zcl_command_reply_init(&reply, "zcl.test.commons_claim_epoch_verify.v2");
        zcl_native_handle_zcode_commons_schedule_claim_verify(
            &request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "CLAIM_EPOCH_POLICY_MISMATCH");
        ASSERT_STR_EQ(reply.error.evidence,
                      "zcode.commons.schedule.claim.verify");
        zcl_command_reply_free(&reply);
        json_free(&verify_input);
        /* A commit refusal identifies the action the agent actually ran. */
        request.input = &input;
        json_set_str((struct json_value *)json_get(&input, "workspace"),
                     "/var/lib/zclassic23");
        zcl_command_reply_init(&reply, "zcl.test.commons_claim_epoch.v2");
        zcl_native_handle_zcode_commons_schedule_claim_commit(
            &request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "UNSAFE_PROPOSE_WORKSPACE");
        ASSERT_STR_EQ(reply.error.evidence,
                      "zcode.commons.schedule.claim.commit");
        zcl_command_reply_free(&reply);
        json_free(&input);
        uint8_t first_root[32], rebuilt_root[32];
        ASSERT(vcs_zcode_commons_claim_projection_root(first, first_root));
        vcs_zcode_commons_projection_free(first);
        struct vcs_zcode_commons_projection *rebuilt =
            vcs_zcode_commons_projection_build(workspace);
        ASSERT(rebuilt);
        ASSERT(vcs_zcode_commons_claim_projection_root(rebuilt,
                                                       rebuilt_root));
        ASSERT(memcmp(first_root, rebuilt_root, sizeof(first_root)) == 0);
        vcs_zcode_commons_projection_free(rebuilt);
        /* A newly admitted signed claim changes the projection root, so the
         * old proposal becomes explicitly stale instead of false-passing. */
        struct vcs_zcode_creation_claim_wire_v2 added;
        uint8_t added_root[32];
        commons_claim_fixture(&added, 14, 150, 1500,
                              VCS_ZCODE_CLAIM_V2_REQUIRED_FLAGS);
        ASSERT(commons_store_claim(workspace, &added, added_root));
        json_init(&verify_input); json_set_object(&verify_input);
        json_push_kv_str(&verify_input, "workspace", workspace);
        json_push_kv_str(&verify_input, "proposal_root",
                         epoch_proposal_root_hex);
        json_push_kv_str(&verify_input, "network_genesis_root", root_hex[1]);
        json_push_kv_str(&verify_input, "moderation_policy_root", root_hex[2]);
        json_push_kv_str(&verify_input, "qualification_predicates_root",
                         root_hex[3]);
        json_push_kv_str(&verify_input, "backlog_algorithm_root", root_hex[4]);
        request.input = &verify_input;
        zcl_command_reply_init(&reply, "zcl.test.commons_claim_epoch_verify.v2");
        zcl_native_handle_zcode_commons_schedule_claim_verify(
            &request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "CLAIM_EPOCH_PROJECTION_STALE");
        zcl_command_reply_free(&reply);
        json_free(&verify_input);
        test_rm_rf(workspace);
        char corrupt_workspace[256];
        test_make_tmpdir(corrupt_workspace, sizeof(corrupt_workspace),
                         "zcode_commons_scratch_claim_projection", "corrupt");
        ASSERT(vcs_object_store_init(corrupt_workspace));
        uint8_t wire[VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES];
        size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_encode(
                      &mature, wire, sizeof(wire), &wire_len),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        uint8_t address[32];
        ASSERT_EQ(vcs_zcode_creation_claim_wire_v2_root(&mature, address),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        wire[wire_len - 1u] ^= 1u;
        ASSERT(vcs_object_put_addressed(corrupt_workspace, address, wire,
                                        wire_len));
        rebuilt = vcs_zcode_commons_projection_build(corrupt_workspace);
        ASSERT(rebuilt);
        ASSERT(!vcs_zcode_commons_claim_projection_ready(rebuilt));
        ASSERT_EQ(vcs_zcode_commons_projection_claim_count(rebuilt), 0);
        uint8_t failure_root[32]; const char *failure_reason = NULL;
        ASSERT(vcs_zcode_commons_projection_first_failure(
            rebuilt, failure_root, &failure_reason));
        ASSERT(memcmp(failure_root, address, sizeof(address)) == 0);
        ASSERT_STR_EQ(failure_reason, "claim-root-wire-or-signature");
        vcs_zcode_commons_projection_free(rebuilt);
        test_rm_rf(corrupt_workspace);
        PASS();
    } _test_next:;
    return failures;
}
static int epoch_creation_accounting_test(void)
{
    int failures = 0;
    TEST("ZC23 epoch creation: accounting invariants and wire round-trip") {
        uint8_t roots[2][32];
        commons_fill(roots[0], 27);
        commons_fill(roots[1], 28);
        struct vcs_zcode_epoch_creation_set_v1 set;
        commons_epoch_fixture(&set, 1, 23, roots, 2, UINT64_C(375000000));
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&set),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        struct vcs_zcode_epoch_creation_set_v1 mutated = set;
        memset(mutated.previous_epoch_creation_root, 0, 32);
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_PREDECESSOR);
        mutated = set;
        mutated.epoch = 0; /* epoch 0 must not carry a predecessor */
        mutated.emission_cap_atoms = VCS_ZC23_INITIAL_SUPPLY_ATOMS;
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_PREDECESSOR);
        mutated = set;
        mutated.emission_cap_atoms++;
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_CAP);
        mutated = set;
        mutated.unissued_atoms++;
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_SUM);
        mutated = set;
        mutated.actual_mint_atoms = 0; /* mint of zero means no attributions */
        mutated.unissued_atoms = mutated.emission_cap_atoms;
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_SUM);
        mutated = set;
        mutated.attribution_count = VCS_ZCODE_EPOCH_CREATION_MAX_ATTRIBUTIONS + 1;
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_ORDER);
        uint8_t swapped[2][32];
        memcpy(swapped[0], roots[1], 32);
        memcpy(swapped[1], roots[0], 32);
        mutated = set;
        mutated.attribution_roots = swapped;
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_ORDER);
        uint8_t with_zero[2][32];
        memset(with_zero[0], 0, 32);
        memcpy(with_zero[1], roots[1], 32);
        mutated = set;
        mutated.attribution_roots = with_zero;
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_ORDER);
        mutated = set;
        mutated.attribution_count = 1;
        mutated.attribution_roots = NULL;
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_ORDER);
        mutated = set;
        mutated.maturity_height = 8163; /* below opening + challenge blocks */
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_TIME);
        mutated = set;
        mutated.maturity_mtp = 605799; /* below opening mtp + challenge secs */
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_TIME);
        mutated = set;
        mutated.opening_height = UINT64_MAX; /* checked-add must fire */
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&mutated),
                  VCS_ZCODE_EPOCH_CREATION_OVERFLOW);
        /* The frozen whole-token era curve. */
        uint64_t atoms = UINT64_MAX;
        ASSERT_EQ(vcs_zc23_policy_epoch_cap_atoms(0, &atoms),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT(atoms == VCS_ZC23_INITIAL_SUPPLY_ATOMS);
        ASSERT_EQ(vcs_zc23_policy_epoch_cap_atoms(208, &atoms),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT(atoms == UINT64_C(5000000000000));
        ASSERT_EQ(vcs_zc23_policy_epoch_cap_atoms(209, &atoms),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT(atoms == UINT64_C(2500000000000));
        ASSERT_EQ(vcs_zc23_policy_epoch_cap_atoms(3328, &atoms),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT(atoms == VCS_ZC23_ATOMS_PER_TOKEN);
        ASSERT_EQ(vcs_zc23_policy_epoch_cap_atoms(3329, &atoms),
                  VCS_ZCODE_EPOCH_CREATION_OK && atoms == 0);
        ASSERT_EQ(vcs_zc23_policy_epoch_cap_atoms(1, NULL),
                  VCS_ZCODE_EPOCH_CREATION_NULL);
        /* Two-attribution wire: round-trip is byte-exact, truncation fails. */
        uint8_t *wire = NULL, *second = NULL;
        size_t wire_len = 0, second_len = 0;
        ASSERT_EQ(vcs_zcode_epoch_creation_serialize(&set, &wire, &wire_len),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT(wire_len == VCS_ZCODE_EPOCH_CREATION_HEADER_BYTES + 64u);
        struct vcs_zcode_epoch_creation_set_v1 parsed, zero;
        vcs_zcode_epoch_creation_init(&zero);
        ASSERT_EQ(vcs_zcode_epoch_creation_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        vcs_zcode_epoch_creation_free(&parsed);
        for (size_t cut = 0; cut < wire_len; cut++) {
            ASSERT(vcs_zcode_epoch_creation_parse(wire, cut, &parsed) !=
                   VCS_ZCODE_EPOCH_CREATION_OK);
            ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        }
        ASSERT_EQ(vcs_zcode_epoch_creation_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT_EQ(vcs_zcode_epoch_creation_serialize(&parsed, &second,
                                                     &second_len),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT(second_len == wire_len && memcmp(wire, second, wire_len) == 0);
        uint8_t root_a[32], root_b[32];
        ASSERT_EQ(vcs_zcode_epoch_creation_root(&set, root_a),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT_EQ(vcs_zcode_epoch_creation_root(&parsed, root_b),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        ASSERT(memcmp(root_a, root_b, 32) == 0);
        vcs_zcode_epoch_creation_free(&parsed);
        wire[0] ^= 1;
        ASSERT_EQ(vcs_zcode_epoch_creation_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_EPOCH_CREATION_MAGIC);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        wire[0] ^= 1;
        wire[10] = 1; /* reserved u16 must stay zero */
        ASSERT_EQ(vcs_zcode_epoch_creation_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_EPOCH_CREATION_RESERVED);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        free(second);
        free(wire);
        vcs_zcode_epoch_creation_free(&parsed);
        PASS();
    } _test_next:;
    return failures;
}
struct epoch_callback_fixture {
    bool anchor_active;
    uint64_t opening_height;
    uint8_t opening_hash[32];
    uint64_t maturity_height;
    uint8_t maturity_hash[32];
    uint64_t award_atoms;
};
static bool epoch_test_anchor(void *opaque, uint64_t height,
                              const uint8_t hash[32])
{
    const struct epoch_callback_fixture *fixture = opaque;
    return fixture && fixture->anchor_active &&
           ((height == fixture->opening_height &&
             memcmp(hash, fixture->opening_hash, 32) == 0) ||
            (height == fixture->maturity_height &&
             memcmp(hash, fixture->maturity_hash, 32) == 0));
}
static bool epoch_test_duplicate(void *opaque,
                                 const uint8_t candidate_root[32],
                                 const uint8_t attribution_root[32])
{
    (void)opaque;
    (void)candidate_root;
    (void)attribution_root;
    return false;
}
static bool epoch_test_award(
    void *opaque, const struct vcs_zcode_creation_attribution_v1 *attribution,
    uint64_t *expected_atoms)
{
    const struct epoch_callback_fixture *fixture = opaque;
    (void)attribution;
    if (!fixture || !expected_atoms)
        return false;
    *expected_atoms = fixture->award_atoms;
    return true;
}
static int epoch_creation_verify_failclosed_test(void)
{
    int failures = 0;
    TEST("ZC23 epoch creation: CAS verification fails closed rung by rung") {
        char workspace[256];
        test_make_tmpdir(workspace, sizeof(workspace),
                         "zcode_scratch_epoch_verify", "empty");
        ASSERT(vcs_object_store_init(workspace));
        uint8_t roots[1][32];
        commons_fill(roots[0], 27);
        struct vcs_zcode_epoch_creation_set_v1 set;
        commons_epoch_fixture(&set, 1, 23, roots, 1, UINT64_C(125000000));
        ASSERT_EQ(vcs_zcode_epoch_creation_validate(&set),
                  VCS_ZCODE_EPOCH_CREATION_OK);
        struct epoch_callback_fixture callbacks;
        memset(&callbacks, 0, sizeof(callbacks));
        callbacks.anchor_active = true;
        callbacks.opening_height = set.opening_height;
        memcpy(callbacks.opening_hash, set.opening_hash, 32);
        callbacks.maturity_height = set.maturity_height;
        memcpy(callbacks.maturity_hash, set.maturity_hash, 32);
        callbacks.award_atoms = set.actual_mint_atoms;
        struct vcs_zcode_epoch_creation_validation_context context = {
            .workspace = workspace,
            .expected_network_genesis_root = set.network_genesis_root,
            .expected_zc23_policy_root = set.zc23_policy_root,
            .expected_previous_epoch_creation_root =
                set.previous_epoch_creation_root,
            .observed_actual_mint_atoms = set.actual_mint_atoms,
            .active_height = set.maturity_height,
            .active_mtp = set.maturity_mtp,
            .now_unix = 605801,
            .anchor_is_active = epoch_test_anchor,
            .contribution_is_duplicate = epoch_test_duplicate,
            .award_atoms_for_creation = epoch_test_award,
            .callback_opaque = &callbacks,
        };
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, NULL),
                  VCS_ZCODE_EPOCH_CREATION_CONTEXT);
        context.now_unix = 0;
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_CONTEXT);
        context.now_unix = 605801;
        context.anchor_is_active = NULL;
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_CONTEXT);
        context.anchor_is_active = epoch_test_anchor;
        context.contribution_is_duplicate = NULL;
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_CONTEXT);
        context.contribution_is_duplicate = epoch_test_duplicate;
        context.award_atoms_for_creation = NULL;
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_CONTEXT);
        context.award_atoms_for_creation = epoch_test_award;
        uint8_t zero_root[32] = {0};
        context.expected_previous_epoch_creation_root = zero_root;
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_PREDECESSOR);
        context.expected_previous_epoch_creation_root =
            set.previous_epoch_creation_root;
        context.observed_actual_mint_atoms = 1;
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_MINT);
        context.observed_actual_mint_atoms = set.actual_mint_atoms;
        context.active_height = set.maturity_height - 1;
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_IMMATURE);
        context.active_height = set.maturity_height;
        callbacks.anchor_active = false; /* anchor reorged off the chain */
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_REORG);
        callbacks.anchor_active = true;
        /* Context and chain facts pass; the attribution object is absent. */
        ASSERT_EQ(vcs_zcode_epoch_creation_verify_cas(&set, &context),
                  VCS_ZCODE_EPOCH_CREATION_CAS);
        test_rm_rf(workspace);
        PASS();
    } _test_next:;
    return failures;
}
static int commons_rebuild_identity_test(void)
{
    int failures = 0;
    TEST("ZC23 commons projection: rebuild from CAS is byte-identical") {
        char workspace[256];
        test_make_tmpdir(workspace, sizeof(workspace),
                         "zcode_commons_scratch_rebuild", "populated");
        ASSERT(vcs_object_store_init(workspace));
        struct vcs_zcode_creation_attribution_v1 first_attribution,
            second_attribution;
        commons_attribution_fixture(&first_attribution, 27,
                                    UINT64_C(125000000));
        commons_attribution_fixture(&second_attribution, 41,
                                    UINT64_C(250000000));
        uint8_t first_root[32], second_root[32];
        ASSERT(commons_store_attribution(workspace, &first_attribution,
                                         first_root));
        ASSERT(commons_store_attribution(workspace, &second_attribution,
                                         second_root));
        ASSERT(memcmp(first_root, second_root, 32) != 0);
        uint8_t ordered[2][32];
        if (memcmp(first_root, second_root, 32) < 0) {
            memcpy(ordered[0], first_root, 32);
            memcpy(ordered[1], second_root, 32);
        } else {
            memcpy(ordered[0], second_root, 32);
            memcpy(ordered[1], first_root, 32);
        }
        struct vcs_zcode_epoch_creation_set_v1 set;
        commons_epoch_fixture(&set, 1, 23, ordered, 2, UINT64_C(375000000));
        uint8_t epoch_root[32];
        ASSERT(commons_store_epoch(workspace, &set, epoch_root));
        struct vcs_zcode_commons_projection *first =
            vcs_zcode_commons_projection_build(workspace);
        struct vcs_zcode_commons_projection *second =
            vcs_zcode_commons_projection_build(workspace);
        ASSERT(first && second);
        ASSERT(vcs_zcode_commons_projection_status(first) ==
               VCS_ZCODE_COMMONS_PARTIAL);
        ASSERT(vcs_zcode_commons_projection_creation_count(first) == 2);
        ASSERT(vcs_zcode_commons_projection_epoch_count(first) == 1);
        ASSERT(vcs_zcode_commons_projection_attributed_atoms(first) ==
               UINT64_C(375000000));
        ASSERT(vcs_zcode_commons_projection_minted_atoms(first) ==
               UINT64_C(375000000));
        ASSERT(vcs_zcode_commons_projection_unissued_atoms(first) ==
               UINT64_C(5000000000000) - UINT64_C(375000000));
        const struct vcs_zcode_commons_creation_entry *creation_first =
            vcs_zcode_commons_projection_creation_at(first, 0);
        const struct vcs_zcode_commons_creation_entry *creation_second =
            vcs_zcode_commons_projection_creation_at(first, 1);
        const struct vcs_zcode_commons_epoch_entry *epoch =
            vcs_zcode_commons_projection_epoch_at(first, 0);
        ASSERT(creation_first && creation_second && epoch);
        ASSERT(vcs_zcode_commons_projection_creation_at(first, 2) == NULL);
        ASSERT(vcs_zcode_commons_projection_epoch_at(first, 1) == NULL);
        ASSERT(memcmp(creation_first->root, ordered[0], 32) == 0);
        ASSERT(memcmp(creation_second->root, ordered[1], 32) == 0);
        ASSERT(creation_first->epoch == 1 &&
               creation_second->epoch == 1);
        ASSERT(creation_first->category == VCS_ZCODE_CREATION_PUBLIC_SOURCE);
        ASSERT(creation_first->award_atoms +
                   creation_second->award_atoms ==
               UINT64_C(375000000));
        ASSERT(memcmp(epoch->root, epoch_root, 32) == 0);
        ASSERT(epoch->epoch == 1);
        ASSERT(epoch->cap_atoms == UINT64_C(5000000000000));
        ASSERT(epoch->minted_atoms == UINT64_C(375000000));
        ASSERT(epoch->unissued_atoms ==
               UINT64_C(5000000000000) - UINT64_C(375000000));
        ASSERT(epoch->attribution_count == 2);
        ASSERT(memcmp(epoch->previous_root,
                      set.previous_epoch_creation_root, 32) == 0);
        uint8_t failure_root[32];
        const char *failure_reason = NULL;
        ASSERT(!vcs_zcode_commons_projection_first_failure(
                   first, failure_root, &failure_reason));
        uint8_t first_projection_root[32], second_projection_root[32];
        ASSERT(vcs_zcode_commons_projection_root(
                   first, first_projection_root));
        ASSERT(vcs_zcode_commons_projection_root(
                   second, second_projection_root));
        ASSERT(memcmp(first_projection_root, second_projection_root,
                      32) == 0);
        vcs_zcode_commons_projection_free(second);
        vcs_zcode_commons_projection_free(first);
        test_rm_rf(workspace);
        PASS();
    } _test_next:;
    return failures;
}
static int commons_accounting_failures_test(void)
{
    int failures = 0;
    TEST("ZC23 commons projection: broken accounting is a named failure") {
        uint8_t failure_root[32];
        const char *failure_reason = NULL;
        /* Two epoch sets referencing the same attribution: the duplicate is
         * flagged, never double-counted silently. */
        char duplicate_workspace[256];
        test_make_tmpdir(duplicate_workspace, sizeof(duplicate_workspace),
                         "zcode_commons_scratch_failure", "duplicate");
        ASSERT(vcs_object_store_init(duplicate_workspace));
        struct vcs_zcode_creation_attribution_v1 attribution;
        commons_attribution_fixture(&attribution, 27, UINT64_C(125000000));
        uint8_t attribution_root[32];
        ASSERT(commons_store_attribution(duplicate_workspace, &attribution,
                                         attribution_root));
        uint8_t one_root[1][32];
        memcpy(one_root[0], attribution_root, 32);
        struct vcs_zcode_epoch_creation_set_v1 first_set, second_set;
        commons_epoch_fixture(&first_set, 1, 23, one_root, 1,
                              UINT64_C(125000000));
        commons_epoch_fixture(&second_set, 1, 29, one_root, 1,
                              UINT64_C(125000000));
        uint8_t first_epoch_root[32], second_epoch_root[32];
        ASSERT(commons_store_epoch(duplicate_workspace, &first_set,
                                   first_epoch_root));
        ASSERT(commons_store_epoch(duplicate_workspace, &second_set,
                                   second_epoch_root));
        ASSERT(memcmp(first_epoch_root, second_epoch_root, 32) != 0);
        struct vcs_zcode_commons_projection *projection =
            vcs_zcode_commons_projection_build(duplicate_workspace);
        ASSERT(projection);
        ASSERT(vcs_zcode_commons_projection_status(projection) ==
               VCS_ZCODE_COMMONS_PARTIAL);
        ASSERT(vcs_zcode_commons_projection_creation_count(projection) == 1);
        ASSERT(vcs_zcode_commons_projection_epoch_count(projection) == 2);
        ASSERT(vcs_zcode_commons_projection_first_failure(
                   projection, failure_root, &failure_reason));
        ASSERT(memcmp(failure_root, attribution_root, 32) == 0);
        ASSERT_STR_EQ(failure_reason, "duplicate-attribution");
        vcs_zcode_commons_projection_free(projection);
        test_rm_rf(duplicate_workspace);
        /* An epoch set referencing an attribution the CAS does not hold. */
        char missing_workspace[256];
        test_make_tmpdir(missing_workspace, sizeof(missing_workspace),
                         "zcode_commons_scratch_failure", "missing");
        ASSERT(vcs_object_store_init(missing_workspace));
        uint8_t absent[1][32];
        commons_fill(absent[0], 99);
        struct vcs_zcode_epoch_creation_set_v1 missing_set;
        commons_epoch_fixture(&missing_set, 1, 23, absent, 1,
                              UINT64_C(125000000));
        uint8_t missing_epoch_root[32];
        ASSERT(commons_store_epoch(missing_workspace, &missing_set,
                                   missing_epoch_root));
        projection = vcs_zcode_commons_projection_build(missing_workspace);
        ASSERT(projection);
        ASSERT(vcs_zcode_commons_projection_creation_count(projection) == 0);
        ASSERT(vcs_zcode_commons_projection_epoch_count(projection) == 1);
        ASSERT(vcs_zcode_commons_projection_attributed_atoms(projection) == 0);
        ASSERT(vcs_zcode_commons_projection_minted_atoms(projection) ==
               UINT64_C(125000000));
        ASSERT(vcs_zcode_commons_projection_first_failure(
                   projection, failure_root, &failure_reason));
        bool absent_is_lower =
            memcmp(absent[0], missing_epoch_root, 32) < 0;
        ASSERT(memcmp(failure_root,
                      absent_is_lower ? absent[0] : missing_epoch_root,
                      32) == 0);
        ASSERT_STR_EQ(failure_reason,
                      absent_is_lower ? "missing-attribution"
                                      : "epoch-attribution-mismatch");
        vcs_zcode_commons_projection_free(projection);
        test_rm_rf(missing_workspace);
        /* Minted atoms that do not equal the referenced awards. */
        char sum_workspace[256];
        test_make_tmpdir(sum_workspace, sizeof(sum_workspace),
                         "zcode_commons_scratch_failure", "sum");
        ASSERT(vcs_object_store_init(sum_workspace));
        ASSERT(commons_store_attribution(sum_workspace, &attribution,
                                         attribution_root));
        memcpy(one_root[0], attribution_root, 32);
        struct vcs_zcode_epoch_creation_set_v1 sum_set;
        commons_epoch_fixture(&sum_set, 1, 23, one_root, 1,
                              UINT64_C(125000001));
        uint8_t sum_epoch_root[32];
        ASSERT(commons_store_epoch(sum_workspace, &sum_set, sum_epoch_root));
        projection = vcs_zcode_commons_projection_build(sum_workspace);
        ASSERT(projection);
        ASSERT(vcs_zcode_commons_projection_first_failure(
                   projection, failure_root, &failure_reason));
        ASSERT(memcmp(failure_root, sum_epoch_root, 32) == 0);
        ASSERT_STR_EQ(failure_reason, "epoch-sum-mismatch");
        vcs_zcode_commons_projection_free(projection);
        test_rm_rf(sum_workspace);
        PASS();
    } _test_next:;
    return failures;
}
/* ── FIPS 205 SLH-DSA-SHAKE-192s creation claim (pq.v1) ─────────────────── */
/* Public ACVP keyGen SHAKE-192s tcId 51 test key, the vector test_appb_bundle.c pins. Its last 48 bytes are the public key. */
static const char creation_claim_pq_sk_hex[] =
    "8732621860e9a6e1887be55f7af692b98eb4c10b2599f94a"
    "d5cc9d6470d8b21136158e8b1710f1fbe03eced37ed4ac68"
    "53fc64d46d7e1653ebbb36ed5fbc12c6e7cef3cb756482c8"
    "c620452e864e8497e1b38a7b04449219acd9e4393f9c88ef";
enum {
    PQ_WIRE = VCS_ZCODE_CREATION_CLAIM_PQ_WIRE_BYTES,
    PQ_BODY = VCS_ZCODE_CREATION_CLAIM_PQ_BODY_BYTES, PQ_SIG = VCS_ZCODE_CREATION_CLAIM_PQ_SIG_BYTES, PQ_SENTINEL_LEN = 0x5a5a5a5a
};
struct creation_claim_pq_fixture {
    struct vcs_zcode_creation_claim_pq claim;
    uint8_t pk[VCS_ZCODE_CREATION_CLAIM_PQ_PK_BYTES];
    uint8_t sk[VCS_ZCODE_CREATION_CLAIM_PQ_SK_BYTES];
};
union creation_claim_pq_scratch {
    uint8_t bytes[PQ_WIRE + 64u];
    size_t words[(PQ_WIRE + 64u) / sizeof(size_t)];
    struct vcs_zcode_creation_claim_pq claim;
};
static bool creation_claim_pq_fixture(struct creation_claim_pq_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    if (!zcl_hex_decode_lower(creation_claim_pq_sk_hex, fx->sk, sizeof(fx->sk)))
        return false;
    memcpy(fx->pk, fx->sk + sizeof(fx->pk), sizeof(fx->pk));
    memset(fx->claim.work_root, 0x11, sizeof(fx->claim.work_root));
    memset(fx->claim.license_root, 0x22, sizeof(fx->claim.license_root));
    memcpy(fx->claim.creator_pk, fx->pk, sizeof(fx->pk));
    fx->claim.epoch_index = UINT64_C(0x0102030405060708);
    fx->claim.claimed_at_unix = UINT64_C(0x76543210fedcba98);
    strcpy(fx->claim.work_slug, "z23.hello-world_1");
    return true;
}
static bool creation_claim_pq_all(const uint8_t *bytes, size_t len,
                                  uint8_t value)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != value)
            return false;
    return true;
}
static enum vcs_zcode_creation_claim_error creation_claim_pq_sign_probe(
    const struct vcs_zcode_creation_claim_pq *claim, const uint8_t *pk,
    const uint8_t *sk, size_t out_cap, bool *untouched)
{
    static uint8_t out[PQ_WIRE];
    size_t out_len = PQ_SENTINEL_LEN;
    memset(out, 0xa5, sizeof(out));
    enum vcs_zcode_creation_claim_error error =
        vcs_zcode_creation_claim_pq_sign(claim, pk, sk, out, out_cap, &out_len);
    *untouched = out_len == PQ_SENTINEL_LEN &&
                 creation_claim_pq_all(out, sizeof(out), 0xa5);
    return error;
}
static enum vcs_zcode_creation_claim_error creation_claim_pq_verify_probe(
    const uint8_t *wire, size_t wire_len, const uint8_t *pin, bool *untouched)
{
    static struct vcs_zcode_creation_claim_pq out;
    memset(&out, 0xa5, sizeof(out));
    enum vcs_zcode_creation_claim_error error =
        vcs_zcode_creation_claim_pq_verify(wire, wire_len, pin, &out);
    *untouched = creation_claim_pq_all((const uint8_t *)&out, sizeof(out), 0xa5);
    return error;
}
#define ASSERT_PQ_SIGN(c, p, s, o, cap, len, code) \
    ASSERT_EQ(vcs_zcode_creation_claim_pq_sign(c, p, s, o, cap, len), \
              VCS_ZCODE_CREATION_CLAIM_##code)
#define ASSERT_PQ_VERIFY(w, len, pin, o, code) \
    ASSERT_EQ(vcs_zcode_creation_claim_pq_verify(w, len, pin, o), \
              VCS_ZCODE_CREATION_CLAIM_##code)
#define ASSERT_PQ_VERIFY_REFUSAL(w, len, pin, code) do { \
    ASSERT_EQ(creation_claim_pq_verify_probe(w, len, pin, &untouched), \
              VCS_ZCODE_CREATION_CLAIM_##code); \
    ASSERT(untouched); \
} while (0)
static int creation_claim_pq_sign_verify_test(void)
{
    struct creation_claim_pq_fixture fx;
    uint8_t wire[PQ_WIRE], again[PQ_WIRE + 64u];
    struct vcs_zcode_creation_claim_pq parsed;
    int failures = 0;
    TEST("FIPS 205 creation claim: sign, canonical wire and verify") {
        static const uint8_t epoch_le[8] = {8, 7, 6, 5, 4, 3, 2, 1};
        static const uint8_t claimed_le[8] = {0x98, 0xba, 0xdc, 0xfe,
                                              0x10, 0x32, 0x54, 0x76};
        uint8_t expected[PQ_BODY];
        uint8_t digest[32], kat[32], other[32] = {0};
        size_t wire_len = 0, again_len = 0;
        ASSERT(creation_claim_pq_fixture(&fx));
        ASSERT_PQ_SIGN(&fx.claim, fx.pk, fx.sk, wire, sizeof(wire), &wire_len, OK);
        ASSERT_EQ(wire_len, sizeof(wire));
        memset(expected, 0, sizeof(expected));
        memcpy(expected, "ZCCLPQ", 6);
        expected[6] = 1;
        expected[7] = 1;
        memset(expected + 8, 0x11, 32);
        memset(expected + 72, 0x22, 32);
        memcpy(expected + 104, fx.pk, 48);
        memcpy(expected + 152, epoch_le, 8);
        memcpy(expected + 160, claimed_le, 8);
        memcpy(expected + 172, "z23.hello-world_1", 17);
        ASSERT(memcmp(wire, expected, sizeof(expected)) == 0);
        ASSERT(zcl_slhdsa_envelope_verify( ZCL_SLHDSA_ENV_SHAKE_192S, "z23.zcode.creation_claim.pq.v1", wire,
            PQ_BODY, fx.pk, sizeof(fx.pk), wire + PQ_BODY, PQ_SIG));
        ASSERT(!zcl_slhdsa_envelope_verify( ZCL_SLHDSA_ENV_SHAKE_192S, "z23.zcode.creation_claim.pq.v1", wire,
            PQ_BODY - 1u, fx.pk, sizeof(fx.pk), wire + PQ_BODY, PQ_SIG));
        /* OpenSSL SHA3-256 of that envelope frame, computed off the tree: pins the domain, the tag and the signed length independently. */
        ASSERT(zcl_hex_decode_lower( "e2be197197429d8b0bf54130ceb6d2772798a845843e5617a1e14e2623271d6d",
            kat, sizeof(kat)));
        ASSERT(zcl_slhdsa_envelope_digest( ZCL_SLHDSA_ENV_SHAKE_192S, VCS_ZCODE_CREATION_CLAIM_PQ_DOMAIN,
            wire, PQ_BODY, digest));
        ASSERT(memcmp(digest, kat, sizeof(kat)) == 0);
        memset(again, 0xa5, sizeof(again));
        ASSERT_PQ_SIGN(&fx.claim, fx.pk, fx.sk, again, sizeof(again), &again_len, OK);
        ASSERT_EQ(again_len, sizeof(wire));
        ASSERT(memcmp(again, wire, sizeof(wire)) == 0);
        ASSERT(creation_claim_pq_all(again + sizeof(wire), sizeof(again) - sizeof(wire), 0xa5));
        ASSERT_PQ_VERIFY(wire, wire_len, NULL, &parsed, OK);
        ASSERT(memcmp(&parsed, &fx.claim, offsetof(struct vcs_zcode_creation_claim_pq, signature)) == 0);
        ASSERT(memcmp(parsed.signature, wire + PQ_BODY, PQ_SIG) == 0);
        /* Equal wires give byte-equal structs: the tail padding is written too, not left to the caller's stack. */
        ASSERT(creation_claim_pq_all( (const uint8_t *)&parsed +
                offsetof(struct vcs_zcode_creation_claim_pq, signature) + PQ_SIG,
            sizeof(parsed) -
                offsetof(struct vcs_zcode_creation_claim_pq, signature) - PQ_SIG,
            0));
        ASSERT_PQ_VERIFY(wire, wire_len, fx.pk, &parsed, OK);
        ASSERT(vcs_zcode_creation_claim_pq_matches_work( &parsed, fx.claim.work_root, fx.claim.license_root));
        ASSERT(vcs_zcode_creation_claim_pq_matches_work( &fx.claim, parsed.work_root, parsed.license_root));
        memcpy(other, fx.claim.work_root, sizeof(other));
        other[sizeof(other) - 1u] ^= 1u;
        ASSERT(!vcs_zcode_creation_claim_pq_matches_work( &parsed, other, fx.claim.license_root));
        ASSERT(!vcs_zcode_creation_claim_pq_matches_work( &parsed, fx.claim.work_root, other));
        ASSERT(!vcs_zcode_creation_claim_pq_matches_work( &parsed, other, other));
        memset(other, 0, sizeof(other));
        ASSERT(!vcs_zcode_creation_claim_pq_matches_work( &parsed, other, fx.claim.license_root));
        ASSERT(!vcs_zcode_creation_claim_pq_matches_work( &parsed, fx.claim.work_root, other));
        ASSERT(!vcs_zcode_creation_claim_pq_matches_work( NULL, fx.claim.work_root, fx.claim.license_root));
        ASSERT(!vcs_zcode_creation_claim_pq_matches_work( &parsed, NULL, fx.claim.license_root));
        ASSERT(!vcs_zcode_creation_claim_pq_matches_work( &parsed, fx.claim.work_root, NULL));
        PASS();
    } _test_next:;
    memory_cleanse(fx.sk, sizeof(fx.sk));
    return failures;
}
static int creation_claim_pq_verify_refusals_test(void)
{
    struct creation_claim_pq_fixture fx;
    uint8_t wire[PQ_WIRE], mut[PQ_WIRE], padded[PQ_WIRE + 1u];
    union creation_claim_pq_scratch u = {0};
    struct vcs_zcode_creation_claim_pq parsed;
    int failures = 0;
    TEST("FIPS 205 creation claim: verify refuses every altered wire") {
        static const struct {
            size_t at;
            uint8_t mask;
            enum vcs_zcode_creation_claim_error code;
        } flips[] = {
            {0, 0x01, VCS_ZCODE_CREATION_CLAIM_MAGIC_ERROR}, {5, 0x01, VCS_ZCODE_CREATION_CLAIM_MAGIC_ERROR},
            {6, 0x01, VCS_ZCODE_CREATION_CLAIM_PQ_VERSION_ERROR}, {7, 0x01, VCS_ZCODE_CREATION_CLAIM_PQ_ALG_ERROR},
            {8, 0x01, VCS_ZCODE_CREATION_CLAIM_SIGNATURE}, {40, 0x01, VCS_ZCODE_CREATION_CLAIM_SIGNATURE},
            {72, 0x01, VCS_ZCODE_CREATION_CLAIM_SIGNATURE}, {104, 0x01, VCS_ZCODE_CREATION_CLAIM_SIGNATURE},
            {152, 0x01, VCS_ZCODE_CREATION_CLAIM_SIGNATURE}, {160, 0x01, VCS_ZCODE_CREATION_CLAIM_SIGNATURE},
            {168, 0x01, VCS_ZCODE_CREATION_CLAIM_FLAGS}, {171, 0x80, VCS_ZCODE_CREATION_CLAIM_FLAGS},
            {172, 0x64, VCS_ZCODE_CREATION_CLAIM_SLUG_ERROR}, {172, 0x20, VCS_ZCODE_CREATION_CLAIM_SLUG_ERROR},
            {186, 0x01, VCS_ZCODE_CREATION_CLAIM_SLUG_ERROR}, {236, 0x01, VCS_ZCODE_CREATION_CLAIM_SIGNATURE},
            {8248, 0x80, VCS_ZCODE_CREATION_CLAIM_SIGNATURE}, {16459, 0x01, VCS_ZCODE_CREATION_CLAIM_SIGNATURE},
        };
        static const struct {
            size_t at;
            size_t len;
            enum vcs_zcode_creation_claim_error code;
        } blanks[] = {
            {8, 32, VCS_ZCODE_CREATION_CLAIM_ROOT}, {40, 32, VCS_ZCODE_CREATION_CLAIM_SIGNATURE},
            {72, 32, VCS_ZCODE_CREATION_CLAIM_ROOT}, {104, 48, VCS_ZCODE_CREATION_CLAIM_ROOT},
            {160, 8, VCS_ZCODE_CREATION_CLAIM_TIME},
        };
        static const size_t short_lens[] = {
            0, 1, 8, PQ_BODY, PQ_WIRE - 1u,
        };
        uint8_t pin[VCS_ZCODE_CREATION_CLAIM_PQ_PK_BYTES];
        size_t wire_len = 0;
        bool untouched = false;
        ASSERT(creation_claim_pq_fixture(&fx));
        memset(fx.claim.parent_work_root, 0x33, sizeof(fx.claim.parent_work_root));
        memset(fx.claim.work_slug, 0, sizeof(fx.claim.work_slug));
        strcpy(fx.claim.work_slug, "derived.work-1");
        fx.claim.epoch_index = 0;
        fx.claim.claimed_at_unix = UINT64_MAX;
        ASSERT_PQ_SIGN(&fx.claim, fx.pk, fx.sk, wire, sizeof(wire), &wire_len, OK);
        ASSERT_PQ_VERIFY(wire, wire_len, NULL, &parsed, OK);
        ASSERT(memcmp(&parsed, &fx.claim, offsetof(struct vcs_zcode_creation_claim_pq, signature)) == 0);
        ASSERT(memcmp(parsed.signature, wire + PQ_BODY, PQ_SIG) == 0);
        for (size_t i = 0; i < sizeof(flips) / sizeof(flips[0]); i++) {
            memcpy(mut, wire, sizeof(mut));
            mut[flips[i].at] ^= flips[i].mask;
            ASSERT_EQ(creation_claim_pq_verify_probe(mut, sizeof(mut), NULL, &untouched), flips[i].code);
            ASSERT(untouched);
        }
        for (size_t i = 0; i < sizeof(blanks) / sizeof(blanks[0]); i++) {
            memcpy(mut, wire, sizeof(mut));
            memset(mut + blanks[i].at, 0, blanks[i].len);
            ASSERT_EQ(creation_claim_pq_verify_probe(mut, sizeof(mut), NULL, &untouched), blanks[i].code);
            ASSERT(untouched);
        }
        memcpy(mut, wire, sizeof(mut));
        memset(mut + PQ_BODY, 0, PQ_SIG);
        ASSERT_PQ_VERIFY_REFUSAL(mut, sizeof(mut), NULL, SIGNATURE);
        memset(mut + 172, 'a', 64);
        ASSERT_PQ_VERIFY_REFUSAL(mut, sizeof(mut), NULL, SLUG_ERROR);
        for (size_t at = 0; at < PQ_BODY; at++) {
            memcpy(mut, wire, sizeof(mut));
            mut[at] ^= 1u;
            ASSERT(creation_claim_pq_verify_probe(mut, sizeof(mut), NULL, &untouched) != VCS_ZCODE_CREATION_CLAIM_OK);
            ASSERT(untouched);
        }
        for (size_t i = 0; i < sizeof(short_lens) / sizeof(short_lens[0]); i++) {
            ASSERT_PQ_VERIFY_REFUSAL(wire, short_lens[i], NULL, WIRE_SIZE);
        }
        memcpy(padded, wire, sizeof(wire));
        padded[sizeof(wire)] = 0;
        ASSERT_PQ_VERIFY_REFUSAL(padded, sizeof(padded), NULL, WIRE_SIZE);
        ASSERT_PQ_VERIFY(NULL, wire_len, NULL, &parsed, NULL);
        ASSERT_PQ_VERIFY(wire, wire_len, NULL, NULL, NULL);
        memcpy(pin, fx.pk, sizeof(pin));
        pin[sizeof(pin) - 1u] ^= 1u;
        ASSERT_PQ_VERIFY_REFUSAL(wire, wire_len, pin, PIN_ERROR);
        ASSERT_EQ(creation_claim_pq_verify_probe(wire, wire_len, fx.claim.creator_pk, &untouched),
                  VCS_ZCODE_CREATION_CLAIM_OK);
        memcpy(mut, wire, sizeof(mut));
        memset(mut + PQ_BODY, 0, PQ_SIG);
        ASSERT_PQ_VERIFY_REFUSAL(mut, sizeof(mut), pin, PIN_ERROR);
        ASSERT_PQ_VERIFY_REFUSAL(mut, sizeof(mut), fx.pk, SIGNATURE);
        memcpy(u.bytes, wire, sizeof(wire));
        ASSERT_PQ_VERIFY(u.bytes, sizeof(wire), NULL, &u.claim, OVERLAP_ERROR);
        ASSERT(memcmp(u.bytes, wire, sizeof(wire)) == 0);
        memcpy(u.bytes + 32, wire, sizeof(wire));
        ASSERT_PQ_VERIFY(u.bytes + 32, sizeof(wire), NULL, &parsed, OK);
        ASSERT_PQ_VERIFY(u.bytes + 32, sizeof(wire), NULL, &u.claim, OVERLAP_ERROR);
        ASSERT_PQ_VERIFY(wire, wire_len, (const uint8_t *)&parsed, &parsed, OVERLAP_ERROR);
        ASSERT_PQ_VERIFY(u.bytes + 32, sizeof(wire), u.bytes + 136, &parsed, OVERLAP_ERROR);
        ASSERT_PQ_VERIFY(wire, wire_len, NULL, (struct vcs_zcode_creation_claim_pq *)(uintptr_t)( UINTPTR_MAX - 63u), OVERLAP_ERROR);
        ASSERT_PQ_VERIFY(wire, SIZE_MAX, NULL, &parsed, OVERLAP_ERROR);
        ASSERT_PQ_VERIFY((const uint8_t *)(uintptr_t)UINTPTR_MAX, 2, NULL, &parsed, OVERLAP_ERROR);
        PASS();
    } _test_next:;
    memory_cleanse(fx.sk, sizeof(fx.sk));
    return failures;
}
#define ASSERT_PQ_SIGN_REFUSAL(c, p, s, cap, code) do { \
    ASSERT_EQ(creation_claim_pq_sign_probe(c, p, s, cap, &untouched), VCS_ZCODE_CREATION_CLAIM_##code); \
    ASSERT(untouched); \
} while (0)
static int creation_claim_pq_sign_refusals_test(void)
{
    struct creation_claim_pq_fixture fx;
    union creation_claim_pq_scratch u = {0};
    uint8_t other_sk[VCS_ZCODE_CREATION_CLAIM_PQ_SK_BYTES];
    int failures = 0;
    TEST("FIPS 205 creation claim: sign refuses and leaves outputs untouched") {
        static uint8_t out[PQ_WIRE];
        uint8_t saved[sizeof(u.bytes)];
        uint8_t other_pk[VCS_ZCODE_CREATION_CLAIM_PQ_PK_BYTES];
        struct vcs_zcode_creation_claim_pq claim;
        size_t out_len = PQ_SENTINEL_LEN;
        bool untouched = false;
        ASSERT(creation_claim_pq_fixture(&fx));
        claim = fx.claim;
        memcpy(other_pk, fx.pk, sizeof(other_pk));
        other_pk[0] ^= 1u;
        memcpy(other_sk, fx.sk, sizeof(other_sk));
        memset(out, 0xa5, sizeof(out));
        ASSERT_PQ_SIGN(NULL, fx.pk, fx.sk, out, sizeof(out), &out_len, NULL);
        ASSERT_PQ_SIGN(&claim, NULL, fx.sk, out, sizeof(out), &out_len, NULL);
        ASSERT_PQ_SIGN(&claim, fx.pk, NULL, out, sizeof(out), &out_len, NULL);
        ASSERT_PQ_SIGN(&claim, fx.pk, fx.sk, NULL, sizeof(out), &out_len, NULL);
        ASSERT_PQ_SIGN(&claim, fx.pk, fx.sk, out, sizeof(out), NULL, NULL);
        ASSERT_EQ(out_len, (size_t)PQ_SENTINEL_LEN);
        ASSERT(creation_claim_pq_all(out, sizeof(out), 0xa5));
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, 0, WIRE_SIZE);
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE - 1u, WIRE_SIZE);
        memset(claim.work_root, 0, sizeof(claim.work_root));
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, ROOT);
        claim = fx.claim;
        memset(claim.license_root, 0, sizeof(claim.license_root));
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, ROOT);
        claim = fx.claim;
        memset(claim.creator_pk, 0, sizeof(claim.creator_pk));
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, ROOT);
        claim = fx.claim;
        claim.claimed_at_unix = 0;
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, TIME);
        claim = fx.claim;
        claim.claim_flags = 1u;
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, FLAGS);
        claim.claim_flags = 0x80000000u;
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, FLAGS);
        claim.claim_flags = UINT32_MAX;
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, FLAGS);
        claim = fx.claim;
        static const char *const bad_slugs[] = {"", "Upper", "has space", "slash/x", "plus+x"};
        for (size_t i = 0; i < sizeof(bad_slugs) / sizeof(bad_slugs[0]); i++) {
            strcpy(claim.work_slug, bad_slugs[i]);
            ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, SLUG_ERROR);
        }
        memset(claim.work_slug, 'a', sizeof(claim.work_slug));
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, SLUG_ERROR);
        claim = fx.claim;
        claim.work_slug[sizeof(claim.work_slug) - 1u] = 'z';
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, SLUG_ERROR);
        claim = fx.claim;
        memset(claim.work_slug, 'a', sizeof(claim.work_slug) - 1u);
        claim.work_slug[sizeof(claim.work_slug) - 1u] = '\0';
        memset(claim.parent_work_root, 0x33, sizeof(claim.parent_work_root));
        claim.epoch_index = 0;
        claim.claimed_at_unix = UINT64_MAX;
        ASSERT_PQ_SIGN_REFUSAL(&claim, other_pk, fx.sk, PQ_WIRE, KEY_ERROR);
        memset(claim.work_slug, 0, sizeof(claim.work_slug));
        strcpy(claim.work_slug, "a0._-b");
        ASSERT_PQ_SIGN_REFUSAL(&claim, other_pk, fx.sk, PQ_WIRE, KEY_ERROR);
        claim = fx.claim;
        claim.signature[0] = 1;
        ASSERT_PQ_SIGN_REFUSAL(&claim, other_pk, fx.sk, PQ_WIRE, SIGNATURE);
        claim = fx.claim;
        ASSERT_PQ_SIGN_REFUSAL(&claim, other_pk, fx.sk, PQ_WIRE, KEY_ERROR);
        other_sk[sizeof(other_pk)] ^= 1u;
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, other_sk, PQ_WIRE, KEY_ERROR);
        claim.creator_pk[0] ^= 1u;
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, fx.sk, PQ_WIRE, KEY_ERROR);
        /* A secret key whose seed no longer belongs to its embedded public key signs nothing: the self-check refuses. */
        claim = fx.claim;
        other_sk[sizeof(other_pk)] ^= 1u;
        other_sk[0] ^= 1u;
        ASSERT_PQ_SIGN_REFUSAL(&claim, fx.pk, other_sk, PQ_WIRE, SIGNATURE);
        u.claim = claim;
        memcpy(saved, u.bytes, sizeof(saved));
        out_len = PQ_SENTINEL_LEN;
        ASSERT_PQ_SIGN(&u.claim, fx.pk, fx.sk, u.bytes, PQ_WIRE, &out_len, OVERLAP_ERROR);
        ASSERT(memcmp(saved, u.bytes, sizeof(saved)) == 0);
        ASSERT_EQ(out_len, (size_t)PQ_SENTINEL_LEN);
        ASSERT_PQ_SIGN(&claim, fx.pk, fx.sk, u.bytes + 16, PQ_WIRE, u.words + 4, OVERLAP_ERROR);
        ASSERT(memcmp(saved, u.bytes, sizeof(saved)) == 0);
        memcpy(u.bytes + 64, fx.pk, sizeof(fx.pk));
        memcpy(u.bytes + 256, fx.sk, sizeof(fx.sk));
        memcpy(saved, u.bytes, sizeof(saved));
        ASSERT_PQ_SIGN(&claim, u.bytes + 64, fx.sk, u.bytes + 16, PQ_WIRE, &out_len, OVERLAP_ERROR);
        ASSERT(memcmp(saved, u.bytes, sizeof(saved)) == 0);
        ASSERT_PQ_SIGN(&claim, fx.pk, u.bytes + 256, u.bytes + 16, PQ_WIRE, &out_len, OVERLAP_ERROR);
        ASSERT(memcmp(saved, u.bytes, sizeof(saved)) == 0);
        ASSERT_PQ_SIGN(&claim, u.bytes + 256 + sizeof(fx.pk), u.bytes + 256, out, sizeof(out), &out_len, OVERLAP_ERROR);
        ASSERT(memcmp(saved, u.bytes, sizeof(saved)) == 0);
        u.claim = claim;
        memcpy(saved, u.bytes, sizeof(saved));
        ASSERT_PQ_SIGN(&u.claim, fx.pk, fx.sk, out, sizeof(out), u.words + 13, OVERLAP_ERROR);
        ASSERT(memcmp(saved, u.bytes, sizeof(saved)) == 0);
        ASSERT(creation_claim_pq_all(out, sizeof(out), 0xa5));
        memcpy(u.bytes + PQ_WIRE + 8, fx.pk, sizeof(fx.pk));
        memcpy(saved, u.bytes, sizeof(saved));
        ASSERT_PQ_SIGN(&claim, u.bytes + PQ_WIRE + 8, fx.sk, u.bytes, PQ_WIRE + 32u, &out_len, OVERLAP_ERROR);
        ASSERT(memcmp(saved, u.bytes, sizeof(saved)) == 0);
        ASSERT_PQ_SIGN(&claim, fx.pk, fx.sk, (uint8_t *)(uintptr_t)(UINTPTR_MAX - 63u), PQ_WIRE, &out_len, OVERLAP_ERROR);
        ASSERT_PQ_SIGN(&claim, fx.pk, fx.sk, out, SIZE_MAX, &out_len, OVERLAP_ERROR);
        ASSERT_EQ(out_len, (size_t)PQ_SENTINEL_LEN);
        ASSERT(creation_claim_pq_all(out, sizeof(out), 0xa5));
        PASS();
    } _test_next:;
    memory_cleanse(&u, sizeof(u));
    memory_cleanse(other_sk, sizeof(other_sk));
    memory_cleanse(fx.sk, sizeof(fx.sk));
    return failures;
}
#undef ASSERT_PQ_SIGN_REFUSAL
#undef ASSERT_PQ_SIGN
#undef ASSERT_PQ_VERIFY
#undef ASSERT_PQ_VERIFY_REFUSAL
int test_zcode_commons_projection(void)
{
    return creation_claim_object_test() + claim_epoch_object_test() +
           commons_claim_projection_test() + epoch_creation_accounting_test() +
           epoch_creation_verify_failclosed_test() + commons_rebuild_identity_test() +
           commons_accounting_failures_test() + creation_claim_pq_sign_verify_test() +
           creation_claim_pq_verify_refusals_test() + creation_claim_pq_sign_refusals_test();
}
