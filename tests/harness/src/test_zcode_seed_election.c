/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove canonical C23 seed and fixture-only shadow elections. */
#include "test/test_core.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "slhdsa/slhdsa_kat.h"
#include "slhdsa/slhdsa_envelope.h"
#include "crypto/ed25519.h"
#include "vcs/zcode_seed.h"
#include "vcs/zcode_shadow_election.h"

#include <secp256k1.h>
#include <stdlib.h>
#include <string.h>

/* Compile the production caller privately with an observer at its library
 * boundary. This detects no-op sorts without sanitizer-specific behavior. */
static int shadow_evidence_cmp(const void *, const void *);
static size_t seed_small_sorts, seed_evidence_sorts;
static void seed_observe_sort(void *base, size_t count, size_t width,
                              int (*compare)(const void *, const void *))
{
    if (compare != shadow_evidence_cmp) {
        qsort(base, count, width, compare);
        return;
    }
    if (count < 2) {
        seed_small_sorts++;
        return;
    }
    seed_evidence_sorts++;
    qsort(base, count, width, compare);
}

static const char *seed_observed_error_string(enum vcs_c23_shadow_election_error);
static enum vcs_c23_shadow_election_error seed_observed_snapshot_build(
    const struct vcs_c23_evidence_snapshot_input *,
    struct vcs_c23_evidence_snapshot_row *, size_t,
    struct vcs_c23_evidence_snapshot_v1 *);
static enum vcs_c23_shadow_election_error seed_observed_election_build(
    const struct vcs_c23_shadow_election_input *,
    struct vcs_c23_shadow_election_seat *, size_t,
    struct vcs_c23_shadow_election_v1 *);
#define vcs_c23_shadow_election_error_string seed_observed_error_string
#define vcs_c23_evidence_snapshot_build seed_observed_snapshot_build
#define vcs_c23_shadow_election_build seed_observed_election_build
#define qsort seed_observe_sort
static bool seed_observed_pq_sign(const struct zcode_shadow_election_pq *,
    const uint8_t[96], uint8_t *, size_t, size_t *);
static bool seed_observed_pq_verify(const uint8_t *, size_t,
    const uint8_t[48], struct zcode_shadow_election_pq *);
static bool seed_observed_pq_matches(const struct zcode_shadow_election_pq *,
    const uint8_t[32], const uint8_t[32]);
static size_t shadow_pq_verify_calls;
static bool shadow_pq_observe_verify(enum zcl_slhdsa_envelope_alg alg,
    const char *domain, const uint8_t *payload, size_t payload_len,
    const uint8_t *pk, size_t pk_len, const uint8_t *sig, size_t sig_len)
{
    shadow_pq_verify_calls++;
    return zcl_slhdsa_envelope_verify(alg, domain, payload, payload_len,
                                    pk, pk_len, sig, sig_len);
}
#define zcl_slhdsa_envelope_verify shadow_pq_observe_verify
#define zcode_shadow_election_pq_sign seed_observed_pq_sign
#define zcode_shadow_election_pq_verify seed_observed_pq_verify
#define zcode_shadow_election_pq_matches_election seed_observed_pq_matches
#include "../../../contexts/commons/modules/vcs/src/zcode_shadow_election.c"
#undef zcode_shadow_election_pq_sign
#undef zcode_shadow_election_pq_verify
#undef zcode_shadow_election_pq_matches_election
#undef zcl_slhdsa_envelope_verify
#undef qsort
#undef vcs_c23_shadow_election_build
#undef vcs_c23_evidence_snapshot_build
#undef vcs_c23_shadow_election_error_string

#define SEED_FIXTURE_COUNT 6u

static const char seed_fixture_root_hex[] =
    "ce3b43aabcc2a3feedaa489161bc76756d8e8a34fe14d280c0eac9293ec12c93";

static const char *const shadow_election_root_hex[4] = {
    "911bf472f1eb07ee50fa706881aff82d0c56b2daa9c406697f79f4575a1c1610",
    "89e8c26d59957de264063915eead7640ac5da1d6f17bed8125ba0edd27bd1a06",
    "6cc3bbef00ccbd30206ac916beb62648ba223b83e5a6cc2cd2e959c95526f24b",
    "f46912d939cdcfbfd8937429717851cfb771702469caca60cc59666bb418a1ce",
};

static void seed_test_fill(uint8_t root[32], uint8_t value)
{
    memset(root, value, 32);
}

static bool seed_test_fixture(
    struct vcs_c23_seed_v1 *seed, uint8_t index,
    uint8_t zid_secret[32], uint8_t zcl_secret[32])
{
    memset(seed, 0, sizeof(*seed));
    memset(zid_secret, (uint8_t)(0x11u + index), 32);
    memset(zcl_secret, 0, 32);
    zcl_secret[31] = (uint8_t)(index + 1u);
    uint8_t derived_secret[32];
    ed25519_keypair(seed->zid_pubkey, derived_secret, zid_secret);
    secp256k1_context *ctx = secp256k1_context_create(
        SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    if (!ctx) return false;
    secp256k1_pubkey pubkey;
    bool ok = secp256k1_ec_pubkey_create(ctx, &pubkey, zcl_secret) == 1;
    size_t pubkey_len = sizeof(seed->zcl_pubkey);
    if (ok)
        ok = secp256k1_ec_pubkey_serialize(
                 ctx, seed->zcl_pubkey, &pubkey_len, &pubkey,
                 SECP256K1_EC_COMPRESSED) == 1 &&
             pubkey_len == sizeof(seed->zcl_pubkey);
    secp256k1_context_destroy(ctx);
    if (!ok) return false;

    seed->schema_version = VCS_C23_SEED_VERSION;
    seed->flags = VCS_C23_SEED_REQUIRED_FLAGS;
    seed_test_fill(seed->network_genesis_root, 0x21);
    seed_test_fill(seed->contributor_binding_root, (uint8_t)(0x30 + index));
    seed_test_fill(seed->package_root, (uint8_t)(0x40 + index));
    seed_test_fill(seed->release_root, (uint8_t)(0x50 + index));
    seed_test_fill(seed->dependency_lock_root, (uint8_t)(0x60 + index));
    seed_test_fill(seed->license_evidence_root, (uint8_t)(0x70 + index));
    seed_test_fill(seed->semantic_fingerprint_root,
                   (uint8_t)(0x80 + index));
    seed_test_fill(seed->novelty_evidence_root, (uint8_t)(0x90 + index));
    seed_test_fill(seed->target_capsule_root, (uint8_t)(0xa0 + index));
    seed_test_fill(seed->compiler_capsule_roots[0],
                   (uint8_t)(0x10 + index));
    seed_test_fill(seed->compiler_capsule_roots[1],
                   (uint8_t)(0xc0 + index));
    seed_test_fill(seed->build_report_roots[0],
                   (uint8_t)(0xd0 + index));
    seed_test_fill(seed->build_report_roots[1],
                   (uint8_t)(0xe0 + index));
    seed_test_fill(seed->dht_replication_root, (uint8_t)(0xf0 + index));
    seed->challenge_opening_height = 100u + index;
    seed_test_fill(seed->challenge_opening_hash, (uint8_t)(0xb0 + index));
    seed->challenge_opening_mtp = 1000 + index;
    seed->created_unix = 1100 + index;
    seed->sequence = index + 1u;
    return vcs_c23_seed_seal(seed, zid_secret, seed->zid_pubkey,
                             zcl_secret) == VCS_C23_SEED_OK;
}

struct seed_anchor_fixture {
    uint64_t rejected_height;
};

static bool seed_test_anchor(void *opaque, uint64_t height,
                             const uint8_t hash[32])
{
    const struct seed_anchor_fixture *fixture = opaque;
    return zcl_bytes_all_zero((const uint8_t *)hash, 32) == false &&
        (!fixture || fixture->rejected_height != height);
}

static void seed_test_inputs(
    const struct vcs_c23_seed_v1 seeds[SEED_FIXTURE_COUNT],
    struct vcs_c23_shadow_seed_input seed_inputs[SEED_FIXTURE_COUNT],
    struct vcs_c23_shadow_evidence_input evidence[SEED_FIXTURE_COUNT * 2u],
    uint64_t election_epoch)
{
    for (size_t i = 0; i < SEED_FIXTURE_COUNT; i++) {
        seed_inputs[i].seed = &seeds[i];
        for (size_t j = 0; j < 2; j++) {
            size_t at = i * 2u + j;
            seed_test_fill(evidence[at].contribution_root,
                           (uint8_t)(1u + at));
            memcpy(evidence[at].zid_pubkey, seeds[i].zid_pubkey, 32);
            evidence[at].event_epoch = election_epoch - 1u - (at % 8u);
            evidence[at].points = (uint32_t)(26u * (i + 1u) + j);
        }
    }
}

static int test_seed_wire(void)
{
    int failures = 0;
    TEST("c23.seed.v1 is exact, dual-signed and rejects non-creative source classes") {
        struct vcs_c23_seed_v1 seed;
        uint8_t zid_secret[32], zcl_secret[32];
        ASSERT(seed_test_fixture(&seed, 0, zid_secret, zcl_secret));
        ASSERT_EQ(vcs_c23_seed_validate(&seed), VCS_C23_SEED_OK);
        ASSERT_EQ(vcs_c23_seed_verify(&seed), VCS_C23_SEED_OK);
        uint8_t wire[VCS_C23_SEED_WIRE_BYTES];
        uint8_t repeated[VCS_C23_SEED_WIRE_BYTES];
        uint8_t root[32], repeated_root[32];
        ASSERT_EQ(vcs_c23_seed_serialize(&seed, wire), VCS_C23_SEED_OK);
        ASSERT_EQ(vcs_c23_seed_serialize(&seed, repeated), VCS_C23_SEED_OK);
        ASSERT(memcmp(wire, repeated, sizeof(wire)) == 0);
        ASSERT_EQ(vcs_c23_seed_root(&seed, root), VCS_C23_SEED_OK);
        ASSERT_EQ(vcs_c23_seed_root(&seed, repeated_root), VCS_C23_SEED_OK);
        ASSERT(memcmp(root, repeated_root, 32) == 0);
        uint8_t expected_root[32];
        ASSERT(zcl_hex_decode(seed_fixture_root_hex, expected_root,
                              sizeof(expected_root)));
        ASSERT(memcmp(root, expected_root, sizeof(root)) == 0);
        struct vcs_c23_seed_v1 parsed;
        ASSERT_EQ(vcs_c23_seed_parse(wire, sizeof(wire), &parsed),
                  VCS_C23_SEED_OK);
        ASSERT(memcmp(&parsed, &seed, sizeof(seed)) == 0);

        for (size_t n = 0; n < sizeof(wire); n++) {
            memset(&parsed, 0xa5, sizeof(parsed));
            ASSERT(vcs_c23_seed_parse(wire, n, &parsed) != VCS_C23_SEED_OK);
            ASSERT(zcl_bytes_all_zero((const uint8_t *)&parsed, sizeof(parsed)));
        }
        uint8_t trailing[VCS_C23_SEED_WIRE_BYTES + 1u];
        memcpy(trailing, wire, sizeof(wire)); trailing[sizeof(wire)] = 0;
        ASSERT_EQ(vcs_c23_seed_parse(trailing, sizeof(trailing), &parsed),
                  VCS_C23_SEED_ERR_WIRE_SIZE);
        ASSERT(zcl_bytes_all_zero((const uint8_t *)&parsed, sizeof(parsed)));

        struct vcs_c23_seed_v1 invalid = seed;
        invalid.source_flags = VCS_C23_SEED_SOURCE_GENERATED;
        ASSERT_EQ(vcs_c23_seed_validate(&invalid),
                  VCS_C23_SEED_ERR_SOURCE_CLASSIFICATION);
        invalid = seed; invalid.source_flags = VCS_C23_SEED_SOURCE_VENDORED;
        ASSERT_EQ(vcs_c23_seed_validate(&invalid),
                  VCS_C23_SEED_ERR_SOURCE_CLASSIFICATION);
        invalid = seed; invalid.source_flags = VCS_C23_SEED_SOURCE_COPIED;
        ASSERT_EQ(vcs_c23_seed_validate(&invalid),
                  VCS_C23_SEED_ERR_SOURCE_CLASSIFICATION);
        invalid = seed;
        memcpy(invalid.compiler_capsule_roots[0],
               invalid.compiler_capsule_roots[1], 32);
        ASSERT_EQ(vcs_c23_seed_validate(&invalid), VCS_C23_SEED_ERR_ORDER);
        invalid = seed; invalid.flags &= ~VCS_C23_SEED_WARNINGS_FATAL;
        ASSERT_EQ(vcs_c23_seed_validate(&invalid), VCS_C23_SEED_ERR_FLAGS);
        invalid = seed; invalid.zid_signature[0] ^= 1u;
        ASSERT_EQ(vcs_c23_seed_verify(&invalid), VCS_C23_SEED_ERR_SIGNATURE);

        char root_hex[65]; zcl_hex_encode(root, 32, root_hex);
        printf("c23.seed.v1 fixture root=%s wire_bytes=%u\n",
               root_hex, VCS_C23_SEED_WIRE_BYTES);
        PASS();
    } _test_next:;
    return failures;
}

static int test_seed_maturity(void)
{
    int failures = 0;
    TEST("C23 seed maturity requires both boundaries and the active opening anchor") {
        struct vcs_c23_seed_v1 seed;
        uint8_t zid_secret[32], zcl_secret[32];
        ASSERT(seed_test_fixture(&seed, 0, zid_secret, zcl_secret));
        uint64_t maturity_height = seed.challenge_opening_height +
                                   VCS_C23_SEED_CHALLENGE_BLOCKS;
        int64_t maturity_mtp = seed.challenge_opening_mtp +
                               VCS_C23_SEED_CHALLENGE_SECONDS;
        uint64_t observed_height = 99; int64_t observed_mtp = 99;
        struct seed_anchor_fixture anchor = {0};
        ASSERT_EQ(vcs_c23_seed_maturity(
                      &seed, maturity_height - 1u, maturity_mtp,
                      seed_test_anchor, &anchor,
                      &observed_height, &observed_mtp),
                  VCS_C23_SEED_ERR_IMMATURE);
        ASSERT_EQ(observed_height, 0); ASSERT_EQ(observed_mtp, 0);
        ASSERT_EQ(vcs_c23_seed_maturity(
                      &seed, maturity_height, maturity_mtp - 1,
                      seed_test_anchor, &anchor,
                      &observed_height, &observed_mtp),
                  VCS_C23_SEED_ERR_IMMATURE);
        ASSERT_EQ(vcs_c23_seed_maturity(
                      &seed, maturity_height, maturity_mtp,
                      seed_test_anchor, &anchor,
                      &observed_height, &observed_mtp),
                  VCS_C23_SEED_OK);
        ASSERT_EQ(observed_height, maturity_height);
        ASSERT_EQ(observed_mtp, maturity_mtp);
        anchor.rejected_height = seed.challenge_opening_height;
        ASSERT_EQ(vcs_c23_seed_maturity(
                      &seed, maturity_height, maturity_mtp,
                      seed_test_anchor, &anchor,
                      &observed_height, &observed_mtp),
                  VCS_C23_SEED_ERR_REORG);
        PASS();
    } _test_next:;
    return failures;
}

static int test_shadow_elections(void)
{
    int failures = 0;
    TEST("C23 evidence snapshots and four shadow elections are deterministic and non-authoritative") {
        struct vcs_c23_seed_v1 seeds[SEED_FIXTURE_COUNT];
        uint8_t zid_secrets[SEED_FIXTURE_COUNT][32];
        uint8_t zcl_secrets[SEED_FIXTURE_COUNT][32];
        for (size_t i = 0; i < SEED_FIXTURE_COUNT; i++)
            ASSERT(seed_test_fixture(&seeds[i], (uint8_t)i,
                                     zid_secrets[i], zcl_secrets[i]));
        struct vcs_c23_shadow_seed_input seed_inputs[SEED_FIXTURE_COUNT];
        struct vcs_c23_shadow_evidence_input evidence[SEED_FIXTURE_COUNT * 2u];
        uint8_t network[32], policy[32], freeze_hash[32];
        seed_test_fill(network, 0x21); seed_test_fill(policy, 0x22);
        seed_test_fill(freeze_hash, 0x23);
        seed_test_inputs(seeds, seed_inputs, evidence, 30);
        struct seed_anchor_fixture anchor = {0};
        struct vcs_c23_evidence_snapshot_input snapshot_input = {
            .network_genesis_root = network,
            .policy_root = policy,
            .seeds = seed_inputs,
            .seed_count = SEED_FIXTURE_COUNT,
            .evidence = evidence,
            .evidence_count = SEED_FIXTURE_COUNT * 2u,
            .election_epoch = 30,
            .freeze_height = 8500,
            .freeze_hash = freeze_hash,
            .active_height = 9000,
            .active_mtp = 700000,
            .anchor_is_active = seed_test_anchor,
            .anchor_opaque = &anchor,
        };
        struct vcs_c23_evidence_snapshot_row rows[SEED_FIXTURE_COUNT];
        struct vcs_c23_evidence_snapshot_v1 snapshot;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, rows, SEED_FIXTURE_COUNT, &snapshot),
                  VCS_C23_SHADOW_ELECTION_OK);
        ASSERT_EQ(snapshot.candidate_count, SEED_FIXTURE_COUNT);
        ASSERT(snapshot.total_weight > SEED_FIXTURE_COUNT);

        struct vcs_c23_shadow_seed_input reversed_seeds[SEED_FIXTURE_COUNT];
        struct vcs_c23_shadow_evidence_input reversed_evidence[
            SEED_FIXTURE_COUNT * 2u];
        for (size_t i = 0; i < SEED_FIXTURE_COUNT; i++)
            reversed_seeds[i] = seed_inputs[SEED_FIXTURE_COUNT - 1u - i];
        for (size_t i = 0; i < SEED_FIXTURE_COUNT * 2u; i++)
            reversed_evidence[i] =
                evidence[SEED_FIXTURE_COUNT * 2u - 1u - i];
        snapshot_input.seeds = reversed_seeds;
        snapshot_input.evidence = reversed_evidence;
        struct vcs_c23_evidence_snapshot_row reversed_rows[
            SEED_FIXTURE_COUNT];
        struct vcs_c23_evidence_snapshot_v1 reversed_snapshot;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_OK);
        ASSERT(memcmp(snapshot.snapshot_root,
                      reversed_snapshot.snapshot_root, 32) == 0);
        ASSERT(memcmp(rows, reversed_rows, sizeof(rows)) == 0);
        snapshot_input.seeds = seed_inputs;
        snapshot_input.evidence = evidence;

        uint8_t wrong_network[32];
        seed_test_fill(wrong_network, 0x24);
        snapshot_input.network_genesis_root = wrong_network;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_NETWORK);
        snapshot_input.network_genesis_root = network;

        struct vcs_c23_seed_v1 bad_signature = seeds[0];
        bad_signature.zid_signature[0] ^= 1u;
        struct vcs_c23_shadow_seed_input bad_seed_inputs[
            SEED_FIXTURE_COUNT];
        memcpy(bad_seed_inputs, seed_inputs, sizeof(bad_seed_inputs));
        bad_seed_inputs[0].seed = &bad_signature;
        snapshot_input.seeds = bad_seed_inputs;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_EVIDENCE);
        snapshot_input.seeds = seed_inputs;

        uint64_t active_height = snapshot_input.active_height;
        snapshot_input.active_height = snapshot_input.freeze_height - 1u;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_IMMATURE);
        snapshot_input.active_height = active_height;

        struct vcs_c23_shadow_evidence_input stale_evidence[
            SEED_FIXTURE_COUNT * 2u];
        memcpy(stale_evidence, evidence, sizeof(stale_evidence));
        stale_evidence[0].event_epoch =
            snapshot_input.election_epoch -
            VCS_C23_SHADOW_HISTORY_EPOCHS - 1u;
        snapshot_input.evidence = stale_evidence;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_EVIDENCE);
        stale_evidence[0].event_epoch = snapshot_input.election_epoch;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_EVIDENCE);
        snapshot_input.evidence = evidence;

        struct vcs_c23_shadow_seed_input duplicate_seeds[SEED_FIXTURE_COUNT];
        memcpy(duplicate_seeds, seed_inputs, sizeof(duplicate_seeds));
        duplicate_seeds[1] = duplicate_seeds[0];
        snapshot_input.seeds = duplicate_seeds;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_DUPLICATE);
        snapshot_input.seeds = seed_inputs;
        struct vcs_c23_shadow_evidence_input duplicate_evidence[
            SEED_FIXTURE_COUNT * 2u];
        memcpy(duplicate_evidence, evidence, sizeof(duplicate_evidence));
        memcpy(duplicate_evidence[1].contribution_root,
               duplicate_evidence[0].contribution_root, 32);
        snapshot_input.evidence = duplicate_evidence;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_DUPLICATE);
        snapshot_input.evidence = evidence;
        anchor.rejected_height = snapshot_input.freeze_height;
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                      &snapshot_input, reversed_rows, SEED_FIXTURE_COUNT,
                      &reversed_snapshot), VCS_C23_SHADOW_ELECTION_ANCHOR);
        anchor.rejected_height = 0;

        uint8_t election_roots[4][32];
        for (size_t epoch_offset = 0; epoch_offset < 4; epoch_offset++) {
            uint64_t epoch = 30u + epoch_offset;
            seed_test_inputs(seeds, seed_inputs, evidence, epoch);
            snapshot_input.election_epoch = epoch;
            snapshot_input.freeze_height = 8500u + epoch_offset;
            seed_test_fill(freeze_hash, (uint8_t)(0x23u + epoch_offset));
            ASSERT_EQ(vcs_c23_evidence_snapshot_build(
                          &snapshot_input, rows, SEED_FIXTURE_COUNT,
                          &snapshot), VCS_C23_SHADOW_ELECTION_OK);
            uint8_t blocks[VCS_C23_SHADOW_ELECTION_BLOCKS][32];
            for (size_t i = 0; i < VCS_C23_SHADOW_ELECTION_BLOCKS; i++)
                seed_test_fill(blocks[i],
                    (uint8_t)(1u + ((epoch_offset * 64u + i) % 254u)));
            struct vcs_c23_shadow_election_input election_input = {
                .snapshot = &snapshot,
                .seed_start_height = 9001u + epoch_offset * 64u,
                .seed_block_hashes = blocks,
                .seat_count = 4,
            };
            struct vcs_c23_shadow_election_seat seats[4], repeated_seats[4];
            struct vcs_c23_shadow_election_v1 election, repeated;
            ASSERT_EQ(vcs_c23_shadow_election_build(
                          &election_input, seats, 4, &election),
                      VCS_C23_SHADOW_ELECTION_OK);
            ASSERT_EQ(vcs_c23_shadow_election_build(
                          &election_input, repeated_seats, 4, &repeated),
                      VCS_C23_SHADOW_ELECTION_OK);
            ASSERT(memcmp(election.election_root,
                          repeated.election_root, 32) == 0);
            ASSERT(memcmp(seats, repeated_seats, sizeof(seats)) == 0);
            ASSERT(election.simulation_only);
            ASSERT(!election.authority_conferred);
            ASSERT(election.maximum_weight_ppm > 0);
            ASSERT(election.concentration_ppm > 0);
            for (size_t i = 0; i < election.seat_count; i++)
                for (size_t j = i + 1u; j < election.seat_count; j++)
                    ASSERT(memcmp(seats[i].zid_pubkey,
                                  seats[j].zid_pubkey, 32) != 0);
            memcpy(election_roots[epoch_offset], election.election_root, 32);
            blocks[10][0] ^= 0x80u;
            ASSERT_EQ(vcs_c23_shadow_election_build(
                          &election_input, repeated_seats, 4, &repeated),
                      VCS_C23_SHADOW_ELECTION_OK);
            ASSERT(memcmp(election.election_root,
                          repeated.election_root, 32) != 0);
        }
        for (size_t i = 0; i < 4; i++)
            for (size_t j = i + 1u; j < 4; j++)
                ASSERT(memcmp(election_roots[i], election_roots[j], 32) != 0);
        for (size_t i = 0; i < 4; i++) {
            uint8_t expected_root[32];
            ASSERT(zcl_hex_decode(shadow_election_root_hex[i], expected_root,
                                  sizeof(expected_root)));
            ASSERT(memcmp(election_roots[i], expected_root,
                          sizeof(expected_root)) == 0);
        }
        char roots_hex[4][65];
        for (size_t i = 0; i < 4; i++)
            zcl_hex_encode(election_roots[i], 32, roots_hex[i]);
        printf("c23 shadow elections: e30=%s e31=%s e32=%s e33=%s authority_conferred=false\n",
               roots_hex[0], roots_hex[1], roots_hex[2], roots_hex[3]);
        PASS();
    } _test_next:;
    return failures;
}

/* Observe empty and singleton evidence through the production caller. */
static int seed_empty_evidence_regression(void)
{
    int failures = 0;
    (void)seed_observed_error_string;
    (void)seed_observed_election_build;
    TEST("empty and singleton evidence preserve canonical base weights") {
        struct vcs_c23_seed_v1 seed;
        uint8_t zid_secret[32], zcl_secret[32];
        ASSERT(seed_test_fixture(&seed, 0, zid_secret, zcl_secret));
        struct vcs_c23_shadow_seed_input seed_input = {.seed = &seed};
        uint8_t policy[32], freeze_hash[32];
        seed_test_fill(policy, 0x22);
        seed_test_fill(freeze_hash, 0x23);
        struct vcs_c23_evidence_snapshot_input input = {
            .network_genesis_root = seed.network_genesis_root,
            .policy_root = policy, .seeds = &seed_input, .seed_count = 1,
            .evidence = NULL, .evidence_count = 0, .election_epoch = 30,
            .freeze_height = 8500, .freeze_hash = freeze_hash,
            .active_height = 9000, .active_mtp = 700000,
            .anchor_is_active = seed_test_anchor,
        };
        struct vcs_c23_evidence_snapshot_row row;
        struct vcs_c23_evidence_snapshot_v1 empty, singleton;
        seed_small_sorts = seed_evidence_sorts = 0;
        ASSERT_EQ(seed_observed_snapshot_build(&input, &row, 1, &empty),
                  VCS_C23_SHADOW_ELECTION_OK);
        ASSERT_EQ(seed_small_sorts, 0);
        ASSERT_EQ(empty.total_weight, 1);
        ASSERT_EQ(row.weight, 1);
        ASSERT(memcmp(row.zid_pubkey, seed.zid_pubkey, 32) == 0);
        struct vcs_c23_shadow_evidence_input evidence[2] = {
            {.event_epoch = 29, .points = 1},
            {.event_epoch = 29, .points = 1},
        };
        seed_test_fill(evidence[0].contribution_root, 2);
        seed_test_fill(evidence[1].contribution_root, 1);
        memcpy(evidence[0].zid_pubkey, seed.zid_pubkey, 32);
        memcpy(evidence[1].zid_pubkey, seed.zid_pubkey, 32);
        input.evidence = evidence;
        input.evidence_count = 1;
        ASSERT_EQ(seed_observed_snapshot_build(&input, &row, 1, &singleton),
                  VCS_C23_SHADOW_ELECTION_OK);
        ASSERT_EQ(seed_small_sorts, 0);
        ASSERT_EQ(row.weight, 2);
        ASSERT(memcmp(empty.evidence_set_root, singleton.evidence_set_root, 32) != 0);
        input.evidence_count = 2;
        struct vcs_c23_evidence_snapshot_v1 observed, linked;
        struct vcs_c23_evidence_snapshot_row linked_row;
        ASSERT_EQ(seed_observed_snapshot_build(&input, &row, 1, &observed),
                  VCS_C23_SHADOW_ELECTION_OK);
        ASSERT_EQ(seed_evidence_sorts, 1);
        ASSERT_EQ(seed_small_sorts, 0);
        ASSERT_EQ(vcs_c23_evidence_snapshot_build(&input, &linked_row, 1, &linked),
                  VCS_C23_SHADOW_ELECTION_OK);
        ASSERT_EQ(observed.total_weight, 3);
        ASSERT(memcmp(observed.snapshot_root, linked.snapshot_root, 32) == 0);
        ASSERT(memcmp(&row, &linked_row, sizeof(row)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Full-sized storage keeps deliberately aliased arguments valid C objects. */
union shadow_pq_storage {
    struct zcode_shadow_election_pq ballot;
    size_t length;
    uint8_t bytes[16448u + 256u];
};

static int shadow_pq_roundtrip(struct zcode_shadow_election_pq *ballot,
                               uint8_t sk[96], uint8_t wire[16448])
{
    int failures = 0;
    TEST("SLH-DSA shadow ballot binds every field and domain") {
        uint8_t again[16448];
        size_t n = 99;
        ASSERT(zcode_shadow_election_pq_sign(ballot, sk, wire, 16448, &n));
        ASSERT_EQ(n, 16448);
        const uint8_t timestamp[] = {8, 7, 6, 5, 4, 3, 2, 1};
        ASSERT(memcmp(wire + 144, timestamp, sizeof(timestamp)) == 0);
        ASSERT_EQ(wire[152], 0x10); ASSERT_EQ(wire[153], 0x27);
        ASSERT(zcode_shadow_election_pq_sign(ballot, sk, again, sizeof(again), &n));
        ASSERT(memcmp(wire, again, sizeof(again)) == 0);
        struct zcode_shadow_election_pq parsed;
        ASSERT(zcode_shadow_election_pq_verify(wire, n, NULL, &parsed));
        ASSERT(zcode_shadow_election_pq_verify(wire, n, ballot->voter_pk, &parsed));
        ASSERT(memcmp(parsed.election_root, ballot->election_root, 32) == 0);
        ASSERT(memcmp(parsed.policy_root, ballot->policy_root, 32) == 0);
        ASSERT(memcmp(parsed.choice_root, ballot->choice_root, 32) == 0);
        ASSERT(memcmp(parsed.voter_pk, ballot->voter_pk, 48) == 0);
        ASSERT_EQ(parsed.cast_at_unix, ballot->cast_at_unix);
        ASSERT_EQ(parsed.weight_bps, ballot->weight_bps);
        ASSERT_EQ(parsed.election_flags, ballot->election_flags);
        ASSERT(memcmp(parsed.election_slug, ballot->election_slug, 64) == 0);
        ASSERT(zcode_shadow_election_pq_matches_election(
            &parsed, ballot->election_root, ballot->policy_root));
        uint8_t other[48]; memset(other, 0x79, sizeof(other));
        ASSERT(!zcode_shadow_election_pq_matches_election(
            &parsed, other, ballot->policy_root));
        ASSERT(!zcode_shadow_election_pq_matches_election(
            &parsed, ballot->election_root, other));
        ASSERT(!zcode_shadow_election_pq_verify(wire, n, other, &parsed));
        shadow_pq_verify_calls = 0;
        ASSERT(!seed_observed_pq_verify(wire, n, other, &parsed));
        ASSERT_EQ(shadow_pq_verify_calls, 0);
        ASSERT(seed_observed_pq_verify(wire, n, ballot->voter_pk, &parsed));
        ASSERT_EQ(shadow_pq_verify_calls, 1);
        /* Mutate each bound field and both ends of the signature. */
        const size_t offsets[] = {0, 32, 64, 96, 144, 152, 156, 160, 223, 224, 16447};
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            memcpy(again, wire, sizeof(again)); again[offsets[i]] ^= 1;
            memset(&parsed, 0xa5, sizeof(parsed));
            ASSERT(!zcode_shadow_election_pq_verify(again, sizeof(again), NULL, &parsed));
            const uint8_t *bytes = (const uint8_t *)&parsed;
            for (size_t j = 0; j < sizeof(parsed); j++) ASSERT_EQ(bytes[j], 0xa5);
        }
        ASSERT(!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.zcode.shadow_election.pq.v2", wire, 224,
            ballot->voter_pk, 48, wire + 224, 16224));
        ASSERT(!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_256S,
            "z23.zcode.shadow_election.pq.v1", wire, 224,
            ballot->voter_pk, 48, wire + 224, 16224));
        (void)seed_observed_pq_sign;
        (void)seed_observed_pq_verify;
        (void)seed_observed_pq_matches;
        PASS();
    } _test_next:;
    return failures;
}

static int shadow_pq_invalid(const struct zcode_shadow_election_pq *ballot,
                             const uint8_t sk[96], const uint8_t wire[16448])
{
    int failures = 0;
    TEST("shadow PQ ballot rejects malformed fields, lengths and keys") {
        struct zcode_shadow_election_pq bad, parsed;
        uint8_t out[16449]; size_t n;
        for (size_t i = 0; i < 7; i++) {
            bad = *ballot;
            switch (i) {
            case 0: bad.weight_bps = 0; break;
            case 1: bad.weight_bps = 10001; break;
            case 2: memset(bad.election_slug, 0, 64); break;
            case 3: bad.election_slug[0] = 'A'; break;
            case 4: bad.election_slug[0] = ':'; break;
            case 5: memset(bad.election_slug, 'a', 64); break;
            default: bad.election_slug[63] = 'x'; break;
            }
            memset(out, 0xa5, sizeof(out)); n = 99;
            ASSERT(!zcode_shadow_election_pq_sign(&bad, sk, out, sizeof(out), &n));
            ASSERT_EQ(n, 99);
            for (size_t j = 0; j < sizeof(out); j++) ASSERT_EQ(out[j], 0xa5);
        }
        uint8_t wrong_sk[96]; memcpy(wrong_sk, sk, 96); wrong_sk[95] ^= 1;
        bool accepted = zcode_shadow_election_pq_sign(ballot, wrong_sk, out, sizeof(out), &n);
        memory_cleanse(wrong_sk, sizeof(wrong_sk));
        ASSERT(!accepted);
        ASSERT(!zcode_shadow_election_pq_sign(NULL, sk, out, sizeof(out), &n));
        ASSERT(!zcode_shadow_election_pq_sign(ballot, NULL, out, sizeof(out), &n));
        ASSERT(!zcode_shadow_election_pq_sign(ballot, sk, NULL, sizeof(out), &n));
        ASSERT(!zcode_shadow_election_pq_sign(ballot, sk, out, sizeof(out), NULL));
        ASSERT(!zcode_shadow_election_pq_sign(ballot, sk, out, 16447, &n));
        ASSERT(!zcode_shadow_election_pq_verify(NULL, 16448, NULL, &parsed));
        ASSERT(!zcode_shadow_election_pq_verify(wire, 16448, NULL, NULL));
        const size_t lengths[] = {0, 1, 223, 224, 16447, 16449, SIZE_MAX};
        for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++)
            ASSERT(!zcode_shadow_election_pq_verify(wire, lengths[i], NULL, &parsed));
        ASSERT(!zcode_shadow_election_pq_matches_election(NULL, ballot->election_root, ballot->policy_root));
        ASSERT(!zcode_shadow_election_pq_matches_election(ballot, NULL, ballot->policy_root));
        ASSERT(!zcode_shadow_election_pq_matches_election(ballot, ballot->election_root, NULL));
        PASS();
    } _test_next:;
    return failures;
}

static int shadow_pq_aliases(const struct zcode_shadow_election_pq *ballot,
                             const uint8_t sk[96], const uint8_t wire[16448])
{
    int failures = 0;
    TEST("shadow PQ buffers reject pairwise alias and wrapping ranges before writes") {
        union shadow_pq_storage a, b;
        size_t n = 7;
        memset(&a, 0xa5, sizeof(a));
        a.ballot = *ballot;
        b = a;
        ASSERT(!zcode_shadow_election_pq_sign(&a.ballot, sk, a.bytes, sizeof(a.bytes), &n));
        ASSERT(memcmp(&a, &b, sizeof(a)) == 0);
        ASSERT(!zcode_shadow_election_pq_sign(&a.ballot, a.bytes, b.bytes, sizeof(b.bytes), &n));
        memcpy(a.bytes, sk, 96);
        ASSERT(!zcode_shadow_election_pq_sign(ballot, a.bytes, a.bytes, sizeof(a.bytes), &n));
        a.ballot = *ballot;
        ASSERT(!zcode_shadow_election_pq_sign(&a.ballot, sk, b.bytes, sizeof(b.bytes), &a.length));
        memcpy(a.bytes, sk, 96);
        ASSERT(!zcode_shadow_election_pq_sign(ballot, a.bytes, b.bytes, sizeof(b.bytes), &a.length));
        ASSERT(!zcode_shadow_election_pq_sign(ballot, sk, a.bytes, sizeof(a.bytes), &a.length));
        /* Conflict only in the unused output capacity must still reject. */
        ASSERT(!zcode_shadow_election_pq_sign(ballot, sk, a.bytes, sizeof(a.bytes),
            (size_t *)(void *)(a.bytes + 16448)));
        ASSERT(!zcode_shadow_election_pq_sign(ballot, sk, a.bytes, SIZE_MAX, &n));
        ASSERT(!zcode_shadow_election_pq_sign(ballot, sk,
            (uint8_t *)(uintptr_t)(UINTPTR_MAX - 8), 16448, &n));
        ASSERT(!zcode_shadow_election_pq_sign(ballot, sk, a.bytes, sizeof(a.bytes),
            (size_t *)(uintptr_t)(UINTPTR_MAX - 1)));
        ASSERT(!zcode_shadow_election_pq_sign(
            (const struct zcode_shadow_election_pq *)(uintptr_t)(UINTPTR_MAX - 1),
            sk, a.bytes, sizeof(a.bytes), &n));
        ASSERT(!zcode_shadow_election_pq_sign(ballot,
            (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 1), a.bytes, sizeof(a.bytes), &n));
        memcpy(a.bytes, wire, 16448);
        ASSERT(!zcode_shadow_election_pq_verify(a.bytes, 16448, NULL, &a.ballot));
        ASSERT(!zcode_shadow_election_pq_verify(a.bytes, 16448, a.bytes + 96, &b.ballot));
        ASSERT(!zcode_shadow_election_pq_verify(a.bytes, 16448, b.bytes, &b.ballot));
        ASSERT(!zcode_shadow_election_pq_verify(
            (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 1), 16448, NULL, &b.ballot));
        ASSERT(!zcode_shadow_election_pq_verify(a.bytes, 16448,
            (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 1), &b.ballot));
        ASSERT(!zcode_shadow_election_pq_verify(a.bytes, 16448, NULL,
            (struct zcode_shadow_election_pq *)(uintptr_t)(UINTPTR_MAX - 1)));
        a.ballot = *ballot;
        ASSERT(!zcode_shadow_election_pq_matches_election(
            &a.ballot, a.bytes, ballot->policy_root));
        ASSERT(!zcode_shadow_election_pq_matches_election(
            &a.ballot, ballot->election_root, a.bytes));
        ASSERT(!zcode_shadow_election_pq_matches_election(ballot, a.bytes, a.bytes));
        ASSERT(!zcode_shadow_election_pq_matches_election(
            (const struct zcode_shadow_election_pq *)(uintptr_t)(UINTPTR_MAX - 1),
            a.bytes, b.bytes));
        ASSERT(!zcode_shadow_election_pq_matches_election(ballot,
            (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 1), a.bytes));
        ASSERT(!zcode_shadow_election_pq_matches_election(ballot, a.bytes,
            (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 1)));
        PASS();
    } _test_next:;
    return failures;
}

static int test_shadow_pq(void)
{
    struct zcode_shadow_election_pq ballot = {0};
    uint8_t seed[72], sk[96], wire[16448];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)i;
    bool ok = zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S,
        seed, sizeof(seed), ballot.voter_pk, sizeof(ballot.voter_pk),
        sk, sizeof(sk)) == ZCL_SLHDSA_OK;
    memory_cleanse(seed, sizeof(seed));
    if (!ok) { memory_cleanse(sk, sizeof(sk)); return 1; }
    memset(ballot.election_root, 1, 32);
    memset(ballot.policy_root, 2, 32);
    memset(ballot.choice_root, 3, 32);
    ballot.cast_at_unix = UINT64_C(0x0102030405060708);
    ballot.weight_bps = 10000;
    ballot.election_flags = UINT32_C(0x80000001);
    memcpy(ballot.election_slug, "shadow_2026.12-04", 17);
    int failures = shadow_pq_roundtrip(&ballot, sk, wire);
    if (failures == 0) {
        failures += shadow_pq_invalid(&ballot, sk, wire);
        failures += shadow_pq_aliases(&ballot, sk, wire);
        /* Both inclusive weight limits and the longest canonical slug. */
        ballot.weight_bps = 1;
        memset(ballot.election_slug, 'a', 63);
        ballot.election_slug[63] = 0;
        size_t n = 0;
        struct zcode_shadow_election_pq parsed;
        if (!zcode_shadow_election_pq_sign(&ballot, sk, wire, sizeof(wire), &n) ||
            !zcode_shadow_election_pq_verify(wire, n, NULL, &parsed) ||
            parsed.weight_bps != 1 || memcmp(parsed.election_slug, ballot.election_slug, 64))
            failures++;
    }
    memory_cleanse(sk, sizeof(sk));
    return failures;
}

int test_zcode_seed_election(void)
{
    int failures = test_seed_wire() + test_seed_maturity() +
                   test_shadow_elections() + seed_empty_evidence_regression() +
                   test_shadow_pq();
    TEST("C23 seed and shadow election APIs fail closed") {
        struct vcs_c23_seed_v1 seed;
        struct vcs_c23_shadow_election_v1 election;
        ASSERT_EQ(vcs_c23_seed_validate(NULL), VCS_C23_SEED_ERR_NULL);
        ASSERT_EQ(vcs_c23_seed_parse(NULL, 0, &seed),
                  VCS_C23_SEED_ERR_NULL);
        ASSERT_EQ(vcs_c23_shadow_election_build(NULL, NULL, 0, &election),
                  VCS_C23_SHADOW_ELECTION_NULL);
        PASS();
    } _test_next:;
    printf("=== zcode_seed_election: %d failures ===\n", failures);
    return failures;
}
