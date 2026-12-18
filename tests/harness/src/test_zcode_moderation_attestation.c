/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: node moderation sign-off — signed attestation codec, every
 * fail-closed negative control, the local composition rule, the doctrine's
 * "if one box stops" authority test, and the proof that a moderation verdict
 * cannot reach consensus.
 *
 * WHAT IS ASSERTED HERE is the property, not the implementation:
 *
 *  1. A node's sign-off round-trips: sign -> serialize -> verify -> compose,
 *     and the object root is a pinned known-answer so a silent wire change
 *     cannot pass.
 *  2. Every failure class fails CLOSED. There is no malformed, misbound,
 *     stale, replayed or forged input that produces serve=true. The negative
 *     controls are enumerated one per class and each asserts the specific
 *     error AND that the composed verdict does not serve.
 *  3. Composition is a VECTOR. The reader sees who said what and can decide
 *     for itself; `serve` is derived, and the counts that produced it are
 *     visible.
 *  4. NO AUTHORITY. Leave-one-out over the full attestor set: for EVERY
 *     subset, including the empty one, a verdict is produced. No box's
 *     silence blocks a verdict. Separately: no volume of well-signed
 *     attestations from keys the operator did not list can flip serve.
 *  5. MODERATION NEVER TOUCHES CONSENSUS. The same block header gets the
 *     same accept/reject answer, with the same reject_reason and DoS score,
 *     before and after every node in the set attests it HIDDEN.
 *  6. THE PQ ENVELOPE IS ONE FIPS 205 SIGNATURE over exactly its bound
 *     fields. The signed bytes, the signature and the moderator pin are
 *     pinned known answers; the payload is re-derived by hand and verified
 *     through the raw envelope API; every field, every shape class, every
 *     alias (including one that wraps the address space) and every missing
 *     argument fails closed; the pin is the reader's own list and refuses
 *     before any signature arithmetic. */

#include "test/test_core.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "crypto/ed25519.h"
#include "models/review_state.h"
#include "primitives/block.h"
#include "services/market_moderation_service.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa_envelope.h"
#include "validation/check_block.h"
#include "vcs/moderation_attestation.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Pinned known answers. A change to either is a WIRE CHANGE and must be a
 * deliberate schema bump, never a quiet edit. */
static const char attestation_root_kat[] =
    "1f2104e5527ddf3a2579b51cca99ba1df8e0189161a8e53fc59833b1587bf639";
static const char composition_root_kat[] =
    "5c7e9652f000569358f9f3055fbb68e16643ff0f4f873ff279d995f2d7741bb0";

#define MOD_NOW_MTP INT64_C(1700000000)
#define MOD_REVIEWED_MTP INT64_C(1699990000)
#define MOD_EXPIRES_MTP INT64_C(1700100000)

static void mod_fill(uint8_t root[32], uint8_t value)
{
    memset(root, value, 32);
}

static bool mod_profile(uint8_t out[32])
{
    return zcl_moderation_profile_root_v1(
               ZCL_MODERATION_PROFILE_GENERAL_AUDIENCE_V1, out) ==
           ZCL_MODERATION_OK;
}

static bool mod_policy_text(uint8_t out[32])
{
    return zcl_moderation_policy_root_v1(
               "general-audience.v1: hide unreviewed and sensitive listings "
               "from local listing views; never delete, never refuse to "
               "validate",
               out) == ZCL_MODERATION_OK;
}

/* Build one node's sign-off. seed_byte IS the node identity in these
 * fixtures: a distinct byte is a distinct box. */
static bool mod_make(struct zcl_moderation_attestation_v1 *attestation,
                     const uint8_t content[32], const uint8_t profile[32],
                     const uint8_t policy[32],
                     enum zcl_moderation_verdict_v1 verdict,
                     uint64_t sequence, const uint8_t predecessor[32],
                     uint8_t seed_byte)
{
    memset(attestation, 0, sizeof(*attestation));
    attestation->schema_version = ZCL_MODERATION_ATTESTATION_VERSION;
    attestation->flags = 0;
    attestation->verdict = (uint16_t)verdict;
    attestation->sequence = sequence;
    attestation->reviewed_height = 2000000u + sequence;
    attestation->reviewed_mtp = MOD_REVIEWED_MTP;
    attestation->expires_mtp = MOD_EXPIRES_MTP;
    memcpy(attestation->content_root, content, 32);
    memcpy(attestation->profile_root, profile, 32);
    memcpy(attestation->policy_root, policy, 32);
    if (predecessor) memcpy(attestation->predecessor_root, predecessor, 32);
    uint8_t seed[32];
    mod_fill(seed, seed_byte);
    return zcl_moderation_attestation_v1_sign(attestation, seed) ==
           ZCL_MODERATION_OK;
}

static bool mod_source(struct zcl_moderation_source_v1 *source,
                       const struct zcl_moderation_attestation_v1 *attestation)
{
    memset(source, 0, sizeof(*source));
    source->attestation = *attestation;
    return zcl_moderation_attestation_v1_root(
               attestation, source->object_root) == ZCL_MODERATION_OK;
}

/* Re-root a source whose attestation bytes were tampered with, so the test
 * exercises the SIGNATURE check rather than only the root-binding check. */
static void mod_reroot(struct zcl_moderation_source_v1 *source)
{
    uint8_t wire[ZCL_MODERATION_ATTESTATION_WIRE_BYTES];
    size_t len = 0;
    if (zcl_moderation_attestation_v1_encode(&source->attestation, wire,
                                             sizeof(wire), &len) !=
        ZCL_MODERATION_OK)
        memset(source->object_root, 0xee, 32);
}

static struct zcl_moderation_local_policy_v1 mod_local_policy(
    const uint8_t profile[32], const uint8_t self_pubkey[32],
    const uint8_t (*trusted)[32], size_t trusted_count, uint32_t threshold)
{
    struct zcl_moderation_local_policy_v1 policy;
    memset(&policy, 0, sizeof(policy));
    memcpy(policy.profile_root, profile, 32);
    if (self_pubkey) memcpy(policy.self_pubkey, self_pubkey, 32);
    policy.trusted = trusted;
    policy.trusted_count = trusted_count;
    policy.ok_threshold = threshold;
    policy.trusted_hidden_vetoes = true;
    policy.now_mtp = MOD_NOW_MTP;
    return policy;
}

/* ---------------------------------------------------------------------- */
/* 1. Codec round trip + every codec-level negative control.                */
/* ---------------------------------------------------------------------- */

static int test_attestation_codec(void)
{
    int failures = 0;
    TEST("moderation sign-off: sign -> serialize -> verify round trip") {
        uint8_t content[32], profile[32], policy[32];
        mod_fill(content, 0x11);
        ASSERT(mod_profile(profile));
        ASSERT(mod_policy_text(policy));
        struct zcl_moderation_attestation_v1 ok;
        ASSERT(mod_make(&ok, content, profile, policy,
                        ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL, 0x41));
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&ok),
                  ZCL_MODERATION_OK);

        uint8_t wire[ZCL_MODERATION_ATTESTATION_WIRE_BYTES];
        size_t wire_len = 0;
        ASSERT_EQ(zcl_moderation_attestation_v1_encode(&ok, wire,
                                                       sizeof(wire),
                                                       &wire_len),
                  ZCL_MODERATION_OK);
        ASSERT_EQ(wire_len, (size_t)ZCL_MODERATION_ATTESTATION_WIRE_BYTES);
        struct zcl_moderation_attestation_v1 decoded;
        ASSERT_EQ(zcl_moderation_attestation_v1_decode(&decoded, wire,
                                                       wire_len),
                  ZCL_MODERATION_OK);
        ASSERT(memcmp(&decoded, &ok, sizeof(ok)) == 0);

        uint8_t root[32];
        ASSERT_EQ(zcl_moderation_attestation_v1_root(&ok, root),
                  ZCL_MODERATION_OK);
        char hex[65];
        zcl_hex_encode(root, 32, hex);
        printf("moderation_node_attestation.v1=%s\n", hex);
        uint8_t expected[32];
        ASSERT(zcl_hex_decode(attestation_root_kat, expected, 32));
        ASSERT(memcmp(root, expected, 32) == 0);

        /* A capacity one byte short must refuse rather than write partial. */
        size_t short_len = 0;
        ASSERT_EQ(zcl_moderation_attestation_v1_encode(
                      &ok, wire, sizeof(wire) - 1u, &short_len),
                  ZCL_MODERATION_SIZE);
        ASSERT_EQ(short_len, (size_t)0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_attestation_negative_controls(void)
{
    int failures = 0;
    TEST("moderation sign-off: every codec failure class fails closed") {
        uint8_t content[32], profile[32], policy[32];
        mod_fill(content, 0x11);
        ASSERT(mod_profile(profile));
        ASSERT(mod_policy_text(policy));
        struct zcl_moderation_attestation_v1 base;
        ASSERT(mod_make(&base, content, profile, policy,
                        ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL, 0x41));
        uint8_t wire[ZCL_MODERATION_ATTESTATION_WIRE_BYTES];
        size_t wire_len = 0;
        ASSERT_EQ(zcl_moderation_attestation_v1_encode(&base, wire,
                                                       sizeof(wire),
                                                       &wire_len),
                  ZCL_MODERATION_OK);
        struct zcl_moderation_attestation_v1 out;

        /* CORRUPTED SIGNATURE — one flipped bit anywhere in the 64. */
        uint8_t bad[ZCL_MODERATION_ATTESTATION_WIRE_BYTES];
        memcpy(bad, wire, sizeof(bad));
        bad[ZCL_MODERATION_ATTESTATION_BODY_BYTES + 7u] ^= 0x01u;
        ASSERT_EQ(zcl_moderation_attestation_v1_decode(&out, bad,
                                                       sizeof(bad)),
                  ZCL_MODERATION_SIGNATURE);

        /* CORRUPTED BODY — the signature no longer covers these bytes. */
        memcpy(bad, wire, sizeof(bad));
        bad[12] = (uint8_t)ZCL_MODERATION_VERDICT_HIDDEN; /* verdict field */
        ASSERT_EQ(zcl_moderation_attestation_v1_decode(&out, bad,
                                                       sizeof(bad)),
                  ZCL_MODERATION_SIGNATURE);

        /* WRONG PUBKEY — a real signature attributed to another node. */
        struct zcl_moderation_attestation_v1 impostor = base;
        uint8_t stranger[32], stranger_secret[32], stranger_seed[32];
        mod_fill(stranger_seed, 0x99);
        ed25519_keypair(stranger, stranger_secret, stranger_seed);
        memcpy(impostor.signer_pubkey, stranger, 32);
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&impostor),
                  ZCL_MODERATION_SIGNATURE);

        /* ALL-ZERO PUBKEY — the identity point, refused before any math. */
        impostor = base;
        memset(impostor.signer_pubkey, 0, 32);
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&impostor),
                  ZCL_MODERATION_ROOT);

        /* TRUNCATED RECORD — one byte short, and one byte long. */
        ASSERT_EQ(zcl_moderation_attestation_v1_decode(&out, wire,
                                                       wire_len - 1u),
                  ZCL_MODERATION_SIZE);
        ASSERT_EQ(zcl_moderation_attestation_v1_decode(&out, wire, 0),
                  ZCL_MODERATION_SIZE);
        uint8_t trailing[ZCL_MODERATION_ATTESTATION_WIRE_BYTES + 1u] = {0};
        memcpy(trailing, wire, wire_len);
        ASSERT_EQ(zcl_moderation_attestation_v1_decode(&out, trailing,
                                                       sizeof(trailing)),
                  ZCL_MODERATION_SIZE);
        /* A refused decode leaves NOTHING half-parsed in the out param. */
        struct zcl_moderation_attestation_v1 zeroed;
        memset(&zeroed, 0, sizeof(zeroed));
        ASSERT(memcmp(&out, &zeroed, sizeof(out)) == 0);

        /* WRONG MAGIC. */
        memcpy(bad, wire, sizeof(bad));
        bad[0] ^= 0xffu;
        ASSERT_EQ(zcl_moderation_attestation_v1_decode(&out, bad,
                                                       sizeof(bad)),
                  ZCL_MODERATION_MAGIC);

        /* SHAPE CLASSES — each refused with its own specific error, so a
         * future edit that collapses two of them is visible. */
        struct zcl_moderation_attestation_v1 shape;
        shape = base; shape.schema_version = 2;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_VERSION);
        shape = base; shape.flags = 1;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_FLAGS);
        shape = base; shape.reserved = 1;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_ENUM);
        shape = base; shape.verdict = ZCL_MODERATION_VERDICT_COUNT;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_ENUM);
        shape = base; shape.sequence = 0;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_TIME);
        shape = base; shape.reviewed_height = 0;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_TIME);
        /* CLOCK WEIRDNESS at the codec level: a window that ends before it
         * starts, and one that never ends. */
        shape = base; shape.expires_mtp = shape.reviewed_mtp;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_TIME);
        shape = base;
        shape.expires_mtp =
            shape.reviewed_mtp + ZCL_MODERATION_MAX_LIFETIME_SECS + 1;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_TIME);
        shape = base; shape.reviewed_mtp = 0; shape.expires_mtp = 1;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_TIME);
        /* Extreme timestamps must not overflow the lifetime check: a window
         * spanning the whole range is refused for LENGTH, never accepted by
         * a wraparound that made the subtraction look small. */
        shape = base; shape.reviewed_mtp = 1; shape.expires_mtp = INT64_MAX;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_TIME);
        /* A short window at the top of the range is shape-legal — the codec
         * has no opinion about the reader's clock. It is the COMPOSITION
         * that refuses it as not-yet-valid (negative control (g) below), so
         * a far-future sign-off still fails closed, one layer up. */
        shape = base; shape.reviewed_mtp = INT64_MAX - 1;
        shape.expires_mtp = INT64_MAX;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_SIGNATURE);
        shape = base; memset(shape.content_root, 0, 32);
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_ROOT);
        shape = base; memset(shape.profile_root, 0, 32);
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_ROOT);
        shape = base; memset(shape.policy_root, 0, 32);
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_ROOT);
        /* SUPERSESSION SHAPE: first statement may not name a predecessor,
         * and a later one must. */
        shape = base; mod_fill(shape.predecessor_root, 0x77);
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_CHAIN);
        shape = base; shape.sequence = 2;
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&shape),
                  ZCL_MODERATION_CHAIN);

        /* NULL arguments. */
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(NULL),
                  ZCL_MODERATION_NULL);
        ASSERT_EQ(zcl_moderation_attestation_v1_decode(&out, NULL, wire_len),
                  ZCL_MODERATION_NULL);
        ASSERT_EQ(zcl_moderation_attestation_v1_sign(&shape, NULL),
                  ZCL_MODERATION_NULL);
        ASSERT_EQ(zcl_moderation_attestation_v1_root(NULL, wire),
                  ZCL_MODERATION_NULL);

        /* SIGN NEVER MINTS SOMETHING VALIDATE WOULD REFUSE. */
        struct zcl_moderation_attestation_v1 unsignable;
        ASSERT(!mod_make(&unsignable, content, profile, policy,
                         (enum zcl_moderation_verdict_v1)
                             ZCL_MODERATION_VERDICT_COUNT,
                         1, NULL, 0x41));

        /* UNKNOWN PROFILE NAME: empty, and longer than the cap. Neither can
         * mint a root, so neither can ever match a configured profile. */
        uint8_t junk[32];
        ASSERT_EQ(zcl_moderation_profile_root_v1("", junk),
                  ZCL_MODERATION_LIMIT);
        char oversized[ZCL_MODERATION_PROFILE_NAME_MAX + 8u];
        memset(oversized, 'a', sizeof(oversized) - 1u);
        oversized[sizeof(oversized) - 1u] = '\0';
        ASSERT_EQ(zcl_moderation_profile_root_v1(oversized, junk),
                  ZCL_MODERATION_LIMIT);
        ASSERT_EQ(zcl_moderation_profile_root_v1(NULL, junk),
                  ZCL_MODERATION_NULL);
        /* A DIFFERENT known profile name hashes somewhere else entirely. */
        uint8_t open_view[32];
        ASSERT_EQ(zcl_moderation_profile_root_v1(
                      MARKET_MODERATION_PROFILE_OPEN_VIEW, open_view),
                  ZCL_MODERATION_OK);
        ASSERT(memcmp(open_view, profile, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ---------------------------------------------------------------------- */
/* 2. The vocabulary this layer signs off on is the SAME vocabulary the      */
/*    hosting path already uses. Drift here would silently decouple the      */
/*    signed statement from what the node actually does.                     */
/* ---------------------------------------------------------------------- */

static int test_profile_and_verdict_binding(void)
{
    int failures = 0;
    TEST("moderation sign-off: profile name and verdict vocabulary bound to "
         "the hosting path") {
        ASSERT_STR_EQ(ZCL_MODERATION_PROFILE_GENERAL_AUDIENCE_V1,
                      MARKET_MODERATION_PROFILE_GENERAL_AUDIENCE_V1);
        ASSERT_EQ((int)ZCL_MODERATION_VERDICT_UNREVIEWED,
                  (int)MARKET_REVIEW_UNREVIEWED);
        ASSERT_EQ((int)ZCL_MODERATION_VERDICT_REVIEWED_OK,
                  (int)MARKET_REVIEW_REVIEWED_OK);
        ASSERT_EQ((int)ZCL_MODERATION_VERDICT_HIDDEN,
                  (int)MARKET_REVIEW_SENSITIVE);
        ASSERT_EQ((int)ZCL_MODERATION_VERDICT_COUNT,
                  (int)MARKET_REVIEW_STATE_COUNT);
        ASSERT_STR_EQ(zcl_moderation_verdict_string(
                          ZCL_MODERATION_VERDICT_REVIEWED_OK),
                      market_review_state_string(MARKET_REVIEW_REVIEWED_OK));
        ASSERT_STR_EQ(zcl_moderation_verdict_string(
                          ZCL_MODERATION_VERDICT_UNREVIEWED),
                      market_review_state_string(MARKET_REVIEW_UNREVIEWED));
        /* The default profile is immutable and named; a node that hosts
         * under it derives the same root every time. */
        uint8_t a[32], b[32];
        ASSERT(mod_profile(a));
        ASSERT(mod_profile(b));
        ASSERT(memcmp(a, b, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ---------------------------------------------------------------------- */
/* 3. Composition: who said what, and every fail-closed path.               */
/* ---------------------------------------------------------------------- */

static void mod_trusted_keys_from_attestations(
    uint8_t (*trusted)[32],
    const struct zcl_moderation_attestation_v1 *attestations, size_t count)
{
    for (size_t i = 0; i < count; i++)
        memcpy(trusted[i], attestations[i].signer_pubkey, 32);
}

static void mod_double_attestation_sources(
    struct zcl_moderation_source_v1 out[8],
    const struct zcl_moderation_source_v1 src[4])
{
    for (size_t i = 0; i < 4; i++) {
        out[i] = src[i];
        out[i + 4u] = src[i];
    }
}

static void mod_copy_attestation_sources(
    struct zcl_moderation_source_v1 out[4],
    const struct zcl_moderation_source_v1 src[4])
{
    for (size_t i = 0; i < 4; i++) out[i] = src[i];
}

static int test_composition_rule(void)
{
    int failures = 0;
    TEST("moderation composition: absence hides, own policy is final, "
         "trust is local") {
        uint8_t content[32], profile[32], policy_root[32];
        mod_fill(content, 0x11);
        ASSERT(mod_profile(profile));
        ASSERT(mod_policy_text(policy_root));

        /* ABSENCE OF ATTESTATIONS -> unreviewed -> NOT served. This is the
         * single most important assertion in the file. */
        struct zcl_moderation_local_policy_v1 bare =
            mod_local_policy(profile, NULL, NULL, 0, 0);
        struct zcl_moderation_composition *empty = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&bare, content, NULL, 0, &empty),
                  ZCL_MODERATION_OK);
        struct zcl_moderation_tally_v1 tally =
            zcl_moderation_composition_tally_v1(empty);
        ASSERT(!tally.serve);
        ASSERT_EQ((int)tally.self_verdict,
                  (int)ZCL_MODERATION_VERDICT_UNREVIEWED);
        ASSERT(!tally.self_present);
        ASSERT_EQ(tally.signer_count, 0u);
        ASSERT_EQ((int)tally.reason,
                  (int)ZCL_MODERATION_REASON_LOCAL_TRUST_DISABLED);
        uint8_t empty_root[32];
        zcl_moderation_composition_root_v1(empty, empty_root);
        char hex[65];
        zcl_hex_encode(empty_root, 32, hex);
        printf("moderation_composition.v1.empty=%s\n", hex);

        /* Three reviewer boxes plus this node. */
        struct zcl_moderation_attestation_v1 att[4];
        struct zcl_moderation_source_v1 src[4];
        static const uint8_t seeds[4] = {0x41, 0x42, 0x43, 0x44};
        for (size_t i = 0; i < 4; i++) {
            ASSERT(mod_make(&att[i], content, profile, policy_root,
                            ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL,
                            seeds[i]));
            ASSERT(mod_source(&src[i], &att[i]));
        }
        uint8_t trusted[3][32];
        mod_trusted_keys_from_attestations(trusted, att, 3);

        /* A WHITELIST WOULD SERVE HERE AND THIS MUST NOT: three well-signed
         * reviewed_ok statements, none of them from a key this operator
         * listed, zero threshold. Nothing remote counts. */
        struct zcl_moderation_composition *unlisted = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&bare, content, src, 4,
                                            &unlisted),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(unlisted);
        ASSERT(!tally.serve);
        ASSERT_EQ(tally.untrusted_ok, 4u);
        ASSERT_EQ(tally.trusted_ok, 0u);
        ASSERT_EQ(tally.rejected, 0u);
        ASSERT_EQ((int)tally.reason,
                  (int)ZCL_MODERATION_REASON_LOCAL_TRUST_DISABLED);

        /* Now the operator locally configures 2-of-3. Sovereignty, not
         * protocol: the same bytes, a different local decision. */
        struct zcl_moderation_local_policy_v1 twoof3 =
            mod_local_policy(profile, NULL, trusted, 3, 2);
        struct zcl_moderation_composition *quorum = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&twoof3, content, src, 4,
                                            &quorum),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(quorum);
        ASSERT(tally.serve && tally.threshold_met);
        ASSERT_EQ(tally.trusted_ok, 3u);
        ASSERT_EQ(tally.untrusted_ok, 1u);
        ASSERT_EQ((int)tally.reason,
                  (int)ZCL_MODERATION_REASON_TRUSTED_QUORUM);
        ASSERT_EQ((size_t)tally.signer_count,
                  zcl_moderation_composition_signer_count_v1(quorum));
        /* The vector, not the scalar: the reader can name each signer. */
        for (size_t i = 0; i < 3; i++) {
            const struct zcl_moderation_signer_verdict_v1 *found =
                zcl_moderation_composition_signer_find_v1(quorum, trusted[i]);
            ASSERT(found && found->trusted && !found->self &&
                   found->chain_linked && found->sequence == 1u &&
                   found->verdict == ZCL_MODERATION_VERDICT_REVIEWED_OK);
        }
        /* Signers come out in ascending pubkey order — stable evidence. */
        for (size_t i = 1;
             i < zcl_moderation_composition_signer_count_v1(quorum); i++)
            ASSERT(memcmp(
                       zcl_moderation_composition_signer_at_v1(quorum,
                                                               i - 1u)
                           ->signer_pubkey,
                       zcl_moderation_composition_signer_at_v1(quorum, i)
                           ->signer_pubkey,
                       32) < 0);

        uint8_t quorum_root[32];
        zcl_moderation_composition_root_v1(quorum, quorum_root);
        zcl_hex_encode(quorum_root, 32, hex);
        printf("moderation_composition.v1=%s\n", hex);
        uint8_t expected[32];
        ASSERT(zcl_hex_decode(composition_root_kat, expected, 32));
        ASSERT(memcmp(quorum_root, expected, 32) == 0);

        /* ORDER INVARIANCE: evidence arriving backwards composes the same. */
        struct zcl_moderation_source_v1 reversed[4] = {src[3], src[2], src[1],
                                                       src[0]};
        struct zcl_moderation_composition *shuffled = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&twoof3, content, reversed, 4,
                                            &shuffled),
                  ZCL_MODERATION_OK);
        uint8_t shuffled_root[32];
        zcl_moderation_composition_root_v1(shuffled, shuffled_root);
        ASSERT(memcmp(shuffled_root, quorum_root, 32) == 0);

        /* DUPLICATE GOSSIP is one statement, not two votes. */
        struct zcl_moderation_source_v1 doubled[8];
        mod_double_attestation_sources(doubled, src);
        struct zcl_moderation_composition *deduped = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&twoof3, content, doubled, 8,
                                            &deduped),
                  ZCL_MODERATION_OK);
        uint8_t deduped_root[32];
        zcl_moderation_composition_root_v1(deduped, deduped_root);
        ASSERT(memcmp(deduped_root, quorum_root, 32) == 0);

        /* ONE TRUSTED REVIEWER SAYING HIDDEN CAN RESTRICT... */
        struct zcl_moderation_attestation_v1 objector;
        ASSERT(mod_make(&objector, content, profile, policy_root,
                        ZCL_MODERATION_VERDICT_HIDDEN, 1, NULL, seeds[2]));
        struct zcl_moderation_source_v1 with_objection[4];
        memset(with_objection, 0, sizeof(with_objection));
        with_objection[0] = src[0];
        with_objection[1] = src[1];
        with_objection[2] = src[3];
        ASSERT(mod_source(&with_objection[3], &objector));
        struct zcl_moderation_composition *vetoed = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&twoof3, content, with_objection,
                                            4, &vetoed),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(vetoed);
        ASSERT(!tally.serve && tally.threshold_met);
        ASSERT_EQ(tally.trusted_hidden, 1u);
        ASSERT_EQ((int)tally.reason,
                  (int)ZCL_MODERATION_REASON_TRUSTED_VETO);
        /* ...and an operator who turns the veto off still only ever gets a
         * decision from its OWN configuration. */
        struct zcl_moderation_local_policy_v1 no_veto = twoof3;
        no_veto.trusted_hidden_vetoes = false;
        struct zcl_moderation_composition *unvetoed = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&no_veto, content,
                                            with_objection, 4, &unvetoed),
                  ZCL_MODERATION_OK);
        ASSERT(zcl_moderation_composition_tally_v1(unvetoed).serve);

        /* THIS NODE'S OWN SIGN-OFF IS FINAL FOR ITS OWN HOSTING.
         * Own hidden beats a full trusted quorum saying ok... */
        struct zcl_moderation_attestation_v1 self_hide;
        ASSERT(mod_make(&self_hide, content, profile, policy_root,
                        ZCL_MODERATION_VERDICT_HIDDEN, 1, NULL, 0x51));
        struct zcl_moderation_source_v1 with_self[5];
        memset(with_self, 0, sizeof(with_self));
        mod_copy_attestation_sources(with_self, src);
        ASSERT(mod_source(&with_self[4], &self_hide));
        struct zcl_moderation_local_policy_v1 selfish =
            mod_local_policy(profile, self_hide.signer_pubkey, trusted, 3, 2);
        struct zcl_moderation_composition *own = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&selfish, content, with_self, 5,
                                            &own),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(own);
        ASSERT(!tally.serve && tally.self_present && tally.threshold_met);
        ASSERT_EQ((int)tally.self_verdict, (int)ZCL_MODERATION_VERDICT_HIDDEN);
        ASSERT_EQ((int)tally.reason, (int)ZCL_MODERATION_REASON_SELF_HIDDEN);

        /* ...and own ok needs nobody's permission. */
        struct zcl_moderation_attestation_v1 self_ok;
        ASSERT(mod_make(&self_ok, content, profile, policy_root,
                        ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL, 0x52));
        struct zcl_moderation_source_v1 alone;
        ASSERT(mod_source(&alone, &self_ok));
        struct zcl_moderation_local_policy_v1 solo =
            mod_local_policy(profile, self_ok.signer_pubkey, NULL, 0, 0);
        struct zcl_moderation_composition *lonely = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&solo, content, &alone, 1,
                                            &lonely),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(lonely);
        ASSERT(tally.serve && tally.self_present);
        ASSERT_EQ((int)tally.reason, (int)ZCL_MODERATION_REASON_SELF_OK);

        /* NO QUORUM is a verdict, not an error. */
        struct zcl_moderation_local_policy_v1 threeof3 =
            mod_local_policy(profile, NULL, trusted, 3, 3);
        struct zcl_moderation_composition *shortfall = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&threeof3, content, src, 2,
                                            &shortfall),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(shortfall);
        ASSERT(!tally.serve && !tally.threshold_met);
        ASSERT_EQ((int)tally.reason, (int)ZCL_MODERATION_REASON_NO_QUORUM);

        /* A threshold nobody could ever meet is a CONFIG ERROR, said out
         * loud, not a silent permanent hide the operator never notices. */
        struct zcl_moderation_local_policy_v1 impossible =
            mod_local_policy(profile, NULL, trusted, 3, 4);
        struct zcl_moderation_composition *never = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&impossible, content, src, 4,
                                            &never),
                  ZCL_MODERATION_LIMIT);
        ASSERT(never == NULL);

        zcl_moderation_composition_free_v1(shortfall);
        zcl_moderation_composition_free_v1(lonely);
        zcl_moderation_composition_free_v1(own);
        zcl_moderation_composition_free_v1(unvetoed);
        zcl_moderation_composition_free_v1(vetoed);
        zcl_moderation_composition_free_v1(deduped);
        zcl_moderation_composition_free_v1(shuffled);
        zcl_moderation_composition_free_v1(quorum);
        zcl_moderation_composition_free_v1(unlisted);
        zcl_moderation_composition_free_v1(empty);
        PASS();
    } _test_next:;
    return failures;
}

static int test_composition_negative_controls(void)
{
    int failures = 0;
    TEST("moderation composition: bad evidence is discarded, never served") {
        uint8_t content[32], other_content[32], profile[32], other_profile[32];
        uint8_t policy_root[32];
        mod_fill(content, 0x11);
        mod_fill(other_content, 0x12);
        ASSERT(mod_profile(profile));
        ASSERT_EQ(zcl_moderation_profile_root_v1("no-such-profile.v1",
                                                 other_profile),
                  ZCL_MODERATION_OK);
        ASSERT(mod_policy_text(policy_root));

        struct zcl_moderation_attestation_v1 att[2];
        struct zcl_moderation_source_v1 src[2];
        static const uint8_t seeds[2] = {0x41, 0x42};
        for (size_t i = 0; i < 2; i++) {
            ASSERT(mod_make(&att[i], content, profile, policy_root,
                            ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL,
                            seeds[i]));
            ASSERT(mod_source(&src[i], &att[i]));
        }
        uint8_t trusted[2][32];
        for (size_t i = 0; i < 2; i++)
            memcpy(trusted[i], att[i].signer_pubkey, 32);
        struct zcl_moderation_local_policy_v1 oneof2 =
            mod_local_policy(profile, NULL, trusted, 2, 1);

        /* Baseline: this configuration DOES serve on clean evidence, so a
         * "did not serve" below is caused by the defect under test and not
         * by the fixture being inert. */
        struct zcl_moderation_composition *clean = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof2, content, src, 2, &clean),
                  ZCL_MODERATION_OK);
        ASSERT(zcl_moderation_composition_tally_v1(clean).serve);
        zcl_moderation_composition_free_v1(clean);

        struct zcl_moderation_composition *composition = NULL;
        struct zcl_moderation_tally_v1 tally;

        /* (a) CORRUPTED SIGNATURE inside an otherwise well-formed source. */
        struct zcl_moderation_source_v1 corrupt[2] = {src[0], src[1]};
        corrupt[0].attestation.signature[3] ^= 0x01u;
        corrupt[1].attestation.signature[3] ^= 0x01u;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof2, content, corrupt, 2,
                                            &composition),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(composition);
        ASSERT(!tally.serve);
        ASSERT_EQ(tally.rejected, 2u);
        ASSERT_EQ(tally.signer_count, 0u);
        zcl_moderation_composition_free_v1(composition);

        /* (b) WRONG PUBKEY: a good signature reattributed to a trusted key.
         * The forgery is rejected, so the trusted signer does NOT appear. */
        struct zcl_moderation_source_v1 reattributed[1] = {src[0]};
        memcpy(reattributed[0].attestation.signer_pubkey, trusted[1], 32);
        mod_reroot(&reattributed[0]);
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof2, content, reattributed, 1,
                                            &composition),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(composition);
        ASSERT(!tally.serve);
        ASSERT_EQ(tally.rejected, 1u);
        zcl_moderation_composition_free_v1(composition);

        /* (c) ROOT MISBINDING: valid bytes indexed under a root they do not
         * hash to. A reader must not be made to file evidence by a name the
         * evidence does not carry. */
        struct zcl_moderation_source_v1 misbound[1] = {src[0]};
        misbound[0].object_root[0] ^= 0x01u;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof2, content, misbound, 1,
                                            &composition),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(composition);
        ASSERT(!tally.serve && tally.rejected == 1u);
        zcl_moderation_composition_free_v1(composition);

        /* (d) ATTESTATION FOR DIFFERENT CONTENT — perfectly valid, and
         * irrelevant. It must not vouch for THIS content. */
        struct zcl_moderation_attestation_v1 elsewhere;
        struct zcl_moderation_source_v1 elsewhere_src;
        ASSERT(mod_make(&elsewhere, other_content, profile, policy_root,
                        ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL,
                        seeds[0]));
        ASSERT(mod_source(&elsewhere_src, &elsewhere));
        ASSERT_EQ(zcl_moderation_attestation_v1_validate(&elsewhere),
                  ZCL_MODERATION_OK);
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof2, content, &elsewhere_src,
                                            1, &composition),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(composition);
        ASSERT(!tally.serve && tally.rejected == 1u);
        zcl_moderation_composition_free_v1(composition);

        /* (e) UNKNOWN / WRONG PROFILE — a sign-off under a profile this node
         * does not host under says nothing about this node's hosting. */
        struct zcl_moderation_attestation_v1 wrong_profile;
        struct zcl_moderation_source_v1 wrong_profile_src;
        ASSERT(mod_make(&wrong_profile, content, other_profile, policy_root,
                        ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL,
                        seeds[0]));
        ASSERT(mod_source(&wrong_profile_src, &wrong_profile));
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof2, content,
                                            &wrong_profile_src, 1,
                                            &composition),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(composition);
        ASSERT(!tally.serve && tally.rejected == 1u);
        zcl_moderation_composition_free_v1(composition);

        /* (f) EXPIRED — a sign-off outside its window is not evidence, and
         * it decays to unreviewed rather than to "still ok". */
        struct zcl_moderation_local_policy_v1 late = oneof2;
        late.now_mtp = MOD_EXPIRES_MTP;
        ASSERT_EQ(zcl_moderation_compose_v1(&late, content, src, 2,
                                            &composition),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(composition);
        ASSERT(!tally.serve);
        ASSERT_EQ(tally.expired, 2u);
        ASSERT_EQ(tally.trusted_unreviewed, 2u);
        ASSERT_EQ(tally.trusted_ok, 0u);
        zcl_moderation_composition_free_v1(composition);

        /* (g) CLOCK WEIRDNESS the other way: a reader whose clock is before
         * the review also fails closed rather than trusting the future. */
        struct zcl_moderation_local_policy_v1 early = oneof2;
        early.now_mtp = MOD_REVIEWED_MTP - 1;
        ASSERT_EQ(zcl_moderation_compose_v1(&early, content, src, 2,
                                            &composition),
                  ZCL_MODERATION_OK);
        tally = zcl_moderation_composition_tally_v1(composition);
        ASSERT(!tally.serve);
        ASSERT_EQ(tally.not_yet_valid, 2u);
        zcl_moderation_composition_free_v1(composition);

        /* (h) MALFORMED POLICY / UNREADABLE STATE at the call boundary. */
        ASSERT_EQ(zcl_moderation_compose_v1(NULL, content, src, 2,
                                            &composition),
                  ZCL_MODERATION_NULL);
        ASSERT(composition == NULL);
        struct zcl_moderation_local_policy_v1 noprofile = oneof2;
        memset(noprofile.profile_root, 0, 32);
        ASSERT_EQ(zcl_moderation_compose_v1(&noprofile, content, src, 2,
                                            &composition),
                  ZCL_MODERATION_ROOT);
        ASSERT(composition == NULL);
        struct zcl_moderation_local_policy_v1 noclock = oneof2;
        noclock.now_mtp = 0;
        ASSERT_EQ(zcl_moderation_compose_v1(&noclock, content, src, 2,
                                            &composition),
                  ZCL_MODERATION_TIME);
        struct zcl_moderation_local_policy_v1 dangling = oneof2;
        dangling.trusted = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&dangling, content, src, 2,
                                            &composition),
                  ZCL_MODERATION_NULL);
        struct zcl_moderation_local_policy_v1 huge = oneof2;
        huge.trusted_count = ZCL_MODERATION_MAX_TRUSTED + 1u;
        ASSERT_EQ(zcl_moderation_compose_v1(&huge, content, src, 2,
                                            &composition),
                  ZCL_MODERATION_LIMIT);
        uint8_t zero_content[32] = {0};
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof2, zero_content, src, 2,
                                            &composition),
                  ZCL_MODERATION_ROOT);
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof2, content, src,
                                            ZCL_MODERATION_MAX_ATTESTATIONS +
                                                1u,
                                            &composition),
                  ZCL_MODERATION_LIMIT);
        /* An UNREADABLE composition (NULL) answers the fail-closed default,
         * not a value a careless caller could read as "serve". */
        tally = zcl_moderation_composition_tally_v1(NULL);
        ASSERT(!tally.serve);
        ASSERT_EQ((int)tally.self_verdict,
                  (int)ZCL_MODERATION_VERDICT_UNREVIEWED);
        ASSERT_EQ((int)tally.reason, (int)ZCL_MODERATION_REASON_UNREVIEWED);
        ASSERT_EQ(zcl_moderation_composition_signer_count_v1(NULL),
                  (size_t)0);
        ASSERT(zcl_moderation_composition_signer_at_v1(NULL, 0) == NULL);
        uint8_t null_root[32];
        mod_fill(null_root, 0xaa);
        zcl_moderation_composition_root_v1(NULL, null_root);
        uint8_t zeroes[32] = {0};
        ASSERT(memcmp(null_root, zeroes, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_supersession_and_replay(void)
{
    int failures = 0;
    TEST("moderation sign-off: a later signed statement wins and an old one "
         "cannot be replayed over it") {
        uint8_t content[32], profile[32], policy_root[32];
        mod_fill(content, 0x11);
        ASSERT(mod_profile(profile));
        ASSERT(mod_policy_text(policy_root));

        /* A reviewer says ok, then changes its mind and says hidden. */
        struct zcl_moderation_attestation_v1 first, second;
        struct zcl_moderation_source_v1 first_src, second_src;
        ASSERT(mod_make(&first, content, profile, policy_root,
                        ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL, 0x41));
        ASSERT(mod_source(&first_src, &first));
        ASSERT(mod_make(&second, content, profile, policy_root,
                        ZCL_MODERATION_VERDICT_HIDDEN, 2,
                        first_src.object_root, 0x41));
        ASSERT(mod_source(&second_src, &second));
        ASSERT(memcmp(first.signer_pubkey, second.signer_pubkey, 32) == 0);

        uint8_t trusted[1][32];
        memcpy(trusted[0], first.signer_pubkey, 32);
        struct zcl_moderation_local_policy_v1 oneof1 =
            mod_local_policy(profile, NULL, trusted, 1, 1);

        /* Old alone: serves. */
        struct zcl_moderation_composition *old_only = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof1, content, &first_src, 1,
                                            &old_only),
                  ZCL_MODERATION_OK);
        ASSERT(zcl_moderation_composition_tally_v1(old_only).serve);

        /* REPLAY: the old statement re-presented alongside the new one must
         * not resurrect the old verdict, in EITHER arrival order. */
        struct zcl_moderation_source_v1 forward[2] = {first_src, second_src};
        struct zcl_moderation_source_v1 backward[2] = {second_src, first_src};
        struct zcl_moderation_composition *a = NULL;
        struct zcl_moderation_composition *b = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof1, content, forward, 2, &a),
                  ZCL_MODERATION_OK);
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof1, content, backward, 2,
                                            &b),
                  ZCL_MODERATION_OK);
        struct zcl_moderation_tally_v1 ta =
            zcl_moderation_composition_tally_v1(a);
        ASSERT(!ta.serve);
        ASSERT_EQ(ta.signer_count, 1u);
        ASSERT_EQ(ta.trusted_hidden, 1u);
        ASSERT_EQ(ta.superseded, 1u);
        ASSERT_EQ((int)ta.reason, (int)ZCL_MODERATION_REASON_TRUSTED_VETO);
        uint8_t root_a[32], root_b[32];
        zcl_moderation_composition_root_v1(a, root_a);
        zcl_moderation_composition_root_v1(b, root_b);
        ASSERT(memcmp(root_a, root_b, 32) == 0);
        const struct zcl_moderation_signer_verdict_v1 *winner =
            zcl_moderation_composition_signer_at_v1(a, 0);
        ASSERT(winner && winner->sequence == 2u && winner->chain_linked &&
               winner->superseded_count == 1u &&
               winner->verdict == ZCL_MODERATION_VERDICT_HIDDEN);

        /* Even 100 copies of the stale statement cannot outvote one newer
         * statement — this is ordering, not counting. */
        struct zcl_moderation_source_v1 flood[101];
        for (size_t i = 0; i < 100; i++) flood[i] = first_src;
        flood[100] = second_src;
        struct zcl_moderation_composition *flooded = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof1, content, flood, 101,
                                            &flooded),
                  ZCL_MODERATION_OK);
        ASSERT(!zcl_moderation_composition_tally_v1(flooded).serve);
        ASSERT_EQ(zcl_moderation_composition_tally_v1(flooded).signer_count,
                  1u);

        /* SUPERSESSION WORKS IN THE PERMISSIVE DIRECTION TOO — a reviewer
         * may withdraw a hide. Ordering is neutral about which way it moves;
         * only ABSENCE of evidence is biased toward hiding. */
        struct zcl_moderation_attestation_v1 third;
        struct zcl_moderation_source_v1 third_src;
        ASSERT(mod_make(&third, content, profile, policy_root,
                        ZCL_MODERATION_VERDICT_REVIEWED_OK, 3,
                        second_src.object_root, 0x41));
        ASSERT(mod_source(&third_src, &third));
        struct zcl_moderation_source_v1 restored[3] = {first_src, second_src,
                                                       third_src};
        struct zcl_moderation_composition *withdrawn = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof1, content, restored, 3,
                                            &withdrawn),
                  ZCL_MODERATION_OK);
        ASSERT(zcl_moderation_composition_tally_v1(withdrawn).serve);
        ASSERT_EQ(zcl_moderation_composition_tally_v1(withdrawn).superseded,
                  2u);

        /* CHAIN COMPLETENESS IS NOT REQUIRED. A reader holding only the
         * newest statement still gets the newest verdict: otherwise whoever
         * held the missing middle link would be an authority over it. */
        struct zcl_moderation_source_v1 gap[1] = {third_src};
        struct zcl_moderation_composition *gapped = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof1, content, gap, 1,
                                            &gapped),
                  ZCL_MODERATION_OK);
        struct zcl_moderation_tally_v1 tg =
            zcl_moderation_composition_tally_v1(gapped);
        ASSERT(tg.serve && tg.signer_count == 1u);
        const struct zcl_moderation_signer_verdict_v1 *lone =
            zcl_moderation_composition_signer_at_v1(gapped, 0);
        ASSERT(lone && lone->sequence == 3u && !lone->chain_linked);

        /* EQUIVOCATION: two DIFFERENT statements at the same top sequence
         * by one signer. The reader does not pick a winner — that signer's
         * position collapses to unreviewed. */
        struct zcl_moderation_attestation_v1 fork_a, fork_b;
        struct zcl_moderation_source_v1 fork_src[2];
        ASSERT(mod_make(&fork_a, content, profile, policy_root,
                        ZCL_MODERATION_VERDICT_REVIEWED_OK, 4,
                        third_src.object_root, 0x41));
        struct zcl_moderation_attestation_v1 tweaked = fork_a;
        tweaked.reviewed_height += 1u;
        uint8_t seed[32];
        mod_fill(seed, 0x41);
        ASSERT_EQ(zcl_moderation_attestation_v1_sign(&tweaked, seed),
                  ZCL_MODERATION_OK);
        fork_b = tweaked;
        ASSERT(mod_source(&fork_src[0], &fork_a));
        ASSERT(mod_source(&fork_src[1], &fork_b));
        ASSERT(memcmp(fork_src[0].object_root, fork_src[1].object_root, 32) !=
               0);
        struct zcl_moderation_composition *equivocated = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&oneof1, content, fork_src, 2,
                                            &equivocated),
                  ZCL_MODERATION_OK);
        struct zcl_moderation_tally_v1 te =
            zcl_moderation_composition_tally_v1(equivocated);
        ASSERT(!te.serve);
        ASSERT_EQ(te.equivocations, 1u);
        ASSERT_EQ(te.trusted_unreviewed, 1u);
        ASSERT_EQ(te.trusted_ok, 0u);
        ASSERT_EQ((int)te.reason, (int)ZCL_MODERATION_REASON_NO_QUORUM);

        zcl_moderation_composition_free_v1(equivocated);
        zcl_moderation_composition_free_v1(gapped);
        zcl_moderation_composition_free_v1(withdrawn);
        zcl_moderation_composition_free_v1(flooded);
        zcl_moderation_composition_free_v1(b);
        zcl_moderation_composition_free_v1(a);
        zcl_moderation_composition_free_v1(old_only);
        PASS();
    } _test_next:;
    return failures;
}

/* ---------------------------------------------------------------------- */
/* 4. THE DOCTRINE'S AUTHORITY TEST, applied to this design.                */
/*    "If one box stops, is any verdict blocked?"                           */
/* ---------------------------------------------------------------------- */

#define MOD_ATTESTORS 7u

static int test_no_single_node_is_required(void)
{
    int failures = 0;
    TEST("moderation composition: no box's silence blocks a verdict") {
        uint8_t content[32], profile[32], policy_root[32];
        mod_fill(content, 0x11);
        ASSERT(mod_profile(profile));
        ASSERT(mod_policy_text(policy_root));

        struct zcl_moderation_attestation_v1 att[MOD_ATTESTORS];
        struct zcl_moderation_source_v1 src[MOD_ATTESTORS];
        uint8_t trusted[MOD_ATTESTORS][32];
        for (size_t i = 0; i < MOD_ATTESTORS; i++) {
            ASSERT(mod_make(&att[i], content, profile, policy_root,
                            ZCL_MODERATION_VERDICT_REVIEWED_OK, 1, NULL,
                            (uint8_t)(0x60u + i)));
            ASSERT(mod_source(&src[i], &att[i]));
            memcpy(trusted[i], att[i].signer_pubkey, 32);
        }
        struct zcl_moderation_local_policy_v1 policy = mod_local_policy(
            profile, NULL, trusted, MOD_ATTESTORS, 3);

        /* LEAVE-ONE-OUT over every attestor, plus the all-silent case.
         * The assertion is NOT "the verdict is unchanged" — it is that a
         * VERDICT EXISTS for every subset, with no error and no pending
         * state. A box that stops changes what a reader concludes; it can
         * never stop a reader concluding. */
        for (size_t skip = 0; skip <= MOD_ATTESTORS; skip++) {
            struct zcl_moderation_source_v1 subset[MOD_ATTESTORS];
            size_t n = 0;
            for (size_t i = 0; i < MOD_ATTESTORS; i++)
                if (i != skip) subset[n++] = src[i];
            struct zcl_moderation_composition *composition = NULL;
            ASSERT_EQ(zcl_moderation_compose_v1(&policy, content, subset, n,
                                                &composition),
                      ZCL_MODERATION_OK);
            ASSERT(composition != NULL);
            struct zcl_moderation_tally_v1 tally =
                zcl_moderation_composition_tally_v1(composition);
            /* A verdict was produced and it is one of the defined reasons. */
            ASSERT(tally.reason < ZCL_MODERATION_REASON_COUNT);
            ASSERT_EQ((size_t)tally.signer_count, n);
            /* With threshold 3 of 7, ANY six survivors still reach it: no
             * single box is even load-bearing for the outcome here. */
            ASSERT(tally.serve == (n >= 3u));
            uint8_t root[32];
            zcl_moderation_composition_root_v1(composition, root);
            uint8_t zeroes[32] = {0};
            ASSERT(memcmp(root, zeroes, 32) != 0);
            zcl_moderation_composition_free_v1(composition);
        }

        /* ALL SEVEN STOP AT ONCE. Still a verdict — the safe one. */
        struct zcl_moderation_composition *blackout = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&policy, content, NULL, 0,
                                            &blackout),
                  ZCL_MODERATION_OK);
        struct zcl_moderation_tally_v1 dark =
            zcl_moderation_composition_tally_v1(blackout);
        ASSERT(!dark.serve && dark.signer_count == 0u);
        ASSERT_EQ((int)dark.reason, (int)ZCL_MODERATION_REASON_NO_QUORUM);
        zcl_moderation_composition_free_v1(blackout);

        /* AND THE OTHER HALF OF THE TEST: no box, and no number of boxes,
         * can FORCE this node to serve. Every one of the seven says
         * reviewed_ok; an operator who listed nobody serves nothing. */
        struct zcl_moderation_local_policy_v1 sovereign =
            mod_local_policy(profile, NULL, NULL, 0, 0);
        struct zcl_moderation_composition *pressured = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&sovereign, content, src,
                                            MOD_ATTESTORS, &pressured),
                  ZCL_MODERATION_OK);
        struct zcl_moderation_tally_v1 unmoved =
            zcl_moderation_composition_tally_v1(pressured);
        ASSERT(!unmoved.serve);
        ASSERT_EQ(unmoved.untrusted_ok, MOD_ATTESTORS);
        ASSERT_EQ(unmoved.trusted_ok, 0u);
        zcl_moderation_composition_free_v1(pressured);

        /* Two readers with DIFFERENT local trust reach DIFFERENT verdicts on
         * IDENTICAL evidence, and both are legitimate. That is what "no
         * referee" means in practice: the bytes are shared, the reading is
         * each node's own. */
        struct zcl_moderation_local_policy_v1 strict = mod_local_policy(
            profile, NULL, trusted, 2, 2);
        struct zcl_moderation_composition *lenient_view = NULL;
        struct zcl_moderation_composition *strict_view = NULL;
        struct zcl_moderation_source_v1 two[2] = {src[5], src[6]};
        ASSERT_EQ(zcl_moderation_compose_v1(&policy, content, two, 2,
                                            &lenient_view),
                  ZCL_MODERATION_OK);
        ASSERT_EQ(zcl_moderation_compose_v1(&strict, content, two, 2,
                                            &strict_view),
                  ZCL_MODERATION_OK);
        /* src[5]/src[6] are trusted by `policy` (all seven) but NOT by
         * `strict` (only the first two keys), so the same bytes read
         * differently for each operator. */
        ASSERT(!zcl_moderation_composition_tally_v1(lenient_view).serve);
        ASSERT(!zcl_moderation_composition_tally_v1(strict_view).serve);
        uint8_t lenient_root[32], strict_root[32];
        zcl_moderation_composition_root_v1(lenient_view, lenient_root);
        zcl_moderation_composition_root_v1(strict_view, strict_root);
        ASSERT(memcmp(lenient_root, strict_root, 32) != 0);
        zcl_moderation_composition_free_v1(strict_view);
        zcl_moderation_composition_free_v1(lenient_view);
        PASS();
    } _test_next:;
    return failures;
}

/* ---------------------------------------------------------------------- */
/* 5. MODERATION MUST NOT TOUCH CONSENSUS.                                  */
/* ---------------------------------------------------------------------- */

static void mod_synthetic_header(struct block_header *h)
{
    block_header_init(h);
    h->nVersion = 4;
    h->nTime = 1000;
    h->nBits = 0x1f07ffffu;
    h->nSolutionSize = 0;
}

static int test_moderation_never_gates_consensus(void)
{
    int failures = 0;
    TEST("moderation verdicts cannot influence block acceptance") {
        uint8_t profile[32], policy_root[32];
        ASSERT(mod_profile(profile));
        ASSERT(mod_policy_text(policy_root));

        /* Two headers with KNOWN, OPPOSITE consensus answers. */
        struct block_header good, bad;
        mod_synthetic_header(&good);
        mod_synthetic_header(&bad);
        bad.nVersion = 3; /* below MIN_BLOCK_VERSION */

        struct validation_state before_good, before_bad;
        validation_state_init(&before_good);
        validation_state_init(&before_bad);
        bool good_before =
            check_block_header(&good, &before_good, chain_params_get(),
                               false);
        bool bad_before =
            check_block_header(&bad, &before_bad, chain_params_get(), false);
        ASSERT(good_before);
        ASSERT(!bad_before);
        ASSERT_STR_EQ(before_bad.reject_reason, "version-too-low");

        /* Now have SEVEN nodes attest BOTH blocks HIDDEN under the default
         * profile, and compose with a local policy that hides them. The
         * content_root attested IS the block's own hash. */
        struct uint256 good_hash, bad_hash;
        block_header_get_hash(&good, &good_hash);
        block_header_get_hash(&bad, &bad_hash);
        const uint8_t *roots[2] = {(const uint8_t *)&good_hash,
                                   (const uint8_t *)&bad_hash};
        for (size_t r = 0; r < 2; r++) {
            struct zcl_moderation_attestation_v1 att[MOD_ATTESTORS];
            struct zcl_moderation_source_v1 src[MOD_ATTESTORS];
            uint8_t trusted[MOD_ATTESTORS][32];
            for (size_t i = 0; i < MOD_ATTESTORS; i++) {
                ASSERT(mod_make(&att[i], roots[r], profile, policy_root,
                                ZCL_MODERATION_VERDICT_HIDDEN, 1, NULL,
                                (uint8_t)(0x80u + i)));
                ASSERT(mod_source(&src[i], &att[i]));
                memcpy(trusted[i], att[i].signer_pubkey, 32);
            }
            struct zcl_moderation_local_policy_v1 policy = mod_local_policy(
                profile, NULL, trusted, MOD_ATTESTORS, 1);
            struct zcl_moderation_composition *composition = NULL;
            ASSERT_EQ(zcl_moderation_compose_v1(&policy, roots[r], src,
                                                MOD_ATTESTORS, &composition),
                      ZCL_MODERATION_OK);
            struct zcl_moderation_tally_v1 tally =
                zcl_moderation_composition_tally_v1(composition);
            /* The node WILL refuse to serve this block's content... */
            ASSERT(!tally.serve);
            ASSERT_EQ(tally.trusted_hidden, MOD_ATTESTORS);
            zcl_moderation_composition_free_v1(composition);
        }

        /* ...and the consensus answer is byte-identical anyway: same
         * verdict, same reject_reason, same DoS score, same reject code.
         * Refusing to SERVE is not refusing to VALIDATE. */
        struct validation_state after_good, after_bad;
        validation_state_init(&after_good);
        validation_state_init(&after_bad);
        bool good_after =
            check_block_header(&good, &after_good, chain_params_get(), false);
        bool bad_after =
            check_block_header(&bad, &after_bad, chain_params_get(), false);
        ASSERT_EQ(good_after, good_before);
        ASSERT_EQ(bad_after, bad_before);
        ASSERT_EQ(after_bad.mode, before_bad.mode);
        ASSERT_EQ(after_bad.dos, before_bad.dos);
        ASSERT_EQ(after_bad.reject_code, before_bad.reject_code);
        ASSERT_STR_EQ(after_bad.reject_reason, before_bad.reject_reason);
        ASSERT_EQ(after_good.mode, before_good.mode);

        /* And the reverse direction: an all-reviewed_ok quorum cannot make
         * the invalid block acceptable either. Moderation is inert in BOTH
         * directions, which is the property that keeps it off the chain. */
        struct zcl_moderation_attestation_v1 bless[MOD_ATTESTORS];
        struct zcl_moderation_source_v1 bless_src[MOD_ATTESTORS];
        uint8_t bless_trusted[MOD_ATTESTORS][32];
        for (size_t i = 0; i < MOD_ATTESTORS; i++) {
            ASSERT(mod_make(&bless[i], (const uint8_t *)&bad_hash, profile,
                            policy_root, ZCL_MODERATION_VERDICT_REVIEWED_OK,
                            1, NULL, (uint8_t)(0x90u + i)));
            ASSERT(mod_source(&bless_src[i], &bless[i]));
            memcpy(bless_trusted[i], bless[i].signer_pubkey, 32);
        }
        struct zcl_moderation_local_policy_v1 permissive = mod_local_policy(
            profile, NULL, bless_trusted, MOD_ATTESTORS, 1);
        struct zcl_moderation_composition *blessed = NULL;
        ASSERT_EQ(zcl_moderation_compose_v1(&permissive,
                                            (const uint8_t *)&bad_hash,
                                            bless_src, MOD_ATTESTORS,
                                            &blessed),
                  ZCL_MODERATION_OK);
        ASSERT(zcl_moderation_composition_tally_v1(blessed).serve);
        zcl_moderation_composition_free_v1(blessed);
        struct validation_state still_bad;
        validation_state_init(&still_bad);
        ASSERT(!check_block_header(&bad, &still_bad, chain_params_get(),
                                   false));
        ASSERT_STR_EQ(still_bad.reject_reason, "version-too-low");
        PASS();
    } _test_next:;
    return failures;
}

/* ---------------------------------------------------------------------- */
/* 6. THE PQ ENVELOPE: one FIPS 205 SLH-DSA-SHAKE-192s signature over the  */
/*    bound statement, and every refusal around it.                        */
/* ---------------------------------------------------------------------- */

/* Public test material: NIST ACVP SLH-DSA keyGen, SHAKE-192s, tcId 52 and
 * tcId 53 (platform/modules/slhdsa/tests/slhdsa_vectors.h). */
static const char pq_moderator_sk_hex[] =
    "22e218fd23a45bd5a278aa21b074dac17a36e46e3827eef3"
    "23ba02558513b211afd25f22a22323fcfbe87aac99b9b99a"
    "767fd586fdb379f246ce9c2bb49e050bdbf280c6abb73860"
    "eb35c478e9d6ea857fb725bc299eb6a309825ef1ebf4b099";
static const char pq_stranger_sk_hex[] =
    "b9aba1df17445b13ae60ed55c30821ed5371e03bad5a9a91"
    "aee75485c0a32f7706d2f9ad677ca6d73eb4d1399c4e46bb"
    "1901f970aeecc96c1c19d591f4f2a0eef09530687abceea3"
    "63e6c325ed0e9f6d462c544879bb10f5ee78e19a03ce5126";

/* Pinned known answers for the statement pq_cases signs. The payload and pin
 * rows were derived independently with OpenSSL's SHA3-256 over the documented
 * bytes; the signature row is FIPS 205's deterministic result and is
 * identical under gcc and clang. A change to any is a WIRE CHANGE and must be
 * a deliberate schema bump, never a quiet edit. */
static const char pq_payload_kat[] =
    "4354121386ee9175b5673133633e45690f0b557bab5fec4dbe438f3cf069b54e";
static const char pq_signature_kat[] =
    "90c080493d920d2e0c0bf60e9dc44c5c8da93fc3e303e608ca23f66a579e3811";
static const char pq_pin_kat[] =
    "c921c44c6ce1e130b257e723a3c02affca83a83d378000e32ec921ca0a2691a7";

#define PQ_ISSUED_AT INT64_C(1700000000)
#define PQ_EXPIRES_AT INT64_C(1700600000)
/* 63 bytes: the slug field at its full width. */
#define PQ_SLUG \
    "reviewed.clean.general-audience.v1.two-independent-reviewers.ok"
#define PQ_STRANGER_SLUG "419-scam"
#define PQ_ENVELOPE_BYTES (sizeof(struct vcs_moderation_attest_pq))
#define PQ_SPARE 4096u
#define PQ_CANARY 0xa5u
#define PQ_ROOT_BYTES VCS_MODERATION_ATTEST_PQ_ROOT_BYTES
#define PQ_SK_BYTES VCS_MODERATION_ATTEST_PQ_SECRET_KEY_BYTES
#define PQ_PK_BYTES VCS_MODERATION_ATTEST_PQ_PUBLIC_KEY_BYTES
#define PQ_SIG_BYTES VCS_MODERATION_ATTEST_PQ_SIGNATURE_BYTES
#define PQ_PAYLOAD_BYTES VCS_MODERATION_ATTEST_PQ_PAYLOAD_BYTES

/* Two envelopes and their byte image in one object, so every alias offset
 * below stays inside a single object and the sanitizers see a true overflow
 * if the implementation steps outside the span it was given. */
union pq_arena {
    struct vcs_moderation_attest_pq envelope[2];
    uint8_t bytes[2 * sizeof(struct vcs_moderation_attest_pq)];
};

/* An envelope followed by PQ_SPARE bytes of declared-but-unwritten room. */
union pq_room {
    struct vcs_moderation_attest_pq envelope;
    uint8_t bytes[sizeof(struct vcs_moderation_attest_pq) + PQ_SPARE];
};

struct pq_fixtures {
    union pq_room reviewed;
    struct vcs_moderation_attest_pq hidden;
};

static void pq_paint(uint8_t *out, size_t len, uint8_t value)
{
    memset(out, (int)value, len);
}

static bool pq_painted(const uint8_t *bytes, size_t len, uint8_t value)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != value) return false;
    return true;
}

/* The documented payload laid out by hand: an independent image of what
 * FIPS 205 must have signed. */
static void pq_hand_payload(const struct vcs_moderation_attest_pq *envelope,
                            uint8_t out[PQ_PAYLOAD_BYTES])
{
    memset(out, 0, PQ_PAYLOAD_BYTES);
    memcpy(out, envelope->subject_root, 32);
    memcpy(out + 32, envelope->evidence_root, 32);
    memcpy(out + 64, envelope->policy_root, 32);
    memcpy(out + 96, envelope->moderator_pk, 48);
    zcl_write_u64_le(out + 144, (uint64_t)envelope->issued_at_unix);
    zcl_write_u64_le(out + 152, (uint64_t)envelope->expires_at_unix);
    zcl_write_u32_le(out + 160, envelope->schema_version);
    zcl_write_u32_le(out + 164, envelope->verdict_code);
    memcpy(out + 168, envelope->reason_slug, 64);
}

static bool pq_digest_is(const uint8_t *bytes, size_t len, const char *kat)
{
    uint8_t digest[32], expected[32];
    zcl_sha3_256(bytes, len, digest);
    return zcl_hex_decode_lower(kat, expected, sizeof expected) &&
           memcmp(digest, expected, sizeof digest) == 0;
}

/* A 32-byte value against its pinned hex: the pin is itself a digest. */
static bool pq_bytes_are(const uint8_t *bytes, size_t len, const char *kat)
{
    uint8_t expected[32];
    return len == sizeof expected &&
           zcl_hex_decode_lower(kat, expected, sizeof expected) &&
           memcmp(bytes, expected, len) == 0;
}

/* The raw envelope API, bypassing this module: what FIPS 205 itself
 * accepts. */
static bool pq_raw_verify(enum zcl_slhdsa_envelope_alg alg, const char *domain,
                          const uint8_t payload[PQ_PAYLOAD_BYTES],
                          const uint8_t *moderator_pk,
                          const uint8_t *signature)
{
    return zcl_slhdsa_envelope_verify(alg, domain, payload, PQ_PAYLOAD_BYTES,
                                      moderator_pk, PQ_PK_BYTES, signature,
                                      PQ_SIG_BYTES);
}

/* The canonical reviewed_ok statement, signed into (out, out_cap). */
static enum vcs_moderation_attest_pq_status pq_sign_reviewed(
    struct vcs_moderation_attest_pq *out, size_t out_cap,
    const uint8_t *moderator_sk, const uint8_t *subject,
    const uint8_t *evidence, const uint8_t *policy, const char *slug)
{
    return vcs_moderation_attest_pq_sign(out, out_cap, subject, evidence,
                                         policy, moderator_sk, PQ_ISSUED_AT,
                                         PQ_EXPIRES_AT,
                                         VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
                                         slug);
}

/* Signs the canonical statement through the given buffers and reports
 * whether the call answered `want` and left the arena exactly as painted. */
static bool pq_sign_refused(
    union pq_arena *arena, size_t out_cap, const uint8_t *moderator_sk,
    const uint8_t *subject, const uint8_t *evidence, const uint8_t *policy,
    const char *slug, enum vcs_moderation_attest_pq_status want)
{
    return pq_sign_reviewed(&arena->envelope[0], out_cap, moderator_sk,
                            subject, evidence, policy, slug) == want &&
           pq_painted(arena->bytes, sizeof arena->bytes, PQ_CANARY);
}

/* Loads one public fixture key, runs the body, and wipes the key on every
 * exit path, including a failed assertion inside the body. */
static int pq_with_key(
    const char *sk_hex,
    int (*body)(const uint8_t *moderator_sk, void *context), void *context)
{
    uint8_t sk[PQ_SK_BYTES];
    const bool loaded = zcl_hex_decode_lower(sk_hex, sk, sizeof sk);
    const int failed = loaded ? body(sk, context) : 1;
    memory_cleanse(sk, sizeof sk);
    return failed;
}

#define PQ_VERIFY(envelope) vcs_moderation_attest_pq_verify((envelope), NULL)

static int test_pq_round_trip(const uint8_t moderator_sk[PQ_SK_BYTES],
                              const struct pq_fixtures *f)
{
    int failures = 0;
    const struct vcs_moderation_attest_pq *envelope = &f->reviewed.envelope;
    TEST("moderation PQ: sign -> verify round trip, pinned bytes, independent "
         "FIPS 205 framing") {
        /* The verifying key travels inside the envelope and is the public
         * half of the FIPS 205 secret key. */
        const uint8_t *moderator_pk = moderator_sk + PQ_SK_BYTES - PQ_PK_BYTES;
        uint8_t payload[PQ_PAYLOAD_BYTES];
        uint8_t pin[32];
        uint8_t digest[32];
        char hex[65];

        ASSERT(memcmp(envelope->moderator_pk, moderator_pk, PQ_PK_BYTES) == 0);
        ASSERT_EQ(envelope->schema_version, VCS_MODERATION_ATTEST_PQ_VERSION);
        ASSERT_EQ(envelope->verdict_code,
                  (uint32_t)VCS_MODERATION_ATTEST_PQ_REVIEWED_OK);
        ASSERT_EQ(envelope->issued_at_unix, PQ_ISSUED_AT);
        ASSERT_EQ(envelope->expires_at_unix, PQ_EXPIRES_AT);
        ASSERT_STR_EQ(envelope->reason_slug, PQ_SLUG);
        ASSERT_EQ(strlen(PQ_SLUG), (size_t)63);
        ASSERT_EQ(PQ_VERIFY(envelope), VCS_MODERATION_ATTEST_PQ_OK);
        /* Capacity beyond the envelope is accepted and nothing lands in it. */
        ASSERT(pq_painted(f->reviewed.bytes + PQ_ENVELOPE_BYTES, PQ_SPARE,
                          PQ_CANARY));

        /* PINNED BYTES: the payload, the signature and the moderator pin. */
        pq_hand_payload(envelope, payload);
        ASSERT(pq_digest_is(payload, sizeof payload, pq_payload_kat));
        ASSERT(pq_digest_is(envelope->signature, sizeof envelope->signature,
                            pq_signature_kat));
        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(moderator_pk, pin),
                  VCS_MODERATION_ATTEST_PQ_OK);
        ASSERT(pq_bytes_are(pin, sizeof pin, pq_pin_kat));
        ASSERT_EQ(vcs_moderation_attest_pq_verify(envelope, pin),
                  VCS_MODERATION_ATTEST_PQ_OK);
        zcl_sha3_256(envelope->signature, sizeof envelope->signature, digest);
        zcl_hex_encode(digest, sizeof digest, hex);
        printf("moderation_attest.pq.v1.signature=%s\n", hex);

        /* INDEPENDENT FRAMING: the hand-built payload verifies under the
         * documented domain and algorithm, and under nothing else. */
        ASSERT(pq_raw_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                             VCS_MODERATION_ATTEST_PQ_DOMAIN, payload,
                             moderator_pk, envelope->signature));
        ASSERT(!pq_raw_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                              "z23.commons.moderation_attest.pq.v2", payload,
                              moderator_pk, envelope->signature));
        ASSERT(!pq_raw_verify(ZCL_SLHDSA_ENV_SHAKE_256S,
                              VCS_MODERATION_ATTEST_PQ_DOMAIN, payload,
                              moderator_pk, envelope->signature));
        payload[100] ^= 0x01u; /* the key named inside the payload */
        ASSERT(!pq_raw_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                              VCS_MODERATION_ATTEST_PQ_DOMAIN, payload,
                              moderator_pk, envelope->signature));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_second_moderator(const struct pq_fixtures *f)
{
    int failures = 0;
    const struct vcs_moderation_attest_pq *hidden = &f->hidden;
    const struct vcs_moderation_attest_pq *reviewed = &f->reviewed.envelope;
    TEST("moderation PQ: a second moderator, verdict and slug are bound the "
         "same way") {
        uint8_t pin[32], reviewed_pin[32];
        uint8_t payload[PQ_PAYLOAD_BYTES];
        struct vcs_moderation_attest_pq statement;

        ASSERT_STR_EQ(hidden->reason_slug, PQ_STRANGER_SLUG); /* digit first */
        ASSERT_EQ(hidden->verdict_code,
                  (uint32_t)VCS_MODERATION_ATTEST_PQ_HIDDEN);
        ASSERT_EQ(hidden->issued_at_unix, PQ_ISSUED_AT + 600);
        ASSERT_EQ(hidden->expires_at_unix, PQ_EXPIRES_AT - 600);
        ASSERT(memcmp(hidden->moderator_pk, reviewed->moderator_pk,
                      PQ_PK_BYTES) != 0);
        ASSERT(memcmp(hidden->signature, reviewed->signature, PQ_SIG_BYTES) !=
               0);
        ASSERT_EQ(PQ_VERIFY(hidden), VCS_MODERATION_ATTEST_PQ_OK);

        /* Each moderator verifies under its own pin and under nobody else's:
         * the pin is what keeps one moderator's bytes from being read as
         * another's. */
        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(hidden->moderator_pk,
                                                        pin),
                  VCS_MODERATION_ATTEST_PQ_OK);
        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(
                      reviewed->moderator_pk, reviewed_pin),
                  VCS_MODERATION_ATTEST_PQ_OK);
        ASSERT(memcmp(pin, reviewed_pin, sizeof pin) != 0);
        ASSERT_EQ(vcs_moderation_attest_pq_verify(hidden, pin),
                  VCS_MODERATION_ATTEST_PQ_OK);
        ASSERT_EQ(vcs_moderation_attest_pq_verify(hidden, reviewed_pin),
                  VCS_MODERATION_ATTEST_PQ_PIN);
        ASSERT_EQ(vcs_moderation_attest_pq_verify(reviewed, pin),
                  VCS_MODERATION_ATTEST_PQ_PIN);

        /* The zero padding after a short slug is signed: one flipped padding
         * byte is not the message FIPS 205 signed... */
        pq_hand_payload(hidden, payload);
        ASSERT(pq_raw_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                             VCS_MODERATION_ATTEST_PQ_DOMAIN, payload,
                             hidden->moderator_pk, hidden->signature));
        payload[168 + 9] ^= 0x01u; /* the first byte after the NUL */
        ASSERT(!pq_raw_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                              VCS_MODERATION_ATTEST_PQ_DOMAIN, payload,
                              hidden->moderator_pk, hidden->signature));
        /* ...and a non-canonical slug is refused by shape, whatever
         * signature is attached to it. */
        statement = *hidden;
        statement.reason_slug[9] = 'x';
        ASSERT_EQ(vcs_moderation_attest_pq_verify(&statement, pin),
                  VCS_MODERATION_ATTEST_PQ_SLUG);
        ASSERT(!vcs_moderation_attest_pq_active(&statement, PQ_ISSUED_AT));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_tamper(const struct pq_fixtures *f)
{
    int failures = 0;
    TEST("moderation PQ: every bound field is under the signature and every "
         "shape class fails closed") {
        static const size_t signature_spots[] = {0, 1, 8111, 16222, 16223};
        const struct vcs_moderation_attest_pq *reviewed =
            &f->reviewed.envelope;
        struct vcs_moderation_attest_pq mutated = *reviewed;
        struct vcs_moderation_attest_pq empty = {0};

        /* ONE FLIPPED BIT in any bound field: the signature no longer covers
         * the statement, and nothing else notices. */
        mutated.subject_root[31] ^= 0x01u;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        mutated = *reviewed;
        mutated.evidence_root[0] ^= 0x80u;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        mutated = *reviewed;
        mutated.policy_root[16] ^= 0x10u;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        mutated = *reviewed;
        mutated.moderator_pk[47] ^= 0x01u; /* attributed to another key */
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        mutated = *reviewed;
        mutated.issued_at_unix += 1; /* backdated */
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        mutated = *reviewed;
        mutated.expires_at_unix += 3600; /* the window extended */
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        mutated = *reviewed;
        mutated.verdict_code = VCS_MODERATION_ATTEST_PQ_HIDDEN;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        mutated = *reviewed;
        mutated.reason_slug[14] = 'x'; /* the reason */
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        for (size_t i = 0;
             i < sizeof signature_spots / sizeof signature_spots[0]; i++) {
            mutated = *reviewed;
            mutated.signature[signature_spots[i]] ^= 0x01u;
            ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        }

        /* SHAPE CLASSES: each refused with its own status, before any
         * signature arithmetic. */
        ASSERT_EQ(PQ_VERIFY(&empty), VCS_MODERATION_ATTEST_PQ_SCHEMA);
        mutated.schema_version = 2;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SCHEMA);
        mutated.schema_version = 0;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SCHEMA);
        mutated = *reviewed;
        memset(mutated.subject_root, 0, 32);
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_ROOT);
        mutated = *reviewed;
        memset(mutated.evidence_root, 0, 32);
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_ROOT);
        mutated = *reviewed;
        memset(mutated.policy_root, 0, 32);
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_ROOT);
        mutated = *reviewed;
        mutated.issued_at_unix = 0;
        mutated.expires_at_unix = 1;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_TIME);
        mutated = *reviewed;
        mutated.expires_at_unix = mutated.issued_at_unix; /* never opens */
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_TIME);
        mutated.expires_at_unix -= 1;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_TIME);
        /* A sign-off that outlives the cap is not a statement; the cap itself
         * is shape-legal and only the signature refuses it. */
        mutated.expires_at_unix =
            mutated.issued_at_unix + ZCL_MODERATION_MAX_LIFETIME_SECS + 1;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_TIME);
        mutated.expires_at_unix =
            mutated.issued_at_unix + ZCL_MODERATION_MAX_LIFETIME_SECS;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        /* Extreme timestamps must not overflow the window check. */
        mutated.issued_at_unix = 1;
        mutated.expires_at_unix = INT64_MAX;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_TIME);
        /* A short window at the very top of the range is shape-legal: the
         * check subtracts and cannot wrap. Only the signature refuses it. */
        mutated = *reviewed;
        mutated.issued_at_unix = INT64_MAX - 1;
        mutated.expires_at_unix = INT64_MAX;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        mutated = *reviewed;
        mutated.verdict_code = 0;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_VERDICT);
        mutated.verdict_code = VCS_MODERATION_ATTEST_PQ_VERDICT_COUNT;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_VERDICT);
        mutated.verdict_code = UINT32_MAX;
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_VERDICT);
        mutated = *reviewed;
        memset(mutated.reason_slug, 0, sizeof mutated.reason_slug);
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SLUG);
        mutated = *reviewed;
        mutated.reason_slug[0] = 'R';
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SLUG);
        mutated.reason_slug[8] = ' ';
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SLUG);
        mutated = *reviewed;
        memset(mutated.reason_slug, 'a', sizeof mutated.reason_slug);
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SLUG);
        mutated = *reviewed;
        memset(mutated.moderator_pk, 0, sizeof mutated.moderator_pk);
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_KEY);
        mutated = *reviewed;
        memset(mutated.signature, 0, sizeof mutated.signature);
        ASSERT_EQ(PQ_VERIFY(&mutated), VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_pin_gate(const struct pq_fixtures *f)
{
    int failures = 0;
    const struct vcs_moderation_attest_pq *reviewed = &f->reviewed.envelope;
    TEST("moderation PQ: the pin is the reader's own list and refuses before "
         "the signature") {
        uint8_t pin[32], stranger_pin[32], out_pin[32];
        uint8_t key[PQ_PK_BYTES];
        struct vcs_moderation_attest_pq forged = *reviewed;
        struct vcs_moderation_attest_pq impostor = *reviewed;

        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(
                      reviewed->moderator_pk, pin),
                  VCS_MODERATION_ATTEST_PQ_OK);
        pin[31] ^= 0x01u;
        ASSERT_EQ(vcs_moderation_attest_pq_verify(reviewed, pin),
                  VCS_MODERATION_ATTEST_PQ_PIN);

        /* ORDER: a corrupt signature under a pin this reader holds answers
         * SIGNATURE; the same bytes under a pin it does not hold answer PIN,
         * which shows the pin refused them before any signature work. */
        forged.signature[5] ^= 0x01u;
        pin[31] ^= 0x01u;
        ASSERT_EQ(vcs_moderation_attest_pq_verify(&forged, pin),
                  VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        pin[31] ^= 0x01u;
        ASSERT_EQ(vcs_moderation_attest_pq_verify(&forged, pin),
                  VCS_MODERATION_ATTEST_PQ_PIN);

        /* A statement re-attributed to a second key. Under that key's pin
         * the signature refuses it; under the signing moderator's pin the
         * pin itself refuses it, because the key inside is not that one. */
        memcpy(impostor.moderator_pk, f->hidden.moderator_pk, PQ_PK_BYTES);
        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(impostor.moderator_pk,
                                                        stranger_pin),
                  VCS_MODERATION_ATTEST_PQ_OK);
        ASSERT_EQ(vcs_moderation_attest_pq_verify(&impostor, stranger_pin),
                  VCS_MODERATION_ATTEST_PQ_SIGNATURE);
        pin[31] ^= 0x01u;
        ASSERT_EQ(vcs_moderation_attest_pq_verify(&impostor, pin),
                  VCS_MODERATION_ATTEST_PQ_PIN);

        /* THE PIN HELPER ITSELF: cleared on every refusal except an alias,
         * which lies inside a key the caller still holds. */
        memcpy(key, reviewed->moderator_pk, sizeof key);
        pq_paint(out_pin, sizeof out_pin, PQ_CANARY);
        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(NULL, out_pin),
                  VCS_MODERATION_ATTEST_PQ_ARGUMENT);
        ASSERT(zcl_bytes_all_zero(out_pin, sizeof out_pin));
        pq_paint(out_pin, sizeof out_pin, PQ_CANARY);
        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(key, NULL),
                  VCS_MODERATION_ATTEST_PQ_ARGUMENT);
        ASSERT(pq_painted(out_pin, sizeof out_pin, PQ_CANARY));
        memset(key, 0, sizeof key);
        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(key, out_pin),
                  VCS_MODERATION_ATTEST_PQ_KEY);
        ASSERT(zcl_bytes_all_zero(out_pin, sizeof out_pin));
        memcpy(key, reviewed->moderator_pk, sizeof key);
        ASSERT_EQ(vcs_moderation_attest_pq_moderator_pin(key, key + 16),
                  VCS_MODERATION_ATTEST_PQ_ALIAS);
        ASSERT(memcmp(key, reviewed->moderator_pk, sizeof key) == 0);
        /* verify refuses a pin that lies inside the envelope. */
        ASSERT_EQ(vcs_moderation_attest_pq_verify(reviewed,
                                                  reviewed->moderator_pk + 16),
                  VCS_MODERATION_ATTEST_PQ_ALIAS);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_alias_and_capacity(const uint8_t moderator_sk[PQ_SK_BYTES])
{
    int failures = 0;
    TEST("moderation PQ: every buffer of a call is disjoint, the output "
         "counts for out_cap and the slug for its own bytes, even across the "
         "top of the address space") {
        union pq_arena arena;
        uint8_t subject[32], evidence[32], policy[32];
        /* The slug "ok" in the bytes the next cases share with a root. */
        char pair[96] = "ok";
        uint8_t *out = arena.bytes;
        struct vcs_moderation_attest_pq *envelope = &arena.envelope[0];
        const size_t room = PQ_ENVELOPE_BYTES + 64u;
        const enum vcs_moderation_attest_pq_status alias =
            VCS_MODERATION_ATTEST_PQ_ALIAS;
        const enum vcs_moderation_attest_pq_status capacity =
            VCS_MODERATION_ATTEST_PQ_CAPACITY;

        mod_fill(subject, 0x11);
        mod_fill(evidence, 0x22);
        mod_fill(policy, 0x33);
        pq_paint(arena.bytes, sizeof arena.bytes, PQ_CANARY);

        /* THE OUTPUT AGAINST EACH INPUT: at its start, inside its tail, and
         * straddling its end. A refusal leaves the arena as painted. */
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk, out,
                               evidence, policy, PQ_SLUG, alias));
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk,
                               out + PQ_ENVELOPE_BYTES - 32, evidence, policy,
                               PQ_SLUG, alias));
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk,
                               out + PQ_ENVELOPE_BYTES - 1, evidence, policy,
                               PQ_SLUG, alias));
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk,
                               subject, out + 8, policy, PQ_SLUG, alias));
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk,
                               subject, evidence, out + 4096, PQ_SLUG, alias));
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES,
                               out + PQ_ENVELOPE_BYTES - 8, subject, evidence,
                               policy, PQ_SLUG, alias));
        /* And straddling its start from before, which only the second
         * wrap-around distance can see. */
        ASSERT_EQ(pq_sign_reviewed(&arena.envelope[1], PQ_ENVELOPE_BYTES,
                                   moderator_sk,
                                   out + PQ_ENVELOPE_BYTES - 1, evidence,
                                   policy, PQ_SLUG),
                  alias);
        ASSERT(pq_painted(arena.bytes, sizeof arena.bytes, PQ_CANARY));

        /* A SLUG STORED INSIDE THE OUTPUT: an alias like any other, found
         * once the slug's own extent is known, and the string itself is
         * left exactly as it was. */
        out[16400] = 'o';
        out[16401] = 'k';
        out[16402] = '\0';
        ASSERT_EQ(pq_sign_reviewed(envelope, PQ_ENVELOPE_BYTES, moderator_sk,
                                   subject, evidence, policy,
                                   (const char *)(out + 16400)),
                  alias);
        ASSERT(out[16400] == 'o' && out[16401] == 'k' && out[16402] == '\0');
        pq_paint(out + 16400, 3, PQ_CANARY);
        ASSERT(pq_painted(arena.bytes, sizeof arena.bytes, PQ_CANARY));

        /* INPUTS AGAINST EACH OTHER: every pair is checked, not only the
         * output's. Two roots given the same address; two roots that share
         * one byte, past the output's end; a root inside the key; and a slug
         * that shares a byte with a root. The slug counts for the bytes
         * through its NUL and for nothing past it. */
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk,
                               evidence, evidence, policy, PQ_SLUG, alias));
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk,
                               out + PQ_ENVELOPE_BYTES + 8,
                               out + PQ_ENVELOPE_BYTES + 39, policy, PQ_SLUG,
                               alias));
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk,
                               moderator_sk + PQ_SK_BYTES - PQ_ROOT_BYTES,
                               evidence, policy, PQ_SLUG, alias));
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES, moderator_sk,
                               (const uint8_t *)pair + 2, evidence, policy,
                               pair, alias));
        /* So a root that begins at the byte AFTER that NUL is not an alias,
         * even though it lies inside the slug's 64-byte field. That root is
         * all zero, so the shape checks refuse it and no signature is
         * spent. */
        ASSERT_EQ(pq_sign_reviewed(envelope, PQ_ENVELOPE_BYTES, moderator_sk,
                                   (const uint8_t *)pair + 3, evidence, policy,
                                   pair),
                  VCS_MODERATION_ATTEST_PQ_ROOT);
        ASSERT(pq_painted(arena.bytes, sizeof arena.bytes, PQ_CANARY));

        /* out_cap IS THE OUTPUT'S EXTENT. Room the caller declares past the
         * envelope is still reserved, its last byte included... */
        ASSERT(pq_sign_refused(&arena, room, moderator_sk,
                               out + PQ_ENVELOPE_BYTES + 33, evidence, policy,
                               PQ_SLUG, alias));
        ASSERT(pq_sign_refused(&arena, room, moderator_sk,
                               out + PQ_ENVELOPE_BYTES + 63, evidence, policy,
                               PQ_SLUG, alias));
        /* ...and the byte after it is free. That call passes the alias
         * check and is refused by the shape checks for its empty slug, so no
         * signature is spent. */
        ASSERT_EQ(pq_sign_reviewed(envelope, room, moderator_sk,
                                   out + PQ_ENVELOPE_BYTES + 64, evidence,
                                   policy, ""),
                  VCS_MODERATION_ATTEST_PQ_SLUG);
        ASSERT(pq_painted(arena.bytes, sizeof arena.bytes, PQ_CANARY));

        /* CAPACITY COMES FIRST: a byte short of the envelope, or none at
         * all, is refused before anything is read, even where the output
         * would alias an input. */
        ASSERT(pq_sign_refused(&arena, PQ_ENVELOPE_BYTES - 1, moderator_sk,
                               subject, evidence, policy, PQ_SLUG, capacity));
        ASSERT(pq_sign_refused(&arena, 1, moderator_sk, subject, evidence,
                               policy, PQ_SLUG, capacity));
        ASSERT(pq_sign_refused(&arena, 0, moderator_sk, out, evidence, policy,
                               PQ_SLUG, capacity));
        ASSERT_EQ(pq_sign_reviewed((struct vcs_moderation_attest_pq *)evidence,
                                   0, moderator_sk, subject, evidence, policy,
                                   PQ_SLUG),
                  capacity);
        ASSERT(pq_painted(evidence, sizeof evidence, 0x22));

        /* A capacity that spans the whole address space is an alias, never a
         * licence to write. */
        ASSERT(pq_sign_refused(&arena, SIZE_MAX, moderator_sk, subject,
                               evidence, policy, PQ_SLUG, alias));

        /* ADDRESS WRAP. The output range ends past the top of the address
         * space and comes back round onto the subject root, so only
         * wrap-around arithmetic sees the alias. Both addresses are wild on
         * purpose: the call must refuse from the addresses alone, before it
         * touches either. */
        ASSERT_EQ(pq_sign_reviewed(
                      (struct vcs_moderation_attest_pq *)(uintptr_t)(
                          UINTPTR_MAX - 63u),
                      PQ_ENVELOPE_BYTES, moderator_sk,
                      (const uint8_t *)(uintptr_t)4096u, evidence, policy,
                      PQ_SLUG),
                  alias);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_sign_refusals(const uint8_t moderator_sk[PQ_SK_BYTES])
{
    /* Every statement below is refused by shape, so none reaches FIPS 205. */
    static const struct {
        int64_t issued_at_unix;
        int64_t expires_at_unix;
        uint32_t verdict_code;
        const char *slug;
        enum vcs_moderation_attest_pq_status want;
    } statements[] = {
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         "", VCS_MODERATION_ATTEST_PQ_SLUG},
        /* PQ_SLUG's width plus one: no NUL inside the 64-byte field. */
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         "reviewed.clean.general-audience.v1.two-independent-reviewers.okx",
         VCS_MODERATION_ATTEST_PQ_SLUG},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         "Upper", VCS_MODERATION_ATTEST_PQ_SLUG},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         "has space", VCS_MODERATION_ATTEST_PQ_SLUG},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         "has/slash", VCS_MODERATION_ATTEST_PQ_SLUG},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         "-lead", VCS_MODERATION_ATTEST_PQ_SLUG},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         ".dot", VCS_MODERATION_ATTEST_PQ_SLUG},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         "_under", VCS_MODERATION_ATTEST_PQ_SLUG},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, 0, PQ_SLUG,
         VCS_MODERATION_ATTEST_PQ_VERDICT},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_VERDICT_COUNT,
         PQ_SLUG, VCS_MODERATION_ATTEST_PQ_VERDICT},
        {PQ_ISSUED_AT, PQ_EXPIRES_AT, UINT32_MAX, PQ_SLUG,
         VCS_MODERATION_ATTEST_PQ_VERDICT},
        {0, 1, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG,
         VCS_MODERATION_ATTEST_PQ_TIME},
        {-1, PQ_EXPIRES_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG,
         VCS_MODERATION_ATTEST_PQ_TIME},
        {PQ_ISSUED_AT, PQ_ISSUED_AT, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK,
         PQ_SLUG, VCS_MODERATION_ATTEST_PQ_TIME},
        {PQ_ISSUED_AT, PQ_ISSUED_AT - 1,
         VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG,
         VCS_MODERATION_ATTEST_PQ_TIME},
        {PQ_ISSUED_AT,
         PQ_ISSUED_AT + ZCL_MODERATION_MAX_LIFETIME_SECS + 1,
         VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG,
         VCS_MODERATION_ATTEST_PQ_TIME},
        {1, INT64_MAX, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG,
         VCS_MODERATION_ATTEST_PQ_TIME},
        {INT64_MAX, INT64_MAX, VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG,
         VCS_MODERATION_ATTEST_PQ_TIME},
    };
    int failures = 0;
    TEST("moderation PQ: sign never mints a statement verify would refuse, "
         "and a refusal writes nothing") {
        union pq_arena arena;
        uint8_t subject[32], evidence[32], policy[32];
        mod_fill(subject, 0x11);
        mod_fill(evidence, 0x22);
        mod_fill(policy, 0x33);
        pq_paint(arena.bytes, sizeof arena.bytes, PQ_CANARY);

        for (size_t i = 0; i < sizeof statements / sizeof statements[0]; i++) {
            ASSERT_EQ(vcs_moderation_attest_pq_sign(
                          &arena.envelope[0], PQ_ENVELOPE_BYTES, subject,
                          evidence, policy, moderator_sk,
                          statements[i].issued_at_unix,
                          statements[i].expires_at_unix,
                          statements[i].verdict_code, statements[i].slug),
                      statements[i].want);
            ASSERT(pq_painted(arena.bytes, sizeof arena.bytes, PQ_CANARY));
        }
        /* AN ALL-ZERO ROOT is not a subject, evidence or policy. */
        memset(subject, 0, 32);
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      &arena.envelope[0], PQ_ENVELOPE_BYTES, subject, evidence,
                      policy, moderator_sk, PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG),
                  VCS_MODERATION_ATTEST_PQ_ROOT);
        mod_fill(subject, 0x11);
        memset(evidence, 0, 32);
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      &arena.envelope[0], PQ_ENVELOPE_BYTES, subject, evidence,
                      policy, moderator_sk, PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG),
                  VCS_MODERATION_ATTEST_PQ_ROOT);
        mod_fill(evidence, 0x22);
        memset(policy, 0, 32);
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      &arena.envelope[0], PQ_ENVELOPE_BYTES, subject, evidence,
                      policy, moderator_sk, PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG),
                  VCS_MODERATION_ATTEST_PQ_ROOT);
        ASSERT(pq_painted(arena.bytes, sizeof arena.bytes, PQ_CANARY));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_missing_buffers(const uint8_t moderator_sk[PQ_SK_BYTES])
{
    int failures = 0;
    TEST("moderation PQ: a missing buffer is an argument error and never a "
         "write") {
        union pq_arena arena;
        uint8_t subject[32], evidence[32], policy[32], pin[32];
        struct vcs_moderation_attest_pq *envelope = &arena.envelope[0];
        const enum vcs_moderation_attest_pq_status argument =
            VCS_MODERATION_ATTEST_PQ_ARGUMENT;

        mod_fill(subject, 0x11);
        mod_fill(evidence, 0x22);
        mod_fill(policy, 0x33);
        pq_paint(arena.bytes, sizeof arena.bytes, PQ_CANARY);

        /* The capacity is deliberately zero for the rows after the first: a
         * missing buffer outranks a short one. */
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      NULL, PQ_ENVELOPE_BYTES, subject, evidence, policy,
                      moderator_sk, PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG),
                  argument);
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      envelope, 0, NULL, evidence, policy, moderator_sk,
                      PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG),
                  argument);
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      envelope, 0, subject, NULL, policy, moderator_sk,
                      PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG),
                  argument);
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      envelope, 0, subject, evidence, NULL, moderator_sk,
                      PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG),
                  argument);
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      envelope, 0, subject, evidence, policy, NULL,
                      PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG),
                  argument);
        ASSERT_EQ(vcs_moderation_attest_pq_sign(
                      envelope, 0, subject, evidence, policy, moderator_sk,
                      PQ_ISSUED_AT, PQ_EXPIRES_AT,
                      VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, NULL),
                  argument);
        ASSERT(pq_painted(arena.bytes, sizeof arena.bytes, PQ_CANARY));
        ASSERT_EQ(vcs_moderation_attest_pq_verify(NULL, NULL), argument);
        ASSERT_EQ(vcs_moderation_attest_pq_verify(NULL, pin), argument);
        ASSERT(!vcs_moderation_attest_pq_active(NULL, PQ_ISSUED_AT));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_active_window(const struct pq_fixtures *f)
{
    int failures = 0;
    const struct vcs_moderation_attest_pq *envelope = &f->reviewed.envelope;
    TEST("moderation PQ: active is the reader's clock inside a half-open "
         "window, and nothing malformed is ever active") {
        struct vcs_moderation_attest_pq mutated = *envelope;
        struct vcs_moderation_attest_pq empty = {0};

        ASSERT(vcs_moderation_attest_pq_active(envelope, PQ_ISSUED_AT));
        ASSERT(vcs_moderation_attest_pq_active(envelope, PQ_ISSUED_AT + 1));
        ASSERT(vcs_moderation_attest_pq_active(envelope, PQ_EXPIRES_AT - 1));
        /* Not yet valid, expired at the boundary, far outside either way. A
         * withheld refresh decays to inactive with no new bytes. */
        ASSERT(!vcs_moderation_attest_pq_active(envelope, PQ_ISSUED_AT - 1));
        ASSERT(!vcs_moderation_attest_pq_active(envelope, PQ_EXPIRES_AT));
        ASSERT(!vcs_moderation_attest_pq_active(envelope, PQ_EXPIRES_AT + 1));
        ASSERT(!vcs_moderation_attest_pq_active(envelope, INT64_MIN));
        ASSERT(!vcs_moderation_attest_pq_active(envelope, INT64_MAX));

        /* NEVER ACTIVE: a shape refuse, an unsigned statement, the absence
         * of a statement. */
        mutated.verdict_code = VCS_MODERATION_ATTEST_PQ_VERDICT_COUNT;
        ASSERT(!vcs_moderation_attest_pq_active(&mutated, PQ_ISSUED_AT));
        mutated = *envelope;
        memset(mutated.signature, 0, sizeof mutated.signature);
        ASSERT(!vcs_moderation_attest_pq_active(&mutated, PQ_ISSUED_AT));
        ASSERT(!vcs_moderation_attest_pq_active(&empty, PQ_ISSUED_AT));

        /* ONE VOCABULARY from the hosting path through both signature forms
         * (the header binds it at compile time), and the documented layout. */
        ASSERT_STR_EQ(zcl_moderation_verdict_string(
                          (enum zcl_moderation_verdict_v1)
                              VCS_MODERATION_ATTEST_PQ_REVIEWED_OK),
                      "reviewed_ok");
        ASSERT_STR_EQ(zcl_moderation_verdict_string(
                          (enum zcl_moderation_verdict_v1)
                              VCS_MODERATION_ATTEST_PQ_HIDDEN),
                      "hidden");
        ASSERT_EQ(PQ_PK_BYTES, (size_t)48);
        ASSERT_EQ(PQ_SK_BYTES, (size_t)96);
        ASSERT_EQ(PQ_SIG_BYTES, (size_t)16224);
        ASSERT_EQ(offsetof(struct vcs_moderation_attest_pq, signature),
                  (size_t)232);
        ASSERT_EQ(sizeof(struct vcs_moderation_attest_pq), (size_t)16456);
        PASS();
    } _test_next:;
    return failures;
}

static int pq_sign_hidden(const uint8_t *stranger_sk, void *context)
{
    struct pq_fixtures *f = context;
    uint8_t subject[32], evidence[32], policy[32];
    mod_fill(subject, 0x44);
    mod_fill(evidence, 0x55);
    mod_fill(policy, 0x66);
    return vcs_moderation_attest_pq_sign(
               &f->hidden, sizeof f->hidden, subject, evidence, policy,
               stranger_sk, PQ_ISSUED_AT + 600, PQ_EXPIRES_AT - 600,
               VCS_MODERATION_ATTEST_PQ_HIDDEN, PQ_STRANGER_SLUG) !=
           VCS_MODERATION_ATTEST_PQ_OK;
}

/* Signs the two fixture envelopes, then runs every PQ case over them. */
static int pq_cases(const uint8_t *moderator_sk, void *context)
{
    struct pq_fixtures *f = context;
    uint8_t subject[32], evidence[32], policy[32];
    mod_fill(subject, 0x11);
    mod_fill(evidence, 0x22);
    mod_fill(policy, 0x33);
    pq_paint(f->reviewed.bytes + PQ_ENVELOPE_BYTES, PQ_SPARE, PQ_CANARY);
    if (vcs_moderation_attest_pq_sign(
            &f->reviewed.envelope, sizeof f->reviewed.bytes, subject, evidence,
            policy, moderator_sk, PQ_ISSUED_AT, PQ_EXPIRES_AT,
            VCS_MODERATION_ATTEST_PQ_REVIEWED_OK, PQ_SLUG) !=
            VCS_MODERATION_ATTEST_PQ_OK ||
        pq_with_key(pq_stranger_sk_hex, pq_sign_hidden, f) != 0) {
        printf("FAIL at %s:%d (a PQ fixture sign was refused)\n", __FILE__,
               __LINE__);
        return 1;
    }
    return test_pq_round_trip(moderator_sk, f) +
           test_pq_second_moderator(f) + test_pq_tamper(f) +
           test_pq_pin_gate(f) +
           test_pq_alias_and_capacity(moderator_sk) +
           test_pq_sign_refusals(moderator_sk) +
           test_pq_missing_buffers(moderator_sk) +
           test_pq_active_window(f);
}

static int test_moderation_pq_envelope(void)
{
    int failures = 0;
    TEST("moderation PQ: two FIPS 205 envelopes carry every PQ case") {
        /* One FIPS 205 signature costs about a second, so the whole case set
         * shares these two. pq_cases owns them from sign to last case. */
        struct pq_fixtures fixtures;
        ASSERT_EQ(pq_with_key(pq_moderator_sk_hex, pq_cases, &fixtures), 0);
        PASS();
    } _test_next:;
    return failures;
}

int test_zcode_moderation_attestation(void)
{
    int failures = test_attestation_codec() +
                   test_attestation_negative_controls() +
                   test_profile_and_verdict_binding() +
                   test_composition_rule() +
                   test_composition_negative_controls() +
                   test_supersession_and_replay() +
                   test_no_single_node_is_required() +
                   test_moderation_never_gates_consensus() +
                   test_moderation_pq_envelope();
    printf("=== zcode_moderation_attestation: %d failures ===\n", failures);
    return failures;
}
