/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Adversarial acceptance for the signed state-offer wire (ZRC-0011).
 *
 * Every refusal below must arrive BY NAME. A test that only asserted "decode
 * failed" would pass just as happily if the parser collapsed the freshness rule
 * and the digest rule into one vague error — exactly the collapse a peer-facing
 * parser must never be allowed to make, because a caller scores a stale offerer
 * and a forging offerer differently.
 *
 * The last section pins the THIRD gate: engine/composition/src/state_offer_service.c,
 * the step that turns a stored row into a download. */

#include "test/test_core.h"

#include "base/bytes.h"
#include "base/log_level.h"
#include "chain/checkpoints.h"
#include "config/consensus_state_install_runtime.h"
#include "config/state_offer_service.h"
#include "config/state_offer_store.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "net/rom_fetch.h"
#include "net/rom_seed.h"
#include "net/state_offer.h"
#include "platform/clock.h"
#include "services/wallet_history_receive.h"

#if !defined(_WIN32)
/* The tree locator the lint-gate family owns (test_make_lint_gates.c). The
 * same extern the other source-reading tests declare. */
extern int repo_path(char *out, size_t outsz, const char *rel);
#endif

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Wire offsets the tamper cases below poke directly. Named here so a layout
 * change breaks the static assertion instead of silently making a tamper test
 * hit the wrong field and still "pass". */
#define OFF_BUNDLE_HEIGHT 12u
#define OFF_BATCH_COUNT 12u

_Static_assert(STATE_OFFER_V1_WIRE_BYTES == 432u,
               "state offer v1 wire size is frozen; a change is a wire change");
_Static_assert(STATE_OFFER_BATCH_V1_MAX_WIRE_BYTES == 20u + 4u * 432u,
               "state offer batch ceiling is frozen");

static void fill_bytes(uint8_t out[32], uint8_t first)
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(first + i);
}

static void seed_bytes(uint8_t seed[32], uint8_t first)
{
    for (size_t i = 0; i < 32; i++)
        seed[i] = (uint8_t)(first ^ (uint8_t)(i * 7u + 3u));
}

static void set_name(struct state_offer_v1 *offer, const char *name)
{
    size_t len = strlen(name);
    memset(offer->filename, 0, sizeof(offer->filename));
    memcpy(offer->filename, name, len);
    offer->filename_len = (uint16_t)len;
}

/* A well-formed, in-window, SIGNED offer at the given height — the shape a
 * consumer actually receives. It is signed here because a decoded row must name
 * the identity that signed it, so an offer with an all-zero pubkey is malformed
 * by construction and would make every shape assertion below read as a field
 * refusal rather than the rule it is meant to prove. When the requested height
 * is out of window the sign call refuses (that IS the rule under test) and the
 * row is returned unsigned, still carrying the advertised key. */
static void make_offer(struct state_offer_v1 *offer, int32_t bundle_height,
                       int32_t tip_height)
{
    memset(offer, 0, sizeof(*offer));
    offer->version = STATE_OFFER_VERSION;
    offer->flags = STATE_OFFER_FLAGS_NONE;
    offer->bundle_height = bundle_height;
    offer->offerer_tip_height = tip_height;
    offer->chunk_size = STATE_OFFER_CHUNK_SIZE_BYTES;
    offer->content_bytes = (uint64_t)STATE_OFFER_CHUNK_SIZE_BYTES * 64u + 17u;
    offer->num_chunks = 65u; /* ceil(64 chunks + 17 bytes) */
    offer->kind = (uint16_t)ROM_ARTIFACT_CONSENSUS_BUNDLE;
    fill_bytes(offer->header_hash, 0x11);
    fill_bytes(offer->content_digest, 0x31);
    fill_bytes(offer->chunk_tree_root, 0x51);
    fill_bytes(offer->mmb_peaks_digest, 0x71);
    fill_bytes(offer->producer_receipt_id, 0x91);
    offer->issued_unix = UINT64_C(1800000000);
    set_name(offer, "consensus-state-bundle-1000000.sqlite");

    uint8_t seed[32];
    seed_bytes(seed, 0x0d);
    (void)state_offer_v1_sign(offer, seed);
}

static int offer_roundtrip(void)
{
    int failures = 0;
    TEST_CASE("state offer v1 round-trips through the wire unchanged") {
        struct state_offer_v1 offer;
        uint8_t seed[32];
        make_offer(&offer, 1000000, 1000000);
        seed_bytes(seed, 0x5a);
        ASSERT_EQ(state_offer_v1_sign(&offer, seed), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_verify(&offer), STATE_OFFER_OK);

        /* The advertised key is DERIVED from the signing seed, never taken from
         * the caller — a row cannot name a key it was not signed by. */
        uint8_t pk[32], sk[64];
        ed25519_keypair(pk, sk, seed);
        ASSERT(memcmp(offer.offerer_online_pubkey, pk, 32) == 0);

        uint8_t wire[STATE_OFFER_V1_WIRE_BYTES];
        ASSERT_EQ(state_offer_v1_encode(&offer, wire), STATE_OFFER_OK);
        struct state_offer_v1 back;
        ASSERT_EQ(state_offer_v1_decode(&back, wire, sizeof(wire)),
                  STATE_OFFER_OK);
        ASSERT(memcmp(&back, &offer, sizeof(offer)) == 0);
        ASSERT_EQ(state_offer_v1_verify(&back), STATE_OFFER_OK);

        char name[STATE_OFFER_NAME_MAX];
        ASSERT(state_offer_v1_filename(&back, name, sizeof(name)));
        ASSERT(strlen(name) == back.filename_len);
        /* A buffer one byte short of the NUL refuses rather than truncating. */
        char tight[8];
        ASSERT(!state_offer_v1_filename(&back, tight, sizeof(tight)));

        /* Two independent roots over the same row agree; a different row does
         * not share a root. */
        uint8_t root_a[32], root_b[32];
        ASSERT_EQ(state_offer_v1_root(&offer, root_a), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_root(&back, root_b), STATE_OFFER_OK);
        ASSERT(memcmp(root_a, root_b, 32) == 0);
        struct state_offer_v1 other = offer;
        other.bundle_height -= 1;
        ASSERT_EQ(state_offer_v1_root(&other, root_b), STATE_OFFER_OK);
        ASSERT(memcmp(root_a, root_b, 32) != 0);
    } TEST_END
    return failures;
}

static int offer_freshness_refusal(void)
{
    int failures = 0;
    TEST_CASE("the 576-block freshness rule refuses a stale offer by name") {
        /* The BOUNDARY is the whole rule. Exactly 576 behind is the last
         * acceptable offer; 577 behind is the first refusal. A mutation that
         * turns <= into <, or 576 into 575 or 577, must fail HERE. */
        ASSERT(state_offer_height_is_fresh(1000000 - 576, 1000000));
        ASSERT(!state_offer_height_is_fresh(1000000 - 577, 1000000));
        ASSERT(state_offer_height_is_fresh(1000000 - 575, 1000000));
        ASSERT(state_offer_height_is_fresh(1000000, 1000000));
        ASSERT(!state_offer_height_is_fresh(1000001, 1000000));
        ASSERT(!state_offer_height_is_fresh(0, 1000000));
        ASSERT(!state_offer_height_is_fresh(-1, 1000000));
        ASSERT(!state_offer_height_is_fresh(1000, 0));
        ASSERT(!state_offer_height_is_fresh(1000, -1));
        /* Extremes must not wrap into "fresh". */
        ASSERT(!state_offer_height_is_fresh(1, INT32_MAX));
        ASSERT(!state_offer_height_is_fresh(INT32_MIN, INT32_MAX));
        ASSERT(state_offer_height_is_fresh(INT32_MAX, INT32_MAX));

        struct state_offer_v1 offer;
        uint8_t seed[32];
        seed_bytes(seed, 0x11);

        make_offer(&offer, 1000000 - 576, 1000000);
        ASSERT_EQ(state_offer_v1_validate(&offer), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_sign(&offer, seed), STATE_OFFER_OK);
        uint8_t fresh_wire[STATE_OFFER_V1_WIRE_BYTES];
        ASSERT_EQ(state_offer_v1_encode(&offer, fresh_wire), STATE_OFFER_OK);
        struct state_offer_v1 back;
        ASSERT_EQ(state_offer_v1_decode(&back, fresh_wire, sizeof(fresh_wire)),
                  STATE_OFFER_OK);

        /* One block staler: refused, and refused by the STALE name — not by a
         * generic size or field error a caller could not act on. */
        struct state_offer_v1 stale;
        make_offer(&stale, 1000000 - 577, 1000000);
        ASSERT_EQ(state_offer_v1_validate(&stale), STATE_OFFER_STALE);
        /* Signing refuses a stale row too, so a node cannot mint a stale offer
         * and leave the consumer to be the only thing that catches it. */
        ASSERT_EQ(state_offer_v1_sign(&stale, seed), STATE_OFFER_STALE);
        uint8_t unused[STATE_OFFER_V1_WIRE_BYTES];
        ASSERT_EQ(state_offer_v1_encode(&stale, unused), STATE_OFFER_STALE);

        /* A row signed while fresh and then rewritten staler must not decode.
         * The parse refuses BEFORE any signature question, so a rewritten row
         * cannot slip past a caller that only checks signatures. */
        uint8_t tampered[STATE_OFFER_V1_WIRE_BYTES];
        memcpy(tampered, fresh_wire, sizeof(tampered));
        int32_t staler = 1000000 - 5000;
        tampered[OFF_BUNDLE_HEIGHT + 0] = (uint8_t)(staler & 0xff);
        tampered[OFF_BUNDLE_HEIGHT + 1] = (uint8_t)((staler >> 8) & 0xff);
        tampered[OFF_BUNDLE_HEIGHT + 2] = (uint8_t)((staler >> 16) & 0xff);
        tampered[OFF_BUNDLE_HEIGHT + 3] = (uint8_t)((staler >> 24) & 0xff);
        ASSERT_EQ(state_offer_v1_decode(&back, tampered, sizeof(tampered)),
                  STATE_OFFER_STALE);

        /* Above the offerer's own tip is a HEIGHT refusal, not a STALE one. */
        struct state_offer_v1 above;
        make_offer(&above, 1000001, 1000000);
        ASSERT_EQ(state_offer_v1_validate(&above), STATE_OFFER_HEIGHT);
        make_offer(&above, 0, 1000000);
        ASSERT_EQ(state_offer_v1_validate(&above), STATE_OFFER_HEIGHT);
    } TEST_END
    return failures;
}

static int offer_rung_exemption(void)
{
    int failures = 0;
    TEST_CASE("an offer at a BAKED ladder rung height is fresh at any age; an "
              "unbaked height stays inside the window") {
        struct sha3_utxo_checkpoint sha3;
        memset(&sha3, 0, sizeof(sha3));
        sha3.height = 500000;
        checkpoints_set_sha3_override_for_test(&sha3);
        struct rom_state_checkpoint keystone;
        memset(&keystone, 0, sizeof(keystone));
        keystone.height = 500000;
        checkpoints_set_rom_state_override_for_test(&keystone);
        struct rom_state_rung rung;
        memset(&rung, 0, sizeof(rung));
        rung.cp.height = 600000;
        checkpoints_set_rom_state_rungs_override_for_test(&rung, 1);

        int32_t tip = 700000; /* both are far outside the 576-block window */
        ASSERT(state_offer_height_is_fresh(500000, tip));  /* keystone */
        ASSERT(state_offer_height_is_fresh(600000, tip));  /* baked rung */
        ASSERT(!state_offer_height_is_fresh(600001, tip)); /* off the rung */
        ASSERT(!state_offer_height_is_fresh(599999, tip));
        ASSERT(!state_offer_height_is_fresh(0, tip));
        ASSERT(!state_offer_height_is_fresh(600000, 599999)); /* above tip */

        checkpoints_reset_rom_state_rungs_override_for_test();
        /* Rung withdrawn: the same height is stale again. */
        ASSERT(!state_offer_height_is_fresh(600000, tip));
        checkpoints_reset_rom_state_override_for_test();
        checkpoints_reset_sha3_override_for_test();
    } TEST_END
    return failures;
}

static int offer_checkpoint_exemption(void)
{
    int failures = 0;
    TEST_CASE("an offer at the compiled checkpoint height is fresh no matter "
              "how far it trails the tip") {
        struct sha3_utxo_checkpoint fixture;
        memset(&fixture, 0, sizeof(fixture));
        fixture.height = 500000;
        checkpoints_set_sha3_override_for_test(&fixture);

        /* Far outside the 576-block window on purpose — this is the whole
         * point of the exemption. */
        int32_t tip = fixture.height + 184000;
        ASSERT(state_offer_height_is_fresh(fixture.height, tip));
        /* One block off the exempt height, same distance from tip: the
         * ordinary window rule still applies and still refuses it. */
        ASSERT(!state_offer_height_is_fresh(fixture.height - 1, tip));
        ASSERT(!state_offer_height_is_fresh(fixture.height + 1, tip));
        /* bundle_height <= 0 is refused even AT the checkpoint height — the
         * exemption widens the window, it does not bypass the sign/bounds
         * checks. */
        ASSERT(!state_offer_height_is_fresh(0, tip));

        struct state_offer_v1 offer;
        uint8_t seed[32];
        seed_bytes(seed, 0x33);
        make_offer(&offer, fixture.height, tip);
        ASSERT_EQ(state_offer_v1_validate(&offer), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_sign(&offer, seed), STATE_OFFER_OK);
        uint8_t wire[STATE_OFFER_V1_WIRE_BYTES];
        ASSERT_EQ(state_offer_v1_encode(&offer, wire), STATE_OFFER_OK);
        struct state_offer_v1 back;
        ASSERT_EQ(state_offer_v1_decode(&back, wire, sizeof(wire)),
                  STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_verify(&back), STATE_OFFER_OK);

        /* A batch carrying only a checkpoint-height offer decodes intact —
         * the batch loop applies the same per-row classifier. */
        struct state_offer_batch_v1 batch;
        memset(&batch, 0, sizeof(batch));
        batch.version = STATE_OFFER_VERSION;
        batch.count = 1;
        batch.offerer_tip_height = tip;
        batch.offers[0] = offer;
        ASSERT_EQ(state_offer_batch_v1_validate(&batch), STATE_OFFER_OK);
        uint8_t batch_wire[STATE_OFFER_BATCH_V1_MAX_WIRE_BYTES];
        size_t batch_len = 0;
        ASSERT_EQ(state_offer_batch_v1_encode(&batch, batch_wire,
                                              sizeof(batch_wire), &batch_len),
                  STATE_OFFER_OK);
        struct state_offer_batch_v1 batch_back;
        ASSERT_EQ(state_offer_batch_v1_decode(&batch_back, batch_wire,
                                              batch_len),
                  STATE_OFFER_OK);
        ASSERT(batch_back.count == 1);
        ASSERT(batch_back.offers[0].bundle_height == fixture.height);

        checkpoints_reset_sha3_override_for_test();
    } TEST_END
    return failures;
}

static int offer_field_refusals(void)
{
    int failures = 0;
    TEST_CASE("state offer refuses each malformed field by its own name") {
        struct state_offer_v1 base;
        struct state_offer_v1 trial;
        make_offer(&base, 900000, 900000);
        ASSERT_EQ(state_offer_v1_validate(&base), STATE_OFFER_OK);

        trial = base;
        trial.version = STATE_OFFER_VERSION + 1u;
        ASSERT_EQ(state_offer_v1_validate(&trial),
                  STATE_OFFER_VERSION_INVALID);

        trial = base;
        trial.flags = 1u;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_FLAGS);

        /* An all-zero content digest is not a digest. This is the refusal that
         * stops a peer from offering "some bytes, trust me". */
        trial = base;
        memset(trial.content_digest, 0, sizeof(trial.content_digest));
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_FIELD);

        /* An all-zero chunk root is an UNFETCHABLE offer, not "chunking unused":
         * the root is the RMF serve-request key. */
        trial = base;
        memset(trial.chunk_tree_root, 0, sizeof(trial.chunk_tree_root));
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_FIELD);

        trial = base;
        memset(trial.header_hash, 0, sizeof(trial.header_hash));
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_FIELD);

        trial = base;
        memset(trial.producer_receipt_id, 0, sizeof(trial.producer_receipt_id));
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_FIELD);

        trial = base;
        memset(trial.mmb_peaks_digest, 0, sizeof(trial.mmb_peaks_digest));
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_FIELD);

        trial = base;
        trial.kind = (uint16_t)ROM_ARTIFACT_UNKNOWN;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_KIND);
        trial.kind = (uint16_t)ROM_ARTIFACT_SOURCE_BUNDLE;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_KIND);
        trial.kind = (uint16_t)ROM_ARTIFACT_HEADER_SEED;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_OK);

        /* Chunking must agree with the RMF path's own arithmetic, or a consumer
         * would build a manifest rom_fetch_manifest_sane refuses and learn that
         * only after dialling. */
        trial = base;
        trial.chunk_size = STATE_OFFER_CHUNK_SIZE_BYTES / 2u;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_CHUNKING);

        trial = base;
        trial.num_chunks = base.num_chunks + 1u;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_CHUNKING);
        trial.num_chunks = 0;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_CHUNKING);

        trial = base;
        trial.content_bytes = ROM_SEED_MIN_ARTIFACT_BYTES - 1u;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_CONTENT);
        trial.content_bytes = ROM_SEED_MAX_ARTIFACT_BYTES + 1u;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_CONTENT);
        trial.content_bytes = 0;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_CONTENT);

        /* A path separator or a traversal in the offered name would let a peer
         * choose where a consumer writes. Refused by name. */
        trial = base;
        set_name(&trial, "../escape.sqlite");
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);
        trial = base;
        set_name(&trial, "sub/dir.sqlite");
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);
        trial = base;
        set_name(&trial, "sub\\dir.sqlite");
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);
        trial = base;
        set_name(&trial, ".hidden");
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);
        trial = base;
        trial.filename_len = 0;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);
        trial = base;
        trial.filename_len = STATE_OFFER_NAME_MAX;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);
        /* Bytes past the declared length must be zero, or the signed digest and
         * the opened path could disagree. */
        trial = base;
        trial.filename[STATE_OFFER_NAME_MAX - 1u] = 'x';
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);
        trial = base;
        trial.filename[1] = 0;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);
        trial = base;
        trial.filename[1] = ' ';
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_NAME);

        trial = base;
        trial.issued_unix = 1;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_TIME);
        trial.issued_unix = 0;
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_TIME);
    } TEST_END
    return failures;
}

static int offer_signature(void)
{
    int failures = 0;
    TEST_CASE("a tampered offer fails the signature, not the shape check") {
        struct state_offer_v1 offer;
        uint8_t seed[32];
        make_offer(&offer, 700000, 700100);
        seed_bytes(seed, 0x2c);
        ASSERT_EQ(state_offer_v1_sign(&offer, seed), STATE_OFFER_OK);

        struct state_offer_v1 trial = offer;
        /* Same shape, different committed digest: the row still PARSES, so the
         * only thing between a consumer and a lie is the signature. */
        fill_bytes(trial.content_digest, 0xa5);
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_verify(&trial), STATE_OFFER_SIGNATURE);

        trial = offer;
        fill_bytes(trial.chunk_tree_root, 0xb6);
        ASSERT_EQ(state_offer_v1_validate(&trial), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_verify(&trial), STATE_OFFER_SIGNATURE);

        trial = offer;
        trial.bundle_height = 700100;
        ASSERT_EQ(state_offer_v1_verify(&trial), STATE_OFFER_SIGNATURE);

        trial = offer;
        set_name(&trial, "consensus-state-bundle-700100.sqlite");
        ASSERT_EQ(state_offer_v1_verify(&trial), STATE_OFFER_SIGNATURE);

        trial = offer;
        memset(trial.signature, 0, sizeof(trial.signature));
        ASSERT_EQ(state_offer_v1_verify(&trial), STATE_OFFER_SIGNATURE);

        trial = offer;
        trial.signature[0] ^= 0x01u;
        ASSERT_EQ(state_offer_v1_verify(&trial), STATE_OFFER_SIGNATURE);

        /* Swapping in another node's key does not rescue the signature. */
        trial = offer;
        uint8_t other_seed[32], other_pk[32], other_sk[64];
        seed_bytes(other_seed, 0x77);
        ed25519_keypair(other_pk, other_sk, other_seed);
        memcpy(trial.offerer_online_pubkey, other_pk, 32);
        ASSERT_EQ(state_offer_v1_verify(&trial), STATE_OFFER_SIGNATURE);

        /* And re-signing under the other identity re-advertises THAT key —
         * the row stays attributable to whoever actually signed it. */
        ASSERT_EQ(state_offer_v1_sign(&trial, other_seed), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_verify(&trial), STATE_OFFER_OK);
        ASSERT(memcmp(trial.offerer_online_pubkey, other_pk, 32) == 0);
    } TEST_END
    return failures;
}

static int batch_cap_and_bounds(void)
{
    int failures = 0;
    TEST_CASE("a batch at the per-peer cap round-trips; one over is refused") {
        struct state_offer_batch_v1 batch;
        uint8_t seed[32];
        seed_bytes(seed, 0x3e);
        memset(&batch, 0, sizeof(batch));
        batch.version = STATE_OFFER_VERSION;
        batch.flags = STATE_OFFER_FLAGS_NONE;
        batch.count = STATE_OFFER_MAX_PER_PEER;
        batch.offerer_tip_height = 800000;
        for (uint32_t i = 0; i < batch.count; i++) {
            make_offer(&batch.offers[i], 800000 - (int32_t)(i * 100u), 800000);
            fill_bytes(batch.offers[i].content_digest, (uint8_t)(0x40u + i));
            ASSERT_EQ(state_offer_v1_sign(&batch.offers[i], seed),
                      STATE_OFFER_OK);
        }
        ASSERT_EQ(state_offer_batch_v1_validate(&batch), STATE_OFFER_OK);

        uint8_t wire[STATE_OFFER_BATCH_V1_MAX_WIRE_BYTES];
        size_t wire_len = 0;
        ASSERT_EQ(state_offer_batch_v1_encode(&batch, wire, sizeof(wire),
                                              &wire_len),
                  STATE_OFFER_OK);
        ASSERT(wire_len == state_offer_batch_v1_wire_size(&batch));
        ASSERT(wire_len == sizeof(wire));

        struct state_offer_batch_v1 back;
        ASSERT_EQ(state_offer_batch_v1_decode(&back, wire, wire_len),
                  STATE_OFFER_OK);
        ASSERT(back.count == batch.count);
        for (uint32_t i = 0; i < batch.count; i++)
            ASSERT(memcmp(&back.offers[i], &batch.offers[i],
                               sizeof(back.offers[i])) == 0);

        /* One over the cap: the DECLARED count is refused BY NAME before any
         * arithmetic uses it, so an oversized count can neither index past the
         * fixed array nor be silently truncated to the cap. */
        uint8_t over[STATE_OFFER_BATCH_V1_MAX_WIRE_BYTES];
        memcpy(over, wire, sizeof(over));
        over[OFF_BATCH_COUNT] = (uint8_t)(STATE_OFFER_MAX_PER_PEER + 1u);
        ASSERT_EQ(state_offer_batch_v1_decode(&back, over, sizeof(over)),
                  STATE_OFFER_COUNT);
        /* A wildly oversized count is the SAME named refusal, never a crash. */
        over[OFF_BATCH_COUNT + 0] = 0xffu; over[OFF_BATCH_COUNT + 1] = 0xffu;
        over[OFF_BATCH_COUNT + 2] = 0xffu; over[OFF_BATCH_COUNT + 3] = 0xffu;
        ASSERT_EQ(state_offer_batch_v1_decode(&back, over, sizeof(over)),
                  STATE_OFFER_COUNT);

        struct state_offer_batch_v1 too_many = batch;
        too_many.count = STATE_OFFER_MAX_PER_PEER + 1u;
        ASSERT_EQ(state_offer_batch_v1_validate(&too_many), STATE_OFFER_COUNT);
        ASSERT(state_offer_batch_v1_wire_size(&too_many) == 0);
        size_t len = 0;
        ASSERT_EQ(state_offer_batch_v1_encode(&too_many, wire, sizeof(wire),
                                              &len),
                  STATE_OFFER_COUNT);

        /* An EMPTY batch is legal — a peer with a file service and no eligible
         * bundle still advertises its port and says "nothing fresh". */
        struct state_offer_batch_v1 empty;
        memset(&empty, 0, sizeof(empty));
        empty.version = STATE_OFFER_VERSION;
        empty.count = 0;
        empty.offerer_tip_height = 800000;
        ASSERT_EQ(state_offer_batch_v1_validate(&empty), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_batch_v1_encode(&empty, wire, sizeof(wire), &len),
                  STATE_OFFER_OK);
        ASSERT(len == STATE_OFFER_BATCH_V1_HEADER_BYTES);
        ASSERT_EQ(state_offer_batch_v1_decode(&back, wire, len),
                  STATE_OFFER_OK);
        ASSERT(back.count == 0);
    } TEST_END
    return failures;
}

static int batch_bounds(void)
{
    int failures = 0;
    TEST_CASE("batch decode refuses truncation, bad magic and tip disagreement") {
        struct state_offer_batch_v1 batch;
        uint8_t seed[32];
        seed_bytes(seed, 0x62);
        memset(&batch, 0, sizeof(batch));
        batch.version = STATE_OFFER_VERSION;
        batch.count = 2;
        batch.offerer_tip_height = 810000;
        for (uint32_t i = 0; i < batch.count; i++) {
            make_offer(&batch.offers[i], 810000 - (int32_t)(i * 10u), 810000);
            ASSERT_EQ(state_offer_v1_sign(&batch.offers[i], seed),
                      STATE_OFFER_OK);
        }
        uint8_t wire[STATE_OFFER_BATCH_V1_MAX_WIRE_BYTES];
        size_t wire_len = 0;
        ASSERT_EQ(state_offer_batch_v1_encode(&batch, wire, sizeof(wire),
                                              &wire_len),
                  STATE_OFFER_OK);

        struct state_offer_batch_v1 back;
        /* Every truncation length is a named refusal, never a partial parse. */
        for (size_t cut = 1; cut < wire_len; cut += 29) {
            enum state_offer_error e =
                state_offer_batch_v1_decode(&back, wire, cut);
            ASSERT(e == STATE_OFFER_SIZE || e == STATE_OFFER_MAGIC);
        }
        ASSERT_EQ(state_offer_batch_v1_decode(&back, wire, wire_len + 1u),
                  STATE_OFFER_SIZE);
        ASSERT_EQ(state_offer_batch_v1_decode(
                      &back, wire, STATE_OFFER_BATCH_V1_MAX_WIRE_BYTES + 1u),
                  STATE_OFFER_SIZE);

        uint8_t bad_magic[STATE_OFFER_BATCH_V1_MAX_WIRE_BYTES];
        memcpy(bad_magic, wire, wire_len);
        bad_magic[0] ^= 0xffu;
        ASSERT_EQ(state_offer_batch_v1_decode(&back, bad_magic, wire_len),
                  STATE_OFFER_MAGIC);

        /* One peer, one tip: a row claiming a more generous tip than the batch
         * declared would buy itself freshness it has not earned. */
        struct state_offer_batch_v1 mixed = batch;
        mixed.offers[1].offerer_tip_height = 810000 + 5000;
        ASSERT_EQ(state_offer_batch_v1_validate(&mixed), STATE_OFFER_HEIGHT);

        /* A batch carrying ONE stale row is refused WHOLE — a consumer never
         * sees a half-accepted batch. */
        struct state_offer_batch_v1 one_stale = batch;
        one_stale.offers[1].bundle_height =
            batch.offerer_tip_height - (STATE_OFFER_FRESHNESS_BLOCKS + 1);
        ASSERT_EQ(state_offer_batch_v1_validate(&one_stale), STATE_OFFER_STALE);

        /* Likewise one unsigned row. */
        struct state_offer_batch_v1 one_unsigned = batch;
        memset(one_unsigned.offers[0].signature, 0, 64);
        ASSERT_EQ(state_offer_batch_v1_validate(&one_unsigned),
                  STATE_OFFER_SIGNATURE);
    } TEST_END
    return failures;
}

static int null_and_empty_inputs(void)
{
    int failures = 0;
    TEST_CASE("null and zero-length inputs are refused, never dereferenced") {
        struct state_offer_v1 offer;
        struct state_offer_batch_v1 batch;
        uint8_t wire[STATE_OFFER_V1_WIRE_BYTES];
        char namebuf[STATE_OFFER_NAME_MAX];
        size_t len = 0;
        memset(wire, 0, sizeof(wire));
        ASSERT_EQ(state_offer_v1_validate(NULL), STATE_OFFER_NULL);
        ASSERT_EQ(state_offer_v1_decode(NULL, wire, sizeof(wire)),
                  STATE_OFFER_NULL);
        ASSERT_EQ(state_offer_v1_decode(&offer, NULL, sizeof(wire)),
                  STATE_OFFER_NULL);
        ASSERT_EQ(state_offer_v1_decode(&offer, wire, 0), STATE_OFFER_SIZE);
        /* An all-zero buffer of the right length is a MAGIC refusal. */
        ASSERT_EQ(state_offer_v1_decode(&offer, wire, sizeof(wire)),
                  STATE_OFFER_MAGIC);
        ASSERT_EQ(state_offer_v1_sign(NULL, NULL), STATE_OFFER_NULL);
        ASSERT_EQ(state_offer_v1_verify(NULL), STATE_OFFER_NULL);
        ASSERT_EQ(state_offer_v1_root(NULL, NULL), STATE_OFFER_NULL);
        ASSERT_EQ(state_offer_batch_v1_validate(NULL), STATE_OFFER_NULL);
        ASSERT_EQ(state_offer_batch_v1_decode(NULL, wire, sizeof(wire)),
                  STATE_OFFER_NULL);
        ASSERT_EQ(state_offer_batch_v1_encode(NULL, wire, sizeof(wire), &len),
                  STATE_OFFER_NULL);
        ASSERT(state_offer_batch_v1_wire_size(NULL) == 0);
        ASSERT(!state_offer_v1_filename(NULL, namebuf, sizeof(namebuf)));
        memset(&batch, 0, sizeof(batch));
        ASSERT_EQ(state_offer_batch_v1_validate(&batch),
                  STATE_OFFER_VERSION_INVALID);
        /* Every named error has a name; none falls through to "unknown". */
        for (int e = STATE_OFFER_OK; e <= STATE_OFFER_SIGNATURE; e++)
            ASSERT(strcmp(state_offer_error_string(
                                   (enum state_offer_error)e),
                               "unknown") != 0);
    } TEST_END
    return failures;
}

struct fetch_running_race_ctx {
    _Atomic bool start;
    _Atomic bool done;
};

static void *toggle_fetch_running(void *arg)
{
    struct fetch_running_race_ctx *ctx = arg;
    while (!atomic_load(&ctx->start))
        sched_yield();
    for (int i = 0; i < 100000; i++)
        state_offer_service_test_set_fetch_running((i & 1) != 0);
    state_offer_service_test_set_fetch_running(false);
    atomic_store(&ctx->done, true);
    return NULL;
}

static int g_bundle_transfers;

static enum sol_receive_result bundle_transfer_hook(void)
{
    g_bundle_transfers++;
    return SOL_RECEIVE_UNAVAILABLE;
}

static bool write_bundle_file(const char *path, const uint8_t *bytes, size_t n)
{
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t off = 0;
    while (off < n) {
        ssize_t wrote = write(fd, bytes + off, n - off);
        if (wrote <= 0) {
            close(fd);
            return false;
        }
        off += (size_t)wrote;
    }
    return close(fd) == 0;
}

/* A codec-valid, SIGNED offer for one chunk of real bytes — the row a store
 * can retain and the fetch worker accepts. The digests bind the offer to
 * `bytes`, so a file holding them is reused and any other is not. */
static void fill_reuse_offer(struct state_offer_v1 *offer, const uint8_t *bytes,
                             size_t n)
{
    uint8_t chunk[32], seed[32];
    const char *name = "reuse-bundle.sqlite";
    memset(offer, 0, sizeof(*offer));
    offer->version = STATE_OFFER_VERSION;
    offer->bundle_height = offer->offerer_tip_height = 1000000;
    offer->chunk_size = ROM_SEED_CHUNK_SIZE;
    offer->num_chunks = 1;
    offer->content_bytes = n;
    offer->kind = (uint16_t)ROM_ARTIFACT_CONSENSUS_BUNDLE;
    offer->filename_len = (uint16_t)strlen(name);
    memcpy(offer->filename, name, offer->filename_len);
    sha3_256(bytes, n, chunk);
    sha3_256(chunk, 32, offer->chunk_tree_root);
    sha3_256(bytes, n, offer->content_digest);
    fill_bytes(offer->header_hash, 0x11);
    fill_bytes(offer->mmb_peaks_digest, 0x71);
    fill_bytes(offer->producer_receipt_id, 0x91);
    offer->issued_unix = UINT64_C(1800000000);
    seed_bytes(seed, 0x0d);
    (void)state_offer_v1_sign(offer, seed);
}

static int bundle_reuse_skips_verified_file(void)
{
    int failures = 0;
    char dir[256];
    char path[512];
    uint8_t bytes[4096];
    bool started = false;
    dir[0] = '\0';
    for (size_t i = 0; i < sizeof(bytes); i++)
        bytes[i] = (uint8_t)(i * 17u);
    state_offer_service_test_set_transfer_hooks(bundle_transfer_hook,
                                                bundle_transfer_hook);
    TEST_CASE("state offer fetch reuses a verified bundle and downloads a mismatch") {
        struct state_offer_record target;
        char landed[1200];
        ASSERT(test_mkdtemp(dir, sizeof(dir), "bundle_reuse") != NULL);
        state_offer_service_start(dir, NULL);
        started = true;
        ASSERT(snprintf(path, sizeof(path), "%s/bundles", dir) < (int)sizeof(path));
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(snprintf(path, sizeof(path), "%s/bundles/reuse-bundle.sqlite", dir) <
               (int)sizeof(path));
        ASSERT(write_bundle_file(path, bytes, sizeof(bytes)));
        memset(&target, 0, sizeof(target));
        target.peer_id = -1;
        /* The endpoint the store would have kept this row under. */
        target.file_service_port = 18034;
        target.peer_ip[12] = 127;
        target.peer_ip[15] = 1;
        fill_reuse_offer(&target.offer, bytes, sizeof(bytes));
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed, sizeof(landed)),
                  SOL_RECEIVE_OK);
        ASSERT_EQ(g_bundle_transfers, 0);
        ASSERT(strcmp(landed, path) == 0);

        target.peer_link = true;
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed, sizeof(landed)),
                  SOL_RECEIVE_OK);
        ASSERT_EQ(g_bundle_transfers, 0);

        bytes[0] ^= 1u;
        ASSERT(write_bundle_file(path, bytes, sizeof(bytes)));
        target.peer_link = false;
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed, sizeof(landed)),
                  SOL_RECEIVE_UNAVAILABLE);
        ASSERT_EQ(g_bundle_transfers, 1);

        ASSERT(unlink(path) == 0);
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed, sizeof(landed)),
                  SOL_RECEIVE_UNAVAILABLE);
        ASSERT_EQ(g_bundle_transfers, 1);
    } TEST_END
    state_offer_service_test_set_transfer_hooks(NULL, NULL);
    if (started)
        state_offer_service_shutdown();
    return failures;
}

static int fetch_completion_handoff(void)
{
    int failures = 0;
    TEST_CASE("fetch completion state is safe across worker and tick threads") {
        ASSERT(state_offer_service_test_fetch_running_is_atomic());
        struct fetch_running_race_ctx ctx = {0};
        pthread_t worker;
        ASSERT_EQ(pthread_create(&worker, NULL, toggle_fetch_running, &ctx), 0);
        atomic_store(&ctx.start, true);
        while (!atomic_load(&ctx.done)) {
            (void)state_offer_service_test_fetch_running();
            sched_yield();
        }
        ASSERT_EQ(pthread_join(worker, NULL), 0);
        ASSERT(!state_offer_service_test_fetch_running());
    } TEST_END
    return failures;
}

/* A verified bundle already under bundles/ is reused, not fetched again; a
 * missing or altered file is not reused. */
static int reuse_landed_bundle(void)
{
    int failures = 0;
    TEST("a verified landed bundle is reused; a missing or altered one is not") {
        char root[PATH_MAX];
        ASSERT(test_mkdtemp(root, sizeof(root), "zcl_reuse") != NULL);
        static const uint8_t body[200] = {7};
        struct rom_fetch_manifest m;
        memset(&m, 0, sizeof(m));
        snprintf(m.filename, sizeof(m.filename), "reuse.zvsb");
        m.used = true; m.kind = ROM_ARTIFACT_SOURCE_BUNDLE;
        m.size_bytes = sizeof(body); m.chunk_size = ROM_SEED_CHUNK_SIZE;
        m.num_chunks = 1;
        uint8_t chunk_h[32];
        sha3_256(body, sizeof(body), chunk_h);
        sha3_256(chunk_h, 32, m.chunk_root);
        sha3_256(body, sizeof(body), m.whole_sha3);
        char landed[1200];
        ASSERT(!state_offer_service_test_reuse_landed(root, &m, landed, sizeof(landed)));
        char path[PATH_MAX + 32];
        snprintf(path, sizeof(path), "%s/reuse.zvsb", root);
        FILE *fp = fopen(path, "wb");
        ASSERT(fp != NULL);
        ASSERT_EQ(fwrite(body, 1, sizeof(body), fp), sizeof(body));
        fclose(fp);
        ASSERT(state_offer_service_test_reuse_landed(root, &m, landed, sizeof(landed)));
        ASSERT_STR_EQ(landed, path);
        fp = fopen(path, "r+b");
        ASSERT(fp != NULL);
        fputc(9, fp);
        fclose(fp);
        ASSERT(!state_offer_service_test_reuse_landed(root, &m, landed, sizeof(landed)));
        remove(path);
        rmdir(root);
        PASS();
    } _test_next:;
    return failures;
}

/* ── The third gate: the service's own download step ───────────────────
 *
 * The codec above and the store (test_state_offer_store) each refuse a bad
 * row by name. These pin the gate AFTER them, the one that stands when either
 * is bypassed or regresses: engine/composition/src/state_offer_service.c
 * turning a stored row into a download. state_offer_service_test_fetch_bundle
 * IS that step with the transfer replaced by a hook, so a refusal is
 * observable as "the peer was never dialled" — the hook count — and a
 * refusal that dials first is not a refusal. */

/* The store's view of a heard offer: a SIGNED row plus the endpoint it keeps.
 * Loopback is never really dialled; the transfer hook stands in and counts. */
static void fetchable_target(struct state_offer_record *target, int32_t height,
                             int32_t tip)
{
    memset(target, 0, sizeof(*target));
    make_offer(&target->offer, height, tip);
    target->peer_id = -1;
    target->file_service_port = 18034;
    target->peer_ip[10] = target->peer_ip[11] = 0xff; /* ::ffff:127.0.0.1 */
    target->peer_ip[12] = 127;
    target->peer_ip[15] = 1;
}

/* True when the service refused this row — BAD_DATA, and no dial — AND the
 * codec refuses it too, so the case really is malformed. Prints and returns
 * false otherwise, naming what a peer would have got. */
static bool refused_without_dial(const struct state_offer_record *target,
                                 const char *label)
{
    char landed[1200];
    if (state_offer_v1_verify(&target->offer) == STATE_OFFER_OK) {
        printf("\n   CASE ERROR: '%s' is a codec-valid row; it cannot stand "
               "for a malformed one\n", label);
        return false;
    }
    g_bundle_transfers = 0;
    enum sol_receive_result seen =
        state_offer_service_test_fetch_bundle(target, landed, sizeof(landed));
    if (seen != SOL_RECEIVE_BAD_DATA || g_bundle_transfers != 0) {
        printf("\n   NOT REFUSED: '%s' — the worker returned %d after %d dial(s)\n",
               label, (int)seen, g_bundle_transfers);
        return false;
    }
    return true;
}

/* True when the service gave up on this row — UNAVAILABLE — without a dial. */
static bool unavailable_without_dial(const struct state_offer_record *target)
{
    char landed[1200];
    g_bundle_transfers = 0;
    return state_offer_service_test_fetch_bundle(target, landed, sizeof(landed)) ==
               SOL_RECEIVE_UNAVAILABLE && g_bundle_transfers == 0;
}

/* ── Malformed rows ────────────────────────────────────────────────────
 *
 * One malformed-row mutation, applied to an already SIGNED offer, so what
 * refuses it is the codec's rule and never merely "nobody signed this". */

#define OF(f) offsetof(struct state_offer_v1, f)

struct offer_patch {
    const char *name;
    size_t off;     /* offsetof into struct state_offer_v1 */
    unsigned width; /* 1, 2, 4, 8: `value` is stored natively at `off` */
    uint64_t value; /* width 32 or 64: the field is zeroed (a commitment, the signature) */
};

static void patch_offer(struct state_offer_v1 *o, const struct offer_patch *p)
{
    uint8_t *field = (uint8_t *)o + p->off;
    union { uint8_t *u8; uint16_t *u16; uint32_t *u32; uint64_t *u64; } to = {
        .u8 = field};
    if (p->width == 32u || p->width == 64u) {
        memset(field, 0, p->width);
    } else if (p->width == 1u) {
        *to.u8 = (uint8_t)p->value;
    } else if (p->width == 2u) {
        *to.u16 = (uint16_t)p->value;
    } else if (p->width == 4u) {
        /* A negative int32_t is written as its two's-complement pattern. */
        *to.u32 = (uint32_t)p->value;
    } else {
        *to.u64 = p->value;
    }
}

/* Heights are relative to the 1,000,000 tip the codec cases use. A signed
 * field is patched through its unsigned pattern: 0xffffffff is -1. */
static const struct offer_patch malformed_patches[] = {
    {"version 0", OF(version), 2, 0},
    {"version 2", OF(version), 2, STATE_OFFER_VERSION + 1u},
    {"flags 1", OF(flags), 2, 1},
    {"flags 0xffff", OF(flags), 2, 0xffffu},
    {"bundle height 0", OF(bundle_height), 4, 0},
    {"bundle height -1", OF(bundle_height), 4, 0xffffffffu},
    {"bundle height INT32_MIN", OF(bundle_height), 4, 0x80000000u},
    {"bundle height INT32_MAX", OF(bundle_height), 4, 0x7fffffffu},
    {"bundle height one above the offerer's own tip", OF(bundle_height), 4, 1000001},
    {"bundle height one block too stale", OF(bundle_height), 4, 1000000 - 577},
    {"offerer tip 0", OF(offerer_tip_height), 4, 0},
    {"offerer tip -1", OF(offerer_tip_height), 4, 0xffffffffu},
    {"chunk size 0", OF(chunk_size), 4, 0},
    {"chunk size UINT32_MAX", OF(chunk_size), 4, 0xffffffffu},
    {"chunk size half the RMF chunk", OF(chunk_size), 4, ROM_SEED_CHUNK_SIZE / 2u},
    {"chunks 0", OF(num_chunks), 4, 0},
    {"chunks UINT32_MAX", OF(num_chunks), 4, 0xffffffffu},
    {"chunks one fewer than the length needs", OF(num_chunks), 4, 64},
    {"chunks one more than the length needs", OF(num_chunks), 4, 66},
    {"bytes 0", OF(content_bytes), 8, 0},
    {"bytes one under the minimum", OF(content_bytes), 8, ROM_SEED_MIN_ARTIFACT_BYTES - 1u},
    {"bytes one over the maximum", OF(content_bytes), 8, ROM_SEED_MAX_ARTIFACT_BYTES + 1u},
    {"bytes UINT64_MAX", OF(content_bytes), 8, UINT64_MAX},
    {"kind the codec itself refuses (source bundle)", OF(kind), 2,
     (uint16_t)ROM_ARTIFACT_SOURCE_BUNDLE},
    {"issued 0", OF(issued_unix), 8, 0},
    {"issued one second before the offer epoch", OF(issued_unix), 8, 1699999999},
    {"filename length 0", OF(filename_len), 2, 0},
    {"filename length at the cap", OF(filename_len), 2, STATE_OFFER_NAME_MAX},
    {"filename length UINT16_MAX", OF(filename_len), 2, 0xffffu},
    {"zero header hash", OF(header_hash), 32, 0},
    {"zero content digest", OF(content_digest), 32, 0},
    {"zero chunk root", OF(chunk_tree_root), 32, 0},
    {"zero MMB peaks digest", OF(mmb_peaks_digest), 32, 0},
    {"zero producer receipt", OF(producer_receipt_id), 32, 0},
    {"zero offerer key", OF(offerer_online_pubkey), 32, 0},
    {"unsigned", OF(signature), 64, 0},
};

/* Names the codec's own rule refuses: a separator, a traversal, a dotfile, a
 * control byte. */
static const char *const malformed_names[] = {
    "../escape.sqlite", "sub/dir.sqlite", "sub\\dir.sqlite", ".hidden", "sub\x7f",
};

static int fetch_refuses_malformed_offers(void)
{
    int failures = 0;
    char dir[256];
    bool started = false;
    dir[0] = '\0';
    state_offer_service_test_set_transfer_hooks(bundle_transfer_hook,
                                                bundle_transfer_hook);
    TEST_CASE("the fetch refuses a malformed, cut-short, unsigned or "
              "overflowing offer before any dial") {
        struct state_offer_record target;
        char landed[1200];
        uint8_t seed[32];
        enum sol_receive_result seen;
        unsigned leaks = 0;
        seed_bytes(seed, 0x0d);
        ASSERT(test_mkdtemp(dir, sizeof(dir), "state_offer_refuse") != NULL);
        state_offer_service_start(dir, NULL);
        started = true;

        /* Control: the untouched row reaches the transfer exactly once, so
         * "no dial" below is a refusal and not a hook that never fires. */
        fetchable_target(&target, 1000000, 1000000);
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed,
                                                        sizeof(landed)),
                  SOL_RECEIVE_UNAVAILABLE);
        ASSERT_EQ(g_bundle_transfers, 1);

        for (size_t i = 0; i < sizeof(malformed_patches) / sizeof(malformed_patches[0]); i++) {
            fetchable_target(&target, 1000000, 1000000);
            patch_offer(&target.offer, &malformed_patches[i]);
            leaks += !refused_without_dial(&target, malformed_patches[i].name);
        }
        for (size_t i = 0; i < sizeof(malformed_names) / sizeof(malformed_names[0]); i++) {
            fetchable_target(&target, 1000000, 1000000);
            set_name(&target.offer, malformed_names[i]);
            leaks += !refused_without_dial(&target, malformed_names[i]);
        }
        /* The one other kind the codec ACCEPTS. Signed properly, a header seed
         * is codec-valid, so the codec cannot be what refuses it here — only
         * this service's rule that it installs consensus state and nothing
         * else. (A kind merely patched in would be refused by the signature,
         * and would prove nothing about that rule.) */
        fetchable_target(&target, 1000000, 1000000);
        target.offer.kind = (uint16_t)ROM_ARTIFACT_HEADER_SEED;
        ASSERT_EQ(state_offer_v1_sign(&target.offer, seed), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_verify(&target.offer), STATE_OFFER_OK);
        g_bundle_transfers = 0;
        seen = state_offer_service_test_fetch_bundle(&target, landed, sizeof(landed));
        if (seen != SOL_RECEIVE_BAD_DATA || g_bundle_transfers != 0) {
            leaks++;
            printf("\n   NOT REFUSED: a properly signed header-seed row — the worker "
                   "returned %d after %d dial(s)\n", (int)seen, g_bundle_transfers);
        }
        /* A row cut short — every field zero, as a short buffer zero-padded to
         * full length would leave it — and a sane-looking rename, which only
         * the signature can catch. */
        fetchable_target(&target, 1000000, 1000000);
        memset(&target.offer, 0, sizeof(target.offer));
        leaks += !refused_without_dial(&target, "all-zero row");
        fetchable_target(&target, 1000000, 1000000);
        set_name(&target.offer, "consensus-state-bundle-999999.sqlite");
        leaks += !refused_without_dial(&target, "renamed under the same signature");
        if (leaks)
            printf("\n");
        ASSERT_EQ(leaks, 0u);
    } TEST_END
    state_offer_service_test_set_transfer_hooks(NULL, NULL);
    if (started)
        state_offer_service_shutdown();
    if (dir[0])
        (void)test_rm_rf_recursive(dir);
    return failures;
}

static void flip_bit(uint8_t *bytes, unsigned bit)
{
    bytes[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
}

static int fetch_refuses_one_rewritten_bit(void)
{
    int failures = 0;
    char dir[256];
    bool started = false;
    const enum zcl_log_level log_level = zcl_log_level_get();
    /* Every 32-byte commitment the row carries, in wire order. */
    static const size_t commitments[] = {
        OF(header_hash),     OF(content_digest),    OF(chunk_tree_root),
        OF(mmb_peaks_digest), OF(producer_receipt_id), OF(offerer_online_pubkey)};
    dir[0] = '\0';
    state_offer_service_test_set_transfer_hooks(bundle_transfer_hook,
                                                bundle_transfer_hook);
    TEST_CASE("one rewritten bit, anywhere in any 32-byte commitment, refuses "
              "the row before any dial") {
        struct state_offer_record target;
        char landed[1200];
        unsigned refused = 0;
        ASSERT(test_mkdtemp(dir, sizeof(dir), "state_offer_rewrite") != NULL);
        state_offer_service_start(dir, NULL);
        started = true;
        /* Each rewrite still has a well-formed SHAPE: only the signature can
         * tell. The codec logs one ERROR per rejected signature, so the 1,536
         * this sweep expects are kept out of this run's output — and nothing
         * else is: the level is restored below however the case ends. */
        zcl_log_level_set(ZCL_LOG_FATAL);
        for (size_t f = 0; f < sizeof(commitments) / sizeof(commitments[0]); f++)
            for (unsigned bit = 0; bit < 256; bit++) {
                fetchable_target(&target, 1000000, 1000000);
                flip_bit((uint8_t *)&target.offer + commitments[f], bit);
                g_bundle_transfers = 0;
                enum sol_receive_result seen = state_offer_service_test_fetch_bundle(
                    &target, landed, sizeof(landed));
                refused += seen == SOL_RECEIVE_BAD_DATA && g_bundle_transfers == 0;
            }
        zcl_log_level_set(log_level);
        ASSERT_EQ(refused, 6u * 256u);
        /* And a rewrite is refused for the right reason — the signature — not
         * because the sweep never produced a well-formed row. */
        fetchable_target(&target, 1000000, 1000000);
        flip_bit(target.offer.content_digest, 0);
        ASSERT_EQ(state_offer_v1_validate(&target.offer), STATE_OFFER_OK);
        ASSERT_EQ(state_offer_v1_verify(&target.offer), STATE_OFFER_SIGNATURE);
    } TEST_END
    zcl_log_level_set(log_level);
    state_offer_service_test_set_transfer_hooks(NULL, NULL);
    if (started)
        state_offer_service_shutdown();
    if (dir[0])
        (void)test_rm_rf_recursive(dir);
    return failures;
}

static int fetch_refuses_undialable_endpoint(void)
{
    int failures = 0;
    char dir[256];
    bool started = false;
    dir[0] = '\0';
    state_offer_service_test_set_transfer_hooks(bundle_transfer_hook,
                                                bundle_transfer_hook);
    TEST_CASE("a row with no dialable endpoint is refused at the dial, for "
              "clearnet and link alike") {
        struct state_offer_record target;
        char landed[1200];
        ASSERT(test_mkdtemp(dir, sizeof(dir), "state_offer_endpoint") != NULL);
        state_offer_service_start(dir, NULL);
        started = true;

        /* Control: the row with an address AND a port reaches the transfer. */
        fetchable_target(&target, 1000000, 1000000);
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed,
                                                        sizeof(landed)),
                  SOL_RECEIVE_UNAVAILABLE);
        ASSERT_EQ(g_bundle_transfers, 1);

        /* Clearnet: the store drops each of these when it hears the offer. The
         * dial step must not be the place a zero port or a zero address
         * finally reaches a socket. */
        fetchable_target(&target, 1000000, 1000000);
        target.file_service_port = 0;
        ASSERT(unavailable_without_dial(&target));
        fetchable_target(&target, 1000000, 1000000);
        memset(target.peer_ip, 0, sizeof(target.peer_ip));
        ASSERT(unavailable_without_dial(&target));
        fetchable_target(&target, 1000000, 1000000);
        target.file_service_port = 0;
        memset(target.peer_ip, 0, sizeof(target.peer_ip));
        ASSERT(unavailable_without_dial(&target));

        /* Link: a peer id below zero, and one that would wrap when mapped. */
        fetchable_target(&target, 1000000, 1000000);
        target.peer_link = true;
        target.peer_id = -1;
        ASSERT(unavailable_without_dial(&target));
        fetchable_target(&target, 1000000, 1000000);
        target.peer_link = true;
        target.peer_id = INT64_MAX;
        ASSERT(unavailable_without_dial(&target));
    } TEST_END
    state_offer_service_test_set_transfer_hooks(NULL, NULL);
    if (started)
        state_offer_service_shutdown();
    if (dir[0])
        (void)test_rm_rf_recursive(dir);
    return failures;
}

/* The other side of every bound above: the last value inside it is fetched. */
static int fetch_takes_the_last_value_inside_each_bound(void)
{
    int failures = 0;
    char dir[256];
    bool started = false;
    uint8_t seed[32];
    dir[0] = '\0';
    seed_bytes(seed, 0x0d);
    state_offer_service_test_set_transfer_hooks(bundle_transfer_hook,
                                                bundle_transfer_hook);
    TEST_CASE("the last fresh height and the exact size bounds are still "
              "fetched — the refusals above do not over-refuse") {
        struct state_offer_record target;
        char landed[1200];
        ASSERT(test_mkdtemp(dir, sizeof(dir), "state_offer_bounds") != NULL);
        state_offer_service_start(dir, NULL);
        started = true;

        /* Exactly 576 behind the offerer's tip is the last fresh height. */
        fetchable_target(&target, 1000000 - 576, 1000000);
        ASSERT_EQ(state_offer_v1_verify(&target.offer), STATE_OFFER_OK);
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed,
                                                        sizeof(landed)),
                  SOL_RECEIVE_UNAVAILABLE);
        ASSERT_EQ(g_bundle_transfers, 1);

        /* Exactly the smallest artifact the RMF path carries, and exactly the
         * largest (every chunk slot used). */
        fetchable_target(&target, 1000000, 1000000);
        target.offer.content_bytes = ROM_SEED_MIN_ARTIFACT_BYTES;
        target.offer.num_chunks = 1;
        ASSERT_EQ(state_offer_v1_sign(&target.offer, seed), STATE_OFFER_OK);
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed,
                                                        sizeof(landed)),
                  SOL_RECEIVE_UNAVAILABLE);
        ASSERT_EQ(g_bundle_transfers, 1);

        fetchable_target(&target, 1000000, 1000000);
        target.offer.content_bytes = ROM_SEED_MAX_ARTIFACT_BYTES;
        target.offer.num_chunks = ROM_SEED_MAX_CHUNKS;
        ASSERT_EQ(state_offer_v1_sign(&target.offer, seed), STATE_OFFER_OK);
        g_bundle_transfers = 0;
        ASSERT_EQ(state_offer_service_test_fetch_bundle(&target, landed,
                                                        sizeof(landed)),
                  SOL_RECEIVE_UNAVAILABLE);
        ASSERT_EQ(g_bundle_transfers, 1);
    } TEST_END
    state_offer_service_test_set_transfer_hooks(NULL, NULL);
    if (started)
        state_offer_service_shutdown();
    if (dir[0])
        (void)test_rm_rf_recursive(dir);
    return failures;
}

/* The 32-byte binding the installer request carries: the history must be FOR
 * the snapshot the offer named, and its root must be the one the receiver's
 * own manifest holds. This pins the RESULT of that comparison for every
 * single-bit rewrite; that it is also constant-time is pinned by the source
 * check at the end of this file. */
static int bound_install_refuses_one_rewritten_bit(void)
{
    int failures = 0;
    char dir[256];
    struct wallet_history_receive_result history;
    struct state_offer_v1 offer;
    wallet_history_receive_result_init(&history);
    dir[0] = '\0';
    TEST_CASE("one rewritten bit anywhere in either 32-byte binding refuses "
              "to arm the install") {
        char parent[320], landed[320];
        unsigned refused = 0;
        ASSERT(test_mkdtemp(dir, sizeof(dir), "state_offer_bind") != NULL);
        state_offer_service_start(dir, NULL);
        ASSERT(snprintf(parent, sizeof(parent), "%s/inbox", dir) < (int)sizeof(parent));
        ASSERT(snprintf(landed, sizeof(landed), "%s/snapshot.sqlite", dir) <
               (int)sizeof(landed));
        ASSERT(mkdir(parent, 0700) == 0);
        make_offer(&offer, 900000, 900000);
        snprintf(history.root_leaf, sizeof(history.root_leaf), "history");
        memcpy(history.snapshot_digest, offer.content_digest, 32);
        fill_bytes(history.history_root, 0xc3);
        memcpy(history.manifest.root_hash, history.history_root, 32);
        /* Control: the untouched binding arms a request. Without it the 512
         * refusals below would pass just as well for a check that always fails. */
        ASSERT(state_offer_service_test_arm_bound(landed, &offer, parent, &history));
        for (unsigned bit = 0; bit < 256; bit++) {
            flip_bit(history.snapshot_digest, bit);
            refused += !state_offer_service_test_arm_bound(landed, &offer, parent,
                                                           &history);
            flip_bit(history.snapshot_digest, bit);
        }
        for (unsigned bit = 0; bit < 256; bit++) {
            flip_bit(history.history_root, bit);
            refused += !state_offer_service_test_arm_bound(landed, &offer, parent,
                                                           &history);
            flip_bit(history.history_root, bit);
        }
        ASSERT_EQ(refused, 512u);
        boot_install_bundle_clear(dir);
    } TEST_END
    state_offer_service_test_clear_restart_hint();
    state_offer_service_shutdown();
    wallet_history_receive_result_close(&history);
    if (dir[0])
        (void)test_rm_rf_recursive(dir);
    return failures;
}

static int oversize_datadir_is_refused(void)
{
    int failures = 0;
    static char oversized[1200];
    memset(oversized, 'a', sizeof(oversized) - 1u);
    oversized[0] = '/';
    TEST_CASE("a datadir too long to hold is refused, never truncated") {
        char path[2048];
        state_offer_service_start(oversized, NULL);
        /* Truncating would compose bundle paths BESIDE the directory the
         * operator named. The link server already refuses the same input; the
         * service must not be the half that keeps a prefix of it. */
        ASSERT(!state_offer_service_test_compose_path("bundles/x.sqlite", path,
                                                      sizeof(path)));
    } TEST_END
    state_offer_service_shutdown();
    return failures;
}

/* Stands in for opening a registered bundle's SQLite manifest: one fixture
 * height for whatever file the snapshot refresh resolved. */
static bool fixture_manifest_reader(const char *path, int32_t *out_height,
                                    uint8_t out_block_hash[32],
                                    uint8_t out_receipt_id[32])
{
    if (access(path, R_OK) != 0)
        return false;
    *out_height = 1000000;
    fill_bytes(out_block_hash, 0x21);
    fill_bytes(out_receipt_id, 0x37);
    return true;
}

/* A wall clock stuck before the offer epoch, with monotonic time still real:
 * only what an offer stamps as its issue time is skewed. */
static const clock_iface_t *g_real_clock;
static int64_t real_monotonic_ns(void *user)
{
    const clock_iface_t *real = user;
    return real->now_monotonic_ns(real->self);
}
static int64_t prehistory_wall_ms(void *user)
{
    (void)user;
    return 1000; /* 1970-01-01T00:00:01Z */
}

static int behind_clock_signs_nothing(void)
{
    int failures = 0;
    char dir[256];
    bool started = false;
    static uint8_t content[64 * 1024];
    const clock_iface_t skewed = {
        .now_monotonic_ns = real_monotonic_ns, .now_wall_ms = prehistory_wall_ms};
    dir[0] = '\0';
    g_real_clock = clock_default();
    rom_seed_reset();
    TEST_CASE("a node whose clock predates the offer epoch signs nothing — "
              "never an offer no peer would take") {
        struct rom_artifact artifact;
        struct state_offer_batch_v1 batch;
        char path[600];
        ASSERT(test_mkdtemp(dir, sizeof(dir), "state_offer_clock") != NULL);
        ASSERT(snprintf(path, sizeof(path), "%s/bundles", dir) < (int)sizeof(path));
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(snprintf(path, sizeof(path),
                        "%s/bundles/consensus-state-bundle-1000000.sqlite", dir) <
               (int)sizeof(path));
        /* The registry's structural check wants a SQLite header at the head. */
        static const uint8_t magic[16] = "SQLite format 3";
        for (size_t i = 0; i < sizeof(content); i++)
            content[i] = (uint8_t)(i * 17u);
        memcpy(content, magic, sizeof(magic));
        ASSERT(write_bundle_file(path, content, sizeof(content)));
        /* A REAL registered bundle: the codec will not sign the shapeless row
         * test_hold_artifact keeps, so it cannot stand in for an offerable one. */
        ASSERT_EQ(rom_seed_register(dir, "bundles/consensus-state-bundle-1000000.sqlite",
                                    NULL, &artifact), ROM_REG_OK);
        state_offer_service_test_set_manifest_reader(fixture_manifest_reader);
        state_offer_service_start(dir, NULL);
        started = true;
        state_offer_service_test_ensure_identity(1000000);
        ASSERT(state_offer_service_test_have_identity());
        memset(&batch, 0, sizeof(batch));
        ASSERT_EQ(state_offer_service_test_provide(&batch, 1000000), 1u);
        ASSERT_EQ(state_offer_v1_verify(&batch.offers[0]), STATE_OFFER_OK);

        clock_set_default(&skewed);
        memset(&batch, 0, sizeof(batch));
        /* Not an unsigned row, not a batch cut shorter: simply no offer. */
        ASSERT_EQ(state_offer_service_test_provide(&batch, 1000000), 0u);
        clock_set_default(g_real_clock);
        memset(&batch, 0, sizeof(batch));
        ASSERT_EQ(state_offer_service_test_provide(&batch, 1000000), 1u);
    } TEST_END
    clock_set_default(g_real_clock);
    state_offer_service_test_set_manifest_reader(NULL);
    if (started)
        state_offer_service_shutdown();
    rom_seed_reset();
    if (dir[0])
        (void)test_rm_rf_recursive(dir);
    return failures;
}

#if !defined(_WIN32)
/* Reads the whole file or fails: a file too large for the buffer must not be
 * scanned as if its missing tail did not exist. */
static bool read_whole_file(const char *path, char *out, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return false;
    size_t n = fread(out, 1, cap - 1u, fp);
    bool whole = ferror(fp) == 0 && feof(fp);
    fclose(fp);
    out[n] = '\0';
    return whole;
}

static size_t text_count(const char *text, const char *needle)
{
    size_t n = 0;
    for (const char *p = strstr(text, needle); p; p = strstr(p + 1, needle))
        n++;
    return n;
}

/* HOW LONG a digest comparison takes must not depend on where two digests
 * first differ: that elapsed time is a statement about the digest this node
 * holds, made to whoever supplied the other one. A result test cannot see
 * that, so this reads the service's own source. */
static int service_never_compares_digests_early(void)
{
    int failures = 0;
    static char text[262144];
    char path[PATH_MAX];
    TEST_CASE("the service compares 32-byte digests only through its "
              "constant-time helper") {
        ASSERT(repo_path(path, sizeof(path),
                         "engine/composition/src/state_offer_service.c") == 0);
        ASSERT(read_whole_file(path, text, sizeof(text)));
        /* memcmp( returns at the first byte that differs. (This comment spells
         * the token out only because the production file may not carry it.) */
        ASSERT_EQ(text_count(text, "memcmp("), 0u);
        /* The helper reduces through the tree's one branchless all-zero test,
         * and each of the four digest comparisons it replaced still calls it:
         * two in the manifest cache key, two in the bound install request. */
        ASSERT_EQ(text_count(text, "zcl_bytes_all_zero(diff, sizeof(diff))"), 1u);
        ASSERT_EQ(text_count(text, "sosvc_digest_eq("), 5u);
    } TEST_END
    return failures;
}
#endif /* !_WIN32 */

int test_state_offer(void)
{
    int failures = 0;

    failures += offer_roundtrip();
    failures += offer_freshness_refusal();
    failures += offer_checkpoint_exemption();
    failures += offer_rung_exemption();
    failures += offer_field_refusals();
    failures += offer_signature();
    failures += batch_cap_and_bounds();
    failures += batch_bounds();
    failures += null_and_empty_inputs();
    failures += fetch_completion_handoff();
    failures += reuse_landed_bundle();
    failures += bundle_reuse_skips_verified_file();
    /* The third gate: the service's own download step. */
    failures += fetch_refuses_malformed_offers();
    failures += fetch_refuses_one_rewritten_bit();
    failures += fetch_refuses_undialable_endpoint();
    failures += fetch_takes_the_last_value_inside_each_bound();
    failures += bound_install_refuses_one_rewritten_bit();
    failures += oversize_datadir_is_refused();
    failures += behind_clock_signs_nothing();
#if !defined(_WIN32)
    failures += service_never_compares_digests_early();
#endif
    return failures;
}
