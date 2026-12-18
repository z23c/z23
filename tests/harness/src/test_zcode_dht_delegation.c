/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"

#include "base/cleanse.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "vcs/zcode_dht_delegation.h"
#include "vcs/zcode_dht_identity.h"
#include "zid/zendp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void fill32(uint8_t out[32], uint8_t v) { memset(out, v, 32); }

static bool make_delegation(struct vcs_zcode_dht_delegation *d,
                            uint64_t seq, uint64_t not_before,
                            uint64_t expiry, uint8_t online_byte)
{
    uint8_t genesis[32], online[32], noise[32], beacon[32], master[32];
    fill32(genesis, 0x01); fill32(online, online_byte);
    fill32(noise, 0x33); fill32(beacon, 0x44); fill32(master, 0x55);
    return vcs_zcode_dht_delegation_sign(
               d, genesis, online, noise, 120, beacon,
               not_before, expiry, seq, master) ==
           VCS_ZCODE_DHT_DELEGATION_OK;
}

static void hex32(char out[65], const uint8_t in[32])
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[64] = 0;
}

static void sha3_of(uint8_t out[32], const uint8_t *data, size_t len)
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, data, len);
    sha3_256_finalize(&sha, out);
}

/* Golden: the chain delegation encoding, signed preimage (zid_doc covers the
 * wire prefix) and node_id are frozen field formats. Pinned from the tree
 * before roster mode existed. */
#define GOLDEN_CHAIN_WIRE_SHA3 "0a005cff13d83e54f91cd4b5c0373f5c03e16d973ab826d8ecd69aa4a9a6e2a8"
#define GOLDEN_CHAIN_NODE_ID "e0f491f2a0acfd6b10b03286ee5103421791a01a1f9316c42c3d29b4bb5c6134"

static int test_delegation_chain_golden(void)
{
    int failures = 0;
    TEST("zcode dht delegation: chain encoding and node id are byte-frozen") {
        struct vcs_zcode_dht_delegation d, parsed;
        ASSERT(make_delegation(&d, 7, 1000, 1000 + 3 * 86400, 0x22));
        uint8_t wire[VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES], digest[32], nid[32];
        char hex[65];
        ASSERT_EQ(vcs_zcode_dht_delegation_encode(&d, wire),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        sha3_of(digest, wire, sizeof(wire));
        hex32(hex, digest);
        printf("GOLDEN wire sha3=%s\n", hex);
        ASSERT(strcmp(hex, GOLDEN_CHAIN_WIRE_SHA3) == 0);
        ASSERT(vcs_zcode_dht_delegation_node_id(nid, &d));
        hex32(hex, nid);
        printf("GOLDEN node_id=%s\n", hex);
        ASSERT(strcmp(hex, GOLDEN_CHAIN_NODE_ID) == 0);
        ASSERT_EQ(vcs_zcode_dht_delegation_decode(&parsed, wire, sizeof(wire)),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        uint8_t again[VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_dht_delegation_encode(&parsed, again),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        ASSERT(memcmp(wire, again, sizeof(wire)) == 0);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&parsed, NULL, NULL, 0, NULL,
                                                  1000),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        PASS();
    } _test_next:;
    return failures;
}

static bool make_roster(struct vcs_zcode_dht_delegation *d, uint64_t seq,
                        uint64_t not_before, uint64_t expiry,
                        uint8_t online_byte, uint8_t master_byte)
{
    uint8_t genesis[32], online[32], noise[32], master[32];
    fill32(genesis, 0x01); fill32(online, online_byte);
    fill32(noise, 0x33); fill32(master, master_byte);
    return vcs_zcode_dht_delegation_roster_sign(
               d, genesis, online, noise, 0, NULL, not_before, expiry, seq,
               master) == VCS_ZCODE_DHT_DELEGATION_OK;
}

static int test_roster_node_id_and_beacon(void)
{
    int failures = 0;
    TEST("zcode dht delegation: two roster delegations of one master give one "
         "node_id; nonzero beacon refused") {
        struct vcs_zcode_dht_delegation a, b, other, chain, bad;
        ASSERT(make_roster(&a, 1, 1000, 1000 + 3 * 86400, 0x22, 0x55));
        ASSERT(make_roster(&b, 2, 5000, 5000 + 86400, 0x66, 0x55));
        ASSERT(make_roster(&other, 1, 1000, 2000, 0x22, 0x56));
        ASSERT(make_delegation(&chain, 1, 1000, 2000, 0x22));
        uint8_t aid[32], bid[32], oid[32], cid[32];
        ASSERT(vcs_zcode_dht_delegation_node_id(aid, &a));
        ASSERT(vcs_zcode_dht_delegation_node_id(bid, &b));
        ASSERT(vcs_zcode_dht_delegation_node_id(oid, &other));
        ASSERT(vcs_zcode_dht_delegation_node_id(cid, &chain));
        ASSERT(memcmp(aid, bid, 32) == 0);
        ASSERT(memcmp(aid, oid, 32) != 0);
        /* Same master (0x55) as the roster pair: chain id differs. */
        ASSERT(memcmp(aid, cid, 32) != 0);
        uint8_t genesis[32], online[32], noise[32], master[32], beacon[32];
        fill32(genesis, 1); fill32(online, 0x22); fill32(noise, 0x33);
        fill32(master, 0x55); fill32(beacon, 0x44);
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_sign(
                      &bad, genesis, online, noise, 120, NULL, 1000, 2000, 1,
                      master),
                  VCS_ZCODE_DHT_DELEGATION_BEACON);
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_sign(
                      &bad, genesis, online, noise, 0, beacon, 1000, 2000, 1,
                      master),
                  VCS_ZCODE_DHT_DELEGATION_BEACON);
        /* Parse refuses a body that carries beacon fields (chain-length
         * tail appended) even when properly master-signed. */
        uint8_t body[VCS_ZCODE_DHT_DELEGATION_ROSTER_BODY_BYTES + 36];
        memcpy(body, a.doc.body, VCS_ZCODE_DHT_DELEGATION_ROSTER_BODY_BYTES);
        memset(body + VCS_ZCODE_DHT_DELEGATION_ROSTER_BODY_BYTES, 0x44, 36);
        struct zid_doc doc;
        ASSERT(zid_doc_sign(&doc, body, sizeof(body), 1, 2000, master));
        uint8_t wire[ZID_DOC_MAX];
        size_t n = zid_doc_encode(wire, sizeof(wire), &doc);
        ASSERT(n != 0);
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_decode(&bad, wire, n),
                  VCS_ZCODE_DHT_DELEGATION_SIZE);
        /* Same-size struct with beacon fields set is refused by the check. */
        bad = a;
        bad.beacon_height = 120;
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&bad, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_BEACON);
        bad = a;
        memset(bad.beacon_hash, 0x44, 32);
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&bad, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_BEACON);
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&a, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        PASS();
    } _test_next:;
    return failures;
}

static int test_roster_cross_mode(void)
{
    int failures = 0;
    TEST("zcode dht delegation: roster and chain modes never cross-verify") {
        struct vcs_zcode_dht_delegation r, c, parsed, graft;
        ASSERT(make_roster(&r, 1, 1000, 1000 + 86400, 0x22, 0x55));
        ASSERT(make_delegation(&c, 1, 1000, 1000 + 86400, 0x22));
        uint8_t rw[VCS_ZCODE_DHT_DELEGATION_ROSTER_WIRE_BYTES];
        uint8_t cw[VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_encode(&r, rw),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        ASSERT_EQ(vcs_zcode_dht_delegation_encode(&c, cw),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        /* Round trip. */
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_decode(&parsed, rw, sizeof(rw)),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        ASSERT_EQ(parsed.mode, VCS_ZCODE_DHT_DELEGATION_MODE_ROSTER);
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&parsed, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        /* Roster body into the chain parser: refused. */
        ASSERT(vcs_zcode_dht_delegation_decode(&graft, rw, sizeof(rw)) !=
               VCS_ZCODE_DHT_DELEGATION_OK);
        /* Chain wire into the roster parser: refused. */
        ASSERT(vcs_zcode_dht_delegation_roster_decode(&graft, cw, sizeof(cw)) !=
               VCS_ZCODE_DHT_DELEGATION_OK);
        /* Roster doc relabelled as chain: refused by the chain verifier. */
        graft = parsed;
        graft.mode = VCS_ZCODE_DHT_DELEGATION_MODE_CHAIN;
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&graft, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_BODY);
        /* Chain doc relabelled as roster: refused by the roster check. */
        graft = c;
        graft.mode = VCS_ZCODE_DHT_DELEGATION_MODE_ROSTER;
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&graft, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_BODY);
        /* Signature does not transfer across bodies: chain body under the
         * roster doc's signature fails the master signature. */
        graft = c;
        memcpy(graft.doc.signature, r.doc.signature, 64);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&graft, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_SIGNATURE);
        /* The chain encoder refuses a roster struct and vice versa. */
        ASSERT(vcs_zcode_dht_delegation_encode(&r, cw) !=
               VCS_ZCODE_DHT_DELEGATION_OK);
        ASSERT(vcs_zcode_dht_delegation_roster_encode(&c, rw) !=
               VCS_ZCODE_DHT_DELEGATION_OK);
        PASS();
    } _test_next:;
    return failures;
}

static int test_unknown_mode_refused(void)
{
    int failures = 0;
    TEST("zcode dht delegation: unknown mode values are refused everywhere") {
        static const uint8_t bad_modes[] = {2, 255};
        for (size_t i = 0; i < sizeof(bad_modes); i++) {
            struct vcs_zcode_dht_delegation c, r;
            uint8_t id[32];
            uint8_t cw[VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES];
            uint8_t rw[VCS_ZCODE_DHT_DELEGATION_ROSTER_WIRE_BYTES];
            ASSERT(make_delegation(&c, 1, 1000, 2000, 0x22));
            ASSERT_EQ(vcs_zcode_dht_delegation_verify(&c, NULL, NULL, 0, NULL,
                                                      1000),
                      VCS_ZCODE_DHT_DELEGATION_OK);
            c.mode = bad_modes[i];
            ASSERT_EQ(vcs_zcode_dht_delegation_verify(&c, NULL, NULL, 0, NULL,
                                                      1000),
                      VCS_ZCODE_DHT_DELEGATION_MODE_UNKNOWN);
            ASSERT(!vcs_zcode_dht_delegation_node_id(id, &c));
            ASSERT_EQ(vcs_zcode_dht_delegation_encode(&c, cw),
                      VCS_ZCODE_DHT_DELEGATION_MODE_UNKNOWN);
            ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&c, NULL, NULL, 1000),
                      VCS_ZCODE_DHT_DELEGATION_MODE_UNKNOWN);
            ASSERT_EQ(vcs_zcode_dht_delegation_roster_encode(&c, rw),
                      VCS_ZCODE_DHT_DELEGATION_MODE_UNKNOWN);
            ASSERT(make_roster(&r, 1, 1000, 2000, 0x22, 0x55));
            r.mode = bad_modes[i];
            ASSERT_EQ(vcs_zcode_dht_delegation_verify(&r, NULL, NULL, 0, NULL,
                                                      1000),
                      VCS_ZCODE_DHT_DELEGATION_MODE_UNKNOWN);
            ASSERT(!vcs_zcode_dht_delegation_node_id(id, &r));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_roster_cache_bound_to_body(void)
{
    int failures = 0;
    TEST("zcode dht delegation: roster cached fields must equal the signed body") {
        struct vcs_zcode_dht_delegation base, d;
        ASSERT(make_roster(&base, 1, 1000, 1000 + 86400, 0x22, 0x55));
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&base, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        d = base; d.network_genesis[0] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&d, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        d = base; d.online_pubkey[5] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&d, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        d = base; d.noise_static_pubkey[31] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&d, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        d = base; d.not_before += 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_roster_check(&d, NULL, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        /* master and expiry live only in the signed doc: tampering fails the
         * signature (or the window) instead. */
        d = base; d.doc.master_pubkey[0] ^= 1;
        ASSERT(vcs_zcode_dht_delegation_roster_check(&d, NULL, NULL, 1000) !=
               VCS_ZCODE_DHT_DELEGATION_OK);
        d = base; d.doc.expiry += 1;
        ASSERT(vcs_zcode_dht_delegation_roster_check(&d, NULL, NULL, 1000) !=
               VCS_ZCODE_DHT_DELEGATION_OK);
        PASS();
    } _test_next:;
    return failures;
}

static int test_chain_cache_bound_to_body(void)
{
    int failures = 0;
    TEST("zcode dht delegation: chain cached fields must equal the signed body") {
        struct vcs_zcode_dht_delegation base, d;
        ASSERT(make_delegation(&base, 1, 1000, 1000 + 86400, 0x22));
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&base, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        d = base; d.network_genesis[0] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&d, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        d = base; d.online_pubkey[5] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&d, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        d = base; d.noise_static_pubkey[31] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&d, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        d = base; d.beacon_height += 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&d, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        d = base; d.beacon_hash[0] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&d, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        d = base; d.not_before += 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&d, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_PROJECTION);
        PASS();
    } _test_next:;
    return failures;
}

static int test_roster_validity_window(void)
{
    int failures = 0;
    TEST("zcode dht delegation: roster validity is 0 < window <= 7 days") {
        struct vcs_zcode_dht_delegation d;
        ASSERT(make_roster(&d, 1, 1000, 1000 + 3 * 86400, 0x22, 0x55));
        ASSERT(make_roster(&d, 1, 1000, 1000 + 7 * 86400, 0x22, 0x55));
        ASSERT_EQ(VCS_ZCODE_DHT_DELEGATION_ROSTER_MAX_SECONDS, 7 * 86400);
        ASSERT(!make_roster(&d, 1, 1000, 1000, 0x22, 0x55));
        ASSERT(!make_roster(&d, 1, 1000, 999, 0x22, 0x55));
        ASSERT(!make_roster(&d, 1, 1000, 1000 + 7 * 86400 + 1, 0x22, 0x55));
        PASS();
    } _test_next:;
    return failures;
}

static int test_roster_refused_by_verify_paths(void)
{
    int failures = 0;
    TEST("zcode dht delegation: chain verify (transport and authority) "
         "refuses roster mode") {
        struct vcs_zcode_dht_delegation r;
        ASSERT(make_roster(&r, 1, 1000, 1000 + 86400, 0x22, 0x55));
        /* Every transport_verify and authority_verify site first calls
         * vcs_zcode_dht_delegation_verify; the named reason is shared. */
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(&r, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_ROSTER_MODE);
        ASSERT(strcmp(vcs_zcode_dht_delegation_error_string(
                          VCS_ZCODE_DHT_DELEGATION_ROSTER_MODE),
                      "roster-mode-unsupported") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_delegation_roundtrip(void)
{
    int failures = 0;
    TEST("zcode dht delegation: canonical signed round trip") {
        struct vcs_zcode_dht_delegation d, parsed;
        ASSERT(make_delegation(&d, 7, 1000, 1000 + 3 * 86400, 0x22));
        uint8_t wire[VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_dht_delegation_encode(&d, wire),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        ASSERT_EQ(vcs_zcode_dht_delegation_decode(&parsed, wire, sizeof(wire)),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        uint8_t genesis[32], noise[32], beacon[32];
        fill32(genesis, 0x01); fill32(noise, 0x33); fill32(beacon, 0x44);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(
                      &parsed, genesis, noise, 120, beacon, 1000),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        ASSERT_EQ(parsed.doc.seq, 7);
        ASSERT_EQ(parsed.not_before, 1000);
        PASS();
    } _test_next:;
    return failures;
}

static int test_delegation_windows_and_binding(void)
{
    int failures = 0;
    TEST("zcode dht delegation: windows and bindings fail closed") {
        struct vcs_zcode_dht_delegation d;
        ASSERT(make_delegation(&d, 1, 1000, 1000 + ZENDP_MAX_WINDOW_SECONDS,
                               0x22));
        struct vcs_zcode_dht_delegation too_long;
        ASSERT(!make_delegation(&too_long, 1, 1000,
                                1001 + ZENDP_MAX_WINDOW_SECONDS, 0x22));
        uint8_t genesis[32], noise[32], beacon[32], wrong[32];
        fill32(genesis, 0x01); fill32(noise, 0x33);
        fill32(beacon, 0x44); fill32(wrong, 0x99);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(
                      &d, genesis, noise, 120, beacon, 999),
                  VCS_ZCODE_DHT_DELEGATION_NOT_YET_VALID);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(
                      &d, wrong, noise, 120, beacon, 1000),
                  VCS_ZCODE_DHT_DELEGATION_NETWORK);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(
                      &d, genesis, wrong, 120, beacon, 1000),
                  VCS_ZCODE_DHT_DELEGATION_NOISE_KEY);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(
                      &d, genesis, noise, 121, beacon, 1000),
                  VCS_ZCODE_DHT_DELEGATION_BEACON);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(
                      &d, genesis, noise, 120, wrong, 1000),
                  VCS_ZCODE_DHT_DELEGATION_BEACON);
        /* At exactly the doc's expiry, vcs_zcode_dht_delegation_verify()
         * now reports EXPIRED (a distinct, named lifecycle code) rather
         * than falling through to zid_doc_verify() and reporting the
         * generic SIGNATURE failure that an expired-but-otherwise-valid
         * doc used to produce before that code existed. */
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(
                      &d, genesis, noise, 120, beacon,
                      1000 + ZENDP_MAX_WINDOW_SECONDS),
                  VCS_ZCODE_DHT_DELEGATION_EXPIRED);
        PASS();
    } _test_next:;
    return failures;
}

static int test_delegation_stable_node_id(void)
{
    int failures = 0;
    TEST("zcode dht delegation: renewal and online rotation keep node id") {
        struct vcs_zcode_dht_delegation a, b;
        ASSERT(make_delegation(&a, 1, 1000, 2000, 0x22));
        ASSERT(make_delegation(&b, 2, 1100, 2100, 0x66));
        uint8_t aid[32], bid[32];
        ASSERT(vcs_zcode_dht_delegation_node_id(aid, &a));
        ASSERT(vcs_zcode_dht_delegation_node_id(bid, &b));
        ASSERT(memcmp(aid, bid, 32) == 0);
        b.beacon_hash[0] ^= 1;
        ASSERT(vcs_zcode_dht_delegation_node_id(bid, &b));
        ASSERT(memcmp(aid, bid, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_delegation_tamper(void)
{
    int failures = 0;
    TEST("zcode dht delegation: malformed and tampered wires reject") {
        struct vcs_zcode_dht_delegation d, parsed;
        ASSERT(make_delegation(&d, 1, 1000, 2000, 0x22));
        uint8_t wire[VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_dht_delegation_encode(&d, wire),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        ASSERT_EQ(vcs_zcode_dht_delegation_decode(
                      &parsed, wire, sizeof(wire) - 1),
                  VCS_ZCODE_DHT_DELEGATION_SIZE);
        wire[51] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_decode(&parsed, wire, sizeof(wire)),
                  VCS_ZCODE_DHT_DELEGATION_BODY);
        wire[51] ^= 1;
        wire[80] ^= 1;
        ASSERT_EQ(vcs_zcode_dht_delegation_decode(&parsed, wire, sizeof(wire)),
                  VCS_ZCODE_DHT_DELEGATION_OK);
        ASSERT_EQ(vcs_zcode_dht_delegation_verify(
                      &parsed, NULL, NULL, 0, NULL, 1000),
                  VCS_ZCODE_DHT_DELEGATION_SIGNATURE);
        PASS();
    } _test_next:;
    return failures;
}

static void identity_test_install_winner(const char *datadir, void *ctx)
{
    uint8_t seed[32], pub[32];
    char err[192];
    *(bool *)ctx = vcs_zcode_dht_online_key_load_or_create(
        datadir, seed, pub, err, sizeof(err));
}

static int test_delegation_identity_consent(void)
{
    int failures = 0;
    TEST("zcode dht identity: absent-bound creation refuses a winner") {
        char dir[PATH_MAX], path[PATH_MAX], err[192];
        uint8_t seed[32], pub[32], zero[32] = {0};
        ASSERT(test_mkdtemp(dir, sizeof dir, "zcl_dht_consent") != NULL);
        memset(pub, 0xa5, sizeof pub);
        ASSERT_EQ(vcs_zcode_dht_online_key_probe(dir, pub, err, sizeof err),
                  VCS_DHT_IDENTITY_ABSENT);
        ASSERT(memcmp(pub, zero, sizeof pub) == 0);
        bool winner_ok = false;
        memset(seed, 0xa5, sizeof seed); memset(pub, 0xa5, sizeof pub);
        enum vcs_zcode_dht_key_create result =
            vcs_zcode_dht_online_key_create_if_absent_test(
                dir, seed, pub, err, sizeof err, identity_test_install_winner, &winner_ok);
        ASSERT(winner_ok);
        ASSERT_EQ(result, VCS_DHT_IDENTITY_PREEXISTING);
        ASSERT(memcmp(seed, zero, sizeof seed) == 0 && memcmp(pub, zero, sizeof pub) == 0);
        ASSERT_EQ(vcs_zcode_dht_online_key_probe(dir, pub, err, sizeof err),
                  VCS_DHT_IDENTITY_PRESENT);
        memset(seed, 0xa5, sizeof seed); memset(pub, 0xa5, sizeof pub);
        ASSERT_EQ(vcs_zcode_dht_online_key_create_if_absent(dir, seed, pub, err, sizeof err),
                  VCS_DHT_IDENTITY_PREEXISTING);
        ASSERT(memcmp(seed, zero, sizeof seed) == 0 && memcmp(pub, zero, sizeof pub) == 0);
        snprintf(path, sizeof path, "%s/zcode/dht/%s", dir, VCS_ZCODE_DHT_ONLINE_KEY_FILE);
        ASSERT(chmod(path, 0644) == 0);
        memset(pub, 0xa5, sizeof pub);
        ASSERT_EQ(vcs_zcode_dht_online_key_probe(dir, pub, err, sizeof err),
                  VCS_DHT_IDENTITY_PROBE_ERROR);
        ASSERT(memcmp(pub, zero, sizeof pub) == 0);
        memset(seed, 0xa5, sizeof seed); memset(pub, 0xa5, sizeof pub);
        ASSERT_EQ(vcs_zcode_dht_online_key_create_if_absent(dir, seed, pub, err, sizeof err),
                  VCS_DHT_IDENTITY_CREATE_ERROR);
        ASSERT(memcmp(seed, zero, sizeof seed) == 0 && memcmp(pub, zero, sizeof pub) == 0);
        ASSERT(unlink(path) == 0);
        memset(seed, 0xa5, sizeof seed); memset(pub, 0xa5, sizeof pub);
        ASSERT_EQ(vcs_zcode_dht_online_key_create_if_absent(dir, seed, pub, err, sizeof err),
                  VCS_DHT_IDENTITY_CREATED);
        ASSERT(memcmp(pub, zero, sizeof pub) != 0);
        ASSERT(unlink(path) == 0);
        snprintf(path, sizeof path, "%s/zcode/dht", dir); ASSERT(rmdir(path) == 0);
        FILE *blocker = fopen(path, "w"); ASSERT(blocker != NULL);
        ASSERT(fclose(blocker) == 0);
        memset(pub, 0xa5, sizeof pub);
        ASSERT_EQ(vcs_zcode_dht_online_key_probe(dir, pub, err, sizeof err),
                  VCS_DHT_IDENTITY_PROBE_ERROR);
        ASSERT(memcmp(pub, zero, sizeof pub) == 0);
        ASSERT(unlink(path) == 0);
        snprintf(path, sizeof path, "%s/zcode", dir); ASSERT(rmdir(path) == 0);
        ASSERT(rmdir(dir) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_delegation_identity_files(void)
{
    int failures = 0;
    TEST("zcode dht delegation: identity files are atomic and mode-bound") {
        char datadir[PATH_MAX];
        ASSERT(test_mkdtemp(datadir, sizeof datadir, "zcl_dht_identity") != NULL);
        uint8_t seed1[32], pub1[32], seed2[32], pub2[32];
        char err[192];
        struct vcs_zcode_dht_delegation loaded;
        char zcode_dir[512];
        snprintf(zcode_dir, sizeof(zcode_dir), "%s/zcode", datadir);
        ASSERT(!vcs_zcode_dht_delegation_load(
            datadir, &loaded, err, sizeof(err)));
        ASSERT(access(zcode_dir, F_OK) != 0);
        ASSERT(!vcs_zcode_dht_online_key_load(
            datadir, seed2, pub2, err, sizeof(err)));
        ASSERT(access(zcode_dir, F_OK) != 0);
        ASSERT(vcs_zcode_dht_online_key_load_or_create(
            datadir, seed1, pub1, err, sizeof(err)));
        ASSERT(vcs_zcode_dht_online_key_load_or_create(
            datadir, seed2, pub2, err, sizeof(err)));
        ASSERT(memcmp(seed1, seed2, 32) == 0);
        ASSERT(memcmp(pub1, pub2, 32) == 0);

        struct vcs_zcode_dht_delegation original;
        ASSERT(make_delegation(&original, 9, 1000, 2000, 0x22));
        ASSERT(vcs_zcode_dht_delegation_save(
            datadir, &original, err, sizeof(err)));
        ASSERT(vcs_zcode_dht_delegation_load(
            datadir, &loaded, err, sizeof(err)));
        ASSERT_EQ(loaded.doc.seq, 9);
        ASSERT(memcmp(loaded.doc.signature, original.doc.signature, 64) == 0);

        char online_path[512], delegation_path[512], dht_dir[512];
        snprintf(dht_dir, sizeof(dht_dir), "%s/zcode/dht", datadir);
        snprintf(online_path, sizeof(online_path), "%s/%s", dht_dir,
                 VCS_ZCODE_DHT_ONLINE_KEY_FILE);
        snprintf(delegation_path, sizeof(delegation_path), "%s/%s", dht_dir,
                 VCS_ZCODE_DHT_DELEGATION_FILE);
        struct stat st;
        ASSERT(stat(online_path, &st) == 0 && (st.st_mode & 0777) == 0600);
        ASSERT(stat(delegation_path, &st) == 0 &&
               (st.st_mode & 0777) == 0600);
        ASSERT(chmod(online_path, 0644) == 0);
        ASSERT(!vcs_zcode_dht_online_key_load_or_create(
            datadir, seed2, pub2, err, sizeof(err)));

        ASSERT(unlink(online_path) == 0);
        ASSERT(unlink(delegation_path) == 0);
        ASSERT(rmdir(dht_dir) == 0);
        ASSERT(rmdir(zcode_dir) == 0);
        ASSERT(rmdir(datadir) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* PQ fixtures use deterministic, test-only entropy. Never use this callback
 * for a production key. Its state and every secret key are wiped by the owner. */
struct pq_delegation_fixture {
    struct zcode_dht_delegation_pq d;
    uint8_t root_sk[96], delegate_sk[96];
    uint8_t wire[16386];
};

static bool pq_test_random(void *ctx, uint8_t *out, size_t len)
{
    uint8_t *counter = ctx;
    for (size_t i = 0; i < len; ++i) out[i] = ++*counter;
    return true;
}

static int test_pq_roundtrip(const struct pq_delegation_fixture *f)
{
    int failures = 0;
    TEST("zcode dht PQ delegation: authenticated roundtrip and authorization") {
        struct zcode_dht_delegation_pq parsed, bad;
        uint8_t again[16386], wrong[48];
        memset(wrong, 0xa7, sizeof wrong);
        ASSERT(zcode_dht_delegation_pq_verify(&parsed, f->wire, sizeof f->wire,
                                             f->d.root_pk, 1000));
        ASSERT(zcode_dht_delegation_pq_sign(again, sizeof again, &parsed, f->root_sk));
        ASSERT(memcmp(again, f->wire, sizeof again) == 0);
        ASSERT(zcode_dht_delegation_pq_verify(&parsed, f->wire, sizeof f->wire,
                                             f->d.root_pk, 2000));
        ASSERT(zcode_dht_delegation_pq_authorizes(&parsed, f->d.delegate_pk,
                    f->d.namespace_key, 1, 1000, 7));
        ASSERT(zcode_dht_delegation_pq_authorizes(&parsed, f->d.delegate_pk,
                    f->d.namespace_key, 3, 2000, 7));
        ASSERT(!zcode_dht_delegation_pq_authorizes(&parsed, wrong,
                    f->d.namespace_key, 1, 1000, 7));
        ASSERT(!zcode_dht_delegation_pq_authorizes(&parsed, f->d.delegate_pk,
                    wrong, 1, 1000, 7));
        static const uint32_t permissions[] = {0, 4, 8, UINT32_MAX};
        for (size_t i = 0; i < sizeof permissions / sizeof permissions[0]; ++i)
            ASSERT(!zcode_dht_delegation_pq_authorizes(&parsed, f->d.delegate_pk,
                        f->d.namespace_key, permissions[i], 1000, 7));
        static const uint64_t times[] = {999, 2001};
        for (size_t i = 0; i < sizeof times / sizeof times[0]; ++i)
            ASSERT(!zcode_dht_delegation_pq_authorizes(&parsed, f->d.delegate_pk,
                        f->d.namespace_key, 1, times[i], 7));
        ASSERT(!zcode_dht_delegation_pq_authorizes(&parsed, f->d.delegate_pk,
                    f->d.namespace_key, 1, 1000, 8));
        bad = parsed; bad.signature[0] ^= 1;
        ASSERT(!zcode_dht_delegation_pq_authorizes(&bad, f->d.delegate_pk,
                    f->d.namespace_key, 1, 1000, 7));
        bad = parsed; bad.revocation_epoch++;
        ASSERT(!zcode_dht_delegation_pq_authorizes(&bad, f->d.delegate_pk,
                    f->d.namespace_key, 1, 1000, 8));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_wire_failures(const struct pq_delegation_fixture *f)
{
    int failures = 0;
    TEST("zcode dht PQ delegation: tamper framing freshness and root pin") {
        struct zcode_dht_delegation_pq out, before;
        uint8_t wire[16387], wrong[48];
        memset(&before, 0xa5, sizeof before);
        memset(wrong, 0xc3, sizeof wrong);
        /* Every field, both framing bytes, and both ends of the signature. */
        static const size_t offsets[] = {0, 4, 5, 6, 54, 102, 134, 138,
                                        146, 154, 162, 16385};
        for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
            memcpy(wire, f->wire, sizeof f->wire); wire[offsets[i]] ^= 1;
            out = before;
            ASSERT(!zcode_dht_delegation_pq_verify(&out, wire, sizeof f->wire,
                                                  f->d.root_pk, 1500));
            ASSERT(memcmp(&out, &before, sizeof out) == 0);
        }
        memcpy(wire, f->wire, sizeof f->wire); wire[16386] = 0;
        static const size_t lengths[] = {0, 1, 161, 162, 16385, 16387};
        for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
            out = before;
            ASSERT(!zcode_dht_delegation_pq_verify(&out, wire, lengths[i],
                                                  f->d.root_pk, 1500));
            ASSERT(memcmp(&out, &before, sizeof out) == 0);
        }
        static const uint64_t times[] = {999, 2001};
        for (size_t i = 0; i < sizeof times / sizeof times[0]; ++i) {
            out = before;
            ASSERT(!zcode_dht_delegation_pq_verify(&out, f->wire, sizeof f->wire,
                                                  f->d.root_pk, times[i]));
            ASSERT(memcmp(&out, &before, sizeof out) == 0);
        }
        out = before;
        ASSERT(!zcode_dht_delegation_pq_verify(&out, f->wire, sizeof f->wire,
                                              wrong, 1500));
        ASSERT(memcmp(&out, &before, sizeof out) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* This deliberately bypasses the application signer: invalid field tests
 * must carry a valid cryptographic signature, rather than testing corruption. */
static bool pq_test_raw_sign(uint8_t wire[16386], const uint8_t sk[96],
                             const char *domain)
{
    size_t n = 0;
    return zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S, domain,
             wire, 162, sk, 96, wire + 162, 16224, &n) && n == 16224;
}

static int test_pq_signed_invalid(const struct pq_delegation_fixture *f)
{
    int failures = 0;
    TEST("zcode dht PQ delegation: valid signatures cannot bless invalid fields") {
        uint8_t wire[16386], output[16386], saved[16386];
        struct zcode_dht_delegation_pq out, before, bad;
        memset(&before, 0xa5, sizeof before);
        memset(saved, 0x96, sizeof saved);
        for (unsigned i = 0; i < 8; ++i) {
            memcpy(wire, f->wire, sizeof wire);
            switch (i) {
            case 0: memcpy(wire + 54, wire + 6, 48); break;
            case 1: memset(wire + 6, 0, 48); break;
            case 2: memset(wire + 54, 0, 48); break;
            case 3: memset(wire + 102, 0, 32); break;
            case 4: memset(wire + 134, 0, 4); break;
            case 5: wire[137] |= 0x80; break;
            case 6: memset(wire + 146, 0, 8); break;
            default: memcpy(wire + 138, wire + 146, 8); wire[138]++; break;
            }
            ASSERT(pq_test_raw_sign(wire, f->root_sk,
                                     ZCODE_DHT_DELEGATION_PQ_DOMAIN));
            ASSERT(zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                       ZCODE_DHT_DELEGATION_PQ_DOMAIN, wire, 162,
                       f->d.root_pk, 48, wire + 162, 16224));
            out = before;
            ASSERT(!zcode_dht_delegation_pq_verify(&out, wire, sizeof wire,
                                                  NULL, 1500));
            ASSERT(memcmp(&out, &before, sizeof out) == 0);
        }
        memcpy(wire, f->wire, sizeof wire);
        ASSERT(pq_test_raw_sign(wire, f->root_sk, "z23.dht.delegation.other"));
        out = before;
        ASSERT(!zcode_dht_delegation_pq_verify(&out, wire, sizeof wire,
                                              f->d.root_pk, 1500));
        ASSERT(memcmp(&out, &before, sizeof out) == 0);
        bad = f->d; bad.permissions = 0;
        memcpy(output, saved, sizeof output);
        ASSERT(!zcode_dht_delegation_pq_sign(output, sizeof output, &bad, f->root_sk));
        ASSERT(memcmp(output, saved, sizeof output) == 0);
        memcpy(output, saved, sizeof output);
        ASSERT(!zcode_dht_delegation_pq_sign(output, sizeof output - 1,
                                             &f->d, f->root_sk));
        ASSERT(memcmp(output, saved, sizeof output) == 0);
        memcpy(output, saved, sizeof output);
        ASSERT(!zcode_dht_delegation_pq_sign(output, sizeof output,
                                             &f->d, f->delegate_sk));
        ASSERT(memcmp(output, saved, sizeof output) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_aliases(const struct pq_delegation_fixture *f)
{
    int failures = 0;
    union { max_align_t alignment; uint8_t bytes[60000]; } arena, saved;
    TEST("zcode dht PQ delegation: overlapping outputs never alter inputs") {
        size_t dsize = sizeof f->d;
        const size_t sign_offsets[] = {20000 - 16386 + 1, 20000,
                                       20000 + dsize - 1};
        for (size_t i = 0; i < sizeof sign_offsets / sizeof sign_offsets[0]; ++i) {
            memset(arena.bytes, 0xa5, sizeof arena.bytes);
            memcpy(arena.bytes + 20000, &f->d, dsize);
            memcpy(saved.bytes, arena.bytes, sizeof arena.bytes);
            ASSERT(!zcode_dht_delegation_pq_sign(arena.bytes + sign_offsets[i],
                16386, (const struct zcode_dht_delegation_pq *)(arena.bytes + 20000),
                f->root_sk));
            ASSERT(memcmp(arena.bytes, saved.bytes, sizeof arena.bytes) == 0);
        }
        const size_t sk_offsets[] = {20000 - 16386 + 1, 20000, 20095};
        for (size_t i = 0; i < sizeof sk_offsets / sizeof sk_offsets[0]; ++i) {
            memset(arena.bytes, 0xa5, sizeof arena.bytes);
            memcpy(arena.bytes + 20000, f->root_sk, 96);
            memcpy(saved.bytes, arena.bytes, sizeof arena.bytes);
            ASSERT(!zcode_dht_delegation_pq_sign(arena.bytes + sk_offsets[i],
                16386, &f->d, arena.bytes + 20000));
            ASSERT(memcmp(arena.bytes, saved.bytes, sizeof arena.bytes) == 0);
        }
        size_t alignment = _Alignof(struct zcode_dht_delegation_pq);
        const size_t verify_offsets[] = {
            20000 - (dsize / alignment - 1) * alignment, 20000,
            (20000 + 16385) / alignment * alignment};
        for (size_t i = 0; i < sizeof verify_offsets / sizeof verify_offsets[0]; ++i) {
            memset(arena.bytes, 0xa5, sizeof arena.bytes);
            memcpy(arena.bytes + 20000, f->wire, sizeof f->wire);
            memcpy(saved.bytes, arena.bytes, sizeof arena.bytes);
            ASSERT(!zcode_dht_delegation_pq_verify(
                (struct zcode_dht_delegation_pq *)(arena.bytes + verify_offsets[i]),
                arena.bytes + 20000, sizeof f->wire, f->d.root_pk, 1500));
            ASSERT(memcmp(arena.bytes, saved.bytes, sizeof arena.bytes) == 0);
        }
        const size_t pin_offsets[] = {
            20000 - (dsize / alignment - 1) * alignment, 20000,
            (20000 + 47) / alignment * alignment};
        for (size_t i = 0; i < sizeof pin_offsets / sizeof pin_offsets[0]; ++i) {
            memset(arena.bytes, 0xa5, sizeof arena.bytes);
            memcpy(arena.bytes + 20000, f->d.root_pk, 48);
            memcpy(saved.bytes, arena.bytes, sizeof arena.bytes);
            ASSERT(!zcode_dht_delegation_pq_verify(
                (struct zcode_dht_delegation_pq *)(arena.bytes + pin_offsets[i]),
                f->wire, sizeof f->wire, arena.bytes + 20000, 1500));
            ASSERT(memcmp(arena.bytes, saved.bytes, sizeof arena.bytes) == 0);
        }
        PASS();
    } _test_next:;
    memory_cleanse(&arena, sizeof arena);
    memory_cleanse(&saved, sizeof saved);
    return failures;
}

static int test_pq_arguments(const struct pq_delegation_fixture *f)
{
    int failures = 0;
    union { max_align_t alignment; uint8_t bytes[17000]; } arena, saved;
    TEST("zcode dht PQ delegation: null and input alias contracts") {
        uint8_t out[16386], before[16386];
        struct zcode_dht_delegation_pq parsed, prior;
        memset(before, 0xa5, sizeof before); memcpy(out, before, sizeof out);
        memset(&prior, 0x96, sizeof prior); parsed = prior;
        ASSERT(!zcode_dht_delegation_pq_sign(NULL, sizeof out, &f->d, f->root_sk));
        ASSERT(!zcode_dht_delegation_pq_sign(out, sizeof out, NULL, f->root_sk));
        ASSERT(memcmp(out, before, sizeof out) == 0);
        ASSERT(!zcode_dht_delegation_pq_sign(out, sizeof out, &f->d, NULL));
        ASSERT(memcmp(out, before, sizeof out) == 0);
        ASSERT(!zcode_dht_delegation_pq_verify(NULL, f->wire, sizeof f->wire,
                                              f->d.root_pk, 1500));
        ASSERT(!zcode_dht_delegation_pq_verify(&parsed, NULL, sizeof f->wire,
                                              f->d.root_pk, 1500));
        ASSERT(memcmp(&parsed, &prior, sizeof parsed) == 0);
        ASSERT(zcode_dht_delegation_pq_verify(&parsed, f->wire, sizeof f->wire,
                                             NULL, 1500));
        ASSERT(zcode_dht_delegation_pq_verify(&parsed, f->wire, sizeof f->wire,
                                             f->wire + 6, 1500));
        size_t positions[] = {1, 96, 96 + sizeof f->d - 1};
        for (size_t i = 0; i < sizeof positions / sizeof positions[0]; ++i) {
            memset(arena.bytes, 0xa5, sizeof arena.bytes);
            memcpy(arena.bytes + 96, &f->d, sizeof f->d);
            memcpy(arena.bytes + positions[i], f->root_sk, 96);
            memcpy(saved.bytes, arena.bytes, sizeof arena.bytes);
            ASSERT(!zcode_dht_delegation_pq_sign(out, sizeof out,
                (const struct zcode_dht_delegation_pq *)(arena.bytes + 96),
                arena.bytes + positions[i]));
            ASSERT(memcmp(out, before, sizeof out) == 0);
            ASSERT(memcmp(arena.bytes, saved.bytes, sizeof arena.bytes) == 0);
        }
        PASS();
    } _test_next:;
    memory_cleanse(&arena, sizeof arena);
    memory_cleanse(&saved, sizeof saved);
    return failures;
}

static int test_pq_sign_failures(const struct pq_delegation_fixture *f)
{
    int failures = 0;
    uint8_t corrupt_sk[96];
    TEST("zcode dht PQ delegation: invalid signer inputs preserve all output") {
        struct zcode_dht_delegation_pq bad;
        uint8_t out[16386], before[16386];
        memset(before, 0xa5, sizeof before);
        for (unsigned i = 0; i < 8; ++i) {
            bad = f->d;
            switch (i) {
            case 0: memcpy(bad.delegate_pk, bad.root_pk, 48); break;
            case 1: memset(bad.root_pk, 0, 48); break;
            case 2: memset(bad.delegate_pk, 0, 48); break;
            case 3: memset(bad.namespace_key, 0, 32); break;
            case 4: bad.permissions = 0; break;
            case 5: bad.permissions |= UINT32_C(0x80000000); break;
            case 6: bad.expires_at = 0; break;
            default: bad.issued_at = bad.expires_at + 1; break;
            }
            memcpy(out, before, sizeof out);
            ASSERT(!zcode_dht_delegation_pq_sign(out, sizeof out, &bad, f->root_sk));
            ASSERT(memcmp(out, before, sizeof out) == 0);
        }
        memcpy(corrupt_sk, f->root_sk, sizeof corrupt_sk);
        corrupt_sk[0] ^= 1;
        memcpy(out, before, sizeof out);
        ASSERT(!zcode_dht_delegation_pq_sign(out, sizeof out, &f->d, corrupt_sk));
        ASSERT(memcmp(out, before, sizeof out) == 0);
        PASS();
    } _test_next:;
    memory_cleanse(corrupt_sk, sizeof corrupt_sk);
    return failures;
}

static int test_pq_instant_grant(const struct pq_delegation_fixture *f)
{
    int failures = 0;
    TEST("zcode dht PQ delegation: all permissions and inclusive single instant") {
        struct zcode_dht_delegation_pq d = f->d, parsed, before;
        uint8_t wire[16386];
        d.permissions = 7;
        d.issued_at = d.expires_at = 1500;
        ASSERT(zcode_dht_delegation_pq_sign(wire, sizeof wire, &d, f->root_sk));
        ASSERT(zcode_dht_delegation_pq_verify(&parsed, wire, sizeof wire,
                                             f->d.root_pk, 1500));
        ASSERT(zcode_dht_delegation_pq_authorizes(&parsed, d.delegate_pk,
                    d.namespace_key, 7, 1500, 7));
        ASSERT(zcode_dht_delegation_pq_authorizes(&parsed, d.delegate_pk,
                    d.namespace_key, 4, 1500, 7));
        d = parsed;
        memset(&before, 0xa5, sizeof before);
        static const uint64_t times[] = {1499, 1501};
        for (size_t i = 0; i < sizeof times / sizeof times[0]; ++i) {
            parsed = before;
            ASSERT(!zcode_dht_delegation_pq_verify(&parsed, wire, sizeof wire,
                                                  f->d.root_pk, times[i]));
            ASSERT(memcmp(&parsed, &before, sizeof parsed) == 0);
            ASSERT(!zcode_dht_delegation_pq_authorizes(&d, d.delegate_pk,
                        d.namespace_key, 7, times[i], 7));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_pq_delegation(void)
{
    int failures = 0;
    struct pq_delegation_fixture fixture = {0};
    uint8_t random_state = 0;
    TEST("zcode dht PQ delegation: real SHAKE192s fixture") {
        ASSERT_EQ(zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, pq_test_random,
                  &random_state, fixture.d.root_pk, 48, fixture.root_sk, 96),
                  ZCL_SLHDSA_OK);
        ASSERT_EQ(zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, pq_test_random,
                  &random_state, fixture.d.delegate_pk, 48, fixture.delegate_sk, 96),
                  ZCL_SLHDSA_OK);
        memset(fixture.d.namespace_key, 0x69, 32);
        fixture.d.permissions = 3;
        fixture.d.issued_at = 1000;
        fixture.d.expires_at = 2000;
        fixture.d.revocation_epoch = 7;
        ASSERT(zcode_dht_delegation_pq_sign(fixture.wire, sizeof fixture.wire,
                                             &fixture.d, fixture.root_sk));
        failures += test_pq_roundtrip(&fixture);
        failures += test_pq_wire_failures(&fixture);
        failures += test_pq_signed_invalid(&fixture);
        failures += test_pq_aliases(&fixture);
        failures += test_pq_arguments(&fixture);
        failures += test_pq_sign_failures(&fixture);
        failures += test_pq_instant_grant(&fixture);
        PASS();
    } _test_next:;
    memory_cleanse(&fixture, sizeof fixture);
    memory_cleanse(&random_state, sizeof random_state);
    return failures;
}
int test_zcode_dht_delegation(void)
{
    int failures = 0;
    failures += test_delegation_chain_golden();
    failures += test_pq_delegation();
    failures += test_delegation_roundtrip();
    failures += test_roster_node_id_and_beacon();
    failures += test_roster_cross_mode();
    failures += test_roster_validity_window();
    failures += test_unknown_mode_refused();
    failures += test_roster_cache_bound_to_body();
    failures += test_chain_cache_bound_to_body();
    failures += test_roster_refused_by_verify_paths();
    failures += test_delegation_windows_and_binding();
    failures += test_delegation_stable_node_id();
    failures += test_delegation_tamper();
    failures += test_delegation_identity_files();
    failures += test_delegation_identity_consent();
    printf("=== zcode_dht_delegation: %d failures ===\n", failures);
    return failures;
}
