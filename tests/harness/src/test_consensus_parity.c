/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_consensus_parity: golden assertion that z23's consensus
 * constants are exactly zclassicd's (docs/CONSENSUS_PARITY_DOCTRINE.md),
 * cross-referenced against src/chainparams.cpp and src/consensus/upgrades.cpp.
 * To change a value, change zclassicd first and ship it network-wide.
 *
 * Companion: ./build/bin/z23-lint check-consensus-parity (lint gate E13) bans the
 * mechanism class (versionbits / dynamic Equihash override); this test pins
 * the values. */

#include "test/test_core.h"
#include "chain/chainparams.h"
#include "base/serialize_le.h"
#include "base/hex.h"
#include "consensus/params.h"
#include "consensus/upgrades.h"
#include "core/uint256.h"
#include "domain/consensus/tx_structural.h"
#include "coins/utxo_commitment.h"   /* C8: pin the UTXO commitment byte-layout */
#include "crypto/sha3.h"
#include "primitives/block.h"
#include "core/serialize.h"
#include "storage/blocks_mmap_reader.h"
#include "storage/disk_block_io.h"
#include <sys/stat.h>
#include "validation/connect_block.h" /* ZIP-209 per-block shielded deltas */

/* The generated empirical oversize-grandfather table (see
 * docs/CONSENSUS_PARITY_DOCTRINE.md "Empirical oversize grandfather"),
 * included directly so the golden pins bind the artifact. consensus/consensus.h
 * is not included (MAX_BLOCK_SIGOPS collides with validation/main_constants.h
 * via test/test_core.h); the 102000 cap is pinned as a literal below. */
#include "../../../core/consensus/src/oversize_grandfather_table.inc"

#include <stdio.h>
#include <string.h>

/* ZIP-209 per-block shielded deltas (zclassicd ConnectBlock:
 * sproutValue += vpub_old - vpub_new; saplingValue += -valueBalance).
 * The last case is zclassicd's block 476977: one tx with valueBalance
 * -1.00000000 ZCL takes the Sapling chainValue from 0 to +1.00000000.
 * Its own function keeps test_consensus_parity under its complexity pin. */
static int check_turnstile_deltas(void)
{
    int failures = 0;
    struct js_description js[2];
    struct transaction tx[2];
    struct block blk;
    memset(js, 0, sizeof(js));
    memset(tx, 0, sizeof(tx));
    memset(&blk, 0, sizeof(blk));
    js[0].vpub_old = 100; js[0].vpub_new = 30;
    js[1].vpub_old = 5;   js[1].vpub_new = 50;
    tx[0].v_joinsplit = js; tx[0].num_joinsplit = 2;
    tx[0].value_balance = -7;
    tx[1].value_balance = 20;
    blk.vtx = tx; blk.num_vtx = 2;
    int64_t sprout = -1, sapling = -1;
    connect_block_shielded_values(&blk, &sprout, &sapling, NULL);
    bool ok = sprout == 25 && sapling == -13;
    printf("consensus-parity: %s... %s\n",
           "turnstile deltas: sprout += old - new, sapling -= valueBalance", ok ? "OK" : "FAIL");
    failures += !ok;

    memset(tx, 0, sizeof(tx));
    tx[0].value_balance = -100000000;
    blk.vtx = tx; blk.num_vtx = 1;
    connect_block_shielded_values(&blk, &sprout, &sapling, NULL);
    ok = sprout == 0 && sapling == 100000000;
    printf("consensus-parity: %s... %s\n",
           "turnstile oracle 476977: valueBalance -1 ZCL grows Sapling by 1 ZCL", ok ? "OK" : "FAIL");
    failures += !ok;

    connect_block_shielded_values(NULL, &sprout, &sapling, NULL);
    ok = sprout == 0 && sapling == 0;
    printf("consensus-parity: %s... %s\n", "turnstile deltas of no block are zero", ok ? "OK" : "FAIL");
    failures += !ok;
    return failures;
}

/* Shared pin macro: each check_* helper below keeps its own local `failures`
 * counter and returns it, so the printed lines, their order and the final
 * tally are identical to the original single-function form. */
#define CHECK(desc, cond)                                                 \
    do {                                                                  \
        printf("consensus-parity: %s... ", (desc));                       \
        if (cond) printf("OK\n");                                         \
        else { printf("FAIL\n"); failures++; }                            \
    } while (0)

/* Equihash pins: chain defaults, the per-epoch upgrade table, and the
 * height-keyed getters that resolve it. */
static int check_equihash_parameters(const struct chain_params *p)
{
    int failures = 0;

    /* ── Equihash defaults (zclassicd src/chainparams.cpp: N=200, K=9) ── */
    CHECK("nEquihashN == 200", p->nEquihashN == 200);
    CHECK("nEquihashK == 9",   p->nEquihashK == 9);

    /* ── Equihash per-epoch table (zclassicd consensus/upgrades.cpp).
     * Pre-Bubbles epochs use the chain default (200,9); Bubbles/DiffAdj/
     * Buttercup carry the consensus-active (192,7). The (0,0) sentinel
     * means "fall back to the chain default". ── */
    CHECK("EquihashUpgradeInfo[BASE_SPROUT]    == default(0,0)",
          EquihashUpgradeInfo[BASE_SPROUT].N == EQUIHASH_DEFAULT_PARAMS &&
          EquihashUpgradeInfo[BASE_SPROUT].K == EQUIHASH_DEFAULT_PARAMS);
    CHECK("EquihashUpgradeInfo[UPGRADE_OVERWINTER] == default(0,0)",
          EquihashUpgradeInfo[UPGRADE_OVERWINTER].N == EQUIHASH_DEFAULT_PARAMS &&
          EquihashUpgradeInfo[UPGRADE_OVERWINTER].K == EQUIHASH_DEFAULT_PARAMS);
    CHECK("EquihashUpgradeInfo[UPGRADE_SAPLING]    == default(0,0)",
          EquihashUpgradeInfo[UPGRADE_SAPLING].N == EQUIHASH_DEFAULT_PARAMS &&
          EquihashUpgradeInfo[UPGRADE_SAPLING].K == EQUIHASH_DEFAULT_PARAMS);
    CHECK("EquihashUpgradeInfo[UPGRADE_BUBBLES]   == (192,7)",
          EquihashUpgradeInfo[UPGRADE_BUBBLES].N == 192 &&
          EquihashUpgradeInfo[UPGRADE_BUBBLES].K == 7);
    CHECK("EquihashUpgradeInfo[UPGRADE_DIFFADJ]   == (192,7)",
          EquihashUpgradeInfo[UPGRADE_DIFFADJ].N == 192 &&
          EquihashUpgradeInfo[UPGRADE_DIFFADJ].K == 7);
    CHECK("EquihashUpgradeInfo[UPGRADE_BUTTERCUP] == (192,7)",
          EquihashUpgradeInfo[UPGRADE_BUTTERCUP].N == 192 &&
          EquihashUpgradeInfo[UPGRADE_BUTTERCUP].K == 7);

    /* ── Height-aware getters resolve the table by height: 200,9 before the
     * Bubbles fork (585318), 192,7 at and after. This is the single PoW
     * parameter switch zclassicd performs, and it is HEIGHT-keyed only. ── */
    CHECK("equihash_n(pre-Bubbles 585317) == 200",
          chain_params_equihash_n(p, 585317) == 200);
    CHECK("equihash_k(pre-Bubbles 585317) == 9",
          chain_params_equihash_k(p, 585317) == 9);
    CHECK("equihash_n(Bubbles 585318) == 192",
          chain_params_equihash_n(p, 585318) == 192);
    CHECK("equihash_k(Bubbles 585318) == 7",
          chain_params_equihash_k(p, 585318) == 7);
    CHECK("equihash_n(genesis 0) == 200", chain_params_equihash_n(p, 0) == 200);

    return failures;
}

/* Network-upgrade pins: flag-day activation heights and per-upgrade
 * protocol versions (kept together as one schedule). */
static int check_network_upgrade_schedule(const struct consensus_params *c)
{
    int failures = 0;

    /* ── Network-upgrade activation heights (zclassicd src/chainparams.cpp).
     * These are the agreed flag-day schedule; both nodes must use IDENTICAL
     * heights or they fork. ── */
    CHECK("BASE_SPROUT activation == ALWAYS_ACTIVE(0)",
          c->vUpgrades[BASE_SPROUT].nActivationHeight == NETWORK_UPGRADE_ALWAYS_ACTIVE);
    CHECK("UPGRADE_TESTDUMMY activation == NO_ACTIVATION(-1)",
          c->vUpgrades[UPGRADE_TESTDUMMY].nActivationHeight == NETWORK_UPGRADE_NO_ACTIVATION);
    CHECK("UPGRADE_OVERWINTER activation == 476969",
          c->vUpgrades[UPGRADE_OVERWINTER].nActivationHeight == 476969);
    CHECK("UPGRADE_SAPLING activation == 476969",
          c->vUpgrades[UPGRADE_SAPLING].nActivationHeight == 476969);
    CHECK("UPGRADE_BUBBLES activation == 585318",
          c->vUpgrades[UPGRADE_BUBBLES].nActivationHeight == 585318);
    CHECK("UPGRADE_DIFFADJ activation == 585322",
          c->vUpgrades[UPGRADE_DIFFADJ].nActivationHeight == 585322);
    CHECK("UPGRADE_BUTTERCUP activation == 707000",
          c->vUpgrades[UPGRADE_BUTTERCUP].nActivationHeight == 707000);

    /* ── Per-upgrade protocol versions (zclassicd src/chainparams.cpp). ── */
    CHECK("BASE_SPROUT protocol == 170002",
          c->vUpgrades[BASE_SPROUT].nProtocolVersion == 170002);
    CHECK("UPGRADE_OVERWINTER protocol == 170005",
          c->vUpgrades[UPGRADE_OVERWINTER].nProtocolVersion == 170005);
    CHECK("UPGRADE_SAPLING protocol == 170007",
          c->vUpgrades[UPGRADE_SAPLING].nProtocolVersion == 170007);
    CHECK("UPGRADE_BUBBLES protocol == 170009",
          c->vUpgrades[UPGRADE_BUBBLES].nProtocolVersion == 170009);
    CHECK("UPGRADE_DIFFADJ protocol == 170010",
          c->vUpgrades[UPGRADE_DIFFADJ].nProtocolVersion == 170010);
    CHECK("UPGRADE_BUTTERCUP protocol == 170011",
          c->vUpgrades[UPGRADE_BUTTERCUP].nProtocolVersion == 170011);

    return failures;
}

/* PoW retargeting constant pins. */
static int check_pow_retarget_constants(const struct consensus_params *c)
{
    int failures = 0;

    /* ── PoW retargeting constants (zclassicd src/chainparams.cpp). ── */
    CHECK("nPowAveragingWindow == 17", c->nPowAveragingWindow == 17);
    CHECK("nPowMaxAdjustDown == 32",   c->nPowMaxAdjustDown == 32);
    CHECK("nPowMaxAdjustUp == 16",     c->nPowMaxAdjustUp == 16);
    CHECK("nPreButtercupPowTargetSpacing == 150",
          c->nPreButtercupPowTargetSpacing == PRE_BUTTERCUP_POW_TARGET_SPACING);
    CHECK("nPostButtercupPowTargetSpacing == 75",
          c->nPostButtercupPowTargetSpacing == POST_BUTTERCUP_POW_TARGET_SPACING);

    return failures;
}

/* powLimit and genesis-hash golden pins. */
static int check_powlimit_and_genesis(const struct consensus_params *c)
{
    int failures = 0;

    /* ── powLimit + genesis hash (uint256 golden values). ── */
    struct uint256 expect_powlimit, expect_genesis;
    uint256_set_hex(&expect_powlimit,
        "0007ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    uint256_set_hex(&expect_genesis,
        "0007104ccda289427919efc39dc9e4d499804b7bebc22df55f8b834301260602");
    CHECK("powLimit == 0007ffff…ffff",
          uint256_eq(&c->powLimit, &expect_powlimit));
    CHECK("hashGenesisBlock == 0007104ccda2…",
          uint256_eq(&c->hashGenesisBlock, &expect_genesis));

    return failures;
}

/* Empirical oversize-grandfather pins: table bounds, ordering and lookups. */
static int check_oversize_grandfather_pins(void)
{
    int failures = 0;

    /* ── Empirical oversize grandfather (zclassicd live-behavior parity).
     * zclassicd caps post-Sapling tx size at 102000 (src/consensus/
     * consensus.h:27, main.cpp:1196-1200), but the canonical chain carries 413
     * post-Sapling txs above it (heights 478544..1968856). Nodes accept them
     * only because validated blocks are not re-checked, and enforce 102000 on
     * every new block. The pins below freeze that ruleset. ── */
    struct uint256 first, last;
    uint256_set_hex(&first,
        "e3eeb123a79945cc74e6107422b124dc130ddd4b61fe5c74087317c256c79700");
    uint256_set_hex(&last,
        "e28d84f48ac642252519ad7d1ca6009cc2eb0ad2c5aaf5d0761c9105518a1db9");

    CHECK("oversize grandfather: table count == 413",
          OVERSIZE_GRANDFATHER_COUNT == 413u);
    uint32_t max_sz = 0;
    bool sorted = true;
    for (size_t i = 0; i < OVERSIZE_GRANDFATHER_COUNT; i++) {
        if (g_oversize_grandfather[i].size > max_sz)
            max_sz = g_oversize_grandfather[i].size;
        if (i > 0 &&
            memcmp(g_oversize_grandfather[i - 1].txid,
                   g_oversize_grandfather[i].txid, 32) >= 0)
            sorted = false;
    }
    CHECK("oversize grandfather: max tx size == 1922197 (h=685036)",
          max_sz == 1922197u);
    CHECK("oversize grandfather: table strictly sorted (bsearch contract)",
          sorted);
    CHECK("oversize grandfather: first violation (e3eeb123 @478544, 125811) excused",
          domain_consensus_tx_oversize_grandfathered(&first, 125811));
    CHECK("oversize grandfather: last violation (e28d84f4 @1968856, 108629) excused",
          domain_consensus_tx_oversize_grandfathered(&last, 108629));
    CHECK("oversize grandfather: wrong size NOT excused (size-exact match)",
          !domain_consensus_tx_oversize_grandfathered(&first, 125810));

    return failures;
}

/* UTXO SHA3 commitment golden vectors: record encoding and streamed digest. */
static int check_utxo_sha3_golden_vectors(void)
{
    int failures = 0;

    /* ── Golden vector: canonical UTXO SHA3 commitment byte-layout ──────────
     * utxo_sha3_serialize_record() is the consensus encoder behind the UTXO
     * commitment. Its exact byte output and a streamed multi-record SHA3-256
     * digest are pinned to constants computed independently, so layout,
     * endianness or is_coinbase-normalization drift fails. Layout:
     * txid[32] || vout(LE32) || value(LE64) || slen(LE32) || script ||
     * height(LE32) || is_coinbase(1 byte, normalized to 0/1). */
    uint8_t a_txid[32];
    for (int i = 0; i < 32; i++) a_txid[i] = (uint8_t)i;
    static const uint8_t a_script[25] = {
        0x76,0xa9,0x14, 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,
        0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11, 0x88,0xac };
    /* serialize(a_txid, vout=7, value=12345678901, a_script, h=654321, cb=0) */
    static const uint8_t A_GOLDEN[78] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,
        0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,
        0x1c,0x1d,0x1e,0x1f,0x07,0x00,0x00,0x00,0x35,0x1c,0xdc,0xdf,0x02,0x00,
        0x00,0x00,0x19,0x00,0x00,0x00,0x76,0xa9,0x14,0x11,0x11,0x11,0x11,0x11,
        0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,
        0x11,0x88,0xac,0xf1,0xfb,0x09,0x00,0x00 };

    uint8_t rec[256];
    size_t rlen = 0;
    bool ok_a = utxo_sha3_serialize_record(rec, sizeof(rec), &rlen,
                    a_txid, 7u, (int64_t)12345678901LL,
                    a_script, (uint32_t)sizeof(a_script), 654321u, 0);
    CHECK("utxo sha3 record A: serializes to independent golden bytes",
          ok_a && rlen == sizeof(A_GOLDEN) &&
          memcmp(rec, A_GOLDEN, sizeof(A_GOLDEN)) == 0);

    /* Record B: coinbase, EMPTY script; is_coinbase passed as 2 MUST
     * normalize to the trailing byte 0x01 (not 0x02). */
    uint8_t b_txid[32];
    memset(b_txid, 0xCB, sizeof(b_txid));
    static const uint8_t B_GOLDEN[53] = {
        0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,
        0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,0xcb,
        0xcb,0xcb,0xcb,0xcb,0x00,0x00,0x00,0x00,0x40,0xbe,0x40,0x25,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x76,0xa4,0x2e,0x00,0x01 };
    size_t rlen_b = 0;
    bool ok_b = utxo_sha3_serialize_record(rec, sizeof(rec), &rlen_b,
                    b_txid, 0u, (int64_t)625000000LL,
                    NULL, 0u, 3056758u, 2);
    CHECK("utxo sha3 record B: empty script + is_coinbase 2 -> 0x01 golden",
          ok_b && rlen_b == sizeof(B_GOLDEN) &&
          memcmp(rec, B_GOLDEN, sizeof(B_GOLDEN)) == 0 &&
          B_GOLDEN[sizeof(B_GOLDEN) - 1] == 0x01);

    /* Streamed SHA3-256 over record A then B via the PRODUCTION sponge
     * writer; digest pinned to the independent Python computation. */
    static const uint8_t DIGEST_GOLDEN[32] = {
        0x94,0xf2,0x28,0x4f,0x24,0xd3,0x2f,0xfa,0x44,0x68,0x08,0x37,0xcc,0x1b,
        0xcf,0x97,0x07,0xba,0x39,0x66,0x30,0xcc,0xd2,0x75,0x00,0x82,0x4f,0x32,
        0x00,0xef,0x7a,0xe0 };
    struct sha3_256_ctx sctx;
    sha3_256_init(&sctx);
    utxo_commitment_sha3_write_record(&sctx, a_txid, 7u,
                    (int64_t)12345678901LL, a_script,
                    (uint32_t)sizeof(a_script), 654321u, 0);
    utxo_commitment_sha3_write_record(&sctx, b_txid, 0u,
                    (int64_t)625000000LL, NULL, 0u, 3056758u, 2);
    uint8_t digest[32];
    sha3_256_finalize(&sctx, digest);
    CHECK("utxo sha3 streamed digest(A||B) matches independent golden",
          memcmp(digest, DIGEST_GOLDEN, 32) == 0);

    return failures;
}

static int check_research_values(const struct chain_research_descriptor *d, const struct chain_params *main);
static int check_research_selection(const struct chain_research_descriptor *d, const struct chain_params *main, const struct base_chain_params *base);

/* Release-2 keeps its own chain, base, transport and signing identity. */
static int check_release2_identity(const struct chain_research_descriptor *r,
                                   const struct chain_research_descriptor *d)
{
    int failures = 0;
    static const char release_label[] = "Z23/Ironwood/private-testnet/2026-11-29/release-2";
    static const char branch_label[] = "Z23/Ironwood/private-branch/v1";
    static const char magic_label[] = "Z23/Ironwood/private-testnet/2026-11-29/release-2/transport/v1";
    uint8_t release_hash[32], branch_hash[32], magic_hash[32], expected_release[32];
    sha3_256((const unsigned char *)release_label, sizeof release_label - 1, release_hash);
    sha3_256((const unsigned char *)magic_label, sizeof magic_label - 1, magic_hash);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)branch_label, sizeof branch_label - 1);
    sha3_256_write(&ctx, release_hash, sizeof release_hash);
    sha3_256_finalize(&ctx, branch_hash);
    CHECK("release2 has explicit pinned identity", d->release &&
        !strcmp(d->release->release_sha3_hex, "cddca51a541c1b371d43649db4048c35601d6b711189dcafac189f5576f14e9c") &&
        !strcmp(d->release->catalog_sha3_hex, "bb447e1ae3827c976f4ff08a5b5ac7379fa486ce1bc13480f3e9db7e0dc733af") &&
        d->release->signing_branch_id == 0x3011b17au && d->release->requested_v6_height == 1);
    CHECK("release2 label derives the pinned identity", d->release &&
        zcl_hex_decode_lower(d->release->release_sha3_hex, expected_release, sizeof expected_release) &&
        !memcmp(release_hash, expected_release, sizeof release_hash));
    CHECK("release2 branch derives from release identity", zcl_read_u32_le(branch_hash) == 0x3011b17au);
    CHECK("release2 magic is distinct and derived", !memcmp(d->chain->pchMessageStart, magic_hash, 4) &&
        memcmp(d->chain->pchMessageStart, r->chain->pchMessageStart, 4));
    CHECK("release2 has pinned network, datadir and ports",
        !strcmp(d->chain->strNetworkID, "ironwood-rel2") &&
        !strcmp(d->base->strDataDir, "ironwood-release2") &&
        strcmp(d->base->strDataDir, r->base->strDataDir) &&
        d->base->nRPCPort == 28123 && d->chain->nDefaultPort == 28133);
    return failures;
}

static int check_release2_chain(const struct chain_research_descriptor *r,
                                const struct chain_research_descriptor *d)
{
    int failures = 0;
    CHECK("release2 uses the fixed genesis exactly", d->genesis_wire_len == 276 &&
        d->genesis_wire_len == r->genesis_wire_len &&
        !memcmp(d->genesis_wire, r->genesis_wire, d->genesis_wire_len) &&
        uint256_eq(&d->chain->consensus.hashGenesisBlock, &r->chain->consensus.hashGenesisBlock));
    CHECK("release2 shielded schedule starts at H0",
        d->chain->consensus.vUpgrades[UPGRADE_OVERWINTER].nActivationHeight == 0 &&
        d->chain->consensus.vUpgrades[UPGRADE_SAPLING].nActivationHeight == 0 &&
        r->chain->consensus.vUpgrades[UPGRADE_SAPLING].nActivationHeight != 0);
    CHECK("release2 keeps Equihash 48,5", chain_params_equihash_n(d->chain, 0) == 48 &&
        chain_params_equihash_k(d->chain, 0) == 5 && chain_params_equihash_n(d->chain, 144) == 48 &&
        chain_params_equihash_k(d->chain, 144) == 5);
    return failures;
}

static int check_release2_descriptor(void)
{
    int failures = 0;
    const struct chain_research_descriptor *r = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    const struct chain_research_descriptor *d = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    const struct chain_params *before = chain_params_get();
    const struct base_chain_params *base = BaseParams();
    CHECK("release2 lookup has no selection side effect", d && r &&
        chain_params_get() == before && BaseParams() == base);
    if (!d || !r || !d->chain || !d->base) return failures + 1;
    CHECK("release2 descriptor is separate from rehearsal",
        d != r && d->chain != r->chain && d->base != r->base);
    failures += check_release2_chain(r, d);
    failures += check_release2_identity(r, d);
    return failures;
}

static int check_research_profile(void)
{
    int failures = 0;
    const struct chain_params *main = chain_params_get();
    const struct base_chain_params *base = BaseParams();
    const struct chain_research_descriptor *d = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    CHECK("research lookup does not select", d && chain_params_get() == main && BaseParams() == base);
    CHECK("unknown research profile fails closed", !chain_research_profile_get((enum chain_research_profile)99) &&
          !chain_research_profile_select((enum chain_research_profile)99) && chain_params_get() == main && BaseParams() == base);
    if (!d) return failures + 1;
    failures += check_release2_descriptor();
    failures += check_research_values(d, main);
    failures += check_research_selection(d, main, base);
    return failures;
}

static int check_research_values(const struct chain_research_descriptor *d, const struct chain_params *main)
{
    int failures = 0;
    const uint8_t magic[] = {0xd4, 0x14, 0x83, 0xfa};
    struct uint256 expected;
    uint256_set_hex(&expected, "0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7");
    CHECK("research parameters isolated", d->genesis_wire_len == 276 &&
          !memcmp(d->chain->pchMessageStart, magic, sizeof magic) &&
          uint256_eq(&d->chain->consensus.hashGenesisBlock, &expected) &&
          d->chain->nEquihashN == 48 && d->chain->nEquihashK == 5 &&
          !d->chain->nSeeds && !d->chain->nFixedSeeds && !d->chain->nOnionSeeds &&
          !d->chain->checkpointData.nEntries && strcmp(d->base->strDataDir, "ironwood-research") == 0);
    for (size_t i = 0; i < B58_MAX_TYPES; i++)
        CHECK("research base58 prefix differs from main", d->chain->base58PrefixLengths[i] != main->base58PrefixLengths[i] ||
              memcmp(d->chain->base58Prefixes[i], main->base58Prefixes[i], main->base58PrefixLengths[i]));
    return failures;
}

/* Identical payload hashes under two different framings exercise repair's
 * choice of record as well as the normal read entry points. */
static bool profile_position_is_selected(const struct chain_research_descriptor *d,
                                        const struct disk_block_pos *wrong,
                                        const struct disk_block_pos *right, const char *dir)
{
    struct block_index bi;
    block_index_init(&bi);
    bi.hashBlock = d->chain->consensus.hashGenesisBlock;
    bi.phashBlock = &bi.hashBlock;
    block_index_disk_pos_store(&bi, wrong->nFile, wrong->nPos);
    block_index_status_fetch_or(&bi, BLOCK_HAVE_DATA);
    struct disk_block_pos found;
    return block_index_repair_pos_from_disk(&bi, dir, false) &&
        block_index_disk_pos_snapshot(&bi, &found, NULL) &&
        found.nFile == right->nFile && found.nPos == right->nPos;
}

static int check_profile_frame_reads(const struct chain_research_descriptor *d,
                                     const char *dir, const char *blocks,
                                     struct disk_block_pos wrong, struct disk_block_pos right)
{
    int failures = 0;
    struct block b;
    bool ok = read_block_from_disk_pread(&b, &right, dir);
    struct uint256 hash;
    if (ok) block_get_hash(&b, &hash);
    CHECK("selected profile frame reads its genesis", ok && uint256_eq(&hash, &d->chain->consensus.hashGenesisBlock));
    block_free(&b);
    CHECK("selected profile refuses foreign frame", !read_block_from_disk_pread(&b, &wrong, dir));
    block_free(&b);
    struct blocks_mmap *map = NULL;
    size_t len = 0;
    const uint8_t *bytes = bmr_open(blocks, &map) ?
        bmr_get_payload(map, right.nFile, right.nPos, &len) : NULL;
    CHECK("mapped profile genesis has exact bytes", bytes && len == d->genesis_wire_len &&
          !memcmp(bytes, d->genesis_wire, len));
    CHECK("mapped reader refuses foreign frame", map && !bmr_get_payload(map, wrong.nFile, wrong.nPos, &len));
    if (map) bmr_close(map);
    CHECK("position repair skips foreign same-hash copy", profile_position_is_selected(d, &wrong, &right, dir));
    return failures;
}

static int check_profile_disk_frames(const struct chain_research_descriptor *d,
                                     const struct chain_params *main)
{
    int failures = 0;
    char dir[256], blocks[320];
    test_make_tmpdir(dir, sizeof(dir), "profile", "frames");
    snprintf(blocks, sizeof(blocks), "%s/blocks", dir);
    struct byte_stream in;
    stream_init_from_data(&in, d->genesis_wire, d->genesis_wire_len);
    struct block b;
    block_init(&b);
    struct disk_block_pos wrong, right;
    disk_block_pos_init(&wrong);
    disk_block_pos_init(&right);
    bool ok = mkdir(blocks, 0700) == 0 && block_deserialize(&b, &in) &&
        write_block_to_disk(&b, &wrong, dir, main->pchMessageStart) &&
        write_block_to_disk(&b, &right, dir, d->chain->pchMessageStart);
    CHECK("stored both differently framed genesis records", ok);
    if (ok) failures += check_profile_frame_reads(d, dir, blocks, wrong, right);
    block_free(&b);
    stream_free(&in);
    disk_block_io_close_cache();
    if (test_rm_rf_recursive(dir)) failures++;
    return failures;
}

static int check_release2_reselection(const struct chain_research_descriptor *d)
{
    int failures = 0;
    const struct chain_research_descriptor *release = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    CHECK("release2 selects its own chain and base", release &&
          chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD_RELEASE2) &&
          chain_research_profile_current() == release && chain_params_get() == release->chain &&
          BaseParams() == release->base);
    CHECK("release2 selection restores rehearsal", chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD) &&
          chain_research_profile_current() == d && chain_params_get() == d->chain && BaseParams() == d->base);
    return failures;
}

static int check_research_selection(const struct chain_research_descriptor *d, const struct chain_params *main, const struct base_chain_params *base)
{
    int failures = 0;
    CHECK("research selects chain and base", chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD) &&
          chain_research_profile_current() == d && chain_params_get() == d->chain && BaseParams() == d->base);
    if (chain_research_profile_current() == d) failures += check_profile_disk_frames(d, main);
    failures += check_release2_reselection(d);
    CHECK("unknown selection preserves research", !chain_research_profile_select((enum chain_research_profile)99) &&
          chain_research_profile_current() == d && chain_params_get() == d->chain && BaseParams() == d->base);
    chain_params_select(CHAIN_MAIN);
    CHECK("legacy selection restores main", chain_research_profile_current() == NULL && chain_params_get() == main && BaseParams() == base);
    return failures;
}

int test_consensus_parity(void)
{
    int failures = 0;

    /* Pin to mainnet — the chain whose parity with zclassicd is load-bearing. */
    chain_params_select(CHAIN_MAIN);
    const struct chain_params *p = chain_params_get();
    const struct consensus_params *c = &p->consensus;

    failures += check_research_profile();
    failures += check_equihash_parameters(p);
    failures += check_network_upgrade_schedule(c);
    failures += check_pow_retarget_constants(c);
    failures += check_powlimit_and_genesis(c);
    failures += check_oversize_grandfather_pins();
    failures += check_utxo_sha3_golden_vectors();
    /* ── ZIP-209 per-block shielded deltas ── */
    failures += check_turnstile_deltas();

    if (failures)
        printf("=== consensus-parity: %d golden constant(s) drifted from "
               "zclassicd — see docs/CONSENSUS_PARITY_DOCTRINE.md ===\n", failures);
    return failures;
}

#undef CHECK
