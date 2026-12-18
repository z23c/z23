/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for block_index_loader service — flat file save/load,
 * SQLite cache save/load, round-trip integrity, and edge cases.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#include "test/test_core.h"
#include "services/block_index_loader.h"
#include "config/boot_blkidx_ladder.h"
#include "config/boot_blocktree_cleanup.h"
#include "config/boot_internal.h"
#include "config/boot.h"
#include "../../../engine/services/src/block_index_flat_internal.h"
#include "crypto/sha3.h"
#include "services/block_index_flat_anchor.h"
#include "services/island_anchor.h"
#include "services/block_index_cache_envelope.h"
#include "services/block_index_integrity.h"
#include "services/chain_tip.h"
#include "storage/sha3_sidecar_io.h"
#include "storage/disk_block_io.h"
#include "storage/block_index_projection.h"
#include "storage/event_log_payloads.h"
#include "storage/progress_store.h"
#include "storage/coins_kv.h"
#include "jobs/tip_finalize_stage.h"
#include "jobs/stage_repair.h"
#include "services/block_row_verify.h"
#include "util/blocker.h"
#include "validation/main_state.h"
#include "validation/chainstate.h"
#include "chain/checkpoints.h"
#include "primitives/block.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/chainparamsbase.h"
#include "chain/pow.h"
#include "util/safe_alloc.h"
#include "core/arith_uint256.h"
#include "core/serialize.h"
#include "models/block.h"
#include "util/blocker.h"
#include "util/boot_phase.h"
#include "platform/read_mapping.h"
#include "platform/time_compat.h"
#include "platform/private_directory.h"
#include "support/log_throttle.h"
#include <sqlite3.h>
#include <errno.h>
#include <dirent.h>
#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "util/util.h"
#if defined(__linux__)
#include <time.h>
#endif
#include "test/setup_result.h"
#include "android_block_index_memory_fixture.h"

#define BIL_CHECK(name, expr) do {          \
    printf("%s... ", (name));              \
    if ((expr)) printf("OK\n");            \
    else { printf("FAIL\n"); failures++; } \
} while (0)

/* A successful flat load leaves the process-lifetime arena scratch file
 * (<dir>/.block_index.arena — see bil_arena_file_map in
 * block_index_loader.c) behind in the fixture datadir; drop it so the
 * fixture rmdir()s keep succeeding. Harmless when no load mapped an
 * arena (the loader unlinks it on its failure paths). */
static void bil_test_unlink_arena(const char *dir)
{
    char p[512];
    if (snprintf(p, sizeof(p), "%s/.block_index.arena", dir) < (int)sizeof(p))
        unlink(p);
}

#if defined(__linux__)
extern size_t block_index_flat_age_arena_pages(struct main_state *, size_t)
    __attribute__((weak));
extern size_t block_index_flat_paced_reage(struct main_state *, int,
                                           int64_t, size_t)
    __attribute__((weak));

/* The paced wrapper flags an absent implementation with (size_t)-1, like
 * the aging wrapper: the reage fixture's checks must FAIL when the entry
 * point is missing, not silently pass as no-ops. */
static size_t bil_test_paced_reage(struct main_state *ms, int height,
                                   int64_t now_ms, size_t window)
{
    if (!block_index_flat_paced_reage)
        return (size_t)-1;
    return block_index_flat_paced_reage(ms, height, now_ms, window);
}

/* The aging wrapper flags an absent implementation with (size_t)-1
 * instead of 0: the aging fixtures' checks must FAIL when the entry point
 * is missing, not silently pass as no-ops. */
static size_t bil_test_age_arena_pages(struct main_state *ms, size_t window)
{
    if (!block_index_flat_age_arena_pages)
        return (size_t)-1;
    return block_index_flat_age_arena_pages(ms, window);
}
#endif

/* Build a minimal block_index chain of `n` blocks in main_state. */
static void build_synthetic_chain(struct main_state *ms, int n)
{
    struct uint256 hashes[2048];
    int limit = n < 2048 ? n : 2048;

    for (int h = 0; h < limit; h++) {
        memset(&hashes[h], 0, sizeof(hashes[h]));
        hashes[h].data[0] = (uint8_t)(h & 0xFF);
        hashes[h].data[1] = (uint8_t)((h >> 8) & 0xFF);
        hashes[h].data[2] = (uint8_t)((h >> 16) & 0xFF);
        hashes[h].data[3] = 0xAA;

        struct block_index *pi = chainstate_insert_block_index(
            (struct chainstate *)ms, &hashes[h]);
        if (!pi) continue;

        pi->nHeight = h;
        pi->nBits = 0x1f07ffff;
        pi->nTime = 1000000 + (uint32_t)h * 150;
        pi->nVersion = 4;
        pi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        pi->nTx = 1;
        pi->nFile = h / 1000;
        pi->nDataPos = (uint32_t)(h * 2048);

        if (h > 0) {
            struct block_index *prev = block_map_find(
                &ms->map_block_index, &hashes[h - 1]);
            if (prev) {
                pi->pprev = prev;
                struct arith_uint256 proof = GetBlockProof(pi);
                arith_uint256_add(&pi->nChainWork,
                                  &prev->nChainWork, &proof);
                pi->nChainTx = prev->nChainTx + pi->nTx;
            }
        } else {
            pi->nChainWork = GetBlockProof(pi);
            pi->nChainTx = 1;
        }
    }
}

static struct uint256 make_test_hash(int h)
{
    struct uint256 hash;
    memset(&hash, 0, sizeof(hash));
    hash.data[0] = (uint8_t)(h & 0xFF);
    hash.data[1] = (uint8_t)((h >> 8) & 0xFF);
    hash.data[2] = (uint8_t)((h >> 16) & 0xFF);
    hash.data[3] = 0xAA;
    return hash;
}

/* Create the node.db `blocks` table (the real schema columns the hydrate
 * loader reads + the NOT NULL companions) in an in-memory db. */
static bool bih_create_blocks_table(sqlite3 *db)
{
    return sqlite3_exec(db,
        "CREATE TABLE blocks("
        "hash BLOB PRIMARY KEY,height INTEGER NOT NULL,"
        "prev_hash BLOB NOT NULL,version INTEGER NOT NULL,"
        "merkle_root BLOB NOT NULL,time INTEGER NOT NULL,"
        "bits INTEGER NOT NULL,nonce BLOB NOT NULL,"
        "solution BLOB NOT NULL,chain_work BLOB NOT NULL,"
        "status INTEGER NOT NULL DEFAULT 0,"
        "file_num INTEGER,data_pos INTEGER,undo_pos INTEGER,"
        "num_tx INTEGER NOT NULL DEFAULT 0,"
        "sapling_root BLOB,sprout_root BLOB,"
        "sapling_value INTEGER DEFAULT 0,"
        "sprout_value INTEGER DEFAULT 0)",
        NULL, NULL, NULL) == SQLITE_OK;
}

/* Build a deterministic header at height h linked to `prev`, insert a
 * header-only `blocks` row (status=SCRIPTS but NO HAVE_DATA, chain_work=0 —
 * exactly what --importblockindex writes), and return its real PoW hash so the
 * stored `hash` column hash-binds. Returns false on any DB error. */
static bool bih_insert_row_with_solution(sqlite3 *db, int h,
                                         const struct uint256 *prev,
                                         struct uint256 *out_hash,
                                         unsigned int solution_size)
{
    struct block_header hdr;
    block_header_init(&hdr);
    hdr.nVersion = 4;
    hdr.hashPrevBlock = *prev;
    memset(hdr.hashMerkleRoot.data, 0, 32);
    hdr.hashMerkleRoot.data[0] = (uint8_t)(h & 0xFF);
    hdr.hashMerkleRoot.data[1] = (uint8_t)((h >> 8) & 0xFF);
    hdr.hashMerkleRoot.data[31] = 0x5A;
    memset(hdr.hashFinalSaplingRoot.data, 0, 32);
    hdr.hashFinalSaplingRoot.data[0] = (uint8_t)(h & 0xFF);
    hdr.hashFinalSaplingRoot.data[30] = 0x11;
    hdr.nTime = 1000000 + (uint32_t)h * 150;
    hdr.nBits = 0x1f07ffff;
    memset(hdr.nNonce.data, 0, 32);
    hdr.nNonce.data[0] = (uint8_t)(h & 0xFF);
    hdr.nNonce.data[1] = 0xC3;
    hdr.nSolutionSize = solution_size;
    for (unsigned int i = 0; i < solution_size; i++)
        hdr.nSolution[i] = (uint8_t)(i + (unsigned int)h);

    /* Mine (bump nTime) until the header hash meets the PoW target at nBits;
     * the hydrate loader verifies hash-bind + CheckProofOfWork on every row.
     * Cheap SHA256d search (no Equihash: these heights sit below the stride /
     * ROM-checkpoint gate). */
    {
        bool neg = false, of = false;
        struct arith_uint256 target;
        arith_uint256_set_compact(&target, hdr.nBits, &neg, &of);
        if (neg || of || arith_uint256_is_zero(&target))
            return false;
        bool mined = false;
        for (uint32_t tries = 0; tries < 2000000u; tries++) {
            hdr.nTime = 1231006505u + tries;
            block_header_get_hash(&hdr, out_hash);
            struct arith_uint256 ha;
            uint256_to_arith(&ha, out_hash);
            if (arith_uint256_compare(&ha, &target) <= 0) {
                mined = true;
                break;
            }
        }
        if (!mined)
            return false;
    }

    uint8_t zero32[32] = {0};
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT INTO blocks(hash,height,prev_hash,version,merkle_root,"
            "time,bits,nonce,solution,chain_work,status,file_num,data_pos,"
            "undo_pos,num_tx,sapling_root,sprout_root,sapling_value,"
            "sprout_value) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            -1, &s, NULL) != SQLITE_OK || !s)
        return false;
    sqlite3_bind_blob(s, 1, out_hash->data, 32, SQLITE_TRANSIENT);
    sqlite3_bind_int(s, 2, h);
    sqlite3_bind_blob(s, 3, hdr.hashPrevBlock.data, 32, SQLITE_TRANSIENT);
    sqlite3_bind_int(s, 4, hdr.nVersion);
    sqlite3_bind_blob(s, 5, hdr.hashMerkleRoot.data, 32, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 6, hdr.nTime);
    sqlite3_bind_int64(s, 7, hdr.nBits);
    sqlite3_bind_blob(s, 8, hdr.nNonce.data, 32, SQLITE_TRANSIENT);
    sqlite3_bind_blob(s, 9, hdr.nSolution, (int)solution_size, SQLITE_TRANSIENT);
    sqlite3_bind_blob(s, 10, zero32, 32, SQLITE_TRANSIENT);
    sqlite3_bind_int(s, 11, BLOCK_VALID_SCRIPTS);   /* no HAVE bits */
    sqlite3_bind_int(s, 12, 0);
    sqlite3_bind_int(s, 13, 0);
    sqlite3_bind_int(s, 14, 0);
    sqlite3_bind_int(s, 15, 1);
    sqlite3_bind_blob(s, 16, hdr.hashFinalSaplingRoot.data, 32, SQLITE_TRANSIENT);
    sqlite3_bind_blob(s, 17, zero32, 32, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 18, 0);
    sqlite3_bind_int64(s, 19, 0);
    bool ok = (sqlite3_step(s) == SQLITE_DONE);
    sqlite3_finalize(s);
    return ok;
}

static bool bih_insert_header_row(sqlite3 *db, int h,
                                  const struct uint256 *prev,
                                  struct uint256 *out_hash)
{
    return bih_insert_row_with_solution(db, h, prev, out_hash, 32);
}

/* 15a helpers: the union-boot fixture. The flat rung's rows carry body
 * knowledge the blocks table does not store; the hydrate must keep it. */

/* Seed the first `pre` rows as the earlier rung loaded them: admitted with
 * HAVE_DATA/HAVE_UNDO, SCRIPTS validity, and real file positions. */
static bool bil_union_seed_prior_rung(struct main_state *ms,
                                      const struct uint256 *hashes, int pre)
{
    for (int h = 0; h < pre; h++) {
        struct block_index *bi = chainstate_insert_block_index(
            (struct chainstate *)ms, &hashes[h]);
        if (!bi)
            return false;
        bi->nHeight = h;
        bi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA |
                      BLOCK_HAVE_UNDO;
        bi->nFile = 3;
        bi->nDataPos = (uint32_t)(h * 4096);
        bi->nUndoPos = (uint32_t)(h * 512);
    }
    return true;
}

/* Build the union-boot shape — header rows in `blocks`, the earlier rung's
 * admitted prefix in the map — then run the hydrate over both. `ms` arrives
 * with its map/chain already initialised; `ndb` arrives zeroed. */
static bool bil_union_boot_fixture(struct node_db *ndb, struct main_state *ms,
                                   struct uint256 *hashes, int n, int pre)
{
    if (!hashes)
        return false;
    if (sqlite3_open(":memory:", &ndb->db) != SQLITE_OK)
        return false;
    ndb->open = true;
    if (!bih_create_blocks_table(ndb->db))
        return false;
    struct uint256 zero;
    memset(&zero, 0, sizeof(zero));
    for (int h = 0; h < n; h++) {
        const struct uint256 *prev = (h == 0) ? &zero : &hashes[h - 1];
        if (!bih_insert_header_row(ndb->db, h, prev, &hashes[h]))
            return false;
    }
    if (!bil_union_seed_prior_rung(ms, hashes, pre))
        return false;
    return load_block_index_from_blocks_table(ndb, ms).ok;
}

/* The earlier rung's admission survives the re-touch bit for bit. */
static bool bil_union_prior_rung_kept(struct main_state *ms,
                                      const struct uint256 *hashes, int pre)
{
    struct block_index *prior = block_map_find(&ms->map_block_index,
                                               &hashes[pre - 1]);
    return prior &&
        (prior->nStatus & BLOCK_HAVE_DATA) &&
        (prior->nStatus & BLOCK_HAVE_UNDO) &&
        ((prior->nStatus & BLOCK_VALID_MASK) == BLOCK_VALID_SCRIPTS) &&
        prior->nFile == 3 &&
        prior->nDataPos == (uint32_t)((pre - 1) * 4096) &&
        prior->nUndoPos == (uint32_t)((pre - 1) * 512);
}

/* Table-sourced rows stay clamped to header-only. */
static bool bil_union_fresh_row_clamped(struct main_state *ms,
                                        const struct uint256 *hashes, int n)
{
    struct block_index *fresh = block_map_find(&ms->map_block_index,
                                               &hashes[n - 1]);
    return fresh &&
        !(fresh->nStatus & BLOCK_HAVE_DATA) &&
        !(fresh->nStatus & BLOCK_HAVE_UNDO) &&
        ((fresh->nStatus & BLOCK_VALID_MASK) <= BLOCK_VALID_TREE);
}

static int bil_flat_capacity_cases(void);

/* 15a case driver: build the fixture, run the hydrate, and check both
 * verdicts (earlier rung kept, fresh rows clamped). */
static int bil_union_boot_case(void)
{
    int failures = 0;
    const int N = 60;
    const int PRE = 30;   /* rows the flat rung already loaded */
    struct uint256 hashes[60];

    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    struct main_state ms;
    main_state_init(&ms);

    bool ok = bil_union_boot_fixture(&ndb, &ms, hashes, N, PRE) &&
              (ms.map_block_index.size == (size_t)N);

    BIL_CHECK("bil: union-boot hydrate keeps the earlier rung's body "
              "knowledge (HAVE bits, file positions, validity)",
              ok && bil_union_prior_rung_kept(&ms, hashes, PRE));
    BIL_CHECK("bil: union-boot hydrate still clamps table-sourced rows "
              "to header-only",
              ok && bil_union_fresh_row_clamped(&ms, hashes, N));

    main_state_free(&ms);
    if (ndb.db) sqlite3_close(ndb.db);
    failures += bil_flat_capacity_cases();
    return failures;
}

static int bil_genesis_cache_roundtrip(const char *dir, struct main_state *src,
                                     const struct uint256 *hash,
                                     const struct uint256 *child_hash,
                                     uint32_t bits)
{
    int failures = 0;
    struct block_index_flat_identity identity = {0};
    bool saved = save_block_index_flat_identity(dir, src, &identity).ok;
    struct main_state again;
    main_state_init(&again);
    bool reloaded = saved && load_block_index_flat(dir, &again).ok;
    struct block_index *g = block_map_find(&again.map_block_index, hash);
    struct block_index *child = block_map_find(&again.map_block_index, child_hash);
    BIL_CHECK("bil: corrected cache roundtrip preserves bits and parent",
        reloaded && g && child && child->pprev == g && g->nBits == bits);
    main_state_free(&again);
    return failures;
}

/* Reproduce a legacy cache that gave bodyless regtest genesis mainnet bits. */
static int bil_genesis_cache_case(int variant)
{
    int failures = 0;
    char dir[PATH_MAX];
    if (!test_mkdtemp(dir, sizeof(dir), "bil_genesis")) {
        BIL_CHECK("bil: genesis cache directory", false);
        return failures;
    }
    const struct chain_params *cp = chain_params_get();
    struct main_state src, dst;
    main_state_init(&src);
    main_state_init(&dst);
    struct uint256 hash = cp->consensus.hashGenesisBlock;
    if (variant == 1) memset(hash.data, 0xff, 32);
    struct block_index *g = chainstate_insert_block_index(
        (struct chainstate *)&src, &hash);
    struct uint256 ch = make_test_hash(1);
    struct block_index *child = chainstate_insert_block_index(
        (struct chainstate *)&src, &ch);
    bool ok = g && child;
    if (ok) {
        g->nHeight = variant == 2 ? 1 : 0;
        g->nBits = 0x1f07ffff;
        g->nTx = 1;
        child->nHeight = 1;
        child->nBits = 0x1f07ffff;
        child->nTx = 1;
        if (variant == 3) g->pprev = child;
        else child->pprev = g;
        struct block_index_flat_identity identity = {0};
        ok = save_block_index_flat_identity(dir, &src, &identity).ok;
    }
    BIL_CHECK("bil: legacy genesis cache saved", ok);
    if (ok) {
        BIL_CHECK("bil: legacy genesis cache loaded", load_block_index_flat(dir, &dst).ok);
        struct block_index *loaded = block_map_find(&dst.map_block_index, &hash);
        if (variant == 0) {
            struct arith_uint256 limit;
            uint256_to_arith(&limit, &cp->consensus.powLimit);
            struct block_index *linked = block_map_find(&dst.map_block_index, &ch);
            BIL_CHECK("bil: canonical genesis uses selected bits",
                loaded && loaded->nBits == arith_uint256_get_compact(&limit, false));
            BIL_CHECK("bil: H1 retains hash-only canonical parent",
                loaded && linked && linked->pprev == loaded);
            failures += bil_genesis_cache_roundtrip(dir, &dst, &hash, &ch,
                arith_uint256_get_compact(&limit, false));
        } else {
            BIL_CHECK("bil: foreign, high or parented genesis remains rejected", !loaded);
        }
    }
    main_state_free(&src);
    main_state_free(&dst);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int bil_research_bad(const struct chain_params *cp, struct block_index *g, const uint8_t *wire, const char *dir)
{
    int failures = 0;
    uint8_t bad[276]; memcpy(bad, wire, 276); bad[100] ^= 1;
    BIL_CHECK("bil: altered genesis rejected before publication",
              !block_index_store_genesis_body(g, cp, bad, 276, dir).ok && !g->nStatus);
    memcpy(bad, wire, 276); bad[276 - 10] ^= 1;
    BIL_CHECK("bil: altered genesis body rejected by merkle check",
              !block_index_store_genesis_body(g, cp, bad, 276, dir).ok && !g->nStatus);
    memcpy(bad, wire, 276); bad[104] ^= 1;
    struct byte_stream bad_stream; stream_init_from_data(&bad_stream, bad, 276);
    struct block bad_block; block_init(&bad_block);
    bool bad_parsed = block_deserialize(&bad_block, &bad_stream);
    struct chain_params bad_cp = *cp;
    if (bad_parsed) block_get_hash(&bad_block, &bad_cp.consensus.hashGenesisBlock);
    block_free(&bad_block);
    struct block_index bad_g = {0}; bad_g.phashBlock = &bad_cp.consensus.hashGenesisBlock;
    BIL_CHECK("bil: wrong nBits rejected even with matching hash",
              bad_parsed && !block_index_store_genesis_body(&bad_g, &bad_cp, bad, 276, dir).ok && !bad_g.nStatus);
    BIL_CHECK("bil: truncated genesis rejected before publication",
              !block_index_store_genesis_body(g, cp, wire, 276 - 1, dir).ok && !g->nStatus);
    BIL_CHECK("bil: genesis write failure leaves no data flag",
              !block_index_store_genesis_body(g, cp, wire, 276, "/nonexistent/genesis").ok && !g->nStatus);
    return failures;
}

static int bil_research_persist(const struct chain_params *cp, struct block_index *g, const uint8_t *wire, const char *dir)
{
    int failures = 0;
    uint8_t bad[276]; memcpy(bad, wire, 276); bad[104] ^= 1;
    bool ok = block_index_store_genesis_body(g, cp, wire, 276, dir).ok;
    BIL_CHECK("bil: real genesis is persisted", ok && (g->nStatus & BLOCK_HAVE_DATA));
    if (ok) {
        struct block b; block_init(&b);
        BIL_CHECK("bil: real genesis reads back", read_block_from_disk_index(&b, g, dir));
        struct uint256 hash; block_get_hash(&b, &hash);
        BIL_CHECK("bil: persisted genesis retains identity", uint256_eq(&hash, g->phashBlock));
        block_free(&b);
    }
    BIL_CHECK("bil: existing genesis bytes are verified",
              block_index_ensure_genesis_body(g, cp, wire, 276, dir).ok);
    BIL_CHECK("bil: mismatched expected bytes fail closed",
              !block_index_ensure_genesis_body(g, cp, bad, 276, dir).ok && !(g->nStatus & BLOCK_HAVE_DATA));
    int saved_file = g->nFile; unsigned saved_pos = g->nDataPos;
    block_index_status_clear_bits(g, BLOCK_HAVE_DATA);
    BIL_CHECK("bil: header-only genesis body restored without another append",
              block_index_ensure_genesis_body(g, cp, wire, 276, dir).ok &&
              (g->nStatus & BLOCK_HAVE_DATA) && g->nFile == saved_file && g->nDataPos == saved_pos);
    block_index_disk_pos_store(g, 999999, 8);
    BIL_CHECK("bil: stale HAVE_DATA repaired from missing file",
              block_index_ensure_genesis_body(g, cp, wire, 276, dir).ok &&
              (g->nStatus & BLOCK_HAVE_DATA));
    return failures;
}

static int bil_research_boot(const struct chain_params *cp, const uint8_t *wire)
{
    int failures = 0;
    char boot_dir[256];
    if (test_mkdtemp(boot_dir, sizeof boot_dir, "bil_genesis_boot")) {
        struct main_state first, restart;
        main_state_init(&first); main_state_init(&restart);
        bool loaded = load_block_index_with_genesis(&first, cp, NULL, false,
                                                    wire, 276, boot_dir).ok;
        struct block_index *p = block_map_find(&first.map_block_index, &cp->consensus.hashGenesisBlock);
        BIL_CHECK("bil: normal loader persists before genesis tip", loaded && p && (p->nStatus & BLOCK_HAVE_DATA));
        if (loaded && p) {
            save_block_index_flat(boot_dir, &first);
            bool restored = load_block_index_flat(boot_dir, &restart).ok;
            struct block_index *r = block_map_find(&restart.map_block_index, &cp->consensus.hashGenesisBlock);
            struct block b; block_init(&b);
            bool read = restored && r && read_block_from_disk_index(&b, r, boot_dir);
            struct uint256 got; if (read) block_get_hash(&b, &got);
            BIL_CHECK("bil: genesis survives index reload", read && uint256_eq(&got, &cp->consensus.hashGenesisBlock));
            block_free(&b);
            uint8_t bad[276]; memcpy(bad, wire, sizeof bad); bad[104] ^= 1;
            struct zcl_result refused = load_block_index_with_genesis(
                &restart, cp, NULL, false, bad, sizeof bad, boot_dir);
            BIL_CHECK("bil: conflicting genesis refuses before header promotion",
                      restored && !refused.ok && !restart.pindex_best_header);
        }
        main_state_free(&first); main_state_free(&restart);
    } else BIL_CHECK("bil: genesis boot directory", false);
    return failures;
}

static int bil_research_frames(const struct chain_research_descriptor *profile, struct main_state *first, const char *dir)
{
    int failures = 0;
    struct block_index *pg = block_map_find(&first->map_block_index,
                                           &profile->chain->consensus.hashGenesisBlock);
    struct block block; block_init(&block);
    chain_params_select(CHAIN_REGTEST);
    BIL_CHECK("bil: ordinary mode rejects research frame magic",
              pg && !read_block_from_disk_index(&block, pg, dir));
    block_free(&block);
    BIL_CHECK("bil: research profile selected again",
              chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    struct disk_block_pos pos; disk_block_pos_init(&pos);
    bool got_pos = pg && block_index_disk_pos_snapshot(pg, &pos, NULL);
    char path[512];
    if (got_pos) get_block_pos_filename(path, sizeof path, dir, &pos, "blk");
    int fd = got_pos ? open(path, O_RDWR) : -1;
    static const uint8_t main_magic[4] = {0x24, 0xe9, 0x27, 0x64};
    bool patched = fd >= 0 && pos.nPos >= 8 &&
        pwrite(fd, main_magic, sizeof main_magic, pos.nPos - 8) == sizeof main_magic;
    block_init(&block);
    BIL_CHECK("bil: research mode rejects ordinary frame magic",
              patched && !read_block_from_disk_index(&block, pg, dir));
    block_free(&block);
    bool repaired = fd >= 0 && pwrite(fd, profile->chain->pchMessageStart, 4,
                                      pos.nPos - 8) == 4;
    if (fd >= 0) close(fd);
    block_init(&block);
    BIL_CHECK("bil: research mode accepts its frame magic",
              repaired && read_block_from_disk_index(&block, pg, dir));
    block_free(&block);

    return failures;
}

static int bil_research_sql(const struct chain_research_descriptor *profile, struct main_state *first, struct block_index *pg, const struct uint256 *child_hash)
{
    int failures = 0;
    struct node_db ndb = {0};
    if (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK) {
        ndb.open = true;
        const char *schema = "CREATE TABLE block_index_cache (hash BLOB PRIMARY KEY,prev_hash BLOB,"
            "height INTEGER,n_bits INTEGER,n_time INTEGER,n_version INTEGER,n_status INTEGER,"
            "n_file INTEGER,n_data_pos INTEGER,n_undo_pos INTEGER,n_tx INTEGER,"
            "chain_work BLOB,n_cached_branch_id INTEGER,n_chain_tx INTEGER)";
        bool schema_ok = sqlite3_exec(ndb.db, schema, NULL, NULL, NULL) == SQLITE_OK;
        for (unsigned i = 2; i < 1000; i++) {
            struct uint256 h = {0}; h.data[0] = (uint8_t)i; h.data[1] = (uint8_t)(i >> 8);
            struct block_index *entry = chainstate_insert_block_index((struct chainstate *)first, &h);
            if (!entry) { schema_ok = false; break; }
            entry->nHeight = (int)i; entry->nBits = pg->nBits;
            entry->nStatus = BLOCK_VALID_SCRIPTS; entry->nTx = 1;
        }
        if (schema_ok) save_block_index_recent(&ndb, first);
        struct main_state sql; main_state_init(&sql);
        bool sql_ok = schema_ok && load_block_index_sqlite(&ndb, &sql).ok;
        struct block_index *sg = block_map_find(&sql.map_block_index,
                                          &profile->chain->consensus.hashGenesisBlock);
        struct block_index *sc = block_map_find(&sql.map_block_index, child_hash);
        BIL_CHECK("bil: research SQLite cache withholds genesis and distrusts mainnet ROM",
                  sql_ok && sg && !(sg->nStatus & BLOCK_HAVE_DATA) && sc &&
                  (sc->nStatus & BLOCK_REVALIDATE_PENDING));
        main_state_free(&sql); sqlite3_close(ndb.db);
    } else BIL_CHECK("bil: research SQLite opens", false);

    return failures;
}

static bool bil_other_body_unverified(struct main_state *restored,
    const struct block_index *pg, const struct uint256 *other_hash, const char *dir)
{
    struct block_index *other = block_map_find(&restored->map_block_index, other_hash);
    struct disk_block_pos pos = { .nFile = pg->nFile, .nPos = pg->nDataPos };
    struct block body; block_init(&body);
    struct uint256 hash;
    bool foreign = read_block_from_disk(&body, &pos, dir);
    if (foreign) {
        block_get_hash(&body, &hash);
        foreign = !uint256_eq(&hash, other_hash);
    }
    block_free(&body);
    return foreign && other && !(other->nStatus & (BLOCK_HAVE_DATA | BLOCK_VALID_MASK));
}

static int bil_research_corrupt_restore(const struct chain_research_descriptor *profile,
    struct main_state *restored, struct block_index *pg, struct block_index *r,
    const struct uint256 *other_hash, const char *dir)
{
    int failures = 0;
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    bool positioned = pg && block_index_disk_pos_snapshot(pg, &pos, NULL);
    char path[512];
    if (positioned) get_block_pos_filename(path, sizeof path, dir, &pos, "blk");
    int fd = positioned ? open(path, O_RDWR) : -1;
    uint8_t altered = profile->genesis_wire[profile->genesis_wire_len - 1] ^ 1;
    bool corrupted = fd >= 0 && pwrite(fd, &altered, 1,
        pos.nPos + profile->genesis_wire_len - 1) == 1;
    if (fd >= 0) close(fd);
    BIL_CHECK("bil: research cache restores verified genesis data",
              corrupted && r && block_index_ensure_genesis_body(r, profile->chain, profile->genesis_wire,
                                                  profile->genesis_wire_len, dir).ok &&
              (r->nStatus & BLOCK_HAVE_DATA) &&
              (r->nStatus & BLOCK_VALID_MASK) == BLOCK_VALID_SCRIPTS);
    struct block body; block_init(&body);
    struct byte_stream serialized; stream_init(&serialized, profile->genesis_wire_len);
    bool same = r && read_block_from_disk_index(&body, r, dir) &&
        block_serialize(&body, &serialized) &&
        serialized.size == profile->genesis_wire_len &&
        !memcmp(serialized.data, profile->genesis_wire, serialized.size);
    BIL_CHECK("bil: stale genesis is replaced by exact compiled bytes", same);
    BIL_CHECK("bil: genesis repair does not validate another row's foreign body",
              bil_other_body_unverified(restored, pg, other_hash, dir));
    stream_free(&serialized); block_free(&body);
    return failures;
}

static int bil_research_restore(const struct chain_research_descriptor *profile, struct main_state *first, struct main_state *restored, const char *dir, bool loaded)
{
    int failures = 0;
    struct uint256 child_hash = {0}; child_hash.data[0] = 1;
    struct block_index *pg = block_map_find(&first->map_block_index,
                                           &profile->chain->consensus.hashGenesisBlock);
    struct block_index *child = chainstate_insert_block_index((struct chainstate *)first, &child_hash);
    if (child && pg) {
        child->nHeight = 1; child->pprev = pg; child->nBits = pg->nBits;
        child->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_FAILED_VALID;
        child->nTx = 1; child->nChainTx = 2;
    }
    struct uint256 other_hash = {0}; other_hash.data[0] = 2;
    struct block_index *other = chainstate_insert_block_index((struct chainstate *)first, &other_hash);
    if (other && pg) {
        other->nHeight = 2; other->pprev = child; other->nBits = pg->nBits;
        other->nFile = pg->nFile; other->nDataPos = pg->nDataPos;
    }
    if (loaded) save_block_index_flat(dir, first);
    bool reloaded = loaded && load_block_index_flat(dir, restored).ok;
    struct block_index *r = block_map_find(&restored->map_block_index,
                                           &profile->chain->consensus.hashGenesisBlock);
    BIL_CHECK("bil: research cache withholds genesis data until verified",
              reloaded && r && !(r->nStatus & BLOCK_HAVE_DATA));
    struct block_index *rc = block_map_find(&restored->map_block_index, &child_hash);
    BIL_CHECK("bil: research cache does not trust mainnet ROM boundary",
              child && rc && (rc->nStatus & BLOCK_REVALIDATE_PENDING));
    if (pg && other) failures += bil_research_corrupt_restore(profile, restored, pg, r, &other_hash, dir);
    else BIL_CHECK("bil: research corruption fixture", false);
    failures += bil_research_sql(profile, first, pg, &child_hash);
    return failures;
}


static int bil_research_profile(void)
{
    int failures = 0;
    const struct chain_research_descriptor *profile = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    if (profile && chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD)) {
        char profile_dir[256];
        if (test_mkdtemp(profile_dir, sizeof profile_dir, "bil_profile_restore")) {
            struct main_state first, restored; main_state_init(&first); main_state_init(&restored);
            bool loaded = load_block_index_with_genesis(&first, profile->chain, NULL, false,
                            profile->genesis_wire, profile->genesis_wire_len, profile_dir).ok;
            if (loaded) failures += bil_research_frames(profile, &first, profile_dir);
            failures += bil_research_restore(profile, &first, &restored, profile_dir, loaded);
            main_state_free(&first); main_state_free(&restored);
        } else BIL_CHECK("bil: profile restore directory", false);
        chain_params_select(CHAIN_REGTEST);
    } else BIL_CHECK("bil: research profile select", false);
    return failures;
}

struct bil_file_record {
    char path[512];
    off_t size;
    uint8_t digest[32];
};
struct bil_file_snapshot { struct bil_file_record records[64]; size_t count; };

static bool bil_snapshot_file(const char *path, const char *relative,
                              struct bil_file_snapshot *snapshot)
{
    if (snapshot->count == 64 || strlen(relative) >= sizeof(snapshot->records[0].path))
        return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    struct bil_file_record *r = &snapshot->records[snapshot->count];
    memset(r, 0, sizeof(*r));
    strcpy(r->path, relative);
    struct sha3_256_ctx hash; sha3_256_init(&hash);
    unsigned char buf[4096]; size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) != 0) {
        sha3_256_write(&hash, buf, n);
        r->size += (off_t)n;
    }
    bool ok = !ferror(f);
    if (fclose(f) != 0) ok = false;
    if (!ok) return false;
    sha3_256_finalize(&hash, r->digest);
    snapshot->count++;
    return true;
}

static bool bil_snapshot_dot(const char *name)
{
    return !strcmp(name, ".") || !strcmp(name, "..");
}

static bool bil_snapshot_walk(const char *root, const char *relative,
                              struct bil_file_snapshot *snapshot)
{
    char dirpath[1024];
    if (snprintf(dirpath, sizeof dirpath, "%s/%s", root, relative) >= (int)sizeof dirpath)
        return false;
    DIR *dir = opendir(dirpath);
    if (!dir) return false;
    bool ok = true;
    struct dirent *entry;
    while (ok && (entry = readdir(dir)) != NULL) {
        if (bil_snapshot_dot(entry->d_name)) continue;
        char child[512], path[1024];
        int n = snprintf(child, sizeof child, "%s%s%s", relative,
                         *relative ? "/" : "", entry->d_name);
        int p = snprintf(path, sizeof path, "%s/%s", root, child);
        struct stat st;
        if (n < 0 || (size_t)n >= sizeof child || p < 0 || (size_t)p >= sizeof path ||
            lstat(path, &st) != 0) { ok = false; break; }
        if (S_ISDIR(st.st_mode)) ok = bil_snapshot_walk(root, child, snapshot);
        else if (S_ISREG(st.st_mode)) ok = bil_snapshot_file(path, child, snapshot);
        else ok = false;
    }
    if (closedir(dir) != 0) ok = false;
    return ok;
}

static int bil_snapshot_compare(const void *a, const void *b)
{
    return strcmp(((const struct bil_file_record *)a)->path,
                  ((const struct bil_file_record *)b)->path);
}

static bool bil_snapshot_take(const char *dir, struct bil_file_snapshot *snapshot)
{
    memset(snapshot, 0, sizeof *snapshot);
    if (!bil_snapshot_walk(dir, "", snapshot)) return false;
    qsort(snapshot->records, snapshot->count, sizeof snapshot->records[0], bil_snapshot_compare);
    return true;
}

static bool bil_snapshot_equal(const struct bil_file_snapshot *a, const struct bil_file_snapshot *b)
{
    if (a->count != b->count) return false;
    for (size_t i = 0; i < a->count; i++)
        if (strcmp(a->records[i].path, b->records[i].path) ||
            a->records[i].size != b->records[i].size ||
            memcmp(a->records[i].digest, b->records[i].digest, 32)) return false;
    return true;
}

static bool bil_ladder_refuses_unchanged(const char *dir, struct main_state *state,
                                         const struct chain_params *params)
{
    struct bil_file_snapshot before, after;
    struct app_context ctx = {0}; ctx.datadir = dir;
    struct node_db db = {0};
    struct boot_blkidx_load_ctx load = {
        .ctx = &ctx, .st = state, .ndb = &db, .params = params
    };
    if (!SetDataDir(dir) || !bil_snapshot_take(dir, &before) || !before.count) return false;
    boot_blkidx_run_ladder(&load);
    bool unchanged = bil_snapshot_take(dir, &after) && bil_snapshot_equal(&before, &after);
    ClearDataDirCache();
    return load.genesis_failed && unchanged;
}

static bool bil_seed_cleanup_scratch(const char *dir, const char *name)
{
    char path[512], file[560];
    if (snprintf(path, sizeof path, "%s/%s", dir, name) >= (int)sizeof path ||
        snprintf(file, sizeof file, "%s/file", path) >= (int)sizeof file ||
        mkdir(path, 0700) != 0) return false;
    FILE *f = fopen(file, "wb");
    if (!f) return false;
    bool ok = fputs("preserve", f) >= 0;
    if (fclose(f) != 0) ok = false;
    return ok;
}

static bool bil_foreign_cleanup_refusal(const char *dir, struct main_state *state,
                                        const struct chain_params *params)
{
    struct bil_file_snapshot before, after;
    char blocktree[512];
    if (!bil_seed_cleanup_scratch(dir, "chainstate_import_tmp") ||
        !bil_seed_cleanup_scratch(dir, ".legacy_ldb_snap") ||
        !bil_snapshot_take(dir, &before)) return false;
    struct boot_blocktree_cleanup_result cleanup =
        boot_blocktree_cleanup_prepare(dir, blocktree, sizeof blocktree);
    return cleanup.blocktree_path_ready &&
        bil_ladder_refuses_unchanged(dir, state, params) &&
        bil_snapshot_take(dir, &after) && bil_snapshot_equal(&before, &after);
}

static int bil_foreign_flat_refusal(const struct chain_research_descriptor *profile)
{
    int failures = 0;
    char dir[256];
    if (!test_mkdtemp(dir, sizeof dir, "bil_foreign_flat")) return 1;
    struct main_state src, dst; main_state_init(&src); main_state_init(&dst);
    struct uint256 hash = {0}; hash.data[0] = 42;
    struct block_index *foreign = chainstate_insert_block_index((struct chainstate *)&src, &hash);
    if (foreign) {
        foreign->nHeight = 0; foreign->nBits = block_index_genesis_bits(profile->chain);
    }
    struct block_index_flat_identity identity = {0};
    bool saved = foreign && save_block_index_flat_identity(dir, &src, &identity).ok;
    bool refused = saved && bil_foreign_cleanup_refusal(dir, &dst, profile->chain);
    BIL_CHECK("bil: foreign flat genesis refuses without changing any file",
              refused && block_map_find(&dst.map_block_index, &hash));
    main_state_free(&dst); main_state_free(&src);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int bil_hydrate_genesis_gate(const struct chain_research_descriptor *profile)
{
    int failures = 0;
    struct main_state state; main_state_init(&state);
    struct boot_blkidx_load_ctx load = { .st = &state, .params = profile->chain };
    BIL_CHECK("bil: blocks hydration is held before research genesis verification",
              !boot_test_blocks_hydrate_applicable(&load));
    struct block_index *g = chainstate_insert_block_index((struct chainstate *)&state,
        &profile->chain->consensus.hashGenesisBlock);
    if (g) g->nStatus = BLOCK_HAVE_DATA;
    BIL_CHECK("bil: verified research genesis allows blocks hydration",
              g && boot_test_blocks_hydrate_applicable(&load));
    main_state_free(&state);
    return failures;
}

static int bil_conflicting_body_refusal(const struct chain_research_descriptor *profile)
{
    int failures = 0;
    char dir[256], path[512];
    if (!test_mkdtemp(dir, sizeof dir, "bil_conflict_ladder")) return 1;
    struct main_state state; main_state_init(&state);
    bool loaded = load_block_index_with_genesis(&state, profile->chain, NULL, false,
        profile->genesis_wire, profile->genesis_wire_len, dir).ok;
    struct block_index *genesis = block_map_find(&state.map_block_index,
                                                 &profile->chain->consensus.hashGenesisBlock);
    struct disk_block_pos pos; disk_block_pos_init(&pos);
    bool positioned = genesis && block_index_disk_pos_snapshot(genesis, &pos, NULL);
    if (positioned) get_block_pos_filename(path, sizeof path, dir, &pos, "blk");
    int fd = positioned ? open(path, O_RDWR) : -1;
    uint8_t altered = profile->genesis_wire[profile->genesis_wire_len - 1] ^ 1;
    bool patched = fd >= 0 && pwrite(fd, &altered, 1,
                                     pos.nPos + profile->genesis_wire_len - 1) == 1;
    if (fd >= 0 && close(fd) != 0) patched = false;
    BIL_CHECK("bil: conflicting indexed genesis refuses without changing any file",
              loaded && patched && bil_ladder_refuses_unchanged(dir, &state, profile->chain));
    main_state_free(&state);
    test_cleanup_tmpdir(dir);
    return failures;
}

static bool bil_mixed_genesis_untouched(const char *dir,
                                        const struct bil_file_snapshot *before)
{
    char blocks[320];
    snprintf(blocks, sizeof blocks, "%s/blocks", dir);
    struct stat st;
    struct bil_file_snapshot after;
    return stat(blocks, &st) != 0 && errno == ENOENT &&
           bil_snapshot_take(dir, &after) && bil_snapshot_equal(before, &after);
}

static int bil_mixed_genesis_refusal(const struct chain_research_descriptor *profile)
{
    int failures = 0;
    char dir[256], sentinel[320];
    if (!test_mkdtemp(dir, sizeof dir, "bil_mixed_genesis")) return 1;
    snprintf(sentinel, sizeof sentinel, "%s/sentinel", dir);
    FILE *f = fopen(sentinel, "wb");
    bool seeded = f && fputs("preserve", f) >= 0;
    if (f && fclose(f) != 0) seeded = false;
    struct main_state ms; main_state_init(&ms);
    struct uint256 foreign = {0}; foreign.data[0] = 42;
    struct block_index *good = chainstate_insert_block_index((struct chainstate *)&ms,
        &profile->chain->consensus.hashGenesisBlock);
    struct block_index *bad = chainstate_insert_block_index((struct chainstate *)&ms, &foreign);
    if (good) good->nHeight = 0;
    if (bad) bad->nHeight = 0;
    struct bil_file_snapshot before;
    bool captured = seeded && bil_snapshot_take(dir, &before);
    struct zcl_result result = load_block_index_with_genesis(&ms, profile->chain, NULL, false,
        profile->genesis_wire, profile->genesis_wire_len, dir);
    BIL_CHECK("bil: mixed genesis indexes refuse before any body write",
              good && bad && captured && !result.ok &&
              strstr(result.message, "foreign research genesis") &&
              bil_mixed_genesis_untouched(dir, &before));
    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int bil_foreign_projection_refusal(const struct chain_research_descriptor *profile)
{
    int failures = 0;
    char dir[256], logpath[320], dbpath[320], blocks[320];
    if (!test_mkdtemp(dir, sizeof dir, "bil_foreign_projection")) return 1;
    snprintf(logpath, sizeof logpath, "%s/event.dat", dir);
    snprintf(dbpath, sizeof dbpath, "%s/projection.db", dir);
    snprintf(blocks, sizeof blocks, "%s/blocks", dir);
    event_log_t *log = event_log_open(logpath);
    struct ev_block_header h = {0}; h.hash[0] = 42; h.height = 0;
    h.nBits = block_index_genesis_bits(profile->chain);
    uint8_t bytes[256]; size_t written = 0;
    bool emitted = log && ev_block_header_serialize(&h, NULL, bytes, sizeof bytes, &written) &&
        event_log_append(log, EV_BLOCK_HEADER, bytes, written) != UINT64_MAX;
    block_index_projection_t *projection = emitted ? block_index_projection_open(dbpath, log) : NULL;
    bool caught = projection && block_index_projection_catch_up(projection) != UINT64_MAX;
    struct main_state state; main_state_init(&state);
    if (projection) block_index_projection_set_singleton(projection);
    bool refused = caught && bil_ladder_refuses_unchanged(dir, &state, profile->chain);
    struct stat st;
    BIL_CHECK("bil: foreign projection kill9 rung refuses without changing files",
              refused && stat(blocks, &st) != 0 && errno == ENOENT);
    if (projection) block_index_projection_set_singleton(NULL);
    main_state_free(&state);
    if (projection) block_index_projection_close(projection);
    if (log) event_log_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

static bool bil_snapshot_outside_projection(const struct bil_file_snapshot *a,
                                             const struct bil_file_snapshot *b)
{
    size_t i = 0, j = 0;
    while (i < a->count || j < b->count) {
        if (i < a->count && !strncmp(a->records[i].path, "projection.db", 13)) { i++; continue; }
        if (j < b->count && !strncmp(b->records[j].path, "projection.db", 13)) { j++; continue; }
        if (i == a->count || j == b->count ||
            strcmp(a->records[i].path, b->records[j].path) ||
            a->records[i].size != b->records[j].size ||
            memcmp(a->records[i].digest, b->records[j].digest, 32)) return false;
        i++; j++;
    }
    return true;
}

static bool bil_projection_append(event_log_t *log, int height, uint8_t hash)
{
    struct ev_block_header h = {0};
    h.hash[0] = hash; h.height = height; h.nBits = 0x200f0f0f;
    uint8_t bytes[256]; size_t written = 0;
    return ev_block_header_serialize(&h, NULL, bytes, sizeof bytes, &written) &&
           event_log_append(log, EV_BLOCK_HEADER, bytes, written) != UINT64_MAX;
}

static bool bil_pending_projection_refused(const char *dir, const char *blocks,
    const struct boot_blkidx_load_ctx *load, struct main_state *state,
    const struct bil_file_snapshot *before)
{
    struct stat st;
    struct bil_file_snapshot after;
    return load->genesis_failed && active_chain_cached_tip(&state->chain_active) == NULL &&
        stat(blocks, &st) != 0 && errno == ENOENT &&
        bil_snapshot_take(dir, &after) && bil_snapshot_outside_projection(before, &after);
}

static bool bil_pending_projection_case(const struct chain_research_descriptor *profile,
                                         bool behind, bool from_log)
{
    char dir[256], logpath[320], dbpath[320], blocks[320];
    if (!test_mkdtemp(dir, sizeof dir, "bil_pending_foreign")) return false;
    snprintf(logpath, sizeof logpath, "%s/event.dat", dir);
    snprintf(dbpath, sizeof dbpath, "%s/projection.db", dir);
    snprintf(blocks, sizeof blocks, "%s/blocks", dir);
    event_log_t *log = event_log_open(logpath);
    block_index_projection_t *projection = log ? block_index_projection_open(dbpath, log) : NULL;
    bool ready = projection != NULL;
    if (ready && behind)
        ready = bil_projection_append(log, 1, 1) &&
                block_index_projection_catch_up(projection) != UINT64_MAX;
    if (ready) ready = bil_projection_append(log, 0, 42);
    struct main_state state; main_state_init(&state);
    struct app_context ctx = {0}; ctx.datadir = dir; ctx.boot_from_log = from_log;
    struct node_db db = {0};
    struct boot_blkidx_load_ctx load = {
        .ctx = &ctx, .st = &state, .ndb = &db, .params = profile->chain
    };
    struct bil_file_snapshot before;
    bool captured = ready && SetDataDir(dir) && bil_snapshot_take(dir, &before);
    if (projection) block_index_projection_set_singleton(projection);
    if (captured) boot_blkidx_run_ladder(&load);
    bool refused = captured && bil_pending_projection_refused(dir, blocks, &load, &state, &before);
    if (projection) block_index_projection_set_singleton(NULL);
    ClearDataDirCache();
    main_state_free(&state);
    if (projection) block_index_projection_close(projection);
    if (log) event_log_close(log);
    test_cleanup_tmpdir(dir);
    return refused;
}

static int bil_pending_projection_cases(const struct chain_research_descriptor *profile)
{
    int failures = 0;
    BIL_CHECK("bil: pending foreign genesis refused on kill9 empty projection",
              bil_pending_projection_case(profile, false, false));
    BIL_CHECK("bil: pending foreign genesis refused on kill9 behind projection",
              bil_pending_projection_case(profile, true, false));
    BIL_CHECK("bil: pending foreign genesis refused on rung0 empty projection",
              bil_pending_projection_case(profile, false, true));
    BIL_CHECK("bil: pending foreign genesis refused on rung0 behind projection",
              bil_pending_projection_case(profile, true, true));
    return failures;
}

static int bil_research_foreign_index(const struct chain_research_descriptor *profile)
{
    int failures = 0;
    char dir[256], blocks[320];
    if (!test_mkdtemp(dir, sizeof dir, "bil_foreign_genesis")) return 1;
    struct main_state ms; main_state_init(&ms);
    struct uint256 hash = {0}; hash.data[0] = 42;
    struct block_index *foreign = chainstate_insert_block_index((struct chainstate *)&ms, &hash);
    if (foreign) foreign->nHeight = 0;
    struct zcl_result r = load_block_index_with_genesis(&ms, profile->chain, NULL, false,
        profile->genesis_wire, profile->genesis_wire_len, dir);
    snprintf(blocks, sizeof blocks, "%s/blocks", dir);
    struct stat st;
    BIL_CHECK("bil: foreign genesis index refused without block writes",
              foreign && !r.ok && stat(blocks, &st) != 0 && errno == ENOENT &&
              !ms.pindex_best_header);
    main_state_free(&ms);
    return failures;
}

static int bil_research_genesis_body(void)
{
    static const char hex[] =
        "0400000000000000000000000000000000000000000000000000000000000000"
        "000000000d867c7459ee3fbfc80d8f949cee9fb2f6cfa1624be913b8c0910aeb"
        "4515315b00000000000000000000000000000000000000000000000000000000"
        "0000000000c8086b0f0f0f200100000000000000000000000000000000000000"
        "0000000000000000000000002418165051b5ee3aa3bb33654e2a069bfadba042"
        "a5675987b7634bba54c037fe261cbddfc2010100000001000000000000000000"
        "0000000000000000000000000000000000000000000000ffffffff252449726f"
        "6e776f6f6420726573656172636820746573746e657420323032362d31312d32"
        "37ffffffff010000000000000000016a00000000";
    int failures = 0;
    uint8_t wire[276];
    for (size_t i = 0; i < sizeof wire; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return 1;
        wire[i] = (uint8_t)v;
    }
    struct chain_params cp = *chain_params_get();
    uint256_set_hex(&cp.consensus.hashGenesisBlock,
                    "0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7");
    char dir[256];
    if (!test_mkdtemp(dir, sizeof dir, "bil_real_genesis")) return 1;
    struct block_index g = {0}; g.phashBlock = &cp.consensus.hashGenesisBlock;
    failures += bil_research_bad(&cp, &g, wire, dir);
    failures += bil_research_persist(&cp, &g, wire, dir);
    failures += bil_research_boot(&cp, wire);
    failures += bil_research_profile();
    failures += bil_research_foreign_index(chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD));
    const struct chain_research_descriptor *profile = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    if (profile && chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD)) {
        failures += bil_foreign_flat_refusal(profile);
        failures += bil_conflicting_body_refusal(profile);
        failures += bil_hydrate_genesis_gate(profile);
        failures += bil_mixed_genesis_refusal(profile);
        failures += bil_foreign_projection_refusal(profile);
        failures += bil_pending_projection_cases(profile);
        chain_params_select(CHAIN_REGTEST);
    } else BIL_CHECK("bil: select research for ladder refusals", false);
    block_index_hdrext_free(&g);
    return failures;
}

static int bil_genesis_cases(void)
{
    int failures = 0;
    chain_params_select(CHAIN_REGTEST);
    for (int variant = 0; variant < 4; variant++)
        failures += bil_genesis_cache_case(variant);
    struct main_state ms;
    main_state_init(&ms);
    const struct chain_params *cp = chain_params_get();
    zcl_alloc_fault_fail_next("block_index");
    struct zcl_result failed = load_block_index(&ms, cp, NULL, false);
    bool fault_fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    BIL_CHECK("bil: genesis allocation failure is reported",
              fault_fired && !failed.ok && strstr(failed.message, "genesis"));
    bool ok = load_block_index(&ms, cp, NULL, false).ok;
    struct block_index *g = block_map_find(&ms.map_block_index,
                                          &cp->consensus.hashGenesisBlock);
    struct arith_uint256 limit;
    uint256_to_arith(&limit, &cp->consensus.powLimit);
    BIL_CHECK("bil: fresh genesis uses selected network bits",
        ok && g && g->nBits == arith_uint256_get_compact(&limit, false));
    main_state_free(&ms);
    chain_params_select(CHAIN_MAIN);
    return failures;
}

static int bil_flat_round_trip_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 100);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_flat", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        save_block_index_flat(tmpdir, &ms);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        struct stat st;
        bool file_ok = (stat(path, &st) == 0 && st.st_size > 8);

        /* Embedded single-file format: the body starts with the 48-byte "BIIE"
         * integrity header; no separate sidecar is written. */
        bool embedded_header_ok = false;
        {
            FILE *bf = fopen(path, "rb");
            if (bf) {
                struct ssio_sidecar_header hdr;
                if (fread(&hdr, 1, sizeof(hdr), bf) == sizeof(hdr))
                    embedded_header_ok =
                        (memcmp(hdr.magic, BII_EMBEDDED_MAGIC, 4) == 0 &&
                         hdr.version == BII_EMBEDDED_VERSION);
                fclose(bf);
            }
        }
        char sidecar_path[512];
        snprintf(sidecar_path, sizeof(sidecar_path), "%s/block_index.bin.sha3",
                 tmpdir);
        bool no_sidecar = (stat(sidecar_path, &st) != 0);

        struct main_state ms2;
        main_state_init(&ms2);

        bool loaded = file_ok && load_block_index_flat(tmpdir, &ms2).ok;
        bool count_ok = loaded && (ms2.map_block_index.size == ms.map_block_index.size);

        uint8_t point_hash[32], point_root[32], zero_root[32] = {0};
        struct uint256 expected_point_hash = make_test_hash(42);
        struct zcl_result point = block_index_flat_header_at(
            tmpdir, 42, point_hash, point_root);
        bool point_ok = point.ok &&
            memcmp(point_hash, expected_point_hash.data, 32) == 0 &&
            memcmp(point_root, zero_root, 32) == 0;

        bool heights_ok = count_ok;
        for (int h = 0; h < 100 && heights_ok; h++) {
            struct uint256 hash = make_test_hash(h);
            struct block_index *pi = block_map_find(&ms2.map_block_index, &hash);
            if (!pi || pi->nHeight != h) heights_ok = false;
        }

        BIL_CHECK("bil: flat save embeds integrity header, writes no sidecar",
                  file_ok && embedded_header_ok && no_sidecar);
        BIL_CHECK("bil: point read returns exact block hash + Sapling root",
                  point_ok);
        BIL_CHECK("bil: flat file round-trip preserves 100 entries", heights_ok);

        unlink(sidecar_path);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

#if defined(ZCL_TESTING) && !defined(_WIN32) && !defined(__APPLE__)
void block_index_arena_test_reservation_error(int error);

static bool bil_reservation_chain_matches(struct main_state *source,
                                          struct main_state *loaded)
{
    struct uint256 first_hash = make_test_hash(0);
    struct uint256 last_hash = make_test_hash(99);
    struct block_index *first = block_map_find(&loaded->map_block_index,
                                               &first_hash);
    struct block_index *last = block_map_find(&loaded->map_block_index,
                                              &last_hash);
    return first && first->nHeight == 0 && last && last->nHeight == 99 &&
           last->pprev && last->pprev->nHeight == 98 &&
           loaded->map_block_index.size == source->map_block_index.size;
}

static int bil_flat_reservation_case(int error, bool expect_mapping)
{
    int failures = 0;
    printf("bil: reservation errno=%d expected=%s\n", error,
           expect_mapping ? "mapped" : "fallback");
    char dir[PATH_MAX];
    if (!test_mkdtemp(dir, sizeof(dir), "bil_reservation"))
        return 1;
    struct main_state source, loaded_state;
    main_state_init(&source);
    main_state_init(&loaded_state);
    build_synthetic_chain(&source, 100);
    save_block_index_flat(dir, &source);

    block_index_arena_test_reservation_error(error);
    bool loaded = load_block_index_flat(dir, &loaded_state).ok;
    block_index_arena_test_reservation_error(0);

    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/.block_index.arena", dir);
    struct stat st;
    bool path_valid = n > 0 && (size_t)n < sizeof(path);
    bool mapped = path_valid && stat(path, &st) == 0 &&
                  st.st_size == (off_t)(100u * sizeof(struct block_index));
    bool removed = path_valid && stat(path, &st) != 0 && errno == ENOENT;
    bool identical = loaded && bil_reservation_chain_matches(&source, &loaded_state);
    BIL_CHECK("bil: reservation result selects expected arena", expect_mapping ? mapped : removed);
    BIL_CHECK("bil: reservation path preserves loaded chain", identical);
    main_state_free(&source);
    main_state_free(&loaded_state);
    if (test_rm_rf_recursive(dir) != 0) failures++;
    return failures;
}

static int bil_flat_reservation_cases(void)
{
    int failures = 0;
    failures += bil_flat_reservation_case(ENOSPC, false);
    failures += bil_flat_reservation_case(EDQUOT, false);
    failures += bil_flat_reservation_case(EINVAL, false);
    failures += bil_flat_reservation_case(EINTR, false);
    failures += bil_flat_reservation_case(ENOSYS, true);
    failures += bil_flat_reservation_case(EOPNOTSUPP, true);
    return failures;
}
#endif

/* File-backed load arena (bil_arena_file_map in block_index_loader.c): a
 * successful flat load must map its arena over the datadir scratch file.
 * The FILE — not RSS — is the discriminating check: it can only exist if
 * the load mapped it, and its exact byte size pins the mapping to
 * count * sizeof(struct block_index). Entries must behave identically to
 * the calloc path: first/last rows round-trip through block_map_find and
 * the tip keeps its pprev link. */
static int bil_flat_arena_file_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 100);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_arena", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);
        bool loaded = load_block_index_flat(tmpdir, &ms2).ok;

        char arena_path[512];
        snprintf(arena_path, sizeof(arena_path), "%s/.block_index.arena",
                 tmpdir);
        struct stat st;
        bool arena_ok = loaded &&
            stat(arena_path, &st) == 0 &&
            st.st_size == (off_t)(100u * sizeof(struct block_index));

        struct uint256 first_hash = make_test_hash(0);
        struct uint256 last_hash = make_test_hash(99);
        struct block_index *first = block_map_find(&ms2.map_block_index,
                                                   &first_hash);
        struct block_index *last = block_map_find(&ms2.map_block_index,
                                                  &last_hash);
        bool entries_ok = loaded && first && first->nHeight == 0 &&
            last && last->nHeight == 99 && last->pprev &&
            last->pprev->nHeight == 98 &&
            ms2.map_block_index.size == ms.map_block_index.size;

        BIL_CHECK("bil: flat load arena is a file-backed mapping with exact byte size",
                  arena_ok);
        BIL_CHECK("bil: file-backed arena entries and links load intact",
                  entries_ok);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

/* Present-page count over [addr, addr+len) from /proc/self/pagemap (bit 63,
 * readable unprivileged), rounded down to the page grid first. THIS is the
 * residency measure MADV_DONTNEED moves on a MAP_SHARED file-backed
 * mapping: mincore consults the PAGE CACHE, which keeps every page of the
 * backing file resident whether or not the process still maps it — a
 * standalone probe shows mincore unchanged across MADV_DONTNEED while the
 * page-table mapping drops. (size_t)-1 on any failure, so a broken probe
 * fails the case loudly. */
#if defined(__linux__)
static size_t bil_test_present_pages(const void *addr, size_t len)
{
    long page = sysconf(_SC_PAGESIZE);
    size_t page_size = page > 0 ? (size_t)page : 4096;
    uintptr_t base = (uintptr_t)addr & ~(uintptr_t)(page_size - 1);
    size_t npages = (len + page_size - 1) / page_size;
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0)
        return (size_t)-1;
    uint64_t *entries = malloc(npages * sizeof(*entries));
    if (!entries) {
        close(fd);
        return (size_t)-1;
    }
    off_t off = (off_t)(base / page_size) * (off_t)sizeof(*entries);
    size_t present = (size_t)-1;
    if (pread(fd, entries, npages * sizeof(*entries), off) ==
        (ssize_t)(npages * sizeof(*entries))) {
        present = 0;
        for (size_t i = 0; i < npages; i++)
            present += (entries[i] >> 63) != 0;
    }
    free(entries);
    close(fd);
    return present;
}
#endif

/* Median of five timed pprev walks of `hops` links from `tip`, in
 * microseconds (clock_gettime, CLOCK_MONOTONIC). When `ms` is non-NULL the
 * cold prefix is re-aged before EVERY rep, so all five walk the freshly
 * dropped (disk-backed) prefix rather than one cold walk followed by warm
 * ones. The walk sum is folded into *out_sum so the optimizer cannot drop
 * it. */
#if defined(__linux__)
static int64_t bil_test_walk_us(struct main_state *ms, size_t window,
                                const struct block_index *tip, int hops,
                                unsigned *out_sum)
{
    int64_t samples[5];
    for (size_t r = 0; r < 5; r++) {
        if (ms)
            (void)block_index_flat_age_arena_pages(ms, window);
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        const struct block_index *cur = tip;
        unsigned sum = 0;
        for (int i = 0; i < hops && cur; i++, cur = cur->pprev)
            sum += (unsigned)cur->nHeight;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[r] = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000000 +
                     (t1.tv_nsec - t0.tv_nsec) / 1000;
        *out_sum += sum;
    }
    for (size_t i = 1; i < 5; i++) { /* insertion sort, 5 elements */
        int64_t v = samples[i];
        size_t j = i;
        while (j > 0 && samples[j - 1] > v) {
            samples[j] = samples[j - 1];
            j--;
        }
        samples[j] = v;
    }
    return samples[2];
}
#endif

/* Windowed arena aging (block_index_flat_age_arena_pages, the sibling of
 * the whole-arena release the fixture above exercises): fault EVERY entry's
 * page, age the cold prefix below a one-page tip window, and prove with
 * the /proc/self/pagemap present-bit count that the process's residency
 * drops while every entry still reads back identically after the refault —
 * full pprev chain, dirty-write survival, and the same no-op guards the
 * release has (non-owner, window >= arena). The timed pprev walks print
 * the cold-prefix refault cost against the all-resident walk (objective
 * node_rss_mb perf note). Post-aging data integrity: every entry still
 * reads back, the pprev chain is intact at the tip, and the map size is
 * unchanged. */
#if defined(__linux__)
static bool bil_test_age_entries_ok(bool loaded, struct block_index *first,
                                    struct block_index *tip, int chain_n,
                                    const struct main_state *ms,
                                    const struct main_state *ms2)
{
    return loaded && first && first->nHeight == 0 &&
           tip && tip->nHeight == chain_n - 1 && tip->pprev &&
           tip->pprev->nHeight == chain_n - 2 &&
           ms2->map_block_index.size == ms->map_block_index.size;
}

/* A dirty shared write below the window survives ANOTHER aging pass, and
 * the entry's links still resolve. */
static bool bil_test_age_dirty_ok(struct block_index *first,
                                  struct block_index *tip, int chain_n,
                                  struct main_state *ms2, size_t window)
{
    if (!first || !tip)
        return false;
    first->nHeight = 7;
    size_t released = bil_test_age_arena_pages(ms2, window);
    bool ok = released != (size_t)-1 && first->nHeight == 7 &&
              tip->pprev && tip->pprev->nHeight == chain_n - 2;
    first->nHeight = 0;
    return ok;
}

static int bil_flat_arena_age_case(void)
{
    int failures = 0;
    const int chain_n = 2000;
    const int hops = 1000;
    const size_t resident_fail = (size_t)-1;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, chain_n);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_age", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);
        bool loaded = load_block_index_flat(tmpdir, &ms2).ok;

        char arena_path[512];
        snprintf(arena_path, sizeof(arena_path), "%s/.block_index.arena",
                 tmpdir);
        struct stat st;
        bool arena_ok = loaded && stat(arena_path, &st) == 0 &&
                        st.st_size ==
                        (off_t)((size_t)chain_n * sizeof(struct block_index));

        struct block_index *first = NULL;
        struct block_index *tip = NULL;
        if (loaded) {
            struct uint256 first_hash = make_test_hash(0);
            first = block_map_find(&ms2.map_block_index, &first_hash);
            struct uint256 tip_hash = make_test_hash(chain_n - 1);
            tip = block_map_find(&ms2.map_block_index, &tip_hash);
        }

        long page_l = sysconf(_SC_PAGESIZE);
        size_t page_size = 4096;
        if (page_l > 0)
            page_size = (size_t)page_l;
        size_t arena_bytes = 0;
        if (arena_ok)
            arena_bytes = (size_t)st.st_size;
        size_t window_bytes = page_size; /* keep only the newest page hot */
        size_t expected_cold = 0;
        if (arena_bytes > window_bytes)
            expected_cold = (arena_bytes - window_bytes) /
                            page_size * page_size;

        /* Fault every entry's page: read nHeight along the whole pprev
         * chain (the synthetic chain has no forks, so the walk touches all
         * chain_n arena entries). */
        unsigned fault_sum = 0;
        for (struct block_index *cur = tip; cur; cur = cur->pprev)
            fault_sum += (unsigned)cur->nHeight;

        struct main_state nonowner;
        main_state_init(&nonowner);
        size_t nonowner_aged =
            bil_test_age_arena_pages(&nonowner, window_bytes);
        main_state_free(&nonowner);
        size_t whole_window_aged =
            bil_test_age_arena_pages(&ms2, arena_bytes + page_size);

        size_t before = resident_fail;
        size_t after = resident_fail;
        size_t aged = resident_fail;
        unsigned warm_sum = 0;
        unsigned cold_sum = 0;
        int64_t warm_us = -1;
        int64_t cold_us = -1;
        if (first && tip) {
            before = bil_test_present_pages(first, arena_bytes);
            warm_us = bil_test_walk_us(NULL, window_bytes, tip, hops,
                                       &warm_sum);
            aged = bil_test_age_arena_pages(&ms2, window_bytes);
            after = bil_test_present_pages(first, arena_bytes);
            if (aged != resident_fail)
                cold_us = bil_test_walk_us(&ms2, window_bytes, tip, hops,
                                           &cold_sum);
        }

        BIL_CHECK("bil: arena aging entry point is linked",
                  block_index_flat_age_arena_pages != NULL);
        BIL_CHECK("bil: aging fixture maps a file-backed arena", arena_ok);
        BIL_CHECK("bil: non-owner cannot age the canonical arena",
                  nonowner_aged == 0);
        BIL_CHECK("bil: window covering the whole arena is a no-op",
                  whole_window_aged == 0);
        BIL_CHECK("bil: aging drops the cold prefix below the tip window",
                  expected_cold > 0 && aged == expected_cold);
        BIL_CHECK("bil: page-table residency decreases after aging",
                  before != resident_fail && after != resident_fail &&
                  after < before);
        BIL_CHECK("bil: aged entries and pprev links survive the refault",
                  bil_test_age_entries_ok(loaded, first, tip, chain_n,
                                          &ms, &ms2));
        BIL_CHECK("bil: shared writes survive another aging pass",
                  bil_test_age_dirty_ok(first, tip, chain_n, &ms2,
                                        window_bytes));
        printf("bil: pprev walk of %d entries: resident %lldus, "
               "freshly aged %lldus\n", hops, (long long)warm_us,
               (long long)cold_us);
        (void)fault_sum; (void)warm_sum; (void)cold_sum;

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}
#endif

/* Periodic re-aging (boot.c's paced worker cadence, driven through the
 * loader's paced entry point): pass 1 runs with the fresh baselines
 * (clock just past the re-age window, tip height set) and must age; a
 * pass with the clock INSIDE the re-age window, and one with the height
 * UNCHANGED, must each be paced out to a no-op. Then the cold prefix is
 * WALKED so its pages re-fault exactly as later pprev/pskip walks do in
 * a serving node, and a second pass with BOTH guards advanced (fake tip
 * height beyond the pass-1 baseline, fake clock a full window later)
 * must re-drop the re-faulted prefix to the same byte count while the
 * tip window stays resident through BOTH passes; every entry must still
 * read back identically afterwards. */
#if defined(__linux__)

/* Present-page count guard for the reage case: the probe fails loudly
 * (not as zero) when the fixture never mapped an arena. */
static size_t bil_reage_present_or_fail(const void *addr, size_t bytes)
{
    if (!addr || !bytes)
        return (size_t)-1;
    return bil_test_present_pages(addr, bytes);
}

/* The fixture's arena must be the canonical exact-size file-backed
 * mapping; *arena_bytes_out carries its size for the page math. */
static bool bil_reage_arena_ok(bool loaded, struct block_index *first,
                               struct block_index *tip, const char *tmpdir,
                               size_t chain_n, size_t *arena_bytes_out)
{
    if (!loaded || !first || !tip)
        return false;
    char arena_path[512];
    snprintf(arena_path, sizeof(arena_path), "%s/.block_index.arena",
             tmpdir);
    struct stat st;
    if (stat(arena_path, &st) != 0)
        return false;
    if (st.st_size != (off_t)(chain_n * sizeof(struct block_index)))
        return false;
    *arena_bytes_out = (size_t)st.st_size;
    return true;
}

/* One re-aging pass: walk the whole pprev chain (faulting every entry's
 * page, the exact shape of a deep pprev/pskip walk), keep the tip window
 * hot, run the paced entry with the caller's fake height/clock, then
 * report the whole-arena and tip-window residency. */
struct bil_reage_pass {
    size_t aged;
    size_t present;
    size_t tip_present;
};

/* Sample each mapped height before observing page residency. */
static unsigned bil_reage_walk(const struct block_index *tip)
{
    unsigned sum = 0;
    for (const volatile struct block_index *cur = tip; cur; cur = cur->pprev)
        sum += (unsigned)cur->nHeight;
    return sum;
}

static struct bil_reage_pass bil_reage_run_pass(
    struct main_state *ms2, struct block_index *first,
    struct block_index *tip, size_t arena_bytes, size_t window,
    uintptr_t last_page, size_t page_size, int fake_height,
    int64_t fake_clock_ms, unsigned *sum_out)
{
    unsigned sum = bil_reage_walk(tip);
    if (tip)
        sum += (unsigned)tip->nHeight; /* keep the tip window hot */
    struct bil_reage_pass p;
    p.aged = bil_test_paced_reage(ms2, fake_height, fake_clock_ms, window);
    p.present = bil_reage_present_or_fail(first, arena_bytes);
    p.tip_present = bil_reage_present_or_fail((const void *)last_page,
                                              page_size);
    *sum_out += sum;
    return p;
}

static bool bil_reage_pages_dropped(size_t before, size_t after)
{
    return before != (size_t)-1 && after != (size_t)-1 && after < before;
}

static int bil_reage_idle_tip_case(struct main_state *ms, const void *base,
                                  size_t bytes, size_t window, int height,
                                  int64_t last_ms)
{
    int failures = 0;
    unsigned char *snapshot = base && bytes ? malloc(bytes) : NULL;
    BIL_CHECK("bil: idle-tip refault fixture has a byte snapshot", snapshot);
    if (!snapshot)
        return failures;

    memcpy(snapshot, base, bytes);
    size_t before = bil_test_present_pages(base, bytes);
    int64_t due_ms = last_ms + (int64_t)BLOCK_INDEX_ARENA_REAGE_SECONDS * 1000;
    size_t early = block_index_flat_periodic_reage(ms, height, due_ms - 1,
                                                  window);
    size_t aged = block_index_flat_periodic_reage(ms, height, due_ms, window);
    size_t after = bil_test_present_pages(base, bytes);
    BIL_CHECK("bil: periodic re-age waits for the full interval", early == 0);
    BIL_CHECK("bil: periodic re-age drops cold pages at an unchanged tip",
              aged > 0 && bil_reage_pages_dropped(before, after));
    BIL_CHECK("bil: idle-tip refault preserves every arena byte",
              memcmp(snapshot, base, bytes) == 0);
    BIL_CHECK("bil: periodic re-age shares pacing with height-gated re-age",
              bil_test_paced_reage(ms, height + 1, due_ms + 1, window) == 0);
    free(snapshot);
    return failures;
}

static bool bil_reage_reregister_case(struct main_state *source,
                                      struct main_state *old_owner,
                                      int height, int64_t now_ms,
                                      int chain_n, size_t page_size)
{
    char dir[256];
    snprintf(dir, sizeof dir, "./test-tmp/%d_bil_reage_new", getpid());
    mkdir(dir, 0755);
    save_block_index_flat(dir, source);
    struct main_state next;
    main_state_init(&next);
    bool loaded = load_block_index_flat(dir, &next).ok;
    struct uint256 first_hash = make_test_hash(0);
    struct uint256 tip_hash = make_test_hash(chain_n - 1);
    struct block_index *first = loaded ? block_map_find(&next.map_block_index, &first_hash) : NULL;
    struct block_index *tip = loaded ? block_map_find(&next.map_block_index, &tip_hash) : NULL;
    size_t bytes = 0;
    bool mapped = bil_reage_arena_ok(loaded, first, tip, dir, (size_t)chain_n, &bytes);
    unsigned sum = bil_reage_walk(tip);
    size_t before = bil_reage_present_or_fail(first, bytes);
    size_t aged = bil_test_paced_reage(&next, height, now_ms, page_size);
    size_t after = bil_reage_present_or_fail(first, bytes);
    sum += bil_reage_walk(tip);
    size_t refaulted = bil_reage_present_or_fail(first, bytes);
    int64_t due_ms = now_ms + 300001;
    size_t foreign = bil_test_paced_reage(old_owner, height + 1, due_ms, page_size);
    size_t aged_again = bil_test_paced_reage(&next, height + 2, due_ms, page_size);
    size_t after_again = bil_reage_present_or_fail(first, bytes);
    bool ok = mapped && sum == (unsigned)(chain_n * (chain_n - 1)) &&
              aged > 0 && aged != (size_t)-1 &&
              bil_reage_pages_dropped(before, after) && foreign == 0 &&
              aged_again == aged && bil_reage_pages_dropped(refaulted, after_again);
    printf("bil: replacement arena: first %zu bytes %zu->%zu pages; "
           "foreign %zu; second %zu bytes %zu->%zu pages\n", aged,
           before, after, foreign, aged_again, refaulted, after_again);
    char path[512];
    snprintf(path, sizeof path, "%s/block_index.bin", dir);
    unlink(path);
    bil_test_unlink_arena(dir);
    rmdir(dir);
    main_state_free(&next);
    return ok;
}

static int bil_flat_arena_reage_case(void)
{
    int failures = 0;
    const int chain_n = 2000;
    const size_t resident_fail = (size_t)-1;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, chain_n);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_reage", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);
        bool loaded = load_block_index_flat(tmpdir, &ms2).ok;

        struct uint256 first_hash = make_test_hash(0);
        struct uint256 tip_hash = make_test_hash(chain_n - 1);
        struct block_index *first = NULL;
        struct block_index *tip = NULL;
        if (loaded) {
            first = block_map_find(&ms2.map_block_index, &first_hash);
            tip = block_map_find(&ms2.map_block_index, &tip_hash);
        }

        long page_l = sysconf(_SC_PAGESIZE);
        size_t page_size = 4096;
        if (page_l > 0)
            page_size = (size_t)page_l;
        size_t arena_bytes = 0;
        bool arena_ok = bil_reage_arena_ok(loaded, first, tip, tmpdir,
                                           (size_t)chain_n, &arena_bytes);
        size_t window_bytes = page_size; /* keep only the newest page hot */
        size_t expected_cold = 0;
        if (arena_bytes > window_bytes)
            expected_cold = (arena_bytes - window_bytes) /
                            page_size * page_size;
        /* Residency of the tip window: the arena's final page (the newest
         * entries' page, which the one-page window keeps hot). */
        uintptr_t last_page = ((uintptr_t)first + arena_bytes - 1) &
                              ~(uintptr_t)(page_size - 1);

        /* The first pass is due even when the host monotonic clock has not
         * yet reached one re-age window. */
        int fake_height = chain_n - 1;
        int64_t fake_clock_ms = 1;
        unsigned pass1_sum = 0;
        struct bil_reage_pass p1 = bil_reage_run_pass(
            &ms2, first, tip, arena_bytes, window_bytes, last_page,
            page_size, fake_height, fake_clock_ms, &pass1_sum);

        /* Pacing controls: the clock INSIDE the re-age window and the
         * height UNCHANGED must each be paced out to a no-op. */
        size_t paced_in_window = bil_test_paced_reage(
            &ms2, fake_height + 1, fake_clock_ms + 1, window_bytes);
        size_t paced_same_height = bil_test_paced_reage(
            &ms2, fake_height, fake_clock_ms + (int64_t)300 * 1000 + 1,
            window_bytes);

        /* A later pprev/pskip walk re-faults the cold prefix. */
        unsigned refault_sum = bil_reage_walk(tip);
        size_t present_refaulted =
            bil_reage_present_or_fail(first, arena_bytes);
        size_t tip_refaulted =
            bil_reage_present_or_fail((const void *)last_page, page_size);

        /* The paced worker's guards have now advanced: fake tip height
         * past the pass-1 baseline, fake clock a full window later. */
        fake_height += 100;
        fake_clock_ms += (int64_t)300 * 1000 + 1;
        unsigned pass2_sum = 0;
        struct bil_reage_pass p2 = bil_reage_run_pass(
            &ms2, first, tip, arena_bytes, window_bytes, last_page,
            page_size, fake_height, fake_clock_ms, &pass2_sum);

        BIL_CHECK("bil: reage fixture maps a file-backed arena", arena_ok);
        BIL_CHECK("bil: first paced pass drops the cold prefix",
                  expected_cold > 0 && p1.aged == expected_cold);
        BIL_CHECK("bil: pass inside the reage window is paced out",
                  paced_in_window == 0);
        BIL_CHECK("bil: pass with an unchanged tip height is paced out",
                  paced_same_height == 0);
        BIL_CHECK("bil: cold-prefix walk re-faults the aged pages",
                  p1.present != resident_fail &&
                  present_refaulted > p1.present);
        BIL_CHECK("bil: paced second pass re-drops the re-faulted prefix",
                  p2.aged == expected_cold);
        BIL_CHECK("bil: residency drops again after the second pass",
                  p2.present != resident_fail &&
                  p2.present < present_refaulted);
        BIL_CHECK("bil: tip window stays resident across both passes",
                  p1.tip_present == 1 && tip_refaulted == 1 &&
                  p2.tip_present == 1);
        BIL_CHECK("bil: entries and pprev links survive the second pass",
                  bil_test_age_entries_ok(loaded, first, tip, chain_n,
                                          &ms, &ms2));
        failures += bil_reage_idle_tip_case(&ms2, first, arena_bytes,
                                           window_bytes, fake_height,
                                           fake_clock_ms);
        BIL_CHECK("bil: replacement canonical arena gets a fresh first pass",
                  bil_reage_reregister_case(&ms, &ms2, fake_height,
                                            fake_clock_ms + 1, chain_n, page_size));
        printf("bil: reage with guards advanced (height %d, clock "
               "%lldms): pass1 %zu bytes / %zu pages, refault %zu pages, "
               "pass2 %zu bytes / %zu pages\n", fake_height,
               (long long)fake_clock_ms, p1.aged, p1.present,
               present_refaulted, p2.aged, p2.present);
        unsigned expected_sum = (unsigned)(chain_n * (chain_n - 1) / 2);
        BIL_CHECK("bil: each re-age walk visits every chain height",
                  refault_sum == expected_sum &&
                  pass1_sum == expected_sum + (unsigned)(chain_n - 1) &&
                  pass2_sum == pass1_sum);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

/* Refault reclaim: aging drops the cold prefix, a pprev walk faults it
 * back, and reclaim drops it again without a tip-height change. The
 * cooldown is BLOCK_INDEX_ARENA_REFAULT_COOLDOWN_MS (2000): a pass
 * strictly inside that window is a no-op, and a pass at the window
 * reclaims again. mincore alone stays hot on this MAP_SHARED file, so
 * the decision also requires the page-table present bit. */
static int bil_flat_arena_refault_reclaim_case(void)
{
    int failures = 0;
    const int chain_n = 2000;
    block_index_flat_arena_test_reset();
    struct main_state ms;
    main_state_init(&ms);
    build_synthetic_chain(&ms, chain_n);

    char tmpdir[256];
    snprintf(tmpdir, sizeof tmpdir, "./test-tmp/%d_bil_refault", getpid());
    mkdir("./test-tmp", 0755);
    mkdir(tmpdir, 0755);
    save_block_index_flat(tmpdir, &ms);

    struct main_state ms2;
    main_state_init(&ms2);
    bool loaded = load_block_index_flat(tmpdir, &ms2).ok;
    struct uint256 first_hash = make_test_hash(0);
    struct uint256 tip_hash = make_test_hash(chain_n - 1);
    struct block_index *first = loaded
        ? block_map_find(&ms2.map_block_index, &first_hash) : NULL;
    struct block_index *tip = loaded
        ? block_map_find(&ms2.map_block_index, &tip_hash) : NULL;
    size_t arena_bytes = 0;
    bool arena_ok = bil_reage_arena_ok(loaded, first, tip, tmpdir,
                                       (size_t)chain_n, &arena_bytes);
    long page_l = sysconf(_SC_PAGESIZE);
    size_t page_size = page_l > 0 ? (size_t)page_l : 4096;
    size_t window = page_size;
    size_t expected_cold = 0;
    if (arena_bytes > window)
        expected_cold = (arena_bytes - window) / page_size * page_size;

    struct main_state nonowner;
    main_state_init(&nonowner);
    size_t foreign = block_index_flat_reclaim_if_refaulted(
        &nonowner, 0, window);
    main_state_free(&nonowner);

    size_t aged = block_index_flat_age_arena_pages(&ms2, window);
    int64_t t0 = platform_time_monotonic_ms();
    size_t quiet = block_index_flat_reclaim_if_refaulted(
        &ms2, t0 + 15000, window);
    unsigned refault_sum = bil_reage_walk(tip);
    size_t reclaimed = block_index_flat_reclaim_if_refaulted(
        &ms2, t0 + 15000, window);
    unsigned again = bil_reage_walk(tip);
    /* One millisecond inside the window must not reclaim; the boundary
     * itself must. Both offsets are pinned to the 2000 ms contract. */
    int64_t inside_ms = 1999;
    int64_t open_ms = 2000;
    size_t cooled = block_index_flat_reclaim_if_refaulted(
        &ms2, t0 + 15000 + inside_ms, window);
    size_t again_cold = block_index_flat_reclaim_if_refaulted(
        &ms2, t0 + 15000 + open_ms, window);

    BIL_CHECK("bil: refault reclaim fixture maps a file-backed arena",
              arena_ok && expected_cold > 0 && aged == expected_cold);
    BIL_CHECK("bil: a foreign state cannot reclaim the arena", foreign == 0);
    BIL_CHECK("bil: reclaim does nothing while the cold prefix stays evicted",
              quiet == 0);
    BIL_CHECK("bil: reclaim drops a refaulted cold prefix without a new tip",
              refault_sum != 0 && reclaimed == expected_cold);
    BIL_CHECK("bil: reclaim inside the 2000ms cooldown is a no-op",
              again != 0 &&
              inside_ms + 1 == (int64_t)BLOCK_INDEX_ARENA_REFAULT_COOLDOWN_MS &&
              cooled == 0);
    BIL_CHECK("bil: reclaim at the 2000ms cooldown drops the cold prefix again",
              open_ms == (int64_t)BLOCK_INDEX_ARENA_REFAULT_COOLDOWN_MS &&
              again_cold == expected_cold);
    BIL_CHECK("bil: refault reclaim leaves entries and pprev links intact",
              bil_test_age_entries_ok(loaded, first, tip, chain_n, &ms, &ms2));

    char path[512];
    snprintf(path, sizeof path, "%s/block_index.bin", tmpdir);
    unlink(path);
    bil_test_unlink_arena(tmpdir);
    rmdir(tmpdir);
    main_state_free(&ms);
    main_state_free(&ms2);
    return failures;
}
#endif

static int bil_flat_pprev_link_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 50);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_pprev", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);
        ZCL_TEST_SETUP(load_block_index_flat(tmpdir, &ms2));

        struct uint256 tip_hash = make_test_hash(49);
        struct block_index *tip = block_map_find(&ms2.map_block_index, &tip_hash);
        bool ok = (tip != NULL && tip->nHeight == 49);

        int walk = 0;
        struct block_index *cur = tip;
        while (cur && walk < 100) { walk++; cur = cur->pprev; }
        ok = ok && (walk == 50);

        BIL_CHECK("bil: flat file pprev walk from h=49 to genesis (50 hops)", ok);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static int bil_flat_scrambled_height_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);

        struct uint256 p_hash = make_test_hash(10);
        struct uint256 c_hash = make_test_hash(11);
        /* C is saved immediately before P. Its first 31 hash bytes match
         * P's missing ghost parent; the final byte must still distinguish it. */
        struct uint256 ghost_hash = c_hash;
        ghost_hash.data[31] ^= 1;
        struct block_index ghost;
        block_index_init(&ghost);
        ghost.hashBlock = ghost_hash;
        ghost.phashBlock = &ghost.hashBlock;

        struct block_index *P = chainstate_insert_block_index(
            (struct chainstate *)&ms, &p_hash);
        struct block_index *C = chainstate_insert_block_index(
            (struct chainstate *)&ms, &c_hash);
        bool built = (P && C);
        if (built) {
            P->nHeight = 10;
            P->nBits = 0x1f07ffff;
            P->nTime = 1000000;
            P->nVersion = 4;
            P->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
            P->nTx = 1;
            P->pprev = &ghost;               /* saved prev_hash = ghost (misses) */

            C->nBits = 0x1f07ffff;
            C->nTime = 1000150;
            C->nVersion = 4;
            C->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
            C->nTx = 1;
            C->pprev = P;                    /* saved prev_hash = P.hash (links) */
            C->nHeight = 9;                  /* SCRAMBLE: == P.height - 1 */
        }

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_nolasso", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);
        if (built)
            save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);
        bool loaded = built && load_block_index_flat(tmpdir, &ms2).ok;

        struct block_index *P2 = loaded
            ? block_map_find(&ms2.map_block_index, &p_hash) : NULL;
        struct block_index *C2 = loaded
            ? block_map_find(&ms2.map_block_index, &c_hash) : NULL;

        /* P's missing parent resolves to NULL — NEVER the height-guessed C. */
        BIL_CHECK("bil: scrambled height — missing parent is NULL, not "
                  "height-guessed",
                  P2 != NULL && P2->pprev == NULL);
        /* C's hash linkage to P survives (hash-only linking is not affected). */
        BIL_CHECK("bil: scrambled height — child still hash-links to its "
                  "real parent", C2 != NULL && C2->pprev == P2);

        /* Acyclic: a bounded pprev walk from every node terminates. */
        bool acyclic = (P2 && C2);
        if (acyclic) {
            int steps = 0;
            for (struct block_index *cur = C2; cur && steps < 8; steps++)
                cur = cur->pprev;
            acyclic = acyclic && (steps <= 2);   /* C2 -> P2 -> NULL */
        }
        BIL_CHECK("bil: scrambled height — pprev graph is acyclic (no lasso)",
                  acyclic);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

struct bil_raw_rows_ctx {
    const struct block_index_flat *rows;
    uint32_t count;
};

static bool bil_emit_raw_rows(FILE *f, void *vctx, uint64_t *out_size,
                              uint8_t out_sha3[32])
{
    const struct bil_raw_rows_ctx *ctx = vctx;
    uint32_t hdr[2] = {0x5A434C49u, ctx->count};
    size_t body_bytes = (size_t)ctx->count * sizeof(*ctx->rows);
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    if (fwrite(hdr, sizeof(hdr), 1, f) != 1 ||
        fwrite(ctx->rows, 1, body_bytes, f) != body_bytes)
        return false;
    sha3_256_write(&h, (const unsigned char *)hdr, sizeof(hdr));
    sha3_256_write(&h, (const unsigned char *)ctx->rows, body_bytes);
    sha3_256_finalize(&h, out_sha3);
    *out_size = sizeof(hdr) + (uint64_t)body_bytes;
    return true;
}

static struct block_index_flat bil_make_raw_row(int32_t height,
                                                const struct uint256 *hash,
                                                const struct uint256 *prev)
{
    struct block_index_flat r;
    memset(&r, 0, sizeof(r));
    memcpy(r.hash, hash->data, 32);
    if (prev) memcpy(r.prev_hash, prev->data, 32);
    r.height = height;
    r.n_bits = 0x1f07ffff;
    r.n_time = 1000000u + (uint32_t)height * 150u;
    r.n_version = 4;
    r.n_status = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    r.n_tx = 1;
    return r;
}

static bool bil_check_reversed_chain(struct block_map *bm,
                                     const struct uint256 *hashes, int n)
{
    for (int h = 0; h < n; h++) {
        struct block_index *b = block_map_find(bm, &hashes[h]);
        struct block_index *want_prev =
            h > 0 ? block_map_find(bm, &hashes[h - 1]) : NULL;
        if (!b || b->pprev != want_prev || b->nChainTx != (unsigned)(h + 1))
            return false;
    }
    return true;
}

/* Single-pass fused insert+link: verifies >64 reversed child-before-parent rows
 * (growing deferred array past cap=64), fork child immediately after a
 * duplicate slot, genuine orphan (pprev==NULL), forward-pass nChainTx, and
 * mapped embedded verification populating bii_verified_body_current memo. */
static int bil_flat_fused_deferred_and_mapped_memo_case(void)
{
    int failures = 0;
    enum { NCHAIN = 80, TOTAL = NCHAIN + 3 };
    struct block_index_flat rows[TOTAL];
    struct uint256 hashes[NCHAIN];
    for (int i = 0; i < NCHAIN; i++)
        hashes[i] = make_test_hash(i);
    for (int i = 0; i < NCHAIN; i++) {
        int h = NCHAIN - 1 - i;
        rows[i] = bil_make_raw_row(h, &hashes[h], h > 0 ? &hashes[h - 1] : NULL);
    }
    struct uint256 fork_hash = make_test_hash(500);
    struct uint256 orphan_hash = make_test_hash(600);
    struct uint256 missing_parent = make_test_hash(601);
    rows[NCHAIN]     = bil_make_raw_row(40, &hashes[40], &hashes[39]);
    rows[NCHAIN + 1] = bil_make_raw_row(41, &fork_hash, &hashes[40]);
    rows[NCHAIN + 2] = bil_make_raw_row(99, &orphan_hash, &missing_parent);

    char tmpdir[PATH_MAX];
    if (!test_mkdtemp(tmpdir, sizeof(tmpdir), "bil_fused")) {
        BIL_CHECK("bil fused: tmpdir setup", false);
        return failures;
    }
    struct bil_raw_rows_ctx emit_ctx = {.rows = rows, .count = TOTAL};
    struct zcl_result wr = bii_write_embedded(tmpdir, bil_emit_raw_rows, &emit_ctx);
    BIL_CHECK("bil fused: embedded fixture written", wr.ok);

    bii_verified_body_forget();
    struct main_state ms;
    main_state_init(&ms);
    struct zcl_result lr = wr.ok ? load_block_index_flat(tmpdir, &ms) : wr;
    BIL_CHECK("bil fused: load_block_index_flat OK", lr.ok);
    BIL_CHECK("bil fused: 80 reversed rows linked and forward-passed",
              lr.ok && ms.map_block_index.size == NCHAIN + 2 &&
              bil_check_reversed_chain(&ms.map_block_index, hashes, NCHAIN));

    struct block_index *b40 = block_map_find(&ms.map_block_index, &hashes[40]);
    struct block_index *bfork = block_map_find(&ms.map_block_index, &fork_hash);
    struct block_index *borph = block_map_find(&ms.map_block_index, &orphan_hash);
    BIL_CHECK("bil fused: fork after duplicate slot links real parent",
              bfork && b40 && bfork->pprev == b40 && bfork->nChainTx == 42);
    BIL_CHECK("bil fused: orphan keeps pprev NULL",
              borph && borph->pprev == NULL);

    struct ssio_sidecar_header memo_hdr = {0};
    struct zcl_result memo = bii_verified_body_current(tmpdir, &memo_hdr);
    BIL_CHECK("bil fused: mapped verify populates bii memo",
              memo.ok && memo_hdr.body_size == 8 + (uint64_t)TOTAL * sizeof(rows[0]));

    main_state_free(&ms);
    test_cleanup_tmpdir(tmpdir);
    return failures;
}

static int bil_flat_bad_magic_case(void)
{
    int failures = 0;
    {
        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_badm", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        FILE *f = fopen(path, "wb");
        bool ok = (f != NULL);
        if (f) {
            uint32_t bad_magic = 0xDEADBEEF, count = 0;
            fwrite(&bad_magic, 4, 1, f);
            fwrite(&count, 4, 1, f);
            fclose(f);

            struct main_state ms;
            main_state_init(&ms);
            ok = ok && !load_block_index_flat(tmpdir, &ms).ok;
            main_state_free(&ms);
        }

        BIL_CHECK("bil: flat file rejects bad magic", ok);

        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
    }
    return failures;
}

static int bil_flat_truncated_case(void)
{
    int failures = 0;
    {
        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_trunc", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        FILE *f = fopen(path, "wb");
        bool ok = (f != NULL);
        if (f) {
            uint32_t magic = 0x5A434C49, count = 100;
            fwrite(&magic, 4, 1, f);
            fwrite(&count, 4, 1, f);
            fclose(f);

            struct main_state ms;
            main_state_init(&ms);
            ok = ok && !load_block_index_flat(tmpdir, &ms).ok;
            main_state_free(&ms);
        }

        BIL_CHECK("bil: flat file rejects truncated file", ok);

        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
    }
    return failures;
}

static int bil_sqlite_round_trip_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 1500);

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        bool ok = (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;

        if (ok) {
            sqlite3_exec(ndb.db,
                "CREATE TABLE block_index_cache ("
                "hash BLOB PRIMARY KEY,"
                "prev_hash BLOB,"
                "height INTEGER,"
                "n_bits INTEGER,"
                "n_time INTEGER,"
                "n_version INTEGER,"
                "n_status INTEGER,"
                "n_file INTEGER,"
                "n_data_pos INTEGER,"
                "n_undo_pos INTEGER,"
                "n_tx INTEGER,"
                "chain_work BLOB,"
                "n_cached_branch_id INTEGER,"
                "n_chain_tx INTEGER"
                ")", NULL, NULL, NULL);

            save_block_index_recent(&ndb, &ms);

            sqlite3_stmt *cnt = NULL;
            sqlite3_prepare_v2(ndb.db,
                "SELECT COUNT(*) FROM block_index_cache", -1, &cnt, NULL);
            int64_t saved = 0;
            if (sqlite3_step(cnt) == SQLITE_ROW)
                saved = sqlite3_column_int64(cnt, 0);
            sqlite3_finalize(cnt);
            ok = ok && (saved >= 1500);

            struct main_state ms2;
            main_state_init(&ms2);

            ok = ok && load_block_index_sqlite(&ndb, &ms2).ok;
            ok = ok && (ms2.map_block_index.size >= 1500);

            main_state_free(&ms2);
            sqlite3_close(ndb.db);
        }

        BIL_CHECK("bil: SQLite cache round-trip (1500 entries)", ok);

        main_state_free(&ms);
    }
    return failures;
}

static int bil_sqlite_small_cache_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 500);

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        bool ok = (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;

        if (ok) {
            sqlite3_exec(ndb.db,
                "CREATE TABLE block_index_cache ("
                "hash BLOB PRIMARY KEY,"
                "prev_hash BLOB,"
                "height INTEGER,"
                "n_bits INTEGER,"
                "n_time INTEGER,"
                "n_version INTEGER,"
                "n_status INTEGER,"
                "n_file INTEGER,"
                "n_data_pos INTEGER,"
                "n_undo_pos INTEGER,"
                "n_tx INTEGER,"
                "chain_work BLOB,"
                "n_cached_branch_id INTEGER,"
                "n_chain_tx INTEGER"
                ")", NULL, NULL, NULL);

            save_block_index_recent(&ndb, &ms);

            struct main_state ms2;
            main_state_init(&ms2);

            ok = ok && !load_block_index_sqlite(&ndb, &ms2).ok;

            main_state_free(&ms2);
            sqlite3_close(ndb.db);
        }

        BIL_CHECK("bil: SQLite load rejects cache with < 1000 entries", ok);

        main_state_free(&ms);
    }
    return failures;
}

static int bil_sqlite_envelope_tamper_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 1500);

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        bool ok = (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;

        if (ok) {
            sqlite3_exec(ndb.db,
                "CREATE TABLE block_index_cache ("
                "hash BLOB PRIMARY KEY,"
                "prev_hash BLOB,"
                "height INTEGER,"
                "n_bits INTEGER,"
                "n_time INTEGER,"
                "n_version INTEGER,"
                "n_status INTEGER,"
                "n_file INTEGER,"
                "n_data_pos INTEGER,"
                "n_undo_pos INTEGER,"
                "n_tx INTEGER,"
                "chain_work BLOB,"
                "n_cached_branch_id INTEGER,"
                "n_chain_tx INTEGER"
                ");"
                "CREATE TABLE block_index_cache_envelope ("
                "envelope_id INTEGER PRIMARY KEY,"
                "row_count INTEGER NOT NULL,"
                "content_sha3 BLOB NOT NULL,"
                "written_at INTEGER NOT NULL)",
                NULL, NULL, NULL);

            save_block_index_recent(&ndb, &ms);

            int64_t env_rows = 0;
            sqlite3_stmt *ec = NULL;
            sqlite3_prepare_v2(ndb.db,
                "SELECT COUNT(*) FROM block_index_cache_envelope", -1,
                &ec, NULL);
            if (sqlite3_step(ec) == SQLITE_ROW)
                env_rows = sqlite3_column_int64(ec, 0);
            sqlite3_finalize(ec);
            ok = ok && env_rows == 1;

            /* Tamper one row's n_bits: content changes, row_count does not,
             * so the digest-mismatch path is exercised. */
            sqlite3_exec(ndb.db,
                "UPDATE block_index_cache SET n_bits=n_bits+1 "
                "WHERE height=750", NULL, NULL, NULL);

            uint64_t demotions_before =
                block_index_cache_envelope_demotions_for_testing();

            struct main_state ms2;
            main_state_init(&ms2);

            struct zcl_result tampered = load_block_index_sqlite(&ndb, &ms2);
            ok = ok && !tampered.ok;
            ok = ok && block_index_cache_envelope_demotions_for_testing() ==
                           demotions_before + 1;
            ok = ok && ms2.map_block_index.size == 0;
            ok = ok && blocker_exists("block_index_cache.integrity_demoted");

            int64_t cache_rows_after_demote = -1;
            sqlite3_stmt *cc = NULL;
            sqlite3_prepare_v2(ndb.db,
                "SELECT COUNT(*) FROM block_index_cache", -1, &cc, NULL);
            if (sqlite3_step(cc) == SQLITE_ROW)
                cache_rows_after_demote = sqlite3_column_int64(cc, 0);
            sqlite3_finalize(cc);
            ok = ok && cache_rows_after_demote == 0;

            /* REBUILD: a clean save from the untampered `ms` re-derives the
             * cache; the next load succeeds and the blocker self-clears. */
            save_block_index_recent(&ndb, &ms);

            struct main_state ms3;
            main_state_init(&ms3);

            struct zcl_result rebuilt = load_block_index_sqlite(&ndb, &ms3);
            ok = ok && rebuilt.ok;
            ok = ok && ms3.map_block_index.size >= 1500;
            ok = ok && !blocker_exists("block_index_cache.integrity_demoted");

            main_state_free(&ms3);
            main_state_free(&ms2);
            sqlite3_close(ndb.db);
        }

        BIL_CHECK("bil: SQLite cache envelope detects tamper, demotes, "
                 "rebuilds clean", ok);

        main_state_free(&ms);
    }
    return failures;
}

static int bil_flat_chain_work_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 20);

        struct uint256 tip_hash = make_test_hash(19);
        struct block_index *orig_tip = block_map_find(&ms.map_block_index, &tip_hash);
        struct arith_uint256 orig_work = {0};
        bool ok = (orig_tip != NULL);
        if (ok) orig_work = orig_tip->nChainWork;

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_cw", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        if (ok) save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);

        if (ok) ok = load_block_index_flat(tmpdir, &ms2).ok;
        if (ok) {
            struct block_index *loaded = block_map_find(&ms2.map_block_index, &tip_hash);
            ok = ok && loaded && (arith_uint256_compare(&loaded->nChainWork, &orig_work) == 0);
        }

        BIL_CHECK("bil: flat file preserves chain_work at height 19", ok);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static int bil_embedded_corrupt_payload_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 30);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_corrupt", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);
        save_block_index_flat(tmpdir, &ms);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);

        /* Flip a byte deep in the payload (well past the 48-byte header). */
        FILE *bf = fopen(path, "r+b");
        bool wrote = false;
        if (bf) {
            if (fseek(bf, BII_EMBEDDED_HEADER_BYTES + 64, SEEK_SET) == 0) {
                int c = fgetc(bf);
                if (c != EOF &&
                    fseek(bf, BII_EMBEDDED_HEADER_BYTES + 64, SEEK_SET) == 0) {
                    fputc(c ^ 0xFF, bf);
                    wrote = true;
                }
            }
            fclose(bf);
        }

        struct main_state ms2;
        main_state_init(&ms2);
        bool rejected = wrote && !load_block_index_flat(tmpdir, &ms2).ok;

        BIL_CHECK("bil: embedded format rejects corrupted payload", rejected);

        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static int bil_embedded_truncated_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 30);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_etrunc", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);
        save_block_index_flat(tmpdir, &ms);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);

        /* Truncate the file to half its size — payload no longer matches
         * the embedded body_size, so the hash/size check must reject it. */
        struct stat st;
        bool tok = (stat(path, &st) == 0 && st.st_size > 200);
        if (tok) tok = (truncate(path, st.st_size / 2) == 0);

        struct main_state ms2;
        main_state_init(&ms2);
        bool rejected = tok && !load_block_index_flat(tmpdir, &ms2).ok;

        BIL_CHECK("bil: embedded format rejects truncated file", rejected);

        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static int bil_embedded_header_only_case(void)
{
    int failures = 0;
    {
        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_hdronly", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);

        /* A valid-magic embedded header that claims a non-zero payload,
         * with NO payload bytes following — the size check must reject. */
        struct ssio_sidecar_header hdr;
        memset(&hdr, 0, sizeof(hdr));
        memcpy(hdr.magic, BII_EMBEDDED_MAGIC, 4);
        hdr.version = BII_EMBEDDED_VERSION;
        hdr.body_size = 200;  /* claim payload we will not write */
        FILE *f = fopen(path, "wb");
        bool wrote = (f != NULL);
        if (f) { wrote = (fwrite(&hdr, sizeof(hdr), 1, f) == 1); fclose(f); }

        struct main_state ms;
        main_state_init(&ms);
        bool rejected = wrote && !load_block_index_flat(tmpdir, &ms).ok;

        BIL_CHECK("bil: embedded format rejects header-only file", rejected);

        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
    }
    return failures;
}

static int bil_legacy_two_file_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 40);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_legacy", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        /* Hand-write a LEGACY body: "ZCLI" magic + count + entries at
         * offset 0, no embedded header, then stamp a matching sidecar. */
        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);

        /* Build the legacy body by saving the embedded format and stripping
         * the 48-byte header. */
        save_block_index_flat(tmpdir, &ms);
        bool legacy_ok = false;
        {
            FILE *src = fopen(path, "rb");
            if (src) {
                struct stat st;
                if (stat(path, &st) == 0 &&
                    (size_t)st.st_size > BII_EMBEDDED_HEADER_BYTES) {
                    size_t plen = (size_t)st.st_size - BII_EMBEDDED_HEADER_BYTES;
                    uint8_t *payload = malloc(plen);  // raw-alloc-ok:test-fixture
                    if (payload &&
                        fseek(src, BII_EMBEDDED_HEADER_BYTES, SEEK_SET) == 0 &&
                        fread(payload, 1, plen, src) == plen) {
                        fclose(src); src = NULL;
                        FILE *dst = fopen(path, "wb");
                        if (dst) {
                            legacy_ok = (fwrite(payload, 1, plen, dst) == plen);
                            fclose(dst);
                        }
                    }
                    free(payload);
                }
                if (src) fclose(src);
            }
        }
        /* Stamp the legacy sidecar over the legacy body. */
        if (legacy_ok)
            legacy_ok = bii_write_sidecar(tmpdir).ok;

        struct main_state ms2;
        main_state_init(&ms2);
        bool loaded = legacy_ok && load_block_index_flat(tmpdir, &ms2).ok;
        bool count_ok = loaded &&
            (ms2.map_block_index.size == ms.map_block_index.size);
        struct block_index_flat_identity stale_identity;
        bool legacy_unbound = !block_index_flat_verified_identity(
            tmpdir, &stale_identity);

        /* The legacy body verifies through the sidecar path. */
        bool verify_ok = count_ok &&
            (bii_verify(tmpdir, NULL, NULL, NULL, 0) == BII_OK);

        BIL_CHECK("bil: legacy two-file format still loads + verifies",
                  count_ok && verify_ok && legacy_unbound);

        char sidecar_path[512];
        snprintf(sidecar_path, sizeof(sidecar_path),
                 "%s/block_index.bin.sha3", tmpdir);
        unlink(sidecar_path);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static int bil_legacy_missing_sidecar_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 40);

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_nosc", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);

        /* Legacy body (strip the embedded header) with NO sidecar. */
        save_block_index_flat(tmpdir, &ms);
        bool legacy_ok = false;
        {
            FILE *src = fopen(path, "rb");
            if (src) {
                struct stat st;
                if (stat(path, &st) == 0 &&
                    (size_t)st.st_size > BII_EMBEDDED_HEADER_BYTES) {
                    size_t plen = (size_t)st.st_size - BII_EMBEDDED_HEADER_BYTES;
                    uint8_t *payload = malloc(plen);  // raw-alloc-ok:test-fixture
                    if (payload &&
                        fseek(src, BII_EMBEDDED_HEADER_BYTES, SEEK_SET) == 0 &&
                        fread(payload, 1, plen, src) == plen) {
                        fclose(src); src = NULL;
                        FILE *dst = fopen(path, "wb");
                        if (dst) {
                            legacy_ok = (fwrite(payload, 1, plen, dst) == plen);
                            fclose(dst);
                        }
                    }
                    free(payload);
                }
                if (src) fclose(src);
            }
        }

        /* The body still loads (legacy magic); bii_verify reports
         * SIDECAR_MISSING, which boot accepts. */
        struct main_state ms2;
        main_state_init(&ms2);
        bool loaded = legacy_ok && load_block_index_flat(tmpdir, &ms2).ok;
        bool missing_ok = loaded &&
            (bii_verify(tmpdir, NULL, NULL, NULL, 0) == BII_SIDECAR_MISSING);

        BIL_CHECK("bil: legacy body with no sidecar = SIDECAR_MISSING (accepted)",
                  missing_ok);

        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static void bil_seed_tip_build_chain(struct main_state *ms,
                                     struct uint256 *hashes, int N,
                                     struct uint256 gen)
{
    {
        for (int h = 0; h <= N; h++) {
            if (h == 0) {
                hashes[0] = gen;
            } else {
                memset(&hashes[h], 0, sizeof(hashes[h]));
                hashes[h].data[0] = (uint8_t)(h & 0xFF);
                hashes[h].data[31] = 0xC2; /* distinct from genesis */
            }
            struct block_index *pi = chainstate_insert_block_index(
                (struct chainstate *)ms, &hashes[h]);
            if (pi) {
                pi->nHeight = h;
                pi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
                pi->nTx = 1;
                pi->nBits = 0x200f0f0f;
                if (h > 0) {
                    struct block_index *prev = block_map_find(
                        &ms->map_block_index, &hashes[h - 1]);
                    pi->pprev = prev;
                    if (prev) {
                        struct arith_uint256 proof = GetBlockProof(pi);
                        arith_uint256_add(&pi->nChainWork, &prev->nChainWork,
                                          &proof);
                        pi->nChainTx = prev->nChainTx + pi->nTx;
                    }
                } else {
                    pi->nChainWork = GetBlockProof(pi);
                    pi->nChainTx = 1;
                }
            }
        }
        /* phashBlock must point at per-node storage (the canonical-terminus
         * memcmp reads node->phashBlock->data). */
        {
            size_t it = 0; struct block_index *pi;
            while (block_map_next(&ms->map_block_index, &it, NULL, &pi)) {
                if (pi) { pi->phashBlock = &pi->hashBlock; }
            }
        }
    }
}

static int bil_seed_tip_anchor_refusals(struct main_state *ms,
                                        const struct chain_params *cp,
                                        sqlite3 *db, struct uint256 *hashes,
                                        int N)
{
    int failures = 0;
    {
        /* Register the tip_finalize stage so seed_anchor can stamp the
         * served-tip cursor that resolve_durable_tip reads. */
        bool tf_init = tip_finalize_stage_init(ms);
        BIL_CHECK("bil/seedfin: tip_finalize stage init", tf_init);

        /* Seed the durable finalized anchor at N (cursor -> N, own-hash). */
        bool anchor_ok = db && tf_init &&
            tip_finalize_stage_seed_anchor(N, hashes[N].data, true);
        BIL_CHECK("bil/seedfin: durable anchor seeded at N", anchor_ok);

        /* Helper: set coins_kv applied_height directly. The utxo_apply cursor
         * convention stores the NEXT height to apply, so tip N is coin-backed
         * only when coins_applied_height >= N+1. */
        #define BIL_SET_APPLIED(H) do {                                       \
            if (db) {                                                         \
                sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);        \
                coins_kv_set_applied_height_in_tx(db, (H));                   \
                sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);                 \
            }                                                                 \
        } while (0)

        /* (iv-pre) coins_applied ABSENT → refuse (cur_tip NULL, no install). */
        int r_no_coins = db ? block_index_loader_seed_tip_from_finalized(
                                  ms, cp, db) : 1;
        BIL_CHECK("bil/seedfin: REFUSE when coins_applied absent (<N)",
                  r_no_coins == 0 && active_chain_tip(&ms->chain_active) == NULL);

        /* (iv-a) coins_applied = N-1 (< N) → refuse (finalized>coins). */
        BIL_SET_APPLIED(N - 1);
        int r_low_coins = db ? block_index_loader_seed_tip_from_finalized(
                                   ms, cp, db) : 1;
        BIL_CHECK("bil/seedfin: REFUSE when coins_applied < tip_height",
                  r_low_coins == 0 && active_chain_tip(&ms->chain_active) == NULL);

        /* (iv-b) coins_applied = N still means coins are applied through N-1,
         * so publishing tip N must refuse too. */
        BIL_SET_APPLIED(N);
        int r_equal_coins = db ? block_index_loader_seed_tip_from_finalized(
                                     ms, cp, db) : 1;
        BIL_CHECK("bil/seedfin: REFUSE when coins_applied == tip_height",
                  r_equal_coins == 0 &&
                  active_chain_tip(&ms->chain_active) == NULL);

        /* Raise coins to N+1 for the install + remaining structural cases. */
        BIL_SET_APPLIED(N + 1);
    }
    return failures;
}

static int bil_seed_tip_refuse_mid_genesis(struct main_state *ms,
                                          const struct chain_params *cp,
                                          sqlite3 *db, struct uint256 *hashes,
                                          struct uint256 gen)
{
    int failures = 0;
    {
        /* (ii) a mid-chain link missing HAVE_DATA → refuse. Clear it, test,
         * restore it. */
        struct block_index *mid = block_map_find(&ms->map_block_index, &hashes[3]);
        uint32_t saved_status = mid ? mid->nStatus : 0;
        if (mid) mid->nStatus &= ~(uint32_t)BLOCK_HAVE_DATA;
        int r_nodata = db ? block_index_loader_seed_tip_from_finalized(
                                ms, cp, db) : 1;
        BIL_CHECK("bil/seedfin: REFUSE when a mid link lacks HAVE_DATA",
                  r_nodata == 0 && active_chain_tip(&ms->chain_active) == NULL);
        if (mid) mid->nStatus = saved_status;

        /* (iii) non-canonical genesis terminus → refuse. Re-point genesis's
         * stored hash to a NON-params value (height stays 0, HAVE_DATA set),
         * so the terminus memcmp fails. Restore after. */
        struct block_index *g0 = block_map_find(&ms->map_block_index, &hashes[0]);
        struct uint256 saved_g0 = g0 ? g0->hashBlock : gen;
        if (g0) {
            struct uint256 fake = gen; fake.data[0] ^= 0xFF;
            g0->hashBlock = fake;
            g0->phashBlock = &g0->hashBlock;
        }
        int r_nongen = db ? block_index_loader_seed_tip_from_finalized(
                                ms, cp, db) : 1;
        BIL_CHECK("bil/seedfin: REFUSE when terminus is non-canonical genesis",
                  r_nongen == 0 && active_chain_tip(&ms->chain_active) == NULL);
        if (g0) { g0->hashBlock = saved_g0; g0->phashBlock = &g0->hashBlock; }
    }
    return failures;
}

static int bil_seed_tip_install_and_extend(struct main_state *ms,
                                           const struct chain_params *cp,
                                           sqlite3 *db, struct uint256 *hashes,
                                           int N, struct block_index *tipN)
{
    int failures = 0;
    {
        /* (v) ALL preconditions hold → INSTALL h=N, cur_tip was NULL,
         * active_chain_tip() == tipN afterward. */
        int r_install = db ? block_index_loader_seed_tip_from_finalized(
                                 ms, cp, db) : 0;
        BIL_CHECK("bil/seedfin: INSTALL genesis-root h=N (cur_tip NULL)",
                  r_install == 1 &&
                  active_chain_tip(&ms->chain_active) == tipN &&
                  active_chain_height(&ms->chain_active) == N);

        /* (vi) extend-live-chain branch (cur_tip != NULL) still returns 1 and
         * lands pointer-equal. Reset the active tip DOWN to a live tip at N-2
         * (a forward-only rewind is allowed for repair installs), then the
         * seed's walk N..N-1 must land on the N-2 tip and re-install N. The
         * durable cursor is still at N from the install above. */
        {
            struct block_index *live = block_map_find(&ms->map_block_index,
                                                      &hashes[N - 2]);
            (void)chain_set_active_tip(ms, live, TIP_FROM_RESTORE,
                                       "bil_seedfin_extend_setup");
            BIL_SET_APPLIED(N + 1);
            int r_ext = (db && live)
                ? block_index_loader_seed_tip_from_finalized(ms, cp, db) : 0;
            BIL_CHECK("bil/seedfin: extend-live-chain branch installs h=N",
                      r_ext == 1 &&
                      active_chain_tip(&ms->chain_active) == tipN &&
                      active_chain_height(&ms->chain_active) == N);
        }

        #undef BIL_SET_APPLIED
    }
    return failures;
}

static int bil_seed_tip_oversized_walk(const struct chain_params *cp)
{
    int failures = 0;
    {
        /* (i) oversized walk (tip_height - 0 > MAX_GAP) → refuse. Isolated
         * store + stage, fresh ms, cur_tip NULL, a single tip node at a height
         * beyond the cap with a durable anchor there. The MAX_GAP bound check
         * fires BEFORE the walk — the load-bearing mainnet refusal. */
        {
            char dir2[256];
            test_fmt_tmpdir(dir2, sizeof(dir2), "bil_seedfin_big", "main");
            mkdir(dir2, 0755);
            progress_store_close();
            bool s2 = progress_store_open(dir2);
            sqlite3 *db2 = s2 ? progress_store_db() : NULL;

            struct main_state ms2;
            main_state_init(&ms2);
            bool tf2 = tip_finalize_stage_init(&ms2);

            int big_h = BLOCK_INDEX_LOADER_SEED_MAX_GAP + 10000; /* 60000 */
            struct uint256 bh;
            memset(&bh, 0, sizeof(bh));
            bh.data[0] = 0x77; bh.data[1] = 0xEE; bh.data[31] = 0xC2;
            struct block_index *bn = chainstate_insert_block_index(
                (struct chainstate *)&ms2, &bh);
            if (bn) {
                bn->nHeight = big_h;
                bn->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
                bn->hashBlock = bh; bn->phashBlock = &bn->hashBlock;
            }
            /* coins_applied = big_h+1 so ONLY the MAX_GAP cap can be the
             * refuser (the precondition would otherwise also refuse). */
            if (db2) {
                sqlite3_exec(db2, "BEGIN IMMEDIATE", NULL, NULL, NULL);
                coins_kv_set_applied_height_in_tx(db2, big_h + 1);
                sqlite3_exec(db2, "COMMIT", NULL, NULL, NULL);
            }
            bool anchor2 = db2 && tf2 &&
                tip_finalize_stage_seed_anchor(big_h, bh.data, true);
            int r_big = (db2 && anchor2)
                ? block_index_loader_seed_tip_from_finalized(&ms2, cp, db2) : 1;
            BIL_CHECK("bil/seedfin: REFUSE oversized walk (tip-0 > MAX_GAP)",
                      r_big == 0 && active_chain_tip(&ms2.chain_active) == NULL);

            tip_finalize_stage_shutdown();
            progress_store_close();
            main_state_free(&ms2);
            test_cleanup_tmpdir(dir2);
        }
    }
    return failures;
}

static int bil_seed_tip_finalized_case(void)
{
    int failures = 0;
    {
        chain_params_select(CHAIN_REGTEST);
        const struct chain_params *cp = chain_params_get();
        const struct uint256 gen = cp->consensus.hashGenesisBlock;

        char dir[256];
        mkdir("./test-tmp", 0755);
        test_fmt_tmpdir(dir, sizeof(dir), "bil_seedfin", "main");
        mkdir(dir, 0755);

        progress_store_close();
        bool store_ok = progress_store_open(dir);
        sqlite3 *db = store_ok ? progress_store_db() : NULL;
        BIL_CHECK("bil/seedfin: progress_store opens", store_ok && db);

        /* Build a synthetic regtest chain 0..N whose GENESIS hash is the real
         * params genesis (so the canonical-terminus check can pass), with the
         * rest of the chain HAVE_DATA + VALID_SCRIPTS + contiguous pprev. */
        const int N = 5;
        struct main_state ms;
        main_state_init(&ms);

        struct uint256 hashes[16];
        bil_seed_tip_build_chain(&ms, hashes, N, gen);
        struct block_index *tipN = block_map_find(&ms.map_block_index, &hashes[N]);

        failures += bil_seed_tip_anchor_refusals(&ms, cp, db, hashes, N);

        failures += bil_seed_tip_refuse_mid_genesis(&ms, cp, db, hashes, gen);

        failures += bil_seed_tip_install_and_extend(&ms, cp, db, hashes,
                                                    N, tipN);

        /* Tear down the shared cursor/stage before the isolated oversized-walk
         * case opens its own, so the big_h anchor cannot clobber the cases above. */
        tip_finalize_stage_shutdown();
        progress_store_close();
        main_state_free(&ms);
        test_cleanup_tmpdir(dir);

        failures += bil_seed_tip_oversized_walk(cp);

        chain_params_select(CHAIN_MAIN);
    }
    return failures;
}

static void bil_blocks_hydrate_tip_checks(struct main_state *ms,
                                          struct uint256 *hashes, int N,
                                          bool size_ok, bool *tip_ok,
                                          bool *valid_ok)
{
    {
        if (size_ok) {
            struct block_index *tip = block_map_find(&ms->map_block_index,
                                                     &hashes[N - 1]);
            int walk = 0;
            struct block_index *cur = tip;
            while (cur && walk < N + 5) { walk++; cur = cur->pprev; }
            *tip_ok = tip && tip->nHeight == N - 1 && walk == N;

            /* Honest validity: a mid entry is clamped to header-only TREE with
             * NO HAVE_DATA, even though the row stored SCRIPTS. */
            struct block_index *mid = block_map_find(&ms->map_block_index,
                                                     &hashes[N / 2]);
            *valid_ok = mid &&
                ((mid->nStatus & BLOCK_VALID_MASK) == BLOCK_VALID_TREE) &&
                !(mid->nStatus & BLOCK_HAVE_DATA) &&
                !(mid->nStatus & BLOCK_HAVE_UNDO);
        }
    }
}

static int bil_blocks_hydrate_case(void)
{
    int failures = 0;
    {
        const int N = 300;
        struct uint256 *hashes = malloc((size_t)N * sizeof(*hashes)); // raw-alloc-ok:test-fixture
        bool ok = (hashes != NULL);

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        ok = ok && (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;
        ok = ok && bih_create_blocks_table(ndb.db);

        struct uint256 zero;
        memset(&zero, 0, sizeof(zero));
        for (int h = 0; ok && h < N; h++) {
            const struct uint256 *prev = (h == 0) ? &zero : &hashes[h - 1];
            ok = bih_insert_header_row(ndb.db, h, prev, &hashes[h]);
        }

        struct main_state ms;
        main_state_init(&ms);

        ok = ok && load_block_index_from_blocks_table(&ndb, &ms).ok;
        bool size_ok = ok && (ms.map_block_index.size == (size_t)N);

        /* Tip present at height N-1 and pprev-walks N hops to the root. */
        bool tip_ok = false, valid_ok = false;
        bil_blocks_hydrate_tip_checks(&ms, hashes, N, size_ok, &tip_ok,
                                      &valid_ok);

        BIL_CHECK("bil: blocks-table hydrate loads N hash-linked headers",
                  size_ok && tip_ok);
        BIL_CHECK("bil: blocks-table hydrate clamps to header-only "
                  "(BLOCK_VALID_TREE, no HAVE_DATA)", valid_ok);

        main_state_free(&ms);
        if (ndb.db) sqlite3_close(ndb.db);
        free(hashes);
    }
    return failures;
}

static int bil_blocks_hydrate_liveness_case(void)
{
    int failures = 0;
    {
        const int N = 4096 + 64;
        struct uint256 *hashes = malloc((size_t)N * sizeof(*hashes)); // raw-alloc-ok:test-fixture
        bool ok = (hashes != NULL);

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        ok = ok && (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;
        ok = ok && bih_create_blocks_table(ndb.db);

        struct uint256 zero;
        memset(&zero, 0, sizeof(zero));
        for (int h = 0; ok && h < N; h++) {
            const struct uint256 *prev = (h == 0) ? &zero : &hashes[h - 1];
            ok = bih_insert_header_row(ndb.db, h, prev, &hashes[h]);
        }

        struct main_state ms;
        main_state_init(&ms);

        uint64_t marker_before = boot_progress_marker();
        ok = ok && load_block_index_from_blocks_table(&ndb, &ms).ok;
        BIL_CHECK("bil: blocks-table hydrate pumps boot-progress marker "
                  "(>4096 rows, watchdog liveness)",
                  ok && boot_progress_marker() > marker_before);

        main_state_free(&ms);
        if (ndb.db) sqlite3_close(ndb.db);
        free(hashes);
    }
    return failures;
}

static bool bil_blocks_hydrate_poison_row(struct node_db *ndb, int poison_h,
                                          bool ok)
{
    {
        /* Poison ONE row: rewrite its merkle_root so the stored hash no longer
         * hash-binds (the header re-serializes to a different PoW hash). The
         * `hash` column keeps its original value, so db_block_delete(that hash)
         * addresses exactly this row. */
        if (ok) {
            uint8_t bad[32];
            memset(bad, 0xEE, sizeof(bad));
            sqlite3_stmt *u = NULL;
            ok = (sqlite3_prepare_v2(ndb->db,
                    "UPDATE blocks SET merkle_root=? WHERE height=?",
                    -1, &u, NULL) == SQLITE_OK && u);
            if (ok) {
                sqlite3_bind_blob(u, 1, bad, 32, SQLITE_TRANSIENT);
                sqlite3_bind_int(u, 2, poison_h);
                ok = (sqlite3_step(u) == SQLITE_DONE);
                sqlite3_finalize(u);
            }
        }
    }
    return ok;
}

static bool bil_blocks_hydrate_row_gone(struct node_db *ndb, int poison_h)
{
    bool poison_gone_db = false;
    if (ndb->db) {
        sqlite3_stmt *c = NULL;
        if (sqlite3_prepare_v2(ndb->db,
                "SELECT COUNT(*) FROM blocks WHERE height=?",
                -1, &c, NULL) == SQLITE_OK && c) {
            sqlite3_bind_int(c, 1, poison_h);
            if (sqlite3_step(c) == SQLITE_ROW)
                poison_gone_db = (sqlite3_column_int(c, 0) == 0);
            sqlite3_finalize(c);
        }
    }
    return poison_gone_db;
}

static bool bil_blocks_hydrate_neighbours_ok(struct main_state *ms,
                                             struct uint256 *hashes,
                                             int poison_h)
{
    {
        /* A sampled surviving neighbour on each side is intact + header-only
         * (no HAVE_DATA fabricated). */
        struct block_index *below =
            block_map_find(&ms->map_block_index, &hashes[poison_h - 1]);
        struct block_index *above =
            block_map_find(&ms->map_block_index, &hashes[poison_h + 1]);
        bool neighbours_ok = below && above &&
            below->nHeight == poison_h - 1 && above->nHeight == poison_h + 1 &&
            !(below->nStatus & BLOCK_HAVE_DATA) &&
            !(above->nStatus & BLOCK_HAVE_DATA);
        return neighbours_ok;
    }
}

static int bil_blocks_hydrate_row_quarantine_case(void)
{
    int failures = 0;
    {
        const int N = 120;
        const int POISON_H = N / 2;
        struct uint256 *hashes = malloc((size_t)N * sizeof(*hashes)); // raw-alloc-ok:test-fixture
        bool ok = (hashes != NULL);

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        ok = ok && (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;
        ok = ok && bih_create_blocks_table(ndb.db);

        struct uint256 zero;
        memset(&zero, 0, sizeof(zero));
        for (int h = 0; ok && h < N; h++) {
            const struct uint256 *prev = (h == 0) ? &zero : &hashes[h - 1];
            ok = bih_insert_header_row(ndb.db, h, prev, &hashes[h]);
        }

        ok = bil_blocks_hydrate_poison_row(&ndb, POISON_H, ok);

        struct main_state ms;
        main_state_init(&ms);

        blocker_clear("block_index.blocks_hydrate_quarantine");
        int64_t q_before = block_index_blocks_hydrate_quarantined();

        /* The load must SUCCEED, quarantining exactly the one poisoned row. */
        bool loaded = ok && load_block_index_from_blocks_table(&ndb, &ms).ok;
        int64_t q_delta = block_index_blocks_hydrate_quarantined() - q_before;

        /* Exactly one row quarantined; the typed blocker is present. */
        bool counter_ok = loaded && (q_delta == 1);
        bool blocker_ok =
            blocker_exists("block_index.blocks_hydrate_quarantine");

        /* The poisoned height is absent from the map (never inserted) AND
         * purged from `blocks`; the remaining N-1 rows loaded. */
        bool poison_gone_map =
            (block_map_find(&ms.map_block_index, &hashes[POISON_H]) == NULL);
        bool remaining_ok = loaded && (ms.map_block_index.size == (size_t)(N - 1));

        bool poison_gone_db = bil_blocks_hydrate_row_gone(&ndb, POISON_H);
        bool neighbours_ok =
            bil_blocks_hydrate_neighbours_ok(&ms, hashes, POISON_H);

        BIL_CHECK("bil: blocks-table hydrate QUARANTINES one poisoned row + "
                  "continues (counter=1, blocker set)",
                  counter_ok && blocker_ok);
        BIL_CHECK("bil: quarantined row purged from map + `blocks`, remaining "
                  "rows intact",
                  poison_gone_map && poison_gone_db && remaining_ok &&
                  neighbours_ok);

        blocker_clear("block_index.blocks_hydrate_quarantine");
        main_state_free(&ms);
        if (ndb.db) sqlite3_close(ndb.db);
        free(hashes);
    }
    return failures;
}

static int bil_blocks_hydrate_all_poisoned_case(void)
{
    int failures = 0;
    {
        const int N = 8;
        struct uint256 *hashes = malloc((size_t)N * sizeof(*hashes)); // raw-alloc-ok:test-fixture
        bool ok = (hashes != NULL);

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        ok = ok && (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;
        ok = ok && bih_create_blocks_table(ndb.db);

        struct uint256 zero;
        memset(&zero, 0, sizeof(zero));
        for (int h = 0; ok && h < N; h++) {
            const struct uint256 *prev = (h == 0) ? &zero : &hashes[h - 1];
            ok = bih_insert_header_row(ndb.db, h, prev, &hashes[h]);
        }
        /* Poison EVERY row's merkle_root. */
        if (ok) {
            uint8_t bad[32];
            memset(bad, 0xEE, sizeof(bad));
            sqlite3_stmt *u = NULL;
            ok = (sqlite3_prepare_v2(ndb.db,
                    "UPDATE blocks SET merkle_root=?", -1, &u, NULL)
                    == SQLITE_OK && u);
            if (ok) {
                sqlite3_bind_blob(u, 1, bad, 32, SQLITE_TRANSIENT);
                ok = (sqlite3_step(u) == SQLITE_DONE);
                sqlite3_finalize(u);
            }
        }

        struct main_state ms;
        main_state_init(&ms);

        int64_t q_before = block_index_blocks_hydrate_quarantined();
        bool refused = ok && !load_block_index_from_blocks_table(&ndb, &ms).ok;
        int64_t q_delta = block_index_blocks_hydrate_quarantined() - q_before;
        bool empty_map = (ms.map_block_index.size == 0);

        BIL_CHECK("bil: all-poisoned blocks-table quarantines all rows, "
                  "returns 0-usable, empty map",
                  refused && q_delta == N && empty_map);

        blocker_clear("block_index.blocks_hydrate_quarantine");
        main_state_free(&ms);
        if (ndb.db) sqlite3_close(ndb.db);
        free(hashes);
    }
    return failures;
}

static bool bil_runtime_chain_build(struct main_state *ms,
                                    struct uint256 *hashes,
                                    struct block_index **bi_arr, int N,
                                    int POISON_H, bool ok)
{
    {
        for (int h = 0; ok && h < N; h++) {
            struct block_index *bi = chainstate_insert_block_index(
                (struct chainstate *)ms, &hashes[h]);
            ok = ok && (bi != NULL);
            if (bi) {
                bi->nHeight = h;
                bi->nStatus = (unsigned)BLOCK_VALID_TREE |
                    (h == POISON_H ? (unsigned)BLOCK_HAVE_DATA : 0u);
                if (h > 0)
                    bi->pprev = bi_arr[h - 1];
                bi_arr[h] = bi;
            }
        }
    }
    return ok;
}

static int bil_runtime_purge_row(struct node_db *ndb, struct main_state *ms,
                                 struct uint256 *hashes,
                                 struct block_index **bi_arr, int POISON_H,
                                 bool ok, int64_t q0)
{
    int failures = 0;
    {
        struct stage_repair_row_quarantine_result qr;
        memset(&qr, 0, sizeof(qr));
        bool purged = ok && stage_repair_quarantine_blocks_row(
            ndb, ms, POISON_H, &hashes[POISON_H], &qr);
        int64_t q_delta = stage_repair_runtime_row_quarantined() - q0;

        bool gone_db = bil_blocks_hydrate_row_gone(ndb, POISON_H);
        bool have_data_cleared = bi_arr[POISON_H] &&
            !(block_index_status_load(bi_arr[POISON_H]) & BLOCK_HAVE_DATA);
        bool blocker_ok =
            blocker_exists("block_index.runtime_row_quarantine");

        BIL_CHECK("bil/B3: runtime quarantine purges poisoned row (counter+1, "
                  "blocker set, HAVE_DATA cleared, row gone)",
                  purged && qr.quarantined && q_delta == 1 && gone_db &&
                  have_data_cleared && blocker_ok);
    }
    return failures;
}

static int bil_runtime_clean_row_refused(struct node_db *ndb,
                                         struct main_state *ms,
                                         struct uint256 *hashes, bool ok)
{
    int failures = 0;
    {
        /* REFUSE a clean row: calling on a still-valid neighbour must NOT delete
         * it and must NOT bump the counter (verdict OK). */
        int64_t q1 = stage_repair_runtime_row_quarantined();
        struct stage_repair_row_quarantine_result qr2;
        memset(&qr2, 0, sizeof(qr2));
        bool purged2 = ok && stage_repair_quarantine_blocks_row(
            ndb, ms, 1, &hashes[1], &qr2);
        bool clean_present = false;
        if (ndb->db) {
            sqlite3_stmt *c = NULL;
            if (sqlite3_prepare_v2(ndb->db,
                    "SELECT COUNT(*) FROM blocks WHERE height=?",
                    -1, &c, NULL) == SQLITE_OK && c) {
                sqlite3_bind_int(c, 1, 1);
                if (sqlite3_step(c) == SQLITE_ROW)
                    clean_present = (sqlite3_column_int(c, 0) == 1);
                sqlite3_finalize(c);
            }
        }
        BIL_CHECK("bil/B3: runtime quarantine REFUSES a clean row (no delete, "
                  "verdict OK)",
                  !purged2 && qr2.refused_clean &&
                  qr2.verdict == (int)BLOCK_ROW_VERIFY_OK &&
                  (stage_repair_runtime_row_quarantined() - q1) == 0 &&
                  clean_present);
    }
    return failures;
}

static int bil_runtime_height_fallback(struct node_db *ndb,
                                       struct main_state *ms,
                                       struct uint256 *hashes, bool ok)
{
    int failures = 0;
    {
        /* by_height FALLBACK: a poisoned row at height 4 whose stored `hash`
         * column is REWRITTEN to a non-canonical value X. Read-by-canonical-hash
         * finds nothing → the helper reads by height, verifies the stored header
         * against the canonical hash (mismatch), and deletes by height. */
        int64_t q2 = stage_repair_runtime_row_quarantined();
        bool okh = ok;
        if (okh) {
            uint8_t xhash[32];
            memset(xhash, 0x77, sizeof(xhash));
            uint8_t bad[32];
            memset(bad, 0xAB, sizeof(bad));
            sqlite3_stmt *u = NULL;
            okh = (sqlite3_prepare_v2(ndb->db,
                    "UPDATE blocks SET hash=?, merkle_root=? WHERE height=?",
                    -1, &u, NULL) == SQLITE_OK && u);
            if (okh) {
                sqlite3_bind_blob(u, 1, xhash, 32, SQLITE_TRANSIENT);
                sqlite3_bind_blob(u, 2, bad, 32, SQLITE_TRANSIENT);
                sqlite3_bind_int(u, 3, 4);
                okh = (sqlite3_step(u) == SQLITE_DONE);
                sqlite3_finalize(u);
            }
        }
        struct stage_repair_row_quarantine_result qr3;
        memset(&qr3, 0, sizeof(qr3));
        bool purged3 = okh && stage_repair_quarantine_blocks_row(
            ndb, ms, 4, &hashes[4], &qr3);
        bool gone4 = bil_blocks_hydrate_row_gone(ndb, 4);
        BIL_CHECK("bil/B3: runtime quarantine falls back to delete-by-height for "
                  "a non-canonical-hash poisoned row",
                  purged3 && qr3.quarantined && qr3.deleted_by_height &&
                  gone4 && (stage_repair_runtime_row_quarantined() - q2) == 1);
    }
    return failures;
}

static int bil_runtime_row_quarantine_case(void)
{
    int failures = 0;
    {
        const int N = 5;
        const int POISON_H = 2;
        struct uint256 hashes[5];

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        bool ok = (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;
        ok = ok && bih_create_blocks_table(ndb.db);

        struct uint256 zero;
        memset(&zero, 0, sizeof(zero));
        for (int h = 0; ok && h < N; h++) {
            const struct uint256 *prev = (h == 0) ? &zero : &hashes[h - 1];
            ok = bih_insert_header_row(ndb.db, h, prev, &hashes[h]);
        }

        /* Active chain over the SAME hashes; HAVE_DATA set on the poison row so
         * the quarantine's in-memory clear is observable. */
        struct main_state ms;
        main_state_init(&ms);
        struct block_index *bi_arr[5] = {0};
        ok = bil_runtime_chain_build(&ms, hashes, bi_arr, N, POISON_H, ok);
        ok = ok && active_chain_move_window_tip(&ms.chain_active, bi_arr[N - 1]);

        /* Poison the durable row at POISON_H: rewrite merkle_root so the stored
         * header no longer hash-binds to its `hash` column (== canonical). */
        ok = bil_blocks_hydrate_poison_row(&ndb, POISON_H, ok);

        blocker_clear("block_index.runtime_row_quarantine");
        int64_t q0 = stage_repair_runtime_row_quarantined();

        failures += bil_runtime_purge_row(&ndb, &ms, hashes, bi_arr,
                                          POISON_H, ok, q0);
        failures += bil_runtime_clean_row_refused(&ndb, &ms, hashes, ok);
        failures += bil_runtime_height_fallback(&ndb, &ms, hashes, ok);

        blocker_clear("block_index.runtime_row_quarantine");
        main_state_free(&ms);
        if (ndb.db) sqlite3_close(ndb.db);
    }
    return failures;
}

static int bil_local_oom_hydrate_refuses(struct node_db *ndb,
                                         struct main_state *ms)
{
    int failures = 0;
    int64_t q0 = block_index_blocks_hydrate_quarantined();
    zcl_alloc_fault_fail_nth("equihash_indices", 1);
    bool loaded = load_block_index_from_blocks_table(ndb, ms).ok;
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    BIL_CHECK("bil/local-oom: hydrate refuses and keeps the row",
              fired && !loaded && !bil_blocks_hydrate_row_gone(ndb, 1) &&
              block_index_blocks_hydrate_quarantined() == q0);
    return failures;
}

static int bil_local_oom_quarantine_refuses(struct node_db *ndb,
                                            struct main_state *ms,
                                            const struct uint256 *hash)
{
    int failures = 0;
    int64_t q0 = stage_repair_runtime_row_quarantined();
    struct stage_repair_row_quarantine_result qr;
    memset(&qr, 0, sizeof(qr));
    zcl_alloc_fault_fail_nth("equihash_indices", 1);
    bool purged = stage_repair_quarantine_blocks_row(ndb, ms, 1, hash, &qr);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    BIL_CHECK("bil/local-oom: runtime quarantine refuses and keeps the row",
              fired && !purged && qr.local_failure && !qr.quarantined &&
              !bil_blocks_hydrate_row_gone(ndb, 1) &&
              stage_repair_runtime_row_quarantined() == q0);

    memset(&qr, 0, sizeof(qr));
    purged = stage_repair_quarantine_blocks_row(ndb, ms, 1, hash, &qr);
    BIL_CHECK("bil/local-oom: with memory back the invalid row is purged",
              purged && qr.quarantined && bil_blocks_hydrate_row_gone(ndb, 1));
    return failures;
}

/* The full Equihash check running out of memory is no verdict on a durable row:
 * neither the hydrate nor the runtime quarantine may delete it. With memory back
 * the row gets its real verdict. */
static int bil_local_memory_failure_keeps_row_case(void)
{
    int failures = 0;
    struct rom_state_checkpoint low_cp;
    memset(&low_cp, 0, sizeof(low_cp));
    low_cp.height = 0; /* height 1 is above it, so the full check runs */
    checkpoints_set_rom_state_override_for_test(&low_cp);

    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    bool ok = (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
    ndb.open = ok;
    ok = ok && bih_create_blocks_table(ndb.db);
    struct uint256 zero;
    struct uint256 hash;
    memset(&zero, 0, sizeof(zero));
    ok = ok && bih_insert_row_with_solution(ndb.db, 1, &zero, &hash,
                                            MAX_SOLUTION_SIZE);
    BIL_CHECK("bil/local-oom: row with a full-size solution seeded", ok);

    struct main_state ms;
    main_state_init(&ms);
    if (ok) {
        failures += bil_local_oom_hydrate_refuses(&ndb, &ms);
        failures += bil_local_oom_quarantine_refuses(&ndb, &ms, &hash);
    }

    blocker_clear("block_index.runtime_row_quarantine");
    main_state_free(&ms);
    if (ndb.db) sqlite3_close(ndb.db);
    checkpoints_reset_rom_state_override_for_test();
    return failures;
}

static int bil_fast_restart_forward_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 20);

        struct uint256 tip_hash = make_test_hash(19);
        struct block_index *tip = block_map_find(&ms.map_block_index, &tip_hash);
        struct arith_uint256 correct_work = {0};
        bool ok = (tip != NULL);
        if (ok) correct_work = tip->nChainWork;

        /* Poison every entry's stored derived work to zero BEFORE saving, so the
         * flat carries garbage the forward pass must overwrite on load. */
        for (int h = 0; h < 20; h++) {
            struct uint256 hh = make_test_hash(h);
            struct block_index *pi = block_map_find(&ms.map_block_index, &hh);
            if (pi) memset(&pi->nChainWork, 0, sizeof(pi->nChainWork));
        }

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_reder", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);
        if (ok) save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);
        if (ok) ok = load_block_index_flat(tmpdir, &ms2).ok;

        struct arith_uint256 zero = {0};
        struct block_index *loaded =
            ok ? block_map_find(&ms2.map_block_index, &tip_hash) : NULL;
        bool rederived = loaded &&
            arith_uint256_compare(&loaded->nChainWork, &correct_work) == 0 &&
            arith_uint256_compare(&loaded->nChainWork, &zero) != 0;
        BIL_CHECK("bil: load re-derives stored work (no fast-restart skip)",
                  ok && rederived);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static bool bil_mine_anchor_header(struct block_index *anchor,
                                   struct block_header *hdr,
                                   struct uint256 *bound)
{
    block_header_init(hdr);
    hdr->nVersion = 4;
    if (anchor && anchor->pprev)
        hdr->hashPrevBlock = *anchor->pprev->phashBlock;
    hdr->nTime = 1000000 + 2 * 150;
    hdr->nBits = 0x1f07ffff;
    memcpy(hdr->nSolution, (const unsigned char[]){1, 2, 3, 4}, 4);
    hdr->nSolutionSize = 4;
    struct arith_uint256 target, hash_value;
    arith_uint256_set_compact(&target, hdr->nBits, NULL, NULL);
    bool mined = false;
    for (uint32_t tries = 0; tries < 2000000u && !mined; tries++) {
        hdr->nNonce.data[0] = (uint8_t)tries;
        hdr->nNonce.data[1] = (uint8_t)(tries >> 8);
        hdr->nNonce.data[2] = (uint8_t)(tries >> 16);
        block_header_get_hash(hdr, bound);
        uint256_to_arith(&hash_value, bound);
        mined = arith_uint256_compare(&hash_value, &target) <= 0;
    }
    return mined;
}

static bool bil_reorder_flat_rows(const char *dir)
{
    char path[512];
    if (snprintf(path, sizeof(path), "%s/block_index.bin", dir) >= (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "rb+");
    if (!f) return false;
    struct ssio_sidecar_header hdr;
    unsigned char body[4096];
    bool ok = fread(&hdr, sizeof(hdr), 1, f) == 1 &&
        memcmp(hdr.magic, BII_EMBEDDED_MAGIC, 4) == 0 &&
        hdr.body_size <= sizeof(body) &&
        hdr.body_size >= 8 + 3 * sizeof(struct block_index_flat) &&
        fread(body, 1, (size_t)hdr.body_size, f) == hdr.body_size;
    if (ok) {
        struct block_index_flat first, last;
        memcpy(&first, body + 8, sizeof(first));
        memcpy(&last, body + 8 + 2 * sizeof(last), sizeof(last));
        memcpy(body + 8, &last, sizeof(last));
        memcpy(body + 8 + 2 * sizeof(first), &first, sizeof(first));
        sha3_256(body, (size_t)hdr.body_size, hdr.body_sha3);
        ok = fseek(f, 0, SEEK_SET) == 0 &&
            fwrite(&hdr, sizeof(hdr), 1, f) == 1 &&
            fwrite(body, 1, (size_t)hdr.body_size, f) == hdr.body_size;
    }
    if (fclose(f) != 0) ok = false;
    return ok;
}

static bool bil_private_anchor_refusal(const char *dir)
{
    struct main_state state;
    main_state_init(&state);
    struct block_index_history_arena arena = {0};
    size_t before = 0, after = 0, ext_before = 0, ext_after = 0;
    block_index_history_test_release_counts(&before, &ext_before);
    zcl_alloc_fault_fail_next("flat forward pass");
    struct zcl_result failure = block_index_history_index_load(dir, &state, 3, &arena);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    block_index_history_test_release_counts(&after, &ext_after);
    bool ok = !failure.ok && fired && state.map_block_index.size == 0 &&
        !arena.rows && after == before + 1 && ext_after > ext_before;
    main_state_free(&state);
    block_index_history_arena_release(&arena);
    return ok;
}

static int bil_unordered_forward_case(const char *dir, const struct uint256 *tip,
                                      const struct arith_uint256 *ordered_work)
{
    int failures = 0;
    bool reordered = bil_reorder_flat_rows(dir);
    BIL_CHECK("bil: valid fixture rows reordered", reordered);
    struct main_state unordered;
    main_state_init(&unordered);
    struct zcl_result unordered_load = load_block_index_flat(dir, &unordered);
    struct uint256 h0 = make_test_hash(0), h1 = make_test_hash(1);
    struct block_index *u0 = block_map_find(&unordered.map_block_index, &h0);
    struct block_index *u1 = block_map_find(&unordered.map_block_index, &h1);
    struct block_index *u2 = block_map_find(&unordered.map_block_index, tip);
    BIL_CHECK("bil: unordered load restores parent links and work",
              reordered && unordered_load.ok && u0 && u1 && u2 &&
              u0->pprev == NULL && u1->pprev == u0 && u2->pprev == u1 &&
              arith_uint256_compare(&u2->nChainWork, ordered_work) == 0);
    main_state_free(&unordered);
    return failures;
}

/* The reordered three-row file is [height 2, height 1, height 0].
 * A resident duplicate removes the middle arena slot, but the two admitted
 * rows still invert across that gap and must take the sorted fallback. */
static int bil_duplicate_gap_forward_case(const char *dir)
{
    int failures = 0;
    struct main_state dst;
    main_state_init(&dst);
    struct block_index resident;
    block_index_init(&resident);
    resident.hashBlock = make_test_hash(1);
    resident.phashBlock = &resident.hashBlock;
    resident.nHeight = 1;
    resident.nBits = 0x1f07ffff;
    resident.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    bool inserted = block_map_insert(&dst.map_block_index, &resident.hashBlock, &resident);
    zcl_alloc_fault_fail_next("flat forward pass");
    struct zcl_result result = load_block_index_flat(dir, &dst);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    BIL_CHECK("bil: unordered admitted rows across duplicate use sorted fallback",
              inserted && !result.ok && result.code == -12 && fired &&
              dst.map_block_index.size == 1 &&
              block_map_find(&dst.map_block_index, &resident.hashBlock) == &resident);
    main_state_free(&dst);
    return failures;
}

static int bil_forward_allocation_case(void)
{
    int failures = 0;
    {
        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_alloc", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);
        struct main_state src, dst;
        main_state_init(&src);
        build_synthetic_chain(&src, 3);
        const unsigned char solution[4] = {1, 2, 3, 4};
        struct block_index *anchor = block_map_find(&src.map_block_index,
                                                    &(struct uint256){.data = {2, 0, 0, 0xAA}});
        struct block_header hdr;
        struct uint256 bound;
        bool mined = bil_mine_anchor_header(anchor, &hdr, &bound);
        BIL_CHECK("bil: anchor header meets proof-of-work target", mined);
        if (anchor) {
            anchor->hashBlock = bound;
            anchor->phashBlock = &anchor->hashBlock;
        }
        BIL_CHECK("bil: hash-bound anchor extension allocated",
                  mined && anchor && block_index_set_hdrext(
                      anchor, &hdr.hashMerkleRoot, &hdr.nNonce,
                      solution, sizeof(solution)) &&
                  block_index_flat_anchor_prepare(&src).ok);
        struct zcl_result saved = save_block_index_flat_identity(tmpdir, &src, NULL);
        BIL_CHECK("bil: allocation fixture saved", saved.ok);
        block_index_hdrext_free(anchor);
        main_state_free(&src);
        struct main_state anchor_dst;
        main_state_init(&anchor_dst);
        zcl_alloc_fault_fail_next("flat forward pass");
        struct zcl_result anchor_load = load_block_index_flat(tmpdir, &anchor_dst);
        bool sorted_skipped_alloc = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        BIL_CHECK("bil: ordered load requires no forward array",
                  anchor_load.ok && sorted_skipped_alloc);
        struct block_index *loaded_anchor = block_map_find(
            &anchor_dst.map_block_index, &bound);
        size_t loaded_solution_len = 0;
        const unsigned char *loaded_solution = loaded_anchor
            ? block_index_solution(loaded_anchor, &loaded_solution_len) : NULL;
        BIL_CHECK("bil: hash-bound anchor trailer round-trips",
                  anchor_load.ok && loaded_anchor &&
                  loaded_solution_len == sizeof(solution) && loaded_solution &&
                  memcmp(loaded_solution, solution, sizeof(solution)) == 0);
        struct arith_uint256 ordered_work = {0};
        if (loaded_anchor) ordered_work = loaded_anchor->nChainWork;
        main_state_free(&anchor_dst);
        failures += bil_unordered_forward_case(tmpdir, &bound, &ordered_work);
        failures += bil_duplicate_gap_forward_case(tmpdir);
        BIL_CHECK("bil: private forward refusal releases anchored extension and arena",
                  bil_private_anchor_refusal(tmpdir));
        main_state_init(&dst);
        struct block_index resident;
        block_index_init(&resident);
        resident.hashBlock = make_test_hash(99);
        resident.phashBlock = &resident.hashBlock;
        resident.nHeight = 99;
        BIL_CHECK("bil: resident entry fixture inserted",
                  block_map_insert(&dst.map_block_index, &resident.hashBlock, &resident));
        zcl_alloc_fault_fail_next("flat forward pass");
        struct zcl_result r = load_block_index_flat(tmpdir, &dst);
        bool fired = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        BIL_CHECK("bil: forward-pass allocation failure refuses load", !r.ok && fired);
        BIL_CHECK("bil: allocation failure publishes no best header",
                  dst.pindex_best_header == NULL);
        struct block_index_flat_identity identity;
        BIL_CHECK("bil: allocation failure retains no verified identity",
                  !block_index_flat_verified_identity(tmpdir, &identity));
        BIL_CHECK("bil: rollback preserves only usable resident entries",
                  dst.map_block_index.size == 1 &&
                  block_map_find(&dst.map_block_index, &resident.hashBlock) == &resident &&
                  resident.nHeight == 99);
        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&dst);
    }
    return failures;
}

static int bil_failed_bit_policy_unit_case(void)
{
    int failures = 0;
    {
        /* Below checkpoint (h=100, ckpt=1000): STRIP, no marker. */
        struct block_index bi;
        block_index_init(&bi);
        bi.nHeight = 100;
        bi.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA | BLOCK_FAILED_VALID;
        int64_t before_strip = block_index_failed_bits_stripped();
        enum block_index_failure_trust_action a1 =
            block_index_apply_persisted_failure_trust(&bi, 1000);
        bool strip_ok = (a1 == BLOCK_FAILURE_TRUST_STRIPPED) &&
                        !(bi.nStatus & BLOCK_FAILED_MASK) &&
                        !(bi.nStatus & BLOCK_REVALIDATE_PENDING) &&
                        /* validity level + HAVE bit preserved (no weakening) */
                        (bi.nStatus & BLOCK_VALID_MASK) == BLOCK_VALID_SCRIPTS &&
                        (bi.nStatus & BLOCK_HAVE_DATA) &&
                        block_index_failed_bits_stripped() == before_strip + 1;
        BIL_CHECK("bil: policy strips FAILED below the ROM checkpoint", strip_ok);

        /* Above checkpoint (h=2000, ckpt=1000): DEMOTE to a candidate. */
        struct block_index bi2;
        block_index_init(&bi2);
        bi2.nHeight = 2000;
        bi2.nStatus = BLOCK_VALID_TREE | BLOCK_FAILED_CHILD;
        int64_t before_demote = block_index_failed_bits_demoted();
        enum block_index_failure_trust_action a2 =
            block_index_apply_persisted_failure_trust(&bi2, 1000);
        bool demote_ok = (a2 == BLOCK_FAILURE_TRUST_DEMOTED) &&
                         !(bi2.nStatus & BLOCK_FAILED_MASK) &&
                         (bi2.nStatus & BLOCK_REVALIDATE_PENDING) &&
                         !block_has_any_failure(&bi2) &&      /* selectable */
                         block_is_revalidation_pending(&bi2) &&
                         (bi2.nStatus & BLOCK_VALID_MASK) == BLOCK_VALID_TREE &&
                         block_index_failed_bits_demoted() == before_demote + 1;
        BIL_CHECK("bil: policy demotes FAILED above the checkpoint to a "
                  "revalidation candidate", demote_ok);

        /* No persisted verdict + a stale round-tripped marker → NONE, marker
         * self-clears, no counter movement, other bits untouched. */
        struct block_index bi3;
        block_index_init(&bi3);
        bi3.nHeight = 2000;
        bi3.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA |
                      BLOCK_REVALIDATE_PENDING;
        enum block_index_failure_trust_action a3 =
            block_index_apply_persisted_failure_trust(&bi3, 1000);
        bool none_ok = (a3 == BLOCK_FAILURE_TRUST_NONE) &&
                       !(bi3.nStatus & BLOCK_REVALIDATE_PENDING) &&
                       bi3.nStatus == (unsigned)(BLOCK_VALID_SCRIPTS |
                                                 BLOCK_HAVE_DATA);
        BIL_CHECK("bil: policy clears a stale round-tripped marker when no "
                  "FAILED bit is present", none_ok);
    }
    return failures;
}

static int bil_failed_bit_flat_low_checkpoint_case(void)
{
    int failures = 0;
    {
        struct rom_state_checkpoint ov;
        memset(&ov, 0, sizeof(ov));
        ov.height = 10;   /* tip h=49 sits ABOVE this */
        checkpoints_set_rom_state_override_for_test(&ov);

        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 50);

        /* Stamp a STALE FAILED_VALID on the best-chain tip (h=49). */
        struct uint256 tip_hash = make_test_hash(49);
        struct block_index *tip = block_map_find(&ms.map_block_index, &tip_hash);
        bool ok = (tip != NULL);
        if (ok) tip->nStatus |= BLOCK_FAILED_VALID;

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_demote", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);
        if (ok) save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);
        if (ok) ok = load_block_index_flat(tmpdir, &ms2).ok;

        struct block_index *loaded =
            ok ? block_map_find(&ms2.map_block_index, &tip_hash) : NULL;
        bool demoted = loaded &&
            !(loaded->nStatus & BLOCK_FAILED_MASK) &&
            block_is_revalidation_pending(loaded) &&
            !block_has_any_failure(loaded);

        /* The demoted tip is now the most-work selection. */
        struct block_index *sel =
            ok ? select_most_work_eligible(&ms2.chain_active,
                                           &ms2.map_block_index, NULL) : NULL;
        bool selected = (sel == loaded);

        BIL_CHECK("bil: flat loader demotes a stale FAILED tip above the "
                  "checkpoint and it becomes selectable", demoted && selected);

        checkpoints_reset_rom_state_override_for_test();
        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static int bil_failed_bit_flat_default_case(void)
{
    int failures = 0;
    {
        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 40);

        struct uint256 tip_hash = make_test_hash(39);
        struct block_index *tip = block_map_find(&ms.map_block_index, &tip_hash);
        bool ok = (tip != NULL);
        if (ok) tip->nStatus |= BLOCK_FAILED_VALID;

        char tmpdir[256];
        snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/%d_bil_strip", getpid());
        mkdir("./test-tmp", 0755);
        mkdir(tmpdir, 0755);
        if (ok) save_block_index_flat(tmpdir, &ms);

        struct main_state ms2;
        main_state_init(&ms2);
        if (ok) ok = load_block_index_flat(tmpdir, &ms2).ok;

        struct block_index *loaded =
            ok ? block_map_find(&ms2.map_block_index, &tip_hash) : NULL;
        bool stripped = loaded &&
            !(loaded->nStatus & BLOCK_FAILED_MASK) &&
            !block_is_revalidation_pending(loaded) &&   /* below ckpt = no marker */
            !block_has_any_failure(loaded);
        struct block_index *sel =
            ok ? select_most_work_eligible(&ms2.chain_active,
                                           &ms2.map_block_index, NULL) : NULL;
        bool selected = (sel == loaded);
        BIL_CHECK("bil: flat loader strips a stale FAILED tip below the default "
                  "checkpoint and it becomes selectable", stripped && selected);

        char path[512];
        snprintf(path, sizeof(path), "%s/block_index.bin", tmpdir);
        unlink(path);
        bil_test_unlink_arena(tmpdir);
        rmdir(tmpdir);
        main_state_free(&ms);
        main_state_free(&ms2);
    }
    return failures;
}

static int bil_failed_bit_sqlite_case(void)
{
    int failures = 0;
    {
        struct rom_state_checkpoint ov;
        memset(&ov, 0, sizeof(ov));
        ov.height = 10;
        checkpoints_set_rom_state_override_for_test(&ov);

        struct main_state ms;
        main_state_init(&ms);
        build_synthetic_chain(&ms, 1200);

        struct uint256 tip_hash = make_test_hash(1199);
        struct block_index *tip = block_map_find(&ms.map_block_index, &tip_hash);
        bool ok = (tip != NULL);
        if (ok) tip->nStatus |= BLOCK_FAILED_VALID;

        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        ok = ok && (sqlite3_open(":memory:", &ndb.db) == SQLITE_OK);
        ndb.open = ok;
        if (ok) {
            sqlite3_exec(ndb.db,
                "CREATE TABLE block_index_cache ("
                "hash BLOB PRIMARY KEY,prev_hash BLOB,height INTEGER,"
                "n_bits INTEGER,n_time INTEGER,n_version INTEGER,"
                "n_status INTEGER,n_file INTEGER,n_data_pos INTEGER,"
                "n_undo_pos INTEGER,n_tx INTEGER,chain_work BLOB,"
                "n_cached_branch_id INTEGER,n_chain_tx INTEGER)",
                NULL, NULL, NULL);
            save_block_index_recent(&ndb, &ms);

            struct main_state ms2;
            main_state_init(&ms2);
            ok = load_block_index_sqlite(&ndb, &ms2).ok;

            struct block_index *loaded =
                ok ? block_map_find(&ms2.map_block_index, &tip_hash) : NULL;
            bool demoted = loaded &&
                !(loaded->nStatus & BLOCK_FAILED_MASK) &&
                block_is_revalidation_pending(loaded) &&
                !block_has_any_failure(loaded);
            BIL_CHECK("bil: SQLite loader demotes a stale FAILED tip above the "
                      "checkpoint", ok && demoted);

            main_state_free(&ms2);
            sqlite3_close(ndb.db);
        }
        checkpoints_reset_rom_state_override_for_test();
        main_state_free(&ms);
    }
    return failures;
}

/* Resident-set figures in KiB from /proc/self/status; 0 where unavailable. */
static long bil_status_kib(const char *key)
{
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp)
        return 0;
    char line[256];
    long kib = 0;
    size_t klen = strlen(key);
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, key, klen) == 0 && line[klen] == ':') {
            kib = strtol(line + klen + 1, NULL, 10);
            break;
        }
    }
    fclose(fp);
    return kib;
}

/* Writes `rows` height-chained rows to dir/block_index.bin. */
static bool bil_peak_write_fixture(const char *dir, int rows)
{
    struct main_state ms;
    main_state_init(&ms);
    struct block_index *prev = NULL;
    for (int h = 0; h < rows; h++) {
        struct uint256 hash = make_test_hash(h);
        struct block_index *pi =
            chainstate_insert_block_index((struct chainstate *)&ms, &hash);
        if (!pi) {
            main_state_free(&ms);
            return false;
        }
        pi->nHeight = h;
        pi->nBits = 0x1f07ffff;
        pi->nTime = 1000000 + (uint32_t)h * 150;
        pi->nVersion = 4;
        pi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        pi->nTx = 1;
        pi->nFile = h / 1000;
        pi->nDataPos = (uint32_t)h * 2048u;
        pi->pprev = prev;
        pi->nChainTx = prev ? prev->nChainTx + 1 : 1;
        prev = pi;
    }
    save_block_index_flat(dir, &ms);
    main_state_free(&ms);
    return true;
}

/* Walks the loaded chain: every row above height 0 must sit at its own height
 * and link pprev to the row at height-1. The link pass reads the rows the
 * release applies to, so a bad link here is the observable symptom. */
static bool bil_peak_pprev_linked(struct main_state *ms, int rows)
{
    for (int h = 1; h < rows; h++) {
        struct uint256 hash = make_test_hash(h);
        struct uint256 prev_hash = make_test_hash(h - 1);
        struct block_index *pi = block_map_find(&ms->map_block_index, &hash);
        struct block_index *pp =
            block_map_find(&ms->map_block_index, &prev_hash);
        if (!pi || !pp || pi->nHeight != h || pi->pprev != pp)
            return false;
    }
    return true;
}

/* Loads the fixture in this (forked) process and reports peak growth. */
static int bil_peak_load_child(const char *dir, int rows, int out_fd)
{
    long rss_before = bil_status_kib("VmRSS");
    struct main_state ms;
    main_state_init(&ms);
    bool ok = load_block_index_flat(dir, &ms).ok &&
              ms.map_block_index.size == (size_t)rows;
    long hwm = bil_status_kib("VmHWM");
    long growth = hwm > rss_before ? hwm - rss_before : 0;
    bool linked = ok && bil_peak_pprev_linked(&ms, rows);
    char msg[96];
    int n = snprintf(msg, sizeof(msg), "%d %d %ld\n", ok ? 1 : 0,
                     linked ? 1 : 0, growth);
    main_state_free(&ms); /* after the peak is read, so it cannot lower it */
    return n > 0 && write(out_fd, msg, (size_t)n) == n ? 0 : 1;
}

/* Exit status of a forked child, or -1 if it did not exit normally. */
static int bil_peak_wait_code(pid_t pid)
{
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st))
        return -1;
    return WEXITSTATUS(st);
}

static bool bil_peak_wait_ok(pid_t pid)
{
    return bil_peak_wait_code(pid) == 0;
}

/* Reads the loader child's one-line report, then reaps it. */
static void bil_peak_collect(pid_t loader, int rfd, int *loaded, int *linked,
                             long *growth_kib)
{
    char msg[96] = {0};
    ssize_t got = read(rfd, msg, sizeof(msg) - 1);
    close(rfd);
    bool exited = bil_peak_wait_ok(loader);
    if (exited && got > 0)
        sscanf(msg, "%d %d %ld", loaded, linked, growth_kib);
}

/* Boot peak of the flat loader on an isolated fixture. ZCL_BLOCK_INDEX_PEAK_ROWS
 * sets the row count (default 140000, enough for each row pass to cross the
 * 64K-row release stride twice); growth of the loading process's VmHWM over
 * its pre-load VmRSS is printed as a [peak] line. Each phase runs in its own
 * forked child so the figure excludes fixture construction. */
static int bil_flat_boot_peak_case(void)
{
    int failures = 0;
    const char *env = getenv("ZCL_BLOCK_INDEX_PEAK_ROWS");
    int rows = env ? atoi(env) : 140000;
    if (rows < 100)
        rows = 100;
    char dir[256];
    snprintf(dir, sizeof(dir), "./test-tmp/%d_bil_peak", getpid());
    mkdir("./test-tmp", 0755);
    mkdir(dir, 0755);

    fflush(NULL);
    pid_t writer = fork();
    if (writer == 0)
        _exit(bil_peak_write_fixture(dir, rows) ? 0 : 1);
    bool written = writer > 0 && bil_peak_wait_ok(writer);

    int fds[2];
    bool piped = written && pipe(fds) == 0;
    pid_t loader = piped ? fork() : -1;
    if (piped && loader < 0) {
        close(fds[0]);
        close(fds[1]);
    }
    if (loader == 0) {
        close(fds[0]);
        _exit(bil_peak_load_child(dir, rows, fds[1]));
    }
    int loaded = 0;
    int linked = 0;
    long growth_kib = 0;
    if (loader > 0) {
        close(fds[1]);
        bil_peak_collect(loader, fds[0], &loaded, &linked, &growth_kib);
    }
    printf("[peak] flat load rows=%d growth_kib=%ld\n", rows, growth_kib);
    BIL_CHECK("bil: flat boot-peak child loads every fixture row",
              written && loaded == 1);
    BIL_CHECK("bil: flat boot-peak child links every row to its height-1 parent",
              written && linked == 1);

    char path[512];
    snprintf(path, sizeof(path), "%s/block_index.bin", dir);
    unlink(path);
    bil_test_unlink_arena(dir);
    rmdir(dir);
    return failures;
}

#if defined(__linux__)
/* Present bit (bit 63) of each of `pages` virtual pages from base, read from
 * /proc/self/pagemap. The kernel reports the page-table state per page, so a
 * single released page is visible. Returns false when pagemap is unreadable. */
static bool bil_pages_present(const uint8_t *base, size_t pages, size_t pg,
                              bool *present)
{
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0)
        return false;
    bool ok = true;
    for (size_t i = 0; i < pages && ok; i++) {
        uint64_t entry = 0;
        off_t at = (off_t)(((uintptr_t)base / pg + i) * sizeof(entry));
        ok = pread(fd, &entry, sizeof(entry), at) == (ssize_t)sizeof(entry);
        present[i] = (entry >> 63) & 1u;
    }
    close(fd);
    return ok;
}

/* Exit bits for the pagemap state of an all-touched mapping after the first
 * `dropped` bytes (the page-aligned consumed prefix, not the returned boundary)
 * were released: 1 pagemap unreadable, 4 a page below dropped is still present,
 * 16 a page at or above dropped is no longer present. */
static int bil_release_pagemap_bits(const uint8_t *base, size_t size,
                                    size_t dropped, size_t pg)
{
    bool present[16];
    size_t pages = size / pg;
    if (pages > sizeof(present) / sizeof(present[0]) ||
        !bil_pages_present(base, pages, pg, present))
        return 1;
    int code = 0;
    for (size_t i = 0; i < pages; i++) {
        if (i * pg < dropped && present[i])
            code |= 4;
        if (i * pg >= dropped && !present[i])
            code |= 16;
    }
    return code;
}
#endif

/* Release child: maps the fixture, touches every page, drops a consumed prefix
 * and reads the whole file back. Exit bits: 1 setup failed, 2 boundary wrong,
 * 4 a page below the boundary is still present (Linux), 8 bytes differ from
 * the fixture, 16 a page at or above the boundary was dropped (Linux). */
static int bil_release_child(const char *path, const uint8_t *expected,
                             size_t size)
{
    long page_l = sysconf(_SC_PAGESIZE);
    if (page_l <= 0)
        return 1;
    size_t pg = (size_t)page_l;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 1;
    struct platform_read_mapping m;
    platform_read_mapping_init(&m);
    if (!platform_read_mapping_open(&m, fd, size)) {
        close(fd);
        return 1;
    }
    volatile uint8_t sink = 0;
    for (size_t off = 0; off < size; off += pg)
        sink = (uint8_t)(sink ^ m.data[off]);
    (void)sink;
    size_t consumed = 5 * pg + 100;
    size_t released = platform_read_mapping_release_below(&m, 0, consumed);
    int code = 0;
#if defined(__linux__)
    if (released == 0 || released % pg != 0 || released > consumed)
        code |= 2;
    code |= bil_release_pagemap_bits(m.data, size, consumed - consumed % pg,
                                     pg);
#else
    if (released != 0)
        code |= 2;
#endif
    if (memcmp(m.data, expected, size) != 0)
        code |= 8;
    platform_read_mapping_close(&m);
    close(fd);
    return code;
}

static bool bil_release_write(const char *path, const uint8_t *expected,
                              size_t size)
{
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    bool wrote = fwrite(expected, 1, size, fp) == size;
    return fclose(fp) == 0 && wrote;
}

/* Forks the release child over the fixture; its exit bits, or -1. */
static int bil_release_fork(const char *path, const uint8_t *expected,
                            size_t size)
{
    fflush(NULL);
    pid_t child = fork();
    if (child == 0)
        _exit(bil_release_child(path, expected, size));
    return child > 0 ? bil_peak_wait_code(child) : -1;
}

/* A multi-page file with every page touched and a consumed prefix released:
 * the boundary is page-aligned and no larger than consumed, pagemap shows the
 * released pages not present and the rest present (Linux), and the file reads back byte for
 * byte. The child is forked so its mappings are its own. */
static int bil_release_direct_case(void)
{
    int failures = 0;
    long page_l = sysconf(_SC_PAGESIZE);
    if (page_l <= 0) {
        BIL_CHECK("bil: release test has a page size", false);
        return failures;
    }
    size_t size = 8 * (size_t)page_l;
    uint8_t *expected = malloc(size);
    char dir[PATH_MAX];
    if (!expected || !test_mkdtemp(dir, sizeof(dir), "bil_release")) {
        free(expected);
        BIL_CHECK("bil: release test fixture directory", false);
        return failures;
    }
    for (size_t i = 0; i < size; i++)
        expected[i] = (uint8_t)(i * 131u + (i >> 12) * 7u + 1u);
    char path[PATH_MAX + 32];
    int n = snprintf(path, sizeof(path), "%s/release.bin", dir);
    bool wrote = n > 0 && (size_t)n < sizeof(path) &&
                 bil_release_write(path, expected, size);
    int code = wrote ? bil_release_fork(path, expected, size) : -1;
    bool mapped = code >= 0 && !(code & 1);
    BIL_CHECK("bil: release child maps and touches every page", mapped);
    BIL_CHECK("bil: release returns a page-aligned boundary no larger than consumed",
              mapped && !(code & 2));
    BIL_CHECK("bil: released pages are not present in pagemap (Linux)",
              mapped && !(code & 4));
    BIL_CHECK("bil: touched pages at or above the boundary stay present (Linux)",
              mapped && !(code & 16));
    BIL_CHECK("bil: released range reads back the exact file bytes",
              mapped && !(code & 8));
    unlink(path);
    bil_test_unlink_arena(dir);
    rmdir(dir);
    free(expected);
    return failures;
}

static int bil_flat_private_identity_case(const char *dir)
{
    int failures = 0;
    struct block_index_flat_identity before = {0}, after = {0};
    bool identity_before = block_index_flat_verified_identity(dir, &before);
    struct main_state isolated; main_state_init(&isolated);
    struct block_index_history_arena arena = {0};
    bool zero = !block_index_history_index_load(dir, &isolated, 0, &arena).ok;
    bool bounded = !block_index_history_index_load(dir, &isolated, 1, &arena).ok &&
        isolated.map_block_index.size == 0;
    bool after_refusal = block_index_flat_verified_identity(dir, &after) &&
        !memcmp(&before, &after, sizeof(before));
    bool private_ok = block_index_history_index_load(dir, &isolated, 2, &arena).ok;
    bool nonempty = !block_index_history_index_load(dir, &isolated, 2, &arena).ok;
    bool after_success = block_index_flat_verified_identity(dir, &after) &&
        !memcmp(&before, &after, sizeof(before));
    BIL_CHECK("bil: private history index bounds and identity isolation",
              identity_before && zero && bounded && after_refusal && private_ok && nonempty && after_success);
    main_state_free(&isolated);
    block_index_history_arena_release(&arena);
    return failures;
}

/* The first flat row duplicates a resident parent. Its arena slot is not
 * admitted, so the following child must resolve the resident map entry. */
static int bil_flat_resident_parent_case(void)
{
    int failures = 0;
    char dir[PATH_MAX], path[PATH_MAX + 32];
    if (!test_mkdtemp(dir, sizeof(dir), "bil_resident_parent")) {
        BIL_CHECK("bil: resident-parent fixture directory", false);
        return failures;
    }
    struct main_state src, dst;
    main_state_init(&src);
    main_state_init(&dst);
    build_synthetic_chain(&src, 2);
    bool written = save_block_index_flat_identity(dir, &src, NULL).ok;
    struct block_index resident;
    block_index_init(&resident);
    resident.hashBlock = make_test_hash(0);
    resident.phashBlock = &resident.hashBlock;
    resident.nHeight = 0;
    resident.nBits = 0x1f07ffff;
    resident.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    bool inserted = block_map_insert(&dst.map_block_index, &resident.hashBlock, &resident);
    bool loaded = written && inserted && load_block_index_flat(dir, &dst).ok;
    struct uint256 child_hash = make_test_hash(1);
    struct block_index *child = block_map_find(&dst.map_block_index, &child_hash);
    BIL_CHECK("bil: adjacent duplicate resolves the existing resident parent",
              loaded && block_map_find(&dst.map_block_index, &resident.hashBlock) == &resident &&
              child && child->pprev == &resident);
    main_state_free(&dst);
    main_state_free(&src);
    snprintf(path, sizeof(path), "%s/block_index.bin", dir);
    unlink(path);
    bil_test_unlink_arena(dir);
    rmdir(dir);
    return failures;
}

static int bil_flat_budget_case(void)
{
    int failures = 0;
    char dir[PATH_MAX], path[PATH_MAX + 32];
    if (!test_mkdtemp(dir, sizeof(dir), "bil_budget")) {
        BIL_CHECK("bil: budget fixture directory", false);
        return failures;
    }
    struct main_state src, dst;
    main_state_init(&src); main_state_init(&dst);
    build_synthetic_chain(&src, 2);
    struct block_index_flat_identity saved, observed;
    bool written = save_block_index_flat_identity(dir, &src, &saved).ok;
    struct zcl_result small = load_block_index_flat_bounded(dir, &dst, 1);
    BIL_CHECK("bil: row budget refuses before map mutation and identity",
              written && !small.ok && dst.map_block_index.size == 0 &&
              dst.map_block_index.capacity == 0 && !block_index_flat_verified_identity(dir, &observed));
    bool loaded = load_block_index_flat_bounded(dir, &dst, 2).ok;
    struct uint256 h0 = {{0}}, h1 = {{0}};
    h0.data[3] = 0xaa; h1.data[0] = 1; h1.data[3] = 0xaa;
    struct block_index *g = block_map_find(&dst.map_block_index, &h0);
    struct block_index *p = block_map_find(&dst.map_block_index, &h1);
    BIL_CHECK("bil: sufficient budget loads verified linked rows", loaded && g && p && p->pprev == g &&
              dst.map_block_index.size == 2 && block_index_flat_verified_identity(dir, &observed));
    failures += bil_flat_private_identity_case(dir);
    main_state_free(&dst);
    main_state_init(&dst);
    snprintf(path, sizeof(path), "%s/block_index.bin", dir);
    int fd = open(path, O_WRONLY | O_TRUNC);
    bool truncated = fd >= 0 && close(fd) == 0;
    BIL_CHECK("bil: budgeted load still refuses malformed file", truncated &&
              !load_block_index_flat_bounded(dir, &dst, 2).ok && dst.map_block_index.size == 0 &&
              !block_index_flat_verified_identity(dir, &observed));
    main_state_free(&dst); main_state_free(&src);
    unlink(path);
    bil_test_unlink_arena(dir);
    rmdir(dir);
    return failures;
}

/* A synthetic 29-header archive uses the real flat loader and blk framing. */
static bool bil_history_write_header(FILE *f, const struct block_header *header, unsigned *offset)
{
    struct byte_stream s;
    stream_init(&s, 2048);
    bool ok = block_header_serialize(header, &s) && s.size <= UINT32_MAX;
    long pos = ftell(f);
    uint32_t len = (uint32_t)s.size;
    const uint8_t framing[] = {0x24, 0xe9, 0x27, 0x64,
        (uint8_t)len, (uint8_t)(len >> 8), (uint8_t)(len >> 16), (uint8_t)(len >> 24)};
    ok = ok && pos >= 0 && (unsigned long)pos <= UINT_MAX - 8 &&
        fwrite(framing, 1, sizeof(framing), f) == sizeof(framing) && fwrite(s.data, 1, s.size, f) == s.size;
    if (ok) *offset = (unsigned)pos + 8;
    stream_free(&s);
    return ok;
}

/* The normal flat loader checks each row's target; mine easy regtest hashes. */
static bool bil_history_mine(struct block_header *header, struct uint256 *hash)
{
    struct arith_uint256 target, value;
    arith_uint256_set_compact(&target, header->nBits, NULL, NULL);
    for (uint32_t nonce = 0; nonce < 4096; nonce++) {
        header->nNonce.data[0] = (uint8_t)nonce;
        header->nNonce.data[1] = (uint8_t)(nonce >> 8);
        block_header_get_hash(header, hash);
        uint256_to_arith(&value, hash);
        if (arith_uint256_compare(&value, &target) <= 0) return true;
    }
    return false;
}

static struct block_index *bil_history_row(FILE *f, struct main_state *source,
    const struct uint256 *prev_hash, struct block_index *prev, struct uint256 *hash, int i, int mode)
{
    struct block_header header; block_header_init(&header);
    header.nVersion = 4; header.nTime = 100000 + (uint32_t)i; header.nBits = 0x200f0f0f;
    header.nNonce.data[0] = (uint8_t)(i + 1);
    header.nSolutionSize = 1; header.nSolution[0] = (uint8_t)i;
    if (prev) header.hashPrevBlock = *prev_hash;
    if (mode == 2 && i == 1) memset(header.hashPrevBlock.data, 0x55, 32);
    if (!bil_history_mine(&header, hash)) return NULL;
    unsigned offset = 0;
    if (!bil_history_write_header(f, &header, &offset)) return NULL;
    struct block_index *row = chainstate_insert_block_index((struct chainstate *)source, hash);
    if (!row) return NULL;
    row->pprev = prev; row->nHeight = i; row->nFile = 0; row->nDataPos = offset;
    row->nVersion = header.nVersion; row->nTime = header.nTime;
    row->nBits = header.nBits + (mode == 3 && i == 1);
    row->hashFinalSaplingRoot = header.hashFinalSaplingRoot;
    return row;
}

static bool bil_history_damage(const char *path, int mode, bool ok)
{
    if (ok && mode == 1) {
        int fd = open(path, O_WRONLY);
        uint8_t byte = 0;
        ok = fd >= 0 && pwrite(fd, &byte, 1, 8) == 1 && close(fd) == 0;
    }
    if (ok && mode == 5) ok = unlink(path) == 0;
    if (ok && mode == 6) ok = truncate(path, 16) == 0;
    return ok;
}

static bool bil_history_make(const char *dir, struct uint256 hashes[29], int mode)
{
    char blocks[PATH_MAX + 32], path[PATH_MAX + 64];
    snprintf(blocks, sizeof(blocks), "%s/blocks", dir);
    snprintf(path, sizeof(path), "%s/blk00000.dat", blocks);
    if (mkdir(blocks, 0700) != 0) return false;
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    struct main_state source; main_state_init(&source);
    struct block_index *prev = NULL;
    bool ok = true;
    for (int i = 0; i < 29 && ok; i++) {
        prev = bil_history_row(f, &source, i ? &hashes[i - 1] : NULL, prev, &hashes[i], i, mode);
        ok = prev != NULL;
    }
    if (fclose(f) != 0) ok = false;
    struct block_index_flat_identity saved;
    ok = ok && save_block_index_flat_identity(dir, &source, &saved).ok;
    main_state_free(&source);
    ok = bil_history_damage(path, mode, ok);
    return ok;
}

#include "test_boot_wallet_history_startup.h"

static bool bil_history_window_matches(const struct block_header *window, const struct uint256 hashes[29])
{
    for (int i = 0; i < ISLAND_ANCHOR_WINDOW; i++) {
        struct uint256 hash;
        block_header_get_hash(&window[i], &hash);
        if (!uint256_eq(&hash, &hashes[27 - i])) return false;
    }
    return true;
}

static bool bil_history_view_matches(const struct main_state *archive,
    const struct uint256 hashes[29], const struct block_header *window)
{
    struct block_index *selected = active_chain_at(&archive->chain_active, 27);
    return selected && uint256_eq(selected->phashBlock, &hashes[27]) &&
        archive->pindex_best_header == selected && active_chain_at(&archive->chain_active, 28) == NULL &&
        block_index_hdrext_peek(selected) != NULL && bil_history_window_matches(window, hashes);
}

static bool bil_history_arena_absent(const char *dir)
{
    char path[PATH_MAX + 32];
    int n = snprintf(path, sizeof(path), "%s/.block_index.arena", dir);
    return n > 0 && (size_t)n < sizeof(path) && access(path, F_OK) != 0 && errno == ENOENT;
}

static bool bil_history_release_checked(struct main_state *archive,
    struct block_index_history_arena *arena, bool require_extensions)
{
    size_t before = 0, after = 0, ext_before = 0, ext_after = 0;
    block_index_history_test_release_counts(&before, &ext_before);
    main_state_free(archive);
    block_index_history_arena_release(arena);
    block_index_history_test_release_counts(&after, &ext_after);
    bool ok = !arena->rows && !arena->count && !arena->promoted &&
        (!require_extensions || (after == before + 1 && ext_after > ext_before));
    block_index_history_arena_release(arena);
    return ok && !arena->rows && !arena->count && !arena->promoted;
}

static int bil_history_archive_case(int mode)
{
    int failures = 0;
    char dir[PATH_MAX], sentinel[PATH_MAX];
    if (!test_mkdtemp(dir, sizeof(dir), "bil_history")) {
        BIL_CHECK("history archive fixture directory", false);
        return failures;
    }
    if (!test_mkdtemp(sentinel, sizeof(sentinel), "bil_identity")) {
        BIL_CHECK("history identity fixture directory", false);
        (void)test_rm_rf_recursive(dir);
        return failures;
    }
    struct uint256 hashes[29] = {0};
    bool made = bil_history_make(dir, hashes, mode);
    struct main_state original, archive; main_state_init(&original); main_state_init(&archive);
    build_synthetic_chain(&original, 2);
    struct block_index_flat_identity identity, before, after;
    bool pinned = save_block_index_flat_identity(sentinel, &original, &identity).ok &&
        block_index_flat_verified_identity(sentinel, &before);
    struct block_header window[ISLAND_ANCHOR_WINDOW];
    struct block_index_history_arena arena = {0};
    struct zcl_result r = block_index_history_archive_test_open(&archive, dir,
        mode == 4 ? 28 : 29, 27, hashes[27].data, &hashes[0], window, &arena);
    bool retained = pinned && block_index_flat_verified_identity(sentinel, &after) &&
        !memcmp(&before, &after, sizeof(before));
    bool view_ok = mode == 0 ? r.ok && bil_history_view_matches(&archive, hashes, window) :
        !r.ok && active_chain_cached_height(&archive.chain_active) < 0 && !archive.pindex_best_header;
    BIL_CHECK("history archive does not create an arena file in immutable input",
              bil_history_arena_absent(dir));
    BIL_CHECK("history archive verifies selected ancestry and preserves identity", made && pinned && retained && view_ok);
    BIL_CHECK("history owner releases rows and extensions and closes idempotently",
              bil_history_release_checked(&archive, &arena, mode == 0));
    main_state_free(&original);
    (void)test_rm_rf_recursive(dir); (void)test_rm_rf_recursive(sentinel);
    return failures;
}

#if defined(__linux__) && !defined(_WIN32)
static bool bil_history_legacy_write(const char *path, struct stat *before)
{
    static const char content[] = "existing legacy arena";
    FILE *f = fopen(path, "wb");
    bool ok = f && fwrite(content, 1, sizeof(content), f) == sizeof(content);
    if (f && fclose(f) != 0) ok = false;
    return ok && stat(path, before) == 0;
}

static bool bil_history_legacy_unchanged(const char *path, const struct stat *before)
{
    static const char content[] = "existing legacy arena";
    char readback[sizeof(content)] = {0};
    FILE *f = fopen(path, "rb");
    bool ok = f && fread(readback, 1, sizeof(readback), f) == sizeof(readback);
    if (f && fclose(f) != 0) ok = false;
    struct stat after;
    return ok && stat(path, &after) == 0 && before->st_ino == after.st_ino &&
        before->st_size == after.st_size && before->st_mtime == after.st_mtime &&
        !memcmp(readback, content, sizeof(content));
}

static int bil_history_retained_handle_case(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    if (!test_mkdtemp(dir, sizeof(dir), "bil_history_handle")) {
        BIL_CHECK("history retained directory fixture", false);
        return failures;
    }
    struct uint256 hashes[29] = {0};
    bool made = bil_history_make(dir, hashes, 0);
    char legacy[PATH_MAX + 32];
    int legacy_n = snprintf(legacy, sizeof(legacy), "%s/.block_index.arena", dir);
    struct stat legacy_before;
    bool legacy_ok = legacy_n > 0 && (size_t)legacy_n < sizeof(legacy) &&
        bil_history_legacy_write(legacy, &legacy_before);
    uintptr_t handle = 0;
    bool opened = made && platform_private_directory_open_validated_traverse(dir, &handle);
    char path[64];
    int n = opened ? snprintf(path, sizeof(path), "/proc/self/fd/%d", (int)handle) : -1;
    struct main_state archive; main_state_init(&archive);
    struct block_header window[ISLAND_ANCHOR_WINDOW];
    struct block_index_history_arena arena = {0};
    bool valid_path = n >= 0 && (size_t)n < sizeof(path);
    struct zcl_result r = valid_path ? block_index_history_archive_test_open(
        &archive, path, 29, 27, hashes[27].data, &hashes[0], window, &arena) :
        ZCL_ERR(-1, "history retained directory unavailable");
    BIL_CHECK("history archive traverses retained private directory handle",
        opened && valid_path && r.ok && bil_history_view_matches(&archive, hashes, window));
    BIL_CHECK("history archive preserves an existing legacy arena file",
              legacy_ok && bil_history_legacy_unchanged(legacy, &legacy_before));
    main_state_free(&archive);
    block_index_history_arena_release(&arena);
    if (opened) platform_private_directory_close(handle);
    (void)test_rm_rf_recursive(dir);
    return failures;
}
#endif


void block_index_history_test_cancel_height(int32_t height);
void block_index_history_test_cancel_row(int64_t row);

static int bil_history_cancel_case(void)
{
    int failures = 0; char dir[PATH_MAX];
    if (!test_mkdtemp(dir, sizeof(dir), "bil_history_cancel")) return 1;
    struct uint256 hashes[29] = {0};
    bool made = bil_history_make(dir, hashes, 0);
    struct main_state archive; main_state_init(&archive);
    struct block_header window[ISLAND_ANCHOR_WINDOW];
    struct block_index_history_arena arena = {0};
    size_t freed_before = 0, freed_after = 0, ext_before = 0, ext_after = 0;
    block_index_history_test_release_counts(&freed_before, &ext_before);
    block_index_history_test_cancel_height(13);
    struct zcl_result r = block_index_history_archive_test_open(&archive, dir, 29, 27,
        hashes[27].data, &hashes[0], window, &arena);
    block_index_history_test_cancel_height(-1);
    struct block_header zero[ISLAND_ANCHOR_WINDOW] = {0};
    BIL_CHECK("history cancellation clears partial window", !memcmp(window, zero, sizeof(window)));
    BIL_CHECK("history cancellation refuses before publishing active chain",
        made && !r.ok && strstr(r.message, "cancelled") &&
        active_chain_cached_height(&archive.chain_active) < 0 && !archive.pindex_best_header);
    main_state_free(&archive);
    block_index_history_arena_release(&arena);
    block_index_history_test_release_counts(&freed_after, &ext_after);
    BIL_CHECK("history cancellation frees its owned rows and header extensions",
              freed_after == freed_before + 1 && ext_after > ext_before && !arena.rows);
    freed_before = freed_after;
    main_state_init(&archive);
    block_index_history_test_cancel_row(10);
    r = block_index_history_archive_test_open(&archive, dir, 29, 27,
        hashes[27].data, &hashes[0], window, &arena);
    block_index_history_test_cancel_row(-1);
    BIL_CHECK("partial archive insert rolls back before arena release",
        !r.ok && strstr(r.message, "cancelled") && archive.map_block_index.size == 0 &&
        active_chain_cached_height(&archive.chain_active) < 0);
    main_state_free(&archive);
    block_index_history_arena_release(&arena);
    block_index_history_test_release_counts(&freed_after, NULL);
    BIL_CHECK("partial insertion frees its anonymous arena", freed_after == freed_before + 1 && !arena.rows);
    main_state_init(&archive);
    r = block_index_history_archive_test_open(&archive, dir, 29, 27,
        hashes[27].data, &hashes[0], window, &arena);
    BIL_CHECK("history succeeds after cancelled attempt cleanup",
        r.ok && bil_history_view_matches(&archive, hashes, window));
    main_state_free(&archive);
    block_index_history_arena_release(&arena);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int bil_history_archive_cases(void)
{
    int failures = 0;
    chain_params_select(CHAIN_REGTEST);
    for (int mode = 0; mode < 7; mode++) failures += bil_history_archive_case(mode);
    failures += bil_history_cancel_case();
#if defined(__linux__) && !defined(_WIN32)
    failures += bil_history_retained_handle_case();
#endif
    chain_params_select(CHAIN_MAIN);
    return failures;
}

#if defined(__linux__) && !defined(_WIN32)
/* The caller supplies a private immutable copy; this probe never writes it. */
static bool bil_history_probe_directory(const char *dir)
{
    if (!dir || dir[0] != '/') return false;
    char resolved[PATH_MAX], file[PATH_MAX + 32]; struct stat st;
    if (!realpath(dir, resolved) || strcmp(dir, resolved)) return false;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0022)) return false;
    int n = snprintf(file, sizeof(file), "%s/block_index.bin", dir);
    return n > 0 && (size_t)n < sizeof(file) && lstat(file, &st) == 0 &&
        S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 0022);
}

struct bil_history_probe_input {
    const char *dir;
    const char *hash;
    uint64_t maxrows;
    uint64_t height;
};

static bool bil_history_probe_input_read(struct bil_history_probe_input *input)
{
    input->dir = getenv("ZCL_HISTORY_ARCHIVE_DIR");
    input->hash = getenv("ZCL_HISTORY_ARCHIVE_HASH");
    const char *maxarg = getenv("ZCL_HISTORY_ARCHIVE_MAX_ROWS");
    const char *heightarg = getenv("ZCL_HISTORY_ARCHIVE_HEIGHT");
    input->maxrows = 0;
    input->height = 0;
    if (!bil_history_probe_directory(input->dir) ||
        !bil_am_decimal(maxarg, 10000000, &input->maxrows) || !input->maxrows ||
        !bil_am_decimal(heightarg, INT_MAX, &input->height) || input->height >= input->maxrows ||
        input->height < ISLAND_ANCHOR_WINDOW - 1 || !bil_am_hex64(input->hash)) {
        fputs("history probe: valid ZCL_HISTORY_ARCHIVE_DIR/MAX_ROWS/HEIGHT/HASH required\n", stderr);
        return false;
    }
    return true;
}


static int bil_history_probe_child(void)
{
    chain_params_select(CHAIN_MAIN);
    struct bil_history_probe_input input;
    if (!bil_history_probe_input_read(&input)) return 1;
    const char *dir = input.dir;
    uint64_t maxrows = input.maxrows, height = input.height;
    const char *hasharg = input.hash;
    struct uint256 hash; uint256_set_hex(&hash, hasharg);
    struct main_state state; main_state_init(&state);
    struct block_index_history_arena arena = {0};
    struct block_header window[ISLAND_ANCHOR_WINDOW];
    struct timespec start, end; struct rusage usage;
    long before = bil_am_rss_kib();
    if (before < 0 || clock_gettime(CLOCK_MONOTONIC, &start) != 0) { main_state_free(&state); return 1; }
    struct zcl_result r = block_index_history_archive_open(&state, dir, (size_t)maxrows,
                                                           (int32_t)height, hash.data, window, &arena);
    struct uint256 top = {0}; if (r.ok) block_header_get_hash(&window[0], &top);
    bool ok = r.ok && uint256_eq(&top, &hash) && state.pindex_best_header &&
        state.pindex_best_header->phashBlock && uint256_eq(state.pindex_best_header->phashBlock, &hash);
    if (!ok || clock_gettime(CLOCK_MONOTONIC, &end) != 0 || getrusage(RUSAGE_SELF, &usage) != 0) {
        fprintf(stderr, "history probe refused: %s\n", r.message); main_state_free(&state);
        block_index_history_arena_release(&arena); return 1;
    }
    long rss = bil_am_rss_kib();
    size_t rows = state.map_block_index.size;
    main_state_free(&state);
    block_index_history_arena_release(&arena);
    long after = bil_am_rss_kib();
    if (rss < 0 || after < 0) return 1;
    int64_t elapsed = (int64_t)(end.tv_sec - start.tv_sec) * 1000 + (end.tv_nsec - start.tv_nsec) / 1000000;
    printf("{\"probe\":\"history_archive\",\"height\":%" PRIu64 ",\"rows\":%zu,\"elapsed_ms\":%" PRId64
           ",\"before_rss_kib\":%ld,\"rss_kib\":%ld,\"peak_rss_kib\":%ld,\"after_cleanup_rss_kib\":%ld}\n",
           height, rows, elapsed, before, rss, usage.ru_maxrss, after);
    return 0;
}

static int bil_history_probe_case(void)
{
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (!pid) { int rc = bil_history_probe_child(); if (fflush(stdout) != 0) rc = 1; _exit(rc); }
    int status; pid_t got;
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    return got == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}
#else
static int bil_history_probe_case(void)
{
    fputs("history archive probe unavailable on this platform\n", stderr);
    return 1;
}
#endif

int test_block_index_loader(void)
{
    printf("\n=== block index loader tests ===\n");
    int failures = bil_genesis_cases();
    chain_params_select(CHAIN_REGTEST);
    failures += bil_research_genesis_body();
    chain_params_select(CHAIN_MAIN);
    failures += bil_history_archive_cases();
    failures += bil_startup_archive_case();
    if (getenv("ZCL_HISTORY_ARCHIVE_DIR"))
        failures += bil_history_probe_case();
    failures += bil_flat_budget_case();
    failures += bil_flat_resident_parent_case();
    if (getenv("ZCL_BLOCK_INDEX_MEMORY_DIR"))
        failures += bil_am_android_memory_case();

    /* ── 1. Flat file round-trip ─────────────────────────── */

    failures += bil_flat_round_trip_case();
    failures += bil_flat_arena_file_case();
#if defined(__linux__)
    failures += bil_flat_arena_age_case();
    failures += bil_flat_arena_reage_case();
    failures += bil_flat_arena_refault_reclaim_case();
#endif
#if defined(ZCL_TESTING) && !defined(_WIN32) && !defined(__APPLE__)
    failures += bil_flat_reservation_cases();
#endif
    failures += bil_flat_boot_peak_case();
    failures += bil_release_direct_case();

    /* ── 2. Flat file pprev linking ──────────────────────── */

    failures += bil_flat_pprev_link_case();

    /* ── 2b. Scrambled stored height loads WITHOUT a pprev lasso ─────────
     * The flat loader links pprev by hash only: a prev_hash that misses
     * resolves to NULL, never a height guess.
     *
     * Shape: P has a prev_hash not in the file; C is P's real child (links by
     * hash) but C's stored height is scrambled to P.height-1. A by-height
     * fallback would set P.pprev = C, forming a 2-node lasso. */
    failures += bil_flat_scrambled_height_case();
    failures += bil_flat_fused_deferred_and_mapped_memo_case();
    { extern int run_block_index_fused_checks(void); failures += run_block_index_fused_checks(); }

    /* ── 3. Flat file bad magic rejected ─────────────────── */

    failures += bil_flat_bad_magic_case();

    /* ── 4. Flat file truncated rejected ─────────────────── */

    failures += bil_flat_truncated_case();

    /* ── 5. SQLite round-trip ────────────────────────────── */

    failures += bil_sqlite_round_trip_case();

    /* ── 6. SQLite rejects small cache ───────────────────── */

    failures += bil_sqlite_small_cache_case();

    /* ── 6b. SQLite cache integrity envelope: tamper -> demote -> rebuild ──
     * The cache carries an XOR-combined SHA3 envelope verified in the load
     * pass. A tampered row is detected, demotes the cache (discard + typed
     * blocker, never refuses boot), and a clean save+load succeeds and clears
     * the blocker. */

    failures += bil_sqlite_envelope_tamper_case();

    /* ── 7. Flat file chain_work preserved ───────────────── */

    failures += bil_flat_chain_work_case();

    /* ── 8. Missing flat file returns false ───────────────── */

    {
        struct main_state ms;
        main_state_init(&ms);

        bool ok = !load_block_index_flat("/nonexistent/path", &ms).ok;

        BIL_CHECK("bil: load_block_index_flat returns false for missing file", ok);

        main_state_free(&ms);
    }

    /* ── 9. Embedded format: corrupted payload byte rejected ── */

    failures += bil_embedded_corrupt_payload_case();

    /* ── 10. Embedded format: truncated file rejected ───────── */

    failures += bil_embedded_truncated_case();

    /* ── 11. Embedded format: header-only file rejected ─────── */

    failures += bil_embedded_header_only_case();

    /* ── 12. Legacy two-file format still loads ─────────────── */

    failures += bil_legacy_two_file_case();

    /* ── 13. Legacy body, missing sidecar = SIDECAR_MISSING ── */

    failures += bil_legacy_missing_sidecar_case();

    /* ── 14. seed_tip_from_finalized: genesis-root install + REFUSE cases ──
     *
     * The genesis-root branch of block_index_loader_seed_tip_from_finalized
     * installs the tip at N (rooted at the canonical genesis) yet refuses an
     * oversized walk (mainnet floor cap), a link missing HAVE_DATA/VALID_SCRIPTS,
     * a non-canonical genesis terminus, and coins_applied_height <= tip_height.
     * It still extends an existing live tip (cur_tip != NULL). */
    failures += bil_seed_tip_finalized_case();

    /* ── 15. node.db `blocks` hydrate: hash-linked rows load + link ──────
     *
     * --importblockindex fills `blocks` with header-only rows. Build N
     * hash-linked rows, hydrate, and assert the map size, tip linkage to
     * genesis, and header-only validity clamping. */
    failures += bil_blocks_hydrate_case();

    /* ── 15a. union boot: the hydrate re-touches rows an earlier rung
     *        already admitted and must keep their body knowledge.
     *
     * A hard-killed node can boot with a flat file that lags the blocks
     * table: the flat rung loads the first rows WITH HAVE_DATA and file
     * positions, then the hydrate tops the map up from the table, whose
     * rows store no body knowledge. Erasing the earlier rung's admission
     * would make the body-history census count bodies on disk as missing. */
    failures += bil_union_boot_case();

    /* ── 15b. blocks hydrate pumps the boot-liveness marker ──────────────
     *
     * The hydrate pumps boot_progress_note() every 4096 rows in its
     * validate/insert/link passes, so >4096 rows must advance the marker. */
    failures += bil_blocks_hydrate_liveness_case();

    /* ── 16. node.db `blocks` hydrate: a corrupted row is quarantined per-row
     *       (purged + typed blocker + dumpstate counter); the load continues. ── */
    failures += bil_blocks_hydrate_row_quarantine_case();

    /* ── 16b. node.db `blocks` hydrate (J5): an ALL-poisoned table quarantines
     *        every row and returns .ok=false (0 usable) — never a partial map. */
    failures += bil_blocks_hydrate_all_poisoned_case();

    /* ── 16d. RUNTIME poisoned-blocks-row quarantine:
     *        stage_repair_quarantine_blocks_row purges a row that fails the
     *        frozen block_row_verify, clears its in-memory HAVE_DATA, bumps the
     *        process counter + typed blocker; refuses a clean row; and falls
     *        back to db_block_delete_by_height when the stored `hash` column
     *        does not match the canonical hash. ──────── */
    failures += bil_runtime_row_quarantine_case();
    failures += bil_local_memory_failure_keeps_row_case();

    /* ── 16c. Repair-storm throttle: N rapid same-key failures collapse to a
     *        bounded emission count (first-fire + one keepalive per window),
     *        using a caller-supplied clock. ─────── */
    {
        struct log_throttle t = LOG_THROTTLE_INIT;
        const int64_t keepalive = 60;
        const uint64_t key = 3179245;   /* a fixed "height" fingerprint */
        int64_t now = 1000000;

        int emits = 0;
        /* 500 rapid failures within the same wall-second: exactly ONE emit. */
        for (int i = 0; i < 500; i++)
            if (log_throttle_should_emit(&t, key, now, keepalive, NULL))
                emits++;
        bool first_window_ok = (emits == 1);

        /* Advance past the keepalive window: exactly one keepalive emit. */
        now += keepalive + 1;
        int emits2 = 0;
        for (int i = 0; i < 500; i++)
            if (log_throttle_should_emit(&t, key, now, keepalive, NULL))
                emits2++;
        bool keepalive_ok = (emits2 == 1);

        /* A DIFFERENT key emits immediately (distinct episode, not throttled). */
        bool diff_key_ok =
            log_throttle_should_emit(&t, key + 1, now, keepalive, NULL);

        BIL_CHECK("bil: repair-storm throttle bounds N rapid same-key failures "
                  "to 1 emit/window", first_window_ok && keepalive_ok);
        BIL_CHECK("bil: repair-storm throttle re-emits on a new-key episode",
                  diff_key_ok);
    }

    /* ── Fast-restart: forward pass ALWAYS re-derives stored work ────────
     * A flat file carrying stale (here: zeroed) stored nChainWork must load
     * with the correct work, because load_block_index_flat unconditionally
     * re-derives it from the pointer graph. */
    failures += bil_fast_restart_forward_case();
    failures += bil_forward_allocation_case();

    /* ── Persisted-FAILED-bit trust policy ─────────────────────────────
     * A stale persisted BLOCK_FAILED_VALID bit on the best-chain tip must not
     * wedge the node. The flat + SQLite loaders reconcile it against the baked
     * ROM checkpoint:
     *   - below the checkpoint: STRIP it (re-derive, never trust);
     *   - above it:            DEMOTE it (clear FAILED, set BLOCK_REVALIDATE_PENDING).
     * The loader never blesses the block (no HAVE bit added, validity not raised). */

    /* ── T1: pure unit test of the policy helper (deterministic). ──────── */
    failures += bil_failed_bit_policy_unit_case();

    /* ── T2: end-to-end via the FLAT loader with a low override checkpoint.
     * A synthetic chain h=0..49 with FAILED_VALID stamped on the tip is saved
     * and reloaded; the tip is above the checkpoint, so it must be demoted and
     * select_most_work_eligible() must return it. */
    failures += bil_failed_bit_flat_low_checkpoint_case();

    /* ── T3: FLAT loader with the DEFAULT (high) checkpoint — the whole
     * synthetic chain is BELOW it, so a stale FAILED tip is STRIPPED (no
     * marker) and still becomes selectable. */
    failures += bil_failed_bit_flat_default_case();

    /* ── T4: SQLite loader applies the SAME reconcile. A FAILED_VALID tip
     * above a low override checkpoint is demoted on load_block_index_sqlite. */
    failures += bil_failed_bit_sqlite_case();
    failures += block_index_snapshot_cases();

    printf("=== block index loader: %d failures ===\n", failures);
    return failures + ZCL_TEST_SETUP_FAILURES();
}

/* Fill a fresh map the way a prior flat/rebuild rung can leave it. Fixed
 * backing storage avoids an extra allocation owner. arena_out is cleared
 * before any refusal; the map owns only its buckets. A one-bucket vacancy
 * lets the loader insert row zero before row one exhausts the probe. */
static bool bil_fill_map_to_capacity(struct main_state *ms, uint8_t tag,
                                     size_t vacant,
                                     struct block_index **arena_out)
{
    static struct block_index arena[4096];
    *arena_out = NULL;
    if (!block_map_reserve(&ms->map_block_index, 2048)) {
        fprintf(stderr, "bil full-map fixture: map reserve failed\n");
        return false;
    }
    struct block_map *bm = &ms->map_block_index;
    if (bm->capacity != 4096 || vacant > 1) {
        fprintf(stderr, "bil full-map fixture: unexpected capacity/vacancy\n");
        return false;
    }
    memset(arena, 0, sizeof(arena));
    for (size_t i = vacant; i < bm->capacity; i++) {
        struct block_index *pi = &arena[i];
        block_index_init(pi);
        pi->hashBlock.data[0] = (uint8_t)(i & 0xFF);
        pi->hashBlock.data[1] = (uint8_t)((i >> 8) & 0xFF);
        pi->hashBlock.data[3] = tag;
        pi->phashBlock = &pi->hashBlock;
        pi->nHeight = (int32_t)i;
        bm->buckets[i].index = pi;
    }
    bm->size = bm->capacity - vacant;
    *arena_out = arena;
    return true;
}

/* Save the contributed 100-row shape with static nodes: hashes are the
 * same 0xAA-tagged hashes build_synthetic_chain uses, admitted by the flat
 * row's hash-versus-target check. No wall-clock assertion is needed. */
static bool bil_probe_save_fixture(const char *tmpdir)
{
    static struct block_index arena[100];
    struct main_state src;
    main_state_init(&src);
    bool ok = block_map_reserve(&src.map_block_index, 100);
    for (int i = 0; ok && i < 100; i++) {
        struct block_index *pi = &arena[i];
        block_index_init(pi);
        pi->hashBlock = make_test_hash(i);
        pi->phashBlock = &pi->hashBlock;
        pi->nHeight = i;
        pi->nBits = 0x1f07ffff;
        pi->nTime = 1000000 + (uint32_t)i * 150;
        pi->nVersion = 4;
        pi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        pi->nTx = 1;
        ok = block_map_insert(&src.map_block_index, &pi->hashBlock, pi);
    }
    struct block_index_flat_identity identity = {0};
    if (ok)
        ok = save_block_index_flat_identity(tmpdir, &src, &identity).ok;
    main_state_free(&src);
    return ok;
}

static int bil_flat_probe_case(const char *tmpdir, size_t vacant,
                               bool duplicates)
{
    static struct block_map_entry before[4096];
    static struct block_index nodes_before[4096];
    int failures = 0;
    struct main_state ms2;
    main_state_init(&ms2);
    struct block_index *resident_arena = NULL;
    bool filled = bil_fill_map_to_capacity(&ms2, duplicates ? 0xAA : 0xBB,
                                           vacant, &resident_arena);
    if (!filled) {
        BIL_CHECK("bil: full-map fixture setup", false);
        main_state_free(&ms2);
        return failures;
    }
    memcpy(before, ms2.map_block_index.buckets, sizeof(before));
    memcpy(nodes_before, resident_arena, sizeof(nodes_before));
    size_t resident = ms2.map_block_index.size;
    printf("bil: flat probe case vacant=%zu duplicates=%d\n",
           vacant, (int)duplicates);
    struct zcl_result r = load_block_index_flat(tmpdir, &ms2);
    bool result_ok = duplicates ? r.ok : (!r.ok && r.code == -11);
    BIL_CHECK("bil: flat load into a full map refuses cleanly "
              "(no infinite probe), or skips exact duplicates", result_ok);
    if (!duplicates) {
        char retained_counts[96];
        int written = snprintf(retained_counts, sizeof(retained_counts),
                               "(capacity=%zu, resident=%zu)",
                               ms2.map_block_index.capacity, resident);
        BIL_CHECK("bil: flat refusal reports retained resident count",
                  written > 0 && (size_t)written < sizeof(retained_counts) &&
                  strstr(r.message, retained_counts) != NULL);
    }
    BIL_CHECK("bil: refusal rolls back partial insertion; resident buckets kept",
              ms2.map_block_index.size == resident &&
              ms2.map_block_index.capacity == 4096 &&
              memcmp(before, ms2.map_block_index.buckets, sizeof(before)) == 0);
    BIL_CHECK("bil: resident nodes retain their bytes",
              memcmp(nodes_before, resident_arena, sizeof(nodes_before)) == 0);
    struct block_index_flat_identity identity = {0};
    bool have_identity = block_index_flat_verified_identity(tmpdir, &identity);
    BIL_CHECK("bil: refused load does not retain verified flat identity",
              have_identity == duplicates);
    main_state_free(&ms2);
    return failures;
}

/* Capacity cases are shared by the loader and focused probe groups. */
static int bil_flat_capacity_cases(void)
{
    int failures = 0;
    char tmpdir[PATH_MAX];
    if (!test_mkdtemp(tmpdir, sizeof(tmpdir), "bil_full")) {
        BIL_CHECK("bil: full-map directory setup", false);
        return failures;
    }
    bool saved = bil_probe_save_fixture(tmpdir);
    BIL_CHECK("bil: full-map flat fixture saved", saved);
    if (saved) {
        failures += bil_flat_probe_case(tmpdir, 0, true);
        failures += bil_flat_probe_case(tmpdir, 0, false);
        failures += bil_flat_probe_case(tmpdir, 1, false);
    }
    test_cleanup_tmpdir(tmpdir);
    BIL_CHECK("bil: full-map directory cleanup", access(tmpdir, F_OK) != 0 &&
              errno == ENOENT);
    return failures;
}

int test_block_index_flat_probe(void)
{
    return bil_flat_capacity_cases();
}
