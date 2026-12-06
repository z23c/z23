/* Unit tests for the txindex transaction-location projection — the rebuildable
 * catalog that answers "where does transaction T live" (height, block hash,
 * index-in-block) without a full-chain scan, so a getrawtransaction-class
 * lookup can jump straight to the block. Mirrors test_address_index.c. */

#include "test/test_core.h"

#include "core/uint256.h"
#include "config/runtime.h"
#include "encoding/utilstrencodings.h"
#include "jobs/reducer_frontier.h"
#include "jobs/tip_finalize_stage.h"
#include "jobs/txindex_projection.h"
#include "json/json.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "services/index_fold_guard.h"
#include "services/txindex_projection_service.h"
#include "storage/progress_store.h"
#include "storage/projection_store.h"
#include "util/blocker.h"
#include "util/safe_alloc.h"
#include "util/util.h"
#include "validation/main_state.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TI_CHECK(name, expr) do {                                     \
    if (expr) { printf("  txindex: %s... OK\n", (name)); }            \
    else { printf("  txindex: %s... FAIL\n", (name)); failures++; }   \
} while (0)

/* Set tx->hash to a deterministic 32-byte value from `tag`. */
static void ti_set_txid(struct transaction *tx, uint8_t tag)
{
    memset(tx->hash.data, 0, 32);
    tx->hash.data[0] = tag;
    tx->hash.data[31] = 0xAB;
}

/* Compound pass/fail conditions for the TI_CHECKs below — extracted verbatim
 * so the printing and failure counting stay in the test function itself. */

/* -txindex=0: registration is a clean no-op (nothing registered). */
static bool ti_service_register_is_noop(void)
{
    return !txindex_projection_service_register() &&
           !txindex_projection_service_registered();
}

/* Read the projection cursor and compare it against `expect`. */
static bool ti_cursor_reads_as(sqlite3 *db, int64_t expect)
{
    int64_t c = -1;
    return txindex_projection_get_cursor(db, &c) && c == expect;
}

/* A located transaction sits at exactly (want_height, want_tx_n). */
static bool ti_location_is(int64_t height, int64_t tx_n, int64_t want_height,
                           int64_t want_tx_n)
{
    return height == want_height && tx_n == want_tx_n;
}

/* A located tx is at (want_height, want_tx_n) in want_block_hash. */
static bool ti_location_with_hash_is(int64_t height, int64_t tx_n,
                                     const uint8_t *block_hash,
                                     int64_t want_height, int64_t want_tx_n,
                                     const uint8_t *want_block_hash)
{
    return height == want_height && tx_n == want_tx_n &&
           memcmp(block_hash, want_block_hash, 32) == 0;
}

/* A lookup miss returns 0 and resets (height, tx_n) to the -1 sentinels. */
static bool ti_lookup_miss_resets_location(sqlite3 *db, uint8_t *txid)
{
    int64_t h = 7, n = 7; uint8_t bh[32];
    return txindex_projection_lookup(db, txid, &h, bh, &n) == 0 &&
           h == -1 && n == -1;
}

/* The persisted cursor digest reads back byte-identical to `expect`. */
static bool ti_digest_round_trips(sqlite3 *db, const uint8_t *expect)
{
    uint8_t dg[32]; bool found = false;
    return txindex_projection_get_digest(db, dg, &found) && found &&
           memcmp(dg, expect, 32) == 0;
}

/* The dump error is the soft "txindex behind" message. */
static bool ti_error_is_txindex_behind(const char *err)
{
    return err && strncmp(err, "txindex behind: cursor=", 23) == 0;
}

/* Dumping a malformed key reports an error instead of crashing. */
static bool ti_dump_bad_key_errors(struct json_value *out)
{
    return txindex_dump_state_json(out, "not-a-txid") &&
           json_get(out, "error") != NULL;
}

/* txindex.disk_low is raised as a RESOURCE blocker. */
static bool ti_disk_low_blocker_is_resource(void)
{
    return blocker_exists("txindex.disk_low") &&
           blocker_class_for("txindex.disk_low") == BLOCKER_RESOURCE;
}

/* Disk headroom recovered: disk_ok passes and disk_low is cleared. */
static bool ti_disk_ok_and_disk_low_cleared(char *dir)
{
    return index_fold_disk_ok("txindex", "txindex", dir) &&
           !blocker_exists("txindex.disk_low");
}

/* txindex.below_snapshot_seed is raised as a DEPENDENCY blocker. */
static bool ti_below_seed_blocker_is_dependency(void)
{
    return blocker_exists("txindex.below_snapshot_seed") &&
           blocker_class_for("txindex.below_snapshot_seed") ==
           BLOCKER_DEPENDENCY;
}

int test_txindex_projection(void);

/* No tip_finalize stage binds in this process: an unknown frontier, never
 * H* = 0. Repeated ticks against a cursor past that 0 must not run the
 * deep-rewind drop (which refolds the whole index from genesis) and must
 * write nothing to progress.kv. */
static int ti_check_unknown_hstar_inert(sqlite3 *db, const char *dir)
{
    int failures = 0;
    struct main_state ms;
    struct app_runtime_context runtime;
    memset(&runtime, 0, sizeof(runtime));
    main_state_init(&ms);
    runtime.main_state = &ms;
    uint8_t digest[32] = {0};
    bool up = SetDataDir(dir) && txindex_projection_set_cursor(db, 5, digest);
    app_runtime_set_current(&runtime);
    int64_t rows = txindex_projection_row_count(db);
    sqlite3_int64 changes = sqlite3_total_changes64(db);
    int folded = 0;
    for (int i = 0; i < 16; i++)
        folded += txindex_projection_service_tick_once();
    TI_CHECK("unknown H*: runtime up, no tip_finalize stage bound",
             up && tip_finalize_stage_ready_cursor() == -1);
    TI_CHECK("unknown H*: repeated ticks fold nothing", folded == 0);
    TI_CHECK("unknown H*: cursor 5 kept, no deep-rewind drop",
             ti_cursor_reads_as(db, 5) &&
             txindex_projection_row_count(db) == rows);
    TI_CHECK("unknown H*: zero progress.kv changes",
             sqlite3_total_changes64(db) == changes);
    app_runtime_set_current(NULL);
    (void)SetDataDir(NULL);
    main_state_free(&ms);
    return failures;
}

int test_txindex_projection(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "txindex_projection", "main");

    TI_CHECK("progress_store opens", progress_store_open(dir));
    /* Wave A2 split: the txindex fold + keyed dumper query / read_locate run on
     * the projection handle. Open it (same physical file) so the dump/lookup
     * assertions observe the rows the raw primitives commit. */
    TI_CHECK("projection_store opens", projection_store_open(dir));
    /* A4/A3 physical split: txindex is a projection table written and read
     * through the projection handle (progress.kv), a DIFFERENT file from the
     * consensus.db kernel. Fold + dump on that handle so they see the same rows. */
    sqlite3 *db = projection_store_db();
    TI_CHECK("db handle", db != NULL);

    /* OMNISCIENCE default: with no -txindex arg the projection service is ON so
     * a plain boot builds the tx-location catalog. */
    {
        const char *noargs[] = { "test" };
        ParseParameters(1, noargs);
        txindex_projection_enabled_reset_for_test();
        TI_CHECK("enabled by default (omniscience)",
                 txindex_projection_enabled());
    }
    /* Off-switch: -txindex=0 fully disables; registration + a service tick are
     * clean no-ops that write no projection rows. */
    {
        const char *offargs[] = { "test", "-txindex=0" };
        ParseParameters(2, offargs);
        txindex_projection_enabled_reset_for_test();
        TI_CHECK("-txindex=0 disables", !txindex_projection_enabled());
        TI_CHECK("register no-op when disabled",
                 ti_service_register_is_noop());
        TI_CHECK("tick no-op when disabled",
                 txindex_projection_service_tick_once() == 0);
        uint8_t any[32]; memset(any, 0x11, 32);
        int64_t h = 0, n = 0, c = 0; uint8_t bh[32];
        TI_CHECK("read_locate DISABLED when off",
                 txindex_projection_read_locate(any, &h, bh, &n, &c) ==
                 TXINDEX_READ_DISABLED);
    }
    /* Restore default-on (arg cleared) for the rest of the test. */
    {
        const char *noargs[] = { "test" };
        ParseParameters(1, noargs);
        txindex_projection_enabled_reset_for_test();
    }

    /* Cursor read before schema exists is a clean cursor=-1 (not an error). */
    {
        TI_CHECK("cursor before schema -> -1", ti_cursor_reads_as(db, -1));
    }

    TI_CHECK("ensure_schema", txindex_projection_ensure_schema(db));
    TI_CHECK("ensure_schema idempotent", txindex_projection_ensure_schema(db));

    /* ── fixture chain ────────────────────────────────────────────── */
    /* block 100: coinbase(CB) + tx(P);  block 101: tx(S). Only the txid and
     * count matter to the projection — vin/vout are untouched. */
    struct block blk100; block_init(&blk100);
    blk100.num_vtx = 2;
    blk100.vtx = zcl_calloc(2, sizeof(struct transaction), "b100");
    transaction_init(&blk100.vtx[0]);
    transaction_init(&blk100.vtx[1]);
    ti_set_txid(&blk100.vtx[0], 0xC0); /* coinbase */
    ti_set_txid(&blk100.vtx[1], 0x50); /* P */

    struct block blk101; block_init(&blk101);
    blk101.num_vtx = 1;
    blk101.vtx = zcl_calloc(1, sizeof(struct transaction), "b101");
    transaction_init(&blk101.vtx[0]);
    ti_set_txid(&blk101.vtx[0], 0x51); /* S */

    uint8_t bh100[32]; memset(bh100, 0, 32); bh100[0] = 0xB1; bh100[31] = 0x64;
    uint8_t bh101[32]; memset(bh101, 0, 32); bh101[0] = 0xB1; bh101[31] = 0x65;

    /* Fold ascending, maintaining the running digest. */
    uint8_t digest[32]; memset(digest, 0, 32);
    int added100 = 0, added101 = 0;
    TI_CHECK("put block 100",
             txindex_projection_put_block(db, &blk100, 100, bh100, digest,
                                          &added100));
    TI_CHECK("block 100 added 2 rows", added100 == 2);
    uint8_t digest_after_100[32]; memcpy(digest_after_100, digest, 32);
    TI_CHECK("digest advanced after block 100",
             memcmp(digest_after_100, (uint8_t[32]){0}, 32) != 0);
    TI_CHECK("put block 101",
             txindex_projection_put_block(db, &blk101, 101, bh101, digest,
                                          &added101));
    TI_CHECK("block 101 added 1 row", added101 == 1);
    TI_CHECK("digest advanced after block 101",
             memcmp(digest, digest_after_100, 32) != 0);
    uint8_t digest_full[32]; memcpy(digest_full, digest, 32);

    /* ── lookups hit with exact location ─────────────────────────── */
    {
        int64_t h = -1, n = -1; uint8_t gotbh[32];
        TI_CHECK("lookup CB -> found",
                 txindex_projection_lookup(db, blk100.vtx[0].hash.data,
                                           &h, gotbh, &n) == 1);
        TI_CHECK("CB: height 100 tx_n 0", ti_location_is(h, n, 100, 0));
        TI_CHECK("CB: block_hash matches", memcmp(gotbh, bh100, 32) == 0);
    }
    {
        int64_t h = -1, n = -1; uint8_t gotbh[32];
        TI_CHECK("lookup P -> found",
                 txindex_projection_lookup(db, blk100.vtx[1].hash.data,
                                           &h, gotbh, &n) == 1);
        TI_CHECK("P: height 100 tx_n 1", ti_location_is(h, n, 100, 1));
    }
    {
        int64_t h = -1, n = -1; uint8_t gotbh[32];
        TI_CHECK("lookup S -> found",
                 txindex_projection_lookup(db, blk101.vtx[0].hash.data,
                                           &h, gotbh, &n) == 1);
        TI_CHECK("S: height 101 tx_n 0 block_hash bh101",
                 ti_location_with_hash_is(h, n, gotbh, 101, 0, bh101));
    }
    {
        uint8_t absent[32]; memset(absent, 0xEE, 32);
        TI_CHECK("lookup absent txid -> 0",
                 ti_lookup_miss_resets_location(db, absent));
    }

    TI_CHECK("row_count == 3", txindex_projection_row_count(db) == 3);

    /* ── idempotent re-fold: INSERT OR IGNORE adds no rows ────────── */
    {
        uint8_t d2[32]; memcpy(d2, digest, 32);
        int added = -1;
        TI_CHECK("re-put block 100 idempotent",
                 txindex_projection_put_block(db, &blk100, 100, bh100, d2,
                                              &added));
        TI_CHECK("re-put added 0 rows (IGNORE)", added == 0);
        TI_CHECK("row_count still 3", txindex_projection_row_count(db) == 3);
    }

    /* ── cursor + digest persist round-trip ──────────────────────── */
    TI_CHECK("set_cursor",
             txindex_projection_set_cursor(db, 101, digest_full));
    {
        TI_CHECK("get_cursor == 101", ti_cursor_reads_as(db, 101));
        TI_CHECK("get_digest matches",
                 ti_digest_round_trips(db, digest_full));
    }

    /* ── drop-and-rederive is deterministic (rebuildable) ────────── */
    TI_CHECK("drop", txindex_projection_drop(db));
    TI_CHECK("row_count 0 after drop", txindex_projection_row_count(db) == 0);
    {
        TI_CHECK("cursor -1 after drop", ti_cursor_reads_as(db, -1));
    }
    TI_CHECK("re-ensure_schema", txindex_projection_ensure_schema(db));
    {
        uint8_t d[32]; memset(d, 0, 32);
        int a1 = 0, a2 = 0;
        TI_CHECK("refold block 100",
                 txindex_projection_put_block(db, &blk100, 100, bh100, d, &a1));
        TI_CHECK("refold block 101",
                 txindex_projection_put_block(db, &blk101, 101, bh101, d, &a2));
        TI_CHECK("rederived digest identical",
                 memcmp(d, digest_full, 32) == 0);
        TI_CHECK("rederived row_count == 3",
                 txindex_projection_row_count(db) == 3);
    }

    /* ── read classification (pure) — the "fail soft when behind" rule ── */
    TI_CHECK("classify found -> FOUND",
             txindex_projection_classify(true, 50, 100) == TXINDEX_READ_FOUND);
    TI_CHECK("classify miss below tip -> BEHIND (fail soft)",
             txindex_projection_classify(false, 50, 100) ==
             TXINDEX_READ_BEHIND);
    TI_CHECK("classify miss at tip -> ABSENT",
             txindex_projection_classify(false, 100, 100) ==
             TXINDEX_READ_ABSENT);
    TI_CHECK("classify miss above tip -> ABSENT",
             txindex_projection_classify(false, 101, 100) ==
             TXINDEX_READ_ABSENT);

    /* ── dumpstate `txindex` ─────────────────────────────────────── */
    {
        struct json_value out;

        /* status (no key): atomics only, side-effect-free. */
        json_init(&out);
        TI_CHECK("dump status returns true",
                 txindex_dump_state_json(&out, NULL));
        TI_CHECK("dump status has rows key", json_get(&out, "rows") != NULL);
        TI_CHECK("dump status enabled=true (omniscience default)",
                 json_get_bool(json_get(&out, "enabled")));
        json_free(&out);

        /* keyed hit: CB is folded at height 100 (cursor 101 >= H*=0 in test). */
        char cbhex[65];
        HexStr(blk100.vtx[0].hash.data, 32, false, cbhex, sizeof(cbhex));
        txindex_projection_set_cursor(db, 101, digest_full);
        json_init(&out);
        TI_CHECK("dump keyed hit returns true",
                 txindex_dump_state_json(&out, cbhex));
        TI_CHECK("dump keyed: found true",
                 json_get_bool(json_get(&out, "found")));
        TI_CHECK("dump keyed: height 100",
                 json_get_int(json_get(&out, "height")) == 100);
        TI_CHECK("dump keyed: tx_n 0",
                 json_get_int(json_get(&out, "tx_n")) == 0);
        json_free(&out);

        /* keyed miss on a FRESH (unfolded) projection -> soft "behind". */
        TI_CHECK("drop for behind test", txindex_projection_drop(db));
        TI_CHECK("re-ensure for behind test",
                 txindex_projection_ensure_schema(db));
        uint8_t miss[32]; memset(miss, 0x33, 32);
        char misshex[65];
        HexStr(miss, 32, false, misshex, sizeof(misshex));
        json_init(&out);
        TI_CHECK("dump keyed behind returns true",
                 txindex_dump_state_json(&out, misshex));
        TI_CHECK("dump keyed behind: found false",
                 !json_get_bool(json_get(&out, "found")));
        {
            const char *err = json_get_str(json_get(&out, "error"));
            TI_CHECK("dump keyed behind: 'txindex behind: cursor=' message",
                     ti_error_is_txindex_behind(err));
        }
        json_free(&out);

        /* bad key -> error, no crash. */
        json_init(&out);
        TI_CHECK("dump bad key -> error, no crash",
                 ti_dump_bad_key_errors(&out));
        json_free(&out);
    }

    /* ── backfill safety rails (index_fold_guard, txindex-named) ──── */
    {
        blocker_reset_for_testing();

        /* Disk precheck raises a txindex.disk_low RESOURCE blocker below floor. */
        index_fold_set_min_free_for_test(INT64_MAX);
        TI_CHECK("disk_ok false when below floor",
                 !index_fold_disk_ok("txindex", "txindex", dir));
        TI_CHECK("txindex.disk_low raised (RESOURCE)",
                 ti_disk_low_blocker_is_resource());
        index_fold_set_min_free_for_test(0);
        TI_CHECK("disk_ok true after recovery clears disk_low",
                 ti_disk_ok_and_disk_low_cleared(dir));
        index_fold_set_min_free_for_test(-1);   /* restore default */

        /* Seed floor: below the installed snapshot seed raises a DEPENDENCY. */
        {
            int64_t base = 2000;
            uint8_t blob[8];
            for (int i = 0; i < 8; i++)
                blob[i] = (uint8_t)((uint64_t)base >> (8 * i));
            /* A4: the seed floor is a kernel fact — write it to the kernel
             * store (progress_store_db), where the guard now reads it. */
            TI_CHECK("write trusted_base_height=2000",
                     progress_meta_set(progress_store_db(),
                                       REDUCER_TRUSTED_BASE_HEIGHT_KEY,
                                       blob, sizeof(blob)));
        }
        index_fold_note_absent_body("txindex", "txindex", db, 1000);
        TI_CHECK("below-seed raises txindex.below_snapshot_seed (DEPENDENCY)",
                 ti_below_seed_blocker_is_dependency());
        index_fold_note_absent_body("txindex", "txindex", db, 3000);
        TI_CHECK("above-seed clears txindex.below_snapshot_seed",
                 !blocker_exists("txindex.below_snapshot_seed"));

        blocker_reset_for_testing();
    }

    failures += ti_check_unknown_hstar_inert(db, dir);

    /* cleanup */
    for (size_t i = 0; i < blk100.num_vtx; i++)
        transaction_free(&blk100.vtx[i]);
    free(blk100.vtx);
    transaction_free(&blk101.vtx[0]);
    free(blk101.vtx);
    projection_store_close();
    progress_store_close();
    test_cleanup_tmpdir(dir);
    return failures;
}
