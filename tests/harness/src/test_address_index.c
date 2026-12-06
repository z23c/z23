/* Unit tests for the address_index script-appearance projection — the backbone
 * that answers "everything script S ever did" without a full-chain scan. Keyed
 * by sha3_256(scriptPubKey) so it catalogs every output type (P2PKH, P2SH,
 * OP_RETURN/ZNAM/ZSLP, nonstandard) uniformly. */

#include "test/test_core.h"
#include "encoding/utilstrencodings.h"

#include "config/runtime.h"
#include "core/uint256.h"
#include "crypto/sha3.h"
#include "jobs/address_index.h"
#include "jobs/txindex_projection.h"
#include "jobs/reducer_frontier.h"
#include "jobs/tip_finalize_stage.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "chain/chain.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "services/address_index_service.h"
#include "services/txindex_projection_service.h"
#include "services/index_fold_guard.h"
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "storage/projection_store.h"
#include "util/blocker.h"
#include "util/safe_alloc.h"
#include "util/util.h"
#include "validation/main_state.h"

#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AI_CHECK(name, expr) do {                                    \
    if (expr) { printf("  address_index: %s... OK\n", (name)); }     \
    else { printf("  address_index: %s... FAIL\n", (name)); failures++; } \
} while (0)

/* Set tx->hash to a deterministic 32-byte value from `tag`. */
static void ai_set_txid(struct transaction *tx, uint8_t tag)
{
    memset(tx->hash.data, 0, 32);
    tx->hash.data[0] = tag;
    tx->hash.data[31] = 0xEE;
}

/* Give `tx` `nout` outputs; output i carries value[i] and script sc[i]. */
static void ai_set_vouts(struct transaction *tx, size_t nout,
                         const int64_t *values,
                         const unsigned char *const *scripts,
                         const size_t *slens)
{
    tx->num_vout = nout;
    tx->vout = zcl_calloc(nout, sizeof(struct tx_out), "ai_vout");
    for (size_t i = 0; i < nout; i++) {
        tx->vout[i].value = values[i];
        script_set(&tx->vout[i].script_pub_key, scripts[i], slens[i]);
    }
}

/* Give `tx` one input spending (prev_txid, prev_vout). NULL prev_txid => a
 * coinbase-shaped null prevout. */
static void ai_set_spend(struct transaction *tx, const struct uint256 *prev,
                         uint32_t prev_n)
{
    tx->num_vin = 1;
    tx->vin = zcl_calloc(1, sizeof(struct tx_in), "ai_vin");
    tx_in_init(&tx->vin[0]);
    if (prev) {
        tx->vin[0].prevout.hash = *prev;
        tx->vin[0].prevout.n = prev_n;
    }
}

/* Query one scripthash and return count + balance + (optional) first row. */
static int ai_query(sqlite3 *db, const uint8_t sh[32], int64_t *balance,
                    struct json_value *first_row_out)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    int n = address_index_query_appearances(db, sh, 0,
                                             ADDRESS_INDEX_QUERY_MAX_ROWS,
                                             &arr, balance);
    if (n > 0 && first_row_out) {
        const struct json_value *r0 = json_at(&arr, 0);
        json_init(first_row_out);
        if (r0)
            json_copy(first_row_out, r0);
    }
    json_free(&arr);
    return n;
}

/* Holds the progress-store lock on a NON-test thread. The mutex is RECURSIVE,
 * so a same-thread hold would let the guard's trylock succeed and prove
 * nothing. Announces acquisition, then waits to be told to release. */
struct ai_seed_lock_helper {
    pthread_mutex_t m;
    pthread_cond_t  cv;
    int             held;          /* 0 = not yet, 1 = held, 2 = please release */
};

static void *ai_seed_lock_holder(void *arg)
{
    struct ai_seed_lock_helper *h = (struct ai_seed_lock_helper *)arg;
    progress_store_tx_lock();
    pthread_mutex_lock(&h->m);
    h->held = 1;
    pthread_cond_signal(&h->cv);
    while (h->held != 2)
        pthread_cond_wait(&h->cv, &h->m);
    pthread_mutex_unlock(&h->m);
    progress_store_tx_unlock();
    return NULL;
}

/* A fresh from-genesis datadir declares trusted base 0. That is not a
 * snapshot seed: a missing genesis body is an IBD gap, never a pre-seed hole
 * needing an operator decision. */
static int ai_genesis_base_is_no_seed(sqlite3 *db)
{
    int failures = 0;
    uint8_t zero[8] = {0};
    int64_t floor = 7;
    AI_CHECK("write trusted_base_height=0",
             progress_meta_set(progress_store_db(),
                               REDUCER_TRUSTED_BASE_HEIGHT_KEY,
                               zero, sizeof(zero)));
    index_fold_note_absent_body("address_index", "address_index", db, 0);
    AI_CHECK("genesis trusted base raises no seed blocker",
             !blocker_exists("address_index.below_snapshot_seed"));
    AI_CHECK("genesis trusted base is no seed floor",
             !index_fold_snapshot_seed_floor(&floor) && floor == -1);
    return failures;
}

/* The loader marks genesis BLOCK_HAVE_DATA but never writes its body. A fold
 * must pass genesis with zero rows instead of wedging at h=0; any other
 * unreadable height is still refused so the fold names it. */
static int ai_genesis_body_folds_empty(const char *dir)
{
    int failures = 0;
    struct uint256 hash;
    struct block_index bi;
    struct block blk;
    memset(&hash, 0x5a, sizeof(hash));
    block_index_init(&bi);
    bi.phashBlock = &hash;
    bi.nStatus |= BLOCK_HAVE_DATA;
    block_init(&blk);
    AI_CHECK("unreadable genesis folds as an empty body",
             index_fold_read_body(&blk, &bi, 0, dir) && blk.num_vtx == 0);
    block_free(&blk);
    block_init(&blk);
    bi.nHeight = 1;
    AI_CHECK("unreadable non-genesis body is refused",
             !index_fold_read_body(&blk, &bi, 1, dir));
    block_free(&blk);
    AI_CHECK("no index at all is refused",
             !index_fold_read_body(&blk, NULL, 0, dir));
    return failures;
}

static int ai_check_enable_gate(void)
{
    int failures = 0;
    /* OMNISCIENCE default: with no -addressindex arg the projection is ON so a
     * plain boot builds the script-appearance catalog. */
    {
        const char *noargs[] = { "test" };
        ParseParameters(1, noargs);
        address_index_enabled_reset_for_test();
        AI_CHECK("enabled by default (omniscience)", address_index_enabled());
    }
    /* Off-switch: -addressindex=0 fully disables; boot registration is then a
     * clean no-op — pays zero cost. */
    {
        const char *offargs[] = { "test", "-addressindex=0" };
        ParseParameters(2, offargs);
        address_index_enabled_reset_for_test();
        AI_CHECK("-addressindex=0 disables", !address_index_enabled());
        AI_CHECK("register no-op when disabled",
                 !address_index_service_register() &&
                 !address_index_service_registered());
    }
    /* Restore default-on (arg cleared) for the observable-gate assertions below;
     * the raw DB primitives don't depend on the gate. */
    {
        const char *noargs[] = { "test" };
        ParseParameters(1, noargs);
        address_index_enabled_reset_for_test();
    }
    return failures;
}

static int ai_check_schema_bootstrap(sqlite3 *db)
{
    int failures = 0;
    /* Cursor read before schema exists is a clean cursor=-1 (not an error). */
    {
        int64_t c = 999;
        AI_CHECK("cursor before schema -> -1",
                 address_index_get_cursor(db, &c) && c == -1);
    }

    AI_CHECK("ensure_schema", address_index_ensure_schema(db));
    AI_CHECK("ensure_schema idempotent", address_index_ensure_schema(db));
    return failures;
}

static int ai_check_scripthash_identity(const unsigned char *scA,
                                        size_t lenA, const uint8_t shA[32],
                                        const uint8_t shB[32],
                                        const uint8_t shC[32],
                                        const uint8_t shD[32])
{
    int failures = 0;
    /* scripthash is exactly sha3_256(scriptPubKey), and distinct per script. */
    {
        uint8_t ref[32];
        sha3_256(scA, lenA, ref);
        AI_CHECK("scripthash == sha3_256(script)", memcmp(shA, ref, 32) == 0);
        AI_CHECK("distinct scripthashes",
                 memcmp(shA, shB, 32) && memcmp(shA, shC, 32) &&
                 memcmp(shA, shD, 32) && memcmp(shB, shC, 32));
    }
    return failures;
}

static int ai_check_spent_appearance(sqlite3 *db, const uint8_t shA[32],
                                     const struct block *blk101)
{
    int failures = 0;
    /* ── appearance + spent-link correctness ─────────────────────── */
    {
        int64_t bal = -1;
        struct json_value row;
        int n = ai_query(db, shA, &bal, &row);
        AI_CHECK("A: one appearance", n == 1);
        bool spent = n == 1 && json_get_bool(json_get(&row, "spent"));
        AI_CHECK("A: spent", spent);
        AI_CHECK("A: value 1000",
                 n == 1 && json_get_int(json_get(&row, "value")) == 1000);
        AI_CHECK("A: height 100",
                 n == 1 && json_get_int(json_get(&row, "height")) == 100);
        AI_CHECK("A: spent_height 101",
                 n == 1 && json_get_int(json_get(&row, "spent_height")) == 101);
        /* spent_by_txid must equal S (block101 tx0). */
        char shex[65];
        HexStr(blk101->vtx[0].hash.data, 32, false, shex, sizeof(shex));
        AI_CHECK("A: spent_by == S",
                 n == 1 &&
                 strcmp(json_get_str(json_get(&row, "spent_by_txid")), shex) == 0);
        AI_CHECK("A: balance 0 (spent)", bal == 0);
        if (n == 1) json_free(&row);
    }
    return failures;
}

static int ai_check_remaining_appearances(sqlite3 *db,
                                          const uint8_t shB[32],
                                          const uint8_t shC[32],
                                          const uint8_t shD[32])
{
    int failures = 0;
    {
        int64_t bal = -1;
        struct json_value row;
        int n = ai_query(db, shB, &bal, &row); /* OP_RETURN indexed */
        AI_CHECK("B: OP_RETURN indexed (one appearance)", n == 1);
        AI_CHECK("B: script_type OP_RETURN(2)",
                 n == 1 && json_get_int(json_get(&row, "script_type")) == 2);
        if (n == 1) json_free(&row);
    }
    {
        int64_t bal = -1;
        struct json_value row;
        int n = ai_query(db, shC, &bal, &row);
        AI_CHECK("C: unspent, balance 2000", n == 1 && bal == 2000);
        AI_CHECK("C: not spent",
                 n == 1 && !json_get_bool(json_get(&row, "spent")));
        if (n == 1) json_free(&row);
    }
    {
        int64_t bal = -1;
        int n = ai_query(db, shD, &bal, NULL);
        AI_CHECK("D: unspent at h101, balance 900", n == 1 && bal == 900);
    }
    {
        uint8_t shX[32];
        unsigned char noscript[3] = { 0xde, 0xad, 0xbe };
        address_index_scripthash(noscript, 3, shX);
        int64_t bal = -1;
        AI_CHECK("absent scripthash -> 0 rows",
                 ai_query(db, shX, &bal, NULL) == 0 && bal == 0);
    }
    return failures;
}

static int ai_check_idempotent_refold(sqlite3 *db,
                                      const struct block *blk100,
                                      const uint8_t digest[32],
                                      const uint8_t shA[32])
{
    int failures = 0;
    /* ── idempotent re-fold PRESERVES rows + spent links ─────────── */
    /* A present key keeps its row, so re-folding a block writes no row and
     * never clobbers a spent link recorded by a later block. The block still
     * counts the rows at its own height; a key held at another height is not
     * counted (the digest is a forward-only running chain and is NOT expected
     * to be idempotent — a full rebuild's determinism is asserted separately
     * below). */
    {
        uint8_t d2[32]; memcpy(d2, digest, 32);
        int added = -1;
        AI_CHECK("re-put block 100 idempotent (rows)",
                 address_index_put_block(db, blk100, 100, d2, &added));
        AI_CHECK("re-put writes no row", address_index_row_count(db) == 4);
        AI_CHECK("re-put counts block 100's own 3 rows", added == 3);
        added = -1;
        AI_CHECK("re-put at another height writes and counts no row",
                 address_index_put_block(db, blk100, 105, d2, &added) &&
                 added == 0 && address_index_row_count(db) == 4);
        int64_t bal = -1;
        struct json_value row;
        int n = ai_query(db, shA, &bal, &row);
        AI_CHECK("A still spent after re-put",
                 n == 1 && json_get_bool(json_get(&row, "spent")));
        AI_CHECK("A balance still 0 after re-put", bal == 0);
        if (n == 1) json_free(&row);
    }
    return failures;
}

static int ai_check_cursor_digest_persist(sqlite3 *db,
                                          const uint8_t digest_full[32])
{
    int failures = 0;
    /* ── cursor + digest persist round-trip ──────────────────────── */
    AI_CHECK("set_cursor", address_index_set_cursor(db, 101, digest_full));
    {
        int64_t c = -1;
        AI_CHECK("get_cursor == 101",
                 address_index_get_cursor(db, &c) && c == 101);
        uint8_t dg[32]; bool found = false;
        AI_CHECK("get_digest matches",
                 address_index_get_digest(db, dg, &found) && found &&
                 memcmp(dg, digest_full, 32) == 0);
    }
    return failures;
}

static int ai_check_drop_and_rederive(sqlite3 *db,
                                      const struct block *blk100,
                                      const struct block *blk101,
                                      const uint8_t digest_full[32])
{
    int failures = 0;
    /* ── drop-and-rederive is deterministic (rebuildable) ────────── */
    AI_CHECK("drop", address_index_drop(db));
    AI_CHECK("row_count 0 after drop", address_index_row_count(db) == 0);
    {
        int64_t c = 999;
        AI_CHECK("cursor -1 after drop",
                 address_index_get_cursor(db, &c) && c == -1);
    }
    AI_CHECK("re-ensure_schema", address_index_ensure_schema(db));
    {
        uint8_t d[32]; memset(d, 0, 32);
        int a1 = 0, a2 = 0;
        AI_CHECK("refold block 100",
                 address_index_put_block(db, blk100, 100, d, &a1));
        AI_CHECK("refold block 101",
                 address_index_put_block(db, blk101, 101, d, &a2));
        AI_CHECK("rederived digest identical",
                 memcmp(d, digest_full, 32) == 0);
        AI_CHECK("rederived row_count == 4",
                 address_index_row_count(db) == 4);
    }
    return failures;
}

static int ai_check_dump_state_queries(const uint8_t shC[32])
{
    int failures = 0;
    /* ── dumpstate keyed query smoke test ────────────────────────── */
    {
        char hex[65];
        HexStr(shC, 32, false, hex, sizeof(hex));
        struct json_value out;
        json_init(&out);
        AI_CHECK("dump keyed query returns true",
                 address_index_dump_state_json(&out, hex));
        AI_CHECK("dump: enabled true (omniscience default)",
                 json_get_bool(json_get(&out, "enabled")));
        AI_CHECK("dump: count 1 for C",
                 json_get_int(json_get(&out, "count")) == 1);
        AI_CHECK("dump: balance 2000 for C",
                 json_get_int(json_get(&out, "balance")) == 2000);
        json_free(&out);

        json_init(&out);
        AI_CHECK("dump status (no key) returns true",
                 address_index_dump_state_json(&out, NULL));
        AI_CHECK("dump status has rows key",
                 json_get(&out, "rows") != NULL);
        json_free(&out);

        json_init(&out);
        AI_CHECK("dump bad key -> error, no crash",
                 address_index_dump_state_json(&out, "not-a-scripthash") &&
                 json_get(&out, "error") != NULL);
        json_free(&out);
    }
    return failures;
}

static int ai_check_fold_throughput(sqlite3 *db)
{
    int failures = 0;
    /* ── throughput measurement on a synthetic fixture ───────────── */
    {
        AI_CHECK("drop for perf fixture", address_index_drop(db));
        AI_CHECK("schema for perf fixture", address_index_ensure_schema(db));
        const int N = 400;          /* blocks */
        /* enum, not `const int`: a const-qualified object is not a constant
         * expression in C, so `int64_t vals[OUTS]` below would be a VLA. */
        enum { OUTS = 4 };          /* outputs per block */
        uint8_t d[32]; memset(d, 0, 32);
        sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
        int64_t t0 = platform_time_monotonic_us();
        int total_rows = 0;
        for (int h = 0; h < N; h++) {
            struct block b; block_init(&b);
            b.num_vtx = 1;
            b.vtx = zcl_calloc(1, sizeof(struct transaction), "perf_vtx");
            transaction_init(&b.vtx[0]);
            b.vtx[0].hash.data[0] = (uint8_t)(h & 0xff);
            b.vtx[0].hash.data[1] = (uint8_t)((h >> 8) & 0xff);
            b.vtx[0].hash.data[2] = 0x9a;
            ai_set_spend(&b.vtx[0], NULL, 0);
            int64_t vals[OUTS];
            unsigned char bufs[OUTS][12];
            const unsigned char *sp[OUTS];
            size_t sl[OUTS];
            for (int k = 0; k < OUTS; k++) {
                vals[k] = 100 + h * 10 + k;
                for (int j = 0; j < 12; j++)
                    bufs[k][j] = (unsigned char)(h + k + j);
                sp[k] = bufs[k];
                sl[k] = 12;
            }
            ai_set_vouts(&b.vtx[0], OUTS, vals, sp, sl);
            int add = 0;
            if (address_index_put_block(db, &b, 200 + h, d, &add))
                total_rows += add;
            transaction_free(&b.vtx[0]);
            free(b.vtx);
        }
        int64_t elapsed_us = platform_time_monotonic_us() - t0;
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        AI_CHECK("perf fixture folded all rows", total_rows == N * OUTS);
        double secs = (double)elapsed_us / 1e6;
        double rps = secs > 0 ? (double)total_rows / secs : 0;
        double bps = secs > 0 ? (double)N / secs : 0;
        printf("  address_index: THROUGHPUT %d rows across %d blocks in "
               "%.3f ms => %.0f rows/s, %.0f blocks/s\n",
               total_rows, N, (double)elapsed_us / 1000.0, rps, bps);
        AI_CHECK("perf: nonzero throughput", rps > 0);
    }
    return failures;
}

static int ai_check_backfill_safety(sqlite3 *db, const char *dir)
{
    int failures = 0;
    /* ── backfill safety rails (index_fold_guard) ────────────────
     * These are the always-on hardening: never fill the disk, never spin below
     * a snapshot-seed floor — both surface a NAMED typed blocker. */
    {
        blocker_reset_for_testing();

        /* Disk precheck OK when the free-space floor is 0. */
        index_fold_set_min_free_for_test(0);
        AI_CHECK("disk_ok true with 0-byte floor",
                 index_fold_disk_ok("address_index", "address_index", dir));
        AI_CHECK("no disk_low blocker when healthy",
                 !blocker_exists("address_index.disk_low"));

        /* Force LOW: an impossibly high floor makes any real FS "too low". */
        index_fold_set_min_free_for_test(INT64_MAX);
        AI_CHECK("disk_ok false when below floor",
                 !index_fold_disk_ok("address_index", "address_index", dir));
        AI_CHECK("address_index.disk_low blocker raised",
                 blocker_exists("address_index.disk_low"));
        AI_CHECK("disk_low blocker is RESOURCE class",
                 blocker_class_for("address_index.disk_low") == BLOCKER_RESOURCE);

        /* Recover: floor back to 0 clears the blocker. */
        index_fold_set_min_free_for_test(0);
        AI_CHECK("disk_ok true after recovery",
                 index_fold_disk_ok("address_index", "address_index", dir));
        AI_CHECK("disk_low blocker cleared after recovery",
                 !blocker_exists("address_index.disk_low"));
        index_fold_set_min_free_for_test(-1);   /* restore default */

        /* Seed floor: with NO trusted-base-height key, an absent body is a
         * transient gap, not a below-seed floor — no seed blocker. */
        index_fold_note_absent_body("address_index", "address_index", db, 0);
        AI_CHECK("no seed blocker without a snapshot seed",
                 !blocker_exists("address_index.below_snapshot_seed"));

        failures += ai_genesis_base_is_no_seed(db);
        failures += ai_genesis_body_folds_empty(dir);

        /* Install a snapshot-seed floor at height 1000. */
        {
            int64_t base = 1000;
            uint8_t blob[8];
            for (int i = 0; i < 8; i++)
                blob[i] = (uint8_t)((uint64_t)base >> (8 * i));
            /* A4: the seed floor is a kernel fact — write it to the kernel
             * store (progress_store_db), where the guard now reads it. */
            AI_CHECK("write trusted_base_height=1000",
                     progress_meta_set(progress_store_db(),
                                       REDUCER_TRUSTED_BASE_HEIGHT_KEY,
                                       blob, sizeof(blob)));
        }
        /* An absent body BELOW the seed floor raises the named DEPENDENCY. */
        index_fold_note_absent_body("address_index", "address_index", db, 500);
        AI_CHECK("below-seed absent body raises below_snapshot_seed",
                 blocker_exists("address_index.below_snapshot_seed"));
        AI_CHECK("below_snapshot_seed is DEPENDENCY class",
                 blocker_class_for("address_index.below_snapshot_seed") ==
                 BLOCKER_DEPENDENCY);
        /* An absent body ABOVE the seed floor is transient — clears it. */
        index_fold_note_absent_body("address_index", "address_index", db, 1500);
        AI_CHECK("above-seed absent body clears below_snapshot_seed",
                 !blocker_exists("address_index.below_snapshot_seed"));
        /* Explicit clear is idempotent. */
        index_fold_note_absent_body("address_index", "address_index", db, 500);
        index_fold_clear_seed_blocker("address_index");
        AI_CHECK("clear_seed_blocker removes it",
                 !blocker_exists("address_index.below_snapshot_seed"));

        /* ── LOCK-ORDER LAW: the seed-floor read must YIELD, never block ──
         *
         * This read runs on the supervisor tick-runner thread, which stamps
         * its heartbeat only between rounds; a BLOCKING progress-store lock
         * would park it behind the reducer drive's fold commit and starve the
         * keepalive.
         *
         * Completing at all proves non-blocking. The yield counter proves the
         * trylock path is the reason, with no timing assertion. */
        {
            struct ai_seed_lock_helper h = {
                PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0
            };
            pthread_t tid;
            int rc = pthread_create(&tid, NULL, ai_seed_lock_holder, &h);
            AI_CHECK("seed-yield: helper thread spawned", rc == 0);

            if (rc == 0) {
                pthread_mutex_lock(&h.m);
                while (h.held == 0)
                    pthread_cond_wait(&h.cv, &h.m);
                pthread_mutex_unlock(&h.m);

                /* The "reducer" (helper) owns the lock. This call MUST return. */
                uint64_t y0 = index_fold_seed_floor_yields();
                index_fold_note_absent_body("address_index", "address_index",
                                            db, 500);
                uint64_t y1 = index_fold_seed_floor_yields();

                AI_CHECK("seed-yield: read yielded instead of blocking",
                         y1 == y0 + 1);
                /* A yield must be a NO-OP: it may not invent or clear state
                 * from a floor it could not read. */
                AI_CHECK("seed-yield: blocker state untouched by a yield",
                         !blocker_exists("address_index.below_snapshot_seed"));

                int64_t f = 0;
                AI_CHECK("seed-yield: snapshot_seed_floor reports unknown",
                         !index_fold_snapshot_seed_floor(&f) && f == -1);

                pthread_mutex_lock(&h.m);
                h.held = 2;
                pthread_cond_signal(&h.cv);
                pthread_mutex_unlock(&h.m);
                pthread_join(tid, NULL);

                /* Lock free again: the very same call now reads the floor and
                 * raises the blocker — proving the yield was the lock, not a
                 * broken read path. */
                index_fold_note_absent_body("address_index", "address_index",
                                            db, 500);
                AI_CHECK("seed-yield: same call works once the lock is free",
                         blocker_exists("address_index.below_snapshot_seed"));
                index_fold_clear_seed_blocker("address_index");
            }
        }

        blocker_reset_for_testing();
    }
    return failures;
}

/* ── service tick: the "rows" gauge without a full-table count ───────────
 * The tick runs on the shared supervisor runner, so it reads the persisted
 * row count. A store folded before that count existed is counted once in
 * bounded steps while folding continues. */
enum { AI_GENESIS_OUTS = 3, AI_BLOCK_OUTS = 2, AI_CHAIN_BLOCKS = 3 };

/* What one tick ran on the projection handle: count() aggregates authorized
 * at prepare, and full-table-scan steps and sorts at statement end. */
struct ai_sql_census {
    int     count_calls;
    int64_t fullscan_steps;
    int64_t sorts;
};

static int ai_sql_census_auth(void *ctx, int action, const char *a,
                              const char *b, const char *c, const char *d)
{
    (void)a; (void)c; (void)d;
    struct ai_sql_census *s = ctx;
    if (action == SQLITE_FUNCTION && b && sqlite3_stricmp(b, "count") == 0)
        s->count_calls++;
    return SQLITE_OK;
}

static int ai_sql_census_trace(unsigned type, void *ctx, void *p, void *x)
{
    (void)x;
    struct ai_sql_census *s = ctx;
    if (type == SQLITE_TRACE_PROFILE) {
        sqlite3_stmt *st = p;
        s->fullscan_steps +=
            sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
        s->sorts += sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0);
    }
    return 0;
}

static int ai_tick_census(sqlite3 *db, struct ai_sql_census *s)
{
    memset(s, 0, sizeof(*s));
    sqlite3_set_authorizer(db, ai_sql_census_auth, s);
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ai_sql_census_trace, s);
    int folded = address_index_service_tick_once();
    sqlite3_trace_v2(db, 0, NULL, NULL);
    sqlite3_set_authorizer(db, NULL, NULL);
    return folded;
}

static bool ai_tick_census_clean(const struct ai_sql_census *s)
{
    return s->count_calls == 0 && s->fullscan_steps == 0 && s->sorts == 0;
}

static int64_t ai_dump_int(const char *key)
{
    struct json_value out;
    json_init(&out);
    int64_t v = address_index_dump_state_json(&out, NULL)
        ? json_get_int(json_get(&out, key)) : INT64_MIN;
    json_free(&out);
    return v;
}

static bool ai_persisted_rows_are(sqlite3 *db, int64_t want)
{
    int64_t rows = -1;
    bool found = false;
    return address_index_get_rows(db, &rows, &found) && found && rows == want;
}

/* The gauge, the persisted count and a full-scan oracle all agree. */
static bool ai_rows_exact(sqlite3 *db, int64_t want)
{
    return ai_dump_int("rows") == want && ai_persisted_rows_are(db, want) &&
           address_index_row_count(db) == want;
}

/* Rows a fold before the persisted count left behind. Height -1 keeps them
 * at or below the absent (-1) cursor, so a genesis fold can run while the
 * census still counts them. Their keys sort below every sha3 scripthash, so
 * the census also scans the genesis rows folded meanwhile and must leave
 * them to the fold's own tally. */
static bool ai_insert_legacy_rows(sqlite3 *db, int64_t n)
{
    char sql[512];
    snprintf(sql, sizeof(sql),
             "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c "
             "WHERE x<%lld) INSERT INTO address_index"
             "(scripthash, txid, vout, height, value, script_type) "
             "SELECT unhex(printf('%%064x', x)), unhex(printf('%%064x', x)), "
             "0, -1, 1, 0 FROM c",
             (long long)n);
    return address_index_drop(db) && address_index_ensure_schema(db) &&
           sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK &&
           address_index_row_count(db) == n;
}

/* Rows at heights 0..h of the fixture chain. */
static int64_t ai_rows_through(int64_t h)
{
    return h < 0 ? 0 : AI_GENESIS_OUTS + h * AI_BLOCK_OUTS;
}

/* A one-tx block paying `nout` outputs to the one-byte scripts first,
 * first+1, ... Its tx spends (prev, 0), or is coinbase-shaped when prev is
 * NULL. The txid is the one a body read computes. */
static void ai_make_block(struct block *b, const struct uint256 *prev,
                          size_t nout, unsigned char first)
{
    unsigned char sc[AI_GENESIS_OUTS];
    const unsigned char *scripts[AI_GENESIS_OUTS];
    size_t lens[AI_GENESIS_OUTS];
    int64_t values[AI_GENESIS_OUTS];
    for (size_t i = 0; i < nout; i++) {
        sc[i] = (unsigned char)(first + i);
        scripts[i] = &sc[i];
        lens[i] = 1;
        values[i] = 10 * (int64_t)(i + 1);
    }
    block_init(b);
    b->header.nVersion = 4;
    b->header.nBits = 0x2000ffff;
    b->num_vtx = 1;
    b->vtx = zcl_calloc(1, sizeof(struct transaction), "ai_fixture_vtx");
    transaction_init(&b->vtx[0]);
    ai_set_spend(&b->vtx[0], prev, 0);
    ai_set_vouts(&b->vtx[0], nout, values, scripts, lens);
    transaction_compute_hash(&b->vtx[0]);
}

/* Append a fixture body and attach its header identity to the block index. */
static bool ai_store_block(const char *datadir, struct block *b, int height,
                           struct block_index *bi)
{
    struct disk_block_pos pos = { .nFile = -1, .nPos = 0 };
    unsigned char magic[4] = { 0x24, 0xe9, 0x27, 0x64 };
    bool ok = write_block_to_disk(b, &pos, datadir, magic);
    block_index_init(bi);
    bi->nHeight = height;
    bi->nStatus |= BLOCK_HAVE_DATA;
    block_index_disk_pos_store(bi, pos.nFile, pos.nPos);
    return ok;
}

struct ai_tick_fixture {
    struct main_state ms;
    struct app_runtime_context runtime;
    struct block blocks[AI_CHAIN_BLOCKS];
    struct block_index chain[AI_CHAIN_BLOCKS];
    struct uint256 hashes[AI_CHAIN_BLOCKS];
};

/* Readable bodies at heights 0..2 in the active chain. Genesis pays
 * AI_GENESIS_OUTS outputs; blocks 1 and 2 pay AI_BLOCK_OUTS each, and block
 * 2 spends block 1's first output. */
static bool ai_tick_fixture_chain(struct ai_tick_fixture *f,
                                  const char *datadir)
{
    for (int h = 0; h < AI_CHAIN_BLOCKS; h++) {
        const struct uint256 *prev =
            h == 2 ? &f->blocks[1].vtx[0].hash : NULL;
        ai_make_block(&f->blocks[h], prev,
                      h == 0 ? AI_GENESIS_OUTS : AI_BLOCK_OUTS,
                      (unsigned char)(0x51 + 3 * h));
        if (h)
            f->blocks[h].header.hashPrevBlock = f->hashes[h - 1];
        if (!ai_store_block(datadir, &f->blocks[h], h, &f->chain[h]))
            return false;
        block_header_get_hash(&f->blocks[h].header, &f->hashes[h]);
        f->chain[h].phashBlock = &f->hashes[h];
        f->chain[h].pprev = h ? &f->chain[h - 1] : NULL;
        if (            !active_chain_install_tip_slot(&f->ms.chain_active, &f->chain[h]))
            return false;
    }
    return true;
}

/* The runtime one tick needs: datadir, main state with the fixture chain, no
 * disk floor, and H* pinned to 0 until a check pins another height. No
 * tip_finalize stage binds in this process, and an unbound stage is an
 * unknown frontier (-1), never H* = 0. */
static bool ai_tick_fixture_open(struct ai_tick_fixture *f, const char *dir)
{
    char netdir[1024];
    memset(f, 0, sizeof(*f));
    for (int h = 0; h < AI_CHAIN_BLOCKS; h++)
        block_init(&f->blocks[h]);
    main_state_init(&f->ms);
    f->runtime.main_state = &f->ms;
    if (!SetDataDir(dir))
        return false;
    GetDataDir(true, netdir, sizeof(netdir));
    index_fold_set_min_free_for_test(0);
    app_runtime_set_current(&f->runtime);
    address_index_service_set_hstar_for_test(0);
    return netdir[0] && ai_tick_fixture_chain(f, netdir) &&
           tip_finalize_stage_cursor() == 0 &&
           tip_finalize_stage_ready_cursor() == -1;
}

static void ai_tick_fixture_close(struct ai_tick_fixture *f)
{
    address_index_service_set_hstar_for_test(-1);
    app_runtime_set_current(NULL);
    index_fold_set_min_free_for_test(-1);
    (void)SetDataDir(NULL);
    main_state_free(&f->ms);
    for (int h = 0; h < AI_CHAIN_BLOCKS; h++)
        block_free(&f->blocks[h]);
}

/* A store without a persisted count: the first tick runs no count() and no
 * full scan; the census spans ticks and lands exact, a concurrent fold
 * included. */
static int ai_check_legacy_census(sqlite3 *db)
{
    int failures = 0;
    const int64_t legacy = 2 * (int64_t)ADDRESS_INDEX_CENSUS_ROWS + 123;
    const int64_t want = legacy + AI_GENESIS_OUTS;
    AI_CHECK("census: legacy store without a persisted count",
             ai_insert_legacy_rows(db, legacy) &&
             !ai_persisted_rows_are(db, legacy));
    struct ai_sql_census s;
    int folded = ai_tick_census(db, &s);
    AI_CHECK("first tick runs no count() and no full scan or sort",
             ai_tick_census_clean(&s));
    AI_CHECK("first tick folds genesis while the census runs", folded == 1);
    AI_CHECK("gauge reads unknown (-1) until the census completes",
             ai_dump_int("rows") == -1);
    /* A census tick scans at least one row and at most the row cap. */
    const int64_t min_ticks = (want + ADDRESS_INDEX_CENSUS_ROWS - 1) /
                              ADDRESS_INDEX_CENSUS_ROWS;
    int64_t ticks = 1;
    bool clean = true;
    while (ai_dump_int("rows") < 0 && ticks <= want + 1) {
        (void)ai_tick_census(db, &s);
        clean = clean && ai_tick_census_clean(&s);
        ticks++;
    }
    AI_CHECK("census ticks run no count() and no full scan or sort", clean);
    AI_CHECK("census spans at least ceil(rows / row cap) ticks",
             ticks >= min_ticks);
    AI_CHECK("gauge exact after the census and a concurrent fold",
             ai_rows_exact(db, want));
    folded = ai_tick_census(db, &s);
    AI_CHECK("caught-up tick reads the persisted count",
             folded == 0 && ai_tick_census_clean(&s) &&
             ai_rows_exact(db, want));
    return failures;
}

/* A deep-rewind reset zeroes the gauge; the refold keeps it exact. */
static int ai_check_reset_refold(sqlite3 *db)
{
    int failures = 0;
    uint8_t digest[32] = {0};
    int64_t resets = ai_dump_int("resets");
    AI_CHECK("cursor past H* forces a deep-rewind reset",
             address_index_set_cursor(db, 1, digest));
    struct ai_sql_census s;
    (void)ai_tick_census(db, &s);
    AI_CHECK("reset tick resets once", ai_dump_int("resets") == resets + 1);
    AI_CHECK("gauge 0 after the reset",
             ai_dump_int("rows") == 0 && address_index_row_count(db) == 0);
    int folded = ai_tick_census(db, &s);
    AI_CHECK("refold after the reset runs no count() and no full scan",
             folded == 1 && ai_tick_census_clean(&s));
    AI_CHECK("gauge exact after the refold",
             ai_rows_exact(db, AI_GENESIS_OUTS));
    return failures;
}

/* Fails block 2's spend of block 1's output, after block 2's outputs are
 * written, with RAISE(`action`). TEMP: the trigger never reaches the file. */
static bool ai_fault_spend(sqlite3 *db, const char *action)
{
    char sql[256];
    snprintf(sql, sizeof(sql),
             "CREATE TEMP TRIGGER ai_fault BEFORE UPDATE ON main.address_index "
             "WHEN NEW.spent_height = 2 "
             "BEGIN SELECT RAISE(%s, 'injected fault'); END",
             action);
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

/* Fails block 2's second output insert, after its first is written. */
static bool ai_fault_insert(sqlite3 *db)
{
    return sqlite3_exec(db,
        "CREATE TEMP TRIGGER ai_fault BEFORE INSERT ON main.address_index "
        "WHEN NEW.height = 2 AND NEW.vout = 1 "
        "BEGIN SELECT RAISE(ABORT, 'injected fault'); END",
        NULL, NULL, NULL) == SQLITE_OK;
}

static bool ai_fault_clear(sqlite3 *db)
{
    return sqlite3_exec(db, "DROP TRIGGER temp.ai_fault",
                        NULL, NULL, NULL) == SQLITE_OK;
}

static int64_t ai_cursor(sqlite3 *db)
{
    int64_t c = -2;
    return address_index_get_cursor(db, &c) ? c : -2;
}

/* Full-scan oracle: rows at or below `height`. */
static int64_t ai_rows_at_or_below(sqlite3 *db, int64_t height)
{
    sqlite3_stmt *st = NULL;
    int64_t n = -1;
    if (sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM address_index WHERE height <= ?",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, height);
        if (sqlite3_step(st) == SQLITE_ROW)
            n = sqlite3_column_int64(st, 0);
    }
    sqlite3_finalize(st);
    return n;
}

/* The persisted cursor and count describe rows that exist: every fixture
 * block at or below the cursor has its rows, and the count is theirs. */
static bool ai_state_matches_rows(sqlite3 *db)
{
    int64_t cursor = ai_cursor(db);
    int64_t want = ai_rows_through(cursor);
    return cursor >= 0 && ai_persisted_rows_are(db, want) &&
           ai_rows_at_or_below(db, cursor) == want;
}

/* An error SQLite answers by rolling back the whole batch (RAISE(ROLLBACK)
 * stands in for FULL or IOERR): the tick persists no cursor or count for
 * the rows it lost. Blocks 1 and 2 share one batch unless its wall budget
 * ends after block 1; then block 1 commits alone and block 2 fails first in
 * the next batch. Either way the fold stops at block 2. */
static int ai_check_rolled_back_batch(sqlite3 *db)
{
    int failures = 0;
    address_index_service_set_hstar_for_test(2);
    AI_CHECK("rolled-back batch: fault installed",
             ai_fault_spend(db, "ROLLBACK"));
    for (int i = 0; i < 2 && ai_dump_int("blocked_height") != 2; i++)
        (void)address_index_service_tick_once();
    AI_CHECK("rolled-back batch: the fold stops at block 2",
             ai_dump_int("blocked_height") == 2);
    AI_CHECK("rolled-back batch: cursor and count only for rows that exist",
             ai_state_matches_rows(db));
    AI_CHECK("rolled-back batch: fault removed", ai_fault_clear(db));
    return failures;
}

/* Block 2 fails midway twice, once in each pass, and leaves its outputs
 * above the cursor: what a failed batch commits beside the blocks before it,
 * and what a store written before the count was persisted may hold. Folding
 * block 2 then counts those rows exactly once. */
static int ai_check_part_written_block(sqlite3 *db, struct ai_tick_fixture *f)
{
    int failures = 0;
    address_index_service_set_hstar_for_test(1);
    for (int i = 0; i < 2 && ai_cursor(db) < 1; i++)
        (void)address_index_service_tick_once();
    AI_CHECK("part-written block: cursor 1 with an exact count",
             ai_cursor(db) == 1 && ai_rows_exact(db, ai_rows_through(1)));
    uint8_t digest[32] = {0};
    int added = 0;
    bool insert_fault = ai_fault_insert(db) &&
        !address_index_put_block(db, &f->blocks[2], 2, digest, &added) &&
        ai_fault_clear(db) && address_index_row_count(db) ==
                              ai_rows_through(1) + 1;
    bool spend_fault = ai_fault_spend(db, "ABORT") &&
        !address_index_put_block(db, &f->blocks[2], 2, digest, &added) &&
        ai_fault_clear(db) && address_index_row_count(db) ==
                              ai_rows_through(2);
    AI_CHECK("part-written block: insert fault after one output written",
             insert_fault);
    AI_CHECK("part-written block: spend fault after every output written",
             spend_fault);
    AI_CHECK("part-written block: the count covers rows at or below cursor",
             ai_state_matches_rows(db));
    address_index_service_set_hstar_for_test(2);
    int folded = address_index_service_tick_once();
    AI_CHECK("part-written block: its fold counts its rows once",
             folded == 1 && ai_cursor(db) == 2 &&
             ai_rows_exact(db, ai_rows_through(2)));
    return failures;
}

/* Bytes in `path`; -1 when it cannot be opened (an absent WAL reads -1). */
static long ai_file_bytes(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return -1;
    long n = fseek(fp, 0, SEEK_END) == 0 ? ftell(fp) : -1;
    fclose(fp);
    return n;
}

/* Everything an idle tick could disturb in the projection store. */
struct ai_store_mark {
    sqlite3_int64 changes;
    long db_bytes;
    long wal_bytes;
    int64_t cursor;
    int64_t rows;
    int64_t resets;
};

static void ai_store_mark_take(sqlite3 *db, const char *dir,
                               struct ai_store_mark *m)
{
    char path[1024];
    m->changes = sqlite3_total_changes64(db);
    snprintf(path, sizeof(path), "%s/progress.kv", dir);
    m->db_bytes = ai_file_bytes(path);
    snprintf(path, sizeof(path), "%s/progress.kv-wal", dir);
    m->wal_bytes = ai_file_bytes(path);
    m->cursor = ai_cursor(db);
    m->rows = address_index_row_count(db);
    m->resets = ai_dump_int("resets");
}

static bool ai_store_mark_same(const struct ai_store_mark *a,
                               const struct ai_store_mark *b)
{
    return a->changes == b->changes && a->db_bytes == b->db_bytes &&
           a->wal_bytes == b->wal_bytes && a->cursor == b->cursor &&
           a->rows == b->rows && a->resets == b->resets;
}

#define AI_IDLE_TICKS 16

/* Repeated supervisor ticks of the fold; returns the blocks they folded. */
static int ai_idle_ticks(void)
{
    int folded = 0;
    for (int i = 0; i < AI_IDLE_TICKS; i++)
        folded += address_index_service_tick_once();
    return folded;
}

/* Idle at tip, and the unknown frontier of boot (no tip_finalize stage bound
 * yet), each write nothing to progress.kv: zero changes on the handle, the
 * file and its WAL keep their size, no deep-rewind reset, no cursor move. */
static int ai_check_idle_ticks_write_nothing(sqlite3 *db, const char *dir)
{
    int failures = 0;
    struct ai_store_mark before, after;
    address_index_service_set_hstar_for_test(2);
    ai_store_mark_take(db, dir, &before);
    int folded = ai_idle_ticks();
    ai_store_mark_take(db, dir, &after);
    AI_CHECK("idle at tip: the fold is caught up to H* 2", before.cursor == 2);
    AI_CHECK("idle at tip: repeated ticks fold nothing", folded == 0);
    AI_CHECK("idle at tip: zero progress.kv changes, file and WAL unchanged",
             ai_store_mark_same(&before, &after));

    address_index_service_set_hstar_for_test(-1);
    ai_store_mark_take(db, dir, &before);
    folded = ai_idle_ticks();
    ai_store_mark_take(db, dir, &after);
    AI_CHECK("unknown H*: no tip_finalize stage is bound",
             tip_finalize_stage_ready_cursor() == -1 &&
             tip_finalize_stage_cursor() == 0);
    AI_CHECK("unknown H*: cursor 2 sits past the unbound stage's 0",
             before.cursor == 2);
    AI_CHECK("unknown H*: repeated ticks fold nothing", folded == 0);
    AI_CHECK("unknown H*: no deep-rewind reset, zero progress.kv writes",
             ai_store_mark_same(&before, &after));
    return failures;
}

static int ai_check_row_gauge(sqlite3 *db, const char *dir)
{
    int failures = 0;
    struct ai_tick_fixture f;
    bool up = ai_tick_fixture_open(&f, dir);
    AI_CHECK("tick fixture: datadir, chain bodies, runtime, H* 0", up);
    if (up) {
        failures += ai_check_legacy_census(db);
        failures += ai_check_reset_refold(db);
        failures += ai_check_rolled_back_batch(db);
        failures += ai_check_part_written_block(db, &f);
        failures += ai_check_idle_ticks_write_nothing(db, dir);
    }
    ai_tick_fixture_close(&f);
    return failures;
}

#define AI_REORG_TIP 4

struct ai_reorg_branch {
    struct block bodies[AI_REORG_TIP + 1];
    struct block_index indexes[AI_REORG_TIP + 1];
    struct uint256 hashes[AI_REORG_TIP + 1];
};

static bool ai_reorg_install(struct ai_reorg_branch *branch,
                             struct main_state *ms, const char *datadir,
                             struct block_index *parent, int common,
                             bool replacement)
{
    for (int h = parent ? parent->nHeight + 1 : 0; h <= AI_REORG_TIP; h++) {
        struct block *body = &branch->bodies[h];
        const struct uint256 *spend = !replacement && h == common + 1
            ? &branch->bodies[common].vtx[0].hash : NULL;
        ai_make_block(body, spend, 1,
                      (unsigned char)(0x30 + h + (replacement ? 16 : 0)));
        if (parent)
            body->header.hashPrevBlock = *parent->phashBlock;
        body->header.nTime = (uint32_t)(1 + h + (replacement ? 16 : 0));
        struct block_index *bi = &branch->indexes[h];
        if (!ai_store_block(datadir, body, h, bi))
            return false;
        block_header_get_hash(&body->header, &branch->hashes[h]);
        bi->phashBlock = &branch->hashes[h];
        bi->pprev = parent;
        if (!active_chain_install_tip_slot(&ms->chain_active, bi))
            return false;
        parent = bi;
    }
    return true;
}

static bool ai_reorg_exec(sqlite3 *db, const char *sql)
{
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static bool ai_reorg_empty(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    bool ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

static bool ai_reorg_equivalent(sqlite3 *db, const char *table)
{
    char sql[512];
    snprintf(sql, sizeof(sql),
             "SELECT * FROM %s EXCEPT SELECT * FROM temp.want_%s",
             table, table);
    if (!ai_reorg_empty(db, sql))
        return false;
    snprintf(sql, sizeof(sql),
             "SELECT * FROM temp.want_%s EXCEPT SELECT * FROM %s",
             table, table);
    return ai_reorg_empty(db, sql);
}

static int64_t ai_tx_resets(void)
{
    struct json_value out;
    json_init(&out);
    txindex_dump_state_json(&out, NULL);
    int64_t resets = json_get_int(json_get(&out, "resets"));
    json_free(&out);
    return resets;
}

static bool ai_reorg_at(sqlite3 *db, int64_t height)
{
    int64_t tx = -2;
    return ai_cursor(db) == height &&
           txindex_projection_get_cursor(db, &tx) && tx == height;
}

static bool ai_reorg_fold(sqlite3 *db, int height)
{
    for (int i = 0; i <= AI_REORG_TIP + 1; i++) {
        (void)address_index_service_tick_once();
        (void)txindex_projection_service_tick_once();
        if (ai_reorg_at(db, height))
            return true;
    }
    return false;
}

static bool ai_reorg_tip_removed(sqlite3 *db, int common)
{
    char sql[256];
    snprintf(sql, sizeof(sql),
             "SELECT 1 FROM address_index WHERE height>%d OR spent_height>%d "
             "UNION ALL SELECT 1 FROM txindex WHERE height>%d",
             common, common, common);
    return ai_reorg_empty(db, sql) &&
           address_index_row_count(db) == common + 1 &&
           txindex_projection_row_count(db) == common + 1;
}

static int ai_reorg_compare_fresh(sqlite3 *db)
{
    int failures = 0;
    static const char *const tables[] = {
        "address_index", "txindex", "address_index_state", "txindex_state",
        "address_index_checkpoints", "txindex_checkpoints",
        "address_index_spend_undo",
    };
    char sql[256];
    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        snprintf(sql, sizeof(sql), "CREATE TEMP TABLE want_%s AS SELECT * FROM %s",
                 tables[i], tables[i]);
        AI_CHECK("snapshot reconciled projection table", ai_reorg_exec(db, sql));
    }
    AI_CHECK("fresh comparison: clear both projection schemas",
             address_index_drop(db) && address_index_ensure_schema(db) &&
             txindex_projection_drop(db) && txindex_projection_ensure_schema(db));
    AI_CHECK("fresh comparison: fold replacement chain from genesis",
             ai_reorg_fold(db, AI_REORG_TIP));
    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        AI_CHECK("every projection row and metadata value matches fresh fold",
                 ai_reorg_equivalent(db, tables[i]));
        snprintf(sql, sizeof(sql), "DROP TABLE temp.want_%s", tables[i]);
        AI_CHECK("drop comparison table", ai_reorg_exec(db, sql));
    }
    return failures;
}

static int ai_reorg_corrupt_cursor(sqlite3 *db, bool legacy)
{
    int failures = 0;
    int64_t resets = ai_dump_int("resets");
    int64_t tx_resets = ai_tx_resets();
    const char *sql = legacy
        ? "DELETE FROM address_index_checkpoints; DELETE FROM txindex_checkpoints; "
          "DELETE FROM txindex_state WHERE k='digest'"
        : "UPDATE address_index_state SET v=x'ff' WHERE k='cursor'; "
          "DELETE FROM txindex_checkpoints; DELETE FROM txindex_state";
    if (legacy)
        address_index_service_set_hstar_for_test(AI_REORG_TIP - 1);
    AI_CHECK("prepare corrupt cursor or unprovable legacy state", ai_reorg_exec(db, sql));
    (void)address_index_service_tick_once();
    (void)txindex_projection_service_tick_once();
    AI_CHECK("unprovable cursors reset both projections cleanly",
             ai_reorg_at(db, -1) && address_index_row_count(db) == 0 &&
             txindex_projection_row_count(db) == 0 &&
             ai_dump_int("resets") == resets + 1 &&
             ai_tx_resets() == tx_resets + 1);
    return failures;
}

static int ai_reorg_rollback_fault(sqlite3 *db, int common)
{
    int failures = 0;
    AI_CHECK("inject a failure after both rollback paths delete tip rows",
             ai_reorg_exec(db,
                "CREATE TEMP TRIGGER ai_rewind_fault BEFORE UPDATE ON address_index "
                "BEGIN SELECT RAISE(ABORT,'rewind fault'); END;"
                "CREATE TEMP TRIGGER tx_rewind_fault BEFORE INSERT ON txindex_state "
                "BEGIN SELECT RAISE(ABORT,'rewind fault'); END;"));
    (void)address_index_service_tick_once();
    (void)txindex_projection_service_tick_once();
    AI_CHECK("failed rollback preserves both original indexes and cursors",
             ai_reorg_at(db, AI_REORG_TIP) &&
             ai_reorg_tip_removed(db, AI_REORG_TIP));
    AI_CHECK("permit suffix rollback and reject any prefix delete",
             ai_reorg_exec(db,
                 "DROP TRIGGER ai_rewind_fault; DROP TRIGGER tx_rewind_fault;"));
    char sql[512];
    snprintf(sql, sizeof(sql),
             "CREATE TEMP TRIGGER ai_keep_prefix BEFORE DELETE ON address_index "
             "WHEN OLD.height<=%d BEGIN SELECT RAISE(ABORT,'prefix delete'); END;"
             "CREATE TEMP TRIGGER tx_keep_prefix BEFORE DELETE ON txindex "
             "WHEN OLD.height<=%d BEGIN SELECT RAISE(ABORT,'prefix delete'); END;",
             common, common);
    AI_CHECK("protect every common-prefix row", ai_reorg_exec(db, sql));
    return failures;
}

static void ai_reorg_hstar(int height)
{
    address_index_service_set_hstar_for_test(height);
    txindex_projection_service_set_hstar_for_test(height);
}

static bool ai_reorg_upgrade(sqlite3 *db, int common)
{
    int64_t resets = ai_dump_int("resets"), tx_resets = ai_tx_resets();
    ai_reorg_hstar(common);
    if (!ai_reorg_fold(db, common) ||
        !ai_reorg_exec(db, "DELETE FROM address_index_checkpoints; "
                         "DELETE FROM txindex_checkpoints; "
                         "DROP INDEX address_index_height; "
                         "DROP INDEX address_index_spent_height"))
        return false;
    return address_index_service_tick_once() == 0 &&
           txindex_projection_service_tick_once() == 0 &&
           ai_reorg_at(db, common) && ai_reorg_tip_removed(db, common) &&
           ai_dump_int("resets") == resets && ai_tx_resets() == tx_resets &&
           ai_reorg_empty(db, "SELECT 1 WHERE "
               "(SELECT count(*) FROM address_index_checkpoints)!=1 OR "
               "(SELECT count(*) FROM txindex_checkpoints)!=1");
}

static int ai_check_reorg(sqlite3 *db, const char *dir, int depth, bool legacy)
{
    int failures = 0;
    struct ai_tick_fixture f;
    struct ai_reorg_branch old = {0}, fork = {0};
    int common = AI_REORG_TIP - depth;
    char netdir[1024];
    bool ready = ai_tick_fixture_open(&f, dir);
    GetDataDir(true, netdir, sizeof(netdir));
    AI_CHECK("reorg fixture starts with empty indexes",
             ready && address_index_drop(db) && address_index_ensure_schema(db) &&
             txindex_projection_drop(db) && txindex_projection_ensure_schema(db));
    ai_reorg_hstar(AI_REORG_TIP);
    int64_t resets = ai_dump_int("resets"), tx_resets = ai_tx_resets();
    AI_CHECK("install original branch",
             ai_reorg_install(&old, &f.ms, netdir, NULL, common, false));
    if (legacy) {
        AI_CHECK("adopt legacy cursors without resetting", ai_reorg_upgrade(db, common));
        ai_reorg_hstar(AI_REORG_TIP);
    }
    AI_CHECK("fold original branch", ai_reorg_fold(db, AI_REORG_TIP));
    AI_CHECK("install same-height replacement branch",
             ai_reorg_install(&fork, &f.ms, netdir, &old.indexes[common],
                              common, true));
    if (depth == 1) {
        ai_reorg_hstar(common);
    }
    failures += ai_reorg_rollback_fault(db, common);
    (void)address_index_service_tick_once();
    (void)txindex_projection_service_tick_once();
    AI_CHECK("only disconnected rows and their spend markers are removed",
             ai_reorg_at(db, common) && ai_reorg_tip_removed(db, common) &&
             ai_dump_int("resets") == resets && ai_tx_resets() == tx_resets);
    AI_CHECK("remove prefix protection after rollback",
             ai_reorg_exec(db, "DROP TRIGGER ai_keep_prefix;"
                               "DROP TRIGGER tx_keep_prefix;"));
    ai_reorg_hstar(AI_REORG_TIP);
    AI_CHECK("replacement branch folds with zero full resets",
             ai_reorg_fold(db, AI_REORG_TIP) && ai_dump_int("resets") == resets &&
             ai_tx_resets() == tx_resets);
    if (legacy)
        AI_CHECK("legacy rewind created both address range indexes",
                 ai_reorg_empty(db, "SELECT 1 WHERE (SELECT count(*) FROM sqlite_schema "
                     "WHERE name IN ('address_index_height','address_index_spent_height'))!=2"));
    else
        failures += ai_reorg_compare_fresh(db);
    failures += ai_reorg_corrupt_cursor(db, legacy);
    txindex_projection_service_set_hstar_for_test(-1);
    ai_tick_fixture_close(&f);
    for (int h = 0; h <= AI_REORG_TIP; h++) {
        block_free(&old.bodies[h]);
        block_free(&fork.bodies[h]);
    }
    return failures;
}

int test_address_index(void);
int test_address_index(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "address_index", "main");

    AI_CHECK("progress_store opens", progress_store_open(dir));
    /* Wave A2 split: the address_index fold + keyed dumper query run on the
     * projection handle. Open it (same physical file) so the dumper assertions
     * below observe the rows the raw primitives commit. */
    AI_CHECK("projection_store opens", projection_store_open(dir));
    /* A4/A3 physical split: address_index is a projection table written and read
     * through the projection handle (progress.kv), a DIFFERENT file from the
     * consensus.db kernel. Fold + dump on that handle so they see the same rows. */
    sqlite3 *db = projection_store_db();
    AI_CHECK("db handle", db != NULL);

    failures += ai_check_enable_gate();
    failures += ai_check_schema_bootstrap(db);

    /* ── scripts (exercise every classification branch) ──────────── */
    unsigned char scA[25]; /* P2PKH */
    scA[0] = 0x76; scA[1] = 0xa9; scA[2] = 20;
    for (int i = 0; i < 20; i++) scA[3 + i] = (unsigned char)(0x10 + i);
    scA[23] = 0x88; scA[24] = 0xac;

    unsigned char scB[8] = { 0x6a, 'Z','N','A','M', 0x01, 0x02, 0x03 }; /* OP_RETURN */
    unsigned char scC[5] = { 0x51, 0x52, 0x53, 0x54, 0x55 };            /* nonstandard */
    unsigned char scD[25]; /* another P2PKH */
    scD[0] = 0x76; scD[1] = 0xa9; scD[2] = 20;
    for (int i = 0; i < 20; i++) scD[3 + i] = (unsigned char)(0xA0 + i);
    scD[23] = 0x88; scD[24] = 0xac;

    uint8_t shA[32], shB[32], shC[32], shD[32];
    address_index_scripthash(scA, sizeof(scA), shA);
    address_index_scripthash(scB, sizeof(scB), shB);
    address_index_scripthash(scC, sizeof(scC), shC);
    address_index_scripthash(scD, sizeof(scD), shD);

    failures += ai_check_scripthash_identity(scA, sizeof(scA), shA, shB,
                                             shC, shD);

    /* ── block 100: coinbase(A) + tx_p(B,C) ──────────────────────── */
    struct block blk100; block_init(&blk100);
    blk100.num_vtx = 2;
    blk100.vtx = zcl_calloc(2, sizeof(struct transaction), "b100");
    transaction_init(&blk100.vtx[0]);
    transaction_init(&blk100.vtx[1]);
    ai_set_txid(&blk100.vtx[0], 0xC0); /* coinbase, txid CB */
    ai_set_txid(&blk100.vtx[1], 0x50); /* txid P */
    ai_set_spend(&blk100.vtx[0], NULL, 0);            /* coinbase null prevout */
    {
        struct uint256 dummy; uint256_set_null(&dummy); dummy.data[0] = 0x77;
        ai_set_spend(&blk100.vtx[1], &dummy, 0);      /* spends a non-indexed prevout */
    }
    {
        int64_t vA[1] = { 1000 };
        const unsigned char *sA[1] = { scA }; size_t lA[1] = { sizeof(scA) };
        ai_set_vouts(&blk100.vtx[0], 1, vA, sA, lA);
        int64_t vBC[2] = { 0, 2000 };
        const unsigned char *sBC[2] = { scB, scC };
        size_t lBC[2] = { sizeof(scB), sizeof(scC) };
        ai_set_vouts(&blk100.vtx[1], 2, vBC, sBC, lBC);
    }

    /* ── block 101: tx_s spends (CB,0) -> creates D ───────────────── */
    struct block blk101; block_init(&blk101);
    blk101.num_vtx = 1;
    blk101.vtx = zcl_calloc(1, sizeof(struct transaction), "b101");
    transaction_init(&blk101.vtx[0]);
    ai_set_txid(&blk101.vtx[0], 0x51); /* txid S */
    ai_set_spend(&blk101.vtx[0], &blk100.vtx[0].hash, 0); /* spends A's output */
    {
        int64_t vD[1] = { 900 };
        const unsigned char *sD[1] = { scD }; size_t lD[1] = { sizeof(scD) };
        ai_set_vouts(&blk101.vtx[0], 1, vD, sD, lD);
    }

    /* Fold ascending, maintaining the running digest. */
    uint8_t digest[32]; memset(digest, 0, 32);
    int added100 = 0, added101 = 0;
    AI_CHECK("put block 100",
             address_index_put_block(db, &blk100, 100, digest, &added100));
    AI_CHECK("block 100 added 3 rows", added100 == 3);
    uint8_t digest_after_100[32]; memcpy(digest_after_100, digest, 32);
    AI_CHECK("digest advanced after block 100",
             memcmp(digest_after_100, (uint8_t[32]){0}, 32) != 0);
    AI_CHECK("put block 101",
             address_index_put_block(db, &blk101, 101, digest, &added101));
    AI_CHECK("block 101 added 1 row", added101 == 1);
    AI_CHECK("digest advanced after block 101",
             memcmp(digest, digest_after_100, 32) != 0);
    uint8_t digest_full[32]; memcpy(digest_full, digest, 32);

    failures += ai_check_spent_appearance(db, shA, &blk101);
    failures += ai_check_remaining_appearances(db, shB, shC, shD);

    /* Row count reflects the 4 outputs across both blocks. */
    AI_CHECK("row_count == 4", address_index_row_count(db) == 4);

    failures += ai_check_idempotent_refold(db, &blk100, digest, shA);

    failures += ai_check_cursor_digest_persist(db, digest_full);

    failures += ai_check_drop_and_rederive(db, &blk100, &blk101, digest_full);

    failures += ai_check_dump_state_queries(shC);

    failures += ai_check_fold_throughput(db);

    failures += ai_check_backfill_safety(db, dir);

    failures += ai_check_row_gauge(db, dir);
    failures += ai_check_reorg(db, dir, 1, false);
    failures += ai_check_reorg(db, dir, 1, true);
    failures += ai_check_reorg(db, dir, 3, false);

    /* cleanup */
    for (size_t i = 0; i < blk100.num_vtx; i++)
        transaction_free(&blk100.vtx[i]);
    free(blk100.vtx);
    transaction_free(&blk101.vtx[0]);
    free(blk101.vtx);
    projection_store_close();
    progress_store_close();
    (void)test_rm_rf_recursive(dir);   /* the tick fixture adds blocks/ */
    return failures;
}
