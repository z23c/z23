/* SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rhett Creighton
 *
 * ZIP-209 pool-totals seeder (lane 2b): fills shielded_pool_totals from the
 * block bodies up to cursor-1 on a node that synced before the table
 * existed. A synthetic active chain plus an injected body reader stand in
 * for the blk files; the store is an in-memory sqlite. */

#include "test/test_core.h"

#include "chain/chain.h"
#include "chain/chainparams.h"
#include "core/uint256.h"
#include "jobs/utxo_apply_delta.h"
#include "jobs/utxo_apply_turnstile.h"
#include "jobs/utxo_apply_turnstile_seed.h"
#include "platform/clock.h"
#include "platform/time_compat.h"
#include "storage/progress_store.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "storage/shielded_pool_kv.h"
#include "util/blocker.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SD_CHECK(name, expr) do {                          \
    printf("utxo_apply_turnstile_seed: %s... ", (name));   \
    if ((expr)) printf("OK\n");                            \
    else { printf("FAIL\n"); failures++; }                 \
} while (0)

struct sd_fx {
    sqlite3 *db;
    struct main_state ms;
    struct block_index *bi;
    struct uint256 *hash;
    int64_t *sprout;    /* per-height block values (the body decides) */
    int64_t *sapling;
    int64_t *ironwood;
    int n;
    int fail_h;         /* reader refuses this height, -1 none */
};

static int64_t sd_sprout_of(int h) { return h % 3; }
static int64_t sd_sapling_of(int h) { return h + 1; }

static bool sd_reader(struct block *out, const struct block_index *bi,
                      const char *datadir, void *user)
{
    (void)datadir;
    struct sd_fx *fx = user;
    int h = bi->nHeight;
    memset(out, 0, sizeof(*out));
    if (h < 0 || h >= fx->n || h == fx->fail_h)
        return false;
    out->num_vtx = 1;
    out->vtx = zcl_calloc(1, sizeof(struct transaction), "sd_tx");
    out->vtx[0].value_balance = -fx->sapling[h]; /* pool delta = -valueBalance */
    out->vtx[0].ironwood_value_balance = fx->ironwood[h];
    if (fx->sprout[h] != 0) {
        out->vtx[0].num_joinsplit = 1;
        out->vtx[0].v_joinsplit =
            zcl_calloc(1, sizeof(struct js_description), "sd_js");
        out->vtx[0].v_joinsplit[0].vpub_old = fx->sprout[h];
    }
    return true;
}

static void sd_set_cursor(struct sd_fx *fx, int64_t cursor)
{
    char sql[160];
    snprintf(sql, sizeof(sql),
             "INSERT OR REPLACE INTO stage_cursor(name,cursor,updated_at) "
             "VALUES('utxo_apply',%lld,0)", (long long)cursor);
    sqlite3_exec(fx->db, sql, NULL, NULL, NULL);
}

static bool sd_open(struct sd_fx *fx, int n, int64_t cursor)
{
    memset(fx, 0, sizeof(*fx));
    fx->n = n;
    fx->fail_h = -1;
    fx->bi = zcl_calloc((size_t)n, sizeof(struct block_index), "sd_bi");
    fx->hash = zcl_calloc((size_t)n, sizeof(struct uint256), "sd_hash");
    fx->sprout = zcl_calloc((size_t)n, sizeof(int64_t), "sd_sp");
    fx->sapling = zcl_calloc((size_t)n, sizeof(int64_t), "sd_sa");
    fx->ironwood = zcl_calloc((size_t)n, sizeof(int64_t), "sd_iw");
    main_state_init(&fx->ms);
    /* Keep the zeroed IBD tip age and no-checkpoint flag. */
    fx->ms.nMaxTipAge = 0;
    fx->ms.fCheckpointsEnabled = false;
    for (int i = 0; i < n; i++) {
        fx->hash[i].data[0] = (unsigned char)(i & 0xff);
        fx->hash[i].data[1] = (unsigned char)(i >> 8);
        fx->hash[i].data[31] = 0x5a;
        block_index_init(&fx->bi[i]);
        fx->bi[i].phashBlock = &fx->hash[i];
        fx->bi[i].nHeight = i;
        fx->bi[i].nFile = 0;
        fx->bi[i].nDataPos = 1;
        fx->bi[i].nStatus = BLOCK_HAVE_DATA;
        if (i > 0)
            fx->bi[i].pprev = &fx->bi[i - 1];
        fx->sprout[i] = sd_sprout_of(i);
        fx->sapling[i] = sd_sapling_of(i);
    }
    active_chain_move_window_tip(&fx->ms.chain_active, &fx->bi[n - 1]);
    if (sqlite3_open(":memory:", &fx->db) != SQLITE_OK ||
        !shielded_pool_kv_ensure_schema(fx->db) ||
        sqlite3_exec(fx->db,
            "CREATE TABLE stage_cursor(name TEXT PRIMARY KEY,"
            "cursor INTEGER NOT NULL,updated_at INTEGER NOT NULL)",
            NULL, NULL, NULL) != SQLITE_OK)
        return false;
    sd_set_cursor(fx, cursor);
    utxo_apply_turnstile_seed_reset_for_test();
    return true;
}

static void sd_close(struct sd_fx *fx)
{
    utxo_apply_turnstile_seed_reset_for_test();
    sqlite3_close(fx->db);
    main_state_free(&fx->ms);
    free(fx->bi);
    free(fx->hash);
    free(fx->sprout);
    free(fx->sapling);
    free(fx->ironwood);
}

static bool sd_run(struct sd_fx *fx)
{
    return utxo_apply_turnstile_seed_run(fx->db, &fx->ms, "", sd_reader, fx);
}

static int64_t sd_max(struct sd_fx *fx)
{
    int64_t h = -1;
    bool found = false;
    return shielded_pool_kv_max_height(fx->db, &h, &found) && found ? h : -1;
}

static bool sd_row_is(struct sd_fx *fx, int64_t h, int64_t sp, int64_t sa)
{
    int64_t a = 0, b = 0;
    bool found = false;
    return shielded_pool_kv_get(fx->db, h, &a, &b, &found) && found &&
           a == sp && b == sa;
}

static void sd_sums(int upto, int64_t *sp, int64_t *sa)
{
    *sp = *sa = 0;
    for (int h = 0; h <= upto; h++) {
        *sp += sd_sprout_of(h);
        *sa += sd_sapling_of(h);
    }
}

static int test_seed_empty_table(void)
{
    int failures = 0;
    struct sd_fx fx;
    int64_t sp, sa;
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    while (sd_run(&fx)) {}
    sd_sums(9, &sp, &sa);
    SD_CHECK("empty table seeds 0..cursor-1", sd_max(&fx) == 9);
    SD_CHECK("row cursor-1 equals the summed block values",
             sd_row_is(&fx, 9, sp, sa));
    sd_sums(0, &sp, &sa);
    SD_CHECK("genesis row is its own block values", sd_row_is(&fx, 0, sp, sa));
    SD_CHECK("seeded range is idle once complete", !sd_run(&fx));
    sd_close(&fx);
    return failures;
}

static int test_seed_bounded_slice(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 2600, 2600));
    SD_CHECK("one call writes rows", sd_run(&fx));
    SD_CHECK("one call writes at most 1024 rows", sd_max(&fx) == 1023);
    SD_CHECK("second call continues the run", sd_run(&fx) &&
             sd_max(&fx) == 2047);
    sd_close(&fx);
    return failures;
}

static int test_seed_missing_body(void)
{
    int failures = 0;
    struct sd_fx fx;
    struct utxo_apply_turnstile_seed_stats st;
    SD_CHECK("fixture", sd_open(&fx, 10, 5));
    while (sd_run(&fx)) {}
    SD_CHECK("seeded 0..4", sd_max(&fx) == 4);
    sd_set_cursor(&fx, 10);
    fx.fail_h = 5;
    SD_CHECK("missing body at K+1 writes nothing", !sd_run(&fx) &&
             sd_max(&fx) == 4);
    utxo_apply_turnstile_seed_stats_get(&st);
    SD_CHECK("missing body raises the transient blocker",
             blocker_exists("utxo_apply.turnstile_seed_body") &&
             !strcmp(st.hold, "body"));
    fx.fail_h = -1;
    SD_CHECK("readable body resumes seeding", sd_run(&fx) && sd_max(&fx) == 9);
    utxo_apply_turnstile_seed_stats_get(&st);
    SD_CHECK("blocker clears once the body reads",
             !blocker_exists("utxo_apply.turnstile_seed_body") &&
             !strcmp(st.hold, "none"));
    sd_close(&fx);
    return failures;
}

static int test_seed_ignores_cached_values(void)
{
    int failures = 0;
    struct sd_fx fx;
    int64_t sp, sa;
    SD_CHECK("fixture", sd_open(&fx, 8, 8));
    for (int i = 0; i < 8; i++) {   /* wrong either way: junk and zero */
        fx.bi[i].nSproutValue = (i % 2) ? 777 : 0;
        fx.bi[i].nSaplingValue = (i % 2) ? 0 : -555;
    }
    while (sd_run(&fx)) {}
    sd_sums(7, &sp, &sa);
    SD_CHECK("the body decides, the cached columns are ignored",
             sd_max(&fx) == 7 && sd_row_is(&fx, 7, sp, sa));
    sd_close(&fx);
    return failures;
}

static void sd_rewind_hook(void *user)
{
    sd_set_cursor(user, 3);
}

static void sd_rehash_hook(void *user)
{
    struct sd_fx *fx = user;
    static struct uint256 other;
    other.data[0] = 0xee;
    fx->bi[4].phashBlock = &other;
}

static int test_seed_discards_stale_slice(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_rewind_hook, &fx);
    SD_CHECK("cursor rewound between phases keeps only heights < cursor",
             sd_run(&fx) && sd_max(&fx) == 2);
    sd_close(&fx);
    SD_CHECK("fixture 2", sd_open(&fx, 10, 10));
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_rehash_hook, &fx);
    SD_CHECK("changed active-chain hash discards the slice",
             !sd_run(&fx) && sd_max(&fx) == -1);
    sd_close(&fx);
    return failures;
}

static int test_seed_handoff(void)
{
    int failures = 0;
    struct sd_fx fx;
    struct delta_summary s;
    struct utxo_apply_turnstile_pending p;
    struct block blk;
    int64_t sp, sa;
    SD_CHECK("fixture", sd_open(&fx, 10, 9));   /* genesis datadir shape */
    while (sd_run(&fx)) {}
    SD_CHECK("genesis row written from the genesis body",
             sd_row_is(&fx, 0, sd_sprout_of(0), sd_sapling_of(0)));
    memset(&s, 0, sizeof(s));
    s.ok = true;
    s.status = "ok";
    SD_CHECK("reader for cursor body", sd_reader(&blk, &fx.bi[9], "", &fx));
    SD_CHECK("stage apply of the cursor height finds its parent row",
             utxo_apply_turnstile_stage_check(fx.db, &blk, 9, NULL, &s, &p) &&
             p.write);
    sd_sums(9, &sp, &sa);
    SD_CHECK("stage continues the run with the right totals",
             p.sprout == sp && p.sapling == sa &&
             shielded_pool_kv_put(fx.db, 9, p.sprout, p.sapling) &&
             sd_max(&fx) == 9);
    block_free(&blk);
    sd_close(&fx);
    return failures;
}

static int test_seed_negative_total(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    fx.sapling[3] = -1000;
    SD_CHECK("slice writes rows below the finding", sd_run(&fx));
    SD_CHECK("no row at or above the negative total", sd_max(&fx) == 2);
    SD_CHECK("a transient blocker names the finding",
             blocker_exists("utxo_apply.turnstile_seed_negative"));
    SD_CHECK("seeding stops", !sd_run(&fx) && sd_max(&fx) == 2);
    sd_close(&fx);
    return failures;
}

/* Mainnet stores no genesis body: the seeder must start from zero totals
 * there instead of holding on a body that never exists. */
static int test_seed_genesis_without_body(void)
{
    int failures = 0;
    struct sd_fx fx;
    struct utxo_apply_turnstile_seed_stats st;
    int64_t sp, sa;
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    fx.bi[0].nFile = -1;
    fx.bi[0].nDataPos = 0;
    fx.bi[0].nStatus = 0;
    while (sd_run(&fx)) {}
    SD_CHECK("seeding passes a body-less genesis", sd_max(&fx) == 9);
    SD_CHECK("genesis row is zero totals", sd_row_is(&fx, 0, 0, 0));
    sd_sums(9, &sp, &sa);
    sp -= sd_sprout_of(0);
    sa -= sd_sapling_of(0);
    SD_CHECK("later rows sum from a zero genesis", sd_row_is(&fx, 9, sp, sa));
    utxo_apply_turnstile_seed_stats_get(&st);
    SD_CHECK("no body blocker for genesis",
             !blocker_exists("utxo_apply.turnstile_seed_body") &&
             !strcmp(st.hold, "none"));
    sd_close(&fx);
    /* An indexed genesis whose body read fails is zero totals too. */
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    fx.fail_h = 0;
    while (sd_run(&fx)) {}
    SD_CHECK("seeding passes an unreadable genesis", sd_max(&fx) == 9);
    SD_CHECK("unreadable genesis row is zero totals", sd_row_is(&fx, 0, 0, 0));
    SD_CHECK("later rows sum from a zero genesis", sd_row_is(&fx, 9, sp, sa));
    sd_close(&fx);
    return failures;
}

/* ---- mutation-gap cases: exact stats, one-row slices, hold names, the
 * commit-phase re-checks and the reset hook. ---- */

static bool sd_stats_are(int64_t through, uint64_t rows, uint64_t slices,
                         const char *hold)
{
    struct utxo_apply_turnstile_seed_stats st;
    utxo_apply_turnstile_seed_stats_get(&st);
    return st.seeded_through == through && st.rows_written == rows &&
           st.slices == slices && !strcmp(st.hold, hold);
}

static int test_seed_stats_exact(void)
{
    int failures = 0;
    struct sd_fx fx;
    struct utxo_apply_turnstile_seed_stats st;
    SD_CHECK("fixture", sd_open(&fx, 2600, 2600));
    SD_CHECK("first slice reports its rows, slice and height",
             sd_run(&fx) && sd_stats_are(1023, 1024, 1, "none"));
    utxo_apply_turnstile_seed_stats_get(&st);
    SD_CHECK("reading 1024 bodies is accounted in read_us_total",
             st.read_us_total > 0);
    SD_CHECK("second slice accumulates the counters",
             sd_run(&fx) && sd_stats_are(2047, 2048, 2, "none"));
    sd_close(&fx);
    return failures;
}

static void sd_rewind_all_hook(void *user)
{
    sd_set_cursor(user, 0);
}

static int test_seed_single_row_slice(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 10, 1));   /* only genesis is below 1 */
    SD_CHECK("a one-row slice (genesis) is written",
             sd_run(&fx) && sd_max(&fx) == 0 &&
             sd_stats_are(0, 1, 1, "none"));
    sd_close(&fx);

    SD_CHECK("fixture", sd_open(&fx, 10, 5));
    while (sd_run(&fx)) {}
    sd_set_cursor(&fx, 6);
    SD_CHECK("a one-row slice above row K is written",
             sd_run(&fx) && sd_max(&fx) == 5 && sd_stats_are(5, 6, 2, "none"));
    sd_close(&fx);

    SD_CHECK("fixture", sd_open(&fx, 10, 1));
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_rewind_all_hook, &fx);
    SD_CHECK("a one-row slice at or above the rewound cursor is dropped",
             !sd_run(&fx) && sd_max(&fx) == -1 &&
             sd_stats_are(-1, 0, 0, "none"));
    sd_close(&fx);
    return failures;
}

static bool sd_blocker_says(const char *id, const char *reason_part,
                            const char *escape)
{
    struct blocker_snapshot snap;
    return blocker_find_by_id_prefix(id, &snap) &&
           (!reason_part || strstr(snap.reason, reason_part)) &&
           !strcmp(snap.escape_action, escape);
}

static int sd_negative_case(const char *label, int h, int64_t sprout,
                            int64_t sapling, bool zero_sprout,
                            const char *pool)
{
    int failures = 0;
    struct sd_fx fx;
    char want[32];
    snprintf(want, sizeof(want), "pool=%s ", pool);
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    for (int i = 0; zero_sprout && i < 10; i++)
        fx.sprout[i] = 0;
    fx.sprout[h] += sprout;
    fx.sapling[h] += sapling;
    SD_CHECK(label, sd_run(&fx) && sd_max(&fx) == h - 1 &&
             sd_stats_are(h - 1, (uint64_t)h, 1, "negative_total") &&
             sd_blocker_says("utxo_apply.turnstile_seed_negative", want,
                             "inspect the chain's shielded history"));
    sd_close(&fx);
    return failures;
}

static int test_seed_negative_names_and_halt(void)
{
    int failures = 0;
    failures += sd_negative_case("sapling going negative names sapling", 3, 0,
                                 -1000, false, "sapling");
    failures += sd_negative_case("sprout going negative names sprout", 3,
                                 -1000, 0, false, "sprout");
    /* Sprout stays at exactly zero: zero is not negative. */
    failures += sd_negative_case("a zero sprout total is not the negative pool",
                                 2, 0, -1000, true, "sapling");

    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    fx.sapling[3] = -1000;
    SD_CHECK("first run stops at the negative total", sd_run(&fx) &&
             sd_max(&fx) == 2);
    fx.sapling[3] = 4;
    SD_CHECK("the halt holds even once the body reads fine",
             !sd_run(&fx) && sd_max(&fx) == 2 &&
             sd_stats_are(2, 3, 1, "negative_total"));
    sd_close(&fx);
    return failures;
}

static int test_seed_body_hold_and_genesis_present(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    fx.fail_h = 1;
    SD_CHECK("genesis row written, then the body blocker names its repair",
             sd_run(&fx) && sd_max(&fx) == 0 &&
             sd_stats_are(0, 1, 1, "body") &&
             sd_blocker_says("utxo_apply.turnstile_seed_body",
                             "body read failed",
                             "repair blk files or reindex"));
    /* Empty the table: the next slice is genesis alone, which unreadable still
     * seeds as zero totals and must release the body hold. */
    SD_CHECK("table emptied",
             sqlite3_exec(fx.db, "DELETE FROM shielded_pool_totals", NULL,
                          NULL, NULL) == SQLITE_OK);
    sd_set_cursor(&fx, 1);
    fx.fail_h = 0;
    SD_CHECK("a genesis-only slice releases the body hold",
             sd_run(&fx) && sd_row_is(&fx, 0, 0, 0) &&
             sd_stats_are(0, 2, 2, "none") &&
             !blocker_exists("utxo_apply.turnstile_seed_body"));
    sd_close(&fx);

    /* Genesis legitimately sits at file offset 0; any later block there is
     * not a body. */
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    fx.bi[0].nDataPos = 0;
    fx.bi[1].nDataPos = 0;
    SD_CHECK("genesis at offset 0 is read, a later block at 0 is not",
             sd_run(&fx) && sd_max(&fx) == 0 &&
             sd_row_is(&fx, 0, sd_sprout_of(0), sd_sapling_of(0)) &&
             sd_stats_are(0, 1, 1, "body"));
    sd_close(&fx);
    return failures;
}

static void sd_rehash_first_hook(void *user)
{
    struct sd_fx *fx = user;
    static struct uint256 other;
    other.data[0] = 0xdd;
    fx->bi[0].phashBlock = &other;
}

static void sd_insert_above_hook(void *user)
{
    struct sd_fx *fx = user;
    shielded_pool_kv_put(fx->db, 12, 1, 1);   /* above the slice and K */
}

static bool sd_has_row(struct sd_fx *fx, int64_t h)
{
    int64_t a = 0, b = 0;
    bool found = false;
    return shielded_pool_kv_get(fx->db, h, &a, &b, &found) && found;
}

static bool g_sd_nested_ran;

static void sd_nested_run_hook(void *user)
{
    struct sd_fx *fx = user;
    g_sd_nested_ran = sd_run(fx);
}

static void sd_drop_table_hook(void *user)
{
    struct sd_fx *fx = user;
    sqlite3_exec(fx->db, "DROP TABLE shielded_pool_totals", NULL, NULL, NULL);
}

static int test_seed_commit_rechecks(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_rehash_first_hook, &fx);
    SD_CHECK("a changed hash on the slice's first row discards it",
             !sd_run(&fx) && sd_max(&fx) == -1);
    sd_close(&fx);

    SD_CHECK("fixture", sd_open(&fx, 10, 5));
    while (sd_run(&fx)) {}
    sd_set_cursor(&fx, 10);
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_insert_above_hook, &fx);
    SD_CHECK("a row added above K between the phases discards the slice",
             !sd_run(&fx) && sd_max(&fx) == 12 && !sd_has_row(&fx, 5) &&
             sd_stats_are(4, 5, 1, "none"));
    sd_close(&fx);

    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    g_sd_nested_ran = true;
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_nested_run_hook, &fx);
    SD_CHECK("a run entered while one is running is refused",
             sd_run(&fx) && !g_sd_nested_ran && sd_max(&fx) == 9);
    sd_close(&fx);
    return failures;
}

static int test_seed_store_failures(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    sqlite3_exec(fx.db, "DROP TABLE shielded_pool_totals", NULL, NULL, NULL);
    SD_CHECK("an unreadable MAX(height) is a refusal, not a run",
             !sd_run(&fx) && sd_stats_are(-1, 0, 0, "none"));
    sd_close(&fx);

    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_drop_table_hook, &fx);
    SD_CHECK("a store that fails in the commit phase writes nothing",
             !sd_run(&fx) && sd_stats_are(-1, 0, 0, "none"));
    sd_close(&fx);

    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    SD_CHECK("failing insert armed",
             sqlite3_exec(fx.db,
                 "CREATE TRIGGER sd_fail BEFORE INSERT ON shielded_pool_totals "
                 "WHEN NEW.height = 6 BEGIN SELECT RAISE(ABORT,'sd'); END",
                 NULL, NULL, NULL) == SQLITE_OK);
    SD_CHECK("a failed put rolls the whole slice back",
             !sd_run(&fx) && sd_max(&fx) == -1 &&
             sd_stats_are(-1, 0, 0, "none"));
    sd_close(&fx);

    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    sqlite3_exec(fx.db, "BEGIN", NULL, NULL, NULL);
    SD_CHECK("a db already inside a transaction cannot start the commit",
             !sd_run(&fx) && sd_stats_are(-1, 0, 0, "none"));
    sqlite3_exec(fx.db, "ROLLBACK", NULL, NULL, NULL);
    SD_CHECK("the seeder runs once the outer transaction is gone",
             sd_run(&fx) && sd_max(&fx) == 9);
    sd_close(&fx);
    return failures;
}

static int g_sd_hook_calls;

static void sd_count_hook(void *user)
{
    (void)user;
    g_sd_hook_calls++;
}

static int test_seed_reset_clears_everything(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("fixture", sd_open(&fx, 300, 300));
    fx.sapling[250] = -100000;
    SD_CHECK("dirty run ends in a negative total",
             sd_run(&fx) && sd_stats_are(249, 250, 1, "negative_total") &&
             blocker_exists("utxo_apply.turnstile_seed_negative"));
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_count_hook, NULL);
    utxo_apply_turnstile_seed_reset_for_test();
    struct utxo_apply_turnstile_seed_stats st;
    utxo_apply_turnstile_seed_stats_get(&st);
    SD_CHECK("reset zeroes every counter and releases the hold",
             sd_stats_are(-1, 0, 0, "none") && st.last_slice_us == 0 &&
             st.read_us_total == 0 &&
             !blocker_exists("utxo_apply.turnstile_seed_negative"));
    fx.sapling[250] = 5;
    g_sd_hook_calls = 0;
    SD_CHECK("reset lifts the halt and forgets the gap hook",
             sd_run(&fx) && g_sd_hook_calls == 0 && sd_max(&fx) == 299);
    sd_close(&fx);

    SD_CHECK("fixture", sd_open(&fx, 10, 10));
    fx.fail_h = 3;
    SD_CHECK("body hold raised",
             sd_run(&fx) && blocker_exists("utxo_apply.turnstile_seed_body"));
    utxo_apply_turnstile_seed_reset_for_test();
    SD_CHECK("reset releases the body blocker",
             !blocker_exists("utxo_apply.turnstile_seed_body") &&
             sd_stats_are(-1, 0, 0, "none"));
    sd_close(&fx);
    return failures;
}

static int test_seed_mutant_gaps(void)
{
    return test_seed_stats_exact() + test_seed_single_row_slice() +
           test_seed_negative_names_and_halt() +
           test_seed_body_hold_and_genesis_present() +
           test_seed_commit_rechecks() + test_seed_store_failures() +
           test_seed_reset_clears_everything();
}

static bool sd_wait_holds(struct sd_fx *fx, int64_t now_us)
{
    return utxo_apply_turnstile_seed_body_wait_holds(&fx->ms, now_us);
}

/* Field case: a snapshot-booted node at tip has no committed h=1 body, so the
 * 2 s drain hook used to re-probe h=1 (and read the stage cursor under
 * progress_store_tx_lock) forever. */
static int test_seed_body_wait_backoff(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("backoff: fixture", sd_open(&fx, 10, 10));
    fx.bi[1].nStatus = 0;
    (void)sd_run(&fx);
    int64_t now = platform_time_monotonic_us();
    SD_CHECK("backoff: genesis written, missing h=1 raises the hold",
             sd_max(&fx) == 0 &&
             blocker_exists("utxo_apply.turnstile_seed_body"));
    SD_CHECK("backoff: a slice that wrote rows does not arm the backoff",
             !sd_wait_holds(&fx, now));
    SD_CHECK("backoff: re-probing missing h=1 writes nothing",
             !sd_run(&fx) && sd_max(&fx) == 0);
    now = platform_time_monotonic_us();
    SD_CHECK("backoff: missing h=1 holds the drain hook",
             sd_wait_holds(&fx, now));
    SD_CHECK("backoff: the hold is bounded by the retry ceiling",
             !sd_wait_holds(&fx, now + UA_TURNSTILE_SEED_BODY_RETRY_US));
    SD_CHECK("backoff: a NULL main_state never holds",
             !utxo_apply_turnstile_seed_body_wait_holds(NULL, now));
    active_chain_move_window_tip(&fx.ms.chain_active, &fx.bi[0]);
    SD_CHECK("backoff: a reorg below the held height re-probes",
             !sd_wait_holds(&fx, now));
    active_chain_move_window_tip(&fx.ms.chain_active, &fx.bi[9]);
    SD_CHECK("backoff: the same chain entry holds again",
             sd_wait_holds(&fx, now));
    fx.bi[1].nStatus = BLOCK_HAVE_DATA;
    SD_CHECK("backoff: an arriving body re-probes at once",
             !sd_wait_holds(&fx, now));
    SD_CHECK("backoff: the arriving body resumes seeding",
             sd_run(&fx) && sd_max(&fx) == 9);
    SD_CHECK("backoff: seeding clears the hold and the backoff",
             !sd_wait_holds(&fx, now) &&
             !blocker_exists("utxo_apply.turnstile_seed_body"));
    sd_close(&fx);
    return failures;
}

/* An indexed but unreadable body has no presence bit to watch: the hook
 * waits out the ceiling, while the direct run path never consults it. */
static int test_seed_body_wait_read_failure(void)
{
    int failures = 0;
    struct sd_fx fx;
    SD_CHECK("backoff read: fixture", sd_open(&fx, 10, 10));
    fx.fail_h = 1;
    (void)sd_run(&fx);
    SD_CHECK("backoff read: unreadable h=1 writes nothing",
             !sd_run(&fx) && sd_max(&fx) == 0);
    int64_t now = platform_time_monotonic_us();
    SD_CHECK("backoff read: unreadable h=1 holds the drain hook",
             sd_wait_holds(&fx, now));
    SD_CHECK("backoff read: the ceiling re-probes",
             !sd_wait_holds(&fx, now + UA_TURNSTILE_SEED_BODY_RETRY_US));
    fx.fail_h = -1;
    SD_CHECK("backoff read: the direct run resumes without waiting",
             sd_run(&fx) && sd_max(&fx) == 9 && !sd_wait_holds(&fx, now));
    utxo_apply_turnstile_seed_reset_for_test();
    SD_CHECK("backoff read: reset leaves nothing armed",
             !sd_wait_holds(&fx, now));
    sd_close(&fx);
    return failures;
}

static int test_seed_ironwood(void)
{
    int failures = 0;
    SD_CHECK("ironwood seed: select research chain",
             chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    struct sd_fx fx;
    SD_CHECK("ironwood seed: fixture", sd_open(&fx, 10, 10));
    for (int i = 0; i < 10; ++i) fx.ironwood[i] = -i;
    while (sd_run(&fx)) {}
    int64_t total = 0;
    bool known = false, found = false;
    SD_CHECK("ironwood seed: rows carry an independent known total",
             shielded_pool_kv_get_ironwood(fx.db, 9, &total, &known, &found) &&
             found && known && total == 45);
    sd_close(&fx);
    chain_params_select(CHAIN_REGTEST);
    return failures;
}

static int64_t g_sd_write_clock;

static int64_t sd_write_mono(void *user)
{
    (void)user;
    g_sd_write_clock += UA_TURNSTILE_SEED_WRITE_BUDGET_US;
    return g_sd_write_clock;
}

static int64_t sd_write_wall(void *user)
{
    (void)user;
    return 1700000000;
}

static void sd_arm_write_budget(void *user)
{
    static struct platform_clock_source src;
    (void)user;
    g_sd_write_clock = 0;
    src.monotonic_us = sd_write_mono;
    src.wall_unix = sd_write_wall;
    src.user = NULL;
    platform_clock_set_source(&src);
}

/* Phase B must commit a prefix and drop progress_store_tx_lock instead of
 * writing the whole slice under one lock hold. */
static int test_seed_write_budget(void)
{
    int failures = 0;
    struct sd_fx fx;
    bool locked = false;
    SD_CHECK("write budget: fixture", sd_open(&fx, 10, 10));
    utxo_apply_turnstile_seed_set_gap_hook_for_test(sd_arm_write_budget, NULL);
    SD_CHECK("write budget: first slice commits a prefix",
             sd_run(&fx) && sd_max(&fx) == 0);
    locked = progress_store_tx_trylock();
    if (locked)
        progress_store_tx_unlock();
    platform_clock_clear_source();
    SD_CHECK("write budget: progress_store_tx_lock is released", locked);
    utxo_apply_turnstile_seed_set_gap_hook_for_test(NULL, NULL);
    SD_CHECK("write budget: the next slice reaches the cursor",
             sd_run(&fx) && sd_max(&fx) == 9);
    sd_close(&fx);
    platform_clock_clear_source();
    return failures;
}

int test_utxo_apply_turnstile_seed(void)
{
    return test_seed_genesis_without_body() +
           test_seed_empty_table() + test_seed_bounded_slice() +
           test_seed_missing_body() + test_seed_ignores_cached_values() +
           test_seed_discards_stale_slice() + test_seed_handoff() +
           test_seed_negative_total() + test_seed_ironwood() +
           test_seed_body_wait_backoff() +
           test_seed_body_wait_read_failure() +
           test_seed_mutant_gaps() +
           test_seed_write_budget();
}
