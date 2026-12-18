/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable SQL-budget and parity checks for fused explorer stats
 * phase-1 scans (blocks, utxos, addresses, deep chain) and zero-SQL phase-2
 * emitters. Wired from test_explorer() so these checks run under ONLY=explorer. */

#include "views/explorer_stats_internal.h"
#include "views/explorer_stats_view.h"
#include "test/test_core.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct es_trace_obs {
    int total_stmts;
    int blocks_stmts;
    int utxos_stmts;
    int addresses_stmts;
    int tx_stmts;
    int tx_outputs_stmts;
    int tx_inputs_stmts;
    int op_returns_stmts;
    int zslp_tokens_stmts;
};

static int es_trace_profile(unsigned type, void *ctx, void *p, void *x)
{
    (void)x;
    if (type != SQLITE_TRACE_PROFILE || !p)
        return 0;
    struct es_trace_obs *obs = ctx;
    const char *sql = sqlite3_sql((sqlite3_stmt *)p);
    obs->total_stmts++;
    if (!sql)
        return 0;
    struct { const char *needle; int *dst; } map[] = {
        { "FROM blocks", &obs->blocks_stmts },
        { "FROM utxos", &obs->utxos_stmts },
        { "FROM addresses", &obs->addresses_stmts },
        { "FROM transactions", &obs->tx_stmts },
        { "FROM tx_outputs", &obs->tx_outputs_stmts },
        { "FROM tx_inputs", &obs->tx_inputs_stmts },
        { "FROM op_returns", &obs->op_returns_stmts },
        { "FROM zslp_tokens", &obs->zslp_tokens_stmts },
    };
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (strstr(sql, map[i].needle))
            (*map[i].dst)++;
    }
    return 0;
}

static bool es_exec(sqlite3 *db, const char *sql)
{
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static bool es_check(int *failures, const char *name, bool ok)
{
    printf("explorer: stats %s... %s\n", name, ok ? "OK" : "FAIL");
    if (!ok)
        (*failures)++;
    return ok;
}

static bool es_seed_blocks(sqlite3 *db)
{
    if (!es_exec(db,
            "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, "
            "status INTEGER, num_tx INTEGER, bits INTEGER, "
            "sprout_value INTEGER, sapling_value INTEGER, chain_work BLOB);"
            "CREATE INDEX idx_blocks_h ON blocks(height);"))
        return false;
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT INTO blocks VALUES(?1,zeroblob(32),?2,?3,?4,?5,?6,?7,x'0102')",
            -1, &s, NULL) != SQLITE_OK)
        return false;
    /* 26 blocks spanning 2016, 2020 leap day, 2020-12-31 23:59:59, 2021-01-01 00:00:00,
     * plus a status=2 fork row at height 2 and 24 nonzero sprout/sapling entries. */
    struct { int h; int64_t t; int st; int ntx; int bits; int64_t sv; int64_t sap; } rows[] = {
        { 0, 1478403829, 3, 1, 520617983, 0, 0 },
        { 1, 1583020799, 3, 3, 520617000, 100000000, -50000000 }, /* 2020-02-29 23:59:59 */
        { 2, 1583020805, 2, 1, 520617983, 0, 0 },                 /* status=2 fork row */
        { 2, 1583020899, 3, 5, 520616000, -250000000, 90000000 }, /* gap=100s */
        { 3, 1609459199, 3, 1, 520615000, 400000000, -300000000 },/* 2020-12-31 23:59:59 */
        { 4, 1609459200, 3, 2, 520614000, -150000000, 500000000 },/* 2021-01-01 00:00:00, gap=1s */
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]) && ok; i++) {
        sqlite3_reset(s);
        sqlite3_bind_int(s, 1, rows[i].h);
        sqlite3_bind_int64(s, 2, rows[i].t);
        sqlite3_bind_int(s, 3, rows[i].st);
        sqlite3_bind_int(s, 4, rows[i].ntx);
        sqlite3_bind_int(s, 5, rows[i].bits);
        sqlite3_bind_int64(s, 6, rows[i].sv);
        sqlite3_bind_int64(s, 7, rows[i].sap);
        ok = sqlite3_step(s) == SQLITE_DONE;
    }
    for (int h = 5; h <= 26 && ok; h++) {
        int64_t t = 1609459200 + (int64_t)(h - 4) * 75;
        int64_t sv = (h % 2 == 0) ? (int64_t)h * 10000000LL : -(int64_t)h * 10000000LL;
        int64_t sap = (h % 2 == 0) ? -(int64_t)h * 20000000LL : (int64_t)h * 20000000LL;
        sqlite3_reset(s);
        sqlite3_bind_int(s, 1, h);
        sqlite3_bind_int64(s, 2, t);
        sqlite3_bind_int(s, 3, 3);
        sqlite3_bind_int(s, 4, (h == 10) ? 9 : 1);
        sqlite3_bind_int(s, 5, 520614000 - h);
        sqlite3_bind_int64(s, 6, sv);
        sqlite3_bind_int64(s, 7, sap);
        ok = sqlite3_step(s) == SQLITE_DONE;
    }
    sqlite3_finalize(s);
    return ok;
}

static bool es_verify_years_vs_sqlite(sqlite3 *db, const struct stats_ctx *c)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT CAST(strftime('%Y', time, 'unixepoch') AS INTEGER) AS yr, "
            "COUNT(*), COALESCE(SUM(num_tx),0) "
            "FROM blocks WHERE time > 0 GROUP BY yr ORDER BY yr",
            -1, &s, NULL) != SQLITE_OK)
        return false;
    int idx = 0;
    bool ok = true;
    while (sqlite3_step(s) == SQLITE_ROW) {
        if (idx >= c->year_count) {
            ok = false;
            break;
        }
        int yr = sqlite3_column_int(s, 0);
        int64_t blks = sqlite3_column_int64(s, 1);
        int64_t txs = sqlite3_column_int64(s, 2);
        if (c->years[idx].year != yr || c->years[idx].blocks != blks ||
            c->years[idx].txs != txs)
            ok = false;
        idx++;
    }
    sqlite3_finalize(s);
    return ok && idx == c->year_count && c->year_count == 3;
}

static bool es_verify_top20_order(const struct shielded_stats *ss)
{
    if (ss->top_count != STATS_TOP_SHIELDED)
        return false;
    for (int i = 1; i < ss->top_count; i++) {
        int64_t prev = ss->top[i - 1].value;
        int64_t cur = ss->top[i].value;
        uint64_t mp = prev < 0 ? (uint64_t)(-prev) : (uint64_t)prev;
        uint64_t mc = cur < 0 ? (uint64_t)(-cur) : (uint64_t)cur;
        if (mp < mc)
            return false;
    }
    return true;
}

static void es_verify_blocks_agg(int *failures, const struct stats_ctx *c)
{
    bool agg_ok = c->total_blocks == 28 && c->max_tx_block == 10 &&
                  c->max_tx_count == 9 && c->min_bits_height == 0 &&
                  c->max_bits_height == 26;
    bool gap_ok = c->fastest_block_h == 4 && c->fastest_block_gap == 1 &&
                  c->slowest_block_h == 1 && c->slowest_block_gap == 104616970;
    es_check(failures, "blocks aggregates & fork-safe gaps", agg_ok && gap_ok);
}

static void es_verify_blocks_shielded(int *failures, const struct stats_ctx *c)
{
    bool sp_ok = c->sprout.block_count == 26 && c->sprout.peak_pos_height == 3 &&
                 c->sprout.peak_pos_value == 400000000 &&
                 es_verify_top20_order(&c->sprout);
    bool sap_ok = c->sapling.block_count == 26 && c->sapling.peak_pos_height == 4 &&
                  c->sapling.peak_pos_value == 500000000 &&
                  c->sapling.peak_neg_height == 26 &&
                  c->sapling.peak_neg_value == -520000000 &&
                  es_verify_top20_order(&c->sapling);
    es_check(failures, "blocks shielded extremes & top-20 descending order",
             sp_ok && sap_ok);
}

static int es_check_blocks_pass(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    bool ok = sqlite3_open(":memory:", &db) == SQLITE_OK && es_seed_blocks(db);
    struct es_trace_obs obs = { 0 };
    struct stats_ctx c = { 0 };
    struct stats_chart_data chart = { 0 };
    int64_t tip_time = 1609459200 + 22 * 75;
    if (ok) {
        sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, es_trace_profile, &obs);
        gather_stats_blocks_pass(db, 26, 1.0, tip_time, &c, &chart);
        sqlite3_trace_v2(db, 0, NULL, NULL);
    }
    es_check(&failures, "blocks single-pass SQL budget (1 stmt)",
             ok && obs.blocks_stmts == 1 && obs.total_stmts == 1 && c.blocks_scanned);
    es_verify_blocks_agg(&failures, &c);
    es_check(&failures, "blocks UTC year table parity with SQLite strftime",
             ok && es_verify_years_vs_sqlite(db, &c));
    es_verify_blocks_shielded(&failures, &c);
    es_check(&failures, "blocks 24h tx_per_day & recent_avg_interval",
             c.tx_per_day == 33 && c.recent_avg_interval > 0.0 &&
             chart.txcount[4][1] == 3.0);
    if (db)
        sqlite3_close(db);
    return failures;
}

static bool es_seed_full_tables(sqlite3 *db)
{
    if (!es_seed_blocks(db))
        return false;
    if (!es_exec(db,
            "CREATE TABLE utxos(txid BLOB, vout INTEGER, value INTEGER, "
            "height INTEGER, is_coinbase INTEGER);"
            "CREATE TABLE addresses(address_hash BLOB, balance INTEGER, "
            "utxo_count INTEGER, script_type INTEGER);"
            "CREATE TABLE transactions(block_height INTEGER, is_coinbase INTEGER);"
            "CREATE TABLE tx_outputs(value INTEGER, script_type INTEGER, block_height INTEGER);"
            "CREATE TABLE tx_inputs(block_height INTEGER);"
            "CREATE TABLE op_returns(block_height INTEGER, is_slp INTEGER);"
            "CREATE TABLE zslp_tokens(genesis_height INTEGER);"
            "CREATE TABLE zslp_transfers(id INTEGER);"
            "CREATE TABLE joinsplits(block_height INTEGER, vpub_old INTEGER, vpub_new INTEGER);"
            "CREATE TABLE sapling_spends(block_height INTEGER, anchor BLOB);"
            "CREATE TABLE sapling_outputs(block_height INTEGER);"
            "CREATE TABLE sprout_nullifiers(nullifier BLOB);"
            "CREATE TABLE sapling_nullifiers(nullifier BLOB);"
            "CREATE TABLE view_integrity(height INTEGER, sha3_hash BLOB);"
            "INSERT INTO utxos VALUES"
            "(zeroblob(32),0,50000,10,0),"
            "(zeroblob(32),1,5000000,50000,0),"
            "(zeroblob(32),2,200000000,120000,1),"
            "(zeroblob(32),3,2000000000,120150,1),"
            "(zeroblob(32),4,15000000000,120190,1);"
            "INSERT INTO transactions VALUES(0,1),(1,1),(2,0),(3,0);"
            "INSERT INTO tx_outputs VALUES(100,0,100),(200,1,120150),(300,2,120190);"
            "INSERT INTO tx_inputs VALUES(100),(120190);"
            "INSERT INTO op_returns VALUES(5,0),(7,1),(9,1);"
            "INSERT INTO zslp_tokens VALUES(7),(12);"
            "INSERT INTO zslp_transfers VALUES(1),(2),(3);"
            "INSERT INTO joinsplits VALUES(1,10,20);"
            "INSERT INTO sapling_spends VALUES(2,x'aa');"
            "INSERT INTO sapling_outputs VALUES(2);"
            "INSERT INTO sprout_nullifiers VALUES(x'bb');"
            "INSERT INTO sapling_nullifiers VALUES(x'cc');"
            "INSERT INTO view_integrity VALUES(1,x'deadbeef');"))
        return false;
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT INTO addresses VALUES(?1,?2,?3,?4)", -1, &s, NULL) != SQLITE_OK)
        return false;
    bool ok = true;
    for (int i = 1; i <= 25 && ok; i++) {
        uint8_t h20[20];
        memset(h20, (uint8_t)i, sizeof(h20));
        sqlite3_reset(s);
        sqlite3_bind_blob(s, 1, h20, 20, SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 2, (i == 1) ? 0 : (int64_t)i * 100000000LL);
        sqlite3_bind_int(s, 3, i);
        sqlite3_bind_int(s, 4, (i % 2 == 0) ? 2 : 0);
        ok = sqlite3_step(s) == SQLITE_DONE;
    }
    sqlite3_finalize(s);
    return ok;
}

static void es_verify_fused_budgets(int *failures, bool ok,
                                    const struct es_trace_obs *obs)
{
    bool a = ok && obs->blocks_stmts == 2 && obs->utxos_stmts == 2 &&
             obs->addresses_stmts == 2 && obs->tx_stmts == 1;
    bool b = obs->tx_outputs_stmts == 1 && obs->tx_inputs_stmts == 1 &&
             obs->op_returns_stmts == 1 && obs->zslp_tokens_stmts == 1;
    es_check(failures, "fused per-table SQL budgets", a && b);
}

static void es_verify_utxos(int *failures, const struct stats_ctx *c)
{
    bool buckets = c->utxo_count_val == 5 && c->utxo_dust == 1 &&
                   c->utxo_small == 1 && c->utxo_medium == 1 &&
                   c->utxo_large == 1 && c->utxo_whale == 1;
    bool cb = c->utxo_coinbase_count == 3 && c->immature_cb_count == 2 &&
              c->immature_cb_value == 17000000000LL &&
              c->median_utxo_value == 200000000LL && c->utxo_band_count == 2;
    es_check(failures, "utxos grouped pass + immature coinbase + median",
             buckets && cb);
}

static void es_verify_addrs(int *failures, const struct stats_ctx *c)
{
    bool addrs = c->total_addresses == 25 && c->addr_nonzero == 24 &&
                 c->top_addr_count == 20 &&
                 c->top_addrs[0].balance == 2500000000LL &&
                 c->top10_balance == 20500000000LL &&
                 c->top100_balance == 32400000000LL;
    es_check(failures, "addresses top-10, top-100, and top-20 capture", addrs);
}

static void es_verify_deep(int *failures, const struct stats_ctx *c)
{
    bool tx_op = c->total_txs == 4 && c->coinbase_txs == 2 &&
                 c->first_noncoinbase == 2 && c->opret_count == 3 &&
                 c->slp_opret_count == 2 && c->first_opreturn_h == 5;
    bool io_z = c->zslp_token_count == 2 && c->first_zslp_h == 7 &&
                c->total_outputs == 3 && c->total_inputs == 2 &&
                c->net_daily_utxo == 1 && strcmp(c->chainwork_hex, "201") == 0;
    es_check(failures, "deep fused transactions, op_returns, io, zslp, chainwork",
             tx_op && io_z);
}

static void es_verify_emit(int *failures, sqlite3 *db, bool ok,
                           const struct stats_ctx *c)
{
    uint8_t *buf = calloc(1, 65536); // raw-alloc-ok:test-fixture
    struct es_trace_obs emit_obs = { 0 };
    size_t off = 0;
    if (ok && buf) {
        sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, es_trace_profile, &emit_obs);
        off = emit_section_7_address_distribution(buf, 65535, off, c);
        off = emit_section_9_tx_volume_by_year(buf, 65535, off, c);
        off = emit_section_10_utxo_age(buf, 65535, off, c);
        sqlite3_trace_v2(db, 0, NULL, NULL);
        buf[off < 65535 ? off : 65535] = '\0';
    }
    bool html = buf && strstr((char *)buf, "Top 20 Richest Addresses") != NULL &&
                strstr((char *)buf, "<tr><td>2021</td>") != NULL &&
                strstr((char *)buf, "100K-200K") != NULL;
    es_check(failures, "phase-2 sections 7/9/10 emit with 0 SQL",
             emit_obs.total_stmts == 0 && html);
    free(buf);
}

static int es_check_fused_tables_and_emitters(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    bool ok = sqlite3_open(":memory:", &db) == SQLITE_OK && es_seed_full_tables(db);
    struct es_trace_obs obs = { 0 };
    struct stats_ctx c = { 0 };
    struct stats_chart_data chart = { 0 };
    c.tip = 120200;
    if (ok) {
        sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, es_trace_profile, &obs);
        gather_stats_blocks_pass(db, 120200, 1.0, 1609460850, &c, &chart);
        gather_stats_utxos_pass(db, 120200, &c);
        gather_stats_addresses_pass(db, &c);
        gather_stats_deep_fused(db, 120200, &c);
        sqlite3_trace_v2(db, 0, NULL, NULL);
    }
    es_verify_fused_budgets(&failures, ok, &obs);
    es_verify_utxos(&failures, &c);
    es_verify_addrs(&failures, &c);
    es_verify_deep(&failures, &c);
    es_verify_emit(&failures, db, ok, &c);
    if (db)
        sqlite3_close(db);
    return failures;
}

int run_explorer_stats_checks(void)
{
    int failures = 0;
    failures += es_check_blocks_pass();
    failures += es_check_fused_tables_and_emitters();
    return failures;
}
