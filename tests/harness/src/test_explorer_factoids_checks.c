/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable SQL-budget and boundary-parity checks for explorer
 * factoids sections 5 (records), 7 (addresses), and 13 (block times).
 * Wired from test_explorer() so these checks run under ONLY=explorer. */

#include "views/explorer_factoids_internal.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct ex_fac_obs {
    int blocks_stmts;
    int utxos_stmts;
    int hodl_stmts;
    int addresses_stmts;
    int tx_stmts;
    int tx_outputs_stmts;
    int tx_inputs_stmts;
    int op_returns_stmts;
    int joinsplits_stmts;
    int sapling_spends_stmts;
    int sapling_outputs_stmts;
    int zslp_tokens_stmts;
    int zslp_transfers_stmts;
    int total_stmts;
    int self_joins;
    int sorts;
    int blocks_scan_sorts;
};

static void ex_fac_count_tables(struct ex_fac_obs *obs, const char *sql)
{
    struct { const char *needle; int *dst; } map[] = {
        { "FROM utxos", &obs->utxos_stmts },
        { "FROM hodl_history", &obs->hodl_stmts },
        { "FROM addresses", &obs->addresses_stmts },
        { "FROM transactions", &obs->tx_stmts },
        { "FROM tx_outputs", &obs->tx_outputs_stmts },
        { "FROM tx_inputs", &obs->tx_inputs_stmts },
        { "FROM op_returns", &obs->op_returns_stmts },
        { "FROM joinsplits", &obs->joinsplits_stmts },
        { "FROM sapling_spends", &obs->sapling_spends_stmts },
        { "FROM sapling_outputs", &obs->sapling_outputs_stmts },
        { "FROM zslp_tokens", &obs->zslp_tokens_stmts },
        { "FROM zslp_transfers", &obs->zslp_transfers_stmts },
    };
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (strstr(sql, map[i].needle))
            (*map[i].dst)++;
    }
}

static int ex_fac_trace_profile(unsigned type, void *ctx, void *p, void *x)
{
    (void)x;
    if (type != SQLITE_TRACE_PROFILE || !p)
        return 0;
    struct ex_fac_obs *obs = ctx;
    sqlite3_stmt *st = p;
    const char *sql = sqlite3_sql(st);
    int sorts = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0);
    obs->sorts += sorts;
    obs->total_stmts++;
    if (!sql)
        return 0;
    if (strstr(sql, "JOIN blocks") && strstr(sql, "FROM blocks"))
        obs->self_joins++;
    if (strstr(sql, "FROM blocks")) {
        obs->blocks_stmts++;
        if (strstr(sql, "ORDER BY height ASC"))
            obs->blocks_scan_sorts += sorts;
    }
    ex_fac_count_tables(obs, sql);
    return 0;
}

static bool ex_fac_exec(sqlite3 *db, const char *sql)
{
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static bool ex_fac_check(int *failures, const char *name, bool ok)
{
    printf("explorer: factoids %s... %s\n", name, ok ? "OK" : "FAIL");
    if (!ok)
        (*failures)++;
    return ok;
}

static sqlite3 *ex_fac_open_blocktimes_db(void)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK)
        return NULL;
    const char *ddl =
        "CREATE TABLE blocks ("
        " height INTEGER, hash TEXT, time INTEGER, status INTEGER);"
        "CREATE UNIQUE INDEX idx_blocks_height ON blocks(height) WHERE status >= 3;"
        /* Pre-BC pairs: (0,1)=9s [fast10], (1,2)=10s [not fast10], gap to 4,
         * (4,5)=-5s [neg], (5,6)=3600s [not slow1h], (6,7)=3601s [slow1h],
         * (706998,706999)=100s [pre-BC only].
         * Boundary pair: (706999,707000)=120s [all-time only].
         * Post-BC pair: (707000,707001)=75s [post-BC only].
         * Fork row (status=2) and time=0 row must be ignored. */
        "INSERT INTO blocks VALUES"
        " (0,'h0',1000,3),(1,'h1',1009,3),(2,'h2',1019,3),"
        " (4,'h4',2000,3),(5,'h5',1995,3),(6,'h6',5595,3),(7,'h7',9196,3),"
        " (8,'h8',0,3),(9,'h9',9300,2),"
        " (706998,'hp',100000,3),(706999,'hb',100100,3),"
        " (707000,'ha',100220,3),(707001,'hc',100295,3);";
    if (!ex_fac_exec(db, ddl)) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int ex_factoids_blocktimes_check(void)
{
    int failures = 0;
    sqlite3 *db = ex_fac_open_blocktimes_db();
    if (!ex_fac_check(&failures, "blocktimes fixture", db != NULL))
        return failures;

    uint8_t buf[16384];
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t len = factoids_emit_section_13_blocktimes(buf, sizeof(buf), 0, db,
                                                     707001);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;

    /* Pre-BC: 6 pairs (9,10,-5,3600,3601,100), min_pos=9, max=3601, avg=1219.2
     * Post-BC: 1 pair (75), min=75, max=75, avg=75.0
     * All-time: 8 pairs, fast10=1 (12.5%), slow1h=1. */
    ex_fac_check(&failures, "blocktimes 0 self-joins, 0 sorts, 2 blocks stmts",
                 len > 0 && obs.self_joins == 0 && obs.sorts == 0 &&
                 obs.blocks_stmts == 2);
    ex_fac_check(&failures, "blocktimes pre-BC boundary parity",
                 strstr(html, "Pre-Buttercup") != NULL &&
                 strstr(html, "<td>9s</td>") != NULL &&
                 strstr(html, "<td>3601s (60.0 min)</td>") != NULL &&
                 strstr(html, "<td>6</td>") != NULL);
    ex_fac_check(&failures, "blocktimes post-BC and all-time parity",
                 strstr(html, "Post-Buttercup") != NULL &&
                 strstr(html, "<td>75.0s</td>") != NULL &&
                 strstr(html, "<td>1 (12.5%)</td>") != NULL &&
                 strstr(html, "<td><b>Blocks over 1 hour apart:</b></td><td>1</td>") != NULL);

    /* chain_height == BUTTERCUP_ACTIVATION_HEIGHT must omit Post-Buttercup card. */
    size_t len2 = factoids_emit_section_13_blocktimes(buf, sizeof(buf), 0, db,
                                                      BUTTERCUP_ACTIVATION_HEIGHT);
    ex_fac_check(&failures, "blocktimes pre-BC tip omits post-BC card",
                 len2 > 0 && strstr((const char *)buf, "Post-Buttercup") == NULL);

    sqlite3_close(db);
    return failures;
}

static sqlite3 *ex_fac_open_records_db(void)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK)
        return NULL;
    const char *ddl =
        "CREATE TABLE blocks ("
        " height INTEGER, hash TEXT, time INTEGER, num_tx INTEGER,"
        " bits INTEGER, sapling_value INTEGER, status INTEGER);"
        "CREATE UNIQUE INDEX idx_blocks_height ON blocks(height) WHERE status >= 3;"
        "CREATE TABLE utxos (height INTEGER, value INTEGER);"
        "CREATE INDEX idx_utxo_height ON utxos(height);"
        "CREATE INDEX idx_utxo_value ON utxos(value);"
        "CREATE TABLE tx_outputs (value INTEGER);"
        "CREATE TABLE sapling_outputs (block_height INTEGER);"
        "CREATE TABLE joinsplits (block_height INTEGER);"
        "CREATE TABLE hodl_history (height INTEGER PRIMARY KEY, older_1y_pct REAL);"
        /* Ties on num_tx=50 (h=1 vs h=2 -> h=1 wins), bits=0 ignored & tie
         * bits=0x1c00ffff (h=1 vs h=3 -> h=1), sapling_value ties (+500 at h=2
         * vs h=3 -> h=2; -300 at h=1 vs h=4 -> h=1), gaps: (1,2)=5s shortest,
         * (2,3)=-10s ignored for shortest, (3,4)=125s longest (emits a.height=3).
         * Orphan status=2 with extreme values must be ignored. */
        "INSERT INTO blocks VALUES"
        " (1,'h1',1700000000,50,469827583,-300000000,3),"
        " (2,'h2',1700000005,50,486604799,500000000,3),"
        " (3,'h3',1699999995,10,469827583,500000000,3),"
        " (4,'h4',1700000120,10,0,-300000000,3),"
        " (5,'h5',1700009999,999,1,9999999999,2),"
        " (707000,'hb',1700500000,1,486604799,0,3);"
        "INSERT INTO utxos VALUES (1,100000000),(707000,200000000);"
        "INSERT INTO hodl_history VALUES (10,42.50),(20,31.25);";
    if (!ex_fac_exec(db, ddl)) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int ex_factoids_records_check(void)
{
    int failures = 0;
    sqlite3 *db = ex_fac_open_records_db();
    if (!ex_fac_check(&failures, "records fixture", db != NULL))
        return failures;

    uint8_t buf[32768];
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t len = factoids_emit_section_5_records(buf, sizeof(buf), 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;

    ex_fac_check(&failures, "records 0 self-joins, 0 scan sorts, 1 hodl, 3 utxo",
                 len > 0 && obs.self_joins == 0 && obs.blocks_scan_sorts == 0 &&
                 obs.hodl_stmts == 1 && obs.utxos_stmts == 3);
    ex_fac_check(&failures, "records tie-break and gap a.height parity",
                 strstr(html, "<td>50 transactions</td><td><a href='/explorer/block/1'>1</a>") != NULL &&
                 strstr(html, "<td>2m 5s</td><td><a href='/explorer/block/3'>3</a>") != NULL &&
                 strstr(html, "<td>5s</td><td><a href='/explorer/block/1'>1</a>") != NULL &&
                 strstr(html, "5.00000000 ZCL</td><td><a href='/explorer/block/2'>2</a>") != NULL);
    ex_fac_check(&failures, "records fused hodl and pre-BC utxo parity",
                 strstr(html, "31.25% now \xc2\xb7 peak 42.50%") != NULL &&
                 strstr(html, "1 of 2 UTXOs (50.0%)") != NULL &&
                 strstr(html, "999 transactions") == NULL);

    sqlite3_close(db);
    return failures;
}

static sqlite3 *ex_fac_open_addresses_db(bool seed_rows)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK)
        return NULL;
    const char *ddl =
        "CREATE TABLE blocks (height INTEGER, time INTEGER, status INTEGER);"
        "CREATE TABLE addresses ("
        " address_hash BLOB, balance INTEGER, utxo_count INTEGER,"
        " first_seen_height INTEGER, last_seen_height INTEGER);"
        "CREATE INDEX idx_addr_balance ON addresses(balance DESC);"
        "INSERT INTO blocks VALUES (5,1700000000,3),(100,1700010000,3);";
    if (!ex_fac_exec(db, ddl)) {
        sqlite3_close(db);
        return NULL;
    }
    if (!seed_rows)
        return db;
    /* 12 rows: 1 zero-balance at h=1 (older than oldest funded h=5!),
     * 11 funded covering all threshold boundaries (99999999, 1e8, 1e10, 1e11, 1e14).
     * top10 excludes the 11th funded (99999999) and zero-balance row. */
    const char *rows =
        "INSERT INTO addresses VALUES"
        " (X'0101010101010101', 0,               0, 1,  1),"
        " (X'0202020202020202', 99999999,        1, 5,  10),"
        " (X'0303030303030303', 100000000,       1, 6,  6),"
        " (X'0404040404040404', 200000000,       1, 7,  7),"
        " (X'0505050505050505', 300000000,       1, 8,  8),"
        " (X'0606060606060606', 400000000,       1, 9,  9),"
        " (X'0707070707070707', 500000000,       1, 10, 10),"
        " (X'0808080808080808', 600000000,       1, 11, 20),"
        " (X'0909090909090909', 10000000000,     2, 12, 12),"
        " (X'0a0a0a0a0a0a0a0a', 100000000000,    3, 13, 13),"
        " (X'0b0b0b0b0b0b0b0b', 200000000000,    4, 14, 14),"
        " (X'0c0c0c0c0c0c0c0c', 100000000000000, 5, 90, 90);";
    if (!ex_fac_exec(db, rows)) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int ex_factoids_addresses_check(void)
{
    int failures = 0;
    sqlite3 *db = ex_fac_open_addresses_db(true);
    if (!ex_fac_check(&failures, "addresses fixture", db != NULL))
        return failures;

    uint8_t buf[32768];
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t len = factoids_emit_section_7_addresses(buf, sizeof(buf), 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;

    /* 11 funded of 12 total; >=1 ZCL: 10; >=100: 4; >=1000: 3; >=1M: 1;
     * median at offset 11/2=5 is 500000000 (5.00000000 ZCL); oldest funded=5;
     * newest=90 (10 blocks before tip 100); single-use=10 of 12 (83.3%). */
    ex_fac_check(&failures, "addresses 3 stmts and 0 sorts",
                 len > 0 && obs.addresses_stmts == 3 && obs.sorts == 0);
    ex_fac_check(&failures, "addresses thresholds and concentration parity",
                 strstr(html, "Holding \xe2\x89\xa5 1 ZCL:</b> 10") != NULL &&
                 strstr(html, "Holding \xe2\x89\xa5 100 ZCL:</b> 4") != NULL &&
                 strstr(html, "Holding \xe2\x89\xa5 1,000 ZCL:</b> 3") != NULL &&
                 strstr(html, "Holding \xe2\x89\xa5 1,000,000 ZCL:</b> 1") != NULL);
    ex_fac_check(&failures, "addresses median, oldest funded, newest, top10",
                 strstr(html, "Middle funded address balance</b></td><td>5.00000000 ZCL") != NULL &&
                 strstr(html, "block <a href='/explorer/block/5'>5</a>") != NULL &&
                 strstr(html, "(10 blocks before the latest block)") != NULL &&
                 strstr(html, "<code>0C0C0C0C0C0C0C0C...</code>") != NULL);
    sqlite3_close(db);

    sqlite3 *empty_db = ex_fac_open_addresses_db(false);
    if (ex_fac_check(&failures, "addresses empty fixture", empty_db != NULL)) {
        memset(&obs, 0, sizeof(obs));
        sqlite3_trace_v2(empty_db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
        size_t elen = factoids_emit_section_7_addresses(buf, sizeof(buf), 0, empty_db);
        sqlite3_trace_v2(empty_db, 0, NULL, NULL);
        ex_fac_check(&failures, "addresses empty skips median (2 stmts, 0 sorts)",
                     elen > 0 && obs.addresses_stmts == 2 && obs.sorts == 0);
        sqlite3_close(empty_db);
    }
    return failures;
}

static int ex_factoids_difficulty_check(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    if (!ex_fac_check(&failures, "difficulty fixture",
                      sqlite3_open(":memory:", &db) == SQLITE_OK && db != NULL))
        return failures;

    const char *ddl =
        "CREATE TABLE blocks ("
        " height INTEGER, time INTEGER, bits INTEGER, chain_work BLOB);"
        "CREATE INDEX idx_blocks_height_all ON blocks(height);"
        /* Leap-year boundary: 2020-02-29 (1582934400) & 2020-12-31 23:59:59
         * (1609459199) -> 2020; 2021-01-01 00:00:00 (1609459200) -> 2021.
         * Tie on min_bits=469827583 at h=10 and h=12 -> h=10 wins.
         * bits=0 row at h=11 must be ignored for min_bits/yearly. */
        "INSERT INTO blocks VALUES"
        " (0, 1478403829, 520617983, X'01000000'),"
        " (5, 1582934400, 520617983, X'02000000'),"
        " (10, 1609459199, 469827583, X'03000000'),"
        " (11, 1609459199, 0,         X'04000000'),"
        " (12, 1609459200, 469827583, X'05000000'),"
        " (3000000, 1780000000, 504365055, X'06000000'),"
        " (3000001, 1780000075, 504207743, X'07000000');";
    if (!ex_fac_check(&failures, "difficulty seed", ex_fac_exec(db, ddl))) {
        sqlite3_close(db);
        return failures;
    }

    uint8_t buf[16384];
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t len = factoids_emit_section_16_difficulty(buf, sizeof(buf), 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;

    ex_fac_check(&failures, "difficulty 3 blocks stmts and 0 sorts",
                 len > 0 && obs.blocks_stmts == 3 && obs.sorts == 0);
    ex_fac_check(&failures, "difficulty UTC year boundaries and tie-breaks",
                 strstr(html, "block <a href='/explorer/block/10'>10</a>") != NULL &&
                 strstr(html, "by 2 blocks (genesis through block 5)") != NULL &&
                 strstr(html, "<tr><td>2020</td>") != NULL &&
                 strstr(html, "<tr><td>2021</td>") != NULL &&
                 strstr(html, "/explorer/block/12'>12</a>") != NULL &&
                 strstr(html, "2 distinct targets across the most recent 2 blocks") != NULL);

    /* Tip below 3,000,000 skips recent-uniq query (2 blocks stmts total). */
    ex_fac_exec(db, "DELETE FROM blocks WHERE height >= 3000000;");
    memset(&obs, 0, sizeof(obs));
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t len2 = factoids_emit_section_16_difficulty(buf, sizeof(buf), 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    ex_fac_check(&failures, "difficulty tip<3M skips recent uniq (2 stmts, 0 sorts)",
                 len2 > 0 && obs.blocks_stmts == 2 && obs.sorts == 0);

    sqlite3_close(db);
    return failures;
}

static int ex_factoids_empty_blocks_check(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    if (!ex_fac_check(&failures, "empty_blocks fixture",
                      sqlite3_open(":memory:", &db) == SQLITE_OK && db != NULL))
        return failures;

    const char *ddl =
        "CREATE TABLE blocks (height INTEGER, time INTEGER, num_tx INTEGER);"
        "CREATE INDEX idx_blocks_height_all ON blocks(height);"
        "INSERT INTO blocks VALUES"
        " (1, 1609459199, 5),(2, 1609459200, 1),(3, 1609459275, 1),"
        " (4, 1609459350, 5),(5, 1609459425, 1);";
    if (!ex_fac_check(&failures, "empty_blocks seed", ex_fac_exec(db, ddl))) {
        sqlite3_close(db);
        return failures;
    }

    uint8_t buf[16384];
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t len = factoids_emit_section_15_empty_blocks(buf, sizeof(buf), 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;

    ex_fac_check(&failures, "empty_blocks 1 blocks stmt and 0 sorts",
                 len > 0 && obs.blocks_stmts == 1 && obs.sorts == 0);
    ex_fac_check(&failures, "empty_blocks year split, tie-break, and run parity",
                 strstr(html, "3 of 5 (60.0%)") != NULL &&
                 strstr(html, "<tr><td>2020</td><td>0</td><td>1</td><td>0.0%</td></tr>") != NULL &&
                 strstr(html, "<tr><td>2021</td><td>3</td><td>4</td><td>75.0%</td></tr>") != NULL &&
                 strstr(html, "5 transactions at block <a href='/explorer/block/1'>1</a>") != NULL &&
                 strstr(html, "Longest run of consecutive empty blocks:</b> 2 (heights 2\xe2\x80\x93" "3)") != NULL);

    /* Fewer than 2 non-empty blocks -> run_len == 0. */
    ex_fac_exec(db, "UPDATE blocks SET num_tx = 1 WHERE height = 4;");
    size_t len2 = factoids_emit_section_15_empty_blocks(buf, sizeof(buf), 0, db);
    ex_fac_check(&failures, "empty_blocks <2 non-empty yields run_len 0",
                 len2 > 0 &&
                 strstr((const char *)buf,
                        "Longest run of consecutive empty blocks:</b> 0 (heights 0\xe2\x80\x93" "0)") != NULL);

    sqlite3_close(db);
    return failures;
}

static int ex_factoids_transactions_check(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    if (!ex_fac_check(&failures, "transactions fixture",
                      sqlite3_open(":memory:", &db) == SQLITE_OK && db != NULL))
        return failures;

    const char *ddl =
        "CREATE TABLE blocks (height INTEGER, hash TEXT, time INTEGER, num_tx INTEGER);"
        "CREATE TABLE transactions (block_hash TEXT, block_height INTEGER, is_coinbase INTEGER);"
        "CREATE TABLE tx_inputs (block_height INTEGER);"
        "CREATE TABLE tx_outputs (txid TEXT, vout INTEGER, value INTEGER, script_type INTEGER, block_height INTEGER);"
        "CREATE TABLE op_returns (block_height INTEGER, is_slp INTEGER);"
        "INSERT INTO blocks VALUES (1,'h1',1609459199,2),(2,'h2',1609459200,2);"
        /* Include an orphan tx ('hx') not matching blocks.hash to test JOIN parity. */
        "INSERT INTO transactions VALUES"
        " ('h1',1,1),('h1',1,0),('h2',2,1),('h2',2,0),('hx',9,0);"
        "INSERT INTO tx_inputs VALUES (1),(2),(2);"
        "INSERT INTO tx_outputs VALUES"
        " ('a',0,100000000,0,1),('b',2,250000000,1,2),('c',2,50000000,2,1),('d',0,100000000,0,2);"
        "INSERT INTO op_returns VALUES (1,0),(2,1);";
    if (!ex_fac_check(&failures, "transactions seed", ex_fac_exec(db, ddl))) {
        sqlite3_close(db);
        return failures;
    }

    uint8_t buf[16384];
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t len = factoids_emit_section_14_transactions(buf, sizeof(buf), 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;

    ex_fac_check(&failures, "transactions 1 tx_outputs, 1 tx_inputs, 1 op_returns, 3 tx, 0 standalone blocks",
                 len > 0 && obs.tx_outputs_stmts == 1 && obs.tx_inputs_stmts == 1 &&
                 obs.op_returns_stmts == 1 && obs.tx_stmts == 3 && obs.blocks_stmts == 0);
    ex_fac_check(&failures, "transactions totals, vout tie-break, and script order parity",
                 strstr(html, "Total transactions:</b></td><td>4") != NULL &&
                 strstr(html, "Coinbase transactions:</b></td><td>2") != NULL &&
                 strstr(html, "5.00000000 ZCL across 4 outputs") != NULL &&
                 strstr(html, "3 outputs at block <a href='/explorer/block/1'>1</a>") != NULL &&
                 strstr(html, "2.50000000 ZCL") != NULL &&
                 strstr(html, "Avg inputs per spending tx:</b></td><td>1.00") != NULL &&
                 strstr(html, "<tr><td>P2PKH</td><td>2</td></tr>") != NULL);

    sqlite3_close(db);
    return failures;
}

static sqlite3 *ex_fac_open_chaindata_db(void)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK)
        return NULL;
    const char *ddl =
        "CREATE TABLE blocks (height INTEGER, time INTEGER, sprout_value INTEGER, sapling_value INTEGER);"
        "CREATE INDEX idx_blocks_height_all ON blocks(height);"
        "CREATE TABLE joinsplits (block_height INTEGER, vpub_old INTEGER, vpub_new INTEGER);"
        "CREATE TABLE sapling_spends (block_height INTEGER, anchor BLOB);"
        "CREATE TABLE sapling_outputs (block_height INTEGER);"
        "CREATE INDEX idx_so_height ON sapling_outputs(block_height);"
        "CREATE TABLE sprout_nullifiers (nullifier BLOB);"
        "CREATE TABLE sapling_nullifiers (nullifier BLOB);"
        "CREATE TABLE zslp_tokens (token_id BLOB PRIMARY KEY, ticker TEXT, name TEXT,"
        " decimals INTEGER, genesis_height INTEGER, total_minted INTEGER);"
        "CREATE TABLE zslp_transfers (token_id BLOB, tx_type INTEGER, block_height INTEGER);"
        "CREATE TABLE op_returns (block_height INTEGER, is_slp INTEGER);"
        "CREATE TABLE utxos (value INTEGER, height INTEGER, is_coinbase INTEGER, script_type INTEGER);"
        "CREATE INDEX idx_utxo_value ON utxos(value DESC);"
        "CREATE INDEX idx_utxo_height ON utxos(height);"
        "INSERT INTO blocks VALUES (10,1609459199,300000000,-100000000),(800000,1609459200,0,50000000);"
        "INSERT INTO joinsplits VALUES (10,500000000,200000000),(20,100000000,100000000);"
        "INSERT INTO sapling_spends VALUES (800000,X'aa'),(800000,X'aa'),(800000,X'bb');"
        "INSERT INTO sapling_outputs VALUES (500000),(800000),(800000),(800000);"
        "INSERT INTO sprout_nullifiers VALUES (X'01'),(X'02');"
        "INSERT INTO sapling_nullifiers VALUES (X'03');"
        /* Two INT64_MAX rows prove saturated count NEVER sums total_minted. */
        "INSERT INTO zslp_tokens VALUES"
        " (X'01','<T1>','One & Only',8,600000,9223372036854775807),"
        " (X'02','T2','Active',2,610000,9223372036854775807);"
        "INSERT INTO zslp_transfers VALUES"
        " (X'01',1,600000),(X'02',1,610000),(X'02',2,610005),(X'02',3,610010);"
        "INSERT INTO op_returns VALUES (375159,0),(500000,1),(707000,1);"
        "INSERT INTO utxos VALUES"
        " (50000,50000,0,0),(50000000,500000,0,1),(200000000,600000,1,0),"
        " (500000000,799950,1,0),(1000000000,800000,0,2);";
    if (!ex_fac_exec(db, ddl)) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int ex_factoids_cd_s8_check(sqlite3 *db, uint8_t *buf, size_t cap)
{
    int failures = 0;
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t n8 = factoids_emit_section_8_privacy(buf, cap, 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;
    ex_fac_check(&failures, "chaindata s8 1 blocks, 2 js, 2 ss, 2 so stmts",
                 n8 > 0 && obs.blocks_stmts == 1 && obs.joinsplits_stmts == 2 &&
                 obs.sapling_spends_stmts == 2 && obs.sapling_outputs_stmts == 2);
    ex_fac_check(&failures, "chaindata s8 totals, busiest, anchors, unreliable net",
                 strstr(html, "9 (2 JoinSplits + 3 Sapling spends + 4 Sapling outputs)") != NULL &&
                 strstr(html, "first shielded output at <a href='/explorer/block/500000'>500000</a>") != NULL &&
                 strstr(html, "<a href='/explorer/block/800000'>800000</a> with 3 Sapling outputs") != NULL &&
                 strstr(html, "Distinct Sapling anchors referenced:</b> 2") != NULL &&
                 strstr(html, "<td>n/a</td>") != NULL);
    return failures;
}

static int ex_factoids_cd_s9_check(sqlite3 *db, uint8_t *buf, size_t cap)
{
    int failures = 0;
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t n9 = factoids_emit_section_9_zslp(buf, cap, 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;
    ex_fac_check(&failures, "chaindata s9 5 total stmts (3 zslp_tokens, 1 standalone zslp_transfers, 1 tip)",
                 n9 > 0 && obs.total_stmts == 5 &&
                 obs.zslp_tokens_stmts == 3 && obs.zslp_transfers_stmts == 2 &&
                 obs.blocks_stmts == 1);
    ex_fac_check(&failures, "chaindata s9 INT64_MAX count, escaping, died-at-birth",
                 strstr(html, "2 GENESIS, 1 MINT, 1 SEND, 0 BURN") != NULL &&
                 strstr(html, "1 of 2 tokens (50.0%)") != NULL &&
                 strstr(html, "2 tokens declare a saturated INT64_MAX supply") != NULL &&
                 strstr(html, "&lt;T1&gt; &mdash; \"One &amp; Only\"") != NULL);
    return failures;
}

static int ex_factoids_cd_s10_check(sqlite3 *db, uint8_t *buf, size_t cap)
{
    int failures = 0;
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t n10 = factoids_emit_section_10_opreturn(buf, cap, 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;
    ex_fac_check(&failures, "chaindata s10 1 op_returns, 1 blocks stmt",
                 n10 > 0 && obs.op_returns_stmts == 1 && obs.blocks_stmts == 1);
    ex_fac_check(&failures, "chaindata s10 totals, first_slp, and era buckets",
                 strstr(html, "Total OP_RETURN outputs:</b> 3") != NULL &&
                 strstr(html, "First ZSLP OP_RETURN:</b> <a href='/explorer/block/500000'>500000</a>") != NULL &&
                 strstr(html, "Pre-Sapling (&lt;476,969)</td><td>1</td>") != NULL &&
                 strstr(html, "Buttercup+ (&ge;707,000)</td><td>1</td>") != NULL);
    return failures;
}

static int ex_factoids_cd_s11_check(sqlite3 *db, uint8_t *buf, size_t cap)
{
    int failures = 0;
    struct ex_fac_obs obs = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t n11 = factoids_emit_section_11_dust(buf, cap, 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    const char *html = (const char *)buf;
    ex_fac_check(&failures, "chaindata s11 3 utxos stmts and 0 sorts",
                 n11 > 0 && obs.utxos_stmts == 3 && obs.sorts == 0);
    ex_fac_check(&failures, "chaindata s11 median, largest, immature, script table",
                 strstr(html, "Total UTXOs:</b> 5") != NULL &&
                 strstr(html, "Median / mean output:</b> 2.00000000 ZCL") != NULL &&
                 strstr(html, "Largest unspent output:</b> 10.00000000 ZCL at block <a href='/explorer/block/800000'>800000</a>") != NULL &&
                 strstr(html, "Immature coinbase:</b> 1 outputs (5.00000000 ZCL)") != NULL &&
                 strstr(html, "<tr><td>P2PKH</td><td>3</td><td>7.00050000</td></tr>") != NULL);

    ex_fac_exec(db, "DELETE FROM utxos;");
    memset(&obs, 0, sizeof(obs));
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ex_fac_trace_profile, &obs);
    size_t n11e = factoids_emit_section_11_dust(buf, cap, 0, db);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    ex_fac_check(&failures, "chaindata s11 empty skips median & immature (1 stmt, 0 sorts)",
                 n11e > 0 && obs.utxos_stmts == 1 && obs.sorts == 0);
    return failures;
}

static int ex_factoids_chaindata_check(void)
{
    int failures = 0;
    sqlite3 *db = ex_fac_open_chaindata_db();
    if (!ex_fac_check(&failures, "chaindata fixture", db != NULL))
        return failures;

    uint8_t buf[32768];
    failures += ex_factoids_cd_s8_check(db, buf, sizeof(buf));
    failures += ex_factoids_cd_s9_check(db, buf, sizeof(buf));
    failures += ex_factoids_cd_s10_check(db, buf, sizeof(buf));
    failures += ex_factoids_cd_s11_check(db, buf, sizeof(buf));
    sqlite3_close(db);
    return failures;
}

int test_explorer_factoids_perf(void);
int test_explorer_factoids_perf(void)
{
    int failures = 0;
    failures += ex_factoids_blocktimes_check();
    failures += ex_factoids_records_check();
    failures += ex_factoids_addresses_check();
    failures += ex_factoids_difficulty_check();
    failures += ex_factoids_empty_blocks_check();
    failures += ex_factoids_transactions_check();
    failures += ex_factoids_chaindata_check();
    return failures;
}
