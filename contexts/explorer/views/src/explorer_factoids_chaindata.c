/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer factoids VIEW — activity and archaeology sections (8-14).
 *
 * Owns the "what the chain carries and how it behaves" half of the historian
 * page: Privacy
 * Usage Over Time, ZSLP Token History, OP_RETURN Archaeology, Dust & UTXO
 * Analysis, and Checkpoint History. Block Time Analysis lives in
 * explorer_factoids_blocktimes.c; Transaction Archaeology lives in
 * explorer_factoids_transactions.c; Empty Blocks lives in
 * explorer_factoids_empty_blocks.c; Difficulty History lives in
 * explorer_factoids_difficulty.c; Data Integrity lives in
 * explorer_factoids_integrity.c. The structure sections (1-7) live in
 * explorer_factoids_history.c; the public entry points and JSON API live in
 * explorer_factoids_view.c. Shared SHA3/format/block helpers come from
 * views/explorer_factoids_internal.h. */

#include "views/explorer_factoids_internal.h"

#define CD_MAX_SCRIPT_BUCKETS 32

struct cd_blocks_privacy_scan {
    int64_t sprout_pool;
    int64_t net_shielded_total;
    int64_t blk_yrs[20];
    int64_t sv_yrs[20];
    int max_yr;
};

struct cd_joinsplits_summary {
    int64_t count;
    int64_t first_height;
    int64_t last_height;
    int64_t vpub_old;
    int64_t vpub_new;
};

struct cd_sapling_spends_summary {
    int64_t count;
    int64_t distinct_anchors;
};

struct cd_sapling_outputs_scan {
    int64_t count;
    int64_t first_height;
    int64_t busiest_height;
    int64_t busiest_count;
};

struct cd_zslp_transfers_summary {
    int64_t total;
    int64_t genesis_n;
    int64_t mint_n;
    int64_t send_n;
    int64_t burns;
    int64_t last_xfer;
};

struct cd_zslp_tokens_summary {
    int64_t total;
    int64_t saturated;
    int64_t genesis_only;
};

struct cd_zslp_token_row {
    char ticker[64];
    char name[256];
    int decimals;
    int64_t genesis_height;
    char tid_hex[80];
};

struct cd_opreturn_summary {
    int64_t total;
    int64_t slp;
    int64_t first_height;
    int64_t first_slp_height;
    int64_t last_height;
    int64_t era_pre;
    int64_t era_sap;
    int64_t era_bc;
};

struct cd_utxo_script_bucket {
    int script_type;
    int64_t count;
    int64_t value;
};

struct cd_utxo_scan {
    int64_t u_total;
    int64_t u_value;
    int64_t lt01;
    int64_t lt1;
    int64_t lt10;
    int64_t dust001;
    int64_t dust01;
    int64_t cb_count;
    int64_t cb_value;
    int64_t e_pre;
    int64_t e_sap;
    int64_t e_bub;
    int64_t e_bc;
    int64_t dorm_n;
    int64_t dorm_v;
    int64_t largest_val;
    int64_t largest_h;
    int64_t max_height;
    bool has_rows;
    struct cd_utxo_script_bucket scripts[CD_MAX_SCRIPT_BUCKETS];
    int script_count;
};

static int cd_utc_year(int64_t unix_sec)
{
    int64_t z = unix_sec / 86400 + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t m = mp + (mp < 10 ? 3 : -9);
    return (int)(y + (m <= 2));
}

static int64_t cd_query_i64(sqlite3 *db, const char *sql, const char *op)
{
    int64_t val = 0;
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return 0;
    if (ar_step_checked(s, op, NULL) == ZCL_STEP_ROW)
        val = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    return val;
}

static const char *cd_script_label(int st)
{
    if (st == 0) return "P2PKH";
    if (st == 1) return "P2SH";
    if (st == 2) return "OP_RETURN";
    if (st == 3) return "MULTISIG";
    return "OTHER";
}

/* Fill one per-year count series (indexed by year-2016) from a two-column
 * (year, count) GROUP BY query. Fails closed by zeroing years[] on step
 * error. */
static void factoids_collect_year_counts(sqlite3 *db, const char *sql,
                                         int64_t years[20])
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids year counts", NULL)) ==
           ZCL_STEP_ROW) {
        int yr = sqlite3_column_int(s, 0);
        int idx = yr - 2016;
        if (idx >= 0 && idx < 20)
            years[idx] = sqlite3_column_int64(s, 1);
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        memset(years, 0, sizeof(int64_t) * 20);
}

/* Single streaming scan over blocks replaces four separate blocks scans in
 * section 8 (sprout_value sum, sapling_value sum, blocks per year, and
 * sapling_value per year). */
static struct cd_blocks_privacy_scan cd_scan_blocks_privacy(sqlite3 *db)
{
    struct cd_blocks_privacy_scan scan = { .max_yr = 2016 };
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT time, COALESCE(sprout_value, 0), COALESCE(sapling_value, 0) "
        "FROM blocks";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return scan;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids privacy blocks scan", NULL)) ==
           ZCL_STEP_ROW) {
        int64_t t = sqlite3_column_int64(s, 0);
        int64_t spv = sqlite3_column_int64(s, 1);
        int64_t sapv = sqlite3_column_int64(s, 2);
        scan.sprout_pool += spv;
        scan.net_shielded_total += sapv;
        if (t > 0) {
            int yr = cd_utc_year(t);
            int idx = yr - 2016;
            if (idx >= 0 && idx < 20) {
                scan.blk_yrs[idx]++;
                scan.sv_yrs[idx] += sapv;
                if (yr > scan.max_yr)
                    scan.max_yr = yr;
            }
        }
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE) {
        memset(&scan, 0, sizeof(scan));
        scan.max_yr = 2016;
    }
    return scan;
}

static struct cd_joinsplits_summary cd_query_joinsplits_summary(sqlite3 *db)
{
    struct cd_joinsplits_summary out = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT count(*), COALESCE(MIN(block_height),0), "
        "COALESCE(MAX(block_height),0), COALESCE(SUM(vpub_old),0), "
        "COALESCE(SUM(vpub_new),0) FROM joinsplits";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return out;
    if (ar_step_checked(s, "factoids joinsplits summary", NULL) == ZCL_STEP_ROW) {
        out.count = sqlite3_column_int64(s, 0);
        out.first_height = sqlite3_column_int64(s, 1);
        out.last_height = sqlite3_column_int64(s, 2);
        out.vpub_old = sqlite3_column_int64(s, 3);
        out.vpub_new = sqlite3_column_int64(s, 4);
    }
    sqlite3_finalize(s);
    return out;
}

static struct cd_sapling_spends_summary cd_query_sapling_spends_summary(sqlite3 *db)
{
    struct cd_sapling_spends_summary out = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT count(*), count(DISTINCT anchor) FROM sapling_spends";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return out;
    if (ar_step_checked(s, "factoids sapling_spends summary", NULL) == ZCL_STEP_ROW) {
        out.count = sqlite3_column_int64(s, 0);
        out.distinct_anchors = sqlite3_column_int64(s, 1);
    }
    sqlite3_finalize(s);
    return out;
}

/* Single covering-index scan over idx_so_height (ORDER BY block_height ASC)
 * computes total outputs, first output height, and busiest shielded block. */
static struct cd_sapling_outputs_scan cd_scan_sapling_outputs(sqlite3 *db)
{
    struct cd_sapling_outputs_scan out = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT block_height FROM sapling_outputs ORDER BY block_height ASC";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return out;
    bool have_run = false;
    int64_t run_h = 0, run_cnt = 0;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids sapling_outputs scan", NULL)) ==
           ZCL_STEP_ROW) {
        int64_t bh = sqlite3_column_int64(s, 0);
        if (out.count == 0)
            out.first_height = bh;
        out.count++;
        if (have_run && bh == run_h) {
            run_cnt++;
        } else {
            run_h = bh;
            run_cnt = 1;
            have_run = true;
        }
        if (run_cnt > out.busiest_count) {
            out.busiest_count = run_cnt;
            out.busiest_height = run_h;
        }
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        return (struct cd_sapling_outputs_scan){0};
    return out;
}

static struct cd_zslp_transfers_summary cd_query_zslp_transfers_summary(sqlite3 *db)
{
    struct cd_zslp_transfers_summary out = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT count(*), "
        "COALESCE(SUM(CASE WHEN tx_type = 1 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN tx_type = 2 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN tx_type = 3 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN tx_type = 4 THEN 1 ELSE 0 END), 0), "
        "COALESCE(MAX(block_height), 0) "
        "FROM zslp_transfers";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return out;
    if (ar_step_checked(s, "factoids zslp_transfers summary", NULL) == ZCL_STEP_ROW) {
        out.total = sqlite3_column_int64(s, 0);
        out.genesis_n = sqlite3_column_int64(s, 1);
        out.mint_n = sqlite3_column_int64(s, 2);
        out.send_n = sqlite3_column_int64(s, 3);
        out.burns = sqlite3_column_int64(s, 4);
        out.last_xfer = sqlite3_column_int64(s, 5);
    }
    sqlite3_finalize(s);
    return out;
}

/* 21 tokens carry total_minted = INT64_MAX; NEVER SUM the column (it
 * overflows SQLite int64). Count saturated rows only. */
static struct cd_zslp_tokens_summary cd_query_zslp_tokens_summary(sqlite3 *db)
{
    struct cd_zslp_tokens_summary out = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT count(*), "
        "COALESCE(SUM(CASE WHEN total_minted = 9223372036854775807 "
        "THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN NOT EXISTS ("
        "SELECT 1 FROM zslp_transfers x WHERE x.token_id = t.token_id "
        "AND x.tx_type IN (2,3)) THEN 1 ELSE 0 END), 0) "
        "FROM zslp_tokens t";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return out;
    if (ar_step_checked(s, "factoids zslp_tokens summary", NULL) == ZCL_STEP_ROW) {
        out.total = sqlite3_column_int64(s, 0);
        out.saturated = sqlite3_column_int64(s, 1);
        out.genesis_only = sqlite3_column_int64(s, 2);
    }
    sqlite3_finalize(s);
    return out;
}

/* Fetch the earliest up-to-10 ZSLP tokens once so both the archaeology
 * card (first token) and the First 10 Tokens table share one query. */
static int cd_load_first_zslp_tokens(sqlite3 *db,
                                     struct cd_zslp_token_row out[10])
{
    int count = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT ticker, name, decimals, genesis_height, hex(token_id) "
        "FROM zslp_tokens ORDER BY genesis_height ASC LIMIT 10";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return 0;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids zslp first tokens", NULL)) ==
           ZCL_STEP_ROW) {
        if (count >= 10)
            break;
        const char *ticker = (const char *)sqlite3_column_text(s, 0);
        const char *name = (const char *)sqlite3_column_text(s, 1);
        const char *tid = (const char *)sqlite3_column_text(s, 4);
        /* ticker + name come from attacker-controlled OP_RETURN bytes;
         * HTML-escape before storing for emit. */
        html_escape(out[count].ticker, sizeof(out[count].ticker),
                    ticker ? ticker : "?");
        html_escape(out[count].name, sizeof(out[count].name),
                    name ? name : "?");
        out[count].decimals = sqlite3_column_int(s, 2);
        out[count].genesis_height = sqlite3_column_int64(s, 3);
        snprintf(out[count].tid_hex, sizeof(out[count].tid_hex),
                 "%s", tid ? tid : "?");
        count++;
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        return 0;
    return count;
}

static size_t factoids_emit_zslp_first_tokens(uint8_t *buf, size_t cap,
                                              size_t off,
                                              const struct cd_zslp_token_row *rows,
                                              int count)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h3>First 10 Tokens</h3>"
        "<table class='txlist'>"
        "<tr><th>Ticker</th><th>Name</th><th>Decimals</th>"
        "<th>First Block</th><th>Token ID</th></tr>");
    for (int i = 0; i < count; i++) {
        APPEND(off, r, max,
            "<tr><td>%s</td><td>%s</td><td>%d</td>"
            "<td><a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></td>"
            "<td><code>%.16s...</code></td></tr>",
            rows[i].ticker, rows[i].name, rows[i].decimals,
            rows[i].genesis_height, rows[i].genesis_height, rows[i].tid_hex);
    }
    APPEND(off, r, max, "</table>");
    return off;
}

static size_t factoids_emit_zslp_active_tokens(uint8_t *buf, size_t cap,
                                               size_t off, sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h3>Most Active Tokens</h3>"
        "<table class='txlist'>"
        "<tr><th>Ticker</th><th>Name</th><th>Transfers</th></tr>");
    struct {
        char ticker[64];
        char name[256];
        int64_t cnt;
    } top[10];
    int n_top = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT t.ticker, t.name, count(x.rowid) as cnt "
        "FROM zslp_tokens t "
        "LEFT JOIN zslp_transfers x ON x.token_id = t.token_id "
        "GROUP BY t.token_id ORDER BY cnt DESC LIMIT 10";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && s) {
        enum zcl_step st;
        while ((st = ar_step_checked(s, "factoids zslp active tokens", NULL)) ==
               ZCL_STEP_ROW) {
            if (n_top >= 10)
                break;
            const char *ticker = (const char *)sqlite3_column_text(s, 0);
            const char *name = (const char *)sqlite3_column_text(s, 1);
            html_escape(top[n_top].ticker, sizeof(top[n_top].ticker),
                        ticker ? ticker : "?");
            html_escape(top[n_top].name, sizeof(top[n_top].name),
                        name ? name : "?");
            top[n_top].cnt = sqlite3_column_int64(s, 2);
            n_top++;
        }
        sqlite3_finalize(s);
        if (st != ZCL_STEP_DONE)
            n_top = 0;
    }
    for (int i = 0; i < n_top; i++) {
        APPEND(off, r, max,
            "<tr><td>%s</td><td>%s</td><td>%" PRId64 "</td></tr>",
            top[i].ticker, top[i].name, top[i].cnt);
    }
    APPEND(off, r, max, "</table>");
    return off;
}

static struct cd_opreturn_summary cd_query_opreturn_summary(sqlite3 *db)
{
    struct cd_opreturn_summary out = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT count(*), "
        "COALESCE(SUM(CASE WHEN is_slp = 1 THEN 1 ELSE 0 END), 0), "
        "COALESCE(MIN(block_height), 0), "
        "COALESCE(MIN(CASE WHEN is_slp = 1 THEN block_height END), 0), "
        "COALESCE(MAX(block_height), 0), "
        "COALESCE(SUM(CASE WHEN block_height < 476969 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN block_height >= 476969 AND block_height < 707000 "
        "THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN block_height >= 707000 THEN 1 ELSE 0 END), 0) "
        "FROM op_returns";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return out;
    if (ar_step_checked(s, "factoids op_returns summary", NULL) == ZCL_STEP_ROW) {
        out.total = sqlite3_column_int64(s, 0);
        out.slp = sqlite3_column_int64(s, 1);
        out.first_height = sqlite3_column_int64(s, 2);
        out.first_slp_height = sqlite3_column_int64(s, 3);
        out.last_height = sqlite3_column_int64(s, 4);
        out.era_pre = sqlite3_column_int64(s, 5);
        out.era_sap = sqlite3_column_int64(s, 6);
        out.era_bc = sqlite3_column_int64(s, 7);
    }
    sqlite3_finalize(s);
    return out;
}

static void cd_utxo_record_script(struct cd_utxo_scan *scan, int st,
                                  int64_t val)
{
    for (int i = 0; i < scan->script_count; i++) {
        if (scan->scripts[i].script_type == st) {
            scan->scripts[i].count++;
            scan->scripts[i].value += val;
            return;
        }
    }
    if (scan->script_count < CD_MAX_SCRIPT_BUCKETS) {
        scan->scripts[scan->script_count].script_type = st;
        scan->scripts[scan->script_count].count = 1;
        scan->scripts[scan->script_count].value = val;
        scan->script_count++;
    }
}

static void cd_utxo_sort_scripts(struct cd_utxo_script_bucket *arr, int n)
{
    for (int i = 1; i < n; i++) {
        struct cd_utxo_script_bucket key = arr[i];
        int j = i - 1;
        while (j >= 0 &&
               (arr[j].count < key.count ||
                (arr[j].count == key.count &&
                 arr[j].script_type > key.script_type))) {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = key;
    }
}

static void cd_utxo_scan_row(struct cd_utxo_scan *scan, int64_t val,
                             int64_t h, int is_cb, int stype)
{
    scan->u_total++;
    scan->u_value += val;
    if (val < 10000000) scan->lt01++;
    if (val < 100000000) scan->lt1++;
    if (val < 1000000000) scan->lt10++;
    if (val < 100000) scan->dust001++;
    if (val < 1000000) scan->dust01++;
    if (is_cb == 1) {
        scan->cb_count++;
        scan->cb_value += val;
    }
    if (h < 476969) scan->e_pre++;
    else if (h < 585318) scan->e_sap++;
    else if (h < 707000) scan->e_bub++;
    else scan->e_bc++;
    if (h < 100000) {
        scan->dorm_n++;
        scan->dorm_v += val;
    }
    if (!scan->has_rows || val > scan->largest_val) {
        scan->largest_val = val;
        scan->largest_h = h;
    }
    if (!scan->has_rows || h > scan->max_height)
        scan->max_height = h;
    scan->has_rows = true;
    cd_utxo_record_script(scan, stype, val);
}

/* Compute ALL UTXO aggregates, largest output, max height, and script-type
 * breakdown in ONE atomic scan so every figure is a single self-consistent
 * snapshot and the script-type table requires no second full table scan. */
static struct cd_utxo_scan cd_scan_utxos(sqlite3 *db)
{
    struct cd_utxo_scan scan = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT value, height, is_coinbase, script_type FROM utxos";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return scan;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids utxos scan", NULL)) ==
           ZCL_STEP_ROW) {
        cd_utxo_scan_row(&scan,
                         sqlite3_column_int64(s, 0),
                         sqlite3_column_int64(s, 1),
                         sqlite3_column_int(s, 2),
                         sqlite3_column_int(s, 3));
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        return (struct cd_utxo_scan){0};
    cd_utxo_sort_scripts(scan.scripts, scan.script_count);
    return scan;
}

static int64_t cd_lookup_utxo_median(sqlite3 *db, int64_t u_total)
{
    int64_t median = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT value FROM utxos ORDER BY value ASC LIMIT 1 OFFSET ?";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return 0;
    sqlite3_bind_int64(s, 1, u_total / 2);
    if (ar_step_checked(s, "factoids utxos median", NULL) == ZCL_STEP_ROW)
        median = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    return median;
}

static void cd_query_utxo_immature(sqlite3 *db, int64_t max_height,
                                   int64_t *count_out, int64_t *val_out)
{
    *count_out = 0;
    *val_out = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT count(*), COALESCE(SUM(value),0) FROM utxos "
        "WHERE is_coinbase = 1 AND height > ?";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return;
    sqlite3_bind_int64(s, 1, max_height - 100);
    if (ar_step_checked(s, "factoids utxos immature", NULL) == ZCL_STEP_ROW) {
        *count_out = sqlite3_column_int64(s, 0);
        *val_out = sqlite3_column_int64(s, 1);
    }
    sqlite3_finalize(s);
}

/* Emit the "UTXOs by script type" table from the pre-aggregated scan. */
static size_t factoids_emit_dust_script_types(uint8_t *buf, size_t cap,
                                              size_t off,
                                              const struct cd_utxo_scan *scan)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h3>Unspent coins by spending rule</h3>"
        "<table class='txlist'>"
        "<tr><th>Spending rule</th><th>Unspent outputs</th><th>Value (ZCL)</th></tr>");
    for (int i = 0; i < scan->script_count; i++) {
        char n_s[32], v_s2[64];
        fmt_comma(n_s, sizeof(n_s), scan->scripts[i].count);
        fmt_zcl(v_s2, sizeof(v_s2), scan->scripts[i].value);
        APPEND(off, r, max,
            "<tr><td>%s</td><td>%s</td><td>%s</td></tr>",
            cd_script_label(scan->scripts[i].script_type), n_s, v_s2);
    }
    APPEND(off, r, max, "</table>");
    return off;
}

size_t factoids_emit_section_8_privacy(uint8_t *buf, size_t cap, size_t off,
                                       sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='privacy'>8. Privacy Usage Over Time</h2>");

    struct cd_blocks_privacy_scan blk_scan = cd_scan_blocks_privacy(db);

    /* ── All-time shielded-pool summary (NEW) ─────────────────────── */
    {
        struct cd_joinsplits_summary js_sum = cd_query_joinsplits_summary(db);
        /* Distinct Sapling anchors MUST be derived from sapling_spends.anchor
         * — the dedicated sapling_anchors projection table is EMPTY on live
         * DBs (count(*) returns 0), so never read it here. */
        struct cd_sapling_spends_summary ss_sum = cd_query_sapling_spends_summary(db);
        struct cd_sapling_outputs_scan so_scan = cd_scan_sapling_outputs(db);
        int64_t js = js_sum.count;
        int64_t ss = ss_sum.count;
        int64_t so = so_scan.count;
        int64_t shielded_total = js + ss + so;
        /* SUM(blocks.sprout_value) is the CORRECT residual-pool column —
         * it cross-checks SUM(vpub_old)-SUM(vpub_new) exactly. Unlike
         * blocks.sapling_value (sign-buggy, suppressed below) it is safe
         * to publish. */
        int64_t sprout_pool = blk_scan.sprout_pool;
        int64_t live_notes = so - ss;
        int64_t sprout_null = cd_query_i64(
            db, "SELECT count(*) FROM sprout_nullifiers",
            "factoids sprout nullifiers");
        int64_t sapling_null = cd_query_i64(
            db, "SELECT count(*) FROM sapling_nullifiers",
            "factoids sapling nullifiers");
        int64_t null_total = sprout_null + sapling_null;

        char tot_s[32], js_s[32], ss_s[32], so_s[32], live_s[32];
        char sn_s[32], spn_s[32], nt_s[32], anc_s[32], bcount_s[32];
        char pool_s[64], vin_s[64], vout_s[64], rcpt[32] = "";
        fmt_comma(tot_s, sizeof(tot_s), shielded_total);
        fmt_comma(js_s, sizeof(js_s), js);
        fmt_comma(ss_s, sizeof(ss_s), ss);
        fmt_comma(so_s, sizeof(so_s), so);
        fmt_comma(live_s, sizeof(live_s), live_notes);
        fmt_comma(spn_s, sizeof(spn_s), sprout_null);
        fmt_comma(sn_s, sizeof(sn_s), sapling_null);
        fmt_comma(nt_s, sizeof(nt_s), null_total);
        fmt_comma(anc_s, sizeof(anc_s), ss_sum.distinct_anchors);
        fmt_comma(bcount_s, sizeof(bcount_s), so_scan.busiest_count);
        fmt_zcl(pool_s, sizeof(pool_s), sprout_pool);
        fmt_zcl(vin_s, sizeof(vin_s), js_sum.vpub_old);
        fmt_zcl(vout_s, sizeof(vout_s), js_sum.vpub_new);
        compute_receipt_i64(rcpt, sizeof(rcpt), shielded_total, null_total,
                            "privacy_summary");

        APPEND(off, r, max,
            "<div class='card'>"
            "<p><b>All-time shielded operations:</b> %s "
            "(%s JoinSplits + %s Sapling spends + %s Sapling outputs)</p>"
            "<p><b>Sprout JoinSplits:</b> %s, first at block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a>, last at block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> "
            "(Sprout effectively retired)</p>"
            "<p><b>Still locked in the Sprout pool:</b> %s ZCL "
            "(SUM(sprout_value); cross-checks SUM(vpub_old)\xe2\x88\x92SUM(vpub_new))</p>"
            "<p><b>Gross Sprout shielding:</b> %s ZCL shielded in / "
            "%s ZCL unshielded out (cumulative)</p>"
            "<p><b>Sapling:</b> activated at block %d, first shielded output at "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> "
            "(%s spends, %s outputs to date)</p>"
            "<p><b>Live Sapling note set (anonymity set):</b> %s unspent notes "
            "(outputs \xe2\x88\x92 spends)</p>"
            "<p><b>Double-spend protection:</b> %s nullifiers "
            "(%s Sprout + %s Sapling)</p>"
            "<p><b>Busiest shielded block:</b> "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> "
            "with %s Sapling outputs</p>"
            "<p><b>Distinct Sapling anchors referenced:</b> %s</p>"
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>",
            tot_s, js_s, ss_s, so_s,
            js_s, js_sum.first_height, js_sum.first_height,
            js_sum.last_height, js_sum.last_height,
            pool_s, vin_s, vout_s,
            SAPLING_ACTIVATION_HEIGHT,
            so_scan.first_height, so_scan.first_height,
            ss_s, so_s,
            live_s,
            nt_s, spn_s, sn_s,
            so_scan.busiest_height, so_scan.busiest_height, bcount_s,
            anc_s, rcpt);
    }

    APPEND(off, r, max,
        "<p style='color:#888'>Shielded operations by calendar year "
        "(from actual block timestamps): Sprout JoinSplits, Sapling spends, "
        "and Sapling outputs. The per-year net-shielded column is shown only "
        "when the underlying per-block sapling_value series is reliable "
        "(see the note below the table).</p>"
        "<table class='txlist'>"
        "<tr><th>Year</th><th>Blocks</th><th>JoinSplits</th>"
        "<th>Sapling Spends</th><th>Sapling Outputs</th>"
        "<th>Net Shielded (ZCL)</th></tr>");

    {
        int64_t js_yrs[20] = {0}, ss_yrs[20] = {0}, so_yrs[20] = {0};

        /* JoinSplits per year */
        factoids_collect_year_counts(db,
            "SELECT CAST(strftime('%Y', b.time, 'unixepoch') AS INTEGER), "
            "count(*) FROM joinsplits j "
            "JOIN blocks b ON j.block_height = b.height "
            "WHERE b.time > 0 GROUP BY 1 ORDER BY 1",
            js_yrs);

        /* Sapling spends per year */
        factoids_collect_year_counts(db,
            "SELECT CAST(strftime('%Y', b.time, 'unixepoch') AS INTEGER), "
            "count(*) FROM sapling_spends sp "
            "JOIN blocks b ON sp.block_height = b.height "
            "WHERE b.time > 0 GROUP BY 1 ORDER BY 1",
            ss_yrs);

        /* Sapling outputs per year */
        factoids_collect_year_counts(db,
            "SELECT CAST(strftime('%Y', b.time, 'unixepoch') AS INTEGER), "
            "count(*) FROM sapling_outputs so "
            "JOIN blocks b ON so.block_height = b.height "
            "WHERE b.time > 0 GROUP BY 1 ORDER BY 1",
            so_yrs);

        /* Reliability gate for the Net Shielded column. The cumulative
         * whole-chain pool balance is SUM(blocks.sapling_value); a pool
         * BALANCE can never be negative. */
        bool net_shielded_unreliable = (blk_scan.net_shielded_total < 0);

        for (int yr = 2016; yr <= blk_scan.max_yr && yr < 2036; yr++) {
            int idx = yr - 2016;
            if (blk_scan.blk_yrs[idx] == 0) continue;
            char sv_str[64];
            if (net_shielded_unreliable)
                snprintf(sv_str, sizeof(sv_str), "n/a");
            else
                fmt_zcl(sv_str, sizeof(sv_str), blk_scan.sv_yrs[idx]);
            APPEND(off, r, max,
                "<tr><td>%d</td><td>%" PRId64 "</td>"
                "<td>%" PRId64 "</td><td>%" PRId64 "</td>"
                "<td>%" PRId64 "</td><td>%s</td></tr>",
                yr, blk_scan.blk_yrs[idx], js_yrs[idx], ss_yrs[idx],
                so_yrs[idx], sv_str);
        }
        APPEND(off, r, max, "</table>");
        if (net_shielded_unreliable) {
            APPEND(off, r, max,
                "<p style='color:#c80'>shielded pool: monitoring unavailable "
                "&mdash; the net-shielded column is suppressed because the "
                "cumulative pool balance computes negative (impossible). "
                "Pending a blocks.sapling_value sign/coverage fix in the data "
                "layer.</p>");
        }
    }
    return off;
}

size_t factoids_emit_section_9_zslp(uint8_t *buf, size_t cap, size_t off,
                                    sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='zslp'>9. ZSLP Token History</h2>");

    struct cd_zslp_tokens_summary tok_sum = cd_query_zslp_tokens_summary(db);
    struct cd_zslp_transfers_summary xfer_sum = cd_query_zslp_transfers_summary(db);
    int64_t total_tokens = tok_sum.total;
    int64_t total_transfers = xfer_sum.total;

    {
        char tk_str[32], xf_str[32], rcpt[32] = "";
        fmt_comma(tk_str, sizeof(tk_str), total_tokens);
        fmt_comma(xf_str, sizeof(xf_str), total_transfers);
        compute_receipt_i64(rcpt, sizeof(rcpt), total_tokens, total_transfers, "zslp_summary");

        APPEND(off, r, max,
            "<div class='card'>"
            "<p><b>Total tokens created:</b> %s</p>"
            "<p><b>Total transfers:</b> %s</p>"
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>",
            tk_str, xf_str, rcpt);
    }

    struct cd_zslp_token_row first10[10];
    int n_first10 = cd_load_first_zslp_tokens(db, first10);

    /* ── ZSLP archaeology (NEW) ───────────────────────────────────── */
    {
        int64_t tip = cd_query_i64(
            db, "SELECT COALESCE(MAX(height),0) FROM blocks",
            "factoids zslp tip");
        int64_t quiet_blocks = (tip > xfer_sum.last_xfer)
            ? tip - xfer_sum.last_xfer : 0;

        const char *first_ticker = n_first10 > 0 ? first10[0].ticker : "?";
        const char *first_name = n_first10 > 0 ? first10[0].name : "?";
        int64_t first_genesis = n_first10 > 0 ? first10[0].genesis_height : 0;

        double died_pct = total_tokens > 0
            ? (double)tok_sum.genesis_only * 100.0 / (double)total_tokens : 0.0;
        double quiet_weeks = (double)quiet_blocks * 75.0 / 604800.0;

        char g_s[32], m_s[32], se_s[32], b_s[32], go_s[32], tt_s[32];
        char sat_s[32], qb_s[32], rcpt[32] = "";
        fmt_comma(g_s, sizeof(g_s), xfer_sum.genesis_n);
        fmt_comma(m_s, sizeof(m_s), xfer_sum.mint_n);
        fmt_comma(se_s, sizeof(se_s), xfer_sum.send_n);
        fmt_comma(b_s, sizeof(b_s), xfer_sum.burns);
        fmt_comma(go_s, sizeof(go_s), tok_sum.genesis_only);
        fmt_comma(tt_s, sizeof(tt_s), total_tokens);
        fmt_comma(sat_s, sizeof(sat_s), tok_sum.saturated);
        fmt_comma(qb_s, sizeof(qb_s), quiet_blocks);
        compute_receipt_i64(rcpt, sizeof(rcpt), total_tokens,
                            tok_sum.genesis_only, "zslp_archaeology");

        APPEND(off, r, max,
            "<div class='card'>"
            "<h3>ZSLP Archaeology</h3>"
            "<p><b>First token:</b> %s &mdash; \"%s\", genesis at block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></p>"
            "<p><b>Operations by type:</b> %s GENESIS, %s MINT, %s SEND, "
            "%s BURN</p>"
            "<p><b>Burns ever recorded:</b> %s &mdash; the credit-only ledger "
            "never writes a BURN row</p>"
            "<p><b>Died at birth:</b> %s of %s tokens (%.1f%%) had no mint or "
            "send after genesis</p>"
            "<p><b>Declared (unvalidated) supplies:</b> %s tokens declare a "
            "saturated INT64_MAX supply &mdash; ZSLP supply is attacker-"
            "controlled OP_RETURN data with no consensus cap, never a real "
            "minted total</p>"
            "<p><b>Last ZSLP activity:</b> block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> &mdash; "
            "%s blocks (~%.1f weeks) ago</p>"
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>",
            first_ticker, first_name, first_genesis, first_genesis,
            g_s, m_s, se_s, b_s,
            b_s,
            go_s, tt_s, died_pct,
            sat_s,
            xfer_sum.last_xfer, xfer_sum.last_xfer, qb_s, quiet_weeks,
            rcpt);
    }

    off = factoids_emit_zslp_first_tokens(buf, cap, off, first10, n_first10);
    off = factoids_emit_zslp_active_tokens(buf, cap, off, db);
    return off;
}

size_t factoids_emit_section_10_opreturn(uint8_t *buf, size_t cap, size_t off,
                                         sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='opreturn'>10. OP_RETURN Archaeology</h2>");

    struct cd_opreturn_summary op = cd_query_opreturn_summary(db);
    int64_t nonslp_opret = op.total - op.slp;
    int64_t tip = cd_query_i64(
        db, "SELECT COALESCE(MAX(height),0) FROM blocks",
        "factoids op_returns tip");
    int64_t since_last = (tip > op.last_height) ? tip - op.last_height : 0;

    {
        char tot_str[32], slp_str[32], non_str[32], rcpt[32] = "";
        fmt_comma(tot_str, sizeof(tot_str), op.total);
        fmt_comma(slp_str, sizeof(slp_str), op.slp);
        fmt_comma(non_str, sizeof(non_str), nonslp_opret);
        compute_receipt_i64(rcpt, sizeof(rcpt), op.total, op.first_height,
                            "opreturn_stats");

        APPEND(off, r, max,
            "<div class='card'>"
            "<p><b>Total OP_RETURN outputs:</b> %s</p>"
            "<p><b>ZSLP OP_RETURNs:</b> %s</p>"
            "<p><b>Non-ZSLP OP_RETURNs:</b> %s</p>"
            "<p><b>First OP_RETURN at block:</b> "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> "
            "(not a token \xe2\x80\x94 is_slp=0)</p>",
            tot_str, slp_str, non_str, op.first_height, op.first_height);

        if (op.first_slp_height > 0) {
            APPEND(off, r, max,
                "<p><b>First ZSLP OP_RETURN:</b> "
                "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></p>",
                op.first_slp_height, op.first_slp_height);
        }
        APPEND(off, r, max,
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>", rcpt);
    }

    /* ── OP_RETURN by upgrade era + dormancy (NEW) ────────────────── */
    {
        char pre_s[32], sap_s[32], bc_s[32], sl_s[32], rcpt[32] = "";
        fmt_comma(pre_s, sizeof(pre_s), op.era_pre);
        fmt_comma(sap_s, sizeof(sap_s), op.era_sap);
        fmt_comma(bc_s, sizeof(bc_s), op.era_bc);
        fmt_comma(sl_s, sizeof(sl_s), since_last);
        compute_receipt_i64(rcpt, sizeof(rcpt), op.last_height, op.total,
                            "opreturn_eras");

        APPEND(off, r, max,
            "<div class='card'>"
            "<h3>OP_RETURN by upgrade era</h3>"
            "<table class='txlist'>"
            "<tr><th>Era</th><th>OP_RETURNs</th></tr>"
            "<tr><td>Pre-Sapling (&lt;476,969)</td><td>%s</td></tr>"
            "<tr><td>Sapling era (476,969\xe2\x80\x93" "706,999)</td><td>%s</td></tr>"
            "<tr><td>Buttercup+ (&ge;707,000)</td><td>%s</td></tr>"
            "</table>"
            "<p><b>Last OP_RETURN on chain:</b> block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> "
            "(%s blocks ago \xe2\x80\x94 none recent)</p>"
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>",
            pre_s, sap_s, bc_s,
            op.last_height, op.last_height, sl_s, rcpt);
    }
    return off;
}

size_t factoids_emit_section_11_dust(uint8_t *buf, size_t cap, size_t off,
                                     sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='dust'>11. Dust &amp; UTXO Analysis</h2>");

    struct cd_utxo_scan scan = cd_scan_utxos(db);
    int64_t median = 0;
    int64_t imm_count = 0, imm_value = 0;
    if (scan.u_total > 0) {
        median = cd_lookup_utxo_median(db, scan.u_total);
        cd_query_utxo_immature(db, scan.max_height, &imm_count, &imm_value);
    }
    int64_t mean = scan.u_total > 0 ? scan.u_value / scan.u_total : 0;

    {
        char u_s[32], v_s[64], med_s[64], mean_s[64];
        char l01_s[32], l1_s[32], l10_s[32], d001_s[32], d01_s[32];
        char cbc_s[32], cbv_s[64], rcpt[32] = "";
        fmt_comma(u_s, sizeof(u_s), scan.u_total);
        fmt_zcl(v_s, sizeof(v_s), scan.u_value);
        fmt_zcl(med_s, sizeof(med_s), median);
        fmt_zcl(mean_s, sizeof(mean_s), mean);
        fmt_comma(l01_s, sizeof(l01_s), scan.lt01);
        fmt_comma(l1_s, sizeof(l1_s), scan.lt1);
        fmt_comma(l10_s, sizeof(l10_s), scan.lt10);
        fmt_comma(d001_s, sizeof(d001_s), scan.dust001);
        fmt_comma(d01_s, sizeof(d01_s), scan.dust01);
        fmt_comma(cbc_s, sizeof(cbc_s), scan.cb_count);
        fmt_zcl(cbv_s, sizeof(cbv_s), scan.cb_value);
        compute_receipt_i64(rcpt, sizeof(rcpt), scan.u_total, scan.u_value,
                            "utxo_analysis");

        double pct01 = scan.u_total > 0 ? (double)scan.lt01 * 100.0 / (double)scan.u_total : 0.0;
        double pct1  = scan.u_total > 0 ? (double)scan.lt1  * 100.0 / (double)scan.u_total : 0.0;
        double pct10 = scan.u_total > 0 ? (double)scan.lt10 * 100.0 / (double)scan.u_total : 0.0;
        double dust001_pct = scan.u_total > 0 ? (double)scan.dust001 * 100.0 / (double)scan.u_total : 0.0;
        double cb_cnt_pct = scan.u_total > 0 ? (double)scan.cb_count * 100.0 / (double)scan.u_total : 0.0;
        double cb_val_pct = scan.u_value > 0 ? (double)scan.cb_value * 100.0 / (double)scan.u_value : 0.0;

        APPEND(off, r, max,
            "<div class='card'>"
            "<p><b>Total UTXOs:</b> %s</p>"
            "<p><b>Total UTXO value:</b> %s ZCL</p>"
            "<p><b>Median / mean output:</b> %s ZCL / %s ZCL</p>"
            "<p><b>Value ladder:</b> &lt;0.1 ZCL %s (%.1f%%), "
            "&lt;1 ZCL %s (%.1f%%), &lt;10 ZCL %s (%.1f%%)</p>"
            "<p><b>Dust (&lt;0.001 ZCL):</b> %s (%.1f%% of set)</p>"
            "<p><b>Dust (&lt;0.01 ZCL):</b> %s</p>"
            "<p><b>Unspent coinbase:</b> %s outputs (%.1f%% of UTXOs) holding "
            "%s ZCL (%.2f%% of value)</p>"
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>",
            u_s, v_s, med_s, mean_s,
            l01_s, pct01, l1_s, pct1, l10_s, pct10,
            d001_s, dust001_pct, d01_s,
            cbc_s, cb_cnt_pct, cbv_s, cb_val_pct,
            rcpt);

        char lv_s[64], iv_s[64], ic_s[32];
        char ep_s[32], es_s[32], eb_s[32], ec_s[32], dn_s[32], dv_s[64], rcpt2[32] = "";
        fmt_zcl(lv_s, sizeof(lv_s), scan.largest_val);
        fmt_comma(ic_s, sizeof(ic_s), imm_count);
        fmt_zcl(iv_s, sizeof(iv_s), imm_value);
        fmt_comma(ep_s, sizeof(ep_s), scan.e_pre);
        fmt_comma(es_s, sizeof(es_s), scan.e_sap);
        fmt_comma(eb_s, sizeof(eb_s), scan.e_bub);
        fmt_comma(ec_s, sizeof(ec_s), scan.e_bc);
        fmt_comma(dn_s, sizeof(dn_s), scan.dorm_n);
        fmt_zcl(dv_s, sizeof(dv_s), scan.dorm_v);
        compute_receipt_i64(rcpt2, sizeof(rcpt2), scan.largest_val,
                            scan.largest_h, "largest_unspent_utxo");

        APPEND(off, r, max,
            "<div class='card'>"
            "<p><b>Largest unspent output:</b> %s ZCL at block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></p>"
            "<p><b>Immature coinbase:</b> %s outputs (%s ZCL) within 100 blocks "
            "of the tip</p>"
            "<p><b>UTXOs by upgrade era:</b> pre-Sapling %s, Sapling %s, "
            "Bubbles %s, Buttercup+ %s</p>"
            "<p><b>Dormant since the first 100k blocks:</b> %s outputs (%s ZCL) "
            "minted below height 100,000 and never moved</p>"
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>",
            lv_s, scan.largest_h, scan.largest_h,
            ic_s, iv_s,
            ep_s, es_s, eb_s, ec_s,
            dn_s, dv_s,
            rcpt2);
    }

    off = factoids_emit_dust_script_types(buf, cap, off, &scan);
    return off;
}

size_t factoids_emit_section_12_checkpoints(uint8_t *buf, size_t cap, size_t off,
                                            sqlite3 *db, int64_t chain_height)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='checkpoints'>12. Checkpoint History</h2>"
        "<p style='color:#888'>Hardcoded consensus checkpoints — "
        "blocks that all nodes must agree on.</p>"
        "<table class='txlist'>"
        "<tr><th>Height</th><th>Date</th><th>Block Hash</th><th>SHA3</th></tr>");

    off = factoids_emit_checkpoint_rows(buf, cap, off, db, chain_height);
    APPEND(off, r, max, "</table>");
    return off;
}
