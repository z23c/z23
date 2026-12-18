/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer factoids VIEW - transaction archaeology section renderer.
 *
 * Owns section 14's display-only transaction totals, yearly table, records,
 * and output-script split. Consensus transaction validation lives below the
 * View layer. */

#include "views/explorer_factoids_internal.h"

#define TX_MAX_SCRIPT_BUCKETS 32
#define TX_MAX_YEAR_ROWS 128

struct tx_script_bucket {
    int script_type;
    int64_t count;
};

struct tx_outputs_scan {
    int64_t total_outputs;
    int64_t total_value;
    int64_t max_out_val;
    int64_t max_vout;
    int64_t big_tx_height;
    bool has_rows;
    struct tx_script_bucket scripts[TX_MAX_SCRIPT_BUCKETS];
    int script_count;
    bool ok;
};

struct tx_agg_row {
    int64_t coinbase_txs;
    int64_t first_noncb;
    int64_t n_spending;
};

struct tx_year_row {
    int year;
    int64_t total;
    int64_t cb;
};

static int64_t tx_query_single_i64(sqlite3 *db, const char *sql, const char *op)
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

static void tx_record_script_type(struct tx_outputs_scan *scan, int st)
{
    for (int i = 0; i < scan->script_count; i++) {
        if (scan->scripts[i].script_type == st) {
            scan->scripts[i].count++;
            return;
        }
    }
    if (scan->script_count < TX_MAX_SCRIPT_BUCKETS) {
        scan->scripts[scan->script_count].script_type = st;
        scan->scripts[scan->script_count].count = 1;
        scan->script_count++;
    }
}

static void tx_sort_script_buckets(struct tx_script_bucket *arr, int n)
{
    for (int i = 1; i < n; i++) {
        struct tx_script_bucket key = arr[i];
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

/* Single streaming pass over tx_outputs replaces six separate full scans:
 * total outputs, total value moved, max value, max vout + block_height, and
 * script_type breakdown. Fails closed to zeroed stats on any step error. */
static struct tx_outputs_scan tx_scan_outputs(sqlite3 *db)
{
    struct tx_outputs_scan scan = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT value, vout, block_height, script_type FROM tx_outputs";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return scan;

    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids tx_outputs scan", NULL)) ==
           ZCL_STEP_ROW) {
        int64_t val = sqlite3_column_int64(s, 0);
        int64_t vout = sqlite3_column_int64(s, 1);
        int64_t bh = sqlite3_column_int64(s, 2);
        int stype = sqlite3_column_int(s, 3);

        scan.total_outputs++;
        scan.total_value += val;
        if (!scan.has_rows || val > scan.max_out_val)
            scan.max_out_val = val;
        if (!scan.has_rows || vout > scan.max_vout ||
            (vout == scan.max_vout && bh < scan.big_tx_height)) {
            scan.max_vout = vout;
            scan.big_tx_height = bh;
        }
        scan.has_rows = true;
        tx_record_script_type(&scan, stype);
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        return (struct tx_outputs_scan){0};
    tx_sort_script_buckets(scan.scripts, scan.script_count);
    scan.ok = true;
    return scan;
}

/* Single aggregate pass over transactions fuses coinbase distinct-height
 * count, first non-coinbase height, and non-coinbase count. */
static struct tx_agg_row tx_query_aggregates(sqlite3 *db)
{
    struct tx_agg_row row = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT count(DISTINCT CASE WHEN is_coinbase = 1 THEN block_height END), "
        "COALESCE(MIN(CASE WHEN is_coinbase = 0 THEN block_height END), 0), "
        "COALESCE(SUM(CASE WHEN is_coinbase = 0 THEN 1 ELSE 0 END), 0) "
        "FROM transactions";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return row;
    if (ar_step_checked(s, "factoids tx aggregates", NULL) == ZCL_STEP_ROW) {
        row.coinbase_txs = sqlite3_column_int64(s, 0);
        row.first_noncb = sqlite3_column_int64(s, 1);
        row.n_spending = sqlite3_column_int64(s, 2);
    }
    sqlite3_finalize(s);
    return row;
}

static size_t tx_emit_yearly_table(char *r, size_t max, size_t off, sqlite3 *db)
{
    APPEND(off, r, max,
        "<h3>Transactions Per Year</h3>"
        "<table class='txlist'>"
        "<tr><th>Year</th><th>Total Tx</th><th>Coinbase</th>"
        "<th>Non-Coinbase</th><th>Avg Tx/Block</th></tr>");

    struct tx_year_row rows[TX_MAX_YEAR_ROWS];
    int n_rows = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT CAST(strftime('%Y', b.time, 'unixepoch') AS INTEGER) AS yr, "
        "count(*) AS total, "
        "SUM(CASE WHEN t.is_coinbase = 1 THEN 1 ELSE 0 END) AS cb "
        "FROM transactions t "
        "JOIN blocks b ON t.block_height = b.height "
        "WHERE b.time > 0 GROUP BY yr ORDER BY yr";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && s) {
        enum zcl_step st;
        while ((st = ar_step_checked(s, "factoids tx yearly", NULL)) ==
               ZCL_STEP_ROW) {
            if (n_rows < TX_MAX_YEAR_ROWS) {
                rows[n_rows].year = sqlite3_column_int(s, 0);
                rows[n_rows].total = sqlite3_column_int64(s, 1);
                rows[n_rows].cb = sqlite3_column_int64(s, 2);
                n_rows++;
            }
        }
        sqlite3_finalize(s);
        if (st != ZCL_STEP_DONE)
            n_rows = 0;
    }

    for (int i = 0; i < n_rows; i++) {
        int64_t total = rows[i].total;
        int64_t cb = rows[i].cb;
        int64_t nc = total - cb;
        double avg = cb > 0 ? (double)total / (double)cb : 0.0;
        APPEND(off, r, max,
            "<tr><td>%d</td><td>%" PRId64 "</td>"
            "<td>%" PRId64 "</td><td>%" PRId64 "</td>"
            "<td>%.2f</td></tr>",
            rows[i].year, total, cb, nc, avg);
    }
    APPEND(off, r, max, "</table>");
    return off;
}

static const char *tx_script_label(int st)
{
    if (st == 0) return "P2PKH";
    if (st == 1) return "P2SH";
    if (st == 2) return "OP_RETURN";
    if (st == 3) return "MULTISIG";
    return "OTHER";
}

size_t factoids_emit_section_14_transactions(uint8_t *buf, size_t cap, size_t off,
                                             sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='transactions'>14. Transaction Archaeology</h2>");

    struct tx_outputs_scan out_scan = tx_scan_outputs(db);
    struct tx_agg_row tx_agg = tx_query_aggregates(db);
    int64_t total_txs = tx_query_single_i64(
        db,
        "SELECT count(*) FROM transactions t "
        "JOIN blocks b ON t.block_hash = b.hash",
        "factoids tx total");
    int64_t total_inputs = tx_query_single_i64(
        db, "SELECT count(*) FROM tx_inputs", "factoids tx inputs");
    int64_t total_opret = tx_query_single_i64(
        db, "SELECT count(*) FROM op_returns", "factoids tx op_returns");

    {
        int64_t coinbase_txs = tx_agg.coinbase_txs;
        int64_t non_coinbase = total_txs - coinbase_txs;
        int64_t total_outputs = out_scan.total_outputs;

        char tx_str[32], cb_str[32], nc_str[32], in_str[32], out_str[32], op_str[32];
        fmt_comma(tx_str, sizeof(tx_str), total_txs);
        fmt_comma(cb_str, sizeof(cb_str), coinbase_txs);
        fmt_comma(nc_str, sizeof(nc_str), non_coinbase);
        fmt_comma(in_str, sizeof(in_str), total_inputs);
        fmt_comma(out_str, sizeof(out_str), total_outputs);
        fmt_comma(op_str, sizeof(op_str), total_opret);

        char rcpt[32] = "";
        compute_receipt_i64(rcpt, sizeof(rcpt), total_txs, total_inputs, "tx_archaeology");

        APPEND(off, r, max,
            "<div class='card'>"
            "<table>"
            "<tr><td><b>Total transactions:</b></td><td>%s</td></tr>"
            "<tr><td><b>Coinbase transactions:</b></td><td>%s</td></tr>"
            "<tr><td><b>Non-coinbase transactions:</b></td><td>%s</td></tr>"
            "<tr><td><b>Total transparent inputs:</b></td><td>%s</td></tr>"
            "<tr><td><b>Total transparent outputs:</b></td><td>%s</td></tr>"
            "<tr><td><b>Total OP_RETURN outputs:</b></td><td>%s</td></tr>"
            "<tr><td><b>Avg outputs/tx:</b></td><td>%.2f</td></tr>"
            "<tr><td><b>SHA3:</b></td><td><code>%s</code></td></tr>"
            "</table></div>",
            tx_str, cb_str, nc_str, in_str, out_str, op_str,
            total_txs > 0 ? (double)total_outputs / (double)total_txs : 0.0,
            rcpt);
    }

    off = tx_emit_yearly_table(r, max, off, db);

    {
        int64_t big_tx_outputs = out_scan.max_vout + 1;
        double avg_in = tx_agg.n_spending > 0
            ? (double)total_inputs / (double)tx_agg.n_spending : 0.0;

        char mv_s[64], nout_s[32], mout_s[64], bo_s[32], rcpt[32] = "";
        fmt_zcl(mv_s, sizeof(mv_s), out_scan.total_value);
        fmt_comma(nout_s, sizeof(nout_s), out_scan.total_outputs);
        fmt_zcl(mout_s, sizeof(mout_s), out_scan.max_out_val);
        fmt_comma(bo_s, sizeof(bo_s), big_tx_outputs);
        compute_receipt_i64(rcpt, sizeof(rcpt), out_scan.total_value,
                            out_scan.total_outputs, "tx_records");

        APPEND(off, r, max,
            "<div class='card'>"
            "<h3>Records</h3>"
            "<table>"
            "<tr><td><b>Total transparent value ever moved:</b></td>"
            "<td>%s ZCL across %s outputs</td></tr>"
            "<tr><td><b>Largest tx by output count:</b></td>"
            "<td>%s outputs at block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></td></tr>"
            "<tr><td><b>Largest single transparent output (all-time):</b></td>"
            "<td>%s ZCL</td></tr>"
            "<tr><td><b>First non-coinbase transaction:</b></td>"
            "<td>block <a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></td></tr>"
            "<tr><td><b>Avg inputs per spending tx:</b></td><td>%.2f</td></tr>"
            "<tr><td><b>SHA3:</b></td><td><code>%s</code></td></tr>"
            "</table></div>",
            mv_s, nout_s,
            bo_s, out_scan.big_tx_height, out_scan.big_tx_height,
            mout_s,
            tx_agg.first_noncb, tx_agg.first_noncb,
            avg_in, rcpt);
    }

    APPEND(off, r, max,
        "<h3>Outputs by script type</h3>"
        "<table class='txlist'>"
        "<tr><th>Type</th><th>Outputs</th></tr>");
    for (int i = 0; i < out_scan.script_count; i++) {
        char n_s[32];
        fmt_comma(n_s, sizeof(n_s), out_scan.scripts[i].count);
        APPEND(off, r, max,
            "<tr><td>%s</td><td>%s</td></tr>",
            tx_script_label(out_scan.scripts[i].script_type), n_s);
    }
    APPEND(off, r, max, "</table>");
    return off;
}
