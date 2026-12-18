/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer factoids VIEW - empty-block analysis section renderer.
 *
 * Kept out of explorer_factoids_chaindata.c so the oversized chain-data
 * section file owns broad activity/archaeology orchestration while this file
 * owns section 15's empty-block totals and records. Display-only; consensus
 * block validation lives below the View layer. */

#include "views/explorer_factoids_internal.h"

#define EMPTY_MAX_YEARS 128

struct empty_year_row {
    int year;
    int64_t empty;
    int64_t total;
};

struct empty_blocks_scan {
    int64_t empty_total;
    int64_t total_blocks;
    int64_t max_ntx;
    int64_t busiest_h;
    int64_t best_gap;
    int64_t best_end_h;
    bool has_max_ntx;
    bool has_best_gap;
    struct empty_year_row years[EMPTY_MAX_YEARS];
    int year_count;
    bool ok;
};

static int empty_utc_year(int64_t unix_sec)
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

static void empty_record_year(struct empty_blocks_scan *scan, int yr,
                              bool is_empty)
{
    int pos = 0;
    while (pos < scan->year_count && scan->years[pos].year < yr)
        pos++;
    if (pos < scan->year_count && scan->years[pos].year == yr) {
        scan->years[pos].total++;
        if (is_empty)
            scan->years[pos].empty++;
        return;
    }
    if (scan->year_count >= EMPTY_MAX_YEARS)
        return;
    for (int i = scan->year_count; i > pos; i--)
        scan->years[i] = scan->years[i - 1];
    scan->years[pos].year = yr;
    scan->years[pos].empty = is_empty ? 1 : 0;
    scan->years[pos].total = 1;
    scan->year_count++;
}

/* Single streaming pass over idx_blocks_height_all (ORDER BY height ASC)
 * computes totals, yearly breakdown, busiest block, and the longest run of
 * consecutive empty blocks (largest gap between adjacent num_tx > 1 blocks). */
static struct empty_blocks_scan empty_scan_blocks(sqlite3 *db)
{
    struct empty_blocks_scan scan = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT height, time, num_tx FROM blocks ORDER BY height ASC";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return scan;

    bool have_prev_nonempty = false;
    int64_t prev_nonempty_h = 0;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids empty blocks scan", NULL)) ==
           ZCL_STEP_ROW) {
        int64_t h = sqlite3_column_int64(s, 0);
        int64_t t = sqlite3_column_int64(s, 1);
        int64_t ntx = sqlite3_column_int64(s, 2);
        bool is_empty = (ntx == 1);

        scan.total_blocks++;
        if (is_empty)
            scan.empty_total++;
        if (t > 0)
            empty_record_year(&scan, empty_utc_year(t), is_empty);
        if (!scan.has_max_ntx || ntx > scan.max_ntx) {
            scan.max_ntx = ntx;
            scan.busiest_h = h;
            scan.has_max_ntx = true;
        }
        if (ntx > 1) {
            if (have_prev_nonempty) {
                int64_t gap = h - prev_nonempty_h;
                if (!scan.has_best_gap || gap > scan.best_gap) {
                    scan.best_gap = gap;
                    scan.best_end_h = h;
                    scan.has_best_gap = true;
                }
            }
            prev_nonempty_h = h;
            have_prev_nonempty = true;
        }
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        return (struct empty_blocks_scan){0};
    scan.ok = true;
    return scan;
}

size_t factoids_emit_section_15_empty_blocks(uint8_t *buf, size_t cap, size_t off,
                                             sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='empty'>15. Empty Blocks Analysis</h2>"
        "<p style='color:#888'>These blocks contain only the mining reward "
        "transaction (called coinbase), with no user transactions.</p>");

    struct empty_blocks_scan scan = empty_scan_blocks(db);

    {
        double empty_pct = scan.total_blocks > 0
            ? (double)scan.empty_total * 100.0 / (double)scan.total_blocks : 0.0;

        char em_str[32], tb_str[32], rcpt[32] = "";
        fmt_comma(em_str, sizeof(em_str), scan.empty_total);
        fmt_comma(tb_str, sizeof(tb_str), scan.total_blocks);
        compute_receipt_i64(rcpt, sizeof(rcpt), scan.empty_total,
                            scan.total_blocks, "empty_blocks");

        APPEND(off, r, max,
            "<div class='card'>"
            "<p><b>Empty blocks (coinbase only):</b> %s of %s (%.1f%%)</p>"
            "<p><b>SHA3:</b> <code>%s</code></p>"
            "</div>",
            em_str, tb_str, empty_pct, rcpt);
    }

    APPEND(off, r, max,
        "<h3>Empty Blocks Per Year</h3>"
        "<table class='txlist'>"
        "<tr><th>Year</th><th>Empty Blocks</th><th>Total Blocks</th><th>%%</th></tr>");
    for (int i = 0; i < scan.year_count; i++) {
        const struct empty_year_row *yr = &scan.years[i];
        double pct = yr->total > 0
            ? (double)yr->empty * 100.0 / (double)yr->total : 0.0;
        APPEND(off, r, max,
            "<tr><td>%d</td><td>%" PRId64 "</td>"
            "<td>%" PRId64 "</td><td>%.1f%%</td></tr>",
            yr->year, yr->empty, yr->total, pct);
    }
    APPEND(off, r, max, "</table>");

    {
        int64_t run_len = (scan.has_best_gap && scan.best_gap > 1)
            ? scan.best_gap - 1 : 0;
        int64_t run_start = run_len > 0 ? scan.best_end_h - scan.best_gap + 1 : 0;
        int64_t run_end = run_len > 0 ? scan.best_end_h - 1 : 0;

        char bn_s[32], rl_s[32], rcpt[32] = "";
        fmt_comma(bn_s, sizeof(bn_s), scan.max_ntx);
        fmt_comma(rl_s, sizeof(rl_s), run_len);
        compute_receipt_i64(rcpt, sizeof(rcpt), scan.busiest_h, run_len,
                            "empty_block_records");

        APPEND(off, r, max,
            "<div class='card'>"
            "<h3>Records</h3>"
            "<p><b>Busiest block ever:</b> %s transactions at block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></p>"
            "<p><b>Longest run of consecutive empty blocks:</b> %s "
            "(heights %" PRId64 "\xe2\x80\x93%" PRId64 ")</p>"
            "<p><b>SHA3:</b> <code>%s</code></p>"
            "</div>",
            bn_s, scan.busiest_h, scan.busiest_h,
            rl_s, run_start, run_end, rcpt);
    }
    return off;
}
