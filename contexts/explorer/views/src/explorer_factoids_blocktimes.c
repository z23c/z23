/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer factoids VIEW - block-time analysis section renderer.
 *
 * Owns section 13's display-only cadence analysis. Consensus timestamp and
 * difficulty validation live below the View layer. */

#include "views/explorer_factoids_internal.h"

struct blocktimes_era {
    int64_t sum;
    int64_t min_pos;
    int64_t max;
    int64_t cnt;
    bool has_min_pos;
    bool has_max;
};

struct blocktimes_scan {
    struct blocktimes_era pre;
    struct blocktimes_era post;
    int64_t tip;
    int64_t tip_time;
    int64_t fast10;
    int64_t slow1h;
    int64_t pairs;
    bool ok;
};

static void blocktimes_era_add(struct blocktimes_era *era, int64_t gap)
{
    era->sum += gap;
    era->cnt++;
    if (!era->has_max || gap > era->max) {
        era->max = gap;
        era->has_max = true;
    }
    if (gap > 0 && (!era->has_min_pos || gap < era->min_pos)) {
        era->min_pos = gap;
        era->has_min_pos = true;
    }
}

static void blocktimes_pair_add(struct blocktimes_scan *scan, int64_t prev_h,
                                int64_t h, int64_t gap)
{
    scan->pairs++;
    if (gap > 0 && gap < 10)
        scan->fast10++;
    if (gap > 3600)
        scan->slow1h++;
    if (h < BUTTERCUP_ACTIVATION_HEIGHT)
        blocktimes_era_add(&scan->pre, gap);
    if (prev_h >= BUTTERCUP_ACTIVATION_HEIGHT)
        blocktimes_era_add(&scan->post, gap);
}

/* Single streaming pass over idx_blocks_height (WHERE status >= 3 ORDER BY
 * height ASC) replaces three full blocks self-joins and two tip queries. */
static struct blocktimes_scan blocktimes_scan_blocks(sqlite3 *db)
{
    struct blocktimes_scan scan = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT height, time FROM blocks WHERE status >= 3 ORDER BY height ASC";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return scan;
    bool have_prev = false;
    int64_t prev_h = 0, prev_t = 0;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids blocktimes scan", NULL)) ==
           ZCL_STEP_ROW) {
        int64_t h = sqlite3_column_int64(s, 0);
        int64_t t = sqlite3_column_int64(s, 1);
        scan.tip = h;
        scan.tip_time = t;
        if (have_prev && h == prev_h + 1 && prev_t > 0 && t > 0)
            blocktimes_pair_add(&scan, prev_h, h, t - prev_t);
        prev_h = h;
        prev_t = t;
        have_prev = true;
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        return (struct blocktimes_scan){0};
    scan.ok = true;
    return scan;
}

static int64_t blocktimes_lookup_time(sqlite3 *db, int64_t height)
{
    sqlite3_stmt *s = NULL;
    int64_t t = 0;
    if (sqlite3_prepare_v2(
            db, "SELECT time FROM blocks WHERE height = ? AND status >= 3",
            -1, &s, NULL) == SQLITE_OK && s) {
        sqlite3_bind_int64(s, 1, height);
        if (ar_step_checked(s, "factoids blocktimes t10k", NULL) == ZCL_STEP_ROW)
            t = sqlite3_column_int64(s, 0);
        sqlite3_finalize(s);
    }
    return t;
}

static size_t blocktimes_emit_era_card(char *r, size_t max, size_t off,
                                       const struct blocktimes_era *era,
                                       const char *title, const char *tag)
{
    double avg = era->cnt > 0 ? (double)era->sum / (double)era->cnt : 0.0;
    int64_t mn = era->has_min_pos ? era->min_pos : 0;
    int64_t mx = era->has_max ? era->max : 0;
    char rcpt[32] = "";
    compute_receipt_i64(rcpt, sizeof(rcpt), (int64_t)avg, era->cnt, tag);
    APPEND(off, r, max,
        "<div class='card'>"
        "<h3>%s</h3>"
        "<table>"
        "<tr><td><b>Mean block time:</b></td><td>%.1fs</td></tr>"
        "<tr><td><b>Shortest gap:</b></td><td>%" PRId64 "s</td></tr>"
        "<tr><td><b>Longest gap:</b></td><td>%" PRId64 "s (%.1f min)</td></tr>"
        "<tr><td><b>Block pairs analyzed:</b></td><td>%" PRId64 "</td></tr>"
        "<tr><td><b>SHA3:</b></td><td><code>%s</code></td></tr>"
        "</table></div>",
        title, avg, mn, mx, (double)mx / 60.0, era->cnt, rcpt);
    return off;
}

/* Interval-records card: all-time and last-10k average spacing plus the
 * sub-10-second and over-1-hour gap tallies across every adjacent pair. */
static size_t blocktimes_emit_interval_records_card(char *r, size_t max, size_t off,
                                                    sqlite3 *db,
                                                    const struct blocktimes_scan *scan)
{
    double avg_all = scan->tip > 0
        ? (double)(scan->tip_time - ZCL_EXPLORER_GENESIS_TIME) / (double)scan->tip
        : 0.0;
    double avg_recent = 0.0;
    if (scan->tip > 0) {
        int64_t h10k = scan->tip > 10000 ? scan->tip - 10000 : (int64_t)0;
        int64_t t10k = blocktimes_lookup_time(db, h10k);
        int64_t span = scan->tip > 10000 ? 10000 : scan->tip;
        if (span > 0 && t10k > 0)
            avg_recent = (double)(scan->tip_time - t10k) / (double)span;
    }

    double fast_pct = scan->pairs > 0
        ? (double)scan->fast10 * 100.0 / (double)scan->pairs : 0.0;
    char f_s[32], sl_s[32], rcpt[32] = "";
    fmt_comma(f_s, sizeof(f_s), scan->fast10);
    fmt_comma(sl_s, sizeof(sl_s), scan->slow1h);
    compute_receipt_i64(rcpt, sizeof(rcpt), scan->fast10, scan->slow1h,
                        "blocktime_records");

    APPEND(off, r, max,
        "<div class='card'>"
        "<h3>Block Interval Records</h3>"
        "<table>"
        "<tr><td><b>All-time average interval:</b></td><td>%.1fs</td></tr>"
        "<tr><td><b>Recent (last 10k) average:</b></td><td>%.1fs</td></tr>"
        "<tr><td><b>Blocks within 10s of the previous:</b></td>"
        "<td>%s (%.1f%%)</td></tr>"
        "<tr><td><b>Blocks over 1 hour apart:</b></td><td>%s</td></tr>"
        "<tr><td><b>SHA3:</b></td><td><code>%s</code></td></tr>"
        "</table></div>",
        avg_all, avg_recent, f_s, fast_pct, sl_s, rcpt);
    return off;
}

size_t factoids_emit_section_13_blocktimes(uint8_t *buf, size_t cap, size_t off,
                                           sqlite3 *db, int64_t chain_height)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='blocktimes'>13. Block Time Analysis</h2>"
        "<p style='color:#888'>Before the Buttercup upgrade, blocks were "
        "expected every 150 seconds; after it, every 75 seconds. "
        "The times below come from recorded block timestamps.</p>");

    struct blocktimes_scan scan = blocktimes_scan_blocks(db);
    if (scan.ok) {
        off = blocktimes_emit_era_card(
            r, max, off, &scan.pre,
            "Pre-Buttercup (blocks 0\xe2\x80\x93" "706,999, target 150s)",
            "blocktime_pre_bc");
        if (chain_height > BUTTERCUP_ACTIVATION_HEIGHT) {
            off = blocktimes_emit_era_card(
                r, max, off, &scan.post,
                "Post-Buttercup (blocks 707,000+, target 75s)",
                "blocktime_post_bc");
        }
    }
    off = blocktimes_emit_interval_records_card(r, max, off, db, &scan);
    return off;
}
