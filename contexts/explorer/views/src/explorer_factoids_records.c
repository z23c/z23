/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer factoids VIEW - all-time records section renderer.
 *
 * Owns section 5's display-only records table. It reads already-indexed
 * explorer projections and emits HTML receipts; consensus validation remains
 * below the View layer. */

#include "views/explorer_factoids_internal.h"
#include "base/utc_tm.h"

struct factoids_block_records {
    bool has_most_tx;
    int64_t most_tx_h, most_tx, most_tx_t;
    bool has_best_bits;
    int64_t best_bits_h, best_bits, best_bits_t;
    bool has_longest_gap;
    int64_t longest_gap_h, longest_gap_t, longest_gap;
    bool has_shortest_gap;
    int64_t shortest_gap_h, shortest_gap_t, shortest_gap;
    bool has_max_shield;
    int64_t max_shield_h, max_shield, max_shield_t;
    bool has_min_unshield;
    int64_t min_unshield_h, min_unshield, min_unshield_t;
};

static void factoids_records_update_extrema(struct factoids_block_records *rec,
                                            int64_t h, int64_t t,
                                            int64_t num_tx, int64_t bits,
                                            int64_t sv)
{
    if (!rec->has_most_tx || num_tx > rec->most_tx) {
        rec->has_most_tx = true;
        rec->most_tx_h = h;
        rec->most_tx = num_tx;
        rec->most_tx_t = t;
    }
    if (bits > 0 && (!rec->has_best_bits || bits < rec->best_bits)) {
        rec->has_best_bits = true;
        rec->best_bits_h = h;
        rec->best_bits = bits;
        rec->best_bits_t = t;
    }
    if (sv > 0 && (!rec->has_max_shield || sv > rec->max_shield)) {
        rec->has_max_shield = true;
        rec->max_shield_h = h;
        rec->max_shield = sv;
        rec->max_shield_t = t;
    }
    if (sv < 0 && (!rec->has_min_unshield || sv < rec->min_unshield)) {
        rec->has_min_unshield = true;
        rec->min_unshield_h = h;
        rec->min_unshield = sv;
        rec->min_unshield_t = t;
    }
}

static void factoids_records_update_gaps(struct factoids_block_records *rec,
                                         int64_t prev_h, int64_t prev_t,
                                         int64_t t)
{
    int64_t gap = t - prev_t;
    if (!rec->has_longest_gap || gap > rec->longest_gap) {
        rec->has_longest_gap = true;
        rec->longest_gap_h = prev_h;
        rec->longest_gap_t = prev_t;
        rec->longest_gap = gap;
    }
    if (gap > 0 && (!rec->has_shortest_gap || gap < rec->shortest_gap)) {
        rec->has_shortest_gap = true;
        rec->shortest_gap_h = prev_h;
        rec->shortest_gap_t = prev_t;
        rec->shortest_gap = gap;
    }
}

/* One ordered scan of idx_blocks_height replaces two 3.3M-row blocks
 * self-joins and four full blocks extrema scans. */
static struct factoids_block_records factoids_records_scan_blocks(sqlite3 *db)
{
    struct factoids_block_records rec = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT height, time, num_tx, bits, sapling_value "
        "FROM blocks WHERE status >= 3 ORDER BY height ASC";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return rec;
    bool have_prev = false;
    int64_t prev_h = 0, prev_t = 0;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids records blocks scan", NULL)) ==
           ZCL_STEP_ROW) {
        int64_t h = sqlite3_column_int64(s, 0);
        int64_t t = sqlite3_column_int64(s, 1);
        factoids_records_update_extrema(&rec, h, t,
                                        sqlite3_column_int64(s, 2),
                                        sqlite3_column_int64(s, 3),
                                        sqlite3_column_int64(s, 4));
        if (have_prev && h == prev_h + 1 && prev_t > 0 && t > 0)
            factoids_records_update_gaps(&rec, prev_h, prev_t, t);
        prev_h = h;
        prev_t = t;
        have_prev = true;
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        return (struct factoids_block_records){0};
    return rec;
}

    #define RECORD_ROW(label, val_fmt, val_args, height_val, time_val) do { \
        char _ts[64], _rcpt[32] = ""; \
        fmt_time(_ts, sizeof(_ts), time_val); \
        compute_receipt(_rcpt, sizeof(_rcpt), height_val, "", label); \
        APPEND(off, r, max, \
            "<tr><td>" label "</td><td>" val_fmt "</td>" \
            "<td><a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></td>" \
            "<td>%s</td><td><code>%s</code></td></tr>", \
            val_args, (int64_t)(height_val), (int64_t)(height_val), _ts, _rcpt); \
    } while(0)

/* Largest unspent transparent output: scans the live UTXO set, so it is
 * the largest coin still spendable today. */
static size_t factoids_record_unspent_largest_or_oldest(char *r, size_t max,
                                                         size_t off, sqlite3 *db,
                                                         bool oldest)
{
    struct sql_row_i64_3 row;
    const char *sql = oldest
        ? "SELECT u.height, u.value, b.time FROM utxos u "
          "JOIN blocks b ON u.height = b.height "
          "ORDER BY u.height ASC LIMIT 1"
        : "SELECT u.value, u.height, b.time FROM utxos u "
          "JOIN blocks b ON u.height = b.height "
          "ORDER BY u.value DESC LIMIT 1";
    if (sql_query_row_i64_3(db, sql, &row)) {
        int64_t value = oldest ? row.v1 : row.v0;
        int64_t height = oldest ? row.v0 : row.v1;
        char vstr[64];
        fmt_zcl(vstr, sizeof(vstr), value);
        if (oldest) {
            RECORD_ROW("Oldest coin still unspent",
                "%s ZCL", vstr, height, row.v2);
        } else {
            RECORD_ROW("Largest unspent transparent output",
                "%s ZCL", vstr, height, row.v2);
        }
    }
    return off;
}

/* Largest transparent output ever created (includes coins since spent).
 * Pinning the exact tx by value times out, so no block link. */
static size_t factoids_record_largest_output_ever(char *r, size_t max,
                                                  size_t off, sqlite3 *db)
{
    int64_t max_ever = fq_i64(db, "SELECT MAX(value) FROM tx_outputs");
    if (max_ever > 0) {
        char vstr[64], rcpt[32] = "";
        fmt_zcl(vstr, sizeof(vstr), max_ever);
        compute_receipt_i64(rcpt, sizeof(rcpt), max_ever, 0,
                            "Largest transparent output ever");
        APPEND(off, r, max,
            "<tr><td>Largest transparent output ever</td><td>%s ZCL</td>"
            "<td style='color:#666'>spent</td>"
            "<td style='color:#666'>\xe2\x80\x94</td>"
            "<td><code>%s</code></td></tr>",
            vstr, rcpt);
    }
    return off;
}

static size_t factoids_record_most_tx_in_block(
    char *r, size_t max, size_t off, const struct factoids_block_records *rec)
{
    if (rec->has_most_tx) {
        RECORD_ROW("Most transactions in a block",
            "%" PRId64 " transactions", rec->most_tx,
            rec->most_tx_h, rec->most_tx_t);
    }
    return off;
}

static size_t factoids_record_most_sapling_or_joinsplit_in_block(char *r, size_t max,
                                                                 size_t off, sqlite3 *db,
                                                                 bool sapling)
{
    struct sql_row_i64_2 row;
    const char *sql = sapling
        ? "SELECT block_height, count(*) as cnt FROM sapling_outputs "
          "GROUP BY block_height ORDER BY cnt DESC LIMIT 1"
        : "SELECT block_height, count(*) as cnt FROM joinsplits "
          "GROUP BY block_height ORDER BY cnt DESC LIMIT 1";
    if (sql_query_row_i64_2(db, sql, &row)) {
        int64_t t = get_block_time(db, row.v0);
        if (sapling) {
            RECORD_ROW("Most Sapling outputs in a block",
                "%" PRId64, row.v1, row.v0, t);
        } else {
            RECORD_ROW("Most JoinSplits in a block",
                "%" PRId64, row.v1, row.v0, t);
        }
    }
    return off;
}

static size_t factoids_record_highest_difficulty(
    char *r, size_t max, size_t off, const struct factoids_block_records *rec)
{
    if (rec->has_best_bits) {
        double diff = explorer_difficulty_from_bits((uint32_t)rec->best_bits);
        char dstr[64];
        snprintf(dstr, sizeof(dstr), "%.2f", diff);
        RECORD_ROW("Highest difficulty",
            "%s", dstr, rec->best_bits_h, rec->best_bits_t);
    }
    return off;
}

static size_t factoids_record_longest_block_gap(
    char *r, size_t max, size_t off, const struct factoids_block_records *rec)
{
    if (rec->has_longest_gap) {
        char gstr[64];
        snprintf(gstr, sizeof(gstr), "%" PRId64 "m %" PRId64 "s",
                 rec->longest_gap / 60, rec->longest_gap % 60);
        RECORD_ROW("Longest block gap",
            "%s", gstr, rec->longest_gap_h, rec->longest_gap_t);
    }
    return off;
}

static size_t factoids_record_shortest_block_gap(
    char *r, size_t max, size_t off, const struct factoids_block_records *rec)
{
    if (rec->has_shortest_gap) {
        char gstr[64];
        snprintf(gstr, sizeof(gstr), "%" PRId64 "s", rec->shortest_gap);
        RECORD_ROW("Shortest block gap",
            "%s", gstr, rec->shortest_gap_h, rec->shortest_gap_t);
    }
    return off;
}

/* blocks.sapling_value uses zclassicd's valueDelta convention:
 * positive = t->z shielding (pool grew), negative = z->t unshielding
 * (pool shrank). */
static size_t factoids_record_largest_shielding_block(
    char *r, size_t max, size_t off, const struct factoids_block_records *rec)
{
    if (rec->has_max_shield) {
        char vstr[64];
        fmt_zcl(vstr, sizeof(vstr), rec->max_shield);
        RECORD_ROW("Largest single-block shielding (t\xe2\x86\x92z)",
            "%s ZCL", vstr, rec->max_shield_h, rec->max_shield_t);
    }
    return off;
}

static size_t factoids_record_largest_unshielding_block(
    char *r, size_t max, size_t off, const struct factoids_block_records *rec)
{
    if (rec->has_min_unshield) {
        char vstr[64];
        fmt_zcl(vstr, sizeof(vstr), -rec->min_unshield);
        RECORD_ROW("Largest single-block unshielding (z\xe2\x86\x92t)",
            "%s ZCL", vstr, rec->min_unshield_h, rec->min_unshield_t);
    }
    return off;
}

static size_t factoids_record_most_blocks_in_utc_day(char *r, size_t max,
                                                     size_t off, sqlite3 *db)
{
    struct sql_row_i64_2 row;
    const char *sql = "SELECT time/86400 AS d, COUNT(*) AS n FROM blocks "
                      "WHERE time>0 GROUP BY d ORDER BY n DESC LIMIT 1";
    if (sql_query_row_i64_2(db, sql, &row) && row.v1 > 0) {
        time_t day_ts = (time_t)(row.v0 * 86400);
        struct tm tmv;
        char day[16] = "?";
        if (zcl_utc_tm(day_ts, &tmv))
            strftime(day, sizeof(day), "%Y-%m-%d", &tmv);
        char nstr[32], rcpt[32] = "";
        fmt_comma(nstr, sizeof(nstr), row.v1);
        compute_receipt_i64(rcpt, sizeof(rcpt), row.v1, row.v0, "blocks_per_day");
        APPEND(off, r, max,
            "<tr><td>Most blocks mined in one UTC day</td><td>%s blocks</td>"
            "<td style='color:#666'>\xe2\x80\x94</td><td>%s UTC</td>"
            "<td><code>%s</code></td></tr>",
            nstr, day, rcpt);
    }
    return off;
}

static size_t factoids_record_hodl_dormant_supply(char *r, size_t max,
                                                  size_t off, sqlite3 *db)
{
    double latest = -1.0, peak = -1.0;
    int64_t sample_h = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT h.height, h.older_1y_pct, m.peak "
        "FROM (SELECT MAX(older_1y_pct) AS peak FROM hodl_history) m "
        "JOIN (SELECT height, older_1y_pct FROM hodl_history "
        "ORDER BY height DESC LIMIT 1) h";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && s) {
        if (ar_step_checked(s, "factoids hodl dormant", NULL) == ZCL_STEP_ROW) {
            sample_h = sqlite3_column_int64(s, 0);
            if (sqlite3_column_type(s, 1) != SQLITE_NULL)
                latest = sqlite3_column_double(s, 1);
            if (sqlite3_column_type(s, 2) != SQLITE_NULL)
                peak = sqlite3_column_double(s, 2);
        }
        sqlite3_finalize(s);
    }
    if (latest >= 0.0 && sample_h > 0) {
        char rcpt[32] = "";
        compute_receipt_i64(rcpt, sizeof(rcpt), sample_h,
                            (int64_t)(latest * 1000.0), "hodl_dormant_1y");
        APPEND(off, r, max,
            "<tr><td>Supply dormant &gt; 1 year (HODL wave)</td>"
            "<td>%.2f%% now \xc2\xb7 peak %.2f%%</td>"
            "<td><a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></td>"
            "<td style='color:#666'>latest recorded measurement</td>"
            "<td><code>%s</code></td></tr>",
            latest, peak, sample_h, sample_h, rcpt);
    }
    return off;
}

static size_t factoids_record_pre_buttercup_coins(char *r, size_t max,
                                                  size_t off, sqlite3 *db)
{
    int64_t pre_bc = 0, total_utxo = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT COALESCE(SUM(CASE WHEN height < 707000 THEN 1 ELSE 0 END), 0), "
        "COUNT(*) FROM utxos";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && s) {
        if (ar_step_checked(s, "factoids pre-buttercup utxos", NULL) ==
            ZCL_STEP_ROW) {
            pre_bc = sqlite3_column_int64(s, 0);
            total_utxo = sqlite3_column_int64(s, 1);
        }
        sqlite3_finalize(s);
    }
    if (total_utxo > 0 && pre_bc > 0) {
        char pstr[32], tstr[32], valbuf[96];
        double pct = 100.0 * (double)pre_bc / (double)total_utxo;
        fmt_comma(pstr, sizeof(pstr), pre_bc);
        fmt_comma(tstr, sizeof(tstr), total_utxo);
        snprintf(valbuf, sizeof(valbuf), "%s of %s UTXOs (%.1f%%)",
                 pstr, tstr, pct);
        int64_t bc_time = get_block_time(db, BUTTERCUP_ACTIVATION_HEIGHT);
        RECORD_ROW("Coins predating Buttercup (still unspent)",
            "%s", valbuf, (int64_t)BUTTERCUP_ACTIVATION_HEIGHT, bc_time);
    }
    return off;
}

size_t factoids_emit_section_5_records(uint8_t *buf, size_t cap, size_t off,
                                       sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;
    struct factoids_block_records rec = factoids_records_scan_blocks(db);

    APPEND(off, r, max, "<h2 id='records'>5. All-Time Records</h2>"
        "<table class='txlist'>"
        "<tr><th>Record</th><th>Value</th><th>Block</th><th>Time</th><th>SHA3</th></tr>");

    off = factoids_record_unspent_largest_or_oldest(r, max, off, db, false);
    off = factoids_record_largest_output_ever(r, max, off, db);
    off = factoids_record_most_tx_in_block(r, max, off, &rec);
    off = factoids_record_most_sapling_or_joinsplit_in_block(r, max, off, db, false);
    off = factoids_record_most_sapling_or_joinsplit_in_block(r, max, off, db, true);
    off = factoids_record_highest_difficulty(r, max, off, &rec);
    off = factoids_record_longest_block_gap(r, max, off, &rec);
    off = factoids_record_shortest_block_gap(r, max, off, &rec);
    off = factoids_record_largest_shielding_block(r, max, off, &rec);
    off = factoids_record_largest_unshielding_block(r, max, off, &rec);
    off = factoids_record_most_blocks_in_utc_day(r, max, off, db);
    off = factoids_record_unspent_largest_or_oldest(r, max, off, db, true);
    off = factoids_record_hodl_dormant_supply(r, max, off, db);
    off = factoids_record_pre_buttercup_coins(r, max, off, db);

    #undef RECORD_ROW
    APPEND(off, r, max, "</table>");
    return off;
}
