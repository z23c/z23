/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer stats VIEW: phase-1 data gathering.
 *
 * Part of the deep-stats page split: this TU owns the consolidated single-pass
 * phase-1 scans that fill struct stats_ctx and struct stats_chart_data
 * (blocks + 40-bucket charts + yearly totals + shielded extremes in one
 * height-ordered pass, utxos + age bands + immature coinbase in one grouped
 * pass, addresses in two queries, and fused deep-chain aggregates).
 * The public entry point (explorer_stats_build) lives in explorer_stats_view.c;
 * the section emitters live in explorer_stats_sections.c. */

#include "views/explorer_stats_internal.h"

void stats_query_i64_tuple(sqlite3 *db, const char *sql,
                           int64_t *out, int ncols)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s) {
        if (s)
            sqlite3_finalize(s);
        return;
    }
    if (ar_step_checked(s, "explorer stats tuple", NULL) == ZCL_STEP_ROW) {
        for (int i = 0; i < ncols; i++)
            out[i] = sqlite3_column_int64(s, i);
    }
    sqlite3_finalize(s);
}

static void stats_query_i64_tuple_i64(sqlite3 *db, const char *sql,
                                      int64_t bind1, int64_t *out, int ncols)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s) {
        if (s)
            sqlite3_finalize(s);
        return;
    }
    sqlite3_bind_int64(s, 1, bind1);
    if (ar_step_checked(s, "explorer stats bound tuple", NULL) == ZCL_STEP_ROW) {
        for (int i = 0; i < ncols; i++)
            out[i] = sqlite3_column_int64(s, i);
    }
    sqlite3_finalize(s);
}

/* Exact UTC Gregorian year for unix_sec >= 0 (matches SQLite strftime '%Y'). */
static int stats_utc_year(int64_t unix_sec)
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

static uint64_t stats_abs_u64(int64_t v)
{
    return v < 0 ? (uint64_t)(-(v + 1)) + 1u : (uint64_t)v;
}

static struct stats_year_row *stats_year_slot(struct stats_ctx *c,
                                              int *last_idx, int year)
{
    if (*last_idx >= 0 && *last_idx < c->year_count &&
        c->years[*last_idx].year == year)
        return &c->years[*last_idx];
    int pos = 0;
    while (pos < c->year_count && c->years[pos].year < year)
        pos++;
    if (pos < c->year_count && c->years[pos].year == year) {
        *last_idx = pos;
        return &c->years[pos];
    }
    if (c->year_count >= STATS_MAX_YEARS)
        return NULL;
    for (int i = c->year_count; i > pos; i--)
        c->years[i] = c->years[i - 1];
    memset(&c->years[pos], 0, sizeof(c->years[pos]));
    c->years[pos].year = year;
    c->year_count++;
    *last_idx = pos;
    return &c->years[pos];
}

static void stats_insert_top_shielded(struct shielded_stats *ss,
                                      int64_t h, int64_t t, int64_t v)
{
    uint64_t mag = stats_abs_u64(v);
    int n = ss->top_count;
    if (n == STATS_TOP_SHIELDED && mag <= stats_abs_u64(ss->top[n - 1].value))
        return;
    int pos = n;
    while (pos > 0 && mag > stats_abs_u64(ss->top[pos - 1].value))
        pos--;
    if (pos >= STATS_TOP_SHIELDED)
        return;
    int limit = n < STATS_TOP_SHIELDED ? n : STATS_TOP_SHIELDED - 1;
    for (int i = limit; i > pos; i--)
        ss->top[i] = ss->top[i - 1];
    ss->top[pos].height = h;
    ss->top[pos].time = t;
    ss->top[pos].value = v;
    if (n < STATS_TOP_SHIELDED)
        ss->top_count = n + 1;
}

struct shielded_scan_flags {
    bool have;
    bool have_pos;
    bool have_neg;
};

static void stats_accum_shielded(struct shielded_stats *ss,
                                 struct shielded_scan_flags *fl,
                                 int64_t h, int64_t t, int64_t v)
{
    if (v == 0)
        return;
    ss->block_count++;
    if (v > 0)
        ss->sum_pos += v;
    else
        ss->sum_neg += v;
    if (!fl->have) {
        ss->first_height = h;
        ss->first_time = t;
        ss->last_time = t;
        fl->have = true;
    }
    ss->last_height = h;
    if (t < ss->first_time)
        ss->first_time = t;
    if (t > ss->last_time)
        ss->last_time = t;
    if (v > 0 && (!fl->have_pos || v > ss->peak_pos_value)) {
        ss->peak_pos_value = v;
        ss->peak_pos_height = h;
        fl->have_pos = true;
    }
    if (v < 0 && (!fl->have_neg || v < ss->peak_neg_value)) {
        ss->peak_neg_value = v;
        ss->peak_neg_height = h;
        fl->have_neg = true;
    }
    stats_insert_top_shielded(ss, h, t, v);
}

struct stats_chart_accum {
    int     base[5];
    int     step[5];
    int     tip;
    bool    has[5][40];
    int64_t max_bits[5][40];
    int64_t sprout[5][40];
    int64_t sapling[5][40];
    int64_t txs[5][40];
};

static void stats_chart_init(struct stats_chart_accum *acc,
                             int tip, double diff,
                             struct stats_chart_data *out)
{
    static const int k_ranges[5] = { 576, 4032, 17280, 210240, 0 };
    memset(acc, 0, sizeof(*acc));
    acc->tip = tip;
    for (int ri = 0; ri < 5; ri++) {
        int total = ri == 4 ? tip : k_ranges[ri];
        if (total > tip)
            total = tip;
        int step = total / 40;
        if (step < 1)
            step = 1;
        int base = tip - total;
        if (base < 0)
            base = 0;
        acc->base[ri] = base;
        acc->step[ri] = step;
        for (int i = 0; i < 40; i++) {
            int bh = base + (i + 1) * step;
            out->diff_data[ri][i] = diff;
            out->hr_data[ri][i] = explorer_solrate_from_diff(diff, bh);
            out->sprout_c[ri][i] = 0;
            out->sapling_c[ri][i] = 0;
            out->txcount[ri][i] = 0;
            int lh = bh > tip ? tip : bh;
            snprintf(out->labels[ri][i], sizeof(out->labels[ri][i]), "%d", lh);
        }
    }
}

static void stats_chart_accum_row(struct stats_chart_accum *acc,
                                  int64_t h, int64_t bits, int64_t ntx,
                                  int64_t sv, int64_t sapv)
{
    for (int ri = 0; ri < 5; ri++) {
        if (h <= acc->base[ri] || h > acc->tip)
            continue;
        int64_t b = (h - acc->base[ri]) / acc->step[ri];
        if (b < 0 || b >= 40)
            continue;
        if (!acc->has[ri][b] || bits > acc->max_bits[ri][b])
            acc->max_bits[ri][b] = bits;
        acc->has[ri][b] = true;
        acc->sprout[ri][b] += sv;
        acc->sapling[ri][b] += sapv;
        acc->txs[ri][b] += ntx;
    }
}

static void stats_chart_finalize(const struct stats_chart_accum *acc,
                                 struct stats_chart_data *out)
{
    for (int ri = 0; ri < 5; ri++) {
        for (int b = 0; b < 40; b++) {
            if (!acc->has[ri][b])
                continue;
            uint32_t bits = (uint32_t)(int)acc->max_bits[ri][b];
            if (bits > 0) {
                int bh = acc->base[ri] + (b + 1) * acc->step[ri];
                out->diff_data[ri][b] = explorer_difficulty_from_bits(bits);
                out->hr_data[ri][b] =
                    explorer_solrate_from_diff(out->diff_data[ri][b], bh);
            }
            out->sprout_c[ri][b] = (double)acc->sprout[ri][b] / 1e8;
            out->sapling_c[ri][b] = -(double)acc->sapling[ri][b] / 1e8;
            out->txcount[ri][b] = (double)acc->txs[ri][b];
        }
    }
}

struct blocks_scan_state {
    bool    have_block;
    bool    have_min_bits;
    bool    have_max_bits;
    bool    have_prev_s3;
    bool    have_gap;
    int64_t prev_s3_h;
    int64_t prev_s3_t;
    int     last_year_idx;
    struct shielded_scan_flags sp_fl;
    struct shielded_scan_flags sap_fl;
    int64_t recent_times[1000];
    int64_t recent_count;
};

static void stats_blocks_accum_gaps(struct stats_ctx *c,
                                    struct blocks_scan_state *st,
                                    int64_t h, int64_t t, int64_t status)
{
    if (status < 3)
        return;
    if (st->have_prev_s3 && h == st->prev_s3_h + 1 &&
        st->prev_s3_t > 0 && t > st->prev_s3_t) {
        int64_t gap = t - st->prev_s3_t;
        if (!st->have_gap || gap < c->fastest_block_gap) {
            c->fastest_block_h = h;
            c->fastest_block_gap = gap;
        }
        if (!st->have_gap || gap > c->slowest_block_gap) {
            c->slowest_block_h = h;
            c->slowest_block_gap = gap;
        }
        st->have_gap = true;
    }
    st->prev_s3_h = h;
    st->prev_s3_t = t;
    st->have_prev_s3 = true;
}

static void stats_blocks_accum_core(struct stats_ctx *c,
                                    struct blocks_scan_state *st,
                                    int64_t h, int64_t t, int64_t status,
                                    int64_t ntx, int64_t bits_i64)
{
    c->total_blocks++;
    c->total_block_txs += ntx;
    if (ntx <= 1)
        c->empty_blocks++;
    if (!st->have_block || ntx > c->max_tx_count) {
        c->max_tx_count = ntx;
        c->max_tx_block = h;
        st->have_block = true;
    }
    if (bits_i64 > 0) {
        uint32_t b = (uint32_t)bits_i64;
        if (!st->have_min_bits || b > c->min_bits) {
            c->min_bits = b;
            c->min_bits_height = h;
            st->have_min_bits = true;
        }
        if (h > 0 && (!st->have_max_bits || b < c->max_bits)) {
            c->max_bits = b;
            c->max_bits_height = h;
            st->have_max_bits = true;
        }
    }
    stats_blocks_accum_gaps(c, st, h, t, status);
}

static void stats_blocks_accum_year(struct stats_ctx *c, int *last_idx,
                                    int64_t t, int64_t ntx,
                                    int64_t sv, int64_t sapv)
{
    if (t <= 0)
        return;
    struct stats_year_row *yr = stats_year_slot(c, last_idx, stats_utc_year(t));
    if (!yr)
        return;
    yr->blocks++;
    yr->txs += ntx;
    if (sv != 0) {
        yr->sprout_cnt++;
        if (sv > 0)
            yr->sprout_pos += sv;
        else
            yr->sprout_neg += sv;
    }
    if (sapv != 0) {
        yr->sapling_cnt++;
        if (sapv > 0)
            yr->sapling_pos += sapv;
        else
            yr->sapling_neg += sapv;
    }
}

static void stats_blocks_finish_recent(struct stats_ctx *c,
                                       const struct blocks_scan_state *st)
{
    int64_t n = st->recent_count < 1000 ? st->recent_count : 1000;
    if (n <= 1)
        return;
    int64_t tmin = st->recent_times[0];
    int64_t tmax = st->recent_times[0];
    for (int64_t i = 1; i < n; i++) {
        if (st->recent_times[i] < tmin)
            tmin = st->recent_times[i];
        if (st->recent_times[i] > tmax)
            tmax = st->recent_times[i];
    }
    if (tmax > tmin)
        c->recent_avg_interval = (double)(tmax - tmin) / (double)(n - 1);
}

/* Single streaming height-ordered pass over blocks replacing 20 full/range
 * scans (block aggregates, difficulty extremes, status>=3 time gaps, Sprout
 * and Sapling pool stats + yearly + top-20, tx volume by year, 24h tx count,
 * 1000-block interval, and all 5x40 chart ranges). */
void gather_stats_blocks_pass(sqlite3 *db, int tip, double diff,
                              int64_t tip_time, struct stats_ctx *c,
                              struct stats_chart_data *chart)
{
    struct stats_chart_accum acc;
    stats_chart_init(&acc, tip, diff, chart);

    struct blocks_scan_state st;
    memset(&st, 0, sizeof(st));
    st.last_year_idx = -1;

    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT height, time, status, num_tx, bits, sprout_value, sapling_value "
        "FROM blocks ORDER BY height ASC";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s) {
        if (s)
            sqlite3_finalize(s);
        return;
    }
    int64_t day_cutoff = tip_time - 86400;
    while (ar_step_checked(s, "explorer stats blocks pass", NULL) == ZCL_STEP_ROW) {
        int64_t h = sqlite3_column_int64(s, 0);
        int64_t t = sqlite3_column_int64(s, 1);
        int64_t status = sqlite3_column_int64(s, 2);
        int64_t ntx = sqlite3_column_int64(s, 3);
        int64_t bits_i64 = sqlite3_column_int64(s, 4);
        int64_t sv = sqlite3_column_int64(s, 5);
        int64_t sapv = sqlite3_column_int64(s, 6);

        stats_blocks_accum_core(c, &st, h, t, status, ntx, bits_i64);
        st.recent_times[st.recent_count % 1000] = t;
        st.recent_count++;
        if (t > day_cutoff)
            c->tx_per_day += ntx;
        stats_blocks_accum_year(c, &st.last_year_idx, t, ntx, sv, sapv);
        stats_accum_shielded(&c->sprout, &st.sp_fl, h, t, sv);
        stats_accum_shielded(&c->sapling, &st.sap_fl, h, t, sapv);
        stats_chart_accum_row(&acc, h, bits_i64, ntx, sv, sapv);
    }
    sqlite3_finalize(s);

    stats_blocks_finish_recent(c, &st);
    stats_chart_finalize(&acc, chart);
    c->min_diff = explorer_difficulty_from_bits(c->min_bits);
    c->max_diff = explorer_difficulty_from_bits(c->max_bits);
    c->avg_tx_per_block = c->total_blocks > 0
        ? (double)c->total_block_txs / (double)c->total_blocks : 0.0;
    c->blocks_scanned = true;
}

/* Single grouped pass over utxos (aggregates + immature coinbase + 100K age
 * bands), followed by median lookup using the already-known count. */
void gather_stats_utxos_pass(sqlite3 *db, int tip, struct stats_ctx *c)
{
    int64_t mat = (int64_t)tip - 100;
    if (mat < 0)
        mat = 0;

    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT (height / 100000) * 100000 AS band, "
        "COUNT(*), COALESCE(SUM(value),0), MAX(value), MIN(height), "
        "COALESCE(SUM(CASE WHEN value < 100000 THEN 1 ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN value >= 100000 AND value < 100000000 THEN 1 ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN value >= 100000000 AND value < 1000000000 THEN 1 ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN value >= 1000000000 AND value < 10000000000 THEN 1 ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN value >= 10000000000 THEN 1 ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN is_coinbase=1 THEN 1 ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN is_coinbase=1 THEN value ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN is_coinbase=1 AND height > ?1 THEN 1 ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN is_coinbase=1 AND height > ?1 THEN value ELSE 0 END),0) "
        "FROM utxos GROUP BY band ORDER BY band";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s) {
        if (s)
            sqlite3_finalize(s);
        return;
    }
    sqlite3_bind_int64(s, 1, mat);
    bool have_row = false;
    while (ar_step_checked(s, "explorer stats utxos pass", NULL) == ZCL_STEP_ROW) {
        int64_t band = sqlite3_column_int64(s, 0);
        int64_t cnt = sqlite3_column_int64(s, 1);
        int64_t val = sqlite3_column_int64(s, 2);
        int64_t bmax = sqlite3_column_int64(s, 3);
        int64_t bmin = sqlite3_column_int64(s, 4);
        c->utxo_count_val += cnt;
        c->total_supply += val;
        if (!have_row || bmax > c->utxo_max_value)
            c->utxo_max_value = bmax;
        if (!have_row || bmin < c->utxo_min_height)
            c->utxo_min_height = bmin;
        have_row = true;
        c->utxo_dust += sqlite3_column_int64(s, 5);
        c->utxo_small += sqlite3_column_int64(s, 6);
        c->utxo_medium += sqlite3_column_int64(s, 7);
        c->utxo_large += sqlite3_column_int64(s, 8);
        c->utxo_whale += sqlite3_column_int64(s, 9);
        c->utxo_coinbase_count += sqlite3_column_int64(s, 10);
        c->utxo_coinbase_value += sqlite3_column_int64(s, 11);
        c->immature_cb_count += sqlite3_column_int64(s, 12);
        c->immature_cb_value += sqlite3_column_int64(s, 13);
        if (cnt > 0 && c->utxo_band_count < STATS_MAX_UTXO_BANDS) {
            struct stats_utxo_band *dst = &c->utxo_bands[c->utxo_band_count++];
            dst->band = band;
            dst->count = cnt;
            dst->value = val;
        }
    }
    sqlite3_finalize(s);

    c->utxo_avg = c->utxo_count_val > 0
        ? (double)c->total_supply / (double)c->utxo_count_val : 0.0;
    if (c->utxo_count_val > 0) {
        int64_t med = 0;
        stats_query_i64_tuple_i64(db,
            "SELECT value FROM utxos ORDER BY value LIMIT 1 OFFSET ?1",
            c->utxo_count_val / 2, &med, 1);
        c->median_utxo_value = med;
    }
}

/* Two queries over addresses replacing five: one aggregate count scan and one
 * top-100 scan that simultaneously captures top-10, top-100, and top-20 rows. */
void gather_stats_addresses_pass(sqlite3 *db, struct stats_ctx *c)
{
    int64_t addr_cnt[2] = { 0, 0 };
    stats_query_i64_tuple(db,
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN balance > 0 THEN 1 ELSE 0 END),0) "
        "FROM addresses",
        addr_cnt, 2);
    c->total_addresses = addr_cnt[0];
    c->addr_nonzero = addr_cnt[1];

    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT address_hash, balance, utxo_count, script_type "
            "FROM addresses ORDER BY balance DESC LIMIT 100",
            -1, &s, NULL) != SQLITE_OK || !s) {
        if (s)
            sqlite3_finalize(s);
        return;
    }
    int rank = 0;
    while (ar_step_checked(s, "explorer stats top addresses", NULL) == ZCL_STEP_ROW) {
        int64_t bal = sqlite3_column_int64(s, 1);
        if (rank < 10)
            c->top10_balance += bal;
        c->top100_balance += bal;
        if (rank < STATS_TOP_ADDRS) {
            struct stats_top_addr *dst = &c->top_addrs[rank];
            const void *ah = sqlite3_column_blob(s, 0);
            int ah_len = sqlite3_column_bytes(s, 0);
            if (ah && ah_len == 20) {
                memcpy(dst->hash, ah, 20);
                dst->hash_len = 20;
            } else {
                dst->hash_len = 0;
            }
            dst->balance = bal;
            dst->utxo_count = sqlite3_column_int64(s, 2);
            dst->script_type = sqlite3_column_int(s, 3);
            c->top_addr_count = rank + 1;
        }
        rank++;
    }
    sqlite3_finalize(s);
}

static void gather_tx_io_stats(sqlite3 *db, int64_t recent_thresh,
                               struct stats_ctx *c)
{
    int64_t out_agg[6] = { 0 };
    stats_query_i64_tuple_i64(db,
        "SELECT COUNT(*),"
        "COALESCE(SUM(CASE WHEN script_type=0 THEN 1 ELSE 0 END),0),"
        "COALESCE(SUM(CASE WHEN script_type=1 THEN 1 ELSE 0 END),0),"
        "COALESCE(MAX(value),0),"
        "COALESCE(SUM(value),0),"
        "COALESCE(SUM(CASE WHEN block_height > ?1 THEN 1 ELSE 0 END),0) "
        "FROM tx_outputs",
        recent_thresh >= 0 ? recent_thresh : 0, out_agg, 6);
    c->total_outputs = out_agg[0];
    c->p2pkh_outputs = out_agg[1];
    c->p2sh_outputs = out_agg[2];
    c->max_output_value = out_agg[3];
    c->total_value_moved = out_agg[4];

    int64_t in_agg[2] = { 0, 0 };
    stats_query_i64_tuple_i64(db,
        "SELECT COUNT(*),"
        "COALESCE(SUM(CASE WHEN block_height > ?1 THEN 1 ELSE 0 END),0) "
        "FROM tx_inputs",
        recent_thresh >= 0 ? recent_thresh : 0, in_agg, 2);
    c->total_inputs = in_agg[0];
    if (recent_thresh >= 0)
        c->net_daily_utxo = out_agg[5] - in_agg[1];
}

static void gather_block_time_gaps(sqlite3 *db, struct stats_ctx *c)
{
    c->fastest_block_h = 0; c->fastest_block_gap = 0;
    c->slowest_block_h = 0; c->slowest_block_gap = 0;
    sqlite3_stmt *s = NULL;
    /* Single streaming pass in height order replaces two 3.2M-row self-joins
     * and external sorts while preserving the status >= 3 fork invariant. */
    if (sqlite3_prepare_v2(db,
            "SELECT height, time FROM blocks "
            "WHERE status >= 3 ORDER BY height ASC",
            -1, &s, NULL) != SQLITE_OK || !s) {
        if (s)
            sqlite3_finalize(s);
        return;
    }
    bool have_prev = false, have_gap = false;
    int64_t prev_h = 0, prev_t = 0;
    while (ar_step_checked(s, "explorer block time gaps", NULL) == ZCL_STEP_ROW) {
        int64_t h = sqlite3_column_int64(s, 0);
        int64_t t = sqlite3_column_int64(s, 1);
        if (have_prev && h == prev_h + 1 && prev_t > 0 && t > prev_t) {
            int64_t gap = t - prev_t;
            if (!have_gap || gap < c->fastest_block_gap) {
                c->fastest_block_h = h;
                c->fastest_block_gap = gap;
            }
            if (!have_gap || gap > c->slowest_block_gap) {
                c->slowest_block_h = h;
                c->slowest_block_gap = gap;
            }
            have_gap = true;
        }
        prev_h = h;
        prev_t = t;
        have_prev = true;
    }
    sqlite3_finalize(s);
}

static void gather_chain_records(sqlite3 *db, struct stats_ctx *c)
{
    int64_t js_rec[2] = { 0, 0 };
    stats_query_i64_tuple(db,
        "SELECT block_height, count(*) as cnt FROM joinsplits "
        "GROUP BY block_height ORDER BY cnt DESC LIMIT 1",
        js_rec, 2);
    c->most_js_block = js_rec[0];
    c->most_js_count = js_rec[1];

    int64_t sap_rec[2] = { 0, 0 };
    stats_query_i64_tuple(db,
        "SELECT block_height, count(*) as cnt FROM sapling_outputs "
        "GROUP BY block_height ORDER BY cnt DESC LIMIT 1",
        sap_rec, 2);
    c->most_sap_out_block = sap_rec[0];
    c->most_sap_out_count = sap_rec[1];

    if (!c->blocks_scanned)
        gather_block_time_gaps(db, c);
}

static void gather_view_integrity_stats(sqlite3 *db, struct stats_ctx *c)
{
    c->integrity_count = 0;
    c->integrity_min_h = 0;
    c->integrity_max_h = 0;
    snprintf(c->integrity_latest_hash, sizeof(c->integrity_latest_hash), "N/A");
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT (SELECT COUNT(*) FROM view_integrity),"
            "COALESCE((SELECT MIN(height) FROM view_integrity),0),"
            "COALESCE((SELECT MAX(height) FROM view_integrity),0),"
            "(SELECT hex(sha3_hash) FROM view_integrity "
            " ORDER BY height DESC LIMIT 1)",
            -1, &s, NULL) != SQLITE_OK || !s) {
        if (s)
            sqlite3_finalize(s);
        return;
    }
    if (ar_step_checked(s, "explorer view integrity", NULL) == ZCL_STEP_ROW) {
        c->integrity_count = sqlite3_column_int64(s, 0);
        c->integrity_min_h = sqlite3_column_int64(s, 1);
        c->integrity_max_h = sqlite3_column_int64(s, 2);
        const char *h = (const char *)sqlite3_column_text(s, 3);
        if (h)
            snprintf(c->integrity_latest_hash, sizeof(c->integrity_latest_hash),
                     "%s", h);
    }
    sqlite3_finalize(s);
}

static void gather_chainwork(sqlite3 *db, struct stats_ctx *c)
{
    c->chainwork_hex[0] = '\0';
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT hex(chain_work) FROM blocks ORDER BY height DESC LIMIT 1",
            -1, &s, NULL) != SQLITE_OK || !s) {
        if (s)
            sqlite3_finalize(s);
        return;
    }
    if (ar_step_checked(s, "explorer stats chainwork", NULL) == ZCL_STEP_ROW) {
        const char *le = (const char *)sqlite3_column_text(s, 0);
        if (le) {
            size_t n = strlen(le);
            if (n >= 2 && n <= 64 && (n % 2) == 0) {
                char be[72];
                size_t bo = 0;
                for (size_t i = n; i >= 2 && bo + 2 < sizeof(be); i -= 2) {
                    be[bo++] = le[i - 2];
                    be[bo++] = le[i - 1];
                }
                be[bo] = '\0';
                size_t z = 0;
                while (be[z] == '0' && be[z + 1] != '\0')
                    z++;
                snprintf(c->chainwork_hex, sizeof(c->chainwork_hex), "%s", be + z);
            }
        }
    }
    sqlite3_finalize(s);
}

static void gather_shielded_and_integrity(sqlite3 *db, struct stats_ctx *c)
{
    int64_t js_agg[3] = { 0, 0, 0 };
    stats_query_i64_tuple(db,
        "SELECT COUNT(*), COALESCE(SUM(vpub_old),0), COALESCE(SUM(vpub_new),0) "
        "FROM joinsplits", js_agg, 3);
    c->total_joinsplits = js_agg[0];
    c->total_vpub_old   = js_agg[1];
    c->total_vpub_new   = js_agg[2];

    int64_t sap_agg[2] = { 0, 0 };
    stats_query_i64_tuple(db,
        "SELECT COUNT(*), COUNT(DISTINCT anchor) FROM sapling_spends",
        sap_agg, 2);
    c->total_sap_spends   = sap_agg[0];
    c->unique_sap_anchors = sap_agg[1];

    c->total_sap_outputs  = stats_q_i64(db, "SELECT count(*) FROM sapling_outputs");
    c->total_sprout_nulls = stats_q_i64(db, "SELECT count(*) FROM sprout_nullifiers");

    gather_view_integrity_stats(db, c);

    struct explorer_first_privacy_heights first_privacy = { 0 };
    explorer_query_first_privacy_heights(db, &first_privacy);
    c->first_joinsplit_h = first_privacy.joinsplit_height;
    c->first_sapling_h = first_privacy.sapling_height;
}

/* Fused stats-page deep gather: single query per table for transactions,
 * op_returns, zslp_tokens, tx_outputs, and tx_inputs, plus shielded detail,
 * view integrity, chain records, and tip chainwork. */
void gather_stats_deep_fused(sqlite3 *db, int tip, struct stats_ctx *c)
{
    int64_t tx_agg[3] = { 0, 0, 0 };
    stats_query_i64_tuple(db,
        "SELECT COUNT(*), "
        "COALESCE(SUM(CASE WHEN is_coinbase=1 THEN 1 ELSE 0 END),0), "
        "COALESCE(MIN(CASE WHEN is_coinbase=0 THEN block_height END),0) "
        "FROM transactions",
        tx_agg, 3);
    c->total_txs = tx_agg[0];
    c->coinbase_txs = tx_agg[1];
    c->first_noncoinbase = tx_agg[2];

    int64_t opret_agg[3] = { 0, 0, 0 };
    stats_query_i64_tuple(db,
        "SELECT COUNT(*), "
        "COALESCE(SUM(CASE WHEN is_slp=1 THEN 1 ELSE 0 END),0), "
        "COALESCE(MIN(block_height),0) "
        "FROM op_returns",
        opret_agg, 3);
    c->opret_count = opret_agg[0];
    c->slp_opret_count = opret_agg[1];
    c->first_opreturn_h = opret_agg[2];

    int64_t zslp_agg[2] = { 0, 0 };
    stats_query_i64_tuple(db,
        "SELECT COUNT(*), COALESCE(MIN(genesis_height),0) FROM zslp_tokens",
        zslp_agg, 2);
    c->zslp_token_count = zslp_agg[0];
    c->first_zslp_h = zslp_agg[1];
    c->zslp_transfer_count = stats_q_i64(db, "SELECT count(*) FROM zslp_transfers");
    c->nullifier_count = stats_q_i64(db, "SELECT count(*) FROM sapling_nullifiers");

    int64_t thresh = (int64_t)tip - 1152;
    if (thresh < 0)
        thresh = 0;
    gather_tx_io_stats(db, thresh, c);
    gather_shielded_and_integrity(db, c);
    gather_chain_records(db, c);
    gather_chainwork(db, c);
}

/* Standalone deep chain gather (preserved for direct callers / unit tests
 * that seed minimal op_returns without is_slp and expect 4 blocks reads). */
void gather_deep_chain_data(sqlite3 *db, struct stats_ctx *c)
{
    gather_tx_io_stats(db, -1, c);
    gather_shielded_and_integrity(db, c);

    c->first_noncoinbase = stats_q_i64(db,
        "SELECT MIN(block_height) FROM transactions WHERE is_coinbase=0");
    c->first_opreturn_h = stats_q_i64(db,
        "SELECT MIN(block_height) FROM op_returns");
    c->first_zslp_h = stats_q_i64(db,
        "SELECT MIN(genesis_height) FROM zslp_tokens");

    gather_chain_records(db, c);
}
