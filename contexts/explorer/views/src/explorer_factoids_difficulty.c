/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer factoids VIEW — difficulty-history section renderer.
 *
 * Kept out of explorer_factoids_chaindata.c so the oversized chain-data
 * section file owns activity/archaeology orchestration while this file owns
 * the display-only compact-target and chainwork decoding used by section 16.
 * Consensus difficulty and PoW validation live below the View layer. */

#include "views/explorer_factoids_internal.h"
#include <math.h>

/* ── Display-only difficulty/chainwork decoders (consensus-neutral) ──
 *
 * These exist so Section 16 renders from the raw compact "bits" target and
 * stored chain_work blob directly, WITHOUT calling difficulty_from_bits
 * (which is under separate review for an inverted exponent). Pure arithmetic
 * on decoded targets — no consensus surface. */

/* Decode a compact "bits" word into its full 256-bit target as a double.
 * target = mantissa * 256^(exponent-3); mantissa = bits & 0x00ffffff,
 * exponent = bits >> 24. Good enough for magnitude/ratio display. */
static double cd_target_from_bits(uint32_t bits)
{
    int exp = (int)(bits >> 24);
    double mant = (double)(bits & 0x00ffffffu);
    return mant * pow(256.0, (double)(exp - 3));
}

/* One hex character as 0..15. A character outside [0-9a-fA-F] is 0, so a
 * malformed digit still fills a zero nibble. */
static int cd_chainwork_hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return 0;
}

/* Decode a hex-encoded little-endian chain_work blob (storage order:
 * byte[0] = least-significant) into a double magnitude. SQLite hex()
 * emits the bytes in storage order, so we accumulate from the most-
 * significant byte down. Returns 0.0 on a malformed/empty string. */
static double cd_chainwork_to_double(const char *hex_le)
{
    if (!hex_le) return 0.0;
    size_t n = strlen(hex_le);
    size_t nbytes = n / 2;
    if (nbytes == 0 || nbytes > 64) return 0.0;

    uint8_t bytes[64] = {0};
    for (size_t i = 0; i < nbytes; i++) {
        char hi = hex_le[2 * i], lo = hex_le[2 * i + 1];
        int h = cd_chainwork_hex_nibble(hi);
        int l = cd_chainwork_hex_nibble(lo);
        bytes[i] = (uint8_t)((h << 4) | l);
    }

    double val = 0.0;
    for (size_t i = nbytes; i-- > 0;)
        val = val * 256.0 + (double)bytes[i];
    return val;
}

#define DIFF_MAX_YEARS 128

struct diff_year_peak {
    int year;
    int64_t min_bits;
    int64_t peak_height;
};

struct diff_scan {
    int64_t tip;
    int64_t tip_bits;
    int64_t min_bits;
    int64_t hard_h;
    int64_t hard_t;
    int64_t pl_count;
    int64_t pl_last;
    bool has_tip;
    bool has_min_bits;
    bool has_pl;
    struct diff_year_peak years[DIFF_MAX_YEARS];
    int year_count;
    bool ok;
};

/* Exact Gregorian UTC year matching SQLite strftime('%Y', t, 'unixepoch')
 * for all positive Unix timestamps t > 0 (Howard Hinnant civil-from-days). */
static int diff_utc_year(int64_t unix_sec)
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

static void diff_record_year_peak(struct diff_scan *scan, int yr,
                                  int64_t bits, int64_t height)
{
    int pos = 0;
    while (pos < scan->year_count && scan->years[pos].year < yr)
        pos++;
    if (pos < scan->year_count && scan->years[pos].year == yr) {
        struct diff_year_peak *e = &scan->years[pos];
        if (bits < e->min_bits || (bits == e->min_bits && height < e->peak_height)) {
            e->min_bits = bits;
            e->peak_height = height;
        }
        return;
    }
    if (scan->year_count >= DIFF_MAX_YEARS)
        return;
    for (int i = scan->year_count; i > pos; i--)
        scan->years[i] = scan->years[i - 1];
    scan->years[pos].year = yr;
    scan->years[pos].min_bits = bits;
    scan->years[pos].peak_height = height;
    scan->year_count++;
}

static void diff_scan_row(struct diff_scan *scan, int64_t h, int64_t t,
                          int64_t bits)
{
    if (!scan->has_tip || h > scan->tip) {
        scan->tip = h;
        scan->tip_bits = bits;
        scan->has_tip = true;
    }
    if (bits <= 0)
        return;
    if (!scan->has_min_bits || bits < scan->min_bits ||
        (bits == scan->min_bits && h < scan->hard_h)) {
        scan->min_bits = bits;
        scan->hard_h = h;
        scan->hard_t = t;
        scan->has_min_bits = true;
    }
    if (bits == 520617983) {
        scan->pl_count++;
        if (!scan->has_pl || h > scan->pl_last) {
            scan->pl_last = h;
            scan->has_pl = true;
        }
    }
    if (t > 0)
        diff_record_year_peak(scan, diff_utc_year(t), bits, h);
}

/* Single streaming scan over blocks replaces tip lookup, global MIN(bits),
 * hardest-block lookup, powLimit floor stats, and the correlated per-year
 * peak-height subquery. Fails closed to zeroed stats on any step error. */
static struct diff_scan diff_scan_blocks(sqlite3 *db)
{
    struct diff_scan scan = {0};
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, "SELECT height, time, bits FROM blocks",
                           -1, &s, NULL) != SQLITE_OK || !s)
        return scan;
    enum zcl_step st;
    while ((st = ar_step_checked(s, "factoids difficulty scan", NULL)) ==
           ZCL_STEP_ROW) {
        diff_scan_row(&scan,
                      sqlite3_column_int64(s, 0),
                      sqlite3_column_int64(s, 1),
                      sqlite3_column_int64(s, 2));
    }
    sqlite3_finalize(s);
    if (st != ZCL_STEP_DONE)
        return (struct diff_scan){0};
    scan.ok = true;
    return scan;
}

static void diff_lookup_chainwork(sqlite3 *db, int64_t tip,
                                  char *cw_hex, size_t cw_cap)
{
    if (cw_cap > 0)
        cw_hex[0] = '\0';
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(
            db, "SELECT hex(chain_work) FROM blocks WHERE height = ?",
            -1, &s, NULL) != SQLITE_OK || !s)
        return;
    sqlite3_bind_int64(s, 1, tip);
    if (ar_step_checked(s, "factoids difficulty chainwork", NULL) == ZCL_STEP_ROW) {
        const char *txt = (const char *)sqlite3_column_text(s, 0);
        if (txt)
            snprintf(cw_hex, cw_cap, "%s", txt);
    }
    sqlite3_finalize(s);
}

static void diff_query_recent_uniq(sqlite3 *db, int64_t *uniq_bits,
                                   int64_t *uniq_blocks)
{
    *uniq_bits = 0;
    *uniq_blocks = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT count(DISTINCT bits), count(*) FROM blocks WHERE height >= 3000000";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return;
    if (ar_step_checked(s, "factoids difficulty recent uniq", NULL) == ZCL_STEP_ROW) {
        *uniq_bits = sqlite3_column_int64(s, 0);
        *uniq_blocks = sqlite3_column_int64(s, 1);
    }
    sqlite3_finalize(s);
}

size_t factoids_emit_section_16_difficulty(uint8_t *buf, size_t cap, size_t off,
                                           sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='difficulty'>16. Difficulty History</h2>");

    /* Difficulty records — rendered from DECODED compact-bits targets and the
     * stored chain_work blob, NOT difficulty_from_bits. All math here is
     * display-only and consensus-neutral. */
    struct diff_scan scan = diff_scan_blocks(db);
    {
        int64_t uniq_bits = 0, uniq_blocks = 0;
        char cw_hex[80] = "";
        if (scan.ok && scan.has_tip) {
            diff_lookup_chainwork(db, scan.tip, cw_hex, sizeof(cw_hex));
            if (scan.tip >= 3000000)
                diff_query_recent_uniq(db, &uniq_bits, &uniq_blocks);
        }

        double tgt_peak = cd_target_from_bits((uint32_t)scan.min_bits);
        double tgt_now  = cd_target_from_bits((uint32_t)scan.tip_bits);
        double fall = (tgt_peak > 0.0) ? tgt_now / tgt_peak : 0.0;
        double cw = cd_chainwork_to_double(cw_hex);
        int cw_exp10 = (cw > 0.0) ? (int)floor(log10(cw)) : 0;
        double cw_mant = (cw > 0.0) ? cw / pow(10.0, (double)cw_exp10) : 0.0;
        double cw_log2 = (cw > 0.0) ? log2(cw) : 0.0;
        double uniq_pct = uniq_blocks > 0
            ? (double)uniq_bits * 100.0 / (double)uniq_blocks : 0.0;

        char hard_ts[64], fall_s[32], pl_s[32], uq_s[32], ub_s[32], rcpt[32] = "";
        fmt_time(hard_ts, sizeof(hard_ts), scan.hard_t);
        fmt_comma(fall_s, sizeof(fall_s), (int64_t)(fall + 0.5));
        fmt_comma(pl_s, sizeof(pl_s), scan.pl_count);
        fmt_comma(uq_s, sizeof(uq_s), uniq_bits);
        fmt_comma(ub_s, sizeof(ub_s), uniq_blocks);
        compute_receipt(rcpt, sizeof(rcpt), scan.hard_h, "", "hardest_block");

        APPEND(off, r, max,
            "<div class='card'>"
            "<h3>Difficulty Records</h3>"
            "<p><b>All-time hardest block:</b> compact target "
            "<code>0x%08" PRIx64 "</code> at block "
            "<a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> (%s)</p>"
            "<p><b>Easiest allowed mining target <code>0x1f07ffff</code>:</b> used "
            "by %s blocks (genesis through block %" PRId64 ")</p>"
            "<p><b>Mining target adjustments:</b> %s distinct targets across the most "
            "recent %s blocks (%.1f%% unique)</p>"
            "<p><b>Cumulative chain-work at tip:</b> ~%.2f &times; "
            "10<sup>%d</sup> (~2<sup>%.1f</sup>)</p>"
            "<p><b>Difficulty vs. the Feb-2018 peak:</b> ~%s&times; lower "
            "(calculated from each block's mining target)</p>"
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>",
            (uint64_t)((uint32_t)scan.min_bits), scan.hard_h, scan.hard_h, hard_ts,
            pl_s, scan.pl_last,
            uq_s, ub_s, uniq_pct,
            cw_mant, cw_exp10, cw_log2,
            fall_s, rcpt);
    }

    APPEND(off, r, max,
        "<p style='color:#888'>Peak difficulty per calendar year.</p>"
        "<table class='txlist'>"
        "<tr><th>Year</th><th>Peak Difficulty</th><th>Block</th><th>SHA3</th></tr>");
    for (int i = 0; i < scan.year_count; i++) {
        int yr = scan.years[i].year;
        uint32_t bits = (uint32_t)scan.years[i].min_bits;
        int64_t ph = scan.years[i].peak_height;
        double diff = explorer_difficulty_from_bits(bits);
        char dstr[64], rcpt[32] = "";
        snprintf(dstr, sizeof(dstr), "%.4f", diff);
        compute_receipt_i64(rcpt, sizeof(rcpt), ph, (int64_t)bits,
                            "difficulty_peak");
        APPEND(off, r, max,
            "<tr><td>%d</td><td>%s</td>"
            "<td><a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></td>"
            "<td><code>%s</code></td></tr>",
            yr, dstr, ph, ph, rcpt);
    }
    APPEND(off, r, max, "</table>");
    return off;
}
