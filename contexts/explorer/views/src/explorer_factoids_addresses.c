/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer factoids VIEW - address statistics section renderer.
 *
 * Owns section 7's display-only transparent holder statistics. The section is
 * based on the explorer address projection; wallet/key logic is elsewhere. */

#include "views/explorer_factoids_internal.h"

/* Blocks between the newest indexed address and the chain tip. Zero when
 * either height is missing or the tip has not reached that address. */
static int64_t factoids_addr_blocks_below_tip(int64_t tip, int64_t newest)
{
    return (tip > 0 && newest > 0 && tip >= newest) ? tip - newest : 0;
}

/* Share of `part` in `whole`, as a percentage. Zero when the denominator
 * is not a positive held-coin or address count. */
static double factoids_addr_share_pct(int64_t part, int64_t whole)
{
    return whole > 0 ? 100.0 * (double)part / (double)whole : 0.0;
}

struct factoids_addr_agg {
    int64_t total;
    int64_t nonzero;
    int64_t over_1;
    int64_t over_100;
    int64_t over_1000;
    int64_t over_1m;
    int64_t total_held;
    int64_t richest;
    int64_t single_use;
    int64_t oldest_funded;
    int64_t newest;
};

struct factoids_top_addr_row {
    char hash_hex[64];
    int64_t balance;
    int64_t utxo_count;
    int64_t first_seen_height;
};

struct factoids_addr_top {
    int64_t top10;
    int64_t top100;
    int top10_count;
    struct factoids_top_addr_row top10_rows[10];
};

static struct factoids_addr_agg factoids_query_addr_agg(sqlite3 *db)
{
    struct factoids_addr_agg agg = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT "
        "COUNT(*), "
        "COALESCE(SUM(CASE WHEN balance > 0 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN balance >= 100000000 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN balance >= 10000000000 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN balance >= 100000000000 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN balance >= 100000000000000 THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(balance), 0), "
        "COALESCE(MAX(balance), 0), "
        "COALESCE(SUM(CASE WHEN first_seen_height = last_seen_height "
        "THEN 1 ELSE 0 END), 0), "
        "COALESCE(MIN(CASE WHEN balance > 0 THEN first_seen_height END), 0), "
        "COALESCE(MAX(first_seen_height), 0) "
        "FROM addresses";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && s) {
        if (ar_step_checked(s, "factoids address aggregates", NULL) ==
            ZCL_STEP_ROW) {
            agg.total = sqlite3_column_int64(s, 0);
            agg.nonzero = sqlite3_column_int64(s, 1);
            agg.over_1 = sqlite3_column_int64(s, 2);
            agg.over_100 = sqlite3_column_int64(s, 3);
            agg.over_1000 = sqlite3_column_int64(s, 4);
            agg.over_1m = sqlite3_column_int64(s, 5);
            agg.total_held = sqlite3_column_int64(s, 6);
            agg.richest = sqlite3_column_int64(s, 7);
            agg.single_use = sqlite3_column_int64(s, 8);
            agg.oldest_funded = sqlite3_column_int64(s, 9);
            agg.newest = sqlite3_column_int64(s, 10);
        }
        sqlite3_finalize(s);
    }
    return agg;
}

static struct factoids_addr_top factoids_query_addr_top(sqlite3 *db)
{
    struct factoids_addr_top top = {0};
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT hex(address_hash), balance, utxo_count, first_seen_height "
        "FROM addresses ORDER BY balance DESC LIMIT 100";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && s) {
        enum zcl_step st;
        while ((st = ar_step_checked(s, "factoids top addresses", NULL)) ==
               ZCL_STEP_ROW) {
            int64_t bal = sqlite3_column_int64(s, 1);
            top.top100 += bal;
            if (top.top10_count < 10) {
                struct factoids_top_addr_row *row =
                    &top.top10_rows[top.top10_count];
                const char *ah = (const char *)sqlite3_column_text(s, 0);
                snprintf(row->hash_hex, sizeof(row->hash_hex), "%s",
                         ah ? ah : "?");
                row->balance = bal;
                row->utxo_count = sqlite3_column_int64(s, 2);
                row->first_seen_height = sqlite3_column_int64(s, 3);
                top.top10 += bal;
                top.top10_count++;
            }
        }
        sqlite3_finalize(s);
        if (st != ZCL_STEP_DONE)
            return (struct factoids_addr_top){0};
    }
    return top;
}

static int64_t factoids_query_addr_median(sqlite3 *db, int64_t addr_nonzero)
{
    if (addr_nonzero <= 0)
        return 0;
    int64_t median = 0;
    sqlite3_stmt *s = NULL;
    const char *sql =
        "SELECT balance FROM addresses WHERE balance > 0 "
        "ORDER BY balance ASC LIMIT 1 OFFSET ?";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && s) {
        sqlite3_bind_int64(s, 1, addr_nonzero / 2);
        if (ar_step_checked(s, "factoids median balance", NULL) == ZCL_STEP_ROW)
            median = sqlite3_column_int64(s, 0);
        sqlite3_finalize(s);
    }
    return median;
}

static size_t factoids_emit_address_concentration(
    uint8_t *buf, size_t cap, size_t off, sqlite3 *db,
    const struct factoids_addr_agg *agg, const struct factoids_addr_top *top)
{
    char *r = (char *)buf;
    size_t max = cap;

    int64_t median = factoids_query_addr_median(db, agg->nonzero);
    int64_t tip = fq_i64(db, "SELECT MAX(height) FROM blocks");

    int64_t mean = agg->nonzero > 0 ? agg->total_held / agg->nonzero : 0;
    double top10_pct = factoids_addr_share_pct(top->top10, agg->total_held);
    double top100_pct = factoids_addr_share_pct(top->top100, agg->total_held);
    double richest_pct = factoids_addr_share_pct(agg->richest, agg->total_held);
    double single_pct = factoids_addr_share_pct(agg->single_use, agg->total);
    int64_t newest_below = factoids_addr_blocks_below_tip(tip, agg->newest);
    int64_t oldest_time = agg->oldest_funded > 0
        ? get_block_time(db, agg->oldest_funded) : 0;

    char total_str[64], richest_str[64], mean_str[64], median_str[64];
    char held_cnt[32], su_str[32], ots[64], rcpt[32] = "";
    fmt_zcl(total_str, sizeof(total_str), agg->total_held);
    fmt_zcl(richest_str, sizeof(richest_str), agg->richest);
    fmt_zcl(mean_str, sizeof(mean_str), mean);
    fmt_zcl(median_str, sizeof(median_str), median);
    fmt_comma(held_cnt, sizeof(held_cnt), agg->nonzero);
    fmt_comma(su_str, sizeof(su_str), agg->single_use);
    fmt_time(ots, sizeof(ots), oldest_time);
    compute_receipt_i64(rcpt, sizeof(rcpt), top->top10, top->top100,
                        "addr_concentration");

    APPEND(off, r, max,
        "<div class='card'>"
        "<h3>Distribution &amp; Concentration</h3>"
        "<p style='color:#888'>Shares are of the %s ZCL held across %s funded "
        "transparent addresses (percentages use these balances, not all "
        "coins ever created).</p>"
        "<table>"
        "<tr><td><b>Top 10 addresses hold</b></td><td>%.2f%% of held coins</td></tr>"
        "<tr><td><b>Top 100 addresses hold</b></td><td>%.2f%% of held coins</td></tr>"
        "<tr><td><b>Richest address</b></td>"
        "<td>%s ZCL (%.2f%% of held coins)</td></tr>"
        "<tr><td><b>Average funded address balance</b></td><td>%s ZCL</td></tr>"
        "<tr><td><b>Middle funded address balance</b></td><td>%s ZCL</td></tr>"
        "<tr><td><b>Single-use addresses</b></td>"
        "<td>%s (%.1f%%, seen in only one block)</td></tr>"
        "<tr><td><b>Oldest still-funded address</b></td>"
        "<td>block <a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> "
        "\xc2\xb7 %s</td></tr>"
        "<tr><td><b>Newest address</b></td>"
        "<td>block <a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a> "
        "(%" PRId64 " blocks before the latest block)</td></tr>"
        "<tr><td><b>SHA3 Receipt</b></td><td><code>%s</code></td></tr>"
        "</table></div>",
        total_str, held_cnt,
        top10_pct, top100_pct,
        richest_str, richest_pct,
        mean_str, median_str,
        su_str, single_pct,
        agg->oldest_funded, agg->oldest_funded, ots,
        agg->newest, agg->newest, newest_below,
        rcpt);
    return off;
}

static size_t factoids_emit_top10_richest_addresses(
    uint8_t *buf, size_t cap, size_t off,
    const struct factoids_addr_top *top)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h3>Top 10 Richest Addresses</h3>"
        "<table class='txlist'>"
        "<tr><th>#</th><th>Address Hash</th><th>Balance</th>"
        "<th>UTXOs</th><th>First Seen</th></tr>");
    for (int i = 0; i < top->top10_count; i++) {
        const struct factoids_top_addr_row *row = &top->top10_rows[i];
        char bstr[64];
        fmt_zcl(bstr, sizeof(bstr), row->balance);
        APPEND(off, r, max,
            "<tr><td>%d</td><td><code>%.16s...</code></td>"
            "<td>%s ZCL</td><td>%" PRId64 "</td>"
            "<td><a href='/explorer/block/%" PRId64 "'>%" PRId64 "</a></td></tr>",
            i + 1, row->hash_hex, bstr, row->utxo_count,
            row->first_seen_height, row->first_seen_height);
    }
    APPEND(off, r, max, "</table>");
    return off;
}

size_t factoids_emit_section_7_addresses(uint8_t *buf, size_t cap, size_t off,
                                         sqlite3 *db)
{
    char *r = (char *)buf;
    size_t max = cap;

    APPEND(off, r, max,
        "<h2 id='addresses'>7. Address Statistics</h2>");

    struct factoids_addr_agg agg = factoids_query_addr_agg(db);
    struct factoids_addr_top top = factoids_query_addr_top(db);

    {
        int64_t addr_zero = agg.total - agg.nonzero;
        if (addr_zero < 0) addr_zero = 0;

        char t_str[32], nz_str[32], z_str[32];
        char o1_str[32], o100_str[32], o1k_str[32], o1m_str[64];
        fmt_comma(t_str, sizeof(t_str), agg.total);
        fmt_comma(nz_str, sizeof(nz_str), agg.nonzero);
        fmt_comma(z_str, sizeof(z_str), addr_zero);
        fmt_comma(o1_str, sizeof(o1_str), agg.over_1);
        fmt_comma(o100_str, sizeof(o100_str), agg.over_100);
        fmt_comma(o1k_str, sizeof(o1k_str), agg.over_1000);
        if (agg.over_1m > 0)
            fmt_comma(o1m_str, sizeof(o1m_str), agg.over_1m);
        else
            snprintf(o1m_str, sizeof(o1m_str),
                     "None \xe2\x80\x94 no address holds a million ZCL");

        char rcpt[32] = "";
        compute_receipt_i64(rcpt, sizeof(rcpt), agg.total, agg.nonzero,
                            "addr_stats");

        APPEND(off, r, max,
            "<div class='card'>"
            "<p style='color:#888'>The <code>addresses</code> table is the live "
            "transparent UTXO-holder index (one row per address that currently "
            "owns coins), not a full historical address census. Percentages in "
            "this section are shares of <b>transparent</b> coins held, not of "
            "total emission \xe2\x80\x94 much of the supply is shielded or already "
            "spent.</p>"
            "<p><b>Addresses currently holding coins:</b> %s "
            "<span style='color:#888'>(of %s in the index; %s carry a zero "
            "balance)</span></p>"
            "<p><b>Holding \xe2\x89\xa5 1 ZCL:</b> %s</p>"
            "<p><b>Holding \xe2\x89\xa5 100 ZCL:</b> %s</p>"
            "<p><b>Holding \xe2\x89\xa5 1,000 ZCL:</b> %s</p>"
            "<p><b>Holding \xe2\x89\xa5 1,000,000 ZCL:</b> %s</p>"
            "<p><b>SHA3 Receipt:</b> <code>%s</code></p>"
            "</div>",
            nz_str, t_str, z_str, o1_str, o100_str, o1k_str, o1m_str, rcpt);
    }

    off = factoids_emit_address_concentration(buf, cap, off, db, &agg, &top);
    return factoids_emit_top10_richest_addresses(buf, cap, off, &top);
}
