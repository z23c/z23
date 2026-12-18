/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Aggregate landed contribution records into a ranked impact table. */
#include "native_contrib_stats.h"
#include "native_contrib_stats_internal.h"

#include "base/hex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const cs_areas[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

static char cs_hex_lower(int v)
{
    return v < 10 ? (char)('0' + v) : (char)('a' + (v - 10));
}

bool cs_hex_copy(char *dst, size_t n, const char *src)
{
    size_t i;
    if (!dst || !src) return false;
    for (i = 0; i < n; i++) {
        int v = zcl_hex_nibble(src[i], true);
        if (v < 0) return false;
        dst[i] = cs_hex_lower(v);
    }
    if (src[n] != '\0') return false;
    dst[n] = '\0';
    return true;
}

static bool cs_handle_char(char c)
{
    if (c >= 'A' && c <= 'Z') return true;
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    return c == '.' || c == '_' || c == '-';
}

bool zcl_contrib_stats_handle_ok(const char *text)
{
    size_t n = 0;
    if (!text) return false;
    for (; text[n]; n++) {
        if (!cs_handle_char(text[n]) || n >= 32) return false;
    }
    return n > 0;
}

bool zcl_contrib_stats_key_prefix_ok(const char *text)
{
    size_t n = 0;
    if (!text) return false;
    for (; text[n]; n++) {
        if (zcl_hex_nibble(text[n], true) < 0 || n >= 64) return false;
    }
    return n >= 8;
}

bool zcl_contrib_stats_key_copy(char *dst, size_t cap, const char *src)
{
    size_t n, i;
    if (!dst || !zcl_contrib_stats_key_prefix_ok(src)) return false;
    n = strlen(src);
    if (n + 1 > cap) return false;
    for (i = 0; i < n; i++) dst[i] = cs_hex_lower(zcl_hex_nibble(src[i], true));
    dst[n] = '\0';
    return true;
}

static bool cs_card_char(char c)
{
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    return c == '-';
}

static bool cs_card_ok(const char *text)
{
    size_t n = 0;
    if (!text) return false;
    for (; text[n]; n++) {
        if (!cs_card_char(text[n]) || n >= 64) return false;
    }
    return n > 0;
}

static int cs_area_bit(const char *area)
{
    int i;
    if (!area) return -1;
    for (i = 0; i < 8; i++) {
        if (strcmp(area, cs_areas[i]) == 0) return i;
    }
    return -1;
}

static bool cs_digit(char c, int *out)
{
    if (c < '0' || c > '9') return false;
    *out = c - '0';
    return true;
}

static bool cs_i64_digits(const char *text, int64_t *out)
{
    int64_t v = 0;
    if (!text || !text[0]) return false;
    for (; *text; text++) {
        int d = 0;
        if (!cs_digit(*text, &d)) return false;
        if (v > (INT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    *out = v;
    return true;
}

bool cs_i64(const char *text, int64_t *out, bool neg_ok)
{
    bool neg = false;
    if (!text || !out) return false;
    if (text[0] == '+' || text[0] == '-') {
        if (text[0] == '-' && !neg_ok) return false;
        neg = text[0] == '-';
        text++;
    }
    if (!cs_i64_digits(text, out)) return false;
    if (neg) *out = -*out;
    return true;
}

static bool cs_id_ok(const struct zcl_contrib_stat_event *e)
{
    if (strlen(e->contributor_key) != 64) return false;
    if (!zcl_contrib_stats_handle_ok(e->handle)) return false;
    if (!cs_card_ok(e->card_id)) return false;
    if (cs_area_bit(e->area) < 0) return false;
    if (strlen(e->landed_commit) != 40) return false;
    return true;
}

enum { CS_METRIC_CAP = 1000000000 };

static bool cs_between(int64_t v, int64_t lo, int64_t hi)
{
    return v >= lo && v <= hi;
}

static bool cs_num_ok(const struct zcl_contrib_stat_event *e)
{
    if (e->landed_at <= 0) return false;
    if (e->attempt < 1 || e->attempt > 5) return false;
    if (e->turnaround_s < 0) return false;
    if (!cs_between(e->assertions_added, 0, CS_METRIC_CAP)) return false;
    if (!cs_between(e->defects_resolved, 0, CS_METRIC_CAP)) return false;
    if (!cs_between(e->commons_repros, 0, CS_METRIC_CAP)) return false;
    if (!cs_between(e->warnings_delta, -(int64_t)CS_METRIC_CAP, CS_METRIC_CAP))
        return false;
    return true;
}

static void cs_default_handle(struct zcl_contrib_stat_event *e)
{
    if (e->handle[0]) return;
    memcpy(e->handle, e->contributor_key, 8);
    e->handle[8] = '\0';
}

static bool cs_seen(const struct zcl_contrib_stats_ledger *ledger, const char *sha)
{
    int i;
    for (i = 0; i < ledger->event_count; i++) {
        if (strcmp(ledger->events[i].landed_commit, sha) == 0) return true;
    }
    return false;
}

int cs_add(struct zcl_contrib_stats_ledger *ledger,
                  struct zcl_contrib_stat_event *e)
{
    cs_default_handle(e);
    if (!cs_id_ok(e) || !cs_num_ok(e)) return 2;
    if (cs_seen(ledger, e->landed_commit)) return 1;
    if (ledger->event_count >= ZCL_CS_MAX_EVENTS) return 3;
    ledger->events[ledger->event_count++] = *e;
    return 0;
}

void cs_note(struct zcl_contrib_stats_ledger *ledger, int code)
{
    if (code == 2 || code == 3) ledger->skipped_invalid++;
}

void zcl_contrib_stats_ledger_reset(struct zcl_contrib_stats_ledger *ledger)
{
    if (ledger) memset(ledger, 0, sizeof *ledger);
}


const char *zcl_contrib_stats_tier_name(int tier)
{
    if (tier == 2) return "Trusted Builder";
    if (tier == 1) return "Verified";
    return "New";
}

static int cs_cmp_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a;
    int64_t y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static int64_t cs_median(int64_t *v, int n)
{
    int64_t a, b;
    if (n <= 0) return 0;
    qsort(v, (size_t)n, sizeof *v, cs_cmp_i64);
    if (n % 2) return v[n / 2];
    a = v[n / 2 - 1];
    b = v[n / 2];
    return a + (b - a) / 2;
}

static int cs_weeks(int64_t *v, int n)
{
    int i, count = 0;
    if (n <= 0) return 0;
    qsort(v, (size_t)n, sizeof *v, cs_cmp_i64);
    for (i = 0; i < n; i++) {
        if (i == 0 || v[i] != v[i - 1]) count++;
    }
    return count;
}

static int cs_pop(unsigned mask)
{
    int n = 0;
    while (mask) {
        n += (int)(mask & 1u);
        mask >>= 1u;
    }
    return n;
}

static int cs_tier_of(const struct zcl_contrib_stats_row *row)
{
    if (row->landed_slices >= 15 && row->distinct_areas >= 2 &&
        row->first_try_pct >= 80)
        return 2;
    if (row->landed_slices >= 3) return 1;
    return 0;
}

static void cs_take_latest(struct zcl_contrib_stats_row *row,
                           const struct zcl_contrib_stat_event *e)
{
    bool newer = e->landed_at > row->last_landed_at;
    bool tie = e->landed_at == row->last_landed_at &&
               strcmp(e->handle, row->handle) < 0;
    if (!newer && !tie) return;
    row->last_landed_at = e->landed_at;
    memcpy(row->handle, e->handle, sizeof row->handle);
}

static void cs_fold_event(struct zcl_contrib_stats_row *row,
                          const struct zcl_contrib_stat_event *e,
                          int64_t *turns, int *nturn,
                          int64_t *weeks, int *nweek)
{
    int bit = cs_area_bit(e->area);
    row->landed_slices++;
    if (e->attempt == 1) row->first_try_lands++;
    row->assertions_added = cs_add_sat_i64(row->assertions_added, e->assertions_added);
    row->defects_resolved = cs_add_sat_i64(row->defects_resolved, e->defects_resolved);
    row->commons_repros = cs_add_sat_i64(row->commons_repros, e->commons_repros);
    row->warnings_delta = cs_add_sat_i64(row->warnings_delta, e->warnings_delta);
    cs_take_latest(row, e);
    if (bit >= 0) row->area_mask |= 1u << bit;
    if (*nturn < ZCL_CS_MAX_EVENTS) turns[(*nturn)++] = e->turnaround_s;
    if (*nweek < ZCL_CS_MAX_EVENTS) weeks[(*nweek)++] = e->landed_at / 604800;
}

static void cs_finish_row(struct zcl_contrib_stats_row *row,
                          int64_t *turns, int nturn,
                          int64_t *weeks, int nweek)
{
    char handle[33];
    char fp[9];
    if (row->landed_slices > 0)
        row->first_try_pct = (row->first_try_lands * 100) / row->landed_slices;
    row->distinct_areas = cs_pop(row->area_mask);
    row->median_turnaround_s = cs_median(turns, nturn);
    row->active_weeks = cs_weeks(weeks, nweek);
    row->tier = cs_tier_of(row);
    memcpy(handle, row->handle, sizeof handle);
    memcpy(fp, row->contributor_key, 8);
    fp[8] = '\0';
    snprintf(row->display_name, sizeof row->display_name, "%s@%s", handle, fp);
}

static int cs_cmp_event(const void *a, const void *b)
{
    const struct zcl_contrib_stat_event *ea = a;
    const struct zcl_contrib_stat_event *eb = b;
    return strcmp(ea->contributor_key, eb->contributor_key);
}

static int64_t cs_impact(const struct zcl_contrib_stats_row *row)
{
    int64_t defects = cs_mul_sat_i64(row->defects_resolved, 3);
    int64_t repros = cs_mul_sat_i64(row->commons_repros, 2);
    return cs_add_sat_i64(cs_add_sat_i64(row->assertions_added, defects), repros);
}

static int cs_cmp_row(const void *a, const void *b)
{
    const struct zcl_contrib_stats_row *ra = a;
    const struct zcl_contrib_stats_row *rb = b;
    int64_t ia, ib;
    if (ra->landed_slices != rb->landed_slices)
        return rb->landed_slices - ra->landed_slices;
    ia = cs_impact(ra);
    ib = cs_impact(rb);
    if (ia != ib) return ia > ib ? -1 : 1;
    if (ra->first_try_pct != rb->first_try_pct)
        return rb->first_try_pct - ra->first_try_pct;
    return strcmp(ra->contributor_key, rb->contributor_key);
}

static int cs_fold_run(struct zcl_contrib_stats_ledger *ledger, int begin)
{
    struct zcl_contrib_stats_row *row;
    int64_t turns[ZCL_CS_MAX_EVENTS];
    int64_t weeks[ZCL_CS_MAX_EVENTS];
    int nturn = 0, nweek = 0, i = begin;
    const char *key;
    if (ledger->row_count >= ZCL_CS_MAX_ROWS) return ledger->event_count;
    row = &ledger->rows[ledger->row_count];
    key = ledger->events[begin].contributor_key;
    memset(row, 0, sizeof *row);
    memcpy(row->contributor_key, key, sizeof row->contributor_key);
    while (i < ledger->event_count &&
           strcmp(ledger->events[i].contributor_key, key) == 0) {
        cs_fold_event(row, &ledger->events[i], turns, &nturn, weeks, &nweek);
        i++;
    }
    cs_finish_row(row, turns, nturn, weeks, nweek);
    ledger->row_count++;
    return i;
}

bool zcl_contrib_stats_finalize(struct zcl_contrib_stats_ledger *ledger)
{
    int i = 0;
    int64_t assertions = 0, defects = 0, repros = 0;
    if (!ledger) return false;
    ledger->row_count = 0;
    qsort(ledger->events, (size_t)ledger->event_count, sizeof ledger->events[0],
          cs_cmp_event);
    while (i < ledger->event_count) i = cs_fold_run(ledger, i);
    qsort(ledger->rows, (size_t)ledger->row_count, sizeof ledger->rows[0],
          cs_cmp_row);
    ledger->total_landed = ledger->event_count;
    for (i = 0; i < ledger->row_count; i++) {
        assertions = cs_add_sat_i64(assertions, ledger->rows[i].assertions_added);
        defects = cs_add_sat_i64(defects, ledger->rows[i].defects_resolved);
        repros = cs_add_sat_i64(repros, ledger->rows[i].commons_repros);
    }
    ledger->total_assertions = assertions;
    ledger->total_defects = defects;
    ledger->total_repros = repros;
    return true;
}

static void cs_safe(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (!dst || cap == 0) return;
    if (!src) src = "";
    for (; src[i] && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 0x20 || c == 0x7f) ? '.' : (char)c;
    }
    dst[i] = '\0';
}

static size_t cs_put(char *out, size_t cap, size_t at, const char *s)
{
    size_t n = s ? strlen(s) : 0;
    size_t i = 0;
    if (!out || cap == 0 || at >= cap) return at + n;
    while (i < n && at + i + 1 < cap) {
        out[at + i] = s[i];
        i++;
    }
    out[at + i] = '\0';
    return at + n;
}

static void cs_row_line(char *dst, size_t cap, int rank,
                        const struct zcl_contrib_stats_row *row)
{
    char name[48];
    char tier[24];
    cs_safe(name, sizeof name, row->display_name);
    cs_safe(tier, sizeof tier, zcl_contrib_stats_tier_name(row->tier));
    snprintf(dst, cap,
             "%4d  %-41s  %-16s  %6d  %4d  %6lld  %7lld  %6lld  %7lld  %5d\n",
             rank, name, tier, row->landed_slices, row->first_try_pct,
             (long long)row->assertions_added, (long long)row->defects_resolved,
             (long long)row->commons_repros,
             (long long)(row->median_turnaround_s / 60), row->distinct_areas);
}

size_t zcl_contrib_stats_format_table(const struct zcl_contrib_stats_row *rows,
                                      int count, char *out, size_t cap)
{
    static const char hdr[] =
        "RANK  CONTRIBUTOR       TIER  LANDED  1ST%  ASSERT  DEFECTS  REPROS  MED_MIN  AREAS\n";
    size_t at;
    int i;
    if (count < 0 || !rows) count = 0;
    at = cs_put(out, cap, 0, hdr);
    for (i = 0; i < count; i++) {
        char line[192];
        cs_row_line(line, sizeof line, i + 1, &rows[i]);
        at = cs_put(out, cap, at, line);
    }
    return at;
}
