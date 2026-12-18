/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The MVP C6 soak window judge. Reads the hourly evidence ledger
 *          and returns MET, NOT_MET or INSUFFICIENT over the trailing window
 *          anchored at the last sample, with the soak_evidence.sh report
 *          format and strict C6 evidence checks.
 *
 * The verdict comes from parsed data only: an empty or short ledger is an
 * explicit INSUFFICIENT, never a pass. Exit: 0 MET, 1 NOT_MET, 2 otherwise. */

#include "native_evidence_judge_util.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "json/json.h"

#include "platform/private_file.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SOAK_FILE_MAX ((size_t)1 << 30)
#define SOAK_SHA_HEX 64

enum soak_hash_status {
    SOAK_HASH_UNREPORTED,
    SOAK_HASH_MATCH,
    SOAK_HASH_MISMATCH,
    SOAK_HASH_INCOMPLETE,
};

struct soak_sample {
    int64_t ts;
    bool ok, invalid_pair, sec_ok, sec_review, sec_known;
    struct ej_num soak_h, zd_h, gap, nrestarts, aet, rss;
    enum soak_hash_status hashes;
    bool source_reported;
    char bin[SOAK_SHA_HEX + 1]; /* "" unknown, else 64 hex digits */
    char source[SOAK_SHA_HEX + 1];
};

struct soak_identity {
    int64_t known, changed;
    char first[SOAK_SHA_HEX + 1];
};

struct soak_stats {
    int64_t covered_sec, hole_max, op, ambiguous, soak_null, zd_null;
    int64_t ok_cnt, gap0, gapgt0, review, unknown, sec_gap, eligible;
    int64_t cnt, restart_unknown, wide_gap, hash_mismatch, hash_incomplete;
    int64_t invalid_pairs;
    bool source_reported;
    struct soak_identity bin, source;
    bool have_max_gap, have_nr, have_rss;
    int64_t max_gap, nr_first, nr_last, rss_first, rss_last;
};

/* A repeated field is present but cannot supply evidence. */
static const struct json_value *soak_field(const struct json_value *row, const char *key)
{
    static const struct json_value ambiguous = {.type = JSON_NULL};
    const struct json_value *value = NULL;
    for (size_t i = 0; i < row->num_children; i++) {
        if (strcmp(row->keys[i], key) != 0)
            continue;
        if (value)
            return &ambiguous;
        value = &row->children[i];
    }
    return value;
}

static struct ej_num soak_num(const struct json_value *row, const char *key)
{
    const struct json_value *v = soak_field(row, key);
    if (v && v->type == JSON_INT)
        return (struct ej_num){EJ_NUM, v->val.i};
    return (struct ej_num){EJ_MISSING, 0};
}

static void soak_read_identity(const struct json_value *v, char *id)
{
    const char *hex = json_get_str(v);
    uint8_t bytes[SOAK_SHA_HEX / 2];
    if (zcl_hex_decode_lower(hex, bytes, sizeof(bytes)))
        memcpy(id, hex, SOAK_SHA_HEX + 1);
}

static enum soak_hash_status soak_read_hashes(const struct json_value *row,
                                             const struct soak_sample *s)
{
    const struct json_value *ours = soak_field(row, "soak_hash");
    const struct json_value *oracle = soak_field(row, "zd_hash");
    if (!ours && !oracle)
        return SOAK_HASH_UNREPORTED;
    if (s->soak_h.kind != EJ_NUM || s->zd_h.kind != EJ_NUM)
        return SOAK_HASH_INCOMPLETE;
    const char *ours_hex = json_get_str(ours);
    const char *oracle_hex = json_get_str(oracle);
    uint8_t ours_bytes[SOAK_SHA_HEX / 2], oracle_bytes[SOAK_SHA_HEX / 2];
    if (!zcl_hex_decode(ours_hex, ours_bytes, sizeof(ours_bytes)) ||
        !zcl_hex_decode(oracle_hex, oracle_bytes, sizeof(oracle_bytes)))
        return SOAK_HASH_INCOMPLETE;
    if (s->soak_h.n != s->zd_h.n)
        return SOAK_HASH_UNREPORTED;
    return memcmp(ours_bytes, oracle_bytes, sizeof(ours_bytes)) == 0
        ? SOAK_HASH_MATCH : SOAK_HASH_MISMATCH;
}

static void soak_read_posture(const struct json_value *row, struct soak_sample *s)
{
    const struct json_value *ok = soak_field(row, "security_posture_ok");
    const struct json_value *review = soak_field(row, "security_review_required");
    const struct json_value *complete = soak_field(row, "verdict_complete");
    s->sec_review = json_get_bool(review);
    s->sec_known = ok && ok->type == JSON_BOOL && review && review->type == JSON_BOOL &&
                   (!complete || json_get_bool(complete));
    s->sec_ok = s->sec_known && json_get_bool(ok);
}

/* getblockcount exposes a nonnegative int32 height. Equal error sentinels
 * cannot establish agreement, even if a collector marked the RPCs OK. */
static bool soak_height_valid(struct ej_num height)
{
    return height.kind == EJ_NUM && height.n >= 0 && height.n <= INT32_MAX;
}

static void soak_read_row(const struct json_value *row, struct soak_sample *s)
{
    s->ok = json_get_bool(soak_field(row, "ok"));
    soak_read_posture(row, s);
    s->soak_h = soak_num(row, "soak_height");
    s->zd_h = soak_num(row, "zd_height");
    s->invalid_pair = s->ok && (!soak_height_valid(s->soak_h) || !soak_height_valid(s->zd_h));
    if (s->invalid_pair) s->ok = false;
    s->gap = soak_num(row, "gap");
    s->nrestarts = soak_num(row, "nrestarts");
    s->aet = soak_num(row, "active_enter_ts");
    s->rss = soak_num(row, "rss_kb");
    s->hashes = soak_read_hashes(row, s);
    soak_read_identity(soak_field(row, "binary_sha256"), s->bin);
    const struct json_value *source = soak_field(row, "source_root_sha3");
    s->source_reported = source != NULL;
    soak_read_identity(source, s->source);
}

static bool soak_parse_line(const char *line, struct soak_sample *s)
{
    struct json_value row = {0};
    bool object = json_read(&row, line, strlen(line)) && row.type == JSON_OBJ;
    struct ej_num ts = object ? soak_num(&row, "ts") : (struct ej_num){EJ_MISSING, 0};
    *s = (struct soak_sample){0};
    if (ts.kind == EJ_NUM)
        soak_read_row(&row, s);
    else
        /* Keep timestamped bad rows in the window as unknown evidence. */
        ts = ej_field_num(line, "ts", false);
    json_free(&row);
    if (ts.kind != EJ_NUM)
        return false;
    s->ts = ts.n;
    return true;
}

/* Splits the ledger in place; returns the samples, counting lines that carry
 * no timestamp as malformed. */
static struct soak_sample *soak_parse(char *buf, size_t *n, int64_t *malformed)
{
    size_t cap = 1024;
    struct soak_sample *v = zcl_malloc(cap * sizeof(*v), "soak samples");
    char *line = buf;
    *n = 0;
    *malformed = 0;
    while (v && line) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        if (nl || *line) {
            if (*n == cap) {
                struct soak_sample *grown =
                    zcl_realloc(v, cap * 2 * sizeof(*v), "soak samples");
                if (!grown) {
                    free(v);
                    return NULL;
                }
                v = grown;
                cap *= 2;
            }
            if (soak_parse_line(line, &v[*n]))
                (*n)++;
            else
                (*malformed)++;
        }
        line = nl ? nl + 1 : NULL;
    }
    return v;
}

static bool soak_restart_evidence_missing(const struct soak_sample *s)
{
    return s->nrestarts.kind != EJ_NUM || s->nrestarts.n < 0 ||
           s->aet.kind != EJ_NUM || s->aet.n <= 0 || s->aet.n > s->ts;
}

static void soak_scan_restarts(const struct soak_sample *s, size_t i,
                               struct soak_stats *st, int64_t *prev_nr,
                               int64_t *prev_aet, bool *have_prev_nr,
                               bool *have_prev_aet)
{
    if (soak_restart_evidence_missing(&s[i])) {
        st->restart_unknown++;
        return;
    }
    int64_t r = s[i].nrestarts.n, a = s[i].aet.n;
    if (!st->have_nr) {
        st->have_nr = true;
        st->nr_first = r;
    }
    st->nr_last = r;
    if (*have_prev_nr) {
        bool jumped = *have_prev_aet && a > *prev_aet && a - *prev_aet > 5;
        if (r < *prev_nr || (jumped && r == *prev_nr))
            st->op++;
        else if (jumped && r > *prev_nr)
            st->ambiguous += r - *prev_nr;
    }
    *prev_nr = r;
    *have_prev_nr = true;
    *prev_aet = a;
    *have_prev_aet = true;
}

static void soak_scan_posture(const struct soak_sample *s, struct soak_stats *st)
{
    if (s->soak_h.kind != EJ_NUM)
        st->soak_null++;
    else if (s->zd_h.kind != EJ_NUM)
        st->zd_null++;
    if (s->sec_review)
        st->review++;
    if (!s->sec_known)
        st->unknown++;
    if (s->sec_known && !s->sec_ok)
        st->sec_gap++;
    if (s->ok && s->sec_ok)
        st->eligible++;
}

static void soak_scan_gap(const struct soak_sample *s, struct soak_stats *st)
{
    if (!s->ok || s->gap.kind != EJ_NUM)
        return;
    st->ok_cnt++;
    st->gap0 += s->gap.n == 0 && s->soak_h.kind == EJ_NUM &&
                s->zd_h.kind == EJ_NUM && s->soak_h.n == s->zd_h.n;
    st->gapgt0 += s->gap.n > 0;
    if (!st->have_max_gap || s->gap.n > st->max_gap)
        st->max_gap = s->gap.n;
    st->have_max_gap = true;
}

static bool soak_gap_exceeds_limit(const struct soak_sample *s)
{
    if (s->gap.kind == EJ_NUM && (s->gap.n < -1 || s->gap.n > 1))
        return true;
    if (s->soak_h.kind != EJ_NUM || s->zd_h.kind != EJ_NUM)
        return false;
    int64_t a = s->soak_h.n, b = s->zd_h.n;
    /* Subtract the smaller height in unsigned arithmetic to avoid overflow. */
    uint64_t distance = a < b ? (uint64_t)b - (uint64_t)a : (uint64_t)a - (uint64_t)b;
    return distance > 1;
}

static void soak_scan_identity(const char *id, struct soak_identity *identity)
{
    if (!id[0])
        return;
    identity->known++;
    if (!identity->first[0])
        memcpy(identity->first, id, sizeof(identity->first));
    else if (strcmp(id, identity->first) != 0)
        identity->changed++;
}

static void soak_scan_one(const struct soak_sample *s, struct soak_stats *st)
{
    soak_scan_posture(s, st);
    st->invalid_pairs += s->invalid_pair;
    soak_scan_gap(s, st);
    st->wide_gap += soak_gap_exceeds_limit(s);
    st->hash_mismatch += s->hashes == SOAK_HASH_MISMATCH;
    st->hash_incomplete += s->hashes == SOAK_HASH_INCOMPLETE;
    st->source_reported |= s->source_reported;
    soak_scan_identity(s->bin, &st->bin);
    soak_scan_identity(s->source, &st->source);
    if (s->rss.kind == EJ_NUM) {
        if (!st->have_rss)
            st->rss_first = s->rss.n;
        st->have_rss = true;
        st->rss_last = s->rss.n;
    }
}

static bool soak_timestamp_delta(int64_t later, int64_t earlier, int64_t *delta)
{
    if (earlier < 0 && later > INT64_MAX + earlier)
        return false;
    if (earlier > 0 && later < INT64_MIN + earlier)
        return false;
    *delta = later - earlier;
    return true;
}

static bool soak_scan(const struct soak_sample *s, size_t i0, size_t n,
                      struct soak_stats *st)
{
    int64_t prev_nr = 0, prev_aet = 0;
    bool have_prev_nr = false, have_prev_aet = false;
    memset(st, 0, sizeof(*st));
    st->cnt = (int64_t)(n - i0);
    if (!soak_timestamp_delta(s[n - 1].ts, s[i0].ts, &st->covered_sec))
        return false;
    for (size_t i = i0; i < n; i++) {
        int64_t hole = 0;
        if (i > i0 && !soak_timestamp_delta(s[i].ts, s[i - 1].ts, &hole))
            return false;
        if (hole > st->hole_max)
            st->hole_max = hole;
        soak_scan_one(&s[i], st);
        soak_scan_restarts(s, i, st, &prev_nr, &prev_aet, &have_prev_nr,
                           &have_prev_aet);
    }
    return true;
}

/* First window sample: the first at or after the cutoff before the last. */
static size_t soak_window_start(const struct soak_sample *s, size_t n,
                                int64_t window_hours)
{
    int64_t seconds = window_hours * 3600;
    int64_t cutoff = s[n - 1].ts;
    cutoff = cutoff < INT64_MIN + seconds ? INT64_MIN : cutoff - seconds;
    cutoff = cutoff < INT64_MIN + ZCL_SOAK_WINDOW_SLACK_SEC ? INT64_MIN :
        cutoff - ZCL_SOAK_WINDOW_SLACK_SEC;
    size_t i0 = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i].ts < cutoff)
            i0 = i + 1;
        else
            break;
    }
    return i0 >= n ? n - 1 : i0;
}

/* The criterion ladder after the identity checks. */
static void soak_ladder_liveness(const struct soak_stats *st,
                                 struct zcl_judge_result *out, double gap0_pct)
{
    int64_t cnt = st->cnt;
    if (st->op > 0)
        ej_verdictf(out, "NOT_MET", "operator_intervention_detected_x%lld",
                 (long long)st->op);
    else if (st->review > 0)
        ej_verdictf(out, "NOT_MET", "security_review_required_in_%lld_of_%lld_samples",
                 (long long)st->review, (long long)cnt);
    else if (st->hole_max > ZCL_SOAK_HOLE_THRESHOLD_SEC)
        ej_verdictf(out, "NOT_MET", "sampling_hole_%llds_gt_%ds",
                 (long long)st->hole_max, ZCL_SOAK_HOLE_THRESHOLD_SEC);
    else if (st->soak_null * 100 > cnt * (100 - ZCL_SOAK_GAP0_MIN_PCT))
        ej_verdictf(out, "NOT_MET", "soak_unreachable_in_%lld_of_%lld_samples",
                 (long long)st->soak_null, (long long)cnt);
    else if (st->invalid_pairs > 0)
        ej_verdictf(out, "INSUFFICIENT", "invalid_height_pair_in_%lld_of_%lld_samples",
                    (long long)st->invalid_pairs, (long long)cnt);
    else if (st->ok_cnt * 100 < cnt * 90)
        ej_verdictf(out, "INSUFFICIENT", "oracle_coverage_thin_ok_%lld_of_%lld",
                 (long long)st->ok_cnt, (long long)cnt);
    else if (gap0_pct < ZCL_SOAK_GAP0_MIN_PCT)
        ej_verdictf(out, "NOT_MET", "gap_nonzero_in_%lld_of_%lld_ok_samples",
                 (long long)(st->ok_cnt - st->gap0), (long long)st->ok_cnt);
}

static void soak_ladder_window(const struct soak_stats *st, int64_t window_hours,
                               struct zcl_judge_result *out)
{
    int64_t cnt = st->cnt, need = window_hours * 3600;
    if (cnt < 2)
        ej_verdictf(out, "INSUFFICIENT", "too_few_samples");
    else if (st->covered_sec < need - ZCL_SOAK_WINDOW_SLACK_SEC)
        ej_verdictf(out, "INSUFFICIENT", "window_short_%llds_lt_%llds_slack%ds",
                 (long long)st->covered_sec, (long long)need,
                 ZCL_SOAK_WINDOW_SLACK_SEC);
    else if (st->bin.changed > 0)
        ej_verdictf(out, "NOT_MET",
                 "binary_identity_changed_in_%lld_of_%lld_identity_samples",
                 (long long)st->bin.changed, (long long)st->bin.known);
    else if (st->source.changed > 0)
        ej_verdictf(out, "NOT_MET", "source_identity_changed_in_%lld_of_%lld_identity_samples",
                 (long long)st->source.changed, (long long)st->source.known);
    else if (st->wide_gap > 0)
        ej_verdictf(out, "NOT_MET", "absolute_gap_gt_1_in_%lld_of_%lld_samples",
                 (long long)st->wide_gap, (long long)cnt);
    else if (st->hash_mismatch > 0)
        ej_verdictf(out, "NOT_MET", "equal_height_hash_mismatch_in_%lld_of_%lld_samples",
                 (long long)st->hash_mismatch, (long long)cnt);
}

static void soak_ladder_evidence(const struct soak_stats *st,
                                 struct zcl_judge_result *out, double gap0_pct)
{
    int64_t cnt = st->cnt;
    if (st->unknown > 0)
        ej_verdictf(out, "INSUFFICIENT", "security_posture_unknown_in_%lld_of_%lld_samples",
                 (long long)st->unknown, (long long)cnt);
    else if (st->sec_gap > 0)
        ej_verdictf(out, "NOT_MET", "security_posture_gap_in_%lld_of_%lld_samples",
                 (long long)st->sec_gap, (long long)cnt);
    else if (st->restart_unknown > 0)
        ej_verdictf(out, "INSUFFICIENT", "restart_evidence_unknown_in_%lld_of_%lld_samples",
                    (long long)st->restart_unknown, (long long)cnt);
    else if (st->bin.known != cnt)
        ej_verdictf(out, "INSUFFICIENT", "binary_identity_unknown_in_%lld_of_%lld_samples",
                 (long long)(cnt - st->bin.known), (long long)cnt);
    else if (st->source_reported && st->source.known != cnt)
        ej_verdictf(out, "INSUFFICIENT", "source_identity_unknown_in_%lld_of_%lld_samples",
                 (long long)(cnt - st->source.known), (long long)cnt);
    else if (st->hash_incomplete > 0)
        ej_verdictf(out, "INSUFFICIENT", "block_hash_evidence_incomplete_in_%lld_of_%lld_samples",
                 (long long)st->hash_incomplete, (long long)cnt);
    else
        ej_verdictf(out, "MET", "covered_%.1fh_hole_max_%llds_gap0_%.2fpct",
                 (double)st->covered_sec / 3600.0, (long long)st->hole_max,
                 gap0_pct);
}

static void soak_render(const struct soak_stats *st, const struct soak_sample *s,
                        size_t n, size_t i0, size_t file_n, int64_t malformed,
                        const struct zcl_soak_judge_opts *o,
                        struct zcl_judge_result *out)
{
    int64_t last = s[n - 1].ts;
    out->covered_hours = (double)st->covered_sec / 3600.0;
    ej_cat(out, "soak-evidence: judge window_hours=%lld file=%s file_samples=%zu window_samples=%lld malformed=%lld\n",
           (long long)o->window_hours, o->file, file_n, (long long)st->cnt,
           (long long)malformed);
    ej_cat(out, "soak-evidence: window_covered_hours=%.3f window_covered_sec=%lld first_ts=%lld last_ts=%lld last_sample_age_sec=%lld allow_stale=%d\n",
           (double)st->covered_sec / 3600.0, (long long)st->covered_sec,
           (long long)s[i0].ts, (long long)last, (long long)out->newest_age_sec,
           o->allow_stale ? 1 : 0);
    ej_cat(out, "soak-evidence: max_sampling_hole_sec=%lld hole_threshold_sec=%d\n",
           (long long)st->hole_max, ZCL_SOAK_HOLE_THRESHOLD_SEC);
}

static void soak_render_counts(const struct soak_stats *st,
                               struct zcl_judge_result *out, double gap0_pct)
{
    char restarts[32] = "null", max_gap[32] = "null";
    char rss_first[32] = "null", rss_last[32] = "null";
    if (st->have_nr)
        (void)snprintf(restarts, sizeof(restarts), "%lld",
                       (long long)(st->nr_last - st->nr_first));
    if (st->have_max_gap)
        (void)snprintf(max_gap, sizeof(max_gap), "%lld", (long long)st->max_gap);
    if (st->have_rss) {
        (void)snprintf(rss_first, sizeof(rss_first), "%lld", (long long)st->rss_first);
        (void)snprintf(rss_last, sizeof(rss_last), "%lld", (long long)st->rss_last);
    }
    ej_cat(out, "soak-evidence: restarts_in_window=%s ambiguous_restarts=%lld operator_interventions=%lld (NRestarts delta; in-binary watchdog self-recycles count as AUTONOMOUS recovery \xe2\x80\x94 count reported, the criterion text decides; ambiguous = restarts in AET-jump intervals where a manual reset-then-climb is indistinguishable at hourly sampling resolution; strict soak_harness math counts ANY observed downtime as FAIL_CRASH)\n",
           restarts, (long long)st->ambiguous, (long long)st->op);
    ej_cat(out, "soak-evidence: ok_samples=%lld/%lld soak_null_samples=%lld zd_null_samples=%lld samples_with_gap_gt0=%lld max_gap=%s gap0_pct=%.2f\n",
           (long long)st->ok_cnt, (long long)st->cnt, (long long)st->soak_null,
           (long long)st->zd_null, (long long)st->gapgt0, max_gap, gap0_pct);
    ej_cat(out, "soak-evidence: window_eligible_samples=%lld/%lld security_review_required_samples=%lld security_posture_unknown_samples=%lld security_posture_gap_samples=%lld\n",
           (long long)st->eligible, (long long)st->cnt, (long long)st->review,
           (long long)st->unknown, (long long)st->sec_gap);
    ej_cat(out, "soak-evidence: rss_first_kb=%s rss_last_kb=%s\n", rss_first, rss_last);
    ej_cat(out, "soak-evidence: binary_identity_samples=%lld/%lld distinct_beyond_first=%lld identity=%s\n",
           (long long)st->bin.known, (long long)st->cnt, (long long)st->bin.changed,
           st->bin.first[0] ? st->bin.first : "null");
}

/* Keep the observed history in ledger order, including samples exactly at now. */
static size_t soak_observed_samples(struct soak_sample *samples, size_t count, int64_t now)
{
    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        if (samples[i].ts > now) continue;
        if (used != i) samples[used] = samples[i];
        used++;
    }
    return used;
}

static bool soak_judge_samples(const struct zcl_soak_judge_opts *o,
                               struct soak_sample *s, size_t n,
                               int64_t malformed, struct zcl_judge_result *out)
{
    struct soak_stats st;
    int64_t now = o->now_supplied ? o->now_unix : ej_now(o->now_unix);
    const size_t file_n = n;
    n = soak_observed_samples(s, file_n, now);
    if (file_n != n)
        ej_cat(out, "soak-evidence: ignored_future_samples=%zu\n", file_n - n);
    size_t i0;
    double gap0_pct;
    if (n == 0) {
        ej_cat(out, "soak-evidence: judge window_hours=%lld file=%s file_samples=%zu malformed=%lld\n",
               (long long)o->window_hours, o->file, file_n, (long long)malformed);
        ej_verdictf(out, "INSUFFICIENT", file_n ? "all_samples_in_future" : "empty_log");
        ej_finish(out, "soak-evidence");
        return true;
    }
    i0 = soak_window_start(s, n, o->window_hours);
    if (!soak_timestamp_delta(now, s[n - 1].ts, &out->newest_age_sec) ||
        !soak_scan(s, i0, n, &st)) {
        ej_verdictf(out, "INSUFFICIENT", "timestamp_difference_out_of_range");
        ej_finish(out, "soak-evidence");
        return true;
    }
    gap0_pct = st.ok_cnt > 0 ? 100.0 * (double)st.gap0 / (double)st.ok_cnt : 0.0;
    soak_render(&st, s, n, i0, file_n, malformed, o, out);
    soak_render_counts(&st, out, gap0_pct);
    soak_ladder_window(&st, o->window_hours, out);
    if (!out->verdict[0])
        soak_ladder_liveness(&st, out, gap0_pct);
    if (!out->verdict[0])
        soak_ladder_evidence(&st, out, gap0_pct);
    if (strcmp(out->verdict, "MET") == 0 && !o->allow_stale &&
        out->newest_age_sec > ZCL_SOAK_HOLE_THRESHOLD_SEC)
        ej_verdictf(out, "INSUFFICIENT", "stale_evidence_age_%llds",
                 (long long)out->newest_age_sec);
    ej_finish(out, "soak-evidence");
    return true;
}

bool zcl_soak_judge(const struct zcl_soak_judge_opts *opts,
                    struct zcl_judge_result *out)
{
    struct soak_sample *samples;
    size_t len = 0, n = 0;
    int64_t malformed = 0;
    char *buf;
    bool ok;
    if (!opts || !opts->file || !out || opts->window_hours < 0 ||
        opts->window_hours > ZCL_SOAK_WINDOW_HOURS_MAX)
        return false;
    memset(out, 0, sizeof(*out));
    buf = ej_slurp(opts->file, SOAK_FILE_MAX, &len);
    if (!buf || memchr(buf, '\0', len)) {
        ej_cat(out, "soak-evidence: judge window_hours=%lld file=%s file_samples=0\n",
               (long long)opts->window_hours, opts->file);
        ej_verdictf(out, "INSUFFICIENT", buf ? "embedded_nul_in_evidence_file" :
                    "no_evidence_file");
        ej_finish(out, "soak-evidence");
        ok = true;
    } else {
        samples = soak_parse(buf, &n, &malformed);
        ok = samples != NULL && soak_judge_samples(opts, samples, n, malformed, out);
        free(samples);
    }
    free(buf);
    return ok;
}

/* Never choose by verdict or age. An empty or unreadable collector ledger
 * must not be masked by a passing week in the previous location. */
static bool soak_default_file(char *path, size_t cap)
{
    const char *dir = getenv("ZCL_SOAK_EVIDENCE_DIR");
    if (dir && dir[0]) {
        int n = snprintf(path, cap, "%s/evidence.jsonl", dir);
        return n > 0 && (size_t)n < cap;
    }
    const char *home = getenv("HOME");
    if (!home || !home[0]) return false;
    int n = snprintf(path, cap, "%s/.local/state/z23-soak-evidence", home);
    if (n <= 0 || (size_t)n >= cap) return false;
    if (platform_private_path_absent(path)) {
        n = snprintf(path, cap, "%s/.local/state/zclassic23-soak-evidence/evidence.jsonl", home);
        if (n <= 0 || (size_t)n >= cap) return false;
        if (!platform_private_path_absent(path)) return true;
    }
    n = snprintf(path, cap, "%s/.local/state/z23-soak-evidence/evidence.jsonl", home);
    return n > 0 && (size_t)n < cap;
}

bool zcl_soak_judge_defaults(struct zcl_soak_judge_opts *opts, char *path,
                             size_t cap, char *err, size_t err_cap)
{
    int64_t now = 0;
    memset(opts, 0, sizeof(*opts));
    opts->window_hours = ZCL_SOAK_WINDOW_HOURS;
    if (ej_env_int("ZCL_SOAK_NOW", getenv("ZCL_SOAK_NOW"), &now, err, err_cap) < 0)
        return false;
    opts->now_unix = now;
    const char *supplied = getenv("ZCL_SOAK_NOW");
    opts->now_supplied = supplied && supplied[0];
    if (path && !soak_default_file(path, cap)) {
        (void)snprintf(err, err_cap, "soak evidence path unavailable or too long");
        return false;
    }
    opts->file = path;
    return true;
}
