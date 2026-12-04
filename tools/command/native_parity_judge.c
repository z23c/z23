/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Judge the trailing window of hourly Z23 vs. zclassicd parity
 *          samples, anchored at the newest timestamp. Coarse samples compare
 *          block hashes. Exact samples also compare UTXO SHA3 commitments at
 *          the sampled block. Any supplied candidate SHA256 must stay stable
 *          across the window, including across gaps in identity reporting.
 *
 * It reuses the C6 hole threshold, window slack and 90 % reachability.
 * Disagreements and malformed evidence refuse the window. Observation
 * shortfalls (short window, hole, thin samples, stale tail) are INSUFFICIENT. */

#include "native_evidence_judge_util.h"

#include "base/hex.h"
#include "json/json.h"

#include <stdlib.h>
#include <string.h>

#define PAR_FILE_MAX ((size_t)1 << 30)
#define PAR_DIGEST_BYTES 32

struct par_stats {
    int64_t cnt, ok_cnt, exact_cnt, coarse_cnt, hole_max, first_ts, prev_ts;
    bool have_candidate;
    uint8_t candidate[PAR_DIGEST_BYTES];
};

static bool par_duplicate_field(const struct json_value *row)
{
    for (size_t i = 0; i < row->num_children; i++)
        for (size_t j = 0; j < i; j++)
            if (strcmp(row->keys[i], row->keys[j]) == 0)
                return true;
    return false;
}

/* Use the maximum timestamp even if repeated, so an older duplicate cannot
 * hide a row from the window's duplicate-field check. */
static int64_t par_row_ts(const struct json_value *row)
{
    int64_t ts = -1;
    if (row->type != JSON_OBJ)
        return ts;
    for (size_t i = 0; i < row->num_children; i++) {
        const struct json_value *v = &row->children[i];
        if (strcmp(row->keys[i], "ts") == 0 && v->type == JSON_INT && v->val.i > ts)
            ts = v->val.i;
    }
    return ts;
}

static const char *par_hex(const struct json_value *field, uint8_t *digest)
{
    const char *s = json_get_str(field);
    return zcl_hex_decode(s, digest, PAR_DIGEST_BYTES) ? s : NULL;
}

static void par_malformed(struct zcl_judge_result *out, const char *field)
{
    ej_verdictf(out, "NOT_MET", "malformed_parity_sample_%s", field);
}

static bool par_candidate(const struct json_value *row, int64_t height,
                          struct par_stats *st, struct zcl_judge_result *out)
{
    const struct json_value *field = json_get(row, "candidate_sha256");
    uint8_t digest[PAR_DIGEST_BYTES];
    if (!field)
        return true;
    if (!par_hex(field, digest)) {
        par_malformed(out, "candidate_sha256");
        return false;
    }
    if (st->have_candidate && memcmp(st->candidate, digest, sizeof(digest)) != 0) {
        ej_verdictf(out, "NOT_MET", "candidate_sha256_changed_height_%lld",
                    (long long)height);
        return false;
    }
    memcpy(st->candidate, digest, sizeof(digest));
    st->have_candidate = true;
    return true;
}

/* A missing marker permits either a coarse row or a complete commitment pair.
 * An explicit exact result must carry both 32-byte commitments. */
static void par_commitments(const struct json_value *row, int64_t height,
                            bool ok, struct par_stats *st,
                            struct zcl_judge_result *out)
{
    const struct json_value *tier = json_get(row, "exact_tier");
    const struct json_value *local = json_get(row, "local_utxo_sha3");
    const struct json_value *oracle = json_get(row, "oracle_utxo_sha3");
    if (!tier && !local && !oracle) {
        st->coarse_cnt += ok;
        return;
    }

    const char *tag = json_get_str(tier);
    bool claimed_mismatch = strcmp(tag, "mismatch") == 0;
    uint8_t a[PAR_DIGEST_BYTES], b[PAR_DIGEST_BYTES];
    const char *ours = par_hex(local, a);
    const char *theirs = par_hex(oracle, b);
    if (!ok || (tier && !claimed_mismatch && strcmp(tag, "match") != 0)) {
        par_malformed(out, "exact_tier");
        return;
    }
    if (!ours || !theirs) {
        par_malformed(out, !ours ? "local_utxo_sha3" : "oracle_utxo_sha3");
        return;
    }
    if (memcmp(a, b, sizeof(a)) != 0 || claimed_mismatch) {
        ej_verdictf(out, "NOT_MET", "utxo_sha3_mismatch_height_%lld_ours_%s_oracle_%s",
                    (long long)height, ours, theirs);
        return;
    }
    st->exact_cnt++;
}

static void par_block_mismatch(struct zcl_judge_result *out, int64_t height,
                                const char *ours, const char *theirs)
{
    ej_verdictf(out, "NOT_MET", "parity_mismatch_height_%lld_ours_%s_oracle_%s",
                (long long)height, ours ? ours : "null", theirs ? theirs : "null");
}

static bool par_block(const struct json_value *row, int64_t height, bool ok,
                      struct zcl_judge_result *out)
{
    const struct json_value *local = json_get(row, "our_hash");
    const struct json_value *oracle = json_get(row, "oracle_hash");
    const struct json_value *match = json_get(row, "match");
    uint8_t a[PAR_DIGEST_BYTES], b[PAR_DIGEST_BYTES];
    const char *ours = par_hex(local, a);
    const char *theirs = par_hex(oracle, b);
    if ((!ours && (ok || !json_is_null(local))) ||
        (!theirs && (ok || !json_is_null(oracle)))) {
        par_malformed(out, "block_hash");
        return false;
    }
    if (match && match->type == JSON_BOOL) {
        if (!match->val.b || (ours && theirs && memcmp(a, b, sizeof(a)) != 0)) {
            par_block_mismatch(out, height, ours, theirs);
            return false;
        }
    } else if (ok || !json_is_null(match)) {
        par_malformed(out, "match");
        return false;
    }
    return true;
}

static void par_scan_sample(const struct json_value *row, int64_t ts,
                            struct par_stats *st, struct zcl_judge_result *out)
{
    if (st->cnt == 0)
        st->first_ts = ts;
    else if (ts - st->prev_ts > st->hole_max)
        st->hole_max = ts - st->prev_ts;
    st->prev_ts = ts;
    st->cnt++;

    if (par_duplicate_field(row)) {
        ej_verdictf(out, "NOT_MET", "duplicate_parity_field_ts_%lld", (long long)ts);
        return;
    }
    const struct json_value *reach = json_get(row, "ok");
    const struct json_value *height_field = json_get(row, "height");
    int64_t height = height_field && height_field->type == JSON_INT ? height_field->val.i : -1;
    if (!reach || reach->type != JSON_BOOL || (reach->val.b && height < 0)) {
        par_malformed(out, "ok_or_height");
        return;
    }
    bool ok = reach->val.b;
    if (!par_candidate(row, height, st, out) || !par_block(row, height, ok, out))
        return;

    st->ok_cnt += ok;
    par_commitments(row, height, ok, st, out);
}

/* Blank lines are harmless. A malformed row cannot be placed in a window. */
static bool par_blank(const char *line)
{
    return line[strspn(line, " \t\r")] == '\0';
}

static int64_t par_last_ts(const char *buf, size_t len, struct zcl_judge_result *out)
{
    int64_t last = -1;
    for (size_t off = 0; off < len; off += strlen(buf + off) + 1) {
        const char *line = buf + off;
        if (par_blank(line))
            continue;
        struct json_value row = {0};
        int64_t ts = json_read(&row, line, strlen(line)) ? par_row_ts(&row) : -1;
        json_free(&row);
        if (ts < 0) {
            par_malformed(out, "json_or_timestamp");
            return -1;
        }
        if (ts > last)
            last = ts;
    }
    return last;
}

static void par_scan_window(const char *buf, size_t len, int64_t cutoff,
                            struct par_stats *st, struct zcl_judge_result *out)
{
    for (size_t off = 0; off < len; off += strlen(buf + off) + 1) {
        const char *line = buf + off;
        if (par_blank(line))
            continue;
        struct json_value row = {0};
        struct zcl_judge_result sample = {0};
        if (json_read(&row, line, strlen(line))) {
            int64_t ts = par_row_ts(&row);
            if (ts >= cutoff)
                par_scan_sample(&row, ts, st, &sample);
        } else {
            par_malformed(&sample, "json_or_timestamp");
        }
        json_free(&row);
        if (sample.verdict[0] && !out->verdict[0])
            ej_verdict(out, 1, sample.verdict, sample.reason);
    }
}

static void par_ladder(const struct par_stats *st, int64_t need_sec, int64_t age,
                       const struct zcl_soak_judge_opts *o,
                       struct zcl_judge_result *out)
{
    int64_t covered = st->cnt > 0 ? st->prev_ts - st->first_ts : 0;
    if (out->verdict[0])
        return;
    if (st->cnt < 2)
        ej_verdictf(out, "INSUFFICIENT", "too_few_samples");
    else if (covered < need_sec - ZCL_SOAK_WINDOW_SLACK_SEC)
        ej_verdictf(out, "INSUFFICIENT", "window_short_%llds_lt_%llds_slack%ds",
                (long long)covered, (long long)need_sec,
                ZCL_SOAK_WINDOW_SLACK_SEC);
    else if (st->hole_max > ZCL_SOAK_HOLE_THRESHOLD_SEC)
        ej_verdictf(out, "INSUFFICIENT", "sampling_hole_%llds_gt_%ds",
                (long long)st->hole_max, ZCL_SOAK_HOLE_THRESHOLD_SEC);
    else if (st->ok_cnt * 100 < st->cnt * 90)
        ej_verdictf(out, "INSUFFICIENT", "oracle_coverage_thin_ok_%lld_of_%lld",
                (long long)st->ok_cnt, (long long)st->cnt);
    else if (!o->allow_stale && age > ZCL_SOAK_HOLE_THRESHOLD_SEC)
        ej_verdictf(out, "INSUFFICIENT", "stale_evidence_age_%llds", (long long)age);
    else
        ej_verdictf(out, "MET", "covered_%.1fh_hole_max_%llds_zero_mismatch",
                (double)covered / 3600.0, (long long)st->hole_max);
}

static void par_judge_buf(const struct zcl_soak_judge_opts *o, char *buf,
                          size_t len, struct zcl_judge_result *out)
{
    struct par_stats st = {0};
    int64_t now = ej_now(o->now_unix), need = o->window_hours * 3600;
    if (memchr(buf, '\0', len)) {
        par_malformed(out, "embedded_nul");
        return;
    }
    for (size_t i = 0; i < len; i++)
        if (buf[i] == '\n')
            buf[i] = '\0';
    int64_t last = par_last_ts(buf, len, out);
    if (last < 0) {
        if (!out->verdict[0])
            ej_verdictf(out, "INSUFFICIENT", "empty_log");
        return;
    }
    int64_t cutoff = last > need ? last - need - ZCL_SOAK_WINDOW_SLACK_SEC : 0;
    par_scan_window(buf, len, cutoff, &st, out);
    out->covered_hours = (double)(st.prev_ts - st.first_ts) / 3600.0;
    out->newest_age_sec = now - last;
    ej_cat(out,
           "parity-evidence: judge window_hours=%lld file=%s window_samples=%lld "
           "ok_samples=%lld max_sampling_hole_sec=%lld exact_samples=%lld coarse_samples=%lld\n",
           (long long)o->window_hours, o->file, (long long)st.cnt,
           (long long)st.ok_cnt, (long long)st.hole_max,
           (long long)st.exact_cnt, (long long)st.coarse_cnt);
    par_ladder(&st, need, now - last, o, out);
}

bool zcl_parity_judge(const struct zcl_soak_judge_opts *opts,
                      struct zcl_judge_result *out)
{
    size_t len = 0;
    char *buf;
    if (!opts || !opts->file || !out)
        return false;
    memset(out, 0, sizeof(*out));
    if (opts->window_hours < 0 || opts->window_hours > ZCL_SOAK_WINDOW_HOURS_MAX) {
        ej_verdictf(out, "INSUFFICIENT", "invalid_window_hours");
    } else {
        buf = ej_slurp(opts->file, PAR_FILE_MAX, &len);
        if (!buf) {
            ej_verdictf(out, "INSUFFICIENT", "no_evidence_file");
        } else {
            par_judge_buf(opts, buf, len, out);
            free(buf);
        }
    }
    ej_finish(out, "parity-evidence");
    return true;
}
