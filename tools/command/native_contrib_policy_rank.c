/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse open jobs and rank the next ten by mission ROI.
 *          Caller memory only. */
#include "native_contrib_policy_sim_priv.h"

#include "command/native_contrib_roi_freshness.h"

#include <stdio.h>

static const char k_diff[] = {'S', 'M', 'L'};

static int ps_id_ok(const char *s)
{
    size_t i, n = s ? strlen(s) : 0;
    if (n < 1 || n > ZCL_CONTRIB_POLICY_ID_MAX) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return 0;
    }
    return 1;
}

static int ps_diff_of(const char *s)
{
    if (!s || s[1] != '\0') return -1;
    if (s[0] == 'S') return ZCL_CONTRIB_DIFF_S;
    if (s[0] == 'M') return ZCL_CONTRIB_DIFF_M;
    if (s[0] == 'L') return ZCL_CONTRIB_DIFF_L;
    return -1;
}

static int ps_line(const char *text, size_t n, size_t *at, char *line, size_t cap)
{
    size_t i = *at, k = 0;
    if (i >= n) return 0;
    while (i < n && text[i] != '\n') {
        unsigned char c = (unsigned char)text[i];
        if (c == 0 || k + 1 >= cap) return -1;
        line[k++] = text[i++];
    }
    if (i < n && text[i] == '\n') i++;
    if (k && line[k - 1] == '\r') k--;
    line[k] = '\0';
    *at = i;
    return 1;
}

static bool ps_opt_u32(const struct json_value *root, const char *key,
                       uint32_t *slot, uint32_t max)
{
    if (!json_get(root, key)) return true;
    return zcl_ps_u32(root, key, slot, max);
}

static const char *ps_str_field(const struct json_value *root, const char *key)
{
    const struct json_value *v = json_get(root, key);
    if (!v || v->type != JSON_STR) return NULL;
    return json_get_str(v);
}

static bool ps_job_take(const struct json_value *root,
                        struct zcl_contrib_policy_job *job)
{
    const char *id_s = ps_str_field(root, "card_id");
    const char *area_s = ps_str_field(root, "area");
    const char *diff_s = ps_str_field(root, "difficulty");
    int area = area_s ? zcl_ps_area_n(area_s, strlen(area_s)) : -1;
    int diff = ps_diff_of(diff_s);
    uint32_t needle = 0, land = 10000, tokens = 2500, cont = 0;
    if (!ps_id_ok(id_s) || area < 0 || diff < 0) return false;
    if (!zcl_ps_u32(root, "needle", &needle, 100000u)) return false;
    if (!ps_opt_u32(root, "land_bps", &land, 100000u)) return false;
    if (!ps_opt_u32(root, "est_tokens", &tokens, 500000u)) return false;
    if (!ps_opt_u32(root, "contention_bps", &cont, 30000u)) return false;
    memcpy(job->card_id, id_s, strlen(id_s) + 1);
    job->area = (enum zcl_contrib_area)area;
    job->difficulty = (enum zcl_contrib_difficulty)diff;
    job->needle = needle;
    job->land_bps = land;
    job->est_tokens = tokens;
    job->contention_bps = cont;
    /* Schema allows 0. A zero estimate is a Tier-0 pure-CPU job. */
    if (tokens == 0) job->role_bit = ZCL_CONTRIB_ROLE_BUILD_VERIFY;
    return true;
}

static bool ps_job_line(const char *line, struct zcl_contrib_policy_job *job,
                        char *err, size_t err_cap)
{
    struct json_value root;
    bool ok;
    json_init(&root);
    memset(job, 0, sizeof *job);
    if (!json_read(&root, line, strlen(line))) {
        json_free(&root);
        return zcl_ps_fail(err, err_cap, "bad_job");
    }
    ok = ps_job_take(&root, job);
    json_free(&root);
    return ok ? true : zcl_ps_fail(err, err_cap, "bad_job");
}

bool zcl_contrib_policy_parse_jobs(const char *text, size_t n,
                                   struct zcl_contrib_policy_job *out,
                                   size_t max_out, size_t *out_n,
                                   char *err, size_t err_cap)
{
    size_t at = 0, count = 0, i;
    if (out_n) *out_n = 0;
    if (!text || !out || !out_n || max_out == 0)
        return zcl_ps_fail(err, err_cap, "bad_args");
    while (at < n) {
        char line[512];
        int got = ps_line(text, n, &at, line, sizeof line);
        if (got < 0) return zcl_ps_fail(err, err_cap, "bad_job");
        if (got == 0) break;
        if (line[0] == '\0') continue;
        if (count >= max_out || count >= ZCL_CONTRIB_POLICY_JOBS_MAX)
            return zcl_ps_fail(err, err_cap, "too_many");
        if (!ps_job_line(line, &out[count], err, err_cap)) return false;
        for (i = 0; i < count; i++)
            if (strcmp(out[i].card_id, out[count].card_id) == 0)
                return zcl_ps_fail(err, err_cap, "dup_card");
        count++;
    }
    *out_n = count;
    return true;
}

static int ps_score(const struct zcl_contrib_compiled_mission_plan *plan,
                    const struct zcl_contrib_policy_job *job, uint32_t *score)
{
    uint32_t urg, bit;
    if ((unsigned)job->area >= ZCL_CONTRIB_AREA_COUNT) return 0;
    if ((unsigned)job->difficulty >= 3u) return 0;
    if (plan->area_weights_bps[job->area] == 0) return 0;
    bit = 1u << (unsigned)job->difficulty;
    if ((plan->effective_difficulty_mask & bit) == 0) return 0;
    if (job->role_bit != 0 && (plan->effective_role_mask & job->role_bit) == 0)
        return 0;
    urg = 5000u + plan->area_weights_bps[job->area];
    if (urg > 20000u) urg = 20000u;
    *score = zcl_contrib_compute_roi_score(job->needle, urg, job->land_bps,
                                           job->est_tokens, job->contention_bps);
    return 1;
}

static int ps_before(const struct zcl_contrib_policy_job *a, uint32_t sa,
                     const struct zcl_contrib_policy_job *b, uint32_t sb)
{
    if (sa != sb) return sa > sb;
    return strcmp(a->card_id, b->card_id) < 0;
}

static void ps_pick(struct zcl_contrib_policy_pick *dst,
                    const struct zcl_contrib_compiled_mission_plan *plan,
                    const struct zcl_contrib_policy_job *job, uint32_t score)
{
    const char *area = zcl_ps_areas[job->area];
    int wr;
    memset(dst, 0, sizeof *dst);
    memcpy(dst->card_id, job->card_id, strlen(job->card_id) + 1);
    memcpy(dst->area, area, strlen(area) + 1);
    dst->difficulty[0] = k_diff[job->difficulty];
    dst->difficulty[1] = '\0';
    dst->roi_score = score;
    wr = snprintf(dst->reason, sizeof dst->reason, "weight=%u",
                  (unsigned)plan->area_weights_bps[job->area]);
    if (wr < 0 || (size_t)wr >= sizeof dst->reason) dst->reason[0] = '\0';
}

static void ps_order(const struct zcl_contrib_policy_job *jobs, uint32_t *score,
                     size_t *idx, size_t n_el)
{
    size_t i, j;
    for (i = 1; i < n_el; i++) {
        size_t id = idx[i];
        uint32_t sc = score[i];
        j = i;
        while (j > 0 &&
               ps_before(&jobs[id], sc, &jobs[idx[j - 1]], score[j - 1])) {
            idx[j] = idx[j - 1];
            score[j] = score[j - 1];
            j--;
        }
        idx[j] = id;
        score[j] = sc;
    }
}

bool zcl_contrib_policy_rank(const struct zcl_contrib_compiled_mission_plan *plan,
                             const struct zcl_contrib_policy_job *jobs, size_t n,
                             struct zcl_contrib_policy_pick *top, size_t max_top,
                             size_t *out_n)
{
    uint32_t score[ZCL_CONTRIB_POLICY_JOBS_MAX];
    size_t idx[ZCL_CONTRIB_POLICY_JOBS_MAX];
    size_t n_el = 0, i, keep;
    if (out_n) *out_n = 0;
    if (!plan || !jobs || !top || !out_n) return false;
    if (n > ZCL_CONTRIB_POLICY_JOBS_MAX || max_top == 0) return false;
    for (i = 0; i < n; i++) {
        uint32_t s = 0;
        if (!ps_score(plan, &jobs[i], &s)) continue;
        score[n_el] = s;
        idx[n_el] = i;
        n_el++;
    }
    ps_order(jobs, score, idx, n_el);
    keep = n_el < max_top ? n_el : max_top;
    if (keep > ZCL_CONTRIB_POLICY_TOP) keep = ZCL_CONTRIB_POLICY_TOP;
    for (i = 0; i < keep; i++)
        ps_pick(&top[i], plan, &jobs[idx[i]], score[i]);
    *out_n = keep;
    return true;
}

size_t zcl_contrib_policy_weight_summary(const struct zcl_contrib_policy_doc *doc,
                                         const char *source, char *buf, size_t cap)
{
    size_t n = 0, i;
    int wr;
    if (!doc || !buf || cap < 64) return 0;
    wr = snprintf(buf, cap,
                  "source=%s preset=%s paused=%d budget=%u role_mask=%u deny=%s\n",
                  source ? source : "", doc->preset, doc->paused,
                  doc->daily_token_budget, doc->role_mask, doc->deny);
    if (wr < 0 || (size_t)wr >= cap) return 0;
    n = (size_t)wr;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        wr = snprintf(buf + n, cap - n, "%-20s %u\n", zcl_ps_areas[i],
                      (unsigned)doc->weights[i]);
        if (wr < 0 || (size_t)wr >= cap - n) return 0;
        n += (size_t)wr;
    }
    return n;
}

size_t zcl_contrib_policy_card_summary(const struct zcl_contrib_policy_pick *picks,
                                       size_t n, char *buf, size_t cap)
{
    size_t used = 0, i;
    int wr;
    if (!buf || cap < 80) return 0;
    wr = snprintf(buf, cap, "%-16s %-20s %s %10s  %s\n",
                  "card_id", "area", "diff", "roi_score", "reason");
    if (wr < 0 || (size_t)wr >= cap) return 0;
    used = (size_t)wr;
    for (i = 0; i < n; i++) {
        wr = snprintf(buf + used, cap - used, "%-16s %-20s %s %10u  %s\n",
                      picks[i].card_id, picks[i].area, picks[i].difficulty,
                      picks[i].roi_score, picks[i].reason);
        if (wr < 0 || (size_t)wr >= cap - used) return 0;
        used += (size_t)wr;
    }
    return used;
}
