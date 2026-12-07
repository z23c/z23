/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: token-tight ASCII brief for one volunteer attempt. */
#include "command/native_contrib_runner_priv.h"

#include <stdio.h>
#include <string.h>

struct bw {
    char *base;
    char *p;
    size_t left;
    int bad;
};

static const char *area_name(enum zcl_contrib_area area)
{
    static const char *const names[] = {
        "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
        "rest-api", "docs-claims", "win32-portability", "review-audit"
    };
    if ((unsigned)area >= ZCL_CONTRIB_AREA_COUNT) return NULL;
    return names[area];
}

static void bw_init(struct bw *w, char *out, size_t cap)
{
    w->base = out;
    w->p = out;
    w->left = cap;
    w->bad = cap < 1;
    if (cap) out[0] = '\0';
}

static void bw_s(struct bw *w, const char *s)
{
    size_t n;
    if (!w || w->bad || !s) return;
    n = strlen(s);
    if (n + 1 > w->left) {
        w->bad = 1;
        return;
    }
    memcpy(w->p, s, n);
    w->p += n;
    w->left -= n;
    *w->p = '\0';
}

static int field_ok(const char *s, size_t max)
{
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) {
        unsigned char c = (unsigned char)s[n];
        if (c < 0x20 || c > 0x7e) return 0;
        n++;
        if (n > max) return 0;
    }
    return n > 0;
}

static int emit_head(struct bw *w, const struct zcl_contrib_job *job)
{
    const char *area = area_name(job->area);
    if (!area) return 0;
    if (!field_ok(job->card_id, ZCL_CONTRIB_ID_MAX)) return 0;
    if (!field_ok(job->base_commit, 40)) return 0;
    if (!field_ok(job->test_group, ZCL_CONTRIB_ID_MAX)) return 0;
    if (!field_ok(job->summary, ZCL_CONTRIB_SUMMARY_MAX)) return 0;
    bw_s(w, "# Z23 Volunteer Brief\n\n");
    bw_s(w, "- card_id: ");
    bw_s(w, job->card_id);
    bw_s(w, "\n- area: ");
    bw_s(w, area);
    bw_s(w, "\n- base_commit: ");
    bw_s(w, job->base_commit);
    bw_s(w, "\n- test_group: ");
    bw_s(w, job->test_group);
    bw_s(w, "\n- summary: ");
    bw_s(w, job->summary);
    bw_s(w, "\n\n");
    return !w->bad;
}

static int emit_rows(struct bw *w, const char *title, const char *base,
                     size_t stride, size_t count, size_t maxn)
{
    size_t i;
    bw_s(w, title);
    for (i = 0; i < count; i++) {
        const char *s = base + i * stride;
        if (!field_ok(s, maxn)) return 0;
        bw_s(w, "- ");
        bw_s(w, s);
        bw_s(w, "\n");
    }
    bw_s(w, "\n");
    return !w->bad;
}

static int emit_rules(struct bw *w)
{
    bw_s(w, "## Hard Rules\n");
    bw_s(w, "- Pure C23 only.\n");
    bw_s(w, "- NO Python.\n");
    bw_s(w, "- Pure ASCII.\n");
    bw_s(w, "- No VLAs.\n");
    bw_s(w, "- No <stdckdint.h>.\n");
    bw_s(w, "- Edit ONLY owned_paths[].\n");
    bw_s(w, "- No tautological assertions.\n");
    return !w->bad;
}

static int emit_repair(struct bw *w, const zcl_contrib_diff_report *prev,
                       int attempt)
{
    char line[160];
    int n;
    if (!prev || prev->ok) return 1;
    if (!field_ok(prev->refusal_code, sizeof prev->refusal_code - 1))
        return 0;
    if (prev->offending_path[0] &&
        !field_ok(prev->offending_path, sizeof prev->offending_path - 1))
        return 0;
    n = snprintf(line, sizeof line,
                 "## Local Preflight Repair (Attempt %d)\n", attempt);
    if (n < 0 || (size_t)n >= sizeof line) return 0;
    bw_s(w, "\n");
    bw_s(w, line);
    bw_s(w, "- refusal_code: ");
    bw_s(w, prev->refusal_code);
    bw_s(w, "\n- offending_path: ");
    bw_s(w, prev->offending_path);
    n = snprintf(line, sizeof line, "\n- offending_line: %zu\n",
                 prev->offending_line);
    if (n < 0 || (size_t)n >= sizeof line) return 0;
    bw_s(w, line);
    return !w->bad;
}

static int counts_ok(const struct zcl_contrib_job *job)
{
    if (job->owned_path_count == 0) return 0;
    if (job->owned_path_count > ZCL_CONTRIB_PATHS_MAX) return 0;
    if (job->focus_count > ZCL_CONTRIB_FOCUS_MAX) return 0;
    return 1;
}

bool zcl_contrib_runner_format_brief(const struct zcl_contrib_job *job,
                                    const zcl_contrib_diff_report *prev_failure,
                                    int attempt, char *out, size_t cap)
{
    struct bw w;
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!job || attempt < 1 || attempt > 9) return false;
    if (!counts_ok(job)) return false;
    bw_init(&w, out, cap);
    if (!emit_head(&w, job) ||
        !emit_rows(&w, "## Owned Paths\n", &job->owned_paths[0][0],
                   sizeof job->owned_paths[0], job->owned_path_count,
                   ZCL_CONTRIB_PATH_MAX) ||
        !emit_rows(&w, "## Focus Ranges\n", &job->focus_ranges[0][0],
                   sizeof job->focus_ranges[0], job->focus_count,
                   ZCL_CONTRIB_FOCUS_LEN) ||
        !emit_rules(&w) || !emit_repair(&w, prev_failure, attempt) || w.bad) {
        out[0] = '\0';
        return false;
    }
    return true;
}
