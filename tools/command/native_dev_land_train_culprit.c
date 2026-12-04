/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: which members of a stacked land train a red lint-land names. The
 *          failure body's paths come from the dev.batch.culprit reader
 *          (cp_log_paths, the same filters drop_culprit() applies: no
 *          compiler command lines, no selftest lines, no shared ratchet
 *          files); each path is then mapped to the members whose own commits
 *          changed it. Paths no member touched are skipped: a failure can
 *          name an unchanged registry alongside the offending file. No named
 *          member, a truncated body, a printed fix or more than half the
 *          train named answers zero and the caller halves the stack as before.
 *          A failed proof can also partition members by their selected test
 *          groups; the planner runs in process, with no child and a soft
 *          budget checked between calls. */

#include "command/native_dev_land_internal.h"
#include "command/native_dev_batch_culprit.h"
#include "base/safe_alloc.h"
#include "dev/dev_proof.h"
#include "dev/devloop.h"
#include "platform/time_compat.h"
#include "util/spawn.h"

#include <stdlib.h>
#include <string.h>

#define DL_CULPRIT_PATHS 16

/* The lint snapshot starts its attributed diagnosis at this gate's verdict. */
static bool dl_culprit_lint_verdict(const char *body, const char *gate, size_t n)
{
    static const char mark[] = "] FAIL";
    if (*body != '[' || strncmp(body + 1, gate, n) != 0 ||
        strncmp(body + n + 1, mark, sizeof(mark) - 1) != 0)
        return false;
    return strchr(": \r\n", body[n + sizeof(mark)]) != NULL;
}

/* "FAIL <gate>: <body>", as the lint run renders its detail. */
static bool dl_culprit_split(char *detail, struct dl_culprit *out,
                             struct db_text *body)
{
    if (!detail || strncmp(detail, "FAIL ", 5) != 0)
        return false;
    const char *gate = detail + 5;
    size_t n = strspn(gate, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./");
    if (!n || n >= sizeof(out->gate) || strncmp(gate + n, ": ", 2) != 0)
        return false;
    memcpy(out->gate, gate, n);
    out->gate[n] = '\0';
    body->p = detail + 5 + n + 2;
    body->n = strlen(body->p);
    return dl_culprit_lint_verdict(body->p, out->gate, n) &&
           !strstr(body->p, "[detail truncated]") && !cp_log_fix_printed(body);
}

/* Both an untouched path and a touched path require an observed successful
 * Git exit and complete output. A missing range or truncated path list
 * leaves attribution unknown. */
static bool dl_culprit_mark(const char *wt, const char *const from[],
                            const char *const to[], size_t n, const char *path,
                            struct dl_culprit *out)
{
    size_t len = strlen(path);
    char changed[sizeof(out->path[0])];
    if (!wt || len >= sizeof(changed))
        return false;
    for (size_t i = 0; i < n; i++) {
        const char *args[] = { "git", "-C", wt, "--literal-pathspecs", "diff",
                               "--name-only", "-z", "--no-ext-diff", "--no-renames",
                               "--no-relative", from[i], to[i], "--", path, NULL };
        int timeout = dl_budget_ms(DL_GIT_TIMEOUT_MS);
        if (timeout <= 0)
            return false;
        struct zcl_spawn_binary_observation observed;
        if (!zcl_spawn_capture_binary(args, changed, sizeof(changed), timeout, &observed).ok)
            return false;
        if (!observed.output_len)
            continue;
        if (observed.output_len != len + 1 || memcmp(changed, path, len + 1) != 0)
            return false;
        if (!out->hit[i]) {
            memcpy(out->path[i], path, len + 1);
            out->hit[i] = true;
        }
    }
    return true;
}

size_t dl_train_culprits(const char *wt, char *detail, const char *const from[],
                         const char *const to[], size_t n,
                         struct dl_culprit *out)
{
    struct db_text body;
    struct cp_set paths = { 0 };
    struct dl_culprit result = {0};
    size_t count = 0;
    memset(out, 0, sizeof(*out));
    if (n < 2 || n > DL_CULPRIT_MAX || !dl_culprit_split(detail, &result, &body))
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!dl_sha_ok(from[i]) || !dl_sha_ok(to[i]))
            return 0;
    bool ok = cp_log_paths(&body, false, &paths) && paths.n <= DL_CULPRIT_PATHS;
    for (size_t i = 0; ok && i < paths.n; i++)
        ok = dl_culprit_mark(wt, from, to, n, paths.v[i], &result);
    cp_set_free(&paths);
    if (!ok)
        return 0;
    for (size_t i = 0; i < n; i++)
        count += result.hit[i];
    if (!count || count > n / 2)
        return 0;
    *out = result;
    return count;
}

static bool dl_group_exit_failed(const char *p, size_t n)
{
    if (!n || n > 3 || *p == '0' || strspn(p, "0123456789") != n)
        return false;
    unsigned code = 0;
    for (size_t i = 0; i < n; i++)
        code = 10u * code + (unsigned)(p[i] - '0');
    return code < 124u;
}

static bool dl_group_failed(const char *p, size_t n)
{
    static const char exit_prefix[] = "exit code=";
    size_t prefix = sizeof(exit_prefix) - 1;
    if (n >= prefix && memcmp(p, exit_prefix, prefix) == 0)
        return dl_group_exit_failed(p + prefix, n - prefix);
    return (n == 4 && memcmp(p, "FAIL", 4) == 0) ||
           (n > 8 && memcmp(p, "FAIL at ", 8) == 0) ||
           (n > 5 && memcmp(p + n - 5, " FAIL", 5) == 0);
}

static bool dl_group_collect(const char *p, const char *end,
                             char groups[][128], size_t cap, size_t *count)
{
    size_t len = strspn(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");
    if (!len || len >= sizeof(groups[0]) || (size_t)(end - p) <= len + 2 ||
        memcmp(p + len, ": ", 2) != 0 ||
        !dl_group_failed(p + len + 2, (size_t)(end - p) - len - 2))
        return false;
    for (size_t i = 0; i < *count; i++)
        if (strlen(groups[i]) == len && memcmp(groups[i], p, len) == 0)
            return true;
    if (*count == cap)
        return false;
    memcpy(groups[*count], p, len);
    groups[(*count)++][len] = '\0';
    return true;
}

static const char *dl_group_evidence(const char *detail)
{
    static const char failed[] = "child_proof_failed_exit_";
    if (!detail || strstr(detail, "[detail truncated]"))
        return NULL;
    if (strncmp(detail, failed, sizeof(failed) - 1) == 0) {
        /* The failed test runner exits 1. Cancelled and infrastructure
         * exits provide no group attribution. */
        detail += sizeof(failed) - 1;
        if (strncmp(detail, "1\n", 2) != 0)
            return NULL;
        detail += 2;
    }
    return strncmp(detail, "test ", 5) == 0 ? detail + 5 : NULL;
}

static bool dl_group_cause(const char *p, const char *end)
{
    static const char file[] = " file=";
    static const char gate[] = " gate=test";
    size_t oid = strspn(p, "0123456789abcdef");
    return oid == 40 && (size_t)(end - p) > oid + sizeof(file) + sizeof(gate) - 2 &&
           memcmp(p + oid, file, sizeof(file) - 1) == 0 &&
           memcmp(end - (sizeof(gate) - 1), gate, sizeof(gate) - 1) == 0;
}

static bool dl_group_logs(const char *p)
{
    size_t len = strlen(p);
    return len > 11 && strncmp(p, "logs: ", 6) == 0 &&
           strcmp(p + len - 5, "/logs") == 0;
}

/* dev_proof.c renders into DP_EVIDENCE_MAX bytes and can skip a line that
 * does not fit, then append a shorter footer. Allow attribution only when
 * even a maximum-sized labelled verdict could have fit before the footer.
 * Count the separator already consumed by the parser as part of that line. */
static bool dl_group_digest_complete(const char *start, const char *footer)
{
    enum { evidence_cap = 1024, unit_cap = 96, line_cap = 200 };
    size_t bytes = (size_t)(footer - start);
    return bytes <= evidence_cap - unit_cap - line_cap - 1 &&
           dl_group_logs(footer);
}

/* The evidence renderer prefixes the first group with its step name.
 * Later verdicts carry only the group label. */
size_t dl_group_parse(const char *detail, char groups[][128], size_t cap)
{
    char names[DL_GROUP_MAX][128];
    size_t n = 0;
    const char *p = dl_group_evidence(detail);
    if (!p || !cap)
        return 0;
    if (cap > DL_GROUP_MAX)
        cap = DL_GROUP_MAX;
    const char *start = p - 5;
    for (bool first = true; ; first = false) {
        const char *end = strchr(p, '\n');
        if (!end)
            break;
        if (!dl_group_collect(p, end, names, cap, &n))
            return 0;
        p = end + 1;
        if (first && strncmp(p, "cause change=", 13) == 0) {
            end = strchr(p, '\n');
            if (!end || !dl_group_cause(p + 13, end))
                return 0;
            p = end + 1;
        }
    }
    if (!n || !dl_group_digest_complete(start, p))
        return 0;
    for (size_t i = 0; i < n; i++)
        memcpy(groups[i], names[i], strlen(names[i]) + 1);
    return n;
}

static bool dl_group_contains(const char *selected, const char *group)
{
    size_t len = strlen(group);
    for (const char *p = selected; p && *p;) {
        size_t n = strcspn(p, ",");
        if (n == len && strncmp(p, group, n) == 0)
            return true;
        p += n + (p[n] == ',');
    }
    return false;
}

bool dl_group_hit(const char *selected, char groups[][128], size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (dl_group_contains(selected, groups[i]))
            return true;
    return false;
}

size_t dl_group_partition(size_t n, size_t groups, const bool suspect[],
                          size_t order[])
{
    size_t hits = 0, k = 0;
    if (!groups || n < 2 || n > DL_CULPRIT_MAX)
        return 0;
    for (size_t i = 0; i < n; i++)
        hits += suspect[i];
    /* A speculative split must still shrink both branches by at least a
     * quarter. Weak or highly skewed hints use the queue's midpoint. */
    size_t min = (n + 3) / 4;
    if (hits < min || hits > n / 2)
        return 0;
    /* The queue selects its earliest row first. If that row is a suspect,
     * its subgroup must be described first as well. */
    bool first_suspect = suspect[0];
    for (size_t i = 0; i < n; i++)
        if (suspect[i] == first_suspect)
            order[k++] = i;
    for (size_t i = 0; i < n; i++)
        if (suspect[i] != first_suspect)
            order[k++] = i;
    return first_suspect ? hits : n - hits;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
#define DL_GROUP_BUDGET_US 120000000LL

struct dl_group_answer {
    bool exact, hit;
    int64_t ms;
    char names[DL_GROUP_MAX * 128];
};

struct dl_group_ops {
    int64_t (*clock)(void *);
    bool (*select)(const char *, const char *, const char *, size_t, bool,
                   char *, size_t, void *);
    void *context;
};

static int64_t dl_group_clock(void *context)
{
    (void)context;
    return platform_time_monotonic_us();
}

static bool dl_group_plan(const char *wt, const char *from, const char *to,
                          size_t member, bool route, char *selected, size_t cap,
                          void *context)
{
    (void)member;
    (void)context;
    char why[256] = {0};
    struct zcl_dev_proof_range_selection sel = {
        .groups = selected, .groups_size = cap, .route_only = route
    };
    return zcl_dev_proof_select_range(wt, from, to, &sel, why, sizeof(why)) &&
           (route || !sel.universal);
}

/* Retain only failing names, not the planner's potentially huge selector. */
static void dl_group_names(struct dl_group_answer *a, const char *selected,
                           char groups[][128], size_t count)
{
    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        if (!dl_group_contains(selected, groups[i]))
            continue;
        int w = snprintf(a->names + used, sizeof(a->names) - used, "%s%s",
                         used ? "," : "", groups[i]);
        if (w < 0 || (size_t)w >= sizeof(a->names) - used) {
            a->names[0] = '\0';
            return;
        }
        used += (size_t)w;
    }
    a->hit = used != 0;
}

static bool dl_group_plan_one(const struct dl_group_ops *ops, const char *wt,
                              const char *from, const char *to, size_t member,
                              bool route, char groups[][128], size_t count,
                              struct dl_group_answer *answer, int64_t before,
                              int64_t *after)
{
    size_t cap = zcl_dev_proof_select_groups_capacity();
    char *selected = zcl_malloc(cap, "land.group.selector");
    if (!selected)
        return false;
    bool selected_ok = ops->select(wt, from, to, member, route, selected, cap,
                                   ops->context);
    *after = ops->clock(ops->context);
    if (selected_ok) {
        struct dl_group_answer a = { .exact = !route, .ms = -1 };
        dl_group_names(&a, selected, groups, count);
        if (*after > 0 && *after >= before)
            a.ms = (*after - before) / 1000;
        *answer = a;
    }
    free(selected);
    return true;
}

/* The bound is soft: a call already in progress is not interrupted.
 * Keep route answers for the log when exact selection is incomplete. */
static bool dl_group_run(const struct dl_group_ops *ops, const char *wt,
                         const char *base, const struct dl_group_member members[],
                         size_t n, char groups[][128], size_t count,
                         struct dl_group_answer answers[])
{
    int64_t start = ops->clock(ops->context);
    if (start <= 0)
        return true;
    for (unsigned pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < n; i++) {
            if (zcl_devloop_process_cancel_requested())
                return true;
            int64_t now = ops->clock(ops->context), after = 0;
            if (now <= 0 || now < start || now - start >= DL_GROUP_BUDGET_US)
                return true;
            if (!dl_group_plan_one(ops, wt, i ? members[i - 1].commit : base,
                                   members[i].commit, i, pass == 0, groups,
                                   count, &answers[i], now, &after))
                return false;
            if (after <= 0 || after < now)
                return true;
        }
    }
    return true;
}

static void dl_group_log(const struct dl_row *head,
                         const struct dl_group_member members[],
                         const struct dl_group_answer answers[], size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char line[DL_GROUP_MAX * 128 + 160];
        int w = snprintf(line, sizeof(line),
                         "train: group culprit seq=%lld %s%s ms=%lld\n",
                         members[i].seq, answers[i].hit ? answers[i].names : "none",
                         answers[i].exact ? "" : " unknown",
                         (long long)answers[i].ms);
        if (w >= 0 && (size_t)w < sizeof(line))
            dl_log(head, line);
    }
}
#endif

bool dl_group_select(const char *wt, const char *base,
                     const struct dl_group_member members[], size_t n,
                     char groups[][128], size_t count, bool suspect[],
                     const struct dl_row *head)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    struct dl_group_answer answers[DL_CULPRIT_MAX] = {{0}};
    const struct dl_group_ops ops = { dl_group_clock, dl_group_plan, NULL };
    if (n < 2 || n > DL_CULPRIT_MAX || !count || count > DL_GROUP_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        answers[i].ms = -1;
    bool ok = dl_group_run(&ops, wt, base, members, n, groups, count, answers);
    dl_group_log(head, members, answers, n);
    /* Unknown members can move across the split if earlier route-only
     * guesses survive a timeout. Require exact selection for the cohort. */
    for (size_t i = 0; i < n; i++)
        ok = ok && answers[i].exact;
    for (size_t i = 0; i < n; i++)
        suspect[i] = ok && answers[i].hit;
    return ok;
#else
    /* The planner is linked into the dev binary and the tests only: no
     * selection, so the caller halves the stack as before. */
    (void)wt; (void)base; (void)members; (void)n;
    (void)groups; (void)count; (void)suspect; (void)head;
    return false;
#endif
}

#if defined(ZCL_TESTING)
struct dl_group_test_context {
    const int64_t *times;
    size_t ntimes, next, calls;
    const bool *route_hits, *exact_hits;
};

static int64_t dl_group_test_clock(void *context)
{
    struct dl_group_test_context *test = context;
    return test->next < test->ntimes ? test->times[test->next++] : 0;
}

static bool dl_group_test_plan(const char *wt, const char *from, const char *to,
                               size_t member, bool route, char *selected,
                               size_t cap, void *context)
{
    (void)wt; (void)from; (void)to;
    struct dl_group_test_context *test = context;
    test->calls++;
    bool hit = route ? test->route_hits[member] : test->exact_hits[member];
    int w = snprintf(selected, cap, "%s", hit ? "test_failure" : "");
    return w >= 0 && (size_t)w < cap;
}

bool dl_group_test_budget(const int64_t times[], size_t ntimes, size_t n,
                          const bool route_hits[], const bool exact_hits[],
                          bool hits[], bool exact[], size_t *calls)
{
    struct dl_group_test_context test = {times, ntimes, 0, 0, route_hits, exact_hits};
    const struct dl_group_ops ops = {dl_group_test_clock, dl_group_test_plan, &test};
    struct dl_group_member members[DL_CULPRIT_MAX] = {{0}};
    struct dl_group_answer answers[DL_CULPRIT_MAX] = {{0}};
    char groups[1][128] = {"test_failure"};
    if (n > DL_CULPRIT_MAX)
        return false;
    bool ok = dl_group_run(&ops, "", "", members, n, groups, 1, answers);
    for (size_t i = 0; i < n; i++) {
        hits[i] = answers[i].hit;
        exact[i] = answers[i].exact;
    }
    *calls = test.calls;
    return ok;
}
#endif
