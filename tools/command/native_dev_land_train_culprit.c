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
#include "command/native_dev_land_main_red.h"
#include "base/safe_alloc.h"
#include "dev/dev_proof.h"
#include "dev/devloop.h"
#include "platform/time_compat.h"

#include <stdlib.h>
#include <string.h>

#define DL_CULPRIT_PATHS 16

/* "FAIL <gate>: <body>", as the lint run renders its detail. */
static bool dl_culprit_split(char *detail, struct dl_culprit *out,
                             struct db_text *body)
{
    const char *gate = detail + 5, *colon;
    if (strncmp(detail, "FAIL ", 5) != 0)
        return false;
    colon = strchr(gate, ':');
    if (!colon || colon == gate || colon[1] != ' ' ||
        (size_t)(colon - gate) >= sizeof(out->gate))
        return false;
    memcpy(out->gate, gate, (size_t)(colon - gate));
    out->gate[colon - gate] = '\0';
    body->p = detail + 5 + (colon - gate) + 2;
    body->n = strlen(body->p);
    return true;
}

/* Does the member's own range change `path`? */
static bool dl_culprit_touched(const char *wt, const char *from, const char *to,
                               const char *path)
{
    char out[256];
    const char *args[] = { "diff", "--no-renames", "--name-only", from, to,
                           "--", path, NULL };
    return dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) == 0 &&
           out[0] != '\0';
}

/* Mark every member touching `path`; false when none does. */
static bool dl_culprit_mark(const char *wt, const char *const from[],
                            const char *const to[], size_t n, const char *path,
                            struct dl_culprit *out)
{
    bool any = false;
    for (size_t i = 0; i < n; i++) {
        if (!dl_culprit_touched(wt, from[i], to[i], path))
            continue;
        if (!out->hit[i])
            (void)snprintf(out->path[i], sizeof(out->path[i]), "%s", path);
        out->hit[i] = true;
        any = true;
    }
    return any;
}

size_t dl_train_culprits(const char *wt, char *detail, const char *const from[],
                         const char *const to[], size_t n,
                         struct dl_culprit *out)
{
    struct db_text body;
    struct cp_set paths = { 0 };
    size_t count = 0;
    bool ok;
    memset(out, 0, sizeof(*out));
    if (n < 2 || n > DL_CULPRIT_MAX || !dl_culprit_split(detail, out, &body) ||
        strstr(body.p, "[detail truncated]") || cp_log_fix_printed(&body))
        return 0;
    ok = cp_log_paths(&body, false, &paths) && paths.n > 0 &&
         paths.n <= DL_CULPRIT_PATHS;
    for (size_t i = 0; ok && i < paths.n; i++)
        (void)dl_culprit_mark(wt, from, to, n, paths.v[i], out);
    cp_set_free(&paths);
    for (size_t i = 0; ok && i < n; i++)
        count += out->hit[i];
    return ok && count * 2 <= n ? count : 0;
}

/* Reuse the red-main name reader, but require a complete line prefix and ':'. */
size_t dl_group_parse(const char *detail, char groups[][128], size_t cap)
{
    size_t n = 0;
    for (const char *p = detail; p && *p;) {
        char group[128];
        if (dlmr_group_of("test", p, group, sizeof(group)) &&
            p[5 + strlen(group)] == ':') {
            size_t i = 0;
            while (i < n && strcmp(groups[i], group) != 0)
                i++;
            if (i == n) {
                if (n == cap)
                    return 0;
                (void)snprintf(groups[n++], 128, "%s", group);
            }
        }
        const char *end = strchr(p, '\n');
        p = end ? end + 1 : NULL;
    }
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
    if (!hits || hits > n / 2)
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
    a->hit = dl_group_hit(selected, groups, count);
    if (!a->hit)
        return;
    for (size_t i = 0; i < count; i++) {
        if (!dl_group_contains(selected, groups[i]))
            continue;
        int w = snprintf(a->names + used, sizeof(a->names) - used, "%s%s",
                         used ? "," : "", groups[i]);
        if (w < 0 || (size_t)w >= sizeof(a->names) - used)
            return;
        used += (size_t)w;
    }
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

/* The bound is soft: a call already in progress is not interrupted. Route
 * answers remain the optimistic fallback if exact selection is not reached. */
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
                         const struct dl_group_answer answers[], size_t n,
                         bool suspect[])
{
    for (size_t i = 0; i < n; i++) {
        char line[DL_GROUP_MAX * 128 + 160];
        suspect[i] = answers[i].hit;
        (void)snprintf(line, sizeof(line),
                       "train: group culprit seq=%lld %s%s ms=%lld\n",
                       members[i].seq, answers[i].hit ? answers[i].names : "none",
                       answers[i].exact ? "" : " unknown",
                       (long long)answers[i].ms);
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
    if (n > DL_CULPRIT_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        answers[i].ms = -1;
    bool ok = dl_group_run(&ops, wt, base, members, n, groups, count, answers);
    if (!ok) {
        memset(answers, 0, sizeof(answers));
        for (size_t i = 0; i < n; i++)
            answers[i].ms = -1;
    }
    dl_group_log(head, members, answers, n, suspect);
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
    return snprintf(selected, cap, "%s", hit ? "test_failure" : "") >= 0;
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
