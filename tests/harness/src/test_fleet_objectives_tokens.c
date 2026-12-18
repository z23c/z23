/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ACCEPTANCE BAR for tokens_per_landed_commit
 * (tools/command/native_fleet_objectives_tokens.c and the agent index in
 * native_fleet_objectives_lanes.c).
 *
 * Fixture ledgers, outcome rows and agent meta files in a tmpdir only. The
 * cases lived in test_fleet_objectives.c, which is over its size limit.
 */

#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_fleet_objectives.h"
#include "json/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ── tokens_per_landed_commit ─────────────────────────────────────────── */

/* The window is the 7 days before FOX_TOK_NOW (2026-10-23T12:00:00Z). */
#define FOX_TOK_NOW ((int64_t)1792756800)
#define FOX_TOK_IN_A "2026-10-22T10:00:00Z"
#define FOX_TOK_IN_B "2026-10-20T10:00:00Z"
#define FOX_TOK_OLD "2026-09-01T00:00:00Z"
#define FOX_TOK_HEAD                                                        \
    "ts\tkind\tbox\ttask_id\ttask_class\tstory\texecutor\tharness\tmodel\t" \
    "effort\ttokens_in\ttokens_out\ttokens_cache\ttokens_reasoning\t"        \
    "tool_uses\tturns\twall_s\toutcome\tlines_added\tlines_removed\t"        \
    "defects\tnote\n"

/* One 22-column experiment ledger row for agent `id` with the given token
 * columns (the 11th, 12th and 13th); the rest is a closed-vocabulary
 * filler. */
static bool fox_tok_row(FILE *f, const char *kind, const char *id,
                        const char *tin, const char *tout, const char *cache)
{
    return fprintf(f,
                   "%s\t%s\tnode1\t%s\tverify\tunknown\tclaude-opus\t"
                   "agent-tool\tm\tmedium\t%s\t%s\t%s\t0\t0\t0\t0\tunknown\t"
                   "0\t0\t0\tfixture\n",
                   FOX_TOK_IN_A, kind, id, tin, tout, cache) > 0;
}

/* One outcomes.jsonl row: a landed/failed attempt whose note starts
 * `<lane>:`. */
static bool fox_tok_outcome(FILE *f, const char *ts, const char *state,
                            const char *lane)
{
    return fprintf(f,
                   "{\"seq\":1,\"ts\":\"%s\",\"state\":\"%s\","
                   "\"note\":\"%s: split a file\"}\n",
                   ts, state, lane) > 0;
}

/* One agent-<id>.meta.json under <root>/s/subagents/workflows/r. */
static bool fox_tok_meta(const char *root, const char *id, const char *label)
{
    char dir[512], path[640];
    FILE *f;
    bool ok;
    (void)snprintf(dir, sizeof(dir), "%s/s", root);
    (void)mkdir(dir, 0700);
    (void)snprintf(dir, sizeof(dir), "%s/s/subagents", root);
    (void)mkdir(dir, 0700);
    (void)snprintf(dir, sizeof(dir), "%s/s/subagents/workflows", root);
    (void)mkdir(dir, 0700);
    (void)snprintf(dir, sizeof(dir), "%s/s/subagents/workflows/r", root);
    (void)mkdir(dir, 0700);
    (void)snprintf(path, sizeof(path), "%s/agent-%s.meta.json", dir, id);
    f = fopen(path, "wb");
    if (!f)
        return false;
    ok = fprintf(f, "{\"agentType\":\"x\",\"description\":\"%s\"}\n", label) > 0;
    return fclose(f) == 0 && ok;
}

static struct zcl_objective_value fox_tok_measure(const char *ledger,
                                                  const char *outcomes)
{
    struct zcl_objectives_options o;
    memset(&o, 0, sizeof(o));
    o.experiments = ledger;
    o.outcomes = outcomes;
    o.now = FOX_TOK_NOW;
    return zcl_objectives_measure(&o, "tokens_per_landed_commit");
}

/* Agents: alpha has a writer (1000 + 200) and a reviewer (300 + 500) = 2000;
 * beta has one fixer (5000 + 1000) = 6000; delta (a failed land) has a
 * writer of 1000000; r1 is research, an unlabeled agent that must not join.
 * The ledger also holds a predict row and cache reads of
 * 5000 + 100 (alpha) and 300 (beta). */
static bool fox_tok_write_ledger(const char *path)
{
    FILE *f = fopen(path, "wb");
    bool ok;
    if (!f)
        return false;
    ok = fputs(FOX_TOK_HEAD, f) >= 0 &&
         fox_tok_row(f, "result", "a1", "1000", "200", "5000") &&
         fox_tok_row(f, "result", "a2", "300", "500", "100") &&
         fox_tok_row(f, "result", "b1", "5000", "1000", "300") &&
         fox_tok_row(f, "result", "d1", "900000", "100000", "0") &&
         fox_tok_row(f, "result", "r1", "7777777", "1", "0") &&
         fox_tok_row(f, "predict", "a1", "9999", "9999", "0");
    return fclose(f) == 0 && ok;
}

static bool fox_tok_write_meta(const char *root)
{
    return fox_tok_meta(root, "a1", "write:alpha") &&
           fox_tok_meta(root, "a2", "review:alpha") &&
           fox_tok_meta(root, "b1", "fix:beta") &&
           fox_tok_meta(root, "d1", "write:delta") &&
           fox_tok_meta(root, "r1", "Fix inbound body re-fetch gap");
}

/* Landed in the window: alpha, beta and gamma (no agent). delta failed, and
 * old landed long before the window. */
static bool fox_tok_write_outcomes(const char *path)
{
    FILE *f = fopen(path, "wb");
    bool ok;
    if (!f)
        return false;
    ok = fox_tok_outcome(f, FOX_TOK_IN_A, "landed", "alpha") &&
         fox_tok_outcome(f, FOX_TOK_IN_B, "landed", "beta") &&
         fox_tok_outcome(f, FOX_TOK_IN_B, "landed", "gamma") &&
         fox_tok_outcome(f, FOX_TOK_IN_A, "failed", "delta") &&
         fox_tok_outcome(f, FOX_TOK_OLD, "landed", "old");
    return fclose(f) == 0 && ok;
}

static int fox_case_tokens_measure(const char *root)
{
    int failures = 0;
    char ledger[1024], outcomes[1024];
    struct zcl_objective_value v;
    (void)snprintf(ledger, sizeof(ledger), "%s/rows.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/tok_outcomes.jsonl", root);
    TEST("objectives: tokens_per_landed_commit is the median over landed "
         "lanes of their agents' uncached input + output") {
        ASSERT(fox_tok_write_ledger(ledger));
        ASSERT(fox_tok_write_outcomes(outcomes));
        ASSERT(fox_tok_write_meta(root));
        ASSERT(setenv("Z23_AGENT_META_ROOT", root, 1) == 0);
        v = fox_tok_measure(ledger, outcomes);
        ASSERT(v.measured);
        /* alpha 2000, beta 6000: the median is their mean. */
        ASSERT_EQ(v.value, (int64_t)4000);
        ASSERT(strstr(v.note, "2 landed lanes joined") != NULL);
        ASSERT(strstr(v.note, "1 landed without an agent") != NULL);
        ASSERT(strstr(v.note, "p90 6000") != NULL);
        /* cache reads: alpha 5100, beta 300, median 2700. */
        ASSERT(strstr(v.note, "cache-read median 2700") != NULL);
        ASSERT(strstr(v.note, "0 malformed") != NULL);
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_tokens_refuse(const char *root)
{
    int failures = 0;
    char ledger[1024], outcomes[1024], none[1024];
    struct zcl_objective_value v;
    FILE *f;
    (void)snprintf(ledger, sizeof(ledger), "%s/rows.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/tok_outcomes.jsonl", root);
    (void)snprintf(none, sizeof(none), "%s/no_such_rows.tsv", root);
    TEST("objectives: tokens_per_landed_commit is unmeasured, naming the "
         "cause, when the ledger is missing") {
        ASSERT(fox_tok_write_outcomes(outcomes));
        v = fox_tok_measure(none, outcomes);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "missing experiment ledger") != NULL);
        PASS();
    }
    TEST("objectives: tokens_per_landed_commit is unmeasured when no landed "
         "lane joins an agent") {
        ASSERT(fox_tok_write_ledger(ledger));
        f = fopen(outcomes, "wb");
        ASSERT(f != NULL);
        ASSERT(fox_tok_outcome(f, FOX_TOK_IN_A, "landed", "gamma"));
        ASSERT(fox_tok_outcome(f, FOX_TOK_IN_A, "landed", "r1"));
        ASSERT(fclose(f) == 0);
        v = fox_tok_measure(ledger, outcomes);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "no landed lane joins") != NULL);
        PASS();
    }
    TEST("objectives: tokens_per_landed_commit is unmeasured when the window "
         "has no landed row") {
        ASSERT(fox_tok_write_ledger(ledger));
        f = fopen(outcomes, "wb");
        ASSERT(f != NULL);
        ASSERT(fox_tok_outcome(f, FOX_TOK_IN_A, "failed", "alpha"));
        ASSERT(fox_tok_outcome(f, FOX_TOK_OLD, "landed", "alpha"));
        ASSERT(fclose(f) == 0);
        v = fox_tok_measure(ledger, outcomes);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "no landed row") != NULL);
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_tokens(void)
{
    int failures = 0;
    char root[512];
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "tokens");
    failures += fox_case_tokens_measure(root);
    failures += fox_case_tokens_refuse(root);
    (void)unsetenv("Z23_AGENT_META_ROOT");
    (void)test_rm_rf_recursive(root);
    return failures;
}

/* One landed outcomes.jsonl row whose note is free text and whose
 * "worktree" is the absolute lane path. */
static bool fox_tok_wt_outcome(FILE *f, const char *note, const char *wt)
{
    return fprintf(f,
                   "{\"seq\":1,\"ts\":\"%s\",\"state\":\"landed\","
                   "\"note\":\"%s\",\"worktree\":\"%s\"}\n",
                   FOX_TOK_IN_A, note, wt) > 0;
}

/* One ledger file holding a single result row for `id` (the rows the join
 * cases below sum). */
static bool fox_tok_one_ledger(const char *path, const char *id,
                               const char *tin, const char *tout)
{
    FILE *f = fopen(path, "wb");
    bool ok;
    if (!f)
        return false;
    ok = fputs(FOX_TOK_HEAD, f) >= 0 &&
         fox_tok_row(f, "result", id, tin, tout, "0");
    return fclose(f) == 0 && ok;
}

static bool fox_tok_one_outcome(const char *path, const char *note,
                                const char *wt)
{
    FILE *f = fopen(path, "wb");
    bool ok;
    if (!f)
        return false;
    ok = wt ? fox_tok_wt_outcome(f, note, wt)
            : fox_tok_outcome(f, FOX_TOK_IN_A, "landed", note);
    return fclose(f) == 0 && ok;
}

static int fox_case_agent_id_lookup(void)
{
    int failures = 0;
    struct zcl_agent_lane item = {.lane = "alpha", .kind = "write"};
    struct zcl_agent_index ix = {.items = &item, .n = 1};
    char longer[50];
    memset(item.id, 'a', sizeof(item.id) - 1u);
    item.id[sizeof(item.id) - 1u] = '\0';
    (void)snprintf(longer, sizeof(longer), "%sx", item.id);
    TEST("objectives: agent lookup preserves exact identity at its size boundary") {
        ASSERT_STR_EQ(zcl_objectives_agent_lane(&ix, item.id), "alpha");
        ASSERT_STR_EQ(zcl_objectives_agent_kind(&ix, item.id), "write");
        ASSERT(zcl_objectives_agent_lane(&ix, longer) == NULL);
        ASSERT(zcl_objectives_agent_kind(&ix, longer) == NULL);
        strcat(longer, "y");
        ASSERT(zcl_objectives_agent_lane(&ix, longer) == NULL);
        ASSERT(zcl_objectives_agent_kind(&ix, longer) == NULL);
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_agent_id_join(const char *root)
{
    int failures = 0;
    char id[48], longer[49], ledger[1024], outcomes[1024];
    memset(id, 'a', sizeof(id) - 1u);
    id[sizeof(id) - 1u] = '\0';
    (void)snprintf(longer, sizeof(longer), "%sx", id);
    (void)snprintf(ledger, sizeof(ledger), "%s/id_rows.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/id_outcomes.jsonl", root);
    TEST("objectives: a suffixed agent ID cannot fabricate a landed token join") {
        struct zcl_objective_value v;
        ASSERT(fox_tok_meta(root, id, "write:alpha"));
        ASSERT(fox_tok_one_outcome(outcomes, "alpha: fixture", NULL));
        ASSERT(fox_tok_one_ledger(ledger, id, "100", "20"));
        v = fox_tok_measure(ledger, outcomes);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)120);
        ASSERT(fox_tok_one_ledger(ledger, longer, "100", "20"));
        v = fox_tok_measure(ledger, outcomes);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "no landed lane joins") != NULL);
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_tokens_join(const char *root)
{
    int failures = 0;
    char ledger[1024], outcomes[1024];
    struct zcl_objective_value v;
    (void)snprintf(ledger, sizeof(ledger), "%s/join_rows.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/join_outcomes.jsonl", root);
    TEST("objectives: tokens_per_landed_commit joins a landed row by its "
         "worktree basename when the note has no lane prefix") {
        ASSERT(fox_tok_one_ledger(ledger, "j1", "1000", "200"));
        ASSERT(fox_tok_meta(root, "j1", "write:gamma-lane"));
        ASSERT(fox_tok_one_outcome(outcomes, "restart: nothing",
                                   "/srv/lanes/z23/gamma-lane/"));
        v = fox_tok_measure(ledger, outcomes);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)1200);
        ASSERT(strstr(v.note, "1 landed lanes joined") != NULL);
        PASS();
    }
    TEST("objectives: tokens_per_landed_commit still joins a landed row with "
         "no worktree by its note prefix") {
        ASSERT(fox_tok_one_ledger(ledger, "n1", "5000", "1000"));
        ASSERT(fox_tok_meta(root, "n1", "fix:theta"));
        ASSERT(fox_tok_one_outcome(outcomes, "theta", NULL));
        v = fox_tok_measure(ledger, outcomes);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)6000);
        PASS();
    }
    TEST("objectives: tokens_per_landed_commit sums a lane's design: and "
         "check: agents into its cost") {
        FILE *f = fopen(ledger, "wb");
        ASSERT(f != NULL);
        ASSERT(fputs(FOX_TOK_HEAD, f) >= 0);
        ASSERT(fox_tok_row(f, "result", "e1", "100", "50", "0"));
        ASSERT(fox_tok_row(f, "result", "e2", "300", "200", "0"));
        ASSERT(fox_tok_row(f, "result", "e3", "10", "20", "0"));
        ASSERT(fclose(f) == 0);
        ASSERT(fox_tok_meta(root, "e1", "write:epsilon"));
        ASSERT(fox_tok_meta(root, "e2", "design:epsilon"));
        ASSERT(fox_tok_meta(root, "e3", "check:epsilon"));
        ASSERT(fox_tok_one_outcome(outcomes, "epsilon", NULL));
        v = fox_tok_measure(ledger, outcomes);
        ASSERT(v.measured);
        /* 150 (write) + 500 (design) + 30 (check). */
        ASSERT_EQ(v.value, (int64_t)680);
        PASS();
    }
_test_next:;
    return failures;
}

/* These strings are JSON-escaped because the existing fixture writers emit
 * their arguments directly into JSON string values. No path is opened. */
static int fox_case_tokens_worktree_path(const char *root, const char *worktree,
                                           const char *label)
{
    int failures = 0;
    char ledger[1024], outcomes[1024];
    (void)snprintf(ledger, sizeof(ledger), "%s/path_rows.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/path_outcomes.jsonl", root);
    TEST("objectives: foreign worktree spellings retain their lane basename") {
        printf("[%s] ", worktree);
        ASSERT(fox_tok_one_ledger(ledger, "p1", "1000", "200"));
        ASSERT(fox_tok_meta(root, "p1", label));
        ASSERT(fox_tok_one_outcome(outcomes, "restart: fixture", worktree));
        struct zcl_objective_value v = fox_tok_measure(ledger, outcomes);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)1200);
        ASSERT(strstr(v.note, "1 landed lanes joined") != NULL);
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_tokens_worktree_paths(const char *root)
{
    static const struct { const char *worktree, *label; } cases[] = {
        {"C:\\\\lanes\\\\gamma-lane\\\\", "write:gamma-lane"},
        {"\\\\\\\\fixture-server\\\\share\\\\gamma-lane\\\\", "write:gamma-lane"},
        {"C:/lanes\\\\gamma-lane\\\\", "write:gamma-lane"},
        {"/srv/lanes/gamma-lane/", "write:gamma-lane"},
        {"/srv/lanes/gamma\\\\lane", "write:gamma\\\\lane"},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        failures += fox_case_tokens_worktree_path(root, cases[i].worktree,
                                                     cases[i].label);
    return failures;
}

static bool fox_rollout(const char *root, const char *name, const char *thread,
                        const char *parent, const char *cwd, const char *cache)
{
    char path[1024];
    (void)snprintf(path, sizeof(path), "%s/2026", root);
    (void)mkdir(path, 0700);
    (void)snprintf(path, sizeof(path), "%s/2026/10", root);
    (void)mkdir(path, 0700);
    (void)snprintf(path, sizeof(path), "%s/2026/10/22", root);
    (void)mkdir(path, 0700);
    (void)snprintf(path, sizeof(path), "%s/2026/10/22/rollout-%s.jsonl", root, name);
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    bool ok = fprintf(fp, "{\"timestamp\":\"2026-10-22T09:00:00.000Z\",\"ordinal\":0,"
                      "\"type\":\"session_meta\",\"payload\":{\"creator_account_id\":\"acct\","
                      "\"id\":\"%s\",\"session_id\":\"root\",\"parent_thread_id\":%s,"
                      "\"cwd\":\"%s\"}}\n", thread, parent, cwd) > 0;
    for (int i = 1; i <= 2; i++)
        ok = ok && fprintf(fp, "{\"timestamp\":\"" FOX_TOK_IN_A "\",\"ordinal\":%d,"
                           "\"type\":\"token_usage_record\",\"payload\":{\"thread_id\":\"%s\","
                           "\"session_id\":\"root\",\"response_id\":\"resp-%s\","
                           "\"usage\":{\"input_tokens\":100,\"output_tokens\":20%s}}}\n",
                           i, thread, thread, cache) > 0;
    return fclose(fp) == 0 && ok;
}

static bool fox_train(const char *ledger, const char *outcomes)
{
    FILE *fp = fopen(outcomes, "wb");
    if (!fp)
        return false;
    bool ok = fox_tok_outcome(fp, FOX_TOK_IN_B, "failed", "train-a") &&
              fputs("{\"ts\":\"" FOX_TOK_IN_A "\",\"seq\":7776,\"state\":\"landed\","
                    "\"worktree\":\"/lanes/worker-a\",\"note\":\"train-a\",\"attempt\":2,"
                    "\"tip\":\"e6ce8ee9e9e345be80766edc778f76a2508e6065\","
                    "\"tip_pushed\":\"5a2e00411abf1143f31d292359836bbaf11d20bf\"}\n", fp) >= 0 &&
              fox_tok_wt_outcome(fp, "other", "/lanes/worker-b");
    if (fclose(fp) || !ok)
        return false;
    fp = fopen(ledger, "wb");
    if (!fp)
        return false;
    ok = fputs(FOX_TOK_HEAD, fp) >= 0 &&
         fox_tok_row(fp, "result", "retry", "9", "1", "5") &&
         fox_tok_row(fp, "result", "retry", "9", "1", "5") &&
         fox_tok_row(fp, "result", "reviewer", "3", "2", "6");
    return fclose(fp) == 0 && ok;
}

static bool fox_ambiguous(const struct zcl_objectives_options *o, const char *wt)
{
    FILE *fp = fopen(o->outcomes, "wb");
    if (!fp)
        return false;
    bool ok = fox_tok_wt_outcome(fp, "train-a", "/lanes/worker-a") &&
              fox_tok_wt_outcome(fp, "train-a", "/lanes/worker-a") &&
              fox_tok_wt_outcome(fp, "second", wt);
    if (fclose(fp) || !ok)
        return false;
    struct json_value data;
    char reason[512] = "";
    json_init(&data);
    json_set_object(&data);
    ok = zcl_objectives_value_data(o, &data, reason, sizeof(reason));
    const struct json_value *totals = json_get(&data, "totals");
    ok = ok && json_get_int(json_get(totals, "lanes_landed")) == 2 &&
         json_get_int(json_get(totals, "lanes_unknown")) == 2 &&
         json_get_int(json_get(totals, "agents")) == 0;
    json_free(&data);
    return ok;
}

static int fox_case_corrupt(const char *root, struct zcl_objectives_options o)
{
    int failures = 0;
    const char *ledger = o.experiments;
    char path[1024];
    (void)snprintf(path, sizeof(path), "%s/2026/10/22/rollout-empty.jsonl", root);
    TEST("objectives: only absent ledger permits rollout fallback") {
        ASSERT(unlink(ledger) == 0);
        FILE *fp = fopen(path, "wb");
        ASSERT(fp && !fclose(fp));
        struct zcl_objective_value v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "malformed session header"));
        ASSERT(unlink(path) == 0);
        v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)80);
        o.experiments = root;
        v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "unreadable experiment ledger"));
        o.experiments = ledger;
        ASSERT(fox_tok_one_ledger(ledger, "unbound", "12x", "1"));
        v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "malformed experiment ledger row 2"));
        ASSERT(fox_tok_one_ledger(ledger, "unbound", "1", "1"));
        fp = fopen(ledger, "ab");
        ASSERT(fp && fputs("short\n", fp) >= 0 && !fclose(fp));
        v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "malformed experiment ledger row 3"));
        ASSERT(fox_tok_one_ledger(ledger, "unbound", "1", "1"));
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_bad_header(const char *root, struct zcl_objectives_options o)
{
    int failures = 0;
    char path[1024];
    (void)snprintf(path, sizeof(path), "%s/2026/10/22/rollout-empty.jsonl", root);
    TEST("objectives: invalid rollout header or failed open blocks valid worker totals") {
        FILE *fp = fopen(path, "wb");
        ASSERT(fp && fputs("{\"type\":\"session_meta\"}\n", fp) >= 0 && !fclose(fp));
        struct zcl_objective_value v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "malformed session header"));
        ASSERT(unlink(path) == 0);
        ASSERT(mkdir(path, 0700) == 0);
        v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "unreadable rollout"));
        ASSERT(rmdir(path) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_rollout_files(const char *root, struct zcl_objectives_options *o)
{
    int failures = 0;
    const char *win = "C:\\\\lanes\\\\windows";
    const char *cache = ",\"cached_input_tokens\":80";
    char path[1024];
    TEST("objectives: exact Windows rollout binding and conflicting thread copies") {
        ASSERT(fox_tok_one_outcome(o->outcomes, "win", win));
        ASSERT(fox_rollout(root, "win", "w", "\"root\"", win, cache));
        struct zcl_objective_value v = zcl_objectives_tokens_per_landed_commit(o);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)40);
        ASSERT(fox_rollout(root, "conflict", "w", "\"root\"", win,
                           ",\"cached_input_tokens\":70"));
        ASSERT(!zcl_objectives_tokens_per_landed_commit(o).measured);
        PASS();
    }
    TEST("objectives: malformed tail invalidates all responses in a lane") {
        ASSERT(fox_tok_one_outcome(o->outcomes, "bad", "/lanes/bad"));
        ASSERT(fox_rollout(root, "bad", "bad", "\"root\"", "/lanes/bad", cache));
        (void)snprintf(path, sizeof(path), "%s/2026/10/22/rollout-bad.jsonl", root);
        FILE *fp = fopen(path, "ab");
        ASSERT(fp != NULL);
        ASSERT(fputs("{broken\n", fp) >= 0);
        ASSERT(fclose(fp) == 0);
        ASSERT(!zcl_objectives_tokens_per_landed_commit(o).measured);
        PASS();
    }
#ifndef _WIN32
    TEST("objectives: rollout symlink and FIFO cannot supply usage") {
        char target[1024];
        ASSERT(fox_tok_one_outcome(o->outcomes, "link", "/lanes/link"));
        ASSERT(fox_rollout(root, "link", "link", "\"root\"", "/lanes/link", cache));
        (void)snprintf(path, sizeof(path), "%s/2026/10/22/rollout-link.jsonl", root);
        (void)snprintf(target, sizeof(target), "%s/2026/10/22/target", root);
        ASSERT(rename(path, target) == 0);
        ASSERT(symlink("target", path) == 0);
        ASSERT(!zcl_objectives_tokens_per_landed_commit(o).measured);
        ASSERT(unlink(path) == 0);
        ASSERT(mkfifo(path, 0600) == 0);
        ASSERT(!zcl_objectives_tokens_per_landed_commit(o).measured);
        PASS();
    }
#endif
_test_next:;
    return failures;
}

#ifndef _WIN32
static int fox_case_linked_dates(const char *root, struct zcl_objectives_options o)
{
    int failures = 0;
    TEST("objectives: a linked sessions root cannot supply valid usage") {
        char alias[1024];
        (void)snprintf(alias, sizeof(alias), "%s/linked-sessions", root);
        ASSERT(symlink(".", alias) == 0);
        struct zcl_objectives_options linked = o;
        linked.codex_sessions = alias;
        struct zcl_objective_value v = zcl_objectives_tokens_per_landed_commit(&linked);
        ASSERT(unlink(alias) == 0);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "unreadable rollout"));
        PASS();
    }
    TEST("objectives: linked year, month or day invalidates valid rollout coverage") {
        const char *parts[] = {"2026", "2026/10", "2026/10/22"};
        for (size_t i = 0; i < 3; i++) {
            char dir[1024], saved[1024];
            (void)snprintf(dir, sizeof(dir), "%s/%s", root, parts[i]);
            (void)snprintf(saved, sizeof(saved), "%s/%s.saved", root, parts[i]);
            ASSERT(rename(dir, saved) == 0);
            const char *leaf = strrchr(saved, '/');
            ASSERT(leaf && symlink(leaf + 1, dir) == 0);
            struct zcl_objective_value v = zcl_objectives_tokens_per_landed_commit(&o);
            ASSERT(unlink(dir) == 0);
            ASSERT(rename(saved, dir) == 0);
            ASSERT(!v.measured);
            ASSERT(strstr(v.reason, "unreadable rollout"));
        }
        PASS();
    }
_test_next:;
    return failures;
}
#endif

static int fox_case_rollouts(const char *root)
{
    int failures = 0;
    char ledger[1024], outcomes[1024];
    (void)snprintf(ledger, sizeof(ledger), "%s/train.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/train.jsonl", root);
    struct zcl_objectives_options o = {.now = FOX_TOK_NOW, .experiments = ledger,
        .outcomes = outcomes, .codex_sessions = root};
    const char *cache = ",\"cached_input_tokens\":80";
    TEST("objectives: real worktree and train join retries and shared reviewer threads once") {
        ASSERT(fox_train(ledger, outcomes));
        ASSERT(fox_tok_meta(root, "retry", "fix:train-a"));
        ASSERT(fox_tok_meta(root, "reviewer", "review1:worker-a"));
        ASSERT(fox_tok_measure(ledger, outcomes).value == 15);
        ASSERT(fox_ambiguous(&o, "/other/worker-a"));
        ASSERT(fox_ambiguous(&o, "/lanes/worker-a"));
        ASSERT(fox_train(ledger, outcomes));
        ASSERT(fox_rollout(root, "writer", "root", "null", "/lanes/worker-a", cache));
        ASSERT(fox_rollout(root, "copy", "root", "null", "/lanes/worker-a", cache));
        ASSERT(fox_rollout(root, "helper", "child", "\"root\"", "/lanes/worker-a", cache));
        ASSERT(fox_rollout(root, "unknown", "missing", "\"root\"", "/lanes/worker-b", ""));
        ASSERT(fox_rollout(root, "foreign", "foreign", "\"root\"", "/else/worker-b", cache));
        ASSERT(!zcl_objectives_tokens_per_landed_commit(&o).measured);
        ASSERT(fox_tok_one_ledger(ledger, "unbound", "1", "1"));
        struct zcl_objective_value v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)80);
        ASSERT(strstr(v.note, "cache-read median 160"));
        ASSERT(strstr(v.note, "1 landed without an agent"));
        PASS();
    }
#ifndef _WIN32
    failures += fox_case_linked_dates(root, o);
#endif
    failures += fox_case_corrupt(root, o);
    failures += fox_case_bad_header(root, o);
    TEST("objectives: missing Codex cache coverage cannot produce a zero-cost lane") {
        ASSERT(fox_tok_one_outcome(outcomes, "other", "/lanes/worker-b"));
        ASSERT(fox_rollout(root, "good", "good", "\"root\"", "/lanes/worker-b", cache));
        struct zcl_objective_value v = zcl_objectives_tokens_per_landed_commit(&o);
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "no landed lane joins"));
        PASS();
    }
_test_next:;
    return failures + fox_case_rollout_files(root, &o);
}

static int fox_case_tokens_wired(void)
{
    int failures = 0;
    char root[512];
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "tokens_join");
    (void)setenv("Z23_AGENT_META_ROOT", root, 1);
    failures += fox_case_agent_id_lookup();
    failures += fox_case_agent_id_join(root);
    failures += fox_case_tokens_join(root);
    failures += fox_case_tokens_worktree_paths(root);
    failures += fox_case_rollouts(root);
    (void)unsetenv("Z23_AGENT_META_ROOT");
    (void)test_rm_rf_recursive(root);
    return failures;
}

/* ── fleet.objectives.value ───────────────────────────────────────────── */

/* One result row with its model column set (the 9th, 0-based 8th, field). */
static bool fox_val_row(FILE *f, const char *id, const char *model,
                        const char *tin, const char *tout, const char *cache)
{
    return fprintf(f,
                   "%s\tresult\tnode1\t%s\tverify\tunknown\tagent-tool\t"
                   "agent-tool\t%s\tmedium\t%s\t%s\t%s\t0\t0\t0\t0\tunknown\t"
                   "0\t0\t0\tfixture\n",
                   FOX_TOK_IN_A, id, model, tin, tout, cache) > 0;
}

/* Agents: a1 (write:alpha, haiku, 1200 fresh, 5000 cache), a3 (write:alpha,
 * haiku, 100, 0), a2 (review:alpha, sonnet, 800, 100), b1 (fix:beta, haiku,
 * 6000, 300), b2 (write:beta, sonnet, 500, 50). d1 is a failed lane's agent
 * and r1 a research agent: neither counts. */
static bool fox_val_write_ledger(const char *path)
{
    FILE *f = fopen(path, "wb");
    bool ok;
    if (!f)
        return false;
    ok = fputs(FOX_TOK_HEAD, f) >= 0 &&
         fox_val_row(f, "a1", "claude-haiku-5-5", "1000", "200", "5000") &&
         fox_val_row(f, "a2", "claude-sonnet-4-6", "300", "500", "100") &&
         fox_val_row(f, "a3", "claude-haiku-5-5", "100", "0", "0") &&
         fox_val_row(f, "b1", "claude-haiku-5-5", "5000", "1000", "300") &&
         fox_val_row(f, "b2", "claude-sonnet-4-6", "400", "100", "50") &&
         fox_val_row(f, "d1", "claude-opus-4-7", "900000", "100000", "0") &&
         fox_val_row(f, "r1", "claude-opus-4-7", "7777777", "1", "0");
    return fclose(f) == 0 && ok;
}

static bool fox_val_write_meta(const char *root)
{
    return fox_tok_meta(root, "a1", "write:alpha") &&
           fox_tok_meta(root, "a2", "review:alpha") &&
           fox_tok_meta(root, "a3", "write:alpha") &&
           fox_tok_meta(root, "b1", "fix:beta") &&
           fox_tok_meta(root, "b2", "write:beta") &&
           fox_tok_meta(root, "d1", "write:delta") &&
           fox_tok_meta(root, "r1", "Fix inbound body re-fetch gap");
}

/* One repeated root message, a second message and an unrelated user turn. */
static bool fox_lead_write(const char *path)
{
    static const char first[] =
        "{\"type\":\"assistant\",\"isSidechain\":false,\"message\":{\"id\":\"first\","
        "\"usage\":{\"input_tokens\":2,\"cache_creation_input_tokens\":100,"
        "\"cache_read_input_tokens\":1000,\"output_tokens\":50}}}\n";
    static const char second[] =
        "{\"type\":\"assistant\",\"isSidechain\":false,\"message\":{\"id\":\"second\","
        "\"usage\":{\"input_tokens\":3,\"cache_creation_input_tokens\":200,"
        "\"cache_read_input_tokens\":3000,\"output_tokens\":70}}}\n";
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fputs(first, f) >= 0 && fputs(first, f) >= 0 &&
              fputs("{\"type\":\"user\",\"message\":{\"content\":\"hi\"}}\n", f) >= 0 &&
              fputs("{\"type\":\"assistant\",\"isSidechain\":true,\"message\":{\"usage\":null}}\n", f) >= 0 &&
              fputs(second, f) >= 0;
    return fclose(f) == 0 && ok;
}

static bool fox_lead_is(const struct json_value *data)
{
    const struct json_value *l = json_get(data, "lead");
    return json_get_bool(json_get(l, "measured")) &&
           json_get_int(json_get(l, "calls")) == 2 &&
           json_get_int(json_get(l, "input_tokens")) == 5 &&
           json_get_int(json_get(l, "cache_creation_tokens")) == 300 &&
           json_get_int(json_get(l, "cache_read_tokens")) == 4000 &&
           json_get_int(json_get(l, "output_tokens")) == 120 &&
           json_get_int(json_get(l, "fresh_total")) == 425 &&
           json_get_int(json_get(l, "skipped")) == 0 &&
           json_get_int(json_get(l, "duplicate_lines")) == 1 &&
           json_get_int(json_get(l, "share_cache_read_pct")) == 42 &&
           json_get_int(json_get(l, "share_output_pct")) == 6;
}

/* Runs the report on the fixture; `data` is an object the caller frees.
 * `session` is the lead transcript; a missing path leaves the lead unmeasured. */
static bool fox_val_run(const char *ledger, const char *outcomes,
                        const char *session, struct json_value *data,
                        char *reason, size_t cap)
{
    struct zcl_objectives_options o;
    memset(&o, 0, sizeof(o));
    o.experiments = ledger;
    o.outcomes = outcomes;
    o.session = session;
    o.now = FOX_TOK_NOW;
    json_init(data);
    json_set_object(data);
    return zcl_objectives_value_data(&o, data, reason, cap);
}

struct fox_val_want {
    const char *role;
    const char *model;
    int64_t agents, fresh, fresh_median, cache_median, share;
};

static bool fox_val_row_is(const struct json_value *rows, size_t i,
                           const struct fox_val_want *w)
{
    const struct json_value *r = json_at(rows, i);
    return r && strcmp(json_get_str(json_get(r, "role")), w->role) == 0 &&
           strcmp(json_get_str(json_get(r, "model")), w->model) == 0 &&
           json_get_int(json_get(r, "agents")) == w->agents &&
           json_get_int(json_get(r, "fresh_total")) == w->fresh &&
           json_get_int(json_get(r, "fresh_median")) == w->fresh_median &&
           json_get_int(json_get(r, "cache_median")) == w->cache_median &&
           json_get_int(json_get(r, "share_pct")) == w->share;
}

struct fox_val_role_want {
    const char *role;
    int64_t agents, fresh, share;
};

/* The role summary: write splits across two model families and must total
 * 1800 (20 percent), not two per-model shares. Roles in role order. */
static bool fox_val_role_is(const struct json_value *roles, size_t i,
                            const struct fox_val_role_want *w)
{
    const struct json_value *r = json_at(roles, i);
    return r && strcmp(json_get_str(json_get(r, "role")), w->role) == 0 &&
           json_get_int(json_get(r, "agents")) == w->agents &&
           json_get_int(json_get(r, "fresh_total")) == w->fresh &&
           json_get_int(json_get(r, "share_pct")) == w->share;
}

static bool fox_val_roles_check(const struct json_value *data)
{
    static const struct fox_val_role_want want[] = {
        {"write", 3, 1800, 20},
        {"review", 1, 800, 9},
        {"fix", 1, 6000, 69},
    };
    const struct json_value *roles = json_get(data, "roles");
    if (json_size(roles) != 3u)
        return false;
    for (size_t i = 0; i < 3u; i++)
        if (!fox_val_role_is(roles, i, &want[i]))
            return false;
    return true;
}

/* Rows sorted by fresh total, then the roles, totals, skipped and the
 * screen. */
static bool fox_val_check(const struct json_value *data)
{
    static const struct fox_val_want want[] = {
        {"fix", "haiku", 1, 6000, 6000, 300, 69},
        {"write", "haiku", 2, 1300, 650, 2500, 15},
        {"review", "sonnet", 1, 800, 800, 100, 9},
        {"write", "sonnet", 1, 500, 500, 50, 5},
    };
    const struct json_value *rows = json_get(data, "rows");
    const struct json_value *t = json_get(data, "totals");
    if (json_size(rows) != 4u)
        return false;
    for (size_t i = 0; i < 4u; i++)
        if (!fox_val_row_is(rows, i, &want[i]))
            return false;
    if (!fox_val_roles_check(data))
        return false;
    return json_get_int(json_get(t, "lanes_landed")) == 3 &&
           json_get_int(json_get(t, "lanes_joined")) == 2 &&
           json_get_int(json_get(t, "agents")) == 5 &&
           json_get_int(json_get(t, "fresh_total")) == 8600 &&
           json_get_int(json_get(data, "skipped")) == 0 &&
           strstr(json_get_str(json_get(data, "screen")), "fix") != NULL;
}

static bool fox_lead_incomplete(const char *ledger, const char *outcomes, const char *path,
                                const char *row, const char *coverage)
{
    if (!fox_lead_write(path))
        return false;
    FILE *f = fopen(path, "ab");
    if (!f)
        return false;
    bool wrote = fputs(row, f) >= 0;
    if (fclose(f) != 0 || !wrote)
        return false;
    struct json_value data;
    char reason[ZCL_OBJECTIVES_REASON_MAX] = "";
    bool ok = fox_val_run(ledger, outcomes, path, &data, reason, sizeof(reason));
    const struct json_value *lead = json_get(&data, "lead");
    ok = ok && !json_get_bool(json_get(lead, "measured")) &&
         json_get_str(json_get(lead, "reason"))[0] && !json_get(lead, "fresh_total") &&
         !json_get(lead, "share_output_pct") && (!coverage || json_get_int(json_get(lead, coverage)) == 1);
    json_free(&data);
    return ok;
}

static bool fox_val_model_families(const char *ledger, const char *outcomes,
                                   const char *session)
{
    static const struct fox_val_want want[] = {
        {"write", "fable", 2, 13, 6, 0, 43},
        {"write", "other", 3, 11, 4, 0, 36},
        {"write", "glm", 1, 3, 3, 0, 10},
        {"write", "kimi", 1, 2, 2, 0, 6},
        {"write", "gpt", 1, 1, 1, 0, 3},
    };
    FILE *f = fopen(ledger, "wb");
    if (!f)
        return false;
    bool ok = fputs(FOX_TOK_HEAD, f) >= 0 &&
              fox_val_row(f, "a1", "openai/gpt-5", "1", "0", "0") &&
              fox_val_row(f, "a1", "kimi", "2", "0", "0") &&
              fox_val_row(f, "a1", "glm-5.3", "3", "0", "0") &&
              fox_val_row(f, "a1", "codex", "4", "0", "0") &&
              fox_val_row(f, "a1", "gptish", "5", "0", "0") &&
              fox_val_row(f, "a1", "anthropic/claude-fable-5-1", "6", "0", "0") &&
              fox_val_row(f, "a1", "fable", "7", "0", "0") &&
              fox_val_row(f, "a1", "claude-fableish", "2", "0", "0");
    if (fclose(f) != 0 || !ok)
        return false;
    struct json_value data;
    char reason[ZCL_OBJECTIVES_REASON_MAX] = "";
    ok = fox_val_run(ledger, outcomes, session, &data, reason, sizeof(reason));
    const struct json_value *rows = json_get(&data, "rows");
    ok = ok && json_size(rows) == sizeof(want) / sizeof(want[0]);
    for (size_t i = 0; ok && i < sizeof(want) / sizeof(want[0]); i++)
        ok = fox_val_row_is(rows, i, &want[i]);
    json_free(&data);
    return ok;
}

static int fox_case_value(const char *root)
{
    int failures = 0;
    char ledger[1024], outcomes[1024], reason[ZCL_OBJECTIVES_REASON_MAX] = "";
    char none[1024], session[1024];
    struct json_value data;
    struct zcl_objective_value kpi;
    bool ok;
    (void)snprintf(ledger, sizeof(ledger), "%s/value_rows.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/value_outcomes.jsonl", root);
    (void)snprintf(none, sizeof(none), "%s/no_such_rows.tsv", root);
    (void)snprintf(session, sizeof(session), "%s/value_lead.jsonl", root);
    TEST("objectives: fleet.objectives.value groups joined agents by role and "
         "model with exact medians, totals and shares") {
        ASSERT(fox_val_write_ledger(ledger));
        ASSERT(fox_tok_write_outcomes(outcomes));
        ASSERT(fox_val_write_meta(root));
        ASSERT(setenv("Z23_AGENT_META_ROOT", root, 1) == 0);
        ok = fox_val_run(ledger, outcomes, none, &data, reason, sizeof(reason));
        if (ok)
            ok = fox_val_check(&data);
        json_free(&data);
        ASSERT(ok);
        ASSERT(fox_val_model_families(ledger, outcomes, none));
        PASS();
    }
    TEST("objectives: fleet.objectives.value reads the lead's usage from the "
         "session transcript by distinct root message ID") {
        ASSERT(fox_val_write_ledger(ledger));
        ASSERT(fox_tok_write_outcomes(outcomes));
        ASSERT(fox_val_write_meta(root));
        ASSERT(fox_lead_write(session));
        ASSERT(setenv("Z23_AGENT_META_ROOT", root, 1) == 0);
        ok = fox_val_run(ledger, outcomes, session, &data, reason,
                         sizeof(reason));
        if (ok)
            ok = fox_lead_is(&data);
        if (ok)
            ok = fox_lead_incomplete(ledger, outcomes, session,
                     "{\"type\":\"assistant\",\"isSidechain\":false,\"message\":{\"usage\":\"bad\"}}\n", "skipped") &&
                 fox_lead_incomplete(ledger, outcomes, session, "{\"message\":{\"usage\":\n", "skipped") &&
                 fox_lead_incomplete(ledger, outcomes, session,
                     "{\"type\":\"assistant\",\"isSidechain\":false,\"message\":{\"usage\":{}}}\n", "unkeyed") &&
                 fox_lead_incomplete(ledger, outcomes, session,
                     "{\"type\":\"assistant\",\"isSidechain\":false,\"message\":{\"id\":\"missing\",\"usage\":{}}}\n", NULL);
        json_free(&data);
        ASSERT(ok);
        PASS();
    }
    TEST("objectives: measured lead counts survive zero joined workers without a fabricated share") {
        ASSERT(fox_val_write_ledger(ledger));
        ASSERT(fox_tok_write_outcomes(outcomes));
        ASSERT(fox_lead_write(session));
        ASSERT(setenv("Z23_AGENT_META_ROOT", none, 1) == 0);
        ok = fox_val_run(ledger, outcomes, session, &data, reason, sizeof(reason));
        const struct json_value *lead = json_get(&data, "lead");
        const struct json_value *totals = json_get(&data, "totals");
        ok = ok && json_get_bool(json_get(lead, "measured")) &&
             json_get_int(json_get(lead, "output_tokens")) == 120 &&
             json_get_int(json_get(totals, "lanes_joined")) == 0 &&
             !json_get(lead, "share_cache_read_pct") && !json_get(lead, "share_output_pct") &&
             strstr(json_get_str(json_get(&data, "screen")), "share unmeasured");
        json_free(&data);
        ASSERT(setenv("Z23_AGENT_META_ROOT", root, 1) == 0);
        ASSERT(ok);
        PASS();
    }
    TEST("objectives: fleet.objectives.value marks the lead unmeasured, naming "
         "the cause, when the session transcript is missing") {
        const struct json_value *l;
        ASSERT(fox_val_write_ledger(ledger));
        ASSERT(fox_tok_write_outcomes(outcomes));
        ASSERT(fox_val_write_meta(root));
        ASSERT(setenv("Z23_AGENT_META_ROOT", root, 1) == 0);
        ok = fox_val_run(ledger, outcomes, none, &data, reason, sizeof(reason));
        l = json_get(&data, "lead");
        ok = ok && !json_get_bool(json_get(l, "measured")) &&
             strstr(json_get_str(json_get(l, "reason")),
                    "missing lead transcript") != NULL;
        json_free(&data);
        ASSERT(ok);
        PASS();
    }
    TEST("objectives: fleet.objectives.value leaves tokens_per_landed_commit "
         "unchanged on the same fixture") {
        ASSERT(fox_val_write_ledger(ledger));
        ASSERT(fox_tok_write_outcomes(outcomes));
        ASSERT(fox_val_write_meta(root));
        ASSERT(setenv("Z23_AGENT_META_ROOT", root, 1) == 0);
        ok = fox_val_run(ledger, outcomes, none, &data, reason, sizeof(reason));
        json_free(&data);
        ASSERT(ok);
        /* alpha 2100 (1200 + 800 + 100), beta 6500: the median is their mean. */
        kpi = fox_tok_measure(ledger, outcomes);
        ASSERT(kpi.measured);
        ASSERT_EQ(kpi.value, (int64_t)4300);
        ASSERT(strstr(kpi.note, "2 landed lanes joined") != NULL);
        PASS();
    }
    TEST("objectives: fleet.objectives.value is unmeasured, naming the cause, "
         "when the ledger is missing") {
        ok = fox_val_run(none, outcomes, none, &data, reason, sizeof(reason));
        json_free(&data);
        ASSERT(!ok);
        ASSERT(strstr(reason, "missing experiment ledger") != NULL);
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_index_cap(const char *root)
{
    int failures = 0;
    char ledger[1024], outcomes[1024], reason[256];
    (void)snprintf(ledger, sizeof(ledger), "%s/index.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/index.jsonl", root);
    TEST("objectives: capped agent index blocks both value and KPI totals") {
        ASSERT(fox_val_write_ledger(ledger));
        ASSERT(fox_tok_write_outcomes(outcomes));
        ASSERT(fox_val_write_meta(root));
        ASSERT(setenv("Z23_AGENT_META_ROOT", root, 1) == 0);
        for (unsigned i = 0; i <= ZCL_AGENT_INDEX_FILE_CAP; i++) {
            char id[32];
            (void)snprintf(id, sizeof(id), "extra-%u", i);
            ASSERT(fox_tok_meta(root, id, "research"));
        }
        struct json_value data;
        bool ok = fox_val_run(ledger, outcomes, ledger, &data, reason, sizeof(reason));
        json_free(&data);
        ASSERT(!ok);
        ASSERT(strstr(reason, "scan cap hit"));
        struct zcl_objective_value kpi = fox_tok_measure(ledger, outcomes);
        ASSERT(!kpi.measured);
        ASSERT(strstr(kpi.reason, "scan cap hit"));
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_value_cap(const char *root)
{
    int failures = 0;
    char ledger[1024], outcomes[1024], reason[256];
    (void)snprintf(ledger, sizeof(ledger), "%s/cap.tsv", root);
    (void)snprintf(outcomes, sizeof(outcomes), "%s/cap.jsonl", root);
    TEST("objectives: value and KPI refuse more than 4096 landed lanes") {
        ASSERT(fox_val_write_ledger(ledger));
        FILE *fp = fopen(outcomes, "wb");
        ASSERT(fp);
        for (unsigned i = 0; i <= 4096; i++) {
            char lane[32];
            (void)snprintf(lane, sizeof(lane), "cap-%u", i);
            ASSERT(fox_tok_outcome(fp, FOX_TOK_IN_A, "landed", lane));
        }
        ASSERT(fclose(fp) == 0);
        struct json_value data;
        bool ok = fox_val_run(ledger, outcomes, ledger, &data, reason, sizeof(reason));
        json_free(&data);
        ASSERT(!ok);
        ASSERT(strstr(reason, "scan cap hit"));
        struct zcl_objective_value kpi = fox_tok_measure(ledger, outcomes);
        ASSERT(!kpi.measured);
        ASSERT(strstr(kpi.reason, "scan cap hit"));
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_value_wired(void)
{
    int failures = 0;
    char root[512];
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "value");
    failures += fox_case_value(root);
    failures += fox_case_value_cap(root);
    failures += fox_case_index_cap(root);
    (void)unsetenv("Z23_AGENT_META_ROOT");
    (void)test_rm_rf_recursive(root);
    return failures;
}

int test_fleet_objectives_tokens(void);
int test_fleet_objectives_tokens(void)
{
    int failures = 0;
    failures += fox_case_tokens();
    failures += fox_case_tokens_wired();
    failures += fox_case_value_wired();
    if (failures == 0)
        printf("test_fleet_objectives_tokens: all passed\n");
    else
        printf("test_fleet_objectives_tokens: %d FAILED\n", failures);
    return failures;
}
