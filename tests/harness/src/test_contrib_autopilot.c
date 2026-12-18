/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove autopilot guardrails, auto-lesson capture, and the
 *          verified-impact receipt. Fixtures stay under test-tmp.
 *          Diagnostic text names a synthetic src/port.c leaf. */
#include "test/test_core.h"

#if !defined(_WIN32)
#include "contrib_runner_e2e.h"
#include "command/native_contrib_autopilot.h"
#include "command/native_contrib_autopilot_cmd.h"
#include "command/native_contrib_init.h"
#include "command/native_contrib_lesson_store.h"
#include "command/native_contrib_schema.h"
#include "json/json.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char k_sha[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char k_base[] = "int owned_ok(void) { return 1; }\n";
static const char k_fail[] =
    "#!/bin/sh\n"
    "printf '%s\\n' 'src/port.c:8: error: O_NOFOLLOW undeclared (first use)' >&2\n"
    "exit 1\n";
static const char k_badge[] =
    "[![Z23 Verified](https://z23.sh/api/v1/contrib/badge.svg?key=";

static int join2(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    return n > 0 && (size_t)n < cap;
}

static void set_hex(char *dst, char bit)
{
    memset(dst, bit, 64);
    dst[64] = '\0';
}

static int write_json(const char *path, const struct json_value *doc)
{
    char buf[65536];
    size_t n = json_write(doc, buf, sizeof buf);
    if (n == 0 || n >= sizeof buf) return 0;
    return zcl_contrib_init_write(path, buf, n, true, NULL, NULL, 0);
}

static void fill_pol(struct zcl_contrib_worker_policy *p, const char *glob,
                     enum zcl_contrib_area area)
{
    memset(p, 0, sizeof *p);
    set_hex(p->pinned_maintainers[0], 'a');
    p->pinned_count = 1;
    p->allowed_areas[0] = area;
    p->allowed_area_count = 1;
    snprintf(p->allowed_path_globs[0], sizeof p->allowed_path_globs[0], "%s",
             glob);
    p->allowed_glob_count = 1;
    p->execution_mode = ZCL_CONTRIB_EXEC_FULL_LOCAL;
    p->max_concurrency = 1;
    p->max_est_tokens_per_job = 100000;
    p->max_walltime_s = 3600;
    p->daily_jobs_max = 8;
    snprintf(p->handle, sizeof p->handle, "slicev3");
}

static int write_policy(const char *path, const char *glob,
                        enum zcl_contrib_area area)
{
    struct zcl_contrib_worker_policy policy;
    struct json_value doc;
    int ok;
    fill_pol(&policy, glob, area);
    json_init(&doc);
    ok = zcl_contrib_worker_policy_to_json(&policy, &doc);
    if (ok) ok = write_json(path, &doc);
    json_free(&doc);
    return ok;
}

static void job_set(struct zcl_contrib_job *job, const char *card,
                    enum zcl_contrib_area area, const char *sha)
{
    memset(job, 0, sizeof *job);
    snprintf(job->card_id, sizeof job->card_id, "%s", card);
    job->area = area;
    job->difficulty = ZCL_CONTRIB_DIFF_S;
    snprintf(job->base_commit, sizeof job->base_commit, "%s", sha);
    snprintf(job->owned_paths[0], sizeof job->owned_paths[0], "src/owned.c");
    job->owned_path_count = 1;
    snprintf(job->test_group, sizeof job->test_group, "contrib_autopilot");
    job->offload_ok = true;
    job->lease_ttl_s = 3600;
    job->max_attempts = 1;
    job->est_tokens = 200;
    snprintf(job->summary, sizeof job->summary, "autopilot feedback");
    snprintf(job->focus_ranges[0], sizeof job->focus_ranges[0], "src/owned.c:1-3");
    job->focus_count = 1;
    job->expires_at = 2000000000LL;
}

static int add_need(struct json_value *posts, const char *id, const char *author,
                    const struct zcl_contrib_job *job)
{
    struct json_value post;
    struct json_value body;
    int ok;
    json_init(&post);
    json_init(&body);
    json_set_object(&post);
    ok = zcl_contrib_job_to_json(job, &body);
    if (ok) ok = json_push_kv_str(&post, "id", id);
    if (ok) ok = json_push_kv_str(&post, "kind", "need");
    if (ok) ok = json_push_kv_str(&post, "author_pubkey", author);
    if (ok) ok = json_push_kv_int(&post, "created_at", 1000);
    if (ok) ok = json_push_kv(&post, "body", &body);
    if (ok) ok = json_push_back(posts, &post);
    json_free(&post);
    json_free(&body);
    return ok;
}

static int write_board(const char *path, const char *author,
                       const struct zcl_contrib_job *job)
{
    struct json_value doc;
    struct json_value posts;
    char id[65];
    int ok;
    set_hex(id, 'e');
    json_init(&doc);
    json_init(&posts);
    json_set_object(&doc);
    json_set_array(&posts);
    ok = json_push_kv_int(&doc, "now", 1700000000);
    if (ok) ok = add_need(&posts, id, author, job);
    if (ok) ok = json_push_kv(&doc, "posts", &posts);
    if (ok) ok = write_json(path, &doc);
    json_free(&posts);
    json_free(&doc);
    return ok;
}

static const char *field(const struct zcl_command_reply *reply, const char *key)
{
    const struct json_value *value = json_get(&reply->data, key);
    const char *text = value ? json_get_str(value) : NULL;
    return text ? text : "";
}

static int absent(const char *path)
{
    struct stat st;
    return stat(path, &st) != 0;
}

static int mode0600(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode) && ((unsigned)st.st_mode & 0777u) == 0600u;
}

static int boxed74(const char *s)
{
    int borders = 0;
    const char *p = s;
    if (!s || !s[0]) return 0;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t n = nl != NULL ? (size_t)(nl - p) : strlen(p);
        if ((p[0] == '+' || p[0] == '|') && n != 74) return 0;
        if (p[0] == '+') borders++;
        if (nl == NULL) break;
        p = nl + 1;
    }
    return borders == 2;
}

static int lesson_hits(const char *path, const char *id)
{
    struct zcl_contrib_lesson_v1 rows[8];
    size_t n = 0;
    size_t i;
    memset(rows, 0, sizeof rows);
    if (!zcl_contrib_lesson_store_load(path, rows, 8, &n)) return -1;
    for (i = 0; i < n; i++) {
        if (strcmp(rows[i].lesson_id, id) == 0)
            return (int)rows[i].hits_7d;
    }
    return -1;
}

static void lim_open(struct zcl_contrib_budget_limits *lim)
{
    memset(lim, 0, sizeof *lim);
    lim->max_jobs_per_day = 100;
    lim->max_tokens_per_day = 1000000;
    lim->max_driver_minutes_per_day = 1000;
    lim->max_submissions_per_hour = 100;
    lim->circuit_breaker_fails = 5;
}

static int t_clean(void)
{
    char root[PATH_MAX];
    char state[PATH_MAX];
    char cfg[PATH_MAX];
    char board[PATH_MAX];
    char bin[PATH_MAX];
    char lessons[PATH_MAX];
    char who[65];
    char pin[65];
    struct zcl_contrib_job job;
    struct json_value input;
    struct zcl_command_request req;
    struct zcl_command_reply reply;
    int failures = 0;
    memset(root, 0, sizeof root);
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.contrib_autopilot.v1");
    TEST_CASE("a clean dry-run tick emits the receipt and writes no lesson") {
        ASSERT(test_mkdtemp(root, sizeof root, "apfb"));
        ASSERT(join2(state, sizeof state, root, "state"));
        ASSERT(join2(cfg, sizeof cfg, root, "worker.json"));
        ASSERT(join2(board, sizeof board, root, "board.json"));
        ASSERT(join2(bin, sizeof bin, root, "grok"));
        ASSERT(join2(lessons, sizeof lessons, state, "lessons.jsonl"));
        ASSERT(mkdir(state, 0700) == 0);
        set_hex(who, 'b');
        set_hex(pin, 'a');
        job_set(&job, "card-clean", ZCL_CONTRIB_AREA_CLI_UX, k_sha);
        ASSERT(write_policy(cfg, "src/**", ZCL_CONTRIB_AREA_CLI_UX));
        ASSERT(write_board(board, pin, &job));
        ASSERT(zcl_contrib_init_write(bin, "#!/bin/sh\nexit 0\n", 17, true,
                                      NULL, NULL, 0));
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "config", cfg));
        ASSERT(json_push_kv_str(&input, "board_file", board));
        ASSERT(json_push_kv_str(&input, "repo_root", root));
        ASSERT(json_push_kv_str(&input, "claimant_pubkey", who));
        ASSERT(json_push_kv_str(&input, "state_dir", state));
        ASSERT(json_push_kv_str(&input, "driver", "grok"));
        ASSERT(json_push_kv_str(&input, "driver_bin", bin));
        ASSERT(json_push_kv_bool(&input, "dry_run", true));
        ASSERT(json_push_kv_int(&input, "now", 1700000000));
        memset(&req, 0, sizeof req);
        req.input = &input;
        zcl_native_handle_fleet_contrib_autopilot(&req, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(field(&reply, "outcome"), "submitted");
        ASSERT_STR_EQ(field(&reply, "reason"), "dry_run");
        ASSERT_STR_EQ(field(&reply, "card_id"), "card-clean");
        ASSERT(json_get(&reply.data, "guardrails") == NULL);
        ASSERT(json_get(&reply.data, "lesson_recorded") == NULL);
        ASSERT(strstr(field(&reply, "receipt_ascii"),
                      "Z23 VERIFIED IMPACT RECEIPT") != NULL);
        ASSERT(boxed74(field(&reply, "receipt_ascii")));
        ASSERT(strstr(field(&reply, "badge_markdown"), k_badge) ==
               field(&reply, "badge_markdown"));
        ASSERT(strstr(field(&reply, "badge_markdown"), who) != NULL);
        ASSERT(absent(lessons));
    } TEST_END
    json_free(&input);
    zcl_command_reply_free(&reply);
    if (root[0]) test_rm_rf(root);
    return failures;
}

static void fill_cfg(struct zcl_contrib_autopilot_cfg *cfg, const struct cr_fix *f,
                     const char *state, const char *me,
                     const struct zcl_contrib_worker_policy *pol,
                     const struct zcl_contrib_budget_limits *lim, int dry)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->repo_root = f->repo;
    cfg->state_dir = state;
    cfg->scratch_parent = f->scratch;
    cfg->claimant_pubkey = me;
    cfg->policy = pol;
    cfg->limits = lim;
    cfg->driver_override = "grok";
    cfg->driver_bin_override = f->driver;
    cfg->model_opt = "";
    cfg->timeout_ms = 20000;
    cfg->now_unix = 1700000000;
    cfg->dry_run = dry ? true : false;
}

static int t_loop(void)
{
    struct cr_fix f;
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_budget_limits lim;
    struct zcl_contrib_job job;
    struct zcl_contrib_autopilot_cfg cfg;
    struct zcl_contrib_autopilot_candidate cand;
    struct zcl_contrib_autopilot_result got;
    char state[PATH_MAX];
    char lessons[PATH_MAX];
    char me[65];
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("a MinGW O_NOFOLLOW failure is the next tick's guardrail") {
        ASSERT(cr_open(&f, "apfb") == 0);
        ASSERT(cr_init(&f, "src/owned.c", k_base) == 0);
        ASSERT(cr_join(f.driver, sizeof f.driver, f.root, "grok") == 0);
        ASSERT(cr_write_exec(f.driver, k_fail) == 0);
        ASSERT(cr_join(state, sizeof state, f.root, "state") == 0);
        ASSERT(cr_join(lessons, sizeof lessons, state, "lessons.jsonl") == 0);
        fill_pol(&pol, "src/**", ZCL_CONTRIB_AREA_WIN32_PORTABILITY);
        job_set(&job, "card-win32-ono", ZCL_CONTRIB_AREA_WIN32_PORTABILITY, f.sha);
        cr_hex_fill(me, 64, 'b');
        lim_open(&lim);
        fill_cfg(&cfg, &f, state, me, &pol, &lim, 0);
        memset(&cand, 0, sizeof cand);
        cand.job = job;
        memcpy(cand.maintainer_pubkey, pol.pinned_maintainers[0], 65);
        ASSERT(zcl_contrib_autopilot_tick(&cfg, &cand, 1, &got) ==
               ZCL_AP_TICK_EXEC_FAILED);
        ASSERT(got.lesson_recorded);
        ASSERT_STR_EQ(got.reason, "driver_exit");
        ASSERT(got.guardrails[0] == '\0');
        ASSERT(got.receipt_ascii[0] == '\0');
        ASSERT(mode0600(lessons));
        ASSERT(lesson_hits(lessons, "WIN32_POSIX_O_NOFOLLOW") == 1);
        cfg.dry_run = true;
        ASSERT(zcl_contrib_autopilot_tick(&cfg, &cand, 1, &got) ==
               ZCL_AP_TICK_SUBMITTED);
        ASSERT(!got.lesson_recorded);
        ASSERT(strstr(got.guardrails, "[GUARDRAIL-1]") != NULL);
        ASSERT(strstr(got.guardrails, "WIN32_POSIX_O_NOFOLLOW") != NULL);
        ASSERT(boxed74(got.receipt_ascii));
        ASSERT(strstr(got.receipt_ascii, "Z23 VERIFIED IMPACT RECEIPT") != NULL);
        ASSERT(strstr(got.badge_markdown, k_badge) == got.badge_markdown);
        ASSERT(strstr(got.badge_markdown, me) != NULL);
        ASSERT(lesson_hits(lessons, "WIN32_POSIX_O_NOFOLLOW") == 1);
        ASSERT(cr_tree_ok(&f));
    } TEST_END
    cr_drop(&f);
    return failures;
}
#endif

int test_contrib_autopilot(void)
{
#if !defined(_WIN32)
    return t_clean() + t_loop();
#else
    return 0;
#endif
}
