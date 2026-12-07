/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: direct handler cases for fleet.contrib.autopilot. */
#include "test/test_core.h"

#include "command/native_contrib_autopilot_cmd.h"
#include "command/native_contrib_init.h"
#include "command/native_contrib_schema.h"
#include "command/native_contrib_telemetry.h"
#include "json/json.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include "contrib_runner_e2e.h"
#include <sys/stat.h>
#include <unistd.h>
#endif

static const char k_sha[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static void set_hex(char *dst, char bit)
{
    memset(dst, bit, 64);
    dst[64] = '\0';
}
static int join2(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= cap) return 0;
    return 1;
}
static int write_json(const char *path, const struct json_value *doc)
{
    char buf[65536];
    size_t n = json_write(doc, buf, sizeof buf);
    if (n == 0 || n >= sizeof buf) return 0;
    return zcl_contrib_init_write(path, buf, n, true, NULL, NULL, 0);
}
static void fill_pol(struct zcl_contrib_worker_policy *policy, const char *glob)
{
    memset(policy, 0, sizeof *policy);
    set_hex(policy->pinned_maintainers[0], 'a');
    policy->pinned_count = 1;
    policy->allowed_areas[0] = ZCL_CONTRIB_AREA_CLI_UX;
    policy->allowed_area_count = 1;
    snprintf(policy->allowed_path_globs[0], sizeof policy->allowed_path_globs[0],
             "%s", glob);
    policy->allowed_glob_count = 1;
    policy->execution_mode = ZCL_CONTRIB_EXEC_FULL_LOCAL;
    policy->max_concurrency = 1;
    policy->max_est_tokens_per_job = 100000;
    policy->max_walltime_s = 3600;
    policy->daily_jobs_max = 4;
    snprintf(policy->handle, sizeof policy->handle, "slice6b");
}
static int write_policy(const char *path, const char *glob)
{
    struct zcl_contrib_worker_policy policy;
    struct json_value doc;
    int ok;
    fill_pol(&policy, glob);
    json_init(&doc);
    ok = zcl_contrib_worker_policy_to_json(&policy, &doc);
    if (ok) ok = write_json(path, &doc);
    json_free(&doc);
    return ok;
}
static void job_set(struct zcl_contrib_job *job, const char *card,
                    enum zcl_contrib_difficulty difficulty, int tokens,
                    const char *sha, const char *path, const char *focus)
{
    memset(job, 0, sizeof *job);
    snprintf(job->card_id, sizeof job->card_id, "%s", card);
    job->area = ZCL_CONTRIB_AREA_CLI_UX;
    job->difficulty = difficulty;
    snprintf(job->base_commit, sizeof job->base_commit, "%s", sha);
    snprintf(job->owned_paths[0], sizeof job->owned_paths[0], "%s", path);
    job->owned_path_count = 1;
    snprintf(job->test_group, sizeof job->test_group, "cli_case");
    job->offload_ok = true;
    job->lease_ttl_s = 3600;
    job->max_attempts = 2;
    job->est_tokens = tokens;
    snprintf(job->summary, sizeof job->summary, "autopilot cli case");
    snprintf(job->focus_ranges[0], sizeof job->focus_ranges[0], "%s", focus);
    job->focus_count = 1;
    job->expires_at = 2000000000;
}
static int add_need_ids(struct json_value *post, const char *id,
                        const char *author, int64_t created)
{
    if (!json_push_kv_str(post, "id", id)) return 0;
    if (!json_push_kv_str(post, "kind", "need")) return 0;
    if (!json_push_kv_str(post, "author_pubkey", author)) return 0;
    return json_push_kv_int(post, "created_at", created);
}
static int add_need(struct json_value *posts, const char *id, const char *author,
                    int64_t created, const struct zcl_contrib_job *job)
{
    struct json_value post;
    struct json_value body;
    int ok;
    json_init(&post);
    json_init(&body);
    json_set_object(&post);
    ok = zcl_contrib_job_to_json(job, &body);
    if (ok) ok = add_need_ids(&post, id, author, created);
    if (ok) ok = json_push_kv(&post, "body", &body);
    if (ok) ok = json_push_back(posts, &post);
    json_free(&post);
    json_free(&body);
    return ok;
}
static int board_begin(struct json_value *doc, struct json_value *posts)
{
    json_init(doc);
    json_init(posts);
    json_set_object(doc);
    json_set_array(posts);
    return json_push_kv_int(doc, "now", 1700000000);
}
static int board_finish(struct json_value *doc, struct json_value *posts,
                        const char *path)
{
    int ok = json_push_kv(doc, "posts", posts);
    if (ok) ok = write_json(path, doc);
    json_free(posts);
    json_free(doc);
    return ok;
}
static int write_empty_board(const char *path)
{
    struct json_value doc;
    struct json_value posts;
    if (!board_begin(&doc, &posts)) return 0;
    return board_finish(&doc, &posts, path);
}
static int req_base(struct json_value *input, const char *config,
                    const char *board, const char *repo, const char *who)
{
    json_free(input);
    json_init(input);
    json_set_object(input);
    if (!json_push_kv_str(input, "config", config)) return 0;
    if (!json_push_kv_str(input, "board_file", board)) return 0;
    if (!json_push_kv_str(input, "repo_root", repo)) return 0;
    return json_push_kv_str(input, "claimant_pubkey", who);
}
static int req_tick(struct json_value *input, const char *config,
                    const char *board, const char *repo, const char *state,
                    const char *who, const char *bin, int dry)
{
    if (!req_base(input, config, board, repo, who)) return 0;
    if (!json_push_kv_str(input, "state_dir", state)) return 0;
    if (!json_push_kv_str(input, "driver", "grok")) return 0;
    if (!json_push_kv_str(input, "driver_bin", bin)) return 0;
    if (!json_push_kv_bool(input, "dry_run", dry ? true : false)) return 0;
    return json_push_kv_int(input, "now", 1700000000);
}
static void call_it(const struct json_value *input, struct zcl_command_reply *reply)
{
    struct zcl_command_request req;
    memset(&req, 0, sizeof req);
    req.input = input;
    zcl_native_handle_fleet_contrib_autopilot(&req, reply);
}
static void reply_reset(struct zcl_command_reply *reply)
{
    zcl_command_reply_free(reply);
    zcl_command_reply_init(reply, "zcl.contrib_autopilot.v1");
}
static const char *field(const struct zcl_command_reply *reply, const char *key)
{
    const struct json_value *value = json_get(&reply->data, key);
    const char *text = value ? json_get_str(value) : NULL;
    return text ? text : "";
}
static int field_eq_i(const struct zcl_command_reply *reply, const char *key,
                      int64_t want)
{
    const struct json_value *value = json_get(&reply->data, key);
    if (!value || value->type != JSON_INT) return 0;
    return value->val.i == want;
}
static int passed(const struct zcl_command_reply *reply)
{
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}
static int failed_msg(const struct zcl_command_reply *reply, const char *needle)
{
    if (reply->status != ZCL_COMMAND_STATUS_FAILED) return 0;
    if (!reply->error.message[0]) return 0;
    return strstr(reply->error.message, needle) != NULL;
}

static int t_dry(void)
{
    struct zcl_command_reply reply;
    struct json_value input;
    struct json_value doc;
    struct json_value posts;
    struct zcl_contrib_worker_policy policy;
    struct zcl_contrib_job alpha;
    struct zcl_contrib_job zeta;
    struct zcl_contrib_job decoy;
    char dir[PATH_MAX];
    char cfg[PATH_MAX];
    char board[PATH_MAX];
    char bin[PATH_MAX];
    char who[65];
    char other[65];
    char id_a[65];
    char id_z[65];
    char id_d[65];
    int failures = 0;
    dir[0] = '\0';
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.contrib_autopilot.v1");
    TEST_CASE("dry_run selects the highest-priority pinned job") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "apdry"));
        ASSERT(join2(cfg, sizeof cfg, dir, "worker.json"));
        ASSERT(join2(board, sizeof board, dir, "board.json"));
        ASSERT(join2(bin, sizeof bin, dir, "grok"));
        ASSERT(write_policy(cfg, "tests/**"));
        ASSERT(zcl_contrib_init_write(bin, "probe\n", 6, true, NULL, NULL, 0));
        fill_pol(&policy, "tests/**");
        set_hex(who, 'b');
        set_hex(other, 'c');
        set_hex(id_a, '1');
        set_hex(id_z, '2');
        set_hex(id_d, '3');
        job_set(&alpha, "card-alpha", ZCL_CONTRIB_DIFF_S, 9000, k_sha,
                "tests/alpha.c", "tests/alpha.c:1-2");
        job_set(&zeta, "card-zeta", ZCL_CONTRIB_DIFF_M, 100, k_sha,
                "tests/zeta.c", "tests/zeta.c:1-2");
        job_set(&decoy, "card-decoy", ZCL_CONTRIB_DIFF_S, 1, k_sha,
                "tests/decoy.c", "tests/decoy.c:1-2");
        ASSERT(board_begin(&doc, &posts));
        ASSERT(add_need(&posts, id_z, policy.pinned_maintainers[0], 1000, &zeta));
        ASSERT(add_need(&posts, id_d, other, 1001, &decoy));
        ASSERT(add_need(&posts, id_a, policy.pinned_maintainers[0], 1002, &alpha));
        ASSERT(board_finish(&doc, &posts, board));
        ASSERT(req_tick(&input, cfg, board, dir, dir, who, bin, 1));
        call_it(&input, &reply);
        ASSERT(passed(&reply));
        ASSERT_STR_EQ(field(&reply, "outcome"), "submitted");
        ASSERT_STR_EQ(field(&reply, "reason"), "dry_run");
        ASSERT_STR_EQ(field(&reply, "card_id"), "card-alpha");
        ASSERT_STR_EQ(field(&reply, "final_state"), "done");
        ASSERT_STR_EQ(field(&reply, "driver_used"), "grok");
        ASSERT(field_eq_i(&reply, "ticks_run", 1));
        ASSERT(field_eq_i(&reply, "attempts_used", 0));
    } TEST_END
    json_free(&input);
    zcl_command_reply_free(&reply);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int t_pause(void)
{
    struct zcl_command_reply reply;
    struct json_value input;
    char dir[PATH_MAX];
    char cfg[PATH_MAX];
    char board[PATH_MAX];
    char pause[PATH_MAX];
    char who[65];
    int failures = 0;
    dir[0] = '\0';
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.contrib_autopilot.v1");
    TEST_CASE("a pause sentinel stops the autopilot before a driver runs") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "appause"));
        ASSERT(join2(cfg, sizeof cfg, dir, "worker.json"));
        ASSERT(join2(board, sizeof board, dir, "board.json"));
        ASSERT(join2(pause, sizeof pause, dir, "pause.sentinel"));
        ASSERT(write_policy(cfg, "tests/**"));
        ASSERT(write_empty_board(board));
        ASSERT(zcl_contrib_pause_set(pause, true, "operator"));
        set_hex(who, 'b');
        ASSERT(req_base(&input, cfg, board, dir, who));
        ASSERT(json_push_kv_str(&input, "state_dir", dir));
        ASSERT(json_push_kv_int(&input, "now", 1700000000));
        call_it(&input, &reply);
        ASSERT(passed(&reply));
        ASSERT_STR_EQ(field(&reply, "outcome"), "paused");
        ASSERT_STR_EQ(field(&reply, "final_state"), "paused");
        ASSERT_STR_EQ(field(&reply, "driver_used"), "");
        ASSERT(field_eq_i(&reply, "attempts_used", 0));
        ASSERT(field_eq_i(&reply, "ticks_run", 1));
    } TEST_END
    json_free(&input);
    zcl_command_reply_free(&reply);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int t_reject(void)
{
    struct zcl_command_reply reply;
    struct json_value input;
    char dir[PATH_MAX];
    char cfg[PATH_MAX];
    char board[PATH_MAX];
    char who[65];
    int failures = 0;
    dir[0] = '\0';
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.contrib_autopilot.v1");
    set_hex(who, 'b');
    TEST_CASE("autopilot fails closed on a bad key, traversal, and a symlink") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "aprej"));
        ASSERT(join2(cfg, sizeof cfg, dir, "worker.json"));
        ASSERT(join2(board, sizeof board, dir, "board.json"));
        ASSERT(write_policy(cfg, "tests/**"));
        ASSERT(write_empty_board(board));
        ASSERT(req_base(&input, cfg, board, ".", "zz"));
        call_it(&input, &reply);
        ASSERT(failed_msg(&reply, "64 lowercase hex"));
        reply_reset(&reply);
        ASSERT(req_base(&input, cfg, board, "../outside", who));
        call_it(&input, &reply);
        ASSERT(failed_msg(&reply, "traversal"));
#if !defined(_WIN32)
        {
            char linkpath[PATH_MAX];
            ASSERT(join2(linkpath, sizeof linkpath, dir, "link.json"));
            ASSERT(symlink("worker.json", linkpath) == 0);
            reply_reset(&reply);
            ASSERT(req_base(&input, linkpath, board, dir, who));
            call_it(&input, &reply);
            ASSERT(failed_msg(&reply, "policy"));
        }
#endif
    } TEST_END
    json_free(&input);
    zcl_command_reply_free(&reply);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

#if !defined(_WIN32)
static const char k_base[] = "int owned_ok(void) { return 1; }\n";
static const char k_happy[] =
    "#!/bin/sh\n"
    "cwd=\n"
    "while [ $# -gt 0 ]; do\n"
    "  if [ \"$1\" = \"--cwd\" ]; then cwd=$2; shift 2; else shift; fi\n"
    "done\n"
    "printf 'int owned_ok(void) { return 2; }\\n' > \"$cwd/src/owned.c\"\n";

static int mode0600(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode) && ((unsigned)st.st_mode & 0777u) == 0600u &&
           st.st_size > 0;
}

static int sha64(const char *text)
{
    size_t i;
    if (!text || strlen(text) != 64) return 0;
    for (i = 0; i < 64; i++) {
        char c = text[i];
        if (c < '0' || c > 'f') return 0;
        if (c > '9' && c < 'a') return 0;
    }
    return 1;
}

static int t_live(void)
{
    struct cr_fix fix;
    struct zcl_command_reply reply;
    struct json_value input;
    struct json_value doc;
    struct json_value posts;
    struct zcl_contrib_worker_policy policy;
    struct zcl_contrib_job job;
    char state[PATH_MAX];
    char cfg[PATH_MAX];
    char board[PATH_MAX];
    char who[65];
    char need[65];
    int failures = 0;
    memset(&fix, 0, sizeof fix);
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.contrib_autopilot.v1");
    TEST_CASE("a live tick exports a 0600 bundle and its sha256") {
        ASSERT(cr_open(&fix, "aplive") == 0);
        ASSERT(cr_init(&fix, "src/owned.c", k_base) == 0);
        ASSERT(cr_join(fix.driver, sizeof fix.driver, fix.root, "grok") == 0);
        ASSERT(cr_write_exec(fix.driver, k_happy) == 0);
        ASSERT(join2(state, sizeof state, fix.root, "state"));
        ASSERT(join2(cfg, sizeof cfg, fix.root, "worker.json"));
        ASSERT(join2(board, sizeof board, fix.root, "board.json"));
        ASSERT(write_policy(cfg, "src/**"));
        fill_pol(&policy, "src/**");
        job_set(&job, "card-slice-6b", ZCL_CONTRIB_DIFF_S, 200, fix.sha,
                "src/owned.c", "src/owned.c:1-3");
        set_hex(who, 'b');
        set_hex(need, 'e');
        ASSERT(board_begin(&doc, &posts));
        ASSERT(add_need(&posts, need, policy.pinned_maintainers[0], 1000, &job));
        ASSERT(board_finish(&doc, &posts, board));
        ASSERT(req_base(&input, cfg, board, fix.repo, who));
        ASSERT(json_push_kv_str(&input, "state_dir", state));
        ASSERT(json_push_kv_str(&input, "scratch_parent", fix.scratch));
        ASSERT(json_push_kv_str(&input, "driver", "grok"));
        ASSERT(json_push_kv_str(&input, "driver_bin", fix.driver));
        ASSERT(json_push_kv_int(&input, "now", 1700000000));
        call_it(&input, &reply);
        ASSERT(passed(&reply));
        ASSERT_STR_EQ(field(&reply, "outcome"), "submitted");
        ASSERT_STR_EQ(field(&reply, "reason"), "submitted");
        ASSERT_STR_EQ(field(&reply, "card_id"), "card-slice-6b");
        ASSERT_STR_EQ(field(&reply, "final_state"), "awaiting_verdict");
        ASSERT_STR_EQ(field(&reply, "driver_used"), "grok");
        ASSERT(field(&reply, "bundle_path")[0] != '\0');
        ASSERT(mode0600(field(&reply, "bundle_path")));
        ASSERT(sha64(field(&reply, "bundle_sha256")));
        ASSERT(cr_tree_ok(&fix));
    } TEST_END
    json_free(&input);
    zcl_command_reply_free(&reply);
    cr_drop(&fix);
    return failures;
}
#endif

int contrib_autopilot_cli_cases(void)
{
    int n = t_dry() + t_pause() + t_reject();
#if !defined(_WIN32)
    n += t_live();
#endif
    return n;
}
