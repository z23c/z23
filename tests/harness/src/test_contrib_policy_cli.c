/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.policy show, preset, mission, pause, and simulate. */
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "command/native_contrib_mission_catalog.h"
#include "command/native_contrib_roi_freshness.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#else
#include <unistd.h>
#endif
void zcl_native_handle_fleet_contrib_policy(const struct zcl_command_request *,
                                            struct zcl_command_reply *);
static const char k_mission[] = "windows-exe:60,fresh-sync-2x:40";
static const char *const k_area[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};
static const char k_jobs[] =
    "{\"card_id\":\"win-blocker\",\"area\":\"win32-portability\","
    "\"difficulty\":\"S\",\"needle\":8500,\"est_tokens\":1000,\"land_bps\":10000}\n"
    "{\"card_id\":\"perf-sync\",\"area\":\"codecs-parsers\","
    "\"difficulty\":\"M\",\"needle\":7500,\"est_tokens\":1500,\"land_bps\":10000}\n"
    "{\"card_id\":\"docs-note\",\"area\":\"docs-claims\","
    "\"difficulty\":\"S\",\"needle\":10000,\"est_tokens\":500,\"land_bps\":10000}\n"
    "{\"card_id\":\"cli-polish\",\"area\":\"cli-ux\","
    "\"difficulty\":\"S\",\"needle\":4000,\"est_tokens\":1000,\"land_bps\":10000}\n"
    "{\"card_id\":\"win-small\",\"area\":\"win32-portability\","
    "\"difficulty\":\"L\",\"needle\":4000,\"est_tokens\":2000,\"land_bps\":10000}\n";
static void call(struct json_value *in, struct zcl_command_reply *reply)
{
    struct zcl_command_request req;
    memset(&req, 0, sizeof req);
    req.input = in;
    zcl_native_handle_fleet_contrib_policy(&req, reply);
}
static void obj(struct json_value *in)
{
    json_init(in);
    json_set_object(in);
}
static void recycle(struct json_value *in, struct zcl_command_reply *reply)
{
    zcl_command_reply_free(reply);
    json_free(in);
    obj(in);
    zcl_command_reply_init(reply, NULL);
}
static int dc_names(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *ent;
    int n = 0;
    if (!d) return -1;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0) continue;
        if (strcmp(ent->d_name, "..") == 0) continue;
        n++;
    }
    closedir(d);
    return n;
}
static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n;
    if (!fp) return 0;
    n = strlen(text);
    if (n && fwrite(text, 1, n, fp) != n) {
        fclose(fp);
        return 0;
    }
    return fclose(fp) == 0;
}
static int is_0600(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return 0;
#if defined(_WIN32)
    return (st.st_mode & _S_IFREG) != 0;
#else
    if (!S_ISREG(st.st_mode)) return 0;
    return (st.st_mode & 0777) == 0600;
#endif
}
static void join2(char *dst, size_t cap, const char *dir, const char *leaf)
{
    snprintf(dst, cap, "%s/%s", dir, leaf);
}
static void wipe(const char *dir)
{
    static const char *leaves[] = {
        "policy.json", "jobs.jsonl", ".policy.json.part", "target.txt", "jobs.link"
    };
    char path[512];
    size_t i;
    if (!dir || !dir[0]) return;
    for (i = 0; i < sizeof leaves / sizeof leaves[0]; i++) {
        join2(path, sizeof path, dir, leaves[i]);
        remove(path);
    }
#if defined(_WIN32)
    (void)_rmdir(dir);
#else
    (void)rmdir(dir);
#endif
}
static int passed(const struct zcl_command_reply *reply)
{
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}
static int bool_is(const struct zcl_command_reply *reply, const char *key, int want)
{
    const struct json_value *v = json_get(&reply->data, key);
    if (!v || v->type != JSON_BOOL) return 0;
    return json_get_bool(v) == (want != 0);
}
static const char *field_str(const struct zcl_command_reply *reply, const char *key)
{
    const char *s = json_get_str(json_get(&reply->data, key));
    return s ? s : "";
}
static int ascii_block(const char *s)
{
    size_t i = 0;
    if (!s || !s[0]) return 0;
    for (; s[i]; i++)
        if (s[i] != '\n' && (unsigned char)s[i] - 0x20u > 0x5eu) return 0;
    return 1;
}
static int area_bps(const struct zcl_command_reply *reply, const char *area, int64_t *out)
{
    const struct json_value *arr = json_get(&reply->data, "areas");
    size_t i;
    if (!arr || arr->type != JSON_ARR) return 0;
    for (i = 0; i < arr->num_children; i++) {
        const struct json_value *row = json_at(arr, i);
        const char *name = json_get_str(json_get(row, "area"));
        if (!name || strcmp(name, area) != 0) continue;
        *out = json_get_int(json_get(row, "weight_bps"));
        return 1;
    }
    return 0;
}
static int weights_match(const struct zcl_command_reply *reply,
                         const struct zcl_contrib_compiled_mission_plan *plan)
{
    size_t i;
    int64_t sum = 0;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        int64_t got = -1;
        if (!area_bps(reply, k_area[i], &got)) return 0;
        if (got != (int64_t)plan->area_weights_bps[i]) return 0;
        sum += got;
    }
    return sum == 10000;
}
static int compile_blend(struct zcl_contrib_compiled_mission_plan *plan)
{
    struct zcl_contrib_mission_spec specs[ZCL_CONTRIB_MISSION_SPEC_MAX];
    uint8_t denied[ZCL_CONTRIB_AREA_COUNT];
    size_t n = 0;
    char err[64];
    memset(specs, 0, sizeof specs);
    memset(denied, 0, sizeof denied);
    memset(plan, 0, sizeof *plan);
    denied[ZCL_CONTRIB_AREA_DOCS_CLAIMS] = 1;
    err[0] = '\0';
    if (!zcl_contrib_mission_parse_spec(k_mission, specs, ZCL_CONTRIB_MISSION_SPEC_MAX,
                                        &n, err, sizeof err))
        return 0;
    return zcl_contrib_mission_compile(specs, n, ZCL_CONTRIB_ROLE_MASK_ALL, denied,
                                       plan, err, sizeof err);
}
static int t_show_empty(void)
{
    int failures = 0;
    char dir[4096];
    struct json_value in;
    struct zcl_command_reply reply;
    dir[0] = '\0';
    obj(&in);
    zcl_command_reply_init(&reply, NULL);
    TEST_CASE("policy show on an empty directory writes nothing") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "polshow") != NULL);
        ASSERT(json_push_kv_str(&in, "action", "show"));
        ASSERT(json_push_kv_str(&in, "state_dir", dir));
        call(&in, &reply);
        ASSERT(passed(&reply));
        ASSERT_EQ(dc_names(dir), 0);
        ASSERT(bool_is(&reply, "wrote", 0));
        ASSERT(bool_is(&reply, "paused", 0));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "weight_sum")), 10000);
        ASSERT(ascii_block(field_str(&reply, "summary")));
        ASSERT_STR_EQ(field_str(&reply, "source"), "default");
    } TEST_END
    json_free(&in);
    zcl_command_reply_free(&reply);
    wipe(dir);
    return failures;
}
static int t_preset_dry(void)
{
    int failures = 0;
    char dir[4096];
    struct json_value in;
    struct zcl_command_reply reply;
    dir[0] = '\0';
    obj(&in);
    zcl_command_reply_init(&reply, NULL);
    TEST_CASE("cpu-only dry_run returns the pure-CPU mask and writes nothing") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "poldry") != NULL);
        ASSERT(json_push_kv_str(&in, "action", "preset"));
        ASSERT(json_push_kv_str(&in, "preset", "cpu-only"));
        ASSERT(json_push_kv_bool(&in, "dry_run", true));
        ASSERT(json_push_kv_str(&in, "state_dir", dir));
        call(&in, &reply);
        ASSERT(passed(&reply));
        ASSERT_EQ(dc_names(dir), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "role_mask")),
                  (int64_t)ZCL_CONTRIB_ROLE_MASK_PURE_CPU);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "daily_token_budget")), 0);
        ASSERT(bool_is(&reply, "wrote", 0));
        ASSERT(bool_is(&reply, "dry_run", 1));
    } TEST_END
    json_free(&in);
    zcl_command_reply_free(&reply);
    wipe(dir);
    return failures;
}
static int t_mission_roundtrip(void)
{
    int failures = 0;
    char dir[4096], path[4096];
    struct json_value in;
    struct zcl_command_reply reply;
    struct zcl_contrib_compiled_mission_plan plan;
    int64_t docs = -1;
    dir[0] = '\0';
    obj(&in);
    zcl_command_reply_init(&reply, NULL);
    memset(&plan, 0, sizeof plan);
    TEST_CASE("mission deny writes policy.json and show reads the blend back") {
        ASSERT(compile_blend(&plan));
        ASSERT(test_mkdtemp(dir, sizeof dir, "polmis") != NULL);
        ASSERT(json_push_kv_str(&in, "action", "mission"));
        ASSERT(json_push_kv_str(&in, "mission", k_mission));
        ASSERT(json_push_kv_str(&in, "deny", "docs-claims"));
        ASSERT(json_push_kv_str(&in, "state_dir", dir));
        call(&in, &reply);
        ASSERT(passed(&reply));
        ASSERT(weights_match(&reply, &plan));
        ASSERT(area_bps(&reply, "docs-claims", &docs));
        ASSERT_EQ(docs, 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "weight_sum")), 10000);
        join2(path, sizeof path, dir, "policy.json");
        ASSERT(is_0600(path));
        recycle(&in, &reply);
        ASSERT(json_push_kv_str(&in, "action", "show"));
        ASSERT(json_push_kv_str(&in, "state_dir", dir));
        call(&in, &reply);
        ASSERT(passed(&reply));
        ASSERT(weights_match(&reply, &plan));
        ASSERT_STR_EQ(field_str(&reply, "source"), "file");
    } TEST_END
    json_free(&in);
    zcl_command_reply_free(&reply);
    wipe(dir);
    return failures;
}
static int act_dir(struct json_value *in, struct zcl_command_reply *reply,
                   const char *dir, const char *action)
{
    recycle(in, reply);
    if (!json_push_kv_str(in, "action", action)) return 0;
    if (!json_push_kv_str(in, "state_dir", dir)) return 0;
    call(in, reply);
    return passed(reply);
}
static int t_pause_resume(void)
{
    int failures = 0;
    char dir[4096];
    struct json_value in;
    struct zcl_command_reply reply;
    dir[0] = '\0';
    obj(&in);
    zcl_command_reply_init(&reply, NULL);
    TEST_CASE("pause and resume toggle paused across show") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "polpause") != NULL);
        ASSERT(json_push_kv_str(&in, "action", "mission"));
        ASSERT(json_push_kv_str(&in, "mission", k_mission));
        ASSERT(json_push_kv_str(&in, "deny", "docs-claims"));
        ASSERT(json_push_kv_str(&in, "state_dir", dir));
        call(&in, &reply);
        ASSERT(passed(&reply));
        ASSERT(act_dir(&in, &reply, dir, "pause"));
        ASSERT(bool_is(&reply, "paused", 1));
        ASSERT(act_dir(&in, &reply, dir, "show"));
        ASSERT(bool_is(&reply, "paused", 1));
        ASSERT(act_dir(&in, &reply, dir, "resume"));
        ASSERT(bool_is(&reply, "paused", 0));
        ASSERT(act_dir(&in, &reply, dir, "show"));
        ASSERT(bool_is(&reply, "paused", 0));
    } TEST_END
    json_free(&in);
    zcl_command_reply_free(&reply);
    wipe(dir);
    return failures;
}
static const char *card_id_at(const struct zcl_command_reply *reply, size_t i)
{
    const struct json_value *arr = json_get(&reply->data, "cards");
    const char *id;
    if (!arr || i >= arr->num_children) return "";
    id = json_get_str(json_get(json_at(arr, i), "card_id"));
    return id ? id : "";
}
static int cards_have_area(const struct zcl_command_reply *reply, const char *area)
{
    const struct json_value *arr = json_get(&reply->data, "cards");
    size_t i;
    if (!arr) return 0;
    for (i = 0; i < arr->num_children; i++) {
        const char *got = json_get_str(json_get(json_at(arr, i), "area"));
        if (got && strcmp(got, area) == 0) return 1;
    }
    return 0;
}
static int t_simulate(void)
{
    int failures = 0;
    char dir[4096], jobs[4096];
    struct json_value in;
    struct zcl_command_reply reply;
    struct zcl_contrib_compiled_mission_plan plan;
    uint32_t urg, expect;
    int before;
    const struct json_value *card0;
    dir[0] = '\0';
    obj(&in);
    zcl_command_reply_init(&reply, NULL);
    memset(&plan, 0, sizeof plan);
    TEST_CASE("simulate ranks permitted cards and writes nothing") {
        ASSERT(compile_blend(&plan));
        urg = 5000u + plan.area_weights_bps[ZCL_CONTRIB_AREA_WIN32_PORTABILITY];
        expect = zcl_contrib_compute_roi_score(8500, urg, 10000, 1000, 0);
        ASSERT_EQ(expect, 74375u);
        ASSERT(test_mkdtemp(dir, sizeof dir, "polsim") != NULL);
        join2(jobs, sizeof jobs, dir, "jobs.jsonl");
        ASSERT(write_text(jobs, k_jobs));
        before = dc_names(dir);
        ASSERT_EQ(before, 1);
        ASSERT(json_push_kv_str(&in, "action", "simulate"));
        ASSERT(json_push_kv_str(&in, "mission", k_mission));
        ASSERT(json_push_kv_str(&in, "deny", "docs-claims"));
        ASSERT(json_push_kv_str(&in, "state_dir", dir));
        ASSERT(json_push_kv_str(&in, "jobs_file", jobs));
        call(&in, &reply);
        ASSERT(passed(&reply));
        ASSERT_EQ(dc_names(dir), before);
        ASSERT(bool_is(&reply, "wrote", 0));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "card_count")), 4);
        ASSERT_STR_EQ(card_id_at(&reply, 0), "win-blocker");
        ASSERT_STR_EQ(card_id_at(&reply, 1), "perf-sync");
        ASSERT_STR_EQ(card_id_at(&reply, 2), "cli-polish");
        ASSERT_STR_EQ(card_id_at(&reply, 3), "win-small");
        card0 = json_at(json_get(&reply.data, "cards"), 0);
        ASSERT_EQ(json_get_int(json_get(card0, "roi_score")), (int64_t)expect);
        ASSERT(!cards_have_area(&reply, "docs-claims"));
        ASSERT(strstr(field_str(&reply, "summary"), "docs-note") == NULL);
        ASSERT(strstr(field_str(&reply, "summary"), "win-blocker") != NULL);
        ASSERT(ascii_block(field_str(&reply, "summary")));
    } TEST_END
    json_free(&in);
    zcl_command_reply_free(&reply);
    wipe(dir);
    return failures;
}
static int refused(const char *dir, const char *action, const char *key,
                   const char *val, const char *code)
{
    struct json_value in;
    struct zcl_command_reply reply;
    int ok;
    obj(&in);
    zcl_command_reply_init(&reply, NULL);
    if (action) json_push_kv_str(&in, "action", action);
    if (key && val) json_push_kv_str(&in, key, val);
    if (dir) json_push_kv_str(&in, "state_dir", dir);
    call(&in, &reply);
    ok = !passed(&reply) && strcmp(reply.error.code, code) == 0;
    json_free(&in);
    zcl_command_reply_free(&reply);
    return ok;
}
static int t_refuse(void)
{
    int failures = 0;
    char dir[4096], bad[4096];
    dir[0] = '\0';
    TEST_CASE("unknown action, preset, mission sum, traversal, and symlink refuse") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "polbad") != NULL);
        ASSERT_EQ(dc_names(dir), 0);
        ASSERT(refused(dir, "drop", NULL, NULL, "INVALID_INPUT"));
        ASSERT(refused(dir, "preset", "preset", "nope", "INVALID_INPUT"));
        ASSERT(refused(dir, "mission", "mission",
                       "windows-exe:70,fresh-sync-2x:40", "INVALID_INPUT"));
        snprintf(bad, sizeof bad, "%s/../escape", dir);
        ASSERT(refused(bad, "show", NULL, NULL, "INVALID_INPUT"));
        ASSERT_EQ(dc_names(dir), 0);
#if !defined(_WIN32)
        {
            char jobs[4096], linkp[4096];
            struct json_value in;
            struct zcl_command_reply reply;
            join2(jobs, sizeof jobs, dir, "target.txt");
            join2(linkp, sizeof linkp, dir, "policy.json");
            ASSERT(write_text(jobs, "x"));
            ASSERT(symlink("target.txt", linkp) == 0);
            ASSERT(refused(dir, "show", NULL, NULL, "CONTRIB_POLICY_REFUSED"));
            unlink(linkp);
            join2(jobs, sizeof jobs, dir, "jobs.jsonl");
            ASSERT(write_text(jobs,
                              "{\"card_id\":\"a\",\"area\":\"cli-ux\","
                              "\"difficulty\":\"S\",\"needle\":1}\n"));
            join2(linkp, sizeof linkp, dir, "jobs.link");
            ASSERT(symlink("jobs.jsonl", linkp) == 0);
            obj(&in);
            zcl_command_reply_init(&reply, NULL);
            json_push_kv_str(&in, "action", "simulate");
            json_push_kv_str(&in, "preset", "cpu-only");
            json_push_kv_str(&in, "state_dir", dir);
            json_push_kv_str(&in, "jobs_file", linkp);
            call(&in, &reply);
            ASSERT(!passed(&reply));
            ASSERT_STR_EQ(reply.error.code, "CONTRIB_POLICY_REFUSED");
            json_free(&in);
            zcl_command_reply_free(&reply);
        }
#endif
    } TEST_END
    wipe(dir);
    return failures;
}
int test_contrib_policy_cli(void)
{
    int failures = 0;
    failures += t_show_empty();
    failures += t_preset_dry();
    failures += t_mission_roundtrip();
    failures += t_pause_resume();
    failures += t_simulate();
    failures += t_refuse();
    return failures;
}
