/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: 64-card feeder cap, 65-card refusal, and max_harvest=64. */
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_dev_contrib_harvest.h"
#include "config/command_catalog.h"
#include "platform/directory_compat.h"
#include "test/contrib_feeder_fix.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <direct.h>
#endif

enum { TD_TARGET = 24, TD_FIT = 262144, TD_HUGE = 512 * 1024 };

static const char *const k_areas[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

static void td_rmdir(const char *path)
{
#if defined(_WIN32)
    (void)_rmdir(path);
#else
    (void)rmdir(path);
#endif
}

static int td_fail(int bad, const char *name)
{
    if (bad) printf("%s failed\n", name);
    return bad ? 1 : 0;
}

static char *td_catalog(int n)
{
    size_t cap = (size_t)n * 512u + 128u;
    char *list = calloc(1, cap);
    char *doc = calloc(1, cap);
    size_t used = 0;
    int i;
    if (!list || !doc) goto fail;
    for (i = 0; i < n; i++) {
        char one[512];
        char id[32];
        char path[64];
        if (snprintf(id, sizeof id, "card-%02d", i) < 0) goto fail;
        if (snprintf(path, sizeof path, "tests/cap/p%02d.c", i) < 0) goto fail;
        if (tf_card(one, sizeof one, id, k_areas[i % 8], "S", i, path)) goto fail;
        if (tf_add(list, cap, &used, one, i != 0)) goto fail;
    }
    if (tf_wrap(doc, cap, list)) goto fail;
    free(list);
    return doc;
fail:
    free(list);
    free(doc);
    return NULL;
}

static int td_jobs_disjoint(const struct zcl_dev_contrib_feeder_out *out)
{
    int i;
    int j;
    if (!out->ok || out->emitted_count != TD_TARGET) return 1;
    if (out->target_open != TD_TARGET) return 1;
    for (i = 0; i < out->emitted_count; i++) {
        const char *a = out->jobs[i].owned_paths[0];
        if (out->jobs[i].owned_path_count != 1 || a[0] == '\0') return 1;
        for (j = i + 1; j < out->emitted_count; j++)
            if (strcmp(a, out->jobs[j].owned_paths[0]) == 0) return 1;
    }
    return 0;
}

static int td_json_disjoint(const struct json_value *data)
{
    const struct json_value *jobs = json_get(data, "jobs");
    size_t i;
    size_t j;
    if (json_get_int(json_get(data, "emitted_count")) != TD_TARGET) return 1;
    if (json_get_int(json_get(data, "target_open")) != TD_TARGET) return 1;
    if (!jobs || jobs->type != JSON_ARR || jobs->num_children != TD_TARGET)
        return 1;
    for (i = 0; i < jobs->num_children; i++) {
        const char *a = json_get_str(json_at(
            json_get(&jobs->children[i], "owned_paths"), 0));
        if (!a || a[0] == '\0') return 1;
        for (j = i + 1; j < jobs->num_children; j++) {
            const char *b = json_get_str(json_at(
                json_get(&jobs->children[j], "owned_paths"), 0));
            if (b && strcmp(a, b) == 0) return 1;
        }
    }
    return 0;
}

static int td_call(struct zcl_command_reply *reply, const char *backlog,
                   const char *repo, int target, int max_h)
{
    struct json_value in;
    struct zcl_command_request req;
    int ok = 1;
    zcl_command_reply_init(reply, "zcl.contrib_feeder.v1");
    json_init(&in);
    json_set_object(&in);
    if (backlog) ok = ok && json_push_kv_str(&in, "backlog_file", backlog);
    if (repo) ok = ok && json_push_kv_str(&in, "harvest_repo", repo);
    ok = ok && json_push_kv_str(&in, "base_commit", H40);
    ok = ok && json_push_kv_int(&in, "now", 1700000000);
    if (target > 0) ok = ok && json_push_kv_int(&in, "target_open", target);
    if (max_h > 0) ok = ok && json_push_kv_int(&in, "max_harvest", max_h);
    memset(&req, 0, sizeof req);
    req.spec = zcl_command_registry_find(zcl_command_catalog(),
                                         "dev.fleet.contrib.feed", NULL);
    req.input = &in;
    if (ok) zcl_native_handle_dev_fleet_contrib_feed(&req, reply);
    json_free(&in);
    return ok ? 0 : 1;
}

static int td_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    int n;
    if (!fp) return 1;
    n = fputs(text, fp);
    fclose(fp);
    return n < 0 ? 1 : 0;
}

static int td_lib64(const char *doc)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    struct tf_opt o;
    int bad;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    o.backlog = doc;
    o.now = 1700000000;
    o.target = TD_TARGET;
    bad = tf_exec(&o, out) || td_jobs_disjoint(out);
    free(out);
    return bad ? 1 : 0;
}

static int td_lib65(const char *doc)
{
    struct zcl_dev_contrib_feeder_out *out = tf_new();
    struct tf_opt o;
    int bad = 0;
    if (!out) return 1;
    memset(&o, 0, sizeof o);
    o.backlog = doc;
    o.now = 1700000000;
    o.target = TD_TARGET;
    if (tf_exec(&o, out) != 0) bad = 1;
    if (out->ok || strcmp(out->error, "backlog_too_many") != 0) bad = 1;
    free(out);
    return bad;
}

static int td_stage(char *dir, size_t dcap, char *path, size_t pcap,
                    const char *doc, const char *tag)
{
    int n;
    path[0] = '\0';
    if (!test_mkdtemp(dir, dcap, tag)) return 1;
    n = snprintf(path, pcap, "%s/backlog.json", dir);
    if (n < 0 || (size_t)n >= pcap) {
        path[0] = '\0';
        return 1;
    }
    return td_write(path, doc);
}

static int td_cmd64(const char *path)
{
    struct zcl_command_reply reply;
    int bad = td_call(&reply, path, NULL, TD_TARGET, 0);
    if (!bad && reply.status != ZCL_COMMAND_STATUS_PASSED) bad = 1;
    if (!bad && td_json_disjoint(&reply.data)) bad = 1;
    zcl_command_reply_free(&reply);
    return bad;
}

static int td_cmd65(const char *path)
{
    struct zcl_command_reply reply;
    int bad = td_call(&reply, path, NULL, TD_TARGET, 0);
    if (!bad && reply.status == ZCL_COMMAND_STATUS_PASSED) bad = 1;
    if (!bad && strcmp(reply.error.code, "FEEDER_BACKLOG") != 0) bad = 1;
    if (!bad && strcmp(reply.error.evidence, "backlog_too_many") != 0) bad = 1;
    zcl_command_reply_free(&reply);
    return bad;
}

static int td_sixty_four(void)
{
    char *doc = td_catalog(64);
    char dir[PATH_MAX];
    char path[PATH_MAX];
    int bad = 0;
    dir[0] = '\0';
    path[0] = '\0';
    if (!doc) return 1;
    if (td_lib64(doc)) bad = 1;
    if (td_stage(dir, sizeof dir, path, sizeof path, doc, "feed64")) bad = 1;
    else if (td_cmd64(path)) bad = 1;
    if (path[0]) remove(path);
    if (dir[0]) td_rmdir(dir);
    free(doc);
    return td_fail(bad, "td_sixty_four");
}

static int td_sixty_five(void)
{
    char *doc = td_catalog(65);
    char dir[PATH_MAX];
    char path[PATH_MAX];
    int bad = 0;
    dir[0] = '\0';
    path[0] = '\0';
    if (!doc) return 1;
    if (td_lib65(doc)) bad = 1;
    if (td_stage(dir, sizeof dir, path, sizeof path, doc, "feed65")) bad = 1;
    else if (td_cmd65(path)) bad = 1;
    if (path[0]) remove(path);
    if (dir[0]) td_rmdir(dir);
    free(doc);
    return td_fail(bad, "td_sixty_five");
}

static int td_posix_file(const char *repo, char *path, size_t cap)
{
    char tools[PATH_MAX];
    int n = snprintf(tools, sizeof tools, "%s/tools", repo);
    if (n < 0 || (size_t)n >= sizeof tools) return 1;
    if (!platform_directory_ensure(tools, 0700)) return 1;
    n = snprintf(path, cap, "%s/demo_posix.c", tools);
    if (n < 0 || (size_t)n >= cap) return 1;
    return td_write(path,
                    "int p(void) {\n    setenv(\"A\", \"B\", 1);\n    return 0;\n}\n");
}

static int td_harvest_shape(const struct zcl_command_reply *reply)
{
    const struct json_value *data = &reply->data;
    if (reply->status != ZCL_COMMAND_STATUS_PASSED) return 1;
    if (json_get_int(json_get(data, "emitted_count")) != 1) return 1;
    if (json_get_int(json_get(data, "harvested_cards")) != 1) return 1;
    if (json_get_int(json_get(data, "target_open")) != TD_TARGET) return 1;
    return 0;
}

static void td_sweep(const char *repo, const char *path)
{
    char tools[PATH_MAX];
    int n;
    if (path[0]) remove(path);
    n = snprintf(tools, sizeof tools, "%s/tools", repo);
    if (n > 0 && (size_t)n < sizeof tools) td_rmdir(tools);
    td_rmdir(repo);
}

static int td_max_harvest(void)
{
    struct zcl_command_reply reply;
    char repo[PATH_MAX];
    char path[PATH_MAX];
    int called = 0;
    int bad = 0;
    path[0] = '\0';
    if (!test_mkdtemp(repo, sizeof repo, "feedhv")) return 1;
    if (td_posix_file(repo, path, sizeof path)) bad = 1;
    if (!bad) {
        bad = td_call(&reply, NULL, repo, TD_TARGET, 64);
        called = 1;
    }
    if (called && td_harvest_shape(&reply)) bad = 1;
    if (called) zcl_command_reply_free(&reply);
    td_sweep(repo, path);
    return td_fail(bad, "td_max_harvest");
}

static void td_full_card(struct zcl_harvest_card *c, char fill, int i)
{
    memset(c, 0, sizeof *c);
    memset(c->fingerprint, fill, sizeof c->fingerprint - 1);
    memset(c->card_id, fill, sizeof c->card_id - 1);
    memset(c->area, fill, sizeof c->area - 1);
    memset(c->difficulty, 'L', sizeof c->difficulty - 1);
    memset(c->owned_path, fill, sizeof c->owned_path - 1);
    memset(c->symbol, fill, sizeof c->symbol - 1);
    memset(c->focus_range, fill, sizeof c->focus_range - 1);
    memset(c->summary, fill, sizeof c->summary - 1);
    memset(c->test_group, fill, sizeof c->test_group - 1);
    c->card_id[0] = (char)('A' + (i % 26));
    c->card_id[1] = (char)('a' + (i / 26));
    c->signal = ZCL_HARVEST_PORTABILITY_HYGIENE;
    c->est_tokens = 2147483647;
    c->priority = 2147483647;
    c->metric_value = 2147483647;
    c->offload_ok = false;
}

static int td_rich_fit(const char *buf, char *proj)
{
    size_t n = strlen(buf);
    if (n <= 65536 || n >= TD_FIT) return 1;
    if (!zcl_harvest_project_backlog(buf, proj, TD_HUGE, NULL)) return 1;
    if (strlen(proj) >= TD_FIT) return 1;
    return 0;
}

static int td_rich(char fill)
{
    struct zcl_harvest_card *cards = calloc(64, sizeof *cards);
    char *buf = malloc(TD_HUGE);
    char *proj = malloc(TD_HUGE);
    int i;
    int bad = 0;
    if (!cards || !buf || !proj) bad = 1;
    for (i = 0; !bad && i < 64; i++) td_full_card(&cards[i], fill, i);
    if (!bad && zcl_harvest_format_backlog_json(cards, 64, buf, 65536)) bad = 1;
    if (!bad && !zcl_harvest_format_backlog_json(cards, 64, buf, TD_HUGE))
        bad = 1;
    if (!bad && td_rich_fit(buf, proj)) bad = 1;
    free(cards);
    free(buf);
    free(proj);
    return td_fail(bad, "td_rich");
}

int contrib_feeder_card_cap(void)
{
    int failures = 0;
    failures += td_sixty_four();
    failures += td_sixty_five();
    failures += td_max_harvest();
    failures += td_rich('a');
    failures += td_rich('\\');
    if (failures) printf("contrib_feeder_card_cap: %d FAILED\n", failures);
    return failures;
}
