/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: command proofs for dev.fleet.contrib.harvest and the feed bridge. */
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_dev_contrib_harvest.h"
#include "command/native_dev_contrib_harvest_cmd.h"
#include "command/native_dev_contrib_feeder.h"
#include "config/command_catalog.h"

#include "json/json.h"
#include "platform/directory_compat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

static const char k_commit[] = "0123456789abcdef0123456789abcdef01234567";

static int cli_join(char *dst, size_t cap, const char *a, const char *b)
{
    int n = snprintf(dst, cap, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static int cli_write(const char *path, const char *body)
{
    FILE *f = fopen(path, "wb");
    if (!f) return 1;
    if (fputs(body, f) < 0) {
        fclose(f);
        return 1;
    }
    if (fclose(f) != 0) return 1;
    return 0;
}

static int cli_slurp(const char *path, char *buf, size_t cap, size_t *n)
{
    FILE *f = fopen(path, "rb");
    size_t got;
    if (!f) return 1;
    got = fread(buf, 1, cap - 1, f);
    if (ferror(f)) {
        fclose(f);
        return 1;
    }
    if (fclose(f) != 0) return 1;
    buf[got] = '\0';
    *n = got;
    return 0;
}

static int cli_dir(const char *root, const char *rel)
{
    char path[1024];
    if (cli_join(path, sizeof path, root, rel)) return 1;
    if (!platform_directory_ensure(path, 0700)) return 1;
    return 0;
}

static int cli_add(char *dst, size_t cap, size_t *used, const char *text)
{
    int n = snprintf(dst + *used, cap - *used, "%s", text);
    if (n < 0 || (size_t)n >= cap - *used) return 1;
    *used += (size_t)n;
    return 0;
}

static int cli_ifs(char *dst, size_t cap, size_t *used, int count)
{
    int i;
    for (i = 0; i < count; i++) {
        if (cli_add(dst, cap, used, "    if (x) return 1;\n")) return 1;
    }
    return 0;
}

static int cli_body(char *dst, size_t cap)
{
    size_t used = 0;
    if (cli_add(dst, cap, &used, "int kept(int x) {\n")) return 1;
    if (cli_ifs(dst, cap, &used, 17)) return 1;
    if (cli_add(dst, cap, &used, "    return 0;\n}\nint drop(int x) {\n")) return 1;
    if (cli_add(dst, cap, &used, "    /* if if if */\n")) return 1;
    if (cli_add(dst, cap, &used,
                "    const char *s = \"if for while && ?:\";\n    (void)s;\n"))
        return 1;
    if (cli_ifs(dst, cap, &used, 14)) return 1;
    if (cli_add(dst, cap, &used, "    return 0;\n}\n")) return 1;
    return 0;
}

static int cli_seed(const char *repo)
{
    char body[4096];
    char path[1024];
    if (cli_dir(repo, "tools") || cli_dir(repo, "docs")) return 1;
    if (cli_body(body, sizeof body)) return 1;
    if (cli_join(path, sizeof path, repo, "tools/demo_complex.c")) return 1;
    if (cli_write(path, body)) return 1;
    if (cli_join(path, sizeof path, repo, "tools/demo_posix.c")) return 1;
    if (cli_write(path,
                  "int p(void) {\n    setenv(\"A\", \"B\", 1);\n    return 0;\n}\n"))
        return 1;
    if (cli_join(path, sizeof path, repo, "docs/demo.md")) return 1;
    if (cli_write(path,
                  "# demo\n\n<!-- claim: symbol-present foo missing/file.c -->\n"))
        return 1;
    return 0;
}

static int cli_layout(char *base, size_t base_n, char *repo, size_t repo_n,
                      char *out, size_t out_n, char *ex, size_t ex_n)
{
    if (!test_mkdtemp(base, base_n, "hvcli")) return 1;
    if (cli_join(repo, repo_n, base, "repo")) return 1;
    if (!platform_directory_ensure(repo, 0700)) return 1;
    if (cli_seed(repo)) return 1;
    if (cli_join(out, out_n, base, "backlog.json")) return 1;
    if (cli_join(ex, ex_n, base, "exclude.txt")) return 1;
    return 0;
}

static int cli_kv(struct json_value *obj, const char *key, const char *value)
{
    if (!value) return 0;
    if (!json_push_kv_str(obj, key, value)) return 1;
    return 0;
}

static int cli_call(struct zcl_command_reply *reply, const char *repo,
                    const char *out, const char *exclude, int min_m, int max_m)
{
    struct json_value in;
    struct zcl_command_request req;
    int ready = 1;
    zcl_command_reply_init(reply, "zcl.contrib_harvest_cmd.v1");
    json_init(&in);
    json_set_object(&in);
    if (cli_kv(&in, "repo_root", repo)) ready = 0;
    if (ready && cli_kv(&in, "out", out)) ready = 0;
    if (ready && cli_kv(&in, "exclude_file", exclude)) ready = 0;
    if (ready && min_m > 0 && !json_push_kv_int(&in, "min_complexity_m", min_m))
        ready = 0;
    if (ready && max_m > 0 && !json_push_kv_int(&in, "max_complexity_m", max_m))
        ready = 0;
    if (ready) {
        memset(&req, 0, sizeof req);
        req.input = &in;
        zcl_native_handle_dev_fleet_contrib_harvest(&req, reply);
    }
    json_free(&in);
    if (!ready) return -1;
    if (reply->status == ZCL_COMMAND_STATUS_PASSED) return 1;
    return 0;
}

static int cli_refused(struct zcl_command_reply *reply, int passed)
{
    const struct json_value *okv = json_get(&reply->data, "ok");
    int bad = passed != 0;
    if (okv && okv->type == JSON_BOOL && okv->val.b) bad = 1;
    zcl_command_reply_free(reply);
    return bad;
}

static int cli_reg(void)
{
    const struct zcl_command_spec *alias;
    const struct zcl_command_spec *full;
    alias = zcl_command_registry_find(zcl_command_catalog(), "contrib.harvest", NULL);
    full = zcl_command_registry_find(zcl_command_catalog(),
                                    "dev.fleet.contrib.harvest", NULL);
    if (!alias || alias != full) return 1;
    if (!alias->handler) return 1;
    if (alias->handler != zcl_native_handle_dev_fleet_contrib_harvest) return 1;
    if (strcmp(alias->input_schema, "zcl.dev_contrib_harvest.input.v1") != 0)
        return 1;
    if ((alias->required_capabilities & ZCL_COMMAND_CAP_DEV_STATE_WRITE) == 0)
        return 1;
    if (alias->effect != ZCL_COMMAND_EFFECT_MUTATE) return 1;
    return 0;
}

static int cli_top(const struct zcl_command_reply *reply, const char *repo,
                   const char *out)
{
    const struct json_value *okv = json_get(&reply->data, "ok");
    const char *schema = json_get_str(json_get(&reply->data, "schema"));
    const char *root = json_get_str(json_get(&reply->data, "repo_root"));
    const char *written = json_get_str(json_get(&reply->data, "written_path"));
    if (reply->status != ZCL_COMMAND_STATUS_PASSED) return 1;
    if (strcmp(schema, "zcl.contrib_harvest_cmd.v1") != 0) return 1;
    if (!okv || okv->type != JSON_BOOL || !okv->val.b) return 1;
    if (strcmp(root, repo) != 0) return 1;
    if (strcmp(written, out) != 0) return 1;
    if (json_get_int(json_get(&reply->data, "cards_found")) != 3) return 1;
    return 0;
}

static int cli_backlog(const struct zcl_command_reply *reply)
{
    const struct json_value *backlog = json_get(&reply->data, "backlog");
    const struct json_value *cards;
    const char *schema;
    if (!backlog || backlog->type != JSON_OBJ) return 1;
    schema = json_get_str(json_get(backlog, "schema"));
    if (strcmp(schema, "zcl.contrib_backlog.v1") != 0) return 1;
    cards = json_get(backlog, "cards");
    if (!cards || cards->type != JSON_ARR || cards->num_children != 3) return 1;
    return 0;
}

static int cli_mode0600(const char *path)
{
#if !defined(_WIN32)
    struct stat st;
    if (lstat(path, &st) != 0) return 1;
    if (!S_ISREG(st.st_mode)) return 1;
    if ((st.st_mode & 0777) != 0600) return 1;
#else
    (void)path;
#endif
    return 0;
}

static int cli_file_is(const char *path, const char *text)
{
    char buf[65536];
    size_t n = 0;
    if (cli_slurp(path, buf, sizeof buf, &n)) return 1;
    if (n != strlen(text) || memcmp(buf, text, n) != 0) return 1;
    return 0;
}

static int cli_saved(const struct zcl_command_reply *reply, const char *out,
                     char *text, size_t cap)
{
    const struct json_value *backlog = json_get(&reply->data, "backlog");
    size_t n;
    if (!backlog) return 1;
    n = json_write(backlog, text, cap);
    if (n == 0 || n >= cap) return 1;
    if (cli_mode0600(out)) return 1;
    if (cli_file_is(out, text)) return 1;
    return 0;
}

static int cli_bridge(const char *text, int expect)
{
    struct zcl_dev_contrib_feeder_in in;
    struct zcl_dev_contrib_feeder_out *out;
    size_t n = zcl_dev_contrib_feeder_scratch_size();
    void *scratch = calloc(1, n);
    int bad = 1;
    if (!scratch) return 1;
    out = calloc(1, sizeof *out);
    if (!out) {
        free(scratch);
        return 1;
    }
    memset(&in, 0, sizeof in);
    in.backlog = text;
    in.backlog_len = strlen(text);
    in.base_commit = k_commit;
    in.now = 1700000000;
    in.target_open = 6;
    if (zcl_dev_contrib_feeder_run(&in, out, scratch, n) && out->ok &&
        out->rejected_invalid == 0 && out->rejected_restricted == 0 &&
        out->emitted_count == expect && out->error[0] == '\0')
        bad = 0;
    free(out);
    free(scratch);
    return bad;
}

static int cli_kept(const char *repo)
{
    char path[1024];
    char buf[128];
    size_t n = 0;
    int wrote = snprintf(path, sizeof path, "%s/tools/demo_complex.c", repo);
    if (wrote < 0 || (size_t)wrote >= sizeof path) return 1;
    if (cli_slurp(path, buf, sizeof buf, &n)) return 1;
    if (!strstr(buf, "int kept")) return 1;
    return 0;
}

static int cli_happy(const char *repo, const char *out)
{
    struct zcl_command_reply reply;
    char text[65536];
    int passed = cli_call(&reply, repo, out, NULL, 0, 0);
    int bad = 0;
    if (passed != 1) bad = 1;
    if (!bad && cli_top(&reply, repo, out)) bad = 1;
    if (!bad && cli_backlog(&reply)) bad = 1;
    if (!bad && cli_saved(&reply, out, text, sizeof text)) bad = 1;
    if (!bad && cli_bridge(text, 3)) bad = 1;
    if (!bad && cli_kept(repo)) bad = 1;
    zcl_command_reply_free(&reply);
    return bad;
}

static int cli_fp(const char *repo, const char *owned, char *dst, size_t cap)
{
    struct zcl_harvest_card cards[8];
    struct zcl_harvest_options opt;
    size_t n;
    size_t i;
    memset(&opt, 0, sizeof opt);
    opt.repo_root = repo;
    opt.max_cards = 16;
    opt.min_complexity_m = 13;
    opt.max_complexity_m = 28;
    opt.max_file_loc = 700;
    n = zcl_harvest_scan(&opt, cards, 8);
    for (i = 0; i < n; i++) {
        if (strcmp(cards[i].owned_path, owned) != 0) continue;
        if (strlen(cards[i].fingerprint) + 1 > cap) return 1;
        memcpy(dst, cards[i].fingerprint, 65);
        return 0;
    }
    return 1;
}

static int cli_dropped(const struct zcl_command_reply *reply)
{
    char text[65536];
    const struct json_value *backlog = json_get(&reply->data, "backlog");
    size_t n;
    if (json_get_int(json_get(&reply->data, "cards_found")) != 2) return 1;
    if (!backlog) return 1;
    n = json_write(backlog, text, sizeof text);
    if (n == 0 || n >= sizeof text) return 1;
    if (strstr(text, "docs/demo.md")) return 1;
    if (!strstr(text, "tools/demo_posix.c")) return 1;
    return 0;
}

static int cli_exclude(const char *repo, const char *path)
{
    char fp[80];
    char line[96];
    struct zcl_command_reply reply;
    int passed;
    int bad = 0;
    if (cli_fp(repo, "docs/demo.md", fp, sizeof fp)) return 1;
    if (snprintf(line, sizeof line, "%s\n", fp) < 0) return 1;
    if (cli_write(path, line)) return 1;
    passed = cli_call(&reply, repo, NULL, path, 0, 0);
    if (passed != 1) bad = 1;
    if (!bad && cli_dropped(&reply)) bad = 1;
    zcl_command_reply_free(&reply);
    return bad;
}

static int cli_bad_root(void)
{
    struct zcl_command_reply reply;
    int passed = cli_call(&reply, "../", NULL, NULL, 0, 0);
    return cli_refused(&reply, passed);
}

static int cli_bad_range(const char *repo)
{
    struct zcl_command_reply reply;
    int passed = cli_call(&reply, repo, NULL, NULL, 40, 10);
    return cli_refused(&reply, passed);
}

static int cli_bad_exclude(const char *repo, const char *path)
{
    struct zcl_command_reply reply;
    int passed;
    if (cli_write(path, "not-a-fingerprint\n")) return 1;
    passed = cli_call(&reply, repo, NULL, path, 0, 0);
    return cli_refused(&reply, passed);
}

static int cli_bad_link(const char *base, const char *repo)
{
#if defined(_WIN32)
    (void)base;
    (void)repo;
    return 0;
#else
    char link[1024];
    char ghost[1024];
    struct stat st;
    struct zcl_command_reply reply;
    int passed;
    int n = snprintf(link, sizeof link, "%s/out.link", base);
    int g = snprintf(ghost, sizeof ghost, "%s/missing-target", base);
    if (n < 0 || (size_t)n >= sizeof link) return 1;
    if (g < 0 || (size_t)g >= sizeof ghost) return 1;
    if (symlink("missing-target", link) != 0) return 1;
    passed = cli_call(&reply, repo, link, NULL, 0, 0);
    if (cli_refused(&reply, passed)) return 1;
    if (lstat(link, &st) != 0 || !S_ISLNK(st.st_mode)) return 1;
    if (lstat(ghost, &st) == 0) return 1;
    return 0;
#endif
}

int contrib_harvest_cli_cases(void)
{
    char base[1024];
    char repo[1024];
    char out[1024];
    char ex[1024];
    int failures = 0;
    extern int contrib_harvest_norm_cases(void);
    extern int contrib_harvest_posix_cases(void);
    extern int contrib_harvest_repro_cases(void);
    failures += contrib_harvest_norm_cases();
    failures += contrib_harvest_posix_cases();
    failures += contrib_harvest_repro_cases();
    if (cli_reg()) return failures + 1;
    if (cli_layout(base, sizeof base, repo, sizeof repo, out, sizeof out,
                   ex, sizeof ex))
        return 1;
    failures += cli_happy(repo, out);
    failures += cli_exclude(repo, ex);
    failures += cli_bad_root();
    failures += cli_bad_range(repo);
    failures += cli_bad_exclude(repo, ex);
    failures += cli_bad_link(base, repo);
    if (failures)
        printf("contrib_harvest_cli_cases: %d FAILED\n", failures);
    else
        printf("contrib_harvest_cli_cases: all passed\n");
    return failures;
}
