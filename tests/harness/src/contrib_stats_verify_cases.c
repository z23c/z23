/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove optional git verification on fleet.contrib.stats. */
#include "test/test_core.h"
#include "test/contrib_stats_fix.h"
#include "command/cli_render.h"
#include "command/cli_render_contrib_ux.h"
#include "command/native_command.h"
#include "command/native_contrib_probe.h"
#include "command/native_contrib_spawn.h"
#include "command/native_dev_contrib_verdict.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include <unistd.h>
#endif

static char sv_raw[73728];
static const char sv_pub[] =
    "0123456789abcdef" "0123456789abcdef" "0123456789abcdef" "0123456789abcdef";
static const char sv_sha[] =
    "fedcba9876543210" "fedcba9876543210" "fedcba9876543210" "fedcba9876543210";

static int sv_write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    size_t n = strlen(text);
    if (!f) return 0;
    if (fwrite(text, 1, n, f) != n) {
        fclose(f);
        return 0;
    }
    return fclose(f) == 0;
}

static void sv_base(struct zcl_contrib_verdict *v)
{
    memset(v, 0, sizeof *v);
    memcpy(v->card_id, "slice-4c", 9);
    memcpy(v->claimant_pubkey, sv_pub, sizeof sv_pub);
    memcpy(v->submission_sha256, sv_sha, sizeof sv_sha);
    memcpy(v->reviewer_model, "grok-4.7", 9);
    v->attempt = 1;
    v->status = ZCL_CONTRIB_STATUS_LANDED;
    v->review_verdict = ZCL_CONTRIB_REVIEW_APPROVE;
    v->qual_elapsed_s = 1;
    v->land_seq = 1;
    v->turnaround_s = 1;
    v->assertions_added = 1;
}

static bool sv_exec(const char *path, struct json_value *in, struct json_value *out)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(catalog, path, NULL);
    struct zcl_command_context context = {
        .registry = catalog,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_INVALID;
    size_t len;
    json_free(out);
    json_init(out);
    if (!spec) return false;
    len = zcl_command_registry_execute_json(
        catalog, spec, &context, in, false, path, "normal", 0, 0, NULL, sv_raw,
        sizeof sv_raw, &exit_code);
    if (len == 0 || len >= sizeof sv_raw) return false;
    return json_read(out, sv_raw, len);
}

static int sv_bad_byte(const char *s)
{
    const unsigned char *p;
    if (!s) return 1;
    for (p = (const unsigned char *)s; *p; p++) {
        if (*p == 0x1b || *p == '\r' || (*p < 0x20 && *p != '\n') || *p > 0x7e)
            return 1;
    }
    return 0;
}

static int sv_show(const char *doc, int wrapped, char *out, size_t cap)
{
    struct json_value root;
    struct zcl_cli_render_env env;
    size_t n;
    memset(&env, 0, sizeof env);
    env.human = true;
    env.width = 80;
    json_init(&root);
    if (!json_read(&root, doc, strlen(doc))) {
        json_free(&root);
        return 1;
    }
    n = wrapped ? zcl_cli_render_contrib(&root, "fleet.contrib.stats", &env, out, cap)
                : zcl_cli_render_contrib_ux(&root, "fleet.contrib.stats", &env, out, cap);
    json_free(&root);
    if (n == 0 || sv_bad_byte(out)) return 2;
    return 0;
}

static int sv_render_rc(void)
{
    char out[1024];
    const char *ok =
        "{\"schema\":\"zcl.contrib_stats.v1\",\"verified\":true,"
        "\"verify_ref\":\"origin/main\\u001b[31m\",\"verify_checked\":4,"
        "\"verify_passed\":3,\"verify_failed\":0}";
    const char *bad =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{"
        "\"schema\":\"zcl.contrib_stats.v1\",\"verified\":true,"
        "\"verify_ref\":\"refs/heads/main\",\"verify_checked\":2,"
        "\"verify_passed\":1,\"verify_failed\":1,\"screen\":\"RANK\\n\"}}";
    if (sv_show(ok, 0, out, sizeof out)) return 1;
    if (strstr(out, "Verification: [VERIFIED ON origin/main?[31m] 3/4 ") != out)
        return 2;
    if (!strstr(out, "landed verdicts matched git ancestry & trailers\n")) return 3;
    if (sv_show(bad, 1, out, sizeof out)) return 4;
    if (strstr(out, "LEADERBOARD\n") != out) return 5;
    if (!strstr(out, "Verification: [MISMATCH: 1 failed] 1/2 ")) return 6;
    if (sv_show("{\"schema\":\"zcl.contrib_stats.v1\"}", 0, out, sizeof out) != 2)
        return 7;
    return 0;
}

static int sv_render(void)
{
    int failures = 0;
    int rc;
    TEST_CASE("stats verification line is ascii and names a mismatch") {
        rc = sv_render_rc();
        if (rc) printf("render rc %d\n", rc);
        ASSERT_EQ(rc, 0);
    } TEST_END
    return failures;
}

#if !defined(_WIN32)
static int sv_spawn(const char *git, char *const argv[], struct zcl_contrib_capture *cap)
{
    char path[1200];
    char *env[6];
    const char *base = getenv("PATH");
    if (!base || !base[0]) base = "/usr/bin:/bin";
    snprintf(path, sizeof path, "PATH=%s", base);
    env[0] = path;
    env[1] = "GIT_CONFIG_NOSYSTEM=1";
    env[2] = "GIT_CONFIG_GLOBAL=/dev/null";
    env[3] = "LC_ALL=C";
    env[4] = "GIT_TERMINAL_PROMPT=0";
    env[5] = NULL;
    if (zcl_contrib_spawn_capture(git, argv, env, 20000, cap) != 0) return 1;
    if (!cap->spawned || cap->timed_out || cap->exit_code != 0) return 1;
    return 0;
}

static int sv_git(const char *git, char *const argv[])
{
    struct zcl_contrib_capture cap;
    return sv_spawn(git, argv, &cap);
}

static int sv_init(const char *git, const char *repo)
{
    char *argv[] = { (char *)git, "-c", "init.defaultBranch=main", "init", "-q",
                     "-b", "main", (char *)repo, NULL };
    return sv_git(git, argv);
}

static int sv_commit(const char *git, const char *repo, const char *msg)
{
    char *argv[] = {
        (char *)git, "-C", (char *)repo, "-c", "user.name=Fixture", "-c",
        "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
        "commit", "--allow-empty", "-q", "-m", (char *)msg, NULL
    };
    return sv_git(git, argv);
}

static int sv_rev(const char *git, const char *repo, char out[41])
{
    char *argv[] = { (char *)git, "-C", (char *)repo, "rev-parse", "HEAD", NULL };
    struct zcl_contrib_capture cap;
    size_t i;
    if (sv_spawn(git, argv, &cap)) return 1;
    for (i = 0; i < 40; i++) {
        char c = cap.out_buf[i];
        int hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hex) return 1;
        out[i] = c;
    }
    out[40] = '\0';
    return 0;
}

static int sv_pin(const char *git, const char *repo, const char *hash)
{
    char *argv[] = { (char *)git, "-C", (char *)repo, "update-ref",
                     "refs/remotes/origin/main", (char *)hash, NULL };
    return sv_git(git, argv);
}

static int sv_write_verdict(const char *path, const struct zcl_contrib_verdict *v)
{
    struct json_value doc;
    char buf[2048];
    size_t n;
    FILE *f;
    json_init(&doc);
    if (!zcl_contrib_verdict_to_json(v, &doc)) {
        json_free(&doc);
        return 1;
    }
    n = json_write(&doc, buf, sizeof buf);
    json_free(&doc);
    if (n == 0 || n + 2 >= sizeof buf) return 1;
    buf[n++] = '\n';
    f = fopen(path, "wb");
    if (!f) return 1;
    if (fwrite(buf, 1, n, f) != n) {
        fclose(f);
        return 1;
    }
    return fclose(f) != 0;
}

static int sv_input(struct json_value *in, const char *file, const char *repo,
                    const char *ref, int mode)
{
    json_free(in);
    json_init(in);
    json_set_object(in);
    if (file && !json_push_kv_str(in, "verdicts_file", file)) return 1;
    if (mode > 0 && !json_push_kv_bool(in, "verify", true)) return 1;
    if (mode < 0 && !json_push_kv_bool(in, "verify", false)) return 1;
    if (repo && !json_push_kv_str(in, "repo_root", repo)) return 1;
    if (ref && !json_push_kv_str(in, "ref", ref)) return 1;
    return 0;
}

static int sv_expect(struct json_value *in, struct json_value *ans,
                     const char *file, const char *repo, const char *ref,
                     int mode, const char *code)
{
    const char *got = "";
    int rc = 0;
    if (sv_input(in, file, repo, ref, mode)) rc = 1;
    else if (!sv_exec("fleet.contrib.stats", in, ans)) rc = 2;
    else if (!code) rc = json_get_bool(json_get(ans, "ok")) ? 0 : 3;
    else if (json_get_bool(json_get(ans, "ok"))) rc = 4;
    else {
        got = json_get_str(json_get(json_get(ans, "error"), "code"));
        rc = strcmp(got, code) == 0 ? 0 : 5;
    }
    if (rc) printf("stats expect rc %d mode %d code %s raw %.240s\n", rc, mode, got, sv_raw);
    return rc;
}

static int sv_land(const char *git, const char *dir, char hash[41], char *file, size_t cap)
{
    struct zcl_contrib_verdict v;
    char trail[512], msg[640];
    sv_base(&v);
    if (!zcl_dev_contrib_format_commit_trailers(&v, "grok-4.7", trail, sizeof trail))
        return 1;
    snprintf(msg, sizeof msg, "land slice\n\n%s", trail);
    if (sv_init(git, dir) || sv_commit(git, dir, msg) || sv_rev(git, dir, hash))
        return 2;
    if (sv_pin(git, dir, hash)) return 3;
    memcpy(v.landed_commit, hash, 41);
    snprintf(file, cap, "%s/verdicts.jsonl", dir);
    return sv_write_verdict(file, &v) ? 4 : 0;
}

static int sv_off(const char *dir, struct json_value *in, struct json_value *ans)
{
    struct t_ev ada = t_ev('a', "ada", "crypto-tests", 70, 1700000000LL, 1, 10);
    char plain[640];
    const struct json_value *data;
    ada.assertions = 4;
    csf_text[0] = '\0';
    snprintf(plain, sizeof plain, "%s/plain.jsonl", dir);
    if (!t_json(csf_text, sizeof csf_text, &ada) || !sv_write_text(plain, csf_text))
        return 1;
    {
        int er = sv_expect(in, ans, plain, "..", NULL, 0, NULL);
        if (er) return 100 + er;
    }
    data = json_get(ans, "data");
    if (json_get(data, "verified") != NULL) return 3;
    if (json_get_int(json_get(data, "total_contributors")) != 1) return 4;
    if (sv_expect(in, ans, plain, "..", "origin/../main", -1, NULL)) return 5;
    if (json_get(json_get(ans, "data"), "verified") != NULL) return 6;
    return 0;
}

static int sv_reject(const char *dir, const char *file, const char *plain,
                     struct json_value *in, struct json_value *ans)
{
    char bad[640], link[640], link_slash[648], ref[160], ctrl[8];
    if (sv_expect(in, ans, file, NULL, NULL, 1, "BAD_REPO_ROOT")) return 1;
    snprintf(bad, sizeof bad, "%s/../nope", dir);
    if (sv_expect(in, ans, file, bad, NULL, 1, "BAD_REPO_ROOT")) return 2;
    if (sv_expect(in, ans, file, plain, NULL, 1, "BAD_REPO_ROOT")) return 3;
    snprintf(link, sizeof link, "%s/repo-link", dir);
    if (symlink(dir, link) != 0) return 4;
    if (sv_expect(in, ans, file, link, NULL, 1, "BAD_REPO_ROOT")) return 5;
    snprintf(link_slash, sizeof link_slash, "%s/", link);
    if (sv_expect(in, ans, file, link_slash, NULL, 1, "BAD_REPO_ROOT")) return 12;
    if (sv_expect(in, ans, file, dir, "-main", 1, "BAD_REF")) return 6;
    if (sv_expect(in, ans, file, dir, "origin/../main", 1, "BAD_REF")) return 7;
    if (sv_expect(in, ans, file, dir, "has space", 1, "BAD_REF")) return 8;
    memcpy(ctrl, "aa", 2);
    ctrl[2] = 1;
    memcpy(ctrl + 3, "b", 2);
    if (sv_expect(in, ans, file, dir, ctrl, 1, "BAD_REF")) return 9;
    memset(ref, 'a', 129);
    ref[129] = '\0';
    if (sv_expect(in, ans, file, dir, ref, 1, "BAD_REF")) return 10;
    return 0;
}

static int sv_counts(const struct json_value *ans, int64_t passed, int64_t failed)
{
    const struct json_value *data = json_get(ans, "data");
    if (!json_get_bool(json_get(data, "verified"))) return 1;
    if (strcmp(json_get_str(json_get(data, "verify_ref")), "origin/main") != 0)
        return 2;
    if (json_get_int(json_get(data, "verify_checked")) != 1) return 3;
    if (json_get_int(json_get(data, "verify_passed")) != passed) return 4;
    if (json_get_int(json_get(data, "verify_failed")) != failed) return 5;
    return 0;
}

static int sv_miss(const char *git, const char *dir, const char *file,
                   struct json_value *in, struct json_value *ans)
{
    struct zcl_contrib_verdict v;
    char hash[41];
    int rc;
    if (sv_commit(git, dir, "side\n") || sv_rev(git, dir, hash)) return 1;
    sv_base(&v);
    memcpy(v.landed_commit, hash, 41);
    if (sv_write_verdict(file, &v)) return 2;
    if (sv_expect(in, ans, file, dir, NULL, 1, NULL)) return 3;
    rc = sv_counts(ans, 0, 1);
    if (rc) return 10 + rc;
    if (json_get_int(json_get(json_get(ans, "data"), "verify_unverified")) != 0)
        return 4;
    return 0;
}

static int sv_live(const char *git, const char *dir, const char *file,
                   struct json_value *in, struct json_value *ans)
{
    char plain[640];
    int rc;
    snprintf(plain, sizeof plain, "%s/plain.jsonl", dir);
    rc = sv_off(dir, in, ans);
    if (rc) return rc;
    rc = sv_reject(dir, file, plain, in, ans);
    if (rc) return 20 + rc;
    if (sv_expect(in, ans, file, dir, NULL, 1, NULL)) return 30;
    rc = sv_counts(ans, 1, 0);
    if (rc) return 40 + rc;
    if (json_get_int(json_get(json_get(ans, "data"), "verify_unverified")) != 0)
        return 31;
    return sv_miss(git, dir, file, in, ans) ? 50 : 0;
}
#endif

int contrib_stats_verify_cases(void)
{
    int failures = 0;
    failures += sv_render();
#if !defined(_WIN32)
    {
        char git[512], dir[512], file[640], hash[41];
        struct json_value in, ans;
        int rc = 0;
        json_init(&in);
        json_init(&ans);
        TEST_CASE("verify stays off until a safe repo and ref are named") {
            if (zcl_contrib_probe_resolve("git", NULL, NULL, git, sizeof git) !=
                ZCL_CONTRIB_RESOLVE_OK)
                rc = 2;
            else if (!test_mkdtemp(dir, sizeof dir, "cstatsver"))
                rc = 3;
            else if (sv_land(git, dir, hash, file, sizeof file))
                rc = 4;
            else
                rc = sv_live(git, dir, file, &in, &ans);
            if (rc) printf("stats verify rc %d\n", rc);
            ASSERT_EQ(rc, 0);
        } TEST_END
        json_free(&in);
        json_free(&ans);
    }
#endif
    return failures;
}
