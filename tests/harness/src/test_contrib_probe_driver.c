/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: hardware probe, scrubbed driver env, and local diff preflight. */
#include "command/native_contrib_driver.h"
#include "command/native_contrib_probe.h"
#include "test/test_core.h"
#include <string.h>
static int os_ok(const char *s)
{
    if (!s || !s[0]) return 0;
    if (strcmp(s, "linux") == 0) return 1;
    if (strcmp(s, "macos") == 0) return 1;
    if (strcmp(s, "windows") == 0) return 1;
    if (strcmp(s, "unknown") == 0) return 1;
    return 0;
}
static int arch_ok(const char *s)
{
    if (!s || !s[0]) return 0;
    if (strcmp(s, "x86_64") == 0) return 1;
    if (strcmp(s, "aarch64") == 0) return 1;
    if (strcmp(s, "i386") == 0) return 1;
    if (strcmp(s, "unknown") == 0) return 1;
    return 0;
}
static int ids_ok(const struct zcl_contrib_probe_result *r)
{
    int i;
    if (r->driver_count != (int)zcl_contrib_driver_count()) return 0;
    if (r->driver_count != 7) return 0;
    for (i = 0; i < r->driver_count; i++) {
        const char *id = zcl_contrib_driver_id_at((size_t)i);
        const char *tag;
        if (!id || strcmp(r->drivers[i].id, id) != 0) return 0;
        tag = zcl_contrib_driver_auth_tag(id);
        if (!tag || strcmp(r->drivers[i].auth_source, tag) != 0) return 0;
        if (r->drivers[i].version[0] != '\0') return 0;
        if (r->drivers[i].probe_ms != 0) return 0;
    }
    return 1;
}
static int json_has_mode(const char *json, enum zcl_contrib_compute_mode m)
{
    const char *tag = m == ZCL_COMPUTE_LOCAL_VERIFY
                          ? "\"recommended_mode\":\"LOCAL_VERIFY\""
                          : "\"recommended_mode\":\"PATCH_ONLY_OFFLOAD\"";
    if (!json || strstr(json, "zcl.contrib_probe.v1") == NULL) return 0;
    return strstr(json, tag) != NULL;
}

static int t_mode(void)
{
    int failures = 0;
    TEST_CASE("recommend mode boundaries") {
        ASSERT(zcl_contrib_recommend_mode(7, 8192, true) ==
               ZCL_COMPUTE_PATCH_ONLY_OFFLOAD);
        ASSERT(zcl_contrib_recommend_mode(8, 8191, true) ==
               ZCL_COMPUTE_PATCH_ONLY_OFFLOAD);
        ASSERT(zcl_contrib_recommend_mode(8, 8192, false) ==
               ZCL_COMPUTE_PATCH_ONLY_OFFLOAD);
        ASSERT(zcl_contrib_recommend_mode(8, 8192, true) ==
               ZCL_COMPUTE_LOCAL_VERIFY);
    } TEST_END
    return failures;
}

static int t_host(void)
{
    struct zcl_contrib_probe_result r;
    char json[8192];
    int failures = 0;
    TEST_CASE("host probe and probe json") {
        zcl_contrib_probe_host(&r);
        ASSERT(r.cpu_logical_cores > 0);
        ASSERT(r.probed_at_unix > 0);
        ASSERT(os_ok(r.os));
        ASSERT(arch_ok(r.arch));
        ASSERT(ids_ok(&r));
        ASSERT(r.recommended_mode ==
               zcl_contrib_recommend_mode(r.cpu_logical_cores, r.ram_avail_mb,
                                          r.c23_compiler_ok));
        ASSERT(zcl_contrib_probe_format_json(&r, json, sizeof json));
        ASSERT(json_has_mode(json, r.recommended_mode));
        ASSERT(!zcl_contrib_probe_format_json(&r, json, 8));
        ASSERT(!zcl_contrib_probe_format_json(NULL, json, sizeof json));
    } TEST_END
    return failures;
}

static int t_scrub(void)
{
    char buf[160];
    int failures = 0;
    TEST_CASE("secret scrubber") {
        snprintf(buf, sizeof buf,
                 "pre sk-abc123 mid xai-secret AIzaSyTest end Bearer tok999 tail");
        zcl_contrib_driver_scrub_secrets(buf, sizeof buf);
        ASSERT_STR_EQ(buf,
                      "pre [REDACTED] mid [REDACTED] [REDACTED] end [REDACTED] tail");
    } TEST_END
    return failures;
}
static int argv_is(const char *id, const char *bin, const char *wt,
                   const char *brief, const char *model, const char **want,
                   int nwant)
{
    char *av[12];
    int n, i;
    n = zcl_contrib_driver_build_argv(id, bin, wt, brief, model, av, 12);
    if (n != nwant) return 0;
    for (i = 0; i < nwant; i++)
        if (!av[i] || strcmp(av[i], want[i]) != 0) return 0;
    if (av[nwant] != NULL) return 0;
    for (i = 0; i < nwant; i++) {
        if (strcmp(av[i], "/bin/sh") == 0) return 0;
        if (strcmp(av[i], "sh") == 0) return 0;
    }
    return 1;
}

static int t_argv(void)
{
    char *av[4];
    int failures = 0;
    static const char *grok_av[] = {
        "/usr/bin/grok", "--cwd", "/work", "--brief", "/brief.txt",
        "--model", "model-a"};
    static const char *codex_av[] = {
        "/usr/bin/codex", "exec", "--cd", "/work", "--brief", "/brief.txt"};
    static const char *ollama_av[] = {
        "/usr/bin/ollama", "run", "llama", "--file", "/brief.txt"};
    static const char *open_av[] = {
        "/usr/bin/opencode", "run", "--dir", "/work", "--file", "/brief.txt",
        "--model", "m1"};
    TEST_CASE("allowlisted driver argv") {
        ASSERT(argv_is("grok", "/usr/bin/grok", "/work", "/brief.txt",
                       "model-a", grok_av, 7));
        ASSERT(argv_is("codex", "/usr/bin/codex", "/work", "/brief.txt", NULL,
                       codex_av, 6));
        ASSERT(argv_is("ollama", "/usr/bin/ollama", "/work", "/brief.txt",
                       "llama", ollama_av, 5));
        ASSERT(argv_is("opencode", "/usr/bin/opencode", "/work", "/brief.txt",
                       "m1", open_av, 8));
        ASSERT(zcl_contrib_driver_build_argv("grok", "/bin/sh", "/work",
                                             "/brief.txt", NULL, av, 4) < 0);
        ASSERT(zcl_contrib_driver_build_argv("grok", "/usr/bin/grok", "/work",
                                             "/brief.txt", "-evil", av, 4) < 0);
        ASSERT(zcl_contrib_driver_build_argv("nope", "/usr/bin/grok", "/work",
                                             "/brief.txt", NULL, av, 4) < 0);
    } TEST_END
    return failures;
}
static int diff_of(char *d, size_t cap, const char *path, const char *added)
{
    int n = snprintf(d, cap,
                     "diff --git a/%s b/%s\n"
                     "--- a/%s\n"
                     "+++ b/%s\n"
                     "@@ -1,1 +1,2 @@\n"
                     " context\n"
                     "+%s\n",
                     path, path, path, path, added);
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}
static int pre_code(const char *diff, size_t n, const char *own,
                    const char *code)
{
    struct zcl_contrib_job job;
    zcl_contrib_diff_report rep;
    int ok;
    memset(&job, 0, sizeof job);
    if (own) {
        snprintf(job.owned_paths[0], sizeof job.owned_paths[0], "%s", own);
        job.owned_path_count = 1;
    }
    ok = zcl_contrib_driver_run_preflight(diff, n, &job, &rep) ? 1 : 0;
    if (code == NULL) return ok && rep.ok;
    if (ok) return 0;
    return strcmp(rep.refusal_code, code) == 0;
}

static int t_preflight(void)
{
    char diff[1024];
    int n;
    int failures = 0;
    const char *own = "tools/command/native_contrib_probe.c";
    TEST_CASE("local diff preflight") {
        n = diff_of(diff, sizeof diff, own, "added_line");
        ASSERT(n > 0);
        ASSERT(pre_code(diff, (size_t)n, own, NULL));
        n = diff_of(diff, sizeof diff, "tools/command/native_contrib_driver.c",
                    "added_line");
        ASSERT(n > 0);
        ASSERT(pre_code(diff, (size_t)n, own, "OUT_OF_SCOPE_PATH"));
        n = diff_of(diff, sizeof diff, "core/seal.c", "added_line");
        ASSERT(n > 0);
        ASSERT(pre_code(diff, (size_t)n, "core/seal.c",
                        "RESTRICTED_PATH_FORBIDDEN"));
        n = diff_of(diff, sizeof diff, "contexts/wallet/keys.c", "added_line");
        ASSERT(n > 0);
        ASSERT(pre_code(diff, (size_t)n, "contexts/wallet/keys.c",
                        "RESTRICTED_PATH_FORBIDDEN"));
        n = diff_of(diff, sizeof diff, "Makefile", "added_line");
        ASSERT(n > 0);
        ASSERT(pre_code(diff, (size_t)n, "Makefile",
                        "RESTRICTED_PATH_FORBIDDEN"));
        ASSERT(pre_code("", 0, own, "EMPTY_DIFF"));
        ASSERT(pre_code(diff, (size_t)ZCL_CONTRIB_DIFF_MAX + 1, own,
                        "DIFF_TOO_LARGE"));
        ASSERT(pre_code(NULL, 8, own, "BAD_DIFF"));
        n = diff_of(diff, sizeof diff, "tests/harness/src/test_probe_pad.c",
                    "ASSERT(1);");
        ASSERT(n > 0);
        ASSERT(pre_code(diff, (size_t)n, "tests/harness/src/test_probe_pad.c",
                        "TAUTOLOGICAL_ASSERT_FORBIDDEN"));
    } TEST_END
    return failures;
}

#ifndef _WIN32
static int env_key(const struct zcl_contrib_driver_env *e, const char *key)
{
    size_t i, klen = strlen(key);
    for (i = 0; i < e->count; i++) {
        const char *s = e->envp[i];
        if (!s) continue;
        if (strncmp(s, key, klen) == 0 && s[klen] == '=') return 1;
    }
    return 0;
}
static int env_exact(const struct zcl_contrib_driver_env *e, const char *kv)
{
    size_t i;
    for (i = 0; i < e->count; i++)
        if (e->envp[i] && strcmp(e->envp[i], kv) == 0) return 1;
    return 0;
}
enum { ENV_N = 10 };
static const char *k_keys[ENV_N] = {
    "PATH", "HOME", "USER", "TMPDIR", "XAI_API_KEY", "OPENAI_API_KEY",
    "SSH_AUTH_SOCK", "GPG_AGENT_INFO", "ZCL_DEPLOY_ALLOW_CANONICAL",
    "AWS_ACCESS_KEY_ID"};
struct env_keep {
    char *old[ENV_N];
    int had[ENV_N];
};
static int env_save(struct env_keep *k)
{
    int i;
    memset(k, 0, sizeof *k);
    for (i = 0; i < ENV_N; i++) {
        const char *v = getenv(k_keys[i]);
        k->had[i] = v != NULL;
        if (!v) continue;
        k->old[i] = strdup(v);
        if (!k->old[i]) return -1;
    }
    return 0;
}
static void env_restore(struct env_keep *k)
{
    int i;
    for (i = 0; i < ENV_N; i++) {
        if (k->had[i] && k->old[i]) setenv(k_keys[i], k->old[i], 1);
        else unsetenv(k_keys[i]);
        free(k->old[i]);
        k->old[i] = NULL;
        k->had[i] = 0;
    }
}
static int env_apply(void)
{
    if (setenv("PATH", "/usr/bin:/bin", 1) != 0) return -1;
    if (setenv("HOME", "home-fixture", 1) != 0) return -1;
    if (setenv("USER", "probe", 1) != 0) return -1;
    if (setenv("TMPDIR", "ignored-tmp", 1) != 0) return -1;
    if (setenv("XAI_API_KEY", "grok-auth-present", 1) != 0) return -1;
    if (setenv("OPENAI_API_KEY", "sk-other-should-strip", 1) != 0) return -1;
    if (setenv("SSH_AUTH_SOCK", "agent.sock", 1) != 0) return -1;
    if (setenv("GPG_AGENT_INFO", "gpg-agent", 1) != 0) return -1;
    if (setenv("ZCL_DEPLOY_ALLOW_CANONICAL", "1", 1) != 0) return -1;
    if (setenv("AWS_ACCESS_KEY_ID", "cloud-key", 1) != 0) return -1;
    return 0;
}
static int env_fixed_ok(const struct zcl_contrib_driver_env *e)
{
    if (!env_exact(e, "LANG=C.UTF-8")) return 0;
    if (!env_exact(e, "GIT_TERMINAL_PROMPT=0")) return 0;
    if (!env_exact(e, "NO_COLOR=1")) return 0;
    if (!env_exact(e, "CI=1")) return 0;
    if (!env_exact(e, "TMPDIR=probe-scratch")) return 0;
    if (!env_exact(e, "XAI_API_KEY=grok-auth-present")) return 0;
    if (!env_exact(e, "PATH=/usr/bin:/bin")) return 0;
    if (!env_exact(e, "HOME=home-fixture")) return 0;
    if (!env_exact(e, "USER=probe")) return 0;
    return 1;
}
static int env_stripped(const struct zcl_contrib_driver_env *e)
{
    if (env_key(e, "SSH_AUTH_SOCK")) return 0;
    if (env_key(e, "GPG_AGENT_INFO")) return 0;
    if (env_key(e, "ZCL_DEPLOY_ALLOW_CANONICAL")) return 0;
    if (env_key(e, "OPENAI_API_KEY")) return 0;
    if (env_key(e, "AWS_ACCESS_KEY_ID")) return 0;
    if (env_key(e, "ANTHROPIC_API_KEY")) return 0;
    return 1;
}

static int t_env(void)
{
    struct env_keep keep;
    struct zcl_contrib_driver_env env;
    int failures = 0;
    int saved = env_save(&keep);
    TEST_CASE("scrubbed driver env") {
        ASSERT(saved == 0);
        ASSERT(env_apply() == 0);
        ASSERT(zcl_contrib_driver_build_envp("grok", "probe-scratch",
                                             &env) > 0);
        ASSERT(env_fixed_ok(&env));
        ASSERT(env_stripped(&env));
        ASSERT(env.envp[env.count] == NULL);
    } TEST_END
    env_restore(&keep);
    return failures;
}
static int join_name(char *out, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= cap) return -1;
    return 0;
}
static int write_exec(const char *path, const char *body, int mode)
{
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    if (fputs(body, f) < 0) {
        if (fclose(f) != 0) return -1;
        return -1;
    }
    if (fclose(f) != 0) return -1;
    if (chmod(path, (mode_t)mode) != 0) return -1;
    return 0;
}
static int elapsed_ok(int ms)
{
    if (ms < 200) return 0;
    if (ms >= 4000) return 0;
    return 1;
}
static void rm_one(const char *dir, const char *name)
{
    char path[PATH_MAX];
    if (join_name(path, sizeof path, dir, name) != 0) return;
    if (unlink(path) != 0) return;
}

static int t_path(void)
{
    char dir[PATH_MAX];
    char grok[PATH_MAX], codex[PATH_MAX], hang[PATH_MAX], bad[PATH_MAX];
    char leak[PATH_MAX], out[PATH_MAX], ver[96];
    struct zcl_contrib_capture cap;
    char *argv[3];
    int ms = 0;
    int made = 0;
    bool timed = true;
    int failures = 0;
    TEST_CASE("path lookup version and timeout") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "contrib_probe") != NULL);
        made = 1;
        ASSERT(join_name(grok, sizeof grok, dir, "grok") == 0);
        ASSERT(join_name(codex, sizeof codex, dir, "codex") == 0);
        ASSERT(join_name(hang, sizeof hang, dir, "hang") == 0);
        ASSERT(join_name(bad, sizeof bad, dir, "badbin") == 0);
        ASSERT(join_name(leak, sizeof leak, dir, "leak") == 0);
        ASSERT(write_exec(grok, "#!/bin/sh\nprintf 'grok-mock-1.2.3\\n'\n",
                          0755) == 0);
        ASSERT(write_exec(codex, "#!/bin/sh\nprintf 'codex-mock-9\\n'\n",
                          0755) == 0);
        ASSERT(write_exec(hang, "#!/bin/sh\nwhile true; do sleep 1; done\n",
                          0755) == 0);
        ASSERT(write_exec(bad, "#!/bin/sh\nprintf 'nope\\n'\n", 0777) == 0);
        ASSERT(write_exec(leak, "#!/bin/sh\nprintf 'token sk-abc123 done\\n'\n",
                          0755) == 0);
        ASSERT(zcl_contrib_probe_resolve("grok", NULL, dir, out,
                                         sizeof out) == ZCL_CONTRIB_RESOLVE_OK);
        ASSERT(strcmp(out, grok) == 0);
        ASSERT(zcl_contrib_probe_resolve("codex", NULL, dir, out,
                                         sizeof out) == ZCL_CONTRIB_RESOLVE_OK);
        ASSERT(strcmp(out, codex) == 0);
        ASSERT(zcl_contrib_probe_resolve("badbin", NULL, dir, out,
                                         sizeof out) ==
               ZCL_CONTRIB_RESOLVE_WORLD_WRITABLE);
        ASSERT(zcl_contrib_probe_resolve("missing", NULL, dir, out,
                                         sizeof out) ==
               ZCL_CONTRIB_RESOLVE_MISSING);
        ASSERT(zcl_contrib_probe_resolve("a/b", NULL, dir, out, sizeof out) ==
               ZCL_CONTRIB_RESOLVE_BAD_ARG);
        ASSERT(zcl_contrib_probe_resolve(NULL, dir, NULL, out, sizeof out) ==
               ZCL_CONTRIB_RESOLVE_NOT_REGULAR);
        ASSERT(zcl_contrib_probe_version(grok, 1500, ver, sizeof ver, &ms,
                                         &timed) == 0);
        ASSERT(!timed);
        ASSERT_STR_EQ(ver, "grok-mock-1.2.3");
        argv[0] = leak;
        argv[1] = "--version";
        argv[2] = NULL;
        ASSERT(zcl_contrib_driver_exec_bounded(leak, argv, NULL, 1500, &cap) ==
               0);
        ASSERT(!cap.timed_out);
        ASSERT(strstr(cap.out_buf, "sk-") == NULL);
        ASSERT(strstr(cap.out_buf, "[REDACTED]") != NULL);
        argv[0] = hang;
        ASSERT(zcl_contrib_driver_exec_bounded(hang, argv, NULL, 400, &cap) ==
               0);
        ASSERT(cap.spawned);
        ASSERT(cap.timed_out);
        ASSERT(elapsed_ok(cap.elapsed_ms));
    } TEST_END
    if (made) {
        rm_one(dir, "grok");
        rm_one(dir, "codex");
        rm_one(dir, "hang");
        rm_one(dir, "badbin");
        rm_one(dir, "leak");
        if (rmdir(dir) != 0) made = 0;
    }
    return failures;
}

#endif

int test_contrib_probe_driver(void)
{
    int failures = 0;
    extern int contrib_runner_cases(void);
    failures += t_mode();
    failures += t_host();
    failures += t_scrub();
    failures += t_argv();
    failures += t_preflight();
#ifndef _WIN32
    failures += t_env();
    failures += t_path();
#endif
    failures += contrib_runner_cases();
    return failures;
}
