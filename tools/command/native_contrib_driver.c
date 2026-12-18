/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: allowlisted driver launch, secret scrub, and diff preflight. */
#include "command/native_contrib_driver.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct drv_row {
    const char *id;
    const char *auth_env;
    const char *auth_tag;
    const char *sub;
    const char *cwd_flag;
    const char *brief_flag;
    int model_positional;
};

static const struct drv_row k_drv[] = {
    {"codex", "OPENAI_API_KEY", "openai", "exec", "--cd", "--brief", 0},
    {"claude", "ANTHROPIC_API_KEY", "anthropic", NULL, "--cwd", "--brief", 0},
    {"grok", "XAI_API_KEY", "xai", NULL, "--cwd", "--brief", 0},
    {"opencode", "OPENCODE_API_KEY", "opencode", "run", "--dir", "--file", 0},
    {"agy", "GEMINI_API_KEY", "gemini", NULL, "--cwd", "--brief", 0},
    {"ollama", "OLLAMA_HOST", "ollama", "run", NULL, "--file", 1},
    {"custom", "ZCL_CUSTOM_AUTH", "custom", NULL, "--cwd", "--brief", 0},
};

static const char *k_fixed[] = {
    "LANG=C.UTF-8",
    "GIT_TERMINAL_PROMPT=0",
    "NO_COLOR=1",
    "CI=1",
};

static const struct drv_row *find_drv(const char *id)
{
    size_t i;
    if (!id) return NULL;
    for (i = 0; i < sizeof k_drv / sizeof k_drv[0]; i++)
        if (strcmp(k_drv[i].id, id) == 0) return &k_drv[i];
    return NULL;
}

size_t zcl_contrib_driver_count(void)
{
    return sizeof k_drv / sizeof k_drv[0];
}

const char *zcl_contrib_driver_id_at(size_t index)
{
    if (index >= zcl_contrib_driver_count()) return NULL;
    return k_drv[index].id;
}

const char *zcl_contrib_driver_auth_env(const char *driver_id)
{
    const struct drv_row *d = find_drv(driver_id);
    return d ? d->auth_env : NULL;
}

const char *zcl_contrib_driver_auth_tag(const char *driver_id)
{
    const struct drv_row *d = find_drv(driver_id);
    return d ? d->auth_tag : NULL;
}

static int path_arg_ok(const char *s)
{
    if (!s || !s[0]) return 0;
    if (s[0] == '-') return 0;
    return 1;
}

static int shell_bin(const char *s)
{
    const char *base = s;
    const char *p;
    if (!s) return 1;
    for (p = s; *p; p++)
        if (*p == '/') base = p + 1;
    if (strcmp(base, "sh") == 0) return 1;
    if (strcmp(base, "bash") == 0) return 1;
    if (strcmp(base, "dash") == 0) return 1;
    return 0;
}

static int push_arg(char **argv, size_t max, size_t *n, char *s)
{
    if (*n + 1 >= max) return -1;
    argv[(*n)++] = s;
    return 0;
}

static int push_pair(char **argv, size_t max, size_t *n, char *a, char *b)
{
    if (push_arg(argv, max, n, a) != 0) return -1;
    return push_arg(argv, max, n, b);
}

static int push_opt_pair(char **argv, size_t max, size_t *n, const char *flag,
                         const char *val)
{
    if (!flag) return 0;
    return push_pair(argv, max, n, (char *)flag, (char *)val);
}

static int push_model(const struct drv_row *d, char **argv, size_t max,
                      size_t *n, const char *model)
{
    if (!model || !model[0]) return 0;
    if (model[0] == '-') return -1;
    if (d->model_positional) return push_arg(argv, max, n, (char *)model);
    return push_pair(argv, max, n, "--model", (char *)model);
}

static int fill_argv(const struct drv_row *d, const char *bin, const char *wt,
                     const char *brief, const char *model, char **argv,
                     size_t max)
{
    size_t n = 0;
    if (push_arg(argv, max, &n, (char *)bin) != 0) return -1;
    if (d->sub && push_arg(argv, max, &n, (char *)d->sub) != 0) return -1;
    if (push_opt_pair(argv, max, &n, d->cwd_flag, wt) != 0) return -1;
    if (d->model_positional &&
        push_model(d, argv, max, &n, model) != 0)
        return -1;
    if (push_pair(argv, max, &n, (char *)d->brief_flag, (char *)brief) != 0)
        return -1;
    if (!d->model_positional &&
        push_model(d, argv, max, &n, model) != 0)
        return -1;
    argv[n] = NULL;
    return (int)n;
}

int zcl_contrib_driver_build_argv(const char *driver_id,
                                  const char *resolved_bin,
                                  const char *worktree_dir,
                                  const char *brief_path,
                                  const char *model_opt,
                                  char **argv_out, size_t max_argv)
{
    const struct drv_row *d;
    if (!argv_out || max_argv < 2) return -1;
    d = find_drv(driver_id);
    if (!d || !path_arg_ok(resolved_bin) || !path_arg_ok(worktree_dir) ||
        !path_arg_ok(brief_path) || shell_bin(resolved_bin))
        return -1;
    return fill_argv(d, resolved_bin, worktree_dir, brief_path, model_opt,
                     argv_out, max_argv);
}

static int put_slot(struct zcl_contrib_driver_env *o, const char *text)
{
    size_t n;
    if (o->count >= ZCL_CONTRIB_ENV_SLOTS) return -1;
    n = strlen(text);
    if (n >= ZCL_CONTRIB_ENV_BYTES) return -1;
    memcpy(o->text[o->count], text, n + 1);
    o->envp[o->count] = o->text[o->count];
    o->count++;
    return 0;
}

static int put_kv(struct zcl_contrib_driver_env *o, const char *key,
                  const char *val)
{
    char buf[ZCL_CONTRIB_ENV_BYTES];
    int n;
    if (!val || !val[0]) return 0;
    n = snprintf(buf, sizeof buf, "%s=%s", key, val);
    if (n < 0 || (size_t)n >= sizeof buf) return -1;
    return put_slot(o, buf);
}

static int put_env_key(struct zcl_contrib_driver_env *o, const char *key)
{
    return put_kv(o, key, getenv(key));
}

static int put_basics(struct zcl_contrib_driver_env *o, const char *scratch)
{
    if (put_env_key(o, "PATH") != 0) return -1;
    if (put_env_key(o, "HOME") != 0) return -1;
    if (put_env_key(o, "USER") != 0) return -1;
    if (scratch && scratch[0]) return put_kv(o, "TMPDIR", scratch);
    return put_env_key(o, "TMPDIR");
}

static int put_fixed(struct zcl_contrib_driver_env *o)
{
    size_t i;
    for (i = 0; i < sizeof k_fixed / sizeof k_fixed[0]; i++)
        if (put_slot(o, k_fixed[i]) != 0) return -1;
    return 0;
}

int zcl_contrib_driver_build_envp(const char *driver_id,
                                  const char *scratch_tmp,
                                  struct zcl_contrib_driver_env *out)
{
    const struct drv_row *d;
    if (!out) return -1;
    memset(out, 0, sizeof *out);
    d = find_drv(driver_id);
    if (!d) return -1;
    if (put_basics(out, scratch_tmp) != 0) return -1;
    if (put_fixed(out) != 0) return -1;
    if (put_kv(out, d->auth_env, getenv(d->auth_env)) != 0) return -1;
    out->envp[out->count] = NULL;
    return (int)out->count;
}

static int prefix_at(const char *s, size_t n, size_t i, const char *p,
                     size_t *plen)
{
    size_t k = 0;
    while (p[k]) {
        if (i + k >= n || s[i + k] != p[k]) return 0;
        k++;
    }
    *plen = k;
    return 1;
}

static size_t token_span(const char *s, size_t n, size_t i)
{
    size_t j = i;
    while (j < n) {
        unsigned char c = (unsigned char)s[j];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) break;
        j++;
    }
    return j;
}

static int replace_span(char *buf, size_t cap, size_t *n, size_t i, size_t end)
{
    static const char red[] = "[REDACTED]";
    size_t tail = *n - end;
    size_t nd = i + (sizeof red - 1) + tail;
    if (nd + 1 > cap) return -1;
    memmove(buf + i + (sizeof red - 1), buf + end, tail);
    memcpy(buf + i, red, sizeof red - 1);
    *n = nd;
    buf[nd] = '\0';
    return 0;
}

static int match_secret(const char *s, size_t n, size_t i, size_t *end)
{
    static const char *prefs[] = {"Bearer ", "xai-", "sk-", "AIza"};
    size_t pi;
    for (pi = 0; pi < sizeof prefs / sizeof prefs[0]; pi++) {
        size_t plen = 0;
        size_t stop;
        if (!prefix_at(s, n, i, prefs[pi], &plen)) continue;
        stop = token_span(s, n, i + plen);
        if (stop == i + plen) continue;
        *end = stop;
        return 1;
    }
    return 0;
}

void zcl_contrib_driver_scrub_secrets(char *buf, size_t cap)
{
    size_t n, i = 0;
    if (!buf || cap == 0) return;
    buf[cap - 1] = '\0';
    n = strlen(buf);
    while (i < n) {
        size_t end = 0;
        if (!match_secret(buf, n, i, &end)) {
            i++;
            continue;
        }
        if (replace_span(buf, cap, &n, i, end) != 0) return;
        i += 10;
    }
}

static void refuse(zcl_contrib_diff_report *out, const char *code)
{
    memset(out, 0, sizeof *out);
    snprintf(out->refusal_code, sizeof out->refusal_code, "%s", code);
}

bool zcl_contrib_driver_run_preflight(const char *diff_bytes, size_t diff_len,
                                      const struct zcl_contrib_job *job,
                                      zcl_contrib_diff_report *out_report)
{
    const char *owned[ZCL_CONTRIB_PATHS_MAX];
    size_t i, n;
    if (!out_report) return false;
    if (!job || job->owned_path_count > ZCL_CONTRIB_PATHS_MAX) {
        refuse(out_report, "BAD_JOB");
        return false;
    }
    if (diff_len > ZCL_CONTRIB_DIFF_MAX) {
        refuse(out_report, "DIFF_TOO_LARGE");
        return false;
    }
    if (!diff_bytes && diff_len != 0) {
        refuse(out_report, "BAD_DIFF");
        return false;
    }
    if (!diff_bytes || diff_len == 0) {
        zcl_dev_contrib_inspect_diff(diff_bytes, diff_len, NULL, 0, 0,
                                     out_report);
        return out_report->ok;
    }
    n = job->owned_path_count;
    for (i = 0; i < n; i++) owned[i] = job->owned_paths[i];
    zcl_dev_contrib_inspect_diff(diff_bytes, diff_len, n ? owned : NULL, n, 0,
                                 out_report);
    return out_report->ok;
}

int zcl_contrib_driver_exec_bounded(const char *resolved_bin,
                                    char *const argv[], char *const envp[],
                                    int timeout_ms,
                                    struct zcl_contrib_capture *out)
{
    int rc;
    if (!out) return -1;
    rc = zcl_contrib_spawn_capture(resolved_bin, argv, envp, timeout_ms, out);
    zcl_contrib_driver_scrub_secrets(out->out_buf, sizeof out->out_buf);
    zcl_contrib_driver_scrub_secrets(out->err_buf, sizeof out->err_buf);
    return rc;
}
