/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: no-shell git worktree, status, diff, and bundle for one job. */
#include "command/native_contrib_runner_priv.h"
#include "command/native_contrib_probe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct git_env {
    char path[2048];
    char home[ZCL_CR_PATH];
    char *envp[6];
};

static int fill_env(struct git_env *e)
{
    const char *path = getenv("PATH");
    const char *home = getenv("HOME");
    int n;
    if (!path || !path[0]) path = "/usr/bin:/bin";
    if (!home || !home[0]) home = "/";
    n = snprintf(e->path, sizeof e->path, "PATH=%s", path);
    if (n < 0 || (size_t)n >= sizeof e->path) return -1;
    n = snprintf(e->home, sizeof e->home, "HOME=%s", home);
    if (n < 0 || (size_t)n >= sizeof e->home) return -1;
    e->envp[0] = e->path;
    e->envp[1] = e->home;
    e->envp[2] = "GIT_CONFIG_GLOBAL=/dev/null";
    e->envp[3] = "GIT_CONFIG_NOSYSTEM=1";
    e->envp[4] = "GIT_TERMINAL_PROMPT=0";
    e->envp[5] = NULL;
    return 0;
}

static int git_run(const char *git, char *const av[], struct zcl_contrib_capture *opt)
{
    struct git_env env;
    struct zcl_contrib_capture local;
    struct zcl_contrib_capture *use = opt ? opt : &local;
    int rc;
    if (!git || !git[0] || !av || !av[0]) return -1;
    if (fill_env(&env) != 0) return -1;
    rc = zcl_contrib_spawn_capture(git, av, env.envp, ZCL_CR_GIT_MS, use);
    if (rc != 0 || !use->spawned || use->timed_out || use->exit_code != 0)
        return -1;
    if (opt && opt->out_len + 1 >= sizeof opt->out_buf) return -1;
    return 0;
}

int zcl_cr_resolve_git(char *out, size_t cap)
{
    if (!out || cap == 0) return -1;
    if (zcl_contrib_probe_resolve("git", NULL, NULL, out, cap) !=
        ZCL_CONTRIB_RESOLVE_OK)
        return -1;
    return 0;
}

int zcl_cr_worktree_add(const struct zcl_cr_paths *p, const char *repo,
                        const char *commit)
{
    char *av[9];
    if (!p || !repo || !commit) return -1;
    av[0] = (char *)p->git;
    av[1] = "-C";
    av[2] = (char *)repo;
    av[3] = "worktree";
    av[4] = "add";
    av[5] = "--detach";
    av[6] = (char *)p->wt;
    av[7] = (char *)commit;
    av[8] = NULL;
    return git_run(p->git, av, NULL);
}

void zcl_cr_worktree_remove(const struct zcl_cr_paths *p, const char *repo)
{
    char *av[8];
    if (!p || !p->git[0] || !repo || !repo[0] || !p->wt[0]) return;
    av[0] = (char *)p->git;
    av[1] = "-C";
    av[2] = (char *)repo;
    av[3] = "worktree";
    av[4] = "remove";
    av[5] = "--force";
    av[6] = (char *)p->wt;
    av[7] = NULL;
    (void)git_run(p->git, av, NULL);
}

void zcl_cr_worktree_prune(const struct zcl_cr_paths *p, const char *repo)
{
    char *av[6];
    if (!p || !p->git[0] || !repo || !repo[0]) return;
    av[0] = (char *)p->git;
    av[1] = "-C";
    av[2] = (char *)repo;
    av[3] = "worktree";
    av[4] = "prune";
    av[5] = NULL;
    (void)git_run(p->git, av, NULL);
}

int zcl_cr_status(const struct zcl_cr_paths *p, struct zcl_contrib_capture *cap)
{
    char *av[7];
    if (!p || !cap) return -1;
    av[0] = (char *)p->git;
    av[1] = "-C";
    av[2] = (char *)p->wt;
    av[3] = "status";
    av[4] = "--porcelain=v1";
    av[5] = "-z";
    av[6] = NULL;
    if (git_run(p->git, av, cap) != 0) return -1;
    if (cap->out_len > 0 && cap->out_buf[cap->out_len - 1] != '\0') return -1;
    return 0;
}

int zcl_cr_diff_file(const struct zcl_cr_paths *p)
{
    char outarg[ZCL_CR_PATH + 16];
    char *av[8];
    int n;
    if (!p) return -1;
    n = snprintf(outarg, sizeof outarg, "--output=%s", p->diff);
    if (n < 0 || (size_t)n >= sizeof outarg) return -1;
    av[0] = (char *)p->git;
    av[1] = "-C";
    av[2] = (char *)p->wt;
    av[3] = "diff";
    av[4] = "--binary";
    av[5] = outarg;
    av[6] = "HEAD";
    av[7] = NULL;
    return git_run(p->git, av, NULL);
}

static int git_add(const struct zcl_cr_paths *p, const struct zcl_contrib_job *job)
{
    char *av[8 + ZCL_CONTRIB_PATHS_MAX];
    size_t n = 0;
    size_t i;
    if (!job || job->owned_path_count == 0 ||
        job->owned_path_count > ZCL_CONTRIB_PATHS_MAX)
        return -1;
    av[n++] = (char *)p->git;
    av[n++] = "-C";
    av[n++] = (char *)p->wt;
    av[n++] = "add";
    av[n++] = "--";
    for (i = 0; i < job->owned_path_count; i++)
        av[n++] = (char *)job->owned_paths[i];
    av[n] = NULL;
    return git_run(p->git, av, NULL);
}

static int git_commit(const struct zcl_cr_paths *p)
{
    char *av[16];
    av[0] = (char *)p->git;
    av[1] = "-C";
    av[2] = (char *)p->wt;
    av[3] = "-c";
    av[4] = "user.name=z23-contrib";
    av[5] = "-c";
    av[6] = "user.email=contrib@z23.local";
    av[7] = "-c";
    av[8] = "commit.gpgsign=false";
    av[9] = "-c";
    av[10] = "core.hooksPath=/dev/null";
    av[11] = "commit";
    av[12] = "-m";
    av[13] = "z23-contrib";
    av[14] = NULL;
    return git_run(p->git, av, NULL);
}

static int git_bundle(const struct zcl_cr_paths *p, const char *base)
{
    char range[80];
    char *av[8];
    int n = snprintf(range, sizeof range, "%s..HEAD", base);
    if (n < 0 || (size_t)n >= sizeof range) return -1;
    av[0] = (char *)p->git;
    av[1] = "-C";
    av[2] = (char *)p->wt;
    av[3] = "bundle";
    av[4] = "create";
    av[5] = (char *)p->bundle;
    av[6] = range;
    av[7] = NULL;
    return git_run(p->git, av, NULL);
}

int zcl_cr_make_bundle(const struct zcl_cr_paths *p,
                       const struct zcl_contrib_job *job)
{
    if (!p || !job) return -1;
    if (git_add(p, job) != 0) return -1;
    if (git_commit(p) != 0) return -1;
    return git_bundle(p, job->base_commit);
}
