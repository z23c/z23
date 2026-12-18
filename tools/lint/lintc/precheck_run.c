/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: schedule and collect forked precheck gates. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "precheck_base.h"
#include "precheck_run.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

enum { PC_TIMEOUT_S = 180, PC_READ_CAP = 65536 };

struct pc_slot {
    pid_t pid;
    size_t item;
    FILE *cap;                    /* the lane run's output, else NULL */
};

static const char *const k_pc_unbuilt[] = {
    "cannot execute a child", "missing executable", "is not built"
};

/* changed is NULL for the base child and for a gate that must not narrow. */
[[noreturn]] static void pc_child(const struct lint_gate *g, const char *dir,
                                  FILE *cap, const char *changed)
{
    /* Same argv as `z23-lint GATE` plus an optional --changed-files. main.c
     * runs g->run on the args after the gate name. */
    char flag[PATH_MAX];
    char *args[2];
    int n = 0;
    int fd;
    char root[PATH_MAX];
    int rc;
    if (changed && changed[0] != '\0') {
        if (snprintf(flag, sizeof flag, "--changed-files=%s", changed) >= (int)sizeof flag)
            _exit(PC_RC_SETUP);
        args[n++] = flag;
    }
    args[n] = NULL;
    fd = cap ? fileno(cap) : open("/dev/null", O_RDWR);
    if (fd < 0 || chdir(dir) != 0 || dup2(fd, STDOUT_FILENO) < 0
        || dup2(fd, STDERR_FILENO) < 0)
        _exit(PC_RC_SETUP);
    /* Gates that resolve the repo through cic_repo_root would otherwise lint
     * the binary's own tree in both runs; cic_invoke children inherit this. */
    if (!getcwd(root, sizeof root) || setenv("ZCL_LINT_REPO_ROOT", root, 1) != 0)
        _exit(PC_RC_SETUP);
    (void)alarm(PC_TIMEOUT_S);
    rc = g->run(n, args) & 0xff;
    fflush(NULL);
    _exit(rc);
}

static int pc_spawn(const struct lint_gate *g, const char *dir, FILE *cap,
                    const char *changed, pid_t *pid)
{
    fflush(NULL);
    *pid = fork();
    if (*pid < 0)
        return -1;
    if (*pid == 0)
        pc_child(g, dir, cap, changed);
    return 0;
}

/* The current-tree child (even items) of a per-file gate whose own source
 * matches the base. The base child stays a whole-tree run. */
static const char *pc_here_changed(const struct pc_opts *o, size_t item,
                                   const char *name)
{
    if ((item % 2) != 0 || !o->changed || !o->changed[0])
        return NULL;
    if (!lint_fast_gate_narrow(name, 1)
        && !lint_fast_gate_narrow_names(name, 1, o->diff_ok ? o->diff : NULL))
        return NULL;
    return o->changed;
}

/* A work item that needs no child: a skipped gate, or a base rc already cached. */
static bool pc_item_idle(const struct pc_opts *o, const int *rc, size_t item)
{
    return o->skipped[item / 2] || (item % 2 == 1 && rc[item] >= 0);
}

/* Start work item *next: even items run the gate here (output kept in a temp
 * file), odd items in base (output discarded). */
static int pc_start_next(const struct lint_gate *tab, const struct pc_opts *o,
                         const int *rc, struct pc_slot *slots, size_t *live,
                         size_t *next, size_t step)
{
    while (*next < 2 * o->n_sel && pc_item_idle(o, rc, *next))
        *next += step;
    if (*next >= 2 * o->n_sel)
        return 0;
    const struct lint_gate *g = &tab[o->sel[*next / 2]];
    const char *dir = (*next % 2 == 0) ? "." : o->base;
    const char *changed = pc_here_changed(o, *next, g->name);
    FILE *cap = (*next % 2 == 0) ? lintc_tmpfile() : NULL;
    if (*next % 2 == 0 && !cap)
        return -1;
    if (pc_spawn(g, dir, cap, changed, &slots[*live].pid) != 0) {
        if (cap)
            fclose(cap);
        return -1;
    }
    slots[*live].item = *next;
    slots[*live].cap = cap;
    (*live)++;
    *next += step;
    return 0;
}

static int pc_status_rc(int st)
{
    if (WIFSIGNALED(st))
        return PC_RC_SIGNAL;
    return WIFEXITED(st) ? WEXITSTATUS(st) : PC_RC_SIGNAL;
}

/* Reads a lane run's output: its first non-empty line (at most 200 bytes) into
 * c->line[k] and whether any line says the tree lacks a build. */
static void pc_read_cap(FILE *f, struct pc_cap *c, size_t k)
{
    char buf[512];
    size_t seen = 0;
    c->line[k][0] = '\0';
    if (fseek(f, 0, SEEK_SET) != 0)
        return;
    while (seen < PC_READ_CAP && fgets(buf, sizeof buf, f)) {
        seen += strlen(buf);
        for (size_t i = 0; i < sizeof k_pc_unbuilt / sizeof k_pc_unbuilt[0]; i++)
            c->unbuilt[k] = c->unbuilt[k] || strstr(buf, k_pc_unbuilt[i]);
        size_t n = strlen(buf);
        while (n > 0 && strchr(" \t\r\n", buf[n - 1]))
            buf[--n] = '\0';
        size_t lead = strspn(buf, " \t");
        if (c->line[k][0] == '\0' && buf[lead] != '\0')
            (void)snprintf(c->line[k], PC_LINE, "%s", buf + lead);
    }
}

/* Reap one child and record its rc (and, for a lane run, its output). */
static int pc_reap(struct pc_slot *slots, size_t *live, int *rc,
                   struct pc_cap *c)
{
    int st = 0;
    pid_t done;
    do
        done = waitpid(-1, &st, 0);
    while (done < 0 && errno == EINTR);
    if (done < 0)
        return -1;
    for (size_t i = 0; i < *live; i++) {
        if (slots[i].pid != done)
            continue;
        int status = pc_status_rc(st);
        rc[slots[i].item] = status;
        if (slots[i].cap) {
            pc_read_cap(slots[i].cap, c, slots[i].item / 2);
            fclose(slots[i].cap);
        }
        slots[i] = slots[--*live];
        return status == PC_RC_SIGNAL || status == PC_RC_SETUP;
    }
    return -1;
}

/* Runs every work item with at most o->jobs children live. rc[2k] is gate k
 * here and rc[2k+1] is gate k in base. A spawn failure stops new work and
 * drains the children already running before the error is returned. */
int precheck_run_gates(const struct lint_gate *tab, const struct pc_opts *o,
                       int *rc, struct pc_cap *c, enum pc_phase phase)
{
    struct pc_slot slots[PC_MAX_JOBS];
    size_t live = 0, next = phase == PC_BASE, total = 2 * o->n_sel;
    size_t step = phase == PC_BOTH ? 1 : 2;
    bool err = false;
    while (next < total || live > 0) {
        while (!err && next < total && live < (size_t)o->jobs) {
            if (pc_start_next(tab, o, rc, slots, &live, &next, step) != 0) {
                err = true;
                next = total;
            }
        }
        int reaped = live > 0 ? pc_reap(slots, &live, rc, c) : 0;
        if (reaped < 0)
            return -1;
        if (reaped > 0) {
            err = true;
            next = total;
        }
    }
    return err ? -1 : 0;
}
