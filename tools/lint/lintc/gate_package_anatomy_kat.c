/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: check_package_anatomy declared KATs (ball, zdemo, zhello) compiled
 * and run under the bounded runner via posix_spawn, never system or popen.
 * Shared declarations live in gate_package_anatomy_priv.h.
 */
#include "gate_package_anatomy_priv.h"
#include <spawn.h>
#include <errno.h>
#include <sys/wait.h>

/* ---------- declared package KATs (posix_spawn only) ---------- */

extern char **environ;

static int pka_wait(pid_t pid, int *code)
{
    int st = 0;
    pid_t done;
    do {
        done = waitpid(pid, &st, 0);
    } while (done < 0 && errno == EINTR);
    if (done < 0) {
        *code = -1;
        return -1;
    }
    if (WIFEXITED(st))
        *code = WEXITSTATUS(st);
    else if (WIFSIGNALED(st))
        *code = 128 + WTERMSIG(st);
    else
        *code = -1;
    return 0;
}

static int pka_spawn(char *const argv[], int quiet, int *code)
{
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_t *fap = NULL;
    int devnull = -1;
    if (quiet) {
        devnull = open("/dev/null", O_WRONLY);
        if (devnull < 0) {
            *code = -1;
            return -1;
        }
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_adddup2(&fa, devnull, 1);
        posix_spawn_file_actions_adddup2(&fa, devnull, 2);
        fap = &fa;
    }
    pid_t pid;
    int rc = posix_spawnp(&pid, argv[0], fap, NULL, argv, environ);
    if (quiet) {
        posix_spawn_file_actions_destroy(&fa);
        close(devnull);
    }
    if (rc) {
        *code = -1;
        return -1;
    }
    return pka_wait(pid, code);
}

static int pka_cc_argv(char cc[][PKA_CCLEN], int max)
{
    const char *c = getenv("CC");
    if (!c || !*c)
        c = "cc";
    int n = 0;
    while (*c) {
        while (*c == ' ' || *c == '\t')
            c++;
        if (!*c)
            break;
        if (n >= max)
            return -1;
        int i = 0;
        while (*c && *c != ' ' && *c != '\t') {
            if (i < PKA_CCLEN - 1)
                cc[n][i++] = *c;
            c++;
        }
        cc[n][i] = '\0';
        n++;
    }
    return n;
}

/* Compile independently, but replay compiler output and run the bounded
 * tests in declaration order. A fatal verdict still stops execution. */
struct pka_build {
    char bin[PKA_PATH];
    FILE *out, *err;
    pid_t pid;
    int failed;
};

static FILE *pka_capture(void)
{
    FILE *f = lintc_tmpfile();
#if !defined(_WIN32)
    if (f && fcntl(fileno(f), F_SETFD, FD_CLOEXEC) < 0) {
        fclose(f);
        return NULL;
    }
#endif
    return f;
}

static int pka_launch(struct pka_build *job, char **av)
{
    job->out = pka_capture();
    job->err = pka_capture();
    posix_spawn_file_actions_t fa;
    if (!job->out || !job->err || posix_spawn_file_actions_init(&fa))
        return 2;
    int rc = posix_spawn_file_actions_adddup2(&fa, fileno(job->out), STDOUT_FILENO);
    if (!rc)
        rc = posix_spawn_file_actions_adddup2(&fa, fileno(job->err), STDERR_FILENO);
    if (!rc)
        job->failed = posix_spawnp(&job->pid, av[0], &fa, NULL, av, environ);
    posix_spawn_file_actions_destroy(&fa);
    return rc ? 2 : 0;
}

static int pka_replay(FILE *src, FILE *dst)
{
    char buf[4096];
    if (fseek(src, 0, SEEK_SET))
        return 2;
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, src)) > 0)
        if (fwrite(buf, 1, n, dst) != n)
            return 2;
    return ferror(src) || fflush(dst) ? 2 : 0;
}

static int pka_compile(char cc[][PKA_CCLEN], int ncc, const char *work,
                       const char *pkg, const char *suf, struct pka_build *job)
{
    char iarg[PKA_PATH], src[PKA_PATH], tst[PKA_PATH];
    char *av[PKA_CC + 12];
    int k = 0;
    if (ovf(snprintf(job->bin, sizeof job->bin, "%s/test_%s%s", work, pkg, suf),
            sizeof job->bin))
        return 2;
    if (ovf(snprintf(iarg, sizeof iarg, "-Icontexts/commons/packages/%s/include",
                     pkg), sizeof iarg))
        return 2;
    if (ovf(snprintf(src, sizeof src, "contexts/commons/packages/%s/src/%s.c",
                     pkg, pkg), sizeof src))
        return 2;
    if (ovf(snprintf(tst, sizeof tst,
                     "contexts/commons/packages/%s/tests/test_%s.c", pkg, pkg),
            sizeof tst))
        return 2;
    for (int i = 0; i < ncc; i++)
        av[k++] = cc[i];
    av[k++] = (char *)"-std=c23";
    av[k++] = (char *)"-O2";
    av[k++] = (char *)"-Wall";
    av[k++] = (char *)"-Wextra";
    av[k++] = (char *)"-Werror";
    av[k++] = (char *)"-pedantic";
    av[k++] = iarg;
    av[k++] = src;
    av[k++] = tst;
    av[k++] = (char *)"-o";
    av[k++] = job->bin;
    av[k++] = NULL;
    return pka_launch(job, av);
}

static int pka_kat_run(char *bin, const char *runner, const char *pkg, int *rc)
{
    char *rv[4];
    int code = 0;
    rv[0] = (char *)runner;
    rv[1] = (char *)"10000";
    rv[2] = bin;
    rv[3] = NULL;
    if (pka_spawn(rv, 0, &code) != 0)
        code = 127;
    if (code == 0)
        return 0;
    if (code == 124) {
        fprintf(stderr, "%s: %s declared KAT exceeded 10000ms\n", k_pka_gate,
                pkg);
        *rc = 1;
        return 0;
    }
    if (code == 125 || code == 126 || code == 127) {
        fprintf(stderr, "%s: FATAL — bounded runner could not supervise %s "
                "KAT\n", k_pka_gate, pkg);
        return 2;
    }
    fprintf(stderr, "%s: %s declared KAT failed (exit %d)\n", k_pka_gate, pkg,
            code);
    *rc = 1;
    return 0;
}

static int pka_kat_cc_ok(char cc[][PKA_CCLEN], int ncc)
{
    char ccs[PKA_CC * PKA_CCLEN];
    char *ver[PKA_CC + 2];
    int code = 0;
    size_t o = 0;
    if (ncc <= 0) {
        fprintf(stderr, "%s: FATAL — CC resolved to an empty command\n",
                k_pka_gate);
        return 2;
    }
    for (int i = 0; i < ncc; i++) {
        int w = snprintf(ccs + o, sizeof ccs - o, "%s%s", i ? " " : "", cc[i]);
        if (ovf(w, sizeof ccs - o))
            return 2;
        o += (size_t)w;
    }
    for (int i = 0; i < ncc; i++)
        ver[i] = cc[i];
    ver[ncc] = (char *)"--version";
    ver[ncc + 1] = NULL;
    if (pka_spawn(ver, 1, &code) != 0) {
        fprintf(stderr, "%s: FATAL — compiler '%s' is unavailable\n",
                k_pka_gate, cc[0]);
        return 2;
    }
    if (code != 0) {
        fprintf(stderr, "%s: FATAL — compiler '%s' cannot execute\n",
                k_pka_gate, ccs);
        return 2;
    }
    return 0;
}

static int pka_kat_runner_ok(const char *runner)
{
    char *st[3];
    int code = 0;
    if (access(runner, X_OK) != 0) {
        fprintf(stderr, "%s: FATAL — bounded KAT runner %s is unavailable\n",
                k_pka_gate, runner);
        return 2;
    }
    st[0] = (char *)runner;
    st[1] = (char *)"--selftest";
    st[2] = NULL;
    if (pka_spawn(st, 0, &code) != 0 || code != 0) {
        fprintf(stderr, "%s: FATAL — bounded KAT runner selftest failed\n",
                k_pka_gate);
        return 2;
    }
    return 0;
}

static int pka_kat_mkwork(char *work, size_t cap)
{
    const char *td = env_or("TMPDIR", "/tmp");
    if (ovf(snprintf(work, cap, "%s/z23-lint-pkg-anat.XXXXXX", td), cap))
        return 2;
    if (!mkdtemp(work)) {
        fprintf(stderr, "%s: FATAL — cannot create KAT work directory\n",
                k_pka_gate);
        return 2;
    }
    return 0;
}

static const char *pka_kat_suffix(void)
{
    const char *os = getenv("OS");
    return (os && strcmp(os, "Windows_NT") == 0) ? ".exe" : "";
}

static int pka_finish(struct pka_build *job, const char *runner,
                      const char *pkg, int rc)
{
    int code = 0;
    if (job->failed || pka_wait(job->pid, &code))
        code = 127;
    if (rc == 2)
        return 2;
    if (pka_replay(job->out, stdout) || pka_replay(job->err, stderr))
        return die("check_package_anatomy: cannot replay compiler output for %s\n", pkg);
    if (code) {
        fprintf(stderr, "%s: %s declared KAT does not compile\n", k_pka_gate, pkg);
        return 1;
    }
    if (pka_kat_run(job->bin, runner, pkg, &rc))
        return 2;
    return rc;
}

static int pka_kat_each(char cc[][PKA_CCLEN], int ncc, const char *runner,
                        const char *work)
{
    static const char *const k_pkgs[] = { "ball", "zdemo", "zhello" };
    struct pka_build jobs[sizeof k_pkgs / sizeof k_pkgs[0]] = { 0 };
    const char *suf = pka_kat_suffix();
    size_t launched = 0;
    int rc = 0;
    for (; launched < sizeof k_pkgs / sizeof k_pkgs[0]; launched++) {
        if (pka_compile(cc, ncc, work, k_pkgs[launched], suf, &jobs[launched])) {
            rc = die("check_package_anatomy: cannot prepare compiler for %s\n",
                     k_pkgs[launched]);
            break;
        }
    }
    for (size_t i = 0; i < sizeof k_pkgs / sizeof k_pkgs[0]; i++) {
        if (i < launched)
            rc = pka_finish(&jobs[i], runner, k_pkgs[i], rc);
        if (jobs[i].out)
            fclose(jobs[i].out);
        if (jobs[i].err)
            fclose(jobs[i].err);
    }
    return rc;
}

int pka_run_kats(void)
{
    const char *runner = "build/bin/z23_bounded_run";
    char cc[PKA_CC][PKA_CCLEN];
    char work[PKA_PATH];
    int ncc = pka_cc_argv(cc, PKA_CC);
    int r = 0;
    if (pka_kat_cc_ok(cc, ncc) || pka_kat_runner_ok(runner))
        return 2;
    if (pka_kat_mkwork(work, sizeof work))
        return 2;
    r = pka_kat_each(cc, ncc, runner, work);
    rap_rm_rf(work);
    return r;
}
