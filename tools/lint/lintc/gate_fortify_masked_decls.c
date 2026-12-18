/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate check-fortify-masked-decls - a .c file may not call a POSIX
 * or GNU function whose declaration reaches it only through a glibc fortify
 * inline (only when optimisation is on), unless the file sets a feature-test
 * macro before its first #include. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include "lintc.h"

static const char k_fmd_gate[] = "check-fortify-masked-decls";

/* Candidates: POSIX/GNU functions glibc guards behind a feature-test macro
 * AND also gives a fortify inline, plus near neighbours. Being on this list
 * asserts nothing; only the -O0/-O2 measurement decides. */
static const char *const k_fmd_candidates[] = {
    "realpath", "ptsname_r", "getwd", "gethostname", "mktemp", "getcwd",
    "readlink", "readlinkat", "stpcpy", "stpncpy", "mempcpy", "strcasestr",
    "memmem", "strsep", "strdup", "strndup", "asprintf", "vasprintf",
    "getline", "getdelim", "usleep", "random", "srandom", "initstate",
    "setstate", "lockf", "pread", "pwrite", "ftruncate", "truncate",
    "fchdir", "symlink", "chroot", "wcpcpy", "wcpncpy",
};

enum { FMD_CC_MAX = 32, FMD_CC_BUF = 1024, FMD_MAX_MASKED = 64,
       FMD_NAME = 32, FMD_PATH = 1024, FMD_HITS = 512,
       FMD_OFF_CAP = 64, FMD_LINE_MAX = 1 << 20, FMD_WORKERS = 8,
       FMD_PROBE_WORKERS = 12 };

/* $CC in this tree is routinely a COMMAND LINE ("<path>/zcc cc"); it is
 * word-split on whitespace, exactly like the script's `read -r -a`. */
struct fmd_cc {
    char *argv[FMD_CC_MAX + 1];
    int argc;
    char buf[FMD_CC_BUF];
    char shown[FMD_CC_BUF];
};

/* Comment/string stripper state (strings=1: literal bodies are removed so a
 * masked function NAMED inside a literal is not a call). */

struct fmd_meas {
    struct fmd_cc cc;
    char masked[FMD_MAX_MASKED][FMD_NAME];
    int nmasked;
};

/* One tracked file under scan. */
struct fmd_scan1 {
    const struct fmd_meas *m;
    const char *path;
    struct cstrip st;
    int hit[FMD_MAX_MASKED];
    char hits[FMD_HITS];
    int any, inc_seen, guarded, overlong, kind, error;
};

struct fmd_off { char path[FMD_PATH]; char hits[FMD_HITS]; };
struct fmd_scan_error { size_t index; int kind, error; };
enum { FMD_ERR_OPEN, FMD_ERR_READ, FMD_ERR_HANDLER, FMD_ERR_OVERLONG };

struct fmd_run_ctx {
    const struct fmd_meas *m;
    const char *root;
    struct fmd_off offs[FMD_OFF_CAP];
    struct fmd_scan_error *errors;
    size_t nerrors, errors_cap;
    size_t n;
    int err;
    int examined;
    int off_overflow;
    int narrow;
};

static struct fmd_meas g_fmd_meas;
static struct fmd_meas g_fmd_synthetic;
static char (*g_fmd_paths)[FMD_PATH];
static size_t g_fmd_npaths, g_fmd_paths_cap;

struct fmd_summary {
    struct fmd_off offs[FMD_OFF_CAP];
    size_t n, nerrors;
    int err;
    int examined;
    int off_overflow;
};

int fmd_selftest_measured(const char *root, struct fmd_meas *m);

/* ---------------------------------------------------------------- helpers */

static void fmd_cc_split(struct fmd_cc *cc)
{
    cc->argc = 0;
    char *p = cc->buf;
    while (cc->argc < FMD_CC_MAX) {
        while (*p == ' ' || *p == '\t' || *p == '\n')
            p++;
        if (!*p)
            break;
        cc->argv[cc->argc++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n')
            p++;
        if (*p)
            *p++ = '\0';
    }
    cc->argv[cc->argc] = NULL;
}

static void fmd_cc_shown(struct fmd_cc *cc)
{
    size_t o = 0;
    for (int i = 0; i < cc->argc; i++) {
        if (i && o + 1 < sizeof cc->shown)
            cc->shown[o++] = ' ';
        size_t l = strlen(cc->argv[i]);
        if (o + l + 1 >= sizeof cc->shown)
            break;
        memcpy(cc->shown + o, cc->argv[i], l);
        o += l;
    }
    cc->shown[o] = '\0';
}

static void fmd_cc_init(struct fmd_cc *cc)
{
    const char *e = getenv("CC");
    if (!e || !*e)
        e = "cc";
    if (ovf(snprintf(cc->buf, sizeof cc->buf, "%s", e), sizeof cc->buf))
        cc->buf[0] = '\0';
    fmd_cc_split(cc);
    fmd_cc_shown(cc);
}

static int fmd_write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return -1;
    if (fputs(text, f) == EOF) {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}

/* Runs the compiler (fork + execvp, no shell), optionally capturing output. */
static int fmd_exec(char *const av[], const char *capture)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int dn = open(capture ? capture : "/dev/null",
                      O_WRONLY | (capture ? O_CREAT | O_TRUNC : 0), 0600);
        if (dn >= 0) {
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        int zi = open("/dev/null", O_RDONLY);
        if (zi >= 0)
            dup2(zi, STDIN_FILENO);
        (void)setenv("LC_ALL", "C", 1);
        execvp(av[0], av);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0)
        if (errno != EINTR)
            return -1;
    if (!WIFEXITED(st) || WEXITSTATUS(st) == 126 || WEXITSTATUS(st) == 127)
        return -1;
    return WEXITSTATUS(st) == 0 ? 0 : 1;
}

static int fmd_cc_argv(const struct fmd_cc *cc, char *av[], const char *opt)
{
    int n = 0;
    for (int i = 0; i < cc->argc; i++)
        av[n++] = cc->argv[i];
    av[n++] = (char *)"-std=c23";
    av[n++] = (char *)"-D_POSIX_C_SOURCE=200809L";
    av[n++] = (char *)"-D_FORTIFY_SOURCE=2";
    av[n++] = (char *)opt;
    return n;
}

static int fmd_compile(const char *src, const char *obj, const char *opt,
                       const struct fmd_cc *cc, const char *capture)
{
    char *av[FMD_CC_MAX + 10];
    int n = fmd_cc_argv(cc, av, opt);
    av[n++] = (char *)"-c";
    av[n++] = (char *)src;
    av[n++] = (char *)"-o";
    av[n++] = (char *)obj;
    av[n] = NULL;
    return fmd_exec(av, capture);
}

/* True when code contains `name` as a whole word followed by optional
 * whitespace and '('. */
static int fmd_name_called(const char *code, const char *name)
{
    size_t nl = strlen(name);
    const char *p = code;
    while ((p = strstr(p, name)) != NULL) {
        if (p > code && (isalnum((unsigned char)p[-1]) || p[-1] == '_')) {
            p++;
            continue;
        }
        const char *q = p + nl;
        while (*q == ' ' || *q == '\t')
            q++;
        if (*q == '(')
            return 1;
        p++;
    }
    return 0;
}

/* ------------------------------------------------------------ measurement */

#define FMD_NCAND (sizeof k_fmd_candidates / sizeof k_fmd_candidates[0])

static int fmd_ctl_probe(const char *work, struct fmd_meas *m)
{
    char ctl[FMD_PATH], obj[FMD_PATH];
    if (ovf(snprintf(ctl, sizeof ctl, "%s/control.c", work), sizeof ctl) ||
        ovf(snprintf(obj, sizeof obj, "%s/control.o", work), sizeof obj))
        return 2;
    if (fmd_write_file(ctl,
            "#include <stdlib.h>\nint main(void){return 0;}\n") != 0)
        return 2;
    if (fmd_compile(ctl, obj, "-O0", &m->cc, NULL) != 0) {
        fprintf(stderr,
                "%s: FAIL — the control probe does not compile with\n"
                "  CC=\"%s\" -std=c23 -D_POSIX_C_SOURCE=200809L "
                "-D_FORTIFY_SOURCE=2 -O0\n"
                "  The gate cannot measure anything, so it refuses rather "
                "than passing vacuously.\n", k_fmd_gate, m->cc.shown);
        return 2;
    }
    return 0;
}

static int fmd_probe_opt(const char *work, const char *fn, const char *opt,
                         const char *leaf, const struct fmd_cc *cc)
{
    char src[FMD_PATH], obj[FMD_PATH], text[640];
    if (ovf(snprintf(src, sizeof src, "%s/%s", work, leaf), sizeof src) ||
        ovf(snprintf(obj, sizeof obj, "%s/probe.o", work), sizeof obj) ||
        ovf(snprintf(text, sizeof text,
                     "#include <stdlib.h>\n#include <stdio.h>\n"
                     "#include <string.h>\n#include <unistd.h>\n"
                     "#include <wchar.h>\n"
                     "void *zcl_probe_sink;\n"
                     "void zcl_probe(void) { zcl_probe_sink = "
                     "(void *)&%s; }\n", fn), sizeof text) ||
        fmd_write_file(src, text) != 0)
        return -1;
    return fmd_compile(src, obj, opt, cc, NULL);
}

static int fmd_probe_one(const char *work, const char *fn,
                         const struct fmd_cc *cc, int *masked)
{
    *masked = 0;
    int rc0 = fmd_probe_opt(work, fn, "-O0", "probe.c", cc);
    int rc2 = fmd_probe_opt(work, fn, "-O2", "probe.c", cc);
    if (rc0 < 0 || rc2 < 0) {
        fprintf(stderr, "%s: compiler invocation failed while probing %s "
                "(O0=%d O2=%d)\n", k_fmd_gate, fn, rc0, rc2);
        return 2;
    }
    *masked = (rc0 != 0 && rc2 == 0);
    return 0;
}

static int fmd_add_masked(struct fmd_meas *m, size_t i)
{
    if (m->nmasked >= FMD_MAX_MASKED)
        return 2;
    snprintf(m->masked[m->nmasked++], FMD_NAME, "%s", k_fmd_candidates[i]);
    return 0;
}

#if !defined(_WIN32)
struct fmd_probe_result {
    size_t index;
    int masked, rc;
};

struct fmd_probe_outcome {
    int masked, rc;
};

static int fmd_probe_write(int fd, const struct fmd_probe_result *out)
{
    const unsigned char *p = (const unsigned char *)out;
    size_t left = sizeof *out;
    while (left) {
        ssize_t n = write(fd, p, left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 1;
        p += n;
        left -= (size_t)n;
    }
    return 0;
}

static int fmd_probe_read(int fd, struct fmd_probe_result *out)
{
    unsigned char *p = (unsigned char *)out;
    size_t left = sizeof *out;
    while (left) {
        ssize_t n = read(fd, p, left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 1;
        p += n;
        left -= (size_t)n;
    }
    return 0;
}

static void fmd_probe_worker(const char *dir, int worker, int workers, int fd,
                             const struct fmd_meas *m)
{
    int failed = 0;
    for (size_t i = (size_t)worker + 1; i < FMD_NCAND; i += (size_t)workers) {
        struct fmd_probe_result out = { .index = i };
        out.rc = fmd_probe_one(dir, k_fmd_candidates[i], &m->cc, &out.masked);
        failed |= fmd_probe_write(fd, &out);
    }
    close(fd);
    _exit(failed);
}

static int fmd_probe_pipe(int pfd[2])
{
    if (pipe(pfd) != 0)
        return 1;
    if (fcntl(pfd[0], F_SETFD, FD_CLOEXEC) != 0 ||
        fcntl(pfd[1], F_SETFD, FD_CLOEXEC) != 0) {
        close(pfd[0]);
        close(pfd[1]);
        return 1;
    }
    return 0;
}

static int fmd_probe_spawn(const char *work, const struct fmd_meas *m,
                           int worker, int workers,
                           int pipes[FMD_PROBE_WORKERS][2], pid_t *pids)
{
    char dir[FMD_PATH];
    if (ovf(snprintf(dir, sizeof dir, "%s/p%d", work, worker), sizeof dir) ||
        mkdir(dir, 0700) != 0 || fmd_probe_pipe(pipes[worker]))
        return 1;
    pids[worker] = fork();
    if (pids[worker] < 0) {
        close(pipes[worker][0]);
        close(pipes[worker][1]);
        return 1;
    }
    if (pids[worker] == 0) {
        for (int j = 0; j < worker; j++) {
            close(pipes[j][0]);
            close(pipes[j][1]);
        }
        close(pipes[worker][0]);
        fmd_probe_worker(dir, worker, workers, pipes[worker][1], m);
    }
    close(pipes[worker][1]);
    pipes[worker][1] = -1;
    return 0;
}

static int fmd_probe_reap(int fd, pid_t pid, int worker, int workers,
                          struct fmd_probe_outcome outcomes[FMD_NCAND])
{
    int failed = 0;
    for (size_t i = (size_t)worker + 1; i < FMD_NCAND; i += (size_t)workers) {
        struct fmd_probe_result out;
        if (fmd_probe_read(fd, &out) || out.index != i)
            failed = 1;
        else
            outcomes[i] = (struct fmd_probe_outcome){out.masked, out.rc};
    }
    close(fd);
    int st = 0;
    pid_t got;
    do { got = waitpid(pid, &st, 0); } while (got < 0 && errno == EINTR);
    if (got < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        failed = 1;
    return failed;
}

static int fmd_measure_parallel(const char *work, struct fmd_meas *m)
{
    int workers = FMD_PROBE_WORKERS;
    int pipes[FMD_PROBE_WORKERS][2] = { { -1, -1 } };
    pid_t pids[FMD_PROBE_WORKERS] = { 0 };
    struct fmd_probe_outcome outcomes[FMD_NCAND] = { { 0, 2 } };
    int spawned = 0, failed = 0;
    for (int i = 0; i < workers; i++) {
        if (fmd_probe_spawn(work, m, i, workers, pipes, pids)) {
            failed = 1;
            break;
        }
        spawned++;
    }
    for (int i = 0; i < spawned; i++)
        failed |= fmd_probe_reap(pipes[i][0], pids[i], i, workers, outcomes);
    for (size_t i = 1; i < FMD_NCAND && !failed; i++) {
        if (outcomes[i].rc)
            return 2;
        if (outcomes[i].masked && fmd_add_masked(m, i))
            return 2;
    }
    return failed ? 2 : 0;
}
#else
static int fmd_measure_sequential(const char *work, struct fmd_meas *m)
{
    for (size_t i = 1; i < FMD_NCAND; i++) {
        int masked = 0;
        if (fmd_probe_one(work, k_fmd_candidates[i], &m->cc, &masked) ||
            (masked && fmd_add_masked(m, i)))
            return 2;
    }
    return 0;
}
#endif

static int fmd_measure_rest(const char *work, struct fmd_meas *m)
{
#if !defined(_WIN32)
    return fmd_measure_parallel(work, m);
#else
    return fmd_measure_sequential(work, m);
#endif
}

struct fmd_meas *fmd_meas_static(void) { return &g_fmd_meas; }

int fmd_meas_create(const char *work, struct fmd_meas *m)
{
    memset(m, 0, sizeof *m);
    fmd_cc_init(&m->cc);
    if (fmd_ctl_probe(work, m))
        return 2;
    int masked = 0;
    if (fmd_probe_one(work, k_fmd_candidates[0], &m->cc, &masked) ||
        (masked && fmd_add_masked(m, 0)) || fmd_measure_rest(work, m))
        return 2;
    return fmd_ctl_probe(work, m);
}

void fmd_meas_release(struct fmd_meas *m) { (void)m; }

/* Darwin and other non-glibc hosts can truthfully measure an empty set; the
 * lexical scanner still needs a discriminating name to test against. */
struct fmd_meas *fmd_meas_synthetic(void)
{
    struct fmd_meas *m = &g_fmd_synthetic;
    memset(m, 0, sizeof *m);
    m->nmasked = 1;
    snprintf(m->masked[0], FMD_NAME, "%s", "zcl_synthetic_masked_decl");
    return m;
}

int fmd_meas_nmasked(const struct fmd_meas *m) { return m->nmasked; }

const char *fmd_meas_masked_first(const struct fmd_meas *m)
{
    return m->nmasked > 0 ? m->masked[0] : "";
}

void fmd_meas_masked_str(const struct fmd_meas *m, char *out, size_t cap)
{
    size_t o = 0;
    out[0] = '\0';
    for (int i = 0; i < m->nmasked; i++) {
        if (i && o + 1 < cap)
            out[o++] = ' ';
        size_t l = strlen(m->masked[i]);
        if (o + l + 1 >= cap)
            break;
        memcpy(out + o, m->masked[i], l);
        o += l;
        out[o] = '\0';
    }
}

/* -------------------------------------------------------------- scanning */

static const char *fmd_skip_space(const char *p)
{
    while (isspace((unsigned char)*p))
        p++;
    return p;
}

static const char *fmd_directive(const char *raw, const char *keyword)
{
    const char *p = fmd_skip_space(raw);
    if (*p++ != '#')
        return NULL;
    p = fmd_skip_space(p);
    size_t n = strlen(keyword);
    return strncmp(p, keyword, n) == 0 ? p + n : NULL;
}

static int fmd_guarded_define(const char *raw)
{
    static const char *const names[] = {
        "_DEFAULT_SOURCE", "_GNU_SOURCE", "_XOPEN_SOURCE", "_BSD_SOURCE"
    };
    const char *p = fmd_directive(raw, "define");
    if (!p || !isspace((unsigned char)*p))
        return 0;
    p = fmd_skip_space(p);
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (strncmp(p, names[i], strlen(names[i])) == 0)
            return 1;
    return 0;
}

static void fmd_scan_calls(struct fmd_scan1 *s, const char *code)
{
    const struct fmd_meas *m = s->m;
    for (int i = 0; i < m->nmasked; i++) {
        if (s->hit[i])
            continue;
        if (fmd_name_called(code, m->masked[i])) {
            s->hit[i] = 1;
            s->any = 1;
            size_t l = strlen(s->hits), nl = strlen(m->masked[i]);
            if (l + 1 + nl + 1 < sizeof s->hits) {
                s->hits[l] = ' ';
                memcpy(s->hits + l + 1, m->masked[i], nl + 1);
            }
        }
    }
}

static int fmd_scan_cb(void *vp, const char *line, size_t len)
{
    struct fmd_scan1 *s = vp;
    size_t n = len;
    if (n > 0 && line[n - 1] == '\n')
        n--;
    /* Check the full line before taking any lexical shortcut. */
    static char raw[FMD_LINE_MAX], code[FMD_LINE_MAX];
    if (n >= sizeof raw) {
        s->overlong = 1;
        return 2;
    }
    memcpy(raw, line, n);
    raw[n] = '\0';
    const char *calls = raw;
    bool has_paren = memchr(raw, '(', n) != NULL;
    /* Only a slash can open a block comment. Search all bytes because
     * the stripper tracks comments even past an embedded NUL. */
    if (s->st.in_block || memchr(raw, '/', n) ||
        (has_paren && strpbrk(raw, "\"'"))) {
        if (!cstrip_line(&s->st, raw, n, code, sizeof code))
            return 2;
        calls = code;
    }
    if (has_paren)
        fmd_scan_calls(s, calls);
    if (!s->inc_seen) {
        if (!s->guarded && fmd_guarded_define(raw))
            s->guarded = 1;
        if (fmd_directive(raw, "include"))
            s->inc_seen = 1;
    }
    return 0;
}

static int fmd_each_line(const char *path, struct fmd_scan1 *s)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        s->kind = FMD_ERR_OPEN;
        s->error = errno;
        return 2;
    }
    char *buf = NULL;
    size_t cap = 0;
    int rc = 0;
    ssize_t n;
    while (rc == 0 && (n = getline(&buf, &cap, f)) >= 0) {
        int cb = fmd_scan_cb(s, buf, (size_t)n);
        if (cb == 1)
            break;
        if (cb != 0) {
            s->kind = s->overlong ? FMD_ERR_OVERLONG : FMD_ERR_HANDLER;
            s->error = errno;
            rc = 2;
        }
    }
    if (rc == 0 && ferror(f)) {
        s->kind = FMD_ERR_READ;
        s->error = errno;
        rc = 2;
    }
    free(buf);
    fclose(f);
    return rc;
}

/* Scans one file. Returns 0 clean, 1 offender, or 2 + error kind. */
static int fmd_scan_file_detail(const char *path, const struct fmd_meas *m,
                                char *hits, size_t cap, int *error)
{
    static struct fmd_scan1 s;
    memset(&s, 0, sizeof s);
    s.m = m;
    s.path = path;
    if (fmd_each_line(path, &s) != 0) {
        if (error)
            *error = s.error;
        return 2 + s.kind;
    }
    if (s.any && !s.guarded) {
        if (hits)
            snprintf(hits, cap, "%s", s.hits);
        return 1;
    }
    return 0;
}

int fmd_scan_file(const char *path, const struct fmd_meas *m, char *hits,
                  size_t cap)
{
    return fmd_scan_file_detail(path, m, hits, cap, NULL);
}

/* -------------------------------------------------------------- the gate */

static int fmd_off_add(struct fmd_run_ctx *c, const char *path,
                       const char *hits)
{
    if (c->n >= FMD_OFF_CAP) {
        c->off_overflow = 1;
        return -1;
    }
    snprintf(c->offs[c->n].path, FMD_PATH, "%s", path);
    snprintf(c->offs[c->n].hits, FMD_HITS, "%s", hits);
    c->n++;
    return 0;
}

static int fmd_error_add(struct fmd_run_ctx *c, size_t index, int kind, int error)
{
    if (c->nerrors == c->errors_cap) {
        size_t nc = c->errors_cap ? c->errors_cap * 2 : 16;
        if (nc < c->errors_cap || nc > (size_t)-1 / sizeof *c->errors) {
            c->err = 1;
            return 1;
        }
        struct fmd_scan_error *p = realloc(c->errors, nc * sizeof *p); // raw-alloc-ok:lint-runtime
        if (!p) {
            c->err = 1;
            return 1;
        }
        c->errors = p;
        c->errors_cap = nc;
    }
    c->errors[c->nerrors++] = (struct fmd_scan_error){index, kind, error};
    return 0;
}

static int fmd_scan_one(struct fmd_run_ctx *c, size_t index)
{
    const char *path = g_fmd_paths[index];
    char full[FMD_PATH], hits[FMD_HITS];
    struct stat sb;
    int rc;
    if (strcmp(c->root, ".") == 0)
        rc = snprintf(full, sizeof full, "%s", path);
    else
        rc = snprintf(full, sizeof full, "%s/%s", c->root, path);
    if (ovf(rc, sizeof full)) {
        c->err = 1;
        return 1;
    }
    if (stat(full, &sb) != 0 || !S_ISREG(sb.st_mode))
        return 0;
    c->examined++;
    int error = 0;
    rc = fmd_scan_file_detail(full, c->m, hits, sizeof hits, &error);
    if (rc >= 2) {
        c->err = 1;
        return fmd_error_add(c, index, rc - 2, error);
    }
    if (rc == 1 && fmd_off_add(c, path, hits) != 0) {
        c->err = 1;
        return 1;
    }
    return 0;
}

static int fmd_paths_grow(void)
{
    size_t nc = g_fmd_paths_cap ? g_fmd_paths_cap * 2 : 1024;
    if (nc < g_fmd_paths_cap || nc > (size_t)-1 / sizeof *g_fmd_paths)
        return 1;
    char (*p)[FMD_PATH] = realloc(g_fmd_paths, nc * sizeof *p); // raw-alloc-ok:lint-runtime
    if (!p)
        return 1;
    g_fmd_paths = p;
    g_fmd_paths_cap = nc;
    return 0;
}

static int fmd_collect_path(struct fmd_run_ctx *c, const char *path)
{
    size_t n = strlen(path);
    if (n < 3 || strcmp(path + n - 2, ".c") != 0)
        return 0;
    if (n >= FMD_PATH ||
        (g_fmd_npaths == g_fmd_paths_cap && fmd_paths_grow())) {
        c->err = 1;
        return 1;
    }
    memcpy(g_fmd_paths[g_fmd_npaths++], path, n + 1);
    return 0;
}

static void fmd_paths_free(void)
{
    free(g_fmd_paths);
    g_fmd_paths = NULL;
    g_fmd_npaths = g_fmd_paths_cap = 0;
}

static int fmd_index_cb(const char *path, int stage, void *vp)
{
    (void)stage;
    return fmd_collect_path(vp, path);
}

static int fmd_print_error(const struct fmd_run_ctx *c,
                           const struct fmd_scan_error *e)
{
    const char *path = g_fmd_paths[e->index];
    char full[FMD_PATH];
    int n = strcmp(c->root, ".") == 0 ?
        snprintf(full, sizeof full, "%s", path) :
        snprintf(full, sizeof full, "%s/%s", c->root, path);
    if (ovf(n, sizeof full))
        return 1;
    if (e->kind == FMD_ERR_OPEN)
        fprintf(stderr, "z23-lint: cannot open %s: %s\n", full,
                strerror(e->error));
    else if (e->kind == FMD_ERR_READ)
        fprintf(stderr, "z23-lint: read failed: %s: %s\n", full,
                strerror(e->error));
    else {
        if (e->kind == FMD_ERR_OVERLONG)
            fprintf(stderr, "%s: %s has a line over %d bytes\n", k_fmd_gate,
                    full, FMD_LINE_MAX);
        fprintf(stderr, "z23-lint: line handler failed reading %s\n", full);
    }
    fprintf(stderr, "%s: cannot read %s — refusing to report it clean\n",
            k_fmd_gate, full);
    return 0;
}

#if !defined(_WIN32)
static int fmd_write_all(int fd, const void *vp, size_t left)
{
    const unsigned char *p = vp;
    while (left) {
        ssize_t n = write(fd, p, left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 1;
        p += n;
        left -= (size_t)n;
    }
    return 0;
}

static int fmd_read_all(int fd, void *vp, size_t left)
{
    unsigned char *p = vp;
    while (left) {
        ssize_t n = read(fd, p, left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 1;
        p += n;
        left -= (size_t)n;
    }
    return 0;
}

static int fmd_summary_write(int fd, const struct fmd_run_ctx *c)
{
    struct fmd_summary out = { .n = c->n, .nerrors = c->nerrors,
                               .err = c->err, .examined = c->examined,
                               .off_overflow = c->off_overflow };
    memcpy(out.offs, c->offs, sizeof out.offs);
    if (fmd_write_all(fd, &out, sizeof out))
        return 1;
    return fmd_write_all(fd, c->errors, c->nerrors * sizeof *c->errors);
}

static int fmd_summary_read(int fd, struct fmd_summary *out)
{
    if (fmd_read_all(fd, out, sizeof *out))
        return 1;
    return out->n > FMD_OFF_CAP || out->nerrors > g_fmd_npaths;
}

static void fmd_scan_worker(struct fmd_run_ctx *c, size_t begin, size_t end,
                            int fd)
{
    c->n = 0;
    c->err = 0;
    c->examined = 0;
    c->off_overflow = 0;
    c->errors = NULL;
    c->nerrors = c->errors_cap = 0;
    for (size_t i = begin; i < end; i++)
        (void)fmd_scan_one(c, i);
    _exit(fmd_summary_write(fd, c));
}

static int fmd_merge_summary(struct fmd_run_ctx *c, const struct fmd_summary *s)
{
    c->examined += s->examined;
    c->err |= s->err;
    c->off_overflow |= s->off_overflow;
    for (size_t i = 0; i < s->n; i++)
        if (fmd_off_add(c, s->offs[i].path, s->offs[i].hits) != 0)
            c->err = 1;
    return 0;
}

static int fmd_spawn(struct fmd_run_ctx *c, int i, int workers,
                     int pipes[FMD_WORKERS][2], pid_t *pids)
{
    if (pipe(pipes[i]) != 0)
        return 1;
    pids[i] = fork();
    if (pids[i] < 0) {
        close(pipes[i][0]); close(pipes[i][1]);
        return 1;
    }
    if (pids[i] == 0) {
        for (int j = 0; j < i; j++) {
            close(pipes[j][0]); close(pipes[j][1]);
        }
        close(pipes[i][0]);
        fmd_scan_worker(c, g_fmd_npaths * (size_t)i / (size_t)workers,
                        g_fmd_npaths * (size_t)(i + 1) / (size_t)workers,
                        pipes[i][1]);
    }
    close(pipes[i][1]);
    pipes[i][1] = -1;
    return 0;
}

static int fmd_emit_errors(const struct fmd_run_ctx *c, int fd,
                           const struct fmd_summary *s, size_t begin, size_t end)
{
    size_t previous = (size_t)-1;
    for (size_t i = 0; i < s->nerrors; i++) {
        struct fmd_scan_error e;
        if (fmd_read_all(fd, &e, sizeof e))
            return 1;
        if (e.index < begin || e.index >= end ||
            (previous != (size_t)-1 && e.index <= previous))
            return 1;
        previous = e.index;
        if (fmd_print_error(c, &e))
            return 1;
    }
    return 0;
}

static int fmd_reap(struct fmd_run_ctx *c, int fd, pid_t pid,
                    size_t begin, size_t end)
{
    struct fmd_summary s;
    int failed = fmd_summary_read(fd, &s);
    if (!failed)
        failed = fmd_emit_errors(c, fd, &s, begin, end);
    if (!failed)
        fmd_merge_summary(c, &s);
    close(fd);
    int st = 0;
    pid_t got;
    do { got = waitpid(pid, &st, 0); } while (got < 0 && errno == EINTR);
    if (got < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        failed = 1;
    return failed;
}

static int fmd_scan_parallel(struct fmd_run_ctx *c)
{
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    int workers = cpus > 1 ? (int)cpus : 1;
    if (workers > FMD_WORKERS)
        workers = FMD_WORKERS;
    if ((size_t)workers > g_fmd_npaths)
        workers = (int)g_fmd_npaths;
    int pipes[FMD_WORKERS][2] = { { -1, -1 } };
    pid_t pids[FMD_WORKERS] = { 0 };
    int spawned = 0, failed = 0;
    for (int i = 0; i < workers; i++) {
        if (fmd_spawn(c, i, workers, pipes, pids)) {
            failed = 1;
            break;
        }
        spawned++;
    }
    for (int i = 0; i < spawned; i++)
        failed |= fmd_reap(c, pipes[i][0], pids[i],
                           g_fmd_npaths * (size_t)i / (size_t)workers,
                           g_fmd_npaths * (size_t)(i + 1) / (size_t)workers);
    if (c->off_overflow)
        fprintf(stderr, "%s: offenders exceed %d\n", k_fmd_gate, FMD_OFF_CAP);
    return failed || c->err ? 2 : 0;
}
#else
static int fmd_scan_parallel(struct fmd_run_ctx *c)
{
    int rc = 0;
    size_t emitted = 0;
    for (size_t i = 0; i < g_fmd_npaths && !rc; i++) {
        (void)fmd_scan_one(c, i);
        while (emitted < c->nerrors) {
            if (fmd_print_error(c, &c->errors[emitted])) {
                rc = 2;
                break;
            }
            emitted++;
        }
    }
    if (c->off_overflow)
        fprintf(stderr, "%s: offenders exceed %d\n", k_fmd_gate, FMD_OFF_CAP);
    free(c->errors);
    c->errors = NULL;
    c->nerrors = c->errors_cap = 0;
    return rc || c->err ? 2 : 0;
}
#endif

static int fmd_scan_set(struct fmd_run_ctx *c, const struct lint_changed *ch)
{
    int rc = 0;
    for (int i = 0; i < ch->n; i++)
        if (fmd_collect_path(c, ch->path[i]) != 0) {
            rc = 2;
            break;
        }
    if (!rc)
        rc = fmd_scan_parallel(c);
    fmd_paths_free();
    return rc;
}

static int fmd_report_count(const struct fmd_run_ctx *c)
{
    int floor = c->narrow ? 0 : -1;
    return lint_examined_print(c->examined, floor) < 0 ? 2 : 0;
}

static void fmd_report_fail(const struct fmd_run_ctx *c, const char *mset,
                            const char *cc)
{
    fprintf(stderr, "%s: FAILED\n\n", k_fmd_gate);
    fputs("These files call functions whose declarations are visible only when\n"
          "glibc's fortify wrappers are enabled by compiler optimisation:\n\n", stderr);
    for (size_t i = 0; i < c->n; i++)
        fprintf(stderr, "  %s calls:%s\n", c->offs[i].path, c->offs[i].hits);
    fprintf(stderr,
            "\nMeasured masked set on CC=\"%s\":%s\n\n"
            "An optimised build can hide these missing declarations. Debug builds\n"
            "(-O0), builds without fortify (-U_FORTIFY_SOURCE), or other C libraries\n"
            "may reject these calls. Add this guard before the file's first #include\n"
            "so the headers can read it when they declare the functions:\n\n"
            "    #if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)\n"
            "    #define _DEFAULT_SOURCE\n"
            "    #endif\n\n"
            "Then rerun this check. Keep the baseline empty; fix the declarations\n"
            "in the listed files rather than adding baseline exceptions.\n", cc, mset);
}

static int fmd_scan_none(const struct fmd_meas *m, int floor)
{
    printf("%s: PASSED — this toolchain masks no candidate\n"
           "  declaration behind optimisation (control probe compiled, "
           "so the\n  measurement ran). CC=\"%s\"\n",
           k_fmd_gate, m->cc.shown);
    return lint_examined_print(0, floor) < 0 ? 2 : 0;
}

static int fmd_scan_index(struct fmd_run_ctx *c)
{
    char bad[8] = {0};
    int grc = lint_git_index_foreach(fmd_index_cb, c, bad);
    int rc = c->err || grc ? 2 : fmd_scan_parallel(c);
    fmd_paths_free();
    if (rc) {
        fprintf(stderr, "%s: index scan failed\n", k_fmd_gate);
        return 2;
    }
    return 0;
}

static int fmd_scan_body(struct fmd_run_ctx *c, const char *mset, const char *cc)
{
    if (c->n > 0) {
        fmd_report_fail(c, mset, cc);
        return fmd_report_count(c) == 0 ? 1 : 2;
    }
    printf("%s: PASSED (masked set:%s; no unguarded caller)\n", k_fmd_gate, mset);
    return fmd_report_count(c);
}

static int fmd_scan_measured(const char *root, struct fmd_meas *m,
                             const struct lint_changed *ch)
{
    char mset[FMD_CC_BUF];
    static struct fmd_run_ctx c;
    int rc;
    fmd_meas_masked_str(m, mset, sizeof mset);
    if (m->nmasked == 0)
        return fmd_scan_none(m, ch->active ? 0 : -1);
    if (ch->active && ch->n == 0)
        return lint_examined_print(0, 0) < 0 ? 2 : 0;
    memset(&c, 0, sizeof c);
    c.m = m;
    c.root = root;
    c.narrow = ch->active;
    if (ch->active)
        rc = fmd_scan_set(&c, ch);
    else
        rc = fmd_scan_index(&c);
    if (!rc)
        rc = fmd_scan_body(&c, mset, m->cc.shown);
    free(c.errors);
    c.errors = NULL;
    return rc;
}

int check_fortify_masked_decls_run(int argc, char **argv)
{
    struct lint_changed ch;
    bool verify;
    const char *root;
    static char work[FMD_PATH];
    struct fmd_meas *m;
    int rc;
    int br = lint_changed_bind(&argc, &argv, &ch);
    if (br)
        return br;
    verify = argc >= 1 && argv[0] && !strcmp(argv[0], "--verify");
    if (verify) {
        --argc;
        ++argv;
    }
    root = (argc >= 1 && argv[0] && argv[0][0]) ? argv[0] : ".";
    if (lint_mkdtemp(work, sizeof work, "fmd") != 0) {
        lint_changed_free(&ch);
        return 2;
    }
    m = fmd_meas_static();
    rc = fmd_meas_create(work, m);
    if (!rc && verify)
        rc = fmd_selftest_measured(work, m);
    rap_rm_rf(work);
    if (!rc)
        rc = fmd_scan_measured(root, m, &ch);
    fmd_meas_release(m);
    lint_changed_free(&ch);
    return rc;
}
