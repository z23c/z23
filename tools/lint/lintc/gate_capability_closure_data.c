/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: data layer of the capability-closure gate in C23. Epoch discovery,
 * the nm record parser and batched runner, the capability_symbols.def and
 * module_capabilities.def loaders with source-owned sidecars, and the
 * capability-set helpers. Output strings and table semantics are those of the
 * shell gate this replaced.
 */
#define _XOPEN_SOURCE 700
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#if defined(__linux__)
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#endif
#include <locale.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "gate_capability_closure_priv.h"
#include "lintc.h"
#include "lintc_path.h"
#include "lintc_proc.h"
#include "lintc_sig.h"

static void *ccd_grow(void *p, size_t *cap, size_t need, size_t elem)
{
    if (!elem || need > SIZE_MAX / elem)
        return NULL;
    size_t limit = SIZE_MAX / elem;
    size_t c = *cap ? *cap : (limit < 16 ? limit : 16);
    if (c > limit)
        return NULL;
    while (c < need)
        c = c > limit / 2 ? need : c * 2;
    void *q = realloc(p, c * elem); // raw-alloc-ok:lint-runtime
    if (q)
        *cap = c;
    return q;
}

static size_t ccd_hash(const char *key)
{
    size_t h = (size_t)1469598103934665603ULL;
    for (; *key; key++)
        h = (h ^ (unsigned char)*key) * (size_t)1099511628211ULL;
    return h;
}

static size_t ccd_slot(const struct ccd_map *m, const char *key)
{
    size_t at = ccd_hash(key) & (m->slot_cap - 1);
    while (m->slot[at]) {
        size_t i = m->slot[at] - 1;
        if (strcmp(m->ent[i].key, key) == 0)
            break;
        at = (at + 1) & (m->slot_cap - 1);
    }
    return at;
}

static void ccd_reindex(struct ccd_map *m)
{
    memset(m->slot, 0, m->slot_cap * sizeof *m->slot);
    for (size_t i = 0; i < m->n; i++) {
        size_t at = ccd_slot(m, m->ent[i].key);
        m->slot[at] = i + 1;
    }
}

static int ccd_map_grow(struct ccd_map *m)
{
    size_t cap = m->slot_cap ? m->slot_cap : 16;
    size_t zero = 0;
    if (m->slot_cap && cap > SIZE_MAX / 2)
        return -1;
    cap *= m->slot_cap ? 2 : 1;
    if (cap > SIZE_MAX / sizeof *m->slot)
        return -1;
    size_t *slot = ccd_grow(NULL, &zero, cap, sizeof *slot);
    if (!slot)
        return -1;
    free(m->slot);
    m->slot = slot;
    m->slot_cap = cap;
    ccd_reindex(m);
    return 0;
}

int ccd_map_put(struct ccd_map *m, const char *key, const char *val)
{
    char *v = strndup(val, strlen(val));
    if (!v)
        return -1;
    if (m->n) {
        size_t at = ccd_slot(m, key);
        if (m->slot[at]) {
            struct ccd_ent *e = &m->ent[m->slot[at] - 1];
            free(e->val);
            e->val = v;
            return 0;
        }
    }
    if (m->n == SIZE_MAX || (m->n + 1 > m->slot_cap / 2 && ccd_map_grow(m) != 0)) {
        free(v);
        return -1;
    }
    struct ccd_ent *e = m->n < m->cap ? m->ent : ccd_grow(m->ent, &m->cap, m->n + 1, sizeof *e);
    if (e)
        m->ent = e;
    char *k = e ? strndup(key, strlen(key)) : NULL;
    if (!k) {
        free(v);
        return -1;
    }
    size_t at = ccd_slot(m, key);
    e[m->n] = (struct ccd_ent){ k, v };
    m->slot[at] = m->n + 1;
    m->n++;
    return 0;
}

const char *ccd_map_get(const struct ccd_map *m, const char *key)
{
    if (!m->n)
        return NULL;
    size_t at = ccd_slot(m, key);
    return m->slot[at] ? m->ent[m->slot[at] - 1].val : NULL;
}

static int ccd_ent_cmp(const void *a, const void *b)
{
    const struct ccd_ent *ea = a, *eb = b;
    return strcmp(ea->key, eb->key);
}

void ccd_map_sort(struct ccd_map *m)
{
    if (m->n > 1)
        qsort(m->ent, m->n, sizeof *m->ent, ccd_ent_cmp);
    if (m->slot)
        ccd_reindex(m);
}

void ccd_map_free(struct ccd_map *m)
{
    for (size_t i = 0; i < m->n; i++) {
        free(m->ent[i].key);
        free(m->ent[i].val);
    }
    free(m->ent);
    free(m->slot);
    *m = (struct ccd_map){ 0 };
}

int ccd_c_locale(void)
{
#ifdef _WIN32
    if (_putenv_s("LC_ALL", "C") != 0)
        return -1;
#else
    if (setenv("LC_ALL", "C", 1) != 0)
        return -1;
#endif
    return setlocale(LC_ALL, "C") ? 0 : -1;
}

static const struct { char os; const char *path; } k_ccd_skip[] = {
    { 'L', "platform/modules/platform/src/os_sandbox_stub.c" },
    { 'D', "platform/modules/platform/src/os_sandbox_linux.c" },
    { 'D', "platform/modules/platform/src/os_sandbox_landlock_linux.c" },
    { 'D', "platform/modules/platform/src/os_sandbox_package_linux.c" },
    { 'D', "platform/modules/platform/src/os_sandbox_seccomp_linux.c" },
    { 'D', "platform/modules/platform/src/os_sandbox_terminal_worker.c" },
    { 'D', "platform/modules/util/src/self_backtrace.c" },
    { 'D', "tools/dev/wallet_gui_load.c" },
    { 'W', "platform/modules/platform/src/os_sandbox_linux.c" },
    { 'W', "platform/modules/platform/src/os_sandbox_landlock_linux.c" },
    { 'W', "platform/modules/platform/src/os_sandbox_package_linux.c" },
    { 'W', "platform/modules/platform/src/os_sandbox_seccomp_linux.c" },
    { 'W', "platform/modules/platform/src/os_sandbox_terminal_worker.c" },
    { 'W', "contexts/commons/modules/vcs/src/vcs_devloop.c" },
    { 'W', "tools/package_verify.c" },
};

int ccd_coverage_applicable(enum ccd_os os, const char *path)
{
    for (size_t i = 0; i < sizeof k_ccd_skip / sizeof *k_ccd_skip; i++)
        if (k_ccd_skip[i].os == "LDWO"[os] && strcmp(k_ccd_skip[i].path, path) == 0)
            return 0;
    return 1;
}

/* One epochs entry. 0 when it is skipped or considered, -1 on path overflow
 * (never skipped silently), -2 (errno set) when it cannot be stat'ed. */
static int ccd_epoch_consider(const char *base, const char *name, char *best, size_t best_cap, struct stat *bst)
{
    char path[CCD_PATH];
    struct stat st;
    if (name[0] == '.')
        return 0;
    if (snprintf(path, sizeof path, "%s/%s", base, name) >= (int)sizeof path)
        return -1;
    if (stat(path, &st) != 0)
        return -2;
    if (!S_ISDIR(st.st_mode))
        return 0;
    if (!best[0] || st.st_mtime > bst->st_mtime
        || (st.st_mtime == bst->st_mtime && strcmp(name, best) < 0)) {
        size_t len = strlen(name);
        if (len >= best_cap)
            return -1;
        memcpy(best, name, len + 1);
        *bst = st;
    }
    return 0;
}

int ccd_find_epoch(const char *root, char *out, size_t cap)
{
    char base[CCD_PATH], best[256] = "";
    struct stat bst = { 0 };
    DIR *d;
    int rc = 0;
    if (snprintf(base, sizeof base, "%s/build/dev-obj/epochs", root) >= (int)sizeof base)
        return -1;
    if (!(d = opendir(base)))
        return errno == ENOENT ? 0 : -2;      /* only a missing epochs dir means "none" */
    for (;;) {
        errno = 0;                             /* cleared before EVERY readdir, as ccd_walk does */
        struct dirent *e = readdir(d);
        if (!e) {
            if (errno)
                rc = -2;
            break;
        }
        if ((rc = ccd_epoch_consider(base, e->d_name, best, sizeof best, &bst)) != 0)
            break;
    }
    int saved = errno;
    closedir(d);
    errno = saved;
    if (rc != 0)
        return rc;
    return best[0] ? (snprintf(out, cap, "%s/%s", base, best) >= (int)cap ? -1 : 1) : 0;
}

/* The colon that ends the path; a leading Windows drive colon is skipped. */
static const char *ccd_path_colon(const char *line)
{
    const char *c = strchr(line, ':');
    if (c == line + 1 && isalpha((unsigned char)line[0]) && (line[2] == '/' || line[2] == '\\'))
        c = strchr(line + 2, ':');
    return c;
}

static size_t ccd_tokens(char *rest, char *tok[3])
{
    size_t m = 0;
    for (char *p = strtok(rest, " \t"); p; p = strtok(NULL, " \t"))
        if (m == 3)
            return 4;
        else
            tok[m++] = p;
    return m;
}

/* Mach-O: drop the leading underscore and a trailing $VARIANT. */
static void ccd_undecorate(char **name)
{
    char *d;
    if ((*name)[0] == '_')
        (*name)++;
    d = strrchr(*name, '$');
    if (!d || !d[1])
        return;
    for (const char *p = d + 1; *p; p++)
        if (!strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", *p))
            return;
    *d = '\0';
}

static int ccd_parse_line(char *line, int strip, struct ccd_nm *o)
{
    char *colon = (char *)ccd_path_colon(line), *tok[3];
    if (!colon)
        return 0;
    size_t m = ccd_tokens(colon + 1, tok);
    if (m != 2 && m != 3)
        return 0;
    char *name = tok[m - 1];
    if (strip)
        ccd_undecorate(&name);
    struct ccd_nmrow *rows = o->n < o->cap ? o->row : ccd_grow(o->row, &o->cap, o->n + 1, sizeof *rows);
    if (!rows)
        return -1;
    *colon = '\0';
    o->row = rows;
    rows[o->n++] = (struct ccd_nmrow){ line, tok[m - 2], name };
    return 0;
}

struct ccd_nm_text {
    struct ccd_nm_text *next;
    char *data;
};

int ccd_nm_reserve(struct ccd_nm *out, size_t add)
{
    if (add == 0)
        return 0;
    if (add > SIZE_MAX - out->n)
        return -1;
    size_t need = out->n + add;
    if (need <= out->cap)
        return 0;
    struct ccd_nmrow *rows = ccd_grow(out->row, &out->cap, need, sizeof *rows);
    if (!rows)
        return -1;
    out->row = rows;
    return 0;
}

int ccd_nm_own_buf(struct ccd_nm *out, char *buf)
{
    struct ccd_nm_text *link = malloc(sizeof *link); // raw-alloc-ok:lint-runtime
    if (!link)
        return -1;
    *link = (struct ccd_nm_text){ .next = out->text, .data = buf };
    out->text = link;
    return 0;
}

/* Publish ownership before parsing, so even partial rows remain valid. */
static int ccd_nm_parse_owned(char **data, int strip, struct ccd_nm *out)
{
    if (ccd_nm_own_buf(out, *data) != 0)
        return -1;
    struct ccd_nm_text *link = out->text;
    *data = NULL;
    char *save = NULL;
    int rc = 0;
    for (char *l = strtok_r(link->data, "\n", &save); l && rc == 0; l = strtok_r(NULL, "\n", &save))
        rc = ccd_parse_line(l, strip, out);
    return rc;
}

int ccd_parse_nm(const char *text, int strip, struct ccd_nm *out)
{
    char *copy = strdup(text);
    int rc = copy ? ccd_nm_parse_owned(&copy, strip, out) : -1;
    free(copy);
    return rc;
}

int ccd_nm_failed(const struct ccd_nm *nm)
{
    return nm->rc != 0 || nm->errlen != 0;
}

void ccd_nm_free(struct ccd_nm *nm)
{
    while (nm->text) {
        struct ccd_nm_text *text = nm->text;
        nm->text = text->next;
        free(text->data);
        free(text);
    }
    free(nm->row);
    free(nm->err);
    *nm = (struct ccd_nm){ 0 };
}

static char *ccd_slurp(const char *path)
{
    FILE *f = fopen(path, "r");
    long n = f && fseek(f, 0, SEEK_END) == 0 ? ftell(f) : -1;
    char *p = n >= 0 && fseek(f, 0, SEEK_SET) == 0 ? malloc((size_t)n + 1) : NULL; // raw-alloc-ok:lint-runtime
    if (p && fread(p, 1, (size_t)n, f) == (size_t)n)
        p[n] = '\0';
    else {
        free(p);
        p = NULL;
    }
    if (f) {
        int failed = ferror(f);
        if (fclose(f) != 0) failed = 1;
        if (failed) { free(p); p = NULL; }
    }
    return p;
}

static int ccd_collect_err(const char *path, struct ccd_nm *o)
{
    char *t = ccd_slurp(path), *p = NULL;
    size_t n = t ? strlen(t) : 0;
    if (n && (p = realloc(o->err, o->errlen + n + 1))) { // raw-alloc-ok:lint-runtime
        memcpy(p + o->errlen, t, n + 1);
        o->err = p;
        o->errlen += n;
    }
    free(t);
    return !t || (n && !p) ? -1 : 0;
}

/* nm stderr goes to the file named by $0 of a one-line sh: lcp_run offers no
 * mode that captures stdout and stderr apart. */
static int ccd_errfile(char *path, size_t cap)
{
    const char *tmp = getenv("TMPDIR");
    int fd;
    snprintf(path, cap, "%s/cap-closure-nm.XXXXXX", tmp && tmp[0] == '/' ? tmp : P_tmpdir);
    if ((fd = mkstemp(path)) < 0)
        return -1;
    return close(fd);
}

static void ccd_nm_argv(char **argv, char *errpath, char *const *objs, size_t n, int defined_only)
{
    char *const head[] = { (char *)"sh", (char *)"-c", (char *)"exec nm \"$@\" 2>\"$0\"", errpath,
                           (char *)"--print-file-name", (char *)"-U" };
    size_t k = defined_only ? 6 : 5;
    memcpy(argv, head, k * sizeof *argv);
    memcpy(argv + k, objs, n * sizeof *argv);
    argv[k + n] = NULL;
}

static int ccd_exit(int rc, int code, int lost)
{
    return rc < 0 ? 127 : rc > 0 ? 0 : code ? code : lost ? 1 : 0;
}

static int ccd_nm_take(struct lcp_buf *out, const char *errpath, int strip, struct ccd_nm *o)
{
    if (out->data && ccd_nm_parse_owned(&out->data, strip, o) != 0)
        return -1;
    return ccd_collect_err(errpath, o);
}

static int ccd_nm_batch(char *const *objs, size_t n, int defined_only, int strip, struct ccd_nm *o)
{
    char errpath[CCD_PATH], *argv[CCD_NM_BATCH + 8];
    struct lcp_spec s = { .argv = argv, .mode = LCP_OUT, .grace_ms = CCD_GRACE_MS };
    struct lcp_buf out = { 0 };
    int code = 0, rc, bad;
    if (ccd_errfile(errpath, sizeof errpath) != 0)
        return -1;
    ccd_nm_argv(argv, errpath, objs, n, defined_only);
    rc = lcp_run(&s, &out, &code);
    if (!o->rc)
        o->rc = ccd_exit(rc, code, out.lost);
    bad = rc == 0 && ccd_nm_take(&out, errpath, strip, o);
    lcp_buf_free(&out);
    unlink(errpath);
    return bad ? -1 : rc > 0;
}

static size_t ccd_nm_count(char *const *objs, size_t n, size_t batch)
{
    size_t bytes = 0, cnt = 0;
    while (cnt < n && cnt < batch && bytes < CCD_NM_BYTES)
        bytes += strlen(objs[cnt++]) + 1;
    return cnt;
}

#if defined(__linux__)
enum { CCD_NM_WORKERS = 8, CCD_NM_POLL_MS = 10 };

struct ccd_nm_job {
    char errpath[CCD_PATH];
    struct lcp_buf out;
    size_t cap;
    pid_t pid;
    int code;
    bool started;
};

static void ccd_nm_child(char *const *argv, const int fds[2])
{
    close(fds[0]);
    setpgid(0, 0);
    lsc_reset_in_child();
    if (dup2(fds[1], STDOUT_FILENO) < 0)
        _exit(127);
    if (fds[1] != STDOUT_FILENO)
        close(fds[1]);
    int null = open("/dev/null", O_WRONLY);
    if (null < 0 || dup2(null, STDERR_FILENO) < 0)
        _exit(127);
    if (null != STDERR_FILENO)
        close(null);
    execvp(argv[0], argv);
    _exit(127);
}

static int ccd_nm_start(struct ccd_nm_job *job, struct pollfd *pfd, char *const *objs,
                        size_t n, int defined_only)
{
    char *argv[CCD_NM_BATCH + 8];
    int fds[2];
    if (ccd_errfile(job->errpath, sizeof job->errpath) != 0) {
        job->errpath[0] = '\0';
        return -1;
    }
    job->code = 127;
    if (pipe(fds) != 0)
        return 0;
    ccd_nm_argv(argv, job->errpath, objs, n, defined_only);
    if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) == 0 && fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0) {
        job->pid = fork();
        if (job->pid == 0)
            ccd_nm_child(argv, fds);
    }
    close(fds[1]);
    if (job->pid <= 0) {
        close(fds[0]);
        return 0;
    }
    job->started = true;
    setpgid(job->pid, job->pid);
    *pfd = (struct pollfd){ .fd = fds[0], .events = POLLIN };
    return 0;
}

static int ccd_nm_read(struct ccd_nm_job *job, struct pollfd *pfd)
{
    char buf[8192];
    ssize_t rd = read(pfd->fd, buf, sizeof buf);
    if (rd < 0)
        return errno == EINTR ? 1 : errno == EAGAIN ? 0 : -1;
    if (rd == 0) {
        close(pfd->fd);
        pfd->fd = -1;
        return 0;
    }
    struct lcp_buf *out = &job->out;
    if (out->lost == LCP_LOST_NOMEM)
        return 1;
    if ((size_t)rd > LCP_CAP - out->len) {
        rd = (ssize_t)(LCP_CAP - out->len);
        out->lost = LCP_LOST_TRUNCATED;
    }
    size_t len = out->len + (size_t)rd;
    if (len + 1 > job->cap) {
        char *data = ccd_grow(out->data, &job->cap, len + 1, 1);
        if (!data) {
            out->lost = LCP_LOST_NOMEM;
            return 1;
        }
        out->data = data;
    }
    memcpy(out->data + out->len, buf, (size_t)rd);
    out->data[len] = '\0';
    out->len = len;
    return 1;
}

static int ccd_nm_reap(struct ccd_nm_job *job)
{
    int st;
    if (job->pid <= 0)
        return 0;
    pid_t rc = waitpid(job->pid, &st, WNOHANG);
    if (rc <= 0)
        return rc == 0 || errno == EINTR ? 1 : -1;
    job->pid = 0;
    job->code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    return 0;
}

static int ccd_nm_drain(struct ccd_nm_job *job, struct pollfd *pfd)
{
    int rc = 0;
    while (pfd->fd >= 0 && (rc = ccd_nm_read(job, pfd)) > 0)
        ;
    if (pfd->fd >= 0) {
        close(pfd->fd);
        pfd->fd = -1;
    }
    return rc;
}

static int ccd_nm_wait(struct ccd_nm_job *jobs, struct pollfd *fds, size_t n)
{
    bool pending;
    do {
        lsc_unblock();
        int rc = lsc_pending() ? 0 : poll(fds, n, CCD_NM_POLL_MS);
        int pollerr = errno;
        lsc_block();
        if (lsc_pending())
            return 1;
        if (rc < 0 && pollerr != EINTR)
            return -1;
        pending = false;
        for (size_t i = 0; i < n; i++) {
            if (rc > 0 && fds[i].revents && ccd_nm_read(&jobs[i], &fds[i]) < 0)
                return -1;
            int running = ccd_nm_reap(&jobs[i]);
            if (running < 0)
                return -1;
            if (running == 0 && ccd_nm_drain(&jobs[i], &fds[i]) < 0)
                return -1;
            pending |= running > 0;
        }
    } while (pending);
    return 0;
}

static void ccd_nm_clean(struct ccd_nm_job *jobs, struct pollfd *fds, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (fds[i].fd >= 0)
            close(fds[i].fd);
        if (jobs[i].pid > 0)
            kill(-jobs[i].pid, SIGKILL);
    }
    for (size_t i = 0; i < n; i++) {
        if (jobs[i].pid > 0)
            while (waitpid(jobs[i].pid, NULL, 0) < 0 && errno == EINTR)
                ;
        if (jobs[i].errpath[0])
            unlink(jobs[i].errpath);
        lcp_buf_free(&jobs[i].out);
    }
}

/* As with the serial runner, give a forwarded termination signal one grace
 * period, then kill the groups so a surviving descendant cannot outlive it. */
static void ccd_nm_interrupt(struct ccd_nm_job *jobs, size_t n, int sig)
{
    pid_t groups[CCD_NM_WORKERS] = {0};
    for (size_t i = 0; i < n; i++) {
        if (jobs[i].pid <= 0)
            continue;
        groups[i] = jobs[i].pid;
        kill(-groups[i], sig);
    }
    for (int elapsed = 0; elapsed < CCD_GRACE_MS; elapsed += CCD_NM_POLL_MS) {
        bool running = false;
        for (size_t i = 0; i < n; i++)
            running |= ccd_nm_reap(&jobs[i]) > 0;
        if (!running)
            break;
        poll(NULL, 0, CCD_NM_POLL_MS);
    }
    for (size_t i = 0; i < n; i++)
        if (groups[i] > 0)
            kill(-groups[i], SIGKILL);
}

/* Drain all the pipes together, then aggregate in argument order. No output
 * from a later job can change the first failing status or the row order. */
static int ccd_nm_wave(char *const *objs, size_t n, int defined_only, size_t batch, int strip,
                       struct ccd_nm *out, size_t *taken)
{
    struct ccd_nm_job jobs[CCD_NM_WORKERS] = {0};
    struct pollfd fds[CCD_NM_WORKERS];
    size_t used = 0;
    int rc = 0;
    *taken = 0;
    while (*taken < n && used < CCD_NM_WORKERS && rc == 0) {
        size_t count = ccd_nm_count(objs + *taken, n - *taken, batch);
        fds[used].fd = -1;
        rc = ccd_nm_start(&jobs[used], &fds[used], objs + *taken, count, defined_only);
        used++;
        *taken += count;
    }
    if (rc == 0)
        rc = ccd_nm_wait(jobs, fds, used);
    if (rc == 1)
        ccd_nm_interrupt(jobs, used, lsc_pending());
    for (size_t i = 0; rc == 0 && i < used; i++) {
        if (!out->rc)
            out->rc = ccd_exit(0, jobs[i].code, jobs[i].out.lost);
        if (jobs[i].started)
            rc = ccd_nm_take(&jobs[i].out, jobs[i].errpath, strip, out);
    }
    ccd_nm_clean(jobs, fds, used);
    return rc;
}
#endif

int ccd_run_nm_tool(char *const *objs, size_t n, int defined_only, size_t batch, int strip, struct ccd_nm *out)
{
    if (batch == 0 || batch > CCD_NM_BATCH)
        batch = CCD_NM_BATCH;
    for (size_t at = 0, cnt; at < n; at += cnt) {
        cnt = ccd_nm_count(objs + at, n - at, batch);
        int rc;
#if defined(__linux__)
        if (cnt < n - at)
            rc = ccd_nm_wave(objs + at, n - at, defined_only, batch, strip, out, &cnt);
        else
#endif
            rc = ccd_nm_batch(objs + at, cnt, defined_only, strip, out);
        if (rc != 0)
            return rc;
    }
    return 0;
}

int ccd_run_nm(char *const *objs, size_t n, int defined_only, size_t batch, int strip, struct ccd_nm *out)
{
    if (strip)
        return ccd_run_nm_tool(objs, n, defined_only, batch, strip, out);
    for (size_t i = 0; i < n;) {
        if (lsc_pending())
            return 1;
        int erc = ccd_elf64_scan_file(objs[i], defined_only, out);
        if (erc < 0)
            return -1;
        if (erc == 0) {
            i++;
            continue;
        }
        size_t j = i + 1;
        while (j < n && !ccd_elf64_looks_elf(objs[j]))
            j++;
        int rc = ccd_run_nm_tool(objs + i, j - i, defined_only, batch, strip, out);
        if (rc != 0)
            return rc;
        i = j;
    }
    return 0;
}

typedef int (*ccd_rec_fn)(void *ctx, const char *key, const char *cls);
typedef int (*ccd_when_fn)(void *ctx, const char *features, const char *path, const char *cls);

/* One joined record: the first quoted argument and the class text after the
 * first comma, with trailing space and one trailing comma removed. buf is
 * edited in place. */
/* End of the class text: trailing space, one comma and the space before it removed. */
static char *ccd_class_end(const char *c, char *end)
{
    while (end > c && isspace((unsigned char)end[-1]))
        end--;
    if (end > c && end[-1] == ',')
        end--;
    while (end > c && isspace((unsigned char)end[-1]))
        end--;
    return end;
}

static bool ccd_class_compact(char *s)
{
    char *p = s, *out = s;
    for (;;) {
        while (isspace((unsigned char)*p)) p++;
        if (strncmp(p, "CAP_", 4) != 0) return false;
        for (int i = 0; i < 4; i++) *out++ = *p++;
        char *start = p;
        while (isupper((unsigned char)*p) || isdigit((unsigned char)*p) || *p == '_') *out++ = *p++;
        if (p == start) return false;
        while (isspace((unsigned char)*p)) p++;
        if (!*p) { *out = '\0'; return true; }
        if (*p++ != '|') return false;
        *out++ = '|';
    }
}

static bool ccd_record_match(const regex_t *re, const char *buf, regmatch_t *match, bool modules)
{
    return regexec(re, buf, 1, match, 0) == 0 && (!modules || match->rm_so == 0);
}

static int ccd_record(const regex_t *re, char *buf, ccd_rec_fn fn, void *ctx, bool modules)
{
    regmatch_t m;
    if (!ccd_record_match(re, buf, &m, modules))
        return modules ? -1 : 0;
    char *s = buf + m.rm_so, *end = buf + m.rm_eo, *q = strchr(s, '"'), *e = q + 1;
    while (*e != '"')
        e += *e == '\\' ? 2 : 1;
    char *c = strchr(e + 1, ',');
    if (!c || c >= end || e == q + 1)
        return modules ? -1 : 0;
    for (c++; c < end && isspace((unsigned char)*c); c++)
        ;
    end = ccd_class_end(c, end);
    if (end == c)
        return modules ? -1 : 0;
    *e = '\0';
    *end = '\0';
    if (modules && !ccd_class_compact(c)) return -1;
    return fn(ctx, q + 1, c);
}

/* The closing quote of the quoted string that opens at q, escapes skipped. */
static char *ccd_quote_end(char *q)
{
    char *e = q + 1;
    while (*e && *e != '"')
        e += *e == '\\' && e[1] ? 2 : 1;
    return e;
}

/* The (features, path, class-start) fields of one joined WHEN record inside
 * [buf, end): two quoted strings and the comma that follows the second. The
 * two string terminators are written into buf; a shape the regex did not
 * guarantee refuses with NULL. */
static char *ccd_when_fields(char *buf, char *end, char **path, char **cls)
{
    char *q = strchr(buf, '"'), *e, *q2, *e2, *c;
    if (!q)
        return NULL;
    e = ccd_quote_end(q);
    q2 = *e == '"' ? strchr(e + 1, '"') : NULL;
    e2 = q2 ? ccd_quote_end(q2) : NULL;
    c = e2 && *e2 == '"' ? strchr(e2 + 1, ',') : NULL;
    if (!q2 || !c || c >= end || e == q + 1 || e2 == q2 + 1)
        return NULL;
    for (c++; c < end && isspace((unsigned char)*c); c++)
        ;
    if (c == end)
        return NULL;
    *e = '\0';
    *e2 = '\0';
    *path = q2 + 1;
    *cls = c;
    return q + 1;
}

/* One joined feature-conditional record: the first quoted argument is the
 * macro list, the second the path, and the class text follows the comma after
 * it. buf is edited in place; a shape the regex did not guarantee refuses. */
static int ccd_when_record(const regex_t *re, char *buf, ccd_when_fn fn, void *ctx)
{
    regmatch_t m;
    char *features, *path, *cls, *end;
    if (regexec(re, buf, 1, &m, 0) != 0 || m.rm_so != 0)
        return -1;
    end = buf + m.rm_eo;
    features = ccd_when_fields(buf, end, &path, &cls);
    if (!features)
        return -1;
    end = ccd_class_end(cls, end);
    if (end == cls)
        return -1;
    *end = '\0';
    if (!ccd_class_compact(cls)) return -1;
    return fn(ctx, features, path, cls);
}

static const char *ccd_skip_quote(const char *p)
{
    char quote = *p++;
    while (*p && *p != quote) { if (*p == '\\' && p[1]) p++; p++; }
    return p;
}

/* Only a leading code token is a row; comments and macro templates are not. */
static bool ccd_module_start(const char *line, const char *marker, bool *block,
                             const char **start_at)
{
    bool leading = true, found = false;
    for (const char *p = line; *p; p++) {
        if (*block) {
            if (p[0] == '*' && p[1] == '/') { *block = false; p++; }
            continue;
        }
        if (p[0] == '/' && p[1] == '*') { *block = true; p++; continue; }
        if (p[0] == '/' && p[1] == '/') break;
        if (leading && isspace((unsigned char)*p)) continue;
        if (leading) { *start_at = p; found = strncmp(p, marker, strlen(marker)) == 0; }
        leading = false;
        if (*p == '"' || *p == '\'') {
            p = ccd_skip_quote(p);
            if (!*p) break;
        }
    }
    return found;
}

static bool ccd_scan_start(const char *line, const char *marker, bool modules,
                           bool *block, const char **start_at)
{
    if (!line) return false;
    return modules ? ccd_module_start(line, marker, block, start_at) : strstr(line, marker) != NULL;
}

/* Each marker line plus the lines up to the next marker is one record, so a
 * call wrapped across lines still parses. mode 0 scans symbol rows, 1 module
 * rows, 2 feature-conditional module rows. */
static int ccd_scan(char *text, const char *marker, const regex_t *re, ccd_rec_fn fn, ccd_when_fn wfn,
                    void *ctx, int mode)
{
    char *buf = NULL, *save = NULL;
    size_t len = 0, cap = 0;
    int rc = 0;
    bool block = false;
    for (char *l = strtok_r(text, "\n", &save);; l = strtok_r(NULL, "\n", &save)) {
        const char *start_at = NULL;
        int start = ccd_scan_start(l, marker, mode != 0, &block, &start_at);
        if ((start || !l) && len) {
            rc = mode == 2 ? ccd_when_record(re, buf, wfn, ctx) : ccd_record(re, buf, fn, ctx, mode == 1);
            len = 0;
        }
        if (!l || rc != 0)
            break;
        if (!start && !len)
            continue;
        if (start && mode != 0) l = (char *)start_at;
        size_t ln = strlen(l);
        char *nb = len + ln + 2 > cap ? ccd_grow(buf, &cap, len + ln + 2, 1) : buf;
        if (!nb) {
            rc = -1;
            break;
        }
        buf = nb;
        buf[len] = ' ';
        memcpy(buf + (len ? len + 1 : 0), l, ln + 1);
        len += ln + (len != 0);
    }
    free(buf);
    return rc;
}

static const char k_ccd_sym_re[] = "ZCL_CAPABILITY_SYMBOL\\([[:space:]]*\"([^\"\\\\]|\\\\.)*\""
                                   "[[:space:]]*,[[:space:]]*CAP_[A-Z_]+";
static const char k_ccd_mod_re[] = "ZCL_MODULE_CAPABILITY\\([[:space:]]*\"([^\"\\\\]|\\\\.)*\""
                                   "[[:space:]]*,[[:space:]]*[A-Za-z0-9_|[:space:]]+[[:space:]]*,";
static const char k_ccd_when_re[] = "ZCL_MODULE_CAPABILITY_WHEN\\([[:space:]]*\"([^\"\\\\]|\\\\.)*\""
                                    "[[:space:]]*,[[:space:]]*\"([^\"\\\\]|\\\\.)*\""
                                    "[[:space:]]*,[[:space:]]*[A-Za-z0-9_|[:space:]]+[[:space:]]*,";

/* 0 after fn saw every record, 1 when the file cannot be read, else fn's or -1. */
static int ccd_def_each(const char *file, int mode, ccd_rec_fn fn, ccd_when_fn wfn, void *ctx)
{
    static const char *const marker[] = { "ZCL_CAPABILITY_SYMBOL(", "ZCL_MODULE_CAPABILITY(",
                                          "ZCL_MODULE_CAPABILITY_WHEN(" };
    static const char *const pattern[] = { k_ccd_sym_re, k_ccd_mod_re, k_ccd_when_re };
    regex_t re;
    char *text = ccd_slurp(file);
    if (!text)
        return 1;
    int rc = regcomp(&re, pattern[mode], REG_EXTENDED) ? -1 : 0;
    if (rc == 0) {
        rc = ccd_scan(text, marker[mode], &re, fn, wfn, ctx, mode);
        regfree(&re);
    }
    free(text);
    return rc;
}

int ccd_module_each(const char *file, int (*fn)(void *, const char *, const char *), void *ctx)
{
    struct stat st;
    if (stat(file, &st) != 0) return errno == ENOENT ? 1 : -1;
    if (!S_ISREG(st.st_mode)) return -1;
    int rc = ccd_def_each(file, 1, fn, NULL, ctx);
    return rc == 1 ? -1 : rc;
}

/* Shared feature-conditional reader, ccd_module_each's counterpart: the same
 * 0/1/-1 contract over ZCL_MODULE_CAPABILITY_WHEN records, so every consumer
 * of module rows can union the arms a particular build never selects. */
int ccd_when_each(const char *file, int (*fn)(void *, const char *, const char *, const char *), void *ctx)
{
    struct stat st;
    if (stat(file, &st) != 0) return errno == ENOENT ? 1 : -1;
    if (!S_ISREG(st.st_mode)) return -1;
    int rc = ccd_def_each(file, 2, NULL, fn, ctx);
    return rc == 1 ? -1 : rc;
}

struct ccd_symctx { struct ccd_map *map; size_t count; int aliases; };

static int ccd_sym_row(void *ctx, const char *sym, const char *cls)
{
    static const char *const pre[] = { "__imp_", "__imp__", "__mingw_" };
    struct ccd_symctx *c = ctx;
    char key[CCD_PATH];
    if (!c->aliases) {
        c->count++;
        return ccd_map_put(c->map, sym, cls);
    }
    for (size_t j = 0; j < 3; j++)
        if (snprintf(key, sizeof key, "%s%s", pre[j], sym) >= (int)sizeof key
            || ccd_map_put(c->map, key, cls) != 0)
            return -1;
    return 0;
}

int ccd_symbols_load(const char *file, int windows, struct ccd_map *sym, size_t *count)
{
    struct ccd_symctx c = { sym, 0, 0 };
    int rc = ccd_def_each(file, 0, ccd_sym_row, NULL, &c);
    *count = c.count;
    c.aliases = 1;
    return rc == 0 && windows ? ccd_def_each(file, 0, ccd_sym_row, NULL, &c) : rc;
}

/* Next "|"-separated token of p: its length, with *next past the separator. */
static size_t ccd_tok(const char *p, const char **next)
{
    const char *bar = strchr(p, '|');
    size_t n = bar ? (size_t)(bar - p) : strlen(p);
    *next = p + n + (bar != NULL);
    return n;
}

int ccd_grants(const char *raw, const char *want)
{
    const char *next;
    for (const char *p = raw; *p; p = next) {
        size_t n = ccd_tok(p, &next);
        if (n == strlen(want) && memcmp(p, want, n) == 0)
            return 1;
    }
    return 0;
}

char *ccd_union_caps(const char *out, const char *add)
{
    size_t ol = strlen(out);
    char *r = malloc(ol + strlen(add) + 2); // raw-alloc-ok:lint-runtime
    const char *next;
    if (r)
        memcpy(r, out, ol + 1);
    for (const char *p = add; r && *p; p = next) {
        size_t n = ccd_tok(p, &next);
        char *tok = strndup(p, n);
        if (!tok) {
            free(r);
            return NULL;
        }
        if (n && strcmp(tok, "CAP_NONE") != 0 && !ccd_grants(r, tok)) {
            snprintf(r + ol, n + 2, "%s%s", ol ? "|" : "", tok);
            ol += n + (ol != 0);
        }
        free(tok);
    }
    return r;
}

struct ccd_modctx { struct ccd_mods *m; int merge; size_t n; char path[CCD_PATH]; char *cls; };

/* Sets the exact class of path and merges it into the union (merge) or
 * replaces the union with it. */
static int ccd_mod_set(struct ccd_mods *m, const char *path, const char *cls, int merge)
{
    const char *old = merge ? ccd_map_get(&m->uni, path) : NULL;
    char *u = ccd_union_caps(old ? old : "", cls);
    int rc = !u || ccd_map_put(&m->raw, path, cls) || ccd_map_put(&m->uni, path, u) ? -1 : 0;
    free(u);
    return rc;
}

/* Joins cls into the union of path only, leaving the exact row untouched: a
 * feature arm that never applies still tells the privilege scan its reach. */
static int ccd_uni_add(struct ccd_mods *m, const char *path, const char *cls)
{
    const char *old = ccd_map_get(&m->uni, path);
    char *u = ccd_union_caps(old ? old : "", cls);
    int rc = !u || ccd_map_put(&m->uni, path, u) ? -1 : 0;
    free(u);
    return rc;
}

static int ccd_mod_row(void *ctx, const char *path, const char *cls)
{
    struct ccd_modctx *c = ctx;
    c->n++;
    if (!c->merge && c->n == 1) {
        snprintf(c->path, sizeof c->path, "%s", path);
        /* Preserve every valid class token, including grants after byte255. */
        c->cls = strndup(cls, strlen(cls));
        if (!c->cls)
            return -1;
    }
    return c->merge ? ccd_mod_set(c->m, path, cls, 1) : 0;
}

static int ccd_is_file(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int ccd_sidecar_fail(struct ccd_mods *m, const char *sidecar, const char *why)
{
    snprintf(m->error, sizeof m->error,
             "check_capability_closure: FATAL \xe2\x80\x94 invalid source-owned capability sidecar: %s%s",
             sidecar, why);
    return 1;
}

/* A sidecar names exactly its sibling .c file, once, and no central row. */
static int ccd_sidecar(struct ccd_mods *m, const char *root, const char *sc)
{
    static const char k_suffix[] = ".capabilities.def";
    struct ccd_modctx one = { .m = m };
    enum lint_path_kind kind;
    size_t rl = strlen(root) + 1, el = strlen(sc) - rl - (sizeof k_suffix - 1);
    int rc;
    if (lint_path_classify(sc, &kind) != 0 || kind != LINT_PATH_REGULAR)
        return ccd_sidecar_fail(m, sc, "");
    rc = ccd_def_each(sc, 1, ccd_mod_row, NULL, &one);
    if (rc == 0) {
        if (one.n != 1 || strlen(one.path) != el || memcmp(one.path, sc + rl, el) != 0)
            rc = ccd_sidecar_fail(m, sc, "");
        else if (ccd_map_get(&m->raw, one.path))
            rc = ccd_sidecar_fail(m, sc, " (duplicate central row)");
        else
            rc = ccd_mod_set(m, one.path, one.cls, 0);
    }
    free(one.cls);
    return rc;
}

struct ccd_list { char **s; size_t n, cap; };

static int ccd_list_add(struct ccd_list *l, const char *path)
{
    if (l->n == SIZE_MAX)
        return -1;
    char **s = ccd_grow(l->s, &l->cap, l->n + 1, sizeof *s);
    if (!s)
        return -1;
    l->s = s;
    s[l->n] = strndup(path, strlen(path));
    if (!s[l->n])
        return -1;
    l->n++;
    return 0;
}

static int ccd_is_sidecar_name(const char *name)
{
    static const char k_name[] = ".c.capabilities.def";
    size_t nl = strlen(name);
    return nl >= sizeof k_name - 1 && strcmp(name + nl - (sizeof k_name - 1), k_name) == 0;
}

#ifdef ZCL_TESTING
struct ccd_scan_test ccd_scan_test;

/* Inject only at the named owned fixture directory or leaf. */
static int ccd_scan_fault(enum ccd_scan_fault fault, const char *path)
{
    return ccd_scan_test.fault == fault && ccd_scan_test.path &&
        strcmp(ccd_scan_test.path, path) == 0;
}

static DIR *ccd_scan_open(const char *path)
{
    if (ccd_scan_fault(CCD_SCAN_OPEN, path)) { errno = EACCES; return NULL; }
    DIR *d = opendir(path);
    ccd_scan_test.opened += d != NULL;
    return d;
}

static struct dirent *ccd_scan_read(DIR *d, const char *path)
{
    struct dirent *entry = readdir(d);
    if (!entry && !errno && ccd_scan_fault(CCD_SCAN_READ, path)) errno = EIO;
    if (entry && ccd_scan_fault(CCD_SCAN_DIRTY, path)) errno = ENOENT;
    return entry;
}

static int ccd_scan_close(DIR *d, const char *path)
{
    int result = closedir(d);
    ccd_scan_test.closed++;
    if (result == 0 && ccd_scan_fault(CCD_SCAN_CLOSE, path)) { errno = EIO; return -1; }
    return result;
}

static int ccd_scan_stat(const char *path, struct stat *st)
{
    if (ccd_scan_fault(CCD_SCAN_STAT, path)) { errno = EIO; return -1; }
    return stat(path, st);
}

static int ccd_scan_lstat(const char *path, enum lint_path_kind *kind)
{
    if (ccd_scan_fault(CCD_SCAN_LSTAT, path)) { errno = EIO; return -1; }
    return lint_path_classify(path, kind);
}
#else
#define ccd_scan_open opendir
#define ccd_scan_read(d, path) readdir(d)
#define ccd_scan_close(d, path) closedir(d)
#define ccd_scan_stat stat
#define ccd_scan_lstat lint_path_classify
#endif

static int ccd_walk(const char *dir, struct ccd_list *l);

/* Every non-dot entry must have a complete path and a readable file type. */
static int ccd_walk_entry(const char *dir, const char *name, struct ccd_list *l)
{
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    char path[CCD_PATH];
    enum lint_path_kind kind;
    int n = snprintf(path, sizeof path, "%s/%s", dir, name);
    if (n < 0 || n >= (int)sizeof path || ccd_scan_lstat(path, &kind) != 0) return 1;
    int rc = ccd_is_sidecar_name(name) ? ccd_list_add(l, path) : 0;
    if (rc == 0 && kind == LINT_PATH_DIRECTORY) rc = ccd_walk(path, l);
    return rc;
}

/* Errors never stand for EOF or an empty optional root. Close every opened
 * directory even after recursion, allocation or enumeration refuses. */
static int ccd_walk(const char *dir, struct ccd_list *l)
{
    DIR *d = ccd_scan_open(dir);
    if (!d) return 1;
    int rc = 0;
    while (rc == 0) {
        errno = 0;
        struct dirent *entry = ccd_scan_read(d, dir);
        if (!entry) { rc = errno ? 1 : 0; break; }
        rc = ccd_walk_entry(dir, entry->d_name, l);
    }
    if (ccd_scan_close(d, dir) != 0 && rc == 0) rc = 1;
    return rc;
}

static int ccd_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int ccd_sidecars(struct ccd_mods *m, const char *root)
{
    static const char *const dirs[] = { "core", "engine", "contexts", "cognition", "platform", "tools" };
    struct ccd_list l = { 0 };
    struct stat st;
    char dir[CCD_PATH];
    int rc = 0;
    for (size_t i = 0; rc == 0 && i < 6; i++) {
        int n = snprintf(dir, sizeof dir, "%s/%s", root, dirs[i]);
        if (n < 0 || n >= (int)sizeof dir) { rc = 1; break; }
        if (ccd_scan_stat(dir, &st) != 0) {
            if (errno == ENOENT) continue; /* an optional source root is absent */
            rc = 1;
            break;
        }
        /* Preserve the shell's intentional -d filter for non-directories. */
        if (S_ISDIR(st.st_mode)) rc = ccd_walk(dir, &l);
    }
    if (rc == 0 && l.n > 1) qsort(l.s, l.n, sizeof *l.s, ccd_cmp);
    for (size_t i = 0; i < l.n; i++) {
        rc = rc == 0 ? ccd_sidecar(m, root, l.s[i]) : rc;
        free(l.s[i]);
    }
    free(l.s);
    return rc;
}

/* A feature list is one or more comma-separated identifiers, never empty, and
 * no identifier twice: a duplicate would inflate the row's specificity. */
static int ccd_features_ok(const char *features)
{
    if (!*features)
        return 0;
    for (const char *p = features; *p;) {
        size_t n = strcspn(p, ",");
        if (n == 0 || n >= 256 || !ccg_ident((unsigned char)p[0], 1))
            return 0;
        for (size_t i = 1; i < n; i++)
            if (!ccg_ident((unsigned char)p[i], 0))
                return 0;
        if (p[n] == ',' && p[n + 1] == '\0')
            return 0; /* a trailing comma leaves an empty final identifier */
        for (const char *r = p + n + (p[n] == ','); *r;) {
            size_t m = strcspn(r, ",");
            if (m == n && memcmp(r, p, n) == 0)
                return 0;
            r += m + (r[m] == ',');
        }
        p += n + (p[n] == ',');
    }
    return 1;
}

struct ccd_whenctx { struct ccd_mods *m; };

/* Every feature-conditional row is retained for selection and joins the
 * conservative union now; the exact row is chosen later against real macros. */
static int ccd_when_row(void *ctx, const char *features, const char *path, const char *cls)
{
    struct ccd_whenctx *c = ctx;
    if (!ccd_features_ok(features))
        return -1;
    struct ccd_whenrow *w = c->m->when_n < c->m->when_cap ? c->m->when
        : ccd_grow(c->m->when, &c->m->when_cap, c->m->when_n + 1, sizeof *w);
    if (w)
        c->m->when = w;
    char *p = w ? strndup(path, strlen(path)) : NULL;
    char *f = p ? strndup(features, strlen(features)) : NULL;
    char *l = f ? strndup(cls, strlen(cls)) : NULL;
    if (!p || !f || !l) {
        free(p);
        free(f);
        free(l);
        return -1;
    }
    w[c->m->when_n++] = (struct ccd_whenrow){ p, f, l };
    return ccd_uni_add(c->m, path, cls);
}

/* Macros a feature list names, so "A,B,C" is more specific than "A". */
static size_t ccd_feature_count(const char *features)
{
    size_t n = 1;
    for (const char *p = features; *p; p++)
        n += *p == ',';
    return n;
}

/* Applies when every named macro is defined non-empty in the graded build. */
static int ccd_when_applies(const struct ccg_macros *mac, const char *features)
{
    char name[256];
    for (const char *p = features; *p;) {
        size_t n = strcspn(p, ",");
        const char *v;
        if (n >= sizeof name)
            return 0;
        snprintf(name, sizeof name, "%.*s", (int)n, p);
        v = ccd_map_get(&mac->def, name);
        if (!v || !v[0])
            return 0;
        p += n + (p[n] == ',');
    }
    return 1;
}

static int ccd_when_ambiguous(struct ccd_mods *m, const char *path)
{
    snprintf(m->error, sizeof m->error,
             "check_capability_closure: FATAL \xe2\x80\x94 ambiguous feature rows: %s has two\n"
             "  applicable ZCL_MODULE_CAPABILITY_WHEN rows of equal specificity; make\n"
             "  one strictly more specific or drop an arm",
             path);
    return 1;
}

int ccd_when_select(struct ccd_mods *m, const struct ccg_macros *mac)
{
    struct ccd_map seen = { 0 };
    int rc = 0;
    m->when_selected = 0;
    for (size_t i = 0; rc == 0 && i < m->when_n; i++) {
        char idx[32];
        size_t best = 0, chosen = 0;
        int have_best = 0, at_rank = 0;
        if (ccd_map_get(&seen, m->when[i].path))
            continue;
        snprintf(idx, sizeof idx, "%zu", i);
        if ((rc = ccd_map_put(&seen, m->when[i].path, idx)) != 0)
            break;
        /* The top applicable specificity rank first, whatever the row order;
         * only a tie AT that rank is ambiguous. */
        for (size_t j = 0; j < m->when_n; j++) {
            size_t rank;
            if (strcmp(m->when[j].path, m->when[i].path) != 0 || !ccd_when_applies(mac, m->when[j].features))
                continue;
            rank = ccd_feature_count(m->when[j].features);
            if (!have_best || rank > best) {
                best = rank;
                have_best = 1;
                at_rank = 1;
                chosen = j;
            } else if (rank == best) {
                at_rank++;
            }
        }
        if (have_best && at_rank > 1)
            rc = ccd_when_ambiguous(m, m->when[i].path);
        else if (have_best) {
            rc = ccd_mod_set(m, m->when[chosen].path, m->when[chosen].cls, 1);
            m->when_selected++;
        }
    }
    ccd_map_free(&seen);
    return rc;
}

int ccd_modules_load(const char *file, const char *platform_file, const char *root, struct ccd_mods *m)
{
    struct ccd_modctx c = { .m = m, .merge = 1 };
    int rc;
    memset(m, 0, sizeof *m);
    if (!ccd_is_file(file))
        return 1;
    if ((rc = ccd_def_each(file, 1, ccd_mod_row, NULL, &c)) != 0 || (rc = ccd_sidecars(m, root)) != 0)
        return rc;
    c.n = 0;
    if (platform_file && ccd_is_file(platform_file)) {
        if ((rc = ccd_def_each(platform_file, 1, ccd_mod_row, NULL, &c)) != 0)
            return rc;
        struct ccd_whenctx w = { m };
        if ((rc = ccd_def_each(platform_file, 2, NULL, ccd_when_row, &w)) != 0)
            return rc;
    }
    m->count = m->raw.n;
    m->platform_count = c.n;
    return 0;
}

void ccd_mods_free(struct ccd_mods *m)
{
    ccd_map_free(&m->raw);
    ccd_map_free(&m->uni);
    for (size_t i = 0; i < m->when_n; i++) {
        free(m->when[i].path);
        free(m->when[i].features);
        free(m->when[i].cls);
    }
    free(m->when);
}

int capability_closure_data_run(int argc, char **argv)
{
    return die("z23-lint: capability-closure-data has a selftest only: %s\n", argc > 0 ? argv[0] : "use --selftest");
}
