/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Gate: check-outparam-init-before-return
 *
 * A function that hands back a struct the caller will free MUST initialize
 * that struct before the first thing that can fail; and a pointer published
 * into a module global must be unpublished before its storage is freed. Both
 * halves are one class: the thing a later reader will free or dereference is
 * left in a state its guard cannot see. Found live twice on 2026-08-26 —
 * compact_block_reconstruct() (remote, any peer, bce343876) and
 * sapling_init_params() (69518f2f3).
 *
 * THE BUG, LEG 1. compact_block_reconstruct() took `struct block *out_block`
 * and its first failure return sat ABOVE block_init(out_block); its caller
 * ran block_free(&out_block) on that outcome, so transaction_free() walked
 * whatever the caller's stack happened to hold. Two things hid it: LOG_FAIL
 * and every LOG_* macro expand to `return false`, so a line that reads like
 * logging is a control-flow exit; and a fresh stack reads back as zero, so a
 * one-shot replay frees nothing and exits clean (rebuild with
 * -ftrivial-auto-var-init=pattern to make it deterministic).
 *
 * WHAT IT CHECKS. For every function in every tracked .c file outside
 * vendor/ it extracts each parameter of the form `struct T *name` (non-const,
 * single pointer), finds the first `*_init(name)` / `memset(name, ...)` in the
 * body, and reports the pair when a `return` or `LOG_*(` that is DATA
 * dependent (not solely a NULL/empty-pointer guard) precedes it. It reports
 * only when `T_free` exists somewhere in the tree, and never for the type's
 * own T_init / T_free / T_reset. Every finding must be in the closed baseline
 * tools/lint/outparam_init_baseline.txt (`function|param|type`, each with a
 * reviewed reason); a baseline row the code no longer trips is STALE and
 * fails too.
 *
 * WHAT IT CANNOT CHECK. It is a line-order scanner over C text, not a
 * compiler: it does not follow control flow (`if (x) { init(out); } ...
 * return` reads as initialized), does not resolve macros, does not prove the
 * CALLER frees (that leg is the reviewer's, recorded per baseline row), only
 * sees `T_init(out)` / `memset(out, ...)` shapes, and ignores multi-declarator
 * declarations and `struct T **out` owner-outs. It is a RATCHET, not a prover.
 *
 * BRACE BALANCE IS PART OF THE CONTRACT. The scanner tracks `{`/`}` as text; a
 * file whose braces do not return to depth 0 (the `#if defined(_WIN32) if ..
 * { #else if .. { #endif .. }` shape) would hide its own later functions. The
 * depth is reset per file and every such file is a gate failure unless
 * tools/lint/outparam_scanner_imbalance_allow.txt pins it ("<path> <depth>").
 *
 * LEG 2. A published global freed without unpublishing: the publisher finder
 * derives every function that stores a caller pointer into a file-scope
 * variable (all tracked .c files); the publish/free analyzer then walks
 * production sources only (tests, fuzzers, examples excluded: harnesses hand
 * a stage module a main_state and free it at case teardown) and fails on any
 * publish-then-free with no unpublish between. Zero tolerance, no baseline.
 *
 * FAIL CLOSED. Unlike the awk pipeline this replaces (which sent every awk
 * error to /dev/null and ignored its exit status), an unreadable tracked
 * file, an unreadable git index, an overflowed table or an empty scan is a
 * non-zero exit with a message, never a clean pass.
 *
 * Mode: WARN | FAIL (ZCL_LINT_MODE, default FAIL). `--print-findings` lists
 * every in-scope finding with file and line numbers, in baseline-key order.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "lintc_storage.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "lintc.h"
#include "gate_outparam_init_priv.h"

#define OP_GATE "check-outparam-init-before-return"

enum {
    OP_MAXFILES = 32768,
    OP_MAXIMB = 256,
    OP_FREES_CAP = 16384,
    OP_SET_CAP = 8192,
    OP_MAXWORKERS = 8
};

static const char k_op_baseline[] = "tools/lint/outparam_init_baseline.txt";
static const char k_op_allow[] = "tools/lint/outparam_scanner_imbalance_allow.txt";

static const char *const k_op_nonprod[] = {
    "tests/", "tools/fuzz/", "examples/", "contexts/commons/modules/vcs/tests/"
};

/* Tracked non-vendor .c and .h paths in index order; kind 'c' or 'h'. */
LINT_STORE(g_op_path, char[OP_MAXFILES][OP_PATH])
#define g_op_path (*g_op_path_store())
static char g_op_kind[OP_MAXFILES];
static int g_op_nfiles;

static char g_op_imb_file[OP_MAXIMB][OP_PATH];
static int g_op_imb_depth[OP_MAXIMB];
static int g_op_nimb;

static int op_index_cb(const char *path, int stage, void *ctx)
{
    size_t n = strlen(path);
    (void)stage;
    (void)ctx;
    if (n < 2 || path[n - 2] != '.' || (path[n - 1] != 'c' && path[n - 1] != 'h'))
        return 0;
    if (strncmp(path, "vendor/", 7) == 0)
        return 0;
    if (g_op_nfiles > 0 && strcmp(g_op_path[g_op_nfiles - 1], path) == 0)
        return 0;
    if (g_op_nfiles >= OP_MAXFILES || n >= OP_PATH)
        return die("z23-lint: outparam-init: tracked file table overflow: %s\n", path);
    memcpy(g_op_path[g_op_nfiles], path, n + 1);
    g_op_kind[g_op_nfiles++] = path[n - 1];
    return 0;
}

static int op_collect(void)
{
    char bad[8] = { 0 };
    int rc;
    g_op_nfiles = 0;
    rc = lint_git_index_foreach(op_index_cb, NULL, bad);
    if (rc)
        fprintf(stderr, OP_GATE ": UNPROVEN — git index%s%s could not be read\n",
                bad[0] ? " extension " : "", bad);
    return rc;
}

static int op_count_kind(char kind)
{
    int n = 0;
    for (int i = 0; i < g_op_nfiles; i++)
        n += g_op_kind[i] == kind;
    return n;
}

static int op_is_prod(const char *path)
{
    for (size_t i = 0; i < sizeof k_op_nonprod / sizeof *k_op_nonprod; i++)
        if (strncmp(path, k_op_nonprod[i], strlen(k_op_nonprod[i])) == 0)
            return 0;
    return 1;
}

static int op_free_record_at(struct op_hset *frees, const char *data, const char *q)
{
    const char *b = q;
    int lower = 1;
    while (b > data && op_idc((unsigned char)b[-1])) {
        b--;
        lower &= !(b[0] >= 'A' && b[0] <= 'Z');
    }
    size_t wn = (size_t)((q + 5) - b);
    if (!lower || wn < 6)
        return 0;
    if (wn >= OP_NAME)
        return die("z23-lint: outparam-init: %s\n", "a *_free word longer than 127 bytes");
    char w[OP_NAME];
    memcpy(w, b, wn);
    w[wn] = '\0';
    return op_hset_add(frees, w) ? 2 : 0;
}

/* Scan data[0..len) for maximal [a-z0-9_] words ending in "_free". */
static int op_free_scan_buf(struct op_hset *frees, const char *data, size_t len)
{
    const char *p = data, *end = data + len;
    while (p < end) {
        const char *q = memchr(p, '_', (size_t)(end - p));
        if (!q)
            break;
        if (q + 5 <= end && memcmp(q, "_free", 5) == 0
            && (q + 5 == end || !op_idc((unsigned char)q[5]))) {
            if (op_free_record_at(frees, data, q))
                return 2;
            p = q + 5;
        } else {
            p = q + 1;
        }
    }
    return 0;
}

static int op_note_imbalance(const char *path, int depth)
{
    if (g_op_nimb >= OP_MAXIMB)
        return die("z23-lint: outparam-init: %s\n", "too many unbalanced files");
    if (ovf(snprintf(g_op_imb_file[g_op_nimb], OP_PATH, "%s", path), OP_PATH))
        return 2;
    g_op_imb_depth[g_op_nimb++] = depth;
    return 0;
}

/* Phase 1 slice [lo, hi): collect *_free names from tracked .c/.h files. */
static int op_frees_range(int lo, int hi, struct op_hset *frees, struct op_buf *raw)
{
    int rc = 0;
    for (int i = lo; rc == 0 && i < hi; i++) {
        rc = op_read_file(g_op_path[i], raw);
        if (rc == 0) {
            rc = op_free_scan_buf(frees, op_buf_str(raw), raw->n);
            if (rc != 0)
                fprintf(stderr, "z23-lint: line handler failed reading %s\n", g_op_path[i]);
        }
    }
    return rc;
}

/* Phase 2 slice [lo, hi): leg-1 out-parameter scan over tracked .c files. */
static int op_scan_range(int lo, int hi, struct op_fn *fn_scan, struct op_buf *raw)
{
    int rc = 0;
    for (int i = lo; rc == 0 && i < hi; i++) {
        int depth = 0;
        if (g_op_kind[i] != 'c')
            continue;
        rc = op_read_file(g_op_path[i], raw);
        if (rc == 0)
            rc = op_feed_buf(fn_scan, g_op_path[i], op_buf_str(raw), raw->n, &depth);
        if (rc == 0 && depth != 0)
            rc = op_note_imbalance(g_op_path[i], depth);
    }
    return rc;
}

/* Phase 3 slice [lo, hi): publisher derivation over tracked .c files. */
static int op_pubfind_range(int lo, int hi, struct op_pub *pub,
                            struct op_hset *objs, struct op_buf *raw)
{
    struct op_fn fn_pub;
    int rc = 0, depth = 0;
    op_fn_init(&fn_pub, OP_MODE_PUB, op_pubfind_emit, pub, objs);
    for (int i = lo; rc == 0 && i < hi; i++) {
        if (g_op_kind[i] != 'c')
            continue;
        rc = op_read_file(g_op_path[i], raw);
        if (rc == 0)
            rc = op_feed_buf(&fn_pub, g_op_path[i], op_buf_str(raw), raw->n, &depth);
    }
    op_fn_free(&fn_pub);
    return rc;
}

/* Phase 4 slice [lo, hi): publish/free analyzer over production .c files. */
static int op_pubfree_range(int lo, int hi, struct op_pub *pub,
                            struct op_buf *raw, int *nprod_out)
{
    struct op_fn fn_free;
    int rc = 0, nprod = 0;
    op_fn_init(&fn_free, OP_MODE_FREE, op_pubfree_emit, pub, NULL);
    for (int i = lo; rc == 0 && i < hi; i++) {
        int depth = 0;
        if (g_op_kind[i] != 'c' || !op_is_prod(g_op_path[i]))
            continue;
        nprod++;
        rc = op_read_file(g_op_path[i], raw);
        if (rc == 0)
            rc = op_feed_buf(&fn_free, g_op_path[i], op_buf_str(raw), raw->n, &depth);
    }
    op_fn_free(&fn_free);
    *nprod_out = nprod;
    return rc;
}

static int op_write_all(int fd, const void *buf, size_t n)
{
    const char *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return 2;
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int op_set_cloexec(int fd)
{
    return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 ? 0 : 2;
}

static int op_close_fd(int *fd)
{
    int f = *fd;
    *fd = -1;
    return f >= 0 ? close(f) : 0;
}

static int op_make_pipe(int p[2])
{
    if (pipe(p) != 0)
        return 2;
    if (op_set_cloexec(p[0]) || op_set_cloexec(p[1])) {
        (void)close(p[0]);
        (void)close(p[1]);
        return 2;
    }
    return 0;
}

static int op_worker_count(void)
{
    if (g_op_nfiles < 64)
        return 1;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n <= 1)
        return 1;
    return n > OP_MAXWORKERS ? OP_MAXWORKERS : (int)n;
}

typedef int (*op_worker_fn)(int lo, int hi, int out_fd, const void *ctx);

static int op_drain_one(struct pollfd *pfd, struct op_buf *dst)
{
    char tmp[16384];
    ssize_t n = read(pfd->fd, tmp, sizeof tmp);
    if (n > 0)
        return op_buf_put(dst, tmp, (size_t)n) ? -1 : 0;
    if (n < 0 && errno == EINTR)
        return 0;
    int close_rc = op_close_fd(&pfd->fd);
    return (n < 0 || close_rc != 0) ? -1 : 1;
}

static int op_drain_fds(int nfds, int *fds, struct op_buf *bufs)
{
    struct pollfd pfds[OP_MAXWORKERS * 2];
    int open_n = nfds, io_err = 0;
    for (int i = 0; i < nfds; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
    while (open_n > 0) {
        int rc = poll(pfds, (nfds_t)nfds, -1);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            io_err = 1;
            break;
        }
        for (int i = 0; i < nfds; i++) {
            if (pfds[i].fd < 0 || pfds[i].revents == 0)
                continue;
            int dr = op_drain_one(&pfds[i], &bufs[i]);
            if (dr != 0) {
                if (dr < 0) {
                    io_err = 1;
                    (void)op_close_fd(&pfds[i].fd);
                }
                open_n--;
            }
        }
    }
    for (int i = 0; i < nfds; i++)
        if (op_close_fd(&pfds[i].fd) != 0)
            io_err = 1;
    return io_err;
}

static int op_reap_workers(int spawned, const pid_t *pids, int *w_fail)
{
    int any_fail = 0;
    for (int i = 0; i < spawned; i++) {
        int st = 0;
        pid_t got;
        do {
            got = waitpid(pids[i], &st, 0);
        } while (got < 0 && errno == EINTR);
        w_fail[i] = (got != pids[i] || !WIFEXITED(st) || WEXITSTATUS(st) != 0);
        any_fail |= w_fail[i];
    }
    return any_fail;
}

static void op_kill_all(int spawned, const pid_t *pids)
{
    for (int i = 0; i < spawned; i++)
        if (pids[i] > 0)
            (void)kill(pids[i], SIGKILL);
}

static void op_replay_stderr(int spawned, const struct op_buf *err, const int *w_fail)
{
    for (int i = 0; i < spawned; i++) {
        if (err[i].n > 0)
            (void)fwrite(err[i].p, 1, err[i].n, stderr);
        if (w_fail[i])
            break;
    }
}

static int op_child_exec(op_worker_fn fn, int lo, int hi, const void *ctx,
                         int out_wr, int err_wr)
{
    int rc = 0;
    if (err_wr != STDERR_FILENO && dup2(err_wr, STDERR_FILENO) < 0)
        rc = 2;
    if (err_wr != STDERR_FILENO && close(err_wr) != 0)
        rc = 2;
    if (rc == 0)
        rc = fn(lo, hi, out_wr, ctx);
    if (fflush(stderr) != 0)
        rc = 2;
    if (close(out_wr) != 0)
        rc = 2;
    return rc ? 2 : 0;
}

static int op_par_spawn_one(int lo, int hi, op_worker_fn fn, const void *ctx,
                            int *fds, pid_t *pids, int *spawned, int *close_err)
{
    int op[2], ep[2];
    if (op_make_pipe(op))
        return 2;
    if (op_make_pipe(ep)) {
        (void)close(op[0]);
        (void)close(op[1]);
        return 2;
    }
    pid_t pid = fork();
    if (pid < 0) {
        (void)close(op[0]);
        (void)close(op[1]);
        (void)close(ep[0]);
        (void)close(ep[1]);
        return 2;
    }
    if (pid == 0) {
        for (int k = 0; k < (*spawned) * 2; k++)
            (void)close(fds[k]);
        (void)close(op[0]);
        (void)close(ep[0]);
        _exit(op_child_exec(fn, lo, hi, ctx, op[1], ep[1]));
    }
    pids[*spawned] = pid;
    fds[(*spawned) * 2] = op[0];
    fds[(*spawned) * 2 + 1] = ep[0];
    (*spawned)++;
    int c1 = close(op[1]);
    int c2 = close(ep[1]);
    if (c1 != 0 || c2 != 0)
        *close_err = 1;
    return *close_err ? 2 : 0;
}

static int op_par_run(int nw, op_worker_fn fn, const void *ctx, struct op_buf *out)
{
    pid_t pids[OP_MAXWORKERS];
    int fds[OP_MAXWORKERS * 2];
    int w_fail[OP_MAXWORKERS];
    struct op_buf bufs[OP_MAXWORKERS * 2];
    int spawned = 0, spawn_err = 0, close_err = 0;
    memset(bufs, 0, sizeof bufs);
    memset(w_fail, 0, sizeof w_fail);
    if (fflush(NULL) != 0)
        return 2;
    for (int w = 0; w < nw; w++) {
        int lo = (g_op_nfiles * w) / nw;
        int hi = (g_op_nfiles * (w + 1)) / nw;
        if (op_par_spawn_one(lo, hi, fn, ctx, fds, pids, &spawned, &close_err)) {
            spawn_err = 1;
            break;
        }
    }
    int io_err = 0;
    if (close_err) {
        op_kill_all(spawned, pids);
        for (int k = 0; k < spawned * 2; k++)
            (void)close(fds[k]);
    } else {
        io_err = op_drain_fds(spawned * 2, fds, bufs);
    }
    int any_fail = op_reap_workers(spawned, pids, w_fail);
    struct op_buf errs[OP_MAXWORKERS];
    for (int i = 0; i < spawned; i++) {
        out[i] = bufs[i * 2];
        errs[i] = bufs[i * 2 + 1];
    }
    op_replay_stderr(spawned, errs, w_fail);
    for (int i = 0; i < spawned; i++)
        op_buf_free(&errs[i]);
    return (spawn_err || close_err || io_err || any_fail) ? 2 : 0;
}

static int op_write_hset(int out_fd, const struct op_hset *h)
{
    int n = h->n;
    if (op_write_all(out_fd, &n, sizeof n))
        return 2;
    return n > 0 ? op_write_all(out_fd, h->nm, (size_t)n * OP_NAME) : 0;
}

static int op_merge_hset(struct op_hset *dst, const struct op_buf *b, int max_n)
{
    int n = 0;
    if (b->n < sizeof n)
        return 2;
    memcpy(&n, b->p, sizeof n);
    if (n < 0 || n > max_n || b->n != sizeof n + (size_t)n * OP_NAME)
        return 2;
    const char *p = b->p + sizeof n;
    for (int i = 0; i < n; i++, p += OP_NAME) {
        if (!memchr(p, '\0', OP_NAME) || op_hset_add(dst, p))
            return 2;
    }
    return 0;
}

static int op_frees_worker(int lo, int hi, int out_fd, const void *ctx)
{
    (void)ctx;
    struct op_hset frees;
    struct op_buf raw = { 0 };
    memset(&frees, 0, sizeof frees);
    int rc = op_hset_init(&frees, OP_FREES_CAP);
    if (rc == 0)
        rc = op_frees_range(lo, hi, &frees, &raw);
    if (rc == 0)
        rc = op_write_hset(out_fd, &frees);
    op_buf_free(&raw);
    op_hset_free(&frees);
    return rc;
}

static int op_pubfind_worker(int lo, int hi, int out_fd, const void *ctx)
{
    (void)ctx;
    struct op_hset pubs, objs;
    struct op_pub pub;
    struct op_buf raw = { 0 };
    memset(&pubs, 0, sizeof pubs);
    memset(&objs, 0, sizeof objs);
    memset(&pub, 0, sizeof pub);
    int rc = (op_hset_init(&pubs, OP_SET_CAP) || op_hset_init(&objs, OP_SET_CAP)) ? 2 : 0;
    pub.found = &pubs;
    if (rc == 0)
        rc = op_pubfind_range(lo, hi, &pub, &objs, &raw);
    if (rc == 0)
        rc = op_write_hset(out_fd, &pubs);
    op_buf_free(&raw);
    op_pub_free(&pub);
    op_hset_free(&objs);
    op_hset_free(&pubs);
    return rc;
}

struct op_scan_hdr {
    long nfuncs, nparams;
    int nfind, nimb;
};

struct op_imb_rec {
    char file[OP_PATH];
    int depth;
};

static int op_scan_worker(int lo, int hi, int out_fd, const void *ctx)
{
    struct op_scan scan;
    struct op_fn fn_scan;
    struct op_buf raw = { 0 };
    memset(&scan, 0, sizeof scan);
    g_op_nimb = 0;
    scan.frees = ctx;
    op_fn_init(&fn_scan, OP_MODE_SCAN, op_scan_emit, &scan, NULL);
    int rc = op_scan_range(lo, hi, &fn_scan, &raw);
    if (rc == 0) {
        struct op_scan_hdr h = { scan.nfuncs, scan.nparams, scan.nfind, g_op_nimb };
        rc = op_write_all(out_fd, &h, sizeof h);
        if (rc == 0 && h.nfind > 0)
            rc = op_write_all(out_fd, scan.find, (size_t)h.nfind * sizeof *scan.find);
        for (int i = 0; rc == 0 && i < h.nimb; i++) {
            struct op_imb_rec ir;
            memset(&ir, 0, sizeof ir);
            memcpy(ir.file, g_op_imb_file[i], OP_PATH);
            ir.depth = g_op_imb_depth[i];
            rc = op_write_all(out_fd, &ir, sizeof ir);
        }
    }
    op_fn_free(&fn_scan);
    op_buf_free(&raw);
    op_scan_free(&scan);
    return rc;
}

struct op_free_hdr {
    long nfuncs;
    int nprod, nhit;
};

static int op_pubfree_worker(int lo, int hi, int out_fd, const void *ctx)
{
    struct op_pub pub;
    struct op_buf raw = { 0 };
    int nprod = 0;
    memset(&pub, 0, sizeof pub);
    pub.known = ctx;
    int rc = op_pubfree_range(lo, hi, &pub, &raw, &nprod);
    if (rc == 0) {
        struct op_free_hdr h = { pub.nfuncs, nprod, pub.nhit };
        rc = op_write_all(out_fd, &h, sizeof h);
        if (rc == 0 && h.nhit > 0)
            rc = op_write_all(out_fd, pub.hit, (size_t)h.nhit * sizeof *pub.hit);
    }
    op_buf_free(&raw);
    op_pub_free(&pub);
    return rc;
}

static int op_add_nonneg(long *acc, long delta, long cap)
{
    if (delta < 0 || delta > cap - *acc)
        return 2;
    *acc += delta;
    return 0;
}

static int op_vec_append(void **arr, int *len, int *cap_io, size_t elem_sz,
                         int init_cap, const void *src, int n)
{
    if (n == 0)
        return 0;
    if (n < 0 || *len > (1 << 24) - n)
        return 2;
    if (*len + n > *cap_io) {
        int cap = *cap_io ? *cap_io : init_cap;
        while (cap < *len + n)
            cap *= 2;
        void *na = realloc(*arr, (size_t)cap * elem_sz); // raw-alloc-ok:lint-runtime
        if (!na)
            return die("z23-lint: outparam-init: out of memory\n", "");
        *arr = na;
        *cap_io = cap;
    }
    memcpy((char *)*arr + (size_t)*len * elem_sz, src, (size_t)n * elem_sz);
    *len += n;
    return 0;
}

static int op_check_findings(const char *p, int n)
{
    for (int i = 0; i < n; i++, p += sizeof(struct op_finding)) {
        struct op_finding fd;
        memcpy(&fd, p, sizeof fd);
        if (!memchr(fd.key, '\0', sizeof fd.key)
            || !memchr(fd.file, '\0', sizeof fd.file))
            return 2;
    }
    return 0;
}

static int op_check_pubhits(const char *p, int n)
{
    for (int i = 0; i < n; i++, p += sizeof(struct op_pubhit)) {
        struct op_pubhit ph;
        memcpy(&ph, p, sizeof ph);
        if (!memchr(ph.file, '\0', sizeof ph.file)
            || !memchr(ph.fn, '\0', sizeof ph.fn)
            || !memchr(ph.setter, '\0', sizeof ph.setter)
            || !memchr(ph.obj, '\0', sizeof ph.obj))
            return 2;
    }
    return 0;
}

static int op_merge_imbs(const char *p, int nimb)
{
    for (int i = 0; i < nimb; i++, p += sizeof(struct op_imb_rec)) {
        struct op_imb_rec ir;
        memcpy(&ir, p, sizeof ir);
        if (!memchr(ir.file, '\0', OP_PATH) || op_note_imbalance(ir.file, ir.depth))
            return 2;
    }
    return 0;
}

static int op_scan_merge(struct op_scan *scan, const struct op_buf *b)
{
    struct op_scan_hdr h;
    if (b->n < sizeof h)
        return 2;
    memcpy(&h, b->p, sizeof h);
    if (h.nfind < 0 || h.nimb < 0 || h.nimb > OP_MAXIMB)
        return 2;
    size_t rem = b->n - sizeof h;
    if ((size_t)h.nfind > rem / sizeof(struct op_finding))
        return 2;
    size_t sz_find = (size_t)h.nfind * sizeof(struct op_finding);
    rem -= sz_find;
    if ((size_t)h.nimb > rem / sizeof(struct op_imb_rec)
        || rem != (size_t)h.nimb * sizeof(struct op_imb_rec))
        return 2;
    if (op_add_nonneg(&scan->nfuncs, h.nfuncs, LONG_MAX)
        || op_add_nonneg(&scan->nparams, h.nparams, LONG_MAX))
        return 2;
    const char *p = b->p + sizeof h;
    if (op_check_findings(p, h.nfind))
        return 2;
    void *arr = scan->find;
    int frc = h.nfind > 0 ? op_vec_append(&arr, &scan->nfind, &scan->capfind,
                                          sizeof *scan->find, 512, p, h.nfind) : 0;
    scan->find = arr;
    if (frc)
        return 2;
    return op_merge_imbs(p + sz_find, h.nimb);
}

static int op_pubfree_merge(struct op_pub *pub, int *nprod, const struct op_buf *b)
{
    struct op_free_hdr h;
    if (b->n < sizeof h)
        return 2;
    memcpy(&h, b->p, sizeof h);
    if (h.nhit < 0)
        return 2;
    size_t rem = b->n - sizeof h;
    if ((size_t)h.nhit > rem / sizeof(struct op_pubhit)
        || rem != (size_t)h.nhit * sizeof(struct op_pubhit))
        return 2;
    long nprod_l = *nprod;
    if (op_add_nonneg(&pub->nfuncs, h.nfuncs, LONG_MAX)
        || op_add_nonneg(&nprod_l, h.nprod, INT_MAX))
        return 2;
    *nprod = (int)nprod_l;
    const char *p = b->p + sizeof h;
    if (op_check_pubhits(p, h.nhit))
        return 2;
    void *arr = pub->hit;
    int hrc = h.nhit > 0 ? op_vec_append(&arr, &pub->nhit, &pub->caphit,
                                         sizeof *pub->hit, 64, p, h.nhit) : 0;
    pub->hit = arr;
    return hrc ? 2 : 0;
}

static int op_build_frees(struct op_hset *frees)
{
    int nw = op_worker_count();
    if (nw <= 1) {
        struct op_buf raw = { 0 };
        int rc = op_frees_range(0, g_op_nfiles, frees, &raw);
        op_buf_free(&raw);
        return rc;
    }
    struct op_buf out[OP_MAXWORKERS];
    memset(out, 0, sizeof out);
    int rc = op_par_run(nw, op_frees_worker, NULL, out);
    for (int w = 0; rc == 0 && w < nw; w++)
        rc = op_merge_hset(frees, &out[w], OP_FREES_CAP);
    for (int w = 0; w < nw; w++)
        op_buf_free(&out[w]);
    return rc;
}

static int op_scan_all(struct op_fn *fn)
{
    int nw = op_worker_count();
    if (nw <= 1) {
        struct op_buf raw = { 0 };
        int rc = op_scan_range(0, g_op_nfiles, fn, &raw);
        op_buf_free(&raw);
        return rc;
    }
    struct op_buf out[OP_MAXWORKERS];
    struct op_scan *scan = fn->ctx;
    memset(out, 0, sizeof out);
    int rc = op_par_run(nw, op_scan_worker, scan->frees, out);
    for (int w = 0; rc == 0 && w < nw; w++)
        rc = op_scan_merge(scan, &out[w]);
    for (int w = 0; w < nw; w++)
        op_buf_free(&out[w]);
    return rc;
}

static int op_pubfind_all(struct op_pub *pub, struct op_hset *objs)
{
    int nw = op_worker_count();
    if (nw <= 1) {
        struct op_buf raw = { 0 };
        int rc = op_pubfind_range(0, g_op_nfiles, pub, objs, &raw);
        op_buf_free(&raw);
        return rc;
    }
    struct op_buf out[OP_MAXWORKERS];
    memset(out, 0, sizeof out);
    int rc = op_par_run(nw, op_pubfind_worker, NULL, out);
    for (int w = 0; rc == 0 && w < nw; w++)
        rc = op_merge_hset(pub->found, &out[w], OP_SET_CAP);
    for (int w = 0; w < nw; w++)
        op_buf_free(&out[w]);
    return rc;
}

static int op_pubfree_all(struct op_pub *pub, int *nprod_out)
{
    int nw = op_worker_count();
    *nprod_out = 0;
    if (nw <= 1) {
        struct op_buf raw = { 0 };
        int rc = op_pubfree_range(0, g_op_nfiles, pub, &raw, nprod_out);
        op_buf_free(&raw);
        return rc;
    }
    struct op_buf out[OP_MAXWORKERS];
    memset(out, 0, sizeof out);
    int rc = op_par_run(nw, op_pubfree_worker, pub->known, out);
    for (int w = 0; rc == 0 && w < nw; w++)
        rc = op_pubfree_merge(pub, nprod_out, &out[w]);
    for (int w = 0; w < nw; w++)
        op_buf_free(&out[w]);
    return rc;
}

static int op_set_line(void *ctx, const char *line, size_t len)
{
    struct op_hset *h = ctx;
    char buf[OP_NAME * 2];
    const char *hash = memchr(line, '#', len);
    size_t n = hash ? (size_t)(hash - line) : len;
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == ' ' || line[n - 1] == '\t'
                     || line[n - 1] == '\r'))
        n--;
    while (n > 0 && (*line == ' ' || *line == '\t')) {
        line++;
        n--;
    }
    if (n == 0)
        return 0;
    if (n >= sizeof buf)
        return die("z23-lint: outparam-init: %s\n", "list row too long");
    memcpy(buf, line, n);
    buf[n] = '\0';
    return op_hset_add(h, buf);
}

/* Presence-set list file (gate_load_list_file): `#` starts a comment, rows
 * are trimmed, a missing file is the empty set. count gets the rows read. */
static int op_load_set(const char *path, struct op_hset *h, int *count)
{
    int rc = lc_each_line(path, op_set_line, h, 1);
    *count = h->n;
    return rc == 1 ? 0 : rc;
}

static int op_imb_known(const struct op_hset *allow, int i)
{
    char key[OP_PATH + 16];
    if (ovf(snprintf(key, sizeof key, "%s %d", g_op_imb_file[i], g_op_imb_depth[i]),
            sizeof key))
        return 0;
    return op_hset_has(allow, key);
}

/* Fails the gate on every unbalanced file not pinned in the allow list; names
 * a pinned file that now balances. Returns 1 when the gate must fail. */
static int op_check_imbalance(const struct op_hset *allow)
{
    int bad = 0;
    for (int i = 0; i < g_op_nimb; i++)
        bad += !op_imb_known(allow, i);
    if (bad) {
        fprintf(stderr, OP_GATE ": %d file(s) the\n"
                "  scanner could not brace-balance, so their remaining functions were\n"
                "  NOT scanned:\n", bad);
        for (int i = 0; i < g_op_nimb; i++)
            if (!op_imb_known(allow, i))
                fprintf(stderr, "    scanner lost brace balance in %s: %d\n",
                        g_op_imb_file[i], g_op_imb_depth[i]);
        fputs("\n  This is almost always an '#if defined(X) if (..) { #else if (..) {\n"
              "  #endif ... }' shape: two openers, one closer. Give each branch its\n"
              "  own matched braces — duplicate the closing lines into both arms.\n"
              "  Only a file another in-flight lane owns belongs in\n", stderr);
        fprintf(stderr, "  %s, with its depth pinned and the removing lane named.\n", k_op_allow);
    }
    for (int i = 0; i < allow->n; i++) {
        int hit = 0;
        for (int k = 0; k < g_op_nimb && !hit; k++) {
            char key[OP_PATH + 16];
            hit = snprintf(key, sizeof key, "%s %d", g_op_imb_file[k], g_op_imb_depth[k]) > 0
                && strcmp(key, allow->nm[i]) == 0;
        }
        if (!hit)
            fprintf(stderr, OP_GATE ": note — '%s' in\n %s now balances; delete the entry.\n",
                    allow->nm[i], k_op_allow);
    }
    return bad > 0;
}

static void op_report_pubfree(const struct op_pub *pub)
{
    fprintf(stderr, OP_GATE ": %d PUBLISHED pointer(s) freed\n"
            "  without being unpublished first:\n", pub->nhit);
    for (int i = 0; i < pub->nhit; i++) {
        const struct op_pubhit *h = &pub->hit[i];
        fprintf(stderr, "    %s: %s() published %s via %s at publish=L%ld, freed at free=L%ld\n",
                h->file, h->fn, h->obj, h->setter, h->pub_line, h->free_line);
    }
    fputs("\n  Readers use a NULL published pointer to detect unavailable data.\n"
          "  A freed pointer that is still published can be mistaken for valid data.\n"
          "  Publish only after every step that can fail has succeeded, and\n"
          "  clear the published pointer before freeing it. See the invariant in\n"
          "  core/modules/sapling/src/params_init.c.\n", stderr);
}

/* Sorted unique finding keys (pointers into the finding table). */
static int op_unique_keys(const struct op_scan *s, const char **keys)
{
    int n = 0;
    for (int i = 0; i < s->nfind; i++)
        keys[n++] = s->find[i].key;
    qsort(keys, (size_t)n, sizeof *keys, lintc_strcmp_ptr);
    int u = 0;
    for (int i = 0; i < n; i++)
        if (u == 0 || strcmp(keys[u - 1], keys[i]) != 0)
            keys[u++] = keys[i];
    return u;
}

static void op_print_detail(const struct op_scan *s, const char *key, const char *lead)
{
    for (int i = 0; i < s->nfind; i++) {
        const struct op_finding *f = &s->find[i];
        if (strcmp(f->key, key) == 0)
            fprintf(stderr, "%s%s\texit=L%ld init=L%ld(%s)\n", lead, f->file,
                    f->exit_line, f->init_line, f->tag == 'm' ? "memset" : "init");
    }
}

/* --print-findings: every in-scope finding with its file and line numbers. */
static int op_print_findings(const struct op_scan *s)
{
    char **lines = calloc((size_t)s->nfind + 1, sizeof *lines); // raw-alloc-ok:lint-runtime
    int rc = 0;
    if (!lines)
        return die("z23-lint: outparam-init: out of memory\n", "");
    for (int i = 0; i < s->nfind && rc == 0; i++) {
        const struct op_finding *f = &s->find[i];
        char buf[OP_KEY + OP_PATH + 64];
        rc = ovf(snprintf(buf, sizeof buf, "%s\t%s\texit=L%ld init=L%ld(%s)", f->key, f->file,
                          f->exit_line, f->init_line, f->tag == 'm' ? "memset" : "init"),
                 sizeof buf);
        if (rc == 0 && !(lines[i] = strdup(buf))) // raw-alloc-ok:lint-runtime
            rc = die("z23-lint: outparam-init: out of memory\n", "");
    }
    if (rc == 0) {
        qsort(lines, (size_t)s->nfind, sizeof *lines, lintc_strcmp_ptr);
        for (int i = 0; i < s->nfind; i++)
            puts(lines[i]);
    }
    for (int i = 0; i < s->nfind; i++)
        free(lines[i]);
    free(lines);
    return rc;
}

/* NEW findings first and unconditionally: a stale-baseline complaint must
 * never pre-empt the report of an actual new violation. Returns the count. */
static int op_report_new(const struct op_scan *s, const char **keys, int nkeys,
                         const struct op_hset *base, int warn)
{
    int nnew = 0;
    for (int i = 0; i < nkeys; i++)
        nnew += !op_hset_has(base, keys[i]);
    if (nnew == 0)
        return 0;
    fprintf(stderr, OP_GATE ": %d NEW out-parameter(s) whose\n"
            "  initialization sits BELOW a failure return:\n", nnew);
    for (int i = 0; i < nkeys; i++) {
        const char *k = keys[i], *p1, *p2;
        if (op_hset_has(base, k))
            continue;
        p1 = strchr(k, '|');
        p2 = p1 ? strchr(p1 + 1, '|') : NULL;
        if (!p2)
            continue;
        fprintf(stderr, "    %.*s(): struct %s *%.*s\n", (int)(p1 - k), k, p2 + 1,
                (int)(p2 - p1 - 1), p1 + 1);
        op_print_detail(s, k, "        at ");
    }
    fputs("\n  Remember LOG_FAIL / LOG_ERR / LOG_RETURN EXPAND TO a return.\n"
          "  Fix by moving the *_init()/memset() ABOVE the first thing that can\n"
          "  fail, and state the post-condition in the header so the next caller\n"
          "  can rely on it — see core/modules/net/include/net/compact_blocks.h.\n"
          "  If the caller provably never frees on that path, add the key to\n", stderr);
    fprintf(stderr, "  %s with a one-line reviewed reason:\n", k_op_baseline);
    for (int i = 0; i < nkeys; i++)
        if (!op_hset_has(base, keys[i]))
            fprintf(stderr, "    %s\n", keys[i]);
    if (warn)
        fprintf(stderr, OP_GATE ": WARN (%d new)\n", nnew);
    return nnew;
}

/* A baseline row no code trips is a stale exception: the next function that
 * reuses the name would inherit a waiver nobody reviewed. */
static int op_report_stale(const struct op_hset *base, const struct op_hset *keyset)
{
    int nstale = 0;
    for (int i = 0; i < base->n; i++)
        nstale += !op_hset_has(keyset, base->nm[i]);
    if (nstale == 0)
        return 0;
    fprintf(stderr, OP_GATE ": %d STALE baseline entr(ies)\n"
            "  in %s — the code they name no longer trips this gate.\n"
            "  Delete them (and the reason comment above them):\n", nstale, k_op_baseline);
    for (int i = 0; i < base->n; i++)
        if (!op_hset_has(keyset, base->nm[i]))
            fprintf(stderr, "    %s\n", base->nm[i]);
    return nstale;
}

struct op_gate {
    struct op_hset frees, pubs, objs, allow, base, keyset;
    struct op_scan scan;
    struct op_pub pub;
    struct op_fn fn;
};

static void op_gate_free(struct op_gate *g)
{
    op_hset_free(&g->frees);
    op_hset_free(&g->pubs);
    op_hset_free(&g->objs);
    op_hset_free(&g->allow);
    op_hset_free(&g->base);
    op_hset_free(&g->keyset);
    op_scan_free(&g->scan);
    op_pub_free(&g->pub);
    op_fn_free(&g->fn);
}

static int op_gate_init(struct op_gate *g)
{
    memset(g, 0, sizeof *g);
    if (op_hset_init(&g->frees, OP_FREES_CAP) || op_hset_init(&g->pubs, OP_SET_CAP)
        || op_hset_init(&g->objs, OP_SET_CAP) || op_hset_init(&g->allow, 256)
        || op_hset_init(&g->base, OP_SET_CAP) || op_hset_init(&g->keyset, OP_SET_CAP)) {
        op_gate_free(g);
        return 2;
    }
    g->scan.frees = &g->frees;
    g->pub.found = &g->pubs;
    return 0;
}

static int op_phase_leg2(struct op_gate *g, int *pub_failed, long *pub_scanned)
{
    int nprod = 0;
    int rc = op_pubfind_all(&g->pub, &g->objs);
    if (rc == 0)
        rc = gate_require_scanned(g->pubs.n, 20, OP_GATE,
            "expected >=20 publisher functions (a store of a caller pointer into a file-scope var); the derivation is empty");
    g->pub.known = &g->pubs;
    if (rc == 0)
        rc = op_pubfree_all(&g->pub, &nprod);
    if (rc == 0)
        rc = gate_require_scanned(nprod, 1000, OP_GATE,
            "expected >=1000 production .c files after excluding harnesses");
    *pub_scanned = g->pub.nfuncs;
    if (rc == 0)
        rc = gate_require_scanned((int)g->pub.nfuncs, 5000, OP_GATE,
            "the publish/free analyzer walked almost no function bodies");
    *pub_failed = rc == 0 && g->pub.nhit > 0;
    return rc;
}

/* Floors, collection, both legs in strict stock phase order. rc nonzero is fatal 2. */
static int op_phase_scan(struct op_gate *g, int *imb_failed, int *pub_failed, long *pub_scanned)
{
    int rc = op_collect();
    g_op_nimb = 0;
    if (rc == 0)
        rc = gate_require_scanned(op_count_kind('c'), 2000, OP_GATE,
            "expected thousands of tracked .c files; the git ls-files producer is empty");
    if (rc == 0)
        rc = op_build_frees(&g->frees);
    if (rc == 0)
        rc = gate_require_scanned(g->frees.n, 100, OP_GATE,
            "expected >=100 distinct *_free symbols; the derivation is empty");
    op_fn_init(&g->fn, OP_MODE_SCAN, op_scan_emit, &g->scan, NULL);
    if (rc == 0)
        rc = op_scan_all(&g->fn);
    if (rc == 0)
        rc = gate_require_scanned((int)g->scan.nfuncs, 10000, OP_GATE,
            "the analyzer walked almost no function bodies — its C parser is broken");
    if (rc == 0) {
        int dummy = 0;
        rc = op_load_set(k_op_allow, &g->allow, &dummy);
    }
    if (rc == 0)
        *imb_failed = op_check_imbalance(&g->allow);
    if (rc == 0)
        rc = op_phase_leg2(g, pub_failed, pub_scanned);
    return rc;
}

/* Baseline comparison; returns the gate exit code. */
static int op_phase_baseline(struct op_gate *g, int failed, long pub_scanned)
{
    const char *mode = env_or("ZCL_LINT_MODE", "FAIL");
    int warn = strcmp(mode, "WARN") == 0, nbase = 0, nkeys, rc;
    const char **keys = calloc((size_t)g->scan.nfind + 1, sizeof *keys); // raw-alloc-ok:lint-runtime
    if (!keys)
        return die("z23-lint: outparam-init: out of memory\n", "");
    nkeys = op_unique_keys(&g->scan, keys);
    rc = gate_require_scanned(nkeys, 1, OP_GATE,
        "the in-scope filter matched nothing at all — the *_free derivation or the analyzer changed shape");
    for (int i = 0; rc == 0 && i < nkeys; i++)
        rc = op_hset_add(&g->keyset, keys[i]);
    if (rc == 0)
        rc = op_load_set(k_op_baseline, &g->base, &nbase);
    if (rc == 0)
        rc = gate_require_scanned(nbase, 1, OP_GATE, "tools/lint/outparam_init_baseline.txt is missing or empty");
    if (rc == 0) {
        failed |= op_report_new(&g->scan, keys, nkeys, &g->base, warn) > 0 && !warn;
        failed |= op_report_stale(&g->base, &g->keyset) > 0 && !warn;
        if (!failed)
            printf(OP_GATE ": clean — %ld function bodies scanned, %d in-scope out-param(s), "
                   "all %d reviewed; %ld production bodies (brace state reset per file) "
                   "checked for publish-before-free over %d publishers, 0 dangling\n",
                   g->scan.nfuncs, nkeys, nbase, pub_scanned, g->pubs.n);
        rc = failed ? 1 : 0;
    }
    free(keys);
    return rc;
}

int check_outparam_init_before_return_run(int argc, char **argv)
{
    static struct op_gate g;
    int rc, imb_failed = 0, pub_failed = 0;
    long pub_scanned = 0;
    int print = argc > 0 && strcmp(argv[0], "--print-findings") == 0;
    rc = op_gate_init(&g);
    if (rc)
        return rc;
    rc = op_phase_scan(&g, &imb_failed, &pub_failed, &pub_scanned);
    if (rc == 0 && pub_failed)
        op_report_pubfree(&g.pub);
    if (rc == 0 && print)
        rc = op_print_findings(&g.scan);
    else if (rc == 0)
        rc = op_phase_baseline(&g, imb_failed || pub_failed, pub_scanned);
    op_gate_free(&g);
    return rc;
}
