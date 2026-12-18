/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 *
 * Single-pass POSIX directory walker and parallel search-root scanner for the
 * native C23 compiler-id accelerator. Reproduces GNU `find -L ... -printf
 * '%P\0%D:%i:%s:%T@:%C@:%m:%y:%l\0' | LC_ALL=C sort -z` and `find ... -type l`
 * target resolution byte-for-byte in one traversal per search root.
 */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "compiler_id_fast.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

bool cid_is_regular_file(const char *path)
{
    struct stat st;
    return path != nullptr && path[0] != '\0' &&
           stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

bool cid_is_directory(const char *path)
{
    struct stat st;
    return path != nullptr && path[0] != '\0' &&
           stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool readlink_missing_leaf(const char *path, char *out, size_t out_cap)
{
    size_t plen = strlen(path);
    while (plen > 1u && path[plen - 1u] == '/')
        plen--;
    char *copy = cid_strndup(path, plen, "cid_readlink_f");
    if (copy == nullptr)
        return false;
    char *slash = strrchr(copy, '/');
    const char *parent = ".";
    const char *leaf = copy;
    if (slash != nullptr) {
        parent = (slash == copy) ? "/" : copy;
        if (slash != copy)
            *slash = '\0';
        leaf = slash + 1;
    }
    if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
        free(copy);
        return false;
    }
    char *parent_real = realpath(parent, nullptr);
    if (parent_real == nullptr) {
        free(copy);
        return false;
    }
    int n = strcmp(parent_real, "/") == 0
        ? snprintf(out, out_cap, "/%s", leaf)
        : snprintf(out, out_cap, "%s/%s", parent_real, leaf);
    free(parent_real);
    free(copy);
    return n > 0 && (size_t)n < out_cap;
}

bool cid_readlink_f(const char *path, char *out, size_t out_cap)
{
    if (path == nullptr || path[0] == '\0' || out == nullptr || out_cap == 0)
        return false;
    char *resolved = realpath(path, nullptr);
    if (resolved != nullptr) {
        size_t n = strlen(resolved);
        bool ok = n < out_cap;
        if (ok)
            memcpy(out, resolved, n + 1u);
        free(resolved);
        return ok;
    }
    return errno == ENOENT ? readlink_missing_leaf(path, out, out_cap) : false;
}

/* ── Single-root DFS walker ──────────────────────────────────────────────── */

struct ancestor_id {
    dev_t dev;
    ino_t ino;
};

struct walk_ctx {
    struct cid_root_result *res;
    struct cid_buf arena;
    size_t *offsets;
    size_t off_count;
    size_t off_cap;
    struct ancestor_id *ancestors;
    size_t anc_count;
    size_t anc_cap;
};

static void walk_fail(struct walk_ctx *w, const char *fmt, const char *path)
{
    if (!w->res->failed) {
        w->res->failed = true;
        (void)snprintf(w->res->error_msg, sizeof w->res->error_msg, fmt,
                       path, strerror(errno));
    }
}

static bool walk_push_record(struct walk_ctx *w, const char *s, size_t len)
{
    if (w->off_count == w->off_cap) {
        size_t next = w->off_cap == 0 ? 1024u : w->off_cap * 2u;
        if (next < w->off_cap || next > SIZE_MAX / sizeof(size_t)) {
            w->res->failed = true;
            return false;
        }
        size_t *grown = zcl_realloc(w->offsets, next * sizeof(size_t),
                                    "cid_walk_offsets");
        if (grown == nullptr) {
            w->res->failed = true;
            return false;
        }
        w->offsets = grown;
        w->off_cap = next;
    }
    size_t off = w->arena.len;
    if (!cid_buf_append(&w->arena, s, len) || !cid_buf_append_c(&w->arena, 0)) {
        w->res->failed = true;
        return false;
    }
    w->offsets[w->off_count++] = off;
    return true;
}

static bool walk_emit_entry(struct walk_ctx *w, const char *rel_path,
                            const struct stat *st, char type_char,
                            const char *link_target)
{
    if (!walk_push_record(w, rel_path, strlen(rel_path)))
        return false;
    unsigned int perms = (unsigned int)(st->st_mode & 07777u);
    char meta_prefix[256];
    int n = snprintf(meta_prefix, sizeof meta_prefix,
                     "%" PRIu64 ":%" PRIu64 ":%" PRId64
                     ":%" PRId64 ".%09" PRId64 "0"
                     ":%" PRId64 ".%09" PRId64 "0"
                     ":%o:%c:",
                     (uint64_t)st->st_dev,
                     (uint64_t)st->st_ino,
                     (int64_t)st->st_size,
                     cid_mtime_sec(st), cid_mtime_nsec(st),
                     cid_ctime_sec(st), cid_ctime_nsec(st),
                     perms, type_char);
    if (n <= 0 || (size_t)n >= sizeof meta_prefix) {
        w->res->failed = true;
        return false;
    }
    size_t tlen = link_target != nullptr ? strlen(link_target) : 0u;
    if (w->off_count == w->off_cap) {
        size_t next = w->off_cap == 0 ? 1024u : w->off_cap * 2u;
        if (next < w->off_cap || next > SIZE_MAX / sizeof(size_t)) {
            w->res->failed = true;
            return false;
        }
        size_t *grown = zcl_realloc(w->offsets, next * sizeof(size_t),
                                    "cid_walk_offsets");
        if (grown == nullptr) {
            w->res->failed = true;
            return false;
        }
        w->offsets = grown;
        w->off_cap = next;
    }
    size_t off = w->arena.len;
    if (!cid_buf_append(&w->arena, meta_prefix, (size_t)n) ||
        (tlen > 0 && !cid_buf_append(&w->arena, link_target, tlen)) ||
        !cid_buf_append_c(&w->arena, 0)) {
        w->res->failed = true;
        return false;
    }
    w->offsets[w->off_count++] = off;
    return true;
}

static bool walk_add_symlink_target(struct cid_root_result *res,
                                    const char *target)
{
    if (res->symlink_target_count == res->symlink_target_cap) {
        size_t next = res->symlink_target_cap == 0 ? 64u : res->symlink_target_cap * 2u;
        if (next < res->symlink_target_cap || next > SIZE_MAX / sizeof(char *)) {
            res->failed = true;
            return false;
        }
        char **grown = zcl_realloc(res->symlink_targets, next * sizeof(char *),
                                   "cid_symlink_targets");
        if (grown == nullptr) {
            res->failed = true;
            return false;
        }
        res->symlink_targets = grown;
        res->symlink_target_cap = next;
    }
    char *copy = cid_strdup(target, "cid_symlink_target");
    if (copy == nullptr) {
        res->failed = true;
        return false;
    }
    res->symlink_targets[res->symlink_target_count++] = copy;
    return true;
}

static bool walk_is_ancestor(const struct walk_ctx *w, dev_t dev, ino_t ino)
{
    for (size_t i = 0; i < w->anc_count; i++) {
        if (w->ancestors[i].dev == dev && w->ancestors[i].ino == ino)
            return true;
    }
    return false;
}

static bool walk_push_ancestor(struct walk_ctx *w, dev_t dev, ino_t ino)
{
    if (w->anc_count == w->anc_cap) {
        size_t next = w->anc_cap == 0 ? 64u : w->anc_cap * 2u;
        if (next < w->anc_cap || next > SIZE_MAX / sizeof(*w->ancestors)) {
            w->res->failed = true;
            return false;
        }
        struct ancestor_id *grown = zcl_realloc(w->ancestors,
                                                next * sizeof(*w->ancestors),
                                                "cid_walk_ancestors");
        if (grown == nullptr) {
            w->res->failed = true;
            return false;
        }
        w->ancestors = grown;
        w->anc_cap = next;
    }
    w->ancestors[w->anc_count].dev = dev;
    w->ancestors[w->anc_count].ino = ino;
    w->anc_count++;
    return true;
}

static char *readlinkat_alloc(int dirfd, const char *name)
{
    size_t cap = 256u;
    for (;;) {
        char *buf = zcl_malloc(cap, "cid_readlinkat");
        if (buf == nullptr)
            return nullptr;
        ssize_t n = readlinkat(dirfd, name, buf, cap - 1u);
        if (n < 0) {
            free(buf);
            return nullptr;
        }
        if ((size_t)n < cap - 1u) {
            buf[n] = '\0';
            return buf;
        }
        free(buf);
        if (cap > 65536u)
            return nullptr;
        cap *= 2u;
    }
}

static char *join_rel(const char *prefix, const char *name)
{
    size_t plen = strlen(prefix);
    size_t nlen = strlen(name);
    if (plen == 0)
        return cid_strndup(name, nlen, "cid_rel_path");
    if (plen > SIZE_MAX - nlen - 2u)
        return nullptr;
    char *out = zcl_malloc(plen + nlen + 2u, "cid_rel_path");
    if (out == nullptr)
        return nullptr;
    memcpy(out, prefix, plen);
    out[plen] = '/';
    memcpy(out + plen + 1u, name, nlen);
    out[plen + nlen + 1u] = '\0';
    return out;
}

static char *join_full(const char *prefix, const char *name)
{
    size_t plen = strlen(prefix);
    size_t nlen = strlen(name);
    bool need_slash = plen == 0 || prefix[plen - 1u] != '/';
    size_t sep = need_slash ? 1u : 0u;
    if (plen > SIZE_MAX - nlen - sep - 1u)
        return nullptr;
    char *out = zcl_malloc(plen + sep + nlen + 1u, "cid_full_path");
    if (out == nullptr)
        return nullptr;
    memcpy(out, prefix, plen);
    if (need_slash)
        out[plen] = '/';
    memcpy(out + plen + sep, name, nlen);
    out[plen + sep + nlen] = '\0';
    return out;
}

static void walk_dir(struct walk_ctx *w, int dirfd, const char *rel_prefix,
                     const char *full_prefix, bool under_symlink_dir);

static void walk_descend(struct walk_ctx *w, int dirfd, const char *name,
                         const char *child_rel, const char *child_full,
                         dev_t dev, ino_t ino, bool under_symlink_dir)
{
    if (walk_is_ancestor(w, dev, ino))
        return;
    int subfd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (subfd < 0) {
        walk_fail(w, "could not open compiler search dir %s: %s", child_full);
        return;
    }
    if (!walk_push_ancestor(w, dev, ino)) {
        close(subfd);
        return;
    }
    walk_dir(w, subfd, child_rel, child_full, under_symlink_dir);
    w->anc_count--;
}

static void walk_handle_symlink(struct walk_ctx *w, int dirfd, const char *name,
                                const char *child_rel, const char *child_full,
                                const struct stat *lst, bool under_symlink_dir)
{
    if (!under_symlink_dir) {
        w->res->links_visited++;
        char *target_real = realpath(child_full, nullptr);
        if (target_real != nullptr) {
            if (cid_is_regular_file(target_real))
                (void)walk_add_symlink_target(w->res, target_real);
            free(target_real);
        }
    }
    struct stat st;
    if (fstatat(dirfd, name, &st, 0) != 0) {
        if (errno != ENOENT && errno != ENOTDIR) {
            walk_fail(w, "could not follow compiler search symlink %s: %s",
                      child_full);
            return;
        }
        char *raw_target = readlinkat_alloc(dirfd, name);
        if (raw_target == nullptr) {
            walk_fail(w, "could not readlink compiler search entry %s: %s",
                      child_full);
            return;
        }
        (void)walk_emit_entry(w, child_rel, lst, 'l', raw_target);
        free(raw_target);
        return;
    }
    if (S_ISREG(st.st_mode)) {
        w->res->files_visited++;
        (void)walk_emit_entry(w, child_rel, &st, 'f', nullptr);
    } else if (S_ISDIR(st.st_mode)) {
        walk_descend(w, dirfd, name, child_rel, child_full,
                     st.st_dev, st.st_ino, true);
    }
}

static void walk_entry(struct walk_ctx *w, int dirfd, const char *name,
                       const char *rel_prefix, const char *full_prefix,
                       bool under_symlink_dir)
{
    char *child_rel = join_rel(rel_prefix, name);
    char *child_full = join_full(full_prefix, name);
    if (child_rel == nullptr || child_full == nullptr) {
        free(child_rel);
        free(child_full);
        w->res->failed = true;
        return;
    }
    struct stat lst;
    if (fstatat(dirfd, name, &lst, AT_SYMLINK_NOFOLLOW) != 0) {
        walk_fail(w, "could not stat compiler search entry %s: %s", child_full);
    } else if (S_ISREG(lst.st_mode)) {
        w->res->files_visited++;
        (void)walk_emit_entry(w, child_rel, &lst, 'f', nullptr);
    } else if (S_ISDIR(lst.st_mode)) {
        walk_descend(w, dirfd, name, child_rel, child_full,
                     lst.st_dev, lst.st_ino, under_symlink_dir);
    } else if (S_ISLNK(lst.st_mode)) {
        walk_handle_symlink(w, dirfd, name, child_rel, child_full,
                            &lst, under_symlink_dir);
    }
    free(child_rel);
    free(child_full);
}

static void walk_dir(struct walk_ctx *w, int dirfd, const char *rel_prefix,
                     const char *full_prefix, bool under_symlink_dir)
{
    DIR *dir = fdopendir(dirfd);
    if (dir == nullptr) {
        walk_fail(w, "could not inventory compiler search root %s: %s", full_prefix);
        close(dirfd);
        return;
    }
    while (!w->res->failed) {
        errno = 0;
        struct dirent *ent = readdir(dir);
        if (ent == nullptr) {
            if (errno != 0)
                walk_fail(w, "could not read compiler search root %s: %s",
                          full_prefix);
            break;
        }
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;
        walk_entry(w, dirfd, name, rel_prefix, full_prefix, under_symlink_dir);
    }
    closedir(dir);
}

static void walk_one_root(const char *root_spelling, struct cid_root_result *res)
{
    memset(res, 0, sizeof(*res));
    cid_buf_init(&res->sorted_inventory);
    res->root_spelling = cid_strdup(root_spelling, "cid_root_spelling");
    if (res->root_spelling == nullptr) {
        res->failed = true;
        return;
    }
    char resolved[CID_PATH_CAP];
    if (!cid_readlink_f(root_spelling, resolved, sizeof resolved) ||
        !cid_is_directory(resolved)) {
        res->skipped = true;
        return;
    }
    res->resolved_path = cid_strdup(resolved, "cid_root_resolved");
    if (res->resolved_path == nullptr) {
        res->failed = true;
        return;
    }
    int root_fd = open(resolved, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        res->failed = true;
        (void)snprintf(res->error_msg, sizeof res->error_msg,
                       "could not open compiler search root %.256s: %.128s",
                       resolved, strerror(errno));
        return;
    }
    struct stat root_st;
    if (fstat(root_fd, &root_st) != 0) {
        res->failed = true;
        (void)snprintf(res->error_msg, sizeof res->error_msg,
                       "could not stat compiler search root %.256s: %.128s",
                       resolved, strerror(errno));
        close(root_fd);
        return;
    }

    struct walk_ctx w;
    memset(&w, 0, sizeof w);
    w.res = res;
    cid_buf_init(&w.arena);
    if (walk_push_ancestor(&w, root_st.st_dev, root_st.st_ino))
        walk_dir(&w, root_fd, "", resolved, false);
    else
        close(root_fd);

    if (!res->failed && w.off_count > 0) {
        const char **ptrs = zcl_malloc(w.off_count * sizeof(const char *),
                                       "cid_sort_ptrs");
        if (ptrs == nullptr) {
            res->failed = true;
        } else {
            const char *base = (const char *)w.arena.data;
            for (size_t i = 0; i < w.off_count; i++)
                ptrs[i] = base + w.offsets[i];
            cid_sort_cstrs(ptrs, w.off_count);
            if (cid_buf_reserve(&res->sorted_inventory, w.arena.len)) {
                for (size_t i = 0; i < w.off_count; i++) {
                    if (!cid_buf_append_str0(&res->sorted_inventory, ptrs[i])) {
                        res->failed = true;
                        break;
                    }
                }
            } else {
                res->failed = true;
            }
            free(ptrs);
        }
    }

    cid_buf_free(&w.arena);
    free(w.offsets);
    free(w.ancestors);
}

void cid_root_result_free(struct cid_root_result *r)
{
    free(r->root_spelling);
    free(r->resolved_path);
    cid_buf_free(&r->sorted_inventory);
    for (size_t i = 0; i < r->symlink_target_count; i++)
        free(r->symlink_targets[i]);
    free(r->symlink_targets);
    memset(r, 0, sizeof(*r));
}

struct parallel_walk_job {
    char **roots;
    size_t root_count;
    struct cid_root_result *results;
    pthread_mutex_t mu;
    size_t next_idx;
};

static void *walk_worker_fn(void *arg)
{
    struct parallel_walk_job *job = arg;
    for (;;) {
        pthread_mutex_lock(&job->mu);
        size_t idx = job->next_idx;
        if (idx < job->root_count)
            job->next_idx++;
        pthread_mutex_unlock(&job->mu);
        if (idx >= job->root_count)
            break;
        walk_one_root(job->roots[idx], &job->results[idx]);
    }
    return nullptr;
}

bool cid_walk_search_roots_parallel(char **roots, size_t root_count,
                                    struct cid_root_result *results,
                                    char *err_out, size_t err_cap)
{
    if (root_count == 0)
        return true;
    if (root_count == 1u) {
        walk_one_root(roots[0], &results[0]);
        if (results[0].failed) {
            (void)snprintf(err_out, err_cap, "%s",
                           results[0].error_msg[0] != '\0'
                               ? results[0].error_msg
                               : "could not inventory compiler search root");
            return false;
        }
        return true;
    }

    struct parallel_walk_job job = {
        .roots = roots,
        .root_count = root_count,
        .results = results,
        .next_idx = 0,
    };
    if (pthread_mutex_init(&job.mu, nullptr) != 0) {
        for (size_t i = 0; i < root_count; i++)
            walk_one_root(roots[i], &results[i]);
    } else {
        size_t nthreads = root_count < 8u ? root_count : 8u;
        pthread_t threads[8];
        size_t spawned = 0;
        for (size_t i = 0; i < nthreads; i++) {
            /* raw-pthread-ok: standalone bootstrap tool; bounded workers joined below */
            if (pthread_create(&threads[spawned], nullptr, walk_worker_fn, &job) == 0)
                spawned++;
        }
        if (spawned == 0)
            walk_worker_fn(&job);
        for (size_t i = 0; i < spawned; i++)
            (void)pthread_join(threads[i], nullptr);
        pthread_mutex_destroy(&job.mu);
    }

    for (size_t i = 0; i < root_count; i++) {
        if (results[i].failed) {
            (void)snprintf(err_out, err_cap, "%s",
                           results[i].error_msg[0] != '\0'
                               ? results[i].error_msg
                               : "could not inventory compiler search root");
            return false;
        }
    }
    return true;
}

/* ── Bounded parallel compiler probe runner ──────────────────────────────── */

bool cid_probe_output_is_transient(const struct cid_buf *b)
{
    if (b->len == 0)
        return false;
    const char *s = (const char *)b->data;
    return strstr(s, "Resource temporarily unavailable") != nullptr ||
           strstr(s, "Cannot allocate memory") != nullptr ||
           strstr(s, "fork:") != nullptr ||
           strstr(s, "cannot execute") != nullptr;
}

static void strip_trailing_newlines(struct cid_buf *b)
{
    while (b->len > 0 && b->data[b->len - 1u] == '\n')
        b->len--;
    if (b->data != nullptr && b->len < b->cap)
        b->data[b->len] = '\0';
}

static void close_pipe_pair(int p[2])
{
    if (p[0] >= 0)
        close(p[0]);
    if (p[1] >= 0)
        close(p[1]);
}

[[noreturn]] static void exec_probe_child(char **argv, int out_pipe[2],
                                          int err_pipe[2], bool combine_stderr)
{
    int devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
        (void)dup2(devnull, STDIN_FILENO);
        if (devnull > STDERR_FILENO)
            close(devnull);
    }
    (void)dup2(out_pipe[1], STDOUT_FILENO);
    (void)dup2(combine_stderr ? out_pipe[1] : err_pipe[1], STDERR_FILENO);
    close_pipe_pair(out_pipe);
    close_pipe_pair(err_pipe);
    execvp(argv[0], argv);
    _exit(errno == ENOENT ? 127 : 126);
}

static char **build_probe_argv(const struct cid_probe_job *j)
{
    size_t total = j->base_argc + j->extra_argc;
    char **argv = zcl_malloc((total + 1u) * sizeof(char *), "cid_probe_argv");
    if (argv == nullptr)
        return nullptr;
    for (size_t i = 0; i < j->base_argc; i++)
        argv[i] = j->base_argv[i];
    for (size_t i = 0; i < j->extra_argc; i++)
        argv[j->base_argc + i] = (char *)j->extra[i];
    argv[total] = nullptr;
    return argv;
}

static void launch_probe(struct cid_probe_job *j)
{
    j->pid = -1;
    j->fd_out = -1;
    j->fd_err = -1;
    j->rc = -1;
    cid_buf_init(&j->out);
    cid_buf_init(&j->err);
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (pipe(out_pipe) != 0 || (!j->combine_stderr && pipe(err_pipe) != 0)) {
        close_pipe_pair(out_pipe);
        close_pipe_pair(err_pipe);
        j->spawn_failed = true;
        return;
    }
    char **argv = build_probe_argv(j);
    if (argv == nullptr) {
        close_pipe_pair(out_pipe);
        close_pipe_pair(err_pipe);
        j->spawn_failed = true;
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        free(argv);
        close_pipe_pair(out_pipe);
        close_pipe_pair(err_pipe);
        j->spawn_failed = true;
        return;
    }
    if (pid == 0)
        exec_probe_child(argv, out_pipe, err_pipe, j->combine_stderr);
    free(argv);
    close(out_pipe[1]);
    (void)fcntl(out_pipe[0], F_SETFD, FD_CLOEXEC);
    j->fd_out = out_pipe[0];
    if (!j->combine_stderr) {
        close(err_pipe[1]);
        (void)fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC);
        j->fd_err = err_pipe[0];
    }
    j->pid = pid;
}

static void drain_pipe_fd(int *fd, struct cid_buf *buf, bool *failed)
{
    unsigned char tmp[8192];
    ssize_t n = read(*fd, tmp, sizeof tmp);
    if (n > 0) {
        if (!cid_buf_append(buf, tmp, (size_t)n)) {
            *failed = true;
            close(*fd);
            *fd = -1;
        }
    } else if (n == 0) {
        close(*fd);
        *fd = -1;
    } else if (errno != EINTR && errno != EAGAIN) {
        *failed = true;
        close(*fd);
        *fd = -1;
    }
}

static void finish_probe_buf(struct cid_buf *b, bool *failed)
{
    if (b->oom || !cid_buf_append_c(b, 0)) {
        *failed = true;
        return;
    }
    if (b->len > 0)
        b->len--;
    strip_trailing_newlines(b);
}

static void poll_active_probes(struct cid_probe_job *jobs, size_t launched)
{
    struct pollfd pfds[24];
    struct cid_probe_job *pjobs[24];
    bool is_err[24];
    nfds_t nfds = 0;
    for (size_t i = 0; i < launched; i++) {
        struct cid_probe_job *j = &jobs[i];
        if (j->pid < 0)
            continue;
        if (j->fd_out >= 0) {
            pfds[nfds] = (struct pollfd){.fd = j->fd_out, .events = POLLIN};
            pjobs[nfds] = j;
            is_err[nfds++] = false;
        }
        if (j->fd_err >= 0) {
            pfds[nfds] = (struct pollfd){.fd = j->fd_err, .events = POLLIN};
            pjobs[nfds] = j;
            is_err[nfds++] = true;
        }
    }
    if (nfds == 0 || poll(pfds, nfds, -1) <= 0)
        return;
    for (nfds_t k = 0; k < nfds; k++) {
        short rev = pfds[k].revents;
        if ((rev & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0)
            continue;
        int *fdp = is_err[k] ? &pjobs[k]->fd_err : &pjobs[k]->fd_out;
        if (rev & POLLNVAL) {
            pjobs[k]->spawn_failed = true;
            *fdp = -1;
            continue;
        }
        drain_pipe_fd(fdp, is_err[k] ? &pjobs[k]->err : &pjobs[k]->out,
                      &pjobs[k]->spawn_failed);
    }
}

static size_t reap_ready_probes(struct cid_probe_job *jobs, size_t launched)
{
    size_t reaped = 0;
    for (size_t i = 0; i < launched; i++) {
        struct cid_probe_job *j = &jobs[i];
        if (j->pid < 0 || j->fd_out >= 0 || j->fd_err >= 0)
            continue;
        int status = 0;
        pid_t got;
        do {
            got = waitpid(j->pid, &status, 0);
        } while (got < 0 && errno == EINTR);
        if (got == j->pid && WIFEXITED(status))
            j->rc = WEXITSTATUS(status);
        else if (got == j->pid && WIFSIGNALED(status))
            j->rc = 128 + WTERMSIG(status);
        else
            j->rc = 1;
        j->pid = -1;
        reaped++;
        finish_probe_buf(&j->out, &j->spawn_failed);
        finish_probe_buf(&j->err, &j->spawn_failed);
    }
    return reaped;
}

void cid_run_probes_wave(struct cid_probe_job *jobs, size_t count, size_t max_conc)
{
    size_t launched = 0;
    size_t active = 0;
    if (max_conc == 0)
        max_conc = 1u;
    if (max_conc > 12u)
        max_conc = 12u;
    while (launched < count || active > 0) {
        while (launched < count && active < max_conc) {
            launch_probe(&jobs[launched]);
            if (jobs[launched].pid >= 0)
                active++;
            launched++;
        }
        if (active == 0)
            break;
        poll_active_probes(jobs, launched);
        active -= reap_ready_probes(jobs, launched);
    }
}
