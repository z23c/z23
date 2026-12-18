/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: immutable per-SHA precheck worktrees, shared reader locks and
 * bounded LRU reaping. A ready tree never changes; creation and reaping require
 * the SHA's exclusive lock, while gate children hold its shared lock.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "lintc.h"
#include "precheck_base.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

enum { PT_MAX_TREES = 4 };

struct pt_candidate {
    int fd;
    char path[PATH_MAX];
    struct timespec age;
};

static int pt_join(char *dst, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n < 0 || (size_t)n >= cap ? -1 : 0;
}

static int pt_flock(int fd, int operation)
{
    while (flock(fd, operation) != 0) {
        if (errno == EINTR)
            continue;
        return -1;
    }
    return 0;
}

int precheck_base_lock_file(const char *path, int operation)
{
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    if (pt_flock(fd, operation) != 0) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    return fd;
}

static int pt_tree_lock(const char *cache, const char *sha, int operation)
{
    char name[96], path[PATH_MAX];
    int n = snprintf(name, sizeof name, "base-%s.lock", sha);
    if (n < 0 || (size_t)n >= sizeof name || pt_join(path, sizeof path, cache, name) != 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    /* Keep the lock inode stable across evictions. */
    return precheck_base_lock_file(path, operation);
}

static int pt_ready_path(const struct precheck_base *b, char *path, size_t cap)
{
    return pt_join(path, cap, b->tree, ".ready");
}

static bool pt_stamp_matches(const struct precheck_base *b, const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
    FILE *file = fopen(path, "r");
    if (!file)
        return false;
    char sha[sizeof b->sha];
    bool ok = fgets(sha, sizeof sha, file) && strcmp(sha, b->sha) == 0 &&
        fgetc(file) == EOF && !ferror(file);
    fclose(file);
    return ok;
}

/* A ready tree can outlive the linked Git metadata after external maintenance. */
static bool pt_ready(const struct precheck_base *b, const char *path)
{
    const char *head[] = { "rev-parse", "--verify", "HEAD", NULL };
    char sha[sizeof b->sha], gitpath[PATH_MAX + 8];
    struct stat st;
    return lstat(b->tree, &st) == 0 && S_ISDIR(st.st_mode) &&
        pt_stamp_matches(b, path) &&
        pt_join(gitpath, sizeof gitpath, b->tree, ".git") == 0 &&
        lstat(gitpath, &st) == 0 && S_ISREG(st.st_mode) &&
        precheck_base_git(b->tree, head, sha, sizeof sha) == 0 &&
        strcmp(sha, b->sha) == 0;
}

static void pt_unregister(const char *repo, const char *tree)
{
    const char *remove[] = { "worktree", "remove", "--force", tree, NULL };
    (void)precheck_base_git(repo, remove, NULL, 0);
}

static int pt_stamp(const struct precheck_base *b, const char *ready)
{
    struct stat st;
    if (lstat(ready, &st) == 0 || errno != ENOENT)
        return -1;
    char tmp[PATH_MAX + 24];
    if (snprintf(tmp, sizeof tmp, "%s.XXXXXX", ready) >= (int)sizeof tmp)
        return -1;
    int fd = mkstemp(tmp);
    if (fd < 0)
        return -1;
    size_t len = strlen(b->sha);
    bool ok = write(fd, b->sha, len) == (ssize_t)len;
    if (close(fd) == 0 && ok && rename(tmp, ready) == 0)
        return 0;
    unlink(tmp);
    return -1;
}

static int pt_populate(const struct precheck_base *b, const char *ready)
{
    const char *add[] = { "worktree", "add", "-q", "--detach", "--no-checkout",
                          b->tree, b->sha, NULL };
    const char *checkout[] = { "checkout", "-q", "-f", "--detach", b->sha, NULL };
    pt_unregister(b->repo, b->tree);
    struct stat st;
    if (rap_rm_rf(b->tree) != 0 || lstat(b->tree, &st) == 0 || errno != ENOENT ||
        precheck_base_git(b->repo, add, NULL, 0) != 0 ||
        precheck_base_git(b->tree, checkout, NULL, 0) != 0)
        return -1;
    if (pt_stamp(b, ready) == 0)
        return 0;
    pt_unregister(b->repo, b->tree);
    return -1;
}

bool precheck_base_valid_sha(const char *sha)
{
    size_t n = strlen(sha);
    if (n != 40 && n != 64)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isxdigit((unsigned char)sha[i]))
            return false;
    return true;
}

static bool pt_base_name(const char *name, const char **sha)
{
    if (strncmp(name, "base-", 5) != 0 || !precheck_base_valid_sha(name + 5))
        return false;
    *sha = name + 5;
    return true;
}

static bool pt_tree_dir(const char *cache, const char *name, char *path,
                        size_t cap, struct timespec *age)
{
    struct stat st;
    if (pt_join(path, cap, cache, name) != 0 || lstat(path, &st) != 0
        || !S_ISDIR(st.st_mode))
        return false;
    *age = st.st_mtim;
    char ready[PATH_MAX + 16];
    if (pt_join(ready, sizeof ready, path, ".ready") == 0
        && lstat(ready, &st) == 0 && S_ISREG(st.st_mode))
        *age = st.st_mtim;
    return true;
}

static int pt_count_trees(const char *cache)
{
    DIR *dir = opendir(cache);
    int count = 0;
    if (!dir)
        return 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        const char *sha;
        char path[PATH_MAX];
        struct timespec age;
        if (pt_base_name(entry->d_name, &sha)
            && pt_tree_dir(cache, entry->d_name, path, sizeof path, &age))
            count++;
    }
    closedir(dir);
    return count;
}

static bool pt_older(const struct pt_candidate *candidate, const char *path,
                     const struct timespec *age)
{
    if (candidate->fd < 0 || age->tv_sec != candidate->age.tv_sec)
        return candidate->fd < 0 || age->tv_sec < candidate->age.tv_sec;
    if (age->tv_nsec != candidate->age.tv_nsec)
        return age->tv_nsec < candidate->age.tv_nsec;
    return strcmp(path, candidate->path) < 0;
}

static void pt_oldest_unlocked(const char *cache, struct pt_candidate *candidate)
{
    DIR *dir = opendir(cache);
    if (!dir)
        return;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        const char *sha;
        char path[PATH_MAX];
        struct timespec age;
        if (!pt_base_name(entry->d_name, &sha)
            || !pt_tree_dir(cache, entry->d_name, path, sizeof path, &age)
            || !pt_older(candidate, path, &age))
            continue;
        int fd = pt_tree_lock(cache, sha, LOCK_EX | LOCK_NB);
        if (fd < 0)
            continue;
        /* A reader may have touched the stamp before we got the lock. */
        if (!pt_tree_dir(cache, entry->d_name, path, sizeof path, &age) ||
            !pt_older(candidate, path, &age)) {
            close(fd);
            continue;
        }
        if (candidate->fd >= 0)
            close(candidate->fd);
        candidate->fd = fd;
        candidate->age = age;
        snprintf(candidate->path, sizeof candidate->path, "%s", path);
    }
    closedir(dir);
}

/* Keep the global lock across selection and rename only. The per-SHA lock
 * protects both the tree and its Git registration during that handoff. */
static bool pt_reap_one(const struct precheck_base *b, const char *guard,
                        const char *pending)
{
    int reap = precheck_base_lock_file(guard, LOCK_EX | LOCK_NB);
    if (reap < 0)
        return false;
    /* Contenders signal before trying the guard. Clear their requests
     * before scanning so a concurrent publisher can request another pass. */
    if (unlink(pending) != 0 && errno != ENOENT) {
        close(reap);
        return false;
    }
    struct pt_candidate candidate = { .fd = -1 };
    if (pt_count_trees(b->cache) > PT_MAX_TREES)
        pt_oldest_unlocked(b->cache, &candidate);
    char scratch[PATH_MAX], moved[PATH_MAX];
    bool staged = candidate.fd >= 0 &&
        pt_join(scratch, sizeof scratch, b->cache, ".reap-XXXXXX") == 0 &&
        mkdtemp(scratch);
    bool evicted = staged && pt_join(moved, sizeof moved, scratch, "tree") == 0 &&
        rename(candidate.path, moved) == 0;
    close(reap);
    if (evicted)
        pt_unregister(b->repo, candidate.path);
    if (candidate.fd >= 0)
        close(candidate.fd);
    if (staged)
        (void)rap_rm_rf(scratch);
    return evicted || access(pending, F_OK) == 0;
}

void precheck_base_tree_reap(const struct precheck_base *b)
{
    if (pt_count_trees(b->cache) <= PT_MAX_TREES)
        return;
    char guard[PATH_MAX], pending[PATH_MAX];
    if (pt_join(guard, sizeof guard, b->cache, "reap.lock") != 0 ||
        pt_join(pending, sizeof pending, b->cache, "reap.pending") != 0)
        return;
    int fd = open(pending, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return;
    close(fd);
    while (pt_reap_one(b, guard, pending)) {
        /* Each pass checks the tree count and pending requests again. */
    }
}

static int pt_create(const struct precheck_base *b, const char *ready)
{
    int fd = pt_tree_lock(b->cache, b->sha, LOCK_EX | LOCK_NB);
    if (fd < 0)
        return errno == EWOULDBLOCK || errno == EAGAIN ? 0 : 1;
    int rc = 0;
    if (!pt_ready(b, ready)) {
        if (pt_populate(b, ready) != 0)
            rc = 2;
    }
    close(fd);
    return rc;
}

int precheck_base_tree_open(struct precheck_base *b)
{
    char name[80], ready[PATH_MAX + 8];
    snprintf(name, sizeof name, "base-%s", b->sha);
    if (pt_join(b->tree, sizeof b->tree, b->cache, name) != 0 ||
        pt_ready_path(b, ready, sizeof ready) != 0)
        return 2;
    for (;;) {
        int fd = pt_tree_lock(b->cache, b->sha, LOCK_SH);
        if (fd < 0)
            return 1;
        if (pt_ready(b, ready)) {
            if (utimensat(AT_FDCWD, ready, NULL, 0) != 0) {
                close(fd);
                return 2;
            }
            b->lock_fd = fd;
            precheck_base_tree_reap(b);
            return 0;
        }
        close(fd);
        /* Never queue an exclusive waiter behind active readers. Recheck
         * under SH because another process can win the handoff. */
        int rc = pt_create(b, ready);
        if (rc != 0)
            return rc;
    }
}
