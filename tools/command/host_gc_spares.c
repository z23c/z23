/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Retire the codeindex staging spare under its producer lock.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "command/host_gc_sweep.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include <stdbool.h>
#if defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int spare_dir(const char *path)
{
    if (!path || path[0] != '/') return -1;
    char *copy = strdup(path), *save = NULL;
    if (!copy) return -1;
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (char *p = strtok_r(copy, "/", &save); p && fd >= 0; p = strtok_r(NULL, "/", &save)) {
        if (!strcmp(p, ".") || !strcmp(p, "..")) { close(fd); fd = -1; break; }
        int next = openat(fd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(fd); fd = next;
    }
    free(copy);
    if (fd < 0) return -1;
    int next = openat(fd, ".codeindex", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(fd);
    struct stat st;
    if (next >= 0 && (fstat(next, &st) || st.st_uid != geteuid() || (st.st_mode & 0022))) {
        close(next); return -1;
    }
    return next;
}
static bool same_inode(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_size == b->st_size && a->st_nlink == b->st_nlink &&
        a->st_uid == b->st_uid && a->st_mode == b->st_mode &&
        a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
}
static bool owner_absent(int dir)
{
    struct stat st;
    return fstatat(dir, "owner.v1", &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
}
static bool private_file(const struct stat *st)
{
    return S_ISREG(st->st_mode) && st->st_uid == geteuid() &&
        st->st_nlink == 1 && !(st->st_mode & 0022);
}
static bool named_same(int dir, const char *name, const struct stat *st)
{
    struct stat named;
    return !fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) && same_inode(st, &named);
}
static bool directory_same(const char *checkout, const struct stat *original)
{
    struct stat current;
    int fd = spare_dir(checkout);
    if (fd < 0) return false;
    bool same = !fstat(fd, &current) && original->st_dev == current.st_dev && original->st_ino == current.st_ino;
    close(fd);
    return same;
}
static bool old_enough(const struct stat *st, int days)
{
    time_t now = platform_time_wall_time_t();
    return now != (time_t)-1 && st->st_mtime <= now && now - st->st_mtime >= (time_t)days * 86400;
}
static bool spare_checkout_valid(const char *checkout)
{
    /* realpath() may write PATH_MAX bytes: a symlink lengthens the result
     * past the input. A smaller buffer is a fortify error on glibc 2.39
     * and a stack overflow before it; host_gc_paths.c sizes its buffer
     * the same way. */
    char resolved[PATH_MAX], reason[128];
    struct host_gc_request req;
    if (!checkout || checkout[0] != '/' || !realpath(checkout, resolved) || strcmp(checkout, resolved) ||
        !host_gc_defaults(&req) || host_gc_path_protected(&req, "", checkout, reason, sizeof(reason))) return false;
    return host_gc_spare_checkout_git(checkout);
}
static bool spare_rechecked(const char *checkout, int dir, const struct stat *dir_st,
                            const struct stat *lock_st, const struct stat *before)
{
    return directory_same(checkout, dir_st) && owner_absent(dir) &&
        named_same(dir, "rebuild.lock", lock_st) && named_same(dir, "index.kv.spare", before);
}
static const char *spare_remove(int dir, bool apply, const struct stat *before, int64_t *bytes)
{
    if (before->st_blocks < 0 || (uint64_t)before->st_blocks > INT64_MAX / 512) return "size_overflow";
    *bytes = (int64_t)before->st_blocks * 512;
    if (!apply) return "eligible";
    if (unlinkat(dir, "index.kv.spare", 0)) { *bytes = 0; return "unlink_failed"; }
    return fsync(dir) ? "removed_sync_failed" : "removed";
}
static const char *spare_run(const char *checkout, int dir, int days, bool apply, int64_t *bytes)
{
    struct stat lock_st, before, dir_st;
    if (fstat(dir, &dir_st)) return "directory_unavailable";
    if (!owner_absent(dir)) return "owner_present";
    int lock = openat(dir, "rebuild.lock", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (lock < 0) return "lock_unavailable";
    const char *result = "lock_unavailable";
    if (fstat(lock, &lock_st) || !private_file(&lock_st) || flock(lock, LOCK_EX | LOCK_NB)) goto done;
    result = "lock_changed";
    if (!named_same(dir, "rebuild.lock", &lock_st)) goto done;
    result = "spare_unavailable";
    if (fstatat(dir, "index.kv.spare", &before, AT_SYMLINK_NOFOLLOW) || !private_file(&before) || before.st_size <= 0) goto done;
    result = "too_young";
    if (!old_enough(&before, days)) goto done;
    result = "changed";
    if (!spare_rechecked(checkout, dir, &dir_st, &lock_st, &before)) goto done;
    result = spare_remove(dir, apply, &before, bytes);
done:
    close(lock); return result;
}
#endif
bool host_gc_spare(const char *checkout, int days, bool apply, struct json_value *out)
{
#if defined(__linux__)
    if (days < 1 || days > 3650 || !spare_checkout_valid(checkout)) return false;
    int dir = spare_dir(checkout);
    if (dir < 0) return false;
    int64_t bytes = 0;
    const char *state = spare_run(checkout, dir, days, apply, &bytes);
    close(dir);
    return json_push_kv_str(out, "checkout", checkout) && json_push_kv_bool(out, "apply", apply) &&
        json_push_kv_int(out, "spare_age_days", days) && json_push_kv_str(out, "state", state) &&
        json_push_kv_int(out, "allocated_bytes", bytes);
#else
    (void)checkout; (void)days; (void)apply; (void)out; return false;
#endif
}
