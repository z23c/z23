/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.land driver self-upgrade -- a content-addressed slot per
 *          commit, a decision compare beside the current driver, and an
 *          atomic pointer switch with rollback. Default OFF.
 *
 * DESIGN
 *
 * Problem. The land queue's driver is a z23-dev build an operator pinned by
 * hand (a systemd drop-in names the binary). A landed fix to the driver's own
 * logic (rebase, train, push) does not run until someone upgrades it, and an
 * old driver once missed a landed fix and failed rows on .merge_file_* temps.
 *
 * Shape. Everything lives under one root the caller names (the state root's
 * land directory):
 *     slots/<40-hex sha>/z23-dev   immutable build of that commit's main
 *     current                      symlink to the binary the unit execs
 *     upgrade.state                candidate, agree count, last row, previous, trial
 * A slot path holds the commit sha, so a path names exactly one build. An
 * existing slot is never rewritten. A slot appears by rename.
 *
 * Trigger. After a landing, the caller asks touches_driver() of the landed
 * diff's path list; only a diff of tools/command/native_dev_land*.c or
 * tools/dev/dev_land* starts a candidate. The caller builds the new main's
 * z23-dev (devbuild) and slot_install()s it. Building is not done here.
 *
 * Compare. On the next row, observe() runs the current binary and the
 * candidate on the same read-only decision args and compares typed stable
 * decision fields and the full row digest. Neither run mutates a queue, a worktree
 * or a remote: the decision mode the args select must be read-only, and the
 * driver keeps acting through the current binary alone. A launch failure, a
 * nonzero exit, an empty output or a difference is a DISAGREE and resets the
 * agree count to zero (fail closed: no evidence is never agreement). A change
 * of candidate sha also resets it. A sequence counts only once and must
 * exceed the candidate's previous high-water mark.
 *
 * Switch. After need_rows consecutive agreeing rows the pointer is replaced
 * with symlink-at-temp-name then rename(2), which is atomic: an exec sees the
 * old target or the new one, never neither. The previous target is recorded
 * and the candidate becomes the "trial".
 *
 * Rollback. row_result() is told how the first row under the switched
 * pointer ended. A failed row restores the previous target (or removes the
 * pointer when none existed, so the unit's pinned binary runs); a good row
 * confirms the switch. Either way the trial ends.
 *
 * Off. zcl_land_selfupgrade_enabled() is true only for
 * ZCL_LAND_SELFUPGRADE=1. With it unset the land path calls none of this, so
 * how rows are proven and pushed is unchanged.
 *
 * Not here (follow-up): the post-landing hook that builds and installs the
 * slot, and the unit exec'ing
 * <root>/current.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "command/native_dev_land_selfupgrade.h"

#include "base/hex.h"
#include "json/json.h"
#include "platform/positioned_file.h"
#include "sha3/sha3.h"
#include "util/path_util.h"
#include "util/spawn.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>

#define SU_OUT_MAX 8192
#define SU_TIMEOUT_MS 20000
#define SU_SHA_LEN 40

struct su_state {
    char candidate[SU_SHA_LEN + 1];
    char candidate_identity[65];
    int matches;
    long long last_seq;
    char previous[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    char trial[SU_SHA_LEN + 1];
    long long trial_seq;
    char trial_row[65];
};
#endif

bool zcl_land_selfupgrade_enabled(void)
{
#if defined(_WIN32)
    return false;
#else
    const char *v = getenv(ZCL_LAND_SELFUPGRADE_ENV);
    return v && strcmp(v, "1") == 0;
#endif
}

bool zcl_land_selfupgrade_touches_driver(const char *paths)
{
#if defined(_WIN32)
    (void)paths;
    return false;
#else
    static const char *const pre[] = {"tools/command/native_dev_land",
                                      "tools/dev/dev_land"};
    const char *p = paths;
    while (p && *p) {
        for (size_t i = 0; i < sizeof(pre) / sizeof(pre[0]); i++)
            if (strncmp(p, pre[i], strlen(pre[i])) == 0)
                return true;
        p = strchr(p, '\n');
        if (p)
            p++;
    }
    return false;
#endif
}

#if !defined(_WIN32)
static bool su_sha_ok(const char *sha)
{
    return zcl_is_lower_hex(sha, SU_SHA_LEN);
}

/* Callers supply validated or locally encoded 64-byte SHA3-256 hex strings. */
static bool su_digest_equal(const char *a, const char *b)
{
    volatile unsigned diff = 0;
    for (size_t i = 0; i < 64; i++)
        diff = diff | ((unsigned char)a[i] ^ (unsigned char)b[i]);
    return diff == 0;
}

#if defined(ZCL_TESTING)
static _Thread_local bool g_su_test_finish_sync_failure;
static _Thread_local bool g_su_test_finishing;
static _Thread_local bool g_su_test_trial_sync_failure;

void zcl_land_selfupgrade_test_trial_sync_failure(bool fail)
{
    g_su_test_trial_sync_failure = fail;
}

void zcl_land_selfupgrade_test_finish_sync_failure(bool fail)
{
    g_su_test_finish_sync_failure = fail;
}
#endif

static bool su_refuse(const char *code)
{
    fprintf(stderr, "{\"event\":\"land.selfupgrade.refused\",\"code\":\"%s\"}\n", code);
    return false;
}

static bool su_path_canonical(const char *path)
{
    char resolved[PATH_MAX];
    return path && path[0] == '/' && !strpbrk(path, "\r\n") &&
        realpath(path, resolved) && strcmp(path, resolved) == 0;
}

static bool su_dir_safe(const char *path)
{
    struct stat st;
    return su_path_canonical(path) &&
        lstat(path, &st) == 0 && S_ISDIR(st.st_mode) &&
        st.st_uid == geteuid() && !(st.st_mode & (S_IWGRP | S_IWOTH));
}

static bool su_parent_path(const char *path, char parent[ZCL_LAND_SELFUPGRADE_PATH_MAX])
{
    if (!path || path[0] != '/' || strpbrk(path, "\r\n")) return false;
    const char *end = strrchr(path, '/');
    size_t n = (size_t)(end - path);
    if (!end[1] || !strcmp(end + 1, ".") || !strcmp(end + 1, "..") ||
        n >= ZCL_LAND_SELFUPGRADE_PATH_MAX) return false;
    if (!n) n = 1;
    memcpy(parent, path, n);
    parent[n] = '\0';
    return true;
}

static bool su_ensure_dir(const char *path)
{
    char parent[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (su_dir_safe(path)) return true;
    if (!su_parent_path(path, parent) || !su_dir_safe(parent)) return false;
    return (mkdir(path, 0700) == 0 || errno == EEXIST) && su_dir_safe(path);
}

static int su_open_regular_at(int dirfd, const char *path)
{
    int fd = openat(dirfd, path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        !(st.st_mode & (S_IWGRP | S_IWOTH))) return fd;
    if (close(fd) != 0) su_refuse("file_close_failed");
    errno = EINVAL;
    return -1;
}

static int su_open_regular(const char *path)
{
    return su_open_regular_at(AT_FDCWD, path);
}

static bool su_unlink(const char *path)
{
    return unlink(path) == 0 || errno == ENOENT || su_refuse("file_cleanup_failed");
}

static bool su_executable(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && st.st_size > 0 && (st.st_mode & S_IXUSR);
}

static bool su_slot_dir_safe(const char *dir)
{
    char slots[ZCL_LAND_SELFUPGRADE_PATH_MAX], root[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    return su_dir_safe(dir) && su_parent_path(dir, slots) && su_dir_safe(slots) &&
        su_parent_path(slots, root) && su_dir_safe(root);
}

static bool su_owned_directory(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && st.st_uid == geteuid() &&
        !(st.st_mode & (S_IWGRP | S_IWOTH));
}

/* Walk from / so every lookup uses an already opened parent. The upgrade
 * root and both directories below it must have safe ownership and mode. */
static int su_open_slot_parent(char *parent, size_t root_len)
{
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open("/", flags);
    char *cursor;
    for (char *part = strtok_r(parent, "/", &cursor); part && fd >= 0;
         part = strtok_r(NULL, "/", &cursor)) {
        int next = openat(fd, part, flags);
        if (close(fd) != 0) su_refuse("slot_directory_close_failed");
        fd = next;
        if (fd >= 0 && (size_t)(part - parent) + strlen(part) >= root_len &&
            !su_owned_directory(fd)) {
            if (close(fd) != 0) su_refuse("slot_directory_close_failed");
            return -1;
        }
    }
    return fd;
}

static int su_open_slot(const char *path)
{
    char parent[ZCL_LAND_SELFUPGRADE_PATH_MAX], slots[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    char root[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!su_parent_path(path, parent) || !su_path_canonical(parent) ||
        !su_parent_path(parent, slots) || !su_parent_path(slots, root)) return -1;
    int dirfd = su_open_slot_parent(parent, strlen(root));
    if (dirfd < 0) return -1;
    int fd = su_open_regular_at(dirfd, strrchr(path, '/') + 1);
    if (close(dirfd) != 0) su_refuse("slot_directory_close_failed");
    if (fd < 0 || su_executable(fd)) return fd;
    if (close(fd) != 0) su_refuse("slot_close_failed");
    return -1;
}

static bool su_file_snapshot(int fd, struct platform_positioned_file_snapshot *snapshot)
{
    /* View the already opened POSIX descriptor without taking ownership. */
    const struct platform_positioned_file file = {.native = (uintptr_t)fd};
    return platform_positioned_file_snapshot(&file, snapshot);
}

static bool su_path_matches(const char *path,
                            const struct platform_positioned_file_snapshot *expected)
{
    int fd = su_open_slot(path);
    if (fd < 0) return false;
    struct platform_positioned_file_snapshot current;
    bool matches = !expected || (su_file_snapshot(fd, &current) &&
        platform_positioned_file_snapshot_equal(expected, &current));
    return close(fd) == 0 && matches;
}

static bool su_temp_name(const char *path, char *tmp, size_t cap)
{
    int n = snprintf(tmp, cap, "%s.XXXXXX", path);
    return n >= 0 && (size_t)n < cap;
}

static bool su_sync_directory(const char *root)
{
    int fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    return ok;
}

/* The file and its containing directory must both survive a restart. */
static bool su_publish_file(FILE *file, const char *tmp, const char *path,
                            const char *root, bool replace, bool *published)
{
    bool ok = fflush(file) == 0 && fsync(fileno(file)) == 0;
    if (fclose(file) != 0) ok = false;
    if (!ok || (replace ? rename(tmp, path) : link(tmp, path)) != 0) {
        su_unlink(tmp);
        return su_refuse("metadata_publish_failed");
    }
    if (published) *published = true;
    if (!replace && !su_unlink(tmp)) return false;
#if defined(ZCL_TESTING)
    /* The rename happened: deliberately model uncertain durability, not a
     * clean refusal before mutation. Only the finish call enables this seam. */
    if (g_su_test_finishing && g_su_test_finish_sync_failure) return false;
    if (published && g_su_test_trial_sync_failure)
        return su_refuse("metadata_sync_failed");
#endif
    return su_sync_directory(root) || su_refuse("metadata_sync_failed");
}
#endif

bool zcl_land_selfupgrade_slot_path(const char *root, const char *sha,
                                    char *out, size_t cap)
{
#if defined(_WIN32)
    (void)root; (void)sha; (void)out; (void)cap;
    return false;
#else
    if (!root || root[0] != '/' || !out || !cap || !su_sha_ok(sha))
        return false;
    int n = snprintf(out, cap, "%s/slots/%s/z23-dev", root, sha);
    return n > 0 && (size_t)n < cap;
#endif
}

#if !defined(_WIN32)
static bool su_slot_dir(const char *root, const char *sha, char *dir, size_t cap)
{
    char path[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!zcl_land_selfupgrade_slot_path(root, sha, path, sizeof(path))) return false;
    *strrchr(path, '/') = '\0';
    int n = snprintf(dir, cap, "%s", path);
    return n > 0 && (size_t)n < cap;
}

static bool su_slot_directories(const char *root, const char *sha,
    char dir[ZCL_LAND_SELFUPGRADE_PATH_MAX], char path[ZCL_LAND_SELFUPGRADE_PATH_MAX])
{
    char slots[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    return zcl_path_join(slots, sizeof(slots), root, "slots") &&
        su_slot_dir(root, sha, dir, ZCL_LAND_SELFUPGRADE_PATH_MAX) &&
        zcl_land_selfupgrade_slot_path(root, sha, path, ZCL_LAND_SELFUPGRADE_PATH_MAX) &&
        su_ensure_dir(root) && su_ensure_dir(slots) && su_sync_directory(root) &&
        su_ensure_dir(dir) && su_sync_directory(slots);
}

static ssize_t su_pread(int fd, void *buf, size_t len, off_t offset)
{
    ssize_t n;
    do { n = pread(fd, buf, len, offset); } while (n < 0 && errno == EINTR);
    return n;
}

static bool su_same_fd(int a, int b)
{
    char left[8192], right[8192];
    for (off_t at = 0;;) {
        ssize_t n = su_pread(a, left, sizeof(left), at);
        if (n < 0 || su_pread(b, right, sizeof(right), at) != n ||
            memcmp(left, right, (size_t)n)) return false;
        if (!n) return at > 0;
        at += n;
    }
}

static bool su_write_bytes(int fd, const char *bytes, size_t len)
{
    while (len) {
        ssize_t n = write(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes += n;
        len -= (size_t)n;
    }
    return true;
}

static bool su_copy_image(int source, int target, mode_t mode)
{
    char buf[8192];
    for (off_t at = 0;;) {
        ssize_t n = su_pread(source, buf, sizeof(buf), at);
        if (n < 0) return false;
        if (!n) break;
        if (!su_write_bytes(target, buf, (size_t)n)) return false;
        at += n;
    }
    return su_same_fd(source, target) && fchmod(target, mode) == 0 && fsync(target) == 0;
}

static bool su_image_sha3(int fd, char out[65]);

/* A verified legacy install may repair an explicitly detected empty slot. */
static bool su_publish_slot(const char *path, const char *dir, int source,
                            const char *digest, bool replace_empty)
{
    char tmp[ZCL_LAND_SELFUPGRADE_PATH_MAX + 16];
    if (!su_temp_name(path, tmp, sizeof(tmp))) return su_refuse("slot_path_too_long");
    int target = mkstemp(tmp);
    if (target < 0) return su_refuse("slot_stage_failed");
    char actual[65];
    bool ok = su_copy_image(source, target, digest ? 0755 : 0500);
    if (ok && digest) ok = su_image_sha3(target, actual) && su_digest_equal(actual, digest);
    if (close(target) != 0) ok = false;
    if (ok) ok = (replace_empty ? rename(tmp, path) : link(tmp, path)) == 0;
    if (!su_unlink(tmp)) ok = false;
    return (ok && su_sync_directory(dir)) || su_refuse("slot_publish_failed");
}

static bool su_legacy_digest_read(const char *dir, char digest[65])
{
    char path[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!zcl_path_join(path, sizeof(path), dir, "image.sha3")) {
        errno = ENAMETOOLONG;
        return false;
    }
    int fd = su_open_regular(path);
    if (fd < 0) return false;
    char wire[65];
    ssize_t n = su_pread(fd, wire, sizeof(wire), 0);
    if (close(fd) == 0 && n == 64) {
        wire[64] = '\0';
        if (zcl_is_lower_hex(wire, 64)) {
            memcpy(digest, wire, sizeof(wire));
            return true;
        }
    }
    errno = EINVAL;
    return false;
}

static bool su_legacy_digest_write(const char *dir, const char *digest)
{
    char path[ZCL_LAND_SELFUPGRADE_PATH_MAX], tmp[ZCL_LAND_SELFUPGRADE_PATH_MAX + 16];
    if (!zcl_path_join(path, sizeof(path), dir, "image.sha3") ||
        !su_temp_name(path, tmp, sizeof(tmp))) return su_refuse("slot_digest_path_unsafe");
    int fd = mkstemp(tmp);
    if (fd < 0) return su_refuse("slot_digest_stage_failed");
    FILE *file = fdopen(fd, "w");
    if (!file) {
        if (close(fd) != 0) su_refuse("slot_digest_close_failed");
        su_unlink(tmp);
        return su_refuse("slot_digest_stream_failed");
    }
    if (fwrite(digest, 1, 64, file) == 64) return su_publish_file(file, tmp, path, dir, false, NULL);
    if (fclose(file) != 0) su_refuse("slot_digest_close_failed");
    su_unlink(tmp);
    return su_refuse("slot_digest_write_failed");
}

static bool su_legacy_digest_matches(const char *dir, const char *expected, bool *recorded)
{
    char actual[65];
    *recorded = su_legacy_digest_read(dir, actual);
    if (!*recorded) return errno == ENOENT || su_refuse("slot_digest_record_invalid");
    return su_digest_equal(expected, actual) || su_refuse("slot_digest_record_mismatch");
}

static bool su_slot_inactive(const char *root, const char *path)
{
    char current[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!zcl_land_selfupgrade_pointer_read(root, current, sizeof(current))) return errno == ENOENT;
    return strcmp(current, path) != 0;
}

static bool su_install_slot_file(const char *root, const char *dir, const char *path,
                                 int source, const char *digest, bool recorded)
{
    int existing = su_open_regular(path);
    if (existing < 0) {
        if (errno != ENOENT) return su_refuse("slot_open_refused");
        if (digest && !recorded && !su_slot_inactive(root, path))
            return su_refuse("active_slot_repair_refused");
        return su_publish_slot(path, dir, source, digest, false);
    }
    struct stat st;
    bool empty = digest && fstat(existing, &st) == 0 && st.st_size == 0;
    bool same = !empty && su_executable(existing) && su_same_fd(source, existing);
    if (close(existing) != 0) return su_refuse("slot_close_failed");
    if (empty) return (recorded || su_slot_inactive(root, path)) ?
        su_publish_slot(path, dir, source, digest, true) : su_refuse("active_slot_repair_refused");
    return same || su_refuse("slot_image_mismatch");
}

static bool su_slot_digest(const char *path, char out[65],
                           struct platform_positioned_file_snapshot *verified);

static bool su_install_slot(const char *root, const char *sha, int source, const char *digest)
{
    char dir[ZCL_LAND_SELFUPGRADE_PATH_MAX], path[ZCL_LAND_SELFUPGRADE_PATH_MAX], actual[65];
    bool recorded = false;
    if (!su_slot_directories(root, sha, dir, path)) return su_refuse("slot_directory_unsafe");
    if (digest && !su_legacy_digest_matches(dir, digest, &recorded)) return false;
    if (!su_install_slot_file(root, dir, path, source, digest, recorded)) return false;
    if (!digest) return true;
    if (!su_slot_digest(path, actual, NULL) || !su_digest_equal(digest, actual))
        return su_refuse("slot_digest_mismatch");
    return recorded || su_legacy_digest_write(dir, digest);
}
#endif

bool zcl_land_selfupgrade_slot_install(const char *root, const char *sha,
                                       const char *src)
{
#if defined(_WIN32)
    (void)root; (void)sha; (void)src;
    return false;
#else
    if (!su_path_canonical(src))
        return su_refuse("source_path_unsafe");
    int source = su_open_regular(src);
    if (source < 0) return su_refuse("source_open_refused");
    char digest[65];
    bool ok = su_image_sha3(source, digest) ? su_install_slot(root, sha, source, digest) :
        su_refuse("source_digest_read_failed");
    if (close(source) != 0) return su_refuse("source_close_failed");
    return ok;
#endif
}

bool zcl_land_selfupgrade_pointer_read(const char *root, char *out, size_t cap)
{
#if defined(_WIN32)
    (void)root; (void)out; (void)cap;
    return false;
#else
    char link[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!out || !cap || !su_dir_safe(root) ||
        !zcl_path_join(link, sizeof(link), root, "current")) {
        errno = EINVAL;
        return false;
    }
    ssize_t n = readlink(link, out, cap);
    if (n < 0) return false;
    if (!n || (size_t)n >= cap) {
        errno = ENAMETOOLONG;
        return false;
    }
    out[n] = '\0';
    return true;
#endif
}

#if !defined(_WIN32)
static bool su_target_sha(const char *root, const char *path, char sha[41])
{
    char prefix[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    int n = snprintf(prefix, sizeof(prefix), "%s/slots/", root);
    if (n <= 0 || (size_t)n >= sizeof(prefix) || strncmp(path, prefix, (size_t)n) ||
        strlen(path + n) != 48 || strcmp(path + n + 40, "/z23-dev")) return false;
    memcpy(sha, path + n, 40);
    sha[40] = '\0';
    return su_sha_ok(sha);
}

static bool su_pointer_snapshot(const char *root, char target[ZCL_LAND_SELFUPGRADE_PATH_MAX])
{
    char sha[41];
    if (zcl_land_selfupgrade_pointer_read(root, target, ZCL_LAND_SELFUPGRADE_PATH_MAX))
        return su_target_sha(root, target, sha);
    target[0] = '\0';
    return errno == ENOENT;
}

/* Publish a complete link in one rename. The unique staging directory keeps
 * stale or pre-created temporary links out of this transaction. */
static bool su_pointer_set(const char *root, const char *target, bool *moved,
                           const struct platform_positioned_file_snapshot *expected)
{
    char link[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    char dir[ZCL_LAND_SELFUPGRADE_PATH_MAX + 16], tmp[sizeof(dir) + 8];
    char sha[41];
    *moved = false;
    if (!su_dir_safe(root) || !su_target_sha(root, target, sha) ||
        !zcl_path_join(link, sizeof(link), root, "current") ||
        !su_temp_name(link, dir, sizeof(dir)) || !mkdtemp(dir))
        return su_refuse("pointer_stage_refused");
    if (zcl_path_join(tmp, sizeof(tmp), dir, "link") && symlink(target, tmp) == 0) {
        *moved = su_path_matches(target, expected) && rename(tmp, link) == 0;
        if (!*moved) su_unlink(tmp);
    }
    if (rmdir(dir) != 0) su_refuse("pointer_stage_cleanup_failed");
    return (*moved && su_sync_directory(root)) || su_refuse("pointer_publish_failed");
}

static bool su_restore_pointer(const char *root, const char *previous)
{
    bool moved;
    if (previous[0]) return su_pointer_set(root, previous, &moved, NULL);
    char link[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    return su_dir_safe(root) && zcl_path_join(link, sizeof(link), root, "current") &&
        su_unlink(link) && su_sync_directory(root);
}

/* Only the read-only, explicitly scoped decision verb may be executed. */
static bool su_decimal(const char *s, long long *out)
{
    unsigned long long n = 0;
    if (!s || !*s) return false;
    for (; *s; ++s) {
        unsigned d;
        if (*s < '0' || *s > '9') return false;
        d = (unsigned)(*s - '0');
        if (n > ((unsigned long long)LLONG_MAX - d) / 10) return false;
        n = n * 10 + d;
    }
    if (!n) return false;
    *out = (long long)n;
    return true;
}

static bool su_args(const char *const *a, long long *seq)
{
    if (!a || !a[0] || strcmp(a[0], "dev") || !a[1] || strcmp(a[1], "land") ||
        !a[2] || strcmp(a[2], "decision") || !a[3] || strncmp(a[3], "--seq=", 6) ||
        !su_decimal(a[3] + 6, seq)) return false;
    return !a[4] || (!strcmp(a[4], "--json") && !a[5]);
}

/* Reject ambiguous members at every depth before calling json_get. */
static bool su_unique(const struct json_value *v)
{
    if (v->type == JSON_OBJ) {
        for (size_t i = 0; i < v->num_children; i++)
            for (size_t j = i + 1; j < v->num_children; j++)
                if (!strcmp(v->keys[i], v->keys[j])) return false;
    }
    for (size_t i = 0; i < v->num_children; i++)
        if (!su_unique(&v->children[i])) return false;
    return true;
}

static bool su_text_is(const struct json_value *v, const char *key, const char *want)
{
    const struct json_value *p = json_get(v, key);
    return p && p->type == JSON_STR && p->val.s && !strcmp(p->val.s, want);
}

static bool su_row_sequence(const struct json_value *d, long long seq)
{
    const struct json_value *p = json_get(d, "seq"), *priority = json_get(d, "priority_seq");
    return d && d->type == JSON_OBJ && p && p->type == JSON_INT && p->val.i == seq &&
        priority && priority->type == JSON_INT && priority->val.i >= 1 && priority->val.i <= seq;
}

static bool su_row_identity(const struct json_value *d, long long seq)
{
    const struct json_value *hash = json_get(d, "row_sha3");
    if (!su_row_sequence(d, seq) || !hash || hash->type != JSON_STR ||
        !zcl_is_lower_hex(hash->val.s, 64) ||
        !su_text_is(d, "scope", "observed_next_dispatch_only") ||
        !su_text_is(d, "row_schema", "zcl.land.decision.row.v1")) return false;
    if (!su_text_is(d, "dispatch", "prepare") && !su_text_is(d, "dispatch", "resume")) return false;
    return true;
}

static bool su_row_phase(const struct json_value *d)
{
    return su_text_is(d, "phase", "") || su_text_is(d, "phase", "rebase") ||
        su_text_is(d, "phase", "regen") || su_text_is(d, "phase", "prebuild") ||
        su_text_is(d, "phase", "prove") || su_text_is(d, "phase", "push");
}

static bool su_decision_fields(const struct json_value *d, long long seq)
{
    static const char *const names[] = {"state", "phase", "tip", "base", "local"};
    const struct json_value *p;
    if (!su_row_identity(d, seq)) return false;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        p = json_get(d, names[i]);
        if (!p || p->type != JSON_STR || !p->val.s) return false;
    }
    if (!su_text_is(d, "state", "queued") && !su_text_is(d, "state", "inflight")) return false;
    if (!su_row_phase(d)) return false;
    p = json_get(d, "tip");
    if (!zcl_is_lower_hex(p->val.s, 40)) return false;
    for (size_t i = 3; i < 5; i++) {
        p = json_get(d, names[i]);
        if (p->val.s[0] && !zcl_is_lower_hex(p->val.s, 40)) return false;
    }
    return true;
}

static bool su_read_decision(const char *s, long long seq, struct json_value *v)
{
    const struct json_value *ok;
    /* Conservatively refuse even a literal escaped backslash before u0000. */
    if (strstr(s, "\\u0000") || !json_read(v, s, strlen(s)) || v->type != JSON_OBJ || !su_unique(v)) return false;
    ok = json_get(v, "ok");
    return ok && ok->type == JSON_BOOL && ok->val.b &&
        su_text_is(v, "schema", "zcl.result.v1") && su_text_is(v, "command", "dev.land.decision") &&
        su_text_is(v, "status", "passed") && su_text_is(v, "data_schema", "zcl.land.v1") &&
        su_decision_fields(json_get(v, "data"), seq);
}

static bool su_same_field(const struct json_value *a, const struct json_value *b, const char *name)
{
    const struct json_value *x = json_get(a, name), *y = json_get(b, name);
    if (!x || !y || x->type != y->type) return false;
    if (x->type == JSON_INT) return x->val.i == y->val.i;
    return x->type == JSON_STR && x->val.s && y->val.s && !strcmp(x->val.s, y->val.s);
}

static bool su_same_decision(const struct json_value *a, const struct json_value *b)
{
    static const char *const names[] = {"seq", "priority_seq", "state", "phase", "tip", "base", "local", "dispatch", "scope", "row_schema", "row_sha3"};
    a = json_get(a, "data"); b = json_get(b, "data");
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (!su_same_field(a, b, names[i])) return false;
    return true;
}

struct su_read_counts {
    int matches, seq, candidate, identity, previous, trial, trial_seq, trial_row;
    bool valid;
};

static bool su_state_number(const char *value, long long *out)
{
    *out = 0;
    return !strcmp(value, "0") || su_decimal(value, out);
}

struct su_metadata_field {
    const char *prefix;
    char *value;
    size_t capacity, hex_width;
    int *seen;
};

static bool su_state_text(const struct su_metadata_field *field, const char *value)
{
    if (++*field->seen != 1 || strlen(value) >= field->capacity ||
        (value[0] && field->hex_width && !zcl_is_lower_hex(value, field->hex_width)))
        return false;
    memcpy(field->value, value, strlen(value) + 1);
    return true;
}

static void su_state_metadata(struct su_state *s, struct su_read_counts *c, const char *line)
{
    const struct su_metadata_field fields[] = {
        {"candidate=", s->candidate, sizeof(s->candidate), 40, &c->candidate},
        {"candidate_identity=", s->candidate_identity, sizeof(s->candidate_identity), 64, &c->identity},
        {"previous=", s->previous, sizeof(s->previous), 0, &c->previous},
        {"trial=", s->trial, sizeof(s->trial), 40, &c->trial},
        {"trial_row=", s->trial_row, sizeof(s->trial_row), 64, &c->trial_row},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        size_t prefix = strlen(fields[i].prefix);
        if (strncmp(line, fields[i].prefix, prefix)) continue;
        if (!su_state_text(&fields[i], line + prefix)) c->valid = false;
        return;
    }
    c->valid = false;
}

static void su_state_line(struct su_state *s, struct su_read_counts *c, char *line)
{
    long long n;
    line[strcspn(line, "\r\n")] = '\0';
    if (strncmp(line, "matches=", 8) == 0) {
        if (++c->matches != 1 || !su_state_number(line + 8, &n) || n > INT_MAX) c->valid = false;
        else s->matches = (int)n;
    } else if (strncmp(line, "last_seq=", 9) == 0) {
        if (++c->seq != 1 || !su_state_number(line + 9, &n)) c->valid = false;
        else s->last_seq = n;
    } else if (strncmp(line, "trial_seq=", 10) == 0) {
        if (++c->trial_seq != 1 || !su_state_number(line + 10, &n)) c->valid = false;
        else s->trial_seq = n;
    } else su_state_metadata(s, c, line);
}

static bool su_state_fields_complete(struct su_state *s, const struct su_read_counts *c)
{
    if (!c->valid || c->candidate != 1 || c->previous != 1 || c->trial != 1 || c->matches != 1)
        return false;
    /* Older state has neither trial binding field and can only roll back. */
    if (c->trial_seq != c->trial_row || c->trial_seq > 1 ||
        (s->trial_seq > 0) != (s->trial_row[0] != '\0') ||
        (!s->trial[0] && (s->trial_seq || s->trial_row[0]))) return false;
    if (!c->seq) { s->matches = 0; s->last_seq = 0; return true; }
    return c->seq == 1 && s->matches <= s->last_seq;
}

static bool su_state_load(const char *root, struct su_state *s, bool *present)
{
    char path[ZCL_LAND_SELFUPGRADE_PATH_MAX], line[2048];
    FILE *f;
    struct su_read_counts c = { .valid = true };
    memset(s, 0, sizeof(*s));
    *present = false;
    if (!su_dir_safe(root) || !zcl_path_join(path, sizeof(path), root, "upgrade.state"))
        return su_refuse("state_path_unsafe");
    int fd = su_open_regular(path);
    if (fd < 0) return errno == ENOENT || su_refuse("state_open_refused");
    *present = true;
    f = fdopen(fd, "r");
    if (!f) {
        if (close(fd) != 0) su_refuse("state_close_failed");
        return su_refuse("state_stream_failed");
    }
    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n'), *cr = strchr(line, '\r');
        if (!nl || (cr && cr + 1 != nl)) { c.valid = false; break; }
        su_state_line(s, &c, line);
    }
    if (ferror(f)) c.valid = false;
    c.valid &= fclose(f) == 0;
    bool bound = !s->candidate_identity[0] || s->candidate[0];
    return (bound && su_state_fields_complete(s, &c)) || su_refuse("state_invalid");
}

static bool su_state_read(const char *root, struct su_state *s)
{
    bool present;
    return su_state_load(root, s, &present);
}

static bool su_state_publish(const char *root, const struct su_state *s, bool *published)
{
    char path[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    char tmp[ZCL_LAND_SELFUPGRADE_PATH_MAX + 16];
    FILE *f;
    bool ok;
    if (!su_dir_safe(root) || !zcl_path_join(path, sizeof(path), root, "upgrade.state") ||
        !su_temp_name(path, tmp, sizeof(tmp))) return su_refuse("state_path_unsafe");
    int fd = mkstemp(tmp);
    if (fd < 0) return su_refuse("state_stage_failed");
    f = fdopen(fd, "w");
    if (!f) {
        if (close(fd) != 0) su_refuse("state_close_failed");
        su_unlink(tmp);
        return su_refuse("state_stream_failed");
    }
    ok = fprintf(f, "candidate=%s\nmatches=%d\nlast_seq=%lld\nprevious=%s\ntrial=%s\ntrial_seq=%lld\ntrial_row=%s\n",
                 s->candidate, s->matches, s->last_seq,
                 s->previous, s->trial, s->trial_seq, s->trial_row) > 0;
    /* Keep settled and trial state readable by an older rollback driver. */
    if (ok && s->candidate_identity[0])
        ok = fprintf(f, "candidate_identity=%s\n", s->candidate_identity) > 0;
    if (!ok) {
        if (fclose(f) != 0) su_refuse("state_close_failed");
        su_unlink(tmp);
        return su_refuse("state_write_failed");
    }
    return su_publish_file(f, tmp, path, root, true, published);
}

static bool su_state_write(const char *root, const struct su_state *s)
{
    return su_state_publish(root, s, NULL);
}

static void su_restore_state(const char *root, const struct su_state *saved, bool present)
{
    char path[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    bool ok = present ? su_state_write(root, saved) :
        su_dir_safe(root) && zcl_path_join(path, sizeof(path), root, "upgrade.state") &&
        su_unlink(path) && su_sync_directory(root);
    if (!ok) su_refuse("state_rollback_failed");
}

/* One decision run. False on a launch failure, nonzero exit or no output. */
static bool su_decide(const char *bin, const char *const *args, char *out,
                      size_t cap, int *status)
{
    const char *argv[ZCL_LAND_SELFUPGRADE_ARGS_MAX + 2];
    struct zcl_spawn_evidence evidence;
    size_t n = 0;
    argv[n++] = bin;
    while (args && args[n - 1] && n <= ZCL_LAND_SELFUPGRADE_ARGS_MAX) {
        argv[n] = args[n - 1];
        n++;
    }
    argv[n] = NULL;
    *status = zcl_spawn_capture_evidence(argv, out, cap, SU_TIMEOUT_MS,
                                         &evidence);
    return *status == 0 && evidence.exit_observed && evidence.exit_code == 0 &&
           !evidence.timed_out && evidence.stdout_complete &&
           !evidence.stdout_truncated && evidence.stdout_observed > 0 &&
           strlen(out) == evidence.stdout_observed;
}

static bool su_agree(const char *current_bin, const char *cand_bin,
                     const char *const *args, long long seq)
{
    char a[SU_OUT_MAX], b[SU_OUT_MAX];
    struct json_value ja = {0}, jb = {0};
    int sa, sb; bool same = false;
    if (su_decide(current_bin, args, a, sizeof(a), &sa) &&
        su_decide(cand_bin, args, b, sizeof(b), &sb) &&
        su_read_decision(a, seq, &ja) && su_read_decision(b, seq, &jb))
        same = su_same_decision(&ja, &jb);
    json_free(&ja); json_free(&jb);
    return same;
}

static bool su_image_sha3(int fd, char out[65])
{
    struct sha3_256_ctx ctx;
    unsigned char bytes[8192], digest[32];
    sha3_256_init(&ctx);
    for (off_t at = 0;;) {
        ssize_t n = su_pread(fd, bytes, sizeof(bytes), at);
        if (n < 0) return false;
        if (!n) {
            if (!at) return false;
            break;
        }
        sha3_256_write(&ctx, bytes, (size_t)n);
        at += n;
    }
    sha3_256_finalize(&ctx, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}

static bool su_slot_digest(const char *path, char out[65],
                           struct platform_positioned_file_snapshot *verified)
{
    int fd = su_open_slot(path);
    if (fd < 0) return su_refuse("slot_executable_unsafe");
    struct platform_positioned_file_snapshot before, after;
    bool hashed = su_file_snapshot(fd, &before) && su_image_sha3(fd, out) &&
        su_file_snapshot(fd, &after) && platform_positioned_file_snapshot_equal(&before, &after);
    if (close(fd) != 0) return su_refuse("slot_close_failed");
    if (!hashed) return su_refuse("slot_digest_read_or_stability_failed");
    if (verified) *verified = after;
    return true;
}

/* Bind the exact admitted image and proof locator. The signed proof remains
 * the caller's authority for admitting a sealed descriptor. */
static void su_bound_identity(const struct zcl_land_selfupgrade_binding *b,
                              char digest[65])
{
    struct sha3_256_ctx ctx;
    unsigned char bytes[32];
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)b->commit, sizeof(b->commit));
    sha3_256_write(&ctx, (const unsigned char *)b->base, sizeof(b->base));
    sha3_256_write(&ctx, (const unsigned char *)b->proof_root, strlen(b->proof_root) + 1);
    sha3_256_write(&ctx, (const unsigned char *)digest, 64);
    sha3_256_finalize(&ctx, bytes);
    zcl_hex_encode(bytes, sizeof(bytes), digest);
}

static enum zcl_land_selfupgrade_verdict
su_promote(const char *root, struct su_state *s, const char *sha,
           const char *cand_bin, const char *expected,
           const struct zcl_land_selfupgrade_binding *binding)
{
    char actual[65], prev[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!su_pointer_snapshot(root, prev) || (prev[0] && !su_path_matches(prev, NULL))) {
        su_refuse("active_pointer_unsafe");
        return ZCL_LAND_SU_ERROR;
    }
    struct platform_positioned_file_snapshot verified;
    if (!su_slot_digest(cand_bin, actual, &verified)) return ZCL_LAND_SU_ERROR;
    if (binding) su_bound_identity(binding, actual);
    if (!su_digest_equal(expected, actual)) {
        su_refuse("slot_binary_or_source_mismatch");
        return ZCL_LAND_SU_ERROR;
    }
    struct su_state saved;
    bool present;
    if (!su_state_load(root, &saved, &present)) return ZCL_LAND_SU_ERROR;
    memcpy(s->previous, prev, strlen(prev) + 1);
    memcpy(s->trial, sha, sizeof(s->trial));
    s->trial_seq = 0; s->trial_row[0] = '\0';
    s->candidate[0] = '\0'; s->candidate_identity[0] = '\0';
    s->matches = 0;
    /* Persist rollback information before the one pointer rename. */
    bool published = false;
    if (!su_state_publish(root, s, &published)) {
        if (published) su_restore_state(root, &saved, present);
        return ZCL_LAND_SU_ERROR;
    }
    bool moved;
    if (su_pointer_set(root, cand_bin, &moved, &verified)) return ZCL_LAND_SU_SWITCHED;
    if (moved && !su_restore_pointer(root, prev)) {
        su_refuse("pointer_rollback_failed");
        return ZCL_LAND_SU_ERROR;
    }
    su_restore_state(root, &saved, present);
    return ZCL_LAND_SU_ERROR;
}

static enum zcl_land_selfupgrade_verdict
su_count(const char *root, struct su_state *s, bool agree, int need_rows,
         const char *sha, const char *cand_bin, const char *expected,
         const struct zcl_land_selfupgrade_binding *binding)
{
    if (agree && s->matches < INT_MAX) s->matches++;
    else if (!agree) s->matches = 0;
    if (agree && s->matches >= need_rows)
        return su_promote(root, s, sha, cand_bin, expected, binding);
    if (!su_state_write(root, s)) return ZCL_LAND_SU_ERROR;
    return agree ? ZCL_LAND_SU_AGREE : ZCL_LAND_SU_DISAGREE;
}

/* Crash recovery. A trial whose slot the pointer does not name never took
 * effect (the crash fell between the state write and the pointer rename), so
 * the pointer still holds the real old target: drop the trial and carry on.
 * False (and the trial kept) when the pointer does name it or the state
 * cannot be cleared. */
static bool su_trial_lapsed(const char *root, struct su_state *s)
{
    char slot[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    char ptr[ZCL_LAND_SELFUPGRADE_PATH_MAX] = "";
    if (!zcl_land_selfupgrade_slot_path(root, s->trial, slot, sizeof(slot)))
        return false;
    if (!su_pointer_snapshot(root, ptr) || strcmp(ptr, s->previous) || !strcmp(ptr, slot))
        return su_refuse("trial_pointer_unresolved");
    s->trial[0] = '\0';
    s->previous[0] = '\0';
    s->trial_seq = 0; s->trial_row[0] = '\0';
    s->matches = 0;
    return su_state_write(root, s);
}
static bool su_legacy_slot_verified(const char *path, char expected[65])
{
    char dir[ZCL_LAND_SELFUPGRADE_PATH_MAX], actual[65];
    if (!su_parent_path(path, dir) || !su_slot_dir_safe(dir) || !su_legacy_digest_read(dir, expected))
        return su_refuse("slot_digest_record_invalid");
    if (!su_slot_digest(path, actual, NULL)) return false;
    return su_digest_equal(actual, expected) || su_refuse("slot_digest_mismatch");
}
#endif

enum zcl_land_selfupgrade_verdict
zcl_land_selfupgrade_observe(const char *root, const char *current_bin,
                             const char *sha, const char *const *args,
                             int need_rows)
{
#if defined(_WIN32)
    (void)root; (void)current_bin; (void)sha; (void)args; (void)need_rows;
    return ZCL_LAND_SU_ERROR;
#else
    char cand_bin[ZCL_LAND_SELFUPGRADE_PATH_MAX], digest[65];
    struct su_state s;
    long long seq;
    if (!su_args(args, &seq) || !su_path_canonical(current_bin) || need_rows < 1 ||
        !zcl_land_selfupgrade_slot_path(root, sha, cand_bin, sizeof(cand_bin)) ||
        !su_legacy_slot_verified(cand_bin, digest))
        return ZCL_LAND_SU_ERROR;
    if (!su_state_read(root, &s)) return ZCL_LAND_SU_ERROR;
    if (s.candidate_identity[0]) {
        su_refuse("captured_observation_required");
        return ZCL_LAND_SU_ERROR;
    }
    if (s.trial[0] && !su_trial_lapsed(root, &s))
        return ZCL_LAND_SU_ERROR; /* a switch is still awaiting its row */
    if (strcmp(s.candidate, sha) != 0) {
        memcpy(s.candidate, sha, sizeof(s.candidate));
        s.matches = 0;
        s.last_seq = 0;
    }
    bool fresh = seq > s.last_seq;
    if (fresh) s.last_seq = seq;
    return su_count(root, &s, fresh && su_agree(current_bin, cand_bin, args, seq), need_rows,
                    sha, cand_bin, digest, NULL);
#endif
}

#if !defined(_WIN32)
static bool su_finish_state(const char *root, struct su_state *s, bool ok);
#endif

bool zcl_land_selfupgrade_row_result(const char *root, bool row_ok)
{
#if defined(_WIN32)
    (void)root; (void)row_ok;
    return false;
#else
    struct su_state s;
    /* Preserve this older API's restored-pointer result, including false
     * after a successful confirmation, while sharing durable completion. */
    return su_state_read(root, &s) && s.trial[0] &&
        su_finish_state(root, &s, row_ok) && !row_ok;
#endif
}

#if !defined(_WIN32)
static bool su_binding_ok(const struct zcl_land_selfupgrade_binding *b)
{
    return b && b->commit[40] == '\0' && b->base[40] == '\0' &&
        su_sha_ok(b->commit) && su_sha_ok(b->base) &&
        memchr(b->proof_root, '\0', sizeof(b->proof_root)) &&
        su_path_canonical(b->proof_root);
}

static bool su_binding_path(const char *root, const char *sha,
    char dir[ZCL_LAND_SELFUPGRADE_PATH_MAX], char path[ZCL_LAND_SELFUPGRADE_PATH_MAX])
{
    return su_slot_dir(root, sha, dir, ZCL_LAND_SELFUPGRADE_PATH_MAX) &&
        su_slot_dir_safe(dir) &&
        zcl_path_join(path, ZCL_LAND_SELFUPGRADE_PATH_MAX, dir, "proof.locator");
}

static bool su_binding_parse(char *wire, const char *sha,
                            struct zcl_land_selfupgrade_binding *b)
{
    char *base = strchr(wire, '\n');
    char *proof = base ? strchr(base + 1, '\n') : NULL;
    char *end = proof ? strchr(proof + 1, '\n') : NULL;
    if (!base || !proof || !end || end[1] ||
        base - wire != 40 || proof - base != 41 ||
        end - proof < 2 || (size_t)(end - proof) > sizeof(b->proof_root)) return false;
    *base++ = '\0'; *proof++ = '\0'; *end = '\0';
    memcpy(b->commit, wire, sizeof(b->commit));
    memcpy(b->base, base, sizeof(b->base));
    memcpy(b->proof_root, proof, (size_t)(end - proof) + 1);
    return su_binding_ok(b) && strcmp(b->commit, sha) == 0;
}

static bool su_binding_load(const char *root, const char *sha,
    struct zcl_land_selfupgrade_binding *b)
{
    char dir[ZCL_LAND_SELFUPGRADE_PATH_MAX], path[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!su_binding_path(root, sha, dir, path)) {
        errno = EINVAL;
        return false;
    }
    int fd = su_open_regular(path);
    if (fd < 0) return false;
    FILE *f = fdopen(fd, "r");
    if (!f) {
        if (close(fd) != 0) su_refuse("locator_close_failed");
        errno = EIO;
        return false;
    }
    char wire[2 * ZCL_LAND_SELFUPGRADE_PATH_MAX];
    size_t n = fread(wire, 1, sizeof(wire) - 1, f);
    bool ok = feof(f) && !ferror(f) && !memchr(wire, '\0', n);
    if (fclose(f) != 0) ok = false;
    wire[n] = '\0';
    if (ok && su_binding_parse(wire, sha, b)) return true;
    errno = EINVAL;
    return false;
}

#if defined(__linux__)
static bool su_binding_store(const char *root,
    const struct zcl_land_selfupgrade_binding *b)
{
    struct zcl_land_selfupgrade_binding existing;
    if (su_binding_load(root, b->commit, &existing))
        return (!strcmp(existing.base, b->base) && !strcmp(existing.proof_root, b->proof_root)) ||
            su_refuse("slot_source_mismatch");
    if (errno != ENOENT) return su_refuse("slot_locator_invalid");
    char dir[ZCL_LAND_SELFUPGRADE_PATH_MAX], path[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    char tmp[ZCL_LAND_SELFUPGRADE_PATH_MAX + 16];
    if (!su_binding_path(root, b->commit, dir, path) ||
        !su_temp_name(path, tmp, sizeof(tmp))) return su_refuse("locator_path_unsafe");
    int fd = mkstemp(tmp);
    if (fd < 0) return su_refuse("locator_stage_failed");
    FILE *f = fdopen(fd, "w");
    if (!f) {
        if (close(fd) != 0) su_refuse("locator_close_failed");
        su_unlink(tmp);
        return su_refuse("locator_stream_failed");
    }
    if (fprintf(f, "%s\n%s\n%s\n", b->commit, b->base, b->proof_root) < 0) {
        if (fclose(f) != 0) su_refuse("locator_close_failed");
        su_unlink(tmp);
        return su_refuse("locator_write_failed");
    }
    return su_publish_file(f, tmp, path, dir, false, NULL);
}
#endif

static bool su_current_sha(const char *root, char sha[41])
{
    char path[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    return zcl_land_selfupgrade_pointer_read(root, path, sizeof(path)) &&
        su_target_sha(root, path, sha) && su_path_matches(path, NULL);
}

static bool su_recovery_pointer(const char *root, const struct su_state *s, bool confirm)
{
    char current[ZCL_LAND_SELFUPGRADE_PATH_MAX], trial[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!zcl_land_selfupgrade_slot_path(root, s->trial, trial, sizeof(trial)) ||
        !su_pointer_snapshot(root, current)) return false;
    return !strcmp(current, trial) || (!confirm && !strcmp(current, s->previous));
}

static bool su_finish_state(const char *root, struct su_state *s, bool ok)
{
    if (!su_recovery_pointer(root, s, ok)) return su_refuse("trial_pointer_unresolved");
    if (!ok && !su_restore_pointer(root, s->previous)) return su_refuse("pointer_rollback_failed");
    s->trial[0] = '\0'; s->previous[0] = '\0'; s->matches = 0;
    s->trial_seq = 0; s->trial_row[0] = '\0';
    return su_state_write(root, s);
}
#endif

bool zcl_land_selfupgrade_binding_read(const char *root, bool pending,
    struct zcl_land_selfupgrade_binding *binding)
{
#if defined(_WIN32)
    (void)root; (void)pending; (void)binding; return false;
#else
    struct su_state s;
    char sha[41];
    if (!binding || !su_state_read(root, &s)) return false;
    if (pending) {
        if (!s.candidate_identity[0] || s.trial[0]) return false;
        memcpy(sha, s.candidate, sizeof(sha));
    } else if (!su_current_sha(root, sha)) return false;
    return su_binding_load(root, sha, binding) || su_refuse("slot_locator_invalid");
#endif
}

#if defined(__linux__)
static bool su_sealed_identity(const struct zcl_land_selfupgrade_binding *binding,
                               int source, char identity[65])
{
    const int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    int actual = fcntl(source, F_GET_SEALS);
    struct stat st;
    if (!su_binding_ok(binding) || actual < 0 || (actual & seals) != seals ||
        fstat(source, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        !su_image_sha3(source, identity)) return false;
    su_bound_identity(binding, identity);
    return true;
}
#endif

bool zcl_land_selfupgrade_prepare(const char *root,
    const struct zcl_land_selfupgrade_binding *binding, int sealed_fd)
{
#if !defined(__linux__)
    (void)root; (void)binding; (void)sealed_fd; return false;
#else
    struct su_state s;
    char current[ZCL_LAND_SELFUPGRADE_PATH_MAX], slot[ZCL_LAND_SELFUPGRADE_PATH_MAX], identity[65];
    if (!su_sealed_identity(binding, sealed_fd, identity))
        return su_refuse("candidate_admission_invalid");
    if (!zcl_land_selfupgrade_slot_path(root, binding->commit, slot, sizeof(slot)) ||
        !su_ensure_dir(root)) return su_refuse("slot_directory_unsafe");
    if (!su_state_read(root, &s) || s.trial[0] || !su_pointer_snapshot(root, current))
        return su_refuse("upgrade_state_unresolved");
    bool same_candidate = !strcmp(s.candidate, binding->commit);
    if (same_candidate && s.candidate_identity[0] && !su_digest_equal(s.candidate_identity, identity))
        return su_refuse("pending_candidate_identity_mismatch");
    if (!su_install_slot(root, binding->commit, sealed_fd, NULL) ||
        !su_binding_store(root, binding)) return false;
    if (!strcmp(current, slot) || (same_candidate && s.candidate_identity[0])) return true;
    memcpy(s.candidate, binding->commit, sizeof(s.candidate));
    memcpy(s.candidate_identity, identity, sizeof(s.candidate_identity));
    s.matches = 0; s.last_seq = 0;
    return su_state_write(root, &s);
#endif
}

enum zcl_land_selfupgrade_verdict zcl_land_selfupgrade_observe_captured(
    const char *root, const char *sha, long long seq, const char *current,
    const char *candidate, int need_rows)
{
#if defined(_WIN32)
    (void)root; (void)sha; (void)seq; (void)current; (void)candidate;
    (void)need_rows; return ZCL_LAND_SU_ERROR;
#else
    struct su_state s;
    char slot[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    struct json_value a = {0}, b = {0};
    struct zcl_land_selfupgrade_binding binding;
    if (seq <= 0 || need_rows < 1 || !current || !candidate ||
        !zcl_land_selfupgrade_slot_path(root, sha, slot, sizeof(slot)) ||
        !su_state_read(root, &s) || s.trial[0] || strcmp(s.candidate, sha)) {
        su_refuse("shadow_state_invalid");
        return ZCL_LAND_SU_ERROR;
    }
    if (!s.candidate_identity[0] || !su_binding_load(root, sha, &binding)) {
        su_refuse("slot_locator_invalid");
        return ZCL_LAND_SU_ERROR;
    }
    bool agree = seq > s.last_seq && su_read_decision(current, seq, &a) &&
        su_read_decision(candidate, seq, &b) && su_same_decision(&a, &b);
    json_free(&a); json_free(&b);
    if (seq > s.last_seq) s.last_seq = seq;
    return su_count(root, &s, agree, need_rows, sha, slot, s.candidate_identity, &binding);
#endif
}

bool zcl_land_selfupgrade_recover(const char *root)
{
#if defined(_WIN32)
    (void)root; return false;
#else
    struct su_state s;
    return su_state_read(root, &s) && (!s.trial[0] ||
        su_finish_state(root, &s, false));
#endif
}

bool zcl_land_selfupgrade_bind_trial(const char *root, const char *sha,
    long long seq, const char *row_sha3)
{
#if defined(_WIN32)
    (void)root; (void)sha; (void)seq; (void)row_sha3; return false;
#else
    struct su_state s;
    char current[41];
    if (!su_state_read(root, &s) || seq <= 0 || !su_sha_ok(sha) ||
        !zcl_is_lower_hex(row_sha3, 64) || strcmp(s.trial, sha) ||
        !su_current_sha(root, current) || strcmp(current, sha)) return false;
    if (s.trial_seq)
        return seq == s.trial_seq && su_digest_equal(s.trial_row, row_sha3);
    s.trial_seq = seq;
    memcpy(s.trial_row, row_sha3, sizeof(s.trial_row));
    return su_state_write(root, &s);
#endif
}

#if !defined(_WIN32)
static bool su_trial_matches(const char *root, const struct su_state *s,
    const char *sha, long long seq, const char *row_sha3)
{
    char current[41];
    return seq > 0 && seq == s->trial_seq &&
        zcl_is_lower_hex(row_sha3, 64) && su_digest_equal(s->trial_row, row_sha3) &&
        su_sha_ok(sha) && !strcmp(s->trial, sha) &&
        su_current_sha(root, current) && !strcmp(current, sha);
}
#endif

bool zcl_land_selfupgrade_trial_matches(const char *root, const char *sha,
    long long seq, const char *row_sha3)
{
#if defined(_WIN32)
    (void)root; (void)sha; (void)seq; (void)row_sha3; return false;
#else
    struct su_state s;
    return su_state_read(root, &s) && su_trial_matches(root, &s, sha, seq, row_sha3);
#endif
}

bool zcl_land_selfupgrade_finish(const char *root, const char *sha,
    long long seq, const char *row_sha3, bool row_ok)
{
#if defined(_WIN32)
    (void)root; (void)sha; (void)seq; (void)row_sha3; (void)row_ok; return false;
#else
    struct su_state s;
    if (!su_state_read(root, &s) || !su_trial_matches(root, &s, sha, seq, row_sha3))
        return false;
#if defined(ZCL_TESTING)
    g_su_test_finishing = true;
#endif
    bool finished = su_finish_state(root, &s, row_ok);
#if defined(ZCL_TESTING)
    g_su_test_finishing = false;
#endif
    return finished;
#endif
}
