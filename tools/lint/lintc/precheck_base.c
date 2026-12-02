/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: base-tree resolution, locking and result cache for
 * `z23-lint precheck` without --base (see precheck_base.h). Git runs through
 * fork/execvp with an argv array, never a shell.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "lintc.h"
#include "precheck_base.h"
#include "platform/os_proc.h"
#include "base/hex.h"
#include "zsha256/zsha256.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

enum { PB_ARGV_MAX = 96, PB_NAME_MAX = 255 };

[[noreturn]] static void pb_exec(const char *const *argv, const int *p)
{
    int nul = open("/dev/null", O_RDWR);
    if (nul < 0 || dup2(p[1], STDOUT_FILENO) < 0 || dup2(nul, STDERR_FILENO) < 0
        || dup2(nul, STDIN_FILENO) < 0)
        _exit(126);
    close(p[0]);
    close(p[1]);
    execvp("git", (char *const *)argv);
    _exit(127);
}

static void pb_out_finish(char *out, size_t cap, size_t used)
{
    if (!out || cap == 0)
        return;
    while (used > 0 && isspace((unsigned char)out[used - 1]))
        used--;
    out[used] = '\0';
}

static int pb_slurp(int fd, char *out, size_t cap)
{
    size_t used = 0;
    char junk[256];
    int rc = 0;
    for (;;) {
        char *dst = out && used + 1 < cap ? out + used : junk;
        size_t room = out && used + 1 < cap ? cap - 1 - used : sizeof junk;
        ssize_t n = read(fd, dst, room);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            rc = -1;
            break;
        }
        if (n == 0)
            break;
        if (out && dst == junk)
            rc = -2;
        if (dst != junk)
            used += (size_t)n;
    }
    pb_out_finish(out, cap, used);
    return rc;
}

int precheck_base_git(const char *dir, const char *const *args, char *out,
                      size_t cap)
{
    const char *argv[PB_ARGV_MAX];
    size_t n = 0;
    int p[2], st = 0;
    argv[n++] = "git";
    if (dir) {
        argv[n++] = "-C";
        argv[n++] = dir;
    }
    for (size_t i = 0; args[i]; i++) {
        if (n + 1 >= PB_ARGV_MAX)
            return -1;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    if (pipe(p) != 0)
        return -1;
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        close(p[0]);
        close(p[1]);
        return -1;
    }
    if (pid == 0)
        pb_exec(argv, p);
    close(p[1]);
    int io = pb_slurp(p[0], out, cap);
    close(p[0]);
    while (waitpid(pid, &st, 0) < 0)
        if (errno != EINTR)
            return -1;
    if (io != 0)
        return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int pb_mkdirs(char *path)
{
    for (char *s = path + 1; *s; s++) {
        if (*s != '/')
            continue;
        *s = '\0';
        int rc = mkdir(path, 0755);
        *s = '/';
        if (rc != 0 && errno != EEXIST)
            return -1;
    }
    return mkdir(path, 0755) != 0 && errno != EEXIST ? -1 : 0;
}

/* One cache per clone: the base worktree is added from, and checked out with
 * the objects of, the repo that first created it, so a second clone sharing it
 * would not have the merge-base sha. Key the directory by a hash of this
 * repo's absolute common dir. */
static int pb_clone_key(char *dst, size_t cap)
{
    const char *args[] = { "rev-parse", "--git-common-dir", NULL };
    char dir[PATH_MAX], real[PATH_MAX];
    unsigned long long h = 1469598103934665603ULL;
    if (precheck_base_git(NULL, args, dir, sizeof dir) != 0 || !*dir
        || !realpath(dir, real))
        return -1;
    for (const char *s = real; *s; s++)
        h = (h ^ (unsigned char)*s) * 1099511628211ULL;
    return snprintf(dst, cap, "%016llx", h) < 0 ? -1 : 0;
}

static int pb_cache_dir(char *dst, size_t cap, const char *key)
{
    const char *c = getenv("ZCL_PRECHECK_CACHE"), *h = getenv("HOME");
    int n;
    if (c && *c)
        n = snprintf(dst, cap, "%s/%s", c, key);
    else if (h && *h)
        n = snprintf(dst, cap, "%s/.cache/development-scratch/z23/precheck/%s", h, key);
    else
        return -1;
    return n < 0 || (size_t)n >= cap ? -1 : 0;
}

static int pb_resolve_sha(struct precheck_base *b, char *why, size_t wcap)
{
    const char *tip_args[] = { "rev-parse", "--verify", "-q",
                               "refs/remotes/origin/main^{commit}", NULL };
    char tip[72];
    if (precheck_base_git(NULL, tip_args, tip, sizeof tip) != 0 || !*tip) {
        snprintf(why, wcap, "origin/main not found in the current tree");
        return 3;
    }
    const char *mb_args[] = { "merge-base", "HEAD", tip, NULL };
    if (precheck_base_git(NULL, mb_args, b->sha, sizeof b->sha) != 0
        || !*b->sha) {
        snprintf(why, wcap, "git merge-base HEAD origin/main failed");
        return 3;
    }
    return 0;
}

static int pb_lock(const char *cache)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof path, "%s/base.lock", cache) >= (int)sizeof path)
        return -1;
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    while (fd >= 0 && flock(fd, LOCK_EX) != 0) {
        if (errno == EINTR)
            continue;
        close(fd);
        return -1;
    }
    return fd;
}

/* The cached base worktree can outlive its git metadata: a `git worktree
 * prune` or a cleanup of the owning repo's worktrees folder leaves the tree's
 * `.git` file pointing at a missing gitdir, and `checkout` there fails for
 * ever. Every lane of the clone then skipped the precheck ("cannot check out
 * the base tree") and met its lint failures in the 8-minute land proof.
 * Heal it: prune, drop the stale tree, add it again. */
static int pb_add_tree(const struct precheck_base *b)
{
    const char *add[] = { "worktree", "add", "-q", "--detach", b->tree, b->sha,
                          NULL };
    return precheck_base_git(NULL, add, NULL, 0) == 0 ? 0 : -1;
}

static int pb_ensure_tree(const struct precheck_base *b)
{
    char gitpath[PATH_MAX + 8];
    snprintf(gitpath, sizeof gitpath, "%s/.git", b->tree);
    if (access(gitpath, F_OK) != 0)
        return pb_add_tree(b);
    const char *co[] = { "checkout", "-q", "-f", "--detach", b->sha, NULL };
    if (precheck_base_git(b->tree, co, NULL, 0) == 0)
        return 0;
    const char *prune[] = { "worktree", "prune", NULL };
    if (precheck_base_git(NULL, prune, NULL, 0) != 0 || rap_rm_rf(b->tree) != 0)
        return -1;
    return pb_add_tree(b);
}

bool precheck_base_digest_stream(FILE *file, uint64_t size, char out[65])
{
    if (!out) return false;
    out[0] = '\0';
    if (!file || !size || size > 512u * 1024u * 1024u) return false;
    zsha256_ctx ctx; zsha256_init(&ctx);
    unsigned char bytes[8192], digest[32];
    while (size) {
        size_t want = size < sizeof bytes ? (size_t)size : sizeof bytes;
        size_t got = fread(bytes, 1, want, file);
        if (got != want) return false;
        zsha256_update(&ctx, bytes, got);
        size -= got;
    }
    if (fgetc(file) != EOF || ferror(file)) return false;
    zsha256_final(&ctx, digest);
    zcl_hex_encode(digest, sizeof digest, out);
    return true;
}

static bool pb_image_digest(char out[65])
{
    if (os_proc_self_exe_identity() != OS_PROC_IMAGE_IDENTITY_RUNNING_IMAGE)
        return false;
    FILE *file = os_proc_open_self_exe();
    if (!file) return false;
    struct stat before, after;
    bool ok = fstat(fileno(file), &before) == 0 && S_ISREG(before.st_mode) &&
        before.st_size > 0 && precheck_base_digest_stream(file, (uint64_t)before.st_size, out) &&
        fstat(fileno(file), &after) == 0 && before.st_dev == after.st_dev &&
        before.st_ino == after.st_ino && before.st_size == after.st_size &&
        before.st_mtime == after.st_mtime && before.st_ctime == after.st_ctime;
    if (fclose(file) != 0) ok = false;
    if (!ok) out[0] = '\0';
    return ok;
}

/* Hash only when precheck needs an identity, once per process. A concurrent
 * first caller or an unresolved image gets no cross-process cache reuse. */
const char *precheck_base_binary_tag(char *out, size_t cap)
{
    static atomic_flag started = ATOMIC_FLAG_INIT;
    static atomic_bool ready;
    static char digest[65];
    if (!out || cap < PRECHECK_BASE_TAG_CAP) {
        if (out && cap) out[0] = '\0';
        return NULL;
    }
    if (!atomic_flag_test_and_set(&started)) {
        (void)pb_image_digest(digest);
        atomic_store(&ready, true);
    }
    const char *hash = atomic_load(&ready) ? digest : "";
    if (hash[0]) snprintf(out, cap, "sha256-v1-%s", hash);
    else snprintf(out, cap, "unknown-%ld", (long)getpid());
    return out;
}

int precheck_base_open(struct precheck_base *b, char *why, size_t wcap)
{
    char cache[PATH_MAX - 64], tag[PRECHECK_BASE_TAG_CAP], key[24];
    memset(b, 0, sizeof *b);
    b->lock_fd = -1;
    if (pb_resolve_sha(b, why, wcap) != 0)
        return 3;
    if (pb_clone_key(key, sizeof key) != 0
        || pb_cache_dir(cache, sizeof cache, key) != 0 || pb_mkdirs(cache) != 0) {
        snprintf(why, wcap, "cannot create the precheck cache directory");
        return 3;
    }
    snprintf(b->tree, sizeof b->tree, "%s/base-tree", cache);
    const char *identity = precheck_base_binary_tag(tag, sizeof tag);
    if (!identity) {
        snprintf(why, wcap, "cannot encode the lint image identity");
        return 3;
    }
    b->cache_results = !strncmp(identity, "sha256-v1-", 10);
    int n = snprintf(b->results, sizeof b->results, "%s/base-native-%s-%s.txt",
                     cache, b->sha, identity);
    if (n < 0 || (size_t)n >= sizeof b->results) {
        snprintf(why, wcap, "the precheck cache path is too long");
        return 3;
    }
    b->lock_fd = pb_lock(cache);
    if (b->lock_fd < 0) {
        snprintf(why, wcap, "cannot lock the precheck cache");
        return 3;
    }
    if (pb_ensure_tree(b) != 0) {
        precheck_base_close(b);
        snprintf(why, wcap, "cannot check out the base tree at %.12s", b->sha);
        return 3;
    }
    return 0;
}

void precheck_base_close(struct precheck_base *b)
{
    if (b->lock_fd >= 0)
        close(b->lock_fd);
    b->lock_fd = -1;
}

int precheck_base_lookup(const struct precheck_base *b, const char *name,
                         int *rc)
{
    if (!b->cache_results) return 1;
    FILE *f = fopen(b->results, "r");
    char line[PB_NAME_MAX + 32], key[PB_NAME_MAX + 1];
    int got, hit = 1;
    if (!f)
        return 1;
    while (hit && fgets(line, sizeof line, f)) {
        if (sscanf(line, "%255s %d", key, &got) == 2
            && strcmp(key, name) == 0) {
            *rc = got;
            hit = 0;
        }
    }
    fclose(f);
    return hit;
}

static int pb_copy_old(const struct precheck_base *b, FILE *out)
{
    FILE *in = fopen(b->results, "r");
    char buf[4096];
    size_t n;
    if (!in)
        return 0;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0)
        if (fwrite(buf, 1, n, out) != n) {
            fclose(in);
            return -1;
        }
    fclose(in);
    return 0;
}

int precheck_base_store(const struct precheck_base *b,
                        const char *const *names, const int *rcs, size_t n)
{
    if (!b->cache_results) return 0;
    char tmp[PATH_MAX + 32];
    int have;
    snprintf(tmp, sizeof tmp, "%s.tmp%ld", b->results, (long)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f)
        return -1;
    int bad = pb_copy_old(b, f);
    for (size_t i = 0; i < n && !bad; i++) {
        if (precheck_base_lookup(b, names[i], &have) == 0)
            continue;
        bad = fprintf(f, "%s %d\n", names[i], rcs[i]) < 0;
    }
    bad |= fclose(f) != 0;
    if (!bad && rename(tmp, b->results) == 0)
        return 0;
    unlink(tmp);
    return -1;
}
