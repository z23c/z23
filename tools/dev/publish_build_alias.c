/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Atomic alias publication for one compile-epoch candidate.
 *          Cross-process publishers take the alias flock, ask the session
 *          tool to check, copy the candidate, ask it to verify, then rename. */

#ifndef _WIN32
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#include "publish_build_alias.h"

#include "build_epoch_lock_wait.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include "base/hex.h"
#include "zsha256/zsha256.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(_WIN32)
#include <io.h>
/* <unistd.h> supplies this on POSIX. */
#ifndef STDERR_FILENO
#define STDERR_FILENO 2
#endif
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static void pba_write_all(int fd, const char *text, size_t n)
{
    if (fd < 0)
        fd = STDERR_FILENO;
    while (n > 0) {
#if defined(_WIN32)
        ssize_t w = _write(fd, text, (unsigned int)(n > 0x7fffffffu ? 0x7fffffffu : n));
#else
        ssize_t w = write(fd, text, n);
#endif
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        text += w;
        n -= (size_t)w;
    }
}

static void pba_msg(int fd, const char *text)
{
    char buf[1024];
    int n = snprintf(buf, sizeof buf, "publish-build-alias: %s\n",
                     text ? text : "");
    if (n > 0)
        pba_write_all(fd, buf, (size_t)n);
}

#if !defined(_WIN32)

static int pba_hex64(const char *text)
{
    size_t i;
    if (!text)
        return 0;
    for (i = 0; i < 64; i++) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return text[64] == '\0';
}

static int pba_exec_file(const char *path)
{
    struct stat st;
    if (!path || stat(path, &st) != 0)
        return 0;
    return S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static int pba_in_epoch(const char *candidate, const char *epoch)
{
    char wrapped[PATH_MAX];
    char marker[80];
    int nw;
    int nm = snprintf(marker, sizeof marker, "/epochs/%s/", epoch);
    if (nm < 0 || nm >= (int)sizeof marker)
        return 0;
    nw = snprintf(wrapped, sizeof wrapped, "/%s/", candidate);
    if (nw < 0 || nw >= (int)sizeof wrapped)
        return 0;
    return strstr(wrapped, marker) != NULL;
}

static int pba_field(const struct zcl_publish_alias *req, const char *text,
                     const char *what)
{
    char buf[128];
    if (pba_hex64(text))
        return 0;
    (void)snprintf(buf, sizeof buf,
                   "%s is not lowercase SHA-256; supply the full 64-character lowercase digest",
                   what);
    pba_msg(req->err_fd, buf);
    return -1;
}

static int pba_usage(const struct zcl_publish_alias *req)
{
    pba_msg(req ? req->err_fd : -1,
            "usage: publish-build-alias CANDIDATE ALIAS SESSION SOURCE "
            "COMPLETE MUTATION EPOCH COMPILER_ID PROFILE COMPILE_FLAGS "
            "LINK_FLAGS CC CXX [VERIFY_TOOL]");
    return -1;
}

static int pba_have_args(const struct zcl_publish_alias *req)
{
    if (!req || !req->candidate || !req->alias || !req->session)
        return pba_usage(req);
    if (!req->profile || !req->compile_flags || !req->link_flags)
        return pba_usage(req);
    if (!req->cc || !req->cxx || !req->session_tool)
        return pba_usage(req);
    return 0;
}

static int pba_ids(const struct zcl_publish_alias *req)
{
    if (pba_field(req, req->source_id, "source id") != 0)
        return -1;
    if (!req->complete || strcmp(req->complete, "1") != 0) {
        pba_msg(req->err_fd, "source capture is incomplete; capture the full source identity before publishing this alias");
        return -1;
    }
    if (pba_field(req, req->mutation, "mutation token") != 0)
        return -1;
    if (pba_field(req, req->epoch, "compile epoch") != 0)
        return -1;
    if (pba_field(req, req->compiler_id, "compiler id") != 0)
        return -1;
    return 0;
}

static int pba_refuse_exec(const struct zcl_publish_alias *req, const char *path,
                           const char *what)
{
    char buf[PATH_MAX + 64];
    if (pba_exec_file(path))
        return 0;
    (void)snprintf(buf, sizeof buf, "%s is not executable: %s", what, path);
    pba_msg(req->err_fd, buf);
    return -1;
}

static int pba_validate(const struct zcl_publish_alias *req)
{
    const char *verify;
    if (pba_have_args(req) != 0 || pba_ids(req) != 0)
        return -1;
    verify = req->verify_tool ? req->verify_tool
                              : "tools/dev/source-identity.sh";
    if (pba_refuse_exec(req, verify, "source verifier") != 0)
        return -1;
    if (pba_refuse_exec(req, req->session_tool, "epoch verifier") != 0)
        return -1;
    if (!pba_exec_file(req->candidate)) {
        char buf[PATH_MAX + 64];
        (void)snprintf(buf, sizeof buf,
                       "candidate is not a regular executable: %s",
                       req->candidate);
        pba_msg(req->err_fd, buf);
        return -1;
    }
    if (!pba_in_epoch(req->candidate, req->epoch)) {
        char buf[160];
        (void)snprintf(buf, sizeof buf,
                       "candidate path is outside compile epoch %s",
                       req->epoch);
        pba_msg(req->err_fd, buf);
        return -1;
    }
    return 0;
}

static int pba_object_root(const char *session, const char *epoch,
                           char *root, size_t cap)
{
    char marker[80];
    const char *hit;
    size_t n;
    int nm = snprintf(marker, sizeof marker, "/epochs/%s/", epoch);
    if (nm < 0 || nm >= (int)sizeof marker)
        return -1;
    hit = strstr(session, marker);
    if (!hit || hit == session)
        return -1;
    n = (size_t)(hit - session);
    if (n + 1 > cap)
        return -1;
    memcpy(root, session, n);
    root[n] = '\0';
    return 0;
}

static int pba_mkdir_p(const char *path)
{
    char buf[PATH_MAX];
    size_t n;
    size_t i;
    if (!path || !path[0] || strlen(path) >= sizeof buf)
        return -1;
    n = strlen(path);
    memcpy(buf, path, n + 1);
    for (i = 1; i < n; i++) {
        if (buf[i] != '/')
            continue;
        buf[i] = '\0';
        if (buf[0] && mkdir(buf, 0755) != 0 && errno != EEXIST)
            return -1;
        buf[i] = '/';
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int pba_lock(const struct zcl_publish_alias *req)
{
    char lock_path[PATH_MAX];
    char dir[PATH_MAX];
    char note[PATH_MAX + 64];
    const char *slash;
    int fd;
    int nw = snprintf(lock_path, sizeof lock_path, "%s.lock", req->alias);
    if (nw < 0 || nw >= (int)sizeof lock_path)
        return -1;
    slash = strrchr(req->alias, '/');
    if (!slash) {
        memcpy(dir, ".", 2);
    } else if ((size_t)(slash - req->alias) >= sizeof dir) {
        return -1;
    } else {
        size_t n = (size_t)(slash - req->alias);
        memcpy(dir, req->alias, n);
        dir[n] = '\0';
        if (n == 0)
            memcpy(dir, "/", 2);
    }
    if (pba_mkdir_p(dir) != 0)
        return -1;
    fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    if (zcl_build_epoch_flock_bounded("publish-build-alias", fd, lock_path,
                                     "alias", req->err_fd) != 0) {
        (void)snprintf(note, sizeof note, "could not acquire alias lock %s",
                       lock_path);
        pba_msg(req->err_fd, note);
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int pba_sha256_file_id(const char *path, const struct stat *expect_id,
                              char hex[65])
{
    zsha256_ctx ctx;
    uint8_t digest[ZSHA256_DIGEST_LEN];
    unsigned char buf[65536];
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -1;
    }
    if (expect_id &&
        (st.st_dev != expect_id->st_dev || st.st_ino != expect_id->st_ino)) {
        (void)close(fd);
        return -1;
    }
    zsha256_init(&ctx);
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            (void)close(fd);
            return -1;
        }
        if (n == 0)
            break;
        zsha256_update(&ctx, buf, (size_t)n);
    }
    if (close(fd) != 0)
        return -1;
    zsha256_final(&ctx, digest);
    zcl_hex_encode(digest, ZSHA256_DIGEST_LEN, hex);
    return 0;
}

static int pba_sha256_file(const char *path, char hex[65])
{
    return pba_sha256_file_id(path, NULL, hex);
}

static int pba_write_full(int fd, const unsigned char *p, size_t left)
{
    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        left -= (size_t)w;
    }
    return 0;
}

static int pba_copy_and_hash(const char *src, int out_fd, struct stat *out_st,
                             char hex[65])
{
    zsha256_ctx ctx;
    uint8_t digest[ZSHA256_DIGEST_LEN];
    int in = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    unsigned char buf[65536];
    if (in < 0) {
        (void)close(out_fd);
        return -1;
    }
    if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode) ||
        fstat(out_fd, out_st) != 0 || !S_ISREG(out_st->st_mode)) {
        (void)close(in);
        (void)close(out_fd);
        return -1;
    }
    zsha256_init(&ctx);
    for (;;) {
        ssize_t n = read(in, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            (void)close(in);
            (void)close(out_fd);
            return -1;
        }
        if (n == 0)
            break;
        zsha256_update(&ctx, buf, (size_t)n);
        if (pba_write_full(out_fd, buf, (size_t)n) != 0) {
            (void)close(in);
            (void)close(out_fd);
            return -1;
        }
    }
    if (fchmod(out_fd, st.st_mode & 07777) != 0) {
        (void)close(in);
        (void)close(out_fd);
        return -1;
    }
    if (close(in) != 0) {
        (void)close(out_fd);
        return -1;
    }
    if (close(out_fd) != 0)
        return -1;
    zsha256_final(&ctx, digest);
    zcl_hex_encode(digest, ZSHA256_DIGEST_LEN, hex);
    return 0;
}

static int pba_stage(const struct zcl_publish_alias *req, char *tmp,
                     size_t tmp_cap, struct stat *tmp_id, char hex[65])
{
    char dir[PATH_MAX];
    char base[256];
    char src_hex[65];
    char stream_hex[65];
    const char *slash = strrchr(req->alias, '/');
    const char *name = slash ? slash + 1 : req->alias;
    int fd;
    if (strlen(name) >= sizeof base)
        return -1;
    memcpy(base, name, strlen(name) + 1);
    if (!slash) {
        memcpy(dir, ".", 2);
    } else {
        size_t n = (size_t)(slash - req->alias);
        if (n >= sizeof dir)
            return -1;
        memcpy(dir, req->alias, n);
        dir[n] = '\0';
        if (n == 0)
            memcpy(dir, "/", 2);
    }
    if (snprintf(tmp, tmp_cap, "%s/.build-alias.%s.XXXXXX", dir, base) >=
        (int)tmp_cap) {
        pba_msg(req->err_fd, "could not create alias publication temporary");
        return -1;
    }
    fd = mkstemp(tmp);
    if (fd < 0) {
        pba_msg(req->err_fd, "could not create alias publication temporary");
        return -1;
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        (void)close(fd);
        (void)unlink(tmp);
        pba_msg(req->err_fd, "could not create alias publication temporary");
        return -1;
    }
    if (pba_copy_and_hash(req->candidate, fd, tmp_id, stream_hex) != 0) {
        (void)unlink(tmp);
        if (pba_sha256_file(req->candidate, src_hex) != 0)
            pba_msg(req->err_fd, "could not hash the alias candidate");
        else
            pba_msg(req->err_fd, "could not create alias publication temporary");
        return -1;
    }
    if (pba_sha256_file(req->candidate, src_hex) != 0) {
        (void)unlink(tmp);
        pba_msg(req->err_fd, "could not hash the alias candidate");
        return -1;
    }
    if (strcmp(src_hex, stream_hex) != 0) {
        (void)unlink(tmp);
        pba_msg(req->err_fd, "candidate changed while it was copied");
        return -1;
    }
    memcpy(hex, stream_hex, 65);
    return 0;
}

static int pba_session(const struct zcl_publish_alias *req, const char *mode,
                       const char *root)
{
    char lease[PATH_MAX];
    char pid_text[32];
    const char *verify = req->verify_tool ? req->verify_tool
                                          : "tools/dev/source-identity.sh";
    pid_t pid;
    int status = 0;
    int nw = snprintf(lease, sizeof lease,
                      "%s/epochs/%s/.leases/publisher-check", root, req->epoch);
    if (nw < 0 || nw >= (int)sizeof lease)
        return 2;
    (void)snprintf(pid_text, sizeof pid_text, "%ld", (long)getpid());
    pid = fork();
    if (pid < 0)
        return 2;
    if (pid == 0) {
        int sink = open("/dev/null", O_WRONLY);
        const char *argv[] = {
            req->session_tool, mode, req->session, lease, root, "-", "1",
            req->source_id, req->complete, req->mutation, req->compiler_id,
            req->epoch, req->profile, req->compile_flags, req->link_flags,
            req->cc, req->cxx, pid_text, verify, NULL};
        if (sink >= 0) {
            (void)dup2(sink, STDOUT_FILENO);
            (void)close(sink);
        }
        execv(req->session_tool, (char *const *)argv);
        _exit(127);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return 2;
    }
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 2;
}

static void pba_announce(const struct zcl_publish_alias *req, const char *hex)
{
    char line[PATH_MAX * 2 + 128];
    int n = snprintf(line, sizeof line,
                     "publish-build-alias: %s <= epoch %s sha256=%s\n",
                     req->alias, req->epoch, hex);
    if (n > 0)
        pba_write_all(STDOUT_FILENO, line, (size_t)n);
}

#endif /* !_WIN32 */

int zcl_publish_build_alias(const struct zcl_publish_alias *req)
{
#if defined(_WIN32)
    (void)req;
    pba_msg(req ? req->err_fd : -1,
            "Windows alias publication is unavailable");
    return 2;
#else
    char root[PATH_MAX];
    char tmp_path[PATH_MAX];
    char hex[65];
    char staged_hex[65];
    struct stat tmp_id;
    int lock_fd;
    int rc;
    if (pba_validate(req) != 0)
        return 2;
    if (pba_object_root(req->session, req->epoch, root, sizeof root) != 0) {
        pba_msg(req->err_fd, "could not derive object root from session path");
        return 2;
    }
    lock_fd = pba_lock(req);
    if (lock_fd < 0)
        return 2;
    rc = pba_session(req, "check", root);
    if (rc != 0) {
        (void)close(lock_fd);
        return rc;
    }
    if (pba_stage(req, tmp_path, sizeof tmp_path, &tmp_id, hex) != 0) {
        (void)close(lock_fd);
        return 2;
    }
    /* Source authority is rechecked immediately before the rename. */
    rc = pba_session(req, "verify", root);
    if (rc != 0) {
        (void)unlink(tmp_path);
        (void)close(lock_fd);
        return rc;
    }
    /* Read back the staged temp file via O_NOFOLLOW and verify both inode
     * identity and on-disk SHA-256 before publishing it onto the alias. */
    if (pba_sha256_file_id(tmp_path, &tmp_id, staged_hex) != 0 ||
        strcmp(staged_hex, hex) != 0) {
        (void)unlink(tmp_path);
        pba_msg(req->err_fd, "staged alias changed before publication");
        (void)close(lock_fd);
        return 2;
    }
    if (rename(tmp_path, req->alias) != 0) {
        (void)unlink(tmp_path);
        pba_msg(req->err_fd, "could not publish alias");
        (void)close(lock_fd);
        return 2;
    }
    pba_announce(req, hex);
    (void)close(lock_fd);
    return 0;
#endif
}
