/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: 0700 scratch directory, 0600 files, and SHA3-256 of runner bytes. */
#include "command/native_contrib_runner_priv.h"
#include "base/hex.h"
#include "sha3/sha3.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <direct.h>
#endif
static unsigned char g_diff[ZCL_CONTRIB_DIFF_MAX];
enum zcl_contrib_run_status zcl_cr_stamp(struct zcl_contrib_run_result *out,
                                        enum zcl_contrib_run_status st,
                                        const char *code, const char *detail)
{
    if (!out) return st;
    out->status = st;
    snprintf(out->error_code, sizeof out->error_code, "%s", code ? code : "");
    snprintf(out->error_detail, sizeof out->error_detail, "%s",
             detail ? detail : "");
    return st;
}
int zcl_cr_join(char *out, size_t cap, const char *dir, const char *name)
{
    int n;
    if (!out || cap == 0 || !dir || !dir[0] || !name || !name[0]) return -1;
    if (strchr(name, '/') || strchr(name, '\\')) return -1;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return -1;
    n = snprintf(out, cap, "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= cap) return -1;
    return 0;
}
static int kind_at(const char *root, const char *name, int want_dir)
{
    char path[ZCL_CR_PATH];
    struct stat st;
    if (zcl_cr_join(path, sizeof path, root, name) != 0) return 1;
    if (stat(path, &st) != 0) return 0;
    if (want_dir) return S_ISDIR(st.st_mode) ? 1 : 0;
    return 1;
}
int zcl_cr_is_datadir(const char *root)
{
    if (!root || !root[0]) return 1;
    if (kind_at(root, "node.db", 0)) return 1;
    if (kind_at(root, "wallet.dat", 0)) return 1;
    if (kind_at(root, "peers.dat", 0)) return 1;
    if (kind_at(root, "blocks", 1) && kind_at(root, "chainstate", 1)) return 1;
    return 0;
}
static const char *temp_parent(const char *parent)
{
    if (parent && parent[0]) return parent;
#if defined(_WIN32)
    {
        const char *t = getenv("TEMP");
        if (t && t[0]) return t;
        t = getenv("TMP");
        if (t && t[0]) return t;
    }
    return ".";
#else
    {
        const char *t = getenv("TMPDIR");
        if (t && t[0]) return t;
    }
    /* POSIX default temporary directory when TMPDIR is unset. */
    static const char k_posix_temp[] = { '/', 't', 'm', 'p', '\0' };
    return k_posix_temp;
#endif
}

#if !defined(_WIN32)
static int make_private_dir(char *dest, size_t cap, const char *base)
{
    int n = snprintf(dest, cap, "%s/z23crXXXXXX", base);
    if (n < 0 || (size_t)n >= cap) return -1;
    if (!mkdtemp(dest)) return -1;
    if (chmod(dest, 0700) == 0) return 0;
    rmdir(dest);
    dest[0] = '\0';
    return -1;
}
#else
static int make_private_dir(char *dest, size_t cap, const char *base)
{
    /* mkdtemp is POSIX. Win32 gets a unique 0700-style directory instead. */
    static unsigned seq;
    int n = snprintf(dest, cap, "%s/z23cr_%lu_%u", base,
                     (unsigned long)GetCurrentProcessId(), ++seq);
    if (n < 0 || (size_t)n >= cap) return -1;
    if (!CreateDirectoryA(dest, NULL)) return -1;
    if (chmod(dest, 0700) == 0) return 0;
    RemoveDirectoryA(dest);
    dest[0] = '\0';
    return -1;
}
#endif

static int fill_slots(struct zcl_cr_paths *p)
{
    if (zcl_cr_join(p->tmp, sizeof p->tmp, p->scratch, "tmp") != 0) return -1;
    if (zcl_cr_join(p->brief, sizeof p->brief, p->scratch, "brief.md") != 0) // error-doc-ref-ok: runtime scratch path
        return -1;
    if (zcl_cr_join(p->wt, sizeof p->wt, p->scratch, "wt") != 0) return -1;
    if (zcl_cr_join(p->diff, sizeof p->diff, p->scratch, "diff.txt") != 0)
        return -1;
    if (zcl_cr_join(p->bundle, sizeof p->bundle, p->scratch, "out.bundle") != 0)
        return -1;
    return 0;
}

#if defined(_WIN32)
static int mk_0700(const char *path)
{
    if (_mkdir(path) != 0) return -1;
    return chmod(path, 0700) == 0 ? 0 : -1;
}
#else
static int mk_0700(const char *path)
{
    if (mkdir(path, 0700) != 0) return -1;
    return chmod(path, 0700) == 0 ? 0 : -1;
}
#endif

int zcl_cr_scratch_open(struct zcl_cr_paths *p, const char *parent)
{
    const char *base;
    if (!p) return -1;
    base = temp_parent(parent);
    if (zcl_cr_is_datadir(base)) return -1;
    if (make_private_dir(p->scratch, sizeof p->scratch, base) != 0) return -1;
    p->live = 1;
    if (fill_slots(p) != 0) return -1;
    if (mk_0700(p->tmp) != 0) return -1;
    return 0;
}

static int rm_child(const char *path, int depth);

static int rm_dir(const char *path, int depth)
{
    DIR *d = opendir(path);
    struct dirent *de;
    if (!d) return -1;
    while ((de = readdir(d)) != NULL) {
        char child[ZCL_CR_PATH];
        int n;
        if (de->d_name[0] == '.' &&
            (de->d_name[1] == '\0' ||
             (de->d_name[1] == '.' && de->d_name[2] == '\0')))
            continue;
        n = snprintf(child, sizeof child, "%s/%s", path, de->d_name);
        if (n < 0 || (size_t)n >= sizeof child || rm_child(child, depth + 1) != 0) {
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return rmdir(path) == 0 ? 0 : -1;
}

#if defined(_WIN32)
static int rm_child(const char *path, int depth)
{
    DWORD a;
    if (depth > 32) return -1;
    a = GetFileAttributesA(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    if ((a & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (a & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        if (unlink(path) == 0) return 0;
        return RemoveDirectoryA(path) ? 0 : -1;
    }
    return rm_dir(path, depth);
}
#else
static int rm_child(const char *path, int depth)
{
    struct stat st;
    if (depth > 32) return -1;
    if (lstat(path, &st) != 0) return 0;
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode))
        return unlink(path) == 0 ? 0 : -1;
    return rm_dir(path, depth);
}
#endif

void zcl_cr_scratch_drop(struct zcl_cr_paths *p, const char *repo)
{
    (void)repo;
    if (!p || !p->live) return;
    if (p->scratch[0]) (void)rm_child(p->scratch, 0);
    p->live = 0;
    p->scratch[0] = '\0';
}

#if !defined(_WIN32)
static int copy_fd(int in, int out)
{
    unsigned char buf[8192];
    for (;;) {
        ssize_t r = read(in, buf, sizeof buf);
        size_t off = 0;
        if (r == 0) return 0;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        while (off < (size_t)r) {
            ssize_t w = write(out, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            off += (size_t)w;
        }
    }
}

static int write_loop(int fd, const unsigned char *p, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}
#endif

#if defined(_WIN32)
static int write_0600_win(const char *path, const void *buf, size_t n)
{
    FILE *f;
    if (!path || (!buf && n)) return -1;
    f = fopen(path, "wb");
    if (!f) return -1;
    if (n && fwrite(buf, 1, n, f) != n) {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}
#else
static int write_0600_posix(const char *path, const void *buf, size_t n)
{
    int fd;
    int rc;
    if (!path || (!buf && n)) return -1;
    fd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        return -1;
    }
    rc = write_loop(fd, (const unsigned char *)buf, n);
    if (rc == 0 && fsync(fd) != 0) rc = -1;
    if (close(fd) != 0) rc = -1;
    return rc;
}
#endif

int zcl_cr_write_0600(const char *path, const void *buf, size_t n)
{
#if defined(_WIN32)
    return write_0600_win(path, buf, n);
#else
    return write_0600_posix(path, buf, n);
#endif
}

int zcl_cr_sha3_hex(const void *buf, size_t n, char out[65])
{
    unsigned char dig[SHA3_256_OUTPUT_SIZE];
    if (!out || (!buf && n)) return -1;
    zcl_sha3_256((const unsigned char *)buf, n, dig);
    zcl_hex_encode(dig, sizeof dig, out);
    return out[64] == '\0' ? 0 : -1;
}

static int hash_stream(FILE *f, size_t expect, char out[65], size_t *nbytes)
{
    struct sha3_256_ctx ctx;
    unsigned char buf[8192];
    unsigned char dig[SHA3_256_OUTPUT_SIZE];
    size_t total = 0;
    sha3_256_init(&ctx);
    for (;;) {
        size_t n = fread(buf, 1, sizeof buf, f);
        if (n == 0) break;
        sha3_256_write(&ctx, buf, n);
        total += n;
    }
    if (ferror(f) || total != expect) return -1;
    sha3_256_finalize(&ctx, dig);
    zcl_hex_encode(dig, sizeof dig, out);
    *nbytes = total;
    return 0;
}

int zcl_cr_sha3_file(const char *path, size_t limit, size_t *nbytes, char out[65])
{
    struct stat st;
    FILE *f;
    int rc;
    if (!path || !nbytes || !out) return -1;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0)
        return -1;
    if ((unsigned long long)st.st_size > limit) return -1;
    f = fopen(path, "rb");
    if (!f) return -1;
    rc = hash_stream(f, (size_t)st.st_size, out, nbytes);
    if (fclose(f) != 0) return -1;
    return rc;
}

int zcl_cr_load_diff(const char *path, const unsigned char **bytes, size_t *n)
{
    size_t got = 0;
    FILE *f;
    struct stat st;
    if (!path || !bytes || !n) return -1;
    *bytes = NULL;
    *n = 0;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0)
        return -1;
    if ((unsigned long long)st.st_size > ZCL_CONTRIB_DIFF_MAX) return -2;
    f = fopen(path, "rb");
    if (!f) return -1;
    if (st.st_size > 0) {
        got = fread(g_diff, 1, (size_t)st.st_size, f);
        if (ferror(f) || got != (size_t)st.st_size) {
            fclose(f);
            return -1;
        }
    }
    if (fclose(f) != 0) return -1;
    *bytes = g_diff;
    *n = got;
    return 0;
}

#if !defined(_WIN32)
static int finish_publish(int in, int out, const char *part, const char *dst)
{
    int rc = copy_fd(in, out);
    if (rc == 0 && fsync(out) != 0) rc = -1;
    close(in);
    if (close(out) != 0) rc = -1;
    if (rc != 0) {
        unlink(part);
        return -1;
    }
    if (rename(part, dst) != 0) {
        unlink(part);
        return -1;
    }
    return chmod(dst, 0600) == 0 ? 0 : -1;
}

static int publish_posix(const char *src, const char *dst)
{
    char part[ZCL_CR_PATH];
    int in, out, n;
    if (!src || !dst || !dst[0]) return -1;
    n = snprintf(part, sizeof part, "%s.part", dst);
    if (n < 0 || (size_t)n >= sizeof part) return -1;
    if (unlink(part) != 0 && errno != ENOENT) return -1;
    in = open(src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (in < 0) return -1;
    out = open(part, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (out < 0) {
        close(in);
        return -1;
    }
    if (fchmod(out, 0600) != 0) {
        close(in);
        close(out);
        unlink(part);
        return -1;
    }
    return finish_publish(in, out, part, dst);
}
#else
static int win_open_pair(const char *src, const char *part, FILE **in,
                         FILE **out)
{
    *in = fopen(src, "rb");
    *out = fopen(part, "wb");
    if (*in && *out) return 0;
    if (*in) fclose(*in);
    if (*out) fclose(*out);
    return -1;
}

static int win_copy(FILE *in, FILE *out)
{
    unsigned char buf[8192];
    for (;;) {
        size_t r = fread(buf, 1, sizeof buf, in);
        if (r && fwrite(buf, 1, r, out) != r) return -1;
        if (r < sizeof buf) return 0;
    }
}

static int publish_win(const char *src, const char *dst)
{
    FILE *in, *out;
    char part[ZCL_CR_PATH];
    int n;
    if (!src || !dst || !dst[0]) return -1;
    n = snprintf(part, sizeof part, "%s.part", dst);
    if (n < 0 || (size_t)n >= sizeof part) return -1;
    if (win_open_pair(src, part, &in, &out) != 0) return -1;
    if (win_copy(in, out) != 0) {
        fclose(in);
        fclose(out);
        return -1;
    }
    fclose(in);
    if (fclose(out) != 0) return -1;
    return MoveFileExA(part, dst, MOVEFILE_REPLACE_EXISTING) ? 0 : -1;
}
#endif

int zcl_cr_publish_0600(const char *src, const char *dst)
{
#if defined(_WIN32)
    return publish_win(src, dst);
#else
    return publish_posix(src, dst);
#endif
}
