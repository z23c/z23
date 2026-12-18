/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Encode, validate and persist sealed source-tree Merkle snapshots. */

#include "codeindex_merkle_internal.h"

#include "base/serialize_le.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

enum { MERKLE_SNAPSHOT_MAX = 64u * 1024u * 1024u };

static const char merkle_snapshot_format[] =
    "zcl.codeindex.source_tree.merkle.v4";
static const char merkle_snapshot_name[] = "source_tree.merkle";
static const char merkle_snapshot_seal_domain[] =
    "zcl.codeindex.source_tree.merkle.seal.v1";
/* ── the snapshot: a flat, sorted, self-describing byte image ─────────── */

void merkle_snapshot_free(struct merkle_snapshot *s)
{
    if (!s) return;
    free(s->leaves);
    free(s->nodes);
    s->leaves = NULL;
    s->nodes = NULL;
    s->nleaves = s->nnodes = 0;
}
struct merkle_cursor { // hardening-ok: bounded cursor moved intact from the sealed snapshot codec
    const unsigned char *p;
    size_t               left;
    bool                 bad;
};
static void merkle_snapshot_seal(const unsigned char *image, size_t len, unsigned char out[32])
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const unsigned char *)merkle_snapshot_seal_domain,
                   sizeof(merkle_snapshot_seal_domain));
    sha3_256_write(&sha, image, len);
    sha3_256_finalize(&sha, out);
}

static bool merkle_take(struct merkle_cursor *c, void *dst, size_t n)
{
    if (c->bad || c->left < n) { c->bad = true; return false; }
    memcpy(dst, c->p, n);
    c->p += n;
    c->left -= n;
    return true;
}

static uint32_t merkle_take_u32(struct merkle_cursor *c)
{
    unsigned char b[4] = {0};
    if (!merkle_take(c, b, 4)) return 0;
    return zcl_read_u32_le(b);
}

static uint64_t merkle_take_u64(struct merkle_cursor *c)
{
    unsigned char b[8] = {0};
    if (!merkle_take(c, b, 8)) return 0;
    return zcl_read_u64_le(b);
}

static bool merkle_take_path(struct merkle_cursor *c, char out[256])
{
    unsigned char lb[2] = {0};
    if (!merkle_take(c, lb, 2)) return false;
    size_t len = zcl_read_u16_le(lb);
    if (len >= 256) { c->bad = true; return false; }
    if (!merkle_take(c, out, len)) return false;
    out[len] = '\0';
    return memchr(out, '\0', len) == NULL;
}

static void merkle_put(unsigned char **w, const void *src, size_t n)
{
    memcpy(*w, src, n);
    *w += n;
}

static void merkle_put_u32(unsigned char **w, uint32_t v)
{
    zcl_write_u32_le(*w, v);
    *w += 4;
}

static void merkle_put_u64(unsigned char **w, uint64_t v)
{
    zcl_write_u64_le(*w, v);
    *w += 8;
}

static void merkle_put_path(unsigned char **w, const char *p)
{
    size_t len = strlen(p);
    zcl_write_u16_le(*w, (uint16_t)len);
    *w += 2;
    merkle_put(w, p, len);
}

static void merkle_snapshot_read_leaves(struct merkle_cursor *c, struct merkle_leaf_rec *leaves,
                                        uint32_t nleaves)
{
    for (uint32_t i = 0; i < nleaves && !c->bad; i++) {
        struct merkle_leaf_rec *l = &leaves[i];
        if (!merkle_take_path(c, l->path)) break;
        (void)merkle_take(c, l->digest.bytes, 32);
        (void)merkle_take(c, l->content_digest.bytes, 32);
        l->size = merkle_take_u64(c);
        l->key.dev = merkle_take_u64(c);
        l->key.ino = merkle_take_u64(c);
        l->key.size = merkle_take_u64(c);
        l->key.mtime_sec = merkle_take_u64(c);
        l->key.mtime_nsec = merkle_take_u64(c);
        l->key.ctime_sec = merkle_take_u64(c);
        l->key.ctime_nsec = merkle_take_u64(c);
        if (i > 0 && strcmp(leaves[i - 1].path, l->path) >= 0) c->bad = true;
    }
}

static void merkle_snapshot_read_nodes(struct merkle_cursor *c, struct merkle_node_rec *nodes,
                                       uint32_t nnodes)
{
    for (uint32_t i = 0; i < nnodes && !c->bad; i++) {
        struct merkle_node_rec *nd = &nodes[i];
        if (!merkle_take_path(c, nd->path)) break;
        (void)merkle_take(c, nd->digest.bytes, 32);
        nd->direct_children = merkle_take_u32(c);
        nd->file_count = merkle_take_u32(c);
        nd->dir_count = merkle_take_u32(c);
        nd->total_bytes = merkle_take_u64(c);
        if (i > 0 && strcmp(nodes[i - 1].path, nd->path) >= 0) c->bad = true;
    }
}

static bool merkle_snapshot_payload_valid(unsigned char *img, size_t len)
{
    if (len <= 32) return false;
    size_t payload_len = len - 32;
    unsigned char expected_seal[32];
    merkle_snapshot_seal(img, payload_len, expected_seal);
    return memcmp(expected_seal, img + payload_len, 32) == 0;
}

static bool merkle_snapshot_counts_valid(const struct merkle_cursor *c,
                                         uint32_t nleaves, uint32_t nnodes)
{
    return !c->bad && nnodes != 0 && nleaves <= (MERKLE_SNAPSHOT_MAX / 64) &&
           nnodes <= (MERKLE_SNAPSHOT_MAX / 64);
}

static bool merkle_snapshot_root_valid(const struct merkle_cursor *c,
                                        const struct merkle_node_rec *nodes,
                                        const unsigned char root_digest[32])
{
    return !c->bad && c->left == 0 && nodes[0].path[0] == '\0' &&
           memcmp(nodes[0].digest.bytes, root_digest, 32) == 0;
}

static bool merkle_snapshot_decode(unsigned char *img, size_t len,
                                   struct merkle_snapshot *out, bool *found)
{
    if (!merkle_snapshot_payload_valid(img, len)) {
        free(img);
        return true;
    }
    size_t payload_len = len - 32;
    struct merkle_cursor c = {.p = img, .left = payload_len, .bad = false};
    char format[256];
    if (!merkle_take_path(&c, format) ||
        strcmp(format, merkle_snapshot_format) != 0) {
        free(img);
        return true;
    }
    uint32_t nleaves = merkle_take_u32(&c);
    uint32_t nnodes = merkle_take_u32(&c);
    unsigned char root_digest[32];
    (void)merkle_take(&c, root_digest, 32);
    if (!merkle_snapshot_counts_valid(&c, nleaves, nnodes)) {
        free(img);
        return true;
    }
    struct merkle_leaf_rec *leaves = nleaves
        ? zcl_malloc((size_t)nleaves * sizeof(*leaves), "ci_merkle_snap_leaves") : NULL;
    struct merkle_node_rec *nodes =
        zcl_malloc((size_t)nnodes * sizeof(*nodes), "ci_merkle_snap_nodes");
    if ((nleaves && !leaves) || !nodes) {
        free(leaves);
        free(nodes);
        free(img);
        LOG_FAIL("codeindex", "allocate merkle snapshot records");
    }
    if (leaves) memset(leaves, 0, (size_t)nleaves * sizeof(*leaves));
    memset(nodes, 0, (size_t)nnodes * sizeof(*nodes));
    merkle_snapshot_read_leaves(&c, leaves, nleaves);
    merkle_snapshot_read_nodes(&c, nodes, nnodes);
    free(img);
    if (!merkle_snapshot_root_valid(&c, nodes, root_digest)) {
        free(leaves);
        free(nodes);
        return true;
    }
    out->leaves = leaves;
    out->nleaves = nleaves;
    out->nodes = nodes;
    out->nnodes = nnodes;
    *found = true;
    return true;
}

static unsigned char *merkle_snapshot_encode(const struct ci_merkle *m, size_t *total_out)
{
    size_t need = sizeof(merkle_snapshot_format) + 2 + 4 + 4 + 32 + 32;
    for (uint32_t i = 0; i < m->nleaves; i++)
        need += 2 + strlen(m->leaves[i].path) + 32 + 32 + 8 * 8;
    for (uint32_t i = 0; i < m->nnodes; i++)
        need += 2 + strlen(m->nodes[i].path) + 32 + 4 + 4 + 4 + 8;
    unsigned char *img = zcl_malloc(need, "ci_merkle_snapshot_out");
    if (!img) LOG_NULL("codeindex", "allocate merkle snapshot output");
    unsigned char *w = img;
    merkle_put_path(&w, merkle_snapshot_format);
    merkle_put_u32(&w, m->nleaves);
    merkle_put_u32(&w, m->nnodes);
    merkle_put(&w, m->root.bytes, 32);
    for (uint32_t i = 0; i < m->nleaves; i++) {
        const struct merkle_leaf_rec *l = &m->leaves[i];
        merkle_put_path(&w, l->path);
        merkle_put(&w, l->digest.bytes, 32);
        merkle_put(&w, l->content_digest.bytes, 32);
        merkle_put_u64(&w, l->size);
        merkle_put_u64(&w, l->key.dev);
        merkle_put_u64(&w, l->key.ino);
        merkle_put_u64(&w, l->key.size);
        merkle_put_u64(&w, l->key.mtime_sec);
        merkle_put_u64(&w, l->key.mtime_nsec);
        merkle_put_u64(&w, l->key.ctime_sec);
        merkle_put_u64(&w, l->key.ctime_nsec);
    }
    for (uint32_t i = 0; i < m->nnodes; i++) {
        const struct merkle_node_rec *nd = &m->nodes[i];
        merkle_put_path(&w, nd->path);
        merkle_put(&w, nd->digest.bytes, 32);
        merkle_put_u32(&w, nd->direct_children);
        merkle_put_u32(&w, nd->file_count);
        merkle_put_u32(&w, nd->dir_count);
        merkle_put_u64(&w, nd->total_bytes);
    }
    size_t payload_len = (size_t)(w - img);
    merkle_snapshot_seal(img, payload_len, w);
    w += 32;
    *total_out = (size_t)(w - img);
    return img;
}

#if !defined(_WIN32)
static _Atomic uint64_t g_merkle_tmp_seq = 1;
#endif
/* Open <root>/.codeindex as a directory capability. `create` mkdirs it. Same
 * owner-controlled posture codeindex_build.c requires of the same directory: a
 * cache another user can write is a cache that can answer for us. */
#if defined(_WIN32)
static bool merkle_snapshot_load_platform(const char *root, struct merkle_snapshot *out, bool *found)
{
    *found = false;
    memset(out, 0, sizeof(*out));
    unsigned char *image = NULL;
    size_t length = 0;
    bool image_found = false;
    if (!ci_merkle_snapshot_image_load_windows(
            root, merkle_snapshot_name, MERKLE_SNAPSHOT_MAX, &image, &length,
            &image_found))
        return false;
    if (!image_found) return true;
    return merkle_snapshot_decode(image, length, out, found);
}
static bool merkle_snapshot_save_platform(const char *root, const struct ci_merkle *m)
{
    size_t total = 0;
    unsigned char *img = merkle_snapshot_encode(m, &total);
    if (!img) return false;
    bool ok = ci_merkle_snapshot_image_save_windows(
        root, merkle_snapshot_name, img, total);
    free(img);
    return ok;
}
static bool merkle_snapshot_forget_platform(const char *root)
{
    if (!root) LOG_FAIL("codeindex", "Cannot clear the cached source fingerprint: provide the source directory.");
    return ci_merkle_snapshot_image_forget_windows(root, merkle_snapshot_name);
}
#else
static int merkle_open_dir(const char *root, bool create)
{
    char dir[CI_PATH_MAX];
    int n = snprintf(dir, sizeof(dir), "%s/.codeindex", root);
    if (n <= 0 || (size_t)n >= sizeof(dir)) return -1;
    if (create && mkdir(dir, 0755) != 0 && errno != EEXIST) return -1;
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & (S_IWGRP | S_IWOTH))) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool merkle_snapshot_read_image(int fd, unsigned char *img, size_t len)
{
    size_t done = 0;
    bool read_ok = true;
    while (done < len) {
        ssize_t got = read(fd, img + done, len - done);
        if (got < 0) {
            if (errno == EINTR) continue;
            read_ok = false;
            break;
        }
        if (got == 0) { read_ok = false; break; }
        done += (size_t)got;
    }
    return read_ok;
}

/* Load the snapshot. A missing, truncated, wrong-format, or out-of-order image
 * is simply not a snapshot: *found stays false and the caller does a cold pass.
 * Never an error return, because there is nothing to reconcile. */
static bool merkle_snapshot_load_platform(const char *root, struct merkle_snapshot *out, bool *found)
{
    *found = false;
    memset(out, 0, sizeof(*out));
    int dirfd = merkle_open_dir(root, false);
    if (dirfd < 0) return true;
    int fd = openat(dirfd, merkle_snapshot_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    close(dirfd);
    if (fd < 0) return true;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_uid != geteuid() || (st.st_mode & (S_IWGRP | S_IWOTH)) ||
        (uint64_t)st.st_size > MERKLE_SNAPSHOT_MAX) {
        close(fd);
        return true;
    }
    size_t len = (size_t)st.st_size;
    unsigned char *img = zcl_malloc(len, "ci_merkle_snapshot");
    if (!img) {
        close(fd);
        LOG_FAIL("codeindex", "allocate merkle snapshot image (%zu bytes)", len);
    }
    bool read_ok = merkle_snapshot_read_image(fd, img, len);
    close(fd);
    if (!read_ok) {
        free(img);
        return true; /* unreadable cache == no cache */
    }
    return merkle_snapshot_decode(img, len, out, found);
}

static bool merkle_snapshot_write_image(int fd, const unsigned char *img, size_t total)
{
    size_t done = 0;
    bool ok = true;
    while (done < total) {
        ssize_t put = write(fd, img + done, total - done);
        if (put < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        done += (size_t)put;
    }
    return ok;
}

/* Publish a snapshot: private O_EXCL temp beside the target, fsync, atomic
 * rename. A crash mid-write leaves the previous snapshot (or none), and either
 * way the next refresh is correct — only slower. */
static bool merkle_snapshot_save_platform(const char *root, const struct ci_merkle *m)
{
    size_t total = 0;
    unsigned char *img = merkle_snapshot_encode(m, &total);
    if (!img) return false;
    int dirfd = merkle_open_dir(root, true);
    if (dirfd < 0) {
        free(img);
        LOG_FAIL("codeindex", "open index directory for merkle snapshot: %s", strerror(errno));
    }
    char tmp[128];
    uint64_t seq = atomic_fetch_add_explicit(&g_merkle_tmp_seq, 1, memory_order_relaxed);
    (void)snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%llu", merkle_snapshot_name,
                   (long)getpid(), (unsigned long long)seq);
    int fd = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC |
                                    O_NOFOLLOW, 0600);
    if (fd < 0) {
        int saved = errno;
        close(dirfd);
        free(img);
        LOG_FAIL("codeindex", "create merkle snapshot temp: %s", strerror(saved));
    }
    bool ok = merkle_snapshot_write_image(fd, img, total);
    free(img);
    if (ok && fsync(fd) != 0) ok = false;
    close(fd);
    if (ok && renameat(dirfd, tmp, dirfd, merkle_snapshot_name) != 0) ok = false;
    if (!ok) (void)unlinkat(dirfd, tmp, 0);
    if (ok) (void)fsync(dirfd);
    close(dirfd);
    if (!ok)
        LOG_FAIL("codeindex", "publish merkle snapshot failed: %s", strerror(errno));
    return true;
}

static bool merkle_snapshot_forget_platform(const char *root)
{
    if (!root) LOG_FAIL("codeindex", "Cannot clear the cached source fingerprint: provide the source directory.");
    int dirfd = merkle_open_dir(root, false);
    if (dirfd < 0) return true;
    int rc = unlinkat(dirfd, merkle_snapshot_name, 0);
    int saved = errno;
    close(dirfd);
    if (rc != 0 && saved != ENOENT)
        LOG_FAIL("codeindex", "Cannot remove the cached source fingerprint. Check index directory permissions and retry: %s", strerror(saved));
    return true;
}
#endif

bool merkle_snapshot_load(const char *root, struct merkle_snapshot *out, bool *found)
{
    return merkle_snapshot_load_platform(root, out, found);
}

bool merkle_snapshot_save(const char *root, const struct ci_merkle *m)
{
    return merkle_snapshot_save_platform(root, m);
}

bool ci_merkle_forget(const char *root)
{
    return merkle_snapshot_forget_platform(root);
}
