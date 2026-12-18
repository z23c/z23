/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0.
 * Fixed-TU verifier prerequisite: canonical whole-tree byte identity.
 * This program does not attest, sign, or authorize reuse. In particular,
 * same-UID ownership checks cannot replace a root-owned read-only jail. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tree_closure.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_ENTRIES 200000u
#define MAX_DIR_ENTRIES 16384u
#define MAX_DEPTH 64u
#define MAX_BYTES (4ULL * 1024ULL * 1024ULL * 1024ULL)

struct walker {
    struct sha3_256_ctx hash;
    struct sha3_256_ctx content;
    const char *root;
    uid_t owner;
    const uid_t *hash_uid;
    uint64_t bytes;
    unsigned entries;
    const char *error;
};

static void put_u64(struct sha3_256_ctx *h, uint64_t n)
{
    unsigned char b[8];
    zcl_write_u64_le(b, n);
    sha3_256_write(h, b, sizeof(b));
}

static void put_bytes(struct sha3_256_ctx *h, const void *p, size_t n)
{
    put_u64(h, n);
    sha3_256_write(h, p, n);
}

static void both_write(struct walker *w, const void *p, size_t n)
{
    sha3_256_write(&w->hash, p, n);
    sha3_256_write(&w->content, p, n);
}

static void both_u64(struct walker *w, uint64_t n)
{
    put_u64(&w->hash, n);
    put_u64(&w->content, n);
}

static void both_bytes(struct walker *w, const void *p, size_t n)
{
    put_bytes(&w->hash, p, n);
    put_bytes(&w->content, p, n);
}

static int name_order(const void *a, const void *b)
{
    const char *const *x = a, *const *y = b;
    return strcmp(*x, *y);
}

static int same_stat(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
           a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

/* Constant-time SHA3-256 compare. One volatile accumulator, no early exit. */
static int tc_sha3_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; i++)
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    return diff == 0;
}

/* "." and ".." are traversal. An empty span is a repeated slash, not a hop. */
static int tc_component_bad(const char *s, size_t n)
{
    if (n == 1u && s[0] == '.') return 1;
    if (n == 2u && s[0] == '.' && s[1] == '.') return 1;
    return 0;
}

static int tc_path_bad(const char *path)
{
    const char *p;
    if (!path || path[0] != '/') return 1;
    p = path;
    while (*p) {
        const char *s;
        if (*p == '/') { p++; continue; }
        s = p;
        while (*p && *p != '/') p++;
        if (tc_component_bad(s, (size_t)(p - s))) return 1;
    }
    return 0;
}

static int bytes_fit(uint64_t used, uint64_t add)
{
    if (add > MAX_BYTES || used > MAX_BYTES - add) return 0;
    return 1;
}

static int safe_owner(struct walker *w, const struct stat *st, int symlink)
{
    if (st->st_uid != w->owner) { w->error = "owner_mismatch"; return 0; }
    if (!symlink && (st->st_mode & 0022) != 0) {
        w->error = "writable_entry";
        return 0;
    }
    return 1;
}

static int tree_path(char out[PATH_MAX], const char *root, const char *rel)
{
    int n = snprintf(out, PATH_MAX, "%s%s%s", root, *rel ? "/" : "", rel);
    return n >= 0 && n < PATH_MAX;
}

/* realpath resolves every link in a chain. A dangling link is refused: it
 * cannot silently become a readable input without changing this tree. */
static int safe_link(struct walker *w, const char *rel)
{
    char path[PATH_MAX], resolved[PATH_MAX];
    if (!tree_path(path, w->root, rel) || !realpath(path, resolved)) {
        w->error = "symlink_unresolved";
        return 0;
    }
    size_t n = strlen(w->root);
    if (strncmp(resolved, w->root, n) != 0 ||
        (resolved[n] != '/' && resolved[n] != '\0')) {
        w->error = "symlink_escapes_root";
        return 0;
    }
    return 1;
}

static int visit(struct walker *w, int parent, const char *name,
                 const char *rel, unsigned depth);

struct dir_names {
    char **v;
    size_t count, cap;
};

static void free_names(struct dir_names *names)
{
    for (size_t i = 0; i < names->count; i++) free(names->v[i]);
    free(names->v);
}

static int names_grow(struct walker *w, struct dir_names *names)
{
    size_t next = 32u;
    char **grown;
    if (names->cap != 0u) {
        if (names->cap > SIZE_MAX / 2u) {
            w->error = "allocation_failed";
            return 0;
        }
        next = names->cap * 2u;
    }
    if (next > SIZE_MAX / sizeof(*names->v)) {
        w->error = "allocation_failed";
        return 0;
    }
    grown = zcl_realloc(names->v, next * sizeof(*names->v),
                        "tree_closure_names");
    if (!grown) { w->error = "allocation_failed"; return 0; }
    names->v = grown;
    names->cap = next;
    return 1;
}

static int add_name(struct walker *w, struct dir_names *names, const char *name)
{
    if (names->count == MAX_DIR_ENTRIES) {
        w->error = "directory_limit";
        return 0;
    }
    if (names->cap == names->count && !names_grow(w, names)) return 0;
    names->v[names->count] = zcl_strdup(name, "tree_closure_name");
    if (!names->v[names->count]) {
        w->error = "allocation_failed";
        return 0;
    }
    names->count++;
    return 1;
}

static void close_set(struct walker *w, int fd, const char *open_err)
{
    if (close(fd) != 0) w->error = "directory_close_failed";
    else if (!w->error) w->error = open_err;
}

static int read_names(struct walker *w, int fd, struct dir_names *names)
{
    int dupfd = dup(fd);
    if (dupfd < 0) { w->error = "directory_open_failed"; return 0; }
    DIR *dir = fdopendir(dupfd);
    if (!dir) {
        close_set(w, dupfd, "directory_open_failed");
        return 0;
    }
    int ok = 1;
    errno = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 ||
            strcmp(ent->d_name, "..") == 0) continue;
        if (strchr(ent->d_name, '/') != NULL) {
            w->error = "path_traversal";
            ok = 0;
            break;
        }
        if (!add_name(w, names, ent->d_name)) { ok = 0; break; }
        errno = 0;
    }
    if (errno != 0 && ok) { w->error = "directory_read_failed"; ok = 0; }
    if (closedir(dir) != 0 && ok) { w->error = "directory_close_failed"; ok = 0; }
    if (ok && names->count > 1)
        qsort(names->v, names->count, sizeof(*names->v), name_order);
    return ok;
}

static int walk_names(struct walker *w, int fd, const char *rel,
                      unsigned depth, const struct dir_names *names)
{
    for (size_t i = 0; i < names->count; i++) {
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s%s%s", rel,
                         *rel ? "/" : "", names->v[i]);
        if (n < 0 || n >= (int)sizeof(child)) {
            w->error = "path_limit";
            return 0;
        }
        if (!visit(w, fd, names->v[i], child, depth + 1)) return 0;
    }
    return 1;
}

static int visit_dir(struct walker *w, int fd, const char *rel,
                     const struct stat *before, unsigned depth)
{
    struct dir_names names = {0};
    int ok = read_names(w, fd, &names);
    if (ok) ok = walk_names(w, fd, rel, depth, &names);
    free_names(&names);
    struct stat after;
    if (ok && (fstat(fd, &after) != 0 || !same_stat(before, &after))) {
        w->error = "directory_changed";
        ok = 0;
    }
    return ok;
}

static int visit_link(struct walker *w, int parent, const char *name,
                      const char *rel, const struct stat *st)
{
    char target[PATH_MAX];
    ssize_t n = readlinkat(parent, name, target, sizeof(target));
    if (n < 0 || n == (ssize_t)sizeof(target)) {
        w->error = "symlink_read_failed";
        return 0;
    }
    target[n] = '\0';
    if (target[0] == '/' || !safe_link(w, rel)) {
        if (!w->error) w->error = "symlink_absolute";
        return 0;
    }
    struct stat after;
    if (fstatat(parent, name, &after, AT_SYMLINK_NOFOLLOW) != 0 ||
        !same_stat(st, &after)) {
        w->error = "entry_changed";
        return 0;
    }
    both_bytes(w, target, (size_t)n);
    return 1;
}

static int visit_file(struct walker *w, int fd, const struct stat *st)
{
    if (st->st_size < 0 || !bytes_fit(w->bytes, (uint64_t)st->st_size)) {
        w->error = "byte_limit";
        return 0;
    }
    both_u64(w, (uint64_t)st->st_size);
    unsigned char buf[16384];
    uint64_t got = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { w->error = "entry_read_failed"; return 0; }
        if (n == 0) break;
        if ((uint64_t)n > UINT64_MAX - got) {
            w->error = "byte_limit";
            return 0;
        }
        both_write(w, buf, (size_t)n);
        got += (uint64_t)n;
        if (got > (uint64_t)st->st_size) {
            w->error = "entry_changed";
            return 0;
        }
    }
    if (got != (uint64_t)st->st_size) {
        w->error = "entry_changed";
        return 0;
    }
    w->bytes += got;
    return 1;
}

static int opened_same(const struct stat *opened, const struct stat *st,
                       int is_dir)
{
    if (!same_stat(st, opened)) return 0;
    if (is_dir) return S_ISDIR(opened->st_mode) != 0;
    return S_ISREG(opened->st_mode) != 0;
}

static int visit_opened(struct walker *w, int parent, const char *name,
                        const char *rel, unsigned depth,
                        const struct stat *st, int is_dir)
{
    int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    if (is_dir) flags |= O_DIRECTORY;
    int fd = openat(parent, name, flags);
    if (fd < 0) { w->error = "entry_open_failed"; return 0; }
    struct stat opened;
    int ok = fstat(fd, &opened) == 0 && opened_same(&opened, st, is_dir);
    if (!ok) w->error = "entry_changed";
    if (ok && is_dir) ok = visit_dir(w, fd, rel, &opened, depth);
    if (ok && !is_dir) ok = visit_file(w, fd, st);
    struct stat after;
    if (ok && (fstat(fd, &after) != 0 || !same_stat(&opened, &after))) {
        w->error = "entry_changed";
        ok = 0;
    }
    if (close(fd) != 0 && ok) { w->error = "entry_close_failed"; ok = 0; }
    return ok;
}

static int visit(struct walker *w, int parent, const char *name,
                 const char *rel, unsigned depth)
{
    if (depth > MAX_DEPTH || w->entries >= MAX_ENTRIES) {
        w->error = "tree_limit";
        return 0;
    }
    struct stat st;
    if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        w->error = "entry_stat_failed";
        return 0;
    }
    int is_dir = S_ISDIR(st.st_mode), is_file = S_ISREG(st.st_mode);
    int is_link = S_ISLNK(st.st_mode);
    if (!is_dir && !is_file && !is_link) {
        w->error = "special_entry";
        return 0;
    }
    if (!safe_owner(w, &st, is_link)) return 0;
    w->entries++;
    unsigned char type = (unsigned char)(is_dir ? 'D' : is_file ? 'F' : 'L');
    both_write(w, &type, 1);
    both_bytes(w, rel, strlen(rel));
    both_u64(w, (uint64_t)(st.st_mode & 07777));
    put_u64(&w->hash, (uint64_t)(w->hash_uid ? *w->hash_uid : st.st_uid));
    if (is_link) return visit_link(w, parent, name, rel, &st);
    return visit_opened(w, parent, name, rel, depth, &st, is_dir);
}

static int safe_parent_chain(const char *root, uid_t owner)
{
    char path[PATH_MAX];
    size_t n = strlen(root);
    if (n < 2 || n >= sizeof(path) || root[0] != '/') return 0;
    memcpy(path, root, n + 1);
    for (;;) {
        struct stat st;
        if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != owner) ||
            (st.st_mode & 0022) != 0) return 0;
        char *slash = strrchr(path, '/');
        if (slash == path) { path[1] = '\0'; break; }
        if (!slash) return 0;
        *slash = '\0';
    }
    struct stat st;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode) &&
           st.st_uid == 0 && (st.st_mode & 0022) == 0;
}

bool zcl_tree_closure_root_safe(const char *root, uid_t owner)
{
    char resolved[PATH_MAX];
    return root && !tc_path_bad(root) && realpath(root, resolved) &&
           strcmp(root, resolved) == 0 && safe_parent_chain(root, owner);
}

static int hash_root(struct walker *w, int rootfd)
{
    struct stat before, after;
    int ok = fstat(rootfd, &before) == 0 &&
             S_ISDIR(before.st_mode) &&
             safe_owner(w, &before, 0);
    if (ok) {
        unsigned char type = 'D';
        both_write(w, &type, 1);
        both_bytes(w, "", 0);
        both_u64(w, (uint64_t)(before.st_mode & 07777));
        put_u64(&w->hash, (uint64_t)(w->hash_uid ? *w->hash_uid :
                                     before.st_uid));
        w->entries++;
    }
    ok = ok && visit_dir(w, rootfd, "", &before, 0) &&
             fstat(rootfd, &after) == 0 && same_stat(&before, &after);
    if (!ok && !w->error) w->error = "root_changed";
    return ok;
}

/* O_NOFOLLOW applies only to the last component of one open() path. Each
 * ancestor is opened on its own. Intermediate ancestors use O_PATH so a
 * searchable-only mode (0711) still yields a dirfd; the final root stays
 * O_RDONLY because the walk fdopendir's it. O_DIRECTORY|O_NOFOLLOW on a
 * symlink is ENOTDIR here, so the parent fd is lstat'd to name
 * symlink_ancestor. */
static const char *tc_skip_slashes(const char *p)
{
    while (*p == '/') p++;
    return p;
}

static int tc_copy_component(char out[NAME_MAX + 1], const char *s, size_t n)
{
    if (n == 0u || n > (size_t)NAME_MAX) return 0;
    memcpy(out, s, n);
    out[n] = '\0';
    return 1;
}

static int tc_open_dir(int dirfd, const char *name, int last)
{
#ifdef O_PATH
    const int flags = last
        ? (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        : (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
#else
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    (void)last;
#endif
    return openat(dirfd, name, flags);
}

/* O_DIRECTORY|O_NOFOLLOW on a symlink returns ENOTDIR here, not ELOOP.
 * The parent fd still names the link, so lstat is what proves it. */
static const char *tc_dir_error(int dirfd, const char *name, int last)
{
    struct stat st;
    int link = 0;
    if (!last && fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0)
        link = S_ISLNK(st.st_mode) != 0;
    close(dirfd);
    if (link) return "symlink_ancestor";
    return "root_open_failed";
}

static const char *tc_step_dir(int *fd, const char *name, int last)
{
    int next = tc_open_dir(*fd, name, last);
    if (next < 0) return tc_dir_error(*fd, name, last);
    if (close(*fd) != 0) {
        close(next);
        return "root_open_failed";
    }
    *fd = next;
    return NULL;
}

static const char *tc_open_root(const char *root, int *out_fd)
{
    const char *p = tc_skip_slashes(root);
    /* "/" is the final directory when the path has no further component. */
    int fd = tc_open_dir(AT_FDCWD, "/", *p == '\0');
    if (fd < 0) return "root_open_failed";
    while (*p) {
        const char *s = p;
        char name[NAME_MAX + 1];
        const char *why;
        size_t n = 0;
        int last;
        while (p[n] != '\0' && p[n] != '/') n++;
        p = tc_skip_slashes(p + n);
        last = *p == '\0';
        if (!tc_copy_component(name, s, n)) {
            close(fd);
            return "root_open_failed";
        }
        why = tc_step_dir(&fd, name, last);
        if (why) return why;
    }
    *out_fd = fd;
    return NULL;
}

const char *zcl_tree_closure_hash(const char *root, uid_t owner,
                                  const uid_t *hash_uid,
                                  struct zcl_tree_closure_roots *out)
{
    if (!out) return "unsafe_root";
    memset(out, 0, sizeof(*out));
    if (!root || root[0] != '/' || tc_path_bad(root)) return "unsafe_root";
    struct walker w = { .root = root, .owner = owner, .hash_uid = hash_uid };
    sha3_256_init(&w.hash);
    sha3_256_init(&w.content);
    static const char domain[] = "z23.verify.tree.v1";
    static const char content_domain[] = "z23.verify.tree.content.v1";
    put_bytes(&w.hash, domain, sizeof(domain) - 1);
    put_bytes(&w.content, content_domain, sizeof(content_domain) - 1);
    int rootfd = -1;
    const char *opened = tc_open_root(root, &rootfd);
    if (opened) {
        memset(out, 0, sizeof(*out));
        return opened;
    }
    int ok = hash_root(&w, rootfd);
    if (close(rootfd) != 0 && ok) { w.error = "root_close_failed"; ok = 0; }
    if (!ok) return w.error ? w.error : "root_changed";
    sha3_256_finalize(&w.hash, out->tree_sha3);
    sha3_256_finalize(&w.content, out->content_sha3);
    out->entries = w.entries;
    out->bytes = w.bytes;
    return NULL;
}

/* NULL when the walked tree_sha3 equals expect_tree. Any refusal, including
 * a one-bit difference, zeroes *out. */
const char *zcl_tree_closure_confirm(const char *root, uid_t owner,
                                    const uid_t *hash_uid,
                                    const uint8_t expect_tree[32],
                                    struct zcl_tree_closure_roots *out)
{
    struct zcl_tree_closure_roots got;
    const char *why;
    if (out) memset(out, 0, sizeof(*out));
    if (!expect_tree) return "tree_hash_mismatch";
    why = zcl_tree_closure_hash(root, owner, hash_uid, &got);
    if (why) return why;
    if (!tc_sha3_eq(got.tree_sha3, expect_tree, 32u)) {
        if (out) memset(out, 0, sizeof(*out));
        return "tree_hash_mismatch";
    }
    if (out) *out = got;
    return NULL;
}

/* The image builder and the test harness link the walk without this CLI. */
#ifndef ZCL_TREE_CLOSURE_NO_MAIN
static int parse_owner(const char *owner_arg, uid_t *owner)
{
    char *end = NULL;
    errno = 0;
    unsigned long parsed = strtoul(owner_arg, &end, 10);
    if (errno || !end || end == owner_arg || *end || parsed > UINT32_MAX)
        return 0;
    *owner = (uid_t)parsed;
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 4 || strcmp(argv[1], "hash") != 0) {
        fprintf(stderr, "usage: tree-closure hash /absolute/tree expected_uid\n"
                        "Check a directory tree's identity and ownership.\n"
                        "Replace /absolute/tree with the full directory path and\n"
                        "expected_uid with its owner's numeric user ID. The tree\n"
                        "and its parent directories must pass safety checks.\n");
        return 2;
    }
    uid_t owner;
    if (!parse_owner(argv[3], &owner) ||
        !zcl_tree_closure_root_safe(argv[2], owner)) {
        fprintf(stderr, "tree_closure_refuse=unsafe_root\n");
        return 2;
    }
    struct zcl_tree_closure_roots roots;
    const char *why = zcl_tree_closure_hash(argv[2], owner, NULL, &roots);
    if (why) {
        fprintf(stderr, "tree_closure_refuse=%s\n", why);
        return 2;
    }
    char hex[65], content_hex[65];
    zcl_hex_encode(roots.tree_sha3, sizeof(roots.tree_sha3), hex);
    zcl_hex_encode(roots.content_sha3, sizeof(roots.content_sha3), content_hex);
    printf("tree_sha3=%s content_sha3=%s entries=%u bytes=%llu "
           "attest_eligible=0\n", hex, content_hex, roots.entries,
           (unsigned long long)roots.bytes);
    return 0;
}
#endif
