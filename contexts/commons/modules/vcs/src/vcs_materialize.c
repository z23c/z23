/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Safely materialize immutable ZVCS trees for confined consumers. */

#include "vcs/vcs.h"
#include "vcs_materialize_internal.h"

#include "vcs/package_manifest.h"
#include "vcs/vcs_object.h"

#if defined(_WIN32)
#include "platform/directory_transaction.h"
#else
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VCS_MATERIALIZE_PATH_MAX 4400
#define VCS_MATERIALIZE_REGULAR 0100000u
#define VCS_MATERIALIZE_TYPEMASK 0170000u

#if defined(_WIN32)
/* Reconstruct one canonical relative path under a retained destination.
 * Modes come from the declared tree; NT metadata is never treated as a
 * POSIX execute-bit authority. */
static bool materialize_write_relative(
    struct platform_directory_transaction *directory, const char *relative,
    const uint8_t *bytes, size_t len, bool durable)
{
    const char *slash = strchr(relative, '/');
    if (slash) {
        size_t component_len = (size_t)(slash - relative);
        char component[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
        if (component_len == 0 || component_len >= sizeof(component))
            return false;
        memcpy(component, relative, component_len);
        component[component_len] = '\0';
        struct platform_directory_transaction child;
        platform_directory_transaction_init(&child);
        bool ok = platform_directory_transaction_open_child(
                      directory, component, true, &child) ==
                      PLATFORM_DIRECTORY_OK &&
                  materialize_write_relative(&child, slash + 1, bytes, len, durable);
        platform_directory_transaction_close(&child);
        return ok;
    }
    struct platform_directory_child file;
    platform_directory_child_init(&file);
    if (!platform_directory_child_create(directory, relative, &file))
        return false;
    bool ok = platform_directory_child_write_exact(&file, bytes, len, 0) &&
              (!durable || platform_directory_child_flush(&file));
    platform_directory_child_close(&file);
    if (!ok)
        (void)platform_directory_child_unlink(directory, relative, true);
    return ok;
}
#else
static bool materialize_close_ok(int fd)
{
    return close(fd) == 0 || errno == EINTR;
}

static bool materialize_closedir_ok(DIR *dir)
{
    return closedir(dir) == 0 || errno == EINTR;
}

static bool materialize_finish(int fd, uint32_t mode, bool durable)
{
    /* Restore manifest permissions after openat filters them through umask. */
    int rc;
    do { rc = fchmod(fd, (mode_t)(mode & 0777u)); }
    while (rc < 0 && errno == EINTR);
    if (rc == 0 && durable) {
        do { rc = fsync(fd); } while (rc < 0 && errno == EINTR);
    }
    return rc == 0;
}

static bool materialize_write(int dfd, const char *leaf, const uint8_t *bytes,
                              size_t len, uint32_t mode, bool durable)
{
    int fd;
    do {
        fd = openat(dfd, leaf,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    (mode_t)mode);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
        ssize_t wrote = write(fd, bytes + off, len - off);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) break;
        off += (size_t)wrote;
    }
    bool finished = off == len && materialize_finish(fd, mode, durable);
    bool closed = materialize_close_ok(fd);
    bool ok = finished && closed;
    if (!ok) {
        int rc;
        do { rc = unlinkat(dfd, leaf, 0); } while (rc < 0 && errno == EINTR);
    }
    return ok;
}
#endif

/* Keep the canonical-only read choice identical on both host paths. */
static int materialize_blob(const char *root, const struct vcs_entry *entry,
                            bool readonly, uint8_t **bytes, size_t *len)
{
    if (readonly)
        return vcs_object_get_readonly_bounded(root, entry->blob, VCS_TAG_BLOB,
                                               (size_t)entry->size, bytes, len);
    return vcs_object_get(root, entry->blob, VCS_TAG_BLOB, bytes, len);
}

#if defined(_WIN32)
/* One entry of the declared tree, or VCS_REFUSED/VCS_ERR without writing
 * anything if it fails the size/path/type check for this entry alone. */
static int materialize_entry_windows(struct platform_directory_transaction *root,
                                     const char *object_store_root,
                                     const struct vcs_entry *entry,
                                     uint64_t *total, uint64_t maximum_bytes, bool readonly, bool durable)
{
    if ((entry->mode & VCS_MATERIALIZE_TYPEMASK) != VCS_MATERIALIZE_REGULAR ||
        !vcs_package_path_valid(entry->path) ||
        UINT64_MAX - *total < entry->size ||
        *total + entry->size > maximum_bytes || entry->size > SIZE_MAX)
        return VCS_REFUSED;
    uint8_t *bytes = NULL;
    size_t len = 0;
    int got = materialize_blob(object_store_root, entry, readonly, &bytes, &len);
    if (got != 0 || len != entry->size) {
        free(bytes);
        return VCS_ERR;
    }
    int result = materialize_write_relative(root, entry->path, bytes, len, durable)
                     ? VCS_OK : VCS_ERR;
    free(bytes);
    if (result == VCS_OK) *total += entry->size;
    return result;
}

static int vcs_tree_materialize_windows(const char *object_store_root,
                                        const uint8_t tree_hash[32],
                                        const char *destination,
                                        uint64_t maximum_bytes, bool readonly, bool durable)
{
    struct platform_directory_transaction root;
    platform_directory_transaction_init(&root);
    if (!platform_directory_transaction_open(&root, destination))
        return VCS_ERR;
    struct vcs_manifest tree;
    if (!(readonly ? vcs_tree_load_readonly_bounded(object_store_root, tree_hash,
            (size_t)maximum_bytes, 16384u, &tree) : vcs_tree_load(object_store_root, tree_hash, &tree))) {
        platform_directory_transaction_close(&root);
        return VCS_ERR;
    }
    uint64_t total = 0;
    int result = VCS_OK;
    for (size_t i = 0; i < tree.count; i++) {
        result = materialize_entry_windows(&root, object_store_root,
                                           &tree.entries[i], &total,
                                           maximum_bytes, readonly, durable);
        if (result != VCS_OK) break;
    }
    if (result == VCS_OK && durable && !platform_directory_transaction_flush(&root))
        result = VCS_ERR;
    platform_directory_transaction_close(&root);
    vcs_manifest_free(&tree);
    return result;
}
#else
static int materialize_open_dir(int parent, const char *path)
{
    int fd;
    do {
        fd = openat(parent, path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    return fd;
}

static int materialize_open_root(const char *destination)
{
    char path[VCS_MATERIALIZE_PATH_MAX];
    size_t len = strlen(destination);
    if (len >= sizeof(path)) return -1;
    /* A trailing slash would make the final symlink a directory lookup. */
    while (len > 1 && destination[len - 1] == '/') --len;
    memcpy(path, destination, len);
    path[len] = '\0';
    return materialize_open_dir(AT_FDCWD, path);
}

static int materialize_open_child(int parent, const char *segment)
{
    int rc;
    do { rc = mkdirat(parent, segment, 0700); } while (rc < 0 && errno == EINTR);
    if (rc < 0 && errno != EEXIST) return -1;
    return materialize_open_dir(parent, segment);
}

static bool materialize_path_fits(size_t prefix, const char *path)
{
    return prefix < VCS_MATERIALIZE_PATH_MAX - 1u &&
           strlen(path) < VCS_MATERIALIZE_PATH_MAX - prefix - 1u;
}

/* Shared byte writer: CAS readers and verified transport use identical path,
 * exclusive-create, mode, write/close and durability behavior. */
static int materialize_bytes_posix(int root_dfd,
    const struct vcs_entry *entry, const uint8_t *bytes, size_t len,
    uint32_t file_mode, bool durable)
{
    /* Both callers validate the full relative path before reaching here. */
    char path[VCS_PACKAGE_PATH_MAX + 1u];
    memcpy(path, entry->path, strlen(entry->path) + 1u);
    char *leaf = path;
    char *slash;
    int dfd = root_dfd;
    while ((slash = strchr(leaf, '/')) != NULL) {
        *slash = '\0';
        int child = materialize_open_child(dfd, leaf);
        if (dfd != root_dfd && !materialize_close_ok(dfd)) {
            if (child >= 0) (void)materialize_close_ok(child);
            return VCS_ERR;
        }
        if (child < 0) return VCS_ERR;
        dfd = child;
        leaf = slash + 1;
    }
    uint32_t mode = file_mode ? file_mode : entry->mode & 0777u;
    bool ok = materialize_write(dfd, leaf, bytes, len, mode, durable);
    if (dfd != root_dfd && !materialize_close_ok(dfd)) ok = false;
    return ok ? VCS_OK : VCS_ERR;
}
/* One entry of the declared tree, or VCS_REFUSED/VCS_ERR without writing
 * anything if it fails the size/path/type check for this entry alone. */
static int materialize_entry_posix(const char *object_store_root,
                                   int root_dfd, size_t prefix,
                                   const struct vcs_entry *entry,
                                   uint64_t *total, uint64_t maximum_bytes,
                                   uint32_t file_mode, bool readonly, bool durable)
{
    if (!S_ISREG(entry->mode) || !vcs_package_path_valid(entry->path) ||
        UINT64_MAX - *total < entry->size ||
        *total + entry->size > maximum_bytes || entry->size > SIZE_MAX)
        return VCS_REFUSED;
    uint8_t *bytes = NULL;
    size_t len = 0;
    int got = materialize_blob(object_store_root, entry, readonly, &bytes, &len);
    if (got != 0 || len != entry->size) {
        free(bytes);
        return VCS_ERR;
    }
    int result = materialize_path_fits(prefix, entry->path)
        ? materialize_bytes_posix(root_dfd, entry, bytes, len, file_mode, durable)
        : VCS_REFUSED;
    free(bytes);
    if (result == VCS_OK) *total += entry->size;
    return result;
}

static int vcs_tree_materialize_posix(const char *object_store_root,
                                      const uint8_t tree_hash[32],
                                      const char *destination,
                                      uint64_t maximum_bytes,
                                      uint32_t file_mode, bool readonly, bool durable)
{
    int root_dfd = materialize_open_root(destination);
    if (root_dfd < 0) return VCS_ERR;
    struct vcs_manifest tree;
    if (!(readonly ? vcs_tree_load_readonly_bounded(object_store_root, tree_hash,
            (size_t)maximum_bytes, 16384u, &tree) : vcs_tree_load(object_store_root, tree_hash, &tree))) {
        (void)close(root_dfd);
        return VCS_ERR;
    }
    uint64_t total = 0;
    size_t prefix = strlen(destination);
    int result = VCS_OK;
    for (size_t i = 0; i < tree.count; i++) {
        result = materialize_entry_posix(object_store_root, root_dfd, prefix,
                                         &tree.entries[i], &total,
                                         maximum_bytes, file_mode, readonly, durable);
        if (result != VCS_OK) break;
    }
    if (!materialize_close_ok(root_dfd)) result = VCS_ERR;
    vcs_manifest_free(&tree);
    return result;
}
#endif

static int materialize_tree(const char *object_store_root,
    const uint8_t tree_hash[32], const char *destination, uint64_t maximum_bytes,
    uint32_t file_mode, bool readonly, bool durable)
{
    if (!object_store_root || !tree_hash || !destination || maximum_bytes == 0 ||
        (file_mode != 0u && file_mode != 0400u && file_mode != 0600u))
        return VCS_ERR;
#if SIZE_MAX < UINT64_MAX
    if (readonly && maximum_bytes > SIZE_MAX) return VCS_ERR;
#endif
#if defined(_WIN32)
    return vcs_tree_materialize_windows(object_store_root, tree_hash, destination, maximum_bytes, readonly, durable);
#else
    return vcs_tree_materialize_posix(object_store_root, tree_hash, destination, maximum_bytes, file_mode, readonly, durable);
#endif
}
int vcs_tree_materialize(const char *object_store_root, const uint8_t tree_hash[32],
                         const char *destination, uint64_t maximum_bytes, uint32_t file_mode)
{
    return materialize_tree(object_store_root, tree_hash, destination, maximum_bytes, file_mode, false, true);
}
int vcs_tree_materialize_disposable(const char *object_store_root, const uint8_t tree_hash[32],
                         const char *destination, uint64_t maximum_bytes, uint32_t file_mode)
{
    return materialize_tree(object_store_root, tree_hash, destination, maximum_bytes, file_mode, false, false);
}
int vcs_tree_materialize_readonly(const char *object_store_root, const uint8_t tree_hash[32],
                                  const char *destination, uint64_t maximum_bytes, uint32_t file_mode)
{
    return materialize_tree(object_store_root, tree_hash, destination, maximum_bytes, file_mode, true, true);
}

/* Only disposable reconstruction: verified source reads remain strict. */
int vcs_tree_materialize_readonly_disposable(const char *object_store_root,
    const uint8_t tree_hash[32], const char *destination,
    uint64_t maximum_bytes, uint32_t file_mode)
{
    return materialize_tree(object_store_root, tree_hash, destination,
                            maximum_bytes, file_mode, true, false);
}

#if !defined(_WIN32)
/* Root no-follow and descriptor-bound ownership/emptiness. Stop at the first
 * entry. The shared writer retains this directory during reconstruction. */
static DIR *materialize_empty_private(const char *destination)
{
    int fd = materialize_open_root(destination);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_uid != geteuid() || (st.st_mode & 077u)) {
        (void)close(fd); return NULL;
    }
    DIR *dir = fdopendir(fd);
    if (!dir) { (void)close(fd); return NULL; }
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        (void)closedir(dir); return NULL;
    }
    if (errno) { (void)closedir(dir); return NULL; }
    return dir;
}
static bool materialize_payload_valid(const struct vcs_manifest *tree,
    size_t length, const char *destination)
{
    size_t total = 0, prefix = strlen(destination);
    for (size_t i = 0; i < tree->count; ++i) {
        const struct vcs_entry *e = &tree->entries[i];
        if (!S_ISREG(e->mode) || !vcs_package_path_valid(e->path) ||
            e->size > length - total) return false;
        if (!materialize_path_fits(prefix, e->path)) return false;
        total += (size_t)e->size;
    }
    return total == length;
}
static int materialize_payload_write(const struct vcs_manifest *tree,
    const uint8_t *bytes, int root_dfd)
{
    size_t off = 0;
    for (size_t i = 0; i < tree->count; ++i) {
        const struct vcs_entry *e = &tree->entries[i];
        int rc = materialize_bytes_posix(root_dfd, e, bytes + off, (size_t)e->size, 0, false);
        if (rc != VCS_OK) return rc;
        off += (size_t)e->size;
    }
    return VCS_OK;
}
#endif
int vcs_materialize_verified_bytes_disposable(const struct vcs_manifest *tree,
    const uint8_t *bytes, size_t length, const char *destination)
{
    if (!tree || !bytes || !destination) return VCS_ERR;
#if defined(_WIN32)
    (void)length;
    return VCS_REFUSED;
#else
    if (!materialize_payload_valid(tree, length, destination)) return VCS_REFUSED;
    DIR *dir = materialize_empty_private(destination);
    if (!dir) return VCS_REFUSED;
    int root_dfd = dirfd(dir);
    int rc = root_dfd < 0 ? VCS_ERR : materialize_payload_write(tree, bytes, root_dfd);
    if (!materialize_closedir_ok(dir)) rc = VCS_ERR;
    return rc;
#endif
}
