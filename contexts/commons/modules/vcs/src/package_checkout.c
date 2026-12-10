/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: inert checkout of one verified ordinary ZCODE package tree. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "vcs/package_checkout.h"
#include "vcs/package_manifest.h"
#include "vcs_pq_span_internal.h"

#include <stdlib.h>
#include <string.h>

const char *vcs_package_checkout_result_string(
    enum vcs_package_checkout_result result)
{
    switch (result) {
    case VCS_PACKAGE_CHECKOUT_OK: return "ok";
    case VCS_PACKAGE_CHECKOUT_NULL: return "null-argument";
    case VCS_PACKAGE_CHECKOUT_INCOMPLETE: return "package-incomplete";
    case VCS_PACKAGE_CHECKOUT_MANIFEST: return "package-manifest";
    case VCS_PACKAGE_CHECKOUT_CHUNK: return "package-chunk";
    case VCS_PACKAGE_CHECKOUT_DESTINATION: return "destination";
    case VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN: return "destination-outcome-unknown";
    }
    return "unknown";
}

static enum vcs_package_checkout_result checkout_read_manifest(
    struct vcs_package_store *store, const uint8_t package_root[32],
    struct vcs_package_manifest *manifest)
{
    vcs_package_manifest_init(manifest);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_store_get_manifest_wire(
            store, package_root, &wire, &wire_len) != VCS_PACKAGE_STORE_OK)
        return VCS_PACKAGE_CHECKOUT_MANIFEST;
    uint8_t observed[32];
    bool manifest_ok = vcs_package_manifest_parse(wire, wire_len, manifest) &&
        vcs_package_manifest_root(manifest, observed) &&
        memcmp(observed, package_root, 32) == 0;
    free(wire);
    if (!manifest_ok) {
        vcs_package_manifest_free(manifest);
        return VCS_PACKAGE_CHECKOUT_MANIFEST;
    }

    return VCS_PACKAGE_CHECKOUT_OK;
}

#if defined(_WIN32)
#include "base/hex.h"
#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "platform/directory_transaction.h"
#include "platform/rng.h"
#include "platform/windows_path.h"

#define CHECKOUT_WINDOWS_PATH_MAX 4096u

#ifdef ZCL_TESTING
static thread_local void (*checkout_windows_before_move)(const char *, void *);
static thread_local void *checkout_windows_before_move_context;

void vcs_package_checkout_test_before_move(void (*hook)(const char *, void *), void *context)
{
    checkout_windows_before_move = hook;
    checkout_windows_before_move_context = context;
}

static void checkout_windows_run_before_move(const char *stage_leaf)
{
    void (*hook)(const char *, void *) = checkout_windows_before_move;
    void *context = checkout_windows_before_move_context;
    vcs_package_checkout_test_before_move(NULL, NULL);
    if (hook) hook(stage_leaf, context);
}
#endif

struct checkout_windows_entry {
    const char *path;
    uint32_t file_index;
};

struct checkout_windows_build {
    struct vcs_package_store *store;
    const uint8_t *root;
    const struct vcs_package_manifest *manifest;
    struct vcs_package_checkout_metrics *metrics;
};

static bool checkout_windows_device_alias(const char *leaf)
{
    /* Win32 also reserves console names and superscript COM/LPT digits.
     * Trim the stem to catch reserved names with spaces before a dot. */
    size_t length = strcspn(leaf, ".");
    while (length && leaf[length - 1u] == ' ') length--;
    char stem[8] = {0};
    if (!length || length >= sizeof(stem)) return false;
    memcpy(stem, leaf, length);
    if (!platform_directory_valid_leaf(stem) || !_stricmp(stem, "CONIN$") ||
        !_stricmp(stem, "CONOUT$")) return true;
    if (length != 5 || (_strnicmp(stem, "COM", 3) && _strnicmp(stem, "LPT", 3)))
        return false;
    return !memcmp(stem + 3, "\xc2\xb9", 2) || !memcmp(stem + 3, "\xc2\xb2", 2) ||
           !memcmp(stem + 3, "\xc2\xb3", 2);
}

static bool checkout_windows_component_valid(const char *name, size_t length)
{
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u] = {0};
    if (!length || length >= sizeof(leaf)) return false;
    memcpy(leaf, name, length);
    for (size_t i = 0; i < length; ++i)
        if ((unsigned char)leaf[i] < 32 || strchr("<>\"|?*", leaf[i])) return false;
    return platform_directory_valid_leaf(leaf) && !checkout_windows_device_alias(leaf);
}

static bool checkout_windows_components_valid(const char *path)
{
    for (;;) {
        size_t length = strcspn(path, "/\\");
        if (!checkout_windows_component_valid(path, length)) return false;
        if (!path[length]) return true;
        path += length + 1u;
    }
}

static bool checkout_windows_drive_absolute(const char *path)
{
    return path[0] && path[1] == ':' && zcl_windows_path_separator(path[2]);
}

static bool checkout_windows_parent(
    const char *destination, struct platform_directory_path_pin *pin,
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u])
{
    *leaf = '\0';
    *pin = (struct platform_directory_path_pin){0};
    const char *parts = checkout_windows_drive_absolute(destination) ? destination + 3 : destination;
    if (!checkout_windows_components_valid(parts)) return false;
    wchar_t input[CHECKOUT_WINDOWS_PATH_MAX], full[CHECKOUT_WINDOWS_PATH_MAX];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, destination, -1,
                             input, CHECKOUT_WINDOWS_PATH_MAX)) return false;
    DWORD n = GetFullPathNameW(input, CHECKOUT_WINDOWS_PATH_MAX, full, NULL);
    char parent[CHECKOUT_WINDOWS_PATH_MAX];
    if (!n || n >= CHECKOUT_WINDOWS_PATH_MAX ||
        !platform_windows_copy_utf8(full, parent, sizeof(parent)) ||
        !checkout_windows_drive_absolute(parent)) return false;
    char *separator = strrchr(parent, '\\');
    if (!separator) return false;
    size_t leaf_length = strlen(separator + 1);
    if (!checkout_windows_component_valid(separator + 1, leaf_length)) return false;
    memcpy(leaf, separator + 1, leaf_length + 1u);
    char *parent_end = separator == parent + 2 ? separator + 1 : separator;
    *parent_end = '\0';
    return platform_directory_path_pin_parent(parent, pin);
}

static unsigned char checkout_windows_sort_byte(unsigned char c)
{
    /* Sort parent prefixes before their children, and keep each subtree
     * contiguous even when another name extends the directory component. */
    if (c == '/') return 1;
    if (c >= 'A' && c <= 'Z') return (unsigned char)(c + ('a' - 'A'));
    return c;
}

static int checkout_windows_compare(const void *left, const void *right)
{
    const char *a = ((const struct checkout_windows_entry *)left)->path;
    const char *b = ((const struct checkout_windows_entry *)right)->path;
    for (;;) {
        int difference = checkout_windows_sort_byte((unsigned char)*a) -
                         checkout_windows_sort_byte((unsigned char)*b);
        if (difference || !*a) return difference;
        ++a;
        ++b;
    }
}

static bool checkout_windows_paths_conflict(const char *a, const char *b)
{
    bool exact = true;
    while (checkout_windows_sort_byte((unsigned char)*a) ==
           checkout_windows_sort_byte((unsigned char)*b)) {
        if (!*a || (*a == '/' && !exact)) return true;
        exact = exact && *a == *b;
        ++a;
        ++b;
    }
    return (!*a && *b == '/') || (*a == '/' && !*b);
}

static bool checkout_windows_plan(const struct vcs_package_manifest *manifest,
                                  struct checkout_windows_entry *entries)
{
    for (size_t i = 0; i < manifest->count; ++i) {
        const struct vcs_package_file *file = &manifest->files[i];
        if (file->mode != VCS_PACKAGE_MODE_FILE ||
            !checkout_windows_components_valid(file->path)) return false;
        entries[i] = (struct checkout_windows_entry){file->path, (uint32_t)i};
    }
    qsort(entries, manifest->count, sizeof(*entries), checkout_windows_compare);
    for (size_t i = 1; i < manifest->count; ++i)
        if (checkout_windows_paths_conflict(entries[i - 1u].path, entries[i].path))
            return false;
    return true;
}

struct checkout_windows_group {
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    size_t count, next;
};

static struct checkout_windows_group checkout_windows_group(
    const struct checkout_windows_entry *entries, size_t count, size_t offset)
{
    struct checkout_windows_group group = {.count = 1u};
    const char *path = entries[0].path + offset;
    size_t length = strcspn(path, "/");
    memcpy(group.leaf, path, length);
    if (path[length] == '/') {
        group.next = offset + length + 1u;
        while (group.count < count &&
               strncmp(entries[group.count].path, entries[0].path, group.next) == 0)
            group.count++;
    }
    return group;
}

static enum vcs_package_checkout_result checkout_windows_chunks(
    const struct checkout_windows_build *build, uint32_t file_index,
    struct platform_directory_child *child)
{
    const struct vcs_package_file *file = &build->manifest->files[file_index];
    for (uint32_t i = 0; i < file->chunk_count; ++i) {
        uint64_t offset = (uint64_t)i * VCS_PACKAGE_CHUNK_BYTES;
        uint64_t remaining = file->size - offset;
        size_t expected = remaining > VCS_PACKAGE_CHUNK_BYTES ?
            VCS_PACKAGE_CHUNK_BYTES : (size_t)remaining;
        uint8_t *chunk = NULL;
        size_t length = 0;
        enum vcs_package_store_result result = vcs_package_store_get_chunk_at_expected(
            build->store, build->root, file_index, i,
            file->chunk_hashes + (size_t)i * 32u, expected, &chunk, &length);
        bool written = result == VCS_PACKAGE_STORE_OK &&
            platform_directory_child_write_exact(child, chunk, length, offset);
        free(chunk);
        if (result != VCS_PACKAGE_STORE_OK) return VCS_PACKAGE_CHECKOUT_CHUNK;
        if (!written) return VCS_PACKAGE_CHECKOUT_DESTINATION;
        if (build->metrics) {
            build->metrics->chunks++;
            build->metrics->bytes += length;
        }
    }
    return platform_directory_child_flush(child) ?
        VCS_PACKAGE_CHECKOUT_OK : VCS_PACKAGE_CHECKOUT_DESTINATION;
}

static enum vcs_package_checkout_result checkout_windows_file(
    const struct checkout_windows_build *build,
    struct platform_directory_transaction *parent, const char *leaf,
    uint32_t file_index)
{
    struct platform_directory_child child;
    platform_directory_child_init(&child);
    if (!platform_directory_child_create(parent, leaf, &child))
        return VCS_PACKAGE_CHECKOUT_DESTINATION;
    enum vcs_package_checkout_result result = checkout_windows_chunks(build, file_index, &child);
    if (result != VCS_PACKAGE_CHECKOUT_OK) {
        if (!platform_directory_child_remove_retained(parent, &child)) {
            LOG_WARN("package-checkout", "could not retire failed staging file %s", leaf);
            result = VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN;
        }
    } else if (build->metrics) {
        build->metrics->files++;
    }
    platform_directory_child_close(&child);
    return result;
}

static bool checkout_windows_remove_dir(struct platform_directory_transaction *directory,
                                        const char *leaf)
{
    if (platform_directory_transaction_remove_retained(directory, 0)) return true;
    LOG_WARN("package-checkout", "could not remove retained staging directory %s", leaf);
    return false;
}

/* Remove completed groups individually, before removing their parent. This
 * keeps rollback within the platform tree-removal bounds even for deep or
 * wide manifests. The caller never includes an uncreated group. */
static bool checkout_windows_prune(struct platform_directory_transaction *directory,
    const struct checkout_windows_entry *entries, size_t count, size_t offset)
{
    bool clean = true;
    while (count) {
        struct checkout_windows_group group = checkout_windows_group(entries, count, offset);
        if (group.next) {
            struct platform_directory_transaction child;
            platform_directory_transaction_init(&child);
            if (platform_directory_transaction_open_child_namespace(
                    directory, group.leaf, false, &child) == PLATFORM_DIRECTORY_OK) {
                clean = checkout_windows_prune(&child, entries, group.count, group.next) && clean;
                clean = checkout_windows_remove_dir(&child, group.leaf) && clean;
            } else {
                LOG_WARN("package-checkout", "could not open staging directory %s for pruning",
                         group.leaf);
                clean = false;
            }
            platform_directory_transaction_close(&child);
        } else if (!platform_directory_child_unlink(directory, group.leaf, false)) {
            LOG_WARN("package-checkout", "could not prune staging file %s", group.leaf);
            clean = false;
        }
        entries += group.count;
        count -= group.count;
    }
    return clean;
}

static enum vcs_package_checkout_result checkout_windows_tree(
    const struct checkout_windows_build *build, struct platform_directory_transaction *parent,
    const struct checkout_windows_entry *entries, size_t count, size_t offset);

static enum vcs_package_checkout_result checkout_windows_add_group(
    const struct checkout_windows_build *build, struct platform_directory_transaction *parent,
    const struct checkout_windows_entry *entries, const struct checkout_windows_group *group)
{
    if (!group->next)
        return checkout_windows_file(build, parent, group->leaf, entries[0].file_index);
    struct platform_directory_transaction child;
    platform_directory_transaction_init(&child);
    enum platform_directory_result created = platform_directory_transaction_create_child_namespace(
        parent, group->leaf, &child);
    if (created != PLATFORM_DIRECTORY_OK)
        return created == PLATFORM_DIRECTORY_OUTCOME_UNKNOWN ?
            VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN : VCS_PACKAGE_CHECKOUT_DESTINATION;
    enum vcs_package_checkout_result result =
        checkout_windows_tree(build, &child, entries, group->count, group->next);
    if (result != VCS_PACKAGE_CHECKOUT_OK && !checkout_windows_remove_dir(&child, group->leaf))
        result = VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN;
    platform_directory_transaction_close(&child);
    return result;
}

static enum vcs_package_checkout_result checkout_windows_tree(
    const struct checkout_windows_build *build, struct platform_directory_transaction *parent,
    const struct checkout_windows_entry *entries, size_t count, size_t offset)
{
    size_t done = 0;
    while (done < count) {
        struct checkout_windows_group group =
            checkout_windows_group(entries + done, count - done, offset);
        enum vcs_package_checkout_result result =
            checkout_windows_add_group(build, parent, entries + done, &group);
        if (result != VCS_PACKAGE_CHECKOUT_OK) {
            return checkout_windows_prune(parent, entries, done, offset) ?
                result : VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN;
        }
        done += group.count;
    }
    if (platform_directory_transaction_flush(parent)) return VCS_PACKAGE_CHECKOUT_OK;
    return checkout_windows_prune(parent, entries, done, offset) ?
        VCS_PACKAGE_CHECKOUT_DESTINATION : VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN;
}

static enum platform_directory_result checkout_windows_stage(struct platform_directory_transaction *parent,
    const char *destination_leaf, char leaf[44], struct platform_directory_transaction *stage)
{
    *leaf = '\0';
    platform_directory_transaction_init(stage);
    for (unsigned attempt = 0; attempt < 16u; ++attempt) {
        uint8_t random[16];
        if (!rng_fill(random, sizeof(random))) return PLATFORM_DIRECTORY_IO;
        memcpy(leaf, ".zcheckout.", 11);
        zcl_hex_encode(random, sizeof(random), leaf + 11);
        if (_stricmp(leaf, destination_leaf) == 0) continue;
        enum platform_directory_result result =
            platform_directory_transaction_create_child_namespace(parent, leaf, stage);
        if (result != PLATFORM_DIRECTORY_EXISTS) return result;
    }
    return PLATFORM_DIRECTORY_EXISTS;
}

static enum vcs_package_checkout_result checkout_windows_finish(
    const struct checkout_windows_build *build, struct platform_directory_transaction *parent,
    const char *leaf, struct platform_directory_transaction *stage, const char *stage_leaf,
    const struct checkout_windows_entry *entries)
{
    size_t count = build->manifest->count;
    enum vcs_package_checkout_result result = checkout_windows_tree(build, stage, entries, count, 0);
    if (result == VCS_PACKAGE_CHECKOUT_OK) {
#ifdef ZCL_TESTING
        checkout_windows_run_before_move(stage_leaf);
#endif
        enum platform_directory_result moved = platform_directory_transaction_move_directory(
            parent, stage_leaf, stage, parent, leaf);
        if (moved == PLATFORM_DIRECTORY_OK) return VCS_PACKAGE_CHECKOUT_OK;
        if (moved == PLATFORM_DIRECTORY_OUTCOME_UNKNOWN)
            return VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN;
        result = checkout_windows_prune(stage, entries, count, 0) ?
            VCS_PACKAGE_CHECKOUT_DESTINATION : VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN;
    }
    bool removed = checkout_windows_remove_dir(stage, stage_leaf);
    bool durable = platform_directory_transaction_flush(parent);
    if (!durable)
        LOG_WARN("package-checkout", "could not flush staging removal from destination parent");
    return removed && durable ? result : VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN;
}

static bool checkout_windows_destination_absent(struct platform_directory_transaction *parent,
                                                 const char *leaf)
{
    struct platform_directory_transaction existing;
    platform_directory_transaction_init(&existing);
    enum platform_directory_result result =
        platform_directory_transaction_open_child(parent, leaf, false, &existing);
    platform_directory_transaction_close(&existing);
    return result == PLATFORM_DIRECTORY_MISSING;
}

static enum vcs_package_checkout_result checkout_windows_publish_at(
    const struct checkout_windows_build *build, struct platform_directory_transaction *parent,
    const char *leaf, const char *destination, const struct checkout_windows_entry *entries)
{
    if (!checkout_windows_destination_absent(parent, leaf))
        return VCS_PACKAGE_CHECKOUT_DESTINATION;
    struct platform_directory_transaction stage;
    char stage_leaf[44];
    enum platform_directory_result created = checkout_windows_stage(parent, leaf, stage_leaf, &stage);
    enum vcs_package_checkout_result result = VCS_PACKAGE_CHECKOUT_DESTINATION;
    if (created == PLATFORM_DIRECTORY_OK)
        result = checkout_windows_finish(build, parent, leaf, &stage, stage_leaf, entries);
    else if (created == PLATFORM_DIRECTORY_OUTCOME_UNKNOWN)
        result = VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN;
    if (result == VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN)
        LOG_WARN("package-checkout", "reconcile destination %s and sibling staging directory %s",
                 destination, stage_leaf);
    platform_directory_transaction_close(&stage);
    return result;
}

static enum vcs_package_checkout_result checkout_publish(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *destination, const struct vcs_package_manifest *manifest,
    struct vcs_package_checkout_metrics *metrics)
{
    struct checkout_windows_entry *entries = zcl_calloc(
        manifest->count ? manifest->count : 1u, sizeof(*entries), "checkout_windows_plan");
    if (!entries) return VCS_PACKAGE_CHECKOUT_DESTINATION;
    struct platform_directory_path_pin pin = {0};
    enum vcs_package_checkout_result result = VCS_PACKAGE_CHECKOUT_DESTINATION;
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    if (checkout_windows_plan(manifest, entries) &&
        checkout_windows_parent(destination, &pin, leaf)) {
        struct platform_directory_transaction parent = platform_directory_path_pin_borrow_parent(&pin);
        struct checkout_windows_build build = {store, package_root, manifest, metrics};
        result = checkout_windows_publish_at(&build, &parent, leaf, destination, entries);
    }
    platform_directory_path_pin_close(&pin);
    free(entries);
    return result;
}
#else
#include "platform/rename_compat.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdio.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define PACKAGE_CHECKOUT_PATH_MAX 4096u

static bool checkout_write_all(int fd, const uint8_t *bytes, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t wrote = write(fd, bytes + off, len - off);
        if (wrote < 0 && errno == EINTR)
            continue;
        if (wrote <= 0)
            return false;
        off += (size_t)wrote;
    }
    return true;
}

/* Resolve/create every parent component beneath root_fd. Manifest path
 * grammar already rejects traversal and empty segments; openat+O_NOFOLLOW
 * keeps a concurrently introduced symlink from escaping the staging tree. */
static int checkout_parent_fd(int root_fd, const char *path,
                              const char **leaf_out)
{
    char copy[VCS_PACKAGE_PATH_MAX + 1u];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(copy))
        return -1;
    memcpy(copy, path, len + 1u);
    int current = dup(root_fd);
    if (current < 0)
        return -1;
    char *part = copy;
    for (;;) {
        char *slash = strchr(part, '/');
        if (!slash) {
            *leaf_out = path + (part - copy);
            return current;
        }
        *slash = '\0';
        if (mkdirat(current, part, 0700) != 0 && errno != EEXIST) {
            close(current);
            return -1;
        }
        int next = openat(current, part,
                          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        close(current);
        if (next < 0)
            return -1;
        current = next;
        part = slash + 1;
    }
}

static bool checkout_tree_remove_at(int parent_fd, const char *name)
{
    int fd = openat(parent_fd, name,
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return errno == ENOENT;
    DIR *dir = fdopendir(fd);
    if (!dir) {
        close(fd);
        return false;
    }
    bool ok = true;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        struct stat st;
        if (fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            ok = false;
        } else if (S_ISDIR(st.st_mode)) {
            if (!checkout_tree_remove_at(fd, entry->d_name))
                ok = false;
        } else if (unlinkat(fd, entry->d_name, 0) != 0) {
            ok = false;
        }
    }
    if (closedir(dir) != 0)
        ok = false;
    return unlinkat(parent_fd, name, AT_REMOVEDIR) == 0 && ok;
}

static bool checkout_destination_parts(const char *destination,
                                       char *parent, size_t parent_cap,
                                       char *leaf, size_t leaf_cap)
{
    if (!destination || !destination[0] ||
        strlen(destination) >= PACKAGE_CHECKOUT_PATH_MAX)
        return false;
    const char *slash = strrchr(destination, '/');
    const char *name = slash ? slash + 1 : destination;
    size_t parent_len = slash ? (size_t)(slash - destination) : 1u;
    const char *parent_text = slash ? destination : ".";
    if (!name[0] || strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
        parent_len >= parent_cap || strlen(name) >= leaf_cap)
        return false;
    if (slash && parent_len == 0) {
        parent_text = "/";
        parent_len = 1u;
    }
    memcpy(parent, parent_text, parent_len);
    parent[parent_len] = '\0';
    memcpy(leaf, name, strlen(name) + 1u);
    return true;
}

static bool checkout_write_chunks(
    struct vcs_package_store *store, const uint8_t package_root[32],
    uint32_t file_index, const struct vcs_package_file *file, int fd,
    struct vcs_package_checkout_metrics *metrics)
{
    bool ok = true;
    for (uint32_t chunk_index = 0;
         ok && chunk_index < file->chunk_count; chunk_index++) {
        uint8_t *chunk = NULL;
        size_t chunk_len = 0;
        uint64_t remaining = file->size - (uint64_t)chunk_index * VCS_PACKAGE_CHUNK_BYTES;
        size_t expected_len = remaining > VCS_PACKAGE_CHUNK_BYTES ?
            VCS_PACKAGE_CHUNK_BYTES : (size_t)remaining;
        ok = vcs_package_store_get_chunk_at_expected(
                 store, package_root, file_index, chunk_index,
                 file->chunk_hashes + (size_t)chunk_index * 32u, expected_len,
                 &chunk, &chunk_len) == VCS_PACKAGE_STORE_OK &&
             checkout_write_all(fd, chunk, chunk_len);
        if (ok && metrics) {
            metrics->chunks++;
            metrics->bytes += chunk_len;
        }
        free(chunk);
    }
    return ok;
}

static enum vcs_package_checkout_result checkout_materialize(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const struct vcs_package_manifest *manifest, int stage_fd,
    struct vcs_package_checkout_metrics *metrics)
{
    for (size_t i = 0; i < manifest->count; i++) {
        const struct vcs_package_file *file = &manifest->files[i];
        const char *leaf = NULL;
        int parent_fd = checkout_parent_fd(stage_fd, file->path, &leaf);
        if (parent_fd < 0)
            return VCS_PACKAGE_CHECKOUT_DESTINATION;
        int fd = openat(parent_fd, leaf,
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        0600);
        close(parent_fd);
        if (fd < 0)
            return VCS_PACKAGE_CHECKOUT_DESTINATION;
        bool ok = checkout_write_chunks(store, package_root, (uint32_t)i,
                                        file, fd, metrics);
        mode_t mode = file->mode == VCS_PACKAGE_MODE_EXECUTABLE ? 0755 : 0644;
        enum vcs_package_checkout_result file_result = ok
            ? VCS_PACKAGE_CHECKOUT_OK : VCS_PACKAGE_CHECKOUT_CHUNK;
        if (ok && (fchmod(fd, mode) != 0 || fsync(fd) != 0))
            file_result = VCS_PACKAGE_CHECKOUT_DESTINATION;
        if (close(fd) != 0 && file_result == VCS_PACKAGE_CHECKOUT_OK)
            file_result = VCS_PACKAGE_CHECKOUT_DESTINATION;
        if (file_result != VCS_PACKAGE_CHECKOUT_OK)
            return file_result;
        if (metrics)
            metrics->files++;
    }
    return VCS_PACKAGE_CHECKOUT_OK;
}

static enum vcs_package_checkout_result checkout_materialize_publish(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const struct vcs_package_manifest *manifest, int parent_fd,
    const char *stage, const char *leaf,
    struct vcs_package_checkout_metrics *metrics)
{
    int stage_fd = openat(parent_fd, stage,
                          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    enum vcs_package_checkout_result result = stage_fd < 0
        ? VCS_PACKAGE_CHECKOUT_DESTINATION
        : checkout_materialize(store, package_root, manifest, stage_fd,
                               metrics);
    if (stage_fd >= 0 && fsync(stage_fd) != 0 &&
        result == VCS_PACKAGE_CHECKOUT_OK)
        result = VCS_PACKAGE_CHECKOUT_DESTINATION;
    if (stage_fd >= 0)
        close(stage_fd);
    bool published = false;
    if (result == VCS_PACKAGE_CHECKOUT_OK) {
        if (platform_renameat_noreplace(parent_fd, stage, parent_fd,
                                        leaf) != 0) {
            result = VCS_PACKAGE_CHECKOUT_DESTINATION;
        } else {
            published = true;
            if (fsync(parent_fd) != 0)
                result = VCS_PACKAGE_CHECKOUT_DESTINATION;
        }
    }
    if (result != VCS_PACKAGE_CHECKOUT_OK)
        (void)checkout_tree_remove_at(parent_fd, published ? leaf : stage);
    return result;
}

static bool checkout_create_stage(int parent_fd, const char *leaf,
                                  char *stage, size_t stage_cap)
{
    static atomic_uint checkout_sequence;
    for (unsigned attempt = 0; attempt < 16u; attempt++) {
        unsigned sequence = atomic_fetch_add_explicit(&checkout_sequence, 1u,
                                                       memory_order_relaxed);
        int n = snprintf(stage, stage_cap, ".zcheckout.%ld.%u",
                         (long)getpid(), sequence);
        if (n <= 0 || (size_t)n >= stage_cap)
            return false;
        if (strcmp(stage, leaf) == 0)
            continue;
        if (mkdirat(parent_fd, stage, 0700) == 0)
            return true;
        if (errno != EEXIST)
            return false;
    }
    return false;
}

static enum vcs_package_checkout_result checkout_publish(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *destination, const struct vcs_package_manifest *manifest,
    struct vcs_package_checkout_metrics *metrics)
{
    char parent[PACKAGE_CHECKOUT_PATH_MAX], leaf[NAME_MAX + 1u];
    if (!checkout_destination_parts(destination, parent, sizeof(parent),
                                    leaf, sizeof(leaf))) {
        return VCS_PACKAGE_CHECKOUT_DESTINATION;
    }
    int parent_fd = open(parent,
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (parent_fd < 0 ||
        fstatat(parent_fd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        if (parent_fd >= 0)
            close(parent_fd);
        return VCS_PACKAGE_CHECKOUT_DESTINATION;
    }
    char stage[NAME_MAX + 1u];
    if (!checkout_create_stage(parent_fd, leaf, stage, sizeof(stage))) {
        close(parent_fd);
        return VCS_PACKAGE_CHECKOUT_DESTINATION;
    }
    enum vcs_package_checkout_result result = checkout_materialize_publish(
        store, package_root, manifest, parent_fd, stage, leaf, metrics);
    close(parent_fd);
    return result;
}

#endif

enum vcs_package_checkout_result vcs_package_checkout(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *destination, struct vcs_package_checkout_metrics *metrics)
{
    if (metrics)
        memset(metrics, 0, sizeof(*metrics));
    if (!store || !package_root || !destination)
        return VCS_PACKAGE_CHECKOUT_NULL;
    struct vcs_package_store_status status;
    if (!vcs_package_store_package_status(store, package_root, &status) ||
        !status.complete)
        return VCS_PACKAGE_CHECKOUT_INCOMPLETE;
    struct vcs_package_manifest manifest;
    enum vcs_package_checkout_result result =
        checkout_read_manifest(store, package_root, &manifest);
    if (result != VCS_PACKAGE_CHECKOUT_OK) return result;
    result = checkout_publish(store, package_root, destination, &manifest, metrics);
    vcs_package_manifest_free(&manifest);
    return result;
}

/* Portable receipt code is independent of filesystem checkout support. */
#include "slhdsa/slhdsa_envelope.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"


/* Check endpoints before dereferencing anything, including output lengths. */

static bool checkout_pq_name_byte(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           (c != 0 && strchr("._/-", (int)c) != NULL);
}

static bool checkout_pq_valid(const struct vcs_package_checkout_pq *r)
{
    if (!r->file_count || !r->total_bytes || !r->package_name[0]) return false;
    size_t i = 0;
    while (i < sizeof(r->package_name) && r->package_name[i]) {
        if (!checkout_pq_name_byte((unsigned char)r->package_name[i])) return false;
        ++i;
    }
    if (i == sizeof(r->package_name)) return false;
    for (; i < sizeof(r->package_name); ++i)
        if (r->package_name[i]) return false;
    return true;
}

static void checkout_pq_encode(const struct vcs_package_checkout_pq *r,
                               uint8_t wire[VCS_PACKAGE_CHECKOUT_PQ_PAYLOAD_BYTES])
{
    memcpy(wire, r->package_root, 32);
    memcpy(wire + 32, r->tree_root, 32);
    memcpy(wire + 64, r->manifest_root, 32);
    memcpy(wire + 96, r->client_pk, 48);
    zcl_write_u64_le(wire + 144, r->checked_out_at_unix);
    zcl_write_u32_le(wire + 152, r->file_count);
    zcl_write_u64_le(wire + 156, r->total_bytes);
    zcl_write_u32_le(wire + 164, r->checkout_flags);
    memcpy(wire + 168, r->package_name, 64);
}

static void checkout_pq_decode(const uint8_t *wire,
                               struct vcs_package_checkout_pq *r)
{
    memcpy(r->package_root, wire, 32);
    memcpy(r->tree_root, wire + 32, 32);
    memcpy(r->manifest_root, wire + 64, 32);
    memcpy(r->client_pk, wire + 96, 48);
    r->checked_out_at_unix = zcl_read_u64_le(wire + 144);
    r->file_count = zcl_read_u32_le(wire + 152);
    r->total_bytes = zcl_read_u64_le(wire + 156);
    r->checkout_flags = zcl_read_u32_le(wire + 164);
    memcpy(r->package_name, wire + 168, 64);
}

bool vcs_package_checkout_pq_sign(const struct vcs_package_checkout_pq *receipt,
    const uint8_t sk[96], uint8_t *out, size_t out_cap, size_t *out_len)
{
    const struct vcs_pq_span ranges[] = {
        {receipt, sizeof(*receipt)}, {sk, 96}, {out, out_cap},
        {out_len, sizeof(*out_len)}
    };
    if (!vcs_pq_spans_disjoint(ranges, 4) ||
        out_cap < VCS_PACKAGE_CHECKOUT_PQ_WIRE_BYTES) return false;
    if (!checkout_pq_valid(receipt)) return false;
    uint8_t wire[VCS_PACKAGE_CHECKOUT_PQ_WIRE_BYTES] = {0};
    checkout_pq_encode(receipt, wire);
    size_t sig_len = 0;
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_PACKAGE_CHECKOUT_PQ_DOMAIN, wire, VCS_PACKAGE_CHECKOUT_PQ_PAYLOAD_BYTES,
        sk, 96, wire + VCS_PACKAGE_CHECKOUT_PQ_PAYLOAD_BYTES,
        VCS_PACKAGE_CHECKOUT_PQ_SIGNATURE_BYTES, &sig_len);
    if (ok) ok = zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_PACKAGE_CHECKOUT_PQ_DOMAIN, wire, VCS_PACKAGE_CHECKOUT_PQ_PAYLOAD_BYTES,
        receipt->client_pk, 48, wire + VCS_PACKAGE_CHECKOUT_PQ_PAYLOAD_BYTES,
        sig_len);
    if (ok) {
        memcpy(out, wire, sizeof(wire));
        *out_len = sizeof(wire);
    }
    memory_cleanse(wire, sizeof(wire));
    return ok;
}

bool vcs_package_checkout_pq_verify(const uint8_t *wire, size_t wire_len,
    const uint8_t client_pin[48], struct vcs_package_checkout_pq *out)
{
    const struct vcs_pq_span ranges[] = {
        {wire, wire_len}, {out, sizeof(*out)}, {client_pin, 48}
    };
    if (!vcs_pq_spans_disjoint(ranges, client_pin ? 3u : 2u) ||
        wire_len != VCS_PACKAGE_CHECKOUT_PQ_WIRE_BYTES) return false;
    struct vcs_package_checkout_pq receipt = {0};
    checkout_pq_decode(wire, &receipt);
    if (!checkout_pq_valid(&receipt)) return false;
    if (client_pin && memcmp(client_pin, receipt.client_pk, 48)) return false;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_PACKAGE_CHECKOUT_PQ_DOMAIN, wire, VCS_PACKAGE_CHECKOUT_PQ_PAYLOAD_BYTES,
        receipt.client_pk, 48, wire + VCS_PACKAGE_CHECKOUT_PQ_PAYLOAD_BYTES,
        VCS_PACKAGE_CHECKOUT_PQ_SIGNATURE_BYTES)) return false;
    *out = receipt;
    return true;
}

bool vcs_package_checkout_pq_matches_tree(
    const struct vcs_package_checkout_pq *receipt,
    const uint8_t package_root[32], const uint8_t tree_root[32],
    const uint8_t manifest_root[32], uint32_t file_count, uint64_t total_bytes)
{
    const struct vcs_pq_span ranges[] = {
        {receipt, sizeof(*receipt)}, {package_root, 32},
        {tree_root, 32}, {manifest_root, 32}
    };
    if (!vcs_pq_spans_disjoint(ranges, 4)) return false;
    return checkout_pq_valid(receipt) && receipt->file_count == file_count &&
        receipt->total_bytes == total_bytes &&
        memcmp(receipt->package_root, package_root, 32) == 0 &&
        memcmp(receipt->tree_root, tree_root, 32) == 0 &&
        memcmp(receipt->manifest_root, manifest_root, 32) == 0;
}
