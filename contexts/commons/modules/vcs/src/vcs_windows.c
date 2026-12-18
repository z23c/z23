/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Native Windows filesystem seams for the shared ZVCS façade. */
#if defined(_WIN32)
#include "vcs/vcs.h"
#include "vcs/vcs_object.h"

#include "vcs_repo_priv.h"

#include "platform/directory_compat.h"
#include "platform/file_metadata.h"
#include "platform/positioned_file.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool vcs_windows_ensure_store(const char *root)
{
    char canonical[VCS_FA_PATH_MAX];
    if (!platform_directory_canonical_real(root, canonical, sizeof(canonical)))
        LOG_FAIL("vcs", "Expected a real Windows worktree directory: %s", root);
    return vcs_object_store_init(root);
}

bool vcs_windows_history_present(const char *root, const char *logpath,
                                 enum vcs_read_result *result)
{
    char storage[VCS_FA_PATH_MAX];
    int n = snprintf(storage, sizeof(storage), "%s/.zvcs", root);
    if (n < 0 || (size_t)n >= sizeof(storage))
        LOG_FAIL("vcs", "Repository storage path too long");

    enum platform_directory_probe_result dir = platform_directory_probe_real(root);
    if (dir == PLATFORM_DIRECTORY_PROBE_OK) {
        char canonical[VCS_FA_PATH_MAX];
        if (!platform_directory_canonical_real(root, canonical, sizeof(canonical)))
            LOG_FAIL("vcs", "Repository path traverses an unreadable directory or reparse point: %s", root);
        dir = platform_directory_probe_real(storage);
    }
    if (dir == PLATFORM_DIRECTORY_PROBE_REFUSED)
        LOG_FAIL("vcs", "Repository root or storage is unreadable or a reparse point: %s", root);

    struct platform_file_metadata metadata;
    enum platform_file_metadata_result log = dir == PLATFORM_DIRECTORY_PROBE_MISSING
        ? PLATFORM_FILE_METADATA_MISSING : platform_file_metadata_read(logpath, &metadata);
    if (log == PLATFORM_FILE_METADATA_MISSING) {
        if (result) *result = VCS_READ_ABSENT;
        return false;
    }
    if (log == PLATFORM_FILE_METADATA_REPARSE || log == PLATFORM_FILE_METADATA_NOT_REGULAR)
        LOG_FAIL("vcs", "Expected a regular commit log: %s", logpath);
    /* The event log owns the lock and distinguishes a busy log from I/O failure. */
    return true;
}

static bool read_worktree_bytes(struct platform_positioned_file *file,
                                uint8_t **out, size_t *out_len)
{
    struct platform_positioned_file_snapshot before, after;
    if (!platform_positioned_file_snapshot(file, &before) ||
        before.size > VCS_OBJECT_MAX_BYTES)
        return false;
    size_t len = (size_t)before.size;
    uint8_t *bytes = len ? zcl_malloc(len, "vcs_read_worktree") : NULL;
    if ((len && (!bytes || platform_positioned_file_read(file, bytes, len, 0) != (int64_t)len)) ||
        !platform_positioned_file_snapshot(file, &after) ||
        !platform_positioned_file_snapshot_equal(&before, &after)) {
        free(bytes);
        return false;
    }
    *out = bytes;
    *out_len = len;
    return true;
}

int vcs_windows_read_worktree_file(const char *root, const char *relpath,
                                  uint8_t **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    bool ok = platform_positioned_file_open_beneath(&file, root, relpath) &&
              read_worktree_bytes(&file, out, out_len);
    platform_positioned_file_close(&file);
    if (!ok)
        LOG_ERR("vcs", "Could not read a stable, bounded worktree file: %s/%s", root, relpath);
    return VCS_OK;
}

int vcs_snapshot_from_tree(struct vcs_repo *repo, const uint8_t tree[32],
    const uint8_t expected_head[32], const struct vcs_snapshot_meta *meta,
    const struct vcs_snapshot_tree_limits *limits, uint8_t out[32])
{
    (void)repo;
    (void)tree;
    (void)expected_head;
    (void)meta;
    (void)limits;
    if (out) memset(out, 0, 32);
    return VCS_REFUSED;
}

static int refuse_permission_sensitive_verb(const char *verb)
{
    LOG_ERROR_IN(verb, "vcs", "%s is unavailable on Windows because full POSIX "
                 "mode and permission preservation has not been validated.", verb);
    return VCS_REFUSED;
}

int vcs_status(struct vcs_repo *repo, vcs_diff_cb cb, void *user,
               size_t *changes)
{
    (void)repo;
    (void)cb;
    (void)user;
    if (changes) *changes = 0;
    return refuse_permission_sensitive_verb("vcs_status");
}

int vcs_revert(struct vcs_repo *repo, const uint8_t target[32],
               const struct vcs_revert_relink_ops *relink, uint8_t out[32])
{
    (void)repo;
    (void)target;
    (void)relink;
    if (out) memset(out, 0, 32);
    return refuse_permission_sensitive_verb("vcs_revert");
}
#else
typedef int vcs_windows_requires_a_translation_unit;
#endif
