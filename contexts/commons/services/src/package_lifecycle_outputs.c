/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Verify and read declared output bytes using retained file descriptors. */

#include "package_lifecycle_internal.h"

#include "base/cleanse.h"
#include "base/result.h"
#include "base/safe_alloc.h"
#include "crypto/sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/stat.h>
#endif

struct zcl_result pkgl_declared_host_executable(
    const struct package_lifecycle_declared_output *handle)
{
#if defined(__linux__)
    struct stat status;
    int fd = (int)platform_positioned_file_native_fd(&handle->file);
    if (fd < 0 || fstat(fd, &status) < 0 || !S_ISREG(status.st_mode) ||
        !(status.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) ||
        (status.st_mode & (S_ISUID | S_ISGID)))
        return ZCL_ERR(-1, "host image requires a regular unprivileged executable descriptor");
    return ZCL_OK;
#else
    (void)handle;
    return ZCL_ERR(-1, "host executable metadata admission is Linux-only");
#endif
}

void package_lifecycle_declared_output_close(
    struct package_lifecycle_declared_output **handle)
{
    if (!handle || !*handle) return;
    platform_positioned_file_close(&(*handle)->file);
    free(*handle);
    *handle = NULL;
}

static struct zcl_result pkgl_declared_hash(
    const struct platform_positioned_file *file, uint64_t bytes,
    const uint8_t digest[32])
{
    struct platform_positioned_file_snapshot before, after;
    if (!platform_positioned_file_snapshot(file, &before) || before.size != bytes)
        return ZCL_ERR(-1, "declared output size cannot be verified");
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    uint8_t chunk[4096];
    uint64_t offset = 0;
    while (offset < bytes) {
        size_t want = bytes - offset < sizeof(chunk)
            ? (size_t)(bytes - offset) : sizeof(chunk);
        int64_t got = platform_positioned_file_read(file, chunk, want, offset);
        if (got <= 0 || (uint64_t)got > want)
            return ZCL_ERR(-1, "declared output bounded read failed");
        sha3_256_write(&hash, chunk, (size_t)got);
        offset += (uint64_t)got;
    }
    uint8_t actual[32];
    sha3_256_finalize(&hash, actual);
    if (platform_positioned_file_read(file, chunk, 1, bytes) != 0 ||
        !platform_positioned_file_snapshot(file, &after) ||
        !platform_positioned_file_snapshot_equal(&before, &after) ||
        memcmp(actual, digest, 32) != 0)
        return ZCL_ERR(-1, "declared output changed or its digest differs");
    return ZCL_OK;
}

static struct zcl_result pkgl_declared_outputs_verify(
    const char *installed, const struct vcs_package_build_receipt *receipt)
{
    for (size_t i = 0; i < receipt->output_count; i++) {
        const struct vcs_package_build_output *o = &receipt->outputs[i];
        struct platform_positioned_file file;
        platform_positioned_file_init(&file);
        if (!platform_positioned_file_open_beneath(&file, installed, o->path))
            return ZCL_ERR(-1, "declared output %s is not a confined regular file", o->path);
        struct zcl_result result = pkgl_declared_hash(&file, o->bytes, o->sha3);
        platform_positioned_file_close(&file);
        if (!result.ok) return result;
#ifndef _WIN32
        char path[PKGL_PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/%s", installed, o->path);
        if (n <= 0 || (size_t)n >= sizeof(path))
            return ZCL_ERR(-1, "declared output permission path is too long");
        if (strncmp(o->path, "bin/", 4) == 0 && access(path, X_OK) != 0)
            return ZCL_ERR(-1, "declared program %s lacks executable permission", o->path);
#endif
    }
    return ZCL_OK;
}

static struct zcl_result pkgl_declared_budget(
    const struct vcs_package_build_receipt *receipt, const char *path,
    uint64_t artifact_max, uint64_t verification_max, size_t *selected)
{
    uint64_t demand = 0;
    bool found = false;
    for (size_t i = 0; i < receipt->output_count; i++) {
        uint64_t bytes = receipt->outputs[i].bytes;
        if (bytes == UINT64_MAX || demand > UINT64_MAX - bytes - 1u)
            return ZCL_ERR(-1, "declared output verification demand overflows");
        demand += bytes + 1u;
        if (strcmp(receipt->outputs[i].path, path) == 0) {
            *selected = i;
            found = true;
        }
    }
    if (!found) return ZCL_ERR(-1, "requested output is not declared by the installed receipt");
    uint64_t bytes = receipt->outputs[*selected].bytes;
    if (bytes > artifact_max || bytes > SIZE_MAX)
        return ZCL_ERR(-1, "declared output exceeds the caller artifact limit");
    if (bytes == UINT64_MAX || demand > UINT64_MAX - bytes - 1u)
        return ZCL_ERR(-1, "retained output verification demand overflows");
    if (demand + bytes + 1u > verification_max)
        return ZCL_ERR(-1, "declared outputs exceed the caller verification limit");
    return ZCL_OK;
}

struct zcl_result pkgl_declared_open_bytes(
    struct package_lifecycle_declared_output *handle,
    struct vcs_package_build_receipt *receipt, const char *path,
    uint64_t artifact_max, uint64_t verification_max, const char *installed)
{
    size_t selected = 0;
    ZCL_CHECK(pkgl_declared_budget(receipt, path, artifact_max, verification_max, &selected));
    const struct vcs_package_build_output *o = &receipt->outputs[selected];
    handle->bytes = o->bytes;
    memcpy(handle->digest, o->sha3, 32);
    memcpy(handle->path, o->path, sizeof(handle->path));
    if (!platform_positioned_file_open_beneath(&handle->file, installed, path))
        return ZCL_ERR(-1, "retained output is not a confined regular file");
    ZCL_CHECK(pkgl_declared_outputs_verify(installed, receipt));
    ZCL_CHECK(pkgl_declared_hash(&handle->file, handle->bytes, handle->digest));
    if (!platform_positioned_file_snapshot(&handle->file, &handle->opened) ||
        handle->opened.size != handle->bytes)
        return ZCL_ERR(-1, "retained output final snapshot failed");
    return ZCL_OK;
}

static bool pkgl_declared_same_identity(
    const struct platform_positioned_file_snapshot *a,
    const struct platform_positioned_file_snapshot *b)
{
    return a->size == b->size && a->volume == b->volume &&
        a->file_low == b->file_low && a->file_high == b->file_high;
}

static struct zcl_result pkgl_declared_copied_verify(
    const struct package_lifecycle_declared_output *handle, const void *buffer,
    size_t copied, const struct platform_positioned_file_snapshot *before)
{
    struct platform_positioned_file_snapshot after;
    uint8_t digest[32], extra;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    if (copied) sha3_256_write(&hash, buffer, copied);
    sha3_256_finalize(&hash, digest);
    if (copied != handle->bytes ||
        platform_positioned_file_read(&handle->file, &extra, 1, handle->bytes) != 0 ||
        !platform_positioned_file_snapshot(&handle->file, &after) ||
        !platform_positioned_file_snapshot_equal(before, &after) ||
        memcmp(digest, handle->digest, 32) != 0)
        return ZCL_ERR(-1, "retained output read changed or differs from the receipt");
    return ZCL_OK;
}

struct zcl_result pkgl_declared_copy(
    struct package_lifecycle_declared_output *handle, void *buffer,
    size_t capacity, size_t *produced)
{
    if (produced) *produced = 0;
    if (!handle || !produced || (!buffer && handle->bytes) || capacity < handle->bytes)
        return ZCL_ERR(-1, "retained output read requires sufficient capacity");
    struct platform_positioned_file_snapshot before;
    if (!platform_positioned_file_snapshot(&handle->file, &before) ||
        !pkgl_declared_same_identity(&handle->opened, &before))
        return ZCL_ERR(-1, "retained output identity or size changed");
    size_t copied = 0;
    while (copied < (size_t)handle->bytes) {
        size_t remaining = (size_t)handle->bytes - copied;
        size_t want = remaining < 4096u ? remaining : 4096u;
        int64_t got = platform_positioned_file_read(&handle->file,
            (uint8_t *)buffer + copied, want, copied);
        if (got <= 0 || (uint64_t)got > want) break;
        copied += (size_t)got;
    }
    struct zcl_result result = pkgl_declared_copied_verify(handle, buffer, copied, &before);
    if (!result.ok) {
        if (copied) memory_cleanse(buffer, copied);
        return result;
    }
    *produced = copied;
    return ZCL_OK;
}

void pkgl_declared_copy_clear(void *buffer, size_t copied)
{
    if (copied) memory_cleanse(buffer, copied);
}

/* ── single-open read-only lifecycle view ───────────────────────────── */

struct package_lifecycle_view {
    struct pkgl_ctx ctx;
};

struct zcl_result package_lifecycle_view_open(
    const char *datadir, struct package_lifecycle_view **out)
{
    if (out)
        *out = NULL;
    if (!datadir || !datadir[0] || !out)
        return ZCL_ERR(-1, "package lifecycle view needs a datadir and output handle");
    struct package_lifecycle_view *view =
        zcl_calloc(1, sizeof(*view), "pkgl.view");
    if (!view)
        return ZCL_ERR(-1, "cannot allocate package lifecycle view");
    struct zcl_result r = pkgl_ctx_open(&view->ctx, datadir);
    if (!r.ok) {
        free(view);
        return r;
    }
    *out = view;
    return ZCL_OK;
}

void package_lifecycle_view_close(struct package_lifecycle_view **view)
{
    if (!view || !*view)
        return;
    pkgl_ctx_close(&(*view)->ctx);
    free(*view);
    *view = NULL;
}

struct zcl_result package_lifecycle_view_active(
    const struct package_lifecycle_view *view, const char *name,
    uint8_t out_root[32], size_t *generation_count_out, bool *present_out)
{
    if (out_root)
        memset(out_root, 0, 32);
    if (generation_count_out)
        *generation_count_out = 0;
    if (present_out)
        *present_out = false;
    if (!view)
        return ZCL_ERR(-1, "null lifecycle view reading the active package");
    return pkgl_active_ctx(&view->ctx, name, out_root,
                           generation_count_out, present_out);
}

struct zcl_result package_lifecycle_view_installed_inspect(
    const struct package_lifecycle_view *view, const uint8_t root[32],
    struct package_lifecycle_step *out, bool *installed_out,
    struct vcs_package_build_receipt *receipt_out,
    char *install_dir_out, size_t install_dir_cap)
{
    if (out)
        memset(out, 0, sizeof(*out));
    if (installed_out)
        *installed_out = false;
    if (receipt_out)
        memset(receipt_out, 0, sizeof(*receipt_out));
    if (install_dir_out && install_dir_cap > 0)
        install_dir_out[0] = '\0';
    if (!view || !root || !out || !installed_out ||
        (install_dir_out && install_dir_cap == 0))
        return ZCL_ERR(-1, "view, root, output and installed flag are required");
    return pkgl_installed_inspect_ctx(&view->ctx, root, out, installed_out,
                                      receipt_out, install_dir_out,
                                      install_dir_cap);
}
