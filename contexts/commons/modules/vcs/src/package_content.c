/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Shared byte/chunk mechanics for content.v2 carriers. */

#include "vcs/package_content.h"
#include "package_store_priv.h"

#include "crypto/sha3.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdlib.h>
#include <string.h>

#define CONTENT_LOG "vcs.package.content"

bool vcs_package_content_hash_chunks(const uint8_t *bytes, size_t bytes_len,
                                     uint8_t *hashes, uint32_t chunk_count)
{
    const size_t width = VCS_PACKAGE_CHUNK_BYTES;
    size_t expected = bytes_len ? 1u + (bytes_len - 1u) / width : 0u;
    if (chunk_count != expected || chunk_count > VCS_PACKAGE_MAX_TOTAL_CHUNKS ||
        (chunk_count && (!bytes || !hashes)))
        LOG_FAIL(CONTENT_LOG, "invalid chunk inventory for %zu bytes", bytes_len);

    /* Each chunk is an independent message. Only the last can be short.
     * The shared SHA3 dispatch also supplies the portable scalar fallback. */
    while (chunk_count >= 4u) {
        size_t take = bytes_len < 4u * width ? bytes_len : 4u * width;
        const uint8_t *parts[4] = {bytes, bytes + width, bytes + 2u * width,
                                   bytes + 3u * width};
        const size_t sizes[4] = {width, width, width, take - 3u * width};
        uint8_t batch[4][32];
        sha3_256_x4(parts, sizes, batch);
        memcpy(hashes, batch, sizeof(batch));
        hashes += sizeof(batch);
        bytes += take;
        bytes_len -= take;
        chunk_count -= 4u;
    }
    while (bytes_len) {
        size_t take = bytes_len < width ? bytes_len : width;
        if (!vcs_package_chunk_hash(bytes, take, hashes))
            return false;
        hashes += 32u;
        bytes += take;
        bytes_len -= take;
    }
    return true;
}

bool vcs_package_content_add_file(struct vcs_package_manifest *manifest,
                                  const char *path, uint32_t mode,
                                  const uint8_t *bytes, size_t bytes_len)
{
    if (!manifest || !path || (!bytes && bytes_len != 0) ||
        (uint64_t)bytes_len > VCS_PACKAGE_MAX_FILE_BYTES)
        LOG_FAIL(CONTENT_LOG, "invalid manifest file bytes");
    uint32_t chunks = bytes_len == 0 ? 0u :
        (uint32_t)(1u + (bytes_len - 1u) / VCS_PACKAGE_CHUNK_BYTES);
    uint8_t *hashes = chunks == 0 ? NULL :
        zcl_malloc((size_t)chunks * 32u, "vcs.package.content_hashes");
    if (chunks != 0 && !hashes)
        return false;
    bool ok = vcs_package_content_hash_chunks(bytes, bytes_len, hashes, chunks) &&
        vcs_package_manifest_add(manifest, path, mode, bytes_len, hashes, chunks);
    free(hashes);
    return ok;
}

/* The chunk API permits partial transfers. This whole-file API must reject
 * omitted suffixes (including the zero-chunk case) before admitting bytes.
 * Use the store's authoritative parsed manifest without copying its wire. */
static enum vcs_package_store_result content_file_admission_check(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *path, size_t bytes_len)
{
    pthread_mutex_lock(&store->lock);
    bool process_locked = store_process_lock(store);
    enum vcs_package_store_result result = VCS_PACKAGE_STORE_ERR_IO;
    if (process_locked && store_generation_check(store)) {
        struct store_package *pkg = store_find(store, package_root, NULL);
        if (!store->catalog_incomplete) {
            result = VCS_PACKAGE_STORE_ERR_UNKNOWN_PACKAGE;
            if (pkg) {
                const struct vcs_package_file *file = store_resolve_file(pkg, path);
                result = file && file->size == (uint64_t)bytes_len
                    ? VCS_PACKAGE_STORE_OK : VCS_PACKAGE_STORE_ERR_CHUNK_COORD;
            }
        }
    }
    if (process_locked) store_process_unlock(store);
    pthread_mutex_unlock(&store->lock);
    return result;
}

enum vcs_package_store_result vcs_package_content_put_file(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *path, const uint8_t *bytes, size_t bytes_len)
{
    if (!store || !package_root || !path || (!bytes && bytes_len != 0))
        return VCS_PACKAGE_STORE_ERR_NULL;
    if ((uint64_t)bytes_len > VCS_PACKAGE_MAX_FILE_BYTES)
        return VCS_PACKAGE_STORE_ERR_CHUNK_COORD;
    enum vcs_package_store_result checked = content_file_admission_check(
        store, package_root, path, bytes_len);
    if (checked != VCS_PACKAGE_STORE_OK)
        LOG_RETURN(checked, CONTENT_LOG,
                   "complete file admission refused for %s (%zu bytes)", path, bytes_len);
    uint32_t chunks = bytes_len == 0 ? 0u :
        (uint32_t)(1u + (bytes_len - 1u) / VCS_PACKAGE_CHUNK_BYTES);
    for (uint32_t i = 0; i < chunks; i++) {
        size_t offset = (size_t)i * VCS_PACKAGE_CHUNK_BYTES;
        size_t take = bytes_len - offset;
        if (take > VCS_PACKAGE_CHUNK_BYTES)
            take = VCS_PACKAGE_CHUNK_BYTES;
        enum vcs_package_store_result stored = vcs_package_store_put_chunk(
            store, package_root, path, i, bytes + offset, take);
        if (stored != VCS_PACKAGE_STORE_OK)
            return stored;
    }
    return VCS_PACKAGE_STORE_OK;
}

/* Root calculation sorts a copy; store indices require caller order too. */
static bool content_manifest_matches(const struct vcs_package_manifest *manifest,
    const uint8_t package_root[32], uint32_t file_index)
{
    uint8_t derived[32];
    if (file_index >= manifest->count ||
        !vcs_package_manifest_root(manifest, derived) ||
        memcmp(derived, package_root, 32) != 0 ||
        manifest->files[file_index].size > SIZE_MAX)
        LOG_FAIL(CONTENT_LOG, "Could not match the requested file to this package; verify the package file list and content hash before retrying.");
    for (size_t i = 1; i < manifest->count; i++) {
        if (strcmp(manifest->files[i - 1].path, manifest->files[i].path) >= 0)
            LOG_FAIL(CONTENT_LOG, "The package file list is not in the required path order; use the package manifest builder to sort it before retrying.");
    }
    return true;
}

enum vcs_package_store_result vcs_package_content_get_file_at(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const struct vcs_package_manifest *manifest, uint32_t file_index,
    uint8_t **out, size_t *out_len)
{
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!store || !package_root || !manifest || !out || !out_len)
        LOG_RETURN(VCS_PACKAGE_STORE_ERR_NULL, CONTENT_LOG,
                   "null content file read input");
    if (!content_manifest_matches(manifest, package_root, file_index))
        LOG_RETURN(VCS_PACKAGE_STORE_ERR_MANIFEST, CONTENT_LOG,
                   "content file manifest/root/order mismatch");
    const struct vcs_package_file *file = &manifest->files[file_index];
    size_t len = (size_t)file->size;
    uint8_t *bytes = zcl_malloc(len == 0 ? 1u : len,
                                "vcs.package.content_file");
    if (!bytes)
        return VCS_PACKAGE_STORE_ERR_ALLOC;
    size_t offset = 0;
    for (uint32_t i = 0; i < file->chunk_count; i++) {
        size_t chunk_len = 0;
        enum vcs_package_store_result got = vcs_package_store_get_chunk_at_into(
            store, package_root, file_index, i, bytes + offset,
            len - offset, &chunk_len);
        if (got != VCS_PACKAGE_STORE_OK) {
            free(bytes);
            LOG_RETURN(got,
                       CONTENT_LOG, "content file chunk %u refused", i);
        }
        offset += chunk_len;
    }
    if (offset != len) {
        free(bytes);
        LOG_RETURN(VCS_PACKAGE_STORE_ERR_CHUNK_MISSING, CONTENT_LOG,
                   "content file length mismatch %zu/%zu", offset, len);
    }
    *out = bytes;
    *out_len = len;
    return VCS_PACKAGE_STORE_OK;
}
