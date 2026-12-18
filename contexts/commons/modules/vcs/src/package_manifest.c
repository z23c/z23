/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_manifest — implementation. See vcs/package_manifest.h. */

#include "vcs/package_manifest.h"
#include "package_manifest_internal.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "codec/cursor.h"
#include "sha3/sha3.h"

#include "vcs_priv.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t package_magic[8] = {
    'Z', 'C', 'L', 'P', 'K', 'G', '\r', '\n'
};
static const uint8_t file_hash_domain[] = VCS_PACKAGE_FILE_HASH_DOMAIN;
static const uint8_t root_hash_domain[] = VCS_PACKAGE_ROOT_HASH_DOMAIN;

static bool package_mode_valid(uint32_t mode)
{
    return mode == VCS_PACKAGE_MODE_FILE ||
           mode == VCS_PACKAGE_MODE_EXECUTABLE;
}

static bool package_path_byte_valid(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' ||
           c == '-' || c == '+' || c == '@';
}

static bool package_path_valid_n(const uint8_t *path, size_t len)
{
    if (!path || len == 0 || len > VCS_PACKAGE_PATH_MAX)
        return false;

    size_t segment_start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i < len && path[i] != '/') {
            if (!package_path_byte_valid(path[i]))
                return false;
            continue;
        }

        size_t segment_len = i - segment_start;
        if (segment_len == 0 || segment_len > VCS_PACKAGE_PATH_SEGMENT_MAX)
            return false;
        if (segment_len == 1 && path[segment_start] == '.')
            return false;
        if (segment_len == 2 && path[segment_start] == '.' &&
            path[segment_start + 1] == '.')
            return false;
        segment_start = i + 1;
    }
    return true;
}

bool vcs_package_path_valid(const char *path)
{
    if (!path)
        return false;
    size_t len = 0;
    while (len <= VCS_PACKAGE_PATH_MAX && path[len] != '\0')
        len++;
    if (len > VCS_PACKAGE_PATH_MAX)
        return false;
    return package_path_valid_n((const uint8_t *)path, len);
}

static bool package_expected_chunks(uint64_t size, uint32_t *out)
{
    if (!out || size > VCS_PACKAGE_MAX_FILE_BYTES)
        return false;
    uint64_t count = size == 0 ? 0 :
        UINT64_C(1) + (size - UINT64_C(1)) / VCS_PACKAGE_CHUNK_BYTES;
    if (count > VCS_PACKAGE_MAX_CHUNKS_PER_FILE || count > UINT32_MAX)
        return false;
    *out = (uint32_t)count;
    return true;
}

static bool package_file_valid(const struct vcs_package_file *file)
{
    uint32_t expected = 0;
    if (!file || !file->path || !vcs_package_path_valid(file->path) ||
        !package_mode_valid(file->mode) ||
        !package_expected_chunks(file->size, &expected) ||
        file->chunk_count != expected)
        return false;
    return file->chunk_count == 0 || file->chunk_hashes != NULL;
}

void vcs_package_manifest_init(struct vcs_package_manifest *manifest)
{
    if (!manifest)
        return;
    manifest->files = NULL;
    manifest->count = 0;
    manifest->cap = 0;
}

void vcs_package_manifest_free(struct vcs_package_manifest *manifest)
{
    if (!manifest)
        return;
    for (size_t i = 0; i < manifest->count; i++) {
        free(manifest->files[i].path);
        free(manifest->files[i].chunk_hashes);
    }
    free(manifest->files);
    vcs_package_manifest_init(manifest);
}

static bool package_manifest_totals(const struct vcs_package_manifest *manifest,
                                    uint64_t *total_bytes,
                                    uint64_t *total_chunks)
{
    if (!manifest || !total_bytes || !total_chunks ||
        manifest->count > VCS_PACKAGE_MAX_FILES ||
        manifest->cap > VCS_PACKAGE_MAX_FILES || manifest->count > manifest->cap ||
        (manifest->cap > 0 && !manifest->files))
        return false;

    uint64_t bytes = 0;
    uint64_t chunks = 0;
    for (size_t i = 0; i < manifest->count; i++) {
        const struct vcs_package_file *file = &manifest->files[i];
        if (!package_file_valid(file) ||
            file->size > VCS_PACKAGE_MAX_TOTAL_BYTES - bytes ||
            file->chunk_count > VCS_PACKAGE_MAX_TOTAL_CHUNKS - chunks)
            return false;
        bytes += file->size;
        chunks += file->chunk_count;
    }
    *total_bytes = bytes;
    *total_chunks = chunks;
    return true;
}

static bool package_manifest_reserve(struct vcs_package_manifest *manifest)
{
    if (manifest->count == manifest->cap) {
        size_t new_cap = manifest->cap ? manifest->cap * 2 : 16;
        if (new_cap > VCS_PACKAGE_MAX_FILES)
            new_cap = VCS_PACKAGE_MAX_FILES;
        if (new_cap < manifest->count ||
            new_cap > SIZE_MAX / sizeof(*manifest->files))
            LOG_FAIL("vcs.package", "package file capacity overflow");
        struct vcs_package_file *files = zcl_realloc(
            manifest->files, new_cap * sizeof(*files), "vcs_package_files");
        if (!files)
            LOG_FAIL("vcs.package", "alloc package files");
        manifest->files = files;
        manifest->cap = new_cap;
    }
    return true;
}

static bool package_manifest_copy(const char *path, const uint8_t *chunk_hashes,
                                  uint32_t chunk_count, char **path_out,
                                  uint8_t **hash_out)
{
    char *path_copy = zcl_strdup(path, "vcs_package_path");
    if (!path_copy)
        LOG_FAIL("vcs.package", "copy package path");
    uint8_t *hash_copy = NULL;
    if (chunk_count > 0) {
        size_t hash_bytes = (size_t)chunk_count * 32u;
        hash_copy = zcl_malloc(hash_bytes, "vcs_package_chunk_hashes");
        if (!hash_copy) {
            free(path_copy);
            LOG_FAIL("vcs.package", "copy package chunk hashes");
        }
        memcpy(hash_copy, chunk_hashes, hash_bytes);
    }
    *path_out = path_copy;
    *hash_out = hash_copy;
    return true;
}

static bool package_manifest_validate_add(const struct vcs_package_manifest *manifest,
                                          const struct prepare_manifest *builder,
                                          const char *path, uint32_t mode, uint64_t size,
                                          const uint8_t *chunk_hashes, uint32_t chunk_count)
{
    uint32_t expected = 0;
    if (!manifest || !path)
        LOG_FAIL("vcs.package", "null package manifest/path");
    if (!vcs_package_path_valid(path))
        LOG_FAIL("vcs.package", "non-canonical package path");
    if (!package_mode_valid(mode))
        LOG_FAIL("vcs.package", "invalid package mode 0%o", mode);
    if (!package_expected_chunks(size, &expected) || expected != chunk_count)
        LOG_FAIL("vcs.package", "size/chunk count mismatch for %s", path);
    if (chunk_count > 0 && !chunk_hashes)
        LOG_FAIL("vcs.package", "missing chunk hashes for %s", path);
    if (manifest->count >= VCS_PACKAGE_MAX_FILES)
        LOG_FAIL("vcs.package", "package file limit exceeded");

    uint64_t total_bytes = 0;
    uint64_t total_chunks = 0;
    if (builder) {
        total_bytes = builder->bytes;
        total_chunks = builder->chunks;
    } else if (!package_manifest_totals(manifest, &total_bytes, &total_chunks)) {
        LOG_FAIL("vcs.package", "package aggregate limit exceeded");
    }
    if (size > VCS_PACKAGE_MAX_TOTAL_BYTES - total_bytes ||
        chunk_count > VCS_PACKAGE_MAX_TOTAL_CHUNKS - total_chunks)
        LOG_FAIL("vcs.package", "package aggregate limit exceeded");
    return true;
}

static size_t package_manifest_lower_bound(
    const struct vcs_package_manifest *manifest, const char *path)
{
    size_t lo = 0, hi = manifest->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int cmp = strcmp(manifest->files[mid].path, path);
        if (cmp < 0)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return lo;
}

const struct vcs_package_file *vcs_package_manifest_find(
    const struct vcs_package_manifest *manifest, const char *path)
{
    if (!manifest || !path)
        return NULL;
    size_t lo = package_manifest_lower_bound(manifest, path);
    return lo < manifest->count &&
                   strcmp(manifest->files[lo].path, path) == 0
        ? &manifest->files[lo] : NULL;
}

static bool package_manifest_insert(struct vcs_package_manifest *manifest,
                                    size_t insert_at, const char *path,
                                    uint32_t mode, uint64_t size,
                                    const uint8_t *chunk_hashes, uint32_t chunk_count)
{
    if (insert_at < manifest->count &&
        strcmp(manifest->files[insert_at].path, path) == 0)
        LOG_FAIL("vcs.package", "duplicate package path %s", path);
    if (!package_manifest_reserve(manifest))
        return false;

    char *path_copy = NULL;
    uint8_t *hash_copy = NULL;
    if (!package_manifest_copy(path, chunk_hashes, chunk_count,
                               &path_copy, &hash_copy))
        return false;

    if (insert_at < manifest->count) {
        memmove(&manifest->files[insert_at + 1],
                &manifest->files[insert_at],
                (manifest->count - insert_at) * sizeof(*manifest->files));
    }
    struct vcs_package_file *file = &manifest->files[insert_at];
    file->path = path_copy;
    file->mode = mode;
    file->size = size;
    file->chunk_count = chunk_count;
    file->chunk_hashes = hash_copy;
    manifest->count++;
    return true;
}

/* Private construction starts empty and every insertion preserves path order.
 * The public API below must still validate all caller-mutable rows. */
bool prepare_manifest_add(struct prepare_manifest *builder, const char *path,
                          uint32_t mode, uint64_t size,
                          const uint8_t *chunk_hashes, uint32_t chunk_count)
{
    if (!builder)
        return false;
    struct vcs_package_manifest *manifest = &builder->manifest;
    if (!package_manifest_validate_add(manifest, builder, path, mode, size,
                                       chunk_hashes, chunk_count))
        return false;
    size_t pos = package_manifest_lower_bound(manifest, path);
    if (!package_manifest_insert(manifest, pos, path, mode, size,
                                 chunk_hashes, chunk_count))
        return false;
    builder->bytes += size;
    builder->chunks += chunk_count;
    return true;
}

bool vcs_package_manifest_add(struct vcs_package_manifest *manifest,
                              const char *path, uint32_t mode, uint64_t size,
                              const uint8_t *chunk_hashes, uint32_t chunk_count)
{
    if (!package_manifest_validate_add(manifest, NULL, path, mode, size,
                                       chunk_hashes, chunk_count))
        return false;
    size_t insert_at = 0;
    while (insert_at < manifest->count &&
           strcmp(manifest->files[insert_at].path, path) < 0)
        insert_at++;
    return package_manifest_insert(manifest, insert_at, path, mode, size,
                                   chunk_hashes, chunk_count);
}

static int package_file_cmp(const void *a, const void *b)
{
    const struct vcs_package_file *fa = a;
    const struct vcs_package_file *fb = b;
    return strcmp(fa->path, fb->path);
}

static bool package_ordered_files(const struct vcs_package_manifest *manifest,
                                const struct vcs_package_file **out,
                                struct vcs_package_file **owned)
{
    *out = NULL;
    *owned = NULL;
    uint64_t total_bytes = 0;
    uint64_t total_chunks = 0;
    if (!package_manifest_totals(manifest, &total_bytes, &total_chunks))
        LOG_FAIL("vcs.package", "invalid package manifest");
    (void)total_bytes;
    (void)total_chunks;
    if (manifest->count == 0)
        return true;

    size_t i = 1;
    while (i < manifest->count &&
           strcmp(manifest->files[i - 1].path, manifest->files[i].path) < 0)
        i++;
    if (i == manifest->count) {
        *out = manifest->files;
        return true;
    }

    if (manifest->count > SIZE_MAX / sizeof(**owned))
        LOG_FAIL("vcs.package", "package sort capacity overflow");
    struct vcs_package_file *copy = zcl_malloc(
        manifest->count * sizeof(*copy), "vcs_package_sorted_copy");
    if (!copy)
        LOG_FAIL("vcs.package", "alloc package sort copy");
    memcpy(copy, manifest->files, manifest->count * sizeof(*copy));
    qsort(copy, manifest->count, sizeof(*copy), package_file_cmp);
    for (size_t i = 1; i < manifest->count; i++) {
        if (strcmp(copy[i - 1].path, copy[i].path) == 0) {
            free(copy);
            LOG_FAIL("vcs.package", "duplicate path in package manifest");
        }
    }
    *out = copy;
    *owned = copy;
    return true;
}

bool vcs_package_manifest_serialize(const struct vcs_package_manifest *manifest,
                                    uint8_t **out, size_t *out_len)
{
    if (!out || !out_len)
        LOG_FAIL("vcs.package", "null package serialization output");
    *out = NULL;
    *out_len = 0;
    if (!manifest)
        LOG_FAIL("vcs.package", "null package manifest");

    const struct vcs_package_file *files = NULL;
    struct vcs_package_file *owned = NULL;
    if (!package_ordered_files(manifest, &files, &owned))
        return false;

    size_t total = VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES;
    for (size_t i = 0; i < manifest->count; i++) {
        size_t path_len = strlen(files[i].path);
        size_t hash_bytes = (size_t)files[i].chunk_count * 32u;
        size_t fixed = 2u + path_len + 4u + 8u + 4u;
        if (fixed > SIZE_MAX - hash_bytes || total > SIZE_MAX - fixed - hash_bytes) {
            free(owned);
            LOG_FAIL("vcs.package", "package wire length overflow");
        }
        total += fixed + hash_bytes;
    }
    if (total > VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES) {
        free(owned);
        LOG_FAIL("vcs.package", "package wire limit exceeded: %zu", total);
    }

    uint8_t *wire = zcl_malloc(total, "vcs_package_wire");
    if (!wire) {
        free(owned);
        LOG_FAIL("vcs.package", "alloc package wire");
    }
    size_t off = 0;
    memcpy(wire + off, package_magic, sizeof(package_magic));
    off += sizeof(package_magic);
    vcs_wr_u16le(wire + off, VCS_PACKAGE_MANIFEST_VERSION);
    off += 2;
    vcs_wr_u32le(wire + off, VCS_PACKAGE_CHUNK_BYTES);
    off += 4;
    vcs_wr_u32le(wire + off, (uint32_t)manifest->count);
    off += 4;

    for (size_t i = 0; i < manifest->count; i++) {
        const struct vcs_package_file *file = &files[i];
        size_t path_len = strlen(file->path);
        size_t hash_bytes = (size_t)file->chunk_count * 32u;
        vcs_wr_u16le(wire + off, (uint16_t)path_len);
        off += 2;
        memcpy(wire + off, file->path, path_len);
        off += path_len;
        vcs_wr_u32le(wire + off, file->mode);
        off += 4;
        vcs_wr_u64le(wire + off, file->size);
        off += 8;
        vcs_wr_u32le(wire + off, file->chunk_count);
        off += 4;
        if (hash_bytes > 0) {
            memcpy(wire + off, file->chunk_hashes, hash_bytes);
            off += hash_bytes;
        }
    }
    free(owned);
    *out = wire;
    *out_len = off;
    return true;
}

static bool package_wire_has(size_t wire_len, size_t off, size_t need)
{
    return off <= wire_len && need <= wire_len - off;
}

static bool package_parse_record(const uint8_t *wire, size_t wire_len,
                                 size_t *off, uint32_t i,
                                 struct vcs_package_manifest *out,
                                 uint64_t *total_bytes, uint64_t *total_chunks,
                                 const char **reject)
{
    if (!package_wire_has(wire_len, (*off), 2)) {
        *reject = "path-length-truncated";
        return false;
    }
    uint16_t path_len = vcs_rd_u16le(wire + (*off));
    (*off) += 2;
    if (!package_wire_has(wire_len, (*off), path_len) ||
        !package_path_valid_n(wire + (*off), path_len)) {
        *reject = "path";
        return false;
    }
    char path[VCS_PACKAGE_PATH_MAX + 1];
    memcpy(path, wire + (*off), path_len);
    path[path_len] = '\0';
    (*off) += path_len;
    if (i > 0 && strcmp(out->files[i - 1].path, path) >= 0) {
        *reject = "path-order-or-duplicate";
        return false;
    }
    if (!package_wire_has(wire_len, (*off), 4u + 8u + 4u)) {
        *reject = "file-metadata-truncated";
        return false;
    }
    uint32_t mode = vcs_rd_u32le(wire + (*off));
    (*off) += 4;
    uint64_t size = vcs_rd_u64le(wire + (*off));
    (*off) += 8;
    uint32_t chunk_count = vcs_rd_u32le(wire + (*off));
    (*off) += 4;

    uint32_t expected = 0;
    if (!package_mode_valid(mode) ||
        !package_expected_chunks(size, &expected) ||
        expected != chunk_count) {
        *reject = "file-metadata";
        return false;
    }
    size_t hash_bytes = (size_t)chunk_count * 32u;
    if (!package_wire_has(wire_len, (*off), hash_bytes)) {
        *reject = "chunk-hashes-truncated";
        return false;
    }
    if (size > VCS_PACKAGE_MAX_TOTAL_BYTES - *total_bytes ||
        chunk_count > VCS_PACKAGE_MAX_TOTAL_CHUNKS - *total_chunks ||
        !package_manifest_insert(out, out->count, path, mode, size,
                                 wire + (*off), chunk_count)) {
        *reject = "manifest-limits";
        return false;
    }
    *total_bytes += size;
    *total_chunks += chunk_count;
    (*off) += hash_bytes;
    return true;
}

bool vcs_package_manifest_parse(const uint8_t *wire, size_t wire_len,
                                struct vcs_package_manifest *out)
{
    if (!out)
        LOG_FAIL("vcs.package", "null package parse output");
    vcs_package_manifest_init(out);
    if (!wire || wire_len < VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES ||
        wire_len > VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES)
        LOG_FAIL("vcs.package", "invalid package wire length %zu", wire_len);

    size_t off = 0;
    const char *reject = NULL;
    if (memcmp(wire, package_magic, sizeof(package_magic)) != 0) {
        reject = "magic";
        goto rejected;
    }
    off += sizeof(package_magic);
    if (vcs_rd_u16le(wire + off) != VCS_PACKAGE_MANIFEST_VERSION) {
        reject = "version";
        goto rejected;
    }
    off += 2;
    if (vcs_rd_u32le(wire + off) != VCS_PACKAGE_CHUNK_BYTES) {
        reject = "chunk-size";
        goto rejected;
    }
    off += 4;
    uint32_t file_count = vcs_rd_u32le(wire + off);
    off += 4;
    if (file_count > VCS_PACKAGE_MAX_FILES) {
        reject = "file-count";
        goto rejected;
    }

    uint64_t total_bytes = 0, total_chunks = 0;
    for (uint32_t i = 0; i < file_count; i++) {
        if (!package_parse_record(wire, wire_len, &off, i, out,
                                  &total_bytes, &total_chunks, &reject))
            goto rejected;
    }
    if (off != wire_len) {
        reject = "trailing-data";
        goto rejected;
    }
    return true;

rejected:
    vcs_package_manifest_free(out);
    LOG_FAIL("vcs.package", "package parse rejected %s at %zu/%zu",
             reject ? reject : "unknown", off, wire_len);
}

static void package_file_hash_validated(const struct vcs_package_file *file,
                                        uint8_t out[32])
{
    size_t path_len = strlen(file->path);
    uint8_t path_len_le[2];
    uint8_t mode_le[4];
    uint8_t size_le[8];
    uint8_t count_le[4];
    vcs_wr_u16le(path_len_le, (uint16_t)path_len);
    vcs_wr_u32le(mode_le, file->mode);
    vcs_wr_u64le(size_le, file->size);
    vcs_wr_u32le(count_le, file->chunk_count);

    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, file_hash_domain, sizeof(file_hash_domain));
    sha3_256_write(&ctx, path_len_le, sizeof(path_len_le));
    sha3_256_write(&ctx, (const uint8_t *)file->path, path_len);
    sha3_256_write(&ctx, mode_le, sizeof(mode_le));
    sha3_256_write(&ctx, size_le, sizeof(size_le));
    sha3_256_write(&ctx, count_le, sizeof(count_le));
    if (file->chunk_count > 0)
        sha3_256_write(&ctx, file->chunk_hashes,
                       (size_t)file->chunk_count * 32u);
    sha3_256_finalize(&ctx, out);
}

bool vcs_package_file_hash(const struct vcs_package_file *file,
                           uint8_t out[32])
{
    if (!out || !package_file_valid(file))
        LOG_FAIL("vcs.package", "invalid package file hash input");
    package_file_hash_validated(file, out);
    return true;
}

bool vcs_package_manifest_root(const struct vcs_package_manifest *manifest,
                               uint8_t out[32])
{
    if (!manifest || !out)
        LOG_FAIL("vcs.package", "null package root input");
    const struct vcs_package_file *files = NULL;
    struct vcs_package_file *owned = NULL;
    if (!package_ordered_files(manifest, &files, &owned))
        return false;

    uint8_t version_le[2];
    uint8_t chunk_size_le[4];
    uint8_t count_le[4];
    vcs_wr_u16le(version_le, VCS_PACKAGE_MANIFEST_VERSION);
    vcs_wr_u32le(chunk_size_le, VCS_PACKAGE_CHUNK_BYTES);
    vcs_wr_u32le(count_le, (uint32_t)manifest->count);

    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, root_hash_domain, sizeof(root_hash_domain));
    sha3_256_write(&ctx, version_le, sizeof(version_le));
    sha3_256_write(&ctx, chunk_size_le, sizeof(chunk_size_le));
    sha3_256_write(&ctx, count_le, sizeof(count_le));
    for (size_t i = 0; i < manifest->count; i++) {
        uint8_t file_hash[32];
        package_file_hash_validated(&files[i], file_hash);
        sha3_256_write(&ctx, file_hash, sizeof(file_hash));
    }
    sha3_256_finalize(&ctx, out);
    free(owned);
    return true;
}

bool vcs_package_chunk_hash(const uint8_t *chunk, size_t chunk_len,
                            uint8_t out[32])
{
    if (!chunk || !out || chunk_len == 0 ||
        chunk_len > VCS_PACKAGE_CHUNK_BYTES)
        LOG_FAIL("vcs.package", "invalid package chunk length %zu", chunk_len);
    sha3_256(chunk, chunk_len, out);
    return true;
}

static bool package_hash_equal(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

bool vcs_package_verify_chunk(const struct vcs_package_file *file,
                              uint32_t chunk_index, const uint8_t *chunk,
                              size_t chunk_len)
{
    if (!package_file_valid(file) || chunk_index >= file->chunk_count || !chunk)
        LOG_FAIL("vcs.package", "invalid package chunk verification input");
    uint64_t chunk_offset = (uint64_t)chunk_index * VCS_PACKAGE_CHUNK_BYTES;
    uint64_t remaining = file->size - chunk_offset;
    size_t expected = remaining > VCS_PACKAGE_CHUNK_BYTES ?
        VCS_PACKAGE_CHUNK_BYTES : (size_t)remaining;
    if (chunk_len != expected)
        LOG_FAIL("vcs.package",
                 "The package chunk has the wrong size. "
                 "Obtain a fresh copy of the package and try again.");
    uint8_t actual[32];
    if (!vcs_package_chunk_hash(chunk, chunk_len, actual))
        return false;
    if (!package_hash_equal(actual, file->chunk_hashes +
                            (size_t)chunk_index * 32u))
        LOG_FAIL("vcs.package",
                 "The package chunk does not match its expected hash. "
                 "Obtain a fresh copy from a trusted source and try again.");
    return true;
}

bool vcs_package_verify_file(const struct vcs_package_file *file,
                             const uint8_t *bytes, size_t bytes_len)
{
    if (!package_file_valid(file) || file->size > SIZE_MAX ||
        bytes_len != (size_t)file->size || (bytes_len > 0 && !bytes))
        LOG_FAIL("vcs.package", "invalid package file verification input");
    for (uint32_t i = 0; i < file->chunk_count; i++) {
        size_t off = (size_t)i * VCS_PACKAGE_CHUNK_BYTES;
        size_t remaining = bytes_len - off;
        size_t chunk_len = remaining > VCS_PACKAGE_CHUNK_BYTES ?
            VCS_PACKAGE_CHUNK_BYTES : remaining;
        if (!vcs_package_verify_chunk(file, i, bytes + off, chunk_len))
            return false;
    }
    return true;
}

/* Recipe locks are bounded values: sorting indices preserves caller order. */
static const uint8_t recipe_magic[8] = {'Z', '2', '3', 'R', 'C', 'P', '\r', '\n'};

static bool recipe_token_padding_valid(const char *token, size_t len)
{
    for (size_t i = len; i <= VCS_RECIPE_TOKEN_MAX; i++) {
        if (token[i] != '\0')
            LOG_FAIL("vcs.recipe", "recipe token is not zero padded");
    }
    return true;
}

static bool recipe_token_valid(const char token[VCS_RECIPE_TOKEN_MAX + 1u])
{
    size_t len = 0;
    while (len <= VCS_RECIPE_TOKEN_MAX && token[len] != '\0') {
        if (!package_path_byte_valid((unsigned char)token[len]))
            LOG_FAIL("vcs.recipe", "unsafe recipe token byte");
        if (len > 0 && token[len] == '.' && token[len - 1] == '.')
            LOG_FAIL("vcs.recipe", "recipe token contains dot-dot");
        len++;
    }
    if (len == 0 || len > VCS_RECIPE_TOKEN_MAX)
        LOG_FAIL("vcs.recipe", "empty or unterminated recipe token");
    if (len == 1 && token[0] == '.')
        LOG_FAIL("vcs.recipe", "recipe token is dot");
    return recipe_token_padding_valid(token, len);
}

static bool recipe_root_valid(const uint8_t root[32])
{
    uint8_t bits = 0;
    for (size_t i = 0; i < 32; i++)
        bits |= root[i];
    if (bits == 0)
        LOG_FAIL("vcs.recipe", "zero recipe manifest root");
    return true;
}

static bool recipe_pins_unique(const struct vcs_recipe_dep_pin *deps,
                                size_t count)
{
    for (size_t i = 0; i < count; i++) {
        for (size_t j = 0; j < i; j++) {
            if (strcmp(deps[i].name, deps[j].name) == 0)
                LOG_FAIL("vcs.recipe", "duplicate recipe dependency");
        }
    }
    return true;
}

static bool recipe_pins_valid(const struct vcs_recipe_dep_pin *deps,
                               size_t count)
{
    if (count > VCS_RECIPE_MAX_DEPS || (count > 0 && !deps))
        LOG_FAIL("vcs.recipe", "invalid recipe dependency count or pointer");
    for (size_t i = 0; i < count; i++) {
        if (!recipe_token_valid(deps[i].name) ||
            !recipe_root_valid(deps[i].manifest_root))
            LOG_FAIL("vcs.recipe", "invalid recipe dependency pin");
    }
    return recipe_pins_unique(deps, count);
}

bool vcs_recipe_lock_validate(const struct vcs_recipe_lock *lock)
{
    if (!lock)
        LOG_FAIL("vcs.recipe", "null recipe lock");
    if (!recipe_token_valid(lock->package_name) ||
        !recipe_token_valid(lock->compiler_profile) ||
        !recipe_token_valid(lock->target_triple) ||
        !recipe_root_valid(lock->source_manifest_root))
        LOG_FAIL("vcs.recipe", "invalid recipe lock fields");
    return recipe_pins_valid(lock->deps, lock->dep_count);
}

static void recipe_order(const struct vcs_recipe_dep_pin *deps, size_t count,
                          size_t order[VCS_RECIPE_MAX_DEPS])
{
    /* Validated unique names have distinct ranks; count is bounded by 32. */
    for (size_t i = 0; i < count; i++) {
        size_t rank = 0;
        for (size_t j = 0; j < count; j++) {
            if (strcmp(deps[j].name, deps[i].name) < 0)
                rank++;
        }
        order[rank] = i;
    }
}

static size_t recipe_wire_size(const struct vcs_recipe_lock *lock)
{
    size_t size = 8u + 2u + 6u + 32u + 2u;
    size += strlen(lock->package_name) + strlen(lock->compiler_profile) +
            strlen(lock->target_triple);
    for (size_t i = 0; i < lock->dep_count; i++)
        size += 2u + strlen(lock->deps[i].name) + 32u;
    return size;
}

static void recipe_write_token(uint8_t *wire, size_t *offset, const char *token)
{
    size_t len = strlen(token);
    vcs_wr_u16le(wire + *offset, (uint16_t)len);
    *offset += 2u;
    memcpy(wire + *offset, token, len);
    *offset += len;
}

bool vcs_recipe_lock_encode(const struct vcs_recipe_lock *lock,
                            uint8_t *wire, size_t capacity, size_t *out_len)
{
    if (!out_len)
        LOG_FAIL("vcs.recipe", "null recipe encoded length");
    *out_len = 0;
    if (!wire || !vcs_recipe_lock_validate(lock))
        LOG_FAIL("vcs.recipe", "invalid recipe encoding input");
    size_t size = recipe_wire_size(lock);
    if (capacity < size)
        LOG_FAIL("vcs.recipe", "recipe encoding buffer too small");
    size_t order[VCS_RECIPE_MAX_DEPS];
    recipe_order(lock->deps, lock->dep_count, order);
    memcpy(wire, recipe_magic, sizeof(recipe_magic));
    vcs_wr_u16le(wire + 8u, VCS_RECIPE_LOCK_VERSION);
    size_t offset = 10u;
    recipe_write_token(wire, &offset, lock->package_name);
    recipe_write_token(wire, &offset, lock->compiler_profile);
    recipe_write_token(wire, &offset, lock->target_triple);
    memcpy(wire + offset, lock->source_manifest_root, 32u);
    offset += 32u;
    vcs_wr_u16le(wire + offset, (uint16_t)lock->dep_count);
    offset += 2u;
    for (size_t i = 0; i < lock->dep_count; i++) {
        const struct vcs_recipe_dep_pin *pin = &lock->deps[order[i]];
        recipe_write_token(wire, &offset, pin->name);
        memcpy(wire + offset, pin->manifest_root, 32u);
        offset += 32u;
    }
    *out_len = offset;
    return true;
}

static bool recipe_read_token(struct zcl_codec_reader *reader,
                               char out[VCS_RECIPE_TOKEN_MAX + 1u])
{
    uint16_t len = 0;
    if (!zcl_codec_read_u16le(reader, &len))
        LOG_FAIL("vcs.recipe", "missing recipe token length");
    if (len == 0 || len > VCS_RECIPE_TOKEN_MAX)
        LOG_FAIL("vcs.recipe", "invalid recipe token length");
    memset(out, 0, VCS_RECIPE_TOKEN_MAX + 1u);
    if (!zcl_codec_read_bytes(reader, out, len))
        LOG_FAIL("vcs.recipe", "truncated recipe token");
    /* Explicitly reject wire NULs, including zero-only suffix ambiguity. */
    if (memchr(out, 0, len) || !recipe_token_valid(out))
        LOG_FAIL("vcs.recipe", "invalid recipe wire token");
    return true;
}

static bool recipe_read_pins(struct zcl_codec_reader *reader,
                              struct vcs_recipe_lock *lock)
{
    uint16_t count = 0;
    if (!zcl_codec_read_u16le(reader, &count) || count > VCS_RECIPE_MAX_DEPS)
        LOG_FAIL("vcs.recipe", "invalid recipe wire dependency count");
    lock->dep_count = count;
    for (size_t i = 0; i < lock->dep_count; i++) {
        struct vcs_recipe_dep_pin *pin = &lock->deps[i];
        if (!recipe_read_token(reader, pin->name) ||
            !zcl_codec_read_bytes(reader, pin->manifest_root, 32u))
            LOG_FAIL("vcs.recipe", "invalid recipe wire dependency");
        if (i > 0 && strcmp(lock->deps[i - 1].name, pin->name) >= 0)
            LOG_FAIL("vcs.recipe", "recipe wire dependencies not sorted");
    }
    return true;
}

static bool recipe_read_body(struct zcl_codec_reader *reader,
                              struct vcs_recipe_lock *lock)
{
    if (!recipe_read_token(reader, lock->package_name) ||
        !recipe_read_token(reader, lock->compiler_profile) ||
        !recipe_read_token(reader, lock->target_triple) ||
        !zcl_codec_read_bytes(reader, lock->source_manifest_root, 32u) ||
        !recipe_read_pins(reader, lock))
        LOG_FAIL("vcs.recipe", "invalid recipe wire body");
    return true;
}

bool vcs_recipe_lock_decode(const uint8_t *wire, size_t wire_len,
                            struct vcs_recipe_lock *out)
{
    if (!wire || !out || wire_len < 10u ||
        wire_len > VCS_RECIPE_LOCK_MAX_WIRE_BYTES)
        LOG_FAIL("vcs.recipe", "invalid recipe decoding input");
    if (memcmp(wire, recipe_magic, sizeof(recipe_magic)) != 0 ||
        vcs_rd_u16le(wire + 8u) != VCS_RECIPE_LOCK_VERSION)
        LOG_FAIL("vcs.recipe", "unknown recipe wire magic or version");
    struct zcl_codec_reader reader;
    zcl_codec_reader_init(&reader, wire + 10u, wire_len - 10u);
    struct vcs_recipe_lock decoded = {0};
    if (!recipe_read_body(&reader, &decoded) ||
        !zcl_codec_reader_finish(&reader) || !vcs_recipe_lock_validate(&decoded))
        LOG_FAIL("vcs.recipe", "noncanonical recipe lock");
    *out = decoded;
    return true;
}

bool vcs_recipe_lock_digest(const struct vcs_recipe_lock *lock, uint8_t out[32])
{
    if (!out)
        LOG_FAIL("vcs.recipe", "null recipe digest output");
    uint8_t wire[VCS_RECIPE_LOCK_MAX_WIRE_BYTES];
    size_t len = 0;
    if (!vcs_recipe_lock_encode(lock, wire, sizeof(wire), &len))
        LOG_FAIL("vcs.recipe", "invalid recipe digest input");
    static const uint8_t domain[] = VCS_RECIPE_LOCK_HASH_DOMAIN;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, sizeof(domain));
    sha3_256_write(&ctx, wire, len);
    sha3_256_finalize(&ctx, out);
    return true;
}

bool vcs_recipe_lock_matches_deps(const struct vcs_recipe_lock *lock,
                                  const struct vcs_recipe_dep_pin *deps,
                                  size_t dep_count)
{
    if (!vcs_recipe_lock_validate(lock) || !recipe_pins_valid(deps, dep_count))
        LOG_FAIL("vcs.recipe", "invalid recipe dependency comparison");
    if (lock->dep_count != dep_count)
        LOG_FAIL("vcs.recipe", "recipe dependency count mismatch");
    size_t expected[VCS_RECIPE_MAX_DEPS];
    size_t actual[VCS_RECIPE_MAX_DEPS];
    recipe_order(lock->deps, lock->dep_count, expected);
    recipe_order(deps, dep_count, actual);
    for (size_t i = 0; i < dep_count; i++) {
        const struct vcs_recipe_dep_pin *a = &lock->deps[expected[i]];
        const struct vcs_recipe_dep_pin *b = &deps[actual[i]];
        if (strcmp(a->name, b->name) != 0 ||
            !package_hash_equal(a->manifest_root, b->manifest_root))
            LOG_FAIL("vcs.recipe", "recipe dependency pin mismatch");
    }
    return true;
}
