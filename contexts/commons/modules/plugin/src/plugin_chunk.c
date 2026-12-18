/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pack, authenticate and atomically assemble binary plugin chunks. */
#include "plugin/plugin_chunk.h"
#include "plugin_internal.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "blobmerkle/blobmerkle.h"
#include "platform/private_file.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool pc_arch(const char *s)
{
    return !strcmp(s, "rv64") || !strcmp(s, "linux-x86_64") ||
           !strcmp(s, "darwin-arm64") || !strcmp(s, "windows-x86_64");
}

static bool pc_metadata(const struct plugin_chunk_capsule *c)
{
    return memchr(c->name, 0, sizeof c->name) && plugin_name_valid(c->name) &&
           memchr(c->version, 0, sizeof c->version) && plugin_version_valid(c->version) &&
           memchr(c->target_arch, 0, sizeof c->target_arch) && pc_arch(c->target_arch) &&
           c->dep_count <= PLUGIN_CHUNK_DEPS;
}

static bool pc_shape(const struct plugin_chunk_capsule *c)
{
    return c->chunk_size >= PLUGIN_CHUNK_MIN && c->chunk_size <= PLUGIN_CHUNK_DEFAULT &&
           c->total_bytes && c->chunk_count <= BMERK_MAX_LEAVES &&
           c->chunk_count == 1 + (c->total_bytes - 1) / c->chunk_size;
}

bool plugin_chunk_capsule_hash(const struct plugin_chunk_capsule *c, uint8_t root[32])
{
    static const uint8_t domain[] = "z23.plugin.chunk.capsule.v1";
    if (!c || !root || !pc_shape(c) || !pc_metadata(c))
        return false;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, sizeof domain);
    sha3_256_write(&ctx, (const uint8_t *)c->name, strlen(c->name) + 1);
    sha3_256_write(&ctx, (const uint8_t *)c->version, strlen(c->version) + 1);
    sha3_256_write(&ctx, (const uint8_t *)c->target_arch, strlen(c->target_arch) + 1);
    uint8_t fields[28];
    zcl_write_u32_le(fields, c->abi_version);
    zcl_write_u64_le(fields + 4, c->capabilities_mask);
    zcl_write_u64_le(fields + 12, c->total_bytes);
    zcl_write_u32_le(fields + 20, c->chunk_size);
    zcl_write_u32_le(fields + 24, c->chunk_count);
    sha3_256_write(&ctx, fields, sizeof fields);
    sha3_256_write(&ctx, c->binary_chunk_root, 32);
    sha3_256_write(&ctx, c->source_root, 32);
    zcl_write_u32_le(fields, c->dep_count);
    sha3_256_write(&ctx, fields, 4);
    for (uint32_t i = 0; i < c->dep_count; ++i)
        sha3_256_write(&ctx, c->dep_roots[i], 32);
    sha3_256_finalize(&ctx, root);
    return true;
}

enum plugin_chunk_status plugin_chunk_mmb_append(struct zcl_mmb_tree *tree,
    const struct plugin_chunk_capsule *c, struct zcl_mmb_proof *proof,
    struct zcl_mmb_consistency *consistency, uint8_t root[32])
{
    uint8_t leaf[32], old[32];
    if (!tree || !proof || !consistency || !root || !plugin_chunk_capsule_hash(c, leaf))
        return PC_INVALID;
    uint64_t index = tree->mmb.num_leaves;
    zcl_mmb_tree_root(tree, old);
    if (!zcl_mmb_tree_append(tree, leaf))
        return PC_MMB;
    zcl_mmb_tree_root(tree, root);
    memset(consistency, 0, sizeof *consistency);
    if (!zcl_mmb_proof_build(tree, index, proof) || memcmp(leaf, proof->leaf, 32) ||
        !zcl_mmb_proof_verify(proof, root))
        return PC_MMB;
    if (index && (!zcl_mmb_consistency_build(tree, index, consistency) ||
                  !zcl_mmb_consistency_verify(consistency, old, root)))
        return PC_MMB;
    return PC_OK;
}

static enum plugin_chunk_status pc_root(const uint8_t (*hashes)[32], uint32_t count,
                                        uint8_t root[32])
{
    struct bmerk_item *items = zcl_calloc(count, sizeof *items, "chunk leaves");
    uint8_t (*work)[32] = zcl_calloc(count, sizeof *work, "chunk tree");
    char (*names)[13] = zcl_calloc(count, sizeof *names, "chunk paths");
    struct bmerk_result result;
    enum plugin_chunk_status status = PC_IO;
    if (!items || !work || !names)
        goto done;
    for (uint32_t i = 0; i < count; ++i) {
        if (snprintf(names[i], sizeof names[i], "chunk/%06u", i) != 12)
            goto done;
        items[i].path = (const uint8_t *)names[i];
        items[i].path_len = 12;
        memcpy(items[i].blob_sha3, hashes[i], 32);
    }
    if (bmerk_root(items, count, work, count, &result)) {
        memcpy(root, result.root, 32);
        status = PC_OK;
    }
done:
    free(names);
    free(work);
    free(items);
    return status;
}

static bool pc_path(char path[PLUGIN_PATH_MAX], const char *store, const uint8_t hash[32])
{
    char hex[65];
    zcl_hex_encode(hash, 32, hex);
    return plugin_join(path, PLUGIN_PATH_MAX, store, "chunks", hex, NULL);
}

/* Zero expected length means inventory only. Never copy unchecked bytes. */
static enum plugin_chunk_status pc_read(const char *path, const uint8_t hash[32],
    size_t expected, struct platform_private_file *output, uint64_t offset)
{
    char *bytes;
    size_t len;
    uint8_t actual[32];
    if (!plugin_read_file(path, PLUGIN_CHUNK_DEFAULT, PLUGIN_OPEN_NOFOLLOW, &bytes, &len)) {
        if (errno == ENOENT)
            return PC_MISSING;
        return errno == EFBIG ? PC_LENGTH : PC_IO;
    }
    enum plugin_chunk_status status = PC_OK;
    sha3_256((const uint8_t *)bytes, len, actual);
    if (!len || (expected && len != expected))
        status = PC_LENGTH;
    else if (memcmp(hash, actual, 32))
        status = PC_CORRUPT;
    else if (output && !platform_private_file_write_at(output, bytes, len, offset))
        status = PC_IO;
    free(bytes);
    return status;
}

enum plugin_chunk_status plugin_chunk_missing(const char *store, const uint8_t (*hashes)[32],
    size_t count, uint32_t *indices, size_t capacity, size_t *needed)
{
    if (!store || !*store || !hashes || count > BMERK_MAX_LEAVES ||
        (!indices && capacity) || !needed)
        return PC_INVALID;
    *needed = 0;
    for (uint32_t i = 0; i < count; ++i) {
        char path[PLUGIN_PATH_MAX];
        if (!pc_path(path, store, hashes[i]))
            return PC_INVALID;
        enum plugin_chunk_status status = pc_read(path, hashes[i], 0, NULL, 0);
        if (status == PC_IO)
            return status;
        if (status == PC_OK)
            continue;
        if (*needed < capacity)
            indices[*needed] = i;
        ++*needed;
    }
    return *needed > capacity ? PC_CAPACITY : PC_OK;
}

static enum plugin_chunk_status pc_store(const char *store, const uint8_t *data,
                                         size_t len, uint8_t hash[32])
{
    char path[PLUGIN_PATH_MAX];
    sha3_256(data, len, hash);
    if (!pc_path(path, store, hash))
        return PC_INVALID;
    enum plugin_chunk_status status = pc_read(path, hash, len, NULL, 0);
    if (status == PC_OK || status == PC_IO)
        return status;
    return plugin_write_atomic(path, (const char *)data, len) ? PC_OK : PC_IO;
}

static size_t pc_length(const struct plugin_chunk_capsule *c, uint32_t index)
{
    uint64_t left = c->total_bytes - (uint64_t)index * c->chunk_size;
    return left < c->chunk_size ? (size_t)left : c->chunk_size;
}

static bool pc_prepare_store(const char *store)
{
    char dir[PLUGIN_PATH_MAX];
    return plugin_join(dir, sizeof dir, store, "chunks", NULL, NULL) &&
           plugin_mkdirs(store) && plugin_check_dir(store) == PLUGIN_OK &&
           plugin_mkdirs(dir) && plugin_check_dir(dir) == PLUGIN_OK;
}

static enum plugin_chunk_status pc_prepare(struct plugin_chunk_capsule *c,
                                            uint64_t len, size_t capacity)
{
    if (!c || !len || !pc_metadata(c))
        return PC_INVALID;
    uint32_t size = c->chunk_size ? c->chunk_size : PLUGIN_CHUNK_DEFAULT;
    if (size < PLUGIN_CHUNK_MIN || size > PLUGIN_CHUNK_DEFAULT)
        return PC_INVALID;
    uint64_t count = 1 + (len - 1) / size;
    if (count > BMERK_MAX_LEAVES || count > capacity)
        return PC_CAPACITY;
    c->total_bytes = len;
    c->chunk_size = size;
    c->chunk_count = (uint32_t)count;
    return PC_OK;
}

static enum plugin_chunk_status pc_stream(const char *store, const uint8_t *bytes, FILE *file,
    const struct plugin_chunk_capsule *c, uint8_t (*hashes)[32])
{
    uint8_t *buf = file ? zcl_malloc(c->chunk_size, "chunk input") : NULL;
    if (file && !buf)
        return PC_IO;
    enum plugin_chunk_status status = PC_OK;
    for (uint32_t i = 0; i < c->chunk_count; ++i) {
        size_t n = pc_length(c, i);
        if (file && fread(buf, 1, n, file) != n) {
            status = PC_IO;
            break;
        }
        status = pc_store(store, file ? buf : bytes + (size_t)i * c->chunk_size, n, hashes[i]);
        if (status != PC_OK)
            break;
    }
    free(buf);
    if (file && (fgetc(file) != EOF || ferror(file)))
        return PC_IO;
    return status;
}

static enum plugin_chunk_status pc_pack(const char *store, const uint8_t *bytes, FILE *file,
    uint64_t len, struct plugin_chunk_capsule *c, uint8_t (*hashes)[32], size_t capacity)
{
    if (!store || !*store || !hashes)
        return PC_INVALID;
    enum plugin_chunk_status status = pc_prepare(c, len, capacity);
    if (status != PC_OK)
        return status;
    if (!pc_prepare_store(store))
        return PC_IO;
    status = pc_stream(store, bytes, file, c, hashes);
    return status == PC_OK ? pc_root(hashes, c->chunk_count, c->binary_chunk_root) : status;
}

enum plugin_chunk_status plugin_chunk_pack_bytes(const char *store, const void *data,
    size_t len, struct plugin_chunk_capsule *c, uint8_t (*hashes)[32], size_t capacity)
{
    return data ? pc_pack(store, data, NULL, len, c, hashes, capacity) : PC_INVALID;
}

enum plugin_chunk_status plugin_chunk_pack_file(const char *store, const char *path,
    struct plugin_chunk_capsule *c, uint8_t (*hashes)[32], size_t capacity)
{
    if (!path)
        return PC_INVALID;
    int fd = plugin_open_read(path, PLUGIN_OPEN_NOFOLLOW);
    if (fd < 0)
        return PC_IO;
    struct stat st;
    FILE *file = fdopen(fd, "rb");
    if (!file) {
        close(fd);
        return PC_IO;
    }
    enum plugin_chunk_status status = PC_IO;
    if (!fstat(fd, &st) && st.st_size >= 0)
        status = pc_pack(store, NULL, file, (uint64_t)st.st_size, c, hashes, capacity);
    return fclose(file) == 0 ? status : PC_IO;
}

static enum plugin_chunk_status pc_admit(const struct plugin_chunk_capsule *c,
                                         const struct plugin_chunk_admission *a)
{
    uint8_t leaf[32];
    if (!a || !a->policy || !a->proof || !a->trusted_mmb_root ||
        !plugin_chunk_capsule_hash(c, leaf))
        return PC_INVALID;
    struct fproof_policy policy = *a->policy;
    if (memcmp(policy.candidate_root, leaf, 32) ||
        memcmp(policy.exact_blob_merkle, c->binary_chunk_root, 32))
        return PC_ROOT;
    policy.distinct_audit_family = true;
    switch (fproof_admit(&policy, a->candidate, a->evidence, a->evidence_count)) {
    case FPROOF_OK: break;
    case FPROOF_SIGNATURE: return PC_SIGNATURE;
    case FPROOF_SELF_AUDIT: return PC_SELF_AUDIT;
    case FPROOF_FAMILY: return PC_FAMILY;
    default: return PC_POLICY;
    }
    if (memcmp(leaf, a->proof->leaf, 32) ||
        !zcl_mmb_proof_verify(a->proof, a->trusted_mmb_root))
        return PC_MMB;
    return PC_OK;
}

static enum plugin_chunk_status pc_assemble(const char *store,
    const struct plugin_chunk_capsule *c, const uint8_t (*hashes)[32], const char *output)
{
    char tmp[PLUGIN_PATH_MAX];
    int n = snprintf(tmp, sizeof tmp, "%s.part", output);
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (n <= 0 || (size_t)n >= sizeof tmp || !platform_private_file_create(tmp, &file))
        return PC_IO;
    enum plugin_chunk_status status = PC_OK;
    for (uint32_t i = 0; i < c->chunk_count; ++i) {
        char path[PLUGIN_PATH_MAX];
        if (!pc_path(path, store, hashes[i])) {
            status = PC_INVALID;
            break;
        }
        status = pc_read(path, hashes[i], pc_length(c, i), &file, (uint64_t)i * c->chunk_size);
        if (status != PC_OK)
            break;
    }
    if (status == PC_OK && (!platform_private_file_mark_executable(&file) ||
                            !platform_private_file_replace(&file, tmp, output)))
        status = PC_IO;
    if (status != PC_OK)
        (void)platform_private_file_retire(&file, tmp);
    platform_private_file_close(&file);
    return status;
}

enum plugin_chunk_status plugin_chunk_verify_manifest(const struct plugin_chunk_capsule *c,
    const uint8_t (*hashes)[32], size_t count, const struct plugin_chunk_admission *a)
{
    if (!hashes || !c || count != c->chunk_count)
        return PC_INVALID;
    enum plugin_chunk_status status = pc_admit(c, a);
    if (status != PC_OK)
        return status;
    uint8_t root[32];
    status = pc_root(hashes, c->chunk_count, root);
    if (status != PC_OK)
        return status;
    return memcmp(root, c->binary_chunk_root, 32) ? PC_ROOT : PC_OK;
}

enum plugin_chunk_status plugin_chunk_admit_and_reassemble(const char *store,
    const struct plugin_chunk_capsule *c, const uint8_t (*hashes)[32],
    size_t count, const struct plugin_chunk_admission *a, const char *output)
{
    if (!store || !*store || !output || !*output)
        return PC_INVALID;
    enum plugin_chunk_status status = plugin_chunk_verify_manifest(c, hashes, count, a);
    return status == PC_OK ? pc_assemble(store, c, hashes, output) : status;
}
