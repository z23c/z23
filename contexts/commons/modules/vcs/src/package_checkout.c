/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: inert checkout of one verified ordinary ZCODE package tree. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "vcs/package_checkout.h"
#include "vcs_pq_span_internal.h"

#if defined(_WIN32)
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
    }
    return "unknown";
}

enum vcs_package_checkout_result vcs_package_checkout(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *destination, struct vcs_package_checkout_metrics *metrics)
{
    if (metrics) memset(metrics, 0, sizeof(*metrics));
    if (!store || !package_root || !destination)
        return VCS_PACKAGE_CHECKOUT_NULL;
    /* Refuse before package-store reads and destination inspection. Native
     * checkout requires a retained-root, no-reparse immutable generation
     * transaction and remains part of the unqualified package sandbox. */
    return VCS_PACKAGE_CHECKOUT_DESTINATION;
}

#else
#include "vcs/package_manifest.h"
#include "platform/rename_compat.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define PACKAGE_CHECKOUT_PATH_MAX 4096u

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
    }
    return "unknown";
}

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

#endif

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
