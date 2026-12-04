/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: compressed transport for verified ZVCS manifests and blobs. */

#include "vcs/source_bundle.h"

#include "base/cleanse.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "util/safe_alloc.h"
#include "vcs/package_manifest.h"
#include "vcs/vcs.h"
#include "vcs/vcs_object.h"
#include "vcs_priv.h"
#include "vcs_materialize_internal.h"

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <zlib.h>

static const uint8_t source_bundle_magic[8] = {
    'Z', 'V', 'S', 'B', 'Z', '\r', '\n', 0
};

struct source_bundle_decoded {
    uint8_t *payload;
    size_t payload_len;
    uint8_t *manifest_wire;
    size_t manifest_len;
    struct vcs_manifest manifest;
};

const char *vcs_source_bundle_result_string(
    enum vcs_source_bundle_result result)
{
    switch (result) {
    case VCS_SOURCE_BUNDLE_OK: return "ok";
    case VCS_SOURCE_BUNDLE_ERR_NULL: return "null-argument";
    case VCS_SOURCE_BUNDLE_ERR_SOURCE: return "source-cas-invalid";
    case VCS_SOURCE_BUNDLE_ERR_LIMIT: return "bundle-limit";
    case VCS_SOURCE_BUNDLE_ERR_ALLOC: return "allocation";
    case VCS_SOURCE_BUNDLE_ERR_CODEC: return "compression-codec";
    case VCS_SOURCE_BUNDLE_ERR_WIRE: return "wire-invalid";
    case VCS_SOURCE_BUNDLE_ERR_ROOT: return "tree-root-mismatch";
    case VCS_SOURCE_BUNDLE_ERR_BLOB: return "blob-invalid";
    case VCS_SOURCE_BUNDLE_ERR_STORE: return "object-store";
    case VCS_SOURCE_BUNDLE_ERR_OUTPUT: return "disposable-output";
    }
    return "unknown";
}

static void source_bundle_metrics_init(struct vcs_source_bundle_metrics *m)
{
    if (m) memset(m, 0, sizeof(*m));
}

static void source_bundle_decoded_free(struct source_bundle_decoded *d)
{
    if (!d) return;
    vcs_manifest_free(&d->manifest);
    free(d->payload);
    memset(d, 0, sizeof(*d));
}

static bool source_bundle_total(const struct vcs_manifest *manifest,
                                size_t manifest_len, uint64_t *total_out)
{
    uint64_t total = manifest_len;
    if (manifest_len > VCS_SOURCE_BUNDLE_MAX_MANIFEST_BYTES)
        return false;
    for (size_t i = 0; i < manifest->count; i++) {
        if (manifest->entries[i].size >
            VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES - total)
            return false;
        total += manifest->entries[i].size;
    }
    *total_out = total;
    return total <= VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES && total <= SIZE_MAX;
}

static enum vcs_source_bundle_result source_bundle_collect_blobs(
    const char *workspace, const struct vcs_manifest *manifest,
    uint8_t *payload, size_t manifest_len)
{
    size_t off = manifest_len;
    enum vcs_source_bundle_result result = VCS_SOURCE_BUNDLE_OK;
    for (size_t i = 0; i < manifest->count; i++) {
        uint8_t *blob = NULL;
        size_t blob_len = 0;
        const struct vcs_entry *entry = &manifest->entries[i];
        if (entry->size > SIZE_MAX ||
            vcs_object_get(workspace, entry->blob, VCS_TAG_BLOB,
                           &blob, &blob_len) != 0 ||
            blob_len != (size_t)entry->size) {
            free(blob);
            result = VCS_SOURCE_BUNDLE_ERR_BLOB;
            break;
        }
        memcpy(payload + off, blob, blob_len);
        off += blob_len;
        free(blob);
    }
    return result;
}

static enum vcs_source_bundle_result source_bundle_finish_create(
    const uint8_t tree_root[32], struct vcs_manifest *manifest,
    uint8_t *manifest_wire, size_t manifest_len,
    uint8_t *payload, size_t payload_len,
    uint8_t **wire_out, size_t *wire_len_out,
    struct vcs_source_bundle_metrics *metrics,
    enum vcs_source_bundle_result result)
{
    uLong bound = 0;
    uint8_t *compressed = NULL;
    uLongf compressed_len = 0;
    if (result == VCS_SOURCE_BUNDLE_OK) {
        if (payload_len > ULONG_MAX)
            result = VCS_SOURCE_BUNDLE_ERR_LIMIT;
        else
            bound = compressBound((uLong)payload_len);
    }
    if (result == VCS_SOURCE_BUNDLE_OK) {
        compressed = zcl_malloc((size_t)bound,
                                "vcs.source_bundle.compressed");
        if (!compressed)
            result = VCS_SOURCE_BUNDLE_ERR_ALLOC;
    }
    compressed_len = bound;
    if (result == VCS_SOURCE_BUNDLE_OK &&
        compress2(compressed, &compressed_len, payload, (uLong)payload_len,
                  Z_BEST_COMPRESSION) != Z_OK)
        result = VCS_SOURCE_BUNDLE_ERR_CODEC;
    uint64_t wire_len64 = VCS_SOURCE_BUNDLE_HEADER_BYTES +
                          (uint64_t)compressed_len;
    if (result == VCS_SOURCE_BUNDLE_OK &&
        (wire_len64 > VCS_SOURCE_BUNDLE_MAX_WIRE_BYTES ||
         wire_len64 > SIZE_MAX))
        result = VCS_SOURCE_BUNDLE_ERR_LIMIT;
    uint8_t *wire = NULL;
    if (result == VCS_SOURCE_BUNDLE_OK) {
        wire = zcl_malloc((size_t)wire_len64, "vcs.source_bundle.wire");
        if (!wire) result = VCS_SOURCE_BUNDLE_ERR_ALLOC;
    }
    if (result == VCS_SOURCE_BUNDLE_OK) {
        memcpy(wire, source_bundle_magic, sizeof(source_bundle_magic));
        vcs_wr_u16le(wire + 8, VCS_SOURCE_BUNDLE_VERSION);
        vcs_wr_u16le(wire + 10, VCS_SOURCE_BUNDLE_CODEC_ZLIB);
        memcpy(wire + 12, tree_root, 32);
        vcs_wr_u64le(wire + 44, manifest_len);
        vcs_wr_u64le(wire + 52, payload_len);
        vcs_wr_u64le(wire + 60, compressed_len);
        memcpy(wire + VCS_SOURCE_BUNDLE_HEADER_BYTES, compressed,
               compressed_len);
        *wire_out = wire;
        *wire_len_out = (size_t)wire_len64;
        if (metrics) {
            metrics->source_bytes = payload_len - manifest_len;
            metrics->compressed_bytes = compressed_len;
            metrics->file_count = (uint32_t)manifest->count;
        }
    }
    free(compressed); free(payload); free(manifest_wire);
    vcs_manifest_free(manifest);
    return result;
}

enum vcs_source_bundle_result vcs_source_bundle_create(
    const char *workspace, const uint8_t tree_root[32], uint8_t **wire_out,
    size_t *wire_len_out, struct vcs_source_bundle_metrics *metrics)
{
    if (wire_out) *wire_out = NULL;
    if (wire_len_out) *wire_len_out = 0;
    source_bundle_metrics_init(metrics);
    if (!workspace || !tree_root || !wire_out || !wire_len_out)
        return VCS_SOURCE_BUNDLE_ERR_NULL;
    struct vcs_manifest manifest;
    if (!vcs_tree_load(workspace, tree_root, &manifest))
        return VCS_SOURCE_BUNDLE_ERR_SOURCE;
    uint8_t *manifest_wire = NULL;
    size_t manifest_len = 0;
    uint64_t payload_len64 = 0;
    if (!vcs_manifest_serialize(&manifest, &manifest_wire, &manifest_len) ||
        !source_bundle_total(&manifest, manifest_len, &payload_len64)) {
        free(manifest_wire);
        vcs_manifest_free(&manifest);
        return VCS_SOURCE_BUNDLE_ERR_LIMIT;
    }
    size_t payload_len = (size_t)payload_len64;
    uint8_t *payload = zcl_malloc(payload_len, "vcs.source_bundle.payload");
    if (!payload) {
        free(manifest_wire); vcs_manifest_free(&manifest);
        return VCS_SOURCE_BUNDLE_ERR_ALLOC;
    }
    memcpy(payload, manifest_wire, manifest_len);
    enum vcs_source_bundle_result result = source_bundle_collect_blobs(
        workspace, &manifest, payload, manifest_len);
    return source_bundle_finish_create(tree_root, &manifest,
        manifest_wire, manifest_len, payload, payload_len,
        wire_out, wire_len_out, metrics, result);
}

static enum vcs_source_bundle_result source_bundle_check_header(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_tree_root[32])
{
    if (!wire || !expected_tree_root ||
        wire_len < VCS_SOURCE_BUNDLE_HEADER_BYTES ||
        wire_len > VCS_SOURCE_BUNDLE_MAX_WIRE_BYTES ||
        memcmp(wire, source_bundle_magic, sizeof(source_bundle_magic)) != 0 ||
        vcs_rd_u16le(wire + 8) != VCS_SOURCE_BUNDLE_VERSION ||
        vcs_rd_u16le(wire + 10) != VCS_SOURCE_BUNDLE_CODEC_ZLIB)
        return VCS_SOURCE_BUNDLE_ERR_WIRE;
    if (memcmp(wire + 12, expected_tree_root, 32) != 0)
        return VCS_SOURCE_BUNDLE_ERR_ROOT;
    return VCS_SOURCE_BUNDLE_OK;
}

static enum vcs_source_bundle_result source_bundle_inflate(
    const uint8_t *wire, size_t wire_len, struct source_bundle_decoded *out,
    uint64_t *manifest_len_out, uint64_t *payload_len_out,
    uint64_t *compressed_len_out)
{
    uint64_t manifest_len64 = vcs_rd_u64le(wire + 44);
    uint64_t payload_len64 = vcs_rd_u64le(wire + 52);
    uint64_t compressed_len64 = vcs_rd_u64le(wire + 60);
    if (manifest_len64 == 0 ||
        manifest_len64 > VCS_SOURCE_BUNDLE_MAX_MANIFEST_BYTES ||
        payload_len64 < manifest_len64 ||
        payload_len64 > VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES ||
        compressed_len64 == 0 || compressed_len64 > SIZE_MAX ||
        payload_len64 > SIZE_MAX ||
        compressed_len64 != wire_len - VCS_SOURCE_BUNDLE_HEADER_BYTES)
        return VCS_SOURCE_BUNDLE_ERR_LIMIT;
    out->payload_len = (size_t)payload_len64;
    out->manifest_len = (size_t)manifest_len64;
    out->payload = zcl_malloc(out->payload_len,
                              "vcs.source_bundle.inflate");
    if (!out->payload)
        return VCS_SOURCE_BUNDLE_ERR_ALLOC;
    uLongf inflated = (uLongf)out->payload_len;
    int zrc = uncompress(out->payload, &inflated,
        wire + VCS_SOURCE_BUNDLE_HEADER_BYTES, (uLong)compressed_len64);
    if (zrc != Z_OK || inflated != out->payload_len) {
        source_bundle_decoded_free(out);
        return VCS_SOURCE_BUNDLE_ERR_CODEC;
    }
    *manifest_len_out = manifest_len64;
    *payload_len_out = payload_len64;
    *compressed_len_out = compressed_len64;
    return VCS_SOURCE_BUNDLE_OK;
}

static enum vcs_source_bundle_result source_bundle_check_blobs(
    struct source_bundle_decoded *out)
{
    size_t off = out->manifest_len;
    for (size_t i = 0; i < out->manifest.count; i++) {
        const struct vcs_entry *entry = &out->manifest.entries[i];
        uint8_t blob_root[32];
        if (!S_ISREG(entry->mode) ||
            !vcs_package_path_valid(entry->path) ||
            entry->size > SIZE_MAX ||
            (size_t)entry->size > out->payload_len - off) {
            source_bundle_decoded_free(out);
            return VCS_SOURCE_BUNDLE_ERR_WIRE;
        }
        vcs_sha3_tag(VCS_TAG_BLOB, out->payload + off,
                     (size_t)entry->size, blob_root);
        if (memcmp(blob_root, entry->blob, 32) != 0) {
            source_bundle_decoded_free(out);
            return VCS_SOURCE_BUNDLE_ERR_BLOB;
        }
        off += (size_t)entry->size;
    }
    if (off != out->payload_len) {
        source_bundle_decoded_free(out);
        return VCS_SOURCE_BUNDLE_ERR_WIRE;
    }
    return VCS_SOURCE_BUNDLE_OK;
}

static enum vcs_source_bundle_result source_bundle_decode(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_tree_root[32], struct source_bundle_decoded *out,
    struct vcs_source_bundle_metrics *metrics)
{
    memset(out, 0, sizeof(*out));
    vcs_manifest_init(&out->manifest);
    enum vcs_source_bundle_result result = source_bundle_check_header(
        wire, wire_len, expected_tree_root);
    if (result != VCS_SOURCE_BUNDLE_OK) return result;
    uint64_t manifest_len64, payload_len64, compressed_len64;
    result = source_bundle_inflate(wire, wire_len, out,
        &manifest_len64, &payload_len64, &compressed_len64);
    if (result != VCS_SOURCE_BUNDLE_OK) return result;
    out->manifest_wire = out->payload;
    if (!vcs_manifest_parse(out->manifest_wire, out->manifest_len,
                            &out->manifest)) {
        source_bundle_decoded_free(out);
        return VCS_SOURCE_BUNDLE_ERR_WIRE;
    }
    uint8_t checked_root[32];
    uint64_t expected_payload = 0;
    if (!vcs_manifest_tree_hash(&out->manifest, checked_root) ||
        memcmp(checked_root, expected_tree_root, 32) != 0 ||
        !source_bundle_total(&out->manifest, out->manifest_len,
                             &expected_payload) ||
        expected_payload != payload_len64) {
        source_bundle_decoded_free(out);
        return VCS_SOURCE_BUNDLE_ERR_ROOT;
    }
    result = source_bundle_check_blobs(out);
    if (result != VCS_SOURCE_BUNDLE_OK) return result;
    if (metrics) {
        metrics->source_bytes = payload_len64 - manifest_len64;
        metrics->compressed_bytes = compressed_len64;
        metrics->file_count = (uint32_t)out->manifest.count;
    }
    return VCS_SOURCE_BUNDLE_OK;
}

enum vcs_source_bundle_result vcs_source_bundle_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_tree_root[32],
    struct vcs_source_bundle_metrics *metrics)
{
    source_bundle_metrics_init(metrics);
    if (!wire || !expected_tree_root)
        return VCS_SOURCE_BUNDLE_ERR_NULL;
    struct source_bundle_decoded decoded;
    enum vcs_source_bundle_result result = source_bundle_decode(
        wire, wire_len, expected_tree_root, &decoded, metrics);
    if (result == VCS_SOURCE_BUNDLE_OK)
        source_bundle_decoded_free(&decoded);
    return result;
}

enum vcs_source_bundle_result vcs_source_bundle_visit_verified(
    const uint8_t *wire, size_t wire_len, const uint8_t expected_tree_root[32],
    bool (*visitor)(void *, const struct vcs_entry *, const uint8_t *, size_t),
    void *context, struct vcs_source_bundle_metrics *metrics)
{
    source_bundle_metrics_init(metrics);
    if (!wire || !expected_tree_root || !visitor) return VCS_SOURCE_BUNDLE_ERR_NULL;
    struct source_bundle_decoded decoded;
    enum vcs_source_bundle_result result = source_bundle_decode(
        wire, wire_len, expected_tree_root, &decoded, metrics);
    size_t offset = decoded.manifest_len;
    for (size_t i = 0; result == VCS_SOURCE_BUNDLE_OK && i < decoded.manifest.count; ++i) {
        const struct vcs_entry *entry = &decoded.manifest.entries[i];
        if (!visitor(context, entry, decoded.payload + offset, (size_t)entry->size))
            result = VCS_SOURCE_BUNDLE_ERR_OUTPUT;
        offset += (size_t)entry->size;
    }
    source_bundle_decoded_free(&decoded);
    return result;
}

enum vcs_source_bundle_result vcs_source_bundle_consume_verified(
    const uint8_t *wire, size_t wire_len, const uint8_t expected_tree_root[32],
    bool (*consumer)(void *, const struct vcs_manifest *, const uint8_t *, size_t),
    void *context, struct vcs_source_bundle_metrics *metrics)
{
    source_bundle_metrics_init(metrics);
    if (!wire || !expected_tree_root || !consumer) return VCS_SOURCE_BUNDLE_ERR_NULL;
    struct source_bundle_decoded decoded;
    enum vcs_source_bundle_result result = source_bundle_decode(wire, wire_len, expected_tree_root, &decoded, metrics);
    if (result == VCS_SOURCE_BUNDLE_OK && !consumer(context, &decoded.manifest,
        decoded.payload + decoded.manifest_len, decoded.payload_len - decoded.manifest_len))
        result = VCS_SOURCE_BUNDLE_ERR_OUTPUT;
    source_bundle_decoded_free(&decoded);
    return result;
}

enum vcs_source_bundle_result vcs_source_bundle_materialize_disposable(
    const uint8_t *wire, size_t wire_len, const uint8_t expected_tree_root[32],
    const char *destination, struct vcs_source_bundle_metrics *metrics)
{
    source_bundle_metrics_init(metrics);
    if (!wire || !expected_tree_root || !destination) return VCS_SOURCE_BUNDLE_ERR_NULL;
    struct source_bundle_decoded decoded;
    enum vcs_source_bundle_result result = source_bundle_decode(
        wire, wire_len, expected_tree_root, &decoded, metrics);
    if (result != VCS_SOURCE_BUNDLE_OK) return result;
    int rc = vcs_materialize_verified_bytes_disposable(&decoded.manifest,
        decoded.payload + decoded.manifest_len,
        decoded.payload_len - decoded.manifest_len, destination);
    source_bundle_decoded_free(&decoded);
    return rc == VCS_OK ? VCS_SOURCE_BUNDLE_OK : VCS_SOURCE_BUNDLE_ERR_OUTPUT;
}

static enum vcs_source_bundle_result source_bundle_import_blobs(
    const char *workspace, const struct source_bundle_decoded *decoded,
    struct vcs_source_bundle_metrics *metrics,
    enum vcs_source_bundle_result result)
{
    size_t off = decoded->manifest_len;
    for (size_t i = 0; i < decoded->manifest.count; i++) {
        const struct vcs_entry *entry = &decoded->manifest.entries[i];
        bool existed = vcs_object_has(workspace, entry->blob);
        bool repaired = false;
        uint8_t stored[32];
        if (!vcs_object_put_repair(workspace, decoded->payload + off,
                                   (size_t)entry->size, VCS_TAG_BLOB,
                                   stored, &repaired) ||
            memcmp(stored, entry->blob, 32) != 0) {
            result = VCS_SOURCE_BUNDLE_ERR_STORE;
            break;
        }
        if (metrics) {
            if (existed && !repaired) {
                metrics->reused_blobs++;
                metrics->reused_bytes += entry->size;
            } else {
                metrics->new_blobs++;
                metrics->new_bytes += entry->size;
            }
            metrics->repaired = metrics->repaired || repaired;
        }
        off += (size_t)entry->size;
    }
    return result;
}

enum vcs_source_bundle_result vcs_source_bundle_import(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_tree_root[32], const char *workspace,
    struct vcs_source_bundle_metrics *metrics)
{
    source_bundle_metrics_init(metrics);
    if (!wire || !expected_tree_root || !workspace)
        return VCS_SOURCE_BUNDLE_ERR_NULL;
    struct source_bundle_decoded decoded;
    enum vcs_source_bundle_result result = source_bundle_decode(
        wire, wire_len, expected_tree_root, &decoded, metrics);
    if (result != VCS_SOURCE_BUNDLE_OK)
        return result;
    if (!vcs_object_store_init(workspace)) {
        source_bundle_decoded_free(&decoded);
        return VCS_SOURCE_BUNDLE_ERR_STORE;
    }
    result = source_bundle_import_blobs(workspace, &decoded, metrics, result);
    if (result == VCS_SOURCE_BUNDLE_OK) {
        bool manifest_existed = vcs_object_has(workspace,
                                               expected_tree_root);
        bool repaired = false;
        if (!vcs_object_put_addressed_repair(
                workspace, expected_tree_root, decoded.manifest_wire,
                decoded.manifest_len, &repaired))
            result = VCS_SOURCE_BUNDLE_ERR_STORE;
        else if (metrics) {
            metrics->manifest_reused = manifest_existed && !repaired;
            metrics->repaired = metrics->repaired || repaired;
        }
    }
    source_bundle_decoded_free(&decoded);
    return result;
}

_Static_assert(VCS_SOURCE_BUNDLE_PQ_PK ==
                   (size_t)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
               "source bundle pq public key");
_Static_assert(VCS_SOURCE_BUNDLE_PQ_SK ==
                   (size_t)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
               "source bundle pq secret key");
_Static_assert(VCS_SOURCE_BUNDLE_PQ_SIG ==
                   (size_t)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
               "source bundle pq signature");
_Static_assert(VCS_SOURCE_BUNDLE_PQ_BODY == 232u, "source bundle pq body");
_Static_assert(sizeof(VCS_SOURCE_BUNDLE_PQ_DOMAIN) > 2u, "pq domain");
_Static_assert(sizeof(VCS_SOURCE_BUNDLE_PQ_DOMAIN) <= 65u, "pq domain");
_Static_assert(sizeof(struct vcs_source_bundle_pq) == VCS_SOURCE_BUNDLE_PQ_BODY,
               "source bundle pq claim layout");

enum {
    SB_PQ_OFF_TREE = 0,
    SB_PQ_OFF_SHA = 32,
    SB_PQ_OFF_COMMIT = 64,
    SB_PQ_OFF_PK = 96,
    SB_PQ_OFF_TIME = 144,
    SB_PQ_OFF_BYTES = 152,
    SB_PQ_OFF_FILES = 160,
    SB_PQ_OFF_FLAGS = 164,
    SB_PQ_OFF_SLUG = 168
};

_Static_assert(SB_PQ_OFF_SLUG + VCS_SOURCE_BUNDLE_PQ_SLUG ==
                   VCS_SOURCE_BUNDLE_PQ_BODY,
               "source bundle pq slug span");

static bool sb_pq_wraps(const void *p, size_t n)
{
    uintptr_t addr;
    if (n == 0) return false;
    if (p == NULL) return true;
    addr = (uintptr_t)p;
    return n > UINTPTR_MAX - addr;
}

static bool sb_pq_overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x, y;
    if (na == 0 || nb == 0 || a == NULL || b == NULL) return false;
    x = (uintptr_t)a;
    y = (uintptr_t)b;
    if (x <= y) return (y - x) < na;
    return (x - y) < nb;
}

static bool sb_pq_wrapped4(const void *a, size_t na, const void *b, size_t nb,
                           const void *c, size_t nc, const void *d, size_t nd)
{
    if (sb_pq_wraps(a, na) || sb_pq_wraps(b, nb)) return true;
    return sb_pq_wraps(c, nc) || sb_pq_wraps(d, nd);
}

static bool sb_pq_hit4(const void *a, size_t na, const void *b, size_t nb,
                       const void *c, size_t nc, const void *d, size_t nd)
{
    if (sb_pq_overlap(a, na, b, nb) || sb_pq_overlap(a, na, c, nc)) return true;
    if (sb_pq_overlap(a, na, d, nd) || sb_pq_overlap(b, nb, c, nc)) return true;
    return sb_pq_overlap(b, nb, d, nd) || sb_pq_overlap(c, nc, d, nd);
}

static bool sb_pq_slug_byte(unsigned char c)
{
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    return c == '.' || c == '_' || c == '/' || c == '-';
}

static bool sb_pq_slug_ok(const char *slug)
{
    size_t i = 0;
    if (slug[0] == '\0') return false;
    while (i < VCS_SOURCE_BUNDLE_PQ_SLUG && slug[i] != '\0') {
        if (!sb_pq_slug_byte((unsigned char)slug[i])) return false;
        i++;
    }
    if (i >= VCS_SOURCE_BUNDLE_PQ_SLUG) return false;
    for (size_t n = i + 1; n < VCS_SOURCE_BUNDLE_PQ_SLUG; n++)
        if (slug[n] != '\0') return false;
    return true;
}

static bool sb_pq_claims_ok(const struct vcs_source_bundle_pq *bundle)
{
    if (bundle->bundle_bytes == 0 || bundle->file_count == 0) return false;
    return sb_pq_slug_ok(bundle->repo_slug);
}

static void sb_pq_bind(const struct vcs_source_bundle_pq *bundle, uint8_t *wire)
{
    memcpy(wire + SB_PQ_OFF_TREE, bundle->tree_root, VCS_SOURCE_BUNDLE_PQ_DIGEST);
    memcpy(wire + SB_PQ_OFF_SHA, bundle->bundle_sha3, VCS_SOURCE_BUNDLE_PQ_DIGEST);
    memcpy(wire + SB_PQ_OFF_COMMIT, bundle->commit_root,
           VCS_SOURCE_BUNDLE_PQ_DIGEST);
    memcpy(wire + SB_PQ_OFF_PK, bundle->author_pk, VCS_SOURCE_BUNDLE_PQ_PK);
    vcs_wr_u64le(wire + SB_PQ_OFF_TIME, bundle->bundled_at_unix);
    vcs_wr_u64le(wire + SB_PQ_OFF_BYTES, bundle->bundle_bytes);
    vcs_wr_u32le(wire + SB_PQ_OFF_FILES, bundle->file_count);
    vcs_wr_u32le(wire + SB_PQ_OFF_FLAGS, bundle->bundle_flags);
    memcpy(wire + SB_PQ_OFF_SLUG, bundle->repo_slug, VCS_SOURCE_BUNDLE_PQ_SLUG);
}

static bool sb_pq_sign_spans_ok(const struct vcs_source_bundle_pq *bundle,
                                const uint8_t *sk, size_t sk_len, uint8_t *out,
                                size_t out_cap, size_t *out_len)
{
    if (bundle == NULL || sk == NULL || out == NULL || out_len == NULL)
        return false;
    if (sb_pq_wrapped4(bundle, sizeof *bundle, sk, sk_len, out, out_cap,
                       out_len, sizeof *out_len))
        return false;
    return !sb_pq_hit4(bundle, sizeof *bundle, sk, sk_len, out, out_cap,
                       out_len, sizeof *out_len);
}

static bool sb_pq_sk_bound(const uint8_t *sk, size_t sk_len,
                           const uint8_t pk[VCS_SOURCE_BUNDLE_PQ_PK])
{
    if (sk_len != VCS_SOURCE_BUNDLE_PQ_SK) return false;
    return memcmp(sk + (VCS_SOURCE_BUNDLE_PQ_SK - VCS_SOURCE_BUNDLE_PQ_PK), pk,
                  VCS_SOURCE_BUNDLE_PQ_PK) == 0;
}

static void sb_pq_clear_out(uint8_t *out, size_t cap)
{
    size_t n = cap < VCS_SOURCE_BUNDLE_PQ_SIG ? cap : VCS_SOURCE_BUNDLE_PQ_SIG;
    if (n > 0) memset(out, 0, n);
}

static void sb_pq_forget(uint8_t *wire, uint8_t *sig)
{
    memory_cleanse(wire, VCS_SOURCE_BUNDLE_PQ_BODY);
    memory_cleanse(sig, VCS_SOURCE_BUNDLE_PQ_SIG);
}

static bool sb_pq_seal(const uint8_t *wire, const uint8_t *sk,
                       const uint8_t pk[VCS_SOURCE_BUNDLE_PQ_PK], uint8_t *sig)
{
    size_t n = 0;
    bool signed_ok = zcl_slhdsa_envelope_sign(
        ZCL_SLHDSA_ENV_SHAKE_192S, VCS_SOURCE_BUNDLE_PQ_DOMAIN, wire,
        VCS_SOURCE_BUNDLE_PQ_BODY, sk, VCS_SOURCE_BUNDLE_PQ_SK, sig,
        VCS_SOURCE_BUNDLE_PQ_SIG, &n);
    bool verified = false;
    if (signed_ok && n == VCS_SOURCE_BUNDLE_PQ_SIG)
        verified = zcl_slhdsa_envelope_verify(
            ZCL_SLHDSA_ENV_SHAKE_192S, VCS_SOURCE_BUNDLE_PQ_DOMAIN, wire,
            VCS_SOURCE_BUNDLE_PQ_BODY, pk, VCS_SOURCE_BUNDLE_PQ_PK, sig, n);
    return verified;
}

bool vcs_source_bundle_pq_sign(const struct vcs_source_bundle_pq *bundle,
                               const uint8_t *sk, size_t sk_len, uint8_t *out,
                               size_t out_cap, size_t *out_len)
{
    uint8_t wire[VCS_SOURCE_BUNDLE_PQ_BODY] = {0};
    uint8_t sig[VCS_SOURCE_BUNDLE_PQ_SIG] = {0};
    bool ok;
    if (!sb_pq_sign_spans_ok(bundle, sk, sk_len, out, out_cap, out_len)) return false;
    *out_len = 0;
    sb_pq_clear_out(out, out_cap);
    if (!sb_pq_claims_ok(bundle)) return false;
    if (!sb_pq_sk_bound(sk, sk_len, bundle->author_pk)) return false;
    if (out_cap < VCS_SOURCE_BUNDLE_PQ_SIG) return false;
    sb_pq_bind(bundle, wire);
    ok = sb_pq_seal(wire, sk, bundle->author_pk, sig);
    if (ok) {
        memcpy(out, sig, VCS_SOURCE_BUNDLE_PQ_SIG);
        *out_len = VCS_SOURCE_BUNDLE_PQ_SIG;
    }
    sb_pq_forget(wire, sig);
    return ok;
}

static bool sb_pq_verify_spans_ok(const struct vcs_source_bundle_pq *bundle,
                                  const uint8_t *sig, size_t sig_len,
                                  const uint8_t *pin, size_t pin_len)
{
    if (bundle == NULL || sig == NULL) return false;
    if (pin == NULL && pin_len != 0) return false;
    if (sb_pq_wrapped4(bundle, sizeof *bundle, sig, sig_len, pin, pin_len,
                       NULL, 0))
        return false;
    return !sb_pq_hit4(bundle, sizeof *bundle, sig, sig_len, pin, pin_len,
                       NULL, 0);
}

static bool sb_pq_pin_ok(const uint8_t *pin, size_t pin_len,
                         const uint8_t pk[VCS_SOURCE_BUNDLE_PQ_PK])
{
    if (pin == NULL) return pin_len == 0;
    if (pin_len != VCS_SOURCE_BUNDLE_PQ_PK) return false;
    return memcmp(pin, pk, VCS_SOURCE_BUNDLE_PQ_PK) == 0;
}

bool vcs_source_bundle_pq_verify(const struct vcs_source_bundle_pq *bundle,
                                 const uint8_t *sig, size_t sig_len,
                                 const uint8_t *author_pin, size_t pin_len)
{
    uint8_t wire[VCS_SOURCE_BUNDLE_PQ_BODY] = {0};
    bool ok;
    if (!sb_pq_verify_spans_ok(bundle, sig, sig_len, author_pin, pin_len)) return false;
    if (!sb_pq_claims_ok(bundle)) return false;
    if (sig_len != VCS_SOURCE_BUNDLE_PQ_SIG) return false;
    if (!sb_pq_pin_ok(author_pin, pin_len, bundle->author_pk)) return false;
    sb_pq_bind(bundle, wire);
    ok = zcl_slhdsa_envelope_verify(
        ZCL_SLHDSA_ENV_SHAKE_192S, VCS_SOURCE_BUNDLE_PQ_DOMAIN, wire,
        VCS_SOURCE_BUNDLE_PQ_BODY, bundle->author_pk, VCS_SOURCE_BUNDLE_PQ_PK,
        sig, sig_len);
    memory_cleanse(wire, sizeof wire);
    return ok;
}

static bool sb_pq_match_spans_ok(const struct vcs_source_bundle_pq *bundle,
                                 const uint8_t *tree, const uint8_t *source,
                                 size_t source_len, const uint8_t *commit)
{
    if (bundle == NULL || tree == NULL || commit == NULL) return false;
    if (source == NULL && source_len != 0) return false;
    if (sb_pq_wrapped4(bundle, sizeof *bundle, tree, VCS_SOURCE_BUNDLE_PQ_DIGEST,
                       commit, VCS_SOURCE_BUNDLE_PQ_DIGEST, source, source_len))
        return false;
    return !sb_pq_hit4(bundle, sizeof *bundle, tree, VCS_SOURCE_BUNDLE_PQ_DIGEST,
                       commit, VCS_SOURCE_BUNDLE_PQ_DIGEST, source, source_len);
}

static bool sb_pq_match_fields(const struct vcs_source_bundle_pq *bundle,
                               const uint8_t *tree, const uint8_t *commit,
                               size_t source_len, uint32_t file_count)
{
    if (!sb_pq_claims_ok(bundle)) return false;
    if (file_count != bundle->file_count) return false;
    if ((uint64_t)source_len != bundle->bundle_bytes) return false;
    if (memcmp(tree, bundle->tree_root, VCS_SOURCE_BUNDLE_PQ_DIGEST) != 0)
        return false;
    return memcmp(commit, bundle->commit_root, VCS_SOURCE_BUNDLE_PQ_DIGEST) == 0;
}

bool vcs_source_bundle_pq_matches_source(
    const struct vcs_source_bundle_pq *bundle,
    const uint8_t tree_root[VCS_SOURCE_BUNDLE_PQ_DIGEST], const uint8_t *source,
    size_t source_len, const uint8_t commit_root[VCS_SOURCE_BUNDLE_PQ_DIGEST],
    uint32_t file_count)
{
    uint8_t digest[VCS_SOURCE_BUNDLE_PQ_DIGEST];
    bool match;
    if (!sb_pq_match_spans_ok(bundle, tree_root, source, source_len, commit_root)) return false;
    if (!sb_pq_match_fields(bundle, tree_root, commit_root, source_len, file_count)) return false;
    zcl_sha3_256(source, source_len, digest);
    match = memcmp(digest, bundle->bundle_sha3, sizeof digest) == 0;
    memory_cleanse(digest, sizeof digest);
    return match;
}
