/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Action-bound fixed-work output over the existing content.v2 swarm. */

#include "vcs/zcode_work_output.h"

#include "vcs/package_content.h"
#include "vcs/package_manifest.h"
#include "vcs/package_store.h"
#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "slhdsa/slhdsa_envelope.h"

#include <stdlib.h>
#include <string.h>

const char *vcs_zcode_work_output_result_string(
    enum vcs_zcode_work_output_result result)
{
    switch (result) {
    case VCS_ZCODE_WORK_OUTPUT_OK: return "ok";
    case VCS_ZCODE_WORK_OUTPUT_NULL: return "null-argument";
    case VCS_ZCODE_WORK_OUTPUT_EMPTY: return "empty-output";
    case VCS_ZCODE_WORK_OUTPUT_LIMIT: return "output-too-large";
    case VCS_ZCODE_WORK_OUTPUT_STORE: return "store-refused";
    case VCS_ZCODE_WORK_OUTPUT_ABSENT: return "output-absent";
    case VCS_ZCODE_WORK_OUTPUT_SHAPE: return "output-shape-invalid";
    case VCS_ZCODE_WORK_OUTPUT_CORRUPT: return "output-corrupt";
    case VCS_ZCODE_WORK_OUTPUT_ALLOC: return "allocation-failed";
    }
    return "unknown";
}

static bool work_output_put_refused(
    struct vcs_package_store *store, const uint8_t action_root[32],
    const uint8_t *bytes, const uint8_t package_root[32])
{
    return !store || !action_root || !bytes || !package_root;
}

static bool work_output_put_over_limit(size_t len)
{
    return (uint64_t)len + 32u > VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES;
}

static bool work_output_put_manifest(
    struct vcs_package_manifest *manifest, const uint8_t action_root[32],
    const uint8_t *bytes, size_t len, uint8_t package_root[32],
    uint8_t **wire, size_t *wire_len)
{
    return vcs_package_content_add_file(
            manifest, VCS_ZCODE_WORK_OUTPUT_ACTION_PATH,
            VCS_PACKAGE_MODE_FILE, action_root, 32) &&
        vcs_package_content_add_file(
            manifest, VCS_ZCODE_WORK_OUTPUT_BYTES_PATH,
            VCS_PACKAGE_MODE_FILE, bytes, len) &&
        vcs_package_manifest_root(manifest, package_root) &&
        vcs_package_manifest_serialize(manifest, wire, wire_len);
}

static bool work_output_put_admitted(
    enum vcs_package_store_result stored, const uint8_t admitted[32],
    const uint8_t package_root[32])
{
    return stored == VCS_PACKAGE_STORE_OK &&
        memcmp(admitted, package_root, 32) == 0;
}

static bool work_output_put_bytes(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const uint8_t action_root[32], const uint8_t *bytes, size_t len)
{
    return vcs_package_content_put_file(
            store, package_root, VCS_ZCODE_WORK_OUTPUT_ACTION_PATH,
            action_root, 32) == VCS_PACKAGE_STORE_OK &&
        vcs_package_content_put_file(
            store, package_root, VCS_ZCODE_WORK_OUTPUT_BYTES_PATH,
            bytes, len) == VCS_PACKAGE_STORE_OK;
}

enum vcs_zcode_work_output_result vcs_zcode_work_output_put(
    struct vcs_package_store *store, const uint8_t action_root[32],
    const uint8_t *bytes, size_t len, uint8_t package_root[32])
{
    if (work_output_put_refused(store, action_root, bytes, package_root))
        return VCS_ZCODE_WORK_OUTPUT_NULL;
    if (len == 0) return VCS_ZCODE_WORK_OUTPUT_EMPTY;
    if (work_output_put_over_limit(len))
        return VCS_ZCODE_WORK_OUTPUT_LIMIT;
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool built = work_output_put_manifest(
        &manifest, action_root, bytes, len, package_root, &wire, &wire_len);
    vcs_package_manifest_free(&manifest);
    if (!built) {
        free(wire);
        return VCS_ZCODE_WORK_OUTPUT_SHAPE;
    }
    uint8_t admitted[32];
    enum vcs_package_store_result stored = vcs_package_store_put_manifest(
        store, wire, wire_len, admitted);
    free(wire);
    if (!work_output_put_admitted(stored, admitted, package_root) ||
        !work_output_put_bytes(store, package_root, action_root, bytes, len))
        return VCS_ZCODE_WORK_OUTPUT_STORE;
    return VCS_ZCODE_WORK_OUTPUT_OK;
}

static bool work_output_file_shape(const struct vcs_package_file *file,
                                   const char *path, uint64_t max_bytes)
{
    return file && file->path && strcmp(file->path, path) == 0 &&
        file->mode == VCS_PACKAGE_MODE_FILE && file->size > 0 &&
        file->size <= max_bytes && file->chunk_count ==
            (uint32_t)((file->size + VCS_PACKAGE_CHUNK_BYTES - 1u) /
                       VCS_PACKAGE_CHUNK_BYTES);
}

static enum vcs_zcode_work_output_result work_output_read_file(
    struct vcs_package_store *store, const uint8_t root[32],
    const struct vcs_package_manifest *manifest, uint32_t file_index,
    uint8_t **out, size_t *out_len)
{
    enum vcs_package_store_result got = vcs_package_content_get_file_at(
        store, root, manifest, file_index, out, out_len);
    if (got == VCS_PACKAGE_STORE_ERR_ALLOC)
        return VCS_ZCODE_WORK_OUTPUT_ALLOC;
    return got == VCS_PACKAGE_STORE_OK ? VCS_ZCODE_WORK_OUTPUT_OK
                                       : VCS_ZCODE_WORK_OUTPUT_CORRUPT;
}

static bool work_output_get_args_missing(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const uint8_t expected_action_root[32], uint8_t **out, size_t *out_len)
{
    return !store || !package_root || !expected_action_root || !out ||
        !out_len;
}

static bool work_output_package_absent(
    struct vcs_package_store *store, const uint8_t package_root[32])
{
    struct vcs_package_store_status status;
    return !vcs_package_store_package_status(store, package_root, &status) ||
        !status.complete;
}

static bool work_output_manifest_shape(
    bool parsed, const struct vcs_package_manifest *manifest,
    const uint8_t package_root[32])
{
    uint8_t derived[32];
    return parsed && manifest->count == 2u &&
        work_output_file_shape(&manifest->files[0],
                               VCS_ZCODE_WORK_OUTPUT_ACTION_PATH, 32u) &&
        manifest->files[0].size == 32u &&
        work_output_file_shape(
            &manifest->files[1], VCS_ZCODE_WORK_OUTPUT_BYTES_PATH,
            VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES - 32u) &&
        vcs_package_manifest_root(manifest, derived) &&
        memcmp(derived, package_root, 32) == 0;
}

static bool work_output_action_mismatch(
    enum vcs_zcode_work_output_result result, const uint8_t *action,
    size_t action_len, const uint8_t expected_action_root[32])
{
    return result == VCS_ZCODE_WORK_OUTPUT_OK &&
        (action_len != 32u ||
         memcmp(action, expected_action_root, 32) != 0);
}

enum vcs_zcode_work_output_result vcs_zcode_work_output_get_bounded(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const uint8_t expected_action_root[32], size_t max_bytes,
    uint8_t **out, size_t *out_len)
{
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (work_output_get_args_missing(
            store, package_root, expected_action_root, out, out_len))
        return VCS_ZCODE_WORK_OUTPUT_NULL;
    if (work_output_package_absent(store, package_root))
        return VCS_ZCODE_WORK_OUTPUT_ABSENT;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_store_get_manifest_wire(
            store, package_root, &wire, &wire_len) != VCS_PACKAGE_STORE_OK)
        return VCS_ZCODE_WORK_OUTPUT_ABSENT;
    struct vcs_package_manifest manifest;
    bool parsed = vcs_package_manifest_parse(wire, wire_len, &manifest);
    free(wire);
    bool shape = work_output_manifest_shape(parsed, &manifest, package_root);
    if (!shape) {
        if (parsed) vcs_package_manifest_free(&manifest);
        return VCS_ZCODE_WORK_OUTPUT_SHAPE;
    }
    if (manifest.files[1].size > max_bytes) {
        vcs_package_manifest_free(&manifest);
        return VCS_ZCODE_WORK_OUTPUT_LIMIT;
    }
    uint8_t *action = NULL;
    size_t action_len = 0;
    enum vcs_zcode_work_output_result result = work_output_read_file(
        store, package_root, &manifest, 0u, &action, &action_len);
    if (work_output_action_mismatch(
            result, action, action_len, expected_action_root))
        result = VCS_ZCODE_WORK_OUTPUT_CORRUPT;
    free(action);
    if (result == VCS_ZCODE_WORK_OUTPUT_OK)
        result = work_output_read_file(
            store, package_root, &manifest, 1u, out, out_len);
    vcs_package_manifest_free(&manifest);
    return result;
}

enum vcs_zcode_work_output_result vcs_zcode_work_output_get(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const uint8_t expected_action_root[32], uint8_t **out, size_t *out_len)
{
    return vcs_zcode_work_output_get_bounded(store, package_root,
        expected_action_root, VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES - 32u,
        out, out_len);
}

/* Allocation-free authenticated work-output claims. */
static bool work_pq_disjoint(const void *const *ptrs, const size_t *sizes,
                             size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!ptrs[i] || sizes[i] > UINTPTR_MAX - (uintptr_t)ptrs[i])
            return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t a = (uintptr_t)ptrs[i], b = (uintptr_t)ptrs[j];
            if (a <= b ? b - a < sizes[i] : a - b < sizes[j])
                return false;
        }
    }
    return true;
}

static bool work_pq_target(const char target[64])
{
    size_t end = 0, separators = 0, component = 0;
    while (end < 64 && target[end]) {
        unsigned char c = (unsigned char)target[end++];
        if (c == '-') {
            if (!component) return false;
            component = 0;
            ++separators;
        } else {
            if (!strchr("abcdefghijklmnopqrstuvwxyz0123456789_", c)) return false;
            ++component;
        }
    }
    if (end == 64 || !component || separators < 2) return false;
    return zcl_bytes_all_zero((const uint8_t *)target + end, 64 - end);
}

static bool work_pq_valid(const struct zcode_work_output_pq *r)
{
    return r && !zcl_bytes_all_zero(r->task_root, 32) &&
        !zcl_bytes_all_zero(r->input_root, 32) &&
        (r->exit_code != 0 || !zcl_bytes_all_zero(r->output_root, 32)) &&
        !zcl_bytes_all_zero(r->log_root, 32) &&
        !zcl_bytes_all_zero(r->worker_pk, 48) &&
        !(r->output_flags & ~ZCODE_WORK_OUTPUT_PQ_FLAGS_KNOWN) &&
        work_pq_target(r->target_triple);
}

static void work_pq_encode(const struct zcode_work_output_pq *r, uint8_t *p)
{
    memcpy(p, "ZWOP", 4);
    zcl_write_u16_le(p + 4, 1);
    zcl_write_u16_le(p + 6, ZCL_SLHDSA_ENV_SHAKE_192S);
    memcpy(p + 8, r->task_root, 32);
    memcpy(p + 40, r->input_root, 32);
    memcpy(p + 72, r->output_root, 32);
    memcpy(p + 104, r->log_root, 32);
    memcpy(p + 136, r->worker_pk, 48);
    zcl_write_u64_le(p + 184, r->completed_at_unix);
    zcl_write_u32_le(p + 192, (uint32_t)r->exit_code);
    zcl_write_u32_le(p + 196, r->output_flags);
    memcpy(p + 200, r->target_triple, 64);
}

static bool work_pq_decode(const uint8_t *p, struct zcode_work_output_pq *r)
{
    if (memcmp(p, "ZWOP", 4) || zcl_read_u16_le(p + 4) != 1 ||
        zcl_read_u16_le(p + 6) != ZCL_SLHDSA_ENV_SHAKE_192S) return false;
    memcpy(r->task_root, p + 8, 32);
    memcpy(r->input_root, p + 40, 32);
    memcpy(r->output_root, p + 72, 32);
    memcpy(r->log_root, p + 104, 32);
    memcpy(r->worker_pk, p + 136, 48);
    r->completed_at_unix = zcl_read_u64_le(p + 184);
    r->exit_code = zcl_read_i32_le(p + 192);
    r->output_flags = zcl_read_u32_le(p + 196);
    memcpy(r->target_triple, p + 200, 64);
    return work_pq_valid(r);
}

bool zcode_work_output_pq_sign(const struct zcode_work_output_pq *r,
    const uint8_t pk[48], const uint8_t sk[96], uint8_t *out,
    size_t out_cap, size_t *out_len)
{
    const void *ptrs[] = {r, pk, sk, out, out_len};
    const size_t sizes[] = {sizeof(*r), 48, 96, out_cap, sizeof(*out_len)};
    if (!work_pq_disjoint(ptrs, sizes, 5) ||
        out_cap < ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES) return false;
    if (!work_pq_valid(r) || memcmp(r->worker_pk, pk, 48) ||
        memcmp(sk + 48, pk, 48)) return false;
    uint8_t scratch[ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES] = {0};
    size_t sig_len = 0;
    work_pq_encode(r, scratch);
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCODE_WORK_OUTPUT_PQ_DOMAIN, scratch, ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
        sk, 96, scratch + ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
        ZCODE_WORK_OUTPUT_PQ_SIGNATURE_BYTES, &sig_len);
    if (ok) ok = zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCODE_WORK_OUTPUT_PQ_DOMAIN, scratch, ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
        pk, 48, scratch + ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES, sig_len);
    if (ok) {
        memcpy(out, scratch, sizeof scratch);
        *out_len = sizeof scratch;
    }
    memory_cleanse(scratch, sizeof scratch);
    return ok;
}

bool zcode_work_output_pq_verify(const uint8_t *wire, size_t wire_len,
    const uint8_t worker_pin[48], struct zcode_work_output_pq *out)
{
    const void *ptrs[] = {wire, out, worker_pin};
    const size_t sizes[] = {wire_len, sizeof(*out), 48};
    if (wire_len != ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES ||
        !work_pq_disjoint(ptrs, sizes, worker_pin ? 3 : 2)) return false;
    struct zcode_work_output_pq parsed = {0};
    bool ok = work_pq_decode(wire, &parsed);
    if (ok && worker_pin) ok = memcmp(parsed.worker_pk, worker_pin, 48) == 0;
    if (ok) ok = zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCODE_WORK_OUTPUT_PQ_DOMAIN, wire, ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
        parsed.worker_pk, 48, wire + ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
        ZCODE_WORK_OUTPUT_PQ_SIGNATURE_BYTES);
    if (ok) memcpy(out, &parsed, sizeof parsed);
    memory_cleanse(&parsed, sizeof parsed);
    return ok;
}

bool zcode_work_output_pq_matches_task(const struct zcode_work_output_pq *r,
    const uint8_t task_root[32], const uint8_t input_root[32])
{
    return work_pq_valid(r) && task_root && input_root && r->exit_code == 0 &&
        memcmp(r->task_root, task_root, 32) == 0 &&
        memcmp(r->input_root, input_root, 32) == 0;
}
