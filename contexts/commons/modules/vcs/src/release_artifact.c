/* purpose: Prepare and verify inert release artifact carriers and sign their release claims. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "vcs/release_artifact.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "codec/cursor.h"
#include "json/json.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa_envelope.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "vcs/package_release.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define ARTIFACT_LOG "vcs.release_artifact"

static bool artifact_target_byte(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '+' || c == '-';
}

static bool artifact_label(const char *s, size_t cap, bool target)
{
    const char *end = memchr(s, 0, cap);
    if (!end || end == s)
        return false;
    for (const char *p = s; p < end; ++p) {
        unsigned char c = (unsigned char)*p;
        bool allowed = target ? artifact_target_byte(c) : c >= 0x20 && c <= 0x7e;
        if (!allowed)
            return false;
    }
    return true;
}

static bool artifact_valid(const struct vcs_release_artifact *a)
{
    return a && artifact_label(a->name, sizeof(a->name), false) &&
        artifact_label(a->version, sizeof(a->version), false) &&
        artifact_label(a->os, sizeof(a->os), true) &&
        artifact_label(a->arch, sizeof(a->arch), true) &&
        artifact_label(a->abi, sizeof(a->abi), true) &&
        artifact_label(a->isa, sizeof(a->isa), true) &&
        a->size > 0 && a->size <= VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES;
}

static bool artifact_json(const struct vcs_release_artifact *a,
    struct json_value *doc)
{
    struct json_value target = {0}, program = {0};
    char digest[65];
    zcl_hex_encode(a->program_digest, 32, digest);
    json_set_object(doc);
    json_set_object(&target);
    json_set_object(&program);
    bool ok = json_push_kv_str(doc, "schema", VCS_RELEASE_ARTIFACT_SCHEMA) &&
        json_push_kv_str(doc, "name", a->name) &&
        json_push_kv_str(doc, "version", a->version) &&
        json_push_kv_str(&target, "os", a->os) &&
        json_push_kv_str(&target, "arch", a->arch) &&
        json_push_kv_str(&target, "abi", a->abi) &&
        json_push_kv_str(&target, "isa", a->isa) &&
        json_push_kv(doc, "target", &target) &&
        json_push_kv_str(&program, "path", VCS_RELEASE_ARTIFACT_PROGRAM_PATH) &&
        json_push_kv_int(&program, "size", (int64_t)a->size) &&
        json_push_kv_str(&program, "sha3_256", digest) &&
        json_push_kv(doc, "artifact", &program);
    json_free(&target);
    json_free(&program);
    return ok;
}

bool vcs_release_artifact_serialize(const struct vcs_release_artifact *a,
    uint8_t **out, size_t *out_len)
{
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!out || !out_len || !artifact_valid(a))
        LOG_FAIL(ARTIFACT_LOG, "invalid release artifact metadata");
    struct json_value doc = {0};
    bool ok = artifact_json(a, &doc);
    size_t len = ok ? json_write(&doc, NULL, 0) : 0;
    uint8_t *bytes = len && len <= VCS_RELEASE_ARTIFACT_METADATA_MAX
        ? zcl_malloc(len + 1u, "release-artifact-json") : NULL;
    ok = bytes && json_write(&doc, (char *)bytes, len + 1u) == len;
    json_free(&doc);
    if (!ok) {
        free(bytes);
        LOG_FAIL(ARTIFACT_LOG, "release artifact serialization refused");
    }
    *out = bytes;
    *out_len = len;
    return true;
}

static bool artifact_string(const struct json_value *obj, const char *key,
    char *out, size_t cap)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_STR || !v->val.s)
        return false;
    size_t len = strlen(v->val.s);
    if (len >= cap)
        return false;
    memcpy(out, v->val.s, len + 1u);
    return true;
}

static bool artifact_decode_labels(const struct json_value *doc,
    struct vcs_release_artifact *a)
{
    const struct json_value *target = json_get(doc, "target");
    return artifact_string(doc, "name", a->name, sizeof(a->name)) &&
        artifact_string(doc, "version", a->version, sizeof(a->version)) &&
        artifact_string(target, "os", a->os, sizeof(a->os)) &&
        artifact_string(target, "arch", a->arch, sizeof(a->arch)) &&
        artifact_string(target, "abi", a->abi, sizeof(a->abi)) &&
        artifact_string(target, "isa", a->isa, sizeof(a->isa));
}

static bool artifact_decode(const struct json_value *doc,
    struct vcs_release_artifact *a)
{
    const struct json_value *program = json_get(doc, "artifact");
    const struct json_value *size = json_get(program, "size");
    const struct json_value *schema = json_get(doc, "schema");
    const struct json_value *path = json_get(program, "path");
    char digest[65];
    if (!schema || schema->type != JSON_STR ||
        strcmp(schema->val.s, VCS_RELEASE_ARTIFACT_SCHEMA) != 0 ||
        !path || path->type != JSON_STR ||
        strcmp(path->val.s, VCS_RELEASE_ARTIFACT_PROGRAM_PATH) != 0 ||
        !size || size->type != JSON_INT || size->val.i <= 0)
        return false;
    a->size = (uint64_t)size->val.i;
    return artifact_decode_labels(doc, a) &&
        artifact_string(program, "sha3_256", digest, sizeof(digest)) &&
        strlen(digest) == 64 && zcl_hex_decode_lower(digest, a->program_digest, 32);
}

bool vcs_release_artifact_parse(const uint8_t *bytes, size_t len,
    struct vcs_release_artifact *out)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!bytes || !out || !len || len > VCS_RELEASE_ARTIFACT_METADATA_MAX ||
        memchr(bytes, 0, len))
        LOG_FAIL(ARTIFACT_LOG, "invalid release artifact JSON input");
    struct json_value doc = {0};
    struct vcs_release_artifact a = {0};
    uint8_t *canonical = NULL;
    size_t canonical_len = 0;
    bool ok = json_read(&doc, (const char *)bytes, len) &&
        artifact_decode(&doc, &a) &&
        vcs_release_artifact_serialize(&a, &canonical, &canonical_len) &&
        canonical_len == len && memcmp(canonical, bytes, len) == 0;
    free(canonical);
    json_free(&doc);
    if (!ok)
        LOG_FAIL(ARTIFACT_LOG, "noncanonical release artifact metadata");
    *out = a;
    return true;
}

static bool artifact_metadata(const struct vcs_release_artifact *labels,
    const uint8_t *program, size_t program_len,
    const uint8_t *license, size_t license_len,
    uint8_t **metadata, size_t *metadata_len)
{
    if (!labels || !program || !program_len || !license ||
        !vcs_package_release_license_text_allowed(license, license_len) ||
        program_len > VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES ||
        license_len > VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES - program_len)
        LOG_FAIL(ARTIFACT_LOG, "Cannot prepare this release: check that the program is not empty, the license text is supported, and their combined size fits the package limit.");
    struct vcs_release_artifact a = *labels;
    a.size = program_len;
    sha3_256(program, program_len, a.program_digest);
    if (!vcs_release_artifact_serialize(&a, metadata, metadata_len))
        return false;
    if (*metadata_len > VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES -
        program_len - license_len) {
        free(*metadata);
        *metadata = NULL;
        *metadata_len = 0;
        LOG_FAIL(ARTIFACT_LOG, "This release exceeds the package size limit after adding its metadata. Reduce the program or license file size and try again.");
    }
    return true;
}

bool vcs_release_artifact_prepare(const struct vcs_release_artifact *labels,
    const uint8_t *program, size_t program_len,
    const uint8_t *license, size_t license_len,
    struct vcs_package_manifest *manifest, uint8_t root[32])
{
    if (manifest) vcs_package_manifest_init(manifest);
    if (root) memset(root, 0, 32);
    if (!manifest || !root)
        LOG_FAIL(ARTIFACT_LOG, "null release artifact preparation output");
    uint8_t *metadata = NULL;
    size_t metadata_len = 0;
    if (!artifact_metadata(labels, program, program_len, license, license_len,
        &metadata, &metadata_len))
        return false;
    bool ok = vcs_package_content_add_file(manifest, "LICENSE",
        VCS_PACKAGE_MODE_FILE, license, license_len) &&
        vcs_package_content_add_file(manifest, VCS_RELEASE_ARTIFACT_PROGRAM_PATH,
            VCS_PACKAGE_MODE_EXECUTABLE, program, program_len) &&
        vcs_package_content_add_file(manifest, VCS_RELEASE_ARTIFACT_METADATA_PATH,
            VCS_PACKAGE_MODE_FILE, metadata, metadata_len) &&
        vcs_package_manifest_root(manifest, root);
    free(metadata);
    if (!ok)
        LOG_FAIL(ARTIFACT_LOG, "release artifact manifest preparation refused");
    return true;
}

static bool artifact_shape(const struct vcs_package_manifest *m)
{
    return m->count == 3 &&
        strcmp(m->files[0].path, "LICENSE") == 0 &&
        m->files[0].mode == VCS_PACKAGE_MODE_FILE &&
        m->files[0].size <= VCS_PACKAGE_RELEASE_LICENSE_TEXT_MAX_BYTES &&
        strcmp(m->files[1].path, VCS_RELEASE_ARTIFACT_PROGRAM_PATH) == 0 &&
        m->files[1].mode == VCS_PACKAGE_MODE_EXECUTABLE &&
        m->files[1].size > 0 &&
        m->files[1].size <= VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES &&
        strcmp(m->files[2].path, VCS_RELEASE_ARTIFACT_METADATA_PATH) == 0 &&
        m->files[2].mode == VCS_PACKAGE_MODE_FILE &&
        m->files[2].size <= VCS_RELEASE_ARTIFACT_METADATA_MAX;
}

static bool artifact_files_match(uint8_t *const files[3], const size_t sizes[3],
    struct vcs_release_artifact *out)
{
    struct vcs_release_artifact a = {0};
    uint8_t digest[32];
    sha3_256(files[1], sizes[1], digest);
    bool ok = vcs_release_artifact_parse(files[2], sizes[2], &a) &&
        vcs_package_release_license_text_allowed(files[0], sizes[0]) &&
        a.size == sizes[1] && memcmp(a.program_digest, digest, 32) == 0;
    if (ok) *out = a;
    return ok;
}

bool vcs_release_artifact_verify(struct vcs_package_store *store,
    const uint8_t root[32], struct vcs_release_artifact *out,
    uint8_t **program, size_t *program_len)
{
    if (out) memset(out, 0, sizeof(*out));
    if (program) *program = NULL;
    if (program_len) *program_len = 0;
    if (!store || !root || !out || !program || !program_len)
        LOG_FAIL(ARTIFACT_LOG, "null release artifact verification input");
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    uint8_t *wire = NULL, *files[3] = {0};
    size_t wire_len = 0, sizes[3] = {0};
    struct vcs_release_artifact a = {0};
    bool ok = vcs_package_store_get_manifest_wire(store, root, &wire,
        &wire_len) == VCS_PACKAGE_STORE_OK &&
        vcs_package_manifest_parse(wire, wire_len, &m) && artifact_shape(&m);
    for (uint32_t i = 0; ok && i < 3; ++i)
        ok = vcs_package_content_get_file_at(store, root, &m, i,
            &files[i], &sizes[i]) == VCS_PACKAGE_STORE_OK;
    if (ok)
        ok = artifact_files_match(files, sizes, &a);
    free(wire);
    vcs_package_manifest_free(&m);
    free(files[0]);
    free(files[2]);
    if (!ok) {
        free(files[1]);
        LOG_FAIL(ARTIFACT_LOG, "release artifact verification refused");
    }
    *out = a;
    *program = files[1];
    *program_len = sizes[1];
    return true;
}

bool vcs_release_artifact_admit(struct vcs_package_store *store,
    const struct vcs_release_artifact *labels,
    const uint8_t *program, size_t program_len,
    const uint8_t *license, size_t license_len, uint8_t root[32])
{
    if (root) memset(root, 0, 32);
    if (!store || !root)
        LOG_FAIL(ARTIFACT_LOG, "null release artifact admission input");
    struct vcs_package_manifest m;
    uint8_t prepared[32], admitted[32], *wire = NULL, *metadata = NULL;
    size_t wire_len = 0, metadata_len = 0;
    bool ok = vcs_release_artifact_prepare(labels, program, program_len,
        license, license_len, &m, prepared) &&
        artifact_metadata(labels, program, program_len, license, license_len,
            &metadata, &metadata_len) &&
        vcs_package_manifest_serialize(&m, &wire, &wire_len) &&
        vcs_package_store_put_manifest(store, wire, wire_len, admitted) ==
            VCS_PACKAGE_STORE_OK && memcmp(prepared, admitted, 32) == 0 &&
        vcs_package_content_put_file(store, prepared, "LICENSE", license,
            license_len) == VCS_PACKAGE_STORE_OK &&
        vcs_package_content_put_file(store, prepared,
            VCS_RELEASE_ARTIFACT_PROGRAM_PATH, program, program_len) ==
                VCS_PACKAGE_STORE_OK &&
        vcs_package_content_put_file(store, prepared,
            VCS_RELEASE_ARTIFACT_METADATA_PATH, metadata, metadata_len) ==
                VCS_PACKAGE_STORE_OK;
    free(wire);
    free(metadata);
    vcs_package_manifest_free(&m);
    struct vcs_release_artifact verified;
    uint8_t *readback = NULL;
    size_t readback_len = 0;
    ok = ok && vcs_release_artifact_verify(store, prepared, &verified,
        &readback, &readback_len) && readback_len == program_len &&
        memcmp(readback, program, program_len) == 0;
    free(readback);
    if (!ok)
        LOG_FAIL(ARTIFACT_LOG, "release artifact CAS admission/readback refused");
    memcpy(root, prepared, 32);
    return true;
}

/* ---- Signed release claims: SLH-DSA-SHAKE-192s over SHA3-256 ---- */

static_assert(sizeof(VCS_RELEASE_ARTIFACT_PQ_MAGIC) - 1u + 4u ==
              VCS_RELEASE_ARTIFACT_PQ_HEADER_BYTES);

static const char artifact_pq_version_alphabet[] =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";
static const char artifact_pq_target_alphabet[] =
    "abcdefghijklmnopqrstuvwxyz0123456789_-";

/* True when [a, a + na) and [b, b + nb) share a byte or either wraps. */
static bool artifact_pq_overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (x > UINTPTR_MAX - na || y > UINTPTR_MAX - nb)
        return true;
    return x <= y ? y - x < na : x - y < nb;
}

/* s holds cap bytes: a non-empty prefix from alphabet, a NUL, then zeros. */
static bool artifact_pq_label(const char *s, size_t cap, const char *alphabet)
{
    const char *nul = memchr(s, 0, cap);
    if (!nul || nul == s || s[strspn(s, alphabet)] != '\0')
        return false;
    for (const char *p = nul + 1; p < s + cap; ++p)
        if (*p)
            return false;
    return true;
}

static bool artifact_pq_triple(const char *s, size_t cap)
{
    return artifact_pq_label(s, cap, artifact_pq_target_alphabet) &&
        s[0] != '-' && s[strlen(s) - 1u] != '-' && !strstr(s, "--");
}

static bool artifact_pq_valid(const struct vcs_release_artifact_pq *a)
{
    return a && zcl_bytes_any_set(a->source_root, sizeof a->source_root) &&
        zcl_bytes_any_set(a->artifact_sha3, sizeof a->artifact_sha3) &&
        zcl_bytes_any_set(a->manifest_root, sizeof a->manifest_root) &&
        zcl_bytes_any_set(a->publisher_pk, sizeof a->publisher_pk) &&
        a->artifact_bytes > 0 &&
        (a->release_flags & ~VCS_RELEASE_ARTIFACT_PQ_KNOWN_FLAGS) == 0 &&
        artifact_pq_label(a->version_tag, sizeof a->version_tag,
            artifact_pq_version_alphabet) &&
        artifact_pq_triple(a->target_triple, sizeof a->target_triple);
}

/* art->publisher_pk, pk and the public half of sk must be one key, and out
 * must be able to hold a whole wire. */
static bool artifact_pq_sign_inputs_ok(const struct vcs_release_artifact_pq *art,
    const uint8_t *pk, const uint8_t *sk, size_t out_cap)
{
    if (!art || !pk || !sk)
        return false;
    const uint8_t *public_half = sk + VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES -
        VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES;
    return out_cap >= VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES && artifact_pq_valid(art) &&
        memcmp(art->publisher_pk, pk, VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES) == 0 &&
        memcmp(pk, public_half, VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES) == 0;
}

/* Every pair must be disjoint; out counts over its whole capacity, out_len
 * over one size_t. */
static bool artifact_pq_sign_buffers_disjoint(
    const struct vcs_release_artifact_pq *art, const uint8_t *pk,
    const uint8_t *sk, const uint8_t *out, size_t out_cap, const size_t *out_len)
{
    const void *const span[] = {art, pk, sk, out, out_len};
    const size_t extent[] = {sizeof *art, VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES,
        VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES, out_cap, sizeof *out_len};
    const size_t count = sizeof span / sizeof span[0];
    for (size_t i = 0; i < count; ++i)
        for (size_t j = i + 1; j < count; ++j)
            if (artifact_pq_overlap(span[i], extent[i], span[j], extent[j]))
                return false;
    return true;
}

static bool artifact_pq_encode(uint8_t *out, const struct vcs_release_artifact_pq *a)
{
    struct zcl_codec_writer w;
    size_t written = 0;
    zcl_codec_writer_init(&w, out, VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES);
    /* The writer records its first failure; finish reports it. */
    zcl_codec_write_bytes(&w, VCS_RELEASE_ARTIFACT_PQ_MAGIC,
        sizeof(VCS_RELEASE_ARTIFACT_PQ_MAGIC) - 1u);
    zcl_codec_write_u16le(&w, VCS_RELEASE_ARTIFACT_PQ_VERSION);
    zcl_codec_write_u16le(&w, (uint16_t)ZCL_SLHDSA_ENV_SHAKE_192S);
    zcl_codec_write_bytes(&w, a->source_root, sizeof a->source_root);
    zcl_codec_write_bytes(&w, a->artifact_sha3, sizeof a->artifact_sha3);
    zcl_codec_write_bytes(&w, a->manifest_root, sizeof a->manifest_root);
    zcl_codec_write_bytes(&w, a->publisher_pk, sizeof a->publisher_pk);
    zcl_codec_write_u64le(&w, a->artifact_bytes);
    zcl_codec_write_u64le(&w, a->released_at_unix);
    zcl_codec_write_u32le(&w, a->release_flags);
    zcl_codec_write_bytes(&w, a->version_tag, sizeof a->version_tag);
    zcl_codec_write_bytes(&w, a->target_triple, sizeof a->target_triple);
    return zcl_codec_writer_finish(&w, &written) &&
        written == VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES;
}

static bool artifact_pq_decode(const uint8_t *wire, struct vcs_release_artifact_pq *a)
{
    uint8_t magic[sizeof(VCS_RELEASE_ARTIFACT_PQ_MAGIC) - 1u] = {0};
    uint16_t version = 0, alg = 0;
    struct zcl_codec_reader r;
    /* The reader records its first failure; finish reports it. */
    zcl_codec_reader_init(&r, wire, VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES);
    zcl_codec_read_bytes(&r, magic, sizeof magic);
    zcl_codec_read_u16le(&r, &version);
    zcl_codec_read_u16le(&r, &alg);
    zcl_codec_read_bytes(&r, a->source_root, sizeof a->source_root);
    zcl_codec_read_bytes(&r, a->artifact_sha3, sizeof a->artifact_sha3);
    zcl_codec_read_bytes(&r, a->manifest_root, sizeof a->manifest_root);
    zcl_codec_read_bytes(&r, a->publisher_pk, sizeof a->publisher_pk);
    zcl_codec_read_u64le(&r, &a->artifact_bytes);
    zcl_codec_read_u64le(&r, &a->released_at_unix);
    zcl_codec_read_u32le(&r, &a->release_flags);
    zcl_codec_read_bytes(&r, a->version_tag, sizeof a->version_tag);
    zcl_codec_read_bytes(&r, a->target_triple, sizeof a->target_triple);
    return zcl_codec_reader_finish(&r) &&
        memcmp(magic, VCS_RELEASE_ARTIFACT_PQ_MAGIC, sizeof magic) == 0 &&
        version == VCS_RELEASE_ARTIFACT_PQ_VERSION &&
        alg == ZCL_SLHDSA_ENV_SHAKE_192S && artifact_pq_valid(a);
}

bool vcs_release_artifact_pq_sign(const struct vcs_release_artifact_pq *art,
    const uint8_t pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES],
    const uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!art || !pk || !sk || !out || !out_len ||
        !artifact_pq_sign_buffers_disjoint(art, pk, sk, out, out_cap, out_len) ||
        !artifact_pq_sign_inputs_ok(art, pk, sk, out_cap))
        LOG_FAIL(ARTIFACT_LOG, "pq release artifact signing input refused");
    uint8_t scratch[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES];
    uint8_t *signature = scratch + VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES;
    size_t signature_len = 0;
    bool ok = artifact_pq_encode(scratch, art) &&
        zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_RELEASE_ARTIFACT_PQ_DOMAIN, scratch,
            VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES, sk,
            VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES, signature,
            VCS_RELEASE_ARTIFACT_PQ_SIGNATURE_BYTES, &signature_len) &&
        zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_RELEASE_ARTIFACT_PQ_DOMAIN, scratch,
            VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES, pk,
            VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES, signature, signature_len);
    if (ok) {
        memcpy(out, scratch, VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES);
        *out_len = VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES;
    }
    memory_cleanse(scratch, sizeof scratch);
    if (!ok)
        LOG_FAIL(ARTIFACT_LOG, "pq release artifact signature self-verification refused");
    return true;
}

static bool artifact_pq_verify_buffers_disjoint(const uint8_t *wire, size_t len,
    const uint8_t *pin, const struct vcs_release_artifact_pq *out)
{
    if (artifact_pq_overlap(wire, len, out, sizeof *out))
        return false;
    /* A pin inside the wire would only compare the embedded key with itself. */
    return !pin || (!artifact_pq_overlap(pin, VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES,
            out, sizeof *out) &&
        !artifact_pq_overlap(pin, VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES, wire, len));
}

bool vcs_release_artifact_pq_verify(const uint8_t *wire, size_t len,
    const uint8_t expected_publisher_pk_opt[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES],
    struct vcs_release_artifact_pq *out)
{
    struct vcs_release_artifact_pq a = {0};
    if (!wire || !out || len != VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES ||
        !artifact_pq_verify_buffers_disjoint(wire, len, expected_publisher_pk_opt, out))
        return false; /* raw-return-ok: untrusted wire refused without logging */
    if (!artifact_pq_decode(wire, &a))
        return false; /* raw-return-ok: noncanonical release claims refused */
    if (expected_publisher_pk_opt &&
        memcmp(a.publisher_pk, expected_publisher_pk_opt,
            VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES) != 0)
        return false; /* raw-return-ok: publisher pin mismatch */
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_RELEASE_ARTIFACT_PQ_DOMAIN, wire, VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES,
        a.publisher_pk, VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES,
        wire + VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES,
        VCS_RELEASE_ARTIFACT_PQ_SIGNATURE_BYTES))
        return false; /* raw-return-ok: signature does not verify */
    *out = a;
    return true;
}

bool vcs_release_artifact_pq_matches_digest(const struct vcs_release_artifact_pq *art,
    const uint8_t expected_source_root[32], const uint8_t expected_artifact_sha3[32],
    const char *expected_target_triple)
{
    return expected_source_root && expected_artifact_sha3 && expected_target_triple &&
        artifact_pq_valid(art) &&
        memcmp(art->source_root, expected_source_root, 32) == 0 &&
        memcmp(art->artifact_sha3, expected_artifact_sha3, 32) == 0 &&
        strcmp(art->target_triple, expected_target_triple) == 0;
}
