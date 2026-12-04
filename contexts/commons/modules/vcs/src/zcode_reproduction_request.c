/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical simulation-only portable reproduction challenges. */
#include "vcs/zcode_reproduction_request.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "codec/cursor.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/package_build.h"
#include "vcs/zcode_score_receipt.h"

#include <string.h>

static const uint8_t reproduction_magic[8] = {
    'Z', 'C', 'R', 'E', 'P', 'R', 'Q', '\n'
};

const char *vcs_zcode_reproduction_error_string(
    enum vcs_zcode_reproduction_error error)
{
    switch (error) {
    case VCS_ZCODE_REPRODUCTION_OK: return "ok";
    case VCS_ZCODE_REPRODUCTION_NULL: return "null";
    case VCS_ZCODE_REPRODUCTION_WIRE_SIZE: return "wire-size";
    case VCS_ZCODE_REPRODUCTION_MAGIC: return "magic";
    case VCS_ZCODE_REPRODUCTION_VERSION: return "version";
    case VCS_ZCODE_REPRODUCTION_FLAGS: return "flags";
    case VCS_ZCODE_REPRODUCTION_RESERVED: return "reserved";
    case VCS_ZCODE_REPRODUCTION_ROOT: return "root";
    case VCS_ZCODE_REPRODUCTION_ACTION: return "action";
    case VCS_ZCODE_REPRODUCTION_CONFINEMENT: return "confinement";
    case VCS_ZCODE_REPRODUCTION_TIME: return "time";
    case VCS_ZCODE_REPRODUCTION_BUDGET: return "budget";
    default: return "unknown";
    }
}

void vcs_zcode_reproduction_request_init(
    struct vcs_zcode_reproduction_request_v1 *request)
{
    if (!request) return;
    memset(request, 0, sizeof(*request));
    request->schema_version = VCS_ZCODE_REPRODUCTION_REQUEST_VERSION;
    request->flags = VCS_ZCODE_REPRODUCTION_REQUIRED_FLAGS;
    request->confinement = VCS_PACKAGE_BUILD_ISOLATION_FULL;
}

static enum vcs_zcode_reproduction_error
vcs_zcode_reproduction_request_check_budget(
    const struct vcs_zcode_reproduction_request_v1 *request)
{
    if (request->max_cpu_seconds == 0 ||
        request->max_cpu_seconds > VCS_ZCODE_REPRODUCTION_MAX_CPU_SECONDS ||
        request->max_processes == 0 ||
        request->max_processes > VCS_ZCODE_REPRODUCTION_MAX_PROCESSES ||
        request->max_memory_bytes == 0 ||
        request->max_memory_bytes > VCS_ZCODE_REPRODUCTION_MAX_MEMORY_BYTES ||
        request->max_output_bytes == 0 ||
        request->max_output_bytes > VCS_ZCODE_REPRODUCTION_MAX_OUTPUT_BYTES)
        return VCS_ZCODE_REPRODUCTION_BUDGET;
    return VCS_ZCODE_REPRODUCTION_OK;
}

enum vcs_zcode_reproduction_error vcs_zcode_reproduction_request_validate(
    const struct vcs_zcode_reproduction_request_v1 *request)
{
    if (!request) return VCS_ZCODE_REPRODUCTION_NULL;
    if (request->schema_version != VCS_ZCODE_REPRODUCTION_REQUEST_VERSION)
        return VCS_ZCODE_REPRODUCTION_VERSION;
    if (request->flags != VCS_ZCODE_REPRODUCTION_REQUIRED_FLAGS)
        return VCS_ZCODE_REPRODUCTION_FLAGS;
    if (request->confinement != VCS_PACKAGE_BUILD_ISOLATION_FULL)
        return VCS_ZCODE_REPRODUCTION_CONFINEMENT;
    const uint8_t *const roots[] = {
        request->network_genesis_root, request->zc23_policy_root,
        request->task_root, request->candidate_root, request->package_root,
        request->release_root, request->recipe_root,
        request->dependency_lock_root, request->toolchain_capsule_root,
        request->reference_build_root, request->output_manifest_root,
        request->action_root, request->challenge_nonce,
        request->requester_contributor_binding_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        if (!zcl_bytes_any_set(roots[i], 32))
            return VCS_ZCODE_REPRODUCTION_ROOT;
    uint8_t expected_action[32];
    vcs_zcode_score_action_root(VCS_ZCODE_SCORE_INDEPENDENT_REPRODUCTION,
                                expected_action);
    if (memcmp(request->action_root, expected_action, 32) != 0)
        return VCS_ZCODE_REPRODUCTION_ACTION;
    if (request->created_unix <= 0 ||
        request->expires_unix <= request->created_unix ||
        request->expires_unix - request->created_unix >
            VCS_ZCODE_REPRODUCTION_MAX_TTL_SECONDS)
        return VCS_ZCODE_REPRODUCTION_TIME;
    return vcs_zcode_reproduction_request_check_budget(request);
}

static bool vcs_zcode_reproduction_request_write_time_and_budget(
    struct zcl_codec_writer *writer,
    const struct vcs_zcode_reproduction_request_v1 *request)
{
    return zcl_codec_write_i64le(writer, request->created_unix) &&
        zcl_codec_write_i64le(writer, request->expires_unix) &&
        zcl_codec_write_u32le(writer, request->max_cpu_seconds) &&
        zcl_codec_write_u32le(writer, request->max_processes) &&
        zcl_codec_write_u64le(writer, request->max_memory_bytes) &&
        zcl_codec_write_u64le(writer, request->max_output_bytes) &&
        zcl_codec_write_u32le(writer, 0);
}

enum vcs_zcode_reproduction_error vcs_zcode_reproduction_request_serialize(
    const struct vcs_zcode_reproduction_request_v1 *request,
    uint8_t out[VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES])
{
    if (!request || !out) return VCS_ZCODE_REPRODUCTION_NULL;
    enum vcs_zcode_reproduction_error error =
        vcs_zcode_reproduction_request_validate(request);
    if (error != VCS_ZCODE_REPRODUCTION_OK) return error;
    struct zcl_codec_writer writer;
    zcl_codec_writer_init(&writer, out,
                          VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES);
    bool ok = zcl_codec_write_bytes(&writer, reproduction_magic, 8) &&
        zcl_codec_write_u16le(&writer, request->schema_version) &&
        zcl_codec_write_u16le(&writer, request->flags) &&
        zcl_codec_write_u8(&writer, request->confinement) &&
        zcl_codec_write_bytes(&writer, (const uint8_t[7]){0}, 7);
#define WRITE_ROOT(field_) \
    do { ok = ok && zcl_codec_write_bytes(&writer, request->field_, 32); } while (0)
    WRITE_ROOT(network_genesis_root);
    WRITE_ROOT(zc23_policy_root);
    WRITE_ROOT(task_root);
    WRITE_ROOT(candidate_root);
    WRITE_ROOT(package_root);
    WRITE_ROOT(release_root);
    WRITE_ROOT(recipe_root);
    WRITE_ROOT(dependency_lock_root);
    WRITE_ROOT(toolchain_capsule_root);
    WRITE_ROOT(reference_build_root);
    WRITE_ROOT(output_manifest_root);
    WRITE_ROOT(action_root);
    WRITE_ROOT(challenge_nonce);
    WRITE_ROOT(requester_contributor_binding_root);
#undef WRITE_ROOT
    ok = ok && vcs_zcode_reproduction_request_write_time_and_budget(
        &writer, request);
    size_t written = 0;
    return ok && zcl_codec_writer_finish(&writer, &written) &&
                   written == VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES
        ? VCS_ZCODE_REPRODUCTION_OK : VCS_ZCODE_REPRODUCTION_WIRE_SIZE;
}

static bool vcs_zcode_reproduction_request_read_time_and_budget(
    struct zcl_codec_reader *reader,
    struct vcs_zcode_reproduction_request_v1 *out, uint32_t *reserved32)
{
    return zcl_codec_read_i64le(reader, &out->created_unix) &&
        zcl_codec_read_i64le(reader, &out->expires_unix) &&
        zcl_codec_read_u32le(reader, &out->max_cpu_seconds) &&
        zcl_codec_read_u32le(reader, &out->max_processes) &&
        zcl_codec_read_u64le(reader, &out->max_memory_bytes) &&
        zcl_codec_read_u64le(reader, &out->max_output_bytes) &&
        zcl_codec_read_u32le(reader, reserved32) &&
        zcl_codec_reader_finish(reader);
}

enum vcs_zcode_reproduction_error vcs_zcode_reproduction_request_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_reproduction_request_v1 *out)
{
    if (!wire || !out) return VCS_ZCODE_REPRODUCTION_NULL;
    memset(out, 0, sizeof(*out));
    if (wire_len != VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES)
        return VCS_ZCODE_REPRODUCTION_WIRE_SIZE;
    struct zcl_codec_reader reader;
    uint8_t magic[8], reserved[7];
    uint32_t reserved32 = 0;
    zcl_codec_reader_init(&reader, wire, wire_len);
    bool ok = zcl_codec_read_bytes(&reader, magic, 8) &&
        zcl_codec_read_u16le(&reader, &out->schema_version) &&
        zcl_codec_read_u16le(&reader, &out->flags) &&
        zcl_codec_read_u8(&reader, &out->confinement) &&
        zcl_codec_read_bytes(&reader, reserved, 7);
#define READ_ROOT(field_) \
    do { ok = ok && zcl_codec_read_bytes(&reader, out->field_, 32); } while (0)
    READ_ROOT(network_genesis_root);
    READ_ROOT(zc23_policy_root);
    READ_ROOT(task_root);
    READ_ROOT(candidate_root);
    READ_ROOT(package_root);
    READ_ROOT(release_root);
    READ_ROOT(recipe_root);
    READ_ROOT(dependency_lock_root);
    READ_ROOT(toolchain_capsule_root);
    READ_ROOT(reference_build_root);
    READ_ROOT(output_manifest_root);
    READ_ROOT(action_root);
    READ_ROOT(challenge_nonce);
    READ_ROOT(requester_contributor_binding_root);
#undef READ_ROOT
    ok = ok && vcs_zcode_reproduction_request_read_time_and_budget(
        &reader, out, &reserved32);
    if (!ok) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_REPRODUCTION_WIRE_SIZE;
    }
    if (memcmp(magic, reproduction_magic, 8) != 0) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_REPRODUCTION_MAGIC;
    }
    if (memcmp(reserved, (const uint8_t[7]){0}, 7) != 0 || reserved32 != 0) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_REPRODUCTION_RESERVED;
    }
    enum vcs_zcode_reproduction_error error =
        vcs_zcode_reproduction_request_validate(out);
    if (error != VCS_ZCODE_REPRODUCTION_OK) memset(out, 0, sizeof(*out));
    return error;
}

enum vcs_zcode_reproduction_error vcs_zcode_reproduction_request_root(
    const struct vcs_zcode_reproduction_request_v1 *request,
    uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!request || !out) return VCS_ZCODE_REPRODUCTION_NULL;
    uint8_t wire[VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES];
    enum vcs_zcode_reproduction_error error =
        vcs_zcode_reproduction_request_serialize(request, wire);
    if (error != VCS_ZCODE_REPRODUCTION_OK) return error;
    struct sha3_256_ctx sha;
    static const char domain[] = VCS_ZCODE_REPRODUCTION_REQUEST_DOMAIN;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, wire, sizeof(wire));
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_REPRODUCTION_OK;
}

/* PQ requests deliberately have no persistence or execution authority. */

static const uint8_t reproduction_pq_magic[8] = {'Z','2','3','R','R','P','Q','\n'};

struct reproduction_pq_span { const void *p; size_t n; };

static bool reproduction_pq_disjoint(const struct reproduction_pq_span *s,
                                      size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!s[i].p || s[i].n > UINTPTR_MAX - (uintptr_t)s[i].p) return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t a = (uintptr_t)s[i].p, b = (uintptr_t)s[j].p;
            if (a <= b ? b - a < s[i].n : a - b < s[j].n) return false;
        }
    }
    return true;
}

static bool reproduction_pq_triple_char(unsigned char c)
{
    switch (c) {
    case '_': return true;
    default: return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }
}

static bool reproduction_pq_triple_tail(const char triple[64], size_t n)
{
    for (; n < 64; ++n) if (triple[n]) return false;
    return true;
}

static bool reproduction_pq_triple(const char triple[64])
{
    size_t n = 0, hyphens = 0, component = 0;
    while (n < 64 && triple[n]) {
        unsigned char c = (unsigned char)triple[n++];
        if (c == '-') {
            if (!component) return false;
            ++hyphens;
            component = 0;
        } else {
            if (!reproduction_pq_triple_char(c)) return false;
            ++component;
        }
    }
    if (n == 64 || !component || hyphens < 2) return false;
    return reproduction_pq_triple_tail(triple, n);
}

static bool reproduction_pq_fields(const struct zcode_reproduction_request_pq *r)
{
    const uint8_t *roots[] = {r->source_root, r->recipe_lock_root,
        r->expected_artifact_root, r->requester_pk};
    for (size_t i = 0; i < 4; ++i)
        if (!zcl_bytes_any_set(roots[i], i == 3 ? 48 : 32)) return false;
    return r->deadline_unix >= r->requested_at_unix &&
        r->min_distinct_reproducers != 0 && reproduction_pq_triple(r->target_triple);
}

static void reproduction_pq_encode(const struct zcode_reproduction_request_pq *r,
                                   uint8_t body[240])
{
    memcpy(body, reproduction_pq_magic, 8);
    zcl_write_u16_le(body + 8, 1);
    zcl_write_u16_le(body + 10, ZCL_SLHDSA_ENV_SHAKE_192S);
    memcpy(body + 12, r->source_root, 32);
    memcpy(body + 44, r->recipe_lock_root, 32);
    memcpy(body + 76, r->expected_artifact_root, 32);
    memcpy(body + 108, r->requester_pk, 48);
    zcl_write_u64_le(body + 156, r->requested_at_unix);
    zcl_write_u64_le(body + 164, r->deadline_unix);
    zcl_write_u32_le(body + 172, r->min_distinct_reproducers);
    memcpy(body + 176, r->target_triple, 64);
}

static void reproduction_pq_decode(const uint8_t body[240],
                                   struct zcode_reproduction_request_pq *r)
{
    memset(r, 0, sizeof(*r));
    memcpy(r->source_root, body + 12, 32);
    memcpy(r->recipe_lock_root, body + 44, 32);
    memcpy(r->expected_artifact_root, body + 76, 32);
    memcpy(r->requester_pk, body + 108, 48);
    r->requested_at_unix = zcl_read_u64_le(body + 156);
    r->deadline_unix = zcl_read_u64_le(body + 164);
    r->min_distinct_reproducers = zcl_read_u32_le(body + 172);
    memcpy(r->target_triple, body + 176, 64);
}

bool zcode_reproduction_request_pq_sign(
    const struct zcode_reproduction_request_pq *request,
    const uint8_t pk[48], const uint8_t sk[96],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    const struct reproduction_pq_span spans[] = {
        {request, sizeof(*request)}, {pk, 48}, {sk, 96},
        {out, out_cap}, {out_len, sizeof(*out_len)}};
    if (!reproduction_pq_disjoint(spans, 5)) return false;
    if (out_cap < ZCODE_REPRODUCTION_REQUEST_PQ_WIRE_BYTES) return false;
    if (!reproduction_pq_fields(request)) return false;
    if (memcmp(request->requester_pk, pk, 48) || memcmp(pk, sk + 48, 48))
        return false;
    uint8_t scratch[ZCODE_REPRODUCTION_REQUEST_PQ_WIRE_BYTES];
    size_t sig_len = 0;
    reproduction_pq_encode(request, scratch);
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCODE_REPRODUCTION_REQUEST_PQ_DOMAIN, scratch, 240, sk, 96,
        scratch + 240, sizeof(scratch) - 240, &sig_len);
    if (ok) ok = sig_len == 16224;
    if (ok) ok = zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCODE_REPRODUCTION_REQUEST_PQ_DOMAIN, scratch, 240, pk, 48,
        scratch + 240, 16224);
    if (ok) {
        memcpy(out, scratch, sizeof(scratch));
        *out_len = sizeof(scratch);
    }
    memory_cleanse(scratch, sizeof(scratch));
    return ok;
}

static bool reproduction_pq_header(const uint8_t *wire, size_t len)
{
    if (len != ZCODE_REPRODUCTION_REQUEST_PQ_WIRE_BYTES) return false;
    return memcmp(wire, reproduction_pq_magic, 8) == 0 &&
        zcl_read_u16_le(wire + 8) == 1 &&
        zcl_read_u16_le(wire + 10) == ZCL_SLHDSA_ENV_SHAKE_192S;
}

static bool reproduction_pq_admitted(
    const struct zcode_reproduction_request_pq *r, uint64_t now,
    const uint8_t expected_pk[48])
{
    if (!reproduction_pq_fields(r)) return false;
    if (now < r->requested_at_unix || now > r->deadline_unix) return false;
    return !expected_pk || memcmp(expected_pk, r->requester_pk, 48) == 0;
}

bool zcode_reproduction_request_pq_verify(
    const uint8_t *wire, size_t wire_len, uint64_t now,
    const uint8_t expected_pk[48], struct zcode_reproduction_request_pq *out)
{
    const struct reproduction_pq_span spans[] = {
        {wire, wire_len}, {out, sizeof(*out)}, {expected_pk, 48}};
    if (!reproduction_pq_disjoint(spans, expected_pk ? 3 : 2)) return false;
    if (!reproduction_pq_header(wire, wire_len)) return false;
    struct zcode_reproduction_request_pq candidate;
    reproduction_pq_decode(wire, &candidate);
    bool ok = reproduction_pq_admitted(&candidate, now, expected_pk);
    if (ok) ok = zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCODE_REPRODUCTION_REQUEST_PQ_DOMAIN, wire, 240,
        candidate.requester_pk, 48, wire + 240, 16224);
    if (ok) {
        candidate.verified = true;
        memcpy(out, &candidate, sizeof(candidate));
    }
    memory_cleanse(&candidate, sizeof(candidate));
    return ok;
}

bool zcode_reproduction_request_pq_active(
    const struct zcode_reproduction_request_pq *request,
    const uint8_t source_root[32], const uint8_t recipe_lock_root[32], uint64_t now)
{
    if (!request || !source_root || !recipe_lock_root) return false;
    if (!request->verified || !reproduction_pq_fields(request)) return false;
    if (now < request->requested_at_unix || now > request->deadline_unix) return false;
    return memcmp(source_root, request->source_root, 32) == 0 &&
        memcmp(recipe_lock_root, request->recipe_lock_root, 32) == 0;
}
