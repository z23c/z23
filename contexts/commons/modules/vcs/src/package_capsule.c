/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: encode, parse, derive, and commit bounded package API capsules. */

#include "vcs/package_capsule.h"

#include "crypto/sha3.h"
#include "slhdsa/slhdsa_envelope.h"
#include "util/safe_alloc.h"

#include "vcs_priv.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t capsule_magic[8] =
    { 'Z', 'C', 'L', 'A', 'P', 'I', '\r', '\n' };
static const uint8_t capsule_domain[] = VCS_PACKAGE_CAPSULE_ROOT_DOMAIN;

const char *vcs_package_capsule_error_string(
    enum vcs_package_capsule_error error)
{
    switch (error) {
    case VCS_PACKAGE_CAPSULE_OK: return "ok";
    case VCS_PACKAGE_CAPSULE_ERR_NULL: return "null-argument";
    case VCS_PACKAGE_CAPSULE_ERR_ALLOC: return "allocation-failure";
    case VCS_PACKAGE_CAPSULE_ERR_HEADER: return "header-not-in-manifest";
    case VCS_PACKAGE_CAPSULE_ERR_COUNT: return "header-count-bound";
    case VCS_PACKAGE_CAPSULE_ERR_MAGIC: return "wire-magic";
    case VCS_PACKAGE_CAPSULE_ERR_VERSION: return "wire-version";
    case VCS_PACKAGE_CAPSULE_ERR_TRUNCATED: return "wire-truncated";
    case VCS_PACKAGE_CAPSULE_ERR_TRAILING: return "wire-trailing";
    case VCS_PACKAGE_CAPSULE_ERR_ORDER: return "header-order";
    case VCS_PACKAGE_CAPSULE_ERR_OVERSIZE: return "wire-oversize";
    }
    return "unknown-error";
}

void vcs_package_capsule_init(struct vcs_package_capsule *capsule)
{
    if (capsule)
        memset(capsule, 0, sizeof(*capsule));
}

static const struct vcs_package_file *capsule_file(
    const struct vcs_package_manifest *manifest, const char *path)
{
    for (size_t i = 0; i < manifest->count; i++)
        if (strcmp(manifest->files[i].path, path) == 0)
            return &manifest->files[i];
    return NULL;
}

enum vcs_package_capsule_error vcs_package_capsule_derive(
    const struct vcs_package_manifest *manifest,
    const struct vcs_package_recipe *recipe,
    struct vcs_package_capsule *out)
{
    if (!manifest || !recipe || !out)
        return VCS_PACKAGE_CAPSULE_ERR_NULL;
    vcs_package_capsule_init(out);
    if (recipe->public_headers.count > VCS_PACKAGE_CAPSULE_MAX_HEADERS)
        return VCS_PACKAGE_CAPSULE_ERR_COUNT;
    for (size_t i = 0; i < recipe->public_headers.count; i++) {
        const char *path = recipe->public_headers.items[i];
        const struct vcs_package_file *file = capsule_file(manifest, path);
        if (!file || strlen(path) > VCS_PACKAGE_PATH_MAX ||
            !vcs_package_file_hash(file, out->headers[i].file_root)) {
            vcs_package_capsule_init(out);
            return VCS_PACKAGE_CAPSULE_ERR_HEADER;
        }
        memcpy(out->headers[i].path, path, strlen(path) + 1u);
        out->count++;
    }
    return VCS_PACKAGE_CAPSULE_OK;
}

static enum vcs_package_capsule_error capsule_validate(
    const struct vcs_package_capsule *capsule)
{
    if (!capsule)
        return VCS_PACKAGE_CAPSULE_ERR_NULL;
    if (capsule->count > VCS_PACKAGE_CAPSULE_MAX_HEADERS)
        return VCS_PACKAGE_CAPSULE_ERR_COUNT;
    for (size_t i = 0; i < capsule->count; i++) {
        const char *path = capsule->headers[i].path;
        size_t len = strnlen(path, sizeof(capsule->headers[i].path));
        if (len == 0 || len > VCS_PACKAGE_PATH_MAX ||
            !vcs_package_path_valid(path))
            return VCS_PACKAGE_CAPSULE_ERR_HEADER;
        if (i && strcmp(capsule->headers[i - 1u].path, path) >= 0)
            return VCS_PACKAGE_CAPSULE_ERR_ORDER;
    }
    return VCS_PACKAGE_CAPSULE_OK;
}

enum vcs_package_capsule_error vcs_package_capsule_serialize(
    const struct vcs_package_capsule *capsule, uint8_t **wire,
    size_t *wire_len)
{
    if (!wire || !wire_len)
        return VCS_PACKAGE_CAPSULE_ERR_NULL;
    *wire = NULL;
    *wire_len = 0;
    enum vcs_package_capsule_error err = capsule_validate(capsule);
    if (err != VCS_PACKAGE_CAPSULE_OK)
        return err;
    size_t total = sizeof(capsule_magic) + 2u + 2u;
    for (size_t i = 0; i < capsule->count; i++) {
        size_t len = strlen(capsule->headers[i].path);
        size_t remaining = VCS_PACKAGE_CAPSULE_MAX_WIRE_BYTES - total;
        if (remaining < 34u || len > remaining - 34u)
            return VCS_PACKAGE_CAPSULE_ERR_OVERSIZE;
        total += 34u + len;
    }
    /* Keep the fixed header allocation bound visible at the write site. */
    if (total < sizeof(capsule_magic) + 4u)
        return VCS_PACKAGE_CAPSULE_ERR_OVERSIZE;
    uint8_t *buf = zcl_malloc(total, "vcs.package.capsule.wire");
    if (!buf)
        return VCS_PACKAGE_CAPSULE_ERR_ALLOC;
    size_t off = 0;
    memcpy(buf + off, capsule_magic, sizeof(capsule_magic));
    off += sizeof(capsule_magic);
    vcs_wr_u16le(buf + off, VCS_PACKAGE_CAPSULE_VERSION); off += 2u;
    vcs_wr_u16le(buf + off, (uint16_t)capsule->count); off += 2u;
    for (size_t i = 0; i < capsule->count; i++) {
        size_t len = strlen(capsule->headers[i].path);
        vcs_wr_u16le(buf + off, (uint16_t)len); off += 2u;
        memcpy(buf + off, capsule->headers[i].path, len); off += len;
        memcpy(buf + off, capsule->headers[i].file_root, 32); off += 32u;
    }
    *wire = buf;
    *wire_len = off;
    return VCS_PACKAGE_CAPSULE_OK;
}

/* Decode one wire entry, advancing only through bytes already available. A
 * path is counted on the wire but a C string in memory, so a NUL inside it
 * would re-encode shorter than it arrived; note it for the header check. */
static bool capsule_read_header(const uint8_t *wire, size_t wire_len,
                                size_t *off, struct vcs_package_capsule *out,
                                uint16_t i, bool *nul_in_path)
{
    if (*off > wire_len || wire_len - *off < 2u)
        return false;
    uint16_t len = vcs_rd_u16le(wire + *off);
    *off += 2u;
    if (len == 0 || len > VCS_PACKAGE_PATH_MAX ||
        *off > wire_len || wire_len - *off < (size_t)len + 32u)
        return false;
    if (memchr(wire + *off, 0, len) != NULL)
        *nul_in_path = true;
    memcpy(out->headers[i].path, wire + *off, len);
    *off += len;
    memcpy(out->headers[i].file_root, wire + *off, 32);
    *off += 32u;
    out->count++;
    return true;
}

enum vcs_package_capsule_error vcs_package_capsule_parse(
    const uint8_t *wire, size_t wire_len, struct vcs_package_capsule *out)
{
    if (!wire || !out)
        return VCS_PACKAGE_CAPSULE_ERR_NULL;
    vcs_package_capsule_init(out);
    if (wire_len > VCS_PACKAGE_CAPSULE_MAX_WIRE_BYTES)
        return VCS_PACKAGE_CAPSULE_ERR_OVERSIZE;
    if (wire_len < sizeof(capsule_magic) + 4u)
        return VCS_PACKAGE_CAPSULE_ERR_TRUNCATED;
    size_t off = 0;
    if (memcmp(wire, capsule_magic, sizeof(capsule_magic)) != 0)
        return VCS_PACKAGE_CAPSULE_ERR_MAGIC;
    off += sizeof(capsule_magic);
    if (vcs_rd_u16le(wire + off) != VCS_PACKAGE_CAPSULE_VERSION)
        return VCS_PACKAGE_CAPSULE_ERR_VERSION;
    off += 2u;
    uint16_t count = vcs_rd_u16le(wire + off); off += 2u;
    if (count > VCS_PACKAGE_CAPSULE_MAX_HEADERS)
        return VCS_PACKAGE_CAPSULE_ERR_COUNT;
    bool nul_in_path = false;
    for (uint16_t i = 0; i < count; i++) {
        if (!capsule_read_header(wire, wire_len, &off, out, i, &nul_in_path))
            goto truncated;
    }
    if (off != wire_len) {
        vcs_package_capsule_init(out);
        return VCS_PACKAGE_CAPSULE_ERR_TRAILING;
    }
    enum vcs_package_capsule_error err = nul_in_path
        ? VCS_PACKAGE_CAPSULE_ERR_HEADER : capsule_validate(out);
    if (err != VCS_PACKAGE_CAPSULE_OK)
        vcs_package_capsule_init(out);
    return err;
truncated:
    vcs_package_capsule_init(out);
    return VCS_PACKAGE_CAPSULE_ERR_TRUNCATED;
}

enum vcs_package_capsule_error vcs_package_capsule_root(
    const struct vcs_package_capsule *capsule, uint8_t out[32])
{
    if (!out)
        return VCS_PACKAGE_CAPSULE_ERR_NULL;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    enum vcs_package_capsule_error err =
        vcs_package_capsule_serialize(capsule, &wire, &wire_len);
    if (err != VCS_PACKAGE_CAPSULE_OK)
        return err;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, capsule_domain, sizeof(capsule_domain));
    sha3_256_write(&sha, wire, wire_len);
    sha3_256_finalize(&sha, out);
    free(wire);
    return VCS_PACKAGE_CAPSULE_OK;
}

/* Range arithmetic precedes every dereference, including read-only inputs. */
struct capsule_pq_range { const void *ptr; size_t len; };

static bool capsule_pq_ranges(const struct capsule_pq_range *ranges, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        uintptr_t a = (uintptr_t)ranges[i].ptr;
        if (!a || ranges[i].len > UINTPTR_MAX - a)
            return false;
        for (size_t j = 0; j < i; j++) {
            uintptr_t b = (uintptr_t)ranges[j].ptr;
            if (a < b + ranges[j].len && b < a + ranges[i].len)
                return false;
        }
    }
    return true;
}

static bool capsule_pq_valid(const struct vcs_package_capsule_pq *pq)
{
    if (!pq->capsule_bytes || !pq->file_count || !pq->package_name[0])
        return false;
    bool ended = false;
    for (size_t i = 0; i < sizeof(pq->package_name); i++) {
        unsigned char c = (unsigned char)pq->package_name[i];
        if (!c) {
            ended = true;
            continue;
        }
        if (ended || !((c >= 'a' && c <= 'z') ||
                       (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                       c == '/' || c == '-'))
            return false;
    }
    return ended;
}

static const uint8_t capsule_pq_magic[8] =
    { 'Z', '2', '3', 'C', 'P', 'Q', '\r', '\n' };

static void capsule_pq_encode(const struct vcs_package_capsule_pq *pq,
                              uint8_t wire[VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES])
{
    memcpy(wire, capsule_pq_magic, 8);
    vcs_wr_u16le(wire + 8, 1);
    vcs_wr_u16le(wire + 10, ZCL_SLHDSA_ENV_SHAKE_192S);
    memcpy(wire + 12, pq->capsule_root, 32);
    memcpy(wire + 44, pq->source_root, 32);
    memcpy(wire + 76, pq->deps_merkle_root, 32);
    memcpy(wire + 108, pq->sealer_pk, 48);
    vcs_wr_u64le(wire + 156, pq->sealed_at_unix);
    vcs_wr_u64le(wire + 164, pq->capsule_bytes);
    vcs_wr_u32le(wire + 172, pq->file_count);
    vcs_wr_u32le(wire + 176, pq->capsule_flags);
    memcpy(wire + 180, pq->package_name, 64);
}

bool vcs_package_capsule_pq_sign(const struct vcs_package_capsule_pq *capsule,
    const uint8_t *sk, size_t sk_len, uint8_t *out, size_t out_cap,
    size_t *out_len)
{
    const struct capsule_pq_range ranges[] = {
        {capsule, sizeof(*capsule)}, {sk, sk_len}, {out, out_cap},
        {out_len, sizeof(*out_len)}
    };
    if (!capsule_pq_ranges(ranges, 4) ||
        sk_len != VCS_PACKAGE_CAPSULE_PQ_SECRET_KEY_BYTES ||
        out_cap < VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES || !capsule_pq_valid(capsule))
        return false;
    uint8_t wire[VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES];
    capsule_pq_encode(capsule, wire);
    size_t signature_len = 0;
    if (!zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_PACKAGE_CAPSULE_PQ_DOMAIN, wire,
            VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES, sk, sk_len,
            wire + VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES,
            VCS_PACKAGE_CAPSULE_PQ_SIGNATURE_BYTES, &signature_len) ||
        signature_len != VCS_PACKAGE_CAPSULE_PQ_SIGNATURE_BYTES ||
        !zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_PACKAGE_CAPSULE_PQ_DOMAIN, wire,
            VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES, capsule->sealer_pk, 48,
            wire + VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES, signature_len))
        return false;
    memcpy(out, wire, sizeof(wire));
    *out_len = sizeof(wire);
    return true;
}

bool vcs_package_capsule_pq_verify(const uint8_t *wire, size_t wire_len,
    const uint8_t *expected_sealer_pk, struct vcs_package_capsule_pq *out)
{
    struct capsule_pq_range ranges[] = {
        {wire, wire_len}, {out, sizeof(*out)}, {expected_sealer_pk, 48}
    };
    if (!capsule_pq_ranges(ranges, expected_sealer_pk ? 3 : 2) ||
        wire_len != VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES ||
        memcmp(wire, capsule_pq_magic, 8) || vcs_rd_u16le(wire + 8) != 1 ||
        vcs_rd_u16le(wire + 10) != ZCL_SLHDSA_ENV_SHAKE_192S)
        return false;
    if (expected_sealer_pk && memcmp(wire + 108, expected_sealer_pk, 48))
        return false;
    struct vcs_package_capsule_pq pq = {0};
    memcpy(pq.capsule_root, wire + 12, 32);
    memcpy(pq.source_root, wire + 44, 32);
    memcpy(pq.deps_merkle_root, wire + 76, 32);
    memcpy(pq.sealer_pk, wire + 108, 48);
    pq.sealed_at_unix = vcs_rd_u64le(wire + 156);
    pq.capsule_bytes = vcs_rd_u64le(wire + 164);
    pq.file_count = vcs_rd_u32le(wire + 172);
    pq.capsule_flags = vcs_rd_u32le(wire + 176);
    memcpy(pq.package_name, wire + 180, 64);
    if (!capsule_pq_valid(&pq) ||
        !zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_PACKAGE_CAPSULE_PQ_DOMAIN, wire,
            VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES, pq.sealer_pk, 48,
            wire + VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES,
            VCS_PACKAGE_CAPSULE_PQ_SIGNATURE_BYTES))
        return false;
    memcpy(pq.signature, wire + VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES,
           sizeof(pq.signature));
    *out = pq;
    return true;
}

bool vcs_package_capsule_pq_matches_capsule(const struct vcs_package_capsule_pq *pq,
    const struct vcs_package_capsule *capsule)
{
    const struct capsule_pq_range ranges[] = {
        {pq, sizeof(*pq)}, {capsule, sizeof(*capsule)}
    };
    if (!capsule_pq_ranges(ranges, 2) || !capsule_pq_valid(pq) ||
        capsule_validate(capsule) != VCS_PACKAGE_CAPSULE_OK)
        return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, capsule_domain, sizeof(capsule_domain));
    sha3_256_write(&sha, capsule_magic, sizeof(capsule_magic));
    uint8_t fixed[4];
    vcs_wr_u16le(fixed, VCS_PACKAGE_CAPSULE_VERSION);
    vcs_wr_u16le(fixed + 2, (uint16_t)capsule->count);
    sha3_256_write(&sha, fixed, sizeof(fixed));
    size_t total = sizeof(capsule_magic) + sizeof(fixed);
    for (size_t i = 0; i < capsule->count; i++) {
        size_t len = strlen(capsule->headers[i].path);
        if (total > VCS_PACKAGE_CAPSULE_MAX_WIRE_BYTES - 34u ||
            len > VCS_PACKAGE_CAPSULE_MAX_WIRE_BYTES - total - 34u)
            return false;
        vcs_wr_u16le(fixed, (uint16_t)len);
        sha3_256_write(&sha, fixed, 2);
        sha3_256_write(&sha, (const uint8_t *)capsule->headers[i].path, len);
        sha3_256_write(&sha, capsule->headers[i].file_root, 32);
        total += len + 34u;
    }
    uint8_t root[32];
    sha3_256_finalize(&sha, root);
    return pq->capsule_bytes == total && !memcmp(pq->capsule_root, root, 32);
}
