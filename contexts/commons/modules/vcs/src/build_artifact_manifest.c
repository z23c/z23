/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Codec and verifier for chunked build-object CAS manifests,
 *          plus an allocation-free SLH-DSA-SHAKE-192s signed envelope. */

#include "vcs/build_artifact_manifest.h"

#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void bam_put_u32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8U * i));
}

static void bam_put_u64(uint8_t *p, uint64_t value)
{
    for (unsigned i = 0; i < 8; i++) p[i] = (uint8_t)(value >> (8U * i));
}

static uint32_t bam_get_u32(const uint8_t *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; i++) value |= (uint32_t)p[i] << (8U * i);
    return value;
}

static uint64_t bam_get_u64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++) value |= (uint64_t)p[i] << (8U * i);
    return value;
}

bool vcs_build_artifact_manifest_v1_valid(
    const struct vcs_build_artifact_manifest_v1 *manifest)
{
    if (!manifest || manifest->total_bytes == 0 ||
        manifest->total_bytes > VCS_BUILD_ARTIFACT_MAX_BYTES ||
        manifest->chunk_bytes == 0 ||
        manifest->chunk_bytes > VCS_BUILD_ARTIFACT_CHUNK_BYTES ||
        manifest->chunk_count == 0 ||
        manifest->chunk_count > VCS_BUILD_ARTIFACT_MAX_CHUNKS)
        return false;
    uint64_t expected = (manifest->total_bytes + manifest->chunk_bytes - 1) /
                        manifest->chunk_bytes;
    return expected == manifest->chunk_count;
}

bool vcs_build_artifact_manifest_v1_root(
    const struct vcs_build_artifact_manifest_v1 *manifest, uint8_t out[32])
{
    if (vcs_build_artifact_manifest_v1_valid(manifest) == false || !out)
        return false;
    static const char domain[] = "zcl.build_artifact_manifest.v1";
    uint8_t numbers[16];
    bam_put_u64(numbers, manifest->total_bytes);
    bam_put_u32(numbers + 8, manifest->chunk_bytes);
    bam_put_u32(numbers + 12, manifest->chunk_count);
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, manifest->action_sha3, 32);
    sha3_256_write(&sha, numbers, sizeof(numbers));
    sha3_256_write(&sha, &manifest->chunk_sha3[0][0],
                   (size_t)manifest->chunk_count * 32u);
    sha3_256_finalize(&sha, out);
    return true;
}

bool vcs_build_artifact_manifest_v1_serialize(
    const struct vcs_build_artifact_manifest_v1 *manifest,
    uint8_t *wire, size_t wire_cap, size_t *wire_len)
{
    if (vcs_build_artifact_manifest_v1_valid(manifest) == false || !wire ||
        !wire_len)
        return false;
    size_t need = 54u + (size_t)manifest->chunk_count * 32u;
    if (wire_cap < need) return false;
    memcpy(wire, "ZBAM", 4); wire[4] = 1; wire[5] = 0;
    memcpy(wire + 6, manifest->action_sha3, 32);
    bam_put_u64(wire + 38, manifest->total_bytes);
    bam_put_u32(wire + 46, manifest->chunk_bytes);
    bam_put_u32(wire + 50, manifest->chunk_count);
    memcpy(wire + 54, manifest->chunk_sha3,
           (size_t)manifest->chunk_count * 32u);
    *wire_len = need;
    return true;
}

bool vcs_build_artifact_manifest_v1_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_build_artifact_manifest_v1 *out)
{
    if (!wire || !out || wire_len < 54 || memcmp(wire, "ZBAM", 4) != 0 ||
        wire[4] != 1 || wire[5] != 0)
        return false;
    uint32_t count = bam_get_u32(wire + 50);
    if (count > VCS_BUILD_ARTIFACT_MAX_CHUNKS ||
        wire_len != 54u + (size_t)count * 32u)
        return false;
    memset(out, 0, sizeof(*out));
    memcpy(out->action_sha3, wire + 6, 32);
    out->total_bytes = bam_get_u64(wire + 38);
    out->chunk_bytes = bam_get_u32(wire + 46);
    out->chunk_count = count;
    memcpy(out->chunk_sha3, wire + 54, (size_t)count * 32u);
    return vcs_build_artifact_manifest_v1_valid(out);
}

bool vcs_build_artifact_manifest_v1_verify_chunk(
    const struct vcs_build_artifact_manifest_v1 *manifest, uint32_t index,
    const uint8_t *bytes, size_t length)
{
    if (vcs_build_artifact_manifest_v1_valid(manifest) == false ||
        index >= manifest->chunk_count || !bytes)
        return false;
    uint64_t offset = (uint64_t)index * manifest->chunk_bytes;
    uint64_t remaining = manifest->total_bytes - offset;
    size_t expected = remaining < manifest->chunk_bytes
        ? (size_t)remaining : (size_t)manifest->chunk_bytes;
    if (length != expected) return false;
    uint8_t digest[32];
    sha3_256(bytes, length, digest);
    return memcmp(digest, manifest->chunk_sha3[index], 32) == 0;
}

static_assert(VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
              "builder key is SLH-DSA-SHAKE-192s");
static_assert(VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
              "builder secret is SLH-DSA-SHAKE-192s");
static_assert(VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
              "envelope signature is SLH-DSA-SHAKE-192s");
static_assert(VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN ==
                  2u * VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN,
              "public key occupies the secret tail");
static_assert(VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN == 296u, "packed body");
static_assert(VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN ==
                  8u + 296u + 16224u,
              "wire is header, body, signature");
static_assert(sizeof(struct vcs_build_artifact_manifest_pq) ==
                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN +
                      VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN,
              "in-memory envelope has no interior padding");
static_assert(sizeof(VCS_BUILD_ARTIFACT_MANIFEST_PQ_DOMAIN) == 42, "domain");

static const uint8_t bam_pq_magic[VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN] = {
    'Z', 'B', 'A', 'M', 'P', 'Q', 1, 0
};

static bool bam_span_wraps(const void *p, size_t n)
{
    uintptr_t addr;
    if (n == 0) return false;
    if (p == NULL) return true;
    addr = (uintptr_t)p;
    return addr > UINTPTR_MAX - n;
}

static bool bam_overlap(const void *a, size_t a_len, const void *b, size_t b_len)
{
    uintptr_t left;
    uintptr_t right;
    if (a_len == 0 || b_len == 0) return false;
    if (a == NULL || b == NULL) return false;
    if (bam_span_wraps(a, a_len) || bam_span_wraps(b, b_len)) return true;
    left = (uintptr_t)a;
    right = (uintptr_t)b;
    if (left <= right) return right - left < a_len;
    return left - right < b_len;
}

static bool bam_find_nul(const char *text, size_t cap, size_t *at)
{
    size_t i = 0;
    for (; i < cap; i++) {
        if (text[i] == '\0') {
            *at = i;
            return i != 0;
        }
    }
    return false;
}

static bool bam_zero_tail(const char *text, size_t cap, size_t nul_at)
{
    size_t j = nul_at + 1;
    for (; j < cap; j++)
        if (text[j] != '\0') return false;
    return true;
}

static bool bam_padded(const char *text, size_t cap)
{
    size_t at = 0;
    if (bam_find_nul(text, cap, &at) == false) return false;
    return bam_zero_tail(text, cap, at);
}

static bool bam_text_byte(unsigned char c, int name)
{
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    if (c == '_' || c == '-') return true;
    if (name != 0 && (c == '.' || c == '/')) return true;
    return false;
}

static bool bam_text_chars(const char *text, int name)
{
    size_t i = 0;
    for (; text[i] != '\0'; i++)
        if (bam_text_byte((unsigned char)text[i], name) == false) return false;
    return true;
}

static bool bam_hyphen_separated(const char *text)
{
    bool prev_hyphen = true;
    bool saw_hyphen = false;
    size_t i = 0;
    for (; text[i] != '\0'; i++) {
        bool hyphen = text[i] == '-';
        if (hyphen && prev_hyphen) return false;
        if (hyphen) saw_hyphen = true;
        prev_hyphen = hyphen;
    }
    if (prev_hyphen) return false;
    return saw_hyphen;
}

static bool bam_triple_ok(const char *text)
{
    if (bam_padded(text, VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN) == false)
        return false;
    if (bam_text_chars(text, 0) == false) return false;
    return bam_hyphen_separated(text);
}

static bool bam_name_ok(const char *text)
{
    if (bam_padded(text, VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN) == false)
        return false;
    return bam_text_chars(text, 1);
}

static bool bam_fields_ok(const struct vcs_build_artifact_manifest_pq *manifest)
{
    if (manifest == NULL) return false;
    if (manifest->binary_bytes == 0 || manifest->entry_count == 0) return false;
    if (bam_triple_ok(manifest->target_triple) == false) return false;
    return bam_name_ok(manifest->artifact_name);
}

static bool bam_encode(const struct vcs_build_artifact_manifest_pq *manifest,
                       uint8_t body[VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN])
{
    uint8_t *p = body;
    if (bam_fields_ok(manifest) == false) return false;
    if (zcl_slhdsa_envelope_domain_valid(VCS_BUILD_ARTIFACT_MANIFEST_PQ_DOMAIN) ==
        false)
        return false;
    memcpy(p, manifest->manifest_root, 32); p += 32;
    memcpy(p, manifest->binary_sha3, 32); p += 32;
    memcpy(p, manifest->source_root, 32); p += 32;
    memcpy(p, manifest->builder_pk, VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN);
    p += VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN;
    zcl_write_u64_le(p, manifest->built_at_unix); p += 8;
    zcl_write_u64_le(p, manifest->binary_bytes); p += 8;
    zcl_write_u32_le(p, manifest->entry_count); p += 4;
    zcl_write_u32_le(p, manifest->manifest_flags); p += 4;
    memcpy(p, manifest->target_triple, VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN);
    p += VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN;
    memcpy(p, manifest->artifact_name, VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN);
    return true;
}

static bool bam_decode(const uint8_t body[VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN],
                       struct vcs_build_artifact_manifest_pq *manifest)
{
    const uint8_t *p = body;
    memset(manifest, 0, sizeof(*manifest));
    memcpy(manifest->manifest_root, p, 32); p += 32;
    memcpy(manifest->binary_sha3, p, 32); p += 32;
    memcpy(manifest->source_root, p, 32); p += 32;
    memcpy(manifest->builder_pk, p, VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN);
    p += VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN;
    manifest->built_at_unix = zcl_read_u64_le(p); p += 8;
    manifest->binary_bytes = zcl_read_u64_le(p); p += 8;
    manifest->entry_count = zcl_read_u32_le(p); p += 4;
    manifest->manifest_flags = zcl_read_u32_le(p); p += 4;
    memcpy(manifest->target_triple, p, VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN);
    p += VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN;
    memcpy(manifest->artifact_name, p, VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN);
    return bam_fields_ok(manifest);
}

static bool bam_sign_missing(const struct vcs_build_artifact_manifest_pq *manifest,
                             const uint8_t *secret_key, uint8_t *out,
                             size_t *out_len)
{
    if (manifest == NULL || secret_key == NULL || out == NULL || out_len == NULL)
        return true;
    return false;
}

static bool bam_sign_aliased(const struct vcs_build_artifact_manifest_pq *manifest,
                             const uint8_t *secret_key, size_t secret_key_len,
                             uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (bam_span_wraps(manifest, sizeof(*manifest)) ||
        bam_span_wraps(secret_key, secret_key_len))
        return true;
    if (bam_span_wraps(out, out_cap) || bam_span_wraps(out_len, sizeof(*out_len)))
        return true;
    if (bam_overlap(manifest, sizeof(*manifest), secret_key, secret_key_len))
        return true;
    if (bam_overlap(manifest, sizeof(*manifest), out, out_cap)) return true;
    if (bam_overlap(manifest, sizeof(*manifest), out_len, sizeof(*out_len)))
        return true;
    if (bam_overlap(secret_key, secret_key_len, out, out_cap)) return true;
    if (bam_overlap(secret_key, secret_key_len, out_len, sizeof(*out_len)))
        return true;
    return bam_overlap(out, out_cap, out_len, sizeof(*out_len));
}

static bool bam_pk_bound(const uint8_t *secret_key, const uint8_t pk[48])
{
    return memcmp(secret_key + VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN, pk,
                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN) == 0;
}

static void bam_emit(uint8_t *out, const uint8_t *body, const uint8_t *sig,
                     size_t *out_len)
{
    memcpy(out, bam_pq_magic, VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN);
    memcpy(out + VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN, body,
           VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN);
    memcpy(out + VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN +
               VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN,
           sig, VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN);
    *out_len = VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN;
}

static bool bam_sign_write(const struct vcs_build_artifact_manifest_pq *manifest,
                           const uint8_t *secret_key, size_t secret_key_len,
                           uint8_t *out, size_t *out_len)
{
    uint8_t body[VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN];
    uint8_t sig[VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN];
    size_t sig_len = 0;
    bool encoded;
    memset(body, 0, sizeof(body));
    memset(sig, 0, sizeof(sig));
    encoded = bam_encode(manifest, body);
    bool signed_ok = false;
    bool verified = false;
    if (encoded)
        signed_ok = zcl_slhdsa_envelope_sign(
            ZCL_SLHDSA_ENV_SHAKE_192S, VCS_BUILD_ARTIFACT_MANIFEST_PQ_DOMAIN,
            body, sizeof(body), secret_key, secret_key_len, sig, sizeof(sig),
            &sig_len);
    if (signed_ok)
        verified = zcl_slhdsa_envelope_verify(
            ZCL_SLHDSA_ENV_SHAKE_192S, VCS_BUILD_ARTIFACT_MANIFEST_PQ_DOMAIN,
            body, sizeof(body), manifest->builder_pk,
            VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN, sig, sig_len);
    if (verified) bam_emit(out, body, sig, out_len);
    memory_cleanse(body, sizeof(body));
    memory_cleanse(sig, sizeof(sig));
    return verified;
}

bool vcs_build_artifact_manifest_pq_sign(
    const struct vcs_build_artifact_manifest_pq *manifest,
    const uint8_t *secret_key, size_t secret_key_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (bam_sign_missing(manifest, secret_key, out, out_len)) return false;
    if (bam_sign_aliased(manifest, secret_key, secret_key_len, out, out_cap,
                         out_len))
        return false;
    *out_len = 0;
    if (secret_key_len != (size_t)VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN)
        return false;
    if (out_cap < (size_t)VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN) return false;
    if (bam_fields_ok(manifest) == false) return false;
    if (bam_pk_bound(secret_key, manifest->builder_pk) == false) return false;
    return bam_sign_write(manifest, secret_key, secret_key_len, out, out_len);
}

static bool bam_verify_aliased(const uint8_t *wire, size_t wire_len,
                               const uint8_t *pin, size_t pin_len,
                               const struct vcs_build_artifact_manifest_pq *out)
{
    size_t pin_span = 0;
    if (pin != NULL) pin_span = pin_len;
    if (bam_span_wraps(wire, wire_len) || bam_span_wraps(out, sizeof(*out)))
        return true;
    if (pin != NULL && bam_span_wraps(pin, pin_len)) return true;
    if (bam_overlap(wire, wire_len, out, sizeof(*out))) return true;
    if (bam_overlap(wire, wire_len, pin, pin_span)) return true;
    return bam_overlap(out, sizeof(*out), pin, pin_span);
}

static bool bam_pin_ok(const uint8_t *pin, size_t pin_len, const uint8_t pk[48])
{
    if (pin == NULL) return pin_len == 0;
    if (pin_len != (size_t)VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN) return false;
    return memcmp(pin, pk, VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN) == 0;
}

static bool bam_open_wire(const uint8_t *wire, size_t wire_len,
                          struct vcs_build_artifact_manifest_pq *parsed)
{
    bool decoded;
    if (wire_len != (size_t)VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN) return false;
    if (memcmp(wire, bam_pq_magic, VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN) != 0)
        return false;
    decoded = bam_decode(wire + VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN, parsed);
    if (decoded)
        memcpy(parsed->signature,
               wire + VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN +
                   VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN,
               VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN);
    return decoded;
}

static bool bam_verify_sig(const uint8_t *wire,
                           const struct vcs_build_artifact_manifest_pq *parsed)
{
    uint8_t body[VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN];
    bool encoded;
    memset(body, 0, sizeof(body));
    encoded = bam_encode(parsed, body);
    bool same = false;
    bool ok = false;
    if (encoded)
        same = memcmp(body, wire + VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN,
                      VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN) == 0;
    if (same)
        ok = zcl_slhdsa_envelope_verify(
            ZCL_SLHDSA_ENV_SHAKE_192S, VCS_BUILD_ARTIFACT_MANIFEST_PQ_DOMAIN,
            body, sizeof(body), parsed->builder_pk,
            VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN, parsed->signature,
            VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN);
    memory_cleanse(body, sizeof(body));
    return ok;
}

bool vcs_build_artifact_manifest_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t *builder_pin, size_t builder_pin_len,
    struct vcs_build_artifact_manifest_pq *out)
{
    struct vcs_build_artifact_manifest_pq parsed;
    bool opened;
    bool pinned = false;
    bool verified = false;
    if (wire == NULL || out == NULL) return false;
    if (bam_verify_aliased(wire, wire_len, builder_pin, builder_pin_len, out))
        return false;
    memset(&parsed, 0, sizeof(parsed));
    opened = bam_open_wire(wire, wire_len, &parsed);
    if (opened) pinned = bam_pin_ok(builder_pin, builder_pin_len, parsed.builder_pk);
    if (pinned) verified = bam_verify_sig(wire, &parsed);
    if (verified) *out = parsed;
    memory_cleanse(&parsed, sizeof(parsed));
    return verified;
}

static bool bam_measure_name(const char *text, size_t *n)
{
    size_t i = 0;
    uintptr_t base = (uintptr_t)text;
    for (; i < VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN; i++) {
        if (base > UINTPTR_MAX - i) return false;
        if (text[i] == '\0') {
            *n = i + 1;
            return i != 0;
        }
    }
    *n = VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN;
    return false;
}

static bool bam_match_args_bad(
    const struct vcs_build_artifact_manifest_pq *manifest,
    const uint8_t manifest_root[32], const uint8_t *artifact,
    size_t artifact_len, const char *artifact_name)
{
    if (manifest == NULL || manifest_root == NULL || artifact_name == NULL)
        return true;
    if (artifact == NULL && artifact_len != 0) return true;
    if (bam_span_wraps(manifest, sizeof(*manifest))) return true;
    if (bam_span_wraps(manifest_root, 32)) return true;
    if (artifact_len != 0 && bam_span_wraps(artifact, artifact_len)) return true;
    if (bam_span_wraps(artifact_name, VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN))
        return true;
    return false;
}

static bool bam_match_overlap(
    const struct vcs_build_artifact_manifest_pq *manifest,
    const uint8_t manifest_root[32], const uint8_t *artifact,
    size_t artifact_len, const char *artifact_name, size_t name_n)
{
    if (bam_overlap(manifest, sizeof(*manifest), manifest_root, 32)) return true;
    if (bam_overlap(manifest, sizeof(*manifest), artifact, artifact_len))
        return true;
    if (bam_overlap(manifest, sizeof(*manifest), artifact_name, name_n))
        return true;
    if (bam_overlap(manifest_root, 32, artifact, artifact_len)) return true;
    if (bam_overlap(manifest_root, 32, artifact_name, name_n)) return true;
    return bam_overlap(artifact, artifact_len, artifact_name, name_n);
}

static bool bam_match_identity(
    const struct vcs_build_artifact_manifest_pq *manifest,
    const uint8_t manifest_root[32], const uint8_t *artifact, size_t n,
    const char *artifact_name)
{
    uint8_t digest[32];
    bool same;
    if (bam_fields_ok(manifest) == false) return false;
    if (artifact == NULL || n == 0) return false;
    if ((uint64_t)n != manifest->binary_bytes) return false;
    if (memcmp(manifest_root, manifest->manifest_root, 32) != 0) return false;
    if (strcmp(artifact_name, manifest->artifact_name) != 0) return false;
    sha3_256(artifact, n, digest);
    same = memcmp(digest, manifest->binary_sha3, 32) == 0;
    memory_cleanse(digest, sizeof(digest));
    return same;
}

bool vcs_build_artifact_manifest_pq_matches_artifact(
    const struct vcs_build_artifact_manifest_pq *manifest,
    const uint8_t manifest_root[32],
    const uint8_t *artifact, size_t artifact_len,
    const char *artifact_name)
{
    size_t name_n = 0;
    bool named;
    if (bam_match_args_bad(manifest, manifest_root, artifact, artifact_len,
                           artifact_name))
        return false;
    named = bam_measure_name(artifact_name, &name_n);
    if (bam_match_overlap(manifest, manifest_root, artifact, artifact_len,
                          artifact_name, name_n))
        return false;
    if (named == false) return false;
    return bam_match_identity(manifest, manifest_root, artifact, artifact_len,
                              artifact_name);
}
