/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: real-key package release authentication and refusal boundaries. */
#include "vcs/package_release_pq.h"
#include "slhdsa/slhdsa_envelope.h"
#include "base/cleanse.h"
#include "../../../contexts/commons/services/src/package_lifecycle_internal.h"
#include "platform/temp_directory.h"
#include "vcs/package_reproduce_pq.h"
#include <stdio.h>
#include <string.h>
#define PQ_CHECK(e) do { if (!(e)) { fprintf(stderr, "package_release_pq:%d: %s\n", __LINE__, #e); return 1; } } while (0)
static bool rpq_random(void *ctx, uint8_t *out, size_t n)
{
    uint8_t *counter = ctx;
    for (size_t i = 0; i < n; ++i) out[i] = ++*counter;
    return true;
}
static int rpq_boundaries(const struct vcs_package_release_pq *good,
    uint8_t *wire, size_t n)
{
    struct vcs_package_release_pq out, bad = *good;
    size_t len = 9;
    PQ_CHECK(!vcs_package_release_pq_encode(NULL, wire, 0, &len));
    PQ_CHECK(!vcs_package_release_pq_decode(NULL, n, &out));
    PQ_CHECK(!vcs_package_release_pq_encode(good, wire, n, NULL));
    PQ_CHECK(!vcs_package_release_pq_encode(good, wire, 1, &len) && !len);
    PQ_CHECK(!vcs_package_release_pq_decode(wire, 1, &out));
    memset(bad.package_name, 'x', sizeof bad.package_name);
    PQ_CHECK(!vcs_package_release_pq_encode(&bad, wire, VCS_RELEASE_PQ_WIRE_MAX, &len));
    bad = *good;
    strcpy(bad.version, "a b");
    PQ_CHECK(!vcs_package_release_pq_encode(&bad, wire, VCS_RELEASE_PQ_WIRE_MAX, &len));
    bad = *good;
    bad.released_at = 0;
    PQ_CHECK(!vcs_package_release_pq_encode(&bad, wire, VCS_RELEASE_PQ_WIRE_MAX, &len));
    bad = *good;
    memset(bad.source_manifest_root, 0, 32);
    PQ_CHECK(!vcs_package_release_pq_encode(&bad, wire, VCS_RELEASE_PQ_WIRE_MAX, &len));
    return 0;
}
static int rpq_policy_arguments(const uint8_t *wire, size_t n,
    const struct vcs_release_pq_policy *policy)
{
    struct vcs_package_release_pq out;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, NULL, &out));
    struct vcs_release_pq_policy p = *policy;
    p.source_manifest_root = NULL;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    p = *policy;
    p.dependency_lock_root = NULL;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    p = *policy;
    p.pin_count = 0;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    return 0;
}
static int rpq_authenticated(uint8_t *wire, size_t n,
    const struct vcs_package_release_pq *m)
{
    struct vcs_release_pq_pin pins[2] = {0};
    memcpy(pins[0].publisher_pk, m->publisher_pk, VCS_RELEASE_PQ_PK_BYTES);
    pins[1] = pins[0];
    struct vcs_release_pq_policy p = {pins, 1, m->source_manifest_root,
                                     m->dependency_lock_root};
    struct vcs_package_release_pq out = {0};
    PQ_CHECK(vcs_package_release_pq_decode(wire, n, &out));
    PQ_CHECK(!strcmp(out.package_name, m->package_name));
    PQ_CHECK(!strcmp(out.version, m->version));
    PQ_CHECK(out.released_at == m->released_at);
    PQ_CHECK(!memcmp(out.publisher_pk, m->publisher_pk, VCS_RELEASE_PQ_PK_BYTES));
    PQ_CHECK(vcs_package_release_pq_verify(wire, n, &p, &out));
    uint8_t encoded[VCS_RELEASE_PQ_PAYLOAD_MAX];
    size_t body;
    PQ_CHECK(vcs_package_release_pq_encode(&out, encoded, sizeof encoded, &body));
    PQ_CHECK(body == n - VCS_RELEASE_PQ_SIG_BYTES && !memcmp(encoded, wire, body));
    return 0;
}
static int rpq_tamper(uint8_t *wire, size_t n,
    const struct vcs_package_release_pq *m,
    const struct vcs_release_pq_policy *policy)
{
    struct vcs_package_release_pq out;
    struct vcs_release_pq_policy p = *policy;
    /* Mutate each claim and the signature independently. */
    size_t name_len = strlen(m->package_name), ver_len = strlen(m->version);
    size_t roots = 12 + name_len + ver_len;
    size_t offsets[] = {10, 12 + name_len, roots, roots + 32,
                        roots + 64, roots + 72, n - 1};
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        wire[offsets[i]] ^= 1;
        PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
        wire[offsets[i]] ^= 1;
    }
    wire[8] = 0xff;
    PQ_CHECK(!vcs_package_release_pq_decode(wire, n, &out));
    wire[8] = (uint8_t)name_len;
    wire[10] = 0;
    PQ_CHECK(!vcs_package_release_pq_decode(wire, n, &out));
    wire[10] = (uint8_t)m->package_name[0];
    wire[n] = 0;
    PQ_CHECK(!vcs_package_release_pq_decode(wire, n + 1, &out));
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n - 1, &p, &out));
    for (size_t i = 0; i < 8; ++i) {
        wire[i] ^= 1;
        PQ_CHECK(!vcs_package_release_pq_decode(wire, n, &out));
        wire[i] ^= 1;
    }
    return 0;
}
static int rpq_pins(uint8_t *wire, size_t n,
    const struct vcs_release_pq_policy *policy)
{
    struct vcs_package_release_pq out;
    struct vcs_release_pq_pin pins[2] = {policy->pins[0], policy->pins[0]};
    struct vcs_release_pq_policy p = *policy;
    p.pins = pins;
    pins[0].publisher_pk[0] ^= 1;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    pins[0] = pins[1];
    pins[0].revoked = true;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    p.pin_count = 2;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    pins[0].revoked = false;
    pins[1].revoked = true;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    p.pin_count = 1;
    return 0;
}
static int rpq_roots_domain(uint8_t *wire, size_t n,
    const struct vcs_package_release_pq *m, const uint8_t *sk,
    const struct vcs_release_pq_policy *policy)
{
    struct vcs_package_release_pq out;
    struct vcs_release_pq_policy p = *policy;
    size_t body = n - VCS_RELEASE_PQ_SIG_BYTES;
    uint8_t wrong[32] = {9};
    p.source_manifest_root = wrong;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    p.source_manifest_root = m->source_manifest_root;
    p.dependency_lock_root = wrong;
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    p.dependency_lock_root = m->dependency_lock_root;
    size_t sig_len;
    PQ_CHECK(zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.commons.package_release.other.v1", wire, body, sk,
        VCS_RELEASE_PQ_SK_BYTES, wire + body, VCS_RELEASE_PQ_SIG_BYTES, &sig_len));
    PQ_CHECK(!vcs_package_release_pq_verify(wire, n, &p, &out));
    return 0;
}
static int rpq_cases(const uint8_t *pk, const uint8_t *sk)
{
    uint8_t wire[VCS_RELEASE_PQ_WIRE_MAX + 1];
    struct vcs_package_release_pq m = {.package_name = "publisher/package",
        .version = "1.2.3-rc.1+build", .released_at = UINT64_C(0x0102030405060708),
        .source_manifest_root = {1}, .dependency_lock_root = {2}};
    memcpy(m.publisher_pk, pk, VCS_RELEASE_PQ_PK_BYTES);
    size_t n = 8;
    PQ_CHECK(!vcs_package_release_pq_sign(&m, sk, VCS_RELEASE_PQ_SK_BYTES, wire, 1, &n) && !n);
    PQ_CHECK(!vcs_package_release_pq_sign(&m, sk, VCS_RELEASE_PQ_SK_BYTES - 1, wire, sizeof wire, &n) && !n);
    m.publisher_pk[0] ^= 1;
    PQ_CHECK(!vcs_package_release_pq_sign(&m, sk, VCS_RELEASE_PQ_SK_BYTES, wire, sizeof wire, &n));
    m.publisher_pk[0] ^= 1;
    PQ_CHECK(vcs_package_release_pq_sign(&m, sk, VCS_RELEASE_PQ_SK_BYTES, wire, sizeof wire, &n));
    struct vcs_release_pq_pin pin = {0};
    memcpy(pin.publisher_pk, pk, VCS_RELEASE_PQ_PK_BYTES);
    struct vcs_release_pq_policy policy = {&pin, 1, m.source_manifest_root, m.dependency_lock_root};
    int result = rpq_authenticated(wire, n, &m) ||
        rpq_tamper(wire, n, &m, &policy) || rpq_pins(wire, n, &policy) ||
        rpq_policy_arguments(wire, n, &policy) ||
        rpq_roots_domain(wire, n, &m, sk, &policy) ||
        rpq_boundaries(&m, wire, n);
    return result;
}
static int rpq_lifecycle(const uint8_t pk[48], const uint8_t sk[96])
{
    char temp[PLATFORM_TEMP_PATH_MAX];
    PQ_CHECK(platform_temp_directory_create("z23-pq-policy-", temp, sizeof(temp)));
    struct pkgl_ctx ctx = {0};
    PQ_CHECK(snprintf(ctx.zcode_dir, sizeof(ctx.zcode_dir), "%s", temp) > 0);
    char path[PKGL_PATH_MAX], rule[64];
    uint8_t root[32] = {1};
    PQ_CHECK(pkgl_verify_pq_release(&ctx, root, rule, sizeof(rule)).ok);
    PQ_CHECK(pkgl_join(&ctx, "pq/reproductions", path, sizeof(path)).ok);
    PQ_CHECK(pkgl_mkdir_p(path).ok);
    PQ_CHECK(pkgl_join(&ctx, "pq/required", path, sizeof(path)).ok);
    PQ_CHECK(pkgl_write_atomic(path, (const uint8_t *)"1", 1).ok);
    PQ_CHECK(!pkgl_verify_pq_release(&ctx, root, rule, sizeof(rule)).ok);
    PQ_CHECK(!strcmp(rule, "pq-release-invalid"));
    PQ_CHECK(pkgl_join(&ctx, "pq/reproducer.pk", path, sizeof(path)).ok);
    PQ_CHECK(pkgl_write_atomic(path, pk, 48).ok);
    PQ_CHECK(pkgl_join(&ctx, "pq/reproducer.sk", path, sizeof(path)).ok);
    PQ_CHECK(pkgl_write_atomic(path, sk, 96).ok);
    uint8_t builder[48]; memcpy(builder, pk, sizeof(builder)); builder[0] ^= 1;
    PQ_CHECK(pkgl_join(&ctx, "pq/builder.pk", path, sizeof(path)).ok);
    PQ_CHECK(pkgl_write_atomic(path, builder, sizeof(builder)).ok);
    PQ_CHECK(pkgl_join(&ctx, "pq/reproduce-sign", path, sizeof(path)).ok);
    PQ_CHECK(pkgl_write_atomic(path, (const uint8_t *)"1", 1).ok);
    struct vcs_package_build_receipt receipt = {.package_root = {1},
        .recipe_root = {2}, .output_count = 1,
        .outputs = {{.sha3 = {3}, .bytes = 7}}};
    PQ_CHECK(pkgl_verify_pq_reproduction(&ctx, &receipt, "publisher/package").ok);
    PQ_CHECK(pkgl_rm_rf(path).ok);
    PQ_CHECK(pkgl_verify_pq_reproduction(&ctx, &receipt, "publisher/package").ok);
    PQ_CHECK(pkgl_write_atomic(path, (const uint8_t *)"1", 1).ok);
    receipt.outputs[0].sha3[0] ^= 1;
    PQ_CHECK(!pkgl_verify_pq_reproduction(&ctx, &receipt, "publisher/package").ok);
    receipt.outputs[0].sha3[0] ^= 1;
    PQ_CHECK(pkgl_verify_pq_reproduction(&ctx, &receipt, "publisher/package").ok);
    PQ_CHECK(!pkgl_verify_pq_reproduction(&ctx, &receipt, "other/package").ok);
    PQ_CHECK(pkgl_join(&ctx, "pq/builder.pk", path, sizeof(path)).ok);
    PQ_CHECK(pkgl_write_atomic(path, pk, 48).ok);
    PQ_CHECK(!pkgl_verify_pq_reproduction(&ctx, &receipt, "publisher/package").ok);
    receipt.output_count = 2;
    PQ_CHECK(!pkgl_verify_pq_reproduction(&ctx, &receipt, "publisher/package").ok);
    PQ_CHECK(pkgl_join(&ctx, "pq/required", path, sizeof(path)).ok);
    PQ_CHECK(pkgl_rm_rf(path).ok);
    receipt.output_count = 1;
    PQ_CHECK(!pkgl_verify_pq_reproduction(&ctx, &receipt, "publisher/package").ok);
    PQ_CHECK(pkgl_rm_rf(temp).ok);
    return 0;
}

int test_package_release_pq(void)
{
    uint8_t pk[VCS_RELEASE_PQ_PK_BYTES], sk[VCS_RELEASE_PQ_SK_BYTES], counter = 0;
    enum zcl_slhdsa_status st = zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S,
        rpq_random, &counter, pk, sizeof pk, sk, sizeof sk);
    int result = st == ZCL_SLHDSA_OK ? (rpq_cases(pk, sk) || rpq_lifecycle(pk, sk)) : 1;
    memory_cleanse(sk, sizeof sk);
    return result;
}
