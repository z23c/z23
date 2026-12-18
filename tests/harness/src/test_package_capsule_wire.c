/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: a package capsule path is a counted byte string on the wire and a
 * C string in memory, so a wire whose path holds a NUL byte has no canonical
 * re-encoding. The parser must refuse it and leave the output zeroed; the
 * honest spelling of the same path must still round-trip. Called from
 * test_vcs_core. */

#include "test/test_core.h"

#include "vcs/package_capsule.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa_kat.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Two inputs found by fuzzing: one header whose 17-byte path holds a NUL at
 * offset 9 and at offset 2. The serializer would write a shorter path. */
#define PCW_HEAD 'Z', 'C', 'L', 'A', 'P', 'I', '\r', '\n', 1, 0, 1, 0, 0x11, 0
#define PCW_STARS7 0x2a, 0x2a, 0x2a, 0x2a, 0x2a, 0x2a, 0x2a
#define PCW_ROOT                                                           \
    PCW_STARS7, PCW_STARS7, 0x2a, 0x2a, 0x2a, 0x2a, 0, 0, 0, 0, 0, 0,     \
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0a

static const uint8_t pcw_nul_mid[] = {
    PCW_HEAD, 0x41, 0x49, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x00,
    PCW_STARS7, PCW_ROOT,
};

static const uint8_t pcw_nul_early[] = {
    PCW_HEAD, 0x41, 0x49, 0x00, 0x40, 0x2a, 0x83, 0x2a, 0x2a, 0x2a, 0x2a,
    0x2a, 0x2a, 0x2a, 0x2a, 0x2a, 0x2a, 0x2a, PCW_ROOT,
};

static_assert(sizeof(pcw_nul_mid) == 63u && sizeof(pcw_nul_early) == 63u,
              "fuzz inputs are 63 capsule bytes");

static bool pcw_refused_clean(const uint8_t *wire, size_t len)
{
    struct vcs_package_capsule out;
    memset(&out, 0xa5, sizeof(out));
    if (vcs_package_capsule_parse(wire, len, &out) !=
        VCS_PACKAGE_CAPSULE_ERR_HEADER)
        return false;
    struct vcs_package_capsule zero;
    memset(&zero, 0, sizeof(zero));
    return memcmp(&out, &zero, sizeof(out)) == 0;
}

/* The honest sender writes "a.h" at its own length; no NUL rides along. */
static bool pcw_honest_round_trip(void)
{
    struct vcs_package_capsule capsule;
    vcs_package_capsule_init(&capsule);
    memcpy(capsule.headers[0].path, "a.h", 4);
    memset(capsule.headers[0].file_root, 0x2a, 32);
    capsule.count = 1;
    uint8_t *wire = NULL;
    size_t len = 0;
    if (vcs_package_capsule_serialize(&capsule, &wire, &len) !=
        VCS_PACKAGE_CAPSULE_OK)
        return false;
    struct vcs_package_capsule parsed;
    bool ok = vcs_package_capsule_parse(wire, len, &parsed) ==
                  VCS_PACKAGE_CAPSULE_OK &&
              parsed.count == 1 && strcmp(parsed.headers[0].path, "a.h") == 0;
    /* The same wire with the NUL counted into the path is refused. */
    uint8_t *padded = malloc(len + 1u); // raw-alloc-ok:test-fixture
    if (!padded) {
        free(wire);
        return false;
    }
    memcpy(padded, wire, len);
    padded[12] = 4;                     /* path length 3 -> 4 */
    memmove(padded + 18, padded + 17, len - 17u);
    padded[17] = 0;                     /* the NUL is the last path byte */
    ok = ok && pcw_refused_clean(padded, len + 1u);
    free(padded);
    free(wire);
    return ok;
}

/* 61 full-length paths plus a final 952-byte path produce exactly 65536
 * bytes: 12-byte prefix and 62 entries, each with 34 bytes of framing. */
static bool pcw_boundary_capsule(struct vcs_package_capsule *capsule, bool over)
{
    vcs_package_capsule_init(capsule);
    for (size_t i = 0; i < 62; ++i) {
        char *path = capsule->headers[i].path;
        size_t len = i < 61 ? 1024u : (over ? 953u : 952u);
        if (snprintf(path, 5, "%03u/", (unsigned)i) != 4) return false;
        for (size_t j = 4; j < len; ++j)
            path[j] = (j % 200u == 0 && j + 1u < len) ? '/' : 'a';
        path[len] = 0;
        if (!vcs_package_path_valid(path)) return false;
        memset(capsule->headers[i].file_root, (int)i, 32);
    }
    capsule->count = 62;
    return true;
}
static bool pcw_boundary_round_trip(void)
{
    static struct vcs_package_capsule input, parsed;
    if (!pcw_boundary_capsule(&input, false)) return false;
    uint8_t *wire = NULL; size_t len = 0;
    enum vcs_package_capsule_error result = vcs_package_capsule_serialize(&input, &wire, &len);
    bool ok = result == VCS_PACKAGE_CAPSULE_OK && wire && len == VCS_PACKAGE_CAPSULE_MAX_WIRE_BYTES &&
        vcs_package_capsule_parse(wire, len, &parsed) == VCS_PACKAGE_CAPSULE_OK && parsed.count == input.count;
    for (size_t i = 0; ok && i < input.count; ++i)
        ok = !strcmp(input.headers[i].path, parsed.headers[i].path) &&
             !memcmp(input.headers[i].file_root, parsed.headers[i].file_root, 32);
    free(wire); return ok;
}
static bool pcw_over_limit(void)
{
    static struct vcs_package_capsule input;
    if (!pcw_boundary_capsule(&input, true)) return false;
    uint8_t *wire = (uint8_t *)(uintptr_t)1; size_t len = 1;
    enum vcs_package_capsule_error result = vcs_package_capsule_serialize(&input, &wire, &len);
    if (result == VCS_PACKAGE_CAPSULE_OK) free(wire);
    return result == VCS_PACKAGE_CAPSULE_ERR_OVERSIZE && wire == NULL && len == 0;
}
static bool pcw_empty_round_trip(void)
{
    static struct vcs_package_capsule input, parsed;
    vcs_package_capsule_init(&input);
    uint8_t *wire = NULL; size_t len = 0;
    enum vcs_package_capsule_error result = vcs_package_capsule_serialize(&input, &wire, &len);
    bool ok = result == VCS_PACKAGE_CAPSULE_OK && wire && len == 12 &&
        vcs_package_capsule_parse(wire, len, &parsed) == VCS_PACKAGE_CAPSULE_OK && parsed.count == 0;
    free(wire); return ok;
}

static int pcw_case(const char *name, bool ok)
{
    int failures = 0;
    TEST_CASE(name) {
        ASSERT(ok);
    } TEST_END
    return failures;
}

/* Full-sized, aligned storage keeps even deliberately overlapping arguments
 * addressable. In particular the unused output tail is still an output range. */
union pcw_pq_buffer {
    struct vcs_package_capsule_pq capsule;
    size_t length;
    uint8_t bytes[2u * VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES + 256u];
};

static bool pcw_pq_refused(const uint8_t *wire, size_t len,
                           const uint8_t *pin)
{
    struct vcs_package_capsule_pq out, saved;
    memset(&out, 0xa5, sizeof(out));
    memcpy(&saved, &out, sizeof(out));
    return !vcs_package_capsule_pq_verify(wire, len, pin, &out) &&
           !memcmp(&out, &saved, sizeof(out));
}

static bool pcw_pq_sign_refused(const struct vcs_package_capsule_pq *in,
                               const uint8_t *sk, size_t sk_len)
{
    uint8_t out[VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES + 1u], saved[sizeof(out)];
    size_t len = 123;
    memset(out, 0xa5, sizeof(out)); memcpy(saved, out, sizeof(out));
    return !vcs_package_capsule_pq_sign(in, sk, sk_len, out, sizeof(out), &len) &&
           len == 123 && !memcmp(out, saved, sizeof(out));
}

static bool pcw_pq_aliases(const struct vcs_package_capsule_pq *in,
                          const uint8_t *sk, const uint8_t *wire)
{
    union pcw_pq_buffer a, b, c, d;
    bool ok = false;
    /* Sign has four ranges: input object, key, whole output capacity, length. */
    for (unsigned i = 0; i < 4; ++i) {
        for (unsigned j = i + 1; j < 4; ++j) {
            union pcw_pq_buffer *p[4] = {&a, &b, &c, &d};
            memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
            memset(&c, 0, sizeof(c)); memset(&d, 0, sizeof(d));
            memcpy(&a.capsule, in, sizeof(*in)); memcpy(b.bytes, sk, 96);
            p[j] = p[i];
            /* Keep the shared input/key pair cryptographically usable, so
             * rejection proves the range rule rather than a mismatched key. */
            if (i == 0 && j == 1) memcpy(a.bytes, sk, 96);
            if (vcs_package_capsule_pq_sign(&p[0]->capsule, p[1]->bytes, 96,
                    p[2]->bytes, sizeof(p[2]->bytes), &p[3]->length)) goto done;
        }
    }
    memcpy(a.bytes, wire, VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES);
    memcpy(b.bytes, in->sealer_pk, 48);
    if (vcs_package_capsule_pq_verify(a.bytes, VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES,
            a.bytes + 108, &c.capsule) ||
        vcs_package_capsule_pq_verify(a.bytes, VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES,
            b.bytes, &a.capsule) ||
        vcs_package_capsule_pq_verify(a.bytes, VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES,
            b.bytes, &b.capsule)) goto done;
    /* Each of the other three sign ranges may lie in out_cap's unused tail. */
    memcpy(&a.capsule, in, sizeof(*in)); memcpy(b.bytes, sk, 96);
    if (vcs_package_capsule_pq_sign(&a.capsule, b.bytes, 96, c.bytes,
            sizeof(c.bytes), (size_t *)(void *)(c.bytes + 16472))) goto done;
    memcpy(c.bytes + 16468, sk, 96);
    if (vcs_package_capsule_pq_sign(&a.capsule, c.bytes + 16468, 96, c.bytes,
            sizeof(c.bytes), &d.length)) goto done;
    memcpy(c.bytes + 16472, in, sizeof(*in));
    if (vcs_package_capsule_pq_sign(
            (const struct vcs_package_capsule_pq *)(const void *)(c.bytes + 16472),
            b.bytes, 96, c.bytes, sizeof(c.bytes), &d.length)) goto done;
    ok = true;
 done:
    memory_cleanse(&a, sizeof(a)); memory_cleanse(&b, sizeof(b));
    memory_cleanse(&c, sizeof(c)); memory_cleanse(&d, sizeof(d));
    return ok;
}

static bool pcw_pq_legacy_edges(void)
{
    static struct vcs_package_capsule capsule;
    struct vcs_package_capsule_pq pq = {0};
    pq.file_count = 1;
    memcpy(pq.package_name, "edge", 5);
    for (unsigned i = 0; i < 2; ++i) {
        vcs_package_capsule_init(&capsule);
        if (i && !pcw_boundary_capsule(&capsule, false)) return false;
        uint8_t *wire = NULL; size_t len = 0;
        if (vcs_package_capsule_root(&capsule, pq.capsule_root) != VCS_PACKAGE_CAPSULE_OK ||
            vcs_package_capsule_serialize(&capsule, &wire, &len) != VCS_PACKAGE_CAPSULE_OK)
            return false;
        pq.capsule_bytes = len;
        free(wire);
        if (!vcs_package_capsule_pq_matches_capsule(&pq, &capsule)) return false;
    }
    capsule.count = VCS_PACKAGE_CAPSULE_MAX_HEADERS + 1u;
    if (vcs_package_capsule_pq_matches_capsule(&pq, &capsule)) return false;
    if (!pcw_boundary_capsule(&capsule, true) ||
        vcs_package_capsule_pq_matches_capsule(&pq, &capsule)) return false;
    if (!pcw_boundary_capsule(&capsule, false)) return false;
    memcpy(capsule.headers[0].path, capsule.headers[1].path,
           sizeof(capsule.headers[0].path));
    return !vcs_package_capsule_pq_matches_capsule(&pq, &capsule);
}

static bool pcw_pq_framing(const struct vcs_package_capsule_pq *input, const uint8_t *sk, uint8_t wire[16469])
{
    struct vcs_package_capsule_pq in = *input;
    size_t len = 0;
    wire[16468] = 0x5a;
    if (!vcs_package_capsule_pq_sign(&in, sk, 96, wire, 16469, &len) ||
        len != 16468 || wire[16468] != 0x5a ||
        memcmp(wire, "Z23CPQ\r\n\1\0\1\0", 12) ||
        memcmp(wire + 12, in.capsule_root, 32) ||
        memcmp(wire + 44, in.source_root, 32) ||
        memcmp(wire + 76, in.deps_merkle_root, 32) ||
        memcmp(wire + 108, in.sealer_pk, 48) ||
        memcmp(wire + 156, "\10\7\6\5\4\3\2\1", 8) ||
        memcmp(wire + 180, in.package_name, 64)) return false;
    return true;
}

static bool pcw_pq_auth(const struct vcs_package_capsule_pq *input, const uint8_t *wire, size_t len, struct vcs_package_capsule *capsule_input)
{
    struct vcs_package_capsule_pq in = *input;
    struct vcs_package_capsule_pq parsed;
    static union { struct vcs_package_capsule legacy; struct vcs_package_capsule_pq pq; } overlap;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.commons.package_capsule.pq.v1", wire, 244, in.sealer_pk, 48,
            wire + 244, 16224) ||
        zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.commons.package_capsule.pq.v2", wire, 244, in.sealer_pk, 48,
            wire + 244, 16224) ||
        !vcs_package_capsule_pq_verify(wire, len, NULL, &parsed) ||
        !vcs_package_capsule_pq_verify(wire, len, in.sealer_pk, &parsed) ||
        !vcs_package_capsule_pq_matches_capsule(&parsed, capsule_input) ||
        memcmp(parsed.signature, wire + 244, 16224)) return false;
    parsed.capsule_bytes++;
    if (vcs_package_capsule_pq_matches_capsule(&parsed, capsule_input)) return false;
    parsed.capsule_bytes--;
    if (vcs_package_capsule_pq_matches_capsule(&overlap.pq, &overlap.legacy)) return false;
    capsule_input->headers[0].file_root[0] ^= 1;
    if (vcs_package_capsule_pq_matches_capsule(&parsed, capsule_input) ||
        vcs_package_capsule_pq_matches_capsule(NULL, capsule_input) ||
        vcs_package_capsule_pq_matches_capsule(&parsed, NULL)) return false;
    return true;
}

static bool pcw_pq_tamper(const struct vcs_package_capsule_pq *input, const uint8_t *wire, size_t len)
{
    struct vcs_package_capsule_pq in = *input;
    uint8_t changed[16469];
    static const size_t offsets[] = {0,8,9,10,11,12,44,76,108,156,164,172,176,180,244,16467};
    for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
        memcpy(changed, wire, len); changed[offsets[i]] ^= 1;
        if (!pcw_pq_refused(changed, len, NULL)) return false;
    }
    if (!pcw_pq_refused(wire, len - 1, NULL) ||
        !pcw_pq_refused(wire, len + 1, NULL) ||
        !pcw_pq_refused(NULL, len, NULL)) return false;
    memcpy(changed, in.sealer_pk, 48); changed[0] ^= 1;
    if (!pcw_pq_refused(wire, len, changed)) return false;
    return true;
}

static bool pcw_pq_metadata(const struct vcs_package_capsule_pq *input, const uint8_t *sk, const uint8_t *wire, size_t len)
{
    struct vcs_package_capsule_pq in = *input;
    struct vcs_package_capsule_pq bad;
    uint8_t changed[16469];
    for (unsigned i = 0; i < 7; ++i) {
        bad = in;
        switch (i) {
        case 0: memset(bad.package_name, 0, 64); break;
        case 1: bad.package_name[0] = 'A'; break;
        case 2: bad.package_name[63] = 'x'; break;
        case 3: memset(bad.package_name, 'a', 64); break;
        case 4: bad.package_name[0] = ':'; break;
        case 5: bad.capsule_bytes = 0; break;
        default: bad.file_count = 0; break;
        }
        if (!pcw_pq_sign_refused(&bad, sk, 96)) return false;
        /* Independently signed invalid payloads exercise verifier shape
         * checks without relying on the package signer's validator. */
        memcpy(changed, wire, len);
        memcpy(changed + 180, bad.package_name, 64);
        if (i == 5) memset(changed + 164, 0, 8);
        if (i == 6) memset(changed + 172, 0, 4);
        size_t signature_len = 0;
        if (!zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
                VCS_PACKAGE_CAPSULE_PQ_DOMAIN, changed, 244, sk, 96,
                changed + 244, 16224, &signature_len) || signature_len != 16224 ||
            !pcw_pq_refused(changed, len, NULL)) return false;
    }
    return true;
}

static bool pcw_pq_bad_keys(const struct vcs_package_capsule_pq *input, const uint8_t *sk, const uint8_t *wire)
{
    struct vcs_package_capsule_pq in = *input;
    uint8_t bad_sk[96];
    bool ok = true;
    memcpy(bad_sk, sk, 96); bad_sk[0] ^= 1;
    if (!pcw_pq_sign_refused(&in, bad_sk, sizeof(bad_sk)) ||
        !pcw_pq_sign_refused(&in, sk, 95) ||
        !pcw_pq_sign_refused(&in, NULL, 96) ||
        !pcw_pq_sign_refused(NULL, sk, 96) ||
        !pcw_pq_aliases(&in, sk, wire)) ok = false;
    memory_cleanse(bad_sk, sizeof(bad_sk));
    return ok;
}

static bool pcw_pq_arguments(const struct vcs_package_capsule_pq *input, const uint8_t *sk, const uint8_t *wire, struct vcs_package_capsule *capsule_input)
{
    struct vcs_package_capsule_pq in = *input;
    uint8_t changed[16469];
    size_t len = 16468;
    struct vcs_package_capsule_pq parsed = {0};
    const uintptr_t wrap = UINTPTR_MAX - 8u;
    if (vcs_package_capsule_pq_sign(&in, sk, 96, changed, 16467, &len) ||
        vcs_package_capsule_pq_sign(&in, sk, 96, NULL, 16468, &len) ||
        vcs_package_capsule_pq_sign(&in, sk, 96, changed, sizeof(changed), NULL) ||
        vcs_package_capsule_pq_verify(wire, 16468, NULL, NULL) ||
        vcs_package_capsule_pq_sign((const struct vcs_package_capsule_pq *)wrap,
            sk, 96, changed, sizeof(changed), &len) ||
        vcs_package_capsule_pq_sign(&in, (const uint8_t *)wrap, 96,
            changed, sizeof(changed), &len) ||
        vcs_package_capsule_pq_sign(&in, sk, 96,
            changed, sizeof(changed), (size_t *)(uintptr_t)(UINTPTR_MAX - 1u)) ||
        vcs_package_capsule_pq_verify(wire, 16468, (const uint8_t *)wrap, &parsed) ||
        vcs_package_capsule_pq_verify(wire, 16468, NULL,
            (struct vcs_package_capsule_pq *)wrap) ||
        vcs_package_capsule_pq_matches_capsule((const struct vcs_package_capsule_pq *)wrap,
            capsule_input) ||
        vcs_package_capsule_pq_matches_capsule(&parsed,
            (const struct vcs_package_capsule *)wrap) ||
        vcs_package_capsule_pq_sign(&in, sk, 96,
            (uint8_t *)(uintptr_t)(UINTPTR_MAX - 8u), 16468, &len) ||
        vcs_package_capsule_pq_verify((const uint8_t *)(uintptr_t)(UINTPTR_MAX - 8u),
            16468, NULL, &parsed)) return false;
    return true;
}

static bool pcw_pq_contract(void)
{
    uint8_t seed[72], sk[96], wire[16469];
    struct vcs_package_capsule_pq in = {0};
    static struct vcs_package_capsule capsule;
    uint8_t *legacy = NULL; size_t legacy_len = 0;
    bool ok = false;
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)i;
    if (zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S, seed, sizeof(seed),
            in.sealer_pk, sizeof(in.sealer_pk), sk, sizeof(sk)) != ZCL_SLHDSA_OK)
        goto done;
    vcs_package_capsule_init(&capsule);
    capsule.count = 1; memcpy(capsule.headers[0].path, "api.h", 6);
    memset(capsule.headers[0].file_root, 0x53, 32);
    if (vcs_package_capsule_root(&capsule, in.capsule_root) != VCS_PACKAGE_CAPSULE_OK ||
        vcs_package_capsule_serialize(&capsule, &legacy, &legacy_len) != VCS_PACKAGE_CAPSULE_OK)
        goto done;
    memset(in.source_root, 0x32, 32); memset(in.deps_merkle_root, 0x76, 32);
    in.sealed_at_unix = UINT64_C(0x0102030405060708);
    in.capsule_bytes = legacy_len; in.file_count = 1;
    in.capsule_flags = UINT32_C(0x12345678);
    memcpy(in.package_name, "test/pkg-1.0_a", 15);
    memset(in.signature, 0xa5, sizeof(in.signature));
    ok = pcw_pq_framing(&in, sk, wire) &&
         pcw_pq_auth(&in, wire, 16468, &capsule) &&
         pcw_pq_tamper(&in, wire, 16468) &&
         pcw_pq_metadata(&in, sk, wire, 16468) &&
         pcw_pq_bad_keys(&in, sk, wire) &&
         pcw_pq_arguments(&in, sk, wire, &capsule) &&
         pcw_pq_legacy_edges();
done:
    free(legacy);
    memory_cleanse(seed, sizeof(seed)); memory_cleanse(sk, sizeof(sk));
    return ok;
}

int package_capsule_wire_tests(void);

int package_capsule_wire_tests(void)
{
    int failures = 0;
    printf("\n=== package_capsule_wire: NUL inside a path ===\n");
    failures += pcw_case("capsule parse refuses a path holding a NUL (mid-path)",
                         pcw_refused_clean(pcw_nul_mid, sizeof(pcw_nul_mid)));
    failures += pcw_case("capsule parse refuses a path holding a NUL (early)",
                         pcw_refused_clean(pcw_nul_early,
                                           sizeof(pcw_nul_early)));
    failures += pcw_case("capsule honest path round-trips, NUL-padded refused",
                         pcw_honest_round_trip());
    failures += pcw_case("capsule empty header round-trips", pcw_empty_round_trip());
    failures += pcw_case("capsule exact wire limit round-trips", pcw_boundary_round_trip());
    failures += pcw_case("capsule one byte over limit refuses cleanly", pcw_over_limit());
    failures += pcw_case("capsule PQ canonical binding and fail-closed contract", pcw_pq_contract());
    return failures;
}
