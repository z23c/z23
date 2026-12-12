/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_zcode_verify — the external-verifier attestation gate (slice 6:
 * contexts/commons/modules/vcs/package_attest.*, contexts/commons/modules/vcs/package_verify_policy.*, the
 * zcode package verify handler in tools/command/native_zcode_command.c,
 * and the build/bin/z23-package-verify external program).
 *
 * Coverage:
 *   1. Attestation codec: roundtrip for every result class, a frozen KAT
 *      attestation id (canonical-encoding drift guard), every bound and
 *      consistency rule (closed grammar: magic/version/truncated/trailing/
 *      oversize wires, order rules, detail/class/test/sanitizer
 *      consistency), invalid signature, high-S malleation, wrong key.
 *   2. Approved-verifier policy: allowlist text parsing (comments, blanks,
 *      bad lines with line numbers, duplicates, the 64-key bound,
 *      off-curve keys) and the quorum rule — 2-of-N approved matching
 *      verifies; unapproved keys, self-verification, duplicate signers,
 *      and non-matching attestations are all named and never counted;
 *      a quorum on a FAIL class is not "verified".
 *   2a. The FIPS 205 SLH-DSA-SHAKE-192s signed verify policy
 *      (vcs_verify_policy_pq_*): the hand-written canonical body, an
 *      envelope signature over exactly that body, exact wire length,
 *      every field rule, inclusive freshness, the authority pin decided
 *      ahead of the signature, alias/wrap/NULL refusals that leave every
 *      output untouched, self-verification before anything is written,
 *      and the pure allows_build predicate.
 *   3. zcode package verify: verified quorum report over a fixture store,
 *      NO_APPROVED_VERIFIERS without the local allowlist, UNKNOWN_PACKAGE,
 *      BAD_ROOT, and the not-quite-quorum states; plus the reproduction
 *      object (two distinct matching receipts reproduce; a diverging
 *      receipt is named by rule).
 *   3b. Bit-identical reproduction (contexts/commons/modules/vcs/package_reproduce.*): the
 *      comparator (MATCH; every named divergence rule; the detail names
 *      the path and hashes), the receipts-directory scan (distinct build
 *      events agreeing byte-for-byte reproduce; one receipt does not; a
 *      tampered output is reported loudly), the eligibility gates
 *      passing on a recorded reproduction with no quorum at all, and the
 *      SLH-DSA-SHAKE-192s independent reproduction attestation (domain
 *      separation, disjoint signers, canonical text, address-wrap and
 *      alias refusal, pin-before-verify, self-verify before publish).
 *   3c. zcode package attest import: a signed wire files into
 *      attestations/ through the handler (idempotent re-import), verify
 *      then counts the imported wires, a tampered wire is refused naming
 *      the signature rule, a non-canonical wire names the parse rule, and
 *      an unseen package's attestation still files (filing is not
 *      acceptance — verify names UNKNOWN_PACKAGE).
 *   3d. The zcode package attest offer/pull COMMAND layer (the transport
 *      library itself is test_zcode_attest_transport's): offer returns
 *      BOTH the provider and the pointer publish input — publishing one
 *      without the other is a silent no-op at pull time — over a
 *      transport root that equals the blob root of the exact wire, is
 *      idempotent, and names ATTESTATION_ABSENT / BAD_ATTESTATION_ID;
 *      pull keeps NO_ATTESTATION_POINTERS and
 *      ATTESTATION_BYTES_UNREACHABLE distinct, and one hostile pointer
 *      (a binding mismatch) plus one unheld root do NOT abort the sweep
 *      — the honest verifier's attestation still lands filed while both
 *      failures stay in the rows naming their rule, with the totals
 *      counted from those rows. The DHT lookup runs behind
 *      node_rpc_client's test hook and the per-blob fetch behind
 *      zcl_native_zcode_discovery_test_backend: no socket, no daemon.
 *   3e. The attestation POINTER publish gate
 *      (engine/composition/src/boot_zcode_dht_publish_gate.c): NO_PACKAGE_STORE,
 *      ATTESTATION_NOT_HELD, ATTESTATION_INVALID,
 *      ATTESTATION_BINDING_MISMATCH (a pointer whose semantic_root is
 *      not the attestation's package_root, refused before anything is
 *      filed) and ATTESTATION_STORE_CONFLICT, each reached by
 *      construction and asserted by its named code plus the exact
 *      transport rule; the happy path passes and files the attestation.
 *   4. End-to-end external verifier: a tiny real C package is published
 *      into a fixture store, build/bin/z23-package-verify runs it
 *      (gcc + clang, plain + ASan/UBSan), and the signed attestation is
 *      checked (test-pass, verifier key, temp tree cleaned). Hostile
 *      fixtures fail closed with the named rule: a syntax-error source
 *      (build-fail/compile-error) and a test that calls socket()
 *      (test-fail/test-signal — the seccomp network denial firing). The
 *      reproduction lane runs --emit twice: a second build
 *      --reproduce-against the first build-report exits 0 with
 *      reproduction=MATCH; a tampered reference exits 6 (MISMATCH).
 *
 * Command handlers run in-process on ./test-tmp datadirs. The e2e lane
 * forks the real verifier binary — it MUST exist (make
 * z23-package-verify); a missing binary is a loud failure, never
 * a silent skip. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_zcode_discovery.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "config/boot_zcode_dht_publish_gate.h"
#include "controllers/rpc_client.h"
#include "core/uint256.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "keys/key.h"
#include "keys/pubkey.h"
#include "platform/time_compat.h"
#include "services/package_lifecycle.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa_kat.h"
#include "util/spawn.h"
#include "util/util.h"
#include "vcs/blob_store.h"
#include "vcs/package_attest.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa_kat.h"
#include "vcs/package_attest_transport.h"
#include "vcs/package_store.h"
#include "vcs/source_package_checkout.h"
#include "vcs/zcode_dht_record.h"
#include "vcs/zcode_task_context.h"
#include "vcs/package_build.h"
#include "vcs/fastobj.h"
#include "vcs/package_eligible.h"
#include "vcs/package_manifest.h"
#include "vcs/package_recipe.h"
#include "vcs/package_release.h"
#include "vcs/package_reproduce.h"
#include "vcs/package_reproduce_pq.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa_kat.h"
#include "vcs/package_verify_policy.h"
#include "vcs/vcs.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#if defined(__linux__)
#include <elf.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ZV_CHECK(name, expr) do {                                     \
    if (expr) { printf("  zcode_verify: %s... OK\n", (name)); }       \
    else { printf("  zcode_verify: %s... FAIL\n", (name)); failures++; } \
} while (0)

#define ZV_VERIFIER_BIN "build/bin/z23-package-verify-dev"

/* ── small fixtures ─────────────────────────────────────────────────── */

static void zv_hex_enc(const uint8_t *in, size_t len, char *out)
{
    static const char hexd[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i]     = hexd[(in[i] >> 4) & 0xf];
        out[2 * i + 1] = hexd[in[i] & 0xf];
    }
    out[2 * len] = '\0';
}

static bool zv_keypair(uint8_t seed, struct privkey *sk, struct pubkey *pk)
{
    memset(sk->vch, seed, 32);
    sk->fValid = true;
    sk->fCompressed = true;
    return privkey_get_pubkey(sk, pk) &&
           pk->size == COMPRESSED_PUBLIC_KEY_SIZE;
}

static bool zv_pubkey_hex(uint8_t seed, char out[67])
{
    struct privkey sk;
    struct pubkey pk;
    if (!zv_keypair(seed, &sk, &pk))
        return false;
    zv_hex_enc(pk.vch, pk.size, out);
    return true;
}

static bool zv_mkdir_p(const char *path)
{
    char buf[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf))
        return false;
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST;
}

static bool zv_rm_rf(const char *path)
{
    char normalized[768];
    struct stat st;
    /* A path that is already absent counts as removed. On POSIX hosts the
     * probe uses lstat on the normalized name, which does not follow the
     * final component. Where lstat is an alias of stat (Windows) that does
     * not hold, and this branch is not tested there. */
    if (test_cleanup_path(path, normalized) &&
        lstat(normalized, &st) != 0 && errno == ENOENT)
        return true;
    return test_rm_rf_recursive(path) == 0;
}

static bool zv_write_file(const char *path, const void *data, size_t len,
                          mode_t mode)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    size_t written = fwrite(data, 1, len, f);
    if (fclose(f) != 0 || written != len)
        return false;
    return chmod(path, mode) == 0;
}

static bool zv_read_file(const char *path, uint8_t *out, size_t cap,
                         size_t *out_len)
{
    *out_len = 0;
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t len = fread(out, 1, cap, f);
    bool ok = !ferror(f) && feof(f) && len > 0;
    fclose(f);
    if (!ok)
        return false;
    *out_len = len;
    return true;
}

/* ── attestation fixtures ───────────────────────────────────────────── */

static bool zv_sign_attest(struct vcs_package_attest *a, struct privkey *sk)
{
    uint8_t id[VCS_PACKAGE_ATTEST_ID_BYTES];
    if (vcs_package_attest_id(a, id) != VCS_PACKAGE_ATTEST_OK)
        return false;
    struct uint256 hash;
    memcpy(hash.data, id, 32);
    unsigned char compact[COMPACT_SIGNATURE_SIZE];
    if (!privkey_sign_compact(sk, &hash, compact))
        return false;
    memcpy(a->signature, compact + 1, VCS_PACKAGE_ATTEST_SIGNATURE_BYTES);
    return true;
}

/* A valid, signed attestation of the given class over the given roots,
 * signed by the given key. Field sets mirror what the external verifier
 * produces (clang + gcc, ASan + UBSan where tests run). */
static bool zv_attest(struct vcs_package_attest *a, uint8_t cls,
                      const uint8_t package_root[32],
                      const uint8_t release_id[32],
                      const uint8_t recipe_root[32],
                      uint8_t signer_seed)
{
    struct privkey sk;
    struct pubkey pk;
    if (!zv_keypair(signer_seed, &sk, &pk))
        return false;
    memset(a, 0, sizeof(*a));
    a->schema_version = VCS_PACKAGE_ATTEST_VERSION;
    memcpy(a->package_root, package_root, 32);
    memcpy(a->release_id, release_id, 32);
    memcpy(a->recipe_root, recipe_root, 32);
    a->result_class = cls;
    snprintf(a->compilers[0].id, sizeof(a->compilers[0].id), "clang");
    snprintf(a->compilers[0].version, sizeof(a->compilers[0].version),
             "18.1.3");
    snprintf(a->compilers[1].id, sizeof(a->compilers[1].id), "gcc");
    snprintf(a->compilers[1].version, sizeof(a->compilers[1].version),
             "13.2.0");
    a->compiler_count = 2;
    a->compilers[0].outcome = VCS_PACKAGE_ATTEST_OUTCOME_PASS;
    a->compilers[1].outcome = VCS_PACKAGE_ATTEST_OUTCOME_PASS;
    a->isolation = VCS_PACKAGE_ATTEST_ISOLATION_FULL;
    switch (cls) {
    case VCS_PACKAGE_ATTEST_RESULT_BUILD_PASS:
        a->test_ran = false;
        break;
    case VCS_PACKAGE_ATTEST_RESULT_BUILD_FAIL:
        a->test_ran = false;
        a->detail_code = VCS_PACKAGE_ATTEST_DETAIL_COMPILE_ERROR;
        snprintf(a->detail, sizeof(a->detail),
                 "gcc: src/x.c:4:5: error: expected expression");
        a->compilers[0].outcome = VCS_PACKAGE_ATTEST_OUTCOME_FAIL;
        break;
    case VCS_PACKAGE_ATTEST_RESULT_TEST_PASS:
        a->test_ran = true;
        a->test_exit_code = 0;
        snprintf(a->sanitizers[0].name, sizeof(a->sanitizers[0].name),
                 "asan");
        snprintf(a->sanitizers[1].name, sizeof(a->sanitizers[1].name),
                 "ubsan");
        a->sanitizer_count = 2;
        a->sanitizers[0].outcome = VCS_PACKAGE_ATTEST_OUTCOME_PASS;
        a->sanitizers[1].outcome = VCS_PACKAGE_ATTEST_OUTCOME_PASS;
        break;
    case VCS_PACKAGE_ATTEST_RESULT_TEST_FAIL:
        a->test_ran = true;
        a->test_exit_code = 1;
        a->detail_code = VCS_PACKAGE_ATTEST_DETAIL_TEST_EXIT_MISMATCH;
        snprintf(a->detail, sizeof(a->detail), "gcc: exit 1, expected 0");
        snprintf(a->sanitizers[0].name, sizeof(a->sanitizers[0].name),
                 "asan");
        snprintf(a->sanitizers[1].name, sizeof(a->sanitizers[1].name),
                 "ubsan");
        a->sanitizer_count = 2;
        a->sanitizers[0].outcome = VCS_PACKAGE_ATTEST_OUTCOME_PASS;
        a->sanitizers[1].outcome = VCS_PACKAGE_ATTEST_OUTCOME_PASS;
        break;
    case VCS_PACKAGE_ATTEST_RESULT_SANITIZER_FAIL:
        a->test_ran = true;
        a->test_exit_code = 99;
        a->detail_code = VCS_PACKAGE_ATTEST_DETAIL_ASAN_FINDINGS;
        snprintf(a->detail, sizeof(a->detail),
                 "gcc+san: exit 99, expected 0");
        snprintf(a->sanitizers[0].name, sizeof(a->sanitizers[0].name),
                 "asan");
        snprintf(a->sanitizers[1].name, sizeof(a->sanitizers[1].name),
                 "ubsan");
        a->sanitizer_count = 2;
        a->sanitizers[0].outcome = VCS_PACKAGE_ATTEST_OUTCOME_FAIL;
        a->sanitizers[1].outcome = VCS_PACKAGE_ATTEST_OUTCOME_PASS;
        break;
    default:
        return false;
    }
    memcpy(a->verifier_pubkey, pk.vch, 33);
    return zv_sign_attest(a, &sk);
}

static void zv_pattern_root(uint8_t seed, uint8_t out[32])
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(seed + i);
}

/* ── 1. codec ───────────────────────────────────────────────────────── */

static bool zv_codec_roundtrip_one(uint8_t cls, const uint8_t pr[32],
                                   const uint8_t ri[32], const uint8_t rr[32])
{
    struct vcs_package_attest a;
    if (!zv_attest(&a, cls, pr, ri, rr, 0x42))
        return false;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_attest_serialize(&a, &wire, &wire_len) !=
        VCS_PACKAGE_ATTEST_OK)
        return false;
    struct vcs_package_attest b;
    bool ok = vcs_package_attest_parse(wire, wire_len, &b) ==
                  VCS_PACKAGE_ATTEST_OK &&
              vcs_package_attest_verify(&b) == VCS_PACKAGE_ATTEST_OK &&
              b.result_class == a.result_class &&
              b.detail_code == a.detail_code &&
              strcmp(b.detail, a.detail) == 0 &&
              b.compiler_count == a.compiler_count &&
              b.sanitizer_count == a.sanitizer_count &&
              b.test_ran == a.test_ran &&
              b.test_exit_code == a.test_exit_code &&
              b.isolation == a.isolation &&
              memcmp(b.verifier_pubkey, a.verifier_pubkey, 33) == 0 &&
              memcmp(b.signature, a.signature, 64) == 0;
    free(wire);
    return ok;
}

static int zv_codec_roundtrip(const uint8_t pr[32], const uint8_t ri[32],
                               const uint8_t rr[32])
{
    int failures = 0;
    /* Roundtrip for every result class. */
    static const uint8_t k_classes[] = {
        VCS_PACKAGE_ATTEST_RESULT_BUILD_PASS,
        VCS_PACKAGE_ATTEST_RESULT_BUILD_FAIL,
        VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
        VCS_PACKAGE_ATTEST_RESULT_TEST_FAIL,
        VCS_PACKAGE_ATTEST_RESULT_SANITIZER_FAIL,
    };
    bool roundtrip = true;
    for (size_t i = 0; i < sizeof(k_classes); i++) {
        if (!zv_codec_roundtrip_one(k_classes[i], pr, ri, rr)) {
            roundtrip = false;
            break;
        }
    }
    ZV_CHECK("codec: roundtrip every result class", roundtrip);
    return failures;
}


static int zv_codec_kat(const uint8_t pr[32], const uint8_t ri[32],
                         const uint8_t rr[32])
{
    int failures = 0;
    /* KAT: the frozen attestation id guards the canonical encoding. */
    struct vcs_package_attest kat;
    bool kat_ok = zv_attest(&kat, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, pr,
                            ri, rr, 0x42);
    uint8_t kat_id[32];
    char kat_hex[65];
    if (kat_ok)
        kat_ok = vcs_package_attest_id(&kat, kat_id) ==
                 VCS_PACKAGE_ATTEST_OK;
    if (kat_ok)
        zv_hex_enc(kat_id, 32, kat_hex);
    static const char *k_kat_expect =
        "b67be9be495ffd9f381fd729273c40609e3e92d77233c530fdd8ce018d57da20";
    ZV_CHECK("codec: frozen KAT attestation id",
             kat_ok && strcmp(kat_hex, k_kat_expect) == 0);
    if (kat_ok && strcmp(kat_hex, k_kat_expect) != 0)
        printf("  zcode_verify: KAT actual %s\n", kat_hex);
    return failures;
}


static int zv_codec_hostile_wire(const uint8_t *wire, size_t wire_len)
{
    int failures = 0;
    struct vcs_package_attest out;
    ZV_CHECK("codec: truncated wire",
             vcs_package_attest_parse(wire, wire_len - 10, &out) ==
                 VCS_PACKAGE_ATTEST_ERR_WIRE_TRUNCATED);
    {
        uint8_t bigger[VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES + 1u];
        memcpy(bigger, wire, wire_len);
        bigger[wire_len] = 0x00;
        ZV_CHECK("codec: trailing byte",
                 vcs_package_attest_parse(bigger, wire_len + 1, &out) ==
                     VCS_PACKAGE_ATTEST_ERR_WIRE_TRAILING);
        ZV_CHECK("codec: oversize wire",
                 vcs_package_attest_parse(bigger, sizeof(bigger), &out) ==
                     VCS_PACKAGE_ATTEST_ERR_WIRE_OVERSIZE);
    }
    {
        uint8_t bad[VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES];
        memcpy(bad, wire, wire_len);
        bad[0] ^= 0x01;
        ZV_CHECK("codec: bad magic",
                 vcs_package_attest_parse(bad, wire_len, &out) ==
                     VCS_PACKAGE_ATTEST_ERR_WIRE_MAGIC);
        memcpy(bad, wire, wire_len);
        bad[8] = 2; /* schema_version low byte */
        bad[9] = 0;
        ZV_CHECK("codec: unknown version",
                 vcs_package_attest_parse(bad, wire_len, &out) ==
                     VCS_PACKAGE_ATTEST_ERR_SCHEMA_VERSION);
        memcpy(bad, wire, wire_len);
        bad[106] = 9; /* result class */
        ZV_CHECK("codec: unknown result class",
                 vcs_package_attest_parse(bad, wire_len, &out) ==
                     VCS_PACKAGE_ATTEST_ERR_RESULT_CLASS);
        memcpy(bad, wire, wire_len);
        bad[107] = 250; /* detail code */
        ZV_CHECK("codec: unknown detail code",
                 vcs_package_attest_parse(bad, wire_len, &out) ==
                     VCS_PACKAGE_ATTEST_ERR_DETAIL_CODE);
    }
    return failures;
}

static bool zv_codec_validate_fixture(const uint8_t pr[32],
                                      const uint8_t ri[32],
                                      const uint8_t rr[32])
{
    struct vcs_package_attest m;
    return zv_attest(&m, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, pr, ri, rr,
                     0x42) &&
           vcs_package_attest_validate(&m) == VCS_PACKAGE_ATTEST_OK;
}

static bool zv_codec_validate_reset(struct vcs_package_attest *m,
                                    const uint8_t pr[32],
                                    const uint8_t ri[32],
                                    const uint8_t rr[32], uint8_t cls)
{
    return zv_attest(m, cls, pr, ri, rr, 0x42);
}

static int zv_codec_validate_rules(const uint8_t pr[32], const uint8_t ri[32],
                                    const uint8_t rr[32])
{
    int failures = 0;
    /* Consistency rules via validate() on mutated structs. */
    struct vcs_package_attest m;
    ZV_CHECK("codec: validate accepts the fixture",
             zv_codec_validate_fixture(pr, ri, rr));
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_TEST_PASS);
    memset(m.package_root, 0, 32);
    ZV_CHECK("codec: zero package root",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_PACKAGE_ROOT);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_TEST_PASS);
    m.detail[0] = 0x01;
    ZV_CHECK("codec: non-printable detail",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_DETAIL_TEXT);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_TEST_PASS);
    snprintf(m.detail, sizeof(m.detail), "surplus");
    ZV_CHECK("codec: pass class carrying detail",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_DETAIL_FORBIDDEN);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_TEST_FAIL);
    m.detail_code = VCS_PACKAGE_ATTEST_DETAIL_NONE;
    ZV_CHECK("codec: fail class without detail code",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_DETAIL_REQUIRED);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_BUILD_PASS);
    m.test_ran = true;
    ZV_CHECK("codec: build-pass with test_ran",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_TEST_CLASS);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_BUILD_PASS);
    m.test_exit_code = 3;
    ZV_CHECK("codec: non-canonical exit code without a test run",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_TEST_EXIT);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_SANITIZER_FAIL);
    m.sanitizers[0].outcome = VCS_PACKAGE_ATTEST_OUTCOME_PASS;
    ZV_CHECK("codec: sanitizer-fail without findings",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_SANITIZER_FINDINGS);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_TEST_PASS);
    m.sanitizers[1].outcome = VCS_PACKAGE_ATTEST_OUTCOME_FAIL;
    ZV_CHECK("codec: findings in a pass class",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_SANITIZER_FINDINGS);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_TEST_PASS);
    m.compilers[1].outcome = VCS_PACKAGE_ATTEST_OUTCOME_FAIL;
    ZV_CHECK("codec: failed compiler in a pass class",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_OUTCOME_CLASS);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_TEST_PASS);
    {
        struct vcs_package_attest_compiler tmp = m.compilers[0];
        m.compilers[0] = m.compilers[1];
        m.compilers[1] = tmp;
    }
    ZV_CHECK("codec: unsorted compilers",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_COMPILER_ORDER);
    zv_codec_validate_reset(&m, pr, ri, rr,
                            VCS_PACKAGE_ATTEST_RESULT_TEST_PASS);
    m.isolation = 9;
    ZV_CHECK("codec: unknown isolation level",
             vcs_package_attest_validate(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_ISOLATION);
    return failures;
}

/* Pin complete-prefix failures: the header promises *out is zeroed on every
 * rejection, so a truncated prefix leaves no parsed field behind. */
static bool zv_codec_prefixes(const uint8_t *wire, size_t len,
                              const struct vcs_package_attest *expected)
{
    (void)expected;
    static const struct vcs_package_attest zero;
    for (size_t n = 0; n < len; n++) {
        struct vcs_package_attest out;
        memset(&out, 0xa5, sizeof(out));
        if (vcs_package_attest_parse(wire, n, &out) !=
            VCS_PACKAGE_ATTEST_ERR_WIRE_TRUNCATED) return false;
        if (memcmp(&out, &zero, sizeof(out)) != 0) return false;
    }
    return true;
}

static int zv_codec_boundary_wire(const uint8_t *wire, size_t len,
                                  const struct vcs_package_attest *expected)
{
    int failures = 0;
    uint8_t bad[VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES];
    struct vcs_package_attest out;
    ZV_CHECK("codec: every valid-wire prefix truncates with a zeroed output",
             zv_codec_prefixes(wire, len, expected));
    memcpy(bad, wire, len);
    bad[112] = 0; /* first compiler id, embedded NUL */
    ZV_CHECK("codec: embedded NUL compiler id",
             vcs_package_attest_parse(bad, len, &out) == VCS_PACKAGE_ATTEST_ERR_COMPILER_ID);
    memcpy(bad, wire, len);
    bad[111] = VCS_PACKAGE_ATTEST_COMPILER_ID_MAX + 1;
    ZV_CHECK("codec: oversized compiler token",
             vcs_package_attest_parse(bad, len, &out) == VCS_PACKAGE_ATTEST_ERR_WIRE_TRUNCATED);
    memset(&out, 0xa5, sizeof(out));
    ZV_CHECK("codec: null wire clears output",
             vcs_package_attest_parse(NULL, 0, &out) == VCS_PACKAGE_ATTEST_ERR_NULL &&
             out.schema_version == 0 && out.compiler_count == 0 && out.package_root[0] == 0);
    return failures;
}

static int zv_codec_precedence(struct vcs_package_attest m)
{
    int failures = 0;
    uint8_t root[32];
    memcpy(root, m.package_root, sizeof(root));
    memset(m.package_root, 0, sizeof(m.package_root));
    m.detail[0] = 1;
    m.compilers[0].id[0] = 0;
    m.sanitizers[0].name[0] = 0;
    m.test_ran = false;
    m.isolation = 255;
    ZV_CHECK("codec: root precedes later errors", vcs_package_attest_validate(&m) == VCS_PACKAGE_ATTEST_ERR_PACKAGE_ROOT);
    memcpy(m.package_root, root, sizeof(root));
    ZV_CHECK("codec: detail precedes later errors", vcs_package_attest_validate(&m) == VCS_PACKAGE_ATTEST_ERR_DETAIL_TEXT);
    m.detail[0] = 0;
    ZV_CHECK("codec: compiler precedes later errors", vcs_package_attest_validate(&m) == VCS_PACKAGE_ATTEST_ERR_COMPILER_ID);
    memcpy(m.compilers[0].id, "clang", sizeof("clang"));
    ZV_CHECK("codec: sanitizer precedes later errors", vcs_package_attest_validate(&m) == VCS_PACKAGE_ATTEST_ERR_SANITIZER_NAME);
    memcpy(m.sanitizers[0].name, "asan", sizeof("asan"));
    ZV_CHECK("codec: test class precedes isolation", vcs_package_attest_validate(&m) == VCS_PACKAGE_ATTEST_ERR_TEST_CLASS);
    m.test_ran = true;
    ZV_CHECK("codec: isolation after earlier errors cleared", vcs_package_attest_validate(&m) == VCS_PACKAGE_ATTEST_ERR_ISOLATION);
    return failures;
}

/* Public error numbers/names are a frozen compatibility contract. */
static bool zv_codec_error_names(void)
{
    static const char *const expected[] = {
        "ok",
        "null-argument",
        "allocation-failure",
        "schema-version",
        "wire-magic",
        "wire-oversize",
        "wire-truncated",
        "wire-trailing",
        "package-root-zero",
        "release-id-zero",
        "recipe-root-zero",
        "result-class",
        "detail-code",
        "detail-text",
        "detail-required",
        "detail-forbidden",
        "compiler-count",
        "compiler-id",
        "compiler-version",
        "compiler-outcome",
        "compiler-order",
        "sanitizer-count",
        "sanitizer-name",
        "sanitizer-outcome",
        "sanitizer-order",
        "sanitizer-findings-class",
        "test-flag",
        "test-exit-canonical",
        "test-class-mismatch",
        "outcome-class-mismatch",
        "isolation-level",
        "verifier-pubkey",
        "signature-low-s",
        "signature-verify",
    };
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        if (strcmp(vcs_package_attest_error_string(
                       (enum vcs_package_attest_error)i), expected[i]) != 0)
            return false;
    }
    return strcmp(vcs_package_attest_error_string(
                      (enum vcs_package_attest_error)-1), "unknown-error") == 0 &&
           strcmp(vcs_package_attest_error_string(
                      (enum vcs_package_attest_error)34), "unknown-error") == 0 &&
           strcmp(vcs_package_attest_error_string(
                      (enum vcs_package_attest_error)65535), "unknown-error") == 0;
}

static int zv_pq_fresh(struct vcs_package_attest_pq a, uint8_t *wire)
{
    int failures = 0;
    uint8_t pin[48];
    struct vcs_package_attest_pq out, sentinel;
    memset(&sentinel, 0xa5, sizeof(sentinel));
    ZV_CHECK("pq: inclusive freshness",
        vcs_package_attest_pq_verify(wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 100, NULL, NULL) &&
        vcs_package_attest_pq_verify(wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 200, NULL, NULL) &&
        !vcs_package_attest_pq_verify(wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 99, NULL, NULL) &&
        !vcs_package_attest_pq_verify(wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 201, NULL, NULL));
    memcpy(pin, a.attester_pk, 48); pin[0] ^= 1;
    memset(&sentinel, 0xa5, sizeof(sentinel)); out = sentinel;
    ZV_CHECK("pq: wrong pin preserves output",
        !vcs_package_attest_pq_verify(wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 150, pin, &out) &&
        memcmp(&out, &sentinel, sizeof(out)) == 0);
    return failures;
}

static int zv_pq_length(uint8_t *wire)
{
    int failures = 0;
    uint8_t bad[VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES + 1];
    bool lengths = true;
    for (size_t n = 0; n < VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES; ++n)
        lengths &= !vcs_package_attest_pq_verify(wire, n, 150, NULL, NULL);
    memcpy(bad, wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES); bad[VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES] = 0;
    ZV_CHECK("pq: every truncation and trailing byte", lengths &&
        !vcs_package_attest_pq_verify(bad, sizeof(bad), 150, NULL, NULL));
    return failures;
}

static int zv_pq_tamper(uint8_t *wire)
{
    int failures = 0;
    uint8_t bad[VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES + 1];
    struct vcs_package_attest_pq out, sentinel;
    memset(&sentinel, 0xa5, sizeof(sentinel));
    static const size_t offsets[] = {0, 8, 9, 10, 11, 74, 75, 138,
        139, 171, 203, 211, 219, 267, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES - 1};
    bool tamper = true;
    for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
        memcpy(bad, wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES); bad[offsets[i]] ^= 1;
        out = sentinel;
        tamper &= !vcs_package_attest_pq_verify(bad, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 150, NULL, &out);
        tamper &= memcmp(&out, &sentinel, sizeof(out)) == 0;
    }
    ZV_CHECK("pq: all wire regions authenticated and failure output untouched", tamper);
    return failures;
}

static int zv_pq_domain(struct vcs_package_attest_pq a, const uint8_t *sk, uint8_t *wire)
{
    int failures = 0;
    uint8_t bad[VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES + 1];
    ZV_CHECK("pq: domain separated", !zcl_slhdsa_envelope_verify(
        ZCL_SLHDSA_ENV_SHAKE_192S, "z23.commons.package_attest.pq.v2",
        wire, VCS_PACKAGE_ATTEST_PQ_BODY_BYTES, a.attester_pk, 48,
        wire + VCS_PACKAGE_ATTEST_PQ_BODY_BYTES, 16224));
    memcpy(bad, wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES);
    size_t n = 0;
    bool foreign = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
    "z23.commons.package_attest.pq.v2", bad, VCS_PACKAGE_ATTEST_PQ_BODY_BYTES,
    sk, 96, bad + VCS_PACKAGE_ATTEST_PQ_BODY_BYTES, 16224, &n);
    ZV_CHECK("pq: foreign domain replay rejected", foreign &&
    !vcs_package_attest_pq_verify(bad, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 150, NULL, NULL));
    return failures;
}

static int zv_pq_matches(struct vcs_package_attest_pq a)
{
    int failures = 0;
    ZV_CHECK("pq: tuple only", vcs_package_attest_pq_matches(&a,
        a.package_name, a.target_triple, a.source_root, a.artifact_sha3) &&
        !vcs_package_attest_pq_matches(&a, "other", a.target_triple,
            a.source_root, a.artifact_sha3));
    ZV_CHECK("pq: mismatched target", !vcs_package_attest_pq_matches(&a,
    a.package_name, "arm64-linux-gnu", a.source_root, a.artifact_sha3));
    uint8_t other[32] = {0};
    ZV_CHECK("pq: mismatched source", !vcs_package_attest_pq_matches(&a,
    a.package_name, a.target_triple, other, a.artifact_sha3));
    ZV_CHECK("pq: mismatched artifact", !vcs_package_attest_pq_matches(&a,
    a.package_name, a.target_triple, a.source_root, other));
    ZV_CHECK("pq: null tuple", !vcs_package_attest_pq_matches(NULL,
    a.package_name, a.target_triple, a.source_root, a.artifact_sha3));
    return failures;
}

static int zv_pq_aliases(uint8_t *wire)
{
    int failures = 0;
    struct vcs_package_attest_pq out;
    ZV_CHECK("pq: verifier rejects all pairwise aliases",
        !vcs_package_attest_pq_verify(wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 150, wire + 219, NULL) &&
        !vcs_package_attest_pq_verify(wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 150, NULL,
            (struct vcs_package_attest_pq *)(void *)wire) &&
        !vcs_package_attest_pq_verify(wire, VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES, 150,
            out.attester_pk, &out));
    return failures;
}

static int zv_pq_reject(struct vcs_package_attest_pq a, const uint8_t *sk)
{
    int failures = 0;
    uint8_t bad[VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES + 1];
    memset(bad, 0xa5, sizeof(bad));
    struct vcs_package_attest_pq invalid = a;
    invalid.package_name[63] = 'x';
    ZV_CHECK("pq: name padding sign rejection", !vcs_package_attest_pq_sign(&invalid, sk, bad));
    invalid = a; memset(invalid.source_root, 0, 32);
    ZV_CHECK("pq: zero root sign rejection", !vcs_package_attest_pq_sign(&invalid, sk, bad));
    invalid = a; memset(invalid.artifact_sha3, 0, 32);
    ZV_CHECK("pq: zero artifact sign rejection", !vcs_package_attest_pq_sign(&invalid, sk, bad));
    invalid = a; memset(invalid.attester_pk, 0, 48);
    ZV_CHECK("pq: zero key sign rejection", !vcs_package_attest_pq_sign(&invalid, sk, bad));
    invalid = a; invalid.expires_at_unix = 99;
    ZV_CHECK("pq: inverted time sign rejection", !vcs_package_attest_pq_sign(&invalid, sk, bad));
    invalid = a; invalid.attester_pk[0] ^= 1;
    ZV_CHECK("pq: public-secret mismatch", !vcs_package_attest_pq_sign(&invalid, sk, bad));
    invalid = a; memcpy(invalid.target_triple, "amd64--gnu", 11);
    ZV_CHECK("pq: target grammar", !vcs_package_attest_pq_sign(&invalid, sk, bad));
    bool untouched = true;
    for (size_t i = 0; i < sizeof(bad); ++i) untouched &= bad[i] == 0xa5;
    ZV_CHECK("pq: all rejected signs preserve wire", untouched);
    return failures;
}

static int zv_pq_sign_alias(struct vcs_package_attest_pq a, uint8_t *sk)
{
    int failures = 0;
    uint8_t bad[VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES];
    ZV_CHECK("pq: signer rejects aliases",
    !vcs_package_attest_pq_sign((const struct vcs_package_attest_pq *)(const void *)bad, sk, bad) &&
    !vcs_package_attest_pq_sign(&a, bad, bad) &&
    !vcs_package_attest_pq_sign(&a, (const uint8_t *)(const void *)&a, bad));
    memset(bad, 0xa5, sizeof(bad));
    sk[0] ^= 1;
    ZV_CHECK("pq: corrupt secret self verification fails", !vcs_package_attest_pq_sign(&a, sk, bad));
    sk[0] ^= 1;
    bool untouched = true;
    for (size_t i = 0; i < sizeof(bad); ++i) untouched &= bad[i] == 0xa5;
    ZV_CHECK("pq: self verification failure preserves wire", untouched);
    return failures;
}

/* No assertion in this function jumps past secret cleanup. */
static int zv_pq_attest(void)
{
    int failures = 0;
    uint8_t seed[72], sk[96] = {0}, wire[VCS_PACKAGE_ATTEST_PQ_WIRE_BYTES];
    struct vcs_package_attest_pq a = {0}, out;
    memset(seed, 0x53, sizeof(seed));
    memcpy(a.package_name, "fixture_pkg-1.0", sizeof("fixture_pkg-1.0"));
    memcpy(a.target_triple, "x86_64-linux-gnu", sizeof("x86_64-linux-gnu"));
    memset(a.source_root, 1, 32);
    memset(a.artifact_sha3, 2, 32);
    a.attested_at_unix = 100;
    a.expires_at_unix = 200;
    bool ready = zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S,
        seed, sizeof(seed), a.attester_pk, 48, sk, 96) == ZCL_SLHDSA_OK;
    ZV_CHECK("pq: fixture key", ready);
    bool signed_ok = ready && vcs_package_attest_pq_sign(&a, sk, wire);
    ZV_CHECK("pq: sign and roundtrip", signed_ok &&
        vcs_package_attest_pq_verify(wire, sizeof(wire), 150, a.attester_pk, &out) &&
        memcmp(&a, &out, sizeof(a)) == 0);
    if (signed_ok) {
        failures += zv_pq_fresh(a, wire);
        failures += zv_pq_length(wire);
        failures += zv_pq_tamper(wire);
        failures += zv_pq_domain(a, sk, wire);
        failures += zv_pq_matches(a);
        failures += zv_pq_aliases(wire);
        failures += zv_pq_reject(a, sk);
        failures += zv_pq_sign_alias(a, sk);
    }
    memory_cleanse(sk, sizeof(sk));
    memory_cleanse(seed, sizeof(seed));
    return failures;
}

static int t_codec(void)
{
    int failures = 0;
    uint8_t pr[32], ri[32], rr[32];
    zv_pattern_root(0x10, pr);
    zv_pattern_root(0x40, ri);
    zv_pattern_root(0x80, rr);

    failures += zv_codec_roundtrip(pr, ri, rr);
    failures += zv_codec_kat(pr, ri, rr);

    /* Hostile wires. */
    struct vcs_package_attest a;
    if (!zv_attest(&a, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, pr, ri, rr,
                   0x42)) {
        ZV_CHECK("codec: fixture builds", false);
        return failures + 1;
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_attest_serialize(&a, &wire, &wire_len) !=
            VCS_PACKAGE_ATTEST_OK) {
        ZV_CHECK("codec: fixture serializes", false);
        return failures + 1;
    }
    failures += zv_codec_hostile_wire(wire, wire_len);
    failures += zv_codec_boundary_wire(wire, wire_len, &a);
    ZV_CHECK("codec: frozen error names and unknown bounds", zv_codec_error_names());
    failures += zv_codec_precedence(a);
    free(wire);

    failures += zv_codec_validate_rules(pr, ri, rr);
    return failures;
}

static int t_signature(void)
{
    int failures = 0;
    uint8_t pr[32], ri[32], rr[32];
    zv_pattern_root(0x10, pr);
    zv_pattern_root(0x40, ri);
    zv_pattern_root(0x80, rr);
    struct vcs_package_attest a;
    bool ok = zv_attest(&a, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, pr, ri,
                        rr, 0x42);
    ZV_CHECK("sign: signed attestation verifies",
             ok && vcs_package_attest_verify(&a) == VCS_PACKAGE_ATTEST_OK);
    struct vcs_package_attest m = a;
    m.signature[7] ^= 0x01;
    ZV_CHECK("sign: flipped signature byte",
             vcs_package_attest_verify(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_SIG_VERIFY);
    m = a;
    memset(m.signature + 32, 0xff, 32); /* s = 2^256-1 > n/2 */
    ZV_CHECK("sign: high-S malleation",
             vcs_package_attest_verify(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_SIG_LOW_S);
    m = a;
    {
        struct pubkey other;
        struct privkey osk;
        zv_keypair(0x99, &osk, &other);
        memcpy(m.verifier_pubkey, other.vch, 33);
    }
    ZV_CHECK("sign: wrong verifier key",
             vcs_package_attest_verify(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_SIG_VERIFY);
    m = a;
    m.test_exit_code ^= 1; /* tamper after signing */
    ZV_CHECK("sign: tampered field",
             vcs_package_attest_verify(&m) ==
                 VCS_PACKAGE_ATTEST_ERR_SIG_VERIFY);
    return failures;
}

/* ── 2. policy + quorum ─────────────────────────────────────────────── */

/* ── 2a. FIPS 205 SLH-DSA-SHAKE-192s signed verify policy ─────────────
 * Two authorities are derived from fixed keygen seeds. Authority A signs
 * the main policy; authority B signs one built from boundary values. Field
 * rules run on edited copies of a signed wire, which works because verify
 * decides length, header, fields, pin and window before the signature. */

static_assert(VCS_VERIFY_POLICY_PQ_SIG_BYTES ==
                  ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
              "the policy signature has the SLH-DSA-SHAKE-192s size");
static_assert(VCS_VERIFY_POLICY_PQ_PK_BYTES ==
                  ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
              "the policy authority key has the SLH-DSA-SHAKE-192s size");
static_assert(VCS_VERIFY_POLICY_PQ_SK_BYTES ==
                  ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
              "the signing key has the SLH-DSA-SHAKE-192s size");
static_assert(VCS_VERIFY_POLICY_PQ_BODY_BYTES == 220u &&
                  VCS_VERIFY_POLICY_PQ_WIRE_BYTES == 16444u,
              "the wire is the 220-byte body plus the signature");

/* Wire offsets, restated as an oracle independent of the codec. */
enum {
    ZV_PQ_VERSION = 6,
    ZV_PQ_ALG = 7,
    ZV_PQ_POLICY_ROOT = 8,
    ZV_PQ_TOOLCHAIN_ROOT = 40,
    ZV_PQ_AUTHORITY_PK = 72,
    ZV_PQ_MIN_REPRODUCERS = 120,
    ZV_PQ_MIN_REVIEWERS = 124,
    ZV_PQ_MAX_ARTIFACT = 128,
    ZV_PQ_EFFECTIVE = 136,
    ZV_PQ_EXPIRES = 144,
    ZV_PQ_FLAGS = 152,
    ZV_PQ_NAME = 156
};

/* An instant inside the main policy's window [1000, 2000]; the boundary
 * policy is valid at exactly this instant. */
#define ZV_PQ_NOW 1500u
/* Every output byte, and every output length, holds this pattern before a
 * refusal is expected; a refusal must leave it there. */
#define ZV_PQ_FILL 0xa5u
#define ZV_PQ_LEN_FILL ((size_t)0xa5a5a5a5a5a5a5a5ull)

struct zv_pq_keys {
    uint8_t pk[VCS_VERIFY_POLICY_PQ_PK_BYTES];
    uint8_t sk[VCS_VERIFY_POLICY_PQ_SK_BYTES];
};

struct zv_pq_ctx {
    struct zv_pq_keys authority_a;
    struct zv_pq_keys authority_b;
    struct vcs_verify_policy_pq policy; /* authority_a's, carried in wire */
    uint8_t wire[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    struct vcs_verify_policy_pq boundary; /* authority_b's, in boundary_wire */
    uint8_t boundary_wire[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
};

static bool zv_pq_all(const uint8_t *bytes, size_t len, uint8_t value)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != value)
            return false;
    return true;
}

/* A deterministic SLH-DSA-SHAKE-192s key pair from a patterned keygen seed. */
static bool zv_pq_keygen(struct zv_pq_keys *keys, uint8_t seed)
{
    uint8_t keygen_seed[ZCL_SLHDSA_SHAKE_192S_KEYGEN_SEED_SIZE];
    for (size_t i = 0; i < sizeof keygen_seed; i++)
        keygen_seed[i] = (uint8_t)(seed + i);
    memset(keys, 0, sizeof *keys);
    bool ok = zcl_slhdsa_keygen_internal(
                  ZCL_SLHDSA_SHAKE_192S, keygen_seed, sizeof keygen_seed,
                  keys->pk, sizeof keys->pk, keys->sk,
                  sizeof keys->sk) == ZCL_SLHDSA_OK;
    memory_cleanse(keygen_seed, sizeof keygen_seed);
    return ok;
}

static bool zv_pq_sign(const struct vcs_verify_policy_pq *policy,
                       const struct zv_pq_keys *authority, uint8_t *wire,
                       size_t cap, size_t *wire_len)
{
    return vcs_verify_policy_pq_sign(
               policy, authority->pk, sizeof authority->pk, authority->sk,
               sizeof authority->sk, wire, cap,
               wire_len) == VCS_VERIFY_POLICY_PQ_OK &&
           *wire_len == VCS_VERIFY_POLICY_PQ_WIRE_BYTES;
}

/* The main policy: a name over every character class, all four known
 * flags, and the window [1000, 2000]. */
static void zv_pq_main_policy(struct vcs_verify_policy_pq *policy,
                              const struct zv_pq_keys *authority)
{
    memset(policy, 0, sizeof *policy);
    zv_pattern_root(0x10, policy->policy_root);
    zv_pattern_root(0x40, policy->allowed_toolchain_root);
    memcpy(policy->authority_pk, authority->pk, sizeof policy->authority_pk);
    policy->min_reproducers = 2;
    policy->min_reviewers = 1;
    policy->max_artifact_bytes = 1u << 20;
    policy->effective_at_unix = 1000;
    policy->expires_at_unix = 2000;
    policy->policy_flags = VCS_VERIFY_POLICY_PQ_FLAG_KNOWN;
    snprintf(policy->policy_name, sizeof policy->policy_name,
             "commons.default_2026-v1");
}

/* The boundary policy: a 63-byte name, both minimums and the maximum at
 * their largest value, no flag, and a window valid at one instant. */
static void zv_pq_boundary_policy(struct vcs_verify_policy_pq *policy,
                                  const struct zv_pq_keys *authority)
{
    memset(policy, 0, sizeof *policy);
    zv_pattern_root(0x70, policy->policy_root);
    zv_pattern_root(0x20, policy->allowed_toolchain_root);
    memcpy(policy->authority_pk, authority->pk, sizeof policy->authority_pk);
    policy->min_reproducers = UINT32_MAX;
    policy->min_reviewers = UINT32_MAX;
    policy->max_artifact_bytes = UINT64_MAX;
    policy->effective_at_unix = ZV_PQ_NOW;
    policy->expires_at_unix = ZV_PQ_NOW;
    memset(policy->policy_name, 'a', VCS_VERIFY_POLICY_PQ_NAME_BYTES - 1);
}

static bool zv_pq_ctx_init(struct zv_pq_ctx *ctx)
{
    size_t wire_len = 0;
    memset(ctx, 0, sizeof *ctx);
    if (!zv_pq_keygen(&ctx->authority_a, 0x5a) ||
        !zv_pq_keygen(&ctx->authority_b, 0x2b))
        return false;
    zv_pq_main_policy(&ctx->policy, &ctx->authority_a);
    zv_pq_boundary_policy(&ctx->boundary, &ctx->authority_b);
    return zv_pq_sign(&ctx->policy, &ctx->authority_a, ctx->wire,
                      sizeof ctx->wire, &wire_len) &&
           zv_pq_sign(&ctx->boundary, &ctx->authority_b, ctx->boundary_wire,
                      sizeof ctx->boundary_wire, &wire_len);
}

static bool zv_pq_same(const struct vcs_verify_policy_pq *a,
                       const struct vcs_verify_policy_pq *b)
{
    return memcmp(a->policy_root, b->policy_root,
                  VCS_VERIFY_POLICY_PQ_ROOT_BYTES) == 0 &&
           memcmp(a->allowed_toolchain_root, b->allowed_toolchain_root,
                  VCS_VERIFY_POLICY_PQ_ROOT_BYTES) == 0 &&
           memcmp(a->authority_pk, b->authority_pk,
                  VCS_VERIFY_POLICY_PQ_PK_BYTES) == 0 &&
           a->min_reproducers == b->min_reproducers &&
           a->min_reviewers == b->min_reviewers &&
           a->max_artifact_bytes == b->max_artifact_bytes &&
           a->effective_at_unix == b->effective_at_unix &&
           a->expires_at_unix == b->expires_at_unix &&
           a->policy_flags == b->policy_flags &&
           memcmp(a->policy_name, b->policy_name,
                  VCS_VERIFY_POLICY_PQ_NAME_BYTES) == 0;
}

static bool zv_pq_verify_ok(const uint8_t *wire, uint64_t now,
                            const uint8_t *pin)
{
    struct vcs_verify_policy_pq out;
    memset(&out, ZV_PQ_FILL, sizeof out);
    return vcs_verify_policy_pq_verify(
               wire, VCS_VERIFY_POLICY_PQ_WIRE_BYTES, now, pin,
               &out) == VCS_VERIFY_POLICY_PQ_OK;
}

/* verify() refuses with `want` and leaves *out exactly as it found it. */
static bool zv_pq_verify_refuses(const uint8_t *wire, size_t wire_len,
                                 uint64_t now, const uint8_t *pin,
                                 enum vcs_verify_policy_pq_error want)
{
    struct vcs_verify_policy_pq out;
    memset(&out, ZV_PQ_FILL, sizeof out);
    return vcs_verify_policy_pq_verify(wire, wire_len, now, pin,
                                       &out) == want &&
           zv_pq_all((const uint8_t *)&out, sizeof out, ZV_PQ_FILL);
}

/* The same, for an edited copy of a signed wire when no pin is supplied. */
static bool zv_pq_copy_refuses(const uint8_t *copy,
                               enum vcs_verify_policy_pq_error want)
{
    return zv_pq_verify_refuses(copy, VCS_VERIFY_POLICY_PQ_WIRE_BYTES,
                                ZV_PQ_NOW, NULL, want);
}

/* A copy of the signed wire with one byte replaced. */
static void zv_pq_with_byte(const uint8_t *wire, uint8_t *copy,
                            size_t offset, uint8_t value)
{
    memcpy(copy, wire, VCS_VERIFY_POLICY_PQ_WIRE_BYTES);
    copy[offset] = value;
}

/* A copy of the signed wire with `len` bytes zeroed from `offset`. */
static void zv_pq_zeroed(const uint8_t *wire, uint8_t *copy, size_t offset,
                         size_t len)
{
    memcpy(copy, wire, VCS_VERIFY_POLICY_PQ_WIRE_BYTES);
    memset(copy + offset, 0, len);
}

/* The main wire's 220-byte body, written out by hand. */
static void zv_pq_expected_body(
    uint8_t *body, const uint8_t authority_pk[VCS_VERIFY_POLICY_PQ_PK_BYTES])
{
    static const char name[] = "commons.default_2026-v1";
    memset(body, 0, VCS_VERIFY_POLICY_PQ_BODY_BYTES);
    memcpy(body, "Z23VPQ", VCS_VERIFY_POLICY_PQ_MAGIC_BYTES);
    body[ZV_PQ_VERSION] = 1;
    body[ZV_PQ_ALG] = 1;
    for (size_t i = 0; i < VCS_VERIFY_POLICY_PQ_ROOT_BYTES; i++) {
        body[ZV_PQ_POLICY_ROOT + i] = (uint8_t)(0x10 + i);
        body[ZV_PQ_TOOLCHAIN_ROOT + i] = (uint8_t)(0x40 + i);
    }
    memcpy(body + ZV_PQ_AUTHORITY_PK, authority_pk,
           VCS_VERIFY_POLICY_PQ_PK_BYTES);
    body[ZV_PQ_MIN_REPRODUCERS] = 2;
    body[ZV_PQ_MIN_REVIEWERS] = 1;
    body[ZV_PQ_MAX_ARTIFACT + 2] = 0x10; /* 2^20 */
    body[ZV_PQ_EFFECTIVE] = 0xe8;        /* 1000 */
    body[ZV_PQ_EFFECTIVE + 1] = 0x03;
    body[ZV_PQ_EXPIRES] = 0xd0;          /* 2000 */
    body[ZV_PQ_EXPIRES + 1] = 0x07;
    body[ZV_PQ_FLAGS] = 0x0f;
    memcpy(body + ZV_PQ_NAME, name, sizeof name);
}

/* The signature verifies over exactly the 220-byte body under the policy
 * domain, and over nothing else. */
static bool zv_pq_envelope_binds(
    const uint8_t *wire,
    const uint8_t body[VCS_VERIFY_POLICY_PQ_BODY_BYTES],
    const uint8_t pk[VCS_VERIFY_POLICY_PQ_PK_BYTES])
{
    const uint8_t *sig = wire + VCS_VERIFY_POLICY_PQ_BODY_BYTES;
    const size_t body_len = VCS_VERIFY_POLICY_PQ_BODY_BYTES;
    return zcl_slhdsa_envelope_verify(
               ZCL_SLHDSA_ENV_SHAKE_192S, VCS_VERIFY_POLICY_PQ_DOMAIN, body,
               body_len, pk, VCS_VERIFY_POLICY_PQ_PK_BYTES, sig,
               VCS_VERIFY_POLICY_PQ_SIG_BYTES) &&
           !zcl_slhdsa_envelope_verify(
               ZCL_SLHDSA_ENV_SHAKE_192S, "z23.commons.verify_policy.pq.v2",
               body, body_len, pk, VCS_VERIFY_POLICY_PQ_PK_BYTES, sig,
               VCS_VERIFY_POLICY_PQ_SIG_BYTES) &&
           !zcl_slhdsa_envelope_verify(
               ZCL_SLHDSA_ENV_SHAKE_256S, VCS_VERIFY_POLICY_PQ_DOMAIN, body,
               body_len, pk, VCS_VERIFY_POLICY_PQ_PK_BYTES, sig,
               VCS_VERIFY_POLICY_PQ_SIG_BYTES) &&
           !zcl_slhdsa_envelope_verify(
               ZCL_SLHDSA_ENV_SHAKE_192S, VCS_VERIFY_POLICY_PQ_DOMAIN, body,
               body_len - 1, pk, VCS_VERIFY_POLICY_PQ_PK_BYTES, sig,
               VCS_VERIFY_POLICY_PQ_SIG_BYTES) &&
           !zcl_slhdsa_envelope_verify(
               ZCL_SLHDSA_ENV_SHAKE_192S, VCS_VERIFY_POLICY_PQ_DOMAIN, wire,
               body_len + 1, pk, VCS_VERIFY_POLICY_PQ_PK_BYTES, sig,
               VCS_VERIFY_POLICY_PQ_SIG_BYTES);
}

/* Whether sign() refuses with `want` and leaves *out_len and every watched
 * byte at the sentinel. */
static bool zv_pq_sign_refuses(
    const struct vcs_verify_policy_pq *policy, const uint8_t *pk,
    size_t pk_len, const uint8_t *sk, size_t sk_len, uint8_t *out,
    size_t out_cap, size_t *out_len, const void *watched, size_t watched_len,
    enum vcs_verify_policy_pq_error want)
{
    const enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_sign(
        policy, pk, pk_len, sk, sk_len, out, out_cap, out_len);
    return err == want && *out_len == ZV_PQ_LEN_FILL &&
           zv_pq_all(watched, watched_len, ZV_PQ_FILL);
}

/* One storage block whose members overlap on purpose. */
union zv_pq_alias {
    uint8_t bytes[VCS_VERIFY_POLICY_PQ_WIRE_BYTES + 64];
    struct {
        uint8_t head[64];
        struct vcs_verify_policy_pq policy;
    } inner;
    uint8_t pk[VCS_VERIFY_POLICY_PQ_PK_BYTES];
};

union zv_pq_out {
    uint8_t bytes[VCS_VERIFY_POLICY_PQ_WIRE_BYTES +
                  sizeof(struct vcs_verify_policy_pq)];
    struct {
        uint8_t wire[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
        struct vcs_verify_policy_pq policy;
    } after;
    struct {
        struct vcs_verify_policy_pq policy;
        uint8_t wire[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    } before;
    struct vcs_verify_policy_pq policy;
    uint8_t pk[VCS_VERIFY_POLICY_PQ_PK_BYTES];
    uint8_t sk[VCS_VERIFY_POLICY_PQ_SK_BYTES];
    size_t len;
};

static int zv_pq_wire_is_canonical(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    uint8_t expected[VCS_VERIFY_POLICY_PQ_BODY_BYTES];
    zv_pq_expected_body(expected, ctx->authority_a.pk);
    ZV_CHECK("pq policy: sign writes the canonical little-endian body",
             memcmp(ctx->wire, expected, sizeof expected) == 0);
    ZV_CHECK("pq policy: the signature binds exactly that body",
             zv_pq_envelope_binds(ctx->wire, expected, ctx->authority_a.pk));
    ZV_CHECK("pq policy: the domain is valid for the envelope",
             zcl_slhdsa_envelope_domain_valid(VCS_VERIFY_POLICY_PQ_DOMAIN));
    return failures;
}

static int zv_pq_verify_roundtrip(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    struct vcs_verify_policy_pq parsed;
    memset(&parsed, ZV_PQ_FILL, sizeof parsed);
    enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_verify(
        ctx->wire, sizeof ctx->wire, ZV_PQ_NOW, NULL, &parsed);
    ZV_CHECK("pq policy: verify publishes the signed fields",
             err == VCS_VERIFY_POLICY_PQ_OK &&
             zv_pq_same(&parsed, &ctx->policy));
    err = vcs_verify_policy_pq_verify(ctx->wire, sizeof ctx->wire, ZV_PQ_NOW,
                                      ctx->authority_a.pk, &parsed);
    ZV_CHECK("pq policy: the matching authority pin is accepted",
             err == VCS_VERIFY_POLICY_PQ_OK &&
             zv_pq_same(&parsed, &ctx->policy));
    return failures;
}

static int zv_pq_verify_length(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const enum vcs_verify_policy_pq_error wire =
        VCS_VERIFY_POLICY_PQ_ERR_WIRE;
    const size_t whole = sizeof ctx->wire;
    ZV_CHECK("pq policy: verify refuses a truncated wire",
             zv_pq_verify_refuses(ctx->wire, 0, ZV_PQ_NOW, NULL, wire) &&
             zv_pq_verify_refuses(ctx->wire, VCS_VERIFY_POLICY_PQ_BODY_BYTES,
                                  ZV_PQ_NOW, NULL, wire) &&
             zv_pq_verify_refuses(ctx->wire, whole - 1, ZV_PQ_NOW, NULL,
                                  wire));
    ZV_CHECK("pq policy: verify refuses a wire with trailing bytes",
             zv_pq_verify_refuses(ctx->wire, whole + 1, ZV_PQ_NOW, NULL,
                                  wire));
    return failures;
}

static int zv_pq_verify_header(const struct zv_pq_ctx *ctx)
{
    static const struct {
        const char *name;
        size_t offset;
        uint8_t value;
    } cases[] = {
        { "a changed first magic byte", 0, 'Y' },
        { "a changed last magic byte", 5, 'X' },
        { "another version", ZV_PQ_VERSION, 2 },
        { "another signature parameter set", ZV_PQ_ALG, 2 },
        { "a zero algorithm byte", ZV_PQ_ALG, 0 },
    };
    int failures = 0;
    uint8_t copy[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    char label[96];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        zv_pq_with_byte(ctx->wire, copy, cases[i].offset, cases[i].value);
        snprintf(label, sizeof label,
                 "pq policy: verify refuses %s as a wire error", cases[i].name);
        ZV_CHECK(label,
                 zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_WIRE));
    }
    return failures;
}

static int zv_pq_verify_fields(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const enum vcs_verify_policy_pq_error field =
        VCS_VERIFY_POLICY_PQ_ERR_FIELD;
    uint8_t copy[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    zv_pq_zeroed(ctx->wire, copy, ZV_PQ_POLICY_ROOT,
                 VCS_VERIFY_POLICY_PQ_ROOT_BYTES);
    ZV_CHECK("pq policy: a zero policy_root is refused",
             zv_pq_copy_refuses(copy, field));
    zv_pq_zeroed(ctx->wire, copy, ZV_PQ_TOOLCHAIN_ROOT,
                 VCS_VERIFY_POLICY_PQ_ROOT_BYTES);
    ZV_CHECK("pq policy: a zero allowed_toolchain_root is refused",
             zv_pq_copy_refuses(copy, field));
    zv_pq_zeroed(ctx->wire, copy, ZV_PQ_AUTHORITY_PK,
                 VCS_VERIFY_POLICY_PQ_PK_BYTES);
    ZV_CHECK("pq policy: a zero authority_pk is refused",
             zv_pq_copy_refuses(copy, field));
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_MIN_REPRODUCERS, 0);
    ZV_CHECK("pq policy: min_reproducers below 1 is refused",
             zv_pq_copy_refuses(copy, field));
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_MIN_REVIEWERS, 0);
    ZV_CHECK("pq policy: min_reviewers below 1 is refused",
             zv_pq_copy_refuses(copy, field));
    zv_pq_zeroed(ctx->wire, copy, ZV_PQ_MAX_ARTIFACT, 8);
    ZV_CHECK("pq policy: a zero max_artifact_bytes is refused",
             zv_pq_copy_refuses(copy, field));
    return failures;
}

static int zv_pq_verify_window_and_flags(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    uint8_t copy[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    /* effective_at_unix = 2001: one past expires_at_unix = 2000. */
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_EFFECTIVE, 0xd1);
    copy[ZV_PQ_EFFECTIVE + 1] = 0x07;
    ZV_CHECK("pq policy: a window that ends before it begins is refused",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_FIELD));
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_FLAGS, 0x10);
    ZV_CHECK("pq policy: an unknown low flag bit is refused",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_FLAGS));
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_FLAGS + 3, 0x80);
    ZV_CHECK("pq policy: an unknown high flag bit is refused",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_FLAGS));
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_FLAGS, 0x01);
    ZV_CHECK("pq policy: a changed but valid flag is left to the signature",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE));
    return failures;
}

static int zv_pq_verify_names(const struct zv_pq_ctx *ctx)
{
    static const struct {
        const char *name;
        size_t offset;
        uint8_t value;
    } cases[] = {
        { "an empty name", ZV_PQ_NAME, 0 },
        { "a leading uppercase letter", ZV_PQ_NAME, 'C' },
        { "an uppercase letter inside the name", ZV_PQ_NAME + 8, 'D' },
        { "a space", ZV_PQ_NAME + 8, ' ' },
        { "a slash", ZV_PQ_NAME + 8, '/' },
        { "a control byte", ZV_PQ_NAME + 8, '\n' },
        { "a non-ASCII byte", ZV_PQ_NAME + 8, 0xff },
    };
    int failures = 0;
    uint8_t copy[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    char label[96];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        zv_pq_with_byte(ctx->wire, copy, cases[i].offset, cases[i].value);
        snprintf(label, sizeof label,
                 "pq policy: verify refuses a name with %s", cases[i].name);
        ZV_CHECK(label,
                 zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_NAME));
    }
    /* The 64 bytes hold no terminator. */
    memcpy(copy, ctx->wire, sizeof copy);
    memset(copy + ZV_PQ_NAME, 'a', VCS_VERIFY_POLICY_PQ_NAME_BYTES);
    ZV_CHECK("pq policy: an unterminated 64-byte name is refused",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_NAME));
    /* The terminator is followed by a non-zero byte. */
    zv_pq_with_byte(ctx->wire, copy,
                    ZV_PQ_NAME + VCS_VERIFY_POLICY_PQ_NAME_BYTES - 1, 'x');
    ZV_CHECK("pq policy: a non-zero name tail is refused",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_NAME));
    /* "commons.default_2026-v2": another valid name. */
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_NAME + 22, '2');
    ZV_CHECK("pq policy: a changed but valid name is left to the signature",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE));
    return failures;
}

static int zv_pq_verify_freshness(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const enum vcs_verify_policy_pq_error stale =
        VCS_VERIFY_POLICY_PQ_ERR_FRESHNESS;
    const size_t whole = sizeof ctx->wire;
    ZV_CHECK("pq policy: the window is inclusive at both ends",
             zv_pq_verify_ok(ctx->wire, 1000, NULL) &&
             zv_pq_verify_ok(ctx->wire, 2000, NULL));
    ZV_CHECK("pq policy: verify refuses the instant before and after it",
             zv_pq_verify_refuses(ctx->wire, whole, 999, NULL, stale) &&
             zv_pq_verify_refuses(ctx->wire, whole, 2001, NULL, stale) &&
             zv_pq_verify_refuses(ctx->wire, whole, 0, NULL, stale) &&
             zv_pq_verify_refuses(ctx->wire, whole, UINT64_MAX, NULL,
                                  stale));
    return failures;
}

static int zv_pq_verify_pin(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const enum vcs_verify_policy_pq_error pin = VCS_VERIFY_POLICY_PQ_ERR_PIN;
    const size_t whole = sizeof ctx->wire;
    const size_t other = sizeof ctx->boundary_wire;
    uint8_t pin_bytes[VCS_VERIFY_POLICY_PQ_PK_BYTES];
    memcpy(pin_bytes, ctx->authority_a.pk, sizeof pin_bytes);
    pin_bytes[sizeof pin_bytes - 1] ^= 1;
    ZV_CHECK("pq policy: a pin one bit off is refused",
             zv_pq_verify_refuses(ctx->wire, whole, ZV_PQ_NOW, pin_bytes,
                                  pin));
    memset(pin_bytes, 0, sizeof pin_bytes);
    ZV_CHECK("pq policy: an all-zero pin is refused",
             zv_pq_verify_refuses(ctx->wire, whole, ZV_PQ_NOW, pin_bytes,
                                  pin));
    /* Authority B's policy is validly signed; A's pin must still refuse it. */
    ZV_CHECK("pq policy: another authority's signed policy fails this pin",
             zv_pq_verify_refuses(ctx->boundary_wire, other, ZV_PQ_NOW,
                                  ctx->authority_a.pk, pin));
    return failures;
}

/* A pin selects among validly signed policies and is decided before the
 * signature is verified. */
static int zv_pq_verify_pin_order(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const enum vcs_verify_policy_pq_error pin = VCS_VERIFY_POLICY_PQ_ERR_PIN;
    const size_t whole = sizeof ctx->wire;
    const size_t other = sizeof ctx->boundary_wire;
    struct vcs_verify_policy_pq parsed;
    uint8_t copy[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    memset(&parsed, ZV_PQ_FILL, sizeof parsed);
    enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_verify(
        ctx->boundary_wire, other, ZV_PQ_NOW, ctx->authority_b.pk, &parsed);
    ZV_CHECK("pq policy: another authority's signed policy passes its own pin",
             err == VCS_VERIFY_POLICY_PQ_OK &&
             zv_pq_same(&parsed, &ctx->boundary));
    ZV_CHECK("pq policy: a signed policy is accepted when no pin is requested",
             zv_pq_verify_ok(ctx->boundary_wire, ZV_PQ_NOW, NULL));
    /* min_reproducers 2 -> 3: a valid edit, so the signature is what fails. */
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_MIN_REPRODUCERS, 3);
    ZV_CHECK("pq policy: a pin mismatch is named before the signature",
             zv_pq_verify_refuses(copy, whole, ZV_PQ_NOW, ctx->authority_b.pk,
                                  pin));
    ZV_CHECK("pq policy: the matching pin lets the bad signature be named",
             zv_pq_verify_refuses(copy, whole, ZV_PQ_NOW, ctx->authority_a.pk,
                                  VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE));
    return failures;
}

static int zv_pq_verify_signature(const struct zv_pq_ctx *ctx)
{
    static const size_t offsets[] = {
        0, 1, 8000, 16000, VCS_VERIFY_POLICY_PQ_SIG_BYTES - 1
    };
    int failures = 0;
    uint8_t copy[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    char label[96];
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
        const size_t at = VCS_VERIFY_POLICY_PQ_BODY_BYTES + offsets[i];
        zv_pq_with_byte(ctx->wire, copy, at, (uint8_t)(ctx->wire[at] ^ 0x80));
        snprintf(label, sizeof label,
                 "pq policy: verify refuses a signature with byte %zu flipped",
                 offsets[i]);
        ZV_CHECK(label,
                 zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE));
    }
    /* Edits that satisfy every field rule: only the signature can tell. */
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_POLICY_ROOT, 0x99);
    ZV_CHECK("pq policy: a changed policy_root is left to the signature",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE));
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_TOOLCHAIN_ROOT, 0x99);
    ZV_CHECK("pq policy: a changed toolchain root is left to the signature",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE));
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_AUTHORITY_PK,
                    (uint8_t)(ctx->wire[ZV_PQ_AUTHORITY_PK] ^ 1));
    ZV_CHECK("pq policy: a swapped authority key is left to the signature",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE));
    zv_pq_with_byte(ctx->wire, copy, ZV_PQ_MIN_REPRODUCERS, 3);
    ZV_CHECK("pq policy: a stricter minimum is left to the signature",
             zv_pq_copy_refuses(copy, VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE));
    return failures;
}

static int zv_pq_verify_boundary(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    struct vcs_verify_policy_pq parsed;
    const size_t whole = sizeof ctx->boundary_wire;
    memset(&parsed, ZV_PQ_FILL, sizeof parsed);
    enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_verify(
        ctx->boundary_wire, whole, ZV_PQ_NOW, NULL, &parsed);
    ZV_CHECK("pq policy: a 63-byte name, the largest bounds and no flag verify",
             err == VCS_VERIFY_POLICY_PQ_OK && zv_pq_same(&parsed, &ctx->boundary));
    ZV_CHECK("pq policy: a one-instant window is valid at that instant only",
             zv_pq_verify_refuses(ctx->boundary_wire, whole, ZV_PQ_NOW - 1, NULL,
                                  VCS_VERIFY_POLICY_PQ_ERR_FRESHNESS) &&
             zv_pq_verify_refuses(ctx->boundary_wire, whole, ZV_PQ_NOW + 1, NULL,
                                  VCS_VERIFY_POLICY_PQ_ERR_FRESHNESS));
    return failures;
}

static int zv_pq_verify_alias(void)
{
    int failures = 0;
    const size_t whole = VCS_VERIFY_POLICY_PQ_WIRE_BYTES;
    const enum vcs_verify_policy_pq_error alias =
        VCS_VERIFY_POLICY_PQ_ERR_ALIAS;
    union zv_pq_alias u;
    struct vcs_verify_policy_pq out;
    memset(&out, ZV_PQ_FILL, sizeof out);
    memset(&u, ZV_PQ_FILL, sizeof u);
    enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_verify(
        u.bytes, whole, ZV_PQ_NOW, NULL, &u.inner.policy);
    ZV_CHECK("pq policy: verify refuses an output inside the wire",
             err == alias && zv_pq_all(u.bytes, sizeof u.bytes, ZV_PQ_FILL));
    memset(&u, ZV_PQ_FILL, sizeof u);
    err = vcs_verify_policy_pq_verify(u.bytes + 32, whole, ZV_PQ_NOW, NULL,
                                      &u.inner.policy);
    ZV_CHECK("pq policy: verify refuses an output that partly overlaps the wire",
             err == alias && zv_pq_all(u.bytes, sizeof u.bytes, ZV_PQ_FILL));
    err = vcs_verify_policy_pq_verify(u.bytes, whole, ZV_PQ_NOW, u.pk, &out);
    ZV_CHECK("pq policy: verify refuses a pin inside the wire",
             err == alias && zv_pq_all(u.bytes, sizeof u.bytes, ZV_PQ_FILL) &&
             zv_pq_all((const uint8_t *)&out, sizeof out, ZV_PQ_FILL));
    return failures;
}

static int zv_pq_verify_null_and_wrap(void)
{
    int failures = 0;
    const size_t whole = VCS_VERIFY_POLICY_PQ_WIRE_BYTES;
    const enum vcs_verify_policy_pq_error null = VCS_VERIFY_POLICY_PQ_ERR_NULL;
    const enum vcs_verify_policy_pq_error alias =
        VCS_VERIFY_POLICY_PQ_ERR_ALIAS;
    union zv_pq_alias u;
    struct vcs_verify_policy_pq out;
    memset(&out, ZV_PQ_FILL, sizeof out);
    memset(&u, ZV_PQ_FILL, sizeof u);
    enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_verify(
        NULL, whole, ZV_PQ_NOW, NULL, &out);
    ZV_CHECK("pq policy: verify refuses a NULL wire",
             err == null && zv_pq_all((const uint8_t *)&out, sizeof out, ZV_PQ_FILL));
    err = vcs_verify_policy_pq_verify(u.bytes, whole, ZV_PQ_NOW, NULL, NULL);
    ZV_CHECK("pq policy: verify refuses a NULL output", err == null);
    err = vcs_verify_policy_pq_verify(
        (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 64), 128, ZV_PQ_NOW, NULL,
        &out);
    ZV_CHECK("pq policy: verify refuses an extent that wraps the address space",
             err == alias && zv_pq_all((const uint8_t *)&out, sizeof out, ZV_PQ_FILL));
    err = vcs_verify_policy_pq_verify(u.bytes, SIZE_MAX, ZV_PQ_NOW, NULL, &out);
    ZV_CHECK("pq policy: verify refuses a length that wraps before its size is judged",
             err == alias && zv_pq_all((const uint8_t *)&out, sizeof out, ZV_PQ_FILL));
    return failures;
}

static int zv_pq_sign_null(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct zv_pq_keys *k = &ctx->authority_a;
    const enum vcs_verify_policy_pq_error null = VCS_VERIFY_POLICY_PQ_ERR_NULL;
    uint8_t out[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    size_t out_len = ZV_PQ_LEN_FILL;
    memset(out, ZV_PQ_FILL, sizeof out);
    bool ok = zv_pq_sign_refuses(NULL, k->pk, sizeof k->pk, k->sk, sizeof k->sk,
                                 out, sizeof out, &out_len, out, sizeof out, null);
    ok &= zv_pq_sign_refuses(&ctx->policy, NULL, VCS_VERIFY_POLICY_PQ_PK_BYTES,
                             k->sk, sizeof k->sk, out, sizeof out, &out_len, out,
                             sizeof out, null);
    ok &= zv_pq_sign_refuses(&ctx->policy, k->pk, sizeof k->pk, NULL,
                             VCS_VERIFY_POLICY_PQ_SK_BYTES, out, sizeof out,
                             &out_len, out, sizeof out, null);
    ok &= zv_pq_sign_refuses(&ctx->policy, k->pk, sizeof k->pk, k->sk,
                             sizeof k->sk, NULL, sizeof out, &out_len, out,
                             sizeof out, null);
    ok &= vcs_verify_policy_pq_sign(&ctx->policy, k->pk, sizeof k->pk, k->sk,
                                    sizeof k->sk, out, sizeof out, NULL) == null;
    ZV_CHECK("pq policy: sign refuses each missing argument and writes nothing", ok);
    return failures;
}

/* Inputs live inside the output buffer. Each is a true copy, so only the
 * alias rule stands between the call and a successful signature. */
static int zv_pq_sign_alias_ctx(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct zv_pq_keys *k = &ctx->authority_a;
    const size_t whole = VCS_VERIFY_POLICY_PQ_WIRE_BYTES;
    const enum vcs_verify_policy_pq_error alias =
        VCS_VERIFY_POLICY_PQ_ERR_ALIAS;
    union zv_pq_out u;
    size_t out_len = ZV_PQ_LEN_FILL;
    const uint8_t *tail = u.bytes + sizeof u.policy;
    memset(&u, ZV_PQ_FILL, sizeof u);
    memcpy(&u.policy, &ctx->policy, sizeof u.policy);
    enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_sign(
        &u.policy, k->pk, sizeof k->pk, k->sk, sizeof k->sk, u.bytes, whole,
        &out_len);
    ZV_CHECK("pq policy: sign refuses a policy inside the output",
             err == alias && out_len == ZV_PQ_LEN_FILL &&
             zv_pq_all(tail, sizeof u.bytes - sizeof u.policy, ZV_PQ_FILL));
    memcpy(&u.pk, k->pk, sizeof u.pk);
    err = vcs_verify_policy_pq_sign(&ctx->policy, u.pk, sizeof u.pk, k->sk,
                                    sizeof k->sk, u.bytes, whole, &out_len);
    ZV_CHECK("pq policy: sign refuses a public key inside the output",
             err == alias && out_len == ZV_PQ_LEN_FILL &&
             zv_pq_all(tail, sizeof u.bytes - sizeof u.policy, ZV_PQ_FILL));
    memcpy(&u.sk, k->sk, sizeof u.sk);
    err = vcs_verify_policy_pq_sign(&ctx->policy, k->pk, sizeof k->pk, u.sk,
                                    sizeof u.sk, u.bytes, whole, &out_len);
    memory_cleanse(u.sk, sizeof u.sk);
    ZV_CHECK("pq policy: sign refuses a secret key inside the output",
             err == alias && out_len == ZV_PQ_LEN_FILL &&
             zv_pq_all(tail, sizeof u.bytes - sizeof u.policy, ZV_PQ_FILL));
    return failures;
}

/* Output against output, an input against the length output, and the full
 * declared capacity rather than the bytes the wire needs. */
static int zv_pq_sign_extents(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct zv_pq_keys *k = &ctx->authority_a;
    const size_t whole = VCS_VERIFY_POLICY_PQ_WIRE_BYTES;
    const enum vcs_verify_policy_pq_error alias =
        VCS_VERIFY_POLICY_PQ_ERR_ALIAS;
    union zv_pq_out u;
    uint8_t out[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    size_t out_len = ZV_PQ_LEN_FILL;
    memset(&u, ZV_PQ_FILL, sizeof u);
    memset(out, ZV_PQ_FILL, sizeof out);
    enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_sign(
        &ctx->policy, k->pk, sizeof k->pk, k->sk, sizeof k->sk, u.bytes, whole,
        &u.len);
    ZV_CHECK("pq policy: sign refuses a length output inside the output",
             err == alias && zv_pq_all(u.bytes, sizeof u.bytes, ZV_PQ_FILL));
    memcpy(&u.policy, &ctx->policy, sizeof u.policy);
    err = vcs_verify_policy_pq_sign(&u.policy, k->pk, sizeof k->pk, k->sk,
                                    sizeof k->sk, out, sizeof out, &u.len);
    ZV_CHECK("pq policy: sign refuses a length output inside the policy",
             err == alias && zv_pq_all(out, sizeof out, ZV_PQ_FILL));
    memcpy(&u.after.policy, &ctx->policy, sizeof u.after.policy);
    err = vcs_verify_policy_pq_sign(&u.after.policy, k->pk, sizeof k->pk, k->sk,
                                    sizeof k->sk, u.bytes, sizeof u.bytes,
                                    &out_len);
    ZV_CHECK("pq policy: sign judges the whole declared output capacity",
             err == alias && out_len == ZV_PQ_LEN_FILL);
    return failures;
}

/* Buffers that touch without sharing a byte are not aliases, and an extent
 * that would wrap the address space is refused before its length is. */
static int zv_pq_sign_adjacent_and_wrap(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct zv_pq_keys *k = &ctx->authority_a;
    const size_t whole = VCS_VERIFY_POLICY_PQ_WIRE_BYTES;
    const enum vcs_verify_policy_pq_error alias =
        VCS_VERIFY_POLICY_PQ_ERR_ALIAS;
    union zv_pq_out u;
    uint8_t out[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    size_t out_len = ZV_PQ_LEN_FILL;
    memset(&u, ZV_PQ_FILL, sizeof u);
    memcpy(&u.after.policy, &ctx->policy, sizeof u.after.policy);
    u.after.policy.min_reviewers = 0;
    /* Adjacent is fine; the field rule is what stops this call. */
    enum vcs_verify_policy_pq_error err = vcs_verify_policy_pq_sign(
        &u.after.policy, k->pk, sizeof k->pk, k->sk, sizeof k->sk,
        u.after.wire, whole, &out_len);
    ZV_CHECK("pq policy: sign accepts an output that ends where the policy begins",
             err == VCS_VERIFY_POLICY_PQ_ERR_FIELD &&
             zv_pq_all(u.bytes, whole, ZV_PQ_FILL));
    memset(&u, ZV_PQ_FILL, sizeof u);
    memcpy(&u.before.policy, &ctx->policy, sizeof u.before.policy);
    u.before.policy.min_reviewers = 0;
    err = vcs_verify_policy_pq_sign(&u.before.policy, k->pk, sizeof k->pk, k->sk,
                                    sizeof k->sk, u.before.wire, whole, &out_len);
    ZV_CHECK("pq policy: sign accepts an output that begins where the policy ends",
             err == VCS_VERIFY_POLICY_PQ_ERR_FIELD &&
             zv_pq_all(u.bytes + sizeof u.before.policy, whole, ZV_PQ_FILL));
    memset(out, ZV_PQ_FILL, sizeof out);
    bool ok = zv_pq_sign_refuses(&ctx->policy, k->pk, sizeof k->pk, k->sk,
                                 sizeof k->sk, out, SIZE_MAX, &out_len, out,
                                 sizeof out, alias);
    ok &= zv_pq_sign_refuses(&ctx->policy, k->pk, SIZE_MAX, k->sk,
                             sizeof k->sk, out, sizeof out, &out_len, out,
                             sizeof out, alias);
    ok &= zv_pq_sign_refuses(&ctx->policy, k->pk, sizeof k->pk, k->sk, SIZE_MAX,
                             out, sizeof out, &out_len, out, sizeof out, alias);
    ZV_CHECK("pq policy: sign refuses an extent that wraps the address space", ok);
    return failures;
}

static int zv_pq_sign_keys(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct zv_pq_keys *a = &ctx->authority_a;
    const struct zv_pq_keys *b = &ctx->authority_b;
    const size_t pk = VCS_VERIFY_POLICY_PQ_PK_BYTES;
    const size_t sk = VCS_VERIFY_POLICY_PQ_SK_BYTES;
    const enum vcs_verify_policy_pq_error key = VCS_VERIFY_POLICY_PQ_ERR_KEY;
    uint8_t out[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    size_t out_len = ZV_PQ_LEN_FILL;
    memset(out, ZV_PQ_FILL, sizeof out);
    bool ok = zv_pq_sign_refuses(&ctx->policy, a->pk, pk - 1, a->sk, sk, out,
                                 sizeof out, &out_len, out, sizeof out, key);
    ok &= zv_pq_sign_refuses(&ctx->policy, a->pk, pk, a->sk, sk - 1, out,
                             sizeof out, &out_len, out, sizeof out, key);
    /* The policy names authority A. */
    ok &= zv_pq_sign_refuses(&ctx->policy, b->pk, pk, a->sk, sk, out,
                             sizeof out, &out_len, out, sizeof out, key);
    ok &= zv_pq_sign_refuses(&ctx->policy, b->pk, pk, b->sk, sk, out,
                             sizeof out, &out_len, out, sizeof out, key);
    /* sk[48..96) no longer equals pk. */
    struct zv_pq_keys broken = *a;
    broken.sk[sk - 1] ^= 1;
    ok &= zv_pq_sign_refuses(&ctx->policy, a->pk, pk, broken.sk, sk, out,
                             sizeof out, &out_len, out, sizeof out, key);
    memory_cleanse(broken.sk, sizeof broken.sk);
    ZV_CHECK("pq policy: sign refuses a wrong key length or another key", ok);
    return failures;
}

static void zv_pq_patch(struct vcs_verify_policy_pq *policy, size_t offset,
                        size_t len, uint64_t value)
{
    if (len == sizeof(uint32_t)) {
        const uint32_t narrow = (uint32_t)value;
        memcpy((uint8_t *)policy + offset, &narrow, sizeof narrow);
    } else if (len == sizeof value) {
        memcpy((uint8_t *)policy + offset, &value, sizeof value);
    } else {
        memset((uint8_t *)policy + offset, (int)(value & 0xffu), len);
    }
}

static int zv_pq_sign_field_rules(const struct zv_pq_ctx *ctx)
{
    static const struct {
        const char *name;
        size_t offset;
        size_t len;
        uint64_t value;
        enum vcs_verify_policy_pq_error want;
    } cases[] = {
        { "a zero policy_root",
          offsetof(struct vcs_verify_policy_pq, policy_root),
          VCS_VERIFY_POLICY_PQ_ROOT_BYTES, 0, VCS_VERIFY_POLICY_PQ_ERR_FIELD },
        { "a zero allowed_toolchain_root",
          offsetof(struct vcs_verify_policy_pq, allowed_toolchain_root),
          VCS_VERIFY_POLICY_PQ_ROOT_BYTES, 0, VCS_VERIFY_POLICY_PQ_ERR_FIELD },
        { "a zero authority_pk",
          offsetof(struct vcs_verify_policy_pq, authority_pk),
          VCS_VERIFY_POLICY_PQ_PK_BYTES, 0, VCS_VERIFY_POLICY_PQ_ERR_FIELD },
        { "min_reproducers below 1",
          offsetof(struct vcs_verify_policy_pq, min_reproducers), 4, 0,
          VCS_VERIFY_POLICY_PQ_ERR_FIELD },
        { "min_reviewers below 1",
          offsetof(struct vcs_verify_policy_pq, min_reviewers), 4, 0,
          VCS_VERIFY_POLICY_PQ_ERR_FIELD },
        { "a zero max_artifact_bytes",
          offsetof(struct vcs_verify_policy_pq, max_artifact_bytes), 8, 0,
          VCS_VERIFY_POLICY_PQ_ERR_FIELD },
        { "a window that ends before it begins",
          offsetof(struct vcs_verify_policy_pq, effective_at_unix), 8, 2001,
          VCS_VERIFY_POLICY_PQ_ERR_FIELD },
        { "an unknown low flag bit",
          offsetof(struct vcs_verify_policy_pq, policy_flags), 4, 0x10,
          VCS_VERIFY_POLICY_PQ_ERR_FLAGS },
        { "an unknown high flag bit",
          offsetof(struct vcs_verify_policy_pq, policy_flags), 4, 0x80000000,
          VCS_VERIFY_POLICY_PQ_ERR_FLAGS },
        { "an empty policy_name",
          offsetof(struct vcs_verify_policy_pq, policy_name), 1, 0,
          VCS_VERIFY_POLICY_PQ_ERR_NAME },
        { "a policy_name with an uppercase letter",
          offsetof(struct vcs_verify_policy_pq, policy_name), 1, 'C',
          VCS_VERIFY_POLICY_PQ_ERR_NAME },
        { "an unterminated policy_name",
          offsetof(struct vcs_verify_policy_pq, policy_name),
          VCS_VERIFY_POLICY_PQ_NAME_BYTES, 'a', VCS_VERIFY_POLICY_PQ_ERR_NAME },
        { "a non-zero policy_name tail",
          offsetof(struct vcs_verify_policy_pq, policy_name) +
              VCS_VERIFY_POLICY_PQ_NAME_BYTES - 1,
          1, 'x', VCS_VERIFY_POLICY_PQ_ERR_NAME },
    };
    int failures = 0;
    const struct zv_pq_keys *a = &ctx->authority_a;
    uint8_t out[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    size_t out_len = ZV_PQ_LEN_FILL;
    char label[96];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        struct vcs_verify_policy_pq policy = ctx->policy;
        zv_pq_patch(&policy, cases[i].offset, cases[i].len, cases[i].value);
        memset(out, ZV_PQ_FILL, sizeof out);
        out_len = ZV_PQ_LEN_FILL;
        snprintf(label, sizeof label, "pq policy: sign refuses a policy with %s",
                 cases[i].name);
        ZV_CHECK(label,
                 zv_pq_sign_refuses(&policy, a->pk, sizeof a->pk, a->sk,
                                    sizeof a->sk, out, sizeof out, &out_len, out,
                                    sizeof out, cases[i].want));
    }
    return failures;
}

static int zv_pq_sign_self_verifies(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct zv_pq_keys *a = &ctx->authority_a;
    uint8_t out[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    size_t out_len = ZV_PQ_LEN_FILL;
    memset(out, ZV_PQ_FILL, sizeof out);
    /* SK.seed no longer grows the trees the embedded public key commits to,
     * so every key check passes and the signature verifies nowhere. */
    struct zv_pq_keys broken = *a;
    broken.sk[0] ^= 0xff;
    const bool refused = zv_pq_sign_refuses(
        &ctx->policy, broken.pk, sizeof broken.pk, broken.sk,
        sizeof broken.sk, out, sizeof out, &out_len, out, sizeof out,
        VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE);
    memory_cleanse(broken.sk, sizeof broken.sk);
    ZV_CHECK("pq policy: a signature that fails self-verification is never written",
             refused);
    return failures;
}

static int zv_pq_sign_room(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct zv_pq_keys *a = &ctx->authority_a;
    const size_t whole = VCS_VERIFY_POLICY_PQ_WIRE_BYTES;
    uint8_t out[VCS_VERIFY_POLICY_PQ_WIRE_BYTES];
    uint8_t room[VCS_VERIFY_POLICY_PQ_WIRE_BYTES + 64];
    size_t out_len = ZV_PQ_LEN_FILL;
    memset(out, ZV_PQ_FILL, sizeof out);
    memset(room, ZV_PQ_FILL, sizeof room);
    ZV_CHECK("pq policy: sign refuses an output one byte below the wire size",
             zv_pq_sign_refuses(&ctx->policy, a->pk, sizeof a->pk, a->sk,
                                sizeof a->sk, out, whole - 1, &out_len, out,
                                sizeof out, VCS_VERIFY_POLICY_PQ_ERR_CAPACITY));
    /* The boundary policy again, into a larger buffer. */
    const bool again = zv_pq_sign(&ctx->boundary, &ctx->authority_b, room,
                                  sizeof room, &out_len);
    ZV_CHECK("pq policy: signing is deterministic and stops at the wire size",
             again && memcmp(room, ctx->boundary_wire, whole) == 0 &&
             zv_pq_all(room + whole, sizeof room - whole, ZV_PQ_FILL));
    return failures;
}

static int zv_pq_allows_tuple(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct vcs_verify_policy_pq *p = &ctx->policy;
    const uint8_t *toolchain = p->allowed_toolchain_root;
    const uint64_t most = 1u << 20; /* max_artifact_bytes */
    /* min_reproducers 2, min_reviewers 1. */
    ZV_CHECK("pq policy: a build on every bound is admitted",
             vcs_verify_policy_pq_allows_build(p, toolchain, 2, 1, most,
                                               ZV_PQ_NOW) &&
             vcs_verify_policy_pq_allows_build(p, toolchain, 5000, 5000, 1,
                                               ZV_PQ_NOW));
    ZV_CHECK("pq policy: one missing reproducer or reviewer is refused",
             !vcs_verify_policy_pq_allows_build(p, toolchain, 1, 1, most,
                                                ZV_PQ_NOW) &&
             !vcs_verify_policy_pq_allows_build(p, toolchain, 2, 0, most,
                                                ZV_PQ_NOW));
    ZV_CHECK("pq policy: one artifact byte over the maximum is refused",
             vcs_verify_policy_pq_allows_build(p, toolchain, 2, 1, most,
                                               ZV_PQ_NOW) &&
             !vcs_verify_policy_pq_allows_build(p, toolchain, 2, 1, most + 1,
                                                ZV_PQ_NOW));
    return failures;
}

static int zv_pq_allows_refuses(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct vcs_verify_policy_pq *p = &ctx->policy;
    uint8_t other[VCS_VERIFY_POLICY_PQ_ROOT_BYTES];
    memcpy(other, p->allowed_toolchain_root, sizeof other);
    other[sizeof other - 1] ^= 1;
    ZV_CHECK("pq policy: another toolchain root is refused",
             !vcs_verify_policy_pq_allows_build(p, other, 2, 1, 1, ZV_PQ_NOW));
    ZV_CHECK("pq policy: nothing is admitted outside the window",
             !vcs_verify_policy_pq_allows_build(p, p->allowed_toolchain_root, 2,
                                                1, 1, 999) &&
             !vcs_verify_policy_pq_allows_build(p, p->allowed_toolchain_root, 2,
                                                1, 1, 2001));
    ZV_CHECK("pq policy: a missing policy or toolchain root decides nothing",
             !vcs_verify_policy_pq_allows_build(NULL, p->allowed_toolchain_root,
                                                2, 1, 1, ZV_PQ_NOW) &&
             !vcs_verify_policy_pq_allows_build(p, NULL, 2, 1, 1, ZV_PQ_NOW));
    return failures;
}

static int zv_pq_allows_boundaries(const struct zv_pq_ctx *ctx)
{
    int failures = 0;
    const struct vcs_verify_policy_pq *b = &ctx->boundary;
    const uint8_t *toolchain = b->allowed_toolchain_root;
    ZV_CHECK("pq policy: the largest bounds admit only the largest tuple",
             vcs_verify_policy_pq_allows_build(b, toolchain, UINT32_MAX,
                                               UINT32_MAX, UINT64_MAX,
                                               ZV_PQ_NOW) &&
             !vcs_verify_policy_pq_allows_build(b, toolchain, UINT32_MAX - 1,
                                                UINT32_MAX, UINT64_MAX,
                                                ZV_PQ_NOW) &&
             !vcs_verify_policy_pq_allows_build(b, toolchain, UINT32_MAX,
                                                UINT32_MAX - 1, UINT64_MAX,
                                                ZV_PQ_NOW) &&
             !vcs_verify_policy_pq_allows_build(b, toolchain, UINT32_MAX,
                                                UINT32_MAX, UINT64_MAX,
                                                ZV_PQ_NOW + 1));
    /* Nobody signed or verified this struct: it admits nothing, not even
     * the tuple it literally contains, at time zero. */
    struct vcs_verify_policy_pq zero;
    uint8_t zero_root[VCS_VERIFY_POLICY_PQ_ROOT_BYTES] = { 0 };
    memset(&zero, 0, sizeof zero);
    ZV_CHECK("pq policy: a zeroed policy admits nothing",
             !vcs_verify_policy_pq_allows_build(&zero, zero_root, 0, 0, 0, 0));
    return failures;
}

static int zv_pq_error_strings(void)
{
    int failures = 0;
    const unsigned last = (unsigned)VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE;
    bool named = true;
    bool distinct = true;
    for (unsigned e = 0; e <= last; e++) {
        const char *text =
            vcs_verify_policy_pq_error_string((enum vcs_verify_policy_pq_error)e);
        if (text == NULL) {
            named = false;
            continue;
        }
        named &= text[0] != '\0';
        for (unsigned f = e + 1; f <= last; f++)
            distinct &=
                strcmp(text,
                       vcs_verify_policy_pq_error_string(
                           (enum vcs_verify_policy_pq_error)f)) != 0;
    }
    ZV_CHECK("pq policy: every refusal has its own non-empty name",
             named && distinct);
    ZV_CHECK("pq policy: an unknown refusal is named as unknown",
             strcmp(vcs_verify_policy_pq_error_string(
                        (enum vcs_verify_policy_pq_error)(last + 1)),
                    "unknown-error") == 0);
    return failures;
}

static int zv_pq_suite(void)
{
    int failures = 0;
    struct zv_pq_ctx ctx;
    const bool ready = zv_pq_ctx_init(&ctx);
    ZV_CHECK("pq policy: both authorities sign their fixture policy", ready);
    if (ready) {
        failures += zv_pq_wire_is_canonical(&ctx);
        failures += zv_pq_verify_roundtrip(&ctx);
        failures += zv_pq_verify_length(&ctx);
        failures += zv_pq_verify_header(&ctx);
        failures += zv_pq_verify_fields(&ctx);
        failures += zv_pq_verify_window_and_flags(&ctx);
        failures += zv_pq_verify_names(&ctx);
        failures += zv_pq_verify_freshness(&ctx);
        failures += zv_pq_verify_pin(&ctx);
        failures += zv_pq_verify_pin_order(&ctx);
        failures += zv_pq_verify_signature(&ctx);
        failures += zv_pq_verify_boundary(&ctx);
        failures += zv_pq_verify_alias();
        failures += zv_pq_verify_null_and_wrap();
        failures += zv_pq_sign_null(&ctx);
        failures += zv_pq_sign_alias_ctx(&ctx);
        failures += zv_pq_sign_extents(&ctx);
        failures += zv_pq_sign_adjacent_and_wrap(&ctx);
        failures += zv_pq_sign_keys(&ctx);
        failures += zv_pq_sign_field_rules(&ctx);
        failures += zv_pq_sign_self_verifies(&ctx);
        failures += zv_pq_sign_room(&ctx);
        failures += zv_pq_allows_tuple(&ctx);
        failures += zv_pq_allows_refuses(&ctx);
        failures += zv_pq_allows_boundaries(&ctx);
    }
    failures += zv_pq_error_strings();
    /* Unconditional: the fixture secret keys never outlive this suite. */
    memory_cleanse(ctx.authority_a.sk, sizeof ctx.authority_a.sk);
    memory_cleanse(ctx.authority_b.sk, sizeof ctx.authority_b.sk);
    return failures;
}

static int t_policy(void)
{
    int failures = 0;
    char ka[67], kb[67];
    zv_pubkey_hex(0x22, ka);
    zv_pubkey_hex(0x33, kb);

    struct vcs_verifier_policy p;
    vcs_verifier_policy_init(&p);
    char text[256];
    snprintf(text, sizeof(text), "# approved verifiers\n\n%s\n%s\n", ka,
             kb);
    enum vcs_verifier_policy_error err = VCS_VERIFIER_POLICY_OK;
    ZV_CHECK("policy: comments and blanks parse",
             vcs_verifier_policy_parse_text(&p, text, strlen(text), &err,
                                            NULL) &&
             p.count == 2);

    vcs_verifier_policy_init(&p);
    size_t line = 0;
    ZV_CHECK("policy: malformed line names the rule and line",
             !vcs_verifier_policy_parse_text(&p, "zz\n", 3, &err, &line) &&
             err == VCS_VERIFIER_POLICY_ERR_KEY_GRAMMAR && line == 1);

    vcs_verifier_policy_init(&p);
    snprintf(text, sizeof(text), "%s\n%s\n", ka, ka);
    ZV_CHECK("policy: duplicate key rejected at its line",
             !vcs_verifier_policy_parse_text(&p, text, strlen(text), &err,
                                             &line) &&
             err == VCS_VERIFIER_POLICY_ERR_DUPLICATE && line == 2);

    vcs_verifier_policy_init(&p);
    {
        char offcurve[67];
        snprintf(offcurve, sizeof(offcurve),
                 "0200000000000000000000000000000000000000000000000000000000"
                 "00000000");
        ZV_CHECK("policy: off-curve key rejected",
                 !vcs_verifier_policy_parse_text(&p, offcurve,
                                                 strlen(offcurve), &err,
                                                 NULL) &&
                 err == VCS_VERIFIER_POLICY_ERR_KEY_OFFCURVE);
    }

    /* The 64-key bound. */
    vcs_verifier_policy_init(&p);
    bool bound_ok = true;
    for (size_t i = 0; i < VCS_VERIFIER_POLICY_MAX_KEYS; i++) {
        uint8_t key[33];
        struct privkey sk;
        struct pubkey pk;
        if (!zv_keypair((uint8_t)(0x30 + i), &sk, &pk)) {
            bound_ok = false;
            break;
        }
        memcpy(key, pk.vch, 33);
        if (!vcs_verifier_policy_add(&p, key, &err)) {
            bound_ok = false;
            break;
        }
    }
    if (bound_ok) {
        uint8_t extra[33];
        struct privkey sk;
        struct pubkey pk;
        zv_keypair(0x01, &sk, &pk);
        memcpy(extra, pk.vch, 33);
        bound_ok = !vcs_verifier_policy_add(&p, extra, &err) &&
                   err == VCS_VERIFIER_POLICY_ERR_TOO_MANY;
    }
    ZV_CHECK("policy: 64-key bound", bound_ok);
    failures += zv_pq_suite();
    return failures;
}

struct zv_quorum_ctx {
    uint8_t package_root[32];
    uint8_t release_id[32];
    uint8_t recipe_root[32];
    uint8_t publisher[33];
    struct vcs_verifier_policy policy;
};

static void zv_quorum_ctx_init(struct zv_quorum_ctx *ctx)
{
    zv_pattern_root(0x10, ctx->package_root);
    zv_pattern_root(0x40, ctx->release_id);
    zv_pattern_root(0x80, ctx->recipe_root);
    struct privkey sk;
    struct pubkey pk;
    zv_keypair(0x11, &sk, &pk);
    memcpy(ctx->publisher, pk.vch, 33);
    vcs_verifier_policy_init(&ctx->policy);
    for (uint8_t seed = 0x22; seed <= 0x25; seed++) {
        zv_keypair(seed, &sk, &pk);
        vcs_verifier_policy_add(&ctx->policy, pk.vch, NULL);
    }
}

static bool zv_row_rule_is(const struct vcs_verify_quorum *q, size_t i,
                           enum vcs_verify_row_rule rule)
{
    return i < q->row_count && q->rows[i].rule == rule;
}

static int zq_two_matching(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* 2-of-N approved matching -> verified. */
    struct vcs_verify_candidate cands[2];
    cands[0].parsed = zv_attest(&cands[0].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x23);
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: two approved matching verify",
             cands[0].parsed && cands[1].parsed && q.verified &&
             q.quorum_reached && q.quorum_signers == 2 &&
             q.quorum_class == VCS_PACKAGE_ATTEST_RESULT_TEST_PASS &&
             zv_row_rule_is(&q, 0, VCS_VERIFY_ROW_COUNTED) &&
             zv_row_rule_is(&q, 1, VCS_VERIFY_ROW_COUNTED));
    return failures;
}


static int zq_three_matching(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* Three matching signers count three. */
    struct vcs_verify_candidate cands[3];
    for (size_t i = 0; i < 3; i++)
        cands[i].parsed = zv_attest(
            &cands[i].attestation, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
            ctx->package_root, ctx->release_id, ctx->recipe_root,
            (uint8_t)(0x22 + i));
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 3, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: 3-of-N counts three signers",
             q.verified && q.quorum_signers == 3);
    return failures;
}


static int zq_mixed_classes(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* Non-matching classes never reach a quorum. */
    struct vcs_verify_candidate cands[2];
    cands[0].parsed = zv_attest(&cands[0].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_FAIL,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x23);
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: different result classes do not verify",
             !q.verified && !q.quorum_reached &&
             q.counted == 2);
    return failures;
}


static int zq_unapproved_signer(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* An unapproved key is named and never counted. */
    struct vcs_verify_candidate cands[2];
    cands[0].parsed = zv_attest(&cands[0].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x44); /* not listed */
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: unapproved signer named, no quorum",
             !q.verified && q.counted == 1 &&
             zv_row_rule_is(&q, 1, VCS_VERIFY_ROW_SIGNER_NOT_APPROVED));
    return failures;
}


static int zq_self_verification(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* Self-verification (publisher == verifier) is rejected even when the
     * operator foolishly approved the publisher key. */
    struct vcs_verifier_policy with_self;
    vcs_verifier_policy_init(&with_self);
    vcs_verifier_policy_add(&with_self, ctx->publisher, NULL);
    struct privkey sk;
    struct pubkey pk;
    zv_keypair(0x22, &sk, &pk);
    vcs_verifier_policy_add(&with_self, pk.vch, NULL);
    struct vcs_verify_candidate cands[2];
    cands[0].parsed = zv_attest(&cands[0].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x11); /* publisher */
    cands[1].parsed = zv_attest(&cands[1].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &with_self, &q);
    ZV_CHECK("quorum: self-verification rejected",
             !q.verified && q.counted == 1 &&
             zv_row_rule_is(&q, 0, VCS_VERIFY_ROW_SELF_VERIFICATION));
    return failures;
}


static int zq_duplicate_signer(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* A duplicate signer counts once (second attestation differs in the
     * compiler versions — it still MATCHES on roots+class). */
    struct vcs_verify_candidate cands[2];
    cands[0].parsed = zv_attest(&cands[0].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    if (cands[1].parsed)
        snprintf(cands[1].attestation.compilers[1].version,
                 sizeof(cands[1].attestation.compilers[1].version),
                 "14.1.0");
    /* Re-sign after the field change. */
    struct privkey sk;
    struct pubkey pk;
    zv_keypair(0x22, &sk, &pk);
    cands[1].parsed = cands[1].parsed &&
                      zv_sign_attest(&cands[1].attestation, &sk);
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: duplicate signer counts once",
             !q.verified && q.counted == 1 &&
             zv_row_rule_is(&q, 1, VCS_VERIFY_ROW_DUPLICATE_SIGNER));
    return failures;
}


static int zq_fail_class(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* A quorum on a FAIL class is reached but never "verified". */
    struct vcs_verify_candidate cands[2];
    cands[0].parsed = zv_attest(&cands[0].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_BUILD_FAIL,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_BUILD_FAIL,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x23);
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: fail-class quorum is not verified",
             !q.verified && q.quorum_reached && q.quorum_signers == 2 &&
             q.quorum_class == VCS_PACKAGE_ATTEST_RESULT_BUILD_FAIL);
    return failures;
}


static int zq_recipe_mismatch(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* A different recipe root is a named mismatch, never a match. */
    uint8_t other_recipe[32];
    zv_pattern_root(0x90, other_recipe);
    struct vcs_verify_candidate cands[2];
    cands[0].parsed = zv_attest(&cands[0].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                other_recipe, 0x33);
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: recipe mismatch named, no quorum",
             !q.verified && q.counted == 1 &&
             zv_row_rule_is(&q, 1, VCS_VERIFY_ROW_RECIPE_ROOT_MISMATCH));
    return failures;
}


static int zq_invalid_named(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    /* An invalid signature and an unparseable wire are named invalid. */
    struct vcs_verify_candidate cands[3];
    cands[0].parsed = zv_attest(&cands[0].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
                                VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ctx->package_root, ctx->release_id,
                                ctx->recipe_root, 0x33);
    if (cands[1].parsed)
        cands[1].attestation.signature[0] ^= 0x01;
    cands[2].parsed = false;
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 3, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: invalid attestations named",
             !q.verified && q.counted == 1 &&
             zv_row_rule_is(&q, 1, VCS_VERIFY_ROW_ATTESTATION_INVALID) &&
             zv_row_rule_is(&q, 2, VCS_VERIFY_ROW_ATTESTATION_INVALID) &&
             !q.rows[2].has_pubkey);
    return failures;
}


static int zq_selected_signer_recovery(const struct zv_quorum_ctx *ctx,
                                        const uint8_t other[32])
{
    int failures = 0;
    struct vcs_verify_candidate cands[3];
    cands[0].parsed = zv_attest(&cands[0].attestation,
        VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, ctx->package_root, other,
        ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
        VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, ctx->package_root, ctx->release_id,
        ctx->recipe_root, 0x23);
    cands[2].parsed = zv_attest(&cands[2].attestation,
        VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, ctx->package_root, ctx->release_id,
        ctx->recipe_root, 0x22);
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 3, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: wrong release does not consume signer's valid vote",
             cands[0].parsed && cands[1].parsed && cands[2].parsed &&
             q.verified && q.counted == 2 &&
             zv_row_rule_is(&q, 0, VCS_VERIFY_ROW_RELEASE_ID_MISMATCH) &&
             zv_row_rule_is(&q, 1, VCS_VERIFY_ROW_COUNTED) &&
             zv_row_rule_is(&q, 2, VCS_VERIFY_ROW_COUNTED));
    return failures;
}

static int zq_selected_release(const struct zv_quorum_ctx *ctx)
{
    int failures = 0;
    uint8_t other[32];
    zv_pattern_root(0x60, other);
    struct vcs_verify_candidate cands[3];
    cands[0].parsed = zv_attest(&cands[0].attestation,
        VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, ctx->package_root, ctx->release_id,
        ctx->recipe_root, 0x22);
    cands[1].parsed = zv_attest(&cands[1].attestation,
        VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, ctx->package_root, other,
        ctx->recipe_root, 0x23);
    struct vcs_verify_quorum q;
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: different releases do not combine",
             cands[0].parsed && cands[1].parsed && !q.verified && q.counted == 1 &&
             zv_row_rule_is(&q, 1, VCS_VERIFY_ROW_RELEASE_ID_MISMATCH));
    cands[0].parsed = zv_attest(&cands[0].attestation,
        VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, ctx->package_root, other,
        ctx->recipe_root, 0x22);
    vcs_verify_evaluate(cands, 2, ctx->package_root, ctx->release_id, ctx->recipe_root,
                        ctx->publisher, &ctx->policy, &q);
    ZV_CHECK("quorum: another release cannot verify selected release",
             cands[0].parsed && cands[1].parsed && !q.verified && q.counted == 0 &&
             zv_row_rule_is(&q, 0, VCS_VERIFY_ROW_RELEASE_ID_MISMATCH) &&
             zv_row_rule_is(&q, 1, VCS_VERIFY_ROW_RELEASE_ID_MISMATCH));
    failures += zq_selected_signer_recovery(ctx, other);
    return failures;
}

static int t_quorum(void)
{
    int failures = 0;
    struct zv_quorum_ctx ctx;
    zv_quorum_ctx_init(&ctx);

    failures += zq_two_matching(&ctx);
    failures += zq_three_matching(&ctx);
    failures += zq_mixed_classes(&ctx);
    failures += zq_unapproved_signer(&ctx);
    failures += zq_self_verification(&ctx);
    failures += zq_duplicate_signer(&ctx);
    failures += zq_fail_class(&ctx);
    failures += zq_recipe_mismatch(&ctx);
    failures += zq_invalid_named(&ctx);
    failures += zq_selected_release(&ctx);
    return failures;
}

/* ── 3. zcode package verify command ────────────────────────────────── */

struct zv_cmd {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void zv_cmd_init(struct zv_cmd *c, const char *datadir,
                        const char *root_hex)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    zcl_command_reply_init(&c->reply, "zcl.zcode_verify_test.v1");
    (void)json_push_kv_str(&c->input, "datadir", datadir);
    (void)json_push_kv_str(&c->input, "root", root_hex);
}

static void zv_cmd_free(struct zv_cmd *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

/* Publish one tiny fixture package into <store>: manifest + chunks +
 * recipe + a signed release by publisher key 0x11. Fills the roots.
 * `program_content` (nullable) adds `app/main.c` as a recipe PROGRAM, which
 * raises the recipe to schema 2 and makes the verifier link and emit
 * bin/<package short name>; NULL keeps the historical library-only,
 * schema-1 fixture byte-for-byte. */
static bool zv_fixture_make_dirs(const char *store)
{
    char dir[4400];
    static const char *const subdirs[] = {
        "manifests", "staging", "pins", "releases", "recipes",
        "attestations", "cas/sha3",
    };
    for (size_t i = 0; i < sizeof(subdirs) / sizeof(subdirs[0]); i++) {
        snprintf(dir, sizeof(dir), "%s/%s", store, subdirs[i]);
        if (!zv_mkdir_p(dir))
            return false;
    }
    return true;
}

static bool zv_fixture_write_files(const char *store, const char *src_content,
                                   const char *test_content,
                                   const char *program_content,
                                   uint8_t package_root_out[32])
{
    struct {
        const char *path;
        const char *content;
    } files[] = {
        { "src/add.h", "#pragma once\nint add(int a, int b);\n" },
        { "src/add.c", src_content },
        { "test/test_add.c", test_content },
        { "app/main.c", program_content },
    };
    const size_t file_count = program_content ? 4u : 3u;
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    bool ok = true;
    for (size_t i = 0; i < file_count && ok; i++) {
        size_t len = strlen(files[i].content);
        uint8_t hash[32];
        struct sha3_256_ctx c;
        sha3_256_init(&c);
        sha3_256_write(&c, (const uint8_t *)files[i].content, len);
        sha3_256_finalize(&c, hash);
        ok = vcs_package_manifest_add(&m, files[i].path,
                                      VCS_PACKAGE_MODE_FILE, len, hash, 1);
        if (ok) {
            char hex[65];
            zv_hex_enc(hash, 32, hex);
            char chunk_dir[4400];
            snprintf(chunk_dir, sizeof(chunk_dir), "%s/cas/sha3/%.2s",
                     store, hex);
            char chunk_path[4400];
            snprintf(chunk_path, sizeof(chunk_path), "%s/%s", chunk_dir,
                     hex);
            ok = zv_mkdir_p(chunk_dir) &&
                 zv_write_file(chunk_path, files[i].content, len, 0600);
        }
    }
    if (ok)
        ok = vcs_package_manifest_root(&m, package_root_out);
    uint8_t *mwire = NULL;
    size_t mwire_len = 0;
    if (ok)
        ok = vcs_package_manifest_serialize(&m, &mwire, &mwire_len);
    vcs_package_manifest_free(&m);
    if (!ok)
        return false;
    char root_hex[65];
    zv_hex_enc(package_root_out, 32, root_hex);
    char path[4400];
    snprintf(path, sizeof(path), "%s/manifests/%s", store, root_hex);
    ok = zv_write_file(path, mwire, mwire_len, 0600);
    free(mwire);
    return ok;
}

static bool zv_fixture_write_recipe_mode(const char *store,
                                    const char *program_content, bool static_pie,
                                    uint8_t recipe_root_out[32])
{
    struct vcs_package_recipe r;
    vcs_package_recipe_init(&r);
    bool ok = vcs_package_recipe_add_header(&r, "src/add.h", NULL) &&
              vcs_package_recipe_add_source(&r, "src/add.c", NULL) &&
              vcs_package_recipe_add_test_source(&r, "test/test_add.c",
                                                 NULL) &&
              vcs_package_recipe_add_include_dir(&r, "src", NULL) &&
              vcs_package_recipe_add_library(&r,
                                             VCS_PACKAGE_RECIPE_LIB_LIBC,
                                             NULL) &&
              (!program_content ||
               vcs_package_recipe_add_program(&r, "app/main.c", NULL));
    if (ok && static_pie) ok = vcs_package_recipe_set_static_pie(&r);
    vcs_package_recipe_set_test_limits(&r, 0, 60,
                                       UINT64_C(64) * 1024u * 1024u);
    uint8_t *rwire = NULL;
    size_t rwire_len = 0;
    if (ok)
        ok = vcs_package_recipe_root(&r, recipe_root_out) ==
                 VCS_PACKAGE_RECIPE_OK &&
             vcs_package_recipe_serialize(&r, &rwire, &rwire_len) ==
                 VCS_PACKAGE_RECIPE_OK;
    vcs_package_recipe_free(&r);
    if (!ok)
        return false;
    char rroot_hex[65];
    zv_hex_enc(recipe_root_out, 32, rroot_hex);
    char path[4400];
    snprintf(path, sizeof(path), "%s/recipes/%s", store, rroot_hex);
    ok = zv_write_file(path, rwire, rwire_len, 0600);
    free(rwire);
    return ok;
}

static bool zv_fixture_write_recipe(const char *store, const char *program_content,
                                    uint8_t recipe_root_out[32])
{
    return zv_fixture_write_recipe_mode(store, program_content, false, recipe_root_out);
}

static bool zv_fixture_write_release_at(const char *store, unsigned sequence,
                                        const uint8_t package_root[32],
                                        const uint8_t recipe_root[32],
                                        uint8_t release_id_out[32])
{
    struct privkey sk;
    struct pubkey pk;
    if (!zv_keypair(0x11, &sk, &pk))
        return false;
    struct vcs_package_release rel;
    memset(&rel, 0, sizeof(rel));
    rel.schema_version = VCS_PACKAGE_RELEASE_VERSION;
    snprintf(rel.name, sizeof(rel.name), "alice/addpkg");
    snprintf(rel.semver, sizeof(rel.semver), "1.0.%u", sequence - 1u);
    memcpy(rel.package_root, package_root, 32);
    rel.has_parent = false;
    memcpy(rel.publisher_pubkey, pk.vch, COMPRESSED_PUBLIC_KEY_SIZE);
    rel.publisher_sequence = sequence;
    /* Empty reward is valid for this attestation fixture. A made-up t1
     * address would be rejected when the persisted release is replayed. */
    snprintf(rel.license, sizeof(rel.license), "MIT");
    memcpy(rel.recipe_root, recipe_root, 32);
    rel.has_znam = false;
    snprintf(rel.chain_id, sizeof(rel.chain_id), "zclassic-main");
    uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES];
    if (vcs_package_release_id(&rel, id) != VCS_PACKAGE_RELEASE_OK)
        return false;
    struct uint256 hash;
    memcpy(hash.data, id, 32);
    unsigned char compact[COMPACT_SIGNATURE_SIZE];
    if (!privkey_sign_compact(&sk, &hash, compact))
        return false;
    memcpy(rel.signature, compact + 1, VCS_PACKAGE_RELEASE_SIGNATURE_BYTES);
    if (vcs_package_release_verify(&rel) != VCS_PACKAGE_RELEASE_OK)
        return false;
    uint8_t *relwire = NULL;
    size_t relwire_len = 0;
    if (vcs_package_release_serialize(&rel, &relwire, &relwire_len) !=
        VCS_PACKAGE_RELEASE_OK)
        return false;
    memcpy(release_id_out, id, 32);
    char id_hex[65];
    zv_hex_enc(id, 32, id_hex);
    char path[4400];
    snprintf(path, sizeof(path), "%s/releases/%s", store, id_hex);
    bool ok = zv_write_file(path, relwire, relwire_len, 0600);
    free(relwire);
    return ok;
}

static bool zv_fixture_write_release(const char *store,
                                     const uint8_t package_root[32],
                                     const uint8_t recipe_root[32],
                                     uint8_t release_id_out[32])
{
    return zv_fixture_write_release_at(store, 1u, package_root, recipe_root,
                                       release_id_out);
}

static bool zv_publish_fixture_ex(const char *store, const char *src_content,
                                  const char *test_content,
                                  const char *program_content,
                                  uint8_t package_root_out[32],
                                  uint8_t release_id_out[32],
                                  uint8_t recipe_root_out[32])
{
    if (!zv_fixture_make_dirs(store))
        return false;
    if (!zv_fixture_write_files(store, src_content, test_content,
                                program_content, package_root_out))
        return false;
    if (!zv_fixture_write_recipe(store, program_content, recipe_root_out))
        return false;
    return zv_fixture_write_release(store, package_root_out,
                                    recipe_root_out, release_id_out);
}

/* The historical library-only fixture: no program, recipe schema 1. */
static bool zv_publish_fixture(const char *store, const char *src_content,
                               const char *test_content,
                               uint8_t package_root_out[32],
                               uint8_t release_id_out[32],
                               uint8_t recipe_root_out[32])
{
    return zv_publish_fixture_ex(store, src_content, test_content, NULL,
                                 package_root_out, release_id_out,
                                 recipe_root_out);
}

/* Persist one signed attestation into <store>/attestations. */
static bool zv_store_attestation(const char *store, uint8_t cls,
                                 const uint8_t package_root[32],
                                 const uint8_t release_id[32],
                                 const uint8_t recipe_root[32],
                                 uint8_t signer_seed)
{
    struct vcs_package_attest a;
    if (!zv_attest(&a, cls, package_root, release_id, recipe_root,
                   signer_seed))
        return false;
    uint8_t id[32];
    if (vcs_package_attest_id(&a, id) != VCS_PACKAGE_ATTEST_OK)
        return false;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_attest_serialize(&a, &wire, &wire_len) !=
        VCS_PACKAGE_ATTEST_OK)
        return false;
    char id_hex[65];
    zv_hex_enc(id, 32, id_hex);
    char path[4400];
    snprintf(path, sizeof(path), "%s/attestations/%s", store, id_hex);
    bool ok = zv_write_file(path, wire, wire_len, 0600);
    free(wire);
    return ok;
}

static bool zv_write_policy(const char *store)
{
    char ka[67], kb[67];
    if (!zv_pubkey_hex(0x22, ka) || !zv_pubkey_hex(0x33, kb))
        return false;
    char text[256];
    int n = snprintf(text, sizeof(text),
                     "# local approved verifiers\n%s\n%s\n", ka, kb);
    char path[4400];
    snprintf(path, sizeof(path), "%s/approved_verifiers", store);
    return n > 0 && zv_write_file(path, text, (size_t)n, 0600);
}

/* ── 3b. bit-identical reproduction fixtures ────────────────────────── */

/* One installable build receipt: two committed outputs seeded by
 * out_seed, under a fixed lock root. compiler_version varies the receipt
 * id (a distinct build event) without touching the output set. */
static bool zv_receipt(struct vcs_package_build_receipt *r,
                       const uint8_t package_root[32],
                       const uint8_t recipe_root[32],
                       const char *compiler_version, uint8_t out_seed)
{
    vcs_package_build_receipt_init(r);
    memcpy(r->package_root, package_root, 32);
    memcpy(r->recipe_root, recipe_root, 32);
    zv_pattern_root(0x77, r->lock_root);
    snprintf(r->compiler_id, sizeof(r->compiler_id), "gcc");
    snprintf(r->compiler_version, sizeof(r->compiler_version), "%s",
             compiler_version);
    snprintf(r->flags, sizeof(r->flags), "-std=c23 -O1");
    r->result_class = (uint8_t)VCS_PACKAGE_BUILD_RESULT_TEST_PASS;
    r->isolation = (uint8_t)VCS_PACKAGE_BUILD_ISOLATION_FULL;
    r->test_ran = true;
    r->test_exit_code = 0;
    uint8_t h1[32], h2[32];
    zv_pattern_root(out_seed, h1);
    zv_pattern_root((uint8_t)(out_seed + 1u), h2);
    return vcs_package_build_add_output(r, "include/add.h", h1, 100) ==
               VCS_PACKAGE_BUILD_OK &&
           vcs_package_build_add_output(r, "lib/libaddpkg.a", h2, 4096) ==
               VCS_PACKAGE_BUILD_OK;
}

/* Persist one receipt under <receipts_dir>/<receipt-id-hex> (the install
 * lifecycle's filing convention). */
static bool zv_store_receipt(const char *receipts_dir,
                             const struct vcs_package_build_receipt *r)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_build_serialize(r, &wire, &wire_len) !=
        VCS_PACKAGE_BUILD_OK)
        return false;
    uint8_t id[32];
    bool ok = vcs_package_build_id(r, id) == VCS_PACKAGE_BUILD_OK;
    if (ok) {
        char id_hex[65];
        zv_hex_enc(id, 32, id_hex);
        char path[4400];
        int n = snprintf(path, sizeof(path), "%s/%s", receipts_dir, id_hex);
        ok = n > 0 && (size_t)n < sizeof(path) &&
             zv_mkdir_p(receipts_dir) &&
             zv_write_file(path, wire, wire_len, 0600);
    }
    free(wire);
    return ok;
}

static int t_build_receipt_v2(void)
{
    int failures = 0;
    uint8_t package_root[32], recipe_root[32], capsule_root[32];
    zv_pattern_root(0x50, package_root);
    zv_pattern_root(0x51, recipe_root);
    zv_pattern_root(0x52, capsule_root);

    /* A receipt init defaults to schema v1 with no capsule; binding a
     * capsule root bumps it to v2. */
    struct vcs_package_build_receipt r;
    ZV_CHECK("receipt v2: fixture builds",
             zv_receipt(&r, package_root, recipe_root, "14.2.0", 0x40));
    ZV_CHECK("receipt v2: init is v1, no capsule",
             r.schema_version == VCS_PACKAGE_BUILD_VERSION_MIN &&
             !r.has_toolchain_capsule);
    ZV_CHECK("receipt v2: zero capsule root rejected",
             vcs_package_build_set_toolchain_capsule(
                 &r, (const uint8_t[32]){ 0 }) == VCS_PACKAGE_BUILD_ERR_CAPSULE &&
             !r.has_toolchain_capsule);
    ZV_CHECK("receipt v2: capsule bind bumps schema",
             vcs_package_build_set_toolchain_capsule(&r, capsule_root) ==
                 VCS_PACKAGE_BUILD_OK &&
             r.schema_version == VCS_PACKAGE_BUILD_VERSION &&
             r.has_toolchain_capsule);

    /* Round-trip: v2 wire preserves the capsule and is exactly 32 bytes
     * longer than the same receipt's v1 wire. */
    uint8_t *wire2 = NULL;
    size_t wire2_len = 0;
    ZV_CHECK("receipt v2: serializes",
             vcs_package_build_serialize(&r, &wire2, &wire2_len) ==
                 VCS_PACKAGE_BUILD_OK);
    struct vcs_package_build_receipt back;
    ZV_CHECK("receipt v2: parse round-trips capsule",
             vcs_package_build_parse(wire2, wire2_len, &back) ==
                 VCS_PACKAGE_BUILD_OK &&
             back.schema_version == VCS_PACKAGE_BUILD_VERSION &&
             back.has_toolchain_capsule &&
             memcmp(back.toolchain_capsule_root, capsule_root, 32) == 0 &&
             back.output_count == r.output_count);
    struct vcs_package_build_receipt v1;
    ZV_CHECK("receipt v2: v1 twin builds",
             zv_receipt(&v1, package_root, recipe_root, "14.2.0", 0x40));
    uint8_t *wire1 = NULL;
    size_t wire1_len = 0;
    ZV_CHECK("receipt v2: v1 twin serializes",
             vcs_package_build_serialize(&v1, &wire1, &wire1_len) ==
                 VCS_PACKAGE_BUILD_OK);
    ZV_CHECK("receipt v2: v2 wire = v1 wire + 32 bytes",
             wire2_len == wire1_len + 32u);

    /* v1 wires still parse (old evidence is never orphaned), and a v1
     * wire with its version byte flipped to 2 is truncated, never
     * misparsed. */
    struct vcs_package_build_receipt old;
    ZV_CHECK("receipt v2: v1 wire still parses",
             vcs_package_build_parse(wire1, wire1_len, &old) ==
                 VCS_PACKAGE_BUILD_OK &&
             old.schema_version == VCS_PACKAGE_BUILD_VERSION_MIN &&
             !old.has_toolchain_capsule);
    wire1[8] = (uint8_t)VCS_PACKAGE_BUILD_VERSION;
    wire1[9] = 0;
    ZV_CHECK("receipt v2: relabeled v1 wire fails closed",
             vcs_package_build_parse(wire1, wire1_len, &old) !=
                 VCS_PACKAGE_BUILD_OK);
    free(wire1);
    free(wire2);

    /* Byte-identity ignores the toolchain on purpose: the v1 twin and the
     * v2 capsule receipt commit the same outputs, so they MATCH — and
     * their receipt ids differ, so they count as two build events. */
    struct vcs_reproduce_verdict v;
    vcs_package_reproduce_compare(&v1, &r, &v);
    uint8_t id1[32], id2[32];
    bool ids = vcs_package_build_id(&v1, id1) == VCS_PACKAGE_BUILD_OK &&
               vcs_package_build_id(&r, id2) == VCS_PACKAGE_BUILD_OK;
    ZV_CHECK("receipt v2: cross-schema reproduction MATCHes, ids differ",
             v.reproduced && v.rule == VCS_REPRODUCE_MATCH && ids &&
             memcmp(id1, id2, 32) != 0);
    return failures;
}

static int zr_scan_missing(const char *missing, const uint8_t package_root[32],
                           const uint8_t recipe_root[32])
{
    int failures = 0;
    struct vcs_reproduce_report rep;
    ZV_CHECK("reproduce: a missing receipts dir is an empty report",
             vcs_package_reproduce_scan(missing, package_root, recipe_root,
                                        &rep) &&
             !rep.reproduced && rep.matching == 0 && rep.row_count == 0);
    return failures;
}

static int zr_scan_counts(const char *receipts_dir,
                          const struct vcs_package_build_receipt *ref,
                          const struct vcs_package_build_receipt *third,
                          const uint8_t package_root[32],
                          const uint8_t recipe_root[32])
{
    int failures = 0;
    struct vcs_reproduce_report rep;
    ZV_CHECK("reproduce: one build recorded, none reproduced",
             zv_store_receipt(receipts_dir, ref) &&
             vcs_package_reproduce_scan(receipts_dir, package_root,
                                        recipe_root, &rep) &&
             !rep.reproduced && rep.matching == 1 && rep.row_count == 1 &&
             rep.rows[0].reference);
    ZV_CHECK("reproduce: two distinct builds agreeing reproduce",
             zv_store_receipt(receipts_dir, third) &&
             vcs_package_reproduce_scan(receipts_dir, package_root,
                                        recipe_root, &rep) &&
             rep.reproduced && rep.matching == 2 && rep.row_count == 2 &&
             rep.rows[0].reference && !rep.rows[1].reference &&
             rep.rows[1].rule == VCS_REPRODUCE_MATCH);
    return failures;
}

static int zr_scan_foreign(const char *receipts_dir,
                           const uint8_t recipe_root[32],
                           const uint8_t package_root[32])
{
    int failures = 0;
    struct vcs_reproduce_report rep;
    /* A foreign package's receipt in the same dir is not counted. */
    uint8_t foreign_root[32];
    zv_pattern_root(0x5f, foreign_root);
    struct vcs_package_build_receipt foreign;
    ZV_CHECK("reproduce: foreign receipt files but never matches",
             zv_receipt(&foreign, foreign_root, recipe_root, "14.2.0",
                        0x40) &&
             zv_store_receipt(receipts_dir, &foreign) &&
             vcs_package_reproduce_scan(receipts_dir, package_root,
                                        recipe_root, &rep) &&
             rep.reproduced && rep.matching == 2);
    return failures;
}

static int zr_scan_diverging(const char *receipts_dir,
                             const uint8_t package_root[32],
                             const uint8_t recipe_root[32])
{
    int failures = 0;
    struct vcs_reproduce_report rep;
    /* A diverging third build kills the verdict and is named by rule. */
    struct vcs_package_build_receipt bad;
    if (!zv_receipt(&bad, package_root, recipe_root, "14.2.0", 0x99))
        return ++failures;
    ZV_CHECK("reproduce: diverging third build files",
             zv_store_receipt(receipts_dir, &bad));
    bool scan_ok = vcs_package_reproduce_scan(receipts_dir, package_root,
                                              recipe_root, &rep);
    bool named = false;
    for (size_t i = 0; i < rep.row_count; i++)
        if (rep.rows[i].rule == VCS_REPRODUCE_OUTPUT_HASH_MISMATCH)
            named = true;
    ZV_CHECK("reproduce: a diverging build is rejected loudly",
             scan_ok && !rep.reproduced && rep.matching == 3 && named);
    return failures;
}

static int zr_cap_same(const char *base, const uint8_t package_root[32],
                       const uint8_t recipe_root[32],
                       const uint8_t cap_a[32])
{
    int failures = 0;
    struct vcs_reproduce_report rep;
    struct vcs_package_build_receipt c1, c2;
    /* (a) two matching v2 receipts pinning the SAME capsule: reproduced,
     * one distinct toolchain, NOT cross-toolchain. */
    bool cap_fix =
        zv_receipt(&c1, package_root, recipe_root, "14.2.0", 0x40) &&
        zv_receipt(&c2, package_root, recipe_root, "15.0.1", 0x40) &&
        vcs_package_build_set_toolchain_capsule(&c1, cap_a) ==
            VCS_PACKAGE_BUILD_OK &&
        vcs_package_build_set_toolchain_capsule(&c2, cap_a) ==
            VCS_PACKAGE_BUILD_OK;
    ZV_CHECK("reproduce: same-capsule fixtures build", cap_fix);
    char capdir[4400];
    snprintf(capdir, sizeof(capdir), "%s/caps_same", base);
    ZV_CHECK("reproduce: same capsule is one toolchain, never cross",
             cap_fix && zv_store_receipt(capdir, &c1) &&
             zv_store_receipt(capdir, &c2) &&
             vcs_package_reproduce_scan(capdir, package_root, recipe_root,
                                        &rep) &&
             rep.reproduced && rep.distinct_toolchains == 1 &&
             !rep.cross_toolchain && rep.row_count == 2 &&
             rep.rows[0].has_toolchain_capsule &&
             rep.rows[1].has_toolchain_capsule &&
             memcmp(rep.rows[0].toolchain_capsule_root, cap_a, 32) == 0);
    return failures;
}

static int zr_cap_cross(const char *base, const uint8_t package_root[32],
                        const uint8_t recipe_root[32],
                        const uint8_t cap_a[32], const uint8_t cap_b[32])
{
    int failures = 0;
    struct vcs_reproduce_report rep;
    struct vcs_package_build_receipt c1, c2;
    /* (b) two matching v2 receipts pinning DIFFERENT capsules: the strong
     * claim — two toolchains produced byte-identical outputs. */
    bool cap_fix =
        zv_receipt(&c1, package_root, recipe_root, "14.2.0", 0x40) &&
        zv_receipt(&c2, package_root, recipe_root, "15.0.1", 0x40) &&
        vcs_package_build_set_toolchain_capsule(&c1, cap_a) ==
            VCS_PACKAGE_BUILD_OK &&
        vcs_package_build_set_toolchain_capsule(&c2, cap_b) ==
            VCS_PACKAGE_BUILD_OK;
    ZV_CHECK("reproduce: cross-capsule fixtures build", cap_fix);
    char capdir[4400];
    snprintf(capdir, sizeof(capdir), "%s/caps_diff", base);
    ZV_CHECK("reproduce: two distinct capsules report cross_toolchain",
             cap_fix && zv_store_receipt(capdir, &c1) &&
             zv_store_receipt(capdir, &c2) &&
             vcs_package_reproduce_scan(capdir, package_root, recipe_root,
                                        &rep) &&
             rep.reproduced && rep.distinct_toolchains == 2 &&
             rep.cross_toolchain);
    return failures;
}

static int zr_cap_v1(const char *base, const uint8_t package_root[32],
                     const uint8_t recipe_root[32])
{
    int failures = 0;
    struct vcs_reproduce_report rep;
    struct vcs_package_build_receipt c1, c2;
    /* (c) a capsule-less (v1) matching pair: byte-identity proven,
     * toolchain independence not claimed. */
    bool cap_fix =
        zv_receipt(&c1, package_root, recipe_root, "14.2.0", 0x40) &&
        zv_receipt(&c2, package_root, recipe_root, "15.0.1", 0x40);
    char capdir[4400];
    snprintf(capdir, sizeof(capdir), "%s/caps_v1", base);
    ZV_CHECK("reproduce: v1 receipts add zero toolchain diversity",
             cap_fix && zv_store_receipt(capdir, &c1) &&
             zv_store_receipt(capdir, &c2) &&
             vcs_package_reproduce_scan(capdir, package_root, recipe_root,
                                        &rep) &&
             rep.reproduced && rep.distinct_toolchains == 0 &&
             !rep.cross_toolchain &&
             !rep.rows[0].has_toolchain_capsule);
    return failures;
}

static int zr_cap_mixed(const char *base, const uint8_t package_root[32],
                        const uint8_t recipe_root[32],
                        const uint8_t cap_a[32], const uint8_t cap_b[32])
{
    int failures = 0;
    struct vcs_reproduce_report rep;
    struct vcs_package_build_receipt c1, c2;
    /* (d) a NON-matching row never inflates the counts: an agreeing
     * same-capsule pair plus a diverging third build pinning a different
     * capsule still reads one toolchain, not cross. */
    bool cap_fix =
        zv_receipt(&c1, package_root, recipe_root, "14.2.0", 0x40) &&
        zv_receipt(&c2, package_root, recipe_root, "15.0.1", 0x40) &&
        vcs_package_build_set_toolchain_capsule(&c1, cap_a) ==
            VCS_PACKAGE_BUILD_OK &&
        vcs_package_build_set_toolchain_capsule(&c2, cap_a) ==
            VCS_PACKAGE_BUILD_OK;
    struct vcs_package_build_receipt cdiv;
    cap_fix = cap_fix &&
        zv_receipt(&cdiv, package_root, recipe_root, "15.0.2", 0x99) &&
        vcs_package_build_set_toolchain_capsule(&cdiv, cap_b) ==
            VCS_PACKAGE_BUILD_OK;
    ZV_CHECK("reproduce: diverging-capsule fixtures build", cap_fix);
    char capdir[4400];
    snprintf(capdir, sizeof(capdir), "%s/caps_mixed", base);
    ZV_CHECK("reproduce: a diverging row's capsule never inflates diversity",
             cap_fix && zv_store_receipt(capdir, &c1) &&
             zv_store_receipt(capdir, &c2) &&
             zv_store_receipt(capdir, &cdiv) &&
             vcs_package_reproduce_scan(capdir, package_root, recipe_root,
                                        &rep) &&
             !rep.reproduced && rep.matching == 3 &&
             rep.distinct_toolchains == 1 && !rep.cross_toolchain);
    return failures;
}

static int zr_capsules(char *base, const uint8_t package_root[32],
                       const uint8_t recipe_root[32])
{
    int failures = 0;
    /* ── toolchain-capsule diversity: HOW independent the evidence is ──
     * Fresh receipts dirs per scenario; all fixtures reuse the agreeing
     * output set (out_seed 0x40) so only the capsule dimension moves. */
    uint8_t cap_a[32], cap_b[32];
    zv_pattern_root(0x61, cap_a);
    zv_pattern_root(0x62, cap_b);

    failures += zr_cap_same(base, package_root, recipe_root, cap_a);
    failures += zr_cap_cross(base, package_root, recipe_root, cap_a, cap_b);
    failures += zr_cap_v1(base, package_root, recipe_root);
    failures += zr_cap_mixed(base, package_root, recipe_root, cap_a, cap_b);
    return failures;
}

static int zr_eligibility_gates(void)
{
    int failures = 0;
    struct vcs_reward_eligibility_input in;
    memset(&in, 0, sizeof(in));
    in.manifest_parsed = true;
    in.root_matches = true;
    in.chunks_checked = true;
    in.chunks_verified = 1;
    in.chunks_total = 1;
    in.release_verifies = true;
    in.license_accepted = true;
    in.lineage_valid = true;
    in.lineage_detail = "root release (no parent)";
    /* NO quorum facts at all — reproduction alone carries gates 5-8. */
    in.reproduction_verified = true;
    struct vcs_reward_eligibility e;
    vcs_reward_eligibility_evaluate(&in, &e);
    ZV_CHECK("reproduce: eligible on reproduction without a quorum",
             e.eligible && e.failed_count == 0 &&
             e.reproduction_verified &&
             e.gates[VCS_REWARD_GATE_GCC_BUILD].passed &&
             e.gates[VCS_REWARD_GATE_CLANG_BUILD].passed &&
             e.gates[VCS_REWARD_GATE_TESTS_PASS].passed &&
             e.gates[VCS_REWARD_GATE_VERIFIER_QUORUM].passed &&
             strstr(e.gates[VCS_REWARD_GATE_VERIFIER_QUORUM].detail,
                    "reproduction") != NULL);
    in.reproduction_verified = false;
    vcs_reward_eligibility_evaluate(&in, &e);
    ZV_CHECK("reproduce: without it, gates 5-8 fail as before",
             !e.eligible && e.failed_count == 4 &&
             !e.reproduction_verified &&
             strstr(e.gates[VCS_REWARD_GATE_VERIFIER_QUORUM].detail,
                    "no recorded reproduction") != NULL);
    return failures;
}

static void zr_owner_ein(struct vcs_reward_eligibility_input *in,
                         bool reproduction_verified)
{
    memset(in, 0, sizeof(*in));
    in->manifest_parsed = true;
    in->root_matches = true;
    in->chunks_checked = true;
    in->chunks_verified = 1;
    in->chunks_total = 1;
    in->release_verifies = true;
    in->license_accepted = true;
    in->lineage_valid = true;
    in->lineage_detail = "root release (no parent)";
    in->reproduction_verified = reproduction_verified;
}

static bool zr_owner_scan(const char *dir, const uint8_t package_root[32],
                          const uint8_t recipe_root[32],
                          const uint8_t cap_a[32], const uint8_t cap_b[32],
                          struct vcs_reproduce_report *rep)
{
    struct vcs_package_build_receipt e1, e2;
    if (!zv_receipt(&e1, package_root, recipe_root, "14.2.0", 0x40) ||
        !zv_receipt(&e2, package_root, recipe_root, "15.0.1", 0x40) ||
        vcs_package_build_set_toolchain_capsule(&e1, cap_a) !=
            VCS_PACKAGE_BUILD_OK ||
        vcs_package_build_set_toolchain_capsule(&e2, cap_b) !=
            VCS_PACKAGE_BUILD_OK)
        return false;
    if (!zv_store_receipt(dir, &e1) || !zv_store_receipt(dir, &e2))
        return false;
    return vcs_package_reproduce_scan(dir, package_root, recipe_root, rep);
}

static int zr_owner_directive(const uint8_t package_root[32],
                              const uint8_t recipe_root[32])
{
    int failures = 0;
    char ebase[4400];
    snprintf(ebase, sizeof(ebase), "test-tmp/zv_repro_elig_%ld",
             (long)getpid());
    zv_rm_rf(ebase);
    uint8_t ecap_a[32], ecap_b[32];
    zv_pattern_root(0x81, ecap_a);
    zv_pattern_root(0x82, ecap_b);

    /* (a)+(b) SOLO: two matching receipts pinning the SAME capsule —
     * one publisher, one machine, rebuilt twice. Must still be
     * eligible, and the scan must still honestly report
     * distinct_toolchains=1, cross_toolchain=false (recording never
     * stops just because it doesn't gate). */
    char edir_solo[4400];
    snprintf(edir_solo, sizeof(edir_solo), "%s/solo", ebase);
    struct vcs_reproduce_report erep;
    bool solo_scan_ok = zr_owner_scan(edir_solo, package_root, recipe_root,
                                      ecap_a, ecap_a, &erep);
    ZV_CHECK("owner directive: solo single-toolchain scan reproduces "
             "and honestly reports distinct_toolchains=1, "
             "cross_toolchain=false",
             solo_scan_ok && erep.reproduced &&
             erep.distinct_toolchains == 1 && !erep.cross_toolchain);

    struct vcs_reward_eligibility_input ein;
    zr_owner_ein(&ein, solo_scan_ok && erep.reproduced);
    struct vcs_reward_eligibility esolo;
    vcs_reward_eligibility_evaluate(&ein, &esolo);
    ZV_CHECK("owner directive: a solo single-toolchain reproduction "
             "still earns FULL reward eligibility (cross-toolchain "
             "diversity must be evidence, never a publication/"
             "eligibility gate — owner directive)",
             esolo.eligible && esolo.failed_count == 0 &&
             esolo.reproduction_verified);

    /* (c) TWO capsules: strictly more evidence, same verdict. */
    char edir_cross[4400];
    snprintf(edir_cross, sizeof(edir_cross), "%s/cross", ebase);
    struct vcs_reproduce_report erep2;
    bool cross_scan_ok = zr_owner_scan(edir_cross, package_root,
                                       recipe_root, ecap_a, ecap_b, &erep2);
    ZV_CHECK("owner directive: two-capsule scan reports "
             "distinct_toolchains=2, cross_toolchain=true",
             cross_scan_ok && erep2.reproduced &&
             erep2.distinct_toolchains == 2 && erep2.cross_toolchain);
    zr_owner_ein(&ein, cross_scan_ok && erep2.reproduced);
    struct vcs_reward_eligibility ecross;
    vcs_reward_eligibility_evaluate(&ein, &ecross);
    ZV_CHECK("owner directive: two-toolchain evidence changes NO "
             "eligibility verdict relative to the solo case above — "
             "same eligible=true, strictly more evidence; diversity "
             "is a strength score, not a door (owner directive)",
             ecross.eligible == esolo.eligible &&
             ecross.eligible && ecross.failed_count == 0 &&
             erep.distinct_toolchains != erep2.distinct_toolchains);
    zv_rm_rf(ebase);
    return failures;
}

static int zr_match_checks(const struct vcs_package_build_receipt *ref,
                           const struct vcs_package_build_receipt *same,
                           const struct vcs_package_build_receipt *third)
{
    int failures = 0;
    struct vcs_reproduce_verdict v;
    vcs_package_reproduce_compare(ref, same, &v);
    ZV_CHECK("reproduce: identical receipts MATCH",
             v.reproduced && v.rule == VCS_REPRODUCE_MATCH &&
             v.detail[0] == '\0');
    vcs_package_reproduce_compare(ref, third, &v);
    uint8_t id_ref[32], id_third[32];
    bool ids = vcs_package_build_id(ref, id_ref) == VCS_PACKAGE_BUILD_OK &&
               vcs_package_build_id(third, id_third) == VCS_PACKAGE_BUILD_OK;
    ZV_CHECK("reproduce: third-party toolchain MATCH, distinct ids",
             v.reproduced && v.rule == VCS_REPRODUCE_MATCH && ids &&
             memcmp(id_ref, id_third, 32) != 0);
    return failures;
}

static int zr_output_divergences(const struct vcs_package_build_receipt *ref,
                                 const uint8_t package_root[32],
                                 const uint8_t recipe_root[32])
{
    int failures = 0;
    struct vcs_reproduce_verdict v;

    /* Every divergence is named, loudly, with the path in the detail. */
    struct vcs_package_build_receipt bad;
    ZV_CHECK("reproduce: diverging fixture builds",
             zv_receipt(&bad, package_root, recipe_root, "14.2.0", 0x99));
    vcs_package_reproduce_compare(ref, &bad, &v);
    ZV_CHECK("reproduce: hash divergence named with path and hashes",
             !v.reproduced &&
             v.rule == VCS_REPRODUCE_OUTPUT_HASH_MISMATCH &&
             strstr(v.detail, "include/add.h") != NULL &&
             strstr(v.detail, "expected sha3") != NULL);

    struct vcs_package_build_receipt short_build;
    vcs_package_build_receipt_init(&short_build);
    memcpy(short_build.package_root, package_root, 32);
    memcpy(short_build.recipe_root, recipe_root, 32);
    zv_pattern_root(0x77, short_build.lock_root);
    snprintf(short_build.compiler_id, sizeof(short_build.compiler_id),
             "gcc");
    snprintf(short_build.compiler_version,
             sizeof(short_build.compiler_version), "14.2.0");
    snprintf(short_build.flags, sizeof(short_build.flags), "-std=c23 -O1");
    short_build.result_class = (uint8_t)VCS_PACKAGE_BUILD_RESULT_TEST_PASS;
    short_build.isolation = (uint8_t)VCS_PACKAGE_BUILD_ISOLATION_FULL;
    short_build.test_ran = true;
    uint8_t hdr_hash[32];
    zv_pattern_root(0x40, hdr_hash);
    ZV_CHECK("reproduce: short fixture builds",
             vcs_package_build_add_output(&short_build, "include/add.h",
                                          hdr_hash, 100) ==
                 VCS_PACKAGE_BUILD_OK);
    vcs_package_reproduce_compare(ref, &short_build, &v);
    ZV_CHECK("reproduce: missing output named",
             !v.reproduced && v.rule == VCS_REPRODUCE_OUTPUT_MISSING &&
             strstr(v.detail, "lib/libaddpkg.a") != NULL);
    vcs_package_reproduce_compare(&short_build, ref, &v);
    ZV_CHECK("reproduce: unexpected output named",
             !v.reproduced && v.rule == VCS_REPRODUCE_OUTPUT_UNEXPECTED &&
             strstr(v.detail, "lib/libaddpkg.a") != NULL);
    return failures;
}

static int zr_root_divergences(const struct vcs_package_build_receipt *ref,
                               const uint8_t package_root[32],
                               const uint8_t recipe_root[32])
{
    int failures = 0;
    struct vcs_reproduce_verdict v;
    struct vcs_package_build_receipt other;
    ZV_CHECK("reproduce: root fixtures build",
             zv_receipt(&other, package_root, recipe_root, "14.2.0", 0x40));
    zv_pattern_root(0x52, other.recipe_root);
    vcs_package_reproduce_compare(ref, &other, &v);
    ZV_CHECK("reproduce: recipe root divergence named",
             !v.reproduced && v.rule == VCS_REPRODUCE_RECIPE_ROOT_MISMATCH);
    ZV_CHECK("reproduce: recipe fixture rebuilds",
             zv_receipt(&other, package_root, recipe_root, "14.2.0", 0x40));
    zv_pattern_root(0x53, other.lock_root);
    vcs_package_reproduce_compare(ref, &other, &v);
    ZV_CHECK("reproduce: lock root divergence named",
             !v.reproduced && v.rule == VCS_REPRODUCE_LOCK_ROOT_MISMATCH);
    ZV_CHECK("reproduce: dep fixture rebuilds",
             zv_receipt(&other, package_root, recipe_root, "14.2.0", 0x40));
    uint8_t dep[32];
    zv_pattern_root(0x54, dep);
    ZV_CHECK("reproduce: dep adds",
             vcs_package_build_add_dep(&other, dep) ==
                 VCS_PACKAGE_BUILD_OK);
    vcs_package_reproduce_compare(ref, &other, &v);
    ZV_CHECK("reproduce: dependency set divergence named",
             !v.reproduced && v.rule == VCS_REPRODUCE_DEP_SET_MISMATCH);
    return failures;
}

static int zr_fail_invalid(const struct vcs_package_build_receipt *ref,
                           const uint8_t package_root[32],
                           const uint8_t recipe_root[32])
{
    int failures = 0;
    struct vcs_reproduce_verdict v;
    struct vcs_package_build_receipt other;

    /* A failing build has nothing to reproduce (no vacuous MATCH on an
     * empty output set), and a non-canonical receipt is invalid. */
    ZV_CHECK("reproduce: fail fixture rebuilds",
             zv_receipt(&other, package_root, recipe_root, "14.2.0", 0x40));
    other.result_class = (uint8_t)VCS_PACKAGE_BUILD_RESULT_BUILD_FAIL;
    other.test_ran = false;
    other.test_exit_code = 0;
    vcs_package_reproduce_compare(&other, ref, &v);
    ZV_CHECK("reproduce: failing reference named, never vacuous",
             !v.reproduced &&
             v.rule == VCS_REPRODUCE_REFERENCE_NOT_INSTALLABLE);
    vcs_package_reproduce_compare(ref, &other, &v);
    ZV_CHECK("reproduce: failing rebuild named",
             !v.reproduced &&
             v.rule == VCS_REPRODUCE_REBUILD_NOT_INSTALLABLE);
    struct vcs_package_build_receipt zeroed;
    memset(&zeroed, 0, sizeof(zeroed));
    vcs_package_reproduce_compare(&zeroed, ref, &v);
    ZV_CHECK("reproduce: invalid reference named",
             !v.reproduced && v.rule == VCS_REPRODUCE_REFERENCE_INVALID);
    ZV_CHECK("reproduce: rule strings stable",
             strcmp(vcs_reproduce_rule_string(VCS_REPRODUCE_MATCH),
                    "match") == 0 &&
             strcmp(vcs_reproduce_rule_string(
                        VCS_REPRODUCE_OUTPUT_HASH_MISMATCH),
                    "output-hash-mismatch") == 0);
    return failures;
}

static bool zr_pq_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (p[i] != 0)
            return false;
    return true;
}

static void zr_pq_put(char *dst, const char *text)
{
    size_t n = strlen(text);
    memset(dst, 0, VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN);
    if (n < VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN)
        memcpy(dst, text, n);
}

static void zr_pq_fill(struct vcs_package_reproduce_pq *c, const uint8_t *rpk,
                       const uint8_t *bpk)
{
    memset(c, 0, sizeof *c);
    memset(c->source_root, 0x11, 32);
    memset(c->recipe_root, 0x22, 32);
    memset(c->artifact_sha3, 0x33, 32);
    memcpy(c->reproducer_pk, rpk, VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    memcpy(c->builder_pk, bpk, VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    c->reproduced_at_unix = 0x0102030405060708ull;
    c->artifact_bytes = 0x1112131415161718ull;
    c->repro_flags = 0xA1B2C3D4u;
    zr_pq_put(c->target_triple, "x86_64-unknown-linux-gnu");
    zr_pq_put(c->package_name, "commons/package_reproduce");
}

static bool zr_pq_key(uint8_t tag, uint8_t pk[VCS_PACKAGE_REPRODUCE_PQ_PK_LEN],
                      uint8_t sk[VCS_PACKAGE_REPRODUCE_PQ_SK_LEN])
{
    uint8_t seed[72];
    memset(seed, tag, sizeof seed);
    return zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S, seed, sizeof seed,
                                      pk, VCS_PACKAGE_REPRODUCE_PQ_PK_LEN, sk,
                                      VCS_PACKAGE_REPRODUCE_PQ_SK_LEN) ==
           ZCL_SLHDSA_OK;
}

static int zr_pq_text(const uint8_t *rpk, const uint8_t *bpk)
{
    struct vcs_package_reproduce_pq c;
    char big[64];
    int failures = 0;
    zr_pq_fill(&c, rpk, bpk);
    ZV_CHECK("pq: structural commitments match",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    ZV_CHECK("pq: matches rejects a null attestation",
             !vcs_package_reproduce_pq_matches_repro(
                 NULL, c.source_root, c.recipe_root, c.artifact_sha3));
    {
        uint8_t want[32];
        memset(want, 0x11, 32);
        c.source_root[0] ^= 1;
        ZV_CHECK("pq: one-bit source drift does not match",
                 !vcs_package_reproduce_pq_matches_repro(
                     &c, want, c.recipe_root, c.artifact_sha3));
        zr_pq_fill(&c, rpk, bpk);
        memset(want, 0x22, 32);
        c.recipe_root[7] ^= 1;
        ZV_CHECK("pq: one-bit recipe drift does not match",
                 !vcs_package_reproduce_pq_matches_repro(
                     &c, c.source_root, want, c.artifact_sha3));
        zr_pq_fill(&c, rpk, bpk);
        memset(want, 0x33, 32);
        c.artifact_sha3[31] ^= 1;
        ZV_CHECK("pq: one-bit artifact drift does not match",
                 !vcs_package_reproduce_pq_matches_repro(
                     &c, c.source_root, c.recipe_root, want));
    }
    zr_pq_fill(&c, rpk, bpk);
    c.artifact_bytes = 0;
    ZV_CHECK("pq: a zero-byte artifact is not a reproduction",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_fill(&c, rpk, bpk);
    memcpy(c.builder_pk, c.reproducer_pk, VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    ZV_CHECK("pq: identical signer keys are not independent",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_fill(&c, rpk, bpk);
    zr_pq_put(c.target_triple, "a-b");
    ZV_CHECK("pq: minimal hyphenated triple is accepted",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "aarch64-pc-windows-msvc");
    ZV_CHECK("pq: windows triple is accepted",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "x86_64-w64-mingw32");
    ZV_CHECK("pq: mingw triple is accepted",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "a0_-z");
    ZV_CHECK("pq: triple alphabet includes digits and underscore",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "a");
    ZV_CHECK("pq: a triple without a hyphen is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "-a");
    ZV_CHECK("pq: a leading hyphen is an empty triple segment",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "a-");
    ZV_CHECK("pq: a trailing hyphen is an empty triple segment",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "a--b");
    ZV_CHECK("pq: a doubled hyphen is an empty triple segment",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "A-b");
    ZV_CHECK("pq: an uppercase triple is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "a-b.c");
    ZV_CHECK("pq: a dotted triple is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.target_triple, "a/b");
    ZV_CHECK("pq: a slashed triple is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_fill(&c, rpk, bpk);
    zr_pq_put(c.target_triple, "a-b");
    c.target_triple[4] = 'x';
    ZV_CHECK("pq: a non-zero triple pad is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    memset(c.target_triple, 'a', VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN);
    c.target_triple[1] = '-';
    ZV_CHECK("pq: a triple with no NUL is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    memset(big, 'b', 63);
    big[0] = 'a';
    big[1] = '-';
    big[63] = '\0';
    zr_pq_fill(&c, rpk, bpk);
    zr_pq_put(c.target_triple, big);
    ZV_CHECK("pq: a 63-character triple is accepted",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_fill(&c, rpk, bpk);
    zr_pq_put(c.package_name, "a0._/-z");
    ZV_CHECK("pq: package name alphabet is accepted",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.package_name, "../x");
    ZV_CHECK("pq: a relative package name is a name, not a path policy",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.package_name, "A");
    ZV_CHECK("pq: an uppercase package name is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.package_name, "a b");
    ZV_CHECK("pq: a spaced package name is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_put(c.package_name, "a\\b");
    ZV_CHECK("pq: a backslash in a package name is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_fill(&c, rpk, bpk);
    c.package_name[0] = '\0';
    ZV_CHECK("pq: an empty package name is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_fill(&c, rpk, bpk);
    c.package_name[strlen(c.package_name) + 1] = 'z';
    ZV_CHECK("pq: a non-zero package-name pad is refused",
             !vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3));
    zr_pq_fill(&c, rpk, bpk);
    c.artifact_bytes = UINT64_MAX;
    c.reproduced_at_unix = 0;
    memset(c.signature, 0xa5, 32);
    ZV_CHECK("pq: the maximum artifact length is accepted",
             vcs_package_reproduce_pq_matches_repro(
                 &c, c.source_root, c.recipe_root, c.artifact_sha3) &&
                 c.reproduced_at_unix == 0 && c.signature[0] == 0xa5);
    return failures;
}

static int zr_pq_fast_sign(const uint8_t *rpk, const uint8_t *bpk,
                           const uint8_t *sk)
{
    struct vcs_package_reproduce_pq c;
    uint8_t out[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN + 8];
    size_t len = 91;
    int failures = 0;
    zr_pq_fill(&c, rpk, bpk);
    memset(out, 0xa5, sizeof out);
    ZV_CHECK("pq: sign rejects a null claim",
             vcs_package_reproduce_pq_sign(NULL, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           sizeof out, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT &&
                 len == 91 && out[0] == 0xa5);
    ZV_CHECK("pq: sign rejects a null secret",
             vcs_package_reproduce_pq_sign(&c, NULL,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           sizeof out, &len) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT);
    ZV_CHECK("pq: sign rejects a null output",
             vcs_package_reproduce_pq_sign(&c, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, NULL,
                                           sizeof out, &len) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT);
    ZV_CHECK("pq: sign rejects a null length",
             vcs_package_reproduce_pq_sign(&c, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           sizeof out, NULL) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT);
    len = 91;
    ZV_CHECK("pq: a short secret is an argument error and clears the wire",
             vcs_package_reproduce_pq_sign(&c, sk, 95, out, sizeof out, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT &&
                 len == 0 && zr_pq_zero(out, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN) &&
                 out[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN] == 0xa5);
    memset(out, 0xa5, sizeof out);
    len = 91;
    ZV_CHECK("pq: a short output buffer is range and clears only that buffer",
             vcs_package_reproduce_pq_sign(
                 &c, sk, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                 VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN - 1, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE &&
                 len == 0 &&
                 zr_pq_zero(out, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN - 1) &&
                 out[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN - 1] == 0xa5);
    return failures;
}

static int zr_pq_fast_claim(const uint8_t *rpk, const uint8_t *bpk,
                            const uint8_t *sk)
{
    struct vcs_package_reproduce_pq c;
    uint8_t out[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN + 8];
    size_t len = 91;
    int failures = 0;
    zr_pq_fill(&c, rpk, bpk);
    c.artifact_bytes = 0;
    memset(out, 0xa5, sizeof out);
    ZV_CHECK("pq: sign names a zero-byte artifact",
             vcs_package_reproduce_pq_sign(&c, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           sizeof out, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_BYTES &&
                 len == 0 && zr_pq_zero(out, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN));
    zr_pq_fill(&c, rpk, bpk);
    memcpy(c.builder_pk, c.reproducer_pk, VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    memset(out, 0xa5, sizeof out);
    len = 91;
    ZV_CHECK("pq: sign refuses a builder key equal to the reproducer",
             vcs_package_reproduce_pq_sign(&c, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           sizeof out, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_INDEPENDENT &&
                 len == 0 && zr_pq_zero(out, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN));
    zr_pq_fill(&c, rpk, bpk);
    zr_pq_put(c.target_triple, "nohyphen");
    memset(out, 0xa5, sizeof out);
    len = 91;
    ZV_CHECK("pq: sign names a bad target triple",
             vcs_package_reproduce_pq_sign(&c, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           sizeof out, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_TEXT &&
                 len == 0 && zr_pq_zero(out, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN) &&
                 out[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN] == 0xa5);
    zr_pq_fill(&c, rpk, bpk);
    zr_pq_put(c.package_name, "Bad");
    memset(out, 0xa5, sizeof out);
    len = 91;
    ZV_CHECK("pq: sign names a bad package name",
             vcs_package_reproduce_pq_sign(&c, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           sizeof out, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_TEXT &&
                 len == 0);
    return failures;
}

enum { ZR_PQ_SLACK = 256 };

static int zr_pq_alias(const struct vcs_package_reproduce_pq *claim,
                       const uint8_t *sk)
{
    union {
        struct vcs_package_reproduce_pq claim;
        unsigned char bytes[sizeof(struct vcs_package_reproduce_pq) + ZR_PQ_SLACK];
    } obj, obj_before;
    union {
        size_t out_len;
        unsigned char bytes[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN + ZR_PQ_SLACK];
    } lenu, len_before;
    union {
        unsigned char bytes[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN + ZR_PQ_SLACK];
        uint8_t sk[VCS_PACKAGE_REPRODUCE_PQ_SK_LEN];
    } sku, sk_before;
    union {
        struct vcs_package_reproduce_pq parsed;
        unsigned char bytes[sizeof(struct vcs_package_reproduce_pq) + ZR_PQ_SLACK];
    } ver, ver_before;
    uint8_t wire[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN];
    struct vcs_package_reproduce_pq parsed, parsed_before;
    uint8_t separate[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN];
    size_t len = 91;
    int failures = 0;

    memset(&obj, 0xa5, sizeof obj);
    obj.claim = *claim;
    memcpy(obj.claim.signature, sk, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN);
    memcpy(&obj_before, &obj, sizeof obj);
    ZV_CHECK("pq: output overlapping the claim is alias",
             vcs_package_reproduce_pq_sign(
                 &obj.claim, sk, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, obj.bytes,
                 sizeof obj.bytes, &len) == VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS &&
                 len == 91 && memcmp(&obj, &obj_before, sizeof obj) == 0);
    memset(separate, 0xa5, sizeof separate);
    len = 91;
    ZV_CHECK("pq: secret living inside the claim is alias",
             vcs_package_reproduce_pq_sign(
                 &obj.claim, obj.claim.signature, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN,
                 separate, sizeof separate, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS &&
                 len == 91 && separate[0] == 0xa5);
    memory_cleanse(&obj, sizeof obj);

    memset(&lenu, 0xa5, sizeof lenu);
    memcpy(&len_before, &lenu, sizeof lenu);
    ZV_CHECK("pq: out_len inside the full output span is alias",
             vcs_package_reproduce_pq_sign(
                 claim, sk, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, lenu.bytes,
                 sizeof lenu.bytes, &lenu.out_len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS &&
                 memcmp(&lenu, &len_before, sizeof lenu) == 0);

    memset(&sku, 0xa5, sizeof sku);
    memcpy(sku.bytes, sk, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN);
    memcpy(&sk_before, &sku, sizeof sku);
    len = 91;
    ZV_CHECK("pq: secret overlapping the full output span is alias",
             vcs_package_reproduce_pq_sign(
                 claim, sku.bytes, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, sku.bytes + 16,
                 sizeof sku.bytes - 16, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS &&
                 len == 91 && memcmp(&sku, &sk_before, sizeof sku) == 0);
    memory_cleanse(&sku, sizeof sku);
    memory_cleanse(&sk_before, sizeof sk_before);

    memset(&ver, 0xa5, sizeof ver);
    memcpy(&ver_before, &ver, sizeof ver);
    ZV_CHECK("pq: verify output overlapping the wire is alias",
             vcs_package_reproduce_pq_verify(
                 ver.bytes, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN, NULL, 0,
                 &ver.parsed) == VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS &&
                 memcmp(&ver, &ver_before, sizeof ver) == 0);
    memset(wire, 0x5a, sizeof wire);
    memset(&parsed, 0xa5, sizeof parsed);
    parsed_before = parsed;
    ZV_CHECK("pq: a pin inside the wire is alias",
             vcs_package_reproduce_pq_verify(
                 wire, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN,
                 wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_REPRODUCER,
                 VCS_PACKAGE_REPRODUCE_PQ_PK_LEN, &parsed) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS &&
                 memcmp(&parsed, &parsed_before, sizeof parsed) == 0);
    memset(&obj, 0xa5, sizeof obj);
    obj.claim = *claim;
    memcpy(&obj_before, &obj, sizeof obj);
    memset(separate, 0xa5, sizeof separate);
    ZV_CHECK("pq: out_len overlapping the claim is alias",
             vcs_package_reproduce_pq_sign(
                 &obj.claim, sk, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, separate,
                 sizeof separate, (size_t *)&obj.claim) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS &&
                 separate[0] == 0xa5 &&
                 memcmp(&obj, &obj_before, sizeof obj) == 0);
    memory_cleanse(&obj, sizeof obj);
    return failures;
}

static int zr_pq_wrap(const struct vcs_package_reproduce_pq *claim,
                      const uint8_t *sk)
{
    union {
        unsigned char bytes[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN + 8];
        struct vcs_package_reproduce_pq parsed;
    } out, before;
    struct vcs_package_reproduce_pq parsed, parsed_before;
    size_t len = 91;
    uint8_t *hi = (uint8_t *)(uintptr_t)(UINTPTR_MAX - 16u);
    size_t *hi_len = (size_t *)(uintptr_t)(UINTPTR_MAX - 2u);
    uint8_t *lo = (uint8_t *)(uintptr_t)16u;
    int failures = 0;

    memset(&out, 0xa5, sizeof out);
    memcpy(&before, &out, sizeof out);
    ZV_CHECK("pq: an output span that wraps is range",
             vcs_package_reproduce_pq_sign(claim, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, hi,
                                           64, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE &&
                 len == 91 && memcmp(&out, &before, sizeof out) == 0);
    ZV_CHECK("pq: an out_len that wraps is range",
             vcs_package_reproduce_pq_sign(
                 claim, sk, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out.bytes,
                 sizeof out.bytes, hi_len) == VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE &&
                 memcmp(&out, &before, sizeof out) == 0);
    ZV_CHECK("pq: full out_cap of SIZE_MAX wraps",
             vcs_package_reproduce_pq_sign(
                 claim, sk, VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out.bytes, SIZE_MAX,
                 &len) == VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE &&
                 len == 91 && memcmp(&out, &before, sizeof out) == 0);
    ZV_CHECK("pq: a secret span that wraps is range",
             vcs_package_reproduce_pq_sign(claim, hi,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN,
                                           out.bytes, sizeof out.bytes, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE &&
                 len == 91 && memcmp(&out, &before, sizeof out) == 0);
    memset(&parsed, 0xa5, sizeof parsed);
    parsed_before = parsed;
    ZV_CHECK("pq: a verify wire that wraps is range",
             vcs_package_reproduce_pq_verify(hi, 64, NULL, 0, &parsed) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE &&
                 memcmp(&parsed, &parsed_before, sizeof parsed) == 0);
    ZV_CHECK("pq: a verify length of SIZE_MAX wraps",
             vcs_package_reproduce_pq_verify(out.bytes, SIZE_MAX, NULL, 0,
                                            &parsed) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE &&
                 memcmp(&parsed, &parsed_before, sizeof parsed) == 0);
    ZV_CHECK("pq: a short low wire is an argument and is not read",
             vcs_package_reproduce_pq_verify(lo, 128, NULL, 0, &parsed) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT &&
                 memcmp(&parsed, &parsed_before, sizeof parsed) == 0);
    ZV_CHECK("pq: a null pin with a length is an argument",
             vcs_package_reproduce_pq_verify(out.bytes,
                                            VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN,
                                            NULL, 48, &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT);
    ZV_CHECK("pq: verify rejects a null wire",
             vcs_package_reproduce_pq_verify(NULL, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN,
                                            NULL, 0, &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT);
    ZV_CHECK("pq: verify rejects a null output",
             vcs_package_reproduce_pq_verify(out.bytes,
                                            VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN,
                                            NULL, 0, NULL) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT);
    return failures;
}

static int zr_pq_publish(const uint8_t *rpk, const uint8_t *sk,
                         const uint8_t *bpk, struct vcs_package_reproduce_pq *claim,
                         uint8_t *out, size_t out_cap, size_t *len)
{
    uint8_t again[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN];
    size_t len2 = 0;
    int failures = 0;
    static const uint8_t time_le[8] = {0x08, 0x07, 0x06, 0x05,
                                      0x04, 0x03, 0x02, 0x01};
    static const uint8_t bytes_le[8] = {0x18, 0x17, 0x16, 0x15,
                                       0x14, 0x13, 0x12, 0x11};
    static const uint8_t flags_le[4] = {0xd4, 0xc3, 0xb2, 0xa1};

    zr_pq_fill(claim, rpk, bpk);
    memset(claim->signature, 0x5a, 32);
    memset(out, 0xa5, out_cap);
    ZV_CHECK("pq: shake-192s signature length is 16224",
             zcl_slhdsa_envelope_sig_len(ZCL_SLHDSA_ENV_SHAKE_192S) ==
                     VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN &&
                 zcl_slhdsa_envelope_domain_valid(
                     VCS_PACKAGE_REPRODUCE_PQ_DOMAIN) &&
                 strcmp(VCS_PACKAGE_REPRODUCE_PQ_DOMAIN,
                        "z23.commons.package_reproduce.pq.v1") == 0);
    ZV_CHECK("pq: sign publishes a self-verified attestation",
             vcs_package_reproduce_pq_sign(claim, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           out_cap, len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_OK &&
                 *len == VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN &&
                 out[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN] == 0xa5);
    ZV_CHECK("pq: time, length and flags are little endian",
             memcmp(out + VCS_PACKAGE_REPRODUCE_PQ_OFF_TIME, time_le, 8) == 0 &&
                 memcmp(out + VCS_PACKAGE_REPRODUCE_PQ_OFF_BYTES, bytes_le, 8) ==
                     0 &&
                 memcmp(out + VCS_PACKAGE_REPRODUCE_PQ_OFF_FLAGS, flags_le, 4) ==
                     0);
    memset(claim->signature, 0xa5, sizeof claim->signature);
    ZV_CHECK("pq: signing is deterministic and ignores the input signature",
             vcs_package_reproduce_pq_sign(claim, sk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, again,
                                           sizeof again, &len2) ==
                     VCS_PACKAGE_REPRODUCE_PQ_OK &&
                 len2 == *len && memcmp(out, again, *len) == 0);
    return failures;
}

static int zr_pq_open(const uint8_t *rpk, const uint8_t *bpk, const uint8_t *out,
                      size_t len)
{
    struct vcs_package_reproduce_pq parsed;
    int failures = 0;
    ZV_CHECK("pq: verify accepts an unpinned attestation",
             vcs_package_reproduce_pq_verify(out, len, NULL, 0, &parsed) ==
                     VCS_PACKAGE_REPRODUCE_PQ_OK &&
                 parsed.reproduced_at_unix == 0x0102030405060708ull &&
                 parsed.artifact_bytes == 0x1112131415161718ull &&
                 parsed.repro_flags == 0xA1B2C3D4u &&
                 strcmp(parsed.target_triple, "x86_64-unknown-linux-gnu") == 0 &&
                 strcmp(parsed.package_name, "commons/package_reproduce") == 0 &&
                 memcmp(parsed.reproducer_pk, rpk, 48) == 0 &&
                 memcmp(parsed.builder_pk, bpk, 48) == 0 &&
                 memcmp(parsed.reproducer_pk, parsed.builder_pk, 48) != 0);
    ZV_CHECK("pq: the parsed attestation matches the reproduction",
             vcs_package_reproduce_pq_matches_repro(
                 &parsed, parsed.source_root, parsed.recipe_root,
                 parsed.artifact_sha3));
    ZV_CHECK("pq: the reproducer pin is accepted",
             vcs_package_reproduce_pq_verify(out, len, rpk,
                                            VCS_PACKAGE_REPRODUCE_PQ_PK_LEN,
                                            &parsed) == VCS_PACKAGE_REPRODUCE_PQ_OK);
    return failures;
}

static int zr_pq_signed(const uint8_t *rpk, const uint8_t *sk,
                        const uint8_t *bpk, const uint8_t *bsk)
{
    struct vcs_package_reproduce_pq claim, parsed, wrong;
    uint8_t out[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN + 8];
    uint8_t again[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN];
    uint8_t badpin[VCS_PACKAGE_REPRODUCE_PQ_PK_LEN];
    size_t len = 0;
    int failures = zr_pq_publish(rpk, sk, bpk, &claim, out, sizeof out, &len);
    if (len != VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN)
        return failures;
    failures += zr_pq_open(rpk, bpk, out, len);
    memcpy(badpin, rpk, sizeof badpin);
    badpin[0] ^= 1;
    ZV_CHECK("pq: a wrong pin is refused before the signature matters",
             vcs_package_reproduce_pq_verify(out, len, badpin, sizeof badpin,
                                            &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_PIN);
    memcpy(again, out, len);
    again[len - 1] ^= 1;
    ZV_CHECK("pq: a wrong pin wins over a tampered signature",
             vcs_package_reproduce_pq_verify(again, len, badpin, sizeof badpin,
                                            &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_PIN);
    ZV_CHECK("pq: a tampered signature is refused",
             vcs_package_reproduce_pq_verify(again, len, NULL, 0, &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE);
    ZV_CHECK("pq: a correct pin still refuses a tampered signature",
             vcs_package_reproduce_pq_verify(again, len, rpk,
                                            VCS_PACKAGE_REPRODUCE_PQ_PK_LEN,
                                            &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE);
    memcpy(again, out, len);
    again[0] ^= 1;
    ZV_CHECK("pq: a tampered source root is refused",
             vcs_package_reproduce_pq_verify(again, len, rpk,
                                            VCS_PACKAGE_REPRODUCE_PQ_PK_LEN,
                                            &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE);
    memcpy(again, out, len);
    again[VCS_PACKAGE_REPRODUCE_PQ_OFF_FLAGS] ^= 1;
    ZV_CHECK("pq: a tampered flag byte is refused",
             vcs_package_reproduce_pq_verify(again, len, NULL, 0, &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE);
    memcpy(again, out, len);
    memcpy(again + VCS_PACKAGE_REPRODUCE_PQ_OFF_BUILDER,
           again + VCS_PACKAGE_REPRODUCE_PQ_OFF_REPRODUCER,
           VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    ZV_CHECK("pq: verify refuses equal keys before the signature",
             vcs_package_reproduce_pq_verify(again, len, NULL, 0, &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_INDEPENDENT);
    memcpy(again, out, len);
    memset(again + VCS_PACKAGE_REPRODUCE_PQ_OFF_BYTES, 0, 8);
    ZV_CHECK("pq: verify refuses a zero artifact length",
             vcs_package_reproduce_pq_verify(again, len, NULL, 0, &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_BYTES);
    memcpy(again, out, len);
    again[VCS_PACKAGE_REPRODUCE_PQ_OFF_TRIPLE] = 'A';
    ZV_CHECK("pq: verify refuses a non-canonical triple",
             vcs_package_reproduce_pq_verify(again, len, NULL, 0, &parsed) ==
                 VCS_PACKAGE_REPRODUCE_PQ_ERR_TEXT);
    memset(&parsed, 0x3c, sizeof parsed);
    wrong = parsed;
    ZV_CHECK("pq: a short wire is an argument and leaves the output",
             vcs_package_reproduce_pq_verify(out, len - 1, NULL, 0, &parsed) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT &&
                 memcmp(&parsed, &wrong, sizeof parsed) == 0);
    ZV_CHECK("pq: a short pin is an argument and leaves the output",
             vcs_package_reproduce_pq_verify(out, len, rpk, 47, &parsed) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT &&
                 memcmp(&parsed, &wrong, sizeof parsed) == 0);
    wrong = claim;
    memset(out, 0xa5, sizeof out);
    len = 91;
    ZV_CHECK("pq: a builder secret cannot sign the reproducer attestation",
             vcs_package_reproduce_pq_sign(&wrong, bsk,
                                           VCS_PACKAGE_REPRODUCE_PQ_SK_LEN, out,
                                           sizeof out, &len) ==
                     VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE &&
                 len == 0 && zr_pq_zero(out, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN) &&
                 out[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN] == 0xa5);
    return failures;
}

static int zr_pq_attest(void)
{
    uint8_t rpk[VCS_PACKAGE_REPRODUCE_PQ_PK_LEN];
    uint8_t bpk[VCS_PACKAGE_REPRODUCE_PQ_PK_LEN];
    uint8_t rsk[VCS_PACKAGE_REPRODUCE_PQ_SK_LEN];
    uint8_t bsk[VCS_PACKAGE_REPRODUCE_PQ_SK_LEN];
    struct vcs_package_reproduce_pq claim;
    int failures = 0;
    int keys_ok;
    memset(rpk, 0, sizeof rpk);
    memset(bpk, 0, sizeof bpk);
    memset(rsk, 0, sizeof rsk);
    memset(bsk, 0, sizeof bsk);
    keys_ok = zr_pq_key(0x41, rpk, rsk) && zr_pq_key(0x42, bpk, bsk) &&
              memcmp(rpk, bpk, sizeof rpk) != 0;
    ZV_CHECK("pq: two distinct shake-192s keys", keys_ok);
    if (keys_ok) {
        failures += zr_pq_text(rpk, bpk);
        failures += zr_pq_fast_sign(rpk, bpk, rsk);
        failures += zr_pq_fast_claim(rpk, bpk, rsk);
        zr_pq_fill(&claim, rpk, bpk);
        failures += zr_pq_alias(&claim, rsk);
        failures += zr_pq_wrap(&claim, rsk);
        failures += zr_pq_signed(rpk, rsk, bpk, bsk);
    }
    memory_cleanse(rsk, sizeof rsk);
    memory_cleanse(bsk, sizeof bsk);
    ZV_CHECK("pq: fixture secret keys are cleansed",
             zr_pq_zero(rsk, sizeof rsk) && zr_pq_zero(bsk, sizeof bsk));
    return failures;
}

static int t_reproduce(void)
{
    int failures = 0;
    uint8_t package_root[32], recipe_root[32];
    zv_pattern_root(0x50, package_root);
    zv_pattern_root(0x51, recipe_root);

    /* Byte-identical outputs reproduce — including the third-party case:
     * a different compiler version (a distinct receipt id, so a genuinely
     * separate build event) committing the same output set. */
    struct vcs_package_build_receipt ref, same, third;
    ZV_CHECK("reproduce: receipt fixtures build",
             zv_receipt(&ref, package_root, recipe_root, "14.2.0", 0x40) &&
             zv_receipt(&same, package_root, recipe_root, "14.2.0", 0x40) &&
             zv_receipt(&third, package_root, recipe_root,
                        "15.0.1-third-party", 0x40));
    failures += zr_match_checks(&ref, &same, &third);

    failures += zr_output_divergences(&ref, package_root, recipe_root);
    failures += zr_root_divergences(&ref, package_root, recipe_root);
    failures += zr_fail_invalid(&ref, package_root, recipe_root);

    /* ── the receipts-directory scan ── */
    char base[4400];
    snprintf(base, sizeof(base), "test-tmp/zv_repro_%ld", (long)getpid());
    zv_rm_rf(base);
    char missing[4400];
    snprintf(missing, sizeof(missing), "%s/no-such-dir", base);
    failures += zr_scan_missing(missing, package_root, recipe_root);
    char receipts_dir[4400];
    snprintf(receipts_dir, sizeof(receipts_dir), "%s/receipts", base);
    failures += zr_scan_counts(receipts_dir, &ref, &third, package_root,
                               recipe_root);
    failures += zr_scan_foreign(receipts_dir, recipe_root, package_root);
    failures += zr_scan_diverging(receipts_dir, package_root, recipe_root);

    failures += zr_capsules(base, package_root, recipe_root);
    zv_rm_rf(base);

    /* ── the eligibility gates: reproduction outranks the quorum ── */
    failures += zr_eligibility_gates();

    /* ── owner directive pin (2026-08-25): cross-toolchain diversity is
     * EVIDENCE, NEVER A GATE, all the way through to reward eligibility.
     * The owner ruled: "RECORD cross-toolchain diversity as evidence
     * whenever it is observed, but NEVER GATE PUBLICATION ON IT. A
     * two-toolchain requirement locks out every solo publisher working
     * on one machine, which betrays runs-anywhere. Diversity accumulates
     * from witnesses over time. It is a STRENGTH SCORE, NOT A DOOR."
     * struct vcs_reward_eligibility_input (contexts/commons/modules/vcs/include/vcs/
     * package_eligible.h) does not even carry a toolchain-diversity
     * field — it takes only reproduction_verified — so drive it from a
     * REAL vcs_package_reproduce_scan() report end to end and prove the
     * verdict a solo, single-toolchain publisher gets is identical to a
     * two-toolchain publisher's. */
    failures += zr_owner_directive(package_root, recipe_root);
    failures += zr_pq_attest();
    return failures;
}

static void zc_run_verify(struct zv_cmd *c, const char *datadir,
                          const char *root_hex)
{
    zv_cmd_init(c, datadir, root_hex);
    zcl_native_handle_zcode_package_verify(&c->request, &c->reply);
}

static int zc_no_allowlist(const char *datadir, const char *root_hex)
{
    int failures = 0;
    /* No allowlist -> named rejection. */
    struct zv_cmd c;
    zc_run_verify(&c, datadir, root_hex);
    ZV_CHECK("command: NO_APPROVED_VERIFIERS without an allowlist",
             strcmp(c.reply.error.code, "NO_APPROVED_VERIFIERS") == 0);
    zv_cmd_free(&c);
    return failures;
}

static int zc_quorum_short(const char *datadir, const char *store,
                           const char *root_hex,
                           const uint8_t package_root[32],
                           const uint8_t release_id[32],
                           const uint8_t recipe_root[32])
{
    int failures = 0;
    /* One attestation short of quorum. */
    ZV_CHECK("command: allowlist writes", zv_write_policy(store));
    ZV_CHECK("command: attestation A persists",
             zv_store_attestation(store, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                  package_root, release_id, recipe_root,
                                  0x22));
    struct zv_cmd c;
    zc_run_verify(&c, datadir, root_hex);
    ZV_CHECK("command: one signer is not a quorum",
             !json_get_bool(json_get(&c.reply.data, "verified")) &&
             !json_get_bool(json_get(&c.reply.data, "quorum_reached")) &&
             json_get_int(json_get(&c.reply.data, "quorum_signers")) == 1);
    zv_cmd_free(&c);
    return failures;
}

static int zc_two_match(const char *datadir, const char *store,
                        const char *root_hex,
                        const uint8_t package_root[32],
                        const uint8_t release_id[32],
                        const uint8_t recipe_root[32])
{
    int failures = 0;
    /* Two approved matching attestations -> verified. */
    ZV_CHECK("command: attestation B persists",
             zv_store_attestation(store, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                  package_root, release_id, recipe_root,
                                  0x33));
    struct zv_cmd c;
    zc_run_verify(&c, datadir, root_hex);
    const char *qclass =
        json_get_str(json_get(&c.reply.data, "quorum_class"));
    const struct json_value *rows = json_get(&c.reply.data, "rows");
    ZV_CHECK("command: 2-of-N approved matching verifies",
             json_get_bool(json_get(&c.reply.data, "verified")) &&
             json_get_bool(json_get(&c.reply.data, "quorum_reached")) &&
             json_get_int(json_get(&c.reply.data, "quorum_signers")) == 2 &&
             qclass && strcmp(qclass, "test-pass") == 0 &&
             json_get_int(json_get(&c.reply.data,
                                   "attestations_scanned")) == 2 &&
             rows && json_at(rows, 1) != NULL);
    zv_cmd_free(&c);
    return failures;
}

static int zc_unapproved(const char *datadir, const char *store,
                         const char *root_hex,
                         const uint8_t package_root[32],
                         const uint8_t release_id[32],
                         const uint8_t recipe_root[32])
{
    int failures = 0;
    /* A third, unapproved attestation is named and changes nothing. */
    ZV_CHECK("command: unapproved attestation persists",
             zv_store_attestation(store, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                  package_root, release_id, recipe_root,
                                  0x44));
    struct zv_cmd c;
    zc_run_verify(&c, datadir, root_hex);
    const struct json_value *rows = json_get(&c.reply.data, "rows");
    /* readdir order is unspecified — find the unapproved row wherever
     * it landed. */
    bool named_unapproved = false;
    for (size_t i = 0; rows && json_at(rows, i); i++) {
        const char *rule =
            json_get_str(json_get(json_at(rows, i), "rule"));
        if (rule && strcmp(rule, "signer-not-approved") == 0)
            named_unapproved = true;
    }
    ZV_CHECK("command: unapproved signer named in rows",
             json_get_bool(json_get(&c.reply.data, "verified")) &&
             json_get_int(json_get(&c.reply.data,
                                   "attestations_scanned")) == 3 &&
             named_unapproved);
    zv_cmd_free(&c);
    return failures;
}

static int zc_rejections(const char *datadir)
{
    int failures = 0;
    /* Rejections. */
    struct zv_cmd c;
    zc_run_verify(&c, datadir, "zz");
    ZV_CHECK("command: BAD_ROOT",
             strcmp(c.reply.error.code, "BAD_ROOT") == 0);
    zv_cmd_free(&c);
    uint8_t other[32];
    zv_pattern_root(0x55, other);
    char other_hex[65];
    zv_hex_enc(other, 32, other_hex);
    struct zv_cmd c2;
    zc_run_verify(&c2, datadir, other_hex);
    ZV_CHECK("command: UNKNOWN_PACKAGE",
             strcmp(c2.reply.error.code, "UNKNOWN_PACKAGE") == 0);
    zv_cmd_free(&c2);
    return failures;
}

static bool zc_pq_fixture(const char *store, const char *root_hex,
    const struct vcs_package_build_receipt *receipt, char sidecar[4400])
{
    uint8_t seed[72] = {1}, pk[48], sk[96], builder[48], builder_sk[96];
    bool ok = zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S, seed, sizeof(seed),
        pk, sizeof(pk), sk, sizeof(sk)) == ZCL_SLHDSA_OK;
    seed[0] = 2;
    ok = ok && zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S, seed, sizeof(seed),
        builder, sizeof(builder), builder_sk, sizeof(builder_sk)) == ZCL_SLHDSA_OK;
    struct vcs_package_reproduce_pq claim = {.reproduced_at_unix = 1};
    memcpy(claim.source_root, receipt->package_root, 32);
    memcpy(claim.recipe_root, receipt->recipe_root, 32);
    memcpy(claim.artifact_sha3, receipt->outputs[0].sha3, 32);
    memcpy(claim.reproducer_pk, pk, sizeof(pk));
    memcpy(claim.builder_pk, builder, sizeof(builder));
    claim.artifact_bytes = receipt->outputs[0].bytes;
    strcpy(claim.target_triple, "test-native"); strcpy(claim.package_name, "alice/addpkg");
    uint8_t wire[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN]; size_t n = 0;
    ok = ok && vcs_package_reproduce_pq_sign(&claim, sk, sizeof(sk), wire,
        sizeof(wire), &n) == VCS_PACKAGE_REPRODUCE_PQ_OK;
    char path[4400]; snprintf(path, sizeof(path), "%s/pq/reproductions", store);
    ok = ok && zv_mkdir_p(path);
    snprintf(path, sizeof(path), "%s/pq/reproducer.pk", store);
    ok = ok && zv_write_file(path, pk, sizeof(pk), 0600);
    snprintf(path, sizeof(path), "%s/pq/builder.pk", store);
    ok = ok && zv_write_file(path, builder, sizeof(builder), 0600);
    snprintf(path, sizeof(path), "%s/pq/reproducer.sk", store);
    ok = ok && zv_write_file(path, sk, sizeof(sk), 0600);
    snprintf(sidecar, 4400, "%s/pq/reproductions/%s.pq", store, root_hex);
    ok = ok && zv_write_file(sidecar, wire, n, 0600);
    memory_cleanse(sk, sizeof(sk)); memory_cleanse(builder_sk, sizeof(builder_sk));
    return ok;
}
static int zc_pq_readonly_checks(const char *datadir, const char *store,
    const char *root_hex, const char *sidecar)
{
    int failures = 0; struct zv_cmd c;
    zc_run_verify(&c, datadir, root_hex);
    const struct json_value *repro = json_get(&c.reply.data, "reproduction");
    ZV_CHECK("command: an independently pinned PQ claim verifies against the identified receipt",
        c.reply.status == ZCL_COMMAND_STATUS_PASSED && repro && json_get_bool(json_get(repro, "reproduced")));
    zv_cmd_free(&c);
    uint8_t wire[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN + 1u]; size_t n = 0;
    bool ready = zv_read_file(sidecar, wire, sizeof(wire), &n) &&
        n == VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN;
    if (ready) wire[n - 1] ^= 1;
    ZV_CHECK("command: PQ signature tamper fixture persists", ready && zv_write_file(sidecar, wire, n, 0600));
    zc_run_verify(&c, datadir, root_hex);
    ZV_CHECK("command: tampered present PQ reproduction refuses the legacy reproduced headline",
        !strcmp(c.reply.error.code, "PQ_REPRO_INVALID") && !c.reply.error.mutated);
    zv_cmd_free(&c);
    char marker[4400]; snprintf(marker, sizeof(marker), "%s/pq/reproduce-sign", store);
    ZV_CHECK("command: signing opt-in fixture persists", zv_write_file(marker, "1", 1, 0600) && unlink(sidecar) == 0);
    zc_run_verify(&c, datadir, root_hex);
    struct stat st;
    ZV_CHECK("command: read-only verify never signs even with consent and a usable secret",
        !strcmp(c.reply.error.code, "PQ_REPRO_INVALID") && !c.reply.error.mutated && lstat(sidecar, &st) != 0 && errno == ENOENT);
    zv_cmd_free(&c);
    ZV_CHECK("command: signing opt-in cleanup", unlink(marker) == 0);
    char release[4400]; snprintf(release, sizeof(release), "%s/releases/%s.pq", store, root_hex);
    ZV_CHECK("command: malformed release sidecar persists", zv_write_file(release, "x", 1, 0600));
    zc_run_verify(&c, datadir, root_hex);
    ZV_CHECK("command: a present malformed PQ release refuses legacy quorum acceptance",
        !strcmp(c.reply.error.code, "PQ_RELEASE_INVALID") && !c.reply.error.mutated);
    zv_cmd_free(&c);
    ZV_CHECK("command: release sidecar cleanup", unlink(release) == 0);
    return failures;
}
static int zc_pq_command(const char *datadir, const char *store, const char *root_hex,
    const struct vcs_package_build_receipt *first, const struct vcs_package_build_receipt *second)
{
    int failures = 0;
    char receipts[4400], saved[4400], sidecar[4400];
    snprintf(receipts, sizeof(receipts), "%s/receipts", store);
    snprintf(saved, sizeof(saved), "%s/receipts-pq-test-saved", store);
    struct vcs_package_build_receipt a = *first, b = *second;
    a.output_count = 1; b.output_count = 1;
    bool moved = rename(receipts, saved) == 0;
    bool ready = moved && zv_store_receipt(receipts, &a) && zv_store_receipt(receipts, &b) &&
        zc_pq_fixture(store, root_hex, &a, sidecar);
    ZV_CHECK("command: isolated single-artifact PQ verification fixture", ready);
    if (ready) failures += zc_pq_readonly_checks(datadir, store, root_hex, sidecar);
    zv_rm_rf(receipts);
    ZV_CHECK("command: original multi-output receipt evidence restored", moved && rename(saved, receipts) == 0);
    return failures;
}

static int zc_repro_ok(const char *datadir, const char *store,
                       const char *root_hex,
                       const uint8_t package_root[32],
                       const uint8_t recipe_root[32])
{
    int failures = 0;
    /* The reproduction object: two distinct build receipts committing
     * byte-identical output sets reproduce; the two agreeing receipts
     * pin DIFFERENT toolchain capsules, so the response must also carry
     * the strong diversity claim (distinct_toolchains=2, cross_toolchain). */
    char receipts_dir[4400];
    snprintf(receipts_dir, sizeof(receipts_dir), "%s/receipts", store);
    uint8_t cap1[32], cap2[32];
    zv_pattern_root(0x71, cap1);
    zv_pattern_root(0x72, cap2);
    struct vcs_package_build_receipt r1, r2;
    ZV_CHECK("command: reproduction receipts build",
             zv_receipt(&r1, package_root, recipe_root, "14.2.0",
                        0x40) &&
             zv_receipt(&r2, package_root, recipe_root,
                        "15.0.1-third-party", 0x40) &&
             vcs_package_build_set_toolchain_capsule(&r1, cap1) ==
                 VCS_PACKAGE_BUILD_OK &&
             vcs_package_build_set_toolchain_capsule(&r2, cap2) ==
                 VCS_PACKAGE_BUILD_OK);
    ZV_CHECK("command: reproduction receipts persist",
             zv_store_receipt(receipts_dir, &r1) &&
             zv_store_receipt(receipts_dir, &r2));
    struct zv_cmd c;
    zc_run_verify(&c, datadir, root_hex);
    const struct json_value *repro =
        json_get(&c.reply.data, "reproduction");
    ZV_CHECK("command: distinct matching receipts reproduce",
             repro &&
             json_get_bool(json_get(repro, "scanned_ok")) &&
             json_get_bool(json_get(repro, "reproduced")) &&
             json_get_int(json_get(repro, "matching_receipts")) == 2);
    ZV_CHECK("command: two pinned capsules report cross_toolchain",
             repro &&
             json_get_int(json_get(repro, "distinct_toolchains")) == 2 &&
             json_get_bool(json_get(repro, "cross_toolchain")));
    zv_cmd_free(&c);
    failures += zc_pq_command(datadir, store, root_hex, &r1, &r2);
    return failures;
}

static int zc_repro_diverging(const char *datadir, const char *store,
                              const char *root_hex,
                              const uint8_t package_root[32],
                              const uint8_t recipe_root[32])
{
    int failures = 0;
    /* A diverging third receipt kills the verdict and is named by rule;
     * that telemetry survives a rejected verdict. */
    char receipts_dir[4400];
    snprintf(receipts_dir, sizeof(receipts_dir), "%s/receipts", store);
    struct vcs_package_build_receipt r3;
    ZV_CHECK("command: diverging receipt persists",
             zv_receipt(&r3, package_root, recipe_root,
                        "14.2.0-tampered", 0x99) &&
             zv_store_receipt(receipts_dir, &r3));
    struct zv_cmd c2;
    zc_run_verify(&c2, datadir, root_hex);
    const struct json_value *repro2 =
        json_get(&c2.reply.data, "reproduction");
    const struct json_value *rrows =
        repro2 ? json_get(repro2, "rows") : NULL;
    bool mismatch_named = false;
    for (size_t i = 0; rrows && json_at(rrows, i); i++) {
        const char *rule =
            json_get_str(json_get(json_at(rrows, i), "rule"));
        if (rule && strcmp(rule, "output-hash-mismatch") == 0)
            mismatch_named = true;
    }
    ZV_CHECK("command: diverging receipt rejected loudly",
             repro2 &&
             !json_get_bool(json_get(repro2, "reproduced")) &&
             json_get_int(json_get(repro2, "matching_receipts")) == 3 &&
             mismatch_named);
    ZV_CHECK("command: the diverging capsule-less row never inflates "
             "diversity",
             repro2 &&
             json_get_int(json_get(repro2, "distinct_toolchains")) == 2 &&
             json_get_bool(json_get(repro2, "cross_toolchain")));
    zv_cmd_free(&c2);
    return failures;
}

static int t_command(void)
{
    int failures = 0;
    char datadir[4400];
    snprintf(datadir, sizeof(datadir), "test-tmp/zv_cmd_%ld",
             (long)getpid());
    char store[4400];
    snprintf(store, sizeof(store), "%s/zcode", datadir);
    zv_rm_rf(datadir);

    uint8_t package_root[32], release_id[32], recipe_root[32];
    bool fixture = zv_publish_fixture(
        store,
        "#include \"add.h\"\nint add(int a, int b) { return a + b; }\n",
        "#include \"add.h\"\nint main(void) { return add(2, 3) == 5 ? 0 : 1; }\n",
        package_root, release_id, recipe_root);
    ZV_CHECK("command: fixture store publishes", fixture);
    if (!fixture)
        return failures + 1;
    char root_hex[65];
    zv_hex_enc(package_root, 32, root_hex);

    failures += zc_no_allowlist(datadir, root_hex);
    failures += zc_quorum_short(datadir, store, root_hex, package_root,
                                release_id, recipe_root);
    failures += zc_two_match(datadir, store, root_hex, package_root,
                             release_id, recipe_root);
    failures += zc_unapproved(datadir, store, root_hex, package_root,
                              release_id, recipe_root);
    failures += zc_rejections(datadir);
    failures += zc_repro_ok(datadir, store, root_hex, package_root,
                            recipe_root);
    failures += zc_repro_diverging(datadir, store, root_hex, package_root,
                                   recipe_root);
    zv_rm_rf(datadir);
    return failures;
}

/* ── 3c. zcode package attest import: the third-party evidence loop ────
 * The only writer into attestations/ was the verifier program itself, on
 * its own filesystem. import closes the loop: a signed wire arrives as
 * hex input and is filed locally. Filing is NOT acceptance. */

/* Serialize + hex-encode one signed attestation for the import input. */
static bool zv_attest_wire_hex(struct vcs_package_attest *a, uint8_t cls,
                               const uint8_t package_root[32],
                               const uint8_t release_id[32],
                               const uint8_t recipe_root[32],
                               uint8_t signer_seed, char *hex_out,
                               uint8_t id_out[32])
{
    if (!zv_attest(a, cls, package_root, release_id, recipe_root,
                   signer_seed))
        return false;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool ok = vcs_package_attest_serialize(a, &wire, &wire_len) ==
                  VCS_PACKAGE_ATTEST_OK &&
              vcs_package_attest_id(a, id_out) == VCS_PACKAGE_ATTEST_OK;
    if (ok)
        zv_hex_enc(wire, wire_len, hex_out);
    free(wire);
    return ok;
}

static void zi_import_wire(struct zv_cmd *c, const char *datadir,
                           const char *wire_hex)
{
    zv_cmd_init(c, datadir, "");
    (void)json_push_kv_str(&c->input, "attestation_wire", wire_hex);
    zcl_native_handle_zcode_package_attest_import(&c->request, &c->reply);
}

static int zi_valid_wire(const char *datadir, const char *wire_hex,
                         const char *id_a_hex, const char *signer_a_hex)
{
    int failures = 0;
    /* (a) A third party's signed wire imports and is then counted by
     * verify. The attestation bytes are built in-memory here — the handler
     * is the ONLY writer into attestations/ in this test. */
    struct zv_cmd c;
    zi_import_wire(&c, datadir, wire_hex);
    const char *aid =
        json_get_str(json_get(&c.reply.data, "attestation_id"));
    const char *signer =
        json_get_str(json_get(&c.reply.data, "signer_pubkey"));
    const char *class_name =
        json_get_str(json_get(&c.reply.data, "result_class"));
    const char *note = json_get_str(json_get(&c.reply.data, "note"));
    ZV_CHECK("import: valid wire files",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             json_get_bool(json_get(&c.reply.data, "filed")) &&
             !json_get_bool(json_get(&c.reply.data, "already_present")) &&
             aid && strcmp(aid, id_a_hex) == 0 &&
             signer && strcmp(signer, signer_a_hex) == 0 &&
             class_name && strcmp(class_name, "test-pass") == 0 &&
             note && strstr(note, "filing is not acceptance") != NULL);
    zv_cmd_free(&c);
    return failures;
}

static int zi_idempotent(const char *datadir, const char *wire_hex)
{
    int failures = 0;
    /* (b) Re-importing the identical wire is an idempotent no-op success. */
    struct zv_cmd c;
    zi_import_wire(&c, datadir, wire_hex);
    ZV_CHECK("import: re-import is idempotent",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             !json_get_bool(json_get(&c.reply.data, "filed")) &&
             json_get_bool(json_get(&c.reply.data, "already_present")));
    zv_cmd_free(&c);
    return failures;
}

static int zi_second_and_quorum(const char *datadir, const char *root_hex,
                                const char *wire_b_hex)
{
    int failures = 0;
    /* A second approved signer's wire imported the same way completes the
     * quorum — import is the ONLY way these bytes reached the store. */
    struct zv_cmd c;
    zi_import_wire(&c, datadir, wire_b_hex);
    ZV_CHECK("import: second wire files",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             json_get_bool(json_get(&c.reply.data, "filed")));
    zv_cmd_free(&c);
    struct zv_cmd c2;
    zv_cmd_init(&c2, datadir, root_hex);
    zcl_native_handle_zcode_package_verify(&c2.request, &c2.reply);
    ZV_CHECK("import: verify counts the imported wires",
             json_get_bool(json_get(&c2.reply.data, "verified")) &&
             json_get_int(json_get(&c2.reply.data, "quorum_signers")) == 2 &&
             json_get_int(json_get(&c2.reply.data,
                                   "attestations_scanned")) == 2);
    zv_cmd_free(&c2);
    return failures;
}

static int zi_tampered(const char *datadir, const char *wire_hex)
{
    int failures = 0;
    /* (c) A wire tampered inside the signed region fails the signature
     * check with the rule named. */
    char tampered[2 * VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES + 1];
    snprintf(tampered, sizeof(tampered), "%s", wire_hex);
    /* byte 20 sits inside package_root (offset 10..42) — signed. */
    tampered[2 * 20] = tampered[2 * 20] == '0' ? '1' : '0';
    struct zv_cmd c;
    zi_import_wire(&c, datadir, tampered);
    ZV_CHECK("import: tampered wire refused naming the signature rule",
             c.reply.status == ZCL_COMMAND_STATUS_FAILED &&
             strcmp(c.reply.error.code, "ATTEST_SIGNATURE") == 0 &&
             strcmp(c.reply.error.evidence,
                    vcs_package_attest_error_string(
                        VCS_PACKAGE_ATTEST_ERR_SIG_VERIFY)) == 0);
    zv_cmd_free(&c);
    return failures;
}

static int zi_broken(const char *datadir, const char *wire_hex)
{
    int failures = 0;
    /* (d) A structurally invalid wire (corrupted magic) fails the parse
     * with the grammar rule named. */
    char broken[2 * VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES + 1];
    snprintf(broken, sizeof(broken), "%s", wire_hex);
    broken[0] = wire_hex[0] == '5' ? '6' : '5'; /* 'Z' -> something else */
    struct zv_cmd c;
    zi_import_wire(&c, datadir, broken);
    ZV_CHECK("import: non-canonical wire refused naming the parse rule",
             c.reply.status == ZCL_COMMAND_STATUS_FAILED &&
             strcmp(c.reply.error.code, "ATTEST_INVALID") == 0 &&
             strcmp(c.reply.error.evidence,
                    vcs_package_attest_error_string(
                        VCS_PACKAGE_ATTEST_ERR_WIRE_MAGIC)) == 0);
    zv_cmd_free(&c);
    return failures;
}

static int zi_ghost(const char *datadir)
{
    int failures = 0;
    /* (e) Filing is not acceptance: an attestation for a package this node
     * has never seen still files (the wire is self-consistent and signed);
     * verify then names the unknown package rather than crashing. */
    uint8_t ghost_pkg[32], ghost_rel[32], ghost_recipe[32];
    zv_pattern_root(0x91, ghost_pkg);
    zv_pattern_root(0x92, ghost_rel);
    zv_pattern_root(0x93, ghost_recipe);
    struct vcs_package_attest g;
    uint8_t id_g[32];
    char wire_g_hex[2 * VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES + 1];
    ZV_CHECK("import: ghost attestation wire builds",
             zv_attest_wire_hex(&g, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                ghost_pkg, ghost_rel, ghost_recipe, 0x22,
                                wire_g_hex, id_g));
    struct zv_cmd c;
    zi_import_wire(&c, datadir, wire_g_hex);
    ZV_CHECK("import: unseen package's attestation still files",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             json_get_bool(json_get(&c.reply.data, "filed")));
    zv_cmd_free(&c);

    char ghost_hex[65];
    zv_hex_enc(ghost_pkg, 32, ghost_hex);
    struct zv_cmd c2;
    zv_cmd_init(&c2, datadir, ghost_hex);
    zcl_native_handle_zcode_package_verify(&c2.request, &c2.reply);
    ZV_CHECK("import: verify names the unknown package",
             c2.reply.status == ZCL_COMMAND_STATUS_FAILED &&
             strcmp(c2.reply.error.code, "UNKNOWN_PACKAGE") == 0);
    zv_cmd_free(&c2);
    return failures;
}

static int t_attest_import(void)
{
    int failures = 0;
    char datadir[4400];
    snprintf(datadir, sizeof(datadir), "test-tmp/zv_import_%ld",
             (long)getpid());
    char store[4400];
    snprintf(store, sizeof(store), "%s/zcode", datadir);
    zv_rm_rf(datadir);

    uint8_t package_root[32], release_id[32], recipe_root[32];
    bool fixture = zv_publish_fixture(
        store,
        "#include \"add.h\"\nint add(int a, int b) { return a + b; }\n",
        "#include \"add.h\"\nint main(void) { return add(2, 3) == 5 ? 0 : 1; }\n",
        package_root, release_id, recipe_root);
    ZV_CHECK("import: fixture store publishes", fixture);
    if (!fixture)
        return failures + 1;
    char root_hex[65];
    zv_hex_enc(package_root, 32, root_hex);
    ZV_CHECK("import: allowlist writes", zv_write_policy(store));

    struct vcs_package_attest a;
    uint8_t id_a[32];
    char wire_hex[2 * VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES + 1];
    ZV_CHECK("import: attestation A wire builds",
             zv_attest_wire_hex(&a, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                package_root, release_id, recipe_root, 0x22,
                                wire_hex, id_a));
    char id_a_hex[65];
    zv_hex_enc(id_a, 32, id_a_hex);
    char signer_a_hex[67];
    zv_hex_enc(a.verifier_pubkey, 33, signer_a_hex);

    failures += zi_valid_wire(datadir, wire_hex, id_a_hex, signer_a_hex);
    failures += zi_idempotent(datadir, wire_hex);

    struct vcs_package_attest b;
    uint8_t id_b[32];
    char wire_b_hex[2 * VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES + 1];
    ZV_CHECK("import: attestation B wire builds",
             zv_attest_wire_hex(&b, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                package_root, release_id, recipe_root, 0x33,
                                wire_b_hex, id_b));
    failures += zi_second_and_quorum(datadir, root_hex, wire_b_hex);
    failures += zi_tampered(datadir, wire_hex);
    failures += zi_broken(datadir, wire_hex);
    failures += zi_ghost(datadir);

    zv_rm_rf(datadir);
    return failures;
}

/* ── 3d. zcode package attest offer/pull: the COMMAND layer ────────────
 * The transport library beneath these two leaves is covered by
 * test_zcode_attest_transport. What is covered HERE is the operator
 * surface built on top of it: the two publish inputs `offer` must return
 * together, and the row discipline `pull` must keep when one pointer in a
 * set is hostile or unreachable.
 *
 * Neither leaf may open the live datadir: every case runs on a
 * ./test-tmp tree from the harness helper. `pull` reaches the network
 * through two existing seams and no socket — the DHT record lookup goes
 * through node_rpc_client's test hook, and the per-blob fetch through
 * zcl_native_zcode_discovery_test_backend. */

/* The pointer records the stubbed DHT lookup answers with, and what the
 * stub observed about the query it was asked. */
static const char *g_zv_pointer_records = "[]";
static bool g_zv_pointer_query_exact;
static unsigned g_zv_record_begin_calls;

static char *zv_pull_rpc_hook(const char *method, const char *params_json)
{
    if (strcmp(method, "zcode_dht_record_begin") == 0) {
        g_zv_record_begin_calls++;
        /* The pull must ask the ONE key that means "who attested this
         * package": kind=pointer in the attestation namespace, at the
         * caller's package root. A stub that answered any query would
         * let a wrong lookup pass. */
        g_zv_pointer_query_exact =
            params_json != NULL &&
            strstr(params_json, "\"kind\":\"pointer\"") != NULL &&
            strstr(params_json,
                   "\"namespace\":\"" VCS_PACKAGE_ATTEST_DHT_NAMESPACE
                   "\"") != NULL;
        return zcl_strdup("{\"ok\":true,"
                          "\"lookup_id\":"
                          "\"0123456789abcdef0123456789abcdef\","
                          "\"owner_token\":"
                          "\"fedcba9876543210fedcba9876543210\"}",
                          "test.zcode_verify.record_begin");
    }
    if (strcmp(method, "zcode_dht_record_poll") == 0) {
        char body[8192];
        int n = snprintf(body, sizeof(body),
                         "{\"ok\":true,\"state\":\"complete\","
                         "\"records\":%s}", g_zv_pointer_records);
        return (n > 0 && (size_t)n < sizeof(body))
            ? zcl_strdup(body, "test.zcode_verify.record_poll") : NULL;
    }
    if (strcmp(method, "zcode_dht_record_cancel") == 0)
        return zcl_strdup("{\"ok\":true}",
                          "test.zcode_verify.record_cancel");
    return zcl_strdup("{\"ok\":false,\"code\":\"UNEXPECTED_RPC\"}",
                      "test.zcode_verify.unexpected_rpc");
}

/* The daemon-side fetch seam: one authenticated provider answers for any
 * canonical transport root in the attestation namespace, and the bytes
 * are already here. The blob layer — not this stub — remains the
 * authority on whether the bytes actually exist locally. */
static bool zv_discover_attest_provider(struct json_value *selector,
                                        struct json_value *result)
{
    const char *kind = json_get_str(json_get(selector, "kind"));
    const char *ns = json_get_str(json_get(selector, "namespace"));
    const char *root = json_get_str(json_get(selector, "transport_root"));
    if (!kind || strcmp(kind, "provider") != 0 ||
        !ns || strcmp(ns, VCS_PACKAGE_ATTEST_DHT_NAMESPACE) != 0 ||
        !root || strlen(root) != 64)
        return false;
    json_set_object(result);
    (void)json_push_kv_bool(result, "ok", true);
    (void)json_push_kv_int(result, "count", 1);
    return true;
}

static bool zv_route_attest_provider(struct json_value *selector,
                                     struct json_value *result)
{
    (void)selector;
    json_set_object(result);
    (void)json_push_kv_bool(result, "ok", true);
    (void)json_push_kv_int(result, "authenticated_providers", 1);
    (void)json_push_kv_str(result, "fetch_result", "already-complete");
    (void)json_push_kv_bool(result, "restricted", true);
    return true;
}

/* Nobody serves these bytes: discovery finds no provider record at all.
 * This is the "pointers exist, bytes unreachable" half of the split the
 * pull report is required to keep distinct from "nobody attested". */
static bool zv_discover_no_provider(struct json_value *selector,
                                    struct json_value *result)
{
    (void)selector;
    json_set_object(result);
    (void)json_push_kv_bool(result, "ok", true);
    (void)json_push_kv_int(result, "count", 0);
    return false;
}

/* One pull row, found by the transport root it names. */
static const struct json_value *zv_row_for(const struct json_value *rows,
                                           const char *transport_hex)
{
    if (!rows || rows->type != JSON_ARR)
        return NULL;
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        const char *r = row ? json_get_str(json_get(row, "transport_root"))
                            : NULL;
        if (r && strcmp(r, transport_hex) == 0)
            return row;
    }
    return NULL;
}

static bool zv_str_is(const struct json_value *v, const char *key,
                      const char *want)
{
    const char *s = json_get_str(json_get(v, key));
    return s && strcmp(s, want) == 0;
}

static bool zv_str_has(const struct json_value *v, const char *key,
                       const char *needle)
{
    const char *s = json_get_str(json_get(v, key));
    return s && strstr(s, needle) != NULL;
}

/* File one signed attestation, then run the OFFER handler over it so its
 * exact bytes become a blob in the datadir store. Hands back the id and
 * the transport root the handler reported, and (deliberately) removes the
 * local attestations/ copy afterwards when `unfile` is set — that is the
 * state a receiving node is really in: the blob is reachable, the
 * attestation is not yet filed. */
static bool zv_offer_attestation(const char *datadir, const char *store,
                                 uint8_t cls, const uint8_t package_root[32],
                                 const uint8_t release_id[32],
                                 const uint8_t recipe_root[32],
                                 uint8_t signer_seed, bool unfile,
                                 char id_hex_out[65],
                                 char transport_hex_out[65])
{
    struct vcs_package_attest a;
    if (!zv_attest(&a, cls, package_root, release_id, recipe_root,
                   signer_seed))
        return false;
    uint8_t id[32];
    if (vcs_package_attest_id(&a, id) != VCS_PACKAGE_ATTEST_OK)
        return false;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_attest_serialize(&a, &wire, &wire_len) !=
        VCS_PACKAGE_ATTEST_OK)
        return false;
    zv_hex_enc(id, 32, id_hex_out);
    char path[4400];
    snprintf(path, sizeof(path), "%s/attestations/%s", store, id_hex_out);
    bool ok = zv_write_file(path, wire, wire_len, 0600);
    free(wire);
    if (!ok)
        return false;

    struct zv_cmd c;
    zv_cmd_init(&c, datadir, "");
    (void)json_push_kv_str(&c.input, "attestation_id", id_hex_out);
    zcl_native_handle_zcode_package_attest_offer(&c.request, &c.reply);
    const char *tr = json_get_str(json_get(&c.reply.data, "transport_root"));
    ok = c.reply.status == ZCL_COMMAND_STATUS_PASSED && tr &&
         strlen(tr) == 64;
    if (ok)
        snprintf(transport_hex_out, 65, "%s", tr);
    zv_cmd_free(&c);
    if (ok && unfile)
        ok = unlink(path) == 0;
    return ok;
}

static void zo_run_offer(struct zv_cmd *c, const char *datadir,
                         const char *id_hex)
{
    zv_cmd_init(c, datadir, "");
    (void)json_push_kv_str(&c->input, "attestation_id", id_hex);
    zcl_native_handle_zcode_package_attest_offer(&c->request, &c->reply);
}

static int zo_happy(const char *datadir, const char *id_hex,
                    const char *package_hex, const char *expect_transport_hex,
                    char first_transport_hex[65])
{
    int failures = 0;
    /* (a) The happy path returns BOTH publish inputs. Publishing only one
     * is a silent no-op at pull time — pointer-only means a puller learns
     * which blob to want and finds nobody serving it, provider-only means
     * the bytes are reachable and nobody knows to ask — so a test that
     * accepted one would prove nothing this pairing exists to prevent. */
    struct zv_cmd c;
    zo_run_offer(&c, datadir, id_hex);
    const char *transport =
        json_get_str(json_get(&c.reply.data, "transport_root"));
    if (transport && strlen(transport) == 64)
        snprintf(first_transport_hex, 65, "%s", transport);
    const struct json_value *provider =
        json_get(&c.reply.data, "provider_publish_input");
    const struct json_value *pointer =
        json_get(&c.reply.data, "pointer_publish_input");
    ZV_CHECK("offer: identifies the attestation and its transport root",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             zv_str_is(&c.reply.data, "attestation_id", id_hex) &&
             zv_str_is(&c.reply.data, "package_root", package_hex) &&
             zv_str_is(&c.reply.data, "result_class", "test-pass") &&
             zv_str_is(&c.reply.data, "namespace",
                       VCS_PACKAGE_ATTEST_DHT_NAMESPACE));
    ZV_CHECK("offer: transport_root is the blob root of the exact wire",
             transport && strcmp(transport, expect_transport_hex) == 0 &&
             strcmp(transport, id_hex) != 0);
    ZV_CHECK("offer: BOTH publish inputs are returned",
             provider != NULL && pointer != NULL);
    zv_cmd_free(&c);
    return failures;
}

static int zo_inputs(const char *datadir, const char *id_hex,
                     const char *package_hex)
{
    int failures = 0;
    struct zv_cmd c;
    zo_run_offer(&c, datadir, id_hex);
    const char *transport =
        json_get_str(json_get(&c.reply.data, "transport_root"));
    const struct json_value *provider =
        json_get(&c.reply.data, "provider_publish_input");
    const struct json_value *pointer =
        json_get(&c.reply.data, "pointer_publish_input");
    ZV_CHECK("offer: the provider input says 'ask me for these bytes'",
             provider && zv_str_is(provider, "mode", "plan") &&
             zv_str_is(provider, "kind", "provider") &&
             zv_str_is(provider, "namespace",
                       VCS_PACKAGE_ATTEST_DHT_NAMESPACE) &&
             transport &&
             zv_str_is(provider, "transport_root", transport) &&
             json_get(provider, "semantic_root") == NULL);
    ZV_CHECK("offer: the pointer input binds the package to the blob",
             pointer && zv_str_is(pointer, "mode", "plan") &&
             zv_str_is(pointer, "kind", "pointer") &&
             zv_str_is(pointer, "namespace",
                       VCS_PACKAGE_ATTEST_DHT_NAMESPACE) &&
             zv_str_is(pointer, "semantic_root", package_hex) &&
             transport &&
             zv_str_is(pointer, "transport_root", transport));
    zv_cmd_free(&c);
    return failures;
}

static int zo_windows(const char *datadir, const char *id_hex)
{
    int failures = 0;
    struct zv_cmd c;
    zo_run_offer(&c, datadir, id_hex);
    const struct json_value *provider =
        json_get(&c.reply.data, "provider_publish_input");
    const struct json_value *pointer =
        json_get(&c.reply.data, "pointer_publish_input");
    /* NOT the same window. The two kinds have different ceilings, and
     * a shared one is a real defect: a live seven-daemon flight caught
     * `offer` handing back a PROVIDER input whose 86400s window is over
     * the 7200s provider maximum, so an operator running exactly what
     * offer produced got the pointer published and the provider
     * refused — pointer-only, the silent no-op offer exists to
     * prevent. Each input must be publishable AS ITS OWN KIND. */
    ZV_CHECK("offer: each input's window is legal for its own record "
             "kind, so running both actually publishes both",
             provider && pointer &&
             json_get_int(json_get(provider, "expiry")) -
                 json_get_int(json_get(provider, "not_before")) <=
                     (int64_t)VCS_ZCODE_DHT_PROVIDER_MAX_SECONDS &&
             json_get_int(json_get(pointer, "expiry")) -
                 json_get_int(json_get(pointer, "not_before")) <=
                     (int64_t)VCS_ZCODE_DHT_POINTER_MAX_SECONDS);
    ZV_CHECK("offer: both windows are bounded and non-empty",
             provider && pointer &&
             json_get_int(json_get(provider, "expiry")) >
                 json_get_int(json_get(provider, "not_before")) &&
             json_get_int(json_get(pointer, "expiry")) >
                 json_get_int(json_get(pointer, "not_before")));
    zv_cmd_free(&c);
    return failures;
}

static int zo_idempotent(const char *datadir, const char *id_hex,
                         const char *first_transport_hex)
{
    int failures = 0;
    /* (b) Idempotent: the transport root is a pure function of the exact
     * signed bytes, so offering twice yields the identical root. */
    struct zv_cmd c;
    zo_run_offer(&c, datadir, id_hex);
    ZV_CHECK("offer: re-offering yields the identical transport root",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             first_transport_hex[0] &&
             zv_str_is(&c.reply.data, "transport_root",
                       first_transport_hex));
    zv_cmd_free(&c);
    return failures;
}

static int zo_unfiled(const char *datadir)
{
    int failures = 0;
    /* (c) An id nothing is filed under names the missing prerequisite,
     * and does not crash. */
    uint8_t ghost[32];
    zv_pattern_root(0x5c, ghost);
    char ghost_hex[65];
    zv_hex_enc(ghost, 32, ghost_hex);
    struct zv_cmd c;
    zo_run_offer(&c, datadir, ghost_hex);
    ZV_CHECK("offer: an unfiled id names ATTESTATION_ABSENT",
             c.reply.status == ZCL_COMMAND_STATUS_FAILED &&
             strcmp(c.reply.error.code, "ATTESTATION_ABSENT") == 0 &&
             strstr(c.reply.error.evidence,
                    vcs_package_attest_transport_result_string(
                        VCS_PACKAGE_ATTEST_TRANSPORT_ERR_ABSENT)) != NULL);
    zv_cmd_free(&c);
    return failures;
}

static int zo_malformed(const char *datadir)
{
    int failures = 0;
    /* (d) A malformed id is refused at normalize, by name, before any
     * store is opened. */
    static const char *const bad[] = {
        "",                       /* absent */
        "deadbeef",               /* too short */
        "zz00000000000000000000000000000000000000000000000000000000000000",
        "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        struct zv_cmd c;
        zv_cmd_init(&c, datadir, "");
        if (bad[i][0])
            (void)json_push_kv_str(&c.input, "attestation_id", bad[i]);
        zcl_native_handle_zcode_package_attest_offer(&c.request,
                                                     &c.reply);
        char label[128];
        snprintf(label, sizeof(label),
                 "offer: malformed attestation_id [%zu] names "
                 "BAD_ATTESTATION_ID", i);
        ZV_CHECK(label,
                 c.reply.status == ZCL_COMMAND_STATUS_FAILED &&
                 strcmp(c.reply.error.code, "BAD_ATTESTATION_ID") == 0 &&
                 c.reply.error.message[0] != '\0');
        zv_cmd_free(&c);
    }
    return failures;
}

static int t_attest_offer(void)
{
    int failures = 0;
    char datadir[1024];
    test_make_tmpdir(datadir, sizeof(datadir), "zcode_verify", "attest-offer");
    char store[4400];
    snprintf(store, sizeof(store), "%s/zcode", datadir);

    uint8_t package_root[32], release_id[32], recipe_root[32];
    bool fixture = zv_publish_fixture(
        store,
        "#include \"add.h\"\nint add(int a, int b) { return a + b; }\n",
        "#include \"add.h\"\nint main(void) { return add(2, 3) == 5 ? 0 : 1; }\n",
        package_root, release_id, recipe_root);
    ZV_CHECK("offer: fixture store publishes", fixture);
    if (!fixture) {
        test_rm_rf_recursive(datadir);
        return failures + 1;
    }
    char package_hex[65];
    zv_hex_enc(package_root, 32, package_hex);

    /* One filed attestation, written by the fixture — the handler is the
     * only thing that turns it into a reachable blob. */
    struct vcs_package_attest a;
    uint8_t id[32];
    bool built = zv_attest(&a, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                           package_root, release_id, recipe_root, 0x22) &&
                 vcs_package_attest_id(&a, id) == VCS_PACKAGE_ATTEST_OK;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    built = built && vcs_package_attest_serialize(&a, &wire, &wire_len) ==
                         VCS_PACKAGE_ATTEST_OK;
    char id_hex[65] = "";
    char expect_transport_hex[65] = "";
    if (built) {
        zv_hex_enc(id, 32, id_hex);
        char path[4400];
        snprintf(path, sizeof(path), "%s/attestations/%s", store, id_hex);
        built = zv_write_file(path, wire, wire_len, 0600);
        /* The transport root is the BLOB root of these exact bytes,
         * derived here independently of the transport layer. */
        uint8_t expect[32];
        built = built && vcs_blob_root(wire, wire_len, expect);
        if (built)
            zv_hex_enc(expect, 32, expect_transport_hex);
    }
    free(wire);
    ZV_CHECK("offer: filed attestation fixture builds", built);
    if (!built) {
        test_rm_rf_recursive(datadir);
        return failures + 1;
    }

    char first_transport_hex[65] = "";
    failures += zo_happy(datadir, id_hex, package_hex,
                         expect_transport_hex, first_transport_hex);
    failures += zo_inputs(datadir, id_hex, package_hex);
    failures += zo_windows(datadir, id_hex);
    failures += zo_idempotent(datadir, id_hex, first_transport_hex);
    failures += zo_unfiled(datadir);
    failures += zo_malformed(datadir);

    test_rm_rf_recursive(datadir);
    return failures;
}

static void zp_run_pull(struct zv_cmd *c, const char *datadir,
                        const char *package_hex)
{
    zv_cmd_init(c, datadir, "");
    (void)json_push_kv_str(&c->input, "package_root", package_hex);
    zcl_native_handle_zcode_package_attest_pull(&c->request, &c->reply);
}

static int zp_empty_set(const char *datadir, const char *package_hex)
{
    int failures = 0;
    /* (a) Nobody has attested this package. That is NOT "the bytes could
     * not be reached", and the two must never collapse into one
     * not-found: the operator's next step differs completely — wait for a
     * verifier, versus fix reachability. */
    g_zv_pointer_records = "[]";
    struct zv_cmd c;
    zp_run_pull(&c, datadir, package_hex);
    const struct json_value *rows = json_get(&c.reply.data, "rows");
    ZV_CHECK("pull: an empty pointer set is NO_ATTESTATION_POINTERS",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             zv_str_is(&c.reply.data, "status",
                       "NO_ATTESTATION_POINTERS") &&
             zv_str_has(&c.reply.data, "blocker", "no_pointer_record") &&
             json_get_int(json_get(&c.reply.data, "pointers_seen")) == 0 &&
             json_get_int(json_get(&c.reply.data,
                                   "distinct_transport_roots")) == 0 &&
             rows && rows->type == JSON_ARR && json_size(rows) == 0);
    ZV_CHECK("pull: the lookup asks the attestation pointer key",
             g_zv_record_begin_calls > 0 && g_zv_pointer_query_exact);
    zv_cmd_free(&c);
    return failures;
}

static int zp_unreachable(const char *datadir, const char *package_hex,
                          const char *absent_transport)
{
    int failures = 0;
    /* (b) A pointer exists, nobody serves the bytes, and this node does
     * not already hold them. Distinct status, distinct blocker, and it is
     * NOT the empty-set status: "nobody has attested this" and "the bytes
     * are out of reach" send the operator to two different next steps. */
    char records_one[1024];
    snprintf(records_one, sizeof(records_one),
             "[{\"kind\":\"pointer\",\"transport_root\":\"%s\"}]",
             absent_transport);
    g_zv_pointer_records = records_one;
    zcl_native_zcode_discovery_test_backend(zv_discover_no_provider,
                                            zv_route_attest_provider);
    struct zv_cmd c;
    zp_run_pull(&c, datadir, package_hex);
    const struct json_value *rows = json_get(&c.reply.data, "rows");
    const struct json_value *row = zv_row_for(rows, absent_transport);
    ZV_CHECK("pull: unreachable bytes are NOT reported as no pointers",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             zv_str_is(&c.reply.data, "status",
                       "ATTESTATION_BYTES_UNREACHABLE") &&
             !zv_str_is(&c.reply.data, "status",
                        "NO_ATTESTATION_POINTERS") &&
             zv_str_has(&c.reply.data, "blocker",
                        "no_authenticated_provider") &&
             json_get_int(json_get(&c.reply.data, "pointers_seen")) == 1 &&
             json_get_int(json_get(&c.reply.data, "fetched")) == 0 &&
             json_get_int(json_get(&c.reply.data, "admitted")) == 0 &&
             json_get_int(json_get(&c.reply.data, "refused")) == 1);
    ZV_CHECK("pull: the unreachable row names the discovery refusal",
             row != NULL &&
             zv_str_is(row, "fetch_outcome",
                       "PROVIDER_DISCOVERY_FAILED") &&
             json_get(row, "fetched") &&
             !json_get_bool(json_get(row, "fetched")) &&
             !json_get_bool(json_get(row, "admitted")) &&
             zv_str_has(row, "admit_result",
                        vcs_blob_result_string(VCS_BLOB_ERR_ABSENT)));
    zv_cmd_free(&c);
    zcl_native_zcode_discovery_test_backend(NULL, NULL);
    return failures;
}

static int zp_sweep_rows_main(struct zv_cmd *c, const char *good_id,
                              const char *good_transport,
                              const char *foreign_transport)
{
    int failures = 0;
    const struct json_value *rows = json_get(&c->reply.data, "rows");
    const struct json_value *good = zv_row_for(rows, good_transport);
    const struct json_value *foreign = zv_row_for(rows, foreign_transport);

    ZV_CHECK("pull: one bad row does not abort the sweep — the good "
             "attestation still lands filed",
             c->reply.status == ZCL_COMMAND_STATUS_PASSED &&
             good != NULL &&
             json_get_bool(json_get(good, "admitted")) &&
             json_get_bool(json_get(good, "filed")) &&
             zv_str_is(good, "attestation_id", good_id) &&
             zv_str_is(good, "result_class", "test-pass") &&
             zv_str_is(good, "admit_result",
                       "ok (blob=ok, attestation=ok)"));
    ZV_CHECK("pull: the hostile pointer is refused naming the binding "
             "rule, and stays in the report",
             foreign != NULL &&
             !json_get_bool(json_get(foreign, "admitted")) &&
             !json_get_bool(json_get(foreign, "filed")) &&
             zv_str_has(foreign, "admit_result",
                        vcs_package_attest_transport_result_string(
                            VCS_PACKAGE_ATTEST_TRANSPORT_ERR_BINDING)));
    return failures;
}

static int zp_sweep_rows_absent(struct zv_cmd *c,
                                const char *absent_transport)
{
    int failures = 0;
    const struct json_value *rows = json_get(&c->reply.data, "rows");
    const struct json_value *absent = zv_row_for(rows, absent_transport);
    ZV_CHECK("pull: a pointer to bytes this node does not hold names "
             "the blob rule, not the fetch stub's optimism",
             absent != NULL &&
             json_get_bool(json_get(absent, "fetched")) &&
             !json_get_bool(json_get(absent, "admitted")) &&
             zv_str_has(absent, "admit_result",
                        vcs_package_attest_transport_result_string(
                            VCS_PACKAGE_ATTEST_TRANSPORT_ERR_BLOB)) &&
             zv_str_has(absent, "admit_result",
                        vcs_blob_result_string(VCS_BLOB_ERR_ABSENT)));
    ZV_CHECK("pull: every row carries a named admit_result",
             rows && json_size(rows) == 3 &&
             zv_str_has(json_at(rows, 0), "admit_result", "(blob=") &&
             zv_str_has(json_at(rows, 1), "admit_result", "(blob=") &&
             zv_str_has(json_at(rows, 2), "admit_result", "(blob="));
    return failures;
}

static void zp_count_rows(const struct json_value *rows,
                          int64_t *admitted_rows, int64_t *filed_rows,
                          int64_t *fetched_rows)
{
    *admitted_rows = 0;
    *filed_rows = 0;
    *fetched_rows = 0;
    for (size_t i = 0; rows && i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        *admitted_rows += json_get_bool(json_get(row, "admitted")) ? 1 : 0;
        *filed_rows += json_get_bool(json_get(row, "filed")) ? 1 : 0;
        *fetched_rows += json_get_bool(json_get(row, "fetched")) ? 1 : 0;
    }
}

static int zp_sweep_totals(struct zv_cmd *c)
{
    int failures = 0;
    const struct json_value *rows = json_get(&c->reply.data, "rows");
    /* Totals must be the rows, counted. A report whose headline
     * numbers disagree with its own rows is worse than no report. */
    int64_t admitted_rows = 0, filed_rows = 0, fetched_rows = 0;
    zp_count_rows(rows, &admitted_rows, &filed_rows, &fetched_rows);
    ZV_CHECK("pull: totals are internally consistent with the rows",
             json_get_int(json_get(&c->reply.data, "pointers_seen")) == 4 &&
             json_get_int(json_get(&c->reply.data,
                                   "distinct_transport_roots")) == 3 &&
             json_get_int(json_get(&c->reply.data, "admitted")) ==
                 admitted_rows &&
             json_get_int(json_get(&c->reply.data, "filed")) ==
                 filed_rows &&
             json_get_int(json_get(&c->reply.data, "fetched")) ==
                 fetched_rows &&
             json_get_int(json_get(&c->reply.data, "admitted")) == 1 &&
             json_get_int(json_get(&c->reply.data, "refused")) == 2 &&
             json_get_int(json_get(&c->reply.data, "admitted")) +
                 json_get_int(json_get(&c->reply.data, "refused")) ==
                 json_get_int(json_get(&c->reply.data,
                                       "distinct_transport_roots")) &&
             !json_get_bool(json_get(&c->reply.data, "rows_truncated")));
    ZV_CHECK("pull: admitted evidence sets the admitted status",
             zv_str_is(&c->reply.data, "status", "ATTESTATIONS_ADMITTED") &&
             json_get(&c->reply.data, "blocker") == NULL);
    return failures;
}

static int zp_sweep(const char *datadir, const char *package_hex,
                    const char *store, char *records_all, size_t records_all_sz,
                    const char *good_id, const char *good_transport,
                    const char *foreign_id, const char *foreign_transport,
                    const char *absent_transport)
{
    int failures = 0;
    /* (c) THE case: one hostile pointer and one unreachable pointer in the
     * same set must not cost the honest verifier's attestation. All three
     * rows survive, each naming its own rule, and the good one lands
     * FILED. A sweep that aborted on the first failure would lose exactly
     * the evidence this command exists to collect. */
    snprintf(records_all, records_all_sz,
             "[{\"kind\":\"pointer\",\"transport_root\":\"%s\"},"
             "{\"kind\":\"pointer\",\"transport_root\":\"%s\"},"
             "{\"kind\":\"pointer\",\"transport_root\":\"%s\"},"
             "{\"kind\":\"pointer\",\"transport_root\":\"%s\"}]",
             foreign_transport, absent_transport, good_transport,
             good_transport /* a republished duplicate */);
    g_zv_pointer_records = records_all;
    zcl_native_zcode_discovery_test_backend(zv_discover_attest_provider,
                                            zv_route_attest_provider);
    struct zv_cmd c;
    zp_run_pull(&c, datadir, package_hex);
    failures += zp_sweep_rows_main(&c, good_id, good_transport,
                                   foreign_transport);
    failures += zp_sweep_rows_absent(&c, absent_transport);
    failures += zp_sweep_totals(&c);
    zv_cmd_free(&c);

    /* The filesystem agrees with the report: the honest attestation is
     * filed, and the one that failed the binding check is not. Refusing
     * BEFORE filing is the whole security property on this path. */
    char good_path[4400], foreign_path[4400];
    snprintf(good_path, sizeof(good_path), "%s/attestations/%s", store,
             good_id);
    snprintf(foreign_path, sizeof(foreign_path), "%s/attestations/%s", store,
             foreign_id);
    struct stat st;
    ZV_CHECK("pull: the admitted attestation is on disk",
             stat(good_path, &st) == 0 && st.st_size > 0);
    ZV_CHECK("pull: the binding-mismatched attestation is NOT on disk",
             stat(foreign_path, &st) != 0);
    zcl_native_zcode_discovery_test_backend(NULL, NULL);
    return failures;
}

static int zp_idempotent(const char *datadir, const char *package_hex,
                         const char *good_transport)
{
    int failures = 0;
    /* (d) Re-pulling the same set is idempotent: already_present, not
     * re-filed, and the totals still add up. */
    zcl_native_zcode_discovery_test_backend(zv_discover_attest_provider,
                                            zv_route_attest_provider);
    struct zv_cmd c;
    zp_run_pull(&c, datadir, package_hex);
    const struct json_value *good =
        zv_row_for(json_get(&c.reply.data, "rows"), good_transport);
    ZV_CHECK("pull: re-pulling an already-filed attestation is "
             "idempotent",
             good != NULL &&
             json_get_bool(json_get(good, "admitted")) &&
             !json_get_bool(json_get(good, "filed")) &&
             json_get_bool(json_get(good, "already_present")) &&
             json_get_int(json_get(&c.reply.data, "filed")) == 0 &&
             json_get_int(json_get(&c.reply.data, "admitted")) == 1);
    zv_cmd_free(&c);
    zcl_native_zcode_discovery_test_backend(NULL, NULL);
    return failures;
}

static int zp_already_held(const char *datadir, const char *package_hex,
                           const char *store, const uint8_t package_root[32],
                           const uint8_t release_id[32],
                           const uint8_t recipe_root[32])
{
    int failures = 0;
    /* (d2) The status ladder must not contradict its own totals.
     * Admission is deliberately unconditional, so a blob this node
     * ALREADY HOLDS is admitted and filed even when provider discovery
     * serves nothing. A ladder that tested fetched before admitted
     * printed ATTESTATION_BYTES_UNREACHABLE — "no authenticated provider
     * served the attestation bytes" — in the same reply that reported
     * filed=1, sending an operator to repair reachability that was never
     * broken. The evidence landed; the status has to say so. */
    char held_id[65] = "", held_transport[65] = "";
    bool held = zv_offer_attestation(
        datadir, store, VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, package_root,
        release_id, recipe_root, 0x44, true, held_id, held_transport);
    ZV_CHECK("pull: a third attestation is offered but not yet filed",
             held);
    char held_path[4400];
    snprintf(held_path, sizeof(held_path), "%s/attestations/%s", store,
             held_id);
    char records_held[1024];
    snprintf(records_held, sizeof(records_held),
             "[{\"kind\":\"pointer\",\"transport_root\":\"%s\"}]",
             held_transport);
    const char *saved_records = g_zv_pointer_records;
    g_zv_pointer_records = records_held;
    /* Discovery fails. The bytes are here anyway. */
    zcl_native_zcode_discovery_test_backend(zv_discover_no_provider,
                                            zv_route_attest_provider);
    struct zv_cmd c;
    zp_run_pull(&c, datadir, package_hex);
    ZV_CHECK("pull: an attestation admitted from bytes already held is "
             "NOT reported as unreachable",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             zv_str_is(&c.reply.data, "status", "ATTESTATIONS_ADMITTED") &&
             !zv_str_is(&c.reply.data, "status",
                        "ATTESTATION_BYTES_UNREACHABLE"));
    ZV_CHECK("pull: no blocker is named when evidence actually landed",
             json_get(&c.reply.data, "blocker") == NULL);
    ZV_CHECK("pull: the totals that contradicted the old status are the "
             "ones asserted here",
             json_get_int(json_get(&c.reply.data, "fetched")) == 0 &&
             json_get_int(json_get(&c.reply.data, "admitted")) == 1 &&
             json_get_int(json_get(&c.reply.data, "filed")) == 1 &&
             json_get_int(json_get(&c.reply.data, "refused")) == 0);
    struct stat st;
    ZV_CHECK("pull: the already-held attestation is on disk", held &&
             stat(held_path, &st) == 0 && st.st_size > 0);
    zv_cmd_free(&c);
    zcl_native_zcode_discovery_test_backend(NULL, NULL);
    g_zv_pointer_records = saved_records;
    return failures;
}

static int zp_row_cap(const char *datadir, const char *package_hex)
{
    int failures = 0;
    /* (e) The row cap is reported honestly rather than truncating in
     * silence, and it bounds the rows actually produced. */
    zcl_native_zcode_discovery_test_backend(zv_discover_attest_provider,
                                            zv_route_attest_provider);
    struct zv_cmd c;
    zv_cmd_init(&c, datadir, "");
    (void)json_push_kv_str(&c.input, "package_root", package_hex);
    (void)json_push_kv_int(&c.input, "maximum_records", 1);
    zcl_native_handle_zcode_package_attest_pull(&c.request, &c.reply);
    const struct json_value *rows = json_get(&c.reply.data, "rows");
    ZV_CHECK("pull: rows_truncated is honest at the cap",
             c.reply.status == ZCL_COMMAND_STATUS_PASSED &&
             json_get_bool(json_get(&c.reply.data, "rows_truncated")) &&
             json_get_int(json_get(&c.reply.data, "maximum_records")) ==
                 1 &&
             json_get_int(json_get(&c.reply.data,
                                   "distinct_transport_roots")) == 1 &&
             rows && json_size(rows) == 1 &&
             json_get_int(json_get(&c.reply.data, "pointers_seen")) == 4);
    zv_cmd_free(&c);
    zcl_native_zcode_discovery_test_backend(NULL, NULL);
    return failures;
}

static int zp_bad_inputs(const char *datadir, const char *package_hex)
{
    int failures = 0;
    /* (f) Bad inputs are refused at normalize, by name. */
    struct zv_cmd c;
    zv_cmd_init(&c, datadir, "");
    (void)json_push_kv_str(&c.input, "package_root", "not-a-root");
    zcl_native_handle_zcode_package_attest_pull(&c.request, &c.reply);
    ZV_CHECK("pull: a malformed package_root names BAD_PACKAGE_ROOT",
             c.reply.status == ZCL_COMMAND_STATUS_FAILED &&
             strcmp(c.reply.error.code, "BAD_PACKAGE_ROOT") == 0);
    zv_cmd_free(&c);

    zv_cmd_init(&c, datadir, "");
    (void)json_push_kv_str(&c.input, "package_root", package_hex);
    (void)json_push_kv_int(&c.input, "maximum_records", 0);
    zcl_native_handle_zcode_package_attest_pull(&c.request, &c.reply);
    ZV_CHECK("pull: maximum_records=0 names BAD_MAXIMUM_RECORDS",
             c.reply.status == ZCL_COMMAND_STATUS_FAILED &&
             strcmp(c.reply.error.code, "BAD_MAXIMUM_RECORDS") == 0);
    zv_cmd_free(&c);
    return failures;
}

static int t_attest_pull(void)
{
    int failures = 0;
    char datadir[1024];
    test_make_tmpdir(datadir, sizeof(datadir), "zcode_verify", "attest-pull");
    char store[4400];
    snprintf(store, sizeof(store), "%s/zcode", datadir);

    uint8_t package_root[32], release_id[32], recipe_root[32];
    bool fixture = zv_publish_fixture(
        store,
        "#include \"add.h\"\nint add(int a, int b) { return a + b; }\n",
        "#include \"add.h\"\nint main(void) { return add(2, 3) == 5 ? 0 : 1; }\n",
        package_root, release_id, recipe_root);
    ZV_CHECK("pull: fixture store publishes", fixture);
    if (!fixture) {
        test_rm_rf_recursive(datadir);
        return failures + 1;
    }
    char package_hex[65];
    zv_hex_enc(package_root, 32, package_hex);
    /* Function-scoped so the stub's record text outlives the block that
     * builds it — the pointer set is read again by the later cases. */
    char records_all[2048];

    node_rpc_client_set_test_hook(zv_pull_rpc_hook);

    failures += zp_empty_set(datadir, package_hex);

    /* Three blobs, one honest and two that must fail named rules:
     *   GOOD    a signed attestation of THIS package, bytes in the store
     *   FOREIGN a signed attestation of ANOTHER package, bytes in the
     *           store — the hostile pointer this namespace must survive
     *   ABSENT  a canonical root nothing is stored under
     * The two real ones are offered (so the bytes are reachable) and then
     * their attestations/ copies are removed, which is exactly the state
     * a receiving node is in before a pull. */
    char good_id[65] = "", good_transport[65] = "";
    char foreign_id[65] = "", foreign_transport[65] = "";
    bool offered = zv_offer_attestation(datadir, store,
                                        VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                                        package_root, release_id, recipe_root,
                                        0x22, true, good_id, good_transport);
    uint8_t foreign_pkg[32], foreign_rel[32], foreign_recipe[32];
    zv_pattern_root(0xa1, foreign_pkg);
    zv_pattern_root(0xa2, foreign_rel);
    zv_pattern_root(0xa3, foreign_recipe);
    offered = offered &&
        zv_offer_attestation(datadir, store,
                             VCS_PACKAGE_ATTEST_RESULT_TEST_PASS, foreign_pkg,
                             foreign_rel, foreign_recipe, 0x33, true,
                             foreign_id, foreign_transport);
    ZV_CHECK("pull: two attestation blobs offered into the store", offered);
    if (!offered) {
        node_rpc_client_set_test_hook(NULL);
        test_rm_rf_recursive(datadir);
        return failures + 1;
    }
    uint8_t absent_root[32];
    zv_pattern_root(0xc7, absent_root);
    char absent_transport[65];
    zv_hex_enc(absent_root, 32, absent_transport);

    /* Nothing was filed for a row whose bytes never arrived. */
    {
        char good_path[4400];
        snprintf(good_path, sizeof(good_path), "%s/attestations/%s", store,
                 good_id);
        struct stat st;
        ZV_CHECK("pull: an unreachable row files nothing",
                 stat(good_path, &st) != 0);
    }

    failures += zp_unreachable(datadir, package_hex, absent_transport);
    failures += zp_sweep(datadir, package_hex, store, records_all,
                         sizeof(records_all), good_id, good_transport,
                         foreign_id, foreign_transport, absent_transport);
    failures += zp_idempotent(datadir, package_hex, good_transport);
    failures += zp_already_held(datadir, package_hex, store, package_root,
                                release_id, recipe_root);
    failures += zp_row_cap(datadir, package_hex);
    failures += zp_bad_inputs(datadir, package_hex);

    node_rpc_client_set_test_hook(NULL);
    g_zv_pointer_records = "[]";
    test_rm_rf_recursive(datadir);
    return failures;
}

/* ── 3e. the attestation POINTER publish gate ──────────────────────────
 * boot_zcode_dht_attestation_pointer_publish_gate stops THIS node from
 * advertising an attestation pointer it cannot stand behind. Every
 * refusal below is reached by construction and asserted by its named
 * code plus the exact transport rule — "it refused" would pass when the
 * gate refuses for the wrong reason, which is how a fail-closed design
 * rots into a fail-random one.
 *
 * This case owns process-global state (the -packagehost flags, the
 * datadir, and the node-global package store), so it opens them on a
 * ./test-tmp tree and restores all three before returning. */

static void zv_gate_spec(struct vcs_zcode_dht_publish_spec *spec,
                         const uint8_t semantic_root[32],
                         const uint8_t transport_root[32])
{
    memset(spec, 0, sizeof(*spec));
    spec->kind = VCS_ZCODE_DHT_RECORD_POINTER;
    snprintf(spec->namespace_name, sizeof(spec->namespace_name), "%s",
             VCS_PACKAGE_ATTEST_DHT_NAMESPACE);
    memcpy(spec->semantic_root, semantic_root, 32);
    memcpy(spec->transport_root, transport_root, 32);
    spec->sequence = 1;
    spec->not_before = 1000;
    spec->expiry = 1000 + 86400;
}

/* Signed attestation bytes for one package, plus the id and blob root
 * they hash to. Nothing is stored. */
static bool zv_gate_wire(uint8_t cls, const uint8_t package_root[32],
                         uint8_t signer_seed, uint8_t **wire_out,
                         size_t *wire_len_out, uint8_t id_out[32],
                         uint8_t transport_root_out[32])
{
    uint8_t release_id[32], recipe_root[32];
    zv_pattern_root((uint8_t)(signer_seed + 1u), release_id);
    zv_pattern_root((uint8_t)(signer_seed + 2u), recipe_root);
    struct vcs_package_attest a;
    if (!zv_attest(&a, cls, package_root, release_id, recipe_root,
                   signer_seed))
        return false;
    if (vcs_package_attest_id(&a, id_out) != VCS_PACKAGE_ATTEST_OK)
        return false;
    *wire_out = NULL;
    *wire_len_out = 0;
    if (vcs_package_attest_serialize(&a, wire_out, wire_len_out) !=
        VCS_PACKAGE_ATTEST_OK)
        return false;
    if (!vcs_blob_root(*wire_out, *wire_len_out, transport_root_out)) {
        free(*wire_out);
        *wire_out = NULL;
        return false;
    }
    return true;
}

static bool zv_gate_refused(struct json_value *result, const char *code,
                            const char *rule)
{
    return json_get(result, "ok") && !json_get_bool(json_get(result, "ok")) &&
           zv_str_is(result, "code", code) &&
           zv_str_has(result, "message", rule);
}

static int zg_no_store(const uint8_t package_root[32])
{
    int failures = 0;
    /* (a) No package store at all: the prerequisite is named, and the
     * gate never dereferences one. */
    vcs_package_store_close_global();
    uint8_t bogus[32];
    zv_pattern_root(0x0d, bogus);
    struct vcs_zcode_dht_publish_spec spec;
    zv_gate_spec(&spec, package_root, bogus);
    struct json_value result;
    json_init(&result);
    bool allowed =
        boot_zcode_dht_attestation_pointer_publish_gate(&spec, &result);
    ZV_CHECK("gate: no package store names NO_PACKAGE_STORE",
             !allowed &&
             json_get(&result, "ok") &&
             !json_get_bool(json_get(&result, "ok")) &&
             zv_str_is(&result, "code", "NO_PACKAGE_STORE"));
    ZV_CHECK("gate: no package store names z23 join, not flags",
             zv_str_has(&result, "message", "z23 join") &&
             !zv_str_has(&result, "message", "-packagehost") &&
             !zv_str_has(&result, "message", "-buildworker"));
    json_free(&result);
    json_init(&result);
    allowed = boot_zcode_dht_package_pointer_publish_gate(&spec, &result);
    ZV_CHECK("gate: package pointer with no store names z23 join",
             !allowed &&
             zv_str_is(&result, "code", "NO_PACKAGE_STORE") &&
             zv_str_has(&result, "message", "z23 join") &&
             !zv_str_has(&result, "message", "-packagehost") &&
             !zv_str_has(&result, "message", "-buildworker"));
    json_free(&result);
    return failures;
}

static int zg_unheld(const uint8_t package_root[32])
{
    int failures = 0;
    /* (b) A pointer to bytes this node does not hold. */
    uint8_t missing[32];
    zv_pattern_root(0x4e, missing);
    struct vcs_zcode_dht_publish_spec spec;
    zv_gate_spec(&spec, package_root, missing);
    struct json_value result;
    json_init(&result);
    bool allowed =
        boot_zcode_dht_attestation_pointer_publish_gate(&spec, &result);
    ZV_CHECK("gate: unheld bytes name ATTESTATION_NOT_HELD",
             !allowed &&
             zv_gate_refused(&result, "ATTESTATION_NOT_HELD",
                             vcs_blob_result_string(VCS_BLOB_ERR_ABSENT)));
    json_free(&result);
    return failures;
}

static int zg_junk(struct vcs_package_store *store,
                   const uint8_t package_root[32])
{
    int failures = 0;
    /* (c) Bytes this node DOES hold that are not an attestation at all.
     * Possession is not evidence. */
    static const uint8_t junk[96] = { 0x6e, 0x6f, 0x74, 0x2d, 0x61,
                                      0x2d, 0x77, 0x69, 0x72, 0x65 };
    uint8_t junk_root[32] = { 0 };
    bool put = vcs_blob_put_to(store, junk, sizeof(junk), junk_root) ==
               VCS_BLOB_OK;
    struct vcs_zcode_dht_publish_spec spec;
    zv_gate_spec(&spec, package_root, junk_root);
    struct json_value result;
    json_init(&result);
    bool allowed =
        put && boot_zcode_dht_attestation_pointer_publish_gate(&spec,
                                                               &result);
    ZV_CHECK("gate: held non-attestation bytes name ATTESTATION_INVALID",
             put && !allowed &&
             zv_gate_refused(&result, "ATTESTATION_INVALID",
                             vcs_package_attest_transport_result_string(
                                 VCS_PACKAGE_ATTEST_TRANSPORT_ERR_ATTEST)));
    json_free(&result);
    return failures;
}

static int zg_binding_mismatch(const uint8_t other_root[32],
                               const uint8_t transport_root[32],
                               const char *attest_path)
{
    int failures = 0;
    /* (d) THE one that matters: a valid, held attestation whose
     * package_root is NOT the pointer's semantic_root. The pointer would
     * be advertising evidence about a package the wire never mentions. It
     * must be refused, and — because the binding is checked BEFORE the
     * filer runs — nothing may be written. */
    struct vcs_zcode_dht_publish_spec spec;
    zv_gate_spec(&spec, other_root, transport_root);
    struct json_value result;
    json_init(&result);
    bool allowed =
        boot_zcode_dht_attestation_pointer_publish_gate(&spec, &result);
    struct stat st;
    ZV_CHECK("gate: a pointer whose semantic_root is not the "
             "attestation's package_root names "
             "ATTESTATION_BINDING_MISMATCH",
             !allowed &&
             zv_gate_refused(&result, "ATTESTATION_BINDING_MISMATCH",
                             vcs_package_attest_transport_result_string(
                                 VCS_PACKAGE_ATTEST_TRANSPORT_ERR_BINDING)));
    ZV_CHECK("gate: a binding mismatch files nothing",
             stat(attest_path, &st) != 0);
    json_free(&result);
    return failures;
}

static int zg_happy(const uint8_t package_root[32],
                    const uint8_t transport_root[32],
                    const char *attest_path, size_t wire_len)
{
    int failures = 0;
    /* (e) The happy path: held, valid, correctly bound. It passes, and —
     * as the header documents — it FILES the attestation even on a plan,
     * because _admit() is the single filer. */
    struct vcs_zcode_dht_publish_spec spec;
    zv_gate_spec(&spec, package_root, transport_root);
    struct json_value result;
    json_init(&result);
    bool allowed =
        boot_zcode_dht_attestation_pointer_publish_gate(&spec, &result);
    struct stat st;
    ZV_CHECK("gate: a held, valid, correctly-bound attestation passes",
             allowed);
    ZV_CHECK("gate: passing files the attestation locally (documented, "
             "not read-only)",
             stat(attest_path, &st) == 0 &&
             (size_t)st.st_size == wire_len);
    json_free(&result);

    json_init(&result);
    bool again =
        boot_zcode_dht_attestation_pointer_publish_gate(&spec, &result);
    ZV_CHECK("gate: re-running the same publish is idempotent", again);
    json_free(&result);
    return failures;
}

static int zg_squatter(struct vcs_package_store *store,
                       const uint8_t package_root[32])
{
    int failures = 0;
    /* (f) A different object already occupying the attestation id. The id
     * IS the content hash, so this is impossible for honest wires and
     * fails closed rather than overwriting. */
    uint8_t *w2 = NULL;
    size_t w2_len = 0;
    uint8_t id2[32], root2[32];
    bool b2 = zv_gate_wire(VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                           package_root, 0x33, &w2, &w2_len, id2, root2);
    bool s2 = b2 && vcs_blob_put_to(store, w2, w2_len, NULL) ==
                        VCS_BLOB_OK;
    free(w2);
    char id2_hex[65] = "", path2[4400] = "";
    if (b2) {
        zv_hex_enc(id2, 32, id2_hex);
        snprintf(path2, sizeof(path2), "%s/attestations/%s",
                 vcs_package_store_root_dir(store), id2_hex);
    }
    static const char squatter[] = "not the attestation these bytes are";
    bool squatted = s2 &&
        zv_write_file(path2, squatter, sizeof(squatter) - 1, 0600);
    struct vcs_zcode_dht_publish_spec spec;
    memset(&spec, 0, sizeof(spec));
    if (b2)
        zv_gate_spec(&spec, package_root, root2);
    struct json_value result;
    json_init(&result);
    bool allowed = squatted &&
        boot_zcode_dht_attestation_pointer_publish_gate(&spec, &result);
    ZV_CHECK("gate: a squatted attestation id names "
             "ATTESTATION_STORE_CONFLICT",
             squatted && !allowed &&
             zv_gate_refused(&result, "ATTESTATION_STORE_CONFLICT",
                             vcs_package_attest_transport_result_string(
                                 VCS_PACKAGE_ATTEST_TRANSPORT_ERR_CONFLICT)));
    json_free(&result);
    return failures;
}

static int t_attest_publish_gate(void)
{
    int failures = 0;
    uint8_t package_root[32], other_root[32];
    zv_pattern_root(0x31, package_root);
    zv_pattern_root(0x71, other_root);

    failures += zg_no_store(package_root);

    const char *argv[] = { "z23-test", "-packagehost=1",
                           "-packagequota=100000000" };
    ParseParameters(3, argv);
    char dd[1024];
    test_make_tmpdir(dd, sizeof(dd), "zcode_verify", "attest-gate");
    SetDataDir(dd);
    bool opened = vcs_package_store_open_global() &&
                  vcs_package_store_global() != NULL;
    ZV_CHECK("gate: node-global package store opens on the temp datadir",
             opened);
    if (!opened) {
        vcs_package_store_close_global();
        const char *reset[] = { "z23-test" };
        ParseParameters(1, reset);
        SetDataDir("");
        test_rm_rf_recursive(dd);
        return failures + 1;
    }
    struct vcs_package_store *store = vcs_package_store_global();
    const char *zcode_dir = vcs_package_store_root_dir(store);

    failures += zg_unheld(package_root);
    failures += zg_junk(store, package_root);

    uint8_t *wire = NULL;
    size_t wire_len = 0;
    uint8_t attest_id[32], transport_root[32];
    bool built = zv_gate_wire(VCS_PACKAGE_ATTEST_RESULT_TEST_PASS,
                              package_root, 0x22, &wire, &wire_len, attest_id,
                              transport_root);
    bool stored = built && vcs_blob_put_to(store, wire, wire_len, NULL) ==
                               VCS_BLOB_OK;
    free(wire);
    ZV_CHECK("gate: a signed attestation blob is held by this node",
             built && stored);
    char attest_path[4400] = "";
    if (built) {
        char id_hex[65];
        zv_hex_enc(attest_id, 32, id_hex);
        snprintf(attest_path, sizeof(attest_path), "%s/attestations/%s",
                 zcode_dir, id_hex);
    }
    if (stored) {
        failures += zg_binding_mismatch(other_root, transport_root,
                                        attest_path);
        failures += zg_happy(package_root, transport_root, attest_path,
                             wire_len);
    }
    failures += zg_squatter(store, package_root);

    /* Restore the process globals this case borrowed. */
    vcs_package_store_close_global();
    ZV_CHECK("gate: the node-global store is closed again",
             vcs_package_store_global() == NULL);
    const char *reset[] = { "z23-test" };
    ParseParameters(1, reset);
    SetDataDir("");
    test_rm_rf_recursive(dd);
    return failures;
}


/* boot_zcode_dht_work_pointer_publish_gate stops THIS node from
 * advertising a work-solution pointer it cannot stand behind. The arms
 * this suite can reach without the full accepted-work chain fixture are
 * the store and shape arms; the binding arms (a real package proving a
 * different task) belong to vcs_zcode_work_solution_admit and are proven
 * against a real reconstructed chain by the dev-objects suite — the gate
 * delegates to that one call, so its mapping of TASK_MISMATCH is the only
 * uncovered line and is a four-line if. Owns the same process globals the
 * attestation gate case does; same open/restore discipline. */
static void zv_work_gate_spec(struct vcs_zcode_dht_publish_spec *spec,
                              const uint8_t semantic_root[32],
                              const uint8_t transport_root[32])
{
    memset(spec, 0, sizeof(*spec));
    spec->kind = VCS_ZCODE_DHT_RECORD_POINTER;
    snprintf(spec->namespace_name, sizeof(spec->namespace_name), "%s",
             VCS_ZCODE_WORK_DHT_NAMESPACE);
    memcpy(spec->semantic_root, semantic_root, 32);
    memcpy(spec->transport_root, transport_root, 32);
    spec->sequence = 1;
    spec->not_before = 1000;
    spec->expiry = 1000 + 86400;
}

static int t_work_publish_gate(void)
{
    int failures = 0;
    uint8_t task_root[32], transport_root[32];
    zv_pattern_root(0x51, task_root);
    zv_pattern_root(0x52, transport_root);

    /* (a) No package store at all. */
    vcs_package_store_close_global();
    {
        struct vcs_zcode_dht_publish_spec spec;
        zv_work_gate_spec(&spec, task_root, transport_root);
        struct json_value result;
        json_init(&result);
        bool allowed =
            boot_zcode_dht_work_pointer_publish_gate(&spec, &result);
        ZV_CHECK("work gate: no package store names NO_PACKAGE_STORE",
                 !allowed &&
                 zv_str_is(&result, "code", "NO_PACKAGE_STORE"));
        json_free(&result);
    }

    const char *argv[] = { "z23-test", "-packagehost=1",
                           "-packagequota=100000000" };
    ParseParameters(3, argv);
    char dd[1024];
    test_make_tmpdir(dd, sizeof(dd), "zcode_verify", "work-gate");
    SetDataDir(dd);
    bool opened = vcs_package_store_open_global() &&
                  vcs_package_store_global() != NULL;
    ZV_CHECK("work gate: node-global package store opens on the temp"
             " datadir",
             opened);
    if (!opened) {
        vcs_package_store_close_global();
        const char *reset[] = { "z23-test" };
        ParseParameters(1, reset);
        SetDataDir("");
        test_rm_rf_recursive(dd);
        return failures + 1;
    }
    struct vcs_package_store *store = vcs_package_store_global();

    /* (b) A package root this node does not hold at all. */
    {
        struct vcs_zcode_dht_publish_spec spec;
        zv_work_gate_spec(&spec, task_root, transport_root);
        struct json_value result;
        json_init(&result);
        bool allowed =
            boot_zcode_dht_work_pointer_publish_gate(&spec, &result);
        ZV_CHECK("work gate: an unheld package names"
                 " WORK_NOT_RECONSTRUCTIBLE",
                 !allowed &&
                 zv_str_is(&result, "code", "WORK_NOT_RECONSTRUCTIBLE"));
        json_free(&result);
    }

    /* (c) Bytes this node DOES hold that are not a source package.
     * Possession is not a solution: the blob root reconstructs to
     * nothing. */
    {
        static const uint8_t junk[96] = { 0x6e, 0x6f, 0x74, 0x2d, 0x61,
                                          0x2d, 0x63, 0x61, 0x72, 0x72,
                                          0x69, 0x65, 0x72 };
        uint8_t junk_root[32] = { 0 };
        bool put = vcs_blob_put_to(store, junk, sizeof(junk), junk_root) ==
                   VCS_BLOB_OK;
        struct vcs_zcode_dht_publish_spec spec;
        zv_work_gate_spec(&spec, task_root, junk_root);
        struct json_value result;
        json_init(&result);
        bool allowed =
            put && boot_zcode_dht_work_pointer_publish_gate(&spec, &result);
        ZV_CHECK("work gate: held non-package bytes name"
                 " WORK_NOT_RECONSTRUCTIBLE",
                 put && !allowed &&
                 zv_str_is(&result, "code", "WORK_NOT_RECONSTRUCTIBLE"));
        json_free(&result);
    }

    /* Restore the process globals this case borrowed. */
    vcs_package_store_close_global();
    const char *reset[] = { "z23-test" };
    ParseParameters(1, reset);
    SetDataDir("");
    test_rm_rf_recursive(dd);
    return failures;
}

/* ── 4. end-to-end external verifier ────────────────────────────────── */

/* boot_zcode_dht_task_pointer_publish_gate stops THIS node from
 * advertising a task posting it cannot stand behind. Unlike the work gate
 * (whose binding arm needs the full accepted-work fixture), every arm is
 * reachable here: building one real carrier is three small wires. Owns
 * the same process globals the work gate case does; same open/restore
 * discipline. */
static void zv_task_gate_spec(struct vcs_zcode_dht_publish_spec *spec,
                              const uint8_t semantic_root[32],
                              const uint8_t transport_root[32])
{
    memset(spec, 0, sizeof(*spec));
    spec->kind = VCS_ZCODE_DHT_RECORD_POINTER;
    snprintf(spec->namespace_name, sizeof(spec->namespace_name), "%s",
             VCS_ZCODE_TASK_DHT_NAMESPACE);
    memcpy(spec->semantic_root, semantic_root, 32);
    memcpy(spec->transport_root, transport_root, 32);
    spec->sequence = 1;
    spec->not_before = 1000;
    spec->expiry = 1000 + 86400;
}

/* One real carrier exported into `store`: a valid policy, a task whose
 * goal_root commits the goal text, live (or already expired) at gate
 * time. Fills task_root/context_root and returns the export result. */
static enum vcs_zcode_task_context_error zv_export_task_context(
    struct vcs_package_store *store, int64_t expires_unix,
    uint8_t task_root[32], uint8_t context_root[32])
{
    struct vcs_zcode_proof_policy_v1 policy;
    memset(&policy, 0, sizeof(policy));
    policy.schema_version = VCS_ZCODE_DEV_VERSION;
    policy.required_proofs = VCS_ZCODE_PROOF_COMPILE |
                             VCS_ZCODE_PROOF_TEST | VCS_ZCODE_PROOF_FUZZ |
                             VCS_ZCODE_PROOF_REVIEW |
                             VCS_ZCODE_PROOF_LOCAL_REPRODUCTION;
    policy.minimum_compile_receipts = 2;
    policy.minimum_test_receipts = 2;
    policy.minimum_fuzz_receipts = 1;
    policy.minimum_reviews = 1;
    policy.minimum_matching_receipts = 2;
    policy.flags = VCS_ZCODE_POLICY_INDEPENDENT_SIGNERS |
                   VCS_ZCODE_POLICY_RELEASE_BYTE_IDENTITY;
    policy.deterministic_fuzz_seeds = 64;
    policy.audit_basis_points = 100;
    policy.maximum_proof_age_seconds = 3600;
    uint8_t policy_root[32];
    if (vcs_zcode_proof_policy_root(&policy, policy_root) !=
        VCS_ZCODE_DEV_OK)
        return VCS_ZCODE_TASK_CONTEXT_POLICY_WIRE;
    uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
    if (vcs_zcode_proof_policy_serialize(&policy, policy_wire) !=
        VCS_ZCODE_DEV_OK)
        return VCS_ZCODE_TASK_CONTEXT_POLICY_WIRE;

    static const char goal[] = "post me: one task, three wires, one root";
    struct vcs_zcode_task_v1 task;
    memset(&task, 0, sizeof(task));
    task.schema_version = VCS_ZCODE_DEV_VERSION;
    /* Validation refuses zero roots, so every unconstrained root gets a
     * distinct nonzero pattern. */
    memset(task.source_root, 0x21, 32);
    memset(task.dependency_lock_root, 0x22, 32);
    memset(task.toolchain_capsule_root, 0x23, 32);
    memset(task.write_scope_root, 0x24, 32);
    memset(task.acceptance_tests_root, 0x25, 32);
    memset(task.model_policy_root, 0x26, 32);
    memcpy(task.proof_policy_root, policy_root, 32);
    sha3_256((const uint8_t *)goal, sizeof(goal) - 1u, task.goal_root);
    task.capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    task.max_changed_files = 32;
    task.max_patch_bytes = 1024 * 1024;
    task.max_context_bytes = 2 * 1024 * 1024;
    task.max_cpu_seconds = 120;
    task.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
    task.max_output_bytes = UINT64_C(64) * 1024 * 1024;
    task.expires_unix = expires_unix;
    uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
    if (vcs_zcode_task_serialize(&task, task_wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_task_root(&task, task_root) != VCS_ZCODE_DEV_OK)
        return VCS_ZCODE_TASK_CONTEXT_TASK_WIRE;
    /* Export while the task is live (yesterday's clock) so an
     * already-expired posting can still enter the store — exactly how a
     * live posting looks after a week. */
    return vcs_zcode_task_context_export(
        task_wire, sizeof(task_wire), (const uint8_t *)goal,
        sizeof(goal) - 1u, policy_wire, sizeof(policy_wire), store,
        expires_unix - 86400, context_root);
}

static int t_task_publish_gate(void)
{
    int failures = 0;
    uint8_t task_root[32], transport_root[32];
    zv_pattern_root(0x61, task_root);
    zv_pattern_root(0x62, transport_root);

    /* (a) No package store at all. */
    vcs_package_store_close_global();
    {
        struct vcs_zcode_dht_publish_spec spec;
        zv_task_gate_spec(&spec, task_root, transport_root);
        struct json_value result;
        json_init(&result);
        bool allowed =
            boot_zcode_dht_task_pointer_publish_gate(&spec, &result);
        ZV_CHECK("task gate: no package store names NO_PACKAGE_STORE",
                 !allowed &&
                 zv_str_is(&result, "code", "NO_PACKAGE_STORE"));
        json_free(&result);
    }

    const char *argv[] = { "z23-test", "-packagehost=1",
                           "-packagequota=100000000" };
    ParseParameters(3, argv);
    char dd[1024];
    test_make_tmpdir(dd, sizeof(dd), "zcode_verify", "task-gate");
    SetDataDir(dd);
    bool opened = vcs_package_store_open_global() &&
                  vcs_package_store_global() != NULL;
    ZV_CHECK("task gate: node-global package store opens on the temp"
             " datadir",
             opened);
    if (!opened) {
        vcs_package_store_close_global();
        const char *reset[] = { "z23-test" };
        ParseParameters(1, reset);
        SetDataDir("");
        test_rm_rf_recursive(dd);
        return failures + 1;
    }
    struct vcs_package_store *store = vcs_package_store_global();
    int64_t now = (int64_t)platform_time_wall_unix();

    /* (b) A context root this node does not hold at all. */
    {
        struct vcs_zcode_dht_publish_spec spec;
        zv_task_gate_spec(&spec, task_root, transport_root);
        struct json_value result;
        json_init(&result);
        bool allowed =
            boot_zcode_dht_task_pointer_publish_gate(&spec, &result);
        ZV_CHECK("task gate: an unheld context names"
                 " TASK_CONTEXT_NOT_VERIFIABLE",
                 !allowed &&
                 zv_str_is(&result, "code",
                           "TASK_CONTEXT_NOT_VERIFIABLE"));
        json_free(&result);
    }

    /* (c) Held bytes that are not the fixed carrier. */
    {
        static const uint8_t junk[48] = "not-a-task-context-carrier-at-all";
        uint8_t junk_root[32] = { 0 };
        bool put = vcs_blob_put_to(store, junk, sizeof(junk), junk_root) ==
                   VCS_BLOB_OK;
        struct vcs_zcode_dht_publish_spec spec;
        zv_task_gate_spec(&spec, task_root, junk_root);
        struct json_value result;
        json_init(&result);
        bool allowed =
            put && boot_zcode_dht_task_pointer_publish_gate(&spec, &result);
        ZV_CHECK("task gate: held non-carrier bytes name"
                 " TASK_CONTEXT_NOT_VERIFIABLE",
                 put && !allowed &&
                 zv_str_is(&result, "code",
                           "TASK_CONTEXT_NOT_VERIFIABLE"));
        json_free(&result);
    }

    /* (d) A REAL live posting whose context proves exactly the pointer's
     * task root: the only arm that may pass. */
    {
        uint8_t live_task[32], live_context[32];
        enum vcs_zcode_task_context_error exported = zv_export_task_context(
            store, now + 86400, live_task, live_context);
        struct vcs_zcode_dht_publish_spec spec;
        zv_task_gate_spec(&spec, live_task, live_context);
        struct json_value result;
        json_init(&result);
        bool allowed = exported == VCS_ZCODE_TASK_CONTEXT_OK &&
                       boot_zcode_dht_task_pointer_publish_gate(&spec,
                                                                &result);
        ZV_CHECK("task gate: a live context proving the pointer's task"
                 " root is publishable",
                 exported == VCS_ZCODE_TASK_CONTEXT_OK && allowed);
        json_free(&result);

        spec.expiry = (uint64_t)now + 86401u;
        json_init(&result);
        allowed = boot_zcode_dht_task_pointer_publish_gate(&spec, &result);
        ZV_CHECK("task gate: a pointer cannot outlive its task",
                 !allowed &&
                 zv_str_is(&result, "code",
                           "TASK_POINTER_OUTLIVES_TASK"));
        json_free(&result);

        /* (e) The same context behind a pointer naming a DIFFERENT task:
         * the binding refusal. */
        uint8_t flipped[32];
        memcpy(flipped, live_task, 32);
        flipped[0] ^= 1u;
        zv_task_gate_spec(&spec, flipped, live_context);
        json_init(&result);
        allowed = boot_zcode_dht_task_pointer_publish_gate(&spec, &result);
        ZV_CHECK("task gate: a context proving a different task names"
                 " TASK_ROOT_NOT_BOUND",
                 !allowed &&
                 zv_str_is(&result, "code", "TASK_ROOT_NOT_BOUND"));
        json_free(&result);
    }

    /* (f) A posting that was live when exported but has since expired:
     * the gate re-checks liveness at publish time, so it refuses here
     * exactly as it refuses at every puller. */
    {
        uint8_t stale_task[32], stale_context[32];
        enum vcs_zcode_task_context_error exported = zv_export_task_context(
            store, now - 60, stale_task, stale_context);
        struct vcs_zcode_dht_publish_spec spec;
        zv_task_gate_spec(&spec, stale_task, stale_context);
        struct json_value result;
        json_init(&result);
        bool allowed = exported == VCS_ZCODE_TASK_CONTEXT_OK &&
                       boot_zcode_dht_task_pointer_publish_gate(&spec,
                                                                &result);
        ZV_CHECK("task gate: an expired posting names"
                 " TASK_CONTEXT_NOT_VERIFIABLE",
                 exported == VCS_ZCODE_TASK_CONTEXT_OK && !allowed &&
                 zv_str_is(&result, "code",
                           "TASK_CONTEXT_NOT_VERIFIABLE"));
        json_free(&result);
    }

    /* Restore the process globals this case borrowed. */
    vcs_package_store_close_global();
    const char *reset[] = { "z23-test" };
    ParseParameters(1, reset);
    SetDataDir("");
    test_rm_rf_recursive(dd);
    return failures;
}



static bool zv_dir_is_empty(const char *path)
{
    DIR *d = opendir(path);
    if (!d)
        return false;
    bool empty = true;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") != 0 && strcmp(ent->d_name, "..") != 0) {
            empty = false;
            break;
        }
    }
    closedir(d);
    return empty;
}

/* Run the verifier binary against a fixture store; returns the spawn exit
 * code and fills the captured stdout. */
static int zv_run_verifier(const char *root_hex, const char *store,
                           const char *key_path, const char *work,
                           char *buf, size_t cap)
{
    char store_arg[4400];
    char key_arg[4400];
    char work_arg[4400];
    snprintf(store_arg, sizeof(store_arg), "--store=%s", store);
    snprintf(key_arg, sizeof(key_arg), "--key=%s", key_path);
    snprintf(work_arg, sizeof(work_arg), "--work=%s", work);
    const char *argv[] = { ZV_VERIFIER_BIN, root_hex, store_arg, key_arg,
                           work_arg, NULL };
    return zcl_spawn_capture(argv, buf, cap, 300000);
}

/* Run the verifier binary in EMIT (install-build) mode against a fixture
 * store; reproduce_against (nullable) arms the third-party byte-identity
 * check against a reference build-report. Returns the spawn exit code and
 * fills the captured stdout (stderr is not captured). */
static int zv_run_emit_release(const char *root_hex, const char *store,
                               const char *emit_dir, const char *lock_root_hex,
                               const char *reproduce_against, const char *work,
                               const char *pin, bool duplicate, char *buf, size_t cap)
{
    char store_arg[4400];
    char emit_arg[4400];
    char lock_arg[4400];
    char repro_arg[4400];
    char work_arg[4400];
    char pin_arg[96];
    snprintf(store_arg, sizeof(store_arg), "--store=%s", store);
    snprintf(emit_arg, sizeof(emit_arg), "--emit=%s", emit_dir);
    snprintf(lock_arg, sizeof(lock_arg), "--lock-root=%s", lock_root_hex);
    snprintf(work_arg, sizeof(work_arg), "--work=%s", work);
    const char *argv[10];
    size_t n = 0;
    argv[n++] = ZV_VERIFIER_BIN;
    argv[n++] = root_hex;
    argv[n++] = store_arg;
    argv[n++] = emit_arg;
    argv[n++] = lock_arg;
    if (reproduce_against) {
        snprintf(repro_arg, sizeof(repro_arg), "--reproduce-against=%s",
                 reproduce_against);
        argv[n++] = repro_arg;
    }
    argv[n++] = work_arg;
    if (pin) {
        snprintf(pin_arg, sizeof(pin_arg), "--release-id=%s", pin);
        argv[n++] = pin_arg;
        if (duplicate)
            argv[n++] = pin_arg;
    }
    argv[n] = NULL;
    return zcl_spawn_capture(argv, buf, cap, 300000);
}

static int zv_run_emit(const char *root_hex, const char *store,
                       const char *emit_dir, const char *lock_root_hex,
                       const char *reproduce_against, const char *work,
                       char *buf, size_t cap)
{
    return zv_run_emit_release(root_hex, store, emit_dir, lock_root_hex,
                               reproduce_against, work, NULL, false, buf, cap);
}

/* The one attestation file a verifier run must have written. */
static bool zv_read_only_attestation(const char *store,
                                     struct vcs_package_attest *out)
{
    char dir[4400];
    snprintf(dir, sizeof(dir), "%s/attestations", store);
    DIR *d = opendir(dir);
    if (!d)
        return false;
    size_t count = 0;
    char name[256] = "";
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strlen(ent->d_name) != 64)
            continue;
        count++;
        snprintf(name, sizeof(name), "%s", ent->d_name);
    }
    closedir(d);
    if (count != 1)
        return false;
    char path[4400];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    uint8_t wire[VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES];
    size_t wire_len = 0;
    if (!zv_read_file(path, wire, sizeof(wire), &wire_len))
        return false;
    return vcs_package_attest_parse(wire, wire_len, out) ==
           VCS_PACKAGE_ATTEST_OK;
}

static bool zv_write_key_file(const char *path, uint8_t seed, mode_t mode)
{
    struct privkey sk;
    struct pubkey pk;
    if (!zv_keypair(seed, &sk, &pk))
        return false;
    char hex[65];
    zv_hex_enc(sk.vch, 32, hex);
    return zv_write_file(path, hex, 64, mode);
}

static void ze_attest_diag(const struct vcs_package_attest *att,
                           const uint8_t package_root[32],
                           const uint8_t recipe_root[32],
                           const uint8_t release_id[32])
{
    struct pubkey vk;
    struct privkey vsk;
    zv_keypair(0x22, &vsk, &vk);
    if (vcs_package_attest_verify(att) != VCS_PACKAGE_ATTEST_OK ||
        att->result_class != VCS_PACKAGE_ATTEST_RESULT_TEST_PASS ||
        memcmp(att->verifier_pubkey, vk.vch, 33) != 0 ||
        memcmp(att->package_root, package_root, 32) != 0 ||
        memcmp(att->recipe_root, recipe_root, 32) != 0 ||
        memcmp(att->release_id, release_id, 32) != 0 ||
        !att->test_ran || att->test_exit_code != 0)
        printf("  zcode_verify: e2e attest mismatch: verify=%d class=%s "
               "signer=%d proot=%d rroot=%d rid=%d test_ran=%d exit=%u "
               "isolation=%u detail=%s\n",
               vcs_package_attest_verify(att),
               vcs_package_attest_result_string(att->result_class),
               memcmp(att->verifier_pubkey, vk.vch, 33) == 0,
               memcmp(att->package_root, package_root, 32) == 0,
               memcmp(att->recipe_root, recipe_root, 32) == 0,
               memcmp(att->release_id, release_id, 32) == 0,
               att->test_ran, att->test_exit_code, att->isolation,
               att->detail);
}

static int ze_attest_check(const char *store,
                           const uint8_t package_root[32],
                           const uint8_t recipe_root[32],
                           const uint8_t release_id[32])
{
    int failures = 0;
    struct vcs_package_attest att;
    bool have_att = zv_read_only_attestation(store, &att);
    if (have_att) {
        ze_attest_diag(&att, package_root, recipe_root, release_id);
        struct pubkey vk;
        struct privkey vsk;
        zv_keypair(0x22, &vsk, &vk);
        ZV_CHECK("e2e: attestation verifies, test-pass, signer, roots",
                 vcs_package_attest_verify(&att) == VCS_PACKAGE_ATTEST_OK &&
                 att.result_class == VCS_PACKAGE_ATTEST_RESULT_TEST_PASS &&
                 memcmp(att.verifier_pubkey, vk.vch, 33) == 0 &&
                 memcmp(att.package_root, package_root, 32) == 0 &&
                 memcmp(att.recipe_root, recipe_root, 32) == 0 &&
                 memcmp(att.release_id, release_id, 32) == 0 &&
                 att.test_ran && att.test_exit_code == 0 &&
                 (att.isolation == VCS_PACKAGE_ATTEST_ISOLATION_FULL ||
                  att.isolation == VCS_PACKAGE_ATTEST_ISOLATION_DEGRADED));
    } else {
        ZV_CHECK("e2e: attestation verifies, test-pass, signer, roots",
                 false);
    }
    return failures;
}

static int ze_pass(const char *base, const uint8_t package_root[32],
                   const uint8_t recipe_root[32],
                   const uint8_t release_id[32], const char *root_hex,
                   const char *store)
{
    int failures = 0;
    /* ── pass fixture: a tiny real C package builds and tests green ── */
    char key_path[4400];
    snprintf(key_path, sizeof(key_path), "%s/verifier.key", base);
    ZV_CHECK("e2e: key file writes (0600)",
             zv_write_key_file(key_path, 0x22, 0600));
    char work[4400];
    snprintf(work, sizeof(work), "%s/work", base);
    ZV_CHECK("e2e: work dir", zv_mkdir_p(work));

    char out[2048];
    int rc = zv_run_verifier(root_hex, store, key_path, work, out,
                             sizeof(out));
    struct vcs_package_attest att;
    bool have_att = zv_read_only_attestation(store, &att);
    ZV_CHECK("e2e: verifier exits 0 and writes one attestation",
             rc == 0 && have_att);
    if (rc != 0)
        printf("  zcode_verify: e2e verifier rc=%d out=%s\n", rc, out);
    failures += ze_attest_check(store, package_root, recipe_root,
                                release_id);
    ZV_CHECK("e2e: produced binaries deleted (work tree empty)",
             zv_dir_is_empty(work));

    /* A world-readable key file is refused (exit 3, nothing signed). */
    {
        char store2[4400];
        snprintf(store2, sizeof(store2), "%s/store_keymode", base);
        uint8_t pr2[32], ri2[32], rr2[32];
        zv_publish_fixture(store2,
                           "#include \"add.h\"\nint add(int a, int b) { return a + b; }\n",
                           "#include \"add.h\"\nint main(void) { return add(2, 3) == 5 ? 0 : 1; }\n",
                           pr2, ri2, rr2);
        char bad_key[4400];
        snprintf(bad_key, sizeof(bad_key), "%s/bad.key", base);
        zv_write_key_file(bad_key, 0x22, 0644);
        char pr2_hex[65];
        zv_hex_enc(pr2, 32, pr2_hex);
        int krc = zv_run_verifier(pr2_hex, store2, bad_key, work, out,
                                  sizeof(out));
        ZV_CHECK("e2e: world-readable key refused, no attestation",
                 krc == 3 && !zv_read_only_attestation(store2, &att));
    }
    return failures;
}

static int ze_buildfail(const char *base, const char *key_path,
                        const char *work)
{
    int failures = 0;
    char out[2048];
    /* ── hostile: a syntax-error source builds a build-fail attestation ─ */
    char store3[4400];
    snprintf(store3, sizeof(store3), "%s/store_buildfail", base);
    uint8_t pr3[32], ri3[32], rr3[32];
    bool f3 = zv_publish_fixture(
        store3,
        "#include \"add.h\"\nint add(int a, int b) { return a + ; }\n",
        "#include \"add.h\"\nint main(void) { return add(2, 3) == 5 ? 0 : 1; }\n",
        pr3, ri3, rr3);
    char pr3_hex[65];
    zv_hex_enc(pr3, 32, pr3_hex);
    int brc = zv_run_verifier(pr3_hex, store3, key_path, work, out,
                              sizeof(out));
    struct vcs_package_attest batt;
    bool have_batt = zv_read_only_attestation(store3, &batt);
    ZV_CHECK("e2e: syntax-error source fails closed (build-fail)",
             f3 && brc == 0 && have_batt &&
             batt.result_class == VCS_PACKAGE_ATTEST_RESULT_BUILD_FAIL &&
             (batt.detail_code == VCS_PACKAGE_ATTEST_DETAIL_COMPILE_ERROR ||
              batt.detail_code == VCS_PACKAGE_ATTEST_DETAIL_LINK_ERROR) &&
             vcs_package_attest_verify(&batt) == VCS_PACKAGE_ATTEST_OK);
    ZV_CHECK("e2e: hostile work tree cleaned", zv_dir_is_empty(work));
    return failures;
}

static int ze_linkfail(const char *base, const char *key_path, const char *work)
{
    int failures = 0;
    char store[4400], output[2048], root_hex[65];
    uint8_t root[32], release[32], recipe[32];
    snprintf(store, sizeof(store), "%s/store_linkfail", base);
    bool fixture = zv_publish_fixture(store,
        "int main(void) { return 0; }\n",
        "int main(void) { return 0; }\n", root, release, recipe);
    if (!fixture) { ZV_CHECK("e2e: duplicate main fixture", false); return failures; }
    zv_hex_enc(root, 32, root_hex);
    int rc = zv_run_verifier(root_hex, store, key_path, work, output, sizeof(output));
    struct vcs_package_attest att;
    bool have = zv_read_only_attestation(store, &att);
    ZV_CHECK("e2e: duplicate main reports the linker cause",
             rc == 0 && have && att.result_class == VCS_PACKAGE_ATTEST_RESULT_BUILD_FAIL &&
             att.detail_code == VCS_PACKAGE_ATTEST_DETAIL_LINK_ERROR &&
             (strstr(att.detail, "multiple definition of") || strstr(att.detail, "duplicate symbol")) &&
             strstr(att.detail, "main") && vcs_package_attest_verify(&att) == VCS_PACKAGE_ATTEST_OK);
    ZV_CHECK("e2e: link failure work tree cleaned", zv_dir_is_empty(work));
    return failures;
}

static int ze_socket(const char *base, const char *key_path,
                     const char *work)
{
    int failures = 0;
    char out[2048];
    /* ── hostile: socket() in a test dies by seccomp (network denial) ── */
    char store4[4400];
    snprintf(store4, sizeof(store4), "%s/store_socket", base);
    uint8_t pr4[32], ri4[32], rr4[32];
    bool f4 = zv_publish_fixture(
        store4,
        "#include \"add.h\"\nint add(int a, int b) { return a + b; }\n",
        "#include <sys/socket.h>\n#include <netinet/in.h>\n"
        "int main(void) {\n"
        "    int s = socket(AF_INET, SOCK_STREAM, 0);\n"
        "    return s >= 0 ? 0 : 1;\n"
        "}\n",
        pr4, ri4, rr4);
    char pr4_hex[65];
    zv_hex_enc(pr4, 32, pr4_hex);
    int src = zv_run_verifier(pr4_hex, store4, key_path, work, out,
                              sizeof(out));
    struct vcs_package_attest satt;
    bool have_satt = zv_read_only_attestation(store4, &satt);
    bool socket_contract = f4 && src == 0 && have_satt &&
        vcs_package_attest_verify(&satt) == VCS_PACKAGE_ATTEST_OK;
#if defined(__APPLE__)
    /* Seatbelt denies socket creation.  The test treats that denial as
     * success, while the receipt records the qualified full-isolation
     * backend without borrowing Linux's seccomp signal claim. */
    socket_contract = socket_contract &&
        satt.isolation == VCS_PACKAGE_ATTEST_ISOLATION_FULL &&
        satt.result_class == VCS_PACKAGE_ATTEST_RESULT_TEST_PASS &&
        satt.detail_code == VCS_PACKAGE_ATTEST_DETAIL_NONE;
    ZV_CHECK("e2e: socket() test records full Seatbelt isolation",
             socket_contract);
#else
    socket_contract = socket_contract &&
        satt.isolation == VCS_PACKAGE_ATTEST_ISOLATION_FULL &&
        satt.result_class == VCS_PACKAGE_ATTEST_RESULT_TEST_FAIL &&
        satt.detail_code == VCS_PACKAGE_ATTEST_DETAIL_TEST_SIGNAL;
    ZV_CHECK("e2e: socket() test killed by sandbox (test-fail/signal)",
             socket_contract);
#endif
    if (!socket_contract)
        printf("  zcode_verify: socket e2e f4=%d src=%d have=%d "
               "class=%s detail=%s text=%s out=%s\n", f4, src, have_satt,
               vcs_package_attest_result_string(satt.result_class),
               vcs_package_attest_detail_string(satt.detail_code),
               satt.detail, out);
    return failures;
}

static int ze_reproduce(const char *base, const char *root_hex,
                        const char *store, const char *work)
{
    int failures = 0;
    char out[2048];
    /* ── reproduction: --reproduce-against proves byte-identity ────── */
    uint8_t lock_root[32];
    zv_pattern_root(0x66, lock_root);
    char lock_hex[65];
    zv_hex_enc(lock_root, 32, lock_hex);
    char emit1[4400], emit2[4400], emit3[4400];
    snprintf(emit1, sizeof(emit1), "%s/emit1", base);
    snprintf(emit2, sizeof(emit2), "%s/emit2", base);
    snprintf(emit3, sizeof(emit3), "%s/emit3", base);

    int e1 = zv_run_emit(root_hex, store, emit1, lock_hex, NULL, work,
                         out, sizeof(out));
    char report1[4400];
    snprintf(report1, sizeof(report1), "%s/build-report", emit1);
    struct stat rst;
    ZV_CHECK("e2e: emit build exits 0 and writes a build-report",
             e1 == 0 && stat(report1, &rst) == 0);
    if (e1 != 0)
        printf("  zcode_verify: e2e emit rc=%d out=%s\n", e1, out);

    /* The third-party acceptance check: a second, independent build
     * of the same package reproduces the first byte-for-byte. */
    int e2 = zv_run_emit(root_hex, store, emit2, lock_hex, report1,
                         work, out, sizeof(out));
    ZV_CHECK("e2e: second build reproduces the first (MATCH)",
             e2 == 0 && strstr(out, "reproduction=MATCH") != NULL);
    if (e2 != 0)
        printf("  zcode_verify: e2e reproduce rc=%d out=%s\n", e2, out);

    /* A tampered reference is rejected loudly: exit 6, and no MATCH
     * line is printed (the MISMATCH rule + detail go to stderr). */
    uint8_t rwire[VCS_PACKAGE_BUILD_MAX_WIRE_BYTES];
    size_t rwire_len = 0;
    struct vcs_package_build_receipt trec;
    bool tread = zv_read_file(report1, rwire, sizeof(rwire),
                              &rwire_len) &&
                 vcs_package_build_parse(rwire, rwire_len, &trec) ==
                     VCS_PACKAGE_BUILD_OK &&
                 trec.output_count > 0;
    uint8_t *twire = NULL;
    size_t twire_len = 0;
    bool tser = false;
    if (tread) {
        trec.outputs[0].sha3[0] ^= 0xff;
        tser = vcs_package_build_serialize(&trec, &twire, &twire_len) ==
               VCS_PACKAGE_BUILD_OK;
    }
    char tampered[4400];
    snprintf(tampered, sizeof(tampered), "%s/tampered-report", base);
    bool twrote = tser &&
                  zv_write_file(tampered, twire, twire_len, 0600);
    free(twire);
    ZV_CHECK("e2e: tampered reference builds", twrote);
    int e3 = zv_run_emit(root_hex, store, emit3, lock_hex, tampered,
                         work, out, sizeof(out));
    ZV_CHECK("e2e: tampered reference rejected loudly (exit 6)",
             e3 == 6 && strstr(out, "reproduction=MATCH") == NULL);
    if (e3 != 6)
        printf("  zcode_verify: e2e reproduce-mismatch rc=%d out=%s\n",
               e3, out);
    /* An output-path alias must not replace the reference before comparing. */
    char aliased[4400];
    snprintf(aliased, sizeof(aliased), "%s/build-report", emit3);
    size_t alias_len = 0;
    bool alias_ready = zv_read_file(tampered, rwire, sizeof(rwire),
                                    &alias_len) &&
                       zv_write_file(aliased, rwire, alias_len, 0600);
    ZV_CHECK("e2e: aliased tampered reference prepared", alias_ready);
    int e4 = zv_run_emit(root_hex, store, emit3, lock_hex, aliased,
                         work, out, sizeof(out));
    ZV_CHECK("e2e: output alias cannot manufacture reproduction MATCH",
             e4 == 6 && strstr(out, "reproduction=MATCH") == NULL);
    return failures;
}

static int t_verifier_e2e(void)
{
    int failures = 0;
    struct stat st;
    if (stat(ZV_VERIFIER_BIN, &st) != 0) {
        printf("  zcode_verify: e2e... FAIL (%s missing — run `make "
               "dev-bin` first)\n", ZV_VERIFIER_BIN);
        return 1;
    }
    char base[4400];
    snprintf(base, sizeof(base), "test-tmp/zv_e2e_%ld", (long)getpid());
    zv_rm_rf(base);
    if (!zv_mkdir_p(base)) {
        ZV_CHECK("e2e: fixture dir", false);
        return 1;
    }

    /* ── pass fixture: a tiny real C package builds and tests green ── */
    char store[4400];
    snprintf(store, sizeof(store), "%s/store", base);
    uint8_t package_root[32], release_id[32], recipe_root[32];
    bool fixture = zv_publish_fixture(
        store,
        "#include \"add.h\"\nint add(int a, int b) { return a + b; }\n",
        "#include \"add.h\"\n#include <string.h>\n"
        "int main(void) {\n"
        "    char buf[16];\n"
        "    memset(buf, 0, sizeof(buf));\n"
        "    return add(2, 3) == 5 && buf[0] == 0 ? 0 : 1;\n"
        "}\n",
        package_root, release_id, recipe_root);
    ZV_CHECK("e2e: pass fixture publishes", fixture);
    if (!fixture)
        return failures + 1;
    char root_hex[65];
    zv_hex_enc(package_root, 32, root_hex);

    failures += ze_pass(base, package_root, recipe_root, release_id,
                        root_hex, store);
    char key_path[4400];
    snprintf(key_path, sizeof(key_path), "%s/verifier.key", base);
    char work[4400];
    snprintf(work, sizeof(work), "%s/work", base);
    failures += ze_buildfail(base, key_path, work);
    failures += ze_linkfail(base, key_path, work);
    failures += ze_socket(base, key_path, work);
    failures += ze_reproduce(base, root_hex, store, work);

    zv_rm_rf(base);
    return failures;
}

/* ── programs: the executable a person actually runs ─────────────────── */

static bool zv_sha3_file(const char *path, uint8_t out[32], uint64_t *bytes)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    struct sha3_256_ctx c;
    sha3_256_init(&c);
    uint8_t buf[8192];
    uint64_t total = 0;
    size_t got;
    while ((got = fread(buf, 1, sizeof(buf), f)) > 0) {
        sha3_256_write(&c, buf, got);
        total += got;
    }
    bool ok = ferror(f) == 0;
    fclose(f);
    if (!ok)
        return false;
    sha3_256_finalize(&c, out);
    *bytes = total;
    return true;
}

static bool zv_read_receipt(const char *emit_dir,
                            struct vcs_package_build_receipt *out)
{
    char path[4400];
    snprintf(path, sizeof(path), "%s/build-report", emit_dir);
    uint8_t wire[VCS_PACKAGE_BUILD_MAX_WIRE_BYTES];
    size_t wire_len = 0;
    if (!zv_read_file(path, wire, sizeof(wire), &wire_len))
        return false;
    return vcs_package_build_parse(wire, wire_len, out) ==
           VCS_PACKAGE_BUILD_OK;
}

/* The receipt output whose install-relative path is exactly `want`. */
static const struct vcs_package_build_output *zv_output_named(
    const struct vcs_package_build_receipt *r, const char *want)
{
    for (size_t i = 0; i < r->output_count; i++)
        if (strcmp(r->outputs[i].path, want) == 0)
            return &r->outputs[i];
    return NULL;
}

#include "test/package_section_collection.h"

static int zpr_emit_one(const char *root_hex, const char *store,
                        const char *emit1, const char *lock_hex,
                        const char *work1, char *out, size_t out_sz,
                        struct vcs_package_build_receipt *rec1)
{
    int failures = 0;
    /* Two emits from two DIFFERENT work roots. The work root is the only
     * input that differs, so an absolute build path that reached the
     * executable's bytes shows up below as a hash divergence. */
    int e1 = zv_run_emit(root_hex, store, emit1, lock_hex, NULL, work1, out,
                         out_sz);
    if (e1 != 0)
        printf("  zcode_verify: programs emit rc=%d out=%s\n", e1, out);
    bool read1 = e1 == 0 && zv_read_receipt(emit1, rec1);
    if (read1 && rec1->result_class != VCS_PACKAGE_BUILD_RESULT_TEST_PASS)
        printf("  zcode_verify: programs canonical build refusal: %s\n", out);
    const struct vcs_package_build_output *prog_out =
        read1 ? zv_output_named(rec1, "bin/addpkg") : NULL;
    ZV_CHECK("programs: the receipt commits bin/<package short name>",
             read1 && prog_out != NULL &&
                 rec1->result_class == VCS_PACKAGE_BUILD_RESULT_TEST_PASS &&
                 vcs_package_build_installable(rec1));
    ZV_CHECK("programs: the archive and the public header still emit",
             read1 && zv_output_named(rec1, "lib/libaddpkg.a") != NULL &&
                 zv_output_named(rec1, "include/add.h") != NULL);
    ZV_CHECK("sections: collection policy changes the actual receipt identity",
             read1 && zpr_receipt_policy_bound(rec1));
    return failures;
}

static int zpr_exec(const char *emit1,
                    const struct vcs_package_build_receipt *rec1)
{
    int failures = 0;
    char prog_path[4500];
    snprintf(prog_path, sizeof(prog_path), "%s/bin/addpkg", emit1);
    struct stat pst;
    bool emitted_exec = stat(prog_path, &pst) == 0 && S_ISREG(pst.st_mode) &&
                        (pst.st_mode & 0111) != 0;
    ZV_CHECK("programs: the emitted program is a regular executable file",
             emitted_exec);
    const struct vcs_package_build_output *prog_out =
        zv_output_named(rec1, "bin/addpkg");
    uint8_t emitted_hash[32];
    uint64_t emitted_bytes = 0;
    bool hashed = emitted_exec &&
                  zv_sha3_file(prog_path, emitted_hash, &emitted_bytes);
    ZV_CHECK("programs: the emitted bytes are exactly what the receipt says",
             hashed && prog_out && emitted_bytes == prog_out->bytes &&
                 memcmp(emitted_hash, prog_out->sha3, 32) == 0);

    /* Run it. The verifier never executes a program — this is the test
     * doing what the person who installed the package would do. */
    char ran[512];
    ran[0] = '\0';
    const char *run_argv[] = { prog_path, NULL };
    int prc = emitted_exec
        ? zcl_spawn_capture(run_argv, ran, sizeof(ran), 30000)
        : -1;
    ZV_CHECK("programs: running it prints the linked library's answer",
             prc == 0 && strstr(ran, "addpkg sum=42") != NULL);
    if (prc != 0)
        printf("  zcode_verify: programs run rc=%d out=%s\n", prc, ran);
    return failures;
}

static int zpr_second_emit(const char *root_hex, const char *store,
                           const char *emit2, const char *lock_hex,
                           const char *work2, char *out, size_t out_sz,
                           const struct vcs_package_build_receipt *rec1)
{
    int failures = 0;
    int e2 = zv_run_emit(root_hex, store, emit2, lock_hex, NULL, work2, out,
                         out_sz);
    struct vcs_package_build_receipt rec2;
    bool read2 = e2 == 0 && zv_read_receipt(emit2, &rec2);
    const struct vcs_package_build_output *prog_out =
        zv_output_named(rec1, "bin/addpkg");
    const struct vcs_package_build_output *prog_out2 =
        read2 ? zv_output_named(&rec2, "bin/addpkg") : NULL;
    ZV_CHECK("programs: two work roots produce byte-identical program bytes",
             prog_out && prog_out2 && prog_out2->bytes == prog_out->bytes &&
                 memcmp(prog_out2->sha3, prog_out->sha3, 32) == 0);
    if (e2 != 0)
        printf("  zcode_verify: programs second emit rc=%d out=%s\n", e2,
               out);
    return failures;
}

static int zpr_reproduce(const char *root_hex, const char *store,
                         const char *emit1, const char *emit3,
                         const char *lock_hex, const char *work2, char *out,
                         size_t out_sz)
{
    int failures = 0;
    /* And the whole receipt still reproduces — the acceptance signal the
     * install lifecycle's reproduce track depends on. */
    char report1[4500];
    snprintf(report1, sizeof(report1), "%s/build-report", emit1);
    int e3 = zv_run_emit(root_hex, store, emit3, lock_hex, report1, work2,
                         out, out_sz);
    ZV_CHECK("programs: a build carrying a program still reproduces (MATCH)",
             e3 == 0 && strstr(out, "reproduction=MATCH") != NULL);
    if (e3 != 0)
        printf("  zcode_verify: programs reproduce rc=%d out=%s\n", e3, out);
    return failures;
}

#if defined(__linux__)
/* Inspect the actual verifier output, including every program header. */
static bool zpr_static_pie_image(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    Elf64_Ehdr eh;
    bool ok = fread(&eh, 1, sizeof(eh), f) == sizeof(eh) &&
        memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0 &&
        eh.e_ident[EI_CLASS] == ELFCLASS64 && eh.e_type == ET_DYN &&
        eh.e_phentsize == sizeof(Elf64_Phdr) && eh.e_phnum > 0 && eh.e_phnum <= 128 &&
        eh.e_phoff <= LONG_MAX && fseek(f, (long)eh.e_phoff, SEEK_SET) == 0;
    for (unsigned i = 0; ok && i < eh.e_phnum; ++i) {
        Elf64_Phdr ph;
        ok = fread(&ph, 1, sizeof(ph), f) == sizeof(ph) && ph.p_type != PT_INTERP;
    }
    fclose(f);
    return ok;
}

static int zpr_static_pie_emit(const char *base, const char *lock_hex,
                               const char *work, char *out, size_t out_sz)
{
    int failures = 0;
    char store[4400], emit[4400], path[4500], root_hex[65];
    snprintf(store, sizeof(store), "%s/store_pie", base);
    snprintf(emit, sizeof(emit), "%s/emit_pie", base);
    uint8_t root[32], release[32], recipe[32];
    const char *src = "#include \"add.h\"\nint add(int a,int b){return a+b;}\n";
    const char *test = "#include \"add.h\"\nint main(void){return add(2,3)!=5;}\n";
    const char *program = "#include \"add.h\"\nint main(void){return add(2,3)!=5;}\n";
    bool fixture = zv_fixture_make_dirs(store) &&
        zv_fixture_write_files(store, src, test, program, root) &&
        zv_fixture_write_recipe_mode(store, program, true, recipe) &&
        zv_fixture_write_release(store, root, recipe, release);
    ZV_CHECK("static PIE: signed recipe fixture is valid", fixture);
    if (!fixture) return failures;
    zv_hex_enc(root, 32, root_hex);
    int rc = zv_run_emit(root_hex, store, emit, lock_hex, NULL, work, out, out_sz);
    struct vcs_package_build_receipt receipt;
    bool built = rc == 0 && zv_read_receipt(emit, &receipt) &&
        receipt.result_class == VCS_PACKAGE_BUILD_RESULT_TEST_PASS &&
        zv_output_named(&receipt, "bin/addpkg") != NULL;
    ZV_CHECK("static PIE: full verifier builds and tests", built);
    snprintf(path, sizeof(path), "%s/bin/addpkg", emit);
    ZV_CHECK("static PIE: emitted ELF is ET_DYN without PT_INTERP",
             built && zpr_static_pie_image(path));
    return failures;
}
#endif

static int zpr_progfail(const char *base, const char *lock_hex,
                        const char *work1, char *out, size_t out_sz)
{
    int failures = 0;
    struct stat pst;
    static const char k_src[] =
        "#include \"add.h\"\nint add(int a, int b) { return a + b; }\n";
    static const char k_test[] =
        "#include \"add.h\"\n"
        "int main(void) { return add(2, 3) == 5 ? 0 : 1; }\n";
    /* A broken program is a BUILD FAILURE, never a quietly missing output:
     * an application that does not compile must not be installable. */
    char store_bad[4400];
    char emit_bad[4400];
    snprintf(store_bad, sizeof(store_bad), "%s/store_progfail", base);
    snprintf(emit_bad, sizeof(emit_bad), "%s/emit_progfail", base);
    uint8_t br[32], bi[32], brr[32];
    bool bf = zv_publish_fixture_ex(
        store_bad, k_src, k_test,
        "#include \"add.h\"\nint main(void) { return add(1, ; }\n",
        br, bi, brr);
    char br_hex[65];
    zv_hex_enc(br, 32, br_hex);
    int erc = zv_run_emit(br_hex, store_bad, emit_bad, lock_hex, NULL,
                          work1, out, out_sz);
    struct vcs_package_build_receipt bad;
    bool bad_read = erc == 0 && zv_read_receipt(emit_bad, &bad);
    char bad_prog[4500];
    snprintf(bad_prog, sizeof(bad_prog), "%s/bin/addpkg", emit_bad);
    ZV_CHECK("programs: a program that fails to compile fails the build",
             bf && bad_read &&
                 bad.result_class ==
                     VCS_PACKAGE_BUILD_RESULT_BUILD_FAIL &&
                 !vcs_package_build_installable(&bad) &&
                 bad.output_count == 0 &&
                 stat(bad_prog, &pst) != 0);
    if (!bad_read)
        printf("  zcode_verify: programs build-fail rc=%d out=%s\n", erc,
               out);
    return failures;
}

static bool zpr_emit_selected(const char *store, const char *work, const char *lock,
                              const char *emit, const uint8_t root[32],
                              const char *pin, const uint8_t recipe[32], bool program)
{
    char hex[65], out[2048], path[4500];
    zv_hex_enc(root, 32, hex);
    struct vcs_package_build_receipt rec;
    if (zv_run_emit_release(hex, store, emit, lock, NULL, work, pin, false,
                            out, sizeof(out)) != 0 || !zv_read_receipt(emit, &rec) ||
        memcmp(rec.package_root, root, 32) || memcmp(rec.recipe_root, recipe, 32) ||
        rec.result_class != VCS_PACKAGE_BUILD_RESULT_TEST_PASS ||
        !vcs_package_build_installable(&rec) || !zv_output_named(&rec, "lib/libaddpkg.a") ||
        (zv_output_named(&rec, "bin/addpkg") != NULL) != program)
        return false;
    snprintf(path, sizeof(path), "%s/bin/addpkg", emit);
    struct stat st;
    if (!program)
        return lstat(path, &st) != 0 && errno == ENOENT;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0;
}

static int zpr_refuse_pins(const char *base, const char *store, const char *lock,
                           const char *root, const char *low, const char *high,
                           const char *foreign)
{
    int failures = 0;
    /* The work parent does not exist. Reaching work creation would return 5,
     * so exit 3 proves the pin failed before any build could start. */
    char work[4400], emit[4400], out[2048], upper[65];
    snprintf(work, sizeof(work), "%s/no-work", base);
    snprintf(emit, sizeof(emit), "%s/no-emit", base);
    memset(upper, 'A', 64);
    upper[64] = '\0';
    ZV_CHECK("release pin: uppercase is a usage error",
             zv_run_emit_release(root, store, emit, lock, NULL, work, upper, false,
                                 out, sizeof(out)) == 2);
    ZV_CHECK("release pin: duplicate is a usage error",
             zv_run_emit_release(root, store, emit, lock, NULL, work, high, true,
                                 out, sizeof(out)) == 2);
    ZV_CHECK("release pin: valid envelope for another package is refused",
             zv_run_emit_release(root, store, emit, lock, NULL, work, foreign, false,
                                 out, sizeof(out)) == 3);

    /* Leave the requested envelope visible to a directory scan. Its canonical
     * path must exist and its verified contents must match the requested id. */
    char src[4500], dst[4500], other[4500];
    snprintf(src, sizeof(src), "%s/releases/%s", store, low);
    snprintf(dst, sizeof(dst), "%s/releases/%s", store, high);
    snprintf(other, sizeof(other), "%s/releases/%s", store, root);
    uint8_t wire[VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES + 1u];
    size_t len;
    ZV_CHECK("release pin: missing canonical file cannot fall back to a scan",
             rename(dst, other) == 0 &&
             zv_run_emit_release(root, store, emit, lock, NULL, work, high, false,
                                 out, sizeof(out)) == 3);
    bool read = zv_read_file(other, wire, sizeof(wire), &len) && len > 0;
    if (read)
        wire[len - 1u] ^= 1u; /* Signature only. The derived release id is unchanged. */
    ZV_CHECK("release pin: matching id still requires a valid signature",
             read && zv_write_file(dst, wire, len, 0600) &&
             zv_run_emit_release(root, store, emit, lock, NULL, work, high, false,
                                 out, sizeof(out)) == 3);
    ZV_CHECK("release pin: a different signed release under the same id is refused",
             zv_read_file(src, wire, sizeof(wire), &len) &&
             zv_write_file(dst, wire, len, 0600) &&
             zv_run_emit_release(root, store, emit, lock, NULL, work, high, false,
                                 out, sizeof(out)) == 3);
    struct stat st;
    ZV_CHECK("release pin: refusal leaves work and emit untouched",
             lstat(work, &st) != 0 && errno == ENOENT &&
             lstat(emit, &st) != 0 && errno == ENOENT);
    return failures;
}

/* Stop at the first increase in signed release id. Until then each new id
 * is the minimum. The two adjacent releases always use opposite recipes. */
static unsigned zpr_successor(const char *store, const uint8_t root[32],
                              const uint8_t program[32], const uint8_t lib[32],
                              uint8_t lowest[32], uint8_t newest[32])
{
    for (unsigned seq = 2; seq <= 12; ++seq) {
        if (!zv_fixture_write_release_at(store, seq, root, seq % 2 ? program : lib,
                                         newest))
            return 0;
        int order = memcmp(newest, lowest, 32);
        if (order > 0)
            return seq;
        if (!order)
            return 0;
        memcpy(lowest, newest, 32);
    }
    return 0;
}

static bool zpr_installed_receipt(const char *base, const struct vcs_package_plan *plan,
                                  const uint8_t receipt_id[32], const uint8_t recipe[32],
                                  bool program)
{
    struct package_lifecycle_step installed;
    bool present = false;
    struct vcs_package_build_receipt rec;
    return package_lifecycle_installed_inspect(base, plan->target_root, &installed, &present).ok &&
        present && installed.receipt_reused && !memcmp(installed.receipt_id, receipt_id, 32) &&
        package_lifecycle_receipt_read(base, receipt_id, &rec).ok &&
        !memcmp(rec.package_root, plan->target_root, 32) && !memcmp(rec.recipe_root, recipe, 32) &&
        !memcmp(rec.lock_root, plan->lock_root, 32) &&
        rec.result_class == VCS_PACKAGE_BUILD_RESULT_TEST_PASS &&
        rec.output_count == (program ? 3u : 2u) &&
        zv_output_named(&rec, "include/add.h") && zv_output_named(&rec, "lib/libaddpkg.a") &&
        (zv_output_named(&rec, "bin/addpkg") != NULL) == program;
}

static bool zpr_install_selected(const char *base, const char *hex, const uint8_t root[32],
                                 unsigned sequence, const uint8_t recipe[32], bool program)
{
    char version[32];
    snprintf(version, sizeof(version), "1.0.%u", sequence - 1u);
    struct package_lifecycle_plan_report plan;
    if (!package_lifecycle_plan(base, hex, 1700000000, &plan).ok || !plan.ready ||
        plan.plan.step_count != 1 || memcmp(plan.plan.target_root, root, 32) ||
        strcmp(plan.plan.steps[0].semver, version) ||
        plan.plan.steps[0].state != VCS_PACKAGE_LIFECYCLE_VERIFIED)
        return false;
    struct package_lifecycle_commit_report commit;
    struct zcl_result result = package_lifecycle_commit(base, plan.plan_id, 1700000001, &commit);
    if (!result.ok)
        printf("  zcode_verify: release pin commit failed rule=%s detail=%s\n",
               commit.rule, result.message);
    return result.ok && commit.installed && !memcmp(commit.active_root, root, 32) &&
        commit.step_count == 1 && !commit.steps[0].already_installed &&
        commit.steps[0].has_receipt &&
        zpr_installed_receipt(base, &plan.plan, commit.steps[0].receipt_id, recipe, program);
}

static int zpr_release_pins(const char *base, const char *store, const char *work,
                            const char *lock, const uint8_t root[32],
                            const uint8_t id[32], const uint8_t recipe[32])
{
    int failures = 0;
    uint8_t lib[32], lowest[32], newest[32], other[32], other_id[32];
    memcpy(lowest, id, 32);
    unsigned sequence = zv_fixture_write_recipe(store, NULL, lib) && memcmp(lib, recipe, 32)
        ? zpr_successor(store, root, recipe, lib, lowest, newest) : 0;
    bool ready = sequence &&
        zv_fixture_write_files(store, "int add(int a,int b){return a+b;}\n",
                               "int main(void){return 0;}\n", NULL, other) &&
        memcmp(other, root, 32) &&
        zv_fixture_write_release_at(store, sequence + 1u, other, lib, other_id);
    ZV_CHECK("release pin: two signed recipes for one package and a foreign release", ready);
    if (!ready)
        return failures;
    printf("  zcode_verify: release pin lowest=%u newest=%u\n", sequence - 1u, sequence);
    bool high_program = sequence % 2u != 0;
    char low[65], high[65], foreign[65], hex[65], emit[4400];
    zv_hex_enc(lowest, 32, low);
    zv_hex_enc(newest, 32, high);
    zv_hex_enc(other_id, 32, foreign);
    zv_hex_enc(root, 32, hex);
    snprintf(emit, sizeof(emit), "%s/emit-default", base);
    ZV_CHECK("release pin: unpinned caller retains lowest verified id",
             zpr_emit_selected(store, work, lock, emit, root, NULL,
                               high_program ? lib : recipe, !high_program));
    snprintf(emit, sizeof(emit), "%s/emit-pinned", base);
    ZV_CHECK("release pin: higher id selects its exact recipe and executable set",
             zpr_emit_selected(store, work, lock, emit, root, high,
                               high_program ? recipe : lib, high_program));
    ZV_CHECK("release pin: exact-root install files the latest signed recipe and outputs",
             zpr_install_selected(base, hex, root, sequence,
                                  high_program ? recipe : lib, high_program));
    failures += zpr_refuse_pins(base, store, lock, hex, low, high, foreign);
    return failures;
}

/* A package that declares `app/main.c` is not only a library. The verifier
 * must compile that translation unit with the package's own flags, link it
 * against the package's own objects, the locked dependency closure and the
 * declared system libraries, and emit the EXECUTABLE as the install output
 * bin/<package short name> — reproducibly, and as a BUILD FAILURE when the
 * program does not compile. */
static int t_verifier_programs(void)
{
    int failures = 0;
    struct stat st;
    if (stat(ZV_VERIFIER_BIN, &st) != 0) {
        printf("  zcode_verify: programs... FAIL (%s missing — run `make "
               "dev-bin` first)\n", ZV_VERIFIER_BIN);
        return 1;
    }
    char base[4400];
    snprintf(base, sizeof(base), "test-tmp/zv_prog_%ld", (long)getpid());
    zv_rm_rf(base);
    if (!zv_mkdir_p(base)) {
        ZV_CHECK("programs: fixture dir", false);
        return 1;
    }

    static const char k_src[] =
        "#include \"add.h\"\n"
        "extern int unused_unrelated_provider(void);\n"
        "int unused_function(void) { return unused_unrelated_provider(); }\n"
        "int (*unused_data)(void) = unused_unrelated_provider;\n"
        "#if defined(__ELF__)\n"
        "int registry_entry __attribute__((used,section(\"public_registry\"))) = 23;\n"
        "extern int __start_public_registry[], __stop_public_registry[];\n"
        "static int registry_ok(void) { return __stop_public_registry-__start_public_registry == 1 && __start_public_registry[0] == 23; }\n"
        "#else\nstatic int registry_ok(void) { return 1; }\n#endif\n"
        "static int initialized;\n"
        "static void initialize(void) { initialized = 1; }\n"
        "static void (*volatile registration[])(void) __attribute__((used)) = {initialize};\n"
        "__attribute__((constructor)) static void add_init(void) { registration[0](); }\n"
        "int add(int a, int b) { return initialized && registry_ok() ? a + b : -1000; }\n";
    /* The actual canonical compiler/linker must discard BOTH unused function
     * and data references to an unrelated provider, while retaining the live
     * add() implementation and its initialization side effect. The existing
     * emit, execute, second-work-root and reproduce assertions exercise this
     * through the real package pipeline, not an argv-only surrogate. */
    static const char k_test[] =
        "#include \"add.h\"\n"
        "int main(void) { return add(2, 3) == 5 ? 0 : 1; }\n";
    /* Deterministic output, and it CALLS the library the package ships, so
     * a program that was never linked against the package's own objects
     * cannot pass this. */
    static const char k_program[] =
        "#include \"add.h\"\n#include <stdio.h>\n"
        "int main(void) {\n"
        "    printf(\"addpkg sum=%d\\n\", add(20, 22));\n"
        "    return 0;\n"
        "}\n";

    char store[4400];
    snprintf(store, sizeof(store), "%s/zcode", base);
    uint8_t package_root[32], release_id[32], recipe_root[32];
    bool fixture = zv_publish_fixture_ex(store, k_src, k_test, k_program,
                                         package_root, release_id,
                                         recipe_root);
    ZV_CHECK("programs: a fixture declaring app/main.c publishes", fixture);
    if (!fixture) {
        zv_rm_rf(base);
        return failures;
    }
    char root_hex[65];
    zv_hex_enc(package_root, 32, root_hex);
    uint8_t lock_root[32];
    zv_pattern_root(0x77, lock_root);
    char lock_hex[65];
    zv_hex_enc(lock_root, 32, lock_hex);

    char work1[4400], work2[4400], emit1[4400], emit2[4400], emit3[4400];
    snprintf(work1, sizeof(work1), "%s/work-a", base);
    snprintf(work2, sizeof(work2), "%s/work-bbbbbbbbbbbbbbbbbbbb", base);
    snprintf(emit1, sizeof(emit1), "%s/emit1", base);
    snprintf(emit2, sizeof(emit2), "%s/emit2", base);
    snprintf(emit3, sizeof(emit3), "%s/emit3", base);
    ZV_CHECK("programs: work dirs", zv_mkdir_p(work1) && zv_mkdir_p(work2));

    char out[2048];
    struct vcs_package_build_receipt rec1;
    memset(&rec1, 0, sizeof(rec1));
    failures += zpr_emit_one(root_hex, store, emit1, lock_hex, work1, out,
                             sizeof(out), &rec1);
    failures += zpr_exec(emit1, &rec1);
    failures += zpr_archive_api(base, emit1);
    failures += zpr_second_emit(root_hex, store, emit2, lock_hex, work2, out,
                                sizeof(out), &rec1);
    failures += zpr_reproduce(root_hex, store, emit1, emit3, lock_hex, work2,
                              out, sizeof(out));
#if defined(__linux__)
    failures += zpr_static_pie_emit(base, lock_hex, work1, out, sizeof(out));
#endif
    failures += zpr_progfail(base, lock_hex, work1, out, sizeof(out));
    failures += zpr_live_providers(base, lock_hex, work1);
    failures += ze_pass(base, package_root, recipe_root, release_id, root_hex, store);
    failures += zpr_clean_sanitizers(store);
    failures += zpr_live_global_sanitizer(base);
    failures += zpr_release_pins(base, store, work1, lock_hex, package_root,
                                 release_id, recipe_root);

    if (failures == 0)
        zv_rm_rf(base);
    else
        printf("  zcode_verify: programs failure fixture retained=%s\n", base);
    return failures;
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

static const char zv_include_source[] =
    "/* Copyright 2026 Rhett Creighton - Apache License 2.0 */\n"
    "#if __has_include(<closure_value.h>)\n"
    "#include <closure_value.h>\n"
    "#else\n"
    "#define CLOSURE_VALUE 17\n"
    "#endif\n"
    "int closure_value(void) { return CLOSURE_VALUE; }\n"
    ;

static const char zv_include_boundary_source[] =
    "/* Copyright 2026 Rhett Creighton - Apache License 2.0 */\n"
    "#if (CLOSURE_D000 + CLOSURE_D001 + CLOSURE_D002 + CLOSURE_D003 + CLOSURE_D004 + CLOSURE_D005 + CLOSURE_D006 + CLOSURE_D007 + \\\n"
    "     CLOSURE_D008 + CLOSURE_D009 + CLOSURE_D010 + CLOSURE_D011 + CLOSURE_D012 + CLOSURE_D013 + CLOSURE_D014 + CLOSURE_D015 + \\\n"
    "     CLOSURE_D016 + CLOSURE_D017 + CLOSURE_D018 + CLOSURE_D019 + CLOSURE_D020 + CLOSURE_D021 + CLOSURE_D022 + CLOSURE_D023 + \\\n"
    "     CLOSURE_D024 + CLOSURE_D025 + CLOSURE_D026 + CLOSURE_D027 + CLOSURE_D028 + CLOSURE_D029 + CLOSURE_D030 + CLOSURE_D031 + \\\n"
    "     CLOSURE_D032 + CLOSURE_D033 + CLOSURE_D034 + CLOSURE_D035 + CLOSURE_D036 + CLOSURE_D037 + CLOSURE_D038 + CLOSURE_D039 + \\\n"
    "     CLOSURE_D040 + CLOSURE_D041 + CLOSURE_D042 + CLOSURE_D043 + CLOSURE_D044 + CLOSURE_D045 + CLOSURE_D046 + CLOSURE_D047 + \\\n"
    "     CLOSURE_D048 + CLOSURE_D049 + CLOSURE_D050 + CLOSURE_D051 + CLOSURE_D052 + CLOSURE_D053 + CLOSURE_D054 + CLOSURE_D055 + \\\n"
    "     CLOSURE_D056 + CLOSURE_D057 + CLOSURE_D058 + CLOSURE_D059 + CLOSURE_D060 + CLOSURE_D061 + CLOSURE_D062 + CLOSURE_D063) != 64\n"
    "#error \"all 64 declared defines must reach compilation\"\n"
    "#endif\n"
    "#if __has_include(<closure_value.h>)\n"
    "#include <closure_value.h>\n"
    "#else\n"
    "#define CLOSURE_VALUE 17\n"
    "#endif\n"
    "int closure_value(void) { return CLOSURE_VALUE; }\n"
    ;

static const char zv_include_test[] =
    "/* Copyright 2026 Rhett Creighton - Apache License 2.0 */\n"
    "int closure_value(void);\n"
    "int main(void) { return closure_value() == 42 ? 0 : 1; }\n"
    ;

static const char zv_include_header[] =
    "/* Copyright 2026 Rhett Creighton - Apache License 2.0 */\n"
    "#ifndef CLOSURE_VALUE_H\n"
    "#define CLOSURE_VALUE_H\n"
    "#define CLOSURE_VALUE 42\n"
    "#endif\n"
    ;

static bool zv_include_add_file(const char *store,
                                struct vcs_package_manifest *manifest,
                                const char *path, const char *content)
{
    size_t len = strlen(content);
    uint8_t hash[32];
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)content, len);
    sha3_256_finalize(&ctx, hash);
    if (!vcs_package_manifest_add(manifest, path, VCS_PACKAGE_MODE_FILE,
                                  len, hash, 1))
        return false;
    char hex[65], dir[4400], chunk[4500];
    zv_hex_enc(hash, 32, hex);
    int n = snprintf(dir, sizeof(dir), "%s/cas/sha3/%.2s", store, hex);
    if (n < 0 || (size_t)n >= sizeof(dir)) return false;
    n = snprintf(chunk, sizeof(chunk), "%s/%s", dir, hex);
    return n >= 0 && (size_t)n < sizeof(chunk) && zv_mkdir_p(dir) &&
           zv_write_file(chunk, content, len, 0600);
}

static bool zv_include_write_manifest(const char *store, size_t count,
                                      uint8_t root[32])
{
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    bool ok = zv_fixture_make_dirs(store) &&
        zv_include_add_file(store, &manifest, "src/value.c", zv_include_source) &&
        zv_include_add_file(store, &manifest, "test/test_value.c",
                            zv_include_test);
    for (size_t i = 0; ok && i < count; i++) {
        char path[64];
        bool last = i + 1u == count;
        int n = snprintf(path, sizeof(path), "inc%03zu/%s", i,
                         last ? "closure_value.h" : "placeholder.h");
        ok = n >= 0 && (size_t)n < sizeof(path) &&
            zv_include_add_file(store, &manifest, path,
                last ? zv_include_header :
                "/* Copyright 2026 Rhett Creighton - Apache License 2.0 */\n");
    }
    uint8_t *wire = NULL;
    size_t len = 0;
    ok = ok && vcs_package_manifest_root(&manifest, root) &&
         vcs_package_manifest_serialize(&manifest, &wire, &len);
    vcs_package_manifest_free(&manifest);
    char hex[65], path[4500];
    zv_hex_enc(root, 32, hex);
    int n = snprintf(path, sizeof(path), "%s/manifests/%s", store, hex);
    ok = ok && n >= 0 && (size_t)n < sizeof(path) &&
         zv_write_file(path, wire, len, 0600);
    free(wire);
    return ok;
}

static bool zv_include_recipe_dirs(struct vcs_package_recipe *recipe, size_t count)
{
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++) {
        char dir[32];
        int n = snprintf(dir, sizeof(dir), "inc%03zu", i);
        ok = n >= 0 && (size_t)n < sizeof(dir) &&
             vcs_package_recipe_add_include_dir(recipe, dir, NULL);
    }
    return ok;
}

static bool zv_include_recipe_defines(struct vcs_package_recipe *recipe, bool boundary)
{
    bool ok = true;
    for (size_t i = 0; ok && boundary && i < 64u; i++) {
        char define[32];
        int n = snprintf(define, sizeof(define), "CLOSURE_D%03zu=1", i);
        ok = n >= 0 && (size_t)n < sizeof(define) &&
             vcs_package_recipe_add_define(recipe, define, NULL);
    }
    return ok;
}

static bool zv_include_write_recipe(const char *store, size_t count,
                                    bool boundary, bool insert, uint8_t root[32])
{
    struct vcs_package_recipe recipe;
    vcs_package_recipe_init(&recipe);
    bool ok = (!insert || vcs_package_recipe_add_source(&recipe, "src/offset.c", NULL)) &&
        vcs_package_recipe_add_source(&recipe, "src/value.c", NULL) &&
        vcs_package_recipe_add_test_source(&recipe, "test/test_value.c", NULL) &&
        vcs_package_recipe_add_library(&recipe, VCS_PACKAGE_RECIPE_LIB_LIBC, NULL) &&
        zv_include_recipe_dirs(&recipe, count) &&
        zv_include_recipe_defines(&recipe, boundary);
    vcs_package_recipe_set_test_limits(&recipe, 0, 60,
                                       UINT64_C(64) * 1024u * 1024u);
    uint8_t *wire = NULL;
    size_t len = 0;
    ok = ok && vcs_package_recipe_root(&recipe, root) == VCS_PACKAGE_RECIPE_OK &&
         vcs_package_recipe_serialize(&recipe, &wire, &len) == VCS_PACKAGE_RECIPE_OK;
    vcs_package_recipe_free(&recipe);
    char hex[65], path[4500];
    zv_hex_enc(root, 32, hex);
    int n = snprintf(path, sizeof(path), "%s/recipes/%s", store, hex);
    ok = ok && n >= 0 && (size_t)n < sizeof(path) &&
         zv_write_file(path, wire, len, 0600);
    free(wire);
    return ok;
}

static int zv_include_run(const char *root_hex, const char *store,
                           const char *key, const char *work,
                           char *out, size_t cap)
{
    char store_arg[4500], key_arg[4500], work_arg[4500];
    int s = snprintf(store_arg, sizeof(store_arg), "--store=%s", store);
    int k = snprintf(key_arg, sizeof(key_arg), "--key=%s", key);
    int w = snprintf(work_arg, sizeof(work_arg), "--work=%s", work);
    if (s < 0 || (size_t)s >= sizeof(store_arg) ||
        k < 0 || (size_t)k >= sizeof(key_arg) ||
        w < 0 || (size_t)w >= sizeof(work_arg))
        return -1;
    const char *argv[] = { ZV_VERIFIER_BIN, root_hex, store_arg, key_arg,
                           work_arg, "--require-full-isolation", NULL };
    return zcl_spawn_capture(argv, out, cap, 300000);
}

static int zv_include_case(size_t count)
{
    int failures = 0;
    char base[4096];
    if (!test_mkdtemp(base, sizeof(base), "zv_include")) {
        ZV_CHECK("includes: isolated fixture directory", false);
        return failures;
    }
    char store[4400], key[4400], work[4400];
    snprintf(store, sizeof(store), "%s/store", base);
    snprintf(key, sizeof(key), "%s/verifier.key", base);
    snprintf(work, sizeof(work), "%s/work", base);
    uint8_t package_root[32] = {0}, recipe_root[32] = {0}, release_id[32] = {0};
    bool fixture = zv_include_write_manifest(store, count, package_root) &&
        zv_include_write_recipe(store, count, false, false, recipe_root) &&
        zv_fixture_write_release(store, package_root, recipe_root, release_id) &&
        zv_write_key_file(key, 0x22, 0600) && zv_mkdir_p(work);
    ZV_CHECK("includes: canonical package and recipe publish", fixture);
    if (fixture) {
        char hex[65], out[2048];
        zv_hex_enc(package_root, 32, hex);
        int rc = zv_include_run(hex, store, key, work, out, sizeof(out));
        printf("  zcode_verify: includes count=%zu defines=0 rc=%d out=%s\n",
               count, rc, out);
        struct vcs_package_attest att;
        ZV_CHECK("includes: real verifier signs under full isolation", rc == 0 &&
                 zv_read_only_attestation(store, &att) &&
                 att.isolation == VCS_PACKAGE_ATTEST_ISOLATION_FULL);
        failures += ze_attest_check(store, package_root, recipe_root, release_id);
        ZV_CHECK("includes: verifier removes its work tree", zv_dir_is_empty(work));
    }
    ZV_CHECK("includes: isolated fixture cleanup", test_rm_rf_recursive(base) == 0);
    return failures;
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

struct zv_include_candidate {
    char source[4400];
    char recipe[4500];
    char cache[4400];
    uint8_t root[32];
    uint8_t recipe_root[32];
    uint8_t lock_root[32];
};

static bool zv_include_local_file(const char *root, const char *relative,
                                  const char *content)
{
    char path[4500], parent[4500];
    int n = snprintf(path, sizeof(path), "%s/%s", root, relative);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    memcpy(parent, path, (size_t)n + 1u);
    char *slash = strrchr(parent, '/');
    if (!slash) return false;
    *slash = '\0';
    return zv_mkdir_p(parent) && zv_write_file(path, content, strlen(content), 0400);
}

static bool zv_include_candidate_scan(const char *scan)
{
    bool ok = zv_include_local_file(scan, "src/value.c", zv_include_boundary_source) &&
              zv_include_local_file(scan, "test/test_value.c", zv_include_test);
    for (size_t i = 0; ok && i < VCS_PACKAGE_RECIPE_MAX_PATHS_PER_LIST; i++) {
        char path[64];
        bool last = i + 1u == VCS_PACKAGE_RECIPE_MAX_PATHS_PER_LIST;
        snprintf(path, sizeof(path), "inc%03zu/%s", i,
                 last ? "closure_value.h" : "placeholder.h");
        ok = zv_include_local_file(scan, path, last ? zv_include_header :
            "/* Copyright 2026 Rhett Creighton - Apache License 2.0 */\n");
    }
    return ok;
}

static bool zv_include_candidate_prepare(const char *base, bool insert,
                                         struct zv_include_candidate *candidate)
{
    char scan[4400], objects[4400], recipes[4400], hex[65];
    snprintf(scan, sizeof(scan), "%s/scan", base);
    snprintf(objects, sizeof(objects), "%s/objects", base);
    snprintf(recipes, sizeof(recipes), "%s/recipes", base);
    snprintf(candidate->source, sizeof(candidate->source), "%s/source%s", base,
             insert ? "-shifted" : "");
    snprintf(candidate->cache, sizeof(candidate->cache), "%s/cache", base);
    /* Insert one earlier library unit into the scan. Both original files
     * shift ordinal in the recipe, but their immutable inputs stay put. */
    bool ok = insert ? zv_include_local_file(scan, "src/offset.c",
        "/* Copyright 2026 Rhett Creighton - Apache License 2.0 */\n"
        "#include <closure_value.h>\n"
        "int closure_offset(int x) { return x - CLOSURE_VALUE; }\n")
        : zv_include_candidate_scan(scan);
    uint8_t checked[32];
    ok = ok && zv_mkdir_p(objects) && zv_mkdir_p(candidate->source) &&
         vcs_tree_capture_into(scan, objects, candidate->root) == VCS_OK &&
         vcs_tree_materialize(objects, candidate->root, candidate->source,
                              UINT64_C(1024) * 1024u, 0400) == VCS_OK &&
         vcs_tree_capture_into(candidate->source, objects, checked) == VCS_OK &&
         memcmp(checked, candidate->root, 32) == 0 &&
         zv_fixture_make_dirs(recipes) &&
         zv_include_write_recipe(recipes, VCS_PACKAGE_RECIPE_MAX_PATHS_PER_LIST,
                                  true, insert, candidate->recipe_root);
    zv_hex_enc(candidate->recipe_root, 32, hex);
    int n = snprintf(candidate->recipe, sizeof(candidate->recipe),
                     "%s/recipes/%s", recipes, hex);
    zv_pattern_root(0x66, candidate->lock_root);
    return ok && n >= 0 && (size_t)n < sizeof(candidate->recipe);
}

static int zv_include_candidate_run(const struct zv_include_candidate *candidate,
                                     const char *emit, const char *work,
                                     const char *plan, char *out, size_t cap)
{
    char root[65], lock[65], args[7][4600];
    zv_hex_enc(candidate->root, 32, root);
    zv_hex_enc(candidate->lock_root, 32, lock);
    static const char *const prefixes[] = {
        "--zbuild-package-source=", "--zbuild-package-recipe=", "--emit=",
        "--work=", "--plan=", "--fast-cache=", "--lock-root=",
    };
    const char *values[] = {candidate->source, candidate->recipe, emit,
                            work, plan, plan ? candidate->cache : NULL, lock};
    const char *argv[14] = {ZV_VERIFIER_BIN, root};
    size_t count = 2;
    for (size_t i = 0; i < 7u; i++) {
        if (!values[i]) continue;
        int n = snprintf(args[i], sizeof(args[i]), "%s%s", prefixes[i], values[i]);
        if (n < 0 || (size_t)n >= sizeof(args[i])) return -1;
        argv[count++] = args[i];
    }
    argv[count++] = "--zbuild-package-name=test/includeclosure";
    argv[count++] = "--zbuild-package-profile=quick";
    argv[count++] = "--zbuild-package-max-cpu-seconds=120";
    argv[count++] = "--require-full-isolation";
    argv[count] = NULL;
    return zcl_spawn_capture(argv, out, cap, 300000);
}

static bool zv_include_read_json(const char *path, struct json_value *json)
{
    const size_t cap = 256u * 1024u;
    uint8_t *wire = zcl_malloc(cap, "zv_include.json");
    if (!wire) return false;
    size_t len = 0;
    bool ok = zv_read_file(path, wire, cap, &len) &&
              json_read(json, (const char *)wire, len);
    free(wire);
    return ok;
}

static bool zv_include_argv_complete(const struct json_value *argv, const char *source)
{
    if (!source) return false;
    uint8_t digest[32];
    char hex[65], output[96];
    sha3_256((const uint8_t *)source, strlen(source), digest);
    zv_hex_enc(digest, 32, hex);
    snprintf(output, sizeof(output), "@build/gcc_0_%s_%s.o",
             strncmp(source, "test/", 5u) == 0 ? "test" : "src", hex);
    size_t includes = 0, defines = 0, outputs = 0;
    for (size_t i = 0; i < json_size(argv); i++) {
        const char *arg = json_get_str(json_at(argv, i));
        if (!arg) return false;
        char expected[64];
        if (strncmp(arg, "-I", 2) == 0) {
            snprintf(expected, sizeof(expected), "-I@package/inc%03zu", includes++);
            if (strcmp(arg, expected) != 0) return false;
        } else if (strncmp(arg, "-DCLOSURE_D", 11) == 0) {
            snprintf(expected, sizeof(expected), "-DCLOSURE_D%03zu=1", defines++);
            if (strcmp(arg, expected) != 0) return false;
        } else if (strcmp(arg, "-o") == 0) {
            if (++i >= json_size(argv)) return false;
            const char *path = json_get_str(json_at(argv, i));
            if (!path || strcmp(path, output) != 0) return false;
            outputs++;
        }
    }
    return includes == VCS_PACKAGE_RECIPE_MAX_PATHS_PER_LIST && defines == 64u &&
           outputs == 1u;
}

static bool zv_include_plan_unit(const struct json_value *tu, const char *source)
{
    char hex[65];
    if (!zv_str_is(tu, "source", source) ||
        !zv_include_argv_complete(json_get(tu, "argv"), source)) return false;
    struct sha3_256_ctx ctx;
    uint8_t hash[32];
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)zv_include_header, strlen(zv_include_header));
    sha3_256_finalize(&ctx, hash);
    zv_hex_enc(hash, 32, hex);
    const struct json_value *inputs = json_get(tu, "inputs");
    size_t matches = 0;
    for (size_t i = 0; i < json_size(inputs); i++) {
        const struct json_value *input = json_at(inputs, i);
        if (!zv_str_is(input, "path", "inc255/closure_value.h")) continue;
        if (!zv_str_is(input, "class", "package_internal") ||
            !zv_str_is(input, "sha3", hex) ||
            json_get_int(json_get(input, "bytes")) != (int64_t)strlen(zv_include_header))
            return false;
        matches++;
    }
    return matches == 1u;
}

static bool zv_include_plan_complete(const struct json_value *plan,
                                     const struct zv_include_candidate *candidate,
                                     bool insert)
{
    char hex[65];
    zv_hex_enc(candidate->root, 32, hex);
    if (!zv_str_is(plan, "package_root", hex)) return false;
    zv_hex_enc(candidate->recipe_root, 32, hex);
    if (!zv_str_is(plan, "recipe_root", hex)) return false;
    zv_hex_enc(candidate->lock_root, 32, hex);
    if (!zv_str_is(plan, "lock_root", hex)) return false;
    const struct json_value *tus = json_get(plan, "translation_units");
    return zv_str_is(plan, "schema", "zcl.dep_plan.v1") &&
        json_size(tus) == (insert ? 2u : 1u) &&
        (!insert || zv_include_plan_unit(json_at(tus, 0), "src/offset.c")) &&
        zv_include_plan_unit(json_at(tus, insert ? 1u : 0u), "src/value.c");
}

static bool zv_include_plan_sidecar(const struct json_value *tu,
                                    const struct json_value *sidecar)
{
    const struct json_value *kc = json_get(sidecar, "key_components");
    const char *preproc = json_get_str(json_get(json_get(tu, "preprocessed"), "sha3"));
    if (!preproc || !zv_str_is(kc, "preprocessed_sha3", preproc)) return false;
    const struct json_value *left = json_get(tu, "argv");
    const struct json_value *right = json_get(kc, "argv");
    if (json_size(left) != json_size(right)) return false;
    for (size_t i = 0; i < json_size(left); i++) {
        const char *a = json_get_str(json_at(left, i));
        const char *b = json_get_str(json_at(right, i));
        if (!a || !b || strcmp(a, b) != 0) return false;
    }
    return true;
}

static bool zv_include_cache_contents(const char *object, const char *key,
                                       const uint8_t *wire, size_t len,
                                       struct json_value *json, uint8_t observed[32])
{
    char error[240];
    uint8_t expected[32];
    uint64_t bytes = 0;
    return vcs_fastobj_sidecar_verify(wire, len, key, expected, error, sizeof(error)) &&
        json_read(json, (const char *)wire, len) &&
        zv_sha3_file(object, observed, &bytes) && memcmp(expected, observed, 32) == 0 &&
        bytes > 0 && json_get_int(json_get(json, "object_bytes")) == (int64_t)bytes &&
        zv_str_is(json, "admission", "local_candidate") &&
        zpr_cache_policy_bound(json) &&
        zv_include_argv_complete(json_get(json_get(json, "key_components"), "argv"),
                                 json_get_str(json_get(json, "source")));
}

static bool zv_include_cache_entry(const char *cache, const char *key,
                                    const struct json_value *plan,
                                    uint8_t hashes[3][32], bool seen[3])
{
    char object[4600], side[4600];
    if (!vcs_fastobj_cache_paths(cache, key, object, sizeof(object), side, sizeof(side)))
        return false;
    uint8_t *wire = zcl_malloc(256u * 1024u, "zv_include.sidecar");
    if (!wire) return false;
    size_t len = 0;
    uint8_t observed[32];
    struct json_value json;
    json_init(&json);
    bool ok = zv_read_file(side, wire, 256u * 1024u, &len) &&
        zv_include_cache_contents(object, key, wire, len, &json, observed);
    const struct json_value *tus = json_get(plan, "translation_units");
    size_t slot = zv_str_is(&json, "source", "src/value.c") ? 0u :
                  zv_str_is(&json, "source", "test/test_value.c") ? 1u : 2u;
    size_t index = slot == 0u && json_size(tus) == 2u ? 1u : 0u;
    ok = ok && (slot != 2u || zv_str_is(&json, "source", "src/offset.c")) &&
         !seen[slot] && (slot == 1u || zv_include_plan_sidecar(json_at(tus, index), &json));
    if (ok) {
        seen[slot] = true;
        memcpy(hashes[slot], observed, 32);
    }
    json_free(&json);
    free(wire);
    return ok;
}

static bool zv_include_cache_shard(const char *root, const char *name,
                                    const char *cache, const struct json_value *plan,
                                    uint8_t hashes[3][32], bool seen[3])
{
    char shard[4600];
    int n = snprintf(shard, sizeof(shard), "%s/%s", root, name);
    DIR *entries = n >= 0 && (size_t)n < sizeof(shard) ? opendir(shard) : NULL;
    if (!entries) return false;
    bool ok = true;
    struct dirent *entry;
    while (ok && (entry = readdir(entries)) != NULL) {
        size_t len = strlen(entry->d_name);
        if (len != 67u || strcmp(entry->d_name + 62u, ".json") != 0) continue;
        char key[65];
        memcpy(key, name, 2u);
        memcpy(key + 2u, entry->d_name, 62u);
        key[64] = '\0';
        ok = zv_include_cache_entry(cache, key, plan, hashes, seen);
    }
    if (closedir(entries) != 0) ok = false;
    return ok;
}

static bool zv_include_cache_objects(const char *cache, const struct json_value *plan,
                                      uint8_t hashes[3][32])
{
    char root[4500];
    snprintf(root, sizeof(root), "%s/objects", cache);
    DIR *dirs = opendir(root);
    if (!dirs) return false;
    bool ok = true, seen[3] = {false};
    struct dirent *dir;
    while (ok && (dir = readdir(dirs)) != NULL) {
        if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0) continue;
        if (strlen(dir->d_name) != 2u) { ok = false; break; }
        ok = zv_include_cache_shard(root, dir->d_name, cache, plan, hashes, seen);
    }
    if (closedir(dirs) != 0) ok = false;
    return ok && seen[0] && seen[1] &&
        seen[2] == (json_size(json_get(plan, "translation_units")) == 2u);
}

static bool zv_include_archive(const char *emit, const struct vcs_package_build_receipt *receipt,
                               uint8_t archive[32])
{
    const struct vcs_package_build_output *output =
        zv_output_named(receipt, "lib/libincludeclosure.a");
    char path[4600];
    int n = snprintf(path, sizeof(path), "%s/lib/libincludeclosure.a", emit);
    uint64_t bytes = 0;
    return receipt->output_count == 1u && output &&
        n >= 0 && (size_t)n < sizeof(path) && zv_sha3_file(path, archive, &bytes) &&
        bytes > 0 && bytes == output->bytes && memcmp(archive, output->sha3, 32) == 0;
}

static bool zv_include_candidate_receipt(const char *emit,
                                         const struct zv_include_candidate *candidate,
                                         uint8_t archive[32])
{
    struct vcs_package_build_receipt receipt;
    return zv_read_receipt(emit, &receipt) &&
        receipt.result_class == VCS_PACKAGE_BUILD_RESULT_TEST_PASS &&
        receipt.isolation == VCS_PACKAGE_BUILD_ISOLATION_FULL &&
        receipt.test_ran && receipt.test_exit_code == 0 &&
        memcmp(receipt.package_root, candidate->root, 32) == 0 &&
        memcmp(receipt.recipe_root, candidate->recipe_root, 32) == 0 &&
        memcmp(receipt.lock_root, candidate->lock_root, 32) == 0 &&
        zv_include_archive(emit, &receipt, archive);
}

enum zv_include_phase { ZV_COLD, ZV_WARM, ZV_SHIFTED, ZV_UNCACHED };

struct zv_include_result {
    uint8_t archive[32], objects[3][32];
    unsigned tests;
};

static bool zv_include_cache_counts(const char *out, enum zv_include_phase phase)
{
    const char *stats = strstr(out, "zbuild-package-fast-cache=v1 ");
    if (phase == ZV_UNCACHED) return !stats;
    const char *counts = phase == ZV_COLD ? "hits=0 misses=2 reused_bytes=0" :
                         phase == ZV_WARM ? "hits=2 misses=0 reused_bytes=" :
                                            "hits=2 misses=1 reused_bytes=";
    unsigned long long hits = 0, misses = 0, reused = 0;
    bool parsed = stats && sscanf(stats, "zbuild-package-fast-cache=v1 hits=%llu misses=%llu reused_bytes=%llu",
                                  &hits, &misses, &reused) == 3;
    return parsed && strstr(stats, counts) != NULL && hits == (phase == ZV_COLD ? 0u : 2u) &&
        misses == (phase == ZV_COLD ? 2u : phase == ZV_WARM ? 0u : 1u) &&
        (phase == ZV_COLD ? reused == 0 : reused > 0);
}

static int zv_include_candidate_phase(const char *base,
                                       const struct zv_include_candidate *candidate,
                                       enum zv_include_phase phase, struct zv_include_result *result)
{
    int failures = 0;
    static const char *const names[] = {"cold", "warm", "shifted", "uncached"};
    char emit[4400], work[4400], plan[4400], out[2048] = {0};
    snprintf(emit, sizeof(emit), "%s/emit-%s", base, names[phase]);
    snprintf(work, sizeof(work), "%s/work-%s", base, names[phase]);
    snprintf(plan, sizeof(plan), "%s/plan-%s.json", base, names[phase]);
    bool dirs = zv_mkdir_p(work);
    ZV_CHECK("include cache: isolated work parent", dirs);
    if (!dirs) return failures;
    int rc = zv_include_candidate_run(candidate, emit, work,
        phase == ZV_UNCACHED ? NULL : plan, out, sizeof(out));
    printf("  zcode_verify: include cache %s rc=%d out=%s\n", names[phase], rc, out);
    ZV_CHECK("include cache: exact reuse counts", rc == 0 && zv_include_cache_counts(out, phase));
    const char *tests = strstr(out, " test_processes=");
    ZV_CHECK("include cache: plain compiler tests plus sanitizer run", tests &&
             sscanf(tests, " test_processes=%u", &result->tests) == 1 &&
             (result->tests == 2u || result->tests == 3u));
    ZV_CHECK("include cache: bound TEST_PASS receipt and archive bytes",
             zv_include_candidate_receipt(emit, candidate, result->archive));
    ZV_CHECK("include cache: verifier work cleanup", zv_dir_is_empty(work));
    if (phase == ZV_UNCACHED) return failures;
    struct json_value json;
    json_init(&json);
    bool read = zv_include_read_json(plan, &json);
    ZV_CHECK("include cache: all arguments and exact last header", read &&
             zv_include_plan_complete(&json, candidate, phase == ZV_SHIFTED));
    ZV_CHECK("include cache: verified sidecars and object bytes", read &&
             zv_include_cache_objects(candidate->cache, &json, result->objects));
    json_free(&json);
    return failures;
}

static bool zv_include_same_output(const char *base, const char *name)
{
    char path[4500];
    snprintf(path, sizeof(path), "%s/emit-shifted/%s", base, name);
    FILE *cached = fopen(path, "rb");
    snprintf(path, sizeof(path), "%s/emit-uncached/%s", base, name);
    FILE *plain = fopen(path, "rb");
    bool same = cached && plain;
    while (same) {
        int a = fgetc(cached), b = fgetc(plain);
        same = a == b;
        if (a == EOF) {
            same = same && feof(cached) && feof(plain) && !ferror(cached) && !ferror(plain);
            break;
        }
    }
    if (cached) fclose(cached);
    if (plain) fclose(plain);
    return same;
}

static int zv_include_candidate_case(void)
{
    int failures = 0;
    char base[4096];
    if (!test_mkdtemp(base, sizeof(base), "zv_include_cache")) return 1;
    struct zv_include_candidate candidate = {0};
    bool ready = zv_include_candidate_prepare(base, false, &candidate);
    ZV_CHECK("include cache: independently checked immutable fixture tree", ready);
    if (ready) {
        struct zv_include_result cold = {0}, warm = {0}, shifted = {0}, plain = {0};
        failures += zv_include_candidate_phase(base, &candidate, ZV_COLD, &cold);
        failures += zv_include_candidate_phase(base, &candidate, ZV_WARM, &warm);
        ZV_CHECK("include cache: cold/warm archive and object byte identity",
                 memcmp(cold.archive, warm.archive, 32) == 0 &&
                 memcmp(cold.objects, warm.objects, sizeof(cold.objects)) == 0);
        bool inserted = zv_include_candidate_prepare(base, true, &candidate);
        ZV_CHECK("include cache: earlier library source captured and checked", inserted);
        if (inserted) {
            failures += zv_include_candidate_phase(base, &candidate, ZV_SHIFTED, &shifted);
            failures += zv_include_candidate_phase(base, &candidate, ZV_UNCACHED, &plain);
            ZV_CHECK("include cache: both original objects survive insertion",
                     memcmp(cold.objects, shifted.objects, 2u * 32u) == 0);
            ZV_CHECK("include cache: all test variants retained",
                     cold.tests == warm.tests && cold.tests == shifted.tests &&
                     cold.tests == plain.tests);
            ZV_CHECK("include cache: exact archive and report match uncached build",
                     memcmp(cold.archive, shifted.archive, 32) != 0 &&
                     zv_include_same_output(base, "lib/libincludeclosure.a") &&
                     zv_include_same_output(base, "build-report"));
        }
    }
    ZV_CHECK("include cache: isolated fixture cleanup", test_rm_rf_recursive(base) == 0);
    return failures;
}

static int t_verifier_include_closure(void)
{
    struct stat st;
    if (stat(ZV_VERIFIER_BIN, &st) != 0) {
        fprintf(stderr, "zcode_verify: include closure needs %s\n", ZV_VERIFIER_BIN);
        return 1;
    }
    int failures = zv_include_case(8u);
    failures += zv_include_case(9u);
    failures += zv_include_candidate_case();
    return failures;
}

#if !defined(_WIN32)
/* Controls for zv_rm_rf. Each case builds <base>/target/keep and the symbolic
 * link <base>/link -> target (a relative sibling name, so the link can only
 * resolve to the directory the case just created), runs the remover on the
 * link, and requires the link gone with the directory and the sentinel
 * content intact. The trailing-separator case passes "<base>/link/". The
 * case cleanup unlinks the link first, then removes the sentinel and the
 * two directories with non-recursive calls. */
static const char zv_nofollow_text[] = "keep-me";

static bool zv_nofollow_fixture(const char *target, const char *keep,
                                 const char *link)
{
    if (mkdir(target, 0700) != 0)
        return false;
    FILE *f = fopen(keep, "wb");
    if (!f)
        return false;
    size_t want = sizeof(zv_nofollow_text) - 1;
    bool wrote = fwrite(zv_nofollow_text, 1, want, f) == want;
    if (fclose(f) != 0 || !wrote)
        return false;
    return symlink("target", link) == 0;
}

static bool zv_nofollow_text_intact(const char *keep)
{
    char buf[32];
    FILE *f = fopen(keep, "rb");
    if (!f)
        return false;
    size_t got = fread(buf, 1, sizeof(buf), f);
    bool read_ok = ferror(f) == 0;
    bool closed = fclose(f) == 0;
    size_t want = sizeof(zv_nofollow_text) - 1;
    return read_ok && closed && got == want &&
           memcmp(buf, zv_nofollow_text, want) == 0;
}

static bool zv_nofollow_cleanup(const char *base, const char *target,
                                 const char *keep, const char *link)
{
    struct stat st;
    bool ok = true;
    if (lstat(link, &st) == 0 && unlink(link) != 0)
        ok = false;
    if (unlink(keep) != 0)
        ok = false;
    if (rmdir(target) != 0)
        ok = false;
    if (rmdir(base) != 0)
        ok = false;
    return ok;
}

static bool zv_nofollow_run(bool trailing_sep)
{
    char base[512], target[640], keep[704], link[640], arg[648];
    test_make_tmpdir(base, sizeof(base), "zcode_verify",
                     trailing_sep ? "nofollow_slash" : "nofollow_link");
    snprintf(target, sizeof(target), "%s/target", base);
    snprintf(keep, sizeof(keep), "%s/keep", target);
    snprintf(link, sizeof(link), "%s/link", base);
    snprintf(arg, sizeof(arg), trailing_sep ? "%s/" : "%s", link);

    bool linked = zv_nofollow_fixture(target, keep, link);
    bool removed = false;
    if (linked)
        removed = zv_rm_rf(arg);

    struct stat st;
    bool link_gone = lstat(link, &st) != 0 && errno == ENOENT;
    bool kept = zv_nofollow_text_intact(keep);
    bool target_kept = stat(target, &st) == 0 && S_ISDIR(st.st_mode);
    bool clean = zv_nofollow_cleanup(base, target, keep, link);

    bool ok = linked & removed & link_gone & kept & target_kept & clean;
    if (!ok)
        printf("  zcode_verify: nofollow (%s) linked=%d removed=%d link_gone=%d "
               "kept=%d target_kept=%d clean=%d\n",
               trailing_sep ? "trailing separator" : "plain link", linked,
               removed, link_gone, kept, target_kept, clean);
    return ok;
}

static int zv_nofollow_plain_link(void)
{
    int failures = 0;
    ZV_CHECK("remover unlinks a symbolic link and keeps its target",
          zv_nofollow_run(false));
    return failures;
}

static int zv_nofollow_trailing_sep(void)
{
    int failures = 0;
    ZV_CHECK("remover keeps the target of a symbolic link named with a trailing separator",
          zv_nofollow_run(true));
    return failures;
}
#endif /* !_WIN32 */

int test_zcode_verify(void)
{
    printf("\n=== zcode_verify: external verifier attestations ===\n");
    int failures = 0;
    failures += t_codec();
    failures += zv_pq_attest();
    failures += t_signature();
    failures += t_policy();
    failures += t_quorum();
    failures += t_build_receipt_v2();
    failures += t_reproduce();
    failures += t_command();
    failures += t_attest_import();
    failures += t_attest_offer();
    failures += t_attest_pull();
    failures += t_attest_publish_gate();
    failures += t_work_publish_gate();
    failures += t_task_publish_gate();
    failures += t_verifier_e2e();
    failures += t_verifier_programs();
    failures += t_verifier_include_closure();
#if !defined(_WIN32)
    failures += zv_nofollow_plain_link();
    failures += zv_nofollow_trailing_sep();
#endif
    printf("=== zcode_verify complete: %d failure(s) ===\n", failures);
    return failures;
}
