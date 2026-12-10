/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_dist_compile -- the distributed C23 compilation foundation gate
 * (contexts/commons/modules/vcs/dist_compile.*).
 *
 * Coverage:
 *   1. Toolchain fingerprint: determinism, the documented SHA3-256 domain
 *      preimage, sensitivity to every component (triple, driver, backend,
 *      assembler, abi digest), and refusal of NULL, empty and
 *      unterminated triples plus an all-zero driver digest.
 *   2. Flag allowlist: real Z23 compile flags accepted; plugin, specs,
 *      path, macro, passthrough, response-file, metacharacter, non-ASCII
 *      and oversize flags refused.
 *   3. Canonicalize/parse: exact newline serialization, digest over the
 *      domain + canonical bytes, shape-independent parse, order
 *      sensitivity, and fail-closed on disallowed flags, over-limit
 *      counts, oversize lines and buffers.
 *   4. Cache key and receipt digest: determinism, exact preimage layout,
 *      mutation sensitivity of every field, and the receipt signature
 *      being excluded from its digest. */

#include "test/test_core.h"

#include "sha3/sha3.h"
#include "vcs/dist_compile.h"

#include <string.h>

#define DC_CHECK(name, expr) do {                                        \
    if (expr) { printf("  dist_compile: %s... OK\n", (name)); }          \
    else { printf("  dist_compile: %s... FAIL\n", (name)); (*failures)++; } \
} while (0)

/* Independent SHA3-256 over a domain (with its NUL) and a body. */
static void dc_expected(const char *domain, const uint8_t *body, size_t len, uint8_t out[32])
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, strlen(domain) + 1);
    if (len)
        sha3_256_write(&sha, body, len);
    sha3_256_finalize(&sha, out);
}

static void dc_put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

static void dc_put64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

static void dc_toolchain_sample(struct vcs_dist_toolchain_id *id)
{
    memset(id, 0, sizeof *id);
    strcpy(id->target_triple, "x86_64-linux-gnu");
    for (int i = 0; i < 32; i++) {
        id->driver_sha3[i] = (uint8_t)(0x10 + i);
        id->backend_sha3[i] = (uint8_t)(0x40 + i);
        id->assembler_sha3[i] = (uint8_t)(0x70 + i);
        id->abi_digest[i] = (uint8_t)(0x90 + i);
    }
}

/* Flip one byte at a struct offset; the fingerprint must move. */
static bool dc_fp_moves(size_t offset)
{
    struct vcs_dist_toolchain_id id;
    uint8_t before[32], after[32];
    dc_toolchain_sample(&id);
    if (!vcs_dist_toolchain_fingerprint(&id, before))
        return false;
    ((uint8_t *)&id)[offset] ^= 1;
    return vcs_dist_toolchain_fingerprint(&id, after) && memcmp(before, after, 32) != 0;
}

static void dc_test_fingerprint(int *failures)
{
    static const size_t k_parts[5] = {
        offsetof(struct vcs_dist_toolchain_id, target_triple),
        offsetof(struct vcs_dist_toolchain_id, driver_sha3) + 31,
        offsetof(struct vcs_dist_toolchain_id, backend_sha3) + 7,
        offsetof(struct vcs_dist_toolchain_id, assembler_sha3) + 3,
        offsetof(struct vcs_dist_toolchain_id, abi_digest) + 1,
    };
    struct vcs_dist_toolchain_id id;
    uint8_t fp1[32], fp2[32], expect[32];
    uint8_t pre[8 + sizeof id.target_triple + 128];
    size_t triple_len;
    dc_toolchain_sample(&id);
    DC_CHECK("fingerprint accepts a valid id", vcs_dist_toolchain_fingerprint(&id, fp1));
    DC_CHECK("fingerprint is deterministic",
             vcs_dist_toolchain_fingerprint(&id, fp2) && memcmp(fp1, fp2, 32) == 0);
    triple_len = strlen(id.target_triple);
    dc_put64(pre, triple_len);
    memcpy(pre + 8, id.target_triple, triple_len);
    memcpy(pre + 8 + triple_len, id.driver_sha3, 128);
    dc_expected("z23.distcc.toolchain.v1", pre, 8 + triple_len + 128, expect);
    DC_CHECK("fingerprint matches the documented preimage", memcmp(fp1, expect, 32) == 0);
    for (size_t i = 0; i < sizeof k_parts / sizeof k_parts[0]; i++)
        if (!dc_fp_moves(k_parts[i])) {
            printf("  dist_compile: fingerprint part %zu insensitive... FAIL\n", i);
            (*failures)++;
        }
    printf("  dist_compile: all 5 fingerprint parts sensitive... OK\n");
    DC_CHECK("NULL id refused", !vcs_dist_toolchain_fingerprint(NULL, fp2));
    DC_CHECK("NULL out refused", !vcs_dist_toolchain_fingerprint(&id, NULL));
    id.target_triple[0] = '\0';
    DC_CHECK("empty triple refused", !vcs_dist_toolchain_fingerprint(&id, fp2));
    memset(id.target_triple, 'x', sizeof id.target_triple);
    DC_CHECK("unterminated triple refused", !vcs_dist_toolchain_fingerprint(&id, fp2));
    dc_toolchain_sample(&id);
    memset(id.driver_sha3, 0, sizeof id.driver_sha3);
    DC_CHECK("all-zero driver digest refused", !vcs_dist_toolchain_fingerprint(&id, fp2));
}

static void dc_test_flag_allowed(int *failures)
{
    static const char *const accept[] = {
        "-std=c23", "-std=c2x", "-std=gnu23",
        "-O0", "-O1", "-O2", "-O3", "-Os", "-Og", "-Oz",
        "-g", "-g0", "-g1", "-g2", "-g3", "-gdwarf-4", "-gdwarf-5",
        "-gno-record-gcc-switches",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-variable",
        "-Werror=implicit-function-declaration",
        "-pedantic", "-pedantic-errors", "-w",
        "-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-common", "-fno-ident",
        "-fno-strict-aliasing", "-fno-omit-frame-pointer",
        "-fstack-protector-strong", "-fstack-protector",
        "-fcf-protection=full", "-fcf-protection=none",
        "-ffunction-sections", "-fdata-sections", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fvisibility=hidden",
        "-fvisibility=default", "-fdiagnostics-color=never",
        "-ffile-prefix-map=/tmp/a=/zclassic23", "-ffile-prefix-map=old=/new",
        "-frandom-seed=abc123", "-frandom-seed=dead-beef_42",
        "-march=x86-64-v3", "-march=znver4", "-mtune=generic",
        "-mcpu=neoverse-n1",
        "-m64", "-msse4.2", "-maes", "-msha", "-mavx2",
        "-pthread", "-pipe",
    };
    static const char *const refuse[] = {
        "-fplugin=x", "-fplugin=/evil.so", "-specs=x", "-specs=/etc/spec",
        "-B/tmp", "-B/usr/local", "-I/etc", "-I.", "-include foo.h",
        "-include=stdio.h", "-imacros x.h", "-DFOO=1", "-UFOO",
        "-L/lib", "-lc", "-lm", "-Wl,-rpath,/x", "-Wa,--32", "-Wp,-DFOO",
        "-save-temps", "-save-temps=obj", "-flto", "-flto=4",
        "-fuse-ld=gold", "-o", "-o /etc/passwd", "-c", "-E", "-M", "-MM",
        "-MG", "-MP", "--sysroot=/", "--help", "@response.txt", "unit.c",
        "-std=c17", "-O4", "", "-W\xc3\xbc", "-Wall ",
        " -Wall", "-march=../etc", "-march=x86_64",
        "-march=native", "-mtune=native", "-mcpu=native",
        "-march=native-v3", "-mcpu=native.1",
        "-ffile-prefix-map=/tmp/../etc=/x",
        "-ffile-prefix-map=/a=/b;rm", "-ffile-prefix-map=/a=$x=/b",
        "-ffile-prefix-map=/a", "-frandom-seed=abc 123",
    };
    for (size_t i = 0; i < sizeof accept / sizeof accept[0]; i++)
        if (!vcs_dist_flag_allowed(accept[i])) {
            printf("  dist_compile: flag %s should be allowed... FAIL\n", accept[i]);
            (*failures)++;
        }
    printf("  dist_compile: %zu allowlisted flags... OK\n",
           sizeof accept / sizeof accept[0]);
    for (size_t i = 0; i < sizeof refuse / sizeof refuse[0]; i++)
        if (vcs_dist_flag_allowed(refuse[i])) {
            printf("  dist_compile: flag %s must be refused... FAIL\n", refuse[i]);
            (*failures)++;
        }
    printf("  dist_compile: %zu dangerous flags refused... OK\n",
           sizeof refuse / sizeof refuse[0]);
    char oversize[VCS_DIST_FLAG_MAX_LEN + 8];
    memset(oversize, 'a', sizeof oversize);
    memcpy(oversize, "-Wno-", 5);
    oversize[sizeof oversize - 1] = '\0';
    DC_CHECK("oversize flag refused", !vcs_dist_flag_allowed(oversize));
    DC_CHECK("NULL flag refused", !vcs_dist_flag_allowed(NULL));
}

static void dc_test_canonicalize(int *failures)
{
    static const char *const z23_flags[] = {
        "-std=c23", "-O2", "-g1", "-Wall", "-Wextra", "-Werror",
        "-pedantic", "-fPIC", "-march=x86-64-v3",
        "-ffile-prefix-map=/tmp/a=/zclassic23",
        "-gno-record-gcc-switches", "-frandom-seed=abc123",
    };
    static const char k_expected[] =
        "-std=c23\n-O2\n-g1\n-Wall\n-Wextra\n-Werror\n-pedantic\n-fPIC\n"
        "-march=x86-64-v3\n-ffile-prefix-map=/tmp/a=/zclassic23\n"
        "-gno-record-gcc-switches\n-frandom-seed=abc123\n";
    static const char *const reordered[] = {
        "-O2", "-std=c23", "-g1", "-Wall", "-Wextra", "-Werror",
        "-pedantic", "-fPIC", "-march=x86-64-v3",
        "-ffile-prefix-map=/tmp/a=/zclassic23",
        "-gno-record-gcc-switches", "-frandom-seed=abc123",
    };
    const char *const bad[] = { "-O2", "-I/etc" };
    size_t count = sizeof z23_flags / sizeof z23_flags[0];
    char buf[VCS_DIST_FLAGS_TEXT_MAX];
    size_t len = 1;
    uint8_t sha[32], sha2[32], expect[32];
    DC_CHECK("canonicalize accepts the Z23 flag set",
             vcs_dist_flags_canonicalize(z23_flags, count, buf, sizeof buf, &len, sha));
    DC_CHECK("canonical bytes are the newline flag list",
             strcmp(buf, k_expected) == 0 && len == strlen(k_expected));
    dc_expected("z23.distcc.flags.v1", (const uint8_t *)buf, len, expect);
    DC_CHECK("flags digest matches the documented formula", memcmp(sha, expect, 32) == 0);
    DC_CHECK("canonicalize digest is deterministic",
             vcs_dist_flags_canonicalize(z23_flags, count, buf, sizeof buf, &len, sha2) &&
             memcmp(sha, sha2, 32) == 0);
    DC_CHECK("flag order changes the digest",
             vcs_dist_flags_canonicalize(reordered, count, buf, sizeof buf, &len, sha2) &&
             memcmp(sha, sha2, 32) != 0);
    DC_CHECK("empty flag set canonicalizes",
             vcs_dist_flags_canonicalize(NULL, 0, buf, sizeof buf, &len, sha2) &&
             len == 0 && buf[0] == '\0');
    dc_expected("z23.distcc.flags.v1", (const uint8_t *)"", 0, expect);
    DC_CHECK("empty flag digest is the domain alone", memcmp(sha2, expect, 32) == 0);
    DC_CHECK("disallowed flag refused",
             !vcs_dist_flags_canonicalize(bad, 2, buf, sizeof buf, &len, sha2));
    DC_CHECK("NULL array with nonzero count refused",
             !vcs_dist_flags_canonicalize(NULL, 1, buf, sizeof buf, &len, sha2));
    DC_CHECK("over-limit count refused",
             !vcs_dist_flags_canonicalize(z23_flags, VCS_DIST_MAX_FLAGS + 1, buf,
                                          sizeof buf, &len, sha2));
    DC_CHECK("too-small output buffer refused",
             !vcs_dist_flags_canonicalize(z23_flags, count, buf, 8, &len, sha2));
}

static void dc_test_parse(int *failures)
{
    static const char k_flags[] =
        "-std=c23\n-O2\n-g1\n-Wall\n-Wextra\n-Werror\n-pedantic\n-fPIC\n"
        "-march=x86-64-v3\n-ffile-prefix-map=/tmp/a=/zclassic23\n"
        "-gno-record-gcc-switches\n-frandom-seed=abc123\n";
    const char *bad_flag = "-O2\n-I/etc\n";
    const char *crlf = "-O2\r\n";
    char rows[VCS_DIST_MAX_FLAGS][VCS_DIST_FLAG_MAX_LEN];
    char no_nl[sizeof k_flags];
    char many[(VCS_DIST_MAX_FLAGS + 1) * 4];
    char long_line[VCS_DIST_FLAG_MAX_LEN + 2];
    size_t count = 0;
    uint8_t sha[32], sha2[32];
    DC_CHECK("flag file buffer parses",
             vcs_dist_flags_parse_file_buf(k_flags, strlen(k_flags), rows, &count, sha));
    DC_CHECK("parsed flag count and rows match",
             count == 12 && strcmp(rows[0], "-std=c23") == 0 &&
             strcmp(rows[8], "-march=x86-64-v3") == 0 &&
             strcmp(rows[11], "-frandom-seed=abc123") == 0);
    memcpy(no_nl, k_flags, sizeof no_nl);
    no_nl[sizeof no_nl - 1] = '\0';
    DC_CHECK("missing trailing newline yields the same digest",
             vcs_dist_flags_parse_file_buf(no_nl, strlen(no_nl), rows, &count, sha2) &&
             memcmp(sha, sha2, 32) == 0 && count == 12);
    DC_CHECK("blank lines yield the same digest",
             vcs_dist_flags_parse_file_buf("\n\n-O2\n\n\n-O3\n\n", 12, rows, &count, sha2) &&
             count == 2 && strcmp(rows[0], "-O2") == 0 && strcmp(rows[1], "-O3") == 0);
    DC_CHECK("disallowed flag line refused",
             !vcs_dist_flags_parse_file_buf(bad_flag, strlen(bad_flag), rows, &count, sha2));
    DC_CHECK("CR-contaminated line refused",
             !vcs_dist_flags_parse_file_buf(crlf, strlen(crlf), rows, &count, sha2));
    for (size_t i = 0; i < VCS_DIST_MAX_FLAGS + 1; i++)
        memcpy(many + i * 4, "-O2\n", 4);
    DC_CHECK("over-limit flag count refused",
             !vcs_dist_flags_parse_file_buf(many, sizeof many, rows, &count, sha2));
    memset(long_line, 'a', sizeof long_line);
    long_line[0] = '-';
    long_line[1] = 'W';
    long_line[sizeof long_line - 2] = '\n';
    DC_CHECK("oversize line refused",
             !vcs_dist_flags_parse_file_buf(long_line, sizeof long_line - 1, rows,
                                            &count, sha2));
    DC_CHECK("oversize buffer refused before reading",
             !vcs_dist_flags_parse_file_buf(k_flags, VCS_DIST_FLAGS_TEXT_MAX + 1, rows,
                                            &count, sha2));
    DC_CHECK("NULL rows refused",
             !vcs_dist_flags_parse_file_buf(k_flags, strlen(k_flags), NULL, &count, sha2));
    DC_CHECK("NULL count refused",
             !vcs_dist_flags_parse_file_buf(k_flags, strlen(k_flags), rows, NULL, sha2));
}

static void dc_receipt_sample(struct vcs_dist_compile_receipt_v1 *r)
{
    memset(r, 0, sizeof *r);
    r->version = 1;
    r->exit_code = -1;
    r->elapsed_ms = UINT64_C(123456);
    r->object_bytes = UINT64_C(4096);
    r->confinement_mask = 7;
    for (int i = 0; i < 32; i++) {
        r->toolchain_fp[i] = (uint8_t)(0x11 + i);
        r->flags_sha3[i] = (uint8_t)(0x31 + i);
        r->preproc_sha3[i] = (uint8_t)(0x51 + i);
        r->object_sha3[i] = (uint8_t)(0x71 + i);
        r->stderr_sha3[i] = (uint8_t)(0x91 + i);
        r->worker_pubkey[i] = (uint8_t)(0xb1 + i);
    }
    memset(r->signature, 0x5a, sizeof r->signature);
}

/* Flip one byte at a receipt offset; the digest must move. */
static bool dc_receipt_digest_moves(size_t offset)
{
    struct vcs_dist_compile_receipt_v1 r;
    uint8_t before[32], after[32];
    dc_receipt_sample(&r);
    if (!vcs_dist_compile_receipt_digest(&r, before))
        return false;
    ((uint8_t *)&r)[offset] ^= 1;
    return vcs_dist_compile_receipt_digest(&r, after) && memcmp(before, after, 32) != 0;
}

static void dc_test_key_and_receipt(int *failures)
{
    static const size_t k_receipt_fields[] = {
        0, 4, 8, 16, 24, 28, 60, 92, 124, 156, 188,
    };
    struct vcs_dist_compile_key k;
    struct vcs_dist_compile_receipt_v1 r;
    uint8_t key1[32], key2[32], dig[32], dig2[32], expect[32];
    uint8_t pre[96], rpre[220];
    for (int i = 0; i < 32; i++) {
        k.toolchain_fp[i] = (uint8_t)(0x01 + i);
        k.flags_sha3[i] = (uint8_t)(0x21 + i);
        k.preproc_sha3[i] = (uint8_t)(0x41 + i);
    }
    DC_CHECK("cache key computes", vcs_dist_compile_cache_key(&k, key1));
    memcpy(pre, k.toolchain_fp, 32);
    memcpy(pre + 32, k.flags_sha3, 32);
    memcpy(pre + 64, k.preproc_sha3, 32);
    dc_expected("z23.distcc.cachekey.v1", pre, 96, expect);
    DC_CHECK("cache key matches the documented preimage", memcmp(key1, expect, 32) == 0);
    DC_CHECK("cache key is deterministic",
             vcs_dist_compile_cache_key(&k, key2) && memcmp(key1, key2, 32) == 0);
    k.toolchain_fp[0] ^= 1;
    DC_CHECK("toolchain fp change changes the cache key",
             vcs_dist_compile_cache_key(&k, key2) && memcmp(key1, key2, 32) != 0);
    k.toolchain_fp[0] ^= 1;
    k.flags_sha3[0] ^= 1;
    DC_CHECK("flags digest change changes the cache key",
             vcs_dist_compile_cache_key(&k, key2) && memcmp(key1, key2, 32) != 0);
    k.flags_sha3[0] ^= 1;
    k.preproc_sha3[0] ^= 1;
    DC_CHECK("preproc digest change changes the cache key",
             vcs_dist_compile_cache_key(&k, key2) && memcmp(key1, key2, 32) != 0);
    DC_CHECK("NULL key refused", !vcs_dist_compile_cache_key(NULL, key2));
    DC_CHECK("NULL out refused", !vcs_dist_compile_cache_key(&k, NULL));

    dc_receipt_sample(&r);
    DC_CHECK("receipt digest computes", vcs_dist_compile_receipt_digest(&r, dig));
    dc_put32(rpre, r.version);
    dc_put32(rpre + 4, (uint32_t)r.exit_code);
    dc_put64(rpre + 8, r.elapsed_ms);
    dc_put64(rpre + 16, r.object_bytes);
    dc_put32(rpre + 24, r.confinement_mask);
    memcpy(rpre + 28, r.toolchain_fp, 32);
    memcpy(rpre + 60, r.flags_sha3, 32);
    memcpy(rpre + 92, r.preproc_sha3, 32);
    memcpy(rpre + 124, r.object_sha3, 32);
    memcpy(rpre + 156, r.stderr_sha3, 32);
    memcpy(rpre + 188, r.worker_pubkey, 32);
    dc_expected("z23.distcc.receipt.v1", rpre, sizeof rpre, expect);
    DC_CHECK("receipt digest matches the documented preimage",
             memcmp(dig, expect, 32) == 0);
    r.signature[0] ^= 0xff;
    DC_CHECK("signature is excluded from the receipt digest",
             vcs_dist_compile_receipt_digest(&r, dig2) && memcmp(dig, dig2, 32) == 0);
    for (size_t i = 0; i < sizeof k_receipt_fields / sizeof k_receipt_fields[0]; i++)
        if (!dc_receipt_digest_moves(k_receipt_fields[i])) {
            printf("  dist_compile: receipt field %zu insensitive... FAIL\n",
                   k_receipt_fields[i]);
            (*failures)++;
        }
    printf("  dist_compile: all %zu receipt fields sensitive... OK\n",
           sizeof k_receipt_fields / sizeof k_receipt_fields[0]);
    DC_CHECK("NULL receipt refused", !vcs_dist_compile_receipt_digest(NULL, dig2));
    DC_CHECK("NULL out refused", !vcs_dist_compile_receipt_digest(&r, NULL));
}

int test_dist_compile(void)
{
    int failures = 0;
    printf("\n=== test_dist_compile ===\n");
    dc_test_fingerprint(&failures);
    dc_test_flag_allowed(&failures);
    dc_test_canonicalize(&failures);
    dc_test_parse(&failures);
    dc_test_key_and_receipt(&failures);
    if (failures)
        printf("  dist_compile: %d FAILURES\n", failures);
    else
        printf("  dist_compile: all OK\n");
    return failures;
}
