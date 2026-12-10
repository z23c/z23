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

#if !defined(_WIN32)
#include "config/mesh_distcc.h"
#include "util/spawn.h"
#include "vcs/dist_compile_wire.h"

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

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

#if !defined(_WIN32)
struct dc_zcc_fixture {
    char dir[96], sock[108], src[128], obj[128], dep[128], wrapper[128];
    char count[128], pp[128], worker_obj[128], cache_log[128];
    bool explicit_target, edit_on_rpc;
};

static const char dc_zcc_source[] =
    "#include \"unit.h\"\n#line 17\n"
    "int f(int v) { return v + fixture_value; }\n";
static const char dc_zcc_edited_source[] =
    "#include \"unit.h\"\n#line 17\n"
    "int f(int v) { return v - fixture_value; }\n";

static bool dc_zcc_write(const char *path, const void *bytes, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(bytes, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

static size_t dc_zcc_read(const char *path, void *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    size_t len = fread(buf, 1, cap, f);
    bool full = feof(f) && !ferror(f);
    return fclose(f) == 0 && full ? len : 0;
}

static bool dc_zcc_fixture_init(struct dc_zcc_fixture *fx)
{
    static const char header[] = "enum { fixture_value = 4 };\n";
    static const char wrapper[] =
        "#!/bin/sh\n"
        "for arg do\n"
        "    if [ \"$arg\" = -E ]; then\n"
        "        printf E >> \"$ZCC_TEST_PP_COUNT\" || exit 1\n"
        "        break\n"
        "    fi\n"
        "done\n"
        "exec cc \"$@\"\n";
    char inc[128];
    test_make_tmpdir(fx->dir, sizeof(fx->dir), "dist_compile", "zcc");
    snprintf(fx->sock, sizeof(fx->sock), "%s/ipc", fx->dir);
    snprintf(fx->src, sizeof(fx->src), "%s/unit.c", fx->dir);
    const char *stem = fx->explicit_target ? "unit" : "a b";
    snprintf(fx->obj, sizeof(fx->obj), "%s/%s.o", fx->dir, stem);
    snprintf(fx->dep, sizeof(fx->dep), "%s/%s.d", fx->dir, stem);
    snprintf(fx->wrapper, sizeof(fx->wrapper), "%s/count-cc", fx->dir);
    snprintf(fx->count, sizeof(fx->count), "%s/pp-count", fx->dir);
    snprintf(fx->pp, sizeof(fx->pp), "%s/unit.i", fx->dir);
    snprintf(fx->worker_obj, sizeof(fx->worker_obj), "%s/worker.o", fx->dir);
    snprintf(fx->cache_log, sizeof(fx->cache_log), "%s/zcc.log", fx->dir);
    snprintf(inc, sizeof(inc), "%s/unit.h", fx->dir);
    return dc_zcc_write(fx->src, dc_zcc_source, sizeof(dc_zcc_source) - 1u) &&
           dc_zcc_write(inc, header, sizeof(header) - 1u) &&
           dc_zcc_write(fx->wrapper, wrapper, sizeof(wrapper) - 1u) &&
           chmod(fx->wrapper, 0700) == 0;
}

static bool dc_zcc_compile_payload(const struct vcs_dist_wire_req *req,
                                    uint8_t **out, size_t *len, void *opaque)
{
    const struct dc_zcc_fixture *fx = opaque;
    static const char flags[] = "-std=c23\n-O1\n-g\n";
    if (req->flags_len != sizeof(flags) - 1u ||
        memcmp(req->flags_bytes, flags, sizeof(flags) - 1u) != 0 ||
        !dc_zcc_write(fx->pp, req->preproc_bytes, req->preproc_len))
        return false;
    const char *const argv[] = { "cc", "-std=c23", "-O1", "-g", "-x",
        "cpp-output", "-c", fx->pp, "-o", fx->worker_obj, NULL };
    char log[1024];
    if (zcl_spawn_capture(argv, log, sizeof(log), 5000) != 0)
        return false;
    uint8_t obj[16384];
    size_t obj_len = dc_zcc_read(fx->worker_obj, obj, sizeof(obj));
    if (!obj_len)
        return false;
    struct vcs_dist_wire_resp resp = {
        .version = VCS_DIST_WIRE_VERSION, .status = VCS_DIST_STATUS_OK,
        .obj_bytes = obj, .obj_len = (uint32_t)obj_len,
    };
    size_t cap = vcs_dist_wire_resp_encoded_size(resp.obj_len, 0u);
    uint8_t *wire = malloc(cap);
    if (!wire)
        return false;
    if (!vcs_dist_wire_resp_encode(&resp, wire, cap, len)) {
        free(wire);
        return false;
    }
    *out = wire;
    return true;
}

static bool dc_zcc_fail_payload(const struct vcs_dist_wire_req *req,
                                 uint8_t **out, size_t *len, void *opaque)
{
    const struct dc_zcc_fixture *fx = opaque;
    (void)out;
    (void)len;
    /* The client already captured its key when the server receives the RPC. */
    if (fx->edit_on_rpc &&
        !dc_zcc_write(fx->src, dc_zcc_edited_source, sizeof(dc_zcc_edited_source) - 1u))
        return false;
    (void)dc_zcc_write(fx->pp, req->preproc_bytes, req->preproc_len);
    return false;
}

static bool dc_zcc_run(const struct dc_zcc_fixture *fx, const char *cache,
                       bool distcc, const char *expected_route, size_t expected_count)
{
    char cache_env[160], count_env[160], sock_env[160], log_env[160];
    char log[4096] = { 0 }, count[8];
    snprintf(cache_env, sizeof(cache_env), "ZCC_DIR=%s/%s", fx->dir,
             cache ? cache : "direct");
    snprintf(count_env, sizeof(count_env), "ZCC_TEST_PP_COUNT=%s", fx->count);
    snprintf(sock_env, sizeof(sock_env), "ZCL_DISTCC_SOCK=%s", fx->sock);
    snprintf(log_env, sizeof(log_env), "ZCC_LOG=%s", fx->cache_log);
    const char *const env[] = { "env", "-u", "ZCC_VERIFIED", "-u", "ZCC_DISABLE",
        "-u", "ZCC_AUDIT", "-u", "DEPENDENCIES_OUTPUT", "-u", "SUNPRO_DEPENDENCIES",
        cache_env, count_env, sock_env, log_env, "ZCL_DISTCC_VERBOSE=1",
        distcc ? "ZCL_DISTCC=1" : "ZCL_DISTCC=0" };
    const char *argv[40];
    memcpy(argv, env, sizeof(env));
    size_t argc = sizeof(env) / sizeof(env[0]);
    if (cache) {
        argv[argc++] = "build/bin/zcc";
        argv[argc++] = fx->wrapper;
    } else {
        argv[argc++] = "cc";
    }
    const char *const flags[] = { "-std=c23", "-O1", "-g",
        fx->explicit_target ? "-MMD" : "-MD", "-MP", "-c", fx->src, "-o", fx->obj };
    memcpy(&argv[argc], flags, sizeof(flags));
    argc += sizeof(flags) / sizeof(flags[0]);
    if (fx->explicit_target) {
        argv[argc++] = "-MQ";
        argv[argc++] = "explicit-target.o";
        argv[argc++] = "-MF";
        argv[argc++] = fx->dep;
    }
    argv[argc] = NULL;
    struct zcl_spawn_binary_observation obs;
    if (!dc_zcc_write(fx->count, "", 0) ||
        !zcl_result_is_ok(zcl_spawn_capture_binary_merged(
            argv, log, sizeof(log) - 1u, 15000, &obs)))
        return false;
    size_t n = dc_zcc_read(fx->count, count, sizeof(count));
    const char *route = strstr(log, "distcc remote ok") ? "remote" :
                        strstr(log, "distcc fallback local") ? "fallback" : "local";
    if (n != expected_count || strcmp(route, expected_route) != 0) {
        printf("    zcc -E invocations=%zu, output=%s\n", n, log);
        return false;
    }
    return true;
}

struct dc_zcc_artifacts {
    uint8_t obj[16384];
    char dep[2048];
    size_t obj_len, dep_len;
};

static bool dc_zcc_read_artifacts(const struct dc_zcc_fixture *fx,
                                  struct dc_zcc_artifacts *out)
{
    out->obj_len = dc_zcc_read(fx->obj, out->obj, sizeof(out->obj));
    out->dep_len = dc_zcc_read(fx->dep, out->dep, sizeof(out->dep));
    return out->obj_len > 0 && out->dep_len > 0;
}

static bool dc_zcc_matches(const struct dc_zcc_fixture *fx,
                           const struct dc_zcc_artifacts *expected)
{
    struct dc_zcc_artifacts actual;
    return dc_zcc_read_artifacts(fx, &actual) &&
           actual.obj_len == expected->obj_len && actual.dep_len == expected->dep_len &&
           memcmp(actual.obj, expected->obj, actual.obj_len) == 0 &&
           memcmp(actual.dep, expected->dep, actual.dep_len) == 0;
}

static bool dc_zcc_reference(const struct dc_zcc_fixture *fx,
                             struct dc_zcc_artifacts *out)
{
    return dc_zcc_run(fx, NULL, false, "local", 0u) &&
           dc_zcc_read_artifacts(fx, out) && unlink(fx->obj) == 0 &&
           unlink(fx->dep) == 0;
}

static bool dc_zcc_logged(const struct dc_zcc_fixture *fx, const char *message)
{
    char log[4096] = { 0 };
    return dc_zcc_read(fx->cache_log, log, sizeof(log) - 1u) > 0 &&
           strstr(log, message) != NULL;
}

static int dc_test_zcc_single_preprocess(bool explicit_target)
{
    int failures = 0;
    struct dc_zcc_fixture fx = { .explicit_target = explicit_target };
    bool ipc = false;
    TEST(explicit_target ?
         "zcc: cold distcc preserves an explicit -MQ target with one -E" :
         "zcc: cold distcc quotes an implicit -MD target with a space and uses one -E") {
        ASSERT(dc_zcc_fixture_init(&fx));
        struct dc_zcc_artifacts direct;
        ASSERT(dc_zcc_reference(&fx, &direct));
        ASSERT(dc_zcc_run(&fx, "local", false, "local", 2u));
        ASSERT(unlink(fx.obj) == 0 && unlink(fx.dep) == 0);
        ipc = mesh_distcc_ipc_start(fx.sock, dc_zcc_compile_payload, &fx);
        ASSERT(ipc);
        ASSERT(dc_zcc_run(&fx, "remote", true, "remote", 1u));
        ASSERT(dc_zcc_matches(&fx, &direct));
        ASSERT(unlink(fx.obj) == 0 && unlink(fx.dep) == 0);
        ASSERT(unlink(fx.cache_log) == 0);
        ASSERT(dc_zcc_run(&fx, "local", true, "local", 1u));
        ASSERT(dc_zcc_logged(&fx, "level 2 (content)"));
        ASSERT(dc_zcc_matches(&fx, &direct));
        PASS();
    }
_test_next:
    if (ipc)
        mesh_distcc_ipc_stop();
    if (fx.dir[0])
        test_rm_rf_recursive(fx.dir);
    return failures;
}

static bool dc_zcc_fallback_replay(const struct dc_zcc_fixture *fx,
                                   const struct dc_zcc_artifacts *original)
{
    if (fx->edit_on_rpc &&
        !dc_zcc_write(fx->src, dc_zcc_source, sizeof(dc_zcc_source) - 1u))
        return false;
    size_t expected_count = fx->edit_on_rpc ? 2u : 1u;
    const char *outcome = fx->edit_on_rpc ? "compiled and stored" : "level 2 (content)";
    return unlink(fx->obj) == 0 && unlink(fx->dep) == 0 &&
           unlink(fx->cache_log) == 0 &&
           dc_zcc_run(fx, "fallback", false, "local", expected_count) &&
           dc_zcc_logged(fx, outcome) && dc_zcc_matches(fx, original);
}

static int dc_test_zcc_fallback(bool edit_on_rpc)
{
    int failures = 0;
    struct dc_zcc_fixture fx = { .edit_on_rpc = edit_on_rpc };
    bool ipc = false;
    TEST(edit_on_rpc ?
         "zcc: RPC failure after a source edit refuses to cache under the old key" :
         "zcc: RPC failure falls back locally, revalidates, and caches stable output") {
        ASSERT(dc_zcc_fixture_init(&fx));
        struct dc_zcc_artifacts original, fallback;
        ASSERT(dc_zcc_reference(&fx, &original));
        ipc = mesh_distcc_ipc_start(fx.sock, dc_zcc_fail_payload, &fx);
        ASSERT(ipc);
        ASSERT(dc_zcc_run(&fx, "fallback", true, "fallback", 2u));
        char payload[4096];
        ASSERT(dc_zcc_read(fx.pp, payload, sizeof(payload)) > 0);
        char scratch[128];
        snprintf(scratch, sizeof(scratch), "%s/fallback/tmp", fx.dir);
        ASSERT(rmdir(scratch) == 0);
        ASSERT(dc_zcc_logged(&fx, edit_on_rpc ? "compiled; inputs changed during compilation" :
                             "compiled and stored"));
        ASSERT(dc_zcc_read_artifacts(&fx, &fallback));
        ASSERT(dc_zcc_run(&fx, NULL, false, "local", 0u));
        ASSERT(dc_zcc_matches(&fx, &fallback));
        ASSERT(dc_zcc_fallback_replay(&fx, &original));
        PASS();
    }
_test_next:
    if (ipc)
        mesh_distcc_ipc_stop();
    if (fx.dir[0])
        test_rm_rf_recursive(fx.dir);
    return failures;
}
#endif

int test_dist_compile(void)
{
    int failures = 0;
    printf("\n=== test_dist_compile ===\n");
    dc_test_fingerprint(&failures);
    dc_test_flag_allowed(&failures);
    dc_test_canonicalize(&failures);
    dc_test_parse(&failures);
    dc_test_key_and_receipt(&failures);
#if !defined(_WIN32)
    failures += dc_test_zcc_single_preprocess(true);
    failures += dc_test_zcc_single_preprocess(false);
    failures += dc_test_zcc_fallback(false);
    failures += dc_test_zcc_fallback(true);
#endif
    if (failures)
        printf("  dist_compile: %d FAILURES\n", failures);
    else
        printf("  dist_compile: all OK\n");
    return failures;
}
