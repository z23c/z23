/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable checks for single-pass fused SHA3-256 verification
 * in block_index_loader (Slice 29): memoization, trailer hashing and
 * tamper rejection, row tamper rollback preserving resident nodes, header
 * size mismatch refusal before hashing, legacy ZCLI bypass, and TOCTOU
 * refusal via bii_fused_test_before_finish. */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "test/test_core.h"
#include "services/block_index_loader.h"
#include "services/block_index_integrity.h"
#include "storage/sha3_sidecar_io.h"
#include "../../../engine/services/src/block_index_flat_internal.h"
#include "crypto/sha3.h"
#include "validation/main_state.h"
#include "chain/chain.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void bif_check(int *failures, const char *name, bool ok)
{
    printf("bil fused: %s... %s\n", name, ok ? "OK" : "FAIL");
    if (!ok)
        (*failures)++;
}

static struct uint256 bif_hash(int h, uint8_t tag)
{
    struct uint256 out;
    memset(&out, 0, sizeof(out));
    out.data[0] = (uint8_t)(h & 0xFF);
    out.data[1] = (uint8_t)((h >> 8) & 0xFF);
    out.data[2] = (uint8_t)((h >> 16) & 0xFF);
    out.data[3] = tag;
    return out;
}

static struct block_index_flat bif_row(int32_t height,
                                       const struct uint256 *hash,
                                       const struct uint256 *prev)
{
    struct block_index_flat r;
    memset(&r, 0, sizeof(r));
    memcpy(r.hash, hash->data, 32);
    if (prev)
        memcpy(r.prev_hash, prev->data, 32);
    r.height = height;
    r.n_bits = 0x1f07ffffu;
    r.n_time = 1000000u + (uint32_t)height * 150u;
    r.n_version = 4;
    r.n_status = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    r.n_tx = 1;
    return r;
}

struct bif_emit_ctx {
    const struct block_index_flat *rows;
    uint32_t count;
    const uint8_t *trailer;
    size_t trailer_len;
};

static bool bif_emit_payload(FILE *f, void *vctx, uint64_t *out_size,
                             uint8_t out_sha3[32])
{
    const struct bif_emit_ctx *ctx = vctx;
    uint32_t hdr[2] = {0x5A434C49u, ctx->count};
    size_t row_bytes = (size_t)ctx->count * sizeof(*ctx->rows);
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    if (fwrite(hdr, sizeof(hdr), 1, f) != 1 ||
        fwrite(ctx->rows, 1, row_bytes, f) != row_bytes)
        return false;
    sha3_256_write(&h, (const uint8_t *)hdr, sizeof(hdr));
    sha3_256_write(&h, (const uint8_t *)ctx->rows, row_bytes);
    if (ctx->trailer_len > 0) {
        if (fwrite(ctx->trailer, 1, ctx->trailer_len, f) != ctx->trailer_len)
            return false;
        sha3_256_write(&h, ctx->trailer, ctx->trailer_len);
    }
    sha3_256_finalize(&h, out_sha3);
    *out_size = sizeof(hdr) + (uint64_t)row_bytes + (uint64_t)ctx->trailer_len;
    return true;
}

static void bif_build_rows(struct block_index_flat *rows, int n, uint8_t tag)
{
    struct uint256 prev = {0};
    for (int i = 0; i < n; i++) {
        struct uint256 cur = bif_hash(i, tag);
        rows[i] = bif_row(i, &cur, i > 0 ? &prev : NULL);
        prev = cur;
    }
}

static struct zcl_result bif_flip_byte(const char *path, long offset)
{
    FILE *f = fopen(path, "r+b");
    if (!f)
        return ZCL_ERR(-1, "bif_flip_byte: fopen failed");
    if (fseek(f, offset, SEEK_SET) != 0) {
        fclose(f);
        return ZCL_ERR(-2, "bif_flip_byte: fseek failed");
    }
    int c = fgetc(f);
    if (c == EOF || fseek(f, offset, SEEK_SET) != 0 ||
        fputc(c ^ 0x55, f) == EOF) {
        fclose(f);
        return ZCL_ERR(-3, "bif_flip_byte: rewrite failed");
    }
    fclose(f);
    return ZCL_OK;
}

static void bif_assert_refused_clean(int *failures, const char *label,
                                     const char *dir, const struct main_state *ms,
                                     struct zcl_result lr, int want_code,
                                     size_t want_size)
{
    struct block_index_flat_identity ident = {0};
    struct block_index_flat_cold_span span = {0};
    struct zcl_result memo = bii_verified_body_current(dir, NULL);
    bool have_id = block_index_flat_verified_identity(dir, &ident);
    bool have_span = block_index_flat_cold_span_view(ms, &span);
    bif_check(failures, label,
              !lr.ok && lr.code == want_code &&
              ms->map_block_index.size == want_size &&
              !memo.ok && !have_id && !have_span);
}

/* 1. Single-pass load bumps hash count by 1, subsequent bii_verify hits memo
 *    (count unchanged, BII_OK), and flat verified identity is populated. */
static int bif_success_and_memo_case(void)
{
    int failures = 0;
    char dir[512];
    if (!test_mkdtemp(dir, sizeof(dir), "bif_ok")) {
        bif_check(&failures, "success case tmpdir", false);
        return failures;
    }
    enum { N = 12 };
    struct block_index_flat rows[N];
    bif_build_rows(rows, N, 0xAA);
    struct bif_emit_ctx emit = {.rows = rows, .count = N};
    struct zcl_result wr = bii_write_embedded(dir, bif_emit_payload, &emit);
    bii_verified_body_forget();

    uint64_t h0 = bii_full_hash_count();
    struct main_state ms;
    main_state_init(&ms);
    struct zcl_result lr = wr.ok ? load_block_index_flat(dir, &ms) : wr;
    uint64_t h1 = bii_full_hash_count();
    enum bii_verdict v = bii_verify(dir, NULL, NULL, NULL, 0);
    uint64_t h2 = bii_full_hash_count();
    struct block_index_flat_identity ident = {0};
    bool have_id = block_index_flat_verified_identity(dir, &ident);

    bif_check(&failures, "valid embedded load hashes once and verifies via memo",
              wr.ok && lr.ok && ms.map_block_index.size == N &&
              h1 == h0 + 1 && v == BII_OK && h2 == h1 &&
              have_id && ident.row_count == N &&
              ident.payload_size == 8u + (uint64_t)N * sizeof(rows[0]));

    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* 2. 7-byte trailer covered by body_size/body_sha3 loads and memoizes;
 *    flipping 1 trailer byte fails with -13, map unchanged, no memo/identity/span. */
static int bif_trailer_case(void)
{
    int failures = 0;
    char dir[512], path[640];
    if (!test_mkdtemp(dir, sizeof(dir), "bif_tr")) {
        bif_check(&failures, "trailer case tmpdir", false);
        return failures;
    }
    snprintf(path, sizeof(path), "%s/block_index.bin", dir);

    enum { N = 6 };
    struct block_index_flat rows[N];
    bif_build_rows(rows, N, 0xAB);
    static const uint8_t trailer[7] = {'T', 'R', 'A', 'I', 'L', '!', 0x42};
    struct bif_emit_ctx emit = {
        .rows = rows, .count = N, .trailer = trailer, .trailer_len = sizeof(trailer)
    };
    struct zcl_result wr = bii_write_embedded(dir, bif_emit_payload, &emit);
    bii_verified_body_forget();

    uint64_t h0 = bii_full_hash_count();
    struct main_state ms;
    main_state_init(&ms);
    struct zcl_result lr = wr.ok ? load_block_index_flat(dir, &ms) : wr;
    uint64_t h1 = bii_full_hash_count();
    struct zcl_result memo = bii_verified_body_current(dir, NULL);
    struct block_index_flat_identity ident = {0};
    bool have_id = block_index_flat_verified_identity(dir, &ident);
    bif_check(&failures, "7-byte trailer loads, hashes once, and memoizes",
              wr.ok && lr.ok && ms.map_block_index.size == N &&
              h1 == h0 + 1 && memo.ok && have_id &&
              ident.payload_size == 8u + (uint64_t)N * sizeof(rows[0]) + 7u);
    main_state_free(&ms);

    long trailer_off = (long)(BII_EMBEDDED_HEADER_BYTES + 8u +
                              (size_t)N * sizeof(rows[0]) + 3u);
    struct zcl_result flipped = bif_flip_byte(path, trailer_off);
    struct main_state ms2;
    main_state_init(&ms2);
    struct zcl_result lr2 = flipped.ok ? load_block_index_flat(dir, &ms2) : flipped;
    bif_assert_refused_clean(&failures, "flipped trailer byte fails -13 fail-closed",
                             dir, &ms2, lr2, -13, 0);

    main_state_free(&ms2);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* 3. Flipping 1 row byte at offset 56+172 fails -13 with full rollback while
 *    keeping a pre-existing resident node and its bytes intact. */
static int bif_row_tamper_resident_case(void)
{
    int failures = 0;
    char dir[512], path[640];
    if (!test_mkdtemp(dir, sizeof(dir), "bif_row")) {
        bif_check(&failures, "row tamper tmpdir", false);
        return failures;
    }
    snprintf(path, sizeof(path), "%s/block_index.bin", dir);

    enum { N = 8 };
    struct block_index_flat rows[N];
    bif_build_rows(rows, N, 0xAC);
    struct bif_emit_ctx emit = {.rows = rows, .count = N};
    struct zcl_result wr = bii_write_embedded(dir, bif_emit_payload, &emit);
    struct zcl_result flipped = wr.ok
        ? bif_flip_byte(path, (long)(56u + sizeof(struct block_index_flat))) : wr;

    struct main_state ms;
    main_state_init(&ms);
    struct block_index resident;
    block_index_init(&resident);
    resident.hashBlock = bif_hash(777, 0xCC);
    resident.phashBlock = &resident.hashBlock;
    resident.nHeight = 777;
    resident.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    bool inserted = block_map_insert(&ms.map_block_index, &resident.hashBlock, &resident);
    struct block_index resident_snap = resident;

    struct zcl_result lr = (flipped.ok && inserted)
        ? load_block_index_flat(dir, &ms) : ZCL_ERR(-1, "setup failed");
    bif_assert_refused_clean(&failures, "flipped row byte at 56+172 fails -13 fail-closed",
                             dir, &ms, lr, -13, 1);
    struct block_index *found = block_map_find(&ms.map_block_index, &resident.hashBlock);
    bif_check(&failures, "resident node survives row tamper rollback intact",
              found == &resident &&
              memcmp(&resident, &resident_snap, sizeof(resident)) == 0);

    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* 4. Patching body_size != file_size - 48 fails -5 with hash count unchanged
 *    and map empty. */
static int bif_bad_body_size_case(void)
{
    int failures = 0;
    char dir[512], path[640];
    if (!test_mkdtemp(dir, sizeof(dir), "bif_sz")) {
        bif_check(&failures, "body_size case tmpdir", false);
        return failures;
    }
    snprintf(path, sizeof(path), "%s/block_index.bin", dir);

    enum { N = 4 };
    struct block_index_flat rows[N];
    bif_build_rows(rows, N, 0xAD);
    struct bif_emit_ctx emit = {.rows = rows, .count = N};
    struct zcl_result wr = bii_write_embedded(dir, bif_emit_payload, &emit);

    /* Patch body_size field at offset 8 inside the 48-byte BIIE header. */
    struct zcl_result patched = wr.ok ? bif_flip_byte(path, 8L) : wr;
    uint64_t h0 = bii_full_hash_count();
    struct main_state ms;
    main_state_init(&ms);
    struct zcl_result lr = patched.ok ? load_block_index_flat(dir, &ms) : patched;
    uint64_t h1 = bii_full_hash_count();

    bif_assert_refused_clean(&failures, "mismatched body_size fails -5 without hashing",
                             dir, &ms, lr, -5, 0);
    bif_check(&failures, "mismatched body_size leaves full hash count unchanged",
              h1 == h0);

    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* 5. Legacy ZCLI body without BIIE header loads with hash count unchanged. */
static int bif_legacy_zcli_case(void)
{
    int failures = 0;
    char dir[512], path[640];
    if (!test_mkdtemp(dir, sizeof(dir), "bif_leg")) {
        bif_check(&failures, "legacy case tmpdir", false);
        return failures;
    }
    snprintf(path, sizeof(path), "%s/block_index.bin", dir);

    enum { N = 5 };
    struct block_index_flat rows[N];
    bif_build_rows(rows, N, 0xAE);
    uint32_t hdr[2] = {0x5A434C49u, N};
    FILE *f = fopen(path, "wb");
    bool wrote = f && fwrite(hdr, sizeof(hdr), 1, f) == 1 &&
                 fwrite(rows, sizeof(rows[0]), N, f) == N;
    if (f)
        fclose(f);

    uint64_t h0 = bii_full_hash_count();
    struct main_state ms;
    main_state_init(&ms);
    struct zcl_result lr = wrote ? load_block_index_flat(dir, &ms)
                                 : ZCL_ERR(-1, "write failed");
    uint64_t h1 = bii_full_hash_count();
    struct block_index_flat_identity ident = {0};
    bool have_id = block_index_flat_verified_identity(dir, &ident);

    bif_check(&failures, "legacy ZCLI body loads with hash count unchanged",
              wrote && lr.ok && ms.map_block_index.size == N &&
              h1 == h0 && !have_id);

    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
    return failures;
}

#if defined(ZCL_TESTING) && !defined(_WIN32)
struct bif_toctou_ctx {
    const char *path;
    const char *alt_path;
    bool replace_inode;
    bool ran;
};

static void bif_toctou_hook(void *vctx)
{
    struct bif_toctou_ctx *ctx = vctx;
    ctx->ran = true;
    if (ctx->replace_inode) {
        (void)rename(ctx->alt_path, ctx->path);
        return;
    }
    struct stat st;
    if (stat(ctx->path, &st) == 0) {
        struct timespec ts[2];
        ts[0].tv_sec = st.st_mtime + 10;
        ts[0].tv_nsec = 123456;
        ts[1].tv_sec = st.st_mtime + 10;
        ts[1].tv_nsec = 123456;
        (void)utimensat(AT_FDCWD, ctx->path, ts, 0);
    }
}

static bool bif_copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    FILE *out = in ? fopen(dst, "wb") : NULL;
    if (!in || !out) {
        if (in) fclose(in);
        if (out) fclose(out);
        return false;
    }
    uint8_t buf[4096];
    size_t n;
    bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            ok = false;
            break;
        }
    }
    ok = ok && !ferror(in) && fclose(out) == 0;
    fclose(in);
    return ok;
}

/* 6. TOCTOU via bii_fused_test_before_finish: both mtime change (utimensat)
 *    and rename+replace inode return -13 with rollback, no memo, no identity. */
static int bif_toctou_cases(void)
{
    int failures = 0;
    for (int mode = 0; mode < 2; mode++) {
        char dir[512], path[640], alt[640];
        if (!test_mkdtemp(dir, sizeof(dir), mode == 0 ? "bif_mt" : "bif_rn")) {
            bif_check(&failures, "toctou tmpdir", false);
            continue;
        }
        snprintf(path, sizeof(path), "%s/block_index.bin", dir);
        snprintf(alt, sizeof(alt), "%s/block_index.bin.alt", dir);

        enum { N = 6 };
        struct block_index_flat rows[N];
        bif_build_rows(rows, N, (uint8_t)(0xB0 + mode));
        struct bif_emit_ctx emit = {.rows = rows, .count = N};
        struct zcl_result wr = bii_write_embedded(dir, bif_emit_payload, &emit);
        bool prep = wr.ok && (mode == 0 || bif_copy_file(path, alt));

        struct bif_toctou_ctx ctx = {
            .path = path, .alt_path = alt, .replace_inode = (mode == 1)
        };
        bii_fused_test_before_finish(bif_toctou_hook, &ctx);

        struct main_state ms;
        main_state_init(&ms);
        struct zcl_result lr = prep ? load_block_index_flat(dir, &ms)
                                    : ZCL_ERR(-1, "setup failed");
        bii_fused_test_before_finish(NULL, NULL);

        const char *label = mode == 0
            ? "TOCTOU mtime change fails -13 fail-closed"
            : "TOCTOU rename+replace inode fails -13 fail-closed";
        bif_assert_refused_clean(&failures, label, dir, &ms, lr, -13, 0);
        bif_check(&failures, mode == 0 ? "mtime hook executed"
                                       : "rename hook executed", ctx.ran);

        main_state_free(&ms);
        test_cleanup_tmpdir(dir);
    }
    return failures;
}
#endif

int run_block_index_fused_checks(void);
int run_block_index_fused_checks(void)
{
    int failures = 0;
    failures += bif_success_and_memo_case();
    failures += bif_trailer_case();
    failures += bif_row_tamper_resident_case();
    failures += bif_bad_body_size_case();
    failures += bif_legacy_zcli_case();
#if defined(ZCL_TESTING) && !defined(_WIN32)
    failures += bif_toctou_cases();
#endif
    return failures;
}
