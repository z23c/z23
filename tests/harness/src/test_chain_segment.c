/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for chain_segment — the sealed ROM segment store. Load-bearing
 * properties: a sealed range reads back byte-identical; any tampered byte is
 * caught (whole-segment digest on open, per-block digest on read); the manifest
 * root is stable for identical content; a missing body fails the whole seal
 * closed; an empty range is refused. The store is body-source-agnostic, so
 * these tests drive it with a deterministic synthetic body source rather than
 * real blocks (real-block wiring lives in chain_segment_controller.c).
 */

#include "test/test_core.h"

#include "controllers/blockchain_controller.h"
#include "controllers/chain_inspect_controller.h"
#include "controllers/chain_segment_controller.h"
#include "coins/coins.h"
#include "coins/coins_view.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "storage/chain_segment.h"
#include "storage/coins_db.h"
#include "storage/dbwrapper.h"
#include "validation/main_state.h"
#include "../../storage/src/coins_record_codec.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define CS_CHECK(name, expr) do {                                       \
    if (expr) { printf("  chain_segment: %s... OK\n", (name)); }        \
    else { printf("  chain_segment: %s... FAIL\n", (name)); failures++; } \
} while (0)

/* Deterministic body: bytes and length are a pure function of height, so the
 * expected content is reproducible for the round-trip comparison. */
static size_t fix_len(uint32_t h) { return 16 + (h % 40); }
static void fix_fill(uint32_t h, uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(h * 31u + i * 7u + 3u);
}

struct fix_src { uint32_t missing_height; };

static bool fix_body(void *user, uint32_t h, uint8_t **bytes, size_t *len)
{
    struct fix_src *f = user;
    if (h == f->missing_height) return false;
    size_t n = fix_len(h);
    uint8_t *b = malloc(n);
    if (!b) return false;
    fix_fill(h, b, n);
    *bytes = b; *len = n;
    return true;
}

static bool file_exists(const char *dir, const char *name)
{
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    struct stat sb;
    return stat(p, &sb) == 0;
}

static int cs_index_bounds(void)
{
    int failures = 0;
    char dir[256], path[512], err[256];
    test_make_tmpdir(dir, sizeof(dir), "chain_segment", "index_bounds");
    snprintf(path, sizeof(path), "%s/geometry.dat", dir);
    enum { DATA = CHAIN_SEGMENT_HEADER_SIZE + CHAIN_SEGMENT_INDEX_ENTRY_SIZE,
           TRAILER = DATA + 1, SIZE = TRAILER + CHAIN_SEGMENT_TRAILER_SIZE };
    const uint64_t offsets[] = { UINT64_MAX - 1, TRAILER + 1, DATA, DATA };
    const uint32_t lengths[] = { 2, 1, 0, 1 };
    const char *names[] = { "wrapped span refused", "offset past trailer refused",
                           "empty body refused", "exact body boundary accepted" };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        uint8_t buf[SIZE] = {0};
        memcpy(buf, "ZCLSEG01", 8);
        buf[8] = CHAIN_SEGMENT_FORMAT_VERSION;
        buf[16] = 1;
        buf[20] = CHAIN_SEGMENT_INDEX_ENTRY_SIZE;
        buf[24] = DATA;
        for (unsigned j = 0; j < 4; j++)
            buf[CHAIN_SEGMENT_HEADER_SIZE + 4 + j] = (uint8_t)(lengths[i] >> (8 * j));
        for (unsigned j = 0; j < 8; j++)
            buf[CHAIN_SEGMENT_HEADER_SIZE + 8 + j] = (uint8_t)(offsets[i] >> (8 * j));
        buf[DATA] = 0x5a;
        sha3_256(buf + DATA, 1, buf + CHAIN_SEGMENT_HEADER_SIZE + 16);
        sha3_256(buf, TRAILER, buf + TRAILER);
        FILE *f = fopen(path, "wb");
        bool wrote = false;
        if (f) {
            wrote = fwrite(buf, 1, sizeof(buf), f) == sizeof(buf);
            if (fclose(f) != 0) wrote = false;
        }
        CS_CHECK("index geometry fixture written", wrote);
        struct chain_segment *seg = NULL;
        enum cseg_status st = chain_segment_open(path, &seg, err, sizeof(err));
        CS_CHECK(names[i], i == 3 ? st == CSEG_OK && seg != NULL
                                 : st == CSEG_ERR_FORMAT && seg == NULL);
        chain_segment_close(seg);
    }
    test_rm_rf_recursive(dir);
    return failures;
}

/* ── Round-trip: seal [1000,1032) then read every block back ──────── */
static int cs_roundtrip_read_back(void)
{
    int failures = 0;
    char err[256];
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "chain_segment", "roundtrip");
        struct fix_src src = { .missing_height = UINT32_MAX };

        enum cseg_status st = chain_segment_seal_range(dir, fix_body, &src,
                                                       1000, 32, err, sizeof(err));
        CS_CHECK("seal_range ok", st == CSEG_OK);
        CS_CHECK("segment file present",
                 file_exists(dir, "seg-1000-32.dat"));
        CS_CHECK("manifest present", file_exists(dir, "manifest.dat"));

        char path[512];
        snprintf(path, sizeof(path), "%s/seg-1000-32.dat", dir);
        struct chain_segment *seg = NULL;
        st = chain_segment_open(path, &seg, err, sizeof(err));
        CS_CHECK("open verifies digest", st == CSEG_OK && seg != NULL);
        CS_CHECK("first_height", chain_segment_first_height(seg) == 1000);
        CS_CHECK("count", chain_segment_count(seg) == 32);

        bool all_ok = seg != NULL;
        for (uint32_t h = 1000; seg && h < 1032; h++) {
            uint8_t *got = NULL; size_t glen = 0;
            enum cseg_status gs = chain_segment_get_block(seg, h, &got, &glen,
                                                          err, sizeof(err));
            size_t elen = fix_len(h);
            uint8_t exp[64]; fix_fill(h, exp, elen);
            if (gs != CSEG_OK || glen != elen || memcmp(got, exp, elen) != 0)
                all_ok = false;
            free(got);
        }
        CS_CHECK("every block byte-identical", all_ok);

        /* out-of-range height */
        uint8_t *nb = NULL; size_t nl = 0;
        enum cseg_status oob = seg ? chain_segment_get_block(seg, 2000, &nb, &nl,
                                                             err, sizeof(err))
                                   : CSEG_ERR_NOT_FOUND;
        CS_CHECK("out-of-range height -> not_found", oob == CSEG_ERR_NOT_FOUND);
        free(nb);

        chain_segment_close(seg);
        test_rm_rf_recursive(dir);
    }
    return failures;
}

/* ── Manifest root stability: identical content -> identical root ── */
static int cs_manifest_root_stability(void)
{
    int failures = 0;
    char err[256];
    uint8_t root_a[32] = {0};
    {
        char da[256], db[256];
        test_make_tmpdir(da, sizeof(da), "chain_segment", "stable_a");
        test_make_tmpdir(db, sizeof(db), "chain_segment", "stable_b");
        struct fix_src src = { .missing_height = UINT32_MAX };

        chain_segment_seal_range(da, fix_body, &src, 5, 10, err, sizeof(err));
        chain_segment_seal_range(db, fix_body, &src, 5, 10, err, sizeof(err));

        struct chain_segment_stat sa, sb;
        enum cseg_status ra = chain_segment_store_stat(da, true, &sa, err, sizeof(err));
        enum cseg_status rb = chain_segment_store_stat(db, true, &sb, err, sizeof(err));
        CS_CHECK("store_stat a ok", ra == CSEG_OK);
        CS_CHECK("store_stat b ok", rb == CSEG_OK);
        CS_CHECK("segment_count 1", sa.segment_count == 1 && sb.segment_count == 1);
        CS_CHECK("covered range", sa.have_range && sa.min_height == 5 &&
                                  sa.max_height == 14);
        CS_CHECK("full verify all", sa.verified_count == 1 && sb.verified_count == 1);
        CS_CHECK("manifest root stable",
                 memcmp(sa.manifest_root, sb.manifest_root, 32) == 0);
        memcpy(root_a, sa.manifest_root, 32);

        test_rm_rf_recursive(da);
        test_rm_rf_recursive(db);
    }
    return failures;
}

/* ── Tamper A: flip one byte in the segment -> open fails ────────── */
static int cs_tamper_whole_segment_digest(void)
{
    int failures = 0;
    char err[256];
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "chain_segment", "tamperA");
        struct fix_src src = { .missing_height = UINT32_MAX };
        chain_segment_seal_range(dir, fix_body, &src, 0, 8, err, sizeof(err));

        char path[512];
        snprintf(path, sizeof(path), "%s/seg-0-8.dat", dir);
        chmod(path, 0644);
        /* Flip a byte in the block-data region (after the 32-byte header +
         * 8*48-byte index) so the geometry stays valid and the whole-segment
         * digest is what catches it. */
        long tamper_off = 32 + 8 * 48 + 4;
        FILE *f = fopen(path, "r+b");
        bool wrote = false;
        if (f) {
            fseek(f, tamper_off, SEEK_SET);
            int c = fgetc(f);
            fseek(f, tamper_off, SEEK_SET);
            fputc(c ^ 0xff, f);
            fclose(f);
            wrote = true;
        }
        CS_CHECK("tamper write", wrote);

        struct chain_segment *seg = NULL;
        enum cseg_status st = chain_segment_open(path, &seg, err, sizeof(err));
        CS_CHECK("tampered open -> segment_digest",
                 st == CSEG_ERR_SEGMENT_DIGEST && seg == NULL);
        CS_CHECK("error names the segment", strstr(err, "seg-0-8.dat") != NULL);
        chain_segment_close(seg);
        test_rm_rf_recursive(dir);
    }
    return failures;
}

/* Read whole file, flip a data byte, recompute trailer digest. */
static int cs_corrupt_block_refit_trailer(const char *path)
{
    int failures = 0;
    FILE *f = fopen(path, "rb");
    long sz = 0;
    uint8_t *buf = NULL;
    if (f) {
        fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
        buf = malloc((size_t)sz);
        if (buf && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); buf = NULL; }
        fclose(f);
    }
    bool patched = false;
    if (buf && sz > 0) {
        uint32_t count = 100; /* header offset 16 holds block_count */
        (void)count;
        size_t data_off = 32 + 4u * 48u; /* header + index for count=4 */
        buf[data_off] ^= 0xff;            /* corrupt the first block's bytes */
        size_t trailer_off = (size_t)sz - 32;
        sha3_256(buf, trailer_off, buf + trailer_off);
        FILE *w = fopen(path, "wb");
        if (w) {
            patched = fwrite(buf, 1, (size_t)sz, w) == (size_t)sz;
            fclose(w);
        }
    }
    free(buf);
    CS_CHECK("tamperB patch", patched);
    return failures;
}

/* ── Tamper B: corrupt a block body but re-fix the segment trailer so
 * open passes; the per-block digest must still catch it on read. ── */
static int cs_tamper_block_body_digest(void)
{
    int failures = 0;
    char err[256];
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "chain_segment", "tamperB");
        struct fix_src src = { .missing_height = UINT32_MAX };
        chain_segment_seal_range(dir, fix_body, &src, 100, 4, err, sizeof(err));

        char path[512];
        snprintf(path, sizeof(path), "%s/seg-100-4.dat", dir);
        chmod(path, 0644);

        failures += cs_corrupt_block_refit_trailer(path);

        struct chain_segment *seg = NULL;
        enum cseg_status st = chain_segment_open(path, &seg, err, sizeof(err));
        CS_CHECK("open still passes (trailer re-fixed)", st == CSEG_OK && seg);

        uint8_t *got = NULL; size_t glen = 0;
        enum cseg_status gs = seg ? chain_segment_get_block(seg, 100, &got, &glen,
                                                           err, sizeof(err))
                                  : CSEG_ERR_BLOCK_DIGEST;
        CS_CHECK("corrupt block -> block_digest", gs == CSEG_ERR_BLOCK_DIGEST);
        CS_CHECK("block error names height 100", strstr(err, "100") != NULL);
        free(got);

        /* An untampered sibling block still reads fine. */
        uint8_t *ok2 = NULL; size_t l2 = 0;
        enum cseg_status gs2 = seg ? chain_segment_get_block(seg, 101, &ok2, &l2,
                                                            err, sizeof(err))
                                   : CSEG_ERR_BLOCK_DIGEST;
        CS_CHECK("sibling block still ok", gs2 == CSEG_OK);
        free(ok2);

        chain_segment_close(seg);
        test_rm_rf_recursive(dir);
    }
    return failures;
}

/* ── Missing body -> whole seal fails closed, no file left ────────── */
static int cs_missing_body_fails_closed(void)
{
    int failures = 0;
    char err[256];
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "chain_segment", "missing");
        struct fix_src src = { .missing_height = 205 };
        enum cseg_status st = chain_segment_seal_range(dir, fix_body, &src,
                                                       200, 10, err, sizeof(err));
        CS_CHECK("missing body -> body_missing", st == CSEG_ERR_BODY_MISSING);
        CS_CHECK("error names the height", strstr(err, "205") != NULL);
        CS_CHECK("no segment file written",
                 !file_exists(dir, "seg-200-10.dat"));
        test_rm_rf_recursive(dir);
    }
    return failures;
}

/* ── Empty range refused ──────────────────────────────────────────── */
static int cs_empty_range_refused(void)
{
    int failures = 0;
    char err[256];
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "chain_segment", "empty");
        struct fix_src src = { .missing_height = UINT32_MAX };
        enum cseg_status st = chain_segment_seal_range(dir, fix_body, &src,
                                                       0, 0, err, sizeof(err));
        CS_CHECK("empty range -> empty_range", st == CSEG_ERR_EMPTY_RANGE);
        test_rm_rf_recursive(dir);
    }
    return failures;
}

/* ── Two disjoint segments in one store; full verify catches a later
 * tamper vs the manifest. ── */
static int cs_two_segment_full_verify(void)
{
    int failures = 0;
    char err[256];
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "chain_segment", "twoseg");
        struct fix_src src = { .missing_height = UINT32_MAX };
        chain_segment_seal_range(dir, fix_body, &src, 0, 5, err, sizeof(err));
        chain_segment_seal_range(dir, fix_body, &src, 500, 7, err, sizeof(err));

        struct chain_segment_stat stt;
        enum cseg_status st = chain_segment_store_stat(dir, true, &stt, err, sizeof(err));
        CS_CHECK("two-segment verify ok", st == CSEG_OK);
        CS_CHECK("segment_count 2", stt.segment_count == 2);
        CS_CHECK("covered 0..506", stt.min_height == 0 && stt.max_height == 506);

        /* Corrupt one segment file (leave manifest intact) -> open fails, so
         * full store verify surfaces a typed error naming that segment. */
        char path[512];
        snprintf(path, sizeof(path), "%s/seg-500-7.dat", dir);
        chmod(path, 0644);
        FILE *f = fopen(path, "r+b");
        if (f) { fseek(f, 33, SEEK_SET); fputc(0x00, f); fclose(f); }

        st = chain_segment_store_stat(dir, true, &stt, err, sizeof(err));
        CS_CHECK("store verify catches tamper",
                 st == CSEG_ERR_SEGMENT_DIGEST || st == CSEG_ERR_MANIFEST);
        CS_CHECK("verify error names segment", strstr(err, "seg-500-7") != NULL);

        test_rm_rf_recursive(dir);
    }
    return failures;
}

/* ── Empty store: no manifest is not an error ─────────────────────── */
static int cs_empty_store_stat(void)
{
    int failures = 0;
    char err[256];
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "chain_segment", "emptystore");
        struct chain_segment_stat stt;
        enum cseg_status st = chain_segment_store_stat(dir, false, &stt, err, sizeof(err));
        CS_CHECK("empty store ok", st == CSEG_OK && stt.segment_count == 0 &&
                                   !stt.have_range);
        test_rm_rf_recursive(dir);
    }
    return failures;
}

/* verify_index passes clean on both, then a byte tamper on segment 1's
 * file makes its verify_index fail with a named typed error. */
static int cs_store_verify_index_after_tamper(struct chain_segment_store *store,
                                              const char *dir)
{
    int failures = 0;
    char err[256];
    CS_CHECK("verify_index clean seg0",
             store && chain_segment_store_verify_index(store, 0, err, sizeof(err)) == CSEG_OK);

    char tp[512];
    snprintf(tp, sizeof(tp), "%s/seg-2000-10.dat", dir);
    chmod(tp, 0644);
    FILE *tf = fopen(tp, "r+b");
    if (tf) { fseek(tf, 32 + 10 * 48 + 2, SEEK_SET); int c = fgetc(tf);
              fseek(tf, 32 + 10 * 48 + 2, SEEK_SET); fputc(c ^ 0xff, tf);
              fclose(tf); }
    enum cseg_status vst = store
        ? chain_segment_store_verify_index(store, 1, err, sizeof(err))
        : CSEG_OK;
    CS_CHECK("verify_index catches tamper",
             vst == CSEG_ERR_SEGMENT_DIGEST || vst == CSEG_ERR_FORMAT ||
             vst == CSEG_ERR_BLOCK_DIGEST);
    return failures;
}

/* ── Resident store reader (the fold substrate) ─────────────────────
 * covers()/sealed_max/get_block byte-identity, plus verify_index catching
 * a per-segment tamper. This is the API block_parse_cache reads through. */
static int cs_store_reader_roundtrip(void)
{
    int failures = 0;
    char err[256];
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "chain_segment", "store");
        struct fix_src src = { .missing_height = UINT32_MAX };
        chain_segment_seal_range(dir, fix_body, &src, 1000, 10, err, sizeof(err));
        chain_segment_seal_range(dir, fix_body, &src, 2000, 10, err, sizeof(err));

        struct chain_segment_store *store = NULL;
        enum cseg_status st = chain_segment_store_open(dir, &store, err, sizeof(err));
        CS_CHECK("store open ok", st == CSEG_OK && store != NULL);
        CS_CHECK("store have", chain_segment_store_have(store));
        CS_CHECK("segment_count 2", chain_segment_store_segment_count(store) == 2);
        CS_CHECK("sealed_max 2009", chain_segment_store_sealed_max(store) == 2009);
        CS_CHECK("covers sealed heights",
                 chain_segment_store_covers(store, 1000) &&
                 chain_segment_store_covers(store, 2009));
        CS_CHECK("does not cover gap/above",
                 !chain_segment_store_covers(store, 1500) &&
                 !chain_segment_store_covers(store, 3000));

        /* Byte-identity through the store for every covered height. */
        bool all_ok = store != NULL;
        for (uint32_t h = 1000; store && h < 1010; h++) {
            uint8_t *got = NULL; size_t glen = 0;
            enum cseg_status gs = chain_segment_store_get_block(store, h, &got,
                                                               &glen, err, sizeof(err));
            size_t elen = fix_len(h);
            uint8_t exp[64]; fix_fill(h, exp, elen);
            if (gs != CSEG_OK || glen != elen || memcmp(got, exp, elen) != 0)
                all_ok = false;
            free(got);
        }
        CS_CHECK("store get_block byte-identical", all_ok);

        /* Uncovered height -> not_found (the read-path falls back to blk*.dat). */
        uint8_t *nb = NULL; size_t nl = 0;
        enum cseg_status oob = store
            ? chain_segment_store_get_block(store, 1500, &nb, &nl, err, sizeof(err))
            : CSEG_ERR_NOT_FOUND;
        CS_CHECK("uncovered height -> not_found", oob == CSEG_ERR_NOT_FOUND);
        free(nb);

        failures += cs_store_verify_index_after_tamper(store, dir);

        chain_segment_store_close(store);
        test_rm_rf_recursive(dir);
    }
    return failures;
}

/* ── Store over an absent dir: empty, covers nothing (default node) ─── */
static int cs_absent_dir_store_empty(void)
{
    int failures = 0;
    char err[256];
    {
        struct chain_segment_store *store = NULL;
        enum cseg_status st = chain_segment_store_open(
            "/tmp/zcl-nonexistent-seg-dir-xyz", &store, err, sizeof(err));
        CS_CHECK("absent-dir store ok + empty",
                 st == CSEG_OK && store != NULL &&
                 !chain_segment_store_have(store) &&
                 !chain_segment_store_covers(store, 0));
        chain_segment_store_close(store);
    }
    return failures;
}

static int cs_filename_case(const char *name, bool stored, bool parsed)
{
    int failures = 0;
    char dir[256], path[512], err[256];
    test_make_tmpdir(dir, sizeof(dir), "chain_segment", "filename");
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    CS_CHECK("filename fixture created", f != NULL);
    if (f) CS_CHECK("filename fixture closed", fclose(f) == 0);
    struct chain_segment_store *store = NULL;
    enum cseg_status st = chain_segment_store_open(dir, &store, err, sizeof(err));
    CS_CHECK(name, st == CSEG_OK && chain_segment_store_have(store) == stored);
    chain_segment_store_close(store);
    st = chain_segment_manifest_rebuild(dir, err, sizeof(err));
    CS_CHECK("collector parses exact filename", parsed ? st != CSEG_OK
                                                     : st == CSEG_OK);
    test_rm_rf_recursive(dir);
    return failures;
}

static int cs_filename_parsing(void)
{
    const char *invalid[] = {
        "seg-0-100.dat.bak.t", "seg--1-100.dat", "seg-+1-100.dat",
        "seg- 1-100.dat", "seg-999999999999-100.dat",
        "seg-1--1.dat", "seg-1-+1.dat", "seg-1- 1.dat",
        "seg-1-4294967296.dat", "seg-18446744073709551616-1.dat",
        "seg-1-18446744073709551616.dat", "seg-4294967295-1.dat",
        "seg-1-1.datx", "seg-1-1.da", "seg--1.dat", "seg-1-.dat"
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
        failures += cs_filename_case(invalid[i], false, false);
    failures += cs_filename_case("seg-0-100.dat", true, true);
    failures += cs_filename_case("seg-4294967294-1.dat", true, true);
    failures += cs_filename_case("seg-0001-0002.dat", true, true);
    failures += cs_filename_case("seg-0-0.dat", false, true);
    return failures;
}

static int cs_store_directory_bounds(void)
{
    int failures = 0;
    char dir[3074], err[64];
    /* A slash-only name would resolve to a real directory if truncated. */
    memset(dir, '/', sizeof(dir) - 1);
    dir[sizeof(dir) - 1] = '\0';
    for (size_t n = 3072; n <= 3073; n++) {
        dir[n] = '\0';
        struct chain_segment_store *store = NULL;
        err[0] = '\0';
        enum cseg_status st = chain_segment_store_open(dir, &store, err, sizeof(err));
        CS_CHECK("oversized directory refused with diagnostic",
                 st == CSEG_ERR_ARG && store == NULL && err[0] != '\0');
        chain_segment_store_close(store);
        char sentinel = 'x';
        st = chain_segment_store_open(dir, &store, &sentinel, 0);
        CS_CHECK("zero-capacity diagnostic left untouched",
                 st == CSEG_ERR_ARG && store == NULL && sentinel == 'x');
        chain_segment_store_close(store);
        st = chain_segment_store_open(dir, &store, NULL, sizeof(err));
        CS_CHECK("null diagnostic accepted",
                 st == CSEG_ERR_ARG && store == NULL);
        chain_segment_store_close(store);
        dir[n] = '/';
    }
    return failures;
}

/* -- Controller input-contract hardening -------------------------------
 *
 * Regressions for the hardened RPC surfaces of this controller family:
 * rpc_sealsegments (chain_segment_controller.c) and the chain_inspect
 * RPCs (chainview/chainstats/gettxdetail). They live in this file, the
 * chain-family test home, because the only other existing coverage of
 * the chain_inspect controller (test_rpc_safety.c) already exceeds the
 * modified-file line budget. */

static void cch_warmup_finish_once(void)
{
    char status[32];
    if (rpc_is_in_warmup(status, sizeof(status)))
        set_rpc_warmup_finished();
}

/* Push one integer element onto a JSON params array. */
static void cch_push_int_param(struct json_value *params, int64_t n)
{
    struct json_value v;
    json_init(&v);
    json_set_int(&v, n);
    json_push_back(params, &v);
    json_free(&v);
}

/* Push one string element onto a JSON params array. */
static void cch_push_str_param(struct json_value *params, const char *s)
{
    struct json_value v;
    json_init(&v);
    json_set_str(&v, s);
    json_push_back(params, &v);
    json_free(&v);
}

/* An rpc_table with the chain_inspect commands registered. Caller frees
 * the returned pointer with free(). */
static struct rpc_table *cch_inspect_table(void)
{
    struct rpc_table *tbl = calloc(1, sizeof(*tbl));
    if (tbl) {
        rpc_table_init(tbl);
        register_chain_inspect_rpc_commands(tbl);
    }
    return tbl;
}

/* Restore the shared controller globals this section touches. */
static void cch_reset_controller_state(void)
{
    rpc_chain_inspect_set_state(NULL, NULL, NULL, NULL, NULL);
    rpc_blockchain_set_state(NULL, NULL, NULL);
}

/* 1) sealsegments: a first_height/count beyond uint32 wraps modulo 2^32
 *    in the (uint32_t) casts and seals a range the caller never asked
 *    for. The RPC must reject the range instead. */
static int cs_controller_seal_range_wrap(void)
{
    int failures = 0;
    struct json_value params, result;

    /* Deterministic uninitialized node: the node-not-initialized error
     * only fires AFTER the range gates, so which error comes back tells
     * us whether the wrap slipped through. */
    rpc_blockchain_set_state(NULL, NULL, NULL);

    /* first_height = 2^32: without the gate it wraps to 0. */
    json_init(&params);
    json_set_array(&params);
    cch_push_int_param(&params, 4294967296);
    cch_push_int_param(&params, 10);
    json_init(&result);
    bool rc = rpc_sealsegments(&params, false, &result);
    CS_CHECK("sealsegments: first_height 2^32 rejected, not wrapped to 0",
             !rc && result.type == JSON_OBJ &&
             strcmp(json_get_str(json_get(&result, "error")),
                    "first_height and count must fit a uint32 block range") == 0);
    json_free(&result);
    json_free(&params);

    /* count = 2^32: without the gate it wraps to 0 (empty range). */
    json_init(&params);
    json_set_array(&params);
    cch_push_int_param(&params, 10);
    cch_push_int_param(&params, 4294967296);
    json_init(&result);
    rc = rpc_sealsegments(&params, false, &result);
    CS_CHECK("sealsegments: count 2^32 rejected, not wrapped to 0",
             !rc && result.type == JSON_OBJ &&
             strcmp(json_get_str(json_get(&result, "error")),
                    "first_height and count must fit a uint32 block range") == 0);
    json_free(&result);
    json_free(&params);

    /* first + count - 1 past uint32 is a wrap even when both fit. */
    json_init(&params);
    json_set_array(&params);
    cch_push_int_param(&params, 4294967295);
    cch_push_int_param(&params, 2);
    json_init(&result);
    rc = rpc_sealsegments(&params, false, &result);
    CS_CHECK("sealsegments: first+count-1 past uint32 rejected",
             !rc && result.type == JSON_OBJ &&
             strcmp(json_get_str(json_get(&result, "error")),
                    "first_height and count must fit a uint32 block range") == 0);
    json_free(&result);
    json_free(&params);

    /* The full uint32 range itself must still pass the gate: this pair
     * fails later, on node state, proving the gate is not over-narrow. */
    json_init(&params);
    json_set_array(&params);
    cch_push_int_param(&params, 4294967295);
    cch_push_int_param(&params, 1);
    json_init(&result);
    rc = rpc_sealsegments(&params, false, &result);
    CS_CHECK("sealsegments: first_height=uint32 max with count=1 passes the gate",
             !rc && result.type == JSON_OBJ &&
             strcmp(json_get_str(json_get(&result, "error")),
                    "node not initialized") == 0);
    json_free(&result);
    json_free(&params);

    cch_reset_controller_state();
    return failures;
}

/* 2) chainview: an int64 height beyond INT_MAX used to wrap through the
 *    bare (int) cast to 0, silently serving block 0. The clamp keeps the
 *    value out of range so the existing range check rejects it. */
static int cch_chainview_height_wrap(void)
{
    int failures = 0;

    struct main_state ms;
    main_state_init(&ms);
    ms.chain_active.height = 3;
    ms.chain_active.capacity = 4;
    ms.chain_active.chain = calloc(4, sizeof(*ms.chain_active.chain));
    rpc_chain_inspect_set_state(&ms, NULL, NULL, NULL, NULL);

    struct rpc_table *tbl = cch_inspect_table();
    cch_warmup_finish_once();

    if (!tbl || !ms.chain_active.chain) {
        CS_CHECK("chainview wrap: fixture", false);
        free(tbl);
        main_state_free(&ms);
        cch_reset_controller_state();
        return failures + 1;
    }

    /* height = 2^32 wrapped to 0 and returned block 0's view. */
    struct json_value params, result;
    json_init(&params);
    json_set_array(&params);
    cch_push_int_param(&params, 4294967296);
    cch_push_int_param(&params, 1);
    json_init(&result);
    bool rc = rpc_table_execute(tbl, "chainview", &params, &result);
    CS_CHECK("chainview: height 2^32 rejected as out of range",
             !rc && result.type == JSON_STR &&
             strcmp(json_get_str(&result), "Height out of range") == 0);
    json_free(&result);
    json_free(&params);

    /* In-range height still answers (empty index slots, valid call). */
    json_init(&params);
    json_set_array(&params);
    cch_push_int_param(&params, 2);
    cch_push_int_param(&params, 1);
    json_init(&result);
    rc = rpc_table_execute(tbl, "chainview", &params, &result);
    CS_CHECK("chainview: in-range height 2 still answers",
             rc && result.type == JSON_ARR && json_size(&result) == 0);
    json_free(&result);
    json_free(&params);

    free(tbl);
    main_state_free(&ms);
    cch_reset_controller_state();
    return failures;
}

/* 3) chainstats: an int64 start beyond INT_MAX wrapped to 0 and summed
 *    the whole chain instead of rejecting the empty range. */
static int cch_chainstats_start_wrap(void)
{
    int failures = 0;

    struct main_state ms;
    main_state_init(&ms);
    ms.chain_active.height = 3;
    ms.chain_active.capacity = 4;
    ms.chain_active.chain = calloc(4, sizeof(*ms.chain_active.chain));
    rpc_chain_inspect_set_state(&ms, NULL, NULL, NULL, NULL);

    struct rpc_table *tbl = cch_inspect_table();
    cch_warmup_finish_once();

    if (!tbl || !ms.chain_active.chain) {
        CS_CHECK("chainstats wrap: fixture", false);
        free(tbl);
        main_state_free(&ms);
        cch_reset_controller_state();
        return failures + 1;
    }

    struct json_value params, result;
    json_init(&params);
    json_set_array(&params);
    cch_push_int_param(&params, 4294967296);
    json_init(&result);
    bool rc = rpc_table_execute(tbl, "chainstats", &params, &result);
    CS_CHECK("chainstats: start 2^32 rejected as an empty range",
             !rc && result.type == JSON_STR &&
             strstr(json_get_str(&result), "block range is empty") != NULL);
    json_free(&result);
    json_free(&params);

    free(tbl);
    main_state_free(&ms);
    cch_reset_controller_state();
    return failures;
}

/* 4) gettxdetail: uint256_set_hex silently zero-fills or truncates a
 *    malformed txid, so a typo looked up the null txid. The controller
 *    must demand exactly 64 hex characters. */
static int cch_gettxdetail_txid_shape(void)
{
    int failures = 0;

    /* No chainstate wired: valid hex reaches the availability error,
     * malformed hex is rejected before it. */
    rpc_chain_inspect_set_state(NULL, NULL, NULL, NULL, NULL);
    struct rpc_table *tbl = cch_inspect_table();
    cch_warmup_finish_once();
    if (!tbl) {
        CS_CHECK("gettxdetail txid shape: fixture", false);
        return failures + 1;
    }

    struct json_value params, result;

    json_init(&params);
    json_set_array(&params);
    cch_push_str_param(&params, "abcd");
    json_init(&result);
    bool rc = rpc_table_execute(tbl, "gettxdetail", &params, &result);
    CS_CHECK("gettxdetail: short txid rejected",
             !rc && result.type == JSON_STR &&
             strcmp(json_get_str(&result),
                    "txid must be exactly 64 hex characters") == 0);
    json_free(&result);
    json_free(&params);

    json_init(&params);
    json_set_array(&params);
    cch_push_str_param(&params,
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz");
    json_init(&result);
    rc = rpc_table_execute(tbl, "gettxdetail", &params, &result);
    CS_CHECK("gettxdetail: non-hex 64-char txid rejected",
             !rc && result.type == JSON_STR &&
             strcmp(json_get_str(&result),
                    "txid must be exactly 64 hex characters") == 0);
    json_free(&result);
    json_free(&params);

    json_init(&params);
    json_set_array(&params);
    cch_push_str_param(&params,
        "0000000000000000000000000000000000000000000000000000000000000001");
    json_init(&result);
    rc = rpc_table_execute(tbl, "gettxdetail", &params, &result);
    CS_CHECK("gettxdetail: well-formed txid reaches the chainstate check",
             !rc && result.type == JSON_STR &&
             strcmp(json_get_str(&result), "Chainstate not available") == 0);
    json_free(&result);
    json_free(&params);

    free(tbl);
    cch_reset_controller_state();
    return failures;
}

/* 5) gettxdetail: a UTXO record with corrupt out-of-range values must
 *    saturate total_unspent instead of wrapping it negative. */
static int cch_gettxdetail_value_saturation(void)
{
    int failures = 0;
    static const uint8_t p2pkh[25] = {
        0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
        15, 16, 17, 18, 19, 20, 0x88, 0xac
    };

    struct uint256 txid;
    for (size_t i = 0; i < sizeof(txid.data); i++)
        txid.data[i] = (uint8_t)(i + 1);
    char hex[65];
    /* Same round-trip the controller uses: uint256_get_hex emits the
     * display (reversed) order that uint256_set_hex parses back. */
    uint256_get_hex(&txid, hex);

    struct coins_view backing = {0};
    struct coins_view_cache cvc;
    coins_view_cache_init(&cvc, &backing);
    struct coins_cache_entry *e = coins_map_insert(&cvc.cache_coins, &txid);
    if (!e) {
        CS_CHECK("gettxdetail saturation: fixture entry", false);
        coins_view_cache_free(&cvc);
        return failures + 1;
    }
    if (!coins_alloc(&e->coins, 2)) {
        CS_CHECK("gettxdetail saturation: fixture outputs", false);
        coins_view_cache_free(&cvc);
        return failures + 1;
    }
    e->coins.height = 3;
    e->coins.version = 1;
    e->coins.vout[0].value = INT64_MAX - 2;
    e->coins.vout[0].script_pub_key.size = sizeof(p2pkh);
    memcpy(e->coins.vout[0].script_pub_key.data, p2pkh, sizeof(p2pkh));
    e->coins.vout[1].value = 5;
    e->coins.vout[1].script_pub_key.size = sizeof(p2pkh);
    memcpy(e->coins.vout[1].script_pub_key.data, p2pkh, sizeof(p2pkh));

    rpc_chain_inspect_set_state(NULL, NULL, NULL, &cvc, NULL);
    struct rpc_table *tbl = cch_inspect_table();
    cch_warmup_finish_once();
    if (!tbl) {
        CS_CHECK("gettxdetail saturation: fixture table", false);
        coins_view_cache_free(&cvc);
        cch_reset_controller_state();
        return failures + 1;
    }

    struct json_value params, result;
    json_init(&params);
    json_set_array(&params);
    cch_push_str_param(&params, hex);
    json_init(&result);
    bool rc = rpc_table_execute(tbl, "gettxdetail", &params, &result);
    CS_CHECK("gettxdetail: corrupt values saturate total_unspent",
             rc && result.type == JSON_OBJ &&
             strcmp(json_get_str(json_get(&result, "total_unspent")),
                    "92233720368.54775807") == 0 &&
             json_get_int(json_get(&result, "unspent_outputs")) == 2);
    json_free(&result);
    json_free(&params);

    free(tbl);
    coins_view_cache_free(&cvc);
    cch_reset_controller_state();
    return failures;
}

/* 6) gettxdetail: a coins record that decodes halfway (header and output
 *    read, trailing height varint missing) makes coins_view_db_get_coins
 *    fail AFTER coins_db_decode_begin already allocated the vout array.
 *    The not-found path must release that array: the glibc live-heap
 *    witness below fails while it leaks. */
enum { CCH_CORRUPT_CALLS = 50 };

static bool cch_corrupt_record_fixture(struct coins_view_db *cvdb,
                                        char *dir, size_t dir_len,
                                        struct uint256 *txid, char *hex)
{
    if (!test_mkdtemp(dir, dir_len, "cch_corrupt_coins"))
        return false;
    memset(cvdb, 0, sizeof(*cvdb));
    if (!coins_view_db_open(cvdb, dir, 1u << 20, false, true))
        return false;

    for (size_t i = 0; i < sizeof(txid->data); i++)
        txid->data[i] = (uint8_t)(0x40 + i);
    uint256_get_hex(txid, hex);

    struct coins cc;
    coins_init(&cc);
    if (!coins_alloc(&cc, 1)) {
        coins_view_db_close(cvdb);
        return false;
    }
    static const uint8_t p2pkh[25] = {
        0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
        15, 16, 17, 18, 19, 20, 0x88, 0xac
    };
    cc.height = 7;
    cc.version = 1;
    cc.vout[0].value = 1000;
    cc.vout[0].script_pub_key.size = sizeof(p2pkh);
    memcpy(cc.vout[0].script_pub_key.data, p2pkh, sizeof(p2pkh));

    struct byte_stream s;
    stream_init(&s, 512);
    bool ok = coins_record_encode(&cc, &s) && s.size > 1;
    if (ok) {
        /* Drop the trailing height varint: begin succeeds (vout array
         * allocated), the output decodes, then the height read fails. */
        char key[33];
        key[0] = 'c';
        memcpy(key + 1, txid->data, 32);
        ok = db_write(&cvdb->db, key, sizeof(key),
                      (const char *)s.data, s.size - 1, true);
    }
    stream_free(&s);
    coins_free(&cc);
    if (!ok)
        coins_view_db_close(cvdb);
    return ok;
}

static bool cch_gettxdetail_call(struct rpc_table *tbl, const char *hex)
{
    struct json_value params, result;
    json_init(&params);
    json_set_array(&params);
    cch_push_str_param(&params, hex);
    json_init(&result);
    bool rc = rpc_table_execute(tbl, "gettxdetail", &params, &result);
    bool ok = !rc && result.type == JSON_STR &&
              strcmp(json_get_str(&result),
                     "Transaction not found in UTXO set "
                     "(fully spent or unknown)") == 0;
    json_free(&result);
    json_free(&params);
    return ok;
}

#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__)
#include <malloc.h>
#endif

static int cch_gettxdetail_corrupt_record(void)
{
    int failures = 0;
    struct coins_view_db cvdb;
    char dir[256];
    struct uint256 txid;
    char hex[65];

    if (!cch_corrupt_record_fixture(&cvdb, dir, sizeof(dir), &txid, hex)) {
        CS_CHECK("gettxdetail corrupt record: fixture", false);
        return failures + 1;
    }

    rpc_chain_inspect_set_state(NULL, NULL, &cvdb, NULL, NULL);
    struct rpc_table *tbl = cch_inspect_table();
    cch_warmup_finish_once();
    if (!tbl) {
        CS_CHECK("gettxdetail corrupt record: fixture table", false);
        coins_view_db_close(&cvdb);
        cch_reset_controller_state();
        return failures + 1;
    }

    /* The error contract: a partially decoded record is not-found. */
    CS_CHECK("gettxdetail: corrupt record reports not-found",
             cch_gettxdetail_call(tbl, hex));

#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__)
    /* Leak witness (glibc live-heap bytes, warm-up first): each call that
     * fails after coins_db_decode_begin allocated ~10 KB per output must
     * hand that array back. */
    size_t before = 0;
    bool ok = true;
    for (int c = 0; ok && c < CCH_CORRUPT_CALLS + 1; c++) {
        ok = cch_gettxdetail_call(tbl, hex);
        if (c == 0)
            before = mallinfo2().uordblks;
    }
    size_t after = mallinfo2().uordblks;
    size_t leaked = after > before ? after - before : 0;
    CS_CHECK("gettxdetail: not-found path releases the decoded vout array",
             ok && leaked < 16 * 1024);
#endif

    free(tbl);
    coins_view_db_close(&cvdb);
    test_rm_rf_recursive(dir);
    cch_reset_controller_state();
    return failures;
}

static int cs_controller_hardening(void)
{
    int failures = 0;
    test_reset_shared_globals();
    failures += cs_controller_seal_range_wrap();
    failures += cch_chainview_height_wrap();
    failures += cch_chainstats_start_wrap();
    failures += cch_gettxdetail_txid_shape();
    failures += cch_gettxdetail_value_saturation();
    failures += cch_gettxdetail_corrupt_record();
    test_reset_shared_globals();
    return failures;
}

int test_chain_segment(void);
int test_chain_segment(void)
{
    printf("\n=== chain_segment tests ===\n");
    int failures = 0;
    failures += cs_store_directory_bounds();
    failures += cs_filename_parsing();
    failures += cs_index_bounds();
    failures += cs_roundtrip_read_back();
    failures += cs_manifest_root_stability();
    failures += cs_tamper_whole_segment_digest();
    failures += cs_tamper_block_body_digest();
    failures += cs_missing_body_fails_closed();
    failures += cs_empty_range_refused();
    failures += cs_two_segment_full_verify();
    failures += cs_empty_store_stat();
    failures += cs_store_reader_roundtrip();
    failures += cs_absent_dir_store_empty();
    failures += cs_controller_hardening();
    printf("chain_segment: %d failures\n", failures);
    return failures;
}
