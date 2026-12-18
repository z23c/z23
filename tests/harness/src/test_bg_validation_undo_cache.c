/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Framed rev reads, the unframed fallback, and the walk-scoped undo cache. */

#include "test/test_core.h"

#include "base/serialize_le.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "coins/undo.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "jobs/utxo_apply_delta.h"
#include "jobs/utxo_apply_delta_undo.h"
#include "platform/positioned_file.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "storage/progress_store.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#endif

bool bg_validation_read_block_undo(struct block_undo *undo,
                                   const struct block_index *pindex,
                                   const char *datadir,
                                   const unsigned char magic[4],
                                   bool *out_of_memory);
bool bg_validation_read_delta_undo(struct block_undo *undo,
                                   const struct block *block,
                                   const struct block_index *pindex);
void bg_validation_undo_cache_reset(void);
uint64_t bg_validation_undo_cache_bytes_read(void);
uint64_t bg_validation_undo_cache_rev_opens(void);
uint64_t bg_validation_undo_cache_reader_opens(void);
int bg_validation_undo_cache_rev_held(void);
int bg_validation_undo_cache_reader_held(void);
size_t bg_validation_undo_cache_scratch_cap(void);

#define UC_OLD_CAP (4u * 1024u * 1024u)
#define UC_KEEP (256u * 1024u)
#define UC_BASE (64u * 1024u)
#define UC_BIG (300u * 1024u)
#define UC_FILE (16u * 1024u * 1024u)
#define UC_N 1000

static bool uc_payload(struct byte_stream *s, int64_t value)
{
    struct block_undo u;
    bool ok;
    block_undo_init(&u);
    stream_init(s, 0);
    if (!block_undo_alloc(&u, 1) || !tx_undo_alloc(&u.vtxundo[0], 1)) {
        block_undo_free(&u);
        return false;
    }
    u.vtxundo[0].vprevout[0].txout.value = value;
    u.vtxundo[0].vprevout[0].txout.script_pub_key.size = 1;
    u.vtxundo[0].vprevout[0].txout.script_pub_key.data[0] = 0x51;
    memset(u.old_sprout_tree_root.data, 0x3c, 32);
    ok = block_undo_serialize(&u, s);
    block_undo_free(&u);
    return ok && s->size > 0;
}

static bool uc_same(const struct block_undo *a, const struct block_undo *b)
{
    struct byte_stream sa, sb;
    bool ok;
    stream_init(&sa, 0);
    stream_init(&sb, 0);
    ok = block_undo_serialize(a, &sa) && block_undo_serialize(b, &sb) &&
         sa.size == sb.size && memcmp(sa.data, sb.data, sa.size) == 0;
    stream_free(&sa);
    stream_free(&sb);
    return ok;
}

static bool uc_direct(const uint8_t *p, size_t n, struct block_undo *out)
{
    struct byte_stream s;
    block_undo_init(out);
    stream_init_from_data(&s, p, n);
    return block_undo_deserialize(out, &s);
}

static void uc_index(struct block_index *bi, unsigned pos)
{
    block_index_init(bi);
    bi->nStatus = BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO;
    bi->nFile = 0;
    bi->nUndoPos = pos;
}

static bool uc_mkdir_rev(const char *dir, char *path, size_t cap)
{
    char blocks[512];
    int rc;
    snprintf(blocks, sizeof(blocks), "%s/blocks", dir);
#if defined(_WIN32)
    rc = _mkdir(blocks);
#else
    rc = mkdir(blocks, 0700);
#endif
    if (rc != 0 && errno != EEXIST)
        return false;
    snprintf(path, cap, "%s/blocks/rev00000.dat", dir);
    return true;
}

/* Frame at offset 0. `frame` is the u32 payload size. Bytes after the real
 * undo payload and before `total` are zero (the trailing checksum region
 * and the rest of a large rev file). */
static bool uc_write(const char *dir, const unsigned char magic[4],
                     const uint8_t *payload, size_t n, uint32_t frame,
                     uint64_t total, bool framed)
{
    char path[512];
    FILE *f;
    unsigned char hdr[8];
    if (!uc_mkdir_rev(dir, path, sizeof(path)))
        return false;
    f = fopen(path, "wb");
    if (!f)
        return false;
    if (framed) {
        memcpy(hdr, magic, 4);
        zcl_write_u32_le(hdr + 4, frame);
    } else {
        memset(hdr, 0, sizeof(hdr));
    }
    if (fwrite(hdr, 1, 8, f) != 8 || fwrite(payload, 1, n, f) != n) {
        fclose(f);
        return false;
    }
    if (total > 8u + (uint64_t)(framed ? frame : n)) {
#if defined(_WIN32)
        int seek_rc = _fseeki64(f, (int64_t)total - 1, SEEK_SET);
#else
        int seek_rc = fseeko(f, (off_t)total - 1, SEEK_SET);
#endif
        if (seek_rc != 0 || fputc(0, f) == EOF) {
            fclose(f);
            return false;
        }
    }
    return fclose(f) == 0;
}

static bool uc_read(const char *dir, const unsigned char magic[4],
                    unsigned pos, struct block_undo *out)
{
    struct block_index bi;
    bool oom = false;
    uc_index(&bi, pos);
    return bg_validation_read_block_undo(out, &bi, dir, magic, &oom) && !oom;
}

static int64_t uc_old_pread(const char *path, uint64_t offset)
{
    struct platform_positioned_file file;
    uint64_t file_size = 0;
    uint64_t avail;
    size_t read_len;
    uint8_t *buf;
    int64_t nread;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path))
        return -1;
    if (!platform_positioned_file_size(&file, &file_size) || offset >= file_size) {
        platform_positioned_file_close(&file);
        return -1;
    }
    avail = file_size - offset;
    read_len = avail < UC_OLD_CAP ? (size_t)avail : UC_OLD_CAP;
    buf = malloc(read_len);
    if (!buf) {
        platform_positioned_file_close(&file);
        return -1;
    }
    nread = platform_positioned_file_read(&file, buf, read_len, offset);
    free(buf);
    platform_positioned_file_close(&file);
    return nread;
}

static bool uc_block(struct block *b, struct uint256 *prev)
{
    block_init(b);
    b->vtx = zcl_calloc(2, sizeof(*b->vtx), "uc vtx");
    if (!b->vtx)
        return false;
    b->num_vtx = 2;
    transaction_init(&b->vtx[0]);
    transaction_init(&b->vtx[1]);
    if (!transaction_alloc(&b->vtx[0], 1, 1) ||
        !transaction_alloc(&b->vtx[1], 1, 1))
        return false;
    outpoint_set_null(&b->vtx[0].vin[0].prevout);
    memset(prev->data, 0x42, 32);
    b->vtx[1].vin[0].prevout.hash = *prev;
    b->vtx[1].vin[0].prevout.n = 3;
    return true;
}

static bool uc_insert_delta(sqlite3 *db, int height, const struct uint256 *branch,
                            const struct uint256 *prev)
{
    unsigned char spent[32 + 4 + 8 + 4 + 1 + 4 + 1];
    unsigned char added = 0;
    sqlite3_stmt *st = NULL;
    int rc;
    if (!utxo_apply_ensure_delta_schema(db))
        return false;
    memset(spent, 0, sizeof(spent));
    memcpy(spent, prev->data, 32);
    zcl_write_u32_le(spent + 32, 3);
    zcl_write_u64_le(spent + 36, 50);
    spent[48] = 0;
    zcl_write_u32_le(spent + 49, 1);
    spent[53] = 0x51;
    rc = sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO utxo_apply_delta "
        "(height, branch_hash, spent_blob, added_blob) VALUES (?,?,?,?)",
        -1, &st, NULL);
    if (rc != SQLITE_OK)
        return false;
    sqlite3_bind_int(st, 1, height);
    sqlite3_bind_blob(st, 2, branch->data, 32, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, spent, (int)sizeof(spent), SQLITE_STATIC);
    sqlite3_bind_blob(st, 4, &added, 1, SQLITE_STATIC);
    rc = sqlite3_step(st); /* raw-sql-ok:test-fixture-seeding */
    sqlite3_finalize(st);
    return rc == SQLITE_DONE;
}

static int uc_case_framed(const unsigned char magic[4])
{
    int failures = 0;
    char dir[256];
    struct byte_stream payload;
    struct block_undo direct, got;
    uint64_t before;
    bool wrote = false;
    test_make_tmpdir(dir, sizeof(dir), "undo_cache", "framed");
    block_undo_init(&direct);
    block_undo_init(&got);
    TEST("undo_cache: framed rev read is payload-sized and bit-identical") {
        ASSERT(uc_payload(&payload, 50));
        wrote = uc_write(dir, magic, payload.data, payload.size,
                         (uint32_t)payload.size, UC_FILE, true);
        ASSERT(wrote);
        ASSERT(uc_direct(payload.data, payload.size, &direct));
        bg_validation_undo_cache_reset();
        before = bg_validation_undo_cache_bytes_read();
        ASSERT(uc_read(dir, magic, 8, &got));
        ASSERT(uc_same(&direct, &got));
        ASSERT_EQ(bg_validation_undo_cache_bytes_read() - before,
                  8u + (uint64_t)payload.size);
        ASSERT(bg_validation_undo_cache_bytes_read() - before < UC_OLD_CAP);
        ASSERT_EQ(bg_validation_undo_cache_rev_opens(), 1);
        PASS();
    } _test_next:;
    block_undo_free(&direct);
    block_undo_free(&got);
    if (wrote)
        stream_free(&payload);
    bg_validation_undo_cache_reset();
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int uc_case_unframed(const unsigned char magic[4])
{
    int failures = 0;
    char dir[256];
    struct byte_stream payload;
    struct block_undo direct, got;
    uint64_t before;
    bool wrote = false;
    test_make_tmpdir(dir, sizeof(dir), "undo_cache", "unframed");
    block_undo_init(&direct);
    block_undo_init(&got);
    TEST("undo_cache: unframed rev bytes still deserialize") {
        ASSERT(uc_payload(&payload, 60));
        wrote = uc_write(dir, magic, payload.data, payload.size, 0,
                         8u + payload.size, false);
        ASSERT(wrote);
        ASSERT(uc_direct(payload.data, payload.size, &direct));
        bg_validation_undo_cache_reset();
        before = bg_validation_undo_cache_bytes_read();
        ASSERT(uc_read(dir, magic, 8, &got));
        ASSERT(uc_same(&direct, &got));
        ASSERT_EQ(bg_validation_undo_cache_bytes_read() - before,
                  8u + (uint64_t)payload.size);
        PASS();
    } _test_next:;
    block_undo_free(&direct);
    block_undo_free(&got);
    if (wrote)
        stream_free(&payload);
    bg_validation_undo_cache_reset();
    (void)test_rm_rf_recursive(dir);
    return failures;
}

/* nPos below the frame head never inspects a header. The payload sits at
 * that offset, which is the historical unframed fixture shape. */
static int uc_case_short_pos(const unsigned char magic[4])
{
    int failures = 0;
    char dir[256], path[512];
    struct byte_stream payload;
    struct block_undo direct, got;
    FILE *f;
    uint64_t before;
    bool wrote = false;
    test_make_tmpdir(dir, sizeof(dir), "undo_cache", "shortpos");
    block_undo_init(&direct);
    block_undo_init(&got);
    TEST("undo_cache: nPos < 8 uses the capped fallback") {
        ASSERT(uc_payload(&payload, 70));
        ASSERT(uc_mkdir_rev(dir, path, sizeof(path)));
        f = fopen(path, "wb");
        ASSERT(f != NULL);
        ASSERT_EQ(fwrite("xxxx", 1, 4, f), (size_t)4);
        ASSERT_EQ(fwrite(payload.data, 1, payload.size, f), payload.size);
        ASSERT_EQ(fclose(f), 0);
        wrote = true;
        ASSERT(uc_direct(payload.data, payload.size, &direct));
        bg_validation_undo_cache_reset();
        before = bg_validation_undo_cache_bytes_read();
        ASSERT(uc_read(dir, magic, 4, &got));
        ASSERT(uc_same(&direct, &got));
        ASSERT_EQ(bg_validation_undo_cache_bytes_read() - before,
                  (uint64_t)payload.size);
        PASS();
    } _test_next:;
    block_undo_free(&direct);
    block_undo_free(&got);
    if (wrote)
        stream_free(&payload);
    bg_validation_undo_cache_reset();
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int uc_case_reuse_and_shrink(const unsigned char magic[4])
{
    int failures = 0;
    char a[256], b[256];
    struct byte_stream small, bigpay;
    struct block_undo got;
    uint8_t *big = NULL;
    bool wrote_s = false, wrote_b = false;
    test_make_tmpdir(a, sizeof(a), "undo_cache", "reuse_a");
    test_make_tmpdir(b, sizeof(b), "undo_cache", "reuse_b");
    block_undo_init(&got);
    TEST("undo_cache: rev fd is reused, switched, and scratch shrinks") {
        ASSERT(uc_payload(&small, 50));
        wrote_s = uc_write(a, magic, small.data, small.size,
                           (uint32_t)small.size, 8u + small.size, true);
        ASSERT(wrote_s);
        ASSERT(uc_payload(&bigpay, 80));
        big = zcl_calloc(UC_BIG, 1, "uc big frame");
        ASSERT(big != NULL);
        memcpy(big, bigpay.data, bigpay.size);
        wrote_b = uc_write(b, magic, big, UC_BIG, UC_BIG, 8u + UC_BIG, true);
        ASSERT(wrote_b);
        bg_validation_undo_cache_reset();
        ASSERT(uc_read(a, magic, 8, &got));
        block_undo_free(&got);
        ASSERT(uc_read(a, magic, 8, &got));
        ASSERT_EQ(bg_validation_undo_cache_rev_opens(), 1);
        ASSERT_EQ(bg_validation_undo_cache_rev_held(), 1);
        block_undo_free(&got);
        ASSERT(uc_read(b, magic, 8, &got));
        ASSERT_EQ(bg_validation_undo_cache_rev_opens(), 2);
        ASSERT(bg_validation_undo_cache_scratch_cap() <= UC_KEEP);
        ASSERT_EQ(bg_validation_undo_cache_scratch_cap(), UC_BASE);
        bg_validation_undo_cache_reset();
        ASSERT_EQ(bg_validation_undo_cache_rev_held(), 0);
        ASSERT_EQ(bg_validation_undo_cache_reader_held(), 0);
        PASS();
    } _test_next:;
    block_undo_free(&got);
    if (wrote_s)
        stream_free(&small);
    if (big)
        stream_free(&bigpay);
    free(big);
    bg_validation_undo_cache_reset();
    (void)test_rm_rf_recursive(a);
    (void)test_rm_rf_recursive(b);
    return failures;
}

static int uc_case_bench(const unsigned char magic[4])
{
    int failures = 0;
    char dir[256], path[512], ddir[256];
    struct byte_stream payload;
    struct block block;
    struct uint256 prev, branch;
    struct block_index bi;
    struct block_undo u;
    int64_t t0, old_us, new_us, dold, dnew;
    uint64_t new_bytes;
    int i;
    bool store = false, wrote = false, built = false;
    test_make_tmpdir(dir, sizeof(dir), "undo_cache", "bench");
    test_make_tmpdir(ddir, sizeof(ddir), "undo_cache", "benchdb");
    block_init(&block);
    block_undo_init(&u);
    TEST("undo_cache: 1000-block framed rev and delta reader bench") {
        ASSERT(uc_payload(&payload, 50));
        wrote = uc_write(dir, magic, payload.data, payload.size,
                         (uint32_t)payload.size, UC_FILE, true);
        ASSERT(wrote);
        snprintf(path, sizeof(path), "%s/blocks/rev00000.dat", dir);
        ASSERT(uc_old_pread(path, 8) > 0);
        bg_validation_undo_cache_reset();
        t0 = platform_time_monotonic_us();
        for (i = 0; i < UC_N; i++) {
            ASSERT(uc_read(dir, magic, 8, &u));
            block_undo_free(&u);
        }
        new_us = platform_time_monotonic_us() - t0;
        new_bytes = bg_validation_undo_cache_bytes_read();
        ASSERT_EQ(bg_validation_undo_cache_rev_opens(), 1);
        ASSERT_EQ(new_bytes, (uint64_t)UC_N * (8u + payload.size));
        t0 = platform_time_monotonic_us();
        for (i = 0; i < UC_N; i++)
            ASSERT(uc_old_pread(path, 8) == (int64_t)UC_OLD_CAP);
        old_us = platform_time_monotonic_us() - t0;
        ASSERT(new_us < old_us);
        store = progress_store_open(ddir);
        ASSERT(store);
        ASSERT(uc_block(&block, &prev));
        built = true;
        memset(branch.data, 0x11, 32);
        ASSERT(uc_insert_delta(progress_store_db(), 7, &branch, &prev));
        block_index_init(&bi);
        bi.phashBlock = &branch;
        bi.nHeight = 7;
        bg_validation_undo_cache_reset();
        t0 = platform_time_monotonic_us();
        for (i = 0; i < UC_N; i++) {
            ASSERT(bg_validation_read_delta_undo(&u, &block, &bi));
            block_undo_free(&u);
        }
        dnew = platform_time_monotonic_us() - t0;
        ASSERT_EQ(bg_validation_undo_cache_reader_opens(), 1);
        ASSERT_EQ(bg_validation_undo_cache_reader_held(), 1);
        bg_validation_undo_cache_reset();
        t0 = platform_time_monotonic_us();
        for (i = 0; i < UC_N; i++) {
            sqlite3 *reader = progress_store_open_reader();
            enum utxo_apply_delta_undo_status st = UTXO_DELTA_UNDO_ERROR;
            ASSERT(reader != NULL);
            st = utxo_apply_delta_block_undo_load(reader, 7, &branch, &block, &u);
            sqlite3_close(reader);
            ASSERT_EQ(st, UTXO_DELTA_UNDO_FOUND);
            block_undo_free(&u);
        }
        dold = platform_time_monotonic_us() - t0;
        ASSERT(dnew < dold);
        printf("(rev %lld us -> %lld us, %llu B vs %llu B; delta %lld us -> %lld us) ",
               (long long)old_us, (long long)new_us,
               (unsigned long long)((uint64_t)UC_N * UC_OLD_CAP),
               (unsigned long long)new_bytes,
               (long long)dold, (long long)dnew);
        PASS();
    } _test_next:;
    block_undo_free(&u);
    if (built)
        block_free(&block);
    if (wrote)
        stream_free(&payload);
    if (store)
        progress_store_close();
    bg_validation_undo_cache_reset();
    (void)test_rm_rf_recursive(dir);
    (void)test_rm_rf_recursive(ddir);
    return failures;
}

int test_bg_validation_undo_cache_cases(void)
{
    const struct chain_params *cp = chain_params_get();
    int failures = 0;
    if (!cp)
        return 1;
    failures += uc_case_framed(cp->pchMessageStart);
    failures += uc_case_unframed(cp->pchMessageStart);
    failures += uc_case_short_pos(cp->pchMessageStart);
    failures += uc_case_reuse_and_shrink(cp->pchMessageStart);
    failures += uc_case_bench(cp->pchMessageStart);
    bg_validation_undo_cache_reset();
    return failures;
}
