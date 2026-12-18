/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"

#include "base/serialize_le.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "config/boot.h"
#include "config/boot_blkidx_ladder.h"
#include "config/boot_shutdown_marker.h"
#include "controllers/sync_controller.h"
#include "crypto/sha3.h"
#include "models/database.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "services/block_index_loader.h"
#include "services/block_index_snapshot.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BIS_N 6u
#define BIS_PREV_OFFSET 32u
#define BIS_HEADER_PAYLOAD_OFFSET 128u
#define BIS_STAMP_DIGEST_OFFSET 56u

#define BIS_CHECK(name, expr) do {                                      \
    printf("block_index_snapshot: %s... ", (name));                    \
    if (expr) printf("OK\n");                                           \
    else { printf("FAIL\n"); failures++; }                              \
} while (0)

struct bis_fixture {
    struct main_state state;
    struct block_index *rows[BIS_N];
    struct uint256 hashes[BIS_N];
    struct block_index_snapshot_expectation expected;
};

static void bis_make_hash(struct uint256 *hash, size_t i,
                          const struct chain_params *params)
{
    if (i == 0) {
        *hash = params->consensus.hashGenesisBlock;
        return;
    }
    memset(hash, 0, sizeof(*hash));
    hash->data[0] = (uint8_t)i;
    hash->data[1] = 0x53;
    hash->data[31] = 0xa5;
}

static void bis_fill_scalars(struct block_index *row, size_t i)
{
    row->nHeight = (int32_t)i;
    row->nFile = i == 0 ? -1 : (int)(i % 3);
    row->nDataPos = 1000u + (uint32_t)i;
    row->nUndoPos = 2000u + (uint32_t)i;
    row->nTx = (uint32_t)i + 1;
    row->nChainTx = 100u + (uint32_t)i;
    row->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA |
                   (i % 2 ? BLOCK_HAVE_UNDO : 0);
    row->nVersion = 4 + (int32_t)i;
    row->nTime = 1700000000u + (uint32_t)i;
    row->nBits = 0x1f07ffff;
    row->nSequenceId = 10u + (uint32_t)i;
    row->nCachedBranchId = -100 + (int64_t)i;
    row->nSproutValue = 1000 + (int64_t)i;
    row->nChainSproutValue = 2000 + (int64_t)i;
    row->nSaplingValue = 3000 + (int64_t)i;
    row->nChainSaplingValue = 4000 + (int64_t)i;
    row->has_sprout_value = true;
    row->has_chain_sprout_value = true;
    row->has_chain_sapling_value = true;
    for (size_t limb = 0; limb < 8; limb++)
        row->nChainWork.pn[limb] = (uint32_t)(i + 1) * 0x100u + (uint32_t)limb;
    memset(row->hashFinalSaplingRoot.data, 0, 32);
    row->hashFinalSaplingRoot.data[0] = (uint8_t)(0x40 + i);
}

static bool bis_fill_extension(struct block_index *row, size_t i)
{
    if (i != 1 && i != 2) return true;
    struct uint256 merkle = {0}, nonce = {0};
    merkle.data[0] = (uint8_t)(0x60 + i);
    nonce.data[0] = (uint8_t)(0x70 + i);
    if (!block_index_set_merkle_nonce(row, &merkle, &nonce)) return false;
    static const unsigned char solution[] = {0xde, 0xad, 0xbe, 0xef};
    return i != 2 || block_index_set_solution(row, solution, sizeof(solution));
}

static bool bis_fixture_init(struct bis_fixture *fixture,
                             const struct chain_params *params)
{
    memset(fixture, 0, sizeof(*fixture));
    main_state_init(&fixture->state);
    for (size_t i = 0; i < BIS_N; i++) {
        bis_make_hash(&fixture->hashes[i], i, params);
        struct block_index *row = chainstate_insert_block_index(
            (struct chainstate *)&fixture->state, &fixture->hashes[i]);
        if (!row) return false;
        fixture->rows[i] = row;
        bis_fill_scalars(row, i);
        row->pprev = i ? fixture->rows[i - 1] : NULL;
        row->pskip = i > 1 ? fixture->rows[i - 2] : NULL;
        if (!bis_fill_extension(row, i)) return false;
    }
    fixture->expected.entry_count = BIS_N;
    fixture->expected.tip_height = BIS_N - 1;
    memcpy(fixture->expected.tip_hash, fixture->hashes[BIS_N - 1].data, 32);
    return true;
}

static void bis_fixture_free(struct bis_fixture *fixture)
{
    main_state_free(&fixture->state);
}

static bool bis_save(const char *dir, struct bis_fixture *fixture,
                     const struct chain_params *params)
{
    return block_index_snapshot_save(
        dir, &fixture->state, params, fixture->rows[BIS_N - 1]).ok;
}

static bool bis_open_pair(const char *dir_a, const char *dir_b,
                          const char *leaf, FILE **fa, FILE **fb)
{
    *fa = NULL;
    *fb = NULL;
    char path_a[768], path_b[768];
    int a = snprintf(path_a, sizeof(path_a), "%s/%s", dir_a, leaf);
    int b = snprintf(path_b, sizeof(path_b), "%s/%s", dir_b, leaf);
    if (a < 0 || b < 0 || (size_t)a >= sizeof(path_a) ||
        (size_t)b >= sizeof(path_b))
        return false;
    *fa = fopen(path_a, "rb");
    *fb = fopen(path_b, "rb");
    if (*fa && *fb) return true;
    if (*fa) fclose(*fa);
    if (*fb) fclose(*fb);
    return false;
}

static bool bis_streams_equal(FILE *fa, FILE *fb)
{
    for (;;) {
        uint8_t a_buf[512], b_buf[512];
        size_t an = fread(a_buf, 1, sizeof(a_buf), fa);
        size_t bn = fread(b_buf, 1, sizeof(b_buf), fb);
        if (an != bn || memcmp(a_buf, b_buf, an) != 0) return false;
        if (an < sizeof(a_buf)) break;
    }
    return !ferror(fa) && !ferror(fb);
}

static bool bis_files_equal(const char *dir_a, const char *dir_b,
                            const char *leaf)
{
    FILE *fa, *fb;
    if (!bis_open_pair(dir_a, dir_b, leaf, &fa, &fb)) return false;
    bool same = bis_streams_equal(fa, fb);
    if (fclose(fa) != 0) same = false;
    if (fclose(fb) != 0) same = false;
    return same;
}

static struct block_index *bis_loaded_tip(struct main_state *loaded,
    const struct block_index_snapshot_expectation *expected)
{
    struct uint256 hash;
    memcpy(hash.data, expected->tip_hash, 32);
    return block_map_find(&loaded->map_block_index, &hash);
}

static struct block_index *bis_loaded_base(struct main_state *loaded,
                                           const struct chain_params *params)
{
    return block_map_find(&loaded->map_block_index,
                          &params->consensus.hashGenesisBlock);
}

static int bis_roundtrip(const struct chain_params *params)
{
    int failures = 0;
    char first[256], second[256];
    if (!test_mkdtemp(first, sizeof(first), "bis_round_a") ||
        !test_mkdtemp(second, sizeof(second), "bis_round_b"))
        return 1;
    struct bis_fixture source;
    bool setup = bis_fixture_init(&source, params) &&
                 bis_save(first, &source, params);
    struct main_state loaded;
    main_state_init(&loaded);
    struct zcl_result read = block_index_snapshot_load(
        first, &loaded, params, &source.expected);
    struct block_index *tip = bis_loaded_tip(&loaded, &source.expected);
    struct block_index *base = bis_loaded_base(&loaded, params);
    BIS_CHECK("save and indexed reload preserve the whole map",
              setup && read.ok && loaded.map_block_index.size == BIS_N &&
              tip && tip->pprev && tip->pprev->nHeight == BIS_N - 2 &&
              tip->pskip && tip->pskip->nHeight == BIS_N - 3);
    bool saved_again = read.ok && tip &&
        block_index_snapshot_save(second, &loaded, params, tip).ok;
    BIS_CHECK("reload and re-save are byte-identical",
              saved_again &&
              bis_files_equal(first, second, ".block_index.snapshot") &&
              bis_files_equal(first, second, ".block_index.snapshot.verified"));
    main_state_free(&loaded);
    block_index_snapshot_test_free_rows(base, BIS_N);
    bis_fixture_free(&source);
    test_cleanup_tmpdir(first);
    test_cleanup_tmpdir(second);
    return failures;
}

static bool bis_read_whole(const char *dir, const char *leaf,
                           uint8_t **data_out, size_t *size_out)
{
    char path[768];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path)) return false;
    uint64_t size = 0;
    bool ok = platform_positioned_file_size(&file, &size) &&
              size > 0 && size <= SIZE_MAX;
    uint8_t *data = ok ? zcl_malloc((size_t)size, "bis test image") : NULL;
    if (ok) ok = data != NULL;
    if (ok)
        ok = platform_positioned_file_read(&file, data, (size_t)size, 0) ==
             (int64_t)size;
    platform_positioned_file_close(&file);
    if (!ok) {
        free(data);
        return false;
    }
    *data_out = data;
    *size_out = (size_t)size;
    return true;
}

static bool bis_write_whole(const char *dir, const char *leaf,
                            const void *data, size_t size)
{
    char path[768];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_locked(path, &file)) return false;
    bool ok = platform_private_file_write_at(&file, data, size, 0) &&
              platform_private_file_flush(&file);
    platform_private_file_close(&file);
    return ok;
}

static bool bis_xor_byte(const char *dir, const char *leaf, size_t offset)
{
    char path[768];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_locked(path, &file)) return false;
    uint8_t byte;
    bool ok = platform_private_file_read_at(&file, &byte, 1, offset);
    byte ^= 1;
    if (ok) ok = platform_private_file_write_at(&file, &byte, 1, offset) &&
                 platform_private_file_flush(&file);
    platform_private_file_close(&file);
    return ok;
}

static bool bis_truncate_snapshot(const char *dir)
{
    char path[768];
    int n = snprintf(path, sizeof(path), "%s/.block_index.snapshot", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_locked(path, &file)) return false;
    uint64_t size = 0;
    bool ok = platform_private_file_size(&file, &size) && size > 1 &&
              platform_private_file_truncate(&file, size - 1) &&
              platform_private_file_flush(&file);
    platform_private_file_close(&file);
    return ok;
}

static bool bis_reseal_prev(const char *dir, bool cycle)
{
    uint8_t *image;
    size_t size;
    if (!bis_read_whole(dir, ".block_index.snapshot", &image, &size))
        return false;
    size_t offset = BLOCK_INDEX_SNAPSHOT_HEADER_SIZE +
                    BLOCK_INDEX_SNAPSHOT_RECORD_SIZE + BIS_PREV_OFFSET;
    zcl_write_i32_le(image + offset, cycle ? 1 : BIS_N);
    uint8_t digest[32];
    zcl_sha3_256(image + BLOCK_INDEX_SNAPSHOT_HEADER_SIZE,
                 size - BLOCK_INDEX_SNAPSHOT_HEADER_SIZE, digest);
    memcpy(image + BIS_HEADER_PAYLOAD_OFFSET, digest, 32);
    zcl_sha3_256(image, size, digest);
    bool ok = bis_write_whole(dir, ".block_index.snapshot", image, size);
    free(image);
    if (!ok) return false;
    char stamp_path[768];
    int n = snprintf(stamp_path, sizeof(stamp_path), "%s/%s", dir,
                     ".block_index.snapshot.verified");
    if (n < 0 || (size_t)n >= sizeof(stamp_path)) return false;
    struct platform_private_file stamp;
    platform_private_file_init(&stamp);
    if (!platform_private_file_open_locked(stamp_path, &stamp)) return false;
    ok = platform_private_file_write_at(&stamp, digest, sizeof(digest),
                                        BIS_STAMP_DIGEST_OFFSET) &&
         platform_private_file_flush(&stamp);
    platform_private_file_close(&stamp);
    return ok;
}

static bool bis_remove_stamp(const char *dir)
{
    char path[768];
    int n = snprintf(path, sizeof(path), "%s/.block_index.snapshot.verified", dir);
    return n > 0 && (size_t)n < sizeof(path) &&
           platform_private_file_unlink_missing_ok(path);
}

enum bis_mutation {
    BIS_MISSING_STAMP,
    BIS_SNAPSHOT_BYTE,
    BIS_STAMP_BYTE,
    BIS_TRUNCATED,
    BIS_TIP_MISMATCH,
    BIS_PREV_RANGE,
    BIS_PREV_CYCLE
};

static bool bis_mutate(const char *dir, enum bis_mutation mutation)
{
    switch (mutation) {
        case BIS_MISSING_STAMP: return bis_remove_stamp(dir);
        case BIS_SNAPSHOT_BYTE:
            return bis_xor_byte(dir, ".block_index.snapshot",
                                BLOCK_INDEX_SNAPSHOT_HEADER_SIZE + 1);
        case BIS_STAMP_BYTE:
            return bis_xor_byte(dir, ".block_index.snapshot.verified", 24);
        case BIS_TRUNCATED: return bis_truncate_snapshot(dir);
        case BIS_TIP_MISMATCH: return true;
        case BIS_PREV_RANGE: return bis_reseal_prev(dir, false);
        case BIS_PREV_CYCLE: return bis_reseal_prev(dir, true);
    }
    return false;
}

static bool bis_refusal(const char *dir,
    const struct block_index_snapshot_expectation *expected,
    const struct chain_params *params, bool prove_leveldb)
{
    struct main_state state;
    main_state_init(&state);
    struct zcl_result refused = block_index_snapshot_load(
        dir, &state, params, expected);
    bool ok = !refused.ok && state.map_block_index.size == 0;
    if (prove_leveldb) {
        struct zcl_result fallback = load_block_index(&state, params, NULL, false);
        ok = ok && fallback.ok && state.map_block_index.size == 1;
    }
    main_state_free(&state);
    return ok;
}

static bool bis_refusal_case(enum bis_mutation mutation,
                             const struct chain_params *params)
{
    char dir[256];
    if (!test_mkdtemp(dir, sizeof(dir), "bis_refusal")) return false;
    struct bis_fixture fixture;
    bool ok = bis_fixture_init(&fixture, params) &&
              bis_save(dir, &fixture, params) && bis_mutate(dir, mutation);
    struct block_index_snapshot_expectation expected = fixture.expected;
    if (mutation == BIS_TIP_MISMATCH) expected.tip_hash[0] ^= 1;
    if (ok)
        ok = bis_refusal(dir, &expected, params,
                         mutation == BIS_TRUNCATED);
    bis_fixture_free(&fixture);
    test_cleanup_tmpdir(dir);
    return ok;
}

static int bis_refusals(const struct chain_params *params)
{
    int failures = 0;
    BIS_CHECK("missing stamp fails closed",
              bis_refusal_case(BIS_MISSING_STAMP, params));
    BIS_CHECK("one snapshot byte tamper fails closed",
              bis_refusal_case(BIS_SNAPSHOT_BYTE, params));
    BIS_CHECK("one stamp byte tamper fails closed",
              bis_refusal_case(BIS_STAMP_BYTE, params));
    BIS_CHECK("truncation fails closed into the LevelDB loader",
              bis_refusal_case(BIS_TRUNCATED, params));
    BIS_CHECK("tip mismatch fails closed",
              bis_refusal_case(BIS_TIP_MISMATCH, params));
    BIS_CHECK("out-of-range parent index fails after valid re-sealing",
              bis_refusal_case(BIS_PREV_RANGE, params));
    BIS_CHECK("cyclic parent index fails after valid re-sealing",
              bis_refusal_case(BIS_PREV_CYCLE, params));
    return failures;
}

static bool bis_open_node_db(struct node_db *db,
    const struct block_index_snapshot_expectation *expected)
{
    memset(db, 0, sizeof(*db));
    return node_db_open(db, ":memory:") && db->open &&
           node_db_state_set_int(db, "sync_projection_tip_height",
                                 expected->tip_height) &&
           node_db_state_set(db, "sync_projection_tip_hash",
                             expected->tip_hash, 32);
}

static bool bis_write_clean_marker(const char *dir,
    const struct block_index_snapshot_expectation *expected)
{
    struct shutdown_clean_binding binding = {
        .valid = true, .schema_version = 3, .fr_valid = true,
        .fr_tip_height = expected->tip_height,
        .fr_coins_best_height = expected->tip_height,
        .fr_block_index_count = expected->entry_count,
        .fr_mmb_leaves = BIS_N,
    };
    memcpy(binding.fr_tip_hash, expected->tip_hash, 32);
    memcpy(binding.fr_coins_best_hash, expected->tip_hash, 32);
    char content[2048], path[768];
    int size = boot_shutdown_marker_format(content, sizeof(content), 1000,
                                            &binding);
    int n = snprintf(path, sizeof(path), "%s/.shutdown_clean", dir);
    if (size <= 0 || n < 0 || (size_t)n >= sizeof(path)) return false;
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file)) return false;
    bool ok = platform_private_file_write_at(&file, content, (size_t)size, 0) &&
              platform_private_file_flush(&file);
    platform_private_file_close(&file);
    return ok;
}

static void bis_ladder_free(struct boot_blkidx_load_ctx *load,
                            struct node_db *db,
                            const struct chain_params *params, bool snapshot)
{
    struct block_index *base = snapshot
        ? bis_loaded_base(load->st, params) : NULL;
    main_state_free(load->st);
    if (snapshot) block_index_snapshot_test_free_rows(base, BIS_N);
    node_db_close(db);
    boot_shutdown_marker_reset_for_test();
}

static bool bis_ladder_result(const struct boot_blkidx_load_ctx *load,
    const struct chain_params *params, bool clean, bool ok)
{
    size_t expected_count = clean ? BIS_N : 1;
    ok = ok && !load->genesis_failed &&
         load->st->map_block_index.size == expected_count &&
         block_map_find(&load->st->map_block_index,
                        &params->consensus.hashGenesisBlock);
    if (clean) ok = ok && load->loaded && !load->st->pindex_best_header;
    return ok;
}

static bool bis_ladder_case(const struct chain_params *params, bool clean)
{
    char dir[256];
    if (!test_mkdtemp(dir, sizeof(dir), "bis_ladder")) return false;
    struct bis_fixture fixture;
    bool ok = bis_fixture_init(&fixture, params) &&
              bis_save(dir, &fixture, params);
    struct node_db db = {0};
    if (ok) ok = bis_open_node_db(&db, &fixture.expected);
    boot_shutdown_marker_reset_for_test();
    if (ok && clean) {
        ok = bis_write_clean_marker(dir, &fixture.expected) &&
             !boot_shutdown_marker_detect_unclean(dir);
    }
    struct main_state loaded;
    main_state_init(&loaded);
    struct app_context app = {.datadir = dir};
    struct boot_blkidx_load_ctx load = {
        .ctx = &app, .st = &loaded, .ndb = &db, .params = params,
    };
    if (ok) boot_blkidx_run_ladder(&load);
    ok = bis_ladder_result(&load, params, clean, ok);
    bis_ladder_free(&load, &db, params, clean);
    bis_fixture_free(&fixture);
    test_cleanup_tmpdir(dir);
    return ok;
}

int block_index_snapshot_cases(void)
{
    int failures = 0;
    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *params = chain_params_get();
    failures += bis_roundtrip(params);
    failures += bis_refusals(params);
    BIS_CHECK("verified-clean ladder accepts the snapshot",
              bis_ladder_case(params, true));
    BIS_CHECK("missing clean binding ignores the snapshot and falls back",
              bis_ladder_case(params, false));
    chain_params_select(CHAIN_MAIN);
    return failures;
}
