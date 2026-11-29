/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Opt-in public-history qualification of the real background undo retry. */
#include "test/test_core.h"
#include "adapters/outbound/persistence/bg_validation_store_sqlite.h"
#include "base/hex.h"
#include "chain/chainparams.h"
#include "crypto/sha256.h"
#include "models/database.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "services/bg_validation_service.h"
#include "services/block_index_loader.h"
#include "services/undo_rev_index.h"
#include "storage/disk_block_io.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define BGU_HEIGHT 100546
#define BGU_ARCHIVE_SHA "6847ca22dff138933eb23f8eb085696117175add76cc901fbe0abea0780981cf"
#define BGU_BLOCK_SHA "6d364f4b9b4a95ca40561027b7519496025e91fd409b6f0d37695e5ed0b7a410"
#define BGU_UNDO_SHA "fde5ca30bb8e0f3baf5d4faadaed8153f403311c514ec1515310e8bf3dd12b8f"
#define BGU_TIP "000006e2dce07d2d62bf7221bae69c60aa9958d2fd10e74fd05fd80445dfdf2a"
#define BGU_BLOCK "00000001baaf44cfb873249e4e5d1d2b271e7eb74199c8c3a0cb464345863cf0"
#define BGU_PARENT "00000004b5862e51f08eb102c28e166a48629664fcfbc69afa57a5eca101e7f7"

#if !defined(_WIN32)
static int bgu_retries;
static void bgu_no_sleep(int ms) { if (ms == 1000) ++bgu_retries; }

static bool bgu_hash_stream(FILE *in, FILE *out, struct sha256_ctx *sha)
{
    unsigned char buf[8192];
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), in);
        if (n) {
            sha256_write(sha, buf, n);
            if (out && fwrite(buf, 1, n, out) != n) return false;
        }
        if (n < sizeof(buf)) return !ferror(in);
    }
}

/* The source is read only. Output, when requested, is a new owned scratch file. */
static bool bgu_pinned_file(const char *source, const char *destination,
                            const char *expected)
{
    FILE *in = fopen(source, "rb"), *out = NULL;
    struct sha256_ctx sha;
    unsigned char digest[32];
    char hex[65];
    struct stat st;
    bool ok = in && fstat(fileno(in), &st) == 0 && S_ISREG(st.st_mode);
    if (ok && destination) {
        out = fopen(destination, "wbx");
        ok = out != NULL;
    }
    sha256_init(&sha);
    if (ok) ok = bgu_hash_stream(in, out, &sha);
    sha256_finalize(&sha, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    if (in && fclose(in)) ok = false;
    if (out && fclose(out)) ok = false;
    return ok && strcmp(hex, expected) == 0;
}

static bool bgu_path(char *out, size_t cap, const char *root, const char *leaf)
{
    int n = snprintf(out, cap, "%s/%s", root, leaf);
    return n > 0 && (size_t)n < cap;
}

static bool bgu_stage(const char *history, const char *view, const char *scratch)
{
    char src[4096], dst[4096];
    if (!bgu_path(src, sizeof(src), history, "block_index.bin") ||
        !bgu_pinned_file(src, NULL, BGU_ARCHIVE_SHA) ||
        !bgu_path(dst, sizeof(dst), scratch, "blocks") || mkdir(dst, 0700)) return false;
    if (!bgu_path(src, sizeof(src), view, "blocks/blk00002.dat") ||
        !bgu_path(dst, sizeof(dst), scratch, "blocks/blk00002.dat") ||
        !bgu_pinned_file(src, dst, BGU_BLOCK_SHA)) return false;
    return bgu_path(src, sizeof(src), view, "blocks/rev00002.dat") &&
        bgu_path(dst, sizeof(dst), scratch, "blocks/rev00002.dat") &&
        bgu_pinned_file(src, dst, BGU_UNDO_SHA);
}

static bool bgu_transparent_block(const struct block_index *idx, const char *dir)
{
    struct block block;
    struct uint256 hash;
    size_t inputs = 0;
    block_init(&block);
    bool ok = read_block_from_disk_index_pread(&block, idx, dir);
    if (ok) {
        block_get_hash(&block, &hash);
        ok = uint256_eq(&hash, idx->phashBlock);
        for (size_t i = 0; i < block.num_vtx; ++i) {
            const struct transaction *tx = &block.vtx[i];
            if (i) inputs += tx->num_vin;
            if (tx->num_joinsplit || tx->num_shielded_spend ||
                tx->num_shielded_output || tx->ironwood_value_balance) ok = false;
        }
    }
    block_free(&block);
    return ok && inputs > 0;
}

static bool bgu_read_persisted(struct bg_validation_service *svc, int expected)
{
    int height = -1;
    int64_t skips = -1;
    return svc->progress_store.load_progress(svc->progress_store.self, &height) &&
        svc->progress_store.load_skips(svc->progress_store.self, &skips) &&
        height == expected && skips == 0 &&
        atomic_load(&svc->progress.verified_height) == expected &&
        atomic_load(&svc->progress.script_verif_skipped_no_undo) == 0;
}

static bool bgu_reopen(struct node_db *ndb, const char *dbpath,
                       struct bg_validation_service *svc, int expected)
{
    node_db_close(ndb);
    return node_db_open(ndb, dbpath) &&
        bg_validation_store_sqlite_bind(ndb, &svc->progress_store) &&
        bgu_read_persisted(svc, expected);
}

static bool bgu_exhaust(const char *dir, const struct chain_params *cp,
                        const struct block_index *idx)
{
    struct uint256 fake;
    for (int i = 0; i < 8; ++i) {
        struct block_undo undo;
        memset(fake.data, 0xa0 + i, sizeof(fake.data));
        enum undo_rev_status status = undo_rev_shared_read(dir, cp->pchMessageStart,
                                                            &fake, 2, NULL, NULL, &undo);
        block_undo_free(&undo);
        if (status != UNDO_REV_NOT_FOUND) return false;
    }
    struct block_undo undo;
    enum undo_rev_status status = undo_rev_shared_read(dir, cp->pchMessageStart,
                                idx->pprev->phashBlock, 2, NULL, NULL, &undo);
    block_undo_free(&undo);
    return status == UNDO_REV_DEFERRED;
}

static bool bgu_rounds(struct bg_validation_service *svc, struct node_db *ndb,
                       const char *dbpath, const char *dir, const struct chain_params *cp)
{
    bgu_retries = 0;
    bg_validation_test_set_row_backoff_stubs(NULL, bgu_no_sleep);
    uint64_t before = bg_validation_undo_from_rev_scan_blocks();
    bool first = bg_validation_test_catch_up_round(svc, BGU_HEIGHT, dir, cp, 1);
    bool held = !first && bgu_retries == 9 &&
        atomic_load(&svc->progress.state) == BG_VALIDATION_COMPLETE &&
        bgu_reopen(ndb, dbpath, svc, BGU_HEIGHT - 1) &&
        bg_validation_undo_from_rev_scan_blocks() == before &&
        atomic_load(&svc->progress.sigs_verified) == 0;
    bool success = false;
    if (held) {
        platform_sleep_ms(11000); /* allow one real locator scan credit to refill */
        success = bg_validation_test_catch_up_round(svc, BGU_HEIGHT, dir, cp, 1) &&
            bgu_reopen(ndb, dbpath, svc, BGU_HEIGHT) &&
            bg_validation_undo_from_rev_scan_blocks() == before + 1 &&
            atomic_load(&svc->progress.sigs_verified) == 1;
    }
    bg_validation_test_set_row_backoff_stubs(NULL, NULL);
    printf("bg undo credit: deferred=%s retries=%d resumed=%s\n",
           held ? "observed" : "failed", bgu_retries, success ? "observed" : "failed");
    return held && success;
}

static struct block_index *bgu_target(struct main_state *ms, const char *scratch)
{
    struct uint256 expected, parent;
    struct block_index *idx = active_chain_at(&ms->chain_active, BGU_HEIGHT);
    uint256_set_hex(&expected, BGU_BLOCK); uint256_set_hex(&parent, BGU_PARENT);
    if (!idx || !idx->pprev || !idx->phashBlock || !idx->pprev->phashBlock ||
        !uint256_eq(idx->phashBlock, &expected) || !uint256_eq(idx->pprev->phashBlock, &parent) ||
        block_index_file_load(idx) != 2 || !bgu_transparent_block(idx, scratch)) return NULL;
    /* The target is an imported index with no retained direct undo offset. */
    idx->nStatus &= ~BLOCK_HAVE_UNDO; idx->nUndoPos = 0;
    return idx;
}

static bool bgu_service(struct main_state *ms, struct block_index *idx,
                        const char *scratch, const char *dbpath)
{
    struct node_db ndb;
    struct bg_validation_service svc;
    if (!node_db_open(&ndb, dbpath)) return false;
    const struct chain_params *cp = chain_params_get();
    bg_validation_init(&svc, ms, &ndb, scratch, cp);
    atomic_store(&svc.progress.verified_height, BGU_HEIGHT - 1);
    atomic_store(&svc.progress.chain_height, BGU_HEIGHT - 1);
    atomic_store(&svc.progress.state, BG_VALIDATION_COMPLETE);
    bool ok = svc.progress_store.save_progress(svc.progress_store.self, BGU_HEIGHT - 1) &&
        svc.progress_store.save_skips(svc.progress_store.self, 0) &&
        bgu_exhaust(scratch, cp, idx) && bgu_rounds(&svc, &ndb, dbpath, scratch, cp);
    node_db_close(&ndb);
    return ok;
}

static bool bgu_run(const char *history, const char *view)
{
    char scratch[512], dbpath[1024];
    struct main_state *ms = zcl_calloc(1, sizeof(*ms), "bg credit fixture");
    struct block_index_history_arena arena = {0};
    struct uint256 tip;
    bool initialized = false, ok = false;
    if (!ms || !test_mkdtemp(scratch, sizeof(scratch), "bg_credit")) goto done;
    if (!bgu_stage(history, view, scratch) || !bgu_path(dbpath, sizeof(dbpath), scratch, "progress.db")) goto cleanup;
    chain_params_select(CHAIN_MAIN);
    main_state_init(ms); initialized = true;
    uint256_set_hex(&tip, BGU_TIP);
    if (!block_index_history_archive_open(ms, history, 3500000, 3335903,
                                          tip.data, NULL, &arena).ok) goto cleanup;
    struct block_index *idx = bgu_target(ms, scratch);
    if (idx) ok = bgu_service(ms, idx, scratch, dbpath);
cleanup:
    if (initialized) { main_state_free(ms); block_index_history_arena_release(&arena); }
    if (test_rm_rf_recursive(scratch) != 0) ok = false;
    chain_params_select(CHAIN_MAIN);
done:
    free(ms);
    return ok;
}
#endif

int test_bg_validation_credit_retry(void)
{
    const char *required = getenv("ZCL_TEST_BG_UNDO_REQUIRED");
    const char *history = getenv("ZCL_TEST_BG_UNDO_HISTORY");
    const char *view = getenv("ZCL_TEST_BG_UNDO_VIEW");
    if (!required && !history && !view) {
        puts("UNOBSERVED (pinned external background undo fixture not requested)");
        return 0;
    }
    if (!required || strcmp(required, "1") || !history || !history[0] || !view || !view[0]) {
        puts("bg undo credit: required fixture inputs missing or invalid");
        return 1;
    }
#if defined(_WIN32)
    puts("bg undo credit: requested fixture is not supported on Windows");
    return 1;
#else
    return bgu_run(history, view) ? 0 : 1;
#endif
}
