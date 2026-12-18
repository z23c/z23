/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable cold-span unread-page (PROT_NONE) and dirtied-cold
 * safety tests for cold_ntx_clean in block_index_flat_cold_span.c,
 * topup_recover_ntx_from_disk() in block_index_loader_topup.c, and
 * topup_clean_measure() in block_index_topup_clean.c.
 * Wired from test_block_index_topup() so it runs under ONLY=block_index_topup. */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "chain/chain.h"
#include "core/amount.h"
#include "core/arith_uint256.h"
#include "core/uint256.h"
#include "models/block.h"
#include "models/database.h"
#include "primitives/block.h"
#include "services/block_index_loader.h"
#include "storage/block_index_projection.h"
#include "storage/coins_kv.h"
#include "storage/disk_block_io.h"
#include "storage/event_log.h"
#include "storage/event_log_payloads.h"
#include "storage/progress_store.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/mman.h>
#include <unistd.h>
#endif

#define TCOLD_CHECK(name, expr) do { \
    printf("block_index_topup_cold: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

static bool tcold_write_block(const char *dir, int ntx, uint32_t salt,
                              struct uint256 *hash_out,
                              struct disk_block_pos *pos_out)
{
    struct block b;
    block_init(&b);
    b.header.nVersion = 4;
    b.header.nTime = 1700000000u + salt;
    b.header.nBits = 0x2000ffffu;
    b.num_vtx = (size_t)ntx;
    b.vtx = zcl_calloc((size_t)ntx, sizeof(struct transaction), "tcold.vtx");
    if (!b.vtx)
        return false;
    for (int i = 0; i < ntx; i++) {
        transaction_init(&b.vtx[i]);
        b.vtx[i].version = 4;
        b.vtx[i].num_vout = 1;
        b.vtx[i].vout = zcl_calloc(1, sizeof(struct tx_out), "tcold.vout");
        if (!b.vtx[i].vout) {
            block_free(&b);
            return false;
        }
        b.vtx[i].vout[0].value = (int64_t)(1000 + i) * (int64_t)salt;
    }
    block_get_hash(&b, hash_out);
    disk_block_pos_init(pos_out);
    unsigned char msg_start[4] = {0x24, 0xe9, 0x27, 0x64};
    bool ok = write_block_to_disk(&b, pos_out, dir, msg_start);
    block_free(&b);
    return ok;
}

static void tcold_init_entry(struct block_index *bi, int h,
                             struct block_index *prev, uint32_t status,
                             int file, uint32_t data_pos, uint32_t ntx,
                             const struct uint256 *custom_hash)
{
    block_index_init(bi);
    bi->nHeight = h;
    bi->nStatus = status;
    bi->nFile = file;
    bi->nDataPos = data_pos;
    bi->nTx = ntx;
    bi->nBits = 0x2000ffffu;
    bi->nTime = 1700000000u + (uint32_t)h;
    bi->nVersion = 4;
    bi->pprev = prev;
    if (custom_hash) {
        bi->hashBlock = *custom_hash;
    } else {
        memset(&bi->hashBlock, 0, sizeof(bi->hashBlock));
        bi->hashBlock.data[0] = (uint8_t)(h & 0xff);
        bi->hashBlock.data[1] = (uint8_t)((h >> 8) & 0xff);
        bi->hashBlock.data[2] = 0x42;
    }
    bi->phashBlock = &bi->hashBlock;
    arith_uint256_set_u64(&bi->nChainWork, (uint64_t)h + 1u);
}

static bool tcold_emit_header(event_log_t *log, const struct uint256 *hash,
                              const struct uint256 *prev, int h,
                              uint32_t status, int file, uint32_t data_pos,
                              uint32_t ntx)
{
    struct ev_block_header ev = {0};
    memcpy(ev.hash, hash->data, 32);
    if (prev)
        memcpy(ev.hashPrev, prev->data, 32);
    ev.height = h;
    ev.nStatus = status;
    ev.nFile = file;
    ev.nDataPos = data_pos;
    ev.nTime = 1700000000u + (uint32_t)h;
    ev.nBits = 0x2000ffffu;
    ev.nVersion = 4;
    ev.nTx = ntx;
    uint8_t buf[512];
    size_t written = 0;
    return ev_block_header_serialize(&ev, NULL, buf, sizeof(buf), &written) &&
           event_log_append(log, EV_BLOCK_HEADER, buf, written) != UINT64_MAX;
}

static int tcold_check_build_flag(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    enum { N = 16, HOT = 2 };
    struct block_index rows[N];
    for (int i = 0; i < N; i++) {
        uint32_t st = (i == 1) ? BLOCK_VALID_TREE
                               : (BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA);
        int file = (i == 1) ? -1 : 0;
        uint32_t pos = (i == 1) ? 0u : 64u;
        uint32_t ntx = (i <= 1) ? 0u : 3u;
        tcold_init_entry(&rows[i], i, i ? &rows[i - 1] : NULL,
                         st, file, pos, ntx, NULL);
    }
    size_t bytes = (size_t)N * sizeof(rows[0]);
    size_t window = (size_t)HOT * sizeof(rows[0]);
    block_index_flat_cold_span_test_set_window(window);
    block_index_flat_cold_span_build(&ms, rows, bytes);

    struct block_index_flat_cold_span span = {0};
    bool ok1 = block_index_flat_cold_span_view(&ms, &span);
    TCOLD_CHECK("build sets cold_ntx_clean=true when h=0 and header-only lack nTx",
                ok1 && span.valid && span.cold_ntx_clean);
    block_index_flat_cold_span_release(&span);

    /* Now flip one cold HAVE_DATA entry (h=7) to nTx=0 -> must be false. */
    rows[7].nTx = 0;
    block_index_flat_cold_span_test_set_window(window);
    block_index_flat_cold_span_build(&ms, rows, bytes);
    bool ok2 = block_index_flat_cold_span_view(&ms, &span);
    TCOLD_CHECK("build sets cold_ntx_clean=false when cold HAVE_DATA has nTx=0",
                ok2 && span.valid && !span.cold_ntx_clean);
    block_index_flat_cold_span_release(&span);

    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    return failures;
}

static bool tcold_fill_dirty_rows(struct main_state *ms,
                                  struct block_index *rows, int n, int target,
                                  const struct uint256 *blk_hash)
{
    for (int i = 0; i < n; i++) {
        bool is_target = (i == target);
        tcold_init_entry(&rows[i], i, i ? &rows[i - 1] : NULL,
                         is_target ? BLOCK_VALID_TREE
                                   : (BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA),
                         is_target ? -1 : 0, is_target ? 0u : 64u,
                         is_target ? 0u : 2u, is_target ? blk_hash : NULL);
        if (!block_map_insert(&ms->map_block_index, &rows[i].hashBlock, &rows[i]))
            return false;
    }
    return true;
}

static int tcold_check_dirtied_cold_recovers(void)
{
    int failures = 0;
    char dir[256], log_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "topup", "colddirty");
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;
    struct main_state ms;
    main_state_init(&ms);

    enum { N = 16, HOT = 2, TARGET = 10 };
    struct block_index rows[N];
    memset(rows, 0, sizeof(rows));
    struct uint256 blk_hash;
    struct disk_block_pos pos;
    bool ready = log && bip &&
                 tcold_write_block(dir, 3, 19u, &blk_hash, &pos) &&
                 tcold_fill_dirty_rows(&ms, rows, N, TARGET, &blk_hash);
    if (ready) {
        block_index_flat_cold_span_test_set_window((size_t)HOT * sizeof(rows[0]));
        block_index_flat_cold_span_build(&ms, rows, (size_t)N * sizeof(rows[0]));
    }

    struct block_index_flat_cold_span span = {0};
    bool clean_before = block_index_flat_cold_span_view(&ms, &span) &&
                        span.valid && span.cold_ntx_clean;
    block_index_flat_cold_span_release(&span);

    /* Top-up applies HAVE_DATA with nTx=0 to cold entry TARGET: must dirty
     * the cold span and recover nTx=3 from disk rather than skipping it. */
    bool emitted = ready &&
        tcold_emit_header(log, &blk_hash, &rows[TARGET - 1].hashBlock,
                          TARGET, BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                          pos.nFile, pos.nPos, 0u);
    bool ran = emitted && block_index_projection_topup_with(bip, &ms, dir);
    TCOLD_CHECK("dirtied cold entry disables skip and recovers nTx=3 from disk",
                clean_before && ran && rows[TARGET].nTx == 3u);

    block_index_flat_cold_span_test_reset();
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    main_state_free(&ms);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

#if !defined(_WIN32)
static bool tcold_mmap_arena(size_t n, struct block_index **out,
                             size_t *bytes_out, size_t *page_out)
{
    long p = sysconf(_SC_PAGESIZE);
    if (p <= 0)
        return false;
    *page_out = (size_t)p;
    *bytes_out = n * sizeof(struct block_index);
    void *mem = mmap(NULL, *bytes_out, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        return false;
    *out = (struct block_index *)mem;
    return true;
}

static bool tcold_protect_interior(uintptr_t lo, uintptr_t hi, size_t page,
                                   uintptr_t *plo, uintptr_t *phi)
{
    *plo = (lo + page - 1u) & ~(page - 1u);
    *phi = hi & ~(page - 1u);
    return *phi > *plo &&
           mprotect((void *)*plo, *phi - *plo, PROT_NONE) == 0;
}

static bool tcold_fill_prot_rows(struct main_state *ms,
                                 struct block_index *arena, int n,
                                 const struct uint256 *hot_hash,
                                 const struct disk_block_pos *hot_pos)
{
    for (int i = 0; i < n; i++) {
        bool is_hot = (i == n - 1);
        tcold_init_entry(&arena[i], i, i ? &arena[i - 1] : NULL,
                         BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                         is_hot ? hot_pos->nFile : 0,
                         is_hot ? hot_pos->nPos : 64u,
                         is_hot ? 0u : 2u,
                         is_hot ? hot_hash : NULL);
        if (!block_map_insert(&ms->map_block_index, &arena[i].hashBlock, &arena[i]))
            return false;
    }
    return true;
}

static int tcold_check_prot_none_projection_topup(void)
{
    int failures = 0;
    enum { N = 1024, HOT = 64 };
    struct block_index *arena = NULL;
    size_t bytes = 0, page = 0;
    if (!tcold_mmap_arena(N, &arena, &bytes, &page)) {
        TCOLD_CHECK("prot_none projection topup: mmap arena", false);
        return failures;
    }

    char dir[256], log_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "topup", "coldprot");
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;
    struct main_state ms;
    main_state_init(&ms);

    struct uint256 hot_hash;
    struct disk_block_pos hot_pos;
    bool ready = log && bip &&
                 tcold_write_block(dir, 2, 31u, &hot_hash, &hot_pos) &&
                 tcold_fill_prot_rows(&ms, arena, N, &hot_hash, &hot_pos);
    block_index_flat_cold_span_test_set_window((size_t)HOT * sizeof(arena[0]));
    block_index_flat_cold_span_build(&ms, arena, bytes);

    struct block_index_flat_cold_span span = {0};
    bool viewed = block_index_flat_cold_span_view(&ms, &span);
    uintptr_t plo = 0, phi = 0;
    bool locked = ready && viewed && span.valid && span.cold_ntx_clean &&
                  tcold_protect_interior(span.lo, span.hi, page, &plo, &phi);
    block_index_flat_cold_span_release(&span);

    /* Runs topup_recover_ntx_from_disk() while cold pages are PROT_NONE:
     * any dereference of a cold entry raises SIGSEGV immediately. */
    bool ok = locked && block_index_projection_topup_with(bip, &ms, dir);
    TCOLD_CHECK("PROT_NONE cold span unread during projection topup + hot nTx=2 recovered",
                ok && arena[N - 1].nTx == 2u);

    if (locked)
        (void)mprotect((void *)plo, phi - plo, PROT_READ | PROT_WRITE);
    block_index_flat_cold_span_test_reset();
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    main_state_free(&ms);
    (void)munmap(arena, bytes);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static bool tcold_seed_node_db_window(struct node_db *ndb,
                                      struct block_index *arena,
                                      int lo, int hi)
{
    static uint8_t dummy_sol[1] = {0};
    if (!node_db_begin_immediate(ndb))
        return false;
    bool ok = true;
    for (int h = lo; ok && h <= hi; h++) {
        struct db_block row = {0};
        row.height = h;
        memcpy(row.hash, arena[h].hashBlock.data, 32);
        memcpy(row.prev_hash, arena[h - 1].hashBlock.data, 32);
        row.merkle_root[0] = 0x11;
        row.solution = dummy_sol;
        row.solution_len = sizeof(dummy_sol);
        row.version = 4;
        row.time = arena[h].nTime;
        row.bits = arena[h].nBits;
        row.num_tx = (int)arena[h].nTx;
        row.file_num = arena[h].nFile;
        row.data_pos = (int)arena[h].nDataPos;
        row.status = 3;
        ok = db_block_save(ndb, &row);
    }
    return ok ? node_db_commit(ndb) : (node_db_rollback(ndb), false);
}

static bool tcold_seed_clean_fixture(struct main_state *ms,
                                     struct node_db *ndb, sqlite3 *prog,
                                     struct block_index *arena,
                                     int n, int seed, int best)
{
    if (!ndb->open || !prog)
        return false;
    for (int i = 0; i < n; i++) {
        tcold_init_entry(&arena[i], i, i ? &arena[i - 1] : NULL,
                         BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                         0, 64u + (uint32_t)i, 2u, NULL);
        if (!block_map_insert(&ms->map_block_index,
                              &arena[i].hashBlock, &arena[i]))
            return false;
    }
    return node_db_state_set_int(ndb, "cold_import_seed_anchor_height", seed) &&
           node_db_state_set(ndb, "cold_import_seed_anchor_hash",
                             arena[seed].hashBlock.data, 32) &&
           coins_kv_ensure_schema(prog) &&
           coins_kv_set_applied_height_in_tx(prog, best + 1) &&
           tcold_seed_node_db_window(ndb, arena, seed + 1, best);
}

static int tcold_check_prot_none_clean_mark(void)
{
    int failures = 0;
    /* N=2177: cold=[0..1023] (max_height=1023, >=200 KiB for 64 KiB pages),
     * H_seed=1024, lo=1025 > 1023, coins_best=2176 -> clean_to=1152 >= 1025. */
    enum { N = 2177, COLD = 1024, HOT = N - COLD, SEED = COLD, BEST = N - 1 };
    struct block_index *arena = NULL;
    size_t bytes = 0, page = 0;
    if (!tcold_mmap_arena(N, &arena, &bytes, &page)) {
        TCOLD_CHECK("prot_none clean mark: mmap arena", false);
        return failures;
    }

    char dir[256], ndb_path[320];
    test_make_tmpdir(dir, sizeof(dir), "topup", "coldclean");
    snprintf(ndb_path, sizeof(ndb_path), "%s/node.db", dir);
    struct node_db ndb = {0};
    struct main_state ms;
    main_state_init(&ms);
    bool db_ok = node_db_open(&ndb, ndb_path) && progress_store_open(dir);
    sqlite3 *prog = db_ok ? progress_store_db() : NULL;
    bool seeded = tcold_seed_clean_fixture(&ms, &ndb, prog, arena,
                                           N, SEED, BEST);

    block_index_flat_cold_span_test_set_window((size_t)HOT * sizeof(arena[0]));
    block_index_flat_cold_span_build(&ms, arena, bytes);
    struct block_index_flat_cold_span span = {0};
    bool viewed = block_index_flat_cold_span_view(&ms, &span);
    /* Exclude arena[0] (exception at h=0) from PROT_NONE; protect linked
     * cold entries [arena[1], span.hi). */
    uintptr_t plo = 0, phi = 0;
    bool locked = seeded && viewed && span.valid && span.max_height < SEED + 1 &&
                  tcold_protect_interior((uintptr_t)&arena[1], span.hi,
                                         page, &plo, &phi);
    block_index_flat_cold_span_release(&span);

    /* Call 1 records clean mark; Call 2 re-verifies clean mark — both call
     * topup_clean_measure() and must never dereference PROT_NONE cold pages. */
    bool ok1 = locked && block_index_node_db_topup_with(&ms, &ndb, prog, dir);
    uint8_t mark_buf[256];
    size_t mark_len = 0;
    bool mark_stored = ok1 &&
        node_db_state_get(&ndb, "nodedb_topup_clean",
                          mark_buf, sizeof(mark_buf), &mark_len) &&
        mark_len > 0;
    bool ok2 = mark_stored &&
               block_index_node_db_topup_with(&ms, &ndb, prog, dir);
    TCOLD_CHECK("PROT_NONE cold span unread during topup_clean record and resume",
                ok2);

    if (locked)
        (void)mprotect((void *)plo, phi - plo, PROT_READ | PROT_WRITE);
    block_index_flat_cold_span_test_reset();
    progress_store_close();
    if (ndb.open) node_db_close(&ndb);
    main_state_free(&ms);
    (void)munmap(arena, bytes);
    (void)test_rm_rf_recursive(dir);
    return failures;
}
#endif

int run_block_index_topup_cold(void);
int run_block_index_topup_cold(void)
{
    int failures = 0;
    failures += tcold_check_build_flag();
    failures += tcold_check_dirtied_cold_recovers();
#if !defined(_WIN32)
    failures += tcold_check_prot_none_projection_topup();
    failures += tcold_check_prot_none_clean_mark();
#endif
    return failures;
}
