/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Incremental in-place block-index flat save: the file it produces is
 * byte-identical to the full atomic rewrite, a crash between the payload sync
 * and the header write is rejected by the embedded verifier, and the full
 * rewrite remains the fallback (no file, or more than a quarter of the rows
 * changed). A stop that saved in place binds the projection after proving
 * only the changed rows, with the full proof's verdict. */

#include "test/test_core.h"
#include "test/long_dir_fixture.h"
#include "config/boot.h"
#include "config/boot_blkidx_ladder.h"
#include "services/block_index_loader.h"
#include "services/block_index_integrity.h"
#include "services/block_index_flat_anchor.h"
#include "../../../engine/services/src/block_index_flat_internal.h"
#include "base/serialize_le.h"
#include "chain/checkpoints.h"
#include "chain/chainparams.h"
#include "storage/block_index_projection.h"
#include "storage/event_log.h"
#include "storage/event_log_payloads.h"
#include "storage/sha3_sidecar_io.h"
#include "storage/node_db_runtime.h"
#include "models/block.h"
#include "validation/main_state.h"
#include "chain/chain.h"
#include "validation/accept_block_header.h"
#include "primitives/block.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern int g_block_index_flat_inplace_fault;

#define BFIP_CHECK(name, expr) do {                         \
    printf("block_index_flat_inplace: %s... ", (name));     \
    if ((expr)) printf("OK\n");                             \
    else { printf("FAIL\n"); failures++; }                  \
} while (0)

struct bfip_fixture {
    struct main_state ms;
    struct block_index *arena;
    size_t total, inserted;
};

static void bfip_hash(struct uint256 *h, size_t i)
{
    memset(h, 0, sizeof(*h));
    h->data[0] = (uint8_t)i; h->data[1] = (uint8_t)(i >> 8);
    h->data[2] = (uint8_t)(i >> 16); h->data[3] = 0xB7;
}

static bool bfip_open(struct bfip_fixture *f, size_t total)
{
    memset(f, 0, sizeof(*f));
    main_state_init(&f->ms);
    /* Keep the zeroed IBD tip age and no-checkpoint flag. */
    f->ms.nMaxTipAge = 0;
    f->ms.fCheckpointsEnabled = false;
    f->total = total;
    f->arena = calloc(total, sizeof(*f->arena)); // raw-alloc-ok:test
    if (!f->arena || !block_map_reserve(&f->ms.map_block_index, total + 16))
        return false;
    for (size_t i = 0; i < total; i++) {
        struct block_index *pi = &f->arena[i];
        block_index_init(pi);
        bfip_hash(&pi->hashBlock, i);
        pi->phashBlock = &pi->hashBlock;
        pi->pprev = i ? &f->arena[i - 1] : NULL;
        pi->nHeight = (int32_t)i; pi->nBits = 0x1f07ffff;
        pi->nTime = 1000000 + (uint32_t)i * 150; pi->nVersion = 4;
        pi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        pi->nTx = 1; pi->nDataPos = (uint32_t)(i * 200);
    }
    return true;
}

static bool bfip_insert_to(struct bfip_fixture *f, size_t upto)
{
    for (; f->inserted < upto; f->inserted++)
        if (!block_map_insert(&f->ms.map_block_index,
                              &f->arena[f->inserted].hashBlock,
                              &f->arena[f->inserted]))
            return false;
    return true;
}

static void bfip_close(struct bfip_fixture *f)
{
    main_state_free(&f->ms);
    free(f->arena); // raw-alloc-ok:test
}

static bool bfip_same_bytes(const char *a, const char *b)
{
    char pa[1100], pb[1100];
    snprintf(pa, sizeof(pa), "%s/block_index.bin", a);
    snprintf(pb, sizeof(pb), "%s/block_index.bin", b);
    FILE *fa = fopen(pa, "rb"), *fb = fopen(pb, "rb");
    bool same = fa && fb;
    while (same) {
        uint8_t x[65536], y[65536];
        size_t na = fread(x, 1, sizeof(x), fa), nb = fread(y, 1, sizeof(y), fb);
        same = na == nb && memcmp(x, y, na) == 0;
        if (na == 0) break;
    }
    if (fa) fclose(fa);
    if (fb) fclose(fb);
    return same;
}

static bool bfip_path_is(const char *want)
{
    const char *p = NULL; uint64_t bytes = 0;
    return block_index_flat_last_save_stats(&p, &bytes) && p &&
           strcmp(p, want) == 0;
}

static bool bfip_loads(const char *dir, size_t want)
{
    struct main_state ms;
    memset(&ms, 0, sizeof(ms));
    main_state_init(&ms);
    /* Keep the zeroed IBD tip age and no-checkpoint flag. */
    ms.nMaxTipAge = 0;
    ms.fCheckpointsEnabled = false;
    bool ok = load_block_index_flat(dir, &ms).ok &&
              ms.map_block_index.size == want;
    main_state_free(&ms);
    return ok;
}

static void bfip_mutate(struct bfip_fixture *f)
{
    f->arena[3].nStatus |= BLOCK_FAILED_VALID;
    f->arena[900].nStatus &= ~(uint32_t)BLOCK_HAVE_DATA;
    f->arena[2500].nFile = 7;
    f->arena[1234].nDataPos += 99;
}

static int bfip_equivalence(const char *da, const char *db)
{
    int failures = 0;
    struct bfip_fixture f;
    bool ok = bfip_open(&f, 6100) && bfip_insert_to(&f, 6000);
    BFIP_CHECK("fixture built", ok);
    if (!ok) { bfip_close(&f); return failures + 1; }
    ok = save_block_index_flat_identity(da, &f.ms, NULL).ok;
    BFIP_CHECK("first save writes the file in full", ok && bfip_path_is("full"));
    ok = bfip_insert_to(&f, 6100);
    bfip_mutate(&f);
    struct block_index_flat_identity id = {0};
    ok = ok && save_block_index_flat_identity(da, &f.ms, &id).ok;
    BFIP_CHECK("second save takes the incremental path",
               ok && bfip_path_is("incremental"));
    const char *p; uint64_t bytes = 0;
    ok = block_index_flat_last_save_stats(&p, &bytes) && bytes < 40000;
    BFIP_CHECK("incremental save writes only a few KB", ok);
    ok = save_block_index_flat_identity(db, &f.ms, NULL).ok;
    BFIP_CHECK("reference save into a fresh datadir is the full rewrite",
               ok && bfip_path_is("full"));
    BFIP_CHECK("incremental file is byte-identical to the full rewrite",
               bfip_same_bytes(da, db));
    BFIP_CHECK("embedded header verifies", bii_verify_embedded(da, NULL, NULL) == 0);
    BFIP_CHECK("flat loader loads every row", bfip_loads(da, 6100));
    ok = save_block_index_flat_identity(da, &f.ms, NULL).ok;
    BFIP_CHECK("an unchanged index saves incrementally with zero row writes",
               ok && bfip_path_is("incremental") && bfip_same_bytes(da, db));
    bfip_close(&f);
    return failures;
}

static int bfip_crash_and_fallback(const char *da)
{
    int failures = 0;
    struct bfip_fixture f;
    bool ok = bfip_open(&f, 3000) && bfip_insert_to(&f, 3000) &&
              save_block_index_flat_identity(da, &f.ms, NULL).ok;
    bfip_mutate(&f);
    g_block_index_flat_inplace_fault = 1;
    bool saved = save_block_index_flat_identity(da, &f.ms, NULL).ok;
    g_block_index_flat_inplace_fault = 0;
    BFIP_CHECK("crash after payload sync, before header: save reports failure",
               ok && !saved);
    BFIP_CHECK("crash-order: verifier REJECTS the half-published file",
               bii_verify_embedded(da, NULL, NULL) != 0);
    BFIP_CHECK("crash-order: the flat loader refuses it cleanly",
               !bfip_loads(da, 3000));
    ok = save_block_index_flat_identity(da, &f.ms, NULL).ok;
    BFIP_CHECK("the next save repairs it and verifies",
               ok && bii_verify_embedded(da, NULL, NULL) == 0 &&
               bfip_loads(da, 3000));
    for (size_t i = 0; i < 1200; i++) f.arena[i].nTx = 5;
    ok = save_block_index_flat_identity(da, &f.ms, NULL).ok;
    BFIP_CHECK("more than a quarter of rows changed falls back to full",
               ok && bfip_path_is("full") &&
               bii_verify_embedded(da, NULL, NULL) == 0);
    bfip_close(&f);
    return failures;
}

/* The flat file carries no merkle root, nonce or solution: a save -> load
 * round trip yields entries without a header extension whose accessors read
 * zero, and the same identity tuple as the entries that were saved (even when
 * the saved entries carried an extension). */
static bool bfip_roundtrip_tuples_match(struct main_state *src,
                                        struct main_state *dst, size_t n)
{
    struct uint256 zero;
    memset(&zero, 0, sizeof(zero));
    for (size_t i = 0; i < n; i++) {
        struct uint256 h;
        bfip_hash(&h, i);
        struct block_index *a = block_map_find(&src->map_block_index, &h);
        struct block_index *b = block_map_find(&dst->map_block_index, &h);
        if (!a || !b || b->ext != NULL)
            return false;
        size_t len = 77;
        struct uint256 m = block_index_merkle_root(b);
        struct uint256 nn = block_index_nonce(b);
        if (block_index_solution(b, &len) != NULL || len != 0 ||
            memcmp(&m, &zero, sizeof(zero)) != 0 ||
            memcmp(&nn, &zero, sizeof(zero)) != 0)
            return false;
        if (a->nHeight != b->nHeight || a->nStatus != b->nStatus ||
            a->nFile != b->nFile || a->nDataPos != b->nDataPos ||
            a->nTime != b->nTime || a->nBits != b->nBits)
            return false;
    }
    return true;
}

static int bfip_roundtrip_no_ext(const char *dir)
{
    int failures = 0;
    enum { N = 300 };
    struct bfip_fixture f;
    static struct block_index_hdrext exts[N];
    bool ok = bfip_open(&f, N) && bfip_insert_to(&f, N);
    BFIP_CHECK("roundtrip fixture built", ok);
    if (!ok) { bfip_close(&f); return failures + 1; }
    for (size_t i = 0; i < N; i++) {
        memset(&exts[i], 0xA5, sizeof(exts[i]));
        exts[i].nSolution = NULL;
        exts[i].nSolutionSize = 0;
        f.arena[i].ext = &exts[i];
        f.arena[i].nFile = (int)(i % 5);
    }
    ok = save_block_index_flat_identity(dir, &f.ms, NULL).ok;
    BFIP_CHECK("roundtrip save", ok);
    struct main_state ms;
    memset(&ms, 0, sizeof(ms));
    main_state_init(&ms);
    /* Keep the zeroed IBD tip age and no-checkpoint flag. */
    ms.nMaxTipAge = 0;
    ms.fCheckpointsEnabled = false;
    ok = ok && load_block_index_flat(dir, &ms).ok &&
         ms.map_block_index.size == N;
    BFIP_CHECK("roundtrip load", ok);
    ok = ok && bfip_roundtrip_tuples_match(&f.ms, &ms, N);
    BFIP_CHECK("flat-loaded entries have no extension and read zero", ok);
    main_state_free(&ms);
    for (size_t i = 0; i < N; i++)
        f.arena[i].ext = NULL;
    bfip_close(&f);
    return failures;
}

static bool bfip_ladder_matches(const char *dir, struct node_db *db,
                               struct bfip_fixture *fixture)
{
    struct main_state ms = {0};
    main_state_init(&ms);
    struct app_context app = {.datadir = dir};
    struct boot_blkidx_load_ctx load = {
        .ctx = &app, .st = &ms, .ndb = db, .params = chain_params_get(),
    };
    boot_blkidx_run_ladder(&load);
    bool ok = load.loaded && !load.genesis_failed &&
              ms.map_block_index.size == fixture->total &&
              bfip_roundtrip_tuples_match(&fixture->ms, &ms, fixture->total);
    main_state_free(&ms);
    return ok;
}

static bool bfip_damage_flat(const char *path, bool truncate)
{
    FILE *flat = fopen(path, truncate ? "wb" : "r+b");
    if (!flat) return false;
    bool wrote = truncate
        ? fwrite(BII_EMBEDDED_MAGIC, 1, 4, flat) == 4
        : fseek(flat, BII_EMBEDDED_HEADER_BYTES + 8, SEEK_SET) == 0 &&
          fputc(0xff, flat) != EOF;
    return fclose(flat) == 0 && wrote;
}

static int bfip_boot_fallback(const char *dir)
{
    int failures = 0;
    enum { N = 1024 };
    struct bfip_fixture fixture;
    struct node_db db = {0};
    bool ok = bfip_open(&fixture, N) && bfip_insert_to(&fixture, N) &&
              save_block_index_flat_identity(dir, &fixture.ms, NULL).ok;
    BFIP_CHECK("boot ladder warms from the flat file",
               ok && bfip_ladder_matches(dir, &db, &fixture));
    ok = ok && node_db_open(&db, ":memory:");
    if (ok) save_block_index_recent(&db, &fixture.ms);

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/block_index.bin", dir);
    bool damaged = ok && bfip_damage_flat(path, false);
    BFIP_CHECK("boot ladder falls back to SQLite after checksum failure",
               damaged && !bfip_loads(dir, N) && bfip_ladder_matches(dir, &db, &fixture));

    bool truncated = ok && bfip_damage_flat(path, true);
    BFIP_CHECK("boot ladder falls back to SQLite after truncation",
               truncated && !bfip_loads(dir, N) && bfip_ladder_matches(dir, &db, &fixture));
    if (db.open) node_db_close(&db);
    bfip_close(&fixture);
    return failures;
}

static void bfip_fill_header(struct block_header *h_out)
{
    struct block_header hdr;
    block_header_init(&hdr);
    hdr.nVersion = 4;
    hdr.nTime = 1700000000u;
    hdr.nBits = 0x1f07ffff;
    for (int i = 0; i < 32; i++) {
        hdr.hashMerkleRoot.data[i] = (uint8_t)(0x10 + i);
        hdr.nNonce.data[i] = (uint8_t)(0x90 + i);
    }
    hdr.nSolutionSize = 400;
    for (size_t i = 0; i < hdr.nSolutionSize; i++)
        hdr.nSolution[i] = (uint8_t)(i * 7 + 3);
    *h_out = hdr;
}

/* A live header accepted into the index carries the exact merkle root, nonce
 * and solution bytes in its extension; teardown releases them once. */
static int bfip_live_header_ext(void)
{
    int failures = 0;
    struct main_state ms;
    memset(&ms, 0, sizeof(ms));
    main_state_init(&ms);
    /* Keep the zeroed IBD tip age and no-checkpoint flag. */
    ms.nMaxTipAge = 0;
    ms.fCheckpointsEnabled = false;

    struct block_header hdr;
    bfip_fill_header(&hdr);

    struct block_index *bi = add_to_block_index(&ms, &hdr);
    bool ok = bi != NULL && bi->ext != NULL;
    BFIP_CHECK("accepted header gets a header extension", ok);
    if (!ok) {
        main_state_free(&ms);
        return failures + 1;
    }
    size_t len = 0;
    const unsigned char *sol = block_index_solution(bi, &len);
    struct uint256 m = block_index_merkle_root(bi);
    struct uint256 nn = block_index_nonce(bi);
    ok = memcmp(&m, &hdr.hashMerkleRoot, sizeof(m)) == 0 &&
         memcmp(&nn, &hdr.nNonce, sizeof(nn)) == 0 &&
         sol != NULL && sol != hdr.nSolution && len == hdr.nSolutionSize &&
         memcmp(sol, hdr.nSolution, len) == 0;
    BFIP_CHECK("extension holds the exact merkle root, nonce and solution", ok);

    unsigned char other[48];
    memset(other, 0x5c, sizeof(other));
    ok = block_index_set_solution(bi, other, sizeof(other));
    sol = block_index_solution(bi, &len);
    ok = ok && sol && len == sizeof(other) && memcmp(sol, other, len) == 0;
    BFIP_CHECK("solution replacement frees the old copy and keeps the new", ok);

    block_index_hdrext_free(bi);
    block_index_hdrext_free(bi);
    m = block_index_merkle_root(bi);
    len = 9;
    struct uint256 zero;
    memset(&zero, 0, sizeof(zero));
    ok = bi->ext == NULL && block_index_solution(bi, &len) == NULL &&
         len == 0 && memcmp(&m, &zero, sizeof(zero)) == 0;
    BFIP_CHECK("teardown frees the extension once and leaves zero accessors", ok);

    main_state_free(&ms);
    free(bi);
    return failures;
}


/* ---- Incremental shutdown bind -----------------------------------------
 * A stop that saves the flat in place, against the file this process fully
 * hashed at load, proves the projection binding over only the dirty rows and
 * the rows whose hashes sit at changed positions. Its verdict must equal the
 * full proof's, and the next boot must find exactly the flat it bound. */

#define BFR_ROWS 3000u
#define BFR_NEW 100u
#define BFR_UPD 10u

struct bfr_fixture {
    struct bfip_fixture f;
    const char *dir;
    char db_path[PATH_MAX + 32];
    event_log_t *log;
    block_index_projection_t *bip;
    struct block_index_flat_identity id;
};

/* One projection row for map entry `e`, at a validity the entry meets. */
static bool bfr_emit(event_log_t *log, const struct block_index *e)
{
    struct ev_block_header ev;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.hash, e->phashBlock->data, 32);
    if (e->pprev)
        memcpy(ev.hashPrev, e->pprev->phashBlock->data, 32);
    ev.height = e->nHeight; ev.nStatus = BLOCK_VALID_SCRIPTS;
    ev.nFile = -1; ev.nTime = e->nTime; ev.nBits = e->nBits;
    ev.nVersion = e->nVersion; ev.nTx = 1;
    uint8_t buf[512];
    size_t written = 0;
    return ev_block_header_serialize(&ev, NULL, buf, sizeof(buf), &written) &&
           event_log_append(log, EV_BLOCK_HEADER, buf, written) != UINT64_MAX;
}

static bool bfr_project(struct bfr_fixture *x, size_t first, size_t end)
{
    event_log_set_deferred_sync(x->log, true);
    bool ok = true;
    for (size_t i = first; ok && i < end; i++)
        ok = bfr_emit(x->log, &x->f.arena[i]);
    ok = event_log_flush(x->log) && ok;
    event_log_set_deferred_sync(x->log, false);
    return ok && block_index_projection_catch_up(x->bip) != UINT64_MAX;
}

static bool bfr_save(struct bfr_fixture *x, const char *path)
{
    return save_block_index_flat_identity(x->dir, &x->f.ms, &x->id).ok &&
           bfip_path_is(path);
}

static bool bfr_bind(struct bfr_fixture *x)
{
    return block_index_projection_bind_saved_flat_state(x->bip, &x->id,
                                                        &x->f.ms);
}

static uint64_t bfr_checked(const struct bfr_fixture *x)
{
    return block_index_projection_last_bind_rows(x->bip);
}

static bool bfr_count_row(const uint8_t hash[32],
                          const struct disk_block_index *row, void *user)
{
    (void)hash; (void)row;
    (*(uint64_t *)user)++;
    return true;
}

/* What the next boot reads: 1 and the dirty rows when the projection is
 * bound to this exact flat, 0 when it must run the full scan. */
static int bfr_boot_bound(struct bfr_fixture *x, uint64_t *dirty)
{
    *dirty = 0;
    return block_index_projection_iterate_dirty_if_bound(
        x->bip, x->id.payload_sha3, x->id.payload_size, x->id.row_count,
        bfr_count_row, dirty);
}

/* First stop: every row is proven against a fresh full save. */
static bool bfr_open(struct bfr_fixture *x, const char *dir)
{
    memset(x, 0, sizeof(*x));
    x->dir = dir;
    bool built = bfip_open(&x->f, BFR_ROWS + BFR_NEW);
    char log_path[PATH_MAX + 16];
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(x->db_path, sizeof(x->db_path), "%s/projection.db", dir);
    x->log = event_log_open(log_path);
    x->bip = x->log ? block_index_projection_open(x->db_path, x->log) : NULL;
    return built && x->bip && bfip_insert_to(&x->f, BFR_ROWS) &&
           bfr_project(x, 0, BFR_ROWS) && bfr_save(x, "full") &&
           bfr_bind(x) && bfr_checked(x) == BFR_ROWS;
}

static void bfr_close(struct bfr_fixture *x)
{
    if (x->bip) block_index_projection_close(x->bip);
    if (x->log) event_log_close(x->log);
    bfip_close(&x->f);
}

/* One session: blocks arrive at the tip and the blocks below gain undo
 * data; the map changes, the projection adds rows. */
static bool bfr_session(struct bfr_fixture *x)
{
    for (size_t i = BFR_ROWS - BFR_UPD; i < BFR_ROWS; i++) {
        x->f.arena[i].nStatus |= BLOCK_HAVE_UNDO;
        x->f.arena[i].nUndoPos = (uint32_t)(i * 7);
    }
    return bfip_insert_to(&x->f, BFR_ROWS + BFR_NEW) &&
           bfr_project(x, BFR_ROWS, BFR_ROWS + BFR_NEW);
}

static int bfr_incremental(struct bfr_fixture *x)
{
    int failures = 0;
    uint64_t dirty = 0;
    bool ok = bii_verify_embedded(x->dir, NULL, NULL) == 0 &&
              bfr_session(x) && bfr_save(x, "incremental");
    BFIP_CHECK("rebind: the session stop saves in place", ok);
    bool bound = ok && bfr_bind(x);
    uint64_t checked = bfr_checked(x);
    BFIP_CHECK("rebind: the stop binds after checking only changed rows",
               bound && checked >= BFR_NEW &&
               checked <= 2u * (BFR_NEW + BFR_UPD) &&
               checked < (BFR_ROWS + BFR_NEW) / 10u);
    BFIP_CHECK("rebind: the next boot finds this flat bound, nothing dirty",
               bfr_boot_bound(x, &dirty) == 1 && dirty == 0);
    BFIP_CHECK("rebind: the next boot loads every saved row",
               bfip_loads(x->dir, BFR_ROWS + BFR_NEW));
    struct block_index_flat_identity incremental = x->id;
    bii_verified_body_forget();
    ok = bfr_save(x, "incremental") &&
         memcmp(&incremental, &x->id, sizeof(x->id)) == 0;
    BFIP_CHECK("rebind: without a proven base the full proof binds the same "
               "flat over every row",
               ok && bfr_bind(x) && bfr_checked(x) == BFR_ROWS + BFR_NEW &&
               bfr_boot_bound(x, &dirty) == 1 && dirty == 0);
    return failures;
}

/* A map row that falls behind its unchanged projection row must be found
 * through the changed positions alone, and refused as the full proof does. */
static int bfr_refusal(struct bfr_fixture *x)
{
    int failures = 0;
    uint64_t dirty = 0;
    struct block_index *e = &x->f.arena[500];
    bool ok = bii_verify_embedded(x->dir, NULL, NULL) == 0;
    e->nStatus = BLOCK_VALID_TREE | BLOCK_HAVE_DATA;
    ok = ok && bfr_save(x, "incremental");
    BFIP_CHECK("rebind: a row behind its projection row refuses",
               ok && !bfr_bind(x) && bfr_checked(x) >= 1 &&
               bfr_checked(x) <= 2);
    BFIP_CHECK("rebind: the refused flat is not bound",
               bfr_boot_bound(x, &dirty) == 0);
    bii_verified_body_forget();
    BFIP_CHECK("rebind: the full proof refuses it too",
               bfr_save(x, "incremental") && !bfr_bind(x));
    e->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    BFIP_CHECK("rebind: the corrected row binds again",
               bfr_save(x, "incremental") && bfr_bind(x) &&
               bfr_boot_bound(x, &dirty) == 1);
    return failures;
}

/* A save that fails after writing rows leaves a file the load-time hash no
 * longer describes: the next stop must prove every row. */
static int bfr_failed_save(struct bfr_fixture *x)
{
    int failures = 0;
    uint64_t dirty = 0;
    struct block_index *e = &x->f.arena[700];
    bool ok = bii_verify_embedded(x->dir, NULL, NULL) == 0;
    e->nStatus = BLOCK_VALID_TREE | BLOCK_HAVE_DATA;
    g_block_index_flat_inplace_fault = 1;
    bool saved = save_block_index_flat_identity(x->dir, &x->f.ms, NULL).ok;
    g_block_index_flat_inplace_fault = 0;
    BFIP_CHECK("rebind: a save stopped after the payload sync fails",
               ok && !saved);
    BFIP_CHECK("rebind: after it the stop runs the full proof and refuses",
               bfr_save(x, "incremental") && !bfr_bind(x) &&
               bfr_boot_bound(x, &dirty) == 0);
    e->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    BFIP_CHECK("rebind: and binds every row once the row is corrected",
               bfr_save(x, "incremental") && bfr_bind(x) &&
               bfr_checked(x) == BFR_ROWS + BFR_NEW);
    uint8_t other[32];
    memset(other, 0x3c, sizeof(other));
    BFIP_CHECK("rebind: a base the binding does not name is left to the "
               "full proof",
               block_index_projection_rebind_flat_if_covered(
                   x->bip, other, x->id.payload_size, x->id.row_count,
                   x->id.payload_sha3, x->id.payload_size, x->id.row_count,
                   NULL, 0, bfr_count_row, &dirty) == 0);
    return failures;
}

/* A save that returns no identity cannot be bound, so it keeps no changed
 * hashes: with the index unchanged and its base proven, a bind after it
 * still finds no delta and proves every row. */
static int bfr_identityless_save(struct bfr_fixture *x)
{
    int failures = 0;
    uint64_t dirty = 0;
    struct block_index_flat_identity before = x->id;
    bool ok = bii_verify_embedded(x->dir, NULL, NULL) == 0 &&
              save_block_index_flat_identity(x->dir, &x->f.ms, NULL).ok &&
              bfip_path_is("incremental") &&
              bii_verify_embedded(x->dir, NULL, NULL) == 0;
    BFIP_CHECK("rebind: a save without an identity saves in place", ok);
    BFIP_CHECK("rebind: it keeps no changed hashes, so the bind proves every "
               "row",
               ok && bfr_bind(x) && bfr_checked(x) == BFR_ROWS + BFR_NEW &&
               bfr_boot_bound(x, &dirty) == 1 && dirty == 0);
    BFIP_CHECK("rebind: a save that returns its identity keeps them again",
               bfr_save(x, "incremental") &&
               memcmp(&before, &x->id, sizeof(x->id)) == 0 && bfr_bind(x) &&
               bfr_checked(x) == 0 && bfr_boot_bound(x, &dirty) == 1);
    return failures;
}

static int bfip_rebind(const char *dir)
{
    int failures = 0;
    struct bfr_fixture x;
    bool ok = bfr_open(&x, dir);
    BFIP_CHECK("rebind: the first stop saves in full and proves every row",
               ok);
    if (ok) {
        failures += bfr_incremental(&x);
        failures += bfr_refusal(&x);
        failures += bfr_failed_save(&x);
        failures += bfr_identityless_save(&x);
    }
    bfr_close(&x);
    return failures;
}

static void bfip_anchor_row(struct block_index *bi, struct block_header *hdr)
{
    bi->nVersion = hdr->nVersion;
    bi->nTime = hdr->nTime;
    bi->nBits = hdr->nBits;
    bi->hashFinalSaplingRoot = hdr->hashFinalSaplingRoot;
    block_header_get_hash(hdr, &bi->hashBlock);
}

static int bfip_anchor_fallback(void)
{
    int failures = 0;
    struct bfip_fixture f;
    bool ok = bfip_open(&f, 3);
    if (!ok) { bfip_close(&f); return 1; }
    struct block_header hdr;
    bfip_fill_header(&hdr);
    bfip_anchor_row(&f.arena[0], &hdr);
    ok = block_index_set_hdrext(&f.arena[0], &hdr.hashMerkleRoot,
                                &hdr.nNonce, hdr.nSolution, hdr.nSolutionSize);
    hdr.hashPrevBlock = f.arena[0].hashBlock;
    bfip_anchor_row(&f.arena[1], &hdr);
    ok = ok && block_index_set_hdrext(&f.arena[1], &hdr.hashMerkleRoot,
                                      &hdr.nNonce, hdr.nSolution, hdr.nSolutionSize);
    ok = ok && bfip_insert_to(&f, 3);
    struct sha3_utxo_checkpoint cp = { .height = 2 };
    memcpy(cp.block_hash, f.arena[2].phashBlock->data, 32);
    checkpoints_set_sha3_override_for_test(&cp);
    struct block_index *sorted[] = { &f.arena[0], &f.arena[1], &f.arena[2] };
    uint8_t out[BIFA_TRAILER_MAX];
    size_t len = 0;
    (void)block_index_flat_anchor_prepare(NULL); /* discard prior test state */
    bool encoded = block_index_flat_anchor_encode(&f.ms, sorted, 3, out,
                                                  sizeof(out), &len).ok;
    BFIP_CHECK("solution-free checkpoint falls back to highest complete row",
               ok && encoded && len > 12 && zcl_read_i32_le(out + 4) == 1);
    bool prepared = block_index_flat_anchor_prepare(&f.ms).ok;
    block_index_hdrext_free(&f.arena[0]);
    block_index_hdrext_free(&f.arena[1]);
    encoded = block_index_flat_anchor_encode(&f.ms, sorted, 3, out,
                                             sizeof(out), &len).ok;
    BFIP_CHECK("prepare falls back and retains that header after eviction",
               ok && prepared && encoded && len > 12 &&
               zcl_read_i32_le(out + 4) == 1);
    (void)block_index_flat_anchor_prepare(NULL);
    encoded = block_index_flat_anchor_encode(&f.ms, sorted, 3, out,
                                             sizeof(out), &len).ok;
    BFIP_CHECK("no candidate remains a compatible empty anchor", encoded && len == 0);
    checkpoints_reset_sha3_override_for_test();
    bfip_close(&f);
    return failures;
}

static struct node_db bfip_anchor_db;

static bool bfip_db_header(int height, const uint8_t hash[32],
                            struct block_header *out)
{
    return db_block_load_header_by_hash_height(&bfip_anchor_db, height, hash, out);
}

static bool bfip_encoded_checkpoint(bool encoded, const uint8_t *out, size_t len)
{
    return encoded && len > 12 && zcl_read_i32_le(out + 4) == 0;
}

static int bfip_anchor_db_checkpoint(void)
{
    static const struct node_db_runtime_port port = {
        .load_header_by_hash_height = bfip_db_header
    };
    int failures = 0;
    struct bfip_fixture f;
    bool ok = bfip_open(&f, 2);
    if (!ok) { bfip_close(&f); return 1; }
    struct block_header hdr;
    bfip_fill_header(&hdr);
    bfip_anchor_row(&f.arena[0], &hdr);
    struct db_block row = { .height = 0, .status = 3 };
    memcpy(row.hash, f.arena[0].hashBlock.data, 32);
    memcpy(row.prev_hash, hdr.hashPrevBlock.data, 32);
    memcpy(row.merkle_root, hdr.hashMerkleRoot.data, 32);
    memcpy(row.sapling_root, hdr.hashFinalSaplingRoot.data, 32);
    memcpy(row.nonce, hdr.nNonce.data, 32);
    row.version = hdr.nVersion; row.time = hdr.nTime; row.bits = hdr.nBits;
    row.solution = hdr.nSolution; row.solution_len = hdr.nSolutionSize;
    bool opened = node_db_open(&bfip_anchor_db, ":memory:");
    ok = opened && db_block_save(&bfip_anchor_db, &row);
    hdr.hashPrevBlock = f.arena[0].hashBlock;
    bfip_anchor_row(&f.arena[1], &hdr);
    ok = ok && block_index_set_hdrext(&f.arena[1], &hdr.hashMerkleRoot,
                                      &hdr.nNonce, hdr.nSolution, hdr.nSolutionSize);
    ok = ok && bfip_insert_to(&f, 2);
    struct sha3_utxo_checkpoint cp = { .height = 0 };
    memcpy(cp.block_hash, row.hash, 32);
    checkpoints_set_sha3_override_for_test(&cp);
    node_db_runtime_port_set(&port);
    (void)block_index_flat_anchor_prepare(NULL);
    struct block_index *sorted[] = { &f.arena[0], &f.arena[1] };
    uint8_t out[BIFA_TRAILER_MAX];
    size_t len = 0;
    bool encoded = block_index_flat_anchor_encode(&f.ms, sorted, 2, out,
                                                  sizeof(out), &len).ok;
    BFIP_CHECK("DB checkpoint beats higher in-memory solution before prepare",
               ok && !block_index_has_solution(&f.arena[0]) &&
               bfip_encoded_checkpoint(encoded, out, len));
    bool prepared = block_index_flat_anchor_prepare(&f.ms).ok;
    node_db_runtime_port_set(NULL);
    if (opened) node_db_close(&bfip_anchor_db);
    encoded = block_index_flat_anchor_encode(&f.ms, sorted, 2, out,
                                             sizeof(out), &len).ok;
    BFIP_CHECK("prepared DB checkpoint beats higher solution after DB close",
               ok && prepared && bfip_encoded_checkpoint(encoded, out, len));
    BFIP_CHECK("encoded DB checkpoint restores the hash-bound solution",
               encoded && block_index_flat_anchor_apply(&f.ms, out, len).ok &&
               block_index_has_solution(&f.arena[0]));
    (void)block_index_flat_anchor_prepare(NULL);
    checkpoints_reset_sha3_override_for_test();
    bfip_close(&f);
    return failures;
}

static int bfip_anchor_invalid_candidate(void)
{
    int failures = 0;
    struct bfip_fixture f;
    bool ok = bfip_open(&f, 1);
    if (!ok) { bfip_close(&f); return 1; }
    unsigned char solution = 1;
    ok = block_index_set_solution(&f.arena[0], &solution, 1) && bfip_insert_to(&f, 1);
    struct block_index *sorted[] = { &f.arena[0] };
    uint8_t out[BIFA_TRAILER_MAX];
    size_t len = 77;
    (void)block_index_flat_anchor_prepare(NULL);
    struct zcl_result encoded = block_index_flat_anchor_encode(
        &f.ms, sorted, 1, out, sizeof(out), &len);
    BFIP_CHECK("fallback skips a header with a mismatched hash",
               ok && encoded.ok && len == 0);
    f.arena[0].phashBlock = NULL;
    encoded = block_index_flat_anchor_encode(&f.ms, sorted, 1, out,
                                             sizeof(out), &len);
    BFIP_CHECK("fallback skips a header without a hash", encoded.ok && len == 0);
    bfip_close(&f);
    return failures;
}

static int bfip_overlong_datadir(const char *root)
{
    int failures = 0;
    struct bfip_fixture f;
    bool ok = bfip_open(&f, 8) && bfip_insert_to(&f, 8);
    struct test_long_dir dir;
    bool nested = test_long_dir_open(&dir, root, 1084);
    ok = ok && nested && save_block_index_flat_identity(root, &f.ms, NULL).ok;
    char src[1100], alias[1100];
    snprintf(src, sizeof(src), "%s/block_index.bin", root);
    /* Plant a valid flat at precisely the truncated name old bfi_open used. */
    int width = ok ? snprintf(alias, sizeof(alias), "%s/block_index.bin", dir.path) : 0;
    ok = ok && width == (int)sizeof(alias);
#ifdef _WIN32
    ok = ok && rename(src, alias) == 0;
#else
    const char *leaf = ok ? strrchr(alias, '/') : NULL;
    int parent = dir.fd[dir.depth];
    ok = ok && leaf && renameat(AT_FDCWD, src, parent, leaf + 1) == 0;
#endif
    BFIP_CHECK("overlong datadir has a valid flat at the truncated alias", ok);
    if (ok) {
        struct block_index *sorted[8];
        for (size_t i = 0; i < 8; i++) sorted[i] = &f.arena[i];
        struct block_index_flat_identity id = { .row_count = 77 };
        uint64_t rewritten = 88;
        enum bif_inplace verdict = block_index_flat_save_inplace(
            dir.path, &f.ms, sorted, 8, &id, &rewritten);
        BFIP_CHECK("overlong datadir declines without publishing an identity",
                   verdict == BIF_INPLACE_DECLINED && id.row_count == 77 && rewritten == 88);
#ifdef _WIN32
        BFIP_CHECK("remove truncated alias", unlink(alias) == 0);
#else
        BFIP_CHECK("remove truncated alias", unlinkat(parent, leaf + 1, 0) == 0);
#endif
    }
    BFIP_CHECK("remove long datadir components", test_long_dir_close(&dir));
    bfip_close(&f);
    return failures;
}

static int bfip_multichunk_and_run_growth(void)
{
    int failures = 0;
    char d_inc[PATH_MAX], d_ref[PATH_MAX];
    if (!test_mkdtemp(d_inc, sizeof(d_inc), "bfip_mc_a") ||
        !test_mkdtemp(d_ref, sizeof(d_ref), "bfip_mc_b"))
        return 1;
    struct bfip_fixture f;
    const size_t n = 9000; /* spans > 1 chunk (8192 + 808) */
    bool ok = bfip_open(&f, n) && bfip_insert_to(&f, n);
    BFIP_CHECK("multichunk: initial full save",
               ok && save_block_index_flat_identity(d_inc, &f.ms, NULL).ok &&
               bfip_path_is("full") && bfip_loads(d_inc, n));
    if (!ok) { bfip_close(&f); return failures; }
    /* Unchanged incremental save hits whole-chunk memcmp fast-path (0 runs). */
    BFIP_CHECK("multichunk: unchanged incremental save",
               save_block_index_flat_identity(d_inc, &f.ms, NULL).ok &&
               bfip_path_is("incremental"));
    /* 80 disjoint runs in chunk 1 force lazy b->runs growth past initial 64. */
    for (size_t i = 0; i < 80; i++)
        f.arena[8200 + i * 4].nStatus |= BLOCK_FAILED_VALID;
    BFIP_CHECK("multichunk: 80 disjoint runs incremental save",
               save_block_index_flat_identity(d_inc, &f.ms, NULL).ok &&
               bfip_path_is("incremental"));
    BFIP_CHECK("multichunk: reference full save",
               save_block_index_flat_identity(d_ref, &f.ms, NULL).ok &&
               bfip_path_is("full"));
    BFIP_CHECK("multichunk: incremental byte-identical to full",
               bfip_same_bytes(d_inc, d_ref) && bfip_loads(d_inc, n));
    bfip_close(&f);
    return failures;
}

int test_block_index_flat_inplace(void)
{
    int failures = 0;
    char da[PATH_MAX], db[PATH_MAX], dc[PATH_MAX], dd[PATH_MAX], de[PATH_MAX];
    if (!test_mkdtemp(da, sizeof(da), "bfip_a") ||
        !test_mkdtemp(db, sizeof(db), "bfip_b") ||
        !test_mkdtemp(dc, sizeof(dc), "bfip_c") ||
        !test_mkdtemp(dd, sizeof(dd), "bfip_d") ||
        !test_mkdtemp(de, sizeof(de), "bfip_e")) {
        printf("block_index_flat_inplace: tmpdir FAIL\n");
        return 1;
    }
    failures += bfip_equivalence(da, db);
    failures += bfip_crash_and_fallback(dc);
    failures += bfip_roundtrip_no_ext(dd);
    failures += bfip_live_header_ext();
    failures += bfip_anchor_fallback();
    failures += bfip_anchor_db_checkpoint();
    failures += bfip_anchor_invalid_candidate();
    failures += bfip_overlong_datadir(da);
    failures += bfip_rebind(de);
    failures += bfip_boot_fallback(dd);
    failures += bfip_multichunk_and_run_growth();
    return failures;
}
