/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"

#include "config/boot_consensus_bundle_marker.h"
#include "config/boot_flyclient.h"
#include "config/boot_flight_recorder.h"
#include "config/boot_snapshot_offer.h"
#include "net/flyclient.h"
#include "net/fast_sync.h"
#include "models/database.h"
#include "models/utxo.h"
#include "config/boot_internal.h"
#include "controllers/blockchain_controller.h"
#include "chain/mmb.h"
#include "models/mmb_leaf_store.h"
#include "platform/time_compat.h"
#include "validation/chainstate.h"
#include "test/mmb_chain_fixture.h"
#include "crypto/sha3.h"
#include "storage/coins_kv.h"
#include "storage/progress_store.h"
#ifndef _WIN32
#include <pthread.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include "net/snapshot_sync_contract.h"

#include <fcntl.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BFC_CHECK(name, expr) do {                                      \
    printf("boot_flyclient: %s... ", (name));                         \
    if (expr) printf("OK\n");                                         \
    else { printf("FAIL\n"); failures++; }                            \
} while (0)

static bool snapshot_matches_fixture(const char *path, const uint8_t sha3[32])
{
    /* One full chunk followed by the existing empty chunk marker. */
    uint8_t expected[59] = {0};
    expected[0] = 1;
    memset(expected + 4, 0x42, 32);
    expected[40] = 1; /* value */
    expected[48] = 1; /* height */
    expected[53] = 1; /* compact script length */
    expected[54] = 0x51;
    uint8_t actual[60];
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "snapshot fixture could not open %s\n", path);
        return false;
    }
    size_t bytes = fread(actual, 1, sizeof(actual), fp);
    bool read_ok = !ferror(fp);
    int closed = fclose(fp);

    /* Commitment uses script_len before script and height after script. */
    uint8_t commitment_input[54] = {0};
    memset(commitment_input, 0x42, 32);
    commitment_input[36] = 1;
    commitment_input[44] = 1;
    commitment_input[48] = 0x51;
    commitment_input[49] = 1;
    uint8_t commitment[32];
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, commitment_input, sizeof(commitment_input));
    sha3_256_finalize(&ctx, commitment);
    return read_ok && closed == 0 && bytes == sizeof(expected) &&
           memcmp(actual, expected, sizeof(expected)) == 0 &&
           memcmp(sha3, commitment, sizeof(commitment)) == 0;
}

static int snapshot_write_checks(void)
{
    int failures = 0;
    struct node_db ndb;
    struct db_utxo utxo;
    uint8_t script[] = {0x51};
    uint8_t sha3[32];
    char snapshot_path[PATH_MAX];
    bool opened = node_db_open(&ndb, ":memory:");

    memset(&utxo, 0, sizeof(utxo));
    memset(utxo.txid, 0x42, sizeof(utxo.txid));
    utxo.value = 1;
    utxo.script = script;
    utxo.script_len = sizeof(script);
    utxo.script_type = SCRIPT_OTHER;
    utxo.height = 1;

    bool saved = opened && db_utxo_save(&ndb, &utxo);
    int snapshot_fd = test_mkstemp(snapshot_path, sizeof(snapshot_path),
                                   "boot_flyclient_snapshot");
    bool ready = snapshot_fd >= 0;
    if (ready)
        ready = close(snapshot_fd) == 0;
    BFC_CHECK("utxo snapshot serializer writes complete output",
              saved && ready &&
              boot_serialize_utxo_snapshot(&ndb, snapshot_path, 1,
                                           sha3) == 1 &&
              snapshot_matches_fixture(snapshot_path, sha3));
    if (snapshot_fd >= 0)
        BFC_CHECK("snapshot fixture cleanup", unlink(snapshot_path) == 0);

    if (opened)
        node_db_close(&ndb);
    return failures;
}

static int snapshot_output_failure_checks(void)
{
    int failures = 0;
#if defined(__linux__)
    struct node_db ndb;
    bool opened = node_db_open(&ndb, ":memory:");
    uint8_t sha3[32];
    const uint8_t zero[32] = {0};
    memset(sha3, 0xa5, sizeof(sha3));
    BFC_CHECK("empty snapshot serializer reports close failure",
              opened &&
              boot_serialize_utxo_snapshot(&ndb, "/dev/full", 500, sha3) == -1 &&
              memcmp(sha3, zero, sizeof(sha3)) == 0);

    struct db_utxo utxo = {0};
    uint8_t script[] = {0x51};
    memset(utxo.txid, 0x42, sizeof(utxo.txid));
    utxo.value = 1;
    utxo.script = script;
    utxo.script_len = sizeof(script);
    utxo.script_type = SCRIPT_OTHER;
    utxo.height = 1;
    bool saved = opened && db_utxo_save(&ndb, &utxo);
    memset(sha3, 0xa5, sizeof(sha3));
    BFC_CHECK("utxo snapshot serializer reports write failure",
              saved &&
              boot_serialize_utxo_snapshot(&ndb, "/dev/full", 1, sha3) == -1 &&
              memcmp(sha3, zero, sizeof(sha3)) == 0);
    if (opened)
        node_db_close(&ndb);
#endif
    return failures;
}

static int snapshot_refusal_checks(void)
{
    int failures = 0;
    uint8_t sha3[32];
    const uint8_t zero[32] = {0};
    memset(sha3, 0xa5, sizeof(sha3));
    BFC_CHECK("utxo snapshot serializer rejects missing db",
              boot_serialize_utxo_snapshot(NULL, NULL, 500, sha3) == -1 &&
              memcmp(sha3, zero, sizeof(sha3)) == 0);
    memset(sha3, 0xa5, sizeof(sha3));
    BFC_CHECK("model snapshot serializer clears output before refusal",
              db_utxo_serialize_snapshot(NULL, NULL, 500, sha3) == -1 &&
              memcmp(sha3, zero, sizeof(sha3)) == 0);
    struct node_db ndb;
    bool opened = node_db_open(&ndb, ":memory:");
    char directory[PATH_MAX];
    test_make_tmpdir(directory, sizeof(directory), "boot_snapshot_refusal",
                     "directory");
    memset(sha3, 0xa5, sizeof(sha3));
    BFC_CHECK("utxo snapshot serializer clears output on open failure",
              opened &&
              boot_serialize_utxo_snapshot(&ndb, directory, 500, sha3) == -1 &&
              memcmp(sha3, zero, sizeof(sha3)) == 0);
    BFC_CHECK("snapshot directory cleanup", rmdir(directory) == 0);
    if (opened)
        node_db_close(&ndb);
    return failures;
}

/* ── MMB leaf store reconcile (incremental warm boot) ─────── */

static bool mmb_seed_prefix(struct mmb_leaf_store *s, const char *dir,
                            const char *name, const struct active_chain *chain,
                            int count)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    unlink(path);
    if (!mmb_leaf_store_open(s, path)) return false;
    for (int h = 0; h < count; h++) {
        uint8_t hash[32];
        if (!mmb_leaf_store_hash_at(chain, h, hash) ||
            !mmb_leaf_store_append(s, hash))
            return false;
    }
    return count == 0 || mmb_leaf_store_remap(s);
}

static bool mmb_stores_equal(const struct mmb_leaf_store *a,
                             const struct mmb_leaf_store *b)
{
    return a->num_leaves == b->num_leaves && a->num_leaves > 0 &&
           memcmp(mmb_leaf_store_get(a, 0), mmb_leaf_store_get(b, 0),
                  a->num_leaves * 32u) == 0;
}

static bool mmb_corrupt_leaf(struct mmb_leaf_store *s, uint64_t idx)
{
    uint8_t bad[32];
    memset(bad, 0xee, sizeof(bad));
    return mmb_leaf_store_write_at(s, idx, bad) && mmb_leaf_store_remap(s);
}

static int mmb_reconcile_corrupt_checks(const char *dir,
                                        const struct mmb_chain_fixture *fx,
                                        const struct mmb_leaf_store *ref)
{
    int failures = 0;
    struct mmb_leaf_store s;
    BFC_CHECK("reconcile extends a clean warm prefix by the missing tail",
              mmb_seed_prefix(&s, dir, "warm.bin", &fx->chain, 2500) &&
              boot_reconcile_mmb_leaf_store(&s, &fx->chain, 2600) &&
              mmb_stores_equal(&s, ref));
    mmb_leaf_store_close(&s);

    /* Last, last-1, last-100 and last-2048 of a 2500-leaf store. */
    static const uint64_t bad_idx[] = {2499, 2498, 2399, 451};
    for (size_t i = 0; i < sizeof(bad_idx) / sizeof(bad_idx[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "bad%zu.bin", i);
        char label[96];
        snprintf(label, sizeof(label),
                 "reconcile rebuilds when sampled leaf %llu is corrupt",
                 (unsigned long long)bad_idx[i]);
        BFC_CHECK(label,
                  mmb_seed_prefix(&s, dir, name, &fx->chain, 2500) &&
                  mmb_corrupt_leaf(&s, bad_idx[i]) &&
                  boot_reconcile_mmb_leaf_store(&s, &fx->chain, 2600) &&
                  mmb_stores_equal(&s, ref));
        mmb_leaf_store_close(&s);
    }
    return failures;
}

static int mmb_reconcile_shape_checks(const char *dir,
                                      const struct mmb_chain_fixture *fx,
                                      const struct mmb_leaf_store *ref)
{
    int failures = 0;
    struct mmb_leaf_store s;
    BFC_CHECK("reconcile rebuilds an empty store",
              mmb_seed_prefix(&s, dir, "empty.bin", &fx->chain, 0) &&
              boot_reconcile_mmb_leaf_store(&s, &fx->chain, 2600) &&
              mmb_stores_equal(&s, ref));
    mmb_leaf_store_close(&s);

    /* Store longer than the chain: rebuilt down to the chain. */
    BFC_CHECK("reconcile rebuilds a store longer than the chain",
              mmb_seed_prefix(&s, dir, "long.bin", &fx->chain, 2600) &&
              mmb_leaf_store_append(&s, ref->map) &&
              mmb_leaf_store_remap(&s) && s.num_leaves == 2601 &&
              boot_reconcile_mmb_leaf_store(&s, &fx->chain, 2600) &&
              mmb_stores_equal(&s, ref));
    mmb_leaf_store_close(&s);

    /* MMB state 5 ahead of the chain: store follows the chain, then no-op. */
    BFC_CHECK("reconcile with state ahead of chain ends at chain leaves",
              mmb_seed_prefix(&s, dir, "ahead.bin", &fx->chain, 2000) &&
              boot_reconcile_mmb_leaf_store(&s, &fx->chain, 2605) &&
              s.num_leaves == 2600 && mmb_stores_equal(&s, ref));
    struct stat before, after;
    bool stat_ok = stat(s.path, &before) == 0;
    BFC_CHECK("second reconcile appends zero leaves",
              stat_ok && boot_reconcile_mmb_leaf_store(&s, &fx->chain, 2605) &&
              s.num_leaves == 2600 && stat(s.path, &after) == 0 &&
              after.st_size == before.st_size);
    mmb_leaf_store_close(&s);
    return failures;
}

static int mmb_reconcile_guard_checks(const char *dir)
{
    int failures = 0;
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store ref;
    bool ready = mmb_chain_fixture_init(&fx, 2600) &&
                 mmb_seed_prefix(&ref, dir, "ref.bin", &fx.chain, 2600);
    BFC_CHECK("reconcile fixture ready", ready);
    if (!ready) return failures;

    failures += mmb_reconcile_corrupt_checks(dir, &fx, &ref);
    failures += mmb_reconcile_shape_checks(dir, &fx, &ref);
    mmb_leaf_store_close(&ref);
    mmb_chain_fixture_free(&fx);
    return failures;
}

#if defined(__linux__)
/* True when /proc/self/pagemap was read for every whole page of the leaf map;
 * *any then says whether at least one is still present (bit 63). The partial
 * tail page is excluded: the release primitive keeps it. */
static bool mmb_map_pages_present(const struct mmb_leaf_store *s, bool *any)
{
    long page_l = sysconf(_SC_PAGESIZE);
    if (page_l <= 0 || !s->mapping.data) return false;
    size_t pg = (size_t)page_l, pages = s->mapping.size / pg;
    if (pages == 0) return false;
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) return false;
    bool ok = true;
    *any = false;
    for (size_t i = 0; i < pages && ok; i++) {
        uint64_t entry = 0;
        off_t at = (off_t)(((uintptr_t)s->mapping.data / pg + i) * sizeof(entry));
        ok = pread(fd, &entry, sizeof(entry), at) == (ssize_t)sizeof(entry);
        if ((entry >> 63) & 1u) *any = true;
    }
    close(fd);
    return ok;
}

static bool mmb_prepare_marks(struct node_db *db)
{
    static const char *const names[] = {"svc.mmb.prepare.open", "svc.mmb.prepare.reconcile",
        "svc.mmb.prepare.legacy", "svc.mmb.prepare.validate"};
    boot_flight_recorder_finish(db);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->db, "SELECT stage FROM boot_stage_timings ORDER BY rowid", -1, &stmt, NULL) != SQLITE_OK) return false;
    size_t i = 0;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(stmt, 0);
        if (i >= sizeof(names) / sizeof(names[0]) || !name || strcmp((const char *)name, names[i++])) break;
    }
    bool ok = i == sizeof(names) / sizeof(names[0]) && rc == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

static int mmb_prepare_timing_checks(struct boot_svc_ctx *svc, const char *dir,
                                     const struct mmb_leaf_store *ref, bool seeded,
                                     uint64_t chain_n)
{
    int failures = 0;
    struct node_db timing_db;
    bool timing_ready = node_db_open(&timing_db, ":memory:");
    boot_flight_recorder_reset_buffer_for_testing();
    bool prepared = seeded && boot_prepare_mmb_leaf_store(svc, dir, NULL);
    /* Read residency before anything touches a leaf again: validation just
     * read every page, so a whole page still present was never released. The
     * stores_equal read below then refaults the released pages and proves the
     * bytes came back unchanged. */
    bool resident = true;
    bool pagemap_read = mmb_map_pages_present(&g_mmb_leaf_store, &resident);
    BFC_CHECK("boot prepare releases the validated leaf map from RSS",
              prepared && pagemap_read && !resident);
    BFC_CHECK("boot prepare first call extends to the chain",
              prepared && g_mmb_leaf_store.num_leaves == chain_n &&
              mmb_stores_equal(&g_mmb_leaf_store, ref));
    BFC_CHECK("boot prepare records ordered subphase timings", timing_ready && mmb_prepare_marks(&timing_db));
    if (timing_ready) node_db_close(&timing_db);
    return failures;
}

#endif

static int mmb_boot_prepare_warm_checks(const char *dir)
{
    int failures = 0;
#if defined(__linux__)
    enum { CHAIN_N = 300 };
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store ref;
    struct main_state *ms = calloc(1, sizeof(*ms));
    bool ready = ms && mmb_chain_fixture_init(&fx, CHAIN_N) &&
                 mmb_seed_prefix(&ref, dir, "bootref.bin", &fx.chain, CHAIN_N);
    BFC_CHECK("boot prepare fixture ready", ready);
    if (!ready) { free(ms); return failures; }

    active_chain_init(&ms->chain_active);
    active_chain_move_window_tip(&ms->chain_active, &fx.bi[CHAIN_N - 1]);
    struct boot_svc_ctx svc = {0};
    svc.state = ms;

    /* g_mmb is process-global: make it at least 5 ahead of the chain. */
    uint64_t have = 0;
    (void)rpc_blockchain_mmb_snapshot(NULL, &have, NULL);
    struct mmb_leaf leaf = {0};
    for (; have < CHAIN_N + 5; have++) rpc_blockchain_mmb_append(&leaf);

    /* Warm store 5 short of the chain, as a node left it. */
    struct mmb_leaf_store seed;
    bool seeded = mmb_seed_prefix(&seed, dir, "mmb_leaves.bin", &fx.chain,
                                  CHAIN_N - 5);
    mmb_leaf_store_close(&seed);
    failures += mmb_prepare_timing_checks(&svc, dir, &ref, seeded, CHAIN_N);
    mmb_leaf_store_close(&g_mmb_leaf_store);

    /* Age the file: any write by the second boot would refresh the mtime. */
    char path[512];
    snprintf(path, sizeof(path), "%s/mmb_leaves.bin", dir);
    struct timespec old[2] = {{.tv_sec = 1000000000}, {.tv_sec = 1000000000}};
    struct stat before, after;
    bool aged = utimensat(AT_FDCWD, path, old, 0) == 0 &&
                stat(path, &before) == 0;
    BFC_CHECK("boot prepare second call appends zero leaves",
              aged && boot_prepare_mmb_leaf_store(&svc, dir, NULL) &&
              g_mmb_leaf_store.num_leaves == CHAIN_N &&
              stat(path, &after) == 0 && after.st_size == before.st_size &&
              after.st_mtim.tv_sec == 1000000000 &&
              mmb_stores_equal(&g_mmb_leaf_store, &ref));
    mmb_leaf_store_close(&g_mmb_leaf_store);

    mmb_leaf_store_close(&ref);
    active_chain_free(&ms->chain_active);
    free(ms);
    mmb_chain_fixture_free(&fx);
#else
    (void)dir;
#endif
    return failures;
}

static int mmb_reconcile_checks(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    test_make_tmpdir(dir, sizeof(dir), "boot_mmb_reconcile", "dir");
    bool opened = progress_store_open(dir);
    BFC_CHECK("reconcile progress database opens", opened);
    if (opened) {
        failures += mmb_reconcile_guard_checks(dir);
        failures += mmb_boot_prepare_warm_checks(dir);
        progress_store_close();
    }
    test_cleanup_tmpdir(dir);
    return failures;
}

/* ---- mutation-gap cases ------------------------------------------------ */

static int gap_serialize_sentinel(void)
{
    int failures = 0;
    uint8_t buf[33];
    memset(buf, 0xa5, sizeof(buf));
    BFC_CHECK("serializer refusal clears exactly the 32 output bytes",
              boot_serialize_utxo_snapshot(NULL, NULL, 500, buf) == -1 &&
              buf[0] == 0 && buf[31] == 0 && buf[32] == 0xa5);
    return failures;
}

static bool gap_utxo_sha3_matches(struct boot_svc_ctx *svc)
{
    /* Same commitment preimage as snapshot_matches_fixture. */
    uint8_t input[54] = {0}, want[32], got[32] = {0};
    uint64_t count = 0;
    memset(input, 0x42, 32);
    input[36] = 1;
    input[44] = 1;
    input[48] = 0x51;
    input[49] = 1;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, input, sizeof(input));
    sha3_256_finalize(&ctx, want);
    return boot_compute_utxo_sha3(got, &count, svc) && count == 1 &&
           memcmp(got, want, 32) == 0;
}

static int gap_utxo_sha3(void)
{
    int failures = 0;
    struct node_db ndb, closed;
    struct db_utxo utxo = {0};
    uint8_t script[] = {0x51}, out[32];
    uint64_t count = 0;
    memset(&closed, 0, sizeof(closed));
    bool opened = node_db_open(&ndb, ":memory:");
    memset(utxo.txid, 0x42, sizeof(utxo.txid));
    utxo.value = 1;
    utxo.script = script;
    utxo.script_len = sizeof(script);
    utxo.script_type = SCRIPT_OTHER;
    utxo.height = 1;
    struct boot_svc_ctx svc = {0};
    svc.node_db = &ndb;
    BFC_CHECK("utxo sha3 provider commits the stored set",
              opened && db_utxo_save(&ndb, &utxo) && gap_utxo_sha3_matches(&svc));
    BFC_CHECK("utxo sha3 provider rejects a missing output",
              opened && !boot_compute_utxo_sha3(NULL, &count, &svc));
    BFC_CHECK("utxo sha3 provider rejects a missing count",
              opened && !boot_compute_utxo_sha3(out, NULL, &svc));
    struct boot_svc_ctx nodb = {0};
    BFC_CHECK("utxo sha3 provider rejects a missing node db",
              !boot_compute_utxo_sha3(out, &count, &nodb));
    nodb.node_db = &closed;
    BFC_CHECK("utxo sha3 provider rejects a node db with no handle",
              !boot_compute_utxo_sha3(out, &count, &nodb));
    if (opened)
        node_db_close(&ndb);
    return failures;
}

struct gap_range {
    struct mmb_chain_fixture fx;
    struct main_state *ms;
    struct node_db ndb;
    struct boot_svc_ctx svc;
    bool ok;
};

static void gap_range_open(struct gap_range *g)
{
    memset(g, 0, sizeof(*g));
    g->ms = calloc(1, sizeof(*g->ms));
    g->ok = g->ms && mmb_chain_fixture_init(&g->fx, 20) &&
            node_db_open(&g->ndb, ":memory:");
    if (!g->ok)
        return;
    for (int i = 0; i < g->fx.n; i++)
        g->fx.bi[i].nStatus |= BLOCK_HAVE_DATA;
    active_chain_init(&g->ms->chain_active);
    active_chain_move_window_tip(&g->ms->chain_active,
                                 &g->fx.bi[g->fx.n - 1]);
    g->svc.state = g->ms;
    g->svc.node_db = &g->ndb;
}

static void gap_range_close(struct gap_range *g)
{
    if (g->ms)
        active_chain_free(&g->ms->chain_active);
    free(g->ms);
    if (g->fx.bi)
        mmb_chain_fixture_free(&g->fx);
    node_db_close(&g->ndb);
}

static bool gap_hashes_are(const uint8_t (*out)[32],
                           const struct gap_range *g, int first, int n)
{
    for (int i = 0; i < n; i++)
        if (memcmp(out[i], g->fx.hashes[first + i].data, 32) != 0)
            return false;
    return true;
}

static int gap_range_from_chain(struct gap_range *g)
{
    int failures = 0;
    uint8_t out[6][32];
    memset(out, 0xee, sizeof(out));
    BFC_CHECK("range load copies the active-chain hashes",
              boot_load_block_hashes_range(10, 14, out, 5, &g->svc) == 5 &&
              gap_hashes_are(out, g, 10, 5));
    BFC_CHECK("range load writes no row past the count",
              out[5][0] == 0xee && out[5][31] == 0xee);
    memset(out, 0xee, sizeof(out));
    BFC_CHECK("range load of one height from the chain",
              boot_load_block_hashes_range(7, 7, out, 1, &g->svc) == 1 &&
              gap_hashes_are(out, g, 7, 1));
    BFC_CHECK("range load with a too-small buffer does not take the chain",
              boot_load_block_hashes_range(10, 14, out, 4, &g->svc) <= 0);
    BFC_CHECK("range load refuses a zero-size buffer",
              boot_load_block_hashes_range(10, 14, out, 0, &g->svc) == 0);
    return failures;
}

static int gap_range_fallbacks(struct gap_range *g)
{
    int failures = 0;
    uint8_t out[6][32];
    g->fx.bi[7].nStatus = 0;
    BFC_CHECK("range load of one height without a body falls to the db",
              boot_load_block_hashes_range(7, 7, out, 1, &g->svc) <= 0);
    BFC_CHECK("range load across a missing body falls to the db",
              boot_load_block_hashes_range(5, 9, out, 5, &g->svc) <= 0);
    g->fx.bi[7].nStatus = BLOCK_HAVE_DATA;
    struct boot_svc_ctx no_state = g->svc;
    no_state.state = NULL;
    BFC_CHECK("range load without chain state uses the db only",
              boot_load_block_hashes_range(10, 14, out, 5, &no_state) <= 0);
    struct boot_svc_ctx no_db = g->svc;
    no_db.node_db = NULL;
    BFC_CHECK("range load without a node db is refused even with a chain",
              boot_load_block_hashes_range(10, 14, out, 5, &no_db) == 0);
    return failures;
}

static int gap_range_checks(void)
{
    int failures = 0;
    struct gap_range g;
    gap_range_open(&g);
    BFC_CHECK("range fixture ready", g.ok);
    if (g.ok) {
        failures += gap_range_from_chain(&g);
        failures += gap_range_fallbacks(&g);
    }
    gap_range_close(&g);
    return failures;
}

static int gap_reconcile_guards(const char *dir)
{
    int failures = 0;
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store s, closed;
    struct active_chain empty;
    memset(&closed, 0, sizeof(closed));
    bool ready = mmb_chain_fixture_init(&fx, 120);
    BFC_CHECK("reconcile guard fixture", ready);
    if (!ready)
        return failures;
    BFC_CHECK("reconcile refuses a NULL store",
              !boot_reconcile_mmb_leaf_store(NULL, &fx.chain, 120));
    BFC_CHECK("reconcile refuses a closed store",
              !boot_reconcile_mmb_leaf_store(&closed, &fx.chain, 120));
    active_chain_init(&empty);
    BFC_CHECK("reconcile refuses a chain with no tip",
              mmb_seed_prefix(&s, dir, "g_empty_chain.bin", &fx.chain, 3) &&
              !boot_reconcile_mmb_leaf_store(&s, &empty, 3));
    mmb_leaf_store_close(&s);
    active_chain_free(&empty);
    BFC_CHECK("a store already at the MMB state is left alone",
              mmb_seed_prefix(&s, dir, "g_at_state.bin", &fx.chain, 100) &&
              boot_reconcile_mmb_leaf_store(&s, &fx.chain, 100) &&
              s.num_leaves == 100);
    mmb_leaf_store_close(&s);
    mmb_chain_fixture_free(&fx);
    return failures;
}

static int gap_reconcile_one_block(const char *dir)
{
    int failures = 0;
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store s;
    bool ready = mmb_chain_fixture_init(&fx, 1);
    BFC_CHECK("one-block chain fixture", ready);
    if (!ready)
        return failures;
    BFC_CHECK("reconcile accepts a chain whose tip is height 0",
              mmb_seed_prefix(&s, dir, "g_one.bin", &fx.chain, 0) &&
              boot_reconcile_mmb_leaf_store(&s, &fx.chain, 1) &&
              s.num_leaves == 1);
    mmb_leaf_store_close(&s);
    mmb_chain_fixture_free(&fx);
    return failures;
}

static bool gap_proof_challenge(struct fc_challenge *ch,
                                const struct mmb_leaf_store *store)
{
    struct mmb *m = calloc(1, sizeof(*m));
    if (!m)
        return false;
    mmb_init(m);
    for (uint64_t i = 0; i < store->num_leaves; i++)
        mmb_append_hash(m, mmb_leaf_store_get(store, i));
    memset(ch, 0, sizeof(*ch));
    memset(ch->seed, 0x37, sizeof(ch->seed));
    ch->chain_length = store->num_leaves;
    mmb_root(m, ch->mmb_root);
    free(m);
    return true;
}

static struct active_chain *g_offer_hook_chain;
static struct block_index *g_offer_hook_fork;
static bool g_offer_hook_moved;
static void gap_offer_reorg_hook(void)
{
    g_offer_hook_moved = active_chain_move_window_tip(g_offer_hook_chain, g_offer_hook_fork);
}


static int gap_frontier_checks(struct mmb_chain_fixture *fx)
{
    int failures = 0;
    struct block_index extension, fork;
    struct uint256 extension_hash = {0}, fork_hash = {0};
    block_index_init(&extension); block_index_init(&fork);
    extension_hash.data[0] = 0xa1; fork_hash.data[0] = 0xa2;
    extension.phashBlock = &extension_hash; extension.nHeight = 40;
    extension.pprev = &fx->bi[39];
    fork.phashBlock = &fork_hash; fork.nHeight = 39; fork.pprev = &fx->bi[38];
    BFC_CHECK("ordinary extension preserves validated prefix",
              active_chain_move_window_tip(&fx->chain, &extension) &&
              boot_mmb_leaf_store_available(&fx->chain));
    BFC_CHECK("reorg below validated frontier refuses the store",
              active_chain_move_window_tip(&fx->chain, &fork) &&
              !boot_mmb_leaf_store_available(&fx->chain));
    BFC_CHECK("original frontier is restored",
              active_chain_move_window_tip(&fx->chain, &fx->bi[39]) &&
              boot_mmb_leaf_store_available(&fx->chain));
    struct snapshot_offer offer = {.height = 39};
    unsigned char zero[32] = {0};
    g_offer_hook_chain = &fx->chain; g_offer_hook_fork = &fork; g_offer_hook_moved = false;
    boot_snapshot_offer_test_root_hook(gap_offer_reorg_hook);
    boot_snapshot_offer_test_embed_mmb(&offer, &fx->chain);
    boot_snapshot_offer_test_root_hook(NULL);
    BFC_CHECK("reorg during root construction clears the offer",
              g_offer_hook_moved && !memcmp(offer.mmb_root, zero, sizeof(zero)));
    BFC_CHECK("frontier restored after root reorg",
              active_chain_move_window_tip(&fx->chain, &fx->bi[39]) &&
              boot_mmb_leaf_store_available(&fx->chain));
    return failures;
}

#ifndef _WIN32
static pthread_mutex_t g_height_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_height_cond = PTHREAD_COND_INITIALIZER;
static bool g_height_entered, g_height_continue, g_height_result;
static void gap_height_hook(void)
{
    pthread_mutex_lock(&g_height_mutex);
    g_height_entered = true;
    pthread_cond_signal(&g_height_cond);
    while (!g_height_continue) pthread_cond_wait(&g_height_cond, &g_height_mutex);
    pthread_mutex_unlock(&g_height_mutex);
}
static void *gap_height_worker(void *arg)
{
    g_height_result = boot_mmb_leaf_store_test_verify(arg);
    return NULL;
}
static int gap_lock_order_child(const char *dir, struct mmb_chain_fixture *fx)
{
    int failures = 0;
    bool opened = progress_store_open(dir);
    BFC_CHECK("contention fixture opens progress store", opened);
    if (!opened) return failures;
    g_height_entered = false; g_height_continue = false; g_height_result = false;
    boot_mmb_test_height_hook(gap_height_hook);
    progress_store_tx_lock();
    pthread_t worker;
    int rc = pthread_create(&worker, NULL, gap_height_worker, &fx->chain);
    if (rc == 0) {
        pthread_mutex_lock(&g_height_mutex);
        while (!g_height_entered) pthread_cond_wait(&g_height_cond, &g_height_mutex);
        bool got_chain = zcl_mutex_trylock(&fx->chain.write_lock);
        if (got_chain) zcl_mutex_unlock(&fx->chain.write_lock);
        g_height_continue = true;
        pthread_cond_signal(&g_height_cond);
        pthread_mutex_unlock(&g_height_mutex);
        BFC_CHECK("progress holder can acquire chain while height waits", got_chain);
    }
    progress_store_tx_unlock();
    if (rc == 0) pthread_join(worker, NULL);
    boot_mmb_test_height_hook(NULL);
    BFC_CHECK("height validation completes after contention", rc == 0 && g_height_result);
    progress_store_close();
    return failures;
}
static int gap_lock_order_checks(const char *dir, struct mmb_chain_fixture *fx)
{
    int failures = 0;
    pid_t pid = fork();
    if (pid == 0) {
        alarm(10);
        _exit(gap_lock_order_child(dir, fx) == 0 ? 0 : 1);
    }
    int status = 0;
    bool ok = pid > 0 && waitpid(pid, &status, 0) == pid &&
              WIFEXITED(status) && WEXITSTATUS(status) == 0;
    BFC_CHECK("lock contention child completes within ten seconds", ok);
    return failures;
}

#endif

static int gap_proof_checks(const char *dir)
{
    int failures = 0;
    struct mmb_chain_fixture fx = {0};
    struct fc_challenge ch;
    struct fc_response *resp = calloc(1, sizeof(*resp));
    struct mmb_leaf leaf = {0};
    rpc_blockchain_mmb_append(&leaf);   /* the proof builder needs MMB state */
    bool fixture = resp && mmb_chain_fixture_init(&fx, 40);
    bool ready = fixture &&
                 mmb_seed_prefix(&g_mmb_leaf_store, dir, "g_proof.bin",
                                 &fx.chain, 40) &&
                 boot_mmb_leaf_store_test_verify(&fx.chain) &&
                 gap_proof_challenge(&ch, &g_mmb_leaf_store);
    BFC_CHECK("proof fixture ready", ready);
    if (ready) {
        failures += gap_frontier_checks(&fx);
#ifndef _WIN32
        failures += gap_lock_order_checks(dir, &fx);
#endif
        BFC_CHECK("invalid prepare disables previous proof availability",
                  !boot_prepare_mmb_leaf_store(NULL, NULL, NULL) &&
                  !boot_mmb_leaf_store_available(&fx.chain) &&
                  boot_mmb_leaf_store_test_verify(&fx.chain));
        BFC_CHECK("proof builder answers an honest challenge",
                  boot_build_flyclient_proof(resp, &ch, &fx.chain, NULL) &&
                  resp->num_samples > 0);
        ch.mmb_root[0] ^= 1;
        BFC_CHECK("proof builder refuses a challenge for another root",
                  !boot_build_flyclient_proof(resp, &ch, &fx.chain, NULL));
        ch.mmb_root[0] ^= 1;
        BFC_CHECK("middle corruption cannot be certified by suffix samples",
                  mmb_corrupt_leaf(&g_mmb_leaf_store, 20) &&
                  !boot_mmb_leaf_store_test_verify(&fx.chain) &&
                  !boot_build_flyclient_proof(resp, &ch, &fx.chain, NULL));
        mmb_leaf_store_close(&g_mmb_leaf_store);
        BFC_CHECK("proof builder refuses without an open leaf store",
                  !boot_build_flyclient_proof(resp, &ch, &fx.chain, NULL));
    }
    if (fixture)
        mmb_chain_fixture_free(&fx);
    free(resp);
    return failures;
}

static int g_gap_fail_at = -1;
static int g_gap_loader_calls;

static bool gap_legacy_loader(int height, struct mmb_leaf *leaf)
{
    g_gap_loader_calls++;
    if (height == g_gap_fail_at)
        return false;
    memset(leaf, 0, sizeof(*leaf));
    leaf->height = (uint32_t)height;
    leaf->timestamp = 7;
    leaf->block_hash[0] = (uint8_t)height;
    leaf->block_hash[1] = (uint8_t)(height >> 8);
    return true;
}

static bool gap_leaf_is_legacy(const struct mmb_leaf_store *s, uint64_t i)
{
    struct mmb_leaf leaf;
    uint8_t want[32];
    gap_legacy_loader((int)i, &leaf);
    mmb_hash_leaf(&leaf, want);
    return memcmp(mmb_leaf_store_get(s, i), want, 32) == 0;
}

static bool gap_leaf_is_chain(const struct mmb_leaf_store *s,
                              const struct mmb_leaf_store *ref, uint64_t i)
{
    return memcmp(mmb_leaf_store_get(s, i), mmb_leaf_store_get(ref, i), 32) == 0;
}

/* Run boot_prepare over a clean `have`-leaf store on a chain of `chain_n`
 * blocks, with the process MMB state clamped at `have` leaves. */
static bool gap_prepare(const char *dir, struct mmb_chain_fixture *fx,
                        struct mmb_leaf_store *ref, int have, int chain_n,
                        boot_mmb_leaf_loader_fn loader)
{
    struct main_state *ms = calloc(1, sizeof(*ms));
    struct mmb_leaf_store seed = {0};
    memset(fx, 0, sizeof(*fx));
    memset(ref, 0, sizeof(*ref));
    if (!ms || !mmb_chain_fixture_init(fx, chain_n))
    {
        free(ms);
        return false;
    }
    active_chain_init(&ms->chain_active);
    active_chain_move_window_tip(&ms->chain_active, &fx->bi[chain_n - 1]);
    struct boot_svc_ctx svc = {0};
    svc.state = ms;
    bool ok = mmb_seed_prefix(ref, dir, "gref.bin", &fx->chain, chain_n) &&
              mmb_seed_prefix(&seed, dir, "mmb_leaves.bin", &fx->chain, have);
    mmb_leaf_store_close(&seed);
    ok = ok && boot_prepare_mmb_leaf_store(&svc, dir, loader);
    active_chain_free(&ms->chain_active);
    free(ms);
    return ok;
}

/* Safe after a gap_prepare that stopped at any step. */
static void gap_release(struct mmb_chain_fixture *fx, struct mmb_leaf_store *ref)
{
    mmb_leaf_store_close(ref);
    if (fx->bi)
        mmb_chain_fixture_free(fx);
}

static uint64_t gap_mmb_leaves(void)
{
    uint64_t have = 0;
    struct mmb_leaf leaf = {0};
    (void)rpc_blockchain_mmb_snapshot(NULL, &have, NULL);
    while (have < 2100) {
        rpc_blockchain_mmb_append(&leaf);
        have++;
    }
    (void)rpc_blockchain_mmb_snapshot(NULL, &have, NULL);
    return have;
}

static int gap_legacy_catchup(const char *dir)
{
    int failures = 0;
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store ref;
    int have = (int)gap_mmb_leaves();
    g_gap_fail_at = -1;
    bool ok = gap_prepare(dir, &fx, &ref, have, have + 1, gap_legacy_loader);
    BFC_CHECK("legacy catchup: one leaf behind the chain is appended",
              ok && g_mmb_leaf_store.num_leaves == (uint64_t)have + 1 &&
              gap_leaf_is_legacy(&g_mmb_leaf_store, (uint64_t)have));
    BFC_CHECK("legacy repair rewrites the first 2048 leaves only",
              ok && gap_leaf_is_legacy(&g_mmb_leaf_store, 0) &&
              gap_leaf_is_legacy(&g_mmb_leaf_store, 2047) &&
              gap_leaf_is_chain(&g_mmb_leaf_store, &ref, 2048) &&
              gap_leaf_is_chain(&g_mmb_leaf_store, &ref, (uint64_t)have - 1));
    mmb_leaf_store_close(&g_mmb_leaf_store);
    gap_release(&fx, &ref);
    return failures;
}

static int gap_legacy_stops(const char *dir)
{
    int failures = 0;
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store ref;
    int have = (int)gap_mmb_leaves();
    g_gap_fail_at = have + 1;
    bool ok = gap_prepare(dir, &fx, &ref, have, have + 3, gap_legacy_loader);
    BFC_CHECK("legacy catchup stops where the loader fails",
              ok && g_mmb_leaf_store.num_leaves == (uint64_t)have + 1);
    mmb_leaf_store_close(&g_mmb_leaf_store);
    gap_release(&fx, &ref);
    g_gap_fail_at = -1;

    have = (int)gap_mmb_leaves();
    ok = gap_prepare(dir, &fx, &ref, have, have, gap_legacy_loader);
    BFC_CHECK("a store already at the chain tip is not repaired from legacy",
              ok && g_mmb_leaf_store.num_leaves == (uint64_t)have &&
              gap_leaf_is_chain(&g_mmb_leaf_store, &ref, 0) &&
              gap_leaf_is_chain(&g_mmb_leaf_store, &ref, (uint64_t)have - 1));
    mmb_leaf_store_close(&g_mmb_leaf_store);
    gap_release(&fx, &ref);
    return failures;
}

static int gap_failed_prefix_checks(const char *dir)
{
    int failures = 0;
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store ref;
    int have = (int)gap_mmb_leaves();
    g_gap_fail_at = 0;
    g_gap_loader_calls = 0;
    bool ok = gap_prepare(dir, &fx, &ref, have, have + 3, gap_legacy_loader);
    BFC_CHECK("failed prefix repair never appends suffix or advertises", ok &&
        g_gap_loader_calls == 1 && g_mmb_leaf_store.num_leaves == (uint64_t)have &&
        !boot_mmb_leaf_store_available(&fx.chain));
    mmb_leaf_store_close(&g_mmb_leaf_store);
    gap_release(&fx, &ref);
    g_gap_fail_at = -1;
    return failures;
}

static int mmb_large_validation_checks(const char *dir);

static int boot_flyclient_gap_checks(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    test_make_tmpdir(dir, sizeof(dir), "boot_flyclient_gap", "dir");
    failures += gap_serialize_sentinel();
    failures += gap_utxo_sha3();
    failures += gap_range_checks();
    failures += gap_reconcile_guards(dir);
    failures += gap_reconcile_one_block(dir);
    failures += gap_proof_checks(dir);
    bool opened = progress_store_open(dir);
    BFC_CHECK("legacy and validation progress database opens", opened);
    if (opened) {
        failures += gap_failed_prefix_checks(dir);
        failures += gap_legacy_catchup(dir);
        failures += gap_legacy_stops(dir);
        failures += mmb_large_validation_checks(dir);
        progress_store_close();
    }
    test_cleanup_tmpdir(dir);
    return failures;
}

static int mmb_large_validation_checks(const char *dir)
{
    int failures = 0;
    enum { N = 140003 };
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store ref;
    bool ready = gap_prepare(dir, &fx, &ref, N, N, NULL);
    BFC_CHECK("large validation fixture ready", ready);
    if (!ready) return failures;

    int64_t started = platform_time_monotonic_ms();
    bool valid = boot_mmb_leaf_store_test_verify(&fx.chain);
    int64_t elapsed = platform_time_monotonic_ms() - started;
    printf("boot_flyclient: leaf validation rows=%d ms=%lld\n",
           N, (long long)elapsed);
    BFC_CHECK("large validation accepts every correct leaf",
              valid && mmb_stores_equal(&g_mmb_leaf_store, &ref));
    BFC_CHECK("large validation binds the verified chain",
              valid && boot_mmb_leaf_store_available(&fx.chain));
    (void)sha3_256_x4_select_impl(SHA3_IMPL_SCALAR);
    int64_t scalar_started = platform_time_monotonic_ms();
    bool scalar_valid = boot_mmb_leaf_store_test_verify(&fx.chain);
    int64_t scalar_elapsed = platform_time_monotonic_ms() - scalar_started;
    (void)sha3_256_x4_select_impl(SHA3_IMPL_AUTO);
    printf("boot_flyclient: scalar leaf validation rows=%d ms=%lld\n",
           N, (long long)scalar_elapsed);
    BFC_CHECK("large validation preserves scalar fallback", scalar_valid);
    BFC_CHECK("large validation rejects a corrupt interior leaf",
              mmb_corrupt_leaf(&g_mmb_leaf_store, N / 2) &&
              !boot_mmb_leaf_store_test_verify(&fx.chain) &&
              !boot_mmb_leaf_store_available(&fx.chain));
    mmb_leaf_store_close(&g_mmb_leaf_store);
    gap_release(&fx, &ref);
    return failures;
}

/* A datadir whose leaf-store path fits the boot buffer (512) but not the
 * store's own (256) must be refused: no store opened, and a store already
 * open is left as it was. */
static int boot_prepare_long_path_checks(const char *dir)
{
    int failures = 0;
    struct main_state *ms = calloc(1, sizeof(*ms));
    bool ready = ms != NULL;
    BFC_CHECK("boot prepare long path fixture ready", ready);
    if (!ready) return failures;
    active_chain_init(&ms->chain_active);
    struct boot_svc_ctx svc = {0};
    svc.state = ms;

    char keep_path[512];
    snprintf(keep_path, sizeof(keep_path), "%s/keep_leaves.bin", dir);
    mmb_leaf_store_close(&g_mmb_leaf_store);
    bool kept = mmb_leaf_store_open(&g_mmb_leaf_store, keep_path);
    BFC_CHECK("boot prepare long path: existing store opened", kept);
    if (kept) {
        char longdir[400];
        memset(longdir, 'x', sizeof(longdir) - 1);
        memcpy(longdir, "/nonexistent/", 13);
        longdir[sizeof(longdir) - 1] = '\0';
        BFC_CHECK("boot prepare refuses a path longer than the store holds",
                  !boot_prepare_mmb_leaf_store(&svc, longdir, NULL));
        BFC_CHECK("boot prepare refusal leaves the open store untouched",
                  g_mmb_leaf_store.open &&
                  strcmp(g_mmb_leaf_store.path, keep_path) == 0);
        mmb_leaf_store_close(&g_mmb_leaf_store);
    }
    active_chain_free(&ms->chain_active);
    free(ms);
    return failures;
}

#ifndef _WIN32
static int sparse_loader_calls;
static bool sparse_legacy_loader(int height, struct mmb_leaf *leaf)
{
    (void)height; (void)leaf; sparse_loader_calls++;
    return false;
}

static int sparse_refusal_checks(struct main_state *state, bool ok,
                                 const struct stat *prior, const unsigned char before[32])
{
    int failures = 0;
    struct stat now;
    unsigned char after[32];
    BFC_CHECK("sparse reconciliation refuses without rewriting", ok &&
        !boot_reconcile_mmb_leaf_store(&g_mmb_leaf_store, &state->chain_active, 3309901) &&
        fstat(g_mmb_leaf_store.fd, &now) == 0 && now.st_ino == prior->st_ino && now.st_size == prior->st_size &&
        pread(g_mmb_leaf_store.fd, after, sizeof(after), 0) == (ssize_t)sizeof(after) &&
        !memcmp(before, after, sizeof(after)));
    struct fc_response response = {0};
    struct fc_challenge challenge = {0};
    BFC_CHECK("sparse store cannot serve FlyClient proof", ok &&
        !boot_build_flyclient_proof(&response, &challenge, &state->chain_active, NULL));
    struct snapshot_offer offer = {.height = 0};
    memset(offer.mmb_root, 0xff, sizeof(offer.mmb_root));
    boot_snapshot_offer_test_embed_mmb(&offer, &state->chain_active);
    unsigned char zero[32] = {0};
    BFC_CHECK("sparse store cannot provide snapshot offer root", ok && !memcmp(offer.mmb_root, zero, sizeof(zero)));
    return failures;
}


static int boot_flyclient_sparse_checks(const char *dir)
{
    int failures = 0;
    struct main_state *state = calloc(1, sizeof(*state));
    struct block_index tip;
    struct uint256 hash = {{0}};
    char path[512];
    unsigned char leaf[32], before[32];
    memset(leaf, 0x5a, sizeof(leaf));
    snprintf(path, sizeof(path), "%s/mmb_leaves.bin", dir);
    bool ok = state != NULL;
    if (!ok) return 1;
    main_state_init(state);
    block_index_init(&tip); tip.nHeight = 3309900; tip.phashBlock = &hash;
    ok = active_chain_install_tip_slot(&state->chain_active, &tip) &&
        mmb_leaf_store_open(&g_mmb_leaf_store, path) &&
        mmb_leaf_store_append(&g_mmb_leaf_store, leaf) && mmb_leaf_store_remap(&g_mmb_leaf_store) &&
        pread(g_mmb_leaf_store.fd, before, sizeof(before), 0) == (ssize_t)sizeof(before);
    struct stat prior;
    ok = ok && fstat(g_mmb_leaf_store.fd, &prior) == 0;
    struct boot_svc_ctx svc = {.state = state};
    sparse_loader_calls = 0;
    if (ok) ok = boot_prepare_mmb_leaf_store(&svc, dir, sparse_legacy_loader);
    BFC_CHECK("sparse chain defers MMB without legacy requests", ok && sparse_loader_calls == 0 &&
        !boot_mmb_leaf_store_available(&state->chain_active));
    failures += sparse_refusal_checks(state, ok, &prior, before);
    if (g_mmb_leaf_store.open) mmb_leaf_store_close(&g_mmb_leaf_store);
    main_state_free(state);
    free(state);
    unlink(path);
    return failures;
}
#endif

static int mmb_hash_leaves_x4_checks(void)
{
    int failures = 0;
    struct mmb_leaf leaves[4];
    uint8_t got[4][32], want[4][32];
    for (size_t i = 0; i < 4; i++) {
        uint8_t bh[32], sr[32], cw[32], ur[32];
        memset(bh, (int)(0x10 + i), 32);
        memset(sr, (int)(0x20 + i), 32);
        memset(cw, (int)(0x30 + i), 32);
        memset(ur, (int)(i == 2 ? 0x42 : 0x00), 32);
        mmb_leaf_from_block(&leaves[i], bh, (uint32_t)(100 * i),
                            (uint32_t)(1700000000u + i), 0x1d00ffffu,
                            sr, cw, ur);
        mmb_hash_leaf(&leaves[i], want[i]);
    }
    mmb_hash_leaves_x4(leaves, got);
    bool match = true;
    for (size_t i = 0; i < 4; i++)
        match = match && memcmp(got[i], want[i], 32) == 0;
    BFC_CHECK("mmb_hash_leaves_x4 matches scalar mmb_hash_leaf", match);
    return failures;
}

static int mmb_parallel_rebuild_checks(void)
{
    int failures = 0;
    enum { CHAIN_N = 80, BOUND_N = 128 };
    struct mmb_chain_fixture fx, fx_bound;
    char dir[PATH_MAX], p_ser[PATH_MAX], p_par[PATH_MAX], p_err[PATH_MAX];
    test_make_tmpdir(dir, sizeof(dir), "mmb_par_rebuild", "dir");
    bool ready = mmb_chain_fixture_init(&fx, CHAIN_N) &&
                 mmb_chain_fixture_init(&fx_bound, BOUND_N);
    BFC_CHECK("mmb parallel rebuild fixtures ready", ready);
    if (!ready) { test_cleanup_tmpdir(dir); return failures; }

    (void)snprintf(p_ser, sizeof(p_ser), "%s/ser.bin", dir);
    (void)snprintf(p_par, sizeof(p_par), "%s/par.bin", dir);
    (void)snprintf(p_err, sizeof(p_err), "%s/err.bin", dir);
    struct mmb_leaf_store s_ser = {0}, s_par = {0}, s_err = {0};

    mmb_leaf_store_test_set_parallel_min(16384);
    bool ser_ok = mmb_leaf_store_open(&s_ser, p_ser) &&
                  mmb_leaf_store_rebuild(&s_ser, &fx.chain) == CHAIN_N;
    mmb_leaf_store_test_set_parallel_min(16);
    bool par_ok = mmb_leaf_store_open(&s_par, p_par) &&
                  mmb_leaf_store_rebuild(&s_par, &fx.chain) == CHAIN_N;
    bool bytes_eq = ser_ok && par_ok && s_ser.map && s_par.map &&
                    memcmp(s_ser.map, s_par.map, CHAIN_N * 32u) == 0;
    BFC_CHECK("mmb parallel 4-shard rebuild matches serial byte-for-byte", bytes_eq);

    /* Without progress_store_db(), h=100 boundary utxo_root fails closed cleanly. */
    bool err_ok = mmb_leaf_store_open(&s_err, p_err) &&
                  mmb_leaf_store_rebuild(&s_err, &fx_bound.chain) == 100u;
    BFC_CHECK("mmb parallel 4-shard rebuild stops cleanly at unreadable boundary root",
              err_ok);

    mmb_leaf_store_test_set_parallel_min(16384);
    mmb_leaf_store_close(&s_ser);
    mmb_leaf_store_close(&s_par);
    mmb_leaf_store_close(&s_err);
    mmb_chain_fixture_free(&fx);
    mmb_chain_fixture_free(&fx_bound);
    test_cleanup_tmpdir(dir);
    return failures;
}

static bool boundary_roots_seed_fixture(sqlite3 *db, const uint8_t r100[32],
                                        const uint8_t r200[32],
                                        const uint8_t r300[32])
{
    bool ok = coins_kv_boundary_root_set(db, 300, r300);
    ok = ok && coins_kv_boundary_root_set(db, 100, r100);
    ok = ok && coins_kv_boundary_root_set(db, 200, r200);
    ok = ok && progress_meta_set(db, "mmb_utxo_root:bad", r100, 32);
    ok = ok && progress_meta_set(db, "mmb_utxo_root:0100", r200, 32);
    ok = ok && progress_meta_set(db, "mmb_utxo_root:400", r100, 16);
    ok = ok && progress_meta_set(db, "other_key", r100, 32);
    return ok;
}

static bool boundary_roots_match_expected(
    const struct coins_kv_boundary_roots *roots, const uint8_t r100[32],
    const uint8_t r200[32], const uint8_t r300[32])
{
    uint8_t got[32];
    if (roots->count != 3)
        return false;
    if (!coins_kv_boundary_roots_find(roots, 100, got) || memcmp(got, r100, 32) != 0)
        return false;
    if (!coins_kv_boundary_roots_find(roots, 200, got) || memcmp(got, r200, 32) != 0)
        return false;
    if (!coins_kv_boundary_roots_find(roots, 300, got) || memcmp(got, r300, 32) != 0)
        return false;
    return !coins_kv_boundary_roots_find(roots, 0, got) &&
           !coins_kv_boundary_roots_find(roots, 150, got) &&
           !coins_kv_boundary_roots_find(roots, 400, got) &&
           !coins_kv_boundary_roots_find(roots, -1, got);
}

static int boundary_roots_bulk_checks(void)
{
    int failures = 0;
    struct coins_kv_boundary_roots roots;
    uint8_t dummy[32] = {0};
    BFC_CHECK("boundary_roots load rejects NULL db",
              !coins_kv_boundary_roots_load_all(NULL, &roots));
    BFC_CHECK("boundary_roots find rejects NULL roots",
              !coins_kv_boundary_roots_find(NULL, 100, dummy));

    char bdir[256];
    test_make_tmpdir(bdir, sizeof(bdir), "boot_flyclient_br", "db");
    bool opened = progress_store_open(bdir);
    BFC_CHECK("boundary_roots tmp progress_store opens", opened);
    if (!opened) {
        test_cleanup_tmpdir(bdir);
        return failures;
    }
    sqlite3 *db = progress_store_db();
    uint8_t r100[32], r200[32], r300[32];
    memset(r100, 0x11, 32);
    memset(r200, 0x22, 32);
    memset(r300, 0x33, 32);
    BFC_CHECK("boundary_roots fixture rows written",
              boundary_roots_seed_fixture(db, r100, r200, r300));

    bool loaded = coins_kv_boundary_roots_load_all(db, &roots);
    BFC_CHECK("boundary_roots bulk load finds exact 3 sorted roots",
              loaded && boundary_roots_match_expected(&roots, r100, r200, r300));
    coins_kv_boundary_roots_free(&roots);
    progress_store_close();
    test_cleanup_tmpdir(bdir);
    return failures;
}

struct bfc_sql_trace {
    bool saw_count_star;
    bool saw_limit_one;
};

static int bfc_sql_trace_cb(unsigned mask, void *ctx, void *p, void *x)
{
    (void)mask;
    (void)p;
    struct bfc_sql_trace *tr = ctx;
    const char *sql = x;
    if (tr && sql) {
        if (strstr(sql, "COUNT(") != NULL || strstr(sql, "count(") != NULL)
            tr->saw_count_star = true;
        if (strstr(sql, "SELECT 1 FROM coins LIMIT 1") != NULL)
            tr->saw_limit_one = true;
    }
    return 0;
}

static int boot_mmr_defer_staged_checks(void)
{
    int failures = 0;
    char dir[PATH_MAX], bdir[PATH_MAX], bundle[PATH_MAX];
    test_make_tmpdir(dir, sizeof(dir), "boot_flyclient_defer", "dir");
    BFC_CHECK("defer rejects NULL datadir",
              !boot_mmr_mmb_should_defer_for_staged_bundle(NULL, 0));
    BFC_CHECK("defer rejects empty datadir",
              !boot_mmr_mmb_should_defer_for_staged_bundle("", 0));
    BFC_CHECK("defer rejects non-zero coins_count",
              !boot_mmr_mmb_should_defer_for_staged_bundle(dir, 1));
    BFC_CHECK("defer rejects negative coins_count",
              !boot_mmr_mmb_should_defer_for_staged_bundle(dir, -1));
    BFC_CHECK("defer rejects datadir without staged bundle",
              !boot_mmr_mmb_should_defer_for_staged_bundle(dir, 0));

    snprintf(bdir, sizeof(bdir), "%s/bundles", dir);
    snprintf(bundle, sizeof(bundle),
             "%s/bundles/consensus-state-bundle-3309900.sqlite", dir);
    (void)mkdir(bdir, 0700);
    FILE *fp = fopen(bundle, "wb");
    if (fp) {
        (void)fputc('x', fp);
        (void)fclose(fp);
    }
    BFC_CHECK("defer allows fresh coins_count=0 with staged bundle",
              boot_mmr_mmb_should_defer_for_staged_bundle(dir, 0));
    BFC_CHECK("defer still refuses populated coins_count with staged bundle",
              !boot_mmr_mmb_should_defer_for_staged_bundle(dir, 5));

    /* Live coins_kv_is_nonempty -> boot_mmr_mmb_should_defer_for_staged_bundle
     * pairing: empty defers, non-empty does not defer, NULL fails closed, and
     * ZERO full-table COUNT(*) queries execute. */
    progress_store_close();
    bool opened = progress_store_open(dir);
    sqlite3 *db = opened ? progress_store_db() : NULL;
    bool schema_ok = db && coins_kv_ensure_schema(db);
    BFC_CHECK("defer live coins_kv store opened", opened && schema_ok);
    if (schema_ok) {
        struct bfc_sql_trace tr = {0};
        sqlite3_trace_v2(db, SQLITE_TRACE_STMT, bfc_sql_trace_cb, &tr);
        int empty_probe = coins_kv_is_nonempty(db);
        BFC_CHECK("defer live empty coins_kv defers via LIMIT 1 without COUNT(*)",
                  empty_probe == 0 &&
                  boot_mmr_mmb_should_defer_for_staged_bundle(
                      dir, (int64_t)empty_probe) &&
                  tr.saw_limit_one && !tr.saw_count_star);

        uint8_t txid[32] = {0x42};
        uint8_t script[2] = {0x51, 0x00};
        tr.saw_limit_one = false;
        tr.saw_count_star = false;
        bool added = coins_kv_add(db, txid, 0, 1000, 1, true,
                                  script, sizeof(script));
        int nonempty_probe = coins_kv_is_nonempty(db);
        BFC_CHECK("defer live non-empty coins_kv does not defer, zero COUNT(*)",
                  added && nonempty_probe == 1 &&
                  !boot_mmr_mmb_should_defer_for_staged_bundle(
                      dir, (int64_t)nonempty_probe) &&
                  tr.saw_limit_one && !tr.saw_count_star);

        int err_probe = coins_kv_is_nonempty(NULL);
        BFC_CHECK("defer NULL coins_kv probe fails closed without deferring",
                  err_probe == -1 &&
                  !boot_mmr_mmb_should_defer_for_staged_bundle(
                      dir, (int64_t)err_probe));

        sqlite3_trace_v2(db, 0, NULL, NULL);
    }
    progress_store_close();

    uint8_t digest[32];
    memset(digest, 0x55, sizeof(digest));
    (void)boot_consensus_bundle_marker_write(dir, 3309900, digest);
    BFC_CHECK("defer refuses sovereign datadir even with staged bundle",
              !boot_mmr_mmb_should_defer_for_staged_bundle(dir, 0));

    test_cleanup_tmpdir(dir);
    return failures;
}

static int mmb_catchup_from_leaf_store_checks(const char *dir)
{
    int failures = 0;
    enum { CHAIN_N = 128 };
    struct mmb_chain_fixture fx;
    struct main_state *ms = calloc(1, sizeof(*ms));
    bool ready = ms && mmb_chain_fixture_init(&fx, CHAIN_N);
    BFC_CHECK("mmb catchup-from-hashes fixture ready", ready);
    if (!ready) { free(ms); return failures; }

    active_chain_init(&ms->chain_active);
    active_chain_move_window_tip(&ms->chain_active, &fx.bi[CHAIN_N - 1]);
    struct boot_svc_ctx svc = {0};
    svc.state = ms;

    uint8_t root_ref[32] = {0}, root_fast[32] = {0}, root_fb[32] = {0};
    uint64_t leaves_ref = 0, leaves_fast = 0, leaves_fb = 0;
    uint32_t mtn_ref = 0, mtn_fast = 0, mtn_fb = 0;

    rpc_blockchain_mmb_reset_for_test();
    rpc_blockchain_mmb_catchup(ms);
    bool ref_ok = rpc_blockchain_mmb_snapshot(root_ref, &leaves_ref, &mtn_ref);

    rpc_blockchain_mmb_reset_for_test();
    bool fast_prep = boot_prepare_mmb_leaf_store_and_catchup(&svc, dir, NULL);
    bool fast_ok = rpc_blockchain_mmb_snapshot(root_fast, &leaves_fast, &mtn_fast);
    BFC_CHECK("mmb catchup from validated leaf store matches full catchup root",
              ref_ok && fast_prep && fast_ok &&
              leaves_fast == CHAIN_N && leaves_fast == leaves_ref &&
              mtn_fast == mtn_ref && memcmp(root_fast, root_ref, 32) == 0);

    rpc_blockchain_mmb_reset_for_test();
    rpc_blockchain_mmb_catchup_from_hashes(ms, NULL, 0);
    bool fb_ok = rpc_blockchain_mmb_snapshot(root_fb, &leaves_fb, &mtn_fb);
    BFC_CHECK("mmb catchup from NULL hashes falls back cleanly",
              fb_ok && leaves_fb == leaves_ref && mtn_fb == mtn_ref &&
              memcmp(root_fb, root_ref, 32) == 0);

    rpc_blockchain_mmb_reset_for_test();
    rpc_blockchain_mmb_catchup_from_hashes(
        ms, mmb_leaf_store_all(&g_mmb_leaf_store), CHAIN_N - 1);
    memset(root_fb, 0, sizeof(root_fb));
    leaves_fb = 0;
    mtn_fb = 0;
    bool short_ok = rpc_blockchain_mmb_snapshot(root_fb, &leaves_fb, &mtn_fb);
    BFC_CHECK("mmb catchup from short hash array falls back cleanly",
              short_ok && leaves_fb == leaves_ref && mtn_fb == mtn_ref &&
              memcmp(root_fb, root_ref, 32) == 0);

    mmb_leaf_store_close(&g_mmb_leaf_store);
    active_chain_free(&ms->chain_active);
    free(ms);
    mmb_chain_fixture_free(&fx);
    return failures;
}

static int mmb_parallel_verify_checks(const char *dir)
{
    int failures = 0;
    enum { CHAIN_N = 80 };
    struct mmb_chain_fixture fx;
    bool ready = mmb_chain_fixture_init(&fx, CHAIN_N);
    BFC_CHECK("mmb parallel verify fixture ready", ready);
    if (!ready) return failures;

    char path[PATH_MAX];
    int pn = snprintf(path, sizeof(path), "%s/mmb_parallel_leaves.bin", dir);
    bool opened = pn > 0 && (size_t)pn < sizeof(path) &&
                  mmb_leaf_store_open(&g_mmb_leaf_store, path);
    bool built = opened &&
                 mmb_leaf_store_rebuild(&g_mmb_leaf_store, &fx.chain) == CHAIN_N;
    boot_mmb_test_set_parallel_min(16);
    BFC_CHECK("mmb parallel 4-shard verify accepts valid chain",
              built && boot_mmb_leaf_store_test_verify(&fx.chain));

    /* Corrupt one leaf in each shard (0, 20, 40, 79) and verify rejection. */
    static const uint64_t probe_idx[4] = { 0u, 20u, 40u, CHAIN_N - 1u };
    bool all_caught = built;
    for (size_t i = 0; i < 4u && all_caught; i++) {
        uint8_t saved[32], bad[32];
        const uint8_t *cur = mmb_leaf_store_get(&g_mmb_leaf_store, probe_idx[i]);
        if (!cur) { all_caught = false; break; }
        memcpy(saved, cur, 32);
        memcpy(bad, cur, 32);
        bad[0] ^= 0x80u;
        bool wrote = mmb_leaf_store_write_at(&g_mmb_leaf_store, probe_idx[i], bad) &&
                     mmb_leaf_store_remap(&g_mmb_leaf_store);
        bool rejected = wrote && !boot_mmb_leaf_store_test_verify(&fx.chain);
        bool restored = mmb_leaf_store_write_at(&g_mmb_leaf_store, probe_idx[i], saved) &&
                        mmb_leaf_store_remap(&g_mmb_leaf_store);
        all_caught = rejected && restored;
    }
    BFC_CHECK("mmb parallel 4-shard verify rejects corrupted leaf in every shard",
              all_caught && boot_mmb_leaf_store_test_verify(&fx.chain));

    /* Break pprev right at a shard boundary (height 20) and verify rejection. */
    struct block_index *saved_prev = fx.bi[20].pprev;
    fx.bi[20].pprev = &fx.bi[18];
    bool boundary_rejected = !boot_mmb_leaf_store_test_verify(&fx.chain);
    fx.bi[20].pprev = saved_prev;
    BFC_CHECK("mmb parallel 4-shard verify rejects broken pprev at shard boundary",
              boundary_rejected && boot_mmb_leaf_store_test_verify(&fx.chain));

    boot_mmb_test_set_parallel_min(16384);
    mmb_leaf_store_close(&g_mmb_leaf_store);
    mmb_chain_fixture_free(&fx);
    return failures;
}

int test_boot_flyclient(void)
{
    int failures = 0;
    uint8_t hash_out[1][32];
    uint8_t sha3[32];
    uint64_t count = 0;

    BFC_CHECK("proof builder rejects missing args",
              !boot_build_flyclient_proof(NULL, NULL, NULL, NULL));

    BFC_CHECK("block hash loader rejects missing context",
              boot_load_block_hashes_range(0, 1, hash_out, 1, NULL) == 0);

    BFC_CHECK("block hash loader rejects missing output",
              boot_load_block_hashes_range(0, 1, NULL, 1, NULL) == 0);

    BFC_CHECK("utxo sha3 provider rejects missing context",
              !boot_compute_utxo_sha3(sha3, &count, NULL));

    failures += mmb_hash_leaves_x4_checks();
    failures += mmb_parallel_rebuild_checks();
    failures += boundary_roots_bulk_checks();
    failures += boot_mmr_defer_staged_checks();
    failures += snapshot_write_checks();
    failures += snapshot_output_failure_checks();
    failures += snapshot_refusal_checks();
    failures += mmb_reconcile_checks();
    failures += boot_flyclient_gap_checks();
#ifndef _WIN32
    char sparse_dir[PATH_MAX];
    test_make_tmpdir(sparse_dir, sizeof(sparse_dir), "boot_flyclient_sparse", "dir");
    failures += boot_flyclient_sparse_checks(sparse_dir);
    test_cleanup_tmpdir(sparse_dir);
#endif
    char long_dir[PATH_MAX];
    test_make_tmpdir(long_dir, sizeof(long_dir), "boot_flyclient_long", "dir");
    failures += boot_prepare_long_path_checks(long_dir);
    test_cleanup_tmpdir(long_dir);

    char catchup_dir[PATH_MAX];
    test_make_tmpdir(catchup_dir, sizeof(catchup_dir), "boot_flyclient_mmb", "dir");
    failures += mmb_catchup_from_leaf_store_checks(catchup_dir);
    failures += mmb_parallel_verify_checks(catchup_dir);
    test_cleanup_tmpdir(catchup_dir);

    BFC_CHECK("mmb leaf store prepare rejects missing service",
              !boot_prepare_mmb_leaf_store(NULL, NULL, NULL));

    return failures;
}
