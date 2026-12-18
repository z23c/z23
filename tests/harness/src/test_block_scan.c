/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Tests for block file scanning, nChainTx propagation, and
 * BLOCK_FAILED_CHILD propagation. */

#include "test/test_core.h"
#include "test/test_block_map.h"
#include "storage/coins_view_sqlite.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/pow.h"
#include "validation/chainstate.h"
#include "validation/process_block.h"
#include "primitives/block.h"
#include "bloom/merkle.h"
#include "core/serialize.h"
#include "controllers/wallet_scan.h"
#include "services/wallet_scan_service.h"
#include "services/research_block_size.h"
#include "services/legacy_import_service.h"
#include "models/database.h"
#include "models/wallet_tx.h"
#include "config/boot_cursor_state.h"
#include "config/boot_internal.h"
#include "services/block_index_loader.h"
#include "util/storage_pacing.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"
#include "wallet/wallet.h"
#include "keys/pubkey.h"
#include "script/standard.h"
#include "storage/disk_block_io.h"
#ifdef ZCL_TESTING
#include "platform/read_mapping_testing.h"
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

/* ── block_index_cmp_height ────────────────────────────────────── */

int boot_block_scan_test_worker_count(int nfiles, uint32_t cpus);
int boot_block_scan_test_gap_height(struct main_state *ms,
                                    struct block_index *genesis_bi,
                                    bool force_slow);
/* Byte-level digest of wallet_utxos and wallet_transactions
 * (test_wallet_rows_coins.c). */
bool wrc_wallet_rows_digest(struct node_db *ndb, uint64_t *digest);

#ifndef _WIN32
static bool scan_descriptor_matches_policy(
    int fd, const struct platform_read_mapping *mapping)
{
    int descriptor_flags = fcntl(fd, F_GETFD);
    int access_flags = fcntl(fd, F_GETFL);
    return descriptor_flags >= 0 && (descriptor_flags & FD_CLOEXEC) != 0 &&
           access_flags >= 0 && (access_flags & O_ACCMODE) == O_RDONLY &&
           mapping->size == 1 && mapping->data && mapping->data[0] == 'x';
}

struct scan_descriptor_fixture {
    char dir[256];
    struct stat identity;
    struct node_db ndb;
    struct active_chain chain;
    struct block_index index;
    struct scan_addr_ht ht;
    unsigned observed;
    bool policy_ok;
    bool bytes_ok;
    int descriptor;
};

static void scan_descriptor_observe(
    int fd, const struct platform_read_mapping *mapping, void *context)
{
    struct scan_descriptor_fixture *fixture = context;
    struct stat identity;
    if (fstat(fd, &identity) != 0) {
        fixture->policy_ok = false;
        return;
    }
    if (identity.st_dev != fixture->identity.st_dev ||
        identity.st_ino != fixture->identity.st_ino)
        return;
    fixture->observed++;
    fixture->descriptor = fd;
    fixture->bytes_ok = mapping->data && mapping->size == 1 &&
                        mapping->data[0] == 'x';
    fixture->policy_ok = scan_descriptor_matches_policy(fd, mapping);
}

static bool scan_descriptor_fixture_open(struct scan_descriptor_fixture *fixture)
{
    memset(fixture, 0, sizeof(*fixture));
    fixture->descriptor = -1;
    active_chain_init(&fixture->chain);
    scan_aht_init(&fixture->ht);
    block_index_init(&fixture->index);
    fixture->index.nHeight = 0;
    fixture->index.nStatus = BLOCK_HAVE_DATA;
    fixture->index.nFile = 0;
    fixture->index.nDataPos = 0;
    test_make_tmpdir(fixture->dir, sizeof(fixture->dir),
                     "block_scan", "cloexec");
    char blocks[320], path[384];
    snprintf(blocks, sizeof(blocks), "%s/blocks", fixture->dir);
    snprintf(path, sizeof(path), "%s/blk00000.dat", blocks);
    if (mkdir(blocks, 0700) != 0)
        return false;
    int seed = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (seed < 0)
        return false;
    bool ok = write(seed, "x", 1) == 1 &&
              fstat(seed, &fixture->identity) == 0;
    ok = close(seed) == 0 && ok;
    return ok && node_db_open(&fixture->ndb, ":memory:") &&
           active_chain_install_tip_slot(&fixture->chain, &fixture->index);
}

static bool scan_descriptor_fixture_close(struct scan_descriptor_fixture *fixture)
{
    scan_aht_free(&fixture->ht);
    active_chain_free(&fixture->chain);
    if (fixture->ndb.open)
        node_db_close(&fixture->ndb);
    return test_rm_rf_recursive(fixture->dir) == 0;
}

static bool scan_descriptor_pass2(struct scan_descriptor_fixture *fixture)
{
    const bool file_has_match[1] = {true};
    const struct timespec started = {.tv_sec = 1};
    /* Observe the real mapping boundary, not the new wallet helper. The
     * one-byte fixture is intentionally unparsable; observation precedes
     * deserialization. A matched block that does not parse is a hole, so
     * Pass 2 refuses rather than commit an empty result, and the descriptor
     * is still closed on that early exit. */
    platform_read_mapping_observe_for_testing(scan_descriptor_observe, fixture);
    int result = wallet_scan_pass2_execute(
        &fixture->ndb, &fixture->chain, fixture->dir, 0, 0,
        &fixture->ht, file_has_match, 1, 1, &started, &started, NULL);
    platform_read_mapping_observe_for_testing(NULL, NULL);
    bool closed = fixture->descriptor >= 0 &&
                  fcntl(fixture->descriptor, F_GETFD) == -1 && errno == EBADF;
    printf("[Pass2 result=%d observed=%u bytes=%d policy=%d closed=%d] ",
           result, fixture->observed, fixture->bytes_ok,
           fixture->policy_ok, closed);
    return result == WALLET_SCAN_REFUSED_MISSING_DATA &&
           fixture->observed == 1 && fixture->bytes_ok &&
           fixture->policy_ok && closed;
}

static bool scan_mapping_refusal_is_empty(void)
{
    struct platform_read_mapping mapping = {.size = 1};
    int fd = wallet_scan_block_file_map(NULL, &mapping);
    bool ok = fd == -1 && !mapping.data && mapping.size == 0 &&
              !mapping.native_mapping;
    platform_read_mapping_close(&mapping);
    if (fd >= 0)
        close(fd);
    return ok;
}
#endif

static int test_scan_block_descriptor_cloexec(void)
{
#ifdef _WIN32
    return 0; /* Windows CRT descriptors have no POSIX exec boundary. */
#else
    printf("GIVEN a matched block file WHEN production Pass2 maps it "
           "THEN its descriptor is close-on-exec... ");
    struct scan_descriptor_fixture fixture;
    bool ok = scan_descriptor_fixture_open(&fixture);
    if (ok)
        ok = scan_descriptor_pass2(&fixture);
    ok = scan_mapping_refusal_is_empty() && ok;
    ok = scan_descriptor_fixture_close(&fixture) && ok;
    if (ok) { printf("OK\n"); return 0; }
    printf("FAIL\n");
    return 1;
#endif
}

static int test_scan_storage_concurrency(void)
{
    int failures = 0;
    const char *value = getenv("ZCL_BLOCK_SCAN_WORKERS");
    char *saved = value ? strdup(value) : NULL;
    if (value && !saved)
        return 1;
    unsetenv("ZCL_BLOCK_SCAN_WORKERS");
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_ROTATIONAL);
    failures += boot_block_scan_test_worker_count(28, 32) != 1;
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_UNKNOWN);
    failures += boot_block_scan_test_worker_count(28, 32) != 1;
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_SOLID);
    failures += boot_block_scan_test_worker_count(28, 32) != 16;
    failures += boot_block_scan_test_worker_count(3, 32) != 3;
    failures += boot_block_scan_test_worker_count(28, 2) != 2;
    failures += boot_block_scan_test_worker_count(28, 0) != 1;
    failures += boot_block_scan_test_worker_count(28, UINT32_MAX) != 16;
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_ROTATIONAL);
    setenv("ZCL_BLOCK_SCAN_WORKERS", "4", 1);
    failures += boot_block_scan_test_worker_count(28, 32) != 4;
    failures += boot_block_scan_test_worker_count(2, 32) != 2;
    setenv("ZCL_BLOCK_SCAN_WORKERS", "100", 1);
    failures += boot_block_scan_test_worker_count(100, 32) != 64;
    const char *invalid[] = {"0", "-1", "+4", " 4", "", "4junk", "garbage",
                            "999999999999999999999999999999999"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        setenv("ZCL_BLOCK_SCAN_WORKERS", invalid[i], 1);
        failures += boot_block_scan_test_worker_count(28, 32) != 1;
    }
    if (saved)
        setenv("ZCL_BLOCK_SCAN_WORKERS", saved, 1);
    else
        unsetenv("ZCL_BLOCK_SCAN_WORKERS");
    free(saved);
    storage_pacing_reset_for_testing();
    printf("block scan storage concurrency: %d failure(s)\n", failures);
    return failures;
}

static int test_cmp_height(void)
{
    printf("GIVEN block_index entries at h=5, h=2, h=9 "
           "WHEN sorted THEN ascending... ");

    struct block_index a = {0}, b = {0}, c = {0};
    a.nHeight = 5; b.nHeight = 2; c.nHeight = 9;
    struct block_index *arr[3] = {&a, &b, &c};
    qsort(arr, 3, sizeof(struct block_index *), block_index_cmp_height);

    if (arr[0]->nHeight == 2 && arr[1]->nHeight == 5 &&
        arr[2]->nHeight == 9) {
        printf("OK\n"); return 0;
    }
    printf("FAIL (got %d,%d,%d)\n",
           arr[0]->nHeight, arr[1]->nHeight, arr[2]->nHeight);
    return 1;
}

/* ── BLOCK_FAILED_CHILD propagation via height-sorted pass ──── */

static int test_failed_child_propagation(void)
{
    printf("GIVEN parent BLOCK_FAILED_VALID "
           "WHEN propagate THEN children+grandchildren marked... ");

    /* Build a small chain: genesis → A → B → C (all same height for simplicity) */
    struct block_index genesis = {0}, a = {0}, b = {0}, c = {0}, orphan = {0};
    block_index_init(&genesis);
    block_index_init(&a);
    block_index_init(&b);
    block_index_init(&c);
    block_index_init(&orphan);

    genesis.nHeight = 0;
    a.nHeight = 1; a.pprev = &genesis;
    b.nHeight = 2; b.pprev = &a;
    c.nHeight = 3; c.pprev = &b;
    orphan.nHeight = 2; orphan.pprev = &genesis; /* different branch */

    /* Mark 'a' as failed */
    a.nStatus |= BLOCK_FAILED_VALID;

    /* Collect blocks above the failed height, sort, propagate */
    struct block_index *all[] = {&b, &c, &orphan};
    qsort(all, 3, sizeof(struct block_index *), block_index_cmp_height);

    for (int i = 0; i < 3; i++) {
        if (!all[i]->pprev) continue;
        if (all[i]->nStatus & BLOCK_FAILED_MASK) continue;
        if (all[i]->pprev->nStatus & BLOCK_FAILED_MASK)
            all[i]->nStatus |= BLOCK_FAILED_CHILD;
    }

    /* b and c should be FAILED_CHILD, orphan should not */
    bool b_failed = (b.nStatus & BLOCK_FAILED_CHILD) != 0;
    bool c_failed = (c.nStatus & BLOCK_FAILED_CHILD) != 0;
    bool orphan_clean = (orphan.nStatus & BLOCK_FAILED_MASK) == 0;

    if (b_failed && c_failed && orphan_clean) {
        printf("OK\n"); return 0;
    }
    printf("FAIL (b=%d c=%d orphan=%d)\n", b_failed, c_failed, orphan_clean);
    return 1;
}

/* ── nChainTx propagation ────────────────────────────────────── */

static int test_nchaintx_propagation(void)
{
    printf("GIVEN chain genesis→1→2→3 with nTx set "
           "WHEN propagate nChainTx THEN cumulative correct... ");

    struct block_index g = {0}, b1 = {0}, b2 = {0}, b3 = {0};
    block_index_init(&g);
    block_index_init(&b1);
    block_index_init(&b2);
    block_index_init(&b3);

    g.nHeight = 0; g.nTx = 1; g.nStatus = BLOCK_HAVE_DATA;
    b1.nHeight = 1; b1.nTx = 5; b1.pprev = &g; b1.nStatus = BLOCK_HAVE_DATA;
    b2.nHeight = 2; b2.nTx = 3; b2.pprev = &b1; b2.nStatus = BLOCK_HAVE_DATA;
    b3.nHeight = 3; b3.nTx = 2; b3.pprev = &b2; b3.nStatus = BLOCK_HAVE_DATA;

    struct block_index *sorted[] = {&g, &b1, &b2, &b3};
    /* Already in order, but sort for correctness */
    qsort(sorted, 4, sizeof(struct block_index *), block_index_cmp_height);

    /* Propagate */
    for (int i = 0; i < 4; i++) {
        struct block_index *bl = sorted[i];
        if (bl->nHeight == 0) {
            bl->nChainTx = bl->nTx;
        } else if (bl->pprev && bl->pprev->nChainTx > 0) {
            bl->nChainTx = bl->pprev->nChainTx + bl->nTx;
        }
    }

    /* Check: g=1, b1=6, b2=9, b3=11 */
    if (g.nChainTx == 1 && b1.nChainTx == 6 &&
        b2.nChainTx == 9 && b3.nChainTx == 11) {
        printf("OK\n"); return 0;
    }
    printf("FAIL (g=%u b1=%u b2=%u b3=%u)\n",
           g.nChainTx, b1.nChainTx, b2.nChainTx, b3.nChainTx);
    return 1;
}

/* ── ZCL block magic validation ──────────────────────────────── */

static int test_block_magic(void)
{
    printf("GIVEN ZCL mainnet magic 0x6427e924 "
           "WHEN compared THEN matches... ");

    uint8_t raw[4] = {0x24, 0xe9, 0x27, 0x64}; /* little-endian */
    uint32_t magic = (uint32_t)raw[0] | ((uint32_t)raw[1] << 8) |
                     ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 24);

    if (magic == 0x6427e924) {
        printf("OK\n"); return 0;
    }
    printf("FAIL (got 0x%08x)\n", magic);
    return 1;
}

/* ── Block header parsing round-trip ─────────────────────────── */

static int test_header_parse(void)
{
    printf("GIVEN serialized block header "
           "WHEN deserialize+hash THEN produces valid hash... ");

    /* Create a minimal block header */
    struct block_header hdr;
    block_header_init(&hdr);
    hdr.nVersion = 4;
    memset(hdr.hashPrevBlock.data, 0xab, 32);
    memset(hdr.hashMerkleRoot.data, 0xcd, 32);
    memset(hdr.hashFinalSaplingRoot.data, 0, 32);
    hdr.nTime = 1478403829;
    hdr.nBits = 0x2007ffff;
    memset(hdr.nNonce.data, 0, 32);
    hdr.nSolutionSize = 1344;
    memset(hdr.nSolution, 0, 1344);

    /* Serialize */
    struct byte_stream s;
    stream_init(&s, 2048);
    if (!block_header_serialize(&hdr, &s)) {
        printf("FAIL (serialize)\n");
        stream_free(&s);
        return 1;
    }

    /* Deserialize from the serialized data */
    struct block_header hdr2;
    block_header_init(&hdr2);
    struct byte_stream s2;
    stream_init_from_data(&s2, s.data, s.size);
    if (!block_header_deserialize(&hdr2, &s2)) {
        printf("FAIL (deserialize)\n");
        stream_free(&s);
        return 1;
    }

    /* Hash should match */
    struct uint256 h1, h2;
    block_header_get_hash(&hdr, &h1);
    block_header_get_hash(&hdr2, &h2);

    stream_free(&s);

    if (uint256_eq(&h1, &h2) && hdr2.nVersion == 4 &&
        hdr2.nTime == 1478403829 && hdr2.nSolutionSize == 1344) {
        printf("OK\n"); return 0;
    }
    printf("FAIL (hash mismatch or field mismatch)\n");
    return 1;
}

/* ── coins_view_sqlite NULL safety ───────────────────────────── */

static int test_coins_sqlite_null_safety(void)
{
    printf("GIVEN NULL coins_view_sqlite "
           "WHEN get_best_block THEN returns false (no crash)... ");

    struct uint256 hash;
    bool ok = coins_view_sqlite_get_best_block(NULL, &hash);
    if (!ok) {
        printf("OK\n"); return 0;
    }
    printf("FAIL (returned true for NULL)\n");
    return 1;
}

/* ── OS-S2 #4: wallet Pass-1 file-match cache pure helpers ─────── */

#define WSCAN_CHK(cond, msg) do { \
    if (cond) { printf("  OK: %s\n", (msg)); } \
    else { printf("  FAIL: %s\n", (msg)); failures++; } \
} while (0)

static int test_wallet_scan_keyset_fp(void)
{
    int failures = 0;
    /* struct wallet embeds fixed 4096-entry arrays — heap-allocate it. */
    struct wallet *w = calloc(1, sizeof(*w));
    struct wallet *w2 = calloc(1, sizeof(*w));
    if (!w || !w2) { free(w); free(w2); printf("  keyset_fp: OOM\n"); return 1; }

    w->keystore.num_keys = 2;
    w->keystore.keys[0].used = true;
    w->keystore.keys[0].keyid.id.data[0] = 0x11;
    w->keystore.keys[1].used = true;
    w->keystore.keys[1].keyid.id.data[0] = 0x22;

    *w2 = *w;  /* identical keyset */
    uint64_t fp = wallet_scan_keyset_fp(w);
    uint64_t fp_same = wallet_scan_keyset_fp(w2);
    WSCAN_CHK(fp == fp_same, "keyset_fp is deterministic for equal keysets");
    WSCAN_CHK(fp != 0, "keyset_fp is nonzero for a populated keyset");

    /* Flip a key off → different fingerprint (import/remove invalidation). */
    w2->keystore.keys[1].used = false;
    uint64_t fp_diff = wallet_scan_keyset_fp(w2);
    WSCAN_CHK(fp_diff != fp, "keyset_fp changes when a key is removed");

    free(w);
    free(w2);
    return failures;
}

static int test_wallet_scan_cache_valid(void)
{
    int failures = 0;
    /* Same fp, tip not rewound → reusable. */
    WSCAN_CHK(wallet_scan_cache_valid(1234, 1234, 100, 100),
                "cache valid when fp matches and tip is unchanged");
    WSCAN_CHK(wallet_scan_cache_valid(1234, 1234, 100, 150),
                "cache valid when tip advanced above cached");
    /* fp mismatch (keyset changed) → invalid. */
    WSCAN_CHK(!wallet_scan_cache_valid(1234, 5678, 100, 100),
                "cache invalid when keyset fingerprint differs");
    /* tip rewound below cached (reorg) → invalid. */
    WSCAN_CHK(!wallet_scan_cache_valid(1234, 1234, 100, 90),
                "cache invalid when tip rewound below cached (reorg)");
    return failures;
}

static bool seed_wallet_projection(struct node_db *ndb)
{
    static uint8_t raw_tx[] = {0x01};
    static uint8_t script[] = {0x51};
    struct db_wallet_tx tx;
    struct db_wallet_utxo utxo;
    struct db_sapling_note note;

    memset(&tx, 0, sizeof(tx));
    memset(&utxo, 0, sizeof(utxo));
    memset(&note, 0, sizeof(note));

    memset(tx.txid, 0x91, sizeof(tx.txid));
    tx.raw_tx = raw_tx;
    tx.raw_tx_len = sizeof(raw_tx);
    tx.time_received = 1;

    memcpy(utxo.txid, tx.txid, sizeof(utxo.txid));
    memset(utxo.address_hash, 0x92, sizeof(utxo.address_hash));
    utxo.value = 1234;
    utxo.script = script;
    utxo.script_len = sizeof(script);
    utxo.height = 1;

    memset(note.txid, 0x93, sizeof(note.txid));
    memset(note.rcm, 0x94, sizeof(note.rcm));
    memset(note.ivk, 0x95, sizeof(note.ivk));
    memset(note.diversifier, 0x96, sizeof(note.diversifier));
    memset(note.pk_d, 0x97, sizeof(note.pk_d));
    memset(note.cm, 0x98, sizeof(note.cm));
    memset(note.nullifier, 0x99, sizeof(note.nullifier));
    note.value = 5678;
    note.block_height = 1;
    snprintf(note.address, sizeof(note.address), "%s", "zs1scanrollback");

    return db_wallet_tx_save(ndb, &tx) &&
           db_wallet_utxo_save(ndb, &utxo) &&
           db_sapling_note_save(ndb, &note);
}

static bool wallet_projection_seed_is_present(struct node_db *ndb)
{
    uint8_t txid[32];
    struct db_wallet_tx tx;
    memset(txid, 0x91, sizeof(txid));
    memset(&tx, 0, sizeof(tx));
    bool tx_found = db_wallet_tx_find(ndb, txid, &tx);
    if (tx_found) db_wallet_tx_free(&tx);
    return tx_found && db_wallet_utxo_balance(ndb) == 1234 &&
           db_sapling_note_balance_for_address(ndb,
                                                "zs1scanrollback") == 5678;
}

static bool node_db_has_no_open_transaction(struct node_db *ndb)
{
    struct node_db_status status;
    memset(&status, 0, sizeof(status));
    node_db_get_status(ndb, &status);
    return !status.tx_open && sqlite3_get_autocommit(ndb->db) != 0;
}

static bool test_wallet_scan_empty_replacement_open_db(struct node_db *ndb)
{
    bool ok = node_db_open(ndb, ":memory:") && seed_wallet_projection(ndb);
    if (ok) {
        ok = sqlite3_exec(ndb->db,
            "CREATE TRIGGER fail_wallet_tx_clear BEFORE DELETE ON "
            "wallet_transactions BEGIN SELECT RAISE(ABORT,'injected'); END",
            NULL, NULL, NULL) == SQLITE_OK;
    }
    return ok;
}

static bool test_wallet_scan_empty_replacement_check_cleared(
    struct node_db *ndb, bool ok, int cleared)
{
    uint8_t txid[32];
    struct db_wallet_tx tx;
    memset(txid, 0x91, sizeof(txid));
    memset(&tx, 0, sizeof(tx));
    bool tx_found = ok && db_wallet_tx_find(ndb, txid, &tx);
    if (tx_found) db_wallet_tx_free(&tx);
    return ok && cleared == 0 && !tx_found &&
           db_wallet_utxo_balance(ndb) == 0 &&
           db_sapling_note_balance_for_address(ndb,
                                               "zs1scanrollback") == 5678 &&
           node_db_has_no_open_transaction(ndb) &&
           node_db_begin(ndb) && node_db_commit(ndb);
}

/* The zero-key scan over a range with a hole (height 1 has no index entry)
 * while rows exist: refused, and both tables byte-equal before and after. */
static bool test_wallet_scan_zero_key_hole_kept(struct node_db *ndb,
                                                struct active_chain *chain,
                                                struct wallet *empty_wallet)
{
    uint64_t before = 0, after = 0;
    bool seeded = wrc_wallet_rows_digest(ndb, &before);
    int holed = wallet_scan_blocks(ndb, chain, empty_wallet, "/nonexistent",
                                   0, 1);
    bool kept = wrc_wallet_rows_digest(ndb, &after) && before == after;
    printf("[zero-key holed scan result=%d kept=%d] ", holed, kept);
    return seeded && holed == WALLET_SCAN_REFUSED_MISSING_DATA && kept &&
           wallet_projection_seed_is_present(ndb) &&
           node_db_has_no_open_transaction(ndb);
}

static bool test_wallet_scan_empty_replacement_zero_key_scan(
    struct node_db *ndb, struct active_chain *chain,
    struct wallet *empty_wallet, bool ok)
{
    if (ok) {
        ok = db_sapling_note_delete_all(ndb) &&
             seed_wallet_projection(ndb);
    }
    ok = ok && test_wallet_scan_zero_key_hole_kept(ndb, chain, empty_wallet);
    /* Height 0 holds a body: the complete-range replace still empties the
     * stale rows. */
    int zero_key_result = ok ? wallet_scan_blocks(
        ndb, chain, empty_wallet, "/nonexistent", 0, 0) : -1;
    ok = ok && zero_key_result == 0 &&
         db_wallet_tx_count(ndb) == 0 &&
         db_wallet_utxo_balance(ndb) == 0;
    /* Both tables empty: nothing to lose, the holed range replaces as
     * before. */
    int nothing_to_lose = ok ? wallet_scan_blocks(
        ndb, chain, empty_wallet, "/nonexistent", 0, 1) : -1;
    return ok && nothing_to_lose == 0 && db_wallet_tx_count(ndb) == 0;
}

static bool test_wallet_scan_empty_replacement_empty_range_scan(
    struct node_db *ndb, struct active_chain *chain,
    struct wallet *empty_wallet, bool ok)
{
    if (ok) {
        ok = db_sapling_note_delete_all(ndb) &&
             seed_wallet_projection(ndb);
    }
    /* An empty range above height 0 is a restart delta with nothing to
     * scan: it keeps the rows byte-equal. */
    uint64_t before = 0, after = 0;
    ok = ok && wrc_wallet_rows_digest(ndb, &before);
    int delta_result = ok ? wallet_scan_blocks(
        ndb, chain, empty_wallet, "/nonexistent", 1, 0) : -1;
    ok = ok && delta_result == 0 && wrc_wallet_rows_digest(ndb, &after) &&
         before == after && wallet_projection_seed_is_present(ndb) &&
         node_db_has_no_open_transaction(ndb);
    /* An empty range from height 0 still replaces with the empty result. */
    int empty_range_result = ok ? wallet_scan_blocks(
        ndb, chain, empty_wallet, "/nonexistent", 0, -1) : -1;
    return ok && empty_range_result == 0 &&
           db_wallet_tx_count(ndb) == 0 &&
           db_wallet_utxo_balance(ndb) == 0 &&
           node_db_has_no_open_transaction(ndb);
}

static int test_wallet_scan_empty_replacement(void)
{
    printf("GIVEN stale wallet rows WHEN empty Pass2 replaces them "
           "THEN rollback is atomic and public empty paths converge... ");
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    bool ok = test_wallet_scan_empty_replacement_open_db(&ndb);

    /* Height 0 holds a body; height 1 has no index entry. */
    struct active_chain chain;
    active_chain_init(&chain);
    struct block_index genesis;
    block_index_init(&genesis);
    genesis.nHeight = 0;
    genesis.nStatus = BLOCK_HAVE_DATA;
    ok = ok && active_chain_install_tip_slot(&chain, &genesis);
    struct scan_addr_ht ht;
    scan_aht_init(&ht);
    bool file_has_match[1] = {false};
    struct timespec started = {.tv_sec = 1, .tv_nsec = 0};
    struct timespec pass1 = {.tv_sec = 1, .tv_nsec = 0};
    int failed = ok ? wallet_scan_pass2_execute(
        &ndb, &chain, "/nonexistent", 0, 1000000000,
        &ht, file_has_match, 1, 0, &started, &pass1, NULL) : 0;
    ok = ok && failed == -1 && wallet_projection_seed_is_present(&ndb) &&
         node_db_has_no_open_transaction(&ndb);

    if (ok) {
        ok = sqlite3_exec(ndb.db, "DROP TRIGGER fail_wallet_tx_clear",
                          NULL, NULL, NULL) == SQLITE_OK;
    }
    int cleared = ok ? wallet_scan_pass2_execute(
        &ndb, &chain, "/nonexistent", 0, 1000000000,
        &ht, file_has_match, 1, 0, &started, &pass1, NULL) : -1;
    ok = test_wallet_scan_empty_replacement_check_cleared(&ndb, ok, cleared);

    /* The public scanner must not bypass replacement for a zero-key wallet
     * or an empty chain range. */
    /* struct wallet embeds fixed 4096-entry arrays.  Keeping this fixture on
     * the stack makes the optimized aggregate test exceed macOS's worker
     * stack before its first assertion. */
    struct wallet *empty_wallet = calloc(1, sizeof(*empty_wallet));
    if (!empty_wallet) ok = false;
    ok = test_wallet_scan_empty_replacement_zero_key_scan(&ndb, &chain,
                                                          empty_wallet, ok);
    ok = test_wallet_scan_empty_replacement_empty_range_scan(&ndb, &chain,
                                                             empty_wallet,
                                                             ok);

    scan_aht_free(&ht);
    active_chain_free(&chain);
    free(empty_wallet);
    if (ndb.open) node_db_close(&ndb);
    if (ok) { printf("OK\n"); return 0; }
    printf("FAIL\n");
    return 1;
}

static bool test_legacy_import_clear_write_block_file(const char *dir)
{
    char blocks[320], file_path[384];
    snprintf(blocks, sizeof(blocks), "%s/blocks", dir);
    mkdir(blocks, 0755);
    snprintf(file_path, sizeof(file_path), "%s/blk00000.dat", blocks);
    int fd = open(file_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    uint8_t invalid_byte = 0;
    bool ok = fd >= 0 && write(fd, &invalid_byte, 1) == 1;
    if (fd >= 0) close(fd);
    return ok;
}

static bool test_legacy_import_clear_add_trigger(struct node_db *ndb)
{
    return sqlite3_exec(ndb->db,
        "CREATE TRIGGER fail_legacy_sapling_clear BEFORE DELETE ON "
        "wallet_sapling_notes BEGIN SELECT RAISE(ABORT,'injected'); END",
        NULL, NULL, NULL) == SQLITE_OK;
}

static struct wallet *test_legacy_import_clear_new_wallet(void)
{
    struct wallet *wallet = calloc(1, sizeof(*wallet));
    if (wallet) wallet_init(wallet);
    return wallet;
}

static void test_legacy_import_clear_free_wallet(struct wallet *wallet)
{
    if (wallet) {
        wallet_free(wallet);
        free(wallet);
    }
}

static int test_legacy_import_clear_rollback(void)
{
    printf("GIVEN stale transparent+Sapling rows WHEN legacy clear fails "
           "THEN all three model-owned deletes roll back... ");
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "block_scan", "legacy_rollback");
    bool ok = test_legacy_import_clear_write_block_file(dir);

    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    ok = ok && node_db_open(&ndb, ":memory:") &&
         seed_wallet_projection(&ndb);
    if (ok) {
        ok = test_legacy_import_clear_add_trigger(&ndb);
    }

    struct wallet *wallet = test_legacy_import_clear_new_wallet();
    int imported = ok && wallet
        ? legacy_import_service_run(dir, &ndb, wallet, false) : 0;
    ok = ok && wallet && imported == -1 &&
         wallet_projection_seed_is_present(&ndb) &&
         node_db_has_no_open_transaction(&ndb) &&
         node_db_begin(&ndb) && node_db_commit(&ndb);

    test_legacy_import_clear_free_wallet(wallet);
    if (ndb.open) node_db_close(&ndb);
    (void)test_rm_rf_recursive(dir);
    if (ok) { printf("OK\n"); return 0; }
    printf("FAIL\n");
    return 1;
}

static int test_legacy_import_shutdown_abort(void)
{
    printf("GIVEN shutdown requested WHEN legacy import runs "
           "THEN pass 1 aborts before any wallet row is touched... ");
    char dir[256], blocks[320], file_path[384];
    test_make_tmpdir(dir, sizeof(dir), "block_scan", "legacy_abort");
    snprintf(blocks, sizeof(blocks), "%s/blocks", dir);
    mkdir(blocks, 0755);
    snprintf(file_path, sizeof(file_path), "%s/blk00000.dat", blocks);
    int fd = open(file_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    uint8_t invalid_byte = 0;
    bool ok = fd >= 0 && write(fd, &invalid_byte, 1) == 1;
    if (fd >= 0) close(fd);

    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    struct wallet *wallet = zcl_calloc(1, sizeof(*wallet), "legacy abort wallet");
    wallet_init(wallet);
    ok = ok && node_db_open(&ndb, ":memory:") &&
         seed_wallet_projection(&ndb);

    /* Shutdown requested before the run: the pass-1 poll must abort the
     * import before the pass-2 reset, leaving the seeded rows untouched. */
    thread_registry_reset_for_test();
    thread_registry_request_shutdown();
    int aborted = ok ? legacy_import_service_run(dir, &ndb, wallet, false) : 0;
    thread_registry_reset_for_test();
    ok = ok && aborted == -1 && wallet_projection_seed_is_present(&ndb);

    /* Control: flag clear, the same import completes and the idempotent
     * pass-2 reset replaces the seeded projection with the empty scan. */
    int imported = ok ? legacy_import_service_run(dir, &ndb, wallet, false) : -1;
    ok = ok && imported == 0 && !wallet_projection_seed_is_present(&ndb) &&
         node_db_has_no_open_transaction(&ndb);

    wallet_free(wallet);
    free(wallet);
    if (ndb.open) node_db_close(&ndb);
    (void)test_rm_rf_recursive(dir);
    if (ok) { printf("OK\n"); return 0; }
    printf("FAIL\n");
    return 1;
}

/* One legacy block file holding one block whose coinbase (BIP34 height 7)
 * pays `pay`; *hash is that block's hash and `coin` (when not NULL) its
 * coinbase txid. */
static bool test_legacy_import_found_write(const char *dir,
                                           const struct script *pay,
                                           struct uint256 *hash,
                                           uint8_t coin[32])
{
    char blocks[320];
    snprintf(blocks, sizeof(blocks), "%s/blocks", dir);
    if (mkdir(blocks, 0755) != 0)
        return false;
    struct block blk;
    block_init(&blk);
    blk.header.nVersion = 4;
    blk.header.nTime = 1700000007u;
    blk.header.nBits = 0x2000ffffu;
    blk.vtx = calloc(1, sizeof(*blk.vtx)); /* raw-alloc-ok:test-fixture */
    bool ok = blk.vtx != NULL;
    if (ok) {
        blk.num_vtx = 1;
        struct transaction *t0 = &blk.vtx[0];
        transaction_init(t0);
        t0->version = 1;
        t0->vin = calloc(1, sizeof(*t0->vin)); /* raw-alloc-ok:test-fixture */
        t0->vout = calloc(1, sizeof(*t0->vout)); /* raw-alloc-ok:test-fixture */
        ok = t0->vin && t0->vout;
        if (ok) {
            t0->num_vin = t0->num_vout = 1;
            outpoint_set_null(&t0->vin[0].prevout);
            script_init(&t0->vin[0].script_sig);
            t0->vin[0].script_sig.data[0] = 0x01; /* push 1 byte: height */
            t0->vin[0].script_sig.data[1] = 0x07;
            t0->vin[0].script_sig.size = 2;
            t0->vin[0].sequence = 0xffffffffu;
            t0->vout[0].value = 5000;
            t0->vout[0].script_pub_key = *pay;
        }
    }
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    unsigned char msg_start[4] = { 0x24, 0xe9, 0x27, 0x64 };
    ok = ok && write_block_to_disk(&blk, &pos, dir, msg_start);
    if (ok)
        block_get_hash(&blk, hash);
    if (ok && coin) {
        transaction_compute_hash(&blk.vtx[0]);
        memcpy(coin, blk.vtx[0].hash.data, 32);
    }
    block_free(&blk);
    return ok;
}

/* The one wallet_transactions row carries the block's hash and height. */
static bool test_legacy_import_found_row(struct node_db *ndb,
                                         const struct uint256 *hash)
{
    struct db_wallet_tx tx;
    memset(&tx, 0, sizeof(tx));
    int listed = db_wallet_tx_list(ndb, &tx, 1, 0);
    bool ok = listed == 1 && db_wallet_tx_count(ndb) == 1 && tx.has_block &&
              tx.block_height == 7 &&
              memcmp(tx.block_hash, hash->data, 32) == 0;
    if (listed == 1)
        db_wallet_tx_free(&tx);
    return ok;
}

/* A fresh wallet key and the legacy block file paying it. */
static bool test_legacy_import_found_fixture(const char *dir,
                                             struct wallet *wallet,
                                             struct uint256 *hash,
                                             uint8_t coin[32])
{
    struct pubkey pk;
    memset(&pk, 0, sizeof(pk));
    if (!wallet || !wallet_generate_new_key(wallet, &pk))
        return false;
    struct key_id kid = pubkey_get_id(&pk);
    struct script pay;
    script_init(&pay);
    script_for_p2pkh(&pay, &kid);
    return test_legacy_import_found_write(dir, &pay, hash, coin);
}

/* Rows the import did not derive are present: the found replace would
 * delete them, so it refuses and keeps every row byte-equal. */
static bool test_legacy_import_found_refused(const char *dir,
                                             struct node_db *ndb,
                                             struct wallet *wallet)
{
    uint64_t before = 0, after = 0;
    bool seeded = seed_wallet_projection(ndb) &&
                  wrc_wallet_rows_digest(ndb, &before);
    int refused = seeded ? legacy_import_service_run(dir, ndb, wallet, false)
                         : -2;
    bool kept = seeded && wrc_wallet_rows_digest(ndb, &after) &&
                before == after && db_wallet_tx_count(ndb) == 2 &&
                db_sapling_note_balance_for_address(ndb,
                                                    "zs1scanrollback") == 5678 &&
                node_db_has_no_open_transaction(ndb);
    printf("[refused=%d kept=%d] ", refused, kept);
    return refused == -1 && kept;
}

static int test_legacy_import_found_block_hash(void)
{
    printf("GIVEN a legacy block paying the wallet WHEN legacy import saves "
           "it THEN its row carries the block hash, and stored rows refuse "
           "a found replace... ");
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "block_scan", "legacy_found");
    struct wallet *wallet = test_legacy_import_clear_new_wallet();
    struct uint256 hash;
    memset(&hash, 0, sizeof(hash));
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    bool ok = test_legacy_import_found_fixture(dir, wallet, &hash, NULL) &&
              node_db_open(&ndb, ":memory:");
    int imported = ok ? legacy_import_service_run(dir, &ndb, wallet, false)
                      : -2;
    bool hashed = ok && test_legacy_import_found_row(&ndb, &hash);
    printf("[imported=%d hashed=%d] ", imported, hashed);
    ok = ok && imported == 1 && hashed &&
         test_legacy_import_found_refused(dir, &ndb, wallet);

    test_legacy_import_clear_free_wallet(wallet);
    if (ndb.open) node_db_close(&ndb);
    (void)test_rm_rf_recursive(dir);
    if (ok) { printf("OK\n"); return 0; }
    printf("FAIL\n");
    return 1;
}

/* A block (BIP34 height 8) whose tx1 spends output 0 of `coin` with no
 * change; it pays no wallet key. */
static bool test_legacy_import_spender_build(struct block *blk,
                                             const uint8_t coin[32])
{
    blk->header.nVersion = 4;
    blk->header.nTime = 1700000008u;
    blk->header.nBits = 0x2000ffffu;
    blk->vtx = calloc(2, sizeof(*blk->vtx)); /* raw-alloc-ok:test-fixture */
    if (!blk->vtx)
        return false;
    blk->num_vtx = 2;
    struct transaction *t0 = &blk->vtx[0], *t1 = &blk->vtx[1];
    transaction_init(t0);
    transaction_init(t1);
    t0->version = t1->version = 1;
    t0->vin = calloc(1, sizeof(*t0->vin)); /* raw-alloc-ok:test-fixture */
    t0->vout = calloc(1, sizeof(*t0->vout)); /* raw-alloc-ok:test-fixture */
    t1->vin = calloc(1, sizeof(*t1->vin)); /* raw-alloc-ok:test-fixture */
    t1->vout = calloc(1, sizeof(*t1->vout)); /* raw-alloc-ok:test-fixture */
    if (!t0->vin || !t0->vout || !t1->vin || !t1->vout)
        return false;
    t0->num_vin = t0->num_vout = t1->num_vin = t1->num_vout = 1;
    outpoint_set_null(&t0->vin[0].prevout);
    script_init(&t0->vin[0].script_sig);
    t0->vin[0].script_sig.data[0] = 0x01; /* push 1 byte: height */
    t0->vin[0].script_sig.data[1] = 0x08;
    t0->vin[0].script_sig.size = 2;
    t0->vin[0].sequence = 0xffffffffu;
    t0->vout[0].value = 1;
    script_init(&t0->vout[0].script_pub_key);
    memcpy(t1->vin[0].prevout.hash.data, coin, 32);
    t1->vin[0].prevout.n = 0;
    script_init(&t1->vin[0].script_sig);
    t1->vin[0].sequence = 0xffffffffu;
    t1->vout[0].value = 4000;
    script_init(&t1->vout[0].script_pub_key);
    transaction_compute_hash(t0);
    transaction_compute_hash(t1);
    return true;
}

/* Write the spender in scratch `sdir` (write_block_to_disk numbers its own
 * files) and move it in as dir's blk00001.dat. */
static bool test_legacy_import_spender_place(const char *dir, const char *sdir,
                                             const uint8_t coin[32],
                                             uint8_t spender[32])
{
    char blocks[320], from[384], to[384];
    snprintf(blocks, sizeof(blocks), "%s/blocks", sdir);
    snprintf(from, sizeof(from), "%s/blocks/blk00000.dat", sdir);
    snprintf(to, sizeof(to), "%s/blocks/blk00001.dat", dir);
    struct block blk;
    block_init(&blk);
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    unsigned char msg_start[4] = { 0x24, 0xe9, 0x27, 0x64 };
    bool ok = mkdir(blocks, 0755) == 0 &&
              test_legacy_import_spender_build(&blk, coin) &&
              write_block_to_disk(&blk, &pos, sdir, msg_start) &&
              pos.nFile == 0;
    if (ok)
        memcpy(spender, blk.vtx[1].hash.data, 32);
    block_free(&blk);
    return ok && rename(from, to) == 0;
}

/* The coin's one row carries the spend mark of exactly that spender. */
static bool test_legacy_import_coin_spent(struct node_db *ndb,
                                          const uint8_t coin[32],
                                          const uint8_t spender[32])
{
    struct db_wallet_utxo u;
    memset(&u, 0, sizeof(u));
    if (!db_wallet_utxo_find(ndb, coin, 0, &u))
        return false;
    bool spent = u.is_spent && memcmp(u.spent_txid, spender, 32) == 0 &&
                 u.spent_vin == 0 && u.height == 7;
    printf("[spent=%d] ", u.is_spent ? 1 : 0);
    db_wallet_utxo_free(&u);
    return spent && db_wallet_utxo_balance(ndb) == 0;
}

static int test_legacy_import_spent_in_unmatched_file(void)
{
    printf("GIVEN a legacy coin in blk00000 spent with no change in blk00001 "
           "WHEN legacy import runs THEN the coin's row carries the spend... ");
    char dir[256], sdir[256];
    test_make_tmpdir(dir, sizeof(dir), "block_scan", "legacy_spent");
    test_make_tmpdir(sdir, sizeof(sdir), "block_scan", "legacy_spent_s");
    struct wallet *wallet = test_legacy_import_clear_new_wallet();
    struct uint256 hash;
    uint8_t coin[32] = {0}, spender[32] = {0};
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    bool ok = test_legacy_import_found_fixture(dir, wallet, &hash, coin) &&
              test_legacy_import_spender_place(dir, sdir, coin, spender) &&
              node_db_open(&ndb, ":memory:");
    int imported = ok ? legacy_import_service_run(dir, &ndb, wallet, false)
                      : -2;
    printf("[imported=%d] ", imported);
    ok = ok && imported == 2 &&
         test_legacy_import_coin_spent(&ndb, coin, spender);

    test_legacy_import_clear_free_wallet(wallet);
    if (ndb.open) node_db_close(&ndb);
    (void)test_rm_rf_recursive(dir);
    (void)test_rm_rf_recursive(sdir);
    if (ok) { printf("OK\n"); return 0; }
    printf("FAIL\n");
    return 1;
}

/* ── Main ────────────────────────────────────────────────────── */

/* ── boot wallet-scan cursor decision (O(delta) boot) ────────── */

static int test_wallet_scan_cursor_start(void)
{
    printf("GIVEN a persisted wallet-scan cursor + keyset fp "
           "WHEN deciding the scan start THEN O(delta) or full... ");
    int fails = 0;

    /* No cursor (an old wallet datadir) → one final full scan from 0. */
    if (boot_cursor_wallet_scan_start(false, -1, false, 0, 42, 1000) != 0)
        fails++;
    /* Cursor present, keyset unchanged → delta re-scan from cursor+1. */
    if (boot_cursor_wallet_scan_start(true, 500, true, 42, 42, 1000) != 501)
        fails++;
    /* Keyset changed (a key import) → full re-scan from 0. */
    if (boot_cursor_wallet_scan_start(true, 500, true, 42, 99, 1000) != 0)
        fails++;
    /* Cursor without a keyset stamp → full re-scan from 0. */
    if (boot_cursor_wallet_scan_start(true, 500, false, 0, 42, 1000) != 0)
        fails++;
    /* Cursor already at the tip → empty range (start > tip → skip). */
    if (boot_cursor_wallet_scan_start(true, 1000, true, 42, 42, 1000) <= 1000)
        fails++;
    /* A negative cursor is treated as no cursor → full scan. */
    if (boot_cursor_wallet_scan_start(true, -5, true, 42, 42, 1000) != 0)
        fails++;

    if (fails == 0) { printf("OK\n"); return 0; }
    printf("FAIL (%d)\n", fails);
    return 1;
}

/* ── chain-gap diagnostic: single-pass walk equals the per-height scan ── */

static struct block_index *gap_add(struct main_state *ms, int height,
                                   struct block_index *pprev, uint32_t *serial)
{
    struct block_index *b = zcl_malloc(sizeof(*b), "test.gap.bi");
    if (!b)
        return NULL;
    block_index_init(b);
    b->nHeight = height;
    b->pprev = pprev;
    b->nTx = 1;
    b->nChainTx = height == 0 ? 1 : 0;
    struct uint256 h;
    memset(&h, 0, sizeof(h));
    h.data[0] = (uint8_t)(*serial);
    h.data[1] = (uint8_t)(*serial >> 8);
    h.data[2] = (uint8_t)(*serial >> 16);
    (*serial)++;
    if (!test_block_map_insert(&ms->map_block_index, &h, b)) {
        free(b);
        return NULL;
    }
    return b;
}

/* Build genesis, a fork entry at h=2 (inserted before the real h=2), a
 * chain to `top`, skipping `missing` (0 = none) and adding an unlinked
 * stray at the missing height. Returns the number of failures. */
static int gap_scenario(int top, int missing, int expect_gap)
{
    struct main_state ms;
    main_state_init(&ms);
    uint32_t serial = 1;
    int failures = 0;
    struct block_index *g = gap_add(&ms, 0, NULL, &serial);
    struct block_index *prev = g;
    if (!g || !gap_add(&ms, 2, g, &serial)) /* fork: pprev is genesis */
        failures++;
    for (int h = 1; g && h <= top; h++) {
        if (h == missing) {
            struct block_index *stray = gap_add(&ms, h, NULL, &serial);
            if (stray)
                stray->nStatus |= BLOCK_HAVE_DATA;
            else
                failures++;
            break;
        }
        prev = gap_add(&ms, h, prev, &serial);
        if (!prev) {
            failures++;
            break;
        }
    }
    if (g) {
        int fast = boot_block_scan_test_gap_height(&ms, g, false);
        int slow = boot_block_scan_test_gap_height(&ms, g, true);
        failures += fast != expect_gap || slow != expect_gap;
    }
    struct block_index *b;
    size_t it = 0;
    while (block_map_next(&ms.map_block_index, &it, NULL, &b))
        free(b);
    main_state_free(&ms);
    return failures;
}

static int test_chain_gap_walk(void)
{
    printf("GIVEN chains with a fork and a missing height "
           "WHEN the gap walk runs THEN fast == slow == expected... ");
    int failures = 0;
    failures += gap_scenario(1100, 0, -1); /* contiguous past 999 */
    failures += gap_scenario(40, 7, 7);    /* gap at h=7 with a stray */
    failures += gap_scenario(3, 0, 4);     /* chain ends: gap at h=4 */
    failures += gap_scenario(1, 1, 1);     /* gap at the first height */
    if (failures == 0) { printf("OK\n"); return 0; }
    printf("FAIL (%d)\n", failures);
    return 1;
}

/* ── contiguous data height: a complete chain has no hole ───────── */

#define CONTIG_N 1500

static void contiguous_chain_link(struct block_index *chain, int n)
{
    for (int i = 0; i < n; i++) {
        block_index_init(&chain[i]);
        chain[i].nHeight = i;
        chain[i].pprev = i > 0 ? &chain[i - 1] : NULL;
        chain[i].nStatus = BLOCK_HAVE_DATA;
    }
}

static int contiguous_expect(struct block_index *best, int expect,
                             const char *what)
{
    int got = scan_compute_contiguous_data_height(best, CONTIG_N);
    if (got == expect)
        return 0;
    printf("\n  %s: got %d, want %d ", what, got, expect);
    return 1;
}

static int test_contiguous_data_height(void)
{
    printf("GIVEN chains with and without holes WHEN the contiguous data "
           "height is computed THEN a complete chain reports its tip, a hole "
           "reports the height below it, and a NULL header reports -1... ");
    int failures = 0;
    struct block_index *chain =
        zcl_calloc(CONTIG_N, sizeof(struct block_index), "test.contig.bi");
    if (!chain) {
        printf("FAIL (alloc)\n");
        return 1;
    }
    contiguous_chain_link(chain, CONTIG_N);
    /* (a) complete chain: the walk falls off genesis. Predicate:
     * 1499 + 1000 < 1499 is false, so no full scan. */
    failures += contiguous_expect(&chain[1499], 1499, "complete chain");
    /* (b) hole at 200: walk stops at 200, pprev 199 has data. Predicate:
     * 199 + 1000 = 1199 < 1499 is true, so the scan runs. */
    chain[200].nStatus = 0;
    failures += contiguous_expect(&chain[1499], 199, "hole at 200");
    chain[200].nStatus = BLOCK_HAVE_DATA;
    /* (c) hole at 1000: 999 + 1000 = 1999 < 1499 is false, no scan. */
    chain[1000].nStatus = 0;
    failures += contiguous_expect(&chain[1499], 999, "hole at 1000");
    chain[1000].nStatus = BLOCK_HAVE_DATA;
    /* (d) no best header. */
    failures += contiguous_expect(NULL, -1, "NULL best header");
    /* (e) genesis itself lacks data: a real hole at genesis, unchanged. */
    chain[0].nStatus = 0;
    failures += contiguous_expect(&chain[1499], -1, "genesis without data");
    chain[0].nStatus = BLOCK_HAVE_DATA;
    /* (f) orphan bottom at height 5 (no pprev, not genesis): unchanged 0. */
    chain[5].pprev = NULL;
    failures += contiguous_expect(&chain[1499], 0, "orphan bottom at 5");
    free(chain);
    if (failures == 0) { printf("OK\n"); return 0; }
    printf("FAIL (%d)\n", failures);
    return 1;
}

int boot_block_scan_test_research_size(const uint8_t *data, size_t len);

static int test_research_scan_size(void)
{
    int failures = 0;
    if (!chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD)) return 1;
    struct block b;
    block_init(&b);
    b.header.nVersion = 4;
    b.num_vtx = 253;
    b.vtx = calloc(b.num_vtx, sizeof(*b.vtx));
    if (!b.vtx) { chain_params_select(CHAIN_MAIN); return 1; }
    for (size_t i = 0; i < b.num_vtx; i++) transaction_init(&b.vtx[i]);
    if (!transaction_alloc(&b.vtx[0], 0, 25)) { block_free(&b); chain_params_select(CHAIN_MAIN); return 1; }
    for (size_t i = 0; i < 24; i++) {
        memset(b.vtx[0].vout[i].script_pub_key.data, 0x51, 8000);
        b.vtx[0].vout[i].script_pub_key.size = 8000;
    }
    struct byte_stream s;
    stream_init(&s, 0);
    bool ok = block_serialize(&b, &s);
    size_t base = s.size;
    stream_free(&s);
    if (!ok || base >= 199999 || 200001 - base >= 10000) failures++;
    else for (size_t size = 200000; size <= 200001; size++) {
        struct script *script = &b.vtx[0].vout[24].script_pub_key;
        script->size = size - base - 2;
        memset(script->data, 0x51, script->size);
        stream_init(&s, 0);
        ok = block_serialize(&b, &s) && s.size == size;
        int result = ok ? boot_block_scan_test_research_size(s.data, s.size) : -1;
        if (result != RESEARCH_BLOCK_SIZE_OK) failures++;
        stream_free(&s);
    }
    block_free(&b);
    chain_params_select(CHAIN_MAIN);
    printf("research scan size boundaries: %s\n", failures ? "FAIL" : "OK");
    return failures;
}

static void bsc_seed_nchaintx_chain(struct main_state *ms,
                                    struct block_index *blocks,
                                    struct uint256 *hashes, int n,
                                    int precomputed_upto)
{
    unsigned int acc = 0;
    for (int i = 0; i < n; i++) {
        block_index_init(&blocks[i]);
        memset(&hashes[i], 0, sizeof(hashes[i]));
        hashes[i].data[0] = (uint8_t)(i & 0xff);
        hashes[i].data[1] = (uint8_t)((i >> 8) & 0xff);
        hashes[i].data[2] = 0x5c;
        blocks[i].hashBlock = hashes[i];
        blocks[i].phashBlock = &blocks[i].hashBlock;
        blocks[i].nHeight = i;
        blocks[i].nTx = (unsigned int)((i % 5) + 1);
        blocks[i].nStatus = BLOCK_HAVE_DATA;
        blocks[i].pprev = i > 0 ? &blocks[i - 1] : NULL;
        acc += blocks[i].nTx;
        blocks[i].nChainTx = (i <= precomputed_upto) ? acc : 0;
        block_map_insert(&ms->map_block_index, &hashes[i], &blocks[i]);
    }
    active_chain_move_window_tip(&ms->chain_active, &blocks[n - 1]);
}

static bool bsc_check_nchaintx_cold_counting_sort(void)
{
    enum { COLD_N = 4500 };
    struct block_index *big = calloc(COLD_N + 1, sizeof(*big));
    struct uint256 *bigh = calloc(COLD_N + 1, sizeof(*bigh));
    struct main_state ms;
    main_state_init(&ms);
    bool ok = false;
    if (big && bigh) {
        bsc_seed_nchaintx_chain(&ms, big, bigh, COLD_N, -1);
        block_index_init(&big[COLD_N]);
        bigh[COLD_N].data[0] = 0xfe;
        bigh[COLD_N].data[2] = 0x77;
        big[COLD_N].hashBlock = bigh[COLD_N];
        big[COLD_N].phashBlock = &big[COLD_N].hashBlock;
        big[COLD_N].nHeight = 1001;
        big[COLD_N].nTx = 9;
        big[COLD_N].nStatus = BLOCK_HAVE_DATA;
        big[COLD_N].pprev = &big[1000];
        block_map_insert(&ms.map_block_index, &bigh[COLD_N], &big[COLD_N]);
        boot_cursor_propagate_nchaintx(&ms, NULL);
        struct boot_cursor_nchaintx_stats st;
        boot_cursor_nchaintx_last_stats(&st);
        unsigned int exp_big = 0;
        for (int i = 0; i < COLD_N; i++)
            exp_big += big[i].nTx;
        ok = big[COLD_N - 1].nChainTx == exp_big &&
            big[COLD_N].nChainTx == big[1000].nChainTx + 9 &&
            st.sorted == COLD_N + 1 && !st.used_cold_span;
    }
    main_state_free(&ms);
    free(big);
    free(bigh);
    return ok;
}

static bool bsc_check_nchaintx_heal(struct main_state *ms, struct node_db *ndb,
                                    struct block_index *blocks, int n,
                                    int cursor, unsigned int expected_tip)
{
    for (int i = cursor; i < n; i++)
        blocks[i].nChainTx = 0;
    node_db_state_set_int(ndb, BOOT_CUR_NCHAINTX, cursor);
    boot_cursor_propagate_nchaintx(ms, ndb);
    struct boot_cursor_nchaintx_stats st;
    boot_cursor_nchaintx_last_stats(&st);
    return blocks[cursor].nChainTx > 0 &&
        blocks[n - 1].nChainTx == expected_tip && st.fell_back_full;
}

static bool bsc_check_nchaintx_delta_stats(const struct boot_cursor_nchaintx_stats *st,
                                           size_t want_delta, size_t max_inspected)
{
    return st->propagated == (int)want_delta &&
        st->sorted == want_delta &&
        st->used_cold_span && !st->fell_back_full &&
        st->inspected <= max_inspected;
}

static int test_boot_cursor_nchaintx_odelta(void)
{
    printf("GIVEN 2000-block index with cursor at 1989 and 10 new blocks "
           "WHEN boot_cursor_propagate_nchaintx runs THEN O(delta) + cold-span skip... ");
    enum { N = 2000, CURSOR = 1989, COLD_END = 1800 };
    struct block_index *blocks = calloc(N, sizeof(*blocks));
    struct uint256 *hashes = calloc(N, sizeof(*hashes));
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    struct main_state ms;
    main_state_init(&ms);
    if (!blocks || !hashes || !node_db_open(&ndb, ":memory:")) {
        free(blocks);
        free(hashes);
        main_state_free(&ms);
        printf("FAIL (setup)\n");
        return 1;
    }
    bsc_seed_nchaintx_chain(&ms, blocks, hashes, N, CURSOR);
    node_db_state_set_int(&ndb, BOOT_CUR_NCHAINTX, CURSOR);
    block_index_flat_cold_span_test_set(
        &ms, (uintptr_t)&blocks[0], (uintptr_t)&blocks[COLD_END],
        COLD_END - 1, NULL, 0);

    boot_cursor_propagate_nchaintx(&ms, &ndb);
    struct boot_cursor_nchaintx_stats st, st2;
    boot_cursor_nchaintx_last_stats(&st);
    unsigned int expected_tip = blocks[CURSOR].nChainTx;
    for (int i = CURSOR + 1; i < N; i++)
        expected_tip += blocks[i].nTx;
    int64_t stamped = -1;
    node_db_state_get_int(&ndb, BOOT_CUR_NCHAINTX, &stamped);
    bool delta_ok = blocks[N - 1].nChainTx == expected_tip &&
        stamped == N - 1 &&
        bsc_check_nchaintx_delta_stats(&st, (size_t)(N - 1 - CURSOR),
                                       (size_t)(N - COLD_END));

    boot_cursor_propagate_nchaintx(&ms, &ndb);
    boot_cursor_nchaintx_last_stats(&st2);
    bool skip_ok = st2.sorted == 0 && st2.propagated == 0 &&
        st2.used_cold_span && st2.inspected <= (size_t)(N - COLD_END);

    bool heal_ok = bsc_check_nchaintx_heal(&ms, &ndb, blocks, N, CURSOR, expected_tip);
    bool big_ok = bsc_check_nchaintx_cold_counting_sort();

    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    node_db_close(&ndb);
    free(blocks);
    free(hashes);
    if (delta_ok && skip_ok && heal_ok && big_ok) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL (delta_ok=%d skip_ok=%d heal_ok=%d big_ok=%d sorted=%zu inspected=%zu cold=%d full=%d)\n",
           delta_ok, skip_ok, heal_ok, big_ok, st.sorted, st.inspected,
           st.used_cold_span, st.fell_back_full);
    return 1;
}

/* ── Slice 65: Spend-aware 3-phase transparent wallet rescan ──────── */

static bool sp3_set_merkle(struct block *blk)
{
    if (!blk || blk->num_vtx == 0)
        return false;
    struct uint256 *ids = calloc(blk->num_vtx, sizeof(*ids)); /* raw-alloc-ok:test-fixture */
    if (!ids)
        return false;
    for (size_t i = 0; i < blk->num_vtx; i++) {
        transaction_compute_hash(&blk->vtx[i]);
        ids[i] = blk->vtx[i].hash;
    }
    bool mutated = false;
    blk->header.hashMerkleRoot =
        merkle_root_mutated_in_place(ids, blk->num_vtx, &mutated);
    free(ids);
    return !mutated;
}

static void sp3_make_p2pkh(struct script *out, uint8_t tag, uint8_t hash20[20])
{
    struct key_id kid;
    memset(&kid, 0, sizeof(kid));
    memset(kid.id.data, tag, 20);
    kid.id.data[0] = (uint8_t)(tag ^ 0x5au);
    if (hash20)
        memcpy(hash20, kid.id.data, 20);
    script_init(out);
    script_for_p2pkh(out, &kid);
}

static bool sp3_init_coinbase(struct transaction *tx, int height,
                              int64_t value, const struct script *pay)
{
    transaction_init(tx);
    tx->version = 1;
    if (!transaction_alloc(tx, 1, 1))
        return false;
    outpoint_set_null(&tx->vin[0].prevout);
    script_init(&tx->vin[0].script_sig);
    tx->vin[0].script_sig.data[0] = 0x02;
    tx->vin[0].script_sig.data[1] = (uint8_t)(height & 0xff);
    tx->vin[0].script_sig.data[2] = (uint8_t)((height >> 8) & 0xff);
    tx->vin[0].script_sig.size = 3;
    tx->vin[0].sequence = 0xffffffffu;
    tx->vout[0].value = value;
    tx->vout[0].script_pub_key = *pay;
    return true;
}

static bool sp3_write_block_to_file(const char *dir, int file_idx, int height,
                                    struct block *blk, struct block_index *bi,
                                    struct block_index *pprev)
{
    char sdir[256], blocks[320], from[384], to[384];
    test_make_tmpdir(sdir, sizeof(sdir), "block_scan", "sp3_s");
    snprintf(blocks, sizeof(blocks), "%s/blocks", sdir);
    snprintf(from, sizeof(from), "%s/blocks/blk00000.dat", sdir);
    snprintf(to, sizeof(to), "%s/blocks/blk%05d.dat", dir, file_idx);

    blk->header.nVersion = 4;
    blk->header.nTime = (uint32_t)(1700001000 + height);
    blk->header.nBits = 0x2007ffffu;
    if (pprev && pprev->phashBlock)
        blk->header.hashPrevBlock = *pprev->phashBlock;

    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    unsigned char msg_start[4] = {0x24, 0xe9, 0x27, 0x64};
    bool ok = mkdir(blocks, 0755) == 0 && sp3_set_merkle(blk) &&
              write_block_to_disk(blk, &pos, sdir, msg_start) &&
              pos.nFile == 0 && rename(from, to) == 0;
    if (ok) {
        block_index_init(bi);
        block_get_hash(blk, &bi->hashBlock);
        bi->phashBlock = &bi->hashBlock;
        bi->nHeight = height;
        bi->nStatus = BLOCK_HAVE_DATA;
        bi->nFile = file_idx;
        bi->nDataPos = pos.nPos;
        bi->pprev = pprev;
    }
    (void)test_rm_rf_recursive(sdir);
    return ok;
}

static bool sp3_init_spend_tx(struct transaction *tx,
                              const uint8_t prev_txids[][32],
                              const uint32_t *prev_vouts, size_t n_in,
                              const int64_t *out_vals,
                              const struct script *out_scripts, size_t n_out)
{
    transaction_init(tx);
    tx->version = 1;
    if (!transaction_alloc(tx, n_in, n_out))
        return false;
    for (size_t i = 0; i < n_in; i++) {
        memcpy(tx->vin[i].prevout.hash.data, prev_txids[i], 32);
        tx->vin[i].prevout.n = prev_vouts[i];
        script_init(&tx->vin[i].script_sig);
        tx->vin[i].sequence = 0xffffffffu;
    }
    for (size_t i = 0; i < n_out; i++) {
        tx->vout[i].value = out_vals[i];
        tx->vout[i].script_pub_key = out_scripts[i];
    }
    return true;
}

static bool sp3_make_blocks_dir(char *dir, size_t cap, const char *tag)
{
    char blocks[320];
    test_make_tmpdir(dir, cap, "block_scan", tag);
    snprintf(blocks, sizeof(blocks), "%s/blocks", dir);
    return mkdir(blocks, 0755) == 0;
}

static bool sp3_check_spent_and_fee(struct node_db *ndb,
                                    const uint8_t utxo_txid[32], uint32_t vout,
                                    const uint8_t spender[32], int spent_vin,
                                    int64_t want_fee, int want_height)
{
    struct db_wallet_utxo u;
    memset(&u, 0, sizeof(u));
    if (!db_wallet_utxo_find(ndb, utxo_txid, vout, &u))
        return false;
    bool u_ok = u.is_spent && memcmp(u.spent_txid, spender, 32) == 0 &&
                u.spent_vin == spent_vin;
    db_wallet_utxo_free(&u);
    struct db_wallet_tx wt;
    memset(&wt, 0, sizeof(wt));
    if (!db_wallet_tx_find(ndb, spender, &wt))
        return false;
    bool t_ok = wt.from_me && wt.fee == want_fee && wt.has_block &&
                wt.block_height == want_height;
    db_wallet_tx_free(&wt);
    return u_ok && t_ok;
}

static bool sp3_write_cb_file(const char *dir, int file_idx, int height,
                              int64_t value, const struct script *pay,
                              struct block_index *bi,
                              struct block_index *pprev, uint8_t txid_out[32])
{
    struct block blk;
    block_init(&blk);
    blk.vtx = calloc(1, sizeof(*blk.vtx)); /* raw-alloc-ok:test-fixture */
    if (!blk.vtx)
        return false;
    blk.num_vtx = 1;
    bool ok = sp3_init_coinbase(&blk.vtx[0], height, value, pay) &&
              sp3_write_block_to_file(dir, file_idx, height, &blk, bi, pprev);
    if (ok && txid_out)
        memcpy(txid_out, blk.vtx[0].hash.data, 32);
    block_free(&blk);
    return ok;
}

static bool sp3_write_spend_file(const char *dir, int file_idx, int height,
                                 const struct script *cb_pay,
                                 const uint8_t prev_txids[][32],
                                 const uint32_t *prev_vouts, size_t n_in,
                                 const int64_t *out_vals,
                                 const struct script *out_scripts,
                                 size_t n_out, struct block_index *bi,
                                 struct block_index *pprev,
                                 uint8_t spender_out[32])
{
    struct block blk;
    block_init(&blk);
    blk.vtx = calloc(2, sizeof(*blk.vtx)); /* raw-alloc-ok:test-fixture */
    if (!blk.vtx)
        return false;
    blk.num_vtx = 2;
    bool ok = sp3_init_coinbase(&blk.vtx[0], height, 50000, cb_pay) &&
              sp3_init_spend_tx(&blk.vtx[1], prev_txids, prev_vouts, n_in,
                                out_vals, out_scripts, n_out) &&
              sp3_write_block_to_file(dir, file_idx, height, &blk, bi, pprev);
    if (ok && spender_out)
        memcpy(spender_out, blk.vtx[1].hash.data, 32);
    block_free(&blk);
    return ok;
}

static bool sp3_install_chain(struct active_chain *chain,
                              struct block_index *bi, int count)
{
    for (int i = 0; i < count; i++) {
        if (!active_chain_install_tip_slot(chain, &bi[i]))
            return false;
    }
    return true;
}

static void sp3_close_db(struct node_db *ndb)
{
    if (ndb->open)
        node_db_close(ndb);
}

static bool sp3_digests_equal(struct node_db *a, struct node_db *b)
{
    uint64_t da = 0, db = 0;
    return wrc_wallet_rows_digest(a, &da) &&
           wrc_wallet_rows_digest(b, &db) && da == db;
}

static int sp3_stats_fails(const struct wallet_scan_pass2_stats *st,
                           bool want_three, int p1, int p2s, int p2m,
                           int p3, int fin)
{
    int f = 0;
    f += (st->used_three_phase != want_three);
    f += (st->phase1_blocks_authenticated != p1);
    f += (st->phase2_files_raw_scanned != p2s);
    f += (st->phase2_files_matched != p2m);
    f += (st->phase3_blocks_authenticated != p3);
    f += (st->final_blocks_authenticated != fin);
    return f;
}

static bool sp3_build_3file_fixture(const char *dir, const struct script *ours,
                                    const struct script *ext,
                                    struct block_index bi[3],
                                    uint8_t coin0[32], uint8_t spender[32])
{
    if (!sp3_write_cb_file(dir, 0, 0, 50000, ours, &bi[0], NULL, coin0))
        return false;
    if (!sp3_write_cb_file(dir, 1, 1, 50000, ext, &bi[1], &bi[0], NULL))
        return false;
    uint8_t prev_ids[1][32];
    memcpy(prev_ids[0], coin0, 32);
    uint32_t prev_vouts[1] = {0};
    int64_t out_vals[1] = {47500};
    return sp3_write_spend_file(dir, 2, 2, ext, prev_ids, prev_vouts, 1,
                                out_vals, ext, 1, &bi[2], &bi[1], spender);
}

/* 3-file chain: file 0 receives, file 1 is unrelated, file 2 spends file 0's
 * UTXO to an external address (no owned output script in file 2). Verifies
 * ONLY files 0 and 2 are authenticated in the final fold (file 1 skipped) and
 * DB state + cursor are byte-for-byte identical to the NULL-filter oracle. */
static int test_wallet_scan_three_phase_3file_oracle(void)
{
    printf("GIVEN 3-file chain (receive/unrelated/external-spend) "
           "WHEN 3-phase Pass2 runs THEN file 1 skipped & oracle-identical... ");
    char dir[256];
    struct script ours, ext;
    uint8_t our_hash[20] = {0}, coin0[32] = {0}, spender[32] = {0};
    sp3_make_p2pkh(&ours, 0x31, our_hash);
    sp3_make_p2pkh(&ext, 0x77, NULL);

    struct block_index bi[3];
    struct active_chain chain;
    active_chain_init(&chain);
    struct scan_addr_ht aht;
    scan_aht_init(&aht);
    scan_aht_insert(&aht, our_hash);
    struct node_db ndb_fast = {0}, ndb_oracle = {0};

    int fails = 0;
    fails += !sp3_make_blocks_dir(dir, sizeof(dir), "sp3_3file");
    if (fails == 0)
        fails += !sp3_build_3file_fixture(dir, &ours, &ext, bi, coin0, spender);
    if (fails == 0) {
        fails += !sp3_install_chain(&chain, bi, 3);
        fails += !node_db_open(&ndb_fast, ":memory:");
        fails += !node_db_open(&ndb_oracle, ":memory:");
    }
    struct wallet_scan_pass2_stats st_fast = {0}, st_oracle = {0};
    int rc_fast = -1, rc_oracle = -1;
    if (fails == 0) {
        const bool fmatch[3] = {true, false, false};
        const struct timespec ts = {.tv_sec = 1};
        fails += !node_db_state_set_int(&ndb_fast, BOOT_CUR_WALLET, 2);
        fails += !node_db_state_set_int(&ndb_oracle, BOOT_CUR_WALLET, 2);
        rc_fast = wallet_scan_pass2_execute(
            &ndb_fast, &chain, dir, 0, 2, &aht, fmatch, 3, 1, &ts, &ts, NULL);
        wallet_scan_pass2_last_stats(&st_fast);
        rc_oracle = wallet_scan_pass2_execute(
            &ndb_oracle, &chain, dir, 0, 2, &aht, NULL, 3, 3, &ts, &ts, NULL);
        wallet_scan_pass2_last_stats(&st_oracle);

        int64_t cur_fast = -1, cur_oracle = -1;
        fails += (rc_fast != 2) + (rc_oracle != 2);
        fails += sp3_stats_fails(&st_fast, true, 1, 2, 1, 2, 2);
        fails += sp3_stats_fails(&st_oracle, false, 0, 0, 0, 0, 3);
        fails += !sp3_check_spent_and_fee(&ndb_fast, coin0, 0, spender, 0, 2500, 2);
        fails += (db_wallet_utxo_balance(&ndb_fast) != 0);
        fails += !sp3_digests_equal(&ndb_fast, &ndb_oracle);
        fails += !node_db_state_get_int(&ndb_fast, BOOT_CUR_WALLET, &cur_fast);
        fails += !node_db_state_get_int(&ndb_oracle, BOOT_CUR_WALLET, &cur_oracle);
        fails += (cur_fast != cur_oracle);
    }

    sp3_close_db(&ndb_fast);
    sp3_close_db(&ndb_oracle);
    scan_aht_free(&aht);
    active_chain_free(&chain);
    (void)test_rm_rf_recursive(dir);
    if (fails == 0) { printf("OK\n"); return 0; }
    printf("FAIL (fails=%d fast=%d oracle=%d p3=%d)\n",
           fails, rc_fast, rc_oracle, st_fast.phase3_blocks_authenticated);
    return 1;
}

static bool sp3_write_same_file_block(const char *dir, const struct script *ours,
                                      const struct script *ext,
                                      struct block_index *bi,
                                      uint8_t cb0[32], uint8_t tx1_id[32])
{
    struct block blk;
    block_init(&blk);
    blk.vtx = calloc(2, sizeof(*blk.vtx)); /* raw-alloc-ok:test-fixture */
    if (!blk.vtx)
        return false;
    blk.num_vtx = 2;
    transaction_init(&blk.vtx[0]);
    blk.vtx[0].version = 1;
    bool ok = transaction_alloc(&blk.vtx[0], 1, 2);
    if (ok) {
        outpoint_set_null(&blk.vtx[0].vin[0].prevout);
        script_init(&blk.vtx[0].vin[0].script_sig);
        blk.vtx[0].vin[0].script_sig.data[0] = 0x01;
        blk.vtx[0].vin[0].script_sig.data[1] = 0x00;
        blk.vtx[0].vin[0].script_sig.size = 2;
        blk.vtx[0].vin[0].sequence = 0xffffffffu;
        blk.vtx[0].vout[0].value = 30000;
        blk.vtx[0].vout[0].script_pub_key = *ours;
        blk.vtx[0].vout[1].value = 15000;
        blk.vtx[0].vout[1].script_pub_key = *ours;
        transaction_compute_hash(&blk.vtx[0]);
        memcpy(cb0, blk.vtx[0].hash.data, 32);

        uint8_t p0[1][32];
        memcpy(p0[0], cb0, 32);
        uint32_t pv0[1] = {0};
        int64_t ov[2] = {20000, 9000};
        struct script os[2] = {*ours, *ext};
        ok = sp3_init_spend_tx(&blk.vtx[1], p0, pv0, 1, ov, os, 2) &&
             sp3_write_block_to_file(dir, 0, 0, &blk, bi, NULL);
        if (ok) memcpy(tx1_id, blk.vtx[1].hash.data, 32);
    }
    block_free(&blk);
    return ok;
}

static bool sp3_build_complex_fixture(const char *dir, const struct script *ours,
                                      const struct script *ext,
                                      struct block_index bi[5], uint8_t cb0[32],
                                      uint8_t tx1_id[32], uint8_t spender[32])
{
    if (!sp3_write_same_file_block(dir, ours, ext, &bi[0], cb0, tx1_id))
        return false;
    struct script fp_script;
    script_init(&fp_script);
    fp_script.data[0] = 0x6a; /* OP_RETURN raw 32-byte tx1_id false positive */
    fp_script.data[1] = 32;
    memcpy(fp_script.data + 2, tx1_id, 32);
    fp_script.size = 34;
    if (!sp3_write_cb_file(dir, 1, 1, 50000, &fp_script, &bi[1], &bi[0], NULL))
        return false;
    if (!sp3_write_cb_file(dir, 2, 2, 50000, ext, &bi[2], &bi[1], NULL))
        return false;
    uint8_t multi_in[2][32];
    memcpy(multi_in[0], tx1_id, 32);
    memcpy(multi_in[1], cb0, 32);
    uint32_t multi_vouts[2] = {0, 1};
    int64_t multi_ov[1] = {33500};
    if (!sp3_write_spend_file(dir, 3, 3, ext, multi_in, multi_vouts, 2,
                              multi_ov, ext, 1, &bi[3], &bi[2], spender))
        return false;
    return sp3_write_cb_file(dir, 4, 4, 50000, ext, &bi[4], &bi[3], NULL);
}

/* Same-file create+spend + multi-hop change spend + multi-input spend + raw
 * 32-byte txid false positive in an unrelated file: all must match the
 * file_has_match == NULL oracle byte-for-byte. */
static int test_wallet_scan_three_phase_complex_spends(void)
{
    printf("GIVEN same-file/multi-input/multi-hop/false-positive txids "
           "WHEN 3-phase Pass2 runs THEN matches legacy oracle... ");
    char dir[256];
    struct script ours, ext;
    uint8_t our_hash[20] = {0}, cb0[32] = {0}, tx1_id[32] = {0}, spender[32] = {0};
    sp3_make_p2pkh(&ours, 0x44, our_hash);
    sp3_make_p2pkh(&ext, 0x88, NULL);

    struct block_index bi[5];
    struct active_chain chain;
    active_chain_init(&chain);
    struct scan_addr_ht aht;
    scan_aht_init(&aht);
    scan_aht_insert(&aht, our_hash);
    struct node_db ndb_fast = {0}, ndb_oracle = {0};

    int fails = 0;
    fails += !sp3_make_blocks_dir(dir, sizeof(dir), "sp3_complex");
    if (fails == 0)
        fails += !sp3_build_complex_fixture(dir, &ours, &ext, bi, cb0,
                                            tx1_id, spender);
    if (fails == 0) {
        fails += !sp3_install_chain(&chain, bi, 5);
        fails += !node_db_open(&ndb_fast, ":memory:");
        fails += !node_db_open(&ndb_oracle, ":memory:");
    }
    struct wallet_scan_pass2_stats st = {0};
    int rc_fast = -1, rc_oracle = -1;
    if (fails == 0) {
        const bool fmatch[5] = {true, false, false, false, false};
        const struct timespec ts = {.tv_sec = 1};
        rc_fast = wallet_scan_pass2_execute(
            &ndb_fast, &chain, dir, 0, 4, &aht, fmatch, 5, 1, &ts, &ts, NULL);
        wallet_scan_pass2_last_stats(&st);
        rc_oracle = wallet_scan_pass2_execute(
            &ndb_oracle, &chain, dir, 0, 4, &aht, NULL, 5, 5, &ts, &ts, NULL);

        fails += (rc_fast != 3) + (rc_oracle != 3);
        fails += sp3_stats_fails(&st, true, 1, 4, 2, 3, 3);
        fails += !sp3_check_spent_and_fee(&ndb_fast, cb0, 0, tx1_id, 0, 1000, 0);
        fails += !sp3_check_spent_and_fee(&ndb_fast, tx1_id, 0, spender, 0, 1500, 3);
        fails += !sp3_check_spent_and_fee(&ndb_fast, cb0, 1, spender, 1, 1500, 3);
        fails += (db_wallet_utxo_balance(&ndb_fast) != 0);
        fails += !sp3_digests_equal(&ndb_fast, &ndb_oracle);
    }

    sp3_close_db(&ndb_fast);
    sp3_close_db(&ndb_oracle);
    scan_aht_free(&aht);
    active_chain_free(&chain);
    (void)test_rm_rf_recursive(dir);
    if (fails == 0) { printf("OK\n"); return 0; }
    printf("FAIL (fails=%d fast=%d oracle=%d p2m=%d p3=%d)\n",
           fails, rc_fast, rc_oracle, st.phase2_files_matched,
           st.phase3_blocks_authenticated);
    return 1;
}

static bool sp3_seed_stored_utxo(struct node_db *ndb, const uint8_t txid[32],
                                 const uint8_t addr_hash[20],
                                 const struct script *pay, int64_t value)
{
    static uint8_t raw[2] = {0x01, 0x00};
    struct db_wallet_tx wt = {0};
    memcpy(wt.txid, txid, 32);
    wt.raw_tx = raw;
    wt.raw_tx_len = sizeof(raw);
    wt.has_block = true;
    memset(wt.block_hash, 0x0a, 32);
    wt.block_height = 0;
    wt.time_received = 1;
    struct db_wallet_utxo u = {0};
    memcpy(u.txid, txid, 32);
    u.vout = 0;
    u.value = value;
    memcpy(u.address_hash, addr_hash, 20);
    u.script = (uint8_t *)pay->data;
    u.script_len = pay->size;
    u.height = 0;
    return db_wallet_tx_save(ndb, &wt) && db_wallet_utxo_save(ndb, &u);
}

static bool sp3_build_delta_fixture(const char *dir, const struct script *ours,
                                    const struct script *ext,
                                    const uint8_t stored_txid[32],
                                    struct block_index bi[3],
                                    uint8_t spender[32])
{
    if (!sp3_write_cb_file(dir, 0, 0, 40000, ours, &bi[0], NULL, NULL))
        return false;
    if (!sp3_write_cb_file(dir, 1, 1, 50000, ext, &bi[1], &bi[0], NULL))
        return false;
    uint8_t prev_ids[1][32];
    memcpy(prev_ids[0], stored_txid, 32);
    uint32_t prev_vouts[1] = {0};
    int64_t out_vals[1] = {38000};
    return sp3_write_spend_file(dir, 2, 2, ext, prev_ids, prev_vouts, 1,
                                out_vals, ext, 1, &bi[2], &bi[1], spender);
}

static bool sp3_overwrite_prefix(const char *path, long off,
                                 const uint8_t *bytes, size_t len)
{
    FILE *fp = fopen(path, "r+b");
    if (!fp)
        return false;
    bool ok = fseek(fp, off, SEEK_SET) == 0 &&
              fwrite(bytes, 1, len, fp) == len;
    return fclose(fp) == 0 && ok;
}

static bool sp3_truncate_copy(const char *path, size_t keep_len)
{
    uint8_t *buf = calloc(1, keep_len); /* raw-alloc-ok:test-fixture */
    if (!buf)
        return false;
    FILE *in = fopen(path, "rb");
    bool ok = in && fread(buf, 1, keep_len, in) == keep_len;
    if (in) ok = (fclose(in) == 0) && ok;
    FILE *out = ok ? fopen(path, "wb") : NULL;
    ok = out && fwrite(buf, 1, keep_len, out) == keep_len;
    if (out) ok = (fclose(out) == 0) && ok;
    free(buf);
    return ok;
}

static int sp3_expect_phase2_refusal(struct node_db *ndb_fail,
                                     const struct active_chain *chain,
                                     const char *dir,
                                     const struct scan_addr_ht *aht,
                                     uint64_t before)
{
    const bool delta_fmatch[3] = {false, false, false};
    const struct timespec ts = {.tv_sec = 1};
    struct wallet_scan_coverage cov = {.first_missing = -1};
    uint64_t after = 0;
    int rc = wallet_scan_pass2_execute(
        ndb_fail, chain, dir, 1, 2, aht, delta_fmatch, 3, 0, &ts, &ts, &cov);
    int fails = (rc != WALLET_SCAN_REFUSED_MISSING_DATA);
    fails += (cov.first_missing != 1) + (cov.blocks_missing < 1);
    fails += !wrc_wallet_rows_digest(ndb_fail, &after) + (before != after);
    fails += (db_wallet_utxo_balance(ndb_fail) != 40000);
    return fails;
}

/* Exercise every Phase-2 unmatched-file fail-closed path on blk00001.dat:
 *   1. Bad 4-byte network magic at frame header (nDataPos - 8)
 *   2. Zero declared_size at frame header (nDataPos - 4)
 *   3. Torn block truncated right after nDataPos (nDataPos < size < nDataPos+declared)
 *   4. Missing/unreadable block file (unlink)
 * Every case must refuse with WALLET_SCAN_REFUSED_MISSING_DATA and keep rows byte-equal. */
static int sp3_check_phase2_fail_closed(struct node_db *ndb_fail,
                                        const struct active_chain *chain,
                                        const char *dir,
                                        const struct scan_addr_ht *aht,
                                        uint32_t data_pos1)
{
    uint64_t before = 0;
    char path[384];
    snprintf(path, sizeof(path), "%s/blocks/blk00001.dat", dir);
    uint8_t orig_hdr[8] = {0};
    FILE *fp = fopen(path, "rb");
    int fails = !wrc_wallet_rows_digest(ndb_fail, &before) + (!fp);
    if (fp) {
        fails += (fseek(fp, (long)data_pos1 - 8, SEEK_SET) != 0);
        fails += (fread(orig_hdr, 1, 8, fp) != 8);
        fclose(fp);
    }
    if (fails > 0)
        return fails;

    const uint8_t bad_magic[4] = {0xde, 0xad, 0xbe, 0xef};
    fails += !sp3_overwrite_prefix(path, (long)data_pos1 - 8, bad_magic, 4);
    fails += sp3_expect_phase2_refusal(ndb_fail, chain, dir, aht, before);

    const uint8_t zero_sz[4] = {0, 0, 0, 0};
    fails += !sp3_overwrite_prefix(path, (long)data_pos1 - 8, orig_hdr, 4);
    fails += !sp3_overwrite_prefix(path, (long)data_pos1 - 4, zero_sz, 4);
    fails += sp3_expect_phase2_refusal(ndb_fail, chain, dir, aht, before);

    /* Restore valid frame header, then truncate mid-payload (torn last block). */
    fails += !sp3_overwrite_prefix(path, (long)data_pos1 - 8, orig_hdr, 8);
    fails += !sp3_truncate_copy(path, (size_t)data_pos1 + 16u);
    fails += sp3_expect_phase2_refusal(ndb_fail, chain, dir, aht, before);

    /* Finally unlink the unmatched file. */
    fails += (unlink(path) != 0);
    fails += sp3_expect_phase2_refusal(ndb_fail, chain, dir, aht, before);
    return fails;
}

/* Stored-UTXO delta spend (file 1 matched=0 skipped, stored UTXO spent in
 * file 2) AND fail-closed refusal when an unmatched active-range file is
 * unreadable during Phase 2 (existing wallet rows preserved byte-equal). */
static int test_wallet_scan_three_phase_delta_and_fail_closed(void)
{
    printf("GIVEN stored-UTXO delta spend & unreadable unmatched file "
           "WHEN 3-phase Pass2 runs THEN delta skips file 1 & unreadable fails closed... ");
    char dir[256];
    struct script ours, ext;
    uint8_t our_hash[20] = {0}, stored_txid[32], spender[32] = {0};
    sp3_make_p2pkh(&ours, 0x55, our_hash);
    sp3_make_p2pkh(&ext, 0x99, NULL);
    memset(stored_txid, 0xab, 32);
    stored_txid[0] = 0x12;
    stored_txid[31] = 0xfe;

    struct block_index bi[3];
    struct active_chain chain;
    active_chain_init(&chain);
    struct scan_addr_ht aht;
    scan_aht_init(&aht);
    scan_aht_insert(&aht, our_hash);
    struct node_db ndb_fast = {0}, ndb_all = {0}, ndb_fail = {0};

    int fails = 0;
    fails += !sp3_make_blocks_dir(dir, sizeof(dir), "sp3_delta");
    if (fails == 0)
        fails += !sp3_build_delta_fixture(dir, &ours, &ext, stored_txid,
                                          bi, spender);
    if (fails == 0) {
        fails += !sp3_install_chain(&chain, bi, 3);
        fails += !node_db_open(&ndb_fast, ":memory:");
        fails += !node_db_open(&ndb_all, ":memory:");
        fails += !node_db_open(&ndb_fail, ":memory:");
    }
    if (fails == 0) {
        fails += !sp3_seed_stored_utxo(&ndb_fast, stored_txid, our_hash, &ours, 40000);
        fails += !sp3_seed_stored_utxo(&ndb_all, stored_txid, our_hash, &ours, 40000);
        fails += !sp3_seed_stored_utxo(&ndb_fail, stored_txid, our_hash, &ours, 40000);
    }
    struct wallet_scan_pass2_stats st_delta = {0};
    if (fails == 0) {
        const bool delta_fmatch[3] = {false, false, false};
        const bool all_fmatch[3] = {true, true, true};
        const struct timespec ts = {.tv_sec = 1};
        int rc_delta = wallet_scan_pass2_execute(
            &ndb_fast, &chain, dir, 1, 2, &aht, delta_fmatch, 3, 0, &ts, &ts, NULL);
        wallet_scan_pass2_last_stats(&st_delta);
        int rc_all = wallet_scan_pass2_execute(
            &ndb_all, &chain, dir, 1, 2, &aht, all_fmatch, 3, 3, &ts, &ts, NULL);

        fails += (rc_delta != 1) + (rc_all != 1);
        fails += sp3_stats_fails(&st_delta, true, 0, 2, 1, 1, 1);
        fails += !sp3_check_spent_and_fee(&ndb_fast, stored_txid, 0, spender, 0, 2000, 2);
        fails += (db_wallet_utxo_balance(&ndb_fast) != 0);
        fails += !sp3_digests_equal(&ndb_fast, &ndb_all);
        fails += sp3_check_phase2_fail_closed(&ndb_fail, &chain, dir, &aht,
                                              bi[1].nDataPos);
    }

    sp3_close_db(&ndb_fast);
    sp3_close_db(&ndb_all);
    sp3_close_db(&ndb_fail);
    scan_aht_free(&aht);
    active_chain_free(&chain);
    (void)test_rm_rf_recursive(dir);
    if (fails == 0) { printf("OK\n"); return 0; }
    printf("FAIL (fails=%d p2s=%d p3=%d)\n",
           fails, st_delta.phase2_files_raw_scanned,
           st_delta.phase3_blocks_authenticated);
    return 1;
}

static struct wallet *sp3_make_sapling_wallet(void)
{
    struct wallet *w = calloc(1, sizeof(*w)); /* raw-alloc-ok:test-fixture */
    if (!w)
        return NULL;
    wallet_init(w);
    uint8_t seed[32];
    memset(seed, 0x42, sizeof(seed));
    uint8_t div[ZC_DIVERSIFIER_SIZE] = {0}, pk_d[32] = {0};
    struct sapling_address_undo undo = {0};
    if (!sapling_keystore_set_seed(&w->sapling_keys, seed) ||
        !sapling_keystore_new_address_transactional(&w->sapling_keys, div,
                                                    pk_d, &undo)) {
        wallet_free(w);
        free(w);
        return NULL;
    }
    return w;
}

/* Sapling wallet (store != NULL) must bypass 3-phase and walk every block. */
static int test_wallet_scan_three_phase_sapling_legacy_walk(void)
{
    printf("GIVEN wallet with Sapling keys WHEN Pass2 runs with file_has_match "
           "THEN legacy full walk runs with zero skipping... ");
    char dir[256];
    struct script ours, ext;
    uint8_t our_hash[20] = {0};
    sp3_make_p2pkh(&ours, 0x61, our_hash);
    sp3_make_p2pkh(&ext, 0x62, NULL);

    struct block_index bi[3];
    struct active_chain chain;
    active_chain_init(&chain);
    struct scan_addr_ht aht;
    scan_aht_init(&aht);
    scan_aht_insert(&aht, our_hash);
    struct wallet *w = sp3_make_sapling_wallet();
    struct node_db ndb = {0};

    int fails = (w == NULL);
    fails += !sp3_make_blocks_dir(dir, sizeof(dir), "sp3_sapling");
    for (int i = 0; fails == 0 && i < 3; i++) {
        fails += !sp3_write_cb_file(dir, i, i, 50000, i == 0 ? &ours : &ext,
                                    &bi[i], i > 0 ? &bi[i - 1] : NULL, NULL);
    }
    struct wallet_scan_pass2_stats st = {0};
    int rc = -1;
    if (fails == 0) {
        fails += !sp3_install_chain(&chain, bi, 3);
        fails += !node_db_open(&ndb, ":memory:");
    }
    if (fails == 0) {
        const bool fmatch[3] = {true, false, false};
        const struct timespec ts = {.tv_sec = 1};
        rc = wallet_scan_pass2_execute_with_wallet(
            &ndb, &chain, dir, 0, 2, &aht, fmatch, 3, 1, &ts, &ts, NULL, w);
        wallet_scan_pass2_last_stats(&st);
        fails += (rc != 1) + sp3_stats_fails(&st, false, 0, 0, 0, 0, 3);
        fails += (db_wallet_utxo_balance(&ndb) != 50000);
    }

    sp3_close_db(&ndb);
    if (w) { wallet_free(w); free(w); }
    scan_aht_free(&aht);
    active_chain_free(&chain);
    (void)test_rm_rf_recursive(dir);
    if (fails == 0) { printf("OK\n"); return 0; }
    printf("FAIL (fails=%d rc=%d three=%d final=%d)\n",
           fails, rc, st.used_three_phase, st.final_blocks_authenticated);
    return 1;
}

static bool sp3_build_sparse_fixture(const char *dir, int nfiles,
                                     const struct script *ours,
                                     const struct script *ext,
                                     struct block_index *bi,
                                     uint8_t coin0[32], uint8_t spender[32])
{
    for (int i = 0; i < nfiles - 1; i++) {
        const struct script *pay = (i == 0) ? ours : ext;
        struct block_index *prev = (i > 0) ? &bi[i - 1] : NULL;
        if (!sp3_write_cb_file(dir, i, i, 100000, pay, &bi[i], prev,
                               i == 0 ? coin0 : NULL))
            return false;
    }
    uint8_t prev_ids[1][32];
    memcpy(prev_ids[0], coin0, 32);
    uint32_t prev_vouts[1] = {0};
    int64_t out_vals[1] = {95000};
    return sp3_write_spend_file(dir, nfiles - 1, nfiles - 1, ext, prev_ids,
                                prev_vouts, 1, out_vals, ext, 1,
                                &bi[nfiles - 1], &bi[nfiles - 2], spender);
}

/* 20-file sparse fixture: file 0 receives, files 1..18 unrelated, file 19
 * spends file 0's UTXO to external -> >= 90% fewer authenticated blocks in
 * final fold vs legacy full walk, with byte-identical DB results. */
static int test_wallet_scan_three_phase_sparse_reduction(void)
{
    printf("GIVEN 20-file sparse chain (1 receive + 1 spend) "
           "WHEN 3-phase Pass2 runs THEN >=90%% fewer authenticated blocks... ");
    enum { NFILES = 20 };
    char dir[256];
    struct script ours, ext;
    uint8_t our_hash[20] = {0}, coin0[32] = {0}, spender[32] = {0};
    sp3_make_p2pkh(&ours, 0x71, our_hash);
    sp3_make_p2pkh(&ext, 0x72, NULL);

    struct block_index bi[NFILES];
    bool fmatch[NFILES];
    memset(fmatch, 0, sizeof(fmatch));
    fmatch[0] = true;
    struct active_chain chain;
    active_chain_init(&chain);
    struct scan_addr_ht aht;
    scan_aht_init(&aht);
    scan_aht_insert(&aht, our_hash);
    struct node_db ndb_fast = {0}, ndb_oracle = {0}, ndb_ns = {0}, ndb_ns_o = {0};

    int fails = !sp3_make_blocks_dir(dir, sizeof(dir), "sp3_sparse");
    if (fails == 0)
        fails += !sp3_build_sparse_fixture(dir, NFILES, &ours, &ext, bi,
                                           coin0, spender);
    if (fails == 0) {
        fails += !sp3_install_chain(&chain, bi, NFILES);
        fails += !node_db_open(&ndb_fast, ":memory:");
        fails += !node_db_open(&ndb_oracle, ":memory:");
        fails += !node_db_open(&ndb_ns, ":memory:");
        fails += !node_db_open(&ndb_ns_o, ":memory:");
    }
    struct wallet_scan_pass2_stats st_fast = {0}, st_oracle = {0}, st_ns = {0};
    if (fails == 0) {
        const struct timespec ts = {.tv_sec = 1};
        int rc_fast = wallet_scan_pass2_execute(
            &ndb_fast, &chain, dir, 0, NFILES - 1, &aht, fmatch, NFILES, 1,
            &ts, &ts, NULL);
        wallet_scan_pass2_last_stats(&st_fast);
        int rc_oracle = wallet_scan_pass2_execute(
            &ndb_oracle, &chain, dir, 0, NFILES - 1, &aht, NULL, NFILES, NFILES,
            &ts, &ts, NULL);
        wallet_scan_pass2_last_stats(&st_oracle);
        int rc_ns = wallet_scan_pass2_execute(
            &ndb_ns, &chain, dir, 0, NFILES - 2, &aht, fmatch, NFILES, 1,
            &ts, &ts, NULL);
        wallet_scan_pass2_last_stats(&st_ns);
        int rc_ns_o = wallet_scan_pass2_execute(
            &ndb_ns_o, &chain, dir, 0, NFILES - 2, &aht, NULL, NFILES, NFILES,
            &ts, &ts, NULL);

        fails += (rc_fast != 2) + (rc_oracle != 2) + (rc_ns != 1) + (rc_ns_o != 1);
        fails += sp3_stats_fails(&st_fast, true, 1, NFILES - 1, 1, 2, 2);
        fails += sp3_stats_fails(&st_oracle, false, 0, 0, 0, 0, NFILES);
        fails += sp3_stats_fails(&st_ns, true, 1, NFILES - 2, 0, 0, 1);
        fails += (st_fast.final_blocks_authenticated * 10 >
                  st_oracle.final_blocks_authenticated);
        fails += !sp3_check_spent_and_fee(&ndb_fast, coin0, 0, spender, 0, 5000,
                                          NFILES - 1);
        fails += !sp3_digests_equal(&ndb_fast, &ndb_oracle);
        fails += !sp3_digests_equal(&ndb_ns, &ndb_ns_o);
        fails += (db_wallet_utxo_balance(&ndb_ns) != 100000);
    }

    sp3_close_db(&ndb_fast);
    sp3_close_db(&ndb_oracle);
    sp3_close_db(&ndb_ns);
    sp3_close_db(&ndb_ns_o);
    scan_aht_free(&aht);
    active_chain_free(&chain);
    (void)test_rm_rf_recursive(dir);
    if (fails == 0) {
        printf("OK (final=%d vs oracle=%d, -%d%%)\n",
               st_fast.final_blocks_authenticated,
               st_oracle.final_blocks_authenticated,
               (st_oracle.final_blocks_authenticated -
                st_fast.final_blocks_authenticated) * 100 /
               st_oracle.final_blocks_authenticated);
        return 0;
    }
    printf("FAIL (fails=%d final=%d p2s=%d p2m=%d)\n",
           fails, st_fast.final_blocks_authenticated,
           st_fast.phase2_files_raw_scanned, st_fast.phase2_files_matched);
    return 1;
}

int test_block_scan(void)
{
    int failures = 0;

    printf("\n=== Block Scan & Chain Propagation Tests ===\n");

    failures += test_research_scan_size();
    failures += test_scan_block_descriptor_cloexec();
    { extern int legacy_import_key_retirement_cases(void);
      failures += legacy_import_key_retirement_cases(); }
    { extern int legacy_import_growth_retirement_cases(void);
      failures += legacy_import_growth_retirement_cases(); }
    failures += test_scan_storage_concurrency();
    failures += test_cmp_height();
    failures += test_chain_gap_walk();
    failures += test_contiguous_data_height();
    failures += test_failed_child_propagation();
    failures += test_nchaintx_propagation();
    failures += test_boot_cursor_nchaintx_odelta();
    { extern int run_block_scan_cold(void);
      failures += run_block_scan_cold(); }
    failures += test_block_magic();
    failures += test_header_parse();
    failures += test_coins_sqlite_null_safety();
    failures += test_wallet_scan_keyset_fp();
    failures += test_wallet_scan_cache_valid();
    failures += test_wallet_scan_cursor_start();
    failures += test_wallet_scan_empty_replacement();
    failures += test_legacy_import_clear_rollback();
    failures += test_legacy_import_shutdown_abort();
    failures += test_legacy_import_found_block_hash();
    failures += test_legacy_import_spent_in_unmatched_file();
    failures += test_wallet_scan_three_phase_3file_oracle();
    failures += test_wallet_scan_three_phase_complex_spends();
    failures += test_wallet_scan_three_phase_delta_and_fail_closed();
    failures += test_wallet_scan_three_phase_sapling_legacy_walk();
    failures += test_wallet_scan_three_phase_sparse_reduction();

    printf("block_scan: %d failure(s)\n\n", failures);
    return failures;
}
