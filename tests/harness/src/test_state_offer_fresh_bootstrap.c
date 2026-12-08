/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Focused unit tests for fresh walletless compiled-checkpoint
 * eligibility and P2P-discovered header-seed prechecks. */
#include "config/state_offer_fresh_bootstrap.h"
#include "config/boot_consensus_bundle_marker.h"
#include "config/boot_header_seed_import.h"
#include "chain/checkpoints.h"
#include "models/database.h"
#include "models/wallet_tx.h"
#include "net/rom_fetch.h"
#include "test/test_core.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

static int g_sofb_fails = 0;

static void sofb_expect(bool cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_sofb_fails++;
    }
}

static bool sofb_write_flat_hdr(const char *path, uint32_t count)
{
    uint8_t hdr[56];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, "BIIE", 4);
    uint32_t magic = 0x5A434C49u;
    memcpy(hdr + 48, &magic, 4);
    memcpy(hdr + 52, &count, 4);
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = fwrite(hdr, 1, sizeof(hdr), fp) == sizeof(hdr);
    if (fclose(fp) != 0) return false;
    return ok;
}

static bool sofb_touch(const char *path)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = fputc('x', fp) != EOF;
    if (fclose(fp) != 0) return false;
    return ok;
}

static void sofb_rm_tree(const char *dir)
{
    char p[512];
    const char *files[] = {
        "wallet.dat", "wallet.db", "wallets/wallet.dat", "wallets/wallet.db",
        "bundles/block_index.bin", "bundles/block_index.bin.failed",
        "bundles/block_index.bin.respawned", "block_index.bin",
        BOOT_CONSENSUS_BUNDLE_MARKER_NAME,
        "node.db", "node.db-wal", "node.db-shm"
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", dir, files[i]);
        (void)unlink(p);
    }
    snprintf(p, sizeof(p), "%s/wallets", dir); (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/bundles", dir); (void)rmdir(p);
    (void)rmdir(dir);
}

static void sofb_test_wallet_files(const char *dir, int32_t baked_h)
{
    char p[512];
    const char *blocked[] = { "wallet.dat", "wallet.db", "wallets/wallet.dat", "wallets/wallet.db" };
    snprintf(p, sizeof(p), "%s/wallets", dir);
    sofb_expect(mkdir(p, 0700) == 0, "mkdir wallets");
    for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", dir, blocked[i]);
        sofb_expect(sofb_touch(p), "touch wallet file");
        sofb_expect(!state_offer_fresh_may_arm_without_history(dir, NULL, baked_h),
                    "wallet file blocks walletless install");
        (void)unlink(p);
    }
    sofb_expect(state_offer_fresh_may_arm_without_history(dir, NULL, baked_h),
                "removing wallet files restores eligibility");
}

static void sofb_test_node_db_custody(const char *dir, int32_t baked_h)
{
    char db_path[512], wdb_path[512];
    snprintf(db_path, sizeof(db_path), "%s/node.db", dir);
    snprintf(wdb_path, sizeof(wdb_path), "%s/wallet.db", dir);

    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    sofb_expect(node_db_open(&ndb, db_path), "open empty node_db");
    sofb_expect(state_offer_fresh_may_arm_without_history(dir, &ndb, baked_h),
                "open empty node_db allows baked checkpoint");

    /* Unattached wallet.db must still block even when shared node.db is open. */
    sofb_expect(sofb_touch(wdb_path), "touch unattached wallet.db");
    sofb_expect(!state_offer_fresh_may_arm_without_history(dir, &ndb, baked_h),
                "unattached wallet.db blocks shared-mode node_db");
    (void)unlink(wdb_path);

    /* Non-zero wallet tx in node_db must block walletless install. */
    struct db_wallet_tx wtx;
    memset(&wtx, 0, sizeof(wtx));
    memset(wtx.txid, 0x33, sizeof(wtx.txid));
    uint8_t raw[4] = { 1, 0, 0, 0 };
    wtx.raw_tx = raw;
    wtx.raw_tx_len = sizeof(raw);
    wtx.block_height = -1;
    wtx.time_received = 1700000000;
    sofb_expect(db_wallet_tx_save(&ndb, &wtx), "save wallet tx");
    sofb_expect(!state_offer_fresh_may_arm_without_history(dir, &ndb, baked_h),
                "non-zero wallet tx count blocks walletless install");

    node_db_close(&ndb);
    /* Closed/NULL ndb with node.db present on disk must fail closed. */
    sofb_expect(!state_offer_fresh_may_arm_without_history(dir, NULL, baked_h),
                "node.db on disk with NULL ndb fails closed");
    sofb_expect(!state_offer_fresh_may_arm_without_history(dir, &ndb, baked_h),
                "node.db on disk with closed ndb fails closed");
    (void)unlink(db_path);
}

static void sofb_test_heights_and_guards(const char *dir, int32_t baked_h)
{
    char p[512];
    sofb_expect(!state_offer_fresh_may_arm_without_history(NULL, NULL, baked_h), "null datadir refused");
    sofb_expect(!state_offer_fresh_may_arm_without_history("", NULL, baked_h), "empty datadir refused");
    sofb_expect(!state_offer_fresh_may_arm_without_history(dir, NULL, 0), "zero height refused");
    sofb_expect(!state_offer_fresh_may_arm_without_history(dir, NULL, -1), "negative height refused");
    sofb_expect(!state_offer_fresh_may_arm_without_history(dir, NULL, baked_h + 1), "unbaked height refused");
    sofb_expect(state_offer_fresh_may_arm_without_history(dir, NULL, baked_h), "baked height accepted");
    if (get_baked_rom_state_checkpoint_at_height(3309900) != NULL)
        sofb_expect(state_offer_fresh_may_arm_without_history(dir, NULL, 3309900), "rung 3309900 accepted");

    sofb_expect(!state_offer_fresh_fetch_header_seed(NULL, "127.0.0.1", 18034), "null datadir rejected");
    sofb_expect(!state_offer_fresh_fetch_header_seed(dir, "", 18034), "empty host rejected");
    sofb_expect(!state_offer_fresh_fetch_header_seed(dir, "127.0.0.1", 0), "port 0 rejected");

    snprintf(p, sizeof(p), "%s/bundles", dir);
    sofb_expect(mkdir(p, 0700) == 0, "mkdir bundles");
    snprintf(p, sizeof(p), "%s/bundles/block_index.bin", dir);
    sofb_expect(sofb_touch(p), "touch bundles/block_index.bin");
    sofb_expect(state_offer_fresh_fetch_header_seed(dir, "127.0.0.1", 18034),
                "existing bundles/block_index.bin short-circuits true");

    uint8_t digest[32];
    memset(digest, 0x42, sizeof(digest));
    sofb_expect(boot_consensus_bundle_marker_write(dir, baked_h, digest), "write sovereign marker");
    sofb_expect(!state_offer_fresh_may_arm_without_history(dir, NULL, baked_h), "marker blocks arm");
    sofb_expect(!state_offer_fresh_fetch_header_seed(dir, "127.0.0.1", 18034), "marker blocks seed fetch");
}

/* The 576 MB duplicate-download regression: boot_bundle_fetch lands
 * bundles/block_index.bin, boot_header_seed_import imports it into the root
 * <datadir>/block_index.bin and consumes the staged copy, and the fetch used
 * to re-download the whole artifact because it only looked under bundles/.
 * The rom_fetch dial counters prove a skip made no network attempt at all;
 * port 1 on loopback refuses immediately, so a bug that fetches fails fast
 * and shows up as a dial. */
static void sofb_test_header_seed_skip(const char *dir, int32_t baked_h)
{
    char p[512];
    snprintf(p, sizeof(p), "%s/block_index.bin", dir);

    /* A 0-byte root is not a seed: the fetch path still runs and dials. */
    FILE *fp = fopen(p, "wb");
    sofb_expect(fp != NULL, "create empty root block_index.bin");
    if (fp)
        (void)fclose(fp);
    rom_fetch_dial_count_reset_for_test();
    sofb_expect(!state_offer_fresh_fetch_header_seed(dir, "127.0.0.1", 1),
                "empty root block_index.bin does not skip the fetch");
    sofb_expect(rom_fetch_dial_count_for_test() +
                rom_fetch_dial_fail_count_for_test() > 0,
                "empty root block_index.bin still dials the peer");

    /* A non-empty root short-circuits true immediately, with no dial. */
    sofb_expect(sofb_touch(p), "touch non-empty root block_index.bin");
    rom_fetch_dial_count_reset_for_test();
    sofb_expect(state_offer_fresh_fetch_header_seed(dir, "127.0.0.1", 1),
                "non-empty root block_index.bin short-circuits true");
    sofb_expect(rom_fetch_dial_count_for_test() == 0,
                "non-empty root skip performs no successful dial");
    sofb_expect(rom_fetch_dial_fail_count_for_test() == 0,
                "non-empty root skip performs no failed dial");
    (void)unlink(p);

    /* Installed state is never re-seeded: the marker skips fail-closed
     * with no network I/O either. */
    uint8_t digest[32];
    memset(digest, 0x42, sizeof(digest));
    sofb_expect(boot_consensus_bundle_marker_write(dir, baked_h, digest),
                "write sovereign marker for header-seed skip test");
    rom_fetch_dial_count_reset_for_test();
    sofb_expect(!state_offer_fresh_fetch_header_seed(dir, "127.0.0.1", 1),
                "marker skips the header-seed fetch");
    sofb_expect(rom_fetch_dial_count_for_test() == 0,
                "marker skip performs no successful dial");
    sofb_expect(rom_fetch_dial_fail_count_for_test() == 0,
                "marker skip performs no failed dial");
    snprintf(p, sizeof(p), "%s/%s", dir,
             BOOT_CONSENSUS_BUNDLE_MARKER_NAME);
    (void)unlink(p);
}

static void sofb_test_header_seed_respawn(const char *dir, int32_t baked_h)
{
    char bdir[512], staged[512], failed[512], respawned[512], root[512], marker[512];
    snprintf(bdir, sizeof(bdir), "%s/bundles", dir);
    snprintf(staged, sizeof(staged), "%s/bundles/block_index.bin", dir);
    snprintf(failed, sizeof(failed), "%s/bundles/block_index.bin.failed", dir);
    snprintf(respawned, sizeof(respawned), "%s/bundles/block_index.bin.respawned", dir);
    snprintf(root, sizeof(root), "%s/block_index.bin", dir);
    snprintf(marker, sizeof(marker), "%s/%s", dir, BOOT_CONSENSUS_BUNDLE_MARKER_NAME);
    (void)mkdir(bdir, 0700);
    (void)unlink(staged);
    (void)unlink(failed);
    (void)unlink(respawned);
    (void)unlink(root);
    (void)unlink(marker);

    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(NULL),
                "null datadir needs no respawn");
    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(""),
                "empty datadir needs no respawn");
    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(dir),
                "absent staged seed needs no respawn");

    /* 0-byte staged seed must not trigger respawn. */
    FILE *fp = fopen(staged, "wb");
    sofb_expect(fp != NULL, "create empty staged block_index.bin");
    if (fp) (void)fclose(fp);
    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(dir),
                "empty staged seed does not trigger respawn");

    /* Non-empty staged seed without root, .failed, or .respawned triggers respawn. */
    sofb_expect(sofb_touch(staged), "touch non-empty staged block_index.bin");
    sofb_expect(state_offer_fresh_header_seed_needs_respawn(dir),
                "non-empty staged seed triggers respawn");

    /* Verify respawn hook rejects non-positive heights and is strictly one-shot. */
    state_offer_fresh_test_set_suppress_seed_respawn(true);
    sofb_expect(!state_offer_fresh_maybe_respawn_for_header_seed(dir, 0),
                "zero bundle height does not trigger respawn");
    sofb_expect(!state_offer_fresh_maybe_respawn_for_header_seed(dir, -1),
                "negative bundle height does not trigger respawn");
    sofb_expect(state_offer_fresh_maybe_respawn_for_header_seed(dir, baked_h),
                "staged seed with baked height triggers one-shot supervised respawn");
    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(dir),
                "one-shot .respawned marker prevents second respawn");
    sofb_expect(!state_offer_fresh_maybe_respawn_for_header_seed(dir, baked_h),
                "second call is refused by .respawned marker (no respawn loop)");
    (void)unlink(respawned);

    /* .failed sibling blocks respawn (never-stuck). */
    sofb_expect(sofb_touch(failed), "touch bundles/block_index.bin.failed");
    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(dir),
                "failed sibling blocks respawn");
    sofb_expect(!state_offer_fresh_maybe_respawn_for_header_seed(dir, baked_h),
                "respawn hook respects failed sibling");
    (void)unlink(failed);

    /* Opaque non-empty root block_index.bin fails closed (blocks respawn). */
    sofb_expect(sofb_touch(root), "touch root block_index.bin");
    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(dir),
                "imported root block_index.bin blocks respawn");
    (void)unlink(root);

    /* Partial pre-offer flat root (count < checkpoint) must NOT block respawn
     * or header-seed fetch; full flat root (count >= checkpoint) MUST block. */
    sofb_expect(sofb_write_flat_hdr(root, 4200u), "write partial flat root");
    sofb_expect(state_offer_fresh_header_seed_needs_respawn(dir),
                "partial flat root below checkpoint still allows respawn");
    sofb_expect(sofb_write_flat_hdr(root, (uint32_t)baked_h + 1u),
                "write full flat root at checkpoint");
    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(dir),
                "full flat root at/above checkpoint blocks respawn");
    (void)unlink(root);

    /* Sovereign marker blocks respawn. */
    uint8_t digest[32];
    memset(digest, 0x42, sizeof(digest));
    sofb_expect(boot_consensus_bundle_marker_write(dir, baked_h, digest),
                "write marker for respawn test");
    sofb_expect(!state_offer_fresh_header_seed_needs_respawn(dir),
                "sovereign marker blocks respawn");
    (void)unlink(marker);

    state_offer_fresh_test_set_suppress_seed_respawn(false);
    (void)unlink(staged);
    (void)rmdir(bdir);
}

static struct block_index *sofb_seed_header_only_rows(struct main_state *ms, int count)
{
    struct block_index *prev = NULL;
    for (int h = 0; h < count; h++) {
        struct uint256 hash;
        memset(&hash, 0, sizeof(hash));
        hash.data[0] = (uint8_t)(h & 0xFF);
        hash.data[1] = (uint8_t)((h >> 8) & 0xFF);
        hash.data[4] = 0x5F;
        struct block_index *pi =
            chainstate_insert_block_index((struct chainstate *)ms, &hash);
        if (!pi)
            return NULL;
        pi->nHeight = h;
        pi->pprev = prev;
        pi->nStatus = h == 0 ? (unsigned int)(BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA)
                             : (unsigned int)BLOCK_VALID_TREE;
        prev = pi;
    }
    return prev;
}

static void sofb_test_respawn_handoff_partial_crawl(const char *dir, int32_t baked_h)
{
    char bdir[320], respawned[360], marker[320];
    snprintf(bdir, sizeof(bdir), "%s/bundles", dir);
    snprintf(respawned, sizeof(respawned), "%s/bundles/block_index.bin.respawned", dir);
    snprintf(marker, sizeof(marker), "%s/consensus-bundle-installed.marker", dir);
    (void)mkdir(bdir, 0700);
    (void)unlink(respawned);
    (void)unlink(marker);

    struct main_state ms;
    main_state_init(&ms);
    struct block_index *top = sofb_seed_header_only_rows(&ms, 1025);
    sofb_expect(top != NULL, "seeded 1025 header-only rows");
    sofb_expect(boot_header_seed_index_verdict(&ms, true) == BOOT_HEADER_SEED_INDEX_POPULATED,
                "1025 rows still classified POPULATED");
    sofb_expect(!boot_header_seed_respawn_handoff_allows(NULL, &ms),
                "handoff refuses NULL datadir");
    sofb_expect(!boot_header_seed_respawn_handoff_allows(dir, &ms),
                "handoff refused without .respawned marker");

    sofb_expect(sofb_touch(respawned), "touch .respawned handoff marker");
    sofb_expect(boot_header_seed_respawn_handoff_allows(dir, &ms),
                "handoff allows 1025 header-only rows with .respawned marker");

    /* Any local body data above genesis blocks the handoff. */
    (void)block_index_status_fetch_or(top, (unsigned int)BLOCK_HAVE_DATA);
    sofb_expect(!boot_header_seed_respawn_handoff_allows(dir, &ms),
                "handoff refused when a row above genesis has BLOCK_HAVE_DATA");
    block_index_status_clear_bits(top, (unsigned int)BLOCK_HAVE_DATA);

    /* Sovereign install marker blocks the handoff. */
    uint8_t digest[32];
    memset(digest, 0x33, sizeof(digest));
    sofb_expect(boot_consensus_bundle_marker_write(dir, baked_h, digest),
                "write sovereign marker for handoff test");
    sofb_expect(!boot_header_seed_respawn_handoff_allows(dir, &ms),
                "handoff refused when sovereign marker exists");
    (void)unlink(marker);

    /* Active chain tip above genesis blocks the handoff. */
    sofb_expect(active_chain_move_window_tip(&ms.chain_active, top),
                "advance active tip for handoff test");
    sofb_expect(!boot_header_seed_respawn_handoff_allows(dir, &ms),
                "handoff refused when active chain tip is above genesis");
    (void)unlink(respawned);
    (void)rmdir(bdir);
    main_state_free(&ms);
}

int test_state_offer_fresh_bootstrap(void)
{
    g_sofb_fails = 0;
    const struct rom_state_checkpoint *cp = get_rom_state_checkpoint();
    sofb_expect(cp != NULL && cp->height > 0, "baked ROM checkpoint present");
    if (!cp || cp->height <= 0) return 1;

    char dir[256];
    sofb_expect(test_mkdtemp(dir, sizeof(dir), "z23_sofb_test") != NULL,
                "test_mkdtemp fresh bootstrap test dir");
    if (!dir[0]) return 1;

    sofb_test_wallet_files(dir, (int32_t)cp->height);
    sofb_test_node_db_custody(dir, (int32_t)cp->height);
    sofb_test_header_seed_skip(dir, (int32_t)cp->height);
    sofb_test_header_seed_respawn(dir, (int32_t)cp->height);
    sofb_test_respawn_handoff_partial_crawl(dir, (int32_t)cp->height);
    sofb_test_heights_and_guards(dir, (int32_t)cp->height);

    sofb_rm_tree(dir);
    if (g_sofb_fails == 0)
        printf("test_state_offer_fresh_bootstrap: all passed\n");
    return g_sofb_fails;
}
