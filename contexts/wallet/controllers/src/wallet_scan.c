/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Fast wallet block scanner. Two-pass design:
 *
 * Pass 1 — Raw byte scan (no deserialization):
 *   mmap each block file and scan for P2PKH (76a914) / P2SH (a914)
 *   script patterns. Extract the 20-byte hash, check against hash table.
 *   Record file offsets of blocks that contain wallet matches.
 *   Speed: memory bandwidth limited (~10 GB/s on modern CPUs).
 *
 * Pass 2 — Selective deserialization:
 *   Only deserialize blocks identified in pass 1.
 *   Full tx parsing for correct UTXO create/spend tracking.
 *
 * Result: skips 99.9%+ of block deserialization. */

#include "platform/time_compat.h"
#include "platform/read_mapping.h"
#include "views/format_helpers.h"
#include "controllers/wallet_scan.h"
#include "controllers/sync_controller.h"
#include "services/wallet_scan_service.h"
#include "models/block.h"
#include "models/wallet_key.h"
#include "models/wallet_tx.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "validation/chainstate.h"
#include "wallet/wallet.h"
#include "wallet/keystore.h"
#include "core/serialize.h"
#include "util/util.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include "services/scan_util.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

/* --- Pass 1: Raw byte pattern scan --- */

/* Scan context for parallel file scanning */
struct file_scan_result {
    bool has_match;
};

/* Scan a single mmap'd block file for P2PKH/P2SH patterns
 * matching our address hash table. */
static bool scan_file_raw(const uint8_t *data, size_t size,
                           const struct scan_addr_ht *ht)
{
    /* Scan for P2PKH: 76 a9 14 [20 bytes] 88 ac (25 bytes total)
     * Scan for P2SH:  a9 14 [20 bytes] 87      (23 bytes total) */
    for (size_t i = 0; i + 25 <= size; i++) {
        /* P2PKH check */
        if (data[i] == 0x76 && data[i + 1] == 0xa9 &&
            data[i + 2] == 0x14 &&
            data[i + 23] == 0x88 && data[i + 24] == 0xac) {
            if (scan_aht_has(ht, data + i + 3))
                return true;
        }
        /* P2SH check */
        if (data[i] == 0xa9 && data[i + 1] == 0x14 &&
            i + 23 <= size && data[i + 22] == 0x87) {
            if (scan_aht_has(ht, data + i + 2))
                return true;
        }
    }
    return false;
}

/* Parallel file scanner thread argument */
struct scan_thread_arg {
    const char *datadir;
    int file_num;
    const struct scan_addr_ht *ht;
    bool result;
    bool read_ok; /* the whole file was mapped and scanned */
};

static void *scan_file_thread(void *arg)
{
    struct scan_thread_arg *a = (struct scan_thread_arg *)arg;
    char path[512];
    int path_len = snprintf(path, sizeof(path), "%s/blocks/blk%05d.dat",
                            a->datadir, a->file_num);
    if (path_len < 0 || (size_t)path_len >= sizeof(path)) {
        a->result = false;
        LOG_NULL("wallet_scan", "path too long for blk%05d.dat",
                 a->file_num);
    }
    struct platform_read_mapping mapping;
    int fd = wallet_scan_block_file_map(path, &mapping);
    if (fd < 0) {
        a->result = false;
        LOG_NULL("wallet_scan", "mapping failed for blk%05d.dat",
                 a->file_num);
    }
    platform_read_mapping_advise_sequential(&mapping);

    a->result = scan_file_raw(mapping.data, mapping.size, a->ht);
    a->read_ok = true;

    platform_read_mapping_close(&mapping);
    close(fd);
    return NULL;
}

/* --- OS-S2 #4: Pass-1 file-match cache -----------------------------------
 * Pass-1 (raw byte scan of every blk*.dat) is the dominant wallet-scan cost.
 * Pass-2 REBUILDS the wallet tables from the full [0,tip] range (DELETE +
 * re-insert), so the range can NOT be truncated without losing funds. Instead
 * we cache each file's match bit keyed on (keyset fingerprint, tip height,
 * per-file size): a warm boot re-reads only files that grew/changed since the
 * last scan and reuses cached bits for the rest, turning Pass-1's disk reads
 * O(delta) while Pass-2 stays a full, correctness-preserving rebuild.
 * Only a file Pass 1 read completely caches its size: a file it could not
 * read is stored with WSCAN_FILECACHE_UNREAD, which no file size equals, so
 * the next scan reads it again. Version 1 caches stored a failed read as
 * "no match" under the file's real size and are not trusted. */
#define WSCAN_FILECACHE_KEY   "wallet_scan_pass1_filecache"
#define WSCAN_FILECACHE_MAGIC 0x57534331u   /* 'WSC1' */
#define WSCAN_FILECACHE_VER   2u
#define WSCAN_FILECACHE_UNREAD UINT64_MAX
#define WSCAN_MAX_FILES       200

struct wscan_filecache {
    uint32_t magic;
    uint32_t version;
    uint64_t keyset_fp;
    int32_t  tip_height;
    int32_t  num_files;
    uint64_t sizes[WSCAN_MAX_FILES];
    uint8_t  match[WSCAN_MAX_FILES];
};

/* FNV-1a fold over every live key/script id + counts. Any keyset change
 * (import/remove) flips the fingerprint and invalidates every cached bit,
 * because a file with no match under the old keys may match new keys. */
uint64_t wallet_scan_keyset_fp(const struct wallet *w)
{
    uint64_t fp = 1469598103934665603ULL;
    const uint64_t prime = 1099511628211ULL;
    for (size_t i = 0; i < w->keystore.num_keys; i++) {
        if (!w->keystore.keys[i].used) continue;
        const uint8_t *id = w->keystore.keys[i].keyid.id.data;
        for (int b = 0; b < 20; b++) { fp ^= id[b]; fp *= prime; }
    }
    for (size_t i = 0; i < w->keystore.num_scripts; i++) {
        if (!w->keystore.scripts[i].used) continue;
        const uint8_t *id = w->keystore.scripts[i].script_id.data;
        for (int b = 0; b < 20; b++) { fp ^= id[b]; fp *= prime; }
    }
    fp ^= (uint64_t)w->keystore.num_keys << 32;
    fp ^= (uint64_t)w->keystore.num_scripts;
    return fp;
}

bool wallet_scan_cache_valid(uint64_t cached_fp, uint64_t cur_fp,
                             int cached_tip, int cur_tip)
{
    return cached_fp == cur_fp && cur_tip >= cached_tip;
}

/* True iff `c` is a usable cache for this keyset+tip. A tip LOWER than the
 * cached one signals a reorg rewind — invalidate everything. Per-file size
 * checks (below) catch the far-more-common file-grew case. */
static bool wscan_cache_usable(const struct wscan_filecache *c,
                               uint64_t keyset_fp, int tip_height)
{
    return c->magic == WSCAN_FILECACHE_MAGIC &&
           c->version == WSCAN_FILECACHE_VER &&
           wallet_scan_cache_valid(c->keyset_fp, keyset_fp,
                                   c->tip_height, tip_height);
}

/* --- wallet_scan_blocks helpers --- */

static bool wallet_scan_args_valid(const struct node_db *ndb,
                                   const struct active_chain *chain,
                                   const struct wallet *w,
                                   const char *datadir)
{
    return ndb && ndb->open && chain && w && datadir;
}

/* Build address hash table from every live key/script id. */
static void wallet_scan_load_addr_hashes(struct scan_addr_ht *aht,
                                         const struct wallet *w)
{
    for (size_t i = 0; i < w->keystore.num_keys; i++)
        if (w->keystore.keys[i].used)
            scan_aht_insert(aht, w->keystore.keys[i].keyid.id.data);
    for (size_t i = 0; i < w->keystore.num_scripts; i++)
        if (w->keystore.scripts[i].used)
            scan_aht_insert(aht, w->keystore.scripts[i].script_id.data);
}

/* Determine which block files exist + capture their current sizes. */
static int wallet_scan_count_block_files(const char *datadir,
                                         uint64_t cur_sizes[WSCAN_MAX_FILES])
{
    int num_files = 0;
    for (int f = 0; f < WSCAN_MAX_FILES; f++) {
        char path[2080];
        int written = snprintf(path, sizeof(path),
                               "%s/blocks/blk%05d.dat", datadir, f);
        if (written < 0 || (size_t)written >= sizeof(path))
            break;
        struct stat fst;
        if (stat(path, &fst) != 0 || !S_ISREG(fst.st_mode)) break;
        cur_sizes[f] = (uint64_t)fst.st_size;
        num_files = f + 1;
    }
    return num_files;
}

/* OS-S2 #4: load the Pass-1 file-match cache. True iff a usable cache was
 * loaded into `cache` (same keyset, tip not lower); false means every file
 * falls through to a re-scan (`cache` is zeroed first, but a failed or short
 * node_db_state_get may still have partly filled it, so callers must not read
 * it when this returns false). */
static bool wallet_scan_load_filecache(struct node_db *ndb,
                                       uint64_t keyset_fp, int tip_height,
                                       struct wscan_filecache *cache)
{
    memset(cache, 0, sizeof(*cache));
    if (!ndb->open)
        return false;
    size_t got = 0;
    bool loaded = node_db_state_get(ndb, WSCAN_FILECACHE_KEY, cache,
                                    sizeof(*cache), &got);
    return loaded && got == sizeof(*cache) &&
           wscan_cache_usable(cache, keyset_fp, tip_height);
}

/* Decide per file whether the cached bit can be reused (same keyset, tip not
 * lower, size unchanged) or the file must be re-scanned. */
static int wallet_scan_apply_filecache(const struct wscan_filecache *cache,
                                       bool cache_ok, int num_files,
                                       const uint64_t *cur_sizes,
                                       bool *file_has_match, bool *need_scan)
{
    int reused = 0;
    for (int f = 0; f < num_files; f++) {
        bool can_reuse = cache_ok && f < cache->num_files &&
                         cache->sizes[f] == cur_sizes[f];
        if (can_reuse) {
            file_has_match[f] = (cache->match[f] != 0);
            reused++;
        } else {
            need_scan[f] = true;
        }
    }
    return reused;
}

/* PASS 1 batch launch: start a scan thread for each flagged file of one
 * batch of up to 8. Returns 0 on success or the pthread_create error code,
 * without joining, so the caller can log before it joins. */
static int wallet_scan_pass1_launch(const char *datadir, int base, int n,
                                    const struct scan_addr_ht *aht,
                                    const bool *need_scan,
                                    struct scan_thread_arg *args,
                                    pthread_t *threads, bool *launched)
{
    for (int i = 0; i < n; i++) {
        if (!need_scan[base + i])
            continue;
        args[i].datadir = datadir;
        args[i].file_num = base + i;
        args[i].ht = aht;
        args[i].result = false;
        args[i].read_ok = false;
        /* raw-pthread-ok: short-burst-joined-immediately */
        int rc = pthread_create(&threads[i], NULL,
                                scan_file_thread, &args[i]);
        if (rc != 0)
            return rc;
        launched[i] = true;
    }
    return 0;
}

/* Join every thread of the batch that was launched. */
static void wallet_scan_pass1_join_launched(int n, pthread_t *threads,
                                            const bool *launched)
{
    for (int j = 0; j < n; j++)
        if (launched[j]) pthread_join(threads[j], NULL);
}

/* Join each launched thread of the batch and record its match result.
 * `unread` enters as the need-scan flags; a file whose scan read it
 * completely is cleared, so on return it marks the files Pass 1 could not
 * read. */
static void wallet_scan_pass1_collect(int base, int n,
                                      const struct scan_thread_arg *args,
                                      pthread_t *threads,
                                      const bool *launched,
                                      bool *file_has_match, bool *unread)
{
    for (int i = 0; i < n; i++) {
        if (!launched[i])
            continue;
        pthread_join(threads[i], NULL);
        file_has_match[base + i] = args[i].result;
        unread[base + i] = !args[i].read_ok;
    }
}

/* Run Pass 1 over every file flagged in `unread` (the need-scan flags), in
 * batches of up to 8 threads. On return `unread` marks the files that could
 * not be read. Returns 0, or -1 (logged) when a scan thread could not start. */
static int wallet_scan_pass1_run(const char *datadir, int num_files,
                                 const struct scan_addr_ht *aht,
                                 bool *file_has_match, bool *unread)
{
    const int batch = 8;
    for (int base = 0; base < num_files; base += batch) {
        int n = num_files - base;
        if (n > batch) n = batch;

        struct scan_thread_arg args[8];
        pthread_t threads[8];
        bool launched[8] = { false };

        if (wallet_scan_pass1_launch(datadir, base, n, aht, unread,
                                     args, threads, launched) != 0) {
            LOG_WARN("wallet_scan",
                     "wallet_scan: failed to start pass-1 scan thread");
            wallet_scan_pass1_join_launched(n, threads, launched);
            return -1; // raw-return-ok:logged-above
        }
        wallet_scan_pass1_collect(base, n, args, threads, launched,
                                  file_has_match, unread);
    }
    return 0;
}

/* Why one height of the range cannot be covered by the Pass-1 file results:
 * no body, a block file Pass 1 did not count or could not read, or a data
 * position at or past the end of that file. NONE when Pass 1 read the
 * block's whole file. `unread` may be NULL only when num_files is 0. */
static enum wallet_scan_hole_kind wallet_scan_pass1_hole(
    const struct block_index *pi, int num_files, const uint64_t *cur_sizes,
    const bool *unread)
{
    if (!wallet_scan_height_has_data(pi))
        return WALLET_SCAN_HOLE_NO_BODY;
    if (pi->nFile < 0 || pi->nFile >= num_files || unread[pi->nFile])
        return WALLET_SCAN_HOLE_NO_FILE;
    if ((uint64_t)pi->nDataPos >= cur_sizes[pi->nFile])
        return WALLET_SCAN_HOLE_BEYOND_FILE;
    return WALLET_SCAN_HOLE_NONE;
}

/* After Pass 1 and before any row is deleted: every height of the range must
 * lie inside a block file Pass 1 read completely (or reused from a cache of
 * such a read). Otherwise a "no match" for that file says nothing about the
 * block, and an empty or partial replace would drop rows. Fills `cov` with
 * the count and the first such height and logs one WARN for the first. */
static bool wallet_scan_pass1_covered(const struct active_chain *chain,
                                      int start_height, int end_height,
                                      int num_files, const uint64_t *cur_sizes,
                                      const bool *unread,
                                      struct wallet_scan_coverage *cov)
{
    int64_t holes = 0;
    int first_file = -1;
    enum wallet_scan_hole_kind first_kind = WALLET_SCAN_HOLE_NONE;
    for (int h = start_height; h <= end_height; h++) {
        const struct block_index *pi = active_chain_at(chain, h);
        enum wallet_scan_hole_kind kind =
            wallet_scan_pass1_hole(pi, num_files, cur_sizes, unread);
        if (kind == WALLET_SCAN_HOLE_NONE)
            continue;
        if (holes++ == 0) {
            cov->first_missing = h;
            first_file = pi ? pi->nFile : -1;
            first_kind = kind;
        }
    }
    if (holes == 0)
        return true;
    cov->blocks_missing = holes;
    LOG_WARN("wallet_scan",
             "wallet_scan: height %d (block file %d) %s, %lld unreadable of "
             "heights %d..%d (%d block files counted); scan refused, wallet "
             "rows kept", cov->first_missing, first_file,
             wallet_scan_hole_text(first_kind), (long long)holes,
             start_height, end_height, num_files);
    return false;
}

/* Persist the refreshed cache for the next boot. Returns the
 * node_db_state_set result (true when there is no open db to persist to,
 * matching the original skip), so the caller can log a persist failure. */
static bool wallet_scan_persist_filecache(struct node_db *ndb,
                                          uint64_t keyset_fp, int tip_height,
                                          int num_files,
                                          const uint64_t *cur_sizes,
                                          const bool *file_has_match,
                                          const bool *unread)
{
    if (!ndb->open)
        return true;
    struct wscan_filecache nc;
    memset(&nc, 0, sizeof(nc));
    nc.magic = WSCAN_FILECACHE_MAGIC;
    nc.version = WSCAN_FILECACHE_VER;
    nc.keyset_fp = keyset_fp;
    nc.tip_height = tip_height;
    nc.num_files = num_files;
    for (int f = 0; f < num_files && f < WSCAN_MAX_FILES; f++) {
        nc.sizes[f] = unread[f] ? WSCAN_FILECACHE_UNREAD : cur_sizes[f];
        nc.match[f] = file_has_match[f] ? 1u : 0u;
    }
    return node_db_state_set(ndb, WSCAN_FILECACHE_KEY, &nc, sizeof(nc));
}

static int wallet_scan_count_matched(const bool *file_has_match, int num_files)
{
    int matched_files = 0;
    for (int i = 0; i < num_files; i++)
        if (file_has_match[i]) matched_files++;
    return matched_files;
}

enum wallet_birthday_state wallet_birthday_check(
    struct node_db *ndb, const struct active_chain *chain, int *floor)
{
    int64_t birthday = 0;
    uint8_t hash[32];
    *floor = 0;
    if (!db_wallet_birthday_get(ndb, &birthday, hash))
        return WALLET_BIRTHDAY_NONE;
    if (birthday <= WALLET_BIRTHDAY_MARGIN || birthday > INT_MAX)
        return WALLET_BIRTHDAY_CHANGED;
    int at = (int)birthday - WALLET_BIRTHDAY_MARGIN;
    if (chain && active_chain_tip(chain) && active_chain_height(chain) < at) {
        *floor = at;
        return WALLET_BIRTHDAY_AHEAD;
    }
    const struct block_index *bi = chain ? active_chain_at(chain, at) : NULL;
    if (!bi || !bi->phashBlock || bi->nHeight != at) {
        *floor = at;
        return WALLET_BIRTHDAY_UNAVAILABLE;
    }
    if (memcmp(bi->phashBlock->data, hash, sizeof(hash)) != 0)
        return WALLET_BIRTHDAY_CHANGED;
    *floor = at;
    return WALLET_BIRTHDAY_VALID;
}

/* Called with chain->write_lock held; no locks or I/O may run here. */
static bool birthday_floor_matches_locked(struct active_chain *chain,
                                          const struct block_index *reached,
                                          int threshold, bool stored,
                                          const uint8_t hash[32], bool *current, bool *available)
{
    struct block_index **slots = chain->chain;
    *available = true;
    *current = slots && reached->nHeight <= chain->height &&
        reached->nHeight < chain->capacity && slots[reached->nHeight] == reached;
    if (!*current || !stored || threshold < 0 || threshold > chain->height ||
        threshold >= chain->capacity)
        return false;
    struct block_index *floor = slots[threshold];
    *available = floor && floor->phashBlock && floor->nHeight == threshold;
    return *available && memcmp(floor->phashBlock->data, hash, 32) == 0;
}

static void birthday_update_locked(struct wallet *w, int threshold, bool current, bool matches)
{
    if (current && w->scan_retry.pending && w->initial_scan_floor == threshold &&
        strcmp(w->scan_retry.blocker, WALLET_BIRTHDAY_PENDING) == 0) {
        if (matches) {
            w->scan_retry.from = threshold;
            snprintf(w->scan_retry.blocker, sizeof(w->scan_retry.blocker),
                     "%s", WALLET_BIRTHDAY_SCAN_PENDING);
        } else {
            w->initial_scan_floor = 0;
            snprintf(w->scan_retry.blocker, sizeof(w->scan_retry.blocker),
                     "%s", WALLET_BIRTHDAY_CHANGED_BLOCKER);
        }
    }
}

void wallet_birthday_reconcile(struct wallet *w, struct node_db *ndb,
                               struct active_chain *chain,
                               const struct block_index *reached)
{
    zcl_mutex_lock(&w->cs);
    bool pending = w->scan_retry.pending &&
        strcmp(w->scan_retry.blocker, WALLET_BIRTHDAY_PENDING) == 0;
    int threshold = w->initial_scan_floor;
    zcl_mutex_unlock(&w->cs);
    if (!pending || !chain || !reached || reached->nHeight < 0 ||
        reached->nHeight < threshold || active_chain_height(chain) < threshold)
        return;
    int64_t birthday = 0;
    uint8_t hash[32] = {0};
    bool stored = db_wallet_birthday_get(ndb, &birthday, hash) &&
        birthday > WALLET_BIRTHDAY_MARGIN && birthday <= INT_MAX &&
        birthday - WALLET_BIRTHDAY_MARGIN == threshold;
    zcl_mutex_lock(&w->cs);
    zcl_mutex_lock(&chain->write_lock);
    bool current = false, available = false;
    bool matches = birthday_floor_matches_locked(chain, reached, threshold,
                                                  stored, hash, &current, &available);
    if (available) birthday_update_locked(w, threshold, current, matches);
    zcl_mutex_unlock(&chain->write_lock);
    zcl_mutex_unlock(&w->cs);
}

void wallet_scan_refusal_text(const char *command,
                              const struct wallet_scan_coverage *coverage,
                              char *out, size_t cap)
{
    if (!out || cap == 0)
        return;
    if (!command)
        command = "the wallet scan";
    if (!coverage) {
        snprintf(out, cap, "%s refused: block coverage unknown; wallet rows "
                 "were kept unchanged.", command);
        return;
    }
    snprintf(out, cap,
             "%s refused: this node holds no readable block data for %lld of the "
             "blocks at heights %d..%d (first missing height %d), so a scan "
             "would replace the wallet rows with an incomplete result. The "
             "wallet rows (wallet_utxos, wallet_transactions) were kept "
             "unchanged. " WALLET_SCAN_MISSING_DATA_WAY_OUT " Run %s again "
             "once they are present; rescanblockchain reports which blocks "
             "of a range this node can read.",
             command, (long long)coverage->blocks_missing,
             coverage->start_height, coverage->end_height,
             coverage->first_missing, command);
}

bool wallet_scan_tip_for_replace(const struct active_chain *chain,
                                 const char *command, int *tip,
                                 char *out, size_t cap)
{
    *tip = chain ? active_chain_height(chain) : -1;
    if (*tip >= 0)
        return true;
    if (out && cap > 0)
        snprintf(out, cap, "%s refused: the active chain has no tip yet, so "
                 "a scan would replace the wallet rows with an empty result. "
                 "The wallet rows (wallet_utxos, wallet_transactions) were "
                 "kept unchanged. Run %s again once the node has loaded its "
                 "chain.", command ? command : "the wallet scan",
                 command ? command : "it");
    return false;
}

/* The coverage guard: true when every height of the range holds a block
 * body. Runs before Pass 1 and before any row is deleted. */
static bool wallet_scan_guard_range(const struct active_chain *chain,
                                    int start_height, int end_height,
                                    struct wallet_scan_coverage *cov)
{
    if (wallet_scan_range_coverage(chain, start_height, end_height, cov))
        return true;
    LOG_WARN("wallet_scan",
             "wallet_scan: %lld of heights %d..%d have no block body (first "
             "%d); scan refused, wallet rows kept",
             (long long)cov->blocks_missing, start_height, end_height,
             cov->first_missing);
    return false;
}

/* The caller's coverage record, or `local` when it passed none, set to the
 * range with nothing counted missing yet. */
static struct wallet_scan_coverage *wallet_scan_coverage_reset(
    struct wallet_scan_coverage *coverage, struct wallet_scan_coverage *local,
    int start_height, int end_height)
{
    struct wallet_scan_coverage *cov = coverage ? coverage : local;
    *cov = (struct wallet_scan_coverage){
        .start_height = start_height, .end_height = end_height,
        .blocks_missing = 0, .first_missing = -1,
    };
    return cov;
}

/* Pass 2 behind a second look at the range: Pass 1 can run for minutes, and
 * a zero-match result writes without walking a height, so the guard runs
 * again right before Pass 2 may replace the rows. */
static int wallet_scan_pass2_guarded(struct node_db *ndb,
                                     const struct active_chain *chain,
                                     const char *datadir,
                                     int start_height, int end_height,
                                     const struct scan_addr_ht *aht,
                                     const bool *file_has_match,
                                     int num_files, int matched_files,
                                     const struct timespec *ts_start,
                                     const struct timespec *ts_p1,
                                     struct wallet_scan_coverage *cov,
                                     struct wallet *w)
{
    if (!wallet_scan_guard_range(chain, start_height, end_height, cov))
        return WALLET_SCAN_REFUSED_MISSING_DATA;
    return wallet_scan_pass2_execute_with_wallet(ndb, chain, datadir,
                                     start_height, end_height,
                                     aht, file_has_match, num_files,
                                     matched_files, ts_start, ts_p1, cov, w);
}

/* True when wallet_utxos or wallet_transactions holds at least one row, read
 * through the model helpers. Rows can exist with no key the scan loads: a
 * shielded spend saves a wallet_transactions row, importaddress seeds
 * watch-only rows. */
static bool wallet_scan_rows_present(struct node_db *ndb)
{
    if (db_wallet_tx_count(ndb) != 0)
        return true;
    struct db_wallet_utxo one;
    memset(&one, 0, sizeof(one));
    int n = db_wallet_utxo_list_all(ndb, &one, 1);
    if (n > 0)
        db_wallet_utxo_free(&one);
    return n != 0;
}

/* The no-keys path: nothing to match, so no block is read and the replace
 * writes an empty result. When there is anything to lose (a watch-only
 * address, whose ids the scan does not load, or any existing wallet row) the
 * empty replace passes the same coverage guard first. */
static int wallet_scan_zero_keys(struct node_db *ndb,
                                 const struct active_chain *chain,
                                 struct wallet *w, const char *datadir,
                                 int start_height, int end_height,
                                 const struct scan_addr_ht *aht,
                                 struct wallet_scan_coverage *cov)
{
    printf("wallet_scan: no wallet keys, skipping block scan\n");
    bool guarded = w->keystore.num_watching > 0 ||
                   wallet_scan_rows_present(ndb);
    if (guarded &&
        !wallet_scan_guard_range(chain, start_height, end_height, cov))
        return WALLET_SCAN_REFUSED_MISSING_DATA;
    return wallet_scan_pass2_execute_with_wallet(ndb, chain, datadir,
                                     start_height, end_height,
                                     aht, NULL, 0, 0, NULL, NULL, cov, w);
}

/* A z-only wallet (Sapling keys, no transparent address): Pass 1 has no
 * script pattern to match, but the durable Sapling store must parse every
 * height of the range, so the scan goes straight to Pass 2 with every
 * block file a candidate. */
static int wallet_scan_zonly(struct node_db *ndb,
                             const struct active_chain *chain,
                             struct wallet *w, const char *datadir,
                             int start_height, int end_height,
                             const struct scan_addr_ht *aht,
                             struct wallet_scan_coverage *cov)
{
    if (!wallet_scan_guard_range(chain, start_height, end_height, cov))
        return WALLET_SCAN_REFUSED_MISSING_DATA;
    uint64_t cur_sizes[WSCAN_MAX_FILES];
    int num_files = wallet_scan_count_block_files(datadir, cur_sizes);
    printf("wallet_scan: Sapling-only scan over %d block files\n", num_files);
    fflush(stdout);
    struct timespec ts_start, ts_p1;
    platform_time_monotonic_timespec(&ts_start);
    ts_p1 = ts_start;
    return wallet_scan_pass2_execute_with_wallet(ndb, chain, datadir,
                                     start_height, end_height,
                                     aht, NULL, num_files, num_files,
                                     &ts_start, &ts_p1, cov, w);
}

static int wallet_scan_without_transparent_keys(struct node_db *ndb,
    const struct active_chain *chain, struct wallet *w, const char *datadir,
    int start_height, int end_height, const struct scan_addr_ht *aht,
    struct wallet_scan_coverage *cov)
{
    zcl_mutex_lock(&w->sapling_keys.cs);
    bool has_sapling = w->sapling_keys.num_keys != 0;
    zcl_mutex_unlock(&w->sapling_keys.cs);
    if (has_sapling)
        return wallet_scan_zonly(ndb, chain, w, datadir, start_height,
                                 end_height, aht, cov);
    return wallet_scan_zero_keys(ndb, chain, w, datadir, start_height,
                                 end_height, aht, cov);
}

/* --- Main entry point --- */
int wallet_scan_blocks(struct node_db *ndb,
                       const struct active_chain *chain,
                       struct wallet *w,
                       const char *datadir,
                       int start_height,
                       int end_height)
{
    return wallet_scan_blocks_checked(ndb, chain, w, datadir,
                                      start_height, end_height, NULL);
}

int wallet_scan_blocks_checked(struct node_db *ndb,
                               const struct active_chain *chain,
                               struct wallet *w,
                               const char *datadir,
                               int start_height,
                               int end_height,
                               struct wallet_scan_coverage *coverage)
{
    struct wallet_scan_coverage local_cov;
    struct wallet_scan_coverage *cov =
        wallet_scan_coverage_reset(coverage, &local_cov,
                                   start_height, end_height);
    if (!wallet_scan_args_valid(ndb, chain, w, datadir))
        LOG_ERR("wallet_scan", "scan_blocks: invalid args (ndb=%p chain=%p w=%p datadir=%p)",
                (void *)ndb, (void *)chain, (void *)w, (void *)datadir);

    /* blk files live under GetDataDir(true) — the NET-SPECIFIC datadir
     * (<base>/regtest on regtest/testnet; ==base on mainnet, same
     * convention as reducer_ingest_service.c body persist). Boot/rescan
     * callers pass the BASE datadir, so on a subdir net the file glob
     * below finds 0 files and the wallet comes up believing it has no
     * UTXOs. Resolve the canonical dir; byte-identical on mainnet. */
    char net_dir[2048];
    GetDataDir(true, net_dir, sizeof(net_dir));
    if (net_dir[0])
        datadir = net_dir;

    /* range fast-path. Empty range = nothing to do. */
    if (start_height > end_height) {
        printf("wallet_scan: range empty (start=%d > end=%d), %s\n",
               start_height, end_height,
               start_height <= 0 ? "replacing with empty result"
                                 : "nothing to scan, existing rows kept");
        return wallet_scan_pass2_execute_with_wallet(ndb, chain, datadir,
                                         start_height, end_height,
                                         NULL, NULL, 0, 0, NULL, NULL, cov,
                                         w);
    }

    struct timespec ts_start, ts_p1;
    platform_time_monotonic_timespec(&ts_start);

    /* Build address hash table */
    struct scan_addr_ht aht;
    scan_aht_init(&aht);
    wallet_scan_load_addr_hashes(&aht, w);

    printf("wallet_scan: %d address hashes loaded\n", aht.count);
    fflush(stdout);

    /* zero-keys fast-path. Without any keys to
     * match, the parallel raw scan would read every block file
     * looking for hashes that aren't in the set — minutes of
     * pointless disk I/O. A wallet holding Sapling keys still scans:
     * the durable Sapling store parses every height. */
    if (aht.count == 0) {
        int result = wallet_scan_without_transparent_keys(ndb, chain, w,
            datadir, start_height, end_height, &aht, cov);
        scan_aht_free(&aht);
        return result;
    }

    /* Coverage guard, before any block file is read or any row deleted. The
     * guard and Pass 2 read the same `chain` over the same fixed range; a
     * tip that advances past end_height does not change it, and Pass 2
     * refuses on any height that has lost its body since. */
    if (!wallet_scan_guard_range(chain, start_height, end_height, cov)) {
        scan_aht_free(&aht);
        return WALLET_SCAN_REFUSED_MISSING_DATA;
    }

    /* Determine which block files exist + capture their current sizes. */
    uint64_t cur_sizes[WSCAN_MAX_FILES];
    int num_files = wallet_scan_count_block_files(datadir, cur_sizes);
    printf("wallet_scan: %d block files to scan\n", num_files);
    fflush(stdout);

    /* No block file at all over a non-empty range: every height is a hole.
     * Refuse here, before an empty Pass-1 result can reach the replace. */
    if (num_files == 0 &&
        !wallet_scan_pass1_covered(chain, start_height, end_height,
                                   0, cur_sizes, NULL, cov)) {
        scan_aht_free(&aht);
        return WALLET_SCAN_REFUSED_MISSING_DATA;
    }

    /* OS-S2 #4: load the Pass-1 file-match cache; decide per file whether the
     * cached bit can be reused (same keyset, tip not lower, size unchanged) or
     * the file must be re-scanned. */
    uint64_t keyset_fp = wallet_scan_keyset_fp(w);
    int tip_height = active_chain_height(chain);
    struct wscan_filecache cache;
    bool cache_ok = wallet_scan_load_filecache(ndb, keyset_fp, tip_height,
                                               &cache);

    /* ========== PASS 1: Parallel raw byte scan (delta files only) ======= */
    printf("wallet_scan: pass 1 — parallel raw byte scan...\n");
    fflush(stdout);

    /* need_scan marks the files Pass 1 must read; after the run it marks
     * the files it could not read. */
    bool *file_has_match = zcl_calloc((size_t)num_files, sizeof(bool), "wallet scan file match");
    bool *need_scan = zcl_calloc((size_t)num_files, sizeof(bool), "wallet scan need");
    if (!file_has_match || !need_scan) {
        /* zcl_calloc already logged the OOM; release the address hash table
         * and fail the scan rather than dereferencing NULL at the join loop. */
        scan_aht_free(&aht);
        free(file_has_match);
        free(need_scan);
        return -1; /* raw-return-ok:zcl_calloc-logged */
    }
    int reused = wallet_scan_apply_filecache(&cache, cache_ok, num_files,
                                             cur_sizes, file_has_match,
                                             need_scan);
    printf("wallet_scan: pass 1 — reusing %d/%d cached file results, "
           "scanning %d\n", reused, num_files, num_files - reused);
    fflush(stdout);

    if (wallet_scan_pass1_run(datadir, num_files, &aht, file_has_match,
                              need_scan) != 0) {
        scan_aht_free(&aht);
        free(file_has_match);
        free(need_scan);
        return -1; // raw-return-ok:logged-in-wallet_scan_pass1_run
    }

    /* Persist the refreshed cache for the next boot. */
    if (!wallet_scan_persist_filecache(ndb, keyset_fp, tip_height, num_files,
                                       cur_sizes, file_has_match, need_scan))
        LOG_WARN("wallet_scan", "wallet_scan: pass-1 filecache persist failed");

    /* A height whose file Pass 1 did not read completely is a hole: its "no
     * match" says nothing. Refuse before any row is deleted. */
    bool covered = wallet_scan_pass1_covered(chain, start_height, end_height,
                                             num_files, cur_sizes, need_scan,
                                             cov);
    free(need_scan);
    if (!covered) {
        scan_aht_free(&aht);
        free(file_has_match);
        return WALLET_SCAN_REFUSED_MISSING_DATA;
    }

    platform_time_monotonic_timespec(&ts_p1);
    double p1_ms = (double)(ts_p1.tv_sec - ts_start.tv_sec) * 1000.0 +
                   (double)(ts_p1.tv_nsec - ts_start.tv_nsec) / 1e6;

    int matched_files = wallet_scan_count_matched(file_has_match, num_files);

    printf("wallet_scan: pass 1 done in %.1f ms — %d/%d files contain wallet data\n",
           p1_ms, matched_files, num_files);
    fflush(stdout);

    if (matched_files == 0) {
        printf("wallet_scan: no wallet transactions found\n");
    }

    /* ========== PASS 2: Selective block deserialization ========== */
    printf("wallet_scan: pass 2 — deserializing blocks in %d matched files...\n",
           matched_files);
    fflush(stdout);

    /* Pass 2 — the selective-deserialize loop, balance compute, and the
     * SQLite result-write transaction — is a Service. The Controller owns the
     * address hash table and the Pass-1 match array; it hands them to the
     * Service by const reference and frees them afterward. */
    int found = wallet_scan_pass2_guarded(ndb, chain, datadir,
                                          start_height, end_height,
                                          &aht, file_has_match, num_files,
                                          matched_files, &ts_start, &ts_p1,
                                          cov, w);

    /* Cleanup */
    scan_aht_free(&aht);
    free(file_has_match);

    return found;
}
