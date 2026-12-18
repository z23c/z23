/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Block-file scan: parse blk*.dat, mark BLOCK_HAVE_DATA, propagate
 * nChainTx/nChainWork, and recompute the block index from genesis.
 *
 * Part of the boot composition root (engine/composition/src/), extracted from
 * boot_index.c. Owns the on-disk block-file scan cluster: it parses
 * ZClassic block headers out of the raw blk*.dat files (in parallel) and
 * drives the passes that mark BLOCK_HAVE_DATA, resolve orphan pprev links
 * from disk, and propagate cumulative chain metadata so
 * find_most_work_chain can pick the best tip. It owns the block-file magic
 * and header-read-size macros; the parsed-metadata structs and the apply
 * half are boot_block_index_apply.c. None are shared with the
 * reindex/rebuild core in boot_index.c.
 *
 * Consensus-adjacent: touches the block-index load surface. Moved
 * byte-identically from boot_index.c — no logic change. */
#include "platform/socket_compat.h"
#include "services/research_block_size.h"
#include "config/boot_internal.h"
#include "boot_block_file_scan_internal.h"
#include "platform/time_compat.h"
#include "platform/logical_cpu.h"
#include "platform/positioned_file.h"
#include "platform/read_mapping.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/pow.h"
#include "validation/chainstate.h"
#include "primitives/block.h"
#include "core/serialize.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"
#include "util/storage_pacing.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <limits.h>
#ifndef _WIN32
#include <sys/stat.h>
#endif
/* Compatibility for callers that do not supply chain parameters. */
static const uint8_t scan_default_magic[4] = {0x24, 0xe9, 0x27, 0x64};
/* Max bytes to read from a block for header parsing + tx count.
 * ZClassic header = 140 fixed + ~1347 equihash solution = ~1487 bytes.
 * 1600 gives margin for the compact_size tx count after the header. */
#define BLOCK_HEADER_READ_SIZE 1600
/* ── scan_block_files_mark_data helpers ──────────────────────── */
/* The parsed-metadata structs (boot_scan_block_meta, boot_scan_file_result,
 * boot_scan_apply_counts) and the APPLY half — create_block_index_fast and
 * scan_apply_one_file — live in engine/composition/src/boot_block_index_apply.c
 * (declared in boot_block_file_scan_internal.h). */
/* recompute_index_from_genesis and resolve_orphan_pprev_from_disk —
 * the genesis-rooted ancestry repair passes this scan runs after every
 * block is in the map — live in engine/composition/src/boot_block_index_ancestry.c
 * (declared in config/boot_internal.h). */
static uint32_t scan_read_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static long scan_find_next_magic(const uint8_t *data, long start, long size,
                                 const uint8_t magic[4])
{
    for (long pos = start; pos + 8 + 140 <= size; pos++) {
        if (!memcmp(data + pos, magic, 4)) return pos;
    }
    return -1;
}
static bool scan_file_append_meta(struct boot_scan_file_result *r,
                                  const struct boot_scan_block_meta *meta)
{
    if (r->count == r->cap) {
        size_t new_cap = r->cap ? r->cap * 2 : 4096;
        struct boot_scan_block_meta *tmp = zcl_realloc(
            r->blocks, new_cap * sizeof(*r->blocks),
            "boot.index.scan_file_blocks");
        if (!tmp)
            return false;
        r->blocks = tmp;
        r->cap = new_cap;
    }
    r->blocks[r->count++] = *meta;
    return true;
}
/* True when a block file's identity and timestamps are unchanged across the
 * scan: the same nine snapshot fields the single inline comparison checked. */
static bool scan_snapshot_stable(
    const struct platform_positioned_file_snapshot *before,
    const struct platform_positioned_file_snapshot *after)
{
    return before->size == after->size &&
           before->modified_seconds == after->modified_seconds &&
           before->modified_nanoseconds == after->modified_nanoseconds &&
           before->changed_seconds == after->changed_seconds &&
           before->changed_nanoseconds == after->changed_nanoseconds &&
           before->volume == after->volume &&
           before->file_low == after->file_low &&
           before->file_high == after->file_high;
}
/* Deserialize one block header at `pos` and fill `meta`. Returns false only
 * when the header itself fails to deserialize (the caller's corrupt-block
 * path); a missing or absurd tx count is clamped here exactly as before. */
static bool scan_decode_block_meta(const struct boot_scan_file_result *r,
                                   const uint8_t *data, long pos,
                                   uint32_t blk_size,
                                   struct boot_scan_block_meta *meta)
{
    size_t read_sz = (blk_size < BLOCK_HEADER_READ_SIZE)
                         ? blk_size
                         : BLOCK_HEADER_READ_SIZE;
    struct block_header bhdr;
    block_header_init(&bhdr);
    struct byte_stream bs;
    stream_init_from_data(&bs, data + pos + 8, read_sz);
    if (!block_header_deserialize(&bhdr, &bs))
        return false;
    uint64_t num_tx = 0;
    if (!stream_read_compact_size(&bs, &num_tx) || num_tx == 0)
        num_tx = 1;
    if (num_tx > 100000) {
        fprintf(stderr, "scan: suspicious num_tx=%llu at file %d pos %ld, "
                "clamping to 1\n", (unsigned long long)num_tx,
                r->file_idx, pos);
        num_tx = 1;
    }
    memset(meta, 0, sizeof(*meta));
    block_header_get_hash(&bhdr, &meta->hash);
    meta->hashPrevBlock = bhdr.hashPrevBlock;
    meta->hashMerkleRoot = bhdr.hashMerkleRoot;
    meta->hashFinalSaplingRoot = bhdr.hashFinalSaplingRoot;
    meta->nNonce = bhdr.nNonce;
    meta->nVersion = bhdr.nVersion;
    meta->nTime = bhdr.nTime;
    meta->nBits = bhdr.nBits;
    meta->nTx = (unsigned int)num_tx;
    meta->nDataPos = (unsigned int)(pos + 8);
    return true;
}
static enum research_block_size_verdict scan_research_body_size(
    const uint8_t *data, size_t len)
{
    struct byte_stream body;
    stream_init_from_data(&body, data, len);
    struct block block;
    block_init(&block);
    bool parsed = block_deserialize(&block, &body) && !stream_remaining(&body);
    enum research_block_size_verdict verdict = parsed
        ? research_block_size_check_ceiling(chain_params_get(), &block)
        : RESEARCH_BLOCK_SIZE_UNAVAILABLE;
    block_free(&block);
    return verdict;
}

#ifdef ZCL_TESTING
int boot_block_scan_test_research_size(const uint8_t *data, size_t len)
{
    return (int)scan_research_body_size(data, len);
}
#endif

/* Walk the mapped block file front-to-back, appending one metadata record
 * per well-formed block. Returns false only when an append allocation
 * failed (an incomplete parse), matching the old `complete` flag. */
static bool scan_walk_file_blocks(struct boot_scan_file_result *r,
                                  const uint8_t *data, const uint8_t magic[4])
{
    bool complete = true;
    int consec_errors = 0;
    long pos = 0;
    while (pos + 8 + 140 <= r->file_size) {
        uint32_t blk_size = scan_read_u32_le(data + pos + 4);
        if (memcmp(data + pos, magic, 4)) {
            long next = scan_find_next_magic(data, pos + 1, r->file_size, magic);
            if (next < 0)
                break;
            pos = next;
            r->skipped++;
            continue;
        }
        if (blk_size < 140 || blk_size > 2000000 ||
            pos + 8 + (long)blk_size > r->file_size) {
            pos += 8;
            continue;
        }
        if (chain_research_profile_current()) {
            enum research_block_size_verdict verdict =
                scan_research_body_size(data + pos + 8, blk_size);
            if (verdict == RESEARCH_BLOCK_SIZE_UNAVAILABLE) return false;
            if (verdict == RESEARCH_BLOCK_SIZE_EXCEEDED) {
                pos += 8 + (long)blk_size;
                r->skipped++;
                continue;
            }
        }
        struct boot_scan_block_meta meta;
        if (!scan_decode_block_meta(r, data, pos, blk_size, &meta)) {
            consec_errors++;
            r->corrupt++;
            if (consec_errors > 20) {
                fprintf(stderr, "scan: %d consecutive corrupt blocks in "
                        "blk%05d.dat at pos %ld — aborting file\n",
                        consec_errors, r->file_idx, pos);
                break;
            }
            pos += 8 + (long)blk_size;
            continue;
        }
        consec_errors = 0;
        if (!scan_file_append_meta(r, &meta)) {
            fprintf(stderr, "scan: out of memory while parsing %s at pos %ld\n",
                    r->path, pos);
            complete = false;
            break;
        }
        pos += 8 + (long)blk_size;
    }
    return complete;
}
static void scan_parse_one_file(struct boot_scan_file_result *r, const uint8_t magic[4])
{
    r->ok = false;
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before;
    struct platform_positioned_file_snapshot after;
    struct platform_read_mapping mapping;
    platform_positioned_file_init(&file);
    platform_read_mapping_init(&mapping);
    if (!platform_positioned_file_open(&file, r->path)) {
        fprintf(stderr, "scan: cannot open %s: %s\n", r->path, strerror(errno));
        return;
    }
    if (!platform_positioned_file_snapshot(&file, &before) ||
        before.size == 0) {
        platform_positioned_file_close(&file);
        r->ok = true;
        return;
    }
    if (before.size > (uint64_t)LONG_MAX || before.size > (uint64_t)SIZE_MAX) {
        fprintf(stderr, "scan: block file too large for this build: %s\n",
                r->path);
        platform_positioned_file_close(&file);
        return;
    }
    r->file_size = (long)before.size;
    /* This scan walks the whole blk*.dat front-to-back (the `pos` cursor
     * below only ever advances) during boot index rebuild / import — tell
     * the kernel to read ahead aggressively instead of caching for random
     * access. Advisory only: a denied/unsupported call just forgoes the
     * readahead hint, never fails the scan. */
    if (!platform_read_mapping_open_positioned(
            &mapping, &file, (size_t)before.size)) {
        fprintf(stderr, "scan: read mapping failed for %s: %s\n",
                r->path, strerror(errno));
        platform_positioned_file_close(&file);
        return;
    }
    platform_read_mapping_advise_sequential(&mapping);
    bool complete = scan_walk_file_blocks(r, mapping.data, magic);
    bool stable = platform_positioned_file_snapshot(&file, &after) &&
                  scan_snapshot_stable(&before, &after);
    platform_read_mapping_close(&mapping);
    platform_positioned_file_close(&file);
    if (!stable)
        fprintf(stderr, "scan: block file changed during scan: %s\n", r->path);
    r->ok = complete && stable;
}
struct boot_scan_parallel_ctx {
    struct boot_scan_file_result *files;
    int nfiles;
    const uint8_t *magic;
    _Atomic int next;
};
static void *scan_parse_worker(void *arg)
{
    struct boot_scan_parallel_ctx *ctx = arg;
    for (;;) {
        int i = atomic_fetch_add(&ctx->next, 1);
        if (i >= ctx->nfiles)
            break;
        scan_parse_one_file(&ctx->files[i], ctx->magic);
    }
    return NULL;
}
static long scan_worker_override(void)
{
    const char *override = getenv("ZCL_BLOCK_SCAN_WORKERS");
    if (override && override[0] >= '0' && override[0] <= '9') {
        char *end = NULL;
        errno = 0;
        long requested = strtol(override, &end, 10);
        if (errno != ERANGE && end != override && *end == '\0' &&
            requested > 0) {
            return requested;
        }
        fprintf(stderr, "scan: ignoring invalid ZCL_BLOCK_SCAN_WORKERS=%s; use a positive whole number or unset it to choose automatically\n",
                override);
    }
    return 0;
}
static int scan_worker_count(int nfiles, uint32_t cpus)
{
    long requested = scan_worker_override();
    if (requested > 0) {
        if (requested > nfiles) requested = nfiles;
        if (requested > 64) requested = 64;
        if (requested < 1) requested = 1;
        return (int)requested;
    }
    /* CPU count does not describe disk concurrency. Keep a single reader
     * on rotating or unclassified storage; only measured solid storage
     * gets the parallel default. The existing override remains optional. */
    if (storage_pacing_class() != PLATFORM_STORAGE_CLASS_SOLID)
        return 1;
    int n = cpus > 16 ? 16 : (int)cpus;
    if (n > nfiles) n = nfiles;
    if (n > 16) n = 16;
    if (n < 1) n = 1;
    return n;
}
#ifdef ZCL_TESTING
int boot_block_scan_test_worker_count(int nfiles, uint32_t cpus)
{
    return scan_worker_count(nfiles, cpus);
}
#endif
static int scan_parse_files_parallel(struct boot_scan_file_result *files,
                                     int nfiles, const uint8_t magic[4])
{
    if (nfiles <= 0)
        return 0;
    int workers = scan_worker_count(nfiles, platform_logical_cpu_count());
    printf("  parallel block-file parse: %d files, %d workers\n",
           nfiles, workers);
    if (workers == 1) {
        for (int i = 0; i < nfiles; i++)
            scan_parse_one_file(&files[i], magic);
        return workers;
    }
    pthread_t *threads = zcl_calloc((size_t)workers, sizeof(*threads),
                                    "boot.index.scan_threads");
    if (!threads) {
        for (int i = 0; i < nfiles; i++)
            scan_parse_one_file(&files[i], magic);
        return 1;
    }
    struct boot_scan_parallel_ctx ctx = {
        .files = files,
        .nfiles = nfiles,
        .magic = magic,
        .next = 0,
    };
    int started = 0;
    for (int i = 0; i < workers; i++) {
        if (thread_registry_spawn("zcl_blk_scan", scan_parse_worker,  // thread-supervision-ok:bounded scan pool, joined below
                                     &ctx, &threads[started]) == 0)
            started++;
    }
    if (started == 0) {
        free(threads);
        for (int i = 0; i < nfiles; i++)
            scan_parse_one_file(&files[i], magic);
        return 1;
    }
    for (int i = 0; i < started; i++)
        pthread_join(threads[i], NULL);
    free(threads);
    return started;
}
static void scan_free_file_results(struct boot_scan_file_result *files,
                                   int nfiles)
{
    for (int i = 0; i < nfiles; i++)
        free(files[i].blocks);
}
static bool scan_regular_nonempty(const char *path)
{
    struct platform_positioned_file file;
    uint64_t size = 0;
    platform_positioned_file_init(&file);
    bool ok = platform_positioned_file_open(&file, path) &&
              platform_positioned_file_size(&file, &size) && size > 0;
    platform_positioned_file_close(&file);
    return ok;
}
int scan_compute_contiguous_data_height(struct block_index *best_header,
                                        size_t map_size)
{
    if (!best_header) return -1;
    struct block_index *walk = best_header;
    struct block_index *bottom = NULL;
    int guard = 0;
    int limit = (int)map_size;
    if (limit < 1) limit = 1;
    while (walk && (walk->nStatus & BLOCK_HAVE_DATA) && guard++ < limit) {
        bottom = walk;
        walk = walk->pprev;
    }
    if (walk && walk->pprev && (walk->pprev->nStatus & BLOCK_HAVE_DATA))
        return walk->pprev->nHeight;
    if (!walk) /* every entry from the tip down has data: no hole when the
                * bottom is genesis (height 0); an orphan bottom stays 0 */
        return bottom->nHeight == 0 ? best_header->nHeight : 0;
    return -1;
}
/* Pass 0: enumerate the block files on disk into `files` and return how
 * many were found. blk00000.dat may legitimately be empty while later
 * files hold data, so this does not stop at the first gap — it stops after
 * 3 consecutive misses. blk_sync.dat is appended last when present. */
static int scan_enumerate_block_files(const char *datadir,
                                      struct boot_scan_file_result *files)
{
    char path[576];
    int nfiles = 0;
    int consecutive_misses = 0;
    for (int file_idx = 0; file_idx < 256; file_idx++) {
        snprintf(path, sizeof(path), "%s/blocks/blk%05d.dat",
                 datadir, file_idx);
        if (!scan_regular_nonempty(path)) {
            if (++consecutive_misses >= 3) break;
            continue;
        }
        consecutive_misses = 0;
#ifndef _WIN32
        /* Advisory hardlink tripwire. Authoritative scan acceptance remains
         * bound to the opened file identity checked by scan_parse_one_file. */
        struct stat st;
        if (lstat(path, &st) == 0 && st.st_nlink > 1)
            fprintf(stderr,  // obs-ok:hardlink-tripwire-boot-scan-foreign-writer-warning
                    "scan: %s has %lu hard links — shared blk file; "
                    "a foreign writer may invalidate indexed positions\n",
                    path, (unsigned long)st.st_nlink);
#endif
        struct boot_scan_file_result *r = &files[nfiles++];
        snprintf(r->path, sizeof(r->path), "%s", path);
        r->file_idx = file_idx;
    }
    /* Also scan blk_sync.dat when it exists.
     * File-service bootstrap does not always create it, so missing
     * sync spool should not look like a scan failure. */
    snprintf(path, sizeof(path), "%s/blocks/blk_sync.dat", datadir);
    if (scan_regular_nonempty(path)) {
        struct boot_scan_file_result *r = &files[nfiles++];
        snprintf(r->path, sizeof(r->path), "%s", path);
        r->file_idx = 255;
    }
    return nfiles;
}
/* Pass 1: apply every successfully parsed file's metadata once, printing a
 * per-file line whenever that file changed the index. */
static void scan_apply_first_pass(struct main_state *ms,
                                  struct boot_scan_file_result *files,
                                  int nfiles,
                                  const struct chain_params *params,
                                  int *marked, int *created)
{
    for (int i = 0; i < nfiles; i++) {
        struct boot_scan_file_result *r = &files[i];
        if (!r->ok) {
            fprintf(stderr, "scan: parse failed for %s; skipping partial "
                    "metadata\n", r->path);
            continue;
        }
        struct boot_scan_apply_counts c =
            scan_apply_one_file(ms, r, params);
        *marked += c.marked + c.header_fixed;
        *created += c.created;
        if (c.marked > 0 || c.created > 0 || c.header_fixed > 0) {
            printf("  %s: %d marked, %d created, %d headers fixed, "
                   "%d skipped (%ld MB)\n",
                   strrchr(r->path, '/') ? strrchr(r->path, '/') + 1 : r->path,
                   c.marked, c.created, c.header_fixed, r->skipped,
                   r->file_size / (1024 * 1024));
        }
    }
}
/* Pass 2: retry for out-of-order blocks (prevblock now in map).
 * Block files from zclassicd are 99%+ in order, so pass 1 catches
 * nearly everything. Pass 2 picks up stragglers without re-reading
 * disk: the parsed metadata is deterministic and immutable. */
static void scan_apply_retry_passes(struct main_state *ms,
                                    struct boot_scan_file_result *files,
                                    int nfiles,
                                    const struct chain_params *params,
                                    int *marked, int *created)
{
    if (*created <= 0 || !params)
        return;
    for (int retry = 0; retry < 3; retry++) {
        int prev_marked = *marked;
        for (int i = 0; i < nfiles; i++) {
            if (!files[i].ok)
                continue;
            struct boot_scan_apply_counts c =
                scan_apply_one_file(ms, &files[i], params);
            *marked += c.marked + c.header_fixed;
            *created += c.created;
        }
        int delta = *marked - prev_marked;
        if (delta == 0) break;
        printf("  Retry pass %d: %d additional blocks\n", retry + 1, delta);
    }
}
/* Resolve orphan pprev links by reading hashPrevBlock from disk.
 * All blocks are now in the map — pprev lookup will succeed for
 * any block whose parent exists on disk. This fixes the case where
 * create_block_index_fast couldn't link pprev at insertion time
 * because the parent hadn't been scanned yet. */
static void scan_resolve_orphans_if_needed(struct main_state *ms,
                                           const char *datadir,
                                           const struct chain_params *params,
                                           int created)
{
    if (created <= 0 || !params)
        return;
    size_t orphan_before = 0;
    { size_t ci = 0; struct block_index *cb;
      while (block_map_next(&ms->map_block_index, &ci, NULL, &cb))
          if (cb && !cb->pprev && cb->nHeight == 0 && cb->nFile >= 0)
              orphan_before++;
    }
    printf("  orphan check: %zu entries with pprev==NULL, nHeight==0, "
           "nFile>=0\n", orphan_before);
    if (orphan_before > 0) {
        printf("  %zu orphan blocks — resolving pprev from disk...\n",
               orphan_before);
        fflush(stdout);
        int resolved = resolve_orphan_pprev_from_disk(ms, datadir, params);
        printf("  pprev resolved for %d blocks from disk\n", resolved);
        fflush(stdout);
    }
}
/* Collect every block that can carry chain metadata — anything with a
 * pprev link or on-disk data, header-only blocks included, since those
 * still bridge nChainTx across gaps where block files are missing. */
static size_t scan_collect_sorted_candidates(struct main_state *ms,
                                             struct block_index **sorted)
{
    size_t n = 0, iter = 0;
    struct block_index *bi;
    while (block_map_next(&ms->map_block_index, &iter, NULL, &bi)) {
        if (bi && (bi->pprev || (bi->nStatus & BLOCK_HAVE_DATA)))
            sorted[n++] = bi;
    }
    return n;
}
/* Seed a height-0 block's own chain metadata. Returns how many fields it
 * filled, counted exactly as the original inline pass counted them. */
static int scan_propagate_genesis_block(struct block_index *b)
{
    int propagated = 0;
    if (b->nChainTx == 0) {
        b->nChainTx = b->nTx > 0 ? b->nTx : 1;
        propagated++;
    }
    /* Also set chain_work for h=0 blocks (genesis) */
    if (arith_uint256_is_zero(&b->nChainWork)) {
        b->nChainWork = GetBlockProof(b);
        propagated++;
    }
    return propagated;
}
/* pprev hasn't been reached yet — force-propagate through it, seeding the
 * parent's own nChainTx (and chain work) before deriving this block's. */
static int scan_propagate_forced(struct block_index *b)
{
    unsigned int ntx = b->pprev->nTx > 0 ? b->pprev->nTx : 1;
    b->pprev->nChainTx = b->pprev->nHeight > 0 ?
        (unsigned)(b->pprev->nHeight) : ntx;
    unsigned int btx = b->nTx > 0 ? b->nTx : 1;
    b->nChainTx = b->pprev->nChainTx + btx;
    /* Also force chain_work if pprev has none */
    if (arith_uint256_is_zero(&b->pprev->nChainWork)) {
        b->pprev->nChainWork = GetBlockProof(b->pprev);
        if (b->pprev->pprev &&
            !arith_uint256_is_zero(&b->pprev->pprev->nChainWork))
            arith_uint256_add(&b->pprev->nChainWork,
                &b->pprev->pprev->nChainWork,
                &b->pprev->nChainWork);
    }
    return 2;
}
/* One block's turn in a propagation pass: the same three-way height/pprev
 * decision as before, then the shared nChainWork carry-forward. */
static int scan_propagate_one_block(struct block_index *b)
{
    int propagated = 0;
    if (b->nHeight == 0) {
        propagated += scan_propagate_genesis_block(b);
    } else if (b->pprev && b->pprev->nChainTx > 0) {
        unsigned int ntx = b->nTx > 0 ? b->nTx : 1;
        unsigned int expected = b->pprev->nChainTx + ntx;
        if (b->nChainTx != expected) {
            b->nChainTx = expected;
            propagated++;
        }
    } else if (b->pprev && b->pprev->nChainTx == 0) {
        propagated += scan_propagate_forced(b);
    }
    /* Also propagate nChainWork alongside nChainTx */
    if (b->pprev && !arith_uint256_is_zero(&b->pprev->nChainWork) &&
        arith_uint256_is_zero(&b->nChainWork)) {
        struct arith_uint256 proof = GetBlockProof(b);
        arith_uint256_add(&b->nChainWork,
                          &b->pprev->nChainWork, &proof);
        propagated++;
    }
    return propagated;
}
/* Run propagation passes over the height-sorted candidates until a pass
 * changes nothing, up to 50. Returns the total fields propagated. */
static int scan_run_propagation_passes(struct block_index **sorted, size_t n)
{
    int total_propagated = 0;
    for (int pass = 0; pass < 50; pass++) {
        int propagated = 0;
        for (size_t i = 0; i < n; i++)
            propagated += scan_propagate_one_block(sorted[i]);
        total_propagated += propagated;
        if (propagated == 0) break;
        if (pass == 49)
            fprintf(stderr, "WARNING: nChainTx did not converge in "
                    "50 passes (%d blocks still pending) — possible "
                    "gap in block chain\n", propagated);
        if (pass < 3 || pass % 10 == 0)
            printf("  nChainTx pass %d: +%d blocks\n",
                   pass + 1, propagated);
    }
    return total_propagated;
}
/* The genesis entry that already carries nChainTx, or NULL. */
static struct block_index *scan_find_chaintx_genesis(struct main_state *ms)
{
    size_t gi = 0;
    struct block_index *gb;
    while (block_map_next(&ms->map_block_index, &gi, NULL, &gb))
        if (gb && gb->nHeight == 0 && gb->nChainTx > 0)
            return gb;
    return NULL;
}
/* The child of `walk` sitting at height `h`, or NULL. */
static struct block_index *scan_find_child_at_height(struct main_state *ms,
                                                     struct block_index *walk,
                                                     int h)
{
    size_t fi = 0;
    struct block_index *fb;
    while (block_map_next(&ms->map_block_index, &fi, NULL, &fb))
        if (fb && fb->pprev == walk && fb->nHeight == h)
            return fb;
    return NULL;
}
/* Any entry at height `h`, or NULL. */
static struct block_index *scan_find_any_at_height(struct main_state *ms,
                                                   int h)
{
    size_t fi = 0;
    struct block_index *fb;
    while (block_map_next(&ms->map_block_index, &fi, NULL, &fb))
        if (fb && fb->nHeight == h)
            return fb;
    return NULL;
}
/* Entries with 1 <= nHeight < SCAN_GAP_MAX_HEIGHT, in map iteration order.
 * The gap diagnostic only ever looks at these, so one pass over the whole
 * map replaces one pass per height. `e == NULL` means "not collected":
 * callers then fall back to scanning the full map. */
#define SCAN_GAP_MAX_HEIGHT 1000
struct scan_low_entries {
    struct block_index **e;
    size_t n;
};
static bool scan_is_low_entry(const struct block_index *b)
{
    return b && b->nHeight >= 1 && b->nHeight < SCAN_GAP_MAX_HEIGHT;
}
/* One counting pass plus one filling pass; both O(map size). On allocation
 * failure logs and leaves `out->e` NULL so the caller uses the slow walk. */
static void scan_collect_low_entries(struct main_state *ms,
                                     struct scan_low_entries *out)
{
    size_t it = 0, count = 0;
    struct block_index *b;
    out->e = NULL;
    out->n = 0;
    while (block_map_next(&ms->map_block_index, &it, NULL, &b))
        if (scan_is_low_entry(b))
            count++;
    out->e = zcl_malloc((count ? count : 1) * sizeof(*out->e),
                        "boot.scan.gap_low");
    if (!out->e) {
        fprintf(stderr, "scan: cannot allocate %zu low-height entries for "
                "the chain-gap diagnostic; using the slow walk\n", count);
        return;
    }
    it = 0;
    while (out->n < count &&
           block_map_next(&ms->map_block_index, &it, NULL, &b))
        if (scan_is_low_entry(b))
            out->e[out->n++] = b;
}
/* First collected child of `walk` at height `h`, or NULL. */
static struct block_index *scan_low_child_at(const struct scan_low_entries *lo,
                                             const struct block_index *walk,
                                             int h)
{
    for (size_t i = 0; i < lo->n; i++)
        if (lo->e[i]->pprev == walk && lo->e[i]->nHeight == h)
            return lo->e[i];
    return NULL;
}
/* First collected entry at height `h`, or NULL. */
static struct block_index *scan_low_any_at(const struct scan_low_entries *lo,
                                           int h)
{
    for (size_t i = 0; i < lo->n; i++)
        if (lo->e[i]->nHeight == h)
            return lo->e[i];
    return NULL;
}
static struct block_index *scan_gap_child(struct main_state *ms,
                                          const struct scan_low_entries *lo,
                                          struct block_index *walk, int h)
{
    return lo->e ? scan_low_child_at(lo, walk, h)
                 : scan_find_child_at_height(ms, walk, h);
}
static struct block_index *scan_gap_alt(struct main_state *ms,
                                        const struct scan_low_entries *lo,
                                        int h)
{
    return lo->e ? scan_low_any_at(lo, h) : scan_find_any_at_height(ms, h);
}
/* Walk the active chain forward from genesis and report the first height
 * with no child link. Returns that height, or -1 when contiguous. */
static int scan_walk_chain_for_gap(struct main_state *ms,
                                   struct block_index *genesis_bi,
                                   const struct scan_low_entries *lo)
{
    struct block_index *walk = genesis_bi;
    for (int h = 1; h < SCAN_GAP_MAX_HEIGHT; h++) {
        struct block_index *next = scan_gap_child(ms, lo, walk, h);
        if (next) {
            walk = next;
            continue;
        }
        /* Try finding ANY block at height h */
        struct block_index *alt = scan_gap_alt(ms, lo, h);
        printf("  Chain gap at h=%d: pprev_child=%s "
               "alt_at_h=%s have_data=%d nTx=%u\n",
               h, "no", alt ? "yes" : "no",
               alt ? !!(alt->nStatus & BLOCK_HAVE_DATA) : 0,
               alt ? alt->nTx : 0);
        return h;
    }
    return -1;
}
/* Collect, walk, release. `force_slow` skips the collection (test seam). */
static int scan_gap_height(struct main_state *ms,
                           struct block_index *genesis_bi, bool force_slow)
{
    struct scan_low_entries lo = {NULL, 0};
    if (!force_slow)
        scan_collect_low_entries(ms, &lo);
    int gap_h = scan_walk_chain_for_gap(ms, genesis_bi, &lo);
    free(lo.e);
    return gap_h;
}
#ifdef ZCL_TESTING
int boot_block_scan_test_gap_height(struct main_state *ms,
                                    struct block_index *genesis_bi,
                                    bool force_slow)
{
    return scan_gap_height(ms, genesis_bi, force_slow);
}
#endif
/* Find first gap in chain — diagnostic for pprev breaks */
static void scan_report_first_chain_gap(struct main_state *ms)
{
    struct block_index *genesis_bi = scan_find_chaintx_genesis(ms);
    if (!genesis_bi)
        return;
    /* Walk forward from genesis via the active chain */
    if (scan_gap_height(ms, genesis_bi, false) < 0)
        printf("  Chain contiguous from genesis to h=999+\n");
}
/* Count blocks with HAVE_DATA but no nChainTx — these are
 * unreachable from genesis (orphans or broken pprev links) */
static void scan_count_and_report_orphans(struct block_index **sorted,
                                          size_t n, int total_propagated)
{
    int orphans = 0;
    int no_pprev = 0, pprev_no_data = 0, pprev_no_tx = 0;
    for (size_t i = 0; i < n; i++) {
        if (sorted[i]->nChainTx == 0 && sorted[i]->nHeight > 0) {
            orphans++;
            if (!sorted[i]->pprev) no_pprev++;
            else if (!(sorted[i]->pprev->nStatus & BLOCK_HAVE_DATA))
                pprev_no_data++;
            else if (sorted[i]->pprev->nTx == 0)
                pprev_no_tx++;
        }
    }
    if (total_propagated > 0)
        printf("  nChainTx propagated for %d blocks",
               total_propagated);
    if (orphans > 0)
        printf(" (%d orphan: %d no_pprev, %d pprev_no_data, "
               "%d pprev_no_tx)",
               orphans, no_pprev, pprev_no_data, pprev_no_tx);
    if (total_propagated > 0 || orphans > 0)
        printf("\n");
}
/* Propagate nChainTx along the chain. This is REQUIRED for
 * find_most_work_chain to consider these blocks as candidates.
 * Collect all blocks with BLOCK_HAVE_DATA, sort by height,
 * compute nChainTx = pprev->nChainTx + nTx.
 * Multiple passes handle gaps (e.g., retry-created blocks
 * whose pprev was missing in earlier passes). */
static void scan_propagate_chain_metadata(struct main_state *ms)
{
    size_t total = ms->map_block_index.size;
    struct block_index **sorted = zcl_malloc(
        total * sizeof(struct block_index *), "boot.index.sorted");
    if (!sorted)
        return;
    size_t n = scan_collect_sorted_candidates(ms, sorted);
    qsort(sorted, n, sizeof(struct block_index *), block_index_cmp_height);
    int total_propagated = scan_run_propagation_passes(sorted, n);
    scan_report_first_chain_gap(ms);
    scan_count_and_report_orphans(sorted, n, total_propagated);
    /* Note: chain_work is NOT re-propagated here to avoid
     * overwriting correct values from P2P-synced blocks. */
    free(sorted);
}
/* Summary stats: how many index entries have BLOCK_HAVE_DATA vs total */
static void scan_print_summary(struct main_state *ms, int marked, int created,
                               int64_t elapsed, int64_t parse_elapsed,
                               int64_t apply_elapsed, int scan_workers)
{
    size_t total_entries = 0, have_data_entries = 0;
    {
        size_t si = 0;
        struct block_index *sb;
        while (block_map_next(&ms->map_block_index, &si, NULL, &sb)) {
            if (!sb) continue;
            total_entries++;
            if (sb->nStatus & BLOCK_HAVE_DATA)
                have_data_entries++;
        }
    }
    printf("Block file scan: %d marked, %d created in %llds  "
           "[parse=%llds apply=%llds workers=%d index: %zu entries, "
           "%zu have data]\n",
           marked, created, (long long)elapsed,
           (long long)parse_elapsed, (long long)apply_elapsed,
           scan_workers,
           total_entries, have_data_entries);
}
/* Scan block files on disk, parse proper ZClassic headers (with
 * equihash solution), create block_index entries if missing, set
 * nTx, mark BLOCK_HAVE_DATA, and propagate nChainTx so
 * find_most_work_chain can find the best tip.
 *
 * This is the critical bridge between file_service (downloads block files)
 * and reducer activation (needs BLOCK_HAVE_DATA + nChainTx > 0 to connect
 * blocks). Without this, downloaded blocks sit unused on disk while P2P
 * re-downloads them. */
int scan_block_files_mark_data(struct main_state *ms, const char *datadir,
                                const struct chain_params *params)
{
    if (!ms || !datadir) {
        fprintf(stderr, "scan_block_files_mark_data: NULL argument\n");
        return 0;
    }
    int marked = 0, created = 0;
    int64_t t0 = (int64_t)platform_time_wall_time_t();
    struct boot_scan_file_result files[257];
    memset(files, 0, sizeof(files));
    /* Pass 1: parse all block files in parallel. */
    int nfiles = scan_enumerate_block_files(datadir, files);
    int64_t parse_t0 = (int64_t)platform_time_wall_time_t();
    int scan_workers = scan_parse_files_parallel(files, nfiles,
        params ? params->pchMessageStart : scan_default_magic);
    int64_t parse_elapsed = (int64_t)platform_time_wall_time_t() - parse_t0;
    int64_t apply_t0 = (int64_t)platform_time_wall_time_t();
    scan_apply_first_pass(ms, files, nfiles, params, &marked, &created);
    scan_apply_retry_passes(ms, files, nfiles, params, &marked, &created);
    int64_t apply_elapsed = (int64_t)platform_time_wall_time_t() - apply_t0;
    scan_resolve_orphans_if_needed(ms, datadir, params, created);
    scan_free_file_results(files, nfiles);
    if (marked > 0 && params)
        recompute_index_from_genesis(ms, params);
    if (marked > 0)
        scan_propagate_chain_metadata(ms);
    int64_t elapsed = (int64_t)platform_time_wall_time_t() - t0;
    scan_print_summary(ms, marked, created, elapsed, parse_elapsed,
                       apply_elapsed, scan_workers);
    return marked;
}
