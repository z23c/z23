/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Chain Restore Disk Repair — disk-backed active-chain reconstruction helpers. */

// one-result-type-ok:count-of-populated-entries — both public functions
// (rebuild_active_chain_from_disk / _from_block_files) return int = the
// number of active-chain entries populated, which IS the payload, not a
// fail-vs-ok bool. Partial progress is a valid, expected outcome (a torn
// ancestry rebuilds as far as disk allows); the early-stop reason is
// already logged with full context via printf. Wrapping the count in
// zcl_result would discard the count. Internal helpers return bool but
// are static and not part of the service surface.

#include "services/chain_restore_disk_repair.h"
#include "services/chain_restore_repair.h"

#include "validation/main_state.h"
#include "validation/chainstate.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "core/serialize.h"
#include "primitives/block.h"
#include "util/boot_scan.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"
#include "platform/positioned_io.h"

#include <limits.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Slot store under the active_chain writer lock: a concurrent window grow
 * republishes c->chain, so an unlocked store could land in a just-retired
 * array and be lost. The store itself stays a plain pointer write per the
 * active_chain contract. */
static void chain_restore_disk_store_slot(struct active_chain *c, int h,
                                          struct block_index *bi)
{
    zcl_mutex_lock(&c->write_lock);
    c->chain[h] = bi;
    zcl_mutex_unlock(&c->write_lock);
}

static bool chain_restore_decode_index_header(
    const struct block_index *bi, const unsigned char *buf, size_t nread,
    struct block_header *hdr, struct uint256 *disk_hash_out,
    bool *hash_matches_out)
{
    struct byte_stream s;
    stream_init_from_data(&s, buf, nread);
    block_header_init(hdr);
    bool ok = block_header_deserialize(hdr, &s);
    stream_free(&s);
    if (!ok)
        return false;

    struct uint256 disk_hash;
    block_header_get_hash(hdr, &disk_hash);
    if (disk_hash_out)
        *disk_hash_out = disk_hash;
    if (hash_matches_out)
        *hash_matches_out = !bi->phashBlock ||
            uint256_cmp(&disk_hash, bi->phashBlock) == 0;

    return true;
}

static void chain_restore_close_block_file(FILE *file)
{
    if (file)
        fclose(file);
}

static bool chain_restore_block_path(char *path, size_t cap,
                                     const char *datadir, int file)
{
    int len = snprintf(path, cap, "%s/blocks/blk%05d.dat", datadir, file);
    if (len < 0 || (size_t)len >= cap)
        LOG_FAIL("chain_restore", "cannot format block-file path (file=%d)", file);
    return true;
}

/* A walk retains its read-only stream until the block file changes. Block
 * files are expected to remain the same files for the duration of the walk. */
static bool chain_restore_read_header_bytes(
    const char *datadir, int file, unsigned int pos, FILE **cached,
    int *cached_file, unsigned char *buf, size_t cap, size_t *nread)
{
    if (!datadir || !datadir[0] || file < 0 || pos == 0)
        return false;
    if (!*cached || *cached_file != file) {
        char path[576];
        if (!chain_restore_block_path(path, sizeof(path), datadir, file))
            return false; // raw-return-ok:path-formatter-already-logged
        chain_restore_close_block_file(*cached);
        *cached = fopen(path, "rb");
        if (!*cached)
            return false;
        *cached_file = file;
    }
#if !defined(_WIN32) && LONG_MAX >= UINT_MAX
    /* Preserve partial bytes when EOF or an error follows data. */
    *nread = 0;
    while (*nread < cap) {
        int64_t n = platform_positioned_read(fileno(*cached), buf + *nread,
                                             cap - *nread, (uint64_t)pos + *nread);
        if (n <= 0)
            break;
        *nread += (size_t)n;
    }
#else
    if (fseek(*cached, (long)pos, SEEK_SET) != 0)
        return false;
    *nread = fread(buf, 1, cap, *cached); // disk-io-lock: boot-local repair
#endif
    return *nread >= 4 + 32 + 32 + 32 + 4 + 4 + 32 + 1;
}

static bool chain_restore_read_header_at_index(
    const struct block_index *bi,
    const char *datadir,
    FILE **cached,
    int *cached_file,
    struct block_header *hdr,
    struct uint256 *disk_hash_out,
    bool *hash_matches_out)
{
    if (!bi || !datadir || !datadir[0] || !hdr)
        return false;
    if (hash_matches_out)
        *hash_matches_out = false;
    if (!(bi->nStatus & BLOCK_HAVE_DATA) || bi->nFile < 0 || bi->nDataPos == 0)
        return false;
    unsigned char buf[4 + 32 + 32 + 32 + 4 + 4 + 32 + 9 + MAX_SOLUTION_SIZE];
    size_t nread;
    if (!chain_restore_read_header_bytes(datadir, bi->nFile, bi->nDataPos,
                                         cached, cached_file, buf, sizeof(buf), &nread))
        return false;

    return chain_restore_decode_index_header(bi, buf, nread, hdr,
                                             disk_hash_out, hash_matches_out);
}

/* Shared argument guard for the two public disk-backed rebuild walks. */
static bool chain_restore_disk_walk_args_ok(const struct main_state *ms,
                                            const struct block_index *tip,
                                            const char *datadir)
{
    return ms && tip && datadir && datadir[0] && tip->nHeight >= 0 &&
           tip->nHeight < ms->chain_active.capacity; // ram-state-ok:allocated-slot-bound-grows-only
}

static bool chain_restore_repair_disk_hash(
    struct main_state *ms, struct block_index *tip, struct active_chain *c,
    const struct uint256 *disk_hash, int h, struct block_index **cur,
    int *read_errors, int *stop_height, char (*stop_reason)[160],
    int *repaired_hashes)
{
            struct block_index *replacement =
                block_map_find(&ms->map_block_index, disk_hash);
            if (!replacement) {
                (*read_errors)++;
                *stop_height = h;
                char got_hex[65] = {0};
                char want_hex[65] = {0};
                uint256_get_hex(disk_hash, got_hex);
                if ((*cur)->phashBlock)
                    uint256_get_hex((*cur)->phashBlock, want_hex);
                snprintf(*stop_reason, sizeof(*stop_reason),
                         "disk_hash_unindexed got=%s want=%s",
                         got_hex, want_hex[0] ? want_hex : "<null>");
                return false;
            }

            if (replacement != *cur) {
                replacement->nFile = (*cur)->nFile;
                replacement->nDataPos = (*cur)->nDataPos;
                replacement->nStatus |= (*cur)->nStatus & BLOCK_HAVE_DATA;
                replacement->nHeight = h;
                replacement->pskip = NULL;
                *cur = replacement;
            }
            /* Option A: point phashBlock at cur's own stable per-node
             * hash storage rather than into the reallocatable bucket
             * array. Seed it from the disk hash. */
            (*cur)->hashBlock = *disk_hash;
            (*cur)->phashBlock = &(*cur)->hashBlock;
            if (h < tip->nHeight && c->chain[h + 1])
                c->chain[h + 1]->pprev = *cur;
            (*repaired_hashes)++;
    return true;
}

static bool chain_restore_link_disk_parent(
    struct main_state *ms, const struct block_header *hdr, int h,
    struct block_index **cur, int *read_errors, int *stop_height,
    char (*stop_reason)[160], int *repaired_heights)
{
        struct block_index *prev =
            block_map_find(&ms->map_block_index, &hdr->hashPrevBlock);
        if (!prev) {
            (*read_errors)++;
            *stop_height = h;
            char prev_hex[65] = {0};
            uint256_get_hex(&hdr->hashPrevBlock, prev_hex);
            snprintf(*stop_reason, sizeof(*stop_reason),
                     "prev_lookup_failed prev=%s found=0 want_h=%d",
                     prev_hex, h - 1);
            return false;
        }
        if (prev->nHeight != h - 1) {
            prev->nHeight = h - 1;
            prev->pskip = NULL;
            (*repaired_heights)++;
        }
        (*cur)->pprev = prev;
        if ((*cur)->pskip == NULL)
            block_index_build_skip(*cur);
        *cur = prev;
    return true;
}

static bool chain_restore_disk_walk_continues(
    int h, const struct block_index *cur)
{
    return h >= 0 && cur && !thread_registry_shutdown_requested();
}

int chain_restore_rebuild_active_chain_from_disk(
    struct main_state *ms,
    struct block_index *tip,
    const char *datadir)
{
    if (!chain_restore_disk_walk_args_ok(ms, tip, datadir))
        return 0;

    struct active_chain *c = &ms->chain_active;
    struct block_index *cur = tip;
    FILE *cached = NULL;
    int cached_file = -1;
    int populated = 0;
    int read_errors = 0;
    int repaired_heights = 0;
    int repaired_hashes = 0;
    char stop_reason[160] = "";
    int stop_height = -1;

    /* O(chain) witness (util/boot_scan.h): the disk-backed active-chain rebuild
     * walks tip->genesis reading one header per height — the bound is
     * tip->nHeight+1, NOT a delta above any durable cursor (see the loop below;
     * there is no last-flushed-height floor). This is NOT a cold-seed-only
     * path: boot reaches it on every UNCLEAN warm restart (crash / kill -9 /
     * OOM). engine/composition/src/boot.c:2743-2744 runs utxo_recovery_restore_chain_tip
     * whenever the boot is NOT a -reindex AND fast_restart was NOT taken, and
     * fast_restart requires a clean-shutdown marker
     * (engine/composition/src/boot_shutdown_marker.c: any WAL-present-without-clean-marker
     * stop sets unclean=true). That restore calls chain_restore_finalize with
     * the real datadir (engine/services/src/utxo_recovery_restore.c:737 ->
     * engine/services/src/chain_restore_repair.c:686 ->
     * chain_restore_rebuild_active_chain), which enters this O(chain) walk
     * unless chain_restore_trust_index_fastpath() is engaged. That fastpath is
     * set on a clean fast_restart (engine/composition/src/boot_fast_restart.c) and by
     * chain_restore_finalize_verified when the index is verified-consistent
     * (engine/composition/src/boot.c:3785) — but NOT around the 2744 restore, so an unclean
     * restart with an intact index STILL walks the full chain here (~74s
     * measured, chain_restore_executor.c comment). A non-zero count on a warm
     * restart is therefore EXPECTED after any unclean stop, and it being
     * O(chain) rather than O(delta) is a known slow-boot defect (docs/agent/
     * AGENT_TRAPS.md; proven by test_rebuild_active_chain_is_o_chain_not_delta).
     * Registered once; bumped per height read. */
    atomic_uint_least64_t *scan_ctr =
        boot_scan_counter("chain_restore.disk_rebuild_rows");
    /* Shutdown poll on the loop condition: one atomic load per height is
     * noise next to the per-height pread, and aborts immediately so the
     * zcl_chain_fix join cannot hang on this O(chain) walk. */
    for (int h = tip->nHeight;
         chain_restore_disk_walk_continues(h, cur); h--) {
        boot_scan_bump(scan_ctr);
        if (cur->nHeight != h) {
            read_errors++;
            break;
        }

        struct block_header hdr;
        struct uint256 disk_hash;
        bool hash_matches = false;
        if (!chain_restore_read_header_at_index(cur, datadir,
                                                &cached, &cached_file, &hdr,
                                                &disk_hash, &hash_matches)) {
            read_errors++;
            stop_height = h;
            snprintf(stop_reason, sizeof(stop_reason),
                     "read_header_io_failed hash=%s",
                     cur->phashBlock ? "present" : "null");
            break;
        }
        if (!hash_matches) {
            if (!chain_restore_repair_disk_hash(ms, tip, c, &disk_hash, h,
                                                &cur, &read_errors, &stop_height,
                                                &stop_reason, &repaired_hashes))
                break;
        }

        chain_restore_disk_store_slot(c, h, cur);
        populated++;

        if (h == 0) {
            cur->pprev = NULL;
            break;
        }

        if (!chain_restore_link_disk_parent(ms, &hdr, h, &cur, &read_errors,
                                             &stop_height, &stop_reason,
                                             &repaired_heights))
            break;
    }

    chain_restore_close_block_file(cached);

    if (populated != tip->nHeight + 1 && thread_registry_shutdown_requested())
        printf("[chain-restore] disk ancestry rebuild aborted on shutdown: "
               "tip_h=%d populated=%d\n", tip->nHeight, populated);

    if (read_errors > 0)
        printf("[chain-restore] disk ancestry rebuild stopped early: "
               "tip_h=%d populated=%d repaired_heights=%d repaired_hashes=%d "
               "read_errors=%d stop_h=%d reason=%s\n",
               tip->nHeight, populated, repaired_heights, repaired_hashes,
               read_errors,
               stop_height, stop_reason[0] ? stop_reason : "unknown");
    else
        printf("[chain-restore] disk ancestry rebuilt active chain: "
               "tip_h=%d populated=%d repaired_heights=%d "
               "repaired_hashes=%d\n",
               tip->nHeight, populated, repaired_heights, repaired_hashes);

    return populated;
}

struct chain_restore_disk_pos_entry {
    struct uint256 hash;
    int file;
    unsigned int pos;
};

struct chain_restore_disk_pos_map {
    void *slots; /* zero is empty; tagged ordinals occupy the remaining values */
    struct chain_restore_disk_pos_entry **chunks;
    size_t capacity;
    size_t size;
};

#define CHAIN_RESTORE_POS_CHUNK_ROWS 256u

static uint64_t chain_restore_hash_key(const struct uint256 *h)
{
    uint64_t v;
    memcpy(&v, h->data, sizeof(v));
    return v;
}

static bool chain_restore_disk_pos_map_init(
    struct chain_restore_disk_pos_map *m,
    size_t expected)
{
    size_t cap = 4096;
    if (expected > SIZE_MAX / 2)
        return false;
    while (cap < expected * 2) {
        if (cap > SIZE_MAX / 2)
            return false;
        cap *= 2;
    }
    size_t width = cap <= UINT32_MAX ? sizeof(uint32_t) : sizeof(size_t);
    if (cap > SIZE_MAX / width)
        return false;
    /* cap is a power of two at least 4096, so every chunk is full. */
    size_t chunk_count = cap / CHAIN_RESTORE_POS_CHUNK_ROWS;
    if (chunk_count > SIZE_MAX / sizeof(*m->chunks))
        return false;
    m->slots = zcl_calloc(cap, width, "chain_restore/disk_pos_slots");
    if (!m->slots)
        return false;
    m->chunks = zcl_calloc(chunk_count, sizeof(*m->chunks), "chain_restore/disk_pos_chunks");
    if (!m->chunks) {
        free(m->slots);
        m->slots = NULL;
        return false;
    }
    m->capacity = cap;
    m->size = 0;
    return true;
}

static void chain_restore_disk_pos_map_free(
    struct chain_restore_disk_pos_map *m)
{
    if (!m)
        return;
    size_t chunk_count = m->size / CHAIN_RESTORE_POS_CHUNK_ROWS +
                         (m->size % CHAIN_RESTORE_POS_CHUNK_ROWS != 0);
    for (size_t i = 0; i < chunk_count; i++)
        free(m->chunks[i]);
    free(m->chunks);
    free(m->slots);
    m->chunks = NULL;
    m->slots = NULL;
    m->capacity = 0;
    m->size = 0;
}

static struct chain_restore_disk_pos_entry *chain_restore_disk_pos_row(
    const struct chain_restore_disk_pos_map *m, size_t ordinal)
{
    return &m->chunks[ordinal / CHAIN_RESTORE_POS_CHUNK_ROWS]
                     [ordinal % CHAIN_RESTORE_POS_CHUNK_ROWS];
}

static struct chain_restore_disk_pos_entry *chain_restore_disk_pos_new_row(
    struct chain_restore_disk_pos_map *m)
{
    size_t ordinal = m->size;
    if (ordinal % CHAIN_RESTORE_POS_CHUNK_ROWS == 0) {
        m->chunks[ordinal / CHAIN_RESTORE_POS_CHUNK_ROWS] =
            zcl_malloc(CHAIN_RESTORE_POS_CHUNK_ROWS * sizeof(struct chain_restore_disk_pos_entry),
                       "chain_restore/disk_pos_rows");
        if (!m->chunks[ordinal / CHAIN_RESTORE_POS_CHUNK_ROWS])
            return NULL;
    }
    return chain_restore_disk_pos_row(m, ordinal);
}

/* Capacity is a power of two. Its low mask bits hold the row ordinal; the
 * remaining bits carry a hash tag and a high occupied bit, so zero is empty.
 * The tag is only a filter: a match still requires the entire 256-bit hash. */
static size_t chain_restore_disk_pos_tag(const struct chain_restore_disk_pos_map *m,
                                         uint64_t key)
{
    size_t mask = m->capacity - 1;
    if (m->capacity <= UINT32_MAX)
        return ((uint32_t)(key >> 32) | UINT32_C(0x80000000)) & ~(uint32_t)mask;
    return ((size_t)key | (SIZE_MAX - (SIZE_MAX >> 1))) & ~mask;
}

static size_t chain_restore_disk_pos_slot_get(const struct chain_restore_disk_pos_map *m,
                                              size_t slot)
{
    return m->capacity <= UINT32_MAX ? ((const uint32_t *)m->slots)[slot]
                                      : ((const size_t *)m->slots)[slot];
}

static void chain_restore_disk_pos_slot_set(struct chain_restore_disk_pos_map *m,
                                             size_t slot, size_t value)
{
    if (m->capacity <= UINT32_MAX)
        ((uint32_t *)m->slots)[slot] = (uint32_t)value;
    else
        ((size_t *)m->slots)[slot] = value;
}

static bool chain_restore_disk_pos_map_put(
    struct chain_restore_disk_pos_map *m,
    const struct uint256 *hash,
    int file,
    unsigned int pos)
{
    if (!m || !m->slots || m->capacity == 0)
        return false;
    uint64_t key = chain_restore_hash_key(hash);
    size_t mask = m->capacity - 1;
    size_t idx = key & mask;
    size_t tag = chain_restore_disk_pos_tag(m, key);
    for (size_t i = 0; i < m->capacity; i++) {
        size_t slot = (idx + i) & (m->capacity - 1);
        size_t encoded = chain_restore_disk_pos_slot_get(m, slot);
        if (!encoded) {
            struct chain_restore_disk_pos_entry *e = chain_restore_disk_pos_new_row(m);
            if (!e)
                return false;
            e->hash = *hash;
            e->file = file;
            e->pos = pos;
            chain_restore_disk_pos_slot_set(m, slot, tag | m->size);
            m->size++;
            return true;
        }
        if ((encoded & ~mask) != tag)
            continue;
        struct chain_restore_disk_pos_entry *e = chain_restore_disk_pos_row(m, encoded & mask);
        if (uint256_eq(&e->hash, hash)) {
            e->file = file;
            e->pos = pos;
            return true;
        }
    }
    return false;
}

static const struct chain_restore_disk_pos_entry *
chain_restore_disk_pos_map_find(
    const struct chain_restore_disk_pos_map *m,
    const struct uint256 *hash)
{
    if (!m || !m->slots || m->capacity == 0)
        return NULL;
    uint64_t key = chain_restore_hash_key(hash);
    size_t mask = m->capacity - 1;
    size_t idx = key & mask;
    size_t tag = chain_restore_disk_pos_tag(m, key);
    for (size_t i = 0; i < m->capacity; i++) {
        size_t slot = (idx + i) & (m->capacity - 1);
        size_t encoded = chain_restore_disk_pos_slot_get(m, slot);
        if (!encoded)
            return NULL;
        if ((encoded & ~mask) != tag)
            continue;
        const struct chain_restore_disk_pos_entry *e = chain_restore_disk_pos_row(m, encoded & mask);
        if (uint256_eq(&e->hash, hash))
            return e;
    }
    return NULL;
}

#ifdef ZCL_TESTING
#if SIZE_MAX > UINT32_MAX
static bool chain_restore_disk_pos_test_wide_slot(void)
{
    size_t slot = 0;
    struct chain_restore_disk_pos_map wide = { .slots = &slot,
        .capacity = ((size_t)UINT32_MAX + 1) * 2 };
    size_t tag = chain_restore_disk_pos_tag(&wide, UINT64_C(0x123456789abcdef0));
    size_t ordinal = (size_t)UINT32_MAX + 17;
    size_t value = tag | ordinal;
    chain_restore_disk_pos_slot_set(&wide, 0, value);
    return tag != 0 && chain_restore_disk_pos_slot_get(&wide, 0) == value &&
           (value & (wide.capacity - 1)) == ordinal;
}
#endif

/* Exercise full-hash collision filtering and the wide slot encoding without
 * allocating a multi-billion-slot table. */
bool chain_restore_disk_pos_test_tags(void)
{
    struct chain_restore_disk_pos_map m = {0};
    if (chain_restore_disk_pos_map_init(&m, SIZE_MAX)) {
        chain_restore_disk_pos_map_free(&m);
        return false;
    }
    if (!chain_restore_disk_pos_map_init(&m, 2))
        return false; // raw-return-ok:fixture-allocation-refused
    struct uint256 a = {0}, b = {0}, missing = {0};
    a.data[31] = 1;
    b.data[31] = 2;
    missing.data[31] = 3;
    bool ok = chain_restore_disk_pos_map_put(&m, &a, 0, 10) &&
              chain_restore_disk_pos_map_put(&m, &b, 1, 20) &&
              chain_restore_disk_pos_map_put(&m, &a, 2, 30);
    const struct chain_restore_disk_pos_entry *ea = chain_restore_disk_pos_map_find(&m, &a);
    const struct chain_restore_disk_pos_entry *eb = chain_restore_disk_pos_map_find(&m, &b);
    ok = ok && m.size == 2 && ea && eb && ea->file == 2 && ea->pos == 30 &&
         eb->file == 1 && eb->pos == 20 && !chain_restore_disk_pos_map_find(&m, &missing);
    chain_restore_disk_pos_map_free(&m);
#if SIZE_MAX > UINT32_MAX
    ok = ok && chain_restore_disk_pos_test_wide_slot();
#endif
    return ok;
}
#endif

static bool chain_restore_scan_args_ok(const char *datadir,
                                       const struct chain_restore_disk_pos_map *map)
{
    return datadir && datadir[0] && map;
}

static long chain_restore_block_file_size(FILE *f)
{
    if (fseek(f, 0, SEEK_END) != 0)
        return -1; // raw-return-ok:logged-by-file-scanner
    long size = ftell(f);
    if (fseek(f, 0, SEEK_SET) != 0)
        return -1; // raw-return-ok:logged-by-file-scanner
    return size;
}

static bool chain_restore_index_block_frame(
    FILE *f, int file_num, long data_pos, uint32_t block_size,
    struct chain_restore_disk_pos_map *map, int *blocks)
{
    unsigned char buf[4 + 32 + 32 + 32 + 4 + 4 + 32 + 9 + MAX_SOLUTION_SIZE];
    size_t want = block_size < sizeof(buf) ? (size_t)block_size : sizeof(buf);
    if (fread(buf, 1, want, f) != want)
        LOG_FAIL("chain_restore", "short header read in block file %d", file_num);
    if (want < block_size && fseek(f, data_pos + (long)block_size, SEEK_SET) != 0)
        LOG_FAIL("chain_restore", "cannot advance in block file %d", file_num);

    struct byte_stream stream;
    stream_init_from_data(&stream, buf, want);
    struct block_header header;
    block_header_init(&header);
    bool decoded = block_header_deserialize(&header, &stream);
    stream_free(&stream);
    if (decoded) {
        struct uint256 hash;
        block_header_get_hash(&header, &hash);
        if (!chain_restore_disk_pos_map_put(map, &hash, file_num,
                                            (unsigned int)data_pos))
            LOG_FAIL("chain_restore", "cannot index header in block file %d", file_num);
        (*blocks)++;
    }
    return true;
}

static bool chain_restore_index_block_file(
    FILE *f, const unsigned char *magic, int file_num,
    struct chain_restore_disk_pos_map *map, int *blocks)
{
        long file_size = chain_restore_block_file_size(f);
        if (file_size < 0)
            LOG_FAIL("chain_restore", "cannot measure block file %d", file_num);
        unsigned char prefix[8];
        while (fread(prefix, 1, sizeof(prefix), f) == sizeof(prefix)) {
            if (memcmp(prefix, magic, 4) != 0) {
                const unsigned char *next = memchr(prefix + 1, magic[0], sizeof(prefix) - 1);
                if (next && fseek(f, (long)(next - (prefix + sizeof(prefix))), SEEK_CUR) != 0)
                    LOG_FAIL("chain_restore", "cannot rescan block file %d", file_num);
                continue;
            }
            uint32_t block_size;
            memcpy(&block_size, prefix + 4, sizeof(block_size));
            if (block_size < 4 + 32 + 32 + 32 + 4 + 4 + 32 + 1 ||
                block_size > 4000000) {
                if (fseek(f, -7L, SEEK_CUR) != 0)
                    LOG_FAIL("chain_restore", "cannot rescan block file %d", file_num);
                continue;
            }
            long data_pos = ftell(f);
            if (data_pos < 0 || (uint64_t)data_pos > UINT_MAX)
                LOG_FAIL("chain_restore", "invalid block file %d offset", file_num);
            if (file_size - data_pos < (long)block_size)
                break;
            if (!chain_restore_index_block_frame(f, file_num, data_pos,
                                                  block_size, map, blocks))
                return false; // raw-return-ok:frame-reader-already-logged
        }
    if (ferror(f))
        LOG_FAIL("chain_restore", "cannot read block file %d", file_num);
    return true;
}

static bool chain_restore_scan_block_files(
    const char *datadir,
    struct chain_restore_disk_pos_map *map)
{
    if (!chain_restore_scan_args_ok(datadir, map))
        return false; // raw-return-ok:pure-arg-validation-predicate
    const struct chain_params *cp = chain_params_get();
    const unsigned char *magic = cp->pchMessageStart;
    int files = 0;
    int blocks = 0;

    /* Poll once per blk file: a full scan is O(all blocks on disk) and must
     * not pin a shutdown behind the remaining files. */
    for (int file_num = 0;
         file_num < 9999 && !thread_registry_shutdown_requested();
         file_num++) {
        char path[576];
        if (!chain_restore_block_path(path, sizeof(path), datadir, file_num))
            return false; // raw-return-ok:path-formatter-already-logged
        FILE *f = fopen(path, "rb");
        if (!f) {
            if (errno != ENOENT)
                LOG_FAIL("chain_restore", "cannot open block file %d: %s",
                         file_num, strerror(errno));
            break;
        }
        files++;
        if (!chain_restore_index_block_file(f, magic, file_num, map, &blocks)) {
            fclose(f);
            return false;
        }
        fclose(f);
    }

    if (thread_registry_shutdown_requested())
        printf("[chain-restore] block-file scan aborted on shutdown: "
               "files=%d blocks=%d\n", files, blocks);

    printf("[chain-restore] scanned block files for canonical positions: "
           "files=%d blocks=%d indexed=%zu\n",
           files, blocks, map->size);
    return map->size > 0;
}

static bool chain_restore_read_header_at_pos(
    const char *datadir,
    int file,
    unsigned int pos,
    FILE **cached,
    int *cached_file,
    struct block_header *hdr)
{
    if (!datadir || !datadir[0] || file < 0 || pos == 0 || !hdr)
        return false;
    unsigned char buf[4 + 32 + 32 + 32 + 4 + 4 + 32 + 9 + MAX_SOLUTION_SIZE];
    size_t nread;
    if (!chain_restore_read_header_bytes(datadir, file, pos, cached, cached_file,
                                         buf, sizeof(buf), &nread))
        return false;
    struct byte_stream s;
    stream_init_from_data(&s, buf, nread);
    block_header_init(hdr);
    bool ok = block_header_deserialize(hdr, &s);
    stream_free(&s);
    return ok;
}

/* A descending walk can build skips only after reaching genesis. */
static void chain_restore_finish_block_file_skips(struct active_chain *c,
                                                   int tip_h, int populated)
{
    if (populated > 0 && populated - 1 == tip_h &&
        !thread_registry_shutdown_requested()) {
        zcl_mutex_lock(&c->write_lock);
        chain_restore_rebuild_skip_from_genesis(c, tip_h);
        zcl_mutex_unlock(&c->write_lock);
    }
}

int chain_restore_rebuild_active_chain_from_block_files(
    struct main_state *ms,
    struct block_index *tip,
    const char *datadir)
{
    if (!chain_restore_disk_walk_args_ok(ms, tip, datadir) ||
        !tip->phashBlock)
        return 0;

    struct chain_restore_disk_pos_map pos_map = {0};
    size_t expected = block_map_count(&ms->map_block_index);
    if (!chain_restore_disk_pos_map_init(&pos_map, expected ? expected : 4096))
        return 0;
    if (!chain_restore_scan_block_files(datadir, &pos_map)) {
        chain_restore_disk_pos_map_free(&pos_map);
        return 0;
    }

    struct active_chain *c = &ms->chain_active;
    struct uint256 want = *tip->phashBlock;
    struct block_index *child = NULL;
    int populated = 0;
    int repaired = 0;
    FILE *cached = NULL;
    int cached_file = -1;

    /* Same O(chain) witness as _from_disk (and its FULL block-file scan above,
     * chain_restore_scan_block_files, is itself O(all blocks on disk)): this
     * variant also walks tip->genesis, bounded by tip->nHeight+1, never a delta.
     * Shares the counter so the total names the boot's rebuild. Reached on the
     * SAME unclean-warm-restart path documented on _from_disk's counter above —
     * not cold seeds only. */
    atomic_uint_least64_t *scan_ctr =
        boot_scan_counter("chain_restore.disk_rebuild_rows");
    /* Same per-height shutdown poll as _from_disk. */
    for (int h = tip->nHeight;
         h >= 0 && !thread_registry_shutdown_requested(); h--) {
        boot_scan_bump(scan_ctr);
        const struct chain_restore_disk_pos_entry *pos =
            chain_restore_disk_pos_map_find(&pos_map, &want);
        if (!pos)
            break;
        int file = pos->file;
        struct block_header hdr;
        if (!chain_restore_read_header_at_pos(datadir, file, pos->pos,
                                              &cached, &cached_file, &hdr))
            break;
        struct uint256 disk_hash;
        block_header_get_hash(&hdr, &disk_hash);
        if (!uint256_eq(&disk_hash, &want))
            break;
        struct block_index *cur =
            block_map_find(&ms->map_block_index, &want);
        if (!cur)
            break;

        if (!block_index_set_merkle_nonce(cur, &hdr.hashMerkleRoot, &hdr.nNonce))
            break;
        cur->nHeight = h;
        cur->nFile = file;
        cur->nDataPos = pos->pos;
        cur->nStatus |= BLOCK_HAVE_DATA;
        cur->nVersion = hdr.nVersion;
        cur->hashFinalSaplingRoot = hdr.hashFinalSaplingRoot;
        cur->nTime = hdr.nTime;
        cur->nBits = hdr.nBits;
        cur->pskip = NULL;
        cur->pprev = NULL;
        if (child) {
            child->pprev = cur;
            block_index_build_skip(child);
        }
        chain_restore_disk_store_slot(c, h, cur);
        populated++;
        repaired++;
        child = cur;
        want = hdr.hashPrevBlock;
    }

    if (child)
        child->pprev = NULL;
    chain_restore_finish_block_file_skips(c, tip->nHeight, populated);
    chain_restore_close_block_file(cached);
    chain_restore_disk_pos_map_free(&pos_map);
    printf("[chain-restore] block-file ancestry rebuilt active chain: "
           "tip_h=%d populated=%d repaired=%d\n",
           tip->nHeight, populated, repaired);
    return populated;
}
