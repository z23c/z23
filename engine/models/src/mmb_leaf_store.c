/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * MMB Leaf Store — persistent flat file of MMB leaf hashes.
 * Memory-mapped for FlyClient proof building (mmb_prove).
 *
 * 3M blocks × 32 bytes = 96 MB on disk, mmap'd for O(1) access. */

#include "models/mmb_leaf_store.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "chain/mmr.h"                  /* MMR_COMMITMENT_INTERVAL boundary */
#include "crypto/sha3.h"                /* sha3_256_x4 4-way batch hashing */
#include "storage/coins_kv.h"           /* boundary utxo_root read */
#include "storage/progress_store.h"     /* progress_store_db() handle */
#include "platform/time_compat.h"
#include "platform/file_sync.h"
#include "platform/positioned_io.h"
#include "util/log_macros.h"
#include "validation/chainstate.h"
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <time.h>

#if defined(_WIN32)
#include <io.h>
#define zcl_ftruncate(fd, length) _chsize_s((fd), (length))
#define ZCL_LEAF_STORE_OPEN_FLAGS (O_RDWR | O_CREAT | O_BINARY)
#else
#define zcl_ftruncate(fd, length) ftruncate((fd), (length))
#define ZCL_LEAF_STORE_OPEN_FLAGS (O_RDWR | O_CREAT)
#endif

#define MMB_LEAF_BATCH 1024u
#define MMB_LEAF_PAR_SHARDS 4u
#define MMB_LEAF_PAR_SLICE 16384u
#define MMB_LEAF_PAR_MIN 16384
/* Largest leaf index whose 32 bytes still end inside a signed off_t. */
#define MMB_LEAF_INDEX_LIMIT ((((uint64_t)INT64_MAX) - 32u) / 32u)

#ifdef ZCL_TESTING
static int g_mmb_rebuild_parallel_min = MMB_LEAF_PAR_MIN;
void mmb_leaf_store_test_set_parallel_min(int min_leaves)
{
    g_mmb_rebuild_parallel_min = min_leaves > 0 ? min_leaves : MMB_LEAF_PAR_MIN;
}
#endif

static void mmb_leaf_store_unmap(struct mmb_leaf_store *store)
{
    platform_read_mapping_close(&store->mapping);
    store->map = NULL;
    store->capacity = 0;
}

/* Fail closed. The backing file can no longer be trusted through this
 * handle: a torn write that could not be taken back, or a file that is no
 * longer a whole number of leaves. Nothing may append to it or read from it
 * again, so the handle closes instead of guessing. */
static void mmb_leaf_store_invalidate(struct mmb_leaf_store *store)
{
    mmb_leaf_store_unmap(store);
    if (store->fd >= 0 && close(store->fd) != 0)
        LOG_ERROR("mmb_leaf_store", "close failed for %s", store->path);
    store->fd = -1;
    store->open = false;
}

static bool mmb_leaf_store_map(struct mmb_leaf_store *store, size_t size)
{
    if (!platform_read_mapping_open(&store->mapping, store->fd, size)) {
        store->map = NULL;
        store->capacity = 0;
        return false;
    }
    store->map = store->mapping.data;
    store->capacity = (uint64_t)(size / 32u);
    return true;
}

static bool mmb_leaf_store_sync(struct mmb_leaf_store *store)
{
    if (!store->dirty) return true;
    if (platform_data_sync(store->fd) != 0) {
        LOG_FAIL("mmb_leaf_store", "data sync failed for %s", store->path);
    }
    store->dirty = false;
    return true;
}

bool mmb_leaf_store_validate(struct mmb_leaf_store *store,
                             struct ar_errors *errors)
{
    if (!store || !errors) return false;
    ar_errors_clear(errors);
    validates_custom(errors,
        memchr(store->path, 0, sizeof(store->path)) != NULL,
        "path", "must be NUL-terminated");
    validates_string_present(errors, store->path, "path");
    if (ar_errors_any(errors))
        return false;

    struct stat st;
    if (stat(store->path, &st) == 0 && st.st_size > 0) {
        validates_custom(errors,
                         (st.st_size % 32) == 0,
                         "file_size",
                         "must be a multiple of 32 bytes (leaf hash size)");
    }
    return !ar_errors_any(errors);
}

/* Adopt the content already at the open descriptor. A fresh or empty file is
 * an empty store. Anything else must be a regular file holding a whole
 * number of leaves that can be mapped. A torn file, or one whose leaves
 * cannot be read back, refuses the open: the store never answers "open"
 * with nothing readable behind it. */
static bool mmb_leaf_store_attach(struct mmb_leaf_store *store)
{
    struct stat st;
    if (fstat(store->fd, &st) != 0) {
        LOG_ERROR("mmb_leaf_store", "fstat failed for %s", store->path);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        LOG_ERROR("mmb_leaf_store", "%s is not a regular file", store->path);
        return false;
    }
    if (st.st_size <= 0) return true;
    if ((st.st_size % 32) != 0) {
        LOG_ERROR("mmb_leaf_store", "%s holds a partial leaf (%lld bytes)",
                  store->path, (long long)st.st_size);
        return false;
    }
    if ((uintmax_t)st.st_size > SIZE_MAX ||
        !mmb_leaf_store_map(store, (size_t)st.st_size)) {
        LOG_ERROR("mmb_leaf_store", "mmap failed for %s", store->path);
        return false;
    }
    store->num_leaves = (uint64_t)st.st_size / 32;
    return true;
}

bool mmb_leaf_store_open(struct mmb_leaf_store *store, const char *path)
{
    if (!store || !path || !path[0]) return false;
    memset(store, 0, sizeof(*store));
    store->fd = -1;
    platform_read_mapping_init(&store->mapping);
    int path_length = snprintf(store->path, sizeof(store->path), "%s", path);
    if (path_length < 0 || (size_t)path_length >= sizeof(store->path))
        return false;

    struct ar_errors errors;
    if (!mmb_leaf_store_validate(store, &errors)) {
        char msg[512];
        ar_errors_full_messages(&errors, msg, sizeof(msg));
        LOG_FAIL("mmb_leaf_store", "mmb_leaf_store: invalid: %s", msg);
    }

    store->fd = open(path, ZCL_LEAF_STORE_OPEN_FLAGS, 0644);
    if (store->fd < 0) {
        LOG_FAIL("mmb_leaf_store", "mmb_leaf_store: cannot open %s", path);
    }
    if (!mmb_leaf_store_attach(store)) {
        mmb_leaf_store_invalidate(store);
        return false;
    }

    store->open = true;
    return true;
}

void mmb_leaf_store_close(struct mmb_leaf_store *store)
{
    if (!store || !store->open) return;
    mmb_leaf_store_unmap(store);
    if (store->fd >= 0) {
        (void)mmb_leaf_store_sync(store);
        if (close(store->fd) != 0)
            LOG_ERROR("mmb_leaf_store", "close failed for %s", store->path);
        store->fd = -1;
    }
    store->open = false;
}

/* End offset of the backing file, where the next leaf goes. The end must be
 * a leaf boundary with room for one more leaf: a leaf written behind a torn
 * tail would shift every later index. Any other answer closes the store and
 * returns -1. */
static off_t mmb_leaf_store_end(struct mmb_leaf_store *store)
{
    off_t end = lseek(store->fd, 0, SEEK_END);
    if (end >= 0 && (end % 32) == 0 &&
        (uintmax_t)end <= (uintmax_t)INT64_MAX - 32u)
        return end;
    LOG_ERROR("mmb_leaf_store",
              "append refused: %s ends at %lld bytes, not on a leaf boundary",
              store->path, (long long)end);
    mmb_leaf_store_invalidate(store);
    return -1;
}

/* Take back everything past `size` after a torn write. When the kernel
 * refuses, the store closes: a torn tail must never be appended past or
 * read back. */
static void mmb_leaf_store_rollback(struct mmb_leaf_store *store, off_t size)
{
    if (zcl_ftruncate(store->fd, size) == 0 &&
        lseek(store->fd, size, SEEK_SET) >= 0)
        return;
    LOG_ERROR("mmb_leaf_store",
              "rollback to %lld bytes failed for %s; store closed",
              (long long)size, store->path);
    mmb_leaf_store_invalidate(store);
}

bool mmb_leaf_store_append(struct mmb_leaf_store *store,
                           const uint8_t hash[32])
{
    if (!store || !store->open || store->fd < 0 || !hash) return false;

    uint8_t leaf[32];
    memcpy(leaf, hash, sizeof(leaf));
    mmb_leaf_store_unmap(store);

    off_t original_size = mmb_leaf_store_end(store);
    if (original_size < 0) return false;

    size_t written = 0;
    while (written < 32u) {
        ssize_t w = write(store->fd, leaf + written, sizeof(leaf) - written);
        if (w <= 0) {
            LOG_ERROR("mmb_leaf_store", "append wrote %zu of 32 bytes to %s",
                      written, store->path);
            mmb_leaf_store_rollback(store, original_size);
            return false;
        }
        written += (size_t)w;
    }

    store->num_leaves++;
    store->dirty = true;
    return true;
}

/* pwrite until all 32 bytes are in place or the kernel refuses. Returns how
 * many bytes from the start of the leaf were written. */
static size_t mmb_leaf_positioned_bytes(int fd, const uint8_t *bytes,
                                         uint64_t offset)
{
    size_t written = 0;
    while (written < 32u) {
        int64_t n = platform_positioned_write(fd, bytes + written,
                                              32u - written, offset + written);
        if (n <= 0) break;
        written += (size_t)n;
    }
    return written;
}

bool mmb_leaf_store_write_at(struct mmb_leaf_store *store, uint64_t index,
                             const uint8_t hash[32])
{
    if (!store || !store->open || store->fd < 0 || !hash ||
        index >= store->num_leaves || index > MMB_LEAF_INDEX_LIMIT)
        return false;
    uint64_t offset = index * 32u;
    /* The committed leaf is read before it is overwritten: a repair that
     * could not give the old bytes back on failure does not start. */
    uint8_t old[32];
    if (platform_positioned_read(store->fd, old, 32u, offset) != 32)
        return false;
    size_t written = mmb_leaf_positioned_bytes(store->fd, hash, offset);
    if (written == 32u) {
        store->dirty = true;
        return true;
    }
    /* Torn repair: put back at least the bytes the failed write moved. */
    LOG_ERROR("mmb_leaf_store",
              "leaf repair at index %llu wrote %zu of 32 bytes to %s",
              (unsigned long long)index, written, store->path);
    if (written == 0 ||
        mmb_leaf_positioned_bytes(store->fd, old, offset) >= written)
        return false;
    mmb_leaf_store_invalidate(store);
    return false;
}

bool mmb_leaf_store_remap(struct mmb_leaf_store *store)
{
    if (!store || !store->open || store->fd < 0)
        return false;

    mmb_leaf_store_unmap(store);

    struct stat st;
    if (fstat(store->fd, &st) != 0 || st.st_size <= 0)
        return false;
    if ((st.st_size % 32) != 0) {
        mmb_leaf_store_invalidate(store);
        return false;
    }
    if (!mmb_leaf_store_sync(store))
        LOG_FAIL("mmb_leaf_store", "sync before remap failed for %s",
                store->path);

    store->num_leaves = (uint64_t)st.st_size / 32;
    if ((uintmax_t)st.st_size > SIZE_MAX) return false;
    return mmb_leaf_store_map(store, (size_t)st.st_size);
}

const uint8_t *mmb_leaf_store_get(const struct mmb_leaf_store *store,
                                  uint64_t index)
{
    if (!store || !store->map || index >= store->num_leaves)
        return NULL;
    if (index > (uint64_t)(SIZE_MAX / 32u)) return NULL;
    size_t offset = (size_t)index * 32u;
    if (offset > store->mapping.size ||
        store->mapping.size - offset < 32u) return NULL;
    return store->map + offset;
}

const uint8_t (*mmb_leaf_store_all(const struct mmb_leaf_store *store))[32]
{
    if (!store || !store->map || store->num_leaves == 0 ||
        store->num_leaves > store->mapping.size / 32u)
        return NULL;
    return (const uint8_t (*)[32])store->map;
}

size_t mmb_leaf_store_release_residency(struct mmb_leaf_store *store)
{
    if (!store || !store->map) return 0;
    /* MADV_DONTNEED on this PROT_READ MAP_PRIVATE mapping only drops the
     * page-table entries; a later read refaults the same file bytes. The
     * store owns the mapping, so the release lives here, not at the call
     * sites that finish a full scan. */
    return platform_read_mapping_release_below(&store->mapping, 0,
                                               store->mapping.size);
}

/* What one active-chain height yields for the leaf store. */
enum mmb_leaf_lookup_result {
    MMB_LEAF_LOOKUP_ERROR = -1,  /* a boundary root that may exist is unreadable */
    MMB_LEAF_LOOKUP_ABSENT = 0,  /* no block index or hash at this height */
    MMB_LEAF_LOOKUP_OK = 1
};

/* Boundary utxo_root for one height: 1 read, 0 when none applies or none was
 * recorded (the zero sentinel is then the recorded truth), -1 when a root
 * that may exist could not be read back. */
static int mmb_leaf_boundary_root(int height, uint8_t utxo_root[32])
{
    if (height <= 0 || height % MMR_COMMITMENT_INTERVAL != 0)
        return 0;
    sqlite3 *pdb = progress_store_db();
    bool found = false;
    if (!pdb || !coins_kv_boundary_root_get(pdb, height, utxo_root, &found)) {
        LOG_ERROR("mmb_leaf_store",
                  "boundary utxo_root for height %d cannot be read", height);
        return MMB_LEAF_LOOKUP_ERROR;
    }
    if (!found) memset(utxo_root, 0, 32);
    return 1;
}

/* The single construction of one MMB leaf hash from the active chain.
 *
 * The same leaf is also built by rpc_blockchain_mmb_catchup
 * (blockchain_controller.c) and by tip_finalize_post_step.c; coins_kv.h
 * requires all of them to stamp the IDENTICAL boundary utxo_root. Those two
 * keep their own copies; if this construction changes, change them too.
 *
 * Three answers, so no caller has to use a leaf it does not have:
 *  - ABSENT: the height has no block index, no hash, or a window slot that
 *    names another height. The caller skips it, so a store index is NOT
 *    always the height.
 *  - ERROR: a boundary root that may exist could not be read. That is not
 *    "never recorded": the zero sentinel would then stand in for a root the
 *    live path did stamp. No leaf is built.
 *  - OK: out holds the leaf hash.
 * Nothing is written to out for ABSENT or ERROR. */
static int mmb_leaf_lookup(const struct active_chain *chain, int height,
                           uint8_t out[32])
{
    if (!chain || !out || height < 0) return MMB_LEAF_LOOKUP_ABSENT;
    const struct block_index *bi = active_chain_at(chain, height);
    if (!bi || !bi->phashBlock || bi->nHeight != height)
        return MMB_LEAF_LOOKUP_ABSENT;

    /* Reproduce the boundary utxo_root the live connect path recorded so a
     * rebuilt leaf hash is byte-identical to it (the store keeps only the
     * 32-byte hash, not the root). A missing boundary entry → zero
     * sentinel: that height's hash matches what the live path produced
     * before it had a root, never a forged binding. */
    uint8_t utxo_root[32] = {0};
    if (mmb_leaf_boundary_root(bi->nHeight, utxo_root) < 0)
        return MMB_LEAF_LOOKUP_ERROR;

    struct mmb_leaf leaf;
    mmb_leaf_from_block(&leaf,
        bi->phashBlock->data,
        bi->nHeight, bi->nTime, bi->nBits,
        bi->hashFinalSaplingRoot.data,
        (const uint8_t *)bi->nChainWork.pn,
        utxo_root);
    mmb_hash_leaf(&leaf, out);
    return MMB_LEAF_LOOKUP_OK;
}

bool mmb_leaf_store_hash_at(const void *chain_active_ptr, int height,
                            uint8_t out[32])
{
    return mmb_leaf_lookup((const struct active_chain *)chain_active_ptr,
                           height, out) == MMB_LEAF_LOOKUP_OK;
}

/* Commit a batch of leaves at the end of the file. Whole leaves that land
 * stay, and a torn one is taken back. False when the batch did not all
 * land; the caller must not offer the same batch again. */
static bool mmb_leaf_flush(struct mmb_leaf_store *store, const uint8_t *bytes,
                           size_t leaves, uint64_t *count)
{
    off_t original = mmb_leaf_store_end(store);
    if (original < 0) return false;
    size_t written = 0, total = leaves * 32u;
    while (written < total) {
        ssize_t n = write(store->fd, bytes + written, total - written);
        if (n <= 0) break;
        written += (size_t)n;
    }
    size_t complete = written == total ? leaves : written / 32u;
    store->num_leaves += complete;
    *count += complete;
    if (complete) store->dirty = true;
    if (written == total) return true;
    LOG_ERROR("mmb_leaf_store", "batch append wrote %zu of %zu bytes to %s",
              written, total, store->path);
    mmb_leaf_store_rollback(store, original + (off_t)(complete * 32u));
    return false;
}

void mmb_hash_leaves_x4(const struct mmb_leaf leaves[4], uint8_t out[4][32])
{
    uint8_t preimages[4][1 + MMB_LEAF_PREIMAGE_SIZE];
    const uint8_t *msgs[4];
    size_t lens[4];
    for (size_t lane = 0; lane < 4; lane++) {
        preimages[lane][0] = MMB_TAG_LEAF;
        memcpy(preimages[lane] + 1, leaves[lane].block_hash, 32);
        zcl_write_u32_le(preimages[lane] + 33, leaves[lane].height);
        zcl_write_u32_le(preimages[lane] + 37, leaves[lane].timestamp);
        zcl_write_u32_le(preimages[lane] + 41, leaves[lane].nBits);
        memcpy(preimages[lane] + 45, leaves[lane].sapling_root, 32);
        memcpy(preimages[lane] + 77, leaves[lane].chain_work, 32);
        memcpy(preimages[lane] + 109, leaves[lane].utxo_root, 32);
        msgs[lane] = preimages[lane];
        lens[lane] = sizeof(preimages[lane]);
    }
    sha3_256_x4(msgs, lens, out);
}

static int mmb_leaf_build_cached(const struct active_chain *chain, int height,
                                 const struct coins_kv_boundary_roots *roots,
                                 bool roots_loaded, struct mmb_leaf *out)
{
    if (!chain || !out || height < 0)
        return MMB_LEAF_LOOKUP_ABSENT;
    const struct block_index *bi = active_chain_at(chain, height);
    if (!bi || !bi->phashBlock || bi->nHeight != height)
        return MMB_LEAF_LOOKUP_ABSENT;

    uint8_t utxo_root[32] = {0};
    if (bi->nHeight > 0 && bi->nHeight % MMR_COMMITMENT_INTERVAL == 0) {
        if (!roots_loaded) {
            LOG_ERROR("mmb_leaf_store",
                      "boundary utxo_root for height %d cannot be read",
                      bi->nHeight);
            return MMB_LEAF_LOOKUP_ERROR;
        }
        if (!coins_kv_boundary_roots_find(roots, bi->nHeight, utxo_root))
            memset(utxo_root, 0, sizeof(utxo_root));
    }
    mmb_leaf_from_block(out, bi->phashBlock->data, bi->nHeight, bi->nTime,
                        bi->nBits, bi->hashFinalSaplingRoot.data,
                        (const uint8_t *)bi->nChainWork.pn, utxo_root);
    return MMB_LEAF_LOOKUP_OK;
}

static void mmb_leaf_hash_pending(const struct mmb_leaf pending[4],
                                  size_t n_pending, uint8_t *batch,
                                  size_t *used)
{
    if (n_pending == 4) {
        uint8_t hashes[4][32];
        mmb_hash_leaves_x4(pending, hashes);
        memcpy(batch + (*used) * 32u, hashes, 4u * 32u);
        *used += 4u;
        return;
    }
    for (size_t i = 0; i < n_pending; i++) {
        mmb_hash_leaf(&pending[i], batch + (*used) * 32u);
        (*used)++;
    }
}

struct mmb_leaf_par_shard {
    const struct active_chain *chain;
    const struct coins_kv_boundary_roots *roots;
    uint8_t *out_buf;
    size_t out_count;
    int start_height;
    int end_height;
    int err_height;
    bool roots_loaded;
};

static void mmb_leaf_par_shard_run(struct mmb_leaf_par_shard *s)
{
    struct mmb_leaf pending[4];
    size_t n_pending = 0;
    s->out_count = 0;
    s->err_height = -1;
    for (uint32_t u = (uint32_t)s->start_height;
         u <= (uint32_t)s->end_height; u++) {
        int h = (int)u;
        int lookup = mmb_leaf_build_cached(s->chain, h, s->roots,
                                           s->roots_loaded,
                                           &pending[n_pending]);
        if (lookup == MMB_LEAF_LOOKUP_ABSENT) continue;
        if (lookup < 0) {
            s->err_height = h;
            break;
        }
        n_pending++;
        if (n_pending < 4) continue;
        mmb_leaf_hash_pending(pending, n_pending, s->out_buf, &s->out_count);
        n_pending = 0;
    }
    if (n_pending > 0)
        mmb_leaf_hash_pending(pending, n_pending, s->out_buf, &s->out_count);
}

static void *mmb_leaf_par_shard_thread(void *arg)
{
    mmb_leaf_par_shard_run((struct mmb_leaf_par_shard *)arg);
    return NULL;
}

static uint64_t mmb_leaf_store_write_range_serial(
    struct mmb_leaf_store *store,
    const struct active_chain *chain,
    const struct coins_kv_boundary_roots *roots,
    bool roots_loaded,
    int from_height, int tip)
{
    uint64_t count = 0;
    uint8_t batch[MMB_LEAF_BATCH * 32u];
    struct mmb_leaf pending[4];
    size_t used = 0;
    size_t n_pending = 0;

    /* uint32_t: at a tip of INT_MAX the last h++ would overflow an int. */
    for (uint32_t u = (uint32_t)from_height; u <= (uint32_t)tip; u++) {
        int h = (int)u;
        int lookup = mmb_leaf_build_cached(chain, h, roots, roots_loaded,
                                           &pending[n_pending]);
        if (lookup == MMB_LEAF_LOOKUP_ABSENT) continue;
        if (lookup < 0) {
            LOG_ERROR("mmb_leaf_store",
                      "append run stopped at h=%d: boundary utxo_root "
                      "unreadable (%s)", h, store->path);
            break;
        }
        n_pending++;
        if (n_pending < 4) continue;
        mmb_leaf_hash_pending(pending, n_pending, batch, &used);
        n_pending = 0;
        if (used < MMB_LEAF_BATCH) continue;
        bool flushed = mmb_leaf_flush(store, batch, used, &count);
        used = 0;
        if (!flushed) {
            LOG_ERROR("mmb_leaf_store",
                      "append run stopped at h=%d: write failed (%s)",
                      h, store->path);
            break;
        }
    }
    if (n_pending > 0)
        mmb_leaf_hash_pending(pending, n_pending, batch, &used);
    if (used && !mmb_leaf_flush(store, batch, used, &count))
        LOG_ERROR("mmb_leaf_store",
                  "append run: last %zu leaves not written to %s",
                  used, store->path);
    return count;
}

static bool mmb_leaf_par_flush_shards(struct mmb_leaf_store *store,
                                      const struct mmb_leaf_par_shard *shards,
                                      size_t nshards, uint64_t *count)
{
    for (size_t i = 0; i < nshards; i++) {
        if (shards[i].out_count > 0 &&
            !mmb_leaf_flush(store, shards[i].out_buf, shards[i].out_count,
                            count)) {
            LOG_ERROR("mmb_leaf_store",
                      "append run stopped at h=%d: write failed (%s)",
                      shards[i].end_height, store->path);
            return false;
        }
        if (shards[i].err_height >= 0) {
            LOG_ERROR("mmb_leaf_store",
                      "append run stopped at h=%d: boundary utxo_root "
                      "unreadable (%s)", shards[i].err_height, store->path);
            return false;
        }
    }
    return true;
}

static bool mmb_leaf_par_wave(struct mmb_leaf_store *store,
                              const struct active_chain *chain,
                              const struct coins_kv_boundary_roots *roots,
                              bool roots_loaded, uint8_t *wave_buf,
                              int wave_start, int wave_end, uint64_t *count)
{
    int64_t wave_len = (int64_t)wave_end - (int64_t)wave_start + 1;
    size_t nshards = wave_len >= (int64_t)MMB_LEAF_PAR_SHARDS
                         ? MMB_LEAF_PAR_SHARDS
                         : (size_t)wave_len;
    struct mmb_leaf_par_shard shards[MMB_LEAF_PAR_SHARDS];
    pthread_t th[MMB_LEAF_PAR_SHARDS];
    bool started[MMB_LEAF_PAR_SHARDS] = {0};

    for (size_t i = 0; i < nshards; i++) {
        int64_t s0 = (int64_t)wave_start + (wave_len * (int64_t)i) / (int64_t)nshards;
        int64_t s1 = (int64_t)wave_start + (wave_len * (int64_t)(i + 1)) / (int64_t)nshards - 1;
        shards[i] = (struct mmb_leaf_par_shard){
            .chain = chain,
            .roots = roots,
            .out_buf = wave_buf + i * MMB_LEAF_PAR_SLICE * 32u,
            .start_height = (int)s0,
            .end_height = (int)s1,
            .err_height = -1,
            .roots_loaded = roots_loaded,
        };
    }
    for (size_t i = 1; i < nshards; i++) {
        /* raw-pthread-ok: bounded short-lived wave shard joined before return */
        if (pthread_create(&th[i], NULL, mmb_leaf_par_shard_thread,
                           &shards[i]) == 0)
            started[i] = true;
    }
    mmb_leaf_par_shard_run(&shards[0]);
    for (size_t i = 1; i < nshards; i++) {
        if (!started[i])
            mmb_leaf_par_shard_run(&shards[i]);
    }
    for (size_t i = 1; i < nshards; i++) {
        if (started[i])
            (void)pthread_join(th[i], NULL);
    }
    return mmb_leaf_par_flush_shards(store, shards, nshards, count);
}

/* Append the leaves for heights [from_height, tip] in order, skipping the
 * heights that have no leaf. The run stops at the first leaf that cannot be
 * built or written and keeps every whole leaf before it. */
static uint64_t mmb_leaf_store_write_range(struct mmb_leaf_store *store,
                                           const struct active_chain *chain,
                                           int from_height, int tip)
{
    struct coins_kv_boundary_roots roots = {0};
    sqlite3 *pdb = progress_store_db();
    bool roots_loaded = pdb && coins_kv_boundary_roots_load_all(pdb, &roots);

#ifdef ZCL_TESTING
    int min_par = g_mmb_rebuild_parallel_min;
#else
    int min_par = MMB_LEAF_PAR_MIN;
#endif
    int64_t total = (int64_t)tip - (int64_t)from_height + 1;
    uint8_t *wave_buf = NULL;
    if (total >= (int64_t)min_par)
        wave_buf = zcl_malloc(MMB_LEAF_PAR_SHARDS * MMB_LEAF_PAR_SLICE * 32u,
                              "mmb_leaf_wave");
    uint64_t count = 0;
    if (!wave_buf) {
        count = mmb_leaf_store_write_range_serial(store, chain, &roots,
                                                  roots_loaded, from_height, tip);
        coins_kv_boundary_roots_free(&roots);
        return count;
    }

    int64_t wave_span = (int64_t)MMB_LEAF_PAR_SHARDS * (int64_t)MMB_LEAF_PAR_SLICE;
    int64_t cur = from_height;
    while (cur <= (int64_t)tip) {
        int64_t end = cur + wave_span - 1;
        if (end > (int64_t)tip)
            end = (int64_t)tip;
        if (!mmb_leaf_par_wave(store, chain, &roots, roots_loaded, wave_buf,
                               (int)cur, (int)end, &count))
            break;
        cur = end + 1;
    }
    free(wave_buf);
    coins_kv_boundary_roots_free(&roots);
    return count;
}

/* Restore the read-only view after a run of appends. An empty file has
 * nothing to map. A file that cannot be mapped back is logged, never
 * hidden: every read then answers NULL. */
static void mmb_leaf_store_remap_after_write(struct mmb_leaf_store *store)
{
    if (store->open && store->num_leaves > 0 &&
        !mmb_leaf_store_remap(store))
        LOG_ERROR("mmb_leaf_store", "remap failed after writing %s",
                  store->path);
}

/* Append the leaves for heights [from_height, tip] to the open store. The
 * caller guarantees the existing store is a valid prefix. Returns the number
 * of leaves appended: heights without a leaf are skipped, and the run stops
 * at the first leaf that cannot be built or written. */
uint64_t mmb_leaf_store_extend(struct mmb_leaf_store *store,
                               const void *chain_active_ptr,
                               int from_height)
{
    if (!store || !store->open || store->fd < 0 || !chain_active_ptr ||
        from_height < 0)
        return 0;
    const struct active_chain *chain =
        (const struct active_chain *)chain_active_ptr;
    int height = active_chain_height(chain);
    if (height < from_height) return 0;

    mmb_leaf_store_unmap(store);
    uint64_t count = mmb_leaf_store_write_range(store, chain, from_height,
                                                height);
    /* The remap boundary is also the durability boundary for the extension. */
    mmb_leaf_store_remap_after_write(store);
    return count;
}

uint64_t mmb_leaf_store_rebuild(struct mmb_leaf_store *store,
                                const void *chain_active_ptr)
{
    if (!store || !store->open || store->fd < 0 || !chain_active_ptr)
        return 0;

    const struct active_chain *chain =
        (const struct active_chain *)chain_active_ptr;
    int height = active_chain_height(chain);
    if (height < 0) return 0;

    /* Unmap before the truncate: a page of a mapping cut down by ftruncate
     * raises SIGBUS on its next read. */
    mmb_leaf_store_unmap(store);
    if (zcl_ftruncate(store->fd, 0) != 0) {
        LOG_ERROR("mmb_leaf_store",
                  "rebuild cannot truncate %s; committed leaves kept",
                  store->path);
        /* Show the committed file again, or close if that is impossible. */
        if (store->num_leaves > 0 && !mmb_leaf_store_remap(store))
            mmb_leaf_store_invalidate(store);
        return 0;
    }
    store->num_leaves = 0;
    store->dirty = true;

    int64_t t0 = platform_time_monotonic_us();
    uint64_t count = mmb_leaf_store_write_range(store, chain, 0, height);
    int64_t elapsed = (platform_time_monotonic_us() - t0) / 1000000LL;

    printf("[mmb_leaf_store] Built %llu leaf hashes in %llds (%s)\n",
           (unsigned long long)count, (long long)elapsed, store->path);

    /* The remap boundary is also the durability boundary for the rebuild. */
    mmb_leaf_store_remap_after_write(store);

    return count;
}
