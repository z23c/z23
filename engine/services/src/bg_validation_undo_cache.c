/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Walk-scoped readers for background validation undo.
 * rev%05d.dat is framed as [4B pchMessageStart][4B u32_le payload_size]
 * immediately before the undo payload at nPos (disk_block_io.c writes the
 * payload offset; undo_rev_index.c walks the same 8-byte head). A matching
 * frame is read at payload size. Anything else keeps the historical capped
 * read so an unframed fixture still parses. The rev handle, scratch buffer,
 * and read-only progress connection live in thread-local storage and are
 * dropped by bg_validation_undo_cache_reset() (worker exit and tests). */

// one-result-type-ok:walk-scoped-undo-reader-cache

#include "bg_validation_internal.h"

#include "base/serialize_le.h"
#include "chain/chain.h"
#include "coins/undo.h"
#include "core/serialize.h"
#include "jobs/utxo_apply_delta_undo.h"
#include "platform/positioned_file.h"
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#define UNDO_READ_MAX      (4u * 1024u * 1024u)
#define UNDO_SCRATCH_BASE  (64u * 1024u)
#define UNDO_SCRATCH_KEEP  (256u * 1024u)
#define UNDO_FRAME_HEAD    8u
#define UNDO_PATH_MAX      512

struct bg_undo_cache {
    char datadir[UNDO_PATH_MAX];
    int nfile;
    bool rev_open;
    struct platform_positioned_file rev;
    uint64_t rev_size;
    uint64_t rev_dev;
    uint64_t rev_ino;
    int64_t rev_mtime_s;
    uint32_t rev_mtime_ns;
    uint8_t *buf;
    size_t cap;
    char reader_path[PROGRESS_STORE_PATH_MAX];
    uint64_t reader_epoch;
    sqlite3 *reader;
    uint64_t bytes_read;
    uint64_t rev_opens;
    uint64_t reader_opens;
};

static pthread_key_t g_undo_key;
static pthread_once_t g_undo_once = PTHREAD_ONCE_INIT;
static bool g_undo_key_ok;

static _Atomic uint64_t g_undo_from_delta_blocks;

uint64_t bg_validation_undo_from_delta_blocks(void)
{
    return atomic_load(&g_undo_from_delta_blocks);
}

static void undo_cache_destroy(void *p)
{
    struct bg_undo_cache *c = p;
    if (!c)
        return;
    if (c->rev_open)
        platform_positioned_file_close(&c->rev);
    if (c->reader)
        sqlite3_close(c->reader);
    free(c->buf);
    free(c);
}

static void undo_cache_key_init(void)
{
    g_undo_key_ok = pthread_key_create(&g_undo_key, undo_cache_destroy) == 0;
}

static struct bg_undo_cache *undo_cache_peek(void)
{
    pthread_once(&g_undo_once, undo_cache_key_init);
    if (!g_undo_key_ok)
        return NULL;
    return pthread_getspecific(g_undo_key);
}

static struct bg_undo_cache *undo_cache_get(void)
{
    struct bg_undo_cache *c = undo_cache_peek();
    if (c)
        return c;
    if (!g_undo_key_ok)
        return NULL;
    c = zcl_calloc(1, sizeof(*c), "bg_valid undo cache");
    if (!c)
        return NULL;
    c->nfile = -1;
    platform_positioned_file_init(&c->rev);
    if (pthread_setspecific(g_undo_key, c) != 0) {
        free(c);
        return NULL;
    }
    return c;
}

void bg_validation_undo_cache_reset(void)
{
    struct bg_undo_cache *c = undo_cache_peek();
    if (!c)
        return;
    pthread_setspecific(g_undo_key, NULL);
    undo_cache_destroy(c);
}

uint64_t bg_validation_undo_cache_bytes_read(void)
{
    struct bg_undo_cache *c = undo_cache_peek();
    return c ? c->bytes_read : 0;
}

uint64_t bg_validation_undo_cache_rev_opens(void)
{
    struct bg_undo_cache *c = undo_cache_peek();
    return c ? c->rev_opens : 0;
}

uint64_t bg_validation_undo_cache_reader_opens(void)
{
    struct bg_undo_cache *c = undo_cache_peek();
    return c ? c->reader_opens : 0;
}

int bg_validation_undo_cache_rev_held(void)
{
    struct bg_undo_cache *c = undo_cache_peek();
    return c && c->rev_open ? 1 : 0;
}

int bg_validation_undo_cache_reader_held(void)
{
    struct bg_undo_cache *c = undo_cache_peek();
    return c && c->reader ? 1 : 0;
}

size_t bg_validation_undo_cache_scratch_cap(void)
{
    struct bg_undo_cache *c = undo_cache_peek();
    return c ? c->cap : 0;
}

static void rev_close(struct bg_undo_cache *c)
{
    if (c->rev_open)
        platform_positioned_file_close(&c->rev);
    c->rev_open = false;
    c->nfile = -1;
    c->datadir[0] = '\0';
    c->rev_size = 0;
}

static uint32_t rev_mtime_nsec(const struct stat *st)
{
#if defined(__APPLE__)
    return (uint32_t)st->st_mtimespec.tv_nsec;
#elif defined(_WIN32)
    (void)st;
    return 0;
#else
    return (uint32_t)st->st_mtim.tv_nsec;
#endif
}

static void rev_store_stat(struct bg_undo_cache *c, const struct stat *st)
{
    c->rev_dev = (uint64_t)st->st_dev;
    c->rev_ino = (uint64_t)st->st_ino;
    c->rev_mtime_s = (int64_t)st->st_mtime;
    c->rev_mtime_ns = rev_mtime_nsec(st);
}

/* The open fd and a path stat name the same object. Win32 stat leaves
 * st_ino at 0 while the handle snapshot carries a file index, so the
 * index compare is POSIX-only; Win32 identity is the stat fields. */
static bool rev_fd_matches_stat(const struct platform_positioned_file_snapshot *snap,
                                const struct stat *st)
{
#if defined(_WIN32)
    (void)snap;
    (void)st;
    return true;
#else
    return snap->volume == (uint64_t)st->st_dev &&
           snap->file_low == (uint64_t)st->st_ino;
#endif
}

static bool rev_same_object(const struct bg_undo_cache *c, const struct stat *st)
{
    if (c->rev_ino != 0 || (uint64_t)st->st_ino != 0)
        return c->rev_dev == (uint64_t)st->st_dev &&
               c->rev_ino == (uint64_t)st->st_ino;
    return c->rev_mtime_s == (int64_t)st->st_mtime &&
           c->rev_mtime_ns == rev_mtime_nsec(st);
}

/* fstat the cached handle (growth and truncation) and stat the path so a
 * replaced rev file cannot keep serving the unlinked inode. */
static bool rev_still_current(struct bg_undo_cache *c, const char *path)
{
    struct platform_positioned_file_snapshot snap;
    struct stat st;
    if (!platform_positioned_file_snapshot(&c->rev, &snap) || stat(path, &st) != 0)
        return false; // raw-return-ok:stale-rev-handle-reopens
    if (!rev_same_object(c, &st))
        return false; // raw-return-ok:replaced-rev-file-reopens
    c->rev_size = snap.size;
    return true;
}

static bool rev_bind(struct bg_undo_cache *c, const char *datadir, int nfile,
                     const char *path)
{
    struct platform_positioned_file_snapshot snap;
    struct stat st;
    platform_positioned_file_init(&c->rev);
    if (!platform_positioned_file_open(&c->rev, path) ||
        !platform_positioned_file_snapshot(&c->rev, &snap) ||
        stat(path, &st) != 0 || !rev_fd_matches_stat(&snap, &st)) {
        platform_positioned_file_close(&c->rev);
        return false;
    }
    snprintf(c->datadir, sizeof(c->datadir), "%s", datadir);
    c->nfile = nfile;
    c->rev_open = true;
    c->rev_size = snap.size;
    rev_store_stat(c, &st);
    c->rev_opens++;
    return true;
}

static bool rev_key_matches(const struct bg_undo_cache *c, const char *datadir,
                            int nfile)
{
    return c->rev_open && c->nfile == nfile && strcmp(c->datadir, datadir) == 0;
}

/* Open failure or a stale handle: drop it and try once more. */
static bool rev_acquire(struct bg_undo_cache *c, const char *datadir, int nfile,
                        const char *path)
{
    if (rev_key_matches(c, datadir, nfile) && rev_still_current(c, path))
        return true;
    rev_close(c);
    if (rev_bind(c, datadir, nfile, path))
        return true;
    rev_close(c);
    return rev_bind(c, datadir, nfile, path);
}

static bool frame_fits(const unsigned char hdr[UNDO_FRAME_HEAD],
                       const unsigned char magic[4], uint64_t pos,
                       uint64_t file_size, size_t *len_out)
{
    uint32_t sz;
    if (memcmp(hdr, magic, 4) != 0)
        return false;
    sz = zcl_read_u32_le(hdr + 4);
    if (sz == 0 || sz > UNDO_READ_MAX || pos + (uint64_t)sz > file_size)
        return false;
    *len_out = sz;
    return true;
}

/* Payload length at `pos`. A valid frame wins; otherwise the historical cap. */
static size_t undo_payload_len(struct platform_positioned_file *file,
                               uint64_t file_size, uint64_t pos,
                               const unsigned char magic[4],
                               uint64_t *accounted)
{
    size_t fallback = 0;
    unsigned char hdr[UNDO_FRAME_HEAD];
    int64_t n;
    size_t framed = 0;
    *accounted = 0;
    if (pos < file_size) {
        uint64_t avail = file_size - pos;
        fallback = avail < UNDO_READ_MAX ? (size_t)avail : (size_t)UNDO_READ_MAX;
    }
    if (pos < UNDO_FRAME_HEAD || !magic)
        return fallback;
    n = platform_positioned_file_read(file, hdr, sizeof(hdr), pos - UNDO_FRAME_HEAD);
    if (n > 0)
        *accounted = (uint64_t)n;
    if (n == (int64_t)sizeof(hdr) &&
        frame_fits(hdr, magic, pos, file_size, &framed))
        return framed;
    return fallback;
}

/* The "bg_valid undo buf" label is the allocation the out-of-memory fixture
 * fails. A warm scratch must still attempt it while that fault is armed. */
static bool scratch_honor_fault(size_t need, bool *oom)
{
    const char *armed = zcl_alloc_fault_armed_label();
    void *probe;
    if (!armed || strcmp(armed, "bg_valid undo buf") != 0)
        return true;
    probe = zcl_malloc(need, "bg_valid undo buf");
    if (probe) {
        free(probe);
        return true;
    }
    *oom = true;
    return false;
}

static bool scratch_fit(struct bg_undo_cache *c, size_t need, bool *oom)
{
    size_t cap;
    uint8_t *p;
    if (!scratch_honor_fault(need, oom))
        return false; // raw-return-ok:armed-undo-buf-fault-caller-logs
    if (c->buf && c->cap >= need)
        return true;
    cap = need < UNDO_SCRATCH_BASE ? UNDO_SCRATCH_BASE : need;
    p = zcl_realloc(c->buf, cap, "bg_valid undo buf");
    if (!p) {
        *oom = true;
        return false;
    }
    c->buf = p;
    c->cap = cap;
    return true;
}

static void scratch_shrink(struct bg_undo_cache *c)
{
    uint8_t *p;
    if (!c->buf || c->cap <= UNDO_SCRATCH_KEEP)
        return;
    p = zcl_realloc(c->buf, UNDO_SCRATCH_BASE, "bg_valid undo buf");
    if (!p)
        return;
    c->buf = p;
    c->cap = UNDO_SCRATCH_BASE;
}

bool bg_validation_read_block_undo(struct block_undo *undo,
                                   const struct block_index *pindex,
                                   const char *datadir,
                                   const unsigned char magic[4],
                                   bool *out_of_memory)
{
    struct disk_block_pos undo_pos = { .nFile = -1, .nPos = 0 };
    char path[UNDO_PATH_MAX];
    struct bg_undo_cache *c;
    uint64_t offset;
    uint64_t header_bytes = 0;
    size_t read_len;
    bool oom = false;
    int64_t nread;
    bool ok = false;
    block_undo_init(undo);
    if (!block_index_undo_pos_snapshot(pindex, &undo_pos, NULL))
        return false; // raw-return-ok:missing-undo-is-counted-as-script-skip
    if (undo_pos.nPos == 0)
        LOG_FAIL("bg_validation", "read_block_undo: undo pos is 0 for file %d",
                 undo_pos.nFile);
    if (!datadir)
        LOG_FAIL("bg_validation", "read_block_undo: null datadir");
    get_block_pos_filename(path, sizeof(path), datadir, &undo_pos, "rev");
    c = undo_cache_get();
    if (!c) {
        *out_of_memory = true;
        LOG_FAIL("bg_validation", "read_block_undo: malloc failed for cache");
    }
    if (strlen(datadir) >= sizeof(c->datadir) ||
        !rev_acquire(c, datadir, undo_pos.nFile, path))
        LOG_FAIL("bg_validation", "read_block_undo: cannot open %s", path);
    if (c->rev_size == 0)
        LOG_FAIL("bg_validation",
                 "read_block_undo: size failed or empty file %s", path);
    offset = undo_pos.nPos;
    if (offset >= c->rev_size)
        LOG_FAIL("bg_validation",
                 "read_block_undo: no data available at pos %u in %s",
                 undo_pos.nPos, path);
    read_len = undo_payload_len(&c->rev, c->rev_size, offset, magic,
                                &header_bytes);
    c->bytes_read += header_bytes;
    if (!scratch_fit(c, read_len, &oom)) {
        *out_of_memory = true;
        LOG_FAIL("bg_validation",
                 "read_block_undo: malloc failed for %zu bytes", read_len);
    }
    nread = platform_positioned_file_read(&c->rev, c->buf, read_len, offset);
    if (nread > 0) {
        struct byte_stream s;
        c->bytes_read += (uint64_t)nread;
        stream_init_from_data(&s, c->buf, (size_t)nread);
        ok = block_undo_deserialize(undo, &s);
    }
    scratch_shrink(c);
    if (nread <= 0)
        LOG_FAIL("bg_validation",
                 "read_block_undo: positioned read returned %lld for %s",
                 (long long)nread, path);
    return ok;
}

static void reader_close(struct bg_undo_cache *c)
{
    if (c->reader)
        sqlite3_close(c->reader);
    c->reader = NULL;
    c->reader_path[0] = '\0';
    c->reader_epoch = 0;
}

static sqlite3 *reader_open(struct bg_undo_cache *c)
{
    char path[PROGRESS_STORE_PATH_MAX];
    uint64_t epoch = progress_store_epoch();
    sqlite3 *reader;
    if (!progress_store_path(path, sizeof(path))) {
        reader_close(c);
        return NULL;
    }
    if (c->reader && c->reader_epoch == epoch &&
        strcmp(c->reader_path, path) == 0)
        return c->reader;
    reader_close(c);
    reader = progress_store_open_reader();
    if (!reader)
        return NULL;
    snprintf(c->reader_path, sizeof(c->reader_path), "%s", path);
    c->reader_epoch = epoch;
    c->reader = reader;
    c->reader_opens++;
    return reader;
}

static bool delta_try(struct bg_undo_cache *c, int height,
                      const struct uint256 *hash, const struct block *block,
                      struct block_undo *undo,
                      enum utxo_apply_delta_undo_status *st)
{
    sqlite3 *reader = reader_open(c);
    if (!reader)
        return false;
    *st = utxo_apply_delta_block_undo_load(reader, height, hash, block, undo);
    return true;
}

bool bg_validation_read_delta_undo(struct block_undo *undo,
                                   const struct block *block,
                                   const struct block_index *pindex)
{
    const struct uint256 *hash = pindex->phashBlock;
    enum utxo_apply_delta_undo_status st = UTXO_DELTA_UNDO_ERROR;
    struct bg_undo_cache *c;
    block_undo_init(undo);
    if (!hash)
        LOG_FAIL("bg_validation", "read_delta_undo: h=%d has no block hash",
                 pindex->nHeight);
    c = undo_cache_get();
    if (c && delta_try(c, pindex->nHeight, hash, block, undo, &st) &&
        st == UTXO_DELTA_UNDO_ERROR) {
        reader_close(c);
        if (!delta_try(c, pindex->nHeight, hash, block, undo, &st))
            st = UTXO_DELTA_UNDO_ERROR;
    }
    if (st == UTXO_DELTA_UNDO_ERROR) {
        sqlite3 *db;
        progress_store_tx_lock();
        db = progress_store_db();
        st = db ? utxo_apply_delta_block_undo_load(db, pindex->nHeight, hash,
                                                   block, undo)
                : UTXO_DELTA_UNDO_ABSENT;
        progress_store_tx_unlock();
    }
    if (st != UTXO_DELTA_UNDO_FOUND)
        return false; // raw-return-ok:missing-undo-is-counted-as-script-skip
    atomic_fetch_add(&g_undo_from_delta_blocks, 1);
    return true;
}
