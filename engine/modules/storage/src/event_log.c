/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * event_log — append-only event log implementation.
 *
 * See storage/event_log.h for the wire format, threading model, and
 * recovery contract.
 *
 * Frozen framing uses CRC32C and durable sentinels. Append is serialized;
 * readers observe complete published spans. Recovery cuts proven torn tails. */
#include "storage/event_log.h"
#include "storage/event_log_pending.h"
#include "base/hex.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"   /* platform_time_monotonic_us */
#include "util/crc32c.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "crypto/sha3.h"
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* ── on-disk constants ─────────────────────────────────────────────── */
#define EVT_HDR_LEN       16u    /* 4 + 4 + 4 + 4 */
#define EVT_SENTINEL_LEN  16u    /* 8 magic + 8 offset */
/* ── crc32c (Castagnoli) ────────────────────────────────────────────
 *
 * The implementation lives in platform/modules/util/src/crc32c.c so the event log and
 * the C23 LevelDB reader share one set of bytes. This file keeps only the
 * thin names it already used. */
#define crc32c(data, len)    zcl_crc32c((data), (len))
#define crc32c_sw(data, len) zcl_crc32c_sw((data), (len))
/* ── little-endian byte helpers ─────────────────────────────────────── */
static void put_u32_le(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v        & 0xFF);
    dst[1] = (uint8_t)((v >> 8) & 0xFF);
    dst[2] = (uint8_t)((v >> 16) & 0xFF);
    dst[3] = (uint8_t)((v >> 24) & 0xFF);
}
static uint32_t get_u32_le(const uint8_t *src)
{
    return (uint32_t)src[0]
        | ((uint32_t)src[1] << 8)
        | ((uint32_t)src[2] << 16)
        | ((uint32_t)src[3] << 24);
}
static void put_u64_le(uint8_t *dst, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        dst[i] = (uint8_t)((v >> (i * 8)) & 0xFF);
}
static uint64_t get_u64_le(const uint8_t *src)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t)src[i] << (i * 8);
    return v;
}
/* ── struct ─────────────────────────────────────────────────────────── */
struct event_log {
    struct platform_private_file file;
    pthread_mutex_t lock;
    char path[1024];
    /* Byte offset for the next append (== file size); cached so append
     * doesn't have to fstat() each time. */
    uint64_t end_offset;
    /* Deferred durability: when set, event_log_append() skips its two
     * per-append fsync()s and only marks `dirty`; event_log_flush()
     * fdatasync()s once. Both under `lock`. See event_log.h. */
    bool deferred_sync;
    bool dirty;
    /* Deferred records are assembled here and published to readers only when
     * the complete span has been written at a batch boundary. */
    struct event_log_pending pending;
    /* Verified-prefix receipt bookkeeping (see "verified-prefix receipt"
     * below). `records`/`last_start`/`last_crc` describe the log up to and
     * including everything appended through this handle, buffered or not;
     * they are only published after a clean flush at close. `open_prefix_end`
     * is the prefix a receipt vouched for at open (0 after a full walk), the
     * span event_log_audit_prefix() re-proves. `receipt_poisoned` stops close
     * from re-vouching for a prefix an audit found damaged. */
    uint64_t records;
    uint64_t last_start;
    uint32_t last_crc;
    uint64_t open_prefix_end;
    _Atomic bool receipt_poisoned;
    /* event_log_open_readonly(): append refuses and close writes nothing. */
    bool read_only;
};

/* Append-path attribution (see event_log.h "Which append path did the fold
 * actually take?"). Process-wide, not per handle: the node opens exactly one
 * log and the question is about the process's fold, and a per-handle copy would
 * have to be read under the handle's own lock — which the append path holds
 * while it fsync()s, so an observer asking "how many barriers so far" would
 * block behind the very barrier it is measuring. Relaxed adds off the barrier
 * itself: three atomics next to two ext4 journal commits is noise. */
static _Atomic uint64_t g_barrier_appends;
static _Atomic uint64_t g_deferred_appends;
static _Atomic uint64_t g_barrier_us_total;

void event_log_append_stats(uint64_t *barrier_appends,
                            uint64_t *deferred_appends,
                            uint64_t *barrier_us_total)
{
    if (barrier_appends)
        *barrier_appends = atomic_load_explicit(&g_barrier_appends,
                                                memory_order_relaxed);
    if (deferred_appends)
        *deferred_appends = atomic_load_explicit(&g_deferred_appends,
                                                 memory_order_relaxed);
    if (barrier_us_total)
        *barrier_us_total = atomic_load_explicit(&g_barrier_us_total,
                                                 memory_order_relaxed);
}

/* Test override for the kill switch: -1 = consult env, 0 = off, 1 = forced.
 * Lets the unit test drive both branches deterministically (the env read is
 * cached below). Not touched by production code. */
static _Atomic int g_force_per_append_override = -1;

#ifdef ZCL_TESTING
/* Test seam: a nested fixture process that only proves runner plumbing can
 * skip the disk barriers so a saturated host disk cannot decide its verdict.
 * Off unless a test turns it on; production never touches it. */
static _Atomic int g_skip_barrier_for_test;
#endif

/* Kill switch: ZCL_EVENTLOG_SYNC_PER_APPEND=1 forces the per-append fsync even
 * while deferred mode is on (restores the pre-batch behavior for A/B). Read
 * once and cached — the env cannot change under a running process. */
static bool event_log_force_per_append_sync(void)
{
    int ov = atomic_load_explicit(&g_force_per_append_override,
                                  memory_order_relaxed);
    if (ov >= 0)
        return ov == 1;
    static _Atomic int cached = -1;
    int v = atomic_load_explicit(&cached, memory_order_relaxed);
    if (v < 0) {
        const char *e = getenv("ZCL_EVENTLOG_SYNC_PER_APPEND");
        v = (e && e[0] && e[0] != '0') ? 1 : 0;
        atomic_store_explicit(&cached, v, memory_order_relaxed);
    }
    return v == 1;
}

/* ── pread/pwrite wrappers that retry short ops ─────────────────────── */

static int full_pread(struct platform_private_file *file, void *buf, size_t n,
                      uint64_t off)
{
    return platform_private_file_read_at(file, buf, n, off) ? 0 : -1;
}

static int full_pwrite(struct platform_private_file *file, const void *buf,
                       size_t n, uint64_t off)
{
    return platform_private_file_write_at(file, buf, n, off) ? 0 : -1;
}

/* ── recovery: validate the tail event, truncate if partial ─────────── */

/* One payload buffer shared by every record a walk verifies (the walk used to
 * malloc and free per event: 3.5M times on a production log). Grown on demand
 * to the largest payload seen, released once at the end of the walk. */
struct walk_scratch {
    uint8_t *buf;
    size_t   cap;
};

static bool walk_scratch_reserve(struct walk_scratch *s, size_t need)
{
    if (need <= s->cap)
        return true;
    size_t ncap = s->cap ? s->cap : 65536u;
    while (ncap < need)
        ncap *= 2;               /* need <= EVENT_LOG_MAX_PAYLOAD: no wrap */
    uint8_t *nbuf = (uint8_t *)zcl_realloc(s->buf, ncap, "event_log/recover");
    if (!nbuf) {
        errno = ENOMEM;
        return false;
    }
    s->buf = nbuf;
    s->cap = ncap;
    return true;
}

/* Verify the record framed at `cursor` inside [0, size): bounded length,
 * complete frame, sentinel magic plus its own start offset, payload CRC. The
 * checks and their order are the original recovery walk's, so the walked
 * region truncates at exactly the same point. On success *need_out is the
 * whole frame length and *crc_out the payload CRC. */
enum el_verify_result { EL_VERIFY_OK, EL_VERIFY_TORN, EL_VERIFY_IO_ERR };
static bool verify_io_error(const char *path, uint64_t offset)
{
    LOG_ERROR("event_log", "I/O error path=%s offset=%llu errno=%d (%s)",
              path, (unsigned long long)offset, errno, strerror(errno));
    return false;
}
static bool record_span_fits(uint64_t cursor, uint64_t need, uint64_t size)
{ return cursor <= size && need <= size - cursor; }

static enum el_verify_result verify_record_at(struct platform_private_file *file,
                             uint64_t cursor, uint64_t size,
                             struct walk_scratch *scratch,
                             uint64_t *need_out, uint32_t *crc_out)
{
    uint8_t hdr[EVT_HDR_LEN];
    if (!record_span_fits(cursor, EVT_HDR_LEN, size))
        return EL_VERIFY_TORN;
    if (full_pread(file, hdr, EVT_HDR_LEN, cursor) < 0)
        return EL_VERIFY_IO_ERR;
    uint32_t plen = get_u32_le(hdr + 0);

    /* Defensive bound — anything pathological → truncate. */
    if (plen > EVENT_LOG_MAX_PAYLOAD)
        return EL_VERIFY_TORN;

    uint64_t need = (uint64_t)EVT_HDR_LEN + plen + EVT_SENTINEL_LEN;
    if (need > size - cursor)
        return EL_VERIFY_TORN;

    /* Validate sentinel. */
    uint8_t sent[EVT_SENTINEL_LEN];
    if (full_pread(file, sent, EVT_SENTINEL_LEN,
                   cursor + EVT_HDR_LEN + plen) < 0)
        return EL_VERIFY_IO_ERR;
    if (get_u64_le(sent + 0) != EVENT_LOG_SENTINEL_MAGIC ||
        get_u64_le(sent + 8) != cursor)
        return EL_VERIFY_TORN;

    /* Validate CRC over the payload. */
    uint32_t crc_disk = get_u32_le(hdr + 12);
    const uint8_t *payload = NULL;
    if (plen > 0) {
        if (!walk_scratch_reserve(scratch, plen))
            return EL_VERIFY_IO_ERR;
        if (full_pread(file, scratch->buf, plen, cursor + EVT_HDR_LEN) < 0)
            return EL_VERIFY_IO_ERR;
        payload = scratch->buf;
    }
    if (crc_disk != crc32c(payload, plen))
        return EL_VERIFY_TORN;

    *need_out = need;
    *crc_out  = crc_disk;
    return EL_VERIFY_OK;
}

/* ── verified-prefix receipt ────────────────────────────────────────────
 *
 * The walk above is O(file): 20 s on a 1.4 GB log, paid on every boot. A clean
 * close therefore leaves a sidecar `<log>.verified` that vouches for the
 * prefix [0, verified_end); the next open re-verifies only the one record that
 * ends at verified_end and walks from there. The receipt is an optimisation of
 * WHERE the walk starts, never a different judgement of the bytes after it.
 *
 * Fixed 96-byte little-endian layout:
 *    0  magic "ZCLEVRCP"      8  version (1)      12  reserved (0)
 *   16  verified_end          24  records         32  st_dev
 *   40  st_ino                48  last_start      56  last_crc  60 reserved
 *   64  SHA3-256 over bytes [0,64)
 *
 * Safety rules, enforced below:
 *   - written only at a clean close, after a durability barrier, so it never
 *     names bytes that are not on disk; tmp + fsync + rename + dir fsync;
 *   - unlinked (and the directory fsynced) before ANY truncate, so no crash
 *     window can leave a receipt claiming bytes the file no longer has;
 *   - any mismatch (checksum, identity, size, last record) falls back to the
 *     full walk and drops the stale sidecar.
 * The prefix itself is re-proved off the boot path by event_log_audit_prefix(). */
#define RCPT_LEN      96u
#define RCPT_BODY_LEN 64u
#define RCPT_VERSION  1u
#define RCPT_SUFFIX   ".verified"
#define RCPT_TMP_SUFFIX ".verified.tmp"

struct receipt {
    uint64_t verified_end;
    uint64_t records;
    uint64_t dev;
    uint64_t ino;
    uint64_t last_start;
    uint32_t last_crc;
};

static bool receipt_path(const char *log_path, const char *suffix,
                         char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s%s", log_path, suffix);
    return n > 0 && (size_t)n < cap;
}

static void receipt_encode(const struct receipt *r, uint8_t out[RCPT_LEN])
{
    memset(out, 0, RCPT_LEN);
    memcpy(out, "ZCLEVRCP", 8);
    put_u32_le(out + 8, RCPT_VERSION);
    put_u64_le(out + 16, r->verified_end);
    put_u64_le(out + 24, r->records);
    put_u64_le(out + 32, r->dev);
    put_u64_le(out + 40, r->ino);
    put_u64_le(out + 48, r->last_start);
    put_u32_le(out + 56, r->last_crc);
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    sha3_256_write(&h, out, RCPT_BODY_LEN);
    sha3_256_finalize(&h, out + RCPT_BODY_LEN);
}

static bool receipt_decode(const uint8_t in[RCPT_LEN], struct receipt *r)
{
    if (memcmp(in, "ZCLEVRCP", 8) != 0 || get_u32_le(in + 8) != RCPT_VERSION)
        return false;
    uint8_t want[32];
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    sha3_256_write(&h, in, RCPT_BODY_LEN);
    sha3_256_finalize(&h, want);
    if (memcmp(want, in + RCPT_BODY_LEN, sizeof(want)) != 0)
        return false;
    r->verified_end = get_u64_le(in + 16);
    r->records      = get_u64_le(in + 24);
    r->dev          = get_u64_le(in + 32);
    r->ino          = get_u64_le(in + 40);
    r->last_start   = get_u64_le(in + 48);
    r->last_crc     = get_u32_le(in + 56);
    return true;
}

/* fsync the directory that holds `log_path` so a rename or unlink of a
 * sidecar next to it is itself durable. */
static bool receipt_parent_flush(const char *log_path)
{
    char dir[1100];
    int n = snprintf(dir, sizeof(dir), "%s", log_path);
    if (n < 0 || (size_t)n >= sizeof(dir))
        return false;
    char *slash = strrchr(dir, '/');
    if (!slash)
        snprintf(dir, sizeof(dir), ".");
    else if (slash == dir)
        slash[1] = '\0';
    else
        *slash = '\0';
    return platform_private_parent_flush(dir);
}

/* Drop the sidecar durably. True when it is gone (or never existed). */
static bool receipt_remove(const char *log_path)
{
    char side[1100];
    if (!receipt_path(log_path, RCPT_SUFFIX, side, sizeof(side)))
        return false;
    if (platform_private_path_absent(side))
        return true;
    if (!platform_private_file_unlink_missing_ok(side)) {
        fprintf(stderr,  // obs-ok:event-log-open-failure
                "[event_log] unlink(%s) failed: %s\n", side, strerror(errno));
        return false;
    }
    if (!receipt_parent_flush(log_path)) {
        fprintf(stderr,  // obs-ok:event-log-open-failure
                "[event_log] fsync of directory holding %s failed: %s\n",
                side, strerror(errno));
        return false;
    }
    return true;
}

static enum el_verify_result receipt_read(const char *side, struct receipt *r)
{
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_open_observation(side, &f))
        return EL_VERIFY_TORN;
    uint64_t sz = 0;
    uint8_t raw[RCPT_LEN];
    enum el_verify_result result = EL_VERIFY_TORN;
    if (platform_private_file_size(&f, &sz)) {
        if (sz != RCPT_LEN) result = EL_VERIFY_TORN;
        else if (full_pread(&f, raw, RCPT_LEN, 0) == 0)
            result = receipt_decode(raw, r) ? EL_VERIFY_OK : EL_VERIFY_TORN;
    }
    platform_private_file_close(&f);
    return result;
}

/* Does the receipt still describe `file`? Identity, size, and a fresh
 * re-verification of the one record that ends exactly at verified_end. */
static enum el_verify_result receipt_matches(struct platform_private_file *file, uint64_t size,
                            const struct receipt *r,
                            struct walk_scratch *scratch)
{
    struct platform_private_file_identity id;
    if (!platform_private_file_identity(file, &id)) return EL_VERIFY_IO_ERR;
    if (id.volume != r->dev || id.file != r->ino) return EL_VERIFY_TORN;
    if (r->records == 0 || r->verified_end > size ||
        r->verified_end < (uint64_t)EVT_HDR_LEN + EVT_SENTINEL_LEN ||
        r->last_start >= r->verified_end)
        return EL_VERIFY_TORN;
    uint64_t need = 0;
    uint32_t crc = 0;
    enum el_verify_result result = verify_record_at(file, r->last_start,
        r->verified_end, scratch, &need, &crc);
    if (result != EL_VERIFY_OK) return result;
    return r->last_start + need == r->verified_end && crc == r->last_crc
        ? EL_VERIFY_OK : EL_VERIFY_TORN;
}

/* Load and validate the sidecar for `log_path`. A sidecar that exists but does
 * not validate is removed so it cannot match a recycled inode later. */
static enum el_verify_result receipt_try(struct platform_private_file *file, const char *log_path,
                        uint64_t size, struct walk_scratch *scratch,
                        struct receipt *r)
{
    char side[1100];
    if (!receipt_path(log_path, RCPT_SUFFIX, side, sizeof(side)) ||
        platform_private_path_absent(side))
        return EL_VERIFY_TORN;
    enum el_verify_result result = receipt_read(side, r);
    if (result == EL_VERIFY_OK) result = receipt_matches(file, size, r, scratch);
    if (result != EL_VERIFY_TORN) return result;
    fprintf(stderr,  // obs-ok:event-log-lifecycle
            "[event_log] stale or invalid receipt %s: full recovery walk\n",
            side);
    (void)receipt_remove(log_path);
    return EL_VERIFY_TORN;
}

/* Publish the receipt: tmp + fsync + rename + dir fsync. Best effort — a
 * failure leaves the previous receipt (still a true statement about an older
 * prefix of the same file) or none, and the next open walks. */
static void receipt_publish(event_log_t *log)
{
    struct platform_private_file_identity id;
    char side[1100], tmp[1100];
    if (!receipt_path(log->path, RCPT_SUFFIX, side, sizeof(side)) ||
        !receipt_path(log->path, RCPT_TMP_SUFFIX, tmp, sizeof(tmp)) ||
        !platform_private_file_identity(&log->file, &id))
        return;
    struct receipt r = {
        .verified_end = log->end_offset, .records = log->records,
        .dev = id.volume, .ino = id.file,
        .last_start = log->last_start, .last_crc = log->last_crc,
    };
    uint8_t raw[RCPT_LEN];
    receipt_encode(&r, raw);

    (void)platform_private_file_unlink_missing_ok(tmp);
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_create(tmp, &f)) {
        fprintf(stderr,  // obs-ok:event-log-lifecycle
                "[event_log] receipt create(%s) failed: %s\n",
                tmp, strerror(errno));
        return;
    }
    if (full_pwrite(&f, raw, RCPT_LEN, 0) < 0 ||
        !platform_private_file_flush(&f) ||
        !platform_private_file_replace(&f, tmp, side) ||
        !receipt_parent_flush(log->path)) {
        fprintf(stderr,  // obs-ok:event-log-lifecycle
                "[event_log] receipt publish(%s) failed: %s\n",
                side, strerror(errno));
        platform_private_file_close(&f);
        (void)platform_private_file_unlink_missing_ok(tmp);
    }
}

/* What the last event_log_open() did, for tests and the boot log: how many
 * bytes the recovery walk actually covered and whether a receipt was used. */
static _Atomic uint64_t g_last_open_walked = 0;
static _Atomic int      g_last_open_receipt = 0;

struct recover_out {
    uint64_t end;
    uint64_t records;
    uint64_t last_start;
    uint32_t last_crc;
    uint64_t prefix_end;   /* receipt-vouched prefix, 0 after a full walk */
};

/* Fold every whole verified record from `cursor` on into `out` and return the
 * end of the last one: the first byte that is not part of a good record. */
static uint64_t walk_good_records(struct platform_private_file *file,
                                  uint64_t cursor, uint64_t size,
                                  struct walk_scratch *scratch,
                                  struct recover_out *out)
{
    while (cursor + EVT_HDR_LEN + EVT_SENTINEL_LEN <= size) {
        out->end = cursor;
        uint64_t need = 0;
        uint32_t crc = 0;
        enum el_verify_result result = verify_record_at(file, cursor, size, scratch, &need, &crc);
        if (result == EL_VERIFY_IO_ERR) return UINT64_MAX;
        if (result == EL_VERIFY_TORN) break;
        /* Event is well-formed and durable. */
        out->last_start = cursor;
        out->last_crc   = crc;
        out->records++;
        cursor += need;
    }
    return cursor;
}

/* Walk forward from the start (or from a validated receipt), tracking the last
 * KNOWN-good end offset; anything past that is partial and gets truncated.
 * Returns false on a hard error. */
static bool recover_truncate_partial(struct platform_private_file *file,
                                     const char *path,
                                     struct recover_out *out)
{
    uint64_t size = 0;
    if (!platform_private_file_size(file, &size) || size > INT64_MAX) {
        fprintf(stderr,  // obs-ok:event-log-open-failure
                "[event_log] fstat(%s) failed: %s\n",
                path, strerror(errno));
        return false;
    }

    struct walk_scratch scratch = {0};
    uint64_t cursor = 0;
    memset(out, 0, sizeof(*out));

    struct receipt r = {0};
    enum el_verify_result receipt_result = receipt_try(file, path, size, &scratch, &r);
    if (receipt_result == EL_VERIFY_IO_ERR) { verify_io_error(path, r.last_start); free(scratch.buf); return false; }
    if (receipt_result == EL_VERIFY_OK) {
        cursor = r.verified_end;
        out->records    = r.records;
        out->last_start = r.last_start;
        out->last_crc   = r.last_crc;
        out->prefix_end = r.verified_end;
    }
    const uint64_t walk_from = cursor;

    cursor = walk_good_records(file, cursor, size, &scratch, out);
    const uint64_t last_good_end = cursor;
    free(scratch.buf);
    if (cursor == UINT64_MAX) return verify_io_error(path, out->end);

    atomic_store_explicit(&g_last_open_walked, cursor - walk_from,
                          memory_order_relaxed);
    atomic_store_explicit(&g_last_open_receipt, out->prefix_end != 0,
                          memory_order_relaxed);
    /* Informational: shown at the default floor (ALL/INFO), quiet once a
     * one-shot command raises the floor to WARN or above. */
    if (out->prefix_end && zcl_log_level_get() <= ZCL_LOG_INFO) {
        fprintf(stderr,  // obs-ok:event-log-lifecycle
                "[event_log] receipt accepted: skipped %llu verified bytes, "
                "walked %llu (%s)\n",
                (unsigned long long)out->prefix_end,
                (unsigned long long)(cursor - walk_from), path);
    }

    if (last_good_end < size) {
        fprintf(stderr,  // obs-ok:event-log-lifecycle
                "[event_log] truncating partial tail: %llu -> %llu (%s)\n",
                (unsigned long long)size,
                (unsigned long long)last_good_end, path);
        /* The receipt must never outlive the bytes it vouches for: drop it,
         * durably, BEFORE the file shrinks. Fail closed if it cannot go. */
        if (!receipt_remove(path)) {
            fprintf(stderr,  // obs-ok:event-log-open-failure
                    "[event_log] refusing to truncate %s: receipt not removed\n",
                    path);
            return false;
        }
        if (!platform_private_file_truncate(file, last_good_end)) {
            fprintf(stderr,  // obs-ok:event-log-open-failure
                    "[event_log] ftruncate(%s) failed: %s\n",
                    path, strerror(errno));
            return false;
        }
        /* Make the truncation durable before publishing the handle. */
        if (!platform_private_file_flush(file)) {
            fprintf(stderr,  // obs-ok:event-log-open-failure
                    "[event_log] fsync after truncate(%s) failed: %s\n",
                    path, strerror(errno));
            return false;
        }
    }
    out->end = last_good_end;
    return true;
}

/* Take ownership of an opened, walked file as a new handle. */
static event_log_t *event_log_handle_new(struct platform_private_file *file,
                                         const char *path,
                                         const struct recover_out *rec,
                                         bool read_only)
{
    event_log_t *log = (event_log_t *)zcl_malloc(sizeof(*log),
                                                  "event_log/handle");
    if (!log) {
        platform_private_file_close(file);
        return NULL;
    }
    log->file = *file;
    pthread_mutex_init(&log->lock, NULL);
    snprintf(log->path, sizeof(log->path), "%s", path);
    log->end_offset = rec->end;
    log->deferred_sync = false;
    log->dirty = false;
    log->pending = (struct event_log_pending){0};
    log->records = rec->records;
    log->last_start = rec->last_start;
    log->last_crc = rec->last_crc;
    log->open_prefix_end = rec->prefix_end;
    atomic_init(&log->receipt_poisoned, false);
    log->read_only = read_only;

    if (zcl_log_level_get() <= ZCL_LOG_INFO)
        fprintf(stderr,  // obs-ok:event-log-lifecycle
                "[event_log] opened %s (size=%llu%s)\n",
                path, (unsigned long long)log->end_offset,
                read_only ? ", read-only" : "");
    return log;
}

/* ── public API ─────────────────────────────────────────────────────── */
static bool event_log_path_valid(const char *path)
{ return path && path[0] && strlen(path) < sizeof(((event_log_t *)0)->path); }

event_log_t *event_log_open(const char *path)
{
    if (!event_log_path_valid(path))
        LOG_NULL("event_log", "open: empty or overlong path");

    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_locked_create(path, &file)) {
        fprintf(stderr,  // obs-ok:event-log-open-failure
                "[event_log] open(%s) failed: %s\n",
                path, strerror(errno));
        return NULL;
    }

    struct recover_out rec;
    if (!recover_truncate_partial(&file, path, &rec)) {
        platform_private_file_close(&file);
        return NULL;
    }
    return event_log_handle_new(&file, path, &rec, false);
}

/* ── opt-in torn-tail quarantine (event_log_open_keep_torn) ─────────────
 *
 * Only event_log_open_keep_torn() reaches this code; event_log_open() and
 * event_log_open_readonly() never quarantine. Before the shared recovery
 * cuts the file back to its last whole record, the dropped span [cut, size)
 * is copied to a sibling
 *   <log>.torn-<cut>-<16 hex of SHA3-256(dropped bytes)>
 * staged as <log>.torn.tmp (created exclusively), flushed, moved into place
 * without replacing anything, and the directory flushed; only then does
 * recover_truncate_partial() cut. The same bytes dropped at the same offset
 * again (a crash after the quarantine, before the cut) find their quarantine
 * present and reuse it once its bytes re-hash to the same digest. Any
 * failure refuses the open and leaves the log untouched. */
#define QUAR_TMP_SUFFIX ".torn.tmp"
#define QUAR_CHUNK      65536u

/* Hash [from, to) of src into digest, copying it to dst at offset 0 when dst
 * is non-NULL. One bounded buffer, never the whole span. */
static bool quarantine_stream(struct platform_private_file *src,
                              uint64_t from, uint64_t to,
                              struct platform_private_file *dst,
                              uint8_t digest[32])
{
    uint8_t *buf = (uint8_t *)zcl_malloc(QUAR_CHUNK, "event_log/quarantine");
    if (!buf)
        return false;
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    bool ok = true;
    for (uint64_t off = from; ok && off < to;) {
        size_t n = to - off < QUAR_CHUNK ? (size_t)(to - off) : QUAR_CHUNK;
        ok = full_pread(src, buf, n, off) == 0 &&
             (!dst || full_pwrite(dst, buf, n, off - from) == 0);
        sha3_256_write(&h, buf, n);
        off += n;
    }
    free(buf);
    sha3_256_finalize(&h, digest);
    return ok;
}

/* An existing quarantine is reused only when it holds exactly `len` bytes
 * that hash to `digest`. */
static bool quarantine_matches(const char *dest, uint64_t len,
                               const uint8_t digest[32])
{
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_open_observation(dest, &f))
        return false;
    uint64_t sz = 0;
    uint8_t got[32];
    bool ok = platform_private_file_size(&f, &sz) && sz == len &&
              quarantine_stream(&f, 0, len, NULL, got) &&
              memcmp(got, digest, sizeof(got)) == 0;
    platform_private_file_close(&f);
    return ok;
}

/* Move the staged copy to `dest` without clobbering, or prove that the copy
 * already there holds the same bytes and drop the staged one. */
static bool quarantine_publish(struct platform_private_file *staged,
                               const char *tmp, const char *dest,
                               uint64_t len, const uint8_t digest[32])
{
    bool exists = false;
    if (!platform_private_file_flush(staged) ||
        !platform_private_file_publish_no_clobber(staged, tmp, dest, &exists))
        return false;
    if (!exists)
        return true;
    platform_private_file_close(staged);
    (void)platform_private_file_unlink_missing_ok(tmp);
    return quarantine_matches(dest, len, digest);
}

/* Copy [cut, size) of the log at `path` to its quarantine, durably. False
 * (logged) when the bytes could not be kept: the caller must not cut. */
static bool quarantine_dropped(struct platform_private_file *file,
                               const char *path, uint64_t cut, uint64_t size)
{
    char tmp[1100], dest[1100], hex[17];
    uint8_t digest[32];
    if (!receipt_path(path, QUAR_TMP_SUFFIX, tmp, sizeof(tmp)))
        LOG_FAIL("event_log", "quarantine path too long for %s", path);
    /* A stale stage is this open's own earlier, unpublished copy. */
    (void)platform_private_file_unlink_missing_ok(tmp);
    struct platform_private_file staged;
    platform_private_file_init(&staged);
    if (!platform_private_file_create(tmp, &staged))
        LOG_FAIL("event_log", "refusing to cut %s: create %s failed: %s",
                 path, tmp, strerror(errno));
    bool ok = quarantine_stream(file, cut, size, &staged, digest);
    zcl_hex_encode(digest, 8, hex);
    int n = snprintf(dest, sizeof(dest), "%s.torn-%llu-%s", path,
                     (unsigned long long)cut, hex);
    ok = ok && n > 0 && (size_t)n < sizeof(dest) &&
         quarantine_publish(&staged, tmp, dest, size - cut, digest) &&
         receipt_parent_flush(path);
    if (!ok) {
        platform_private_file_close(&staged);
        (void)platform_private_file_unlink_missing_ok(tmp);
        LOG_FAIL("event_log", "refusing to cut %s: could not quarantine the "
                 "%llu bytes past offset %llu (size %llu)", path,
                 (unsigned long long)(size - cut), (unsigned long long)cut,
                 (unsigned long long)size);
    }
    platform_private_file_close(&staged);
    LOG_ERROR("event_log", "%s: %llu of %llu bytes past the last whole record "
              "at offset %llu quarantined to %s before the cut; the log needs "
              "repair review", path, (unsigned long long)(size - cut),
              (unsigned long long)size, (unsigned long long)cut, dest);
    return true;
}

/* Where recover_truncate_partial() will cut the locked `file`, computed the
 * same way (receipt first, then the forward walk) so the two agree: the
 * write lock is held throughout, and a receipt this call drops as stale is
 * absent for the recovery that follows, which then walks from 0 as this did. */
static bool keep_torn_cut(struct platform_private_file *file, const char *path,
                          uint64_t *cut, uint64_t *size)
{
    if (!platform_private_file_size(file, size) || *size > INT64_MAX)
        LOG_FAIL("event_log", "keep_torn: size of %s failed: %s", path,
                 strerror(errno));
    struct walk_scratch scratch = {0};
    struct recover_out rec = {0};
    struct receipt r = {0};
    enum el_verify_result result = receipt_try(file, path, *size, &scratch, &r);
    if (result == EL_VERIFY_IO_ERR) { verify_io_error(path, r.last_start); free(scratch.buf); return false; }
    uint64_t from = result == EL_VERIFY_OK ? r.verified_end : 0;
    *cut = walk_good_records(file, from, *size, &scratch, &rec);
    free(scratch.buf);
    return *cut != UINT64_MAX || verify_io_error(path, rec.end);
}

event_log_t *event_log_open_keep_torn(const char *path)
{
    if (!event_log_path_valid(path))
        LOG_NULL("event_log", "open_keep_torn: empty or overlong path");

    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_locked_create(path, &file))
        LOG_NULL("event_log", "open_keep_torn(%s) failed: %s", path,
                 strerror(errno));

    uint64_t cut = 0, size = 0;
    struct recover_out rec;
    bool ok = keep_torn_cut(&file, path, &cut, &size) &&
              (cut >= size || quarantine_dropped(&file, path, cut, size)) &&
              recover_truncate_partial(&file, path, &rec);
    if (ok && rec.end != cut) {
        LOG_ERROR("event_log", "%s: recovery cut at %llu, quarantine planned "
                  "%llu", path, (unsigned long long)rec.end,
                  (unsigned long long)cut);
        ok = false;
    }
    if (!ok) {
        platform_private_file_close(&file);
        return NULL;
    }
    return event_log_handle_new(&file, path, &rec, false);
}

static bool readonly_walk_io_failed(const char *path, bool sized, uint64_t end, uint64_t offset)
{
    if (sized && end != UINT64_MAX) return false;
    verify_io_error(path, offset);
    return true;
}
event_log_t *event_log_open_readonly_result(const char *path, enum event_log_read_result *result)
{
    if (result) *result = EVENT_LOG_READ_ERROR;
    if (!event_log_path_valid(path))
        LOG_NULL("event_log", "open_readonly: empty or overlong path");

    struct platform_private_file file;
    platform_private_file_init(&file);
    enum platform_observation_result observed = platform_private_file_observe(path, &file);
    if (observed != PLATFORM_OBSERVATION_OK) {
        if (result && observed == PLATFORM_OBSERVATION_BUSY) *result = EVENT_LOG_READ_BUSY;
        fprintf(stderr,  // obs-ok:event-log-open-failure
                "[event_log] read-only open(%s) failed: %s\n",
                path, strerror(errno));
        return NULL;
    }
    /* Always the full walk from 0: reading the receipt could unlink a stale
     * one, and a read-only open never changes a byte. */
    uint64_t size = 0;
    struct recover_out rec = {0};
    struct walk_scratch scratch = {0};
    bool sized = platform_private_file_size(&file, &size) && size <= INT64_MAX;
    uint64_t end = sized ? walk_good_records(&file, 0, size, &scratch, &rec) : 0;
    free(scratch.buf);
    if (readonly_walk_io_failed(path, sized, end, rec.end)) {
        platform_private_file_close(&file);
        return NULL;
    }
    rec.end = end;
    if (rec.end != size) {
        fprintf(stderr,  // obs-ok:event-log-open-failure
                "[event_log] read-only open refused %s: only %llu of %llu "
                "bytes are whole records; nothing was truncated\n",
                path, (unsigned long long)rec.end, (unsigned long long)size);
        platform_private_file_close(&file);
        return NULL;
    }
    event_log_t *log = event_log_handle_new(&file, path, &rec, true);
    if (log && result) *result = EVENT_LOG_READ_OK;
    return log;
}

event_log_t *event_log_open_readonly(const char *path)
{
    return event_log_open_readonly_result(path, NULL);
}

/* Flush, then publish (or drop) the verified-prefix receipt at close. */
static void event_log_close_vouch(event_log_t *log)
{
    /* Best-effort flush also publishes any deferred in-memory span. */
    bool flushed = event_log_flush(log);
    if (atomic_load_explicit(&log->receipt_poisoned, memory_order_relaxed)) {
        /* An audit found the vouched prefix damaged: never vouch again. */
        (void)receipt_remove(log->path);
    } else if (flushed && !log->dirty && log->pending.len == 0 &&
               log->records > 0 && log->end_offset > 0) {
        /* The receipt may only name bytes that are on disk. event_log_flush()
         * is a no-op when nothing is dirty, but bytes this handle inherited at
         * open (a previous process killed before its own fsync) were never
         * barriered by us, so take one explicit barrier first. */
        if (platform_private_file_flush(&log->file))
            receipt_publish(log);
    }
}

void event_log_close(event_log_t *log)
{
    if (!log) return;
    if (!log->read_only)
        event_log_close_vouch(log);
    platform_private_file_close(&log->file);
    event_log_pending_destroy(&log->pending);
    pthread_mutex_destroy(&log->lock);
    free(log);
}

/* One durability barrier, timed. The clock pair is the whole point: this is the
 * syscall the fold parks in (jbd2_log_wait_commit), and without a number here
 * the per-call-site totals cannot separate barrier wait from anything else.
 * Returns fsync()'s own result unchanged — the time is accumulated on the
 * failure path too, since a barrier that failed still cost its wait. */
static int event_log_barrier(struct platform_private_file *file)
{
#ifdef ZCL_TESTING
    if (atomic_load_explicit(&g_skip_barrier_for_test, memory_order_relaxed))
        return 0;
#endif
    int64_t t0 = platform_time_monotonic_us();
    int rc = platform_private_file_flush(file) ? 0 : -1;
    int64_t dt = platform_time_monotonic_us() - t0;
    atomic_fetch_add_explicit(&g_barrier_us_total,
                              dt > 0 ? (uint64_t)dt : 0u,
                              memory_order_relaxed);
    return rc;
}

static bool event_log_write_pending_locked(event_log_t *log)
{
    return log && event_log_pending_write(&log->pending, &log->file,
                                           &log->end_offset);
}

/* The staging half of event_log_append, called with the lock held: deferred
 * mode buffers the whole record into the pending span; the barrier path first
 * flushes any older buffered records and re-bases the record at the real end
 * offset. Returns 1 when the record was buffered (append complete), 0 when
 * the caller must run the durable writes, -1 when the append fails here. */
static int event_log_append_stage_locked(event_log_t *log, const uint8_t *hdr,
                                         const void *payload,
                                         size_t payload_len, uint8_t *sent,
                                         uint64_t *start_io, uint32_t crc,
                                         bool defer)
{
    if (defer) {
        size_t event_len = EVT_HDR_LEN + payload_len + EVT_SENTINEL_LEN;
        if (!event_log_pending_prepare(&log->pending, event_len, &log->file,
                                       &log->end_offset))
            return -1;
        uint8_t *dst = log->pending.data + log->pending.len;
        memcpy(dst, hdr, EVT_HDR_LEN);
        if (payload_len > 0)
            memcpy(dst + EVT_HDR_LEN, payload, payload_len);
        memcpy(dst + EVT_HDR_LEN + payload_len, sent, EVT_SENTINEL_LEN);
        log->pending.len += event_len;
        log->records++;
        log->last_start = *start_io;
        log->last_crc = crc;
        log->dirty = true;
        return 1;
    }
    /* From here the append pays the two-barrier price. Counted BEFORE the
     * first pwrite so an append that dies inside a barrier still shows up as
     * one that took this path — an uncounted failure would understate exactly
     * the cost being attributed. */
    atomic_fetch_add_explicit(&g_barrier_appends, 1u, memory_order_relaxed);

    /* A caller that disabled deferred mode without flushing cannot overtake
     * older buffered records. The immediate fsyncs below cover both spans. */
    if (!event_log_write_pending_locked(log))
        return -1;
    *start_io = log->end_offset;
    put_u64_le(sent + 8, *start_io);
    return 0;
}

/* The durable half of event_log_append, called with the lock held: header and
 * payload, a barrier, the sentinel, a second barrier. Returns 0 on success;
 * on failure returns a code identifying the step so the caller can log its
 * own message (1 = header pwrite, 2 = payload pwrite, 3 = first fsync,
 * 4 = sentinel pwrite, 5 = second fsync). */
static int event_log_write_durable_locked(event_log_t *log, const uint8_t *hdr,
                                          const void *payload,
                                          size_t payload_len,
                                          const uint8_t *sent, uint64_t start)
{
    /* Durable body write: header + payload. */
    if (full_pwrite(&log->file, hdr, EVT_HDR_LEN, start) < 0)
        return 1;
    if (payload_len > 0 &&
        full_pwrite(&log->file, payload, payload_len,
                    start + EVT_HDR_LEN) < 0)
        return 2;
    if (event_log_barrier(&log->file) < 0)
        return 3;

    /* Durable completion marker: sentinel. */
    if (full_pwrite(&log->file, sent, EVT_SENTINEL_LEN,
                    start + EVT_HDR_LEN + payload_len) < 0)
        return 4;
    if (event_log_barrier(&log->file) < 0)
        return 5;
    return 0;
}

uint64_t event_log_append(event_log_t *log,
                          enum event_log_type type,
                          const void *payload, size_t payload_len)
{
    if (!log) return UINT64_MAX;
    if (payload_len > 0 && !payload) return UINT64_MAX;
    if (log->read_only) {
        fprintf(stderr,  // obs-ok:event-log-append-failure
                "[event_log] append rejected: %s was opened read-only\n",
                log->path);
        return UINT64_MAX;
    }
    if (payload_len > EVENT_LOG_MAX_PAYLOAD) {
        fprintf(stderr,  // obs-ok:event-log-append-failure
                "[event_log] append rejected: payload_len=%zu > max=%zu\n",
                payload_len, EVENT_LOG_MAX_PAYLOAD);
        return UINT64_MAX;
    }

    pthread_mutex_lock(&log->lock);
    uint64_t start = log->end_offset + (uint64_t)log->pending.len;
    /* Deferred mode skips BOTH per-append fsync()s (batched to a later
     * event_log_flush()), unless the kill switch forces per-append sync. */
    bool defer = log->deferred_sync && !event_log_force_per_append_sync();

    /* Build header. */
    uint8_t hdr[EVT_HDR_LEN];
    put_u32_le(hdr + 0,  (uint32_t)payload_len);
    put_u32_le(hdr + 4,  (uint32_t)type);
    put_u32_le(hdr + 8,  0u);
    uint32_t crc = crc32c(payload, payload_len);
    put_u32_le(hdr + 12, crc);

    uint8_t sent[EVT_SENTINEL_LEN];
    put_u64_le(sent + 0, EVENT_LOG_SENTINEL_MAGIC);
    put_u64_le(sent + 8, start);

    int staged = event_log_append_stage_locked(log, hdr, payload, payload_len,
                                               sent, &start, crc, defer);
    if (staged > 0) {
        pthread_mutex_unlock(&log->lock);
        atomic_fetch_add_explicit(&g_deferred_appends, 1u,
                                  memory_order_relaxed);
        return start;
    }
    if (staged < 0) {
        pthread_mutex_unlock(&log->lock);
        return UINT64_MAX;
    }

    int wrc = event_log_write_durable_locked(log, hdr, payload, payload_len,
                                             sent, start);
    if (wrc != 0) {
        pthread_mutex_unlock(&log->lock);
        if (wrc == 1) {
            fprintf(stderr,  // obs-ok:event-log-append-failure
                    "[event_log] pwrite(hdr) failed at off=%llu: %s\n",
                    (unsigned long long)start, strerror(errno));
        } else if (wrc == 2) {
            fprintf(stderr,  // obs-ok:event-log-append-failure
                    "[event_log] pwrite(payload) failed at off=%llu: %s\n",
                    (unsigned long long)(start + EVT_HDR_LEN),
                    strerror(errno));
        } else if (wrc == 3) {
            fprintf(stderr,  // obs-ok:event-log-append-failure
                    "[event_log] fsync(hdr+payload) failed: %s\n",
                    strerror(errno));
        } else if (wrc == 4) {
            fprintf(stderr,  // obs-ok:event-log-append-failure
                    "[event_log] pwrite(sentinel) failed: %s\n",
                    strerror(errno));
        } else {
            fprintf(stderr,  // obs-ok:event-log-append-failure
                    "[event_log] fsync(sentinel) failed: %s\n",
                    strerror(errno));
        }
        return UINT64_MAX;
    }

    log->end_offset = start + EVT_HDR_LEN + payload_len + EVT_SENTINEL_LEN;
    log->records++;
    log->last_start = start;
    log->last_crc = crc;
    pthread_mutex_unlock(&log->lock);
    return start;
}

void event_log_set_deferred_sync(event_log_t *log, bool enabled)
{
    if (!log) return;
    pthread_mutex_lock(&log->lock);
    log->deferred_sync = enabled;
    pthread_mutex_unlock(&log->lock);
}

bool event_log_deferred_sync_enabled(event_log_t *log)
{
    if (!log) return false;
    pthread_mutex_lock(&log->lock);
    bool v = log->deferred_sync;
    pthread_mutex_unlock(&log->lock);
    return v;
}

bool event_log_flush(event_log_t *log)
{
    if (!log) return true;
    pthread_mutex_lock(&log->lock);
    if (!log->dirty) {
        pthread_mutex_unlock(&log->lock);
        return true;
    }
    if (!event_log_write_pending_locked(log)) {
        pthread_mutex_unlock(&log->lock);
        LOG_FAIL("event_log", "flush: pwrite(%s) failed: %s",
                 log->path, strerror(errno));
    }
    if (!platform_private_file_flush(&log->file)) {
        /* Keep `dirty` set so a retry re-attempts the fdatasync; the caller
         * (the stage pre-commit hook) must veto the commit on this false. */
        pthread_mutex_unlock(&log->lock);
        LOG_FAIL("event_log", "flush: fdatasync(%s) failed: %s",
                 log->path, strerror(errno));
    }
    log->dirty = false;
    pthread_mutex_unlock(&log->lock);
    return true;
}

static int event_log_check_sentinel(struct platform_private_file *file,
                                    uint64_t sent_off, uint64_t start)
{
    uint8_t sent[EVT_SENTINEL_LEN];
    if (full_pread(file, sent, EVT_SENTINEL_LEN, sent_off) < 0)
        return 1;
    if (get_u64_le(sent + 0) != EVENT_LOG_SENTINEL_MAGIC ||
        get_u64_le(sent + 8) != start)
        return 2;
    return 0;
}

/* Publish the header fields the caller asked for. */
static void event_log_read_fill_outputs(enum event_log_type *type_out,
                                        uint32_t type,
                                        size_t *out_len, uint32_t plen)
{
    if (out_len) *out_len = plen;
    if (type_out) *type_out = (enum event_log_type)type;
}

/* Read into caller buf if it fits; otherwise fail (caller must
 * pre-size). Use a temp buffer so we can always validate CRC. */
static int event_log_read_payload(event_log_t *log, uint64_t offset,
                                  uint32_t plen, uint32_t crc_d,
                                  void *buf, size_t buf_cap)
{
    /* Empty payloads have a CRC too. */
    if (plen == 0)
        return crc_d == crc32c(NULL, 0) ? 0 : 3;
    uint8_t *tmp = (uint8_t *)zcl_malloc(plen, "event_log/read");
    if (!tmp)
        return 1;
    if (full_pread(&log->file, tmp, plen, offset + EVT_HDR_LEN) < 0) {
        free(tmp);
        return 2;
    }
    uint32_t crc_c = crc32c(tmp, plen);
    if (crc_c != crc_d) {
        free(tmp);
        return 3;
    }
    if (buf_cap < plen) {
        free(tmp);
        return 4;
    }
    if (buf) memcpy(buf, tmp, plen);
    free(tmp);
    return 0;
}

int event_log_read(event_log_t *log, uint64_t offset,
                   enum event_log_type *type_out,
                   void *buf, size_t buf_cap, size_t *out_len)
{
    if (!log) return -1;
    /* Atomically snapshot the current end_offset for bounds checks. */
    pthread_mutex_lock(&log->lock);
    uint64_t end = log->end_offset;
    pthread_mutex_unlock(&log->lock);

    if (offset > end || end - offset < EVT_HDR_LEN) {
        fprintf(stderr,  // obs-ok:event-log-read-failure
                "[event_log] read: offset %llu past end %llu\n",
                (unsigned long long)offset, (unsigned long long)end);
        return -1;
    }
    uint8_t hdr[EVT_HDR_LEN];
    if (full_pread(&log->file, hdr, EVT_HDR_LEN, offset) < 0) {
        fprintf(stderr,  // obs-ok:event-log-read-failure
                "[event_log] read: pread(hdr) at off=%llu: %s\n",
                (unsigned long long)offset, strerror(errno));
        return -1;
    }
    uint32_t plen  = get_u32_le(hdr + 0);
    uint32_t type  = get_u32_le(hdr + 4);
    uint32_t crc_d = get_u32_le(hdr + 12);
    if (plen > EVENT_LOG_MAX_PAYLOAD) {
        fprintf(stderr,  // obs-ok:event-log-read-failure
                "[event_log] read: corrupt plen=%u at off=%llu\n",
                plen, (unsigned long long)offset);
        return -1;
    }
    if (offset + EVT_HDR_LEN + plen + EVT_SENTINEL_LEN > end) {
        fprintf(stderr,  // obs-ok:event-log-read-failure
                "[event_log] read: event extends past end at off=%llu\n",
                (unsigned long long)offset);
        return -1;
    }

    /* Verify the sentinel before any caller-visible bytes or fields. */
    int src = event_log_check_sentinel(&log->file,
        offset + EVT_HDR_LEN + plen, offset);
    if (src != 0) {
        fprintf(stderr,  // obs-ok:event-log-read-failure
                "[event_log] read: sentinel verification failed at off=%llu (code=%d)\n",
                (unsigned long long)offset, src);
        return -1;
    }
    int prc = event_log_read_payload(log, offset, plen, crc_d, buf, buf_cap);
    if (prc == 3) {
        fprintf(stderr,  // obs-ok:event-log-read-failure
                "[event_log] read: CRC mismatch at off=%llu\n",
                (unsigned long long)offset);
        return -1;
    }
    if (prc != 0 && prc != 4) return -1;
    event_log_read_fill_outputs(type_out, type, out_len, plen);
    return prc == 0 ? 0 : -1;
}

enum { EVT_STREAM_WIN = 65536 };
struct evt_stream_window {
    struct platform_private_file *file;
    uint64_t end, win_off;
    size_t win_len;
    uint8_t *win;
};

static int evt_stream_window_read(struct evt_stream_window *r, uint64_t off,
                                  uint8_t *dst, size_t len)
{
    while (len > 0) {
        if (off >= r->win_off && off < r->win_off + r->win_len) {
            size_t pos = (size_t)(off - r->win_off);
            size_t avail = r->win_len - pos;
            size_t take = len < avail ? len : avail;
            memcpy(dst, r->win + pos, take);
            dst += take; off += take; len -= take;
            continue;
        }
        if (len >= EVT_STREAM_WIN) return full_pread(r->file, dst, len, off);
        uint64_t rem = off < r->end ? r->end - off : 0;
        size_t want = rem > EVT_STREAM_WIN ? EVT_STREAM_WIN : (size_t)rem;
        if (want < len || full_pread(r->file, r->win, want, off) < 0) return -1;
        r->win_off = off; r->win_len = want;
    }
    return 0;
}

static int event_log_stream_read_record(struct evt_stream_window *r,
                                        uint64_t cursor, uint8_t **buf,
                                        size_t *cap, uint32_t *plen_out,
                                        uint32_t *type_out)
{
    uint8_t hdr[EVT_HDR_LEN], sent[EVT_SENTINEL_LEN];
    if (evt_stream_window_read(r, cursor, hdr, EVT_HDR_LEN) < 0) return 1;
    uint32_t plen = get_u32_le(hdr + 0), crcd = get_u32_le(hdr + 12);
    if (plen > EVENT_LOG_MAX_PAYLOAD) return 2;
    if (cursor + EVT_HDR_LEN + plen + EVT_SENTINEL_LEN > r->end) return 3;
    if (plen > *cap) {
        size_t ncap = *cap;
        while (ncap < plen) ncap *= 2;
        uint8_t *nbuf = (uint8_t *)realloc(*buf, ncap);  // raw-alloc-ok:event-log-scratch-grow
        if (!nbuf) return 4;
        *buf = nbuf; *cap = ncap;
    }
    if (plen > 0 && evt_stream_window_read(r, cursor + EVT_HDR_LEN, *buf, plen) < 0)
        return 5;
    if (crc32c(plen ? *buf : NULL, plen) != crcd) return 6;
    *plen_out = plen; *type_out = get_u32_le(hdr + 4);
    if (evt_stream_window_read(r, cursor + EVT_HDR_LEN + plen, sent, sizeof(sent)) < 0)
        return 1;
    return (get_u64_le(sent) == EVENT_LOG_SENTINEL_MAGIC &&
            get_u64_le(sent + 8) == cursor) ? 0 : 2;
}

int event_log_stream(event_log_t *log, uint64_t start_offset,
                     event_log_cb cb, void *user)
{
    if (!log || !cb) return -1;
    pthread_mutex_lock(&log->lock);
    uint64_t end = log->end_offset;
    pthread_mutex_unlock(&log->lock);
    size_t cap = 4096;
    uint8_t *buf = (uint8_t *)zcl_malloc(cap, "event_log/stream");
    uint8_t *win = (uint8_t *)zcl_malloc(EVT_STREAM_WIN, "event_log/stream_win");
    if (!buf || !win) { free(buf); free(win); return -1; }
    struct evt_stream_window r = {.file = &log->file, .end = end, .win = win};
    uint64_t cursor = start_offset;
    int ret = 0;
    while (cursor + EVT_HDR_LEN + EVT_SENTINEL_LEN <= end) {
        uint32_t plen = 0, type = 0;
        if (event_log_stream_read_record(&r, cursor, &buf, &cap, &plen, &type) != 0) {
            ret = -1; break;
        }
        bool keep = cb(cursor, (enum event_log_type)type, plen ? buf : NULL, plen, user);
        cursor += EVT_HDR_LEN + plen + EVT_SENTINEL_LEN;
        if (!keep) break;
    }
    free(win); free(buf);
    return ret;
}

static bool event_log_prefix_record(event_log_t *log, uint64_t end, uint64_t cursor,
    struct walk_scratch *scratch, struct sha3_256_ctx *hash, uint64_t *next)
{
    uint8_t before[EVT_HDR_LEN], after[EVT_HDR_LEN], encoded[8];
    uint64_t need = 0; uint32_t crc = 0;
    if (end - cursor < EVT_HDR_LEN + EVT_SENTINEL_LEN ||
        full_pread(&log->file, before, sizeof(before), cursor) < 0 ||
        verify_record_at(&log->file, cursor, end, scratch, &need, &crc) != EL_VERIFY_OK ||
        full_pread(&log->file, after, sizeof(after), cursor) < 0 ||
        memcmp(before, after, sizeof(before)) != 0) return false;
    uint32_t length = get_u32_le(before);
    if (need != EVT_HDR_LEN + (uint64_t)length + EVT_SENTINEL_LEN ||
        crc != get_u32_le(before + 12) || (length && (!scratch->buf || scratch->cap < length))) return false;
    put_u64_le(encoded, cursor); sha3_256_write(hash, encoded, sizeof(encoded));
    sha3_256_write(hash, before, sizeof(before)); if (length) sha3_256_write(hash, scratch->buf, length);
    *next = cursor + need; return true;
}

/* Digest a fixed prefix without trusting the optional open-time receipt. */
int event_log_prefix_digest(event_log_t *log, uint64_t end, uint8_t out[32],
                            bool (*should_stop)(void *), void *context)
{
    if (out) memset(out, 0, 32);
    if (!log || !out) return -1;
    pthread_mutex_lock(&log->lock);
    uint64_t available = log->end_offset;
    pthread_mutex_unlock(&log->lock);
    if (end > available) return -1;
    struct sha3_256_ctx hash; uint8_t encoded[8];
    static const uint8_t domain[] = "z23.event-log.prefix.v1";
    sha3_256_init(&hash); sha3_256_write(&hash, domain, sizeof(domain));
    put_u64_le(encoded, end); sha3_256_write(&hash, encoded, sizeof(encoded));
    struct walk_scratch scratch = {0}; uint64_t cursor = 0; int rc = 0;
    while (cursor < end) {
        if (should_stop && should_stop(context)) { rc = 1; break; }
        if (!event_log_prefix_record(log, end, cursor, &scratch, &hash, &cursor)) { rc = -1; break; }
    }
    if (rc == 0 && should_stop && should_stop(context)) rc = 1;
    if (rc == 0 && cursor == end) sha3_256_finalize(&hash, out);
    else if (rc == 0) rc = -1;
    free(scratch.buf); return rc;
}

uint64_t event_log_size(event_log_t *log)
{
    if (!log) return 0;
    pthread_mutex_lock(&log->lock);
    uint64_t s = log->end_offset;
    pthread_mutex_unlock(&log->lock);
    return s;
}

/* Records between should_stop polls: ~4096 frames is a few MiB of log, so a
 * shutdown request is honoured within milliseconds. */
#define AUDIT_POLL_RECORDS 4096u

static int audit_finish(event_log_t *log, int rc, uint64_t cursor, uint64_t end)
{
    if (rc == 0 && cursor != end) {
        LOG_ERROR("event_log", "audit record boundary %llu differs from receipt %llu (%s)",
            (unsigned long long)cursor, (unsigned long long)end, log->path);
        rc = -1;
    }
    if (rc == -1) {
        atomic_store_explicit(&log->receipt_poisoned, true, memory_order_relaxed);
        (void)receipt_remove(log->path);
    }
    return rc == -2 ? -1 : rc;
}

int event_log_audit_prefix(event_log_t *log, bool (*should_stop)(void),
                           uint64_t *audited_bytes)
{
    if (audited_bytes)
        *audited_bytes = 0;
    if (!log)
        return -1;
    /* Immutable after open, so no lock: appends never touch [0, end). */
    const uint64_t end = log->open_prefix_end;
    if (end == 0)
        return 0;   /* open walked everything itself: nothing was skipped */

    struct walk_scratch scratch = {0};
    uint64_t cursor = 0;
    uint64_t n = 0;
    int rc = 0;
    while (cursor < end) {
        uint64_t need = 0;
        uint32_t crc = 0;
        /* Reads only: the handle's descriptor is used for pread, never
         * written, and nothing here can truncate. */
        enum el_verify_result result = verify_record_at(&log->file, cursor, end, &scratch, &need, &crc);
        if (result == EL_VERIFY_IO_ERR) { verify_io_error(log->path, cursor); rc = -2; break; }
        if (result != EL_VERIFY_OK) {
            fprintf(stderr,  // obs-ok:event-log-audit-failure
                    "[event_log] AUDIT FAILED: record at off=%llu inside the "
                    "receipt-vouched prefix [0,%llu) is damaged (%s); dropping "
                    "the receipt so the next boot does the full walk\n",
                    (unsigned long long)cursor, (unsigned long long)end,
                    log->path);
            rc = -1;
            break;
        }
        cursor += need;
        if ((++n % AUDIT_POLL_RECORDS) == 0 && should_stop && should_stop()) {
            rc = 1;
            break;
        }
    }
    free(scratch.buf);
    if (audited_bytes)
        *audited_bytes = cursor;
    return audit_finish(log, rc, cursor, end);
}

#ifdef ZCL_TESTING
uint64_t event_log_test_last_open_walked_bytes(void)
{
    return atomic_load_explicit(&g_last_open_walked, memory_order_relaxed);
}

bool event_log_test_last_open_used_receipt(void)
{
    return atomic_load_explicit(&g_last_open_receipt, memory_order_relaxed) != 0;
}
#endif

#ifdef ZCL_TESTING
/* Deferred-mode test hooks. Defined here (after `struct event_log` and
 * g_force_per_append_override are complete) so they can touch the fields. */
bool event_log_test_dirty(event_log_t *log)
{
    if (!log) return false;
    pthread_mutex_lock(&log->lock);
    bool v = log->dirty;
    pthread_mutex_unlock(&log->lock);
    return v;
}

void event_log_test_reset_append_stats(void)
{
    atomic_store_explicit(&g_barrier_appends, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_deferred_appends, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_barrier_us_total, 0u, memory_order_relaxed);
}

void event_log_skip_barriers_for_test(bool skip)
{
    atomic_store_explicit(&g_skip_barrier_for_test, skip ? 1 : 0,
                          memory_order_relaxed);
}

void event_log_test_set_force_per_append(int v)
{
    atomic_store_explicit(&g_force_per_append_override, v,
                          memory_order_relaxed);
}

int event_log_test_fd(event_log_t *log)
{
#ifdef _WIN32
    (void)log;
    return -1;
#else
    return log ? (int)log->file.native : -1;
#endif
}

void event_log_test_set_fd(event_log_t *log, int fd)
{
#ifdef _WIN32
    (void)log;
    (void)fd;
#else
    if (log) log->file.native = (uintptr_t)fd;
#endif
}
#endif
