/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * sha3_sidecar_io — see storage/sha3_sidecar_io.h for the contract.
 *
 * This is the single source of truth for the body+sidecar hashing,
 * atomic-write, header-parse, and quarantine logic shared by
 * net/addrman_integrity (peers.dat) and block_index_sidecar_integrity
 * (block_index.bin). Those modules keep their public aii_* / bii_*
 * functions as thin wrappers that pass a `struct ssio_spec`.
 *
 * The streaming hash uses a 1 MiB window so we don't need to mmap or
 * load the whole file. The body files are tiny in practice but the
 * same code path is exercised by tests that synthesise larger inputs.
 */

#include "platform/time_compat.h"
#include "platform/file_sync.h"
#include "platform/file_stream.h"
#include "platform/path_replace.h"
#include "platform/private_file.h"
#include "storage/sha3_sidecar_io.h"

#include "crypto/sha3.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef _WIN32
#include "platform/windows_path.h"
#endif

/* ── Path helpers ───────────────────────────────────────────── */

static void ssio_body_path(char *out, size_t cap,
                           const char *datadir, const struct ssio_spec *spec)
{
    snprintf(out, cap, "%s/%s", datadir, spec->body_name);
}

static void ssio_sidecar_path(char *out, size_t cap,
                              const char *datadir, const struct ssio_spec *spec)
{
    snprintf(out, cap, "%s/%s", datadir, spec->sidecar_name);
}

/* ── Streaming body hash ────────────────────────────────────── */

static bool ssio_stat_size(const char *path, uint64_t *size)
{
#ifdef _WIN32
    wchar_t wide[32768];
    struct _stat64 st;
    if (!platform_windows_wide_path(path, wide)) { errno = EINVAL; return false; }
    if (_wstat64(wide, &st) != 0) return false;
#else
    struct stat st;
    if (stat(path, &st) != 0) return false;
#endif
    if (size) *size = (uint64_t)st.st_size;
    return true;
}

static FILE *ssio_open_output(const char *path)
{
#ifdef _WIN32
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide)) { errno = EINVAL; return NULL; }
    return _wfopen(wide, L"wbN");
#else
    return fopen(path, "wb");
#endif
}

bool ssio_hash_body(const char *datadir, const struct ssio_spec *spec,
                    uint8_t out_hash[32], uint64_t *out_size)
{
    char body_path[1024];
    ssio_body_path(body_path, sizeof(body_path), datadir, spec);

    FILE *f = platform_file_stream_open_read(body_path);
    if (!f) return false;

    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);

    enum { BUF_SIZE = 1u << 20 };  /* 1 MiB */
    uint8_t *buf = zcl_malloc(BUF_SIZE, spec->malloc_label);
    if (!buf) { fclose(f); return false; }

    uint64_t total = 0;
    size_t n;
    while ((n = fread(buf, 1, BUF_SIZE, f)) > 0) {
        sha3_256_write(&ctx, buf, n);
        total += n;
    }
    bool io_err = ferror(f) != 0;
    free(buf);
    fclose(f);
    if (io_err) return false;

    sha3_256_finalize(&ctx, out_hash);
    if (out_size) *out_size = total;
    return true;
}

/* ── Sidecar writer ─────────────────────────────────────────── */

/* Render a captured errno for a failure message. errno 0 means the failing
 * call set none (Windows CRT paths, or a zero-byte pwrite): say so rather
 * than print a stale or misleading "(errno 0)". */
static void ssio_cause(char *out, size_t cap, int err)
{
    if (err == 0)
        snprintf(out, cap, "cause unavailable");
    else
        snprintf(out, cap, "%s (errno %d)", strerror(err), err);
}

static struct zcl_result ssio_staged_fail(
    struct platform_private_file *staged, const char *tmp_path,
    const struct ssio_spec *spec, const char *op, int err)
{
    char cause[160];
    ssio_cause(cause, sizeof(cause), err);
    platform_private_file_close(staged);
    (void)platform_private_file_unlink_missing_ok(tmp_path);
    return ZCL_ERR(-6, "%s: %s failed while saving the checksum file; check disk space and write permissions: %s", spec->domain, op, cause);
}

struct zcl_result ssio_write_sidecar_raw(const char *datadir,
                                         const struct ssio_spec *spec,
                                         uint64_t body_size,
                                         const uint8_t body_sha3[32])
{
    if (!datadir) return ZCL_ERR(-1, "%s: null datadir", spec->domain);
    if (!body_sha3) return ZCL_ERR(-1, "%s: null body_sha3", spec->domain);

    char side_path[1024];
    char tmp_path[1056];
    ssio_sidecar_path(side_path, sizeof(side_path), datadir, spec);
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", side_path);

    struct ssio_sidecar_header hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, spec->magic, 4);
    hdr.version = spec->version;
    hdr.body_size = body_size;
    memcpy(hdr.body_sha3, body_sha3, 32);

    (void)platform_private_file_unlink_missing_ok(tmp_path);
    struct platform_private_file staged;
    platform_private_file_init(&staged);
    errno = 0;
    if (!platform_private_file_create(tmp_path, &staged)) {
        int err = errno;
        char cause[160];
        ssio_cause(cause, sizeof(cause), err);
        return ZCL_ERR(-5, "%s: private create failed: %s (%s)",
                       spec->domain, cause, tmp_path);
    }
    errno = 0;
    if (!platform_private_file_write_at(&staged, &hdr, sizeof(hdr), 0))
        return ssio_staged_fail(&staged, tmp_path, spec, "fwrite", errno);
    errno = 0;
    if (!platform_private_file_truncate(&staged, sizeof(hdr)))
        return ssio_staged_fail(&staged, tmp_path, spec, "ftruncate",
                                errno);
    errno = 0;
    if (!platform_private_file_flush(&staged))
        return ssio_staged_fail(&staged, tmp_path, spec, "fsync", errno);
    errno = 0;
    if (!platform_private_file_replace(&staged, tmp_path, side_path)) {
        int err = errno;
        platform_private_file_close(&staged);
        char cause[160];
        ssio_cause(cause, sizeof(cause), err);
        struct zcl_result r = ZCL_ERR(-7,
            "%s: atomic replace failed: %s (%s -> %s)",
            spec->domain, cause, tmp_path, side_path);
        (void)platform_private_file_unlink_missing_ok(tmp_path);
        return r;
    }
    platform_private_file_close(&staged);
    errno = 0;
    if (!platform_private_parent_flush(datadir)) {
        int err = errno;
        char cause[160];
        ssio_cause(cause, sizeof(cause), err);
        return ZCL_ERR(-7, "%s: sidecar parent flush failed: %s",
                       spec->domain, cause);
    }
    return ZCL_OK;
}

struct zcl_result ssio_write_sidecar(const char *datadir,
                                     const struct ssio_spec *spec)
{
    if (!datadir) return ZCL_ERR(-1, "%s: null datadir", spec->domain);

    char body_path[1024];
    ssio_body_path(body_path, sizeof(body_path), datadir, spec);

    uint64_t observed_size;
    if (!ssio_stat_size(body_path, &observed_size))
        return ZCL_ERR(-2, "%s: stat %s: %s", spec->domain, body_path,
                       strerror(errno));

    uint8_t body_sha3[32];
    uint64_t hashed_size = 0;
    if (!ssio_hash_body(datadir, spec, body_sha3, &hashed_size))
        return ZCL_ERR(-3, "%s: hash body failed", spec->domain);
    /* stat size and streamed size must agree — disagreement means
     * something is truncating the file concurrently, which is a
     * bigger problem than this function can solve. */
    if (hashed_size != observed_size)
        return ZCL_ERR(-4, "%s: size drift stat=%llu hashed=%llu",
                       spec->domain,
                       (unsigned long long)observed_size,
                       (unsigned long long)hashed_size);

    return ssio_write_sidecar_raw(datadir, spec, hashed_size, body_sha3);
}

/* ── Embedded single-file integrity ─────────────────────────── */

_Static_assert(sizeof(struct ssio_sidecar_header) == SSIO_EMBEDDED_HEADER_BYTES,
               "embedded header must reuse the 48-byte sidecar layout");

static struct zcl_result ssio_embedded_fail(FILE *f, const char *tmp_path,
    const struct ssio_spec *spec, const char *stage, int err)
{
    if (f) fclose(f);
    (void)platform_private_file_unlink_missing_ok(tmp_path);
    char cause[160];
    ssio_cause(cause, sizeof(cause), err);
    return ZCL_ERR(-9, "%s: %s failed: %s", spec->domain, stage, cause);
}

struct zcl_result ssio_write_embedded(
    const char *datadir, const struct ssio_spec *spec,
    bool (*emit_payload)(FILE *f, void *ctx,
                         uint64_t *out_payload_size,
                         uint8_t out_payload_sha3[32]),
    void *ctx)
{
    if (!datadir) return ZCL_ERR(-1, "%s: null datadir", spec->domain);
    if (!emit_payload) return ZCL_ERR(-1, "%s: null emit_payload", spec->domain);

    char body_path[1024];
    char tmp_path[1056];
    ssio_body_path(body_path, sizeof(body_path), datadir, spec);
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", body_path);
    (void)platform_private_file_unlink_missing_ok(tmp_path);

    FILE *f = ssio_open_output(tmp_path);
    if (!f)
        return ZCL_ERR(-5, "%s: fopen %s: %s", spec->domain, tmp_path,
                       strerror(errno));

    /* Reserve the 48-byte header slot; it is back-patched once the
     * payload (and its streamed hash) is known. */
    struct ssio_sidecar_header hdr;
    memset(&hdr, 0, sizeof(hdr));
    if (fwrite(&hdr, sizeof(hdr), 1, f) != 1) {
        fclose(f); (void)platform_private_file_unlink_missing_ok(tmp_path);
        return ZCL_ERR(-6, "%s: header placeholder write failed", spec->domain);
    }

    /* Caller streams the payload AND a SHA3 over exactly those bytes. */
    uint64_t payload_size = 0;
    uint8_t payload_sha3[32];
    if (!emit_payload(f, ctx, &payload_size, payload_sha3)) {
        fclose(f); (void)platform_private_file_unlink_missing_ok(tmp_path);
        return ZCL_ERR(-8, "%s: payload emit failed", spec->domain);
    }

    /* Back-patch the real header now that size + hash are known. The
     * digest commits to the PAYLOAD only (everything after offset 48)
     * so a verifier never has to hash the header that carries it. */
    memcpy(hdr.magic, spec->magic, 4);
    hdr.version = spec->version;
    hdr.body_size = payload_size;
    memcpy(hdr.body_sha3, payload_sha3, 32);

    errno = 0;
    if (fflush(f) != 0 || fseek(f, 0, SEEK_SET) != 0 ||
        fwrite(&hdr, sizeof(hdr), 1, f) != 1)
        return ssio_embedded_fail(f, tmp_path, spec, "header back-patch", errno);
    errno = 0;
    if (fflush(f) != 0)
        return ssio_embedded_fail(f, tmp_path, spec, "header flush", errno);
    errno = 0;
    int fd = fileno(f);
    if (fd < 0 || platform_file_sync(fd) != 0)
        return ssio_embedded_fail(f, tmp_path, spec, "file sync", errno);
    errno = 0;
    if (fclose(f) != 0)
        return ssio_embedded_fail(NULL, tmp_path, spec, "file close", errno);

    /* ONE atomic rename publishes the body + its integrity header as an
     * indivisible unit — no second file, no inter-rename crash window. */
    if (platform_path_replace(tmp_path, body_path) != 0) {
        struct zcl_result r = ZCL_ERR(-7, "%s: replace %s -> %s: %s",
            spec->domain, tmp_path, body_path, strerror(errno));
        (void)platform_private_file_unlink_missing_ok(tmp_path);
        return r;
    }

    /* The embedded header makes the legacy sidecar redundant. REMOVE it
     * (the simpler honest option vs. leaving a dangling file): once the
     * body carries its own integrity, a stale sidecar can only be a
     * source of future confusion, and the verifier checks the embedded
     * header BEFORE the sidecar so it would be ignored anyway. Best
     * effort — its absence is the correct steady state. */
    char side_path[1024];
    ssio_sidecar_path(side_path, sizeof(side_path), datadir, spec);
    (void)platform_private_file_unlink_missing_ok(side_path);

    errno = 0;
    if (!platform_private_parent_flush(datadir)) {
        int saved = errno;
        char cause[160];
        ssio_cause(cause, sizeof(cause), saved);
        return ZCL_ERR(-7, "%s: replacement visible; parent flush failed, "
                       "durability unconfirmed: %s", spec->domain, cause);
    }
    return ZCL_OK;
}

enum ssio_read_verdict ssio_verify_embedded_stream(FILE *f,
                                            const struct ssio_spec *spec,
                                            struct ssio_sidecar_header *out,
                                            uint64_t *out_payload_off)
{
    if (!f) return SSIO_READ_UNREADABLE;

    /* Magic check FIRST and on the first 4 bytes ONLY: a legacy body
     * (whose first bytes are the "ZCLI" payload magic, not spec->magic,
     * and which may be shorter than the 48-byte header) must return
     * BAD_MAGIC so the caller falls back to the sidecar path — never a
     * short-read STALE that would masquerade as embedded corruption. */
    uint8_t lead4[4];
    if (fread(lead4, 1, 4, f) != 4) {
        return SSIO_READ_BAD_MAGIC;  /* too short to be embedded → legacy */
    }
    if (memcmp(lead4, spec->magic, 4) != 0) {
        return SSIO_READ_BAD_MAGIC;
    }

    /* Embedded magic confirmed — now the full 48-byte header is required. */
    struct ssio_sidecar_header hdr;
    if (fseek(f, 0, SEEK_SET) != 0 ||
        fread(&hdr, 1, sizeof(hdr), f) != sizeof(hdr)) {
        return SSIO_READ_STALE;  /* embedded magic but header truncated */
    }
    if (hdr.version != spec->version) {
        return SSIO_READ_UNSUPPORTED;
    }

    /* Re-hash the payload (bytes [48, EOF)) and confirm the on-disk size
     * is exactly header + declared payload — a truncated or extended file
     * is rejected before any payload byte is trusted. */
    struct sha3_256_ctx hctx;
    sha3_256_init(&hctx);

    enum { BUF_SIZE = 1u << 20 };  /* 1 MiB */
    uint8_t *buf = zcl_malloc(BUF_SIZE, spec->malloc_label);
    if (!buf) return SSIO_READ_UNREADABLE;

    uint64_t hashed = 0;
    size_t n;
    while ((n = fread(buf, 1, BUF_SIZE, f)) > 0) {
        sha3_256_write(&hctx, buf, n);
        hashed += n;
    }
    bool io_err = ferror(f) != 0;
    free(buf);
    if (io_err) return SSIO_READ_UNREADABLE;

    if (hashed != hdr.body_size)
        return SSIO_READ_STALE;  /* declared size != actual payload bytes */

    uint8_t actual[32];
    sha3_256_finalize(&hctx, actual);
    if (memcmp(actual, hdr.body_sha3, 32) != 0)
        return SSIO_READ_STALE;  /* payload corrupted */

    if (out) *out = hdr;
    if (out_payload_off) *out_payload_off = SSIO_EMBEDDED_HEADER_BYTES;
    return SSIO_READ_OK;
}

enum ssio_read_verdict ssio_verify_embedded_buffer(
    const uint8_t *data, size_t size, const struct ssio_spec *spec,
    struct ssio_sidecar_header *out, uint64_t *out_payload_off)
{
    if (!data || !spec) return SSIO_READ_UNREADABLE;
    if (size < 4 || memcmp(data, spec->magic, 4) != 0)
        return SSIO_READ_BAD_MAGIC;
    if (size < sizeof(struct ssio_sidecar_header))
        return SSIO_READ_STALE;

    struct ssio_sidecar_header hdr;
    memcpy(&hdr, data, sizeof(hdr));
    if (hdr.version != spec->version)
        return SSIO_READ_UNSUPPORTED;

    uint64_t payload_size = (uint64_t)(size - SSIO_EMBEDDED_HEADER_BYTES);
    if (payload_size != hdr.body_size)
        return SSIO_READ_STALE;

    struct sha3_256_ctx hctx;
    sha3_256_init(&hctx);
    if (payload_size > 0)
        sha3_256_write(&hctx, data + SSIO_EMBEDDED_HEADER_BYTES,
                       (size_t)payload_size);
    uint8_t actual[32];
    sha3_256_finalize(&hctx, actual);
    if (memcmp(actual, hdr.body_sha3, 32) != 0)
        return SSIO_READ_STALE;

    if (out) *out = hdr;
    if (out_payload_off) *out_payload_off = SSIO_EMBEDDED_HEADER_BYTES;
    return SSIO_READ_OK;
}

enum ssio_read_verdict ssio_verify_embedded(const char *datadir,
                                            const struct ssio_spec *spec,
                                            struct ssio_sidecar_header *out,
                                            uint64_t *out_payload_off)
{
    char body_path[1024];
    ssio_body_path(body_path, sizeof(body_path), datadir, spec);
    FILE *f = platform_file_stream_open_read(body_path);
    if (!f) return errno == ENOENT ? SSIO_READ_MISSING : SSIO_READ_UNREADABLE;
    enum ssio_read_verdict result = ssio_verify_embedded_stream(f, spec, out,
                                                               out_payload_off);
    fclose(f);
    return result;
}

/* ── Sidecar reader ─────────────────────────────────────────── */

enum ssio_read_verdict ssio_read_sidecar(const char *datadir,
                                         const struct ssio_spec *spec,
                                         struct ssio_sidecar_header *out)
{
    char side_path[1024];
    ssio_sidecar_path(side_path, sizeof(side_path), datadir, spec);

    FILE *f = platform_file_stream_open_read(side_path);
    if (!f) {
        if (errno == ENOENT) return SSIO_READ_MISSING;
        return SSIO_READ_UNREADABLE;
    }
    size_t n = fread(out, 1, sizeof(*out), f);
    bool io_err = ferror(f) != 0;
    fclose(f);
    if (io_err || n != sizeof(*out))
        return SSIO_READ_STALE;
    if (memcmp(out->magic, spec->magic, 4) != 0)
        return SSIO_READ_BAD_MAGIC;
    if (out->version != spec->version)
        return SSIO_READ_UNSUPPORTED;
    return SSIO_READ_OK;
}

/* ── Quarantine ─────────────────────────────────────────────── */

static void ssio_rename_if_present(const char *src, int64_t ts,
                                   const char *domain, const char *label)
{
    if (!ssio_stat_size(src, NULL)) return;

    char dst[1200];
    snprintf(dst, sizeof(dst), "%s.corrupt.%lld", src, (long long)ts);
    char tag[64];
    snprintf(tag, sizeof(tag), "%s_quarantine", domain);
#ifdef _WIN32
    wchar_t from[32768], to[32768];
    int rc = -1;
    if (platform_windows_wide_path(src, from) && platform_windows_wide_path(dst, to))
        rc = _wrename(from, to);
    else
        errno = EINVAL;
#else
    int rc = rename(src, dst);
#endif
    if (rc != 0) {
        LOG_WARN(tag, "%s_quarantine: rename %s -> %s failed: %s",
                 domain, src, dst, strerror(errno));
        return;
    }
    printf("%s: quarantined %s -> %s (%s)\n", domain, src, dst, label);
}

void ssio_quarantine(const char *datadir, const struct ssio_spec *spec,
                     const char *verdict_name)
{
    if (!datadir) return;
    int64_t ts = (int64_t)platform_time_wall_time_t();

    char body_path[1024];
    char side_path[1024];
    ssio_body_path(body_path, sizeof(body_path), datadir, spec);
    ssio_sidecar_path(side_path, sizeof(side_path), datadir, spec);

    ssio_rename_if_present(body_path, ts, spec->domain, verdict_name);
    ssio_rename_if_present(side_path, ts, spec->domain, verdict_name);

    event_emitf(spec->corrupt_event, 0,
                "verdict=%s ts=%lld", verdict_name, (long long)ts);
}
