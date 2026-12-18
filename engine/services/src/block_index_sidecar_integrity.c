/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Block Index Sidecar Integrity — hash sidecar verification for
 * block_index.bin. Split from block_index_integrity.c so the sidecar
 * verifier and structural repair paths stay separately readable. */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "services/block_index_integrity.h"
#include "block_index_flat_internal.h"
#include "storage/sha3_sidecar_io.h"
#include "crypto/sha3.h"

#include "adapters/outbound/persistence/block_index_sidecar_sqlite.h"
#include "encoding/utilstrencodings.h"
#include "event/event.h"
#include "ports/block_index_sidecar_port.h"
#include "platform/file_metadata.h"
#include "platform/file_stream.h"
#include "util/result.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

_Static_assert(BII_SIDECAR_BYTES == 48u,
               "BII_SIDECAR_BYTES must match sidecar header layout");

/* ── Sidecar spec ───────────────────────────────────────────── */

static const struct ssio_spec bii_spec = {
    .body_name     = "block_index.bin",
    .sidecar_name  = "block_index.bin.sha3",
    .magic         = BII_MAGIC,
    .version       = BII_SIDECAR_VERSION,
    .domain        = "bii",
    .malloc_label  = "integrity_hash_buf",
    .corrupt_event = EV_BLOCK_INDEX_CORRUPT,
};

/* Embedded single-file spec (task #32): same body file, but the
 * integrity header is the file's own first 48 bytes (magic "BIIE",
 * version 2). The sidecar_name is unused on the embedded path but kept
 * for ssio_quarantine, which moves any leftover legacy sidecar aside. */
_Static_assert(BII_EMBEDDED_HEADER_BYTES == SSIO_EMBEDDED_HEADER_BYTES,
               "bii embedded header must match the shared 48-byte layout");

static const struct ssio_spec bii_embedded_spec = {
    .body_name     = "block_index.bin",
    .sidecar_name  = "block_index.bin.sha3",
    .magic         = BII_EMBEDDED_MAGIC,
    .version       = BII_EMBEDDED_VERSION,
    .domain        = "bii",
    .malloc_label  = "integrity_hash_buf",
    .corrupt_event = EV_BLOCK_INDEX_CORRUPT,
};

struct zcl_result bii_write_sidecar(const char *datadir)
{
    return ssio_write_sidecar(datadir, &bii_spec);
}

struct zcl_result bii_write_sidecar_raw(const char *datadir,
                                        uint64_t body_size,
                                        const uint8_t body_sha3[32])
{
    return ssio_write_sidecar_raw(datadir, &bii_spec, body_size, body_sha3);
}

struct zcl_result bii_write_embedded(
    const char *datadir,
    bool (*emit_payload)(FILE *f, void *ctx,
                         uint64_t *out_payload_size,
                         uint8_t out_payload_sha3[32]),
    void *ctx)
{
    bii_verified_body_forget();
    return ssio_write_embedded(datadir, &bii_embedded_spec, emit_payload, ctx);
}

/* ── Verified-body memo ─────────────────────────────────────────────
 * The flat loader proves block_index.bin with one full-file hash
 * (bii_verify_embedded). The integrity gate runs in the same process a few
 * seconds later and would hash the same bytes again. The memo records what
 * the loader proved -- header digest, payload size and the file's
 * identity (device, inode, size, mtime to the nanosecond) -- and the gate
 * accepts it only while all of those are unchanged. Any difference, an
 * unreadable header, or a path that is not a plain regular file takes the
 * full hash. Boot-thread only. */
static struct {
    bool valid;
    char datadir[1024];
    uint8_t sha3[32];
    uint64_t body_size;
    struct platform_file_metadata file;
} g_verified;
static uint64_t g_full_hashes;

static bool bii_same_file(const struct platform_file_metadata *a,
                          const struct platform_file_metadata *b)
{
    return a->size == b->size &&
           a->modified_seconds == b->modified_seconds &&
           a->modified_nanoseconds == b->modified_nanoseconds &&
           a->device == b->device && a->inode == b->inode;
}

void bii_verified_body_forget(void)
{
    memset(&g_verified, 0, sizeof(g_verified));
}

uint64_t bii_full_hash_count(void)
{
    return g_full_hashes;
}

static enum ssio_read_verdict bii_hash_embedded(
    const char *datadir, struct ssio_sidecar_header *out,
    uint64_t *out_payload_off)
{
    g_full_hashes++;
    return ssio_verify_embedded(datadir, &bii_embedded_spec, out,
                                out_payload_off);
}

static void bii_remember_verified(const char *datadir,
                                  const struct ssio_sidecar_header *hdr,
                                  const struct platform_file_metadata *file)
{
    bii_verified_body_forget();
    if (snprintf(g_verified.datadir, sizeof(g_verified.datadir), "%s",
                 datadir) >= (int)sizeof(g_verified.datadir)) {
        bii_verified_body_forget();
        return;
    }
    memcpy(g_verified.sha3, hdr->body_sha3, 32);
    g_verified.body_size = hdr->body_size;
    g_verified.file = *file;
    g_verified.valid = true;
}

/* True when the file now on disk is the one the loader hashed. */
static bool bii_memo_covers(const char *datadir, const char *body_path,
                            const struct platform_file_metadata *now)
{
    if (!g_verified.valid || strcmp(g_verified.datadir, datadir) != 0 ||
        !bii_same_file(&g_verified.file, now) ||
        now->size != BII_EMBEDDED_HEADER_BYTES + g_verified.body_size)
        return false;
    struct ssio_sidecar_header hdr;
    FILE *f = fopen(body_path, "rb");
    if (!f)
        return false;
    bool read_ok = fread(&hdr, 1, sizeof(hdr), f) == sizeof(hdr);
    fclose(f);
    return read_ok && memcmp(hdr.magic, bii_embedded_spec.magic, 4) == 0 &&
           hdr.version == bii_embedded_spec.version &&
           hdr.body_size == g_verified.body_size &&
           memcmp(hdr.body_sha3, g_verified.sha3, 32) == 0;
}

struct zcl_result bii_verified_body_current(const char *datadir,
                                            struct ssio_sidecar_header *out)
{
    char body_path[1024];
    struct platform_file_metadata now;
    int n = datadir ? snprintf(body_path, sizeof(body_path), "%s/%s", datadir,
                               bii_embedded_spec.body_name)
                    : -1;
    if (n < 0 || (size_t)n >= sizeof(body_path))
        return ZCL_ERR(-1, "bii_verified_body_current: no usable datadir "
                           "path");
    if (platform_file_metadata_read(body_path, &now) !=
        PLATFORM_FILE_METADATA_OK)
        return ZCL_ERR(-2, "bii_verified_body_current: block_index.bin "
                           "metadata unreadable");
    if (!bii_memo_covers(datadir, body_path, &now))
        return ZCL_ERR(-3, "bii_verified_body_current: the file differs from "
                           "the one this process hashed");
    if (out) {
        memset(out, 0, sizeof(*out));
        memcpy(out->magic, bii_embedded_spec.magic, 4);
        out->version = bii_embedded_spec.version;
        out->body_size = g_verified.body_size;
        memcpy(out->body_sha3, g_verified.sha3, 32);
    }
    return ZCL_OK;
}

int bii_verify_embedded(const char *datadir,
                        struct ssio_sidecar_header *out,
                        uint64_t *out_payload_off)
{
    char body_path[1024];
    int n = snprintf(body_path, sizeof(body_path), "%s/%s", datadir,
                     bii_embedded_spec.body_name);
    if (n < 0 || (size_t)n >= sizeof(body_path)) {
        bii_verified_body_forget();
        g_full_hashes++;
        return SSIO_READ_UNREADABLE;
    }
    FILE *stream = fopen(body_path, "rb");
    if (!stream) {
        int result = errno == ENOENT ? SSIO_READ_MISSING : SSIO_READ_UNREADABLE;
        bii_verified_body_forget();
        g_full_hashes++;
        return result;
    }
    int result = bii_verify_embedded_stream(datadir, stream, out, out_payload_off);
    fclose(stream);
    return result;
}

static void bii_embedded_finish_memo(
    const char *datadir, const char *path, int fd, bool observed,
    const struct platform_file_metadata *before,
    const struct ssio_sidecar_header *hdr, struct ssio_sidecar_header *out)
{
    struct platform_file_metadata after, named;
    bool same = observed &&
        platform_file_metadata_read_fd(fd, &after) == PLATFORM_FILE_METADATA_OK &&
        bii_same_file(before, &after) &&
        platform_file_metadata_read(path, &named) == PLATFORM_FILE_METADATA_OK &&
        bii_same_file(&after, &named);
    if (out) *out = *hdr;
    if (same) bii_remember_verified(datadir, hdr, &after);
}

int bii_verify_embedded_stream(const char *datadir, FILE *stream,
                           struct ssio_sidecar_header *out,
                           uint64_t *out_payload_off)
{
    char path[1024];
    struct platform_file_metadata before;
    struct ssio_sidecar_header hdr;
    int n = datadir ? snprintf(path, sizeof(path), "%s/%s", datadir,
                               bii_embedded_spec.body_name) : -1;
    int fd = platform_file_stream_fd(stream);
    bool observed = n >= 0 && (size_t)n < sizeof(path) && fd >= 0 &&
        platform_file_metadata_read_fd(fd, &before) == PLATFORM_FILE_METADATA_OK;
    bii_verified_body_forget();
    g_full_hashes++;
    if (fd < 0) return SSIO_READ_UNREADABLE;
    enum ssio_read_verdict v = ssio_verify_embedded_stream(
        stream, &bii_embedded_spec, &hdr, out_payload_off);
    if (v == SSIO_READ_OK)
        bii_embedded_finish_memo(datadir, path, fd, observed, &before, &hdr, out);
    return (int)v;
}

int bii_verify_embedded_mapped(const char *datadir, int fd,
                               const uint8_t *data, size_t size,
                               struct ssio_sidecar_header *out,
                               uint64_t *out_payload_off)
{
    char path[1024];
    struct platform_file_metadata before;
    struct ssio_sidecar_header hdr;
    int n = datadir ? snprintf(path, sizeof(path), "%s/%s", datadir,
                               bii_embedded_spec.body_name) : -1;
    bool observed = n >= 0 && (size_t)n < sizeof(path) && fd >= 0 &&
        platform_file_metadata_read_fd(fd, &before) == PLATFORM_FILE_METADATA_OK &&
        before.size == (uint64_t)size;
    bii_verified_body_forget();
    g_full_hashes++;
    if (fd < 0 || !data) return SSIO_READ_UNREADABLE;
    enum ssio_read_verdict v = ssio_verify_embedded_buffer(
        data, size, &bii_embedded_spec, &hdr, out_payload_off);
    if (v == SSIO_READ_OK)
        bii_embedded_finish_memo(datadir, path, fd, observed, &before, &hdr, out);
    return (int)v;
}

/* ── Single-pass fused embedded verification (boot-thread only) ── */

static struct {
    bool active;
    int fd;
    char datadir[1024];
    char path[1024];
    struct platform_file_metadata before;
    struct ssio_sidecar_header claimed;
    struct sha3_256_ctx sha3;
    size_t absorbed;
    uint64_t hashed;
} g_fused;

#ifdef ZCL_TESTING
static void (*g_fused_test_before_finish)(void *ctx);
static void *g_fused_test_before_finish_ctx;

void bii_fused_test_before_finish(void (*hook)(void *ctx), void *ctx)
{
    g_fused_test_before_finish = hook;
    g_fused_test_before_finish_ctx = ctx;
}
#endif

int bii_embedded_header_peek(const uint8_t *data, size_t size,
                             struct ssio_sidecar_header *out_hdr,
                             size_t *out_payload_off)
{
    if (!data)
        return SSIO_READ_UNREADABLE;
    if (size < 4 || memcmp(data, bii_embedded_spec.magic, 4) != 0)
        return SSIO_READ_BAD_MAGIC;
    bii_verified_body_forget();
    if (size < sizeof(struct ssio_sidecar_header))
        return SSIO_READ_STALE;
    struct ssio_sidecar_header hdr;
    memcpy(&hdr, data, sizeof(hdr));
    if (hdr.version != bii_embedded_spec.version)
        return SSIO_READ_UNSUPPORTED;
    if (hdr.body_size != (uint64_t)(size - BII_EMBEDDED_HEADER_BYTES))
        return SSIO_READ_STALE;
    if (out_hdr)
        *out_hdr = hdr;
    if (out_payload_off)
        *out_payload_off = BII_EMBEDDED_HEADER_BYTES;
    return SSIO_READ_OK;
}

int bii_fused_begin(const char *datadir, int fd,
                    const uint8_t *data, size_t size,
                    const struct ssio_sidecar_header *claimed)
{
    memset(&g_fused, 0, sizeof(g_fused));
    bii_verified_body_forget();
    char path[1024];
    int n = datadir ? snprintf(path, sizeof(path), "%s/%s", datadir,
                               bii_embedded_spec.body_name) : -1;
    if (!data || !claimed || fd < 0 || n < 0 || (size_t)n >= sizeof(path))
        return SSIO_READ_UNREADABLE;
    if (size < BII_EMBEDDED_HEADER_BYTES + 8u ||
        claimed->body_size != (uint64_t)(size - BII_EMBEDDED_HEADER_BYTES))
        return SSIO_READ_STALE;
    struct platform_file_metadata before;
    if (platform_file_metadata_read_fd(fd, &before) != PLATFORM_FILE_METADATA_OK ||
        before.size != (uint64_t)size)
        return SSIO_READ_STALE;
    if (snprintf(g_fused.datadir, sizeof(g_fused.datadir), "%s",
                 datadir) >= (int)sizeof(g_fused.datadir))
        return SSIO_READ_UNREADABLE;
    memcpy(g_fused.path, path, (size_t)n + 1);
    g_full_hashes++;
    sha3_256_init(&g_fused.sha3);
    sha3_256_write(&g_fused.sha3, data + BII_EMBEDDED_HEADER_BYTES, 8u);
    g_fused.hashed = 8u;
    g_fused.absorbed = 0;
    g_fused.before = before;
    g_fused.claimed = *claimed;
    g_fused.fd = fd;
    g_fused.active = true;
    return SSIO_READ_OK;
}

void bii_fused_absorb_through(const struct block_index_flat *entries,
                              size_t row)
{
    if (!g_fused.active || !entries || row <= g_fused.absorbed)
        return;
    size_t delta = row - g_fused.absorbed;
    if (delta > SIZE_MAX / sizeof(*entries)) {
        g_fused.hashed = UINT64_MAX;
        return;
    }
    size_t bytes = delta * sizeof(*entries);
    sha3_256_write(&g_fused.sha3,
                   (const uint8_t *)(entries + g_fused.absorbed), bytes);
    g_fused.absorbed = row;
    g_fused.hashed += (uint64_t)bytes;
}

static int bii_fused_finish_hash(const struct block_index_flat *entries,
                                 size_t count, const uint8_t *data, size_t size)
{
    size_t prefix = BII_EMBEDDED_HEADER_BYTES + 8u;
    if (!entries || !data || size < prefix ||
        count < g_fused.absorbed ||
        count > (size - prefix) / sizeof(*entries))
        return SSIO_READ_STALE;
    bii_fused_absorb_through(entries, count);
    size_t expected = prefix + count * sizeof(*entries);
    if (size > expected) {
        size_t trailer = size - expected;
        sha3_256_write(&g_fused.sha3, data + expected, trailer);
        g_fused.hashed += (uint64_t)trailer;
    }
    uint8_t actual[32];
    sha3_256_finalize(&g_fused.sha3, actual);
    if (g_fused.hashed != g_fused.claimed.body_size ||
        memcmp(actual, g_fused.claimed.body_sha3, 32) != 0)
        return SSIO_READ_STALE;
    return SSIO_READ_OK;
}

static int bii_fused_verify_stable_file(
    int fd, const char *path,
    const struct platform_file_metadata *before,
    const struct ssio_sidecar_header *claimed,
    struct platform_file_metadata *after_out)
{
    struct platform_file_metadata after, named;
    if (platform_file_metadata_read_fd(fd, &after) != PLATFORM_FILE_METADATA_OK ||
        platform_file_metadata_read(path, &named) != PLATFORM_FILE_METADATA_OK)
        return SSIO_READ_UNREADABLE;
    if (!bii_same_file(before, &after) || !bii_same_file(&after, &named) ||
        after.size != BII_EMBEDDED_HEADER_BYTES + claimed->body_size)
        return SSIO_READ_STALE;
    *after_out = after;
    return SSIO_READ_OK;
}

int bii_fused_seal(const struct block_index_flat *entries, size_t count,
                   const uint8_t *data, size_t size,
                   struct block_index_flat_identity *out_identity)
{
    if (!g_fused.active)
        return SSIO_READ_OK;
    int verdict = bii_fused_finish_hash(entries, count, data, size);
    if (verdict != SSIO_READ_OK) {
        bii_verified_body_forget();
        memset(&g_fused, 0, sizeof(g_fused));
        return verdict;
    }
#ifdef ZCL_TESTING
    if (g_fused_test_before_finish)
        g_fused_test_before_finish(g_fused_test_before_finish_ctx);
#endif
    struct platform_file_metadata after;
    verdict = bii_fused_verify_stable_file(g_fused.fd, g_fused.path,
                                           &g_fused.before, &g_fused.claimed,
                                           &after);
    if (verdict != SSIO_READ_OK) {
        bii_verified_body_forget();
        memset(&g_fused, 0, sizeof(g_fused));
        return verdict;
    }
    bii_remember_verified(g_fused.datadir, &g_fused.claimed, &after);
    if (out_identity) {
        memcpy(out_identity->payload_sha3, g_fused.claimed.body_sha3, 32);
        out_identity->payload_size = g_fused.claimed.body_size;
        out_identity->row_count = (uint64_t)count;
    }
    memset(&g_fused, 0, sizeof(g_fused));
    return SSIO_READ_OK;
}

void bii_fused_abort(void)
{
    if (!g_fused.active)
        return;
    memset(&g_fused, 0, sizeof(g_fused));
}

static enum bii_verdict bii_read_sidecar(const char *datadir,
                                          struct ssio_sidecar_header *out)
{
    switch (ssio_read_sidecar(datadir, &bii_spec, out)) {
    case SSIO_READ_OK:          return BII_OK;
    case SSIO_READ_MISSING:     return BII_SIDECAR_MISSING;
    case SSIO_READ_UNREADABLE:  return BII_BODY_UNREADABLE;
    case SSIO_READ_STALE:       return BII_SIDECAR_STALE;
    case SSIO_READ_BAD_MAGIC:   return BII_SIDECAR_BAD_MAGIC;
    case SSIO_READ_UNSUPPORTED: return BII_SIDECAR_UNSUPPORTED;
    }
    return BII_BODY_UNREADABLE;
}

/* Cross-check the loader's declared tip against the SQLite `blocks`
 * table. The single SELECT lives behind
 * block_index_sidecar_port; we bind the default sqlite adapter to the
 * node DB connection and translate the port's three-way lookup result
 * to the EXACT verdict:
 *
 *   FOUND + height matches    -> BII_OK
 *   FOUND + height differs     -> BII_TIP_HEIGHT_MISMATCH
 *   NOT_FOUND                  -> BII_TIP_MISSING_IN_SQL
 *   UNAVAILABLE (skip)         -> BII_OK   (defer to CSR)
 */
static enum bii_verdict bii_check_tip_in_sql(struct node_db *db,
                                               const struct block_index *tip)
{
    if (!db || !db->open || !db->db || !tip || !tip->phashBlock)
        return BII_OK;  /* nothing to cross-check */

    struct block_index_sidecar_sqlite_ctx ctx;
    struct block_index_sidecar_port port = {0};
    if (!block_index_sidecar_sqlite_bind(&ctx, db->db, &port))
        return BII_OK;  /* bind only fails on NULL args — skip cross-check */

    int64_t sql_h = 0;
    enum bii_height_lookup got =
        port.lookup_block_height(port.self, tip->phashBlock->data, &sql_h);

    switch (got) {
    case BII_HEIGHT_FOUND:
        return sql_h != (int64_t)tip->nHeight
                   ? BII_TIP_HEIGHT_MISMATCH
                   : BII_OK;
    case BII_HEIGHT_NOT_FOUND:
        return BII_TIP_MISSING_IN_SQL;
    case BII_HEIGHT_UNAVAILABLE:
    default:
        return BII_OK;  /* schema may not be ready — defer to CSR */
    }
}

/* ── bii_verify phases ──────────────────────────────────────── */

/* Body presence gate: fills *out_metadata and returns BII_OK when
 * block_index.bin exists and is a regular readable file; otherwise
 * writes the reason to err_out and returns the matching verdict. */
static enum bii_verdict bii_check_body_presence(
    const char *body_path, struct platform_file_metadata *out_metadata,
    char *err_out, size_t err_cap)
{
    enum platform_file_metadata_result metadata_result =
        platform_file_metadata_read(body_path, out_metadata);
    if (metadata_result != PLATFORM_FILE_METADATA_OK) {
        if (err_out) snprintf(err_out, err_cap,
                "block_index.bin: %s",
                metadata_result == PLATFORM_FILE_METADATA_MISSING
                    ? "missing" : "unreadable or not a regular file");
        return metadata_result == PLATFORM_FILE_METADATA_MISSING
            ? BII_BODY_MISSING : BII_BODY_UNREADABLE;
    }
    return BII_OK;
}

/* SQLite tip cross-check with the shared tip report: returns
 * bii_check_tip_in_sql's verdict unchanged and writes err_out only
 * when that verdict is not BII_OK. */
static enum bii_verdict bii_cross_check_tip(struct node_db *db,
                                            const struct block_index *declared_tip,
                                            char *err_out, size_t err_cap)
{
    enum bii_verdict sql = bii_check_tip_in_sql(db, declared_tip);
    if (sql != BII_OK && err_out && declared_tip)
        snprintf(err_out, err_cap,
                "tip h=%d: %s", declared_tip->nHeight,
                bii_verdict_name(sql));
    return sql;
}

/* Embedded magic/version matched but the payload hash, size,
 * or a read failed — refuse loudly with the specific reason. */
static enum bii_verdict bii_embedded_integrity_failure(
    enum ssio_read_verdict ev, char *err_out, size_t err_cap)
{
    if (err_out) snprintf(err_out, err_cap,
            "embedded integrity: %s",
            ev == SSIO_READ_STALE      ? "payload hash/size mismatch" :
            ev == SSIO_READ_UNSUPPORTED ? "unsupported embedded version" :
            ev == SSIO_READ_MISSING    ? "block_index.bin vanished" :
                                         "block_index.bin unreadable");
    return ev == SSIO_READ_MISSING ? BII_BODY_MISSING
                                   : (ev == SSIO_READ_UNSUPPORTED
                                          ? BII_SIDECAR_UNSUPPORTED
                                          : BII_HASH_MISMATCH);
}

/* Sidecar absent: report it, then still run the SQLite cross-check
 * before settling on the missing-sidecar verdict. */
static enum bii_verdict bii_verify_without_sidecar(
    struct node_db *db, const struct block_index *declared_tip,
    const char *side_path, char *err_out, size_t err_cap)
{
    if (err_out) snprintf(err_out, err_cap,
            "no sidecar at %s (first run after upgrade?)", side_path);
    /* Even without a sidecar the SQLite cross-check is still
     * useful — a stale block_index.bin tip trips the tip check
     * regardless. */
    enum bii_verdict sql = bii_check_tip_in_sql(db, declared_tip);
    if (sql != BII_OK) {
        if (err_out) {
            char tmp[256];
            snprintf(tmp, sizeof(tmp),
                     "sidecar missing; SQLite cross-check: %s",
                     bii_verdict_name(sql));
            snprintf(err_out, err_cap, "%s", tmp);
        }
        return sql;
    }
    return BII_SIDECAR_MISSING;
}

/* Hash the whole body and compare it to the sidecar header: hash
 * failure, mid-hash size drift and sha3 mismatch each map to their
 * verdict; BII_OK means the body matches the sidecar. */
static enum bii_verdict bii_hash_and_compare_body(
    const char *datadir, const char *body_path,
    const struct ssio_sidecar_header *hdr,
    char *err_out, size_t err_cap)
{
    uint8_t actual_hash[32];
    uint64_t hashed_size = 0;
    if (!ssio_hash_body(datadir, &bii_spec, actual_hash, &hashed_size)) {
        if (err_out) snprintf(err_out, err_cap,
                "failed to hash %s: %s", body_path, strerror(errno));
        return BII_BODY_UNREADABLE;
    }
    if (hashed_size != hdr->body_size) {
        if (err_out) snprintf(err_out, err_cap,
                "size drift mid-hash: sidecar=%llu hashed=%llu",
                (unsigned long long)hdr->body_size,
                (unsigned long long)hashed_size);
        return BII_SIDECAR_STALE;
    }
    if (memcmp(actual_hash, hdr->body_sha3, 32) != 0) {
        if (err_out) {
            char exp[65], got[65];
            HexStr(hdr->body_sha3, 32, false, exp, sizeof(exp));
            HexStr(actual_hash, 32, false, got, sizeof(got));
            snprintf(err_out, err_cap,
                    "body sha3 mismatch expected=%s actual=%s",
                    exp, got);
        }
        return BII_HASH_MISMATCH;
    }
    return BII_OK;
}

/* Legacy two-file layout: sidecar read, size gate, full body hash
 * and the SQLite tip cross-check. */
static enum bii_verdict bii_verify_two_file_layout(
    const char *datadir, struct node_db *db,
    const struct block_index *declared_tip,
    const char *body_path, const char *side_path,
    const struct platform_file_metadata *body_metadata,
    char *err_out, size_t err_cap)
{
    /* Sidecar read. */
    struct ssio_sidecar_header hdr;
    enum bii_verdict rv = bii_read_sidecar(datadir, &hdr);
    if (rv == BII_SIDECAR_MISSING)
        return bii_verify_without_sidecar(db, declared_tip, side_path,
                                          err_out, err_cap);
    if (rv != BII_OK) {
        if (err_out) snprintf(err_out, err_cap,
                "sidecar read: %s", bii_verdict_name(rv));
        return rv;
    }

    /* Size check before expensive hash. */
    if (hdr.body_size != body_metadata->size) {
        if (err_out) snprintf(err_out, err_cap,
                "size drift: sidecar=%llu actual=%llu",
                (unsigned long long)hdr.body_size,
                (unsigned long long)body_metadata->size);
        return BII_SIDECAR_STALE;
    }

    /* Full hash. */
    enum bii_verdict hv = bii_hash_and_compare_body(datadir, body_path,
                                                    &hdr, err_out, err_cap);
    if (hv != BII_OK)
        return hv;

    /* SQLite cross-check. */
    return bii_cross_check_tip(db, declared_tip, err_out, err_cap);
}

enum bii_verdict bii_verify(const char *datadir,
                             struct node_db *db,
                             const struct block_index *declared_tip,
                             char *err_out, size_t err_cap)
{
    if (err_out && err_cap) err_out[0] = '\0';
    if (!datadir) {
        if (err_out) snprintf(err_out, err_cap, "null datadir");
        return BII_BODY_UNREADABLE;
    }

    char body_path[1024];
    char side_path[1024];
    snprintf(body_path, sizeof(body_path), "%s/%s", datadir, bii_spec.body_name);
    snprintf(side_path, sizeof(side_path), "%s/%s", datadir, bii_spec.sidecar_name);

    /* Body presence. */
    struct platform_file_metadata body_metadata;
    enum bii_verdict presence = bii_check_body_presence(body_path,
                                                        &body_metadata,
                                                        err_out, err_cap);
    if (presence != BII_OK)
        return presence;

    /* Embedded single-file format FIRST (task #32): the integrity header
     * is the body's own first 48 bytes, so a re-hash of the payload
     * verifies the whole file with no sidecar. BAD_MAGIC here just means
     * "this is the legacy two-file body" — fall through to the sidecar
     * path below. Any other non-OK verdict is a hard integrity failure. */
    {
        struct ssio_sidecar_header ehdr;
        enum ssio_read_verdict ev =
            bii_memo_covers(datadir, body_path, &body_metadata)
                ? SSIO_READ_OK
                : bii_hash_embedded(datadir, &ehdr, NULL);
        if (ev == SSIO_READ_OK) {
            /* Body integrity proven by the embedded header; only the
             * SQLite tip cross-check remains. */
            return bii_cross_check_tip(db, declared_tip, err_out, err_cap);
        }
        if (ev != SSIO_READ_BAD_MAGIC)
            return bii_embedded_integrity_failure(ev, err_out, err_cap);
        /* SSIO_READ_BAD_MAGIC → legacy two-file body; continue. */
    }

    return bii_verify_two_file_layout(datadir, db, declared_tip,
                                      body_path, side_path, &body_metadata,
                                      err_out, err_cap);
}

void bii_quarantine_corrupt(const char *datadir, enum bii_verdict v)
{
    ssio_quarantine(datadir, &bii_spec, bii_verdict_name(v));
}
