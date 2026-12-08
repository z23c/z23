/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * boot_bundle_fetch.c — THE WELD. See config/boot_bundle_fetch.h for the
 * contract. Downloads (never installs) a content-verified consensus-state
 * checkpoint bundle into <datadir>/bundles/ so the already-wired autodetect
 * installs it under the compiled CHECKPOINT_ROM authority. Fail-closed on the
 * bytes (per-chunk / whole-file SHA3), fail-open on the wiring (any miss leaves
 * boot on its unchanged path). Consumes net/rom_fetch.h; edits none of it. */
#include "config/boot_bundle_fetch.h"
#include "boot_bundle_fetch_seeds_internal.h"    /* bbf_assemble_seeds/_add_peer */
#include "boot_bundle_fetch_probe_internal.h"
#include "boot_bundle_fetch_landed_internal.h"
#include "boot_timing_marks_internal.h"
#include "config/boot.h"                       /* struct app_context */
#include "config/boot_consensus_bundle_marker.h"
#include "config/boot_header_seed_import.h"   /* boot_header_seed_index_verdict */
#include "config/consensus_state_install_runtime.h" /* boot_autodetect_consensus_bundle */
#include "validation/chainstate.h"             /* block_map_count */
#include "validation/main_state.h"             /* struct main_state */
#include "chain/chainparams.h"
#include "chain/checkpoints.h"                 /* get_sha3_utxo_checkpoint */
#include "net/rom_fetch.h"
#include "net/rom_seed.h"                       /* ROM_SEED_* bounds */
#include "net/file_service.h"                   /* FS_PORT default */
#include "encoding/utilstrencodings.h"          /* HexStr */
#include "platform/disk_space.h"
#include "platform/file_metadata.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/safe_root_read.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"                    /* zcl_malloc */
#include "util/workpool.h"                      /* 2-thread cold-start fetch */
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#define BBF_SUBSYS "boot_bundle_fetch"
/* The manifest commitment (a /directory.json body) is small + auditable; cap
 * the read well above a realistic ROM directory (a few artifacts). */
#define BBF_DIRECTORY_JSON_MAX (64u * 1024u)
#define BBF_PROGRESS_INTERVAL_MS 1000

/* Free-space reader and RLS directory fetch: production defaults, replaced
 * only by the ZCL_TESTING setters at the end of this file. */
static bool (*g_bbf_disk_space)(const char *path, uint64_t *available) =
    platform_disk_space_available;
static bbf_directory_fetch_fn g_bbf_directory_fetch = rom_fetch_get_directory;

/* One instance lives on boot_bundle_fetch_download's stack. Both parallel ROM
 * fetchers serialize callback entry with their existing callback mutex, so no
 * second lock or lifetime is needed here. Progress is observational only:
 * returning true preserves transport, verification, and refusal behavior. */
struct bbf_progress {
    uint32_t total_chunks;
    uint32_t done_chunks;
    uint64_t total_bytes;
    uint64_t done_bytes;
    int64_t last_log_ms;
    bool verifying_logged;
};

static void bbf_progress_log(const char *phase, uint32_t done_chunks,
                             uint32_t total_chunks, uint64_t done_bytes,
                             uint64_t total_bytes, const char *guidance)
{
    LOG_INFO(BBF_SUBSYS,
             "instant-on: phase=%s chunks=%u/%u bytes=%llu/%llu — %s",
             phase, done_chunks, total_chunks,
             (unsigned long long)done_bytes,
             (unsigned long long)total_bytes, guidance);
}

static bool bbf_download_progress(uint32_t chunks_done, uint32_t num_chunks,
                                  uint64_t bytes_done, void *opaque)
{
    struct bbf_progress *p = opaque;
    if (!p)
        return true;

    /* The committed manifest owns both ceilings. A worker callback can arrive
     * out of order. Both parallel ROM drivers serialize callbacks; retaining
     * maxima here also keeps the projection robust to completion order. */
    (void)num_chunks;
    if (chunks_done > p->total_chunks)
        chunks_done = p->total_chunks;
    if (bytes_done > p->total_bytes)
        bytes_done = p->total_bytes;
    if (chunks_done > p->done_chunks)
        p->done_chunks = chunks_done;
    if (bytes_done > p->done_bytes)
        p->done_bytes = bytes_done;

    int64_t now_ms = platform_time_monotonic_ms();
    /* In the verified-resume driver, its durable chunk mark and byte counter
     * are separate operations. Do not announce a coherent terminal snapshot
     * until serialized callbacks have observed both committed totals. */
    bool complete = p->done_chunks == p->total_chunks &&
                    p->done_bytes == p->total_bytes;
    bool due = p->last_log_ms == 0 || now_ms < p->last_log_ms ||
               now_ms - p->last_log_ms >= BBF_PROGRESS_INTERVAL_MS;
    if (complete && !p->verifying_logged) {
        bbf_progress_log("verifying", p->done_chunks, p->total_chunks,
                         p->done_bytes, p->total_bytes,
                         "download complete; checking downloaded bytes");
        p->verifying_logged = true;
        p->last_log_ms = now_ms;
    } else if (!complete && due) {
        bbf_progress_log("downloading", p->done_chunks, p->total_chunks,
                         p->done_bytes, p->total_bytes,
                         "keep this node running while the checkpoint downloads");
        p->last_log_ms = now_ms;
    }
    return true;
}
/* ── Gate ───────────────────────────────────────────────────────────────── */
/* MAINNET-ONLY. The artifact this weld downloads is bound at install to the
 * compiled CHECKPOINT_ROM, and that checkpoint is a MAINNET one (see
 * boot_bundle_pick_manifest's fallback to get_sha3_utxo_checkpoint()->height).
 * A regtest or testnet node therefore has nothing to gain from the fetch and
 * everything to leak by attempting it: a `-regtest` fixture must never reach
 * the operator's live node or pull mainnet chain state into a regtest datadir.
 * The gate is "is mainnet", not "is not regtest": a testnet node must not pull
 * a mainnet bundle either.
 *
 * Research profiles also select their own genesis before state acquisition. */
static bool bbf_network_is_mainnet(const struct app_context *ctx)
{
    return !chain_research_profile_current() &&
           !(ctx && (ctx->regtest || ctx->testnet || ctx->testnet_profile));
}
/* Name the skip once per process. Never silent: a fetch that does not happen
 * has to say so, or the next fixture leak reads as "the gate worked". */
static void bbf_log_network_skip(const char *what,
                                 const struct app_context *ctx)
{
    static bool logged = false;
    if (logged)
        return;
    logged = true;
    LOG_INFO(BBF_SUBSYS,
             "%s SKIPPED: network=%s is not mainnet, and the checkpoint bundle "
             "(plus the CHECKPOINT_ROM authority that installs it) is "
             "mainnet-only. No file-service peer was contacted.",
             what, chain_research_profile_current() ? chain_params_get()->strNetworkID :
                   (ctx && ctx->regtest) ? "regtest" : "testnet");
}
bool boot_bundle_fetch_should_run(const char *datadir,
                                  const struct app_context *ctx)
{
    if (!datadir || !datadir[0])
        return false;
    /* Network first: a non-mainnet node must not reach out at all. */
    if (!bbf_network_is_mainnet(ctx)) {
        bbf_log_network_skip("instant-on checkpoint-bundle acquisition", ctx);
        return false;
    }
    /* -nofilesync already means "do not reach out to file-service downloads". */
    if (ctx && ctx->no_file_sync)
        return false;
    if (getenv("ZCL_NO_BUNDLE_FETCH"))
        return false;
    /* Never re-fetch over already-sovereign state. */
    if (boot_consensus_bundle_marker_exists(datadir))
        return false;
    /* A bundle already staged under <datadir>/bundles/ → the autodetect installs
     * it; no download needed. (Autodetect returns NULL when the marker is set or
     * every candidate is <name>.failed; the marker case is already handled.) */
    char *staged = boot_autodetect_consensus_bundle(datadir);
    if (staged) {
        free(staged);
        return false;
    }
    return true;
}
/* Manifest pick from a /directory.json body (boot_bundle_pick_manifest,
 * boot_bundle_pick_header_seed_manifest) lives in
 * engine/composition/src/boot_bundle_manifest_pick.c. */
/* ── Verified download into <datadir>/bundles/ ──────────────────────────── */
/* Warm-boot short-circuit: the final <bundles>/<filename> is already on disk
 * and equals the committed manifest (size, chunk fold and whole-file SHA3, one
 * bounded streaming pass in rom_fetch_verify_file). A stamp recorded after the
 * last successful full verify (size, mtime, inode, chunk root) stands in for
 * that pass while the file is unchanged. Absent file or any mismatch/read
 * error returns false and the caller downloads as before. Never installs and
 * never touches the install marker, any .failed marker or the autodetect gate.
 * The rom_seed registration (a second whole-file hash) runs on a tracked
 * background thread; it registers only if the bytes match the manifest's
 * whole-file digest, so a corrupt bundle is never served. */
/* Header seeds (block_index.bin) are imported into the live header index and
 * unlinked immediately on the same boot (boot_header_seed_import.c), so
 * re-hashing them into rom_seed on download or warm-hit is wasted work and
 * would race with unlink on Windows if run asynchronously. Consensus bundles
 * reseed on a tracked background worker so Boot 1 does not stall hashing. */
static void bbf_maybe_reseed_async(const char *datadir,
                                   const struct rom_fetch_manifest *m)
{
    if (!m || m->kind == ROM_ARTIFACT_HEADER_SEED)
        return;
    bbf_reseed_landed_async(datadir, m);
}

static bool bbf_already_landed(const char *datadir, const char *bundles,
                               const struct rom_fetch_manifest *m)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", bundles, m->filename);
    if (n < 0 || (size_t)n >= sizeof(path))
        return false;
    struct stat st;
    if (stat(path, &st) != 0)
        return false; /* cold boot: nothing there, no noise */
    int64_t t0 = boot_clock_ms();
    /* A stamp hit (size, mtime, inode, root unchanged since the last full
     * verify) skips only this first hash pass. It is a hint, not a gate:
     * rom_seed_register re-hashes the bytes before serving them, and the
     * install path checks the compiled SHA3/CHECKPOINT_ROM authority. */
    bool stamped = bbf_landed_stamp_matches(path, &st, m);
    if (!stamped && !rom_fetch_verify_file(path, m)) {
        LOG_WARN(BBF_SUBSYS,
                 "bundle fetch: %s present but does not match the committed "
                 "manifest (or unreadable) — downloading", m->filename);
        return false;
    }
    if (!stamped)
        bbf_landed_stamp_write(path, &st, m);
    LOG_INFO(BBF_SUBSYS,
             "bundle fetch: %s already present and verified (%s), skipping "
             "download", m->filename,
             stamped ? "stamp matches" : "full hash");
    bbf_maybe_reseed_async(datadir, m);
    (void)boot_submark("bundle.landed_verify", t0);
    return true;
}

/* Build "<datadir>/bundles" into dst; false when it does not fit. */
static bool bbf_bundles_dir(const char *datadir, char *dst, size_t cap)
{
    int n = snprintf(dst, cap, "%s/bundles", datadir);
    return n >= 0 && (size_t)n < cap;
}
/* Bytes of `m` already on disk in <bundles>/<filename>.part (0 when absent).
 * A parallel fetch writes chunks at scattered offsets, so a sparse .part is
 * credited only with its allocated blocks, never more than the artifact. */
static uint64_t bbf_partial_bytes(const char *bundles,
                                  const struct rom_fetch_manifest *m)
{
    char part[PATH_MAX];
    int n = snprintf(part, sizeof(part), "%s/%s%s", bundles, m->filename,
                     ROM_FETCH_PART_SUFFIX);
    struct stat st;
    if (n < 0 || (size_t)n >= sizeof(part) || stat(part, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_size <= 0)
        return 0;
    uint64_t have = (uint64_t)st.st_size;
#if !defined(_WIN32)
    uint64_t allocated = (uint64_t)st.st_blocks * 512u;
    if (allocated < have)
        have = allocated;
#endif
    return have > m->size_bytes ? m->size_bytes : have;
}
/* Free-space gate before any .part is opened: the bundles directory must hold
 * the artifact plus BOOT_BUNDLE_FETCH_DISK_MARGIN_BYTES, minus what a partial
 * already holds. Short → no fetch starts and the WARN names free and needed
 * bytes. A failed reading lets the fetch proceed with a WARN: the free-space
 * check is wiring, not a byte check, and a full disk still stops the fetch at
 * its first failed write exactly as before this gate existed. */
static bool bbf_disk_space_ok(const char *bundles,
                              const struct rom_fetch_manifest *m)
{
    uint64_t avail = 0;
    if (!g_bbf_disk_space(bundles, &avail)) {
        LOG_WARN(BBF_SUBSYS,
                 "instant-on: could not read the free disk space of %s — "
                 "starting the fetch of %s anyway (a full disk stops it at "
                 "the first failed write)", bundles, m->filename);
        return true;
    }
    uint64_t have = bbf_partial_bytes(bundles, m);
    uint64_t want = m->size_bytes + BOOT_BUNDLE_FETCH_DISK_MARGIN_BYTES;
    uint64_t need = have >= want ? 0 : want - have;
    if (avail >= need)
        return true;
    bbf_progress_log("fallback", 0, m->num_chunks, have, m->size_bytes,
                     "not enough free disk space; continuing with ordinary "
                     "P2P sync");
    LOG_WARN(BBF_SUBSYS,
             "instant-on bundle fetch NOT started for %s: not enough free disk "
             "space in %s (free=%llu bytes, needed=%llu bytes = size %llu + "
             "margin %llu - partial %llu). Free disk space and restart; boot "
             "falls back to P2P sync", m->filename, bundles,
             (unsigned long long)avail, (unsigned long long)need,
             (unsigned long long)m->size_bytes,
             (unsigned long long)BOOT_BUNDLE_FETCH_DISK_MARGIN_BYTES,
             (unsigned long long)have);
    return false;
}
/* Probe the seeds for a chunk manifest and run the matching download path. */
static bool bbf_probe_and_download(const struct rom_fetch_peer *peers,
                                   size_t npeers,
                                   const struct rom_fetch_manifest *m,
                                   uint8_t (*chunk_sha3)[32],
                                   const char *bundles,
                                   struct bbf_progress *progress)
{
    /* The pre-flight runs against EVERY seed at once rather than walking them.
     * A seed that accepts the connection and then goes silent costs the whole
     * connect budget plus the whole probe budget, and walking multiplied that
     * by the seed count before boot could move on — the very stall the RLS
     * discovery sweep is already fanned out to avoid, and worse on a Tor
     * circuit where both budgets are legitimately 4x larger. Same seed wins
     * (lowest index with a matching chunk count), same verification, same
     * budgets; only the waiting overlaps. */
    uint32_t manifest_chunks = 0;
    bool have_manifest = bbf_probe_manifest(peers, npeers, m->chunk_root,
                                            m->num_chunks, chunk_sha3,
                                            ROM_SEED_MAX_CHUNKS,
                                            &manifest_chunks,
                                            rom_fetch_get_manifest);
    uint32_t workers = (uint32_t)(2 * npeers);
    if (workers > ROM_FETCH_MAX_WORKERS)
        workers = ROM_FETCH_MAX_WORKERS;
    bbf_progress_log("downloading", 0, m->num_chunks, 0, m->size_bytes,
                     "keep this node running while the checkpoint downloads");
    progress->last_log_ms = platform_time_monotonic_ms();
    bool ok;
    if (have_manifest)
        ok = rom_fetch_download_verified_parallel(peers, npeers, m, chunk_sha3,
                                                  manifest_chunks, bundles,
                                                  bbf_download_progress,
                                                  progress);
    else
        ok = rom_fetch_download_parallel(peers, npeers, m, bundles, workers,
                                         bbf_download_progress, progress);
    return ok;
}

static void bbf_mark_verifying(bool ok, struct bbf_progress *progress)
{
    /* A fully resumed verified artifact may require no chunk callback. Still
     * expose the boundary between byte acquisition and state validation. */
    if (ok && !progress->verifying_logged) {
        progress->done_chunks = progress->total_chunks;
        progress->done_bytes = progress->total_bytes;
        bbf_progress_log("verifying", progress->done_chunks,
                         progress->total_chunks, progress->done_bytes,
                         progress->total_bytes,
                         "download complete; state verification is next");
        progress->verifying_logged = true;
    }
}

bool boot_bundle_fetch_download(const char *datadir,
                                const struct rom_fetch_peer *peers,
                                size_t npeers,
                                const struct rom_fetch_manifest *m)
{
    if (!datadir || !datadir[0] || !peers || npeers == 0 || !m)
        return false;
    if (!m->filename[0] || !rom_fetch_manifest_sane(m))
        LOG_FAIL(BBF_SUBSYS,
                 "refusing bundle fetch: committed manifest not sane / no name");

    char bundles[PATH_MAX];
    if (!bbf_bundles_dir(datadir, bundles, sizeof(bundles)))
        LOG_FAIL(BBF_SUBSYS, "bundles path too long under %s", datadir);
    if (!platform_private_directory_ensure(bundles))
        LOG_FAIL(BBF_SUBSYS, "private bundles directory %s refused: %s",
                 bundles, strerror(errno));
    if (bbf_already_landed(datadir, bundles, m))
        return true;
    if (!bbf_disk_space_ok(bundles, m))
        return false;
    /* Prefer the per-chunk-verified swarm path (rom_fetch_download_verified_
     * parallel): probe reachable seeders for the artifact's "RMF" manifest and,
     * on the first that serves one matching the committed num_chunks, run the
     * content-verify-and-failover download. Only if NO reachable peer serves a
     * manifest (an all-legacy seeder set) do we take the whole-file-only
     * multi-seeder scheduler. Both verify the bytes against `m` before the
     * atomic rename — a byte-mismatch never lands a *.sqlite. */
    uint8_t (*chunk_sha3)[32] =
        zcl_malloc((size_t)ROM_SEED_MAX_CHUNKS * 32, "bbf_chunk_sha3");
    if (!chunk_sha3)
        LOG_FAIL(BBF_SUBSYS, "OOM allocating chunk-manifest buffer");
    struct bbf_progress progress = {
        .total_chunks = m->num_chunks,
        .total_bytes = m->size_bytes,
    };
    LOG_INFO(BBF_SUBSYS,
             "instant-on: phase=preparing — checking download sources for %s",
             m->filename);
    bool ok = bbf_probe_and_download(peers, npeers, m, chunk_sha3, bundles,
                                     &progress);
    free(chunk_sha3);

    bbf_mark_verifying(ok, &progress);
    uint32_t final_chunks = progress.done_chunks;
    uint64_t final_bytes = progress.done_bytes;
    if (!ok) {
        bbf_progress_log("fallback", final_chunks, m->num_chunks,
                         final_bytes, m->size_bytes,
                         "download unavailable; continuing with ordinary P2P sync");
        LOG_WARN(BBF_SUBSYS,
                 "instant-on bundle fetch did not complete for %s "
                 "(content-verify/transport failure — left partial for resume, "
                 "boot falls back to P2P / operator bundle)", m->filename);
        return false;
    }
    bbf_progress_log("downloaded", final_chunks, m->num_chunks,
                     final_bytes, m->size_bytes,
                     "content is downloaded; state verification is next");
    LOG_INFO(BBF_SUBSYS,
             "instant-on bundle fetch landed %s/%s (%u chunks, content-verified) "
             "— the autodetect installs it under the CHECKPOINT_ROM authority",
             bundles, m->filename, m->num_chunks);
    /* Reseed the swarm on a tracked background worker (skipping header seeds,
     * which boot_header_seed_import unlinks right after import): register the
     * just-landed, content-verified consensus bundle with rom_seed without
     * blocking Boot 1 on a second whole-file SHA3 pass.
     *
     * rom_seed_register is pure registry state (a mutex + static tables); it
     * has no dependency on the file-service thread, rom_seed_start_scan, or
     * any other boot stage having run yet, so it is always safe to run from
     * the background worker while boot continues. A failure (registry full,
     * path overflow) is logged and non-fatal because rom_seed_scan_datadir
     * also recurses into <datadir>/bundles/ on the next scan. */
    bbf_maybe_reseed_async(datadir, m);
    return true;
}
/* ── Production entry: assemble seeds, read the manifest hint, download ──── */
/* Read up to `cap` bytes of a text file into a NUL-terminated malloc'd buffer.
 * Returns NULL when absent/empty/too-large (all non-fatal). */
static char *bbf_read_text_file(const char *root, const char *relative,
                                size_t cap)
{
    uint8_t *bytes = NULL;
    size_t size = 0;
    if (platform_safe_root_read(root, relative, cap, &bytes, &size) !=
            PLATFORM_SAFE_ROOT_READ_OK || size == 0) {
        free(bytes);
        return NULL;
    }
    char *buf = zcl_malloc(size + 1, "bbf_directory_json");
    if (!buf) {
        free(bytes);
        return NULL;
    }
    memcpy(buf, bytes, size);
    buf[size] = '\0';
    free(bytes);
    return buf;
}
/* Baked-facts cross-check for a picked manifest — the chunking + size invariants
 * the compiled seeder always honours. rom_fetch_manifest_sane (called inside
 * boot_bundle_pick_manifest) already enforces these; this is the belt-and-
 * suspenders guard the discovery path asserts before it trusts a peer-advertised
 * triple. Pure predicate — a false return is "not the compiled artifact shape",
 * not an error site. */
static bool bbf_manifest_facts_ok(const struct rom_fetch_manifest *m)
{
    if (!m)
        return false;
    if (m->chunk_size != ROM_SEED_CHUNK_SIZE)
        return false;
    if (m->size_bytes < ROM_SEED_MIN_ARTIFACT_BYTES ||
        m->size_bytes > ROM_SEED_MAX_ARTIFACT_BYTES)
        return false;
    uint32_t expect =
        (uint32_t)((m->size_bytes + m->chunk_size - 1) / m->chunk_size);
    return m->num_chunks > 0 && m->num_chunks <= ROM_SEED_MAX_CHUNKS &&
           m->num_chunks == expect;
}
/* Emit one {"kind":..,"digest":..,"whole_sha3":..,"size":..,"chunk_size":..,
 * "chunks":..} object into `dst` (capacity `cap`). `kind` is the wire token
 * rom_seed_kind_from_name round-trips ("consensus_bundle" / "header_seed").
 * Returns the byte count, or 0 on overflow. */
static int bbf_emit_artifact_obj(char *dst, size_t cap, const char *kind,
                                 const struct rom_fetch_manifest *m)
{
    char digest_hex[65], whole_hex[65];
    HexStr(m->chunk_root, 32, false, digest_hex, sizeof(digest_hex));
    HexStr(m->whole_sha3, 32, false, whole_hex, sizeof(whole_hex));
    int wn = snprintf(dst, cap,
        "{\"kind\":\"%s\",\"digest\":\"%s\",\"whole_sha3\":\"%s\","
        "\"size\":%llu,\"chunk_size\":%u,\"chunks\":%u,\"height\":%lld}",
        kind, digest_hex, whole_hex, (unsigned long long)m->size_bytes,
        m->chunk_size, m->num_chunks, (long long)m->height);
    if (wn <= 0 || (size_t)wn >= cap)
        return 0;
    return wn;
}
enum bbf_hint_body_status {
    BBF_HINT_BODY_OK = 0,
    BBF_HINT_BODY_OVERFLOW,
    BBF_HINT_BODY_BUNDLE_OBJ,
    BBF_HINT_BODY_SEPARATOR,
    BBF_HINT_BODY_HEADER_OBJ,
    BBF_HINT_BODY_CLOSE,
    BBF_HINT_BODY_FINAL,
};
/* Assemble the directory.json hint text into `body`; *wn gets its length.
 * Returns the first overflow site hit, in the original check order. */
static enum bbf_hint_body_status
bbf_hint_body_build(char *body, size_t cap, const struct rom_fetch_manifest *m,
                    const struct rom_fetch_manifest *hs, int *wn)
{
    int off = snprintf(body, cap, "{\"artifacts\":[");
    if (off <= 0 || (size_t)off >= cap)
        return BBF_HINT_BODY_OVERFLOW;
    int en = bbf_emit_artifact_obj(body + off, cap - (size_t)off,
                                   "consensus_bundle", m);
    if (en == 0)
        return BBF_HINT_BODY_BUNDLE_OBJ;
    off += en;
    if (hs) {
        int cn = snprintf(body + off, cap - (size_t)off, ",");
        if (cn <= 0 || (size_t)(off + cn) >= cap)
            return BBF_HINT_BODY_SEPARATOR;
        off += cn;
        en = bbf_emit_artifact_obj(body + off, cap - (size_t)off,
                                   "header_seed", hs);
        if (en == 0)
            return BBF_HINT_BODY_HEADER_OBJ;
        off += en;
    }
    int cn = snprintf(body + off, cap - (size_t)off, "]}");
    if (cn <= 0 || (size_t)(off + cn) >= cap)
        return BBF_HINT_BODY_CLOSE;
    *wn = off + cn;
    if (*wn <= 0 || (size_t)*wn >= cap)
        return BBF_HINT_BODY_FINAL;
    return BBF_HINT_BODY_OK;
}
/* Build the final and staging paths of directory.json. Returns 0 on success,
 * 1 when the final path is too long, 2 when the staging path is. */
static int bbf_hint_paths(const char *datadir, char *path, size_t pcap,
                          char *tmp, size_t tcap)
{
    int pn = snprintf(path, pcap, "%s/bundles/directory.json", datadir);
    if (pn < 0 || (size_t)pn >= pcap)
        return 1;
    int tn = snprintf(tmp, tcap, "%s/bundles/directory.json.tmp", datadir);
    if (tn < 0 || (size_t)tn >= tcap)
        return 2;
    return 0;
}
/* Durably replace `path` with `body` via the private staging file `tmp`. */
static bool bbf_hint_write_durable(const char *bundles, const char *path,
                                   const char *tmp, const char *body,
                                   size_t wn)
{
    (void)platform_private_file_unlink_missing_ok(tmp);
    struct platform_private_file staging;
    platform_private_file_init(&staging);
    if (!platform_private_file_create(tmp, &staging) ||
        !platform_private_file_write_at(&staging, body, wn, 0) ||
        !platform_private_file_flush(&staging) ||
        !platform_private_file_replace(&staging, tmp, path) ||
        !platform_private_parent_flush(bundles)) {
        (void)platform_private_file_retire(&staging, tmp);
        platform_private_file_close(&staging);
        return false;
    }
    return true;
}
/* Persist the discovered manifest(s) as the canonical
 * <datadir>/bundles/directory.json hint so a resume/reseed reads them locally
 * without re-querying peers. Emits the {"artifacts":[...]} object
 * rom_fetch_parse_directory / pick consume — the consensus bundle plus, when
 * `hs` is non-NULL, the header-chain seed. Writes via a .tmp + rename so a
 * crash never leaves a truncated hint. */
static bool bbf_write_directory_hint(const char *datadir,
                                     const struct rom_fetch_manifest *m,
                                     const struct rom_fetch_manifest *hs)
{
    if (!datadir || !datadir[0] || !m)
        LOG_FAIL(BBF_SUBSYS, "write hint: null arg");
    char bundles[PATH_MAX];
    if (!bbf_bundles_dir(datadir, bundles, sizeof(bundles)))
        LOG_FAIL(BBF_SUBSYS, "write hint: bundles path too long under %s",
                 datadir);
    if (!platform_private_directory_ensure(bundles))
        LOG_FAIL(BBF_SUBSYS, "write hint: private directory %s refused: %s",
                 bundles, strerror(errno));
    char body[2048];
    int wn = 0;
    switch (bbf_hint_body_build(body, sizeof(body), m, hs, &wn)) {
    case BBF_HINT_BODY_OK:
        break;
    case BBF_HINT_BODY_OVERFLOW:
        LOG_FAIL(BBF_SUBSYS, "write hint: directory.json body overflow");
    case BBF_HINT_BODY_BUNDLE_OBJ:
        LOG_FAIL(BBF_SUBSYS, "write hint: bundle artifact object overflow");
    case BBF_HINT_BODY_SEPARATOR:
        LOG_FAIL(BBF_SUBSYS, "write hint: directory.json separator overflow");
    case BBF_HINT_BODY_HEADER_OBJ:
        LOG_FAIL(BBF_SUBSYS, "write hint: header-seed artifact object overflow");
    case BBF_HINT_BODY_CLOSE:
        LOG_FAIL(BBF_SUBSYS, "write hint: directory.json close overflow");
    default:
        LOG_FAIL(BBF_SUBSYS, "write hint: directory.json body overflow");
    }
    char path[PATH_MAX];
    char tmp[PATH_MAX];
    int pr = bbf_hint_paths(datadir, path, sizeof(path), tmp, sizeof(tmp));
    if (pr == 1)
        LOG_FAIL(BBF_SUBSYS, "write hint: path too long under %s", datadir);
    if (pr == 2)
        LOG_FAIL(BBF_SUBSYS, "write hint: tmp path too long under %s", datadir);
    if (!bbf_hint_write_durable(bundles, path, tmp, body, (size_t)wn))
        LOG_FAIL(BBF_SUBSYS, "write hint: durable private replace failed: %s",
                 strerror(errno));
    return true;
}
/* One discovered-manifest candidate and how many independent seeds served it.
 * The advertised height is carried on `m.height` (rom_fetch_manifest.height);
 * bbf_quorum_pick / bbf_quorum_rank rank by it only where it names a baked
 * commitment (bbf_height_is_baked). */
struct bbf_disc_cand {
    struct rom_fetch_manifest m;
    int  count;
    bool has_explicit;   /* an explicit -fileservice seed served this triple */
};
/* Pure candidate ranking over the tallied candidates. Returns the index of the
 * candidate to attempt FIRST, or -1 only when ncand == 0.
 *
 * STEP 0 verdict — the export is NOT byte-deterministic across independent
 * nodes, so a per-height triple quorum almost never forms across a mixed fleet.
 * A consensus-state bundle is a SQLite file, and its `source_receipt` table
 * binds the PRODUCER's running-binary digest (SHA3 of /proc/self/exe — see
 * engine/composition/src/consensus_state_producer_receipt.c) plus toolchain/build-input
 * digests; two honest at-tip nodes at the same height whose binaries are not
 * proven byte-identical (they are not — no two-builder gate exists yet) write
 * different bundle bytes, so their (chunk_root, whole_sha3, size) triples
 * differ. SQLite page/freelist/writer-version layout is a further nondeterminism
 * source over the whole-file digest. A triple therefore agrees across seeds
 * essentially ONLY when the SAME physical artifact re-propagated (a re-seeded
 * copy), never as an independent second attestation.
 *
 * Consequences for the rule (this is why the old ">=2 agree or refuse" gate is
 * gone — it silently fell OPEN to a from-genesis IBD whenever a mixed-height
 * fleet served distinct triples, even with a perfectly valid newest bundle on
 * offer):
 *   - The advertised height is an untrusted peer claim. It ranks first only
 *     where it names a complete-state commitment this binary bakes in (the ROM
 *     keystone or a ladder rung, get_baked_rom_state_checkpoint_at_height):
 *     such a candidate beats every unbaked one, and among baked candidates the
 *     HIGHEST height (the freshest commitment) wins. A lying seed can claim a
 *     baked height but can never climb above the newest one this build knows.
 *   - Any other height (one seed claiming 2^40, a legacy 0) proves nothing, so
 *     among unbaked candidates agreement among MORE seeds wins before height.
 *   - At equal height and count, an explicit -fileservice seed beats a
 *     non-explicit one.
 *   - A lone non-explicit candidate is STILL returned: quorum is only a
 *     bandwidth-DoS guard here, NOT a trust source. Trust binds solely at
 *     install under the CHECKPOINT_ROM authority (boot_bundle_fetch.c's install
 *     path / engine/composition/src/boot_install_consensus_bundle.c), so a lying seed at
 *     worst wastes ONE bounded, content-verified fetch that fails to install
 *     and is marked .failed, which discovery never selects again
 *     (bbf_drop_failed_cands); the caller falls back to the next candidate
 *     (bbf_quorum_rank) before it ever falls open to IBD.
 * `heights`/`counts`/`has_explicit` are parallel arrays of length `ncand`. No IO. */
static bool bbf_height_is_baked(int64_t h)
{
    return h > 0 && h <= INT32_MAX &&
           get_baked_rom_state_checkpoint_at_height((int32_t)h) != NULL;
}
/* True when candidate (hc, cc, ec) outranks the current best (hb, cb, eb). */
static bool bbf_cand_beats(int64_t hc, int cc, bool ec,
                           int64_t hb, int cb, bool eb)
{
    bool baked_c = bbf_height_is_baked(hc);
    bool baked_b = bbf_height_is_baked(hb);
    if (baked_c != baked_b)
        return baked_c;
    if (baked_c && hc != hb)
        return hc > hb;           /* newest baked commitment first */
    if (cc != cb)
        return cc > cb;           /* agreement before an untrusted height */
    if (hc != hb)
        return hc > hb;
    return ec && !eb;
}
static int bbf_quorum_pick(const int64_t *heights, const int *counts,
                           const bool *has_explicit, size_t ncand)
{
    int best = -1;
    for (size_t c = 0; c < ncand; c++) {
        if (best < 0 ||
            bbf_cand_beats(heights[c], counts[c], has_explicit[c],
                           heights[best], counts[best], has_explicit[best]))
            best = (int)c;
    }
    return best;
}
/* Tally one picked manifest into a candidate list, merging on a byte-identical
 * (chunk_root, whole_sha3, size) triple. Bounded by `ccap`. */
static void bbf_tally_cand(struct bbf_disc_cand *cands, size_t *ncand,
                           size_t ccap, const struct rom_fetch_manifest *m,
                           bool is_explicit)
{
    for (size_t c = 0; c < *ncand; c++) {
        if (cands[c].m.size_bytes == m->size_bytes &&
            memcmp(cands[c].m.chunk_root, m->chunk_root, 32) == 0 &&
            memcmp(cands[c].m.whole_sha3, m->whole_sha3, 32) == 0) {
            cands[c].count++;
            cands[c].has_explicit = cands[c].has_explicit || is_explicit;
            return;
        }
    }
    if (*ncand < ccap) {
        cands[*ncand].m = *m;
        cands[*ncand].count = 1;
        cands[*ncand].has_explicit = is_explicit;
        (*ncand)++;
    }
}
/* Apply the ranking to a tallied candidate list. Returns true (and fills *out)
 * with the top candidate; false only when ncand == 0. */
static bool bbf_quorum_winner(const struct bbf_disc_cand *cands, size_t ncand,
                              struct rom_fetch_manifest *out)
{
    int64_t heights[ROM_FETCH_MAX_WORKERS];
    int counts[ROM_FETCH_MAX_WORKERS];
    bool flags[ROM_FETCH_MAX_WORKERS];
    if (ncand > ROM_FETCH_MAX_WORKERS)
        ncand = ROM_FETCH_MAX_WORKERS;
    for (size_t c = 0; c < ncand; c++) {
        heights[c] = cands[c].m.height;
        counts[c] = cands[c].count;
        flags[c] = cands[c].has_explicit;
    }
    int best = bbf_quorum_pick(heights, counts, flags, ncand);
    if (best < 0)
        return false;
    *out = cands[best].m;
    return true;
}
/* Rank a tallied candidate list into `out[]` (capacity `out_cap`), best first,
 * by repeatedly selecting the current bbf_quorum_pick winner among the not-yet-
 * emitted candidates. This is the bounded fallback list: the caller downloads
 * the newest, and on a fetch/verify miss tries the next-highest before ever
 * falling open to IBD (see bbf_quorum_pick's STEP 0 rationale). Returns the
 * number written. O(n^2) over a list bounded by ROM_FETCH_MAX_WORKERS. */
static size_t bbf_quorum_rank(const struct bbf_disc_cand *cands, size_t ncand,
                              struct rom_fetch_manifest *out, size_t out_cap)
{
    if (ncand > ROM_FETCH_MAX_WORKERS)
        ncand = ROM_FETCH_MAX_WORKERS;
    bool taken[ROM_FETCH_MAX_WORKERS] = { false };
    size_t nout = 0;
    for (size_t rank = 0; rank < ncand && nout < out_cap; rank++) {
        int64_t heights[ROM_FETCH_MAX_WORKERS];
        int counts[ROM_FETCH_MAX_WORKERS];
        bool flags[ROM_FETCH_MAX_WORKERS];
        int map[ROM_FETCH_MAX_WORKERS];
        size_t k = 0;
        for (size_t c = 0; c < ncand; c++) {
            if (taken[c])
                continue;
            heights[k] = cands[c].m.height;
            counts[k] = cands[c].count;
            flags[k] = cands[c].has_explicit;
            map[k] = (int)c;
            k++;
        }
        if (k == 0)
            break;
        int pick = bbf_quorum_pick(heights, counts, flags, k);
        if (pick < 0)
            break;
        int src = map[pick];
        out[nout++] = cands[src].m;
        taken[src] = true;
    }
    return nout;
}
/* One discovered directory: the required consensus bundle(s) plus the optional
 * header-chain seed. `bundles` is ranked newest-first (bbf_quorum_rank); the
 * download tries them in order (bounded fallback to the next-highest on a
 * fetch/verify miss). n_bundles == 0 means no usable bundle was advertised. */
struct bbf_discovery {
    struct rom_fetch_manifest bundles[ROM_FETCH_MAX_WORKERS];
    size_t n_bundles;
    struct rom_fetch_manifest header_seed;
    bool have_header_seed;
    /* A responder is eligible only for the exact artifact it advertised.
     * Merely answering RLS is insufficient: a fast `{}` reply must never buy
     * entry into the 120-second per-chunk rotation. Local hints have no live
     * discovery evidence and therefore retain the operator's full seed set. */
    struct rom_fetch_peer
        bundle_peers[ROM_FETCH_MAX_WORKERS][ROM_FETCH_MAX_WORKERS];
    size_t bundle_peer_count[ROM_FETCH_MAX_WORKERS];
    struct rom_fetch_peer header_peers[ROM_FETCH_MAX_WORKERS];
    size_t header_peer_count;
};

static bool bbf_manifest_same_artifact(const struct rom_fetch_manifest *a,
                                       const struct rom_fetch_manifest *b)
{
    return a && b && a->size_bytes == b->size_bytes &&
           a->num_chunks == b->num_chunks &&
           memcmp(a->chunk_root, b->chunk_root, 32) == 0 &&
           memcmp(a->whole_sha3, b->whole_sha3, 32) == 0;
}
/* Pick the bundle (or header-seed) manifest from one seed's listing and tally
 * it. Returns 0 when nothing was advertised, 1 when tallied, -1 when the
 * advertised manifest fails the baked-facts cross-check (caller logs). */
static int bbf_tally_advertised(struct bbf_disc_cand *cands, size_t *ncand,
                                size_t cap, const char *body, bool header_seed,
                                bool is_explicit)
{
    struct rom_fetch_manifest m;
    memset(&m, 0, sizeof(m));
    bool picked = header_seed ? boot_bundle_pick_header_seed_manifest(body, &m)
                              : boot_bundle_pick_manifest(body, &m);
    if (!picked)
        return 0;
    if (!bbf_manifest_facts_ok(&m))
        return -1;
    bbf_tally_cand(cands, ncand, cap, &m, is_explicit);
    return 1;
}
/* Record one responding seed against every ranked bundle / the header seed it
 * advertised that exact artifact for. */
static void bbf_bind_responder(struct bbf_discovery *out, const char *body,
                               const struct rom_fetch_peer *peer)
{
    struct rom_fetch_manifest advertised;
    memset(&advertised, 0, sizeof(advertised));
    if (boot_bundle_pick_manifest(body, &advertised) &&
        bbf_manifest_facts_ok(&advertised)) {
        for (size_t b = 0; b < out->n_bundles; b++) {
            if (!bbf_manifest_same_artifact(&advertised, &out->bundles[b]))
                continue;
            size_t n = out->bundle_peer_count[b];
            if (n < ROM_FETCH_MAX_WORKERS) {
                out->bundle_peers[b][n] = *peer;
                out->bundle_peer_count[b] = n + 1;
            }
        }
    }
    memset(&advertised, 0, sizeof(advertised));
    if (out->have_header_seed &&
        boot_bundle_pick_header_seed_manifest(body, &advertised) &&
        bbf_manifest_facts_ok(&advertised) &&
        bbf_manifest_same_artifact(&advertised, &out->header_seed)) {
        size_t n = out->header_peer_count;
        if (n < ROM_FETCH_MAX_WORKERS) {
            out->header_peers[n] = *peer;
            out->header_peer_count = n + 1;
        }
    }
}
/* True when <datadir>/<rel> exists (an over-long path reads as absent). */
static bool bbf_datadir_file_present(const char *datadir, const char *rel)
{
    char path[PATH_MAX];
    struct platform_file_metadata metadata;
    int pn = snprintf(path, sizeof(path), "%s/%s", datadir, rel);
    return pn > 0 && (size_t)pn < sizeof(path) &&
           platform_file_metadata_read(path, &metadata) ==
               PLATFORM_FILE_METADATA_OK;
}
/* True when <datadir>/bundles/<m->filename>.failed exists: a bundle of that
 * name already failed install here. The name is the picker's canonical
 * "consensus-state-bundle-<height>.sqlite", never a peer-supplied path. */
static bool bbf_bundle_marked_failed(const char *datadir,
                                     const struct rom_fetch_manifest *m)
{
    char rel[PATH_MAX];
    int n = snprintf(rel, sizeof(rel), "bundles/%s.failed", m->filename);
    return n > 0 && (size_t)n < sizeof(rel) &&
           bbf_datadir_file_present(datadir, rel);
}
/* Discovery never selects a triple whose bundle name carries a .failed marker
 * (never-stuck: a refused bundle is not downloaded again). Compacts `cands`
 * in place and returns the surviving count. Reads only; deletes nothing. */
static size_t bbf_drop_failed_cands(const char *datadir,
                                    struct bbf_disc_cand *cands, size_t ncand)
{
    size_t kept = 0;
    for (size_t c = 0; c < ncand; c++) {
        if (bbf_bundle_marked_failed(datadir, &cands[c].m)) {
            LOG_INFO(BBF_SUBSYS,
                     "discovery: %s (advertised height=%lld, %d seed(s)) "
                     "already failed install here (.failed marker) — not "
                     "selecting it again", cands[c].m.filename,
                     (long long)cands[c].m.height, cands[c].count);
            continue;
        }
        if (kept != c)
            cands[kept] = cands[c];
        kept++;
    }
    return kept;
}
/* Seed count of the tallied candidate whose whole-file digest is `whole`. */
static int bbf_winner_count(const struct bbf_disc_cand *cands, size_t ncand,
                            const uint8_t *whole)
{
    for (size_t c = 0; c < ncand; c++) {
        if (memcmp(cands[c].m.whole_sha3, whole,
                   sizeof(cands[c].m.whole_sha3)) == 0)
            return cands[c].count;
    }
    return 0;
}
/* Query each seed for its directory listing over the FS "RLS" wire, pick both
 * the consensus-bundle and header-seed manifests each advertises, and require
 * >=2 independent seeds returning a byte-identical (chunk_root, whole_sha3,
 * size) triple before trusting EACH manifest — a bandwidth-DoS / lone-liar
 * guard: trust binds at install, not here. quorum=1 is accepted ONLY when the
 * lone seed is the operator's explicit -fileservice peer. The bundle is
 * REQUIRED (no bundle quorum → fail-open to IBD); the header seed is OPTIONAL
 * (its absence just means the header chain still arrives via P2P). On success
 * *out holds the winning manifest(s) and the winning directory.json (both
 * artifacts) is persisted for resume. Returns false when no bundle quorum
 * forms. */
/* Persists the last discovery quorum outcome to progress.kv for the
 * "bbf_discovery" diagnostics dumper — see
 * engine/composition/src/boot_bundle_fetch_discovery_outcome.c (split out to keep this
 * file under the E1 800-line ceiling) for the full rationale and contract. */
void bbf_record_discovery_outcome(const char *outcome_name,
                                  size_t seed_count, size_t responded_count);
static bool bbf_discover_from_peers(const char *datadir,
                                    const struct rom_fetch_peer *peers,
                                    size_t np, bool explicit_first,
                                    struct bbf_discovery *out)
{
    memset(out, 0, sizeof(*out));
    const size_t stride = BBF_DIRECTORY_JSON_MAX + 1;
    char *bodies = zcl_calloc(np, stride, "bbf_disc_bodies");
    bool responded_flags[ROM_FETCH_MAX_WORKERS] = { false };
    if (!bodies)
        LOG_FAIL(BBF_SUBSYS, "discovery: OOM allocating listing buffers");
    struct bbf_disc_cand bundle_cands[ROM_FETCH_MAX_WORKERS];
    struct bbf_disc_cand hs_cands[ROM_FETCH_MAX_WORKERS];
    memset(bundle_cands, 0, sizeof(bundle_cands));
    memset(hs_cands, 0, sizeof(hs_cands));
    size_t nbundle = 0, nhs = 0;
    size_t responded = bbf_probe_directories(
        peers, np, bodies, stride, responded_flags, g_bbf_directory_fetch);
    const size_t ccap = sizeof(bundle_cands) / sizeof(bundle_cands[0]);
    for (size_t i = 0; i < np; i++) {
        if (!responded_flags[i]) {
            /* Bounded, once, then dropped — see struct bbf_discovery.live.
             * A seed that did not answer discovery is not carried into the
             * download: there it would sit on the 120s per-chunk IO timeout
             * and be retried every round, which is the stall this avoids. */
            LOG_INFO(BBF_SUBSYS,
                     "discovery: seed %s:%u did not serve a directory listing "
                     "— dropping it from this boot's download seed set",
                     peers[i].addr, (unsigned)peers[i].port);
            continue;
        }
        const char *body = bodies + i * stride;
        bool is_explicit = explicit_first && i == 0;
        if (bbf_tally_advertised(bundle_cands, &nbundle, ccap, body, false,
                                 is_explicit) < 0)
            LOG_WARN(BBF_SUBSYS, "discovery: seed %s:%u advertised a bundle "
                     "manifest that fails the baked-facts cross-check — "
                     "ignoring", peers[i].addr, (unsigned)peers[i].port);
        if (bbf_tally_advertised(hs_cands, &nhs, ccap, body, true,
                                 is_explicit) < 0)
            LOG_WARN(BBF_SUBSYS, "discovery: seed %s:%u advertised a header-"
                     "seed manifest that fails the baked-facts cross-check "
                     "— ignoring", peers[i].addr, (unsigned)peers[i].port);
    }
    nbundle = bbf_drop_failed_cands(datadir, bundle_cands, nbundle);
    out->n_bundles = bbf_quorum_rank(bundle_cands, nbundle, out->bundles,
                                     ROM_FETCH_MAX_WORKERS);
    if (out->n_bundles == 0) {
        free(bodies);
        LOG_INFO(BBF_SUBSYS, "discovery: no reachable seed served a usable "
                 "bundle manifest — skipping instant-on fetch");
        bbf_record_discovery_outcome("no_quorum_fell_open_to_ibd", np,
                                     responded);
        return false;
    }
    out->have_header_seed = bbf_quorum_winner(hs_cands, nhs, &out->header_seed);
    /* Bind each download rotation to the responders that advertised that
     * exact committed artifact. This is a liveness boundary, not trust: byte
     * and checkpoint verification remain unchanged downstream. */
    for (size_t i = 0; i < np; i++) {
        if (!responded_flags[i])
            continue;
        bbf_bind_responder(out, bodies + i * stride, &peers[i]);
    }
    free(bodies);
    LOG_INFO(BBF_SUBSYS, "discovery: %zu bundle candidate(s) ranked "
             "(newest height=%lld, size=%llu); header-seed manifest %s — "
             "proceeding", out->n_bundles, (long long)out->bundles[0].height,
             (unsigned long long)out->bundles[0].size_bytes,
             out->have_header_seed ? "also advertised (headers arrive as an "
             "artifact)" : "not advertised (header chain via P2P)");
    /* Outcome category under ranked discovery: proceeding on a >=2-seed
     * byte-identical winner is "reached"; proceeding on a lone-seed winner is
     * "degraded_single_seed" (not a refusal — trust binds at install,
     * not at discovery; see bbf_quorum_pick's STEP 0 comment). */
    bbf_record_discovery_outcome(
        bbf_winner_count(bundle_cands, nbundle, out->bundles[0].whole_sha3) >= 2
            ? "reached" : "degraded_single_seed",
        np, responded);
    /* Persist the top-ranked bundle + header seed as the local hint for a
     * resume. bbf_fetch_ranked_bundles re-points it at whichever candidate
     * actually lands, and a genuine install refusal of that bundle drops it
     * (boot_bundle_fetch_forget_hint), so the next boot re-discovers. */
    if (!bbf_write_directory_hint(datadir, &out->bundles[0],
                                  out->have_header_seed ? &out->header_seed
                                                        : NULL))
        LOG_WARN(BBF_SUBSYS, "discovery: could not persist the discovered "
                 "directory.json hint — resume will re-discover");
    return true;
}
/* Does the header index the ladder loaded (`ms`, NULL when none was given)
 * still want the seed? The same verdict the import applies
 * (boot_header_seed_index_verdict), so the fetch and the import cannot
 * disagree: a fresh datadir, or a root block_index.bin that is only the
 * header-only stub of an interrupted first boot. */
static bool bbf_header_seed_wanted_by_index(const char *datadir,
                                            const struct main_state *ms,
                                            bool root_present)
{
    enum boot_header_seed_index_verdict v =
        boot_header_seed_index_verdict(ms, root_present);
    size_t entries = ms ? block_map_count(&ms->map_block_index) : 0;
    if (v == BOOT_HEADER_SEED_INDEX_STUB)
        LOG_INFO(BBF_SUBSYS, "header-chain seed still needed: %s/"
                 "block_index.bin holds %zu entries — %s", datadir, entries,
                 boot_header_seed_index_verdict_reason(v));
    else if (!boot_header_seed_index_verdict_allows(v))
        LOG_INFO(BBF_SUBSYS, "header-chain seed not fetched: %s/"
                 "block_index.bin is %s (%zu header entries) — %s", datadir,
                 root_present ? "present" : "absent", entries,
                 boot_header_seed_index_verdict_reason(v));
    return boot_header_seed_index_verdict_allows(v);
}
/* Is the header-chain seed artifact still WANTED on this datadir? True on a
 * fresh, non-sovereign node that has not already downloaded it (<datadir>/
 * bundles/block_index.bin) and whose loaded header index is FRESH or a
 * replaceable STUB (see bbf_header_seed_wanted_by_index). Independent of the
 * bundle gate: a datadir with a staged bundle but no header chain STILL needs
 * the seed so the install can bind. */
static bool bbf_header_seed_needed(const char *datadir,
                                   const struct app_context *ctx,
                                   const struct main_state *ms)
{
    if (!datadir || !datadir[0])
        return false;
    /* Same mainnet-only rule as the bundle gate: the header-chain seed is the
     * mainnet header chain, and fetching it is the same outbound dial. */
    if (!bbf_network_is_mainnet(ctx)) {
        bbf_log_network_skip("header-chain seed acquisition", ctx);
        return false;
    }
    if (ctx && ctx->no_file_sync)
        return false;
    if (getenv("ZCL_NO_BUNDLE_FETCH"))
        return false;
    if (boot_consensus_bundle_marker_exists(datadir))
        return false;
    bool root_present = bbf_datadir_file_present(datadir, "block_index.bin");
    if (bbf_datadir_file_present(datadir, "bundles/block_index.bin"))
        return false; /* already downloaded — import consumes it, no re-fetch */
    return bbf_header_seed_wanted_by_index(datadir, ms, root_present);
}
/* Fill `disc` from a local directory.json hint body and release the body. */
static void bbf_adopt_hint_body(char *body, struct bbf_discovery *disc)
{
    if (boot_bundle_pick_manifest(body, &disc->bundles[0]))
        disc->n_bundles = 1;
    disc->have_header_seed =
        boot_bundle_pick_header_seed_manifest(body, &disc->header_seed);
    free(body);
}
/* A live discovery narrows the download rotation to the seeds that advertised
 * the artifact; a local hint keeps the whole seed set. */
static void bbf_narrow_seeds(bool discovered_live,
                             const struct rom_fetch_peer *live_peers,
                             size_t live_np,
                             const struct rom_fetch_peer **peers, size_t *np)
{
    if (discovered_live) {
        *peers = live_peers;
        *np = live_np;
    }
}
/* Build the directory.json hint path and the bundles root; false when either
 * does not fit. */
static bool bbf_hint_locations(const char *datadir, char *hint_path,
                               size_t hint_cap, char *bundles_root,
                               size_t root_cap)
{
    int hn = snprintf(hint_path, hint_cap, "%s/bundles/directory.json", datadir);
    if (hn < 0 || (size_t)hn >= hint_cap)
        return false;
    return bbf_bundles_dir(datadir, bundles_root, root_cap);
}
/* Load the local directory.json hint into `disc`. Returns 0 when no hint
 * file exists, 1 when it yielded an artifact, -1 when it yielded none. A
 * hinted bundle whose name already carries a .failed marker is ignored in
 * memory only: the hint file and every bundle file stay as they are (an older
 * build's refusal is not cleaned up retroactively). */
static int bbf_load_hint(const char *datadir, const char *bundles_root,
                         struct bbf_discovery *disc)
{
    char *body = bbf_read_text_file(bundles_root, "directory.json",
                                    BBF_DIRECTORY_JSON_MAX);
    if (!body)
        return 0;
    bbf_adopt_hint_body(body, disc);
    if (disc->n_bundles == 1 &&
        bbf_bundle_marked_failed(datadir, &disc->bundles[0])) {
        LOG_WARN(BBF_SUBSYS,
                 "manifest hint names %s, which already failed install here "
                 "(.failed marker) — not fetching it again",
                 disc->bundles[0].filename);
        disc->n_bundles = 0;
    }
    return (disc->n_bundles == 0 && !disc->have_header_seed) ? -1 : 1;
}
/* Bounded fallback over the ranked bundle candidates: newest-first, stopping
 * at the first that lands (content-verified). A miss on one is not fatal; the
 * next is tried before boot falls open to IBD (STEP 0: the export is not
 * cross-node deterministic, so a lone candidate is legitimate but cannot be
 * blindly trusted; a bad one wastes one bounded fetch, and the install gate is
 * the trust boundary either way). When a live discovery lands a candidate
 * other than the one persisted as the hint, the hint is re-pointed at it, so a
 * later install refusal of that bundle forgets exactly the hint naming it. */
static bool bbf_fetch_ranked_bundles(const char *datadir,
                                     const struct bbf_discovery *disc,
                                     bool discovered_live,
                                     const struct rom_fetch_peer *peers,
                                     size_t np)
{
    for (size_t bi = 0; bi < disc->n_bundles; bi++) {
        const struct rom_fetch_peer *bundle_peers = peers;
        size_t bundle_np = np;
        bbf_narrow_seeds(discovered_live, disc->bundle_peers[bi],
                         disc->bundle_peer_count[bi], &bundle_peers,
                         &bundle_np);
        if (boot_bundle_fetch_download(datadir, bundle_peers, bundle_np,
                                       &disc->bundles[bi])) {
            if (discovered_live && bi > 0 &&
                !bbf_write_directory_hint(datadir, &disc->bundles[bi],
                                          disc->have_header_seed
                                              ? &disc->header_seed : NULL))
                LOG_WARN(BBF_SUBSYS, "could not re-point the directory.json "
                         "hint at the landed bundle %s",
                         disc->bundles[bi].filename);
            return true;
        }
        if (bi + 1 < disc->n_bundles)
            LOG_WARN(BBF_SUBSYS,
                     "instant-on: bundle candidate height=%lld did not land "
                     "— trying the next of %zu candidate(s)",
                     (long long)disc->bundles[bi].height, disc->n_bundles);
    }
    return false;
}
/* ── Parallel cold-start fetch: header seed + ranked bundle ─────────────── */
/* Boot 1 on a fresh node wants BOTH artifacts at once (block_index.bin and
 * the consensus-state bundle; ~1 GB combined on mainnet) and each one's
 * per-chunk SHA3-256 verification is CPU-bound, so fetching them serially
 * costs the sum of both walls. When both are wanted they now run on a
 * 2-thread workpool. Concurrency audit (every helper both jobs call):
 *   - Job inputs (datadir, disc, peers, discovered_live) are set before the
 *     pool starts and only read while jobs run; each job writes exactly its
 *     own `ok` verdict. `disc` is read-only in both jobs
 *     (bbf_fetch_ranked_bundles already takes it const).
 *   - Every download owns its state per call: struct bbf_progress (and its
 *     last_log_ms timestamp) lives on boot_bundle_fetch_download's own
 *     stack, one instance per call; the chunk-digest buffer is a per-call
 *     heap allocation; the ROM drivers keep per-job atomics plus a per-job
 *     callback mutex, and bbf_progress_log passes only values. No helper
 *     mutates a static on this path: bbf_log_network_skip's `logged` and
 *     the g_bbf_* seams are consulted by the gates, which run before the
 *     pool starts and are never re-read by the jobs.
 *   - Destination paths never overlap: the header job touches only
 *     <bundles>/block_index.bin{,.part,.part.journal,.verified} while the
 *     bundle job touches only <bundles>/consensus-state-bundle-<h>.sqlite
 *     (same suffix family). directory.json is written by discovery (before
 *     the pool starts) and by the bundle job alone; the header job never
 *     writes it. platform_private_directory_ensure(bundles) is idempotent
 *     under concurrent callers (mkdir EEXIST + open/validate/fchmod).
 *   - Cross-call shared state that does exist is synchronized: the
 *     rom_fetch status record, the peer-depriorization table, the thread
 *     registry, the boot flight recorder, the reseed pending counter and
 *     the rom_seed registry each hold their own mutex (or atomics), and
 *     every one is already reached concurrently by each download's own
 *     internal worker threads; the log emitter writes one flockfile'd line
 *     per call; zcl_malloc/zcl_calloc wrap libc.
 *   - The workpool drops REMAINING items when a callback returns false, so
 *     bbf_fetch_job_cb ALWAYS returns true and records its verdict in
 *     job->ok instead: a miss on one artifact never cancels the other. */
struct bbf_fetch_job {
    const char *datadir;
    const struct bbf_discovery *disc;
    bool discovered_live;
    const struct rom_fetch_peer *peers;  /* full seed set (fallback) */
    size_t np;
    bool header;                         /* true: header-seed job */
    bool ok;                             /* this job's verdict */
};

static void bbf_fetch_job_init(struct bbf_fetch_job *job, const char *datadir,
                               const struct bbf_discovery *disc,
                               bool discovered_live,
                               const struct rom_fetch_peer *peers, size_t np,
                               bool header)
{
    job->datadir = datadir;
    job->disc = disc;
    job->discovered_live = discovered_live;
    job->peers = peers;
    job->np = np;
    job->header = header;
    job->ok = false;
}

/* Header-seed job body: narrow the rotation to the seeds that advertised
 * the header seed (a live discovery) and download it. */
static bool bbf_header_job(struct bbf_fetch_job *job)
{
    const struct rom_fetch_peer *header_peers = job->peers;
    size_t header_np = job->np;
    bbf_narrow_seeds(job->discovered_live, job->disc->header_peers,
                     job->disc->header_peer_count, &header_peers, &header_np);
    return boot_bundle_fetch_download(job->datadir, header_peers, header_np,
                                      &job->disc->header_seed);
}

/* Workpool callback: runs one job and records its verdict. ALWAYS returns
 * true -- a false return would drop the other artifact's not-yet-started
 * download, and a miss on one must never cancel the other. */
static bool bbf_fetch_job_cb(void *item)
{
    struct bbf_fetch_job *job = item;
    job->ok = job->header
                  ? bbf_header_job(job)
                  : bbf_fetch_ranked_bundles(job->datadir, job->disc,
                                             job->discovered_live,
                                             job->peers, job->np);
    return true;
}

/* Run both jobs at once on a 2-thread workpool. A pool that cannot start
 * (its queue allocation or a worker thread is refused) falls back to the
 * exact sequential order the serial path always used -- header seed first,
 * because the bundle install defers on the header chain. */
static void bbf_run_both_jobs(struct bbf_fetch_job jobs[2])
{
    struct workpool wp;
    if (workpool_init(&wp, 2, 2, bbf_fetch_job_cb)) {
        LOG_INFO(BBF_SUBSYS, "instant-on: header seed + consensus bundle "
                 "downloads run in parallel (2-thread pool)");
        void *items[2] = { &jobs[0], &jobs[1] };
        workpool_submit(&wp, items, 2);
        (void)workpool_wait(&wp); /* per-job verdicts; callbacks never fail */
        workpool_destroy(&wp);
        return;
    }
    LOG_WARN(BBF_SUBSYS, "instant-on: could not start the 2-thread download "
             "pool -- fetching the header seed and bundle sequentially");
    (void)bbf_fetch_job_cb(&jobs[0]);
    (void)bbf_fetch_job_cb(&jobs[1]);
}

/* Header-seed outcome narration, shared by every execution path so the
 * operator story is identical whether the job ran in the pool or alone. */
static void bbf_report_header_outcome(bool ok)
{
    if (ok)
        LOG_INFO(BBF_SUBSYS,
                 "instant-on: header-chain seed landed — the "
                 "in-process import climbs the header frontier (no serial "
                 "P2P header crawl before install)");
    else
        LOG_WARN(BBF_SUBSYS, "instant-on: header-chain seed fetch did not "
                 "complete — header chain falls back to P2P sync");
}

/* Execute the downloads this boot wants. Both wanted: both at once on a
 * 2-thread workpool (see struct bbf_fetch_job's audit). One wanted: the
 * same job body runs inline, unchanged from the serial path. Returns true
 * iff any artifact landed this boot. */
static bool bbf_fetch_artifacts(const char *datadir,
                                const struct bbf_discovery *disc,
                                bool discovered_live,
                                const struct rom_fetch_peer *peers, size_t np,
                                bool header_needed, bool bundle_needed)
{
    bool header_job = header_needed && disc->have_header_seed;
    if (!header_job && !bundle_needed)
        return false;
    struct bbf_fetch_job jobs[2];
    bbf_fetch_job_init(&jobs[0], datadir, disc, discovered_live, peers, np,
                       true);
    bbf_fetch_job_init(&jobs[1], datadir, disc, discovered_live, peers, np,
                       false);
    if (header_job && bundle_needed)
        bbf_run_both_jobs(jobs);
    else if (header_job)
        jobs[0].ok = bbf_header_job(&jobs[0]);
    else
        jobs[1].ok = bbf_fetch_ranked_bundles(datadir, disc, discovered_live,
                                              peers, np);
    if (header_job)
        bbf_report_header_outcome(jobs[0].ok);
    return jobs[0].ok || jobs[1].ok;
}
/* True when `name` is a bare file name: non-empty, no separator, not "." or
 * "..". The name is only compared, never joined into a path. */
static bool bbf_bare_name(const char *name)
{
    return name && name[0] && !strchr(name, '/') && !strchr(name, '\\') &&
           strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}
bool boot_bundle_fetch_forget_hint(const char *datadir, const char *filename)
{
    char bundles[PATH_MAX];
    char hint[PATH_MAX];
    if (!datadir || !datadir[0] || !bbf_bare_name(filename) ||
        !bbf_hint_locations(datadir, hint, sizeof(hint), bundles,
                            sizeof(bundles)))
        return false;
    char *body = bbf_read_text_file(bundles, "directory.json",
                                    BBF_DIRECTORY_JSON_MAX);
    if (!body)
        return false; /* no hint: nothing names the refused bundle */
    struct rom_fetch_manifest m;
    memset(&m, 0, sizeof(m));
    bool names_it = boot_bundle_pick_manifest(body, &m) &&
                    strcmp(m.filename, filename) == 0;
    free(body);
    if (!names_it) {
        LOG_INFO(BBF_SUBSYS, "directory.json hint does not name the refused "
                 "bundle %s — keeping it", filename);
        return false;
    }
    if (!platform_private_file_unlink_missing_ok(hint) ||
        !platform_private_parent_flush(bundles)) {
        LOG_WARN(BBF_SUBSYS, "could not drop the directory.json hint naming "
                 "the refused bundle %s: %s", filename, strerror(errno));
        return false;
    }
    LOG_WARN(BBF_SUBSYS, "dropped the directory.json hint naming the refused "
             "bundle %s — the next boot re-discovers from its seeds and skips "
             "every .failed bundle", filename);
    return true;
}
bool boot_bundle_fetch_maybe(const char *datadir, const struct app_context *ctx,
                             const struct main_state *ms)
{
    bool bundle_needed = boot_bundle_fetch_should_run(datadir, ctx);
    bool header_needed = bbf_header_seed_needed(datadir, ctx, ms);
    if (!bundle_needed && !header_needed)
        return false;
    /* Assemble the file-service seed set once — both discovery and the download
     * ride it (see bbf_assemble_seeds for the trust rationale). */
    struct rom_fetch_peer peers[ROM_FETCH_MAX_WORKERS];
    memset(peers, 0, sizeof(peers));
    bool explicit_first = false;
    size_t np = bbf_assemble_seeds(ctx, peers, sizeof(peers) / sizeof(peers[0]),
                                   &explicit_first);
    if (np == 0) {
        LOG_WARN(BBF_SUBSYS,
                 "file-service seed set is EMPTY — the instant-on fetch was "
                 "never attempted (connect-only with neither a -fileservice "
                 "peer nor a usable -connect host). This is a wiring miss, not "
                 "a discovery miss: see blocker bootstrap.no_state_source "
                 "fetch=seeds_empty");
        return false;
    }
    /* Prefer a local bundles/directory.json hint from the operator or a prior
     * discovery. Otherwise discover manifests from file-service seeds.
     * Seed agreement influences ranking (bbf_quorum_rank); the selected manifest
     * commits the downloaded bytes. Installation resolves authority separately. */
    char hint_path[PATH_MAX];
    char bundles_root[PATH_MAX];
    if (!bbf_hint_locations(datadir, hint_path, sizeof(hint_path),
                            bundles_root, sizeof(bundles_root)))
        return false;
    struct bbf_discovery disc;
    memset(&disc, 0, sizeof(disc));
    int hint = bbf_load_hint(datadir, bundles_root, &disc);
    bool discovered_live = false;
    if (hint < 0) {
        LOG_WARN(BBF_SUBSYS,
                 "manifest hint present at %s but no usable artifact "
                 "— skipping", hint_path);
        return false;
    }
    if (hint == 0) {
        LOG_INFO(BBF_SUBSYS,
                 "no local bundle manifest at %s — attempting peer directory "
                 "discovery over the file-service RLS wire", hint_path);
        if (!bbf_discover_from_peers(datadir, peers, np, explicit_first, &disc))
            return false; /* fail-open: normal P2P IBD is the path */
        discovered_live = true;
    }
    /* Headers FIRST when only one runs, because the bundle install DEFERS
     * on the header chain reaching the checkpoint (checkpoint_bundle_install_
     * ready) — the header seed is on the critical path. When BOTH artifacts
     * are wanted, their downloads run concurrently on a 2-thread workpool
     * (see struct bbf_fetch_job's audit): each is CPU-bound SHA3 chunk
     * verification, so overlapping them cuts the cold-start Boot 1 wall
     * without changing either job's bytes, verification, or fallback. Both
     * ride the same content-verified swarm path; a header-seed miss is
     * non-fatal (the chain still arrives via P2P, just slower). */
    return bbf_fetch_artifacts(datadir, &disc, discovered_live, peers, np,
                               header_needed, bundle_needed);
}
#ifdef ZCL_TESTING
/* Test surface: the pure baked-facts cross-check and quorum decision (see
 * config/boot_bundle_fetch.h). Kept out of the production ABI. */
bool boot_bundle_manifest_facts_ok_for_test(const struct rom_fetch_manifest *m)
{
    return bbf_manifest_facts_ok(m);
}
bool boot_bundle_header_seed_needed_for_test(const char *datadir,
                                             const struct app_context *ctx,
                                             const struct main_state *ms)
{
    return bbf_header_seed_needed(datadir, ctx, ms);
}
int boot_bundle_quorum_pick_for_test(const int64_t *heights, const int *counts,
                                     const bool *has_explicit, size_t ncand)
{
    return bbf_quorum_pick(heights, counts, has_explicit, ncand);
}
void boot_bundle_fetch_set_disk_space_reader_for_test(bbf_disk_space_fn fn)
{
    g_bbf_disk_space = fn ? fn : platform_disk_space_available;
}
void boot_bundle_fetch_set_directory_fetch_for_test(bbf_directory_fetch_fn fn)
{
    g_bbf_directory_fetch = fn ? fn : rom_fetch_get_directory;
}
#endif
