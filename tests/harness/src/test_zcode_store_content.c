/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * zcode_store scenario checks: the blob surface (vcs/blob_store.h) —
 * the FROZEN golden root vector, root purity across independent
 * constructions, length commitment, put/get round-trip, idempotent
 * re-put, the size ceiling, absent-root and small-buffer failures,
 * and a corrupted CAS object failing verification on read; zcode work
 * output; and the exact-cache restore path (build fabric cache).
 *
 * Split out of test_zcode_store.c (which keeps the includes, the
 * fixture helpers shared across siblings, the dump_state scenarios,
 * and the group entry point) so no family member crosses the
 * 1,500-line ceiling. */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa_kat.h"

#include "models/build_fabric.h"
#include "services/build_fabric_cache.h"
#include "services/build_fabric_service.h"
#include "services/build_fabric_worker_evidence.h"
#include "vcs/build_action.h"
#include "vcs/build_execution_observation.h"
#include "vcs/package_store.h"
#include "platform/clock.h"

#include "vcs/blob_store.h"
#include "vcs/package_deps.h"
#include "vcs/package_manifest.h"
#include "vcs/package_recipe.h"
#include "vcs/package_possession_scheduler.h"
#include "vcs/package_swarm_node.h"
#include "vcs/package_swarm_status.h"
#include "vcs/zcode_work_output.h"
#include "vcs/zcode_action_input.h"
#include "vcs/zcode_dev.h"
#include "vcs/zcode_task_authority.h"
#include "vcs/vcs.h"
#include "vcs/vcs_object.h"

#include "config/boot_zcode_swarm_receipt.h"
#include "controllers/diagnostics_internal.h"

#include "base/hex.h"
#include "chain/chainparams.h"
#include "core/uint256.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "keys/key.h"
#include "keys/key_io.h"
#include "keys/pubkey.h"
#include "util/spawn.h"
#include "util/util.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test/test_zcode_store_priv.h"


/* ── 12: content-addressed blob surface (vcs/blob_store.h) ────────── */

/* FROZEN GOLDEN VECTOR. The blob root is a wire contract: the SAME bytes
 * must yield the SAME 32-byte root on every node, forever. This pins the
 * whole derivation — the "blob" path, mode 0100644, the size/chunk_count
 * fields, the SHA3-256 chunk hash, and the zcl.package_manifest.v1 root
 * domain. If this ever changes, every already-published blob root breaks;
 * a failure here is a CONSENSUS-OF-CONTENT regression, not a test nit. */
#define ZS_BLOB_GOLDEN_INPUT "zcl.blob.golden.v1"
#define ZS_BLOB_GOLDEN_ROOT \
    "a407592f33b1ac781c69ac5bb0bf7f7635c320b17d2e5382bf93b5567af686e7"

static int store_case_blob_pure_root(uint8_t a[256], uint8_t root_a[32])
{
    int failures = 0;
    /* ---- pure root: determinism across independent constructions ---- */
    uint8_t b[256];
    for (size_t i = 0; i < 256; i++)
        a[i] = (uint8_t)(i * 7u + 11u);
    memset(b, 0, sizeof(b));
    for (size_t i = 0; i < sizeof(b); i++)
        b[i] = (uint8_t)((i * 7u + 11u) & 0xffu);
    uint8_t root_b[32];
    bool ok_a = vcs_blob_root(a, 256, root_a);
    bool ok_b = vcs_blob_root(b, sizeof(b), root_b);
    ZS_CHECK("blob: root is a pure function of the bytes",
             ok_a && ok_b && memcmp(root_a, root_b, 32) == 0);

    /* Different bytes -> different root; same prefix, shorter -> different
     * root (the length is committed, so truncation is not a collision). */
    uint8_t c[256];
    memcpy(c, a, sizeof(c));
    c[100] ^= 0x01;
    uint8_t root_c[32], root_short[32];
    ZS_CHECK("blob: one flipped byte changes the root",
             vcs_blob_root(c, sizeof(c), root_c) &&
             memcmp(root_a, root_c, 32) != 0);
    ZS_CHECK("blob: length is committed (prefix != whole)",
             vcs_blob_root(a, 256 - 1u, root_short) &&
             memcmp(root_a, root_short, 32) != 0);
    return failures;
}

static int store_case_blob_golden_vector(void)
{
    int failures = 0;
    /* ---- the frozen golden vector ---- */
    uint8_t golden[32];
    const char *gin = ZS_BLOB_GOLDEN_INPUT;
    bool gok = vcs_blob_root((const uint8_t *)gin, strlen(gin), golden);
    char ghex[65];
    zs_hex32(golden, ghex);
    printf("  zcode_store: blob golden root = %s\n", ghex);
    ZS_CHECK("blob: FROZEN golden root vector holds",
             gok && strcmp(ghex, ZS_BLOB_GOLDEN_ROOT) == 0);
    return failures;
}

static int store_case_blob_hostile_and_ceiling(struct vcs_package_store *s,
                                                uint8_t a[256])
{
    int failures = 0;
    /* ---- hostile input, refused by name, before anything is stored ---- */
    uint8_t junk_root[32];
    ZS_CHECK("blob: null bytes refused",
             vcs_blob_root_of(NULL, 10, junk_root) == VCS_BLOB_ERR_NULL);
    ZS_CHECK("blob: empty blob refused",
             vcs_blob_root_of(a, 0, junk_root) == VCS_BLOB_ERR_EMPTY);
    ZS_CHECK("blob: null store refused",
             vcs_blob_put_to(NULL, a, 256, junk_root) ==
                 VCS_BLOB_ERR_NO_STORE);

    static uint8_t big[VCS_BLOB_MAX_BYTES + 64u];
    for (size_t i = 0; i < sizeof(big); i++)
        big[i] = (uint8_t)(i ^ 0x5au);
    ZS_CHECK("blob: over the ceiling refused by name (root)",
             vcs_blob_root_of(big, VCS_BLOB_MAX_BYTES + 1u, junk_root) ==
                 VCS_BLOB_ERR_TOO_LARGE);
    ZS_CHECK("blob: over the ceiling refused by name (put)",
             vcs_blob_put_to(s, big, VCS_BLOB_MAX_BYTES + 1u, junk_root) ==
                 VCS_BLOB_ERR_TOO_LARGE);
    ZS_CHECK("blob: refused oversize stored nothing",
             vcs_package_store_pool_usage(s, VCS_PACKAGE_STORE_POOL_RARE) ==
                 0 &&
             vcs_package_store_pool_usage(s,
                                          VCS_PACKAGE_STORE_POOL_STAGING) ==
                 0);
    /* Exactly at the ceiling is admitted: the bound is a ceiling, not a
     * fencepost bug. */
    uint8_t edge_root[32];
    ZS_CHECK("blob: exactly at the ceiling is accepted",
             vcs_blob_put_to(s, big, VCS_BLOB_MAX_BYTES, edge_root) ==
                 VCS_BLOB_OK);
    ZS_CHECK("blob: ceiling blob is one chunk (never split)",
             vcs_package_store_chunk_present(s, edge_root, 0, 0) &&
             !vcs_package_store_chunk_present(s, edge_root, 0, 1) &&
             !vcs_package_store_chunk_present(s, edge_root, 1, 0));
    return failures;
}

static int store_case_blob_put_get_roundtrip(struct vcs_package_store *s,
                                              uint8_t a[256],
                                              uint8_t root_a[32],
                                              uint8_t out_root[32])
{
    int failures = 0;
    /* ---- put / get round trip ---- */
    ZS_CHECK("blob: put admits manifest + chunk",
             vcs_blob_put_to(s, a, 256, out_root) == VCS_BLOB_OK);
    ZS_CHECK("blob: put root equals the pure root",
             memcmp(out_root, root_a, 32) == 0);
    struct vcs_package_store_status st;
    ZS_CHECK("blob: stored package is complete and one-file",
             vcs_package_store_package_status(s, out_root, &st) &&
             st.complete && st.total_chunks == 1 && st.total_bytes == 256);

    uint8_t out[512];
    size_t out_len = 0;
    memset(out, 0, sizeof(out));
    ZS_CHECK("blob: get round-trips the exact bytes",
             vcs_blob_get_from(s, out_root, out, sizeof(out), &out_len) ==
                 VCS_BLOB_OK &&
             out_len == 256 && memcmp(out, a, 256) == 0);

    /* Idempotent re-put of identical bytes. */
    uint8_t root2[32];
    ZS_CHECK("blob: re-put of identical bytes is idempotent",
             vcs_blob_put_to(s, a, 256, root2) == VCS_BLOB_OK &&
             memcmp(out_root, root2, 32) == 0);
    return failures;
}

static int store_case_blob_absent_and_bad_args(struct vcs_package_store *s,
                                                const uint8_t root[32])
{
    int failures = 0;
    uint8_t out[512];
    size_t out_len = SIZE_MAX;
    /* ---- absent root fails cleanly (no crash, no partial write) ---- */
    uint8_t expected[sizeof(out)];
    memset(out, 0x3c, sizeof(out));
    memcpy(expected, out, sizeof(out));
    uint8_t absent[32];
    memcpy(absent, root, 32);
    absent[0] ^= 0xff;
    ZS_CHECK("blob: get of an absent root fails cleanly",
             vcs_blob_get_from(s, absent, out, sizeof(out), &out_len) ==
                 VCS_BLOB_ERR_ABSENT && out_len == 0);
    ZS_CHECK("blob: absent read preserves the whole buffer",
             memcmp(out, expected, sizeof(out)) == 0);
    out_len = SIZE_MAX;
    ZS_CHECK("blob: get with a null buffer refused",
             vcs_blob_get_from(s, root, NULL, 16, &out_len) ==
                 VCS_BLOB_ERR_NULL && out_len == 0);
    out_len = SIZE_MAX;
    ZS_CHECK("blob: null root refused",
             vcs_blob_get_from(s, NULL, out, sizeof(out), &out_len) ==
                 VCS_BLOB_ERR_NULL && out_len == 0);
    ZS_CHECK("blob: null-root refusal preserves the whole buffer",
             memcmp(out, expected, sizeof(out)) == 0);
    out_len = SIZE_MAX;
    ZS_CHECK("blob: buffer smaller than the blob refused",
             vcs_blob_get_from(s, root, out, 256 - 1u, &out_len) ==
                 VCS_BLOB_ERR_CAPACITY && out_len == 0);
    ZS_CHECK("blob: capacity refusal preserves the whole buffer",
             memcmp(out, expected, sizeof(out)) == 0);
    return failures;
}

static int store_case_blob_corrupted_cas(struct vcs_package_store *s,
                                          const char *dd, uint8_t a[256],
                                          const uint8_t root[32])
{
    int failures = 0;
    /* ---- a corrupted CAS object must FAIL verification, not be served -- */
    uint8_t chunk_hash[32];
    ZS_CHECK("blob: chunk hash computes",
             vcs_package_chunk_hash(a, 256, chunk_hash));
    char hex[65];
    zs_hex32(chunk_hash, hex);
    char suffix[160];
    char cas_path[1400];
    snprintf(suffix, sizeof(suffix), "cas/sha3/%.2s/%s", hex, hex);
    zs_store_path(cas_path, sizeof(cas_path), dd, suffix);
    ZS_CHECK("blob: CAS object exists under its hash",
             zs_path_exists(cas_path));
    uint8_t tampered[256];
    memcpy(tampered, a, sizeof(tampered));
    tampered[7] ^= 0xff;
    FILE *f = fopen(cas_path, "wb");
    bool wrote = f && fwrite(tampered, 1, sizeof(tampered), f) ==
                          sizeof(tampered);
    if (f)
        fclose(f);
    ZS_CHECK("blob: CAS object tampered on disk", wrote);
    uint8_t out[512];
    size_t out_len = SIZE_MAX;
    ZS_CHECK("blob: corrupted chunk fails verification on read",
             vcs_blob_get_from(s, root, out, sizeof(out), &out_len) ==
                 VCS_BLOB_ERR_CORRUPT && out_len == 0);
    return failures;
}

/* A tracked root whose manifest is not the one-file blob shape is refused
 * as SHAPE (an expected answer, not a fault), and it is never CORRUPT. */
static int store_case_blob_shape_refusal(struct vcs_package_store *s,
                                         const uint8_t a[256])
{
    int failures = 0;
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    uint8_t chunk_hash[32];
    bool built = vcs_package_chunk_hash(a, 256, chunk_hash) &&
                 vcs_package_manifest_add(&m, "other.bin",
                                          VCS_PACKAGE_MODE_FILE, 256,
                                          chunk_hash, 1u);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    uint8_t root[32];
    bool rooted = built &&
                  vcs_package_manifest_serialize(&m, &wire, &wire_len) &&
                  vcs_package_manifest_root(&m, root);
    vcs_package_manifest_free(&m);
    bool admitted = rooted &&
        vcs_package_store_put_manifest(s, wire, wire_len, NULL) ==
            VCS_PACKAGE_STORE_OK &&
        vcs_package_store_put_chunk(s, root, "other.bin", 0, a, 256) ==
            VCS_PACKAGE_STORE_OK;
    free(wire);
    ZS_CHECK("blob: non-blob package is admitted for the shape check",
             admitted);
    uint8_t out[512];
    size_t out_len = SIZE_MAX;
    ZS_CHECK("blob: non-blob package refused as SHAPE, not CORRUPT",
             vcs_blob_get_from(s, root, out, sizeof(out), &out_len) ==
                 VCS_BLOB_ERR_SHAPE && out_len == 0);
    return failures;
}

static int store_case_blob_named_results(void)
{
    int failures = 0;
    /* ---- named results ---- */
    ZS_CHECK("blob: result strings are named",
             strcmp(vcs_blob_result_string(VCS_BLOB_OK), "ok") == 0 &&
             strcmp(vcs_blob_result_string(VCS_BLOB_ERR_TOO_LARGE),
                    "blob-too-large") == 0 &&
             strcmp(vcs_blob_result_string(VCS_BLOB_ERR_CORRUPT),
                    "blob-bytes-corrupt") == 0 &&
             strcmp(vcs_blob_result_string((enum vcs_blob_result)999),
                    "unknown") == 0);
    return failures;
}

static int store_case_blob_global_accessors(uint8_t a[256],
                                             const uint8_t root[32])
{
    int failures = 0;
    uint8_t out[512];
    uint8_t junk_root[32];
    /* ---- global accessors refuse cleanly with no global store open ---- */
    ZS_CHECK("blob: global put refuses with no global store",
             vcs_package_store_global() == NULL &&
             !vcs_blob_put(a, 256, junk_root));
    ZS_CHECK("blob: global get refuses with no global store",
             vcs_blob_get(root, out, sizeof(out)) == -1);
    ZS_CHECK("blob: fetch refuses with no engine",
             vcs_blob_fetch_via(NULL, root, 20500, 1) ==
                 VCS_BLOB_ERR_NO_ENGINE &&
             vcs_blob_announce_via(NULL) == 0);
    return failures;
}

int t_store_blob(void)
{
    int failures = 0;
    char dd[1024];
    struct vcs_package_store *s =
        zs_open(dd, sizeof(dd), "blob", VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    ZS_CHECK("blob: store opens", s != NULL);
    if (!s)
        return failures + 1;

    uint8_t a[256];
    uint8_t root_a[32];
    failures += store_case_blob_pure_root(a, root_a);
    failures += store_case_blob_golden_vector();
    failures += store_case_blob_hostile_and_ceiling(s, a);

    uint8_t root[32];
    failures += store_case_blob_put_get_roundtrip(s, a, root_a, root);
    failures += store_case_blob_absent_and_bad_args(s, root);
    failures += store_case_blob_shape_refusal(s, a);
    failures += store_case_blob_corrupted_cas(s, dd, a, root);
    failures += store_case_blob_named_results();
    failures += store_case_blob_global_accessors(a, root);

    vcs_package_store_close(s);
    test_rm_rf_recursive(dd);
    return failures;
}

/* ── action-bound work output carrier ─────────────────────────────── */
static bool store_multichunk_verified_read(struct vcs_package_store *store,
    const uint8_t root[32], const uint8_t action[32], const uint8_t *expected,
    size_t len)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    (void)vcs_package_store_read_stats_for_test(true);
    int64_t start = clock_now_monotonic_raw_us();
    enum vcs_zcode_work_output_result result =
        vcs_zcode_work_output_get(store, root, action, &out, &out_len);
    int64_t elapsed = clock_now_monotonic_raw_us() - start;
    struct vcs_package_store_read_stats reads =
        vcs_package_store_read_stats_for_test(false);
    printf("  verified multichunk read: bytes=%zu elapsed_us=%lld into=%llu allocated=%llu verified_bytes=%llu\n",
           len, (long long)elapsed, (unsigned long long)reads.into_reads,
           (unsigned long long)reads.allocated_reads,
           (unsigned long long)reads.verified_bytes);
    bool ok = result == VCS_ZCODE_WORK_OUTPUT_OK && out_len == len &&
              memcmp(out, expected, len) == 0 && reads.into_reads == 3 &&
              reads.allocated_reads == 0 && reads.verified_bytes == len + 32u;
    free(out);
    return ok;
}

static int store_indexed_lookup_controls(struct vcs_package_store *store,
                                         const uint8_t root[32],
                                         const uint8_t action[32])
{
    int failures = 0;
    uint8_t *out = NULL;
    size_t len = 0;
    (void)vcs_package_store_read_stats_for_test(true);
    enum vcs_package_store_result result =
        vcs_package_store_get_chunk(store, root, "action", 0, &out, &len);
    struct vcs_package_store_read_stats reads = vcs_package_store_read_stats_for_test(true);
    ZS_CHECK("path read: positive control records path lookup",
        result == VCS_PACKAGE_STORE_OK && len == 32 &&
        memcmp(out, action, 32) == 0 && reads.path_lookups == 1);
    free(out);
    out = NULL;
    len = 0;
    result = vcs_package_store_get_chunk_at(store, root, 0, 0, &out, &len);
    reads = vcs_package_store_read_stats_for_test(true);
    ZS_CHECK("indexed read: no path lookup is needed",
        result == VCS_PACKAGE_STORE_OK && len == 32 &&
        memcmp(out, action, 32) == 0 && reads.path_lookups == 0);
    free(out);
    return failures;
}

static int store_indexed_refusal_controls(struct vcs_package_store *store,
    const uint8_t root[32])
{
    int failures = 0;
    uint8_t sentinel = 0, unknown[32];
    uint8_t *out = &sentinel;
    size_t len = 123;
    memcpy(unknown, root, 32);
    unknown[0] ^= 1;
    ZS_CHECK("indexed read: null store leaves outputs untouched",
        vcs_package_store_get_chunk_at(NULL, root, 0, 0, &out, &len) ==
            VCS_PACKAGE_STORE_ERR_NULL && out == &sentinel && len == 123);
    ZS_CHECK("indexed read: null root leaves outputs untouched",
        vcs_package_store_get_chunk_at(store, NULL, 0, 0, &out, &len) ==
            VCS_PACKAGE_STORE_ERR_NULL && out == &sentinel && len == 123);
    ZS_CHECK("indexed read: null output leaves length untouched",
        vcs_package_store_get_chunk_at(store, root, 0, 0, NULL, &len) ==
            VCS_PACKAGE_STORE_ERR_NULL && len == 123);
    ZS_CHECK("indexed read: null length leaves output untouched",
        vcs_package_store_get_chunk_at(store, root, 0, 0, &out, NULL) ==
            VCS_PACKAGE_STORE_ERR_NULL && out == &sentinel);
    ZS_CHECK("indexed read: unknown package leaves outputs untouched",
        vcs_package_store_get_chunk_at(store, unknown, 0, 0, &out, &len) ==
            VCS_PACKAGE_STORE_ERR_UNKNOWN_PACKAGE && out == &sentinel && len == 123);
    ZS_CHECK("indexed read: invalid file leaves outputs untouched",
        vcs_package_store_get_chunk_at(store, root, 2, 0, &out, &len) ==
            VCS_PACKAGE_STORE_ERR_CHUNK_COORD && out == &sentinel && len == 123);
    return failures;
}

static int store_indexed_late_controls(struct vcs_package_store *store,
    const uint8_t root[32], const uint8_t *bytes)
{
    int failures = 0;
    uint8_t sentinel = 0, *out = &sentinel;
    size_t len = 123;
    ZS_CHECK("indexed read: invalid chunk clears outputs",
        vcs_package_store_get_chunk_at(store, root, 0, 1, &out, &len) ==
            VCS_PACKAGE_STORE_ERR_CHUNK_COORD && out == NULL && len == 0);
    out = &sentinel;
    len = 123;
    zcl_alloc_fault_fail_next("vcs_store_get_chunk");
    enum vcs_package_store_result alloc_result =
        vcs_package_store_get_chunk_at(store, root, 0, 0, &out, &len);
    bool alloc_failed = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    ZS_CHECK("indexed read: allocation failure clears outputs",
        alloc_failed && alloc_result == VCS_PACKAGE_STORE_ERR_ALLOC &&
            out == NULL && len == 0);
    out = NULL;
    len = 0;
    ZS_CHECK("indexed read: second file final chunk matches",
        vcs_package_store_get_chunk_at(store, root, 1, 1, &out, &len) ==
            VCS_PACKAGE_STORE_OK && len == 17 &&
            memcmp(out, bytes + VCS_PACKAGE_CHUNK_BYTES, 17) == 0);
    free(out);
    return failures;
}

static int store_into_read_controls(struct vcs_package_store *store,
                                     const uint8_t root[32],
                                     const uint8_t action[32])
{
    int failures = 0;
    failures += store_indexed_lookup_controls(store, root, action);
    uint8_t out[32];
    memset(out, 0xa5, sizeof(out));
    size_t len = SIZE_MAX;
    ZS_CHECK("verified into: short capacity refuses before writing",
        vcs_package_store_get_chunk_at_into(store, root, 0, 0, out, 31,
                                              &len) == VCS_PACKAGE_STORE_ERR_LIMIT &&
        len == 0 && out[0] == 0xa5 && out[31] == 0xa5);
    ZS_CHECK("verified into: exact capacity returns action bytes",
        vcs_package_store_get_chunk_at_into(store, root, 0, 0, out, sizeof(out),
                                              &len) == VCS_PACKAGE_STORE_OK &&
        len == sizeof(out) && memcmp(out, action, sizeof(out)) == 0);
    ZS_CHECK("verified into: invalid coordinate clears length",
        vcs_package_store_get_chunk_at_into(store, root, 2, 0, out, sizeof(out),
                                              &len) == VCS_PACKAGE_STORE_ERR_CHUNK_COORD &&
        len == 0);
    ZS_CHECK("verified into: null destination clears length",
        vcs_package_store_get_chunk_at_into(store, root, 0, 0, NULL, 0,
                                              &len) == VCS_PACKAGE_STORE_ERR_NULL &&
        len == 0);
    uint8_t hash[32], bad[32], *allocated = NULL;
    ZS_CHECK("expected read: fixture digest", vcs_package_chunk_hash(action, 32, hash));
    memcpy(bad, hash, sizeof(bad));
    bad[0] ^= 1;
    len = SIZE_MAX;
    ZS_CHECK("expected read: independent digest mismatch refuses",
        vcs_package_store_get_chunk_at_expected(store, root, 0, 0, bad, 32,
            &allocated, &len) == VCS_PACKAGE_STORE_ERR_CHUNK_HASH &&
        allocated == NULL && len == 0);
    len = SIZE_MAX;
    ZS_CHECK("expected read: independent length mismatch refuses",
        vcs_package_store_get_chunk_at_expected(store, root, 0, 0, hash, 31,
            &allocated, &len) == VCS_PACKAGE_STORE_ERR_CHUNK_HASH &&
        allocated == NULL && len == 0);
    ZS_CHECK("expected read: valid bytes remain available after mismatches",
        vcs_package_store_get_chunk_at_expected(store, root, 0, 0, hash, 32,
            &allocated, &len) == VCS_PACKAGE_STORE_OK &&
        len == 32 && memcmp(allocated, action, 32) == 0);
    free(allocated);
    return failures;
}

static bool store_write_tampered(const char *path, const uint8_t bytes[32])
{
    FILE *file = fopen(path, "wb");
    bool wrote = file && fwrite(bytes, 1, 32, file) == 32;
    if (file) wrote = fclose(file) == 0 && wrote;
    return wrote;
}

static int store_into_corrupt_control(struct vcs_package_store *store,
    const char *dd, const uint8_t root[32], const uint8_t action[32])
{
    int failures = 0;
    uint8_t hash[32], tampered[32], out[32];
    if (!vcs_package_chunk_hash(action, 32, hash)) {
        ZS_CHECK("verified into: corruption fixture hash", false);
        return failures;
    }
    char hex[65], suffix[160], path[1400];
    zs_hex32(hash, hex);
    snprintf(suffix, sizeof(suffix), "cas/sha3/%.2s/%s", hex, hex);
    zs_store_path(path, sizeof(path), dd, suffix);
    memcpy(tampered, action, sizeof(tampered));
    tampered[7] ^= 0xff;
    bool wrote = store_write_tampered(path, tampered);
    ZS_CHECK("verified into: corrupted CAS fixture writes", wrote);
    if (!wrote) return failures;
    uint8_t *allocated = NULL;
    size_t expected_len = SIZE_MAX;
    ZS_CHECK("expected read: corrupt CAS refuses without output",
        vcs_package_store_get_chunk_at_expected(store, root, 0, 0, hash, 32,
            &allocated, &expected_len) == VCS_PACKAGE_STORE_ERR_CHUNK_HASH &&
        allocated == NULL && expected_len == 0);
    ZS_CHECK("expected read: corrupt CAS quarantined",
        vcs_package_store_get_chunk_at_expected(store, root, 0, 0, hash, 32,
            &allocated, &expected_len) == VCS_PACKAGE_STORE_ERR_CHUNK_MISSING &&
        allocated == NULL && expected_len == 0);
    ZS_CHECK("verified into: restore valid CAS",
        vcs_package_store_put_chunk(store, root, "action", 0, action, 32) ==
            VCS_PACKAGE_STORE_OK);
    wrote = store_write_tampered(path, tampered);
    ZS_CHECK("verified into: rewrite corrupted CAS fixture", wrote);
    if (!wrote) return failures;
    size_t len = SIZE_MAX;
    ZS_CHECK("verified into: hash refusal publishes no length",
        vcs_package_store_get_chunk_at_into(store, root, 0, 0, out, sizeof(out),
            &len) == VCS_PACKAGE_STORE_ERR_CHUNK_HASH && len == 0);
    ZS_CHECK("verified into: quarantined chunk remains missing",
        vcs_package_store_get_chunk_at_into(store, root, 0, 0, out, sizeof(out),
            &len) == VCS_PACKAGE_STORE_ERR_CHUNK_MISSING && len == 0);
    ZS_CHECK("indexed read: restore valid CAS",
        vcs_package_store_put_chunk(store, root, "action", 0, action, 32) ==
            VCS_PACKAGE_STORE_OK);
    wrote = store_write_tampered(path, tampered);
    ZS_CHECK("indexed read: corrupt fixture writes", wrote);
    if (!wrote) return failures;
    allocated = out;
    expected_len = SIZE_MAX;
    ZS_CHECK("indexed read: corrupt CAS is quarantined and clears outputs",
        vcs_package_store_get_chunk_at(store, root, 0, 0, &allocated, &expected_len) ==
            VCS_PACKAGE_STORE_ERR_CHUNK_HASH && allocated == NULL && expected_len == 0);
    ZS_CHECK("indexed read: quarantined CAS remains missing",
        vcs_package_store_get_chunk_at(store, root, 0, 0, &allocated, &expected_len) ==
            VCS_PACKAGE_STORE_ERR_CHUNK_MISSING && allocated == NULL && expected_len == 0);
    return failures;
}

static int store_into_oversized_final_control(struct vcs_package_store *store,
    const char *dd, const uint8_t root[32], const uint8_t action[32],
    const uint8_t *bytes)
{
    int failures = 0;
    uint8_t hash[32], out_chunk[32];
    if (!vcs_package_chunk_hash(bytes + VCS_PACKAGE_CHUNK_BYTES, 17, hash)) {
        ZS_CHECK("verified content: final chunk fixture hash", false);
        return failures;
    }
    char hex[65], suffix[160], path[1400];
    zs_hex32(hash, hex);
    snprintf(suffix, sizeof(suffix), "cas/sha3/%.2s/%s", hex, hex);
    zs_store_path(path, sizeof(path), dd, suffix);
    FILE *file = fopen(path, "wb");
    bool wrote = file && fwrite(action, 1, 32, file) == 32;
    if (file) wrote = fclose(file) == 0 && wrote;
    ZS_CHECK("verified content: oversized final chunk writes", wrote);
    if (!wrote) return failures;
    uint8_t *out = NULL;
    size_t len = SIZE_MAX;
    ZS_CHECK("verified content: oversized final chunk refuses atomically",
        vcs_zcode_work_output_get(store, root, action, &out, &len) ==
            VCS_ZCODE_WORK_OUTPUT_CORRUPT && out == NULL && len == 0);
    free(out);
    ZS_CHECK("verified content: oversized final chunk is quarantined",
        vcs_package_store_get_chunk_at_into(store, root, 1, 1, out_chunk,
            sizeof(out_chunk), &len) == VCS_PACKAGE_STORE_ERR_CHUNK_MISSING &&
        len == 0);
    return failures;
}

static int store_sorted_path_reads(struct vcs_package_store *s,
                                   const uint8_t root[32], bool all)
{
    int failures = 0;
    for (size_t i = 0; i < 63 && all; i++) {
        char name[32];
        uint8_t *out = NULL;
        size_t len = 0;
        snprintf(name, sizeof(name), "file-%03zu", i);
        enum vcs_package_store_result result =
            vcs_package_store_get_chunk(s, root, name, 0, &out, &len);
        all = result == VCS_PACKAGE_STORE_OK && len == 1 && out && out[0] == (uint8_t)i;
        free(out);
    }
    ZS_CHECK("sorted path: every exact name returns expected bytes", all);
    const char *missing[] = { "000-before", "file-030x", "zzzz-after" };
    for (size_t i = 0; i < sizeof(missing) / sizeof(missing[0]); i++) {
        uint8_t *out = NULL;
        size_t len = 0;
        ZS_CHECK("sorted path: absent name refuses",
            vcs_package_store_get_chunk(s, root, missing[i], 0, &out, &len) ==
                VCS_PACKAGE_STORE_ERR_CHUNK_COORD && out == NULL && len == 0);
        free(out);
    }
    return failures;
}

static int store_sorted_path_controls(void)
{
    int failures = 0;
    char dd[1024];
    struct vcs_package_store *s = zs_open(
        dd, sizeof(dd), "sorted_paths", VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    ZS_CHECK("sorted path: store opens", s != NULL);
    if (!s) return failures + 1;
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    uint8_t byte = 0, hash[32], root[32], *wire = NULL;
    size_t wire_len = 0;
    bool ok = true;
    for (size_t i = 63; i > 0 && ok; i--) {
        char name[32];
        byte = (uint8_t)(i - 1);
        snprintf(name, sizeof(name), "file-%03zu", i - 1);
        ok = vcs_package_chunk_hash(&byte, 1, hash) &&
             vcs_package_manifest_add(&manifest, name, VCS_PACKAGE_MODE_FILE,
                                      1, hash, 1);
    }
    ok = ok && vcs_package_manifest_serialize(&manifest, &wire, &wire_len) &&
         vcs_package_store_put_manifest(s, wire, wire_len, root) == VCS_PACKAGE_STORE_OK;
    ZS_CHECK("sorted path: reverse insertion publishes 63 files", ok);
    if (ok) {
        ZS_CHECK("sorted path: middle missing put refuses",
            vcs_package_store_put_chunk(s, root, "file-030x", 0, &byte, 1) ==
                VCS_PACKAGE_STORE_ERR_CHUNK_COORD);
        byte = 62;
        ok = vcs_package_store_put_chunk(s, root, "file-062", 0, &byte, 1) ==
             VCS_PACKAGE_STORE_OK;
        ZS_CHECK("sorted path: last file stores", ok);
    }
    bool all = ok;
    for (size_t i = 0; i < 63 && all; i++) {
        char name[32];
        byte = (uint8_t)i;
        snprintf(name, sizeof(name), "file-%03zu", i);
        all = vcs_package_store_put_chunk(s, root, name, 0, &byte, 1) ==
              VCS_PACKAGE_STORE_OK;
    }
    ZS_CHECK("sorted path: every distinct chunk stores", all);
    if (ok) failures += store_sorted_path_reads(s, root, all);
    free(wire);
    vcs_package_manifest_free(&manifest);
    vcs_package_store_close(s);
    test_rm_rf_recursive(dd);
    return failures;
}

static int store_work_output_pq(void);

int t_store_work_output(void)
{
    int failures = 0;
    failures += store_sorted_path_controls();
    failures += store_work_output_pq();
    char dd[1024];
    struct vcs_package_store *s = zs_open(
        dd, sizeof(dd), "work_output", VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    ZS_CHECK("work output: store opens", s != NULL);
    if (!s) return failures + 1;
    uint8_t action_a[32], action_b[32];
    memset(action_a, 0x31, sizeof(action_a));
    memset(action_b, 0x32, sizeof(action_b));
    size_t bytes_len = VCS_PACKAGE_CHUNK_BYTES + 17u;
    uint8_t *bytes = malloc(bytes_len);
    ZS_CHECK("work output: fixture allocates", bytes != NULL);
    if (!bytes) {
        vcs_package_store_close(s); test_rm_rf_recursive(dd);
        return failures + 1;
    }
    for (size_t i = 0; i < bytes_len; i++)
        bytes[i] = (uint8_t)(i * 13u + 7u);
    uint8_t root_a[32], root_again[32], root_b[32];
    ZS_CHECK("work output: action plus multi-chunk bytes publish",
             vcs_zcode_work_output_put(
                 s, action_a, bytes, bytes_len, root_a) ==
                 VCS_ZCODE_WORK_OUTPUT_OK);
    uint8_t *out = NULL; size_t out_len = 0;
    ZS_CHECK("work output: exact action reconstructs exact bytes",
             vcs_zcode_work_output_get(
                 s, root_a, action_a, &out, &out_len) ==
                 VCS_ZCODE_WORK_OUTPUT_OK && out_len == bytes_len &&
             memcmp(out, bytes, bytes_len) == 0);
    ZS_CHECK("work output: multichunk reconstruction uses verified destination reads",
             store_multichunk_verified_read(s, root_a, action_a, bytes, bytes_len));
    failures += store_into_read_controls(s, root_a, action_a);
    failures += store_indexed_refusal_controls(s, root_a);
    failures += store_indexed_late_controls(s, root_a, bytes);
    free(out); out = NULL; out_len = 0;
    ZS_CHECK("work output: wrong action fails closed",
             vcs_zcode_work_output_get(
                 s, root_a, action_b, &out, &out_len) ==
                 VCS_ZCODE_WORK_OUTPUT_CORRUPT && out == NULL && out_len == 0);
    ZS_CHECK("work output: exact re-put is idempotent",
             vcs_zcode_work_output_put(
                 s, action_a, bytes, bytes_len, root_again) ==
                 VCS_ZCODE_WORK_OUTPUT_OK &&
             memcmp(root_a, root_again, 32) == 0);
    ZS_CHECK("work output: different action cannot alias",
             vcs_zcode_work_output_put(
                 s, action_b, bytes, bytes_len, root_b) ==
                 VCS_ZCODE_WORK_OUTPUT_OK && memcmp(root_a, root_b, 32) != 0);
    ZS_CHECK("work output: empty output refused by name",
             vcs_zcode_work_output_put(
                 s, action_a, bytes, 0, root_b) ==
                 VCS_ZCODE_WORK_OUTPUT_EMPTY);
    failures += store_into_oversized_final_control(s, dd, root_a, action_a, bytes);
    failures += store_into_corrupt_control(s, dd, root_a, action_a);
    free(bytes);
    vcs_package_store_close(s);
    test_rm_rf_recursive(dd);
    return failures;
}

static bool zs_cache_plan_write_source(const char *workspace,
                                       uint8_t source_sha[32],
                                       uint8_t source_root[32])
{
    char source_dir[1200], source_c[1240], source_i[1240];
    (void)snprintf(source_dir, sizeof(source_dir), "%s/cache-source", workspace);
    (void)snprintf(source_c, sizeof(source_c), "%s/unit.c", source_dir);
    (void)snprintf(source_i, sizeof(source_i), "%s/unit.i", source_dir);
    if (mkdir(source_dir, 0700) != 0) return false;
    static const uint8_t payload[] = "int cache_fixture(void){return 23;}\n";
    FILE *file = fopen(source_c, "wb");
    bool files_ok = file && fwrite(payload, 1, sizeof(payload) - 1u, file) ==
                                  sizeof(payload) - 1u;
    if (file) files_ok = fclose(file) == 0 && files_ok;
    file = files_ok ? fopen(source_i, "wb") : NULL;
    files_ok = file && fwrite(payload, 1, sizeof(payload) - 1u, file) ==
                              sizeof(payload) - 1u;
    if (file) files_ok = fclose(file) == 0 && files_ok;
    if (!files_ok || vcs_tree_capture_into(source_dir, workspace, source_root) !=
                         VCS_OK)
        return false;
    uint8_t *source_wire = NULL;
    size_t source_wire_len = 0;
    if (vcs_object_load_raw(
            workspace, source_root, &source_wire, &source_wire_len) != 0)
        return false;
    vcs_source_manifest_id(source_wire, source_wire_len, source_sha);
    free(source_wire);
    return true;
}

static bool zs_cache_plan_write_authority(const char *workspace,
                                          const uint8_t source_root[32],
                                          uint8_t lock_root[32],
                                          uint8_t recipe_root[32])
{
    struct vcs_package_lock lock;
    vcs_package_lock_init(&lock);
    lock.count = 1;
    memcpy(lock.nodes[0].root, source_root, 32);
    (void)snprintf(lock.nodes[0].name, sizeof(lock.nodes[0].name),
                   "publisher/cache-fixture");
    (void)snprintf(lock.nodes[0].semver, sizeof(lock.nodes[0].semver), "1.0.0");
    uint8_t *lock_wire = NULL;
    size_t lock_len = 0;
    struct vcs_package_recipe recipe;
    vcs_package_recipe_init(&recipe);
    enum vcs_package_recipe_error recipe_error;
    bool authority_ok = vcs_package_lock_serialize(
            &lock, &lock_wire, &lock_len) == VCS_PACKAGE_DEPS_OK &&
        vcs_package_recipe_add_source(&recipe, "unit.c", &recipe_error);
    vcs_package_recipe_set_test_limits(
        &recipe, 0, 30, UINT64_C(64) * 1024u * 1024u);
    uint8_t *recipe_wire = NULL;
    size_t recipe_len = 0;
    authority_ok = authority_ok && vcs_package_recipe_serialize(
            &recipe, &recipe_wire, &recipe_len) == VCS_PACKAGE_RECIPE_OK &&
        vcs_zcode_task_authority_store(
            workspace, lock_wire, lock_len, recipe_wire, recipe_len,
            lock_root, recipe_root) == VCS_ZCODE_TASK_AUTHORITY_OK;
    vcs_package_recipe_free(&recipe);
    free(recipe_wire); free(lock_wire);
    return authority_ok;
}

static bool zs_cache_plan_write_task(const char *workspace,
                                     const uint8_t source_root[32],
                                     const uint8_t lock_root[32],
                                     const uint8_t recipe_root[32],
                                     const uint8_t toolchain[32],
                                     const uint8_t policy[32],
                                     struct vcs_zcode_task_v1 *task,
                                     uint8_t task_root[32])
{
    *task = (struct vcs_zcode_task_v1){
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .capabilities = VCS_ZCODE_TASK_CAP_V1_MASK,
        .max_changed_files = 4,
        .max_patch_bytes = 1024u,
        .max_context_bytes = 1024u * 1024u,
        .max_cpu_seconds = 30,
        .max_memory_bytes = UINT64_C(64) * 1024u * 1024u,
        .max_output_bytes = UINT64_C(16) * 1024u * 1024u,
        .expires_unix = 200,
    };
    memcpy(task->source_root, source_root, 32);
    memcpy(task->dependency_lock_root, lock_root, 32);
    memcpy(task->acceptance_tests_root, recipe_root, 32);
    memcpy(task->toolchain_capsule_root, toolchain, 32);
    memcpy(task->proof_policy_root, policy, 32);
    memset(task->write_scope_root, 0x91, 32);
    memset(task->model_policy_root, 0x92, 32);
    memset(task->goal_root, 0x93, 32);
    uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
    return vcs_zcode_task_root(task, task_root) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_task_serialize(task, task_wire) == VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(workspace, task_root, task_wire,
                                 sizeof(task_wire));
}

static bool zs_cache_plan_write_candidate(
    const char *workspace, const uint8_t task_root[32],
    const uint8_t source_root[32], const struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_candidate_v1 *candidate, uint8_t candidate_root[32])
{
    *candidate = (struct vcs_zcode_candidate_v1){
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .sequence = 1,
        .created_unix = 100,
    };
    memcpy(candidate->task_root, task_root, 32);
    memcpy(candidate->base_source_root, source_root, 32);
    memcpy(candidate->candidate_source_root, source_root, 32);
    memset(candidate->patch_root, 0xa1, 32);
    memset(candidate->adapter_policy_root, 0xa2, 32);
    memset(candidate->author_pubkey, 0xa3, 32);
    uint8_t candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    return vcs_zcode_candidate_validate_for_task(
               task, candidate, candidate->created_unix) ==
               VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(candidate, candidate_root) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_serialize(candidate, candidate_wire) ==
            VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(workspace, candidate_root, candidate_wire,
                                 sizeof(candidate_wire));
}

static bool zs_cache_plan_write_input(
    const char *workspace, const uint8_t task_root[32],
    const uint8_t candidate_root[32], const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate, uint8_t input_root[32])
{
    struct vcs_zcode_action_input_v1 input;
    enum vcs_zcode_action_input_result input_result =
        vcs_zcode_action_input_derive_cas(
            workspace, task_root, candidate_root, task, candidate,
            VCS_ZCODE_WORK_BUILD, "unit.i", &input);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool stored = input_result == VCS_ZCODE_ACTION_INPUT_OK &&
        vcs_zcode_action_input_root(&input, input_root) ==
            VCS_ZCODE_ACTION_INPUT_OK &&
        vcs_zcode_action_input_serialize(&input, &wire, &wire_len) ==
            VCS_ZCODE_ACTION_INPUT_OK &&
        vcs_object_put_addressed(workspace, input_root, wire, wire_len);
    free(wire);
    vcs_zcode_action_input_free(&input);
    return stored;
}

static bool zs_cache_plan_fill_job_action(
    struct db_build_job *job, struct db_build_action *action,
    const uint8_t source_sha[32], const uint8_t source_root[32],
    const uint8_t toolchain[32], const uint8_t policy[32],
    const uint8_t input_root[32], const uint8_t task_root[32],
    const uint8_t candidate_root[32])
{
    memset(job, 0, sizeof(*job));
    memset(action, 0, sizeof(*action));
    zcl_hex_encode(source_sha, 32, job->source_sha256);
    zcl_hex_encode(source_root, 32, job->source_cas_sha3);
    zcl_hex_encode(toolchain, 32, job->toolchain_sha3);
    (void)snprintf(job->profile, sizeof(job->profile), "dev");
    (void)snprintf(job->state, sizeof(job->state), "ACCEPTED");
    (void)snprintf(job->outcome, sizeof(job->outcome), "ACCEPTED");
    job->created_at = job->updated_at = 100;
    (void)snprintf(action->kind, sizeof(action->kind), "%s",
                   VCS_BUILD_ACTION_KIND_V1);
    (void)snprintf(action->state, sizeof(action->state), "ACCEPTED");
    (void)snprintf(action->outcome, sizeof(action->outcome), "ACCEPTED");
    zcl_hex_encode(input_root, 32, action->input_root_sha3);
    zcl_hex_encode(task_root, 32, action->task_root_sha3);
    zcl_hex_encode(candidate_root, 32, action->candidate_root_sha3);
    zcl_hex_encode(policy, 32, action->proof_policy_root_sha3);
    (void)snprintf(action->target, sizeof(action->target), "%s",
                   VCS_BUILD_TARGET_V1);
    uint8_t flags[32], environment[32];
    vcs_build_action_v1_fixed_flags_root(flags);
    vcs_build_action_v1_fixed_environment_root(environment);
    zcl_hex_encode(flags, 32, action->flags_sha3);
    zcl_hex_encode(environment, 32, action->environment_sha3);
    (void)snprintf(action->virtual_workdir,
                   sizeof(action->virtual_workdir), "%s",
                   VCS_BUILD_VIRTUAL_ROOT_V1);
    (void)snprintf(action->declared_outputs,
                   sizeof(action->declared_outputs), "%s",
                   VCS_BUILD_OUTPUT_V1);
    (void)snprintf(action->resource_policy,
                   sizeof(action->resource_policy), "%s",
                   VCS_BUILD_RESOURCE_POLICY_V1);
    action->created_at = action->updated_at = 100;
    return build_fabric_action_id(job, action, action->action_id).ok &&
        build_fabric_job_id(job, action->action_id, job->job_id).ok &&
        snprintf(action->job_id, sizeof(action->job_id), "%s", job->job_id) > 0;
}

static bool zs_cache_plan(const char *workspace, struct db_build_job *job,
                          struct db_build_action *action)
{
    uint8_t source_sha[32], source_root[32], toolchain[32], policy[32];
    memset(toolchain, 0x33, sizeof(toolchain));
    struct vcs_zcode_proof_policy_v1 proof_policy = {
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .required_proofs = VCS_ZCODE_PROOF_COMPILE,
        .minimum_compile_receipts = 1,
        .minimum_matching_receipts = 1,
        .maximum_proof_age_seconds = 3600,
    };
    uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
    if (vcs_zcode_proof_policy_root(&proof_policy, policy) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_proof_policy_serialize(&proof_policy, policy_wire) !=
            VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(workspace, policy, policy_wire,
                                  sizeof(policy_wire)))
        return false;

    if (!zs_cache_plan_write_source(workspace, source_sha, source_root))
        return false;

    uint8_t lock_root[32], recipe_root[32];
    if (!zs_cache_plan_write_authority(workspace, source_root, lock_root,
                                       recipe_root))
        return false;

    struct vcs_zcode_task_v1 task;
    uint8_t task_root[32];
    if (!zs_cache_plan_write_task(workspace, source_root, lock_root,
                                  recipe_root, toolchain, policy, &task,
                                  task_root))
        return false;

    struct vcs_zcode_candidate_v1 candidate;
    uint8_t candidate_root[32];
    if (!zs_cache_plan_write_candidate(workspace, task_root, source_root,
                                       &task, &candidate, candidate_root))
        return false;

    uint8_t input_root[32];
    if (!zs_cache_plan_write_input(workspace, task_root, candidate_root,
                                   &task, &candidate, input_root))
        return false;

    return zs_cache_plan_fill_job_action(job, action, source_sha,
                                         source_root, toolchain, policy,
                                         input_root, task_root,
                                         candidate_root);
}

static bool zs_file_equals(const char *path, const uint8_t *bytes, size_t len)
{
    FILE *file = fopen(path, "rb");
    uint8_t *actual = malloc(len ? len : 1u);
    bool ok = file && actual && fread(actual, 1, len, file) == len &&
              fgetc(file) == EOF && memcmp(actual, bytes, len) == 0;
    free(actual);
    if (file) ok = fclose(file) == 0 && ok;
    return ok;
}

static bool zs_addressed_path(const char *workspace, const uint8_t root[32],
                              char *out, size_t out_cap)
{
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    int n = snprintf(out, out_cap, "%s/.zvcs/objects/%.2s/%s",
                     workspace, hex, hex + 2);
    return n > 0 && (size_t)n < out_cap;
}

static void zs_cache_worker_id(const uint8_t pubkey[32], char out[65])
{
    static const char domain[] = "zcl.build_worker.v1";
    struct sha3_256_ctx sha;
    uint8_t digest[32];
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, pubkey, 32);
    sha3_256_finalize(&sha, digest);
    zcl_hex_encode(digest, 32, out);
}

static bool zs_cache_observation(
    const char *workspace, const struct db_build_job *job,
    const struct db_build_action *action, const uint8_t output_root[32],
    const uint8_t *output, size_t output_len, char root_hex[65])
{
    struct vcs_build_execution_observation_v1 observation = {
        .schema_version = VCS_BUILD_EXECUTION_OBSERVATION_VERSION,
        .flags = VCS_BUILD_OBS_REQUIRED_FLAGS,
        .cpu_seconds_limit = 1,
        .memory_bytes_limit = 1,
        .process_limit = 1,
        .file_limit = 1,
        .file_bytes_limit = output_len,
        .output_bytes_limit = output_len,
        .wall_millis_limit = 1,
    };
    if (!zcl_hex_decode_lower(action->action_id, observation.action_root, 32) ||
        !zcl_hex_decode_lower(action->input_root_sha3,
                              observation.action_input_root, 32) ||
        !zcl_hex_decode_lower(job->toolchain_sha3,
                              observation.toolchain_root, 32) ||
        !zcl_hex_decode_lower(action->flags_sha3,
                              observation.flags_root, 32) ||
        !zcl_hex_decode_lower(action->environment_sha3,
                              observation.environment_root, 32))
        return false;
    memcpy(observation.artifact_root, output_root, 32);
    sha3_256(output, output_len, observation.output_bytes_root);
    memcpy(observation.observed_input_bytes_root,
           observation.action_input_root, 32);
    vcs_build_execution_read_set_root(
        observation.action_input_root, observation.observed_input_bytes_root,
        observation.toolchain_root, observation.declared_reads_root);
    memcpy(observation.observed_reads_root,
           observation.declared_reads_root, 32);
    vcs_build_execution_declared_write_set_root(
        VCS_BUILD_OUTPUT_V1, observation.declared_writes_root);
    vcs_build_execution_observed_write_set_root(
        VCS_BUILD_OUTPUT_V1, observation.output_bytes_root,
        observation.observed_writes_root);
    uint8_t wire[VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES], root[32];
    if (!vcs_build_execution_observation_v1_serialize(&observation, wire) ||
        !vcs_build_execution_observation_v1_root(&observation, root) ||
        !vcs_object_put_addressed(workspace, root, wire, sizeof(wire)))
        return false;
    zcl_hex_encode(root, 32, root_hex);
    return true;
}

static bool zs_cache_sign_work_receipt(
    const char *workspace, const struct db_build_action *action,
    struct db_build_receipt *receipt, const uint8_t output_root[32],
    const uint8_t secret[32], const uint8_t pubkey[32])
{
    uint8_t task_root[32], candidate_root[32], evidence_root[32];
    uint8_t *task_wire = NULL, *candidate_wire = NULL;
    size_t task_len = 0, candidate_len = 0;
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    bool closure_ok =
        zcl_hex_decode_lower(action->task_root_sha3, task_root, 32) &&
        zcl_hex_decode_lower(action->candidate_root_sha3,
                             candidate_root, 32) &&
        zcl_hex_decode_lower(receipt->observation_sha3, evidence_root, 32) &&
        vcs_object_load_raw(workspace, task_root, &task_wire,
                            &task_len) == 0 &&
        vcs_object_load_raw(workspace, candidate_root, &candidate_wire,
                            &candidate_len) == 0 &&
        vcs_zcode_task_parse(task_wire, task_len, &task) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_parse(candidate_wire, candidate_len,
                                  &candidate) == VCS_ZCODE_DEV_OK;
    free(task_wire);
    free(candidate_wire);
    return closure_ok && build_fabric_worker_canonical_receipt(
        workspace, action, &task, &candidate, output_root, 149, 150,
        evidence_root, VCS_ZCODE_WORK_BUILD, VCS_ZCODE_WORK_PASS, 0,
        "fixture:isolation=complete,network=0", secret, pubkey,
        receipt->work_receipt_sha3).ok;
}

static bool zs_cache_accept(
    struct node_db *ndb, const char *workspace, struct db_build_job *job,
    struct db_build_action *action, const uint8_t output_root[32],
    const uint8_t *output, size_t output_len)
{
    uint8_t seed[32], pubkey[32], secret[32];
    memset(seed, 0x5a, sizeof(seed));
    ed25519_keypair(pubkey, secret, seed);
    struct db_build_worker worker = {
        .approved = 1,
        .approved_at = 100,
        .last_seen_at = 100,
    };
    zs_cache_worker_id(pubkey, worker.worker_id);
    zcl_hex_encode(pubkey, 32, worker.signer_pubkey);
    (void)snprintf(worker.capabilities, sizeof(worker.capabilities),
                   "linux,c23,%s", VCS_BUILD_ACTION_KIND_V1);
    (void)snprintf(job->state, sizeof(job->state), "RUNNING");
    job->outcome[0] = '\0';
    (void)snprintf(action->state, sizeof(action->state), "VERIFYING");
    action->outcome[0] = '\0';
    action->output_root_sha3[0] = '\0';
    (void)snprintf(action->worker_id, sizeof(action->worker_id), "%s",
                   worker.worker_id);
    memset(seed, 0x6b, sizeof(seed));
    zcl_hex_encode(seed, 32, action->lease_id);
    action->lease_expires_at = 190;
    if (!db_build_worker_save(ndb, &worker) ||
        !db_build_job_save(ndb, job) || !db_build_action_save(ndb, action))
        return false;
    struct db_build_receipt receipt = { .created_at = 150 };
    (void)snprintf(receipt.action_id, sizeof(receipt.action_id), "%s",
                   action->action_id);
    (void)snprintf(receipt.action_sha3, sizeof(receipt.action_sha3), "%s",
                   action->action_id);
    (void)snprintf(receipt.job_id, sizeof(receipt.job_id), "%s", job->job_id);
    (void)snprintf(receipt.worker_id, sizeof(receipt.worker_id), "%s",
                   worker.worker_id);
    (void)snprintf(receipt.lease_id, sizeof(receipt.lease_id), "%s",
                   action->lease_id);
    zcl_hex_encode(output_root, 32, receipt.output_sha3);
    if (!zs_cache_observation(
            workspace, job, action, output_root, output, output_len,
            receipt.observation_sha3))
        return false;
    if (!zs_cache_sign_work_receipt(
            workspace, action, &receipt, output_root, secret, pubkey))
        return false;
    (void)snprintf(receipt.confinement, sizeof(receipt.confinement),
                   "fixture:isolation=complete,network=0");
    (void)snprintf(receipt.trust_state, sizeof(receipt.trust_state),
                   "REMOTE_OBSERVED");
    if (!build_fabric_receipt_id(&receipt, receipt.receipt_id).ok)
        return false;
    uint8_t receipt_id[32], signature[64];
    if (!zcl_hex_decode_lower(receipt.receipt_id, receipt_id, 32)) return false;
    ed25519_sign(signature, receipt_id, 32, secret, pubkey);
    zcl_hex_encode(signature, 64, receipt.signature);
    return build_fabric_receipt_quarantine(ndb, &receipt, 150).ok &&
        build_fabric_receipt_admit(
            ndb, workspace, receipt.receipt_id, 151).ok &&
        db_build_job_find(ndb, job->job_id, job) &&
        db_build_action_find(ndb, action->action_id, action);
}

static bool zs_cache_rekey(struct db_build_job *job,
                           struct db_build_action *action)
{
    char action_id[BUILD_FABRIC_ID_HEX + 1];
    char job_id[BUILD_FABRIC_ID_HEX + 1];
    if (!build_fabric_action_id(job, action, action_id).ok ||
        !build_fabric_job_id(job, action_id, job_id).ok)
        return false;
    (void)snprintf(action->action_id, sizeof(action->action_id), "%s",
                   action_id);
    (void)snprintf(action->job_id, sizeof(action->job_id), "%s", job_id);
    (void)snprintf(job->job_id, sizeof(job->job_id), "%s", job_id);
    return true;
}

struct exact_cache_ctx {
    struct node_db *ndb;
    const char *dd;
    struct vcs_package_store *store;
    struct db_build_job *job;
    struct db_build_action *action;
    char *output;
};

static int store_case_exact_cache_setup(struct exact_cache_ctx *ctx,
                                         const uint8_t *object,
                                         size_t object_len,
                                         uint8_t output_root[32])
{
    int failures = 0;
    ZS_CHECK("exact cache: canonical closure and action derive",
             zs_cache_plan(ctx->dd, ctx->job, ctx->action));
    uint8_t action_root[32];
    ZS_CHECK("exact cache: action id decodes",
             zcl_hex_decode_lower(ctx->action->action_id, action_root, 32));
    ZS_CHECK("exact cache: action-bound output stores",
             vcs_zcode_work_output_put(ctx->store, action_root, object,
                                       object_len, output_root) ==
                 VCS_ZCODE_WORK_OUTPUT_OK);
    (void)snprintf(ctx->output, 1200, "%s/restored.o", ctx->dd);
    zcl_hex_encode(output_root, 32, ctx->action->output_root_sha3);
    ZS_CHECK("exact cache: hollow accepted row persists for refusal",
             db_build_job_save(ctx->ndb, ctx->job) &&
             db_build_action_save(ctx->ndb, ctx->action));
    struct build_fabric_cache_report report;
    struct zcl_result restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, ctx->output,
        &report);
    ZS_CHECK("exact cache: accepted row without receipt is corrupt",
             !restored.ok &&
             report.disposition == BUILD_FABRIC_CACHE_CORRUPT &&
             access(ctx->output, F_OK) != 0);
    return failures;
}

static int store_case_exact_cache_accept_and_restore(
    struct exact_cache_ctx *ctx, const uint8_t *object, size_t object_len,
    const uint8_t output_root[32])
{
    int failures = 0;
    ZS_CHECK("exact cache: canonical local receipt admits expired task output",
             zs_cache_accept(ctx->ndb, ctx->dd, ctx->job, ctx->action,
                             output_root, object, object_len) &&
             strcmp(ctx->job->state, "ACCEPTED") == 0 &&
             strcmp(ctx->action->state, "ACCEPTED") == 0);
    struct db_build_job wrong_source_job = *ctx->job;
    struct db_build_action wrong_source_action = *ctx->action;
    wrong_source_job.source_sha256[0] =
        wrong_source_job.source_sha256[0] == '0' ? '1' : '0';
    ZS_CHECK("exact cache: mismatched source identity plan rekeys",
             zs_cache_rekey(&wrong_source_job, &wrong_source_action));
    struct build_fabric_cache_report report;
    struct zcl_result restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, &wrong_source_job,
        &wrong_source_action, ctx->output, &report);
    ZS_CHECK("exact cache: source id must match exact candidate manifest",
             !restored.ok &&
             report.disposition == BUILD_FABRIC_CACHE_CORRUPT &&
             access(ctx->output, F_OK) != 0);
    restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, ctx->output,
        &report);
    ZS_CHECK("exact cache: historical accepted action restores after expiry",
             restored.ok && report.disposition == BUILD_FABRIC_CACHE_HIT &&
             report.restored_bytes == object_len &&
             zs_file_equals(ctx->output, object, object_len));
    return failures;
}

static int store_case_exact_cache_stable_identity(
    struct exact_cache_ctx *ctx)
{
    int failures = 0;
    struct build_fabric_cache_report report;
    struct stat stable_before, stable_after;
    ZS_CHECK("exact cache: materialized object identity captures",
             stat(ctx->output, &stable_before) == 0);
    struct zcl_result restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, ctx->output,
        &report);
    ZS_CHECK("exact cache: identical hit does not rewrite artifact",
             restored.ok && report.disposition == BUILD_FABRIC_CACHE_HIT &&
             stat(ctx->output, &stable_after) == 0 &&
             stable_after.st_dev == stable_before.st_dev &&
             stable_after.st_ino == stable_before.st_ino &&
             stable_after.st_mtime == stable_before.st_mtime);
    return failures;
}

static int store_case_exact_cache_replay_tampered_receipt(
    struct exact_cache_ctx *ctx)
{
    int failures = 0;
    struct db_build_receipt rows[2];
    uint8_t root[32], *wire = NULL;
    size_t wire_len = 0;
    char path[1400];
    bool loaded = db_build_job_receipts(
            ctx->ndb, ctx->job->job_id, rows, 2) == 1 &&
        zcl_hex_decode_lower(rows[0].work_receipt_sha3, root, 32) &&
        vcs_object_load_raw(ctx->dd, root, &wire, &wire_len) == 0 &&
        zs_addressed_path(ctx->dd, root, path, sizeof(path));
    ZS_CHECK("exact cache: replay receipt CAS loads for tamper fixture",
             loaded);
    if (loaded) {
        FILE *poison = fopen(path, "wb");
        bool written = poison && fwrite("bad", 1, 3, poison) == 3;
        if (poison) written = fclose(poison) == 0 && written;
        ZS_CHECK("exact cache: replay receipt CAS tampered", written);
        bool hit = true;
        uint64_t bytes = 1;
        struct vcs_zcode_work_receipt_v1 receipt;
        struct zcl_result reused = build_fabric_cache_replay_receipt(
            ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, 160,
            &hit, &receipt, &bytes);
        ZS_CHECK("exact cache: tampered signed receipt refuses replay",
                 !reused.ok && !hit && bytes == 0);
        bool repaired = false;
        ZS_CHECK("exact cache: replay receipt CAS repairs exactly",
                 vcs_object_put_addressed_repair(
                     ctx->dd, root, wire, wire_len, &repaired) && repaired);
    }
    free(wire);
    return failures;
}

/* A replay is non-executing: the host launches nothing, and it reports
 * what verifying the signed evidence cost. */
static int zs_cache_replay_cost_failures(
    const struct build_fabric_replay_cost *cost, size_t expected_len,
    uint64_t host_launched, uint64_t thread_launched)
{
    int failures = 0;
    ZS_CHECK("exact cache: exact replay launches zero host processes",
             host_launched == 0 && thread_launched == 0 &&
             cost->host_processes_launched == 0);
    ZS_CHECK("exact cache: exact replay reports its verification cost",
             cost->output_cas_bytes_verified == expected_len &&
             cost->receipt_cas_bytes_verified ==
                 VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES &&
             cost->record_verify_us > 0 && cost->receipt_verify_us > 0 &&
             cost->total_us >= cost->record_verify_us +
                 cost->output_cas_verify_us + cost->receipt_verify_us +
                 cost->currency_verify_us);
    printf("  measured: exact replay host_processes=%llu "
           "thread_processes=%llu total_us=%lld record_verify_us=%lld "
           "output_cas_verify_us=%lld output_cas_bytes=%llu "
           "receipt_verify_us=%lld receipt_cas_bytes=%llu "
           "currency_verify_us=%lld\n",
           (unsigned long long)host_launched,
           (unsigned long long)thread_launched, (long long)cost->total_us,
           (long long)cost->record_verify_us,
           (long long)cost->output_cas_verify_us,
           (unsigned long long)cost->output_cas_bytes_verified,
           (long long)cost->receipt_verify_us,
           (unsigned long long)cost->receipt_cas_bytes_verified,
           (long long)cost->currency_verify_us);
    return failures;
}

static int store_case_exact_cache_replay(
    struct exact_cache_ctx *ctx, size_t expected_len)
{
    int failures = 0;
    bool hit = false;
    uint64_t verified_bytes = 0;
    struct vcs_zcode_work_receipt_v1 receipt;
    struct db_build_receipt before[2], after[2];
    int prior = db_build_job_receipts(
        ctx->ndb, ctx->job->job_id, before, 2);
    struct build_fabric_replay_cost cost;
    memset(&cost, 0xa5, sizeof(cost));
    uint64_t host_launches = zcl_spawn_launch_count();
    uint64_t thread_launches = zcl_spawn_thread_launch_count();
    struct zcl_result reused = build_fabric_cache_replay_receipt_measured(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, 160,
        &hit, &receipt, &verified_bytes, &cost);
    uint64_t host_launched = zcl_spawn_launch_count() - host_launches;
    uint64_t thread_launched =
        zcl_spawn_thread_launch_count() - thread_launches;
    ZS_CHECK("exact cache: historical signed BUILD receipt reuses bytes",
             reused.ok && hit && verified_bytes == expected_len &&
             receipt.status == VCS_ZCODE_WORK_PASS &&
             receipt.work_kind == VCS_ZCODE_WORK_BUILD &&
             vcs_zcode_work_receipt_verify(
                 &receipt, receipt.signer_pubkey) == VCS_ZCODE_DEV_OK);
    failures += zs_cache_replay_cost_failures(
        &cost, expected_len, host_launched, thread_launched);
    int following = db_build_job_receipts(
        ctx->ndb, ctx->job->job_id, after, 2);
    ZS_CHECK("exact cache: replay mints no second execution receipt",
             prior == 1 && following == 1 &&
             strcmp(before[0].receipt_id, after[0].receipt_id) == 0);
    struct db_build_action independent = *ctx->action;
    (void)snprintf(independent.kind, sizeof(independent.kind), "%s",
                   VCS_BUILD_ACTION_KIND_TEST_V1);
    hit = true;
    reused = build_fabric_cache_replay_receipt(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, &independent, 160,
        &hit, &receipt, &verified_bytes);
    ZS_CHECK("exact cache: independent TEST domain never replays BUILD",
             reused.ok && !hit && verified_bytes == 0);
    struct db_build_action changed_input = *ctx->action;
    changed_input.input_root_sha3[0] =
        changed_input.input_root_sha3[0] == '0' ? '1' : '0';
    hit = true;
    reused = build_fabric_cache_replay_receipt(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, &changed_input, 160,
        &hit, &receipt, &verified_bytes);
    ZS_CHECK("exact cache: changed verified input refuses replay",
             !reused.ok && !hit && verified_bytes == 0);
    hit = true;
    reused = build_fabric_cache_replay_receipt(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, 4000,
        &hit, &receipt, &verified_bytes);
    ZS_CHECK("exact cache: stale historical proof does not hit",
             reused.ok && !hit && verified_bytes == 0);
    return failures;
}

/* Withdraw the executing worker's authority and require a named refusal:
 * a revoked or expired signer is not a stale-evidence miss the caller may
 * retry around, it is a signer the host no longer trusts. */
static bool zs_cache_worker_authority_refused(
    struct exact_cache_ctx *ctx, const char *reason)
{
    bool hit = true;
    uint64_t bytes = 1;
    struct vcs_zcode_work_receipt_v1 receipt;
    memset(&receipt, 0x5a, sizeof(receipt));
    struct zcl_result reused = build_fabric_cache_replay_receipt(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, 160,
        &hit, &receipt, &bytes);
    static const struct vcs_zcode_work_receipt_v1 zero;
    return !reused.ok && !hit && bytes == 0 &&
        strstr(reused.message, reason) != NULL &&
        memcmp(&receipt, &zero, sizeof(zero)) == 0;
}

static int store_case_exact_cache_replay_worker_authority(
    struct exact_cache_ctx *ctx)
{
    int failures = 0;
    struct db_build_receipt rows[2];
    struct db_build_worker worker, original;
    bool found = db_build_job_receipts(
            ctx->ndb, ctx->job->job_id, rows, 2) == 1 &&
        db_build_worker_find(ctx->ndb, rows[0].worker_id, &original);
    ZS_CHECK("exact cache: executing worker row loads for authority fixture",
             found);
    if (!found) return failures;
    ZS_CHECK("exact cache: executing worker revoked by the service",
             build_fabric_worker_revoke(
                 ctx->ndb, original.worker_id, 158).ok &&
             db_build_worker_find(ctx->ndb, original.worker_id, &worker) &&
             worker.revoked);
    ZS_CHECK("exact cache: revoked worker refuses replay by name",
             zs_cache_worker_authority_refused(
                 ctx, "historical replay worker revoked"));
    worker = original;
    worker.expires_at = 155;
    ZS_CHECK("exact cache: executing worker expires before replay",
             db_build_worker_save(ctx->ndb, &worker));
    ZS_CHECK("exact cache: expired worker refuses replay by name",
             zs_cache_worker_authority_refused(
                 ctx, "historical replay worker expired"));
    ZS_CHECK("exact cache: executing worker authority restores",
             db_build_worker_save(ctx->ndb, &original));
    bool hit = false;
    uint64_t bytes = 0;
    struct vcs_zcode_work_receipt_v1 receipt;
    struct zcl_result reused = build_fabric_cache_replay_receipt(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, 160,
        &hit, &receipt, &bytes);
    ZS_CHECK("exact cache: restored worker authority replays again",
             reused.ok && hit && bytes > 0);
    return failures;
}

static int store_case_exact_cache_missing_source_blob(
    struct exact_cache_ctx *ctx)
{
    int failures = 0;
    uint8_t source_root[32], *source_wire = NULL, *source_blob = NULL;
    size_t source_wire_len = 0, source_blob_len = 0;
    struct vcs_manifest source_manifest = {0};
    char source_blob_path[1400] = {0};
    bool source_fixture_ok =
        zcl_hex_decode_lower(ctx->job->source_cas_sha3, source_root, 32) &&
        vcs_object_load_raw(ctx->dd, source_root, &source_wire,
                            &source_wire_len) == 0 &&
        vcs_manifest_parse(source_wire, source_wire_len,
                           &source_manifest) &&
        source_manifest.count > 0 &&
        vcs_object_get(ctx->dd, source_manifest.entries[0].blob,
                       VCS_TAG_BLOB, &source_blob,
                       &source_blob_len) == 0 &&
        zs_addressed_path(ctx->dd, source_manifest.entries[0].blob,
                          source_blob_path, sizeof(source_blob_path));
    ZS_CHECK("exact cache: source closure blob resolves", source_fixture_ok);
    if (source_fixture_ok) {
        ZS_CHECK("exact cache: source closure missing-blob fixture removes",
                 unlink(source_blob_path) == 0);
        struct build_fabric_cache_report report;
        struct zcl_result restored = build_fabric_cache_restore(
            ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action,
            ctx->output, &report);
        ZS_CHECK("exact cache: missing source closure blob refuses restore",
                 !restored.ok &&
                 report.disposition == BUILD_FABRIC_CACHE_CORRUPT);
        uint8_t restored_blob_root[32];
        ZS_CHECK("exact cache: source closure blob restores exactly",
                 vcs_object_put(ctx->dd, source_blob, source_blob_len,
                                VCS_TAG_BLOB, restored_blob_root) &&
                 memcmp(restored_blob_root,
                        source_manifest.entries[0].blob,
                        sizeof(restored_blob_root)) == 0);
    }
    free(source_blob);
    free(source_wire);
    vcs_manifest_free(&source_manifest);
    return failures;
}

static int store_case_exact_cache_miss_and_repair(
    struct exact_cache_ctx *ctx, const uint8_t *object, size_t object_len)
{
    int failures = 0;
    struct db_build_receipt receipts[1];
    struct db_build_action unchanged;
    ZS_CHECK("exact cache: hit mints no receipt or lifecycle transition",
             db_build_job_receipts(ctx->ndb, ctx->job->job_id, receipts,
                                   1) == 1 &&
             db_build_action_find(ctx->ndb, ctx->action->action_id,
                                  &unchanged) &&
             strcmp(unchanged.state, "ACCEPTED") == 0 &&
             strcmp(unchanged.output_root_sha3,
                    ctx->action->output_root_sha3) == 0);

    struct db_build_action pending = *ctx->action;
    (void)snprintf(pending.state, sizeof(pending.state), "SNAPSHOTTED");
    pending.outcome[0] = '\0';
    pending.output_root_sha3[0] = '\0';
    ZS_CHECK("exact cache: unaccepted exact action is a miss",
             db_build_action_save(ctx->ndb, &pending));
    struct build_fabric_cache_report report;
    struct zcl_result restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, ctx->output,
        &report);
    ZS_CHECK("exact cache: miss returns without changing output",
             restored.ok && report.disposition == BUILD_FABRIC_CACHE_MISS &&
             zs_file_equals(ctx->output, object, object_len));
    ZS_CHECK("exact cache: accepted plan restores after miss",
             db_build_action_save(ctx->ndb, ctx->action));
    return failures;
}

static int store_case_exact_cache_wrong_carrier(
    struct exact_cache_ctx *ctx, const uint8_t *object, size_t object_len)
{
    int failures = 0;
    uint8_t other_action[32], wrong_root[32];
    memset(other_action, 0xa5, sizeof(other_action));
    ZS_CHECK("exact cache: mismatched action carrier stores",
             vcs_zcode_work_output_put(ctx->store, other_action, object,
                                       object_len, wrong_root) ==
                 VCS_ZCODE_WORK_OUTPUT_OK);
    struct db_build_action wrong_output = *ctx->action;
    zcl_hex_encode(wrong_root, 32, wrong_output.output_root_sha3);
    ZS_CHECK("exact cache: poisoned output reference persists for refusal",
             db_build_action_save(ctx->ndb, &wrong_output));
    struct build_fabric_cache_report report;
    struct zcl_result restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, ctx->output,
        &report);
    ZS_CHECK("exact cache: wrong action-bound carrier is corrupt",
             !restored.ok &&
             report.disposition == BUILD_FABRIC_CACHE_CORRUPT);
    ZS_CHECK("exact cache: accepted output reference repairs",
             db_build_action_save(ctx->ndb, ctx->action));
    return failures;
}

static int store_case_exact_cache_symlink_dest(struct exact_cache_ctx *ctx)
{
    int failures = 0;
#if !defined(_WIN32)
    (void)unlink(ctx->output);
    ZS_CHECK("exact cache: symlink destination fixture creates",
             symlink("/dev/null", ctx->output) == 0);
    struct build_fabric_cache_report report;
    struct zcl_result restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, ctx->output,
        &report);
    ZS_CHECK("exact cache: symlink destination refuses closed",
             !restored.ok &&
             report.disposition == BUILD_FABRIC_CACHE_CORRUPT);
    (void)unlink(ctx->output);
#else
    (void)ctx;
#endif
    return failures;
}

static int store_case_exact_cache_invalid_input_closure(
    struct exact_cache_ctx *ctx)
{
    int failures = 0;
    uint8_t input_root[32], *input_wire = NULL;
    size_t input_len = 0;
    char addressed[1400];
    ZS_CHECK("exact cache: input closure loads for corruption fixture",
             zcl_hex_decode_lower(ctx->action->input_root_sha3, input_root,
                                  32) &&
             vcs_object_load_raw(ctx->dd, input_root, &input_wire,
                                 &input_len) == 0 &&
             zs_addressed_path(ctx->dd, input_root, addressed,
                               sizeof(addressed)));
    FILE *poison = fopen(addressed, "wb");
    bool poison_written = poison && fwrite("bad", 1, 3, poison) == 3;
    if (poison) poison_written = fclose(poison) == 0 && poison_written;
    ZS_CHECK("exact cache: invalid action input fixture writes",
             poison_written);
    struct build_fabric_cache_report report;
    struct zcl_result restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, ctx->output,
        &report);
    ZS_CHECK("exact cache: invalid input closure refuses before restore",
             !restored.ok &&
             report.disposition == BUILD_FABRIC_CACHE_CORRUPT &&
             access(ctx->output, F_OK) != 0);
    bool repaired = false;
    ZS_CHECK("exact cache: input closure repairs from canonical bytes",
             vcs_object_put_addressed_repair(
                 ctx->dd, input_root, input_wire, input_len, &repaired) &&
             repaired);
    free(input_wire);
    return failures;
}

static int store_case_exact_cache_invalid_candidate(
    struct exact_cache_ctx *ctx)
{
    int failures = 0;
    uint8_t candidate_root[32];
    char addressed[1400];
    ZS_CHECK("exact cache: candidate closure address resolves",
             zcl_hex_decode_lower(ctx->action->candidate_root_sha3,
                                  candidate_root, 32) &&
             zs_addressed_path(ctx->dd, candidate_root, addressed,
                               sizeof(addressed)));
    FILE *poison = fopen(addressed, "wb");
    bool poison_written = poison && fwrite("bad", 1, 3, poison) == 3;
    if (poison)
        poison_written = fclose(poison) == 0 && poison_written;
    ZS_CHECK("exact cache: invalid candidate fixture writes",
             poison_written);
    struct build_fabric_cache_report report;
    struct zcl_result restored = build_fabric_cache_restore(
        ctx->ndb, ctx->dd, ctx->store, ctx->job, ctx->action, ctx->output,
        &report);
    ZS_CHECK("exact cache: invalid candidate refuses before restore",
             !restored.ok &&
             report.disposition == BUILD_FABRIC_CACHE_CORRUPT &&
             access(ctx->output, F_OK) != 0);
    return failures;
}

int t_store_exact_cache_restore(void)
{
    int failures = 0;
    char dd[1024], output[1200];
    struct vcs_package_store *store = zs_open(
        dd, sizeof(dd), "exact_cache_restore",
        VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    ZS_CHECK("exact cache: package store opens", store != NULL);
    if (!store) return failures + 1;
    struct node_db ndb = {0};
    ZS_CHECK("exact cache: ledger opens", node_db_open(&ndb, ":memory:"));
    ZS_CHECK("exact cache: ZVCS input store opens",
             vcs_object_store_init(dd));
    struct db_build_job job;
    struct db_build_action action;
    static const uint8_t object[] = {
        0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 62, 0, 'z', '2', '3', '\n'
    };
    struct exact_cache_ctx ctx = {
        .ndb = &ndb, .dd = dd, .store = store, .job = &job,
        .action = &action, .output = output,
    };

    uint8_t output_root[32];
    failures += store_case_exact_cache_setup(&ctx, object, sizeof(object),
                                              output_root);
    failures += store_case_exact_cache_accept_and_restore(
        &ctx, object, sizeof(object), output_root);
    failures += store_case_exact_cache_replay(&ctx, sizeof(object));
    failures += store_case_exact_cache_replay_tampered_receipt(&ctx);
    failures += store_case_exact_cache_replay_worker_authority(&ctx);
    failures += store_case_exact_cache_stable_identity(&ctx);
    failures += store_case_exact_cache_missing_source_blob(&ctx);
    failures += store_case_exact_cache_miss_and_repair(&ctx, object,
                                                        sizeof(object));
    failures += store_case_exact_cache_wrong_carrier(&ctx, object,
                                                      sizeof(object));
    failures += store_case_exact_cache_symlink_dest(&ctx);
    failures += store_case_exact_cache_invalid_input_closure(&ctx);
    failures += store_case_exact_cache_invalid_candidate(&ctx);

    node_db_close(&ndb);
    vcs_package_store_close(store);
    test_rm_rf_recursive(dd);
    return failures;
}

struct store_pq_fixture {
    struct zcode_work_output_pq r;
    uint8_t pk[48], sk[96];
    uint8_t wire[ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES + 1];
    size_t len;
};

static bool store_pq_init(struct store_pq_fixture *f)
{
    uint8_t seed[72];
    memset(seed, 23, sizeof seed);
    bool ok = zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S,
        seed, sizeof seed, f->pk, sizeof f->pk, f->sk, sizeof f->sk) ==
        ZCL_SLHDSA_OK;
    memory_cleanse(seed, sizeof seed);
    memset(&f->r, 0, sizeof f->r);
    memset(f->r.task_root, 1, 32); memset(f->r.input_root, 2, 32);
    memset(f->r.output_root, 3, 32); memset(f->r.log_root, 4, 32);
    memcpy(f->r.worker_pk, f->pk, 48);
    f->r.completed_at_unix = UINT64_C(0x0807060504030201);
    f->r.output_flags = ZCODE_WORK_OUTPUT_PQ_FLAGS_KNOWN;
    memcpy(f->r.target_triple, "x86_64-unknown-linux-gnu",
           sizeof "x86_64-unknown-linux-gnu");
    return ok;
}

static int store_pq_tamper(struct store_pq_fixture *f)
{
    int failures = 0;
    static const size_t offsets[] = {0, 4, 6, 8, 40, 72, 104, 136,
        184, 192, 196, 200, 263, 264, ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES - 1};
    struct zcode_work_output_pq out, saved;
    memset(&saved, 0xa5, sizeof saved);
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        out = saved;
        f->wire[offsets[i]] ^= 1;
        ZS_CHECK("PQ work: every field and signature tamper fails untouched",
            !zcode_work_output_pq_verify(f->wire, f->len, NULL, &out) &&
            !memcmp(&out, &saved, sizeof out));
        f->wire[offsets[i]] ^= 1;
    }
    bool truncations_untouched = true;
    for (size_t i = 0; i < f->len; ++i) {
        out = saved;
        if (zcode_work_output_pq_verify(f->wire, i, NULL, &out) ||
            memcmp(&out, &saved, sizeof out)) truncations_untouched = false;
    }
    ZS_CHECK("PQ work: every truncation fails untouched", truncations_untouched);
    ZS_CHECK("PQ work: trailing byte refused",
        !zcode_work_output_pq_verify(f->wire, f->len + 1, NULL, &out));
    uint8_t pin[48]; memcpy(pin, f->pk, 48); pin[0] ^= 1;
    ZS_CHECK("PQ work: wrong worker pin refused",
        !zcode_work_output_pq_verify(f->wire, f->len, pin, &out));
    size_t sl = 0;
    bool signed_wrong_domain = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.zcode.work_output.pq.v2", f->wire, ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
        f->sk, 96, f->wire + ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
        ZCODE_WORK_OUTPUT_PQ_SIGNATURE_BYTES, &sl);
    ZS_CHECK("PQ work: other domain signature refused", signed_wrong_domain &&
        !zcode_work_output_pq_verify(f->wire, f->len, NULL, &out));
    return failures;
}

static void store_pq_invalidate(struct zcode_work_output_pq *r, size_t which)
{
    switch (which) {
    case 0: memset(r->task_root, 0, 32); break;
    case 1: memset(r->input_root, 0, 32); break;
    case 2: memset(r->output_root, 0, 32); break;
    case 3: memset(r->log_root, 0, 32); break;
    case 4: memset(r->worker_pk, 0, 48); break;
    case 5: r->output_flags = 8; break;
    case 6: memset(r->target_triple, 'a', 64); break;
    case 7: r->target_triple[63] = 'a'; break;
    case 8: r->target_triple[0] = 'A'; break;
    case 9: r->target_triple[0] = '-'; break;
    default: memcpy(r->target_triple, "a--b", 5); break;
    }
}

static int store_pq_invalid(struct store_pq_fixture *f)
{
    int failures = 0;
    uint8_t out[ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES], saved[sizeof out];
    memset(saved, 0xa5, sizeof saved);
    for (size_t i = 0; i < 11; ++i) {
        struct zcode_work_output_pq r = f->r;
        store_pq_invalidate(&r, i);
        memcpy(out, saved, sizeof out); size_t len = 999;
        ZS_CHECK("PQ work: invalid record sign fails untouched",
            !zcode_work_output_pq_sign(&r, f->pk, f->sk, out, sizeof out, &len) &&
            len == 999 && !memcmp(out, saved, sizeof out));
    }
    uint8_t bad_sk[96]; memcpy(bad_sk, f->sk, 96);
    bad_sk[48] ^= 1; size_t len = 999;
    ZS_CHECK("PQ work: secret public binding refused",
        !zcode_work_output_pq_sign(&f->r, f->pk, bad_sk, out, sizeof out, &len));
    memcpy(bad_sk, f->sk, 96); bad_sk[0] ^= 1;
    memcpy(out, saved, sizeof out);
    ZS_CHECK("PQ work: corrupt signing seed self-verification fails untouched",
        !zcode_work_output_pq_sign(&f->r, f->pk, bad_sk, out, sizeof out, &len) &&
        len == 999 && !memcmp(out, saved, sizeof out));
    memory_cleanse(bad_sk, sizeof bad_sk);
    ZS_CHECK("PQ work: short output refused untouched",
        !zcode_work_output_pq_sign(&f->r, f->pk, f->sk, out, sizeof out - 1, &len) &&
        len == 999 && !memcmp(out, saved, sizeof out));
    struct zcode_work_output_pq wrong_worker = f->r;
    wrong_worker.worker_pk[0] ^= 1;
    ZS_CHECK("PQ work: nonzero worker and signing key mismatch refused",
        !zcode_work_output_pq_sign(&wrong_worker, f->pk, f->sk,
            out, sizeof out, &len) && len == 999 && !memcmp(out, saved, sizeof out));
    return failures;
}

union store_pq_span {
    max_align_t align;
    uint8_t bytes[ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES + 512];
};

static int store_pq_aliases(struct store_pq_fixture *f)
{
    int failures = 0;
    union store_pq_span spans[5], saved[5];
    memset(spans, 0xa5, sizeof spans);
    memcpy(spans[0].bytes, &f->r, sizeof f->r);
    memcpy(spans[1].bytes, f->pk, 48);
    memcpy(spans[2].bytes, f->sk, 96);
    memcpy(saved, spans, sizeof saved);
    for (size_t i = 0; i < 5; ++i) {
        for (size_t j = i + 1; j < 5; ++j) {
            void *p[] = {spans[0].bytes, spans[1].bytes, spans[2].bytes,
                         spans[3].bytes, spans[4].bytes};
            p[j] = p[i];
            ZS_CHECK("PQ work: all ten sign span aliases fail untouched",
                !zcode_work_output_pq_sign(p[0], p[1], p[2], p[3],
                    sizeof spans[3], p[4]) && !memcmp(spans, saved, sizeof spans));
        }
    }
    const uint8_t *tail = spans[3].bytes + ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES + 8;
    ZS_CHECK("PQ work: spare output capacity aliases input",
        !zcode_work_output_pq_sign(&f->r, tail, f->sk, spans[3].bytes,
            sizeof spans[3], (size_t *)spans[4].bytes) &&
        !memcmp(spans, saved, sizeof spans));
    memory_cleanse(spans, sizeof spans);
    memory_cleanse(saved, sizeof saved);
    return failures;
}

static int store_pq_verify_aliases(struct store_pq_fixture *f)
{
    int failures = 0;
    union store_pq_span spans[3], saved[3];
    memset(spans, 0xa5, sizeof spans);
    memcpy(spans[0].bytes, f->wire, f->len);
    memcpy(spans[1].bytes, f->pk, 48);
    memcpy(saved, spans, sizeof saved);
    for (size_t i = 0; i < 3; ++i) {
        for (size_t j = i + 1; j < 3; ++j) {
            void *p[] = {spans[0].bytes, spans[1].bytes, spans[2].bytes};
            p[j] = p[i];
            ZS_CHECK("PQ work: all verify aliases fail untouched",
                !zcode_work_output_pq_verify(p[0], f->len, p[1], p[2]) &&
                !memcmp(spans, saved, sizeof spans));
        }
    }
    return failures;
}

static int store_pq_nulls(struct store_pq_fixture *f)
{
    int failures = 0;
    union store_pq_span out;
    size_t len = 999;
    for (size_t i = 0; i < 5; ++i) {
        const void *p[] = {&f->r, f->pk, f->sk, out.bytes, &len};
        p[i] = NULL;
        ZS_CHECK("PQ work: missing sign span refused",
            !zcode_work_output_pq_sign(p[0], p[1], p[2], (uint8_t *)p[3],
                sizeof out, (size_t *)p[4]) && len == 999);
    }
    ZS_CHECK("PQ work: missing verify wire refused",
        !zcode_work_output_pq_verify(NULL, f->len, NULL, (void *)out.bytes));
    ZS_CHECK("PQ work: missing verify result refused",
        !zcode_work_output_pq_verify(f->wire, f->len, NULL, NULL));
    ZS_CHECK("PQ work: missing matching record refused",
        !zcode_work_output_pq_matches_task(NULL, f->r.task_root, f->r.input_root));
    ZS_CHECK("PQ work: missing matching task refused",
        !zcode_work_output_pq_matches_task(&f->r, NULL, f->r.input_root));
    ZS_CHECK("PQ work: missing matching input refused",
        !zcode_work_output_pq_matches_task(&f->r, f->r.task_root, NULL));
    return failures;
}

static int store_pq_signed_invalid(struct store_pq_fixture *f);
static int store_pq_failed_exit(struct store_pq_fixture *f);

static int store_work_output_pq(void)
{
    int failures = 0;
    struct store_pq_fixture f = {0};
    bool ok = store_pq_init(&f);
    ZS_CHECK("PQ work: deterministic fixture generates", ok);
    if (ok) ok = zcode_work_output_pq_sign(&f.r, f.pk, f.sk,
        f.wire, sizeof f.wire, &f.len);
    ZS_CHECK("PQ work: sign exact fixed wire", ok &&
        f.len == ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES);
    if (ok) {
        struct zcode_work_output_pq out;
        ZS_CHECK("PQ work: optional and exact pin verify canonical record",
            zcode_work_output_pq_verify(f.wire, f.len, NULL, &out) &&
            !memcmp(&out, &f.r, sizeof out) &&
            zcode_work_output_pq_verify(f.wire, f.len, f.pk, &out));
        static const uint8_t time_le[] = {1,2,3,4,5,6,7,8};
        ZS_CHECK("PQ work: fixed magic version algorithm and LE timestamp",
            !memcmp(f.wire, "ZWOP\1\0\1\0", 8) &&
            !memcmp(f.wire + 184, time_le, 8));
        ZS_CHECK("PQ work: exact task roots match success",
            zcode_work_output_pq_matches_task(&out, f.r.task_root, f.r.input_root));
        ZS_CHECK("PQ work: wrong task and input fail",
            !zcode_work_output_pq_matches_task(&out, f.r.input_root, f.r.input_root) &&
            !zcode_work_output_pq_matches_task(&out, f.r.task_root, f.r.task_root));
        failures += store_pq_verify_aliases(&f);
        failures += store_pq_nulls(&f);
        failures += store_pq_aliases(&f);
        failures += store_pq_invalid(&f);
        failures += store_pq_signed_invalid(&f);
        failures += store_pq_tamper(&f);
        failures += store_pq_failed_exit(&f);
    }
    memory_cleanse(&f, sizeof f);
    return failures;
}

static void store_pq_bad_payload(uint8_t *wire, size_t which)
{
    if (which < 4) { memset(wire + 8 + 32 * which, 0, 32); return; }
    switch (which) {
    case 4: memset(wire + 136, 0, 48); break;
    case 5: zcl_write_u32_le(wire + 196, 8); break;
    case 6: wire[263] = 1; break;
    case 7: wire[200] = 'A'; break;
    default: memset(wire + 200, 'a', 64); break;
    }
}

static int store_pq_signed_invalid(struct store_pq_fixture *f)
{
    int failures = 0;
    uint8_t wire[ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES];
    struct zcode_work_output_pq out, saved;
    memset(&saved, 0xa5, sizeof saved);
    for (size_t i = 0; i < 9; ++i) {
        memcpy(wire, f->wire, sizeof wire); store_pq_bad_payload(wire, i);
        size_t sl = 0;
        bool signed_ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
            ZCODE_WORK_OUTPUT_PQ_DOMAIN, wire, ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
            f->sk, 96, wire + ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES,
            ZCODE_WORK_OUTPUT_PQ_SIGNATURE_BYTES, &sl);
        out = saved;
        ZS_CHECK("PQ work: valid signatures cannot admit malformed records",
            signed_ok && !zcode_work_output_pq_verify(wire, sizeof wire, NULL, &out) &&
            !memcmp(&out, &saved, sizeof out));
    }
    return failures;
}

static int store_pq_failed_exit(struct store_pq_fixture *f)
{
    int failures = 0;
    struct zcode_work_output_pq out;
    memset(f->r.output_root, 0, 32);
    for (int32_t exit_code = -23; exit_code <= 23; exit_code += 46) {
        f->r.exit_code = exit_code;
        ZS_CHECK("PQ work: either failed exit can omit output root",
            zcode_work_output_pq_sign(&f->r, f->pk, f->sk, f->wire,
                sizeof f->wire, &f->len) &&
            zcode_work_output_pq_verify(f->wire, f->len, f->pk, &out) &&
            out.exit_code == exit_code &&
            zcl_read_u32_le(f->wire + 192) == (uint32_t)exit_code &&
            !zcode_work_output_pq_matches_task(&out, f->r.task_root, f->r.input_root));
    }
    return failures;
}
