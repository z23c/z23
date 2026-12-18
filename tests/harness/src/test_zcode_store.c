/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_zcode_store — the local ZCODE package store gate
 * (contexts/commons/modules/vcs/package_store.*).
 *
 * Coverage:
 *   1. Flags (-packagehost default off, -packagequota default 10 GiB),
 *      layout creation, result/pool strings.
 *   2. Manifest admission: valid, idempotent re-put, 64 MiB cap, quota
 *      feasibility, and rejection of traversal paths / symlink modes /
 *      garbage wires (the store only ever writes hash-named files, but a
 *      hostile manifest must never be admitted at all).
 *   3. Chunk flow: wrong package, wrong coordinates, hash mismatch,
 *      verify-before-store, completion commit sweep, get round-trip.
 *   4. Dedup: shared chunk stored once, per-package accounting, shared
 *      chunk survives eviction of the other package.
 *   5. Crash recovery: resumable staging, temp sweep, orphan GC,
 *      commit-at-open sweep, completion rebuilt from the CAS, and a corrupt
 *      local CAS object quarantined on read then repaired by a verified put.
 *   6. Quota: staging pool exhaustion (in-flight work preserved),
 *      deterministic HOT (LRU) and RARE (replicas desc) eviction,
 *      pins never evicted + pins budget, pre-existing pin markers.
 *   7. Release envelope storage through the acceptance layer.
 *   8. dump_state_json: disabled shape, enabled totals, key drilldown.
 *      Swarm engine dumpstate (`zcode_swarm`): hosting-off shape, injected
 *      engine peer rows, dumpstate registry key. Receipt dumpstate
 *      (`zcode_swarm_receipts`): hosting-off shape, open-session peer
 *      rows, dumpstate registry key.
 *   9. Blob surface (vcs/blob_store.h): the FROZEN golden root vector,
 *      root purity across independent constructions, length commitment,
 *      put/get round-trip, idempotent re-put, the size ceiling refused by
 *      name with nothing stored, absent-root and small-buffer failures,
 *      and a CAS object corrupted on disk failing verification on read.
 *
 * Stores open on ./test-tmp dirs with explicit quotas; the only global
 * state touched (args + datadir, for the enabled-dump case) is restored
 * before the group returns. */

#include "test/test_core.h"

#include "models/build_fabric.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "services/build_fabric_cache.h"
#include "services/build_fabric_service.h"
#include "vcs/build_action.h"
#include "vcs/build_execution_observation.h"
#include "vcs/package_store.h"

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
#include "base/safe_alloc.h"
#include "chain/chainparams.h"
#include "core/uint256.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "keys/key.h"
#include "keys/key_io.h"
#include "keys/pubkey.h"
#include "util/util.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <sys/wait.h>
#endif
#include <unistd.h>

#include "vcs/package_content.h"
#include "test/test_zcode_store_priv.h"

void zs_hex32(const uint8_t in[32], char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i]     = hexd[(in[i] >> 4) & 0xf];
        out[2 * i + 1] = hexd[in[i] & 0xf];
    }
    out[64] = '\0';
}

/* A package of `count` single-chunk files; file i is paths[i] of lens[i]
 * bytes, content byte j = (uint8_t)(seed + i * 7 + j). */
bool zs_make_package(struct zs_pkg *p, size_t count,
                            const char *const paths[], const size_t lens[],
                            uint8_t seed)
{
    memset(p, 0, sizeof(*p));
    if (count > ZS_MAX_FILES)
        return false;
    vcs_package_manifest_init(&p->manifest);
    for (size_t i = 0; i < count; i++) {
        if (lens[i] == 0 || lens[i] > ZS_MAX_FILE)
            return false;
        for (size_t j = 0; j < lens[i]; j++)
            p->contents[i][j] = (uint8_t)(seed + i * 7u + j);
        p->lens[i] = lens[i];
        snprintf(p->paths[i], sizeof(p->paths[i]), "%s", paths[i]);
        uint8_t hash[32];
        if (!vcs_package_chunk_hash(p->contents[i], lens[i], hash))
            return false;
        if (!vcs_package_manifest_add(&p->manifest, paths[i],
                                      VCS_PACKAGE_MODE_FILE, lens[i], hash,
                                      1))
            return false;
    }
    p->count = count;
    if (!vcs_package_manifest_serialize(&p->manifest, &p->wire,
                                        &p->wire_len))
        return false;
    if (!vcs_package_manifest_root(&p->manifest, p->root))
        return false;
    zs_hex32(p->root, p->root_hex);
    return true;
}

void zs_free_package(struct zs_pkg *p)
{
    vcs_package_manifest_free(&p->manifest);
    free(p->wire);
    p->wire = NULL;
}

/* Hand-encode a one-file manifest wire with caller-chosen path and mode —
 * the only way to get a traversal path or a symlink mode past the
 * builder, which is exactly what the store must reject. */
size_t zs_raw_wire(uint8_t *out, const char *path, uint32_t mode)
{
    size_t n = 0;
    memcpy(out + n, "ZCLPKG\r\n", 8); n += 8;
    out[n++] = 1; out[n++] = 0;                 /* version */
    out[n++] = 0; out[n++] = 0; out[n++] = 16; out[n++] = 0; /* 1 MiB */
    out[n++] = 1; out[n++] = 0; out[n++] = 0; out[n++] = 0;  /* 1 file */
    size_t plen = strlen(path);
    out[n++] = (uint8_t)plen; out[n++] = (uint8_t)(plen >> 8);
    memcpy(out + n, path, plen); n += plen;
    for (int b = 0; b < 4; b++) out[n++] = (uint8_t)(mode >> (8 * b));
    out[n++] = 1; for (int b = 1; b < 8; b++) out[n++] = 0;  /* size 1 */
    out[n++] = 1; out[n++] = 0; out[n++] = 0; out[n++] = 0;  /* 1 chunk */
    memset(out + n, 0xaa, 32); n += 32;
    return n;
}

bool zs_path_exists(const char *path)
{
    return access(path, F_OK) == 0;
}

void zs_store_path(char *out, size_t n, const char *datadir,
                          const char *suffix)
{
    snprintf(out, n, "%s/zcode/%s", datadir, suffix);
}

/* Put every chunk of every file of p. Stops at the first non-OK. The
 * manifest sorts files by path, so contents are matched back by name. */
enum vcs_package_store_result zs_put_all(
    struct vcs_package_store *store, const struct zs_pkg *p)
{
    for (size_t i = 0; i < p->count; i++) {
        const char *path = p->manifest.files[i].path;
        size_t at = p->count;
        for (size_t j = 0; j < p->count; j++)
            if (strcmp(p->paths[j], path) == 0)
                at = j;
        if (at == p->count)
            return VCS_PACKAGE_STORE_ERR_CHUNK_COORD;
        enum vcs_package_store_result r = vcs_package_store_put_chunk(
            store, p->root, path, 0, p->contents[at], p->lens[at]);
        if (r != VCS_PACKAGE_STORE_OK)
            return r;
    }
    return VCS_PACKAGE_STORE_OK;
}

struct vcs_package_store *zs_open(char *datadir, size_t n,
                                         const char *tag, uint64_t quota)
{
    test_make_tmpdir(datadir, n, "zcode_store", tag);
    return vcs_package_store_open(datadir, quota);
}

static bool zs_presence_status(struct vcs_package_store *s, const uint8_t root[32],
                               size_t total, size_t present, uint64_t bytes)
{
    struct vcs_package_store_status st;
    return vcs_package_store_package_status(s, root, &st) &&
           st.total_chunks == total && st.present_chunks == present &&
           st.present_bytes == bytes && st.complete == (present == total);
}

static bool zs_presence_stage(struct vcs_package_store *s,
                              const struct vcs_package_manifest *manifest,
                              uint8_t root[32])
{
    uint8_t *wire = NULL;
    size_t len = 0;
    bool ok = vcs_package_manifest_serialize(manifest, &wire, &len) &&
              vcs_package_store_put_manifest(s, wire, len, root) == VCS_PACKAGE_STORE_OK;
    free(wire);
    return ok;
}

/* The subset references the first chunk twice and the last once. Only
 * writes to the larger package supply its bytes. */
static bool zs_presence_subset(struct vcs_package_store *s, const struct zs_pkg *p,
                               uint8_t subset[32])
{
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    uint8_t empty[32];
    size_t last = p->count - 1u;
    bool ok = vcs_package_content_add_file(&m, "empty", VCS_PACKAGE_MODE_FILE,
                                            NULL, 0) &&
              zs_presence_stage(s, &m, empty) && zs_presence_status(s, empty, 0, 0, 0) &&
              vcs_package_content_add_file(&m, "first", VCS_PACKAGE_MODE_FILE,
                                            p->contents[0], p->lens[0]) &&
              vcs_package_content_add_file(&m, "copy", VCS_PACKAGE_MODE_FILE,
                                            p->contents[0], p->lens[0]) &&
              vcs_package_content_add_file(&m, "last", VCS_PACKAGE_MODE_FILE,
                                            p->contents[last], p->lens[last]) &&
              zs_presence_stage(s, &m, subset);
    vcs_package_manifest_free(&m);
    return ok;
}

/* Derive the oracle from the written prefix in fixture order, independent
 * of the hash order, the CAS index and the store's presence probes. */
static bool zs_presence_prefix(struct vcs_package_store *s, const struct zs_pkg *p,
                               const uint8_t subset[32], size_t written)
{
    uint64_t bytes = 0;
    for (size_t i = 0; i < written; i++)
        bytes += p->lens[i];
    bool full = written == p->count;
    size_t shared_chunks = full ? 2u : (written ? 1u : 0u);
    uint64_t shared = written ? p->lens[0] : 0;
    if (full) shared += p->lens[p->count - 1u];
    uint64_t charged = bytes + shared;
    return zs_presence_status(s, p->root, p->count, written, bytes) &&
           zs_presence_status(s, subset, 2, shared_chunks, shared) &&
           vcs_package_store_pool_usage(s, VCS_PACKAGE_STORE_POOL_STAGING) ==
               (full ? 0 : charged) &&
           vcs_package_store_pool_usage(s, VCS_PACKAGE_STORE_POOL_RARE) ==
               (full ? charged : 0);
}

static int t_store_presence_intersection(void)
{
    int failures = 0;
    char dir[256];
    struct vcs_package_store *s = zs_open(dir, sizeof(dir), "presence", 1000000u);
    ZS_CHECK("presence: isolated store opens", s != NULL);
    if (!s) return failures;
    const char *paths[] = {"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"};
    const size_t lens[] = {3, 5, 11, 21, 34, 35, 55, 64, 99, 101, 133, 192};
    struct zs_pkg p = {0};
    uint8_t subset[32];
    bool ok = zs_make_package(&p, sizeof(lens) / sizeof(lens[0]), paths, lens, 17) &&
              vcs_package_store_put_manifest(s, p.wire, p.wire_len, NULL) ==
                  VCS_PACKAGE_STORE_OK &&
              zs_presence_subset(s, &p, subset) && zs_presence_prefix(s, &p, subset, 0);
    ZS_CHECK("presence: empty file and empty CAS", ok);
    for (size_t i = 0; ok && i < p.count; i++) {
        ok = vcs_package_store_put_chunk(s, p.root, p.paths[i], 0, p.contents[i],
                                         p.lens[i]) == VCS_PACKAGE_STORE_OK &&
             zs_presence_prefix(s, &p, subset, i + 1u);
        if (!ok) printf("  presence mismatch after %zu chunks\n", i + 1u);
    }
    ZS_CHECK("presence: shared and duplicate charges across dense and sparse sets", ok);
    vcs_package_store_close(s);
    s = ok ? vcs_package_store_open(dir, 1000000u) : NULL;
    ZS_CHECK("presence: both completed sets survive reopen",
             s && zs_presence_prefix(s, &p, subset, p.count));
    if (s) vcs_package_store_close(s);
    zs_free_package(&p);
    test_rm_rf_recursive(dir);
    return failures;
}

/* ── release fixture (acceptance-layer consumption) ───────────────── */

bool zs_keypair(uint8_t seed, struct privkey *sk, struct pubkey *pk)
{
    memset(sk->vch, seed, 32);
    sk->fValid = true;
    sk->fCompressed = true;
    return privkey_get_pubkey(sk, pk) &&
           pk->size == COMPRESSED_PUBLIC_KEY_SIZE;
}

bool zs_sign(struct vcs_package_release *r, struct privkey *sk)
{
    uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES];
    if (vcs_package_release_id(r, id) != VCS_PACKAGE_RELEASE_OK)
        return false;
    struct uint256 hash;
    memcpy(hash.data, id, 32);
    unsigned char compact[COMPACT_SIGNATURE_SIZE];
    if (!privkey_sign_compact(sk, &hash, compact))
        return false;
    memcpy(r->signature, compact + 1, VCS_PACKAGE_RELEASE_SIGNATURE_BYTES);
    return true;
}

bool zs_t1(char *out, size_t out_size)
{
    const struct chain_params *params = chain_params_get();
    if (!params)
        return false;
    size_t pk_len = 0, sc_len = 0;
    const unsigned char *pk =
        chain_params_base58_prefix(params, B58_PUBKEY_ADDRESS, &pk_len);
    const unsigned char *sc =
        chain_params_base58_prefix(params, B58_SCRIPT_ADDRESS, &sc_len);
    struct tx_destination dest;
    dest.type = DEST_KEY_ID;
    memset(dest.id.key.id.data, 0x44, 20);
    return encode_destination(&dest, pk, pk_len, sc, sc_len, out, out_size);
}

bool zs_release(struct vcs_package_release *r, uint8_t seed,
                       uint64_t sequence, const char *name)
{
    memset(r, 0, sizeof(*r));
    struct privkey sk;
    struct pubkey pk;
    if (!zs_keypair(seed, &sk, &pk))
        return false;
    r->schema_version = VCS_PACKAGE_RELEASE_VERSION;
    snprintf(r->name, sizeof(r->name), "%s", name);
    snprintf(r->semver, sizeof(r->semver), "1.0.0");
    for (int i = 0; i < 32; i++) {
        r->package_root[i] = (uint8_t)(0x10 + i);
        r->recipe_root[i]  = (uint8_t)(0x50 + i);
    }
    memcpy(r->publisher_pubkey, pk.vch, COMPRESSED_PUBLIC_KEY_SIZE);
    r->publisher_sequence = sequence;
    if (!zs_t1(r->reward_address, sizeof(r->reward_address)))
        return false;
    snprintf(r->license, sizeof(r->license), "MIT");
    if (!vcs_package_accept_chain_id(r->chain_id, sizeof(r->chain_id)))
        return false;
    return zs_sign(r, &sk);
}

/* ── 11: dump_state_json ──────────────────────────────────────────── */
static int store_case_dump_disabled(void)
{
    int failures = 0;
    struct json_value v;
    json_init(&v);
    ZS_CHECK("dump: disabled store reports enabled=false",
             vcs_package_store_dump_state_json(&v, NULL) &&
             json_get(&v, "enabled") &&
             !json_get_bool(json_get(&v, "enabled")));
    json_free(&v);
    return failures;
}

static int store_case_dump_enable_and_open(const char *dd)
{
    int failures = 0;
    ZS_CHECK("dump: hosting flag now on",
             vcs_package_store_hosting_enabled() &&
             vcs_package_store_quota_bytes() == 1000000u);
    ZS_CHECK("dump: global store opens",
             vcs_package_store_open_global() &&
             vcs_package_store_global() != NULL);

    /* A command handed a datadir has to decide whether the resident store
     * already covers it: publishing through a second handle over the same
     * directory writes correct bytes into a store the running node's serving
     * engine never hears about. The answer is this exact string, so it is
     * asserted here rather than guessed at each call site. */
    char expect_root[512];
    (void)snprintf(expect_root, sizeof(expect_root), "%s/zcode", dd);
    ZS_CHECK("dump: the store names the directory it owns",
             vcs_package_store_root_dir(vcs_package_store_global()) != NULL &&
             strcmp(vcs_package_store_root_dir(vcs_package_store_global()),
                    expect_root) == 0);
    ZS_CHECK("dump: no store owns no directory",
             vcs_package_store_root_dir(NULL) == NULL);
    return failures;
}

static int store_case_dump_package_totals(struct vcs_package_store *s,
                                           struct zs_pkg *p)
{
    int failures = 0;
    const char *paths[] = { "dump.txt" };
    const size_t lens[] = { 64 };
    ZS_CHECK("dump: fixture builds", zs_make_package(p, 1, paths, lens,
                                                     0xbb));
    ZS_CHECK("dump: package admitted + complete",
             vcs_package_store_put_manifest(s, p->wire, p->wire_len, NULL) ==
                 VCS_PACKAGE_STORE_OK &&
             zs_put_all(s, p) == VCS_PACKAGE_STORE_OK);

    struct json_value v;
    json_init(&v);
    bool ok = vcs_package_store_dump_state_json(&v, NULL);
    ZS_CHECK("dump: enabled store reports totals",
             ok && json_get(&v, "enabled") &&
             json_get_bool(json_get(&v, "enabled")) &&
             json_get_int(json_get(&v, "quota_bytes")) == 1000000 &&
             json_get_int(json_get(&v, "tracked_packages")) == 1 &&
             json_get_int(json_get(&v, "pins_budget_bytes")) == 200000 &&
             json_get_int(json_get(&v, "rare_usage_bytes")) == 64 &&
             json_get_int(json_get(&v, "cas_chunks")) == 1);
    json_free(&v);
    return failures;
}

static int store_case_dump_release_publication(struct vcs_package_store *s)
{
    int failures = 0;
    /* Slice 3 publication state: a persisted release is counted and the
     * last acceptance outcome is reported. */
    chain_params_select(CHAIN_MAIN);
    struct vcs_package_release r;
    ZS_CHECK("dump: release fixture signs",
             zs_release(&r, 0x22, 1u, "rhett/dump-pkg"));
    enum vcs_package_accept_result ar = VCS_PACKAGE_ACCEPT_ERR_NULL;
    ZS_CHECK("dump: release admitted",
             vcs_package_store_put_release(s, &r, &ar) ==
                 VCS_PACKAGE_STORE_OK && ar == VCS_PACKAGE_ACCEPT_OK);
    struct json_value v;
    json_init(&v);
    bool ok = vcs_package_store_dump_state_json(&v, NULL);
    ZS_CHECK("dump: publication state reported",
             ok &&
             json_get_int(json_get(&v, "releases_total")) == 1 &&
             json_get_str(json_get(&v, "last_release_accept")) &&
             strcmp(json_get_str(json_get(&v, "last_release_accept")),
                    "accepted") == 0 &&
             json_get(&v, "last_release_id") != NULL);
    json_free(&v);
    return failures;
}

static int store_case_dump_key_drilldown(const char *root_hex)
{
    int failures = 0;
    struct json_value v;
    json_init(&v);
    bool ok = vcs_package_store_dump_state_json(&v, root_hex);
    ZS_CHECK("dump: package-root key drills down",
             ok && json_get(&v, "complete") &&
             json_get_bool(json_get(&v, "complete")) &&
             json_get_int(json_get(&v, "present_bytes")) == 64);
    json_free(&v);

    json_init(&v);
    ok = vcs_package_store_dump_state_json(&v, "not-a-root");
    ZS_CHECK("dump: bad key names the error",
             ok && json_get(&v, "error") != NULL);
    json_free(&v);
    return failures;
}

static int t_store_dump_state(void)
{
    int failures = 0;
    failures += store_case_dump_disabled();

    /* Enabled global store via the real flag + datadir path. */
    const char *argv[] = { "z23-test", "-packagehost=1",
                           "-packagequota=1000000" };
    ParseParameters(3, argv);
    char dd[256];
    test_make_tmpdir(dd, sizeof(dd), "zcode_store", "dump");
    SetDataDir(dd);
    failures += store_case_dump_enable_and_open(dd);

    struct zs_pkg p;
    struct vcs_package_store *s = vcs_package_store_global();
    failures += store_case_dump_package_totals(s, &p);
    failures += store_case_dump_release_publication(s);
    failures += store_case_dump_key_drilldown(p.root_hex);

    vcs_package_store_close_global();
    ZS_CHECK("dump: global closed", vcs_package_store_global() == NULL);

    /* Restore global flags/datadir for the rest of the process. */
    const char *reset_argv[] = { "z23-test" };
    ParseParameters(1, reset_argv);
    SetDataDir("");
    zs_free_package(&p);
    test_rm_rf_recursive(dd);
    return failures;
}

/* ── 12: swarm engine dump_state_json ─────────────────────────────── */
static int store_case_swarm_dump_unwired_shape(struct json_value *v)
{
    int failures = 0;
    ZS_CHECK("swarm dump: unwired engine reports present=false",
             vcs_package_swarm_status_dump_state_json(v, NULL) &&
             json_get(v, "enabled") &&
             !json_get_bool(json_get(v, "enabled")) &&
             json_get(v, "present") &&
             !json_get_bool(json_get(v, "present")) &&
             json_get_int(json_get(v, "peer_count")) == 0 &&
             json_get_int(json_get(v, "active_downloads")) == 0 &&
             json_get_int(json_get(v, "advertised_count")) == 0 &&
             json_get(v, "peers") &&
             json_get(v, "peers")->type == JSON_ARR &&
             json_size(json_get(v, "peers")) == 0 &&
             json_get(v, "advertised") &&
             json_get(v, "advertised")->type == JSON_ARR &&
             json_size(json_get(v, "advertised")) == 0);
    return failures;
}

static int store_case_swarm_dump_unwired(void)
{
    int failures = 0;
    struct json_value v;
    json_init(&v);
    failures += store_case_swarm_dump_unwired_shape(&v);
    char rendered[2048];
    size_t rendered_len = json_write(&v, rendered, sizeof(rendered));
    ZS_CHECK("swarm dump: hosting-off snapshot leaks no paths or keys",
             rendered_len < sizeof(rendered) &&
             strstr(rendered, "datadir") == NULL &&
             strstr(rendered, "wallet") == NULL &&
             strstr(rendered, "/home/") == NULL &&
             strstr(rendered, "secret") == NULL);
    json_free(&v);
    return failures;
}

static int store_case_swarm_dump_rpc_integration(void)
{
    int failures = 0;
    struct json_value params;
    json_init(&params);
    json_set_array(&params);
    struct json_value sub;
    json_init(&sub);
    json_set_str(&sub, "zcode_swarm");
    bool dumpstate_ok = json_push_back(&params, &sub);
    json_free(&sub);
    struct json_value result;
    json_init(&result);
    dumpstate_ok = dumpstate_ok &&
                   diag_rpc_dumpstate(&params, false, &result);
    const struct json_value *state = json_get(&result, "state");
    const char *sys = json_get_str(json_get(&result, "subsystem"));
    ZS_CHECK("swarm dump: dumpstate includes zcode_swarm",
             dumpstate_ok && sys && strcmp(sys, "zcode_swarm") == 0 &&
             state && state->type == JSON_OBJ &&
             json_get(state, "enabled") &&
             !json_get_bool(json_get(state, "enabled")) &&
             json_get(state, "present") &&
             !json_get_bool(json_get(state, "present")));
    json_free(&params);
    json_free(&result);
    return failures;
}

static int store_case_swarm_dump_wired_peers_register(
    struct vcs_swarm_engine *engine)
{
    int failures = 0;
    uint8_t key_a[33];
    uint8_t key_b[33];
    key_a[0] = 0x02;
    key_b[0] = 0x02;
    memset(key_a + 1, 0x11, 32);
    memset(key_b + 1, 0x22, 32);
    ZS_CHECK("swarm dump: two peers register",
             vcs_swarm_engine_peer_add(engine, 7, key_a) &&
             vcs_swarm_engine_peer_add(engine, 11, key_b));
    vcs_swarm_engine_set_global(engine);
    return failures;
}

static int store_case_swarm_dump_wired_shape_row0(
    bool ok, const struct json_value *v, const struct json_value *peers,
    const struct json_value *row0)
{
    int failures = 0;
    ZS_CHECK("swarm dump: wired engine reports peers and zero transfers",
             ok && json_get(v, "enabled") &&
             json_get_bool(json_get(v, "enabled")) &&
             json_get_bool(json_get(v, "present")) &&
             json_get_int(json_get(v, "peer_count")) == 2 &&
             json_get_int(json_get(v, "active_downloads")) == 0 &&
             json_get_int(json_get(v, "advertised_count")) == 0 &&
             peers && json_size(peers) == 2 &&
             json_get(v, "advertised") &&
             json_size(json_get(v, "advertised")) == 0 &&
             row0 && json_get_int(json_get(row0, "peer_id")) == 7 &&
             json_get_int(json_get(row0, "served_bytes")) == 0 &&
             json_get_int(json_get(row0, "fetched_bytes")) == 0);
    return failures;
}

static int store_case_swarm_dump_wired_shape(struct json_value *v)
{
    int failures = 0;
    bool ok = vcs_package_swarm_status_dump_state_json(v, NULL);
    const struct json_value *peers = json_get(v, "peers");
    const struct json_value *row0 = peers ? json_at(peers, 0) : NULL;
    const struct json_value *row1 = peers ? json_at(peers, 1) : NULL;
    failures += store_case_swarm_dump_wired_shape_row0(ok, v, peers, row0);
    ZS_CHECK("swarm dump: second peer row present",
             row1 && json_get_int(json_get(row1, "peer_id")) == 11);
    return failures;
}

static int store_case_swarm_dump_wired_snapshot(
    struct vcs_swarm_engine *engine)
{
    int failures = 0;
    failures += store_case_swarm_dump_wired_peers_register(engine);

    struct json_value v;
    json_init(&v);
    failures += store_case_swarm_dump_wired_shape(&v);
    char rendered[2048];
    size_t rendered_len = json_write(&v, rendered, sizeof(rendered));
    ZS_CHECK("swarm dump: live snapshot leaks no accounting keys",
             rendered_len < sizeof(rendered) &&
             strstr(rendered, "datadir") == NULL &&
             strstr(rendered, "wallet") == NULL &&
             strstr(rendered, "key") == NULL);
    json_free(&v);
    return failures;
}

/* Package roots enter through the engine's verified-offer API, not a crafted
 * status JSON, so the boundary includes the real cross-peer union. */
static bool store_swarm_offer_roots(struct vcs_swarm_engine *engine,
                                    uint8_t roots[74][32], size_t begin, size_t end)
{
    static const char *const paths[] = {"src/probe.c"};
    static const size_t lens[] = {16};
    for (size_t i = begin; i < end; i++) {
        struct zs_pkg p;
        if (!zs_make_package(&p, 1, paths, lens, (uint8_t)i)) {
            zs_free_package(&p);
            return false;
        }
        memcpy(roots[i], p.root, 32);
        zs_free_package(&p);
        if (!vcs_swarm_engine_peer_offer(engine, i % 2 ? 11 : 7, roots[i], 1000, 1))
            return false;
    }
    return true;
}

static bool store_swarm_advertised_check(const struct json_value *state,
                                         const uint8_t duplicate[32], size_t count)
{
    const struct json_value *rows = json_get(state, "advertised");
    if (!rows || rows->type != JSON_ARR || json_size(rows) != count ||
        json_get_int(json_get(state, "advertised_count")) != (int64_t)count)
        return false;
    uint8_t previous[32] = {0};
    bool found_duplicate = false;
    for (size_t i = 0; i < count; i++) {
        const struct json_value *row = json_at(rows, i);
        const struct json_value *root = json_get(row, "root");
        uint8_t decoded[32];
        if (!root || root->type != JSON_STR ||
            !zcl_hex_decode_lower(json_get_str(root), decoded, sizeof(decoded)) ||
            (i && memcmp(previous, decoded, sizeof(decoded)) >= 0)) return false;
        int64_t advertisers = json_get_int(json_get(row, "advertisers"));
        bool duplicate_root = memcmp(decoded, duplicate, sizeof(decoded)) == 0;
        if (advertisers != (duplicate_root ? 2 : 1)) return false;
        found_duplicate = found_duplicate || duplicate_root;
        memcpy(previous, decoded, sizeof(previous));
    }
    return found_duplicate;
}

static int store_case_swarm_advertised_lookahead(struct vcs_swarm_engine *engine)
{
    int failures = 0;
    uint8_t roots[74][32] = {{0}};
    bool ok = store_swarm_offer_roots(engine, roots, 0, 64) &&
        vcs_swarm_engine_peer_offer(engine, 11, roots[0], 1000, 1);
    struct json_value state;
    json_init(&state);
    ok = ok && vcs_package_swarm_status_dump_state_json(&state, NULL);
    ZS_CHECK("swarm dump: exactly 64 unique roots and a second advertiser",
             ok && store_swarm_advertised_check(&state, roots[0], 64));
    json_free(&state); json_init(&state);
    ok = ok && store_swarm_offer_roots(engine, roots, 64, 74) &&
        vcs_package_swarm_status_dump_state_json(&state, NULL);
    ZS_CHECK("swarm dump: more than 64 roots exposes one lookahead row",
             ok && store_swarm_advertised_check(&state, roots[0], 65));
    json_free(&state);
    return failures;
}

static int t_swarm_engine_dump_state(void)
{
    int failures = 0;
    struct vcs_swarm_engine *prev = vcs_swarm_engine_global();
    vcs_swarm_engine_set_global(NULL);

    failures += store_case_swarm_dump_unwired();
    failures += store_case_swarm_dump_rpc_integration();

    struct vcs_swarm_engine *engine =
        vcs_swarm_engine_create(NULL, NULL, NULL, NULL, NULL);
    ZS_CHECK("swarm dump: engine creates without store or datadir",
             engine != NULL);
    if (!engine) {
        vcs_swarm_engine_set_global(prev);
        return failures;
    }
    failures += store_case_swarm_dump_wired_snapshot(engine);
    failures += store_case_swarm_advertised_lookahead(engine);

    vcs_swarm_engine_set_global(NULL);
    vcs_swarm_engine_free(engine);
    vcs_swarm_engine_set_global(prev);
    return failures;
}

/* ── 13: swarm receipt dump_state_json ────────────────────────────── */
static int receipt_case_dump_closed(void)
{
    int failures = 0;
    struct json_value v;
    json_init(&v);
    ZS_CHECK("receipt dump: closed session reports present=false",
             boot_zcode_swarm_receipt_dump_state_json(&v, NULL) &&
             json_get(&v, "enabled") &&
             !json_get_bool(json_get(&v, "enabled")) &&
             json_get(&v, "present") &&
             !json_get_bool(json_get(&v, "present")) &&
             json_get_int(json_get(&v, "settled_peers")) == 0 &&
             json_get(&v, "peers") &&
             json_get(&v, "peers")->type == JSON_ARR &&
             json_size(json_get(&v, "peers")) == 0 &&
             json_get(&v, "local_pub_prefix") == NULL);
    char rendered[2048];
    size_t rendered_len = json_write(&v, rendered, sizeof(rendered));
    ZS_CHECK("receipt dump: hosting-off snapshot leaks no paths or keys",
             rendered_len < sizeof(rendered) &&
             strstr(rendered, "datadir") == NULL &&
             strstr(rendered, "wallet") == NULL &&
             strstr(rendered, "/home/") == NULL &&
             strstr(rendered, "secret") == NULL);
    json_free(&v);
    return failures;
}

static int receipt_case_dump_rpc_shape(const struct json_value *result,
                                        bool dumpstate_ok)
{
    int failures = 0;
    const struct json_value *state = json_get(result, "state");
    const char *sys = json_get_str(json_get(result, "subsystem"));
    ZS_CHECK("receipt dump: dumpstate includes zcode_swarm_receipts",
             dumpstate_ok && sys && strcmp(sys, "zcode_swarm_receipts") == 0 &&
             state && state->type == JSON_OBJ &&
             json_get(state, "enabled") &&
             !json_get_bool(json_get(state, "enabled")) &&
             json_get(state, "present") &&
             !json_get_bool(json_get(state, "present")) &&
             json_get_int(json_get(state, "settled_peers")) == 0 &&
             json_get(state, "peers") &&
             json_size(json_get(state, "peers")) == 0);
    return failures;
}

static int receipt_case_dump_rpc_integration(void)
{
    int failures = 0;
    struct json_value params;
    json_init(&params);
    json_set_array(&params);
    struct json_value sub;
    json_init(&sub);
    json_set_str(&sub, "zcode_swarm_receipts");
    bool dumpstate_ok = json_push_back(&params, &sub);
    json_free(&sub);
    struct json_value result;
    json_init(&result);
    dumpstate_ok = dumpstate_ok &&
                   diag_rpc_dumpstate(&params, false, &result);
    failures += receipt_case_dump_rpc_shape(&result, dumpstate_ok);
    json_free(&params);
    json_free(&result);
    return failures;
}

static int receipt_case_dump_session_setup(
    struct vcs_swarm_receipt_session *local,
    struct vcs_swarm_receipt_session *remote, char expect_prefix[9])
{
    int failures = 0;
    uint8_t ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES];
    size_t ident_len = 0;
    ZS_CHECK("receipt dump: remote identity noted",
             vcs_swarm_receipt_identity_take(remote, 7, ident, sizeof(ident),
                                             &ident_len) &&
             vcs_swarm_receipt_identity_note(local, 7, ident, ident_len));

    uint64_t ids[VCS_SWARM_MAX_PEERS];
    size_t n = vcs_swarm_receipt_session_peer_ids(local, ids,
                                                  VCS_SWARM_MAX_PEERS);
    ZS_CHECK("receipt dump: enumerator returns the noted peer",
             n == 1 && ids[0] == 7 &&
             !vcs_swarm_receipt_session_settled(local, 7));

    uint8_t pub[33];
    memset(pub, 0, sizeof(pub));
    memset(expect_prefix, 0, 9);
    ZS_CHECK("receipt dump: local pub is present",
             vcs_swarm_receipt_session_local_pub(local, pub));
    zcl_hex_encode(pub, 4, expect_prefix);
    return failures;
}

static int receipt_case_dump_session_shape_prefix(
    bool ok, const struct json_value *v, const char *expect_prefix,
    const struct json_value *peers, const struct json_value *row0)
{
    int failures = 0;
    const char *prefix = json_get_str(json_get(v, "local_pub_prefix"));
    ZS_CHECK("receipt dump: open session reports prefix and peer row",
             ok && json_get_bool(json_get(v, "enabled")) &&
             json_get_bool(json_get(v, "present")) &&
             prefix && strcmp(prefix, expect_prefix) == 0 &&
             strlen(prefix) == 8 &&
             json_get_int(json_get(v, "settled_peers")) == 0 &&
             peers && json_size(peers) == 1 &&
             row0 && json_get_int(json_get(row0, "peer_id")) == 7);
    return failures;
}

static int receipt_case_dump_session_shape_peer_row(
    const struct json_value *row0)
{
    int failures = 0;
    ZS_CHECK("receipt dump: peer row reports settled/have_remote",
             row0 && json_get(row0, "settled") &&
             !json_get_bool(json_get(row0, "settled")) &&
             json_get(row0, "have_remote") &&
             json_get_bool(json_get(row0, "have_remote")));
    ZS_CHECK("receipt dump: unaccepted peer has no receipt evidence",
             row0 && !json_get(row0, "last_accepted_root") &&
             !json_get(row0, "last_accepted_bytes"));
    return failures;
}

static int receipt_case_dump_session_shape(struct json_value *v,
                                            struct vcs_swarm_receipt_session
                                                *local,
                                            const char *expect_prefix)
{
    int failures = 0;
    bool ok = boot_zcode_swarm_receipt_dump_session_json(v, local);
    const struct json_value *peers = json_get(v, "peers");
    const struct json_value *row0 = peers ? json_at(peers, 0) : NULL;
    failures += receipt_case_dump_session_shape_prefix(ok, v, expect_prefix,
                                                        peers, row0);
    failures += receipt_case_dump_session_shape_peer_row(row0);
    return failures;
}

static int receipt_case_dump_session_snapshot(
    struct vcs_swarm_receipt_session *local, const char *expect_prefix)
{
    int failures = 0;
    struct json_value v;
    json_init(&v);
    failures += receipt_case_dump_session_shape(&v, local, expect_prefix);
    char rendered[2048];
    size_t rendered_len = json_write(&v, rendered, sizeof(rendered));
    ZS_CHECK("receipt dump: live snapshot leaks no secrets or paths",
             rendered_len < sizeof(rendered) &&
             strstr(rendered, "datadir") == NULL &&
             strstr(rendered, "wallet") == NULL &&
             strstr(rendered, "secret") == NULL &&
             strstr(rendered, "/home/") == NULL &&
             strstr(rendered, expect_prefix) != NULL);
    json_free(&v);
    return failures;
}

static int receipt_case_dump_boot_singleton_closed(void)
{
    int failures = 0;
    struct json_value v;
    json_init(&v);
    ZS_CHECK("receipt dump: boot singleton stays closed",
             boot_zcode_swarm_receipt_dump_state_json(&v, NULL) &&
             !json_get_bool(json_get(&v, "enabled")) &&
             !json_get_bool(json_get(&v, "present")));
    json_free(&v);
    return failures;
}

static int t_swarm_receipt_dump_state(void)
{
    int failures = 0;

    failures += receipt_case_dump_closed();
    failures += receipt_case_dump_rpc_integration();

    uint8_t sec_a[32];
    uint8_t sec_b[32];
    memset(sec_a, 0, sizeof(sec_a));
    memset(sec_b, 0, sizeof(sec_b));
    sec_a[31] = 0x91;
    sec_b[31] = 0x92;
    struct vcs_swarm_receipt_session *local =
        vcs_swarm_receipt_session_open_secret(sec_a);
    struct vcs_swarm_receipt_session *remote =
        vcs_swarm_receipt_session_open_secret(sec_b);
    ZS_CHECK("receipt dump: secret-backed sessions open",
             local != NULL && remote != NULL);
    if (!local || !remote) {
        vcs_swarm_receipt_session_free(local);
        vcs_swarm_receipt_session_free(remote);
        return failures;
    }

    char expect_prefix[9];
    failures += receipt_case_dump_session_setup(local, remote,
                                                 expect_prefix);
    failures += receipt_case_dump_session_snapshot(local, expect_prefix);
    failures += receipt_case_dump_boot_singleton_closed();

    vcs_swarm_receipt_session_free(local);
    vcs_swarm_receipt_session_free(remote);
    return failures;
}


static int t_store_interrupted_empty_layout(void)
{
    int failures = 0;
    char dd[256], root[512], manifests[512];
    test_make_tmpdir(dd, sizeof(dd), "zcode_store", "partial_layout");
    snprintf(root, sizeof(root), "%s/zcode", dd);
    zs_store_path(manifests, sizeof(manifests), dd, "manifests");
    bool partial = mkdir(root, 0700) == 0 &&
                   mkdir(manifests, 0700) == 0;
    struct vcs_package_store *store =
        partial ? vcs_package_store_open(dd, 1000000u) : NULL;
    ZS_CHECK("recovery completes provably empty interrupted layout",
             partial && store != NULL);
    vcs_package_store_close(store);
    test_rm_rf_recursive(dd);
    return failures;
}

static int t_store_blocked_manifest_recovery(void)
{
    int failures = 0;
    char dd[256], manifests[512], saved[512], cas[640];
    struct vcs_package_store *store =
        zs_open(dd, sizeof(dd), "manifest-blocker", 1000000u);
    ZS_CHECK("recovery blocker: store opens", store != NULL);
    if (!store)
        return failures;
    static const uint8_t bytes[] = "persisted package bytes";
    uint8_t root[32] = {0}, chunk[32] = {0};
    bool stored = vcs_blob_put_to(store, bytes, sizeof(bytes) - 1u, root) ==
                      VCS_BLOB_OK &&
                  vcs_package_chunk_hash(bytes, sizeof(bytes) - 1u, chunk);
    char chunk_hex[65];
    zs_hex32(chunk, chunk_hex);
    zs_store_path(manifests, sizeof(manifests), dd, "manifests");
    zs_store_path(saved, sizeof(saved), dd, "manifests.saved");
    (void)snprintf(cas, sizeof(cas), "%s/zcode/cas/sha3/%.2s/%s", dd,
                   chunk_hex, chunk_hex);
    ZS_CHECK("recovery blocker: committed CAS exists", stored &&
             zs_path_exists(cas));
    vcs_package_store_close(store);

    bool blocked = stored && rename(manifests, saved) == 0;
    struct vcs_package_store *reopened =
        blocked ? vcs_package_store_open(dd, 1000000u) : NULL;
    ZS_CHECK("recovery refuses missing committed manifest directory",
             blocked && reopened == NULL);
    ZS_CHECK("recovery preserves CAS when manifest directory is missing",
             blocked && zs_path_exists(cas));
    vcs_package_store_close(reopened);
    FILE *file = blocked ? fopen(manifests, "wb") : NULL;
    blocked = file != NULL && fclose(file) == 0;
    reopened = blocked ? vcs_package_store_open(dd, 1000000u) : NULL;
    ZS_CHECK("recovery refuses a file blocking committed manifests",
             blocked && reopened == NULL);
    ZS_CHECK("recovery leaves committed CAS intact on refusal",
             blocked && zs_path_exists(cas));
    vcs_package_store_close(reopened);
    test_rm_rf_recursive(dd);
    return failures;
}

static int t_store_nonempty_staging_after_commit(void)
{
    int failures = 0;
    char dd[256], stage[640], blocked_manifest[700], cas[640];
    struct vcs_package_store *store =
        zs_open(dd, sizeof(dd), "staging-blocker", 1000000u);
    ZS_CHECK("staging blocker: store opens", store != NULL);
    if (!store) return failures;
    static const uint8_t bytes[] = "committed before staging damage";
    uint8_t root[32] = {0}, chunk[32] = {0};
    bool stored = vcs_blob_put_to(store, bytes, sizeof(bytes) - 1u, root) ==
                      VCS_BLOB_OK &&
                  vcs_package_chunk_hash(bytes, sizeof(bytes) - 1u, chunk);
    char root_hex[65], chunk_hex[65];
    zs_hex32(root, root_hex);
    zs_hex32(chunk, chunk_hex);
    snprintf(stage, sizeof(stage), "%s/zcode/staging/%s", dd, root_hex);
    snprintf(blocked_manifest, sizeof(blocked_manifest), "%s/manifest", stage);
    snprintf(cas, sizeof(cas), "%s/zcode/cas/sha3/%.2s/%s", dd,
             chunk_hex, chunk_hex);
    vcs_package_store_close(store);
    bool blocked = stored && mkdir(stage, 0700) == 0 &&
                   mkdir(blocked_manifest, 0700) == 0;
    struct vcs_package_store *reopened =
        blocked ? vcs_package_store_open(dd, 1000000u) : NULL;
    ZS_CHECK("recovery refuses nonempty staging remainder", blocked &&
             reopened == NULL);
    ZS_CHECK("recovery preserves committed CAS on staging refusal",
             blocked && zs_path_exists(cas));
    vcs_package_store_close(reopened);
    test_rm_rf_recursive(dd);
    return failures;
}

static int t_store_stale_noop_pin(void)
{
    int failures = 0;
    char dd[256], pin[640];
    struct vcs_package_store *a =
        zs_open(dd, sizeof(dd), "stale-pin", 1000000u);
    ZS_CHECK("stale pin: first handle opens", a != NULL);
    if (!a) return failures;
    static const uint8_t bytes[] = "pin state must be current";
    uint8_t root[32] = {0};
    bool stored = vcs_blob_put_to(a, bytes, sizeof(bytes) - 1u, root) ==
                  VCS_BLOB_OK;
    char root_hex[65];
    zs_hex32(root, root_hex);
    snprintf(pin, sizeof(pin), "%s/zcode/pins/%s", dd, root_hex);
    bool initially_pinned = stored &&
        vcs_package_store_pin(a, root, true) == VCS_PACKAGE_STORE_OK;
    struct vcs_package_store *b =
        initially_pinned ? vcs_package_store_open(dd, 1000000u) : NULL;
    ZS_CHECK("stale pin: second handle sees initial pin",
             b != NULL && zs_path_exists(pin));
    bool removed = b &&
        vcs_package_store_pin(b, root, false) == VCS_PACKAGE_STORE_OK;
    ZS_CHECK("stale pin: second handle removes pin", removed &&
             !zs_path_exists(pin));
    ZS_CHECK("stale pin: cached pin no-op refuses old generation",
             removed && vcs_package_store_pin(a, root, true) ==
                            VCS_PACKAGE_STORE_ERR_IO && !zs_path_exists(pin));
    ZS_CHECK("stale class: cached no-op refuses old generation",
             removed && vcs_package_store_set_class(
                            a, root, VCS_PACKAGE_STORE_CLASS_RARE, 0) ==
                            VCS_PACKAGE_STORE_ERR_IO);
    vcs_package_store_close(b);
    vcs_package_store_close(a);
    test_rm_rf_recursive(dd);
    return failures;
}

static int zs_refresh_missing_prior(struct vcs_package_store *a,
                                    const char *dd, const uint8_t first[32])
{
    int failures = 0;
    char first_hex[65], manifest[640];
    zs_hex32(first, first_hex);
    snprintf(manifest, sizeof(manifest), "%s/zcode/manifests/%s", dd,
             first_hex);
    struct vcs_package_store *c = vcs_package_store_open(dd, 1000000u);
    static const uint8_t three[] = "another generation";
    uint8_t third[32] = {0};
    bool advanced = c &&
        vcs_blob_put_to(c, three, sizeof(three) - 1u, third) == VCS_BLOB_OK;
    ZS_CHECK("refresh: third handle advances generation", advanced);
    bool removed = advanced && unlink(manifest) == 0;
    ZS_CHECK("refresh: missing old manifest refuses rebuild",
             removed && !vcs_package_store_refresh(a));
    struct vcs_package_store_status status;
    ZS_CHECK("refresh: refused rebuild retains old catalog",
             removed && vcs_package_store_package_status(a, first, &status) &&
             status.complete);
    vcs_package_store_close(c);
    return failures;
}

static bool zs_damage_promotion(const char *dd, const uint8_t root[32], int mode)
{
    char hex[65], committed[640], staged[640], dir[600];
    zs_hex32(root, hex);
    (void)snprintf(committed, sizeof(committed), "%s/zcode/manifests/%s", dd, hex);
    (void)snprintf(dir, sizeof(dir), "%s/zcode/staging/%s", dd, hex);
    (void)snprintf(staged, sizeof(staged), "%s/manifest", dir);
    if (mode == 0) return unlink(committed) == 0;
#if !defined(_WIN32)
    if (mode == 3) return symlink(".", dir) == 0;
#endif
    if (mode == 2 && mkdir(dir, 0700) != 0) return false;
    FILE *f = fopen(mode == 1 ? committed : staged, "wb");
    if (!f) return false;
    bool ok = fwrite("bad", 1, 3, f) == 3;
    return fclose(f) == 0 && ok;
}

/* A promoted record is only a replacement for the exact old manifest. */
static int zs_refresh_promotion_refusal(int mode)
{
    int failures = 0;
    char dd[256];
    struct vcs_package_store *reader = zs_open(dd, sizeof(dd), "refresh-bad-promotion", 1000000u);
    struct vcs_package_store *writer = reader ? vcs_package_store_open(dd, 1000000u) : NULL;
    struct zs_pkg p;
    const char *paths[] = {"source.c"}; const size_t lengths[] = {32};
    bool made = writer && zs_make_package(&p, 1, paths, lengths, (uint8_t)(0x50 + mode));
    bool ready = made && vcs_package_store_put_manifest(writer, p.wire, p.wire_len, NULL) == VCS_PACKAGE_STORE_OK &&
        vcs_package_store_refresh(reader) && zs_put_all(writer, &p) == VCS_PACKAGE_STORE_OK;
    if (ready) ready = zs_damage_promotion(dd, p.root, mode);
    struct vcs_package_store_status status;
    ZS_CHECK(mode == 0 ? "refresh: missing promoted manifest refused" :
             mode == 1 ? "refresh: corrupted promoted manifest refused" :
             mode == 2 ? "refresh: corrupt staged manifest cannot fall back" :
                         "refresh: linked staging directory cannot fall back",
             ready && !vcs_package_store_refresh(reader) &&
             vcs_package_store_package_status(reader, p.root, &status) && !status.complete);
    if (made) zs_free_package(&p);
    vcs_package_store_close(writer);
    vcs_package_store_close(reader);
    test_rm_rf_recursive(dd);
    return failures;
}

static bool zs_promoted_manifest_equal(struct vcs_package_store *reader,
                                       const struct zs_pkg *p)
{
    uint8_t *wire = NULL; size_t len = 0;
    bool same = vcs_package_store_get_manifest_wire(reader, p->root, &wire, &len) == VCS_PACKAGE_STORE_OK &&
                len == p->wire_len && memcmp(wire, p->wire, len) == 0;
    free(wire);
    return same;
}

static int t_store_refresh_staged_commit(void)
{
    int failures = 0;
    char dd[256];
    struct vcs_package_store *reader = zs_open(dd, sizeof(dd), "refresh-stage", 1000000u);
    struct vcs_package_store *writer = reader ? vcs_package_store_open(dd, 1000000u) : NULL;
    struct zs_pkg p;
    const char *paths[] = {"source.c"};
    const size_t lengths[] = {32};
    bool made = writer && zs_make_package(&p, 1, paths, lengths, 0x4a);
    bool ready = made;
    if (ready) ready = vcs_package_store_put_manifest(writer, p.wire, p.wire_len, NULL) == VCS_PACKAGE_STORE_OK;
    struct vcs_package_store_status status;
    bool saw_staged = ready && vcs_package_store_refresh(reader) &&
        vcs_package_store_package_status(reader, p.root, &status) && !status.complete;
    ZS_CHECK("refresh: reader observes staged manifest", saw_staged);
    bool committed = saw_staged && zs_put_all(writer, &p) == VCS_PACKAGE_STORE_OK;
    ZS_CHECK("refresh: foreign writer commits staged manifest", committed);
    bool refreshed = committed && vcs_package_store_refresh(reader);
    ZS_CHECK("refresh: staged to committed preserves same manifest identity",
             refreshed && vcs_package_store_package_status(reader, p.root, &status) && status.complete);
    bool same = refreshed && zs_promoted_manifest_equal(reader, &p);
    ZS_CHECK("refresh: promoted manifest bytes unchanged", same);
    if (made) zs_free_package(&p);
    vcs_package_store_close(writer);
    vcs_package_store_close(reader);
    test_rm_rf_recursive(dd);
    for (int mode = 0; mode < 3; mode++)
        failures += zs_refresh_promotion_refusal(mode);
#if !defined(_WIN32)
    failures += zs_refresh_promotion_refusal(3);
#endif
    return failures;
}

static bool zs_refresh_rebuild_failure(struct vcs_package_store *store,
                                       const uint8_t first[32], const uint8_t second[32])
{
    zcl_alloc_fault_fail_next("store_cas");
    bool refused = !vcs_package_store_refresh(store);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    struct vcs_package_store_status status;
    return fired && refused &&
        !vcs_package_store_package_status(store, second, &status) &&
        vcs_package_store_package_status(store, first, &status) &&
        status.complete && !status.pinned && status.replicas == 3 &&
        status.class_ == VCS_PACKAGE_STORE_CLASS_HOT;
}

static int t_store_refresh_stale_catalog(void)
{
    int failures = 0;
    char dd[256];
    struct vcs_package_store *a =
        zs_open(dd, sizeof(dd), "stale-refresh", 1000000u);
    ZS_CHECK("refresh: first handle opens", a != NULL);
    if (!a) return failures;
    static const uint8_t one[] = "previously observed bytes";
    static const uint8_t two[] = "new writer bytes";
    uint8_t first[32] = {0}, second[32] = {0};
    bool stored = vcs_blob_put_to(a, one, sizeof(one) - 1u, first) ==
                  VCS_BLOB_OK;
    ZS_CHECK("refresh: live class set before second writer",
             stored && vcs_package_store_set_class(
                           a, first, VCS_PACKAGE_STORE_CLASS_HOT, 3) ==
                           VCS_PACKAGE_STORE_OK);
    struct vcs_package_store *b =
        stored ? vcs_package_store_open(dd, 1000000u) : NULL;
    ZS_CHECK("refresh: second handle opens", b != NULL);
    stored = b && vcs_blob_put_to(b, two, sizeof(two) - 1u, second) ==
                      VCS_BLOB_OK;
    ZS_CHECK("refresh: second handle commits a distinct blob", stored);
    ZS_CHECK("refresh: second handle changes pin authority",
             stored && vcs_package_store_pin(b, first, true) ==
                           VCS_PACKAGE_STORE_OK);
    struct vcs_package_store_status status;
    ZS_CHECK("refresh: failed CAS rebuild leaves the previous index intact",
             zs_refresh_rebuild_failure(a, first, second));
    ZS_CHECK("refresh: offside catalog includes new blob",
             stored && vcs_package_store_refresh(a) &&
             vcs_package_store_package_status(a, second, &status) &&
             status.complete);
    ZS_CHECK("refresh: retained root keeps live quota class",
             stored && vcs_package_store_package_status(a, first, &status) &&
             status.class_ == VCS_PACKAGE_STORE_CLASS_HOT &&
             status.replicas == 3 && status.pinned);
    if (stored) failures += zs_refresh_missing_prior(a, dd, first);
    vcs_package_store_close(b);
    vcs_package_store_close(a);
    test_rm_rf_recursive(dd);
    return failures;
}

static int t_store_linked_manifest_recovery(void)
{
    int failures = 0;
    char dd[256];
    struct vcs_package_store *store =
        zs_open(dd, sizeof(dd), "manifest-link", 1000000u);
    ZS_CHECK("recovery link: store opens", store != NULL);
    if (!store)
        return failures;
    struct zs_pkg p;
    const char *paths[] = { "src/linked.c" };
    const size_t lens[] = { 16 };
    bool prepared = zs_make_package(&p, 1, paths, lens, 0x81) &&
        vcs_package_store_put_manifest(store, p.wire, p.wire_len, NULL) ==
            VCS_PACKAGE_STORE_OK &&
        zs_put_all(store, &p) == VCS_PACKAGE_STORE_OK;
    char root_hex[65], leaf[640], outside[512];
    zs_hex32(p.root, root_hex);
    snprintf(leaf, sizeof(leaf), "%s/zcode/manifests/%s", dd, root_hex);
    snprintf(outside, sizeof(outside), "%s/zcode/outside-manifest", dd);
    vcs_package_store_close(store);
    prepared = prepared && rename(leaf, outside) == 0 &&
               symlink("../outside-manifest", leaf) == 0;
    ZS_CHECK("recovery link: exact manifest linked outside is prepared",
             prepared);
    if (prepared) {
        store = vcs_package_store_open(dd, 1000000u);
        struct vcs_package_store_status status;
        ZS_CHECK("recovery link: partial committed catalog refuses open",
                 store == NULL);
        vcs_package_store_close(store);
        bool restored = unlink(leaf) == 0 && rename(outside, leaf) == 0;
        store = restored ? vcs_package_store_open(dd, 1000000u) : NULL;
        ZS_CHECK("recovery link: same manifest as real leaf is tracked",
                 store && vcs_package_store_package_status(store, p.root,
                                                             &status));
        vcs_package_store_close(store);
    }
    zs_free_package(&p);
    test_rm_rf_recursive(dd);
    return failures;
}

static int t_store_noop_missing_authority(void)
{
    int failures = 0;
    char dd[256];
    struct vcs_package_store *store =
        zs_open(dd, sizeof(dd), "noop-missing", 1000000u);
    ZS_CHECK("no-op authority: store opens", store != NULL);
    if (!store) return failures;
    struct zs_pkg p;
    const char *paths[] = { "src/noop.c" };
    const size_t lens[] = { 16 };
    bool prepared = zs_make_package(&p, 1, paths, lens, 0x82) &&
        vcs_package_store_put_manifest(store, p.wire, p.wire_len, NULL) ==
            VCS_PACKAGE_STORE_OK &&
        zs_put_all(store, &p) == VCS_PACKAGE_STORE_OK;
    char root_hex[65], leaf[640];
    zs_hex32(p.root, root_hex);
    snprintf(leaf, sizeof(leaf), "%s/zcode/manifests/%s", dd, root_hex);
    ZS_CHECK("no-op authority: committed fixture", prepared);
    ZS_CHECK("no-op authority: delete without generation change",
             prepared && unlink(leaf) == 0);
    ZS_CHECK("no-op authority: missing manifest refuses cached root",
             vcs_package_store_put_manifest_resync(
                 store, p.wire, p.wire_len, NULL) == VCS_PACKAGE_STORE_ERR_IO);
    zs_free_package(&p);
    vcs_package_store_close(store);
    test_rm_rf_recursive(dd);
    return failures;
}

static int t_store_permuted_manifest_read(struct vcs_package_store *store,
                                         struct zs_pkg *pkg)
{
    int failures = 0;
    uint8_t *out = NULL, permuted_root[32];
    size_t len = 0;
    ZS_CHECK("manifest index: canonical array returns exact first file",
        vcs_package_content_get_file_at(store, pkg->root, &pkg->manifest,
            0u, &out, &len) == VCS_PACKAGE_STORE_OK && out && len == 32u &&
        memcmp(out, pkg->contents[0], len) == 0);
    free(out);
    out = NULL;
    len = SIZE_MAX;
    struct vcs_package_file swap = pkg->manifest.files[0];
    pkg->manifest.files[0] = pkg->manifest.files[1];
    pkg->manifest.files[1] = swap;
    ZS_CHECK("manifest index: permutation preserves committed root",
        vcs_package_manifest_root(&pkg->manifest, permuted_root) &&
        memcmp(permuted_root, pkg->root, 32) == 0);
    enum vcs_package_store_result result = vcs_package_content_get_file_at(
        store, pkg->root, &pkg->manifest, 0u, &out, &len);
    ZS_CHECK("manifest index: permuted same-root distinct file refuses atomically",
        result != VCS_PACKAGE_STORE_OK && out == NULL && len == 0);
    free(out);
    return failures;
}

static int t_store_manifest_index_binding(void)
{
    int failures = 0;
    char dd[1024];
    struct vcs_package_store *store = zs_open(dd, sizeof(dd), "manifest_index",
        VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    ZS_CHECK("manifest index: isolated store opens", store != NULL);
    if (!store) return failures + 1;
    struct zs_pkg pkg = {0};
    const char *paths[] = {"a.bin", "b.bin"};
    const size_t lens[] = {32u, 32u};
    bool ready = zs_make_package(&pkg, 2u, paths, lens, 0x31) &&
        memcmp(pkg.contents[0], pkg.contents[1], 32) != 0 &&
        vcs_package_store_put_manifest(store, pkg.wire, pkg.wire_len, NULL) ==
            VCS_PACKAGE_STORE_OK && zs_put_all(store, &pkg) == VCS_PACKAGE_STORE_OK;
    ZS_CHECK("manifest index: equal-size distinct chunks prepare", ready);
    if (ready) failures += t_store_permuted_manifest_read(store, &pkg);
    zs_free_package(&pkg);
    vcs_package_store_close(store);
    ZS_CHECK("manifest index: isolated fixture removes",
              test_rm_rf_recursive(dd) == 0);
    return failures;
}

static int store_history_refusals(struct vcs_package_store *s,
                                  const struct vcs_package_release *first,
                                  const struct vcs_package_release *latest,
                                  const struct vcs_package_release *unseen)
{
    int failures = 0;
    enum vcs_package_accept_result ar;
    struct vcs_package_release altered = *first;
    altered.signature[0] ^= 1u;
    ZS_CHECK("history: altered signature refused",
             !vcs_package_store_release_history_matches(s, &altered));
    ZS_CHECK("history: unseen release refused",
             !vcs_package_store_release_history_matches(s, unseen));
    ZS_CHECK("history: latest remains duplicate",
             vcs_package_store_put_release(s, latest, &ar) == VCS_PACKAGE_STORE_OK &&
             ar == VCS_PACKAGE_ACCEPT_DUPLICATE);
    ZS_CHECK("history: historical admission remains stale",
             vcs_package_store_put_release(s, first, &ar) == VCS_PACKAGE_STORE_ERR_ACCEPT &&
             ar == VCS_PACKAGE_ACCEPT_STALE);
    return failures;
}

static int t_store_history_observation(void)
{
    int failures = 0;
    char dd[1024];
    struct vcs_package_store *s = zs_open(dd, sizeof(dd), "history-observation", 1000000u);
    ZS_CHECK("history: store opens", s != NULL);
    if (!s) return failures;
    struct vcs_package_release first, latest, unseen;
    bool ready = zs_release(&first, 0x31, 1u, "acme/history") &&
                 zs_release(&latest, 0x31, 2u, "acme/history") &&
                 zs_release(&unseen, 0x31, 3u, "acme/history");
    ZS_CHECK("history: signed fixtures", ready);
    if (!ready) {
        vcs_package_store_close(s);
        return failures;
    }
    enum vcs_package_accept_result ar;
    ZS_CHECK("history: first admitted",
             vcs_package_store_put_release(s, &first, &ar) == VCS_PACKAGE_STORE_OK &&
             ar == VCS_PACKAGE_ACCEPT_OK);
    ZS_CHECK("history: latest admitted",
             vcs_package_store_put_release(s, &latest, &ar) == VCS_PACKAGE_STORE_OK &&
             ar == VCS_PACKAGE_ACCEPT_OK);
    ZS_CHECK("history: exact historical bytes match",
             vcs_package_store_release_history_matches(s, &first));
    vcs_package_store_close(s);
    s = vcs_package_store_open(dd, 1000000u);
    ZS_CHECK("history: reopen", s != NULL);
    if (!s) return failures;
    ZS_CHECK("history: durable exact bytes match",
             vcs_package_store_release_history_matches(s, &first));
    failures += store_history_refusals(s, &first, &latest, &unseen);
    vcs_package_store_close(s);
    return failures;
}

typedef enum vcs_package_store_result (*retry_chunk_put)(
    struct vcs_package_store *, const uint8_t [32], const char *, uint32_t,
    const uint8_t *, size_t);

static bool retry_shared_generation(const char *dd, uint8_t value[8])
{
    char path[512];
    zs_store_path(path, sizeof(path), dd, "store-generation");
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    bool ok = fread(value, 1, 8, f) == 8;
    return fclose(f) == 0 && ok;
}

static int retry_chunk_noop(struct vcs_package_store *store, const char *dd,
    const struct zs_pkg *p, size_t i, retry_chunk_put put)
{
    int failures = 0;
    uint8_t before[8], after[8];
    uint64_t epoch = vcs_package_store_mutation_epoch(store);
    bool captured = retry_shared_generation(dd, before);
    ZS_CHECK("commit retry: ordinary duplicate succeeds",
        put(store, p->root, p->paths[i], 0, p->contents[i], p->lens[i]) ==
            VCS_PACKAGE_STORE_OK);
    ZS_CHECK("commit retry: ordinary duplicate preserves both generations",
        captured && retry_shared_generation(dd, after) &&
        memcmp(before, after, sizeof(before)) == 0 &&
        vcs_package_store_mutation_epoch(store) == epoch);
    return failures;
}

static int retry_chunk_publication(struct vcs_package_store *store,
    const char *dd, const struct zs_pkg *p, retry_chunk_put put)
{
    int failures = 0;
    char final[640], staged[640];
    snprintf(final, sizeof(final), "%s/zcode/manifests/%s", dd, p->root_hex);
    snprintf(staged, sizeof(staged), "%s/zcode/staging/%s", dd, p->root_hex);
    bool blocked = mkdir(final, 0700) == 0;
    ZS_CHECK("commit retry: fixture obstructs final rename", blocked);
    if (!blocked) return failures;
    ZS_CHECK("commit retry: first final chunk reports commit failure",
        put(store, p->root, p->paths[1], 0, p->contents[1], p->lens[1]) ==
            VCS_PACKAGE_STORE_ERR_IO);
    struct vcs_package_possession_receipt receipt;
    ZS_CHECK("commit retry: CAS has last chunk but receipt is uncommitted",
        vcs_package_store_chunk_present(store, p->root, 1, 0) &&
        vcs_package_store_possession_snapshot(store, p->root, &receipt) &&
        !receipt.complete);
    ZS_CHECK("commit retry: blocked duplicate still reports commit failure",
        put(store, p->root, p->paths[1], 0, p->contents[1], p->lens[1]) ==
            VCS_PACKAGE_STORE_ERR_IO);
    bool cleared = rmdir(final) == 0;
    ZS_CHECK("commit retry: fixture removes obstruction", cleared);
    if (!cleared) return failures;
    ZS_CHECK("commit retry: same handle finishes final chunk",
        put(store, p->root, p->paths[1], 0, p->contents[1], p->lens[1]) ==
            VCS_PACKAGE_STORE_OK);
    struct stat st;
    ZS_CHECK("commit retry: regular committed manifest replaces staging",
        stat(final, &st) == 0 && S_ISREG(st.st_mode) && !zs_path_exists(staged));
    ZS_CHECK("commit retry: possession snapshot confirms commit",
        vcs_package_store_possession_snapshot(store, p->root, &receipt) &&
        receipt.complete);
    failures += retry_chunk_noop(store, dd, p, 1, put);
    return failures;
}

static int t_store_chunk_commit_retry(bool no_evict)
{
    int failures = 0;
    char dd[256];
    struct vcs_package_store *store = zs_open(dd, sizeof(dd),
        no_evict ? "commit-retry-no-evict" : "commit-retry", 1000000u);
    ZS_CHECK("commit retry: store opens", store != NULL);
    if (!store) return failures;
    retry_chunk_put put = no_evict ? vcs_package_store_put_chunk_no_evict
                                   : vcs_package_store_put_chunk;
    const char *paths[] = { "a", "b" };
    const size_t lengths[] = { 8, 11 };
    struct zs_pkg p;
    bool ready = zs_make_package(&p, 2, paths, lengths, 0x33) &&
        vcs_package_store_put_manifest(store, p.wire, p.wire_len, NULL) ==
            VCS_PACKAGE_STORE_OK &&
        put(store, p.root, paths[0], 0, p.contents[0], lengths[0]) ==
            VCS_PACKAGE_STORE_OK;
    ZS_CHECK("commit retry: package staged with first chunk", ready);
    if (ready) {
        failures += retry_chunk_noop(store, dd, &p, 0, put);
        failures += retry_chunk_publication(store, dd, &p, put);
    }
    zs_free_package(&p);
    vcs_package_store_close(store);
    test_rm_rf_recursive(dd);
    return failures;
}

#if !defined(_WIN32)
static void store_chain_child_writer(const char *dir, int read_fd, int write_fd)
{
    (void)close(write_fd); char go;
    if (read(read_fd, &go, 1) != 1) _exit(10);
    (void)close(read_fd); chain_params_select(CHAIN_MAIN);
    struct vcs_package_store *writer = vcs_package_store_open(dir, 1000000);
    struct vcs_package_release release;
    bool refused = zs_release(&release, 0x42, 1, "fixture/chain") && !writer;
    if (writer) vcs_package_store_close(writer);
    _exit(refused ? 0 : 11);
}

static bool store_chain_child_wait(pid_t child)
{
    int status = 0;
    return child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* A separate wrong-chain writer cannot alter a live regtest store. */
static int store_case_cross_chain_writer(void)
{
    int failures = 0, signal_pipe[2] = {-1, -1};
    char dir[512] = {0};
    struct vcs_package_store *resident = NULL, *reopened = NULL;
    pid_t child = -1;
    bool created = test_mkdtemp(dir, sizeof(dir), "store_chain_writer") != NULL;
    if (created && pipe(signal_pipe) == 0) child = fork();
    if (child == 0) store_chain_child_writer(dir, signal_pipe[0], signal_pipe[1]);
    if (signal_pipe[0] >= 0) (void)close(signal_pipe[0]);
    chain_params_select(CHAIN_REGTEST);
    if (child > 0) resident = vcs_package_store_open(dir, 1000000);
    bool sent = resident && write(signal_pipe[1], "x", 1) == 1;
    if (signal_pipe[1] >= 0) (void)close(signal_pipe[1]);
    bool child_ok = store_chain_child_wait(child);
    if (resident) vcs_package_store_close(resident);
    if (created) reopened = vcs_package_store_open(dir, 1000000);
    ZS_CHECK("cross-chain: main writer refuses and regtest store reopens",
             sent && child_ok && reopened);
    if (reopened) vcs_package_store_close(reopened);
    chain_params_select(CHAIN_MAIN);
    if (created) test_rm_rf_recursive(dir);
    return failures;
}

static bool store_chain_test_read(const char *path, unsigned char *out, size_t cap, size_t *length)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    *length = fread(out, 1, cap, f);
    bool ok = !ferror(f) && feof(f);
    if (fclose(f) != 0) ok = false;
    return ok;
}

static bool store_chain_test_snapshot(const char *path, const unsigned char *before, size_t size)
{
    unsigned char after[2048]; size_t n = 0;
    return store_chain_test_read(path, after, sizeof(after), &n) && n == size && !memcmp(before, after, n);
}

static bool store_chain_seed_release(struct vcs_package_store *s, uint8_t seed,
                                     const char *name, uint8_t id[32])
{
    struct vcs_package_release release; enum vcs_package_accept_result accepted;
    return s && zs_release(&release, seed, 1, name) &&
        vcs_package_store_put_release(s, &release, &accepted) == VCS_PACKAGE_STORE_OK &&
        accepted == VCS_PACKAGE_ACCEPT_OK && vcs_package_release_id(&release, id) == VCS_PACKAGE_RELEASE_OK;
}

static bool store_chain_foreign_refused(bool saved, struct vcs_package_store *s,
    const char *marker, const char *release_path, const unsigned char *before, size_t size,
    const char *generation, const unsigned char *gen_before, size_t gen_size)
{
    return saved && !s && access(marker, F_OK) != 0 &&
        store_chain_test_snapshot(release_path, before, size) &&
        store_chain_test_snapshot(generation, gen_before, gen_size);
}

static int store_case_chain_legacy(void)
{
    int failures = 0; char dir[512] = {0}, marker[600], generation[600], release_path[700], hex[65];
    unsigned char before[2048], gen_before[64]; size_t size = 0, gen_size = 0;
    bool made = test_mkdtemp(dir, sizeof(dir), "store_chain_legacy") != NULL;
    chain_params_select(CHAIN_MAIN);
    struct vcs_package_store *s = made ? vcs_package_store_open(dir, 1000000) : NULL;
    uint8_t id[32] = {0};
    bool wrote = store_chain_seed_release(s, 0x44, "fixture/legacy", id);
    if (s) vcs_package_store_close(s);
    zcl_hex_encode(id, 32, hex);
    (void)snprintf(marker, sizeof(marker), "%s/zcode/chain-binding.v1", dir);
    (void)snprintf(generation, sizeof(generation), "%s/zcode/store-generation", dir);
    (void)snprintf(release_path, sizeof(release_path), "%s/zcode/releases/%s", dir, hex);
    bool saved = wrote && store_chain_test_read(release_path, before, sizeof(before), &size) &&
        store_chain_test_read(generation, gen_before, sizeof(gen_before), &gen_size) && unlink(marker) == 0;
    chain_params_select(CHAIN_REGTEST);
    s = saved ? vcs_package_store_open(dir, 1000000) : NULL;
    ZS_CHECK("chain legacy: foreign signed history refuses without marker or changed evidence",
        store_chain_foreign_refused(saved, s, marker, release_path, before, size,
                                    generation, gen_before, gen_size));
    if (s) vcs_package_store_close(s);
    chain_params_select(CHAIN_MAIN);
    s = saved ? vcs_package_store_open(dir, 1000000) : NULL;
    ZS_CHECK("chain legacy: matching signed history binds and reopens", s && access(marker, F_OK) == 0 &&
        store_chain_test_snapshot(release_path, before, size));
    if (s) vcs_package_store_close(s);
    if (made) test_rm_rf_recursive(dir);
    return failures;
}

struct store_chain_marker_fixture {
    char dir[512], marker[600], generation[600], sentinel[600];
    unsigned char generation_bytes[64]; size_t generation_size;
    struct vcs_package_store *reader;
};

static bool store_chain_marker_setup(struct store_chain_marker_fixture *f)
{
    memset(f, 0, sizeof(*f)); chain_params_select(CHAIN_MAIN);
    if (!test_mkdtemp(f->dir, sizeof(f->dir), "store_chain_invalid")) return false;
    (void)snprintf(f->marker, sizeof(f->marker), "%s/zcode/chain-binding.v1", f->dir);
    (void)snprintf(f->generation, sizeof(f->generation), "%s/zcode/store-generation", f->dir);
    (void)snprintf(f->sentinel, sizeof(f->sentinel), "%s/zcode/probe.zstmp.2147483647.0", f->dir);
    f->reader = vcs_package_store_open(f->dir, 1000000);
    struct vcs_package_store *writer = f->reader ? vcs_package_store_open(f->dir, 1000000) : NULL;
    uint8_t id[32]; bool moved = store_chain_seed_release(writer, 0x45, "fixture/refresh", id);
    if (writer) vcs_package_store_close(writer);
    return moved && store_chain_test_read(f->generation, f->generation_bytes,
                                           sizeof(f->generation_bytes), &f->generation_size);
}

static bool store_chain_marker_missing(struct store_chain_marker_fixture *f)
{
    FILE *probe = fopen(f->sentinel, "wb");
    bool staged = probe && fwrite("stay", 1, 4, probe) == 4;
    if (probe && fclose(probe) != 0) staged = false;
    return staged && unlink(f->marker) == 0 && !vcs_package_store_refresh(f->reader) &&
        store_chain_test_snapshot(f->generation, f->generation_bytes, f->generation_size) &&
        access(f->sentinel, F_OK) == 0;
}

static bool store_chain_marker_invalid(struct store_chain_marker_fixture *f)
{
    static const unsigned char invalid[] = "invalid\n";
    FILE *file = fopen(f->marker, "wb");
    bool wrote = file && fwrite(invalid, 1, sizeof(invalid) - 1, file) == sizeof(invalid) - 1;
    if (file && fclose(file) != 0) wrote = false;
    struct stat st;
    bool changed = wrote && chmod(f->marker, 0600) == 0 && lstat(f->marker, &st) == 0 &&
        S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600;
    if (!changed || vcs_package_store_refresh(f->reader)) return false;
    vcs_package_store_close(f->reader); f->reader = NULL;
    struct vcs_package_store *opened = vcs_package_store_open(f->dir, 1000000);
    bool refused = !opened && store_chain_test_snapshot(f->marker, invalid, sizeof(invalid) - 1) &&
        store_chain_test_snapshot(f->generation, f->generation_bytes, f->generation_size);
    if (opened) vcs_package_store_close(opened);
    return refused;
}

static bool store_chain_marker_link(struct store_chain_marker_fixture *f)
{
    if (unlink(f->marker) != 0 || symlink(f->generation, f->marker) != 0) return false;
    struct vcs_package_store *opened = vcs_package_store_open(f->dir, 1000000);
    bool refused = !opened && store_chain_test_snapshot(f->generation, f->generation_bytes, f->generation_size);
    if (opened) vcs_package_store_close(opened);
    return refused;
}

static int store_case_chain_marker_refusal(void)
{
    int failures = 0; struct store_chain_marker_fixture f;
    bool ready = store_chain_marker_setup(&f);
    bool missing = ready && store_chain_marker_missing(&f);
    ZS_CHECK("chain binding: missing marker blocks changed-generation recovery", missing);
    bool invalid = missing && store_chain_marker_invalid(&f);
    ZS_CHECK("chain binding: malformed private marker blocks refresh and reopen without mutation", invalid);
    ZS_CHECK("chain binding: symlink refuses without changing target", invalid && store_chain_marker_link(&f));
    if (f.reader) vcs_package_store_close(f.reader);
    if (f.dir[0]) test_rm_rf_recursive(f.dir);
    return failures;
}

static bool store_chain_damage_refused(const char *dir, const char *marker,
                                       const char *generation)
{
    char bad[700]; unsigned char gen_before[64], invalid[] = "broken\n"; size_t gen_size = 0;
    (void)snprintf(bad, sizeof(bad), "%s/zcode/releases/%064d", dir, 1);
    FILE *f = fopen(bad, "wb");
    bool wrote = f && fwrite(invalid, 1, sizeof(invalid) - 1, f) == sizeof(invalid) - 1;
    if (f && fclose(f) != 0) wrote = false;
    bool saved = wrote && unlink(marker) == 0 && store_chain_test_read(generation, gen_before, sizeof(gen_before), &gen_size);
    struct vcs_package_store *s = saved ? vcs_package_store_open(dir, 1000000) : NULL;
    bool refused = saved && !s &&
        access(marker, F_OK) != 0 && store_chain_test_snapshot(bad, invalid, sizeof(invalid) - 1) &&
        store_chain_test_snapshot(generation, gen_before, gen_size);
    if (s) vcs_package_store_close(s);
    return refused;
}

static int store_case_chain_legacy_empty_and_damaged(void)
{
    int failures = 0; char dir[512] = {0}, marker[600], generation[600];
    bool made = test_mkdtemp(dir, sizeof(dir), "store_chain_empty") != NULL;
    chain_params_select(CHAIN_MAIN);
    struct vcs_package_store *s = made ? vcs_package_store_open(dir, 1000000) : NULL;
    (void)snprintf(marker, sizeof(marker), "%s/zcode/chain-binding.v1", dir);
    (void)snprintf(generation, sizeof(generation), "%s/zcode/store-generation", dir);
    if (s) vcs_package_store_close(s);
    bool removed = made && unlink(marker) == 0;
    s = removed ? vcs_package_store_open(dir, 1000000) : NULL;
    bool empty_ok = s && access(marker, F_OK) == 0;
    ZS_CHECK("chain legacy: empty history initializes first binding", empty_ok);
    if (s) vcs_package_store_close(s);
    ZS_CHECK("chain legacy: damaged history refuses without quarantine or metadata change",
             empty_ok && store_chain_damage_refused(dir, marker, generation));
    if (made) test_rm_rf_recursive(dir);
    return failures;
}
#endif

#if !defined(_WIN32)
static int store_case_binding_flush(void)
{
    int failures = 0; char dir[512] = {0};
    bool made = test_mkdtemp(dir, sizeof(dir), "store_binding_flush") != NULL;
    unsigned long before = platform_private_flush_events();
    int64_t start = platform_time_monotonic_us();
    struct vcs_package_store *store = made ? vcs_package_store_open(dir, 1000000) : NULL;
    int64_t elapsed = platform_time_monotonic_us() - start;
    unsigned long count = platform_private_flush_events() - before;
    printf("  chain binding fresh open: flushes=%lu elapsed_us=%lld\n", count, (long long)elapsed);
    ZS_CHECK("fresh chain binding flushes its staged file exactly once", store && count == 1);
    if (store) vcs_package_store_close(store);
    if (made) test_rm_rf_recursive(dir);
    return failures;
}
#endif
int test_zcode_store(void)
{
    printf("\n=== zcode_store: local content-addressed package store ===\n");
    int failures = 0;
    failures += t_store_manifest_index_binding();
    failures += t_store_layout_and_flags();
    failures += t_store_manifest_admission();
    failures += t_store_chunk_flow();
    failures += t_store_chunk_commit_retry(false);
    failures += t_store_chunk_commit_retry(true);
    failures += t_store_dedup();
    failures += t_store_presence_intersection();
    failures += t_store_recovery();
    failures += t_store_open_scale();
    failures += t_store_interrupted_empty_layout();
    failures += t_store_nonempty_staging_after_commit();
    failures += t_store_stale_noop_pin();
    failures += t_store_refresh_stale_catalog();
    failures += t_store_refresh_staged_commit();
    failures += t_store_blocked_manifest_recovery();
    failures += t_store_linked_manifest_recovery();
    failures += t_store_noop_missing_authority();
    failures += t_store_corrupt_read_repair();
    failures += t_store_staging_quota();
    failures += t_store_hot_eviction();
    failures += t_store_rare_eviction();
    failures += t_store_pins();
    failures += t_store_possession_scheduler();
    failures += t_store_releases();
#if !defined(_WIN32)
    failures += store_case_binding_flush();
    failures += store_case_cross_chain_writer();
    failures += store_case_chain_legacy();
    failures += store_case_chain_marker_refusal();
    failures += store_case_chain_legacy_empty_and_damaged();
#endif
    failures += t_store_history_observation();
    failures += t_store_release_quarantine();
    failures += t_store_blob();
    failures += t_store_work_output();
    failures += t_store_exact_cache_restore();
    failures += t_store_serialized_recovery();
    failures += t_store_dump_state();
    failures += t_swarm_engine_dump_state();
    failures += t_swarm_receipt_dump_state();
    printf("=== zcode_store complete: %d failure(s) ===\n", failures);
    return failures;
}
