/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: exercise native swarm commands using isolated loopback seeders.
 */
#ifndef ZCL_TEST_ASSET_SWARM_CASES_H
#define ZCL_TEST_ASSET_SWARM_CASES_H

#include "chain/chainparams.h"
#include "command/ops_storage_assets_swarm.h"
#include "config/boot.h"
#include "config/boot_asset_swarm.h"
#include "controllers/native_handler_body.h"
#include "platform/environment_compat.h"

#include <signal.h>

enum { SW_TEST_A = 337920, SW_TEST_B = 409600 };

struct sw_test_seed {
    const char *vault;
    char port_file[512];
    pthread_t thread;
    uint16_t port;
    unsigned limit, reload_interval_s;
    bool started, passed;
};

static void *sw_test_serve(void *arg)
{
    struct sw_test_seed *seed = arg;
    struct json_value in, result;
    json_init(&in);
    json_init(&result);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "vault", seed->vault);
    (void)json_push_kv_str(&in, "port_file", seed->port_file);
    (void)json_push_kv_int(&in, "port", 0);
    (void)json_push_kv_int(&in, "idle_timeout_s", 5);
    (void)json_push_kv_int(&in, "max_requests", seed->limit);
    if (seed->reload_interval_s)
        (void)json_push_kv_int(&in, "reload_interval_s", seed->reload_interval_s);
    seed->passed = asset_vault_exec("ops.storage.assets.serve", &in, &result) &&
                   json_get_bool(json_get(&result, "ok"));
    if (seed->limit)
        seed->passed = seed->passed &&
            json_get_int_or(json_get(&result, "data"), "requests", 0) == seed->limit;
    json_free(&result);
    json_free(&in);
    return NULL;
}

static bool sw_test_start(struct sw_test_seed *seed, const char *vault,
                          const char *root, const char *leaf, unsigned limit)
{
    seed->vault = vault;
    seed->limit = limit;
    snprintf(seed->port_file, sizeof(seed->port_file), "%s/%s", root, leaf);
    seed->started = pthread_create(&seed->thread, NULL, sw_test_serve, seed) == 0;
    if (!seed->started)
        return false;
    for (int attempt = 0; attempt < 300; attempt++) {
        FILE *f = fopen(seed->port_file, "r");
        if (f) {
            unsigned port = 0;
            int read = fscanf(f, "%u", &port);
            fclose(f);
            if (read == 1 && port > 0 && port <= UINT16_MAX) {
                seed->port = (uint16_t)port;
                return true;
            }
            return false;
        }
        platform_sleep_ms(10);
    }
    return false;
}

static bool sw_test_join(struct sw_test_seed *seed)
{
    return seed->started && pthread_join(seed->thread, NULL) == 0 && seed->passed;
}

static bool sw_test_pattern(const char *dir, const char *leaf, size_t len, unsigned salt)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, leaf);
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    uint8_t buf[4096];
    for (size_t i = 0; i < sizeof(buf); i++)
        buf[i] = (uint8_t)((i * 73u + i / 31u) ^ salt);
    bool ok = true;
    for (size_t offset = 0; ok && offset < len; offset += sizeof(buf)) {
        size_t left = len - offset;
        size_t n = left < sizeof(buf) ? left : sizeof(buf);
        ok = fwrite(buf, 1, n, f) == n;
    }
    return fclose(f) == 0 && ok;
}

static bool sw_test_ingest_named(const char *src, const char *vault,
                                 const char *name, char root[65])
{
    struct json_value in, result;
    json_init(&in);
    json_init(&result);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "source", src);
    (void)json_push_kv_str(&in, "vault", vault);
    (void)json_push_kv_str(&in, "collection", name);
    bool ok = asset_vault_exec("ops.storage.assets.ingest", &in, &result) &&
              json_get_bool(json_get(&result, "ok"));
    const char *hex = json_get_str(json_get(json_get(&result, "data"), "merkle_root"));
    ok = ok && hex && strlen(hex) == 64;
    if (ok)
        memcpy(root, hex, 65);
    json_free(&result);
    json_free(&in);
    return ok;
}

static bool sw_test_ingest(const char *src, const char *vault, char root[65])
{
    return sw_test_ingest_named(src, vault, "snowplow-kit", root);
}

static void sw_test_endpoint(char endpoint[48], uint16_t port)
{
    snprintf(endpoint, 48, "127.0.0.1:%u", (unsigned)port);
}

static void sw_test_endpoints(char peers[96], uint16_t a, uint16_t b)
{
    char first[48], second[48];
    sw_test_endpoint(first, a);
    sw_test_endpoint(second, b);
    snprintf(peers, 96, "%s,%s", first, second);
}

static bool sw_test_pull(struct json_value *result, const char *vault, const char *pin,
                         const char *out, uint16_t a, uint16_t b)
{
    char peers[96];
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "vault", vault);
    (void)json_push_kv_str(&in, "collection", "snowplow-kit");
    if (a) {
        sw_test_endpoints(peers, a, b);
        (void)json_push_kv_str(&in, "peers", peers);
    }
    (void)json_push_kv_int(&in, "workers", 2);
    if (pin)
        (void)json_push_kv_str(&in, "merkle_root", pin);
    if (out)
        (void)json_push_kv_str(&in, "out", out);
    bool ok = asset_vault_exec("ops.storage.assets.pull", &in, result) &&
              json_get_bool(json_get(result, "ok"));
    json_free(&in);
    return ok;
}

static bool sw_test_verify(const char *vault, const char *root)
{
    struct json_value in, result;
    json_init(&in);
    json_init(&result);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "vault", vault);
    (void)json_push_kv_str(&in, "collection", "snowplow-kit");
    (void)json_push_kv_bool(&in, "deep", true);
    bool ok = asset_vault_exec("ops.storage.assets.verify", &in, &result) &&
              json_get_bool(json_get(&result, "ok"));
    const struct json_value *data = json_get(&result, "data");
    const struct json_value *row = json_at(json_get(data, "collections"), 0);
    const char *hex = json_get_str(json_get(row, "merkle_root"));
    ok = ok && hex && strcmp(hex, root) == 0 &&
         json_get_int_or(data, "blobs_checked", 0) == 3;
    json_free(&in);
    json_free(&result);
    return ok;
}

static bool sw_test_same_file(const char *src, const char *out, const char *leaf)
{
    char a[512], b[512];
    snprintf(a, sizeof(a), "%s/%s", src, leaf);
    snprintf(b, sizeof(b), "%s/%s", out, leaf);
    FILE *fa = fopen(a, "rb");
    FILE *fb = fopen(b, "rb");
    bool ok = fa && fb;
    while (ok) {
        uint8_t left[4096], right[4096];
        size_t n = fread(left, 1, sizeof(left), fa);
        size_t m = fread(right, 1, sizeof(right), fb);
        ok = n == m && memcmp(left, right, n) == 0;
        if (n < sizeof(left)) {
            ok = ok && !ferror(fa) && !ferror(fb);
            break;
        }
    }
    if (fa)
        fclose(fa);
    if (fb)
        fclose(fb);
    return ok;
}

static bool sw_test_telemetry(const char *vault, struct json_value *doc)
{
    char path[512], text[4096];
    snprintf(path, sizeof(path), "%s/telemetry.json", vault);
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t n = fread(text, 1, sizeof(text), f);
    fclose(f);
    if (!n || n == sizeof(text) || !json_read(doc, text, n))
        return false;
    const char *schema = json_get_str(json_get(doc, "schema"));
    return schema && strcmp(schema, "z23.asset_vault.telemetry.v1") == 0 &&
           json_get_int_or(doc, "updated_at", 0) > 0;
}

static bool sw_test_record_peer(const char *vault, const char *name, uint16_t port)
{
    char endpoint[48];
    sw_test_endpoint(endpoint, port);
    struct json_value in, result;
    json_init(&in);
    json_set_object(&in);
    json_init(&result);
    (void)json_push_kv_str(&in, "vault", vault);
    (void)json_push_kv_str(&in, "peer", name);
    (void)json_push_kv_str(&in, "endpoint", endpoint);
    bool ok = asset_vault_exec("ops.storage.assets.record-peer", &in, &result);
    const struct json_value *data = json_get(&result, "data");
    const char *echoed = json_get_str(json_get(data, "endpoint"));
    ok = ok && json_get_bool(json_get(&result, "ok")) &&
         echoed && strcmp(echoed, endpoint) == 0;
    json_free(&in);
    json_free(&result);
    return ok;
}

static bool sw_test_peer_row(const struct json_value *row, uint16_t port)
{
    char endpoint[48];
    sw_test_endpoint(endpoint, port);
    const char *advertised = json_get_str(json_get(row, "endpoint"));
    return advertised && strcmp(advertised, endpoint) == 0 &&
           json_get_bool(json_get(row, "healthy")) &&
           json_get_int_or(row, "rtt_ms", -1) >= 0;
}

static bool sw_test_catalog(struct json_value *result, const char *vault,
                            const char *peers)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "vault", vault);
    if (peers)
        (void)json_push_kv_str(&in, "peers", peers);
    bool ok = asset_vault_exec("ops.storage.assets.catalog", &in, result) &&
              json_get_bool(json_get(result, "ok"));
    json_free(&in);
    return ok;
}

static bool sw_test_catalog_collection(const struct json_value *row, const char *name,
                                       const char *root, int64_t holders, bool conflict)
{
    const char *advertised_name = json_get_str(json_get(row, "collection"));
    const char *advertised_root = json_get_str(json_get(row, "merkle_root"));
    return advertised_name && strcmp(advertised_name, name) == 0 &&
           advertised_root && strcmp(advertised_root, root) == 0 &&
           json_get_int_or(row, "peers_hosting", -1) == holders &&
           json_get(row, "conflict") &&
           json_get_bool(json_get(row, "conflict")) == conflict;
}

static int sw_test_catalog_agreement(const struct sw_test_seed seeds[2],
                                     const char *vault, const char *root)
{
    int failures = 0;
    struct json_value result;
    json_init(&result);
    bool ok = sw_test_catalog(&result, vault, NULL);
    const struct json_value *data = json_get(&result, "data");
    const struct json_value *peers = json_get(data, "peers");
    const struct json_value *row = json_at(json_get(data, "collections"), 0);
    SHK_CHECK("catalog discovers both receipt endpoints and merges matching roots",
              ok && json_get_int_or(data, "peers_healthy", -1) == 2 &&
              json_get_int_or(data, "collection_count", -1) == 1 &&
              json_get_int_or(data, "conflict_count", -1) == 0 &&
              sw_test_catalog_collection(row, "snowplow-kit", root, 2, false));
    SHK_CHECK("catalog reports both seeders' live inventory and timing",
              json_size(peers) == 2 && sw_test_peer_row(json_at(peers, 0), seeds[0].port) &&
              sw_test_peer_row(json_at(peers, 1), seeds[1].port) &&
              json_get_int_or(json_at(peers, 0), "collections", -1) == 1 &&
              json_get_int_or(json_at(peers, 1), "blobs", -1) == 2);
    json_free(&result);
    return failures;
}

static int sw_test_fresh_pull(const struct sw_test_seed seeds[2], const char *vault,
                              const char *src, const char *out, const char *root)
{
    int failures = 0;
    struct json_value result;
    json_init(&result);
    bool ok = sw_test_pull(&result, vault, NULL, out, 0, 0);
    const struct json_value *data = json_get(&result, "data");
    const struct json_value *peers = json_get(data, "peers");
    SHK_CHECK("pull without peers discovers and deduplicates receipt endpoints",
              json_size(peers) == 2 && sw_test_peer_row(json_at(peers, 0), seeds[0].port) &&
              sw_test_peer_row(json_at(peers, 1), seeds[1].port));
    SHK_CHECK("swarm pulls two distinct multi-chunk blobs across two peers",
              ok && json_get_int_or(data, "peers_healthy", 0) == 2 &&
              json_get_int_or(data, "blobs_total", 0) == 2 &&
              json_get_int_or(data, "blobs_fetched", 0) == 2 &&
              json_get_int_or(data, "bytes_fetched", 0) == SW_TEST_A + SW_TEST_B &&
              json_get_int_or(data, "mbps_x100", 0) > 0);
    SHK_CHECK("swarm verifies all SHA3 digests and the canonical Merkle root",
              sw_test_verify(vault, root));
    SHK_CHECK("swarm materializes all paths byte-for-byte including duplicates",
              json_get_bool(json_get(data, "materialized")) &&
              sw_test_same_file(src, out, "a.bin") &&
              sw_test_same_file(src, out, "a-copy.bin") &&
              sw_test_same_file(src, out, "b.bin"));
    json_free(&result);
    return failures;
}

static int sw_test_resume(const struct sw_test_seed seeds[2], const char *vault, const char *root)
{
    int failures = 0;
    struct json_value result;
    json_init(&result);
    bool ok = sw_test_pull(&result, vault, root, NULL, 0, 0);
    const struct json_value *data = json_get(&result, "data");
    const struct json_value *peers = json_get(data, "peers");
    SHK_CHECK("environment peer list overrides vault receipts for pull",
              ok && json_size(peers) == 1 && sw_test_peer_row(json_at(peers, 0), seeds[1].port));
    SHK_CHECK("swarm resume skips every distinct blob",
              ok && json_get_int_or(data, "blobs_fetched", -1) == 0 &&
              json_get_int_or(data, "dedup_skipped_blobs", 0) == 2 &&
              json_get_int_or(data, "bytes_fetched", -1) == 0);
    json_free(&result);
    json_init(&result);
    SHK_CHECK("swarm accumulates successful pull telemetry",
              sw_test_telemetry(vault, &result) &&
              json_get_int_or(&result, "pulls_total", 0) == 2 &&
              json_get_int_or(&result, "pulls_failed", -1) == 0 &&
              json_get_int_or(&result, "fetched_blobs", 0) == 2 &&
              json_get_int_or(&result, "dedup_skipped_blobs", 0) == 2 &&
              json_get_int_or(&result, "last_pull_at", 0) > 0);
    json_free(&result);
    return failures;
}

static int sw_test_discovery(const struct sw_test_seed seeds[2], const char *vault,
                             const char *src, const char *out, const char *root)
{
    int failures = 0;
    const char *key = "ZCL_ASSET_SWARM_PEERS";
    char prior[AV_SW_ENDPOINT_CAP * AV_SW_PEERS], override[48];
    bool present;
    bool saved = platform_environment_get(key, prior, sizeof(prior), &present) == 0;
    SHK_CHECK("save the swarm discovery environment", saved);
    if (!saved)
        return failures;
    bool receipts = platform_environment_unset(key) == 0 &&
                    !sw_test_record_peer(vault, "invalid", 0) &&
                    sw_test_record_peer(vault, "a", seeds[0].port) &&
                    sw_test_record_peer(vault, "a-copy", seeds[0].port) &&
                    sw_test_record_peer(vault, "b", seeds[1].port);
    SHK_CHECK("record valid endpoints and refuse a zero port", receipts);
    if (receipts) {
        failures += sw_test_catalog_agreement(seeds, vault, root);
        failures += sw_test_fresh_pull(seeds, vault, src, out, root);
        sw_test_endpoint(override, seeds[1].port);
        bool set = platform_environment_set(key, override, 1) == 0;
        SHK_CHECK("set a discovery override pointing to the second seeder", set);
        if (set)
            failures += sw_test_resume(seeds, vault, root);
    }
    int restored = present ? platform_environment_set(key, prior, 1) : platform_environment_unset(key);
    SHK_CHECK("restore original swarm discovery environment", restored == 0);
    return failures;
}

static int sw_test_striping(const char *const seed_vaults[2])
{
    int failures = 0;
    int64_t bytes[2] = {0};
    for (size_t i = 0; i < 2; i++) {
        struct json_value doc;
        json_init(&doc);
        bytes[i] = sw_test_telemetry(seed_vaults[i], &doc) ?
            json_get_int_or(&doc, "served_bytes", -1) : -1;
        SHK_CHECK("each seeder served both chunks of one distinct blob",
                  json_get_int_or(&doc, "served_chunks", -1) == 2 &&
                  (bytes[i] == SW_TEST_A || bytes[i] == SW_TEST_B));
        json_free(&doc);
    }
    SHK_CHECK("the seeders striped both distinct blobs in RTT-dependent order",
              bytes[0] + bytes[1] == SW_TEST_A + SW_TEST_B);
    return failures;
}

static int sw_test_pair(const char *dir, const char *src, const char *const seed_vaults[2],
                        const char *root)
{
    int failures = 0;
    char vault[384], out[384];
    snprintf(vault, sizeof(vault), "%s/new-user", dir);
    snprintf(out, sizeof(out), "%s/materialized", dir);
    struct sw_test_seed seeds[2] = {0};
    bool ready_a = sw_test_start(&seeds[0], seed_vaults[0], dir, "port-a", 0);
    bool ready_b = sw_test_start(&seeds[1], seed_vaults[1], dir, "port-b", 0);
    SHK_CHECK("two seeders publish ephemeral ports after listening", ready_a && ready_b);
    if (ready_a && ready_b)
        failures += sw_test_discovery(seeds, vault, src, out, root);
    SHK_CHECK("both seeders exit cleanly after idle timeout",
              sw_test_join(&seeds[0]) & sw_test_join(&seeds[1]));
    failures += sw_test_striping(seed_vaults);
    return failures;
}

static bool sw_test_staging_empty(const char *vault)
{
    char path[512];
    struct platform_directory_list dirs = {0}, files = {0};
    snprintf(path, sizeof(path), "%s/blobs/.tmp", vault);
    bool ok = platform_directory_list_children_sorted(path, &dirs, &files) &&
              dirs.count == 0 && files.count == 0;
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
    return ok;
}

static int sw_test_corruption(const char *dir, const char *const seed_vaults[2],
                              const char *root)
{
    int failures = 0;
    /* The first two manifest rows share a blob. Either distinct blob can be
     * assigned to seeder A depending on the RTT samples. */
    SHK_CHECK("corrupt both of seeder A's distinct blobs in place",
              av_corrupt_manifest_blob(seed_vaults[0], 0) &&
              av_corrupt_manifest_blob(seed_vaults[0], 2));
    struct sw_test_seed seeds[2] = {0};
    bool ready_a = sw_test_start(&seeds[0], seed_vaults[0], dir, "bad-port", 0);
    bool ready_b = sw_test_start(&seeds[1], seed_vaults[1], dir, "good-port", 0);
    SHK_CHECK("adversarial seeders ready", ready_a && ready_b);
    if (ready_a && ready_b) {
        char vault[384];
        snprintf(vault, sizeof(vault), "%s/failover-user", dir);
        struct json_value result;
        json_init(&result);
        bool ok = sw_test_pull(&result, vault, root, NULL, seeds[0].port, seeds[1].port);
        const struct json_value *data = json_get(&result, "data");
        SHK_CHECK("corrupt peer is demoted and its blob is fetched from the other peer",
                  ok && json_get_int_or(data, "corrupt_rejections", 0) >= 1 &&
                  json_get_int_or(data, "failovers", 0) >= 1 &&
                  json_get_int_or(data, "peers_failed", 0) == 1 &&
                  json_get_int_or(data, "blobs_fetched", 0) == 2);
        SHK_CHECK("failover leaves only authenticated blobs and manifest",
                  sw_test_verify(vault, root) && sw_test_staging_empty(vault));
        json_free(&result);
    }
    SHK_CHECK("adversarial seeders exit cleanly",
              sw_test_join(&seeds[0]) & sw_test_join(&seeds[1]));
    return failures;
}

static int sw_test_ping_limit(const char *dir, const char *vault)
{
    int failures = 0;
    struct sw_test_seed seed = {0};
    bool started = sw_test_start(&seed, vault, dir, "ping-port", 1);
    SHK_CHECK("request-limited seeder becomes ready", started);
    if (started) {
        char peer[48];
        snprintf(peer, sizeof(peer), "127.0.0.1:%u", (unsigned)seed.port);
        uint32_t collections = 0, blobs = 0;
        SHK_CHECK("public PING helper decodes version and live inventory",
                  av_swarm_ping_peer(peer, NULL, &collections, &blobs) &&
                  collections == 1 && blobs == 2);
    }
    SHK_CHECK("seeder exits after serving exactly one request", sw_test_join(&seed));
    return failures;
}

static bool sw_test_split_brain_setup(const char *dir, const char *good_root,
                                      char alt_vault[384], char bad_vault[384])
{
    char alt_src[384], alt_root[65], bad_root[65], mpath[512];
    snprintf(alt_src, sizeof(alt_src), "%s/alt-source", dir);
    snprintf(alt_vault, 384, "%s/vault-alt", dir);
    snprintf(bad_vault, 384, "%s/vault-bad-manifest", dir);
    bool ok = platform_directory_create(alt_src, 0700) == 0 &&
              sw_test_pattern(alt_src, "a.bin", 8192, 91) &&
              sw_test_ingest(alt_src, alt_vault, alt_root) &&
              strcmp(alt_root, good_root) != 0 &&
              sw_test_ingest(alt_src, bad_vault, bad_root);
    if (!ok)
        return false;
    snprintf(mpath, sizeof(mpath), "%s/manifests/snowplow-kit.json", bad_vault);
    return asset_vault_write_file(mpath, "{\"schema\":\"broken\"}", 19);
}

static int sw_test_corrupt_manifest_checks(const char *dir, const char *good_root,
                                           uint16_t bad_port, uint16_t good_port)
{
    int failures = 0;
    char bad_user[384], only_bad[384];
    snprintf(bad_user, sizeof(bad_user), "%s/bad-manifest-user", dir);
    snprintf(only_bad, sizeof(only_bad), "%s/only-bad-manifest", dir);
    struct json_value res, tel;
    json_init(&res);
    bool ok = sw_test_pull(&res, bad_user, NULL, NULL, bad_port, good_port);
    SHK_CHECK("corrupt-manifest peer fails over cleanly to healthy peer",
              ok && sw_test_verify(bad_user, good_root) &&
              json_get_int_or(json_get(&res, "data"), "peers_healthy", 0) >= 1);
    json_free(&res);
    json_init(&res);
    ok = sw_test_pull(&res, only_bad, NULL, NULL, bad_port, bad_port);
    json_free(&res);
    json_init(&tel);
    SHK_CHECK("corrupt-manifest peer increments corrupt_rejections telemetry",
              !ok && sw_test_telemetry(only_bad, &tel) &&
              json_get_int_or(&tel, "corrupt_rejections", 0) >= 1);
    json_free(&tel);
    return failures;
}

static int sw_test_split_brain_checks(const char *dir, const char *good_root,
                                      uint16_t good_port, uint16_t alt_port)
{
    int failures = 0;
    char pull_vault[384];
    snprintf(pull_vault, sizeof(pull_vault), "%s/sb-user", dir);
    struct json_value res;
    json_init(&res);
    bool ok = sw_test_pull(&res, pull_vault, NULL, NULL, good_port, alt_port);
    const char *code = json_get_str(json_get(json_get(&res, "error"), "code"));
    SHK_CHECK("unpinned pull refuses conflicting peer roots (ASSET_SWARM_SPLIT_BRAIN)",
              !ok && code && strcmp(code, "ASSET_SWARM_SPLIT_BRAIN") == 0);
    json_free(&res);
    json_init(&res);
    ok = sw_test_pull(&res, pull_vault, good_root, NULL, good_port, alt_port);
    SHK_CHECK("pinned pull resolves conflict to the pinned merkle root",
              ok && sw_test_verify(pull_vault, good_root));
    json_free(&res);
    return failures;
}

static int sw_test_catalog_conflict(const struct sw_test_seed seeds[3],
                                    const char *good_root)
{
    int failures = 0;
    char peers[96];
    sw_test_endpoints(peers, seeds[0].port, seeds[1].port);
    struct json_value result;
    json_init(&result);
    bool ok = sw_test_catalog(&result, seeds[0].vault, peers);
    const struct json_value *data = json_get(&result, "data");
    const struct json_value *rows = json_get(data, "collections");
    const struct json_value *first = json_at(rows, 0), *second = json_at(rows, 1);
    const char *root_a = json_get_str(json_get(first, "merkle_root"));
    const char *root_b = json_get_str(json_get(second, "merkle_root"));
    SHK_CHECK("catalog preserves both advertised roots and counts one split-brain collection",
              ok && json_get_int_or(data, "peers_healthy", -1) == 2 &&
              json_get_int_or(data, "conflict_count", -1) == 1 &&
              json_get_int_or(data, "collection_count", -1) == 2 &&
              root_a && root_b && strcmp(root_a, root_b) != 0 &&
              (strcmp(root_a, good_root) == 0 || strcmp(root_b, good_root) == 0));
    SHK_CHECK("both conflicting variants name one hosting seeder",
              root_a && root_b &&
              sw_test_catalog_collection(first, "snowplow-kit", root_a, 1, true) &&
              sw_test_catalog_collection(second, "snowplow-kit", root_b, 1, true));
    json_free(&result);
    return failures;
}

static int sw_test_split_brain(const char *dir, const char *good_vault,
                               const char *good_root)
{
    int failures = 0;
    char alt_vault[384], bad_vault[384];
    bool built = sw_test_split_brain_setup(dir, good_root, alt_vault, bad_vault);
    SHK_CHECK("prepare conflicting and corrupt-manifest peer vaults", built);
    if (!built)
        return failures;
    struct sw_test_seed seeds[3] = {0};
    bool ready = sw_test_start(&seeds[0], good_vault, dir, "sb-good", 0) &&
                 sw_test_start(&seeds[1], alt_vault, dir, "sb-alt", 0) &&
                 sw_test_start(&seeds[2], bad_vault, dir, "sb-bad", 0);
    SHK_CHECK("split-brain and corrupt-manifest seeders ready", ready);
    if (ready) {
        failures += sw_test_catalog_conflict(seeds, good_root);
        failures += sw_test_split_brain_checks(dir, good_root, seeds[0].port, seeds[1].port);
        failures += sw_test_corrupt_manifest_checks(dir, good_root, seeds[2].port, seeds[0].port);
    }
    SHK_CHECK("split-brain seeders exit cleanly",
              sw_test_join(&seeds[0]) & sw_test_join(&seeds[1]) & sw_test_join(&seeds[2]));
    return failures;
}

static bool sw_test_wait_reload(const char *peer)
{
    for (size_t i = 0; i < 60; i++) {
        uint32_t collections, blobs;
        if (av_swarm_ping_peer(peer, NULL, &collections, &blobs) &&
            collections == 2 && blobs == 3)
            return true;
        platform_sleep_ms(50);
    }
    return false;
}

static int sw_test_reloaded_catalog(const char *peer, const char *vault,
                                    const char *second_root)
{
    int failures = 0;
    struct json_value result;
    json_init(&result);
    bool ok = sw_test_catalog(&result, vault, peer);
    const struct json_value *data = json_get(&result, "data");
    const struct json_value *second = json_at(json_get(data, "collections"), 1);
    SHK_CHECK("running seeder's catalog includes the newly ingested collection",
              ok && json_get_int_or(data, "collection_count", -1) == 2 &&
              sw_test_catalog_collection(second, "winter-kit", second_root, 1, false));
    json_free(&result);
    return failures;
}

static int sw_test_hot_reload(const char *dir, const char *vault)
{
    int failures = 0;
    char src[384], peer[48], second_root[65];
    snprintf(src, sizeof(src), "%s/hot-source", dir);
    struct sw_test_seed seed = { .reload_interval_s = 1 };
    bool started = sw_test_start(&seed, vault, dir, "hot-port", 0);
    SHK_CHECK("hot-reload seeder is listening", started);
    if (started) {
        sw_test_endpoint(peer, seed.port);
        uint32_t collections, blobs;
        SHK_CHECK("seeder starts with one collection and two blobs",
                  av_swarm_ping_peer(peer, NULL, &collections, &blobs) &&
                  collections == 1 && blobs == 2);
        bool ingested = platform_directory_create(src, 0700) == 0 &&
                        sw_test_pattern(src, "new.bin", 8192, 47) &&
                        sw_test_ingest_named(src, vault, "winter-kit", second_root);
        SHK_CHECK("ingest a second collection while the seeder stays live", ingested);
        bool reloaded = ingested && sw_test_wait_reload(peer);
        SHK_CHECK("next catalog reload updates PONG to two collections and three blobs", reloaded);
        if (reloaded) {
            failures += sw_test_reloaded_catalog(peer, vault, second_root);
            SHK_CHECK("request seeder shutdown with SIGTERM", raise(SIGTERM) == 0);
        }
    }
    SHK_CHECK("hot-reload seeder exits cleanly", sw_test_join(&seed));
    return failures;
}

static int shk_case_asset_swarm(void)
{
    int failures = 0;
    char dir[256], src[384], a[384], b[384], root[65], other_root[65];
    test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "asset-swarm");
    snprintf(src, sizeof(src), "%s/source", dir);
    snprintf(a, sizeof(a), "%s/vault-a", dir);
    snprintf(b, sizeof(b), "%s/vault-b", dir);
    bool ready = platform_directory_create(src, 0700) == 0 &&
                 sw_test_pattern(src, "a.bin", SW_TEST_A, 11) &&
                 sw_test_pattern(src, "a-copy.bin", SW_TEST_A, 11) &&
                 sw_test_pattern(src, "b.bin", SW_TEST_B, 29) &&
                 sw_test_ingest(src, a, root) && sw_test_ingest(src, b, other_root) &&
                 strcmp(root, other_root) == 0;
    SHK_CHECK("build two isolated multi-chunk swarm vaults", ready);
    if (ready) {
        const char *const seeds[2] = {a, b};
        failures += sw_test_ping_limit(dir, a);
        failures += sw_test_pair(dir, src, seeds, root);
        failures += sw_test_corruption(dir, seeds, root);
        failures += sw_test_split_brain(dir, b, root);
        failures += sw_test_hot_reload(dir, b);
    }
    SHK_CHECK("remove asset swarm fixtures", test_rm_rf_recursive(dir) == 0);
    return failures;
}

static int sw_test_service_policy(const char *vault, const char *missing)
{
    const struct chain_research_descriptor profile = {0};
    const struct {
        const char *name;
        enum boot_asset_swarm_mode mode;
        bool listen, present, expected;
        struct app_context ctx;
    } cases[] = {
        { "canonical mainnet", BOOT_ASSET_SWARM_AUTO, true, true, true,
          { .operator_lane = ZCL_OPERATOR_LANE_CANONICAL } },
        { "missing vault", BOOT_ASSET_SWARM_AUTO, true, false, false, {0} },
        { "listen disabled", BOOT_ASSET_SWARM_AUTO, false, true, false, {0} },
        { "testnet", BOOT_ASSET_SWARM_AUTO, true, true, false, { .testnet = true } },
        { "regtest", BOOT_ASSET_SWARM_AUTO, true, true, false, { .regtest = true } },
        { "testnet profile", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .testnet_profile = &profile } },
        { "private listeners", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .private_listeners = true } },
        { "onion only", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .onlynet_onion = true } },
        { "loopback P2P bind", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .p2p_bind_address = "127.0.0.2" } },
        { "soak lane", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .operator_lane = ZCL_OPERATOR_LANE_SOAK } },
        { "dev lane", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .operator_lane = ZCL_OPERATOR_LANE_DEV } },
        { "test lane", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .operator_lane = ZCL_OPERATOR_LANE_TEST } },
        { "copy lane", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .operator_lane = ZCL_OPERATOR_LANE_COPY } },
        { "standby lane", BOOT_ASSET_SWARM_AUTO, true, true, false,
          { .operator_lane = ZCL_OPERATOR_LANE_STANDBY } },
        { "explicit off", BOOT_ASSET_SWARM_OFF, true, true, false, {0} },
        { "explicit on", BOOT_ASSET_SWARM_ON, false, false, true,
          { .testnet = true, .private_listeners = true } },
    };
    int failures = 0;
    SHK_CHECK("asset swarm auto policy sees a real manifests directory",
              av_sw_embedded_vault_present(vault));
    SHK_CHECK("asset swarm auto policy ignores a missing vault",
              !av_sw_embedded_vault_present(missing));
    SHK_CHECK("asset swarm auto policy rejects NULL context",
              !boot_asset_swarm_enabled(NULL, BOOT_ASSET_SWARM_AUTO, true, true));
    struct zcl_service_kernel null_kernel;
    zcl_service_kernel_init(&null_kernel);
    SHK_CHECK("asset swarm registration rejects NULL config",
              !boot_asset_swarm_register_service(&null_kernel, NULL));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        SHK_CHECK(cases[i].name,
                  boot_asset_swarm_enabled(&cases[i].ctx, cases[i].mode,
                                           cases[i].listen, cases[i].present) ==
                      cases[i].expected);
    }
    return failures;
}

static int sw_test_service_collision(struct av_sw_embedded_config cfg)
{
    int failures = 0;
    platform_socket_t occupied = av_sw_listen(cfg.bind, &cfg.port);
    SHK_CHECK("reserve an isolated loopback port", occupied != PLATFORM_SOCKET_INVALID);
    if (occupied == PLATFORM_SOCKET_INVALID)
        return failures;
    struct zcl_service_kernel kernel;
    zcl_service_kernel_init(&kernel);
    SHK_CHECK("register conflicting optional asset swarm",
              boot_asset_swarm_register_service(&kernel, &cfg));
    SHK_CHECK("asset swarm bind failure leaves the kernel running",
              zcl_service_kernel_start_all(&kernel));
    const struct zcl_service_entry *entry = zcl_service_kernel_find(&kernel, "asset_swarm");
    SHK_CHECK("conflicting seeder fails without publishing a listener",
              entry && entry->state == ZCL_SERVICE_FAILED && boot_asset_swarm_port() == 0);
    zcl_service_kernel_stop_all(&kernel);
    av_sw_close(&occupied);
    return failures;
}

static bool sw_test_service_pull(const char *vault, const char *pin,
                                 const char *out, const char *endpoint)
{
    struct json_value input, reply;
    json_init(&input);
    json_init(&reply);
    json_set_object(&input);
    (void)json_push_kv_str(&input, "vault", vault);
    (void)json_push_kv_str(&input, "collection", "snowplow-kit");
    (void)json_push_kv_str(&input, "merkle_root", pin);
    (void)json_push_kv_str(&input, "out", out);
    (void)json_push_kv_str(&input, "peers", endpoint);
    bool ok = asset_vault_exec("ops.storage.assets.pull", &input, &reply) &&
              json_get_bool(json_get(&reply, "ok")) &&
              json_get_int_or(json_get(&reply, "data"), "blobs_fetched", 0) == 2;
    json_free(&reply);
    json_free(&input);
    return ok;
}

static int sw_test_service_round_trip(const struct av_sw_embedded_config *cfg,
                                      const char *src, const char *pull,
                                      const char *out, const char *pin)
{
    struct zcl_service_kernel kernel;
    zcl_service_kernel_init(&kernel);
    int failures = 0;
    SHK_CHECK("register in-process asset swarm", boot_asset_swarm_register_service(&kernel, cfg));
    SHK_CHECK("start asset swarm with the maintenance kernel", zcl_service_kernel_start_all(&kernel));
    uint16_t port = boot_asset_swarm_port();
    SHK_CHECK("in-process seeder reports an ephemeral port", port > 0);
    if (!port) {
        zcl_service_kernel_stop_all(&kernel);
        return failures;
    }
    char endpoint[48];
    sw_test_endpoint(endpoint, port);
    uint32_t collections, blobs;
    SHK_CHECK("in-process seeder reports one collection and two blobs",
              av_swarm_ping_peer(endpoint, NULL, &collections, &blobs) &&
              collections == 1 && blobs == 2);
    SHK_CHECK("pull two verified blobs from the in-process seeder",
              sw_test_service_pull(pull, pin, out, endpoint));
    SHK_CHECK("materialized assets match the seed",
              sw_test_same_file(src, out, "a.bin") && sw_test_same_file(src, out, "b.bin"));
    struct zcl_service_kernel second;
    zcl_service_kernel_init(&second);
    SHK_CHECK("second kernel rejects concurrent asset swarm start cleanly",
              boot_asset_swarm_register_service(&second, cfg) &&
              zcl_service_kernel_start_all(&second) &&
              zcl_service_kernel_find(&second, "asset_swarm")->state == ZCL_SERVICE_FAILED);
    zcl_service_kernel_stop_all(&second);
    zcl_service_kernel_stop_all(&kernel);
    zcl_service_kernel_stop_all(&kernel);
    const struct zcl_service_entry *entry = zcl_service_kernel_find(&kernel, "asset_swarm");
    SHK_CHECK("kernel stop joins the seeder and closes its listener",
              entry && entry->state == ZCL_SERVICE_STOPPED && boot_asset_swarm_port() == 0 &&
              !av_swarm_ping_peer(endpoint, NULL, NULL, NULL));
    struct json_value telemetry;
    json_init(&telemetry);
    SHK_CHECK("seeder shutdown flushes transfer telemetry",
              sw_test_telemetry(cfg->vault, &telemetry) &&
              json_get_int_or(&telemetry, "served_bytes", 0) == SW_TEST_A + SW_TEST_B &&
              json_get_int_or(&telemetry, "served_manifests", 0) > 0);
    json_free(&telemetry);
    return failures;
}

static int shk_case_asset_service(void)
{
    int failures = 0;
    char dir[256], src[384], seed[384], pull[384], out[384], pin[65];
    test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "asset-service");
    snprintf(src, sizeof(src), "%s/source", dir);
    snprintf(seed, sizeof(seed), "%s/seed", dir);
    snprintf(pull, sizeof(pull), "%s/pull", dir);
    snprintf(out, sizeof(out), "%s/out", dir);
    bool ready = platform_directory_create(src, 0700) == 0 &&
                 sw_test_pattern(src, "a.bin", SW_TEST_A, 11) &&
                 sw_test_pattern(src, "b.bin", SW_TEST_B, 29) &&
                 sw_test_ingest(src, seed, pin);
    SHK_CHECK("build isolated node seeder fixture", ready);
    if (ready) {
        const struct av_sw_embedded_config cfg = { .vault = seed, .bind = "127.0.0.1" };
        failures += sw_test_service_policy(seed, pull);
        failures += sw_test_service_collision(cfg);
        failures += sw_test_service_round_trip(&cfg, src, pull, out, pin);
    }
    SHK_CHECK("remove node seeder fixtures", test_rm_rf_recursive(dir) == 0);
    return failures;
}

#endif
