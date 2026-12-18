/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * zcode_swarm scenario checks: provider-directed downloads (no WANT to
 * an unauthenticated advertiser, restart-preserved restriction), the
 * bounded-provider/legacy-record/event-driven-schedule paths, dual-
 * signed receipt exchange and a DHT-recovered
 * provider evidence peer offer.
 *
 * Split out of test_zcode_swarm.c (which keeps the includes, the
 * fixture helpers shared across siblings, and the group entry point)
 * so no family member crosses the 1,500-line ceiling. */

#include "test/test_core.h"

#include "test/public_shape_fixture.h"

#include "base/hex.h"
#include "base/serialize_le.h"
#include "command/native_command.h"
#include "config/boot_zcode_dht.h"
#include "vcs/blob_store.h"
#include "vcs/package_prepare.h"
#include "vcs/package_public_shape.h"
#include "vcs/package_release.h"
#include "vcs/package_service.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm_node.h"
#include "vcs/package_transport.h"
#include "vcs/service_receipt.h"
#include "util/util.h"

#include <secp256k1.h>

#include "chain/chainparams.h"
#include "core/uint256.h"
#include "keys/key.h"
#include "keys/key_io.h"
#include "script/standard.h"
#include "vcs/package_accept.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "test/test_zcode_swarm_priv.h"

static int provider_case_empty_refusal(struct sw_node *n, struct sw_pkg *p)
{
    int failures = 0;
    struct vcs_zcode_dht_provider_route route = {
        .authenticated_count = 0,
        .reachability_pending = 2,
        .policy_denied = 3,
    };
    struct json_value route_json;
    json_init(&route_json);
    boot_zcode_dht_provider_route_test_render(
        &route_json, &route, VCS_SWARM_FETCH_NO_PROVIDER);
    SW_CHECK("provider: empty authenticated route is named fail-closed JSON",
             !json_get_bool_or(&route_json, "ok", true) &&
             strcmp(json_get_str(json_get(&route_json, "code")),
                    "FETCH_REFUSED") == 0 &&
             strcmp(json_get_str(json_get(&route_json, "fetch_result")),
                    "no-authenticated-provider") == 0 &&
             json_get_int(json_get(&route_json,
                                   "authenticated_providers")) == 0 &&
             json_get_int(json_get(&route_json,
                                   "reachability_pending")) == 2);
    json_free(&route_json);
    const uint64_t zero_peers[2] = {0, 0};
    SW_CHECK("provider: empty directed fetch is refused before registration",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 1,
                                         NULL, 0) ==
                 VCS_SWARM_FETCH_NO_PROVIDER);
    SW_CHECK("provider: zero-only bounded fetch has the same exact refusal",
             vcs_swarm_engine_fetch_from_bounded(
                 n->engine, p->root, SW_DAY, 1, zero_peers, 2, 4096) ==
                 VCS_SWARM_FETCH_NO_PROVIDER);
    struct vcs_swarm_download_status empty_status;
    SW_CHECK("provider: refusal creates no active or resumable download",
             vcs_swarm_engine_download_status(n->engine, p->root,
                                              &empty_status) &&
             empty_status.state == VCS_SWARM_DL_INACTIVE);
    vcs_swarm_engine_free(n->engine);
    n->engine = vcs_swarm_engine_create(n->store, n->book, n->zcode_dir,
                                        sw_score_contributor, NULL);
    SW_CHECK("provider: refusal leaves no record to reload",
             n->engine != NULL &&
             vcs_swarm_engine_download_status(n->engine, p->root,
                                              &empty_status) &&
             empty_status.state == VCS_SWARM_DL_INACTIVE);
    return failures;
}

static int provider_case_exact_bind(struct sw_node *n, struct sw_pkg *p,
                                     uint64_t bad, uint64_t honest,
                                     const uint8_t *bad_key,
                                     const uint8_t *honest_key)
{
    int failures = 0;
    SW_CHECK("provider: both advertisers register",
             vcs_swarm_engine_peer_add(n->engine, bad, bad_key) &&
             vcs_swarm_engine_peer_add(n->engine, honest, honest_key));
    sw_announce(n->engine, bad, p);
    SW_CHECK("provider: restricted fetch accepts an exact unannounced peer",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 1,
                                         &honest, 1) ==
                 VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n->engine, SW_DAY, 2);
    struct vcs_package_swarm_object wants[2];
    SW_CHECK("provider: unlisted advertiser receives no WANT",
             sw_drain_wants(n, bad, wants, 2) == 0);
    SW_CHECK("provider: exact authenticated provider needs no broadcast ad",
             sw_drain_wants(n, honest, wants, 2) == 1);
    return failures;
}

static int provider_case_restart_resume(struct sw_node *n, struct sw_pkg *p,
                                         uint64_t bad, uint64_t honest,
                                         const uint8_t *bad_key,
                                         const uint8_t *honest_key)
{
    int failures = 0;
    vcs_swarm_engine_free(n->engine);
    n->engine = vcs_swarm_engine_create(n->store, n->book, n->zcode_dir,
                                        sw_score_contributor, NULL);
    SW_CHECK("provider: restricted intent resumes", n->engine != NULL);
    SW_CHECK("provider: peers re-register",
             vcs_swarm_engine_peer_add(n->engine, bad, bad_key) &&
             vcs_swarm_engine_peer_add(n->engine, honest, honest_key));
    sw_announce(n->engine, bad, p);
    vcs_swarm_engine_tick(n->engine, SW_DAY, 3);
    struct vcs_package_swarm_object wants[2];
    SW_CHECK("provider: restart does not widen before fresh binding",
             sw_drain_wants(n, bad, wants, 2) == 0 &&
             sw_drain_wants(n, honest, wants, 2) == 0);
    SW_CHECK("provider: fresh authenticated binding resumes",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 4,
                                         &honest, 1) ==
                 VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n->engine, SW_DAY, 4);
    SW_CHECK("provider: refreshed allowlist remains exclusive",
             sw_drain_wants(n, bad, wants, 2) == 0 &&
             sw_drain_wants(n, honest, wants, 2) == 1);
    return failures;
}

static int provider_case_cancel(struct sw_node *n, struct sw_pkg *p)
{
    int failures = 0;
    struct json_value cancel_input;
    json_init(&cancel_input);
    json_set_object(&cancel_input);
    char root_hex[65];
    zcl_hex_encode(p->root, 32, root_hex);
    json_push_kv_str(&cancel_input, "blob_root", root_hex);
    json_push_kv_str(&cancel_input, "datadir", n->datadir);
    json_push_kv_bool(&cancel_input, "cancel", true);
    json_push_kv_int(&cancel_input, "now_unix", 5);
    struct zcl_command_request cancel_request;
    memset(&cancel_request, 0, sizeof(cancel_request));
    cancel_request.input = &cancel_input;
    struct zcl_command_reply cancel_reply;
    zcl_command_reply_init(&cancel_reply, "zcl.zcode_science_fetch.v1");
    vcs_swarm_engine_set_global(n->engine);
    zcl_native_handle_zcode_science_fetch(&cancel_request, &cancel_reply);
    vcs_swarm_engine_set_global(NULL);
    SW_CHECK("provider: native restricted fetch cancel succeeds",
             json_get_bool_or(&cancel_reply.data, "canceled", false) &&
             !json_get_bool_or(&cancel_reply.data, "restriction_widened",
                               true));
    zcl_command_reply_free(&cancel_reply);
    json_free(&cancel_input);
    return failures;
}

static int provider_case_post_cancel_restart(struct sw_node *n,
                                              struct sw_pkg *p, uint64_t bad,
                                              uint64_t honest,
                                              const uint8_t *bad_key,
                                              const uint8_t *honest_key)
{
    int failures = 0;
    vcs_swarm_engine_free(n->engine);
    n->engine = vcs_swarm_engine_create(n->store, n->book, n->zcode_dir,
                                        sw_score_contributor, NULL);
    SW_CHECK("provider: engine restarts after cancellation",
             n->engine != NULL);
    SW_CHECK("provider: canceled peers re-register",
             vcs_swarm_engine_peer_add(n->engine, bad, bad_key) &&
             vcs_swarm_engine_peer_add(n->engine, honest, honest_key));
    sw_announce(n->engine, bad, p);
    sw_announce(n->engine, honest, p);
    vcs_swarm_engine_tick(n->engine, SW_DAY, 6);
    struct vcs_package_swarm_object wants[2];
    struct vcs_swarm_download_status canceled_status;
    SW_CHECK("provider: canceled resumable state stays deleted on restart",
             vcs_swarm_engine_download_status(n->engine, p->root,
                                              &canceled_status) &&
             canceled_status.state == VCS_SWARM_DL_INACTIVE &&
             sw_drain_wants(n, bad, wants, 2) == 0 &&
             sw_drain_wants(n, honest, wants, 2) == 0);
    SW_CHECK("provider: explicit rebind after cancel remains restricted",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 7,
                                         &honest, 1) ==
                 VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n->engine, SW_DAY, 7);
    SW_CHECK("provider: cancel never broadens the restarted fetch",
             sw_drain_wants(n, bad, wants, 2) == 0 &&
             sw_drain_wants(n, honest, wants, 2) == 1);
    return failures;
}

static bool local_case_corrupt_first_chunk(const struct sw_node *n,
                                           const struct sw_pkg *p)
{
    char hash_hex[65], cas_path[1400];
    zcl_hex_encode(p->manifest.files[0].chunk_hashes, 32, hash_hex);
    int len = snprintf(cas_path, sizeof(cas_path), "%s/cas/sha3/%.2s/%s",
                       n->zcode_dir, hash_hex, hash_hex);
    if (len <= 0 || (size_t)len >= sizeof(cas_path))
        return false;
    FILE *file = fopen(cas_path, "r+b");
    if (!file)
        return false;
    int first = fgetc(file);
    rewind(file);
    bool written = first != EOF && fputc(first ^ 0x80, file) != EOF;
    return fclose(file) == 0 && written;
}

static int local_case_route_source(void)
{
    int failures = 0;
    struct vcs_zcode_dht_provider_route none = {.authenticated_count = 0};
    struct json_value json;
    json_init(&json);
    boot_zcode_dht_provider_route_test_render(
        &json, &none, VCS_SWARM_FETCH_ALREADY_COMPLETE);
    const char *source = json_get_str(json_get(&json, "source"));
    SW_CHECK("local store: zero-provider answer names local_store source",
             json_get_bool_or(&json, "ok", false) && source &&
             strcmp(source, "local_store") == 0);
    json_free(&json);
    json_init(&json);
    boot_zcode_dht_provider_route_test_render(&json, &none,
                                              VCS_SWARM_FETCH_NO_PROVIDER);
    SW_CHECK("local store: refused route names no byte source",
             !json_get_bool_or(&json, "ok", true) &&
             json_get(&json, "source") == NULL);
    json_free(&json);
    return failures;
}

/* A restricted fetch with no authenticated provider may be answered only
 * by this node's own complete, possession-proven copy of the exact root.
 * It never registers work, never obeys a looser byte ceiling, and a
 * corrupt local chunk restores the original no-provider refusal. */
static int local_case_repair_cached(struct sw_node *n, struct sw_pkg *p,
                                     uint64_t peer, const uint8_t *key,
                                     uint64_t now)
{
    int failures = 0;
    SW_CHECK("cached repair: provider registers",
             vcs_swarm_engine_peer_add(n->engine, peer, key));
    sw_announce(n->engine, peer, p);
    SW_CHECK("cached repair: corrupt complete copy resumes",
             vcs_swarm_engine_fetch(n->engine, p->root, SW_DAY, now) ==
                 VCS_SWARM_FETCH_OK);
    struct vcs_swarm_download_status status;
    SW_CHECK("cached repair: corruption is missing, not complete",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.state == VCS_SWARM_DL_CHUNKS && status.present_chunks == 0);
    vcs_swarm_engine_tick(n->engine, SW_DAY, now + 1);
    struct vcs_package_swarm_object wants[8];
    size_t count = sw_drain_wants(n, peer, wants, 8);
    SW_CHECK("cached repair: only damaged coordinate requested", count == 1);
    if (count == 1) {
        SW_CHECK("cached repair: exact coordinate",
                 wants[0].object_kind == VCS_PACKAGE_SWARM_OBJECT_CHUNK &&
                 wants[0].file_index == 0 && wants[0].chunk_index == 0);
        struct vcs_package_swarm_message data;
        memset(&data, 0, sizeof(data));
        data.type = VCS_PACKAGE_SWARM_DATA;
        data.body.data.object = wants[0];
        data.body.data.bytes = p->contents[0];
        data.body.data.bytes_len = (uint32_t)p->lens[0];
        uint8_t frame[8 + 96 + SW_MAX_FILE];
        size_t frame_len = 0;
        SW_CHECK("cached repair: replacement serializes",
                 vcs_package_swarm_serialize(&data, frame, sizeof(frame),
                                             &frame_len));
        struct vcs_swarm_frame_result result = vcs_swarm_engine_handle_frame(
            n->engine, peer, frame, frame_len, SW_DAY, now + 2);
        SW_CHECK("cached repair: honest replacement accepted",
                 result.penalty == VCS_SWARM_PENALTY_NONE);
        free(result.reply);
    }
    SW_CHECK("cached repair: completes after replacement",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.state == VCS_SWARM_DL_COMPLETE);
    uint8_t *bytes = NULL;
    size_t len = 0;
    SW_CHECK("cached repair: exact bytes recovered",
             vcs_package_store_get_chunk_at(n->store, p->root, 0, 0,
                 &bytes, &len) == VCS_PACKAGE_STORE_OK && len == p->lens[0] &&
             memcmp(bytes, p->contents[0], len) == 0);
    free(bytes);
    return failures;
}

static int provider_case_local_store(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t key[33];
    sw_key(96, key);
    const uint64_t peer = 906;
    uint32_t max_inflight = 0;
    if (!sw_node_open(&n, "provider_local", sw_score_contributor) ||
        !sw_make_package(&p, 1, 34))
        return 1;
    SW_CHECK("local store: ordinary provider registers",
             vcs_swarm_engine_peer_add(n.engine, peer, key));
    sw_announce(n.engine, peer, &p);
    SW_CHECK("local store: ordinary fetch completes",
             vcs_swarm_engine_fetch(n.engine, p.root, SW_DAY, 1) ==
                 VCS_SWARM_FETCH_OK);
    /* Retain the actual durable record to reproduce a crash after the
     * last chunk lands but before the completion record is removed. */
    char record_path[1400], root_hex[65];
    uint8_t record_wire[128];
    size_t record_len = 0;
    zcl_hex_encode(p.root, 32, root_hex);
    int path_len = snprintf(record_path, sizeof(record_path), "%s/downloads/%s",
                            n.zcode_dir, root_hex);
    SW_CHECK("local store: record path fits",
             path_len > 0 && (size_t)path_len < sizeof(record_path));
    FILE *record = fopen(record_path, "rb");
    SW_CHECK("local store: actual download record opens", record != NULL);
    if (record) {
        record_len = fread(record_wire, 1, sizeof(record_wire), record);
        SW_CHECK("local store: bounded complete record captured",
                 record_len > 0 && record_len < sizeof(record_wire) && !ferror(record));
        SW_CHECK("local store: captured record closed", fclose(record) == 0);
    }
    SW_CHECK("local store: ordinary transfer completes",
             sw_drive_complete(&n, &peer, 1, &p, &max_inflight));
    vcs_swarm_engine_free(n.engine);
    n.engine = vcs_swarm_engine_create(n.store, n.book, n.zcode_dir,
                                       sw_score_contributor, NULL);
    SW_CHECK("local store: verified complete root answers zero providers",
             n.engine != NULL &&
             vcs_swarm_engine_fetch_from(n.engine, p.root, SW_DAY, 2, NULL,
                                         0) ==
                 VCS_SWARM_FETCH_ALREADY_COMPLETE);
    SW_CHECK("local store: zero-provider answer obeys the byte ceiling",
             vcs_swarm_engine_fetch_from_bounded(n.engine, p.root, SW_DAY, 2,
                                                 NULL, 0, 1) ==
                 VCS_SWARM_FETCH_BYTE_LIMIT);
    failures += local_case_route_source();
    struct vcs_package_store_status st;
    memset(&st, 0, sizeof(st));
    SW_CHECK("local store: corrupt chunk keeps the complete presence bit",
             local_case_corrupt_first_chunk(&n, &p) &&
             vcs_package_store_package_status(n.store, p.root, &st) &&
             st.complete);
    SW_CHECK("local store: failed possession proof keeps the refusal",
             vcs_swarm_engine_fetch_from(n.engine, p.root, SW_DAY, 3, NULL,
                                         0) == VCS_SWARM_FETCH_NO_PROVIDER);
    failures += local_case_repair_cached(&n, &p, peer, key, 100);
    SW_CHECK("local store: completed slot corrupted again",
             local_case_corrupt_first_chunk(&n, &p));
    failures += local_case_repair_cached(&n, &p, peer, key, 200);
    vcs_swarm_engine_free(n.engine);
    n.engine = NULL;
    record = fopen(record_path, "wb");
    SW_CHECK("local store: completed crash record opens", record != NULL);
    if (record) {
        SW_CHECK("local store: actual crash record restored",
                 record_len > 0 && fwrite(record_wire, 1, record_len, record) == record_len);
        SW_CHECK("local store: restored record closed", fclose(record) == 0);
    }
    SW_CHECK("local store: crash copy corrupted", local_case_corrupt_first_chunk(&n, &p));
    n.engine = vcs_swarm_engine_create(n.store, n.book, n.zcode_dir,
                                       sw_score_contributor, NULL);
    struct vcs_swarm_download_status resumed;
    SW_CHECK("local store: completed crash record survives for repair",
             n.engine && vcs_swarm_engine_download_status(n.engine, p.root, &resumed) &&
             resumed.state == VCS_SWARM_DL_CHUNKS && resumed.present_chunks == 0);
    failures += local_case_repair_cached(&n, &p, peer, key, 300);
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

int t_swarm_provider_restricted(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t bad_key[33], honest_key[33];
    sw_key(91, bad_key);
    sw_key(92, honest_key);
    const uint64_t bad = 901, honest = 902;
    if (!sw_node_open(&n, "provider", sw_score_contributor) ||
        !sw_make_package(&p, 1, 29))
        return 1;

    failures += provider_case_empty_refusal(&n, &p);
    failures += provider_case_exact_bind(&n, &p, bad, honest, bad_key,
                                         honest_key);
    failures += provider_case_restart_resume(&n, &p, bad, honest, bad_key,
                                             honest_key);
    failures += provider_case_cancel(&n, &p);
    failures += provider_case_post_cancel_restart(&n, &p, bad, honest,
                                                  bad_key, honest_key);
    failures += provider_case_local_store();

    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

static int bound_case_ordinary_first(struct sw_node *n, struct sw_pkg *p,
                                      uint64_t peer, uint64_t bound)
{
    int failures = 0;
    SW_CHECK("provider bound: ordinary shared work starts",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 1,
                                         &peer, 1) == VCS_SWARM_FETCH_OK);
    SW_CHECK("provider bound: late scout cannot tighten shared work",
             vcs_swarm_engine_fetch_from_bounded(
                 n->engine, p->root, SW_DAY, 1, &peer, 1, bound) ==
                 VCS_SWARM_FETCH_BOUND_NOT_OWNED);
    struct vcs_swarm_download_status status;
    SW_CHECK("provider bound: shared work remains unbounded and active",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.state == VCS_SWARM_DL_WANT_MANIFEST &&
             status.maximum_package_bytes == 0);
    SW_CHECK("provider bound: ordinary work cancels cleanly",
             vcs_swarm_engine_cancel(n->engine, p->root, 1));
    return failures;
}

static int bound_case_start_and_restart(struct sw_node *n, struct sw_pkg *p,
                                         uint64_t peer, uint64_t bound)
{
    int failures = 0;
    struct vcs_swarm_download_status status;
    SW_CHECK("provider bound: bounded intent starts",
             vcs_swarm_engine_fetch_from_bounded(
                 n->engine, p->root, SW_DAY, 2, &peer, 1, bound) ==
                 VCS_SWARM_FETCH_OK);
    SW_CHECK("provider bound: ceiling is visible before restart",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.maximum_package_bytes == bound);
    vcs_swarm_engine_free(n->engine);
    n->engine = vcs_swarm_engine_create(n->store, n->book, n->zcode_dir,
                                        sw_score_contributor, NULL);
    SW_CHECK("provider bound: engine restarts", n->engine != NULL);
    SW_CHECK("provider bound: ceiling survives restart",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.maximum_package_bytes == bound);
    return failures;
}

static int bound_case_oversized_manifest_fails(struct sw_node *n,
                                                struct sw_pkg *p,
                                                uint64_t peer,
                                                const uint8_t *key,
                                                uint64_t bound)
{
    int failures = 0;
    SW_CHECK("provider bound: peer rebinds",
             vcs_swarm_engine_peer_add(n->engine, peer, key));
    sw_announce(n->engine, peer, p);
    SW_CHECK("provider bound: compatible bounded rebind accepted",
             vcs_swarm_engine_fetch_from_bounded(
                 n->engine, p->root, SW_DAY, 3, &peer, 1, bound) ==
                 VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n->engine, SW_DAY, 3);
    struct sw_pump_stats pump = {0};
    sw_pump(n, peer, p, SW_SERVE_HONEST, false, 3, &pump);
    struct vcs_swarm_download_status status;
    SW_CHECK("provider bound: oversized manifest fails before chunks",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.state == VCS_SWARM_DL_FAILED && status.rule &&
             strcmp(status.rule, "maximum-package-bytes-exceeded") == 0 &&
             status.present_chunks == 0 && status.fetched_bytes == 0);
    struct vcs_package_store_status stored;
    SW_CHECK("provider bound: oversized manifest never enters package store",
             !vcs_package_store_package_status(n->store, p->root, &stored));
    return failures;
}

static int bound_case_lift_authority(struct sw_node *n, struct sw_pkg *p,
                                      uint64_t peer, uint64_t bound)
{
    int failures = 0;
    struct vcs_swarm_download_status status;
    SW_CHECK("provider bound: failed scout intent retries as ordinary work",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 4,
                                         &peer, 1) == VCS_SWARM_FETCH_OK &&
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.maximum_package_bytes == 0);

    /* Bound-lift authority: only unrestricted demand may lift a scout
     * ceiling. fetch_from carries no bound of its own, so before the
     * !restricted guard a restricted rebind silently un-bound — and
     * persisted — a live ceiling. */
    SW_CHECK("provider bound: operator cancel frees the ordinary slot",
             vcs_swarm_engine_cancel(n->engine, p->root, 1));
    SW_CHECK("provider bound: bounded scout re-arms on the freed slot",
             vcs_swarm_engine_fetch_from_bounded(
                 n->engine, p->root, SW_DAY, 5, &peer, 1, bound) ==
                 VCS_SWARM_FETCH_OK &&
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.state == VCS_SWARM_DL_WANT_MANIFEST &&
             status.maximum_package_bytes == bound);
    SW_CHECK("provider bound: restricted rebind cannot lift the ceiling",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 5,
                                         &peer, 1) ==
                 VCS_SWARM_FETCH_OK &&
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.maximum_package_bytes == bound);
    vcs_swarm_engine_free(n->engine);
    n->engine = vcs_swarm_engine_create(n->store, n->book, n->zcode_dir,
                                        sw_score_contributor, NULL);
    SW_CHECK("provider bound: engine restarts", n->engine != NULL);
    SW_CHECK("provider bound: refused lift left no widening on disk",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.maximum_package_bytes == bound);
    SW_CHECK("provider bound: ordinary demand lifts the scout ceiling",
             vcs_swarm_engine_fetch(n->engine, p->root, SW_DAY, 6) ==
                 VCS_SWARM_FETCH_OK &&
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.maximum_package_bytes == 0);
    return failures;
}

static int bound_case_cached_complete(uint64_t bound)
{
    int failures = 0;
    struct sw_node node;
    struct sw_pkg package;
    uint8_t key[33];
    sw_key(95, key);
    const uint64_t peer = 905;
    if (!sw_node_open(&node, "cached_bound", sw_score_contributor) ||
        !sw_make_package(&package, 1, 33))
        return 1;
    const uint64_t peers[1] = { peer };
    uint32_t max_inflight = 0;
    SW_CHECK("provider bound: ordinary peer rebinds",
             vcs_swarm_engine_peer_add(node.engine, peer, key));
    sw_announce(node.engine, peer, &package);
    SW_CHECK("provider bound: ordinary fetch starts",
             vcs_swarm_engine_fetch(node.engine, package.root, SW_DAY, 1) ==
                 VCS_SWARM_FETCH_OK);
    SW_CHECK("provider bound: ordinary fetch completes",
             sw_drive_complete(&node, peers, 1, &package, &max_inflight));
    SW_CHECK("provider bound: completed scheduler slot obeys new ceiling",
             vcs_swarm_engine_fetch_from_bounded(
                 node.engine, package.root, SW_DAY, 7, &peer, 1, bound) ==
                 VCS_SWARM_FETCH_BYTE_LIMIT);
    vcs_swarm_engine_free(node.engine);
    node.engine = vcs_swarm_engine_create(
        node.store, node.book, node.zcode_dir, sw_score_contributor, NULL);
    SW_CHECK("provider bound: completed CAS survives restart",
             node.engine != NULL);
    SW_CHECK("provider bound: stored complete root obeys new ceiling",
             vcs_swarm_engine_fetch_from_bounded(
                 node.engine, package.root, SW_DAY, 8, &peer, 1, bound) ==
                 VCS_SWARM_FETCH_BYTE_LIMIT);
    SW_CHECK("provider bound: compatible cached root remains reusable",
             vcs_swarm_engine_fetch_from_bounded(
                 node.engine, package.root, SW_DAY, 8, &peer, 1,
                 VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES) ==
                 VCS_SWARM_FETCH_ALREADY_COMPLETE);
    sw_free_package(&package);
    sw_node_close(&node);
    test_rm_rf_recursive(node.datadir);
    return failures;
}

#if !defined(_WIN32)
/* Durable download record, read straight from disk. Wire layout (version 3):
 * 8 magic, 2 version, 32 root, 8 created day, 1 restricted flag, 8 bound. */
#define REBIND_WIRE_BYTES 59u
static bool rebind_record_durable(const struct sw_node *n,
                                  const uint8_t root[32], bool *restricted,
                                  uint64_t *bound)
{
    char hex[65], path[512];
    uint8_t wire[REBIND_WIRE_BYTES];
    zcl_hex_encode(root, 32, hex);
    snprintf(path, sizeof(path), "%s/downloads/%s", n->zcode_dir, hex);
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t got = fread(wire, 1, sizeof(wire), f);
    fclose(f);
    if (got != sizeof(wire))
        return false;
    *restricted = wire[50] != 0;
    *bound = 0;
    for (size_t i = 0; i < 8; i++)
        *bound |= (uint64_t)wire[51 + i] << (8 * i);
    return true;
}

static bool rebind_set_downloads_mode(const struct sw_node *n, mode_t mode)
{
    char dir[512];
    snprintf(dir, sizeof(dir), "%s/downloads", n->zcode_dir);
    return chmod(dir, mode) == 0;
}

static void rebind_restart(struct sw_node *n)
{
    vcs_swarm_engine_free(n->engine);
    n->engine = vcs_swarm_engine_create(n->store, n->book, n->zcode_dir,
                                        sw_score_contributor, NULL);
}

/* Bound scout, then ordinary unbounded demand whose record write fails: the
 * lift must report RECORD_IO and keep the in-memory ceiling equal to disk. */
static int rebind_case_bound_lift_io(struct sw_node *n, struct sw_pkg *p,
                                     uint64_t peer, uint64_t bound)
{
    int failures = 0;
    struct vcs_swarm_download_status status;
    bool restricted = true;
    uint64_t durable = 0;
    SW_CHECK("rebind io: bounded scout starts",
             vcs_swarm_engine_fetch_from_bounded(
                 n->engine, p->root, SW_DAY, 1, &peer, 1, bound) ==
                 VCS_SWARM_FETCH_OK);
    SW_CHECK("rebind io: block record writes",
             rebind_set_downloads_mode(n, 0500));
    SW_CHECK("rebind io: ordinary lift reports record I/O",
             vcs_swarm_engine_fetch(n->engine, p->root, SW_DAY, 2) ==
                 VCS_SWARM_FETCH_RECORD_IO);
    SW_CHECK("rebind io: memory keeps the scout ceiling",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.maximum_package_bytes == bound);
    SW_CHECK("rebind io: restore record writes",
             rebind_set_downloads_mode(n, 0700));
    rebind_restart(n);
    SW_CHECK("rebind io: engine restarts", n->engine != NULL);
    SW_CHECK("rebind io: durable record keeps the ceiling",
             rebind_record_durable(n, p->root, &restricted, &durable) &&
             durable == bound);
    SW_CHECK("rebind io: restart keeps the scout ceiling",
             vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
             status.maximum_package_bytes == bound);
    return failures;
}

/* True when root is listed as unrestricted work awaiting providers; a
 * provider-restricted download is never listed. */
static bool rebind_unrestricted_in_memory(const struct sw_node *n,
                                          const uint8_t root[32])
{
    uint8_t roots[VCS_SWARM_MAX_DOWNLOADS][32];
    size_t count = vcs_swarm_engine_unadvertised_roots(
        n->engine, roots, VCS_SWARM_MAX_DOWNLOADS);
    for (size_t i = 0; i < count; i++)
        if (memcmp(roots[i], root, 32) == 0)
            return true;
    return false;
}

/* Unannounced ordinary work, then a restricted (fetch_from) rebind whose
 * record write fails: the caller learns RECORD_IO, the live download keeps
 * its unrestricted provider set, and the durable record stays unrestricted
 * after a restart. */
static int rebind_case_restricted_io(struct sw_node *n, struct sw_pkg *p,
                                     uint64_t peer)
{
    int failures = 0;
    bool restricted = true;
    uint64_t durable = 1;
    SW_CHECK("rebind io: ordinary work starts",
             vcs_swarm_engine_fetch(n->engine, p->root, SW_DAY, 3) ==
                 VCS_SWARM_FETCH_OK);
    SW_CHECK("rebind io: ordinary work awaits any provider",
             rebind_unrestricted_in_memory(n, p->root));
    SW_CHECK("rebind io: block record writes again",
             rebind_set_downloads_mode(n, 0500));
    SW_CHECK("rebind io: restricted rebind reports record I/O",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 4,
                                         &peer, 1) ==
                 VCS_SWARM_FETCH_RECORD_IO);
    SW_CHECK("rebind io: memory keeps the unrestricted provider set",
             rebind_unrestricted_in_memory(n, p->root));
    SW_CHECK("rebind io: restore record writes after restricted",
             rebind_set_downloads_mode(n, 0700));
    rebind_restart(n);
    SW_CHECK("rebind io: engine restarts after restricted",
             n->engine != NULL);
    SW_CHECK("rebind io: durable record stays unrestricted",
             rebind_record_durable(n, p->root, &restricted, &durable) &&
             !restricted && durable == 0);
    return failures;
}

/* Work restricted to one provider, then a restricted rebind to another whose
 * record write fails: memory keeps the first allowlist, so once the first
 * request times out the retry goes to the first provider, never the second. */
static int rebind_case_restricted_list_io(struct sw_node *n, struct sw_pkg *p,
                                          uint64_t first, uint64_t second)
{
    int failures = 0;
    uint8_t first_key[33], second_key[33];
    struct vcs_package_swarm_object wants[2];
    const uint64_t retry = 6 + VCS_SWARM_REQUEST_TIMEOUT_TICKS;
    sw_key(97, first_key);
    sw_key(98, second_key);
    rebind_restart(n);
    SW_CHECK("rebind io: list engine restarts", n->engine != NULL);
    SW_CHECK("rebind io: both providers register",
             vcs_swarm_engine_peer_add(n->engine, first, first_key) &&
             vcs_swarm_engine_peer_add(n->engine, second, second_key));
    SW_CHECK("rebind io: work restricted to the first provider starts",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 5,
                                         &first, 1) == VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n->engine, SW_DAY, 5);
    SW_CHECK("rebind io: the first provider gets the manifest WANT",
             sw_drain_wants(n, first, wants, 2) == 1 &&
             sw_drain_wants(n, second, wants, 2) == 0);
    SW_CHECK("rebind io: block record writes for the list",
             rebind_set_downloads_mode(n, 0500));
    SW_CHECK("rebind io: rebind to the second provider reports record I/O",
             vcs_swarm_engine_fetch_from(n->engine, p->root, SW_DAY, 6,
                                         &second, 1) ==
                 VCS_SWARM_FETCH_RECORD_IO);
    SW_CHECK("rebind io: restore record writes for the list",
             rebind_set_downloads_mode(n, 0700));
    vcs_swarm_engine_tick(n->engine, SW_DAY, retry);
    SW_CHECK("rebind io: the retry keeps the first allowlist",
             sw_drain_wants(n, second, wants, 2) == 0 &&
             sw_drain_wants(n, first, wants, 2) == 1);
    return failures;
}

static int rebind_case_record_io(void)
{
    if (geteuid() == 0) {
        printf("  zcode_swarm: rebind record I/O SKIP (root ignores chmod)\n");
        return 0;
    }
    int failures = 0;
    /* Zeroed so a node or package that fails partway, or never starts,
     * frees safely. */
    struct sw_node n = {0};
    struct sw_pkg scout = {0}, ordinary = {0}, listed = {0};
    uint8_t key[33];
    sw_key(96, key);
    const uint64_t peer = 906;
    const uint64_t bound = 1;
    if (!sw_node_open(&n, "rebind_io", sw_score_contributor)) {
        sw_node_close(&n);
        test_rm_rf_recursive(n.datadir);
        return 1;
    }
    /* 1-file roots are seed-blind, so the other packages have more. */
    if (!sw_make_package(&scout, 1, 36) ||
        !sw_make_package(&ordinary, 2, 37) ||
        !sw_make_package(&listed, 3, 38)) {
        sw_free_package(&listed);
        sw_free_package(&ordinary);
        sw_free_package(&scout);
        sw_node_close(&n);
        test_rm_rf_recursive(n.datadir);
        return 1;
    }
    SW_CHECK("rebind io: provider registers",
             vcs_swarm_engine_peer_add(n.engine, peer, key));
    sw_announce(n.engine, peer, &scout);
    failures += rebind_case_bound_lift_io(&n, &scout, peer, bound);
    /* Ordinary stays unannounced: only unrestricted work with no live
     * advertiser is listed, which is what makes the rollback visible. */
    failures += rebind_case_restricted_io(&n, &ordinary, peer);
    failures += rebind_case_restricted_list_io(&n, &listed, peer, peer + 1);
    (void)rebind_set_downloads_mode(&n, 0700);

    sw_free_package(&listed);
    sw_free_package(&ordinary);
    sw_free_package(&scout);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}
#else
static int rebind_case_record_io(void)
{
    return 0;
}
#endif

int t_swarm_bounded_provider(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t key[33];
    sw_key(93, key);
    const uint64_t peer = 903;
    const uint64_t bound = 1;
    if (!sw_node_open(&n, "provider_bound", sw_score_contributor) ||
        !sw_make_package(&p, 1, 30))
        return 1;
    SW_CHECK("provider bound: advertiser registers",
             vcs_swarm_engine_peer_add(n.engine, peer, key));
    sw_announce(n.engine, peer, &p);

    failures += bound_case_ordinary_first(&n, &p, peer, bound);
    failures += bound_case_start_and_restart(&n, &p, peer, bound);
    failures += bound_case_oversized_manifest_fails(&n, &p, peer, key,
                                                    bound);
    failures += bound_case_lift_authority(&n, &p, peer, bound);
    failures += bound_case_cached_complete(bound);
    failures += rebind_case_record_io();

    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

int t_swarm_legacy_record(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t key[33];
    sw_key(94, key);
    const uint64_t peer = 904;
    if (!sw_node_open(&n, "provider_v2", sw_score_contributor) ||
        !sw_make_package(&p, 1, 31))
        return 1;
    vcs_swarm_engine_free(n.engine);
    n.engine = NULL;
    char dir[4096], path[4096], root_hex[65];
    zcl_hex_encode(p.root, 32, root_hex);
    int dir_len = snprintf(dir, sizeof(dir), "%s/downloads", n.zcode_dir);
    int path_len = snprintf(path, sizeof(path), "%s/%s", dir, root_hex);
    SW_CHECK("provider v2: download directory path fits",
             dir_len > 0 && (size_t)dir_len < sizeof(dir) &&
             path_len > 0 && (size_t)path_len < sizeof(path));
    SW_CHECK("provider v2: download directory created",
             mkdir(dir, 0700) == 0);
    uint8_t wire[51] = {'Z', 'S', 'W', 'D', 'L', 'R', 0x0d, 0x0a};
    zcl_write_u16_le(wire + 8, 2);
    memcpy(wire + 10, p.root, 32);
    zcl_write_u64_le(wire + 42, (uint64_t)SW_DAY);
    wire[50] = 0;
    FILE *record = fopen(path, "wb");
    bool wrote = false;
    if (record) {
        wrote = fwrite(wire, 1, sizeof(wire), record) == sizeof(wire);
        if (fclose(record) != 0)
            wrote = false;
    }
    SW_CHECK("provider v2: legacy record fixture written", wrote);
    n.engine = vcs_swarm_engine_create(n.store, n.book, n.zcode_dir,
                                       sw_score_contributor, NULL);
    struct vcs_swarm_download_status status;
    SW_CHECK("provider v2: legacy intent resumes unbounded",
             n.engine && vcs_swarm_engine_download_status(
                             n.engine, p.root, &status) &&
             status.state == VCS_SWARM_DL_WANT_MANIFEST &&
             status.maximum_package_bytes == 0);
    SW_CHECK("provider v2: peer registers after migration",
             vcs_swarm_engine_peer_add(n.engine, peer, key));
    sw_announce(n.engine, peer, &p);
    vcs_swarm_engine_tick(n.engine, SW_DAY, 1);
    struct vcs_package_swarm_object wants[1];
    SW_CHECK("provider v2: legacy unbounded intent remains schedulable",
             sw_drain_wants(&n, peer, wants, 1) == 1);
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

static bool linked_record_prepare(const struct sw_node *n,
                                  const struct sw_pkg *p,
                                  char leaf[4096], char outside[4096])
{
    char dir[4096], root_hex[65];
    zcl_hex_encode(p->root, 32, root_hex);
    int dn = snprintf(dir, sizeof(dir), "%s/downloads", n->zcode_dir);
    int ln = snprintf(leaf, 4096, "%s/%s", dir, root_hex);
    int on = snprintf(outside, 4096, "%s/outside-record",
                      n->zcode_dir);
    uint8_t wire[VCS_SWARM_RECORD_WIRE_BYTES] =
        {'Z', 'S', 'W', 'D', 'L', 'R', 0x0d, 0x0a};
    zcl_write_u16_le(wire + 8, 3);
    memcpy(wire + 10, p->root, 32);
    zcl_write_u64_le(wire + 42, (uint64_t)SW_DAY);
    wire[50] = 0;
    zcl_write_u64_le(wire + 51, 0);
    bool prepared = dn > 0 && (size_t)dn < sizeof(dir) &&
        ln > 0 && (size_t)ln < 4096 &&
        on > 0 && (size_t)on < 4096 && mkdir(dir, 0700) == 0;
    FILE *file = prepared ? fopen(outside, "wb") : NULL;
    prepared = file && fwrite(wire, 1, sizeof(wire), file) == sizeof(wire);
    if (file)
        prepared = fclose(file) == 0 && prepared;
    return prepared && symlink("../outside-record", leaf) == 0;
}

int t_swarm_linked_record(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    if (!sw_node_open(&n, "linked_record", sw_score_contributor) ||
        !sw_make_package(&p, 1, 41))
        return 1;
    vcs_swarm_engine_free(n.engine);
    n.engine = NULL;
    char leaf[4096], outside[4096];
    bool prepared = linked_record_prepare(&n, &p, leaf, outside);
    SW_CHECK("resume: valid linked download record is prepared", prepared);
    if (prepared) {
        n.engine = vcs_swarm_engine_create(n.store, n.book, n.zcode_dir,
                                            sw_score_contributor, NULL);
        struct vcs_swarm_download_status status;
        SW_CHECK("resume: linked record does not create a download",
                 n.engine && vcs_swarm_engine_download_status(
                                 n.engine, p.root, &status) &&
                 status.state == VCS_SWARM_DL_INACTIVE &&
                 vcs_swarm_engine_active_downloads(n.engine) == 0);
        vcs_swarm_engine_free(n.engine);
        n.engine = NULL;
        bool restored = rename(outside, leaf) == 0;
        n.engine = restored ? vcs_swarm_engine_create(
            n.store, n.book, n.zcode_dir, sw_score_contributor, NULL) : NULL;
        SW_CHECK("resume: same record as real leaf creates a download",
                 n.engine && vcs_swarm_engine_download_status(
                                 n.engine, p.root, &status) &&
                 status.state == VCS_SWARM_DL_WANT_MANIFEST);
    }
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

int t_swarm_event_driven_schedule(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t key[33];
    sw_key(95, key);
    const uint64_t peer = 905;
    if (!sw_node_open(&n, "event_schedule", sw_score_contributor) ||
        !sw_make_package(&p, 4, 32))
        return 1;
    SW_CHECK("event schedule: peer registers",
             vcs_swarm_engine_peer_add(n.engine, peer, key));
    sw_announce(n.engine, peer, &p);
    SW_CHECK("event schedule: fetch registers",
             vcs_swarm_engine_fetch_from(n.engine, p.root, SW_DAY, 7,
                                         &peer, 1) == VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_schedule_ready(n.engine, SW_DAY, 7);
    struct vcs_package_swarm_object wants[SW_MAX_FILES];
    SW_CHECK("event schedule: manifest want needs no clock tick",
             sw_drain_wants(&n, peer, wants, SW_MAX_FILES) == 1 &&
             wants[0].object_kind == VCS_PACKAGE_SWARM_OBJECT_MANIFEST);
    struct vcs_swarm_frame_result res = sw_answer(
        &n, peer, &wants[0], p.wire, p.wire_len, UINT32_MAX);
    SW_CHECK("event schedule: manifest accepted",
             res.penalty == VCS_SWARM_PENALTY_NONE);
    free(res.reply);
    vcs_swarm_engine_schedule_ready(n.engine, SW_DAY, 7);
    size_t chunks = sw_drain_wants(&n, peer, wants, SW_MAX_FILES);
    bool all_chunks = chunks == p.count;
    for (size_t i = 0; i < chunks; i++)
        all_chunks = all_chunks &&
            wants[i].object_kind == VCS_PACKAGE_SWARM_OBJECT_CHUNK;
    SW_CHECK("event schedule: chunk wants need no clock tick", all_chunks);
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

struct receipt_exchange_ctx {
    struct sw_node *n;
    struct sw_pkg *p;
    uint64_t peer;
    secp256k1_context *ctx;
    uint8_t up_sec[32];
    uint8_t down_sec[32];
    uint8_t other_sec[32];
    uint8_t up_pub[33];
    uint8_t down_pub[33];
    uint8_t other_pub[33];
    struct vcs_swarm_transfer xfer;
    struct vcs_swarm_transfer leecher_xfer;
    struct vcs_service_receipt draft;
    struct vcs_service_receipt leecher_draft;
    uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    struct vcs_service_book *leecher_book;
};

static int receipt_case_admit_and_serve(struct receipt_exchange_ctx *rc,
                                         const uint8_t *session_key)
{
    int failures = 0;
    struct sw_node *n = rc->n;
    struct sw_pkg *p = rc->p;
    SW_CHECK("receipt: manifest admitted",
             vcs_package_store_put_manifest(n->store, p->wire, p->wire_len,
                                            NULL) == VCS_PACKAGE_STORE_OK);
    for (size_t i = 0; i < p->count; i++)
        SW_CHECK("receipt: chunk admitted",
                 vcs_package_store_put_chunk(
                     n->store, p->root, p->manifest.files[i].path, 0,
                     p->contents[i], p->lens[i]) == VCS_PACKAGE_STORE_OK);
    SW_CHECK("receipt: release published",
             sw_publish_release(n->store, p->root, 0x61,
                                "swarm-receipt/fx"));
    rc->peer = 9101;
    SW_CHECK("receipt: peer add",
             vcs_swarm_engine_peer_add(n->engine, rc->peer, session_key));

    struct vcs_package_swarm_message want;
    memset(&want, 0, sizeof(want));
    want.type = VCS_PACKAGE_SWARM_WANT;
    want.body.want.request_id = 91001;
    memcpy(want.body.want.package_root, p->root, 32);
    want.body.want.object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
    want.body.want.file_index = UINT32_MAX;
    want.body.want.chunk_index = UINT32_MAX;
    uint8_t frame[8 + 96 + SW_MAX_FILE];
    size_t wlen = 0;
    SW_CHECK("receipt: want serializes",
             vcs_package_swarm_serialize(&want, frame, sizeof(frame),
                                         &wlen));
    struct vcs_swarm_frame_result res = vcs_swarm_engine_handle_frame(
        n->engine, rc->peer, frame, wlen, SW_DAY, 1);
    SW_CHECK("receipt: manifest served",
             res.reply != NULL && res.penalty == VCS_SWARM_PENALTY_NONE);
    free(res.reply);

    memset(&rc->xfer, 0, sizeof(rc->xfer));
    SW_CHECK("receipt: snapshot after serve",
             vcs_swarm_engine_transfer_snapshot(n->engine, rc->peer,
                                                &rc->xfer) &&
             memcmp(rc->xfer.package_root, p->root, 32) == 0 &&
             rc->xfer.served == p->wire_len && rc->xfer.fetched == 0);
    return failures;
}

static int receipt_case_keys(struct receipt_exchange_ctx *rc)
{
    int failures = 0;
    rc->ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN |
                                       SECP256K1_CONTEXT_VERIFY);
    memset(rc->up_sec, 0, sizeof(rc->up_sec));
    memset(rc->down_sec, 0, sizeof(rc->down_sec));
    memset(rc->other_sec, 0, sizeof(rc->other_sec));
    rc->up_sec[31] = 0x81;
    rc->down_sec[31] = 0x82;
    rc->other_sec[31] = 0x83;
    secp256k1_pubkey parsed;
    size_t plen = 33;
    bool keys =
        secp256k1_ec_pubkey_create(rc->ctx, &parsed, rc->up_sec) == 1 &&
        secp256k1_ec_pubkey_serialize(rc->ctx, rc->up_pub, &plen, &parsed,
                                      SECP256K1_EC_COMPRESSED) == 1 &&
        secp256k1_ec_pubkey_create(rc->ctx, &parsed, rc->down_sec) == 1 &&
        secp256k1_ec_pubkey_serialize(rc->ctx, rc->down_pub, &plen, &parsed,
                                      SECP256K1_EC_COMPRESSED) == 1 &&
        secp256k1_ec_pubkey_create(rc->ctx, &parsed, rc->other_sec) == 1 &&
        secp256k1_ec_pubkey_serialize(rc->ctx, rc->other_pub, &plen, &parsed,
                                      SECP256K1_EC_COMPRESSED) == 1;
    SW_CHECK("receipt: secp keys", keys);
    return failures;
}

static int receipt_case_draft(struct receipt_exchange_ctx *rc)
{
    int failures = 0;
    struct sw_pkg *p = rc->p;
    enum vcs_service_receipt_role role = VCS_SERVICE_RECEIPT_DOWNLOADER;
    SW_CHECK("receipt: seeder drafts as uploader",
             vcs_swarm_receipt_draft(&rc->xfer, rc->up_pub, rc->down_pub,
                                     SW_DAY, SW_DAY, &rc->draft, &role) &&
             role == VCS_SERVICE_RECEIPT_UPLOADER &&
             rc->draft.verified_bytes == p->wire_len);
    rc->leecher_xfer = rc->xfer;
    rc->leecher_xfer.served = 0;
    rc->leecher_xfer.fetched = rc->xfer.served;
    enum vcs_service_receipt_role leecher_role =
        VCS_SERVICE_RECEIPT_UPLOADER;
    SW_CHECK("receipt: leecher drafts matching body",
             vcs_swarm_receipt_draft(&rc->leecher_xfer, rc->down_pub,
                                     rc->up_pub, SW_DAY, SW_DAY,
                                     &rc->leecher_draft, &leecher_role) &&
             leecher_role == VCS_SERVICE_RECEIPT_DOWNLOADER &&
             memcmp(rc->leecher_draft.session_nonce,
                    rc->draft.session_nonce, 32) == 0 &&
             memcmp(rc->leecher_draft.uploader_pubkey,
                    rc->draft.uploader_pubkey, 33) == 0);
    return failures;
}

static int receipt_case_sign_and_accept(struct receipt_exchange_ctx *rc)
{
    int failures = 0;
    struct sw_node *n = rc->n;
    SW_CHECK("receipt: both ends sign",
             vcs_service_receipt_sign(&rc->draft,
                                      VCS_SERVICE_RECEIPT_UPLOADER, rc->ctx,
                                      rc->up_sec) == VCS_SERVICE_RECEIPT_OK &&
             vcs_service_receipt_sign(&rc->draft,
                                      VCS_SERVICE_RECEIPT_DOWNLOADER,
                                      rc->ctx, rc->down_sec) ==
                 VCS_SERVICE_RECEIPT_OK &&
             vcs_service_receipt_serialize(&rc->draft, rc->wire,
                                           sizeof(rc->wire)) ==
                 VCS_SERVICE_RECEIPT_OK);

    char leecher_dir[1200];
    snprintf(leecher_dir, sizeof(leecher_dir), "%s/leecher-zcode",
             n->datadir);
    rc->leecher_book = vcs_service_book_load(leecher_dir);
    SW_CHECK("receipt: leecher book", rc->leecher_book != NULL);
    SW_CHECK("receipt: seeder accepts matching serve",
             vcs_swarm_receipt_accept(n->book, &rc->xfer, rc->up_pub,
                                      SW_DAY, rc->wire,
                                      sizeof(rc->wire)) ==
                 VCS_SWARM_RECEIPT_OK);
    SW_CHECK("receipt: leecher accepts matching fetch",
             rc->leecher_book &&
             vcs_swarm_receipt_accept(rc->leecher_book, &rc->leecher_xfer,
                                      rc->down_pub, SW_DAY, rc->wire,
                                      sizeof(rc->wire)) ==
                 VCS_SWARM_RECEIPT_OK);
    SW_CHECK("receipt: replay is duplicate",
             vcs_swarm_receipt_accept(n->book, &rc->xfer, rc->up_pub,
                                      SW_DAY, rc->wire,
                                      sizeof(rc->wire)) ==
                 VCS_SWARM_RECEIPT_DUPLICATE);
    SW_CHECK("receipt: stranger refused",
             vcs_swarm_receipt_accept(n->book, &rc->xfer, rc->other_pub,
                                      SW_DAY, rc->wire,
                                      sizeof(rc->wire)) ==
                 VCS_SWARM_RECEIPT_NOT_PARTY);
    struct vcs_swarm_transfer lied = rc->xfer;
    lied.served = 1;
    SW_CHECK("receipt: inflated bytes refused",
             vcs_swarm_receipt_accept(n->book, &lied, rc->up_pub, SW_DAY,
                                      rc->wire, sizeof(rc->wire)) ==
                 VCS_SWARM_RECEIPT_BYTES_MISMATCH);
    SW_CHECK("receipt: named statuses",
             strcmp(vcs_swarm_receipt_status_string(
                        VCS_SWARM_RECEIPT_BYTES_MISMATCH),
                    "bytes-mismatch") == 0);
    return failures;
}

static bool root_history_serve(struct sw_node *n, uint64_t peer,
                                const uint8_t root[32], uint64_t id)
{
    struct vcs_package_swarm_message want = {.type = VCS_PACKAGE_SWARM_WANT};
    want.body.want.request_id = id;
    memcpy(want.body.want.package_root, root, 32);
    want.body.want.object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
    want.body.want.file_index = UINT32_MAX; want.body.want.chunk_index = UINT32_MAX;
    uint8_t wire[512]; size_t len = 0;
    if (!vcs_package_swarm_serialize(&want, wire, sizeof(wire), &len)) return false;
    struct vcs_swarm_frame_result result = vcs_swarm_engine_handle_frame(
        n->engine, peer, wire, len, SW_DAY, id);
    struct vcs_package_swarm_message data;
    bool ok = result.reply && vcs_package_swarm_parse(result.reply, result.reply_len, &data) &&
        data.type == VCS_PACKAGE_SWARM_DATA && result.penalty == VCS_SWARM_PENALTY_NONE;
    free(result.reply);
    return ok;
}

static bool root_history_package(struct sw_node *n, uint8_t seed,
                                  uint8_t root[32], size_t *bytes)
{
    struct sw_pkg p = {0};
    if (!sw_make_package(&p, 2, seed)) return false;
    char name[64]; snprintf(name, sizeof(name), "root-history-%u/fx", seed);
    bool ok = vcs_package_store_put_manifest(n->store, p.wire, p.wire_len, NULL) == VCS_PACKAGE_STORE_OK;
    for (size_t i = 0; ok && i < p.count; i++)
        ok = vcs_package_store_put_chunk(n->store, p.root, p.manifest.files[i].path, 0,
            p.contents[i], p.lens[i]) == VCS_PACKAGE_STORE_OK;
    ok = ok && sw_publish_release(n->store, p.root, seed, name);
    memcpy(root, p.root, 32); *bytes = p.wire_len;
    sw_free_package(&p);
    return ok;
}

static bool root_history_native(struct sw_node *n, const uint8_t root[32], size_t bytes)
{
    const char *args[] = {"z23-test", "-packagehost=1"};
    ParseParameters(2, args); SetDataDir(n->datadir);
    bool opened = vcs_package_store_open_global();
    struct json_value input; json_init(&input); json_set_object(&input);
    char hex[65]; zcl_hex_encode(root, 32, hex); json_push_kv_str(&input, "root", hex);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.zcode_package_peers.v1");
    vcs_swarm_engine_set_global(n->engine);
    if (opened) zcl_native_handle_zcode_package_peers(&request, &reply);
    vcs_swarm_engine_set_global(NULL);
    const struct json_value *observation = json_get(&reply.data, "root_transfers");
    const struct json_value *rows = json_get(observation, "rows");
    bool ok = opened && reply.status == ZCL_COMMAND_STATUS_PASSED && json_size(rows) == 2 &&
        json_get_bool(json_get(observation, "observed")) && json_size(json_get(&reply.data, "peers")) == 0;
    for (size_t i = 0; ok && i < json_size(rows); i++)
        ok = json_get_int(json_get(json_at(rows, i), "serialized_bytes_served")) == (int64_t)bytes &&
            json_get_int(json_get(json_at(rows, i), "verified_bytes_fetched")) == 0;
    zcl_command_reply_free(&reply); json_free(&input); vcs_package_store_close_global();
    const char *reset[] = {"z23-test"}; ParseParameters(1, reset); SetDataDir("");
    return ok;
}

static int root_history_pair_checks(struct sw_node *n, const uint8_t roots[][32],
                                    const size_t *bytes, uint64_t *request_id)
{
    int failures = 0;
    struct vcs_swarm_root_transfer rows[1]; struct vcs_swarm_transfer_coverage coverage;
    struct vcs_swarm_transfer first;
    SW_CHECK("root history: second root and second consumer", root_history_serve(n, 8102, roots[1], (*request_id)++) &&
        vcs_swarm_engine_root_transfers(n->engine, roots[1], rows, 1, &coverage) == 1 &&
        coverage.matching_peers == 2 && coverage.truncated && rows[0].serialized_bytes_served == bytes[1]);
    SW_CHECK("root history: native view includes nonadvertising consumers", root_history_native(n, roots[1], bytes[1]));
    SW_CHECK("root history: first receipt root unchanged", vcs_swarm_engine_transfer_snapshot(n->engine, 8101, &first) &&
        !memcmp(first.package_root, roots[0], 32) && first.served == bytes[0]);
    SW_CHECK("root history: repeated root updates without refreshing FIFO", root_history_serve(n, 8101, roots[0], (*request_id)++));
    return failures;
}

static int root_history_final_checks(struct sw_node *n, const uint8_t roots[][32],
                                     const size_t *bytes, const uint8_t key[33])
{
    int failures = 0;
    struct vcs_swarm_root_transfer rows[2]; struct vcs_swarm_transfer_coverage coverage;
    struct vcs_swarm_transfer first;
    SW_CHECK("root history: FIFO eviction is explicit, not a zero row",
        vcs_swarm_engine_root_transfers(n->engine, roots[0], rows, 2, &coverage) == 0 && coverage.evicted_roots == 1);
    SW_CHECK("root history: retained second root is not peer-global total",
        vcs_swarm_engine_root_transfers(n->engine, roots[1], rows, 2, &coverage) == 2 &&
        rows[0].serialized_bytes_served == bytes[1] && rows[1].serialized_bytes_served == bytes[1]);
    SW_CHECK("root history: eviction preserves first-root receipt counters",
        vcs_swarm_engine_transfer_snapshot(n->engine, 8101, &first) &&
        !memcmp(first.package_root, roots[0], 32) && first.served == 2 * bytes[0]);
    vcs_swarm_engine_peer_drop(n->engine, 8101);
    SW_CHECK("root history: disconnect removes observations and coverage",
        vcs_swarm_engine_root_transfers(n->engine, roots[1], rows, 2, &coverage) == 1 &&
        rows[0].peer == 8102 && coverage.evicted_roots == 0 && !vcs_swarm_engine_transfer_snapshot(n->engine, 8101, &first));
    SW_CHECK("root history: reused session resets counters", vcs_swarm_engine_peer_add(n->engine, 8101, key) &&
        vcs_swarm_engine_root_transfers(n->engine, roots[0], rows, 2, &coverage) == 0 && coverage.evicted_roots == 0);
    return failures;
}

static int root_transfer_history_case(void)
{
    int failures = 0; struct sw_node n;
    if (!sw_node_open(&n, "root-history", sw_score_contributor)) return 1;
    uint8_t key[33], roots[VCS_SWARM_TRANSFER_ROOTS_PER_PEER + 1][32] = {{0}};
    size_t bytes[VCS_SWARM_TRANSFER_ROOTS_PER_PEER + 1] = {0}; sw_key(81, key);
    uint64_t request_id = 81000;
    SW_CHECK("root history: consumer sessions added", vcs_swarm_engine_peer_add(n.engine, 8101, key) &&
        vcs_swarm_engine_peer_add(n.engine, 8102, key));
    struct vcs_swarm_root_transfer rows[2]; struct vcs_swarm_transfer_coverage coverage;
    uint8_t absent[32] = {1}; struct vcs_swarm_transfer first;
    SW_CHECK("root history: no unearned zero observation",
        vcs_swarm_engine_root_transfers(n.engine, absent, rows, 2, &coverage) == 0 &&
        coverage.matching_peers == 0 && !vcs_swarm_engine_transfer_snapshot(n.engine, 8101, &first));
    for (size_t i = 0; i <= VCS_SWARM_TRANSFER_ROOTS_PER_PEER; i++) {
        SW_CHECK("root history: package and manifest DATA", root_history_package(&n, (uint8_t)(90 + i), roots[i], &bytes[i]) &&
            root_history_serve(&n, 8101, roots[i], request_id++));
        if (i == 1) failures += root_history_pair_checks(&n, roots, bytes, &request_id);
    }
    failures += root_history_final_checks(&n, roots, bytes, key);
    sw_node_close(&n); test_rm_rf_recursive(n.datadir);
    return failures;
}

int t_swarm_receipt_exchange(void)
{
    int failures = root_transfer_history_case();
    struct sw_node n;
    struct sw_pkg p;
    uint8_t session_key[33];
    sw_key(61, session_key);
    if (!sw_node_open(&n, "receipt", sw_score_contributor) ||
        !sw_make_package(&p, 2, 101))
        return 1;

    struct receipt_exchange_ctx rc;
    memset(&rc, 0, sizeof(rc));
    rc.n = &n;
    rc.p = &p;

    failures += receipt_case_admit_and_serve(&rc, session_key);
    failures += receipt_case_keys(&rc);
    failures += receipt_case_draft(&rc);
    failures += receipt_case_sign_and_accept(&rc);

    if (rc.leecher_book)
        vcs_service_book_free(rc.leecher_book);
    secp256k1_context_destroy(rc.ctx);
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

/* DHT-recovered provider evidence applied as a peer offer — the seam the
 * automatic discovery fallback will use. Pins: refusal for unknown peers,
 * zero-advertiser stall broken by exactly one scheduled WANT, idempotent
 * re-offer consuming no inventory, and the bounded ad table refusing (not
 * overflowing) when full. */
int t_swarm_peer_offer(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t key[33];
    sw_key(77, key);
    if (!sw_node_open(&n, "offer", sw_score_contributor))
        return 1;
    if (!sw_make_package(&p, 2, 91)) {
        sw_free_package(&p);
        sw_node_close(&n);
        test_rm_rf_recursive(n.datadir);
        return 1;
    }
    const uint64_t pid = 7701;
    const uint64_t evidence_expiry = 50;

    SW_CHECK("unknown peer refused",
             !vcs_swarm_engine_peer_offer(n.engine, pid, p.root,
                                          evidence_expiry, 1));
    SW_CHECK("peer add", vcs_swarm_engine_peer_add(n.engine, pid, key));

    /* No announce anywhere: with zero advertisers nothing may queue. */
    SW_CHECK("fetch ok", vcs_swarm_engine_fetch(n.engine, p.root, SW_DAY,
                                                1) == VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n.engine, SW_DAY, 2);
    struct vcs_package_swarm_object quiet[2];
    SW_CHECK("stalled before evidence",
             sw_drain_wants(&n, pid, quiet, 2) == 0);

    /* The discovery fallback's work list names exactly this root while
     * nothing advertises it. */
    uint8_t stalled[4][32];
    SW_CHECK("stall work list names the root",
             vcs_swarm_engine_unadvertised_roots(n.engine, stalled, 4) == 1 &&
             memcmp(stalled[0], p.root, 32) == 0);

    /* Locally verified DHT-style evidence becomes an offer; the event
     * edge wakes scheduling and the manifest WANT goes to this peer. */
    SW_CHECK("offer accepted",
             vcs_swarm_engine_peer_offer(n.engine, pid, p.root,
                                         evidence_expiry, 3));
    vcs_swarm_engine_tick(n.engine, SW_DAY, 3);
    struct vcs_package_swarm_object wants[2];
    SW_CHECK("want after offer", sw_drain_wants(&n, pid, wants, 2) == 1);

    /* Advertised again: the root leaves the work list. */
    SW_CHECK("work list drains once advertised",
             vcs_swarm_engine_unadvertised_roots(n.engine, stalled, 4) == 0);

    /* Idempotent: still true, consumes no further ad inventory. */
    SW_CHECK("idempotent offer",
             vcs_swarm_engine_peer_offer(n.engine, pid, p.root,
                                         evidence_expiry, 4));
    struct vcs_swarm_peer_info infos[1];
    SW_CHECK("signed offer observation reports its finite expiry",
             vcs_swarm_engine_peers_for(n.engine, p.root, infos, 1) == 1 &&
             infos[0].offer_expires_at == evidence_expiry);

    /* The signed window is scheduler authority, not descriptive metadata.
     * At expiry the peer stops advertising and the unfinished download
     * returns to the discovery work list. */
    vcs_swarm_engine_tick(n.engine, SW_DAY, evidence_expiry);
    SW_CHECK("expired evidence unscheduled",
             vcs_swarm_engine_unadvertised_roots(n.engine, stalled, 4) == 1 &&
             memcmp(stalled[0], p.root, 32) == 0);
    SW_CHECK("already-expired evidence refused",
             !vcs_swarm_engine_peer_offer(n.engine, pid, p.root,
                                          evidence_expiry, evidence_expiry));
    SW_CHECK("renewed evidence accepted",
             vcs_swarm_engine_peer_offer(n.engine, pid, p.root, 100, 51));
    struct vcs_package_swarm_message live;
    memset(&live, 0, sizeof live);
    live.type = VCS_PACKAGE_SWARM_ANNOUNCE;
    memcpy(live.body.announce.package_root, p.root, 32);
    live.body.announce.manifest_bytes = (uint32_t)p.wire_len;
    live.body.announce.file_count = (uint32_t)p.count;
    live.body.announce.total_bytes = p.wire_len;
    live.body.announce.total_chunks = (uint32_t)p.count;
    uint8_t wire[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t wire_len = 0;
    struct vcs_swarm_frame_result live_result;
    memset(&live_result, 0, sizeof live_result);
    SW_CHECK("live announce observation has no finite offer expiry",
             vcs_package_swarm_serialize(&live, wire, sizeof wire, &wire_len) &&
             (live_result = vcs_swarm_engine_handle_frame(
                 n.engine, pid, wire, wire_len, SW_DAY, 52)).penalty ==
                 VCS_SWARM_PENALTY_NONE &&
             vcs_swarm_engine_peers_for(n.engine, p.root, infos, 1) == 1 &&
             infos[0].offer_expires_at == 0);
    free(live_result.reply);

    /* Distinct roots fill the remaining slots exactly; the next one is
     * refused by name instead of writing past ads[]. */
    uint8_t junk[32];
    memcpy(junk, p.root, 32);
    unsigned filled = 0;
    while (filled < VCS_SWARM_MAX_PEER_ADS + 4) {
        junk[31] = (uint8_t)(0x40 + filled);
        junk[15] = (uint8_t)(filled << 2);
        if (!vcs_swarm_engine_peer_offer(n.engine, pid, junk, 100, 51))
            break;
        filled++;
    }
    SW_CHECK("fill bounded at capacity minus held root",
             filled == VCS_SWARM_MAX_PEER_ADS - 1);
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}
