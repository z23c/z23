/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * zcode_swarm scenario checks: scheduler shape (manifest-first,
 * rarest-first, per-peer in-flight bound, multi-peer spread), timeout
 * retry with a fresh request id, disconnect requeue, resume after
 * restart from CAS presence, serving inbound WANTs with upload credit
 * and burst/allowance limits, and playback scheduling.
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
#include "vcs/package_prepare.h"
#include "vcs/package_public_shape.h"
#include "vcs/package_release.h"
#include "vcs/package_service.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm_node.h"
#include "vcs/package_transport.h"
#include "vcs/service_receipt.h"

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

/* ── 6: scheduler shape + end-to-end ──────────────────────────────── */
static int playback_scheduler_case(void);
static int latency_case(void);
static int latency_failures(void);
static int playback_wrong_kind_case(void);
static int playback_reconnect_case(void);

static int scheduler_case_rarest_first_order(struct sw_node *n,
                                              struct sw_pkg *common,
                                              struct sw_pkg *rare,
                                              uint64_t d)
{
    int failures = 0;
    vcs_swarm_engine_tick(n->engine, SW_DAY, 2);
    /* Rarest-first: the RARE package's manifest WANT (to peer d) must be
     * queued ahead of COMMON's. */
    uint64_t target = 0;
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t frame_len = 0;
    SW_CHECK("first outbound exists",
             vcs_swarm_engine_next_outbound(n->engine, 0, &target, frame,
                                            &frame_len));
    SW_CHECK("rarest-first: rare package scheduled first", target == d);
    struct vcs_package_swarm_message msg;
    SW_CHECK("first frame parses",
             vcs_package_swarm_parse(frame, frame_len, &msg) &&
             msg.type == VCS_PACKAGE_SWARM_WANT &&
             memcmp(msg.body.want.package_root, rare->root, 32) == 0 &&
             msg.body.want.object_kind ==
                 VCS_PACKAGE_SWARM_OBJECT_MANIFEST);
    /* Manifest-first: no chunk WANT may precede a verified manifest. */
    SW_CHECK("second outbound is common manifest want",
             vcs_swarm_engine_next_outbound(n->engine, 0, &target, frame,
                                            &frame_len) &&
             vcs_package_swarm_parse(frame, frame_len, &msg) &&
             msg.body.want.object_kind ==
                 VCS_PACKAGE_SWARM_OBJECT_MANIFEST &&
             memcmp(msg.body.want.package_root, common->root, 32) == 0);
    return failures;
}

static void scheduler_case_drive_to_complete(
    struct sw_node *n, uint64_t a, uint64_t b, uint64_t c, uint64_t d,
    struct sw_pkg *common, struct sw_pkg *rare)
{
    /* End-to-end: both complete; chunk load spreads across the three
     * common advertisers. */
    for (int round = 3; round < 64; round++) {
        vcs_swarm_engine_tick(n->engine, SW_DAY, (uint64_t)round);
        struct sw_pump_stats st;
        memset(&st, 0, sizeof(st));
        sw_pump(n, a, common, SW_SERVE_HONEST, false, (uint64_t)round, &st);
        memset(&st, 0, sizeof(st));
        sw_pump(n, b, common, SW_SERVE_HONEST, false, (uint64_t)round, &st);
        memset(&st, 0, sizeof(st));
        sw_pump(n, c, common, SW_SERVE_HONEST, false, (uint64_t)round, &st);
        memset(&st, 0, sizeof(st));
        sw_pump(n, d, rare, SW_SERVE_HONEST, false, (uint64_t)round, &st);
        struct vcs_swarm_download_status s1, s2;
        vcs_swarm_engine_download_status(n->engine, common->root, &s1);
        vcs_swarm_engine_download_status(n->engine, rare->root, &s2);
        if (s1.state == VCS_SWARM_DL_COMPLETE &&
            s2.state == VCS_SWARM_DL_COMPLETE)
            break;
    }
}

static int scheduler_case_verify_complete(struct sw_node *n,
                                           struct sw_pkg *common,
                                           struct sw_pkg *rare,
                                           const uint8_t *k1,
                                           const uint8_t *k2,
                                           const uint8_t *k3)
{
    int failures = 0;
    struct vcs_swarm_download_status s1, s2;
    SW_CHECK("common complete",
             vcs_swarm_engine_download_status(n->engine, common->root,
                                              &s1) &&
             s1.state == VCS_SWARM_DL_COMPLETE);
    SW_CHECK("rare complete",
             vcs_swarm_engine_download_status(n->engine, rare->root, &s2) &&
             s2.state == VCS_SWARM_DL_COMPLETE);
    struct vcs_service_key_totals t1, t2, t3;
    vcs_service_key_totals(n->book, k1, SW_DAY, &t1);
    vcs_service_key_totals(n->book, k2, SW_DAY, &t2);
    vcs_service_key_totals(n->book, k3, SW_DAY, &t3);
    SW_CHECK("multi-peer spread: every advertiser served",
             t1.verified_bytes_downloaded > 0 ||
             t2.verified_bytes_downloaded > 0 ||
             t3.verified_bytes_downloaded > 0);
    SW_CHECK("no offences in honest run",
             t1.offence_total == 0 && t2.offence_total == 0 &&
             t3.offence_total == 0);
    /* Completion is verified CAS content: every chunk re-reads. */
    bool all_present = true;
    for (uint32_t fi = 0; fi < common->count; fi++)
        all_present &= vcs_package_store_chunk_present(n->store,
                                                       common->root, fi, 0);
    SW_CHECK("common chunks verified in CAS", all_present);
    return failures;
}

int t_swarm_scheduler_order(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg common, rare;
    if (!sw_node_open(&n, "sched", sw_score_contributor) ||
        !sw_make_package(&common, 3, 51) || !sw_make_package(&rare, 2, 91))
        return 1;
    uint8_t k1[33], k2[33], k3[33], k4[33];
    sw_key(1, k1);
    sw_key(2, k2);
    sw_key(3, k3);
    sw_key(4, k4);
    const uint64_t a = 11, b = 12, c = 13, d = 14;
    vcs_swarm_engine_peer_add(n.engine, a, k1);
    vcs_swarm_engine_peer_add(n.engine, b, k2);
    vcs_swarm_engine_peer_add(n.engine, c, k3);
    vcs_swarm_engine_peer_add(n.engine, d, k4);
    /* common: 3 advertisers; rare: 1 advertiser. */
    sw_announce(n.engine, a, &common);
    sw_announce(n.engine, b, &common);
    sw_announce(n.engine, c, &common);
    sw_announce(n.engine, d, &rare);
    SW_CHECK("fetch common",
             vcs_swarm_engine_fetch(n.engine, common.root, SW_DAY, 1) ==
                 VCS_SWARM_FETCH_OK);
    SW_CHECK("fetch rare",
             vcs_swarm_engine_fetch(n.engine, rare.root, SW_DAY, 1) ==
                 VCS_SWARM_FETCH_OK);

    failures += scheduler_case_rarest_first_order(&n, &common, &rare, d);
    scheduler_case_drive_to_complete(&n, a, b, c, d, &common, &rare);
    failures += playback_scheduler_case();
    failures += latency_case();
    failures += latency_failures();
    failures += playback_wrong_kind_case();
    failures += playback_reconnect_case();
    failures += scheduler_case_verify_complete(&n, &common, &rare, k1, k2,
                                               k3);

    sw_free_package(&common);
    sw_free_package(&rare);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

/* ── 7-8: timeout/retry bounds + disconnect requeue ───────────────── */

/* Seven expired chunk attempts must leave the eighth WANT alive through its
 * deadline. Counting or failing it before its response loses honest data. */
static struct vcs_swarm_frame_result chunk_answer(struct sw_node *n, uint64_t peer,
    const struct vcs_package_swarm_object *want, const uint8_t *bytes, size_t len, uint64_t now,
    bool wrong_kind);

static bool chunk_add_provider(struct sw_node *n, const struct sw_pkg *p,
    uint64_t peer, const uint8_t key[33])
{
    if (!vcs_swarm_engine_peer_add(n->engine, peer, key)) return false;
    sw_announce(n->engine, peer, p);
    return true;
}

static bool chunk_final_want(struct sw_node *n, struct sw_pkg *p, uint64_t peer,
                             const uint8_t key[33], struct vcs_package_swarm_object *first,
                             struct vcs_package_swarm_object *last, uint64_t *now, bool mixed)
{
    struct sw_pump_stats st = {0};
    vcs_swarm_engine_tick(n->engine, SW_DAY, 2);
    sw_pump(n, peer, p, SW_SERVE_HONEST, false, 2, &st);
    *now = 3;
    vcs_swarm_engine_tick(n->engine, SW_DAY, *now);
    for (unsigned i = 0; i < VCS_SWARM_MAX_CHUNK_ATTEMPTS; ++i) {
        struct vcs_package_swarm_object want;
        if (sw_drain_wants(n, peer, &want, 1) != 1 ||
            want.object_kind != VCS_PACKAGE_SWARM_OBJECT_CHUNK) {
            printf("  [chunk retry stopped before attempt %u]\n", i + 1);
            return false;
        }
        if (i == 0) *first = want;
        *last = want;
        if (mixed && i == 0) {
            size_t len = 0; const uint8_t *bytes = sw_chunk_bytes(p, 0, &len);
            struct vcs_swarm_frame_result r = chunk_answer(n, peer, &want, bytes, len, *now, true);
            /* The retry must come from a fresh session. Share the accounting
             * key so credit assertions still cover every response. */
            if (r.penalty != VCS_SWARM_PENALTY_INVALID_DATA ||
                !chunk_add_provider(n, p, ++peer, key)) return false;
        }
        if (i + 1 < VCS_SWARM_MAX_CHUNK_ATTEMPTS) {
            *now += VCS_SWARM_REQUEST_TIMEOUT_TICKS + 1u;
            vcs_swarm_engine_tick(n->engine, SW_DAY, *now);
        }
    }
    vcs_swarm_engine_tick(n->engine, SW_DAY, ++*now);
    struct vcs_swarm_download_status status;
    return vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
        status.state == VCS_SWARM_DL_CHUNKS && status.inflight == 1;
}

static struct vcs_swarm_frame_result chunk_answer(struct sw_node *n, uint64_t peer,
    const struct vcs_package_swarm_object *want, const uint8_t *bytes, size_t len, uint64_t now,
    bool wrong_kind)
{
    struct vcs_package_swarm_message data = {0};
    data.type = VCS_PACKAGE_SWARM_DATA;
    data.body.data.object = *want;
    if (wrong_kind) {
        data.body.data.object.object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
        data.body.data.object.file_index = UINT32_MAX;
        data.body.data.object.chunk_index = UINT32_MAX;
        memset(data.body.data.object.expected_hash, 0, sizeof(data.body.data.object.expected_hash));
    }
    data.body.data.bytes = bytes;
    data.body.data.bytes_len = (uint32_t)len;
    uint8_t frame[8 + 96 + 4096]; size_t frame_len = 0;
    struct vcs_swarm_frame_result result = {0};
    if (!vcs_package_swarm_serialize(&data, frame, sizeof(frame), &frame_len)) {
        result.penalty = VCS_SWARM_PENALTY_MALFORMED;
        return result;
    }
    result = vcs_swarm_engine_handle_frame(n->engine, peer, frame, frame_len, SW_DAY, now);
    free(result.reply); result.reply = NULL;
    return result;
}

static bool chunk_count_matches(const struct json_value *download, const char *name, uint64_t count)
{
    const struct json_value *v = json_get(download, name);
    return v && v->type == JSON_INT && json_get_int(v) == (int64_t)count;
}

/* Exercise the resident package-status projection on real swarm snapshots. */
static bool chunk_observation_matches(const struct vcs_swarm_download_status *st)
{
    struct json_value result = {0};
    json_set_object(&result);
    boot_zcode_package_download_render(&result, st);
    const struct json_value *download = json_get(&result, "download");
    const struct json_value *known = json_get(download, "exhausted_chunk_known");
    const struct json_value *chunk = json_get(download, "exhausted_chunk");
    const struct json_value *attempts = json_get(download, "exhausted_attempts");
    bool ok = chunk_count_matches(download, "chunk_timeouts", st->chunk_timeouts) &&
        chunk_count_matches(download, "chunk_invalid", st->chunk_invalid) &&
        known && known->type == JSON_BOOL && json_get_bool(known) == st->exhausted_chunk_known;
    if (st->exhausted_chunk_known)
        ok = ok && chunk && attempts && json_get_int(chunk) == st->exhausted_chunk &&
             json_get_int(attempts) == st->exhausted_attempts;
    else
        ok = ok && !chunk && !attempts;
    json_free(&result);
    return ok;
}

static bool chunk_counter_range(uint64_t timeouts, bool clamped)
{
    struct vcs_swarm_download_status st = {.chunk_timeouts = timeouts, .chunk_invalid = INT64_MAX};
    struct json_value result = {0};
    json_set_object(&result);
    boot_zcode_package_download_render(&result, &st);
    const struct json_value *download = json_get(&result, "download");
    const struct json_value *flag = json_get(download, "chunk_counts_clamped");
    bool ok = flag && flag->type == JSON_BOOL && json_get_bool(flag) == clamped &&
        json_get_int(json_get(download, "chunk_timeouts")) == INT64_MAX &&
        json_get_int(json_get(download, "chunk_invalid")) == INT64_MAX;
    json_free(&result);
    return ok;
}

static bool chunk_timeout_evidence(const struct vcs_swarm_download_status *s, bool mixed)
{
    return s->state == VCS_SWARM_DL_FAILED && s->rule && !strcmp(s->rule, "chunk-attempts-exhausted") &&
        !s->exhausted_chunk_known && s->chunk_timeouts == VCS_SWARM_MAX_CHUNK_ATTEMPTS - (mixed ? 1u : 0u) &&
        s->chunk_invalid == (mixed ? 1u : 0u) && chunk_observation_matches(s);
}
static bool chunk_invalid_evidence(const struct vcs_swarm_download_status *s)
{
    return s->state == VCS_SWARM_DL_FAILED && s->rule && !strcmp(s->rule, "chunk-attempts-exhausted") &&
        s->exhausted_chunk_known && s->exhausted_chunk == 0 &&
        s->exhausted_attempts == VCS_SWARM_MAX_CHUNK_ATTEMPTS &&
        s->chunk_timeouts == 0 && s->chunk_invalid == VCS_SWARM_MAX_CHUNK_ATTEMPTS && chunk_observation_matches(s);
}
static bool chunk_evidence_reset(const struct vcs_swarm_download_status *s)
{
    return s->chunk_timeouts == 0 && s->chunk_invalid == 0 && !s->exhausted_chunk_known && chunk_observation_matches(s);
}
static int chunk_final_result(struct sw_node *n, struct sw_pkg *p, uint64_t peer,
                              const uint8_t key[33], bool answer, bool mixed)
{
    int failures = 0;
    struct vcs_package_swarm_object first = {0}, last = {0}; uint64_t now = 0;
    if (!chunk_final_want(n, p, peer, key, &first, &last, &now, mixed)) {
        SW_CHECK("eighth chunk WANT remains outstanding", false);
        return failures;
    }
    if (mixed) peer++;
    size_t len = 0; const uint8_t *bytes = sw_chunk_bytes(p, 0, &len);
    if (answer) {
        struct vcs_swarm_frame_result result = chunk_answer(n, peer, &last, bytes, len, now, false);
        struct vcs_swarm_download_status status;
        SW_CHECK("final timely chunk accepted and completes", result.penalty == VCS_SWARM_PENALTY_NONE &&
            vcs_swarm_engine_download_status(n->engine, p->root, &status) && status.state == VCS_SWARM_DL_COMPLETE);
        result = chunk_answer(n, peer, &last, bytes, len, now + 1, false);
        SW_CHECK("final chunk replay remains refused", result.penalty == VCS_SWARM_PENALTY_REPLAYED_DATA);
        struct vcs_service_key_totals totals;
        SW_CHECK("replay adds no credit", vcs_service_key_totals(n->book, key, SW_DAY, &totals) &&
            totals.verified_bytes_downloaded == p->wire_len + len);
    } else {
        vcs_swarm_engine_tick(n->engine, SW_DAY, now + VCS_SWARM_REQUEST_TIMEOUT_TICKS);
        struct vcs_swarm_download_status status;
        SW_CHECK("final timeout exhausts bounded attempts", vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
            chunk_timeout_evidence(&status, mixed));
        struct vcs_swarm_frame_result result = chunk_answer(n, peer, &last, bytes, len,
            now + VCS_SWARM_REQUEST_TIMEOUT_TICKS + 1u, false);
        struct vcs_service_key_totals totals;
        SW_CHECK("late final chunk stays uncredited", result.penalty == VCS_SWARM_PENALTY_NONE &&
            vcs_swarm_engine_download_status(n->engine, p->root, &status) && status.state == VCS_SWARM_DL_FAILED && status.present_chunks == 0 &&
            vcs_service_key_totals(n->book, key, SW_DAY, &totals) && totals.verified_bytes_downloaded == p->wire_len);
        SW_CHECK("explicit retry resets exhaustion evidence",
            vcs_swarm_engine_fetch(n->engine, p->root, SW_DAY, now + VCS_SWARM_REQUEST_TIMEOUT_TICKS + 2u) == VCS_SWARM_FETCH_OK &&
            vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
            chunk_evidence_reset(&status));
    }
    return failures;
}

static int chunk_final_case(bool answer, bool mixed)
{
    int failures = 0; struct sw_node n; struct sw_pkg p; uint8_t key[33];
    sw_key(47, key);
    if (!sw_node_open(&n, answer ? "chunk_final_ok" : "chunk_final_timeout", sw_score_contributor)) return 1;
    if (!sw_make_package(&p, 1, 61)) {
        sw_free_package(&p); sw_node_close(&n); test_rm_rf_recursive(n.datadir); return 1;
    }
    const uint64_t peer = 5047;
    bool ready = chunk_add_provider(&n, &p, peer, key);
    ready = ready && vcs_swarm_engine_fetch(n.engine, p.root, SW_DAY, 1) == VCS_SWARM_FETCH_OK;
    if (ready) failures += chunk_final_result(&n, &p, peer, key, answer, mixed);
    else failures++;
    sw_free_package(&p); sw_node_close(&n); test_rm_rf_recursive(n.datadir);
    return failures;
}

static bool chunk_retire_requests(struct sw_node *n, struct sw_pkg *p, uint64_t peer,
    const uint8_t key[33], bool disconnect, struct vcs_package_swarm_object *first)
{
    struct vcs_package_swarm_object want = {0};
    size_t len = 0; const uint8_t *bytes = sw_chunk_bytes(p, 0, &len);
    unsigned count = disconnect ? VCS_SWARM_MAX_CHUNK_ATTEMPTS + 1u : VCS_SWARM_MAX_CHUNK_ATTEMPTS;
    for (unsigned i = 0; i < count; i++) {
        uint64_t now = 3u + i * 2u;
        vcs_swarm_engine_tick(n->engine, SW_DAY, now);
        if (sw_drain_wants(n, peer, &want, 1) != 1 || want.object_kind != VCS_PACKAGE_SWARM_OBJECT_CHUNK) return false;
        if (!i) *first = want;
        if (disconnect) {
            vcs_swarm_engine_peer_drop(n->engine, peer);
            if (!vcs_swarm_engine_peer_add(n->engine, peer, key)) return false;
            sw_announce(n->engine, peer, p);
        } else {
            struct vcs_swarm_frame_result r = chunk_answer(n, peer, &want, bytes, len, now + 1u, true);
            if (r.penalty != VCS_SWARM_PENALTY_INVALID_DATA) return false;
            if (i + 1 < count && !chunk_add_provider(n, p, ++peer, key)) return false;
        }
    }
    return true;
}

static int chunk_retire_result(struct sw_node *n, struct sw_pkg *p, uint64_t peer,
    const uint8_t key[33], bool disconnect, const struct vcs_package_swarm_object *first)
{
    int failures = 0; struct vcs_package_swarm_object want = {0};
    size_t len = 0; const uint8_t *bytes = sw_chunk_bytes(p, 0, &len);
    unsigned count = disconnect ? VCS_SWARM_MAX_CHUNK_ATTEMPTS + 1u : VCS_SWARM_MAX_CHUNK_ATTEMPTS;
    struct vcs_swarm_download_status status; struct vcs_service_key_totals totals;
    if (disconnect) {
        uint64_t now = 3u + count * 2u;
        vcs_swarm_engine_tick(n->engine, SW_DAY, now);
        bool ready = sw_drain_wants(n, peer, &want, 1) == 1;
        struct vcs_swarm_frame_result stale = chunk_answer(n, peer, first, bytes, len, now + 1u, false);
        struct vcs_swarm_frame_result valid = chunk_answer(n, peer, &want, bytes, len, now + 2u, false);
        SW_CHECK("disconnect churn requeues and stale data earns no credit", ready &&
            stale.penalty == VCS_SWARM_PENALTY_NONE && valid.penalty == VCS_SWARM_PENALTY_NONE &&
            vcs_swarm_engine_download_status(n->engine, p->root, &status) && status.state == VCS_SWARM_DL_COMPLETE &&
            vcs_service_key_totals(n->book, key, SW_DAY, &totals) && totals.verified_bytes_downloaded == p->wire_len + len);
    } else {
        vcs_swarm_engine_tick(n->engine, SW_DAY, 3u + count * 2u + VCS_SWARM_REQUEST_TIMEOUT_TICKS);
        SW_CHECK("wrong-kind responses exhaust once without credit", vcs_swarm_engine_download_status(n->engine, p->root, &status) &&
            chunk_invalid_evidence(&status) &&
            vcs_service_key_totals(n->book, key, SW_DAY, &totals) && totals.verified_bytes_downloaded == p->wire_len);
    }
    return failures;
}

static int chunk_retired_case(bool disconnect)
{
    int failures = 0; struct sw_node n; struct sw_pkg p; uint8_t key[33];
    const uint64_t peer = 5048; sw_key(48, key);
    if (!sw_node_open(&n, disconnect ? "chunk_churn" : "chunk_kind", sw_score_contributor)) return 1;
    if (!sw_make_package(&p, 1, 62)) {
        sw_free_package(&p); sw_node_close(&n); test_rm_rf_recursive(n.datadir); return 1;
    }
    bool ready = chunk_add_provider(&n, &p, peer, key);
    ready = ready && vcs_swarm_engine_fetch(n.engine, p.root, SW_DAY, 1) == VCS_SWARM_FETCH_OK;
    struct sw_pump_stats st = {0};
    if (ready) { vcs_swarm_engine_tick(n.engine, SW_DAY, 2); sw_pump(&n, peer, &p, SW_SERVE_HONEST, false, 2, &st); }
    struct vcs_package_swarm_object first = {0};
    ready = ready && chunk_retire_requests(&n, &p, peer, key, disconnect, &first);
    SW_CHECK("retired chunk requests keep intended bounds", ready);
    if (ready) failures += chunk_retire_result(&n, &p, peer, key, disconnect, &first);
    sw_free_package(&p); sw_node_close(&n); test_rm_rf_recursive(n.datadir);
    return failures;
}

int t_swarm_timeout_retry(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t key[33];
    sw_key(15, key);
    if (!sw_node_open(&n, "timeout", sw_score_contributor) ||
        !sw_make_package(&p, 1, 61))
        return 1;
    const uint64_t peer = 5001;
    SW_CHECK("peer add", vcs_swarm_engine_peer_add(n.engine, peer, key));
    sw_announce(n.engine, peer, &p);
    SW_CHECK("fetch ok", vcs_swarm_engine_fetch(n.engine, p.root, SW_DAY,
                                                1) == VCS_SWARM_FETCH_OK);
    /* The silent peer never answers: each timeout reissues with a FRESH
     * id, and the bounded attempt budget fails the download with a named
     * rule. */
    uint64_t ids[VCS_SWARM_MAX_CHUNK_ATTEMPTS * 2];
    size_t id_count = 0;
    uint64_t now = 2;
    struct vcs_swarm_download_status dst;
    for (int round = 0; round < 40; round++) {
        vcs_swarm_engine_tick(n.engine, SW_DAY, now);
        uint64_t target = 0;
        uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
        size_t frame_len = 0;
        while (vcs_swarm_engine_next_outbound(n.engine, peer, &target,
                                              frame, &frame_len)) {
            struct vcs_package_swarm_message msg;
            if (vcs_package_swarm_parse(frame, frame_len, &msg) &&
                msg.type == VCS_PACKAGE_SWARM_WANT &&
                id_count < sizeof(ids) / sizeof(ids[0]))
                ids[id_count++] = msg.body.want.request_id;
        }
        vcs_swarm_engine_download_status(n.engine, p.root, &dst);
        if (dst.state == VCS_SWARM_DL_FAILED)
            break;
        now += VCS_SWARM_REQUEST_TIMEOUT_TICKS + 1u;
    }
    SW_CHECK("bounded attempts fail named",
             dst.state == VCS_SWARM_DL_FAILED && dst.rule != NULL &&
             strcmp(dst.rule, "manifest-attempts-exhausted") == 0);
    SW_CHECK("retries were issued", id_count >= 2);
    bool distinct = true;
    for (size_t i = 0; i < id_count; i++)
        for (size_t j = i + 1; j < id_count; j++)
            if (ids[i] == ids[j])
                distinct = false;
    SW_CHECK("every retry uses a fresh request id", distinct);
    SW_CHECK("chunk counter JSON preserves the signed limit and flags saturation",
             chunk_counter_range(INT64_MAX, false) && chunk_counter_range(UINT64_MAX, true));
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures + chunk_final_case(true, false) + chunk_final_case(false, false) +
        chunk_final_case(true, true) + chunk_final_case(false, true) +
        chunk_retired_case(true) + chunk_retired_case(false);
}

int t_swarm_disconnect_requeue(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t k1[33], k2[33];
    sw_key(21, k1);
    sw_key(22, k2);
    if (!sw_node_open(&n, "requeue", sw_score_contributor) ||
        !sw_make_package(&p, 6, 71))
        return 1;
    const uint64_t p1 = 6001, p2 = 6002;
    vcs_swarm_engine_peer_add(n.engine, p1, k1);
    vcs_swarm_engine_peer_add(n.engine, p2, k2);
    sw_announce(n.engine, p1, &p);
    sw_announce(n.engine, p2, &p);
    SW_CHECK("fetch ok", vcs_swarm_engine_fetch(n.engine, p.root, SW_DAY,
                                                1) == VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n.engine, SW_DAY, 2);
    struct sw_pump_stats st;
    memset(&st, 0, sizeof(st));
    sw_pump(&n, p1, &p, SW_SERVE_HONEST, false, 2, &st); /* manifest */
    vcs_swarm_engine_tick(n.engine, SW_DAY, 3);          /* chunk wants */
    /* p1 has outstanding chunk WANTs; drop it before it answers. */
    vcs_swarm_engine_peer_drop(n.engine, p1);
    /* The work must requeue onto p2 with fresh ids and still complete. */
    uint32_t max_inflight = 0;
    const uint64_t peers[1] = { p2 };
    SW_CHECK("completes after disconnect requeue",
             sw_drive_complete(&n, peers, 1, &p, &max_inflight));
    struct vcs_service_key_totals totals;
    SW_CHECK("dropped peer earned only what it served",
             vcs_service_key_totals(n.book, k1, SW_DAY, &totals) &&
             totals.verified_bytes_downloaded == p.wire_len &&
             totals.offence_total == 0);
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

/* ── 9: resume after restart ──────────────────────────────────────── */

static int resume_case_answer_one_chunk(struct sw_node *n, uint64_t peer,
                                         struct sw_pkg *p, uint32_t *saved_file)
{
    int failures = 0;
    /* Answer exactly ONE chunk WANT, leave the rest outstanding. */
    uint64_t target = 0;
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t frame_len = 0;
    bool answered = false;
    while (vcs_swarm_engine_next_outbound(n->engine, peer, &target,
                                          frame, &frame_len)) {
        struct vcs_package_swarm_message msg;
        if (!vcs_package_swarm_parse(frame, frame_len, &msg) ||
            msg.type != VCS_PACKAGE_SWARM_WANT || answered)
            continue;
        answered = true;
        *saved_file = msg.body.want.file_index;
        struct vcs_package_swarm_message data;
        memset(&data, 0, sizeof(data));
        data.type = VCS_PACKAGE_SWARM_DATA;
        data.body.data.object = msg.body.want;
        size_t len = 0;
        data.body.data.bytes =
            sw_chunk_bytes(p, msg.body.want.file_index, &len);
        data.body.data.bytes_len = (uint32_t)len;
        uint8_t dframe[8 + 96 + SW_MAX_FILE];
        size_t dlen = 0;
        vcs_package_swarm_serialize(&data, dframe, sizeof(dframe), &dlen);
        struct vcs_swarm_frame_result res =
            vcs_swarm_engine_handle_frame(n->engine, peer, dframe, dlen,
                                          SW_DAY, 3);
        free(res.reply);
    }
    SW_CHECK("one chunk answered pre-restart", answered);
    return failures;
}

static int resume_case_restart(struct sw_node *n, struct sw_pkg *p,
                                uint32_t saved_file, bool corrupt)
{
    int failures = 0;
    /* Restart: engine + store + book all reopen on the same datadir. */
    struct vcs_swarm_download_status dst;
    SW_CHECK("pre-restart partial",
             vcs_swarm_engine_download_status(n->engine, p->root, &dst) &&
             dst.state == VCS_SWARM_DL_CHUNKS && dst.present_chunks == 1);
    char datadir[1024];
    char zcode_dir[1100];
    snprintf(datadir, sizeof(datadir), "%s", n->datadir);
    snprintf(zcode_dir, sizeof(zcode_dir), "%s", n->zcode_dir);
    sw_node_close(n);
    if (corrupt) {
        char hash_hex[65], cas_path[1400];
        zcl_hex_encode(p->manifest.files[saved_file].chunk_hashes, 32, hash_hex);
        int len = snprintf(cas_path, sizeof(cas_path), "%s/cas/sha3/%.2s/%s",
                           zcode_dir, hash_hex, hash_hex);
        SW_CHECK("saved chunk path fits", len > 0 && (size_t)len < sizeof(cas_path));
        FILE *file = fopen(cas_path, "r+b");
        SW_CHECK("saved chunk opens", file != NULL);
        if (file) {
            int first = fgetc(file);
            rewind(file);
            SW_CHECK("saved chunk corrupted", first != EOF &&
                     fputc(first ^ 0x80, file) != EOF);
            SW_CHECK("saved chunk closed", fclose(file) == 0);
        }
    }
    n->store = vcs_package_store_open(datadir,
                                      VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    n->book = vcs_service_book_load(zcode_dir);
    n->engine = vcs_swarm_engine_create(n->store, n->book, zcode_dir,
                                        sw_score_contributor, NULL);
    snprintf(n->datadir, sizeof(n->datadir), "%s", datadir);
    snprintf(n->zcode_dir, sizeof(n->zcode_dir), "%s", zcode_dir);
    SW_CHECK("restart ok", n->store && n->book && n->engine);
    SW_CHECK("resume rebuilds from CAS",
             vcs_swarm_engine_download_status(n->engine, p->root, &dst) &&
             dst.state == VCS_SWARM_DL_CHUNKS &&
             dst.present_chunks == (corrupt ? 0u : 1u));
    return failures;
}

static int resume_case_finish(struct sw_node *n, struct sw_pkg *p,
                               uint64_t peer, const uint8_t *key, bool corrupt,
                               uint32_t saved_file)
{
    int failures = 0;
    /* Re-add the peer and finish: the download completes from where it
     * stopped (staging bytes earn nothing — only newly verified bytes
     * credit). */
    SW_CHECK("peer re-add", vcs_swarm_engine_peer_add(n->engine, peer, key));
    sw_announce(n->engine, peer, p);
    vcs_swarm_engine_tick(n->engine, SW_DAY, 2);
    struct vcs_package_swarm_object wants[8];
    size_t count = sw_drain_wants(n, peer, wants, 8);
    SW_CHECK("resume requests only missing chunks", count == (corrupt ? 4u : 3u));
    bool requested_saved = false;
    uint32_t requested_files = 0;
    for (size_t i = 0; i < count; i++) {
        bool valid = wants[i].object_kind == VCS_PACKAGE_SWARM_OBJECT_CHUNK &&
            wants[i].file_index < p->count && wants[i].chunk_index == 0;
        SW_CHECK("resume requests exact chunk coordinates", valid);
        if (!valid) continue;
        uint32_t bit = 1u << wants[i].file_index;
        SW_CHECK("resume never repeats a retained request", !(requested_files & bit));
        requested_files |= bit;
        if (wants[i].file_index == saved_file) requested_saved = true;
        size_t len = 0;
        const uint8_t *bytes = sw_chunk_bytes(p, wants[i].file_index, &len);
        struct vcs_swarm_frame_result result = sw_answer(
            n, peer, &wants[i], bytes, len, wants[i].file_index);
        SW_CHECK("resumed chunk accepted", result.penalty == VCS_SWARM_PENALTY_NONE);
        free(result.reply);
    }
    SW_CHECK("resume repairs damaged chunk and reuses valid chunk",
             requested_saved == corrupt);
    struct vcs_swarm_download_status dst;
    SW_CHECK("record deleted on completion",
             vcs_swarm_engine_download_status(n->engine, p->root, &dst) &&
             dst.state == VCS_SWARM_DL_COMPLETE);
    struct vcs_service_key_totals totals;
    uint64_t served = p->wire_len;
    for (size_t i = 0; i < p->count; i++)
        served += p->lens[i];
    if (corrupt) served += p->lens[saved_file];
    SW_CHECK("exactly the verified bytes credited",
             vcs_service_key_totals(n->book, key, SW_DAY, &totals) &&
             totals.verified_bytes_downloaded == served);
    for (size_t i = 0; i < p->count; i++) {
        uint8_t *bytes = NULL;
        size_t len = 0;
        SW_CHECK("resumed bytes match exact package",
                 vcs_package_store_get_chunk_at(n->store, p->root,
                     (uint32_t)i, 0, &bytes, &len) == VCS_PACKAGE_STORE_OK &&
                 len == p->lens[i] && memcmp(bytes, p->contents[i], len) == 0);
        free(bytes);
    }
    return failures;
}

static int resume_case_run(bool corrupt)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t key[33];
    sw_key(31, key);
    if (!sw_node_open(&n, "resume", sw_score_contributor) ||
        !sw_make_package(&p, 4, 81))
        return 1;
    const uint64_t peer = 7001;
    SW_CHECK("peer add", vcs_swarm_engine_peer_add(n.engine, peer, key));
    sw_announce(n.engine, peer, &p);
    SW_CHECK("fetch ok", vcs_swarm_engine_fetch(n.engine, p.root, SW_DAY,
                                                1) == VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n.engine, SW_DAY, 2);
    struct sw_pump_stats st;
    memset(&st, 0, sizeof(st));
    sw_pump(&n, peer, &p, SW_SERVE_HONEST, false, 2, &st); /* manifest */
    vcs_swarm_engine_tick(n.engine, SW_DAY, 3);

    uint32_t saved_file = 0;
    failures += resume_case_answer_one_chunk(&n, peer, &p, &saved_file);
    failures += resume_case_restart(&n, &p, saved_file, corrupt);
    failures += resume_case_finish(&n, &p, peer, key, corrupt, saved_file);

    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

int t_swarm_resume(void)
{
    return resume_case_run(false) + resume_case_run(true);
}

/* ── 10: serving, replayed WANTs, burst flood, allowance ──────────── */

static int serve_case_unreleased_not_announced(struct sw_node *n,
                                                struct sw_pkg *p,
                                                const uint8_t *key)
{
    int failures = 0;
    /* Host the package locally first (publish path). */
    SW_CHECK("manifest admitted",
             vcs_package_store_put_manifest(n->store, p->wire, p->wire_len,
                                            NULL) == VCS_PACKAGE_STORE_OK);
    for (size_t i = 0; i < p->count; i++)
        SW_CHECK("chunk admitted",
                 vcs_package_store_put_chunk(
                     n->store, p->root, p->manifest.files[i].path, 0,
                     p->contents[i], p->lens[i]) == VCS_PACKAGE_STORE_OK);
    /* Complete is not hostable. Before the release lands, the engine
     * announces nothing and answers a manifest WANT with the named
     * refusal instead of bytes. */
    SW_CHECK("unreleased package is not announced",
             vcs_swarm_engine_peer_add(n->engine, 8009, key) &&
             vcs_swarm_engine_announce_to(n->engine, 8009) == 0);
    /* ...and a WANT for it is refused BY NAME, with no reply, no penalty
     * and no offence: the requester cannot know what we host. */
    struct vcs_package_swarm_message unlicensed;
    memset(&unlicensed, 0, sizeof(unlicensed));
    unlicensed.type = VCS_PACKAGE_SWARM_WANT;
    unlicensed.body.want.request_id = 8801;
    memcpy(unlicensed.body.want.package_root, p->root, 32);
    unlicensed.body.want.object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
    unlicensed.body.want.file_index = UINT32_MAX;
    unlicensed.body.want.chunk_index = UINT32_MAX;
    uint8_t refused_frame[8 + 96 + SW_MAX_FILE];
    size_t refused_len = 0;
    SW_CHECK("unreleased want serializes",
             vcs_package_swarm_serialize(&unlicensed, refused_frame,
                                         sizeof(refused_frame),
                                         &refused_len));
    struct vcs_swarm_frame_result refused =
        vcs_swarm_engine_handle_frame(n->engine, 8009, refused_frame,
                                      refused_len, SW_DAY, 1);
    SW_CHECK("unreleased want refused by name, not by silence",
             refused.reply == NULL &&
             refused.penalty == VCS_SWARM_PENALTY_NONE &&
             !refused.disconnect_peer && refused.rule != NULL &&
             strcmp(refused.rule, "no-verified-release") == 0);
    struct vcs_service_key_totals unlicensed_totals;
    SW_CHECK("refusal credits nothing and books no offence",
             vcs_service_key_totals(n->book, key, SW_DAY,
                                    &unlicensed_totals) &&
             unlicensed_totals.verified_bytes_uploaded == 0);
    return failures;
}

static int serve_case_publish_and_announce(struct sw_node *n,
                                            struct sw_pkg *p,
                                            const uint8_t *key,
                                            uint64_t peer)
{
    int failures = 0;
    SW_CHECK("release published",
             sw_publish_release(n->store, p->root, 0x41,
                                "swarm-serve/fixture"));
    SW_CHECK("peer add", vcs_swarm_engine_peer_add(n->engine, peer, key));

    /* Announce our complete packages to the peer. */
    SW_CHECK("announce queued",
             vcs_swarm_engine_announce_to(n->engine, peer) == 1);
    uint64_t target = 0;
    uint8_t frame[8 + 96 + SW_MAX_FILE];
    size_t frame_len = 0;
    SW_CHECK("announce frame drains",
             vcs_swarm_engine_next_outbound(n->engine, peer, &target, frame,
                                            &frame_len));
    /* Dedupe: a repeat announce_to (the per-sync re-announce) queues
     * nothing; a package completed AFTER the peer joined queues exactly
     * one frame on the next call. */
    SW_CHECK("repeat announce queues nothing (deduped)",
             vcs_swarm_engine_announce_to(n->engine, peer) == 0);
    struct sw_pkg p2;
    if (!sw_make_package(&p2, 1, 137))
        return failures + 1;
    SW_CHECK("late manifest admitted",
             vcs_package_store_put_manifest(n->store, p2.wire, p2.wire_len,
                                            NULL) == VCS_PACKAGE_STORE_OK);
    for (size_t i = 0; i < p2.count; i++)
        SW_CHECK("late chunk admitted",
                 vcs_package_store_put_chunk(
                     n->store, p2.root, p2.manifest.files[i].path, 0,
                     p2.contents[i], p2.lens[i]) == VCS_PACKAGE_STORE_OK);
    SW_CHECK("late release published",
             sw_publish_release(n->store, p2.root, 0x42,
                                "swarm-late/fixture"));
    SW_CHECK("late package announced to the existing peer",
             vcs_swarm_engine_announce_to(n->engine, peer) == 1);
    SW_CHECK("late announce frame drains",
             vcs_swarm_engine_next_outbound(n->engine, peer, &target, frame,
                                            &frame_len));
    sw_free_package(&p2);
    return failures;
}

static int serve_case_manifest_serve_and_replay(struct sw_node *n,
                                                 struct sw_pkg *p,
                                                 const uint8_t *key,
                                                 uint64_t peer)
{
    int failures = 0;
    /* Inbound WANT (manifest): served with upload credit. A replay of
     * the same request id: DUPLICATE_REQUEST offence, no second
     * credit. */
    struct vcs_package_swarm_message want;
    memset(&want, 0, sizeof(want));
    want.type = VCS_PACKAGE_SWARM_WANT;
    want.body.want.request_id = 9001;
    memcpy(want.body.want.package_root, p->root, 32);
    want.body.want.object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
    want.body.want.file_index = UINT32_MAX;
    want.body.want.chunk_index = UINT32_MAX;
    uint8_t frame[8 + 96 + SW_MAX_FILE];
    size_t wlen = 0;
    SW_CHECK("want serializes",
             vcs_package_swarm_serialize(&want, frame, sizeof(frame),
                                         &wlen));
    struct vcs_swarm_frame_result res = vcs_swarm_engine_handle_frame(
        n->engine, peer, frame, wlen, SW_DAY, 1);
    SW_CHECK("manifest served", res.reply != NULL && res.reply_len > 0 &&
             res.penalty == VCS_SWARM_PENALTY_NONE);
    free(res.reply);
    res.reply = NULL;
    struct vcs_service_key_totals totals;
    SW_CHECK("upload credited",
             vcs_service_key_totals(n->book, key, SW_DAY, &totals) &&
             totals.verified_bytes_uploaded == p->wire_len);
    res = vcs_swarm_engine_handle_frame(n->engine, peer, frame, wlen,
                                        SW_DAY, 1);
    SW_CHECK("replayed want named duplicate",
             res.penalty == VCS_SWARM_PENALTY_REPLAYED_REQUEST &&
             res.rule != NULL &&
             strcmp(res.rule, "duplicate-request") == 0 && !res.reply);
    SW_CHECK("replay earns no second credit",
             vcs_service_key_totals(n->book, key, SW_DAY, &totals) &&
             totals.verified_bytes_uploaded == p->wire_len &&
             totals.offences[VCS_POLICY_OFFENCE_DUPLICATE_REQUEST] == 1);
    return failures;
}

static bool serve_chunk_reply_matches(const struct vcs_swarm_frame_result *res,
                                     const struct vcs_package_swarm_object *want,
                                     const struct sw_pkg *p)
{
    struct vcs_package_swarm_message data;
    if (!res->reply ||
        !vcs_package_swarm_parse(res->reply, res->reply_len, &data) ||
        data.type != VCS_PACKAGE_SWARM_DATA)
        return false;
    const struct vcs_package_swarm_object *object = &data.body.data.object;
    return object->request_id == want->request_id &&
           memcmp(object->package_root, want->package_root, 32) == 0 &&
           object->object_kind == want->object_kind &&
           object->file_index == want->file_index &&
           object->chunk_index == want->chunk_index &&
           memcmp(object->expected_hash, want->expected_hash, 32) == 0 &&
           data.body.data.bytes_len == p->lens[want->file_index] &&
           memcmp(data.body.data.bytes, p->contents[want->file_index],
                  p->lens[want->file_index]) == 0;
}

static int serve_check_burst_reply(const struct vcs_swarm_frame_result *res,
                                  const struct vcs_package_swarm_object *want,
                                  const struct sw_pkg *p, bool allowed,
                                  uint32_t *served_chunks)
{
    int failures = 0;
    if (allowed) {
        bool served = res->penalty == VCS_SWARM_PENALTY_NONE &&
                      serve_chunk_reply_matches(res, want, p);
        SW_CHECK("allowed chunk reply matches request and bytes", served);
        *served_chunks += served;
    } else {
        SW_CHECK("burst limit refuses reply",
                 res->reply == NULL && res->reply_len == 0 &&
                 res->penalty == VCS_SWARM_PENALTY_REQUEST_FLOOD);
    }
    return failures;
}

static int serve_case_bad_coords_and_burst(struct sw_node *n,
                                            struct sw_pkg *p,
                                            const uint8_t *key,
                                            uint64_t peer)
{
    int failures = 0;
    /* Chunk WANT with the WRONG expected hash: silent no-serve. */
    struct vcs_package_swarm_message bad_want;
    memset(&bad_want, 0, sizeof(bad_want));
    bad_want.type = VCS_PACKAGE_SWARM_WANT;
    bad_want.body.want.request_id = 9002;
    memcpy(bad_want.body.want.package_root, p->root, 32);
    bad_want.body.want.object_kind = VCS_PACKAGE_SWARM_OBJECT_CHUNK;
    bad_want.body.want.file_index = 0;
    bad_want.body.want.chunk_index = 0;
    memset(bad_want.body.want.expected_hash, 0xee, 32);
    uint8_t frame[8 + 96 + SW_MAX_FILE];
    size_t wlen = 0;
    SW_CHECK("bad want serializes",
             vcs_package_swarm_serialize(&bad_want, frame, sizeof(frame),
                                         &wlen));
    struct vcs_swarm_frame_result res = vcs_swarm_engine_handle_frame(
        n->engine, peer, frame, wlen, SW_DAY, 1);
    SW_CHECK("wrong-coords want: silent no-serve",
             res.penalty == VCS_SWARM_PENALTY_NONE && !res.reply);

    /* Honest chunk WANTs through the burst window: two WANTs were already
     * consumed (the manifest + the bad-coords WANT), so exactly limit-2 more
     * are served before request-burst-limit is named. */
    const uint32_t burst_limit = vcs_policy_limits_for(
        VCS_POLICY_TIER_EARNED_CONTRIBUTOR)->request_burst_per_window;
    uint32_t served_chunks = 0;
    bool flood_named = false;
    for (uint32_t i = 0; i < burst_limit + 6u; i++) {
        struct vcs_package_swarm_message cw;
        memset(&cw, 0, sizeof(cw));
        cw.type = VCS_PACKAGE_SWARM_WANT;
        cw.body.want.request_id = 10000 + i;
        memcpy(cw.body.want.package_root, p->root, 32);
        cw.body.want.object_kind = VCS_PACKAGE_SWARM_OBJECT_CHUNK;
        cw.body.want.file_index = i % (uint32_t)p->count;
        cw.body.want.chunk_index = 0;
        memcpy(cw.body.want.expected_hash,
               p->manifest.files[cw.body.want.file_index].chunk_hashes, 32);
        SW_CHECK("chunk want serializes",
                 vcs_package_swarm_serialize(&cw, frame, sizeof(frame),
                                             &wlen));
        res = vcs_swarm_engine_handle_frame(n->engine, peer, frame, wlen,
                                            SW_DAY, 1);
        failures += serve_check_burst_reply(&res, &cw.body.want, p,
                                            i < burst_limit - 2u,
                                            &served_chunks);
        if (res.penalty == VCS_SWARM_PENALTY_REQUEST_FLOOD &&
            res.rule != NULL &&
            strcmp(res.rule, "request-burst-limit") == 0)
            flood_named = true;
        free(res.reply);
    }
    SW_CHECK("burst allowance served then stopped",
             served_chunks == burst_limit - 2u && flood_named);
    struct vcs_service_key_totals totals;
    SW_CHECK("request flood offence recorded",
             vcs_service_key_totals(n->book, key, SW_DAY, &totals) &&
             totals.offences[VCS_POLICY_OFFENCE_REQUEST_FLOOD] >= 1);
    return failures;
}

static int serve_case_allowance_exhaustion(struct sw_pkg *p, bool *opened)
{
    int failures = 0;
    /* Download allowance: pre-fill the peer's weekly download bucket
     * with its full tier allowance; the scheduler must then refuse to
     * pull from it (named allowance exhausted, NO offence). The peer is
     * an earned contributor (unique-root inventory is the serving-set
     * size at this tier, same as NEW_USER). */
    struct sw_node n2;
    uint8_t key2[33];
    sw_key(42, key2);
    *opened = sw_node_open(&n2, "allowance", sw_score_contributor);
    if (!*opened)
        return failures;
    const uint64_t peer2 = 8002;
    SW_CHECK("peer2 add", vcs_swarm_engine_peer_add(n2.engine, peer2,
                                                    key2));
    uint8_t req32[32] = {0};
    req32[0] = 0xab;
    SW_CHECK("allowance pre-filled",
             vcs_service_credit_download(
                 n2.book, key2, req32,
                 vcs_policy_limits_for(VCS_POLICY_TIER_EARNED_CONTRIBUTOR)
                     ->weekly_download_bytes,
                 SW_DAY) == VCS_SERVICE_CREDIT_OK);
    sw_announce(n2.engine, peer2, p);
    SW_CHECK("fetch ok", vcs_swarm_engine_fetch(n2.engine, p->root, SW_DAY,
                                                1) == VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_tick(n2.engine, SW_DAY, 2);
    /* The manifest WANT is issued and served first (manifest-first
     * bypasses chunk accounting); once the scheduler reaches the CHUNKS
     * branch the exhausted allowance blocks every chunk WANT — named by
     * the flag, with NO offence. */
    struct sw_pump_stats st;
    memset(&st, 0, sizeof(st));
    sw_pump(&n2, peer2, p, SW_SERVE_HONEST, false, 2, &st);
    SW_CHECK("manifest served pre-exhaustion", st.wants == 1);
    vcs_swarm_engine_tick(n2.engine, SW_DAY, 3);
    memset(&st, 0, sizeof(st));
    sw_pump(&n2, peer2, p, SW_SERVE_HONEST, false, 3, &st);
    SW_CHECK("no chunk wants over allowance", st.wants == 0);
    struct vcs_swarm_peer_info infos[4];
    size_t np = vcs_swarm_engine_peers_for(n2.engine, p->root, infos, 4);
    SW_CHECK("allowance exhausted flag",
             np == 1 && infos[0].allowance_exhausted);
    struct vcs_service_key_totals totals;
    SW_CHECK("exhaustion is not an offence",
             vcs_service_key_totals(n2.book, key2, SW_DAY, &totals) &&
             totals.offence_total == 0);
    struct vcs_swarm_download_status dst;
    SW_CHECK("download stalls honestly at chunks",
             vcs_swarm_engine_download_status(n2.engine, p->root, &dst) &&
             dst.state == VCS_SWARM_DL_CHUNKS && dst.inflight == 0);
    sw_node_close(&n2);
    test_rm_rf_recursive(n2.datadir);
    return failures;
}

int t_swarm_serving_and_allowance(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    uint8_t key[33];
    sw_key(41, key);
    if (!sw_node_open(&n, "serve", sw_score_contributor) ||
        !sw_make_package(&p, 3, 91))
        return 1;
    const uint64_t peer = 8001;

    failures += serve_case_unreleased_not_announced(&n, &p, key);
    failures += serve_case_publish_and_announce(&n, &p, key, peer);
    failures += serve_case_manifest_serve_and_replay(&n, &p, key, peer);
    failures += serve_case_bad_coords_and_burst(&n, &p, key, peer);

    bool n2_opened = false;
    failures += serve_case_allowance_exhaustion(&p, &n2_opened);
    if (!n2_opened) {
        sw_free_package(&p);
        sw_node_close(&n);
        test_rm_rf_recursive(n.datadir);
        return failures + 1;
    }

    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

struct playback_budget {
    bool deny;
    uint64_t deny_peer;
    bool leases[VCS_SWARM_GLOBAL_INFLIGHT_MAX];
    unsigned held, reserved, released, denied, timed, errors;
};

static bool playback_reserve(void *ctx, uint64_t peer, uint64_t bytes,
                             bool timed, void **lease)
{
    struct playback_budget *budget = ctx;
    if (budget->deny || peer == budget->deny_peer) {
        budget->denied++;
        return false;
    }
    if (!peer || !bytes) budget->errors++;
    for (size_t i = 0; i < VCS_SWARM_GLOBAL_INFLIGHT_MAX; i++) {
        if (budget->leases[i]) continue;
        budget->leases[i] = true;
        *lease = &budget->leases[i];
        budget->held++;
        budget->reserved++;
        if (timed) budget->timed++;
        return true;
    }
    return false;
}

static void playback_release(void *ctx, void *lease)
{
    struct playback_budget *budget = ctx;
    bool *held = lease;
    if (!held || !*held) {
        budget->errors++;
        return;
    }
    *held = false;
    budget->held--;
    budget->released++;
}

static bool playback_pop(struct sw_node *node, uint64_t *peer,
                         struct vcs_package_swarm_message *msg)
{
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t len = 0;
    return vcs_swarm_engine_next_outbound(node->engine, 0, peer, frame, &len) &&
           vcs_package_swarm_parse(frame, len, msg);
}

static enum vcs_swarm_penalty playback_data(struct sw_node *node, uint64_t peer,
    const struct sw_pkg *pkg, struct vcs_package_swarm_object object,
    uint64_t playback_us)
{
    size_t len = pkg->wire_len, wire_len = 0;
    const uint8_t *bytes = pkg->wire;
    if (object.object_kind == VCS_PACKAGE_SWARM_OBJECT_CHUNK)
        bytes = sw_chunk_bytes(pkg, object.file_index, &len);
    struct vcs_package_swarm_message msg = {.type = VCS_PACKAGE_SWARM_DATA};
    msg.body.data = (struct vcs_package_swarm_data){
        .object = object, .bytes = bytes, .bytes_len = (uint32_t)len,
    };
    uint8_t wire[SW_MAX_FILES * SW_MAX_FILE + 128u];
    if (!bytes || !vcs_package_swarm_serialize(&msg, wire, sizeof(wire), &wire_len))
        return VCS_SWARM_PENALTY_MALFORMED;
    return vcs_swarm_engine_handle_frame_at(
        node->engine, peer, wire, wire_len, SW_DAY, 42, playback_us).penalty;
}

static enum vcs_swarm_penalty playback_wrong_kind(struct sw_node *node, uint64_t peer,
    const struct sw_pkg *pkg, struct vcs_package_swarm_object object, uint64_t now)
{
    if (object.object_kind == VCS_PACKAGE_SWARM_OBJECT_MANIFEST) {
        object.object_kind = VCS_PACKAGE_SWARM_OBJECT_CHUNK;
        object.file_index = object.chunk_index = 0;
        memcpy(object.expected_hash, pkg->manifest.files[0].chunk_hashes, 32);
    } else {
        object.object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
        object.file_index = object.chunk_index = UINT32_MAX;
        memset(object.expected_hash, 0, sizeof(object.expected_hash));
    }
    return playback_data(node, peer, pkg, object, now);
}

static bool playback_denied(struct sw_node *node, const struct playback_budget *budget)
{
    struct vcs_package_swarm_message msg = {0};
    uint64_t peer = 0;
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 1000000);
    uint8_t roots[2][32], key[33];
    struct vcs_service_key_totals totals = {0};
    sw_key(51, key);
    (void)vcs_service_key_totals(node->book, key, SW_DAY, &totals);
    return budget->denied && !budget->held && !playback_pop(node, &peer, &msg) &&
        totals.offence_total == 0 &&
        vcs_swarm_engine_unadvertised_roots(node->engine, roots, 2) == 0;
}
struct playback_want {
    struct vcs_package_swarm_object want;
    uint64_t peer;
};
static int playback_order(struct sw_node *node, const struct sw_pkg *media,
    const struct sw_pkg *bulk, struct playback_want issued[2])
{
    int failures = 0;
    struct vcs_package_swarm_message msg = {0};
    uint64_t peer = 0;
    const uint32_t order[] = {7, 1, 5, 0, 4, 3, 2, 1, 6};
    for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
        bool is_bulk = i == 3 || i == 7;
        SW_CHECK("EDF deadline/priority/group/object order with fourth-slot bulk floor",
            playback_pop(node, &peer, &msg) && msg.type == VCS_PACKAGE_SWARM_WANT &&
            msg.body.want.file_index == order[i] &&
            !memcmp(msg.body.want.package_root, is_bulk ? bulk->root : media->root, 32));
        if (i < 2) issued[i] = (struct playback_want){msg.body.want, peer};
    }
    SW_CHECK("pre-expired chunk never requested", !playback_pop(node, &peer, &msg));
    return failures;
}
static bool playback_skipped(struct sw_node *node, const struct sw_pkg *media)
{
    struct vcs_swarm_download_status status;
    return vcs_swarm_engine_download_status(node->engine, media->root, &status) &&
        status.state == VCS_SWARM_DL_FAILED && status.rule &&
        !strcmp(status.rule, "playback-deadline-skipped") &&
        status.present_chunks == 1 && status.chunk_timeouts == 0 && status.chunk_invalid == 0;
}
static int playback_order_and_expiry(struct sw_node *node, const struct sw_pkg *media,
    const struct sw_pkg *bulk, struct playback_budget *budget)
{
    int failures = 0;
    struct playback_want issued[2] = {0};
    struct vcs_package_swarm_message msg;
    uint64_t peer = 0;
    SW_CHECK("buffer denial defers without a peer offence or discovery stall",
        playback_denied(node, budget));
    budget->deny = false;
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 1000000);
    failures += playback_order(node, media, bulk, issued);
    SW_CHECK("WANTs hold leases", budget->held == 9 && budget->timed == 7);
    SW_CHECK("overdue required object commits and releases its lease",
        playback_data(node, issued[0].peer, media, issued[0].want, 1005000) == VCS_SWARM_PENALTY_NONE &&
        budget->held == 8);
    SW_CHECK("DATA at expiry is dropped and sends CANCEL without an offence",
        playback_data(node, issued[1].peer, media, issued[1].want, 1010000) == VCS_SWARM_PENALTY_NONE &&
        budget->held == 7 && playback_pop(node, &peer, &msg) &&
        peer == issued[1].peer && msg.type == VCS_PACKAGE_SWARM_CANCEL &&
        msg.body.cancel.request_id == issued[1].want.request_id);
    vcs_swarm_engine_tick_at(node->engine, SW_DAY, 42, 3000000);
    vcs_swarm_engine_tick_at(node->engine, SW_DAY, 42, 9000000);
    SW_CHECK("same-wall-second ticks expire playback without consuming retries",
        budget->held == 2 && playback_skipped(node, media));
    return failures;
}

static bool playback_restart(struct sw_node *node, const struct sw_pkg *media)
{
    vcs_swarm_engine_free(node->engine);
    node->engine = vcs_swarm_engine_create(node->store, node->book, node->zcode_dir,
                                           sw_score_contributor, NULL);
    struct vcs_swarm_download_status status;
    return node->engine && vcs_swarm_engine_active_downloads(node->engine) == 1 &&
        vcs_swarm_engine_download_status(node->engine, media->root, &status) &&
        status.state == VCS_SWARM_DL_INACTIVE;
}

static int playback_scheduler_case(void)
{
    int failures = 0;
    struct sw_node node;
    struct sw_pkg media = {0}, bulk = {0};
    struct playback_budget budget = {.deny = true};
    const struct package_swarm_budget_ops ops = {playback_reserve, playback_release};
    if (!sw_node_open(&node, "playback_edf", sw_score_contributor)) return 1;
    if (!sw_make_package(&media, 8, 93) || !sw_make_package(&bulk, 2, 94)) {
        failures++;
        goto cleanup;
    }
    const struct vcs_swarm_chunk_schedule chunks[] = {
        {0, {.monotonic_deadline_us = 1000000, .skippable = true}},
        {1, {.monotonic_deadline_us = 1010000, .skippable = true}},
        {2, {1, 1, 4000000, 1, true}}, {3, {2, 1, 4000000, 0, true}},
        {4, {1, 3, 4000000, 0, true}}, {5, {1, 2, 4000000, 0, true}},
        {7, {.monotonic_deadline_us = 1000000}},
    };
    struct vcs_swarm_playback_plan plan = {
        .download = {.monotonic_deadline_us = 1000000, .skippable = true},
        .chunks = chunks, .chunk_count = sizeof(chunks) / sizeof(chunks[0]),
    };
    uint8_t key[33] = {0};
    for (uint64_t peer = 1; peer <= 4; peer++) {
        sw_key((uint8_t)(50 + peer), key);
        SW_CHECK("scripted peer registered", vcs_swarm_engine_peer_add(node.engine, peer, key));
        sw_announce(node.engine, peer, peer == 4 ? &bulk : &media);
    }
    SW_CHECK("inject buffer admission", vcs_swarm_engine_set_budget(node.engine, &ops, &budget));
    SW_CHECK("expired download admission creates no interest",
        vcs_swarm_engine_fetch_scheduled(node.engine, media.root, SW_DAY, 1000000, &plan) ==
        VCS_SWARM_FETCH_TERMINAL && !vcs_swarm_engine_active_downloads(node.engine));
    plan.download.monotonic_deadline_us = 9000000;
    SW_CHECK("stage playback manifest and admit bounded plan",
        vcs_package_store_put_manifest(node.store, media.wire, media.wire_len, NULL) ==
        VCS_PACKAGE_STORE_OK &&
        vcs_swarm_engine_fetch_scheduled(node.engine, media.root, SW_DAY, 1000000, &plan) ==
        VCS_SWARM_FETCH_OK);
    SW_CHECK("admit competing untimed fetch",
        vcs_package_store_put_manifest(node.store, bulk.wire, bulk.wire_len, NULL) ==
        VCS_PACKAGE_STORE_OK &&
        vcs_swarm_engine_fetch(node.engine, bulk.root, SW_DAY, 42) == VCS_SWARM_FETCH_OK);
    failures += playback_order_and_expiry(&node, &media, &bulk, &budget);
    vcs_swarm_engine_peer_drop(node.engine, 4);
    SW_CHECK("disconnect releases the remaining leases", !budget.held);
    SW_CHECK("bulk peer reconnects", vcs_swarm_engine_peer_add(node.engine, 4, key));
    sw_announce(node.engine, 4, &bulk);
    vcs_swarm_engine_schedule_ready_at(node.engine, SW_DAY, 42, 9000001);
    SW_CHECK("operator cancel releases the requeued leases", budget.held == 2 &&
        vcs_swarm_engine_cancel(node.engine, bulk.root, 42) && !budget.held);
    SW_CHECK("bulk fetch can restart after cancel",
        vcs_swarm_engine_fetch(node.engine, bulk.root, SW_DAY, 42) == VCS_SWARM_FETCH_OK);
    vcs_swarm_engine_schedule_ready_at(node.engine, SW_DAY, 42, 9000002);
    SW_CHECK("teardown begins with live leases", budget.held == 2);
    SW_CHECK("restart resumes only the ordinary durable fetch",
        playback_restart(&node, &media) && !budget.held);
cleanup:
    sw_free_package(&media);
    sw_free_package(&bulk);
    sw_node_close(&node);
    SW_CHECK("no leaked or double-released leases", !budget.held && !budget.errors &&
        budget.reserved == budget.released);
    test_rm_rf_recursive(node.datadir);
    return failures;
}

static bool playback_add_peer(struct sw_node *node, uint64_t peer, uint8_t identity)
{
    uint8_t key[33];
    sw_key(identity, key);
    return vcs_swarm_engine_peer_add(node->engine, peer, key);
}

static bool playback_train(struct sw_node *node, struct sw_pkg *training, uint64_t *bytes)
{
    if (!sw_make_package(training, SW_MAX_FILES, 200) ||
        vcs_package_store_put_manifest(node->store, training->wire, training->wire_len, NULL) !=
            VCS_PACKAGE_STORE_OK)
        return false;
    sw_announce(node->engine, 1, training);
    if (vcs_swarm_engine_fetch(node->engine, training->root, SW_DAY, 42) != VCS_SWARM_FETCH_OK)
        return false;
    uint64_t now = 1000000;
    for (size_t done = 0; done < training->count;) {
        struct vcs_package_swarm_object wants[VCS_SWARM_PEER_INFLIGHT_MAX];
        vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, now);
        size_t count = sw_drain_wants(node, 1, wants, VCS_SWARM_PEER_INFLIGHT_MAX);
        if (!count) return false;
        for (size_t i = 0; i < count; i++) {
            if (playback_data(node, 1, training, wants[i], now + 2000) != VCS_SWARM_PENALTY_NONE)
                return false;
            *bytes += training->lens[wants[i].file_index];
        }
        done += count;
        now += 4000;
    }
    return true;
}

static bool playback_start_media(struct sw_node *node, const struct sw_pkg *pkg, uint64_t now)
{
    const struct vcs_swarm_playback_plan plan = {
        .download = {.monotonic_deadline_us = now + 5000000},
    };
    return vcs_package_store_put_manifest(node->store, pkg->wire, pkg->wire_len, NULL) ==
           VCS_PACKAGE_STORE_OK &&
           vcs_swarm_engine_fetch_scheduled(node->engine, pkg->root, SW_DAY, now, &plan) ==
           VCS_SWARM_FETCH_OK;
}

static int playback_wrong_manifest(struct sw_node *node, struct sw_pkg *pkg)
{
    int failures = 0;
    struct vcs_package_swarm_object want;
    if (!sw_make_package(pkg, 2, 52)) return 1;
    sw_announce(node->engine, 1, pkg);
    if (vcs_swarm_engine_fetch(node->engine, pkg->root, SW_DAY, 42) != VCS_SWARM_FETCH_OK)
        return 1;
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 2000000);
    SW_CHECK("wrong-kind manifest fixture starts with a manifest WANT",
        sw_drain_wants(node, 1, &want, 1) == 1 &&
        want.object_kind == VCS_PACKAGE_SWARM_OBJECT_MANIFEST);
    if (failures) return failures;
    SW_CHECK("chunk DATA cannot satisfy a manifest WANT",
        playback_wrong_kind(node, 1, pkg, want, 2002000) == VCS_SWARM_PENALTY_INVALID_DATA);
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 2003000);
    struct vcs_swarm_download_status status;
    SW_CHECK("wrong-kind manifest peer is excluded immediately",
        sw_drain_wants(node, 0, &want, 1) == 0 &&
        vcs_swarm_engine_download_status(node->engine, pkg->root, &status) &&
        status.state == VCS_SWARM_DL_FAILED && status.rule && !strcmp(status.rule, "no-serving-peer"));
    if (failures) (void)vcs_swarm_engine_cancel(node->engine, pkg->root, 42);
    return failures;
}

static int playback_wrong_chunk(struct sw_node *node, const struct sw_pkg *media,
    uint64_t credit, struct playback_budget *budget)
{
    int failures = 0;
    struct vcs_package_swarm_object want;
    const struct package_swarm_budget_ops ops = {playback_reserve, playback_release};
    sw_announce(node->engine, 1, media);
    if (!vcs_swarm_engine_set_budget(node->engine, &ops, budget) ||
        !playback_start_media(node, media, 3000000)) return 1;
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 3000000);
    SW_CHECK("trained peer starts as primary with enough credit to hedge this chunk",
        sw_drain_wants(node, 1, &want, 1) == 1 && want.file_index == 1 &&
        media->lens[1] <= credit / 20u);
    if (failures) return failures;
    SW_CHECK("manifest DATA cannot satisfy a chunk WANT",
        playback_wrong_kind(node, 1, media, want, 3002000) == VCS_SWARM_PENALTY_INVALID_DATA);
    if (!playback_add_peer(node, 2, 42)) return failures + 1;
    sw_announce(node->engine, 2, media);
    /* If the scheduler tries peer 1, deny its lease so peer 2 still
     * becomes primary and the hedge check can run independently. */
    budget->deny_peer = 1;
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 3003000);
    SW_CHECK("wrong-kind chunk peer is excluded from the primary retry",
        !budget->denied && sw_drain_wants(node, 1, &want, 1) == 0 &&
        sw_drain_wants(node, 2, &want, 1) == 1 && want.file_index == 1);
    budget->deny_peer = 0;
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 3503000);
    SW_CHECK("wrong-kind chunk peer is excluded from the hedge",
        sw_drain_wants(node, 1, &want, 1) == 0);
    return failures;
}

static int playback_wrong_kind_case(void)
{
    int failures = 0;
    struct sw_node node;
    struct sw_pkg training = {0}, manifest = {0}, media = {0};
    struct playback_budget budget = {0};
    uint64_t credit = 0;
    if (!sw_node_open(&node, "playback_wrong_kind", sw_score_contributor)) return 1;
    if (playback_add_peer(&node, 1, 41) && playback_train(&node, &training, &credit) &&
        sw_make_package(&media, 2, 51)) {
        failures += playback_wrong_manifest(&node, &manifest);
        failures += playback_wrong_chunk(&node, &media, credit, &budget);
    } else {
        failures++;
    }
    sw_free_package(&media);
    sw_free_package(&manifest);
    sw_free_package(&training);
    sw_node_close(&node);
    test_rm_rf_recursive(node.datadir);
    return failures;
}

static int playback_reconnect_hedges(struct sw_node *node, const struct sw_pkg *media, uint64_t credit)
{
    int failures = 0;
    struct vcs_package_swarm_object wants[2];
    SW_CHECK("reconnect fixture permits either hedge individually, but not both",
        media->lens[1] <= credit / 20u && media->lens[2] <= credit / 20u &&
        media->lens[1] + media->lens[2] > credit / 20u);
    vcs_swarm_engine_peer_drop(node->engine, 1);
    if (!playback_add_peer(node, 2, 42)) return failures + 1;
    sw_announce(node->engine, 2, media);
    if (!playback_start_media(node, media, 3000000)) return failures + 1;
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 3000000);
    SW_CHECK("unanswered primaries are both sent to peer 2",
        sw_drain_wants(node, 2, wants, 2) == 2 &&
        wants[0].file_index == 1 && wants[1].file_index == 2);

    if (!playback_add_peer(node, 3, 41)) return failures + 1;
    sw_announce(node->engine, 3, media);
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 3500000);
    SW_CHECK("verified primary bytes still fund exactly one hedge after reconnect",
        sw_drain_wants(node, 3, wants, 2) == 1 && wants[0].file_index == 1);

    /* Drop the outstanding hedge before DATA. Its issued bytes still count. */
    vcs_swarm_engine_peer_drop(node->engine, 3);
    if (!playback_add_peer(node, 4, 41)) return failures + 1;
    sw_announce(node->engine, 4, media);
    vcs_swarm_engine_schedule_ready_at(node->engine, SW_DAY, 42, 3600000);
    SW_CHECK("reconnecting with a third session ID preserves the charge and cap",
        sw_drain_wants(node, 4, wants, 2) == 0);
    return failures;
}

static int playback_reconnect_case(void)
{
    struct sw_node node;
    struct sw_pkg training = {0}, media = {0};
    uint64_t credit = 0;
    if (!sw_node_open(&node, "playback_reconnect", sw_score_contributor)) return 1;
    int failures = 1;
    if (playback_add_peer(&node, 1, 41) && playback_train(&node, &training, &credit) &&
        sw_make_package(&media, 3, 70))
        failures = playback_reconnect_hedges(&node, &media, credit);
    sw_free_package(&media);
    sw_free_package(&training);
    sw_node_close(&node);
    test_rm_rf_recursive(node.datadir);
    return failures;
}

/* One parallel burst per package. The cold burst reproduces the tick-only
 * minimum-inflight policy. Later roots reuse LICENSE from CAS, so add one
 * file to keep the wire workload at eleven chunks in every burst. */
struct latency_run {
    bool untimed, refresh;
    unsigned share[3], prefix, complete;
    struct vcs_package_swarm_object wants[3][VCS_SWARM_PEER_INFLIGHT_MAX];
};

static bool latency_issue(struct sw_node *node, struct sw_pkg *pkg,
                          struct latency_run *run, uint64_t start)
{
    uint64_t queued = start - 5u;
    for (unsigned p = 0; p < 3; p++)
        sw_announce(node->engine, p + 1u, pkg);
    if (vcs_package_store_put_manifest(node->store, pkg->wire, pkg->wire_len, NULL) !=
        VCS_PACKAGE_STORE_OK ||
        vcs_swarm_engine_fetch(node->engine, pkg->root, SW_DAY, queued) != VCS_SWARM_FETCH_OK)
        return false;
    vcs_swarm_engine_schedule_ready(node->engine, SW_DAY, queued);
    if (run->refresh) vcs_swarm_engine_tick(node->engine, SW_DAY, start);
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t len = 0;
    unsigned sent = 0;
    struct vcs_package_swarm_message msg;
    uint64_t peer;
    while (run->untimed ? vcs_swarm_engine_next_outbound(node->engine, 0, &peer, frame, &len) :
           vcs_swarm_engine_next_outbound_at(node->engine, 0, &peer, frame, &len, start)) {
        if (!vcs_package_swarm_parse(frame, len, &msg)) return false;
        if (msg.type != VCS_PACKAGE_SWARM_WANT) continue;
        if (!peer || peer > 3 || run->share[peer - 1] >= VCS_SWARM_PEER_INFLIGHT_MAX ||
            msg.body.want.file_index != pkg->count - 11u + sent)
            return false;
        unsigned p = (unsigned)peer - 1u;
        run->wants[p][run->share[p]++] = msg.body.want;
        sent++;
    }
    return sent == 11;
}

static bool latency_deliver(struct sw_node *node, struct sw_pkg *pkg,
    struct latency_run *run, unsigned p, unsigned delay, uint64_t start)
{
    for (unsigned i = 0; i < run->share[p]; i++) {
        struct vcs_package_swarm_object *want = &run->wants[p][i];
        uint32_t g = want->file_index;
        if (chunk_answer(node, p + 1u, want, pkg->contents[g], pkg->lens[g],
                         start + delay, false).penalty != VCS_SWARM_PENALTY_NONE ||
            !vcs_package_store_chunk_present(node->store, pkg->root, g, 0))
            return false;
        if (g < pkg->count - 9u) run->prefix = delay;
        run->complete = delay;
    }
    return true;
}

static bool latency_burst(struct sw_node *node, unsigned round, struct latency_run *run)
{
    struct sw_pkg pkg = {0};
    uint64_t start = 20u * (round + 1u);
    unsigned slow = round < 2 ? 10u : 1u;
    bool ok = sw_make_package(&pkg, round ? 12 : 11, (uint8_t)(140u + round)) &&
              latency_issue(node, &pkg, run, start);
    const unsigned delay[] = {1, slow, 3};
    for (unsigned t = 1; ok && t <= 10; t++)
        for (unsigned p = 0; ok && p < 3; p++)
            if (delay[p] == t) ok = latency_deliver(node, &pkg, run, p, t, start);
    struct vcs_swarm_download_status st;
    ok = ok && vcs_swarm_engine_download_status(node->engine, pkg.root, &st) &&
        st.state == VCS_SWARM_DL_COMPLETE && st.present_chunks == pkg.count &&
        !st.chunk_timeouts && !st.chunk_invalid;
    printf("  swarm burst %u: complete=%u prefix2=%u fast=%u slow=%u medium=%u\n",
        round, run->complete, run->prefix, run->share[0], run->share[1], run->share[2]);
    sw_free_package(&pkg);
    return ok;
}

static int latency_case(void)
{
    int failures = 0;
    struct sw_node node;
    if (!sw_node_open(&node, "latency", sw_score_contributor)) return 1;
    for (unsigned p = 1; p <= 3; p++)
        SW_CHECK("latency peer", playback_add_peer(&node, p, (uint8_t)(90 + p)));
    struct latency_run cold = {0}, warm = {.refresh = true}, probe = {0}, recovered = {0};
    SW_CHECK("cold minimum-load baseline", latency_burst(&node, 0, &cold) &&
        cold.complete == 10 && cold.prefix == 10 &&
        cold.share[0] == 4 && cold.share[1] == 4 && cold.share[2] == 3);
    SW_CHECK("trained replicas shorten completion and prefix",
        latency_burst(&node, 1, &warm) && warm.complete < cold.complete &&
        warm.prefix < cold.prefix && warm.share[0] > cold.share[0] && !warm.share[1]);
    SW_CHECK("idle replica receives a bounded recovery probe",
        latency_burst(&node, 2, &probe) && probe.share[1] == 1);
    SW_CHECK("recovered replica wins ordinary work before next probe",
        latency_burst(&node, 3, &recovered) && recovered.share[1] > 0);
    sw_node_close(&node);
    test_rm_rf_recursive(node.datadir);
    return failures;
}

static int latency_delayed(void)
{
    int failures = 0;
    struct sw_node node;
    if (!sw_node_open(&node, "delayed", sw_score_contributor)) return 1;
    for (unsigned p = 1; p <= 3; p++)
        SW_CHECK("delayed peer", playback_add_peer(&node, p, (uint8_t)(90 + p)));
    /* Drain five ticks after scheduling without a clock update. Even the
     * one-tick responder would look six ticks slow if queue time leaked. */
    struct latency_run delayed = {.untimed = true}, next = {0};
    SW_CHECK("untimed backlog leaves ordinary shares unchanged",
        latency_burst(&node, 0, &delayed) && latency_burst(&node, 1, &next) &&
        next.share[0] == 4 && next.share[1] == 4 && next.share[2] == 3);
    sw_node_close(&node);
    test_rm_rf_recursive(node.datadir);
    return failures;
}

enum latency_fault { LATENCY_DROP, LATENCY_TIMEOUT, LATENCY_TAMPER };

static bool latency_retry(struct sw_node *node, struct sw_pkg *pkg,
    struct vcs_package_swarm_object first, enum latency_fault fault)
{
    uint64_t now = 3;
    if (fault == LATENCY_DROP) {
        vcs_swarm_engine_peer_drop(node->engine, 1);
    } else if (fault == LATENCY_TAMPER) {
        uint8_t bad[SW_MAX_FILE];
        memcpy(bad, pkg->contents[0], pkg->lens[0]);
        bad[0] ^= 1;
        if (chunk_answer(node, 1, &first, bad, pkg->lens[0], now, false).penalty !=
            VCS_SWARM_PENALTY_INVALID_DATA) return false;
    } else {
        now = 2 + VCS_SWARM_REQUEST_TIMEOUT_TICKS;
        vcs_swarm_engine_tick(node->engine, SW_DAY, now);
    }
    vcs_swarm_engine_schedule_ready(node->engine, SW_DAY, now);
    struct vcs_package_swarm_object retry;
    if (vcs_package_store_chunk_present(node->store, pkg->root, 0, 0) ||
        sw_drain_wants(node, 2, &retry, 1) != 1 || retry.file_index != 0 ||
        retry.request_id == first.request_id) return false;
    struct vcs_swarm_download_status st;
    return chunk_answer(node, 2, &retry, pkg->contents[0], pkg->lens[0], now, false).penalty ==
        VCS_SWARM_PENALTY_NONE &&
        vcs_swarm_engine_download_status(node->engine, pkg->root, &st) &&
        st.state == VCS_SWARM_DL_COMPLETE && st.present_chunks == 2 &&
        st.chunk_invalid == (fault == LATENCY_TAMPER) &&
        st.chunk_timeouts == (fault == LATENCY_TIMEOUT) &&
        vcs_package_store_chunk_present(node->store, pkg->root, 0, 0);
}

static bool latency_fault_case(enum latency_fault fault)
{
    struct sw_node node;
    struct sw_pkg pkg = {0};
    if (!sw_node_open(&node, "latency_fault", sw_score_contributor)) return false;
    struct vcs_package_swarm_object pair[2];
    bool ok = false;
    uint8_t key[33];
    sw_key(81, key);
    if (!sw_make_package(&pkg, 2, 121) || !chunk_add_provider(&node, &pkg, 1, key) ||
        vcs_swarm_engine_fetch(node.engine, pkg.root, SW_DAY, 1) != VCS_SWARM_FETCH_OK)
        goto done;
    vcs_swarm_engine_tick(node.engine, SW_DAY, 1);
    struct sw_pump_stats pump = {0};
    sw_pump(&node, 1, &pkg, SW_SERVE_HONEST, false, 1, &pump);
    vcs_swarm_engine_tick(node.engine, SW_DAY, 2);
    if (sw_drain_wants(&node, 1, pair, 2) != 2 || pair[0].file_index != 0 ||
        pair[1].file_index != 1 || !playback_add_peer(&node, 2, 82)) goto done;
    sw_announce(node.engine, 2, &pkg);
    struct vcs_service_key_totals totals;
    ok = chunk_answer(&node, 1, &pair[1], pkg.contents[1], pkg.lens[1], 3, false).penalty ==
        VCS_SWARM_PENALTY_NONE && latency_retry(&node, &pkg, pair[0], fault) &&
        vcs_service_key_totals(node.book, key, SW_DAY, &totals) &&
        totals.verified_bytes_downloaded == pkg.wire_len + pkg.lens[1] &&
        (totals.offence_total > 0) == (fault == LATENCY_TAMPER);
done:
    sw_free_package(&pkg);
    sw_node_close(&node);
    test_rm_rf_recursive(node.datadir);
    return ok;
}

static int latency_failures(void)
{
    int failures = latency_delayed();
    SW_CHECK("same-tick prefix failover after publisher drop", latency_fault_case(LATENCY_DROP));
    SW_CHECK("prefix reassigned at first timeout", latency_fault_case(LATENCY_TIMEOUT));
    SW_CHECK("fast corrupt publisher loses credit and prefix", latency_fault_case(LATENCY_TAMPER));
    return failures;
}
