/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * Live peer reachability cases for the storage_housekeeping group, included
 * after test_asset_health_cases.h (whose avh_* audit helpers they reuse) and
 * so after test_asset_swarm_cases.h (whose sw_test_* seeder thread one case
 * starts). ops.storage.assets.health runs with probe_peers=true against:
 *   - the real seeder over the fixture's own vault, on an ephemeral loopback
 *     port, answering at once with its live inventory,
 *   - a loopback port that was bound and released, so a connect is refused,
 *   - a deliberate slowpoke answering a well-formed pong only after a fixed
 *     wait, and
 *   - receipts naming no usable endpoint (absent, empty, too long), which
 *     must never be probed.
 * Every verdict is read from the audit's own reply; no case measures a clock
 * itself, so a loaded host changes no verdict here.
 */

#ifndef ZCL_TEST_ASSET_PROBE_CASES_H
#define ZCL_TEST_ASSET_PROBE_CASES_H

#include "base/serialize_le.h"
#include "command/ops_storage_assets_swarm.h"
#include "platform/time_compat.h"

#include <inttypes.h>
#include <pthread.h>
#include <string.h>

/* Fixed by the slowpoke before it answers: comfortably over the audit's
 * 500 ms warning line and well inside the swarm's own 5 s deadline. */
#define AVP_SLOW_DELAY_MS 700
#define AVP_ENDPOINT_CAP 64

struct avp_slow_seed {
    platform_socket_t listener;
    pthread_t thread;
    uint16_t port;
    bool started, passed;
};

struct avp_fixture {
    struct sw_test_seed live; /* the real seeder over the fixture vault */
    struct avp_slow_seed slow;
    char live_ep[AVP_ENDPOINT_CAP], dead_ep[AVP_ENDPOINT_CAP];
    char slow_ep[AVP_ENDPOINT_CAP];
};

/* ── receipt and input helpers ────────────────────────────────── */

/* A loopback endpoint as a peer receipt names it. */
static void avp_endpoint(char out[AVP_ENDPOINT_CAP], uint16_t port)
{
    snprintf(out, AVP_ENDPOINT_CAP, "127.0.0.1:%u", (unsigned)port);
}

/* A hand-placed receipt holding the local root under a fresh timestamp.
 * `endpoint` is written as the receipt's endpoint field; NULL omits it, as
 * record-peer does for a holder that named none. */
static bool avp_place_peer(const struct avh_fixture *fx, const char *peer,
                           const char *root, const char *endpoint)
{
    char path[512], text[1024], field[384] = "";
    if (endpoint)
        snprintf(field, sizeof(field), ",\"endpoint\":\"%s\"", endpoint);
    snprintf(path, sizeof(path), "%s/peers/%s.json", fx->vault, peer);
    snprintf(text, sizeof(text),
             "{\"schema\":\"z23.asset_vault.peer.v1\",\"peer\":\"%s\","
             "\"host\":\"%s.example\",\"updated_at\":%" PRId64 "%s,"
             "\"collections\":[{\"collection\":\"" AVH_COLLECTION
             "\",\"merkle_root\":\"%s\",\"file_count\":3,"
             "\"total_bytes\":46}]}",
             peer, peer, avh_now(), field, root);
    return avh_text(path, text);
}

/* The probe audit over the fixture vault. `replicas` replaces min_replicas
 * when positive; otherwise the leaf's default of two stays in force. */
static bool avp_probe(const struct avh_fixture *fx, int64_t replicas,
                      struct json_value *doc)
{
    struct json_value in;
    bool ran;
    avh_floors_input(&in);
    (void)json_push_kv_bool(&in, "probe_peers", true);
    if (replicas > 0)
        avh_int(&in, "min_replicas", replicas);
    json_init(doc);
    ran = avh_health(fx, &in, doc);
    json_free(&in);
    return ran;
}

/* The same audit without the probe flag. */
static bool avp_unprobed_run(const struct avh_fixture *fx,
                             struct json_value *doc)
{
    struct json_value in;
    bool ran;
    avh_floors_input(&in);
    json_init(doc);
    ran = avh_health(fx, &in, doc);
    json_free(&in);
    return ran;
}

/* ── reply predicates ─────────────────────────────────────────── */

static const struct json_value *avp_row(const struct json_value *doc,
                                        const char *peer)
{
    const struct json_value *probes = json_get(avh_data(doc), "peer_probes");
    for (size_t i = 0; i < json_size(probes); i++) {
        const struct json_value *row = json_at(probes, i);
        if (strcmp(json_get_str(json_get(row, "peer")), peer) == 0)
            return row;
    }
    return NULL;
}

static int avp_probe_count(const struct json_value *doc)
{
    const struct json_value *probes = json_get(avh_data(doc), "peer_probes");
    return probes && probes->type == JSON_ARR ? (int)json_size(probes) : -1;
}

/* The probe row for `peer` names `endpoint` and answers `reachable`. */
static bool avp_row_is(const struct json_value *doc, const char *peer,
                       const char *endpoint, bool reachable)
{
    const struct json_value *row = avp_row(doc, peer);
    return row && strcmp(json_get_str(json_get(row, "endpoint")), endpoint) == 0 &&
           json_get_bool(json_get(row, "reachable")) == reachable;
}

/* An answering holder's measurements are present: a timed round trip and
 * the live inventory it reported. */
static bool avp_row_live(const struct json_value *doc, const char *peer,
                         int64_t collections, int64_t blobs)
{
    const struct json_value *row = avp_row(doc, peer);
    const struct json_value *rtt = row ? json_get(row, "rtt_ms") : NULL;
    return row && rtt && rtt->type == JSON_INT && json_get_int(rtt) >= 0 &&
           json_get_int(json_get(row, "collections")) == collections &&
           json_get_int(json_get(row, "blobs")) == blobs;
}

/* A silent holder's measurements are null: unmeasured, never zero. */
static bool avp_row_dead(const struct json_value *doc, const char *peer)
{
    const struct json_value *row = avp_row(doc, peer);
    return row && json_is_null(json_get(row, "rtt_ms")) &&
           json_is_null(json_get(row, "collections")) &&
           json_is_null(json_get(row, "blobs"));
}

/* ── the slowpoke ─────────────────────────────────────────────── */

/* Exactly `len` bytes over a blocking socket, in either direction. */
static bool avp_transfer(platform_socket_t fd, bool sending, uint8_t *buf,
                         size_t len)
{
    size_t pos = 0;
    enum av_sw_result result;
    do {
        result = sending ? av_sw_send(fd, buf, len, &pos)
                         : av_sw_recv(fd, buf, len, &pos);
    } while (result == AV_SW_PENDING);
    return result == AV_SW_DONE;
}

/* True once a client has connected, or false after a generous wait that no
 * passing case ever needs. */
static bool avp_wait_client(platform_socket_t listener)
{
    platform_socket_pollfd fd = { .fd = listener,
                                  .events = PLATFORM_SOCKET_POLL_READ };
    return av_sw_poll(&fd, 1, 15000) > 0 &&
           (fd.revents & PLATFORM_SOCKET_POLL_READ) != 0;
}

/* Reads the ping, waits, then answers a well-formed pong that claims three
 * collections and nine blobs, so the audit reports what the holder said. */
static bool avp_slow_answer(platform_socket_t client)
{
    uint8_t request[AV_SW_HEADER], reply[AV_SW_HEADER + AV_SW_PONG];
    if (!avp_transfer(client, false, request, sizeof(request)))
        return false;
    platform_sleep_ms(AVP_SLOW_DELAY_MS);
    av_sw_header_write(reply, AV_SW_REPLY | AV_SW_PING, AV_SW_PONG);
    zcl_write_u32_le(reply + AV_SW_HEADER, 3);
    zcl_write_u32_le(reply + AV_SW_HEADER + 4, 9);
    zcl_write_u32_le(reply + AV_SW_HEADER + 8, AV_SW_VERSION);
    return avp_transfer(client, true, reply, sizeof(reply));
}

static void *avp_slow_serve(void *arg)
{
    struct avp_slow_seed *seed = arg;
    struct sockaddr_storage addr;
    size_t size = sizeof(addr);
    platform_socket_t client = PLATFORM_SOCKET_INVALID;
    bool ok = avp_wait_client(seed->listener);
    if (ok)
        client = platform_socket_accept(seed->listener, (struct sockaddr *)&addr,
                                        &size);
    ok = ok && client != PLATFORM_SOCKET_INVALID &&
         platform_socket_set_nonblocking(client, false) &&
         avp_slow_answer(client);
    av_sw_close(&client);
    av_sw_close(&seed->listener);
    seed->passed = ok;
    return NULL;
}

static bool avp_slow_start(struct avp_slow_seed *seed)
{
    uint16_t port = 0;
    seed->listener = av_sw_listen("127.0.0.1", &port);
    if (seed->listener == PLATFORM_SOCKET_INVALID)
        return false;
    seed->port = port;
    seed->started =
        pthread_create(&seed->thread, NULL, avp_slow_serve, seed) == 0;
    if (!seed->started)
        av_sw_close(&seed->listener);
    return seed->started;
}

static bool avp_slow_join(struct avp_slow_seed *seed)
{
    return seed->started && pthread_join(seed->thread, NULL) == 0 &&
           seed->passed;
}

/* ── fixtures ─────────────────────────────────────────────────── */

/* Starts the real seeder over the fixture vault and reserves one loopback
 * port that is released at once, so a connect to it is refused immediately.
 * The reservation is held while the seeder binds, so the two never share. */
static bool avp_start(struct avp_fixture *pf, const struct avh_fixture *fx)
{
    uint16_t port = 0;
    platform_socket_t reserved = av_sw_listen("127.0.0.1", &port);
    bool ok = reserved != PLATFORM_SOCKET_INVALID;
    if (ok)
        ok = sw_test_start(&pf->live, fx->vault, fx->root, "probe-port", 0);
    av_sw_close(&reserved);
    if (!ok)
        return false;
    avp_endpoint(pf->live_ep, pf->live.port);
    avp_endpoint(pf->dead_ep, port);
    return true;
}

/* The mixed fleet: one holder behind the live seeder, one behind the closed
 * port, and three whose receipts name no usable endpoint (absent, empty and
 * too long). All five hold the local root under fresh timestamps. */
static bool avp_place_mixed(struct avh_fixture *fx, const struct avp_fixture *pf)
{
    char too_long[320];
    memset(too_long, 'a', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = '\0';
    return avh_clear_peers(fx) && avh_clear_telemetry(fx) &&
           avp_place_peer(fx, "peer-dead", fx->root_hex, pf->dead_ep) &&
           avp_place_peer(fx, "peer-empty", fx->root_hex, "") &&
           avp_place_peer(fx, "peer-live", fx->root_hex, pf->live_ep) &&
           avp_place_peer(fx, "peer-noend", fx->root_hex, NULL) &&
           avp_place_peer(fx, "peer-toolong", fx->root_hex, too_long);
}

/* One endpoint, behind the closed port, beside a receipt with none. */
static bool avp_place_dead_only(struct avh_fixture *fx,
                                const struct avp_fixture *pf)
{
    return avh_clear_peers(fx) &&
           avp_place_peer(fx, "peer-dead", fx->root_hex, pf->dead_ep) &&
           avp_place_peer(fx, "peer-noend", fx->root_hex, NULL);
}

/* ── verdicts ─────────────────────────────────────────────────── */

/* Two endpoints probed, one answering: the fleet is down to a single
 * reachable holder, critical under the default two-copy floor. The three
 * receipts without a usable endpoint are left alone. */
static bool avp_mixed_critical(const struct json_value *doc,
                               const struct avp_fixture *pf)
{
    return avh_ran_status(true, doc, "critical") && avp_probe_count(doc) == 2 &&
           avp_row_is(doc, "peer-dead", pf->dead_ep, false) &&
           avp_row_dead(doc, "peer-dead") &&
           avp_row_is(doc, "peer-live", pf->live_ep, true) &&
           avp_row_live(doc, "peer-live", 1, 2) &&
           avh_issue_is(doc, "ASSET_PEER_UNREACHABLE", "critical", NULL,
                        "peer-dead") &&
           avh_text_has(avh_issue(doc, "ASSET_PEER_UNREACHABLE"), "message",
                        "1 of 2") &&
           avh_text_has(avh_issue(doc, "ASSET_PEER_UNREACHABLE"), "remedy",
                        "ops.storage.assets.serve") &&
           avh_no_issue(doc, "ASSET_PEER_HIGH_LATENCY") &&
           avh_counts_are(doc, "critical_count", 1, "warning_count", 0,
                          "issue_count", 1, "peer_count", 5, AVH_END);
}

/* The same silent holder under a one-copy floor is only a warning. */
static bool avp_mixed_warning(const struct json_value *doc)
{
    return avh_ran_status(true, doc, "degraded") &&
           avh_issue_is(doc, "ASSET_PEER_UNREACHABLE", "warning", NULL,
                        "peer-dead") &&
           avh_counts_are(doc, "critical_count", 0, "warning_count", 1,
                          AVH_END);
}

/* One probed endpoint leaves no fleet to lose: a warning, never critical. */
static bool avp_single_warning(const struct json_value *doc,
                               const struct avp_fixture *pf)
{
    return avh_ran_status(true, doc, "degraded") && avp_probe_count(doc) == 1 &&
           avp_row_is(doc, "peer-dead", pf->dead_ep, false) &&
           avh_issue_is(doc, "ASSET_PEER_UNREACHABLE", "warning", NULL,
                        "peer-dead") &&
           avh_counts_are(doc, "critical_count", 0, "warning_count", 1,
                          AVH_END);
}

/* Without the flag the reply still carries peer_probes, as an empty array,
 * and the silent holder raises nothing: nothing was asked of it. */
static bool avp_unprobed(const struct json_value *doc)
{
    return avh_ran_status(true, doc, "healthy") && avp_probe_count(doc) == 0 &&
           avh_no_issue(doc, "ASSET_PEER_UNREACHABLE");
}

/* A fleet that answers in full audits healthy, with nothing else raised. */
static bool avp_all_reachable(const struct json_value *doc,
                              const struct avp_fixture *pf)
{
    return avh_ran_status(true, doc, "healthy") && avp_probe_count(doc) == 1 &&
           avp_row_live(doc, "peer-live", 1, 2) &&
           strcmp(json_get_str(json_get(avp_row(doc, "peer-live"), "endpoint")),
                  pf->live_ep) == 0 &&
           avh_no_issue(doc, "ASSET_PEER_HIGH_LATENCY") &&
           avh_counts_are(doc, "issue_count", 0, AVH_END);
}

/* The slowpoke answers, so it is reachable, and its round trip is reported
 * as the audit measured it: over the warning line, with its own inventory. */
static bool avp_slow_flagged(const struct json_value *doc,
                             const struct avp_fixture *pf)
{
    const struct json_value *row = avp_row(doc, "peer-slow");
    const struct json_value *issue = avh_issue(doc, "ASSET_PEER_HIGH_LATENCY");
    return avh_ran_status(true, doc, "degraded") && avp_probe_count(doc) == 1 &&
           avp_row_is(doc, "peer-slow", pf->slow_ep, true) &&
           json_get_int(json_get(row, "rtt_ms")) >= AVP_SLOW_DELAY_MS &&
           avp_row_live(doc, "peer-slow", 3, 9) &&
           avh_issue_is(doc, "ASSET_PEER_HIGH_LATENCY", "warning", NULL,
                        "peer-slow") &&
           avh_text_has(issue, "remedy", "fastest") &&
           avh_no_issue(doc, "ASSET_PEER_UNREACHABLE") &&
           avh_counts_are(doc, "warning_count", 1, "critical_count", 0,
                          AVH_END);
}

/* ── cases ══════════════════════════════════════════════════════ */

static int avp_slow_case(struct avh_fixture *fx, struct avp_fixture *pf)
{
    struct json_value doc;
    int failures = 0;
    SHK_CHECK("probe: fixture starts a holder that answers only after a delay",
              avp_slow_start(&pf->slow));
    if (!pf->slow.started)
        return failures;
    avp_endpoint(pf->slow_ep, pf->slow.port);
    SHK_CHECK("probe: fixture leaves the slow holder as the only endpoint",
              avh_clear_peers(fx) &&
              avp_place_peer(fx, "peer-noend", fx->root_hex, NULL) &&
              avp_place_peer(fx, "peer-slow", fx->root_hex, pf->slow_ep));
    json_init(&doc);
    AVH_CHECK("probe: a reachable holder over the latency line is a warning",
              avp_probe(fx, 0, &doc) && avp_slow_flagged(&doc, pf), &doc);
    json_free(&doc);
    SHK_CHECK("probe: the slow holder answered exactly one ping",
              avp_slow_join(&pf->slow));
    return failures;
}

/* The flag is boolean: an integer in its place is refused, naming the key. */
static int avp_bad_flag_case(const struct avh_fixture *fx)
{
    struct json_value in, doc;
    bool ran;
    int failures = 0;
    avh_floors_input(&in);
    avh_int(&in, "probe_peers", 1);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("probe: a non-boolean probe_peers is refused naming the flag",
              ran && avh_refused(&doc, "probe_peers"), &doc);
    json_free(&in);
    json_free(&doc);
    return failures;
}

static int avp_cases(struct avh_fixture *fx, struct avp_fixture *pf)
{
    struct json_value doc;
    int failures = 0;
    SHK_CHECK("probe: fixture places a mixed fleet of five receipts",
              avp_place_mixed(fx, pf));
    json_init(&doc);
    AVH_CHECK("probe: two endpoints are probed and the silent holder is critical",
              avp_probe(fx, 0, &doc) && avp_mixed_critical(&doc, pf), &doc);
    json_free(&doc);
    json_init(&doc);
    AVH_CHECK("probe: min_replicas=1 lowers the silent holder to a warning",
              avp_probe(fx, 1, &doc) && avp_mixed_warning(&doc), &doc);
    json_free(&doc);

    SHK_CHECK("probe: fixture leaves one endpoint, behind the closed port",
              avp_place_dead_only(fx, pf));
    json_init(&doc);
    AVH_CHECK("probe: one probed endpoint is a warning, never critical",
              avp_probe(fx, 0, &doc) && avp_single_warning(&doc, pf), &doc);
    json_free(&doc);
    json_init(&doc);
    AVH_CHECK("probe: without probe_peers nothing is probed and the vault is healthy",
              avp_unprobed_run(fx, &doc) && avp_unprobed(&doc), &doc);
    json_free(&doc);

    SHK_CHECK("probe: fixture keeps only the reachable holder",
              avh_clear_peers(fx) &&
              avp_place_peer(fx, "peer-noend", fx->root_hex, NULL) &&
              avp_place_peer(fx, "peer-live", fx->root_hex, pf->live_ep));
    json_init(&doc);
    AVH_CHECK("probe: a fleet that answers in full audits healthy",
              avp_probe(fx, 0, &doc) && avp_all_reachable(&doc, pf), &doc);
    json_free(&doc);

    failures += avp_slow_case(fx, pf);
    failures += avp_bad_flag_case(fx);
    return failures;
}

/* ══ entry point ════════════════════════════════════════════════ */

/* A fresh ingested vault under a stand-in HOME, one live seeder over it,
 * then every probe case; the seeder is joined before its vault disappears. */
static int shk_case_asset_probe(void)
{
    struct avh_fixture fx;
    struct avp_fixture pf;
    struct fixture_env home;
    bool saved, installed;
    int failures = 0;
    memset(&fx, 0, sizeof(fx));
    memset(&pf, 0, sizeof(pf));
    SHK_CHECK("set up asset probe fixture", avh_fixture_build(&fx));
    saved = fixture_env_save(&home, "HOME");
    installed = saved && platform_environment_set("HOME", fx.root, 1) == 0;
    SHK_CHECK("asset probe: stand-in HOME installed", installed);
    if (!installed) {
        SHK_CHECK("remove asset probe fixture", test_rm_rf_recursive(fx.root) == 0);
        return failures;
    }
    if (avh_ingest(&fx) && avp_start(&pf, &fx))
        failures += avp_cases(&fx, &pf);
    else
        SHK_CHECK("asset probe: ingest the fixture and start its seeder", false);
    if (pf.live.started)
        SHK_CHECK("probe: the seeder over the fixture vault exits cleanly",
                  sw_test_join(&pf.live));
    SHK_CHECK("asset probe: stand-in HOME restored", fixture_env_restore(&home));
    SHK_CHECK("remove asset probe fixture", test_rm_rf_recursive(fx.root) == 0);
    return failures;
}

#endif /* ZCL_TEST_ASSET_PROBE_CASES_H */
