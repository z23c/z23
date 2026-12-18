/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: loopback mesh stream tests for the "c23cc" distributed C23
 * compile service (capability gate, refusals, and real confined TU parity). */

#include "test/test_core.h"

#include "../../../engine/composition/src/mesh_distcc_internal.h"
#include "config/boot_internal.h"
#include "config/mesh_distcc.h"
#include "config/mesh_relay.h"
#include "config/mesh_stream.h"
#include "config/runtime.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "chain/chainparams.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "platform/host_admit.h"
#include "sha3/sha3.h"
#include "util/spawn.h"
#include "util/thread_registry.h"
#include "vcs/dist_compile_wire.h"

#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

struct distcc_loop_env {
    struct mesh_term_fixture f;
    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a;
    struct p2p_node *b;
    struct p2p_node *nodes[2];
    struct send_segment *a_queue;
    struct send_segment *b_queue;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    uint8_t shell_only_pub[32];
    bool open;
};

static bool distcc_loop_pair_relay(struct mesh_term_fixture *f,
                                  struct db_mesh_pairing responder, uint64_t tunnel)
{
    if (!mesh_term_pair_row(f, &f->term_peer, tunnel,
                            INT64_C(1), INT64_C(4102444800)))
        return false;
    /* Both loopback legs share this DB. The raw outbound DELIVER leg
     * also needs live TUNNEL authority when the relay tick rechecks it. */
    responder.auth_mode = MESH_PAIR_AUTH_ZID_CHAIN;
    responder.capability_mask = tunnel;
    memcpy(responder.peer_noise_pubkey, f->resp_noise_pub, 32);
    return mesh_pairing_id_derive(responder.network_genesis,
                                  responder.peer_master_pubkey,
                                  responder.peer_noise_pubkey,
                                  responder.pairing_id) &&
           db_mesh_pairing_insert(&f->ndb, &responder);
}

static bool distcc_loop_open(struct distcc_loop_env *e, const char *dir,
                              bool relay)
{
    memset(e, 0, sizeof(*e));
    if (!mesh_term_fixture_open(&e->f, dir))
        return false;
    e->open = true;
    zcl_mutex_init(&e->nm.cs_nodes);
    zcl_mutex_init(&e->nm.cs_last_node_id);
    struct net_address addr;
    memset(&addr, 0, sizeof(addr));
    addr.svc.port = 18033;
    e->a = p2p_node_create(&e->nm, ZCL_INVALID_SOCKET, &addr, "dc-a", false);
    e->b = p2p_node_create(&e->nm, ZCL_INVALID_SOCKET, &addr, "dc-b", true);
    if (!e->a || !e->b)
        return false;
    e->a->transport = e->f.term_peer.ini;
    e->b->transport = e->f.res_term;
    e->a->state = PEER_HANDSHAKE_COMPLETE;
    e->b->state = PEER_HANDSHAKE_COMPLETE;
    e->nodes[0] = e->a;
    e->nodes[1] = e->b;
    e->nm.nodes = e->nodes;
    e->nm.num_nodes = 2;
    e->nm.noise_enabled = true;
    e->a_queue = mesh_loop_sentinel(e->a);
    e->b_queue = mesh_loop_sentinel(e->b);
    if (!e->a_queue || !e->b_queue)
        return false;
    e->mp.net_mgr = &e->nm;
    e->mp.params = chain_params_get();
    if (!e->mp.params)
        return false;
    e->svc.msg_processor = &e->mp;
    e->dbsvc.node_db = &e->f.ndb;
    e->dbsvc.started = true;
    e->runtime.db_service = &e->dbsvc;
    e->svc.runtime = e->runtime;
    /* Pair term_peer as an owner-key compile peer (STATUS_READ | COMPILE, NO
     * TERMINAL_EXEC), matching `z23 pair invite --allow=compile`. */
    struct db_mesh_pairing compile_owner = {0};
    compile_owner.auth_mode = MESH_PAIR_AUTH_OWNER_KEY;
    compile_owner.capability_mask =
        MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_COMPILE;
    compile_owner.delegation_sequence = 1;
    compile_owner.paired_at = INT64_C(1);
    compile_owner.expires_at = INT64_C(4102444800);
    memcpy(compile_owner.network_genesis, e->f.genesis, 32);
    memcpy(compile_owner.peer_master_pubkey, e->f.resp_noise_pub, 32);
    memcpy(compile_owner.peer_noise_pubkey, e->f.term_peer.noise_pub, 32);
    if (!mesh_pairing_id_derive(compile_owner.network_genesis,
                                compile_owner.peer_master_pubkey,
                                compile_owner.peer_noise_pubkey,
                                compile_owner.pairing_id) ||
        !db_mesh_pairing_insert(&e->f.ndb, &compile_owner))
        return false;
    const uint64_t tunnel = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL;
    if (relay && !distcc_loop_pair_relay(&e->f, compile_owner, tunnel))
        return false;
    uint64_t status_caps = relay ? tunnel | MESH_PAIRING_CAP_COMPILE :
                                   MESH_PAIRING_CAP_STATUS_READ;
    if (!mesh_term_pair_row(&e->f, &e->f.status_peer, status_caps,
                            INT64_C(1), INT64_C(4102444800)))
        return false;
    /* Also pair a shell-only peer (TERMINAL_EXEC without COMPILE) to verify
     * c23cc enforces least-privilege MESH_PAIRING_CAP_COMPILE strictly. */
    memset(e->shell_only_pub, 0x5a, sizeof(e->shell_only_pub));
    struct db_mesh_pairing shell_only = {0};
    shell_only.auth_mode = MESH_PAIR_AUTH_ZID_CHAIN;
    shell_only.capability_mask =
        MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TERMINAL_EXEC;
    shell_only.delegation_sequence = 1;
    shell_only.paired_at = INT64_C(1);
    shell_only.expires_at = INT64_C(4102444800);
    memcpy(shell_only.network_genesis, e->f.genesis, 32);
    memcpy(shell_only.peer_master_pubkey, e->f.resp_master_pub, 32);
    memcpy(shell_only.peer_noise_pubkey, e->shell_only_pub, 32);
    if (!mesh_pairing_id_derive(shell_only.network_genesis,
                                shell_only.peer_master_pubkey,
                                shell_only.peer_noise_pubkey,
                                shell_only.pairing_id) ||
        !db_mesh_pairing_insert(&e->f.ndb, &shell_only))
        return false;
    mesh_stream_test_reset();
    return mesh_distcc_test_bind(&e->svc);
}

static void distcc_loop_close(struct distcc_loop_env *e)
{
    mesh_distcc_shutdown();
    mesh_stream_test_bind(NULL);
    mesh_stream_test_reset();
    app_runtime_set_current(NULL);
    if (e->a && e->a_queue)
        mesh_loop_free_queue(e->a, e->a_queue);
    if (e->b && e->b_queue)
        mesh_loop_free_queue(e->b, e->b_queue);
    free(e->a_queue);
    free(e->b_queue);
    if (e->a) p2p_node_release(e->a);
    if (e->b) p2p_node_release(e->b);
    if (e->open) {
        zcl_mutex_destroy(&e->nm.cs_nodes);
        zcl_mutex_destroy(&e->nm.cs_last_node_id);
        mesh_term_fixture_close(&e->f);
    }
}

static bool distcc_acc_append(uint8_t **acc, size_t *acc_len, size_t *acc_cap,
                              const uint8_t *data, size_t plen)
{
    if (*acc_len + plen > *acc_cap) {
        size_t ncap = *acc_cap ? *acc_cap * 2u : 4096u;
        while (ncap < *acc_len + plen)
            ncap *= 2u;
        uint8_t *nb = zcl_realloc(*acc, ncap, "distcc_test_acc");
        if (!nb)
            return false;
        *acc = nb;
        *acc_cap = ncap;
    }
    memcpy(*acc + *acc_len, data, plen);
    *acc_len += plen;
    return true;
}

static bool distcc_collect_reply(struct distcc_loop_env *e,
                                 uint8_t **resp_out, size_t *resp_len_out)
{
    uint8_t *acc = NULL;
    size_t acc_len = 0, acc_cap = 0;
    const size_t data_hdr = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
    for (int round = 0; round < 64; round++) {
        mesh_distcc_test_tick();
        bool more = false, saw_close = false;
        for (;;) {
            uint8_t ans[MESH_LOOP_WIRE_MAX];
            size_t alen = mesh_loop_take(e->b, e->b_queue, e->f.term_peer.ini,
                                         ans, sizeof(ans), &more);
            if (!more)
                break;
            uint8_t kind = 0;
            uint64_t sid = 0;
            if (!mesh_stream_test_read_header(ans, alen, &kind, &sid))
                continue;
            if (kind == MESH_STREAM_KIND_DATA && alen >= data_hdr) {
                if (!distcc_acc_append(&acc, &acc_len, &acc_cap,
                                       ans + data_hdr, alen - data_hdr)) {
                    free(acc);
                    return false;
                }
            } else if (kind == MESH_STREAM_KIND_CLOSE) {
                saw_close = true;
            }
        }
        if (saw_close)
            break;
    }
    *resp_out = acc;
    *resp_len_out = acc_len;
    return acc != NULL && acc_len >= VCS_DIST_WIRE_RESP_HDR_LEN;
}

static bool distcc_send_wire_and_collect(struct distcc_loop_env *e,
                                         uint64_t stream_id,
                                         const uint8_t *req_wire,
                                         size_t req_len,
                                         uint8_t **resp_out,
                                         size_t *resp_len_out)
{
    mesh_loop_discard(e->b, e->b_queue, e->f.term_peer.ini);
    uint8_t frame[MESH_LOOP_WIRE_MAX];
    size_t flen = mesh_stream_test_open_frame(
        stream_id, MESH_STREAM_INITIAL_WINDOW, MESH_DISTCC_SERVICE_NAME,
        NULL, 0, frame, sizeof(frame));
    if (flen == 0 || !mesh_stream_frame(&e->mp, e->b, frame, flen, &e->svc))
        return false;

    for (size_t off = 0; off < req_len; ) {
        size_t chunk = req_len - off;
        if (chunk > 8192u)
            chunk = 8192u;
        flen = mesh_stream_test_data_frame(stream_id, req_wire + off, chunk,
                                           frame, sizeof(frame));
        if (flen == 0 || !mesh_stream_frame(&e->mp, e->b, frame, flen, &e->svc))
            return false;
        off += chunk;
    }
    return mesh_distcc_test_wait_idle(30000u) &&
           distcc_collect_reply(e, resp_out, resp_len_out);
}

#if !defined(_WIN32)
struct distcc_loop_client {
    const uint8_t *peer;
    const struct vcs_dist_wire_req *req;
    struct mesh_distcc_remote_result *result;
    _Atomic bool done;
    _Atomic bool waiting_close;
    bool ok;
};

static void *distcc_loop_compile(void *arg)
{
    struct distcc_loop_client *client = arg;
    mesh_distcc_test_set_close_wait_flag(&client->waiting_close);
    client->ok = mesh_distcc_compile_remote(client->peer, client->req, 5000u,
                                            client->result);
    atomic_store(&client->done, true);
    return NULL;
}

static bool distcc_loop_wait_for_close(const struct distcc_loop_client *client)
{
    while (!atomic_load(&client->waiting_close) && !atomic_load(&client->done))
        platform_sleep_ms(1); /* real-clock: yield to the timed client wait */
    return atomic_load(&client->waiting_close);
}

/* The old worker rejects v2 before dispatch using the v1 header parser.
 * Send that reply on the actual inbound stream. Raw v1 goes through the
 * ordinary service and confined worker. */
static bool distcc_loop_legacy_refuse(struct mesh_stream *st, void *ctx)
{
    const uint64_t *id = ctx;
    if (st->local_initiator || st->id != *id || st->ended)
        return true;
    if (st->bytes_sent) {
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        mesh_stream_release(st);
        return false;
    }
    struct vcs_dist_wire_resp resp = {
        .status = VCS_DIST_STATUS_MALFORMED, .exit_code = -1,
    };
    uint8_t wire[VCS_DIST_WIRE_RESP_HDR_LEN];
    size_t len;
    if (vcs_dist_wire_resp_encode(&resp, wire, sizeof(wire), &len))
        (void)mesh_stream_send(st, wire, len);
    return false;
}

struct distcc_loop_trace {
    unsigned opens;
    unsigned requests;
    bool legacy_waited;
    uint64_t ids[2];
    uint32_t versions[2];
    enum vcs_dist_wire_req_mode modes[2];
};

static void distcc_loop_client_frames(struct distcc_loop_env *e, bool legacy,
                                      const struct distcc_loop_client *client,
                                      struct distcc_loop_trace *trace)
{
    const size_t data_hdr = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
    for (;;) {
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        bool more;
        zcl_mutex_lock(&e->a->cs_send);
        size_t len = mesh_loop_take(e->a, e->a_queue, e->f.res_term, frame,
                                    sizeof(frame), &more);
        zcl_mutex_unlock(&e->a->cs_send);
        if (!more)
            return;
        uint8_t kind;
        uint64_t id;
        if (!mesh_stream_test_read_header(frame, len, &kind, &id))
            continue;
        if (kind == MESH_STREAM_KIND_OPEN)
            trace->opens++;
        struct vcs_dist_wire_mesh_req decoded;
        if (kind == MESH_STREAM_KIND_DATA && len > data_hdr &&
            vcs_dist_wire_mesh_req_decode(frame + data_hdr, len - data_hdr,
                                         &decoded)) {
            unsigned index = trace->requests++;
            if (index < 2u) {
                trace->ids[index] = id;
                trace->versions[index] = decoded.req.version;
                trace->modes[index] = decoded.mode;
            }
            size_t expected;
            enum vcs_dist_wire_status status;
            if (legacy && !vcs_dist_wire_req_peek_total(frame + data_hdr,
                        len - data_hdr, &expected, &status) &&
                status == VCS_DIST_STATUS_MALFORMED) {
                mesh_stream_visit(MESH_DISTCC_SERVICE_NAME,
                                  distcc_loop_legacy_refuse, &id);
                size_t delivered = mesh_loop_pump(e->b, e->b_queue,
                                                  e->f.term_peer.ini, &e->mp, e->a);
                bool waiting_close = delivered == 1u && distcc_loop_wait_for_close(client);
                /* An early local CLOSE or retry OPEN would be queued here. */
                zcl_mutex_lock(&e->a->cs_send);
                trace->legacy_waited = waiting_close && e->a->send_size == 0;
                zcl_mutex_unlock(&e->a->cs_send);
                mesh_stream_visit(MESH_DISTCC_SERVICE_NAME,
                                  distcc_loop_legacy_refuse, &id);
                continue;
            }
        }
        (void)mesh_stream_frame(&e->mp, e->b, frame, len, &e->svc);
    }
}

bool mesh_distcc_test_loopback_client(const char *dir,
                                    const struct vcs_dist_wire_req *req,
                                    bool legacy,
                                    struct mesh_distcc_remote_result *result);

bool mesh_distcc_test_loopback_client(const char *dir,
                                    const struct vcs_dist_wire_req *req,
                                    bool legacy,
                                    struct mesh_distcc_remote_result *result)
{
    struct distcc_loop_env e;
    struct distcc_loop_trace trace = {0};
    bool ok = false;
    if (distcc_loop_open(&e, dir, false)) {
        mesh_distcc_test_set_admit_policy(dir, 1u);
        struct distcc_loop_client client = {
            .peer = e.f.resp_noise_pub, .req = req, .result = result,
        };
        pthread_t tid;
        if (thread_registry_spawn("distcc_loop", distcc_loop_compile,
                                  &client, &tid) == 0) {
            while (!atomic_load(&client.done)) {
                mesh_distcc_test_tick();
                distcc_loop_client_frames(&e, legacy, &client, &trace);
                mesh_loop_pump(e.b, e.b_queue, e.f.term_peer.ini, &e.mp, e.a);
                platform_sleep_ms(1); /* real-clock: yield to client and worker */
            }
            (void)pthread_join(tid, NULL);
            ok = client.ok;
        }
    }
    distcc_loop_close(&e);
    return ok && trace.requests == 2u &&
           trace.versions[0] == VCS_DIST_WIRE_MESH_VERSION &&
           trace.modes[0] == VCS_DIST_REQ_CACHE_PROBE &&
           trace.opens == (legacy ? 2u : 1u) &&
           trace.versions[1] == (legacy ? VCS_DIST_WIRE_VERSION :
                                         VCS_DIST_WIRE_MESH_VERSION) &&
           trace.modes[1] == (legacy ? VCS_DIST_REQ_RAW : VCS_DIST_REQ_ZLIB) &&
           (legacy ? trace.legacy_waited : trace.ids[0] == trace.ids[1]);
}

struct distcc_relay_write {
    uint64_t id;
    const uint8_t *wire;
    size_t len;
    bool sent;
};

static bool distcc_loop_relay_send(struct mesh_stream *st, void *ctx)
{
    struct distcc_relay_write *write = ctx;
    if (!st->local_initiator || st->id != write->id || st->ended)
        return true;
    write->sent = mesh_stream_send(st, write->wire, write->len);
    return false;
}

static bool distcc_loop_relay_exchange(struct distcc_loop_env *e, uint64_t id,
                                       const uint8_t *wire, size_t len,
                                       uint8_t **reply, size_t *reply_len)
{
    struct distcc_relay_write write = { .id = id, .wire = wire, .len = len };
    mesh_stream_visit(MESH_RELAY_SERVICE_NAME, distcc_loop_relay_send, &write);
    if (!write.sent ||
        mesh_loop_pump(e->a, e->a_queue, e->f.res_term, &e->mp, e->b) == 0 ||
        !mesh_distcc_test_wait_idle(5000u))
        return false;
    (void)mesh_stream_test_pump_tick();
    return distcc_collect_reply(e, reply, reply_len);
}

static bool distcc_loop_scope_has_object(const uint8_t origin[32],
                                         const uint8_t *wire, size_t len,
                                         bool probe)
{
    uint8_t *reply = NULL;
    size_t reply_len = 0;
    bool dispatched;
    struct vcs_dist_wire_resp resp;
    bool ok = mesh_distcc_test_request_from(wire, len, origin, &reply,
                                            &reply_len, &dispatched) &&
              dispatched && vcs_dist_wire_resp_decode(reply, reply_len, &resp) &&
              resp.status == VCS_DIST_STATUS_OK && resp.obj_len &&
              (!probe || resp.elapsed_ms == 0);
    free(reply);
    return ok;
}

bool mesh_distcc_test_loopback_relay(const char *dir,
                                    const uint8_t *probe, size_t probe_len,
                                    const uint8_t *upload, size_t upload_len,
                                    uint8_t **reply, size_t *reply_len);

bool mesh_distcc_test_loopback_relay(const char *dir,
                                    const uint8_t *probe, size_t probe_len,
                                    const uint8_t *upload, size_t upload_len,
                                    uint8_t **reply, size_t *reply_len)
{
    struct distcc_loop_env e;
    mesh_relay_test_reset();
    bool ready = distcc_loop_open(&e, dir, true);
    uint8_t *miss = NULL;
    size_t miss_len = 0;
    struct vcs_dist_wire_resp resp;
    uint8_t deliver[MESH_RELAY_OPEN_LEN];
    uint64_t id = 0;
    const uint8_t *origin = e.f.status_peer.noise_pub;
    if (!ready) {
        distcc_loop_close(&e);
        return false;
    }
    mesh_distcc_test_set_admit_policy(dir, 1u);
    /* Seed this origin's scope and confirm that its direct probe hits. */
    if (!distcc_loop_scope_has_object(origin, upload, upload_len, false) ||
        !distcc_loop_scope_has_object(origin, probe, probe_len, true)) {
        distcc_loop_close(&e);
        return false;
    }

    mesh_relay_test_bind(&e.svc);
    mesh_relay_test_set_local_pubkey(e.f.resp_noise_pub);
    /* The connected relay has a different Noise key from the claimed origin. */
    ready = mesh_relay_encode_deliver(origin, deliver) == MESH_RELAY_OK &&
            mesh_stream_open(MESH_RELAY_SERVICE_NAME, e.f.resp_noise_pub,
                             MESH_RELAY_WINDOW, deliver, sizeof(deliver),
                             NULL, &id) == MESH_STREAM_OK &&
            distcc_loop_relay_exchange(&e, id, probe, probe_len, &miss, &miss_len) &&
            vcs_dist_wire_resp_decode(miss, miss_len, &resp) &&
            resp.status == VCS_DIST_STATUS_CACHE_MISS && !resp.obj_len &&
            distcc_loop_relay_exchange(&e, id, upload, upload_len, reply, reply_len);
    mesh_relay_test_bind(NULL);
    free(miss);
    distcc_loop_close(&e);
    return ready;
}

static bool distcc_read_file_all(const char *path, uint8_t **out, size_t *len)
{
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size <= 0)
        return false;
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = zcl_malloc(sz, "distcc_test_read");
    if (!buf)
        return false;
    FILE *f = fopen(path, "rb");
    if (!f) {
        free(buf);
        return false;
    }
    size_t got = fread(buf, 1, sz, f);
    bool ok = !ferror(f) && fclose(f) == 0 && got == sz;
    if (!ok) {
        free(buf);
        return false;
    }
    *out = buf;
    *len = sz;
    return true;
}

static bool distcc_write_file_all(const char *path, const uint8_t *buf,
                                  size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return false;
        }
        off += (size_t)w;
    }
    return close(fd) == 0;
}
#endif

static int distcc_test_refusals(struct distcc_loop_env *e)
{
    int failures = 0;
    uint8_t host_fp[32];
    memset(host_fp, 0x33, sizeof(host_fp));
    mesh_distcc_test_set_toolchain_fp(host_fp);

    TEST("mesh_distcc: only unsigned confined successes permit a cache copy") {
        struct vcs_dist_wire_resp r = {
            .version = VCS_DIST_WIRE_VERSION,
            .status = VCS_DIST_STATUS_OK,
            .elapsed_ms = 7,
        };
        uint8_t live[VCS_DIST_WIRE_RESP_HDR_LEN], cached[sizeof(live)];
        size_t len = 0;
        ASSERT(vcs_dist_wire_resp_encode_with_cache(&r, live, sizeof(live), &len, NULL));
        ASSERT(!vcs_dist_wire_resp_encode_with_cache(&r, live, sizeof(live), &len, cached));
        r.confinement_mask = VCS_DIST_CONFINE_NO_NET;
        r.worker_pubkey[0] = 1;
        ASSERT(!vcs_dist_wire_resp_encode_with_cache(&r, live, sizeof(live), &len, cached));
        r.worker_pubkey[0] = 0;
        r.signature[0] = 1;
        ASSERT(!vcs_dist_wire_resp_encode_with_cache(&r, live, sizeof(live), &len, cached));
        r.signature[0] = 0;
        r.exit_code = 1;
        ASSERT(!vcs_dist_wire_resp_encode_with_cache(&r, live, sizeof(live), &len, cached));
        r.exit_code = 0;
        ASSERT(!vcs_dist_wire_resp_encode_with_cache(&r, live, sizeof(live), &len, live));
        ASSERT(vcs_dist_wire_resp_encode_with_cache(&r, live, sizeof(live), &len, cached));
        ASSERT_EQ(len, sizeof(live));
        ASSERT(vcs_dist_wire_resp_decode(live, len, &r) && r.elapsed_ms == 7);
        ASSERT(vcs_dist_wire_resp_decode(cached, len, &r) && r.elapsed_ms == 0);
        PASS();
    }

    TEST("mesh_distcc: c23cc OPEN denies unpaired, revoked, status-only and shell-only peers before probes") {
        uint8_t unknown[32] = { 0x29 };
        struct db_mesh_pairing revoked = {
            .auth_mode = MESH_PAIR_AUTH_OWNER_KEY,
            .capability_mask = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_COMPILE,
            .delegation_sequence = 1, .paired_at = 1, .expires_at = INT64_C(4102444800),
        };
        memcpy(revoked.network_genesis, e->f.genesis, 32);
        memcpy(revoked.peer_master_pubkey, e->f.resp_noise_pub, 32);
        memset(revoked.peer_noise_pubkey, 0x69, 32);
        ASSERT(mesh_pairing_id_derive(revoked.network_genesis, revoked.peer_master_pubkey,
                                      revoked.peer_noise_pubkey, revoked.pairing_id));
        ASSERT(db_mesh_pairing_insert(&e->f.ndb, &revoked));
        ASSERT(db_mesh_pairing_revoke(&e->f.ndb, revoked.pairing_id, 2000));
        const uint8_t *denied[] = {
            unknown,
            revoked.peer_noise_pubkey,
            e->f.status_peer.noise_pub,
            e->shell_only_pub,
        };
        for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); i++) {
            uint8_t frame[MESH_LOOP_WIRE_MAX];
            size_t flen = mesh_stream_test_open_frame(
                2u + (uint64_t)(i * 2u), MESH_STREAM_INITIAL_WINDOW,
                MESH_DISTCC_SERVICE_NAME, NULL, 0, frame, sizeof(frame));
            ASSERT(flen > 0);
            ASSERT(mesh_stream_test_frame_as(&e->mp, e->b, denied[i],
                                             frame, flen));
            uint8_t ans[MESH_LOOP_WIRE_MAX];
            bool more = false;
            size_t alen = mesh_loop_take(e->b, e->b_queue, e->f.term_peer.ini,
                                         ans, sizeof(ans), &more);
            ASSERT(more && alen > MESH_STREAM_FRAME_PREFIX_LEN + 9u);
            uint8_t kind = 0;
            ASSERT(mesh_stream_test_read_header(ans, alen, &kind, NULL));
            ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
            ASSERT_EQ(ans[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u],
                      MESH_STREAM_REFUSED_PEER_UNPAIRED);
        }
        PASS();
    }

    TEST("mesh_distcc: toolchain mismatch returns TOOLCHAIN_MISMATCH") {
        const char *fl = "-std=c23\n-O2\n";
        const char *pp = "# 1 \"u.c\"\nint f(void){return 7;}\n";
        struct vcs_dist_wire_req req;
        memset(&req, 0, sizeof(req));
        req.version = VCS_DIST_WIRE_VERSION;
        memset(req.toolchain_fp, 0x99, 32);
        req.flags_len = (uint32_t)strlen(fl);
        req.preproc_len = (uint32_t)strlen(pp);
        req.flags_bytes = (const uint8_t *)fl;
        req.preproc_bytes = (const uint8_t *)pp;
        uint8_t wire[512];
        size_t wlen = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &wlen));
        uint8_t *rbuf = NULL;
        size_t rlen = 0;
        ASSERT(distcc_send_wire_and_collect(e, 10, wire, wlen, &rbuf, &rlen));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_TOOLCHAIN_MISMATCH);
        free(rbuf);
        PASS();
    }

    TEST("mesh_distcc: disallowed flag returns DISALLOWED_FLAGS") {
        const char *fl = "-std=c23\n-I/etc\n";
        const char *pp = "# 1 \"u.c\"\nint f(void){return 7;}\n";
        struct vcs_dist_wire_req req;
        memset(&req, 0, sizeof(req));
        req.version = VCS_DIST_WIRE_VERSION;
        memcpy(req.toolchain_fp, host_fp, 32);
        req.flags_len = (uint32_t)strlen(fl);
        req.preproc_len = (uint32_t)strlen(pp);
        req.flags_bytes = (const uint8_t *)fl;
        req.preproc_bytes = (const uint8_t *)pp;
        uint8_t wire[512];
        size_t wlen = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &wlen));
        uint8_t *rbuf = NULL;
        size_t rlen = 0;
        ASSERT(distcc_send_wire_and_collect(e, 12, wire, wlen, &rbuf, &rlen));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_DISALLOWED_FLAGS);
        free(rbuf);
        PASS();
    }

    TEST("mesh_distcc: oversized header returns OVERSIZED immediately") {
        uint8_t bad_hdr[VCS_DIST_WIRE_REQ_HDR_LEN];
        memset(bad_hdr, 0, sizeof(bad_hdr));
        memcpy(bad_hdr, VCS_DIST_WIRE_REQ_MAGIC, VCS_DIST_WIRE_MAGIC_LEN);
        zcl_write_u32_le(bad_hdr + 8, VCS_DIST_WIRE_VERSION);
        zcl_write_u32_le(bad_hdr + 12, 4u);
        zcl_write_u32_le(bad_hdr + 16, VCS_DIST_WIRE_MAX_PREPROC + 1u);
        uint8_t *rbuf = NULL;
        size_t rlen = 0;
        ASSERT(distcc_send_wire_and_collect(e, 14, bad_hdr, sizeof(bad_hdr),
                                            &rbuf, &rlen));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OVERSIZED);
        free(rbuf);
        PASS();
    }

_test_next:
    mesh_distcc_test_clear_toolchain_fp();
    return failures;
}

static int distcc_test_confined_parity(struct distcc_loop_env *e,
                                       const char *dir)
{
    int failures = 0;
#if defined(_WIN32)
    (void)e;
    (void)dir;
#else
    TEST("mesh_distcc: confined c23cc TU compile matches local cc bit-for-bit") {
        uint8_t local_fp[32];
        ASSERT(mesh_distcc_local_toolchain_fp(local_fp));
        static const char k_flags[] =
            "-std=c23\n-O2\n-g0\n-fno-ident\n-frandom-seed=z23_distcc_parity\n";
        static const char k_tu[] =
            "# 1 \"parity_unit.c\"\n"
            "int z23_distcc_add(int a, int b) { return (a * 3) + b + 42; }\n";
        struct vcs_dist_wire_req req;
        memset(&req, 0, sizeof(req));
        req.version = VCS_DIST_WIRE_VERSION;
        memcpy(req.toolchain_fp, local_fp, 32);
        req.flags_len = (uint32_t)strlen(k_flags);
        req.preproc_len = (uint32_t)strlen(k_tu);
        req.flags_bytes = (const uint8_t *)k_flags;
        req.preproc_bytes = (const uint8_t *)k_tu;
        uint8_t wire[1024];
        size_t wlen = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &wlen));

        uint8_t *rbuf = NULL;
        size_t rlen = 0;
        ASSERT(distcc_send_wire_and_collect(e, 16, wire, wlen, &rbuf, &rlen));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT_EQ(resp.exit_code, 0);
        ASSERT(resp.confinement_mask != 0);
        ASSERT(resp.obj_len > 20u);

        char local_i[320], local_o[320];
        snprintf(local_i, sizeof(local_i), "%s/parity_local.i", dir);
        snprintf(local_o, sizeof(local_o), "%s/parity_local.o", dir);
        ASSERT(distcc_write_file_all(local_i, (const uint8_t *)k_tu,
                                     strlen(k_tu)));
        const char *cc_argv[] = {
            "/usr/bin/cc", "-x", "cpp-output", "-std=c23", "-O2", "-g0",
            "-fno-ident", "-frandom-seed=z23_distcc_parity",
            "-c", local_i, "-o", local_o, NULL
        };
        char out_txt[256];
        ASSERT_EQ(zcl_spawn_capture(cc_argv, out_txt, sizeof(out_txt), 15000),
                  0);
        uint8_t *local_bytes = NULL;
        size_t local_len = 0;
        ASSERT(distcc_read_file_all(local_o, &local_bytes, &local_len));
        ASSERT_EQ(resp.obj_len, (uint32_t)local_len);
        ASSERT(memcmp(resp.obj_bytes, local_bytes, local_len) == 0);

        uint8_t local_sha3[32];
        zcl_sha3_256(local_bytes, local_len, local_sha3);
        ASSERT(memcmp(resp.object_sha3, local_sha3, 32) == 0);
        ASSERT_EQ(resp.stderr_len, 0u);
        free(local_bytes);
        free(rbuf);
        PASS();
    }

    TEST("mesh_distcc service: exit-0 compiler warnings survive confined TU compile") {
        uint8_t fp[32];
        ASSERT(mesh_distcc_local_toolchain_fp(fp));
        static const char k_wflags[] =
            "-std=c23\n-O2\n-Wall\n-g0\n-fno-ident\n";
        static const char k_wtu[] =
            "int z23_distcc_warn_fn(int x) {\n"
            "    int z23_unused_probe = 7;\n"
            "    return x + 1;\n"
            "}\n";
        struct vcs_dist_wire_req req;
        memset(&req, 0, sizeof(req));
        req.version = VCS_DIST_WIRE_VERSION;
        memcpy(req.toolchain_fp, fp, 32);
        req.flags_len = (uint32_t)strlen(k_wflags);
        req.flags_bytes = (const uint8_t *)k_wflags;
        req.preproc_len = (uint32_t)strlen(k_wtu);
        req.preproc_bytes = (const uint8_t *)k_wtu;
        uint8_t wire[512];
        size_t wlen = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &wlen));

        uint8_t *rbuf = NULL;
        size_t rlen = 0;
        ASSERT(distcc_send_wire_and_collect(e, 18, wire, wlen, &rbuf, &rlen));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT_EQ(resp.exit_code, 0);
        ASSERT(resp.obj_len > 20u);
        ASSERT(resp.stderr_len > 0u);
        char err_txt[1024];
        size_t copy_n = resp.stderr_len < sizeof(err_txt) - 1u
                            ? resp.stderr_len
                            : sizeof(err_txt) - 1u;
        memcpy(err_txt, resp.stderr_bytes, copy_n);
        err_txt[copy_n] = '\0';
        ASSERT(strstr(err_txt, "z23_unused_probe") != NULL);

        /* Second request with extra blank lines in flags must hit the exact same
         * canonical vcs_dist_compile_cache_key without spawning, while preserving
         * object bytes, exit-0 warnings, and confinement. */
        static const char k_wflags_ws[] =
            "-std=c23\n\n-O2\n-Wall\n-g0\n-fno-ident\n\n";
        struct vcs_dist_wire_req req2 = req;
        req2.flags_len = (uint32_t)strlen(k_wflags_ws);
        req2.flags_bytes = (const uint8_t *)k_wflags_ws;
        uint8_t wire2[512];
        size_t wlen2 = 0;
        ASSERT(vcs_dist_wire_req_encode(&req2, wire2, sizeof(wire2), &wlen2));
        uint64_t h1 = 0, m1 = 0, b1 = 0, h2 = 0, m2 = 0, b2 = 0;
        mesh_distcc_worker_cache_stats(&h1, &m1, &b1);
        ASSERT(b1 > 0u);
        uint8_t *rbuf2 = NULL;
        size_t rlen2 = 0;
        ASSERT(distcc_send_wire_and_collect(e, 20, wire2, wlen2, &rbuf2, &rlen2));
        struct vcs_dist_wire_resp resp2;
        ASSERT(vcs_dist_wire_resp_decode(rbuf2, rlen2, &resp2));
        mesh_distcc_worker_cache_stats(&h2, &m2, &b2);
        struct mesh_distcc_worker_stats ws;
        mesh_distcc_worker_get_stats(&ws);
        ASSERT_EQ(h2, h1 + 1u);
        ASSERT_EQ(m2, m1);
        ASSERT_EQ(ws.cache_hits, h2);
        ASSERT_EQ(ws.cache_misses, m2);
        ASSERT_EQ(ws.cache_bytes, b2);
        ASSERT(ws.cache_entries >= 1u);
        ASSERT_EQ(resp2.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT_EQ(resp2.exit_code, 0);
        ASSERT_EQ(resp2.elapsed_ms, (uint64_t)0);
        ASSERT_EQ(resp2.confinement_mask, resp.confinement_mask);
        ASSERT_EQ(resp2.obj_len, resp.obj_len);
        ASSERT(memcmp(resp2.obj_bytes, resp.obj_bytes, resp.obj_len) == 0);
        ASSERT_EQ(resp2.stderr_len, resp.stderr_len);
        ASSERT(memcmp(resp2.stderr_bytes, resp.stderr_bytes, resp.stderr_len) == 0);
        ASSERT(resp.elapsed_ms > 0);
        struct vcs_dist_wire_resp expected = resp;
        expected.elapsed_ms = 0;
        uint8_t *reference = zcl_malloc(rlen, "distcc_cached_reference");
        ASSERT(reference != NULL);
        size_t reference_len = 0;
        ASSERT(vcs_dist_wire_resp_encode(&expected, reference, rlen, &reference_len));
        ASSERT_EQ(rlen2, reference_len);
        ASSERT(memcmp(rbuf2, reference, reference_len) == 0);
        free(reference);
        free(rbuf2);
        free(rbuf);
        PASS();
    }

    TEST("mesh_distcc verifier: --zbuild-tu-stderr rejects outside-dir, bad suffix, and existing path") {
        char verifier[4096];
        ASSERT(access("build/bin/z23-package-verify-dev", X_OK) == 0 ||
               access("build/bin/z23-package-verify", X_OK) == 0);
        snprintf(verifier, sizeof(verifier), "%s",
                 access("build/bin/z23-package-verify-dev", X_OK) == 0
                     ? "build/bin/z23-package-verify-dev"
                     : "build/bin/z23-package-verify");
        char in_dir[280], out_dir[280], ui[320], fl[320], uo[320], bad_e[320];
        char exist_e[320], arg_i[350], arg_f[350], arg_o[350], arg_e[350];
        snprintf(in_dir, sizeof(in_dir), "%s/st_in", dir);
        snprintf(out_dir, sizeof(out_dir), "%s/st_out", dir);
        ASSERT(mkdir(in_dir, 0700) == 0 && mkdir(out_dir, 0700) == 0);
        snprintf(ui, sizeof(ui), "%s/u.i", in_dir);
        snprintf(fl, sizeof(fl), "%s/f.txt", in_dir);
        snprintf(uo, sizeof(uo), "%s/u.o", out_dir);
        snprintf(bad_e, sizeof(bad_e), "%s/escape.err", in_dir);
        snprintf(exist_e, sizeof(exist_e), "%s/exists.err", out_dir);
        ASSERT(distcc_write_file_all(ui, (const uint8_t *)"int x(void){return 0;}\n", 23u));
        ASSERT(distcc_write_file_all(fl, (const uint8_t *)"-std=c23\n", 9u));
        ASSERT(distcc_write_file_all(exist_e, (const uint8_t *)"pre", 3u));
        snprintf(arg_i, sizeof(arg_i), "--zbuild-tu-input=%s", ui);
        snprintf(arg_f, sizeof(arg_f), "--zbuild-tu-flags=%s", fl);
        snprintf(arg_o, sizeof(arg_o), "--zbuild-tu-output=%s", uo);

        char cap[256];
        /* 1. Different parent directory refused. */
        snprintf(arg_e, sizeof(arg_e), "--zbuild-tu-stderr=%s", bad_e);
        const char *av1[] = { verifier, arg_i, arg_f, arg_o, arg_e, "--require-full-isolation", NULL };
        ASSERT_EQ(zcl_spawn_capture(av1, cap, sizeof(cap), 5000), 3);
        ASSERT(strstr(cap, "stderr-parent-mismatch") != NULL);

        /* 2. Existing file refused (no clobber). */
        snprintf(arg_e, sizeof(arg_e), "--zbuild-tu-stderr=%s", exist_e);
        const char *av2[] = { verifier, arg_i, arg_f, arg_o, arg_e, "--require-full-isolation", NULL };
        ASSERT_EQ(zcl_spawn_capture(av2, cap, sizeof(cap), 5000), 3);
        ASSERT(strstr(cap, "stderr-must-not-exist") != NULL);

        /* 3. Non-.err suffix refused. */
        snprintf(arg_e, sizeof(arg_e), "--zbuild-tu-stderr=%s/bad.txt", out_dir);
        const char *av3[] = { verifier, arg_i, arg_f, arg_o, arg_e, "--require-full-isolation", NULL };
        ASSERT_EQ(zcl_spawn_capture(av3, cap, sizeof(cap), 5000), 2);
        ASSERT(strstr(cap, "stderr-path-invalid") != NULL);

        /* 4. Dangling symlink at stderr path refused (lstat catches symlink). */
        char link_e[320];
        snprintf(link_e, sizeof(link_e), "%s/dangle.err", out_dir);
        ASSERT(symlink("/nonexistent-z23-target", link_e) == 0);
        snprintf(arg_e, sizeof(arg_e), "--zbuild-tu-stderr=%s", link_e);
        const char *av4[] = { verifier, arg_i, arg_f, arg_o, arg_e, "--require-full-isolation", NULL };
        ASSERT_EQ(zcl_spawn_capture(av4, cap, sizeof(cap), 5000), 3);
        ASSERT(strstr(cap, "stderr-must-not-exist") != NULL);
        PASS();
    }
_test_next:
#endif
    return failures;
}

static int distcc_test_host_admit(struct distcc_loop_env *e, const char *dir)
{
    int failures = 0;
#if !defined(_WIN32)
    struct platform_host_admit_lease held;
    platform_host_admit_lease_init(&held);
    uint8_t *rbuf = NULL;
    TEST("mesh_distcc worker: host_admit saturation returns HOST_BUSY on miss while still serving exact cache hits") {
        /* Isolate from prior test cases' stream opens within the same 1s
         * MESH_STREAM_OPEN_RATE_PER_SECOND window. */
        mesh_stream_test_reset();
        uint8_t fp[32];
        ASSERT(mesh_distcc_local_toolchain_fp(fp));
        char admit_dir[320];
        snprintf(admit_dir, sizeof(admit_dir), "%s/admit", dir);
        mesh_distcc_test_set_admit_policy(admit_dir, 1u);

        static const char k_fl[] = "-std=c23\n-O2\n-g0\n-fno-ident\n";
        static const char k_tu_cached[] = "int z23_admit_cached(void){return 11;}\n";
        static const char k_tu_fresh[]  = "int z23_admit_fresh(void){return 22;}\n";

        struct vcs_dist_wire_req req;
        memset(&req, 0, sizeof(req));
        req.version = VCS_DIST_WIRE_VERSION;
        memcpy(req.toolchain_fp, fp, 32);
        req.flags_len = (uint32_t)strlen(k_fl);
        req.flags_bytes = (const uint8_t *)k_fl;

        /* Warm one entry in the worker cache while slot is free. */
        req.preproc_len = (uint32_t)strlen(k_tu_cached);
        req.preproc_bytes = (const uint8_t *)k_tu_cached;
        uint8_t wire_c[512];
        size_t wlen_c = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire_c, sizeof(wire_c), &wlen_c));
        size_t rlen = 0;
        ASSERT(distcc_send_wire_and_collect(e, 22, wire_c, wlen_c, &rbuf, &rlen));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        free(rbuf); rbuf = NULL;

        /* Hold the sole DISTCC_TU slot externally via platform_host_admit. */
        ASSERT(platform_host_admit_try_acquire(admit_dir,
                                               PLATFORM_HOST_ADMIT_DISTCC_TU,
                                               1u, 0, 0, false, &held));

        /* Cached TU still succeeds at 0 ms despite slot saturation. */
        ASSERT(distcc_send_wire_and_collect(e, 24, wire_c, wlen_c, &rbuf, &rlen));
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT_EQ(resp.elapsed_ms, (uint64_t)0);
        free(rbuf); rbuf = NULL;

        /* Uncached TU immediately returns HOST_BUSY without spawning. */
        struct mesh_distcc_worker_stats ws_before, ws_after;
        mesh_distcc_worker_get_stats(&ws_before);
        req.preproc_len = (uint32_t)strlen(k_tu_fresh);
        req.preproc_bytes = (const uint8_t *)k_tu_fresh;
        uint8_t wire_f[512];
        size_t wlen_f = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire_f, sizeof(wire_f), &wlen_f));
        ASSERT(distcc_send_wire_and_collect(e, 26, wire_f, wlen_f, &rbuf, &rlen));
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_HOST_BUSY);
        mesh_distcc_worker_get_stats(&ws_after);
        ASSERT_EQ(ws_after.admit_busy, ws_before.admit_busy + 1u);
        free(rbuf); rbuf = NULL;

        /* Releasing the slot lets the uncached TU compile and release cleanly. */
        platform_host_admit_release(&held);
        ASSERT(distcc_send_wire_and_collect(e, 28, wire_f, wlen_f, &rbuf, &rlen));
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        free(rbuf); rbuf = NULL;
        ASSERT(platform_host_admit_try_acquire(admit_dir,
                                               PLATFORM_HOST_ADMIT_DISTCC_TU,
                                               1u, 0, 0, false, &held));
        platform_host_admit_release(&held);
        mesh_distcc_test_set_admit_policy(NULL, 0u);
        PASS();
    }
_test_next:
    platform_host_admit_release(&held);
    free(rbuf);
    mesh_distcc_test_set_admit_policy(NULL, 0u);
#else
    (void)e;
    (void)dir;
#endif
    return failures;
}

#if !defined(_WIN32)
static struct mesh_distcc_session *distcc_worker_session(const uint8_t *wire,
                                                         size_t len,
                                                         const uint8_t origin[32])
{
    struct mesh_distcc_session *s = mesh_distcc_server_session_new(origin);
    if (!s)
        return NULL;
    s->in_buf = zcl_malloc(len, "distcc_worker_test_request");
    if (!s->in_buf) {
        mesh_distcc_session_unref(s);
        return NULL;
    }
    memcpy(s->in_buf, wire, len);
    s->in_len = len;
    return s;
}

static bool distcc_worker_status(struct mesh_distcc_session *s, uint32_t status)
{
    struct vcs_dist_wire_resp resp;
    return s->response_ready &&
           vcs_dist_wire_resp_decode(s->out_buf, s->out_len, &resp) &&
           resp.status == status;
}

static int distcc_test_worker_concurrency(struct distcc_loop_env *e)
{
    int failures = 0;
    struct mesh_distcc_session *jobs[33] = {0};
    const uint8_t origin[32] = {0};
    uint8_t *warm = NULL;
    TEST("mesh_distcc worker: 32 concurrent cache hits and HOST_BUSY at 33") {
        static const char flags[] = "-std=c23\n-O2\n-g0\n-fno-ident\n";
        static const char source[] = "int z23_worker_limit(void){return 32;}\n";
        struct vcs_dist_wire_req req = {
            .version = VCS_DIST_WIRE_VERSION,
            .flags_len = sizeof(flags) - 1u,
            .flags_bytes = (const uint8_t *)flags,
            .preproc_len = sizeof(source) - 1u,
            .preproc_bytes = (const uint8_t *)source,
        };
        uint8_t wire[512];
        size_t wire_len = 0, warm_len = 0;
        mesh_stream_test_reset();
        ASSERT(mesh_distcc_local_toolchain_fp(req.toolchain_fp));
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &wire_len));
        ASSERT(distcc_send_wire_and_collect(e, 36, wire, wire_len, &warm, &warm_len));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(warm, warm_len, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        struct mesh_distcc_worker_stats before, after;
        mesh_distcc_worker_get_stats(&before);
        mesh_distcc_test_pause_workers(true);
        for (size_t i = 0; i < 33u; i++) {
            jobs[i] = distcc_worker_session(wire, wire_len, origin);
            ASSERT(jobs[i]);
            ASSERT_EQ(mesh_distcc_worker_dispatch(jobs[i]), i < 32u);
        }
        ASSERT(distcc_worker_status(jobs[32], VCS_DIST_STATUS_HOST_BUSY));
        mesh_distcc_test_pause_workers(false);
        ASSERT(mesh_distcc_worker_wait_idle(5000u));
        for (size_t i = 0; i < 32u; i++)
            ASSERT(distcc_worker_status(jobs[i], VCS_DIST_STATUS_OK));
        mesh_distcc_worker_get_stats(&after);
        ASSERT_EQ(after.cache_hits, before.cache_hits + 32u);
        ASSERT_EQ(after.admit_busy, before.admit_busy);
        PASS();
    }
_test_next:
    mesh_distcc_test_pause_workers(false);
    (void)mesh_distcc_worker_wait_idle(5000u);
    for (size_t i = 0; i < 33u; i++)
        mesh_distcc_session_unref(jobs[i]);
    free(warm);
    return failures;
}

static bool distcc_start_flight(struct mesh_distcc_session **job,
                                const struct vcs_dist_wire_req *req,
                                enum vcs_dist_wire_req_mode mode,
                                uint8_t origin_tag)
{
    uint8_t wire[512], origin[32] = {origin_tag};
    size_t len = 0;
    if (!vcs_dist_wire_mesh_req_encode(req, mode, wire, sizeof(wire), &len))
        return false;
    *job = distcc_worker_session(wire, len, origin);
    return *job && mesh_distcc_worker_dispatch(*job);
}

static bool distcc_finish_flights(struct mesh_distcc_session **jobs, size_t count,
                                  uint32_t leaders, uint32_t status, bool identical)
{
    if (!mesh_distcc_test_wait_flights(leaders, (uint32_t)count - leaders, 5000u))
        return false;
    mesh_distcc_test_pause_flight_leaders(false);
    if (!mesh_distcc_worker_wait_idle(5000u))
        return false;
    bool ok = mesh_distcc_test_wait_flights(0, 0, 0);
    for (size_t i = 0; i < count; i++) {
        struct mesh_distcc_session *s = jobs[i];
        ok = ok && distcc_worker_status(s, status);
        if (identical)
            ok = ok && s->out_len == jobs[0]->out_len &&
                 memcmp(s->out_buf, jobs[0]->out_buf, s->out_len) == 0;
    }
    return ok;
}

static void distcc_release_flights(struct mesh_distcc_session **jobs, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        mesh_distcc_session_unref(jobs[i]);
        jobs[i] = NULL;
    }
}

static int distcc_test_single_flight(const char *dir)
{
    static const char script[] =
        "#!/bin/sh\n"
        "set -eu\n"
        "dir=${0%/*}\n"
        "printf x >> \"$dir/flight-count\"\n"
        "if [ -f \"$dir/flight-fail\" ]; then exit 1; fi\n"
        "/bin/cat \"$dir/parity_local.o\" > \"${3#--zbuild-tu-output=}\"\n"
        "printf 'zbuild-tu-ok=1 rlimits=1\\n'\n";
    uint8_t flags[] = "-std=c23\n-O2\n";
    uint8_t source[] = "int single_flight_fixture(void){return 1;}\n";
    struct vcs_dist_wire_req req = {
        .flags_len = sizeof(flags) - 1u, .flags_bytes = flags,
        .preproc_len = sizeof(source) - 1u, .preproc_bytes = source,
        .toolchain_fp = {0x23},
    };
    struct mesh_distcc_session *jobs[MESH_DISTCC_MAX_INFLIGHT] = {0};
    char verifier[320], count_path[320], fail_path[320], admit[320], object[320];
    snprintf(verifier, sizeof(verifier), "%s/flight-verifier", dir);
    snprintf(count_path, sizeof(count_path), "%s/flight-count", dir);
    snprintf(fail_path, sizeof(fail_path), "%s/flight-fail", dir);
    snprintf(admit, sizeof(admit), "%s/flight-admit", dir);
    snprintf(object, sizeof(object), "%s/parity_local.o", dir);
    uint8_t *object_bytes = NULL;
    size_t object_len = 0;
    struct mesh_distcc_worker_stats before, after;
    struct stat count;
    int failures = 0;
    TEST("mesh_distcc worker: cold single-flight, identity isolation and failure recovery") {
        mesh_distcc_worker_shutdown();
        ASSERT(distcc_read_file_all(object, &object_bytes, &object_len));
        ASSERT(distcc_write_file_all(verifier, (const uint8_t *)script, sizeof(script) - 1u));
        ASSERT(chmod(verifier, 0700) == 0);
        mesh_distcc_test_set_toolchain_fp(req.toolchain_fp);
        mesh_distcc_test_set_verifier_path(verifier);
        mesh_distcc_test_set_admit_policy(admit, 1u);
        mesh_distcc_worker_get_stats(&before);
        mesh_distcc_test_pause_flight_leaders(true);
        for (size_t i = 0; i < MESH_DISTCC_MAX_INFLIGHT; i++)
            ASSERT(distcc_start_flight(&jobs[i], &req, VCS_DIST_REQ_ZLIB, 1));
        ASSERT(distcc_finish_flights(jobs, MESH_DISTCC_MAX_INFLIGHT, 1,
                                     VCS_DIST_STATUS_OK, true));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(jobs[0]->out_buf, jobs[0]->out_len, &resp));
        ASSERT(resp.obj_len == object_len &&
               memcmp(resp.obj_bytes, object_bytes, object_len) == 0);
        ASSERT(stat(count_path, &count) == 0 && count.st_size == 1);
        mesh_distcc_worker_get_stats(&after);
        ASSERT_EQ(after.single_flight_coalesced, 31u);
        ASSERT_EQ(after.admit_busy, before.admit_busy);
        printf("\n    32 identical requests, exec_count=1, single_flight_coalesced=31, 32 byte-identical object responses\n  ");
        distcc_release_flights(jobs, MESH_DISTCC_MAX_INFLIGHT);

        /* Register every independent leader before allowing any compile. */
        mesh_distcc_test_set_verifier_path(verifier);
        mesh_distcc_test_pause_flight_leaders(true);
        ASSERT(distcc_start_flight(&jobs[0], &req, VCS_DIST_REQ_ZLIB, 1));
        source[sizeof(source) - 5u] = '2';
        ASSERT(distcc_start_flight(&jobs[1], &req, VCS_DIST_REQ_ZLIB, 1));
        source[sizeof(source) - 5u] = '1';
        flags[11] = '0';
        ASSERT(distcc_start_flight(&jobs[2], &req, VCS_DIST_REQ_ZLIB, 1));
        flags[11] = '2';
        ASSERT(distcc_start_flight(&jobs[3], &req, VCS_DIST_REQ_ZLIB, 2));
        ASSERT(distcc_start_flight(&jobs[4], &req, VCS_DIST_REQ_RAW, 1));
        ASSERT(distcc_start_flight(&jobs[5], &req, VCS_DIST_REQ_RAW, 2));
        ASSERT(mesh_distcc_test_wait_flights(6, 0, 5000u));
        req.toolchain_fp[0] ^= 1u;
        mesh_distcc_test_set_toolchain_fp(req.toolchain_fp);
        ASSERT(distcc_start_flight(&jobs[6], &req, VCS_DIST_REQ_ZLIB, 1));
        ASSERT(mesh_distcc_test_wait_flights(7, 0, 5000u));
        for (uint32_t remaining = 7; remaining > 0; remaining--) {
            mesh_distcc_test_release_flight_leader();
            ASSERT(mesh_distcc_test_wait_flights(remaining - 1u, 0, 5000u));
        }
        ASSERT(mesh_distcc_worker_wait_idle(5000u));
        for (size_t i = 0; i < 7u; i++)
            ASSERT(distcc_worker_status(jobs[i], VCS_DIST_STATUS_OK));
        ASSERT(stat(count_path, &count) == 0 && count.st_size == 8);
        mesh_distcc_worker_get_stats(&after);
        ASSERT_EQ(after.single_flight_coalesced, 31u);
        printf("  source byte, compiler flag, authenticated origin (v1 and v2), protocol version, and toolchain fingerprint each executed separately, exec_count=8, single_flight_coalesced=31\n");
        distcc_release_flights(jobs, 7);

        /* A failed leader shares its error, then the same key can execute. */
        mesh_distcc_test_set_verifier_path(verifier);
        ASSERT(distcc_write_file_all(fail_path, (const uint8_t *)"fail", 4u));
        mesh_distcc_test_pause_flight_leaders(true);
        ASSERT(distcc_start_flight(&jobs[0], &req, VCS_DIST_REQ_ZLIB, 1));
        ASSERT(distcc_start_flight(&jobs[1], &req, VCS_DIST_REQ_ZLIB, 1));
        ASSERT(distcc_finish_flights(jobs, 2, 1, VCS_DIST_STATUS_COMPILE_FAILED, true));
        ASSERT(stat(count_path, &count) == 0 && count.st_size == 9);
        distcc_release_flights(jobs, 2);
        ASSERT(unlink(fail_path) == 0);
        ASSERT(distcc_start_flight(&jobs[0], &req, VCS_DIST_REQ_ZLIB, 1));
        ASSERT(mesh_distcc_worker_wait_idle(5000u));
        ASSERT(distcc_worker_status(jobs[0], VCS_DIST_STATUS_OK));
        ASSERT(stat(count_path, &count) == 0 && count.st_size == 10);
        mesh_distcc_worker_get_stats(&after);
        ASSERT_EQ(after.single_flight_coalesced, 31u);
        printf("  failed leader and subscriber received identical errors, exec_count=9, fresh successful retry exec_count=10\n  ");
        mesh_distcc_worker_shutdown();
        mesh_distcc_worker_get_stats(&after);
        ASSERT_EQ(after.single_flight_coalesced, 0u);
        PASS();
    }
_test_next:
    mesh_distcc_test_pause_flight_leaders(false);
    (void)mesh_distcc_worker_wait_idle(5000u);
    distcc_release_flights(jobs, MESH_DISTCC_MAX_INFLIGHT);
    mesh_distcc_test_set_admit_policy(NULL, 0u);
    mesh_distcc_test_set_verifier_path(NULL);
    mesh_distcc_test_clear_toolchain_fp();
    free(object_bytes);
    return failures;
}

static bool distcc_corrupt_first_resp(const char *cache_dir)
{
    DIR *dp = opendir(cache_dir);
    if (!dp)
        return false;
    bool flipped = false;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        size_t n = strlen(de->d_name);
        if (n == 69u && strcmp(de->d_name + 64u, ".resp") == 0) {
            char path[512];
            int pn = snprintf(path, sizeof(path), "%s/%s", cache_dir, de->d_name);
            if (pn > 0 && (size_t)pn < sizeof(path)) {
                int fd = open(path, O_RDWR);
                if (fd >= 0) {
                    uint8_t b = 0;
                    if (pread(fd, &b, 1u, 16) == 1) {
                        b ^= 0xffu;
                        flipped = (pwrite(fd, &b, 1u, 16) == 1);
                    }
                    (void)close(fd);
                }
            }
            break;
        }
    }
    (void)closedir(dp);
    return flipped;
}
#endif

static int distcc_test_disk_cache_and_yield(struct distcc_loop_env *e,
                                            const char *dir)
{
    int failures = 0;
#if !defined(_WIN32)
    struct platform_host_admit_lease lb1, lb2;
    platform_host_admit_lease_init(&lb1);
    platform_host_admit_lease_init(&lb2);
    uint8_t *rbuf = NULL, *orig_obj = NULL;
    TEST("mesh_distcc worker: disk cache survives RAM clear, rejects tampered disk entry, and yields to local builds") {
        mesh_stream_test_reset();
        uint8_t fp[32];
        ASSERT(mesh_distcc_local_toolchain_fp(fp));
        char cache_dir[320], admit_dir[320];
        snprintf(cache_dir, sizeof(cache_dir), "%s/disk_cache", dir);
        snprintf(admit_dir, sizeof(admit_dir), "%s/admit_yield", dir);
        mesh_distcc_test_set_cache_dir(cache_dir);
        mesh_distcc_test_set_admit_policy(admit_dir, 4u);

        static const char k_fl[] = "-std=c23\n-O2\n-g0\n-fno-ident\n";
        static const char k_tu_a[] = "int z23_disk_persist(void){return 77;}\n";
        static const char k_tu_b[] = "int z23_yield_miss(void){return 88;}\n";
        struct vcs_dist_wire_req req;
        memset(&req, 0, sizeof(req));
        req.version = VCS_DIST_WIRE_VERSION;
        memcpy(req.toolchain_fp, fp, 32);
        req.flags_len = (uint32_t)strlen(k_fl);
        req.flags_bytes = (const uint8_t *)k_fl;
        req.preproc_len = (uint32_t)strlen(k_tu_a);
        req.preproc_bytes = (const uint8_t *)k_tu_a;

        uint8_t wire_a[512];
        size_t wlen_a = 0, rlen = 0, orig_len = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire_a, sizeof(wire_a), &wlen_a));

        /* 1. Cold compile populates both RAM and owner-private disk cache. */
        ASSERT(distcc_send_wire_and_collect(e, 30, wire_a, wlen_a, &rbuf, &rlen));
        struct vcs_dist_wire_resp resp;
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT(resp.obj_len > 0);
        orig_len = resp.obj_len;
        orig_obj = zcl_malloc(orig_len, "distcc_disk_orig");
        ASSERT(orig_obj != NULL);
        memcpy(orig_obj, resp.obj_bytes, orig_len);
        free(rbuf); rbuf = NULL;

        /* 2. Clearing RAM simulates a node restart: disk cache answers at 0 ms! */
        mesh_distcc_test_clear_ram_cache();
        struct mesh_distcc_worker_stats ws0, ws1;
        mesh_distcc_worker_get_stats(&ws0);
        ASSERT_EQ(ws0.cache_entries, 0u);
        ASSERT(distcc_send_wire_and_collect(e, 32, wire_a, wlen_a, &rbuf, &rlen));
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT_EQ(resp.elapsed_ms, (uint64_t)0);
        ASSERT_EQ(resp.obj_len, orig_len);
        ASSERT(memcmp(resp.obj_bytes, orig_obj, orig_len) == 0);
        mesh_distcc_worker_get_stats(&ws1);
        ASSERT_EQ(ws1.cache_hits, ws0.cache_hits + 1u);
        ASSERT_EQ(ws1.cache_entries, 1u);
        free(rbuf); rbuf = NULL;

        /* 3. Tampered disk entry is rejected fail-closed and recompiled cleanly. */
        mesh_distcc_test_clear_ram_cache();
        ASSERT(distcc_corrupt_first_resp(cache_dir));
        mesh_distcc_worker_get_stats(&ws0);
        ASSERT(distcc_send_wire_and_collect(e, 34, wire_a, wlen_a, &rbuf, &rlen));
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT_EQ(resp.obj_len, orig_len);
        ASSERT(memcmp(resp.obj_bytes, orig_obj, orig_len) == 0);
        mesh_distcc_worker_get_stats(&ws1);
        ASSERT_EQ(ws1.cache_misses, ws0.cache_misses + 1u);
        free(rbuf); rbuf = NULL;

        /* 4. Cross-lane yield: active LOCAL_BUILD leases make remote misses
         * return HOST_BUSY while cached TUs still serve at 0 ms. */
        ASSERT(platform_host_admit_try_acquire(admit_dir,
                                               PLATFORM_HOST_ADMIT_LOCAL_BUILD,
                                               4u, 0, 0, false, &lb1));
        ASSERT(platform_host_admit_try_acquire(admit_dir,
                                               PLATFORM_HOST_ADMIT_LOCAL_BUILD,
                                               4u, 0, 0, false, &lb2));
        ASSERT(distcc_send_wire_and_collect(e, 36, wire_a, wlen_a, &rbuf, &rlen));
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT_EQ(resp.elapsed_ms, (uint64_t)0);
        free(rbuf); rbuf = NULL;
        req.preproc_len = (uint32_t)strlen(k_tu_b);
        req.preproc_bytes = (const uint8_t *)k_tu_b;
        uint8_t wire_b[512];
        size_t wlen_b = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire_b, sizeof(wire_b), &wlen_b));
        mesh_distcc_worker_get_stats(&ws0);
        ASSERT(distcc_send_wire_and_collect(e, 38, wire_b, wlen_b, &rbuf, &rlen));
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_HOST_BUSY);
        mesh_distcc_worker_get_stats(&ws1);
        ASSERT_EQ(ws1.admit_busy, ws0.admit_busy + 1u);
        free(rbuf); rbuf = NULL;

        /* Releasing LOCAL_BUILD leases allows k_tu_b to compile cleanly. */
        platform_host_admit_release(&lb2);
        platform_host_admit_release(&lb1);
        ASSERT(distcc_send_wire_and_collect(e, 40, wire_b, wlen_b, &rbuf, &rlen));
        ASSERT(vcs_dist_wire_resp_decode(rbuf, rlen, &resp));
        ASSERT_EQ(resp.status, (uint32_t)VCS_DIST_STATUS_OK);
        free(rbuf); rbuf = NULL;
        PASS();
    }
_test_next:
    platform_host_admit_release(&lb2);
    platform_host_admit_release(&lb1);
    free(rbuf);
    free(orig_obj);
    mesh_distcc_test_set_admit_policy(NULL, 0u);
    mesh_distcc_test_set_cache_dir(NULL);
#else
    (void)e;
    (void)dir;
#endif
    return failures;
}

static int distcc_test_cost_aware_ranking(void)
{
    int failures = 0;
    TEST("mesh_distcc ipc: least-loaded EWMA scheduler ranks fast peer first and spills over under load") {
        mesh_distcc_shutdown();
        uint8_t fast_pk[32], slow_pk[32];
        memset(fast_pk, 0x11, 32);
        memset(slow_pk, 0x22, 32);

        /* Unmeasured peers preserve round-robin ticket spread. */
        uint8_t pair[2][32];
        memcpy(pair[0], fast_pk, 32);
        memcpy(pair[1], slow_pk, 32);
        mesh_distcc_test_ipc_rank_peers(pair, 2, 1u);
        ASSERT(memcmp(pair[0], slow_pk, 32) == 0);

        /* Record fast (20 ms) vs slow (200 ms) observed completions. */
        mesh_distcc_test_ipc_peer_begin(fast_pk);
        mesh_distcc_test_ipc_peer_end(fast_pk, true, 20u, 4096u);
        mesh_distcc_test_ipc_peer_begin(slow_pk);
        mesh_distcc_test_ipc_peer_end(slow_pk, true, 200u, 2048u);

        struct mesh_distcc_ipc_stats st;
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.dispatched, (uint64_t)2);
        ASSERT_EQ(st.remote_ok, (uint64_t)2);
        ASSERT_EQ(st.remote_fail, (uint64_t)0);
        ASSERT_EQ(st.remote_obj_bytes, (uint64_t)6144);
        ASSERT_EQ(st.active_inflight, 0u);

        /* Fast idle peer (score 20) beats slow idle peer (score 200) even on ticket=1. */
        memcpy(pair[0], fast_pk, 32);
        memcpy(pair[1], slow_pk, 32);
        mesh_distcc_test_ipc_rank_peers(pair, 2, 1u);
        ASSERT(memcmp(pair[0], fast_pk, 32) == 0);

        /* Saturating fast peer with 10 in-flight TUs (score 11*20 = 220 > 200)
         * automatically spills next TU to idle slow peer. */
        for (int i = 0; i < 10; i++)
            mesh_distcc_test_ipc_peer_begin(fast_pk);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.active_inflight, 10u);

        memcpy(pair[0], fast_pk, 32);
        memcpy(pair[1], slow_pk, 32);
        mesh_distcc_test_ipc_rank_peers(pair, 2, 0u);
        ASSERT(memcmp(pair[0], slow_pk, 32) == 0);

        for (int i = 0; i < 10; i++)
            mesh_distcc_test_ipc_peer_end(fast_pk, false, 50u, 0u);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.active_inflight, 0u);
        ASSERT_EQ(st.remote_fail, (uint64_t)10);
        PASS();
    }
_test_next:
    mesh_distcc_shutdown();
    return failures;
}

static void distcc_test_measure_peer(const uint8_t pk[32], uint64_t elapsed_ms)
{
    mesh_distcc_test_ipc_peer_begin(pk);
    mesh_distcc_test_ipc_peer_end(pk, true, elapsed_ms, 4096u);
}

static struct vcs_dist_wire_req distcc_test_affinity_request(uint32_t tu,
                                                             char preproc[64])
{
    static const uint8_t flags[] = "-std=c23\n-O2\n";
    size_t len = (size_t)snprintf(preproc, 64,
                                  "int affinity_tu(void) { return %u; }\n", tu);
    struct vcs_dist_wire_req req = {
        .version = VCS_DIST_WIRE_VERSION,
        .flags_len = sizeof(flags) - 1u,
        .flags_bytes = flags,
        .preproc_len = (uint32_t)len,
        .preproc_bytes = (const uint8_t *)preproc,
    };
    memset(req.toolchain_fp, 0x42, 32);
    sha3_256(flags, req.flags_len, req.flags_sha3);
    sha3_256((const uint8_t *)preproc, len, req.preproc_sha3);
    return req;
}

static int distcc_test_affinity_stability(void)
{
    int failures = 0;
    TEST("mesh_distcc ipc: rendezvous affinity survives reorder, addition and removal") {
        enum { TUS = 100 };
        const uint8_t peers[4][32] = {{1}, {2}, {3}, {4}};
        uint8_t order[TUS][3][32];
        size_t add_stable = 0;
        size_t remove_stable = 0;
        for (size_t i = 0; i < 4; i++)
            distcc_test_measure_peer(peers[i], 100u);

        for (uint32_t i = 0; i < TUS; i++) {
            char preproc[64];
            const struct vcs_dist_wire_req req = distcc_test_affinity_request(i, preproc);
            memcpy(order[i], peers, sizeof(order[i]));
            ASSERT_EQ(mesh_distcc_test_ipc_rank_request(order[i], 3, i, &req, false), 3u);

            uint8_t expanded[4][32];
            memcpy(expanded, peers, sizeof(expanded));
            ASSERT_EQ(mesh_distcc_test_ipc_rank_request(expanded, 4, i, &req, false), 4u);
            if (memcmp(expanded[0], order[i][0], 32) == 0)
                add_stable++;
            else
                ASSERT(memcmp(expanded[0], peers[3], 32) == 0);

            /* Remove a different member than the one just added. The next
             * surviving HRW rank must take over exactly when the home leaves. */
            uint8_t reduced[3][32];
            memcpy(reduced, peers + 1, sizeof(reduced));
            ASSERT_EQ(mesh_distcc_test_ipc_rank_request(reduced, 3, i, &req, false), 3u);
            bool home_removed = memcmp(expanded[0], peers[0], 32) == 0;
            ASSERT(memcmp(reduced[0], expanded[home_removed ? 1 : 0], 32) == 0);
            if (!home_removed)
                remove_stable++;
        }

        for (uint32_t i = 0; i < TUS; i++) {
            uint32_t tu = (i * 37u + 11u) % TUS;
            char preproc[64];
            struct vcs_dist_wire_req req = distcc_test_affinity_request(tu, preproc);
            static const uint8_t equivalent_flags[] = "\n-std=c23\n\n-O2";
            req.flags_bytes = equivalent_flags;
            req.flags_len = sizeof(equivalent_flags) - 1u;
            sha3_256(equivalent_flags, req.flags_len, req.flags_sha3);
            uint8_t permuted[3][32];
            for (size_t j = 0; j < 3; j++)
                memcpy(permuted[j], peers[2u - j], 32);
            ASSERT_EQ(mesh_distcc_test_ipc_rank_request(permuted, 3, TUS + i, &req, false), 3u);
            ASSERT(memcmp(permuted, order[tu], sizeof(permuted)) == 0);
        }
        ASSERT(add_stable >= 60u && add_stable <= 90u);
        ASSERT(remove_stable >= 60u && remove_stable <= 90u);
        printf("reordered %u/%u, addition %zu/%u, removal %zu/%u... ",
               (unsigned)TUS, (unsigned)TUS, add_stable, (unsigned)TUS,
               remove_stable, (unsigned)TUS);
        PASS();
    }
_test_next:
    mesh_distcc_ipc_cooldown_reset();
    return failures;
}

static int distcc_test_affinity_overflow(void)
{
    int failures = 0;
    TEST("mesh_distcc ipc: rendezvous home yields on either load bound") {
        uint8_t peers[3][32] = {{1}, {2}, {3}};
        char preproc[64];
        const struct vcs_dist_wire_req req = distcc_test_affinity_request(0, preproc);
        for (size_t i = 0; i < 3; i++)
            distcc_test_measure_peer(peers[i], 100u);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 3, 0, &req, false), 3u);
        uint8_t home[32], next[32];
        memcpy(home, peers[0], 32);
        memcpy(next, peers[1], 32);

        mesh_distcc_test_ipc_peer_begin(home);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 3, 1, &req, false), 3u);
        ASSERT(memcmp(peers[0], home, 32) == 0); /* Exactly twice the best score. */
        mesh_distcc_test_ipc_peer_begin(home);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 3, 2, &req, false), 3u);
        ASSERT(memcmp(peers[0], next, 32) == 0); /* Score bound alone exceeded. */

        /* Increase both alternatives' EWMA to 200 ms. With 3 in flight,
         * the home meets the score bound and exceeds the inflight bound. */
        mesh_distcc_test_ipc_peer_begin(home);
        distcc_test_measure_peer(peers[0], 500u);
        distcc_test_measure_peer(peers[1], 500u);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 3, 3, &req, false), 3u);
        ASSERT(memcmp(peers[0], next, 32) == 0);

        mesh_distcc_test_ipc_peer_end(home, false, 0, 0);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 3, 4, &req, false), 3u);
        ASSERT(memcmp(peers[0], home, 32) == 0);
        mesh_distcc_test_ipc_peer_end(home, false, 0, 0);
        /* This completion leaves the home idle with a 500 ms EWMA. */
        mesh_distcc_test_ipc_peer_end(home, true, 1700u, 4096u);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 3, 5, &req, false), 3u);
        ASSERT(memcmp(peers[0], next, 32) == 0);
        PASS();
    }
_test_next:
    mesh_distcc_ipc_cooldown_reset();
    return failures;
}

static int distcc_test_affinity_probe_and_health(void)
{
    int failures = 0;
    TEST("mesh_distcc ipc: rendezvous skips quarantined and cooling peers and probes new peers") {
        uint8_t peers[3][32] = {{1}, {2}, {3}};
        char preproc[64];
        const struct vcs_dist_wire_req req = distcc_test_affinity_request(0, preproc);
        distcc_test_measure_peer(peers[0], 300u);
        distcc_test_measure_peer(peers[1], 300u);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 2, 0, &req, false), 2u);
        uint8_t home[32], next[32], fresh[32] = {3};
        memcpy(home, peers[0], 32);
        memcpy(next, peers[1], 32);

        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 3, 1, &req, true), 3u);
        ASSERT(memcmp(peers[0], fresh, 32) == 0);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 1, 2, &req, true), 0u);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 3, 2, &req, false), 3u);
        ASSERT(memcmp(peers[0], home, 32) == 0);
        ASSERT(memcmp(peers[2], fresh, 32) == 0);
        mesh_distcc_test_ipc_peer_end(fresh, true, 300u, 4096u);

        mesh_distcc_record_quarantine(home, req.toolchain_fp);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 2, 3, &req, false), 1u);
        ASSERT(memcmp(peers[0], next, 32) == 0);
        mesh_distcc_quarantine_reset();
        memcpy(peers[1], home, 32);
        distcc_test_measure_peer(home, 300u);
        distcc_test_measure_peer(next, 300u);

        mesh_distcc_test_set_busy_clock(10000);
        mesh_distcc_test_record_busy_result(home, true);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 2, 4, &req, false), 1u);
        ASSERT(memcmp(peers[0], next, 32) == 0);
        memcpy(peers[1], home, 32);
        mesh_distcc_test_set_busy_clock(10500);
        ASSERT_EQ(mesh_distcc_test_ipc_rank_request(peers, 2, 5, &req, false), 2u);
        ASSERT(memcmp(peers[0], home, 32) == 0);
        PASS();
    }
_test_next:
    mesh_distcc_quarantine_reset();
    mesh_distcc_test_set_busy_clock(-1);
    mesh_distcc_ipc_cooldown_reset();
    return failures;
}

int mesh_distcc_test_service_cases(void)
{
    int failures = 0;
    failures += distcc_test_cost_aware_ranking();
    failures += distcc_test_affinity_stability();
    failures += distcc_test_affinity_overflow();
    failures += distcc_test_affinity_probe_and_health();
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_distcc", "service");
    struct distcc_loop_env env;
    if (!distcc_loop_open(&env, dir, false)) {
        printf("  mesh_distcc: loopback fixture setup... FAIL\n");
        distcc_loop_close(&env);
        return 1;
    }
    failures += distcc_test_refusals(&env);
    failures += distcc_test_confined_parity(&env, dir);
    failures += distcc_test_host_admit(&env, dir);
#if !defined(_WIN32)
    failures += distcc_test_worker_concurrency(&env);
    failures += distcc_test_single_flight(dir);
#endif
    failures += distcc_test_disk_cache_and_yield(&env, dir);
    distcc_loop_close(&env);
    return failures;
}
