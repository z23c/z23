/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: hardening tests for distcc.sock IPC asymmetric pairing, concurrent
 * client failover under a single monotonic deadline, bounded local fallback,
 * and instant stop cancellation. */
#include "test/test_core.h"
#include "../../../engine/composition/src/mesh_distcc_internal.h"
#include "base/safe_alloc.h"
#include "chain/chainparams.h"
#include "config/boot_internal.h"
#include "config/mesh_distcc.h"
#include "config/mesh_stream.h"
#include "config/runtime.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "net/protocol.h"
#include "platform/time_compat.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"
#include "util/spawn.h"
#include "vcs/dist_compile_wire.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

struct h_peer {
    struct p2p_node *node;
    struct send_segment *queue;
    struct noise_transport *ini, *res;
    uint8_t pub[32];
    size_t open_hits;
};

struct h_env {
    struct mesh_term_fixture f;
    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a, *b, *nodes[4];
    struct send_segment *a_queue, *b_queue;
    struct h_peer silent[2];
    size_t silent_n;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    bool open;
};

struct h_unit {
    char src[160], obj[160], dep[160], err[160], cache[160], loc[160];
};

static bool h_insert_pair(struct node_db *ndb, const uint8_t genesis[32],
                          const uint8_t master_pub[32],
                          const uint8_t peer_pub[32], uint32_t cap_mask)
{
    struct db_mesh_pairing row = {
        .auth_mode = MESH_PAIR_AUTH_OWNER_KEY, .capability_mask = cap_mask,
        .delegation_sequence = 1, .paired_at = INT64_C(1),
        .expires_at = INT64_C(4102444800),
    };
    memcpy(row.network_genesis, genesis, 32);
    memcpy(row.peer_master_pubkey, master_pub, 32);
    memcpy(row.peer_noise_pubkey, peer_pub, 32);
    return mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                                  row.peer_noise_pubkey, row.pairing_id) &&
           db_mesh_pairing_insert(ndb, &row);
}

static bool h_read_all(const char *path, uint8_t **out, size_t *len)
{
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) return false;
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = zcl_malloc(sz + 1u, "distcc_h_read");
    FILE *f = buf ? fopen(path, "rb") : NULL;
    size_t got = (f && sz) ? fread(buf, 1, sz, f) : 0;
    bool ok = f && !ferror(f) && fclose(f) == 0 && got == sz;
    if (!ok) { free(buf); return false; }
    buf[sz] = '\0';
    *out = buf;
    *len = sz;
    return true;
}

static bool h_write_all(const char *path, const char *text)
{
    size_t len = strlen(text), off = 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    while (off < len) {
        ssize_t w = write(fd, text + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { (void)close(fd); return false; }
        off += (size_t)w;
    }
    return close(fd) == 0;
}

static size_t h_take_frame(struct p2p_node *from, struct send_segment *sentinel,
                           struct noise_transport *to_tr, uint8_t *out,
                           size_t out_cap, bool *more)
{
    zcl_mutex_lock(&from->cs_send);
    struct send_segment *seg = sentinel->next;
    if (seg) {
        sentinel->next = seg->next;
        if (from->send_tail == seg) from->send_tail = sentinel;
        from->send_size = (from->send_size >= seg->size) ? (from->send_size - seg->size) : 0;
        from->send_offset = 0;
    }
    zcl_mutex_unlock(&from->cs_send);
    *more = (seg != NULL);
    if (!seg) return 0;
    uint8_t *wire = NULL, *plain = NULL;
    size_t wire_len = 0, plain_len = 0, moved = 0;
    if (noise_transport_feed(to_tr, seg->data, seg->size, &wire, &wire_len,
                             &plain, &plain_len) &&
        wire_len == 0 && plain_len > MSG_HEADER_SIZE &&
        memcmp(plain + MESSAGE_START_SIZE, "zpkgswm", 7) == 0) {
        size_t plen = plain_len - MSG_HEADER_SIZE;
        if (plen <= out_cap) { memcpy(out, plain + MSG_HEADER_SIZE, plen); moved = plen; }
    }
    free(wire); free(plain); send_segment_free(seg);
    return moved;
}

static void h_pump_link(struct p2p_node *from, struct send_segment *sentinel,
                        struct noise_transport *to_tr, struct msg_processor *mp,
                        struct p2p_node *to, struct boot_svc_ctx *svc)
{
    for (;;) {
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        bool more = false;
        size_t n = h_take_frame(from, sentinel, to_tr, frame, sizeof(frame), &more);
        if (!more) break;
        if (n > 0) (void)mesh_stream_frame(mp, to, frame, n, svc);
    }
}

static void h_pump_step(struct h_env *e)
{
    h_pump_link(e->a, e->a_queue, e->f.res_term, &e->mp, e->b, &e->svc);
    h_pump_link(e->b, e->b_queue, e->f.term_peer.ini, &e->mp, e->a, &e->svc);
    for (size_t i = 0; i < e->silent_n; i++) {
        struct h_peer *sp = &e->silent[i];
        if (!sp->node || !sp->queue || !sp->res) continue;
        for (;;) {
            uint8_t frame[MESH_LOOP_WIRE_MAX], kind = 0;
            uint64_t sid = 0;
            bool more = false;
            size_t n = h_take_frame(sp->node, sp->queue, sp->res, frame, sizeof(frame), &more);
            if (!more) break;
            if (n > 0 && mesh_stream_test_read_header(frame, n, &kind, &sid) &&
                kind == MESH_STREAM_KIND_OPEN)
                sp->open_hits++;
        }
    }
    mesh_distcc_test_tick();
}

static bool h_env_open(struct h_env *e, const char *dir)
{
    memset(e, 0, sizeof(*e));
    if (!mesh_term_fixture_open(&e->f, dir)) return false;
    e->open = true;
    zcl_mutex_init(&e->nm.cs_nodes);
    zcl_mutex_init(&e->nm.cs_last_node_id);
    struct net_address addr = { .svc.port = 18133 };
    e->a = p2p_node_create(&e->nm, ZCL_INVALID_SOCKET, &addr, "h-a", false);
    e->b = p2p_node_create(&e->nm, ZCL_INVALID_SOCKET, &addr, "h-b", true);
    e->a_queue = e->a ? mesh_loop_sentinel(e->a) : NULL;
    e->b_queue = e->b ? mesh_loop_sentinel(e->b) : NULL;
    e->mp.net_mgr = &e->nm;
    e->mp.params = chain_params_get();
    if (!e->a_queue || !e->b_queue || !e->mp.params) return false;
    e->a->transport = e->f.term_peer.ini;
    e->b->transport = e->f.res_term;
    e->a->state = e->b->state = PEER_HANDSHAKE_COMPLETE;
    e->nodes[0] = e->a; e->nodes[1] = e->b;
    e->nm.nodes = e->nodes; e->nm.num_nodes = 2; e->nm.noise_enabled = true;
    e->svc.msg_processor = &e->mp; e->svc.datadir = dir;
    e->dbsvc.node_db = &e->f.ndb; e->dbsvc.started = true;
    e->runtime.db_service = &e->dbsvc; e->svc.runtime = e->runtime;
    /* Asymmetric real-world pairing: client row holds STATUS_READ only; server
     * row grants COMPILE to the client. */
    if (!h_insert_pair(&e->f.ndb, e->f.genesis, e->f.resp_noise_pub,
                       e->f.term_peer.noise_pub,
                       MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_COMPILE) ||
        !h_insert_pair(&e->f.ndb, e->f.genesis, e->f.term_peer.noise_pub,
                       e->f.resp_noise_pub, MESH_PAIRING_CAP_STATUS_READ))
        return false;
    mesh_stream_test_reset();
    app_runtime_set_current(&e->svc.runtime);
    mesh_stream_test_bind(&e->svc);
    mesh_distcc_quarantine_reset();
    mesh_distcc_test_set_ipc_timeouts(0, 0);
    mesh_distcc_wire(&e->svc);
    return true;
}

static bool h_env_add_silent(struct h_env *e, uint8_t sa, uint8_t sb)
{
    if (e->silent_n >= 2u || e->nm.num_nodes >= 4u) return false;
    struct h_peer *sp = &e->silent[e->silent_n];
    uint8_t ini_priv[32], res_priv[32];
    mesh_term_fill32(ini_priv, sa);
    mesh_term_fill32(res_priv, sb);
    struct noise_transport_snapshot snap = {0};
    if (!mesh_term_handshake(ini_priv, res_priv, &sp->ini, &sp->res) ||
        !noise_transport_snapshot(sp->ini, &snap) || !snap.established)
        return false;
    memcpy(sp->pub, snap.remote_static, 32);
    struct net_address addr = { .svc.port = (uint16_t)(18140 + e->silent_n) };
    sp->node = p2p_node_create(&e->nm, ZCL_INVALID_SOCKET, &addr, "h-sil", false);
    sp->queue = sp->node ? mesh_loop_sentinel(sp->node) : NULL;
    if (!sp->queue) return false;
    sp->node->transport = sp->ini;
    sp->node->state = PEER_HANDSHAKE_COMPLETE;
    zcl_mutex_lock(&e->nm.cs_nodes);
    e->nodes[e->nm.num_nodes++] = sp->node;
    zcl_mutex_unlock(&e->nm.cs_nodes);
    e->silent_n++;
    return h_insert_pair(&e->f.ndb, e->f.genesis, e->f.resp_noise_pub,
                         sp->pub, MESH_PAIRING_CAP_STATUS_READ);
}

static void h_env_close(struct h_env *e)
{
    mesh_distcc_test_set_ipc_timeouts(0, 0);
    mesh_distcc_shutdown();
    mesh_stream_test_bind(NULL);
    mesh_stream_test_reset();
    app_runtime_set_current(NULL);
    if (e->a && e->a_queue) mesh_loop_free_queue(e->a, e->a_queue);
    if (e->b && e->b_queue) mesh_loop_free_queue(e->b, e->b_queue);
    free(e->a_queue); free(e->b_queue);
    if (e->a) p2p_node_release(e->a);
    if (e->b) p2p_node_release(e->b);
    for (size_t i = 0; i < e->silent_n; i++) {
        if (e->silent[i].node && e->silent[i].queue)
            mesh_loop_free_queue(e->silent[i].node, e->silent[i].queue);
        free(e->silent[i].queue);
        if (e->silent[i].node) p2p_node_release(e->silent[i].node);
        if (e->silent[i].ini) noise_transport_free(e->silent[i].ini);
        if (e->silent[i].res) noise_transport_free(e->silent[i].res);
    }
    if (e->open) {
        zcl_mutex_destroy(&e->nm.cs_nodes);
        zcl_mutex_destroy(&e->nm.cs_last_node_id);
        mesh_term_fixture_close(&e->f);
    }
}

static void h_unit_init(struct h_unit *u, const char *dir, const char *tag)
{
    snprintf(u->src, sizeof(u->src), "%s/%s.c", dir, tag);
    snprintf(u->obj, sizeof(u->obj), "%s/%s.o", dir, tag);
    snprintf(u->dep, sizeof(u->dep), "%s/%s.d", dir, tag);
    snprintf(u->err, sizeof(u->err), "%s/%s.err", dir, tag);
    snprintf(u->cache, sizeof(u->cache), "%s/c_%s", dir, tag);
    snprintf(u->loc, sizeof(u->loc), "%s/%s_loc.o", dir, tag);
}
static pid_t h_spawn_zcc(const char *sock, const struct h_unit *u)
{
    pid_t pid = fork();
    if (pid != 0) return pid;
    int efd = open(u->err, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (efd >= 0) { (void)dup2(efd, STDERR_FILENO); (void)close(efd); }
    (void)setenv("ZCC_DIR", u->cache, 1); (void)setenv("ZCL_DISTCC", "1", 1);
    (void)setenv("ZCL_DISTCC_SOCK", sock, 1); (void)setenv("ZCL_DISTCC_VERBOSE", "1", 1);
    (void)unsetenv("ZCC_VERIFIED"); (void)unsetenv("ZCC_DISABLE"); (void)unsetenv("ZCC_AUDIT");
    execl("build/bin/zcc", "build/bin/zcc", "cc", "-std=c23", "-O2",
          "-g0", "-fno-ident", "-frandom-seed=z23_distcc_h",
          "-MD", "-MF", u->dep, "-c", u->src, "-o", u->obj, (char *)NULL);
    _exit(127);
}

static bool h_wait_pids(struct h_env *e, pid_t *pids, int *sts, size_t n,
                        int64_t timeout_ms)
{
    bool done[3] = { false, false, false };
    size_t left = n;
    int64_t dl = platform_time_monotonic_ms() + timeout_ms;
    while (left > 0) {
        h_pump_step(e);
        for (size_t i = 0; i < n; i++) {
            if (!done[i] && waitpid(pids[i], &sts[i], WNOHANG) == pids[i]) {
                done[i] = true; left--;
            }
        }
        if (left == 0) return true;
        if (platform_time_monotonic_ms() >= dl) {
            for (size_t i = 0; i < n; i++)
                if (!done[i]) (void)waitpid(pids[i], &sts[i], 0);
            return false;
        }
        (void)poll(NULL, 0, 5);
    }
    return true;
}

static bool h_verify_parity(const struct h_unit *u, bool expect_remote)
{
    uint8_t *err_txt = NULL, *rem_b = NULL, *loc_b = NULL;
    size_t err_n = 0, rem_n = 0, loc_n = 0;
    bool saw = h_read_all(u->err, &err_txt, &err_n) &&
               strstr((const char *)err_txt, "zcc: distcc remote ok") != NULL;
    free(err_txt);
    if (expect_remote && !saw) return false;
    const char *cc_argv[] = {
        "/usr/bin/cc", "-std=c23", "-O2", "-g0", "-fno-ident",
        "-frandom-seed=z23_distcc_h", "-c", u->src, "-o", u->loc, NULL
    };
    char out_txt[256];
    if (zcl_spawn_capture(cc_argv, out_txt, sizeof(out_txt), 15000) != 0)
        return false;
    bool ok = h_read_all(u->obj, &rem_b, &rem_n) &&
              h_read_all(u->loc, &loc_b, &loc_n) &&
              rem_n > 20u && rem_n == loc_n && memcmp(rem_b, loc_b, rem_n) == 0;
    free(rem_b); free(loc_b);
    return ok;
}

static bool h_count_exchange(const uint8_t *wire, size_t len,
                             uint8_t **resp, size_t *resp_len, void *ctx)
{
    (void)wire;
    (void)len;
    (void)resp;
    (void)resp_len;
    (*(size_t *)ctx)++;
    return false;
}

static int h_run_probe_codec(void)
{
    int failures = 0;
    size_t exchanges = 0;
    struct mesh_distcc_remote_result result = {0};
    TEST("mesh_distcc ipc: verified probe matches canonical bytes and raw clients reject stale digests") {
        static const uint8_t flags[] = "-std=c23\n-O2\n";
        static const uint8_t tu[] = "int probe_test(void) { return 23; }\n";
        struct vcs_dist_wire_req req = {
            .flags_bytes = flags, .flags_len = sizeof(flags) - 1u,
            .preproc_bytes = tu, .preproc_len = sizeof(tu) - 1u,
            .toolchain_fp = {0x23, 0x42},
        }, decoded;
        uint8_t raw[512], canonical[512], probe[512];
        size_t len = 0, probe_len = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, raw, sizeof(raw), &len));
        ASSERT(vcs_dist_wire_req_decode_probe(raw, len, &decoded, probe));
        memcpy(probe + VCS_DIST_WIRE_MESH_HDR_LEN, decoded.flags_bytes, decoded.flags_len);
        ASSERT(vcs_dist_wire_mesh_req_encode(&req, VCS_DIST_REQ_CACHE_PROBE,
                                             canonical, sizeof(canonical), &probe_len));
        ASSERT_EQ(probe_len, VCS_DIST_WIRE_MESH_HDR_LEN + req.flags_len);
        ASSERT(memcmp(probe, canonical, probe_len) == 0);

        /* A public caller can mutate borrowed data after successful decode. */
        const uint8_t peer[32] = {0x23, 0x51};
        mesh_distcc_test_set_exchange(h_count_exchange, &exchanges);
        raw[len - 1u] ^= 1u;
        ASSERT(!mesh_distcc_compile_remote(peer, &decoded, 5000u, &result));
        ASSERT(strcmp(result.error, "encode_failed") == 0);
        ASSERT_EQ(exchanges, 0u);
        ASSERT(!vcs_dist_wire_req_decode_probe(raw, len, &decoded, probe));
        raw[len - 1u] ^= 1u;
        raw[VCS_DIST_WIRE_REQ_HDR_LEN] ^= 1u;
        ASSERT(!vcs_dist_wire_req_decode_probe(raw, len, &decoded, probe));
        PASS();
    }
_test_next:
    mesh_distcc_test_set_exchange(NULL, NULL);
    mesh_distcc_remote_result_free(&result);
    return failures;
}

static int h_send_raw_req(const char *sock_path, bool corrupt_tu)
{
    static const char k_flags[] = "-std=c23\n-O2\n";
    static const char k_tu[] = "int z23_stop_test(void) { return 42; }\n";
    struct vcs_dist_wire_req req = {
        .version = VCS_DIST_WIRE_VERSION, .flags_len = (uint32_t)strlen(k_flags),
        .preproc_len = (uint32_t)strlen(k_tu),
        .flags_bytes = (const uint8_t *)k_flags,
        .preproc_bytes = (const uint8_t *)k_tu,
    };
    uint8_t wire[512];
    size_t wlen = 0;
    if (!mesh_distcc_local_toolchain_fp(req.toolchain_fp) ||
        !vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &wlen))
        return -1;
    if (corrupt_tu)
        wire[wlen - 1u] ^= 1u;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        write(fd, wire, wlen) != (ssize_t)wlen) { (void)close(fd); return -1; }
    return fd;
}

struct h_ipc_gate {
    zcl_mutex_t mu;
    zcl_cond_t cv;
    size_t entered;
    bool released;
};

static bool h_gated_handler(const struct vcs_dist_wire_req *req,
                            uint8_t **wire, size_t *len, void *ctx)
{
    (void)req;
    struct h_ipc_gate *gate = ctx;
    zcl_mutex_lock(&gate->mu);
    gate->entered++;
    zcl_cond_broadcast(&gate->cv);
    while (!gate->released)
        zcl_cond_wait(&gate->cv, &gate->mu);
    zcl_mutex_unlock(&gate->mu);
    return mesh_distcc_encode_status_resp(VCS_DIST_STATUS_OK, 0, 0,
                                          NULL, 0, wire, len);
}

static bool h_wait_ipc_handlers(struct h_ipc_gate *gate, size_t count)
{
    int64_t deadline = platform_time_monotonic_ms() + 5000;
    zcl_mutex_lock(&gate->mu);
    while (gate->entered < count) {
        int64_t remaining = deadline - platform_time_monotonic_ms();
        if (remaining <= 0)
            break;
        (void)mesh_distcc_cond_wait_ms(&gate->cv, &gate->mu,
                                       (uint32_t)remaining);
    }
    bool ready = gate->entered == count;
    zcl_mutex_unlock(&gate->mu);
    return ready;
}

static void h_release_ipc_handlers(struct h_ipc_gate *gate)
{
    zcl_mutex_lock(&gate->mu);
    gate->released = true;
    zcl_cond_broadcast(&gate->cv);
    zcl_mutex_unlock(&gate->mu);
}

static bool h_ipc_reply_status(int fd, enum vcs_dist_wire_status status)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    uint8_t wire[VCS_DIST_WIRE_RESP_HDR_LEN];
    struct vcs_dist_wire_resp resp;
    return poll(&pfd, 1, 5000) == 1 &&
           recv(fd, wire, sizeof(wire), MSG_WAITALL) == (ssize_t)sizeof(wire) &&
           vcs_dist_wire_resp_decode(wire, sizeof(wire), &resp) &&
           resp.status == (uint32_t)status;
}

static int h_run_ipc_concurrency(const char *sock)
{
    int failures = 0;
    struct h_ipc_gate gate = {0};
    zcl_mutex_init(&gate.mu);
    zcl_cond_init(&gate.cv);
    int clients[33];
    size_t opened = 0;
    TEST("mesh_distcc ipc: 32 concurrent handlers and a queued 33rd request") {
        ASSERT(mesh_distcc_ipc_start(sock, h_gated_handler, &gate));
        while (opened < 33u) {
            int fd = h_send_raw_req(sock, false);
            ASSERT(fd >= 0);
            clients[opened++] = fd;
        }
        ASSERT(h_wait_ipc_handlers(&gate, 32u));
        h_release_ipc_handlers(&gate);
        for (size_t i = 0; i < opened; i++)
            ASSERT(h_ipc_reply_status(clients[i], VCS_DIST_STATUS_OK));
        PASS();
    }
_test_next:
    h_release_ipc_handlers(&gate);
    mesh_distcc_ipc_stop();
    for (size_t i = 0; i < opened; i++)
        (void)close(clients[i]);
    zcl_cond_destroy(&gate.cv);
    zcl_mutex_destroy(&gate.mu);
    return failures;
}

static int h_run_outbound_stream_limit(struct h_env *e)
{
    int failures = 0;
    TEST("mesh_distcc: asymmetric STATUS_READ peer permits 32 outbound streams") {
        mesh_stream_test_reset();
        for (size_t i = 0; i < 32u; i++)
            ASSERT_EQ(mesh_stream_open(MESH_DISTCC_SERVICE_NAME,
                                       e->f.resp_noise_pub, 0, NULL, 0, NULL, NULL),
                      MESH_STREAM_OK);
        ASSERT_EQ(mesh_stream_open(MESH_DISTCC_SERVICE_NAME,
                                   e->f.resp_noise_pub, 0, NULL, 0, NULL, NULL),
                  MESH_STREAM_REFUSED_CAP);
        PASS();
    }
_test_next:
    mesh_loop_discard(e->a, e->a_queue, e->f.res_term);
    mesh_stream_test_reset();
    return failures;
}

static int h_run_failover_cases(struct h_env *e, const char *dir, const char *sock)
{
    int failures = 0;
    struct h_unit u0, u1, u2;
    h_unit_init(&u0, dir, "asym"); h_unit_init(&u1, dir, "conc1"); h_unit_init(&u2, dir, "conc2");
    TEST("mesh_distcc ipc: a corrupt TU never reaches peer selection") {
        mesh_distcc_status_t before, after;
        mesh_distcc_ipc_get_stats(&before);
        int fd = h_send_raw_req(sock, true);
        ASSERT(fd >= 0);
        bool malformed = h_ipc_reply_status(fd, VCS_DIST_STATUS_MALFORMED);
        (void)close(fd);
        ASSERT(malformed);
        mesh_distcc_ipc_get_stats(&after);
        ASSERT_EQ(after.dispatched, before.dispatched);
        PASS();
    }
    TEST("mesh_distcc ipc: asymmetric STATUS_READ client compiles remotely bit-for-bit") {
        ASSERT(h_write_all(u0.src, "int z23_asym(int x) { return x * 3 + 1; }\n"));
        pid_t p = h_spawn_zcc(sock, &u0);
        int st = 0;
        ASSERT(p > 0 && h_wait_pids(e, &p, &st, 1, 15000));
        ASSERT(WIFEXITED(st) && WEXITSTATUS(st) == 0 && h_verify_parity(&u0, true));
        PASS();
    }
    TEST("mesh_distcc ipc: simultaneous clients fail over past silent peer under bounded deadline") {
        ASSERT(h_env_add_silent(e, 0x31, 0x42));
        mesh_distcc_quarantine_reset();
        mesh_distcc_test_set_ipc_timeouts(2500u, 300u);
        struct h_unit u2b;
        h_unit_init(&u2b, dir, "conc3");
        ASSERT(h_write_all(u1.src, "int z23_c1(int x) { return x + 11; }\n"));
        ASSERT(h_write_all(u2.src, "int z23_c2(int x) { return x - 29; }\n"));
        ASSERT(h_write_all(u2b.src, "int z23_c3(int x) { return x * 9; }\n"));
        pid_t pids[3] = { h_spawn_zcc(sock, &u1), h_spawn_zcc(sock, &u2), h_spawn_zcc(sock, &u2b) };
        int sts[3] = { 0, 0, 0 };
        ASSERT(pids[0] > 0 && pids[1] > 0 && pids[2] > 0 && h_wait_pids(e, pids, sts, 3, 10000));
        ASSERT(e->silent[0].open_hits >= 1u);
        ASSERT(WIFEXITED(sts[0]) && WEXITSTATUS(sts[0]) == 0 && h_verify_parity(&u1, true));
        ASSERT(WIFEXITED(sts[1]) && WEXITSTATUS(sts[1]) == 0 && h_verify_parity(&u2, true));
        ASSERT(WIFEXITED(sts[2]) && WEXITSTATUS(sts[2]) == 0 && h_verify_parity(&u2b, true));
        PASS();
    }
_test_next:
    return failures;
}

static int h_run_stop_cases(struct h_env *e, const char *dir, const char *sock)
{
    int failures = 0;
    struct h_unit u3;
    h_unit_init(&u3, dir, "silent_fb");
    TEST("mesh_distcc ipc: all-silent peers fall back locally within single total deadline") {
        ASSERT(h_env_add_silent(e, 0x53, 0x64));
        zcl_mutex_lock(&e->nm.cs_nodes);
        e->nodes[0] = e->silent[0].node; e->nodes[1] = e->silent[1].node; e->nm.num_nodes = 2;
        zcl_mutex_unlock(&e->nm.cs_nodes);
        mesh_distcc_quarantine_reset();
        mesh_distcc_test_set_ipc_timeouts(450u, 300u);
        ASSERT(h_write_all(u3.src, "int z23_fb(int x) { return x * 5; }\n"));
        size_t before = e->silent[0].open_hits + e->silent[1].open_hits;
        pid_t p = h_spawn_zcc(sock, &u3);
        int st = 0;
        ASSERT(p > 0 && h_wait_pids(e, &p, &st, 1, 10000));
        ASSERT((e->silent[0].open_hits + e->silent[1].open_hits) > before);
        ASSERT(WIFEXITED(st) && WEXITSTATUS(st) == 0 && h_verify_parity(&u3, false));
        PASS();
    }
    TEST("mesh_distcc ipc: mesh_distcc_ipc_stop cancels in-flight silent peer promptly") {
        mesh_distcc_quarantine_reset();
        mesh_distcc_test_set_ipc_timeouts(10000u, 8000u);
        size_t before = e->silent[0].open_hits + e->silent[1].open_hits;
        int cfd = h_send_raw_req(sock, false);
        ASSERT(cfd >= 0);
        int64_t dl = platform_time_monotonic_ms() + 3000;
        while ((e->silent[0].open_hits + e->silent[1].open_hits) == before &&
               platform_time_monotonic_ms() < dl) { h_pump_step(e); (void)poll(NULL, 0, 5); }
        ASSERT((e->silent[0].open_hits + e->silent[1].open_hits) > before);
        int64_t t0 = platform_time_monotonic_ms();
        mesh_distcc_ipc_stop();
        int64_t stop_dt = platform_time_monotonic_ms() - t0;
        (void)close(cfd);
        struct stat st;
        ASSERT(stop_dt < 2000 && stat(sock, &st) != 0);
        PASS();
    }
_test_next:
    return failures;
}
#endif

int mesh_distcc_test_ipc_hardening_cases(void)
{
#if defined(_WIN32)
    return 0;
#else
    char dir[96], sock[128];
    test_make_tmpdir(dir, sizeof(dir), "distcc", "hard");
    snprintf(sock, sizeof(sock), "%s/distcc.sock", dir);
    int failures = h_run_ipc_concurrency(sock);
    struct h_env env;
    if (!h_env_open(&env, dir)) {
        printf("  mesh_distcc ipc hardening: fixture setup... FAIL\n");
        h_env_close(&env);
        return failures + 1;
    }
    failures += h_run_probe_codec();
    failures += h_run_outbound_stream_limit(&env);
    failures += h_run_failover_cases(&env, dir, sock) +
                h_run_stop_cases(&env, dir, sock);
    h_env_close(&env);
    return failures;
#endif
}
