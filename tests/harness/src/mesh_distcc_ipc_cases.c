/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: end-to-end integration tests for live daemon distcc.sock
 * auto-wiring, build/bin/zcc remote compilation over Noise "c23cc",
 * depfile preservation, bit-for-bit parity, and mismatch quarantine failover. */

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
#include "platform/host_admit.h"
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
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

struct distcc_ipc_paths {
    char dir[96], sock[128], src[128], obj[128], dep[128], err[128];
};

struct distcc_ipc_env {
    struct mesh_term_fixture f;
    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a, *b, *bad_a, *nodes[3];
    struct send_segment *a_queue, *b_queue, *bad_queue;
    struct noise_transport *bad_ini, *bad_res;
    uint8_t bad_pub[32];
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    size_t noise_frames, bad_open_hits;
    bool open;
};

static bool ipc_insert_compile_pair(struct node_db *ndb,
                                    const uint8_t genesis[32],
                                    const uint8_t master_pub[32],
                                    const uint8_t peer_pub[32])
{
    struct db_mesh_pairing row = {
        .auth_mode = MESH_PAIR_AUTH_OWNER_KEY,
        .capability_mask = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_COMPILE,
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

static bool ipc_read_file_all(const char *path, uint8_t **out, size_t *len)
{
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) return false;
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = zcl_malloc(sz + 1u, "distcc_ipc_read");
    FILE *f = buf ? fopen(path, "rb") : NULL;
    size_t got = (f && sz) ? fread(buf, 1, sz, f) : 0;
    bool ok = f && !ferror(f) && fclose(f) == 0 && got == sz;
    if (!ok) { free(buf); return false; }
    buf[sz] = '\0';
    *out = buf;
    *len = sz;
    return true;
}

static bool ipc_write_file_all(const char *path, const char *text)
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

static struct send_segment *ipc_pop_seg(struct p2p_node *from,
                                        struct send_segment *sentinel)
{
    zcl_mutex_lock(&from->cs_send);
    struct send_segment *seg = sentinel->next;
    if (seg) {
        sentinel->next = seg->next;
        if (from->send_tail == seg)
            from->send_tail = sentinel;
        from->send_size =
            (from->send_size >= seg->size) ? (from->send_size - seg->size) : 0;
        from->send_offset = 0;
    }
    zcl_mutex_unlock(&from->cs_send);
    return seg;
}

static size_t ipc_take_locked(struct p2p_node *from,
                              struct send_segment *sentinel,
                              struct noise_transport *to_transport,
                              uint8_t *out, size_t out_cap, bool *more)
{
    struct send_segment *seg = ipc_pop_seg(from, sentinel);
    *more = (seg != NULL);
    if (!seg)
        return 0;
    uint8_t *wire = NULL, *plain = NULL;
    size_t wire_len = 0, plain_len = 0, moved = 0;
    if (noise_transport_feed(to_transport, seg->data, seg->size, &wire,
                             &wire_len, &plain, &plain_len) &&
        wire_len == 0 && plain_len > MSG_HEADER_SIZE &&
        memcmp(plain + MESSAGE_START_SIZE, "zpkgswm", 7) == 0) {
        size_t plen = plain_len - MSG_HEADER_SIZE;
        if (plen <= out_cap) {
            memcpy(out, plain + MSG_HEADER_SIZE, plen);
            moved = plen;
        }
    }
    free(wire);
    free(plain);
    send_segment_free(seg);
    return moved;
}

static size_t ipc_pump_link(struct p2p_node *from,
                            struct send_segment *sentinel,
                            struct noise_transport *to_transport,
                            struct msg_processor *mp, struct p2p_node *to,
                            struct boot_svc_ctx *svc)
{
    size_t count = 0;
    for (;;) {
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        bool more = false;
        size_t n = ipc_take_locked(from, sentinel, to_transport,
                                   frame, sizeof(frame), &more);
        if (!more)
            break;
        if (n > 0 && mesh_stream_frame(mp, to, frame, n, svc))
            count++;
    }
    return count;
}

static void ipc_reply_mismatch(struct distcc_ipc_env *e, uint64_t sid)
{
    struct vcs_dist_wire_resp resp = {
        .version = VCS_DIST_WIRE_VERSION,
        .status = VCS_DIST_STATUS_TOOLCHAIN_MISMATCH,
        .exit_code = -1,
    };
    uint8_t rwire[VCS_DIST_WIRE_RESP_HDR_LEN + 32u];
    uint8_t dframe[MESH_LOOP_WIRE_MAX];
    size_t rlen = 0;
    if (!vcs_dist_wire_resp_encode(&resp, rwire, sizeof(rwire), &rlen))
        return;
    size_t dlen = mesh_stream_test_data_frame(sid, rwire, rlen,
                                              dframe, sizeof(dframe));
    if (dlen > 0)
        (void)mesh_stream_frame(&e->mp, e->bad_a, dframe, dlen, &e->svc);
}

static void ipc_pump_bad_peer(struct distcc_ipc_env *e)
{
    if (!e->bad_a || !e->bad_queue || !e->bad_res)
        return;
    for (;;) {
        uint8_t frame[MESH_LOOP_WIRE_MAX];
        bool more = false;
        size_t n = ipc_take_locked(e->bad_a, e->bad_queue, e->bad_res,
                                   frame, sizeof(frame), &more);
        if (!more)
            break;
        uint8_t kind = 0;
        uint64_t sid = 0;
        if (n > 0 && mesh_stream_test_read_header(frame, n, &kind, &sid) &&
            kind == MESH_STREAM_KIND_OPEN) {
            e->bad_open_hits++;
            ipc_reply_mismatch(e, sid);
        }
    }
}

static void ipc_pump_step(struct distcc_ipc_env *e)
{
    e->noise_frames += ipc_pump_link(e->a, e->a_queue, e->f.res_term,
                                     &e->mp, e->b, &e->svc);
    e->noise_frames += ipc_pump_link(e->b, e->b_queue, e->f.term_peer.ini,
                                     &e->mp, e->a, &e->svc);
    ipc_pump_bad_peer(e);
    mesh_distcc_test_tick();
}

static bool ipc_env_open(struct distcc_ipc_env *e, const char *dir)
{
    memset(e, 0, sizeof(*e));
    if (!mesh_term_fixture_open(&e->f, dir))
        return false;
    e->open = true;
    zcl_mutex_init(&e->nm.cs_nodes);
    zcl_mutex_init(&e->nm.cs_last_node_id);
    struct net_address addr = { .svc.port = 18033 };
    e->a = p2p_node_create(&e->nm, ZCL_INVALID_SOCKET, &addr, "ipc-a", false);
    e->b = p2p_node_create(&e->nm, ZCL_INVALID_SOCKET, &addr, "ipc-b", true);
    e->a_queue = e->a ? mesh_loop_sentinel(e->a) : NULL;
    e->b_queue = e->b ? mesh_loop_sentinel(e->b) : NULL;
    e->mp.net_mgr = &e->nm;
    e->mp.params = chain_params_get();
    if (!e->a_queue || !e->b_queue || !e->mp.params)
        return false;
    e->a->transport = e->f.term_peer.ini;
    e->b->transport = e->f.res_term;
    e->a->state = e->b->state = PEER_HANDSHAKE_COMPLETE;
    e->nodes[0] = e->a;
    e->nodes[1] = e->b;
    e->nm.nodes = e->nodes;
    e->nm.num_nodes = 2;
    e->nm.noise_enabled = true;
    e->svc.msg_processor = &e->mp;
    e->svc.datadir = dir;
    e->dbsvc.node_db = &e->f.ndb;
    e->dbsvc.started = true;
    e->runtime.db_service = &e->dbsvc;
    e->svc.runtime = e->runtime;
    if (!ipc_insert_compile_pair(&e->f.ndb, e->f.genesis,
                                 e->f.resp_noise_pub, e->f.term_peer.noise_pub) ||
        !ipc_insert_compile_pair(&e->f.ndb, e->f.genesis,
                                 e->f.term_peer.noise_pub, e->f.resp_noise_pub))
        return false;
    mesh_stream_test_reset();
    app_runtime_set_current(&e->svc.runtime);
    mesh_stream_test_bind(&e->svc);
    mesh_distcc_quarantine_reset();
    mesh_distcc_wire(&e->svc);
    return true;
}

static bool ipc_env_add_bad_peer(struct distcc_ipc_env *e)
{
    uint8_t ini_priv[32], res_priv[32];
    mesh_term_fill32(ini_priv, 0x71);
    mesh_term_fill32(res_priv, 0x82);
    struct noise_transport_snapshot snap = {0};
    if (!mesh_term_handshake(ini_priv, res_priv, &e->bad_ini, &e->bad_res) ||
        !noise_transport_snapshot(e->bad_ini, &snap) || !snap.established)
        return false;
    memcpy(e->bad_pub, snap.remote_static, 32);
    struct net_address addr = { .svc.port = 18034 };
    e->bad_a = p2p_node_create(&e->nm, ZCL_INVALID_SOCKET, &addr,
                               "ipc-bad", false);
    e->bad_queue = e->bad_a ? mesh_loop_sentinel(e->bad_a) : NULL;
    if (!e->bad_queue)
        return false;
    e->bad_a->transport = e->bad_ini;
    e->bad_a->state = PEER_HANDSHAKE_COMPLETE;
    zcl_mutex_lock(&e->nm.cs_nodes);
    e->nodes[2] = e->bad_a;
    e->nm.num_nodes = 3;
    zcl_mutex_unlock(&e->nm.cs_nodes);
    return ipc_insert_compile_pair(&e->f.ndb, e->f.genesis,
                                   e->f.resp_noise_pub, e->bad_pub);
}

static void ipc_env_close(struct distcc_ipc_env *e)
{
    mesh_distcc_shutdown();
    mesh_stream_test_bind(NULL);
    mesh_stream_test_reset();
    app_runtime_set_current(NULL);
    if (e->a && e->a_queue) mesh_loop_free_queue(e->a, e->a_queue);
    if (e->b && e->b_queue) mesh_loop_free_queue(e->b, e->b_queue);
    if (e->bad_a && e->bad_queue) mesh_loop_free_queue(e->bad_a, e->bad_queue);
    free(e->a_queue); free(e->b_queue); free(e->bad_queue);
    if (e->a) p2p_node_release(e->a);
    if (e->b) p2p_node_release(e->b);
    if (e->bad_a) p2p_node_release(e->bad_a);
    if (e->bad_ini) noise_transport_free(e->bad_ini);
    if (e->bad_res) noise_transport_free(e->bad_res);
    if (e->open) {
        zcl_mutex_destroy(&e->nm.cs_nodes);
        zcl_mutex_destroy(&e->nm.cs_last_node_id);
        mesh_term_fixture_close(&e->f);
    }
}

static pid_t ipc_spawn_zcc(const struct distcc_ipc_paths *p,
                           const char *cache_dir)
{
    pid_t pid = fork();
    if (pid != 0) return pid;
    int efd = open(p->err, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (efd >= 0) { (void)dup2(efd, STDERR_FILENO); (void)close(efd); }
    (void)setenv("ZCC_DIR", cache_dir, 1);
    (void)setenv("ZCL_DISTCC", "1", 1);
    (void)setenv("ZCL_DISTCC_SOCK", p->sock, 1);
    (void)setenv("ZCL_DISTCC_VERBOSE", "1", 1);
    (void)unsetenv("ZCC_VERIFIED");
    (void)unsetenv("ZCC_DISABLE");
    (void)unsetenv("ZCC_AUDIT");
    execl("build/bin/zcc", "build/bin/zcc", "cc", "-std=c23", "-O2",
          "-g0", "-fno-ident", "-frandom-seed=z23_distcc_ipc_e2e",
          "-MD", "-MF", p->dep, "-c", p->src, "-o", p->obj, (char *)NULL);
    _exit(127);
}

static bool ipc_run_zcc_checked(struct distcc_ipc_env *e,
                                const struct distcc_ipc_paths *p,
                                const char *cache_dir, bool expect_remote)
{
    pid_t pid = ipc_spawn_zcc(p, cache_dir);
    if (pid < 0) return false;
    int status = 0;
    int64_t deadline = platform_time_monotonic_ms() + 30000;
    for (;;) {
        ipc_pump_step(e);
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if ((r < 0 && errno != EINTR) || platform_time_monotonic_ms() >= deadline) {
            (void)waitpid(pid, &status, 0);
            return false;
        }
        (void)poll(NULL, 0, 5);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return false;
    uint8_t *err_txt = NULL;
    size_t err_len = 0;
    bool saw = ipc_read_file_all(p->err, &err_txt, &err_len) &&
               strstr((const char *)err_txt, "zcc: distcc remote ok") != NULL;
    free(err_txt);
    return expect_remote ? saw : !saw;
}

static int ipc_test_e2e_parity(struct distcc_ipc_env *e,
                               const struct distcc_ipc_paths *p)
{
    int failures = 0;
    char local_obj[160], cache[160];
    snprintf(local_obj, sizeof(local_obj), "%s/ipc_local.o", p->dir);
    snprintf(cache, sizeof(cache), "%s/zcc_c0", p->dir);
    TEST("mesh_distcc ipc: live distcc.sock remote compile populates L1 zcc cache and matches cc bit-for-bit") {
        struct stat st;
        ASSERT(stat(p->sock, &st) == 0 && (st.st_mode & 0777) == 0600);
        ASSERT(ipc_write_file_all(
            p->src,
            "int z23_ipc_e2e_fn(int a, int b) { return (a * 7) - b + 13; }\n"));
        size_t frames_before = e->noise_frames;
        ASSERT(ipc_run_zcc_checked(e, p, cache, true));
        size_t frames_after = e->noise_frames;
        ASSERT(frames_after > frames_before);
        /* Repeat with same L1 cache: must hit locally with zero Noise frames. */
        ASSERT(ipc_run_zcc_checked(e, p, cache, false));
        ASSERT_EQ(e->noise_frames, frames_after);
        uint8_t *dep_txt = NULL, *rem_b = NULL, *loc_b = NULL;
        size_t dep_len = 0, rem_n = 0, loc_n = 0;
        ASSERT(ipc_read_file_all(p->dep, &dep_txt, &dep_len));
        ASSERT(dep_len > 0 && strstr((const char *)dep_txt, "ipc_unit.c"));
        free(dep_txt);
        const char *cc_argv[] = {
            "/usr/bin/cc", "-std=c23", "-O2", "-g0", "-fno-ident",
            "-frandom-seed=z23_distcc_ipc_e2e", "-c", p->src, "-o", local_obj,
            NULL
        };
        char out_txt[256];
        ASSERT_EQ(zcl_spawn_capture(cc_argv, out_txt, sizeof(out_txt), 15000), 0);
        ASSERT(ipc_read_file_all(p->obj, &rem_b, &rem_n));
        ASSERT(ipc_read_file_all(local_obj, &loc_b, &loc_n));
        ASSERT(rem_n > 20u && rem_n == loc_n && memcmp(rem_b, loc_b, rem_n) == 0);
        free(rem_b); free(loc_b);
        PASS();
    }
    TEST("mesh_distcc ipc: fresh zcc caches reuse an origin's warm probe") {
        ASSERT(ipc_write_file_all(
            p->src, "int z23_ipc_probe(int a) { return a * 23; }\n"));
        /* Either loopback endpoint can be selected first. Three remote
         * requests for one TU must reuse at least one origin's warm entry. */
        bool probe_hit = false;
        for (int i = 0; i < 3 && !probe_hit; i++) {
            struct mesh_distcc_worker_stats before, after;
            mesh_distcc_worker_get_stats(&before);
            snprintf(cache, sizeof(cache), "%s/zcc_probe%d", p->dir, i);
            ASSERT(ipc_run_zcc_checked(e, p, cache, true));
            mesh_distcc_worker_get_stats(&after);
            if (after.cache_hits > before.cache_hits &&
                after.cache_misses == before.cache_misses)
                probe_hit = true;
        }
        ASSERT(probe_hit);
        PASS();
    }
_test_next:
    return failures;
}

static bool ipc_busy_unit(struct distcc_ipc_env *e, const struct distcc_ipc_paths *p,
                          int unit, const char *tag, bool remote)
{
    char source[96], cache[160];
    snprintf(source, sizeof(source), "int ipc_cache_only(void){return %d;}\n", unit);
    snprintf(cache, sizeof(cache), "%s/cache_only_%s", p->dir, tag);
    return ipc_write_file_all(p->src, source) && ipc_run_zcc_checked(e, p, cache, remote);
}

struct ipc_probe_refusal {
    unsigned calls;
    unsigned probes;
    enum vcs_dist_wire_status status;
};

static bool ipc_refuse_probe(const uint8_t *wire, size_t len, uint8_t **reply,
                             size_t *reply_len, void *ctx)
{
    struct ipc_probe_refusal *trace = ctx;
    struct vcs_dist_wire_mesh_req mesh;
    trace->calls++;
    if (!vcs_dist_wire_mesh_req_decode(wire, len, &mesh) ||
        mesh.mode != VCS_DIST_REQ_CACHE_PROBE ||
        len != VCS_DIST_WIRE_MESH_HDR_LEN + mesh.req.flags_len)
        return false;
    trace->probes++;
    struct vcs_dist_wire_resp resp = {
        .version = VCS_DIST_WIRE_VERSION, .status = trace->status, .exit_code = -1,
    };
    size_t cap = vcs_dist_wire_resp_encoded_size(0, 0);
    *reply = zcl_malloc(cap, "ipc_refuse_probe");
    return *reply && vcs_dist_wire_resp_encode(&resp, *reply, cap, reply_len);
}

static int ipc_test_probe_refusal(struct distcc_ipc_env *e)
{
    int failures = 0;
    struct ipc_probe_refusal trace = { .status = VCS_DIST_STATUS_MALFORMED };
    struct mesh_distcc_remote_result result = {0};
    TEST("mesh_distcc ipc: busy lookup never downgrades on legacy refusal and quarantines mismatch") {
        static const uint8_t flags[] = "-std=c23\n-O2\n";
        static const uint8_t source[] = "int probe(void){return 1;}\n";
        struct vcs_dist_wire_req req = {
            .version = VCS_DIST_WIRE_VERSION,
            .flags_bytes = flags, .flags_len = sizeof(flags) - 1u,
            .preproc_bytes = source, .preproc_len = sizeof(source) - 1u,
        };
        const uint8_t *peer = e->f.resp_noise_pub;
        ASSERT(mesh_distcc_local_toolchain_fp(req.toolchain_fp));
        /* The exchange fixture is thread-local. Exercise the same client
         * entry point as the IPC reservation on this thread. */
        mesh_distcc_test_set_exchange(ipc_refuse_probe, &trace);
        const struct mesh_distcc_client_request request = { .req = &req };
        ASSERT(!mesh_distcc_compile_remote_impl(peer, request, 250u,
                                                MESH_DISTCC_CACHE_ONLY, &result));
        ASSERT(result.transport_ok && result.status == VCS_DIST_STATUS_MALFORMED);
        mesh_distcc_remote_result_free(&result);
        ASSERT_EQ(trace.calls, 1u);
        ASSERT_EQ(trace.probes, 1u);
        trace.status = VCS_DIST_STATUS_TOOLCHAIN_MISMATCH;
        ASSERT(!mesh_distcc_compile_remote_impl(peer, request, 250u,
                                                MESH_DISTCC_CACHE_ONLY, &result));
        ASSERT(result.transport_ok && result.status == VCS_DIST_STATUS_TOOLCHAIN_MISMATCH);
        mesh_distcc_remote_result_free(&result);
        ASSERT_EQ(trace.calls, 2u);
        ASSERT_EQ(trace.probes, 2u);
        ASSERT(mesh_distcc_peer_is_quarantined(peer, req.toolchain_fp));
        ASSERT(!mesh_distcc_compile_remote_impl(peer, request, 250u,
                                                MESH_DISTCC_CACHE_ONLY, &result));
        ASSERT_EQ(trace.calls, 2u);
        PASS();
    }
_test_next:
    mesh_distcc_remote_result_free(&result);
    mesh_distcc_test_set_exchange(NULL, NULL);
    mesh_distcc_quarantine_reset();
    return failures;
}

static int ipc_test_busy_cache(struct distcc_ipc_env *e,
                               const struct distcc_ipc_paths *p)
{
    int failures = 0;
    struct platform_host_admit_lease held;
    platform_host_admit_lease_init(&held);
    TEST("mesh_distcc ipc: saturated B permits a scoped A hit and bounded C miss") {
        char admit_dir[160];
        snprintf(admit_dir, sizeof(admit_dir), "%s/cache_admit", p->dir);
        mesh_distcc_test_set_admit_policy(admit_dir, 1u);
        mesh_distcc_quarantine_reset();
        mesh_distcc_test_set_busy_clock(20000);
        /* Suppress the reverse loopback leg for a single deterministic peer. */
        mesh_distcc_test_record_busy_result(e->f.term_peer.noise_pub, true);
        ASSERT(ipc_busy_unit(e, p, 1, "prime", true));
        /* Control: the old whole-peer suppression with a warm remote A. */
        mesh_distcc_test_record_busy_result(e->f.resp_noise_pub, true);
        mesh_distcc_status_t control;
        int64_t local_start = platform_time_monotonic_ms();
        ASSERT(ipc_busy_unit(e, p, 1, "control", false));
        int64_t local_ms = platform_time_monotonic_ms() - local_start;
        mesh_distcc_ipc_get_stats(&control);
        ASSERT_EQ(control.dispatched, 1u);
        mesh_distcc_test_record_busy_result(e->f.resp_noise_pub, false);
        printf("busy-cache control: %lld ms local fallback, 0 additional dispatches\n",
               (long long)local_ms);
        ASSERT(platform_host_admit_try_acquire(admit_dir,
                                               PLATFORM_HOST_ADMIT_DISTCC_TU,
                                               1u, 0, 0, false, &held));
        struct mesh_distcc_worker_stats prime, busy, after;
        mesh_distcc_worker_get_stats(&prime);
        ASSERT(ipc_busy_unit(e, p, 2, "busy", false));
        mesh_distcc_worker_get_stats(&busy);
        ASSERT_EQ(busy.admit_busy, prime.admit_busy + 1u);
        mesh_distcc_status_t before, hit, miss;
        mesh_distcc_ipc_get_stats(&before);
        int64_t start = platform_time_monotonic_ms();
        ASSERT(ipc_busy_unit(e, p, 1, "hit", true));
        int64_t elapsed = platform_time_monotonic_ms() - start;
        mesh_distcc_ipc_get_stats(&hit);
        ASSERT_EQ(hit.dispatched, before.dispatched + 1u);
        ASSERT_EQ(hit.remote_ok, before.remote_ok + 1u);
        ASSERT_EQ(hit.remote_compile_ms_total, before.remote_compile_ms_total);
        mesh_distcc_worker_get_stats(&after);
        ASSERT_EQ(after.cache_hits, busy.cache_hits + 1u);
        ASSERT_EQ(after.admit_busy, busy.admit_busy);
        printf("busy-cache hit: %lld ms end-to-end, 1 dispatch, 0 compile ms\n",
               (long long)elapsed);

        mesh_distcc_test_set_busy_clock(20100);
        ASSERT(ipc_busy_unit(e, p, 3, "miss", false));
        mesh_distcc_worker_get_stats(&after);
        ASSERT_EQ(after.cache_misses, busy.cache_misses + 1u);
        ASSERT_EQ(after.admit_busy, busy.admit_busy);
        ASSERT_EQ(after.cache_entries, busy.cache_entries);
        platform_host_admit_release(&held);
        size_t frames = e->noise_frames;
        mesh_distcc_test_set_busy_clock(20199);
        ASSERT(ipc_busy_unit(e, p, 4, "limited", false));
        ASSERT_EQ(e->noise_frames, frames);
        mesh_distcc_ipc_get_stats(&miss);
        ASSERT_EQ(miss.dispatched, hit.dispatched + 1u);
        ASSERT_EQ(miss.remote_ok, hit.remote_ok);
        PASS();
    }
_test_next:
    platform_host_admit_release(&held);
    mesh_distcc_test_set_admit_policy(NULL, 0u);
    mesh_distcc_test_set_busy_clock(-1);
    mesh_distcc_quarantine_reset();
    return failures;
}

static int ipc_test_busy_cooldown(struct distcc_ipc_env *e,
                                 const struct distcc_ipc_paths *p)
{
    int failures = 0;
    struct platform_host_admit_lease held;
    platform_host_admit_lease_init(&held);
    TEST("mesh_distcc ipc: consecutive busy probes back off and remote success resets the streak") {
        char admit_dir[160], cache[160];
        snprintf(admit_dir, sizeof(admit_dir), "%s/admit", p->dir);
        mesh_distcc_test_set_admit_policy(admit_dir, 1u);
        ASSERT(platform_host_admit_try_acquire(admit_dir,
                                               PLATFORM_HOST_ADMIT_DISTCC_TU,
                                               1u, 0, 0, false, &held));
        ASSERT(ipc_write_file_all(p->src,
                                  "int distcc_busy_fixture(void) { return 23; }\n"));
        mesh_distcc_quarantine_reset();
        const uint32_t delays[] = { 500, 1000, 2000, 4000, 4000 };
        int64_t now = 10000;
        for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
            mesh_distcc_test_set_busy_clock(now);
            struct mesh_distcc_worker_stats worker_before, worker_after;
            mesh_distcc_worker_get_stats(&worker_before);
            mesh_distcc_status_t before, busy, skipped;
            mesh_distcc_ipc_get_stats(&before);
            size_t frames = e->noise_frames;
            snprintf(cache, sizeof(cache), "%s/zcc_busy_%zu", p->dir, i);
            ASSERT(ipc_run_zcc_checked(e, p, cache, false));
            ASSERT(e->noise_frames > frames);
            mesh_distcc_worker_get_stats(&worker_after);
            ASSERT(worker_after.admit_busy > worker_before.admit_busy);
            mesh_distcc_ipc_get_stats(&busy);
            ASSERT(busy.dispatched > before.dispatched);

            now += delays[i];
            mesh_distcc_test_set_busy_clock(now - 1);
            frames = e->noise_frames;
            snprintf(cache, sizeof(cache), "%s/zcc_busy_skip_%zu", p->dir, i);
            ASSERT(ipc_run_zcc_checked(e, p, cache, false));
            ASSERT_EQ(e->noise_frames, frames);
            mesh_distcc_ipc_get_stats(&skipped);
            ASSERT_EQ(skipped.dispatched, busy.dispatched);
            ASSERT_EQ(skipped.skipped_busy_cooldown - busy.skipped_busy_cooldown,
                      busy.dispatched - before.dispatched);
        }

        platform_host_admit_release(&held);
        mesh_distcc_test_set_busy_clock(now);
        size_t frames = e->noise_frames;
        snprintf(cache, sizeof(cache), "%s/zcc_busy_probe", p->dir);
        ASSERT(ipc_run_zcc_checked(e, p, cache, true));
        ASSERT(e->noise_frames > frames);

        /* The worker can serve an exact cache hit even with admission held. */
        ASSERT(ipc_write_file_all(p->src,
                                  "int distcc_busy_fixture(void) { return 24; }\n"));
        ASSERT(platform_host_admit_try_acquire(admit_dir,
                                               PLATFORM_HOST_ADMIT_DISTCC_TU,
                                               1u, 0, 0, false, &held));
        snprintf(cache, sizeof(cache), "%s/zcc_busy_after_success", p->dir);
        ASSERT(ipc_run_zcc_checked(e, p, cache, false));
        platform_host_admit_release(&held);

        /* A cache-only miss with admission free must not compile or move expiry. */
        mesh_distcc_test_set_busy_clock(now + 100);
        ASSERT(ipc_busy_unit(e, p, 5, "free_miss", false));
        ASSERT(ipc_write_file_all(p->src,
                                  "int distcc_busy_fixture(void) { return 24; }\n"));
        mesh_distcc_test_set_busy_clock(now + 499);
        frames = e->noise_frames;
        snprintf(cache, sizeof(cache), "%s/zcc_busy_reset_skip", p->dir);
        ASSERT(ipc_run_zcc_checked(e, p, cache, false));
        ASSERT_EQ(e->noise_frames, frames);
        mesh_distcc_test_set_busy_clock(now + 500);
        snprintf(cache, sizeof(cache), "%s/zcc_busy_reset_probe", p->dir);
        ASSERT(ipc_run_zcc_checked(e, p, cache, true));
        ASSERT(e->noise_frames > frames);
        PASS();
    }
_test_next:
    platform_host_admit_release(&held);
    mesh_distcc_test_set_admit_policy(NULL, 0u);
    mesh_distcc_test_set_busy_clock(-1);
    mesh_distcc_quarantine_reset();
    return failures;
}

static int ipc_test_quarantine_failover(struct distcc_ipc_env *e,
                                        const struct distcc_ipc_paths *p)
{
    int failures = 0;
    char cache[160];
    TEST("mesh_distcc ipc: skips a busy peer and quarantines it on a later mismatch") {
        uint8_t local_fp[32];
        ASSERT(mesh_distcc_local_toolchain_fp(local_fp));
        ASSERT(ipc_env_add_bad_peer(e));
        mesh_distcc_quarantine_reset();
        mesh_distcc_test_set_busy_clock(10000);
        mesh_distcc_test_record_busy_result(e->bad_pub, true);
        snprintf(cache, sizeof(cache), "%s/zcc_busy_failover", p->dir);
        ASSERT(ipc_run_zcc_checked(e, p, cache, true));
        ASSERT_EQ(e->bad_open_hits, (size_t)0);
        mesh_distcc_status_t stats;
        mesh_distcc_ipc_get_stats(&stats);
        ASSERT_EQ(stats.skipped_busy_cooldown, 1u);

        mesh_distcc_test_set_busy_clock(10500);
        for (int i = 0; i < 3 && e->bad_open_hits == 0; i++) {
            snprintf(cache, sizeof(cache), "%s/zcc_q%d", p->dir, i);
            ASSERT(ipc_run_zcc_checked(e, p, cache, true));
        }
        ASSERT_EQ(e->bad_open_hits, (size_t)1);
        ASSERT(mesh_distcc_peer_is_quarantined(e->bad_pub, local_fp));
        for (int i = 0; i < 3; i++) {
            snprintf(cache, sizeof(cache), "%s/zcc_r%d", p->dir, i);
            ASSERT(ipc_run_zcc_checked(e, p, cache, true));
        }
        ASSERT_EQ(e->bad_open_hits, (size_t)1);
        PASS();
    }
_test_next:
    mesh_distcc_test_set_busy_clock(-1);
    return failures;
}
#endif

int mesh_distcc_test_ipc_cases(void)
{
#if defined(_WIN32)
    return 0;
#else
    struct distcc_ipc_paths p;
    test_make_tmpdir(p.dir, sizeof(p.dir), "distcc", "ipc");
    snprintf(p.sock, sizeof(p.sock), "%s/distcc.sock", p.dir);
    snprintf(p.src, sizeof(p.src), "%s/ipc_unit.c", p.dir);
    snprintf(p.obj, sizeof(p.obj), "%s/ipc_unit.o", p.dir);
    snprintf(p.dep, sizeof(p.dep), "%s/ipc_unit.d", p.dir);
    snprintf(p.err, sizeof(p.err), "%s/zcc.err", p.dir);
    struct distcc_ipc_env env;
    if (!ipc_env_open(&env, p.dir)) {
        printf("  mesh_distcc ipc: loopback fixture setup... FAIL\n");
        ipc_env_close(&env);
        return 1;
    }
    int failures = ipc_test_e2e_parity(&env, &p);
    failures += ipc_test_busy_cache(&env, &p);
    failures += ipc_test_probe_refusal(&env);
    failures += ipc_test_busy_cooldown(&env, &p);
    failures += ipc_test_quarantine_failover(&env, &p);
    ipc_env_close(&env);
    return failures;
#endif
}
