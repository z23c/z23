/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Focused unit and loopback tests for PCN Wave 2B Mesh VPN:
 *   1. Pure CAP_NONE IPv4/IPv6 overlay packet validation & outbound routing.
 *   2. RFC 1928 SOCKS5 codec + loopback 127.0.0.1:0 proxy (mesh_vpn_socks5_cases).
 *   3. Loopback authenticated "ping" mesh_stream round-trip.
 *   4. Loopback authenticated "ip" mesh_stream L3 forwarding, spoofed-src
 *      drop, and graceful unprivileged TUN fallback (socks5_only).
 */

#include "test/test_core.h"
#include "../../../engine/composition/src/boot_mesh_status_internal.h"
#include "../../../engine/composition/src/mesh_tun_internal.h"
#include "../../../engine/composition/src/mesh_tunnel_internal.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "config/boot_internal.h"
#include "config/boot_mesh_drop.h"
#include "config/boot_mesh_route.h"
#include "config/boot_mesh_status.h"
#include "config/boot_mesh_terminal.h"
#include "config/mesh_distcc.h"
#include "config/mesh_dns.h"
#include "config/mesh_ping.h"
#include "config/mesh_relay.h"
#include "config/mesh_stream.h"
#include "config/mesh_tun.h"
#include "config/mesh_tunnel.h"
#include "config/mesh_vpn.h"
#include "../../../engine/composition/src/mesh_receive_ring.h"
#include "config/runtime.h"
#include "json/json.h"
#include "rpc/server.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"

#include "chain/chainparams.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/netbase.h"
#include "net/v2_identity.h"
#include "services/mesh_dns_proto.h"
#include "services/mesh_overlay_addr.h"
#include "platform/clock.h"
#include "platform/time_compat.h"
#include "platform/socket_compat.h"
#include "platform/rng.h"
#include "services/mesh_overlay_packet.h"
#include "util/file_io.h"
#include "services/p2p_node_noise.h"
#include "util/sync.h"
#include "util/thread_registry.h"
#include "util/util.h"
#include "vcs/dist_compile_wire.h"

#include <stdatomic.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __linux__
#include "command/native_command.h"
#include "controllers/rpc_client.h"

#include <fcntl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

#define VPN_TEST_PAIRED_AT INT64_C(1)
#define VPN_TEST_EXPIRES INT64_C(4102444800)

static bool vpn_pair_responder(struct mesh_term_fixture *f, char pairing_id[65])
{
    struct db_mesh_pairing row = {
        .capability_mask = MESH_PAIRING_CAP_STATUS_READ,
        .delegation_sequence = 1,
        .paired_at = VPN_TEST_PAIRED_AT,
        .expires_at = VPN_TEST_EXPIRES,
    };
    memcpy(row.network_genesis, f->genesis, 32);
    memcpy(row.peer_master_pubkey, f->resp_master_pub, 32);
    memcpy(row.peer_noise_pubkey, f->resp_noise_pub, 32);
    if (!mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                                row.peer_noise_pubkey, row.pairing_id) ||
        !db_mesh_pairing_insert(&f->ndb, &row))
        return false;
    memcpy(pairing_id, row.pairing_id, sizeof(row.pairing_id));
    return true;
}

int mesh_vpn_socks5_cases(void);

static size_t build_ipv4_pkt(uint8_t *out, const uint8_t src[4],
                             const uint8_t dst[4], uint16_t payload_len)
{
    uint16_t total = (uint16_t)(20u + payload_len);
    memset(out, 0, total);
    out[0] = 0x45u;
    out[2] = (uint8_t)(total >> 8);
    out[3] = (uint8_t)(total & 0xffu);
    out[8] = 64u;
    out[9] = 17u;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    for (uint16_t i = 0; i < payload_len; i++)
        out[20u + i] = (uint8_t)(0xa0u + (i & 0x1fu));
    return total;
}

static size_t build_ipv6_pkt(uint8_t *out, const uint8_t src[16],
                             const uint8_t dst[16], uint16_t payload_len)
{
    size_t total = 40u + (size_t)payload_len;
    memset(out, 0, total);
    out[0] = 0x60u;
    out[4] = (uint8_t)(payload_len >> 8);
    out[5] = (uint8_t)(payload_len & 0xffu);
    out[6] = 17u;
    out[7] = 64u;
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    for (uint16_t i = 0; i < payload_len; i++)
        out[40u + i] = (uint8_t)(0x50u + (i & 0x1fu));
    return total;
}

static int run_packet_tests(void)
{
    int failures = 0;
    uint8_t k_local[32], k_alpha[32], k_beta[32];
    uint8_t id_alpha[32];
    memset(k_local, 0x11, 32);
    memset(k_alpha, 0x22, 32);
    memset(k_beta, 0x33, 32);
    memset(id_alpha, 0xa1, 32);

    struct mesh_overlay_ip ip_local, ip_alpha, ip_beta;
    struct mesh_overlay_table table;
    mesh_overlay_table_init(&table);

    TEST("mesh vpn packet: IPv4/IPv6 inbound validation and outbound routing") {
        ASSERT(mesh_overlay_derive_ip(k_local, &ip_local));
        ASSERT(mesh_overlay_derive_ip(k_alpha, &ip_alpha));
        ASSERT(mesh_overlay_derive_ip(k_beta, &ip_beta));
        ASSERT(mesh_overlay_table_add(&table, id_alpha, k_alpha, "alpha").ok);

        uint8_t v4[64], v6[96];
        size_t v4_len = build_ipv4_pkt(v4, ip_alpha.ipv4, ip_local.ipv4, 16);
        size_t v6_len = build_ipv6_pkt(v6, ip_alpha.ipv6, ip_local.ipv6, 24);
        struct mesh_overlay_packet_meta meta;

        ASSERT_EQ(mesh_overlay_packet_validate_inbound(
                      v4, v4_len, &ip_alpha, &ip_local, &meta),
                  MESH_OVERLAY_PKT_OK);
        ASSERT_EQ(meta.version, MESH_OVERLAY_IP_V4);
        ASSERT_EQ(meta.total_len, (uint16_t)v4_len);

        ASSERT_EQ(mesh_overlay_packet_validate_inbound(
                      v6, v6_len, &ip_alpha, &ip_local, &meta),
                  MESH_OVERLAY_PKT_OK);
        ASSERT_EQ(meta.version, MESH_OVERLAY_IP_V6);
        ASSERT_EQ(meta.total_len, (uint16_t)v6_len);

        size_t spoof_len = build_ipv4_pkt(v4, ip_beta.ipv4, ip_local.ipv4, 8);
        ASSERT_EQ(mesh_overlay_packet_validate_inbound(
                      v4, spoof_len, &ip_alpha, &ip_local, &meta),
                  MESH_OVERLAY_PKT_ERR_SRC_SPOOFED);
        size_t spoof6 = build_ipv6_pkt(v6, ip_beta.ipv6, ip_local.ipv6, 8);
        ASSERT_EQ(mesh_overlay_packet_validate_inbound(
                      v6, spoof6, &ip_alpha, &ip_local, &meta),
                  MESH_OVERLAY_PKT_ERR_SRC_SPOOFED);

        const uint8_t pub_v4[4] = {8, 8, 8, 8};
        const struct mesh_overlay_entry *peer = NULL;
        size_t bad_dst = build_ipv4_pkt(v4, ip_local.ipv4, pub_v4, 8);
        ASSERT_EQ(mesh_overlay_packet_route_outbound(
                      v4, bad_dst, &ip_local, &table, &peer, &meta),
                  MESH_OVERLAY_PKT_ERR_NON_OVERLAY_DST);
        ASSERT(peer == NULL);

        size_t unpair_dst = build_ipv4_pkt(v4, ip_local.ipv4, ip_beta.ipv4, 8);
        ASSERT_EQ(mesh_overlay_packet_route_outbound(
                      v4, unpair_dst, &ip_local, &table, &peer, &meta),
                  MESH_OVERLAY_PKT_ERR_PEER_UNPAIRED);
        ASSERT(peer == NULL);

        size_t ok_out = build_ipv4_pkt(v4, ip_local.ipv4, ip_alpha.ipv4, 12);
        ASSERT_EQ(mesh_overlay_packet_route_outbound(
                      v4, ok_out, &ip_local, &table, &peer, &meta),
                  MESH_OVERLAY_PKT_OK);
        ASSERT(peer != NULL);
        ASSERT(memcmp(peer->noise_pubkey, k_alpha, 32) == 0);

        ASSERT_EQ(mesh_overlay_packet_parse(v4, 12, &meta),
                  MESH_OVERLAY_PKT_ERR_TRUNCATED);
        uint8_t huge[MESH_OVERLAY_MTU + 1u];
        memset(huge, 0x45, sizeof(huge));
        ASSERT_EQ(mesh_overlay_packet_parse(huge, sizeof(huge), &meta),
                  MESH_OVERLAY_PKT_ERR_TOO_LARGE);
        PASS();
    } _test_next:;
    return failures;
}

struct tun_sink_capture {
    size_t count;
    size_t last_len;
    uint8_t last_pkt[MESH_OVERLAY_MTU];
};

static void tun_test_sink(const uint8_t peer_static[32], const uint8_t *pkt,
                          size_t len, void *ctx)
{
    (void)peer_static;
    struct tun_sink_capture *cap = ctx;
    cap->count++;
    cap->last_len = len <= sizeof(cap->last_pkt) ? len : sizeof(cap->last_pkt);
    memcpy(cap->last_pkt, pkt, cap->last_len);
}

static bool find_ip_stream_id(struct mesh_stream *st, void *ctx)
{
    if (!st->ended && !st->local_initiator) {
        *(uint64_t *)ctx = st->id;
        return false;
    }
    return true;
}

static bool exhaust_ip_stream_credit(struct mesh_stream *st, void *ctx)
{
    if (st->ended || !st->local_initiator)
        return true;
    *(uint32_t *)ctx = st->send_credit;
    st->send_credit = 0;
    return false;
}

/* The shared loopback pump caps its scratch below a full ZIP2 frame. */
static size_t tun_loop_pump(struct p2p_node *from, struct send_segment *queue,
                            struct msg_processor *mp, struct p2p_node *to)
{
    uint8_t frame[MESH_STREAM_FRAME_MAX];
    size_t frames = 0;
    for (;;) {
        bool more;
        size_t len = mesh_loop_take(from, queue, to->transport, frame,
                                   sizeof(frame), &more);
        if (!more)
            return frames;
        if (len && mesh_stream_frame(mp, to, frame, len, NULL))
            frames++;
    }
}

static int run_tun_zip1_fallback_test(struct p2p_node *a, struct p2p_node *b,
                                     struct msg_processor *mp,
                                     const struct mesh_overlay_table *table,
                                     const struct mesh_tun_packet *packets,
                                     const struct tun_sink_capture *cap)
{
    int failures = 0;
    struct send_segment *a_queue = a->send_head;
    struct send_segment *b_queue = b->send_head;
    TEST("mesh vpn stream: ZIP1 refusal fallback replays the original group") {
        /* An old responder refuses the actual ZIP2 OPEN with MALFORMED.
         * Retry without another outbound packet, even if the stream table
         * reclaims the ended slot before the VPN tick. */
        mesh_stream_test_reset();
        size_t before = cap->count;
        ASSERT_EQ(mesh_tun_send_batch(packets, 2, table), (size_t)2);
        uint8_t wire[2u * (MESH_OVERLAY_MTU + 2u) + 32u], kind;
        uint64_t sid;
        bool more = false;
        size_t len = mesh_loop_take(a, a_queue, b->transport, wire, sizeof(wire),
                                    &more);
        ASSERT(more && mesh_stream_test_read_header(wire, len, &kind, &sid));
        ASSERT_EQ(kind, MESH_STREAM_KIND_OPEN);
        ASSERT(len >= 4u && memcmp(wire + len - 4u, "ZIP2", 4) == 0);
        ASSERT(a_queue->next == NULL);
        len = mesh_stream_test_close_frame(sid, MESH_STREAM_REFUSED_MALFORMED,
                                           NULL, 0, wire, sizeof(wire));
        ASSERT(len && mesh_stream_frame(mp, a, wire, len, NULL));
        ASSERT_EQ(mesh_tun_send_batch(packets, 1, table), (size_t)0);
        ASSERT(a_queue->next == NULL);
        mesh_stream_test_reset(); /* Model reclamation of the ended ZIP2 slot. */
        ASSERT_EQ(mesh_tun_send_batch(packets, 1, table), (size_t)0);
        ASSERT(a_queue->next == NULL);
        mesh_tun_flush_fallback();
        len = mesh_loop_take(a, a_queue, b->transport, wire, sizeof(wire), &more);
        ASSERT(more && mesh_stream_test_read_header(wire, len, &kind, &sid));
        ASSERT_EQ(kind, MESH_STREAM_KIND_OPEN);
        ASSERT(len >= 4u && memcmp(wire + len - 4u, "ZIP1", 4) == 0);
        mesh_tun_test_set_local_pubkey(mp->net_mgr->identity_pub);
        ASSERT(mesh_stream_frame(mp, b, wire, len, NULL));
        ASSERT_EQ(tun_loop_pump(a, a_queue, mp, b), (size_t)2);
        ASSERT_EQ(cap->count, before + 2u);
        ASSERT(b_queue->next == NULL);

        /* ZIP1 rejects a frame containing two otherwise valid records. */
        uint8_t records[2u * (MESH_OVERLAY_MTU + 2u)];
        size_t pkt_len = packets[0].len;
        size_t record = pkt_len + 2u;
        records[0] = (uint8_t)(pkt_len >> 8);
        records[1] = (uint8_t)pkt_len;
        memcpy(records + 2u, packets[0].data, pkt_len);
        memcpy(records + record, records, record);
        len = mesh_stream_test_data_frame(sid, records, 2u * record, wire,
                                          sizeof(wire));
        ASSERT(len && mesh_stream_frame(mp, b, wire, len, NULL));
        ASSERT_EQ(cap->count, before + 2u);
        PASS();
    } _test_next:;
    return failures;
}

static int run_tun_zip2_test(const struct mesh_term_fixture *f,
                             struct p2p_node *a, struct p2p_node *b,
                             struct msg_processor *mp,
                             const struct mesh_overlay_ip *dst)
{
    int failures = 0;
    struct send_segment *a_queue = a->send_head;
    struct send_segment *b_queue = b->send_head;
    struct tun_sink_capture cap = {0};
    mesh_tun_set_inbound_sink(tun_test_sink, &cap);
    TEST("mesh vpn stream: ZIP2 batching, inbound validation, and credit") {
        struct mesh_overlay_ip src;
        ASSERT(mesh_overlay_derive_ip(f->term_peer.noise_pub, &src));
        struct mesh_overlay_table table;
        mesh_overlay_table_init(&table);
        uint8_t resp_pid[32];
        memset(resp_pid, 0x55, sizeof(resp_pid));
        ASSERT(mesh_overlay_table_add(&table, resp_pid, f->resp_noise_pub,
                                      "resp").ok);

        uint8_t pkt[64];
        size_t pkt_len = build_ipv4_pkt(pkt, src.ipv4, dst->ipv4, 20);
        mesh_tun_test_set_local_pubkey(f->term_peer.noise_pub);
        ASSERT_EQ(mesh_tun_send_packet(pkt, pkt_len, &table), MESH_OVERLAY_PKT_OK);
        mesh_tun_test_set_local_pubkey(f->resp_noise_pub);
        ASSERT_EQ(tun_loop_pump(a, a_queue, mp, b), (size_t)1); /* OPEN */
        ASSERT_EQ(cap.count, (size_t)0);
        ASSERT_EQ(tun_loop_pump(b, b_queue, mp, a), (size_t)1); /* ZIP2 reply */
        ASSERT_EQ(tun_loop_pump(a, a_queue, mp, b), (size_t)1); /* DATA */
        ASSERT_EQ(cap.count, (size_t)1);
        ASSERT_EQ(cap.last_len, pkt_len);
        ASSERT(memcmp(cap.last_pkt, pkt, pkt_len) == 0);

        uint8_t spoof_key[32];
        memset(spoof_key, 0x77, sizeof(spoof_key));
        struct mesh_overlay_ip spoof_src;
        ASSERT(mesh_overlay_derive_ip(spoof_key, &spoof_src));
        uint8_t spoof_pkt[64], framed[3 * 66], wire[512];
        size_t spoof_len = build_ipv4_pkt(spoof_pkt, spoof_src.ipv4, dst->ipv4, 10);
        size_t record = 2u + pkt_len;
        size_t last = record + 2u + spoof_len;
        framed[0] = framed[record] = framed[last] = 0;
        framed[1] = framed[last + 1u] = (uint8_t)pkt_len;
        framed[record + 1u] = (uint8_t)spoof_len;
        memcpy(framed + 2u, pkt, pkt_len);
        memcpy(framed + record + 2u, spoof_pkt, spoof_len);
        memcpy(framed + last + 2u, pkt, pkt_len);
        framed[last + 2u + pkt_len - 1u] ^= 1u;
        uint64_t sid = UINT64_MAX;
        mesh_stream_visit(MESH_TUN_SERVICE_NAME, find_ip_stream_id, &sid);
        ASSERT(sid != UINT64_MAX);
        size_t len = mesh_stream_test_data_frame(sid, framed, last + record,
                                                  wire, sizeof(wire));
        ASSERT(len && mesh_stream_frame(mp, b, wire, len, NULL));
        ASSERT_EQ(cap.count, (size_t)3);
        ASSERT_EQ(cap.last_len, pkt_len);
        ASSERT(memcmp(cap.last_pkt, framed + last + 2u, pkt_len) == 0);
        struct mesh_tun_stats stats;
        mesh_tun_get_stats(&stats);
        ASSERT_EQ(stats.inbound_ok, UINT64_C(3));
        ASSERT_EQ(stats.inbound_refused, UINT64_C(1));
        ASSERT_EQ(stats.spoofed_refused, UINT64_C(1));

        /* A truncated or zero-length record rejects even a valid prefix. */
        framed[record] = framed[record + 1u] = 0;
        for (size_t tail = 1; tail <= 2; tail++) {
            len = mesh_stream_test_data_frame(sid, framed, record + tail,
                                               wire, sizeof(wire));
            ASSERT(len && mesh_stream_frame(mp, b, wire, len, NULL));
            ASSERT_EQ(cap.count, (size_t)3);
        }
        mesh_tun_get_stats(&stats);
        ASSERT_EQ(stats.inbound_refused, UINT64_C(3));
        /* Injected frames spent untracked sender credit. Discard the
         * corresponding WINDOW replies before testing real accounting. */
        (void)mesh_stream_test_pump_tick();
        mesh_loop_discard(a, a_queue, b->transport);
        mesh_loop_discard(b, b_queue, a->transport);

        struct mesh_tun_packet packets[64];
        uint8_t large[MESH_OVERLAY_MTU];
        ASSERT_EQ(build_ipv4_pkt(large, src.ipv4, dst->ipv4,
                                 MESH_OVERLAY_MTU - 20u), sizeof(large));
        for (size_t i = 0; i < 64; i++)
            packets[i] = (struct mesh_tun_packet){large, sizeof(large)};
        const size_t one_frame = MESH_STREAM_PAYLOAD_MAX / (sizeof(large) + 2u);
        mesh_tun_test_set_local_pubkey(f->term_peer.noise_pub);
        ASSERT_EQ(mesh_tun_send_batch(packets, one_frame, &table), one_frame);
        mesh_tun_test_set_local_pubkey(f->resp_noise_pub);
        ASSERT_EQ(tun_loop_pump(a, a_queue, mp, b), (size_t)1);
        ASSERT_EQ(cap.count, 3u + one_frame);
        ASSERT_EQ(tun_loop_pump(b, b_queue, mp, a), (size_t)1);

        /* Sixteen small frames produce one WINDOW on tick. An otherwise
         * idle lone packet also gets its credit back. */
        const size_t bursts[] = {16u, 1u};
        for (size_t k = 0; k < sizeof(bursts) / sizeof(bursts[0]); k++) {
            size_t burst = bursts[k];
            mesh_tun_test_set_local_pubkey(f->term_peer.noise_pub);
            for (size_t i = 0; i < burst; i++)
                ASSERT_EQ(mesh_tun_send_packet(pkt, pkt_len, &table),
                          MESH_OVERLAY_PKT_OK);
            mesh_tun_test_set_local_pubkey(f->resp_noise_pub);
            ASSERT_EQ(tun_loop_pump(a, a_queue, mp, b), burst);
            ASSERT(b_queue->next == NULL);
            (void)mesh_stream_test_pump_tick();
            ASSERT_EQ(tun_loop_pump(b, b_queue, mp, a), (size_t)1);
        }

        uint32_t spent = 0;
        mesh_stream_visit(MESH_TUN_SERVICE_NAME, exhaust_ip_stream_credit, &spent);
        ASSERT(spent > 0);
        size_t streams = mesh_stream_test_live_count(MESH_TUN_SERVICE_NAME);
        mesh_tun_test_set_local_pubkey(f->term_peer.noise_pub);
        mesh_tun_get_stats(&stats);
        uint64_t refused = stats.outbound_refused;
        ASSERT_EQ(mesh_tun_send_batch(packets, 64, &table), (size_t)0);
        ASSERT(a_queue->next == NULL);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUN_SERVICE_NAME), streams);
        mesh_tun_get_stats(&stats);
        ASSERT_EQ(stats.outbound_refused, refused + 64u);
        PASS();
        failures += run_tun_zip1_fallback_test(a, b, mp, &table, packets, &cap);
    } _test_next:;
    mesh_tun_set_inbound_sink(NULL, NULL);
    return failures;
}

static int run_stream_vpn_tests(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_vpn", "loopback");
    struct mesh_term_fixture f;
    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a = NULL, *b = NULL, *nodes[2];
    struct send_segment *a_queue = NULL, *b_queue = NULL;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    bool fixture_open = false, net_initialized = false, services_bound = false;
    memset(&nm, 0, sizeof(nm));
    memset(&mp, 0, sizeof(mp));
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));

    TEST("mesh vpn stream: ping round-trip, ip forwarding, spoof drop, tun "
         "fallback") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;
        char responder_pairing_id[65];
        ASSERT(vpn_pair_responder(&f, responder_pairing_id));
        ASSERT(mesh_term_pair_row(
            &f, &f.term_peer,
            MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));

        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
        net_initialized = true;
        memcpy(nm.identity_pub, f.resp_noise_pub, 32);
        struct net_address addr;
        memset(&addr, 0, sizeof(addr));
        addr.svc.port = 18033;
        a = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "vpn-a", false);
        b = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "vpn-b", true);
        ASSERT(a && b);
        a->transport = f.term_peer.ini;
        b->transport = f.res_term;
        a->state = PEER_HANDSHAKE_COMPLETE;
        b->state = PEER_HANDSHAKE_COMPLETE;
        nodes[0] = a;
        nodes[1] = b;
        nm.nodes = nodes;
        nm.num_nodes = 2;
        a_queue = mesh_loop_sentinel(a);
        b_queue = mesh_loop_sentinel(b);
        ASSERT(a_queue && b_queue);

        mp.net_mgr = &nm;
        mp.params = chain_params_get();
        svc.msg_processor = &mp;
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        app_runtime_set_current(&runtime);

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_ping_test_bind(&svc);
        mesh_ping_test_reset();
        mesh_tun_test_bind(&svc);
        mesh_tun_test_reset();
        services_bound = true;

        /* 1. Loopback "ping" stream round-trip. */
        uint32_t token = 0;
        enum mesh_stream_refusal refusal = MESH_STREAM_OK;
        struct mesh_ping_observation observation;
        mesh_ping_test_time_us(1000000);
        ASSERT(!mesh_ping_last_observation(f.resp_noise_pub,
            MESH_PING_TRANSPORT_DIRECT_TCP, 1000, &observation));
        ASSERT(mesh_ping_start(f.resp_noise_pub, &token, &refusal));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b), (size_t)1);
        ASSERT(mesh_loop_pump(b, b_queue, f.term_peer.ini, &mp, a) >= 1u);
        struct mesh_ping_result ping;
        ASSERT(mesh_ping_take_result(token, &ping));
        ASSERT(ping.ok);
        ASSERT(ping.rtt_us >= 0);
        ASSERT(mesh_ping_last_observation(f.resp_noise_pub,
            MESH_PING_TRANSPORT_DIRECT_TCP, 1000, &observation));
        ASSERT_EQ(observation.rtt_ms, UINT64_C(0));
        ASSERT_EQ(observation.observed_mono_ms, UINT64_C(1000));
        ASSERT(!mesh_ping_last_observation(f.resp_noise_pub,
            MESH_PING_TRANSPORT_ONION, 1000, &observation));
        ASSERT(!mesh_ping_last_observation(f.resp_noise_pub,
            MESH_PING_TRANSPORT_DIRECT_TCP,
            1001 + MESH_PING_OBSERVATION_MAX_AGE_MS, &observation));
        mesh_ping_test_time_us(0);
        ASSERT(ping.responder_unix_ms > 0);
        struct mesh_overlay_ip expected_resp;
        ASSERT(mesh_overlay_derive_ip(f.resp_noise_pub, &expected_resp));
        ASSERT(memcmp(ping.responder_ip.ipv4, expected_resp.ipv4, 4) == 0);
        ASSERT(memcmp(ping.responder_ip.ipv6, expected_resp.ipv6, 16) == 0);
        ASSERT_EQ(mesh_ping_handled_total(), UINT64_C(1));
        (void)tun_loop_pump(a, a_queue, &mp, b); /* Drain ping CLOSE. */

        failures += run_tun_zip2_test(&f, a, b, &mp, &expected_resp);

        /* 3. Graceful unprivileged TUN fallback -> socks5_only. */
        char actual[MESH_TUN_IFNAME_MAX], reason[MESH_TUN_REASON_MAX];
        enum mesh_tun_mode mode = mesh_tun_test_open_path(
            "/nonexistent/z23/net/tun", "z23tun0", actual, sizeof(actual),
            reason, sizeof(reason));
        ASSERT_EQ(mode, MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_STR_EQ(mesh_tun_mode_string(mode), "socks5_only");
        ASSERT_STR_EQ(actual, "");
        ASSERT(reason[0] != '\0');

        PASS();
    } _test_next:;
    if (services_bound) {
        mesh_tun_test_bind(NULL);
        mesh_tun_test_reset();
        mesh_ping_test_reset();
        mesh_ping_test_bind(NULL);
        mesh_stream_test_reset();
        mesh_stream_test_bind(NULL);
        app_runtime_set_current(NULL);
    }
    mesh_loop_free_queue(a, a_queue);
    mesh_loop_free_queue(b, b_queue);
    free(a_queue);
    free(b_queue);
    if (a) {
        a->transport = NULL;
        p2p_node_release(a);
    }
    if (b) {
        b->transport = NULL;
        p2p_node_release(b);
    }
    if (net_initialized) {
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
    }
    if (fixture_open)
        mesh_term_fixture_close(&f);
    mesh_ping_test_time_us(0);
    return failures;
}

struct tun_mock_if {
    int v4_err;
    int v6_err;
    int up_err;
    int inspect_err;
    struct mesh_tun_observed_if obs;
    int conflict_rc;
    const char *conflict_iface;
    int v6_conflict_rc;
    const char *v6_conflict_iface;
    unsigned conflict_calls;
    unsigned v6_conflict_calls;
    unsigned v4_calls;
    unsigned v6_calls;
    unsigned up_calls;
    unsigned down_calls;
    uint8_t last_v4[4];
    uint8_t last_mask[4];
    uint8_t last_v6[16];
    uint32_t last_v6_prefix;
    uint16_t last_mtu;
};

static int mock_check_v4_conflict(void *ctx, const char *ifname,
                                  char *conflict_out, size_t conflict_cap)
{
    struct tun_mock_if *m = ctx;
    (void)ifname;
    m->conflict_calls++;
    if (m->conflict_rc < 0) {
        if (conflict_out && conflict_cap > 0)
            conflict_out[0] = '\0';
        return m->conflict_rc;
    }
    if (m->conflict_iface && m->conflict_iface[0]) {
        (void)snprintf(conflict_out, conflict_cap, "%s", m->conflict_iface);
        return 1;
    }
    if (conflict_out && conflict_cap > 0)
        conflict_out[0] = '\0';
    return 0;
}

static int mock_check_v6_conflict(void *ctx, const char *ifname,
                                  char *conflict_out, size_t conflict_cap)
{
    struct tun_mock_if *m = ctx;
    (void)ifname;
    m->v6_conflict_calls++;
    if (m->v6_conflict_rc < 0) {
        if (conflict_out && conflict_cap > 0)
            conflict_out[0] = '\0';
        return m->v6_conflict_rc;
    }
    if (m->v6_conflict_iface && m->v6_conflict_iface[0]) {
        (void)snprintf(conflict_out, conflict_cap, "%s", m->v6_conflict_iface);
        return 1;
    }
    if (conflict_out && conflict_cap > 0)
        conflict_out[0] = '\0';
    return 0;
}

static int mock_cfg_v4(void *ctx, const char *ifname, const uint8_t ipv4[4],
                       const uint8_t netmask[4], uint16_t mtu)
{
    struct tun_mock_if *m = ctx;
    (void)ifname;
    m->v4_calls++;
    memcpy(m->last_v4, ipv4, 4);
    memcpy(m->last_mask, netmask, 4);
    m->last_mtu = mtu;
    return m->v4_err;
}

static int mock_cfg_v6(void *ctx, const char *ifname, const uint8_t ipv6[16],
                       uint32_t prefix_len)
{
    struct tun_mock_if *m = ctx;
    (void)ifname;
    m->v6_calls++;
    memcpy(m->last_v6, ipv6, 16);
    m->last_v6_prefix = prefix_len;
    return m->v6_err;
}

static int mock_set_up(void *ctx, const char *ifname)
{
    struct tun_mock_if *m = ctx;
    (void)ifname;
    m->up_calls++;
    return m->up_err;
}

static int mock_inspect_if(void *ctx, const char *ifname,
                           const struct mesh_overlay_ip *local_ip,
                           struct mesh_tun_observed_if *obs_out)
{
    struct tun_mock_if *m = ctx;
    (void)ifname;
    (void)local_ip;
    if (m->inspect_err != 0)
        return m->inspect_err;
    *obs_out = m->obs;
    return 0;
}

static int mock_set_down(void *ctx, const char *ifname)
{
    struct tun_mock_if *m = ctx;
    (void)ifname;
    m->down_calls++;
    return 0;
}

static int run_tun_config_tests(void)
{
    int failures = 0;
    uint8_t key[32];
    memset(key, 0x42, sizeof(key));
    struct mesh_overlay_ip good_ip;
    ASSERT(mesh_overlay_derive_ip(key, &good_ip));

    TEST("mesh vpn tun config: overlay-only IP/MTU/UP, per-family readiness, and conflict refusal") {
        struct tun_mock_if mock;
        struct mesh_tun_test_if_ops ops = {
            .check_v4_conflict = mock_check_v4_conflict,
            .check_v6_conflict = mock_check_v6_conflict,
            .configure_v4 = mock_cfg_v4,
            .configure_v6 = mock_cfg_v6,
            .set_up = mock_set_up,
            .inspect_if = mock_inspect_if,
            .set_down = mock_set_down,
            .ctx = &mock,
        };
        char actual[MESH_TUN_IFNAME_MAX], reason[MESH_TUN_REASON_MAX];
        struct mesh_tun_stats st;

        /* 1. Non-overlay IPv4/IPv6 refused fail-closed with 0 kernel calls. */
        memset(&mock, 0, sizeof(mock));
        struct mesh_overlay_ip bad_ip = good_ip;
        bad_ip.ipv4[0] = 192u;
        bad_ip.ipv4[1] = 168u;
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &bad_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(mock.v4_calls, 0u);
        ASSERT_EQ(mock.up_calls, 0u);

        /* 2. Valid overlay IP configures /10 + /32 + MTU 1380 + UP and reports both families ready. */
        memset(&mock, 0, sizeof(mock));
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_ACTIVE);
        ASSERT_STR_EQ(actual, "z23tun0");
        ASSERT_EQ(mock.v4_calls, 1u);
        ASSERT_EQ(mock.v6_calls, 1u);
        ASSERT_EQ(mock.up_calls, 1u);
        ASSERT_EQ(mock.last_mtu, (uint16_t)MESH_OVERLAY_MTU);
        ASSERT_EQ(mock.last_mask[0], (uint8_t)255u);
        ASSERT_EQ(mock.last_mask[1], (uint8_t)192u);
        ASSERT_EQ(mock.last_mask[2], (uint8_t)0u);
        ASSERT_EQ(mock.last_mask[3], (uint8_t)0u);
        ASSERT_EQ(mock.last_v6_prefix, 32u);
        mesh_tun_get_stats(&st);
        ASSERT(st.configured);
        ASSERT(st.ipv4_ready);
        ASSERT(st.ipv6_ready);
        ASSERT_EQ(st.mtu, (uint16_t)MESH_OVERLAY_MTU);
        mesh_tun_close_device();
        ASSERT_EQ(mock.down_calls, 1u);
        mesh_tun_get_stats(&st);
        ASSERT_EQ(st.mode, MESH_TUN_MODE_OFF);
        ASSERT(!st.configured);
        ASSERT(!st.ipv4_ready);
        ASSERT(!st.ipv6_ready);
        ASSERT_EQ(st.mtu, (uint16_t)0);

        /* 2b. Managed IPv4-only fallback when IPv6 ioctl fails truthfully sets ipv6_ready=false. */
        memset(&mock, 0, sizeof(mock));
        mock.v6_err = EAFNOSUPPORT;
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_ACTIVE);
        mesh_tun_get_stats(&st);
        ASSERT(st.configured);
        ASSERT(st.ipv4_ready);
        ASSERT(!st.ipv6_ready);
        mesh_tun_close_device();

        /* 3. Overlapping CGNAT IPv4 prefix refuses TUN non-disruptively before ioctls. */
        memset(&mock, 0, sizeof(mock));
        mock.conflict_iface = "ts0";
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(mock.conflict_calls, 1u);
        ASSERT_EQ(mock.v4_calls, 0u);
        ASSERT_EQ(mock.v6_calls, 0u);
        ASSERT_EQ(mock.up_calls, 0u);
        ASSERT_EQ(mock.down_calls, 0u);
        ASSERT_STR_EQ(actual, "");
        ASSERT(strstr(reason, "ts0") != NULL);
        ASSERT(strstr(reason, "100.64.0.0/10") != NULL);
        mesh_tun_get_stats(&st);
        ASSERT_EQ(st.mode, MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT(!st.configured);
        ASSERT(!st.ipv4_ready);
        ASSERT(!st.ipv6_ready);

        /* 4. Unavailable IPv4 overlap probe fails closed before ioctls. */
        memset(&mock, 0, sizeof(mock));
        mock.conflict_rc = -1;
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(mock.v4_calls, 0u);
        ASSERT(strstr(reason, "unavailable or uncertain") != NULL);

        /* 5. Overlapping IPv6 ULA prefix and unavailable IPv6 probe fail closed before ioctls. */
        memset(&mock, 0, sizeof(mock));
        mock.v6_conflict_iface = "ts6";
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(mock.v6_conflict_calls, 1u);
        ASSERT_EQ(mock.v4_calls, 0u);
        ASSERT_EQ(mock.v6_calls, 0u);
        ASSERT_EQ(mock.up_calls, 0u);
        ASSERT_EQ(mock.down_calls, 0u);
        ASSERT(strstr(reason, "ts6") != NULL);
        ASSERT(strstr(reason, "fd7a:23::/32") != NULL);

        memset(&mock, 0, sizeof(mock));
        mock.v6_conflict_rc = -1;
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(mock.v4_calls, 0u);
        ASSERT(strstr(reason, "IPv6 overlap check unavailable") != NULL);
        PASS();
    } _test_next:;
    mesh_tun_close_device();
    return failures;
}

static int run_tun_preconfigured_tests(void)
{
    int failures = 0;
    uint8_t key[32];
    memset(key, 0x42, sizeof(key));
    struct mesh_overlay_ip good_ip;
    ASSERT(mesh_overlay_derive_ip(key, &good_ip));

    TEST("mesh vpn tun preconfigured fallback: requires observed overlay addr + valid MTU, never mutates operator device") {
        struct tun_mock_if mock;
        struct mesh_tun_test_if_ops ops = {
            .check_v4_conflict = mock_check_v4_conflict,
            .check_v6_conflict = mock_check_v6_conflict,
            .configure_v4 = mock_cfg_v4,
            .configure_v6 = mock_cfg_v6,
            .set_up = mock_set_up,
            .inspect_if = mock_inspect_if,
            .set_down = mock_set_down,
            .ctx = &mock,
        };
        char actual[MESH_TUN_IFNAME_MAX], reason[MESH_TUN_REASON_MAX];
        struct mesh_tun_stats st;

        /* 1. EPERM on non-UP TUN degrades cleanly without touching device. */
        memset(&mock, 0, sizeof(mock));
        mock.v4_err = EPERM;
        mock.obs.is_up = false;
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(mock.down_calls, 0u);

        /* 2. EPERM on IFF_UP TUN missing exact local overlay address refuses fail-closed. */
        memset(&mock, 0, sizeof(mock));
        mock.v4_err = EPERM;
        mock.obs = (struct mesh_tun_observed_if){
            .is_up = true, .mtu = 1380u, .has_ipv4 = false, .has_ipv6 = false,
        };
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT(strstr(reason, "missing exact local overlay address") != NULL);
        ASSERT_EQ(mock.down_calls, 0u);

        /* 3. EPERM on IFF_UP TUN with oversized MTU 1500 or undersized MTU 576 refuses. */
        memset(&mock, 0, sizeof(mock));
        mock.v4_err = EPERM;
        mock.obs = (struct mesh_tun_observed_if){
            .is_up = true, .mtu = 1500u, .has_ipv4 = true, .has_ipv6 = true,
        };
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT(strstr(reason, "out of supported range") != NULL);
        ASSERT_EQ(mock.down_calls, 0u);

        mock.obs.mtu = 576u;
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(mock.down_calls, 0u);

        /* 4. EPERM when inspect probe fails degrades fail-closed without mutation. */
        memset(&mock, 0, sizeof(mock));
        mock.v4_err = EPERM;
        mock.inspect_err = EIO;
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(mock.down_calls, 0u);

        /* 5. EPERM on valid preconfigured IPv4-only TUN reports exact observed MTU 1280 and per-family truth. */
        memset(&mock, 0, sizeof(mock));
        mock.v4_err = EPERM;
        mock.obs = (struct mesh_tun_observed_if){
            .is_up = true, .mtu = 1280u, .has_ipv4 = true, .has_ipv6 = false,
        };
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_ACTIVE);
        mesh_tun_get_stats(&st);
        ASSERT(!st.configured);
        ASSERT_EQ(st.mtu, (uint16_t)1280u);
        ASSERT(st.ipv4_ready);
        ASSERT(!st.ipv6_ready);
        ASSERT(strstr(st.reason, "ipv4=ready ipv6=absent mtu=1280") != NULL);
        mesh_tun_close_device();
        ASSERT_EQ(mock.down_calls, 0u);

        /* 6. EPERM on valid preconfigured dual-stack TUN reports observed MTU 1380 and both families ready. */
        memset(&mock, 0, sizeof(mock));
        mock.v4_err = EPERM;
        mock.obs = (struct mesh_tun_observed_if){
            .is_up = true, .mtu = 1380u, .has_ipv4 = true, .has_ipv6 = true,
        };
        ASSERT_EQ(mesh_tun_test_configure_active("z23tun0", &good_ip, &ops,
                                                 actual, sizeof(actual), reason,
                                                 sizeof(reason)),
                  MESH_TUN_MODE_ACTIVE);
        mesh_tun_get_stats(&st);
        ASSERT(!st.configured);
        ASSERT_EQ(st.mtu, (uint16_t)1380u);
        ASSERT(st.ipv4_ready);
        ASSERT(st.ipv6_ready);
        ASSERT(strstr(st.reason, "ipv4=ready ipv6=ready mtu=1380") != NULL);
        mesh_tun_close_device();
        ASSERT_EQ(mock.down_calls, 0u);
        PASS();
    } _test_next:;
    mesh_tun_close_device();
    return failures;
}

static int run_tun_route_conflict_tests(void)
{
    int failures = 0;
    TEST("mesh vpn tun route conflict parser: ignores default/LAN/self/down, flags CGNAT overlap and malformed rows") {
        char hit[MESH_TUN_IFNAME_MAX];
        /* Default route, LAN route, down route, and self iface cleanly return 0. */
        ASSERT_EQ(mesh_tun_test_route_line_check(
                      "vethA\t00000000\tFE6433C6\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        ASSERT_EQ(mesh_tun_test_route_line_check(
                      "vethA\t006433C6\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        ASSERT_EQ(mesh_tun_test_route_line_check(
                      "ts0\t00004064\t00000000\t0000\t0\t0\t0\t0000C0FF\t0\t0\t0\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        ASSERT_EQ(mesh_tun_test_route_line_check(
                      "z23tun0\t00004064\t00000000\t0001\t0\t0\t0\t0000C0FF\t0\t0\t0\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        /* Exact /10, narrower /32 (100.100.100.100/32), and broader /8 (100.0.0.0/8) return 1. */
        ASSERT_EQ(mesh_tun_test_route_line_check(
                      "ts0\t00004064\t00000000\t0001\t0\t0\t0\t0000C0FF\t0\t0\t0\n",
                      "z23tun0", hit, sizeof(hit)),
                  1);
        ASSERT_STR_EQ(hit, "ts0");
        ASSERT_EQ(mesh_tun_test_route_line_check(
                      "tailscale0\t64646464\t00000000\t0001\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n",
                      "z23tun0", hit, sizeof(hit)),
                  1);
        ASSERT_STR_EQ(hit, "tailscale0");
        ASSERT_EQ(mesh_tun_test_route_line_check(
                      "wg0\t00000064\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n",
                      "z23tun0", hit, sizeof(hit)),
                  1);
        ASSERT_STR_EQ(hit, "wg0");
        /* Malformed or truncated rows return -1 (fail-closed uncertain). */
        ASSERT_EQ(mesh_tun_test_route_line_check("corrupt line\n", "z23tun0",
                                                 hit, sizeof(hit)),
                  -1);
        ASSERT_EQ(mesh_tun_test_route_line_check(
                      "ts0\tZZZZZZZZ\t00000000\t0001\t0\t0\t0\t0000C0FF\t0\t0\t0\n",
                      "z23tun0", hit, sizeof(hit)),
                  -1);
        PASS();
    } _test_next:;
    return failures;
}

static int run_tun_v6_route_conflict_tests(void)
{
    int failures = 0;
    TEST("mesh vpn tun IPv6 route conflict parser: ignores default/LAN/self/down/reject, flags fd7a:23::/32 overlap and malformed rows") {
        char hit[MESH_TUN_IFNAME_MAX];
        /* Default ::/0, LAN 2001:db8:1::/64, link-local fe80::/64, adjacent fd7a:24::/32, reject, down, and self -> 0. */
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db80001000000000000000000fe 00000400 00000001 00000000 00000003 vethA\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "20010db8000100000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 vethA\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "fd7a0024000000000000000000000000 20 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 other0\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "fd7a0023000000000000000000000000 20 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00200201 lo\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "fd7a0023000000000000000000000000 20 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000000 ts6\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "fd7a0023000000000000000000000000 20 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 z23tun0\n",
                      "z23tun0", hit, sizeof(hit)),
                  0);
        /* Exact /32, narrower /48, and broader /8 (fd00::/8) -> 1 with iface name. */
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "fd7a0023000000000000000000000000 20 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 ts6\n",
                      "z23tun0", hit, sizeof(hit)),
                  1);
        ASSERT_STR_EQ(hit, "ts6");
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "fd7a0023abcd00000000000000000000 30 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 wg6\n",
                      "z23tun0", hit, sizeof(hit)),
                  1);
        ASSERT_STR_EQ(hit, "wg6");
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "fd000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 ula0\n",
                      "z23tun0", hit, sizeof(hit)),
                  1);
        ASSERT_STR_EQ(hit, "ula0");
        /* Malformed or invalid prefix len (> 128) -> -1 (fail-closed). */
        ASSERT_EQ(mesh_tun_test_v6_route_line_check("bad v6 row\n", "z23tun0",
                                                    hit, sizeof(hit)),
                  -1);
        ASSERT_EQ(mesh_tun_test_v6_route_line_check(
                      "fd7a0023000000000000000000000000 81 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 ts6\n",
                      "z23tun0", hit, sizeof(hit)),
                  -1);
        PASS();
    } _test_next:;
    return failures;
}

static int run_vpn_peer_transport_tests(void)
{
    int failures = 0;
    TEST("mesh vpn peer transport reports offline when unwired") {
        uint8_t k_peer[32];
        memset(k_peer, 0x42, sizeof(k_peer));
        bool connected = true;
        const char *tr = mesh_vpn_peer_transport(k_peer, &connected);
        ASSERT_STR_EQ(tr, "offline");
        ASSERT(!connected);
        PASS();
    } _test_next:;
    return failures;
}

static bool vpn_test_rpc(struct rpc_table *tbl, const char *method,
                         const char *arg_json, struct json_value *out);

static bool vpn_test_peer_row(const struct json_value *row, const char *pairing_id,
                              const char *transport, const char *rtt_state,
                              int64_t rtt_us, bool relay_candidate)
{
    const struct json_value *rtt = json_get(row, "rtt_us");
    return strcmp(json_get_str(json_get(row, "pairing_id")), pairing_id) == 0 &&
           strcmp(json_get_str(json_get(row, "transport")), transport) == 0 &&
           strcmp(json_get_str(json_get(row, "rtt_state")), rtt_state) == 0 &&
           json_get_bool(json_get(row, "rtt_fresh")) == (strcmp(rtt_state, "fresh") == 0) &&
           json_get_bool(json_get(row, "relay_candidate")) == relay_candidate &&
           rtt && (rtt_us < 0 ? rtt->type == JSON_NULL
                             : rtt->type == JSON_INT && json_get_int(rtt) == rtt_us);
}

static bool vpn_test_peer_status(const char *pairing_id, const char *transport,
                                 const char *rtt_state, int64_t rtt_us,
                                 bool relay_candidate)
{
    struct rpc_table rpc;
    struct json_value result;
    json_init(&result);
    rpc_table_init(&rpc);
    mesh_vpn_register_rpc(&rpc);
    bool match = false;
    if (vpn_test_rpc(&rpc, "mesh_vpn_status", "{}", &result)) {
        const struct json_value *peers = json_get(&result, "peers");
        for (size_t i = 0; i < json_size(peers); i++) {
            if (vpn_test_peer_row(json_at(peers, i), pairing_id, transport,
                                  rtt_state, rtt_us, relay_candidate)) {
                match = true;
                break;
            }
        }
    }
    json_free(&result);
    return match;
}

static int run_vpn_peer_rtt_tests(const char *pairing_id, struct p2p_node *peer)
{
    int failures = 0;
    TEST("mesh vpn peer status uses generation-bound RTT with a freshness window") {
        struct noise_transport_snapshot session;
        mesh_vpn_test_time_ms(10000);
        ASSERT(vpn_test_peer_status(pairing_id, "direct", "unknown", -1, false));
        ASSERT(p2p_node_noise_snapshot(peer, &session));
        mesh_ping_test_observe(&session, MESH_PING_TRANSPORT_DIRECT_TCP, 10000000, 0);
        ASSERT(vpn_test_peer_status(pairing_id, "direct", "fresh", 0, false));
        mesh_vpn_test_time_ms(25001);
        ASSERT(vpn_test_peer_status(pairing_id, "direct", "stale", 0, false));
        session.connection_generation++;
        mesh_ping_test_observe(&session, MESH_PING_TRANSPORT_DIRECT_TCP, 25001000, 17);
        ASSERT(vpn_test_peer_status(pairing_id, "direct", "unknown", -1, false));
        PASS();
    } _test_next:;
    mesh_vpn_test_time_ms(0);
    return failures;
}

static int run_vpn_privacy_transport_tests(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_vpn", "privacy");
    struct mesh_term_fixture f;
    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a = NULL, *b = NULL, *nodes[2];
    struct send_segment *a_queue = NULL, *b_queue = NULL;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    memset(&nm, 0, sizeof(nm));
    memset(&mp, 0, sizeof(mp));
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));
    bool fixture_open = false;

    TEST("mesh vpn privacy: loopback onion ingress is tor, onlynet=onion blocks stale clearnet") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;
        char responder_pairing_id[65];
        ASSERT(vpn_pair_responder(&f, responder_pairing_id));
        ASSERT(mesh_term_pair_row(
            &f, &f.term_peer,
            MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));

        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
        memcpy(nm.identity_pub, f.resp_noise_pub, 32);

        struct net_address clear_addr, loop_addr;
        memset(&clear_addr, 0, sizeof(clear_addr));
        memset(&loop_addr, 0, sizeof(loop_addr));
        const unsigned char clear_ip[4] = {198, 51, 100, 10};
        const unsigned char loop_ip[4] = {127, 0, 0, 1};
        net_addr_set_ipv4(&clear_addr.svc.addr, clear_ip);
        clear_addr.svc.port = 18033;
        net_addr_set_ipv4(&loop_addr.svc.addr, loop_ip);
        loop_addr.svc.port = 41234;

        a = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &clear_addr, "vpn-clear",
                            false);
        b = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &loop_addr, "vpn-onion-in",
                            true);
        ASSERT(a && b);
        b->accepted_local_port = 18033;
        a->transport = f.term_peer.ini;
        b->transport = f.res_term;
        a->state = PEER_HANDSHAKE_COMPLETE;
        b->state = PEER_HANDSHAKE_COMPLETE;
        nodes[0] = a;
        nodes[1] = b;
        nm.nodes = nodes;
        nm.num_nodes = 2;
        a_queue = mesh_loop_sentinel(a);
        b_queue = mesh_loop_sentinel(b);
        ASSERT(a_queue && b_queue);

        mp.net_mgr = &nm;
        mp.params = chain_params_get();
        svc.msg_processor = &mp;
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        app_runtime_set_current(&runtime);

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_vpn_wire(&svc);

        /* 1. Armed onion-ingress loopback peer MUST report "tor", never "direct". */
        net_set_onion_ingress_port(18033);
        bool connected = false;
        ASSERT_STR_EQ(
            mesh_vpn_peer_transport(f.term_peer.noise_pub, &connected), "tor");
        ASSERT(connected);

        /* Clearnet peer reports "direct" while onlynet=onion is off. */
        ASSERT_STR_EQ(mesh_vpn_peer_transport(f.resp_noise_pub, &connected),
                      "direct");
        ASSERT(connected);
        ASSERT(vpn_test_peer_status(f.term_peer.pairing.pairing_id,
                                     "tor", "unknown", -1, false));
        failures += run_vpn_peer_rtt_tests(responder_pairing_id, a);

        /* Open a clearnet "ip" stream BEFORE flipping onlynet=onion. */
        struct mesh_overlay_ip ip_peer, ip_resp;
        ASSERT(mesh_overlay_derive_ip(f.term_peer.noise_pub, &ip_peer));
        ASSERT(mesh_overlay_derive_ip(f.resp_noise_pub, &ip_resp));
        struct mesh_overlay_table tbl;
        mesh_overlay_table_init(&tbl);
        uint8_t resp_pid[32];
        memset(resp_pid, 0x66, 32);
        ASSERT(mesh_overlay_table_add(&tbl, resp_pid, f.resp_noise_pub,
                                      "resp").ok);
        uint8_t pkt_v4[64];
        size_t pkt_len =
            build_ipv4_pkt(pkt_v4, ip_peer.ipv4, ip_resp.ipv4, 16);
        mesh_tun_test_set_local_pubkey(f.term_peer.noise_pub);
        ASSERT_EQ(mesh_tun_send_packet(pkt_v4, pkt_len, &tbl),
                  MESH_OVERLAY_PKT_OK);

        /* 2. Enable -onlynet=onion: stale clearnet peer must report offline
         *    and be refused by both mesh_ping_start and mesh_tun_send_packet
         *    (even though a clearnet "ip" stream was already open). */
        netbase_set_onlynet_onion(true);
        ASSERT_STR_EQ(mesh_vpn_peer_transport(f.resp_noise_pub, &connected),
                      "offline");
        ASSERT(!connected);
        ASSERT(vpn_test_peer_status(responder_pairing_id,
                                     "offline", "unknown", -1, false));
        /* Inbound Tor onion-ingress peer remains reachable as "tor". */
        ASSERT_STR_EQ(
            mesh_vpn_peer_transport(f.term_peer.noise_pub, &connected), "tor");
        ASSERT(connected);

        uint32_t token = 0;
        enum mesh_stream_refusal refusal = MESH_STREAM_OK;
        ASSERT(!mesh_ping_start(f.resp_noise_pub, &token, &refusal));
        ASSERT_EQ(refusal, MESH_STREAM_REFUSED_UNAVAILABLE);
        ASSERT_EQ(mesh_tun_send_packet(pkt_v4, pkt_len, &tbl),
                  MESH_OVERLAY_PKT_ERR_PEER_UNPAIRED);
        PASS();
    } _test_next:;

    netbase_set_onlynet_onion(false);
    net_set_onion_ingress_port(0);
    mesh_vpn_shutdown();
    mesh_tun_test_reset();
    mesh_stream_test_reset();
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    if (a) {
        a->transport = NULL;
        if (a_queue)
            mesh_loop_free_queue(a, a_queue);
        p2p_node_release(a);
    }
    if (b) {
        b->transport = NULL;
        if (b_queue)
            mesh_loop_free_queue(b, b_queue);
        p2p_node_release(b);
    }
    free(a_queue);
    free(b_queue);
    if (nm.nodes) {
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
    }
    if (fixture_open)
        mesh_term_fixture_close(&f);
    test_rm_rf_recursive(dir);
    return failures;
}

static int run_scored_session_capability_test(struct net_manager *nm,
                                               const uint8_t target[32])
{
    int failures = 0;
    TEST_CASE("mesh session selection: stricter capability refusal leaves scoring untouched") {
        struct noise_transport_snapshot selected;
        uint64_t serial, generation;
        uint64_t rtt_us;
        ASSERT(boot_mesh_select_tor_session(nm, target, &selected));
        ASSERT_EQ(boot_mesh_select_session(nm, target, MESH_PAIRING_CAP_TUNNEL,
                                           &selected, NULL, false),
                  BOOT_MESH_SESSION_ADMISSION_REFUSED);
        boot_mesh_session_test_direct(target, &serial, &generation, &rtt_us);
        ASSERT_EQ(serial, 0);
    } TEST_END;
    return failures;
}

static int run_scored_session_privacy_test(struct net_manager *nm,
    struct p2p_node *tcp, struct p2p_node *onion, struct mesh_term_fixture *f,
    char pairing_id[65])
{
    int failures = 0;
    TEST_CASE("mesh session selection: onion-only and live pairing admission precede scoring") {
        netbase_set_onlynet_onion(true);
        struct noise_transport_snapshot selected, onion_session;
        bool direct = true;
        const uint8_t *target = f->resp_noise_pub;
        ASSERT(p2p_node_noise_snapshot(onion, &onion_session));
        ASSERT(!boot_mesh_select_preferred_session(nm, target, &selected, &direct));
        ASSERT(!boot_mesh_select_tor_session(nm, target, &selected));
        ASSERT(vpn_pair_responder(f, pairing_id));
        ASSERT(boot_mesh_select_preferred_session(nm, target, &selected, &direct));
        ASSERT(!direct);
        ASSERT_EQ(selected.connection_serial, onion_session.connection_serial);
        ASSERT(memcmp(selected.transcript_hash, onion_session.transcript_hash, 32) == 0);
        size_t tcp_before = tcp->send_size;
        size_t onion_before = onion->send_size;
        uint32_t token = 0;
        enum mesh_stream_refusal refusal = MESH_STREAM_OK;
        ASSERT(mesh_ping_start(target, &token, &refusal));
        ASSERT_EQ(tcp->send_size, tcp_before);
        ASSERT(onion->send_size > onion_before);
        mesh_ping_cancel(token);
        atomic_store(&onion->disconnect, true);
        ASSERT(!boot_mesh_select_preferred_session(nm, target, &selected, &direct));
        ASSERT_EQ(boot_mesh_select_session(nm, target, MESH_PAIRING_CAP_STATUS_READ,
                                           &selected, &direct, false),
                  BOOT_MESH_SESSION_UNAVAILABLE_ONION_ONLY);
        ASSERT(!mesh_ping_start(target, &token, &refusal));
        ASSERT_EQ(refusal, MESH_STREAM_REFUSED_UNAVAILABLE);
        ASSERT_EQ(token, 0);
        ASSERT_EQ(tcp->send_size, tcp_before);
    } TEST_END;
    atomic_store(&onion->disconnect, false);
    netbase_set_onlynet_onion(false);
    return failures;
}

static bool capture_ping_binding(struct mesh_stream *st, void *ctx)
{
    if (!st->local_initiator || st->ended)
        return true;
    struct noise_transport_snapshot *out = ctx;
    out->established = true;
    out->connection_generation = st->connection_generation;
    memcpy(out->transcript_hash, st->transcript_hash, 32);
    return false;
}

static int run_scored_session_recovery_test(struct net_manager *nm,
    const uint8_t target[32], struct p2p_node *onion)
{
    int failures = 0;
    TEST_CASE("mesh session selection: direct-open backoff, hold, and immutable ping binding") {
        struct noise_transport_snapshot selected, binding = {0}, after = {0};
        bool direct = true;
        mesh_stream_visit(MESH_PING_SERVICE_NAME, capture_ping_binding, &binding);
        ASSERT(binding.established);
        boot_mesh_session_test_time(1005);
        atomic_store(&onion->disconnect, true);
        const char *reason;
        bool inspected = boot_mesh_route_status(nm, target, 1005, &selected,
                                                 &direct, &reason);
        enum boot_mesh_session_result can_open =
            boot_mesh_select_session(nm, target, MESH_PAIRING_CAP_STATUS_READ,
                                     &selected, &direct, false);
        bool can_lookup = boot_mesh_select_preferred_session(nm, target, &selected, &direct);
        atomic_store(&onion->disconnect, false);
        ASSERT(!inspected);
        ASSERT_EQ(can_open, BOOT_MESH_SESSION_UNAVAILABLE);
        ASSERT(can_lookup && direct);
        boot_mesh_session_test_time(1010);
        ASSERT(boot_mesh_select_preferred_session(nm, target, &selected, &direct));
        ASSERT(!direct);
        ASSERT(memcmp(binding.transcript_hash, selected.transcript_hash, 32) == 0);
        boot_mesh_session_test_time(2000);
        ASSERT(boot_mesh_select_preferred_session(nm, target, &selected, &direct));
        ASSERT(!direct);
        for (uint64_t now = 11007; now <= 11009; now++) {
            boot_mesh_session_test_time(now);
            ASSERT(boot_mesh_select_preferred_session(nm, target, &selected, &direct));
            ASSERT(!direct);
        }
        boot_mesh_session_test_time(11010);
        ASSERT(boot_mesh_select_preferred_session(nm, target, &selected, &direct));
        ASSERT(direct);
        ASSERT(memcmp(binding.transcript_hash, selected.transcript_hash, 32) != 0);
        mesh_stream_visit(MESH_PING_SERVICE_NAME, capture_ping_binding, &after);
        ASSERT(after.established);
        ASSERT_EQ(after.connection_generation, binding.connection_generation);
        ASSERT(memcmp(after.transcript_hash, binding.transcript_hash, 32) == 0);
    } TEST_END;
    return failures;
}

static int run_scored_session_rtt_test(struct net_manager *nm, const uint8_t target[32])
{
    int failures = 0;
    TEST_CASE("mesh session selection: consecutive fresh bound RTTs change the next transport") {
        struct noise_transport_snapshot tcp, onion, selected;
        bool direct = false;
        ASSERT_EQ(boot_mesh_select_session(nm, target, MESH_PAIRING_CAP_STATUS_READ,
                                           &tcp, &direct, false), BOOT_MESH_SESSION_OK);
        ASSERT(direct);
        ASSERT(boot_mesh_select_tor_session(nm, target, &onion));
        struct noise_transport_snapshot earlier_tcp = tcp;
        earlier_tcp.connection_generation++;
        mesh_ping_test_observe(&earlier_tcp, MESH_PING_TRANSPORT_DIRECT_TCP,
                               21010000, 100000);
        mesh_ping_test_observe(&onion, MESH_PING_TRANSPORT_ONION, 21010000, 20000);
        boot_mesh_session_test_time(21010);
        ASSERT_EQ(boot_mesh_select_session(nm, target, MESH_PAIRING_CAP_STATUS_READ,
                                           &selected, &direct, false), BOOT_MESH_SESSION_OK);
        ASSERT(direct);
        mesh_ping_test_observe(&tcp, MESH_PING_TRANSPORT_DIRECT_TCP, 21011000, 100000);
        mesh_ping_test_observe(&onion, MESH_PING_TRANSPORT_ONION, 21011000, 20000);
        boot_mesh_session_test_time(21011);
        uint64_t serial_before, generation_before, rtt_before;
        boot_mesh_session_test_direct(target, &serial_before, &generation_before, &rtt_before);
        const char *reason;
        ASSERT(boot_mesh_route_status(nm, target, 21011, &selected, &direct, &reason));
        ASSERT(direct);
        ASSERT_EQ(selected.connection_serial, tcp.connection_serial);
        uint64_t serial, generation, rtt_us;
        boot_mesh_session_test_direct(target, &serial, &generation, &rtt_us);
        ASSERT_EQ(serial, serial_before);
        ASSERT_EQ(generation, generation_before);
        ASSERT_EQ(rtt_us, rtt_before);
        ASSERT(rtt_us != 100000);

        for (uint64_t now = 21011; now <= 21015; now++) {
            if (now >= 21014)
                mesh_ping_test_observe(&onion, MESH_PING_TRANSPORT_ONION, now * 1000, 20000);
            boot_mesh_session_test_time(now);
            ASSERT_EQ(boot_mesh_select_session(nm, target, MESH_PAIRING_CAP_STATUS_READ,
                                               &selected, &direct, false), BOOT_MESH_SESSION_OK);
            ASSERT_EQ(direct, now < 21015);
        }
        ASSERT_EQ(selected.connection_serial, onion.connection_serial);
        ASSERT(boot_mesh_route_status(nm, target, 21015, &selected, &direct, &reason));
        ASSERT(!direct);
        ASSERT_EQ(selected.connection_serial, onion.connection_serial);

        /* Once the metrics expire, transport precedence chooses TCP again. */
        for (uint64_t now = 81016; now <= 81018; now++) {
            boot_mesh_session_test_time(now);
            ASSERT_EQ(boot_mesh_select_session(nm, target, MESH_PAIRING_CAP_STATUS_READ,
                                               &selected, &direct, false), BOOT_MESH_SESSION_OK);
            ASSERT_EQ(direct, now == 81018);
        }
    } TEST_END;
    return failures;
}

static int run_scored_session_reconnect_test(struct net_manager *nm,
    struct p2p_node *tcp, struct p2p_node *onion, const uint8_t target[32],
    struct noise_transport *replacement, bool challenger_direct)
{
    int failures = 0;
    struct p2p_node *challenger = challenger_direct ? tcp : onion;
    struct p2p_node *incumbent = challenger_direct ? onion : tcp;
    struct noise_transport *original = challenger->transport;
    enum mesh_ping_transport challenger_path = challenger_direct ?
        MESH_PING_TRANSPORT_DIRECT_TCP : MESH_PING_TRANSPORT_ONION;
    enum mesh_ping_transport incumbent_path = challenger_direct ?
        MESH_PING_TRANSPORT_ONION : MESH_PING_TRANSPORT_DIRECT_TCP;

    mesh_ping_test_reset();
    boot_mesh_session_test_time(0);
    TEST_CASE(challenger_direct ? "mesh session: direct reconnect restarts confirmations" :
                                 "mesh session: onion reconnect restarts confirmations") {
        struct noise_transport_snapshot before, after, baseline, selected;
        bool direct;
        ASSERT(p2p_node_noise_snapshot(challenger, &before));
        ASSERT(p2p_node_noise_snapshot(incumbent, &baseline));
        boot_mesh_session_test_time(1000);
        atomic_store(&challenger->disconnect, true);
        ASSERT(boot_mesh_select_preferred_session(nm, target, &selected, &direct));
        ASSERT_EQ(direct, !challenger_direct);
        atomic_store(&challenger->disconnect, false);

        mesh_ping_test_observe(&baseline, incumbent_path, 11000000, 100000);
        for (uint64_t now = 11000; now < 11002; now++) {
            mesh_ping_test_observe(&before, challenger_path, now * 1000, 20000);
            boot_mesh_session_test_time(now);
            ASSERT(boot_mesh_select_preferred_session(nm, target, &selected, &direct));
            ASSERT_EQ(direct, !challenger_direct);
        }

        /* Replace the established transport without a capture of the gap. */
        challenger->transport = replacement;
        ASSERT(p2p_node_noise_snapshot(challenger, &after));
        ASSERT(before.connection_serial != after.connection_serial);
        ASSERT(before.connection_generation != after.connection_generation);
        for (uint64_t now = 11002; now <= 11004; now++) {
            mesh_ping_test_observe(&after, challenger_path, now * 1000, 20000);
            boot_mesh_session_test_time(now);
            ASSERT(boot_mesh_select_preferred_session(nm, target, &selected, &direct));
            ASSERT_EQ(direct, now == 11004 ? challenger_direct : !challenger_direct);
        }
        ASSERT_EQ(selected.connection_serial, after.connection_serial);
        ASSERT_EQ(selected.connection_generation, after.connection_generation);
    } TEST_END;
    challenger->transport = original;
    atomic_store(&challenger->disconnect, false);
    boot_mesh_session_test_time(0);
    mesh_ping_test_reset();
    return failures;
}

static int run_scored_session_reconnect_tests(struct net_manager *nm,
    struct p2p_node *tcp, struct p2p_node *onion, const uint8_t target[32],
    const char *fixture_dir)
{
    int failures = 0;
    struct noise_transport *replacement = NULL, *responder = NULL;
    uint8_t responder_priv[32];
    TEST_CASE("mesh session: establish a replacement Noise session for the paired peer") {
        const uint8_t initiator_priv[32] = {0x44};
        uint8_t responder_pub[32];
        char responder_dir[320], error[160];
        snprintf(responder_dir, sizeof(responder_dir), "%s/resp", fixture_dir);
        ASSERT(v2_identity_load_or_create(responder_dir, responder_priv, responder_pub,
                                          error, sizeof(error)));
        ASSERT(memcmp(responder_pub, target, 32) == 0);
        ASSERT(mesh_term_handshake(initiator_priv, responder_priv, &replacement, &responder));
    } TEST_END;
    memory_cleanse(responder_priv, sizeof(responder_priv));
    if (!failures) {
        failures += run_scored_session_reconnect_test(nm, tcp, onion, target, replacement, true);
        failures += run_scored_session_reconnect_test(nm, tcp, onion, target, replacement, false);
    }
    noise_transport_free(replacement);
    noise_transport_free(responder);
    return failures;
}

static int run_scored_session_stale_snapshot_test(struct net_manager *nm,
    struct p2p_node *tcp, struct p2p_node *onion, const uint8_t target[32])
{
    int failures = 0;
    struct noise_transport *original_tcp = tcp->transport;
    boot_mesh_session_test_time(0);
    TEST_CASE("mesh session selection: a same-ms older capture routes and preserves the newer sample") {
        struct noise_transport_snapshot tcp_session, onion_session, selected;
        ASSERT(p2p_node_noise_snapshot(tcp, &tcp_session));
        ASSERT(p2p_node_noise_snapshot(onion, &onion_session));
        ASSERT(tcp_session.connection_serial != onion_session.connection_serial);
        ASSERT(tcp_session.connection_generation != onion_session.connection_generation);
        const bool tcp_is_older = tcp_session.connection_serial < onion_session.connection_serial;
        const struct noise_transport_snapshot *older = tcp_is_older ? &tcp_session : &onion_session;
        const struct noise_transport_snapshot *newer = tcp_is_older ? &onion_session : &tcp_session;
        boot_mesh_session_test_time(82000);
        uint64_t older_capture = boot_mesh_session_test_capture_order();
        uint64_t newer_capture = boot_mesh_session_test_capture_order();
        mesh_ping_test_observe(newer, MESH_PING_TRANSPORT_DIRECT_TCP, 82000000, 20000);
        ASSERT_EQ(boot_mesh_session_test_select(newer, newer_capture, &selected),
                  BOOT_MESH_SESSION_OK);
        mesh_ping_test_observe(older, MESH_PING_TRANSPORT_DIRECT_TCP, 82000000, 10000);
        ASSERT_EQ(boot_mesh_session_test_select(older, older_capture, &selected),
                  BOOT_MESH_SESSION_OK);
        ASSERT(selected.established);
        ASSERT_EQ(selected.connection_serial, older->connection_serial);
        ASSERT_EQ(selected.connection_generation, older->connection_generation);
        uint64_t serial, generation;
        uint64_t rtt_us;
        boot_mesh_session_test_direct(target, &serial, &generation, &rtt_us);
        ASSERT_EQ(serial, newer->connection_serial);
        ASSERT_EQ(generation, newer->connection_generation);
        ASSERT_EQ(rtt_us, 20000);

        /* Make the older Noise connection the live direct candidate. */
        if (!tcp_is_older)
            tcp->transport = onion->transport;
        bool direct;
        ASSERT_EQ(boot_mesh_select_session(nm, target, MESH_PAIRING_CAP_STATUS_READ,
                                           &selected, &direct, false), BOOT_MESH_SESSION_OK);
        ASSERT(direct);
        ASSERT_EQ(selected.connection_serial, older->connection_serial);
    } TEST_END;
    tcp->transport = original_tcp;
    boot_mesh_session_test_time(0);
    return failures;
}

static int run_vpn_direct_drop_tor_failover_tests(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_vpn", "tor_failover");
    struct mesh_term_fixture f;
    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a = NULL, *b = NULL, *nodes[2];
    struct send_segment *a_queue = NULL, *b_queue = NULL;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    memset(&nm, 0, sizeof(nm));
    memset(&mp, 0, sizeof(mp));
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));
    bool fixture_open = false;

    TEST("mesh vpn direct-drop failover: retries Tor-bound once, never falls back to another clearnet session") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;

        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
        memcpy(nm.identity_pub, f.term_peer.noise_pub, 32);

        struct net_address clear_addr, loop_addr, clear2_addr;
        memset(&clear_addr, 0, sizeof(clear_addr));
        memset(&loop_addr, 0, sizeof(loop_addr));
        memset(&clear2_addr, 0, sizeof(clear2_addr));
        const unsigned char clear_ip[4] = {198, 51, 100, 10};
        const unsigned char clear2_ip[4] = {198, 51, 100, 20};
        const unsigned char loop_ip[4] = {127, 0, 0, 1};
        net_addr_set_ipv4(&clear_addr.svc.addr, clear_ip);
        clear_addr.svc.port = 18033;
        net_addr_set_ipv4(&clear2_addr.svc.addr, clear2_ip);
        clear2_addr.svc.port = 18033;
        net_addr_set_ipv4(&loop_addr.svc.addr, loop_ip);
        loop_addr.svc.port = 41234;

        /* Both sessions connect to the same peer_static (f.resp_noise_pub)
         * with distinct Noise transcripts: `a` is direct clearnet, `b` is
         * inbound Tor onion-ingress. */
        a = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &clear_addr, "vpn-dir",
                            false);
        b = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &loop_addr, "vpn-tor",
                            true);
        ASSERT(a && b);
        b->accepted_local_port = 18033;
        a->transport = f.term_peer.ini;
        b->transport = f.status_peer.ini;
        a->state = PEER_HANDSHAKE_COMPLETE;
        b->state = PEER_HANDSHAKE_COMPLETE;
        nodes[0] = a;
        nodes[1] = b;
        nm.nodes = nodes;
        nm.num_nodes = 2;
        a_queue = mesh_loop_sentinel(a);
        b_queue = mesh_loop_sentinel(b);
        ASSERT(a_queue && b_queue);

        mp.net_mgr = &nm;
        mp.params = chain_params_get();
        svc.msg_processor = &mp;
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        app_runtime_set_current(&runtime);

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_vpn_wire(&svc);
        net_set_onion_ingress_port(18033);

        char responder_pairing_id[65];
        failures += run_scored_session_privacy_test(&nm, a, b, &f, responder_pairing_id);
        failures += run_scored_session_capability_test(&nm, f.resp_noise_pub);
        mesh_stream_test_reset();
        boot_mesh_session_test_time(0);
        boot_mesh_session_test_time(1000);
        /* 1. Direct link hits send ceiling -> ping retries once bound to Tor
         *    and succeeds over `b` without touching `a`. */
        size_t hard_cap = net_send_peer_bytes_hard_cap();
        a->send_size = hard_cap;
        size_t b_open_before = b->send_size;
        uint32_t token = 0;
        enum mesh_stream_refusal refusal = MESH_STREAM_OK;
        ASSERT(mesh_ping_start(f.resp_noise_pub, &token, &refusal));
        ASSERT(token != 0);
        ASSERT_EQ(refusal, MESH_STREAM_OK);
        ASSERT(b->send_size > b_open_before);
        mesh_ping_cancel(token);
        atomic_store(&a->disconnect, false);
        failures += run_scored_session_recovery_test(&nm, f.resp_noise_pub, b);
        failures += run_scored_session_rtt_test(&nm, f.resp_noise_pub);
        failures += run_scored_session_reconnect_tests(&nm, a, b, f.resp_noise_pub, dir);
        failures += run_scored_session_stale_snapshot_test(&nm, a, b, f.resp_noise_pub);

        /* 2. Same direct-drop recovery on the "ip" overlay stream opener. */
        mesh_stream_test_reset();
        atomic_store(&a->disconnect, false);
        a->send_size = hard_cap;
        size_t b_before = b->send_size;
        struct mesh_overlay_ip ip_local, ip_resp;
        ASSERT(mesh_overlay_derive_ip(f.term_peer.noise_pub, &ip_local));
        ASSERT(mesh_overlay_derive_ip(f.resp_noise_pub, &ip_resp));
        struct mesh_overlay_table tbl;
        mesh_overlay_table_init(&tbl);
        uint8_t resp_pid[32];
        memset(resp_pid, 0x77, 32);
        ASSERT(mesh_overlay_table_add(&tbl, resp_pid, f.resp_noise_pub,
                                      "resp").ok);
        uint8_t pkt_v4[64];
        size_t pkt_len =
            build_ipv4_pkt(pkt_v4, ip_local.ipv4, ip_resp.ipv4, 16);
        mesh_tun_test_set_local_pubkey(f.term_peer.noise_pub);
        ASSERT_EQ(mesh_tun_send_packet(pkt_v4, pkt_len, &tbl),
                  MESH_OVERLAY_PKT_OK);
        ASSERT(b->send_size > b_before);

        /* 3. When sibling `b` is clearnet (not Tor), a direct-open failure
         *    must NOT fall back to `b`. */
        mesh_stream_test_reset();
        net_set_onion_ingress_port(0);
        b->addr = clear2_addr;
        b->inbound = false;
        b->accepted_local_port = 0;
        atomic_store(&a->disconnect, false);
        a->send_size = hard_cap;
        b_before = b->send_size;
        token = 0;
        refusal = MESH_STREAM_OK;
        ASSERT(!mesh_ping_start(f.resp_noise_pub, &token, &refusal));
        ASSERT_EQ(refusal, MESH_STREAM_REFUSED_UNAVAILABLE);
        ASSERT_EQ(b->send_size, b_before);
        b->addr = loop_addr;
        b->inbound = true;
        b->accepted_local_port = 18033;
        net_set_onion_ingress_port(18033);
        netbase_set_onlynet_onion(true);
        ASSERT(db_mesh_pairing_revoke(&f.ndb, responder_pairing_id, 2));
        struct noise_transport_snapshot revoked_session;
        ASSERT(!boot_mesh_select_preferred_session(&nm, f.resp_noise_pub,
                                                    &revoked_session, NULL));
        ASSERT(!boot_mesh_select_tor_session(&nm, f.resp_noise_pub, &revoked_session));
        b_before = b->send_size;
        ASSERT(!mesh_ping_start(f.resp_noise_pub, &token, &refusal));
        ASSERT_EQ(refusal, MESH_STREAM_REFUSED_PEER_UNPAIRED);
        ASSERT_EQ(b->send_size, b_before);
        PASS();
    } _test_next:;

    boot_mesh_session_test_time(0);
    netbase_set_onlynet_onion(false);
    net_set_onion_ingress_port(0);
    mesh_vpn_shutdown();
    mesh_tun_test_reset();
    mesh_stream_test_reset();
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    if (a) {
        a->transport = NULL;
        if (a_queue)
            mesh_loop_free_queue(a, a_queue);
        p2p_node_release(a);
    }
    if (b) {
        b->transport = NULL;
        if (b_queue)
            mesh_loop_free_queue(b, b_queue);
        p2p_node_release(b);
    }
    free(a_queue);
    free(b_queue);
    if (nm.nodes) {
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
    }
    if (fixture_open)
        mesh_term_fixture_close(&f);
    test_rm_rf_recursive(dir);
    return failures;
}

static bool vpn_test_rpc(struct rpc_table *tbl, const char *method,
                         const char *arg_json, struct json_value *out)
{
    struct json_value params;
    json_init(&params);
    json_set_array(&params);
    struct json_value arg;
    json_init(&arg);
    if (!json_read(&arg, arg_json, strlen(arg_json))) {
        json_free(&params);
        return false;
    }
    json_push_back(&params, &arg);
    json_free(&arg);
    json_init(out);
    const struct rpc_command *cmd = rpc_table_find(tbl, method);
    bool ok = cmd && cmd->actor(&params, false, out);
    json_free(&params);
    return ok;
}

static bool vpn_test_write_names(const char *dir, const char *text)
{
    char path[1024];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, MESH_VPN_NAMES_FILE);
    if (n < 0 || (size_t)n >= sizeof(path))
        return false;
    FILE *file = fopen(path, "wb");
    if (!file)
        return false;
    bool written = fputs(text, file) >= 0;
    return fclose(file) == 0 && written;
}

static bool vpn_test_names_match(const char *dir, const char *expected)
{
    char path[1024];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, MESH_VPN_NAMES_FILE);
    if (n < 0 || (size_t)n >= sizeof(path))
        return false;
    size_t expected_len = strlen(expected);
    char *readback = NULL;
    size_t len = 0;
    if (!zcl_read_whole_file_text(path, expected_len, &readback, &len,
                                 "test_mesh_vpn"))
        return false;
    bool match = len == expected_len && memcmp(readback, expected, len) == 0;
    free(readback);
    return match;
}

static int run_dns_edns_tests(void)
{
    int failures = 0;
    TEST("mesh vpn DNS: mixed case, EDNS0, local zones and missing records") {
        struct mesh_overlay_table table;
        mesh_overlay_table_init(&table);
        uint8_t id[32] = {1}, key[32] = {2};
        ASSERT(mesh_overlay_table_add(&table, id, key, "mymac").ok);
        const struct mesh_overlay_ip *ip = &table.entries[0].ip;
        uint8_t a[] = {
            0xab, 0xcd, 1, 0x20, 0, 1, 0, 0, 0, 0, 0, 1,
            5, 'M','y','M','a','c', 3, 'Z','2','3', 0, 0, 1, 0, 1,
            0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0
        };
        uint8_t v6[] = {
            0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1,
            5, 'M','y','M','a','c', 4, 'M','e','S','h', 0, 0, 28, 0, 1,
            0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 6, 0, 12, 0, 2, 0, 0
        };
        uint8_t reply[MESH_DNS_UDP_MAX];
        enum mesh_dns_outcome out;
        size_t n = mesh_dns_handle_query(a, sizeof(a), &table, NULL, reply,
                                          sizeof(reply), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_ANSWERED);
        ASSERT_EQ(n, 27u + 16u);
        ASSERT_EQ(reply[11], 0);
        ASSERT_EQ(reply[3], 0);
        ASSERT_EQ(memcmp(reply + 12, a + 12, 15), 0);
        ASSERT_EQ(memcmp(reply + n - 4, ip->ipv4, 4), 0);
        n = mesh_dns_handle_query(v6, sizeof(v6), &table, NULL, reply,
                                  sizeof(reply), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_ANSWERED);
        ASSERT_EQ(n, 28u + 28u);
        ASSERT_EQ(memcmp(reply + 12, v6 + 12, 16), 0);
        ASSERT_EQ(memcmp(reply + n - 16, ip->ipv6, 16), 0);
        v6[sizeof(v6) - 3] = 3; /* padding exceeds OPT RDATA */
        ASSERT_EQ(mesh_dns_handle_query(v6, sizeof(v6), &table, NULL, reply,
                                         sizeof(reply), &out), MESH_DNS_HEADER_LEN);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_FORMERR);

        a[24] = 15; /* MX */
        ASSERT_EQ(mesh_dns_handle_query(a, sizeof(a), &table, NULL, reply,
                                         sizeof(reply), &out), 27u);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NODATA);
        ASSERT_EQ(reply[3], 0);
        ASSERT_EQ(reply[7], 0);
        a[13] = 'X';
        ASSERT_EQ(mesh_dns_handle_query(a, sizeof(a), &table, NULL, reply,
                                         sizeof(reply), &out), 27u);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NXDOMAIN);
        ASSERT_EQ(reply[2] & 4u, 4u);
        a[13] = 'M';
        memcpy(a + 19, "com", 3);
        ASSERT_EQ(mesh_dns_handle_query(a, sizeof(a), &table, NULL, reply,
                                         sizeof(reply), &out), 27u);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NXDOMAIN);
        ASSERT_EQ(reply[2] & 4u, 0u);
        ASSERT_EQ(reply[3], MESH_DNS_RCODE_NXDOMAIN);
        memcpy(a + 19, "Z23", 3);
        a[24] = 1;
        const unsigned rounds = 200000;
        size_t bytes = 0;
        uint64_t start = platform_time_monotonic_ns();
        for (unsigned i = 0; i < rounds; i++) {
            a[1] = (uint8_t)i;
            bytes += mesh_dns_handle_query(a, sizeof(a), &table, NULL, reply,
                                           sizeof(reply), &out);
        }
        uint64_t elapsed = platform_time_monotonic_ns() - start;
        ASSERT_EQ(bytes, rounds * 43u);
        if (elapsed)
            printf("mesh DNS EDNS0 A: %.2f ns/query, %.0f queries/sec\n",
                   (double)elapsed / rounds, 1e9 * rounds / (double)elapsed);
        PASS();
    } _test_next:;
    return failures;
}

static bool dns_snapshot_fixture(struct mesh_overlay_table *out, void *ctx)
{
    uint8_t id[32] = {1}, key[32] = {2};
    /* A failed loader can leave a matching entry in the partial snapshot. */
    return mesh_overlay_table_add(out, id, key, "alpha").ok && *(bool *)ctx;
}

static int dns_fixture_query(platform_socket_t client,
                             const struct sockaddr_in *dst, const uint8_t *query,
                             size_t len, uint8_t reply[MESH_DNS_UDP_MAX])
{
    if (platform_socket_send_to(client, query, len,
                                (const struct sockaddr *)dst, sizeof(*dst)) !=
            (int)len ||
        platform_socket_wait_readable(client, 3000) <= 0)
        return -1;
    return platform_socket_receive_from(client, reply, MESH_DNS_UDP_MAX,
                                        NULL, NULL);
}

static int run_dns_refresh_tests(void)
{
    int failures = 0;
    bool available = true;
    struct mesh_dns_config cfg = {
        .table_fn = dns_snapshot_fixture, .table_ctx = &available,
    };
    struct mesh_dns_server *srv = NULL;
    platform_socket_t client = PLATFORM_SOCKET_INVALID;
    TEST("mesh vpn DNS: sender filter, oversized UDP drop and snapshot recovery") {
        ASSERT(mesh_dns_sender_allowed(0x7f000001u));
        ASSERT(!mesh_dns_sender_allowed(0xc0000201u));
        ASSERT(!mesh_dns_sender_allowed(0x0100007fu));
        srv = mesh_dns_start(&cfg);
        ASSERT(srv != NULL);
        mesh_dns_step(srv);
        client = platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
        ASSERT(client != PLATFORM_SOCKET_INVALID);
        struct sockaddr_in dst = {0};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(mesh_dns_bound_port(srv));
        uint8_t query[] = {
            0xab, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            5, 'a','l','p','h','a', 3, 'z','2','3', 0, 0, 1, 0, 1
        };
        /* Change only the sender of an answerable query. */
        struct sockaddr_in peer = dst;
        peer.sin_addr.s_addr = htonl(0xc0000209u); /* 192.0.2.9 */
        ASSERT_EQ(mesh_dns_test_inject_datagram(srv, &peer, query, sizeof(query)), 0u);
        struct mesh_dns_stats stats;
        mesh_dns_get_stats(srv, &stats);
        ASSERT_EQ(stats.queries_total, 1u);
        ASSERT_EQ(stats.errors_total, 1u);
        ASSERT_EQ(stats.answered_total, 0u);
        ASSERT_EQ(stats.nxdomain_total, 0u);
        ASSERT_EQ(stats.nodata_total, 0u);
        ASSERT_EQ(stats.refused_total, 0u);

        /* The first 512 bytes alone form a valid query with EDNS padding. */
        uint8_t large[MESH_DNS_UDP_MAX + 1u] = {0};
        uint8_t opt[] = {0, 0, 41, 2, 0, 0, 0, 0, 0, 1, 218, 0, 12, 1, 214};
        memcpy(large, query, sizeof(query));
        large[11] = 1;
        memcpy(large + sizeof(query), opt, sizeof(opt));
        ASSERT_EQ(platform_socket_send_to(client, large, sizeof(large),
                                           (const struct sockaddr *)&dst,
                                           sizeof(dst)), (int)sizeof(large));

        /* The next response on this socket must belong to the second ID. */
        uint8_t reply[MESH_DNS_UDP_MAX], addr[4];
        query[1] = 2;
        ASSERT_EQ(dns_fixture_query(client, &dst, query, sizeof(query), reply),
                  (int)sizeof(query) + 16);
        ASSERT_EQ(reply[1], 2);
        ASSERT_EQ(reply[2], 0x85);
        ASSERT_EQ(reply[3], MESH_DNS_RCODE_NOERROR);
        ASSERT_EQ(reply[7], 1);
        memcpy(addr, reply + sizeof(query) + 12, sizeof(addr));
        ASSERT_EQ(platform_socket_wait_readable(client, 0), 0);

        available = false;
        mesh_dns_step(srv);
        query[1] = 3;
        ASSERT_EQ(dns_fixture_query(client, &dst, query, sizeof(query), reply),
                  (int)sizeof(query));
        ASSERT_EQ(reply[1], 3);
        ASSERT_EQ(reply[2], 0x81);
        ASSERT_EQ(reply[3], 2);
        ASSERT_EQ(reply[6], 0);
        ASSERT_EQ(reply[7], 0);
        ASSERT_EQ(memcmp(reply + 12, query + 12, sizeof(query) - 12), 0);

        available = true;
        mesh_dns_step(srv);
        query[1] = 4;
        ASSERT_EQ(dns_fixture_query(client, &dst, query, sizeof(query), reply),
                  (int)sizeof(query) + 16);
        ASSERT_EQ(reply[1], 4);
        ASSERT_EQ(reply[2], 0x85);
        ASSERT_EQ(reply[3], MESH_DNS_RCODE_NOERROR);
        ASSERT_EQ(memcmp(addr, reply + sizeof(query) + 12, sizeof(addr)), 0);
        mesh_dns_get_stats(srv, &stats);
        ASSERT_EQ(stats.queries_total, 5u);
        ASSERT_EQ(stats.errors_total, 3u);
        ASSERT_EQ(stats.nxdomain_total, 0u);
        ASSERT_EQ(stats.answered_total, 2u);
        PASS();
    } _test_next:;
    if (client != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close(client);
    mesh_dns_stop(srv);
    return failures;
}

static int run_dns_frame_tests(void)
{
    int failures = 0;
    TEST("mesh vpn DNS: bounded questions and malformed datagrams") {
        const uint8_t valid[] = {
            1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            4, 's','e','l','f', 3, 'z','2','3', 0, 0, 1, 0, 1
        };
        uint8_t q[MESH_DNS_UDP_MAX + 1] = {0}, reply[MESH_DNS_UDP_MAX];
        enum mesh_dns_outcome out;
        const struct mesh_overlay_ip local = {.ipv4 = {100, 64, 1, 2}};
        const struct { uint8_t pos, value; } bad[] = {
            {5, 0}, {5, 2}, {7, 1}, {9, 1}, {11, 1}, {12, 64}, {12, 63},
            {12, 0xc0}, {12, 0xff}, {13, 0}, {13, '.'}
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            memcpy(q, valid, sizeof(valid));
            q[bad[i].pos] = bad[i].value;
            if (q[12] == 0xc0)
                q[13] = 12;
            ASSERT_EQ(mesh_dns_handle_query(q, sizeof(valid), NULL, &local,
                                             reply, sizeof(reply), &out), 12u);
            ASSERT_EQ(out, MESH_DNS_OUTCOME_FORMERR);
            ASSERT_EQ(reply[3], MESH_DNS_RCODE_FORMERR);
        }
        memcpy(q, valid, sizeof(valid));
        for (size_t len = 0; len < sizeof(valid); len++) {
            size_t n = mesh_dns_handle_query(q, len, NULL, &local, reply,
                                              sizeof(reply), &out);
            ASSERT_EQ(n, len < 12 ? 0u : 12u);
        }
        ASSERT_EQ(mesh_dns_handle_query(q, sizeof(q), NULL, &local, reply,
                                         sizeof(reply), &out), 0u);
        q[2] = 0x81;
        ASSERT_EQ(mesh_dns_handle_query(q, sizeof(valid), NULL, &local, reply,
                                         sizeof(reply), &out), 0u);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_DROP);
        q[2] = 1;
        q[23] = 28;
        ASSERT_EQ(mesh_dns_handle_query(q, sizeof(valid), NULL, &local, reply,
                                         sizeof(reply), &out), sizeof(valid));
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NODATA);
        memset(q + 12, 'a', 256);
        q[12] = q[76] = q[140] = 63;
        q[204] = 61;
        memcpy(q + 266, valid + 21, 5);
        ASSERT_EQ(mesh_dns_handle_query(q, 271, NULL, &local, reply,
                                         sizeof(reply), &out), 271u);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NXDOMAIN);
        q[204] = 62;
        q[266] = 'a';
        memcpy(q + 267, valid + 21, 5);
        ASSERT_EQ(mesh_dns_handle_query(q, 272, NULL, &local, reply,
                                         sizeof(reply), &out), 12u);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_FORMERR);
        PASS();
    } _test_next:;
    return failures;
}

static bool vpn_test_dns_a(const char *label, const uint8_t *expected_ip)
{
    uint8_t query[MESH_DNS_UDP_MAX] = {0x12, 0x34, 0x01, 0, 0, 1};
    uint8_t reply[MESH_DNS_UDP_MAX];
    static const uint8_t zone_and_question[] = {3, 'z', '2', '3', 0, 0, 1, 0, 1};
    size_t len = strlen(label);
    size_t pos = MESH_DNS_HEADER_LEN;
    query[pos++] = (uint8_t)len;
    memcpy(query + pos, label, len);
    pos += len;
    memcpy(query + pos, zone_and_question, sizeof(zone_and_question));
    pos += sizeof(zone_and_question);

    struct mesh_overlay_table table;
    if (!mesh_vpn_load_overlay_table(&table))
        return false;
    enum mesh_dns_outcome outcome;
    size_t n = mesh_dns_handle_query(query, pos, &table, NULL, reply,
                                      sizeof(reply), &outcome);
    if (!expected_ip)
        return outcome == MESH_DNS_OUTCOME_NXDOMAIN && n == pos &&
               (reply[3] & 0x0fu) == MESH_DNS_RCODE_NXDOMAIN && reply[7] == 0;
    return outcome == MESH_DNS_OUTCOME_ANSWERED && n == pos + 16u &&
           (reply[3] & 0x0fu) == MESH_DNS_RCODE_NOERROR && reply[7] == 1 &&
           memcmp(reply + pos + 12u, expected_ip, 4) == 0;
}

#ifdef __linux__
static char *vpn_test_cli_rpc(const char *method, const char *params, void *ctx)
{
    if (strcmp(method, "mesh_vpn_status") != 0 || strcmp(params, "[{}]") != 0)
        return NULL;
    struct json_value status;
    bool ok = vpn_test_rpc(ctx, method, "{}", &status);
    char wire[8192];
    size_t n = ok ? json_write(&status, wire, sizeof(wire)) : sizeof(wire);
    json_free(&status);
    return n < sizeof(wire) ? strdup(wire) : NULL;
}

static bool vpn_test_cli_status(struct rpc_table *table, const char *dir,
                                struct json_value *out)
{
    FILE *capture = tmpfile();
    if (!capture)
        return false;
    int saved = dup(fileno(stdout));
    bool ok = false;
    if (saved >= 0 && fflush(stdout) == 0 &&
        dup2(fileno(capture), fileno(stdout)) >= 0) {
        const char *args[] = {"vpn", "status", "--json"};
        node_rpc_client_set_thread_inprocess(vpn_test_cli_rpc, table);
        int rc = zcl_native_command_main("mesh", args, 3, dir, 0, CHAIN_MAIN,
                                         false);
        node_rpc_client_set_thread_inprocess(NULL, NULL);
        bool flushed = fflush(stdout) == 0;
        bool restored = dup2(saved, fileno(stdout)) >= 0;
        if (rc == 0 && flushed && restored && fseek(capture, 0, SEEK_SET) == 0) {
            char wire[8192];
            size_t n = fread(wire, 1, sizeof(wire), capture);
            ok = !ferror(capture) && n < sizeof(wire) && json_read(out, wire, n);
        }
    }
    if (saved >= 0)
        close(saved);
    fclose(capture);
    return ok;
}
#endif

#ifdef __linux__
static unsigned tun_write_calls;

static ssize_t tun_mock_write(int fd, const void *pkt, size_t len)
{
    (void)fd;
    (void)pkt;
    switch (tun_write_calls++) {
    case 0: errno = EAGAIN; return -1;
    case 1: return (ssize_t)len - 1;
    case 2: errno = EIO; return -1;
    case 3: errno = EINTR; return -1;
    case 4: return (ssize_t)len;
    default: errno = EINTR; return -1;
    }
}

static bool tun_json_counter(const struct json_value *result, const char *key,
                             int64_t expected)
{
    const struct json_value *field = json_get(result, key);
    return field && field->type == JSON_INT && json_get_int(field) == expected;
}

static int run_tun_write_accounting_tests(void)
{
    int failures = 0;
    int pair[2] = {-1, -1};
    struct json_value result;
    json_init(&result);
    mesh_tun_test_reset();
    tun_write_calls = 0;

    TEST("TUN writes account for backpressure, short writes, errors and EINTR in status JSON") {
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                             0, pair), 0);
        ASSERT(mesh_tun_test_attach_fd(pair[0], tun_mock_write));
        pair[0] = -1; /* Device owns this descriptor. */
        const uint8_t pkt[20] = {0x45};
        for (size_t i = 0; i < 5u; i++)
            mesh_tun_test_write_packet(pkt, sizeof(pkt));
        ASSERT_EQ(tun_write_calls, 7u);

        struct rpc_table rpc;
        rpc_table_init(&rpc);
        mesh_vpn_register_rpc(&rpc);
        ASSERT(vpn_test_rpc(&rpc, "mesh_vpn_status", "{}", &result));
        ASSERT(tun_json_counter(&result, "tun_rx_packets", 1));
        ASSERT(tun_json_counter(&result, "tun_rx_drops_eagain", 1));
        ASSERT(tun_json_counter(&result, "tun_rx_drops_error", 3));
        ASSERT(tun_json_counter(&result, "tun_tx_packets", 0));
        ASSERT(tun_json_counter(&result, "tun_tx_drops", 0));
        ASSERT(tun_json_counter(&result, "tun_pump_batches", 0));
        PASS();
    } _test_next:;

    mesh_tun_test_reset();
    if (pair[0] >= 0)
        (void)close(pair[0]);
    if (pair[1] >= 0)
        (void)close(pair[1]);
    json_free(&result);
    return failures;
}

static bool tun_queue_packets(int fd, size_t count)
{
    const uint8_t pkt[20] = {0x45};
    for (size_t i = 0; i < count; i++) {
        if (send(fd, pkt, sizeof(pkt), 0) != (ssize_t)sizeof(pkt))
            return false;
    }
    return true;
}

static int run_tun_readiness_tests(void)
{
    int failures = 0;
    int pair[2] = {-1, -1};
    mesh_tun_test_reset();

    TEST("TUN drains 128 queued packets in two batches, wakes again and joins on stop") {
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                             0, pair), 0);
        /* Queue the complete burst before startup so batch boundaries are fixed. */
        ASSERT(tun_queue_packets(pair[1], 128));
        ASSERT(mesh_tun_test_attach_fd(pair[0], NULL));
        int device_fd = pair[0];
        pair[0] = -1;

        /* No VPN supervisor is running. Both batches must come from fd readiness. */
        ASSERT(mesh_tun_test_wait_for_batches(2));
        struct mesh_vpn_status status;
        mesh_vpn_status(&status);
        ASSERT_EQ(status.tun.tun_pump_batches, UINT64_C(2));
        ASSERT_EQ(status.tun.tun_tx_drops, UINT64_C(128));

        ASSERT(tun_queue_packets(pair[1], 1));
        ASSERT(mesh_tun_test_wait_for_batches(3));
        mesh_vpn_status(&status);
        ASSERT_EQ(status.tun.tun_pump_batches, UINT64_C(3));
        ASSERT_EQ(status.tun.tun_tx_drops, UINT64_C(129));

        mesh_tun_close_device();
        ASSERT_EQ(fcntl(device_fd, F_GETFD), -1);
        ASSERT_EQ(errno, EBADF);
        mesh_vpn_status(&status);
        ASSERT_EQ(status.tun.mode, MESH_TUN_MODE_OFF);
        ASSERT_EQ(status.tun.tun_pump_batches, UINT64_C(3));
        ASSERT_EQ(status.tun.tun_tx_drops, UINT64_C(129));
        PASS();
    } _test_next:;

    mesh_tun_test_reset();
    if (pair[0] >= 0)
        (void)close(pair[0]);
    if (pair[1] >= 0)
        (void)close(pair[1]);
    return failures;
}

static pthread_mutex_t tun_shutdown_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t tun_shutdown_changed = PTHREAD_COND_INITIALIZER;
static bool tun_shutdown_reader_waiting;
static bool tun_shutdown_closing;

static void tun_shutdown_before_table_load(void)
{
    pthread_mutex_lock(&tun_shutdown_mu);
    tun_shutdown_reader_waiting = true;
    pthread_cond_signal(&tun_shutdown_changed);
    while (!tun_shutdown_closing)
        pthread_cond_wait(&tun_shutdown_changed, &tun_shutdown_mu);
    pthread_mutex_unlock(&tun_shutdown_mu);
}

static bool tun_shutdown_wait_for_reader(void)
{
    struct timespec deadline;
    if (timespec_get(&deadline, TIME_UTC) != TIME_UTC)
        return false;
    deadline.tv_sec += 5;
    pthread_mutex_lock(&tun_shutdown_mu);
    int error = 0;
    while (!tun_shutdown_reader_waiting && error == 0)
        error = pthread_cond_timedwait(&tun_shutdown_changed, &tun_shutdown_mu,
                                       &deadline);
    bool ready = tun_shutdown_reader_waiting;
    pthread_mutex_unlock(&tun_shutdown_mu);
    return ready;
}

static void tun_shutdown_before_close(void)
{
    pthread_mutex_lock(&tun_shutdown_mu);
    tun_shutdown_closing = true;
    pthread_cond_signal(&tun_shutdown_changed);
    pthread_mutex_unlock(&tun_shutdown_mu);
}

static int run_vpn_tun_shutdown_test(void)
{
    int failures = 0;
    int pair[2] = {-1, -1};
    mesh_tun_test_reset();
    tun_shutdown_reader_waiting = false;
    tun_shutdown_closing = false;
    mesh_vpn_test_tun_shutdown_hooks(tun_shutdown_before_table_load,
                                     tun_shutdown_before_close);

    TEST("VPN down joins a TUN reader that needs the VPN lock for an in-flight packet") {
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                             0, pair), 0);
        ASSERT(mesh_tun_test_attach_fd(pair[0], NULL));
        int device_fd = pair[0];
        pair[0] = -1;
        ASSERT(tun_queue_packets(pair[1], 1));
        ASSERT(tun_shutdown_wait_for_reader());

        struct mesh_vpn_status status;
        mesh_vpn_down(&status);
        ASSERT_EQ(status.tun.mode, MESH_TUN_MODE_OFF);
        ASSERT_EQ(status.tun.tun_pump_batches, UINT64_C(1));
        ASSERT_EQ(status.tun.tun_tx_drops, UINT64_C(1));
        ASSERT_EQ(fcntl(device_fd, F_GETFD), -1);
        ASSERT_EQ(errno, EBADF);
        PASS();
    } _test_next:;

    mesh_vpn_down(NULL);
    mesh_vpn_test_tun_shutdown_hooks(NULL, NULL);
    mesh_tun_test_reset();
    if (pair[0] >= 0)
        (void)close(pair[0]);
    if (pair[1] >= 0)
        (void)close(pair[1]);
    return failures;
}
#endif

static int run_vpn_distcc_calibration_json_test(void)
{
    int failures = 0;
    struct json_value result;
    json_init(&result);
    TEST("mesh VPN status JSON exposes live distcc calibration") {
        mesh_distcc_shutdown();
        mesh_distcc_test_ipc_record_local_obs(1u, 11u, 0u);
        mesh_distcc_test_ipc_record_local_obs(64u * 1024u, 22u, 0u);
        mesh_distcc_test_ipc_record_local_obs(256u * 1024u, 33u, 0u);
        mesh_distcc_test_ipc_record_local_obs(1024u * 1024u, 44u, 0u);
        const uint8_t pk[32] = {1};
        mesh_distcc_test_ipc_record_shadow(pk, 1u, 4096u, 100u, 80u, 0u, NULL);
        mesh_distcc_test_ipc_record_shadow(pk, 1u, 4096u, 20u, 0u, 0u, NULL);

        struct rpc_table tbl;
        rpc_table_init(&tbl);
        mesh_vpn_register_rpc(&tbl);
        ASSERT(vpn_test_rpc(&tbl, "mesh_vpn_status", "{}", &result));
        ASSERT_EQ(json_get_int(json_get(&result, "distcc_local_obs_count")), 4);
        ASSERT_EQ(json_get_int(json_get(&result, "distcc_local_ewma_b0_ms")), 11);
        ASSERT_EQ(json_get_int(json_get(&result, "distcc_local_ewma_b1_ms")), 22);
        ASSERT_EQ(json_get_int(json_get(&result, "distcc_local_ewma_b2_ms")), 33);
        ASSERT_EQ(json_get_int(json_get(&result, "distcc_local_ewma_b3_ms")), 44);
        ASSERT_EQ(json_get_int(json_get(&result, "distcc_peer_hit_ewma_pct")), 25);
        ASSERT_EQ(json_get_int(json_get(&result, "distcc_peer_cold_ewma_ms")), 80);
        PASS();
    }
_test_next:
    json_free(&result);
    mesh_distcc_shutdown();
    return failures;
}

static int vpn_test_deny_pairing_reads(void *ctx, int action, const char *table,
                                      const char *column, const char *db,
                                      const char *trigger)
{
    (void)ctx;
    (void)column;
    (void)db;
    (void)trigger;
    return action == SQLITE_READ && table && strcmp(table, "mesh_pairings") == 0
        ? SQLITE_DENY : SQLITE_OK;
}

static int64_t vpn_route_wall_ms;

static int64_t vpn_route_clock(void *ctx)
{
    (void)ctx;
    return vpn_route_wall_ms;
}

static int vpn_route_trace(unsigned event, void *ctx, void *stmt, void *text)
{
    (void)stmt;
    if (event == SQLITE_TRACE_STMT && text && strstr(text, "FROM mesh_pairings"))
        (*(unsigned *)ctx)++;
    return 0;
}

static int run_vpn_tun_route_tests(void)
{
    int failures = 0;
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof(dir), "mesh_vpn", "routes");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db db = {0};
    struct db_service service = {.node_db = &db, .started = true};
    struct app_runtime_context runtime = {.db_service = &service};
    struct db_mesh_pairing row = {
        .network_genesis = {1}, .peer_master_pubkey = {2}, .peer_noise_pubkey = {3},
        .capability_mask = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
        .delegation_sequence = 1, .paired_at = 1, .expires_at = VPN_TEST_EXPIRES,
    };
    struct mesh_overlay_table table;
    sqlite3 *writer = NULL;
    unsigned reads = 0;
    const clock_iface_t *saved = clock_default();
    clock_iface_t clock = *saved;
    clock.now_wall_ms = vpn_route_clock;
    TEST("TUN routes reuse only an unchanged pairing view in the same wall second") {
        ASSERT(node_db_open(&db, path));
        ASSERT(db.pairing_ro_db != NULL);
        ASSERT(db_mesh_pairing_insert(&db, &row));
        ASSERT_EQ(sqlite3_open_v2(path, &writer, SQLITE_OPEN_READWRITE, NULL), SQLITE_OK);
        app_runtime_set_current(&runtime);
        vpn_route_wall_ms = (row.expires_at - 1) * 1000;
        clock_set_default(&clock);
        ASSERT_EQ(sqlite3_trace_v2(db.db, SQLITE_TRACE_STMT, vpn_route_trace, &reads), SQLITE_OK);
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT_EQ(reads, 1u);
        mesh_overlay_table_init(&table);
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT_EQ(reads, 1u);

        vpn_route_wall_ms += 1000;
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 0u);
        vpn_route_wall_ms -= 1000;
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT_EQ(reads, 3u);
        ASSERT_EQ(sqlite3_exec(db.db, "BEGIN", NULL, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT_EQ(sqlite3_exec(db.db, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT_EQ(reads, 5u);

        /* Simulate a different process committing without our in-process epoch. */
        ASSERT_EQ(sqlite3_exec(writer, "BEGIN IMMEDIATE; UPDATE mesh_pairings SET revoked_at=100,"
                               "revocation_generation=1", NULL, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT_EQ(sqlite3_exec(writer, "COMMIT", NULL, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 0u);
        row.peer_noise_pubkey[0]++;
        row.paired_at = 200;
        ASSERT(db_mesh_pairing_insert(&db, &row));
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT_EQ(sqlite3_set_authorizer(db.db, vpn_test_deny_pairing_reads, NULL), SQLITE_OK);
        vpn_route_wall_ms -= 1000;
        ASSERT(!mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 0u);
        ASSERT_EQ(sqlite3_set_authorizer(db.db, NULL, NULL), SQLITE_OK);
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT(memcmp(table.entries[0].noise_pubkey, row.peer_noise_pubkey, 32) == 0);

        /* Preserve history without letting it displace a newly paired machine. */
        for (unsigned i = 0; i < MESH_OVERLAY_TABLE_MAX; i++) {
            struct db_mesh_pairing old = {
                .network_genesis = {1}, .peer_master_pubkey = {2},
                .peer_noise_pubkey = {5, (uint8_t)i}, .delegation_sequence = 1,
                .capability_mask = i % 3 == 0 ? MESH_PAIRING_CAP_TUNNEL
                                               : MESH_PAIRING_CAP_STATUS_READ,
                .paired_at = 10, .expires_at = i % 3 == 1 ? 100 : VPN_TEST_EXPIRES,
                .revoked_at = i % 3 == 2 ? 50 : 0,
                .revocation_generation = i % 3 == 2 ? 1 : 0,
            };
            ASSERT(db_mesh_pairing_insert(&db, &old));
        }
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT(memcmp(table.entries[0].noise_pubkey, row.peer_noise_pubkey, 32) == 0);
        ASSERT(mesh_vpn_load_overlay_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT(memcmp(table.entries[0].noise_pubkey, row.peer_noise_pubkey, 32) == 0);

        /* Simulate a full page of malformed rows with STATUS_READ only in owner options. */
        ASSERT_EQ(sqlite3_exec(writer, "PRAGMA ignore_check_constraints=ON;"
                               "UPDATE mesh_pairings SET capability_mask=16,owner_capabilities=1,"
                               "expires_at=4102444800,revoked_at=0,revocation_generation=0 "
                               "WHERE paired_at=10; PRAGMA ignore_check_constraints=OFF",
                               NULL, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_changes(writer), MESH_OVERLAY_TABLE_MAX);
        ASSERT(mesh_vpn_load_tun_table(&table));
        ASSERT_EQ(table.count, 1u);
        ASSERT(memcmp(table.entries[0].noise_pubkey, row.peer_noise_pubkey, 32) == 0);
        PASS();
    } _test_next:;
    clock_set_default(saved);
    app_runtime_set_current(NULL);
    if (writer)
        sqlite3_close(writer);
    if (db.open) {
        (void)sqlite3_set_authorizer(db.db, NULL, NULL);
        (void)sqlite3_trace_v2(db.db, 0, NULL, NULL);
        if (!sqlite3_get_autocommit(db.db))
            (void)sqlite3_exec(db.db, "ROLLBACK", NULL, NULL, NULL);
        node_db_close(&db);
    }
    test_rm_rf_recursive(dir);
    return failures;
}

static int run_vpn_alias_and_tunnel_resolve_tests(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_vpn", "magicdns_cli");
    struct mesh_term_fixture f;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    struct rpc_table tbl;
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));
    rpc_table_init(&tbl);
    bool fixture_open = false;

    TEST("mesh vpn magicdns cli: alias persistence, conflict refusal, and tunnel alias resolution") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;
        ASSERT(mesh_term_pair_row(
            &f, &f.term_peer,
            MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));
        ASSERT(mesh_term_pair_row(
            &f, &f.status_peer,
            MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));

        svc.datadir = dir;
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        app_runtime_set_current(&runtime);

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_vpn_wire(&svc);
        mesh_tunnel_test_bind(&svc);
        mesh_tunnel_test_reset();
        mesh_vpn_register_rpc(&tbl);
        mesh_tunnel_register_rpc(&tbl);
        boot_mesh_drop_register_rpc(&tbl);
        boot_mesh_status_register_rpc(&tbl, &f.ndb, &dbsvc);
        boot_mesh_terminal_register_rpc(&tbl);

        char pid_hex[65], alias[MESH_OVERLAY_ALIAS_MAX], refusal[32];
        ASSERT(mesh_vpn_set_alias(f.term_peer.pairing.pairing_id, "ALPHA.Z23",
                                  pid_hex, alias, refusal));
        ASSERT_STR_EQ(pid_hex, f.term_peer.pairing.pairing_id);
        ASSERT_STR_EQ(alias, "alpha");

        struct mesh_overlay_table loaded;
        ASSERT(mesh_vpn_load_overlay_table(&loaded));
        bool ambiguous = false;
        const struct mesh_overlay_entry *hit =
            mesh_overlay_resolve(&loaded, "alpha.z23", &ambiguous);
        ASSERT(hit != NULL && !ambiguous);
        ASSERT_STR_EQ(hit->alias, "alpha");

        /* Duplicate and invalid aliases are refused without mutating disk. */
        ASSERT(!mesh_vpn_set_alias(f.status_peer.pairing.pairing_id, "alpha",
                                   pid_hex, alias, refusal));
        ASSERT_STR_EQ(refusal, "alias_taken");
        ASSERT_STR_EQ(pid_hex, "");
        ASSERT(!mesh_vpn_set_alias(f.status_peer.pairing.pairing_id,
                                   "bad..label", pid_hex, alias, refusal));
        ASSERT_STR_EQ(refusal, "alias_invalid");

        /* Tunnel allow/deny resolve alpha.z23 to canonical 64-hex pairing id. */
        struct json_value res;
        ASSERT(vpn_test_rpc(
            &tbl, "mesh_tunnel_allow",
            "{\"peer\":\"alpha.z23\",\"port\":2222,\"why\":\"magicdns\"}",
            &res));
        ASSERT(json_get_bool(json_get(&res, "ok")));
        json_free(&res);

        struct mesh_tunnel_allow_row rows[4];
        size_t total = 0;
        ASSERT_EQ(mesh_tunnel_allow_list(rows, 4, &total), (size_t)1);
        ASSERT_EQ(total, (size_t)1);
        ASSERT_STR_EQ(rows[0].peer, f.term_peer.pairing.pairing_id);
        ASSERT_EQ(rows[0].port, (uint16_t)2222);

        /* Shared resolver and tunnel list expose the peer's MagicDNS alias. */
        char resolved_hex[65];
        ASSERT(mesh_vpn_resolve_peer_hex("alpha.z23", resolved_hex, &ambiguous));
        ASSERT(!ambiguous);
        ASSERT_STR_EQ(resolved_hex, f.term_peer.pairing.pairing_id);
        ASSERT_STR_EQ(mesh_vpn_alias_for_hex(&loaded, resolved_hex), "alpha");

        ASSERT(vpn_test_rpc(&tbl, "mesh_tunnel_list", "{}", &res));
        const struct json_value *allow_arr = json_get(&res, "allow");
        ASSERT(allow_arr && allow_arr->type == JSON_ARR &&
               json_size(allow_arr) == 1);
        ASSERT_STR_EQ(
            json_get_str(json_get(json_at(allow_arr, 0), "alias")), "alpha");
        json_free(&res);

        /* Status and terminal RPCs resolve alpha.z23 past INVALID_PAIRING_ID,
         * while unknown aliases remain INVALID_PAIRING_ID. */
        ASSERT(vpn_test_rpc(&tbl, "mesh_status_request",
                            "{\"pairing_id\":\"alpha.z23\"}", &res));
        ASSERT(strcmp(json_get_str(json_get(&res, "code")),
                      "INVALID_PAIRING_ID") != 0);
        json_free(&res);
        ASSERT(vpn_test_rpc(&tbl, "mesh_status_request",
                            "{\"pairing_id\":\"unknown.z23\"}", &res));
        ASSERT_STR_EQ(json_get_str(json_get(&res, "code")),
                      "INVALID_PAIRING_ID");
        json_free(&res);
        ASSERT(vpn_test_rpc(&tbl, "mesh_terminal_open",
                            "{\"pairing_id\":\"alpha.z23\"}", &res));
        ASSERT(strcmp(json_get_str(json_get(&res, "code")),
                      "INVALID_PAIRING_ID") != 0);
        json_free(&res);
        ASSERT(vpn_test_rpc(&tbl, "mesh_terminal_open",
                            "{\"pairing_id\":\"unknown.z23\"}", &res));
        ASSERT_STR_EQ(json_get_str(json_get(&res, "code")),
                      "INVALID_PAIRING_ID");
        json_free(&res);

        ASSERT(vpn_test_rpc(&tbl, "mesh_tunnel_deny",
                            "{\"peer\":\"alpha.z23\",\"port\":2222}", &res));
        ASSERT(json_get_bool(json_get(&res, "ok")));
        json_free(&res);
        ASSERT_EQ(mesh_tunnel_allow_list(rows, 4, &total), (size_t)0);

        /* RPC remove clears alias from <datadir>/mesh_names. */
        ASSERT(vpn_test_rpc(&tbl, "mesh_vpn_name",
                            "{\"peer\":\"alpha.z23\",\"remove\":true}", &res));
        ASSERT(json_get_bool(json_get(&res, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&res, "alias")), "");
        json_free(&res);

        ASSERT(mesh_vpn_load_overlay_table(&loaded));
        ASSERT(mesh_overlay_resolve(&loaded, "alpha.z23", &ambiguous) == NULL);

        /* First read a valid file, then reject the entire malformed update. */
        char names[256];
        int n = snprintf(names, sizeof(names), "%s alpha\n",
                         f.term_peer.pairing.pairing_id);
        ASSERT(n > 0 && (size_t)n < sizeof(names));
        ASSERT(vpn_test_write_names(dir, names));
        ASSERT(vpn_test_rpc(&tbl, "mesh_vpn_status", "{}", &res));
        ASSERT(json_get_bool(json_get(&res, "names_load_ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&res, "names_load_error")), "");
        ASSERT_EQ(json_get_int(json_get(&res, "peers_connected")), 0);
        json_free(&res);

        struct mesh_overlay_ip ip;
        ASSERT(mesh_overlay_derive_ip(f.term_peer.noise_pub, &ip));
        ASSERT(vpn_test_dns_a("unknown", NULL));
        ASSERT(vpn_test_dns_a("alpha", ip.ipv4));

        ASSERT_EQ(sqlite3_set_authorizer(f.ndb.db, vpn_test_deny_pairing_reads,
                                        NULL), SQLITE_OK);
        bool loaded_during_db_failure = mesh_vpn_load_overlay_table(&loaded);
        bool saved_during_db_failure = mesh_vpn_set_alias(
            "alpha.z23", "bravo", pid_hex, alias, refusal);
        ASSERT_EQ(sqlite3_set_authorizer(f.ndb.db, NULL, NULL), SQLITE_OK);
        ASSERT(!loaded_during_db_failure);
        ASSERT(!saved_during_db_failure);
        ASSERT_STR_EQ(refusal, "pairing_list_failed");
        ASSERT(vpn_test_names_match(dir, names));

        char malformed[256];
        n = snprintf(malformed, sizeof(malformed), "%s partial\ninvalid row\n",
                     f.status_peer.pairing.pairing_id);
        ASSERT(n > 0 && (size_t)n < sizeof(malformed));
        ASSERT(vpn_test_write_names(dir, malformed));
        ASSERT(!mesh_vpn_set_alias("alpha.z23", "bravo", pid_hex, alias,
                                   refusal));
        ASSERT_STR_EQ(refusal, "names_load_failed");
        ASSERT_STR_EQ(pid_hex, "");
        ASSERT_STR_EQ(alias, "");
        ASSERT(vpn_test_names_match(dir, malformed));
        struct mesh_vpn_status status;
        mesh_vpn_status(&status);
        ASSERT(!status.names_load_ok);
        ASSERT_STR_EQ(status.names_load_error, "ALIAS_LINE_MALFORMED");
#ifdef __linux__
        ASSERT(vpn_test_cli_status(&tbl, dir, &res));
        const struct json_value *status_body = json_get(&res, "data");
#else
        ASSERT(vpn_test_rpc(&tbl, "mesh_vpn_status", "{}", &res));
        const struct json_value *status_body = &res;
#endif
        const struct json_value *load_ok = json_get(status_body, "names_load_ok");
        ASSERT(load_ok && load_ok->type == JSON_BOOL && !json_get_bool(load_ok));
        ASSERT_STR_EQ(json_get_str(json_get(status_body, "names_load_error")),
                      "ALIAS_LINE_MALFORMED");
        json_free(&res);
        ASSERT(vpn_test_dns_a("partial", NULL));
        ASSERT(vpn_test_dns_a("alpha", ip.ipv4));

        /* Repair the file before reloading and saving a new alias. */
        ASSERT(vpn_test_write_names(dir, names));
        ASSERT(vpn_test_rpc(&tbl, "mesh_vpn_status", "{}", &res));
        ASSERT(json_get_bool(json_get(&res, "names_load_ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&res, "names_load_error")), "");
        json_free(&res);

        /* A valid file also survives a failure to allocate its read buffer. */
        zcl_alloc_fault_fail_next("zcl_read_whole_file_text");
        ASSERT(!mesh_vpn_set_alias("alpha.z23", "bravo", pid_hex, alias,
                                   refusal));
        ASSERT_STR_EQ(refusal, "names_load_failed");
        ASSERT(vpn_test_names_match(dir, names));
        mesh_vpn_status(&status);
        ASSERT(!status.names_load_ok);
        ASSERT(status.names_load_error[0] != '\0');

        ASSERT(mesh_vpn_set_alias("alpha.z23", "BRAVO.Mesh", pid_hex, alias,
                                  refusal));
        ASSERT_STR_EQ(alias, "bravo");
        mesh_vpn_status(&status);
        ASSERT(status.names_load_ok);
        ASSERT_STR_EQ(status.names_load_error, "");
        ASSERT(vpn_test_dns_a("alpha", NULL));
        ASSERT(vpn_test_dns_a("bravo", ip.ipv4));
        PASS();
    } _test_next:;

    mesh_tunnel_test_reset();
    mesh_tunnel_test_bind(NULL);
    mesh_vpn_shutdown();
    mesh_stream_test_reset();
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    if (fixture_open)
        mesh_term_fixture_close(&f);
    test_rm_rf_recursive(dir);
    return failures;
}

static int run_vpn_autostart_arg_tests(void)
{
    int failures = 0;
    struct boot_svc_ctx svc;
    memset(&svc, 0, sizeof(svc));
    const char *empty_argv[] = {"z23"};
    const char *auto_argv[] = {"z23", "-meshvpn=1", "-meshvpn-port=0",
                               "-meshvpn-dns-port=0"};

    TEST("mesh vpn autostart: -meshvpn=1 starts loopback SOCKS5 and MagicDNS on wire, default off") {
        ParseParameters(1, empty_argv);
        mesh_vpn_wire(&svc);
        struct mesh_vpn_status st;
        mesh_vpn_status(&st);
        ASSERT(!st.socks5.running);
        ASSERT_EQ(st.socks5.bound_port, (uint16_t)0);
        ASSERT(!st.dns.running);
        ASSERT_EQ(st.dns.bound_port, (uint16_t)0);
        mesh_vpn_shutdown();

        ParseParameters(4, auto_argv);
        mesh_vpn_wire(&svc);
        mesh_vpn_status(&st);
        ASSERT(st.socks5.running);
        ASSERT(st.socks5.bound_port > 0);
        ASSERT(st.dns.running);
        ASSERT(st.dns.bound_port > 0);
        ASSERT_EQ(st.tun.mode, MESH_TUN_MODE_SOCKS5_ONLY);
        mesh_vpn_shutdown();
        mesh_vpn_status(&st);
        ASSERT(!st.socks5.running);
        ASSERT(!st.dns.running);
        PASS();
    } _test_next:;

    mesh_vpn_shutdown();
    ParseParameters(1, empty_argv);
    return failures;
}

struct relay_loop_capture {
    uint32_t delivered_handle;
    uint8_t delivered_origin[32];
    uint8_t delivered_relay[32];
    unsigned delivered_count;
    char client_rx[128];
    size_t client_rx_len;
    char dest_rx[128];
    size_t dest_rx_len;
    unsigned client_closed;
    enum mesh_stream_refusal client_close_reason;
    unsigned dest_closed;
    enum mesh_stream_refusal dest_close_reason;
    uint64_t client_total, dest_total;
    uint64_t client_sum, dest_sum;
};

static bool relay_test_on_deliver(const uint8_t origin_pubkey[32],
                                  const uint8_t relay_pubkey[32],
                                  uint32_t handle, void *ctx)
{
    struct relay_loop_capture *c = ctx;
    c->delivered_count++;
    c->delivered_handle = handle;
    memcpy(c->delivered_origin, origin_pubkey, 32);
    memcpy(c->delivered_relay, relay_pubkey, 32);
    return true;
}

static void relay_test_on_data(const uint8_t peer_pubkey[32], uint32_t handle,
                               const uint8_t *data, size_t len, bool is_client,
                               void *ctx)
{
    (void)peer_pubkey;
    (void)handle;
    struct relay_loop_capture *c = ctx;
    uint64_t *total = is_client ? &c->client_total : &c->dest_total;
    uint64_t *sum = is_client ? &c->client_sum : &c->dest_sum;
    *total += len;
    for (size_t i = 0; i < len; i++)
        *sum += data[i];
    char *dst = is_client ? c->client_rx : c->dest_rx;
    size_t *dlen = is_client ? &c->client_rx_len : &c->dest_rx_len;
    if (*dlen + len < sizeof(c->client_rx)) {
        memcpy(dst + *dlen, data, len);
        *dlen += len;
        dst[*dlen] = '\0';
    }
}

static void relay_test_on_close(const uint8_t peer_pubkey[32], uint32_t handle,
                                enum mesh_stream_refusal reason, bool is_client,
                                void *ctx)
{
    (void)peer_pubkey;
    (void)handle;
    struct relay_loop_capture *c = ctx;
    if (is_client) {
        c->client_closed++;
        c->client_close_reason = reason;
    } else {
        c->dest_closed++;
        c->dest_close_reason = reason;
    }
}

static void relay_pump_all(struct p2p_node *a_ini, struct send_segment *qa,
                           struct noise_transport *t_r_a,
                           struct p2p_node *r_from_a, struct send_segment *qra,
                           struct noise_transport *t_a_ini,
                           struct p2p_node *r_to_b, struct send_segment *qrb,
                           struct noise_transport *t_b_ini,
                           struct p2p_node *b_from_r, struct send_segment *qb,
                           struct noise_transport *t_r_b,
                           struct msg_processor *mp)
{
    for (int round = 0; round < 6; round++) {
        mesh_relay_step();
        mesh_stream_test_pump_tick();
        (void)mesh_loop_pump(a_ini, qa, t_r_a, mp, r_from_a);
        (void)mesh_loop_pump(r_from_a, qra, t_a_ini, mp, a_ini);
        (void)mesh_loop_pump(r_to_b, qrb, t_b_ini, mp, b_from_r);
        (void)mesh_loop_pump(b_from_r, qb, t_r_b, mp, r_to_b);
    }
}

static void relay_loop_release_node(struct p2p_node *n, struct send_segment *q)
{
    if (n && q) {
        mesh_loop_free_queue(n, q);
        free(q);
    }
    if (n)
        p2p_node_release(n);
}

static int run_vpn_relay_splice_tests(void)
{
    int failures = 0;
    struct mesh_receive_ring blocked_b[4] = {0};
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_vpn", "relay");
    struct mesh_term_fixture f;
    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a_ini = NULL, *r_from_a = NULL;
    struct p2p_node *r_to_b = NULL, *b_from_r = NULL;
    struct p2p_node *nodes[4];
    struct send_segment *qa = NULL, *qra = NULL, *qrb = NULL, *qb = NULL;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    memset(&nm, 0, sizeof(nm));
    memset(&mp, 0, sizeof(mp));
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));
    bool fixture_open = false;

    TEST("mesh relay splice: 3-node A->R1->B bidirectional relay, unpaired refusal, hairpin refusal, and status JSON") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;

        /* Pair A with TUNNEL; leave B unpaired at first so R1 must refuse
         * splicing to B until B is authorized for TUNNEL. */
        ASSERT(mesh_term_pair_row(
            &f, &f.term_peer,
            MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));
        /* Also file R1's own pubkey with TUNNEL so B's stream gate accepts
         * R1's inbound "ZRLD" delivery stream in this shared-DB fixture. */
        struct db_mesh_pairing r1_row = f.term_peer.pairing;
        memset(r1_row.pairing_id, 'e', 64);
        r1_row.pairing_id[64] = '\0';
        memcpy(r1_row.peer_noise_pubkey, f.resp_noise_pub, 32);
        ASSERT(db_mesh_pairing_insert(&f.ndb, &r1_row));

        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
        memcpy(nm.identity_pub, f.resp_noise_pub, 32);

        struct net_address addr;
        memset(&addr, 0, sizeof(addr));
        const unsigned char ip[4] = {127, 0, 0, 1};
        net_addr_set_ipv4(&addr.svc.addr, ip);
        addr.svc.port = 18033;

        a_ini = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "rel-a", false);
        r_from_a = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "rel-ra", true);
        r_to_b = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "rel-rb", true);
        b_from_r = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "rel-b", false);
        ASSERT(a_ini && r_from_a && r_to_b && b_from_r);

        a_ini->transport = f.term_peer.ini;
        r_from_a->transport = f.res_term;
        r_to_b->transport = f.res_status;
        b_from_r->transport = f.status_peer.ini;
        a_ini->state = PEER_HANDSHAKE_COMPLETE;
        r_from_a->state = PEER_HANDSHAKE_COMPLETE;
        r_to_b->state = PEER_HANDSHAKE_COMPLETE;
        b_from_r->state = PEER_HANDSHAKE_COMPLETE;

        nodes[0] = a_ini;
        nodes[1] = r_from_a;
        nodes[2] = r_to_b;
        nodes[3] = b_from_r;
        nm.nodes = nodes;
        nm.num_nodes = 4;

        qa = mesh_loop_sentinel(a_ini);
        qra = mesh_loop_sentinel(r_from_a);
        qrb = mesh_loop_sentinel(r_to_b);
        qb = mesh_loop_sentinel(b_from_r);
        ASSERT(qa && qra && qrb && qb);

        mp.net_mgr = &nm;
        mp.params = chain_params_get();
        svc.msg_processor = &mp;
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        app_runtime_set_current(&runtime);

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_relay_test_bind(&svc);
        mesh_relay_test_reset();

        struct relay_loop_capture cap;
        memset(&cap, 0, sizeof(cap));
        struct mesh_relay_hooks hooks = {
            .on_deliver = relay_test_on_deliver,
            .on_data = relay_test_on_data,
            .on_close = relay_test_on_close,
            .ctx = &cap,
        };
        mesh_relay_set_hooks(&hooks);

        /* 1. Self-loop (relay == target) is rejected client-side, and
         * server-side hairpin (target == origin A) is refused immediately. */
        uint32_t bad_h = 0;
        ASSERT_EQ(mesh_relay_open_via(f.resp_noise_pub, f.resp_noise_pub,
                                      &bad_h),
                  MESH_STREAM_REFUSED_MALFORMED);
        ASSERT_EQ(bad_h, (uint32_t)0);

        uint32_t h_hairpin = 0;
        ASSERT_EQ(mesh_relay_open_via(f.resp_noise_pub, f.term_peer.noise_pub,
                                      &h_hairpin),
                  MESH_STREAM_OK);
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_EQ(cap.delivered_count, 0u);
        ASSERT_EQ(cap.client_closed, 1u);
        ASSERT_EQ(cap.client_close_reason, MESH_STREAM_REFUSED_MALFORMED);
        struct mesh_relay_stats st_hp;
        mesh_relay_get_stats(&st_hp);
        ASSERT_EQ(st_hp.sessions_opened, UINT64_C(0));
        ASSERT_EQ(st_hp.sessions_refused, UINT64_C(1));
        ASSERT_EQ(st_hp.active_sessions, (uint32_t)0);
        memset(&cap, 0, sizeof(cap));

        /* 2. Target B lacking TUNNEL capability -> R1 refuses immediately
         * before allocating splice buffers and closes A. */
        uint32_t h_unp = 0;
        ASSERT_EQ(mesh_relay_open_via(f.resp_noise_pub, f.status_peer.noise_pub,
                                      &h_unp),
                  MESH_STREAM_OK);
        ASSERT(h_unp != 0);
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_EQ(cap.delivered_count, 0u);
        ASSERT_EQ(cap.client_closed, 1u);
        ASSERT_EQ(cap.client_close_reason, MESH_STREAM_REFUSED_PEER_UNPAIRED);
        struct mesh_relay_stats st_unp;
        mesh_relay_get_stats(&st_unp);
        ASSERT_EQ(st_unp.sessions_opened, UINT64_C(0));
        ASSERT_EQ(st_unp.sessions_spliced, UINT64_C(0));
        ASSERT_EQ(st_unp.sessions_refused, UINT64_C(2));
        ASSERT_EQ(st_unp.active_sessions, (uint32_t)0);

        /* 3. Authorize B for TUNNEL and prove full bidirectional A <-> R1 <-> B! */
        ASSERT(mesh_term_pair_row(
            &f, &f.status_peer,
            MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));
        memset(&cap, 0, sizeof(cap));

        /* Exhaust only B's peer capacity. The splice must release its A
         * reservation and refuse before any B OPEN can be advertised. */
        for (size_t i = 0; i < 4u; i++)
            ASSERT(mesh_receive_ring_reserve(&blocked_b[i], f.status_peer.noise_pub,
                MESH_BUFFER_TIER_PAIRED, MESH_STREAM_EXTENDED_WINDOW,
                MESH_STREAM_EXTENDED_WINDOW));
        uint32_t h_budget = 0;
        ASSERT_EQ(mesh_relay_open_via(f.resp_noise_pub, f.status_peer.noise_pub,
                                      &h_budget), MESH_STREAM_OK);
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_EQ(cap.delivered_count, 0u);
        ASSERT_EQ(cap.client_closed, 1u);
        ASSERT_EQ(cap.client_close_reason, MESH_STREAM_REFUSED_UNAVAILABLE);
        struct mesh_buffer_budget_stats budget_refused;
        ASSERT(mesh_receive_budget_stats(&budget_refused));
        ASSERT_EQ(budget_refused.active_leases, 4u);
        ASSERT_EQ(budget_refused.bulk_reserved_bytes,
                  (size_t)4u * MESH_STREAM_EXTENDED_WINDOW);
        for (size_t i = 0; i < 4u; i++)
            mesh_receive_ring_clear(&blocked_b[i]);
        memset(&cap, 0, sizeof(cap));

        uint32_t h_a = 0;
        ASSERT_EQ(mesh_relay_open_via(f.resp_noise_pub, f.status_peer.noise_pub,
                                      &h_a),
                  MESH_STREAM_OK);
        ASSERT(h_a != 0);
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_EQ(cap.delivered_count, 1u);
        ASSERT(cap.delivered_handle != 0);
        ASSERT(cap.delivered_handle != h_a);
        ASSERT(memcmp(cap.delivered_origin, f.term_peer.noise_pub, 32) == 0);
        ASSERT(memcmp(cap.delivered_relay, f.resp_noise_pub, 32) == 0);

        const char *msg_ab = "hello-via-z23-relay";
        const char *msg_ba = "reply-from-target-b";
        /* Integer-overflow length guard must fail closed without copying. */
        ASSERT(!mesh_relay_send(h_a, (const uint8_t *)msg_ab, SIZE_MAX));
        ASSERT(mesh_relay_send(h_a, (const uint8_t *)msg_ab, strlen(msg_ab)));
        ASSERT(!mesh_relay_send(h_a, (const uint8_t *)msg_ab, SIZE_MAX));
        ASSERT(mesh_relay_send(cap.delivered_handle, (const uint8_t *)msg_ba,
                               strlen(msg_ba)));
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_STR_EQ(cap.dest_rx, msg_ab);
        ASSERT_STR_EQ(cap.client_rx, msg_ba);

        struct mesh_relay_stats st_live;
        mesh_relay_get_stats(&st_live);
        ASSERT_EQ(st_live.sessions_spliced, UINT64_C(1));
        ASSERT_EQ(st_live.active_sessions, (uint32_t)1);
        ASSERT_EQ(st_live.bytes_relayed,
                  (uint64_t)(strlen(msg_ab) + strlen(msg_ba)));

        /* Verify mesh_vpn_status RPC exposes relay_* and distcc_* telemetry. */
        struct rpc_table tbl;
        rpc_table_init(&tbl);
        mesh_vpn_register_rpc(&tbl);
        struct json_value res_j;
        ASSERT(vpn_test_rpc(&tbl, "mesh_vpn_status", "{}", &res_j));
        ASSERT_EQ(json_get_int(json_get(&res_j, "relay_sessions_spliced")), 1);
        ASSERT_EQ(json_get_int(json_get(&res_j, "relay_active_sessions")), 1);
        ASSERT_EQ(json_get_int(json_get(&res_j, "relay_bytes_relayed")),
                  (int64_t)(strlen(msg_ab) + strlen(msg_ba)));
        ASSERT(json_get(&res_j, "distcc_dispatched") != NULL);
        ASSERT(json_get(&res_j, "distcc_remote_ok") != NULL);
        ASSERT(json_get(&res_j, "distcc_skipped_local_faster") != NULL);
        ASSERT(json_get(&res_j, "distcc_active_inflight") != NULL);
        ASSERT(json_get(&res_j, "distcc_worker_cache_hits") != NULL);
        ASSERT(json_get(&res_j, "distcc_worker_cache_misses") != NULL);
        ASSERT(json_get(&res_j, "distcc_worker_cache_entries") != NULL);
        ASSERT(json_get(&res_j, "distcc_worker_cache_bytes") != NULL);
        ASSERT(json_get(&res_j, "distcc_worker_admit_busy") != NULL);
        ASSERT(json_get(&res_j, "distcc_worker_single_flight_coalesced") != NULL);
        json_free(&res_j);

        /* Sustained small writes exercise both independently backed receive
         * legs, ring wrap, window growth and final short-write replenishment. */
        uint8_t bulk[4096];
        uint64_t bulk_sum = 0;
        for (size_t i = 0; i < sizeof(bulk); i++) {
            bulk[i] = (uint8_t)i;
            bulk_sum += bulk[i];
        }
        uint64_t before_a = cap.client_total, before_b = cap.dest_total;
        uint64_t before_sum_a = cap.client_sum, before_sum_b = cap.dest_sum;
        struct mesh_buffer_budget_stats budget_live;
        ASSERT(mesh_receive_budget_stats(&budget_live));
        size_t initial_reserved = budget_live.bulk_reserved_bytes;
        for (unsigned i = 0; i < 160u; i++) {
            ASSERT(mesh_relay_send(h_a, bulk, sizeof(bulk)));
            ASSERT(mesh_relay_send(cap.delivered_handle, bulk, sizeof(bulk)));
            relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                           r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                           f.res_status, &mp);
        }
        ASSERT(mesh_relay_send(h_a, bulk, 7));
        ASSERT(mesh_relay_send(cap.delivered_handle, bulk, 7));
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_EQ(cap.client_total - before_a, UINT64_C(160) * sizeof(bulk) + 7u);
        ASSERT_EQ(cap.dest_total - before_b, UINT64_C(160) * sizeof(bulk) + 7u);
        ASSERT_EQ(cap.client_sum - before_sum_a, UINT64_C(160) * bulk_sum + 21u);
        ASSERT_EQ(cap.dest_sum - before_sum_b, UINT64_C(160) * bulk_sum + 21u);
        ASSERT(mesh_receive_budget_stats(&budget_live));
        ASSERT(budget_live.active_leases > 0);
        ASSERT(budget_live.bulk_reserved_bytes > initial_reserved);

        /* 4. Simultaneous teardown closes both halves and reclaims the slot. */
        ASSERT(mesh_relay_close(h_a));
        ASSERT(mesh_relay_close(cap.delivered_handle));
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_EQ(cap.dest_closed, 1u);
        struct mesh_relay_stats st_end;
        mesh_relay_get_stats(&st_end);
        ASSERT_EQ(st_end.active_sessions, (uint32_t)0);
        ASSERT(mesh_receive_budget_stats(&budget_live));
        ASSERT_EQ(budget_live.active_leases, 0u);
        ASSERT_EQ(budget_live.bulk_reserved_bytes, 0u);

        /* 5. ZRLD never re-relays: without on_deliver hook, B refuses
         * delivery and never opens a second splice. */
        memset(&cap, 0, sizeof(cap));
        struct mesh_relay_hooks close_only = {
            .on_deliver = NULL,
            .on_data = NULL,
            .on_close = relay_test_on_close,
            .ctx = &cap,
        };
        mesh_relay_set_hooks(&close_only);
        uint32_t h_nohook = 0;
        ASSERT_EQ(mesh_relay_open_via(f.resp_noise_pub, f.status_peer.noise_pub,
                                      &h_nohook),
                  MESH_STREAM_OK);
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_EQ(cap.delivered_count, 0u);
        ASSERT_EQ(cap.client_closed, 1u);
        ASSERT_EQ(cap.client_close_reason, MESH_STREAM_REFUSED_UNAVAILABLE);
        mesh_relay_get_stats(&st_end);
        ASSERT_EQ(st_end.active_sessions, (uint32_t)0);

        /* 6. Zero transitive trust amplification: even when R1 is paired with
         * B, a ZRLD naming an unpaired origin C is refused by B. */
        memset(&cap, 0, sizeof(cap));
        mesh_relay_set_hooks(&hooks);
        uint8_t unpaired_c[32];
        memset(unpaired_c, 0x77, sizeof(unpaired_c));
        uint8_t zrld_c[MESH_RELAY_OPEN_LEN];
        ASSERT_EQ(mesh_relay_encode_deliver(unpaired_c, zrld_c), MESH_RELAY_OK);
        uint64_t sid_c = 0;
        ASSERT_EQ(mesh_stream_open(MESH_RELAY_SERVICE_NAME,
                                   f.status_peer.noise_pub, MESH_RELAY_WINDOW,
                                   zrld_c, sizeof(zrld_c), NULL, &sid_c),
                  MESH_STREAM_OK);
        relay_pump_all(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp);
        ASSERT_EQ(cap.delivered_count, 0u);

        PASS();
    } _test_next:;

    for (size_t i = 0; i < 4u; i++)
        mesh_receive_ring_clear(&blocked_b[i]);
    mesh_relay_test_reset();
    mesh_relay_test_bind(NULL);
    mesh_stream_test_reset();
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    relay_loop_release_node(a_ini, qa);
    relay_loop_release_node(r_from_a, qra);
    relay_loop_release_node(r_to_b, qrb);
    relay_loop_release_node(b_from_r, qb);
    if (fixture_open) {
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
        mesh_term_fixture_close(&f);
    }
    test_rm_rf_recursive(dir);
    return failures;
}

static platform_socket_t vpn_test_bind_loopback(int type, uint16_t *port_out)
{
    *port_out = 0;
    platform_socket_t ls =
        platform_socket_open(AF_INET, type, 0, true, true);
    if (ls == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001u);
    a.sin_port = 0;
    if (platform_socket_bind(ls, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        (type == SOCK_STREAM && platform_socket_listen(ls, 4) != 0)) {
        (void)platform_socket_close(ls);
        return PLATFORM_SOCKET_INVALID;
    }
    struct sockaddr_in got;
    size_t got_len = sizeof(got);
    memset(&got, 0, sizeof(got));
    if (platform_socket_local_address(ls, (struct sockaddr *)&got, &got_len) !=
        0) {
        (void)platform_socket_close(ls);
        return PLATFORM_SOCKET_INVALID;
    }
    *port_out = ntohs(got.sin_port);
    return ls;
}

static platform_socket_t rtun_test_listen(uint16_t *port_out)
{
    return vpn_test_bind_loopback(SOCK_STREAM, port_out);
}

static bool vpn_test_retry_json(const char *method, const char *args,
                                const char *component, const char *reason)
{
    struct rpc_table rpc;
    struct json_value result;
    json_init(&result);
    rpc_table_init(&rpc);
    mesh_vpn_register_rpc(&rpc);
    bool ok = vpn_test_rpc(&rpc, method, args, &result) &&
              strcmp(json_get_str(json_get(&result, "startup_failed_component")),
                     component) == 0 &&
              strstr(json_get_str(json_get(&result, "startup_error")), reason) &&
              json_get_bool(json_get(&result, "retry_pending")) &&
              json_get_int(json_get(&result, "retry_attempts")) == 0 &&
              json_get_int(json_get(&result, "next_retry_ms")) == 1000 &&
              json_get_bool(json_get(&result, "ok")) == (strcmp(method, "mesh_vpn_status") == 0);
    json_free(&result);
    return ok;
}

static int run_vpn_listener_retry_test(int type, bool cancel)
{
    int failures = 0;
    uint16_t port = 0;
    platform_socket_t blocker = PLATFORM_SOCKET_INVALID;
    TEST("mesh vpn startup reports occupied SOCKS5/DNS and retries or cancels") {
        blocker = vpn_test_bind_loopback(type, &port);
        ASSERT(blocker != PLATFORM_SOCKET_INVALID && port != 0);
        const char *component = type == SOCK_STREAM ? "socks5" : "dns";
        const char *reason = type == SOCK_STREAM ? "SOCKS5" : "DNS";
        char args[48];
        (void)snprintf(args, sizeof(args), "{\"%s_port\":%u}", component, (unsigned)port);
        mesh_vpn_test_time_ms(10000);
        ASSERT(vpn_test_retry_json("mesh_vpn_up", args, component, reason));
        ASSERT(vpn_test_retry_json("mesh_vpn_status", "{}", component, reason));
        mesh_vpn_test_time_ms(10999);
        mesh_vpn_test_tick();
        struct mesh_vpn_status status;
        mesh_vpn_status(&status);
        ASSERT(!status.socks5.running && !status.dns.running);
        ASSERT_EQ(status.retry_attempts, 0);
        ASSERT_EQ(status.next_retry_ms, 1);
        if (cancel)
            mesh_vpn_down(NULL);
        (void)platform_socket_close(blocker);
        blocker = PLATFORM_SOCKET_INVALID;
        mesh_vpn_test_time_ms(11000);
        mesh_vpn_test_tick();
        mesh_vpn_test_time_ms(100000);
        mesh_vpn_test_tick();
        mesh_vpn_status(&status);
        ASSERT_EQ(status.socks5.running, !cancel);
        ASSERT_EQ(status.dns.running, !cancel);
        if (!cancel)
            ASSERT_EQ(type == SOCK_STREAM ? status.socks5.bound_port : status.dns.bound_port, port);
        ASSERT_EQ(status.startup_failed_component, MESH_VPN_STARTUP_NONE);
        ASSERT_STR_EQ(status.startup_error, "");
        ASSERT(!status.retry_pending);
        ASSERT_EQ(status.retry_attempts, 0);
        ASSERT_EQ(status.next_retry_ms, 0);
        PASS();
    } _test_next:;
    mesh_vpn_down(NULL);
    mesh_vpn_test_time_ms(0);
    if (blocker != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close(blocker);
    return failures;
}

static bool vpn_tun_ready;
static struct tun_mock_if vpn_retry_tun_if;

static enum mesh_tun_mode vpn_test_tun(const char *ifname,
                                        const struct mesh_overlay_ip *local_ip,
                                        char *reason, size_t cap)
{
    (void)local_ip;
    if (strcmp(ifname, "z23retry0") != 0) {
        (void)snprintf(reason, cap, "wrong interface");
        return MESH_TUN_MODE_SOCKS5_ONLY;
    }
    struct mesh_overlay_ip fixture_ip;
    const uint8_t key[32] = {0x42};
    if (!mesh_overlay_derive_ip(key, &fixture_ip))
        return MESH_TUN_MODE_SOCKS5_ONLY;
    const struct mesh_tun_test_if_ops ops = {
        .check_v4_conflict = mock_check_v4_conflict,
        .check_v6_conflict = mock_check_v6_conflict,
        .configure_v4 = mock_cfg_v4,
        .configure_v6 = mock_cfg_v6,
        .set_up = mock_set_up,
        .set_down = mock_set_down,
        .ctx = &vpn_retry_tun_if,
    };
    vpn_retry_tun_if.v4_err = vpn_tun_ready ? 0 : EIO;
    return mesh_tun_test_configure_active(ifname, &fixture_ip, &ops, NULL, 0,
                                          reason, cap);
}

static int run_vpn_tun_retry_test(void)
{
    int failures = 0;
    TEST("mesh vpn retries requested TUN with capped backoff and retains listener ports") {
        vpn_tun_ready = false;
        mesh_vpn_test_tun_start(vpn_test_tun);
        uint64_t now = 10000;
        mesh_vpn_test_time_ms(now);
        ASSERT(vpn_test_retry_json("mesh_vpn_up",
                                   "{\"tun\":true,\"ifname\":\"z23retry0\"}",
                                   "tun", "TUN interface configuration failed"));
        struct mesh_vpn_status initial, status;
        mesh_vpn_status(&initial);
        ASSERT(initial.socks5.running && initial.dns.running);
        static const uint32_t delays[] = {1000, 2000, 4000, 8000, 15000, 30000, 30000};
        for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
            mesh_vpn_status(&status);
            ASSERT_EQ(status.startup_failed_component, MESH_VPN_STARTUP_TUN);
            ASSERT_EQ(status.retry_attempts, i);
            ASSERT_EQ(status.next_retry_ms, delays[i]);
            now += delays[i];
            mesh_vpn_test_time_ms(now);
            mesh_vpn_test_tick();
        }
        vpn_tun_ready = true;
        mesh_vpn_test_time_ms(now + 30000);
        mesh_vpn_test_tick();
        mesh_vpn_status(&status);
        ASSERT_EQ(status.startup_failed_component, MESH_VPN_STARTUP_NONE);
        ASSERT_STR_EQ(status.startup_error, "");
        ASSERT(!status.retry_pending);
        ASSERT_EQ(status.retry_attempts, 0);
        ASSERT_EQ(status.next_retry_ms, 0);
        ASSERT_EQ(status.socks5.bound_port, initial.socks5.bound_port);
        ASSERT_EQ(status.dns.bound_port, initial.dns.bound_port);
        ASSERT_EQ(status.tun.mode, MESH_TUN_MODE_ACTIVE);
        ASSERT_STR_EQ(status.tun.ifname, "z23retry0");
        PASS();
    } _test_next:;
    mesh_vpn_down(NULL);
    mesh_vpn_test_tun_start(NULL);
    mesh_vpn_test_time_ms(0);
    return failures;
}

static int run_vpn_ifname_rejection_test(void)
{
    int failures = 0;
    TEST("mesh VPN rejects an interface name that leaves no room for the terminator") {
        char ifname[MESH_TUN_IFNAME_MAX + 1u];
        memset(ifname, 'x', sizeof(ifname) - 1u);
        ifname[sizeof(ifname) - 1u] = '\0';
        mesh_vpn_test_tun_start(vpn_test_tun);
        mesh_vpn_test_time_ms(10000);

        struct mesh_vpn_status status;
        ASSERT(!mesh_vpn_up(0, true, ifname, &status));
        ASSERT_EQ(status.startup_failed_component, MESH_VPN_STARTUP_TUN);
        ASSERT(strstr(status.startup_error, "interface name is too long") != NULL);
        ASSERT(!status.retry_pending);
        ASSERT(!status.socks5.running && !status.dns.running);

        mesh_vpn_test_time_ms(100000);
        mesh_vpn_test_tick();
        mesh_vpn_status(&status);
        ASSERT(!status.retry_pending);
        ASSERT_EQ(status.retry_attempts, 0);
        ASSERT_EQ(status.next_retry_ms, 0);
        ASSERT(!status.socks5.running && !status.dns.running);
        ASSERT_EQ(status.tun.mode, MESH_TUN_MODE_OFF);
        PASS();
    } _test_next:;
    mesh_vpn_down(NULL);
    mesh_vpn_test_tun_start(NULL);
    mesh_vpn_test_time_ms(0);
    return failures;
}

static int run_vpn_ifname_pending_retry_test(void)
{
    int failures = 0;
    uint16_t port = 0;
    platform_socket_t blocker = PLATFORM_SOCKET_INVALID;
    TEST("mesh VPN rejects an oversized interface name and preserves a pending retry") {
        blocker = vpn_test_bind_loopback(SOCK_STREAM, &port);
        ASSERT(blocker != PLATFORM_SOCKET_INVALID && port != 0);
        mesh_vpn_test_time_ms(10000);
        struct mesh_vpn_status before, rejected, after;
        ASSERT(!mesh_vpn_up(port, false, NULL, &before));
        mesh_vpn_test_time_ms(11000);
        mesh_vpn_test_tick();
        mesh_vpn_status(&before);
        ASSERT(before.retry_pending);
        ASSERT_EQ(before.retry_attempts, 1);
        ASSERT_EQ(before.next_retry_ms, 2000);
        ASSERT_EQ(before.startup_failed_component, MESH_VPN_STARTUP_SOCKS5);

        ASSERT(!mesh_vpn_up(0, true, "1234567890123456", &rejected));
        ASSERT_EQ(rejected.startup_failed_component, MESH_VPN_STARTUP_TUN);
        ASSERT(strstr(rejected.startup_error, "interface name is too long") != NULL);
        ASSERT(rejected.retry_pending);
        ASSERT_EQ(rejected.retry_attempts, before.retry_attempts);
        ASSERT_EQ(rejected.next_retry_ms, before.next_retry_ms);

        mesh_vpn_status(&after);
        ASSERT(after.retry_pending);
        ASSERT_EQ(after.retry_attempts, before.retry_attempts);
        ASSERT_EQ(after.next_retry_ms, before.next_retry_ms);
        ASSERT_EQ(after.startup_failed_component, before.startup_failed_component);
        ASSERT_STR_EQ(after.startup_error, before.startup_error);
        (void)platform_socket_close(blocker);
        blocker = PLATFORM_SOCKET_INVALID;
        mesh_vpn_test_time_ms(13000);
        mesh_vpn_test_tick();
        mesh_vpn_status(&after);
        ASSERT(after.socks5.running && after.dns.running);
        ASSERT_EQ(after.socks5.bound_port, port);
        ASSERT(!after.retry_pending);
        PASS();
    } _test_next:;
    mesh_vpn_down(NULL);
    mesh_vpn_test_time_ms(0);
    if (blocker != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close(blocker);
    return failures;
}

static int run_vpn_autostart_retry_test(void)
{
    int failures = 0;
    struct boot_svc_ctx svc = {0};
    platform_socket_t blocker = PLATFORM_SOCKET_INVALID;
    uint16_t port = 0;
    TEST("mesh vpn auto-start retains its requested bind port across failure") {
        blocker = vpn_test_bind_loopback(SOCK_STREAM, &port);
        ASSERT(blocker != PLATFORM_SOCKET_INVALID);
        char flag[32];
        (void)snprintf(flag, sizeof(flag), "-meshvpn-port=%u", (unsigned)port);
        const char *args[] = {"z23", "-meshvpn=1", flag};
        ParseParameters(3, args);
        mesh_vpn_test_time_ms(1000);
        mesh_vpn_wire(&svc);
        ASSERT(vpn_test_retry_json("mesh_vpn_status", "{}", "socks5", "SOCKS5"));
        (void)platform_socket_close(blocker);
        blocker = PLATFORM_SOCKET_INVALID;
        mesh_vpn_test_time_ms(2000);
        mesh_vpn_test_tick();
        struct mesh_vpn_status status;
        mesh_vpn_status(&status);
        ASSERT_EQ(status.socks5.bound_port, port);
        ASSERT(status.dns.running);
        ASSERT(!status.retry_pending);
        PASS();
    } _test_next:;
    mesh_vpn_shutdown();
    mesh_vpn_test_time_ms(0);
    const char *empty_args[] = {"z23"};
    ParseParameters(1, empty_args);
    if (blocker != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close(blocker);
    return failures;
}

static bool rtun_test_make_pair(platform_socket_t *client_out,
                                platform_socket_t *attached_out)
{
    *client_out = PLATFORM_SOCKET_INVALID;
    *attached_out = PLATFORM_SOCKET_INVALID;
    platform_socket_t pair[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    if (!platform_socket_pair(pair))
        return false;
    (void)platform_socket_set_nonblocking(pair[0], true);
    (void)platform_socket_set_nonblocking(pair[1], true);
    *client_out = pair[0];
    *attached_out = pair[1];
    return true;
}

static void rtun_test_close_sock(platform_socket_t *s)
{
    if (*s != PLATFORM_SOCKET_INVALID) {
        (void)platform_socket_close(*s);
        *s = PLATFORM_SOCKET_INVALID;
    }
}

static void rtun_test_pump(struct p2p_node *a_ini, struct send_segment *qa,
                           struct noise_transport *t_r_a,
                           struct p2p_node *r_from_a, struct send_segment *qra,
                           struct noise_transport *t_a_r,
                           struct p2p_node *r_to_b, struct send_segment *qrb,
                           struct noise_transport *t_b_r,
                           struct p2p_node *b_from_r, struct send_segment *qb,
                           struct noise_transport *t_r_b,
                           struct msg_processor *mp,
                           platform_socket_t echo_ls,
                           platform_socket_t *echo_conn)
{
    for (int round = 0; round < 6; round++) {
        mesh_tunnel_relay_step();
        relay_pump_all(a_ini, qa, t_r_a, r_from_a, qra, t_a_r, r_to_b, qrb,
                       t_b_r, b_from_r, qb, t_r_b, mp);
        if (*echo_conn == PLATFORM_SOCKET_INVALID &&
            echo_ls != PLATFORM_SOCKET_INVALID) {
            struct sockaddr_in from;
            size_t from_len = sizeof(from);
            memset(&from, 0, sizeof(from));
            platform_socket_t got = platform_socket_accept(
                echo_ls, (struct sockaddr *)&from, &from_len);
            if (got != PLATFORM_SOCKET_INVALID) {
                (void)platform_socket_set_nonblocking(got, true);
                *echo_conn = got;
            }
        }
        if (*echo_conn != PLATFORM_SOCKET_INVALID) {
            char buf[128];
            int n = platform_socket_receive_nonblocking(*echo_conn, buf, sizeof(buf));
            if (n > 0) {
                char out[140];
                int m = snprintf(out, sizeof(out), "ECHO:%.*s", n, buf);
                if (m > 0)
                    (void)platform_socket_send_nonblocking(*echo_conn, out, (size_t)m);
            }
        }
        mesh_tunnel_relay_step();
    }
}

#if !defined(_WIN32)
struct rtun_distcc_job {
    const uint8_t *target_pub;
    const struct vcs_dist_wire_req *req;
    struct mesh_distcc_remote_result res;
    bool ok;
    _Atomic bool done;
};

static void *rtun_distcc_client_thread(void *arg)
{
    struct rtun_distcc_job *j = arg;
    j->ok = mesh_distcc_compile_remote(j->target_pub, j->req, 15000u, &j->res);
    atomic_store(&j->done, true);
    return NULL;
}

static bool rtun_run_distcc_relay_round(
    struct rtun_distcc_job *job, struct net_manager *nm,
    const uint8_t relay_pub[32],
    struct p2p_node *a_ini, struct send_segment *qa,
    struct noise_transport *t_r_a,
    struct p2p_node *r_from_a, struct send_segment *qra,
    struct noise_transport *t_a_r,
    struct p2p_node *r_to_b, struct send_segment *qrb,
    struct noise_transport *t_b_r,
    struct p2p_node *b_from_r, struct send_segment *qb,
    struct noise_transport *t_r_b,
    struct msg_processor *mp)
{
    nm->num_nodes = 2;
    mesh_relay_test_clear_local_pubkey();
    atomic_store(&job->done, false);
    pthread_t tid;
    if (thread_registry_spawn("zcl_t_distcc_rel", rtun_distcc_client_thread,
                              job, &tid) != 0)
        return false;
    /* Wait until the client thread queues the outbound "rel" OPEN frame on A
     * while A still has ZERO direct session to B, then expose R1<->B. */
    while (!atomic_load(&job->done)) {
        zcl_mutex_lock(&a_ini->cs_send);
        bool queued = (a_ini->send_size > 0);
        zcl_mutex_unlock(&a_ini->cs_send);
        if (queued)
            break;
        platform_sleep_ms(1); /* real-clock: yield to client thread before flipping loopback topology */
    }
    nm->num_nodes = 4;
    mesh_relay_test_set_local_pubkey(relay_pub);
    while (!atomic_load(&job->done)) {
        relay_pump_all(a_ini, qa, t_r_a, r_from_a, qra, t_a_r, r_to_b, qrb,
                       t_b_r, b_from_r, qb, t_r_b, mp);
        platform_sleep_ms(1); /* real-clock: yield to real confined compiler subprocess on worker thread */
    }
    (void)pthread_join(tid, NULL);
    return true;
}
#endif

static void rtun_test_bulk_io_step(platform_socket_t echo_conn,
                                   platform_socket_t cli_ok,
                                   const uint8_t *bulk_tx, uint8_t *bulk_rx,
                                   size_t bulk_len, size_t *sent, size_t *got)
{
    while (*sent < bulk_len) {
        int w = platform_socket_send_nonblocking(echo_conn, bulk_tx + *sent,
                                                 bulk_len - *sent);
        if (w <= 0)
            break;
        *sent += (size_t)w;
    }
    while (*got < bulk_len) {
        int r = platform_socket_receive_nonblocking(cli_ok, bulk_rx + *got,
                                                    bulk_len - *got);
        if (r <= 0)
            break;
        *got += (size_t)r;
    }
}

static bool rtun_test_bulk_result(const uint8_t *bulk_tx, const uint8_t *bulk_rx,
                                  size_t bulk_len, size_t sent, size_t got,
                                  unsigned rounds, unsigned idle,
                                  uint32_t bp_tok, bool ping_ready, bool ping_ok)
{
    bool matched = sent == bulk_len && got == bulk_len &&
                   memcmp(bulk_tx, bulk_rx, bulk_len) == 0;
    if (matched && ping_ready && ping_ok)
        return true;
    fprintf(stderr, "relayed bulk and ping failed: rounds=%u idle=%u sent=%zu "
                    "got=%zu matched=%d ping_ready=%d ping_ok=%d\n",
            rounds, idle, sent, got, matched, ping_ready, ping_ok);
    if (!ping_ready)
        mesh_ping_cancel(bp_tok);
    return false;
}

static void rtun_test_bulk_note_progress(platform_socket_pollfd watches[2],
                                         size_t before, size_t sent, size_t got,
                                         size_t bulk_len, unsigned *idle)
{
    if (sent + got != before) {
        *idle = 0;
        return;
    }
    ++(*idle);
    /* A small client socket can take many drains. Wait for I/O
     * only when a pump made no progress, then keep driving the relay. */
    if (got < bulk_len)
        (void)platform_socket_poll(watches, sent < bulk_len ? 2 : 1, 25);
}

static bool rtun_test_bulk_and_ping(
    struct net_manager *nm, const uint8_t relay_pub[32],
    const uint8_t target_pub[32], platform_socket_t echo_conn,
    platform_socket_t cli_ok, struct p2p_node *a_ini, struct send_segment *qa,
    struct noise_transport *t_r_a, struct p2p_node *r_from_a,
    struct send_segment *qra, struct noise_transport *t_a_r,
    struct p2p_node *r_to_b, struct send_segment *qrb,
    struct noise_transport *t_b_r, struct p2p_node *b_from_r,
    struct send_segment *qb, struct noise_transport *t_r_b,
    struct msg_processor *mp)
{
    enum { BULK_LEN = 262144, BULK_IDLE_ROUNDS = 30, BULK_MAX_ROUNDS = 512 };
    uint8_t *bulk_tx = zcl_malloc(BULK_LEN, "rtun_bulk_tx");
    uint8_t *bulk_rx = zcl_malloc(BULK_LEN, "rtun_bulk_rx");
    if (!bulk_tx || !bulk_rx) {
        free(bulk_tx);
        free(bulk_rx);
        return false;
    }
    for (size_t i = 0; i < BULK_LEN; i++)
        bulk_tx[i] = (uint8_t)((i * 31u + 17u) & 0xffu);
    nm->num_nodes = 2;
    mesh_relay_test_clear_local_pubkey();
    uint32_t bp_tok = 0;
    enum mesh_stream_refusal bp_ref = MESH_STREAM_REFUSED_UNAVAILABLE;
    bool ok = mesh_ping_start(target_pub, &bp_tok, &bp_ref) && bp_tok != 0 &&
              bp_ref == MESH_STREAM_OK;
    nm->num_nodes = 4;
    mesh_relay_test_set_local_pubkey(relay_pub);
    size_t sent = 0, got = 0;
    unsigned rounds = 0, idle = 0;
    struct mesh_ping_result bp_res = {0};
    bool ping_ready = false;
    platform_socket_pollfd watches[] = {
        {.fd = cli_ok, .events = POLLIN},
        {.fd = echo_conn, .events = POLLOUT},
    };
    while (ok && idle < BULK_IDLE_ROUNDS && rounds < BULK_MAX_ROUNDS) {
        ++rounds;
        size_t before = sent + got;
        rtun_test_bulk_io_step(echo_conn, cli_ok, bulk_tx, bulk_rx, BULK_LEN,
                               &sent, &got);
        mesh_tunnel_relay_step();
        relay_pump_all(a_ini, qa, t_r_a, r_from_a, qra, t_a_r, r_to_b, qrb,
                       t_b_r, b_from_r, qb, t_r_b, mp);
        mesh_tunnel_relay_step();
        rtun_test_bulk_io_step(echo_conn, cli_ok, bulk_tx, bulk_rx, BULK_LEN,
                               &sent, &got);
        if (!ping_ready)
            ping_ready = mesh_ping_take_result(bp_tok, &bp_res);
        if (ping_ready && (!bp_res.ok || got == BULK_LEN))
            break;
        rtun_test_bulk_note_progress(watches, before, sent, got, BULK_LEN,
                                     &idle);
    }
    ok = rtun_test_bulk_result(bulk_tx, bulk_rx, BULK_LEN, sent, got, rounds,
                               idle, bp_tok, ping_ready, bp_res.ok);
    free(bulk_tx);
    free(bulk_rx);
    return ok;
}

struct rtun_wire_capture {
    uint8_t header[8];
    uint8_t tail[2][32];
    size_t seen[2];
    bool exposed;
    bool tamper;
    bool flipped;
};

static void rtun_observe_relay(bool toward_target, uint8_t *data, size_t size, void *ctx)
{
    struct rtun_wire_capture *capture = ctx;
    unsigned direction = toward_target ? 0u : 1u;
    static const uint8_t message[] = "hello-nat";
    uint8_t bulk[32];
    for (size_t i = 0; i < sizeof(bulk); i++)
        bulk[i] = (uint8_t)((i * 31u + 17u) & 0xffu);
    /* Observe the byte stream before hop encryption, across splice chunks. */
    for (size_t i = 0; i < size; i++) {
        uint8_t *tail = capture->tail[direction];
        memmove(tail, tail + 1, sizeof(bulk) - 1u);
        tail[sizeof(bulk) - 1u] = data[i];
        size_t seen = ++capture->seen[direction];
        capture->exposed |=
            (seen >= sizeof(capture->header) &&
             memcmp(tail + sizeof(bulk) - sizeof(capture->header), capture->header,
                    sizeof(capture->header)) == 0) ||
            (seen >= sizeof(message) - 1u &&
             memcmp(tail + sizeof(bulk) - (sizeof(message) - 1u), message,
                    sizeof(message) - 1u) == 0) ||
            (seen >= sizeof(bulk) && memcmp(tail, bulk, sizeof(bulk)) == 0);
    }
    if (capture->tamper && toward_target && size && !capture->flipped) {
        data[size - 1] ^= 0x80u;
        capture->flipped = true;
    }
}

static void rtun_close_authorities(struct node_db *a, struct node_db *b)
{
    if (a->open)
        node_db_close(a);
    if (b->open)
        node_db_close(b);
}

static int run_vpn_tunnel_relay_fallback_tests(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_vpn", "tunrel");
    struct mesh_term_fixture f;
    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a_ini = NULL, *r_from_a = NULL;
    struct p2p_node *r_to_b = NULL, *b_from_r = NULL;
    struct p2p_node *nodes[4];
    struct send_segment *qa = NULL, *qra = NULL, *qrb = NULL, *qb = NULL;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    platform_socket_t echo_ls = PLATFORM_SOCKET_INVALID;
    platform_socket_t echo_conn = PLATFORM_SOCKET_INVALID;
    platform_socket_t cli_ok = PLATFORM_SOCKET_INVALID;
    platform_socket_t att_ok = PLATFORM_SOCKET_INVALID;
    platform_socket_t cli_bad = PLATFORM_SOCKET_INVALID;
    platform_socket_t att_bad = PLATFORM_SOCKET_INVALID;
    struct node_db endpoint_a = {0}, endpoint_b = {0};
    struct mesh_pairing_relay_credential credential = {0};
    struct rtun_wire_capture wire_capture = {0};
    uint8_t *tu_buf = NULL;
    memset(&nm, 0, sizeof(nm));
    memset(&mp, 0, sizeof(mp));
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));
    bool fixture_open = false;

    TEST("mesh tunnel relay fallback: automatic Direct->Tor->1-hop Relay SOCKS5/TCP bridge and allow-table enforcement") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;

        ASSERT(mesh_term_pair_row(
            &f, &f.term_peer,
            MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));
        /* Target B is paired asymmetrically (STATUS_READ only, matching
         * pair join of B's invite); B still enforces TUNNEL on A and R1. */
        ASSERT(mesh_term_pair_row(
            &f, &f.status_peer, MESH_PAIRING_CAP_STATUS_READ,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));
        struct db_mesh_pairing r1_row = f.term_peer.pairing;
        memset(r1_row.pairing_id, 'e', 64);
        r1_row.pairing_id[64] = '\0';
        memcpy(r1_row.peer_noise_pubkey, f.resp_noise_pub, 32);
        ASSERT(db_mesh_pairing_insert(&f.ndb, &r1_row));
        /* R1 uses f.ndb for its hop grants. Only the endpoint databases
         * contain the private A/B credential. */
        ASSERT(node_db_open(&endpoint_a, ":memory:"));
        ASSERT(node_db_open(&endpoint_b, ":memory:"));
        struct db_mesh_pairing a_to_b = f.status_peer.pairing;
        struct db_mesh_pairing b_to_a = f.term_peer.pairing;
        memcpy(credential.pairing_id, b_to_a.pairing_id, sizeof(credential.pairing_id));
        ASSERT(rng_host_fill(credential.secret, sizeof(credential.secret)));
        ASSERT(db_mesh_pairing_relay_install(&endpoint_a, &a_to_b, &credential));
        ASSERT(db_mesh_pairing_relay_install(&endpoint_b, &b_to_a, &credential));

        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
        memcpy(nm.identity_pub, f.term_peer.noise_pub, 32);

        struct net_address addr;
        memset(&addr, 0, sizeof(addr));
        const unsigned char ip[4] = {127, 0, 0, 1};
        net_addr_set_ipv4(&addr.svc.addr, ip);
        addr.svc.port = 18034;

        a_ini = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "tr-a", false);
        r_from_a = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "tr-ra", true);
        r_to_b = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "tr-rb", true);
        b_from_r = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "tr-b", false);
        ASSERT(a_ini && r_from_a && r_to_b && b_from_r);
        a_ini->transport = f.term_peer.ini;
        r_from_a->transport = f.res_term;
        r_to_b->transport = f.res_status;
        b_from_r->transport = f.status_peer.ini;
        a_ini->state = PEER_HANDSHAKE_COMPLETE;
        r_from_a->state = PEER_HANDSHAKE_COMPLETE;
        r_to_b->state = PEER_HANDSHAKE_COMPLETE;
        b_from_r->state = PEER_HANDSHAKE_COMPLETE;

        /* Expose ONLY A<->R1 in nm.nodes (ZERO direct session A<->B). */
        nodes[0] = a_ini;
        nodes[1] = r_from_a;
        nodes[2] = r_to_b;
        nodes[3] = b_from_r;
        nm.nodes = nodes;
        nm.num_nodes = 2;

        qa = mesh_loop_sentinel(a_ini);
        qra = mesh_loop_sentinel(r_from_a);
        qrb = mesh_loop_sentinel(r_to_b);
        qb = mesh_loop_sentinel(b_from_r);
        ASSERT(qa && qra && qrb && qb);

        mp.net_mgr = &nm;
        mp.params = chain_params_get();
        svc.datadir = dir;
        svc.msg_processor = &mp;
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        svc.runtime = runtime;
        app_runtime_set_current(&runtime);

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_relay_test_reset();
        mesh_vpn_wire(&svc);
        mesh_tunnel_test_bind(&svc);
        mesh_tunnel_test_reset();
        mesh_tunnel_relay_test_bind(&svc);
        mesh_tunnel_relay_test_authorities(&endpoint_a, &endpoint_b, f.status_peer.noise_pub);
        mesh_ping_test_reset();
        ASSERT(mesh_distcc_test_bind(&svc));

        uint16_t echo_port = 0;
        echo_ls = rtun_test_listen(&echo_port);
        ASSERT(echo_ls != PLATFORM_SOCKET_INVALID && echo_port > 0);
        ASSERT_EQ(mesh_tunnel_allow(f.term_peer.pairing.pairing_id, echo_port,
                                    "relayed-echo"),
                  MESH_TUNNEL_OK);
        memcpy(wire_capture.header, "ZTUN", 4);
        wire_capture.header[4] = 1;
        wire_capture.header[6] = (uint8_t)(echo_port >> 8);
        wire_capture.header[7] = (uint8_t)echo_port;
        mesh_relay_test_forward_hook(rtun_observe_relay, &wire_capture);

        ASSERT(rtun_test_make_pair(&cli_ok, &att_ok));
        const uint8_t socks_pfx[10] = {5, 0, 0, 1, 100, 64, 0, 1, 0, 80};
        uint64_t sid = 0;
        ASSERT_EQ(mesh_tunnel_attach_socket(f.status_peer.noise_pub, echo_port,
                                            att_ok, socks_pfx,
                                            sizeof(socks_pfx), &sid),
                  MESH_TUNNEL_OK);
        att_ok = PLATFORM_SOCKET_INVALID;
        ASSERT(sid != 0);

        /* Bring R1<->B online in the shared fixture and pump end-to-end. */
        nm.num_nodes = 4;
        mesh_relay_test_set_local_pubkey(f.resp_noise_pub);
        const char *msg = "hello-nat";
        ASSERT_EQ(platform_socket_send_nonblocking(cli_ok, msg, strlen(msg)),
                  (int)strlen(msg));
        uint8_t rx[64];
        memset(rx, 0, sizeof(rx));
        size_t rx_len = 0;
        for (int tries = 0; tries < 10 && rx_len < sizeof(socks_pfx) + 14; tries++) {
            rtun_test_pump(a_ini, qa, f.res_term, r_from_a, qra,
                           f.term_peer.ini, r_to_b, qrb, f.status_peer.ini,
                           b_from_r, qb, f.res_status, &mp, echo_ls,
                           &echo_conn);
            int n = platform_socket_receive_nonblocking(cli_ok, rx + rx_len,
                                                        sizeof(rx) - 1 - rx_len);
            if (n > 0)
                rx_len += (size_t)n;
        }
        ASSERT_EQ(rx_len, sizeof(socks_pfx) + strlen("ECHO:hello-nat"));
        ASSERT(memcmp(rx, socks_pfx, sizeof(socks_pfx)) == 0);
        ASSERT(memcmp(rx + sizeof(socks_pfx), "ECHO:hello-nat",
                      strlen("ECHO:hello-nat")) == 0);

        /* Multi-chunk burst drain + concurrent ZPNG: stream 256 KiB across the
         * live relayed ZTUN bridge while a relayed ZPNG runs in parallel. */
        ASSERT(rtun_test_bulk_and_ping(
            &nm, f.resp_noise_pub, f.status_peer.noise_pub, echo_conn, cli_ok,
            a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini, r_to_b, qrb,
            f.status_peer.ini, b_from_r, qb, f.res_status, &mp));
        ASSERT(wire_capture.seen[0] > 0 && wire_capture.seen[1] > 256u * 1024u);
        ASSERT(!wire_capture.exposed);

        /* Flip a forwarded application record after the open completed.
         * B must never pass its plaintext to the loopback socket. */
        wire_capture.tamper = true;
        ASSERT_EQ(platform_socket_send_nonblocking(cli_ok, msg, strlen(msg)),
                  (int)strlen(msg));
        platform_socket_t no_echo = PLATFORM_SOCKET_INVALID;
        rtun_test_pump(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp, PLATFORM_SOCKET_INVALID, &no_echo);
        ASSERT(wire_capture.flipped);
        ASSERT(!wire_capture.exposed);
        ASSERT_EQ(platform_socket_receive_nonblocking(echo_conn, rx, sizeof(rx)), 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(cli_ok, rx, sizeof(rx)), 0);
        ASSERT(mesh_tunnel_relay_test_wiped());
        mesh_relay_test_forward_hook(NULL, NULL);

        /* Fail-closed check: disallowed port over relay is closed by B. */
        nm.num_nodes = 2;
        mesh_relay_test_clear_local_pubkey();
        ASSERT(rtun_test_make_pair(&cli_bad, &att_bad));
        uint16_t bad_port = (uint16_t)(echo_port == 65535 ? 65534 : echo_port + 1);
        uint64_t sid_bad = 0;
        ASSERT_EQ(mesh_tunnel_attach_socket(f.status_peer.noise_pub, bad_port,
                                            att_bad, NULL, 0, &sid_bad),
                  MESH_TUNNEL_OK);
        att_bad = PLATFORM_SOCKET_INVALID;
        nm.num_nodes = 4;
        mesh_relay_test_set_local_pubkey(f.resp_noise_pub);
        rtun_test_pump(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp, PLATFORM_SOCKET_INVALID, &echo_conn);
        char junk[8];
        ASSERT_EQ(platform_socket_receive_nonblocking(cli_bad, junk, sizeof(junk)), 0);
        rtun_test_close_sock(&cli_bad);

        /* A fresh private renewal at B invalidates A's old generation. */
        ++credential.generation;
        ASSERT(rng_host_fill(credential.secret, sizeof(credential.secret)));
        ASSERT(db_mesh_pairing_relay_install(&endpoint_b, &b_to_a, &credential));
        nm.num_nodes = 2;
        mesh_relay_test_clear_local_pubkey();
        ASSERT(rtun_test_make_pair(&cli_bad, &att_bad));
        ASSERT_EQ(mesh_tunnel_attach_socket(f.status_peer.noise_pub, echo_port,
                                            att_bad, NULL, 0, &sid_bad), MESH_TUNNEL_OK);
        att_bad = PLATFORM_SOCKET_INVALID;
        nm.num_nodes = 4;
        mesh_relay_test_set_local_pubkey(f.resp_noise_pub);
        rtun_test_pump(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp, PLATFORM_SOCKET_INVALID, &no_echo);
        ASSERT_EQ(platform_socket_receive_nonblocking(cli_bad, junk, sizeof(junk)), 0);
        ASSERT(mesh_tunnel_relay_test_wiped());
        rtun_test_close_sock(&cli_bad);

        /* A legacy row is still live for mesh routing, but cannot open ZTUN. */
        ASSERT(node_db_exec(&endpoint_a, "UPDATE mesh_pairings SET relay_e2e_secret=NULL"));
        nm.num_nodes = 2;
        mesh_relay_test_clear_local_pubkey();
        ASSERT(rtun_test_make_pair(&cli_bad, &att_bad));
        ASSERT_EQ(mesh_tunnel_attach_socket(f.status_peer.noise_pub, echo_port,
                                            att_bad, NULL, 0, &sid_bad),
                  MESH_TUNNEL_REFUSED_UNAVAILABLE);
        ASSERT_EQ(sid_bad, 0);
        rtun_test_close_sock(&cli_bad);
        rtun_test_close_sock(&att_bad);

        /* Install the current generation, then revoke a connected tunnel. */
        ASSERT(db_mesh_pairing_relay_install(&endpoint_a, &a_to_b, &credential));
        rtun_test_close_sock(&echo_conn);
        ASSERT(rtun_test_make_pair(&cli_bad, &att_bad));
        ASSERT_EQ(mesh_tunnel_attach_socket(f.status_peer.noise_pub, echo_port,
                                            att_bad, NULL, 0, &sid_bad), MESH_TUNNEL_OK);
        att_bad = PLATFORM_SOCKET_INVALID;
        nm.num_nodes = 4;
        mesh_relay_test_set_local_pubkey(f.resp_noise_pub);
        rtun_test_pump(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp, echo_ls, &echo_conn);
        ASSERT(echo_conn != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(platform_socket_send_nonblocking(cli_bad, msg, strlen(msg)), (int)strlen(msg));
        rtun_test_pump(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp, echo_ls, &echo_conn);
        ASSERT_EQ(platform_socket_receive_nonblocking(cli_bad, rx, sizeof(rx)),
                  (int)strlen("ECHO:hello-nat"));
        /* Both endpoints are idle and the fixture drives relay ticks only
         * when explicitly pumped. Rollback must leave the tunnel alone even
         * if relay ticks run while an uncommitted revocation is open. */
        ASSERT(!mesh_tunnel_relay_test_pairing_wiped(&endpoint_b));
        ASSERT(node_db_begin_immediate(&endpoint_b));
        ASSERT(db_mesh_pairing_revoke(&endpoint_b, b_to_a.pairing_id, VPN_TEST_PAIRED_AT + 1));
        mesh_tunnel_relay_step();
        ASSERT(node_db_rollback(&endpoint_b));
        mesh_tunnel_relay_step();
        ASSERT(!mesh_tunnel_relay_test_pairing_wiped(&endpoint_b));
        ASSERT(node_db_begin_immediate(&endpoint_b));
        ASSERT(db_mesh_pairing_delete(&endpoint_b, b_to_a.pairing_id));
        ASSERT(node_db_rollback(&endpoint_b));
        ASSERT(!mesh_tunnel_relay_test_pairing_wiped(&endpoint_b));
        /* Check that the commit wipes B's ZTUN state and shuts down its
         * socket without another relay tick. The kernel delivers TCP EOF
         * to the peer asynchronously. */
        ASSERT(db_mesh_pairing_revoke(&endpoint_b, b_to_a.pairing_id, VPN_TEST_PAIRED_AT + 1));
        ASSERT(mesh_tunnel_relay_test_pairing_wiped(&endpoint_b));
        ASSERT(platform_socket_wait_readable(echo_conn, 1000) > 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(echo_conn, junk, sizeof(junk)), 0);
        rtun_test_pump(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp, PLATFORM_SOCKET_INVALID, &no_echo);
        ASSERT(platform_socket_wait_readable(cli_bad, 1000) > 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(cli_bad, junk, sizeof(junk)), 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(echo_conn, junk, sizeof(junk)), 0);
        ASSERT(mesh_tunnel_relay_test_wiped());

        /* Shared "rel" magic demux: mesh_ping falls back to 1-hop "ZPNG"
         * alongside "ZTUN" when A has no direct/Tor session to B. */
        nm.num_nodes = 2;
        mesh_relay_test_clear_local_pubkey();
        mesh_ping_test_reset();
        ASSERT(vpn_test_peer_status(f.status_peer.pairing.pairing_id,
                                     "offline", "unknown", -1, true));
        uint32_t ping_tok = 0;
        enum mesh_stream_refusal ping_ref = MESH_STREAM_REFUSED_UNAVAILABLE;
        uint64_t handled_before = mesh_ping_handled_total();
        mesh_ping_test_time_us(10000000);
        mesh_vpn_test_time_ms(10001);
        ASSERT(mesh_ping_start(f.status_peer.noise_pub, &ping_tok, &ping_ref));
        ASSERT(ping_tok != 0 && ping_ref == MESH_STREAM_OK);
        mesh_ping_test_time_us(10001000);
        nm.num_nodes = 4;
        mesh_relay_test_set_local_pubkey(f.resp_noise_pub);
        rtun_test_pump(a_ini, qa, f.res_term, r_from_a, qra, f.term_peer.ini,
                       r_to_b, qrb, f.status_peer.ini, b_from_r, qb,
                       f.res_status, &mp, PLATFORM_SOCKET_INVALID, &echo_conn);
        struct mesh_ping_result ping_res;
        memset(&ping_res, 0, sizeof(ping_res));
        ASSERT(mesh_ping_take_result(ping_tok, &ping_res));
        ASSERT(ping_res.ok);
        ASSERT_EQ(ping_res.refusal, MESH_STREAM_OK);
        ASSERT(mesh_ping_handled_total() == handled_before + 1u);
        nm.num_nodes = 2;
        mesh_relay_test_clear_local_pubkey();
        ASSERT(vpn_test_peer_status(f.status_peer.pairing.pairing_id,
                                     "relayed", "fresh", ping_res.rtt_us, true));
        mesh_vpn_test_time_ms(25002);
        ASSERT(vpn_test_peer_status(f.status_peer.pairing.pairing_id,
                                     "offline", "stale", ping_res.rtt_us, true));
        nm.num_nodes = 0;
        ASSERT(vpn_test_peer_status(f.status_peer.pairing.pairing_id,
                                     "offline", "stale", ping_res.rtt_us, false));
        nm.num_nodes = 4;
        mesh_vpn_test_time_ms(0);
        mesh_ping_test_time_us(0);

        /* Shared "rel" magic demux: "Z23C" distcc coexists with "ZTUN"+"ZPNG",
         * discovers relay-only target B via mesh_relay_has_relay_peer(),
         * rejects TUNNEL-only origins lacking COMPILE, and streams >256 KiB
         * TUs across the 256 KiB relay buffer via on_tx_ready. */
        nm.num_nodes = 2;
        mesh_relay_test_clear_local_pubkey();
        ASSERT(mesh_relay_has_relay_peer(f.status_peer.noise_pub));
#if !defined(_WIN32)
        {
            uint8_t fp[32];
            ASSERT(mesh_distcc_local_toolchain_fp(fp));
            static const char k_fl[] = "-std=c23\n-O2\n-g0\n-fno-ident\n";
            size_t pad_len = 270000u;
            size_t tu_len = pad_len + 48u;
            tu_buf = zcl_malloc(tu_len, "rtun_distcc_big_tu");
            ASSERT(tu_buf != NULL);
            tu_buf[0] = '/';
            tu_buf[1] = '*';
            memset(tu_buf + 2, 'a', pad_len - 4);
            tu_buf[pad_len - 2] = '*';
            tu_buf[pad_len - 1] = '/';
            int tail = snprintf((char *)(tu_buf + pad_len), 48u,
                                "\nint z23_relayed_tu(void){return 42;}\n");
            ASSERT(tail > 0);
            struct vcs_dist_wire_req dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.version = VCS_DIST_WIRE_VERSION;
            memcpy(dreq.toolchain_fp, fp, 32);
            dreq.flags_bytes = (const uint8_t *)k_fl;
            dreq.flags_len = (uint32_t)(sizeof(k_fl) - 1u);
            dreq.preproc_bytes = tu_buf;
            dreq.preproc_len = (uint32_t)(pad_len + (size_t)tail);

            /* 1. TUNNEL-only origin A (no COMPILE) is refused by B's on_deliver. */
            struct rtun_distcc_job j_deny;
            memset(&j_deny, 0, sizeof(j_deny));
            j_deny.target_pub = f.status_peer.noise_pub;
            j_deny.req = &dreq;
            ASSERT(rtun_run_distcc_relay_round(
                &j_deny, &nm, f.resp_noise_pub, a_ini, qa, f.res_term,
                r_from_a, qra, f.term_peer.ini, r_to_b, qrb,
                f.status_peer.ini, b_from_r, qb, f.res_status, &mp));
            ASSERT(!j_deny.ok);
            ASSERT(!j_deny.res.transport_ok);
            mesh_distcc_remote_result_free(&j_deny.res);

            /* 2. Grant COMPILE to origin A and compile the 270 KiB TU over R1. */
            struct db_mesh_pairing comp_row = f.term_peer.pairing;
            comp_row.peer_master_pubkey[0] ^= 0x01u;
            ASSERT(mesh_pairing_id_derive(comp_row.network_genesis,
                                          comp_row.peer_master_pubkey,
                                          comp_row.peer_noise_pubkey,
                                          comp_row.pairing_id));
            comp_row.capability_mask = MESH_PAIRING_CAP_STATUS_READ |
                                       MESH_PAIRING_CAP_TUNNEL |
                                       MESH_PAIRING_CAP_COMPILE;
            ASSERT(db_mesh_pairing_insert(&f.ndb, &comp_row));
            struct rtun_distcc_job j_ok;
            memset(&j_ok, 0, sizeof(j_ok));
            j_ok.target_pub = f.status_peer.noise_pub;
            j_ok.req = &dreq;
            ASSERT(rtun_run_distcc_relay_round(
                &j_ok, &nm, f.resp_noise_pub, a_ini, qa, f.res_term,
                r_from_a, qra, f.term_peer.ini, r_to_b, qrb,
                f.status_peer.ini, b_from_r, qb, f.res_status, &mp));
            ASSERT(j_ok.ok);
            ASSERT(j_ok.res.transport_ok);
            ASSERT_EQ(j_ok.res.status, VCS_DIST_STATUS_OK);
            ASSERT_EQ(j_ok.res.exit_code, 0);
            ASSERT(j_ok.res.obj_len > 0);
            mesh_distcc_remote_result_free(&j_ok.res);
        }
#endif

        PASS();
    } _test_next:;

    free(tu_buf);

    rtun_test_close_sock(&cli_ok);
    rtun_test_close_sock(&att_ok);
    rtun_test_close_sock(&cli_bad);
    rtun_test_close_sock(&att_bad);
    rtun_test_close_sock(&echo_conn);
    rtun_test_close_sock(&echo_ls);
    mesh_relay_test_forward_hook(NULL, NULL);
    mesh_relay_test_clear_local_pubkey();
    mesh_distcc_shutdown();
    mesh_vpn_test_time_ms(0);
    mesh_ping_test_time_us(0);
    mesh_ping_test_reset();
    mesh_tunnel_relay_test_reset();
    memory_cleanse(&credential, sizeof(credential));
    rtun_close_authorities(&endpoint_a, &endpoint_b);
    mesh_tunnel_test_reset();
    mesh_tunnel_test_bind(NULL);
    mesh_relay_test_reset();
    mesh_vpn_shutdown();
    mesh_stream_test_reset();
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    relay_loop_release_node(a_ini, qa);
    relay_loop_release_node(r_from_a, qra);
    relay_loop_release_node(r_to_b, qrb);
    relay_loop_release_node(b_from_r, qb);
    if (fixture_open) {
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
        mesh_term_fixture_close(&f);
    }
    test_rm_rf_recursive(dir);
    return failures;
}

int test_mesh_vpn(void)
{
    int failures = 0;
    failures += run_packet_tests();
    failures += mesh_vpn_socks5_cases();
    failures += run_dns_edns_tests();
    failures += run_dns_frame_tests();
    failures += run_dns_refresh_tests();
    failures += run_stream_vpn_tests();
    failures += run_tun_config_tests();
    failures += run_tun_preconfigured_tests();
    failures += run_tun_route_conflict_tests();
    failures += run_tun_v6_route_conflict_tests();
#ifdef __linux__
    failures += run_tun_write_accounting_tests();
    failures += run_tun_readiness_tests();
    failures += run_vpn_tun_shutdown_test();
#endif
    failures += run_vpn_peer_transport_tests();
    failures += run_vpn_privacy_transport_tests();
    failures += run_vpn_direct_drop_tor_failover_tests();
    failures += run_vpn_distcc_calibration_json_test();
    failures += run_vpn_tun_route_tests();
    failures += run_vpn_alias_and_tunnel_resolve_tests();
    failures += run_vpn_autostart_arg_tests();
    failures += run_vpn_autostart_retry_test();
    failures += run_vpn_listener_retry_test(SOCK_STREAM, false);
    failures += run_vpn_listener_retry_test(SOCK_DGRAM, false);
    failures += run_vpn_listener_retry_test(SOCK_STREAM, true);
    failures += run_vpn_tun_retry_test();
    failures += run_vpn_ifname_rejection_test();
    failures += run_vpn_ifname_pending_retry_test();
    failures += run_vpn_relay_splice_tests();
    failures += run_vpn_tunnel_relay_fallback_tests();
    printf("=== mesh_vpn: %d failures ===\n", failures);
    return failures;
}
