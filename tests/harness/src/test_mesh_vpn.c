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

#include "config/boot_internal.h"
#include "config/boot_mesh_drop.h"
#include "config/boot_mesh_status.h"
#include "config/boot_mesh_terminal.h"
#include "config/mesh_ping.h"
#include "config/mesh_stream.h"
#include "config/mesh_tun.h"
#include "config/mesh_tunnel.h"
#include "config/mesh_vpn.h"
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
#include "services/mesh_overlay_addr.h"
#include "services/mesh_overlay_packet.h"
#include "util/sync.h"
#include "util/util.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VPN_TEST_PAIRED_AT INT64_C(1)
#define VPN_TEST_EXPIRES INT64_C(4102444800)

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
    memset(&nm, 0, sizeof(nm));
    memset(&mp, 0, sizeof(mp));
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));

    TEST("mesh vpn stream: ping round-trip, ip forwarding, spoof drop, tun "
         "fallback") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        ASSERT(mesh_term_pair_row(
            &f, &f.term_peer,
            MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL,
            VPN_TEST_PAIRED_AT, VPN_TEST_EXPIRES));

        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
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

        /* 1. Loopback "ping" stream round-trip. */
        uint32_t token = 0;
        enum mesh_stream_refusal refusal = MESH_STREAM_OK;
        ASSERT(mesh_ping_start(f.resp_noise_pub, &token, &refusal));
        ASSERT_EQ(mesh_loop_pump(a, a_queue, f.res_term, &mp, b), (size_t)1);
        ASSERT(mesh_loop_pump(b, b_queue, f.term_peer.ini, &mp, a) >= 1u);
        struct mesh_ping_result ping;
        ASSERT(mesh_ping_take_result(token, &ping));
        ASSERT(ping.ok);
        ASSERT(ping.rtt_us >= 0);
        ASSERT(ping.responder_unix_ms > 0);
        struct mesh_overlay_ip expected_resp;
        ASSERT(mesh_overlay_derive_ip(f.resp_noise_pub, &expected_resp));
        ASSERT(memcmp(ping.responder_ip.ipv4, expected_resp.ipv4, 4) == 0);
        ASSERT(memcmp(ping.responder_ip.ipv6, expected_resp.ipv6, 16) == 0);
        ASSERT_EQ(mesh_ping_handled_total(), UINT64_C(1));

        /* 2. Loopback "ip" stream L3 forwarding + anti-spoof drop. */
        struct tun_sink_capture cap;
        memset(&cap, 0, sizeof(cap));
        mesh_tun_set_inbound_sink(tun_test_sink, &cap);
        struct mesh_overlay_ip ip_peer;
        ASSERT(mesh_overlay_derive_ip(f.term_peer.noise_pub, &ip_peer));

        struct mesh_overlay_table tbl;
        mesh_overlay_table_init(&tbl);
        uint8_t resp_pid[32];
        memset(resp_pid, 0x55, 32);
        ASSERT(mesh_overlay_table_add(&tbl, resp_pid, f.resp_noise_pub,
                                      "resp").ok);

        uint8_t pkt_v4[64];
        size_t pkt_len =
            build_ipv4_pkt(pkt_v4, ip_peer.ipv4, expected_resp.ipv4, 20);
        mesh_tun_test_set_local_pubkey(f.term_peer.noise_pub);
        ASSERT_EQ(mesh_tun_send_packet(pkt_v4, pkt_len, &tbl),
                  MESH_OVERLAY_PKT_OK);
        mesh_tun_test_set_local_pubkey(f.resp_noise_pub);
        ASSERT(mesh_loop_pump(a, a_queue, f.res_term, &mp, b) >= 2u);
        ASSERT_EQ(cap.count, (size_t)1);
        ASSERT_EQ(cap.last_len, pkt_len);
        ASSERT(memcmp(cap.last_pkt, pkt_v4, pkt_len) == 0);

        uint8_t spoof_key[32];
        memset(spoof_key, 0x77, 32);
        struct mesh_overlay_ip ip_spoof;
        ASSERT(mesh_overlay_derive_ip(spoof_key, &ip_spoof));
        uint8_t spoof_pkt[64], framed[66], wire[MESH_LOOP_WIRE_MAX];
        size_t sp_len =
            build_ipv4_pkt(spoof_pkt, ip_spoof.ipv4, expected_resp.ipv4, 10);
        framed[0] = (uint8_t)(sp_len >> 8);
        framed[1] = (uint8_t)(sp_len & 0xffu);
        memcpy(framed + 2, spoof_pkt, sp_len);
        uint64_t ip_sid = UINT64_MAX;
        mesh_stream_visit(MESH_TUN_SERVICE_NAME, find_ip_stream_id, &ip_sid);
        ASSERT(ip_sid != UINT64_MAX);
        size_t flen = mesh_stream_test_data_frame(ip_sid, framed, 2u + sp_len,
                                                  wire, sizeof(wire));
        ASSERT(flen > 0);
        ASSERT(mesh_stream_frame(&mp, b, wire, flen, NULL));
        ASSERT_EQ(cap.count, (size_t)1);

        struct mesh_tun_stats tstats;
        mesh_tun_get_stats(&tstats);
        ASSERT_EQ(tstats.inbound_ok, UINT64_C(1));
        ASSERT_EQ(tstats.inbound_refused, UINT64_C(1));
        ASSERT_EQ(tstats.spoofed_refused, UINT64_C(1));

        /* 3. Graceful unprivileged TUN fallback -> socks5_only. */
        char actual[MESH_TUN_IFNAME_MAX], reason[MESH_TUN_REASON_MAX];
        enum mesh_tun_mode mode = mesh_tun_test_open_path(
            "/nonexistent/z23/net/tun", "z23tun0", actual, sizeof(actual),
            reason, sizeof(reason));
        ASSERT_EQ(mode, MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_STR_EQ(mesh_tun_mode_string(mode), "socks5_only");
        ASSERT_STR_EQ(actual, "");
        ASSERT(reason[0] != '\0');

        mesh_tun_test_reset();
        mesh_tun_test_bind(NULL);
        mesh_ping_test_reset();
        mesh_ping_test_bind(NULL);
        mesh_stream_test_reset();
        mesh_stream_test_bind(NULL);
        app_runtime_set_current(NULL);
        mesh_loop_free_queue(a, a_queue);
        mesh_loop_free_queue(b, b_queue);
        free(a_queue);
        free(b_queue);
        p2p_node_release(a);
        p2p_node_release(b);
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
        mesh_term_fixture_close(&f);
        PASS();
    } _test_next:;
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
        /* Inbound Tor onion-ingress peer remains reachable as "tor". */
        ASSERT_STR_EQ(
            mesh_vpn_peer_transport(f.term_peer.noise_pub, &connected), "tor");
        ASSERT(connected);

        uint32_t token = 0;
        enum mesh_stream_refusal refusal = MESH_STREAM_OK;
        ASSERT(!mesh_ping_start(f.resp_noise_pub, &token, &refusal));
        ASSERT_EQ(refusal, MESH_STREAM_REFUSED_PEER_NOT_CONNECTED);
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

        /* 1. Direct link hits send ceiling -> ping retries once bound to Tor
         *    and succeeds over `b` without touching `a`. */
        size_t hard_cap = net_send_peer_bytes_hard_cap();
        a->send_size = hard_cap;
        uint32_t token = 0;
        enum mesh_stream_refusal refusal = MESH_STREAM_OK;
        ASSERT(mesh_ping_start(f.resp_noise_pub, &token, &refusal));
        ASSERT(token != 0);
        ASSERT_EQ(refusal, MESH_STREAM_OK);
        ASSERT(b->send_size > 0);
        mesh_ping_cancel(token);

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
        PASS();
    } _test_next:;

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

int test_mesh_vpn(void)
{
    int failures = 0;
    failures += run_packet_tests();
    failures += mesh_vpn_socks5_cases();
    failures += run_stream_vpn_tests();
    failures += run_tun_config_tests();
    failures += run_tun_preconfigured_tests();
    failures += run_tun_route_conflict_tests();
    failures += run_tun_v6_route_conflict_tests();
    failures += run_vpn_peer_transport_tests();
    failures += run_vpn_privacy_transport_tests();
    failures += run_vpn_direct_drop_tor_failover_tests();
    failures += run_vpn_alias_and_tunnel_resolve_tests();
    failures += run_vpn_autostart_arg_tests();
    printf("=== mesh_vpn: %d failures ===\n", failures);
    return failures;
}
