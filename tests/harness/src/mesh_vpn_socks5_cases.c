/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: RFC 1928 SOCKS5 codec and loopback 127.0.0.1:0 overlay proxy test
 * cases invoked from test_mesh_vpn.
 */

#include "test/test_core.h"

#include "config/mesh_dns.h"
#include "config/mesh_socks5.h"
#include "platform/socket_compat.h"
#include "services/mesh_dns_proto.h"
#include "services/mesh_relay_proto.h"
#include "services/mesh_overlay_addr.h"
#include "services/mesh_overlay_packet.h"

#include <string.h>

struct socks5_test_dial_ctx {
    uint16_t echo_port;
    size_t dial_count;
    uint16_t last_port;
    uint8_t last_pubkey[32];
};

static platform_socket_t socks5_test_dial(const struct mesh_overlay_entry *peer,
                                          uint16_t port, void *ctx)
{
    struct socks5_test_dial_ctx *d = ctx;
    d->dial_count++;
    d->last_port = port;
    memcpy(d->last_pubkey, peer->noise_pubkey, 32);
    platform_socket_t s =
        platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (s == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(d->echo_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (platform_socket_connect(s, (const struct sockaddr *)&addr,
                                sizeof(addr)) != 0) {
        (void)platform_socket_close(s);
        return PLATFORM_SOCKET_INVALID;
    }
    return s;
}

static platform_socket_t test_connect_loopback(uint16_t port)
{
    platform_socket_t s =
        platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (s == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (platform_socket_connect(s, (const struct sockaddr *)&addr,
                                sizeof(addr)) != 0) {
        (void)platform_socket_close(s);
        return PLATFORM_SOCKET_INVALID;
    }
    return s;
}

static bool test_pump_recv(struct mesh_socks5_proxy *proxy,
                           platform_socket_t echo_srv,
                           platform_socket_t *echo_conn,
                           platform_socket_t client, uint8_t *out, size_t want)
{
    size_t got = 0;
    for (int round = 0; round < 100 && got < want; round++) {
        mesh_socks5_step(proxy);
        if (echo_srv != PLATFORM_SOCKET_INVALID &&
            *echo_conn == PLATFORM_SOCKET_INVALID) {
            struct sockaddr_in from;
            size_t flen = sizeof(from);
            platform_socket_t ac = platform_socket_accept(
                echo_srv, (struct sockaddr *)&from, &flen);
            if (ac != PLATFORM_SOCKET_INVALID) {
                (void)platform_socket_set_nonblocking(ac, true);
                *echo_conn = ac;
            }
        }
        if (*echo_conn != PLATFORM_SOCKET_INVALID) {
            uint8_t eb[128];
            int en = platform_socket_receive_nonblocking(*echo_conn, eb,
                                                         sizeof(eb));
            if (en > 0)
                (void)platform_socket_send_all(*echo_conn, eb, (size_t)en);
        }
        if (platform_socket_wait_readable(client, 5) > 0) {
            int n = platform_socket_receive_nonblocking(client, out + got,
                                                        want - got);
            if (n > 0)
                got += (size_t)n;
            else if (n == 0)
                break;
        }
    }
    return got == want;
}

static bool socks5_roundtrip(struct mesh_socks5_proxy *proxy,
                             platform_socket_t echo_srv, uint16_t proxy_port,
                             const uint8_t *req, size_t req_len,
                             const char *msg, uint8_t *rep_out)
{
    platform_socket_t c = test_connect_loopback(proxy_port);
    if (c == PLATFORM_SOCKET_INVALID)
        return false;
    platform_socket_t echo_conn = PLATFORM_SOCKET_INVALID;
    const uint8_t greet[3] = {0x05, 0x01, 0x00};
    uint8_t mrep[2] = {0}, crep[10] = {0};
    bool ok = platform_socket_send_all(c, greet, sizeof(greet)) &&
              test_pump_recv(proxy, echo_srv, &echo_conn, c, mrep, 2) &&
              mrep[0] == 0x05 && mrep[1] == 0x00 &&
              platform_socket_send_all(c, req, req_len) &&
              test_pump_recv(proxy, echo_srv, &echo_conn, c, crep, 10);
    if (rep_out)
        *rep_out = crep[1];
    if (ok && msg && crep[1] == MESH_SOCKS5_REP_SUCCEEDED) {
        size_t mlen = strlen(msg);
        uint8_t echoed[64] = {0};
        ok = platform_socket_send_all(c, msg, mlen) &&
             test_pump_recv(proxy, echo_srv, &echo_conn, c, echoed, mlen) &&
             memcmp(echoed, msg, mlen) == 0;
    }
    if (echo_conn != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close(echo_conn);
    (void)platform_socket_close(c);
    mesh_socks5_step(proxy);
    return ok;
}

static size_t build_dns_query(uint8_t *buf, uint16_t id, const char *name,
                              uint16_t qtype, uint16_t qclass)
{
    memset(buf, 0, MESH_DNS_HEADER_LEN);
    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)(id & 0xffu);
    buf[2] = 0x01u; /* RD=1 */
    buf[5] = 1u;    /* QDCOUNT=1 */
    size_t pos = MESH_DNS_HEADER_LEN;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        buf[pos++] = (uint8_t)llen;
        memcpy(buf + pos, p, llen);
        pos += llen;
        p = dot ? dot + 1 : p + llen;
    }
    buf[pos++] = 0;
    buf[pos++] = (uint8_t)(qtype >> 8);
    buf[pos++] = (uint8_t)(qtype & 0xffu);
    buf[pos++] = (uint8_t)(qclass >> 8);
    buf[pos++] = (uint8_t)(qclass & 0xffu);
    return pos;
}

static int run_dns_proto_cases(void)
{
    int failures = 0;
    uint8_t k_local[32], k_alpha[32], id_alpha[32];
    memset(k_local, 0x11, 32);
    memset(k_alpha, 0x22, 32);
    memset(id_alpha, 0xa1, 32);
    struct mesh_overlay_ip ip_local, ip_alpha;
    struct mesh_overlay_table tbl;
    mesh_overlay_table_init(&tbl);

    TEST("mesh vpn magicdns proto: A/AAAA/ANY/self answers, NODATA, NXDOMAIN, and guards") {
        ASSERT(mesh_overlay_derive_ip(k_local, &ip_local));
        ASSERT(mesh_overlay_derive_ip(k_alpha, &ip_alpha));
        ASSERT(mesh_overlay_table_add(&tbl, id_alpha, k_alpha, "alpha").ok);

        uint8_t req[MESH_DNS_UDP_MAX], resp[MESH_DNS_UDP_MAX];
        enum mesh_dns_outcome out = MESH_DNS_OUTCOME_DROP;

        /* 1. alpha.z23 A -> exact 100.64.x.y overlay IPv4 */
        size_t qlen = build_dns_query(req, 0x1234, "alpha.z23",
                                      MESH_DNS_TYPE_A, MESH_DNS_CLASS_IN);
        size_t rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                            sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_ANSWERED);
        ASSERT_EQ(rlen, qlen + 16u);
        ASSERT_EQ(resp[0], 0x12u);
        ASSERT_EQ(resp[1], 0x34u);
        ASSERT_EQ(resp[3] & 0x0fu, MESH_DNS_RCODE_NOERROR);
        ASSERT_EQ(resp[7], 1u);
        ASSERT(memcmp(resp + qlen + 12u, ip_alpha.ipv4, 4) == 0);

        /* 2. ALPHA.MESH AAAA (case-insensitive) -> exact fd7a:0023:: IPv6 */
        qlen = build_dns_query(req, 0x2345, "ALPHA.MESH", MESH_DNS_TYPE_AAAA,
                               MESH_DNS_CLASS_IN);
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_ANSWERED);
        ASSERT_EQ(rlen, qlen + 28u);
        ASSERT_EQ(resp[7], 1u);
        ASSERT(memcmp(resp + qlen + 12u, ip_alpha.ipv6, 16) == 0);

        /* 3. alpha.z23 ANY -> both A and AAAA */
        qlen = build_dns_query(req, 0x3456, "alpha.z23", MESH_DNS_TYPE_ANY,
                               MESH_DNS_CLASS_IN);
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_ANSWERED);
        ASSERT_EQ(rlen, qlen + 16u + 28u);
        ASSERT_EQ(resp[7], 2u);

        /* 4. self.z23 A -> local overlay IPv4 */
        qlen = build_dns_query(req, 0x4567, "self.z23", MESH_DNS_TYPE_A,
                               MESH_DNS_CLASS_IN);
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_ANSWERED);
        ASSERT(memcmp(resp + qlen + 12u, ip_local.ipv4, 4) == 0);

        /* 5. TXT on known peer -> NODATA (NOERROR, 0 answers) */
        qlen = build_dns_query(req, 0x5678, "alpha.z23", 16u,
                               MESH_DNS_CLASS_IN);
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NODATA);
        ASSERT_EQ(rlen, qlen);
        ASSERT_EQ(resp[3] & 0x0fu, MESH_DNS_RCODE_NOERROR);
        ASSERT_EQ(resp[7], 0u);

        /* 6. External domain and unknown peer -> NXDOMAIN */
        qlen = build_dns_query(req, 0x6789, "example.com", MESH_DNS_TYPE_A,
                               MESH_DNS_CLASS_IN);
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NXDOMAIN);
        ASSERT_EQ(resp[3] & 0x0fu, MESH_DNS_RCODE_NXDOMAIN);

        qlen = build_dns_query(req, 0x678a, "unknown.z23", MESH_DNS_TYPE_A,
                               MESH_DNS_CLASS_IN);
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NXDOMAIN);

        /* 7. Response packet (QR=1) dropped silently; non-QUERY -> NOTIMP */
        req[2] = 0x80u;
        ASSERT_EQ(mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                        sizeof(resp), &out),
                  (size_t)0);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_DROP);

        req[2] = 0x20u; /* OPCODE=4 (NOTIFY) */
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_NOTIMP);
        ASSERT_EQ(rlen, MESH_DNS_HEADER_LEN);
        ASSERT_EQ(resp[3] & 0x0fu, MESH_DNS_RCODE_NOTIMP);

        /* 8. Unsupported QCLASS -> REFUSED; compression pointer -> FORMERR */
        qlen = build_dns_query(req, 0x789a, "alpha.z23", MESH_DNS_TYPE_A, 3u);
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_REFUSED);
        ASSERT_EQ(resp[3] & 0x0fu, MESH_DNS_RCODE_REFUSED);

        req[2] = 0x01u;
        req[12] = 0xc0u; /* illegal pointer in QNAME */
        rlen = mesh_dns_handle_query(req, qlen, &tbl, &ip_local, resp,
                                     sizeof(resp), &out);
        ASSERT_EQ(out, MESH_DNS_OUTCOME_FORMERR);
        ASSERT_EQ(resp[3] & 0x0fu, MESH_DNS_RCODE_FORMERR);
        PASS();
    } _test_next:;
    return failures;
}

static bool dns_udp_roundtrip(struct mesh_dns_server *srv, uint16_t port,
                              const uint8_t *req, size_t req_len,
                              uint8_t *resp, size_t resp_cap,
                              size_t *resp_len_out)
{
    platform_socket_t cli =
        platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
    if (cli == PLATFORM_SOCKET_INVALID)
        return false;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sent = platform_socket_send_to(cli, req, req_len,
                                       (const struct sockaddr *)&dst,
                                       sizeof(dst));
    if (sent != (int)req_len) {
        (void)platform_socket_close(cli);
        return false;
    }
    int got = -1;
    for (int i = 0; i < 64 && got <= 0; i++) {
        mesh_dns_step(srv);
        got = platform_socket_receive_from(cli, resp, resp_cap, NULL, NULL);
        if (got <= 0)
            (void)platform_socket_wait_readable(cli, 5);
    }
    (void)platform_socket_close(cli);
    if (got <= 0)
        return false;
    *resp_len_out = (size_t)got;
    return true;
}

static int run_dns_server_loopback_cases(void)
{
    int failures = 0;
    uint8_t k_local[32], k_alpha[32], id_alpha[32];
    memset(k_local, 0x31, 32);
    memset(k_alpha, 0x32, 32);
    memset(id_alpha, 0xb1, 32);
    struct mesh_overlay_ip ip_local, ip_alpha;
    struct mesh_overlay_table tbl;
    mesh_overlay_table_init(&tbl);

    TEST("mesh vpn magicdns udp: loopback 127.0.0.1:0 responder answers A/AAAA/self and NXDOMAIN") {
        ASSERT(mesh_overlay_derive_ip(k_local, &ip_local));
        ASSERT(mesh_overlay_derive_ip(k_alpha, &ip_alpha));
        ASSERT(mesh_overlay_table_add(&tbl, id_alpha, k_alpha, "alpha").ok);

        struct mesh_dns_config cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_port = 0;
        cfg.static_table = &tbl;
        cfg.has_local_ip = true;
        cfg.local_ip = ip_local;
        struct mesh_dns_server *srv = mesh_dns_start(&cfg);
        ASSERT(srv != NULL);
        uint16_t port = mesh_dns_bound_port(srv);
        ASSERT(port > 0);

        uint8_t req[MESH_DNS_UDP_MAX], resp[MESH_DNS_UDP_MAX];
        size_t rlen = 0;

        /* 1. alpha.z23 A over real loopback UDP */
        size_t qlen = build_dns_query(req, 0xaa01, "alpha.z23",
                                      MESH_DNS_TYPE_A, MESH_DNS_CLASS_IN);
        ASSERT(dns_udp_roundtrip(srv, port, req, qlen, resp, sizeof(resp),
                                 &rlen));
        ASSERT_EQ(rlen, qlen + 16u);
        ASSERT_EQ(resp[0], 0xaau);
        ASSERT_EQ(resp[1], 0x01u);
        ASSERT_EQ(resp[3] & 0x0fu, MESH_DNS_RCODE_NOERROR);
        ASSERT(memcmp(resp + qlen + 12u, ip_alpha.ipv4, 4) == 0);

        /* 2. alpha.mesh AAAA over real loopback UDP */
        qlen = build_dns_query(req, 0xaa02, "alpha.mesh", MESH_DNS_TYPE_AAAA,
                               MESH_DNS_CLASS_IN);
        ASSERT(dns_udp_roundtrip(srv, port, req, qlen, resp, sizeof(resp),
                                 &rlen));
        ASSERT_EQ(rlen, qlen + 28u);
        ASSERT(memcmp(resp + qlen + 12u, ip_alpha.ipv6, 16) == 0);

        /* 3. self.z23 A -> local overlay IPv4 */
        qlen = build_dns_query(req, 0xaa03, "self.z23", MESH_DNS_TYPE_A,
                               MESH_DNS_CLASS_IN);
        ASSERT(dns_udp_roundtrip(srv, port, req, qlen, resp, sizeof(resp),
                                 &rlen));
        ASSERT_EQ(rlen, qlen + 16u);
        ASSERT(memcmp(resp + qlen + 12u, ip_local.ipv4, 4) == 0);

        /* 4. example.com A -> NXDOMAIN */
        qlen = build_dns_query(req, 0xaa04, "example.com", MESH_DNS_TYPE_A,
                               MESH_DNS_CLASS_IN);
        ASSERT(dns_udp_roundtrip(srv, port, req, qlen, resp, sizeof(resp),
                                 &rlen));
        ASSERT_EQ(rlen, qlen);
        ASSERT_EQ(resp[3] & 0x0fu, MESH_DNS_RCODE_NXDOMAIN);

        struct mesh_dns_stats stats;
        mesh_dns_get_stats(srv, &stats);
        ASSERT(stats.running);
        ASSERT_EQ(stats.bound_port, port);
        ASSERT_EQ(stats.queries_total, UINT64_C(4));
        ASSERT_EQ(stats.answered_total, UINT64_C(3));
        ASSERT_EQ(stats.nxdomain_total, UINT64_C(1));

        mesh_dns_stop(srv);
        PASS();
    } _test_next:;
    return failures;
}

int mesh_vpn_socks5_cases(void)
{
    int failures = 0;
    failures += run_dns_proto_cases();
    failures += run_dns_server_loopback_cases();
    uint8_t k_alpha[32], id_alpha[32];
    memset(k_alpha, 0x44, 32);
    memset(id_alpha, 0xc4, 32);
    struct mesh_overlay_ip ip_alpha;
    struct mesh_overlay_table table;
    mesh_overlay_table_init(&table);

    TEST("mesh vpn socks5: RFC 1928 codec rejects bad auth/cmd/atyp") {
        size_t consumed = 0;
        const uint8_t bad_auth[3] = {0x05, 0x01, 0x02};
        ASSERT_EQ(mesh_socks5_parse_greeting(bad_auth, sizeof(bad_auth),
                                             &consumed),
                  MESH_SOCKS5_PARSE_NO_ACCEPTABLE_AUTH);
        const uint8_t bad_cmd[10] = {0x05, 0x02, 0x00, 0x01,
                                     100,  64,   0,    2,    0, 80};
        struct mesh_socks5_connect_req req;
        ASSERT_EQ(mesh_socks5_parse_connect_req(bad_cmd, sizeof(bad_cmd), &req),
                  MESH_SOCKS5_PARSE_UNSUPPORTED_CMD);
        const uint8_t bad_atyp[10] = {0x05, 0x01, 0x00, 0x09,
                                      100,  64,   0,    2,    0, 80};
        ASSERT_EQ(
            mesh_socks5_parse_connect_req(bad_atyp, sizeof(bad_atyp), &req),
            MESH_SOCKS5_PARSE_UNSUPPORTED_ATYP);
        PASS();
    }

    TEST("mesh vpn socks5: loopback 127.0.0.1:0 proxy IPv4/IPv6/alias/refuse") {
        ASSERT(mesh_overlay_derive_ip(k_alpha, &ip_alpha));
        ASSERT(mesh_overlay_table_add(&table, id_alpha, k_alpha, "alpha").ok);

        platform_socket_t echo_srv =
            platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
        ASSERT(echo_srv != PLATFORM_SOCKET_INVALID);
        struct sockaddr_in saddr;
        memset(&saddr, 0, sizeof(saddr));
        saddr.sin_family = AF_INET;
        saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(platform_socket_bind(echo_srv, (struct sockaddr *)&saddr,
                                       sizeof(saddr)),
                  0);
        ASSERT_EQ(platform_socket_listen(echo_srv, 4), 0);
        size_t slen = sizeof(saddr);
        ASSERT_EQ(platform_socket_local_address(echo_srv,
                                                (struct sockaddr *)&saddr,
                                                &slen),
                  0);

        struct socks5_test_dial_ctx dctx;
        memset(&dctx, 0, sizeof(dctx));
        dctx.echo_port = ntohs(saddr.sin_port);
        struct mesh_socks5_config cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.listen_port = 0;
        cfg.static_table = &table;
        cfg.dial_fn = socks5_test_dial;
        cfg.dial_ctx = &dctx;
        struct mesh_socks5_proxy *proxy = mesh_socks5_start(&cfg);
        ASSERT(proxy != NULL);
        uint16_t pport = mesh_socks5_bound_port(proxy);
        ASSERT(pport != 0);

        uint8_t req_v4[10] = {0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x16};
        memcpy(req_v4 + 4, ip_alpha.ipv4, 4);
        uint8_t rep = 0xff;
        ASSERT(socks5_roundtrip(proxy, echo_srv, pport, req_v4, sizeof(req_v4),
                                "hello-v4", &rep));
        ASSERT_EQ(rep, MESH_SOCKS5_REP_SUCCEEDED);

        uint8_t req_v6[22] = {0x05, 0x01, 0x00, 0x04};
        memcpy(req_v6 + 4, ip_alpha.ipv6, 16);
        req_v6[20] = 0x1f;
        req_v6[21] = 0x90;
        ASSERT(socks5_roundtrip(proxy, echo_srv, pport, req_v6, sizeof(req_v6),
                                "hello-v6", &rep));
        ASSERT_EQ(rep, MESH_SOCKS5_REP_SUCCEEDED);

        uint8_t req_dom[5 + 9 + 2] = {0x05, 0x01, 0x00, 0x03, 9};
        memcpy(req_dom + 5, "alpha.z23", 9);
        req_dom[14] = 0x00;
        req_dom[15] = 0x50;
        ASSERT(socks5_roundtrip(proxy, echo_srv, pport, req_dom,
                                sizeof(req_dom), "hello-z23", &rep));
        ASSERT_EQ(rep, MESH_SOCKS5_REP_SUCCEEDED);
        ASSERT_EQ(dctx.dial_count, (size_t)3);

        const uint8_t req_pub[10] = {0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0, 80};
        ASSERT(socks5_roundtrip(proxy, echo_srv, pport, req_pub,
                                sizeof(req_pub), NULL, &rep));
        ASSERT_EQ(rep, MESH_SOCKS5_REP_NOT_ALLOWED);

        uint8_t req_ext[5 + 11 + 2] = {0x05, 0x01, 0x00, 0x03, 11};
        memcpy(req_ext + 5, "example.com", 11);
        req_ext[16] = 0x01;
        req_ext[17] = 0xbb;
        ASSERT(socks5_roundtrip(proxy, echo_srv, pport, req_ext,
                                sizeof(req_ext), NULL, &rep));
        ASSERT_EQ(rep, MESH_SOCKS5_REP_NOT_ALLOWED);

        const uint8_t req_unp[10] = {0x05, 0x01, 0x00, 0x01,
                                     100,  64,   99,   99,   0, 22};
        ASSERT(socks5_roundtrip(proxy, echo_srv, pport, req_unp,
                                sizeof(req_unp), NULL, &rep));
        ASSERT_EQ(rep, MESH_SOCKS5_REP_HOST_UNREACHABLE);

        struct mesh_socks5_stats stats;
        mesh_socks5_get_stats(proxy, &stats);
        ASSERT_EQ(stats.connected_total, UINT64_C(3));
        ASSERT_EQ(stats.refused_total, UINT64_C(3));

        mesh_socks5_stop(proxy);
        (void)platform_socket_close(echo_srv);
        PASS();
    }

    TEST("mesh relay proto: ZRL1 open codec and anti-self-loop invariants") {
        uint8_t pk_a[32], pk_b[32], zero[32], wire[MESH_RELAY_OPEN_LEN], dec[32];
        memset(pk_a, 0x3a, sizeof(pk_a));
        memset(pk_b, 0x7b, sizeof(pk_b));
        memset(zero, 0, sizeof(zero));

        ASSERT_EQ(mesh_relay_encode_open(pk_b, wire), MESH_RELAY_OK);
        ASSERT(memcmp(wire, MESH_RELAY_MAGIC, MESH_RELAY_MAGIC_LEN) == 0);
        ASSERT_EQ(mesh_relay_decode_open(wire, sizeof(wire), dec),
                  MESH_RELAY_OK);
        ASSERT(memcmp(dec, pk_b, 32) == 0);

        ASSERT_EQ(mesh_relay_encode_open(zero, wire),
                  MESH_RELAY_ERR_ZERO_PUBKEY);
        ASSERT_EQ(mesh_relay_encode_open(NULL, wire), MESH_RELAY_ERR_MALFORMED);
        ASSERT_EQ(mesh_relay_decode_open(wire, sizeof(wire) - 1u, dec),
                  MESH_RELAY_ERR_MALFORMED);
        wire[0] = 'X';
        ASSERT_EQ(mesh_relay_decode_open(wire, sizeof(wire), dec),
                  MESH_RELAY_ERR_MALFORMED);
        memcpy(wire, MESH_RELAY_MAGIC, MESH_RELAY_MAGIC_LEN);
        memset(wire + MESH_RELAY_MAGIC_LEN, 0, MESH_RELAY_PUBKEY_LEN);
        ASSERT_EQ(mesh_relay_decode_open(wire, sizeof(wire), dec),
                  MESH_RELAY_ERR_ZERO_PUBKEY);

        ASSERT_EQ(mesh_relay_encode_deliver(pk_a, wire), MESH_RELAY_OK);
        ASSERT(memcmp(wire, MESH_RELAY_DELIVER_MAGIC, MESH_RELAY_MAGIC_LEN) ==
               0);
        ASSERT_EQ(mesh_relay_decode_deliver(wire, sizeof(wire), dec),
                  MESH_RELAY_OK);
        ASSERT(memcmp(dec, pk_a, 32) == 0);
        ASSERT_EQ(mesh_relay_decode_open(wire, sizeof(wire), dec),
                  MESH_RELAY_ERR_MALFORMED);
        ASSERT_EQ(mesh_relay_encode_deliver(zero, wire),
                  MESH_RELAY_ERR_ZERO_PUBKEY);

        ASSERT_EQ(mesh_relay_check_pair(pk_a, pk_b), MESH_RELAY_OK);
        ASSERT_EQ(mesh_relay_check_pair(pk_a, pk_a), MESH_RELAY_ERR_SELF_LOOP);
        ASSERT_EQ(mesh_relay_check_pair(zero, pk_b),
                  MESH_RELAY_ERR_ZERO_PUBKEY);
        ASSERT_EQ(mesh_relay_check_pair(pk_a, zero),
                  MESH_RELAY_ERR_ZERO_PUBKEY);
        ASSERT_EQ(mesh_relay_check_pair(NULL, pk_b), MESH_RELAY_ERR_MALFORMED);
        ASSERT(strcmp(mesh_relay_verdict_string(MESH_RELAY_OK), "ok") == 0);
        ASSERT(strcmp(mesh_relay_verdict_string(MESH_RELAY_ERR_SELF_LOOP),
                      "self_loop") == 0);
        PASS();
    } _test_next:;
    return failures;
}
