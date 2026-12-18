/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: Cross-platform nonblocking UDP transport, monotonic clock, spatial grid, and wire codecs for Redshift 256-player multiplayer. */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "sky_combat/openworld_redshift_mp.h"
#include "base/serialize_le.h"

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

enum {
    RS_MP_HDR_BYTES = 8,
    RS_MP_JOIN_REQ_PAYLOAD = 32,
    RS_MP_JOIN_ACK_PAYLOAD = 24,
    RS_MP_INPUT_PAYLOAD = 40,
    RS_MP_ENV_BYTES = 52,
    RS_MP_SNAP_META_BYTES = 12,
    RS_MP_WIRE_ENT_BYTES = 34,
    RS_MP_MAX_SNAP_ENTS = 32,
    RS_MP_DRONE_META_BYTES = 8,
    RS_MP_WIRE_DRONE_BYTES = 16,
    RS_MP_MAX_BATCH_DRONES = 64,
    RS_MP_EVENT_PAYLOAD = 92,
    RS_MP_DNS_CACHE_CAP = 8,
    RS_MP_SOCK_BUF_HI = 4 * 1024 * 1024,
    RS_MP_SOCK_BUF_LO = 1024 * 1024,
};

static const float RS_MP_PI = 3.14159265358979323846f;
static const float RS_MP_TAU = 6.28318530717958647692f;

struct rs_mp_dns_entry {
    bool valid;
    char host[128];
    struct in_addr addr;
};

static int g_net_refcount = 0;
static struct rs_mp_dns_entry g_dns_cache[RS_MP_DNS_CACHE_CAP];
static int g_dns_cursor = 0;

/* Shared sleep helper declared by mp_server.c and mp_bots.c to keep OS headers isolated here. */
void rs_mp_sleep_ms(uint32_t ms);

void rs_mp_sleep_ms(uint32_t ms)
{
    if (ms == 0u) {
        return;
    }
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    (void)nanosleep(&ts, NULL);
#endif
}

static void write_i16_le(uint8_t *p, int16_t v)
{
    zcl_write_u16_le(p, (uint16_t)v);
}

static int16_t read_i16_le(const uint8_t *p)
{
    return (int16_t)zcl_read_u16_le(p);
}

static void write_f32_le(uint8_t *p, float v)
{
    uint32_t bits = 0u;
    memcpy(&bits, &v, sizeof(bits));
    zcl_write_u32_le(p, bits);
}

static float read_f32_le(const uint8_t *p)
{
    uint32_t bits = zcl_read_u32_le(p);
    float v = 0.0f;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

static bool write_pkt_hdr(uint8_t *out, size_t cap, uint8_t kind, size_t payload_len)
{
    size_t total = RS_MP_HDR_BYTES + payload_len;
    if (!out || total > cap || total > (size_t)RS_MP_MTU_BYTES) {
        return false;
    }
    zcl_write_u32_le(out + 0, (uint32_t)RS_MP_WIRE_MAGIC);
    out[4] = (uint8_t)RS_MP_WIRE_VERSION;
    out[5] = kind;
    zcl_write_u16_le(out + 6, (uint16_t)payload_len);
    return true;
}

static bool read_pkt_hdr(const uint8_t *in, size_t len, uint8_t expected_kind,
                         size_t *payload_len_out)
{
    if (payload_len_out) {
        *payload_len_out = 0u;
    }
    if (!in || len < RS_MP_HDR_BYTES || len > (size_t)RS_MP_MTU_BYTES) {
        return false;
    }
    if (zcl_read_u32_le(in + 0) != (uint32_t)RS_MP_WIRE_MAGIC) {
        return false;
    }
    if (in[4] != (uint8_t)RS_MP_WIRE_VERSION || in[5] != expected_kind) {
        return false;
    }
    size_t plen = (size_t)zcl_read_u16_le(in + 6);
    if (RS_MP_HDR_BYTES + plen != len) {
        return false;
    }
    if (payload_len_out) {
        *payload_len_out = plen;
    }
    return true;
}

bool rs_mp_net_init(void)
{
    if (g_net_refcount > 0) {
        g_net_refcount++;
        return true;
    }
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return false;
    }
#endif
    memset(g_dns_cache, 0, sizeof(g_dns_cache));
    g_dns_cursor = 0;
    g_net_refcount = 1;
    return true;
}

void rs_mp_net_shutdown(void)
{
    if (g_net_refcount <= 0) {
        return;
    }
    g_net_refcount--;
#ifdef _WIN32
    if (g_net_refcount == 0) {
        WSACleanup();
    }
#endif
}

static bool resolve_ipv4(const char *host, struct in_addr *out_addr)
{
    if (!host || !host[0] || !out_addr) {
        return false;
    }
    if (inet_pton(AF_INET, host, out_addr) == 1) {
        return true;
    }
    for (int i = 0; i < RS_MP_DNS_CACHE_CAP; ++i) {
        if (g_dns_cache[i].valid && strcmp(g_dns_cache[i].host, host) == 0) {
            *out_addr = g_dns_cache[i].addr;
            return true;
        }
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) {
        return false;
    }
    struct sockaddr_in sa;
    memcpy(&sa, res->ai_addr, sizeof(sa));
    freeaddrinfo(res);
    *out_addr = sa.sin_addr;
    struct rs_mp_dns_entry *slot = &g_dns_cache[g_dns_cursor % RS_MP_DNS_CACHE_CAP];
    g_dns_cursor = (g_dns_cursor + 1) % RS_MP_DNS_CACHE_CAP;
    slot->valid = true;
    (void)snprintf(slot->host, sizeof(slot->host), "%s", host);
    slot->addr = sa.sin_addr;
    return true;
}

static bool set_sock_nonblock(intptr_t fd)
{
#ifdef _WIN32
    u_long mode = 1u;
    return ioctlsocket((SOCKET)fd, FIONBIO, &mode) == 0;
#else
    int flags = fcntl((int)fd, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return fcntl((int)fd, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static void tune_udp_bufs(intptr_t fd, bool reuse_addr)
{
    int reuse = 1;
    int sz_hi = RS_MP_SOCK_BUF_HI;
    int sz_lo = RS_MP_SOCK_BUF_LO;
#ifdef _WIN32
    SOCKET s = (SOCKET)fd;
    if (reuse_addr) {
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, (int)sizeof(reuse));
    }
    if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&sz_hi, (int)sizeof(sz_hi)) != 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&sz_lo, (int)sizeof(sz_lo));
    }
    if (setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&sz_hi, (int)sizeof(sz_hi)) != 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&sz_lo, (int)sizeof(sz_lo));
    }
#else
    int s = (int)fd;
    if (reuse_addr) {
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, (socklen_t)sizeof(reuse));
    }
    if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, &sz_hi, (socklen_t)sizeof(sz_hi)) != 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, &sz_lo, (socklen_t)sizeof(sz_lo));
    }
    if (setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sz_hi, (socklen_t)sizeof(sz_hi)) != 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sz_lo, (socklen_t)sizeof(sz_lo));
    }
#endif
}

static intptr_t create_raw_udp_socket(void)
{
#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    return (s == INVALID_SOCKET) ? (intptr_t)-1 : (intptr_t)s;
#else
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    return (s < 0) ? (intptr_t)-1 : (intptr_t)s;
#endif
}

static bool fill_bind_addr(const char *bind_ip, uint16_t port, struct sockaddr_in *addr)
{
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
    if (!bind_ip || !bind_ip[0] || strcmp(bind_ip, "0.0.0.0") == 0) {
        addr->sin_addr.s_addr = htonl(INADDR_ANY);
        return true;
    }
    return resolve_ipv4(bind_ip, &addr->sin_addr);
}

static uint16_t query_bound_port(intptr_t fd)
{
    struct sockaddr_in bound;
    memset(&bound, 0, sizeof(bound));
#ifdef _WIN32
    int blen = (int)sizeof(bound);
    if (getsockname((SOCKET)fd, (struct sockaddr *)&bound, &blen) != 0) {
        return 0u;
    }
#else
    socklen_t blen = (socklen_t)sizeof(bound);
    if (getsockname((int)fd, (struct sockaddr *)&bound, &blen) != 0) {
        return 0u;
    }
#endif
    return ntohs(bound.sin_port);
}

intptr_t rs_mp_udp_open(const char *bind_ip, uint16_t port, uint16_t *bound_port_out)
{
    if (bound_port_out) {
        *bound_port_out = 0u;
    }
    if (g_net_refcount == 0 && !rs_mp_net_init()) {
        return (intptr_t)-1;
    }
    intptr_t fd = create_raw_udp_socket();
    if (fd < 0) {
        return (intptr_t)-1;
    }
    tune_udp_bufs(fd, port != 0u);
    if (!set_sock_nonblock(fd)) {
        rs_mp_udp_close(fd);
        return (intptr_t)-1;
    }
    struct sockaddr_in addr;
    if (!fill_bind_addr(bind_ip, port, &addr)) {
        rs_mp_udp_close(fd);
        return (intptr_t)-1;
    }
#ifdef _WIN32
    int brc = bind((SOCKET)fd, (const struct sockaddr *)&addr, (int)sizeof(addr));
#else
    int brc = bind((int)fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
#endif
    if (brc != 0) {
        rs_mp_udp_close(fd);
        return (intptr_t)-1;
    }
    if (bound_port_out) {
        *bound_port_out = query_bound_port(fd);
    }
    return fd;
}

void rs_mp_udp_close(intptr_t fd)
{
    if (fd < 0) {
        return;
    }
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close((int)fd);
#endif
}

int rs_mp_udp_send_to(intptr_t fd, const char *host, uint16_t port,
                      const uint8_t *data, size_t len)
{
    if (fd < 0 || !host || !data || len == 0u || len > 65507u) {
        return -1;
    }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    if (!resolve_ipv4(host, &dst.sin_addr)) {
        return -1;
    }
#ifdef _WIN32
    int sent = sendto((SOCKET)fd, (const char *)data, (int)len, 0,
                      (const struct sockaddr *)&dst, (int)sizeof(dst));
    if (sent == SOCKET_ERROR) {
        return (WSAGetLastError() == WSAEWOULDBLOCK) ? 0 : -1;
    }
    return sent;
#else
    ssize_t sent = sendto((int)fd, data, len, 0,
                          (const struct sockaddr *)&dst, (socklen_t)sizeof(dst));
    if (sent < 0) {
        return (errno == EWOULDBLOCK || errno == EAGAIN) ? 0 : -1;
    }
    return (int)sent;
#endif
}

static int classify_recv_err(void)
{
#ifdef _WIN32
    int err = WSAGetLastError();
    if (err == WSAEWOULDBLOCK || err == WSAECONNRESET) {
        return 0;
    }
    return -1;
#else
    if (errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR) {
        return 0;
    }
    return -1;
#endif
}

int rs_mp_udp_recv_from(intptr_t fd, uint8_t *buf, size_t cap,
                        char *peer_ip_out, size_t ip_cap, uint16_t *peer_port_out)
{
    if (peer_ip_out && ip_cap > 0u) {
        peer_ip_out[0] = '\0';
    }
    if (peer_port_out) {
        *peer_port_out = 0u;
    }
    if (fd < 0 || !buf || cap == 0u) {
        return -1;
    }
    struct sockaddr_in from;
    memset(&from, 0, sizeof(from));
#ifdef _WIN32
    int flen = (int)sizeof(from);
    int n = recvfrom((SOCKET)fd, (char *)buf, (int)cap, 0, (struct sockaddr *)&from, &flen);
    if (n == SOCKET_ERROR) {
        return classify_recv_err();
    }
#else
    socklen_t flen = (socklen_t)sizeof(from);
    ssize_t rn = recvfrom((int)fd, buf, cap, 0, (struct sockaddr *)&from, &flen);
    if (rn < 0) {
        return classify_recv_err();
    }
    int n = (int)rn;
#endif
    if (peer_ip_out && ip_cap > 0u) {
        (void)inet_ntop(AF_INET, &from.sin_addr, peer_ip_out, (socklen_t)ip_cap);
    }
    if (peer_port_out) {
        *peer_port_out = ntohs(from.sin_port);
    }
    return n;
}

double rs_mp_now_s(void)
{
#ifdef _WIN32
    static double inv_freq = 0.0;
    if (inv_freq == 0.0) {
        LARGE_INTEGER freq;
        if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) {
            inv_freq = 1.0 / (double)freq.QuadPart;
        }
    }
    LARGE_INTEGER ctr;
    (void)QueryPerformanceCounter(&ctr);
    return (double)ctr.QuadPart * inv_freq;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { // platform-ok: standalone redshift multiplayer clock
        return 0.0;
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
}

static int clamp_int(int v, int lo, int hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

uint8_t rs_mp_cell_for_pos(struct rs_vec3 pos)
{
    float half_span = 0.5f * (float)(RS_MP_CELL_GRID * RS_MP_CELL_SIZE_M);
    int cx = (int)floorf((pos.x + half_span) / (float)RS_MP_CELL_SIZE_M);
    int cz = (int)floorf((pos.z + half_span) / (float)RS_MP_CELL_SIZE_M);
    cx = clamp_int(cx, 0, RS_MP_CELL_GRID - 1);
    cz = clamp_int(cz, 0, RS_MP_CELL_GRID - 1);
    return (uint8_t)(cz * RS_MP_CELL_GRID + cx);
}

uint16_t rs_mp_pack_angle_u16(float rad)
{
    float wrapped = fmodf(rad + RS_MP_PI, RS_MP_TAU);
    if (wrapped < 0.0f) {
        wrapped += RS_MP_TAU;
    }
    float scaled = (wrapped / RS_MP_TAU) * 65536.0f;
    int32_t q = (int32_t)floorf(scaled + 0.5f);
    return (uint16_t)((uint32_t)q & 0xFFFFu);
}

float rs_mp_unpack_angle_u16(uint16_t v)
{
    return ((float)v * (RS_MP_TAU / 65536.0f)) - RS_MP_PI;
}

int16_t rs_mp_pack_signed_angle(float rad, float max_abs)
{
    if (max_abs <= 0.0f) {
        return 0;
    }
    float c = fminf(max_abs, fmaxf(-max_abs, rad));
    float scaled = (c / max_abs) * 32767.0f;
    int32_t q = (int32_t)floorf(scaled + (scaled >= 0.0f ? 0.5f : -0.5f));
    return (int16_t)clamp_int((int)q, -32767, 32767);
}

float rs_mp_unpack_signed_angle(int16_t v, float max_abs)
{
    return ((float)v / 32767.0f) * max_abs;
}

size_t rs_mp_encode_join_req(uint8_t *out, size_t cap, uint64_t token,
                             uint8_t team, uint8_t aircraft_kind, uint8_t flags,
                             const char *callsign)
{
    if (!write_pkt_hdr(out, cap, RS_MP_PKT_JOIN_REQ, RS_MP_JOIN_REQ_PAYLOAD)) {
        return 0u;
    }
    uint8_t *p = out + RS_MP_HDR_BYTES;
    zcl_write_u64_le(p + 0, token);
    p[8] = team;
    p[9] = aircraft_kind;
    p[10] = flags;
    p[11] = 0u;
    memset(p + 12, 0, RS_MP_CALLSIGN_CAP);
    if (callsign) {
        size_t n = strlen(callsign);
        if (n >= RS_MP_CALLSIGN_CAP) {
            n = RS_MP_CALLSIGN_CAP - 1u;
        }
        memcpy(p + 12, callsign, n);
    }
    return RS_MP_HDR_BYTES + RS_MP_JOIN_REQ_PAYLOAD;
}

bool rs_mp_decode_join_req(const uint8_t *in, size_t len, uint64_t *token_out,
                           uint8_t *team_out, uint8_t *aircraft_out, uint8_t *flags_out,
                           char callsign_out[RS_MP_CALLSIGN_CAP])
{
    size_t plen = 0u;
    if (!read_pkt_hdr(in, len, RS_MP_PKT_JOIN_REQ, &plen) || plen != RS_MP_JOIN_REQ_PAYLOAD) {
        return false;
    }
    const uint8_t *p = in + RS_MP_HDR_BYTES;
    if (token_out) {
        *token_out = zcl_read_u64_le(p + 0);
    }
    if (team_out) {
        *team_out = p[8];
    }
    if (aircraft_out) {
        *aircraft_out = p[9];
    }
    if (flags_out) {
        *flags_out = p[10];
    }
    if (callsign_out) {
        memcpy(callsign_out, p + 12, RS_MP_CALLSIGN_CAP);
        callsign_out[RS_MP_CALLSIGN_CAP - 1] = '\0';
    }
    return true;
}

size_t rs_mp_encode_join_ack(uint8_t *out, size_t cap, uint16_t slot, uint16_t gen,
                             uint32_t player_id, uint64_t token, uint8_t team,
                             uint32_t server_tick, uint8_t cell_id)
{
    if (!write_pkt_hdr(out, cap, RS_MP_PKT_JOIN_ACK, RS_MP_JOIN_ACK_PAYLOAD)) {
        return 0u;
    }
    uint8_t *p = out + RS_MP_HDR_BYTES;
    zcl_write_u16_le(p + 0, slot);
    zcl_write_u16_le(p + 2, gen);
    zcl_write_u32_le(p + 4, player_id);
    zcl_write_u64_le(p + 8, token);
    zcl_write_u32_le(p + 16, server_tick);
    p[20] = team;
    p[21] = cell_id;
    p[22] = 0u;
    p[23] = 0u;
    return RS_MP_HDR_BYTES + RS_MP_JOIN_ACK_PAYLOAD;
}

bool rs_mp_decode_join_ack(const uint8_t *in, size_t len, uint16_t *slot_out,
                           uint16_t *gen_out, uint32_t *player_id_out, uint64_t *token_out,
                           uint8_t *team_out, uint32_t *server_tick_out, uint8_t *cell_id_out)
{
    size_t plen = 0u;
    if (!read_pkt_hdr(in, len, RS_MP_PKT_JOIN_ACK, &plen) || plen != RS_MP_JOIN_ACK_PAYLOAD) {
        return false;
    }
    const uint8_t *p = in + RS_MP_HDR_BYTES;
    if (slot_out) {
        *slot_out = zcl_read_u16_le(p + 0);
    }
    if (gen_out) {
        *gen_out = zcl_read_u16_le(p + 2);
    }
    if (player_id_out) {
        *player_id_out = zcl_read_u32_le(p + 4);
    }
    if (token_out) {
        *token_out = zcl_read_u64_le(p + 8);
    }
    if (server_tick_out) {
        *server_tick_out = zcl_read_u32_le(p + 16);
    }
    if (team_out) {
        *team_out = p[20];
    }
    if (cell_id_out) {
        *cell_id_out = p[21];
    }
    return true;
}

size_t rs_mp_encode_input(uint8_t *out, size_t cap, uint16_t slot, uint64_t token,
                          const struct rs_mp_input_cmd *cmd)
{
    if (!cmd || !write_pkt_hdr(out, cap, RS_MP_PKT_INPUT, RS_MP_INPUT_PAYLOAD)) {
        return 0u;
    }
    uint8_t *p = out + RS_MP_HDR_BYTES;
    zcl_write_u16_le(p + 0, slot);
    zcl_write_u16_le(p + 2, 0u);
    zcl_write_u64_le(p + 4, token);
    zcl_write_u32_le(p + 12, cmd->seq);
    zcl_write_u32_le(p + 16, cmd->client_tick);
    zcl_write_u32_le(p + 20, cmd->ack_server_tick);
    write_i16_le(p + 24, cmd->roll_i16);
    write_i16_le(p + 26, cmd->pitch_i16);
    zcl_write_u16_le(p + 28, cmd->throttle_u16);
    p[30] = cmd->buttons;
    p[31] = cmd->drone_cmd;
    write_f32_le(p + 32, cmd->defend_x);
    write_f32_le(p + 36, cmd->defend_z);
    return RS_MP_HDR_BYTES + RS_MP_INPUT_PAYLOAD;
}

bool rs_mp_decode_input(const uint8_t *in, size_t len, uint16_t *slot_out,
                        uint64_t *token_out, struct rs_mp_input_cmd *cmd_out)
{
    size_t plen = 0u;
    if (!read_pkt_hdr(in, len, RS_MP_PKT_INPUT, &plen) || plen != RS_MP_INPUT_PAYLOAD) {
        return false;
    }
    const uint8_t *p = in + RS_MP_HDR_BYTES;
    if (slot_out) {
        *slot_out = zcl_read_u16_le(p + 0);
    }
    if (token_out) {
        *token_out = zcl_read_u64_le(p + 4);
    }
    if (cmd_out) {
        cmd_out->seq = zcl_read_u32_le(p + 12);
        cmd_out->client_tick = zcl_read_u32_le(p + 16);
        cmd_out->ack_server_tick = zcl_read_u32_le(p + 20);
        cmd_out->roll_i16 = read_i16_le(p + 24);
        cmd_out->pitch_i16 = read_i16_le(p + 26);
        cmd_out->throttle_u16 = zcl_read_u16_le(p + 28);
        cmd_out->buttons = p[30];
        cmd_out->drone_cmd = p[31];
        cmd_out->defend_x = read_f32_le(p + 32);
        cmd_out->defend_z = read_f32_le(p + 36);
    }
    return true;
}

static void pack_world_env_body(uint8_t *p, const struct rs_mp_world_env *env)
{
    struct rs_mp_world_env zero;
    if (!env) {
        memset(&zero, 0, sizeof(zero));
        env = &zero;
    }
    zcl_write_u32_le(p + 0, env->version);
    zcl_write_u32_le(p + 4, env->activate_tick);
    zcl_write_u32_le(p + 8, env->match_tick);
    zcl_write_u32_le(p + 12, env->match_duration_ticks);
    write_f32_le(p + 16, env->sun_warmth);
    write_f32_le(p + 20, env->haze_scale);
    write_f32_le(p + 24, env->cloud_density);
    write_f32_le(p + 28, env->bloom_scale);
    zcl_write_i32_le(p + 32, env->team_score[0]);
    zcl_write_i32_le(p + 36, env->team_score[1]);
    zcl_write_u16_le(p + 40, env->red_alive);
    zcl_write_u16_le(p + 42, env->blue_alive);
    zcl_write_u16_le(p + 44, env->active_players);
    zcl_write_u16_le(p + 46, env->active_drones);
    p[48] = env->match_over;
    p[49] = env->winning_team;
    p[50] = env->weather_preset;
    p[51] = env->pad;
}

static void unpack_world_env_body(const uint8_t *p, struct rs_mp_world_env *env)
{
    if (!env) {
        return;
    }
    env->version = zcl_read_u32_le(p + 0);
    env->activate_tick = zcl_read_u32_le(p + 4);
    env->match_tick = zcl_read_u32_le(p + 8);
    env->match_duration_ticks = zcl_read_u32_le(p + 12);
    env->sun_warmth = read_f32_le(p + 16);
    env->haze_scale = read_f32_le(p + 20);
    env->cloud_density = read_f32_le(p + 24);
    env->bloom_scale = read_f32_le(p + 28);
    env->team_score[0] = zcl_read_i32_le(p + 32);
    env->team_score[1] = zcl_read_i32_le(p + 36);
    env->red_alive = zcl_read_u16_le(p + 40);
    env->blue_alive = zcl_read_u16_le(p + 42);
    env->active_players = zcl_read_u16_le(p + 44);
    env->active_drones = zcl_read_u16_le(p + 46);
    env->match_over = p[48];
    env->winning_team = p[49];
    env->weather_preset = p[50];
    env->pad = p[51];
}

static void pack_wire_entity(uint8_t *p, const struct rs_mp_wire_entity *e)
{
    zcl_write_u16_le(p + 0, e->slot);
    zcl_write_u16_le(p + 2, e->generation);
    zcl_write_i32_le(p + 4, e->pos_dm[0]);
    zcl_write_i32_le(p + 8, e->pos_dm[1]);
    zcl_write_i32_le(p + 12, e->pos_dm[2]);
    write_i16_le(p + 16, e->vel_dmps[0]);
    write_i16_le(p + 18, e->vel_dmps[1]);
    write_i16_le(p + 20, e->vel_dmps[2]);
    zcl_write_u16_le(p + 22, e->yaw_u16);
    write_i16_le(p + 24, e->pitch_i16);
    write_i16_le(p + 26, e->roll_i16);
    p[28] = e->team_aircraft;
    p[29] = e->hp;
    p[30] = e->flags;
    p[31] = e->cell_id;
    zcl_write_u16_le(p + 32, e->score_lo);
}

static void unpack_wire_entity(const uint8_t *p, struct rs_mp_wire_entity *e)
{
    e->slot = zcl_read_u16_le(p + 0);
    e->generation = zcl_read_u16_le(p + 2);
    e->pos_dm[0] = zcl_read_i32_le(p + 4);
    e->pos_dm[1] = zcl_read_i32_le(p + 8);
    e->pos_dm[2] = zcl_read_i32_le(p + 12);
    e->vel_dmps[0] = read_i16_le(p + 16);
    e->vel_dmps[1] = read_i16_le(p + 18);
    e->vel_dmps[2] = read_i16_le(p + 20);
    e->yaw_u16 = zcl_read_u16_le(p + 22);
    e->pitch_i16 = read_i16_le(p + 24);
    e->roll_i16 = read_i16_le(p + 26);
    e->team_aircraft = p[28];
    e->hp = p[29];
    e->flags = p[30];
    e->cell_id = p[31];
    e->score_lo = zcl_read_u16_le(p + 32);
}

size_t rs_mp_encode_snapshot(uint8_t *out, size_t cap, uint32_t server_tick,
                             uint32_t ack_input_seq, uint8_t page_idx, uint8_t page_count,
                             const struct rs_mp_world_env *env,
                             const struct rs_mp_wire_entity *ents, size_t ent_count)
{
    if (ent_count > (size_t)RS_MP_MAX_SNAP_ENTS || (ent_count > 0u && !ents)) {
        return 0u;
    }
    size_t plen = RS_MP_SNAP_META_BYTES + RS_MP_ENV_BYTES + ent_count * RS_MP_WIRE_ENT_BYTES;
    if (!write_pkt_hdr(out, cap, RS_MP_PKT_SNAPSHOT, plen)) {
        return 0u;
    }
    uint8_t *p = out + RS_MP_HDR_BYTES;
    zcl_write_u32_le(p + 0, server_tick);
    zcl_write_u32_le(p + 4, ack_input_seq);
    p[8] = page_idx;
    p[9] = page_count;
    zcl_write_u16_le(p + 10, (uint16_t)ent_count);
    pack_world_env_body(p + RS_MP_SNAP_META_BYTES, env);
    uint8_t *ep = p + RS_MP_SNAP_META_BYTES + RS_MP_ENV_BYTES;
    for (size_t i = 0u; i < ent_count; ++i) {
        pack_wire_entity(ep + i * RS_MP_WIRE_ENT_BYTES, &ents[i]);
    }
    return RS_MP_HDR_BYTES + plen;
}

static void assign_snap_meta(const uint8_t *p, uint32_t *server_tick_out,
                             uint32_t *ack_input_seq_out, uint8_t *page_idx_out,
                             uint8_t *page_count_out)
{
    if (server_tick_out) {
        *server_tick_out = zcl_read_u32_le(p + 0);
    }
    if (ack_input_seq_out) {
        *ack_input_seq_out = zcl_read_u32_le(p + 4);
    }
    if (page_idx_out) {
        *page_idx_out = p[8];
    }
    if (page_count_out) {
        *page_count_out = p[9];
    }
}

bool rs_mp_decode_snapshot(const uint8_t *in, size_t len, uint32_t *server_tick_out,
                           uint32_t *ack_input_seq_out, uint8_t *page_idx_out,
                           uint8_t *page_count_out, struct rs_mp_world_env *env_out,
                           struct rs_mp_wire_entity *ents_out, size_t ents_cap,
                           size_t *ent_count_out)
{
    if (ent_count_out) {
        *ent_count_out = 0u;
    }
    size_t plen = 0u;
    size_t min_plen = RS_MP_SNAP_META_BYTES + RS_MP_ENV_BYTES;
    if (!read_pkt_hdr(in, len, RS_MP_PKT_SNAPSHOT, &plen) || plen < min_plen) {
        return false;
    }
    const uint8_t *p = in + RS_MP_HDR_BYTES;
    size_t count = (size_t)zcl_read_u16_le(p + 10);
    if (count > (size_t)RS_MP_MAX_SNAP_ENTS || count > ents_cap) {
        return false;
    }
    if (plen != min_plen + count * RS_MP_WIRE_ENT_BYTES) {
        return false;
    }
    if (count > 0u && !ents_out) {
        return false;
    }
    assign_snap_meta(p, server_tick_out, ack_input_seq_out, page_idx_out, page_count_out);
    unpack_world_env_body(p + RS_MP_SNAP_META_BYTES, env_out);
    const uint8_t *ep = p + min_plen;
    for (size_t i = 0u; i < count; ++i) {
        unpack_wire_entity(ep + i * RS_MP_WIRE_ENT_BYTES, &ents_out[i]);
    }
    if (ent_count_out) {
        *ent_count_out = count;
    }
    return true;
}

static void pack_wire_drone(uint8_t *p, const struct rs_mp_wire_drone *d)
{
    zcl_write_u16_le(p + 0, d->drone_idx);
    zcl_write_u16_le(p + 2, d->owner_slot);
    write_i16_le(p + 4, d->rel_dm[0]);
    write_i16_le(p + 6, d->rel_dm[1]);
    write_i16_le(p + 8, d->rel_dm[2]);
    zcl_write_u16_le(p + 10, d->yaw_u16);
    p[12] = d->team_cmd;
    p[13] = d->hp;
    zcl_write_u16_le(p + 14, d->pad);
}

static void unpack_wire_drone(const uint8_t *p, struct rs_mp_wire_drone *d)
{
    d->drone_idx = zcl_read_u16_le(p + 0);
    d->owner_slot = zcl_read_u16_le(p + 2);
    d->rel_dm[0] = read_i16_le(p + 4);
    d->rel_dm[1] = read_i16_le(p + 6);
    d->rel_dm[2] = read_i16_le(p + 8);
    d->yaw_u16 = zcl_read_u16_le(p + 10);
    d->team_cmd = p[12];
    d->hp = p[13];
    d->pad = zcl_read_u16_le(p + 14);
}

size_t rs_mp_encode_drone_batch(uint8_t *out, size_t cap, uint32_t server_tick,
                                const struct rs_mp_wire_drone *drones, size_t count)
{
    if (count > (size_t)RS_MP_MAX_BATCH_DRONES || (count > 0u && !drones)) {
        return 0u;
    }
    size_t plen = RS_MP_DRONE_META_BYTES + count * RS_MP_WIRE_DRONE_BYTES;
    if (!write_pkt_hdr(out, cap, RS_MP_PKT_DRONE_BATCH, plen)) {
        return 0u;
    }
    uint8_t *p = out + RS_MP_HDR_BYTES;
    zcl_write_u32_le(p + 0, server_tick);
    zcl_write_u16_le(p + 4, (uint16_t)count);
    zcl_write_u16_le(p + 6, 0u);
    uint8_t *dp = p + RS_MP_DRONE_META_BYTES;
    for (size_t i = 0u; i < count; ++i) {
        pack_wire_drone(dp + i * RS_MP_WIRE_DRONE_BYTES, &drones[i]);
    }
    return RS_MP_HDR_BYTES + plen;
}

bool rs_mp_decode_drone_batch(const uint8_t *in, size_t len, uint32_t *server_tick_out,
                              struct rs_mp_wire_drone *drones_out, size_t cap,
                              size_t *count_out)
{
    if (count_out) {
        *count_out = 0u;
    }
    size_t plen = 0u;
    if (!read_pkt_hdr(in, len, RS_MP_PKT_DRONE_BATCH, &plen) || plen < RS_MP_DRONE_META_BYTES) {
        return false;
    }
    const uint8_t *p = in + RS_MP_HDR_BYTES;
    size_t count = (size_t)zcl_read_u16_le(p + 4);
    if (count > (size_t)RS_MP_MAX_BATCH_DRONES || count > cap) {
        return false;
    }
    if (plen != RS_MP_DRONE_META_BYTES + count * RS_MP_WIRE_DRONE_BYTES) {
        return false;
    }
    if (count > 0u && !drones_out) {
        return false;
    }
    if (server_tick_out) {
        *server_tick_out = zcl_read_u32_le(p + 0);
    }
    const uint8_t *dp = p + RS_MP_DRONE_META_BYTES;
    for (size_t i = 0u; i < count; ++i) {
        unpack_wire_drone(dp + i * RS_MP_WIRE_DRONE_BYTES, &drones_out[i]);
    }
    if (count_out) {
        *count_out = count;
    }
    return true;
}

size_t rs_mp_encode_event(uint8_t *out, size_t cap, const struct rs_mp_kill_event *ev)
{
    if (!ev || !write_pkt_hdr(out, cap, RS_MP_PKT_EVENT, RS_MP_EVENT_PAYLOAD)) {
        return 0u;
    }
    uint8_t *p = out + RS_MP_HDR_BYTES;
    zcl_write_u32_le(p + 0, ev->seq);
    zcl_write_u32_le(p + 4, ev->server_tick);
    zcl_write_u16_le(p + 8, ev->killer_slot);
    zcl_write_u16_le(p + 10, ev->victim_slot);
    p[12] = ev->killer_team;
    p[13] = ev->victim_team;
    p[14] = ev->kind;
    p[15] = 0u;
    write_f32_le(p + 16, ev->age_s);
    memset(p + 20, 0, sizeof(ev->text));
    size_t n = strlen(ev->text);
    if (n >= sizeof(ev->text)) {
        n = sizeof(ev->text) - 1u;
    }
    memcpy(p + 20, ev->text, n);
    return RS_MP_HDR_BYTES + RS_MP_EVENT_PAYLOAD;
}

bool rs_mp_decode_event(const uint8_t *in, size_t len, struct rs_mp_kill_event *ev_out)
{
    size_t plen = 0u;
    if (!read_pkt_hdr(in, len, RS_MP_PKT_EVENT, &plen) || plen != RS_MP_EVENT_PAYLOAD) {
        return false;
    }
    if (!ev_out) {
        return true;
    }
    const uint8_t *p = in + RS_MP_HDR_BYTES;
    ev_out->seq = zcl_read_u32_le(p + 0);
    ev_out->server_tick = zcl_read_u32_le(p + 4);
    ev_out->killer_slot = zcl_read_u16_le(p + 8);
    ev_out->victim_slot = zcl_read_u16_le(p + 10);
    ev_out->killer_team = p[12];
    ev_out->victim_team = p[13];
    ev_out->kind = p[14];
    ev_out->age_s = read_f32_le(p + 16);
    memcpy(ev_out->text, p + 20, sizeof(ev_out->text));
    ev_out->text[sizeof(ev_out->text) - 1u] = '\0';
    return true;
}

size_t rs_mp_encode_world_env(uint8_t *out, size_t cap, const struct rs_mp_world_env *env)
{
    if (!env || !write_pkt_hdr(out, cap, RS_MP_PKT_WORLD_ENV, RS_MP_ENV_BYTES)) {
        return 0u;
    }
    pack_world_env_body(out + RS_MP_HDR_BYTES, env);
    return RS_MP_HDR_BYTES + RS_MP_ENV_BYTES;
}

bool rs_mp_decode_world_env(const uint8_t *in, size_t len, struct rs_mp_world_env *env_out)
{
    size_t plen = 0u;
    if (!read_pkt_hdr(in, len, RS_MP_PKT_WORLD_ENV, &plen) || plen != RS_MP_ENV_BYTES) {
        return false;
    }
    unpack_world_env_body(in + RS_MP_HDR_BYTES, env_out);
    return true;
}
