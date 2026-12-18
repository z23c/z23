/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/world_scene_part.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"
#include <float.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <io.h>
#include <fcntl.h>
typedef SOCKET scene_socket;
typedef int scene_socklen;
#define SCENE_INVALID INVALID_SOCKET
#else
#include <fcntl.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
typedef int scene_socket;
typedef socklen_t scene_socklen;
#define SCENE_INVALID (-1)
#endif

static_assert(sizeof(float) == 4 && FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128);
static const uint8_t domain[] = "z23.skycombat.world_scene.v1";
enum {
    SIG = ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE,
    HEADER = 12, RECORD = 64, TRAILER = 32 + SIG
};
static_assert(HEADER + RECORD * SKY_WORLD_SCENE_MAX_PROPS + TRAILER <= SKY_WORLD_PACKET);

static bool in_range(float value, float low, float high)
{
    return value >= low && value <= high;
}

static bool valid_prop(const struct sky_world_prop *p)
{
    if (p->kind < SKY_PROP_CLOUD || p->kind > SKY_PROP_MONOLITH || !p->id)
        return false;
    for (unsigned i = 0; i < 3; ++i) {
        if (!in_range(p->pos[i], -1000000, 1000000) ||
            !in_range(p->scale[i], 0.001f, 10000) ||
            !in_range(p->vel[i], -10000, 10000) ||
            !in_range(p->rgb[i], 0, 1))
            return false;
    }
    return in_range(p->alpha, 0, 1) && in_range(p->glow, 0, 16);
}

static bool valid_scene(const struct sky_world_scene *s)
{
    if (!s->revision || s->count > SKY_WORLD_SCENE_MAX_PROPS)
        return false;
    for (unsigned i = 0; i < s->count; ++i) {
        if (!valid_prop(&s->props[i]))
            return false;
        for (unsigned j = 0; j < i; ++j)
            if (s->props[i].id == s->props[j].id)
                return false;
    }
    return true;
}

static void write_prop(uint8_t *dst, const struct sky_world_prop *p)
{
    zcl_write_u32_le(dst, p->kind);
    zcl_write_u32_le(dst + 4, p->id);
    const float *groups[] = {p->pos, p->scale, p->vel, p->rgb, &p->alpha, &p->glow};
    dst += 8;
    for (unsigned i = 0; i < 6; ++i) {
        for (unsigned j = 0; j < (i < 4 ? 3u : 1u); ++j) {
            float v = groups[i][j];
            uint32_t bits;
            memcpy(&bits, &v, 4);
            zcl_write_u32_le(dst, v == 0 ? 0 : bits);
            dst += 4;
        }
    }
}

static bool read_prop(struct sky_world_prop *p, const uint8_t *src)
{
    p->kind = zcl_read_u32_le(src);
    p->id = zcl_read_u32_le(src + 4);
    float *groups[] = {p->pos, p->scale, p->vel, p->rgb, &p->alpha, &p->glow};
    src += 8;
    for (unsigned i = 0; i < 6; ++i) {
        for (unsigned j = 0; j < (i < 4 ? 3u : 1u); ++j) {
            uint32_t bits = zcl_read_u32_le(src);
            if (bits == 0x80000000u || (bits & 0x7f800000u) == 0x7f800000u)
                return false;
            memcpy(&groups[i][j], &bits, 4);
            src += 4;
        }
    }
    return true;
}

size_t sky_world_scene_encode(const struct sky_world_scene *s, const uint8_t secret[64],
                              uint8_t *out, size_t cap)
{
    if (!s || !secret || !out || !valid_scene(s))
        return 0;
    size_t n = HEADER + RECORD * s->count;
    if (cap < n + TRAILER)
        return 0;
    zcl_write_u64_le(out, s->revision);
    zcl_write_u32_le(out + 8, s->count);
    for (unsigned i = 0; i < s->count; ++i)
        write_prop(out + HEADER + RECORD * i, &s->props[i]);
    zcl_sha3_256(out, n, out + n);
    if (zcl_slhdsa_sign_deterministic(ZCL_SLHDSA_SHAKE_128S, secret, 64, out + n, 32, domain,
                                      sizeof(domain) - 1, out + n + 32, SIG) != ZCL_SLHDSA_OK)
        return 0;
    return n + TRAILER;
}

bool sky_world_scene_decode(struct sky_world_scene *out, const uint8_t *wire, size_t len)
{
    if (!out || !wire || len < HEADER + TRAILER)
        return false;
    struct sky_world_scene s = {.revision = zcl_read_u64_le(wire),
                                .count = zcl_read_u32_le(wire + 8)};
    if (s.count > SKY_WORLD_SCENE_MAX_PROPS || len != HEADER + RECORD * s.count + TRAILER)
        return false;
    uint8_t root[32];
    zcl_sha3_256(wire, len - TRAILER, root);
    if (memcmp(root, wire + len - TRAILER, 32))
        return false;
    for (unsigned i = 0; i < s.count; ++i)
        if (!read_prop(&s.props[i], wire + HEADER + RECORD * i))
            return false;
    if (!valid_scene(&s))
        return false;
    *out = s;
    return true;
}

bool sky_world_scene_slot_init(struct sky_world_scene_slot *slot, const uint8_t author[32])
{
    if (!slot || !author)
        return false;
    memset(slot, 0, sizeof(*slot));
    atomic_init(&slot->active, 0);
    memcpy(slot->author, author, 32);
    return true;
}

const struct sky_world_scene *sky_world_scene_active(const struct sky_world_scene_slot *slot)
{
    return &slot->pages[atomic_load(&slot->active)];
}

static unsigned spare_page(const struct sky_world_scene_slot *slot)
{
    unsigned used = 1u << atomic_load(&slot->active);
    for (unsigned i = 0; i < slot->depth; ++i)
        used |= 1u << slot->history[(slot->head + i) % SKY_WORLD_HISTORY];
    unsigned page = 0;
    while (used & (1u << page))
        ++page;
    return page;
}

bool sky_world_scene_slot_apply_signed(struct sky_world_scene_slot *slot,
                                       const uint8_t *wire, size_t len)
{
    struct sky_world_scene next;
    if (!slot || !sky_world_scene_decode(&next, wire, len) || next.revision <= slot->highest)
        return false;
    const uint8_t *root = wire + len - TRAILER;
    if (zcl_slhdsa_verify(ZCL_SLHDSA_SHAKE_128S, slot->author, 32, root, 32, domain, sizeof(domain) - 1,
                          root + 32, SIG) != ZCL_SLHDSA_OK)
        return false;
    unsigned page = spare_page(slot);
    slot->pages[page] = next;
    slot->head = (slot->head + SKY_WORLD_HISTORY - 1) % SKY_WORLD_HISTORY;
    slot->history[slot->head] = atomic_load(&slot->active);
    if (slot->depth < SKY_WORLD_HISTORY)
        ++slot->depth;
    slot->highest = next.revision;
    atomic_store(&slot->active, page);
    return true;
}

bool sky_world_scene_slot_rollback(struct sky_world_scene_slot *slot)
{
    if (!slot || !slot->depth)
        return false;
    unsigned page = slot->history[slot->head];
    slot->head = (slot->head + 1) % SKY_WORLD_HISTORY;
    --slot->depth;
    atomic_store(&slot->active, page);
    return true;
}

void sky_world_scene_step_drift(struct sky_world_scene_slot *slot, float dt)
{
    if (!slot || !(dt > 0 && dt <= 1))
        return;
    unsigned page = spare_page(slot);
    struct sky_world_scene *s = &slot->pages[page];
    *s = *sky_world_scene_active(slot);
    for (unsigned i = 0; i < s->count; ++i) {
        struct sky_world_prop *p = &s->props[i];
        for (unsigned j = 0; j < 3; ++j) {
            float v = p->pos[j] + dt * p->vel[j];
            p->pos[j] = v < -1000000 ? -1000000 : v > 1000000 ? 1000000 : v;
        }
    }
    atomic_store(&slot->active, page);
}

void sky_world_live_rx_close(struct sky_world_live_rx *rx)
{
    if (!rx || !rx->port)
        return;
#ifdef _WIN32
    closesocket((SOCKET)rx->fd);
    WSACleanup();
#else
    close((int)rx->fd);
#endif
    *rx = (struct sky_world_live_rx){0};
}

static bool nonblocking(scene_socket fd)
{
#ifdef _WIN32
    u_long on = 1;
    return ioctlsocket(fd, FIONBIO, &on) == 0;
#else
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

bool sky_world_live_rx_open(struct sky_world_live_rx *rx, uint16_t port)
{
    if (!rx)
        return false;
    *rx = (struct sky_world_live_rx){0};
#ifdef _WIN32
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data))
        return false;
#endif
    scene_socket fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    scene_socklen len = sizeof(addr);
    if (fd == SCENE_INVALID || !nonblocking(fd) ||
        bind(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
        getsockname(fd, (struct sockaddr *)&addr, &len)) {
#ifdef _WIN32
        if (fd != SCENE_INVALID)
            closesocket(fd);
        WSACleanup();
#else
        if (fd != SCENE_INVALID)
            close(fd);
#endif
        return false;
    }
    rx->fd = (uintptr_t)fd;
    rx->port = ntohs(addr.sin_port);
    return true;
}

bool sky_world_live_rx_poll(struct sky_world_live_rx *rx, struct sky_world_scene_slot *slot)
{
    if (!rx || !rx->port || !slot)
        return false;
    uint8_t buf[SKY_WORLD_PACKET + 1];
    int n = (int)recvfrom((scene_socket)rx->fd, (char *)buf, sizeof(buf), 0, NULL, NULL);
    return n > 0 && n <= SKY_WORLD_PACKET &&
           sky_world_scene_slot_apply_signed(slot, buf, (size_t)n);
}

bool sky_world_file_read(struct sky_world_file_rx *rx, const char *path)
{
    if (!rx || !path || atomic_load(&rx->ready))
        return false;
#ifdef _WIN32
    int fd = _open(path, _O_BINARY | _O_RDONLY);
#else
    int fd = open(path, O_RDONLY | O_NONBLOCK);
#endif
    if (fd < 0)
        return false;
    size_t n = 0;
    int got = 0;
    while (n < sizeof(rx->bytes)) {
#ifdef _WIN32
        got = _read(fd, rx->bytes + n, (unsigned)(sizeof(rx->bytes) - n));
#else
        got = (int)read(fd, rx->bytes + n, sizeof(rx->bytes) - n);
#endif
        if (got <= 0)
            break;
        n += (size_t)got;
    }
#ifdef _WIN32
    _close(fd);
#else
    close(fd);
#endif
    if (got || !n || n > SKY_WORLD_PACKET)
        return false;
    atomic_store(&rx->ready, n);
    return true;
}

bool sky_world_file_poll(struct sky_world_file_rx *rx, struct sky_world_scene_slot *slot)
{
    size_t n = rx ? atomic_load(&rx->ready) : 0;
    if (!n || !slot)
        return false;
    bool applied = sky_world_scene_slot_apply_signed(slot, rx->bytes, n);
    atomic_store(&rx->ready, 0);
    return applied;
}
