/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * One gamelink session: its subkeys, its socket, its sequence numbers, its
 * replay window and its byte cap.
 *
 * The three properties this file is responsible for:
 *
 *   NONCE UNIQUENESS. The AEAD nonce is the 64-bit sequence number and each
 *   direction has its own key, so a nonce is used once. At the top of the
 *   space the session REFUSES to send rather than wrapping — a reused
 *   ChaCha20-Poly1305 nonce loses confidentiality and the Poly1305 key, so
 *   "stop working" is the only honest behaviour there is.
 *
 *   REPLAY. A bounded window (GAMELINK_REPLAY_WINDOW sequences below the
 *   highest accepted) drops old and duplicate datagrams. The check runs
 *   BEFORE decryption, so a replay costs no cipher work; the window only
 *   ADVANCES after a datagram authenticates, so a forged header carrying a
 *   huge sequence number cannot push the window past live traffic.
 *
 *   BYTE CAPS. A token bucket enforces the design note's pacing cap
 *   numerically. The blockchain never contends with this transport because
 *   they share no socket and no code, but a game loop that runs away should
 *   still hit a number rather than a neighbour's uplink.
 *
 * The socket seam follows core/modules/net/src/nat.c: platform/socket_compat.h
 * for the type, the lifecycle and the address helpers, with the two datagram
 * calls wrapped locally because the seam does not name them.
 */

#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "gamelink_internal.h"
#include "gamelink/gamelink_recovery.h"

#include "base/cleanse.h"
#include "crypto/hkdf_sha3.h"
#include "platform/socket_compat.h"
#include "net/netbase.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

/* The label is the domain separation. Every other consumer of the same
 * session material derives under a different one, so no key derived here can
 * be used anywhere else and no key derived elsewhere opens a datagram. */
#define GAMELINK_KDF_LABEL "z23/gamelink/v1/datagram"
#define GAMELINK_V2_KDF_LABEL "z23/gamelink/v2/datagram"
#define GAMELINK_KDF_INFO "keys+session-id"
#define GAMELINK_OKM_BYTES 72u
#define GAMELINK_V2_EPOCH_GUARD_INFO "epoch-guard-session-id"
#define GAMELINK_V2_EPOCH_GUARD_CAPACITY 2048u
#define GAMELINK_V2_EPOCH_GUARD_BUCKETS (2u * GAMELINK_V2_EPOCH_GUARD_CAPACITY)
static_assert(GAMELINK_V2_EPOCH_GUARD_CAPACITY <= UINT16_MAX);
static_assert((GAMELINK_V2_EPOCH_GUARD_BUCKETS &
               (GAMELINK_V2_EPOCH_GUARD_BUCKETS - 1u)) == 0);

/* One drain of the socket reads at most this many datagrams. A caller's game
 * loop must come back for the rest rather than be held inside one poll by a
 * peer that sends faster than the loop runs. */
#define GAMELINK_POLL_BUDGET 256u
static_assert(GAMELINK_IO_BATCH <= ZCL_SOCKET_BATCH_MAX);

const char *gamelink_status_label(enum gamelink_status status)
{
    switch (status) {
    case GAMELINK_OK: return "ok";
    case GAMELINK_ARGUMENT: return "argument";
    case GAMELINK_ADDRESS: return "address";
    case GAMELINK_SOCKET: return "socket";
    case GAMELINK_CLOSED: return "closed";
    case GAMELINK_TOO_LARGE: return "payload_too_large";
    case GAMELINK_RATE: return "byte_cap";
    case GAMELINK_NONCE_EXHAUSTED: return "nonce_exhausted";
    case GAMELINK_SEND_FAILED: return "send_failed";
    case GAMELINK_POLICY_REFUSED: return "policy_refused";
    case GAMELINK_EPOCH_REUSED: return "epoch_reused";
    case GAMELINK_EPOCH_GUARD_UNAVAILABLE: return "epoch_guard_unavailable";
    }
    return "unknown";
}

/* ── key derivation ──────────────────────────────────────────────────── */

static bool gamelink_derive(const uint8_t *salt, size_t salt_len,
                            const uint8_t *material, size_t material_len,
                            bool initiator, uint8_t tx_key[32],
                            uint8_t rx_key[32], uint64_t *session_id)
{
    if (!material || material_len < 32 || !tx_key || !rx_key || !session_id)
        return false;
    uint8_t okm[GAMELINK_OKM_BYTES];
    if (!hkdf_sha3_256(salt, salt_len, material, material_len,
                       (const uint8_t *)GAMELINK_KDF_INFO,
                       sizeof GAMELINK_KDF_INFO - 1, okm, sizeof okm))
        return false;
    /* okm[0..32) seals initiator->responder, okm[32..64) the other way, and
     * okm[64..72) names the session. Both ends compute both keys and pick by
     * role, so neither end has to be told which key is which. */
    memcpy(tx_key, initiator ? okm : okm + 32, 32);
    memcpy(rx_key, initiator ? okm + 32 : okm, 32);
    uint64_t id = 0;
    for (size_t i = 0; i < 8; i++)
        id = (id << 8) | okm[64 + i];
    *session_id = id;
    memory_cleanse(okm, sizeof okm);
    return true;
}

bool gamelink_derive_keys(const uint8_t *material, size_t material_len,
                          bool initiator, uint8_t tx_key[32],
                          uint8_t rx_key[32], uint64_t *session_id)
{
    return gamelink_derive((const uint8_t *)GAMELINK_KDF_LABEL,
                           sizeof GAMELINK_KDF_LABEL - 1, material, material_len,
                           initiator, tx_key, rx_key, session_id);
}

/* ── clock ───────────────────────────────────────────────────────────── */

int64_t gamelink_now_ns(const struct gamelink *link)
{
    if (link && link->clock && link->clock->now_monotonic_ns)
        return link->clock->now_monotonic_ns(link->clock->self);
    return clock_now_monotonic_ns();
}

/* ── the socket seam ─────────────────────────────────────────────────── */

static int gamelink_sendto(intptr_t sock, const void *data, size_t size,
                           const struct sockaddr *address, size_t address_size)
{
#if defined(_WIN32)
    if (size > INT32_MAX || address_size > INT32_MAX)
        return -1;
    return sendto((platform_socket_t)sock, (const char *)data, (int)size, 0,
                  address, (int)address_size);
#else
    return (int)sendto((platform_socket_t)sock, data, size, 0, address,
                       (socklen_t)address_size);
#endif
}

/* "ip:port", IPv4 only. Loopback and the fleet's own clearnet endpoints are
 * what this carries; an unparseable string is refused by name rather than
 * silently becoming a wildcard bind. */
static bool gamelink_parse_endpoint(const char *text, uint8_t out_addr[4],
                                    uint16_t *out_port)
{
    if (!text || !out_addr || !out_port)
        return false;
    const char *colon = strrchr(text, ':');
    if (!colon || colon == text || (size_t)(colon - text) >= 46u)
        return false;
    char host[46];
    memcpy(host, text, (size_t)(colon - text));
    host[colon - text] = 0;
    struct in_addr parsed;
    if (platform_socket_parse_address(AF_INET, host, &parsed) != 1)
        return false;
    unsigned long port = 0;
    const char *p = colon + 1;
    if (!*p)
        return false;
    for (; *p; p++) {
        if (*p < '0' || *p > '9' || port > 65535u)
            return false;
        port = port * 10u + (unsigned long)(*p - '0');
    }
    if (port > 65535u)
        return false;
    memcpy(out_addr, &parsed.s_addr, 4);
    *out_port = (uint16_t)port;
    return true;
}

static void gamelink_fill_sockaddr(const uint8_t addr[4], uint16_t port,
                                   struct sockaddr_in *out)
{
    memset(out, 0, sizeof *out);
    out->sin_family = AF_INET;
    out->sin_port = htons(port);
    memcpy(&out->sin_addr.s_addr, addr, 4);
}

static bool udp_message_too_large(int error)
{
#ifdef _WIN32
    return error == WSAEMSGSIZE;
#else
    return error == EMSGSIZE;
#endif
}

static int udp_send_one(void *ctx, const uint8_t addr[4], uint16_t port,
                        const void *data, size_t size)
{
    struct sockaddr_in peer;
    gamelink_fill_sockaddr(addr, port, &peer);
    int sent = gamelink_sendto(*(const intptr_t *)ctx, data, size,
                              (const struct sockaddr *)&peer, sizeof peer);
    return sent < 0 && udp_message_too_large(platform_socket_last_error())
        ? GAMELINK_NET_EMSGSIZE : sent;
}

static struct gamelink_batch_result udp_send_many(void *ctx, const uint8_t addr[4],
    uint16_t port, const struct gamelink_payload *datagrams, size_t count)
{
    if (count > GAMELINK_IO_BATCH)
        return (struct gamelink_batch_result){0};
    struct sockaddr_in peer;
    gamelink_fill_sockaddr(addr, port, &peer);
    zcl_iovec_ro iov[GAMELINK_IO_BATCH];
    zcl_socket_send_datagram msgs[GAMELINK_IO_BATCH];
    for (size_t i = 0; i < count; ++i) {
        iov[i] = (zcl_iovec_ro){datagrams[i].data, datagrams[i].len};
        msgs[i] = (zcl_socket_send_datagram){.iov = &iov[i], .iov_count = 1};
        memcpy(&msgs[i].endpoint.address, &peer, sizeof peer);
        msgs[i].endpoint.len = sizeof peer;
    }
    platform_socket_t socket = (platform_socket_t)*(const intptr_t *)ctx;
    zcl_sock_io_result result = zcl_sock_sendmmsg(socket, msgs, count);
    if (result.status == ZCL_SOCK_SHORT_BATCH && result.native_error == 0 &&
        result.count > 0 && result.count < count) {
        /* Linux loses errno after a successful prefix. Try the first unsent
         * datagram once, using the same sealed bytes and packet number. */
        zcl_sock_io_result next = zcl_sock_sendmmsg(socket, &msgs[result.count], 1);
        result.count += next.count;
        result.native_error = next.native_error;
    }
    return (struct gamelink_batch_result){
        .count = result.count, .too_large = udp_message_too_large(result.native_error),
    };
}

static size_t udp_recv_many(void *ctx, struct gamelink_rx_datagram *datagrams,
                            size_t count)
{
    if (count > GAMELINK_IO_BATCH)
        return 0;
    zcl_iovec_rw iov[GAMELINK_IO_BATCH];
    zcl_socket_recv_datagram msgs[GAMELINK_IO_BATCH];
    for (size_t i = 0; i < count; ++i) {
        iov[i] = (zcl_iovec_rw){datagrams[i].data, sizeof datagrams[i].data};
        msgs[i] = (zcl_socket_recv_datagram){.iov = &iov[i], .iov_count = 1};
    }
    zcl_sock_io_result result = zcl_sock_recvmmsg(
        (platform_socket_t)*(const intptr_t *)ctx, msgs, count);
    for (size_t i = 0; i < result.count; ++i) {
        struct gamelink_rx_datagram *d = &datagrams[i];
        struct sockaddr_in from;
        memcpy(&from, &msgs[i].endpoint.address, sizeof from);
        d->malformed = msgs[i].result.status != ZCL_SOCK_OK ||
            msgs[i].endpoint.len != sizeof from || from.sin_family != AF_INET;
        d->len = msgs[i].result.bytes;
        d->port = ntohs(from.sin_port);
        memcpy(d->addr, &from.sin_addr.s_addr, sizeof d->addr);
    }
    return result.count;
}

static int udp_recv_one(void *ctx, void *data, size_t cap, uint8_t addr[4],
                        uint16_t *port)
{
    struct gamelink_rx_datagram d;
    if (!udp_recv_many(ctx, &d, 1) || d.malformed || d.len > cap)
        return 0;
    memcpy(data, d.data, d.len);
    memcpy(addr, d.addr, sizeof d.addr);
    *port = d.port;
    return (int)d.len;
}

static const struct gamelink_batch_ops udp_batch_ops = {
    .send = udp_send_many, .recv = udp_recv_many,
};

struct gamelink_ops gamelink_udp_ops(intptr_t *socket)
{
    if (!socket)
        return (struct gamelink_ops){0};
    return (struct gamelink_ops){
        .send = udp_send_one, .recv = udp_recv_one, .ctx = socket, .batch = &udp_batch_ops,
    };
}

/* One datagram out, through the seam when the session has one. */
static int gamelink_xmit(struct gamelink *link, const void *data,
                         size_t size)
{
    if (netbase_onlynet_onion())
        return -1;
    if (link->ops.send)
        return link->ops.send(link->ops.ctx, link->peer_addr, link->peer_port,
                              data, size);
    return udp_send_one(&link->socket, link->peer_addr, link->peer_port,
                        data, size);
}

/* One datagram in, with its source as a sockaddr_in. */
static int gamelink_recv_one(const struct gamelink *link, void *data,
                             size_t size, struct sockaddr_in *from)
{
    uint8_t addr[4];
    uint16_t port = 0;
    int amount = link->ops.recv(link->ops.ctx, data, size, addr, &port);
    if (amount > 0 && (size_t)amount > size)
        amount = 0; /* a seam may not report more than the buffer holds */
    if (amount > 0)
        gamelink_fill_sockaddr(addr, port, from);
    return amount;
}

static bool gamelink_is_live(const struct gamelink *link)
{
    return link->open && (link->socket >= 0 || link->ops.send);
}

static bool gamelink_bind_socket(struct gamelink *link, const char *local_bind)
{
    uint8_t bind_addr[4];
    uint16_t bind_port = 0;
    if (!gamelink_parse_endpoint(local_bind, bind_addr, &bind_port))
        return false;
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
    if (sock == PLATFORM_SOCKET_INVALID)
        return false;
    struct sockaddr_in local;
    gamelink_fill_sockaddr(bind_addr, bind_port, &local);
    if (platform_socket_bind(sock, (const struct sockaddr *)&local,
                             sizeof local) != 0) {
        (void)platform_socket_close(sock);
        return false;
    }
    /* Read the port back: a caller that bound port 0 has to be able to tell
     * the peer where to answer, and a test cannot use a fixed port. */
    struct sockaddr_in bound;
    size_t bound_size = sizeof bound;
    memset(&bound, 0, sizeof bound);
    if (platform_socket_local_address(sock, (struct sockaddr *)&bound,
                                      &bound_size) == 0)
        link->local_port = ntohs(bound.sin_port);
    link->socket = (intptr_t)sock;
    return true;
}

/* ── open / close ────────────────────────────────────────────────────── */

/* The wire session ID changes with the epoch. Use a separately derived,
 * epoch-independent public ID to track the high water mark for each role.
 * Keep entries after close and refuse new entries when full. device_pairing
 * owns durable epoch monotonicity across process boundaries. */
struct gamelink_epoch_entry {
    uint8_t session_id[8];
    uint64_t highest_used_epoch;
};

struct gamelink_epoch_bucket {
    uint16_t entry_number; /* One-based, with zero for an empty bucket. */
    bool initiator;
};

static pthread_mutex_t gamelink_epoch_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct gamelink_epoch_entry gamelink_epoch_entries[GAMELINK_V2_EPOCH_GUARD_CAPACITY];
static struct gamelink_epoch_bucket gamelink_epoch_index[GAMELINK_V2_EPOCH_GUARD_BUCKETS];
static size_t gamelink_epoch_count;

static enum gamelink_status gamelink_reserve_epoch(
    const uint8_t *material, size_t material_len, uint64_t epoch, bool initiator)
{
    struct gamelink_epoch_entry entry = {
        .highest_used_epoch = epoch,
    };
    if (!hkdf_sha3_256((const uint8_t *)GAMELINK_V2_KDF_LABEL,
                      sizeof GAMELINK_V2_KDF_LABEL - 1, material, material_len,
                      (const uint8_t *)GAMELINK_V2_EPOCH_GUARD_INFO,
                      sizeof GAMELINK_V2_EPOCH_GUARD_INFO - 1,
                      entry.session_id, sizeof entry.session_id))
        return GAMELINK_EPOCH_GUARD_UNAVAILABLE;
    if (pthread_mutex_lock(&gamelink_epoch_mutex) != 0)
        return GAMELINK_EPOCH_GUARD_UNAVAILABLE;

    enum gamelink_status status = GAMELINK_EPOCH_GUARD_UNAVAILABLE;
    /* HKDF already distributes IDs uniformly. With at most half the
     * buckets occupied and no deletions, a probe always reaches an empty
     * bucket unless it finds the exact ID and role first. */
    const size_t mask = GAMELINK_V2_EPOCH_GUARD_BUCKETS - 1u;
    size_t hash = ((size_t)entry.session_id[0] << 8) | entry.session_id[1];
    if (initiator)
        hash ^= GAMELINK_V2_EPOCH_GUARD_CAPACITY;
    for (size_t i = hash & mask;; i = (i + 1u) & mask) {
        struct gamelink_epoch_bucket *bucket = &gamelink_epoch_index[i];
        if (bucket->entry_number == 0) {
            if (gamelink_epoch_count < GAMELINK_V2_EPOCH_GUARD_CAPACITY) {
                gamelink_epoch_entries[gamelink_epoch_count++] = entry;
                bucket->entry_number = (uint16_t)gamelink_epoch_count;
                bucket->initiator = initiator;
                status = GAMELINK_OK;
            }
            break;
        }
        struct gamelink_epoch_entry *used =
            &gamelink_epoch_entries[bucket->entry_number - 1u];
        if (bucket->initiator != initiator ||
            memcmp(used->session_id, entry.session_id, sizeof entry.session_id) != 0)
            continue;
        status = GAMELINK_EPOCH_REUSED;
        if (epoch > used->highest_used_epoch) {
            used->highest_used_epoch = epoch;
            status = GAMELINK_OK;
        }
        break;
    }
    if (pthread_mutex_unlock(&gamelink_epoch_mutex) != 0)
        return GAMELINK_EPOCH_GUARD_UNAVAILABLE;
    return status;
}

static bool gamelink_is_v2(const struct gamelink *link)
{
    return link->config.profile == GAMELINK_PROFILE_SHAKE256_V2;
}

static enum gamelink_status gamelink_finish_open(
    struct gamelink *link, const uint8_t *material, size_t material_len,
    bool initiator, const clock_iface_t *clock)
{
    if (gamelink_is_v2(link)) {
        enum gamelink_status status = gamelink_reserve_epoch(
            material, material_len, link->config.key_epoch, initiator);
        if (status != GAMELINK_OK) {
            gamelink_close(link);
            return status;
        }
    }
    link->initiator = initiator;
    link->clock = clock;
    link->rate_bytes_per_s = GAMELINK_DEFAULT_RATE_BYTES_PER_S;
    link->burst_bytes = GAMELINK_DEFAULT_BURST_BYTES;
    link->bucket_bytes = (int64_t)link->burst_bytes;
    link->bucket_last_ns = gamelink_now_ns(link);
    link->open = true;
    return GAMELINK_OK;
}

static bool gamelink_configure(struct gamelink *link, const uint8_t *material,
                               size_t material_len, bool initiator,
                               const struct gamelink_config *config)
{
    link->config.profile = GAMELINK_PROFILE_CHACHA20_POLY1305_V1;
    if (!config || config->profile == GAMELINK_PROFILE_CHACHA20_POLY1305_V1)
        return gamelink_derive_keys(material, material_len, initiator, link->tx_key,
                                    link->rx_key, &link->session_id);
    if (config->profile != GAMELINK_PROFILE_SHAKE256_V2 ||
        config->key_epoch == 0 ||
        config->replay_window > GAMELINK_V2_REPLAY_WINDOW ||
        config->udp_ceiling > GAMELINK_V2_UDP_CEILING ||
        (config->udp_ceiling && config->udp_ceiling < GAMELINK_V2_MIN_UDP_CEILING))
        return false;

    uint8_t salt[sizeof GAMELINK_V2_KDF_LABEL - 1 + 8] = GAMELINK_V2_KDF_LABEL;
    for (size_t i = 0; i < 8; i++)
        salt[sizeof GAMELINK_V2_KDF_LABEL - 1 + i] =
            (uint8_t)(config->key_epoch >> (56 - 8 * i));
    if (!gamelink_derive(salt, sizeof salt, material, material_len, initiator,
                         link->tx_key, link->rx_key, &link->session_id))
        return false;
    link->config = *config;
    if (link->config.replay_window == 0)
        link->config.replay_window = GAMELINK_V2_REPLAY_WINDOW;
    if (link->config.udp_ceiling == 0)
        link->config.udp_ceiling = GAMELINK_V2_UDP_CEILING;
    return true;
}

enum gamelink_status gamelink_open_config(
    struct gamelink *link, const uint8_t *material, size_t material_len,
    bool initiator, const char *local_bind, const char *peer_addr,
    const clock_iface_t *clock, const struct gamelink_config *config)
{
    if (!link || !material || !local_bind)
        return GAMELINK_ARGUMENT;
    memset(link, 0, sizeof *link);
    link->socket = -1;
    if (netbase_onlynet_onion())
        return GAMELINK_POLICY_REFUSED;
    if (!gamelink_configure(link, material, material_len, initiator, config))
        return GAMELINK_ARGUMENT;
    if (peer_addr &&
        !gamelink_parse_endpoint(peer_addr, link->peer_addr, &link->peer_port)) {
        gamelink_close(link);
        return GAMELINK_ADDRESS;
    }
    if (!gamelink_bind_socket(link, local_bind)) {
        memory_cleanse(link->tx_key, sizeof link->tx_key);
        memory_cleanse(link->rx_key, sizeof link->rx_key);
        return GAMELINK_SOCKET;
    }
    return gamelink_finish_open(link, material, material_len, initiator, clock);
}

enum gamelink_status gamelink_open(struct gamelink *link,
                                   const uint8_t *material,
                                   size_t material_len, bool initiator,
                                   const char *local_bind,
                                   const char *peer_addr,
                                   const clock_iface_t *clock)
{
    return gamelink_open_config(link, material, material_len, initiator,
                                local_bind, peer_addr, clock, NULL);
}

enum gamelink_status gamelink_open_ops_config(
    struct gamelink *link, const uint8_t *material, size_t material_len,
    bool initiator, const uint8_t peer_addr[4], uint16_t peer_port,
    const struct gamelink_ops *ops, const clock_iface_t *clock,
    const struct gamelink_config *config)
{
    if (!link || !material || !ops || !ops->send || !ops->recv)
        return GAMELINK_ARGUMENT;
    memset(link, 0, sizeof *link);
    link->socket = -1;
    if (netbase_onlynet_onion())
        return GAMELINK_POLICY_REFUSED;
    if (!gamelink_configure(link, material, material_len, initiator, config))
        return GAMELINK_ARGUMENT;
    if (peer_addr)
        memcpy(link->peer_addr, peer_addr, 4);
    link->peer_port = peer_addr ? peer_port : 0;
    link->ops = *ops;
    return gamelink_finish_open(link, material, material_len, initiator, clock);
}

enum gamelink_status gamelink_open_ops(struct gamelink *link,
                                       const uint8_t *material,
                                       size_t material_len, bool initiator,
                                       const uint8_t peer_addr[4],
                                       uint16_t peer_port,
                                       const struct gamelink_ops *ops,
                                       const clock_iface_t *clock)
{
    return gamelink_open_ops_config(link, material, material_len, initiator,
                                    peer_addr, peer_port, ops, clock, NULL);
}

void gamelink_close(struct gamelink *link)
{
    if (!link)
        return;
    if (link->socket >= 0)
        (void)platform_socket_close((platform_socket_t)link->socket);
    link->socket = -1;
    memset(&link->ops, 0, sizeof link->ops);
    link->open = false;
    link->discovery.path = NULL;
    memory_cleanse(link->tx_key, sizeof link->tx_key);
    memory_cleanse(link->rx_key, sizeof link->rx_key);
}

/* ── the byte cap ────────────────────────────────────────────────────── */

/* Credit whole bytes and keep the unconverted remainder of the interval:
 * `bucket_last_ns` advances only by the time the credited bytes represent, so
 * a caller polling faster than one byte per call still accrues its rate. */
static void gamelink_bucket_refill(struct gamelink *link, int64_t now,
                                   int64_t elapsed)
{
    int64_t rate = (int64_t)link->rate_bytes_per_s;
    if (rate <= 0) {
        link->bucket_last_ns = now;
        return;
    }
    /* Seconds first, then the remainder, so nothing overflows. */
    int64_t refill = (elapsed / 1000000000) * rate +
                     ((elapsed % 1000000000) * rate) / 1000000000;
    if (link->bucket_bytes + refill >= (int64_t)link->burst_bytes) {
        link->bucket_bytes = (int64_t)link->burst_bytes;
        link->bucket_last_ns = now;
    } else if (refill > 0) {
        link->bucket_bytes += refill;
        link->bucket_last_ns +=
            (refill / rate) * 1000000000 + ((refill % rate) * 1000000000) / rate;
    }
}

static bool gamelink_bucket_take(struct gamelink *link, size_t wire_bytes,
                                  int64_t now)
{
    int64_t elapsed = now - link->bucket_last_ns;
    if (elapsed > 0)
        gamelink_bucket_refill(link, now, elapsed);
    if (link->bucket_bytes < (int64_t)wire_bytes)
        return false;
    link->bucket_bytes -= (int64_t)wire_bytes;
    return true;
}

/* ── send ────────────────────────────────────────────────────────────── */

static bool gamelink_v2_seen(const struct gamelink *link, uint64_t behind)
{
    return (link->recv_window_v2[behind / 64] &
            (UINT64_C(1) << (behind % 64))) != 0;
}

static bool gamelink_v2_arrived(const struct gamelink *link, uint64_t behind)
{
    return gamelink_v2_seen(link, behind) &&
           !(link->recovered_window_v2[behind / 64] & (UINT64_C(1) << (behind % 64)));
}

static uint8_t gamelink_v2_ack_ranges(
    const struct gamelink *link,
    struct gamelink_ack_range ranges[GAMELINK_V2_MAX_ACK_RANGES])
{
    if (!link->recv_any)
        return 0;
    uint8_t count = 0;
    uint64_t behind = 0;
    uint64_t window = link->config.replay_window;
    while (behind < window && count < GAMELINK_V2_MAX_ACK_RANGES) {
        if (!gamelink_v2_arrived(link, behind)) {
            behind++;
            continue;
        }
        struct gamelink_ack_range *range = &ranges[count++];
        range->last = link->recv_highest - behind;
        do {
            behind++;
        } while (behind < window && gamelink_v2_arrived(link, behind));
        range->first = link->recv_highest - (behind - 1);
    }
    return count;
}

static size_t gamelink_active_limit(const struct gamelink *link)
{
    return link->discovery.path ? link->discovery.path->limit : link->config.udp_ceiling;
}

size_t gamelink_max_payload(const struct gamelink *link)
{
    if (!link || !link->open)
        return 0;
    if (!gamelink_is_v2(link))
        return GAMELINK_MAX_PAYLOAD;
    struct gamelink_ack_range ranges[GAMELINK_V2_MAX_ACK_RANGES];
    uint8_t count = gamelink_v2_ack_ranges(link, ranges);
    return gamelink_active_limit(link) - gamelink_wire_v2_overhead(count);
}

static void gamelink_v2_observe(gamelink_packet_fn observer, void *user,
                                const struct gamelink_v2_header *header,
                                size_t wire_bytes, int64_t now)
{
    struct gamelink_packet_event event = {
        .packet_number = header->seq,
        .wire_bytes = wire_bytes,
        .monotonic_ns = now,
        .flags = header->flags,
        .ack_count = header->ack_count,
    };
    memcpy(event.ack_ranges, header->ack_ranges,
           event.ack_count * sizeof event.ack_ranges[0]);
    observer(user, &event);
}

static enum gamelink_status gamelink_send_check(struct gamelink *link, size_t len,
                                               size_t ceiling, size_t overhead,
                                               bool charge)
{
    if (len > ceiling - overhead)
        return GAMELINK_TOO_LARGE;
    if (link->peer_port == 0)
        return GAMELINK_ADDRESS;
    /* Leave the last number unused so advancing the frontier cannot wrap. */
    if (link->send_seq == UINT64_MAX)
        return GAMELINK_NONCE_EXHAUSTED;
    if (charge && !gamelink_bucket_take(link, overhead + len, gamelink_now_ns(link)))
        return GAMELINK_RATE;
    return GAMELINK_OK;
}

static bool gamelink_seal_packet(const struct gamelink *link,
                                 const struct gamelink_v2_header *header_v2,
                                 const uint8_t *payload, size_t len,
                                 uint8_t *datagram, size_t *datagram_len)
{
    if (gamelink_is_v2(link))
        return gamelink_wire_v2_seal(link->tx_key, link->initiator, header_v2,
                                     payload, len, datagram,
                                     link->config.udp_ceiling, datagram_len);
    struct gamelink_header header = {
        .session_id = header_v2->session_id,
        .seq = header_v2->seq,
        .ack = link->recv_highest,
        .ack_bits = (uint32_t)(link->recv_window >> 1),
        .flags = header_v2->flags,
    };
    return gamelink_wire_seal(link->tx_key, &header, payload, len, datagram,
                               datagram_len);
}

static void gamelink_commit_send(struct gamelink *link,
    const struct gamelink_v2_header *packet, size_t len, int64_t sent_at)
{
    if (gamelink_is_v2(link))
        link->sent_frontier = packet->seq + 1;
    else
        link->send_seq++;
    if (link->discovery.path && !packet->flags)
        gamelink_discovery_sent(link, packet->seq, len);
    link->stats.sent++;
    link->stats.sent_bytes += len;
    if (gamelink_is_v2(link) && link->config.on_sent)
        gamelink_v2_observe(link->config.on_sent, link->config.user, packet, len, sent_at);
}

static enum gamelink_status gamelink_handoff(struct gamelink *link,
                                              const struct gamelink_v2_header *packet,
                                              const uint8_t *datagram,
                                              size_t datagram_len, uint64_t *out_seq)
{
    bool v2 = gamelink_is_v2(link);
    /* A seam can expose the bytes even if it reports a failed handoff. */
    if (v2)
        link->send_seq++;
    gamelink_packet_fn observer = v2 ? link->config.on_sent : NULL;
    int64_t sent_at = observer ? gamelink_now_ns(link) : 0;
    int written = gamelink_xmit(link, datagram, datagram_len);
    if (written == GAMELINK_NET_EMSGSIZE)
        gamelink_discovery_fallback(link, datagram_len);
    if (written < 0 || (size_t)written != datagram_len)
        return GAMELINK_SEND_FAILED;
    if (out_seq)
        *out_seq = packet->seq;
    gamelink_commit_send(link, packet, datagram_len, sent_at);
    return GAMELINK_OK;
}

static struct gamelink_v2_header gamelink_outgoing_header(const struct gamelink *link,
                                                            uint8_t flags)
{
    struct gamelink_v2_header header = {
        .session_id = link->session_id, .seq = link->send_seq,
        .key_epoch = link->config.key_epoch, .flags = flags,
    };
    if (gamelink_is_v2(link))
        header.ack_count = gamelink_v2_ack_ranges(link, header.ack_ranges);
    return header;
}

static enum gamelink_status gamelink_send_impl(struct gamelink *link, uint8_t flags,
                                              const uint8_t *payload, size_t len,
                                              uint64_t *out_seq, bool charge)
{
    if (!link)
        return GAMELINK_ARGUMENT;
    if (netbase_onlynet_onion()) {
        gamelink_close(link);
        return GAMELINK_POLICY_REFUSED;
    }
    if (!gamelink_is_live(link))
        return GAMELINK_CLOSED;
    bool v2 = gamelink_is_v2(link);
    struct gamelink_v2_header header_v2 = gamelink_outgoing_header(link, flags);
    size_t overhead = v2 ? gamelink_wire_v2_overhead(header_v2.ack_count)
                         : GAMELINK_HEADER_BYTES + GAMELINK_TAG_BYTES;
    size_t ceiling = v2 ? gamelink_active_limit(link) : GAMELINK_MAX_DATAGRAM;
    if (v2 && flags == GAMELINK_FLAG_PING)
        ceiling = link->config.udp_ceiling;
    enum gamelink_status status = gamelink_send_check(link, len, ceiling, overhead, charge);
    if (status != GAMELINK_OK)
        return status;
    uint8_t datagram[GAMELINK_DPLPMTUD_MAX];
    size_t datagram_len = 0;
    if (!gamelink_seal_packet(link, &header_v2, payload, len, datagram, &datagram_len))
        return GAMELINK_SEND_FAILED;
    return gamelink_handoff(link, &header_v2, datagram, datagram_len, out_seq);
}

enum gamelink_status gamelink_send_probe(struct gamelink *link, size_t size, uint64_t *out_seq)
{
    /* Padding is plaintext inside the ordinary authenticated PING. The
     * packet number is the challenge, covered by the peer's ACK ranges. */
    static const uint8_t padding[GAMELINK_DPLPMTUD_MAX] = {0};
    struct gamelink_v2_header header = gamelink_outgoing_header(link, GAMELINK_FLAG_PING);
    size_t overhead = gamelink_wire_v2_overhead(header.ack_count);
    if (size < overhead || size > sizeof padding)
        return GAMELINK_ARGUMENT;
    return gamelink_send_impl(link, GAMELINK_FLAG_PING, padding, size - overhead,
                              out_seq, true);
}

static enum gamelink_status gamelink_send_flagged(struct gamelink *link,
                                                  uint8_t flags,
                                                  const uint8_t *payload,
                                                  size_t len,
                                                  uint64_t *out_seq)
{
    return gamelink_send_impl(link, flags, payload, len, out_seq, true);
}

/* A pong answers an authenticated ping. It is paid from its own small budget
 * (GAMELINK_PONG_PER_S per second), not from the byte cap, so a peer that
 * floods pings can neither starve this end's own sends nor make it answer
 * without bound. */
static void gamelink_reply_pong(struct gamelink *link, const uint8_t *payload,
                                size_t len)
{
    int64_t now = gamelink_now_ns(link);
    if (now - link->pong_window_ns >= 1000000000 || now < link->pong_window_ns) {
        link->pong_window_ns = now;
        link->pong_window_count = 0;
    }
    if (link->pong_window_count >= GAMELINK_PONG_PER_S) {
        link->stats.pongs_suppressed++;
        return;
    }
    link->pong_window_count++;
    /* A padded v2 probe needs only a compact authenticated ACK. */
    bool probe = gamelink_is_v2(link) && len > 8;
    (void)gamelink_send_impl(link, GAMELINK_FLAG_PONG, payload, probe ? 0 : len, NULL, probe);
}

enum gamelink_status gamelink_send(struct gamelink *link,
                                   const uint8_t *payload, size_t len,
                                   uint64_t *out_seq)
{
    return gamelink_send_flagged(link, 0, payload, len, out_seq);
}

bool gamelink_prepare_v2(struct gamelink *link, const uint8_t *payload,
    size_t len, int64_t now, struct gamelink_prepared *packet)
{
    if (!gamelink_is_live(link) || !gamelink_is_v2(link) || (!payload && len))
        return false;
    packet->header = gamelink_outgoing_header(link, 0);
    size_t overhead = gamelink_wire_v2_overhead(packet->header.ack_count);
    if (gamelink_send_check(link, len, gamelink_active_limit(link),
                           overhead, false) != GAMELINK_OK ||
        !gamelink_bucket_take(link, overhead + len, now))
        return false;
    if (!gamelink_seal_packet(link, &packet->header, payload, len,
                              packet->data, &packet->len)) {
        link->bucket_bytes += (int64_t)(overhead + len);
        return false;
    }
    link->send_seq++;
    return true;
}

struct gamelink_batch_result gamelink_flush_v2(struct gamelink *link,
    const struct gamelink_ops *net, const struct gamelink_prepared *packets,
    size_t count,
    void (*before_commit)(void *ctx, size_t index), void *ctx)
{
    struct gamelink_batch_result result = {0};
    if (!count)
        return result;
    struct gamelink_payload datagrams[GAMELINK_IO_BATCH];
    for (size_t i = 0; i < count; ++i)
        datagrams[i] = (struct gamelink_payload){packets[i].data, packets[i].len};
    int64_t sent_at = link->config.on_sent ? gamelink_now_ns(link) : 0;
    if (net && !netbase_onlynet_onion())
        result = net->batch->send(net->ctx, link->peer_addr, link->peer_port,
                                  datagrams, count);
    if (result.count > count)
        result.count = count;
    for (size_t i = 0; i < result.count; ++i) {
        if (before_commit)
            before_commit(ctx, i);
        gamelink_commit_send(link, &packets[i].header, packets[i].len, sent_at);
    }
    if (result.too_large && result.count < count)
        gamelink_discovery_fallback(link, packets[result.count].len);
    for (size_t i = result.count; i < count; ++i)
        link->bucket_bytes += (int64_t)packets[i].len;
    return result;
}

static size_t gamelink_send_serial(struct gamelink *link,
                                   const struct gamelink_payload *payloads, size_t count)
{
    size_t sent = 0;
    while (sent < count && gamelink_send(link, payloads[sent].data,
                                        payloads[sent].len, NULL) == GAMELINK_OK)
        ++sent;
    return sent;
}

size_t gamelink_send_batch(struct gamelink *link,
                          const struct gamelink_payload *payloads, size_t count)
{
    if (!link || !payloads || !count || count > GAMELINK_IO_BATCH)
        return 0;
    if (netbase_onlynet_onion()) {
        gamelink_close(link);
        return 0;
    }
    if (!gamelink_is_live(link))
        return 0;
    struct gamelink_ops net = link->ops.send ? link->ops : gamelink_udp_ops(&link->socket);
    if (!gamelink_is_v2(link) || !net.batch || !net.batch->send)
        return gamelink_send_serial(link, payloads, count);
    struct gamelink_prepared packets[GAMELINK_IO_BATCH];
    int64_t now = gamelink_now_ns(link);
    size_t prepared = 0;
    while (prepared < count && gamelink_prepare_v2(link, payloads[prepared].data,
            payloads[prepared].len, now, &packets[prepared]))
        ++prepared;
    return gamelink_flush_v2(link, &net, packets, prepared, NULL, NULL).count;
}

enum gamelink_status gamelink_ping(struct gamelink *link)
{
    if (!link)
        return GAMELINK_ARGUMENT;
    int64_t now = gamelink_now_ns(link);
    uint8_t stamp[8];
    for (size_t i = 0; i < 8; i++)
        stamp[i] = (uint8_t)((uint64_t)now >> (56 - 8 * i));
    enum gamelink_status status =
        gamelink_send_flagged(link, GAMELINK_FLAG_PING, stamp, sizeof stamp,
                              NULL);
    if (status == GAMELINK_OK)
        link->stats.pings_sent++;
    return status;
}

/* ── the replay window ───────────────────────────────────────────────── */

/* Bit 0 of `recv_window` is `recv_highest` itself; bit N is N sequences
 * below it. Returns false when the sequence is a duplicate or is further
 * behind than the window reaches. */
static bool gamelink_window_admits(const struct gamelink *link, uint64_t seq)
{
    if (!link->recv_any)
        return true;
    if (seq > link->recv_highest)
        return true;
    uint64_t behind = link->recv_highest - seq;
    if (gamelink_is_v2(link))
        return behind < link->config.replay_window && !gamelink_v2_seen(link, behind);
    if (behind >= GAMELINK_REPLAY_WINDOW)
        return false;
    return (link->recv_window & ((uint64_t)1 << behind)) == 0;
}

static void gamelink_shift_window(uint64_t *window, uint64_t advance, uint16_t width)
{
    if (advance >= width) {
        memset(window, 0, GAMELINK_V2_REPLAY_WINDOW / 64u * sizeof *window);
        return;
    }
    size_t words = (size_t)(advance / 64);
    unsigned bits = (unsigned)(advance % 64);
    for (size_t i = GAMELINK_V2_REPLAY_WINDOW / 64u; i-- > words;) {
        size_t source = i - words;
        window[i] = window[source] << bits;
        if (bits && source > 0)
            window[i] |= window[source - 1] >> (64 - bits);
    }
    memset(window, 0, words * sizeof *window);
}

static void gamelink_v2_window_accept(struct gamelink *link, uint64_t seq)
{
    if (!link->recv_any) {
        link->recv_any = true;
        link->recv_first = seq;
        link->recv_highest = seq;
    } else if (seq > link->recv_highest) {
        uint64_t advance = seq - link->recv_highest;
        gamelink_shift_window(link->recv_window_v2, advance, link->config.replay_window);
        gamelink_shift_window(link->recovered_window_v2, advance, link->config.replay_window);
        link->recv_highest = seq;
    }
    uint64_t behind = link->recv_highest - seq;
    link->recv_window_v2[behind / 64] |= UINT64_C(1) << (behind % 64);
    if (seq < link->recv_first)
        link->recv_first = seq;
}

static void gamelink_window_accept(struct gamelink *link, uint64_t seq)
{
    if (!link->recv_any) {
        link->recv_any = true;
        link->recv_first = seq;
        link->recv_highest = seq;
        link->recv_window = 1;
        return;
    }
    if (seq > link->recv_highest) {
        uint64_t advance = seq - link->recv_highest;
        link->recv_window = advance >= 64 ? 0 : (link->recv_window << advance);
        link->recv_window |= 1;
        link->recv_highest = seq;
        return;
    }
    link->recv_window |= (uint64_t)1 << (link->recv_highest - seq);
}

/* ── receive ─────────────────────────────────────────────────────────── */

static void gamelink_note_pong(struct gamelink *link, const uint8_t *payload,
                               size_t len)
{
    if (len != 8)
        return;
    uint64_t stamp = 0;
    for (size_t i = 0; i < 8; i++)
        stamp = (stamp << 8) | payload[i];
    int64_t now = gamelink_now_ns(link);
    if ((uint64_t)now < stamp)
        return;
    uint64_t rtt_us = ((uint64_t)now - stamp) / 1000u;
    /* RFC 3550's interarrival-jitter shape: J += (|D| - J) / 16. One
     * exponentially weighted number, so a single late packet moves it a
     * sixteenth rather than replacing it. */
    if (link->have_rtt) {
        uint64_t delta = rtt_us > link->rtt_us ? rtt_us - link->rtt_us
                                               : link->rtt_us - rtt_us;
        /* J += |D| - J/16, with J held scaled by 16. Signed on purpose:
         * the unsigned form underflows the moment a round trip comes back
         * FASTER than the last one, which on a healthy link is half of
         * them, and the estimate becomes a nineteen-digit number. */
        link->jitter_scaled_us16 +=
            (int64_t)delta - link->jitter_scaled_us16 / 16;
        if (link->jitter_scaled_us16 < 0)
            link->jitter_scaled_us16 = 0;
    }
    link->rtt_us = rtt_us;
    link->have_rtt = true;
    link->stats.pongs_recv++;
}

static size_t gamelink_read_header(const struct gamelink *link,
                                   const uint8_t *buffer, size_t len,
                                   struct gamelink_v2_header *packet)
{
    if (gamelink_is_v2(link)) {
        /* Scalar truncation sentinel, batch and reconstructed frames all
         * pass this session bound before the wider v2 wire parser. */
        if (len > link->config.udp_ceiling)
            return 0;
        size_t header_len = gamelink_wire_v2_parse_header(buffer, len, packet);
        if (header_len == 0 || packet->session_id != link->session_id ||
            packet->key_epoch != link->config.key_epoch ||
            (packet->ack_count && packet->ack_ranges[0].last >= link->sent_frontier))
            return 0;
        return header_len;
    }
    struct gamelink_header header;
    if (!gamelink_wire_parse_header(buffer, len, &header) ||
        header.session_id != link->session_id)
        return 0;
    packet->seq = header.seq;
    packet->flags = header.flags;
    return GAMELINK_HEADER_BYTES;
}

bool gamelink_accept_reconstructed(struct gamelink *link,
    const uint8_t *wire, size_t len, uint8_t payload[GAMELINK_MAX_PAYLOAD],
    size_t *payload_len, bool (*validate)(const void *, const uint8_t *, size_t),
    const void *context)
{
    if (!gamelink_is_v2(link))
        return false;
    struct gamelink_v2_header packet;
    size_t header_len = gamelink_read_header(link, wire, len, &packet);
    /* Parity follows its source packets, so reconstruction cannot move
     * the native arrival frontier or set its timing anchor. */
    if (!header_len || packet.flags || !link->recv_any ||
        packet.seq >= link->recv_highest || !gamelink_window_admits(link, packet.seq))
        return false;
    if (gamelink_wire_v2_open(link->rx_key, !link->initiator, wire, len, header_len,
            payload, GAMELINK_MAX_PAYLOAD, payload_len) != GAMELINK_WIRE_OK ||
        !validate(context, payload, *payload_len))
        return false;
    uint64_t behind = link->recv_highest - packet.seq;
    uint64_t bit = UINT64_C(1) << (behind % 64);
    link->recv_window_v2[behind / 64] |= bit;
    link->recovered_window_v2[behind / 64] |= bit;
    return true;
}

static void gamelink_learn_peer(struct gamelink *link, const struct sockaddr_in *from)
{
    if (link->discovery.path && link->peer_port &&
        (link->peer_port != ntohs(from->sin_port) ||
         memcmp(link->peer_addr, &from->sin_addr.s_addr, 4) != 0))
        gamelink_discovery_fallback(link, 0);
    memcpy(link->peer_addr, &from->sin_addr.s_addr, 4);
    link->peer_port = ntohs(from->sin_port);
}

static void gamelink_commit_receive(struct gamelink *link,
                                    const struct gamelink_v2_header *packet,
                                    size_t len, const struct sockaddr_in *from)
{
    bool v2 = gamelink_is_v2(link);
    bool advances = !link->recv_any || packet->seq > link->recv_highest;
    if (v2)
        gamelink_v2_window_accept(link, packet->seq);
    else
        gamelink_window_accept(link, packet->seq);
    link->stats.recv++;
    link->stats.recv_bytes += len;
    /* A delayed packet from an old path may still deliver its payload.
     * Only fresh v2 traffic may move the reply endpoint. */
    bool learn = link->peer_port == 0;
    if (v2)
        learn = from->sin_port != 0 && (learn || advances);
    if (learn)
        gamelink_learn_peer(link, from);
    if (link->discovery.path)
        gamelink_discovery_ack(link, packet);
    if (v2 && link->config.on_received)
        gamelink_v2_observe(link->config.on_received, link->config.user,
                             packet, len, gamelink_now_ns(link));
}

/* Control packets are handled here and never become application deliveries. */
static size_t gamelink_accept_one(struct gamelink *link, const uint8_t *buffer,
                                  size_t len, const struct sockaddr_in *from,
                                  gamelink_recv_fn cb, void *user)
{
    struct gamelink_v2_header packet;
    size_t header_len = gamelink_read_header(link, buffer, len, &packet);
    if (header_len == 0) {
        link->stats.dropped_malformed++;
        return 0;
    }
    if (!gamelink_window_admits(link, packet.seq)) {
        link->stats.dropped_old++;
        return 0;
    }
    uint8_t payload[GAMELINK_DPLPMTUD_MAX];
    size_t payload_len = 0;
    struct gamelink_header header_v1;
    enum gamelink_open_result opened = gamelink_is_v2(link)
        ? gamelink_wire_v2_open(link->rx_key, !link->initiator, buffer, len,
                               header_len, payload, sizeof payload, &payload_len)
        : gamelink_wire_open(link->rx_key, buffer, len, &header_v1, payload,
                             &payload_len);
    if (opened == GAMELINK_WIRE_AUTH) {
        link->stats.dropped_auth++;
        return 0;
    }
    if (opened != GAMELINK_WIRE_OK) {
        link->stats.dropped_malformed++;
        return 0;
    }
    gamelink_commit_receive(link, &packet, len, from);
    if (packet.flags & GAMELINK_FLAG_PING) {
        gamelink_reply_pong(link, payload, payload_len);
        return 0;
    }
    if (packet.flags & GAMELINK_FLAG_PONG) {
        gamelink_note_pong(link, payload, payload_len);
        return 0;
    }
    if (cb)
        cb(user, packet.seq, payload, payload_len);
    return 1;
}

static size_t gamelink_poll_batch(struct gamelink *link, const struct gamelink_ops *net,
                                  gamelink_recv_fn cb, void *user)
{
    struct gamelink_rx_datagram burst[GAMELINK_IO_BATCH];
    size_t delivered = 0;
    for (size_t remaining = GAMELINK_POLL_BUDGET; remaining;) {
        size_t limit = remaining < GAMELINK_IO_BATCH ? remaining : GAMELINK_IO_BATCH;
        if (netbase_onlynet_onion()) {
            gamelink_close(link);
            break;
        }
        size_t count = net->batch->recv(net->ctx, burst, limit);
        if (count > limit)
            break;
        for (size_t i = 0; i < count; ++i) {
            if (netbase_onlynet_onion()) {
                gamelink_close(link);
                return delivered;
            }
            const struct gamelink_rx_datagram *d = &burst[i];
            if (d->malformed || d->len > sizeof d->data) {
                link->stats.dropped_malformed++;
                continue;
            }
            struct sockaddr_in from;
            gamelink_fill_sockaddr(d->addr, d->port, &from);
            delivered += gamelink_accept_one(link, d->data, d->len, &from, cb, user);
            if (!gamelink_is_live(link))
                return delivered;
        }
        if (count < limit)
            break;
        remaining -= count;
    }
    return delivered;
}

size_t gamelink_poll(struct gamelink *link, gamelink_recv_fn cb, void *user)
{
    if (!link)
        return 0;
    if (netbase_onlynet_onion()) {
        gamelink_close(link);
        return 0;
    }
    if (!gamelink_is_live(link))
        return 0;
    struct gamelink_ops net = link->ops.recv ? link->ops : gamelink_udp_ops(&link->socket);
    if (net.batch && net.batch->recv)
        return gamelink_poll_batch(link, &net, cb, user);
    size_t delivered = 0;
    for (size_t i = 0; i < GAMELINK_POLL_BUDGET; i++) {
        if (netbase_onlynet_onion()) {
            gamelink_close(link);
            break;
        }
        uint8_t buffer[GAMELINK_DPLPMTUD_MAX + 1u];
        struct sockaddr_in from;
        memset(&from, 0, sizeof from);
        /* A byte beyond the v2 ceiling distinguishes a truncated oversize
         * datagram from an exact-size authenticated frame on recvfrom. */
        size_t cap = gamelink_is_v2(link) ? (size_t)link->config.udp_ceiling + 1
                                         : GAMELINK_MAX_DATAGRAM;
        int amount = gamelink_recv_one(link, buffer, cap, &from);
        if (amount <= 0)
            break;
        delivered +=
            gamelink_accept_one(link, buffer, (size_t)amount, &from, cb, user);
        if (!gamelink_is_live(link))
            break;
    }
    return delivered;
}

/* ── statistics ──────────────────────────────────────────────────────── */

void gamelink_stats(const struct gamelink *link, struct gamelink_stats *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof *out);
    if (!link)
        return;
    *out = link->stats;
    out->rtt_us = link->rtt_us;
    out->jitter_us = (uint64_t)(link->jitter_scaled_us16 / 16);
    /* Loss is measured where it can be measured: the receive side knows how
     * many sequence numbers the peer spent and how many of them arrived. */
    if (link->recv_any && link->recv_highest >= link->recv_first) {
        uint64_t expected = link->recv_highest - link->recv_first + 1;
        uint64_t got = link->stats.recv;
        if (expected > 0 && expected >= got)
            out->loss_ppm = ((expected - got) * 1000000u) / expected;
    }
}
