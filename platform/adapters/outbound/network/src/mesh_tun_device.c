/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Validate TUN packets, encode Darwin framing, and apply L3 configuration transactionally.
 */
#include "mesh_tun_device_internal.h"

#include <string.h>

#if defined(__APPLE__)
#include <sys/socket.h>
#endif

struct mesh_tun_device_port mesh_tun_device_default(void)
{
#if defined(__APPLE__)
    return mesh_tun_utun_device();
#elif defined(_WIN32)
    return mesh_tun_wintun_device();
#else
    return (struct mesh_tun_device_port){0};
#endif
}

/* Darwin's utun header uses Darwin AF values even when decoded elsewhere. */
enum { UTUN_WIRE_INET = 2, UTUN_WIRE_INET6 = 30 };
#if defined(__APPLE__)
static_assert(AF_INET == UTUN_WIRE_INET && AF_INET6 == UTUN_WIRE_INET6);
#endif

enum mesh_tun_status mesh_tun_fail(struct mesh_tun_error *error,
                                   const char *operation, unsigned long code)
{
    if (error)
        *error = (struct mesh_tun_error){operation, code};
    return MESH_TUN_ERROR;
}

unsigned mesh_tun_packet_version(const uint8_t *packet, size_t length)
{
    if (!packet || length < 20 || length > MESH_TUN_PACKET_MAX)
        return 0;
    unsigned version = packet[0] >> 4;
    if (version == 4 || (version == 6 && length >= 40))
        return version;
    return 0;
}

bool mesh_tun_utun_strip_pi(const uint8_t *in, size_t in_len,
                           const uint8_t **out_ptr, size_t *out_len)
{
    *out_ptr = NULL;
    *out_len = 0;
    if (!in || in_len <= MESH_TUN_UTUN_HEADER_SIZE || in[0] || in[1] || in[2])
        return false;
    const uint8_t *packet = in + MESH_TUN_UTUN_HEADER_SIZE;
    size_t length = in_len - MESH_TUN_UTUN_HEADER_SIZE;
    unsigned version = mesh_tun_packet_version(packet, length);
    if (!((in[3] == UTUN_WIRE_INET && version == 4) ||
          (in[3] == UTUN_WIRE_INET6 && version == 6)))
        return false;
    *out_ptr = packet;
    *out_len = length;
    return true;
}

bool mesh_tun_utun_prepend_pi(const uint8_t *pkt, size_t pkt_len,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    *out_len = 0;
    unsigned version = mesh_tun_packet_version(pkt, pkt_len);
    if (!version || !out_buf || out_cap < pkt_len + MESH_TUN_UTUN_HEADER_SIZE)
        return false;
    memmove(out_buf + MESH_TUN_UTUN_HEADER_SIZE, pkt, pkt_len);
    memset(out_buf, 0, MESH_TUN_UTUN_HEADER_SIZE);
    out_buf[3] = version == 4 ? UTUN_WIRE_INET : UTUN_WIRE_INET6;
    *out_len = pkt_len + MESH_TUN_UTUN_HEADER_SIZE;
    return true;
}

bool mesh_tun_l3_valid(const struct mesh_tun_l3 *config)
{
    return config && config->ipv4_prefix > 0 && config->ipv4_prefix <= 32 &&
           config->mtu >= 68 && config->mtu <= MESH_TUN_PACKET_MAX &&
           (!config->enable_ipv6 || (config->ipv6_prefix > 0 &&
                                    config->ipv6_prefix <= 128 &&
                                    config->mtu >= 1280));
}

bool mesh_tun_prefix_overlap(const uint8_t *left, unsigned left_bits,
                             const uint8_t *right, unsigned right_bits)
{
    unsigned bits = left_bits < right_bits ? left_bits : right_bits;
    unsigned whole = bits / 8u;
    unsigned tail = bits % 8u;
    if (memcmp(left, right, whole) != 0)
        return false;
    return tail == 0 || ((left[whole] ^ right[whole]) >> (8u - tail)) == 0;
}

void mesh_tun_prefix_address(uint8_t *network, const uint8_t *address,
                             size_t size, unsigned bits)
{
    unsigned whole = bits / 8u;
    unsigned tail = bits % 8u;
    memset(network, 0, size);
    memcpy(network, address, whole);
    if (tail)
        network[whole] = address[whole] & (uint8_t)(0xffu << (8u - tail));
}

struct mesh_tun_l3_result mesh_tun_apply_l3(void *self, bool configured,
    const struct mesh_tun_l3 *config, struct mesh_tun_error *error,
    const struct mesh_tun_l3_ops *ops)
{
    struct mesh_tun_l3_result result = {
        .status = MESH_TUN_ERROR, .conflict = MESH_TUN_CONFLICT_UNCERTAIN
    };
    if (configured) {
        mesh_tun_fail(error, "TUN L3 configuration already applied", 0);
        return result;
    }
    result.conflict = ops->inspect(self, config, error);
    if (result.conflict != MESH_TUN_CONFLICT_CLEAR ||
        !ops->apply_family(self, config, false, error) ||
        (config->enable_ipv6 && !ops->apply_family(self, config, true, error)) ||
        !ops->finish(self, config, error)) {
        if (self)
            ops->reset(self);
        return result;
    }
    result.status = MESH_TUN_OK;
    result.ipv4_ready = true;
    result.ipv6_ready = config->enable_ipv6;
    return result;
}
