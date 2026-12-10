/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Inspect Darwin routing snapshots for overlay prefix conflicts.
 */
#if defined(__APPLE__)
#include "mesh_tun_device_internal.h"

#include "base/safe_alloc.h"
#include <errno.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

struct utun_route_addresses {
    const uint8_t *destination;
    const uint8_t *mask;
};

static bool utun_route_addresses(const uint8_t *cursor, size_t remaining,
                                 int fields, struct utun_route_addresses *addresses)
{
    for (unsigned i = 0; i < RTAX_MAX; ++i) {
        if (!(fields & (1 << i)))
            continue;
        if (remaining < 4)
            return false;
        /* The Darwin routing socket aligns all sockaddr slots to 32 bits.
         * An empty compact netmask still occupies one slot. */
        size_t padded = cursor[0] ? (cursor[0] + 3u) & ~3u : 4u;
        if (padded > remaining)
            return false;
        if (i == RTAX_DST)
            addresses->destination = cursor;
        if (i == RTAX_NETMASK)
            addresses->mask = cursor;
        cursor += padded;
        remaining -= padded;
    }
    return remaining == 0 && addresses->destination;
}

static int utun_mask_width(const uint8_t *mask, size_t offset, size_t size)
{
    unsigned bits = 0;
    bool zero_seen = false;
    for (size_t i = 0; i < size; ++i) {
        uint8_t byte = offset + i < mask[0] ? mask[offset + i] : 0;
        for (unsigned bit = 0x80; bit; bit >>= 1) {
            if (byte & bit) {
                if (zero_seen)
                    return -1;
                ++bits;
            } else {
                zero_seen = true;
            }
        }
    }
    return (int)bits;
}

static enum mesh_tun_conflict utun_match_route(const struct utun_route_addresses *addresses,
    int family, int flags, const struct mesh_tun_l3 *config, bool owned)
{
    size_t offset = family == AF_INET ? offsetof(struct sockaddr_in, sin_addr)
                                     : offsetof(struct sockaddr_in6, sin6_addr);
    size_t size = family == AF_INET ? sizeof(config->ipv4) : sizeof(config->ipv6);
    const uint8_t *overlay = family == AF_INET ? config->ipv4 : config->ipv6;
    unsigned overlay_bits = family == AF_INET ? config->ipv4_prefix : config->ipv6_prefix;
    const uint8_t *destination = addresses->destination;
    if (destination[0] < offset + size || destination[1] != family)
        return MESH_TUN_CONFLICT_UNCERTAIN;
    int bits = (int)(size * 8u);
    if (!(flags & RTF_HOST)) {
        if (!addresses->mask)
            return MESH_TUN_CONFLICT_UNCERTAIN;
        bits = utun_mask_width(addresses->mask, offset, size);
    }
    if (bits < 0)
        return MESH_TUN_CONFLICT_UNCERTAIN;
    if (owned && ((unsigned)bits != overlay_bits ||
                  (flags & (RTF_UP | RTF_GATEWAY | RTF_REJECT | RTF_BLACKHOLE | RTF_IFSCOPE)) != RTF_UP))
        return MESH_TUN_CONFLICT_CLEAR;
    if (bits && mesh_tun_prefix_overlap(destination + offset, (unsigned)bits,
                                        overlay, overlay_bits))
        return MESH_TUN_CONFLICT_OVERLAP;
    return MESH_TUN_CONFLICT_CLEAR;
}

static enum mesh_tun_conflict utun_scan_routes(const uint8_t *bytes, size_t size,
    unsigned int if_index, int family, const struct mesh_tun_l3 *config, bool owned)
{
    while (size != 0) {
        struct rt_msghdr2 route;
        if (size < sizeof(route))
            return MESH_TUN_CONFLICT_UNCERTAIN;
        memcpy(&route, bytes, sizeof(route));
        if (route.rtm_version != RTM_VERSION ||
            route.rtm_msglen < sizeof(route) || route.rtm_msglen > size)
            return MESH_TUN_CONFLICT_UNCERTAIN;
        if ((route.rtm_index == if_index) == owned) {
            struct utun_route_addresses addresses = {0};
            if (!utun_route_addresses(bytes + sizeof(route), route.rtm_msglen - sizeof(route),
                                      route.rtm_addrs, &addresses))
                return MESH_TUN_CONFLICT_UNCERTAIN;
            enum mesh_tun_conflict conflict = utun_match_route(&addresses, family,
                                                               route.rtm_flags, config, owned);
            if (conflict != MESH_TUN_CONFLICT_CLEAR)
                return conflict;
        }
        bytes += route.rtm_msglen;
        size -= route.rtm_msglen;
    }
    return MESH_TUN_CONFLICT_CLEAR;
}

static enum mesh_tun_conflict utun_inspect_family(unsigned int if_index, int family,
    const struct mesh_tun_l3 *config, bool owned, struct mesh_tun_error *error)
{
    int query[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP2, 0};
    size_t size = 0;
    if (sysctl(query, 6, NULL, &size, NULL, 0) < 0) {
        mesh_tun_fail(error, "size utun route snapshot", errno);
        return MESH_TUN_CONFLICT_UNCERTAIN;
    }
    size_t capacity = size ? size : 1;
    uint8_t *bytes = zcl_malloc(capacity, "utun routing snapshot");
    if (!bytes) {
        mesh_tun_fail(error, "allocate utun route snapshot", ENOMEM);
        return MESH_TUN_CONFLICT_UNCERTAIN;
    }
    size = capacity;
    enum mesh_tun_conflict conflict = MESH_TUN_CONFLICT_UNCERTAIN;
    if (sysctl(query, 6, bytes, &size, NULL, 0) == 0 && size <= capacity) {
        conflict = utun_scan_routes(bytes, size, if_index, family, config, owned);
        if (conflict == MESH_TUN_CONFLICT_UNCERTAIN)
            mesh_tun_fail(error, "invalid utun routing snapshot", EINVAL);
    } else {
        mesh_tun_fail(error, "read utun route snapshot", errno);
    }
    free(bytes);
    return conflict;
}

enum mesh_tun_conflict mesh_tun_utun_inspect_routes(unsigned int if_index,
    const struct mesh_tun_l3 *config, struct mesh_tun_error *error)
{
    enum mesh_tun_conflict conflict = utun_inspect_family(if_index, AF_INET, config, false, error);
    if (conflict == MESH_TUN_CONFLICT_CLEAR && config->enable_ipv6)
        conflict = utun_inspect_family(if_index, AF_INET6, config, false, error);
    if (conflict == MESH_TUN_CONFLICT_OVERLAP)
        mesh_tun_fail(error, "utun route prefix overlaps an existing interface route", EEXIST);
    return conflict;
}

bool mesh_tun_utun_verify_route(unsigned int if_index, const struct mesh_tun_l3 *config,
                               bool ipv6, struct mesh_tun_error *error)
{
    enum mesh_tun_conflict match = utun_inspect_family(if_index, ipv6 ? AF_INET6 : AF_INET,
                                                       config, true, error);
    if (match == MESH_TUN_CONFLICT_CLEAR)
        mesh_tun_fail(error, "utun interface route missing after route add", ENOENT);
    return match == MESH_TUN_CONFLICT_OVERLAP;
}
#else
typedef int mesh_tun_utun_routes_nonempty_translation_unit;
#endif
