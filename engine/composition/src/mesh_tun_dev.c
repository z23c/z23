/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Optional Linux /dev/net/tun device lifecycle with graceful
 * unprivileged fallback to socks5_only mode.
 */

#include "mesh_tun_internal.h"
#include "config/mesh_tun.h"

#include "base/hex.h"
#include "base/serialize_le.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

/* Matches Linux kernel struct in6_ifreq without colliding with <net/if.h>. */
struct zcl_in6_ifreq {
    struct in6_addr ifr6_addr;
    uint32_t ifr6_prefixlen;
    int ifr6_ifindex;
};
#endif

#define TUN_DEV_TAG "net.mesh_tun_dev"
#define MESH_TUN_READS_PER_PUMP 16u
#define MESH_TUN_IPV6_PREFIX_LEN 32u
#define MESH_TUN_MIN_MTU 1280u
#define MESH_TUN_PROC_ROUTE_MAX_LINES 4096u
#define MESH_TUN_CGNAT_NET_HOST UINT32_C(0x64400000)
#define MESH_TUN_CGNAT_MASK_HOST UINT32_C(0xFFC00000)
#define MESH_TUN_ULA_TOP32 UINT32_C(0xFD7A0023)
#define MESH_TUN_RTF_UP UINT32_C(0x1)
#define MESH_TUN_RTF_REJECT UINT32_C(0x200)

static const uint8_t k_overlay_v4_mask[4] = {255u, 192u, 0u, 0u};

static zcl_mutex_t g_dev_lock;
static zcl_once_t g_dev_once = ZCL_ONCE_INIT;
static enum mesh_tun_mode g_dev_mode = MESH_TUN_MODE_OFF;
static bool g_dev_configured = false;
static bool g_dev_ipv4_ready = false;
static bool g_dev_ipv6_ready = false;
static uint16_t g_dev_mtu = 0;
static char g_dev_ifname[MESH_TUN_IFNAME_MAX];
static char g_dev_reason[MESH_TUN_REASON_MAX];
static int g_dev_fd = -1;
#ifdef ZCL_TESTING
static struct mesh_tun_test_if_ops g_test_if_ops;
static bool g_test_if_ops_set = false;
#endif

static void dev_lock_init(void) { zcl_mutex_init(&g_dev_lock); }

static void dev_lock(void)
{
    (void)zcl_once_call(&g_dev_once, dev_lock_init);
    zcl_mutex_lock(&g_dev_lock);
}

static void dev_unlock(void) { zcl_mutex_unlock(&g_dev_lock); }

static void dev_copy_out(char *dst, size_t cap, const char *src)
{
    if (dst && cap > 0)
        (void)snprintf(dst, cap, "%s", src ? src : "");
}

static enum mesh_tun_mode dev_degrade_locked(
    const char *reason, char *actual_out, size_t actual_cap,
    char *reason_out, size_t reason_cap)
{
    g_dev_mode = MESH_TUN_MODE_SOCKS5_ONLY;
    g_dev_configured = false;
    g_dev_ipv4_ready = false;
    g_dev_ipv6_ready = false;
    g_dev_mtu = 0;
    g_dev_ifname[0] = '\0';
    (void)snprintf(g_dev_reason, sizeof(g_dev_reason), "%s", reason);
    dev_copy_out(actual_out, actual_cap, "");
    dev_copy_out(reason_out, reason_cap, g_dev_reason);
    return MESH_TUN_MODE_SOCKS5_ONLY;
}

static bool dev_overlay_ip_valid(const struct mesh_overlay_ip *ip)
{
    return ip && mesh_overlay_is_cgnat(ip->ipv4) &&
           mesh_overlay_is_ula_z23(ip->ipv6);
}

#if defined(__linux__) || defined(ZCL_TESTING)
static uint32_t tun_be32_from_raw(uint32_t raw)
{
    uint8_t b[4];
    memcpy(b, &raw, 4);
    return zcl_read_u32_be(b);
}

static bool tun_ipv4_prefixes_overlap(uint32_t net_a, uint32_t mask_a,
                                      uint32_t net_b, uint32_t mask_b)
{
    if (mask_a == 0u || mask_b == 0u)
        return false;
    uint32_t common = mask_a & mask_b;
    return (net_a & common) == (net_b & common);
}

static bool tun_next_tok(const char **pp, char *out, size_t cap)
{
    const char *p = *pp;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0' || *p == '\r' || *p == '\n')
        return false;
    size_t n = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        if (n + 1u < cap)
            out[n++] = *p;
        p++;
    }
    out[n] = '\0';
    *pp = p;
    return n > 0u;
}

static bool tun_parse_hex_u32(const char *s, uint32_t *out)
{
    if (!s || !s[0])
        return false;
    uint32_t v = 0;
    for (size_t digits = 0; s[digits] != '\0'; digits++) {
        int nib = zcl_hex_nibble(s[digits], true);
        if (nib < 0 || digits >= 8u)
            return false;
        v = (v << 4) | (uint32_t)nib;
    }
    *out = v;
    return true;
}

static bool tun_route_line_parse_fields(const char *line, char iface[64],
                                        uint32_t *dest_raw, uint32_t *flags,
                                        uint32_t *mask_raw)
{
    const char *p = line;
    char cols[8][64];
    for (size_t i = 0; i < 8u; i++) {
        if (!tun_next_tok(&p, cols[i], sizeof(cols[i])))
            return false;
    }
    (void)snprintf(iface, 64u, "%s", cols[0]);
    return tun_parse_hex_u32(cols[1], dest_raw) &&
           tun_parse_hex_u32(cols[3], flags) &&
           tun_parse_hex_u32(cols[7], mask_raw);
}

/* Parse one non-header /proc/net/route line.
 * Returns 1 on active non-default CGNAT overlap on another interface,
 * 0 when cleanly parsed with no overlap, or -1 if malformed (fail-closed). */
static int tun_route_line_check_cgnat(const char *line, const char *self_ifname,
                                      char *conflict_out, size_t conflict_cap)
{
    if (!line)
        return -1;
    char iface[64];
    uint32_t dest_raw = 0, flags = 0, mask_raw = 0;
    if (!tun_route_line_parse_fields(line, iface, &dest_raw, &flags, &mask_raw))
        return -1;
    if ((flags & MESH_TUN_RTF_UP) == 0u)
        return 0;
    if (self_ifname && self_ifname[0] && strcmp(iface, self_ifname) == 0)
        return 0;
    if (!tun_ipv4_prefixes_overlap(tun_be32_from_raw(dest_raw),
                                   tun_be32_from_raw(mask_raw),
                                   MESH_TUN_CGNAT_NET_HOST,
                                   MESH_TUN_CGNAT_MASK_HOST))
        return 0;
    dev_copy_out(conflict_out, conflict_cap, iface);
    return 1;
}

static bool tun_v6_route_parse_fields(const char *line, uint8_t dst[16],
                                      uint32_t *plen, uint32_t *flags,
                                      char iface[64])
{
    const char *p = line;
    char cols[10][64];
    for (size_t i = 0; i < 10u; i++) {
        if (!tun_next_tok(&p, cols[i], sizeof(cols[i])))
            return false;
    }
    if (strlen(cols[0]) != 32u || !zcl_hex_decode(cols[0], dst, 16u))
        return false;
    if (!tun_parse_hex_u32(cols[1], plen) || *plen > 128u ||
        !tun_parse_hex_u32(cols[8], flags))
        return false;
    (void)snprintf(iface, 64u, "%s", cols[9]);
    return true;
}

static bool tun_v6_prefix_overlaps_ula(const uint8_t dst[16], uint32_t plen)
{
    if (plen == 0u)
        return false;
    uint32_t common = plen < 32u ? plen : 32u;
    uint32_t mask = common == 32u ? UINT32_C(0xFFFFFFFF)
                                  : (UINT32_C(0xFFFFFFFF) << (32u - common));
    return (zcl_read_u32_be(dst) & mask) == (MESH_TUN_ULA_TOP32 & mask);
}

/* Parse one /proc/net/ipv6_route line (10 space-separated columns, no header).
 * Returns 1 on active non-default fd7a:23::/32 overlap on another interface,
 * 0 when cleanly parsed with no overlap, or -1 if malformed (fail-closed). */
static int tun_v6_route_line_check(const char *line, const char *self_ifname,
                                   char *conflict_out, size_t conflict_cap)
{
    if (!line)
        return -1;
    uint8_t dst[16];
    uint32_t plen = 0, flags = 0;
    char iface[64];
    if (!tun_v6_route_parse_fields(line, dst, &plen, &flags, iface))
        return -1;
    if ((flags & MESH_TUN_RTF_UP) == 0u ||
        (flags & MESH_TUN_RTF_REJECT) != 0u || plen == 0u)
        return 0;
    if (self_ifname && self_ifname[0] && strcmp(iface, self_ifname) == 0)
        return 0;
    if (!tun_v6_prefix_overlaps_ula(dst, plen))
        return 0;
    dev_copy_out(conflict_out, conflict_cap, iface);
    return 1;
}
#endif

#ifdef __linux__
static bool linux_line_complete(const char *line, FILE *f)
{
    return strchr(line, '\n') != NULL || feof(f);
}

static int linux_find_proc_route_conflict(const char *ifname,
                                          char *conflict_out,
                                          size_t conflict_cap)
{
    FILE *f = fopen("/proc/net/route", "r");
    if (!f)
        return -1;
    char line[256];
    if (!fgets(line, sizeof(line), f) || !linux_line_complete(line, f) ||
        strncmp(line, "Iface", 5) != 0) {
        (void)fclose(f);
        return -1;
    }
    int status = 0;
    size_t rows = 0;
    while (rows < MESH_TUN_PROC_ROUTE_MAX_LINES &&
           fgets(line, sizeof(line), f) != NULL) {
        if (!linux_line_complete(line, f)) {
            status = -1;
            break;
        }
        status = tun_route_line_check_cgnat(line, ifname, conflict_out,
                                            conflict_cap);
        if (status != 0)
            break;
        rows++;
    }
    if (status == 0 && (ferror(f) || (rows == MESH_TUN_PROC_ROUTE_MAX_LINES &&
                                      fgetc(f) != EOF)))
        status = -1;
    (void)fclose(f);
    return status;
}

static int linux_find_ifaddr_cgnat_conflict(const char *ifname,
                                            char *conflict_out,
                                            size_t conflict_cap)
{
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || !ifas)
        return -1;
    int found = 0;
    for (const struct ifaddrs *it = ifas; it != NULL; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr ||
            it->ifa_addr->sa_family != AF_INET || (it->ifa_flags & IFF_UP) == 0u)
            continue;
        if (ifname && ifname[0] && strcmp(it->ifa_name, ifname) == 0)
            continue;
        const struct sockaddr_in *sin =
            (const struct sockaddr_in *)it->ifa_addr;
        uint8_t addr[4];
        memcpy(addr, &sin->sin_addr.s_addr, 4);
        if (mesh_overlay_is_cgnat(addr)) {
            dev_copy_out(conflict_out, conflict_cap, it->ifa_name);
            found = 1;
            break;
        }
    }
    freeifaddrs(ifas);
    return found;
}

static int linux_check_v4_conflict(void *ctx, const char *ifname,
                                   char *conflict_out, size_t conflict_cap)
{
    (void)ctx;
    dev_copy_out(conflict_out, conflict_cap, "");
    int rc = linux_find_proc_route_conflict(ifname, conflict_out, conflict_cap);
    if (rc != 0)
        return rc;
    return linux_find_ifaddr_cgnat_conflict(ifname, conflict_out, conflict_cap);
}

static int linux_find_proc_v6_route_conflict(const char *ifname,
                                             char *conflict_out,
                                             size_t conflict_cap)
{
    FILE *f = fopen("/proc/net/ipv6_route", "r");
    if (!f)
        return -1;
    char line[256];
    int status = 0;
    size_t rows = 0;
    while (rows < MESH_TUN_PROC_ROUTE_MAX_LINES &&
           fgets(line, sizeof(line), f) != NULL) {
        if (!linux_line_complete(line, f)) {
            status = -1;
            break;
        }
        status = tun_v6_route_line_check(line, ifname, conflict_out,
                                         conflict_cap);
        if (status != 0)
            break;
        rows++;
    }
    if (status == 0 && (ferror(f) || (rows == MESH_TUN_PROC_ROUTE_MAX_LINES &&
                                      fgetc(f) != EOF)))
        status = -1;
    (void)fclose(f);
    return status;
}

static int linux_find_ifaddr_ula_conflict(const char *ifname,
                                          char *conflict_out,
                                          size_t conflict_cap)
{
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || !ifas)
        return -1;
    int found = 0;
    for (const struct ifaddrs *it = ifas; it != NULL; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr ||
            it->ifa_addr->sa_family != AF_INET6 ||
            (it->ifa_flags & IFF_UP) == 0u)
            continue;
        if (ifname && ifname[0] && strcmp(it->ifa_name, ifname) == 0)
            continue;
        const struct sockaddr_in6 *sin6 =
            (const struct sockaddr_in6 *)it->ifa_addr;
        if (mesh_overlay_is_ula_z23(sin6->sin6_addr.s6_addr)) {
            dev_copy_out(conflict_out, conflict_cap, it->ifa_name);
            found = 1;
            break;
        }
    }
    freeifaddrs(ifas);
    return found;
}

static int linux_check_v6_conflict(void *ctx, const char *ifname,
                                   char *conflict_out, size_t conflict_cap)
{
    (void)ctx;
    dev_copy_out(conflict_out, conflict_cap, "");
    int rc =
        linux_find_proc_v6_route_conflict(ifname, conflict_out, conflict_cap);
    if (rc != 0)
        return rc;
    return linux_find_ifaddr_ula_conflict(ifname, conflict_out, conflict_cap);
}
static int linux_ctrl_sock(int family)
{
    return socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
}

static int linux_if_configure_v4(void *ctx, const char *ifname,
                                 const uint8_t ipv4[4],
                                 const uint8_t netmask[4], uint16_t mtu)
{
    (void)ctx;
    int s = linux_ctrl_sock(AF_INET);
    if (s < 0)
        return errno ? errno : EIO;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ifr.ifr_mtu = (int)mtu;
    int err = 0;
    if (ioctl(s, SIOCSIFMTU, &ifr) < 0)
        err = errno ? errno : EIO;
    if (err == 0) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        memcpy(&sin.sin_addr.s_addr, ipv4, 4);
        memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
        if (ioctl(s, SIOCSIFADDR, &ifr) < 0)
            err = errno ? errno : EIO;
    }
    if (err == 0) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        memcpy(&sin.sin_addr.s_addr, netmask, 4);
        memcpy(&ifr.ifr_netmask, &sin, sizeof(sin));
        if (ioctl(s, SIOCSIFNETMASK, &ifr) < 0)
            err = errno ? errno : EIO;
    }
    (void)close(s);
    return err;
}

static int linux_if_configure_v6(void *ctx, const char *ifname,
                                 const uint8_t ipv6[16], uint32_t prefix_len)
{
    (void)ctx;
    int s = linux_ctrl_sock(AF_INET6);
    if (s < 0)
        return errno ? errno : EAFNOSUPPORT;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int err = 0;
    if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) {
        err = errno ? errno : EIO;
    } else {
        struct zcl_in6_ifreq ifr6;
        memset(&ifr6, 0, sizeof(ifr6));
        memcpy(&ifr6.ifr6_addr, ipv6, 16);
        ifr6.ifr6_prefixlen = prefix_len;
        ifr6.ifr6_ifindex = ifr.ifr_ifindex;
        if (ioctl(s, SIOCSIFADDR, &ifr6) < 0 && errno != EEXIST)
            err = errno ? errno : EIO;
    }
    (void)close(s);
    return err;
}

static int linux_if_set_flag(const char *ifname, bool up)
{
    int s = linux_ctrl_sock(AF_INET);
    if (s < 0)
        return errno ? errno : EIO;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int err = 0;
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        err = errno ? errno : EIO;
    } else {
        if (up)
            ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP | IFF_RUNNING);
        else
            ifr.ifr_flags = (short)(ifr.ifr_flags & ~(IFF_UP | IFF_RUNNING));
        if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0)
            err = errno ? errno : EIO;
    }
    (void)close(s);
    return err;
}

static int linux_if_set_up(void *ctx, const char *ifname)
{
    (void)ctx;
    return linux_if_set_flag(ifname, true);
}

static int linux_if_set_down(void *ctx, const char *ifname)
{
    (void)ctx;
    return linux_if_set_flag(ifname, false);
}

static int linux_if_inspect_addrs(const char *ifname,
                                  const struct mesh_overlay_ip *local_ip,
                                  struct mesh_tun_observed_if *obs)
{
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || !ifas)
        return errno ? errno : EIO;
    for (const struct ifaddrs *it = ifas; it != NULL; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr || strcmp(it->ifa_name, ifname) != 0)
            continue;
        if (it->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *sin =
                (const struct sockaddr_in *)it->ifa_addr;
            if (memcmp(&sin->sin_addr.s_addr, local_ip->ipv4, 4) == 0)
                obs->has_ipv4 = true;
        } else if (it->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *sin6 =
                (const struct sockaddr_in6 *)it->ifa_addr;
            if (memcmp(sin6->sin6_addr.s6_addr, local_ip->ipv6, 16) == 0)
                obs->has_ipv6 = true;
        }
    }
    freeifaddrs(ifas);
    return 0;
}

/* Read-only inspection of an operator-owned TUN device: never mutates flags,
 * addresses, or MTU. */
static int linux_if_inspect(void *ctx, const char *ifname,
                            const struct mesh_overlay_ip *local_ip,
                            struct mesh_tun_observed_if *obs_out)
{
    (void)ctx;
    memset(obs_out, 0, sizeof(*obs_out));
    int s = linux_ctrl_sock(AF_INET);
    if (s < 0)
        return errno ? errno : EIO;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int err = 0;
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        err = errno ? errno : EIO;
    } else {
        obs_out->is_up = (ifr.ifr_flags & IFF_UP) != 0;
        if (ioctl(s, SIOCGIFMTU, &ifr) < 0)
            err = errno ? errno : EIO;
        else if (ifr.ifr_mtu > 0 && ifr.ifr_mtu <= 65535)
            obs_out->mtu = (uint16_t)ifr.ifr_mtu;
    }
    (void)close(s);
    if (err != 0)
        return err;
    return linux_if_inspect_addrs(ifname, local_ip, obs_out);
}
#endif

static void dev_teardown_if_locked(void)
{
    if (!g_dev_configured || !g_dev_ifname[0])
        return;
#ifdef ZCL_TESTING
    if (g_test_if_ops_set) {
        if (g_test_if_ops.set_down)
            (void)g_test_if_ops.set_down(g_test_if_ops.ctx, g_dev_ifname);
        return;
    }
#endif
#ifdef __linux__
    (void)linux_if_set_down(NULL, g_dev_ifname);
#endif
}

void mesh_tun_close_device(void)
{
    dev_lock();
    dev_teardown_if_locked();
#ifdef __linux__
    if (g_dev_fd >= 0) {
        (void)close(g_dev_fd);
        g_dev_fd = -1;
    }
#else
    g_dev_fd = -1;
#endif
    g_dev_mode = MESH_TUN_MODE_OFF;
    g_dev_configured = false;
    g_dev_ipv4_ready = false;
    g_dev_ipv6_ready = false;
    g_dev_mtu = 0;
    g_dev_ifname[0] = '\0';
    g_dev_reason[0] = '\0';
#ifdef ZCL_TESTING
    g_test_if_ops_set = false;
    memset(&g_test_if_ops, 0, sizeof(g_test_if_ops));
#endif
    dev_unlock();
}

static bool dev_is_perm_err(int err)
{
    return err == EPERM || err == EACCES;
}

struct dev_if_ops {
    int (*check_v4_conflict)(void *ctx, const char *ifname, char *conflict_out,
                             size_t conflict_cap);
    int (*check_v6_conflict)(void *ctx, const char *ifname, char *conflict_out,
                             size_t conflict_cap);
    int (*configure_v4)(void *ctx, const char *ifname, const uint8_t ipv4[4],
                        const uint8_t netmask[4], uint16_t mtu);
    int (*configure_v6)(void *ctx, const char *ifname, const uint8_t ipv6[16],
                        uint32_t prefix_len);
    int (*set_up)(void *ctx, const char *ifname);
    int (*inspect_if)(void *ctx, const char *ifname,
                      const struct mesh_overlay_ip *local_ip,
                      struct mesh_tun_observed_if *obs_out);
    int (*set_down)(void *ctx, const char *ifname);
    void *ctx;
};

static bool dev_check_prefix_conflict_locked(
    const char *ifname,
    int (*check_fn)(void *, const char *, char *, size_t), void *ctx,
    const char *family_label, const char *prefix_label, char *actual_out,
    size_t actual_cap, char *reason_out, size_t reason_cap)
{
    if (!check_fn)
        return false;
    char conflict_if[MESH_TUN_IFNAME_MAX];
    conflict_if[0] = '\0';
    int rc = check_fn(ctx, ifname, conflict_if, sizeof(conflict_if));
    if (rc == 0)
        return false;
    char msg[MESH_TUN_REASON_MAX];
    if (rc > 0) {
        (void)snprintf(
            msg, sizeof(msg),
            "overlapping %s prefix conflict on %s (%s); refused TUN to avoid "
            "disrupting existing VPN; degraded to socks5_only mode",
            family_label, conflict_if[0] ? conflict_if : "existing interface",
            prefix_label);
    } else {
        (void)snprintf(
            msg, sizeof(msg),
            "%s overlap check unavailable or uncertain; refused TUN to avoid "
            "disrupting existing routes; degraded to socks5_only mode",
            family_label);
    }
    (void)dev_degrade_locked(msg, actual_out, actual_cap, reason_out,
                             reason_cap);
    return true;
}

static enum mesh_tun_mode dev_admit_preconfigured_locked(
    const char *ifname, const struct mesh_overlay_ip *local_ip,
    const struct dev_if_ops *ops, int perm_err, char *actual_out,
    size_t actual_cap, char *reason_out, size_t reason_cap)
{
    struct mesh_tun_observed_if obs;
    memset(&obs, 0, sizeof(obs));
    if (!ops->inspect_if ||
        ops->inspect_if(ops->ctx, ifname, local_ip, &obs) != 0 || !obs.is_up) {
        char msg[MESH_TUN_REASON_MAX];
        (void)snprintf(msg, sizeof(msg),
                       "TUN interface configuration refused (errno=%d, "
                       "CAP_NET_ADMIN required); degraded to socks5_only mode",
                       perm_err);
        return dev_degrade_locked(msg, actual_out, actual_cap, reason_out,
                                  reason_cap);
    }
    if (obs.mtu < MESH_TUN_MIN_MTU || obs.mtu > MESH_OVERLAY_MTU) {
        char msg[MESH_TUN_REASON_MAX];
        (void)snprintf(
            msg, sizeof(msg),
            "preconfigured TUN MTU %u out of supported range %u..%u; degraded "
            "to socks5_only mode",
            (unsigned)obs.mtu, (unsigned)MESH_TUN_MIN_MTU,
            (unsigned)MESH_OVERLAY_MTU);
        return dev_degrade_locked(msg, actual_out, actual_cap, reason_out,
                                  reason_cap);
    }
    if (!obs.has_ipv4 && !obs.has_ipv6) {
        return dev_degrade_locked(
            "preconfigured TUN missing exact local overlay address; degraded "
            "to socks5_only mode",
            actual_out, actual_cap, reason_out, reason_cap);
    }
    g_dev_mode = MESH_TUN_MODE_ACTIVE;
    g_dev_configured = false;
    g_dev_ipv4_ready = obs.has_ipv4;
    g_dev_ipv6_ready = obs.has_ipv6;
    g_dev_mtu = obs.mtu;
    (void)snprintf(g_dev_ifname, sizeof(g_dev_ifname), "%s", ifname);
    (void)snprintf(g_dev_reason, sizeof(g_dev_reason),
                   "preconfigured TUN active (ipv4=%s ipv6=%s mtu=%u)",
                   obs.has_ipv4 ? "ready" : "absent",
                   obs.has_ipv6 ? "ready" : "absent", (unsigned)obs.mtu);
    dev_copy_out(actual_out, actual_cap, g_dev_ifname);
    dev_copy_out(reason_out, reason_cap, g_dev_reason);
    return MESH_TUN_MODE_ACTIVE;
}

static enum mesh_tun_mode dev_apply_l3_locked(
    const char *ifname, const struct mesh_overlay_ip *local_ip,
    const struct dev_if_ops *ops, char *actual_out, size_t actual_cap,
    char *reason_out, size_t reason_cap)
{
    if (!dev_overlay_ip_valid(local_ip)) {
        return dev_degrade_locked(
            "invalid non-overlay local IP refused for TUN; degraded to "
            "socks5_only mode",
            actual_out, actual_cap, reason_out, reason_cap);
    }
    if (dev_check_prefix_conflict_locked(
            ifname, ops->check_v4_conflict, ops->ctx, "IPv4", "100.64.0.0/10",
            actual_out, actual_cap, reason_out, reason_cap) ||
        dev_check_prefix_conflict_locked(
            ifname, ops->check_v6_conflict, ops->ctx, "IPv6", "fd7a:23::/32",
            actual_out, actual_cap, reason_out, reason_cap))
        return MESH_TUN_MODE_SOCKS5_ONLY;
    int err = ops->configure_v4(ops->ctx, ifname, local_ip->ipv4,
                                k_overlay_v4_mask, (uint16_t)MESH_OVERLAY_MTU);
    if (err == 0)
        err = ops->set_up(ops->ctx, ifname);
    if (err == 0) {
        int v6_err = ops->configure_v6
                         ? ops->configure_v6(ops->ctx, ifname, local_ip->ipv6,
                                             MESH_TUN_IPV6_PREFIX_LEN)
                         : 0;
        g_dev_mode = MESH_TUN_MODE_ACTIVE;
        g_dev_configured = true;
        g_dev_ipv4_ready = true;
        g_dev_ipv6_ready = (v6_err == 0);
        g_dev_mtu = (uint16_t)MESH_OVERLAY_MTU;
        (void)snprintf(g_dev_ifname, sizeof(g_dev_ifname), "%s", ifname);
        if (v6_err != 0) {
            (void)snprintf(g_dev_reason, sizeof(g_dev_reason),
                           "IPv4 overlay TUN active (IPv6 addr skipped: "
                           "errno=%d)",
                           v6_err);
        } else {
            g_dev_reason[0] = '\0';
        }
        dev_copy_out(actual_out, actual_cap, g_dev_ifname);
        dev_copy_out(reason_out, reason_cap, g_dev_reason);
        return MESH_TUN_MODE_ACTIVE;
    }
    if (dev_is_perm_err(err)) {
        return dev_admit_preconfigured_locked(
            ifname, local_ip, ops, err, actual_out, actual_cap, reason_out,
            reason_cap);
    }
    if (ops->set_down)
        (void)ops->set_down(ops->ctx, ifname);
    char msg[MESH_TUN_REASON_MAX];
    (void)snprintf(msg, sizeof(msg),
                   "TUN interface configuration failed (errno=%d); "
                   "degraded to socks5_only mode",
                   err);
    return dev_degrade_locked(msg, actual_out, actual_cap, reason_out,
                              reason_cap);
}

static enum mesh_tun_mode dev_open_path(
    const char *dev_path, const char *ifname_opt,
    const struct mesh_overlay_ip *local_ip, char *actual_out,
    size_t actual_cap, char *reason_out, size_t reason_cap)
{
    mesh_tun_close_device();
    dev_lock();
#ifdef __linux__
    const char *dev = (dev_path && dev_path[0]) ? dev_path : "/dev/net/tun";
    const char *req_name =
        (ifname_opt && ifname_opt[0]) ? ifname_opt : "z23tun0";
    int fd = open(dev, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        char msg[MESH_TUN_REASON_MAX];
        (void)snprintf(msg, sizeof(msg),
                       "%s unavailable (errno=%d); degraded to socks5_only "
                       "mode (no root required)",
                       dev, err);
        enum mesh_tun_mode m = dev_degrade_locked(
            msg, actual_out, actual_cap, reason_out, reason_cap);
        dev_unlock();
        LOG_INFO(TUN_DEV_TAG, "%s", msg);
        return m;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)(IFF_TUN | IFF_NO_PI);
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", req_name);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        int err = errno;
        (void)close(fd);
        char msg[MESH_TUN_REASON_MAX];
        (void)snprintf(msg, sizeof(msg),
                       "TUNSETIFF failed (errno=%d); degraded to socks5_only "
                       "mode (CAP_NET_ADMIN not granted)",
                       err);
        enum mesh_tun_mode m = dev_degrade_locked(
            msg, actual_out, actual_cap, reason_out, reason_cap);
        dev_unlock();
        LOG_INFO(TUN_DEV_TAG, "%s", msg);
        return m;
    }
    if (local_ip) {
        const struct dev_if_ops linux_ops = {
            .check_v4_conflict = linux_check_v4_conflict,
            .check_v6_conflict = linux_check_v6_conflict,
            .configure_v4 = linux_if_configure_v4,
            .configure_v6 = linux_if_configure_v6,
            .set_up = linux_if_set_up,
            .inspect_if = linux_if_inspect,
            .set_down = linux_if_set_down,
            .ctx = NULL,
        };
        enum mesh_tun_mode m = dev_apply_l3_locked(
            ifr.ifr_name, local_ip, &linux_ops, actual_out, actual_cap,
            reason_out, reason_cap);
        if (m != MESH_TUN_MODE_ACTIVE) {
            (void)close(fd);
            dev_unlock();
            LOG_INFO(TUN_DEV_TAG, "%s", g_dev_reason);
            return m;
        }
        g_dev_fd = fd;
        dev_unlock();
        LOG_INFO(TUN_DEV_TAG, "opened and configured TUN interface %s (mtu=%u)",
                 g_dev_ifname, (unsigned)g_dev_mtu);
        return MESH_TUN_MODE_ACTIVE;
    }
    g_dev_fd = fd;
    g_dev_mode = MESH_TUN_MODE_ACTIVE;
    g_dev_configured = false;
    g_dev_mtu = (uint16_t)MESH_OVERLAY_MTU;
    (void)snprintf(g_dev_ifname, sizeof(g_dev_ifname), "%s", ifr.ifr_name);
    g_dev_reason[0] = '\0';
    dev_copy_out(actual_out, actual_cap, g_dev_ifname);
    dev_copy_out(reason_out, reason_cap, "");
    dev_unlock();
    LOG_INFO(TUN_DEV_TAG, "opened TUN interface %s", g_dev_ifname);
    return MESH_TUN_MODE_ACTIVE;
#else
    (void)dev_path;
    (void)ifname_opt;
    (void)local_ip;
    (void)dev_apply_l3_locked;
    enum mesh_tun_mode m = dev_degrade_locked(
        "kernel /dev/net/tun unsupported on this platform; using "
        "zero-privilege socks5_only mode",
        actual_out, actual_cap, reason_out, reason_cap);
    dev_unlock();
    return m;
#endif
}

enum mesh_tun_mode mesh_tun_open_configured(
    const char *ifname_opt, const struct mesh_overlay_ip *local_ip,
    char *actual_ifname_out, size_t actual_cap, char *reason_out,
    size_t reason_cap)
{
    return dev_open_path("/dev/net/tun", ifname_opt, local_ip,
                         actual_ifname_out, actual_cap, reason_out, reason_cap);
}

enum mesh_tun_mode mesh_tun_open(const char *ifname_opt,
                                 char *actual_ifname_out, size_t actual_cap,
                                 char *reason_out, size_t reason_cap)
{
    return dev_open_path("/dev/net/tun", ifname_opt, NULL, actual_ifname_out,
                         actual_cap, reason_out, reason_cap);
}

void mesh_tun_set_socks5_only(const char *reason_opt)
{
    mesh_tun_close_device();
    dev_lock();
    g_dev_mode = MESH_TUN_MODE_SOCKS5_ONLY;
    (void)snprintf(g_dev_reason, sizeof(g_dev_reason), "%s",
                   (reason_opt && reason_opt[0])
                       ? reason_opt
                       : "socks5_only mode (no privileged TUN requested)");
    dev_unlock();
}

void mesh_tun_dev_write(const uint8_t *pkt, size_t len)
{
#ifdef __linux__
    if (!pkt || len == 0)
        return;
    dev_lock();
    if (g_dev_mode == MESH_TUN_MODE_ACTIVE && g_dev_fd >= 0) {
        /* g_dev_fd is O_NONBLOCK; hold dev_lock across write so close cannot
         * race with or recycle the descriptor. */
        ssize_t written = write(g_dev_fd, pkt, len);
        (void)written;
    }
    dev_unlock();
#else
    (void)pkt;
    (void)len;
#endif
}

void mesh_tun_dev_snapshot(enum mesh_tun_mode *mode_out, bool *configured_out,
                           bool *ipv4_ready_out, bool *ipv6_ready_out,
                           uint16_t *mtu_out,
                           char ifname_out[MESH_TUN_IFNAME_MAX],
                           char reason_out[MESH_TUN_REASON_MAX])
{
    dev_lock();
    if (mode_out)
        *mode_out = g_dev_mode;
    if (configured_out)
        *configured_out = g_dev_configured;
    if (ipv4_ready_out)
        *ipv4_ready_out = g_dev_ipv4_ready;
    if (ipv6_ready_out)
        *ipv6_ready_out = g_dev_ipv6_ready;
    if (mtu_out)
        *mtu_out = g_dev_mtu;
    if (ifname_out)
        (void)snprintf(ifname_out, MESH_TUN_IFNAME_MAX, "%s", g_dev_ifname);
    if (reason_out)
        (void)snprintf(reason_out, MESH_TUN_REASON_MAX, "%s", g_dev_reason);
    dev_unlock();
}

void mesh_tun_pump_device(const struct mesh_overlay_table *table)
{
#ifdef __linux__
    if (!table)
        return;
    for (size_t i = 0; i < MESH_TUN_READS_PER_PUMP; i++) {
        uint8_t pkt[MESH_OVERLAY_MTU];
        ssize_t n = -1;
        dev_lock();
        if (g_dev_mode == MESH_TUN_MODE_ACTIVE && g_dev_fd >= 0)
            n = read(g_dev_fd, pkt, sizeof(pkt));
        dev_unlock();
        if (n <= 0)
            return;
        (void)mesh_tun_send_packet(pkt, (size_t)n, table);
    }
#else
    (void)table;
#endif
}

#ifdef ZCL_TESTING
int mesh_tun_test_route_line_check(const char *line, const char *self_ifname,
                                   char *conflict_out, size_t conflict_cap)
{
    dev_copy_out(conflict_out, conflict_cap, "");
    return tun_route_line_check_cgnat(line, self_ifname, conflict_out,
                                      conflict_cap);
}

int mesh_tun_test_v6_route_line_check(const char *line,
                                      const char *self_ifname,
                                      char *conflict_out, size_t conflict_cap)
{
    dev_copy_out(conflict_out, conflict_cap, "");
    return tun_v6_route_line_check(line, self_ifname, conflict_out,
                                   conflict_cap);
}

enum mesh_tun_mode mesh_tun_test_open_path(const char *dev_path,
                                           const char *ifname_opt,
                                           char *actual_out, size_t actual_cap,
                                           char *reason_out, size_t reason_cap)
{
    return dev_open_path(dev_path, ifname_opt, NULL, actual_out, actual_cap,
                         reason_out, reason_cap);
}

enum mesh_tun_mode mesh_tun_test_configure_active(
    const char *ifname, const struct mesh_overlay_ip *local_ip,
    const struct mesh_tun_test_if_ops *ops, char *actual_out,
    size_t actual_cap, char *reason_out, size_t reason_cap)
{
    mesh_tun_close_device();
    if (!ifname || !ifname[0] || !ops || !ops->configure_v4 || !ops->set_up)
        return MESH_TUN_MODE_SOCKS5_ONLY;
    dev_lock();
    g_test_if_ops = *ops;
    g_test_if_ops_set = true;
    const struct dev_if_ops dev_ops = {
        .check_v4_conflict = ops->check_v4_conflict,
        .check_v6_conflict = ops->check_v6_conflict,
        .configure_v4 = ops->configure_v4,
        .configure_v6 = ops->configure_v6,
        .set_up = ops->set_up,
        .inspect_if = ops->inspect_if,
        .set_down = ops->set_down,
        .ctx = ops->ctx,
    };
    enum mesh_tun_mode m = dev_apply_l3_locked(
        ifname, local_ip, &dev_ops, actual_out, actual_cap, reason_out,
        reason_cap);
    if (m != MESH_TUN_MODE_ACTIVE) {
        g_test_if_ops_set = false;
        memset(&g_test_if_ops, 0, sizeof(g_test_if_ops));
    }
    dev_unlock();
    return m;
}
#endif
