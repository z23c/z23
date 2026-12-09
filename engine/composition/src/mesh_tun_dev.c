/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Optional Linux /dev/net/tun device lifecycle with graceful
 * unprivileged fallback to socks5_only mode.
 */

#include "mesh_tun_internal.h"
#include "config/mesh_tun.h"

#include "util/log_macros.h"
#include "util/sync.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif

#define TUN_DEV_TAG "net.mesh_tun_dev"
#define MESH_TUN_READS_PER_PUMP 16u

static zcl_mutex_t g_dev_lock;
static zcl_once_t g_dev_once = ZCL_ONCE_INIT;
static enum mesh_tun_mode g_dev_mode = MESH_TUN_MODE_OFF;
static char g_dev_ifname[MESH_TUN_IFNAME_MAX];
static char g_dev_reason[MESH_TUN_REASON_MAX];
static int g_dev_fd = -1;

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
    g_dev_ifname[0] = '\0';
    (void)snprintf(g_dev_reason, sizeof(g_dev_reason), "%s", reason);
    dev_copy_out(actual_out, actual_cap, "");
    dev_copy_out(reason_out, reason_cap, g_dev_reason);
    return MESH_TUN_MODE_SOCKS5_ONLY;
}

void mesh_tun_close_device(void)
{
    dev_lock();
#ifdef __linux__
    if (g_dev_fd >= 0) {
        (void)close(g_dev_fd);
        g_dev_fd = -1;
    }
#else
    g_dev_fd = -1;
#endif
    g_dev_mode = MESH_TUN_MODE_OFF;
    g_dev_ifname[0] = '\0';
    g_dev_reason[0] = '\0';
    dev_unlock();
}

static enum mesh_tun_mode dev_open_path(
    const char *dev_path, const char *ifname_opt, char *actual_out,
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
    g_dev_fd = fd;
    g_dev_mode = MESH_TUN_MODE_ACTIVE;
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
    enum mesh_tun_mode m = dev_degrade_locked(
        "kernel /dev/net/tun unsupported on this platform; using "
        "zero-privilege socks5_only mode",
        actual_out, actual_cap, reason_out, reason_cap);
    dev_unlock();
    return m;
#endif
}

enum mesh_tun_mode mesh_tun_open(const char *ifname_opt,
                                 char *actual_ifname_out, size_t actual_cap,
                                 char *reason_out, size_t reason_cap)
{
    return dev_open_path("/dev/net/tun", ifname_opt, actual_ifname_out,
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

void mesh_tun_dev_snapshot(enum mesh_tun_mode *mode_out,
                           char ifname_out[MESH_TUN_IFNAME_MAX],
                           char reason_out[MESH_TUN_REASON_MAX])
{
    dev_lock();
    if (mode_out)
        *mode_out = g_dev_mode;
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
enum mesh_tun_mode mesh_tun_test_open_path(const char *dev_path,
                                           const char *ifname_opt,
                                           char *actual_out, size_t actual_cap,
                                           char *reason_out, size_t reason_cap)
{
    return dev_open_path(dev_path, ifname_opt, actual_out, actual_cap,
                         reason_out, reason_cap);
}
#endif
