/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Deferred HTTPS start owned by the engine. The engine holds the configured
 * HTTPS and HTTP ports, so the deferred start replays those ports (core's
 * https_deferred_set/check start on the default 8443/8080 and lose them). */

#include "services/https_deferred_start.h"
#include "net/https_server.h"
#include "util/log_macros.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define DEFERRED_TAG "https_deferred_start"

static char g_deferred_cert[1024];
static char g_deferred_key[1024];
static char g_deferred_host[256];
static int g_deferred_https_port;
static int g_deferred_http_port;
static char g_deferred_bind[64];
static _Atomic bool g_deferred_pending = false;

static https_deferred_start_fn g_starter = NULL;

/* The one announced Explorer URL, the canonical source `z23 status` reads.
 * g_url_mu is held only for fixed-size buffer copies (never across a call
 * or a return), so a status read never waits on anything but a memcpy. */
static char g_announced_explorer_url[512];
static pthread_mutex_t g_url_mu = PTHREAD_MUTEX_INITIALIZER;

/* Test seam for the running check; NULL in production, where
 * https_server_is_running() is consulted directly. */
static bool (*g_running_probe)(void) = NULL;

static bool port_in_range(int port)
{
    return port >= 1 && port <= 65535;
}

static struct zcl_result refuse_logged(struct zcl_result refusal)
{
    LOG_ERROR(DEFERRED_TAG, "%s", refusal.message);
    return refusal;
}

static bool start_with_stored_ports(const char *cert, const char *key,
                                    const char *host, int https_port,
                                    int http_port, const char *bind_address)
{
    if (g_starter)
        return g_starter(cert, key, host, https_port, http_port,
                         bind_address);
    return https_server_start_on_port(cert, key, host, https_port, http_port,
                                      bind_address);
}

struct zcl_result https_deferred_start_set(const char *cert_path,
                                           const char *key_path,
                                           const char *hostname,
                                           int https_port, int http_port,
                                           const char *bind_address)
{
    if (!cert_path || !key_path)
        return refuse_logged(ZCL_ERR(-1, "deferred HTTPS start refused: "
                                     "cert_path and key_path must be set"));
    if (!port_in_range(https_port) || !port_in_range(http_port))
        return refuse_logged(ZCL_ERR(-1, "deferred HTTPS start refused: "
                                     "https_port and http_port must be in "
                                     "1..65535 (https=%d http=%d)",
                                     https_port, http_port));
    if (strlen(cert_path) >= sizeof(g_deferred_cert) ||
        strlen(key_path) >= sizeof(g_deferred_key) ||
        (hostname && strlen(hostname) >= sizeof(g_deferred_host)) ||
        (bind_address && strlen(bind_address) >= sizeof(g_deferred_bind)))
        return refuse_logged(ZCL_ERR(-1, "deferred HTTPS start refused: "
                                     "cert and key paths must be under %zu "
                                     "bytes and the hostname under %zu",
                                     sizeof(g_deferred_cert),
                                     sizeof(g_deferred_host)));
    snprintf(g_deferred_cert, sizeof(g_deferred_cert), "%s", cert_path);
    snprintf(g_deferred_key, sizeof(g_deferred_key), "%s", key_path);
    snprintf(g_deferred_host, sizeof(g_deferred_host), "%s",
             hostname ? hostname : "");
    snprintf(g_deferred_bind, sizeof(g_deferred_bind), "%s",
             bind_address ? bind_address : "");
    g_deferred_https_port = https_port;
    g_deferred_http_port = http_port;
    atomic_store(&g_deferred_pending, true);
    printf("HTTPS: deferred start queued (will start when synced)\n");
    return ZCL_OK;
}

struct zcl_result https_deferred_start_pending(bool *pending)
{
    if (!pending)
        return ZCL_ERR(-1, "deferred HTTPS start pending query needs a "
                       "non-NULL out pointer");
    *pending = atomic_load(&g_deferred_pending);
    return ZCL_OK;
}

/* An everyday user cannot click a wildcard or empty listen address. */
static bool host_is_clickable(const char *host)
{
    return host && host[0] && strcmp(host, "0.0.0.0") != 0 &&
           strcmp(host, "::") != 0 && strcmp(host, "*") != 0;
}

/* Pick the host a browser can open: the explicit hostname, else the bind
 * address, else local loopback. A chosen IPv6 literal that is not already
 * bracketed is copied into bracketed with brackets so the URL stays
 * parseable; anything without a colon is used as-is. Returns NULL only
 * when that bracketed copy does not fit. */
static const char *explorer_host_pick(const char *hostname,
                                      const char *bind_address,
                                      char *bracketed, size_t bracketed_cap)
{
    const char *host = host_is_clickable(hostname) ? hostname
        : host_is_clickable(bind_address) ? bind_address
        : "127.0.0.1";
    if (strchr(host, ':') && host[0] != '[') {
        int bn = snprintf(bracketed, bracketed_cap, "[%s]", host);
        if (bn < 0 || (size_t)bn >= bracketed_cap)
            return NULL;
        return bracketed;
    }
    return host;
}

struct zcl_result https_explorer_format_url(const char *hostname,
                                            const char *bind_address,
                                            int https_port, char *out,
                                            size_t cap)
{
    if (!out || cap == 0)
        return ZCL_ERR(-1, "explorer URL needs a non-NULL buffer with room "
                       "for the URL");
    if (!port_in_range(https_port)) {
        out[0] = '\0';
        return ZCL_ERR(-1, "explorer URL needs https_port in 1..65535 "
                       "(got %d)", https_port);
    }
    /* 2 brackets over the 256-byte hostname ceiling covers any stored host. */
    char bracketed[259];
    const char *host = explorer_host_pick(hostname, bind_address, bracketed,
                                          sizeof bracketed);
    if (!host) {
        out[0] = '\0';
        return ZCL_ERR(-1, "explorer URL host does not fit its bracket "
                       "buffer");
    }
    int n = https_port == 443
        ? snprintf(out, cap, "https://%s/explorer", host)
        : snprintf(out, cap, "https://%s:%d/explorer", host, https_port);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return ZCL_ERR(-1, "explorer URL does not fit in %zu bytes", cap);
    }
    return ZCL_OK;
}

void https_explorer_announce_ready(const char *hostname,
                                   const char *bind_address, int https_port)
{
    char url[512];
    struct zcl_result r = https_explorer_format_url(hostname, bind_address,
                                                    https_port, url,
                                                    sizeof url);
    if (!r.ok) {
        LOG_ERROR(DEFERRED_TAG, "%s", r.message);
        return;
    }
    /* Record BEFORE the banner so the URL is visible to a status read the
     * moment the operator sees the line. Same 512-byte budget as url, so
     * the copy cannot truncate. */
    pthread_mutex_lock(&g_url_mu);
    snprintf(g_announced_explorer_url, sizeof g_announced_explorer_url,
             "%s", url);
    pthread_mutex_unlock(&g_url_mu);
    printf("Explorer UI: %s\n", url);
    LOG_INFO(DEFERRED_TAG, "Explorer UI ready at %s", url);
}

void https_explorer_clear_ready(void)
{
    pthread_mutex_lock(&g_url_mu);
    g_announced_explorer_url[0] = '\0';
    pthread_mutex_unlock(&g_url_mu);
}

struct zcl_result https_explorer_current_url(char *out, size_t cap,
                                             bool *active)
{
    if (!out || cap == 0 || !active) {
        if (active)
            *active = false;
        if (out && cap > 0)
            out[0] = '\0';
        return ZCL_ERR(-1, "explorer URL query needs a non-NULL out buffer "
                       "with room and a non-NULL active flag");
    }
    *active = false;
    out[0] = '\0';

    bool running = g_running_probe ? g_running_probe()
                                   : https_server_is_running();
    if (!running)
        return ZCL_OK;

    /* Copy under the mutex, decide after the unlock: no hidden return and
     * no branch can ever run with the lock held. */
    char announced[sizeof g_announced_explorer_url];
    pthread_mutex_lock(&g_url_mu);
    memcpy(announced, g_announced_explorer_url, sizeof announced);
    pthread_mutex_unlock(&g_url_mu);

    if (announced[0] != '\0') {
        size_t need = strlen(announced);
        if (need >= cap)
            return ZCL_ERR(-1, "announced explorer URL does not fit in %zu "
                           "bytes", cap);
        memcpy(out, announced, need + 1);
        *active = true;
        return ZCL_OK;
    }

    /* Server running with nothing announced yet (an outside start): fall
     * back to the live bound port, else the usual 8443. The formatter
     * empties out on refusal, so *active stays false — fail-closed. */
    int port = https_server_port();
    struct zcl_result r = https_explorer_format_url(
        NULL, NULL, port > 0 ? port : 8443, out, cap);
    if (r.ok)
        *active = true;
    return r;
}

void https_deferred_start_check(void)
{
    if (!atomic_load(&g_deferred_pending) || https_server_is_running())
        return;
    atomic_store(&g_deferred_pending, false);
    printf("HTTPS: starting deferred server (node synced)\n");
    if (start_with_stored_ports(g_deferred_cert, g_deferred_key,
                                g_deferred_host[0] ? g_deferred_host : NULL,
                                g_deferred_https_port,
                                g_deferred_http_port,
                                g_deferred_bind)) {
        https_explorer_announce_ready(
            g_deferred_host[0] ? g_deferred_host : NULL,
            g_deferred_bind[0] ? g_deferred_bind : NULL,
            g_deferred_https_port);
    } else {
        LOG_ERROR(DEFERRED_TAG, "deferred HTTPS start failed on port %d",
                  g_deferred_https_port);
    }
}

#ifdef ZCL_TESTING
void https_deferred_start_set_starter_for_testing(https_deferred_start_fn fn)
{
    g_starter = fn;
}

void https_explorer_set_running_probe_for_testing(bool (*fn)(void))
{
    g_running_probe = fn;
}
#endif
