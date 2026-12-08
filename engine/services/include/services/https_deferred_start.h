/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Deferred HTTPS start owned by the engine. The engine holds the configured
 * HTTPS and HTTP ports, so the deferred start must replay those ports. */

#ifndef ZCL_SERVICES_HTTPS_DEFERRED_START_H
#define ZCL_SERVICES_HTTPS_DEFERRED_START_H

#include "base/result.h"

#include <stdbool.h>
#include <stddef.h>

typedef bool (*https_deferred_start_fn)(const char *cert_path,
                                        const char *key_path,
                                        const char *hostname,
                                        int https_port, int http_port,
                                        const char *bind_address);

/* Queue an HTTPS start for when the node is synced. Refuses (returns a
 * non-ok result with the reason, nothing queued) when a path is NULL or a
 * port is outside 1..65535. bind_address is stored with the ports and handed to the start; NULL or
 * empty listens on every interface. */
struct zcl_result https_deferred_start_set(const char *cert_path,
                                           const char *key_path,
                                           const char *hostname,
                                           int https_port, int http_port,
                                           const char *bind_address);

/* Start the queued server with the stored ports when it is pending and not
 * already running. Clears the pending flag before starting. */
void https_deferred_start_check(void);

/* Writes true to *pending while a deferred start is queued and has not yet
 * fired. Fails (non-ok, *pending untouched) only when pending is NULL. */
struct zcl_result https_deferred_start_pending(bool *pending);

/* Canonical Explorer URL formatter. Writes "https://<host>/explorer" (port
 * 443) or "https://<host>:<https_port>/explorer" into out and returns ZCL_OK.
 * The clickable host is hostname when it names an address a browser can
 * open, else bind_address (a bare IPv6 literal gains brackets), else
 * 127.0.0.1. Empties out and returns a non-ok result when out is NULL, cap
 * is 0, https_port is outside 1..65535, or the URL does not fit in cap. */
struct zcl_result https_explorer_format_url(const char *hostname,
                                            const char *bind_address,
                                            int https_port, char *out,
                                            size_t cap);

/* One everyday-user stdout line for an Explorer that just started
 * listening: "Explorer UI: <url>". Silently skips the banner when the
 * formatter refuses the inputs. */
void https_explorer_announce_ready(const char *hostname,
                                   const char *bind_address, int https_port);

#ifdef ZCL_TESTING
/* Replace the start call (tests record arguments without binding sockets).
 * NULL restores https_server_start_on_port. */
void https_deferred_start_set_starter_for_testing(https_deferred_start_fn fn);
#endif

#endif
