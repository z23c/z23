/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: decide when z23-bootstrap uses the signed platform index, and
 * fetch that index over loopback HTTP only while a test origin is in force.
 * Checked-in pins stay an empty sentinel. This file never fetches pins.
 */
#ifndef Z23_BOOTSTRAP_PINDEX_DEFAULTS_H
#define Z23_BOOTSTRAP_PINDEX_DEFAULTS_H

#include <stdbool.h>
#include <stddef.h>

struct pdx_resolve_request {
    const char *index_url;       /* explicit, or NULL when unset */
    const char *sig_url;
    const char *pins_file;
    const char *origin;          /* Z23_INSTALL_TEST_ORIGIN, or NULL */
    const char *default_origin;  /* compiled-in https://z23.sh */
    const char *baked_pins;      /* compiled-in zrs1 block, may be empty */
};

struct pdx_resolve_result {
    const char *index_url;
    const char *sig_url;
    const char *pins_compiled; /* baked text when it, not a file, is the pin set */
    const char *refuse;        /* set when the return is negative */
};

/* 1: signed index (URLs filled). 0: explicit legacy pin channels.
 * -1: fail closed; refuse names the reason. */
int pdx_resolve_release(const struct pdx_resolve_request *req,
                        struct pdx_resolve_result *out);

/* True when both are http(s) URLs with the same origin: ASCII
 * case-insensitive host and explicit or default port (443 https, 80 http).
 * An IPv6 host is the address inside the brackets. Compressed and expanded
 * literals compare as the same 16-byte address. */
bool pdx_pins_same_origin(const char *pins_spec, const char *other_url);

/* True when an http(s) pin URL must be refused. That is an unparseable
 * http(s) pin URL, or one whose origin matches the index URL or any
 * comma-separated signature URL. A local pin path returns false. */
bool pdx_pins_origin_rejected(const char *pins_spec, const char *index_url,
                              const char *sig_urls);

/* Loopback HTTP GET. test_urls false, a non-loopback host, or a non-200
 * status returns false and leaves *body NULL. Production https:// stays
 * on the TLS client. */
bool pdx_fetch_loopback_http(const char *url, size_t max_bytes, int timeout_ms,
                             bool test_urls, char **body, size_t *body_len);

#endif
