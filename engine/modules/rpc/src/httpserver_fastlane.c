/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: allowlist and non-blocking peek classifier for the RPC reserved
 * fast lane. */

#include "httpserver_fastlane.h"

#include "rpc/httpserver.h"
#include "rpc/protocol.h"
#include <string.h>
#include <strings.h>
#if !defined(_WIN32)
#include <sys/socket.h>
#endif

#define FASTLANE_PEEK_CAP 4096

/* dumpstate status_frontdoor composes only atomics, trylock reads and the
 * in-memory blocker registry (engine/controllers/src/status_frontdoor.c,
 * guarded by the check_dumper_never_blocks lint). Other dumpstate keys are
 * not proven lock-free and stay on the general workers. */
/* Argument-free chain/peer reads whose handlers never touch node.db or a
 * lock held across disk IO:
 *   getblockcount       reducer_frontier_provable_tip_cached(), a lock-free
 *                       atomic (blockchain_controller_blocks.c)
 *   getbestblockhash    the same atomic, the in-memory active chain, and a
 *                       node.db fallback that only try-enters the connection
 *                       mutex for 50 ms and then answers "unresolved"
 *   getconnectioncount  one short cs_nodes critical section (the P2P hot
 *                       lock, never held across IO)
 * They ride the reserved lane so a stalled disk that parks every general
 * worker in a node.db-dependent call (the 2026-11-02 r1 wedge) cannot also
 * starve them behind the accept queue. getnetworkinfo is not listed: it
 * walks peer lifecycle state that is not proven lock-free. */
static bool fastlane_argless_read(const char *method)
{
    static const char *const reads[] = {
        "getblockcount", "getbestblockhash", "getconnectioncount",
    };
    for (size_t i = 0; i < sizeof(reads) / sizeof(reads[0]); i++) {
        if (strcmp(method, reads[i]) == 0)
            return true;
    }
    return false;
}

bool rpc_http_fastlane_allows(const char *method,
                              const struct json_value *params)
{
    if (method == NULL || params == NULL)
        return false;
    if (fastlane_argless_read(method))
        return params->type == JSON_ARR && json_size(params) == 0;
    if (strcmp(method, "dumpstate") != 0)
        return false;
    if (params->type != JSON_ARR || json_size(params) != 1)
        return false;
    const char *key = json_get_str(json_at(params, 0));
    return key != NULL && strcmp(key, "status_frontdoor") == 0;
}

bool rpc_http_test_fastlane_allows(const char *method, const char *params_json)
{
    struct json_value params;
    json_init(&params);
    bool ok = params_json != NULL &&
              json_read(&params, params_json, strlen(params_json)) &&
              rpc_http_fastlane_allows(method, &params);
    json_free(&params);
    return ok;
}

static bool fastlane_ows(char c)
{
    return c == ' ' || c == '\t';
}

static long fastlane_length_value(const char *p, const char *end)
{
    while (p < end && fastlane_ows(*p))
        p++;
    const char *digits = p;
    long value = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        int digit = *p++ - '0';
        if (value > (FASTLANE_PEEK_CAP - digit) / 10)
            return -1;
        value = value * 10 + digit;
    }
    if (p == digits)
        return -1;
    while (p < end && fastlane_ows(*p))
        p++;
    return p == end ? value : -1;
}

/* Content-Length of the header block [buf, buf+hdr_len), or -1. A repeated
 * Content-Length (even an equal one) is ambiguous: the general dispatch path
 * keeps the last value, so a first value that passes this classifier can
 * leave the reserved worker waiting for bytes that never arrive. Refuse it. */
static long fastlane_content_length(const char *buf, size_t hdr_len)
{
    long found = -1;
    bool seen = false;
    for (const char *p = buf; p < buf + hdr_len; ) {
        const char *eol = memchr(p, '\n', (size_t)(buf + hdr_len - p));
        if (eol == NULL || eol == p || eol[-1] != '\r')
            return -1;
        if ((size_t)(eol - p) >= 18 &&
            strncasecmp(p, "Transfer-Encoding:", 18) == 0)
            return -1;
        if ((size_t)(eol - p) >= 15 && strncasecmp(p, "Content-Length:", 15) == 0) {
            if (seen)
                return -1;
            seen = true;
            found = fastlane_length_value(p + 15, eol - 1);
            if (found < 0)
                return -1;
        }
        p = eol + 1;
    }
    return found;
}

static bool fastlane_body_allowed(const char *body, size_t len)
{
    struct json_value request;
    json_init(&request);
    struct json_request req;
    json_request_init(&req);
    bool allowed = json_read(&request, body, len) &&
                   json_request_parse(&req, &request) &&
                   rpc_http_fastlane_allows(req.method, &req.params);
    json_request_free(&req);
    json_cleanse_strings(&request);
    json_free(&request);
    return allowed;
}

/* Locate the terminator in the received bytes, including past any NUL so
 * the entire header block can be checked before interpreting its fields. */
static size_t fastlane_header_length(const char *buf, size_t got)
{
    for (size_t i = 0; i + 4 <= got; i++) {
        if (memcmp(buf + i, "\r\n\r\n", 4) == 0)
            return i + 4;
    }
    return 0;
}

/* Classifies the peeked bytes [buf, buf+got). */
static bool fastlane_peek_matches(const char *buf, size_t got)
{
    if (got < 5 || strncmp(buf, "POST ", 5) != 0)
        return false;
    size_t hdr_len = fastlane_header_length(buf, got);
    if (hdr_len == 0 || memchr(buf, '\0', hdr_len) != NULL)
        return false;
    long clen = fastlane_content_length(buf, hdr_len);
    if (clen <= 0 || (size_t)clen > got - hdr_len)
        return false;
    return fastlane_body_allowed(buf + hdr_len, (size_t)clen);
}

bool rpc_http_test_fastlane_peek_matches(const char *raw)
{
    return raw != NULL && fastlane_peek_matches(raw, strlen(raw));
}

bool rpc_http_fastlane_conn_matches(const struct rpc_conn *conn)
{
#if defined(_WIN32)
    (void)conn;
    return false;
#else
    /* A TLS connection queued before its handshake must never ride the
     * reserved lane: its first bytes are a ClientHello (or nothing),
     * not classifiable HTTP, and the fast worker never runs the
     * handshake. */
    if (conn->tls_pending || conn->ssl != NULL ||
        conn->fd == PLATFORM_SOCKET_INVALID)
        return false;
    char buf[FASTLANE_PEEK_CAP + 1];
    ssize_t got = recv(conn->fd, buf, FASTLANE_PEEK_CAP,
                       MSG_PEEK | MSG_DONTWAIT);
    if (got < 0)
        return false;
    buf[got] = 0;
    bool matches = fastlane_peek_matches(buf, (size_t)got);
    memory_cleanse(buf, sizeof(buf));
    return matches;
#endif
}
