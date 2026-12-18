/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: default z23-bootstrap onto z23-pindex-v1 when a zrs1 pin set is
 * configured, and refuse when the compiled-in block is still the empty
 * sentinel. Loopback HTTP exists so a test origin can serve the index
 * without weakening TLS for any other host.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "install/bootstrap_pindex_defaults.h"

#include "base/safe_alloc.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

static const char k_pdx_refuse_partial[] =
    "the signed platform-index mode needs the index, its signature "
    "and the pinned release keys together: set Z23_RELEASE_INDEX_URL, "
    "Z23_RELEASE_INDEX_SIG_URL and Z23_RELEASE_PINS_FILE";

static const char k_pdx_refuse_unconfigured[] =
    "no release zrs1 pins are configured for the signed platform index. "
    "This build's compiled-in pin block is the unconfigured sentinel, and "
    "Z23_RELEASE_PINS_FILE is unset. Refusing to install: z23 will not "
    "fall back to an unverified z23-pin-v1 record or fetch pins from the "
    "release origin. Stage a real zrs1 pin set at front-door build time "
    "with -DZ23_BOOTSTRAP_ZRS1_PINS=\"require-pq\\nzrs1 ...\", or set "
    "Z23_RELEASE_PINS_FILE to a local pin file obtained outside that origin";

static const char k_pdx_refuse_origin[] =
    "could not build the default signed platform-index URLs from the "
    "release origin";

static char g_pdx_index_url[1200];
static char g_pdx_sig_url[1200];

static bool pdx_pins_configured(const char *text)
{
    if (text == NULL)
        return false;
    for (const char *p = text; *p != '\0'; p++) {
        if (*p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
            return true;
    }
    return false;
}

static bool pdx_env_nonempty(const char *name)
{
    const char *v = getenv(name);
    return v != NULL && *v != '\0';
}

/* Explicit pin-channel overrides keep the pre-index judgement reachable
 * for the front-door selftest. A curl | sh pipe sets none of these. */
static bool pdx_legacy_channels(void)
{
    static const char *const names[] = {
        "Z23_INSTALL_TEST_BAKED_PIN",
        "Z23_INSTALL_TEST_PIN_DNS",
        "Z23_INSTALL_TEST_DNS",
        "Z23_INSTALL_TEST_PIN_REPO_URL",
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (pdx_env_nonempty(names[i]))
            return true;
    }
    return false;
}

static bool pdx_write_default_urls(const struct pdx_resolve_request *req,
                                   struct pdx_resolve_result *out)
{
    const char *origin = req->origin;
    char base[1024];
    size_t n;
    int a;
    int b;

    if (origin == NULL || origin[0] == '\0')
        origin = req->default_origin;
    if (origin == NULL || origin[0] == '\0')
        return false;
    n = strlen(origin);
    while (n > 0 && origin[n - 1] == '/')
        n--;
    if (n == 0 || n >= sizeof base)
        return false;
    memcpy(base, origin, n);
    base[n] = '\0';
    a = snprintf(g_pdx_index_url, sizeof g_pdx_index_url,
                 "%s/release/z23-pindex-v1", base);
    b = snprintf(g_pdx_sig_url, sizeof g_pdx_sig_url,
                 "%s/release/z23-pindex-v1.sig", base);
    if (a < 0 || (size_t)a >= sizeof g_pdx_index_url || b < 0 ||
        (size_t)b >= sizeof g_pdx_sig_url)
        return false;
    out->index_url = g_pdx_index_url;
    out->sig_url = g_pdx_sig_url;
    return true;
}

static int pdx_resolve_unset_urls(const struct pdx_resolve_request *req,
                                  bool have_pins, const char *compiled,
                                  struct pdx_resolve_result *out)
{
    if (!have_pins) {
        if (pdx_legacy_channels())
            return 0;
        out->refuse = k_pdx_refuse_unconfigured;
        return -1;
    }
    if (!pdx_write_default_urls(req, out)) {
        out->refuse = k_pdx_refuse_origin;
        return -1;
    }
    out->pins_compiled = compiled;
    return 1;
}

static int pdx_resolve_with_pins(const struct pdx_resolve_request *req,
                                 bool have_pins, const char *compiled,
                                 struct pdx_resolve_result *out)
{
    if (req->index_url == NULL && req->sig_url == NULL)
        return pdx_resolve_unset_urls(req, have_pins, compiled, out);
    if (req->index_url == NULL || req->sig_url == NULL || !have_pins) {
        out->refuse = k_pdx_refuse_partial;
        return -1;
    }
    out->index_url = req->index_url;
    out->sig_url = req->sig_url;
    out->pins_compiled = compiled;
    return 1;
}

int pdx_resolve_release(const struct pdx_resolve_request *req,
                        struct pdx_resolve_result *out)
{
    bool baked;
    bool file;
    const char *compiled;

    if (req == NULL || out == NULL)
        return -1;
    memset(out, 0, sizeof *out);
    baked = pdx_pins_configured(req->baked_pins);
    file = req->pins_file != NULL && req->pins_file[0] != '\0';
    compiled = (!file && baked) ? req->baked_pins : NULL;
    return pdx_resolve_with_pins(req, file || baked, compiled, out);
}

/* Textual IPv6 host with no brackets and no zone id. Dotted and hex
 * IPv4-mapped tails are one address: ::ffff:192.0.2.1 and ::ffff:c000:201. */
static bool pdx_ipv6_bytes(const char *text, unsigned char out[16])
{
    if (text == NULL || text[0] == '\0')
        return false;
#if defined(_WIN32)
    return InetPtonA(AF_INET6, text, out) == 1;
#else
    return inet_pton(AF_INET6, text, out) == 1;
#endif
}

static bool pdx_host_eq(const char *a, const char *b)
{
    unsigned char aa[16];
    unsigned char bb[16];

    /* [::1] and [0:0:0:0:0:0:0:1] are one address. Names stay textual. */
    if (pdx_ipv6_bytes(a, aa) && pdx_ipv6_bytes(b, bb))
        return memcmp(aa, bb, 16) == 0;
    for (;;) {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb)
            return false;
        if (ca == '\0')
            return true;
        a++;
        b++;
    }
}

static bool pdx_parse_port(const char *begin, const char *end, int *port)
{
    unsigned v = 0;

    if (begin >= end)
        return false;
    for (const char *d = begin; d < end; d++) {
        if (*d < '0' || *d > '9')
            return false;
        v = v * 10u + (unsigned)(*d - '0');
        if (v > 65535u)
            return false;
    }
    if (v == 0)
        return false;
    *port = (int)v;
    return true;
}

static bool pdx_is_http_url(const char *url)
{
    return url != NULL && (strncmp(url, "https://", 8) == 0 ||
                           strncmp(url, "http://", 7) == 0);
}

/* Host bytes only. Rejects empty, oversized, and ASCII controls or space. */
static bool pdx_copy_host(const char *begin, const char *end, char *out,
                          size_t cap)
{
    size_t n = (size_t)(end - begin);
    size_t i;

    if (begin > end || n == 0 || n >= cap)
        return false;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)begin[i];
        if (c <= 0x20u || c == 0x7fu)
            return false;
        out[i] = (char)c;
    }
    out[n] = '\0';
    return true;
}

struct pdx_origin {
    char host[256];
    int port;
};

/* Origin is host + port. Brackets are URL syntax, not part of an IPv6 host.
 * An omitted port is 443 for https and 80 for http. */
static bool pdx_scheme(const char *url, const char **rest, int *default_port)
{
    if (url == NULL)
        return false;
    if (strncmp(url, "https://", 8) == 0) {
        *rest = url + 8;
        *default_port = 443;
        return true;
    }
    if (strncmp(url, "http://", 7) == 0) {
        *rest = url + 7;
        *default_port = 80;
        return true;
    }
    return false;
}

static const char *pdx_auth_cut(const char *p, const char *end)
{
    for (const char *s = p; s < end; s++) {
        if (*s == '/' || *s == '?' || *s == '#')
            return s;
    }
    return end;
}

static bool pdx_auth_dirty(const char *begin, const char *end)
{
    for (const char *s = begin; s < end; s++) {
        unsigned char c = (unsigned char)*s;
        if (c <= 0x20u || c == 0x7fu)
            return true;
    }
    return false;
}

static const char *pdx_last_at(const char *begin, const char *end)
{
    const char *at = NULL;

    for (const char *s = begin; s < end; s++) {
        if (*s == '@')
            at = s;
    }
    return at;
}

static bool pdx_origin_bracket(const char *p, const char *auth_end,
                               int default_port, struct pdx_origin *out)
{
    const char *rb = NULL;
    int port = 0;

    for (const char *s = p + 1; s < auth_end; s++) {
        if (*s == ']') {
            rb = s;
            break;
        }
    }
    if (rb == NULL || rb == p + 1)
        return false;
    if (!pdx_copy_host(p + 1, rb, out->host, sizeof out->host))
        return false;
    if (rb + 1 == auth_end) {
        out->port = default_port;
        return true;
    }
    if (rb[1] != ':')
        return false;
    if (!pdx_parse_port(rb + 2, auth_end, &port))
        return false;
    out->port = port;
    return true;
}

static bool pdx_origin_regname(const char *p, const char *auth_end,
                               int default_port, struct pdx_origin *out)
{
    const char *colon = NULL;
    int port = 0;

    for (const char *s = p; s < auth_end; s++) {
        if (*s != ':')
            continue;
        if (colon != NULL)
            return false;
        colon = s;
    }
    if (colon == NULL) {
        if (!pdx_copy_host(p, auth_end, out->host, sizeof out->host))
            return false;
        out->port = default_port;
        return true;
    }
    if (!pdx_copy_host(p, colon, out->host, sizeof out->host))
        return false;
    if (!pdx_parse_port(colon + 1, auth_end, &port))
        return false;
    out->port = port;
    return true;
}

static bool pdx_origin_parse(const char *url, struct pdx_origin *out)
{
    const char *p;
    const char *auth_end;
    const char *at;
    int default_port = 0;

    if (out == NULL || !pdx_scheme(url, &p, &default_port))
        return false;
    auth_end = pdx_auth_cut(p, p + strlen(p));
    if (pdx_auth_dirty(p, auth_end))
        return false;
    at = pdx_last_at(p, auth_end);
    if (at != NULL)
        p = at + 1;
    if (p >= auth_end)
        return false;
    if (*p == '[')
        return pdx_origin_bracket(p, auth_end, default_port, out);
    return pdx_origin_regname(p, auth_end, default_port, out);
}

static bool pdx_origin_eq(const struct pdx_origin *a, const struct pdx_origin *b)
{
    return a->port == b->port && pdx_host_eq(a->host, b->host);
}

bool pdx_pins_same_origin(const char *pins_spec, const char *other_url)
{
    struct pdx_origin pins;
    struct pdx_origin other;

    if (!pdx_origin_parse(pins_spec, &pins) || !pdx_origin_parse(other_url, &other))
        return false;
    return pdx_origin_eq(&pins, &other);
}

/* One trimmed comma-separated signature URL. An http(s) entry that does not
 * parse, or that shares the pin origin, rejects the pin set. */
static bool pdx_sig_entry_rejects(const struct pdx_origin *pins, const char *begin,
                                  const char *end)
{
    char url[2048];
    struct pdx_origin sig;
    size_t n;

    while (end > begin && (end[-1] == ' ' || end[-1] == '\t'))
        end--;
    while (begin < end && (*begin == ' ' || *begin == '\t'))
        begin++;
    if (begin == end)
        return true;
    n = (size_t)(end - begin);
    if (n >= sizeof url)
        return true;
    memcpy(url, begin, n);
    url[n] = '\0';
    if (!pdx_is_http_url(url))
        return false;
    if (!pdx_origin_parse(url, &sig))
        return true;
    return pdx_origin_eq(pins, &sig);
}

bool pdx_pins_origin_rejected(const char *pins_spec, const char *index_url,
                              const char *sig_urls)
{
    struct pdx_origin pins;
    const char *p;

    if (pins_spec == NULL || !pdx_is_http_url(pins_spec))
        return false;
    if (!pdx_origin_parse(pins_spec, &pins))
        return true;
    if (pdx_is_http_url(index_url)) {
        struct pdx_origin index;
        if (!pdx_origin_parse(index_url, &index) || pdx_origin_eq(&pins, &index))
            return true;
    }
    if (sig_urls == NULL || sig_urls[0] == '\0')
        return true;
    p = sig_urls;
    for (;;) {
        const char *comma = strchr(p, ',');
        const char *end = comma != NULL ? comma : p + strlen(p);
        if (pdx_sig_entry_rejects(&pins, p, end))
            return true;
        if (comma == NULL)
            return false;
        p = comma + 1;
    }
}

#if !defined(_WIN32)
struct pdx_http_url {
    char host[64];
    char path[768];
    int port;
};

static bool pdx_loopback_name(const char *host)
{
    return strcmp(host, "127.0.0.1") == 0 || strcmp(host, "localhost") == 0;
}

/* The request target is copied into the GET line. Whitespace or a control
 * byte would split that line, so the URL is refused before connect. */
static bool pdx_request_target_ok(const char *path)
{
    if (path == NULL || path[0] != '/')
        return false;
    for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
        if (*p <= 0x20u || *p == 0x7fu)
            return false;
    }
    return true;
}

static bool pdx_http_parse(const char *url, struct pdx_http_url *out)
{
    const char *p;
    const char *slash;
    const char *colon;
    size_t hlen;

    if (strncmp(url, "http://", 7) != 0)
        return false;
    p = url + 7;
    slash = strchr(p, '/');
    if (slash == NULL || slash == p)
        return false;
    colon = memchr(p, ':', (size_t)(slash - p));
    if (colon == NULL)
        return false;
    hlen = (size_t)(colon - p);
    if (hlen == 0 || hlen >= sizeof out->host)
        return false;
    memcpy(out->host, p, hlen);
    out->host[hlen] = '\0';
    if (!pdx_loopback_name(out->host))
        return false;
    if (!pdx_parse_port(colon + 1, slash, &out->port))
        return false;
    if (!pdx_request_target_ok(slash) || strlen(slash) >= sizeof out->path)
        return false;
    memcpy(out->path, slash, strlen(slash) + 1u);
    return true;
}

static bool pdx_wait_fd(int fd, short events, int timeout_ms)
{
    struct pollfd pfd;
    int rc;

    memset(&pfd, 0, sizeof pfd);
    pfd.fd = fd;
    pfd.events = events;
    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc > 0 && (pfd.revents & events) != 0;
}

static bool pdx_set_io_timeout(int fd, int timeout_ms)
{
    struct timeval tv;

    if (timeout_ms < 1)
        timeout_ms = 20000;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0)
        return false;
    return setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0;
}

static int pdx_http_connect(const struct pdx_http_url *u, int timeout_ms)
{
    int fd;
    int flags;
    int rc;
    int soerr = 0;
    socklen_t sl = sizeof soerr;
    struct sockaddr_in addr;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)u->port);
    addr.sin_addr.s_addr = htonl(0x7f000001);
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        return -1;
    }
    rc = connect(fd, (struct sockaddr *)&addr, sizeof addr);
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc < 0 && !pdx_wait_fd(fd, POLLOUT, timeout_ms)) {
        close(fd);
        return -1;
    }
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
        close(fd);
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags) != 0 || !pdx_set_io_timeout(fd, timeout_ms)) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool pdx_send_all(int fd, const char *buf, size_t n)
{
    size_t off = 0;

    while (off < n) {
        ssize_t w = send(fd, buf + off, n - off, 0);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return false;
        off += (size_t)w;
    }
    return true;
}

static bool pdx_http_send_get(int fd, const struct pdx_http_url *u)
{
    char req[1024];
    int n = snprintf(req, sizeof req,
                     "GET %s HTTP/1.1\r\nHost: %s:%d\r\n"
                     "Connection: close\r\nUser-Agent: z23-bootstrap/1\r\n\r\n",
                     u->path, u->host, u->port);
    if (n < 0 || (size_t)n >= sizeof req)
        return false;
    return pdx_send_all(fd, req, (size_t)n);
}

struct pdx_http_head {
    int status;
    size_t content_length;
    bool have_length;
    /* The first recv can include the whole body after the header. This
     * holds every byte of that read past the header, which is at most the
     * 8192-byte header buffer. */
    char extra[8192];
    size_t extra_len;
};

static bool pdx_ascii_digit(char c)
{
    return c >= '0' && c <= '9';
}

/* Status is exactly "HTTP/1.x DDD" at the start of the header block: one
 * version digit, one space, three ASCII digits. No running total. */
static bool pdx_header_status(const char *hdr, size_t n, int *status)
{
    unsigned code;

    if (hdr == NULL || n < 12 || memcmp(hdr, "HTTP/1.", 7) != 0)
        return false;
    if (!pdx_ascii_digit(hdr[7]) || hdr[8] != ' ')
        return false;
    if (!pdx_ascii_digit(hdr[9]) || !pdx_ascii_digit(hdr[10]) ||
        !pdx_ascii_digit(hdr[11]))
        return false;
    if (n > 12 && hdr[12] != ' ' && hdr[12] != '\r')
        return false;
    code = (unsigned)(hdr[9] - '0') * 100u +
           (unsigned)(hdr[10] - '0') * 10u +
           (unsigned)(hdr[11] - '0');
    if (code < 100u || code > 599u)
        return false;
    *status = (int)code;
    return true;
}

static bool pdx_prefix_ci(const char *line, const char *key, size_t klen)
{
    for (size_t i = 0; i < klen; i++) {
        unsigned char c = (unsigned char)line[i];
        if (c >= 'A' && c <= 'Z')
            c = (unsigned char)(c - 'A' + 'a');
        if (c != (unsigned char)key[i])
            return false;
    }
    return true;
}

/* Digits only, from i to the end of the line. No sign and no trailing junk. */
static bool pdx_line_decimal(const char *line, size_t len, size_t i, size_t *num)
{
    size_t v = 0;

    if (i >= len || !pdx_ascii_digit(line[i]))
        return false;
    while (i < len && pdx_ascii_digit(line[i])) {
        unsigned digit = (unsigned)(line[i] - '0');
        if (v > (SIZE_MAX - digit) / 10u)
            return false;
        v = v * 10u + digit;
        i++;
    }
    if (i != len)
        return false;
    *num = v;
    return true;
}

/* One header line, not including its CRLF. Content-Length matches only at
 * column 0. A different header is ignored. A bad value refuses the message. */
static bool pdx_take_length_line(const char *line, size_t len, bool *saw,
                                 size_t *value)
{
    static const char key[] = "content-length:";
    const size_t klen = sizeof key - 1u;
    size_t i;
    size_t num = 0;

    if (len < klen || !pdx_prefix_ci(line, key, klen))
        return true;
    i = klen;
    while (i < len && (line[i] == ' ' || line[i] == '\t'))
        i++;
    if (!pdx_line_decimal(line, len, i, &num))
        return false;
    if (*saw && num != *value)
        return false;
    *saw = true;
    *value = num;
    return true;
}

/* One header line inside [hdr, hdr + n). Indexes only: the blank-line CRLF
 * is outside the slice, so the last line has no terminator. */
static bool pdx_next_header_line(const char *hdr, size_t n, size_t *i,
                                 size_t *line, size_t *llen)
{
    size_t at = *i;

    while (at < n && hdr[at] != '\r' && hdr[at] != '\n' && hdr[at] != '\0')
        at++;
    if (at < n && (hdr[at] == '\0' || hdr[at] == '\n'))
        return false;
    *line = *i;
    if (at < n && hdr[at] == '\r') {
        if (at + 1 >= n || hdr[at + 1] != '\n')
            return false;
        *llen = at - *line;
        *i = at + 2;
        return true;
    }
    *llen = n - *line;
    *i = n;
    return true;
}

static bool pdx_header_length(const char *hdr, size_t n, size_t *out)
{
    size_t i = 0;
    bool first = true;
    bool saw = false;
    size_t value = 0;

    if (hdr == NULL && n != 0)
        return false;
    while (i < n) {
        size_t line = 0;
        size_t llen = 0;
        if (!pdx_next_header_line(hdr, n, &i, &line, &llen))
            return false;
        if (!first &&
            !pdx_take_length_line(hdr + line, llen, &saw, &value))
            return false;
        first = false;
    }
    if (!saw)
        return false;
    *out = value;
    return true;
}

static bool pdx_read_headers(int fd, struct pdx_http_head *head)
{
    char buf[8192];
    size_t n = 0;
    char *mark;

    memset(head, 0, sizeof *head);
    while (n + 1 < sizeof buf) {
        ssize_t r = recv(fd, buf + n, sizeof buf - 1u - n, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return false;
        n += (size_t)r;
        buf[n] = '\0';
        mark = strstr(buf, "\r\n\r\n");
        if (mark != NULL) {
            size_t hlen = (size_t)(mark - buf);
            size_t rest = n - (hlen + 4u);
            if (!pdx_header_status(buf, hlen, &head->status) ||
                !pdx_header_length(buf, hlen, &head->content_length))
                return false;
            head->have_length = true;
            if (rest > sizeof head->extra)
                return false;
            memcpy(head->extra, mark + 4, rest);
            head->extra_len = rest;
            return true;
        }
    }
    return false;
}

static bool pdx_read_body(int fd, const struct pdx_http_head *head,
                          size_t max_bytes, char **body, size_t *body_len)
{
    char *buf;
    size_t got;

    if (!head->have_length || head->content_length > max_bytes)
        return false;
    if (head->status != 200)
        return false;
    buf = zcl_malloc(head->content_length + 1u, "z23-bootstrap loopback body");
    if (buf == NULL)
        return false;
    if (head->extra_len > head->content_length) {
        free(buf);
        return false;
    }
    memcpy(buf, head->extra, head->extra_len);
    got = head->extra_len;
    while (got < head->content_length) {
        ssize_t r = recv(fd, buf + got, head->content_length - got, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            free(buf);
            return false;
        }
        got += (size_t)r;
    }
    buf[got] = '\0';
    *body = buf;
    *body_len = got;
    return true;
}

static bool pdx_http_exchange(const struct pdx_http_url *u, int timeout_ms,
                              size_t max_bytes, char **body, size_t *body_len)
{
    struct pdx_http_head head;
    int fd = pdx_http_connect(u, timeout_ms);
    void (*prev)(int);
    bool ok = false;

    if (fd < 0)
        return false;
    prev = signal(SIGPIPE, SIG_IGN);
    if (pdx_http_send_get(fd, u) && pdx_read_headers(fd, &head))
        ok = pdx_read_body(fd, &head, max_bytes, body, body_len);
    if (prev != SIG_ERR)
        (void)signal(SIGPIPE, prev);
    close(fd);
    return ok;
}
#endif

bool pdx_fetch_loopback_http(const char *url, size_t max_bytes, int timeout_ms,
                             bool test_urls, char **body, size_t *body_len)
{
#if defined(_WIN32)
    (void)url;
    (void)max_bytes;
    (void)timeout_ms;
    (void)test_urls;
    *body = NULL;
    *body_len = 0;
    return false;
#else
    struct pdx_http_url parsed;

    *body = NULL;
    *body_len = 0;
    if (!test_urls || url == NULL || max_bytes == 0 || max_bytes >= SIZE_MAX)
        return false;
    if (!pdx_http_parse(url, &parsed))
        return false;
    return pdx_http_exchange(&parsed, timeout_ms, max_bytes, body, body_len);
#endif
}
