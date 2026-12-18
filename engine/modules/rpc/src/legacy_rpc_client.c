/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Legacy-node JSON-RPC client. See header for the contract.
 *
 * The conf parser and HTTP/1.1 wire path were unified here from
 * header_probe.c (hp_parse_zclassic_conf, hp_http_rpc_call_dyn) so
 * legacy_body_pull shares one transport. Base64 for the Basic-auth
 * header comes from the canonical EncodeBase64. */

#include "rpc/legacy_rpc_client.h"

#include "base/cleanse.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "net/netbase.h"
#include "platform/socket_compat.h"
#include "rpc/zclassicd_port.h"
#include "util/safe_alloc.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LRC_TIMEOUT_SECS    5
#define LRC_TIMEOUT_MAX_MS  60000u
/* 8 MB hard cap. A full getblock verbose=0 response is the serialized
 * block as hex (≤2 MB consensus block → ≤4 MB hex) plus the JSON-RPC
 * envelope; 8 MB leaves comfortable headroom for the largest block.
 * This is a bridge/oracle transport, not a consensus path. */
#define LRC_RESP_MAX        (8u << 20)

/* Largest rpc conf file read. */
#define LRC_CONF_MAX        (64 * 1024)

/* ── zclassic.conf parser ──────────────────────────────────────── */

/* Advances past leading spaces and tabs. */
static char *lrc_skip_spaces_tabs(char *p)
{
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

/* Nuls trailing spaces and tabs off the key, back toward its start. */
static void lrc_trim_key_tail(char *key, char *kend)
{
    while (kend > key && (*kend == ' ' || *kend == '\t')) *kend-- = '\0';
}

/* Nuls trailing newline, CR, space and tab bytes off the value. */
static void lrc_trim_val_tail(char *val)
{
    char *vend = val + strlen(val);
    while (vend > val && (vend[-1] == '\n' || vend[-1] == '\r' ||
                          vend[-1] == ' '  || vend[-1] == '\t'))
        *--vend = '\0';
}

static bool lrc_parse_port(const char *val, int *out_port)
{
    unsigned port = 0;
    if (!val || !*val || !out_port) return false;
    for (; *val; val++) {
        if (*val < '0' || *val > '9') return false;
        unsigned digit = (unsigned)(*val - '0');
        if (port > (65535u - digit) / 10u) return false;
        port = port * 10u + digit;
    }
    if (!port) return false;
    *out_port = (int)port;
    return true;
}

static bool lrc_store_cred(const char *val, char *out, size_t size,
                           bool *got)
{
    if (!out || !size || !*val || strlen(val) >= size) return false;
    memcpy(out, val, strlen(val) + 1);
    *got = true;
    return true;
}

static void lrc_cleanse_creds(char *user, size_t user_sz,
                               char *pass, size_t pass_sz)
{
    if (user && user_sz) memory_cleanse(user, user_sz);
    if (pass && pass_sz) memory_cleanse(pass, pass_sz);
}

/* Invalid credentials invalidate the entire stream, including duplicates. */
static bool lrc_apply_conf_pair(const char *key, const char *val,
                                char *out_user, size_t user_sz,
                                char *out_pass, size_t pass_sz,
                                int *out_port,
                                bool *got_user, bool *got_pass)
{
    if (strcmp(key, "rpcuser") == 0) {
        return lrc_store_cred(val, out_user, user_sz, got_user);
    } else if (strcmp(key, "rpcpassword") == 0) {
        return lrc_store_cred(val, out_pass, pass_sz, got_pass);
    } else if (strcmp(key, "rpcport") == 0 && out_port) {
        (void)lrc_parse_port(val, out_port);
    }
    return true;
}

static bool lrc_conf_ignored(const char *p)
{
    return *p == '#' || *p == ';' || *p == '\n' || *p == '\0';
}

static bool legacy_rpc_parse_conf_stream(FILE *f, char *out_user, size_t user_sz,
                                         char *out_pass, size_t pass_sz,
                                         int *out_port)
{

    char line[512];
    bool got_user = false, got_pass = false;
    bool valid = true;
    while (fgets(line, sizeof(line), f)) {
        if (strlen(line) == sizeof(line) - 1 && line[sizeof(line) - 2] != '\n') {
            valid = false;
            break;
        }
        char *p = lrc_skip_spaces_tabs(line);
        if (lrc_conf_ignored(p)) continue;

        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = p;
        char *val = eq + 1;
        lrc_trim_key_tail(key, eq - 1);
        val = lrc_skip_spaces_tabs(val);
        lrc_trim_val_tail(val);

        if (!lrc_apply_conf_pair(key, val, out_user, user_sz, out_pass, pass_sz,
                                 out_port, &got_user, &got_pass)) valid = false;
    }
    if (ferror(f)) valid = false;
    fclose(f);
    memory_cleanse(line, sizeof(line));
    if (!valid || !got_user || !got_pass) {
        lrc_cleanse_creds(out_user, user_sz, out_pass, pass_sz);
        return false;
    }
    return true;
}

bool legacy_rpc_parse_conf_file(const char *path, char *out_user, size_t user_sz,
                                char *out_pass, size_t pass_sz, int *out_port)
{
    FILE *f = path ? fopen(path, "r") : NULL;
    if (!f) return false;
    return legacy_rpc_parse_conf_stream(f, out_user, user_sz, out_pass,
                                        pass_sz, out_port);
}

/* A conf that carries credentials is opened once, O_NOFOLLOW and
 * O_NONBLOCK (a FIFO cannot block the open), must be a regular file of at
 * most LRC_CONF_MAX bytes owned by this user and not writable by group or
 * others, and is parsed from the checked descriptor. */
bool legacy_rpc_parse_conf_checked(const char *path, char *out_user,
                                    size_t user_sz, char *out_pass,
                                    size_t pass_sz, int *out_port)
{
#ifdef _WIN32
    /* No owner or mode bits to check here; read it as the default path is. */
    return legacy_rpc_parse_conf_file(path, out_user, user_sz, out_pass,
                                      pass_sz, out_port);
#else
    struct stat st;
    int fd = path ? open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                  : -1;
    FILE *f;
    if (fd < 0) return false;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 || st.st_size > LRC_CONF_MAX ||
        fcntl(fd, F_SETFL, 0) != 0 || !(f = fdopen(fd, "r"))) {
        close(fd);
        return false;
    }
    return legacy_rpc_parse_conf_stream(f, out_user, user_sz, out_pass,
                                        pass_sz, out_port);
#endif
}

bool legacy_rpc_parse_conf(char *out_user, size_t user_sz,
                           char *out_pass, size_t pass_sz,
                           int *out_port)
{
    char path[512];
    const char *explicit_conf = getenv("ZCL_LEGACY_ORACLE_CONF");
    const char *home = getenv("HOME");
    int n;
    if (explicit_conf && explicit_conf[0]) {
        n = snprintf(path, sizeof(path), "%s", explicit_conf);
    } else {
        if (!home || !home[0]) return false;
        n = snprintf(path, sizeof(path), "%s/.zclassic/zclassic.conf", home);
    }
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    if (explicit_conf && explicit_conf[0])
        return legacy_rpc_parse_conf_checked(path, out_user, user_sz, out_pass,
                                             pass_sz, out_port);
    return legacy_rpc_parse_conf_file(path, out_user, user_sz, out_pass,
                                      pass_sz, out_port);
}

/* True when a credential slot is absent or holds an empty string. */
static bool lrc_cred_missing(const char *cred, size_t cred_sz)
{
    return !cred || cred_sz == 0 || cred[0] == '\0';
}

/* Copies a parsed conf credential into a caller slot that needs it. */
static void lrc_copy_conf_cred(bool need, char *dst, size_t dst_sz,
                               const char *src)
{
    if (need && dst && dst_sz)
        snprintf(dst, dst_sz, "%s", src);
}

bool legacy_rpc_fill_missing_creds(char *user, size_t user_sz,
                                   char *pass, size_t pass_sz,
                                   int *port, bool port_is_explicit)
{
    bool need_user = lrc_cred_missing(user, user_sz);
    bool need_pass = lrc_cred_missing(pass, pass_sz);
    if (!need_user && !need_pass)
        return true;

    int conf_port = port ? *port : 0;
    char u[64] = {0}, p[128] = {0};
    if (legacy_rpc_parse_conf(u, sizeof(u), p, sizeof(p), &conf_port)) {
        lrc_copy_conf_cred(need_user, user, user_sz, u);
        lrc_copy_conf_cred(need_pass, pass, pass_sz, p);
        if (port && !port_is_explicit)
            *port = conf_port;
    }
    memory_cleanse(u, sizeof(u));
    memory_cleanse(p, sizeof(p));

    return user && user[0] != '\0' && pass && pass[0] != '\0';
}

/* ── HTTP/1.1 JSON-RPC call ────────────────────────────────────── */

bool legacy_rpc_authenticated_call(const char *body_json,
                                   char **out_resp,
                                   char *err, size_t err_sz)
{
    return legacy_rpc_authenticated_call_with_timeout(
        body_json, LRC_TIMEOUT_SECS * 1000u, out_resp, err, err_sz);
}

bool legacy_rpc_authenticated_call_with_timeout(const char *body_json,
                                                uint32_t timeout_ms,
                                                char **out_resp,
                                                char *err, size_t err_sz)
{
    char user[128] = {0};
    char pass[256] = {0};
    int port = ZCLASSICD_RPC_DEFAULT_PORT;

    if (out_resp) *out_resp = NULL;
    if (!body_json || !out_resp) {
        if (err && err_sz) snprintf(err, err_sz, "bad args");
        return false;
    }
    if (!legacy_rpc_parse_conf(user, sizeof(user), pass, sizeof(pass),
                               &port)) {
        lrc_cleanse_creds(user, sizeof(user), pass, sizeof(pass));
        if (err && err_sz)
            snprintf(err, err_sz, "missing zclassicd rpc credentials");
        return false;
    }

    bool ok = legacy_rpc_call_with_timeout("127.0.0.1", port, user, pass,
                                           body_json, timeout_ms, out_resp,
                                           err, err_sz);
    memory_cleanse(user, sizeof(user));
    memory_cleanse(pass, sizeof(pass));
    return ok;
}

bool legacy_rpc_call(const char *host, int port,
                     const char *user, const char *pass,
                     const char *body_json,
                     char **out_resp,
                     char *err, size_t err_sz)
{
    return legacy_rpc_call_with_timeout(host, port, user, pass, body_json,
                                        LRC_TIMEOUT_SECS * 1000u, out_resp,
                                        err, err_sz);
}

/* The request carries the Basic credential: wipe it before release. */
static void lrc_free_req(char *req, size_t cap)
{
    memory_cleanse(req, cap);
    free(req);
}

/* The numeric IPv4 target. Under -onlynet=onion a non-loopback host is
 * refused here, before any connect. */
static bool lrc_dial_target(const char *host, int port,
                            struct sockaddr_in *sa, char *err, size_t err_sz)
{
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port   = htons((uint16_t)port);
    if (platform_socket_parse_address(AF_INET, host, &sa->sin_addr) != 1) {
        snprintf(err, err_sz, "bad host: %s", host);
        return false;
    }
    if (!netbase_sockaddr_dial_allowed((const struct sockaddr *)sa,
                                       sizeof(*sa))) {
        snprintf(err, err_sz,
                 "refused %s: -onlynet=onion allows only onion and loopback "
                 "hosts", host);
        return false;
    }
    return true;
}

/* Validates the wire-call arguments; the caller reports "bad args". */
static bool lrc_call_args_valid(const char *host, int port,
                                const char *body_json, char **out_resp,
                                uint32_t timeout_ms)
{
    return host && port >= 1 && port <= UINT16_MAX && body_json && out_resp &&
           timeout_ms != 0 && timeout_ms <= LRC_TIMEOUT_MAX_MS;
}

/* Opens the socket, applies both timeouts and connects to the checked
 * target. Returns PLATFORM_SOCKET_INVALID, with err written, on failure. */
static platform_socket_t lrc_connect_socket(const char *host, int port,
                                            uint32_t timeout_ms,
                                            char *err, size_t err_sz)
{
    platform_socket_t sock = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                   true, false);
    if (sock == PLATFORM_SOCKET_INVALID) {
        char detail[64];
        snprintf(err, err_sz, "socket: %s",
                 platform_socket_error_string(platform_socket_last_error(),
                                              detail, sizeof(detail)));
        return PLATFORM_SOCKET_INVALID;
    }
    (void)platform_socket_set_receive_timeout(sock, timeout_ms);
    (void)platform_socket_set_send_timeout(sock, timeout_ms);

    struct sockaddr_in sa;
    if (!lrc_dial_target(host, port, &sa, err, err_sz)) {
        platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    if (platform_socket_connect(sock, (struct sockaddr *)&sa,
                                sizeof(sa)) != 0) {
        char detail[64];
        snprintf(err, err_sz, "connect %s:%d: %s",
                 host, port,
                 platform_socket_error_string(platform_socket_last_error(),
                                              detail, sizeof(detail)));
        platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    return sock;
}

/* Builds and sends the Basic-authenticated POST request; on failure the
 * socket is closed and err written. */
static bool lrc_send_request(platform_socket_t sock, const char *host,
                             int port, const char *user, const char *pass,
                             const char *body_json, char *err, size_t err_sz)
{
    char userpass[256];
    snprintf(userpass, sizeof(userpass), "%s:%s",
             user ? user : "", pass ? pass : "");
    char b64[384];
    EncodeBase64((const unsigned char *)userpass, strlen(userpass),
                 b64, sizeof(b64));
    memory_cleanse(userpass, sizeof(userpass));

    size_t body_len = strlen(body_json);
    size_t req_cap  = 768 + body_len;
    char *req = zcl_malloc(req_cap, "lrc_req");
    if (!req) {
        memory_cleanse(b64, sizeof(b64));
        platform_socket_close(sock);
        snprintf(err, err_sz, "oom req");
        return false;
    }
    int reqlen = snprintf(req, req_cap,
        "POST / HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Authorization: Basic %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        host, port, b64, body_len, body_json);
    memory_cleanse(b64, sizeof(b64));
    if (reqlen < 0 || (size_t)reqlen >= req_cap) {
        lrc_free_req(req, req_cap); platform_socket_close(sock);
        snprintf(err, err_sz, "request buffer overflow");
        return false;
    }
    if (!platform_socket_send_all(sock, req, (size_t)reqlen)) {
        char detail[64];
        snprintf(err, err_sz, "send: %s",
                 platform_socket_error_string(platform_socket_last_error(),
                                              detail, sizeof(detail)));
        lrc_free_req(req, req_cap); platform_socket_close(sock); return false;
    }
    lrc_free_req(req, req_cap);
    return true;
}

/* Reads the response, growing the buffer up to LRC_RESP_MAX, and closes
 * the socket. On success *out_resp owns the NUL-terminated body. */
static bool lrc_receive_response(platform_socket_t sock, char **out_resp,
                                 char *err, size_t err_sz)
{
    size_t cap = 64 << 10;
    size_t total = 0;
    char *buf = zcl_malloc(cap, "lrc_resp");
    if (!buf) {
        platform_socket_close(sock);
        snprintf(err, err_sz, "oom resp");
        return false;
    }
    for (;;) {
        if (total + 1 >= cap) {
            if (cap >= LRC_RESP_MAX) {
                snprintf(err, err_sz, "response > %u byte cap", LRC_RESP_MAX);
                free(buf); platform_socket_close(sock); return false;
            }
            size_t ncap = cap * 2;
            if (ncap > LRC_RESP_MAX) ncap = LRC_RESP_MAX;
            char *nbuf = zcl_realloc(buf, ncap, "lrc_resp");
            if (!nbuf) {
                snprintf(err, err_sz, "oom resp grow");
                free(buf); platform_socket_close(sock); return false;
            }
            buf = nbuf;
            cap = ncap;
        }
        int n = platform_socket_receive(sock, buf + total, cap - total - 1);
        if (n < 0) {
            char detail[64];
            snprintf(err, err_sz, "recv: %s",
                     platform_socket_error_string(platform_socket_last_error(),
                                                  detail, sizeof(detail)));
            free(buf); platform_socket_close(sock); return false;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';
    platform_socket_close(sock);

    if (total == 0) {
        snprintf(err, err_sz, "empty response");
        free(buf);
        return false;
    }

    *out_resp = buf;
    return true;
}

bool legacy_rpc_call_with_timeout(const char *host, int port,
                                  const char *user, const char *pass,
                                  const char *body_json,
                                  uint32_t timeout_ms,
                                  char **out_resp,
                                  char *err, size_t err_sz)
{
    if (out_resp) *out_resp = NULL;
    if (!lrc_call_args_valid(host, port, body_json, out_resp, timeout_ms)) {
        if (err && err_sz) snprintf(err, err_sz, "bad args");
        return false;
    }

    platform_socket_t sock = lrc_connect_socket(host, port, timeout_ms,
                                                err, err_sz);
    if (sock == PLATFORM_SOCKET_INVALID)
        return false;

    if (!lrc_send_request(sock, host, port, user, pass, body_json,
                          err, err_sz))
        return false;
    return lrc_receive_response(sock, out_resp, err, err_sz);
}

/* ── HTTP body locator ─────────────────────────────────────────── */

const char *legacy_rpc_http_body(const char *raw)
{
    if (!raw) return NULL;
    const char *p = strstr(raw, "\r\n\r\n");
    return p ? p + 4 : NULL;
}

/* ── JSON-RPC result parsers ───────────────────────────────────── */

static void lrc_set_error(char *err, size_t err_sz, const char *fmt, ...)
{
    if (!err || err_sz == 0)
        return;

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, err_sz, fmt, ap);
    va_end(ap);
}

static bool lrc_error_message(const struct json_value *root,
                              char *err, size_t err_sz,
                              const char *fallback)
{
    const struct json_value *jerr = json_get(root, "error");
    if (jerr && jerr->type == JSON_OBJ) {
        const struct json_value *code = json_get(jerr, "code");
        const struct json_value *msg = json_get(jerr, "message");
        if (code && code->type == JSON_INT && msg && msg->type == JSON_STR) {
            lrc_set_error(err, err_sz, "rpc error %lld: %s",
                          (long long)json_get_int(code), json_get_str(msg));
            return true;
        }
        if (msg && msg->type == JSON_STR) {
            lrc_set_error(err, err_sz, "rpc error: %s", json_get_str(msg));
            return true;
        }
        if (code && code->type == JSON_INT) {
            lrc_set_error(err, err_sz, "rpc error %lld",
                          (long long)json_get_int(code));
            return true;
        }
    }
    lrc_set_error(err, err_sz, "%s", fallback);
    return false;
}

static bool lrc_read_response_json(const char *raw,
                                   struct json_value *out,
                                   char *err, size_t err_sz)
{
    const char *body = legacy_rpc_http_body(raw);
    if (!body) {
        lrc_set_error(err, err_sz, "no http body separator");
        return false;
    }
    if (!json_read(out, body, strlen(body))) {
        lrc_set_error(err, err_sz, "json parse failed");
        json_free(out);
        return false;
    }
    return true;
}

bool legacy_rpc_parse_result_int(const char *raw,
                                 int64_t *out,
                                 char *err, size_t err_sz)
{
    if (!out) {
        lrc_set_error(err, err_sz, "bad integer output pointer");
        return false;
    }
    struct json_value v = {0};
    if (!lrc_read_response_json(raw, &v, err, err_sz)) return false;

    const struct json_value *result = json_get(&v, "result");
    if (!result || result->type != JSON_INT) {
        lrc_error_message(&v, err, err_sz, "no .result or wrong type");
        json_free(&v);
        return false;
    }

    *out = json_get_int(result);
    json_free(&v);
    return true;
}

bool legacy_rpc_parse_result_string(const char *raw,
                                    char *out, size_t out_sz,
                                    char *err, size_t err_sz)
{
    if (!out || out_sz == 0) {
        lrc_set_error(err, err_sz, "bad string output buffer");
        return false;
    }
    struct json_value v = {0};
    if (!lrc_read_response_json(raw, &v, err, err_sz)) return false;

    const struct json_value *result = json_get(&v, "result");
    if (!result || result->type != JSON_STR) {
        lrc_error_message(&v, err, err_sz, "no .result or wrong type");
        json_free(&v);
        return false;
    }

    const char *s = json_get_str(result);
    size_t slen = s ? strlen(s) : 0;
    if (slen + 1 > out_sz) {
        lrc_set_error(err, err_sz, "result string too long (%zu)", slen);
        json_free(&v);
        return false;
    }
    memcpy(out, s ? s : "", slen);
    out[slen] = '\0';
    json_free(&v);
    return true;
}

/* The .error.message text of an array item, or the fallback when the
 * item carries no readable rpc error. */
static const char *lrc_item_error_text(const struct json_value *item)
{
    const struct json_value *jerr = json_get(item, "error");
    const char *msg = "no string result";
    if (jerr && jerr->type == JSON_OBJ) {
        const struct json_value *m = json_get(jerr, "message");
        if (m && m->type == JSON_STR) msg = json_get_str(m);
    }
    return msg;
}

/* Copies element i's .result string into its caller slot. Returns false,
 * with err written, when the element is not an object with a string
 * result or the string does not fit the slot. */
static bool lrc_copy_result_slot(struct json_value *arr, int i,
                                 char *out_strs, size_t slot_sz,
                                 char *err, size_t err_sz)
{
    const struct json_value *item = json_at(arr, (size_t)i);
    if (!item || item->type != JSON_OBJ) {
        lrc_set_error(err, err_sz, "item[%d] not an object", i);
        return false;
    }
    const struct json_value *r = json_get(item, "result");
    if (!r || r->type != JSON_STR) {
        lrc_set_error(err, err_sz, "item[%d] rpc error: %s", i,
                      lrc_item_error_text(item));
        return false;
    }

    const char *s = json_get_str(r);
    size_t slen = s ? strlen(s) : 0;
    if (slen + 1 > slot_sz) {
        lrc_set_error(err, err_sz, "item[%d] string too long (%zu > %zu)",
                      i, slen, slot_sz);
        return false;
    }
    char *dst = out_strs + (size_t)i * slot_sz;
    memcpy(dst, s ? s : "", slen);
    dst[slen] = '\0';
    return true;
}

bool legacy_rpc_parse_result_string_array(const char *raw,
                                          int expected,
                                          char *out_strs,
                                          size_t slot_sz,
                                          char *err, size_t err_sz)
{
    if (expected < 0 || (!out_strs && expected > 0) || slot_sz == 0) {
        lrc_set_error(err, err_sz, "bad array output buffer");
        return false;
    }
    struct json_value v = {0};
    if (!lrc_read_response_json(raw, &v, err, err_sz)) return false;

    if (v.type != JSON_ARR) {
        lrc_set_error(err, err_sz, "response not a JSON array");
        json_free(&v);
        return false;
    }
    if ((int)v.num_children != expected) {
        lrc_set_error(err, err_sz, "array len %zu != expected %d",
                      v.num_children, expected);
        json_free(&v);
        return false;
    }

    for (int i = 0; i < expected; i++) {
        if (!lrc_copy_result_slot(&v, i, out_strs, slot_sz, err, err_sz)) {
            json_free(&v);
            return false;
        }
    }

    json_free(&v);
    return true;
}
