/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Use the node's JSON-RPC interface to check the chain and send payouts.
 */
#include "zf.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/select.h>
#include <unistd.h>
#endif

bool zf_net_start(void)
{
#ifdef _WIN32
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
#else
    return true;
#endif
}

void zf_net_stop(void)
{
#ifdef _WIN32
    WSACleanup();
#endif
}

bool zf_endpoint_parse(struct zf_endpoint *ep, const char *host, uint16_t port)
{
    struct sockaddr_in v4 = { .sin_family = AF_INET, .sin_port = htons(port) };
    struct sockaddr_in6 v6 = {0};
    v6.sin6_family = AF_INET6;
    v6.sin6_port = htons(port);
    memset(ep, 0, sizeof(*ep));
    if (inet_pton(AF_INET, host, &v4.sin_addr) == 1) {
        memcpy(&ep->address, &v4, sizeof(v4));
        ep->size = sizeof(v4);
    } else if (inet_pton(AF_INET6, host, &v6.sin6_addr) == 1) {
        memcpy(&ep->address, &v6, sizeof(v6));
        ep->size = sizeof(v6);
    } else {
        return false;
    }
    return true;
}

void zf_socket_close(zf_socket sock)
{
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
}

bool zf_socket_nonblocking(zf_socket sock)
{
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(sock, FIONBIO, &mode) == 0;
#else
    if (sock >= FD_SETSIZE) return false;
    int flags = fcntl(sock, F_GETFL, 0);
    return flags >= 0 && fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

zf_socket zf_socket_open(int family)
{
    zf_socket sock = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (sock == ZF_BAD_SOCKET || zf_socket_nonblocking(sock)) return sock;
    zf_socket_close(sock);
    return ZF_BAD_SOCKET;
}

static bool zf_socket_interrupted(void)
{
#ifdef _WIN32
    return WSAGetLastError() == WSAEINTR;
#else
    return errno == EINTR;
#endif
}

static bool zf_socket_retryable(void)
{
#ifdef _WIN32
    return zf_socket_interrupted() || WSAGetLastError() == WSAEWOULDBLOCK;
#else
    return zf_socket_interrupted() || errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

static int zf_select_socket(zf_socket sock, bool writing, int64_t ms)
{
    fd_set ready, errors;
    FD_ZERO(&ready);
    FD_ZERO(&errors);
    FD_SET(sock, &ready);
    FD_SET(sock, &errors);
    struct timeval timeout = { .tv_sec = (long)(ms / 1000), .tv_usec = (long)(ms % 1000 * 1000) };
#ifdef _WIN32
    int descriptors = 0;
#else
    int descriptors = sock + 1;
#endif
    return select(descriptors, writing ? NULL : &ready, writing ? &ready : NULL, &errors, &timeout);
}

int zf_socket_wait(zf_socket sock, bool writing, int64_t deadline_ms,
                   zf_keep_running running, void *context)
{
    for (;;) {
        if (running && !running(context)) return -1;
        int64_t now = zf_monotonic_ms();
        if (now < 0) return -1;
        if (now >= deadline_ms) return 0;
        int64_t delay = deadline_ms - now;
        int rc = zf_select_socket(sock, writing, delay > 1000 ? 1000 : delay);
        if (rc > 0) return 1;
        if (rc < 0 && !zf_socket_interrupted()) return -1;
    }
}

int zf_socket_recv(zf_socket sock, char *buf, size_t cap, int64_t deadline_ms,
                   zf_keep_running running, void *context)
{
    while (zf_socket_wait(sock, false, deadline_ms, running, context) > 0) {
        int n = (int)recv(sock, buf, (int)cap, 0);
        if (n >= 0) return n;
        if (!zf_socket_retryable()) break;
    }
    return -1;
}

bool zf_socket_send(zf_socket sock, const char *buf, size_t len, int64_t deadline_ms,
                    zf_keep_running running, void *context)
{
#ifdef _WIN32
    int flags = 0;
#else
    int flags = MSG_NOSIGNAL;
#endif
    while (len) {
        if (zf_socket_wait(sock, true, deadline_ms, running, context) <= 0) return false;
        int n = (int)send(sock, buf, (int)len, flags);
        if (n < 0 && zf_socket_retryable()) continue;
        if (n <= 0) return false;
        buf += n;
        len -= (size_t)n;
    }
    return true;
}

static char *zf_auth_trim(char *line)
{
    line += strspn(line, " \t\r\n");
    char *end = line + strlen(line);
    while (end > line && strchr(" \t\r\n", end[-1])) --end;
    *end = '\0';
    return line;
}

static bool zf_auth_text(const char *value)
{
    if (!*value) return false;
    for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
        if (*p < 32 || *p == 127) return false;
    }
    return true;
}

static bool zf_auth_pair(struct zf_rpc *rpc, const char *user, const char *password)
{
    if (!zf_auth_text(user) || !zf_auth_text(password) || strchr(user, ':')) return false;
    int n = snprintf(rpc->auth, sizeof(rpc->auth), "%s:%s", user, password);
    return n > 0 && (size_t)n < sizeof(rpc->auth);
}

static bool zf_auth_cookie(struct zf_rpc *rpc, const char *datadir)
{
    char path[ZF_PATH_CAP], line[ZF_AUTH_CAP + 4] = {0};
    if (!zf_state_path(path, datadir, ".cookie")) return false;
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t n = fread(line, 1, sizeof(line), file);
    bool ok = n > 0 && n < sizeof(line) && !ferror(file) && !memchr(line, '\0', n);
    if (fclose(file)) ok = false;
    if (ok) {
        if (n && line[n - 1] == '\n') --n;
        if (n && line[n - 1] == '\r') --n;
        line[n] = '\0';
        ok = !strncmp(line, "__cookie__:", 11) && zf_auth_pair(rpc, "__cookie__", line + 11);
    }
    zf_cleanse(line, sizeof(line));
    return ok;
}

struct zf_auth_fields { char user[ZF_AUTH_CAP], pass[ZF_AUTH_CAP]; };

static bool zf_auth_conf_line(char *line, struct zf_auth_fields *fields)
{
    char *key = zf_auth_trim(line);
    if (*key == '#' || *key == ';') return true;
    char *value = strchr(key, '=');
    if (!value) return true;
    *value++ = '\0';
    zf_auth_trim(key);
    value = zf_auth_trim(value);
    if (!strcmp(key, "rpcuser")) return zf_copy(fields->user, sizeof(fields->user), value, strlen(value));
    if (!strcmp(key, "rpcpassword")) return zf_copy(fields->pass, sizeof(fields->pass), value, strlen(value));
    return true;
}

static bool zf_auth_conf(struct zf_rpc *rpc, const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    char line[2048] = {0};
    struct zf_auth_fields fields = {0};
    bool ok = true;
    while (ok && fgets(line, sizeof(line), file)) {
        ok = (strchr(line, '\n') || feof(file)) && zf_auth_conf_line(line, &fields);
    }
    if (ferror(file)) ok = false;
    if (fclose(file)) ok = false;
    ok = ok && zf_auth_pair(rpc, fields.user, fields.pass);
    zf_cleanse(&fields, sizeof(fields));
    zf_cleanse(line, sizeof(line));
    return ok;
}

bool zf_rpc_load_auth(struct zf_rpc *rpc, const char *datadir, const char *conf,
                      const char *user, const char *password)
{
    zf_cleanse(rpc->auth, sizeof(rpc->auth));
    bool ok;
    if (user || password) ok = user && password && zf_auth_pair(rpc, user, password);
    else if (conf) ok = zf_auth_conf(rpc, conf);
    else ok = datadir && zf_auth_cookie(rpc, datadir);
    if (!ok) zf_cleanse(rpc->auth, sizeof(rpc->auth));
    return ok;
}

static bool zf_rpc_connect_ready(zf_socket sock, int64_t deadline, const struct zf_rpc *cfg)
{
#ifdef _WIN32
    int code = WSAGetLastError();
    if (code != WSAEWOULDBLOCK && code != WSAEINPROGRESS) return false;
#else
    if (errno != EINPROGRESS && errno != EINTR) return false;
#endif
    int error = 0;
    socklen_t size = sizeof(error);
    return zf_socket_wait(sock, true, deadline, cfg->running, cfg->context) > 0 &&
           !getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&error, &size) && !error;
}

static zf_socket zf_rpc_connect(const struct zf_rpc *cfg, int64_t deadline)
{
    struct zf_endpoint ep;
    if (!zf_endpoint_parse(&ep, cfg->host, cfg->port)) return ZF_BAD_SOCKET;
    zf_socket sock = zf_socket_open(ep.address.ss_family);
    if (sock == ZF_BAD_SOCKET) return sock;
    if (!connect(sock, (const struct sockaddr *)&ep.address, ep.size) ||
        zf_rpc_connect_ready(sock, deadline, cfg)) return sock;
    zf_socket_close(sock);
    return ZF_BAD_SOCKET;
}

static bool zf_rpc_send_request(zf_socket sock, const struct zf_rpc *cfg, const char *method,
                               const char *params, int64_t deadline)
{
    char body[1024], auth[(ZF_AUTH_CAP + 2) / 3 * 4 + 1] = {0}, header[1024] = {0};
    bool ipv6 = strchr(cfg->host, ':') != NULL;
    int len = snprintf(body, sizeof(body), "{\"jsonrpc\":\"1.1\",\"id\":1,\"method\":\"%s\",\"params\":%s}",
                       method, params);
    if (len < 0 || (size_t)len >= sizeof(body) ||
        !zf_base64_encode(cfg->auth, strlen(cfg->auth), auth, sizeof(auth))) return false;
    int n = snprintf(header, sizeof(header), "POST / HTTP/1.1\r\nHost: %s%s%s:%u\r\n"
                     "Authorization: Basic %s\r\nContent-Type: application/json\r\n"
                     "Content-Length: %d\r\nConnection: close\r\n\r\n", ipv6 ? "[" : "",
                     cfg->host, ipv6 ? "]" : "", (unsigned)cfg->port, auth, len);
    zf_cleanse(auth, sizeof(auth));
    bool ok = n > 0 && (size_t)n < sizeof(header) &&
              zf_socket_send(sock, header, (size_t)n, deadline, cfg->running, cfg->context);
    zf_cleanse(header, sizeof(header));
    return ok && zf_socket_send(sock, body, (size_t)len, deadline, cfg->running, cfg->context);
}

static bool zf_rpc_response_headers(const char *response, const char *end, int *status,
                                    struct zf_http_headers *headers)
{
    const char *line = strstr(response, "\r\n");
    if (!line || line - response < 12 ||
        (memcmp(response, "HTTP/1.1 ", 9) && memcmp(response, "HTTP/1.0 ", 9))) return false;
    char code[4];
    zf_copy(code, sizeof(code), response + 9, 3);
    uint64_t value;
    if (!zf_parse_u64(code, 599, &value) || value < 200 || (line > response + 12 && response[12] != ' '))
        return false;
    *status = (int)value;
    while (line < end) {
        const char *start = line + 2;
        line = strstr(start, "\r\n");
        if (!line || !zf_http_header(start, (size_t)(line - start), headers)) return false;
    }
    return line == end;
}

static bool zf_rpc_read_headers(zf_socket sock, const struct zf_rpc *cfg, int64_t deadline,
                                char *buf, size_t cap, const char **body, size_t *used)
{
    *used = 0;
    while (*used < 8192) {
        int n = zf_socket_recv(sock, buf + *used, cap - *used - 1, deadline, cfg->running, cfg->context);
        if (n <= 0 || memchr(buf + *used, '\0', (size_t)n)) return false;
        *used += (size_t)n;
        buf[*used] = '\0';
        const char *end = strstr(buf, "\r\n\r\n");
        if (end) {
            *body = end + 4;
            return (size_t)(*body - buf) <= 8192;
        }
    }
    return false;
}

static bool zf_rpc_read_body(zf_socket sock, const struct zf_rpc *cfg, int64_t deadline,
                             char *buf, size_t cap, size_t used, const struct zf_http_headers *headers)
{
    size_t limit = headers->has_length ? headers->length : cap - 1;
    if (limit >= cap || used > limit) return false;
    while (used < limit) {
        int n = zf_socket_recv(sock, buf + used, limit - used, deadline, cfg->running, cfg->context);
        if (n < 0 || (n > 0 && memchr(buf + used, '\0', (size_t)n))) return false;
        if (!n) break;
        used += (size_t)n;
    }
    if (headers->has_length && used != limit) return false;
    if (!headers->has_length && used == limit) {
        char extra;
        if (zf_socket_recv(sock, &extra, 1, deadline, cfg->running, cfg->context) != 0) return false;
    }
    buf[used] = '\0';
    return true;
}

static const char *zf_rpc_error_message(struct zf_json error)
{
    struct zf_json code;
    if (!zf_json_find(error, "code", &code)) return "Node rejected the RPC request.";
    if (zf_json_equals(code, "-6")) return "The faucet wallet has insufficient spendable funds.";
    if (zf_json_equals(code, "-5")) return "The node rejected the address or funding source.";
    if (zf_json_equals(code, "-13")) return "The faucet wallet is locked.";
    return "Node rejected the RPC request.";
}

static enum zf_rpc_code zf_rpc_result(const char *body, int status, char *out, size_t cap,
                                      const char **err_msg)
{
    struct zf_json json = { body, strlen(body) }, id, result, error;
    if (!zf_json_find(json, "id", &id) || !zf_json_equals(id, "1") ||
        !zf_json_find(json, "error", &error) || !zf_json_find(json, "result", &result)) {
        return ZF_RPC_UNAVAILABLE;
    }
    if (!zf_json_equals(error, "null")) {
        if (!error.len || error.data[0] != '{' || !zf_json_equals(result, "null")) return ZF_RPC_UNAVAILABLE;
        *err_msg = zf_rpc_error_message(error);
        return ZF_RPC_REJECTED;
    }
    if (status != 200 || !zf_copy(out, cap, result.data, result.len)) return ZF_RPC_UNAVAILABLE;
    *err_msg = NULL;
    return ZF_RPC_OK;
}

static enum zf_rpc_code zf_rpc_response(zf_socket sock, const struct zf_rpc *cfg, int64_t deadline,
                                        char *out, size_t cap, const char **err_msg)
{
    char response[8192 + ZF_RPC_BODY_CAP];
    const char *body_start;
    size_t used;
    int status;
    struct zf_http_headers headers = {0};
    if (!zf_rpc_read_headers(sock, cfg, deadline, response, sizeof(response), &body_start, &used) ||
        !zf_rpc_response_headers(response, body_start - 4, &status, &headers)) return ZF_RPC_UNAVAILABLE;
    if (status == 401 || status == 403) {
        *err_msg = "Node refused RPC authentication.";
        return ZF_RPC_REJECTED;
    }
    used -= (size_t)(body_start - response);
    if (used >= ZF_RPC_BODY_CAP) return ZF_RPC_UNAVAILABLE;
    memmove(response, body_start, used);
    if (!zf_rpc_read_body(sock, cfg, deadline, response, ZF_RPC_BODY_CAP, used, &headers))
        return ZF_RPC_UNAVAILABLE;
    return zf_rpc_result(response, status, out, cap, err_msg);
}

enum zf_rpc_code zf_rpc_call(const struct zf_rpc *cfg, const char *method, const char *params_json,
                            char *out, size_t cap, const char **err_msg)
{
    *err_msg = "Node RPC is unavailable or returned an invalid response.";
    if (cap) out[0] = '\0';
    if (!*cfg->auth || (cfg->running && !cfg->running(cfg->context))) return ZF_RPC_UNAVAILABLE;
    int64_t deadline = zf_monotonic_ms() + ZF_RPC_TIMEOUT_MS;
    zf_socket sock = zf_rpc_connect(cfg, deadline);
    if (sock == ZF_BAD_SOCKET) return ZF_RPC_UNAVAILABLE;
    enum zf_rpc_code result = ZF_RPC_UNAVAILABLE;
    if (zf_rpc_send_request(sock, cfg, method, params_json, deadline))
        result = zf_rpc_response(sock, cfg, deadline, out, cap, err_msg);
    zf_socket_close(sock);
    return result;
}

bool zf_chain_is_safe_testnet(const char *chain)
{
    return chain && (!strcmp(chain, "test") || !strcmp(chain, "regtest") ||
                     !strcmp(chain, "ironwood-rel2"));
}

static bool zf_rpc_check_chain(const struct zf_rpc *cfg, char chain[16], int64_t *blocks,
                               const char **err_msg)
{
    char info[8192];
    if (zf_rpc_call(cfg, "getblockchaininfo", "[]", info, sizeof(info), err_msg) != ZF_RPC_OK) return false;
    if (!zf_json_find_string(info, "chain", chain, 16) || !zf_chain_is_safe_testnet(chain)) {
        *err_msg = "Unsafe node chain. Only test, regtest, and ironwood-rel2 are accepted.";
        return false;
    }
    double value;
    if (!zf_json_find_number(info, "blocks", &value) || value < 0 || value > INT32_MAX ||
        value != (int64_t)value) {
        *err_msg = "Node did not report a valid block height.";
        return false;
    }
    *blocks = (int64_t)value;
    return true;
}

static bool zf_rpc_amount(struct zf_json value, int64_t *amount)
{
    char text[64];
    bool copied = value.len && value.data[0] == '"' ? zf_json_string(value, text, sizeof(text)) :
                  zf_copy(text, sizeof(text), value.data, value.len);
    return copied && zf_parse_amount(text, amount);
}

bool zf_rpc_probe_chain(const struct zf_rpc *cfg, struct zf_node *node, const char **err_msg)
{
    *node = (struct zf_node){0};
    char reply[8192];
    double peers;
    if (!zf_rpc_check_chain(cfg, node->chain, &node->blocks, err_msg) ||
        zf_rpc_call(cfg, "getnetworkinfo", "[]", reply, sizeof(reply), err_msg) != ZF_RPC_OK) return false;
    if (!zf_json_find_number(reply, "connections", &peers) || peers < 0 || peers > INT32_MAX ||
        peers != (int64_t)peers) {
        *err_msg = "Node did not report a valid peer count.";
        return false;
    }
    node->peers = (int64_t)peers;
    if (zf_rpc_call(cfg, "getbalance", "[]", reply, sizeof(reply), err_msg) != ZF_RPC_OK) return false;
    node->ok = zf_rpc_amount((struct zf_json){reply, strlen(reply)}, &node->balance);
    if (!node->ok) *err_msg = "Node did not report a valid wallet balance.";
    return node->ok;
}

struct zf_funding { char address[ZF_ADDRESS_CAP]; int64_t amount; };

static bool zf_rpc_funding_entry(struct zf_json entry, enum zf_addr_kind kind,
                                 struct zf_funding *funding)
{
    struct zf_json value;
    if (zf_json_find(entry, "spendable", &value) && !zf_json_equals(value, "true")) return false;
    return zf_json_find(entry, "address", &value) &&
           zf_json_string(value, funding->address, sizeof(funding->address)) &&
           zf_addr_classify(funding->address) == kind && zf_json_find(entry, "amount", &value) &&
           zf_rpc_amount(value, &funding->amount) && funding->amount > 0;
}

static bool zf_rpc_funding_add(struct zf_funding *totals, size_t *count,
                               const struct zf_funding *entry, int64_t needed)
{
    for (size_t i = 0; i < *count; ++i) {
        if (strcmp(totals[i].address, entry->address)) continue;
        if (entry->amount >= needed - totals[i].amount) return true;
        totals[i].amount += entry->amount;
        return false;
    }
    if (entry->amount >= needed) return true;
    if (*count < ZF_RATE_KEYS) totals[(*count)++] = *entry;
    return false;
}

static bool zf_rpc_find_funding(const struct zf_rpc *cfg, enum zf_addr_kind kind,
                                int64_t needed, char source[ZF_ADDRESS_CAP])
{
    char result[ZF_RPC_BODY_CAP];
    const char *method = kind == ZF_ADDR_TRANSPARENT ? "listunspent" : "z_listunspent";
    const char *error;
    if (zf_rpc_call(cfg, method, "[1]", result, sizeof(result), &error) != ZF_RPC_OK || result[0] != '[')
        return false;
    struct zf_json array = {result, strlen(result)}, entry;
    struct zf_funding totals[ZF_RATE_KEYS];
    size_t count = 0;
    while (zf_json_next(&array, &entry)) {
        struct zf_funding funding;
        if (zf_rpc_funding_entry(entry, kind, &funding) &&
            zf_rpc_funding_add(totals, &count, &funding, needed)) {
            snprintf(source, ZF_ADDRESS_CAP, "%s", funding.address);
            return true;
        }
    }
    return false;
}

static bool zf_rpc_shield_params(const struct zf_rpc *cfg, const char *address, int64_t amount,
                                 const char *zct, char params[384])
{
    /* Leave room for the usual wallet fee. The node decides the actual fee. */
    const int64_t fee_room = ZF_ZAT_PER_ZCT / 10000;
    char source[ZF_ADDRESS_CAP];
    if (amount > INT64_MAX - fee_room ||
        (!zf_rpc_find_funding(cfg, ZF_ADDR_TRANSPARENT, amount + fee_room, source) &&
         !zf_rpc_find_funding(cfg, ZF_ADDR_SAPLING, amount + fee_room, source))) return false;
    int n = snprintf(params, 384, "[\"%s\",[{\"address\":\"%s\",\"amount\":%s}]]", source, address, zct);
    return n > 0 && n < 384;
}

static bool zf_rpc_opid_valid(const char *id)
{
    static const char allowed[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_";
    return !strncmp(id, "opid-", 5) && id[5] && strspn(id, allowed) == strlen(id);
}

static enum zf_send_result zf_rpc_operation_result(const char *json, const char *id,
                                                  char txid[ZF_TXID_CAP])
{
    struct zf_json array = {json, strlen(json)}, op, value, result;
    char found_id[128], status[32];
    if (!zf_json_next(&array, &op) || !zf_json_find(op, "id", &value) ||
        !zf_json_string(value, found_id, sizeof(found_id)) || strcmp(id, found_id) ||
        !zf_json_find(op, "status", &value) || !zf_json_string(value, status, sizeof(status)))
        return ZF_SEND_UNCERTAIN;
    if (!strcmp(status, "failed") || !strcmp(status, "cancelled")) return ZF_SEND_FAILED;
    if (!strcmp(status, "success") && zf_json_find(op, "result", &result) &&
        zf_json_find(result, "txid", &value) && zf_json_string(value, txid, ZF_TXID_CAP) &&
        zf_txid_valid(txid)) return ZF_SEND_OK;
    return ZF_SEND_UNCERTAIN;
}

static void zf_rpc_poll_pause(void)
{
#ifdef _WIN32
    Sleep(500);
#else
    struct timespec pause = { .tv_nsec = 500000000 };
    nanosleep(&pause, NULL);
#endif
}

static enum zf_send_result zf_rpc_poll_operation(const struct zf_rpc *cfg, const char *id,
                                                char txid[ZF_TXID_CAP], const char **err_msg)
{
    char params[160], reply[8192];
    int n = snprintf(params, sizeof(params), "[[\"%s\"]]", id);
    if (n < 0 || (size_t)n >= sizeof(params)) return ZF_SEND_UNCERTAIN;
    int64_t deadline = zf_monotonic_ms() + ZF_RPC_TIMEOUT_MS;
    do {
        if (zf_rpc_call(cfg, "z_getoperationstatus", params, reply, sizeof(reply), err_msg) != ZF_RPC_OK)
            break;
        enum zf_send_result result = zf_rpc_operation_result(reply, id, txid);
        if (result != ZF_SEND_UNCERTAIN) {
            *err_msg = result == ZF_SEND_FAILED ? "The shielded transaction failed on the node." : NULL;
            return result;
        }
        zf_rpc_poll_pause();
    } while (zf_monotonic_ms() < deadline);
    *err_msg = "Shielded payout submitted. The node has not confirmed a transaction ID yet.";
    return ZF_SEND_UNCERTAIN;
}

static enum zf_send_result zf_rpc_send_drip(const struct zf_rpc *cfg, enum zf_addr_kind kind,
                                           const char *params, char txid[ZF_TXID_CAP], const char **err_msg)
{
    const char *method = kind == ZF_ADDR_TRANSPARENT ? "sendtoaddress" : "z_sendmany";
    char reply[1024], id[128];
    enum zf_rpc_code code = zf_rpc_call(cfg, method, params, reply, sizeof(reply), err_msg);
    if (code == ZF_RPC_REJECTED) return ZF_SEND_FAILED;
    if (code == ZF_RPC_OK && zf_json_string((struct zf_json){reply, strlen(reply)}, id, sizeof(id))) {
        if (zf_txid_valid(id)) {
            memcpy(txid, id, ZF_TXID_CAP);
            return ZF_SEND_OK;
        }
        if (kind == ZF_ADDR_SAPLING && zf_rpc_opid_valid(id))
            return zf_rpc_poll_operation(cfg, id, txid, err_msg);
    }
    *err_msg = "The node did not confirm the payout. It may still have been sent.";
    return ZF_SEND_UNCERTAIN;
}

enum zf_send_result zf_rpc_drip(const struct zf_rpc *cfg, const char *address,
                               int64_t amount, char txid[ZF_TXID_CAP], const char **err_msg)
{
    txid[0] = '\0';
    enum zf_addr_kind kind = zf_addr_classify(address);
    if (kind == ZF_ADDR_INVALID || amount <= 0) {
        *err_msg = "Invalid testnet address or drip amount.";
        return ZF_SEND_FAILED;
    }
    char chain[16], params[384], zct[32];
    int64_t blocks;
    if (!zf_rpc_check_chain(cfg, chain, &blocks, err_msg)) return ZF_SEND_FAILED;
    zf_format_amount(amount, zct);
    if (kind == ZF_ADDR_TRANSPARENT) {
        snprintf(params, sizeof(params), "[\"%s\",%s]", address, zct);
    } else {
        if (!zf_rpc_shield_params(cfg, address, amount, zct, params)) {
            *err_msg = "No confirmed spendable address could fund this Sapling drip and its fee.";
            return ZF_SEND_FAILED;
        }
        if (!zf_rpc_check_chain(cfg, chain, &blocks, err_msg)) return ZF_SEND_FAILED;
    }
    return zf_rpc_send_drip(cfg, kind, params, txid, err_msg);
}
