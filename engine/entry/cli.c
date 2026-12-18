/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zclassic-cli — Native C23 RPC client for the z23 node.
 * No curl, no Python, no external dependencies.
 * Reads cookie auth automatically, sends JSON-RPC over HTTP. */

#include "rpc/client.h"
#include "util/parse_num.h"
#include "json/json.h"
#include "encoding/utilstrencodings.h"
#include "platform/socket_compat.h"
#include "base/safe_alloc.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(ZCL_TESTING) || !defined(ZCL_RPC_COMPOSER_TEST)
/* Wall-clock bounds so a dead-but-listening or firewalled RPC port cannot hang
 * the client indefinitely. Both overridable for tests. */
#define CLI_CONNECT_MS 2000
#define CLI_RECV_SEC   10

static bool cli_wait_connected(platform_socket_t sock, int budget_ms)
{
    struct platform_socket_poll_entry entry = { .socket = sock };
    int pr;
    do {
        pr = platform_socket_wait_writable_many(&entry, 1, budget_ms);
    } while (pr < 0 &&
             platform_socket_error_interrupted(platform_socket_last_error()));
    return pr > 0 && entry.writable && !entry.error;
}

/* Non-blocking connect bounded by CLI_CONNECT_MS. Returns 0 on success.
 * Every socket operation goes through platform/socket_compat.h so the client
 * builds unchanged on Windows, where poll(), fcntl() and errno do not apply
 * to sockets. */
static int cli_connect_deadline(platform_socket_t sock,
                                const struct sockaddr *addr, size_t alen,
                                int budget_ms)
{
    if (!platform_socket_set_nonblocking(sock, true))
        return -1;
    if (platform_socket_connect(sock, addr, alen) == 0) {
        if (!platform_socket_set_nonblocking(sock, false)) return -1;
        return 0;
    }
    if (!platform_socket_error_in_progress(platform_socket_last_error()))
        return -1;
    if (!cli_wait_connected(sock, budget_ms))
        return -1;
    int soerr = 0;
    if (platform_socket_pending_error(sock, &soerr) != 0 || soerr != 0)
        return -1;
    if (!platform_socket_set_nonblocking(sock, false))
        return -1;
    return 0;
}

static char g_cookie[256];
static int g_port = 18232;
static char g_host[64] = "127.0.0.1";

static bool read_cookie(const char *datadir)
{
    char path[512];
    int path_len = snprintf(path, sizeof(path), "%s/.cookie", datadir);
    if (path_len < 0 || (size_t)path_len >= sizeof(path)) {
        fprintf(stderr, "error=DATADIR_TOO_LONG the cookie path exceeds "
                "the %zu-byte path buffer — refusing (no silent "
                "truncation). Choose a shorter data directory; check options with: zclassic-cli\n", sizeof(path));
        return false;
    }
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t n = fread(g_cookie, 1, sizeof(g_cookie) - 1, f);
    fclose(f);
    g_cookie[n] = 0;
    /* Strip newline */
    char *nl = strchr(g_cookie, '\n');
    if (nl) *nl = 0;
    return n > 0;
}

/* True when the composed request length is exact and fits the buffer it
 * was composed into. snprintf truncates on overflow and reports the
 * would-have-written length; sending that length would read past the
 * buffer and publish a Content-Length the truncated body cannot satisfy. */
static bool rpc_request_fits(size_t body_cap, int blen)
{
    return blen >= 0 && (size_t)blen < body_cap;
}

static bool cli_send_http_request(platform_socket_t sock, const char *body,
                                  size_t body_len)
{
    size_t cookie_len = strlen(g_cookie);
    char auth_b64[512];
    if (EncodeBase64((const unsigned char *)g_cookie, cookie_len,
                     auth_b64, sizeof(auth_b64)) !=
        ((cookie_len + 2) / 3) * 4) {
        fprintf(stderr, "Cannot encode RPC credentials. The sign-in request could not be prepared. Check the node with: z23 status\n");
        return false;
    }

    char header[1024];
    int hlen = snprintf(header, sizeof(header),
        "POST / HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Authorization: Basic %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n", g_host, auth_b64, body_len);
    if (hlen < 0 || (size_t)hlen >= sizeof(header) ||
        !platform_socket_send_all(sock, header, (size_t)hlen) ||
        !platform_socket_send_all(sock, body, body_len)) {
        fprintf(stderr, "Cannot send request to %s:%d. The connection did not complete the request. Check the node with: z23 status\n", g_host, g_port);
        return false;
    }
    return true;
}

/* json_write reports the required size even when the buffer truncates.
 * Refuse partial parameters before composing or sending a request. */
#endif /* Composer-only inclusion for isolated ownership tests. */
static bool rpc_compose_params(const char *method, const char **params,
                                size_t nparams, char *buf, size_t cap)
{
    struct json_value value;
    if (!rpc_convert_values(method, params, nparams, &value)) {
        fprintf(stderr, "Failed to parse parameters. A command argument is invalid. Check command usage with: zclassic-cli help\n");
        json_free(&value);
        return false;
    }
    size_t needed = json_write(&value, buf, cap);
    json_free(&value);
    if (needed >= cap) {
        fprintf(stderr, "request too large: serialized parameters do not fit. Send fewer parameters; check usage with: zclassic-cli help\n");
        return false;
    }
    return true;
}

#if !defined(ZCL_TESTING) || !defined(ZCL_RPC_COMPOSER_TEST)
/* Send only a complete JSON-RPC body. Caller frees the response. */
static char *rpc_call(const char *body, size_t body_cap, int composed_len)
{
    if (!rpc_request_fits(body_cap, composed_len)) {
        fprintf(stderr, "request too large. Send fewer parameters; check usage with: zclassic-cli help\n");
        return NULL;
    }
    size_t body_len = (size_t)composed_len;
    platform_socket_t sock = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                  true, false);
    if (sock == PLATFORM_SOCKET_INVALID) {
        fprintf(stderr, "Cannot create socket. The system could not open a network connection. Check the node with: z23 status\n");
        return NULL;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)g_port);
    if (platform_socket_parse_address(AF_INET, g_host, &addr.sin_addr) != 1) {
        fprintf(stderr, "Cannot parse RPC host %s. Use a numeric IPv4 address; try the local node with: zclassic-cli -rpcconnect=127.0.0.1 getblockcount\n", g_host);
        platform_socket_close(sock);
        return NULL;
    }

    if (cli_connect_deadline(sock, (struct sockaddr *)&addr, sizeof(addr),
                             CLI_CONNECT_MS) < 0) {
        fprintf(stderr, "Cannot connect to %s:%d. The node may be stopped, still starting, or unreachable. Check it with: z23 status\n", g_host, g_port);
        platform_socket_close(sock);
        return NULL;
    }

    /* Past connect, a hang means the node accepted the socket but never
     * answered (busy/wedged). Bound each recv so the client cannot block
     * forever waiting on a reply that will not come. */
    (void)platform_socket_set_receive_timeout(sock, CLI_RECV_SEC * 1000);
    (void)platform_socket_set_send_timeout(sock, CLI_RECV_SEC * 1000);

    if (!cli_send_http_request(sock, body, body_len)) {
        platform_socket_close(sock);
        return NULL;
    }

    /* Read response */
    size_t cap = 65536, len = 0;
    char *buf = zcl_malloc(cap, "RPC response");
    if (!buf) {
        fprintf(stderr, "Not enough memory to read the node reply. Close other applications; check the node with: z23 status\n");
        platform_socket_close(sock);
        return NULL;
    }

    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            char *grown = zcl_realloc(buf, cap, "RPC response growth");
            if (!grown) {
                fprintf(stderr, "Not enough memory to finish reading the node reply. Close other applications; check the node with: z23 status\n");
                free(buf);
                platform_socket_close(sock);
                return NULL;
            }
            buf = grown;
        }
        int n = platform_socket_receive(sock, buf + len, cap - len - 1);
        if (n <= 0) break;
        len += (size_t)n;
    }
    platform_socket_close(sock);
    buf[len] = 0;

    /* Skip HTTP headers — find \r\n\r\n */
    char *body_start = strstr(buf, "\r\n\r\n");
    if (!body_start) return buf;
    body_start += 4;

    /* Move body to start of buffer */
    size_t blen = len - (size_t)(body_start - buf);
    memmove(buf, body_start, blen + 1);
    return buf;
}

static bool cli_set_rpcport(const char *s)
{
    int64_t port;
    if (!strspn(s, "+0123456789") || !zcl_parse_i64(s, &port) ||
        port < 1 || port > 65535) {
        fprintf(stderr, "Invalid RPC port: expected 1..65535. Try the default local port with: zclassic-cli -rpcport=18232 getblockcount\n");
        return false;
    }
    g_port = (int)port;
    return true;
}

/* Returns the first method argument, or -1 for an invalid option. */
static int cli_parse_options(int argc, char **argv, char *datadir, size_t cap)
{
    int i = 1;
    for (; i < argc; i++) {
        if (strncmp(argv[i], "-datadir=", 9) == 0) {
            int n = snprintf(datadir, cap, "%s", argv[i] + 9);
            if (n < 0 || (size_t)n >= cap) {
                fprintf(stderr, "error=DATADIR_TOO_LONG -datadir=DIR exceeds "
                        "the %zu-byte path buffer — refusing (no silent "
                        "truncation): a chopped cookie path can authenticate "
                        "against the wrong node. Choose a shorter data directory; check options with: zclassic-cli\n", cap);
                return -1;
            }
        } else if (strncmp(argv[i], "-rpcport=", 9) == 0) {
            if (!cli_set_rpcport(argv[i] + 9)) return -1;
        } else if (strncmp(argv[i], "-rpcconnect=", 12) == 0) {
            snprintf(g_host, sizeof(g_host), "%s", argv[i] + 12);
        } else {
            break;
        }
    }
    return i;
}

int main(int argc, char **argv)
{
    const char *home = getenv("HOME");
    char datadir[512];
    {
        int n;
        if (home)
            n = snprintf(datadir, sizeof(datadir), "%s/.zclassic-c23", home);
        else
            n = snprintf(datadir, sizeof(datadir), ".zclassic-c23");
        if (n < 0 || (size_t)n >= sizeof(datadir)) {
            fprintf(stderr, "error=DATADIR_TOO_LONG the default datadir "
                    "exceeds the %zu-byte path buffer — refusing (no "
                    "silent truncation). Choose a shorter data directory; check options with: zclassic-cli\n", sizeof(datadir));
            return 1;
        }
    }

    int arg_start = cli_parse_options(argc, argv, datadir, sizeof(datadir));
    if (arg_start < 0) return 1;

    if (arg_start >= argc) {
        fprintf(stderr, "Usage: zclassic-cli [options] <method> [params...]\n");
        fprintf(stderr, "\nExamples:\n");
        fprintf(stderr, "  zclassic-cli getblockcount\n");
        fprintf(stderr, "  zclassic-cli getbalance\n");
        fprintf(stderr, "  zclassic-cli z_gettotalbalance\n");
        fprintf(stderr, "  zclassic-cli chainview 100 5\n");
        fprintf(stderr, "  zclassic-cli z_sendmany \"zs1...\" '[{\"address\":\"zs1...\",\"amount\":0.001}]'\n");
        fprintf(stderr, "  zclassic-cli sendtoaddress t1... 0.01\n");
        fprintf(stderr, "\nOptions:\n");
        fprintf(stderr, "  -datadir=<dir>       Data directory (default: ~/.zclassic-c23)\n");
        fprintf(stderr, "  -rpcport=<port>      RPC port (default: 18232)\n");
        fprintf(stderr, "  -rpcconnect=<host>   RPC host (default: 127.0.0.1)\n");
        return 1;
    }

    if (!read_cookie(datadir)) {
        fprintf(stderr, "Cannot read cookie from %s/.cookie\n"
                "The node may be stopped, still starting, or using a different data directory. Check it with: z23 status\n", datadir);
        return 1;
    }

    const char *method = argv[arg_start];
    const char **params = (const char **)&argv[arg_start + 1];
    int nparams = argc - arg_start - 1;

    /* Convert string params to proper JSON types using the convert table */
    char params_buf[32768];
    if (!rpc_compose_params(method, params, (size_t)nparams,
                            params_buf, sizeof(params_buf))) {
        return 1;
    }

    /* Build JSON-RPC request */

    char body[65536];
    int blen = snprintf(body, sizeof(body),
        "{\"jsonrpc\":\"1.0\",\"id\":\"cli\",\"method\":\"%s\",\"params\":%s}",
        method, params_buf);

    char *response = rpc_call(body, sizeof(body), blen);
    if (!response) {
        fprintf(stderr, "RPC call failed. No complete reply was available. Check the node with: z23 status\n");
        return 1;
    }

    int rc = rpc_cli_print_json_result(response, stdout, stderr);
    free(response);
    return rc;
}
#endif /* ZCL_RPC_COMPOSER_TEST */
