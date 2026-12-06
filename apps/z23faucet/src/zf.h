/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Declare shared faucet types, settings, and interfaces.
 */
#ifndef ZF_H
#define ZF_H

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#else
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#endif

#include <inttypes.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>
typedef int zf_socket;
#define ZF_BAD_SOCKET (-1)
#else
typedef SOCKET zf_socket;
#define ZF_BAD_SOCKET INVALID_SOCKET
#endif

enum {
    ZF_DEFAULT_TTL_DAYS = 30, ZF_MAX_TTL_DAYS = 30, ZF_SECS_PER_DAY = 86400,
    ZF_DEFAULT_ADDRESS_COOLDOWN = 600, ZF_DEFAULT_IP_COOLDOWN = 120,
    ZF_DEFAULT_POW_BITS = 18, ZF_MAX_POW_BITS = 24, ZF_CHALLENGE_TTL = 120,
    ZF_CHALLENGE_CAP = 33, ZF_CHALLENGE_SLOTS = 512,
    ZF_RATE_KEYS = 256, ZF_RECENT_DRIPS = 16, ZF_RATE_EVENTS = 8192,
    ZF_ADDRESS_CAP = 97, ZF_IP_CAP = 46, ZF_TXID_CAP = 65, ZF_PATH_CAP = 1024,
    ZF_RPC_TIMEOUT_MS = 10000, ZF_RPC_BODY_CAP = 65536, ZF_AUTH_CAP = 512
};
#define ZF_ZAT_PER_ZCT INT64_C(100000000)
#define ZF_DEFAULT_BUDGET (INT64_C(500) * ZF_ZAT_PER_ZCT)
#define ZF_DEFAULT_DRIP (ZF_ZAT_PER_ZCT / 10)

enum zf_addr_kind { ZF_ADDR_INVALID, ZF_ADDR_TRANSPARENT, ZF_ADDR_SAPLING };

struct zf_json { const char *data; size_t len; };

struct zf_expiry {
    char state_dir[ZF_PATH_CAP];
    int64_t launch_unix, expires_unix;
    bool destroyed;
};

struct zf_rate_key { char key[ZF_ADDRESS_CAP]; int64_t until; };
struct zf_drip {
    char address[ZF_ADDRESS_CAP], ip[ZF_IP_CAP], txid[ZF_TXID_CAP];
    int64_t amount, at;
};

struct zf_rate {
    struct zf_rate_key addresses[ZF_RATE_KEYS], ips[ZF_RATE_KEYS];
    struct zf_drip events[ZF_RATE_EVENTS], recent[ZF_RECENT_DRIPS];
    size_t head, count, recent_next, recent_count;
    int64_t total, latest, budget;
    int address_cooldown, ip_cooldown;
    char path[ZF_PATH_CAP];
};

typedef bool (*zf_keep_running)(void *context);
typedef bool (*zf_file_writer)(FILE *file, const void *context);

struct zf_rpc {
    char host[ZF_IP_CAP], auth[ZF_AUTH_CAP];
    uint16_t port;
    zf_keep_running running;
    void *context;
};

struct zf_node {
    char chain[16];
    int64_t blocks, peers, balance;
    bool ok;
};

struct zf_challenge { char token[ZF_CHALLENGE_CAP]; int64_t expires_ms; };

struct zf_service {
    struct zf_rpc rpc;
    struct zf_expiry expiry;
    struct zf_rate rate;
    struct zf_node node;
    struct zf_challenge challenges[ZF_CHALLENGE_SLOTS];
    const volatile sig_atomic_t *stop;
    int64_t drip, next_probe_ms, time_start, monotonic_start;
    int pow_bits;
    bool state_error;
};

struct zf_endpoint { struct sockaddr_storage address; socklen_t size; };

struct zf_http_headers {
    size_t length;
    bool has_length;
};

enum zf_rpc_code { ZF_RPC_OK, ZF_RPC_REJECTED, ZF_RPC_UNAVAILABLE };
enum zf_send_result { ZF_SEND_OK, ZF_SEND_FAILED, ZF_SEND_UNCERTAIN };

void zf_cleanse(void *ptr, size_t len);
bool zf_copy(char *out, size_t cap, const char *src, size_t len);
bool zf_base64_encode(const void *ptr, size_t len, char *out, size_t cap);
bool zf_json_escape(const char *value, char *out, size_t cap);
bool zf_json_find(struct zf_json object, const char *key, struct zf_json *value);
bool zf_json_next(struct zf_json *array, struct zf_json *value);
bool zf_json_string(struct zf_json value, char *out, size_t cap);
bool zf_json_find_string(const char *json, const char *key, char *out, size_t cap);
bool zf_json_find_number(const char *json, const char *key, double *out);
bool zf_json_find_bool(const char *json, const char *key, bool *out);
bool zf_json_equals(struct zf_json value, const char *literal);
enum zf_addr_kind zf_addr_classify(const char *addr);
bool zf_parse_u64(const char *text, uint64_t limit, uint64_t *out);
bool zf_parse_amount(const char *text, int64_t *amount);
void zf_format_amount(int64_t amount, char out[32]);
bool zf_txid_valid(const char *txid);
bool zf_ascii_equal(const char *text, size_t len, const char *word);
int64_t zf_wall_now(void);
int64_t zf_monotonic_ms(void);

void zf_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
int zf_pow_leading_zeros(const uint8_t hash[32]);
bool zf_pow_verify(const char *challenge, const char *address, uint64_t nonce, int bits);
bool zf_pow_solve(const char *challenge, const char *address, int bits, uint64_t max_iters,
                  uint64_t *nonce_out);
bool zf_pow_parse_bits(const char *text, int *out);
bool zf_challenge_generate(char token[ZF_CHALLENGE_CAP]);

bool zf_state_path(char out[ZF_PATH_CAP], const char *dir, const char *name);
bool zf_atomic_write(const char *path, zf_file_writer write_file, const void *context,
                     bool replace);
bool zf_expiry_init(struct zf_expiry *ex, const char *state_dir, int ttl_days, int64_t now);
int64_t zf_expiry_remaining(const struct zf_expiry *ex, int64_t now);
bool zf_expiry_expired(const struct zf_expiry *ex, int64_t now);
bool zf_expiry_self_destruct(struct zf_expiry *ex, int64_t now, void *secret, size_t len);
void zf_expiry_format_countdown(int64_t remaining, char *out, size_t cap);
bool zf_state_lock(const char *dir);
void zf_state_unlock(void);

bool zf_rate_init(struct zf_rate *rate, const char *dir, int64_t budget,
                  int address_cooldown, int ip_cooldown, int64_t now);
int64_t zf_rate_check(struct zf_rate *rate, const char *address, const char *ip,
                      int64_t amount, int64_t now);
bool zf_rate_record(struct zf_rate *rate, const char *address, const char *ip,
                    int64_t amount, const char *txid, int64_t now);
bool zf_rate_finish(struct zf_rate *rate, enum zf_send_result result, const char *txid, int64_t now);

bool zf_net_start(void);
void zf_net_stop(void);
bool zf_endpoint_parse(struct zf_endpoint *ep, const char *host, uint16_t port);
zf_socket zf_socket_open(int family);
void zf_socket_close(zf_socket sock);
bool zf_socket_nonblocking(zf_socket sock);
int zf_socket_wait(zf_socket sock, bool writing, int64_t deadline_ms,
                   zf_keep_running running, void *context);
int zf_socket_recv(zf_socket sock, char *buf, size_t cap, int64_t deadline_ms,
                   zf_keep_running running, void *context);
bool zf_socket_send(zf_socket sock, const char *buf, size_t len, int64_t deadline_ms,
                    zf_keep_running running, void *context);
bool zf_http_header(const char *line, size_t len, struct zf_http_headers *headers);

bool zf_rpc_load_auth(struct zf_rpc *rpc, const char *datadir, const char *conf,
                      const char *user, const char *password);
enum zf_rpc_code zf_rpc_call(const struct zf_rpc *cfg, const char *method,
                            const char *params_json, char *out, size_t cap,
                            const char **err_msg);
bool zf_chain_is_safe_testnet(const char *chain);
bool zf_rpc_probe_chain(const struct zf_rpc *cfg, struct zf_node *node, const char **err_msg);
enum zf_send_result zf_rpc_drip(const struct zf_rpc *cfg, const char *address,
                               int64_t amount, char txid[ZF_TXID_CAP], const char **err_msg);

bool zf_service_running(void *context);
int64_t zf_service_now(const struct zf_service *service);
bool zf_http_extract_address(const char *body, char *out, size_t cap);
void zf_http_handle(struct zf_service *service, zf_socket client, const char *ip);
bool zf_http_serve(struct zf_service *service, const char *bind_host, uint16_t port);
int zf_self_test(void);

#endif
