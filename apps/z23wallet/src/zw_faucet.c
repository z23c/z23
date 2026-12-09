/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Public faucet client. The only wallet data on this connection is the
 * transparent testnet address supplied with the proof. */
#include <inttypes.h>
#include "zw_thread.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "platform/socket_compat.h"
#include "platform/time_compat.h"
#include "zw_send.h"

enum { ZW_FAUCET_MS = 10000, ZW_FAUCET_REPLY = 16384, ZW_FAUCET_BITS = 24 };

static bool zw_faucet_host_valid(const char *host, size_t len)
{
    const char *alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    size_t label = 0;
    for (size_t i = 0; i < len; i++) {
        char c = host[i];
        if (c == '.') {
            if (!label || host[i - 1] == '-') return false;
            label = 0;
        } else {
            if (c == '-' ? !label : !strchr(alnum, c)) return false;
            if (++label > 63) return false;
        }
    }
    return host[len - 1] != '-';
}

bool zw_faucet_parse(const char *url, struct zw_options *o)
{
    if (strncmp(url, "http://", 7)) return false;
    const char *host = url + 7, *sep = strchr(host, ':');
    if (!sep) return false;
    size_t len = (size_t)(sep - host);
    if (!len || len >= sizeof(o->faucet_host) || !zw_faucet_host_valid(host, len)) return false;
    char name[sizeof(o->faucet_host)];
    memcpy(name, host, len);
    name[len] = 0;
    struct in_addr numeric;
    if (strspn(name, "0123456789.") == len && platform_socket_parse_address(AF_INET, name, &numeric) != 1)
        return false;
    const char *port = sep + 1;
    if (!*port || port[strspn(port, "0123456789")]) return false;
    unsigned long n = strtoul(port, NULL, 10);
    if (!n || n > UINT16_MAX) return false;
    memcpy(o->faucet_host, name, len + 1);
    o->faucet_port = (uint16_t)n;
    return true;
}

bool zw_faucet_visible(const struct zw_model *m)
{
    if (m->conn != ZW_CONN_ONLINE || !m->have_chain || !m->testnet) return false;
    if (zw_ironwood_release2_chain(m)) return !m->chain.application_held;
    return !zw_ironwood_chain(m) && !strcmp(m->chain.chain, m->regtest ? "regtest" : "test");
}

bool zw_faucet_solve(const char *challenge, const char *address, unsigned bits,
                     struct zw_cancel *cancel, uint64_t *nonce)
{
    char text[160], digits[20];
    int prefix = snprintf(text, sizeof(text), "%s:%s:", challenge, address);
    if (bits > ZW_FAUCET_BITS || prefix < 0 || (size_t)prefix + sizeof(digits) > sizeof(text)) return false;
    uint64_t deadline = zw_monotonic_ms() + 30000;
    for (uint64_t i = 0;; i++) {
        if (!(i % 256) && (zw_cancelled(cancel) || zw_monotonic_ms() >= deadline)) return false;
        char *p = digits + sizeof(digits);
        uint64_t n = i;
        do {
            *--p = (char)('0' + n % 10);
            n /= 10;
        } while (n);
        size_t len = (size_t)(digits + sizeof(digits) - p);
        memcpy(text + prefix, p, len);
        uint8_t digest[32];
        zw_sha256((const uint8_t *)text, (size_t)prefix + len, digest);
        uint32_t first = (uint32_t)digest[0] << 16 | (uint32_t)digest[1] << 8 | digest[2];
        if (!(first >> (24 - bits))) {
            *nonce = i;
            return true;
        }
    }
}

/* System DNS can outlive a socket deadline. One detached resolution owns its
 * input and result, and can finish even after the wallet worker has exited. */
struct zw_faucet_dns {
    atomic_int refs;
    atomic_bool done;
    bool found;
    struct in_addr address;
    char host[254];
};

static atomic_bool zw_faucet_resolving;

static void zw_faucet_dns_release(struct zw_faucet_dns *dns)
{
    if (atomic_fetch_sub(&dns->refs, 1) == 1) free(dns);
}

static ZW_THREAD_MAIN zw_faucet_lookup(void *arg)
{
    struct zw_faucet_dns *dns = arg;
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *ai;
    if (platform_socket_runtime_init() && !getaddrinfo(dns->host, NULL, &hints, &ai)) {
        struct sockaddr_in address;
        memcpy(&address, ai->ai_addr, sizeof(address));
        dns->address = address.sin_addr;
        dns->found = true;
        freeaddrinfo(ai);
    }
    atomic_store(&dns->done, true);
    atomic_store(&zw_faucet_resolving, false);
    zw_faucet_dns_release(dns);
    return 0;
}

static bool zw_faucet_resolve(const char *host, struct in_addr *address,
                              uint64_t deadline, struct zw_cancel *cancel)
{
    if (platform_socket_parse_address(AF_INET, host, address) == 1) return true;
    if (atomic_exchange(&zw_faucet_resolving, true)) return false;
    struct zw_faucet_dns *dns = calloc(1, sizeof(*dns));
    zw_thread thread;
    if (dns) {
        zw_copy(dns->host, sizeof(dns->host), host);
        atomic_init(&dns->refs, 2);
        atomic_init(&dns->done, false);
    }
    if (!dns || !zw_thread_start(&thread, zw_faucet_lookup, dns)) {
        free(dns);
        atomic_store(&zw_faucet_resolving, false);
        return false;
    }
    zw_thread_detach(thread);
    while (!atomic_load(&dns->done) && !zw_cancelled(cancel) && zw_monotonic_ms() < deadline)
        zw_sleep_ms(10);
    bool ok = atomic_load(&dns->done) && dns->found;
    if (ok) *address = dns->address;
    zw_faucet_dns_release(dns);
    return ok;
}

static bool zw_faucet_status(const struct json_value *v, int status, char *message)
{
    if (status == 410) memcpy(message, "The 30-day testnet faucet has expired.",
                              sizeof("The 30-day testnet faucet has expired."));
    else if (status == 200 && json_get_bool(json_get(v, "ok"))) return true;
    else {
        const char *error = json_get_str(json_get(v, "error"));
        zw_copy(message, 128, error && *error ? error :
                 status == 429 ? "Faucet rate limit reached. Try again later." : "Faucet request failed.");
        for (unsigned char *p = (unsigned char *)message; *p; p++)
            if (*p < 32 || *p > 126) *p = ' ';
    }
    return false;
}

static bool zw_faucet_http(const char *host, const struct sockaddr_in *addr, const char *body,
                            uint64_t deadline, struct zw_cancel *cancel, struct json_value *v, char *message)
{
    char request[544];
    snprintf(request, sizeof(request),
             "%s HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\n"
             "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
             body ? "POST /drip" : "GET /challenge", host, (unsigned)ntohs(addr->sin_port),
             body ? strlen(body) : 0, body ? body : "");
    struct zw_buf raw = {0};
    enum zw_err e = zw_http_public(addr, request, ZW_FAUCET_REPLY, deadline, cancel, &raw);
    int status = 0;
    if (e == ZW_OK) {
        const char *data = zw_http_reply_body(raw.data, &raw.len, &status);
        if (data) json_read(v, data, raw.len);
    }
    zw_buf_free(&raw);
    return zw_faucet_status(v, status, message);
}

static bool zw_faucet_hex(const char *s, size_t len)
{
    return s && zw_hex_span(s) == len && !s[len];
}

static bool zw_faucet_payload(const struct json_value *v, const char *address, struct zw_cancel *cancel,
                               char body[200], char *message)
{
    const struct json_value *difficulty = json_get(v, "pow_bits");
    int64_t bits = difficulty && difficulty->type == JSON_INT ? difficulty->val.i : -1;
    const char *challenge = json_get_str(json_get(v, "challenge"));
    uint64_t nonce;
    if (bits > ZW_FAUCET_BITS)
        memcpy(message, "Faucet PoW difficulty too high", sizeof("Faucet PoW difficulty too high"));
    else if (bits < 0 || !zw_faucet_hex(challenge, 32))
        memcpy(message, "Invalid faucet challenge.", sizeof("Invalid faucet challenge."));
    else if (!bits) {
        snprintf(body, 200, "{\"address\":\"%s\"}", address);
        return true;
    } else if (zw_faucet_solve(challenge, address, (unsigned)bits, cancel, &nonce)) {
        snprintf(body, 200, "{\"address\":\"%s\",\"challenge\":\"%s\",\"pow_nonce\":%" PRIu64 "}",
                 address, challenge, nonce);
        return true;
    } else memcpy(message, "Faucet proof did not finish. Try again.", sizeof("Faucet proof did not finish. Try again."));
    return false;
}

void zw_faucet_run(struct zw_rpc *r, struct zw_faucet_job *job, struct zw_result *out)
{
    out->kind = ZW_Q_FAUCET;
    out->err = ZW_ERR_IO;
    char *message = out->faucet_status;
    memcpy(message, "No testnet receiving address available.", sizeof("No testnet receiving address available."));
    if (!zw_faucet_address(r, job, out)) return;
    const char *host = r->opt->faucet_port ? r->opt->faucet_host : "74.50.74.102";
    uint16_t default_port = job->ironwood ? 28080 : 18080;
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_port = htons(r->opt->faucet_port ? r->opt->faucet_port : default_port)
    };
    uint64_t deadline = zw_monotonic_ms() + ZW_FAUCET_MS;
    memcpy(message, "Could not resolve faucet host.", sizeof("Could not resolve faucet host."));
    if (!zw_faucet_resolve(host, &addr.sin_addr, deadline, r->cancel)) return;
    struct json_value reply = {0};
    char body[200];
    bool ready = zw_faucet_http(host, &addr, NULL, deadline, r->cancel, &reply, message) &&
                 zw_faucet_payload(&reply, job->address, r->cancel, body, message);
    json_free(&reply);
    if (!ready) return;
    if (zw_faucet_http(host, &addr, body, zw_monotonic_ms() + ZW_FAUCET_MS, r->cancel, &reply, message)) {
        const char *txid = json_get_str(json_get(&reply, "txid"));
        memcpy(message, "Faucet sent test ZCT! Confirming soon.", sizeof("Faucet sent test ZCT! Confirming soon."));
        if (zw_faucet_hex(txid, 64))
            snprintf(message, sizeof(out->faucet_status), "Faucet sent test ZCT! Txid %.8s", txid);
        out->err = ZW_OK;
    }
    json_free(&reply);
}
