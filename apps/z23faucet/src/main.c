/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Parse faucet options and manage startup, serving, and shutdown.
 */
#include "zf.h"

#include <stdlib.h>
#include <string.h>

enum zf_option {
    ZF_BIND, ZF_PORT, ZF_RPC_HOST, ZF_RPC_PORT, ZF_DATADIR, ZF_CONF, ZF_RPC_USER, ZF_RPC_PASS,
    ZF_STATE_DIR, ZF_TTL, ZF_DRIP, ZF_DAILY_BUDGET, ZF_ADDRESS_WAIT, ZF_IP_WAIT, ZF_POW_BITS, ZF_OPTIONS
};

static const char *const zf_option_names[ZF_OPTIONS] = {
    "--bind", "--port", "--rpc-host", "--rpc-port", "--datadir", "--conf", "--rpc-user", "--rpc-pass",
    "--state-dir", "--ttl-days", "--drip-zct", "--daily-budget-zct", "--address-cooldown", "--ip-cooldown",
    "--pow-bits"
};

struct zf_options {
    char *values[ZF_OPTIONS];
    const char *bind_host, *state_dir;
    uint16_t port;
    int ttl, address_wait, ip_wait;
    int64_t budget;
};

static volatile sig_atomic_t zf_stop_requested;

static void zf_handle_signal(int sig)
{
    (void)sig;
    zf_stop_requested = 1;
}

static void zf_cli_help(void)
{
    puts("Usage: z23-faucet [options]\n"
         "  --datadir DIR or --conf FILE or --rpc-user USER --rpc-pass PASSWORD\n"
         "  --bind ADDRESS               HTTP bind address (127.0.0.1)\n"
         "  --port PORT                  HTTP port (18080)\n"
         "  --rpc-host ADDRESS           Local RPC address (127.0.0.1)\n"
         "  --rpc-port PORT              RPC port (18232)\n"
         "  --state-dir DIR              Persistent faucet state directory (./faucet-state)\n"
         "  --ttl-days DAYS              First-launch lifetime, clamped to 1–30 (30)\n"
         "  --drip-zct ZCT                Amount per request (0.1)\n"
         "  --daily-budget-zct ZCT        Rolling 24-hour amount limit (500)\n"
         "  --address-cooldown SECONDS   Per-address cooldown (600)\n"
         "  --ip-cooldown SECONDS        Per-IP cooldown (120)\n"
         "  --pow-bits N                 SHA-256 proof difficulty, 0 disables (18; range 0–24)\n"
         "  --self-test                  Run the offline faucet tests\n"
         "  --help                       Show this help");
}

static bool zf_cli_options(int argc, char **argv, struct zf_options *options)
{
    for (int i = 1; i < argc; i += 2) {
        size_t key = 0;
        while (key < ZF_OPTIONS && strcmp(argv[i], zf_option_names[key])) ++key;
        if (key == ZF_OPTIONS || i + 1 >= argc || options->values[key]) return false;
        options->values[key] = argv[i + 1];
    }
    return true;
}

static bool zf_cli_uint(const char *text, uint64_t max, unsigned fallback, unsigned *out)
{
    uint64_t value = fallback;
    if (text && (!zf_parse_u64(text, max, &value) || value == 0)) return false;
    *out = (unsigned)value;
    return true;
}

static bool zf_cli_ttl(const char *text, int *ttl)
{
    *ttl = ZF_DEFAULT_TTL_DAYS;
    if (!text) return true;
    bool negative = *text == '-';
    uint64_t days;
    if (!zf_parse_u64(text + negative, UINT64_MAX, &days)) return false;
    if (negative || days < 1) *ttl = 1;
    else *ttl = days > ZF_MAX_TTL_DAYS ? ZF_MAX_TTL_DAYS : (int)days;
    return true;
}

static bool zf_cli_numbers(struct zf_options *options, struct zf_service *service)
{
    unsigned port, rpc_port, address_wait, ip_wait;
    char *const *value = options->values;
    if (!zf_cli_uint(value[ZF_PORT], UINT16_MAX, 18080, &port) ||
        !zf_cli_uint(value[ZF_RPC_PORT], UINT16_MAX, 18232, &rpc_port) ||
        !zf_cli_uint(value[ZF_ADDRESS_WAIT], ZF_SECS_PER_DAY, ZF_DEFAULT_ADDRESS_COOLDOWN, &address_wait) ||
        !zf_cli_uint(value[ZF_IP_WAIT], ZF_SECS_PER_DAY, ZF_DEFAULT_IP_COOLDOWN, &ip_wait) ||
        !zf_cli_ttl(value[ZF_TTL], &options->ttl) ||
        !zf_pow_parse_bits(value[ZF_POW_BITS], &service->pow_bits)) return false;
    options->port = (uint16_t)port;
    service->rpc.port = (uint16_t)rpc_port;
    options->address_wait = (int)address_wait;
    options->ip_wait = (int)ip_wait;
    options->budget = ZF_DEFAULT_BUDGET;
    service->drip = ZF_DEFAULT_DRIP;
    if (value[ZF_DAILY_BUDGET] && !zf_parse_amount(value[ZF_DAILY_BUDGET], &options->budget)) return false;
    if (value[ZF_DRIP] && !zf_parse_amount(value[ZF_DRIP], &service->drip)) return false;
    return service->drip > 0 && service->drip <= options->budget;
}

static bool zf_rpc_is_local(const char *host)
{
    struct in_addr ipv4;
    struct in6_addr ipv6;
    if (inet_pton(AF_INET, host, &ipv4) == 1) return (ntohl(ipv4.s_addr) >> 24) == 127;
    return inet_pton(AF_INET6, host, &ipv6) == 1 && IN6_IS_ADDR_LOOPBACK(&ipv6);
}

static bool zf_cli_configure(struct zf_options *options, struct zf_service *service)
{
    char **values = options->values;
    const char *host = values[ZF_RPC_HOST] ? values[ZF_RPC_HOST] : "127.0.0.1";
    if (!strcmp(host, "localhost")) host = "127.0.0.1";
    if (!zf_rpc_is_local(host) || !zf_copy(service->rpc.host, sizeof(service->rpc.host), host, strlen(host))) {
        fputs("RPC requires a loopback address because Basic authentication uses local HTTP.\n", stderr);
        return false;
    }
    options->bind_host = values[ZF_BIND] ? values[ZF_BIND] : "127.0.0.1";
    options->state_dir = values[ZF_STATE_DIR] ? values[ZF_STATE_DIR] : "faucet-state";
    return zf_cli_numbers(options, service);
}

static bool zf_start_expiry(struct zf_service *service, const struct zf_options *options)
{
    service->time_start = zf_wall_now();
    service->monotonic_start = zf_monotonic_ms();
    if (service->monotonic_start < 0 ||
        !zf_expiry_init(&service->expiry, options->state_dir, options->ttl, service->time_start)) {
        fputs(service->expiry.destroyed ? "Refusing startup. Faucet destruction tombstone exists.\n" :
                                          "Could not initialize faucet expiry state.\n", stderr);
        return false;
    }
    return zf_service_running(service);
}

static bool zf_start_ready(struct zf_service *service, struct zf_options *options)
{
    if (!zf_start_expiry(service, options)) return false;
    char **value = options->values;
    if (!zf_rpc_load_auth(&service->rpc, value[ZF_DATADIR], value[ZF_CONF], value[ZF_RPC_USER], value[ZF_RPC_PASS])) {
        fputs("RPC credentials are unavailable. Supply a cookie directory, config file, or credential pair.\n", stderr);
        return false;
    }
    if (value[ZF_RPC_PASS]) zf_cleanse(value[ZF_RPC_PASS], strlen(value[ZF_RPC_PASS]));
    const char *error;
    if (!zf_rpc_probe_chain(&service->rpc, &service->node, &error)) {
        fprintf(stderr, "Refusing startup. %s\n", error ? error : "Node safety verification failed.");
        return false;
    }
    if (!zf_rate_init(&service->rate, options->state_dir, options->budget,
                      options->address_wait, options->ip_wait, zf_service_now(service))) {
        fputs("Could not load the faucet rate state.\n", stderr);
        return false;
    }
    service->next_probe_ms = zf_monotonic_ms() + 10000;
    return zf_service_running(service);
}

static int zf_run_faucet(int argc, char **argv)
{
    static struct zf_service service;
    struct zf_options options = {0};
    service.stop = &zf_stop_requested;
    service.rpc.running = zf_service_running;
    service.rpc.context = &service;
    int result = EXIT_FAILURE;
    if (!zf_cli_options(argc, argv, &options) || !zf_cli_configure(&options, &service)) {
        fputs("Invalid faucet options. Run --help for usage.\n", stderr);
    } else if (!zf_state_lock(options.state_dir)) {
        fputs("Could not lock the faucet state directory. Check permissions and other faucet processes.\n", stderr);
    } else if (zf_start_ready(&service, &options) && zf_http_serve(&service, options.bind_host, options.port)) {
        result = service.state_error ? EXIT_FAILURE : EXIT_SUCCESS;
    }
    if (options.values[ZF_RPC_PASS]) zf_cleanse(options.values[ZF_RPC_PASS], strlen(options.values[ZF_RPC_PASS]));
    zf_cleanse(service.rpc.auth, sizeof(service.rpc.auth));
    zf_state_unlock();
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        zf_cli_help();
        return EXIT_SUCCESS;
    }
    if (argc == 2 && !strcmp(argv[1], "--self-test")) return zf_self_test();
    if (signal(SIGINT, zf_handle_signal) == SIG_ERR || signal(SIGTERM, zf_handle_signal) == SIG_ERR) {
        fputs("Could not install faucet signal handlers.\n", stderr);
        return EXIT_FAILURE;
    }
    if (!zf_net_start()) {
        fputs("Could not initialize sockets.\n", stderr);
        return EXIT_FAILURE;
    }
    int result = zf_run_faucet(argc, argv);
    zf_net_stop();
    return result;
}
