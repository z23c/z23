/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#if defined(_WIN32)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "sky_combat/world_flight.h"
#include "sky_combat/world_server.h"

enum {
    UDP_BUFFER_BYTES = 4 * 1024 * 1024,
    MAX_RECV_PER_TICK = 2048,
    RECV_BUDGET_US = 4000,
};

struct server_options {
    struct world_server_config config;
    const char *bind_ip;
    const char *status_path;
    uint32_t port;
    uint32_t seconds;
    uint32_t summary_ms;
};

static volatile sig_atomic_t interrupted;

static void stop_signal(int signo)
{
    (void)signo;
    interrupted = 1;
}

#if defined(_WIN32)
typedef SOCKET socket_handle;
typedef int socket_size;
#define BAD_SOCKET INVALID_SOCKET
#define socket_close closesocket

static LARGE_INTEGER counter_hz;
static HANDLE tick_timer;
static volatile LONG console_interrupted;

static BOOL WINAPI stop_console(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) return FALSE;
    InterlockedExchange(&console_interrupted, 1);
    return TRUE;
}

static bool should_stop(void)
{
    return interrupted || InterlockedCompareExchange(&console_interrupted, 0, 0) != 0;
}

static bool platform_start(void)
{
    if (signal(SIGINT, stop_signal) == SIG_ERR || signal(SIGTERM, stop_signal) == SIG_ERR) {
        fputs("WORLD_SERVER could not install signal handlers\n", stderr);
        return false;
    }
    WSADATA winsock;
    const int error = WSAStartup(MAKEWORD(2, 2), &winsock);
    if (error != 0) {
        fprintf(stderr, "WORLD_SERVER WSAStartup failed (%d)\n", error);
        return false;
    }

    /* CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, also usable with older SDKs. */
    tick_timer = CreateWaitableTimerExW(NULL, NULL, 0x2, TIMER_ALL_ACCESS);
    if (!tick_timer) tick_timer = CreateWaitableTimerW(NULL, FALSE, NULL);
    if (QueryPerformanceFrequency(&counter_hz) && tick_timer &&
        SetConsoleCtrlHandler(stop_console, TRUE)) return true;

    fprintf(stderr, "WORLD_SERVER Win32 initialization failed (%lu)\n",
            (unsigned long)GetLastError());
    if (tick_timer) CloseHandle(tick_timer);
    WSACleanup();
    return false;
}

static void platform_stop(void)
{
    SetConsoleCtrlHandler(stop_console, FALSE);
    CloseHandle(tick_timer);
    WSACleanup();
}

static uint64_t monotonic_us(void *ctx)
{
    (void)ctx;
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    const uint64_t count = (uint64_t)now.QuadPart;
    const uint64_t hz = (uint64_t)counter_hz.QuadPart;
    return count / hz * UINT64_C(1000000) + count % hz * UINT64_C(1000000) / hz;
}

static void wait_us(uint64_t us)
{
    LARGE_INTEGER due = {.QuadPart = -(LONGLONG)us * 10};
    if (SetWaitableTimer(tick_timer, &due, 0, NULL, NULL, FALSE) &&
        WaitForSingleObject(tick_timer, INFINITE) == WAIT_OBJECT_0) return;
    Sleep((DWORD)((us + 999u) / 1000u));
}

static bool wait_packet(socket_handle sock, uint64_t us)
{
    fd_set ready;
    FD_ZERO(&ready);
    FD_SET(sock, &ready);
    struct timeval timeout = {.tv_usec = (long)us};
    const int result = select(0, &ready, NULL, NULL, &timeout);
    if (result < 0 && !should_stop()) wait_us(us);
    return result > 0;
}

static bool random_bytes(uint8_t *bytes, size_t len)
{
    return BCryptGenRandom(NULL, bytes, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

static bool socket_nonblocking(socket_handle sock)
{
    u_long enabled = 1u;
    return ioctlsocket(sock, (long)FIONBIO, &enabled) == 0;
}

static int socket_error(void)
{
    return WSAGetLastError();
}

static bool recv_retry(int err)
{
    /* A peer that closed its UDP port can cause an asynchronous ICMP error. */
    return err == WSAEINTR || err == WSAECONNRESET || err == WSAENETRESET;
}

#else
typedef int socket_handle;
typedef socklen_t socket_size;
#define BAD_SOCKET (-1)
#define socket_close close

static bool should_stop(void)
{
    return interrupted != 0;
}

static bool platform_start(void)
{
    struct sigaction action = {.sa_handler = stop_signal};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) == 0 && sigaction(SIGTERM, &action, NULL) == 0)
        return true;
    perror("WORLD_SERVER sigaction");
    return false;
}

static void platform_stop(void)
{
}

static uint64_t monotonic_us(void *ctx)
{
    (void)ctx;
    struct timespec now = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        perror("WORLD_SERVER clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (uint64_t)now.tv_sec * UINT64_C(1000000) + (uint64_t)now.tv_nsec / 1000u;
}

static void wait_us(uint64_t us)
{
    const struct timespec duration = {
        .tv_sec = (time_t)(us / UINT64_C(1000000)),
        .tv_nsec = (long)(us % UINT64_C(1000000)) * 1000L,
    };
    nanosleep(&duration, NULL);
}

static bool wait_packet(socket_handle sock, uint64_t us)
{
    struct pollfd ready = {.fd = sock, .events = POLLIN};
    const int result = poll(&ready, 1, (int)((us + 999u) / 1000u));
    if (result < 0 && errno != EINTR) wait_us(us);
    return result > 0 && (ready.revents & (POLLIN | POLLERR)) != 0;
}

static bool random_bytes(uint8_t *bytes, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (len != 0u) {
        ssize_t n = read(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        bytes += n;
        len -= (size_t)n;
    }
    close(fd);
    return len == 0u;
}

static bool socket_nonblocking(socket_handle sock)
{
    const int flags = fcntl(sock, F_GETFL, 0);
    return flags >= 0 && fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0;
}

static int socket_error(void)
{
    return errno;
}

static bool recv_retry(int err)
{
    return err == EINTR || err == ECONNREFUSED;
}
#endif

static void usage(FILE *out)
{
    fputs("Usage: z23-world-server [--bind=0.0.0.0] [--port=23256]\n"
          "       [--seconds=0] [--epoch=1] [--seed=1] [--map-id=1]\n"
          "       [--status-json=PATH] [--summary-ms=1000] [--env-warmth=0]\n", out);
}

static bool parse_u32(const char *value, uint32_t max, uint32_t *out)
{
    if (value[0] < '0' || value[0] > '9') return false;
    char *end;
    errno = 0;
    const uintmax_t parsed = strtoumax(value, &end, 10);
    if (*end || errno == ERANGE || parsed > max) return false;
    *out = (uint32_t)parsed;
    return true;
}

static bool parse_option(struct server_options *options, const char *arg)
{
    const char *equals = strchr(arg, '=');
    if (!equals || equals[1] == '\0') return false;
    const size_t name_len = (size_t)(equals - arg);
    const char *value = equals + 1;
    if (name_len == sizeof "--bind" - 1u && memcmp(arg, "--bind", name_len) == 0) {
        options->bind_ip = value;
        return true;
    }
    if (name_len == sizeof "--status-json" - 1u && memcmp(arg, "--status-json", name_len) == 0) {
        if (strlen(value) >= WORLD_METRICS_PATH_MAX) return false;
        options->status_path = value;
        return true;
    }
    const struct {
        const char *name;
        uint32_t *out;
        uint32_t max;
    } numeric[] = {
        {"--port", &options->port, UINT16_MAX},
        {"--seconds", &options->seconds, UINT32_MAX},
        {"--epoch", &options->config.epoch, UINT32_MAX},
        {"--seed", &options->config.seed, UINT32_MAX},
        {"--map-id", &options->config.map_id, UINT32_MAX},
        {"--summary-ms", &options->summary_ms, UINT32_MAX},
        {"--env-warmth", &options->config.env_warmth, UINT32_MAX},
    };
    for (size_t i = 0; i < sizeof numeric / sizeof numeric[0]; ++i) {
        if (strlen(numeric[i].name) == name_len && memcmp(arg, numeric[i].name, name_len) == 0)
            return parse_u32(value, numeric[i].max, numeric[i].out);
    }
    return false;
}

static int socket_buffer(socket_handle sock, int opt)
{
    int bytes = UDP_BUFFER_BYTES;
    setsockopt(sock, SOL_SOCKET, opt, (const char *)&bytes, sizeof bytes);
    socket_size len = sizeof bytes;
    if (getsockopt(sock, SOL_SOCKET, opt, (char *)&bytes, &len) != 0) return -1;
    return bytes;
}

static socket_handle bind_socket(const char *ip, uint32_t *port)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons((uint16_t)*port),
    };
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        fprintf(stderr, "WORLD_SERVER invalid IPv4 bind address: %s\n", ip);
        return BAD_SOCKET;
    }

    socket_handle sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == BAD_SOCKET) {
        fprintf(stderr, "WORLD_SERVER socket failed (%d)\n", socket_error());
        return BAD_SOCKET;
    }
    socket_size len = sizeof addr;
    if (!socket_nonblocking(sock) || bind(sock, (const struct sockaddr *)&addr, len) != 0 ||
        getsockname(sock, (struct sockaddr *)&addr, &len) != 0) {
        fprintf(stderr, "WORLD_SERVER socket setup failed for %s:%" PRIu32 " (%d)\n",
                ip, *port, socket_error());
        socket_close(sock);
        return BAD_SOCKET;
    }

    const int recv_bytes = socket_buffer(sock, SO_RCVBUF);
    const int send_bytes = socket_buffer(sock, SO_SNDBUF);
    fprintf(stderr, "WORLD_SERVER_UDP_BUFFERS target_bytes=%d recv_bytes=%d send_bytes=%d\n",
            UDP_BUFFER_BYTES, recv_bytes, send_bytes);
    *port = ntohs(addr.sin_port);
    return sock;
}

static bool send_packet(void *ctx, struct world_endpoint endpoint, const uint8_t *buf, size_t size)
{
    const socket_handle sock = *(const socket_handle *)ctx;
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(endpoint.port),
    };
    memcpy(&addr.sin_addr, endpoint.ipv4, sizeof endpoint.ipv4);
    return sendto(sock, (const char *)buf, (int)size, 0,
                  (const struct sockaddr *)&addr, sizeof addr) == (int)size;
}

static void receive_packets(socket_handle sock, struct world_server *server, uint64_t deadline)
{
    /* A full IPv4 datagram fits, so the protocol can reject an oversized
     * packet and count its real wire length. */
    uint8_t data[UINT16_MAX];
    for (unsigned i = 0; i < MAX_RECV_PER_TICK && !should_stop(); ++i) {
        if ((i % 16u) == 0u && monotonic_us(NULL) >= deadline) break;
        struct sockaddr_in addr = {0};
        socket_size addr_size = sizeof addr;
        const int n = (int)recvfrom(sock, (char *)data, sizeof data, 0,
                                    (struct sockaddr *)&addr, &addr_size);
        if (n < 0) {
            if (recv_retry(socket_error())) continue;
            break;
        }
        struct world_endpoint endpoint = {.port = ntohs(addr.sin_port)};
        memcpy(endpoint.ipv4, &addr.sin_addr, sizeof endpoint.ipv4);
        world_server_receive(server, endpoint, data, (size_t)n);
    }
}

static void drain_socket(void *ctx, struct world_server *server)
{
    receive_packets(*(const socket_handle *)ctx, server, monotonic_us(NULL) + RECV_BUDGET_US);
}

static bool publish_metrics(const struct server_options *options, struct world_metrics *metrics,
                            uint64_t now, bool earlier_ok)
{
    char summary[WORLD_METRICS_JSON_CAP];
    if (world_metrics_format_summary_line(metrics, now, summary, sizeof summary)) {
        puts(summary);
        fflush(stdout);
    }

    char json[WORLD_METRICS_JSON_CAP];
    const time_t unix_time = time(NULL);
    const size_t size = world_metrics_format_status_json(
        metrics, now, unix_time < 0 ? 0u : (uint64_t)unix_time, json, sizeof json, true);
    if (size && (!options->status_path || world_metrics_write_atomic(options->status_path, json, size)))
        return true;
    if (earlier_ok)
        fprintf(stderr, "WORLD_SERVER status publication failed for %s\n",
                options->status_path ? options->status_path : "in-memory telemetry");
    return false;
}

static bool run_server(struct world_server *server, socket_handle *sock,
                       const struct server_options *options)
{
    const uint64_t started = monotonic_us(NULL);
    const uint64_t until = started + (uint64_t)options->seconds * UINT64_C(1000000);
    const uint64_t report_every = (uint64_t)options->summary_ms * 1000u;
    uint64_t next_report = started + report_every;
    uint64_t tick = 0;
    bool status_ok = true;
    struct world_metrics *metrics = world_server_metrics(server);

    printf("WORLD_SERVER_READY bind=%s port=%" PRIu32 " epoch=%" PRIu32 "\n",
           options->bind_ip, options->port, options->config.epoch);
    fflush(stdout);
    while (!should_stop()) {
        uint64_t now = monotonic_us(NULL);
        if (options->seconds != 0u && now >= until) break;
        const uint64_t deadline = started + tick * UINT64_C(1000000) / WORLD_FLIGHT_HZ;
        if (now < deadline) {
            if (wait_packet(*sock, deadline - now)) {
                const uint64_t drain_start = monotonic_us(NULL);
                const uint64_t budget_end = drain_start + RECV_BUDGET_US;
                receive_packets(*sock, server, budget_end < deadline ? budget_end : deadline);
                world_server_account_io(server, monotonic_us(NULL) - drain_start);
            }
            continue;
        }
        world_server_step(server);
        ++tick;

        now = monotonic_us(NULL);
        if (report_every != 0u && now >= next_report) {
            status_ok = publish_metrics(options, metrics, now, status_ok);
            next_report = now + report_every;
        }
    }
    world_server_shutdown(server);
    return publish_metrics(options, metrics, monotonic_us(NULL), status_ok);
}

static bool start_server(struct server_options *options)
{
    if (!random_bytes(options->config.cookie_key, sizeof options->config.cookie_key)) {
        fputs("WORLD_SERVER could not obtain a random cookie key\n", stderr);
        return false;
    }
    socket_handle sock = bind_socket(options->bind_ip, &options->port);
    if (sock == BAD_SOCKET) return false;
    const struct world_server_io io = {
        .ctx = &sock,
        .send = send_packet,
        .now_us = monotonic_us,
        .drain = drain_socket,
    };
    struct world_server *server = world_server_create(&options->config, io);
    bool ok = false;
    if (server) {
        ok = run_server(server, &sock, options);
        world_server_destroy(server);
    } else {
        fputs("WORLD_SERVER world initialization failed\n", stderr);
    }
    socket_close(sock);
    return ok;
}

int main(int argc, char **argv)
{
    struct server_options options = {
        .config = {.epoch = 1u, .seed = 1u, .map_id = 1u},
        .bind_ip = "0.0.0.0",
        .port = 23256u,
        .summary_ms = 1000u,
    };
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return EXIT_SUCCESS;
    }
    for (int i = 1; i < argc; ++i) {
        if (!parse_option(&options, argv[i])) {
            fprintf(stderr, "WORLD_SERVER invalid option: %s\n", argv[i]);
            usage(stderr);
            return EXIT_FAILURE;
        }
    }
    if (!platform_start()) return EXIT_FAILURE;
    const bool ok = start_server(&options);
    platform_stop();
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
