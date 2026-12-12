/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Proves the mesh terminal wire fails closed: the responder decision is
 * pairing-, capability-, and session-bound; the OK receipt carries the
 * granted session bounds and nothing else answers OK; CLOSED evidence
 * receipts bind the open even after its answer window; and the OPEN admit
 * gate rate-limits and refuses replays. Drives the exact production
 * decision and composition against a real node.db fixture, real Ed25519
 * keys, and real in-process Noise transports driven buffer-to-buffer (no
 * sockets), with two independently paired peers — one status-read only,
 * one carrying the commit-time terminal-exec capability — so the
 * capability gate is exercised at the wire layer AND through the real
 * pairing-service authorization. The terminal rides the mesh stream
 * primitive, so its wire frames are stream frames carrying one terminal
 * message each. The fixture primitives are shared with the requester-lane
 * group (mesh_term_fixture). */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "test/test_core.h"

#include "config/boot_mesh_terminal.h"
#include "config/boot_internal.h"
#include "config/mesh_stream.h"
#include "config/runtime.h"
#include "../../../engine/composition/src/boot_mesh_terminal_internal.h"
#include "json/json.h"
#include "rpc/server.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "command/native_command.h"
#include "command/native_mesh_terminal_hub.h"
#include "crypto/sha3.h"
#include "net/net.h"
#include "platform/clock.h"
#include "platform/os_sandbox.h"
#include "platform/time_compat.h"
#include "session/mesh_terminal_hub.h"
#include "services/mesh_pairing_service.h"
#include "util/util.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#endif

#define TERM_WIRE_NOW 2500

#include "test/boot_mesh_terminal_cases.h"

static bool terminal_rpc_refuses(const struct rpc_table *table, const char *method,
                                 const char *field, const char *code)
{
    const struct rpc_command *cmd = rpc_table_find(table, method);
    size_t cap = strlen(field) + 256;
    char *request = malloc(cap);
    if (!request)
        return false;
    const char *id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    snprintf(request, cap,
             "[{\"terminal_id\":\"%s\",\"pairing_id\":\"%s\",%s}]", id, id, field);
    struct json_value params, result;
    json_init(&params);
    json_init(&result);
    bool ok = cmd && json_read(&params, request, strlen(request)) &&
              cmd->actor(&params, false, &result);
    const char *got = ok ? json_get_str(json_get(&result, "code")) : NULL;
    bool refused = got && strcmp(got, code) == 0;
    json_free(&result);
    json_free(&params);
    free(request);
    return refused;
}

static int terminal_bounds_cases(void)
{
    int failures = 0;
    TEST("boot mesh terminal: malformed RPC fields refuse before session access") {
        struct rpc_table table;
        rpc_table_init(&table);
        boot_mesh_terminal_register_rpc(&table);
        ASSERT(terminal_rpc_refuses(&table, "mesh_terminal_open",
                                    "\"cols\":\"80\"", "INVALID_GEOMETRY"));
        ASSERT(terminal_rpc_refuses(&table, "mesh_terminal_resize",
                                    "\"cols\":80,\"rows\":0", "INVALID_GEOMETRY"));
        ASSERT(terminal_rpc_refuses(&table, "mesh_terminal_write",
                                    "\"input_hex\":\"abc\"", "INVALID_INPUT"));
        static char field[2 * (MESH_TERMINAL_PASTE_MAX + 1) + 32];
        snprintf(field, sizeof(field), "\"input_hex\":\"%0*d\"",
                 (int)(2 * (MESH_TERMINAL_PASTE_MAX + 1)), 0);
        ASSERT(terminal_rpc_refuses(&table, "mesh_terminal_write", field, "PASTE_TOO_LARGE"));
        const char *bad[] = {"\"max_bytes\":0", "\"max_bytes\":-1",
                             "\"max_bytes\":65537", "\"max_bytes\":true"};
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
            ASSERT(terminal_rpc_refuses(&table, "mesh_terminal_read", bad[i],
                                        "INVALID_MAX_BYTES"));
        PASS();
    }
    TEST("boot mesh terminal: failed capsule and envelope cannot publish stale lengths") {
        uint8_t buf[MESH_TERMINAL_CAPSULE_MAX] = {0};
        size_t len = 42;
        ASSERT(!boot_mesh_terminal_render_close_capsule_status(
            1, 2, 3, MESH_TERMINAL_CLOSE_WORKER_EXITED, -1, 65, buf, &len));
        ASSERT_EQ(len, (size_t)0);
        len = 42;
        ASSERT(!boot_mesh_terminal_render_close_capsule(
            UINT64_MAX, 2, 3, MESH_TERMINAL_CLOSE_REQUESTED, buf, &len));
        ASSERT_EQ(len, (size_t)0);
        uint8_t wire = 1;
        ASSERT_EQ(boot_mesh_terminal_msg(1, &wire, SIZE_MAX, buf, sizeof(buf)), (size_t)0);
        ASSERT_EQ(boot_mesh_terminal_msg(1, &wire, 1, NULL, 2), (size_t)0);
        ASSERT_EQ(boot_mesh_terminal_msg(1, &wire, 1, buf, 2), (size_t)2);
        PASS();
    }
_test_next:
    return failures;
}

#if defined(__linux__) || defined(__APPLE__)
static int terminal_output_cases(void)
{
    int failures = 0, fds[2] = {-1, -1};
    const uint32_t header = 1u + MESH_TERMINAL_DATA_V1_HEADER_BYTES;
    struct mesh_stream st = {.used = true, .service = MESH_STREAM_SERVICES_MAX - 1u,
                             .send_credit = header};
    TEST("boot mesh terminal: screen pump respects header credit and ends on lost peer") {
        uint8_t tid[32] = {1}, tail[2];
        ASSERT(pipe(fds) == 0);
        ASSERT(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0);
        struct mesh_terminal_worker w = {.master_fd = fds[0], .running = true,
                                         .max_bytes_out = 1024};
        ASSERT(boot_mesh_terminal_test_attach(&st, &w, tid));
        ASSERT_EQ(write(fds[1], "abc", 3), 3);
        boot_mesh_terminal_test_pump(&st, 10);
        ASSERT(!st.ended);
        st.send_credit++;
        boot_mesh_terminal_test_pump(&st, 11);
        ASSERT(st.ended);
        ASSERT_EQ(boot_mesh_terminal_test_close_reason(&st),
                  (int)MESH_TERMINAL_CLOSE_SESSION_LOST);
        ASSERT_EQ(read(fds[0], tail, 2), 2);
        ASSERT(memcmp(tail, "bc", 2) == 0);
        PASS();
    }
_test_next:
    boot_mesh_terminal_test_detach(&st);
    if (fds[0] >= 0)
        close(fds[0]);
    if (fds[1] >= 0)
        close(fds[1]);
    return failures;
}
#endif

static int hub_cli_bad_args(void)
{
    int failures = 0;
    TEST("boot mesh terminal: shell is recognized as a native CLI root") {
        ASSERT(zcl_native_command_is_root("shell"));
        PASS();
    }
    TEST("boot mesh terminal: malformed hub ports, timeouts and duplicate flags are refused") {
        static const char *const invalid[] = {
            "--direct_port=0", "--direct_port=65536", "--listen_port=65536",
            "--direct_port=+22", "--listen_port= 22", "--max_bytes_in= -1",
            "--direct_port=22x", "--max_bytes_out=18446744073709551616",
            "--idle_s=18446744073709551615", "--lifetime_s=0",
        };
        struct hub_args args;
        for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i)
            ASSERT(!zcl_native_hub_args_parse(&invalid[i], 1, 0, &args));
        const char *const duplicate[] = { "--direct_port=22", "--direct_port=23" };
        ASSERT(!zcl_native_hub_args_parse(duplicate, 2, 0, &args));
        const char *const valid[] = { "--direct_port=65535", "--listen_port=0", "--idle_s=0" };
        ASSERT(zcl_native_hub_args_parse(valid, 3, 0, &args));
        ASSERT(args.have_direct_port && args.direct_port == 65535 && args.listen_port == 0 && args.idle_s == 0);

        const char *const wrong_mode[] = { "connect", "--listen_port=0" };
        int rc = 0;
        ASSERT(zcl_native_mesh_terminal_hub_try(wrong_mode, 2, 0, &rc));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
#if !defined(_WIN32)
        char arg[18] = "unchanged";
        ASSERT(!zcl_native_hub_route_arg("/overlong", arg, sizeof arg));
        ASSERT(strcmp(arg, "unchanged") == 0);
#endif
        PASS();
    }
_test_next:
    return failures;
}

#if defined(__linux__)
static void hub_cli_pause(void)
{
    const struct timespec step = { .tv_nsec = 10000000 };
    (void)nanosleep(&step, NULL);
}

static bool hub_cli_raw_seen(int tty)
{
    for (unsigned i = 0; i < 200; ++i) {
        struct termios t;
        if (tcgetattr(tty, &t) == 0 && !(t.c_lflag & (ICANON | ECHO | ISIG)))
            return true;
        hub_cli_pause();
    }
    return false;
}

static bool hub_cli_child_exits(pid_t child, int expected)
{
    int status;
    for (unsigned i = 0; i < 200; ++i) {
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child)
            return WIFEXITED(status) && WEXITSTATUS(status) == expected;
        if (waited < 0 && errno != EINTR)
            return false;
        hub_cli_pause();
    }
    (void)kill(child, SIGKILL);
    (void)waitpid(child, &status, 0);
    return false;
}

static bool hub_cli_termios_same(const struct termios *a, const struct termios *b)
{
    return a->c_iflag == b->c_iflag && a->c_oflag == b->c_oflag &&
           a->c_cflag == b->c_cflag && a->c_lflag == b->c_lflag &&
           cfgetispeed(a) == cfgetispeed(b) && cfgetospeed(a) == cfgetospeed(b) &&
           memcmp(a->c_cc, b->c_cc, sizeof a->c_cc) == 0;
}

static pid_t hub_cli_spawn(const char *key, uint16_t port, int input, int listener)
{
    fflush(NULL);
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    close(listener);
    if (dup2(input, STDIN_FILENO) < 0)
        _exit(127);
    struct sigaction ignored = { .sa_handler = SIG_IGN }, after;
    sigemptyset(&ignored.sa_mask);
    if (sigaction(SIGTERM, &ignored, NULL) != 0)
        _exit(127);
    struct hub_args args = { .key_file = key, .direct_port = port, .have_direct_port = true };
    int rc = zcl_native_hub_connect(&args);
    if (sigaction(SIGTERM, NULL, &after) != 0 || after.sa_handler != SIG_IGN)
        _exit(127);
    _exit(rc);
}

static int hub_cli_accept(int listener, pid_t child)
{
    struct pollfd p = { .fd = listener, .events = POLLIN };
    int peer = child > 0 && poll(&p, 1, 2000) > 0 ? accept(listener, NULL, NULL) : -1;
    close(listener);
    return peer;
}

static bool hub_cli_restored(int input, const struct termios *before)
{
    struct termios after = { 0 };
    return tcgetattr(input, &after) == 0 && hub_cli_termios_same(before, &after);
}

/* A loopback peer that never answers the handshake. Closing it and
 * interrupting a still-open connection exercise different cleanup paths. */
static bool hub_cli_cleanup_case(const char *key, int input, bool tty, int sig)
{
    struct termios before = { 0 };
    if (tty && tcgetattr(input, &before) != 0)
        return false;
    uint16_t port = 0;
    int listener = mesh_terminal_hub_listen(0, &port);
    if (listener < 0)
        return false;
    pid_t child = hub_cli_spawn(key, port, input, listener);
    int peer = hub_cli_accept(listener, child);
    bool reached = peer >= 0 && (!tty || hub_cli_raw_seen(input));
    if (reached && sig)
        reached = kill(child, sig) == 0;
    else if (peer >= 0) {
        close(peer);
        peer = -1;
    }
    bool exited = child > 0 && hub_cli_child_exits(child, sig ? 130 : ZCL_COMMAND_EXIT_TRANSIENT);
    if (peer >= 0)
        close(peer);
    bool restored = !tty || hub_cli_restored(input, &before);
    return reached && exited && restored;
}

static int hub_cli_open_pty(int master)
{
    if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0)
        return -1;
    const char *path = ptsname(master);
    return path ? open(path, O_RDWR | O_NOCTTY | O_CLOEXEC) : -1;
}

static int hub_cli_cleanup_cases(const char *dir)
{
    int failures = 0;
    int master = -1, tty = -1, input = -1;
    char key[512], fp[MESH_TERMINAL_HUB_FINGERPRINT_HEX + 1], why[96];
    snprintf(key, sizeof key, "%s/hub-connect.key", dir);
    TEST("boot mesh terminal: connect cleans up non-TTY disconnect, PTY disconnect and interrupted handshake") {
        ASSERT(mesh_terminal_hub_key_init(key, fp, why, sizeof why));
        input = open("/dev/null", O_RDONLY | O_CLOEXEC);
        ASSERT(input >= 0);
        ASSERT(hub_cli_cleanup_case(key, input, false, 0));
        master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
        tty = hub_cli_open_pty(master);
        ASSERT(tty >= 0);
        ASSERT(hub_cli_cleanup_case(key, tty, true, 0));
        ASSERT(hub_cli_cleanup_case(key, tty, true, SIGTERM));
        ASSERT(hub_cli_cleanup_case(key, tty, true, SIGINT));
        PASS();
    }
_test_next:
    if (input >= 0)
        close(input);
    if (tty >= 0)
        close(tty);
    if (master >= 0)
        close(master);
    unlink(key);
    return failures;
}
#endif

int boot_mesh_terminal_cli_cases(const char *dir)
{
    int failures = hub_cli_bad_args();
    failures += terminal_bounds_cases();
#if defined(__linux__) || defined(__APPLE__)
    failures += terminal_output_cases();
#endif
#if defined(__linux__)
    failures += hub_cli_cleanup_cases(dir);
#else
    (void)dir;
#endif
    return failures;
}
