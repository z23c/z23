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
#if defined(__linux__)
    failures += hub_cli_cleanup_cases(dir);
#else
    (void)dir;
#endif
    return failures;
}
