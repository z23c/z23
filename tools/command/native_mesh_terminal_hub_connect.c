/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: `z23 ops mesh terminal connect` — the lead's side of the terminal
 * hub. This file owns the process edge only: the transport (a direct loopback
 * socket, or the device-host client run as a child on a socket pair), termios
 * raw mode, SIGWINCH and the termination signals turned into bytes on a pipe,
 * and the one-line error. The session loop is mesh_terminal_hub_client.c. */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#define _GNU_SOURCE

#include "command/native_command.h"
#include "native_mesh_terminal_hub.h"

#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)

#include "json/json.h"
#include "platform/os_proc.h"
#include "platform/resident_launch.h"
#include "session/mesh_terminal_hub.h"
#include "session/mesh_terminal_hub_portable.h"
#include "session/mesh_terminal_worker.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <termios.h>
#include <unistd.h>

#define CONNECT_REAP_MS 3000
#define CONNECT_POLL_STEP_MS 10
#define CONNECT_NOPIDFD_GRACE_MS 200 /* the graceful wait when no pidfd can watch the child */

static const char connect_route_prefix[] = "--input-file=";

static volatile sig_atomic_t g_event_write = -1;
static volatile sig_atomic_t g_net_fd = -1;
static volatile sig_atomic_t g_interrupted;
static volatile sig_atomic_t g_winch_pending;

static void connect_on_signal(int sig)
{
    int saved = errno;
    if (sig == SIGWINCH) {
        /* Keep space for termination even if the handshake has not read
         * the pipe yet. The window callback acknowledges a resize. */
        if (!g_interrupted && !g_winch_pending && g_event_write >= 0) {
            g_winch_pending = 1;
            (void)!write(g_event_write, "W", 1);
        }
    } else if (!g_interrupted) {
        g_interrupted = 1;
        if (g_event_write >= 0)
            (void)!write(g_event_write, "S", 1);
        /* The handshake and a blocked transport write do not watch the
         * event pipe. Shutting down the socket wakes both immediately. */
        if (g_net_fd >= 0)
            (void)shutdown(g_net_fd, SHUT_RDWR);
    }
    errno = saved;
}

/* A missing or out-of-range kernel size keeps the protocol's default
 * during the handshake and suppresses an invalid resize mid-session. */
static bool connect_window(void *ctx, uint16_t *cols, uint16_t *rows)
{
    struct winsize ws;
    (void)ctx;
    g_winch_pending = 0;
    if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) != 0 ||
        !ws.ws_col || ws.ws_col > MESH_TERMINAL_MAX_COLS ||
        !ws.ws_row || ws.ws_row > MESH_TERMINAL_MAX_ROWS)
        return false;
    *cols = ws.ws_col;
    *rows = ws.ws_row;
    return true;
}

static const int connect_signals[] = {
    SIGWINCH, SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU, SIGPIPE,
};

struct connect_edge {
    struct termios saved;
    bool restore;
    struct sigaction saved_signals[sizeof connect_signals / sizeof connect_signals[0]];
    size_t signals_installed;
    int events[2];
};

static int connect_termios_flush(const struct termios *t)
{
    /* Flush unread keys without waiting for terminal output to drain. */
#if defined(TCFLSH)
    (void)ioctl(STDIN_FILENO, TCFLSH, TCIFLUSH);
    return tcsetattr(STDIN_FILENO, TCSANOW, t);
#elif defined(TIOCFLUSH) && defined(FREAD)
    int queue = FREAD;
    (void)ioctl(STDIN_FILENO, TIOCFLUSH, &queue);
    return tcsetattr(STDIN_FILENO, TCSANOW, t);
#else
    return tcsetattr(STDIN_FILENO, TCSAFLUSH, t);
#endif
}

/* Job control can put the client in the background before cleanup.
 * Ignore SIGTTOU across both the flush and the mode change. */
static bool connect_setattr(const struct termios *t)
{
    struct sigaction ignore = { .sa_handler = SIG_IGN }, saved;
    sigemptyset(&ignore.sa_mask);
    if (sigaction(SIGTTOU, &ignore, &saved) != 0)
        return false;
    int rc;
    do {
        rc = connect_termios_flush(t);
    } while (rc != 0 && errno == EINTR);
    int saved_errno = errno;
    if (sigaction(SIGTTOU, &saved, NULL) != 0)
        return false;
    errno = saved_errno;
    return rc == 0;
}

static bool connect_raw(struct connect_edge *e)
{
    if (tcgetattr(STDIN_FILENO, &e->saved) != 0)
        return false;
    struct termios t = e->saved;
    t.c_iflag &= ~(tcflag_t)(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    t.c_oflag &= ~(tcflag_t)OPOST;
    t.c_lflag &= ~(tcflag_t)(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t.c_cflag &= ~(tcflag_t)(CSIZE | PARENB);
    t.c_cflag |= CS8;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    /* Even a failed mode change can have applied some of the settings. */
    e->restore = true;
    return connect_setattr(&t);
}

static bool connect_edge_open(struct connect_edge *e, int net_fd)
{
    struct sigaction act = { 0 };
    sigfillset(&act.sa_mask);
    if (hub_pipe_cloexec_nonblock(e->events) != 0)
        return false;
    g_net_fd = net_fd;
    g_interrupted = 0;
    g_winch_pending = 0;
    g_event_write = e->events[1];
    for (size_t i = 0; i < sizeof connect_signals / sizeof connect_signals[0]; ++i) {
        act.sa_handler = connect_signals[i] == SIGPIPE ? SIG_IGN : connect_on_signal;
        if (sigaction(connect_signals[i], &act, &e->saved_signals[i]) != 0)
            return false;
        ++e->signals_installed;
    }
    return true;
}

static void connect_edge_close(struct connect_edge *e)
{
    g_event_write = -1;
    while (e->signals_installed) {
        size_t i = --e->signals_installed;
        (void)sigaction(connect_signals[i], &e->saved_signals[i], NULL);
    }
    if (e->events[0] >= 0)
        close(e->events[0]);
    if (e->events[1] >= 0)
        close(e->events[1]);
}

static int connect_direct(uint16_t port)
{
    int fd = hub_tcp_socket_cloexec(), one = 1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    if (fd >= 0)
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return fd;
}

struct tunnel {
    pid_t pid;
    int net_fd, err_fd;
};

/* "--input-file=<route>" for the device-host client; false (nothing written
 * past cap) when it does not fit, so a cut path is never handed to a spawn. */
bool zcl_native_hub_route_arg(const char *route, char *out, size_t cap)
{
    const size_t prefix = sizeof connect_route_prefix - 1u;
    if (!route || !*route || !out || cap <= prefix)
        return false;
    size_t len = strnlen(route, cap - prefix);
    if (len == cap - prefix)
        return false;
    memcpy(out, connect_route_prefix, prefix);
    memcpy(out + prefix, route, len + 1u);
    return true;
}

/* The existing device-host client, byte for byte as ProxyCommand runs it, on
 * one end of a socket pair; this process speaks the hub protocol on the other. */
static bool tunnel_open(const char *route_input, struct tunnel *t,
                        const sigset_t *saved_mask)
{
    char self[1024], arg[sizeof connect_route_prefix - 1u + ZCL_NATIVE_HUB_ROUTE_PATH_CAP];
    int sv[2], errp[2];
    if (!os_proc_exe_path(self, sizeof self) || !zcl_native_hub_route_arg(route_input, arg, sizeof arg))
        return false;
    if (hub_socketpair_cloexec(sv) != 0)
        return false;
    if (hub_pipe_cloexec_nonblock(errp) != 0) {
        close(sv[0]);
        close(sv[1]);
        return false;
    }
    t->pid = fork();
    if (t->pid < 0) {
        int saved = errno;
        close(sv[0]);
        close(sv[1]);
        close(errp[0]);
        close(errp[1]);
        errno = saved;
        return false;
    }
    if (t->pid == 0) {
        char *const argv[] = { (char *)"z23", (char *)"ops", (char *)"mesh", (char *)"device",
                               (char *)"host", (char *)"client", arg, NULL };
        if (dup2(sv[1], 0) < 0 || dup2(sv[1], 1) < 0 || dup2(errp[1], 2) < 0 ||
            sigprocmask(SIG_SETMASK, saved_mask, NULL) != 0)
            _exit(127);
        execv(self, argv);
        _exit(127);
    }
    close(sv[1]);
    close(errp[1]);
    t->net_fd = sv[0];
    t->err_fd = errp[0];
    return t->pid > 0;
}

/* The last "error=" line the tunnel wrote, for the one human line. */
static void tunnel_said(const struct tunnel *t, char *out, size_t cap)
{
    char buf[512];
    ssize_t n = read(t->err_fd, buf, sizeof buf - 1u);
    out[0] = '\0';
    if (n <= 0)
        return;
    buf[n] = '\0';
    char *line = strstr(buf, "error=");
    if (!line)
        return;
    line[strcspn(line, "\r\n")] = '\0';
    snprintf(out, cap, " (tunnel: %s)", line);
}

#if defined(ZCL_TESTING)
static bool g_pidfd_unavailable;

void zcl_native_hub_testing_pidfd_unavailable(bool unavailable)
{
    g_pidfd_unavailable = unavailable;
}
#endif

static int tunnel_pidfd(pid_t pid)
{
#if defined(ZCL_TESTING)
    if (g_pidfd_unavailable)
        return -1;
#endif
    return hub_pidfd_open(pid);
}

/* Without pidfd_open the graceful wait polls waitid(WNOWAIT) in short steps;
 * the child stays a zombie until the reap below, so its pid cannot be reused. */
static void tunnel_wait_exit(pid_t pid, int grace_ms)
{
    int waited = 0;
    for (; waited < grace_ms; waited += CONNECT_POLL_STEP_MS) {
        siginfo_t si = { 0 };
        if (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT) == 0 && si.si_pid == pid)
            return;
        struct timespec nap = { 0, CONNECT_POLL_STEP_MS * 1000000L };
        nanosleep(&nap, NULL);
    }
}

/* The existing bounded reap (resident_launch_kill_reap: SIGKILL, then a
 * deadline-bound waitpid) ends every path, so no kernel feature is needed
 * for the bound: SIGHUP is the client's graceful close and gets `grace_ms`
 * to land when a pidfd can watch for it, and a child that ignores it, or a
 * host without pidfd_open (a 200 ms wait by waitid), is killed and reaped. */
bool zcl_native_hub_tunnel_reap(pid_t pid, int grace_ms)
{
    if (pid <= 1 || grace_ms < 0)
        return false;
    (void)kill(pid, SIGHUP);
    int pidfd = tunnel_pidfd(pid);
    if (pidfd >= 0) {
        struct pollfd pfd = { .fd = pidfd, .events = POLLIN };
        (void)poll(&pfd, 1, grace_ms);
        close(pidfd);
    } else {
        tunnel_wait_exit(pid, grace_ms < CONNECT_NOPIDFD_GRACE_MS ? grace_ms : CONNECT_NOPIDFD_GRACE_MS);
    }
    return resident_launch_kill_reap((uint64_t)pid, RESIDENT_REAP_GRACE_MS, NULL);
}

static bool tunnel_close(const struct tunnel *t)
{
    close(t->net_fd);
    bool reaped = t->pid <= 0 || zcl_native_hub_tunnel_reap(t->pid, CONNECT_REAP_MS);
    if (t->err_fd >= 0)
        close(t->err_fd);
    return reaped;
}

static int connect_report(const struct mesh_terminal_hub_client_result *r, const char *extra)
{
    if (r->code[0])
        fprintf(stderr, "z23: %s: %s: %s%s\n",
                (r->exit_code >= 2 && r->exit_code <= 4) ? "refused" : "ended",
                r->code, r->message, extra);
    return r->exit_code;
}

static int connect_fail(int rc, const char *code, const char *why)
{
    fprintf(stderr, "z23: refused: %s: %s\n", code, why);
    return rc;
}

static int connect_run(struct mesh_terminal_hub_client_cfg *cfg, struct tunnel *t,
                       const sigset_t *saved_mask)
{
    struct mesh_terminal_hub_client_result res = { 0 };
    struct connect_edge edge = { .events = { -1, -1 } };
    char said[200] = "";
    bool ready = connect_edge_open(&edge, cfg->net_fd) &&
                 (!saved_mask || sigprocmask(SIG_SETMASK, saved_mask, NULL) == 0) &&
                 (cfg->quiet || connect_raw(&edge));
    if (ready && !g_interrupted) {
        cfg->event_fd = edge.events[0];
        mesh_terminal_hub_client_run(cfg, &res);
    }
    bool restored = !edge.restore || connect_setattr(&edge.saved);
    g_net_fd = -1;
    if (t->pid > 0 && res.code[0] && !g_interrupted)
        tunnel_said(t, said, sizeof said);
    bool reaped = tunnel_close(t);
    connect_edge_close(&edge);
    if (!restored)
        return connect_fail(ZCL_COMMAND_EXIT_INTERNAL, "TERMINAL_RESTORE_FAILED", "cannot restore the local terminal settings");
    if (!reaped)
        return connect_fail(ZCL_COMMAND_EXIT_INTERNAL, "TUNNEL_CLEANUP_FAILED", "cannot reap the terminal tunnel client");
    if (!ready)
        return connect_fail(ZCL_COMMAND_EXIT_INTERNAL, "TERMINAL_SETUP_FAILED", "cannot set up signals or local terminal settings");
    if (g_interrupted) {
        fprintf(stderr, "z23: ended: INTERRUPTED: interrupted; the remote connection was closed\n");
        return 130;
    }
    return connect_report(&res, said);
}

/* --exec is a JSON array of 1..16 strings; argv[0] is an absolute path. The
 * strings live in `doc`, which the caller keeps until the session ends. */
static bool connect_exec_parse(const char *text, struct json_value *doc,
                               const char *argv[MESH_TERMINAL_HUB_ARGV_MAX + 1])
{
    if (!json_read(doc, text, strlen(text)) || doc->type != JSON_ARR ||
        doc->num_children == 0 || doc->num_children > MESH_TERMINAL_HUB_ARGV_MAX)
        return false;
    size_t left = MESH_TERMINAL_HUB_ARGV_BYTES;
    for (size_t i = 0; i < doc->num_children; i++) {
        argv[i] = doc->children[i].type == JSON_STR ? json_get_str(&doc->children[i]) : NULL;
        if (!argv[i])
            return false;
        size_t n = strlen(argv[i]);
        if (n > left)
            return false;
        left -= n;
    }
    argv[doc->num_children] = NULL;
    return mesh_terminal_shell_path_valid(MESH_TERMINAL_PLATFORM_POSIX, argv[0]);
}

static int connect_route_check(const char *path)
{
    struct stat st;
    if (strnlen(path, ZCL_NATIVE_HUB_ROUTE_PATH_CAP) == ZCL_NATIVE_HUB_ROUTE_PATH_CAP)
        return connect_fail(ZCL_COMMAND_EXIT_INVALID, "ROUTE_TOO_LONG",
                            "--route_input must be shorter than 1024 bytes");
    if (path[0] != '/' || lstat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & (S_IWGRP | S_IWOTH)) || st.st_size <= 0)
        return connect_fail(ZCL_COMMAND_EXIT_INVALID, "ROUTE_REFUSED",
                            "--route_input must be an absolute path to a nonempty, caller-owned regular file without group or other write access");
    return ZCL_COMMAND_EXIT_OK;
}

/* Validates the arguments, loads the key and parses --exec into cfg. */
static int connect_options(const struct hub_args *a, struct json_value *doc, const char **argv)
{
    if (!a->key_file || (!!a->route_input == a->have_direct_port))
        return connect_fail(ZCL_COMMAND_EXIT_INVALID, "INVALID_ARGUMENTS",
            "usage: z23 ops mesh terminal connect --key_file=<path> (--route_input=<file> | --direct_port=N) [--name=<label>] [--exec='[\"/abs/program\",\"arg\"]']");
    if (a->have_direct_port && (!a->direct_port || a->direct_port > UINT16_MAX))
        return connect_fail(ZCL_COMMAND_EXIT_INVALID, "INVALID_ARGUMENTS", "--direct_port must be between 1 and 65535");
    if (a->route_input) {
        int rc = connect_route_check(a->route_input);
        if (rc != ZCL_COMMAND_EXIT_OK)
            return rc;
    }
    if (a->name && strnlen(a->name, MESH_TERMINAL_HUB_NAME_MAX + 1u) > MESH_TERMINAL_HUB_NAME_MAX)
        return connect_fail(ZCL_COMMAND_EXIT_INVALID, "INVALID_ARGUMENTS", "--name must fit in 32 bytes");
    if (a->exec && !connect_exec_parse(a->exec, doc, argv))
        return connect_fail(ZCL_COMMAND_EXIT_INVALID, "EXEC_REFUSED",
                            "--exec must be a JSON array of 1 to 16 strings (at most 2000 argument bytes) starting with a supported absolute program path");
    return ZCL_COMMAND_EXIT_OK;
}

static int connect_prepare(const struct hub_args *a, struct mesh_terminal_hub_client_cfg *cfg,
                           struct json_value *doc, const char **argv)
{
    char why[96];
    int rc = connect_options(a, doc, argv);
    if (rc != ZCL_COMMAND_EXIT_OK)
        return rc;
    if (fcntl(STDIN_FILENO, F_GETFD) < 0 || fcntl(STDOUT_FILENO, F_GETFD) < 0 || fcntl(STDERR_FILENO, F_GETFD) < 0)
        return connect_fail(ZCL_COMMAND_EXIT_INVALID, "INVALID_STDIO", "connect needs open stdin, stdout and stderr descriptors");
    if (!zcl_native_hub_key_read(a->key_file, cfg->key, why, sizeof why))
        return connect_fail(ZCL_COMMAND_EXIT_INVALID, "KEY_FILE_REFUSED", why);
    cfg->name = a->name ? a->name : "z23-connect";
    cfg->argv = a->exec ? argv : NULL;
    cfg->quiet = isatty(STDIN_FILENO) == 0;
    cfg->in_fd = STDIN_FILENO;
    cfg->out_fd = STDOUT_FILENO;
    cfg->window = connect_window;
    return ZCL_COMMAND_EXIT_OK;
}

static int connect_start(const struct hub_args *a, struct mesh_terminal_hub_client_cfg *cfg)
{
    struct tunnel t = { .pid = -1, .net_fd = -1, .err_fd = -1 };
    if (!a->route_input) {
        cfg->net_fd = t.net_fd = connect_direct((uint16_t)a->direct_port);
        if (t.net_fd < 0)
            return connect_fail(ZCL_COMMAND_EXIT_TRANSIENT, "CONNECT_FAILED", "cannot connect to the requested loopback port");
        return connect_run(cfg, &t, NULL);
    }

    sigset_t block, saved_mask;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &block, &saved_mask) != 0)
        return connect_fail(ZCL_COMMAND_EXIT_INTERNAL, "TERMINAL_SETUP_FAILED", "cannot block startup signals");

    /* Retain child ownership through the reap even with inherited SIG_IGN
     * or SA_NOCLDWAIT. The child restores the caller's mask before exec. */
    struct sigaction dfl = { .sa_handler = SIG_DFL }, saved_chld;
    sigemptyset(&dfl.sa_mask);
    bool chld_set = sigaction(SIGCHLD, &dfl, &saved_chld) == 0;
    int rc;
    if (!chld_set)
        rc = connect_fail(ZCL_COMMAND_EXIT_INTERNAL, "TERMINAL_SETUP_FAILED", "cannot make the tunnel child waitable");
    else if (!tunnel_open(a->route_input, &t, &saved_mask))
        rc = connect_fail(ZCL_COMMAND_EXIT_TRANSIENT, "CONNECT_FAILED", "cannot start the device-host tunnel");
    else {
        /* The parent has the PID before connect_run installs the handlers
         * and releases startup signals. On setup failure it reaps first. */
        cfg->net_fd = t.net_fd;
        rc = connect_run(cfg, &t, &saved_mask);
    }
    if (chld_set)
        (void)sigaction(SIGCHLD, &saved_chld, NULL);
    (void)sigprocmask(SIG_SETMASK, &saved_mask, NULL);
    return rc;
}

static int hub_connect_arm(const struct hub_args *a)
{
    struct mesh_terminal_hub_client_cfg cfg;
    struct json_value doc;
    const char *argv[MESH_TERMINAL_HUB_ARGV_MAX + 1];
    int rc;
    memset(&cfg, 0, sizeof cfg);
    json_init(&doc);
    rc = connect_prepare(a, &cfg, &doc, argv);
    if (rc == ZCL_COMMAND_EXIT_OK)
        rc = connect_start(a, &cfg);
    json_free(&doc);
    return rc;
}

#else

static int hub_connect_arm(const struct hub_args *a)
{
    (void)a;
    fprintf(stderr, "z23: refused: PLATFORM_UNSUPPORTED: the terminal hub client needs Linux\n");
    return ZCL_COMMAND_EXIT_BLOCKED;
}

#endif

int zcl_native_hub_connect(const struct hub_args *a)
{
    return hub_connect_arm(a);
}
