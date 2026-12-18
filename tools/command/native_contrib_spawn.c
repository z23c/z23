/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: posix_spawn capture with a monotonic deadline and group kill. */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "command/native_contrib_spawn.h"

#include <string.h>

#if defined(_WIN32)

static int spawn_win(const char *bin, char *const argv[],
                     char *const envp[], int timeout_ms,
                     struct zcl_contrib_capture *cap)
{
    (void)bin;
    (void)argv;
    (void)envp;
    (void)timeout_ms;
    if (cap) memset(cap, 0, sizeof *cap);
    return -1;
}

#else

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char g_path_slot[1024];
static char *g_mini[5];

static char **minimal_env(void)
{
    const char *path = getenv("PATH");
    if (!path || !path[0]) path = "/usr/bin:/bin";
    snprintf(g_path_slot, sizeof g_path_slot, "PATH=%s", path);
    g_mini[0] = g_path_slot;
    g_mini[1] = "LANG=C.UTF-8";
    g_mini[2] = "NO_COLOR=1";
    g_mini[3] = "CI=1";
    g_mini[4] = NULL;
    return g_mini;
}

static int64_t ms_now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0; // platform-ok: spawn poll deadline
    return (int64_t)ts.tv_sec * 1000 + (int64_t)ts.tv_nsec / 1000000;
}

struct sp_io {
    int out_r, out_w, err_r, err_w;
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    int fa_live;
    int attr_live;
};

static void close_fd(int fd)
{
    if (fd < 0) return;
    if (close(fd) != 0 && errno == EINTR) {
        if (close(fd) != 0) return;
    }
}

static void sp_close(int *fd)
{
    if (!fd || *fd < 0) return;
    close_fd(*fd);
    *fd = -1;
}

static void sp_init(struct sp_io *io)
{
    memset(io, 0, sizeof *io);
    io->out_r = io->out_w = io->err_r = io->err_w = -1;
}

static void sp_fini(struct sp_io *io)
{
    sp_close(&io->out_r);
    sp_close(&io->out_w);
    sp_close(&io->err_r);
    sp_close(&io->err_w);
    if (io->fa_live) posix_spawn_file_actions_destroy(&io->fa);
    if (io->attr_live) posix_spawnattr_destroy(&io->attr);
    io->fa_live = 0;
    io->attr_live = 0;
}

static int sp_pipe_cloexec(int p[2])
{
#if defined(__linux__)
    return pipe2(p, O_CLOEXEC);
#else
    if (pipe(p) != 0) return -1;
    if (fcntl(p[0], F_SETFD, FD_CLOEXEC) == 0 &&
        fcntl(p[1], F_SETFD, FD_CLOEXEC) == 0)
        return 0;
    int saved_errno = errno;
    close_fd(p[0]);
    close_fd(p[1]);
    errno = saved_errno;
    return -1;
#endif
}

static int sp_pipes(struct sp_io *io)
{
    int outp[2], errp[2];
    if (sp_pipe_cloexec(outp) != 0) return -1;
    if (sp_pipe_cloexec(errp) != 0) {
        close_fd(outp[0]);
        close_fd(outp[1]);
        return -1;
    }
    io->out_r = outp[0];
    io->out_w = outp[1];
    io->err_r = errp[0];
    io->err_w = errp[1];
    return 0;
}

static int sp_actions(struct sp_io *io)
{
    int rc = posix_spawn_file_actions_init(&io->fa);
    if (rc) return rc;
    io->fa_live = 1;
    rc = posix_spawn_file_actions_addopen(&io->fa, STDIN_FILENO, "/dev/null",
                                          O_RDONLY, 0);
    if (!rc)
        rc = posix_spawn_file_actions_adddup2(&io->fa, io->out_w, STDOUT_FILENO);
    if (!rc)
        rc = posix_spawn_file_actions_adddup2(&io->fa, io->err_w, STDERR_FILENO);
    if (!rc) rc = posix_spawn_file_actions_addclose(&io->fa, io->out_r);
    if (!rc) rc = posix_spawn_file_actions_addclose(&io->fa, io->err_r);
    if (!rc) rc = posix_spawn_file_actions_addclose(&io->fa, io->out_w);
    if (!rc) rc = posix_spawn_file_actions_addclose(&io->fa, io->err_w);
    return rc;
}

static int sp_attr(struct sp_io *io)
{
    int rc = posix_spawnattr_init(&io->attr);
    if (rc) return rc;
    io->attr_live = 1;
    /* Default spawn-pgroup is 0, so the child pgid becomes its own pid. */
    return posix_spawnattr_setflags(&io->attr, POSIX_SPAWN_SETPGROUP);
}

static int sp_launch(struct sp_io *io, const char *bin, char *const argv[],
                     char *const envp[], pid_t *pid)
{
    int rc;
    if (sp_pipes(io) != 0) return -1;
    if (sp_actions(io) != 0) return -1;
    if (sp_attr(io) != 0) return -1;
    rc = posix_spawn(pid, bin, &io->fa, &io->attr, argv,
                     envp ? envp : minimal_env());
    sp_close(&io->out_w);
    sp_close(&io->err_w);
    return rc == 0 ? 0 : -1;
}

static void append_read(int fd, char *buf, size_t cap, size_t *len)
{
    char trash[256];
    ssize_t n;
    if (*len + 1 < cap)
        n = read(fd, buf + *len, cap - 1 - *len);
    else
        n = read(fd, trash, sizeof trash);
    if (n > 0 && *len + 1 < cap) {
        *len += (size_t)n;
        buf[*len] = '\0';
    }
}

static void take_ready(struct pollfd *pf, struct zcl_contrib_capture *cap)
{
    if (pf[0].revents & (POLLIN | POLLHUP | POLLERR))
        append_read(pf[0].fd, cap->out_buf, sizeof cap->out_buf, &cap->out_len);
    if (pf[1].revents & (POLLIN | POLLHUP | POLLERR))
        append_read(pf[1].fd, cap->err_buf, sizeof cap->err_buf, &cap->err_len);
}

static int still_open(const struct pollfd *pf)
{
    if (pf[0].revents & POLLIN) return 1;
    if (pf[1].revents & POLLIN) return 1;
    return 0;
}

static int exited_now(pid_t pid, int *status, bool *got)
{
    pid_t r = waitpid(pid, status, WNOHANG);
    if (r == pid) {
        *got = true;
        return 1;
    }
    if (r < 0 && errno == ECHILD) return 1;
    return 0;
}

static void reap(pid_t pid, int *status, bool *got)
{
    for (;;) {
        pid_t r = waitpid(pid, status, 0);
        if (r == pid) {
            *got = true;
            return;
        }
        if (r < 0 && errno == EINTR) continue;
        return;
    }
}

static void kill_group(pid_t pid)
{
    if (kill(-pid, SIGKILL) == 0) return;
    if (kill(pid, SIGKILL) == 0) return;
}

static void sp_group(pid_t pid)
{
    if (setpgid(pid, pid) == 0) return;
}

static void sp_pump(struct sp_io *io, struct zcl_contrib_capture *cap,
                    int64_t deadline, pid_t pid, int *status, bool *got)
{
    while (!*got) {
        int64_t left = deadline - ms_now();
        struct pollfd pf[2];
        int pr;
        if (left <= 0) {
            cap->timed_out = true;
            return;
        }
        if (left > 1000) left = 1000;
        pf[0].fd = io->out_r;
        pf[0].events = POLLIN;
        pf[0].revents = 0;
        pf[1].fd = io->err_r;
        pf[1].events = POLLIN;
        pf[1].revents = 0;
        pr = poll(pf, 2, (int)left);
        if (pr > 0) take_ready(pf, cap);
        if (exited_now(pid, status, got)) {
            if (!still_open(pf)) return;
        }
        if (pr < 0 && errno != EINTR) return;
    }
}

static int status_code(int status, bool got)
{
    if (!got) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
}

static int spawn_posix(const char *bin, char *const argv[],
                        char *const envp[], int timeout_ms,
                        struct zcl_contrib_capture *cap)
{
    struct sp_io io;
    pid_t pid = 0;
    int status = 0;
    bool got = false;
    int64_t start;
    int64_t elapsed;
    if (!cap) return -1;
    memset(cap, 0, sizeof *cap);
    if (!bin || !bin[0] || !argv || !argv[0]) return -1;
    if (timeout_ms <= 0) timeout_ms = ZCL_CONTRIB_PROBE_TIMEOUT_MS;
    sp_init(&io);
    if (sp_launch(&io, bin, argv, envp, &pid) != 0) {
        sp_fini(&io);
        return -1;
    }
    sp_group(pid);
    cap->spawned = true;
    start = ms_now();
    sp_pump(&io, cap, start + timeout_ms, pid, &status, &got);
    if (!got || cap->timed_out) {
        kill_group(pid);
        if (!got) reap(pid, &status, &got);
        cap->timed_out = true;
    }
    cap->exit_code = status_code(status, got);
    elapsed = ms_now() - start;
    if (elapsed < 0) elapsed = 0;
    if (elapsed > 600000) elapsed = 600000;
    cap->elapsed_ms = (int)elapsed;
    sp_fini(&io);
    return 0;
}

#endif

int zcl_contrib_spawn_capture(const char *bin, char *const argv[],
                              char *const envp[], int timeout_ms,
                              struct zcl_contrib_capture *cap)
{
#if defined(_WIN32)
    return spawn_win(bin, argv, envp, timeout_ms, cap);
#else
    return spawn_posix(bin, argv, envp, timeout_ms, cap);
#endif
}
