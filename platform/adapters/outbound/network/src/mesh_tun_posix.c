/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Handle nonblocking POSIX TUN I/O and stop-pipe readiness.
 */
#if defined(__unix__) || defined(__APPLE__)
#include "mesh_tun_device_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

bool mesh_tun_posix_set_fd_flags(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0 &&
           fcntl(fd, F_SETFD, FD_CLOEXEC) >= 0;
}

bool mesh_tun_posix_open_stop_pipe(int fds[2])
{
    if (pipe(fds) != 0)
        return false;
    if (mesh_tun_posix_set_fd_flags(fds[0]) && mesh_tun_posix_set_fd_flags(fds[1]))
        return true;
    int failure = errno;
    close(fds[0]);
    close(fds[1]);
    fds[0] = -1;
    fds[1] = -1;
    errno = failure;
    return false;
}

static enum mesh_tun_status posix_io_error(void)
{
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
        return MESH_TUN_AGAIN;
    return MESH_TUN_ERROR;
}

enum mesh_tun_status mesh_tun_posix_read_status(ssize_t received)
{
    if (received < 0)
        return posix_io_error();
    return received == 0 ? MESH_TUN_CLOSED : MESH_TUN_OK;
}

enum mesh_tun_status mesh_tun_posix_write_status(ssize_t sent, size_t length)
{
    if (sent < 0)
        return posix_io_error();
    return (size_t)sent == length ? MESH_TUN_OK : MESH_TUN_SHORT_WRITE;
}

enum mesh_tun_status mesh_tun_posix_wait(int device_fd, int stop_fd)
{
    if (device_fd < 0 || stop_fd < 0)
        return MESH_TUN_CLOSED;
    struct pollfd fds[] = {{device_fd, POLLIN, 0}, {stop_fd, POLLIN, 0}};
    int count;
    do {
        count = poll(fds, 2, -1);
    } while (count < 0 && errno == EINTR);
    if (count < 0 || (fds[1].revents & (POLLERR | POLLNVAL)))
        return MESH_TUN_ERROR;
    if (fds[1].revents & POLLIN)
        return MESH_TUN_STOPPED;
    if (fds[0].revents & POLLIN)
        return MESH_TUN_OK;
    if (fds[0].revents & POLLHUP)
        return MESH_TUN_CLOSED;
    return MESH_TUN_ERROR;
}

enum mesh_tun_status mesh_tun_posix_wake(int stop_fd)
{
    if (stop_fd < 0)
        return MESH_TUN_CLOSED;
    const uint8_t signal = 1;
    ssize_t sent;
    do {
        sent = write(stop_fd, &signal, sizeof(signal));
    } while (sent < 0 && errno == EINTR);
    if (sent == 1 || (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)))
        return MESH_TUN_OK;
    return MESH_TUN_ERROR;
}
#else
typedef int mesh_tun_posix_nonempty_translation_unit;
#endif
