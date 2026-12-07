/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Local Agent REST listener and kernel-enforced peer admission. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "httpserver_transport.h"
#include "rpc/httpserver.h"
#include "util/log_macros.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#if __has_include(<afunix.h>)
#include <afunix.h>
#include <aclapi.h>
#define RPC_HAVE_UNIX 1
#endif
#else
#include <errno.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#define RPC_HAVE_UNIX 1
#endif

static pthread_mutex_t unix_path_lock = PTHREAD_MUTEX_INITIALIZER;
static char unix_path[RPC_HTTP_UNIX_PATH_CAP];

bool rpc_http_unix_socket_path(char *out, size_t cap)
{
    if (!out || !cap)
        return false;
    pthread_mutex_lock(&unix_path_lock);
    size_t len = strlen(unix_path);
    bool active = len > 0 && len < cap;
    if (active)
        memcpy(out, unix_path, len + 1);
    else
        out[0] = '\0';
    pthread_mutex_unlock(&unix_path_lock);
    return active;
}

#if defined(RPC_HAVE_UNIX)
static bool unix_dir_terminated(const char *datadir)
{
    size_t len = strlen(datadir);
    char tail = len == 0 ? '\0' : datadir[len - 1];
    return tail == '/' || tail == '\\';
}

static const char *unix_dir_sep(const char *datadir)
{
    if (unix_dir_terminated(datadir))
        return "";
#if defined(_WIN32)
    return "\\";
#else
    return "/";
#endif
}

static int unix_format_path(char *out, size_t cap, const char *datadir)
{
    return snprintf(out, cap, "%s%sapi.sock", datadir, unix_dir_sep(datadir));
}

static void unix_fail(const char *step, int err)
{
    LOG_WARN("rpc", "Agent REST api.sock %s failed (os error %d)", step, err);
}

#if defined(_WIN32)
static bool unix_socket_file(const char *path)
{
    WIN32_FIND_DATAA data;
    HANDLE find = FindFirstFileA(path, &data);
    if (find == INVALID_HANDLE_VALUE)
        return false;
    FindClose(find);
    return (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           data.dwReserved0 == IO_REPARSE_TAG_AF_UNIX;
}

static void unix_remove(const char *path)
{
    if (unix_socket_file(path))
        (void)DeleteFileA(path);
}

/* A failed Win32 call can report 0. Never treat that as ACL success. */
static int unix_os_code(DWORD code)
{
    return code != 0 ? (int)code : (int)ERROR_GEN_FAILURE;
}

/* NTFS rejects CreateFile on an IO_REPARSE_TAG_AF_UNIX point unless both
 * flags are set. A failed open used to unlink the socket bind had created. */
static int unix_owner_acl(const char *path)
{
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return unix_os_code(GetLastError());
    union { TOKEN_USER user; char bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; }
        owner;
    DWORD size = 0;
    bool got = GetTokenInformation(token, TokenUser, &owner, sizeof(owner), &size);
    int err = got ? 0 : unix_os_code(GetLastError());
    CloseHandle(token);
    if (!got)
        return err;
    EXPLICIT_ACCESSA access = {
        .grfAccessPermissions = FILE_ALL_ACCESS,
        .grfAccessMode = SET_ACCESS,
        .Trustee = {.TrusteeForm = TRUSTEE_IS_SID, .TrusteeType = TRUSTEE_IS_USER,
                    .ptstrName = (char *)owner.user.User.Sid},
    };
    PACL acl = NULL;
    DWORD acl_err = SetEntriesInAclA(1, &access, NULL, &acl);
    if (acl_err != ERROR_SUCCESS)
        return unix_os_code(acl_err);
    HANDLE file = CreateFileA(path, WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        err = unix_os_code(GetLastError());
        LocalFree(acl);
        return err;
    }
    DWORD sec = SetSecurityInfo(file, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        NULL, NULL, acl, NULL);
    CloseHandle(file);
    LocalFree(acl);
    return sec == ERROR_SUCCESS ? 0 : unix_os_code(sec);
}
#else
static bool unix_socket_file(const char *path)
{
    struct stat info;
    return lstat(path, &info) == 0 && S_ISSOCK(info.st_mode) && info.st_uid == geteuid();
}

static void unix_remove(const char *path)
{
    if (unix_socket_file(path))
        (void)unlink(path);
}

static int unix_owner_acl(const char *path)
{
    if (chmod(path, S_IRUSR | S_IWUSR) == 0)
        return 0;
    return errno;
}
#endif

static void unix_remove_stale(const struct sockaddr_un *address)
{
    if (!unix_socket_file(address->sun_path))
        return;
    /* Blocking probe: nonblocking connect reports WOULDBLOCK, and a dead
     * Windows AF_UNIX listener comes back as WSAECONNREFUSED. */
    platform_socket_t probe = platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, false);
    if (probe == PLATFORM_SOCKET_INVALID)
        return;
    int rc = platform_socket_connect(probe, (const struct sockaddr *)address,
                                      sizeof(*address));
    int err = platform_socket_last_error();
    bool stale = rc != 0 && platform_socket_error_refused(err);
    platform_socket_close(probe);
    if (stale)
        unix_remove(address->sun_path);
}

static platform_socket_t unix_bind_fail(platform_socket_t fd, const char *path,
                                        const char *step, int err, bool drop)
{
    unix_fail(step, err);
    if (fd != PLATFORM_SOCKET_INVALID)
        platform_socket_close(fd);
    if (drop)
        unix_remove(path);
    return PLATFORM_SOCKET_INVALID;
}

static platform_socket_t unix_bind(const struct sockaddr_un *address)
{
    platform_socket_t fd = platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, false);
    if (fd == PLATFORM_SOCKET_INVALID)
        return unix_bind_fail(fd, address->sun_path, "socket",
                              platform_socket_last_error(), false);
    if (platform_socket_bind(fd, (const struct sockaddr *)address,
                             sizeof(*address)) != 0)
        return unix_bind_fail(fd, address->sun_path, "bind",
                              platform_socket_last_error(), false);
    int acl = unix_owner_acl(address->sun_path);
    if (acl != 0)
        return unix_bind_fail(fd, address->sun_path, "owner_acl", acl, true);
    if (platform_socket_listen(fd, 8) != 0)
        return unix_bind_fail(fd, address->sun_path, "listen",
                              platform_socket_last_error(), true);
    return fd;
}
#endif

platform_socket_t rpc_http_unix_open(const char *datadir)
{
#if defined(RPC_HAVE_UNIX)
    if (!datadir || !*datadir)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    int n = unix_format_path(address.sun_path, sizeof(address.sun_path), datadir);
    if (n < 0 || (size_t)n >= sizeof(address.sun_path) || (size_t)n >= sizeof(unix_path)) {
        LOG_WARN("rpc", "Agent REST api.sock path is too long");
        return PLATFORM_SOCKET_INVALID;
    }
    unix_remove_stale(&address);
    platform_socket_t fd = unix_bind(&address);
    if (fd == PLATFORM_SOCKET_INVALID)
        return fd;
    pthread_mutex_lock(&unix_path_lock);
    memcpy(unix_path, address.sun_path, (size_t)n + 1);
    pthread_mutex_unlock(&unix_path_lock);
    return fd;
#else
    (void)datadir;
    return PLATFORM_SOCKET_INVALID;
#endif
}

void rpc_http_unix_close(void)
{
#if defined(RPC_HAVE_UNIX)
    pthread_mutex_lock(&unix_path_lock);
    if (unix_path[0])
        unix_remove(unix_path);
    unix_path[0] = '\0';
    pthread_mutex_unlock(&unix_path_lock);
#endif
}

bool rpc_http_unix_verify(struct rpc_conn *conn)
{
#if defined(__linux__)
    struct ucred peer;
    socklen_t len = sizeof(peer);
    if (getsockopt(conn->fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) != 0 ||
        len != sizeof(peer) || peer.uid != geteuid())
        return false;
    conn->peer_uid = peer.uid;
    conn->peer_pid = (uint32_t)peer.pid;
#elif defined(RPC_HAVE_UNIX) && defined(_WIN32)
    /* Winsock checks the protected owner-SID DACL at connect. */
#elif defined(RPC_HAVE_UNIX)
    uid_t uid;
    gid_t gid;
    if (getpeereid(conn->fd, &uid, &gid) != 0 || uid != geteuid())
        return false;
    conn->peer_uid = uid;
#else
    (void)conn;
    return false;
#endif
#if defined(RPC_HAVE_UNIX)
    conn->peercred_verified = true;
    return true;
#endif
}
