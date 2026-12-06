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
#if defined(_WIN32)
static bool unix_owner_acl(const char *path)
{
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    union { TOKEN_USER user; char bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; }
        owner;
    DWORD size;
    bool ok = GetTokenInformation(token, TokenUser, &owner, sizeof(owner), &size);
    CloseHandle(token);
    if (!ok)
        return false;
    EXPLICIT_ACCESSA access = {
        .grfAccessPermissions = FILE_ALL_ACCESS,
        .grfAccessMode = SET_ACCESS,
        .Trustee = {.TrusteeForm = TRUSTEE_IS_SID, .TrusteeType = TRUSTEE_IS_USER,
                    .ptstrName = (char *)owner.user.User.Sid},
    };
    PACL acl = NULL;
    if (SetEntriesInAclA(1, &access, NULL, &acl) != ERROR_SUCCESS)
        return false;
    HANDLE file = CreateFileA(path, WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    ok = file != INVALID_HANDLE_VALUE &&
        SetSecurityInfo(file, SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            NULL, NULL, acl, NULL) == ERROR_SUCCESS;
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
    LocalFree(acl);
    return ok;
}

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

static bool unix_owner_acl(const char *path)
{
    return chmod(path, S_IRUSR | S_IWUSR) == 0;
}

#endif

static void unix_remove_stale(const struct sockaddr_un *address)
{
    if (!unix_socket_file(address->sun_path))
        return;
    platform_socket_t probe = platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, true);
    if (probe == PLATFORM_SOCKET_INVALID)
        return;
    int rc = platform_socket_connect(probe, (const struct sockaddr *)address,
                                      sizeof(*address));
    bool stale = rc != 0 &&
        platform_socket_error_refused(platform_socket_last_error());
    platform_socket_close(probe);
    if (stale)
        unix_remove(address->sun_path);
}

static platform_socket_t unix_bind(const struct sockaddr_un *address)
{
    platform_socket_t fd = platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, false);
    if (fd == PLATFORM_SOCKET_INVALID)
        return fd;
    if (platform_socket_bind(fd, (const struct sockaddr *)address, sizeof(*address)) != 0) {
        platform_socket_close(fd);
        return PLATFORM_SOCKET_INVALID;
    }
    if (!unix_owner_acl(address->sun_path) || platform_socket_listen(fd, 8) != 0) {
        platform_socket_close(fd);
        unix_remove(address->sun_path);
        return PLATFORM_SOCKET_INVALID;
    }
    return fd;
}
#endif

platform_socket_t rpc_http_unix_open(const char *datadir)
{
#if defined(RPC_HAVE_UNIX)
    if (!datadir || !*datadir)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    int n = snprintf(address.sun_path, sizeof(address.sun_path), "%s/api.sock", datadir);
    if (n < 0 || (size_t)n >= sizeof(address.sun_path) || (size_t)n >= sizeof(unix_path)) {
        LOG_WARN("rpc", "Agent REST api.sock path is too long");
        return PLATFORM_SOCKET_INVALID;
    }
    unix_remove_stale(&address);
    platform_socket_t fd = unix_bind(&address);
    if (fd == PLATFORM_SOCKET_INVALID) {
        LOG_WARN("rpc", "Agent REST api.sock listener unavailable");
        return fd;
    }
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
