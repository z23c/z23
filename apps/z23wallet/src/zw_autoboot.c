/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: discover and silently launch a local Z23 executable without a shell. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <string.h>
#include "base/cleanse.h"
#include "zw.h"

#if defined(_WIN32)
#include <windows.h>
#include <wchar.h>
static bool boot_utf8(const wchar_t *wide, char out[ZW_PATH])
{
    return zw_narrow(wide, out, ZW_PATH, false);
}

static bool boot_wide(const char *path, wchar_t *out, int cap)
{
    return zw_widen(path, out, cap, true);
}

static bool boot_image(const wchar_t *path)
{
    DWORD type;
    return GetBinaryTypeW(path, &type) && (type == SCS_32BIT_BINARY || type == SCS_64BIT_BINARY);
}

static bool boot_executable(const char *path)
{
    wchar_t wide[ZW_PATH];
    return boot_wide(path, wide, ZW_PATH) && boot_image(wide);
}

static bool boot_sibling(const char *wallet, char out[ZW_PATH])
{
    static const wchar_t image_name[] = L"z23.exe";
    wchar_t path[ZW_PATH];
    if (wallet) {
        if (!boot_wide(wallet, path, ZW_PATH)) return false;
    } else {
        DWORD n = GetModuleFileNameW(NULL, path, ZW_PATH);
        if (!n || n >= ZW_PATH) return false;
    }
    size_t tail = wcslen(path);
    while (tail && path[tail - 1] != L'\\' && path[tail - 1] != L'/') tail--;
    if (!tail || tail + sizeof(image_name) / sizeof(*image_name) > ZW_PATH) return false;
    memcpy(path + tail, image_name, sizeof(image_name));
    return boot_image(path) && boot_utf8(path, out);
}

static bool boot_release_root(const char *root, wchar_t path[ZW_PATH])
{
    if (root) return *root && boot_wide(root, path, ZW_PATH);
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", path, ZW_PATH);
    return n && n < ZW_PATH;
}

static bool boot_installed(const char *root, char out[ZW_PATH])
{
    static const wchar_t releases[] = L"\\Z23Node\\releases\\";
    static const wchar_t image_name[] = L"\\z23.exe";
    wchar_t path[2 * ZW_PATH];
    if (!boot_release_root(root, path)) return false;
    wchar_t *tail = path + wcslen(path);
    memcpy(tail, releases, sizeof(releases));
    tail += sizeof(releases) / sizeof(*releases) - 1;
    tail[0] = L'*';
    tail[1] = 0;
    WIN32_FIND_DATAW entry;
    HANDLE scan = FindFirstFileW(path, &entry);
    if (scan == INVALID_HANDLE_VALUE) return false;
    uint64_t newest = 0;
    bool found = false;
    do {
        if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            !wcscmp(entry.cFileName, L".") || !wcscmp(entry.cFileName, L"..")) continue;
        size_t len = wcslen(entry.cFileName);
        memcpy(tail, entry.cFileName, len * sizeof(*tail));
        memcpy(tail + len, image_name, sizeof(image_name));
        WIN32_FILE_ATTRIBUTE_DATA image;
        if (!GetFileAttributesExW(path, GetFileExInfoStandard, &image)) continue;
        uint64_t stamp = (uint64_t)image.ftLastWriteTime.dwHighDateTime << 32 | image.ftLastWriteTime.dwLowDateTime;
        if ((found && stamp <= newest) || !boot_image(path)) continue;
        char candidate[ZW_PATH];
        if (!boot_utf8(path, candidate)) continue;
        zw_copy(out, ZW_PATH, candidate);
        newest = stamp;
        found = true;
    } while (FindNextFileW(scan, &entry));
    FindClose(scan);
    return found;
}

/* Each converted argument is bounded by ZW_PATH + 9 units. Only the image
 * and datadir can contain spaces or backslashes. The buffer allows doubling
 * both, plus quotes, spaces, the fixed options and the terminator. */
static wchar_t *boot_quote(wchar_t *out, const wchar_t *arg)
{
    *out++ = L'"';
    size_t slashes = 0;
    for (; *arg; arg++) {
        if (*arg == L'"')
            for (size_t i = 0; i <= slashes; i++) *out++ = L'\\';
        *out++ = *arg;
        slashes = *arg == L'\\' ? slashes + 1 : 0;
    }
    for (; slashes; slashes--) *out++ = L'\\';
    *out++ = L'"';
    return out;
}

static bool boot_spawn(char *const argv[])
{
    wchar_t image[ZW_PATH], arg[ZW_PATH + 9], cmd[4 * ZW_PATH + 320], *out = cmd;
    if (!boot_wide(argv[0], image, ZW_PATH)) return false;
    out = boot_quote(out, image);
    for (size_t i = 1; argv[i]; i++) {
        if (!boot_wide(argv[i], arg, ZW_PATH + 9)) return false;
        *out++ = L' ';
        out = boot_quote(out, arg);
    }
    *out = 0;
    STARTUPINFOW si = { .cb = sizeof(si), .dwFlags = STARTF_USESHOWWINDOW, .wShowWindow = SW_HIDE };
    PROCESS_INFORMATION pi;
    /* CREATE_NO_WINDOW alone: Win32 ignores it when combined with DETACHED_PROCESS. */
    if (!CreateProcessW(image, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                        NULL, NULL, &si, &pi)) return false;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif
#define NODE_IMAGE "z23"

static bool boot_executable(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static bool boot_self(char out[ZW_PATH])
{
#if defined(__APPLE__)
    uint32_t cap = ZW_PATH;
    return _NSGetExecutablePath(out, &cap) == 0;
#else
    ssize_t n = readlink("/proc/self/exe", out, ZW_PATH);
    if (n < 0 || n >= ZW_PATH) return false;
    out[n] = 0;
    return true;
#endif
}

static bool boot_installed(const char *root, char out[ZW_PATH])
{
    char env[ZW_PATH];
    if (!root) root = zw_env_utf8("HOME", env, sizeof(env));
    int n = snprintf(out, ZW_PATH, "%s/.local/bin/z23", root);
    return *root && n > 0 && n < ZW_PATH && boot_executable(out);
}

static void boot_child(char *const argv[])
{
    if (setsid() < 0) _exit(127);
    /* Reap the short-lived launcher in the wallet. The node is orphaned
     * intentionally, so its eventual exit cannot leave a wallet-owned zombie. */
    pid_t child = fork();
    if (child != 0) _exit(child < 0 ? 127 : 0);
    int fd = open("/dev/null", O_RDWR);
    if (fd < 0) _exit(127);
    for (int i = 0; i < 3; i++)
        if (dup2(fd, i) < 0) _exit(127);
    if (fd > STDERR_FILENO) close(fd);
    execv(argv[0], argv);
    _exit(127);
}

static bool boot_spawn(char *const argv[])
{
    pid_t child = fork();
    if (child < 0) return false;
    if (child == 0) boot_child(argv);
    int status;
    pid_t done;
    do { done = waitpid(child, &status, 0); } while (done < 0 && errno == EINTR);
    return done == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
static bool boot_sibling(const char *wallet, char out[ZW_PATH])
{
    char self[ZW_PATH];
    if (!wallet && boot_self(self)) wallet = self;
    if (!wallet) return false;
    const char *slash = strrchr(wallet, '/');
    if (!slash) return false;
    size_t prefix = (size_t)(slash - wallet) + 1;
    if (prefix + sizeof(NODE_IMAGE) > ZW_PATH) return false;
    memcpy(out, wallet, prefix);
    memcpy(out + prefix, NODE_IMAGE, sizeof(NODE_IMAGE));
    return boot_executable(out);
}
#endif

bool zw_autoboot_find(const struct zw_options *o, const char *wallet, const char *root, char out[ZW_PATH])
{
    if (o->z23[0] && boot_executable(o->z23)) {
        zw_copy(out, ZW_PATH, o->z23);
        return true;
    }
    if (boot_sibling(wallet, out) || boot_installed(root, out)) return true;
    out[0] = 0;
    return false;
}

bool zw_autoboot_start(const struct zw_options *o, zw_autoboot_spawn_fn spawn)
{
    char image[ZW_PATH], datadir[ZW_PATH + 9], port[24];
    if (!zw_autoboot_find(o, NULL, NULL, image)) {
        zw_log("auto-boot: Z23 not found");
        return false;
    }
    bool release2 = o->profile == ZW_PROFILE_RELEASE2;
    bool testnet = zw_public_testnet(o);
    memcpy(datadir, "-datadir=", 9);
    zw_copy(datadir + 9, ZW_PATH, o->datadir);
    if (testnet && !datadir[9] && !zw_default_testnet_dir(datadir + 9)) {
        zw_log("auto-boot: no testnet directory");
        return false;
    }
    char *argv[12] = { image };
    size_t argc = 1;
    if (release2) {
        argv[argc++] = "-testnet-profile=ironwood-release2";
        argv[argc++] = "-testballotcatalog=bb447e1ae3827c976f4ff08a5b5ac7379fa486ce1bc13480f3e9db7e0dc733af";
        argv[argc++] = "-addnode=74.50.74.102:28133";
        argv[argc++] = "-addnode=205.209.104.118:28133";
        argv[argc++] = "-allow-plaintext-wallet";
        argv[argc++] = "-wallet-no-phrase-backup";
    } else if (testnet) {
        argv[argc++] = "-testnet";
    }
    if (datadir[9]) argv[argc++] = datadir;
    if (o->rpcport || testnet) {
        snprintf(port, sizeof(port), "-rpcport=%u", (unsigned)(o->rpcport ? o->rpcport : 18023));
        argv[argc++] = port;
    }
    if (!release2) argv[argc++] = "-tor";
    bool ok = (spawn ? spawn : boot_spawn)(argv);
    if (!ok) zw_log("auto-boot: launch failed");
    return ok;
}

static bool boot_stop(const struct zw_options *o)
{
    struct zw_options opt = *o;
    opt.payment_uri = NULL;
    if (opt.profile == ZW_PROFILE_AUTO) opt.profile = ZW_PROFILE_Z23;
    else if (opt.profile == ZW_PROFILE_TESTNET) {
        opt.profile = ZW_PROFILE_Z23;
        opt.public_testnet = true;
    }
    struct zw_rpc rpc = { .opt = &opt, .deadline_ms = 1500 };
    struct json_value res;
    struct zw_rpc_error err;
    enum zw_err rc = zw_rpc_call_init(&rpc, "stop", "[]", &res, &err);
    json_free(&res);
    memory_cleanse(&rpc.ep, sizeof(rpc.ep));
    if (rc != ZW_OK) {
        zw_log("auto-boot: stop skipped (%d)", (int)rc);
        return false;
    }
    zw_log("auto-boot: stopped local node");
    return true;
}

bool zw_autoboot_stop(const struct zw_options *o, zw_autoboot_stop_fn stop_fn)
{
    if (!o || o->profile == ZW_PROFILE_ZCLASSICD) {
        zw_log("auto-boot: stop refused for profile");
        return false;
    }
    return (stop_fn ? stop_fn : boot_stop)(o);
}
