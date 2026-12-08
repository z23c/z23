/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: the C23 install front door — everything the shell shim at
 * https://z23.sh used to do except detecting the machine, downloading this
 * program and checking its digest.
 *
 * WHY THIS PROGRAM EXISTS AT ALL.
 * `curl https://z23.sh | sh` executes every byte of the shim BEFORE anything
 * has been verified. The shim's own header admits it: "a compromised origin
 * can replace both this program and its checks." So every line of logic that
 * sits in the shim is a line an attacker rewrites for free, and shrinking the
 * shim shrinks the unverifiable surface. It went from 206 lines of POSIX sh
 * plus a hand-maintained 322-line PowerShell twin to ~30 lines each that do
 * four things: name the machine, fetch one bootstrap, check its SHA-256
 * against a baked-in hash, and run it. Past that point the bytes executing
 * are bytes whose digest was checked, and they are these.
 *
 * WHAT THIS STILL DOES NOT PROVE. The shim's baked digest is not an external
 * trust anchor for a shim fetched from the same origin; a compromised origin
 * replaces both. This program raises the bar from "trust the origin for 206
 * lines of policy" to "trust the origin for 30 lines and one hash". An
 * independently verified bootstrap must authenticate the shim against an
 * anchor obtained outside z23.sh. See docs/work/BOOTSTRAP_PLAN.md.
 *
 * THE JUDGEMENT ITSELF is in platform/modules/install (pure, no I/O, unit-tested by
 * tests/harness/src/test_z23_front_door.c). This file is the transports: platform
 * detection, a UDP DNS TXT datagram, two HTTPS GETs, a SHA-256, and the handoff
 * to install_z23.sh (POSIX) or install_z23.ps1 (Windows). It is compiled
 * STRAIGHT FROM SOURCE to an executable with no intermediate object files,
 * for the same reason z23-acme is: it links a TLS client and a CA
 * trust store, and tests/harness/src/test_cold_join_sovereign.c P2 scans every Z23
 * object under the build obj epochs for exactly those symbols. Nothing compiled here
 * can appear in a scanned epoch tree, which keeps that assertion green
 * honestly rather than by exemption.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "install/front_door.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/sha256.h"
#include "platform/clock.h"
#include "../acme/tls_client.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#ifndef PROCESSOR_ARCHITECTURE_ARM64
#define PROCESSOR_ARCHITECTURE_ARM64 12
#endif
#define BOOTSTRAP_INSTALLER_FILE "install_z23.ps1"
#define BOOTSTRAP_PATH_SEP '\\'
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#define BOOTSTRAP_INSTALLER_FILE "install_z23.sh"
#define BOOTSTRAP_PATH_SEP '/'
#endif

#define BOOTSTRAP_PATH_MAX 1024
#define REPO_PIN_MAX_BYTES 512
#define INSTALLER_MAX_BYTES (256u * 1024u)
#define REPO_PIN_TIMEOUT_MS 20000
#define INSTALLER_TIMEOUT_MS 60000
#define DNS_TIMEOUT_MS 5000
#define DNS_MAX_SERVERS 3
#define DNS_REPLY_MAX 1500

/* Channel 1 of 3: the pin baked into these bytes, rewritten by the release
 * cutter. The all-zero sentinel means NO RELEASE IS PINNED YET, and it counts
 * as a source that did not answer — never as a pin. */
static const char k_baked_pin[] =
    "z23-pin-v1:"
    "0000000000000000000000000000000000000000000000000000000000000000:"
    "0000000000000000000000000000000000000000000000000000000000000000";

static const char k_default_origin[] = "https://z23.sh";
static const char k_default_pin_dns[] = "_z23-pin.z23.sh";
static const char k_default_pin_repo[] =
    "https://raw.githubusercontent.com/z23c/z23/main/"
    "platform/packaging/install/RELEASE_PIN";

/* The scratch directory, and the only two names we ever create inside it.
 * They are listed rather than scanned because the POSIX signal handler below
 * must remove them with async-signal-safe calls only. */
static char g_work[BOOTSTRAP_PATH_MAX];
static const char *const k_work_files[] = {
    "repo.pin", BOOTSTRAP_INSTALLER_FILE
};

/* Set when any Z23_INSTALL_TEST_* URL override is present. It is the ONLY
 * thing that lets a file:// URL be fetched. */
static bool g_test_urls = false;

static void bootstrap_os_init(void)
{
#if defined(_WIN32)
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
}

static void bootstrap_os_cleanup(void)
{
#if defined(_WIN32)
    (void)WSACleanup();
#endif
}

static unsigned long bootstrap_pid(void)
{
#if defined(_WIN32)
    return (unsigned long)GetCurrentProcessId();
#else
    return (unsigned long)getpid();
#endif
}

static void work_cleanup(void)
{
    if (g_work[0] == '\0')
        return;
    char path[BOOTSTRAP_PATH_MAX + 32];
    for (size_t i = 0; i < sizeof k_work_files / sizeof k_work_files[0]; i++) {
        (void)snprintf(path, sizeof path, "%s%c%s", g_work,
                       BOOTSTRAP_PATH_SEP, k_work_files[i]);
#if defined(_WIN32)
        (void)DeleteFileA(path);
#else
        (void)unlink(path);
#endif
    }
#if defined(_WIN32)
    (void)RemoveDirectoryA(g_work);
#else
    (void)rmdir(g_work);
#endif
    g_work[0] = '\0';
}

#if !defined(_WIN32)
static void on_signal(int sig)
{
    work_cleanup();
    /* The shim's traps mapped HUP/INT/TERM to 129/130/143; keep the same
     * exit codes so a wrapper that reads them still reads them. */
    _exit(sig == SIGHUP ? 129 : sig == SIGINT ? 130 : 143);
}
#endif

static void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    (void)fputs("z23-install: ", stderr);
    (void)vfprintf(stderr, fmt, ap);
    (void)fputc('\n', stderr);
    va_end(ap);
}

/* Every refusal names the thing it protects, never the shape of the caller:
 * no prompt and no terminal is required here, because this runs under a
 * coding agent as often as under a person. */
static void die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    (void)fputs("z23-install: REFUSE: ", stderr);
    (void)vfprintf(stderr, fmt, ap);
    (void)fputc('\n', stderr);
    va_end(ap);
    work_cleanup();
    bootstrap_os_cleanup();
    exit(1);
}

static const char *env_or(const char *name, const char *fallback)
{
    const char *v = getenv(name);
    return (v && *v) ? v : fallback;
}

/* ── SHA-256 of a buffer, as lowercase hex ──────────────────────────────── */
static void sha256_hex(const unsigned char *data, size_t len,
                       char out[FD_HEX_LEN + 1])
{
    struct sha256_ctx ctx;
    unsigned char digest[SHA256_OUTPUT_SIZE];
    sha256_init(&ctx);
    sha256_write(&ctx, data, len);
    sha256_finalize(&ctx, digest);
    zcl_hex_encode(digest, SHA256_OUTPUT_SIZE, out);
}

/* ── Bounded fetch ──────────────────────────────────────────────────────── */
static int fetch_finish(FILE *f, const char *path)
{
    const bool read_failed = ferror(f) != 0;
    const int read_error = errno;
    errno = 0;
    const int closed = fclose(f);
    if (!read_failed && closed == 0)
        return 0;
    int error = read_failed ? read_error : errno;
    if (!error) error = EIO;
    say("file fetch %s failed for %s: %s (errno=%d)",
        read_failed ? "read" : "close", path, strerror(error), error);
    return error;
}

static bool fetch_bounded(const char *url, size_t max_bytes, int timeout_ms,
                          char **body, size_t *body_len)
{
    *body = NULL;
    *body_len = 0;

    if (strncmp(url, "file://", 7) == 0) {
        if (!g_test_urls)
            return false;
        const char *path = url + 7;
        FILE *f = fopen(path, "rb");
        if (!f)
            return false;
        char *buf = zcl_malloc(max_bytes + 1, "z23-bootstrap fetch");
        if (!buf) {
            (void)fclose(f);
            return false;
        }
        errno = 0;
        const size_t n = fread(buf, 1, max_bytes + 1, f);
        const int error = fetch_finish(f, path);
        if (error || n > max_bytes) {
            free(buf);
            errno = error;
            return false;
        }
        buf[n] = '\0';
        *body = buf;
        *body_len = n;
        return true;
    }

    struct tls_client_request req = {
        .method = "GET",
        .url = url,
        .user_agent = "z23-bootstrap/1",
        .timeout_ms = timeout_ms,
    };
    struct tls_client_response resp;
    if (!tls_client_fetch(&req, &resp))
        return false;
    if (resp.status != 200 || resp.body_len > max_bytes) {
        tls_client_response_free(&resp);
        return false;
    }
    char *buf = zcl_malloc(resp.body_len + 1, "z23-bootstrap body");
    if (!buf) {
        tls_client_response_free(&resp);
        return false;
    }
    memcpy(buf, resp.body, resp.body_len);
    buf[resp.body_len] = '\0';
    *body = buf;
    *body_len = resp.body_len;
    tls_client_response_free(&resp);
    return true;
}

/* ── Source 2 of 3: the DNS TXT record ──────────────────────────────────── */
static size_t read_nameservers_file(const char *path,
                                    char servers[DNS_MAX_SERVERS][64])
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    char line[512];
    size_t n = 0;
    while (n < DNS_MAX_SERVERS && fgets(line, sizeof line, f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (strncmp(p, "nameserver", 10) != 0)
            continue;
        p += 10;
        if (*p != ' ' && *p != '\t')
            continue;
        while (*p == ' ' || *p == '\t')
            p++;
        size_t len = strcspn(p, " \t\r\n#");
        if (len == 0 || len >= 64)
            continue;
        memcpy(servers[n], p, len);
        servers[n][len] = '\0';
        n++;
    }
    (void)fclose(f);
    return n;
}

#if defined(_WIN32)
static size_t read_nameservers_system(char servers[DNS_MAX_SERVERS][64])
{
    ULONG buf_len = 0;
    if (GetNetworkParams(NULL, &buf_len) != ERROR_BUFFER_OVERFLOW ||
        buf_len == 0)
        return 0;
    FIXED_INFO *fi = zcl_malloc(buf_len, "z23-bootstrap dns-servers");
    if (!fi)
        return 0;
    size_t n = 0;
    if (GetNetworkParams(fi, &buf_len) == NO_ERROR) {
        for (IP_ADDR_STRING *ip = &fi->DnsServerList;
             ip && n < DNS_MAX_SERVERS; ip = ip->Next) {
            size_t len = strlen(ip->IpAddress.String);
            if (len == 0 || len >= 64)
                continue;
            memcpy(servers[n], ip->IpAddress.String, len + 1);
            n++;
        }
    }
    free(fi);
    return n;
}
#endif

static size_t read_nameservers(char servers[DNS_MAX_SERVERS][64])
{
    const char *override_conf = getenv("Z23_INSTALL_TEST_RESOLV_CONF");
    if (override_conf && *override_conf)
        return read_nameservers_file(override_conf, servers);
#if defined(_WIN32)
    return read_nameservers_system(servers);
#else
    return read_nameservers_file("/etc/resolv.conf", servers);
#endif
}

static bool dns_parse_server_addr(const char *server,
                                  struct sockaddr_storage *sa,
                                  socklen_t *sa_len)
{
    memset(sa, 0, sizeof *sa);
    struct sockaddr_in *v4 = (struct sockaddr_in *)sa;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)sa;
    if (inet_pton(AF_INET, server, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(53);
        *sa_len = (socklen_t)sizeof *v4;
        return true;
    }
    if (inet_pton(AF_INET6, server, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(53);
        *sa_len = (socklen_t)sizeof *v6;
        return true;
    }
    return false;
}

/* One query to one server. Returns the reply length, or 0. */
static size_t dns_ask(const char *server, const unsigned char *query,
                      size_t query_len, unsigned char *reply, size_t reply_cap)
{
    struct sockaddr_storage sa;
    socklen_t sa_len = 0;
    if (!dns_parse_server_addr(server, &sa, &sa_len))
        return 0;

#if defined(_WIN32)
    SOCKET fd = socket(sa.ss_family, SOCK_DGRAM, 0);
    if (fd == INVALID_SOCKET)
        return 0;
    size_t got = 0;
    if (sendto(fd, (const char *)query, (int)query_len, 0,
               (const struct sockaddr *)&sa, sa_len) == (int)query_len) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = {
            .tv_sec = DNS_TIMEOUT_MS / 1000,
            .tv_usec = (DNS_TIMEOUT_MS % 1000) * 1000,
        };
        if (select(0, &rfds, NULL, NULL, &tv) > 0) {
            int n = recv(fd, (char *)reply, (int)reply_cap, 0);
            if (n > 0)
                got = (size_t)n;
        }
    }
    (void)closesocket(fd);
    return got;
#else
    const int fd = socket(sa.ss_family, SOCK_DGRAM, 0);
    if (fd < 0)
        return 0;
    size_t got = 0;
    if (sendto(fd, query, query_len, 0, (struct sockaddr *)&sa, sa_len) ==
        (ssize_t)query_len) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        const int ready = poll(&pfd, 1, DNS_TIMEOUT_MS);
        if (ready > 0) {
            const ssize_t n = recv(fd, reply, reply_cap, 0);
            if (n > 0)
                got = (size_t)n;
        }
    }
    (void)close(fd);
    return got;
#endif
}

static bool dns_txt_from_file(const char *path, struct fd_dns_txt *out,
                              const char **reason)
{
    memset(out, 0, sizeof *out);
    FILE *f = fopen(path, "r");
    if (!f) {
        *reason = "lookup-failed";
        return false;
    }
    char line[FD_DNS_STRING_MAX];
    while (out->count < FD_DNS_MAX_STRINGS && fgets(line, sizeof line, f)) {
        size_t n = strcspn(line, "\r\n");
        char *p = line;
        if (n >= 2 && p[0] == '"' && p[n - 1] == '"') {
            p++;
            n -= 2;
        }
        if (n == 0)
            continue;
        memcpy(out->s[out->count], p, n);
        out->s[out->count][n] = '\0';
        out->count++;
    }
    (void)fclose(f);
    if (out->count == 0) {
        *reason = "no-answer";
        return false;
    }
    return true;
}

static const char *dns_txt_from_wire(const char *name,
                                     char servers[DNS_MAX_SERVERS][64],
                                     size_t count, struct fd_dns_txt *out)
{
    unsigned char query[FD_DNS_QUERY_MAX];
    const int64_t now_ns = clock_now_monotonic_ns();
    const uint16_t id =
        (uint16_t)((now_ns ^ (int64_t)bootstrap_pid()) & 0xffff);
    const size_t query_len = fd_dns_txt_query(id, name, query, sizeof query);
    if (query_len == 0)
        return "bad-query-name";
    bool got = false;
    const char *reason = "lookup-failed";
    for (size_t i = 0; i < count && !got; i++) {
        unsigned char reply[DNS_REPLY_MAX];
        const size_t n = dns_ask(servers[i], query, query_len, reply,
                                 sizeof reply);
        if (n == 0)
            continue;
        switch (fd_dns_txt_parse(reply, n, id, out)) {
            case FD_DNS_OK:        got = true; break;
            case FD_DNS_NO_ANSWER: reason = "no-answer"; break;
            case FD_DNS_TRUNCATED: reason = "truncated-answer"; break;
            case FD_DNS_MALFORMED: reason = "malformed-answer"; break;
        }
    }
    return got ? NULL : reason;
}

static void dns_attestation(const char *name, struct fd_attestation *att)
{
    struct fd_dns_txt txt;
    const char *reason = "no-answer";

    const char *hook = getenv("Z23_INSTALL_TEST_DNS");
    if (hook && *hook) {
        if (!dns_txt_from_file(hook, &txt, &reason)) {
            fd_attestation_unreachable(att, "dns", reason);
            return;
        }
    } else {
        char servers[DNS_MAX_SERVERS][64];
        const size_t count = read_nameservers(servers);
        if (count == 0) {
            fd_attestation_unreachable(att, "dns", "no-resolver");
            return;
        }
        reason = dns_txt_from_wire(name, servers, count, &txt);
        if (reason != NULL) {
            fd_attestation_unreachable(att, "dns", reason);
            return;
        }
    }

    for (size_t i = 0; i < txt.count; i++) {
        struct fd_pin pin;
        if (fd_pin_parse(txt.s[i], &pin)) {
            fd_attestation_answered(att, "dns", &pin);
            return;
        }
    }
    fd_attestation_unreachable(att, "dns", "malformed-answer");
}

/* ── Source 3 of 3: the source repository ─────────────────────────────── */
static void repo_attestation(const char *url, struct fd_attestation *att)
{
    char *body = NULL;
    size_t body_len = 0;
    if (!fetch_bounded(url, REPO_PIN_MAX_BYTES, REPO_PIN_TIMEOUT_MS, &body,
                       &body_len)) {
        fd_attestation_unreachable(att, "repo", "fetch-failed");
        return;
    }
    struct fd_pin pin;
    const bool ok = memchr(body, '\0', body_len) == NULL &&
                    fd_pin_from_lines(body, &pin);
    free(body);
    if (ok)
        fd_attestation_answered(att, "repo", &pin);
    else
        fd_attestation_unreachable(att, "repo", "malformed-answer");
}

/* ── The machine ─────────────────────────────────────────────────────── */
static void detect_platform(char triple[FD_TRIPLE_MAX])
{
    const char *sysname = "unknown";
    const char *machine = "unknown";
#if defined(_WIN32)
    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    sysname = "Windows";
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: machine = "AMD64"; break;
        case PROCESSOR_ARCHITECTURE_ARM64: machine = "ARM64"; break;
        case PROCESSOR_ARCHITECTURE_INTEL: machine = "x86";   break;
        default:                           machine = "unknown"; break;
    }
#else
    struct utsname u;
    if (uname(&u) == 0) {
        sysname = u.sysname;
        machine = u.machine;
    }
#endif
    sysname = env_or("Z23_INSTALL_TEST_UNAME_S", sysname);
    machine = env_or("Z23_INSTALL_TEST_UNAME_M", machine);
    fd_platform_triple(sysname, machine, triple);
}

#if !defined(_WIN32)
static bool have_on_path(const char *name)
{
    const char *path = getenv("PATH");
    if (!path || !*path)
        path = "/usr/bin:/bin";
    while (*path) {
        const size_t n = strcspn(path, ":");
        char candidate[BOOTSTRAP_PATH_MAX];
        if (n > 0 && n + strlen(name) + 2 < sizeof candidate) {
            memcpy(candidate, path, n);
            candidate[n] = '/';
            memcpy(candidate + n + 1, name, strlen(name) + 1);
            if (access(candidate, X_OK) == 0)
                return true;
        }
        path += n;
        if (*path == ':')
            path++;
    }
    return false;
}
#endif

enum bootstrap_mode { BOOTSTRAP_INSTALL, BOOTSTRAP_APPS, BOOTSTRAP_PRINT_PIN };

static enum bootstrap_mode parse_bootstrap_request(int argc, char **argv)
{
    if (argc > 2)
        die("unsupported bootstrap arguments; use --apps OR --print-pin");
    if (argc == 2) {
        if (strcmp(argv[1], "--print-pin") == 0)
            return BOOTSTRAP_PRINT_PIN;
        if (strcmp(argv[1], "--apps") == 0)
            return BOOTSTRAP_APPS;
        die("unsupported bootstrap argument; use --apps OR --print-pin");
    }
    return BOOTSTRAP_INSTALL;
}

static void require_installable_platform(const char triple[FD_TRIPLE_MAX])
{
    if (!fd_platform_published(triple)) {
        die("no Z23 runtime is published for %s; published: %s", triple,
            fd_platform_published_list());
    }
#if defined(_WIN32)
    char found[BOOTSTRAP_PATH_MAX];
    if (SearchPathA(NULL, "powershell.exe", NULL, sizeof found, found, NULL) == 0)
        die("the Windows Z23 installer requires powershell.exe and it was not found");
#else
    if (!have_on_path("bash"))
        die("the Z23 installer is a bash script and bash was not found");
#endif
}

static void make_scratch_directory(void)
{
#if defined(_WIN32)
    char base[BOOTSTRAP_PATH_MAX];
    const char *env_tmp = getenv("TMPDIR");
    if (env_tmp && *env_tmp) {
        if ((size_t)snprintf(base, sizeof base, "%s", env_tmp) >= sizeof base)
            die("TMPDIR path is too long");
    } else {
        DWORD n = GetTempPathA((DWORD)sizeof base, base);
        if (n == 0 || n >= sizeof base)
            die("could not resolve Windows temp directory");
    }
    size_t blen = strlen(base);
    while (blen > 1 && (base[blen - 1] == '\\' || base[blen - 1] == '/'))
        base[--blen] = '\0';
    unsigned long pid = bootstrap_pid();
    int64_t seed = clock_now_monotonic_ns();
    for (unsigned attempt = 0; attempt < 64; attempt++) {
        char candidate[BOOTSTRAP_PATH_MAX];
        if ((size_t)snprintf(candidate, sizeof candidate,
                             "%s\\z23-install-%lu-%llx", base, pid,
                             (unsigned long long)(seed + (int64_t)attempt)) >=
            sizeof candidate)
            die("temp directory path is too long");
        if (CreateDirectoryA(candidate, NULL)) {
            (void)snprintf(g_work, sizeof g_work, "%s", candidate);
            return;
        }
    }
    die("could not create a scratch directory under %s", base);
#else
    const char *tmpdir = env_or("TMPDIR", "/tmp");
    char template[BOOTSTRAP_PATH_MAX];
    if ((size_t)snprintf(template, sizeof template, "%s/z23-install.XXXXXX",
                         tmpdir) >= sizeof template)
        die("TMPDIR path is too long");
    if (!mkdtemp(template))
        die("could not create a scratch directory under %s", tmpdir);
    (void)snprintf(g_work, sizeof g_work, "%s", template);
    (void)signal(SIGHUP, on_signal);
    (void)signal(SIGINT, on_signal);
    (void)signal(SIGTERM, on_signal);
#endif
}

static void baked_pin_attestation(struct fd_attestation *att,
                                  const char *baked)
{
    struct fd_pin baked_pin;
    if (fd_pin_is_sentinel(baked))
        fd_attestation_unreachable(att, "baked", "no-release-pinned");
    else if (fd_pin_parse(baked, &baked_pin))
        fd_attestation_answered(att, "baked", &baked_pin);
    else
        fd_attestation_unreachable(att, "baked", "malformed-answer");
}

static void enforce_pin_agreement(const struct fd_agreement *agreement)
{
    switch (agreement->verdict) {
        case FD_VERDICT_DISAGREE:
            say("attested pin %s=%s", agreement->first_origin,
                agreement->first_pin);
            say("attested pin %s=%s", agreement->other_origin,
                agreement->other_pin);
            die("release pin disagreement between %s and %s — refusing to "
                "install either", agreement->first_origin,
                agreement->other_origin);
            break;
        case FD_VERDICT_NO_QUORUM:
            die("release pin quorum: %zu of %zu sources answered, two "
                "independent sources are required for pin consistency; this "
                "does not authenticate the first-stage script (unreachable: "
                "%s)", agreement->answered, agreement->total,
                agreement->unreachable[0] ? agreement->unreachable : "none");
            break;
        case FD_VERDICT_AGREED:
            break;
    }
}

static bool write_verified_installer_file(const char *path,
                                          const char *data, size_t len)
{
#if defined(_WIN32)
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        DWORD chunk = (len - off > 65536u) ? 65536u : (DWORD)(len - off);
        DWORD wrote = 0;
        if (!WriteFile(h, data + off, chunk, &wrote, NULL) || wrote == 0) {
            ok = false;
            break;
        }
        off += (size_t)wrote;
    }
    (void)CloseHandle(h);
    return ok && off == len;
#else
    const int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return false;
    const ssize_t wrote = write(fd, data, len);
    (void)close(fd);
    return wrote == (ssize_t)len;
#endif
}

static void stage_verified_installer(const char *origin,
                                     const struct fd_agreement *agreement)
{
    char installer_url[TLS_CLIENT_MAX_PATH];
    if ((size_t)snprintf(installer_url, sizeof installer_url,
                         "%s/%s", origin, BOOTSTRAP_INSTALLER_FILE) >=
        sizeof installer_url)
        die("the install origin URL is too long");
    char *installer = NULL;
    size_t installer_len = 0;
    if (!fetch_bounded(installer_url, INSTALLER_MAX_BYTES,
                       INSTALLER_TIMEOUT_MS, &installer, &installer_len))
        die("could not fetch %s", installer_url);

    char got[FD_HEX_LEN + 1];
    sha256_hex((const unsigned char *)installer, installer_len, got);
    if (strcmp(got, agreement->agreed.installer) != 0) {
        free(installer);
        die("installer digest mismatch — %s served bytes the agreed release "
            "pin does not name", origin);
    }

    char installer_path[BOOTSTRAP_PATH_MAX + 32];
    (void)snprintf(installer_path, sizeof installer_path, "%s%c%s",
                   g_work, BOOTSTRAP_PATH_SEP, BOOTSTRAP_INSTALLER_FILE);
    bool wrote_ok = write_verified_installer_file(installer_path, installer,
                                                  installer_len);
    free(installer);
    if (!wrote_ok)
        die("could not write the verified installer to %s", installer_path);
}

#if defined(_WIN32)
static bool win_append_quoted_arg(char *buf, size_t cap, size_t *pos,
                                  const char *arg)
{
    if (*pos > 0) {
        if (*pos + 1 >= cap)
            return false;
        buf[(*pos)++] = ' ';
    }
    if (*pos + 1 >= cap)
        return false;
    buf[(*pos)++] = '"';
    for (const char *p = arg; *p; p++) {
        if (*p == '"') {
            if (*pos + 2 >= cap)
                return false;
            buf[(*pos)++] = '\\';
        }
        if (*pos + 1 >= cap)
            return false;
        buf[(*pos)++] = *p;
    }
    if (*pos + 2 >= cap)
        return false;
    buf[(*pos)++] = '"';
    buf[*pos] = '\0';
    return true;
}

static int exec_verified_installer_win(const char *installer_path,
                                       const char *source,
                                       const char *manifest,
                                       char attest[3][FD_ATTEST_ARG_MAX],
                                       bool apps)
{
    char cmd[4096];
    size_t pos = 0;
    cmd[0] = '\0';
    const char *argv_list[12];
    size_t n = 0;
    argv_list[n++] = "powershell.exe";
    argv_list[n++] = "-NoProfile";
    argv_list[n++] = "-ExecutionPolicy";
    argv_list[n++] = "Bypass";
    argv_list[n++] = "-File";
    argv_list[n++] = installer_path;
    argv_list[n++] = source;
    argv_list[n++] = manifest;
    argv_list[n++] = attest[0];
    argv_list[n++] = attest[1];
    argv_list[n++] = attest[2];
    if (apps)
        argv_list[n++] = "--apps";
    for (size_t i = 0; i < n; i++) {
        if (!win_append_quoted_arg(cmd, sizeof cmd, &pos, argv_list[i]))
            die("installer command line exceeded Windows buffer limit");
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = (DWORD)sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        die("could not start powershell.exe for the verified installer");
    (void)WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    (void)GetExitCodeProcess(pi.hProcess, &exit_code);
    (void)CloseHandle(pi.hThread);
    (void)CloseHandle(pi.hProcess);
    work_cleanup();
    return (int)exit_code;
}
#endif

static int run_verified_installer(const char *origin,
                                  const char triple[FD_TRIPLE_MAX],
                                  const struct fd_agreement *agreement,
                                  struct fd_attestation att[3],
                                  const char *release_source, bool apps)
{
    char source[TLS_CLIENT_MAX_PATH + 32];
    if (release_source && *release_source)
        (void)snprintf(source, sizeof source, "--source=%s", release_source);
    else
        (void)snprintf(source, sizeof source, "--source=%s/release/%s", origin,
                       triple);
    char manifest[FD_HEX_LEN + 32];
    (void)snprintf(manifest, sizeof manifest, "--manifest-sha256=%s",
                   agreement->agreed.manifest);
    char attest[3][FD_ATTEST_ARG_MAX];
    for (size_t i = 0; i < 3; i++) {
        if (!fd_attest_arg(&att[i], attest[i], sizeof attest[i]))
            die("could not render the %s attestation for the installer",
                att[i].origin);
    }
    char installer_path[BOOTSTRAP_PATH_MAX + 32];
    (void)snprintf(installer_path, sizeof installer_path, "%s%c%s",
                   g_work, BOOTSTRAP_PATH_SEP, BOOTSTRAP_INSTALLER_FILE);
#if defined(_WIN32)
    return exec_verified_installer_win(installer_path, source, manifest,
                                       attest, apps);
#else
    char *child_argv[] = { (char *)"bash", installer_path, source, manifest,
                           attest[0], attest[1], attest[2],
                           apps ? (char *)"--apps" : NULL, NULL };
    const pid_t pid = fork();
    if (pid < 0)
        die("could not start the verified installer");
    if (pid == 0) {
        execvp("bash", child_argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            die("lost track of the verified installer");
    }
    work_cleanup();
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
#endif
}

static int bootstrap_main(int argc, char **argv)
{
    bootstrap_os_init();
    const enum bootstrap_mode mode = parse_bootstrap_request(argc, argv);
    const bool print_pin = mode == BOOTSTRAP_PRINT_PIN;

    const char *origin = getenv("Z23_INSTALL_TEST_ORIGIN");
    const char *repo_url = getenv("Z23_INSTALL_TEST_PIN_REPO_URL");
    g_test_urls = (origin && *origin) || (repo_url && *repo_url);
    if (!origin || !*origin)
        origin = k_default_origin;
    if (!repo_url || !*repo_url)
        repo_url = k_default_pin_repo;
    const char *pin_dns = env_or("Z23_INSTALL_TEST_PIN_DNS", k_default_pin_dns);

    char triple[FD_TRIPLE_MAX];
    detect_platform(triple);
    if (!print_pin)
        require_installable_platform(triple);

    make_scratch_directory();

    struct fd_attestation att[3];
    const char *baked = env_or("Z23_INSTALL_TEST_BAKED_PIN", k_baked_pin);
    baked_pin_attestation(&att[0], baked);

    dns_attestation(pin_dns, &att[1]);
    repo_attestation(repo_url, &att[2]);

    struct fd_agreement agreement;
    fd_agree(att, 3, &agreement);
    enforce_pin_agreement(&agreement);
    if (agreement.answered < agreement.total)
        say("release pin agreed by %zu of %zu sources (unreachable: %s)",
            agreement.answered, agreement.total, agreement.unreachable);

    if (print_pin) {
        (void)printf("%s\n", agreement.agreed.text);
        work_cleanup();
        bootstrap_os_cleanup();
        return 0;
    }

    stage_verified_installer(origin, &agreement);
    const char *release_source = getenv("Z23_RELEASE_SOURCE");
    int rc = run_verified_installer(origin, triple, &agreement, att,
                                    release_source, mode == BOOTSTRAP_APPS);
    bootstrap_os_cleanup();
    return rc;
}

int main(int argc, char **argv)
{
    return bootstrap_main(argc, argv);
}
