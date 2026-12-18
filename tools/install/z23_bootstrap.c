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
 * to install_z23.sh (POSIX) or install_z23.ps1 (Windows).
 *
 * THE SIGNED PLATFORM INDEX (z23-pindex-v1) is the default release authority.
 * When Z23_RELEASE_INDEX_URL and Z23_RELEASE_INDEX_SIG_URL are unset and a
 * zrs1 pin set is configured (compiled in, or Z23_RELEASE_PINS_FILE / the
 * Z23_INSTALL_TEST_PINS_FILE twin), the index and its signature are fetched
 * from <origin>/release/z23-pindex-v1 and <origin>/release/z23-pindex-v1.sig.
 * The origin is Z23_INSTALL_TEST_ORIGIN or https://z23.sh. Explicit URL
 * overrides still win, and a partial override is a refusal. The compiled-in
 * pin block ships as an empty sentinel: with no pin file either, this
 * program refuses and does not fall back to z23-pin-v1 or a pin fetch from
 * the index origin or any signature URL origin. Z23_RELEASE_INDEX_SIG_URL
 * names one comma-separated list of up to
 * FD_PINDEX_MAX_PINS signature envelope URLs. The release authority is the
 * threshold-k distinct-signer quorum over every envelope in that list.
 * The z23-pin-v1 channels run only when an explicit legacy pin-channel
 * override is set and no zrs1 pins are configured.
 *
 * It is compiled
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
#include "install/bootstrap_pindex_defaults.h"
#include "command/release_pindex_crypto.h"

#include "base/cleanse.h"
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
/* Signed platform-index mode: outer fetch caps. The parser and the PQ
 * verifier enforce their own exact limits on top of these. */
#define PINDEX_TEXT_MAX_BYTES (64u * 1024u)
#define PINDEX_PINS_MAX_BYTES (32u * 1024u)

/* Channel 1 of 3: the pin baked into these bytes, rewritten by the release
 * cutter. The all-zero sentinel means NO RELEASE IS PINNED YET, and it counts
 * as a source that did not answer — never as a pin. */
static const char k_baked_pin[] =
    "z23-pin-v1:"
    "0000000000000000000000000000000000000000000000000000000000000000:"
    "0000000000000000000000000000000000000000000000000000000000000000";

/* Compiled-in zrs1 release pins. The checked-in value is the empty
 * sentinel: no key material, and a stock build refuses the signed index
 * until a front-door build passes -DZ23_BOOTSTRAP_ZRS1_PINS="<text>".
 * Z23_RELEASE_PINS_FILE overrides this buffer. Never a URL. */
#ifndef Z23_BOOTSTRAP_ZRS1_PINS
#define Z23_BOOTSTRAP_ZRS1_PINS ""
#endif
static const char k_baked_zrs1_pins[] = Z23_BOOTSTRAP_ZRS1_PINS;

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

/* Set when any Z23_INSTALL_TEST_* override is present (see pdx_any_test_env).
 * It is the ONLY thing that lets a file:// URL be fetched. */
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

    if (strncmp(url, "http://", 7) == 0)
        return pdx_fetch_loopback_http(url, max_bytes, timeout_ms, g_test_urls,
                                       body, body_len);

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
    if (attest != NULL) {
        argv_list[n++] = attest[0];
        argv_list[n++] = attest[1];
        argv_list[n++] = attest[2];
    }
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
                                  const char *manifest_sha256,
                                  struct fd_attestation *att,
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
                   manifest_sha256);
    char attest[3][FD_ATTEST_ARG_MAX];
    if (att != NULL) {
        for (size_t i = 0; i < 3; i++) {
            if (!fd_attest_arg(&att[i], attest[i], sizeof attest[i]))
                die("could not render the %s attestation for the installer",
                    att[i].origin);
        }
    }
    char installer_path[BOOTSTRAP_PATH_MAX + 32];
    (void)snprintf(installer_path, sizeof installer_path, "%s%c%s",
                   g_work, BOOTSTRAP_PATH_SEP, BOOTSTRAP_INSTALLER_FILE);
#if defined(_WIN32)
    return exec_verified_installer_win(installer_path, source, manifest,
                                       att != NULL ? attest : NULL, apps);
#else
    char *child_argv[9] = {(char *)"bash", installer_path, source, manifest,
                           NULL, NULL, NULL, NULL, NULL};
    size_t argv_n = 4;
    if (att != NULL) {
        child_argv[argv_n++] = attest[0];
        child_argv[argv_n++] = attest[1];
        child_argv[argv_n++] = attest[2];
    }
    if (apps)
        child_argv[argv_n++] = (char *)"--apps";
    child_argv[argv_n] = NULL;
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

/* -- Signed platform-index mode (z23-pindex-v1) ----------------------------
 * When a platform index is configured, the PQ-verified index replaces the
 * three pin channels as the release authority: every refusal below is a
 * fail-closed refusal, and a mirror can only transport bytes that the
 * index already named -- never choose them. */

struct pdx_config {
    const char *index_url;
    const char *sig_url;
    const char *pins_file;
    const char *pins_compiled;
};

/* True when any Z23_INSTALL_TEST_* override this program reads is set. That
 * is the whole definition of test mode: file:// URLs, the test clock, the
 * rollback floor, the mirror seed and the mirror map all become reachable. */
static bool pdx_any_test_env(void)
{
    static const char *const names[] = {
        "Z23_INSTALL_TEST_ORIGIN", "Z23_INSTALL_TEST_PIN_REPO_URL",
        "Z23_INSTALL_TEST_PIN_DNS", "Z23_INSTALL_TEST_BAKED_PIN",
        "Z23_INSTALL_TEST_RESOLV_CONF", "Z23_INSTALL_TEST_DNS",
        "Z23_INSTALL_TEST_UNAME_S", "Z23_INSTALL_TEST_UNAME_M",
        "Z23_INSTALL_TEST_INDEX_URL", "Z23_INSTALL_TEST_INDEX_SIG_URL",
        "Z23_INSTALL_TEST_PINS_FILE", "Z23_INSTALL_TEST_NOW_UNIX",
        "Z23_INSTALL_TEST_MIN_SEQ", "Z23_INSTALL_TEST_MIRROR_SEED",
        "Z23_INSTALL_TEST_MIRROR_MAP",
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        const char *v = getenv(names[i]);
        if (v != NULL && *v != '\0')
            return true;
    }
    return false;
}

static const char *pdx_env_pair(const char *release_name, const char *test_name)
{
    const char *test = getenv(test_name);
    if (test != NULL && *test != '\0')
        return test;
    const char *rel = getenv(release_name);
    return (rel != NULL && *rel != '\0') ? rel : NULL;
}

/* The index, its signature and the pinned signing keys are one authority.
 * Missing URLs default only when a zrs1 pin set is already configured.
 * An unconfigured sentinel refuses. It does not return to z23-pin-v1. */
static bool pdx_config_load(struct pdx_config *c)
{
    struct pdx_resolve_request req = {
        .index_url = pdx_env_pair("Z23_RELEASE_INDEX_URL",
                                  "Z23_INSTALL_TEST_INDEX_URL"),
        .sig_url = pdx_env_pair("Z23_RELEASE_INDEX_SIG_URL",
                                "Z23_INSTALL_TEST_INDEX_SIG_URL"),
        .pins_file = pdx_env_pair("Z23_RELEASE_PINS_FILE",
                                  "Z23_INSTALL_TEST_PINS_FILE"),
        .origin = getenv("Z23_INSTALL_TEST_ORIGIN"),
        .default_origin = k_default_origin,
        .baked_pins = k_baked_zrs1_pins,
    };
    struct pdx_resolve_result got;
    int rc = pdx_resolve_release(&req, &got);

    c->index_url = NULL;
    c->sig_url = NULL;
    c->pins_file = NULL;
    c->pins_compiled = NULL;
    if (rc < 0)
        die("%s", got.refuse != NULL ? got.refuse
                                    : "signed platform index refused");
    if (rc == 0)
        return false;
    c->index_url = got.index_url;
    c->sig_url = got.sig_url;
    c->pins_file = req.pins_file;
    c->pins_compiled = got.pins_compiled;
    return true;
}

static bool pdx_parse_u64(const char *s, uint64_t *out)
{
    uint64_t v = 0;
    if (s == NULL || *s == '\0')
        return false;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return false;
        if (v > (UINT64_MAX - (uint64_t)(*p - '0')) / 10u)
            return false;
        v = v * 10u + (uint64_t)(*p - '0');
    }
    *out = v;
    return true;
}

static uint64_t pdx_env_u64(const char *name, const char *what,
                            uint64_t fallback)
{
    uint64_t out = 0;
    const char *v = getenv(name);
    if (v == NULL || *v == '\0')
        return fallback;
    if (!pdx_parse_u64(v, &out))
        die("%s must be a decimal number (%s)", what, name);
    return out;
}

static uint64_t pdx_now_unix(void)
{
    if (g_test_urls) {
        const char *ov = getenv("Z23_INSTALL_TEST_NOW_UNIX");
        if (ov != NULL && *ov != '\0')
            return pdx_env_u64("Z23_INSTALL_TEST_NOW_UNIX", "the test clock",
                               0);
    }
    const int64_t now_ms = clock_now_wall_ms();
    return now_ms > 0 ? (uint64_t)now_ms / 1000u : 0;
}

static uint64_t pdx_min_seq(void)
{
    if (g_test_urls) {
        const char *ov = getenv("Z23_INSTALL_TEST_MIN_SEQ");
        if (ov != NULL && *ov != '\0')
            return pdx_env_u64("Z23_INSTALL_TEST_MIN_SEQ",
                               "the test rollback floor", 0);
    }
    return pdx_env_u64("Z23_RELEASE_MIN_SEQ", "the release rollback floor", 0);
}

/* Mirror order seed: the test override is honored exactly (0 means the
 * index order, deterministically); otherwise wall time xor pid, forced
 * non-zero so production always shuffles rather than hammering mirror 0. */
static uint64_t pdx_mirror_seed(void)
{
    const char *ov = getenv("Z23_INSTALL_TEST_MIRROR_SEED");
    if (g_test_urls && ov != NULL && *ov != '\0')
        return pdx_env_u64("Z23_INSTALL_TEST_MIRROR_SEED",
                           "the test mirror seed", 0);
    const uint64_t wall_ms = (uint64_t)clock_now_wall_ms();
    return (wall_ms ^ ((uint64_t)bootstrap_pid() << 32)) | 1u;
}

static bool pdx_read_local_file(const char *path, size_t max_bytes,
                                char **body, size_t *body_len)
{
    *body = NULL;
    *body_len = 0;
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return false;
    char *buf = zcl_malloc(max_bytes + 1, "z23-bootstrap release-pins");
    if (buf == NULL) {
        (void)fclose(f);
        return false;
    }
    errno = 0;
    const size_t n = fread(buf, 1, max_bytes + 1, f);
    const int error = fetch_finish(f, path);
    if (error != 0 || n > max_bytes) {
        free(buf);
        errno = error;
        return false;
    }
    buf[n] = '\0';
    *body = buf;
    *body_len = n;
    return true;
}

/* The pinned release keys are a local file in production and may be a
 * file:// or https:// URL anywhere the other inputs are URLs. */
static bool pdx_read_pins(const char *spec, char **body, size_t *body_len)
{
    if (strncmp(spec, "https://", 8) == 0 ||
        strncmp(spec, "file://", 7) == 0)
        return fetch_bounded(spec, PINDEX_PINS_MAX_BYTES, REPO_PIN_TIMEOUT_MS,
                             body, body_len);
    return pdx_read_local_file(spec, PINDEX_PINS_MAX_BYTES, body, body_len);
}

static bool pdx_copy_compiled_pins(const char *text, char **body,
                                   size_t *body_len)
{
    size_t n = strlen(text);
    char *buf;

    if (n == 0 || n > PINDEX_PINS_MAX_BYTES)
        return false;
    buf = zcl_malloc(n + 1u, "z23-bootstrap compiled release pins");
    if (buf == NULL)
        return false;
    memcpy(buf, text, n + 1u);
    *body = buf;
    *body_len = n;
    return true;
}

static void pdx_load_pins(const struct pdx_config *c, char **pins_text,
                          size_t *pins_len)
{
    if (c->pins_compiled != NULL) {
        if (!pdx_copy_compiled_pins(c->pins_compiled, pins_text, pins_len))
            die("could not use the compiled-in release zrs1 pins");
        return;
    }
    if (c->pins_file == NULL)
        die("no release zrs1 pins are available for the signed platform index");
    if (pdx_pins_origin_rejected(c->pins_file, c->index_url, c->sig_url))
        die("refusing to fetch release pins from the same origin as the "
            "platform index or a signature URL (%s)", c->pins_file);
    if (!pdx_read_pins(c->pins_file, pins_text, pins_len))
        die("could not read the pinned release keys at %s", c->pins_file);
}

static void pdx_fetch_inputs(const struct pdx_config *c,
                             char **index_text, size_t *index_len,
                             char **pins_text, size_t *pins_len)
{
    if (!fetch_bounded(c->index_url, PINDEX_TEXT_MAX_BYTES,
                       REPO_PIN_TIMEOUT_MS, index_text, index_len))
        die("could not fetch the signed platform index at %s — refusing; "
            "z23 will not fall back to an unverified z23-pin-v1 record",
            c->index_url);
    pdx_load_pins(c, pins_text, pins_len);
}

/* -- The signature channel: one k-of-n list of envelopes ------------------
 * The sig URL setting names one comma-separated list of signature envelope
 * URLs, up to FD_PINDEX_MAX_PINS of them, because the release authority is
 * the threshold-k distinct-signer quorum fd_pindex_verify_authority()
 * enforces over every envelope named here -- never just the first. A single
 * URL is the list of one, so a one-envelope configuration keeps working
 * exactly as it did before the quorum was wired through. */

struct pdx_sig_list {
    char *owned;                         /* heap copy, commas become NULs */
    const char *url[FD_PINDEX_MAX_PINS]; /* trimmed, NUL-terminated entries */
    struct fd_pindex_sig *items;         /* parsed envelopes (each ~8 KiB) */
    size_t count;
};

/* Split the owned copy in place into trimmed NUL-terminated URL entries,
 * trimming ASCII spaces and tabs. An empty entry -- a leading, trailing or
 * doubled comma -- and a list longer than FD_PINDEX_MAX_PINS are both
 * fail-closed: the quorum counts one envelope per named entry, so every
 * entry must name one usable URL. */
static bool pdx_sig_list_split(char *owned,
                               const char *url[FD_PINDEX_MAX_PINS],
                               size_t *count)
{
    char *p = owned;
    size_t n = 0;
    for (;;) {
        char *comma = strchr(p, ',');
        char *end = comma != NULL ? comma : p + strlen(p);
        while (end > p && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        while (p < end && (*p == ' ' || *p == '\t'))
            p++;
        if (p == end || n == FD_PINDEX_MAX_PINS)
            return false;
        *end = '\0';
        url[n++] = p;
        if (comma == NULL) {
            *count = n;
            return true;
        }
        p = comma + 1;
    }
}

/* Fetch and parse one signature envelope. Any failure is a refusal naming
 * the URL, never a silent skip: the quorum must count exactly the
 * envelopes the configuration named. */
static void pdx_fetch_sig(const char *url, struct fd_pindex_sig *out)
{
    char *text = NULL;
    size_t len = 0;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    if (!fetch_bounded(url, PINDEX_TEXT_MAX_BYTES, REPO_PIN_TIMEOUT_MS,
                       &text, &len))
        die("could not fetch the platform-index signature at %s", url);
    const bool ok = fd_pindex_sig_parse(text, len, out, &aerr);
    free(text);
    if (!ok)
        die("the platform-index signature at %s is unusable (%s)", url,
            fd_pindex_auth_err_str(aerr));
}

/* Load the whole signature channel. The envelopes live in a bounded heap
 * array because each fd_pindex_sig carries a 7856-byte SLH-DSA signature
 * (a 16-entry list is ~128 KiB, far past any sane stack budget). */
static void pdx_sig_list_load(const char *sig_url, struct pdx_sig_list *out)
{
    const size_t cap = strlen(sig_url) + 1u;
    memset(out, 0, sizeof *out);
    out->owned = zcl_malloc(cap, "z23-bootstrap sig URL list");
    if (out->owned == NULL)
        die("could not allocate space for the signature URL list");
    memcpy(out->owned, sig_url, cap);
    if (!pdx_sig_list_split(out->owned, out->url, &out->count))
        die("the platform-index signature URL list at %s is unusable: every "
            "comma-separated entry must be one non-empty URL and at most %u "
            "entries are allowed -- the k-of-n distinct-signer quorum "
            "counts one signature envelope per named URL",
            sig_url, (unsigned)FD_PINDEX_MAX_PINS);
    out->items = zcl_calloc(out->count, sizeof *out->items,
                            "z23-bootstrap pindex signatures");
    if (out->items == NULL)
        die("could not allocate space for %zu platform-index signature(s)",
            out->count);
    for (size_t i = 0; i < out->count; i++)
        pdx_fetch_sig(out->url[i], &out->items[i]);
}

static void pdx_sig_list_free(struct pdx_sig_list *list)
{
    if (list->items != NULL) {
        memory_cleanse(list->items, list->count * sizeof *list->items);
        free(list->items);
    }
    free(list->owned);
    memset(list, 0, sizeof *list);
}

/* Test-only: Z23_INSTALL_TEST_MIRROR_MAP rewrites one exact mirror base URL
 * to a local directory, as "<mirror-url>=<dir>" entries joined by ';', so
 * mirror failover runs against local files. Production never reads it: a
 * production mirror URL always goes to the network as written. */
static bool pdx_mirror_map_lookup(const char *mirror, char *out, size_t cap)
{
    const char *map = getenv("Z23_INSTALL_TEST_MIRROR_MAP");
    const size_t mlen = strlen(mirror);
    if (!g_test_urls || map == NULL || *map == '\0')
        return false;
    for (const char *p = map; *p != '\0';) {
        const char *semi = strchr(p, ';');
        const size_t elen = semi != NULL ? (size_t)(semi - p) : strlen(p);
        const char *eq = memchr(p, '=', elen);
        if (eq != NULL && (size_t)(eq - p) == mlen &&
            memcmp(p, mirror, mlen) == 0) {
            const size_t vlen = elen - mlen - 1u;
            if (vlen + 1u > cap)
                return false;
            memcpy(out, eq + 1, vlen);
            out[vlen] = '\0';
            return true;
        }
        p += elen;
        if (*p == ';')
            p++;
    }
    return false;
}

static bool pdx_mirror_fetch_url(const char *mirror, const char *rel_path,
                                 char *out, size_t cap)
{
    char mapped[TLS_CLIENT_MAX_PATH];
    int n = 0;
    if (pdx_mirror_map_lookup(mirror, mapped, sizeof mapped))
        n = snprintf(out, cap, "file://%s/%s", mapped, rel_path);
    else
        n = snprintf(out, cap, "%s/%s", mirror, rel_path);
    return n > 0 && (size_t)n < cap;
}

/* The transport half of mirror failover; the digest half lives in the pure
 * module. Unreachable and tampered are both reported, never accepted. */
static enum fd_mirror_outcome pdx_mirror_fetch_cb(const char *mirror_url,
                                                  const char *rel_path,
                                                  uint8_t *buf, size_t cap,
                                                  size_t *out_len, void *ctx)
{
    char url[TLS_CLIENT_MAX_PATH];
    char *body = NULL;
    size_t body_len = 0;
    (void)ctx;
    *out_len = 0;
    if (!pdx_mirror_fetch_url(mirror_url, rel_path, url, sizeof url))
        return FD_MIRROR_UNREACHABLE;
    if (!fetch_bounded(url, INSTALLER_MAX_BYTES, INSTALLER_TIMEOUT_MS,
                       &body, &body_len))
        return FD_MIRROR_UNREACHABLE;
    if (body_len > cap) {
        free(body);
        return FD_MIRROR_TOO_LARGE;
    }
    memcpy(buf, body, body_len);
    *out_len = body_len;
    free(body);
    return FD_MIRROR_OK;
}

static void pdx_sha256_hex_cb(const uint8_t *data, size_t len,
                              char hex_out[FD_HEX_LEN + 1], void *ctx)
{
    (void)ctx;
    sha256_hex(data, len, hex_out);
}

static void pdx_mirror_refuse(const struct fd_platform_index *idx,
                              const struct fd_mirror_result *report)
{
    size_t unavailable = 0;
    size_t tampered = 0;
    for (size_t i = 0; i < report->attempts_count; i++) {
        if (report->attempts[i].outcome == FD_MIRROR_DIGEST_MISMATCH)
            tampered++;
        else
            unavailable++;
    }
    die("no mirror of release %s served the signed installer: %zu tried, "
        "%zu unavailable, %zu tampered -- a mirror may transport bytes but "
        "never choose them", idx->release_id, report->attempts_count,
        unavailable, tampered);
}

/* Fetch the installer from bounded mirrors until one serves the digest the
 * signed index names, then stage and run it with the winning mirror as the
 * release source. No pin attestations are passed: the signed index IS the
 * authority that named this manifest digest, and the installer's own
 * three-channel quorum would demand pin evidence this path deliberately
 * does not consult. */
static int pdx_stage_and_run(const struct fd_platform_index *idx,
                             const struct fd_platform_entry *entry,
                             const char triple[FD_TRIPLE_MAX], bool apps)
{
    /* char* (not uint8_t*) so this file still compiles cleanly when
     * test_z23_front_door.c includes it under its char* zcl_malloc macro. */
    char *body = zcl_malloc(INSTALLER_MAX_BYTES,
                            "z23-bootstrap verified installer");
    struct fd_mirror_result report;
    char installer_path[BOOTSTRAP_PATH_MAX + 32];
    if (body == NULL)
        die("could not allocate space for the verified installer");
    if (!fd_pindex_mirror_fetch(idx, pdx_mirror_seed(),
                                BOOTSTRAP_INSTALLER_FILE,
                                entry->installer_sha256,
                                pdx_mirror_fetch_cb, NULL,
                                pdx_sha256_hex_cb, NULL,
                                (uint8_t *)body, INSTALLER_MAX_BYTES, &report))
        pdx_mirror_refuse(idx, &report);
    const char *mirror = idx->mirrors[report.chosen_mirror];
    say("verified installer accepted from %s (release %s, %zu mirror(s) tried)",
        mirror, idx->release_id, report.attempts_count);
    (void)snprintf(installer_path, sizeof installer_path, "%s%c%s", g_work,
                   BOOTSTRAP_PATH_SEP, BOOTSTRAP_INSTALLER_FILE);
    const bool wrote_ok = write_verified_installer_file(
        installer_path, body, report.body_len);
    free(body);
    if (!wrote_ok)
        die("could not write the verified installer to %s", installer_path);
    return run_verified_installer(mirror, triple, entry->manifest_sha256,
                                  NULL, NULL, apps);
}

static void pdx_verify(const struct pdx_config *c,
                       struct fd_platform_index *idx)
{
    char *index_text = NULL;
    char *pins_text = NULL;
    size_t index_len = 0, pins_len = 0;
    struct fd_pindex_pin_set pins;
    struct pdx_sig_list sigs;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    enum fd_pindex_err perr = FD_PINDEX_OK;
    size_t matched = 0;

    pdx_fetch_inputs(c, &index_text, &index_len, &pins_text, &pins_len);
    if (!fd_pindex_pins_parse(pins_text, pins_len, &pins, &aerr))
        die("the pinned release keys%s%s are unusable (%s)",
            c->pins_file != NULL ? " at " : "",
            c->pins_file != NULL ? c->pins_file
                                 : " compiled into this bootstrap",
            fd_pindex_auth_err_str(aerr));
    pdx_sig_list_load(c->sig_url, &sigs);
    if (!release_pindex_verify_real(index_text, index_len, &pins, sigs.items,
                                    sigs.count, pdx_now_unix(), pdx_min_seq(),
                                    idx, &matched, &aerr, &perr))
        die("the signed platform index was refused (%s) -- a PQ-verified "
            "platform index is the release authority",
            aerr != FD_PINDEX_AUTH_OK ? fd_pindex_auth_err_str(aerr)
                                      : fd_pindex_err_str(perr));
    say("platform index verified by %zu distinct pinned signer(s) of %zu "
        "(threshold %zu) from %zu named signature envelope(s)",
        matched, pins.pair_count, pins.threshold, sigs.count);
    pdx_sig_list_free(&sigs);
    free(index_text);
    free(pins_text);
}

static int pdx_run(const struct pdx_config *c,
                   const char triple[FD_TRIPLE_MAX], bool print_pin, bool apps)
{
    struct fd_platform_index idx;
    pdx_verify(c, &idx);
    const struct fd_platform_entry *entry = fd_pindex_find_platform(&idx, triple);
    if (entry == NULL)
        die("release %s (seq %llu) names no platform entry for %s",
            idx.release_id, (unsigned long long)idx.seq, triple);
    if (print_pin) {
        (void)printf("z23-pindex-v1:%s:%llu:%s:%s:%s\n", idx.release_id,
                     (unsigned long long)idx.seq, triple,
                     entry->installer_sha256, entry->manifest_sha256);
        work_cleanup();
        bootstrap_os_cleanup();
        return 0;
    }
    return pdx_stage_and_run(&idx, entry, triple, apps);
}

static int bootstrap_main(int argc, char **argv)
{
    bootstrap_os_init();
    const enum bootstrap_mode mode = parse_bootstrap_request(argc, argv);
    const bool print_pin = mode == BOOTSTRAP_PRINT_PIN;

    const char *origin = getenv("Z23_INSTALL_TEST_ORIGIN");
    const char *repo_url = getenv("Z23_INSTALL_TEST_PIN_REPO_URL");
    g_test_urls = (origin && *origin) || (repo_url && *repo_url) ||
                  pdx_any_test_env();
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

    struct pdx_config pc;
    if (pdx_config_load(&pc)) {
        const int rc = pdx_run(&pc, triple, print_pin,
                               mode == BOOTSTRAP_APPS);
        bootstrap_os_cleanup();
        return rc;
    }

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
    int rc = run_verified_installer(origin, triple, agreement.agreed.manifest,
                                    att, release_source,
                                    mode == BOOTSTRAP_APPS);
    bootstrap_os_cleanup();
    return rc;
}

int main(int argc, char **argv)
{
    return bootstrap_main(argc, argv);
}
