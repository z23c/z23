/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the record of a payment whose outcome is not known yet, kept in
 * one small owner-only file per node in the user's own folder (never a node
 * folder), so closing the window mid-send or restarting still shows it: the
 * node and network it went through, its key, operation id or txid, and
 * enough of the plan (from, recipients, amounts in zatoshi) to find it in
 * history. No memo is written. The file is written to a temporary file,
 * synced and renamed over the old one, and erased when the payment is
 * resolved. A record is only ever read back for the node it names: another
 * node's record is left alone and noted on the page. One wallet window holds
 * a node's lock; a second one may look but not send. The reader treats the
 * file as untrusted: every field is checked, and a record that cannot be
 * opened or read still opens the unknown-outcome state, because the file
 * exists only while a payment is unresolved. */
#if !defined(_WIN32)
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/private_file.h"
#include "zw_send.h"

#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#endif

#define STORE_HEADER "z23-wallet pending payment v2"
#define STORE_PREFIX "send_pending_"
#define STORE_MAX 8192
static const char k_unreadable[] =
    "The wallet found the record of a payment that never finished, but could not read it. That payment may "
    "have been sent: check your transactions before sending again.";

/* ---- paths and node identity ---- */

bool zw_send_store_default(char *dir, size_t cap)
{
    char base[ZW_PATH - 64];
    int n = -1;
#if defined(_WIN32)
    if (zw_env_utf8("LOCALAPPDATA", base, sizeof(base))[0]) n = snprintf(dir, cap, "%s/z23-wallet", base);
#elif defined(__APPLE__)
    if (zw_env_utf8("HOME", base, sizeof(base))[0])
        n = snprintf(dir, cap, "%s/Library/Application Support/z23-wallet", base);
#else
    if (zw_env_utf8("XDG_STATE_HOME", base, sizeof(base))[0] && base[0] == '/')
        n = snprintf(dir, cap, "%s/z23-wallet", base);
    else if (zw_env_utf8("HOME", base, sizeof(base))[0])
        n = snprintf(dir, cap, "%s/.local/state/z23-wallet", base);
#endif
    if (n <= 0 || (size_t)n >= cap) { dir[0] = 0; return false; }
    return true;
}

/* The older, human-readable node identity also determines the filename and
 * lock. Keep that slot stable while binding new records to every endpoint byte. */
void zw_send_endpoint_identity(const struct zw_model *m, char out[65])
{
    const char *profile = m->profile == ZW_PROFILE_ZCLASSICD ? "zclassicd" : "z23";
    const char *chain = m->have_chain ? m->chain.chain : "";
    char input[ZW_PATH + 64];
    int n = snprintf(input, sizeof(input), "%s:%u:%zu:%s:%s", profile, (unsigned)m->port,
                     strlen(chain), chain, m->datadir);
    out[0] = 0;
    if (n < 0 || (size_t)n >= sizeof(input)) return;
    uint8_t hash[32];
    zw_sha256((const uint8_t *)input, (size_t)n, hash);
    zcl_hex_encode(hash, sizeof(hash), out);
}

void zw_send_node_identity(const struct zw_model *m, char *out, size_t cap)
{
    const char *profile = m->profile == ZW_PROFILE_ZCLASSICD ? "zclassicd" : "z23";
    const char *chain = m->have_chain && m->chain.chain[0] ? m->chain.chain : "?";
    if (m->datadir[0]) snprintf(out, cap, "%s %s %.240s", profile, chain, m->datadir);
    else snprintf(out, cap, "%s %s port %u", profile, chain, (unsigned)m->port);
}

bool zw_send_store_path(const char *dir, const char *identity, char *out, size_t cap)
{
    uint8_t h[32];
    char hex[17];
    if (!dir || !dir[0]) { out[0] = 0; return false; }
    zw_sha256((const uint8_t *)identity, strlen(identity), h);
    zcl_hex_encode(h, 8, hex);
    int n = snprintf(out, cap, "%s/" STORE_PREFIX "%s.txt", dir, hex);
    if (n <= 0 || (size_t)n >= cap) { out[0] = 0; return false; }
    return true;
}

#if defined(_WIN32)
static bool wide(const char *p, wchar_t *w, int cap) { return zw_widen(p, w, cap, false); }
#endif

static void make_dir(const char *dir)
{
#if defined(_WIN32)
    wchar_t w[1024];
    if (wide(dir, w, 1024)) CreateDirectoryW(w, NULL);
#else
    mkdir(dir, 0700);
#endif
}

/* mkdir -p of the folder that holds path. */
static void make_parents(const char *path)
{
    char d[ZW_PATH];
    zw_copy(d, sizeof(d), path);
    for (char *c = d + 1; *c; c++) {
        if (*c != '/' && *c != '\\') continue;
        char keep = *c;
        *c = 0;
        if (!(c == d + 2 && d[1] == ':')) make_dir(d); /* not a bare drive "C:" */
        *c = keep;
    }
}

static FILE *open_private_new(const char *path)
{
#if defined(_WIN32)
    return zw_fopen_binary(path, 'w');
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return NULL;
    FILE *f = fdopen(fd, "wb");
    if (!f) close(fd);
    return f;
#endif
}

/* The bytes reach the disk before the rename makes them the record. */
static bool sync_file(FILE *f)
{
#if defined(_WIN32)
    return _commit(_fileno(f)) == 0;
#else
    return fsync(fileno(f)) == 0;
#endif
}

static bool replace_file(const char *from, const char *to)
{
#if defined(_WIN32)
    wchar_t a[1024], b[1024];
    return wide(from, a, 1024) && wide(to, b, 1024) &&
           MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
#else
    if (rename(from, to) != 0) return false;
    char dir[ZW_PATH];
    zw_copy(dir, sizeof(dir), to);
    char *slash = strrchr(dir, '/');
    if (slash) slash[slash == dir ? 1 : 0] = 0;
    int fd = open(slash ? dir : ".", O_RDONLY);
    if (fd < 0) return false;
    bool synced = fsync(fd) == 0;
    return close(fd) == 0 && synced;
#endif
}

static bool remove_file(const char *path)
{
#if defined(_WIN32)
    wchar_t w[1024];
    return wide(path, w, 1024) && (DeleteFileW(w) || GetLastError() == ERROR_FILE_NOT_FOUND);
#else
    return unlink(path) == 0 || errno == ENOENT;
#endif
}

/* ---- the record ---- */

/* A value written to one line: printable ASCII, no '=' ambiguity needed. */
static void put(FILE *f, const char *k, const char *v)
{
    fprintf(f, "%s=", k);
    for (const char *c = v; *c; c++) fputc(*c >= 0x20 && *c < 0x7f ? *c : ' ', f);
    fputc('\n', f);
}

/* Keep the record's text fields and their read bounds in one place. */
enum record_charset { TEXT_ANY, TEXT_ALNUM, TEXT_TOKEN };
static const struct {
    const char *name;
    uint16_t offset, cap;
    enum record_charset charset;
} record_text[] = {
#define ZW_RECORD_TEXT(field, chars) {#field, offsetof(struct zw_pending, field), sizeof(((struct zw_pending *)0)->field), chars}
    ZW_RECORD_TEXT(chain, TEXT_ALNUM),
    ZW_RECORD_TEXT(node, TEXT_ANY),
    ZW_RECORD_TEXT(endpoint, TEXT_ANY),
    ZW_RECORD_TEXT(key, TEXT_TOKEN),
    ZW_RECORD_TEXT(opid, TEXT_TOKEN),
    ZW_RECORD_TEXT(txid, TEXT_ALNUM),
    ZW_RECORD_TEXT(from, TEXT_ALNUM),
    ZW_RECORD_TEXT(reason, TEXT_ANY),
#undef ZW_RECORD_TEXT
};
enum { RECORD_REASON = sizeof(record_text) / sizeof(*record_text) - 1 };
static_assert(sizeof(struct zw_pending) <= UINT16_MAX);

static void write_record(FILE *f, const struct zw_pending *p)
{
    char k[16];
    fprintf(f, "%s\nkeyed=%d\nfinished=%d\nstarted=%lld\nfee=%lld\nn=%zu\n", STORE_HEADER, p->keyed ? 1 : 0,
            p->finished ? 1 : 0, (long long)p->started_s, (long long)p->fee, p->n);
    for (size_t i = 0; i < RECORD_REASON; i++) {
        const char *value = (const char *)p + record_text[i].offset;
        if (record_text[i].offset != offsetof(struct zw_pending, endpoint) || *value) put(f, record_text[i].name, value);
    }
    for (size_t i = 0; i < p->n && i < ZW_PENDING_RCPT_MAX; i++) {
        snprintf(k, sizeof(k), "to%zu", i + 1);
        put(f, k, p->to[i]);
        fprintf(f, "amt%zu=%lld\n", i + 1, (long long)p->amount[i]);
    }
    put(f, record_text[RECORD_REASON].name, p->reason);
}

bool zw_pending_save(const struct zw_pending *p, const char *path)
{
    char tmp[ZW_PATH + 8];
    if (!path || !path[0]) return false;
    make_parents(path);
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = open_private_new(tmp);
    if (!f) { zw_log("send: cannot write the pending-payment record (errno %d)", errno); return false; }
    write_record(f, p);
    bool ok = !ferror(f) && fflush(f) == 0 && sync_file(f);
    ok = fclose(f) == 0 && ok;
    ok = ok && replace_file(tmp, path);
    if (!ok) { remove_file(tmp); zw_log("send: cannot save the pending-payment record"); }
    return ok;
}

bool zw_pending_erase(const char *path)
{
    return path && path[0] && remove_file(path);
}

#define ALNUM "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

/* Only letters, digits and the extra characters. */
static bool charset_ok(const char *s, const char *extra)
{
    char set[80];
    snprintf(set, sizeof(set), "%s%s", ALNUM, extra);
    return s[strspn(s, set)] == 0;
}

static bool num_field(const char *v, int64_t lo, int64_t hi, int64_t *out)
{
    if (v[0] < '0' || v[0] > '9') return false;
    char *end;
    errno = 0;
    long long x = strtoll(v, &end, 10);
    if (end == v || *end || errno == ERANGE || x < lo || x > hi) return false;
    *out = x;
    return true;
}

static bool text_field(char *dst, size_t cap, const char *v, const char *extra)
{
    if (strlen(v) >= cap || (extra && !charset_ok(v, extra))) return false;
    memcpy(dst, v, strlen(v) + 1);
    return true;
}

/* "to1".."to3" / "amt1".."amt3": the recipient index, or -1. */
static int rcpt_index(const char *k, const char *prefix)
{
    size_t n = strlen(prefix);
    if (strncmp(k, prefix, n) || k[n] < '1' || k[n] > '0' + ZW_PENDING_RCPT_MAX || k[n + 1]) return -1;
    return k[n] - '1';
}

static bool number_fields(struct zw_pending *p, const char *k, const char *v, bool *known)
{
    int64_t x = 0;
    int i = rcpt_index(k, "amt");
    *known = true;
    if (i >= 0) return num_field(v, 1, ZW_MAX_MONEY, &p->amount[i]);
    if (!strcmp(k, "started")) return num_field(v, 0, INT64_C(1) << 40, &p->started_s);
    if (!strcmp(k, "fee")) return num_field(v, 0, ZW_MAX_MONEY, &p->fee);
    if (!strcmp(k, "n")) {
        bool ok = num_field(v, 0, ZW_PENDING_RCPT_MAX, &x);
        p->n = (size_t)x;
        return ok;
    }
    if (strcmp(k, "keyed") && strcmp(k, "finished")) { *known = false; return false; }
    bool ok = num_field(v, 0, 1, &x);
    if (k[0] == 'k') p->keyed = x == 1;
    else p->finished = x == 1;
    return ok;
}

/* One "k=v" line; false when the field is unknown or its value is invalid. */
static bool field(struct zw_pending *p, const char *k, const char *v)
{
    bool known;
    bool ok = number_fields(p, k, v, &known);
    if (known) return ok;
    int i = rcpt_index(k, "to");
    if (i >= 0) return text_field(p->to[i], sizeof(p->to[0]), v, "");
    for (size_t n = 0; n < sizeof(record_text) / sizeof(*record_text); n++) {
        if (strcmp(k, record_text[n].name)) continue;
        static const char *const extras[] = {NULL, "", "._:-"};
        const char *extra = extras[record_text[n].charset];
        switch (record_text[n].offset) {
        case offsetof(struct zw_pending, chain): if (!strcmp(v, "ironwood-rel2")) extra = "-"; break;
        case offsetof(struct zw_pending, endpoint): if (strspn(v, "0123456789abcdef") != 64 || v[64]) return false; break;
        case offsetof(struct zw_pending, txid): if (*v && !zw_txid_ok(v)) return false; break;
        }
        return text_field((char *)p + record_text[n].offset, record_text[n].cap, v, extra);
    }
    return false;
}

/* Cut the next line out of *at; NULL at the end. */
static char *next_line(char **at)
{
    char *line = *at;
    if (!line || !*line) return NULL;
    char *nl = strchr(line, '\n');
    *at = nl ? nl + 1 : NULL;
    if (nl) *nl = 0;
    size_t l = strlen(line);
    if (l && line[l - 1] == '\r') line[l - 1] = 0;
    return line;
}

static bool parse_record(struct zw_pending *p, char *text)
{
    char *at = text, *line = next_line(&at);
    if (!line || strcmp(line, STORE_HEADER)) return false;
    while ((line = next_line(&at)) != NULL) {
        char *eq = strchr(line, '=');
        if (!eq) return false;
        *eq = 0;
        if (!field(p, line, eq + 1)) return false;
    }
    return true;
}

/* The whole file, or NULL; *absent is true only when there is no file. */
static char *read_record(const char *path, bool *absent)
{
    errno = 0;
    FILE *f = zw_fopen_read(path);
    *absent = !f && (errno == ENOENT || errno == ENOTDIR); /* no such file, or no such folder */
    if (!f) return NULL;
    char *text = zcl_malloc(STORE_MAX + 1, "zw_send_store");
    size_t n = text ? fread(text, 1, STORE_MAX, f) : 0;
    bool whole = text && n < STORE_MAX && !ferror(f);
    fclose(f);
    if (text && !whole) { free(text); text = NULL; }
    if (text) text[n] = 0;
    return text;
}

bool zw_pending_load(struct zw_pending *p, const char *path)
{
    memset(p, 0, sizeof(*p));
    if (!path || !path[0]) return false;
    bool absent = false;
    char *text = read_record(path, &absent);
    if (absent) return false;
    bool ok = text && parse_record(p, text);
    free(text);
    if (!ok) {
        memset(p, 0, sizeof(*p));
        zw_copy(p->reason, sizeof(p->reason), k_unreadable);
        zw_log("send: the pending-payment record could not be read; showing it as of unknown outcome");
    }
    p->active = true;
    p->finished = true; /* whatever ran it has stopped */
    if (!p->reason[0])
        snprintf(p->reason, sizeof(p->reason), "The wallet closed before it knew what happened to this payment. "
                 "It may have been sent: check your transactions before sending again.");
    return true;
}

/* ---- the node's lock ---- */

#if !defined(_WIN32)
/* fcntl locks do not conflict inside one process, so the locks this
 * process holds are also kept here (a second page state on the same node). */
static char g_held[4][ZW_PATH];

static bool held_here(const char *path, bool take)
{
    for (size_t i = 0; i < 4; i++)
        if (!strcmp(g_held[i], path)) return true;
    for (size_t i = 0; take && i < 4; i++)
        if (!g_held[i][0]) { zw_copy(g_held[i], sizeof(g_held[i]), path); return false; }
    return false;
}

static void forget_here(const char *path)
{
    for (size_t i = 0; i < 4; i++)
        if (!strcmp(g_held[i], path)) g_held[i][0] = 0;
}
#endif

bool zw_send_lock_take(const char *path, intptr_t *lock, bool *held_elsewhere)
{
    char lp[ZW_PATH + 8];
    *lock = -1;
    *held_elsewhere = false;
    snprintf(lp, sizeof(lp), "%s.lock", path);
    make_parents(lp);
#if defined(_WIN32)
    wchar_t w[1024];
    if (!wide(lp, w, 1024)) return false;
    HANDLE h = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        *held_elsewhere = GetLastError() == ERROR_SHARING_VIOLATION;
        return false;
    }
    *lock = (intptr_t)h;
    return true;
#else
    if (held_here(lp, false)) { *held_elsewhere = true; return false; }
    int fd = open(lp, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return false;
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    if (fcntl(fd, F_SETLK, &fl) != 0) {
        *held_elsewhere = errno == EACCES || errno == EAGAIN;
        close(fd);
        return false;
    }
    held_here(lp, true);
    *lock = fd;
    return true;
#endif
}

void zw_send_lock_drop(intptr_t *lock, const char *path)
{
    if (*lock == -1) return;
#if defined(_WIN32)
    (void)path;
    CloseHandle((HANDLE)*lock); /* FILE_FLAG_DELETE_ON_CLOSE removes the file */
#else
    char lp[ZW_PATH + 8];
    snprintf(lp, sizeof(lp), "%s.lock", path);
    forget_here(lp);
    close((int)*lock); /* the empty lock file stays: unlinking it could let two windows lock */
#endif
    *lock = -1;
}

/* ---- records of other nodes ---- */

static bool is_record_name(const char *name)
{
    size_t n = strlen(name), pl = strlen(STORE_PREFIX);
    return n == pl + 16 + 4 && !strncmp(name, STORE_PREFIX, pl) && !strcmp(name + n - 4, ".txt");
}

static void describe_other(const char *dir, const char *name, const char *this_path, char *out, size_t cap)
{
    char path[ZW_PATH + 64];
    struct zw_pending p;
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (out[0] || !strcmp(path, this_path) || !zw_pending_load(&p, path)) return;
    if (p.node[0])
        snprintf(out, cap, "A payment of unknown outcome is recorded for another node (%s, %s). It is not checked "
                 "here: connect the wallet to that node to check it.", p.chain[0] ? p.chain : "?", p.node);
    else
        snprintf(out, cap, "An unreadable payment record of another node is kept in %s. It is not checked here.",
                 path);
}

void zw_send_other_records(const char *dir, const char *this_path, char *out, size_t cap)
{
    out[0] = 0;
    if (!dir || !dir[0]) return;
#if defined(_WIN32)
    wchar_t w[1024];
    char pat[ZW_PATH + 32], name[MAX_PATH * 3];
    WIN32_FIND_DATAW fd;
    snprintf(pat, sizeof(pat), "%s/" STORE_PREFIX "*.txt", dir);
    if (!wide(pat, w, 1024)) return;
    HANDLE h = FindFirstFileW(w, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (zw_narrow(fd.cFileName, name, sizeof(name), false) &&
            is_record_name(name))
            describe_other(dir, name, this_path, out, cap);
    } while (!out[0] && FindNextFileW(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(dir);
    if (!d) return;
    for (struct dirent *e = readdir(d); e && !out[0]; e = readdir(d))
        if (is_record_name(e->d_name)) describe_other(dir, e->d_name, this_path, out, cap);
    closedir(d);
#endif
}

static bool store_path(const char *dir, const char *file, char path[ZW_PATH])
{
    if (!*dir) return false;
    int n = snprintf(path, ZW_PATH, "%s/%s", dir, file);
    return n > 0 && n < ZW_PATH;
}

static bool read_custom_fees(const struct zw_send *s)
{
    char path[ZW_PATH];
    FILE *f = store_path(s->store_dir, "allow-custom-fees", path) ? zw_fopen_read(path) : NULL;
    if (!f) return false;
    bool enabled = fgetc(f) == '1' && fgetc(f) == EOF && !ferror(f);
    return fclose(f) == 0 && enabled;
}

static bool zw_private_write(const char *path, const char *text)
{
    char tmp[ZW_PATH + 32];
#if defined(_WIN32)
    unsigned long pid = GetCurrentProcessId();
#else
    unsigned long pid = (unsigned long)getpid();
#endif
    snprintf(tmp, sizeof(tmp), "%s.%lu.tmp", path, pid);
    make_parents(path);
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_create(tmp, &f)) return false;
    bool ok = platform_private_file_write_at(&f, text, strlen(text), 0) && platform_private_file_flush(&f);
    platform_private_file_close(&f);
    if (!ok || !replace_file(tmp, path)) { remove_file(tmp); return false; }
    return true;
}

bool zw_send_set_custom_fees(struct zw_send *s, bool enabled)
{
    char path[ZW_PATH];
    if (!store_path(s->store_dir, "allow-custom-fees", path) || !zw_private_write(path, enabled ? "1" : "0")) return false;
    s->form.explicit_fee = enabled;
    return true;
}

bool zw_backup_read_written(const char *dir, const char *fingerprint)
{
    if (!zw_backup_fingerprint(fingerprint)) return false;
    char path[ZW_PATH], text[65];
    FILE *f = store_path(dir, "written-phrase.txt", path) ? zw_fopen_read(path) : NULL;
    if (!f) return false;
    size_t n = fread(text, 1, sizeof(text), f);
    bool match = !ferror(f) && n == strlen(fingerprint) && !memcmp(text, fingerprint, n);
    return fclose(f) == 0 && match;
}

bool zw_backup_save_written(const char *dir, const char *fingerprint)
{
    char path[ZW_PATH];
    return zw_backup_fingerprint(fingerprint) && store_path(dir, "written-phrase.txt", path) &&
           zw_private_write(path, fingerprint);
}

enum { CACHE_VERSION, CACHE_PROFILE, CACHE_BLOCKS, CACHE_TIME, CACHE_PRIVATE,
       CACHE_PUBLIC, CACHE_PENDING, CACHE_TESTNET, CACHE_FIELDS };

static const char view_cache_keys[] =
    "v=\0profile=\0blocks=\0best_time=\0private_zat=\0transparent_zat=\0pending_zat=\0testnet=";

static void view_cache_format(char text[ZW_VIEW_CACHE_CAP], const int64_t v[CACHE_FIELDS])
{
    const char *key = view_cache_keys;
    size_t used = 0;
    for (size_t i = 0; i < CACHE_FIELDS; i++) {
        int n = snprintf(text + used, ZW_VIEW_CACHE_CAP - used, "%s%lld\n", key, (long long)v[i]);
        if (n < 0 || (size_t)n >= ZW_VIEW_CACHE_CAP - used) { *text = 0; return; }
        used += (size_t)n;
        key += strlen(key) + 1;
    }
}

static bool view_cache_parse(const char *text, size_t n, const struct zw_model *m,
                             int64_t v[CACHE_FIELDS])
{
    const char *p = text, *key = view_cache_keys;
    for (size_t i = 0; i < CACHE_FIELDS; i++) {
        size_t len = strlen(key);
        if (strncmp(p, key, len)) return false;
        p += len;
        key += len + 1;
        if (*p < '0' || *p > '9') return false;
        char *end;
        errno = 0;
        v[i] = strtoll(p, &end, 10);
        if (errno == ERANGE || *end != '\n') return false;
        p = end + 1;
    }
    return p == text + n &&
           v[CACHE_VERSION] == 1 && v[CACHE_PROFILE] == m->requested &&
           v[CACHE_TESTNET] == zw_profile_testnet(m->requested) &&
           v[CACHE_PRIVATE] <= ZW_MAX_MONEY && v[CACHE_PUBLIC] <= ZW_MAX_MONEY - v[CACHE_PRIVATE] &&
           v[CACHE_PENDING] <= ZW_MAX_MONEY;
}

void zw_view_cache_load(const char *dir, struct zw_model *m, char last[ZW_VIEW_CACHE_CAP])
{
    char path[ZW_PATH];
    *last = 0;
    FILE *f = store_path(dir, "view-cache.txt", path) ? zw_fopen_read(path) : NULL;
    if (!f) return;
    size_t n = fread(last, 1, ZW_VIEW_CACHE_CAP - 1, f);
    bool complete = feof(f) && !ferror(f);
    last[n] = 0;
    int64_t v[CACHE_FIELDS];
    if (fclose(f) != 0 || !complete || !view_cache_parse(last, n, m, v)) {
        *last = 0;
        return;
    }
    /* Seed the display while leaving have_chain and spend authority to RPC. */
    m->chain.blocks = v[CACHE_BLOCKS];
    m->chain.tiptime = v[CACHE_TIME];
    m->testnet = v[CACHE_TESTNET] != 0;
    m->wallet.known = true;
    m->wallet.private_reported = v[CACHE_PRIVATE];
    m->wallet.publicf = v[CACHE_PUBLIC];
    m->wallet.pending = v[CACHE_PENDING];
    m->wallet.total = v[CACHE_PRIVATE] + v[CACHE_PUBLIC];
    m->have_wallet = m->wallet_cached = true;
}

static bool view_cache_ready(const struct zw_model *m)
{
    const struct zw_wallet *w = &m->wallet;
    return m->conn == ZW_CONN_ONLINE && m->have_chain && m->have_wallet && !m->wallet_cached &&
           w->known && w->total >= 0 && w->private_reported >= 0 &&
           w->total - w->private_reported == w->publicf && m->chain.tiptime >= 0 &&
           zw_view_cache_network_matches(m);
}

void zw_view_cache_save(const char *dir, const struct zw_model *m, char last[ZW_VIEW_CACHE_CAP])
{
    const struct zw_wallet *w = &m->wallet;
    bool testnet = zw_profile_testnet(m->requested);
    if (!*dir || !view_cache_ready(m)) return;
    char text[ZW_VIEW_CACHE_CAP], path[ZW_PATH];
    const int64_t v[CACHE_FIELDS] = {1, m->requested, m->chain.blocks, m->chain.tiptime,
                                    w->private_reported, w->publicf, w->pending, testnet};
    view_cache_format(text, v);
    if (!*text || !strcmp(text, last) || !store_path(dir, "view-cache.txt", path)) return;
    if (zw_private_write(path, text)) memcpy(last, text, strlen(text) + 1);
    else zw_log("wallet: could not save the balance view cache");
}

void zw_send_open_store(struct zw_send *s, const char *dir)
{
    char def[ZW_PATH];
    if (!s) return;
    if (!dir) dir = zw_send_store_default(def, sizeof(def)) ? def : "";
    zw_copy(s->store_dir, sizeof(s->store_dir), dir);
    s->store_open = true;
    s->form.explicit_fee = read_custom_fees(s);
    if (!dir[0]) zw_log("send: no home folder is known, so the wallet cannot record payments and will not send");
}
