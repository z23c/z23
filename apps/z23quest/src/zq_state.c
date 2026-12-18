/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#define _POSIX_C_SOURCE 200809L
#include "zq_types.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STATE_BYTES 32768
#define PATH_BYTES 4096
struct reader { const char *p; };
static bool order_text_valid(const char *text);

bool zq_derive(struct zq_state *s)
{
    struct character_seed seed;
    const struct astro_instant born = {
        .year = 2000, .month = 1, .day = 1, .hour = 12
    };
    const struct astro_place place = {0};
    if (!s) return false;
    return character_seed_make(s->hero, &born, &place, &seed) &&
           character_sheet_derive(&seed, &s->sheet);
}

static void whitespace(struct reader *r)
{
    while (*r->p == ' ' || *r->p == '\n' || *r->p == '\r' || *r->p == '\t')
        ++r->p;
}

static bool token(struct reader *r, const char *s)
{
    whitespace(r);
    size_t n = strlen(s);
    if (strncmp(r->p, s, n)) return false;
    r->p += n;
    return true;
}

static int escaped(struct reader *r)
{
    char c = *r->p++;
    const char *keys = "\"\\/bfnrt";
    const char values[] = {'"', '\\', '/', '\b', '\f', '\n', '\r', '\t'};
    if (!c) { --r->p; return -1; }
    const char *found = strchr(keys, c);
    if (found) return (unsigned char)values[found - keys];
    /* Canonical state contains printable ASCII only, so no unicode escapes
     * are emitted. Refuse other spellings instead of duplicating a hex codec. */
    return -1;
}

static bool string_read(struct reader *r, char *out, size_t cap)
{
    if (!token(r, "\"")) return false;
    size_t n = 0;
    while (*r->p && *r->p != '"') {
        int c = (unsigned char)*r->p++;
        if (c < 32) return false;
        if (c == '\\') c = escaped(r);
        if (c < 0 || n + 1 >= cap) return false;
        out[n++] = (char)c;
    }
    if (*r->p != '"') return false;
    ++r->p;
    out[n] = 0;
    return true;
}

static bool number_read(struct reader *r, unsigned *out)
{
    whitespace(r);
    if (*r->p < '0' || *r->p > '9') return false;
    unsigned value = 0;
    bool zero = *r->p == '0';
    do {
        unsigned digit = (unsigned)(*r->p++ - '0');
        if (value > (UINT_MAX - digit) / 10u) return false;
        value = value * 10u + digit;
    } while (*r->p >= '0' && *r->p <= '9' && !zero);
    *out = value;
    return true;
}

static bool order_read(struct reader *r, struct zq_order *o)
{
    if (!token(r, "{\"text\":")) return false;
    if (!string_read(r, o->text, sizeof(o->text))) return false;
    if (!order_text_valid(o->text)) return false;
    if (!token(r, ",\"done\":")) return false;
    if (token(r, "true")) o->done = true;
    else if (token(r, "false")) o->done = false;
    else return false;
    return token(r, "}");
}

static bool orders_read(struct reader *r, struct zq_state *s)
{
    if (!token(r, "[")) return false;
    if (token(r, "]")) return true;
    do {
        if (s->count >= ZQ_ORDERS) return false;
        struct zq_order *o = &s->orders[s->count];
        if (!order_read(r, o)) return false;
        for (unsigned i = 0; i < s->count; ++i)
            if (!strcmp(o->text, s->orders[i].text)) return false;
        ++s->count;
    } while (token(r, ","));
    return token(r, "]");
}

static bool state_read(const char *text, struct zq_state *s)
{
    struct reader r = {.p = text};
    if (!token(&r, "{\"version\":1,\"hero\":")) return false;
    if (!string_read(&r, s->hero, sizeof(s->hero))) return false;
    if (!token(&r, ",\"xp\":")) return false;
    if (!number_read(&r, &s->xp)) return false;
    if (!token(&r, ",\"orders\":")) return false;
    if (!orders_read(&r, s)) return false;
    /* Optional field preserves existing version-one character saves. */
    if (token(&r, ",\"steer\":")) {
        if (!number_read(&r, &s->steer) || s->steer > 3) return false;
    }
    if (!token(&r, "}")) return false;
    whitespace(&r);
    return !*r.p && zq_derive(s);
}

bool zq_load(const char *path, struct zq_state *s)
{
    if (!path || !s) return false;
    struct zq_state loaded = {0};
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (errno != ENOENT) return false;
        memcpy(loaded.hero, "Rhett", 6);
        if (!zq_derive(&loaded)) return false;
        *s = loaded;
        return true;
    }
    char text[STATE_BYTES];
    size_t n = fread(text, 1, sizeof(text) - 1, f);
    bool ok = !ferror(f) && feof(f);
    if (fclose(f)) ok = false;
    text[n] = 0;
    if (!ok || memchr(text, 0, n) || !state_read(text, &loaded)) return false;
    *s = loaded;
    return true;
}

static bool parents(const char *path)
{
    char copy[PATH_BYTES];
    size_t n = strlen(path);
    if (!n || n >= sizeof(copy)) return false;
    memcpy(copy, path, n + 1);
    for (size_t i = 1; i < n; ++i) {
        if (copy[i] != '/') continue;
        copy[i] = 0;
        int rc = mkdir(copy, 0700);
        copy[i] = '/';
        if (rc && errno != EEXIST) return false;
    }
    return true;
}

int zq_lock(const char *path)
{
    if (!path || !parents(path)) return -1;
    char lock_path[PATH_BYTES];
    int n = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (n < 0 || (size_t)n >= sizeof(lock_path)) return -1;
    int fd = open(lock_path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || fchmod(fd, 0600)) {
        close(fd);
        return -1;
    }
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    int rc;
    do { rc = fcntl(fd, F_SETLKW, &lock); } while (rc < 0 && errno == EINTR);
    if (rc < 0) { close(fd); return -1; }
    return fd;
}

static bool state_write(FILE *f, const struct zq_state *s)
{
    fputs("{\"version\":1,\"hero\":", f);
    zq_json_string(f, s->hero);
    fprintf(f, ",\"xp\":%u,\"orders\":[", s->xp);
    for (unsigned i = 0; i < s->count; ++i) {
        if (i) fputc(',', f);
        fputs("{\"text\":", f);
        zq_json_string(f, s->orders[i].text);
        fprintf(f, ",\"done\":%s}", s->orders[i].done ? "true" : "false");
    }
    fprintf(f, "],\"steer\":%u}\n", s->steer);
    return !ferror(f);
}

static bool state_valid(const struct zq_state *s)
{
    if (!s || s->count > ZQ_ORDERS || s->steer > 3) return false;
    if (!memchr(s->hero, 0, sizeof(s->hero))) return false;
    for (unsigned i = 0; i < s->count; ++i) {
        if (!memchr(s->orders[i].text, 0, ZQ_TEXT)) return false;
        if (!order_text_valid(s->orders[i].text)) return false;
    }
    return true;
}

static bool state_finish(FILE *f, int fd, const struct zq_state *s)
{
    bool ok = state_write(f, s);
    if (fflush(f) || fsync(fd)) ok = false;
    if (fclose(f)) ok = false;
    return ok;
}

bool zq_save(const char *path, const struct zq_state *s)
{
    if (!path || !state_valid(s) || !parents(path)) return false;
    char tmp[PATH_BYTES];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp)) return false;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); unlink(tmp); return false; }
    bool ok = state_finish(f, fd, s);
    if (ok && rename(tmp, path)) ok = false;
    if (!ok) unlink(tmp);
    return ok;
}

static bool log_append(const char *path, const char *text)
{
    if (!parents(path)) return false;
    char log[PATH_BYTES];
    const char *slash = strrchr(path, '/');
    size_t prefix = slash ? (size_t)(slash - path + 1) : 0;
    if (prefix + sizeof("orders.log") > sizeof(log)) return false;
    memcpy(log, path, prefix);
    memcpy(log + prefix, "orders.log", sizeof("orders.log"));
    int fd = open(log, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    FILE *f = fdopen(fd, "a");
    if (!f) { close(fd); return false; }
    zq_json_string(f, text);
    fputc('\n', f);
    bool ok = !ferror(f);
    if (fflush(f) || fsync(fd)) ok = false;
    if (fclose(f)) ok = false;
    return ok;
}

/* Orders are printable ASCII: terminal control bytes and malformed UTF-8
 * never reach rendering, and the bounded JSON representation stays simple. */
static bool order_text_valid(const char *text)
{
    if (!text || !text[0]) return false;
    size_t n = 0;
    for (; text[n]; ++n) {
        unsigned char c = (unsigned char)text[n];
        if (c < 32 || c > 126 || n >= ZQ_TEXT - 1) return false;
    }
    return true;
}

bool zq_order_add(struct zq_state *s, const char *text, const char *path)
{
    if (!s || !path || !order_text_valid(text)) return false;
    if (s->count >= ZQ_ORDERS || s->xp > UINT_MAX - 5u) return false;
    size_t n = strlen(text);
    for (unsigned i = 0; i < s->count; ++i)
        if (!strcmp(s->orders[i].text, text)) return false;
    if (!log_append(path, text)) return false;
    memmove(s->orders + 1, s->orders, s->count * sizeof(s->orders[0]));
    struct zq_order *o = &s->orders[0];
    memcpy(o->text, text, n + 1);
    o->done = false;
    ++s->count;
    s->xp += 5u;
    return true;
}

bool zq_complete(struct zq_state *s, const char *text)
{
    if (!s || !text || !text[0]) return false;
    if (s->count > ZQ_ORDERS || s->xp > UINT_MAX - 25u) return false;
    unsigned match = ZQ_ORDERS;
    for (unsigned i = 0; i < s->count; ++i) {
        if (s->orders[i].done || !strstr(s->orders[i].text, text)) continue;
        if (match != ZQ_ORDERS) return false;
        match = i;
    }
    if (match == ZQ_ORDERS) return false;
    struct zq_order completed = s->orders[match];
    completed.done = true;
    /* Keep completion recency without changing relative active priorities. */
    memmove(s->orders + 1, s->orders, match * sizeof(s->orders[0]));
    s->orders[0] = completed;
    s->xp += 25u;
    return true;
}

bool zq_steer(struct zq_state *s, unsigned choice)
{
    if (!s || choice < 1 || choice > 3) return false;
    if (s->steer == choice) return true;
    if (s->xp > UINT_MAX - 5u) return false;
    s->steer = choice;
    s->xp += 5u;
    return true;
}
