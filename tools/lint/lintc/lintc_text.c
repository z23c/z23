/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: implementation of lintc_text.h.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "lintc.h"
#include "lintc_env.h"
#include "lintc_text.h"
#include "util/parse_num.h"

int lct_appendf(char *buf, size_t cap, size_t *used, const char *fmt, ...)
{
    if (*used > cap)
        return 2;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *used)
        return 2;
    *used += (size_t)n;
    return 0;
}

int lct_parse_int(const char *s, int lo, int hi, int *out)
{
    int64_t v;
    if (!zcl_parse_i64(s, &v) || v < lo || v > hi)
        return 0;
    *out = (int)v;
    return 1;
}

int lct_int_or(const char *text, int fallback)
{
    int v;
    return lct_parse_int(text, INT_MIN, INT_MAX, &v) ? v : fallback;
}

int lct_env_int(const char *name, int fallback)
{
    return lct_int_or(getenv(name), fallback);
}

bool lct_is_digits(const char *s)
{
    if (!*s)
        return false;
    for (; *s; s++)
        if (*s < '0' || *s > '9')
            return false;
    return true;
}

bool lct_ends_with_paren(const char *line)
{
    size_t n = strlen(line);
    while (n && isspace((unsigned char)line[n - 1]))
        n--;
    return n > 0 && line[n - 1] == ')';
}

int lct_scratch_base(char *out, size_t cap)
{
    const char *tmp = env_or("TMPDIR", "");
    if (!tmp[0]) {
        const char *home = env_or("HOME", "");
        if (!home[0])
            return die("z23-lint: TMPDIR and HOME unset; cannot place scratch\n", "");
        return ovf(snprintf(out, cap, "%s/.local/state/zclassic23/scratch",
                            home), cap);
    }
    const char suffix[] = "/zclassic23-lint-scratch";
    size_t len = strlen(tmp);
    while (len > 0 && tmp[len - 1] == '/')
        --len;
    if (cap < sizeof suffix || len > cap - sizeof suffix)
        return die("z23-lint: scratch path too long\n", "");
    memcpy(out, tmp, len);
    memcpy(out + len, suffix, sizeof suffix);
    return 0;
}

int lct_scratch_dir(char *out, size_t cap, const char *leaf)
{
    char base[4096];
    if (lct_scratch_base(base, sizeof base))
        return 2;
    int rc = csr_mkdirs(base);
    if (rc)
        return rc;
    if (ovf(snprintf(out, cap, "%s/%s.XXXXXX", base, leaf), cap))
        return 2;
    if (!mkdtemp(out))
        return die("z23-lint: mkdtemp failed for selftest scratch\n", "");
    return 0;
}

/* One byte from rfd: 1 read, 0 end of input, -2 read error. EINTR retried. */
static int lct_read_byte(int rfd, char *c)
{
    for (;;) {
        ssize_t n = read(rfd, c, 1);
        if (n < 0 && errno == EINTR)
            continue;
        return n < 0 ? -2 : (int)n;
    }
}

/* A full buffer holds cap-1 bytes with no newline yet. Peek one more byte: a
 * newline or end of input means the line fit exactly (0); any other byte is
 * an overlong line (-3); a read error is -2. */
static int lct_line_full(int rfd, char *buf, size_t used)
{
    char c = '\0';
    int got = lct_read_byte(rfd, &c);
    if (got < 0)
        return -2;
    if (got == 0 || c == '\n') {
        buf[used] = '\0';
        return 0;
    }
    buf[0] = '\0';
    return -3;
}

int lct_read_line_fd(int rfd, char *buf, size_t cap)
{
    size_t used = 0;
    buf[0] = '\0';
    if (cap < 2)
        return -3;
    for (;;) {
        if (used + 1 >= cap)
            return lct_line_full(rfd, buf, used);
        int got = lct_read_byte(rfd, &buf[used]);
        if (got < 0) {
            buf[0] = '\0';
            return -2;
        }
        if (got == 0 || buf[used] == '\n')
            break;
        used++;
    }
    buf[used] = '\0';
    return used ? 0 : -1;
}

/* True when path can be opened for reading. */
int lct_readable(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    fclose(f);
    return 1;
}

/* Line-wise substring search over a file; 16384-byte line buffer. */
int lct_file_has(const char *path, const char *needle)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    char line[16384];
    int hit = 0;
    while (!hit && fgets(line, sizeof line, f))
        hit = strstr(line, needle) != NULL;
    fclose(f);
    return hit;
}

int lct_copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "r");
    if (!in)
        return die("z23-lint: cannot open %s\n", src);
    FILE *out = fopen(dst, "w");
    if (!out) {
        fclose(in);
        return die("z23-lint: cannot open %s\n", dst);
    }
    char buf[8192];
    size_t n;
    int rc = 0;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            rc = die("z23-lint: write failed\n", "");
            break;
        }
    }
    if (rc == 0 && ferror(in))
        rc = die("z23-lint: read failed: %s\n", src);
    if (fclose(out) != 0 && rc == 0)
        rc = die("z23-lint: fclose failed: %s\n", dst);
    if (fclose(in) != 0 && rc == 0)
        rc = die("z23-lint: fclose failed: %s\n", src);
    return rc;
}

char *lct_trim_span(char *s)
{
    while (*s && isspace((unsigned char)*s))
        s++;
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1]))
        s[--n] = '\0';
    return s;
}

void lct_trim_inplace(char *s)
{
    size_t n = strlen(s), start = 0;
    while (start < n && isspace((unsigned char)s[start]))
        start++;
    size_t end = n;
    while (end > start && isspace((unsigned char)s[end - 1]))
        end--;
    size_t out = 0;
    for (size_t i = start; i < end; i++)
        s[out++] = s[i];
    s[out] = '\0';
}

void lct_strip_eol(char *line, ssize_t n)
{
    if (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
        line[n - 1] = '\0';
        if (n > 1 && line[n - 2] == '\r')
            line[n - 2] = '\0';
    }
}

int lct_continued(const char *line)
{
    const char *p = line + strlen(line);
    while (p > line && (p[-1] == '\n' || p[-1] == '\r'))
        p--;
    while (p > line && isspace((unsigned char)p[-1]))
        p--;
    return p > line && p[-1] == '\\';
}

int lct_quiet_run(int (*fn)(void), int *code)
{
    FILE *t = lintc_tmpfile();
    if (!t)
        return die("z23-lint: tmpfile failed\n", "");
    fflush(stdout);
    fflush(stderr);
    int fd = fileno(t);
    int ou = dup(STDOUT_FILENO), eu = dup(STDERR_FILENO);
    if (ou < 0 || eu < 0 || dup2(fd, STDOUT_FILENO) < 0
        || dup2(fd, STDERR_FILENO) < 0)
        return die("z23-lint: dup2 failed\n", "");
    *code = fn();
    fflush(stdout);
    fflush(stderr);
    if (dup2(ou, STDOUT_FILENO) < 0 || dup2(eu, STDERR_FILENO) < 0)
        return die("z23-lint: dup2 failed\n", "");
    close(ou);
    close(eu);
    fclose(t);
    return 0;
}

static int lct_close_hush(int rc, int n, int o, int e)
{
    if (n >= 0 && close(n)) rc = -1;
    if (o >= 0 && close(o)) rc = -1;
    if (e >= 0 && close(e)) rc = -1;
    return rc;
}

int lct_hush(int (*fn)(void))
{
    int rc = -1, o = -1, e = -1, n = -1;
    if (fflush(stdout) || fflush(stderr))
        goto done;
    o = dup(1);
    if (o < 0 || o == 2) /* A closed stderr must stay closed. */
        goto done;
    e = dup(2);
    if (e < 0)
        goto done;
#if defined(_WIN32)
    n = open("NUL", O_WRONLY | _O_NOINHERIT);
#else
    n = open("/dev/null", O_WRONLY);
#endif
    if (n < 0 || dup2(n, 1) < 0)
        goto done;
    if (dup2(n, 2) >= 0) {
        rc = fn();
        if (fflush(stdout)) rc = -1;
        if (fflush(stderr)) rc = -1;
        if (dup2(e, 2) < 0) rc = -1;
    }
    if (dup2(o, 1) < 0) rc = -1;
done:
    rc = lct_close_hush(rc, n, o, e);
    if (rc < 0)
        fputs("z23-lint: selftest output redirection failed\n", stderr);
    return rc;
}

static void lct_copy_literal(const char *line, size_t n, char *out,
                             size_t cap, size_t *i, size_t *o)
{
    char q = line[*i];
    out[(*o)++] = line[(*i)++];
    while (*i < n && *o + 1 < cap) {
        if (line[*i] == '\\' && *i + 1 < n && *o + 2 < cap) {
            out[(*o)++] = line[*i];
            out[(*o)++] = line[*i + 1];
            *i += 2;
            continue;
        }
        out[(*o)++] = line[*i];
        if (line[*i] == q) {
            (*i)++;
            break;
        }
        (*i)++;
    }
}

static int lct_advance_block(const char *line, size_t n, char *out,
                             size_t cap, size_t *i, size_t *o, int *in_block)
{
    if (!*in_block)
        return 0;
    if (line[*i] == '*' && *i + 1 < n && line[*i + 1] == '/') {
        *in_block = 0;
        *i += 2;
        if (*o + 1 < cap)
            out[(*o)++] = ' ';
    } else {
        (*i)++;
    }
    return 1;
}

void lct_strip_comments_keep_literals(int *in_block, const char *line,
                                      char *out, size_t cap)
{
    if (cap == 0)
        return;
    size_t i = 0, o = 0, n = strlen(line);
    while (i < n && o + 1 < cap) {
        if (lct_advance_block(line, n, out, cap, &i, &o, in_block))
            continue;
        if (line[i] == '/' && i + 1 < n && line[i + 1] == '*') {
            *in_block = 1;
            i += 2;
            out[o++] = ' ';
            continue;
        }
        if (line[i] == '/' && i + 1 < n && line[i + 1] == '/') {
            out[o++] = ' ';
            break;
        }
        if (line[i] == '"' || line[i] == '\'') {
            lct_copy_literal(line, n, out, cap, &i, &o);
            continue;
        }
        out[o++] = line[i++];
    }
    out[o] = '\0';
}

int lct_split_ws(const char *s, char out[][RS_PATH], int max, int *n)
{
    *n = 0;
    while (*s) {
        while (*s && isspace((unsigned char)*s))
            s++;
        if (!*s)
            break;
        const char *e = s;
        while (*e && !isspace((unsigned char)*e))
            e++;
        size_t len = (size_t)(e - s);
        if (*n >= max || len >= RS_PATH)
            return die("z23-lint: derived buffer overflow\n", "");
        memcpy(out[*n], s, len);
        out[*n][len] = '\0';
        (*n)++;
        s = e;
    }
    return 0;
}

int lct_slurp_nl(const char *path, char *buf, size_t cap, size_t *out_n)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return die("z23-lint: cannot open %s\n", path);
    size_t n = fread(buf, 1, cap - 1, f);
    int rc = 0;
    if (ferror(f))
        rc = die("z23-lint: cannot read %s\n", path);
    else if (!feof(f))
        rc = die("z23-lint: manifest too large: %s\n", path);
    fclose(f);
    if (rc)
        return rc;
    if (n > 0 && buf[n - 1] != '\n')
        buf[n++] = '\n';
    buf[n] = '\0';
    *out_n = n;
    return 0;
}

int lct_slurp_quiet(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "r");
    size_t n = f ? fread(buf, 1, cap - 1, f) : 0;
    if (f)
        fclose(f);
    buf[n] = '\0';
    return f ? 0 : -1;
}

int lct_copy_viol_indented(FILE *from, FILE *to)
{
    if (fseek(from, 0, SEEK_SET) != 0)
        return die("z23-lint: fseek failed\n", "");
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, from)) >= 0) {
        if (fputs("  ", to) < 0
            || fwrite(line, 1, (size_t)n, to) != (size_t)n) {
            free(line);
            return die("z23-lint: write failed\n", "");
        }
    }
    int err = ferror(from);
    free(line);
    return err ? die("z23-lint: read failed\n", "") : 0;
}

int lct_allowance_parse(const char *s, long *v)
{
    const char *p = s;
    while (*p && isspace((unsigned char)*p))
        p++;
    const char *start = p;
    if (*p == '+' || *p == '-')
        p++;
    if (!isdigit((unsigned char)*p))
        return 1;
    errno = 0;
    char *end = NULL;
    *v = strtol(start, &end, 10);
    if (errno == ERANGE || !end)
        return 1;
    while (*end && isspace((unsigned char)*end))
        end++;
    return *end != '\0';
}

int lct_glob_star(const char *s, const char *p)
{
    if (*p == '\0')
        return *s == '\0';
    if (*p == '*') {
        while (*p == '*')
            p++;
        if (*p == '\0')
            return 1;
        for (; *s; s++) {
            if (lct_glob_star(s, p))
                return 1;
        }
        return lct_glob_star(s, p);
    }
    if (*s != '\0' && *s == *p)
        return lct_glob_star(s + 1, p + 1);
    return 0;
}

int lct_apply_env(const char *const *assigns)
{
    for (; *assigns; assigns++) {
        char buf[4096];
        if (ovf(snprintf(buf, sizeof buf, "%s", *assigns), sizeof buf))
            return 2;
        char *eq = strchr(buf, '=');
        if (!eq)
            return die("z23-lint: setenv failed\n", "");
        *eq = '\0';
        if (lct_env_set(buf, eq + 1, 1) != 0)
            return die("z23-lint: setenv failed\n", "");
    }
    return 0;
}

int lct_read_line_checked(FILE *f, const char *path, char *line, size_t cap,
                          int *eof)
{
    size_t n;
    if (!fgets(line, (int)cap, f)) {
        *eof = 1;
        return 0;
    }
    *eof = 0;
    n = strlen(line);
    if (n + 1 >= cap && (n == 0 || line[n - 1] != '\n'))
        return die("z23-lint: source line too long: %s\n", path);
    if (n && line[n - 1] == '\n')
        line[--n] = '\0';
    return 0;
}

int lct_appendf_ovf(char *out, size_t cap, size_t *used, const char *fmt, ...)
{
    if (*used >= cap)
        return 2;
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(out + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (ovf(k, cap - *used))
        return 2;
    *used += (size_t)k;
    return 0;
}
