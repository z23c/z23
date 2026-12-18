/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: small text helpers shared by lint gates, so each gate does not
 * carry its own copy.
 */
#ifndef LINTC_TEXT_H
#define LINTC_TEXT_H

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include "lintc.h"

/* Bounded byte search. Neither span needs a terminator and an empty
 * needle matches even an empty span. Only probe complete candidates. */
static inline bool lct_bytes_contains(const void *data, size_t len,
                                      const void *needle, size_t n)
{
    if (!n)
        return true;
    const unsigned char *p = data, *key = needle;
    while (len >= n) {
        const unsigned char *hit = memchr(p, key[0], len - n + 1);
        if (!hit)
            return false;
        if (memcmp(hit, key, n) == 0)
            return true;
        len -= (size_t)(hit - p) + 1;
        p = hit + 1;
    }
    return false;
}

/* Append the formatted text to buf[0..cap) at *used, the length of the text
 * already there. Returns 0 and moves *used past the new text; 2 when it does
 * not fit or cannot be formatted — the buffer stays NUL-terminated inside
 * cap and *used is unchanged, so a caller that keeps going never underflows
 * cap - *used. *used above cap is refused without touching buf. */
int lct_appendf(char *buf, size_t cap, size_t *used, const char *fmt, ...);

/* 1 and *out when s is one whole base-10 number inside [lo, hi]; else 0 and
 * *out untouched (s NULL or empty, trailing text, or an out-of-range value). */
int lct_parse_int(const char *s, int lo, int hi, int *out);

/* Parse the same values as lct_env_int, including a missing value. */
int lct_int_or(const char *text, int fallback);

/* The whole number the environment variable name holds, or fallback when it
 * is unset, empty or not a number that fits an int. */
int lct_env_int(const char *name, int fallback);

/* True when s is one or more ASCII digits and nothing else. */
bool lct_is_digits(const char *s);

/* True when line, ignoring trailing whitespace, ends with ')'. */
bool lct_ends_with_paren(const char *line);

/* Read one line from rfd into buf, dropping the newline and NUL-terminating.
 * Retries EINTR. Returns 0 for a non-empty line; -1 for end of input or an
 * empty line (callers that only test < 0 or != 0 need no change); -2 for a
 * non-EINTR read error; -3 when the line does not fit in cap-1 bytes (the
 * buffer is then empty, never a truncated line). */
int lct_read_line_fd(int rfd, char *buf, size_t cap);

/* Resolve the scratch base without creating it. TMPDIR takes precedence
 * over the legacy HOME state directory. Returns 0 on success or 2 on error. */
int lct_scratch_base(char *out, size_t cap);

/* Create a fresh "<leaf>.XXXXXX" directory under the scratch base.
 * Returns 0 on success or 2 on error. */
int lct_scratch_dir(char *out, size_t cap, const char *leaf);


/* True when path can be opened for reading. */
int lct_readable(const char *path);

/* True when some line of the file at path contains needle (plain substring,
 * no regex). Lines are read through a 16384-byte buffer (the larger of the
 * two buffer sizes the ported gates used before this was shared); a longer
 * line is seen as consecutive chunks. An unreadable file is 0. */
int lct_file_has(const char *path, const char *needle);

/* Copy file src to dst via an 8 KiB stack buffer; returns 0 or 2 via die(). */
int lct_copy_file(const char *src, const char *dst);

/* Advance past leading whitespace and trim trailing whitespace in place,
 * returning the trimmed slice inside s. */
char *lct_trim_span(char *s);

/* Trim leading and trailing ASCII whitespace in place, shifting text to s[0]. */
void lct_trim_inplace(char *s);

/* Strip trailing LF or CRLF from line of length n. */
void lct_strip_eol(char *line, ssize_t n);

/* Nonzero when line ends with a backslash continuation (ignoring trailing
 * whitespace and EOL). */
int lct_continued(const char *line);

/* Run fn() with stdout and stderr redirected to a temporary file, writing its
 * return value to *code. Returns 0 on success or 2 on redirection failure. */
int lct_quiet_run(int (*fn)(void), int *code);

/* Silence both streams. Return -1 for a redirect failure so it can never
 * satisfy a negative control expecting a gate's diagnostic exit of 2. */
int lct_hush(int (*fn)(void));

/* Strip C // and block comments from line into out[0..cap) while preserving
 * "..." and '...' string/char literals verbatim. *in_block persists across
 * lines of one file; reset to 0 per file. */
void lct_strip_comments_keep_literals(int *in_block, const char *line,
                                      char *out, size_t cap);

/* Split whitespace-delimited tokens from s into out[0..*n) (each < RS_PATH).
 * Returns 0 on success or 2 on overflow via die(). */
int lct_split_ws(const char *s, char out[][RS_PATH], int max, int *n);

/* Read path whole into buf[0..cap) with a trailing newline appended if missing.
 * Returns 0 on success or 2 via die() on open/read/size error. */
int lct_slurp_nl(const char *path, char *buf, size_t cap, size_t *out_n);

/* Quietly read up to cap-1 bytes of path into buf, NUL-terminating; returns 0
 * on open success or -1 if path could not be opened. */
int lct_slurp_quiet(const char *path, char *buf, size_t cap);

/* Replay lines from a temporary stream to `to`, indenting each line by two
 * spaces. Returns 0 or 2 via die(). */
int lct_copy_viol_indented(FILE *from, FILE *to);

/* Parse a bash `[` integer operand: optional surrounding whitespace, optional
 * sign, then decimal digits only. Returns 0 on success, 1 when invalid. */
int lct_allowance_parse(const char *s, long *v);

/* Simple '*' wildcard glob match over ASCII strings. */
int lct_glob_star(const char *s, const char *p);

/* Apply NULL-terminated "NAME=VALUE" environment assignments via setenv().
 * Returns 0 or 2 via die(). */
int lct_apply_env(const char *const *assigns);

/* Read one line from f into line[0..cap), stripping trailing newline; sets
 * *eof on EOF and returns 2 via die() if a line exceeds cap-1 bytes. */
int lct_read_line_checked(FILE *f, const char *path, char *line, size_t cap,
                          int *eof);

/* Like lct_appendf, but reports overflow through ovf() (die() -> 2). */
int lct_appendf_ovf(char *out, size_t cap, size_t *used, const char *fmt, ...);

#endif
