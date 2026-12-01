/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: read lines of compiler output, for the lab and the hotswap probe:
 * parse a diagnostic ("file:line[:col]: severity: message" as GCC and clang
 * print it: fatal error, error, warning, note; or GNU ld's "file:line:
 * (.text+0xN): undefined reference to `symbol'", whose location carries a
 * section offset where a column would be), scan a text for them, give the
 * text of the line one names in what was compiled, and rename the path a
 * compiler gave a copy back to the file it stands in for. The lab keeps the
 * location and the words; the probe, which compiles a copy under
 * build/hotswap-fast/, keeps the file and the line too. */
#ifndef Z23_COMMAND_COMPILER_DIAG_H
#define Z23_COMMAND_COMPILER_DIAG_H

#include <stdbool.h>
#include <stddef.h>

enum {
    COMPILER_DIAG_LINE = 512,  /* the most of a line that is read */
    COMPILER_DIAG_MESSAGE = 200,
};

struct compiler_diag {
    char file[COMPILER_DIAG_LINE]; /* the head of a longer name */
    int line;                      /* 0 when the compiler gave none */
    int col;                       /* 0 when the compiler gave none */
    char severity[8];              /* error, warning or note */
    char message[COMPILER_DIAG_MESSAGE + 1];
};

/* True when the first `len` bytes of `line` carry one diagnostic, written to
 * `out`; false for every other line, which `out` leaves untouched. A path
 * may contain colons: the location is the first ":line[:col]:" whose end is
 * followed by a severity. */
bool compiler_diag_line(const char *line, size_t len,
                        struct compiler_diag *out);

/* Offers every diagnostic in `text`, in order, to sink(ctx, diagnostic) and
 * stops when the sink returns false. Returns the number offered; the bound
 * is the sink's. */
size_t compiler_diag_scan(const char *text,
                          bool (*sink)(void *ctx,
                                       const struct compiler_diag *diagnostic),
                          void *ctx);

/* The text of the 1-based `line` of what was compiled, without its newline,
 * copied to `out` (NUL-terminated) when it can be given whole: an unempty
 * line of fewer than COMPILER_DIAG_LINE bytes holding no NUL and valid
 * UTF-8. Returns its length, else 0 (no such line, or one too long to give
 * whole: a cut line would mislead as text to find again). */
size_t compiler_diag_line_text(const char *text, size_t len, size_t line,
                               char out[COMPILER_DIAG_LINE]);

/* Rewrites `out` in place: every path token naming `copy` (a non-empty
 * relative path; the compiler spells it absolute, ./-relative or bare as it
 * resolved it) is renamed `name`, prefix and all, so the text reads as if
 * the compiler had been given `name`. A token starts at a line start, a
 * space or a quote, and the copy's directory must start a component of it
 * (a name merely ending in the same bytes, like xbuild/..., is some other
 * file). A token `name` would lengthen keeps its old name. */
void compiler_diag_rename(char *out, const char *copy, const char *name);

#endif
