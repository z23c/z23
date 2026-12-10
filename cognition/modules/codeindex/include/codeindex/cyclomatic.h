/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: shared C23 cyclomatic-complexity scanner (McCabe M) used by both
 * z23-lint's check-cyclomatic-complexity gate and z23 code guide.
 */
#ifndef CODEINDEX_CYCLOMATIC_H
#define CODEINDEX_CYCLOMATIC_H

#include <stddef.h>

enum {
    CI_CYC_NAME_MAX = 96,
    CI_CYC_MAX = 15,
    CI_CYC_WARN_MIN = 12
};

typedef int (*ci_cyclomatic_fn)(const char *path, const char *name,
                                int line, int m, void *ctx);

struct ci_cyclomatic_scanner;

struct ci_cyclomatic_scanner *ci_cyclomatic_scanner_new(
    const char *path, ci_cyclomatic_fn on_func, void *ctx,
    char *err, size_t err_cap);
int ci_cyclomatic_scanner_feed_line(struct ci_cyclomatic_scanner *s,
                                    const char *line, size_t len, int lineno);
int ci_cyclomatic_scanner_finish(struct ci_cyclomatic_scanner *s);
void ci_cyclomatic_scanner_free(struct ci_cyclomatic_scanner *s);

/* Scan an in-memory NUL-terminated source string. Returns 0 on success,
 * callback's non-zero code if stopped early, or 2 on structural/limit error
 * (writing a diagnostic into err when provided). */
int ci_cyclomatic_scan_text(const char *text, const char *path,
                            ci_cyclomatic_fn on_func, void *ctx,
                            char *err, size_t err_cap);

#endif
