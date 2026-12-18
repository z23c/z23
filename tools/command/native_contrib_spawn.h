/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded no-shell spawn for volunteer driver probes. */
#ifndef ZCL_NATIVE_CONTRIB_SPAWN_H
#define ZCL_NATIVE_CONTRIB_SPAWN_H

#include <stdbool.h>
#include <stddef.h>

enum { ZCL_CONTRIB_CAPTURE_CAP = 4096, ZCL_CONTRIB_PROBE_TIMEOUT_MS = 1500 };

/* stdout and stderr are capped and always NUL-terminated. timed_out is set
 * when the wall clock passes the deadline and the process group is killed. */
struct zcl_contrib_capture {
    char out_buf[ZCL_CONTRIB_CAPTURE_CAP];
    char err_buf[ZCL_CONTRIB_CAPTURE_CAP];
    size_t out_len;
    size_t err_len;
    int exit_code;
    int elapsed_ms;
    bool timed_out;
    bool spawned;
};

/* argv and envp are NULL-terminated. envp NULL installs a minimal scrubbed
 * environment. timeout_ms <= 0 selects 1500 ms. Returns 0 after a spawn,
 * including a timeout kill, and -1 when the child never started. The Windows
 * build is a clean stub that returns -1. */
int zcl_contrib_spawn_capture(const char *bin, char *const argv[],
                              char *const envp[], int timeout_ms,
                              struct zcl_contrib_capture *cap);

#endif
