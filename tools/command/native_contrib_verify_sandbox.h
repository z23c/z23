/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed patch gate and hermetic sandbox profile builder.
 * No store of its own: callers own the diff bytes and the plan buffer.
 * The gate never executes a diff. The plan is text only, never spawned. */
#ifndef ZCL_NATIVE_CONTRIB_VERIFY_SANDBOX_H
#define ZCL_NATIVE_CONTRIB_VERIFY_SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zcl_patch_gate_code {
    ZCL_PATCH_GATE_OK = 0,
    ZCL_PATCH_GATE_ERR_BAD_ARG,
    ZCL_PATCH_GATE_DENY_SIZE,             /* >65536, empty, or embedded NUL */
    ZCL_PATCH_GATE_DENY_BINARY,           /* GIT binary patch / Binary files */
    ZCL_PATCH_GATE_DENY_SYMLINK,          /* mode 120000 */
    ZCL_PATCH_GATE_DENY_TOO_MANY_FILES,   /* more than 4 distinct paths */
    ZCL_PATCH_GATE_DENY_SEALED_CORE,      /* core/... */
    ZCL_PATCH_GATE_DENY_CUSTODY_ROOM,     /* contexts/wallet/... */
    ZCL_PATCH_GATE_DENY_BUILD_OR_SCRIPT,  /* build, script, or not .c/.h */
    ZCL_PATCH_GATE_DENY_UNOWNED_PATH,     /* not owned, or path_ok failed */
    ZCL_PATCH_GATE_DENY_EXEC_ESCAPE       /* added-line preprocessor or exec */
};

struct zcl_patch_gate_report {
    enum zcl_patch_gate_code code;
    size_t files_touched;
    size_t added_lines;
    size_t offending_line; /* 1-based diff line, or 0 */
    char reason[96];       /* pure ASCII */
};

enum zcl_sandbox_os {
    ZCL_SANDBOX_OS_LINUX = 1,
    ZCL_SANDBOX_OS_MACOS = 2,
    ZCL_SANDBOX_OS_WIN32 = 3
};

/* repo and scratch are absolute or relative caller paths. They must be
 * non-empty, distinct, free of controls and of a ".." segment. test_group
 * is [A-Za-z0-9_]{1,64}. wall 0 selects 45, then the value is clamped to
 * 5..120. mem 0 selects 512 (1024 on Win32), then clamped to 128..2048. */
struct zcl_sandbox_spec {
    enum zcl_sandbox_os os;
    const char *repo_ro_dir;
    const char *scratch_rw_dir;
    const char *test_group;
    uint32_t wall_timeout_s;
    uint32_t mem_limit_mb;
};

struct zcl_sandbox_plan {
    bool network_denied;
    bool home_isolated;
    uint32_t wall_timeout_s;
    uint32_t mem_limit_mb;
    char profile_text[2048];
};

/* True iff out->code == ZCL_PATCH_GATE_OK. Diff bytes need not be
 * NUL-terminated. Every touched path must byte-match owned_paths and end
 * in .c or .h. /dev/null marks a create or delete; it is not a path. */
bool zcl_contrib_patch_gate_check(const char *diff_bytes, size_t diff_len,
                                  const char *const *owned_paths,
                                  size_t owned_count,
                                  struct zcl_patch_gate_report *out);

/* Fail-closed. Rejects quotes, newlines, parens, controls and ".." in
 * either directory, and any test_group outside the strict charset, so the
 * profile cannot carry a shell, argv or SBPL injection. On success the
 * profile is pure ASCII and both isolation flags are true. */
bool zcl_contrib_sandbox_build_plan(const struct zcl_sandbox_spec *spec,
                                    struct zcl_sandbox_plan *out,
                                    char *err, size_t err_cap);

#endif
