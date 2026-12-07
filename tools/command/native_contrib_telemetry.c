/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: owner-only volunteer telemetry spool, status file, and pause sentinel. */
#include "command/native_contrib_telemetry_priv.h"

#include "platform/private_file.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <string.h>

bool ctel_fail(const char *msg)
{
    LOG_WARN("contrib.telemetry", "%s", msg ? msg : "refused");
    return false;
}

void ctel_copy(char *dst, size_t cap, const char *src)
{
    size_t i;
    if (!dst || cap == 0)
        return;
    if (!src)
        src = "";
    for (i = 0; src[i] && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
    }
    dst[i] = '\0';
}

bool ctel_odd_path(const char *path)
{
    struct platform_private_file file;
    enum platform_observation_result result;
    if (!path || platform_private_path_absent(path))
        return false;
    platform_private_file_init(&file);
    result = platform_private_file_observe(path, &file);
    if (result == PLATFORM_OBSERVATION_OK)
        platform_private_file_close(&file);
    return result != PLATFORM_OBSERVATION_OK;
}

static bool ctel_leaf(const char *path, char *leaf, size_t cap)
{
    const char *s = path;
    const char *slash = NULL;
    size_t n;
    if (!path || !leaf || cap < 2)
        return false;
    for (; *s; s++)
        if (*s == '/' || *s == '\\')
            slash = s;
    s = slash ? slash + 1 : path;
    n = strlen(s);
    if (n == 0 || n >= cap || n >= 240)
        return false;
    memcpy(leaf, s, n + 1);
    return true;
}

bool ctel_atomic(const char *path, const char *bytes, size_t n)
{
    char resolved[CTEL_PATH], parent[CTEL_PATH], leaf[256], tmp[256];
    struct platform_private_staging staging;
    int wrote;
    bool ok;
    if (!path || !bytes || n == 0 || ctel_odd_path(path))
        return ctel_fail("atomic write refused");
    if (!platform_private_destination_resolve(path, resolved, sizeof resolved,
                                              parent, sizeof parent))
        return ctel_fail("atomic resolve refused");
    if (ctel_odd_path(resolved) || !ctel_leaf(resolved, leaf, sizeof leaf))
        return ctel_fail("atomic leaf refused");
    wrote = snprintf(tmp, sizeof tmp, "%s.tmp", leaf);
    if (wrote < 0 || (size_t)wrote >= sizeof tmp)
        return ctel_fail("atomic tmp leaf refused");
    platform_private_staging_init(&staging);
    if (!platform_private_staging_create(&staging, parent, tmp))
        return ctel_fail("atomic staging refused");
    ok = platform_private_file_write_at(&staging.file, bytes, n, 0) &&
         platform_private_file_truncate(&staging.file, n) &&
         platform_private_staging_replace(&staging, leaf);
    if (!ok) {
        (void)platform_private_staging_retire(&staging);
        platform_private_staging_close(&staging);
        return ctel_fail("atomic replace refused");
    }
    platform_private_staging_close(&staging);
    return true;
}

static bool ctel_rotate(struct platform_private_file *file, const char *resolved)
{
    char rotated[CTEL_PATH];
    int n = snprintf(rotated, sizeof rotated, "%s.1", resolved);
    if (n < 0 || (size_t)n >= sizeof rotated || ctel_odd_path(rotated))
        return false;
    return platform_private_file_replace(file, resolved, rotated);
}

static bool ctel_open_append(const char *resolved, struct platform_private_file *file,
                             uint64_t *size_out)
{
    uint64_t size = 0;
    platform_private_file_init(file);
    if (!platform_private_file_open_locked_create(resolved, file))
        return false;
    if (!platform_private_file_validate_owner_private(file) ||
        !platform_private_file_size(file, &size)) {
        platform_private_file_close(file);
        return false;
    }
    if (size < (uint64_t)ZCL_CTEL_ROTATE_BYTES) {
        *size_out = size;
        return true;
    }
    if (!ctel_rotate(file, resolved)) {
        platform_private_file_close(file);
        return false;
    }
    platform_private_file_init(file);
    if (!platform_private_file_create_locked(resolved, file) ||
        !platform_private_file_validate_owner_private(file)) {
        platform_private_file_close(file);
        return false;
    }
    *size_out = 0;
    return true;
}

bool zcl_contrib_telemetry_append(const char *jsonl_path,
                                  const struct zcl_contrib_telemetry_event *ev)
{
    char resolved[CTEL_PATH], parent[CTEL_PATH], line[CTEL_LINE];
    struct platform_private_file file;
    uint64_t size = 0;
    size_t n;
    if (!jsonl_path || !ev || ctel_odd_path(jsonl_path))
        return ctel_fail("append refused");
    n = ctel_format_event(ev, line, sizeof line);
    if (n == 0 || n + 1 >= sizeof line)
        return ctel_fail("append line refused");
    line[n++] = '\n';
    if (!platform_private_destination_resolve(jsonl_path, resolved, sizeof resolved,
                                              parent, sizeof parent) ||
        ctel_odd_path(resolved) || !ctel_open_append(resolved, &file, &size))
        return ctel_fail("append open refused");
    if (size > UINT64_MAX - n ||
        !platform_private_file_write_at(&file, line, n, size)) {
        (void)platform_private_file_truncate(&file, size);
        platform_private_file_close(&file);
        return ctel_fail("append write refused");
    }
    if (!platform_private_file_flush(&file)) {
        platform_private_file_close(&file);
        return ctel_fail("append flush refused");
    }
    platform_private_file_close(&file);
    if (!platform_private_parent_flush(parent))
        LOG_WARN("contrib.telemetry", "append parent flush incomplete");
    return true;
}

bool zcl_contrib_telemetry_write_status(const char *status_path,
                                        const struct zcl_contrib_live_status *st)
{
    char line[CTEL_LINE];
    size_t n = ctel_format_status(st, line, sizeof line);
    if (n == 0 || n + 1 >= sizeof line)
        return ctel_fail("status line refused");
    line[n++] = '\n';
    return ctel_atomic(status_path, line, n);
}

static void chomp(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
        s[--n] = '\0';
}

static bool ctel_read_small(const char *path, char *buf, size_t cap)
{
    struct platform_private_file file;
    uint64_t size = 0;
    bool ok;
    if (cap < 2)
        return false;
    platform_private_file_init(&file);
    if (platform_private_file_observe(path, &file) != PLATFORM_OBSERVATION_OK)
        return false;
    ok = platform_private_file_validate_owner_private(&file) &&
         platform_private_file_size(&file, &size) && size > 0 && size < cap &&
         platform_private_file_read_at(&file, buf, (size_t)size, 0);
    platform_private_file_close(&file);
    if (!ok || memchr(buf, '\0', (size_t)size) != NULL)
        return false;
    buf[size] = '\0';
    chomp(buf);
    return true;
}

bool zcl_contrib_pause_set(const char *pause_path, bool immediate, const char *reason)
{
    struct ctel_jf rows[3];
    char line[512];
    size_t n;
    rows[0] = (struct ctel_jf){"schema", JF_STR, "zcl.contrib_pause.v1", 0};
    rows[1] = (struct ctel_jf){"mode", JF_STR, immediate ? "immediate" : "drain", 0};
    rows[2] = (struct ctel_jf){"reason", JF_STR, reason ? reason : "", 0};
    n = ctel_jf_emit(rows, 3, line, sizeof line);
    if (n == 0 || n + 1 >= sizeof line)
        return ctel_fail("pause line refused");
    line[n++] = '\n';
    return ctel_atomic(pause_path, line, n);
}

bool zcl_contrib_pause_check(const char *pause_path, bool *immediate_out,
                             char *reason_out, size_t cap)
{
    char buf[512], why[64];
    bool immediate = false;
    if (immediate_out)
        *immediate_out = false;
    if (reason_out && cap > 0)
        reason_out[0] = '\0';
    if (!pause_path)
        return ctel_fail("pause check missing path");
    if (platform_private_path_absent(pause_path))
        return false;
    if (ctel_odd_path(pause_path))
        return ctel_fail("pause check refusing symlink");
    if (!ctel_read_small(pause_path, buf, sizeof buf))
        return ctel_fail("pause check read refused");
    if (!ctel_parse_pause(buf, &immediate, why, sizeof why))
        return ctel_fail("pause check parse refused");
    if (immediate_out)
        *immediate_out = immediate;
    if (reason_out && cap > 0)
        ctel_copy(reason_out, cap, why);
    return true;
}

bool zcl_contrib_pause_clear(const char *pause_path)
{
    if (!pause_path)
        return ctel_fail("pause clear missing path");
    if (platform_private_path_absent(pause_path))
        return true;
    if (ctel_odd_path(pause_path))
        return ctel_fail("pause clear refusing symlink");
    if (!platform_private_file_unlink_missing_ok(pause_path))
        return ctel_fail("pause clear unlink refused");
    return true;
}
