/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Build a default-deny Seatbelt profile for one confined PTY worker. */

#include "platform/os_sandbox.h"

#include <stdio.h>
#include <string.h>

static bool seatbelt_canonical_path(const char *path)
{
    if (!path || path[0] != '/' || !path[1] || strlen(path) >= 1024)
        return false;
    const char *leaf = strrchr(path, '/') + 1;
    return *leaf && strcmp(leaf, ".") && strcmp(leaf, "..") &&
           !strstr(path, "//") && !strstr(path, "/./") && !strstr(path, "/../");
}

static bool seatbelt_quote_path(const char *path, char out[2048])
{
    if (!seatbelt_canonical_path(path))
        return false;
    size_t at = 0;
    for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
        if (*p < 0x20 || *p >= 0x7f)
            return false;
        if (*p == '"' || *p == '\\')
            out[at++] = '\\';
        out[at++] = (char)*p;
    }
    out[at] = '\0';
    return true;
}

static bool seatbelt_slave_valid(const char *slave)
{
    static const char prefix[] = "/dev/ttys";
    if (!slave || strncmp(slave, prefix, sizeof(prefix) - 1))
        return false;
    const char *suffix = slave + sizeof(prefix) - 1;
    size_t size = strspn(suffix, "0123456789abcdefghijklmnopqrstuvwxyz");
    return size > 0 && size <= 16 && suffix[size] == '\0';
}

bool os_sandbox_terminal_seatbelt_profile(
    char *out, size_t cap, const char *workdir, const char *binary,
    const char *slave)
{
    if (!out || cap == 0)
        return false;
    out[0] = '\0';
    char work[2048], executable[2048];
    if (!seatbelt_quote_path(workdir, work) ||
        !seatbelt_quote_path(binary, executable) || !seatbelt_slave_valid(slave))
        return false;
    int written = snprintf(out, cap,
        "(version 1)(deny default)(deny network*)(deny process-fork)"
        "(allow process-info* (target self))(allow signal (target self))"
        "(allow sysctl-read)"
        "(allow file-read* file-write* (subpath \"%s\"))"
        "(allow file-read* file-map-executable process-exec (literal \"%s\"))"
        "(allow file-read* file-map-executable"
        " (subpath \"/usr/lib\") (subpath \"/System/Library\"))"
        "(allow file-read* (subpath \"/usr/share/terminfo\")"
        " (literal \"/dev/null\"))"
        "(allow file-read* file-write-data file-ioctl"
        " (literal \"/dev/ptmx\") (literal \"%s\"))"
        "(deny file-read* file-write* file-map-executable process-exec"
        " (regex #\"(^|/)[.]ssh(/|$)\" #\"(^|/)[.]z23(/|$)\"))",
        work, executable, slave);
    if (written < 0 || (size_t)written >= cap) {
        out[0] = '\0';
        return false;
    }
    return true;
}
