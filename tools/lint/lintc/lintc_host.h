/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Host family and native machine for lint gate selection. */
#ifndef ZCL_LINTC_HOST_H
#define ZCL_LINTC_HOST_H

#include <string.h>

#if defined(_WIN32) && !defined(__CYGWIN__)
#include <windows.h>

typedef struct {
    const char *sysname;
    const char *machine;
} lint_host_info;

static inline int lint_host_read(lint_host_info *host)
{
    SYSTEM_INFO info;
    GetNativeSystemInfo(&info);
    /* The compile-cache gates distinguish a native MinGW process from
     * the MSYS shell which launched it. Keep their existing distinction. */
#if defined(__MINGW32__)
    host->sysname = "MINGW";
#else
    host->sysname = "Windows";
#endif
    switch (info.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64: host->machine = "x86_64"; break;
    case PROCESSOR_ARCHITECTURE_ARM64: host->machine = "aarch64"; break;
    case PROCESSOR_ARCHITECTURE_INTEL: host->machine = "i686"; break;
    case PROCESSOR_ARCHITECTURE_ARM: host->machine = "arm"; break;
    default: host->machine = "unknown"; break;
    }
    return 0;
}
#else
#include <sys/utsname.h>
typedef struct utsname lint_host_info;

static inline int lint_host_read(lint_host_info *host)
{
    return uname(host);
}
#endif

static inline int lint_host_windows(const lint_host_info *host)
{
    return !strncmp(host->sysname, "MINGW", 5) ||
           !strncmp(host->sysname, "MSYS", 4) ||
           !strncmp(host->sysname, "CYGWIN", 6) ||
           !strcmp(host->sysname, "Windows");
}

#endif
