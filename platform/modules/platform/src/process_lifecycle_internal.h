/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Windows-only internal helpers shared by process_lifecycle.c and
 * confined_process.c — the one UTF-8 to UTF-16 conversion, the one
 * CommandLineToArgvW-exact command-line encoder, the one sorted explicit
 * environment block, and the one absolute-path test, so the hidden launch
 * and the confined launch can never quote an argument or pass an
 * environment differently. Also owns the shared launch attributes and Job
 * drain. Declares nothing on POSIX. */
#ifndef ZCL_PLATFORM_PROCESS_LIFECYCLE_INTERNAL_H
#define ZCL_PLATFORM_PROCESS_LIFECYCLE_INTERNAL_H

#if defined(_WIN32)
#include "platform/process_lifecycle.h"
#include <stdbool.h>
#include <wchar.h>

/* Include after windows.h. */
enum platform_process_windows_attributes_result {
    PLATFORM_PROCESS_ATTRIBUTES_READY,
    PLATFORM_PROCESS_ATTRIBUTES_HANDLES_FAILED,
    PLATFORM_PROCESS_ATTRIBUTES_JOB_FAILED,
    PLATFORM_PROCESS_ATTRIBUTES_APPCONTAINER_FAILED,
};

/* Keep both borrowed handle arrays and their handles valid and unchanged
 * until DeleteProcThreadAttributeList returns. On success the caller must
 * delete the list that way, then free it. */
enum platform_process_windows_attributes_result
platform_process_windows_attributes(LPPROC_THREAD_ATTRIBUTE_LIST *out,
                                    HANDLE *handles, size_t handle_count,
                                    HANDLE *job);

/* Construction only. Requires a parent package SID with zero capabilities.
 * Keep the stdio and job handle storage, handles, security structure and
 * SID valid and unchanged until DeleteProcThreadAttributeList returns.
 * Same list ownership as above. */
enum platform_process_windows_attributes_result
platform_process_windows_appcontainer_attributes(
    LPPROC_THREAD_ATTRIBUTE_LIST *out, HANDLE *stdio_handle, HANDLE *job,
    SECURITY_CAPABILITIES *security);

bool platform_process_windows_drain_job(
    HANDLE job, DWORD exit_code, JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION *accounting);

wchar_t *platform_process_windows_utf16(const char *text);
wchar_t *platform_process_windows_environment(const char *const *env);
bool platform_process_windows_absolute(const wchar_t *path);
#endif

#endif
