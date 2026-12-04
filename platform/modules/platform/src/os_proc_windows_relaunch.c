/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: launch the same Windows image with its original UTF-16 arguments. */
#include "platform/os_proc.h"

#if defined(_WIN32)
#include <stdio.h>
#include <wchar.h>
#include <windows.h>

uintptr_t os_proc_windows_start_self_original(void)
{
    wchar_t image[32768], line[32768];
    DWORD length = GetModuleFileNameW(NULL, image, 32768);
    const wchar_t *original = GetCommandLineW();
    size_t chars = original ? wcslen(original) : 0;
    if (!length || length >= 32768 || !chars || chars >= 32768) return 0;
    wmemcpy(line, original, chars + 1);
    STARTUPINFOW startup = { .cb = sizeof(startup) };
    PROCESS_INFORMATION child = {0};
    if (!CreateProcessW(image, line, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child)) {
        fprintf(stderr, "os_proc: Cannot start another copy of this program; check that the executable is available and allowed to run (win32=%lu).\n", (unsigned long)GetLastError());
        return 0;
    }
    CloseHandle(child.hThread);
    return (uintptr_t)child.hProcess;
}
#else
typedef int os_proc_windows_relaunch_nonempty_translation_unit;
#endif
