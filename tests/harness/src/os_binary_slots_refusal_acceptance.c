/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Verify Windows binary-slot mutation refuses before filesystem I/O. */
#if defined(_WIN32)

#include "platform/os_binary_slots.h"

#include <stdio.h>
#include <string.h>
#include <windows.h>

static int slots_directory_exists(const char *slots)
{
    if (GetFileAttributesA(slots) != INVALID_FILE_ATTRIBUTES)
        return 1;
    return 0;
}

static int slots_ensure_refused(const char *slots)
{
    char error[OS_BINARY_SLOTS_ERROR_MAX];
    if (os_binary_slots_ensure_directory(slots, error, sizeof(error)) ||
        strstr(error, "disabled on Windows") == NULL)
        return 1;
    return 0;
}

static int slots_launch_refused(const char *slots)
{
    struct os_binary_slots_launch launch;
    if (os_binary_slots_prepare_launch(slots, "untrusted.exe", 3,
                                       &launch) ||
        launch.executable_fd != -1 || launch.streak_written ||
        strstr(launch.error, "disabled on Windows") == NULL)
        return 1;
    os_binary_slots_close_launch(&launch);
    return 0;
}

static int slots_streak_files_refused(void)
{
    char error[OS_BINARY_SLOTS_ERROR_MAX];
    if (os_binary_slots_reset_streak_file("must-not-exist", error,
                                          sizeof(error)) ||
        os_binary_slots_increment_streak_file("must-not-exist", error,
                                              sizeof(error)))
        return 1;
    return 0;
}

static int slots_threshold_refused(void)
{
    uint32_t threshold = 0;
    if (!os_binary_slots_parse_threshold("3", &threshold) || threshold != 3 ||
        os_binary_slots_parse_threshold("0", &threshold))
        return 1;
    return 0;
}

int main(void)
{
    char slots[256];
    (void)snprintf(slots, sizeof(slots),
                   "build/os-binary-slots-refusal-%lu",
                   (unsigned long)GetCurrentProcessId());
    if (slots_directory_exists(slots))
        return 1;
    if (slots_ensure_refused(slots))
        return 2;
    if (slots_directory_exists(slots))
        return 3;
    if (slots_launch_refused(slots))
        return 4;
    if (slots_streak_files_refused())
        return 5;
    if (slots_directory_exists(slots))
        return 6;
    if (slots_threshold_refused())
        return 7;
    puts("os_binary_slots_refusal_acceptance: PASS");
    return 0;
}

#else
typedef int os_binary_slots_windows_acceptance_not_built;
#endif
