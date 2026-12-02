/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Headless proof that Windows bundle export and retention mutate nothing. */
#if defined(_WIN32)

#include "config/bundle_exporter.h"
#include "kernel/service_kernel.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <stdio.h>
#include <windows.h>

static bool sibling_start(void *ctx)
{
    *(bool *)ctx = true;
    return true;
}

static void sibling_stop(void *ctx)
{
    *(bool *)ctx = false;
}

int main(void)
{
    wchar_t temp[MAX_PATH], candidate[MAX_PATH];
    char utf8[MAX_PATH * 3];
    if (!GetTempPathW(MAX_PATH, temp) ||
        swprintf(candidate, MAX_PATH, L"%lsz23-bundle-refusal-%lu", temp,
                 (unsigned long)GetCurrentProcessId()) <= 0 ||
        !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, candidate, -1,
                             utf8, sizeof(utf8), NULL, NULL))
        return 1;
    if (GetFileAttributesW(candidate) != INVALID_FILE_ATTRIBUTES)
        return 2;
    if (bundle_exporter_start((sqlite3 *)(uintptr_t)1, utf8))
        return 3;
#ifdef ZCL_TESTING
    bundle_exporter_set_rotate_skip_validate_for_test(true);
    bundle_exporter_rotate_for_test(utf8, 0, utf8);
    bundle_exporter_set_rotate_skip_validate_for_test(false);
#endif
    struct zcl_service_kernel kernel;
    bool running = false;
    const struct zcl_service_spec sibling = {
        .name = "sibling", .start = sibling_start, .stop = sibling_stop,
        .ctx = &running,
    };
    zcl_service_kernel_init(&kernel);
    if (!bundle_exporter_register_service(&kernel, utf8) ||
        !zcl_service_kernel_register(&kernel, &sibling) ||
        !zcl_service_kernel_start_all(&kernel) || !running)
        return 5;
    const struct zcl_service_entry *exporter =
        zcl_service_kernel_find(&kernel, "bundle_exporter");
    if (!exporter || exporter->state != ZCL_SERVICE_FAILED)
        return 6;
    zcl_service_kernel_stop_all(&kernel);
    if (running)
        return 7;
    bundle_exporter_stop();
    if (GetFileAttributesW(candidate) != INVALID_FILE_ATTRIBUTES)
        return 4;
    puts("bundle_exporter_refusal_acceptance: PASS");
    return 0;
}

#else
typedef int bundle_exporter_windows_refusal_not_built;
#endif
