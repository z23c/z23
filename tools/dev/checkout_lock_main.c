/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Host tool Make recipes exec. Its recipe is not itself wrapped
 *          in the checkout lock. Arguments match the retired shell tool:
 *          checkout-lock {foreground|watcher} LOCK_FILE -- CMD... */

#include "checkout_lock.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if defined(_WIN32)
#include "base/safe_alloc.h"
#include "platform/windows_path.h"
#endif

static int cl_main(int argc, char **argv)
{
    int cmd;
    if (argc < 4)
        return zcl_checkout_lock_run(NULL, NULL, NULL, STDERR_FILENO);
    cmd = 3;
    if (strcmp(argv[cmd], "--") == 0)
        cmd++;
    if (cmd >= argc)
        return zcl_checkout_lock_run(argv[1], argv[2], NULL, STDERR_FILENO);
    return zcl_checkout_lock_run(argv[1], argv[2],
                                 (const char *const *)(argv + cmd),
                                 STDERR_FILENO);
}

#if defined(_WIN32)
/* The narrow CRT argv uses the system code page. Keep paths and command
 * arguments lossless by taking the native UTF-16 argv at the entry point. */
static char *cl_utf8_arg(const wchar_t *arg)
{
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, arg, -1,
                                NULL, 0, NULL, NULL);
    char *utf8 = n > 0 ? zcl_malloc((size_t)n, "checkout-lock-argument") : NULL;
    if (platform_windows_copy_utf8(arg, utf8, (size_t)n))
        return utf8;
    free(utf8);
    return NULL;
}

int wmain(int argc, wchar_t **wide)
{
    char **argv = zcl_calloc((size_t)argc + 1, sizeof(*argv), "checkout-lock-argv");
    int count = 0;
    if (argv) {
        while (count < argc) {
            argv[count] = cl_utf8_arg(wide[count]);
            if (!argv[count])
                break;
            count++;
        }
    }
    int rc = 2;
    if (argv && count == argc)
        rc = cl_main(argc, argv);
    else
        fputs("checkout-lock: could not decode command arguments\n", stderr);
    while (count > 0)
        free(argv[--count]);
    free(argv);
    return rc;
}
#else
int main(int argc, char **argv)
{
    return cl_main(argc, argv);
}
#endif
