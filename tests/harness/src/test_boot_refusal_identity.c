/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: proves a boot refusal report names the acting OS identity --
 * platform_current_identity() yields a Windows `sid:S-` or POSIX `uid:`
 * string, and the rendered BOOT_DATADIR_CREATE_FAILED report must carry the
 * datadir and that exact identity, so a refusal says WHO was refused.
 *
 * Rehomed from tools/tests/test_boot_refusal_identity.c; the probe body is
 * the original program verbatim. */
#include "test/test_core.h"

#include "config/boot_error.h"
#include "config/boot_mempool_limits.h"
#include "config/boot_refusal_reports.h"
#include "platform/current_identity.h"
#include "platform/dlopen_pin.h"
#ifdef _WIN32
#include <windows.h>
#endif
#include "util/util.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifdef _WIN32
#define ID_RESET_ERROR() SetLastError(ERROR_SUCCESS)
#define ID_INVALID_ERROR() (GetLastError() == ERROR_INVALID_PARAMETER)
#else
#define ID_RESET_ERROR() (errno = 0)
#define ID_INVALID_ERROR() (errno == EINVAL)
#endif

static int pin_argument_probe(void)
{
    char path[8] = "keep";
    ID_RESET_ERROR();
    if (platform_dlopen_pin_path(0, NULL, NULL, 8)) return 1;
    if (!ID_INVALID_ERROR()) return 2;
    ID_RESET_ERROR();
    if (platform_dlopen_pin_path(0, NULL, path, 0)) return 3;
    if (!ID_INVALID_ERROR() || strcmp(path, "keep")) return 4;
    ID_RESET_ERROR();
    if (platform_dlopen_pin_path(-1, NULL, path, sizeof path)) return 5;
    if (!ID_INVALID_ERROR()) return 6;
#if defined(__APPLE__)
    ID_RESET_ERROR();
    if (platform_dlopen_pin_path(0, "", path, sizeof path)) return 7;
    if (!ID_INVALID_ERROR() || path[0]) return 8;
#endif
    return 0;
}

#if defined(__APPLE__)
static bool pin_copy_matches(const char *path)
{
    FILE *copy = fopen(path, "rb");
    if (!copy) return false;
    char bytes[32] = {0};
    bool ok = fgets(bytes, sizeof bytes, copy) != NULL;
    fclose(copy);
    return ok && !strcmp(bytes, "pinned bytes");
}
#endif

static int pin_copy_boundary_probe(void)
{
#if defined(__APPLE__)
    FILE *source = tmpfile();
    if (!source) return 1;
    char path[1024] = {0};
    const char *hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    bool ok = fputs("pinned bytes", source) >= 0 && fflush(source) == 0;
    if (ok) ok = platform_dlopen_pin_path(fileno(source), hash, path, sizeof path);
    if (ok) ok = pin_copy_matches(path);
    if (path[0]) platform_dlopen_pin_path_cleanup(path);
    char tiny = 'x';
    bool refused = !platform_dlopen_pin_path(fileno(source), hash, &tiny, 1);
    fclose(source);
    return ok && refused && tiny == '\0' ? 0 : 2;
#else
    return 0;
#endif
}

static int identity_invalid_arguments(void)
{
    char untouched = 'x';
    ID_RESET_ERROR();
    if (platform_current_identity(NULL, 16))
        return 1;
    if (!ID_INVALID_ERROR()) return 8;
    ID_RESET_ERROR();
    if (platform_current_identity(&untouched, 0) || untouched != 'x')
        return 2;

#ifdef _WIN32
    if (GetLastError() != ERROR_INVALID_PARAMETER) return 7;
#else
    if (errno != EINVAL) return 7;
#endif
    return 0;
}

static int current_identity_boundary_probe(void)
{
    if (identity_invalid_arguments()) return 9;
    char identity[192];
    if (!platform_current_identity(identity, sizeof(identity)))
        return 3;
    size_t required = strlen(identity) + 1;
    if (required <= 1 || required > sizeof(identity))
        return 4;

    char exact[192];
    memset(exact, 'x', sizeof(exact));
    if (!platform_current_identity(exact, required) ||
        strcmp(exact, identity) != 0)
        return 5;

    char short_out[192];
    memset(short_out, 'x', sizeof(short_out));
    if (platform_current_identity(short_out, required - 1) ||
        short_out[0] != '\0')
        return 6;
    return 0;
}

static int boot_refusal_identity_probe(void)
{
    char identity[192];
    if (!platform_current_identity(identity, sizeof(identity)) ||
        (!strstr(identity, "sid:S-") && !strstr(identity, "uid:")))
        return 1;
    boot_report_datadir_create_failed("synthetic-private-datadir", EACCES);
    char report[4096];
    if (!boot_error_last_render(report, sizeof(report)) ||
        !strstr(report, "BOOT_DATADIR_CREATE_FAILED") ||
        !strstr(report, "datadir=synthetic-private-datadir") ||
        !strstr(report, "identity=") || !strstr(report, identity))
        return 2;
    return 0;
}

#if !defined(_WIN32)
static int datadir_advice_probe(const char *report, int error)
{
    if (!strstr(report, "next[1]:  id -un\n") || strstr(report, "next[2]:"))
        return 5;
    if (error == ENOENT)
        return strstr(report, "if a parent is missing") ? 0 : 3;
    return strstr(report, "inspect the requested path") ? 0 : 4;
}

/* Exercise the same SetDataDir/errno/report sequence used by boot. */
static int datadir_refusal_probe(const char *path)
{
    boot_error_reset_for_testing();
    errno = 0;
    bool accepted = SetDataDir(path);
    int error = errno;
    if (accepted) return 1;
    boot_report_datadir_create_failed(path, error);
    char report[4096], evidence[256];
    snprintf(evidence, sizeof(evidence), "directory_errno=%s", error > 0 ? strerror(error) : "unavailable");
    if (!boot_error_last_render(report, sizeof(report)) ||
        !strstr(report, "BOOT_DATADIR_CREATE_FAILED") ||
        !strstr(report, "datadir_select") || !strstr(report, path) ||
        !strstr(report, "identity=") || !strstr(report, evidence) ||
        !strstr(report, "created or validated as private") ||
        strstr(report, "does not exist")) return 2;
    return datadir_advice_probe(report, error);
}

static int datadir_existing_file_and_missing_parent_probe(void)
{
    char dir[256], file[512], missing[512];
    test_make_tmpdir(dir, sizeof(dir), "boot_refusal", "datadir");
    snprintf(file, sizeof(file), "%s/existing-file", dir);
    snprintf(missing, sizeof(missing), "%s/missing/target", dir);
    FILE *f = fopen(file, "wb");
    if (!f) { test_cleanup_tmpdir(dir); return 1; }
    if (fclose(f) != 0) { test_rm_rf_recursive(dir); return 2; }
    int a = datadir_refusal_probe(file);
    int b = datadir_refusal_probe(missing);
    boot_error_reset_for_testing();
    boot_report_datadir_create_failed(file, 0);
    char report[4096];
    bool zero_error = boot_error_last_render(report, sizeof(report)) &&
        strstr(report, "directory_errno=unavailable") &&
        !strstr(report, "directory_errno=Success");
    (void)test_rm_rf_recursive(dir);
    return a ? 10 + a : b ? 20 + b : zero_error ? 0 : 30;
}

static int datadir_isolated_probe(void)
{
    pid_t child = fork();
    if (child == 0) _exit(datadir_existing_file_and_missing_parent_probe());
    int status = 0;
    return child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) ? WEXITSTATUS(status) : 99;
}
#endif

static bool mempool_limits_probe_start_ok(void *ctx)
{
    (void)ctx;
    return true;
}

static bool mempool_limits_probe_start_fail(void *ctx)
{
    (void)ctx;
    return false;
}

static void mempool_limits_probe_stop(void *ctx)
{
    (void)ctx;
}

static struct boot_svc_ctx *mempool_limits_probe_ctx(void)
{
    struct boot_svc_ctx *svc = calloc(1, sizeof(*svc));
    if (!svc)
        return NULL;
    zcl_service_kernel_init(&svc->service_kernel);
    static char db_standin;
    svc->db_service = (struct db_service *)&db_standin;
    return svc;
}

static int mempool_limits_refusal_codes(bool started, const char *code)
{
    char report[4096];
    if (started)
        return 3;
    if (!boot_error_reported())
        return 4;
    if (strcmp(boot_error_first_code(), code) != 0)
        return 5;
    if (!boot_error_last_render(report, sizeof(report)) ||
        !strstr(report, code) ||
        !strstr(report, "services.mempool_limits"))
        return 6;
    return 0;
}

static int boot_mempool_limits_register_refusal_probe(void)
{
    struct boot_svc_ctx *svc = mempool_limits_probe_ctx();
    if (!svc)
        return 1;
    const struct zcl_service_spec dup = {
        .name = "mempool_limits",
        .start = mempool_limits_probe_start_ok,
        .stop = mempool_limits_probe_stop,
        .flags = ZCL_SERVICE_OPTIONAL,
    };
    int rc = 2;
    if (zcl_service_kernel_register(&svc->service_kernel, &dup)) {
        boot_error_reset_for_testing();
        rc = mempool_limits_refusal_codes(
            boot_start_mempool_limits_service(svc),
            "BOOT_MEMPOOL_LIMITS_REGISTER_FAILED");
    }
    free(svc);
    return rc;
}

static int boot_mempool_limits_start_refusal_probe(void)
{
    struct boot_svc_ctx *svc = mempool_limits_probe_ctx();
    if (!svc)
        return 1;
    const struct zcl_service_spec blocker = {
        .name = "required_blocker",
        .start = mempool_limits_probe_start_fail,
        .stop = mempool_limits_probe_stop,
        .flags = 0,
    };
    int rc = 2;
    if (zcl_service_kernel_register(&svc->service_kernel, &blocker)) {
        boot_error_reset_for_testing();
        rc = mempool_limits_refusal_codes(
            boot_start_mempool_limits_service(svc),
            "BOOT_MEMPOOL_LIMITS_START_FAILED");
    }
    free(svc);
    return rc;
}

static int boot_signal_handler_install_refusal_probe(void)
{
    char report[4096];
    boot_error_reset_for_testing();
    boot_report_signal_handler_install_failed();
    if (!boot_error_reported())
        return 1;
    if (strcmp(boot_error_first_code(),
               "BOOT_SIGNAL_HANDLER_INSTALL_FAILED") != 0)
        return 2;
    if (!boot_error_last_render(report, sizeof(report)) ||
        !strstr(report, "BOOT_SIGNAL_HANDLER_INSTALL_FAILED") ||
        !strstr(report, "prologue.observability"))
        return 3;
    return 0;
}

int test_boot_refusal_identity(void)
{
    int failures = 0;
    failures += pin_argument_probe();
    failures += pin_copy_boundary_probe();
    int rc = current_identity_boundary_probe();
    printf("current_identity: size boundaries fail closed with empty output... ");
    if (rc == 0) {
        printf("OK\n");
    } else {
        printf("FAIL (step %d)\n", rc);
        failures++;
    }

    rc = boot_refusal_identity_probe();
    printf("boot_refusal_identity: refusal report names the acting OS "
           "identity... ");
    if (rc == 0) {
        printf("OK\n");
    } else {
        printf("FAIL (step %d)\n", rc);
        failures++;
    }

#if !defined(_WIN32)
    rc = datadir_isolated_probe();
    printf("boot_refusal_identity: existing file and missing parent report accurately... ");
    if (rc == 0) printf("OK\n");
    else { printf("FAIL (step %d)\n", rc); failures++; }

#endif

    rc = boot_signal_handler_install_refusal_probe();
    printf("boot_refusal_identity: signal_handler_install failure is "
           "BOOT_SIGNAL_HANDLER_INSTALL_FAILED... ");
    if (rc == 0) {
        printf("OK\n");
    } else {
        printf("FAIL (step %d)\n", rc);
        failures++;
    }

    rc = boot_mempool_limits_register_refusal_probe();
    printf("boot_refusal_identity: mempool_limits register failure is "
           "BOOT_MEMPOOL_LIMITS_REGISTER_FAILED... ");
    if (rc == 0) {
        printf("OK\n");
    } else {
        printf("FAIL (step %d)\n", rc);
        failures++;
    }

    rc = boot_mempool_limits_start_refusal_probe();
    printf("boot_refusal_identity: mempool_limits start failure is "
           "BOOT_MEMPOOL_LIMITS_START_FAILED... ");
    if (rc == 0) {
        printf("OK\n");
    } else {
        printf("FAIL (step %d)\n", rc);
        failures++;
    }
    return failures;
}
