/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for util/boot_progress.c — the watchdog-adjacent liveness
 * signal any synchronous boot worker can bump cheaply (see
 * util/boot_progress.h for the WatchdogSec= rationale).
 *
 * The module is two atomics with no lock and no reset hook, and test_zcl runs
 * every group in one process (earlier groups may have ticked it), so this
 * test does not assume a zero baseline. It pins:
 *   - boot_progress_last_label() reflects the most recent
 *     boot_progress_tick() call's label.
 *   - boot_progress_last_us() is a CLOCK_MONOTONIC microsecond stamp: > 0
 *     once any tick has fired (this file fires one first) and never going
 *     backward across two ticks. */

#include "test/test_core.h"

#include "util/boot_progress.h"
#include "util/boot_phase.h"
#include "util/boot_status.h"
#include "util/boot_scan.h"
#include "platform/time_compat.h"
#include "json/json.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#ifdef _WIN32
#include <windows.h>
#endif

#define BP_CHECK(name, expr) do {                                   \
    printf("boot_progress: %s... ", (name));                        \
    if (expr) { printf("OK\n"); }                                   \
    else { printf("FAIL\n"); failures++; }                          \
} while (0)

static int bp_status_bounds(void)
{
    int failures = 0;
    struct boot_status_snapshot snap = {0};
    char buf[4096];
    BP_CHECK("NULL snapshot rejected", boot_status_write_json(NULL, buf, sizeof(buf)) == 0);
    BP_CHECK("NULL output rejected", boot_status_write_json(&snap, NULL, 1) == 0);
    buf[0] = 'x';
    BP_CHECK("zero capacity untouched", boot_status_write_json(&snap, buf, 0) == 0 && buf[0] == 'x');
    BP_CHECK("one byte output terminated", boot_status_write_json(&snap, buf, 1) == 0 && buf[0] == '\0');
    size_t n = boot_status_write_json(&snap, buf, sizeof(buf));
    BP_CHECK("ordinary serialization succeeds", n > 0);
    if (n > 0) {
        BP_CHECK("exact payload capacity rejected", boot_status_write_json(&snap, buf, n) == 0 && !buf[0]);
        BP_CHECK("payload plus terminator fits", boot_status_write_json(&snap, buf, n + 1) == n && buf[n] == '\0');
    }
    snap.stages_len = -1;
    BP_CHECK("negative stage length rejected", boot_status_write_json(&snap, buf, sizeof(buf)) == 0 && !buf[0]);
    snap.stages_len = ZCL_BOOT_STATUS_STAGES_MAX + 1;
    BP_CHECK("oversized stage length rejected", boot_status_write_json(&snap, buf, sizeof(buf)) == 0 && !buf[0]);
    snap.stages_len = ZCL_BOOT_STATUS_STAGES_MAX;
    BP_CHECK("maximum stage length fits", boot_status_write_json(&snap, buf, sizeof(buf)) > 0);
    snap.stages_len = 0;
    char *fields[] = {snap.phase, snap.stage, snap.activity, snap.blocker, snap.blocker_reason};
    const size_t caps[] = {sizeof(snap.phase), sizeof(snap.stage), sizeof(snap.activity), sizeof(snap.blocker), sizeof(snap.blocker_reason)};
    for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        memset(fields[i], 'x', caps[i]);
        BP_CHECK("unterminated snapshot field rejected", boot_status_write_json(&snap, buf, sizeof(buf)) == 0 && !buf[0]);
        fields[i][0] = '\0';
    }
    return failures;
}

static int bp_reader_bounds(void)
{
    int failures = 0;
    struct boot_status_snapshot snap;
    char path[700];
    memset(path, 'x', sizeof(path) - 1);
    path[sizeof(path) - 1] = '\0';
    char err[80];
    BP_CHECK("overlong reader path rejected", !boot_status_read(path, &snap, err, sizeof(err)) && strstr(err, "too long"));
    err[0] = 'x';
    BP_CHECK("zero error capacity untouched", !boot_status_read(path, &snap, err, 0) && err[0] == 'x');
    BP_CHECK("one byte error terminated", !boot_status_read(path, &snap, err, 1) && !err[0]);
    BP_CHECK("NULL error buffer accepted", !boot_status_read(path, &snap, NULL, 99));
    return failures;
}

static int bp_scan_bounds(void)
{
    int failures = 0;
    BP_CHECK("NULL scan counter rejected", boot_scan_counter(NULL) == NULL);
    BP_CHECK("empty scan counter rejected", boot_scan_counter("") == NULL);
    BP_CHECK("NULL scan lookup returns zero", boot_scan_value(NULL) == 0);
    boot_scan_dump_json(NULL);
    boot_scan_add(NULL, UINT64_MAX);
    boot_scan_bump(NULL);
    char tag[4200];
    memset(tag, 'x', sizeof(tag) - 1);
    tag[sizeof(tag) - 1] = '\0';
    atomic_uint_least64_t *counter = boot_scan_counter("test.s444.bounds");
    BP_CHECK("scan fixture registered", counter != NULL);
    if (counter) {
        uint_least64_t saved = atomic_exchange(counter, UINT64_MAX);
        struct json_value doc;
        json_init(&doc);
        boot_scan_dump_json(&doc);
        const struct json_value *v = json_get(&doc, "test.s444.bounds");
        BP_CHECK("unsigned scan count saturates signed JSON", v && json_get_int(v) == INT64_MAX);
        json_free(&doc);
        atomic_store(counter, saved);
    }
    boot_scan_log_summary(tag);
    return failures;
}

static int bp_writer_bounds(void)
{
    int failures = 0;
    char tmp[512];
    char *dir = test_mkdtemp(tmp, sizeof(tmp), "zcl_s444_bounds");
    BP_CHECK("private writer fixture available", dir != NULL);
    if (!dir) return failures;
    boot_status_init(dir);
    char huge[800];
    memset(huge, 'x', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = '\0';
    boot_status_set_progress("valid", 1, 2);
    boot_status_set_progress(huge, 2, 3);
    struct boot_status_snapshot snap;
    char err[128];
    BP_CHECK("oversized activity preserves prior progress",
             boot_status_read(dir, &snap, err, sizeof(err)) &&
             strcmp(snap.activity, "valid") == 0 && snap.progress_current == 1);
    boot_status_set_blocker(huge, huge);
    BP_CHECK("oversized blocker retains stopped-state diagnosis",
             boot_status_read(dir, &snap, err, sizeof(err)) &&
             strcmp(snap.blocker, "boot_blocker_invalid") == 0 &&
             strstr(snap.blocker_reason, "exceeds beacon capacity"));
    boot_status_init(huge);
    boot_status_set_height(777);
    BP_CHECK("overlong datadir disarms writer",
             boot_status_read(dir, &snap, err, sizeof(err)) && snap.height == -1);
    boot_status_init(NULL);
    char path[600];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, ZCL_BOOT_STATUS_FILENAME);
    BP_CHECK("fixture cleanup path fits", n >= 0 && (size_t)n < sizeof(path));
    if (n >= 0 && (size_t)n < sizeof(path))
        BP_CHECK("fixture beacon removed", unlink(path) == 0);
    BP_CHECK("fixture directory removed", rmdir(dir) == 0);
    return failures;
}

static int bp_phase_bounds(void)
{
    int failures = 0;
    FILE *capture = tmpfile();
    BP_CHECK("progress capture available", capture != NULL);
    if (!capture) return failures;
    int saved = dup(STDERR_FILENO);
    bool redirected = saved >= 0 && fflush(stderr) == 0 &&
                      dup2(fileno(capture), STDERR_FILENO) >= 0;
    BP_CHECK("progress capture installed", redirected);
    if (redirected) {
        /* Use the real clock so this shared group leaves no future throttle. */
        platform_sleep_ms(1100);
        boot_progress_note("s444.half", UINT64_MAX / 2, UINT64_MAX);
        platform_sleep_ms(1100);
        boot_progress_note("s444.full", UINT64_MAX, UINT64_MAX);
        platform_sleep_ms(1100);
        boot_progress_note(NULL, UINT64_MAX, 0);
        BP_CHECK("capture flushed", fflush(stderr) == 0);
        BP_CHECK("stderr restored", dup2(saved, STDERR_FILENO) >= 0);
        rewind(capture);
        char text[2048];
        size_t n = fread(text, 1, sizeof(text) - 1, capture);
        text[n] = '\0';
        BP_CHECK("wide fraction remains exact", strstr(text, "(49%)") != NULL);
        BP_CHECK("wide completion remains exact", strstr(text, "(100%)") != NULL);
        BP_CHECK("NULL label has fallback", strstr(text, "(unnamed)") != NULL);
    }
    if (saved >= 0) close(saved);
    fclose(capture);
    return failures;
}

int test_boot_progress(void)
{
    printf("\n=== boot_progress tests ===\n");
    int failures = 0;

    boot_progress_tick("test_boot_progress_label_1");
    int64_t us1 = boot_progress_last_us();
    const char *label1 = boot_progress_last_label();

    BP_CHECK("last_us is positive after a tick", us1 > 0);
    BP_CHECK("last_label reflects the just-ticked label",
             label1 != NULL &&
             strcmp(label1, "test_boot_progress_label_1") == 0);

    /* A second tick with a different label updates both fields, and the
     * monotonic timestamp never regresses. */
    boot_progress_tick("test_boot_progress_label_2");
    int64_t us2 = boot_progress_last_us();
    const char *label2 = boot_progress_last_label();

    BP_CHECK("second tick's timestamp does not go backward", us2 >= us1);
    BP_CHECK("last_label updates to the second tick's label",
             label2 != NULL &&
             strcmp(label2, "test_boot_progress_label_2") == 0);

    /* NULL label: per the header contract, the timestamp still bumps but
     * the label is left unchanged (the pointer is stashed only when
     * non-NULL) — the stale label from the second tick must survive. */
    boot_progress_tick(NULL);
    int64_t us3 = boot_progress_last_us();
    const char *label3 = boot_progress_last_label();

    BP_CHECK("tick(NULL) still bumps the timestamp", us3 >= us2);
    BP_CHECK("tick(NULL) leaves the previous label untouched",
             label3 != NULL &&
             strcmp(label3, "test_boot_progress_label_2") == 0);

    failures += bp_status_bounds();
    failures += bp_reader_bounds();
    failures += bp_scan_bounds();
    failures += bp_writer_bounds();
    failures += bp_phase_bounds();
    return failures;
}
