/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: proves the positioned-file seam can read this process own running
 * executable end to end with no cursor, and that the file identity, size and
 * timestamps are unchanged across the entire read.
 *
 * Reads the running executable of this process. */
#include "test/test_core.h"

#include "base/bytes.h"
#include "platform/os_proc.h"
#include "platform/positioned_file.h"

#include <stdint.h>

static bool running_image_positioned_open_and_snapshot(
    struct platform_positioned_file *file, char *path, size_t path_size,
    struct platform_positioned_file_snapshot *before)
{
    return os_proc_exe_path(path, path_size) &&
           platform_positioned_file_open(file, path) &&
           platform_positioned_file_snapshot(file, before) &&
           before->size != 0;
}

static bool running_image_positioned_read_all(
    struct platform_positioned_file *file, uint64_t size, bool *any)
{
    uint8_t bytes[32768];
    uint64_t offset = 0;
    while (offset < size) {
        size_t want = size - offset < sizeof(bytes)
                          ? (size_t)(size - offset)
                          : sizeof(bytes);
        if (platform_positioned_file_read(file, bytes, want, offset) !=
            (int64_t)want)
            return false;
        *any |= zcl_bytes_any_set(bytes, want);
        offset += want;
    }
    return true;
}

static bool running_image_positioned_identity_stable(
    bool any, struct platform_positioned_file *file,
    struct platform_positioned_file_snapshot *before,
    struct platform_positioned_file_snapshot *after)
{
    return any && platform_positioned_file_snapshot(file, after) &&
           before->size == after->size && before->volume == after->volume &&
           before->file_low == after->file_low &&
           before->file_high == after->file_high &&
           before->modified_seconds == after->modified_seconds &&
           before->changed_seconds == after->changed_seconds;
}

static int running_image_positioned_probe(void)
{
    char path[4096];
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before;
    struct platform_positioned_file_snapshot after;
    platform_positioned_file_init(&file);
    if (!running_image_positioned_open_and_snapshot(&file, path, sizeof(path),
                                                    &before))
        return 1;
    bool any = false;
    if (!running_image_positioned_read_all(&file, before.size, &any)) {
        platform_positioned_file_close(&file);
        return 2;
    }
    bool stable = running_image_positioned_identity_stable(any, &file,
                                                           &before, &after);
    platform_positioned_file_close(&file);
    return stable ? 0 : 3;
}

static int running_image_positioned_path_bounds(void)
{
    int failures = 0;
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    char executable[4096], resolved[4096];
    bool opened = os_proc_exe_path(executable, sizeof(executable)) &&
                  platform_positioned_file_open(&file, executable);
    TEST("running_image_positioned: path capacity boundaries") {
        ASSERT(opened);
        ASSERT(platform_positioned_file_path(&file, resolved, sizeof(resolved)));
        size_t length = strlen(resolved);
        ASSERT(length > 1 && length < sizeof(resolved));
        struct { char byte; unsigned char guard[32]; } tiny;
        memset(&tiny, 0x5a, sizeof(tiny));
        ASSERT(!platform_positioned_file_path(&file, &tiny.byte, 1));
#if defined(__APPLE__)
        ASSERT_EQ(tiny.byte, 0x5a);
#endif
        for (size_t i = 0; i < sizeof(tiny.guard); ++i)
            ASSERT_EQ(tiny.guard[i], 0x5a);
        char exact[4096];
        ASSERT(!platform_positioned_file_path(&file, exact, length));
#if defined(__APPLE__) || defined(_WIN32)
        ASSERT(platform_positioned_file_path(&file, exact, length + 1));
#else
        /* readlink cannot distinguish an exact fill from truncation. */
        ASSERT(!platform_positioned_file_path(&file, exact, length + 1));
        ASSERT(platform_positioned_file_path(&file, exact, length + 2));
#endif
        ASSERT_STR_EQ(exact, resolved);
        ASSERT(!platform_positioned_file_path(&file, exact, 0));
        ASSERT(!platform_positioned_file_path(&file, NULL, sizeof(exact)));
        ASSERT(!platform_positioned_file_path(NULL, exact, sizeof(exact)));
        PASS();
    } _test_next:;
    platform_positioned_file_close(&file);
    return failures;
}

int test_running_image_positioned(void)
{
    int failures = running_image_positioned_path_bounds();
    int rc = running_image_positioned_probe();
    printf("running_image_positioned: whole running image reads with a "
           "stable identity... ");
    if (rc == 0) {
        printf("OK\n");
    } else {
        printf("FAIL (step %d)\n", rc);
        failures++;
    }
    return failures;
}
