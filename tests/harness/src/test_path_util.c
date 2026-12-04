/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * util/path_util.h contract: zcl_path_join writes "a/b" and refuses NULL
 * arguments and any result that does not fit; zcl_path_is_dir is true for a
 * directory and false for a regular file, a missing path and NULL;
 * zcl_is_lower_hex accepts exactly len lowercase hexadecimal characters. */

#include "test/test_core.h"

#include "util/path_util.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif


/* s405 focused cases begin */
static int pu_bounds_s405(void)
{
    int failures = 0;
    TEST_CASE("path_util: refusal clears writable output and respects zero capacity") {
        char out[4] = "old";
        ASSERT(zcl_path_join(out, sizeof(out), "a", "b"));
        ASSERT(strcmp(out, "a/b") == 0);
        ASSERT(!zcl_path_join(out, 3, "a", "b"));
        ASSERT(out[0] == '\0');
        ASSERT(!zcl_path_join(out, 1, "a", "b"));
        ASSERT(out[0] == '\0');
        out[0] = 'x';
        ASSERT(!zcl_path_join(out, 0, "a", "b"));
        ASSERT(out[0] == 'x');
        ASSERT(!zcl_path_join(out, sizeof(out), NULL, "b"));
        ASSERT(out[0] == '\0');
        ASSERT(!zcl_path_is_dir(""));
        ASSERT(zcl_path_join(out, sizeof(out), "", "b"));
        ASSERT(strcmp(out, "/b") == 0);
    } TEST_END
    return failures;
}
/* s405 focused cases end */

static int pu_join(void)
{
    int failures = 0;
    TEST_CASE("path_util: join writes a/b and refuses NULL or a result that does not fit") {
        char out[8];
        ASSERT(zcl_path_join(out, sizeof out, "ab", "cd"));
        ASSERT(strcmp(out, "ab/cd") == 0);
        ASSERT(zcl_path_join(out, sizeof out, "abc", "def"));
        ASSERT(strcmp(out, "abc/def") == 0);
        ASSERT(!zcl_path_join(out, sizeof out, "abcd", "def"));
        ASSERT(!zcl_path_join(NULL, sizeof out, "a", "b"));
        ASSERT(!zcl_path_join(out, sizeof out, NULL, "b"));
        ASSERT(!zcl_path_join(out, sizeof out, "a", NULL));
    } TEST_END
    return failures;
}

static int pu_is_dir(void)
{
    int failures = 0;
    TEST_CASE("path_util: is_dir is true for a directory and false for a file, a missing path and NULL") {
        char dir[PATH_MAX], file[PATH_MAX], missing[PATH_MAX];
        test_make_tmpdir(dir, sizeof dir, "path_util", "dir");
        bool joined = zcl_path_join(file, sizeof file, dir, "f") &&
                      zcl_path_join(missing, sizeof missing, dir, "absent");
        FILE *f = joined ? fopen(file, "w") : NULL;
        bool made = f != NULL && fclose(f) == 0;
        bool dir_yes = zcl_path_is_dir(dir);
        bool file_no = made && !zcl_path_is_dir(file);
        bool missing_no = joined && !zcl_path_is_dir(missing);
        bool null_no = !zcl_path_is_dir(NULL);
        (void)test_rm_rf_recursive(dir);
        ASSERT(joined && made);
        ASSERT(dir_yes);
        ASSERT(file_no);
        ASSERT(missing_no);
        ASSERT(null_no);
    } TEST_END
    return failures;
}

static int pu_lower_hex(void)
{
    int failures = 0;
    TEST_CASE("path_util: lower hex accepts exactly len lowercase hex characters") {
        ASSERT(zcl_is_lower_hex("0123456789abcdef", 16));
        ASSERT(zcl_is_lower_hex("", 0));
        ASSERT(!zcl_is_lower_hex("00FF", 4));
        ASSERT(!zcl_is_lower_hex("00fg", 4));
        ASSERT(!zcl_is_lower_hex("00f", 4));
        ASSERT(!zcl_is_lower_hex("00ff0", 4));
        ASSERT(!zcl_is_lower_hex(NULL, 0));
    } TEST_END
    return failures;
}

static int pu_rm_rf_readonly(void)
{
    int failures = 0;
#if !defined(_WIN32)
    TEST_CASE("path_util: test_rm_rf_recursive removes a tree holding a non-writable subdirectory") {
        char dir[PATH_MAX], sub[PATH_MAX], file[PATH_MAX];
        test_make_tmpdir(dir, sizeof dir, "path_util", "rdonly");
        bool built = zcl_path_join(sub, sizeof sub, dir, "sub") &&
                     zcl_path_join(file, sizeof file, sub, "f") &&
                     mkdir(sub, 0700) == 0;
        FILE *f = built ? fopen(file, "w") : NULL;
        bool filled = f != NULL && fclose(f) == 0;
        bool locked = filled && chmod(sub, 0555) == 0;
        int rc = test_rm_rf_recursive(dir);
        bool gone = !zcl_path_is_dir(dir);
        if (!gone) {
            (void)chmod(sub, 0700);
            (void)test_rm_rf_recursive(dir);
        }
        ASSERT(locked);
        ASSERT(rc == 0);
        ASSERT(gone);
    } TEST_END
#endif
    return failures;
}

int test_path_util(void)
{
    return pu_bounds_s405() + pu_join() + pu_is_dir() + pu_lower_hex() + pu_rm_rf_readonly();
}
