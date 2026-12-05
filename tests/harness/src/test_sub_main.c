/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */

#include "test/test_core.h"

#define ZCL_SUB_GROUP(fn) int fn(void);
ZCL_SUB_TESTS
#undef ZCL_SUB_GROUP

static const struct {
    const char *name;
    int (*run)(void);
} groups[] = {
#define ZCL_SUB_GROUP(fn) { #fn, fn },
    ZCL_SUB_TESTS
#undef ZCL_SUB_GROUP
};

/* These groups use assertion diagnostics directly and record no extra
 * evidence. A group that calls a recording API needs additional support. */
void test_evidence_reset(void)
{
}

void test_evidence_dump(const char *file, int line)
{
    (void)file;
    (void)line;
}

/* A selected group always runs every case. */
int test_case_begin(const char *name)
{
    printf("%s... ", name);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc > 2) {
        fprintf(stderr, "Usage: %s [group]\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *only = argc == 2 ? argv[1] : "";
    size_t ran = 0;
    size_t failed = 0;
    for (size_t i = 0; i < sizeof groups / sizeof groups[0]; i++) {
        if (*only && strcmp(only, groups[i].name) != 0 &&
            strcmp(only, groups[i].name + sizeof "test_" - 1) != 0)
            continue;

        printf("=== %s ===\n", groups[i].name);
        ran++;
        if (groups[i].run() != 0) {
            fprintf(stderr, "%s failed\n", groups[i].name);
            failed++;
        }
    }

    if (!ran)
        fprintf(stderr, "Unknown group '%s' in subsystem %s\n", only,
                ZCL_SUB_NAME);
    printf("SUBSYSTEM VERDICT sub=%s groups_ran=%zu groups_failed=%zu\n",
           ZCL_SUB_NAME, ran, failed);
    return ran && !failed ? EXIT_SUCCESS : EXIT_FAILURE;
}
