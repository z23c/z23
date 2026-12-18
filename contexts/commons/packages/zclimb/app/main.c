/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/course.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    for (enum course_case which = 0; which < COURSE_COUNT; ++which) {
        const char *failure = course_case_run(which, &digest);
        if (failure) {
            fprintf(stderr, "%s failed (%s)\n", course_names[which], failure);
            return 1;
        }
        printf("%s passed\n", course_names[which]);
    }
    printf("Course digest %016" PRIx64 "\n", digest);
    return 0;
}
