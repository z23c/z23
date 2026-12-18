/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwheelcontact/zwheelcontact.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest = zwc_course_digest();
    if (!digest) return 1;
    if (printf("%016" PRIx64 "\n", digest) < 0) return 1;
    return 0;
}
