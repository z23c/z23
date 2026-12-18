/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpathguide/zpathguide.h"
#include <stdio.h>

int main(void)
{
    static zpg_guide guide;
    zpg_vec p = {0}, light = {1, 1, 1};
    if (!zpg_init(&guide, p, light, 128)) return 1;
    for (unsigned i = 0; i < 64; ++i)
        if (!zpg_splat(&guide, p, light, 1)) return 1;
    if (!zpg_commit(&guide)) return 1;
    zpg_choice choice = zpg_select(0.75, 0.35);
    zpg_sample_result s = zpg_sample(&guide, p, (zpg_uv){0.6, 0.2});
    double weight = zpg_weight(choice, 0.75, s.pdf, 1 / 12.566370614359172);
    printf("direction %.6f %.6f %.6f pdf %.6f weight %.6f\n",
           s.dir.x, s.dir.y, s.dir.z, s.pdf, weight);
    return 0;
}
