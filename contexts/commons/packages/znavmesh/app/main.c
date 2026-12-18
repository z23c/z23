// SPDX-License-Identifier: Apache-2.0
#include "znavmesh/znavmesh.h"
#include <stdio.h>
int main(void) {
  znvm_agent agents[2] = {{{-2, 0}, {0, 0}, {2, 0}, .5, 2},
                          {{2, 0}, {0, 0}, {-2, 0}, .5, 2}};
  znvm_workspace scratch;
  znvm_vec v[2];
  if (znvm_solve(agents, 2, 2, .1, &scratch, v) != ZNVM_OK)
    return 1;
  printf("safe velocities (%.3f, %.3f) (%.3f, %.3f)\n", v[0].x, v[0].y, v[1].x,
         v[1].y);
  return 0;
}
