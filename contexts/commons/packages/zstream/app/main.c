// SPDX-License-Identifier: Apache-2.0
#include "zstream/zstream.h"
#include <stdio.h>

int main(void) {
  zstr_world world;
  zstr_frame frame;
  zstr_camera camera = {.vel = {4}, .lookahead_s = 1};
  if (!zstr_init(&world, (zstr_limits){8192, 4096, 2}))
    return 1;
  for (unsigned i = 0; i < 8; i++)
    if (!zstr_register_page(&world, i, (zstr_bounds){{(float)i}, 1, 4096, 0}))
      return 1;
  if (!zstr_tick(&world, camera, 0, &frame) || frame.count != 1)
    return 1;
  zstr_command cmd = frame.commands[0];
  if (!zstr_complete(&world, cmd, true))
    return 1;
  printf("prefetched page %u, %llu bytes resident\n", cmd.page_id,
         (unsigned long long)world.stats.resident_bytes);
  return cmd.page_id != 4;
}
