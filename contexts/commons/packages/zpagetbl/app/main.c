// SPDX-License-Identifier: Apache-2.0
#include <inttypes.h>
#include <stdio.h>
#include <zpagetbl/zpagetbl.h>

int main(void) {
  zpt_slot slots[2];
  zpt_table table;
  zpt_handle handle;
  zpt_index index;
  zpt_probe probes[] = {{7, {{1, 0, 0}}, 1, ZPT_ACTIVE},
                        {3, {{-1, 0, 0}}, 1, ZPT_ACTIVE}};
  zpt_hit hits[2];
  size_t n;
  uint64_t digest;
  if (zpt_init(&table, slots, 2) ||
      zpt_bind(&table, 0, (zpt_page){{2, 3}, 4096, ZPT_RESIDENT}, &handle) ||
      zpt_probe_build(&index, probes, 2, 2) ||
      zpt_probe_knn(&index, (zpt_point){0}, 1, hits, 2, &n) || n != 1 ||
      hits[0].probe_id != 3 || zpt_digest(&table, &index, &digest)) {
    fputs("Page or probe operation failed\n", stderr);
    return 1;
  }
  printf("resident=%" PRIu64 " nearest=%" PRIu32 " digest=%016" PRIx64 "\n",
         table.resident_bytes, hits[0].probe_id, digest);
  return 0;
}
