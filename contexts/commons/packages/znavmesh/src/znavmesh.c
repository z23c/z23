// SPDX-License-Identifier: Apache-2.0
#include "znvm_internal.h"
#define ZNVM_IMPLEMENTATION
#include "nm_crowd.c"
#include "nm_tiles.c"
// Routing consumes the portal and topology helpers above.
#include "nm_path.c"

// Non-cryptographic replay checksum. Mix field bits only, never struct padding.
uint64_t znvm_digest(const znvm_agent *a, size_t n) {
  if (!valid_agents(a, n))
    return 0;
  uint64_t state = n;
  for (size_t i = 0; i < n; i++) {
    double fields[] = {a[i].position.x, a[i].position.y,  a[i].velocity.x,
                       a[i].velocity.y, a[i].preferred.x, a[i].preferred.y,
                       a[i].radius,     a[i].max_speed};
    for (size_t j = 0; j < 8; j++) {
      uint64_t word;
      memcpy(&word, fields + j, sizeof word);
      state ^= word;
      state = (state << 23) | (state >> 41);
      state *= UINT64_C(0x9e3779b97f4a7c15);
      state ^= state >> 29;
    }
  }
  return state;
}
