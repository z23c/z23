/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: bounded binary FNV-1a-64 digest and FastCDC chunk inspection CLI. */
#include "zchunkswarm/zchunkswarm.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

enum { MAX_INPUT = 1 << 20 };

static unsigned char input[MAX_INPUT];
static zcs_chunk chunks[ZCS_MAX_CHUNKS];
static uint64_t work[ZCS_MAX_CHUNKS];

static bool read_input(size_t *length) {
  size_t got = fread(input, 1, sizeof(input), stdin);
  if (ferror(stdin)) return false;
  if (got == sizeof(input)) {
    int extra = fgetc(stdin);
    if (extra != EOF || ferror(stdin)) return false;
  }
  *length = got;
  return true;
}

static int print_chunks(size_t length) {
  size_t count = 0;
  uint64_t root = 0;
  zcs_status status = zcs_chunk_buffer(input, length, 256, 1024, 4096, chunks,
                                       ZCS_MAX_CHUNKS, &count);
  if (status == ZCS_OK)
    status = zcs_merkle_root(chunks, count, work, ZCS_MAX_CHUNKS, &root);
  if (status != ZCS_OK) {
    fprintf(stderr, "zchunkswarm: %s\n", zcs_status_name(status));
    return 1;
  }
  if (printf("root %016" PRIx64 "\nchunks %zu\n", root, count) < 0) return 1;
  for (size_t i = 0; i < count; i++) {
    if (printf("%zu %zu %016" PRIx64 "\n", chunks[i].offset, chunks[i].length,
               chunks[i].digest) < 0)
      return 1;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc > 2 || (argc == 2 && strcmp(argv[1], "digest") != 0 &&
                   strcmp(argv[1], "chunks") != 0)) {
    fprintf(stderr, "usage: zchunkswarm [digest|chunks] < binary\n");
    return 2;
  }
  size_t length = 0;
  if (!read_input(&length)) {
    fprintf(stderr, "zchunkswarm: read error or input exceeds %d bytes\n",
            MAX_INPUT);
    return 1;
  }
  if (argc == 2 && strcmp(argv[1], "digest") == 0) {
    if (printf("%016" PRIx64 "\n", zcs_fnv1a64(input, length)) < 0) return 1;
    return 0;
  }
  return print_chunks(length);
}
