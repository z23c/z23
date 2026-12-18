/* zb32 CLI: base32 encode/decode.
 *
 * Usage: zb32 <encode|decode>
 * Streams stdin, writes stdout. Decode is strict (canonical padding
 * required). Exit 1 on malformed input, 2 on usage error. This is the
 * package's real consumer. */
#include "zb32/zb32.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static bool cli_read(FILE *source, unsigned char *in, size_t cap, size_t *n) {
  *n = fread(in, 1, cap, source);
  if (*n == cap && !ferror(source))
    (void)fgetc(source);
  if (ferror(source)) {
    fprintf(stderr, "zb32: error reading stdin; check the input file or pipe and try again\n");
    return false;
  }
  if (*n == cap && !feof(source)) {
    fprintf(stderr, "zb32: input too large (max %zu bytes); split the input into smaller pieces\n", cap);
    return false;
  }
  return true;
}

static int cli_run(int argc, char **argv, FILE *source, FILE *output) {
  static unsigned char in[40960];
  static char out[sizeof(in) * 2 + 8];
  int dec;
  size_t n;
  if (argc != 2 ||
      (strcmp(argv[1], "encode") != 0 && strcmp(argv[1], "decode") != 0)) {
    fprintf(stderr, "usage: zb32 <encode|decode>\n"
                    "Read from standard input and write the result to standard output.\n"
                    "Example: zb32 encode < input.bin > encoded.txt\n"
                    "To decode, supply Base32 text with required = padding and no whitespace.\n");
    return 2;
  }
  dec = strcmp(argv[1], "decode") == 0;
  if (!cli_read(source, in, sizeof in, &n)) return 1;
  {
    size_t need = dec ? zb32_decode(out, sizeof(out), (char *)in, n)
                      : zb32_encode(out, sizeof(out), in, n);
    if (need == SIZE_MAX || need >= sizeof(out)) {
      fprintf(stderr, "zb32: %s failed (malformed input)\n",
              dec ? "decode" : "encode");
      return 1;
    }
    if (fwrite(out, 1, need, output) != need ||
        fflush(output) != 0 || ferror(output)) {
      fprintf(stderr, "zb32: write error; check the output file or pipe and available space\n");
      return 1;
    }
  }
  return 0;
}

int main(int argc, char **argv) {
  return cli_run(argc, argv, stdin, stdout);
}
