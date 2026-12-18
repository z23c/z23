/* zwrap CLI: wrap stdin to a width (default 72). */

#include "zwrap/zwrap.h"

#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <stdint.h>

static int parse_width(const char *text, size_t *width) {
  if (*text < '0' || *text > '9') return 0;
  char *end;
  errno = 0;
  unsigned long long value = strtoull(text, &end, 10);
  if (errno != 0 || *end != '\0' || value == 0 || value > SIZE_MAX)
    return 0;
  *width = (size_t)value;
  return 1;
}

int main(int argc, char **argv) {
  static char in[1 << 20];
  static char out[1 << 21];
  size_t n = 0;
  zwrap_opts o = zwrap_default_opts();
  if (argc > 1) {
    if (!parse_width(argv[1], &o.width)) {
      fprintf(stderr, "zwrap: WIDTH must be a positive decimal integer fitting size_t\n");
      return 2;
    }
  }
  while (n < sizeof in) {
    size_t r = fread(in + n, 1, sizeof in - n, stdin);
    if (r == 0) break;
    n += r;
  }
  if (ferror(stdin)) {
    fprintf(stderr, "zwrap: read error\n");
    return 1;
  }
  zwrap(in, n, out, sizeof out, &o);
  fputs(out, stdout);
  return 0;
}
