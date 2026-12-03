/* zmime CLI: extension/type lookup and Content-Type normalization. */

#include "zmime/zmime.h"

#include <stdio.h>
#include <string.h>

static int print_line(const char *s) {
  if (puts(s) == EOF || fflush(stdout) == EOF) {
    fprintf(stderr, "zmime: output failed\n");
    return 1;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "ext") == 0) {
    return print_line(zmime_from_extension(argv[2], strlen(argv[2])));
  }
  if (argc == 3 && strcmp(argv[1], "rev") == 0) {
    const char *e = zmime_to_extension(argv[2], strlen(argv[2]));
    if (!e) {
      fprintf(stderr, "unregistered: %s\n", argv[2]);
      return 1;
    }
    return print_line(e);
  }
  if (argc == 2) {
    zmime_content_type ct;
    /* Each of eight 63-byte values may need two-byte escaping. */
    char buf[1536];
    if (!zmime_parse_content_type(argv[1], strlen(argv[1]), &ct)) {
      fprintf(stderr, "invalid content-type: %s\n", argv[1]);
      return 1;
    }
    if (zmime_format_content_type(&ct, buf, sizeof buf) >= sizeof buf) {
      fprintf(stderr, "zmime: formatted content-type is too long\n");
      return 1;
    }
    return print_line(buf);
  }
  fprintf(stderr, "usage: zmime ext EXT | zmime rev TYPE | zmime CONTENT_TYPE\n");
  return 2;
}
