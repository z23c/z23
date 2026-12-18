/* Tests for zhtml — bounded HTML escaping.
 * Groups: kat, roundtrip, err, trunc, null, fuzz. */
#include "zhtml/zhtml.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#include <process.h>
static FILE *real_source(void) { return stdin; }
static FILE *real_sink(void) { return stdout; }
#endif

static FILE *cli_source, *cli_sink;
static int fail_cli_flush, fail_cli_newline;
static int cli_flush(FILE *stream) {
  if (fail_cli_flush) return EOF;
  return fflush(stream);
}
static int cli_newline(int ch) {
  if (fail_cli_newline) return EOF;
  return fputc(ch, cli_sink);
}
#undef stdin
#undef stdout
#define stdin cli_source
#define stdout cli_sink
#define putchar(c) cli_newline(c)
#define fflush cli_flush
#define main zhtml_cli_main
#include "../app/main.c"
#undef main
#undef fflush
#undef putchar
#undef stdout
#undef stdin

static int g_fail = 0;
#define CHECK(cond)                                                     \
  do {                                                                  \
    if (!(cond)) {                                                      \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
      g_fail = 1;                                                       \
    }                                                                   \
  } while (0)

static void test_kat(void) {
  static const struct {
    const char *in, *out;
  } ESC[] = {
      {"", ""},
      {"plain text", "plain text"},
      {"a&b", "a&amp;b"},
      {"<b>", "&lt;b&gt;"},
      {"\"q\"", "&quot;q&quot;"},
      {"it's", "it&#39;s"},
      {"<&>\"'", "&lt;&amp;&gt;&quot;&#39;"},
  };
  static const struct {
    const char *in, *out;
  } UN[] = {
      {"", ""},
      {"plain", "plain"},
      {"&amp;", "&"},
      {"&lt;&gt;&quot;&apos;", "<>\"'"},
      {"&#65;", "A"},
      {"&#x41;", "A"},
      {"&#X41;", "A"},
      {"&#233;", "\xC3\xA9"},          /* é */
      {"&#x1F600;", "\xF0\x9F\x98\x80"}, /* 😀 */
      {"a &amp; b &lt;tag&gt;", "a & b <tag>"},
      {"&#9;&#10;&#13;", "\t\n\r"},    /* allowed C0 */
  };
  size_t i;
  for (i = 0; i < sizeof(ESC) / sizeof(ESC[0]); i++) {
    char buf[128];
    size_t need =
        zhtml_escape(buf, sizeof(buf), ESC[i].in, strlen(ESC[i].in));
    if (need != strlen(ESC[i].out) || strcmp(buf, ESC[i].out) != 0) {
      fprintf(stderr, "FAIL esc: \"%s\" -> \"%s\" (want \"%s\")\n",
              ESC[i].in, buf, ESC[i].out);
      g_fail = 1;
    }
  }
  for (i = 0; i < sizeof(UN) / sizeof(UN[0]); i++) {
    char buf[128];
    size_t need =
        zhtml_unescape(buf, sizeof(buf), UN[i].in, strlen(UN[i].in));
    if (need != strlen(UN[i].out) || memcmp(buf, UN[i].out, need) != 0) {
      fprintf(stderr, "FAIL un: \"%s\" -> \"%s\" (want \"%s\")\n",
              UN[i].in, buf, UN[i].out);
      g_fail = 1;
    }
  }
}

static void test_roundtrip(void) {
  /* escape -> unescape is identity for arbitrary bytes (entities never
   * appear by construction in escaped output). */
  unsigned char all[256];
  char enc[1536];
  char dec[264];
  size_t i, en, dn;
  for (i = 0; i < 256; i++) all[i] = (unsigned char)i;
  en = zhtml_escape(enc, sizeof(enc), all, 256);
  CHECK(en != SIZE_MAX);
  dn = zhtml_unescape(dec, sizeof(dec), enc, en);
  CHECK(dn == 256 && memcmp(dec, all, 256) == 0);
}

static void test_err(void) {
  char buf[32];
  static const char *BAD[] = {
      "&", "&amp", "&nope;", "&;", "&#;", "&#x;", "&#xG;", "&#x41",
      "&#1114112;",  /* > U+10FFFF */
      "&#55296;",    /* lone surrogate 0xD800 */
      "&#1;",        /* C0 control */
      "&#127;",      /* DEL */
      "&#99999999999;", /* absurd digit run */
      "&amp;&",      /* trailing bare & */
  };
  size_t i;
  for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
    CHECK(zhtml_unescape(buf, sizeof(buf), BAD[i], strlen(BAD[i])) ==
          SIZE_MAX);
  /* Over-long input. */
  {
    static char big[ZHTML_MAX + 2];
    memset(big, 'a', ZHTML_MAX + 1);
    big[ZHTML_MAX + 1] = '\0';
    CHECK(zhtml_escape(buf, sizeof(buf), big, ZHTML_MAX + 1) ==
          SIZE_MAX);
    CHECK(zhtml_unescape(buf, sizeof(buf), big, ZHTML_MAX + 1) ==
          SIZE_MAX);
  }
}

static void test_trunc(void) {
  char small[6];
  size_t need = zhtml_escape(small, sizeof(small), "a<b>c", 5);
  CHECK(need == 11); /* a&lt;b&gt;c */
  CHECK(strlen(small) == 5 && memcmp(small, "a&lt;", 5) == 0);
  need = zhtml_unescape(small, sizeof(small), "a&lt;b&gt;c", 11);
  CHECK(need == 5 && strcmp(small, "a<b>c") == 0);
  CHECK(zhtml_escape(NULL, 0, "a&b", 3) == 7);
  CHECK(zhtml_unescape(NULL, 0, "a&amp;b", 7) == 3);
}

static void test_null(void) {
  char buf[8] = "xxxxxxx";
  CHECK(zhtml_escape(buf, sizeof(buf), NULL, 2) == SIZE_MAX);
  CHECK(zhtml_escape(buf, sizeof(buf), NULL, 0) == 0);
  CHECK(zhtml_unescape(buf, sizeof(buf), NULL, 2) == SIZE_MAX);
  CHECK(zhtml_unescape(buf, sizeof(buf), NULL, 0) == 0);
}

static uint64_t rng_state = 0xF1A2B3C4D5E60718ull;
static uint64_t rng_next(void) {
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return rng_state;
}

static void test_fuzz(void) {
  int trial;
  for (trial = 0; trial < 3000; trial++) {
    unsigned char src[96];
    char enc[600], dec[96];
    size_t n = rng_next() % 96, i, en, dn;
    /* bias toward special chars */
    for (i = 0; i < n; i++) {
      uint64_t r = rng_next() % 8;
      src[i] = r == 0 ? '&' : r == 1 ? '<' : r == 2 ? '>' : r == 3 ? '"'
               : r == 4 ? '\''
                        : (unsigned char)(rng_next() % 256);
    }
    en = zhtml_escape(enc, sizeof(enc), src, n);
    CHECK(en != SIZE_MAX);
    /* escaped output contains no raw specials and always unescapes */
    for (i = 0; i < en; i++)
      if (enc[i] == '&') CHECK(i + 1 < en);
    dn = zhtml_unescape(dec, sizeof(dec), enc, en);
    CHECK(dn == n && (n == 0 || memcmp(dec, src, n) == 0));
    /* mutate one byte of the escaped text: decode must not crash */
    if (en > 0) {
      size_t pos = rng_next() % en;
      char save = enc[pos];
      enc[pos] = (char)(rng_next() % 256);
      (void)zhtml_unescape(dec, sizeof(dec), enc, en);
      enc[pos] = save;
    }
  }
}

static void test_numeric_leading_zero_range(void) {
  static const char *rows[] = {"&#000000065;", "&#x000000041;"};
  char out[8];
  for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    size_t n = zhtml_unescape(out, sizeof out, rows[i], strlen(rows[i]));
    CHECK(n == 1 && out[0] == 'A' && out[1] == 0);
  }
  static char largest[ZHTML_MAX];
  largest[0] = '&'; largest[1] = '#';
  memset(largest + 2, '0', sizeof largest - 5);
  largest[sizeof largest - 3] = '6';
  largest[sizeof largest - 2] = '5';
  largest[sizeof largest - 1] = ';';
  CHECK(zhtml_unescape(out, sizeof out, largest, sizeof largest) == 1 &&
        out[0] == 'A' && out[1] == 0);
}

static int cli_case(const void *data, size_t len, char **args, int argc,
                    int status, const void *want, size_t want_len) {
  FILE *source = tmpfile(), *output = tmpfile();
  int bad = 1;
  if (!source || !output) goto cleanup;
  if (fwrite(data, 1, len, source) != len || fflush(source) != 0) goto cleanup;
  rewind(source);
  cli_source = source; cli_sink = output;
  if (zhtml_cli_main(argc, args) != status) goto cleanup;
  if (want) {
    rewind(output);
    unsigned char got[2 * ZHTML_MAX + 128];
    size_t n = fread(got, 1, sizeof got, output);
    if (ferror(output) || n != want_len || memcmp(got, want, n) != 0) goto cleanup;
  }
  bad = 0;
cleanup:
  if (source && fclose(source) != 0) bad = 1;
  if (output && fclose(output) != 0) bad = 1;
  return bad;
}

static int cli_unescape(const void *data, size_t len, int status,
                        const void *want, size_t want_len) {
  char *args[] = {"zhtml", "unescape", NULL};
  return cli_case(data, len, args, 2, status, want, want_len);
}

static void test_cli_splits(void) {
  const char *entities[] = {"&amp;", "&lt;", "&gt;", "&quot;", "&apos;",
                            "&#65;", "&#128512;", "&#x1F600;"};
  unsigned char text[3 * 8192 + 64], want[sizeof text];
  for (size_t e = 0; e < sizeof entities / sizeof entities[0]; e++) {
    size_t n = strlen(entities[e]);
    for (size_t split = 1; split < n; split++) {
      size_t start = 8192 - split;
      memset(text, 'a', sizeof text);
      text[10] = 0; /* Raw bytes before the split entity must survive. */
      memcpy(text + start, entities[e], n);
      memcpy(text + start + n, "&lt;Z", 5);
      size_t len = sizeof text;
      size_t decoded = zhtml_unescape((char *)want, sizeof want, text, len);
      CHECK(decoded != SIZE_MAX && decoded < sizeof want);
      if (decoded != SIZE_MAX && decoded < sizeof want)
        CHECK(cli_unescape(text, len, 0, want, decoded) == 0);
    }
  }
}

static void test_cli_entity_bounds(void) {
  static unsigned char text[2 * ZHTML_MAX + 16];
  text[0] = 'P'; text[1] = '&'; text[2] = '#';
  memset(text + 3, '0', ZHTML_MAX - 5);
  text[ZHTML_MAX - 2] = '6'; text[ZHTML_MAX - 1] = '5';
  text[ZHTML_MAX] = ';'; text[ZHTML_MAX + 1] = 'Q';
  CHECK(cli_unescape(text, ZHTML_MAX + 2, 0, "PAQ", 3) == 0);
  memmove(text + ZHTML_MAX + 1, text + ZHTML_MAX, 2);
  text[ZHTML_MAX] = '0'; /* One byte beyond the entity bound. */
  CHECK(cli_unescape(text, ZHTML_MAX + 3, 1, NULL, 0) == 0);
  memset(text, 'x', sizeof text);
  CHECK(cli_unescape(text, sizeof text, 0, text, sizeof text) == 0);
  const char *bad[] = {"&", "&#", "&#x", "&amp", "&#65", "&#x41",
                        "&unknown;", "&bad&amp;", "&bad;&amp"};
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
    CHECK(cli_unescape(bad[i], strlen(bad[i]), 1, NULL, 0) == 0);
}

static void test_cli_controls(void) {
  char *escape[] = {"zhtml", "escape", NULL};
  CHECK(cli_case("<&", 2, escape, 2, 0, "&lt;&amp;", 9) == 0);
  char *argv[] = {"zhtml", "unescape", "&amp;", "&#65;", NULL};
  CHECK(cli_case("", 0, argv, 4, 0, "&\nA\n", 4) == 0);
  char *escaped[] = {"zhtml", "escape", "<&", NULL};
  CHECK(cli_case("", 0, escaped, 3, 0, "&lt;&amp;\n", 10) == 0);
}

static void test_cli_read_error(void) {
#if defined(_WIN32)
  FILE *source = fopen("NUL", "w");
#else
  FILE *source = fopen("/dev/null", "w");
#endif
  FILE *output = tmpfile();
  if (source && output) {
    cli_source = source; cli_sink = output;
    char *args[] = {"zhtml", "unescape", NULL};
    CHECK(zhtml_cli_main(2, args) == 1);
    CHECK(ferror(source) && ftell(output) == 0);
  } else CHECK(false);
  if (source) CHECK(fclose(source) == 0);
  if (output) CHECK(fclose(output) == 0);
}

static void test_cli_output_errors(void) {
  char *args[] = {"zhtml", "escape", "ok", NULL};
  fail_cli_flush = 1;
  CHECK(cli_case("", 0, args, 3, 1, NULL, 0) == 0);
  fail_cli_flush = 0;
  fail_cli_newline = 1;
  CHECK(cli_case("", 0, args, 3, 1, NULL, 0) == 0);
  fail_cli_newline = 0;
  CHECK(cli_case("", 0, args, 3, 0, "ok\n", 3) == 0);
  char *stream[] = {"zhtml", "escape", NULL};
  fail_cli_flush = 1;
  CHECK(cli_case("", 0, stream, 2, 1, NULL, 0) == 0);
  fail_cli_flush = 0;
}

static void test_cli_expanded_argument(void) {
  static char input[ZHTML_MAX + 1];
  memset(input, '"', ZHTML_MAX);
  char *args[] = {"zhtml", "escape", input, NULL};
  cli_source = tmpfile(); cli_sink = tmpfile();
  if (cli_source && cli_sink) {
    CHECK(zhtml_cli_main(3, args) == 0);
    CHECK(ftell(cli_sink) == (long)(6 * ZHTML_MAX + 1));
    rewind(cli_sink);
    for (size_t i = 0; i < ZHTML_MAX; i++) {
      char entity[6];
      CHECK(fread(entity, 1, sizeof entity, cli_sink) == sizeof entity);
      CHECK(memcmp(entity, "&quot;", sizeof entity) == 0);
    }
    CHECK(fgetc(cli_sink) == '\n' && fgetc(cli_sink) == EOF);
  } else CHECK(false);
  if (cli_source) CHECK(fclose(cli_source) == 0);
  if (cli_sink) CHECK(fclose(cli_sink) == 0);
}

static void test_byte_bounds(void) {
  char out[8];
  const unsigned char bytes[] = {0, 0x80, 0xff, '&'};
  CHECK(zhtml_escape(out, sizeof out, bytes, sizeof bytes) == 8);
  CHECK(memcmp(out, "\0\x80\xff&amp", 7) == 0 && out[7] == 0);
  CHECK(zhtml_escape(NULL, 0, bytes, SIZE_MAX) == SIZE_MAX);
  CHECK(zhtml_unescape(NULL, 0, bytes, SIZE_MAX) == SIZE_MAX);
  char one = 'x';
  CHECK(zhtml_escape(&one, 1, "&", 1) == 5 && one == 0);
  CHECK(zhtml_unescape(&one, 1, "&#x10ffff;", 10) == 4 && one == 0);
}

#if defined(_WIN32)
struct win_cli_fds {
  int input[2], output[2], saved[2], mode[2];
};

static bool win_cli_restore(struct win_cli_fds *f) {
  bool ok = true;
  for (int i = 0; i < 2; i++) {
    if (f->saved[i] < 0) continue;
    if (_dup2(f->saved[i], i) != 0) ok = false;
    if (f->mode[i] != -1 && _setmode(i, f->mode[i]) == -1) ok = false;
    if (_close(f->saved[i]) != 0) ok = false;
    f->saved[i] = -1;
  }
  return ok;
}

static void win_cli_close(struct win_cli_fds *f) {
  for (int i = 0; i < 2; i++) {
    if (f->input[i] >= 0) _close(f->input[i]);
    if (f->output[i] >= 0) _close(f->output[i]);
  }
}

static bool win_cli_redirect(struct win_cli_fds *f, const void *data, unsigned n) {
  if (_pipe(f->input, 256, _O_BINARY | _O_NOINHERIT) != 0) return false;
  if (_pipe(f->output, 256, _O_BINARY | _O_NOINHERIT) != 0) return false;
  if (_write(f->input[1], data, n) != (int)n) return false;
  if (_close(f->input[1]) != 0) return false;
  f->input[1] = -1;
  for (int i = 0; i < 2; i++) {
    f->saved[i] = _dup(i);
    if (f->saved[i] < 0) return false;
    f->mode[i] = _setmode(i, _O_TEXT);
    if (f->mode[i] == -1) return false;
  }
  if (_dup2(f->input[0], 0) != 0 || _dup2(f->output[1], 1) != 0) return false;
  return _setmode(0, _O_TEXT) != -1 && _setmode(1, _O_TEXT) != -1;
}

static int win_cli_binary(const char *exe, const char *operation,
                           const void *data, unsigned n,
                           const void *want, size_t want_len) {
  struct win_cli_fds f = {{-1, -1}, {-1, -1}, {-1, -1}, {-1, -1}};
  int bad = 1;
  if (fflush(real_sink()) != 0) return 1;
  if (!win_cli_redirect(&f, data, n)) goto cleanup;
  const char *args[] = {"zhtml-test", "--cli", operation, NULL};
  intptr_t rc = _spawnv(_P_WAIT, exe, args);
  if (!win_cli_restore(&f)) goto cleanup;
  if (_close(f.output[1]) != 0) goto cleanup;
  f.output[1] = -1;
  unsigned char got[128];
  int size = _read(f.output[0], got, sizeof got);
  if (rc == 0 && size >= 0 && (size_t)size == want_len &&
      memcmp(got, want, want_len) == 0) bad = 0;
cleanup:
  if (!win_cli_restore(&f)) bad = 1;
  win_cli_close(&f);
  return bad;
}

static void test_cli_binary_process(const char *exe) {
  static const unsigned char raw[] = {'A', 0, '\r', '\n', 0x1a, 'B', '&', '\n'};
  static const unsigned char encoded[] = {'A', 0, '\r', '\n', 0x1a,
                                         'B', '&', 'a', 'm', 'p', ';', '\n'};
  CHECK(win_cli_binary(exe, "unescape", encoded, sizeof encoded,
                       raw, sizeof raw) == 0);
  CHECK(win_cli_binary(exe, "escape", raw, sizeof raw,
                       encoded, sizeof encoded) == 0);
}
#endif

int main(int argc, char **argv) {
#if defined(_WIN32)
  if (argc == 3 && strcmp(argv[1], "--cli") == 0) {
    cli_source = real_source(); cli_sink = real_sink();
    char *args[] = {argv[0], argv[2], NULL};
    return zhtml_cli_main(2, args);
  }
  test_cli_binary_process(argv[0]);
#else
  (void)argc; (void)argv;
#endif
  test_cli_splits();
  test_cli_entity_bounds();
  test_cli_controls();
  test_cli_read_error();
  test_cli_output_errors();
  test_cli_expanded_argument();
  test_byte_bounds();
  test_numeric_leading_zero_range();
  test_kat();
  test_roundtrip();
  test_err();
  test_trunc();
  test_null();
  test_fuzz();
  if (g_fail) {
    fprintf(stderr, "test_zhtml: FAILURES\n");
    return 1;
  }
  printf("test_zhtml: all groups passed (kat roundtrip err trunc null fuzz)\n");
  return 0;
}
