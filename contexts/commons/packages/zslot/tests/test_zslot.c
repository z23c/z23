/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zslot born-red suite. Exits nonzero if any check fails. */

#include "zslot/zslot.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <float.h>
#include <limits.h>
#include <math.h>

static int failures;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static unsigned char store[4096];

static void test_init(void)
{
    zslot t;
    CHECK(zslot_storage_bytes(4, 4) >= 4u * 16u);
    CHECK(zslot_storage_bytes(0, 4) == 0);
    CHECK(!zslot_init(NULL, store, sizeof(store), 4));
    CHECK(!zslot_init(&t, NULL, sizeof(store), 4));
    CHECK(!zslot_init(&t, store, 7, 4));
    CHECK(zslot_init(&t, store, sizeof(store), sizeof(uint32_t)));
    CHECK(zslot_cap(&t) >= 1);
    CHECK(zslot_live(&t) == 0);
    CHECK(zslot_live(NULL) == 0);
    CHECK(zslot_cap(NULL) == 0);
}

static void test_insert_get_remove(void)
{
    zslot t;
    CHECK(zslot_init(&t, store, sizeof(store), sizeof(uint32_t)));
    uint32_t a = 11, b = 22, c = 33;
    zslot_id ia = zslot_insert(&t, &a);
    zslot_id ib = zslot_insert(&t, &b);
    zslot_id ic = zslot_insert(&t, &c);
    CHECK(ia != ZSLOT_INVALID && ib != ZSLOT_INVALID && ic != ZSLOT_INVALID);
    CHECK(ia != ib && ib != ic && ia != ic);
    CHECK(zslot_live(&t) == 3);
    CHECK(zslot_id_generation(ia) == 1);
    CHECK(*((uint32_t *)zslot_get(&t, ia)) == 11);
    CHECK(*((uint32_t *)zslot_get(&t, ib)) == 22);
    CHECK(*((const uint32_t *)zslot_get_const(&t, ic)) == 33);
    CHECK(zslot_contains(&t, ia));
    CHECK(zslot_remove(&t, ib));
    CHECK(!zslot_contains(&t, ib));
    CHECK(zslot_get(&t, ib) == NULL);
    CHECK(zslot_live(&t) == 2);
    CHECK(!zslot_remove(&t, ib)); /* double-remove */
    CHECK(*((uint32_t *)zslot_get(&t, ia)) == 11);
    CHECK(*((uint32_t *)zslot_get(&t, ic)) == 33);
}

static void test_stale_and_reuse(void)
{
    zslot t;
    CHECK(zslot_init(&t, store, sizeof(store), sizeof(uint32_t)));
    uint32_t v = 7;
    zslot_id id = zslot_insert(&t, &v);
    uint32_t idx = zslot_id_index(id);
    CHECK(zslot_remove(&t, id));
    uint32_t w = 8;
    zslot_id id2 = zslot_insert(&t, &w);
    CHECK(id2 != ZSLOT_INVALID);
    CHECK(zslot_id_index(id2) == idx);
    CHECK(zslot_id_generation(id2) == zslot_id_generation(id) + 2);
    CHECK(zslot_get(&t, id) == NULL); /* stale generation */
    CHECK(*((uint32_t *)zslot_get(&t, id2)) == 8);
}

static void test_exhaust_and_null(void)
{
    unsigned char tiny[64];
    zslot t;
    CHECK(zslot_init(&t, tiny, sizeof(tiny), sizeof(uint32_t)));
    uint32_t cap = zslot_cap(&t);
    CHECK(cap >= 1 && cap <= 8);
    zslot_id ids[8];
    uint32_t val = 1;
    uint32_t n = 0;
    for (; n < cap; n++) {
        val = n + 1;
        ids[n] = zslot_insert(&t, &val);
        CHECK(ids[n] != ZSLOT_INVALID);
    }
    CHECK(zslot_insert(&t, &val) == ZSLOT_INVALID);
    CHECK(zslot_live(&t) == cap);
    CHECK(zslot_insert(NULL, &val) == ZSLOT_INVALID);
    CHECK(zslot_insert(&t, NULL) == ZSLOT_INVALID);
    CHECK(!zslot_remove(NULL, ids[0]));
    CHECK(!zslot_remove(&t, ZSLOT_INVALID));
    CHECK(!zslot_remove(&t, ((zslot_id)1 << 32) | 999u));
    CHECK(zslot_get(NULL, ids[0]) == NULL);
    CHECK(zslot_contains(NULL, ids[0]) == false);
}

static uint32_t visit_sum;
static uint32_t visit_n;

static void visit_add(zslot_id id, void *value, void *ctx)
{
    (void)id;
    (void)ctx;
    visit_n++;
    visit_sum += *(uint32_t *)value;
}

static void test_each(void)
{
    zslot t;
    CHECK(zslot_init(&t, store, sizeof(store), sizeof(uint32_t)));
    uint32_t a = 1, b = 2, c = 4;
    zslot_id ia = zslot_insert(&t, &a);
    zslot_id ib = zslot_insert(&t, &b);
    zslot_id ic = zslot_insert(&t, &c);
    CHECK(zslot_remove(&t, ib));
    visit_sum = 0;
    visit_n = 0;
    uint32_t n = zslot_each(&t, visit_add, NULL);
    CHECK(n == 2 && visit_n == 2 && visit_sum == 5);
    CHECK(zslot_each(NULL, visit_add, NULL) == 0);
    CHECK(zslot_each(&t, NULL, NULL) == 2);
    (void)ia;
    (void)ic;
}

static void test_zero_size_tokens(void)
{
    zslot t;
    CHECK(zslot_init(&t, store, sizeof(store), 0));
    zslot_id a = zslot_insert(&t, NULL);
    zslot_id b = zslot_insert(&t, NULL);
    CHECK(a != ZSLOT_INVALID && b != ZSLOT_INVALID && a != b);
    CHECK(zslot_contains(&t, a) && zslot_contains(&t, b));
    CHECK(zslot_get(&t, a) != NULL);
    CHECK(zslot_remove(&t, a));
    CHECK(!zslot_contains(&t, a));
    CHECK(zslot_contains(&t, b));
}

static void test_independent_payloads(void)
{
    zslot t;
    CHECK(zslot_init(&t, store, sizeof(store), 8));
    unsigned char x[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    unsigned char y[8] = {8, 7, 6, 5, 4, 3, 2, 1};
    zslot_id ix = zslot_insert(&t, x);
    zslot_id iy = zslot_insert(&t, y);
    CHECK(memcmp(zslot_get(&t, ix), x, 8) == 0);
    CHECK(memcmp(zslot_get(&t, iy), y, 8) == 0);
    memset(zslot_get(&t, ix), 0xAA, 8);
    CHECK(memcmp(zslot_get(&t, iy), y, 8) == 0);
}

static void test_cli(void);
static void test_spatial(void);

int main(void)
{
    test_cli();
    test_init();
    test_insert_get_remove();
    test_stale_and_reuse();
    test_exhaust_and_null();
    test_each();
    test_zero_size_tokens();
    test_independent_payloads();
    test_spatial();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    puts("zslot: all tests passed");
    return 0;
}

static FILE *cli_source, *cli_sink, *cli_errors, *cli_failure_sink;
static size_t cli_flushes, cli_writes, cli_fail_write;
static bool cli_read_fault, cli_stale_errno;
static FILE *real_stdin(void) { return stdin; }
static FILE *real_stdout(void) { return stdout; }
static FILE *real_stderr(void) { return stderr; }
static FILE *cli_output(void) {
    cli_writes++;
    if (cli_fail_write && cli_writes >= cli_fail_write) cli_sink = cli_failure_sink;
    return cli_sink;
}
[[maybe_unused]] static int cli_flush(FILE *stream) {
    if (stream == cli_sink) cli_flushes++;
    return fflush(stream);
}
[[maybe_unused]] static int cli_error(FILE *stream) {
    return (stream == cli_source && cli_read_fault) || ferror(stream);
}
#undef stdin
#undef stdout
#undef stderr
#define stdin cli_source
#define stdout cli_sink
#define stderr cli_errors
#define printf(...) fprintf(cli_output(), __VA_ARGS__)
#define puts(text) fprintf(cli_output(), "%s\n", (text))
#define fflush cli_flush
#define ferror cli_error
#define store embedded_store
#define main embedded_cli_main
#include "../app/main.c"
#undef main
#undef store
#undef ferror
#undef fflush
#undef puts
#undef printf
#undef stdin
#undef stdout
#undef stderr
#define stdin real_stdin()
#define stdout real_stdout()
#define stderr real_stderr()

static FILE *required_stream(FILE *stream) {
    if (!stream) { fprintf(stderr, "zslot CLI fixture setup failed\n"); exit(2); }
    return stream;
}
static FILE *cli_input(const char *text) {
    FILE *source = required_stream(tmpfile());
    if (fputs(text, source) < 0 || fflush(source) != 0) exit(2);
    rewind(source);
    return source;
}
static int cli_invoke(FILE *source, FILE *sink, FILE *errors, const char *arg) {
    cli_source = source;
    cli_sink = sink;
    cli_errors = errors;
    cli_writes = cli_flushes = 0;
    char *args[] = {"zslot", (char *)arg, NULL};
    if (cli_stale_errno) errno = ERANGE;
    int rc = embedded_cli_main(arg ? 2 : 1, args);
    cli_source = stdin;
    cli_sink = stdout;
    cli_errors = stderr;
    return rc;
}
static void cli_bytes(FILE *stream, const char *want) {
    char bytes[1024];
    rewind(stream);
    size_t n = fread(bytes, 1, sizeof bytes, stream);
    if (n != strlen(want) || memcmp(bytes, want, n) != 0)
        fprintf(stderr, "CLI bytes expected=%s actual=%.*s\n", want, (int)n, bytes);
    CHECK(!ferror(stream) && n == strlen(want) && !memcmp(bytes, want, n));
}
static void cli_case(const char *cap, const char *ops, int status, const char *want) {
    FILE *source = cli_input(ops), *sink = required_stream(tmpfile());
    FILE *errors = required_stream(tmpfile());
    CHECK(cli_invoke(source, sink, errors, cap) == status);
    if (!*want) CHECK(cli_flushes == 0);
    cli_bytes(sink, want);
    CHECK(fclose(source) == 0 && fclose(sink) == 0 && fclose(errors) == 0);
}
static void cli_bad_field(const char *text, char op) {
    char ops[256];
    int n = snprintf(ops, sizeof ops, "n\n%c %s\n", op, text);
    if (n < 0 || (size_t)n >= sizeof ops) exit(2);
    cli_case("2", ops, 2, "n -> live 0/2\n");
}
static void cli_numeric_errors(void) {
    const char *bad[] = {"", " \t", "junk!", "1junk", "1 ", "-1",
        "999999999999999999999999999999999999"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        cli_case(bad[i], "", 2, "");
        cli_bad_field(bad[i], 'i');
        cli_bad_field(bad[i], 'g');
        cli_bad_field(bad[i], 'r');
    }
    char negative_ulong[64], negative_hex[64];
    snprintf(negative_ulong, sizeof negative_ulong, "-%lu", ULONG_MAX);
    snprintf(negative_hex, sizeof negative_hex, "-%llx", ULLONG_MAX);
    cli_case(negative_ulong, "", 2, "");
    cli_bad_field(negative_ulong, 'i');
    cli_bad_field(negative_hex, 'g');
    cli_bad_field(negative_hex, 'r');
    cli_bad_field("4294967296", 'i');
    cli_bad_field("10000000000000000", 'g');
    cli_bad_field("10000000000000000", 'r');
    cli_case("0", "", 2, "");
    cli_case("257", "", 2, "");
}
static void cli_normal(void) {
    cli_stale_errno = true;
    cli_case(" \t+1", "i 4294967295\ng +0x100000000\nr 100000000\ng 100000000\ni -0\nn\n", 0,
        "i 4294967295 -> 0000000100000000\ng 0000000100000000 -> 4294967295\nr 0000000100000000 -> ok\ng 0000000100000000 -> MISS\ni 0 -> 0000000300000000\nn -> live 1/1\n");
    cli_stale_errno = false;
    cli_case("1", "g -0\nr 0\ng ffffffffffffffff\n", 0,
        "g 0000000000000000 -> MISS\nr 0000000000000000 -> rejected\ng ffffffffffffffff -> MISS\n");
    cli_case("1", "", 0, "");
    cli_case("1", "#comment\n\n", 0, "");
    cli_case(NULL, "", 2, "");
    cli_case("selftest", "", 0, "ok: stale-miss live=3 reused-index=1 gen 1 -> 3\n");
}
static void cli_read_errors(void) {
    cli_read_fault = true;
    cli_case("1", "n\n", 1, "n -> live 0/1\n");
    cli_read_fault = false;
#ifdef _WIN32
    FILE *source = required_stream(fopen("NUL", "w"));
#else
    FILE *source = required_stream(fopen("/dev/null", "w"));
#endif
    FILE *sink = required_stream(tmpfile()), *errors = required_stream(tmpfile());
    CHECK(cli_invoke(source, sink, errors, "1") == 1 && cli_flushes == 0 && ftell(sink) == 0);
    CHECK(fclose(source) == 0 && fclose(sink) == 0 && fclose(errors) == 0);
}
static void cli_sink_failure(const char *arg, const char *ops, size_t target, bool buffered) {
#ifdef _WIN32
    const char *null_path = "NUL";
#else
    const char *null_path = "/dev/null";
#endif
    FILE *source = cli_input(ops), *sink = required_stream(tmpfile());
    FILE *errors = required_stream(tmpfile());
    FILE *bad = required_stream(fopen(buffered ? "/dev/full" : null_path, buffered ? "w" : "r"));
    char buffer[4096];
    if (buffered && setvbuf(bad, buffer, _IOFBF, sizeof buffer) != 0) exit(2);
    cli_failure_sink = bad;
    cli_fail_write = target;
    CHECK(cli_invoke(source, sink, errors, arg) == 1);
    cli_fail_write = 0;
    cli_failure_sink = NULL;
    CHECK(ferror(bad));
    char diagnostic[256];
    rewind(errors);
    size_t n = fread(diagnostic, 1, sizeof diagnostic - 1, errors);
    diagnostic[n] = '\0';
    CHECK(!ferror(errors) && strstr(diagnostic, "output write failed") != NULL);
    CHECK(fclose(source) == 0 && fclose(sink) == 0 && fclose(errors) == 0);
    (void)fclose(bad);
}
static void cli_output_errors(void) {
    const struct { const char *arg, *ops; size_t target; } rows[] = {
        {"1", "i 7\n", 1}, {"1", "i 7\ni 8\n", 2},
        {"1", "g 0\n", 1}, {"1", "i 7\ng 100000000\n", 2},
        {"1", "r 0\n", 1}, {"1", "i 7\nr 100000000\n", 2},
        {"1", "n\n", 1}, {"selftest", "", 1},
        {"1", "n\ni junk\n", 1}
    };
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        cli_sink_failure(rows[i].arg, rows[i].ops, rows[i].target, false);
#ifdef __linux__
        cli_sink_failure(rows[i].arg, rows[i].ops, rows[i].target, true);
#endif
    }
}
static void test_cli(void) {
    cli_numeric_errors();
    cli_normal();
    cli_read_errors();
    cli_output_errors();
}

/* ---- spatial structures -----------------------------------------------
 * Morton codes, radix sort, sparse set and min-heap. Every input comes
 * from a fixed-sequence mixer, so a run is reproducible bit for bit. */

static uint64_t spatial_state = 0x9e3779b97f4a7c15ULL;

/* Deterministic mixer for test inputs only. Not a cryptographic
 * generator, and not part of the library. */
static uint64_t spatial_next(void)
{
    uint64_t z = (spatial_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

/* Plain bit-loop Morton code used to cross-check the encoders. */
static uint64_t morton_ref(uint32_t x, uint32_t y, uint32_t z, unsigned bits)
{
    uint64_t code = 0;
    for (unsigned i = 0; i < bits; i++) {
        code |= (uint64_t)((x >> i) & 1u) << (3u * i);
        code |= (uint64_t)((y >> i) & 1u) << (3u * i + 1u);
        code |= (uint64_t)((z >> i) & 1u) << (3u * i + 2u);
    }
    return code;
}

static bool morton_roundtrip32(uint32_t x, uint32_t y, uint32_t z)
{
    uint32_t rx = 1, ry = 2, rz = 3;
    uint32_t code = zslot_morton3d_encode32(x, y, z);
    zslot_morton3d_decode32(code, &rx, &ry, &rz);
    return code == (uint32_t)morton_ref(x, y, z, 10) && rx == x && ry == y && rz == z;
}

static bool morton_roundtrip64(uint32_t x, uint32_t y, uint32_t z)
{
    uint32_t rx = 1, ry = 2, rz = 3;
    uint64_t code = zslot_morton3d_encode64(x, y, z);
    zslot_morton3d_decode64(code, &rx, &ry, &rz);
    return code == morton_ref(x, y, z, 21) && rx == x && ry == y && rz == z;
}

static void test_morton_known(void)
{
    CHECK(zslot_morton3d_encode32(0, 0, 0) == 0u);
    CHECK(zslot_morton3d_encode32(1, 0, 0) == 1u);
    CHECK(zslot_morton3d_encode32(0, 1, 0) == 2u);
    CHECK(zslot_morton3d_encode32(0, 0, 1) == 4u);
    CHECK(zslot_morton3d_encode32(1, 1, 1) == 7u);
    CHECK(zslot_morton3d_encode32(2, 0, 0) == 8u);
    CHECK(zslot_morton3d_encode32(1, 2, 3) == 53u);
    CHECK(zslot_morton3d_encode32(1023u, 0, 0) == 0x09249249u);
    CHECK(zslot_morton3d_encode32(0, 1023u, 0) == 0x12492492u);
    CHECK(zslot_morton3d_encode32(0, 0, 1023u) == 0x24924924u);
    CHECK(zslot_morton3d_encode32(1023u, 1023u, 1023u) == 0x3fffffffu);
    /* Bits above the range are ignored, not rejected. */
    CHECK(zslot_morton3d_encode32(1031u, 0, 0) == zslot_morton3d_encode32(7u, 0, 0));
    CHECK(zslot_morton3d_encode32(0xffffffffu, 0, 0) == 0x09249249u);

    CHECK(zslot_morton3d_encode64(0, 0, 0) == 0u);
    CHECK(zslot_morton3d_encode64(1, 0, 0) == 1u);
    CHECK(zslot_morton3d_encode64(0, 1, 0) == 2u);
    CHECK(zslot_morton3d_encode64(0, 0, 1) == 4u);
    CHECK(zslot_morton3d_encode64(1, 1, 1) == 7u);
    CHECK(zslot_morton3d_encode64(2, 0, 0) == 8u);
    CHECK(zslot_morton3d_encode64(1, 2, 3) == 53u);
    CHECK(zslot_morton3d_encode64(2097151u, 0, 0) == 0x1249249249249249ULL);
    CHECK(zslot_morton3d_encode64(0, 2097151u, 0) == 0x2492492492492492ULL);
    CHECK(zslot_morton3d_encode64(0, 0, 2097151u) == 0x4924924924924924ULL);
    CHECK(zslot_morton3d_encode64(2097151u, 2097151u, 2097151u) == 0x7fffffffffffffffULL);
    CHECK(zslot_morton3d_encode64(2097159u, 0, 0) == zslot_morton3d_encode64(7u, 0, 0));
    CHECK(zslot_morton3d_encode64(0xffffffffu, 0, 0) == 0x1249249249249249ULL);
}

/* Each single input bit must land on its own output position. The
 * encoders are pure bit permutations, so this plus the multi-bit
 * round trips below pins every constant. */
static void test_morton_bit_positions(void)
{
    bool ok32 = true, ok64 = true;
    for (unsigned i = 0; i < 10u; i++) {
        uint32_t bit = 1u << i;
        ok32 = zslot_morton3d_encode32(bit, 0, 0) == (1u << (3u * i)) && ok32;
        ok32 = zslot_morton3d_encode32(0, bit, 0) == (1u << (3u * i + 1u)) && ok32;
        ok32 = zslot_morton3d_encode32(0, 0, bit) == (1u << (3u * i + 2u)) && ok32;
    }
    for (unsigned i = 0; i < 21u; i++) {
        uint32_t bit = 1u << i;
        ok64 = zslot_morton3d_encode64(bit, 0, 0) == (1ULL << (3u * i)) && ok64;
        ok64 = zslot_morton3d_encode64(0, bit, 0) == (1ULL << (3u * i + 1u)) && ok64;
        ok64 = zslot_morton3d_encode64(0, 0, bit) == (1ULL << (3u * i + 2u)) && ok64;
    }
    CHECK(ok32);
    CHECK(ok64);
}

static void test_morton32_roundtrip(void)
{
    bool ok = true;
    /* Exhaustive on one axis, combined with every other axis value. */
    for (uint32_t v = 0; v < 1024u; v++)
        ok = morton_roundtrip32(v, v, 1023u - v) && ok;
    /* 10,000 mixed coordinates. */
    for (int i = 0; i < 10000; i++) {
        uint32_t x = (uint32_t)spatial_next() & 1023u;
        uint32_t y = (uint32_t)spatial_next() & 1023u;
        uint32_t z = (uint32_t)spatial_next() & 1023u;
        ok = morton_roundtrip32(x, y, z) && ok;
    }
    CHECK(ok);
}

static bool morton64_edges(void)
{
    static const uint32_t edge[] = {0u, 1u, 2u, 3u, 1048575u, 1048576u, 1048577u,
                                    2097148u, 2097149u, 2097150u, 2097151u};
    const uint32_t n = (uint32_t)(sizeof edge / sizeof edge[0]);
    bool ok = true;
    for (uint32_t i = 0; i < 21u; i++) {
        uint32_t bit = 1u << i, rest = 2097151u ^ bit;
        ok = morton_roundtrip64(bit, rest, bit) && morton_roundtrip64(rest, bit, rest) && ok;
    }
    for (uint32_t i = 0; i < n; i++)
        ok = morton_roundtrip64(edge[i], edge[(i * 3u + 1u) % n], edge[(i * 7u + 2u) % n]) && ok;
    return ok;
}

static void test_morton64_roundtrip(void)
{
    bool ok = morton64_edges();
    /* Every low 16-bit axis value, one axis at a time. */
    for (uint32_t v = 0; v < 65536u; v++)
        ok = morton_roundtrip64(v, v, v) && morton_roundtrip64(2097151u - v, v, v) && ok;
    /* 10,000 mixed coordinates across the full 21-bit range. */
    for (int i = 0; i < 10000; i++) {
        uint32_t x = (uint32_t)spatial_next() & 2097151u;
        uint32_t y = (uint32_t)spatial_next() & 2097151u;
        uint32_t z = (uint32_t)spatial_next() & 2097151u;
        ok = morton_roundtrip64(x, y, z) && ok;
    }
    CHECK(ok);
}

static void test_morton_decode_null(void)
{
    uint32_t x = 42;
    zslot_morton3d_decode32(zslot_morton3d_encode32(5, 6, 7), &x, NULL, NULL);
    CHECK(x == 5);
    x = 42;
    zslot_morton3d_decode64(zslot_morton3d_encode64(0, 0, 9), NULL, NULL, &x);
    CHECK(x == 9);
    zslot_morton3d_decode32(0xffffffffu, NULL, NULL, NULL);
    zslot_morton3d_decode64(0xffffffffffffffffULL, NULL, NULL, NULL);
}

static const double box_lo[3] = {-10.0, -10.0, -10.0};
static const double box_hi[3] = {10.0, 10.0, 10.0};

/* Sentinel above 2^63: no Morton code can ever equal it. */
#define QUANT_SENTINEL 0xfeedfacecafebeefULL

static bool quantize_is(const double p[3], uint64_t want)
{
    uint64_t code = QUANT_SENTINEL;
    return zslot_morton3d_quantize(p, box_lo, box_hi, &code) && code == want;
}

static bool quantize_rejected(const double p[3], const double lo[3],
                              const double hi[3])
{
    uint64_t code = QUANT_SENTINEL;
    bool ok = zslot_morton3d_quantize(p, lo, hi, &code);
    return !ok && code == QUANT_SENTINEL;
}

static void test_quantize_bounds(void)
{
    const double corner0[3] = {-10.0, -10.0, -10.0}, corner1[3] = {10.0, 10.0, 10.0};
    const double center[3] = {0.0, 0.0, 0.0}, quarter[3] = {-5.0, -5.0, -5.0};
    const double mixed[3] = {-10.0, 10.0, 0.0};
    CHECK(quantize_is(corner0, 0u));
    CHECK(quantize_is(corner1, 0x7fffffffffffffffULL));
    CHECK(quantize_is(center, zslot_morton3d_encode64(1048576u, 1048576u, 1048576u)));
    CHECK(quantize_is(quarter, zslot_morton3d_encode64(524288u, 524288u, 524288u)));
    CHECK(quantize_is(mixed, zslot_morton3d_encode64(0u, 2097151u, 1048576u)));

    /* A non-uniform box: x spans 2 units, y 100, z 1. */
    const double lo[3] = {-1.0, 100.0, 5.0}, hi[3] = {1.0, 200.0, 6.0};
    const double p[3] = {0.0, 150.0, 5.25};
    uint64_t code = 0;
    CHECK(zslot_morton3d_quantize(p, lo, hi, &code));
    CHECK(code == zslot_morton3d_encode64(1048576u, 1048576u, 524288u));

    /* Codes never decrease along any axis: the spread preserves order. */
    bool mono = true;
    uint64_t prev = 0;
    for (int i = 0; i <= 200; i++) {
        double q[3] = {-10.0, 10.0, -10.0 + i / 10.0};
        code = 0;
        mono = zslot_morton3d_quantize(q, box_lo, box_hi, &code) && code >= prev && mono;
        prev = code;
    }
    CHECK(mono);
    CHECK(prev == zslot_morton3d_encode64(0u, 2097151u, 2097151u));
}

static void test_quantize_rejects(void)
{
    const double mid[3] = {0.0, 0.0, 0.0};
    const double nan_p[3] = {NAN, 0.0, 0.0}, nan_z[3] = {0.0, 0.0, NAN};
    const double inf_p[3] = {INFINITY, 0.0, 0.0}, ninf_p[3] = {0.0, -INFINITY, 0.0};
    const double below[3] = {-10.000001, 0.0, 0.0}, above[3] = {0.0, 10.000001, 0.0};
    const double nan_lo[3] = {NAN, -10.0, -10.0}, inf_hi[3] = {10.0, INFINITY, 10.0};
    const double eq_lo[3] = {0.0, -10.0, -10.0}, eq_hi[3] = {0.0, 10.0, 10.0};
    const double rev_lo[3] = {5.0, -10.0, -10.0}, rev_hi[3] = {-5.0, 10.0, 10.0};
    uint64_t code = QUANT_SENTINEL;
    CHECK(quantize_rejected(nan_p, box_lo, box_hi));
    CHECK(quantize_rejected(nan_z, box_lo, box_hi));
    CHECK(quantize_rejected(inf_p, box_lo, box_hi));
    CHECK(quantize_rejected(ninf_p, box_lo, box_hi));
    CHECK(quantize_rejected(below, box_lo, box_hi));
    CHECK(quantize_rejected(above, box_lo, box_hi));
    CHECK(quantize_rejected(mid, nan_lo, box_hi));
    CHECK(quantize_rejected(mid, box_lo, inf_hi));
    CHECK(quantize_rejected(mid, eq_lo, eq_hi));
    CHECK(quantize_rejected(mid, rev_lo, rev_hi));
    /* Finite bounds whose width overflows to +inf. */
    const double huge_lo[3] = {-DBL_MAX, -DBL_MAX, -DBL_MAX};
    const double huge_hi[3] = {DBL_MAX, DBL_MAX, DBL_MAX};
    CHECK(quantize_rejected(mid, huge_lo, huge_hi));
    CHECK(!zslot_morton3d_quantize(NULL, box_lo, box_hi, &code));
    CHECK(code == QUANT_SENTINEL);
    CHECK(!zslot_morton3d_quantize(mid, NULL, box_hi, &code));
    CHECK(code == QUANT_SENTINEL);
    CHECK(!zslot_morton3d_quantize(mid, box_lo, NULL, &code));
    CHECK(code == QUANT_SENTINEL);
    CHECK(!zslot_morton3d_quantize(mid, box_lo, box_hi, NULL));
}

#define RADIX_N 16384u

static struct zslot_sort_item radix_a[RADIX_N], radix_b[RADIX_N];
static struct zslot_sort_item radix_c[RADIX_N], radix_d[RADIX_N];
static unsigned char radix_seen[RADIX_N];

static bool radix_sorted(const struct zslot_sort_item *a, size_t n)
{
    for (size_t i = 1; i < n; i++)
        if (a[i - 1u].key > a[i].key)
            return false;
    return true;
}

/* Sorted items must be a permutation of the originals, which each
 * carried their own index as value. */
static bool radix_permutation(const struct zslot_sort_item *sorted,
                              const struct zslot_sort_item *orig, size_t n)
{
    memset(radix_seen, 0, n);
    for (size_t i = 0; i < n; i++) {
        size_t v = sorted[i].value;
        if (v >= n || radix_seen[v] || orig[v].key != sorted[i].key)
            return false;
        radix_seen[v] = 1;
    }
    return true;
}

static bool radix_equal(const struct zslot_sort_item *a,
                        const struct zslot_sort_item *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (a[i].key != b[i].key || a[i].value != b[i].value)
            return false;
    return true;
}

static void test_radix_edges(void)
{
    struct zslot_sort_item one[1] = {{5, 7}}, tmp[1] = {{0, 0}};
    CHECK(zslot_radix_sort64(NULL, NULL, 0));
    CHECK(!zslot_radix_sort64(NULL, tmp, 1));
    CHECK(!zslot_radix_sort64(one, NULL, 1));
    CHECK(!zslot_radix_sort64(one, one, 1));
    CHECK(zslot_radix_sort64(one, tmp, 1));
    CHECK(one[0].key == 5 && one[0].value == 7);

    /* All keys equal: every pass is skipped and items stay put. */
    for (size_t i = 0; i < 100u; i++) {
        radix_a[i].key = 0x1122334455667788ULL;
        radix_a[i].value = (uint32_t)i;
    }
    memcpy(radix_c, radix_a, 100u * sizeof radix_a[0]);
    CHECK(zslot_radix_sort64(radix_a, radix_b, 100u));
    CHECK(memcmp(radix_a, radix_c, 100u * sizeof radix_a[0]) == 0);

    /* Reverse order, then sorting the sorted result moves nothing. */
    for (size_t i = 0; i < 1000u; i++) {
        radix_a[i].key = 999u - i;
        radix_a[i].value = (uint32_t)i;
    }
    CHECK(zslot_radix_sort64(radix_a, radix_b, 1000u));
    CHECK(radix_sorted(radix_a, 1000u));
    CHECK(radix_a[0].value == 999u && radix_a[999u].value == 0u);
    memcpy(radix_c, radix_a, 1000u * sizeof radix_a[0]);
    CHECK(zslot_radix_sort64(radix_a, radix_b, 1000u));
    CHECK(memcmp(radix_a, radix_c, 1000u * sizeof radix_a[0]) == 0);

    /* Full 64-bit range: zero, max, every single bit, every all-but-one. */
    for (unsigned i = 0; i < 64u; i++) {
        radix_a[2u * i].key = 1ULL << i;
        radix_a[2u * i].value = 2u * i;
        radix_a[2u * i + 1u].key = ~radix_a[2u * i].key;
        radix_a[2u * i + 1u].value = 2u * i + 1u;
    }
    radix_a[128].key = 0;
    radix_a[128].value = 128;
    radix_a[129].key = UINT64_MAX;
    radix_a[129].value = 129;
    memcpy(radix_c, radix_a, 130u * sizeof radix_a[0]);
    CHECK(zslot_radix_sort64(radix_a, radix_b, 130u));
    CHECK(radix_sorted(radix_a, 130u));
    CHECK(radix_permutation(radix_a, radix_c, 130u));
    CHECK(radix_a[0].key == 0 && radix_a[0].value == 128u);
    CHECK(radix_a[129].key == UINT64_MAX && radix_a[129].value == 129u);
}

static void test_radix_random(void)
{
    for (size_t i = 0; i < RADIX_N; i++) {
        radix_a[i].key = spatial_next();
        radix_a[i].value = (uint32_t)i;
    }
    memcpy(radix_c, radix_a, sizeof radix_a);
    CHECK(zslot_radix_sort64(radix_a, radix_b, RADIX_N));
    CHECK(radix_sorted(radix_a, RADIX_N));
    CHECK(radix_permutation(radix_a, radix_c, RADIX_N));

    /* Determinism: the same input through the other buffer pair must
     * reproduce the result bit for bit. */
    memcpy(radix_b, radix_c, sizeof radix_b);
    CHECK(zslot_radix_sort64(radix_b, radix_d, RADIX_N));
    CHECK(radix_equal(radix_a, radix_b, RADIX_N));
    CHECK(memcmp(radix_a, radix_b, sizeof radix_a) == 0);
    /* And sorting an already sorted copy again changes nothing. */
    CHECK(zslot_radix_sort64(radix_b, radix_d, RADIX_N));
    CHECK(memcmp(radix_a, radix_b, sizeof radix_a) == 0);
}

/* For every subset of "live" bytes, keys vary only in those bytes, so
 * the number of skipped passes and the ping-pong parity both vary over
 * all 256 combinations. */
static void test_radix_patterns(void)
{
    bool ok = true;
    for (unsigned live = 0; live < 256u; live++) {
        for (size_t i = 0; i < 1024u; i++) {
            uint64_t key = 0, mix = spatial_next();
            for (unsigned byte = 0; byte < 8u; byte++) {
                uint64_t part = (live >> byte) & 1u ? (mix >> (8u * byte)) & 0xffu : 0x5au;
                key |= part << (8u * byte);
            }
            radix_a[i].key = key;
            radix_a[i].value = (uint32_t)i;
        }
        memcpy(radix_c, radix_a, 1024u * sizeof radix_a[0]);
        ok = zslot_radix_sort64(radix_a, radix_b, 1024u) && radix_sorted(radix_a, 1024u) && ok;
        ok = radix_permutation(radix_a, radix_c, 1024u) && ok;
    }
    CHECK(ok);
}

static void test_radix_stability(void)
{
    /* 104 distinct keys, about 40 copies each, carried in every byte
     * position in turn. */
    for (size_t i = 0; i < 4096u; i++) {
        radix_a[i].key = (uint64_t)(i % 13u) << (8u * (i % 8u));
        radix_a[i].value = (uint32_t)i;
    }
    CHECK(zslot_radix_sort64(radix_a, radix_b, 4096u));
    CHECK(radix_sorted(radix_a, 4096u));
    bool stable = true;
    for (size_t i = 1; i < 4096u; i++)
        if (radix_a[i - 1u].key == radix_a[i].key && radix_a[i - 1u].value >= radix_a[i].value)
            stable = false;
    CHECK(stable);

    /* Every byte constant except the least significant one: a single
     * real pass, so the result must be copied back from scratch. Equal
     * keys keep their input order. */
    for (size_t i = 0; i < 1024u; i++) {
        radix_a[i].key = 0xaa00000000000000ULL | (uint64_t)(i % 5u);
        radix_a[i].value = (uint32_t)i;
    }
    CHECK(zslot_radix_sort64(radix_a, radix_b, 1024u));
    stable = radix_sorted(radix_a, 1024u);
    for (size_t i = 1; i < 1024u; i++)
        if (radix_a[i].key == radix_a[i - 1u].key)
            stable = stable && radix_a[i - 1u].value < radix_a[i].value;
    CHECK(stable);
}

static void test_sparse_set_init_errors(void)
{
    static uint32_t sparse[4], dense[4];
    struct zslot_sparse_set s;
    CHECK(!zslot_ss_init(NULL, sparse, dense, 4u));
    CHECK(!zslot_ss_init(&s, NULL, dense, 4u));
    CHECK(!zslot_ss_init(&s, sparse, NULL, 4u));
    CHECK(!zslot_ss_init(&s, sparse, dense, 0u));
    /* A failed init leaves a safe, empty set. */
    CHECK(s.count == 0 && s.capacity == 0);
    CHECK(!zslot_ss_contains(&s, 0u));
    CHECK(!zslot_ss_insert(&s, 0u));
    CHECK(!zslot_ss_remove(&s, 0u));
    CHECK(!zslot_ss_contains(NULL, 0u));
    CHECK(!zslot_ss_insert(NULL, 0u));
    CHECK(!zslot_ss_remove(NULL, 0u));
}

static void test_sparse_set_range(void)
{
    static uint32_t sparse[4], dense[4];
    struct zslot_sparse_set s;
    CHECK(zslot_ss_init(&s, sparse, dense, 4u));
    CHECK(s.count == 0 && s.capacity == 4u);
    CHECK(!zslot_ss_contains(&s, 0u));
    CHECK(!zslot_ss_remove(&s, 2u));
    /* Values at or beyond capacity are out of range for every call. */
    CHECK(!zslot_ss_contains(&s, 4u));
    CHECK(!zslot_ss_insert(&s, 4u));
    CHECK(!zslot_ss_remove(&s, 4u));
    CHECK(!zslot_ss_contains(&s, 0xffffffffu));
    CHECK(zslot_ss_insert(&s, 2u));
    CHECK(zslot_ss_contains(&s, 2u) && s.count == 1u);
    /* A duplicate insert reports false and changes nothing. */
    CHECK(!zslot_ss_insert(&s, 2u));
    CHECK(s.count == 1u);
    CHECK(zslot_ss_insert(&s, 0u) && zslot_ss_insert(&s, 3u) && zslot_ss_insert(&s, 1u));
    CHECK(s.count == 4u);
    CHECK(sparse[0] == 1u && sparse[1] == 3u && sparse[2] == 0u && sparse[3] == 2u);
    CHECK(dense[0] == 2u && dense[1] == 0u && dense[2] == 3u && dense[3] == 1u);
    /* Full: every in-range value is present, so nothing can be added. */
    CHECK(!zslot_ss_insert(&s, 0u));
    CHECK(s.count == 4u);
}

static void test_sparse_set_swap_remove(void)
{
    static uint32_t sparse[4], dense[4];
    struct zslot_sparse_set s;
    CHECK(zslot_ss_init(&s, sparse, dense, 4u));
    CHECK(zslot_ss_insert(&s, 2u) && zslot_ss_insert(&s, 0u));
    CHECK(zslot_ss_insert(&s, 3u) && zslot_ss_insert(&s, 1u));
    /* Swap-remove 0: the last member (1) moves into slot 1. */
    CHECK(zslot_ss_remove(&s, 0u));
    CHECK(!zslot_ss_contains(&s, 0u) && s.count == 3u);
    CHECK(dense[0] == 2u && dense[1] == 1u && dense[2] == 3u);
    CHECK(sparse[1] == 1u);
    CHECK(!zslot_ss_remove(&s, 0u));
    /* Swap-remove 1: the last member (3) moves into slot 1. */
    CHECK(zslot_ss_remove(&s, 1u));
    CHECK(dense[0] == 2u && dense[1] == 3u && s.count == 2u);
    CHECK(sparse[3] == 1u);
}

static void test_sparse_set_drain_reinit(void)
{
    static uint32_t sparse[4], dense[4];
    struct zslot_sparse_set s;
    CHECK(zslot_ss_init(&s, sparse, dense, 4u));
    CHECK(zslot_ss_insert(&s, 2u) && zslot_ss_insert(&s, 0u));
    CHECK(zslot_ss_insert(&s, 3u) && zslot_ss_insert(&s, 1u));
    /* Each removal takes the last member, which rewrites its own slot. */
    CHECK(zslot_ss_remove(&s, 1u) && zslot_ss_remove(&s, 3u));
    CHECK(zslot_ss_remove(&s, 0u) && zslot_ss_remove(&s, 2u));
    CHECK(s.count == 0u);
    CHECK(!zslot_ss_contains(&s, 0u) && !zslot_ss_contains(&s, 1u));
    CHECK(!zslot_ss_contains(&s, 2u) && !zslot_ss_contains(&s, 3u));
    CHECK(zslot_ss_insert(&s, 1u) && s.count == 1u);
    CHECK(zslot_ss_contains(&s, 1u));
    /* Re-init clears. */
    CHECK(zslot_ss_init(&s, sparse, dense, 4u));
    CHECK(s.count == 0 && !zslot_ss_contains(&s, 1u));
}

/* The set must agree with a plain boolean array on every value, and
 * dense[0..count) must list exactly the members. */
static bool sparse_set_matches(const struct zslot_sparse_set *s,
                               const unsigned char *ref, uint32_t cap)
{
    unsigned char seen[1024];
    uint32_t members = 0;
    memset(seen, 0, cap);
    for (uint32_t v = 0; v < cap; v++) {
        if (zslot_ss_contains(s, v) != (ref[v] != 0))
            return false;
        members += ref[v];
    }
    if (s->count != members)
        return false;
    for (uint32_t i = 0; i < s->count; i++) {
        uint32_t v = s->dense[i];
        if (v >= cap || !ref[v] || seen[v])
            return false;
        seen[v] = 1;
    }
    return true;
}

static void test_sparse_set_random(void)
{
    static uint32_t sparse[600], dense[600];
    static unsigned char ref[600];
    struct zslot_sparse_set s;
    uint32_t members = 0;
    CHECK(zslot_ss_init(&s, sparse, dense, 600u));
    bool ok = true;
    for (int i = 0; i < 5000; i++) {
        uint32_t v = (uint32_t)(spatial_next() % 600u);
        unsigned op = (unsigned)(spatial_next() % 3u);
        if (op == 0u) {
            ok = zslot_ss_insert(&s, v) == (ref[v] == 0) && ok;
            members += (uint32_t)(ref[v] == 0); /* only a real insert adds */
            ref[v] = 1;
        } else if (op == 1u) {
            ok = zslot_ss_remove(&s, v) == (ref[v] != 0) && ok;
            members -= (uint32_t)(ref[v] != 0); /* only a real remove drops */
            ref[v] = 0;
        } else {
            ok = zslot_ss_contains(&s, v) == (ref[v] != 0) && ok;
        }
        ok = s.count == members && ok;
    }
    CHECK(ok);
    CHECK(sparse_set_matches(&s, ref, 600u));
}

static bool heap_valid(const struct zslot_heap *h)
{
    for (uint32_t i = 1; i < h->count; i++)
        if (h->items[(i - 1u) / 2u].key > h->items[i].key)
            return false;
    return true;
}

static void test_heap_edges(void)
{
    static struct zslot_sort_item items[4];
    struct zslot_sort_item out;
    struct zslot_heap h;
    CHECK(!zslot_heap_init(NULL, items, 4u));
    CHECK(!zslot_heap_init(&h, NULL, 4u));
    CHECK(!zslot_heap_init(&h, items, 0u));
    /* A failed init leaves a safe, empty heap. */
    CHECK(h.count == 0 && h.capacity == 0);
    CHECK(!zslot_heap_push(&h, 1, 1));
    CHECK(!zslot_heap_pop(&h, &out));
    CHECK(!zslot_heap_peek(&h, &out));

    CHECK(zslot_heap_init(&h, items, 4u));
    CHECK(h.count == 0 && h.capacity == 4u);
    CHECK(!zslot_heap_pop(&h, &out));
    CHECK(!zslot_heap_peek(&h, &out));
    CHECK(zslot_heap_push(&h, 5, 50));
    CHECK(!zslot_heap_pop(&h, NULL));
    CHECK(!zslot_heap_peek(&h, NULL));
    CHECK(h.count == 1);
    CHECK(zslot_heap_push(&h, 1, 10));
    CHECK(zslot_heap_push(&h, 3, 30));
    CHECK(zslot_heap_push(&h, 1, 11));
    CHECK(h.count == 4u);
    CHECK(!zslot_heap_push(&h, 0, 0));
    CHECK(h.count == 4u);
    CHECK(zslot_heap_peek(&h, &out));
    CHECK(out.key == 1 && (out.value == 10 || out.value == 11));
    CHECK(h.count == 4u);
    /* Either order of the two equal keys is valid. */
    CHECK(zslot_heap_pop(&h, &out) && out.key == 1);
    CHECK(zslot_heap_pop(&h, &out) && out.key == 1);
    CHECK(zslot_heap_pop(&h, &out) && out.key == 3 && out.value == 30);
    CHECK(zslot_heap_pop(&h, &out) && out.key == 5 && out.value == 50);
    CHECK(h.count == 0 && !zslot_heap_pop(&h, &out));
    CHECK(!zslot_heap_push(NULL, 1, 1));
    CHECK(!zslot_heap_pop(NULL, &out));
    CHECK(!zslot_heap_peek(NULL, &out));
}

static void test_heap_random(void)
{
    static struct zslot_sort_item items[4096];
    static unsigned char seen[4096];
    struct zslot_sort_item out;
    struct zslot_heap h;
    CHECK(zslot_heap_init(&h, items, 4096u));
    bool ok = true;
    for (uint32_t i = 0; i < 4096u; i++)
        ok = zslot_heap_push(&h, spatial_next(), i) && ok;
    CHECK(ok && h.count == 4096u);

    memset(seen, 0, sizeof seen);
    ok = true;
    uint64_t prev = 0;
    for (uint32_t i = 0; i < 4096u; i++) {
        if (!zslot_heap_pop(&h, &out)) {
            ok = false;
            break;
        }
        ok = out.key >= prev && out.value < 4096u && !seen[out.value] && ok;
        prev = out.key;
        seen[out.value] = 1;
    }
    CHECK(ok);
    CHECK(h.count == 0);
}

static uint32_t heap_mirror_min(const struct zslot_sort_item *mirror, uint32_t n)
{
    uint32_t m = 0;
    for (uint32_t j = 1; j < n; j++)
        if (mirror[j].key < mirror[m].key)
            m = j;
    return m;
}

static uint32_t heap_mirror_find(const struct zslot_sort_item *mirror, uint32_t n,
                                 const struct zslot_sort_item *item)
{
    for (uint32_t j = 0; j < n; j++)
        if (mirror[j].key == item->key && mirror[j].value == item->value)
            return j;
    return n;
}

/* Pop everything, requiring non-decreasing keys and an empty heap. */
static bool heap_drain_sorted(struct zslot_heap *h)
{
    struct zslot_sort_item out;
    uint64_t prev = 0;
    bool ok = true;
    while (zslot_heap_pop(h, &out)) {
        ok = out.key >= prev && ok;
        prev = out.key;
    }
    return ok && h->count == 0u;
}

/* Interleaved pushes and pops against a plain array mirror. Keys come
 * from a narrow range so ties are the common case. */
static void test_heap_interleaved(void)
{
    static struct zslot_sort_item items[256];
    struct zslot_sort_item mirror[256], out;
    struct zslot_heap h;
    uint32_t n = 0, serial = 0;
    CHECK(zslot_heap_init(&h, items, 256u));
    bool ok = true;
    for (int i = 0; i < 5000; i++) {
        uint64_t key = spatial_next() % 64u;
        unsigned op = (unsigned)(spatial_next() % 3u);
        if (op != 0u && n < 256u) {
            mirror[n].key = key;
            mirror[n].value = serial++;
            n++;
            ok = zslot_heap_push(&h, key, mirror[n - 1u].value) && ok;
        } else if (n > 0u) {
            uint32_t m = heap_mirror_min(mirror, n);
            ok = zslot_heap_peek(&h, &out) && out.key == mirror[m].key && ok;
            ok = zslot_heap_pop(&h, &out) && out.key == mirror[m].key && ok;
            uint32_t j = heap_mirror_find(mirror, n, &out);
            ok = j < n && ok;
            mirror[j < n ? j : 0u] = mirror[n - 1u];
            n--;
        }
        ok = heap_valid(&h) && h.count == n && ok;
    }
    CHECK(ok);
    CHECK(heap_drain_sorted(&h));
}

static void test_spatial(void)
{
    test_morton_known();
    test_morton_bit_positions();
    test_morton32_roundtrip();
    test_morton64_roundtrip();
    test_morton_decode_null();
    test_quantize_bounds();
    test_quantize_rejects();
    test_radix_edges();
    test_radix_random();
    test_radix_patterns();
    test_radix_stability();
    test_sparse_set_init_errors();
    test_sparse_set_range();
    test_sparse_set_swap_remove();
    test_sparse_set_drain_reinit();
    test_sparse_set_random();
    test_heap_edges();
    test_heap_random();
    test_heap_interleaved();
}
