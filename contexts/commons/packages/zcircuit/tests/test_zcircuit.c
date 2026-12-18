/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcircuit/zcircuit.h"

#include <inttypes.h>
#include <locale.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void expect(bool condition, const char *name)
{
    if (condition)
        return;
    fprintf(stderr, "FAIL %s\n", name);
    ++failures;
}

static void expect_near(double actual, double wanted, const char *name)
{
    expect(fabs(actual - wanted) < 1.0e-9, name);
}

static uint64_t fnv1a64(const char *text, size_t count)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t i;
    for (i = 0; i < count; ++i) {
        hash ^= (unsigned char)text[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static const char *test_radix = ".";

static struct lconv *zcir_test_localeconv(void)
{
    static struct lconv info;
    info.decimal_point = (char *)test_radix;
    return &info;
}

static int zcir_test_snprintf(char *out, size_t cap, const char *format, ...)
{
    char text[64];
    char *point;
    va_list args;
    int count;
    va_start(args, format);
    count = vsnprintf(text, sizeof text, format, args);
    va_end(args);
    if (count < 0 || (size_t)count >= sizeof text)
        return -1;
    point = strchr(text, '.');
    if (point) {
        size_t radix = strlen(test_radix);
        if ((size_t)count + radix >= sizeof text)
            return -1;
        memmove(point + radix, point + 1, strlen(point + 1) + 1);
        memcpy(point, test_radix, radix);
        count += (int)radix - 1;
    }
    if (cap > 0) {
        size_t copy = (size_t)count < cap - 1 ? (size_t)count : cap - 1;
        memcpy(out, text, copy);
        out[copy] = '\0';
    }
    return count;
}

#ifdef snprintf
#undef snprintf
#endif
#ifdef localeconv
#undef localeconv
#endif
#define zcir_erc zcir_fixture_erc
#define zcir_value_at_temp zcir_fixture_value_at_temp
#define zcir_tolerance_bounds zcir_fixture_tolerance_bounds
#define zcir_tolerance_bounds_at_temp zcir_fixture_tolerance_bounds_at_temp
#define zcir_export_spice zcir_fixture_export_spice
#define localeconv zcir_test_localeconv
#define snprintf zcir_test_snprintf
#include "../src/zcircuit.c"
#undef snprintf
#undef localeconv
#undef zcir_export_spice
#undef zcir_tolerance_bounds_at_temp
#undef zcir_tolerance_bounds
#undef zcir_value_at_temp
#undef zcir_erc

static void clean_components(struct zcir_component components[7])
{
    const struct zcir_component source[7] = {
        {.id = 10, .refdes = "R1", .kind = ZCIR_RES, .pins = {1, 2},
         .pin_count = 2, .value = 1000.0, .tolerance_frac = 0.01,
         .tempco_ppm_per_k = 100.0, .max_rating_val = 0.25},
        {.id = 20, .refdes = "M1", .kind = ZCIR_MOSFET, .pins = {4, 3, 0},
         .pin_count = 3, .value = 2.0, .max_rating_val = 60.0},
        {.id = 30, .refdes = "V1", .kind = ZCIR_VSRC, .pins = {5, 0},
         .pin_count = 2, .value = 12.0},
        {.id = 40, .refdes = "C1", .kind = ZCIR_CAP, .pins = {3, 0},
         .pin_count = 2, .value = 1.0e-6, .tolerance_frac = 0.05},
        {.id = 50, .refdes = "U1", .kind = ZCIR_REGULATOR, .pins = {5, 1, 0},
         .pin_count = 3, .value = 5.0, .max_rating_val = 15.0},
        {.id = 60, .refdes = "R4", .kind = ZCIR_RES, .pins = {5, 4},
         .pin_count = 2, .value = 100.0, .max_rating_val = 0.25},
        {.id = 70, .refdes = "R2", .kind = ZCIR_RES, .pins = {2, 3},
         .pin_count = 2, .value = 10000.0, .max_rating_val = 0.25}
    };
    memcpy(components, source, sizeof source);
}

static const char expected_netlist[] =
    "* zcircuit canonical netlist\n"
    "* nets: 0 1 2 3 4 5\n"
    "C1 3 0 9.9999999999999995e-07\n"
    "M1 4 3 0 0 ZCIR_M_M1\n"
    "R1 1 2 1000\n"
    "R2 2 3 10000\n"
    "R4 5 4 100\n"
    "VU1 1 0 5\n"
    "V1 5 0 12\n"
    ".model ZCIR_M_M1 NMOS (VTO=2)\n"
    ".END\n";

static bool has_code(const struct zcir_erc_error *errors, size_t count,
                     zcir_erc_code code)
{
    size_t i;
    for (i = 0; i < count; ++i) {
        if (errors[i].code == code)
            return true;
    }
    return false;
}

static size_t pair_erc(struct zcir_component pair[2],
                       struct zcir_erc_error *errors, size_t cap)
{
    const struct zcir_netlist netlist = {pair, 2, ZCIR_GROUND_NET};
    return zcir_erc(&netlist, errors, cap);
}

static void resistor_pair(struct zcir_component pair[2])
{
    const struct zcir_component source[2] = {
        {.id = 1, .refdes = "R1", .kind = ZCIR_RES, .pins = {0, 1},
         .pin_count = 2, .value = 10.0},
        {.id = 2, .refdes = "R2", .kind = ZCIR_RES, .pins = {0, 1},
         .pin_count = 2, .value = 20.0}
    };
    memcpy(pair, source, sizeof source);
}

static void test_clean_export(void)
{
    struct zcir_component components[7];
    struct zcir_component reversed[7];
    struct zcir_netlist netlist = {components, 7, ZCIR_GROUND_NET};
    struct zcir_netlist reverse_list = {reversed, 7, ZCIR_GROUND_NET};
    char text[1024];
    char reverse_text[1024];
    size_t count;
    size_t i;
    clean_components(components);
    expect(zcir_erc(&netlist, NULL, 0) == 0, "clean ERC");
    count = zcir_export_spice(&netlist, text, sizeof text);
    expect(count == strlen(expected_netlist), "export length");
    expect(strcmp(text, expected_netlist) == 0, "exact export");
    expect(fnv1a64(text, count) == fnv1a64(expected_netlist, strlen(expected_netlist)),
           "export FNV-1a-64");
    expect(fnv1a64(text, count) == UINT64_C(0x2b1f88e8539dae38),
           "pinned FNV-1a-64");
    for (i = 0; i < 7; ++i)
        reversed[i] = components[6 - i];
    expect(zcir_export_spice(&reverse_list, reverse_text, sizeof reverse_text) == count,
           "reordered export length");
    expect(strcmp(text, reverse_text) == 0, "input order independent");
}

static void test_temperature_and_tolerance(void)
{
    struct zcir_component components[7];
    struct zcir_component bad;
    double value = -1.0;
    double minimum = -1.0;
    double maximum = -1.0;
    clean_components(components);
    expect(zcir_value_at_temp(&components[0], 348.15, &value), "temperature call");
    expect_near(value, 1005.0, "1000 ohm plus 50 K");
    expect(zcir_tolerance_bounds(&components[0], &minimum, &maximum),
           "nominal tolerance call");
    expect_near(minimum, 990.0, "nominal minimum");
    expect_near(maximum, 1010.0, "nominal maximum");
    expect(zcir_tolerance_bounds_at_temp(&components[0], 348.15, &minimum, &maximum),
           "hot tolerance call");
    expect_near(minimum, 994.95, "hot minimum");
    expect_near(maximum, 1015.05, "hot maximum");
    bad = components[0];
    bad.value = NAN;
    value = 7.0;
    expect(!zcir_value_at_temp(&bad, 298.15, &value), "NaN value refused");
    expect(value == 0.0, "NaN value zero output");
    bad = components[0];
    bad.tolerance_frac = -0.01;
    minimum = 7.0;
    maximum = 7.0;
    expect(!zcir_tolerance_bounds(&bad, &minimum, &maximum), "negative tolerance");
    expect(minimum == 0.0 && maximum == 0.0, "bounds failure zero output");
    value = 7.0;
    expect(!zcir_value_at_temp(&components[0], NAN, &value), "NaN temperature");
    expect(value == 0.0, "temperature failure zero output");
    expect(!zcir_value_at_temp(NULL, 298.15, &value), "NULL component");
}

static void test_ground_and_floating(void)
{
    struct zcir_component pair[2];
    struct zcir_erc_error errors[8];
    struct zcir_netlist netlist;
    size_t count;
    resistor_pair(pair);
    pair[0].pins[0] = 1;
    pair[0].pins[1] = 2;
    pair[1].pins[0] = 1;
    pair[1].pins[1] = 2;
    count = pair_erc(pair, errors, 8);
    expect(count == 1 && has_code(errors, count, ZCIR_ERC_MISSING_GROUND),
           "missing ground");
    resistor_pair(pair);
    netlist = (struct zcir_netlist){pair, 2, 9};
    count = zcir_erc(&netlist, errors, 8);
    expect(has_code(errors, count, ZCIR_ERC_MISSING_GROUND), "explicit bad ground");
    resistor_pair(pair);
    pair[1].pins[1] = 2;
    count = pair_erc(pair, errors, 8);
    expect(count == 2 && has_code(errors, count, ZCIR_ERC_FLOATING_NET),
           "two floating nets");
    count = pair_erc(pair, errors, 1);
    expect(count == 2 && has_code(errors, 1, ZCIR_ERC_FLOATING_NET),
           "ERC short storage counts all");
}

static void test_duplicates_and_sources(void)
{
    struct zcir_component pair[2];
    struct zcir_erc_error errors[8];
    size_t count;
    resistor_pair(pair);
    memcpy(pair[1].refdes, "R1", 3);
    count = pair_erc(pair, errors, 8);
    expect(count == 1 && has_code(errors, count, ZCIR_ERC_DUPLICATE_REFDES),
           "duplicate refdes");
    resistor_pair(pair);
    pair[0].kind = ZCIR_VSRC;
    memcpy(pair[0].refdes, "V1", 3);
    pair[0].value = 5.0;
    pair[0].pins[0] = 0;
    pair[0].pins[1] = 0;
    count = pair_erc(pair, errors, 8);
    expect(has_code(errors, count, ZCIR_ERC_SHORTED_VSRC), "shorted voltage source");
    resistor_pair(pair);
    pair[0].kind = ZCIR_VSRC;
    pair[1].kind = ZCIR_VSRC;
    memcpy(pair[0].refdes, "V1", 3);
    memcpy(pair[1].refdes, "V2", 3);
    pair[0].value = 5.0;
    pair[1].value = 5.0;
    pair[1].pins[0] = 1;
    pair[1].pins[1] = 0;
    count = pair_erc(pair, errors, 8);
    expect(count == 1 && has_code(errors, count, ZCIR_ERC_PARALLEL_VSRC),
           "reverse parallel voltage-source loop");
}

static void test_invalid_values(void)
{
    struct zcir_component pair[2];
    struct zcir_erc_error errors[8];
    size_t count;
    int kind;
    resistor_pair(pair);
    pair[0].value = 0.0;
    count = pair_erc(pair, errors, 8);
    expect(has_code(errors, count, ZCIR_ERC_INVALID_VALUE), "zero resistance");
    for (kind = ZCIR_RES; kind <= ZCIR_IND; ++kind) {
        pair[0].kind = (zcir_kind)kind;
        pair[0].value = -1.0;
        count = pair_erc(pair, errors, 8);
        expect(has_code(errors, count, ZCIR_ERC_INVALID_VALUE), "negative R/C/L");
        pair[0].value = NAN;
        count = pair_erc(pair, errors, 8);
        expect(has_code(errors, count, ZCIR_ERC_INVALID_VALUE), "NaN R/C/L");
    }
    resistor_pair(pair);
    pair[0].tolerance_frac = -0.1;
    count = pair_erc(pair, errors, 8);
    expect(has_code(errors, count, ZCIR_ERC_NEGATIVE_TOLERANCE),
           "negative tolerance ERC");
    pair[0].tolerance_frac = NAN;
    count = pair_erc(pair, errors, 8);
    expect(has_code(errors, count, ZCIR_ERC_NEGATIVE_TOLERANCE),
           "NaN tolerance ERC");
}

static void test_malformed_and_buffers(void)
{
    struct zcir_component components[7];
    struct zcir_component bad[2];
    struct zcir_netlist netlist = {components, 7, ZCIR_GROUND_NET};
    struct zcir_erc_error errors[8];
    char text[1024];
    size_t wanted = strlen(expected_netlist);
    clean_components(components);
    memset(text, 'x', sizeof text);
    expect(zcir_export_spice(&netlist, text, wanted) == 0, "short buffer refusal");
    expect(text[0] == '\0', "short buffer empty");
    expect(zcir_export_spice(&netlist, text, wanted + 1) == wanted,
           "exact buffer accepted");
    expect(zcir_export_spice(&netlist, NULL, 0) == 0, "NULL export buffer");
    resistor_pair(bad);
    memset(bad[0].refdes, 'A', sizeof bad[0].refdes);
    expect(has_code(errors, pair_erc(bad, errors, 8), ZCIR_ERC_INVALID_REFDES),
           "unterminated refdes");
    resistor_pair(bad);
    bad[0].pin_count = 5;
    expect(has_code(errors, pair_erc(bad, errors, 8), ZCIR_ERC_INVALID_PIN_COUNT),
           "oversized pin count");
    expect(zcir_erc(NULL, errors, 8) == 1, "NULL netlist refusal");
    expect(errors[0].code == ZCIR_ERC_INVALID_NETLIST, "NULL netlist issue");
}

static void test_locale_independence(void)
{
    static const char *const names[] = {
        "de_DE.UTF-8", "fr_FR.UTF-8", "de_DE", "fr_FR"
    };
    static const char *const radices[] = {",", "\xd9\xab"};
    struct zcir_component components[7];
    struct zcir_netlist netlist = {components, 7, ZCIR_GROUND_NET};
    char text[1024];
    size_t i;
    clean_components(components);
    for (i = 0; i < sizeof names / sizeof names[0]; ++i) {
        struct lconv *info;
        if (!setlocale(LC_NUMERIC, names[i]))
            continue;
        info = localeconv();
        if (info && info->decimal_point && info->decimal_point[0] != '.') {
            expect(zcir_export_spice(&netlist, text, sizeof text)
                       == strlen(expected_netlist),
                   "non-C locale export length");
            expect(strcmp(text, expected_netlist) == 0, "non-C locale exact export");
        }
    }
    (void)setlocale(LC_NUMERIC, "C");
    for (i = 0; i < sizeof radices / sizeof radices[0]; ++i) {
        test_radix = radices[i];
        expect(zcir_fixture_export_spice(&netlist, text, sizeof text)
                   == strlen(expected_netlist),
               "controlled locale export length");
        expect(strcmp(text, expected_netlist) == 0, "controlled locale exact export");
    }
    test_radix = ".";
}

int main(void)
{
    test_clean_export();
    test_temperature_and_tolerance();
    test_ground_and_floating();
    test_duplicates_and_sources();
    test_invalid_values();
    test_malformed_and_buffers();
    test_locale_independence();
    if (failures != 0) {
        fprintf(stderr, "%d zcircuit test(s) failed\n", failures);
        return 1;
    }
    printf("zcircuit tests passed; digest=%016" PRIx64 "\n",
           fnv1a64(expected_netlist, strlen(expected_netlist)));
    return 0;
}
