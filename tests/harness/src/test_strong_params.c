/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Tests for strong_params.h — RPC parameter validation. */

#include "test/test_core.h"
#include "json/json.h"
#include "controllers/strong_params.h"
#include "core/amount.h"
#include <math.h>

/* The RPC cap is the consensus MoneyRange bound. */
_Static_assert(RPC_AMOUNT_MAX_ZAT == MAX_MONEY,
               "RPC_AMOUNT_MAX_ZAT must equal MAX_MONEY");

/* Helper: build a JSON array with one element of a given type. */
static void make_arr_str(struct json_value *arr, const char *s)
{
    json_set_array(arr);
    struct json_value v;
    json_init(&v);
    json_set_str(&v, s);
    json_push_back(arr, &v);
    json_free(&v);
}

static void make_arr_int(struct json_value *arr, int64_t n)
{
    json_set_array(arr);
    struct json_value v;
    json_init(&v);
    json_set_int(&v, n);
    json_push_back(arr, &v);
    json_free(&v);
}

static void make_arr_real(struct json_value *arr, double d)
{
    json_set_array(arr);
    struct json_value v;
    json_init(&v);
    json_set_real(&v, d);
    json_push_back(arr, &v);
    json_free(&v);
}

static void make_arr_bool(struct json_value *arr, bool b)
{
    json_set_array(arr);
    struct json_value v;
    json_init(&v);
    json_set_bool(&v, b);
    json_push_back(arr, &v);
    json_free(&v);
}

static void make_arr_null(struct json_value *arr)
{
    json_set_array(arr);
    struct json_value v;
    json_init(&v);
    json_set_null(&v);
    json_push_back(arr, &v);
    json_free(&v);
}

static void make_empty_arr(struct json_value *arr)
{
    json_set_array(arr);
}

static int strong_params_check_init_require_str(void)
{
    int failures = 0;

    /* ── rpc_params_init ──────────────────────────────────────── */

    printf("rpc_params_init: starts valid... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        if (!rpc_params_invalid(&p)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    /* ── rpc_require_str ──────────────────────────────────────── */

    printf("rpc_require_str: valid string... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "hello");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        const char *val = rpc_require_str(&p, 0, "test");
        if (val && strcmp(val, "hello") == 0 && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_str: missing param... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        const char *val = rpc_require_str(&p, 0, "addr");
        if (val == NULL && rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_str: wrong type (int)... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_int(&arr, 42);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        const char *val = rpc_require_str(&p, 0, "addr");
        if (val == NULL && rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    return failures;
}

static int strong_params_check_require_int(void)
{
    int failures = 0;

    /* ── rpc_require_int ──────────────────────────────────────── */

    printf("rpc_require_int: from JSON_INT... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_int(&arr, 12345);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_int(&p, 0, "height");
        if (val == 12345 && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_int: from JSON_STR... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "999");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_int(&p, 0, "height");
        if (val == 999 && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_int: from JSON_REAL (whole number)... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_real(&arr, 42.0);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_int(&p, 0, "count");
        if (val == 42 && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL (val=%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_int: missing... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        rpc_require_int(&p, 0, "idx");
        if (rpc_params_invalid(&p)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    return failures;
}

static int strong_params_check_require_bool(void)
{
    int failures = 0;

    /* ── rpc_require_bool ─────────────────────────────────────── */

    printf("rpc_require_bool: from JSON_BOOL... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_bool(&arr, true);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        bool val = rpc_require_bool(&p, 0, "verbose");
        if (val && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_bool: from JSON_INT (0=false)... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_int(&arr, 0);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        bool val = rpc_require_bool(&p, 0, "verbose");
        if (!val && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_bool: wrong type (str)... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "true");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        rpc_require_bool(&p, 0, "verbose");
        if (rpc_params_invalid(&p)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    return failures;
}

static int strong_params_check_permit_str(void)
{
    int failures = 0;

    /* ── rpc_permit_str ───────────────────────────────────────── */

    printf("rpc_permit_str: returns default on missing... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        const char *val = rpc_permit_str(&p, 0, "label", "default");
        if (val && strcmp(val, "default") == 0 && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_permit_str: returns value when present... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "custom");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        const char *val = rpc_permit_str(&p, 0, "label", "default");
        if (val && strcmp(val, "custom") == 0)
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_permit_str: returns default on null... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_null(&arr);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        const char *val = rpc_permit_str(&p, 0, "label", "fallback");
        if (val && strcmp(val, "fallback") == 0)
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    return failures;
}

static int strong_params_check_permit_int_bool(void)
{
    int failures = 0;

    /* ── rpc_permit_int ───────────────────────────────────────── */

    printf("rpc_permit_int: returns default on missing... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_permit_int(&p, 0, "minconf", 6);
        if (val == 6 && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_permit_int: returns value when present... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_int(&arr, 99);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_permit_int(&p, 0, "minconf", 6);
        if (val == 99) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_permit_int: from JSON_STR... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "77");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_permit_int(&p, 0, "minconf", 6);
        if (val == 77) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_permit_int: null returns default... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_null(&arr);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_permit_int(&p, 0, "minconf", 6);
        if (val == 6) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    /* ── rpc_permit_bool ──────────────────────────────────────── */

    printf("rpc_permit_bool: returns default on missing... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        bool val = rpc_permit_bool(&p, 0, "flag", true);
        if (val == true && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_permit_bool: null returns default... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_null(&arr);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        bool val = rpc_permit_bool(&p, 0, "flag", false);
        if (val == false) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    return failures;
}

static int strong_params_check_amount_units(void)
{
    int failures = 0;

    /* ── rpc_require_amount ───────────────────────────────────── */

    printf("rpc_require_amount: from integer (whole ZCL)... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_int(&arr, 10);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 1000000000LL && !rpc_params_invalid(&p))
            printf("OK (%" PRId64 " sat)\n", val);
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_amount: from string with decimals... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "0.001");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 100000LL && !rpc_params_invalid(&p))
            printf("OK (%" PRId64 " sat)\n", val);
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_amount: from string whole number... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "5");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 500000000LL)
            printf("OK\n");
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_amount: from real... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_real(&arr, 1.5);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 150000000LL)
            printf("OK\n");
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_amount: 1 satoshi precision... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "0.00000001");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 1)
            printf("OK (1 satoshi)\n");
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    return failures;
}

static int strong_params_check_amount_negative(void)
{
    int failures = 0;

    /* Negative fractional string with integer part 0 ("-0.5"): the sign must
     * NOT be dropped (regression — it used to parse to +0.5 ZCL and execute a
     * real send). The result must be negative so the satoshis<0 guard fires. */
    printf("rpc_require_amount: negative fractional string \"-0.5\" rejected... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "-0.5");
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 0 && rpc_params_invalid(&p))
            printf("OK (rejected)\n");
        else { printf("FAIL (%" PRId64 ", invalid=%d)\n", val, rpc_params_invalid(&p)); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_amount: negative fractional string \"-0.001\" rejected... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "-0.001");
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 0 && rpc_params_invalid(&p))
            printf("OK (rejected)\n");
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_amount: negative whole string \"-1.5\" rejected... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "-1.5");
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 0 && rpc_params_invalid(&p))
            printf("OK (rejected)\n");
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_amount: negative integer string \"-3\" rejected... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "-3");
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 0 && rpc_params_invalid(&p))
            printf("OK (rejected)\n");
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    return failures;
}

static int strong_params_check_amount_positive_missing(void)
{
    int failures = 0;

    /* Positive decimal still parses correctly (no sign regression). */
    printf("rpc_require_amount: positive \"0.5\" still parses... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "0.5");
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        int64_t val = rpc_require_amount(&p, 0, "amount");
        if (val == 50000000LL && !rpc_params_invalid(&p))
            printf("OK\n");
        else { printf("FAIL (%" PRId64 ")\n", val); failures++; }
        json_free(&arr);
    }

    printf("rpc_require_amount: missing... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);
        struct rpc_params p;
        rpc_params_init(&p, &arr);
        rpc_require_amount(&p, 0, "amount");
        if (rpc_params_invalid(&p)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    return failures;
}

/* ── Strict coercion ──────────────────────────────────────────── */

#define INT_FALLBACK 424242
#define CASE_COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define REFUSE_DECIMAL "must be a decimal integer"
#define REFUSE_WHOLE "must be a whole number"
#define REFUSE_RANGE "is out of integer range"
#define REFUSE_NONNEG "amount must be non-negative"
#define REFUSE_AMOUNT_RANGE "amount is out of range"
#define REFUSE_AMOUNT "must be a valid amount"

static void push_str(struct json_value *arr, const char *s)
{
    struct json_value v;
    json_init(&v);
    json_set_str(&v, s);
    json_push_back(arr, &v);
    json_free(&v);
}

static void make_arr_fixed8(struct json_value *arr, int64_t scaled)
{
    json_set_array(arr);
    struct json_value v;
    json_init(&v);
    json_set_fixed8(&v, scaled);
    json_push_back(arr, &v);
    json_free(&v);
}

/* One element of a non-numeric kind: 0 null, 1 true, 2 an array, 3 an object. */
static void make_arr_kind(struct json_value *arr, int kind)
{
    struct json_value v;
    json_init(&v);
    if (kind == 0) json_set_null(&v);
    else if (kind == 1) json_set_bool(&v, true);
    else if (kind == 2) json_set_array(&v);
    else json_set_object(&v);
    json_set_array(arr);
    json_push_back(arr, &v);
    json_free(&v);
}

/* Prints "<helper>: <label>... OK", or FAIL with the observed value and
 * error. Returns 1 on a mismatch. */
static int coercion_row(const char *helper, const char *label, int64_t val,
                        const struct rpc_params *p, bool ok)
{
    printf("%s: %s... %s", helper, label, ok ? "OK" : "FAIL");
    if (!ok)
        printf(" (got %" PRId64 ", %s)", val,
               rpc_params_invalid(p) ? p->error : "valid");
    putchar('\n');
    return ok ? 0 : 1;
}

/* True when val is the fallback and p reports "Parameter <param>" followed by
 * the reason phrase. */
static bool refused_with(int64_t val, const struct rpc_params *p,
                         int64_t fallback, const char *param,
                         const char *reason)
{
    if (val != fallback || !rpc_params_invalid(p)) return false;
    char head[64];
    snprintf(head, sizeof(head), "Parameter %s", param);
    size_t n = strlen(head);
    return strncmp(p->error, head, n) == 0 &&
           strstr(p->error + n, reason) != NULL;
}

/* rpc_require_int, or rpc_permit_int when permit, over the one-element array
 * arr: prints the row and returns 1 unless position 0 was accepted as want
 * (reason NULL) or refused with the fallback and an error naming "height"
 * and the reason. */
static int int_case(const struct json_value *arr, bool permit,
                    const char *label, int64_t want, const char *reason)
{
    struct rpc_params p;
    rpc_params_init(&p, arr);
    int64_t fallback = permit ? INT_FALLBACK : 0;
    int64_t val = permit ? rpc_permit_int(&p, 0, "height", fallback)
                         : rpc_require_int(&p, 0, "height");
    bool ok = reason ? refused_with(val, &p, fallback, "height", reason)
                     : val == want && !rpc_params_invalid(&p);
    return coercion_row(permit ? "rpc_permit_int" : "rpc_require_int", label,
                        val, &p, ok);
}

struct int_case {
    const char *label;
    const char *text;   /* string text, or NULL for the real */
    double real;
    int64_t want;       /* accepted value */
    const char *reason; /* NULL when the value must be accepted */
};

static int int_cases(const struct int_case *cases, size_t count, bool permit)
{
    int failures = 0;
    for (size_t i = 0; i < count; i++) {
        struct json_value arr;
        json_init(&arr);
        if (cases[i].text) make_arr_str(&arr, cases[i].text);
        else make_arr_real(&arr, cases[i].real);
        failures += int_case(&arr, permit, cases[i].label, cases[i].want,
                             cases[i].reason);
        json_free(&arr);
    }
    return failures;
}

static int int_both(const struct int_case *cases, size_t count)
{
    return int_cases(cases, count, false) + int_cases(cases, count, true);
}

static int strong_params_check_int_text(void)
{
    /* The CLI delivers argv as strings, so plain decimal text stays accepted. */
    static const struct int_case ok[] = {
        {.label = "\"123\"", .text = "123", .want = 123},
        {.label = "\"0\"", .text = "0", .want = 0},
        {.label = "\"+5\"", .text = "+5", .want = 5},
        {.label = "\"-7\"", .text = "-7", .want = -7},
        {.label = "\"-0\"", .text = "-0", .want = 0},
        {.label = "\"007\"", .text = "007", .want = 7},
        {.label = "INT64_MAX as text", .text = "9223372036854775807",
         .want = INT64_MAX},
        {.label = "INT64_MIN as text", .text = "-9223372036854775808",
         .want = INT64_MIN}
    };
    /* Garbage, partial, padded and overflowing text: never 0, a prefix or a
     * clamped boundary again. */
    static const struct int_case bad[] = {
        {.label = "\"\"", .text = "", .reason = REFUSE_DECIMAL},
        {.label = "\"abc\"", .text = "abc", .reason = REFUSE_DECIMAL},
        {.label = "\"12abc\"", .text = "12abc", .reason = REFUSE_DECIMAL},
        {.label = "\"abc12\"", .text = "abc12", .reason = REFUSE_DECIMAL},
        {.label = "\"1 2\"", .text = "1 2", .reason = REFUSE_DECIMAL},
        {.label = "\" 12\"", .text = " 12", .reason = REFUSE_DECIMAL},
        {.label = "\"12 \"", .text = "12 ", .reason = REFUSE_DECIMAL},
        {.label = "\"\\t12\"", .text = "\t12", .reason = REFUSE_DECIMAL},
        {.label = "\"12.5\"", .text = "12.5", .reason = REFUSE_DECIMAL},
        {.label = "\"12.0\"", .text = "12.0", .reason = REFUSE_DECIMAL},
        {.label = "\"1e3\"", .text = "1e3", .reason = REFUSE_DECIMAL},
        {.label = "\"0x10\"", .text = "0x10", .reason = REFUSE_DECIMAL},
        {.label = "\"+\"", .text = "+", .reason = REFUSE_DECIMAL},
        {.label = "\"-\"", .text = "-", .reason = REFUSE_DECIMAL},
        {.label = "\"++5\"", .text = "++5", .reason = REFUSE_DECIMAL},
        {.label = "\"-+5\"", .text = "-+5", .reason = REFUSE_DECIMAL},
        {.label = "INT64_MAX + 1 as text", .text = "9223372036854775808",
         .reason = REFUSE_DECIMAL},
        {.label = "INT64_MIN - 1 as text", .text = "-9223372036854775809",
         .reason = REFUSE_DECIMAL},
        {.label = "INT64_MAX * 10 as text", .text = "92233720368547758070",
         .reason = REFUSE_DECIMAL},
        {.label = "\"99999999999999999999999\"", .text = "99999999999999999999999",
         .reason = REFUSE_DECIMAL},
        {.label = "\"-99999999999999999999999\"", .text = "-99999999999999999999999",
         .reason = REFUSE_DECIMAL}
    };
    return int_both(ok, CASE_COUNT(ok)) + int_both(bad, CASE_COUNT(bad));
}

static int strong_params_check_int_real(void)
{
    /* A real that names a whole number is that number. */
    static const struct int_case ok[] = {
        {.label = "42.0", .real = 42.0, .want = 42},
        {.label = "-7.0", .real = -7.0, .want = -7},
        {.label = "1e3", .real = 1e3, .want = 1000},
        {.label = "-0.0", .real = -0.0, .want = 0},
        {.label = "5.00000001e8", .real = 5.00000001e8, .want = 500000001},
        {.label = "the last double below 2^63", .real = 9223372036854774784.0,
         .want = INT64_C(9223372036854774784)},
        {.label = "INT64_MIN as a real", .real = -9223372036854775808.0,
         .want = INT64_MIN}
    };
    /* A fraction is no longer truncated to a different number. */
    static const struct int_case fractional[] = {
        {.label = "42.7", .real = 42.7, .reason = REFUSE_WHOLE},
        {.label = "1.5", .real = 1.5, .reason = REFUSE_WHOLE},
        {.label = "-0.5", .real = -0.5, .reason = REFUSE_WHOLE},
        {.label = "0.1", .real = 0.1, .reason = REFUSE_WHOLE},
        {.label = "-1.25", .real = -1.25, .reason = REFUSE_WHOLE},
        {.label = "4294967295.5", .real = 4294967295.5, .reason = REFUSE_WHOLE},
        {.label = "1e-9", .real = 1e-9, .reason = REFUSE_WHOLE},
        {.label = "-1e-9", .real = -1e-9, .reason = REFUSE_WHOLE}
    };
    /* Past int64_t the cast was undefined (UBSan float-cast-overflow); the
     * parser refuses non-finite reals, so only an in-process tree carries
     * the last three (float constants, cast for -Wdouble-promotion). */
    static const struct int_case out_of_range[] = {
        {.label = "2^63", .real = 9223372036854775808.0, .reason = REFUSE_RANGE},
        {.label = "1e19", .real = 1e19, .reason = REFUSE_RANGE},
        {.label = "-1e19", .real = -1e19, .reason = REFUSE_RANGE},
        {.label = "1e300", .real = 1e300, .reason = REFUSE_RANGE},
        {.label = "-1e300", .real = -1e300, .reason = REFUSE_RANGE},
        {.label = "DBL_MAX", .real = 1.7976931348623157e308, .reason = REFUSE_RANGE},
        {.label = "-DBL_MAX", .real = -1.7976931348623157e308,
         .reason = REFUSE_RANGE},
        {.label = "INFINITY", .real = (double)INFINITY, .reason = REFUSE_RANGE},
        {.label = "-INFINITY", .real = (double)-INFINITY, .reason = REFUSE_RANGE},
        {.label = "NAN", .real = (double)NAN, .reason = REFUSE_RANGE}
    };
    return int_both(ok, CASE_COUNT(ok)) + int_both(fractional, CASE_COUNT(fractional)) +
           int_both(out_of_range, CASE_COUNT(out_of_range));
}

static int int_case_kind(bool permit, int kind)
{
    static const char *const label[] = {"null", "true", "an array", "an object"};
    struct json_value arr;
    json_init(&arr);
    make_arr_kind(&arr, kind);
    /* A permitted null is the one non-number that still means "absent". */
    bool absent = permit && kind == 0;
    int failures = int_case(&arr, permit, label[kind], absent ? INT_FALLBACK : 0,
                            absent ? NULL : "must be numeric");
    json_free(&arr);
    return failures;
}

static int strong_params_check_int_types(void)
{
    int failures = 0;
    for (int permit = 0; permit < 2; permit++)
        for (int kind = 0; kind < 4; kind++)
            failures += int_case_kind(permit, kind);
    return failures;
}

/* The same outcomes for params exactly as the wire parser delivers them;
 * text is the raw params document. */
static int strong_params_check_int_wire(void)
{
    static const struct int_case cases[] = {
        {.label = "[123]", .text = "[123]", .want = 123},
        {.label = "[\"123\"]", .text = "[\"123\"]", .want = 123},
        {.label = "[5.0]", .text = "[5.0]", .want = 5},
        {.label = "[\"abc\"]", .text = "[\"abc\"]", .reason = REFUSE_DECIMAL},
        {.label = "[\"\"]", .text = "[\"\"]", .reason = REFUSE_DECIMAL},
        {.label = "[\"12abc\"]", .text = "[\"12abc\"]", .reason = REFUSE_DECIMAL},
        {.label = "[\"99999999999999999999999\"]",
         .text = "[\"99999999999999999999999\"]", .reason = REFUSE_DECIMAL},
        {.label = "[1.5]", .text = "[1.5]", .reason = REFUSE_WHOLE},
        {.label = "[-0.5]", .text = "[-0.5]", .reason = REFUSE_WHOLE},
        {.label = "[1e300]", .text = "[1e300]", .reason = REFUSE_RANGE}
    };
    int failures = 0;
    for (size_t i = 0; i < CASE_COUNT(cases); i++) {
        struct json_value arr;
        struct rpc_params p;
        json_init(&arr);
        rpc_params_init(&p, NULL);
        if (json_read(&arr, cases[i].text, strlen(cases[i].text)))
            failures += int_case(&arr, false, cases[i].label, cases[i].want,
                                 cases[i].reason);
        else
            failures += coercion_row("rpc_require_int", cases[i].label, 0, &p,
                                     false);
        json_free(&arr);
    }
    return failures;
}

/* A refusal is final: later reads stay refused and the first reason is kept. */
static int strong_params_check_int_error_sticks(void)
{
    struct json_value arr;
    struct rpc_params p;
    json_init(&arr);
    json_set_array(&arr);
    push_str(&arr, "12abc");
    push_str(&arr, "5");
    rpc_params_init(&p, &arr);
    int64_t first = rpc_require_int(&p, 0, "height");
    int64_t second = rpc_require_int(&p, 1, "count");
    int64_t third = rpc_permit_int(&p, 1, "count", INT_FALLBACK);
    bool ok = first == 0 && second == 0 && third == INT_FALLBACK &&
              strcmp(p.error, "Parameter height " REFUSE_DECIMAL) == 0;
    json_free(&arr);
    return coercion_row("rpc_require_int", "first error sticks", first, &p, ok);
}

/* A handler called with no params object at all reports the parameter as
 * missing; nothing dereferences the absent array. */
static int strong_params_check_null_params(void)
{
    struct rpc_params p;
    bool ok = true;
    rpc_params_init(&p, NULL);
    ok = rpc_require_int(&p, 0, "height") == 0 &&
         strcmp(p.error, "Missing required parameter: height") == 0 && ok;
    rpc_params_init(&p, NULL);
    ok = rpc_permit_int(&p, 0, "height", INT_FALLBACK) == INT_FALLBACK &&
         !rpc_params_invalid(&p) && ok;
    rpc_params_init(&p, NULL);
    ok = rpc_require_amount(&p, 0, "amount") == 0 &&
         strcmp(p.error, "Missing required parameter: amount") == 0 && ok;
    rpc_params_init(&p, NULL);
    ok = rpc_require_str(&p, 0, "address") == NULL &&
         strcmp(p.error, "Missing required parameter: address") == 0 && ok;
    return coercion_row("rpc_params", "NULL params is a missing parameter", 0, &p,
                        ok);
}

/* rpc_require_amount over the one-element array arr: same row and return as
 * int_case, for "Parameter amount <reason>". */
static int amount_case(const struct json_value *arr, const char *label,
                       int64_t want, const char *reason)
{
    struct rpc_params p;
    rpc_params_init(&p, arr);
    int64_t val = rpc_require_amount(&p, 0, "amount");
    bool ok = reason ? refused_with(val, &p, 0, "amount", reason)
                     : val == want && !rpc_params_invalid(&p);
    return coercion_row("rpc_require_amount", label, val, &p, ok);
}

/* One rpc_require_amount case at position 0: string text ('s'), the integer
 * num ('i'), the real ('d'), an exact eight-place real built from num ('f'),
 * or a refused kind built by make_arr_kind ('k', num is its kind). want is
 * the accepted satoshis; reason NULL expects acceptance. */
struct amount_case {
    const char *label;
    char kind;
    const char *text;
    int64_t num;
    double real;
    int64_t want;
    const char *reason;
};

static int amount_cases(const struct amount_case *cases, size_t count)
{
    int failures = 0;
    for (size_t i = 0; i < count; i++) {
        struct json_value arr;
        json_init(&arr);
        if (cases[i].kind == 's') make_arr_str(&arr, cases[i].text);
        else if (cases[i].kind == 'i') make_arr_int(&arr, cases[i].num);
        else if (cases[i].kind == 'd') make_arr_real(&arr, cases[i].real);
        else if (cases[i].kind == 'f') make_arr_fixed8(&arr, cases[i].num);
        else make_arr_kind(&arr, (int)cases[i].num);
        failures += amount_case(&arr, cases[i].label, cases[i].want,
                                cases[i].reason);
        json_free(&arr);
    }
    return failures;
}

static int strong_params_check_amount_text(void)
{
    static const struct amount_case ok[] = {
        {.label = "\"5\"", .kind = 's', .text = "5", .want = 500000000LL},
        {.label = "\"0.001\"", .kind = 's', .text = "0.001", .want = 100000LL},
        {.label = "\"0.00000001\"", .kind = 's', .text = "0.00000001", .want = 1},
        {.label = "\"1.23456789\"", .kind = 's', .text = "1.23456789",
         .want = 123456789LL},
        {.label = "\".5\"", .kind = 's', .text = ".5", .want = 50000000LL},
        {.label = "\"+0.5\"", .kind = 's', .text = "+0.5", .want = 50000000LL},
        {.label = "\"0.50\"", .kind = 's', .text = "0.50", .want = 50000000LL},
        {.label = "\"0.00000000\"", .kind = 's', .text = "0.00000000", .want = 0},
        {.label = "\"21000000\" (the whole supply)", .kind = 's',
         .text = "21000000", .want = RPC_AMOUNT_MAX_ZAT},
        {.label = "\"+21000000.00000000\"", .kind = 's',
         .text = "+21000000.00000000", .want = RPC_AMOUNT_MAX_ZAT},
        {.label = "\"20999999.99999999\" (the last spendable satoshi)",
         .kind = 's', .text = "20999999.99999999",
         .want = RPC_AMOUNT_MAX_ZAT - 1}
    };
    /* Garbage, padded, over-precise and oversized text: never a prefix, a
     * dropped fraction or a wrapped value again. */
    static const struct amount_case bad[] = {
        {.label = "\"\"", .kind = 's', .text = "", .reason = REFUSE_AMOUNT},
        {.label = "\"abc\"", .kind = 's', .text = "abc", .reason = REFUSE_AMOUNT},
        {.label = "\"1abc\"", .kind = 's', .text = "1abc", .reason = REFUSE_AMOUNT},
        {.label = "\"abc1\"", .kind = 's', .text = "abc1", .reason = REFUSE_AMOUNT},
        {.label = "\"1,5\"", .kind = 's', .text = "1,5", .reason = REFUSE_AMOUNT},
        {.label = "\"1 5\"", .kind = 's', .text = "1 5", .reason = REFUSE_AMOUNT},
        {.label = "\"1_000\"", .kind = 's', .text = "1_000",
         .reason = REFUSE_AMOUNT},
        {.label = "\"1e3\"", .kind = 's', .text = "1e3", .reason = REFUSE_AMOUNT},
        {.label = "\"1.2.3\"", .kind = 's', .text = "1.2.3",
         .reason = REFUSE_AMOUNT},
        {.label = "\".5.5\"", .kind = 's', .text = ".5.5", .reason = REFUSE_AMOUNT},
        {.label = "\"5.\"", .kind = 's', .text = "5.", .reason = REFUSE_AMOUNT},
        {.label = "\".\"", .kind = 's', .text = ".", .reason = REFUSE_AMOUNT},
        {.label = "\"+\"", .kind = 's', .text = "+", .reason = REFUSE_AMOUNT},
        {.label = "\"-\"", .kind = 's', .text = "-", .reason = REFUSE_AMOUNT},
        {.label = "\" 1.5\"", .kind = 's', .text = " 1.5", .reason = REFUSE_AMOUNT},
        {.label = "\"1.5 \"", .kind = 's', .text = "1.5 ", .reason = REFUSE_AMOUNT},
        {.label = "\"0.123456789\" (a ninth fraction digit)", .kind = 's',
         .text = "0.123456789", .reason = REFUSE_AMOUNT},
        {.label = "\"92233720369\"", .kind = 's', .text = "92233720369",
         .reason = REFUSE_AMOUNT},
        {.label = "\"-92233720369\"", .kind = 's', .text = "-92233720369",
         .reason = REFUSE_AMOUNT},
        {.label = "\"92233720368.54775808\" (one past the last satoshi)",
         .kind = 's', .text = "92233720368.54775808", .reason = REFUSE_AMOUNT},
        {.label = "\"9223372036854775807\"", .kind = 's',
         .text = "9223372036854775807", .reason = REFUSE_AMOUNT},
        {.label = "\"99999999999999999999999\"", .kind = 's',
         .text = "99999999999999999999999", .reason = REFUSE_AMOUNT}
    };
    /* Past the supply cap on either side: well-formed, but no spend may
     * name it (value + fee would overflow). */
    static const struct amount_case out_of_range[] = {
        {.label = "\"92233720368.54775807\" (INT64_MAX satoshis)", .kind = 's',
         .text = "92233720368.54775807", .reason = REFUSE_AMOUNT_RANGE},
        {.label = "\"21000000.00000001\"", .kind = 's',
         .text = "21000000.00000001", .reason = REFUSE_AMOUNT_RANGE},
        {.label = "\"21000001\"", .kind = 's', .text = "21000001",
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "\"-21000000.00000001\"", .kind = 's',
         .text = "-21000000.00000001", .reason = REFUSE_AMOUNT_RANGE},
        {.label = "\"-21000001\"", .kind = 's', .text = "-21000001",
         .reason = REFUSE_AMOUNT_RANGE}
    };
    /* Exactly minus the cap is still in range, so it keeps the sign refusal. */
    static const struct amount_case negative[] = {
        {.label = "\"-21000000\"", .kind = 's', .text = "-21000000",
         .reason = REFUSE_NONNEG}
    };
    return amount_cases(ok, CASE_COUNT(ok)) + amount_cases(bad, CASE_COUNT(bad)) +
           amount_cases(out_of_range, CASE_COUNT(out_of_range)) +
           amount_cases(negative, CASE_COUNT(negative));
}

static int strong_params_check_amount_numbers(void)
{
    static const struct amount_case ok[] = {
        {.label = "10", .kind = 'i', .num = 10, .want = 1000000000LL},
        {.label = "0", .kind = 'i', .num = 0, .want = 0},
        {.label = "21000000 (the whole supply)", .kind = 'i', .num = 21000000,
         .want = RPC_AMOUNT_MAX_ZAT},
        {.label = "21000000.0", .kind = 'd', .real = 21000000.0,
         .want = RPC_AMOUNT_MAX_ZAT},
        {.label = "1.5", .kind = 'd', .real = 1.5, .want = 150000000LL},
        {.label = "0.001", .kind = 'd', .real = 0.001, .want = 100000LL},
        {.label = "0.00000001", .kind = 'd', .real = 0.00000001, .want = 1},
        {.label = "0.1", .kind = 'd', .real = 0.1, .want = 10000000LL},
        {.label = "1e3", .kind = 'd', .real = 1e3, .want = 100000000000LL},
        {.label = "exact eight-place 1.5", .kind = 'f', .num = 150000000,
         .want = 150000000LL}
    };
    /* int64_t * 1e8 and the real cast were undefined past the range. */
    static const struct amount_case out_of_range[] = {
        {.label = "92233720369", .kind = 'i', .num = 92233720369LL,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "-92233720369", .kind = 'i', .num = -92233720369LL,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "21000001", .kind = 'i', .num = 21000001,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "-21000001", .kind = 'i', .num = -21000001,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "21000000.00000001", .kind = 'd', .real = 21000000.00000001,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "-21000000.00000001", .kind = 'd', .real = -21000000.00000001,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "INT64_MAX", .kind = 'i', .num = INT64_MAX,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "INT64_MIN", .kind = 'i', .num = INT64_MIN,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "1e11", .kind = 'd', .real = 1e11,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "-1e11", .kind = 'd', .real = -1e11,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "9.3e10", .kind = 'd', .real = 9.3e10,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "1e300", .kind = 'd', .real = 1e300,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "-1e300", .kind = 'd', .real = -1e300,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "DBL_MAX", .kind = 'd', .real = 1.7976931348623157e308,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "INFINITY", .kind = 'd', .real = (double)INFINITY,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "-INFINITY", .kind = 'd', .real = (double)-INFINITY,
         .reason = REFUSE_AMOUNT_RANGE},
        {.label = "NAN", .kind = 'd', .real = (double)NAN,
         .reason = ": amount is out of range"}
    };
    /* Negatives and non-numbers keep their existing refusals. */
    static const struct amount_case refused[] = {
        {.label = "-1", .kind = 'i', .num = -1, .reason = REFUSE_NONNEG},
        {.label = "-21000000 (exactly minus the cap)", .kind = 'i',
         .num = -21000000, .reason = REFUSE_NONNEG},
        {.label = "-1.5", .kind = 'd', .real = -1.5, .reason = REFUSE_NONNEG},
        {.label = "null", .kind = 'k', .num = 0, .reason = REFUSE_AMOUNT},
        {.label = "true", .kind = 'k', .num = 1, .reason = REFUSE_AMOUNT},
        {.label = "an array", .kind = 'k', .num = 2, .reason = REFUSE_AMOUNT},
        {.label = "an object", .kind = 'k', .num = 3, .reason = REFUSE_AMOUNT}
    };
    return amount_cases(ok, CASE_COUNT(ok)) +
           amount_cases(out_of_range, CASE_COUNT(out_of_range)) +
           amount_cases(refused, CASE_COUNT(refused));
}

int test_strong_params(void)
{
    int failures = 0;

    printf("\n=== Strong Params Tests ===\n");

    failures += strong_params_check_init_require_str();
    failures += strong_params_check_require_int();
    failures += strong_params_check_require_bool();
    failures += strong_params_check_permit_str();
    failures += strong_params_check_permit_int_bool();
    failures += strong_params_check_amount_units();
    failures += strong_params_check_amount_negative();
    failures += strong_params_check_amount_positive_missing();

    /* ── rpc_params_expect ────────────────────────────────────── */

    printf("rpc_params_expect: exact count... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_arr_str(&arr, "a");

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        rpc_params_expect(&p, 1, 2);
        if (!rpc_params_invalid(&p)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_params_expect: too few... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        rpc_params_expect(&p, 2, 3);
        if (rpc_params_invalid(&p)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    printf("rpc_params_expect: too many... ");
    {
        struct json_value arr;
        json_init(&arr);
        json_set_array(&arr);
        struct json_value s;
        json_init(&s);
        json_set_str(&s, "a");
        json_push_back(&arr, &s);
        json_set_str(&s, "b");
        json_push_back(&arr, &s);
        json_set_str(&s, "c");
        json_push_back(&arr, &s);
        json_free(&s);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        rpc_params_expect(&p, 1, 2);
        if (rpc_params_invalid(&p)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        json_free(&arr);
    }

    /* ── Error cascading: first error sticks ──────────────────── */

    printf("rpc_params: first error sticks (no cascade)... ");
    {
        struct json_value arr;
        json_init(&arr);
        make_empty_arr(&arr);

        struct rpc_params p;
        rpc_params_init(&p, &arr);
        rpc_require_str(&p, 0, "first");
        rpc_require_str(&p, 1, "second");
        if (rpc_params_invalid(&p) &&
            strstr(p.error, "first") != NULL)
            printf("OK\n");
        else { printf("FAIL (error=%s)\n", p.error); failures++; }
        json_free(&arr);
    }

    /* ── Strict coercion ──────────────────────────────────────── */

    failures += strong_params_check_int_text();
    failures += strong_params_check_int_real();
    failures += strong_params_check_int_types();
    failures += strong_params_check_int_wire();
    failures += strong_params_check_int_error_sticks();
    failures += strong_params_check_null_params();
    failures += strong_params_check_amount_text();
    failures += strong_params_check_amount_numbers();

    printf("\n%d strong_params test(s) failed\n", failures);
    return failures;
}
