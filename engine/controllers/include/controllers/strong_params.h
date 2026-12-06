/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Strong Parameters — Rails-style input validation for RPC handlers.
 *
 * Pattern:
 *   struct rpc_params p;
 *   rpc_params_init(&p, params);
 *   const char *addr = rpc_require_str(&p, 0, "address");
 *   int64_t amt = rpc_require_amount(&p, 1, "amount");
 *   int confs = rpc_permit_int(&p, 2, "minconf", 1);  // default=1
 *   if (rpc_params_invalid(&p)) {
 *       rpc_params_error(&p, result);
 *       return false;
 *   }
 *
 * Benefits:
 *   - Declarative param extraction (self-documenting)
 *   - Automatic type checking with clear error messages
 *   - Default values for optional params
 *   - Prevents accessing unpermitted params
 */

#ifndef ZCL_CONTROLLERS_STRONG_PARAMS_H
#define ZCL_CONTROLLERS_STRONG_PARAMS_H

#include "json/json.h"
#include "util/parse_num.h"
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RPC_PARAM_ERROR_MAX 256

struct rpc_params {
    const struct json_value *raw;
    char error[RPC_PARAM_ERROR_MAX];
    bool valid;
};

static inline void rpc_params_init(struct rpc_params *p,
                                    const struct json_value *params)
{
    p->raw = params;
    p->error[0] = '\0';
    p->valid = true;
}

static inline bool rpc_params_invalid(const struct rpc_params *p)
{
    return !p->valid;
}

static inline void rpc_params_set_error(struct rpc_params *p,
                                         const char *msg)
{
    if (p->valid) {
        snprintf(p->error, RPC_PARAM_ERROR_MAX, "%s", msg);
        p->valid = false;
    }
}

static inline void rpc_params_error(const struct rpc_params *p,
                                     struct json_value *result)
{
    json_set_str(result, p->error);
}

/* Read a named string, returning NULL for absent or non-string values. */
static inline const char *rpc_json_string(const struct json_value *object,
                                          const char *key)
{
    const struct json_value *value = json_get(object, key);
    return value && value->type == JSON_STR ? json_get_str(value) : NULL;
}

/* ── Integer Coercion (shared by require and permit) ──────────── */

/* 2^63, the first double past int64_t: every finite double from INT64_MIN
 * up to it is a whole number an int64_t holds. */
#define RPC_INT64_DOUBLE_LIMIT 9223372036854775808.0

static inline bool rpc_is_digit(char c)
{
    return c >= '0' && c <= '9';
}

/* Decimal integer text: an optional sign, then digits through the end of the
 * string. False for empty or partial text and for values beyond int64_t. */
static inline bool rpc_int_parse_text(const char *s, int64_t *out)
{
    const char *d = (*s == '+' || *s == '-') ? s + 1 : s;
    if (!rpc_is_digit(*d)) return false;
    for (const char *c = d + 1; *c; c++) {
        if (!rpc_is_digit(*c)) return false;
    }
    return zcl_parse_i64(s, out);
}

/* Position idx of raw as an integer: an integral JSON number, or decimal
 * integer text, which is how the CLI delivers argv. Returns NULL with *out
 * set; any other value returns the reason it was refused. */
static inline const char *rpc_int_at(const struct json_value *raw,
                                     size_t idx,
                                     int64_t *out)
{
    const struct json_value *v = json_at(raw, idx);
    if (v->type == JSON_INT) {
        *out = json_get_int(v);
        return NULL;
    }
    if (v->type == JSON_STR)
        return rpc_int_parse_text(json_get_str(v), out)
                   ? NULL : "must be a decimal integer";
    if (v->type != JSON_REAL) return "must be numeric";
    double d = json_get_real(v);
    if (!isfinite(d) || d < (double)INT64_MIN || d >= RPC_INT64_DOUBLE_LIMIT)
        return "is out of integer range";
    *out = (int64_t)d;
    return (double)*out == d ? NULL : "must be a whole number";
}

/* Reads position idx as an integer. A refused value records
 * "Parameter <name> <reason>" and returns fallback. */
static inline int64_t rpc_int_param(struct rpc_params *p,
                                    size_t idx,
                                    const char *name,
                                    int64_t fallback)
{
    int64_t n = 0;
    const char *why = rpc_int_at(p->raw, idx, &n);
    if (why) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Parameter %s %s", name, why);
        rpc_params_set_error(p, buf);
        return fallback;
    }
    return n;
}

/* ── Required Parameters ──────────────────────────────────────── */

/* Require a string at position idx. Returns NULL on error. */
static inline const char *rpc_require_str(struct rpc_params *p,
                                           size_t idx,
                                           const char *name)
{
    if (!p->valid) return NULL;
    if (json_size(p->raw) <= idx) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Missing required parameter: %s", name);
        rpc_params_set_error(p, buf);
        return NULL;
    }
    const struct json_value *v = json_at(p->raw, idx);
    if (v->type != JSON_STR) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Parameter %s must be a string", name);
        rpc_params_set_error(p, buf);
        return NULL;
    }
    return json_get_str(v);
}

/* Require an integer at position idx. Returns 0 on error. */
static inline int64_t rpc_require_int(struct rpc_params *p,
                                       size_t idx,
                                       const char *name)
{
    if (!p->valid) return 0;
    if (json_size(p->raw) <= idx) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Missing required parameter: %s", name);
        rpc_params_set_error(p, buf);
        return 0;
    }
    return rpc_int_param(p, idx, name, 0);
}

/* Require a boolean at position idx. Returns false on error. */
static inline bool rpc_require_bool(struct rpc_params *p,
                                     size_t idx,
                                     const char *name)
{
    if (!p->valid) return false;
    if (json_size(p->raw) <= idx) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Missing required parameter: %s", name);
        rpc_params_set_error(p, buf);
        return false;
    }
    const struct json_value *v = json_at(p->raw, idx);
    if (v->type == JSON_BOOL) return json_get_bool(v);
    if (v->type == JSON_INT) return json_get_int(v) != 0;
    char buf[RPC_PARAM_ERROR_MAX];
    snprintf(buf, sizeof(buf), "Parameter %s must be boolean", name);
    rpc_params_set_error(p, buf);
    return false;
}

/* ── Optional Parameters (with defaults) ──────────────────────── */

static inline const char *rpc_permit_str(struct rpc_params *p,
                                          size_t idx,
                                          const char *name,
                                          const char *default_val)
{
    if (!p->valid) return default_val;
    if (json_size(p->raw) <= idx) return default_val;
    const struct json_value *v = json_at(p->raw, idx);
    if (v->type == JSON_NULL) return default_val;
    if (v->type != JSON_STR) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Parameter %s must be a string", name);
        rpc_params_set_error(p, buf);
        return default_val;
    }
    return json_get_str(v);
}

static inline int64_t rpc_permit_int(struct rpc_params *p,
                                      size_t idx,
                                      const char *name,
                                      int64_t default_val)
{
    if (!p->valid) return default_val;
    if (json_size(p->raw) <= idx) return default_val;
    if (json_at(p->raw, idx)->type == JSON_NULL) return default_val;
    return rpc_int_param(p, idx, name, default_val);
}

static inline bool rpc_permit_bool(struct rpc_params *p,
                                    size_t idx,
                                    const char *name,
                                    bool default_val)
{
    if (!p->valid) return default_val;
    if (json_size(p->raw) <= idx) return default_val;
    const struct json_value *v = json_at(p->raw, idx);
    if (v->type == JSON_NULL) return default_val;
    if (v->type == JSON_BOOL) return json_get_bool(v);
    if (v->type == JSON_INT) return json_get_int(v) != 0;
    char buf[RPC_PARAM_ERROR_MAX];
    snprintf(buf, sizeof(buf), "Parameter %s must be boolean", name);
    rpc_params_set_error(p, buf);
    return default_val;
}

/* ── Amount Parsing (satoshi-safe) ────────────────────────────── */

#define RPC_ZCL_SATOSHIS 100000000LL

/* The MoneyRange bound of core/amount.h (MAX_MONEY): a spend of more would
 * overflow value + fee downstream. */
#define RPC_AMOUNT_MAX_ZAT (21000000LL * RPC_ZCL_SATOSHIS)

/* Whole-ZCL digits at *ps, stopping before the first non-digit. False once
 * the count could not fit the satoshi range. */
static inline bool rpc_amount_whole(const char **ps, int64_t *out)
{
    int64_t n = 0;
    for (; rpc_is_digit(**ps); (*ps)++) {
        if (n > (INT64_MAX / RPC_ZCL_SATOSHIS - (**ps - '0')) / 10)
            return false;
        n = n * 10 + (**ps - '0');
    }
    *out = n;
    return true;
}

/* Fraction digits at *ps as satoshis; one to eight of them, all counted. */
static inline bool rpc_amount_fraction(const char **ps, int64_t *out)
{
    if (!rpc_is_digit(**ps)) return false;
    int64_t n = 0;
    for (int64_t scale = RPC_ZCL_SATOSHIS / 10; rpc_is_digit(**ps); (*ps)++) {
        if (scale == 0) return false;
        n += (**ps - '0') * scale;
        scale /= 10;
    }
    *out = n;
    return true;
}

/* Satoshis named by ZCL amount text: an optional sign, digits on at least one
 * side of an optional dot, and one to eight digits after the dot — the
 * grammar of vault_intent_parse_zcl_amount. False for any other shape and for
 * a magnitude beyond int64_t. */
static inline bool rpc_amount_parse_string(const char *s, int64_t *out)
{
    bool negative = (*s == '-');
    if (*s == '+' || *s == '-') s++;
    const char *t = s;
    int64_t whole = 0;
    if (!rpc_amount_whole(&s, &whole)) return false;
    bool any = s != t;
    int64_t frac = 0;
    if (*s == '.') {
        s++;
        if (!rpc_amount_fraction(&s, &frac)) return false;
        any = true;
    }
    if (!any || *s) return false;
    if (whole > (INT64_MAX - frac) / RPC_ZCL_SATOSHIS) return false;
    *out = whole * RPC_ZCL_SATOSHIS + frac;
    if (negative) *out = -*out;
    return true;
}

/* Satoshis named by a JSON number. False when the scaled value would fall
 * outside int64_t, where the conversion would be undefined. */
static inline bool rpc_amount_number(const struct json_value *v, int64_t *out)
{
    if (v->type == JSON_INT) {
        int64_t zcl = json_get_int(v);
        if (zcl > INT64_MAX / RPC_ZCL_SATOSHIS ||
            zcl < INT64_MIN / RPC_ZCL_SATOSHIS)
            return false;
        *out = zcl * RPC_ZCL_SATOSHIS;
        return true;
    }
    double scaled = json_get_real(v) * (double)RPC_ZCL_SATOSHIS;
    if (!isfinite(scaled) || scaled <= -(double)RPC_AMOUNT_MAX_ZAT - 0.5 ||
        scaled >= (double)RPC_AMOUNT_MAX_ZAT + 0.5)
        return false;
    *out = (int64_t)(scaled >= 0.0 ? scaled + 0.5 : scaled - 0.5);
    return true;
}

/* Parse a ZCL amount from string or number, returning satoshis.
 * Handles both "0.001" (string) and 0.001 (number) forms. Refuses anything
 * outside [-RPC_AMOUNT_MAX_ZAT, RPC_AMOUNT_MAX_ZAT] as out of range. */
static inline int64_t rpc_require_amount(struct rpc_params *p,
                                          size_t idx,
                                          const char *name)
{
    if (!p->valid) return 0;
    if (json_size(p->raw) <= idx) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Missing required parameter: %s", name);
        rpc_params_set_error(p, buf);
        return 0;
    }
    const struct json_value *v = json_at(p->raw, idx);
    int64_t satoshis = 0;
    if (v->type == JSON_INT || v->type == JSON_REAL) {
        if (!rpc_amount_number(v, &satoshis)) {
            char buf[RPC_PARAM_ERROR_MAX];
            snprintf(buf, sizeof(buf), "Parameter %s: amount is out of range",
                     name);
            rpc_params_set_error(p, buf);
            return 0;
        }
    } else if (v->type != JSON_STR ||
               !rpc_amount_parse_string(json_get_str(v), &satoshis)) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Parameter %s must be a valid amount", name);
        rpc_params_set_error(p, buf);
        return 0;
    }
    if (satoshis > RPC_AMOUNT_MAX_ZAT || satoshis < -RPC_AMOUNT_MAX_ZAT) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Parameter %s: amount is out of range",
                 name);
        rpc_params_set_error(p, buf);
        return 0;
    }
    if (satoshis < 0) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf), "Parameter %s: amount must be non-negative", name);
        rpc_params_set_error(p, buf);
        return 0;
    }
    return satoshis;
}

/* ── Param Count Validation ───────────────────────────────────── */

static inline void rpc_params_expect(struct rpc_params *p,
                                      size_t min_params,
                                      size_t max_params)
{
    if (!p->valid) return;
    size_t n = json_size(p->raw);
    if (n < min_params) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf),
                 "Expected at least %zu parameter(s), got %zu",
                 min_params, n);
        rpc_params_set_error(p, buf);
    } else if (n > max_params) {
        char buf[RPC_PARAM_ERROR_MAX];
        snprintf(buf, sizeof(buf),
                 "Expected at most %zu parameter(s), got %zu",
                 max_params, n);
        rpc_params_set_error(p, buf);
    }
}

/* ── Help Check Macro ─────────────────────────────────────────── */

/* Standard help dispatch — use at the top of every RPC handler.
 * Emits help text and returns true if help is requested. */
#define RPC_HELP(help, result, text) do { \
    if (help) { \
        json_set_str(result, text); \
        return true; \
    } \
} while (0)

#endif
