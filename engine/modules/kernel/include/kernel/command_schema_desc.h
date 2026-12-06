/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * command_schema_desc.h - declare a command's INPUT schema fields once.
 *
 * A command input key's declared shape (name, kind, bounds) was spelled
 * out by hand in command_registry_input_types.c: once for the descriptor
 * arm that discover.schema publishes, and again for the validation arm
 * that types a value. Two spellings of one bound can drift, and a drifted
 * pair has no compile error and no test failure unless a test happens to
 * cover that exact field.
 *
 * Here a leaf declares its fields once, in a .def list of tuple
 * constructors, and every spelling is derived:
 *
 *   - the registry's row tables (command_registry_input_schemas.def)
 *     turn the same tuples into zcl_command_input_descriptor answers;
 *   - ZCL_DEFINE_REQ() compiles a typed request struct plus a metadata
 *     table whose offset is the exact offsetof of its member, so a
 *     handler binds input straight into C23 fields with no hand-written
 *     index, and no code generator.
 *
 * Cost: compile-time only. No runtime field registry, no allocation, no
 * global state, no reflection. The bind helper borrows pointers into the
 * caller's parsed JSON tree, so nothing is copied or owned here.
 *
 * Bounds are per kind and always inclusive:
 *   ZCL_SF_STR  byte lengths of the string
 *   ZCL_SF_INT  whole-number values
 *   ZCL_SF_OBJ  member-count ceiling; 0 means no ceiling
 *   ZCL_SF_ARR  item-count range
 *   ZCL_SF_BOOL carries no bounds
 *
 * `name` is an identifier token: it stringizes as the schema field name
 * and doubles as the bound struct member. Keys that are not identifiers
 * (a dashed CLI spelling such as max-bytes) do not fit a typed struct and
 * stay in the registry's hand-written key tables.
 */

#ifndef ZCL_KERNEL_COMMAND_SCHEMA_DESC_H
#define ZCL_KERNEL_COMMAND_SCHEMA_DESC_H

#include "json/json.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zcl_schema_field_kind {
    ZCL_SF_STR = 0,
    ZCL_SF_INT,
    ZCL_SF_BOOL,
    ZCL_SF_OBJ,
    ZCL_SF_ARR,
};

struct zcl_schema_field_desc {
    const char *name;
    enum zcl_schema_field_kind kind;
    bool required;
    int64_t min_len_or_val;
    int64_t max_len_or_val;
    const char *doc;
    /* Typed binding metadata for a ZCL_DEFINE_REQ struct; 0 in rows that
     * describe a schema without binding a struct. */
    size_t offset;
    size_t width;
};

/* Field constructors. Each expands to ONE parenthesised tuple
 * (Kind, name, mn, mx, req) so a list of them counts and walks as single
 * macro arguments. Kind is an undefined dispatch token. */
#define ZCL_DESC_STR(name, mn, mx) (Str, name, mn, mx, false)
#define ZCL_DESC_INT(name, lo, hi) (Int, name, lo, hi, false)
#define ZCL_DESC_BOOL(name)        (Bool, name, 0, 0, false)
#define ZCL_DESC_OBJ(name, mx)     (Obj, name, 0, mx, false)
#define ZCL_DESC_ARR(name, mn, mx) (Arr, name, mn, mx, false)

/* Mark any field tuple required. Idempotent. */
#define ZCL_DESC_REQ(fld) ZCL_DESC_REQ_D fld
#define ZCL_DESC_REQ_D(kd, nm, mn, mx, rq) (kd, nm, mn, mx, true)

/* Kind token to enum constant. */
#define ZCL_SF_KIND_Str  ZCL_SF_STR
#define ZCL_SF_KIND_Int  ZCL_SF_INT
#define ZCL_SF_KIND_Bool ZCL_SF_BOOL
#define ZCL_SF_KIND_Obj  ZCL_SF_OBJ
#define ZCL_SF_KIND_Arr  ZCL_SF_ARR

/* ZCL_DESC_ROW(tuple, doc): one struct zcl_schema_field_desc initializer
 * for a hand-placed table row. No struct binding: offset and width are 0.
 * Parameter names (fld/dt/kd/nm/mn/mx/rq) never collide with the
 * designators below, so substitution cannot rewrite a designator. */
#define ZCL_DESC_ROW(fld, dt) { ZCL_DESC_ROW_D fld, .doc = dt }
#define ZCL_DESC_ROW_D(kd, nm, mn, mx, rq) \
    .name = #nm, .kind = ZCL_SF_KIND_##kd, .required = rq, \
    .min_len_or_val = (int64_t)(mn), .max_len_or_val = (int64_t)(mx), \
    .offset = 0, .width = 0

/* Tuple walk machinery (the only mechanical part of this header).
 * ZCL_REQ_WALK(s, op, fields...) applies op(s, tuple) to every field,
 * in list order, threading the fixed `s` argument (the request struct
 * tag) through the walk so row emitters can take its offsetof.
 * A list longer than ZCL_REQ_FIELD_MAX fails to compile: raise the
 * tables here deliberately, as the correct answer. */
#define ZCL_REQ_FIELD_MAX 24
#define ZCL_REQ_CAT(a, b)  ZCL_REQ_CAT_(a, b)
#define ZCL_REQ_CAT_(a, b) a##b
#define ZCL_REQ_NARG(...)  ZCL_REQ_NARG_(__VA_ARGS__, ZCL_REQ_RSEQ())
#define ZCL_REQ_NARG_(...) ZCL_REQ_ARG_N(__VA_ARGS__)
#define ZCL_REQ_ARG_N( \
    _1, _2, _3, _4, _5, _6, _7, _8, _9, _10, _11, _12, \
    _13, _14, _15, _16, _17, _18, _19, _20, _21, _22, _23, _24, N, ...) N
#define ZCL_REQ_RSEQ() \
    24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, \
    8, 7, 6, 5, 4, 3, 2, 1, 0
#define ZCL_REQ_WALK(s, op, ...) \
    ZCL_REQ_CAT(ZCL_REQ_WALK_, ZCL_REQ_NARG(__VA_ARGS__))(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_1(s, op, a) op(s, a)
#define ZCL_REQ_WALK_2(s, op, a, ...) op(s, a) ZCL_REQ_WALK_1(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_3(s, op, a, ...) op(s, a) ZCL_REQ_WALK_2(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_4(s, op, a, ...) op(s, a) ZCL_REQ_WALK_3(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_5(s, op, a, ...) op(s, a) ZCL_REQ_WALK_4(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_6(s, op, a, ...) op(s, a) ZCL_REQ_WALK_5(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_7(s, op, a, ...) op(s, a) ZCL_REQ_WALK_6(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_8(s, op, a, ...) op(s, a) ZCL_REQ_WALK_7(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_9(s, op, a, ...) op(s, a) ZCL_REQ_WALK_8(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_10(s, op, a, ...) op(s, a) ZCL_REQ_WALK_9(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_11(s, op, a, ...) op(s, a) ZCL_REQ_WALK_10(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_12(s, op, a, ...) op(s, a) ZCL_REQ_WALK_11(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_13(s, op, a, ...) op(s, a) ZCL_REQ_WALK_12(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_14(s, op, a, ...) op(s, a) ZCL_REQ_WALK_13(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_15(s, op, a, ...) op(s, a) ZCL_REQ_WALK_14(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_16(s, op, a, ...) op(s, a) ZCL_REQ_WALK_15(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_17(s, op, a, ...) op(s, a) ZCL_REQ_WALK_16(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_18(s, op, a, ...) op(s, a) ZCL_REQ_WALK_17(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_19(s, op, a, ...) op(s, a) ZCL_REQ_WALK_18(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_20(s, op, a, ...) op(s, a) ZCL_REQ_WALK_19(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_21(s, op, a, ...) op(s, a) ZCL_REQ_WALK_20(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_22(s, op, a, ...) op(s, a) ZCL_REQ_WALK_21(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_23(s, op, a, ...) op(s, a) ZCL_REQ_WALK_22(s, op, __VA_ARGS__)
#define ZCL_REQ_WALK_24(s, op, a, ...) op(s, a) ZCL_REQ_WALK_23(s, op, __VA_ARGS__)

/* Struct member per field tuple. The Kind token selects the slot type;
 * string, object and array slots borrow storage from the parsed JSON
 * document that binds them, so a request struct owns no copy. */
#define ZCL_REQ_MEMBER(st, fld) ZCL_REQ_MEMBER_D fld
#define ZCL_REQ_MEMBER_D(kd, nm, mn, mx, rq) \
    ZCL_REQ_TYPE_##kd nm;
#define ZCL_REQ_TYPE_Str  const char *
#define ZCL_REQ_TYPE_Int  int64_t
#define ZCL_REQ_TYPE_Bool bool
#define ZCL_REQ_TYPE_Obj  const struct json_value *
#define ZCL_REQ_TYPE_Arr  const struct json_value *

/* Metadata row per field tuple: the exact offsetof of the member the same
 * list declared, so a row and a struct member cannot disagree.
 *
 * The two-level expansion is the standard deferred-invocation idiom for
 * threading one extra argument through a tuple destructure: ZCL_REQ_ROW_D
 * re-opens the ZCL_REQ_ROW_E invocation and the ", st)" that follows in
 * ZCL_REQ_ROW's body closes it, carrying the struct tag into every row.
 * The trailing comma separates rows in the array initializer the walk
 * builds (a trailing comma after the last row is legal C). */
#define ZCL_REQ_ROW(st, fld) ZCL_REQ_ROW_D fld, st)
#define ZCL_REQ_ROW_D(kd, nm, mn, mx, rq) \
    ZCL_REQ_ROW_E(kd, nm, mn, mx, rq
#define ZCL_REQ_ROW_E(kd, nm, mn, mx, rq, st) \
    { .name = #nm, .kind = ZCL_SF_KIND_##kd, .required = rq, \
      .min_len_or_val = (int64_t)(mn), .max_len_or_val = (int64_t)(mx), \
      .doc = "", .offset = offsetof(struct st, nm), \
      .width = sizeof(((struct st *)0)->nm) },

/* ZCL_DEFINE_REQ(sname, LIST); - compile a typed request struct and its
 * metadata table from ONE field list. Write the trailing semicolon, as
 * for a struct definition: the expansion is one struct definition
 * followed by one static metadata array.
 *
 *   #define MY_REQ_FIELDS \
 *       ZCL_DESC_REQ(ZCL_DESC_STR(path, 1, 128)), \
 *       ZCL_DESC_INT(offset, 0, 16384), \
 *       ZCL_DESC_BOOL(verbose)
 *   ZCL_DEFINE_REQ(my_req, MY_REQ_FIELDS);
 *
 * expands to struct my_req with members path, offset, verbose and to
 * static const struct zcl_schema_field_desc my_req_schema[] whose rows
 * carry each member's exact offsetof and width. Bind with
 * zcl_schema_bind_json(). */
#define ZCL_DEFINE_REQ(sname, ...) \
    struct sname { \
        ZCL_REQ_WALK(sname, ZCL_REQ_MEMBER, __VA_ARGS__) \
    }; \
    static const struct zcl_schema_field_desc sname##_schema[] = { \
        ZCL_REQ_WALK(sname, ZCL_REQ_ROW, __VA_ARGS__) \
    }

static inline bool zcl_schema_bind_refuse(char *why, size_t why_size,
                                          const char *name)
{
    if (why && why_size)
        snprintf(why, why_size, "schema bind refused for field '%s'",
                 name ? name : "");
    return false;
}

/* True when value's JSON type matches the field kind. */
static inline bool zcl_schema_kind_matches(
    const struct zcl_schema_field_desc *field, const struct json_value *value)
{
    switch (field->kind) {
    case ZCL_SF_STR:
        return value->type == JSON_STR;
    case ZCL_SF_INT:
        return value->type == JSON_INT;
    case ZCL_SF_BOOL:
        return value->type == JSON_BOOL;
    case ZCL_SF_OBJ:
        return value->type == JSON_OBJ;
    case ZCL_SF_ARR:
        return value->type == JSON_ARR;
    }
    return false;
}

/* True when value satisfies the row's inclusive bounds. A ZCL_SF_BOOL row
 * has none; a ZCL_SF_OBJ row's ceiling of 0 means no ceiling. */
static inline bool zcl_schema_bounds_ok(
    const struct zcl_schema_field_desc *field, const struct json_value *value)
{
    if (field->kind == ZCL_SF_INT)
        return json_get_int(value) >= field->min_len_or_val &&
               json_get_int(value) <= field->max_len_or_val;
    if (field->kind == ZCL_SF_STR) {
        const char *text = json_get_str(value);
        int64_t len = text ? (int64_t)strlen(text) : 0;
        return len >= field->min_len_or_val && len <= field->max_len_or_val;
    }
    if (field->kind == ZCL_SF_BOOL)
        return true;
    int64_t count = (int64_t)value->num_children;
    if (field->min_len_or_val > 0 && count < field->min_len_or_val)
        return false;
    return field->max_len_or_val <= 0 || count <= field->max_len_or_val;
}

/* Write one bound value into its slot. The slot types are exactly the
 * members ZCL_REQ_TYPE_* declare, and offset and width come from the same
 * list, so this cannot write the wrong field. */
static inline void zcl_schema_bind_slot(
    const struct zcl_schema_field_desc *field,
    const struct json_value *value, char *out)
{
    char *slot = out + field->offset;
    switch (field->kind) {
    case ZCL_SF_STR: {
        const char *text = json_get_str(value);
        memcpy(slot, &text, sizeof text);
        break;
    }
    case ZCL_SF_INT: {
        int64_t number = json_get_int(value);
        memcpy(slot, &number, sizeof number);
        break;
    }
    case ZCL_SF_BOOL: {
        bool flag = json_get_bool(value);
        memcpy(slot, &flag, sizeof flag);
        break;
    }
    default: {
        const struct json_value *item = value;
        memcpy(slot, &item, sizeof item);
        break;
    }
    }
}

/* Bind a parsed JSON object into a ZCL_DEFINE_REQ'd struct through the
 * metadata table: zero allocation and no copies (string, object and array
 * slots borrow pointers into `object`, which must outlive the struct).
 * `out` is zeroed first, so a field the document omits reads back as a
 * zero slot. Fail-closed - false and a why line for NULL arguments, a
 * non-object document, a missing required field, a kind mismatch, a bound
 * violation, or a row whose offset and width would run past out_size.
 *
 * This binds shape; it is not a dispatch authority. The transport gate
 * (zcl_command_registry_input_validate) stays the single validation
 * point for a command invocation. */
static inline bool zcl_schema_bind_json(
    const struct json_value *object,
    const struct zcl_schema_field_desc *fields, size_t field_count,
    void *out, size_t out_size, char *why, size_t why_size)
{
    if (!object || !fields || !out || out_size == 0 ||
        object->type != JSON_OBJ)
        return zcl_schema_bind_refuse(why, why_size, "the input document");
    memset(out, 0, out_size);
    for (size_t i = 0; i < field_count; i++) {
        const struct zcl_schema_field_desc *field = &fields[i];
        if (field->offset > out_size ||
            field->width > out_size - field->offset)
            return zcl_schema_bind_refuse(why, why_size, field->name);
        const struct json_value *value = json_get(object, field->name);
        if (!value) {
            if (field->required)
                return zcl_schema_bind_refuse(why, why_size, field->name);
            continue;
        }
        if (!zcl_schema_kind_matches(field, value) ||
            !zcl_schema_bounds_ok(field, value))
            return zcl_schema_bind_refuse(why, why_size, field->name);
        zcl_schema_bind_slot(field, value, out);
    }
    return true;
}

#ifdef __cplusplus
}
#endif

#endif /* ZCL_KERNEL_COMMAND_SCHEMA_DESC_H */
