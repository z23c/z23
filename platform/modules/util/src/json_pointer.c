/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Resolve RFC 6901 JSON Pointers and encode or decode bounded tokens without
 * allocation or mutation of the source tree.
 */

#include "util/json_pointer.h"

#include <string.h>

/* Measure and validate before writing so refusals never expose partial data. */
static enum json_pointer_status decoded_length(const char *text, size_t len,
                                               size_t *decoded)
{
    size_t count = 0;
    for (size_t i = 0; i < len; i++) {
        if (text[i] == '\0')
            return JSON_PTR_ERR_SYNTAX;
        if (text[i] == '~') {
            if (++i == len)
                return JSON_PTR_ERR_SYNTAX;
            if (text[i] != '0' && text[i] != '1')
                return JSON_PTR_ERR_SYNTAX;
        }
        if (++count > JSON_POINTER_MAX_TOKEN_LEN)
            return JSON_PTR_ERR_TOKEN_TOO_LONG;
    }
    *decoded = count;
    return JSON_PTR_OK;
}

enum json_pointer_status json_pointer_unescape_token(const char *escaped,
    size_t escaped_len, char *out, size_t cap, size_t *out_len)
{
    if (!escaped || !out || !out_len)
        return JSON_PTR_ERR_INVALID_ARG;
    size_t len = 0;
    enum json_pointer_status status = decoded_length(escaped, escaped_len, &len);
    if (status != JSON_PTR_OK)
        return status;
    if (cap <= len)
        return JSON_PTR_ERR_BUF_TOO_SMALL;
    size_t pos = 0;
    for (size_t i = 0; i < escaped_len; i++) {
        char c = escaped[i];
        if (c == '~')
            c = escaped[++i] == '0' ? '~' : '/';
        out[pos++] = c;
    }
    out[pos] = '\0';
    *out_len = pos;
    return JSON_PTR_OK;
}

static enum json_pointer_status escaped_length(const char *token,
    size_t *plain_len, size_t *escaped_len)
{
    size_t len = 0;
    size_t needed = 0;
    while (token[len]) {
        if (len == JSON_POINTER_MAX_TOKEN_LEN)
            return JSON_PTR_ERR_TOKEN_TOO_LONG;
        needed += (token[len] == '~' || token[len] == '/') ? 2 : 1;
        len++;
    }
    *plain_len = len;
    *escaped_len = needed;
    return JSON_PTR_OK;
}

enum json_pointer_status json_pointer_escape_token(const char *token,
    char *out, size_t cap, size_t *out_len)
{
    if (!token || !out || !out_len)
        return JSON_PTR_ERR_INVALID_ARG;
    size_t len = 0;
    size_t needed = 0;
    enum json_pointer_status status = escaped_length(token, &len, &needed);
    if (status != JSON_PTR_OK)
        return status;
    if (cap <= needed)
        return JSON_PTR_ERR_BUF_TOO_SMALL;
    size_t pos = 0;
    for (size_t i = 0; i < len; i++) {
        char c = token[i];
        if (c == '~' || c == '/') {
            out[pos++] = '~';
            c = c == '~' ? '0' : '1';
        }
        out[pos++] = c;
    }
    out[pos] = '\0';
    *out_len = pos;
    return JSON_PTR_OK;
}

static enum json_pointer_status validate_pointer(const char *pointer)
{
    if (!pointer)
        return JSON_PTR_ERR_INVALID_ARG;
    if (*pointer == '\0')
        return JSON_PTR_OK;
    if (*pointer != '/')
        return JSON_PTR_ERR_SYNTAX;
    const char *token = pointer + 1;
    for (;;) {
        const char *end = strchr(token, '/');
        size_t len = end ? (size_t)(end - token) : strlen(token);
        size_t decoded = 0;
        enum json_pointer_status status = decoded_length(token, len, &decoded);
        if (status != JSON_PTR_OK)
            return status;
        if (!end)
            return JSON_PTR_OK;
        token = end + 1;
    }
}

bool json_pointer_is_valid(const char *pointer)
{
    return validate_pointer(pointer) == JSON_PTR_OK;
}

static enum json_pointer_status array_index(const char *token, size_t *index)
{
    if (strcmp(token, "-") == 0)
        return JSON_PTR_ERR_NOT_FOUND;
    if (*token == '\0')
        return JSON_PTR_ERR_TYPE_MISMATCH;
    if (token[0] == '0' && token[1] != '\0')
        return JSON_PTR_ERR_TYPE_MISMATCH;
    /* Validate all digits first: overflow must not hide malformed grammar. */
    for (const char *p = token; *p; p++) {
        if (*p < '0' || *p > '9')
            return JSON_PTR_ERR_TYPE_MISMATCH;
    }
    size_t value = 0;
    for (const char *p = token; *p; p++) {
        size_t digit = (size_t)(*p - '0');
        if (value > (SIZE_MAX - digit) / 10)
            return JSON_PTR_ERR_NOT_FOUND;
        value = value * 10 + digit;
    }
    *index = value;
    return JSON_PTR_OK;
}

static enum json_pointer_status select_child(const struct json_value *value,
    const char *token, const struct json_value **out)
{
    if (value->type == JSON_OBJ) {
        *out = json_get(value, token);
        return *out ? JSON_PTR_OK : JSON_PTR_ERR_NOT_FOUND;
    }
    if (value->type != JSON_ARR)
        return JSON_PTR_ERR_TYPE_MISMATCH;
    size_t index = 0;
    enum json_pointer_status status = array_index(token, &index);
    if (status != JSON_PTR_OK)
        return status;
    if (index >= value->num_children)
        return JSON_PTR_ERR_NOT_FOUND;
    *out = &value->children[index];
    return JSON_PTR_OK;
}

enum json_pointer_status json_pointer_resolve(const struct json_value *root,
    const char *pointer, const struct json_value **out)
{
    if (!out)
        return JSON_PTR_ERR_INVALID_ARG;
    if (!root)
        return JSON_PTR_ERR_INVALID_ARG;
    enum json_pointer_status status = validate_pointer(pointer);
    if (status != JSON_PTR_OK)
        return status;
    const struct json_value *value = root;
    const char *part = pointer;
    while (*part) {
        const char *start = part + 1;
        const char *end = strchr(start, '/');
        size_t len = end ? (size_t)(end - start) : strlen(start);
        char token[JSON_POINTER_MAX_TOKEN_LEN + 1];
        size_t decoded = 0;
        status = json_pointer_unescape_token(start, len, token, sizeof(token), &decoded);
        if (status != JSON_PTR_OK)
            return status;
        status = select_child(value, token, &value);
        if (status != JSON_PTR_OK)
            return status;
        part = start + len;
    }
    *out = value;
    return JSON_PTR_OK;
}

enum json_pointer_status json_pointer_get_string(const struct json_value *root,
    const char *pointer, const char **out)
{
    if (!out)
        return JSON_PTR_ERR_INVALID_ARG;
    const struct json_value *value = NULL;
    enum json_pointer_status status = json_pointer_resolve(root, pointer, &value);
    if (status != JSON_PTR_OK)
        return status;
    if (value->type != JSON_STR || !value->val.s)
        return JSON_PTR_ERR_TYPE_MISMATCH;
    *out = value->val.s;
    return JSON_PTR_OK;
}

enum json_pointer_status json_pointer_get_int64(const struct json_value *root,
    const char *pointer, int64_t *out)
{
    if (!out)
        return JSON_PTR_ERR_INVALID_ARG;
    const struct json_value *value = NULL;
    enum json_pointer_status status = json_pointer_resolve(root, pointer, &value);
    if (status != JSON_PTR_OK)
        return status;
    if (value->type != JSON_INT)
        return JSON_PTR_ERR_TYPE_MISMATCH;
    *out = value->val.i;
    return JSON_PTR_OK;
}

enum json_pointer_status json_pointer_get_bool(const struct json_value *root,
    const char *pointer, bool *out)
{
    if (!out)
        return JSON_PTR_ERR_INVALID_ARG;
    const struct json_value *value = NULL;
    enum json_pointer_status status = json_pointer_resolve(root, pointer, &value);
    if (status != JSON_PTR_OK)
        return status;
    if (value->type != JSON_BOOL)
        return JSON_PTR_ERR_TYPE_MISMATCH;
    *out = value->val.b;
    return JSON_PTR_OK;
}
