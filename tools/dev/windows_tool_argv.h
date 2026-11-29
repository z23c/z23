/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * UTF-16 command lines for standalone Windows development launchers. */
#ifndef Z23_WINDOWS_TOOL_ARGV_H
#define Z23_WINDOWS_TOOL_ARGV_H

#include "base/safe_alloc.h"
#include <stdbool.h>
#include <stdlib.h>
#include <wchar.h>

struct wide_buffer {
    wchar_t *data;
    size_t used;
    size_t capacity;
};

static bool append_wide(struct wide_buffer *buffer, wchar_t value)
{
    if (buffer->used == buffer->capacity) {
        size_t next = buffer->capacity ? buffer->capacity * 2u : 256u;
        if (next < buffer->capacity || next > 32768u)
            return false;
        wchar_t *grown = zcl_realloc(buffer->data, next * sizeof(*grown),
                                     "Windows tool command line");
        if (!grown)
            return false;
        buffer->data = grown;
        buffer->capacity = next;
    }
    buffer->data[buffer->used++] = value;
    return true;
}

static bool append_repeated(struct wide_buffer *buffer, wchar_t value,
                           size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (!append_wide(buffer, value))
            return false;
    return true;
}

/* One non-backslash cursor value: a quote is preceded by doubled backslashes,
 * a NUL ends the argument (doubled backslashes only when quoted). */
static bool append_argument_char(struct wide_buffer *line, wchar_t value,
                                 size_t slashes, bool quote)
{
    if (value == L'\"')
        return append_repeated(line, L'\\', slashes * 2u + 1u) &&
               append_wide(line, L'\"');
    if (value == 0 && quote)
        slashes *= 2u;
    return append_repeated(line, L'\\', slashes) &&
           (value == 0 || append_wide(line, value));
}

/* CommandLineToArgvW-compatible quoting, including trailing backslashes. */
static bool append_argument(struct wide_buffer *line, const wchar_t *argument)
{
    if (line->used && !append_wide(line, L' '))
        return false;
    bool quote = !argument[0] || wcspbrk(argument, L" \t\n\v\"") != NULL;
    if (quote && !append_wide(line, L'\"'))
        return false;
    size_t slashes = 0;
    for (const wchar_t *cursor = argument;; cursor++) {
        if (*cursor == L'\\') {
            slashes++;
            continue;
        }
        if (!append_argument_char(line, *cursor, slashes, quote))
            return false;
        if (*cursor == 0)
            break;
        slashes = 0;
    }
    return (!quote || append_wide(line, L'\"')) && append_wide(line, 0);
}

static wchar_t *windows_tool_command_line(wchar_t *const argv[])
{
    struct wide_buffer line = {0};
    for (size_t i = 0; argv[i]; i++) {
        if (line.used)
            line.used--; /* replace previous NUL */
        if (!append_argument(&line, argv[i])) {
            free(line.data);
            return NULL;
        }
    }
    return line.data;
}

static bool windows_tool_absolute_path(const wchar_t *path)
{
    return path && ((path[0] && path[1] == L':' &&
                     (path[2] == L'\\' || path[2] == L'/')) ||
                    (path[0] == L'\\' && path[1] == L'\\'));
}

#endif
