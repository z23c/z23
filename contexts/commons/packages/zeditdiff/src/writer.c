/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <locale.h>
#include <stdio.h>
#include <string.h>

void zed_writer_bytes(struct zed_writer *writer, const char *bytes, size_t len,
                      bool atomic)
{
    if (len > SIZE_MAX - writer->needed) {
        writer->overflow = true;
        return;
    }
    if (writer->used == writer->needed && writer->capacity) {
        size_t available = writer->capacity - 1u - writer->used;
        size_t take = atomic ? (len <= available ? len : 0) :
            (len < available ? len : available);
        if (take) {
            memcpy(writer->buf + writer->used, bytes, take);
            writer->used += take;
        }
    }
    writer->needed += len;
}

void zed_writer_text(struct zed_writer *writer, const char *text)
{
    zed_writer_bytes(writer, text, strlen(text), false);
}

void zed_writer_char(struct zed_writer *writer, char value)
{
    zed_writer_bytes(writer, &value, 1, false);
}

static void writer_unsigned(struct zed_writer *writer, uintmax_t value)
{
    char digits[3 * sizeof(uintmax_t) + 1];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    while (count)
        zed_writer_char(writer, digits[--count]);
}

void zed_writer_size(struct zed_writer *writer, size_t value)
{
    writer_unsigned(writer, (uintmax_t)value);
}

void zed_writer_u64(struct zed_writer *writer, uint64_t value)
{
    writer_unsigned(writer, (uintmax_t)value);
}

void zed_writer_i64(struct zed_writer *writer, int64_t value)
{
    if (value < 0) {
        zed_writer_char(writer, '-');
        writer_unsigned(writer, (uintmax_t)(-(value + 1)) + 1u);
    } else {
        writer_unsigned(writer, (uintmax_t)value);
    }
}

static void decimal_point_to_dot(char *text, size_t capacity)
{
    const char *point = localeconv()->decimal_point;
    if (!point || !*point || strcmp(point, ".") == 0)
        return;
    char *at = strstr(text, point);
    size_t len = strlen(point);
    if (at && len <= capacity) {
        memmove(at + 1, at + len, strlen(at + len) + 1);
        *at = '.';
    }
}

void zed_writer_double(struct zed_writer *writer, double value, int precision)
{
    char text[64];
    int len = snprintf(text, sizeof text, "%.*g", precision, value);
    if (len < 0 || (size_t)len >= sizeof text) {
        writer->overflow = true;
        return;
    }
    decimal_point_to_dot(text, sizeof text);
    zed_writer_bytes(writer, text, strlen(text), true);
}

static void writer_control(struct zed_writer *writer, unsigned char value)
{
    static const char hex[] = "0123456789abcdef";
    char escape[6] = {'\\', 'u', '0', '0', hex[value >> 4], hex[value & 15]};
    zed_writer_bytes(writer, escape, sizeof escape, true);
}

static size_t utf8_width(unsigned char value)
{
    if (value < 0x80u)
        return 1;
    if (value < 0xe0u)
        return 2;
    if (value < 0xf0u)
        return 3;
    return 4;
}

void zed_writer_json_string(struct zed_writer *writer, const char *text)
{
    zed_writer_char(writer, '"');
    const unsigned char *p = (const unsigned char *)text;
    while (*p) {
        switch (*p) {
        case '"': zed_writer_bytes(writer, "\\\"", 2, true); break;
        case '\\': zed_writer_bytes(writer, "\\\\", 2, true); break;
        case '\b': zed_writer_bytes(writer, "\\b", 2, true); break;
        case '\f': zed_writer_bytes(writer, "\\f", 2, true); break;
        case '\n': zed_writer_bytes(writer, "\\n", 2, true); break;
        case '\r': zed_writer_bytes(writer, "\\r", 2, true); break;
        case '\t': zed_writer_bytes(writer, "\\t", 2, true); break;
        default:
            if (*p < 0x20u)
                writer_control(writer, *p);
            else
                zed_writer_bytes(writer, (const char *)p, utf8_width(*p),
                                 *p >= 0x80u);
            break;
        }
        p += utf8_width(*p);
    }
    zed_writer_char(writer, '"');
}

void zed_writer_finish(struct zed_writer *writer)
{
    if (writer->capacity)
        writer->buf[writer->used] = '\0';
}
