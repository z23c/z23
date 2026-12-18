/* SPDX-License-Identifier: Apache-2.0 */
#include "zassetio/zassetio.h"

#include <float.h>
#include <stdlib.h>
#include <string.h>

struct zio_span {
    const char *data;
    size_t len;
};

static bool zio_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

static void zio_trim(struct zio_span *span)
{
    while (span->len > 0 && zio_space(span->data[0])) {
        span->data++;
        span->len--;
    }
    while (span->len > 0 && zio_space(span->data[span->len - 1]))
        span->len--;
}

static bool zio_next_line(const char *text, size_t length, size_t *offset,
                          struct zio_span *line)
{
    size_t start = *offset;
    while (*offset < length && text[*offset] != '\n') {
        if (text[*offset] == '\0')
            return false;
        (*offset)++;
    }
    line->data = text + start;
    line->len = *offset - start;
    if (*offset < length)
        (*offset)++;
    return true;
}

static void zio_content(struct zio_span *line)
{
    size_t i;
    for (i = 0; i < line->len; i++) {
        if (line->data[i] == '#') {
            line->len = i;
            break;
        }
    }
    zio_trim(line);
}

static bool zio_take_word(struct zio_span *line, struct zio_span *word)
{
    size_t n = 0;
    zio_trim(line);
    if (line->len == 0)
        return false;
    while (n < line->len && !zio_space(line->data[n]))
        n++;
    word->data = line->data;
    word->len = n;
    line->data += n;
    line->len -= n;
    zio_trim(line);
    return true;
}

static bool zio_word_is(struct zio_span word, const char *text)
{
    size_t n = strlen(text);
    return word.len == n && memcmp(word.data, text, n) == 0;
}

static bool zio_digit(char c)
{
    return c >= '0' && c <= '9';
}

static size_t zio_digits(struct zio_span token, size_t *offset)
{
    size_t start = *offset;
    while (*offset < token.len && zio_digit(token.data[*offset]))
        (*offset)++;
    return *offset - start;
}

static bool zio_mantissa(struct zio_span token, size_t *offset)
{
    size_t whole, fraction = 0;
    if (*offset < token.len
        && (token.data[*offset] == '+' || token.data[*offset] == '-'))
        (*offset)++;
    whole = zio_digits(token, offset);
    if (*offset < token.len && token.data[*offset] == '.') {
        (*offset)++;
        fraction = zio_digits(token, offset);
    }
    return whole + fraction > 0;
}

static bool zio_exponent(struct zio_span token, size_t offset)
{
    if (offset == token.len)
        return true;
    if (token.data[offset] != 'e' && token.data[offset] != 'E')
        return false;
    offset++;
    if (offset < token.len
        && (token.data[offset] == '+' || token.data[offset] == '-'))
        offset++;
    if (zio_digits(token, &offset) == 0)
        return false;
    return offset == token.len;
}

static bool zio_decimal(struct zio_span token)
{
    size_t offset = 0;
    return zio_mantissa(token, &offset) && zio_exponent(token, offset);
}

static bool zio_float(struct zio_span token, float *out)
{
    char buf[128];
    char *end;
    float value;
    size_t i;
    if (token.len == 0 || token.len >= sizeof buf)
        return false;
    if (!zio_decimal(token))
        return false;
    for (i = 0; i < token.len; i++)
        buf[i] = token.data[i];
    buf[token.len] = '\0';
    value = strtof(buf, &end);
    if (end != buf + token.len)
        return false;
    if (value != value || value > FLT_MAX || value < -FLT_MAX)
        return false;
    *out = value;
    return true;
}

static bool zio_vector(struct zio_span *line, size_t dimensions, float *out)
{
    size_t i;
    for (i = 0; i < dimensions; i++) {
        struct zio_span token;
        if (!zio_take_word(line, &token) || !zio_float(token, &out[i]))
            return false;
    }
    zio_trim(line);
    return line->len == 0;
}
