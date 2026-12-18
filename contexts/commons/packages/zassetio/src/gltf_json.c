/* SPDX-License-Identifier: Apache-2.0 */
#include "gltf_internal.h"
#include <math.h>
#include <stdlib.h>

typedef struct {
    const uint8_t *p, *end;
} Cursor;
static int peek(Cursor *c)
{
    return c->p == c->end ? -1 : *c->p;
}
static bool take(Cursor *c, int ch)
{
    if (peek(c) != ch)
        return false;
    c->p++;
    return true;
}
static void space(Cursor *c)
{
    while (take(c, ' ') || take(c, '\n') || take(c, '\r') || take(c, '\t')) {
    }
}
static int hex4(Cursor *c)
{
    int n = 0;
    for (int i = 0; i < 4; i++) {
        int b = peek(c);
        if (b >= '0' && b <= '9')
            n = n * 16 + b - '0';
        else if ((b | 32) >= 'a' && (b | 32) <= 'f')
            n = n * 16 + (b | 32) - 'a' + 10;
        else
            return -1;
        c->p++;
    }
    return n;
}
static int escape(Cursor *c)
{
    if (!take(c, 'u')) {
        const char *codes = "\"\\/bfnrt";
        if (peek(c) <= 0)
            return -1;
        const char *at = strchr(codes, *c->p++);
        return at ? "\"\\/\b\f\n\r\t"[at - codes] : -1;
    }
    int n = hex4(c);
    if (n < 0xd800 || n > 0xdfff)
        return n;
    if (n >= 0xdc00 || !take(c, '\\') || !take(c, 'u'))
        return -1;
    int low = hex4(c);
    if (low < 0xdc00 || low > 0xdfff)
        return -1;
    return 0x10000 + 1024 * (n - 0xd800) + low - 0xdc00;
}
static int rune(Cursor *c)
{
    if (take(c, '\\'))
        return escape(c);
    int b = peek(c);
    if (b < 32 || b > 244)
        return -1;
    c->p++;
    if (b < 128)
        return b;
    int extra = b < 224 ? 1 : b < 240 ? 2 : 3;
    int n = b & (63 >> extra);
    for (int i = 0; i < extra; i++) {
        if ((peek(c) & 192) != 128)
            return -1;
        n = n * 64 + (*c->p++ & 63);
    }
    static const int min[] = {0, 128, 2048, 65536};
    if (b < 194 || n < min[extra] || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff))
        return -1;
    return n;
}
static bool quoted(Cursor *c)
{
    if (!take(c, '"'))
        return false;
    while (!take(c, '"'))
        if (rune(c) < 0)
            return false;
    return true;
}
static Cursor content(const Token *t)
{
    return (Cursor){t->start + 1, t->start + t->length - 1};
}
bool zio_string_is(const Token *t, const char *s)
{
    if (!kind(t, '"'))
        return false;
    Cursor c = content(t);
    while (c.p < c.end)
        if (!*s || rune(&c) != *s++)
            return false;
    return !*s;
}
static bool same(const Token *a, const Token *b)
{
    Cursor x = content(a), y = content(b);
    while (x.p < x.end && y.p < y.end)
        if (rune(&x) != rune(&y))
            return false;
    return x.p == x.end && y.p == y.end;
}
static bool digits(Cursor *c)
{
    const uint8_t *start = c->p;
    while (peek(c) >= '0' && peek(c) <= '9')
        c->p++;
    return c->p != start;
}
static bool number(Cursor *c, Token *t)
{
    char buf[128], *end;
    take(c, '-');
    if (!take(c, '0') && !digits(c))
        return false;
    if (take(c, '.') && !digits(c))
        return false;
    if (take(c, 'e') || take(c, 'E')) {
        if (!take(c, '-'))
            take(c, '+');
        if (!digits(c))
            return false;
    }
    size_t n = c->p - t->start;
    if (n >= sizeof buf)
        return false;
    memcpy(buf, t->start, n);
    buf[n] = 0;
    t->number = strtof(buf, &end);
    return end == buf + n && isfinite(t->number);
}
static bool literal(Cursor *c, const char *s)
{
    while (*s)
        if (!take(c, *s++))
            return false;
    return true;
}
static bool value(Parser *, Cursor *, unsigned);
static bool key(Parser *p, Cursor *c, Token *obj)
{
    Token *k = PUSH(p, tokens);
    if (!k)
        return false;
    *k = (Token){.start = c->p, .next = 1};
    if (!quoted(c))
        return false;
    k->length = c->p - k->start;
    for (const Token *prev = obj + 1; prev < k; prev += 1 + prev[1].next)
        if (same(prev, k))
            return false;
    space(c);
    return take(c, ':');
}
static bool group(Parser *p, Cursor *c, Token *t, unsigned depth)
{
    bool obj = *c->p++ == '{';
    int end = obj ? '}' : ']';
    space(c);
    if (take(c, end))
        return true;
    do {
        space(c);
        if (obj && !key(p, c, t))
            return false;
        if (!value(p, c, depth + 1))
            return false;
        t->count++;
        space(c);
    } while (take(c, ','));
    return take(c, end);
}
static bool value(Parser *p, Cursor *c, unsigned depth)
{
    uint32_t start = p->s.count.tokens;
    Token *t = PUSH(p, tokens);
    if (!t || depth > 64)
        return false;
    space(c);
    *t = (Token){.start = c->p};
    bool ok;
    switch (peek(c)) {
    case '{':
    case '[':
        ok = group(p, c, t, depth);
        break;
    case '"':
        ok = quoted(c);
        break;
    case 't':
        ok = literal(c, "true");
        break;
    case 'f':
        ok = literal(c, "false");
        break;
    case 'n':
        ok = literal(c, "null");
        break;
    default:
        ok = number(c, t);
    }
    t->length = c->p - t->start;
    t->next = p->s.count.tokens - start;
    return ok;
}
bool zio_json(Parser *p, const uint8_t *bytes, size_t n)
{
    if (!bytes || n > UINT32_MAX || n > PTRDIFF_MAX)
        return false;
    Cursor c = {bytes, bytes + n};
    if (!value(p, &c, 0))
        return false;
    space(&c);
    return c.p == c.end && kind(p->s.data.tokens, '{');
}
const Token *zio_field(const Token *obj, const char *name)
{
    if (kind(obj, '{')) {
        for (const Token *k = obj + 1; k < obj + obj->next; k += 1 + k[1].next)
            if (zio_string_is(k, name))
                return k + 1;
    }
    return NULL;
}
bool zio_integer(const Token *t, uint32_t *out)
{
    if (!t)
        return false;
    uint32_t n = 0;
    for (uint32_t i = 0; i < t->length; i++) {
        unsigned digit = t->start[i] - '0';
        if (digit > 9 || n > (UINT32_MAX - digit) / 10)
            return false;
        n = n * 10 + digit;
    }
    if (n == NONE)
        return false;
    *out = n;
    return true;
}
bool zio_option(const Token *obj, const char *key, uint32_t *out, uint32_t fallback)
{
    const Token *t = zio_field(obj, key);
    *out = fallback;
    return !t || zio_integer(t, out);
}
static bool scalar(const Token *t, float *out)
{
    int c = *t->start;
    if (c != '-' && (c < '0' || c > '9'))
        return false;
    *out = t->number;
    return true;
}
bool zio_vector(const Token *t, float *out, uint32_t n)
{
    if (!t)
        return true;
    if (n == 1 && !kind(t, '['))
        return scalar(t, out);
    if (!kind(t, '[') || t->count != n)
        return false;
    EACH(v, t)
    {
        if (!scalar(v, out++))
            return false;
    }
    return true;
}
bool zio_choice(const Token *t, const char *const *names, uint32_t *out)
{
    for (uint32_t i = 0; names[i]; i++)
        if (zio_string_is(t, names[i])) {
            *out = i;
            return true;
        }
    return false;
}
