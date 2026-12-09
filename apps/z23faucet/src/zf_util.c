/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Provide shared parsing, socket, and timing helpers for the faucet.
 */
#include "zf.h"

#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void zf_cleanse(void *ptr, size_t len)
{
    volatile unsigned char *bytes = ptr;
    while (len > 0) bytes[--len] = 0;
}

bool zf_copy(char *out, size_t cap, const char *src, size_t len)
{
    if (len >= cap) return false;
    memcpy(out, src, len);
    out[len] = '\0';
    return true;
}

bool zf_base64_encode(const void *ptr, size_t len, char *out, size_t cap)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const unsigned char *in = ptr;
    if (!cap || len / 3 + (len % 3 != 0) > (cap - 1) / 4) return false;
    for (size_t i = 0; i < len;) {
        unsigned a = in[i++];
        bool two = i < len;
        unsigned b = two ? in[i++] : 0;
        bool three = i < len;
        unsigned c = three ? in[i++] : 0;
        *out++ = alphabet[a >> 2];
        *out++ = alphabet[((a & 3) << 4) | (b >> 4)];
        *out++ = two ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
        *out++ = three ? alphabet[c & 63] : '=';
    }
    *out = '\0';
    return true;
}

bool zf_json_escape(const char *value, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    if (!cap) return false;
    for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
        char escaped[6] = { (char)*p };
        size_t n = 1;
        if (*p == '"' || *p == '\\') {
            escaped[0] = '\\';
            escaped[1] = (char)*p;
            n = 2;
        } else if (*p < 32) {
            memcpy(escaped, "\\u00", 4);
            escaped[4] = hex[*p >> 4];
            escaped[5] = hex[*p & 15];
            n = 6;
        }
        if (n >= cap) return false;
        memcpy(out, escaped, n);
        out += n;
        cap -= n;
    }
    *out = '\0';
    return true;
}

struct zf_json_scan { const char *p, *end; };

static void zf_json_ws(struct zf_json_scan *c)
{
    while (c->p < c->end && strchr(" \t\r\n", *c->p) && *c->p) ++c->p;
}

static bool zf_json_take(struct zf_json_scan *c, char ch)
{
    zf_json_ws(c);
    if (c->p == c->end || *c->p != ch) return false;
    ++c->p;
    return true;
}

static int zf_hex_digit(unsigned char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    ch |= 32;
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

static bool zf_json_hex4(struct zf_json_scan *c, unsigned *code)
{
    if (c->end - c->p < 4) return false;
    *code = 0;
    for (int i = 0; i < 4; ++i) {
        int digit = zf_hex_digit((unsigned char)*c->p++);
        if (digit < 0) return false;
        *code = (*code << 4) | (unsigned)digit;
    }
    return true;
}

static bool zf_json_unicode(struct zf_json_scan *c, unsigned *code)
{
    if (!zf_json_hex4(c, code)) return false;
    if (*code < 0xd800 || *code > 0xdfff) return true;
    if (*code >= 0xdc00 || c->end - c->p < 2 || memcmp(c->p, "\\u", 2)) return false;
    c->p += 2;
    unsigned low;
    if (!zf_json_hex4(c, &low) || low < 0xdc00 || low > 0xdfff) return false;
    *code = 0x10000 + ((*code - 0xd800) << 10) + low - 0xdc00;
    return true;
}

static bool zf_json_escaped(struct zf_json_scan *c, unsigned *code)
{
    static const char escapes[] = "\"\\/bfnrt";
    static const char decoded[] = "\"\\/\b\f\n\r\t";
    if (c->p == c->end || !*c->p) return false;
    char ch = *c->p++;
    if (ch == 'u') return zf_json_unicode(c, code);
    const char *pos = strchr(escapes, ch);
    if (!pos) return false;
    *code = (unsigned char)decoded[pos - escapes];
    return true;
}

static bool zf_json_utf8_read(struct zf_json_scan *c, unsigned *code)
{
    unsigned lead = *code;
    unsigned count = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
    static const unsigned minimum[] = { 0, 0x80, 0x800, 0x10000 };
    if (lead < 0xc2 || lead > 0xf4 || c->end - c->p < (ptrdiff_t)count) return false;
    *code = lead & (0x7f >> (count + 1));
    for (unsigned i = 0; i < count; ++i) {
        unsigned next = (unsigned char)*c->p++;
        if ((next & 0xc0) != 0x80) return false;
        *code = (*code << 6) | (next & 63);
    }
    return *code >= minimum[count] && *code <= 0x10ffff && (*code < 0xd800 || *code > 0xdfff);
}

static bool zf_json_utf8_write(unsigned code, char **out, size_t *cap)
{
    size_t n = code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
    static const unsigned lead[] = { 0, 0, 0xc0, 0xe0, 0xf0 };
    if (!code || n >= *cap) return false;
    for (size_t i = n - 1; i > 0; --i) {
        (*out)[i] = (char)(0x80 | (code & 63));
        code >>= 6;
    }
    **out = (char)(lead[n] | code);
    *out += n;
    *cap -= n;
    return true;
}

static bool zf_json_scan_string(struct zf_json_scan *c, char *out, size_t cap)
{
    if (!zf_json_take(c, '"')) return false;
    while (c->p < c->end) {
        unsigned code = (unsigned char)*c->p++;
        if (code == '"') {
            if (out) *out = '\0';
            return true;
        }
        if (code < 32) return false;
        if (code == '\\') {
            if (!zf_json_escaped(c, &code)) return false;
        } else if (code >= 0x80 && !zf_json_utf8_read(c, &code)) {
            return false;
        }
        if (out && !zf_json_utf8_write(code, &out, &cap)) return false;
    }
    return false;
}

static bool zf_digit(char ch)
{
    return ch >= '0' && ch <= '9';
}

static bool zf_json_digits(struct zf_json_scan *c)
{
    const char *start = c->p;
    while (c->p < c->end && zf_digit(*c->p)) ++c->p;
    return c->p != start;
}

static bool zf_json_scan_number(struct zf_json_scan *c)
{
    if (*c->p == '-') ++c->p;
    if (c->p == c->end) return false;
    if (*c->p == '0') ++c->p;
    else if (!zf_json_digits(c)) return false;
    if (c->p < c->end && *c->p == '.') {
        ++c->p;
        if (!zf_json_digits(c)) return false;
    }
    if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
        ++c->p;
        if (c->p < c->end && (*c->p == '+' || *c->p == '-')) ++c->p;
        return zf_json_digits(c);
    }
    return true;
}

static bool zf_json_scan_value(struct zf_json_scan *c, unsigned depth, struct zf_json *value);

static bool zf_json_scan_children(struct zf_json_scan *c, bool object, unsigned depth)
{
    char end = object ? '}' : ']';
    ++c->p;
    if (zf_json_take(c, end)) return true;
    do {
        if (object && (!zf_json_scan_string(c, NULL, 0) || !zf_json_take(c, ':'))) return false;
        if (!zf_json_scan_value(c, depth + 1, NULL)) return false;
    } while (zf_json_take(c, ','));
    return zf_json_take(c, end);
}

static bool zf_json_scan_literal(struct zf_json_scan *c, const char *word)
{
    size_t len = strlen(word);
    if ((size_t)(c->end - c->p) < len || memcmp(c->p, word, len)) return false;
    c->p += len;
    return true;
}

static bool zf_json_scan_token(struct zf_json_scan *c, unsigned depth)
{
    switch (*c->p) {
    case '{': return zf_json_scan_children(c, true, depth);
    case '[': return zf_json_scan_children(c, false, depth);
    case '"': return zf_json_scan_string(c, NULL, 0);
    case 't': return zf_json_scan_literal(c, "true");
    case 'f': return zf_json_scan_literal(c, "false");
    case 'n': return zf_json_scan_literal(c, "null");
    default: return zf_json_scan_number(c);
    }
}

static bool zf_json_scan_value(struct zf_json_scan *c, unsigned depth, struct zf_json *value)
{
    zf_json_ws(c);
    const char *start = c->p;
    if (depth > 16 || start == c->end || !zf_json_scan_token(c, depth)) return false;
    if (value) *value = (struct zf_json){ start, (size_t)(c->p - start) };
    return true;
}

bool zf_json_string(struct zf_json value, char *out, size_t cap)
{
    struct zf_json_scan c = { value.data, value.data + value.len };
    return cap && zf_json_scan_string(&c, out, cap) && c.p == c.end;
}

static bool zf_json_member(struct zf_json_scan *c, const char *key, struct zf_json *value,
                           bool *matched)
{
    zf_json_ws(c);
    const char *start = c->p;
    if (!zf_json_scan_string(c, NULL, 0)) return false;
    struct zf_json name = { start, (size_t)(c->p - start) };
    char decoded[64];
    *matched = zf_json_string(name, decoded, sizeof(decoded)) && !strcmp(decoded, key);
    return zf_json_take(c, ':') && zf_json_scan_value(c, 1, value);
}

bool zf_json_find(struct zf_json object, const char *key, struct zf_json *value)
{
    struct zf_json_scan c = { object.data, object.data + object.len };
    bool found = false;
    if (!zf_json_take(&c, '{')) return false;
    do {
        struct zf_json member;
        bool matched;
        if (!zf_json_member(&c, key, &member, &matched)) return false;
        if (matched) {
            if (found) return false;
            *value = member;
            found = true;
        }
    } while (zf_json_take(&c, ','));
    if (!zf_json_take(&c, '}')) return false;
    zf_json_ws(&c);
    return found && c.p == c.end;
}

bool zf_json_next(struct zf_json *array, struct zf_json *value)
{
    if (!array->len) return false;
    struct zf_json_scan c = { array->data, array->data + array->len };
    if (!zf_json_take(&c, '[') && !zf_json_take(&c, ',')) return false;
    if (!zf_json_scan_value(&c, 1, value)) return false;
    *array = (struct zf_json){ c.p, (size_t)(c.end - c.p) };
    return true;
}

bool zf_json_equals(struct zf_json value, const char *literal)
{
    return strlen(literal) == value.len && !memcmp(value.data, literal, value.len);
}

bool zf_json_find_string(const char *json, const char *key, char *out, size_t cap)
{
    struct zf_json value;
    return zf_json_find((struct zf_json){json, strlen(json)}, key, &value) &&
           zf_json_string(value, out, cap);
}

bool zf_json_find_number(const char *json, const char *key, double *out)
{
    struct zf_json value;
    if (!zf_json_find((struct zf_json){json, strlen(json)}, key, &value)) return false;
    char *end;
    errno = 0;
    double number = strtod(value.data, &end);
    if (end == value.data || end != value.data + value.len || errno || !isfinite(number)) return false;
    *out = number;
    return true;
}

bool zf_json_find_bool(const char *json, const char *key, bool *out)
{
    struct zf_json value;
    if (!zf_json_find((struct zf_json){json, strlen(json)}, key, &value)) return false;
    if (zf_json_equals(value, "true")) *out = true;
    else if (zf_json_equals(value, "false")) *out = false;
    else return false;
    return true;
}

enum zf_addr_kind zf_addr_classify(const char *addr)
{
    static const char base58[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    static const char bech32[] = "023456789acdefghjklmnpqrstuvwxyz";
    static const char sapling_prefix[] = "ztestsapling1";
    static const char iron_sapling_prefix[] = "zironsapling1";
    if (!addr) return ZF_ADDR_INVALID;
    size_t len = strlen(addr);
    if (strspn(addr, base58) == len) {
        if (len >= 33 && len <= 36 && (!strncmp(addr, "tm", 2) || !strncmp(addr, "t2", 2)))
            return ZF_ADDR_TRANSPARENT;
        if (len == 38 && !strncmp(addr, "N3ty", 4))
            return ZF_ADDR_TRANSPARENT;
    }
    if (len >= 78 && len <= 96) {
        size_t plen = 0;
        if (!strncmp(addr, sapling_prefix, sizeof(sapling_prefix) - 1))
            plen = sizeof(sapling_prefix) - 1;
        else if (!strncmp(addr, iron_sapling_prefix, sizeof(iron_sapling_prefix) - 1))
            plen = sizeof(iron_sapling_prefix) - 1;
        if (plen && strspn(addr + plen, bech32) == len - plen)
            return ZF_ADDR_SAPLING;
    }
    return ZF_ADDR_INVALID;
}

bool zf_parse_u64(const char *text, uint64_t limit, uint64_t *out)
{
    if (!*text) return false;
    uint64_t value = 0;
    for (; *text; ++text) {
        if (!zf_digit(*text)) return false;
        unsigned digit = (unsigned)(*text - '0');
        if (digit > limit || value > (limit - digit) / 10) return false;
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

static bool zf_amount_exponent(const char *text, int *scale)
{
    if (!*text) return true;
    if (*text != 'e' && *text != 'E') return false;
    ++text;
    bool negative = *text == '-';
    if (negative || *text == '+') ++text;
    uint64_t exponent;
    if (!zf_parse_u64(text, 99, &exponent)) return false;
    *scale += negative ? -(int)exponent : (int)exponent;
    return true;
}

static bool zf_amount_scale(uint64_t value, int scale, int64_t *out)
{
    for (; scale < 0; ++scale) {
        if (value % 10) return false;
        value /= 10;
    }
    for (; scale > 0; --scale) {
        if (value > INT64_MAX / 10) return false;
        value *= 10;
    }
    *out = (int64_t)value;
    return true;
}

bool zf_parse_amount(const char *text, int64_t *amount)
{
    if (!zf_digit(*text)) return false;
    uint64_t value = 0;
    int scale = 8;
    bool fraction = false;
    for (; zf_digit(*text) || (*text == '.' && !fraction); ++text) {
        if (*text == '.') {
            fraction = true;
            if (!zf_digit(text[1])) return false;
            continue;
        }
        unsigned digit = (unsigned)(*text - '0');
        if (value > (INT64_MAX - (uint64_t)digit) / 10 || scale < -100) return false;
        value = value * 10 + digit;
        if (fraction) --scale;
    }
    return zf_amount_exponent(text, &scale) && zf_amount_scale(value, scale, amount);
}

void zf_format_amount(int64_t amount, char out[32])
{
    snprintf(out, 32, "%" PRId64 ".%08" PRId64, amount / ZF_ZAT_PER_ZCT, amount % ZF_ZAT_PER_ZCT);
}

bool zf_txid_valid(const char *txid)
{
    return strlen(txid) == ZF_TXID_CAP - 1 && strspn(txid, "0123456789abcdefABCDEF") == ZF_TXID_CAP - 1;
}

bool zf_ascii_equal(const char *text, size_t len, const char *word)
{
    if (len != strlen(word)) return false;
    for (size_t i = 0; i < len; ++i) {
        char ch = text[i];
        if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
        if (ch != word[i]) return false;
    }
    return true;
}

int64_t zf_wall_now(void)
{
    return (int64_t)time(NULL);
}

int64_t zf_monotonic_ms(void)
{
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec clock;
    if (clock_gettime(CLOCK_MONOTONIC, &clock)) return -1;
    return (int64_t)clock.tv_sec * 1000 + clock.tv_nsec / 1000000;
#endif
}
