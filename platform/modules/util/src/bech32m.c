/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Portable allocation-free Bech32/Bech32m and strict bit conversion.
 */
#include "util/bech32m.h"
#include <string.h>

static const char alphabet[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n != 0) { *v++ = 0; --n; }
}
static unsigned lower(unsigned c)
{
    if (c >= 'A' && c <= 'Z') return c + ('a' - 'A');
    return c;
}
static uint32_t step(uint32_t chk, unsigned value)
{
    static const uint32_t gen[5] = {
        0x3b6a57b2U, 0x26508e6dU, 0x1ea119faU, 0x3d4233ddU, 0x2a1462b3U
    };
    uint32_t top = chk >> 25;
    chk = ((chk & 0x1ffffffU) << 5) ^ value;
    for (unsigned i = 0; i < 5; ++i)
        if ((top >> i) & 1U) chk ^= gen[i];
    return chk;
}
static uint32_t hrp_sum(const char *hrp, size_t n)
{
    uint32_t chk = 1;
    for (size_t i = 0; i < n; ++i) chk = step(chk, lower((unsigned char)hrp[i]) >> 5);
    chk = step(chk, 0);
    for (size_t i = 0; i < n; ++i) chk = step(chk, lower((unsigned char)hrp[i]) & 31U);
    return chk;
}
static int symbol(unsigned c)
{
    c = lower(c);
    for (unsigned i = 0; i < 32; ++i)
        if (c == (unsigned char)alphabet[i]) return (int)i;
    return -1;
}
static bool valid_hrp(const char *hrp, size_t n)
{
    if (n == 0 || n > 83) return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned c = (unsigned char)hrp[i];
        if (c < 33 || c > 126) return false;
        if (c >= 'A' && c <= 'Z') return false;
    }
    return true;
}
static bool valid_data(const uint8_t *data, size_t n)
{
    for (size_t i = 0; i < n; ++i) if (data[i] > 31) return false;
    return true;
}
static bool valid_pointer(const void *p, size_t n) { return p != NULL || n == 0; }
static void clear(void *p, size_t n) { if (p != NULL) wipe(p, n); }
static bool encode_args(zcl_bech32_spec_t spec, const char *hrp, size_t hn,
    const uint8_t *data, size_t dn, char *out, size_t cap)
{
    if (!valid_pointer(hrp, hn)) return false;
    if (!valid_pointer(data, dn)) return false;
    if (!valid_pointer(out, cap)) return false;
    return spec == ZCL_BECH32_V1 || spec == ZCL_BECH32_M;
}

static void encode_write(zcl_bech32_spec_t spec, const char *hrp, size_t hn,
    const uint8_t *data, size_t dn, char *out)
{
    uint32_t chk = hrp_sum(hrp, hn);
    memcpy(out, hrp, hn);
    out[hn] = '1';
    for (size_t i = 0; i < dn; ++i) {
        chk = step(chk, data[i]);
        out[hn + 1 + i] = alphabet[data[i]];
    }
    for (unsigned i = 0; i < 6; ++i) chk = step(chk, 0);
    chk ^= spec == ZCL_BECH32_V1 ? 1U : 0x2bc830a3U;
    for (unsigned i = 0; i < 6; ++i)
        out[hn + 1 + dn + i] = alphabet[(chk >> (5U * (5U - i))) & 31U];
    out[hn + dn + 7] = '\0';
    wipe(&chk, sizeof(chk));
}
zcl_bech32_err_t zcl_bech32_encode(zcl_bech32_spec_t spec,
    const char *hrp, size_t hn, const uint8_t *data, size_t dn,
    size_t max_len, char *out, size_t cap, size_t *len)
{
    if (len == NULL) return ZCL_BECH32_ERR_INVALID;
    *len = 0;
    if (!encode_args(spec, hrp, hn, data, dn, out, cap))
        return ZCL_BECH32_ERR_INVALID;
    if (!valid_hrp(hrp, hn)) return ZCL_BECH32_ERR_SYNTAX;
    if (dn > SIZE_MAX - hn - 8) return ZCL_BECH32_ERR_INVALID;
    size_t n = hn + dn + 7;
    if (max_len == 0) max_len = 90;
    if (n > max_len) return ZCL_BECH32_ERR_SYNTAX;
    if (!valid_data(data, dn)) return ZCL_BECH32_ERR_INVALID;
    *len = n;
    if (cap <= n) { clear(out, cap); return ZCL_BECH32_ERR_BUFFER; }
    encode_write(spec, hrp, hn, data, dn, out);
    return ZCL_BECH32_OK;
}

static unsigned case_flags(unsigned c)
{
    if (c < 33 || c > 126) return 4;
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= 'A' && c <= 'Z') return 2;
    return 0;
}
static zcl_bech32_err_t scan(const char *str, size_t n, size_t *sep)
{
    unsigned cases = 0;
    *sep = SIZE_MAX;
    for (size_t i = 0; i < n; ++i) {
        unsigned c = (unsigned char)str[i];
        cases |= case_flags(c);
        if (cases & 4U) return ZCL_BECH32_ERR_SYNTAX;
        if (c == '1') *sep = i;
    }
    if (cases == 3) return ZCL_BECH32_ERR_SYNTAX;
    if (*sep == SIZE_MAX || *sep == 0 || *sep > 83) return ZCL_BECH32_ERR_SYNTAX;
    if (n - *sep < 7) return ZCL_BECH32_ERR_SYNTAX;
    return ZCL_BECH32_OK;
}
static zcl_bech32_err_t checksum(const char *s, size_t n, size_t hn,
    zcl_bech32_spec_t *spec)
{
    uint32_t chk = hrp_sum(s, hn);
    for (size_t i = hn + 1; i < n; ++i) {
        int value = symbol((unsigned char)s[i]);
        if (value < 0) { wipe(&chk, sizeof(chk)); return ZCL_BECH32_ERR_SYNTAX; }
        chk = step(chk, (unsigned)value);
    }
    if (chk == 1U) *spec = ZCL_BECH32_V1;
    if (chk == 0x2bc830a3U) *spec = ZCL_BECH32_M;
    wipe(&chk, sizeof(chk));
    return *spec == ZCL_BECH32_NONE ? ZCL_BECH32_ERR_CHECKSUM : ZCL_BECH32_OK;
}
static bool decode_pointers(const char *str, size_t n, char *hrp, size_t hc,
    uint8_t *data, size_t dc)
{
    return valid_pointer(str, n) && valid_pointer(hrp, hc) && valid_pointer(data, dc);
}
static bool decode_metadata(zcl_bech32_spec_t *spec, size_t *hn, size_t *dn)
{
    if (hn != NULL) *hn = 0;
    if (dn != NULL) *dn = 0;
    if (spec != NULL) *spec = ZCL_BECH32_NONE;
    return hn != NULL && dn != NULL && spec != NULL;
}
static void decode_write(const char *str, size_t sep, size_t dn,
    char *hrp, uint8_t *data)
{
    for (size_t i = 0; i < sep; ++i) hrp[i] = (char)lower((unsigned char)str[i]);
    hrp[sep] = '\0';
    for (size_t i = 0; i < dn; ++i) data[i] = (uint8_t)symbol((unsigned char)str[sep + 1 + i]);
}
zcl_bech32_err_t zcl_bech32_decode(const char *str, size_t n, size_t max_len,
    zcl_bech32_spec_t *spec, char *hrp, size_t hc, size_t *hn,
    uint8_t *data, size_t dc, size_t *dn)
{
    if (!decode_metadata(spec, hn, dn)) return ZCL_BECH32_ERR_INVALID;
    if (!decode_pointers(str, n, hrp, hc, data, dc)) return ZCL_BECH32_ERR_INVALID;
    if (max_len == 0) max_len = 90;
    if (n > max_len) return ZCL_BECH32_ERR_SYNTAX;
    size_t sep;
    zcl_bech32_err_t r = scan(str, n, &sep);
    if (r != ZCL_BECH32_OK) return r;
    r = checksum(str, n, sep, spec);
    if (r != ZCL_BECH32_OK) return r;
    *hn = sep;
    *dn = n - sep - 7;
    if (hc <= *hn || dc < *dn) {
        clear(hrp, hc); clear(data, dc);
        return ZCL_BECH32_ERR_BUFFER;
    }
    decode_write(str, sep, *dn, hrp, data);
    return ZCL_BECH32_OK;
}

typedef struct {
    uint32_t acc;
    unsigned bits;
    size_t count;
} bit_state;
static zcl_bech32_err_t emit_bits(bit_state *s, unsigned to, uint8_t *out)
{
    while (s->bits >= to) {
        s->bits -= to;
        if (s->count == SIZE_MAX) return ZCL_BECH32_ERR_INVALID;
        if (out != NULL) out[s->count] = (uint8_t)((s->acc >> s->bits) & ((1U << to) - 1U));
        ++s->count;
    }
    return ZCL_BECH32_OK;
}
static zcl_bech32_err_t finish_bits(bit_state *s, unsigned from, unsigned to,
    bool pad, uint8_t *out)
{
    if (!pad) {
        if (s->bits >= from) return ZCL_BECH32_ERR_PADDING;
        if (((s->acc << (to - s->bits)) & ((1U << to) - 1U)) != 0)
            return ZCL_BECH32_ERR_PADDING;
        return ZCL_BECH32_OK;
    }
    if (s->bits == 0) return ZCL_BECH32_OK;
    if (s->count == SIZE_MAX) return ZCL_BECH32_ERR_INVALID;
    if (out != NULL) out[s->count] = (uint8_t)((s->acc << (to - s->bits)) & ((1U << to) - 1U));
    ++s->count;
    return ZCL_BECH32_OK;
}
static zcl_bech32_err_t convert_pass(const uint8_t *in, size_t n,
    unsigned from, unsigned to, bool pad, uint8_t *out, size_t *len)
{
    bit_state s = {0};
    zcl_bech32_err_t r = ZCL_BECH32_OK;
    for (size_t i = 0; i < n; ++i) {
        if ((unsigned)in[i] >> from) { r = ZCL_BECH32_ERR_INVALID; break; }
        s.acc = (s.acc << from) | in[i];
        s.bits += from;
        r = emit_bits(&s, to, out);
        if (r != ZCL_BECH32_OK) break;
    }
    if (r == ZCL_BECH32_OK) r = finish_bits(&s, from, to, pad, out);
    if (r == ZCL_BECH32_OK) *len = s.count;
    wipe(&s, sizeof(s));
    return r;
}
static bool valid_widths(unsigned from, unsigned to)
{
    return from >= 1 && from <= 8 && to >= 1 && to <= 8;
}
zcl_bech32_err_t zcl_bech32_convert_bits(const uint8_t *in, size_t n,
    unsigned from, unsigned to, bool pad, uint8_t *out, size_t cap, size_t *len)
{
    if (len == NULL) return ZCL_BECH32_ERR_INVALID;
    *len = 0;
    if (!valid_pointer(in, n) || !valid_pointer(out, cap)) return ZCL_BECH32_ERR_INVALID;
    if (!valid_widths(from, to)) return ZCL_BECH32_ERR_INVALID;
    size_t needed = 0;
    zcl_bech32_err_t r = convert_pass(in, n, from, to, pad, NULL, &needed);
    if (r != ZCL_BECH32_OK) return r;
    *len = needed;
    if (cap < needed) { clear(out, cap); return ZCL_BECH32_ERR_BUFFER; }
    return convert_pass(in, n, from, to, pad, out, len);
}
