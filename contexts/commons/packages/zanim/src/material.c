/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim_internal.h"
static int unit_range(float v)
{
    if (!finf(v) || v < 0.f || v > 1.f)
        return 0;
    return 1;
}

int zmaterial_validate(const zmaterial *m)
{
    int i;
    if (!m)
        return -1;
    for (i = 0; i < 4; i++) {
        if (!unit_range(m->base_color[i]))
            return -1;
    }
    if (!unit_range(m->metallic) || !unit_range(m->roughness))
        return -1;
    for (i = 0; i < 3; i++) {
        if (!unit_range(m->emissive[i]))
            return -1;
    }
    if (m->alpha_mode < ZMATERIAL_ALPHA_OPAQUE ||
        m->alpha_mode > ZMATERIAL_ALPHA_BLEND)
        return -1;
    if (m->double_sided != 0 && m->double_sided != 1)
        return -1;
    return 0;
}

struct json_sink {
    char *buf;
    size_t cap;
    size_t n;
    int trunc;
};

static void sink_put(struct json_sink *s, char c)
{
    if (s->buf && s->n + 1u < s->cap)
        s->buf[s->n] = c;
    else
        s->trunc = 1;
    s->n++;
}

static void sink_str(struct json_sink *s, const char *text)
{
    while (*text) {
        sink_put(s, *text);
        text++;
    }
}

/* %.6g for a finite value in [0, 1], ASCII '.' only. No locale. */
static int fmt_put(char *out, size_t cap, int n, char c)
{
    if (n < 0 || (size_t)n + 1u >= cap)
        return -1;
    out[n] = c;
    return n + 1;
}

static int fmt_finish(char *out, size_t cap, int n)
{
    if (n < 0 || (size_t)n >= cap)
        return -1;
    out[n] = 0;
    return n;
}

static int fmt_chars(char *out, size_t cap, int n, const unsigned *digs, int begin,
                     int end)
{
    int i;
    for (i = begin; i < end; i++) {
        n = fmt_put(out, cap, n, (char)('0' + digs[i]));
        if (n < 0)
            return -1;
    }
    return n;
}

static int fmt_fixed(char *out, size_t cap, int exp10, const unsigned *digs, int nd)
{
    int n = 0;
    int zeros = -exp10 - 1;
    int i;
    n = fmt_put(out, cap, n, '0');
    n = fmt_put(out, cap, n, '.');
    if (n < 0)
        return -1;
    for (i = 0; i < zeros; i++) {
        n = fmt_put(out, cap, n, '0');
        if (n < 0)
            return -1;
    }
    n = fmt_chars(out, cap, n, digs, 0, nd);
    return fmt_finish(out, cap, n);
}

static int fmt_sci(char *out, size_t cap, int exp10, const unsigned *digs, int nd)
{
    int n = 0;
    int e = -exp10;
    n = fmt_put(out, cap, n, (char)('0' + digs[0]));
    if (n < 0)
        return -1;
    if (nd > 1) {
        n = fmt_put(out, cap, n, '.');
        if (n < 0)
            return -1;
        n = fmt_chars(out, cap, n, digs, 1, nd);
    }
    n = fmt_put(out, cap, n, 'e');
    n = fmt_put(out, cap, n, '-');
    n = fmt_put(out, cap, n, (char)('0' + (e / 10) % 10));
    n = fmt_put(out, cap, n, (char)('0' + (e % 10)));
    return fmt_finish(out, cap, n);
}

static void fmt_digits(double mag, int *exp10, unsigned *digs, int *nd)
{
    int i;
    unsigned long long digits;
    if (mag >= 1000000.0) {
        mag = 100000.0;
        *exp10 += 1;
    }
    digits = (unsigned long long)mag;
    for (i = 5; i >= 0; i--) {
        digs[i] = (unsigned)(digits % 10ull);
        digits /= 10ull;
    }
    *nd = 6;
    while (*nd > 1 && digs[*nd - 1] == 0u)
        *nd -= 1;
}

static int fmt_one(char *out, size_t cap)
{
    if (cap < 2u)
        return -1;
    out[0] = '1';
    out[1] = 0;
    return 1;
}

static int fmt_unit(char *out, size_t cap, double v)
{
    int exp10 = 0;
    int nd = 1;
    unsigned digs[6];
    double mag;
    if (!(v > 0.0)) {
        if (cap < 2u)
            return -1;
        out[0] = '0';
        out[1] = 0;
        return 1;
    }
    if (v >= 1.0)
        return fmt_one(out, cap);
    while (v < 1.0 && exp10 > -46) {
        v *= 10.0;
        exp10--;
    }
    mag = floor(v * 100000.0 + 0.5);
    fmt_digits(mag, &exp10, digs, &nd);
    if (exp10 >= 0)
        return fmt_one(out, cap);
    if (exp10 < -4)
        return fmt_sci(out, cap, exp10, digs, nd);
    return fmt_fixed(out, cap, exp10, digs, nd);
}

static void sink_float(struct json_sink *s, float v)
{
    char tmp[64];
    int n = fmt_unit(tmp, sizeof tmp, (double)v);
    if (n < 0) {
        s->trunc = 1;
        return;
    }
    sink_str(s, tmp);
}

static void json_clear(char *buf, size_t cap)
{
    if (buf && cap > 0)
        buf[0] = 0;
}

static void json_body(struct json_sink *s, const zmaterial *m)
{
    int i;
    sink_str(s, "{\"base_color\":[");
    for (i = 0; i < 4; i++) {
        if (i)
            sink_put(s, ',');
        sink_float(s, m->base_color[i]);
    }
    sink_str(s, "],\"metallic\":");
    sink_float(s, m->metallic);
    sink_str(s, ",\"roughness\":");
    sink_float(s, m->roughness);
    sink_str(s, ",\"emissive\":[");
    for (i = 0; i < 3; i++) {
        if (i)
            sink_put(s, ',');
        sink_float(s, m->emissive[i]);
    }
    sink_str(s, "],\"alpha_mode\":");
    sink_put(s, (char)('0' + m->alpha_mode));
    sink_str(s, ",\"double_sided\":");
    sink_str(s, m->double_sided ? "true" : "false");
    sink_put(s, '}');
}

int zmaterial_to_json(const zmaterial *m, char *buf, size_t cap)
{
    struct json_sink s;
    if (!buf && cap > 0)
        return -1;
    if (zmaterial_validate(m) != 0) {
        json_clear(buf, cap);
        return -1;
    }
    s.buf = buf;
    s.cap = cap;
    s.n = 0;
    s.trunc = 0;
    json_body(&s, m);
    if (s.trunc || (buf && s.n + 1u > cap)) {
        json_clear(buf, cap);
        return -1;
    }
    if (buf)
        buf[s.n] = 0;
    return 0;
}
