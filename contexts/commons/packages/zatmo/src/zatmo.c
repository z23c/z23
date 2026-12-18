// SPDX-License-Identifier: Apache-2.0
#include "zatm_internal.h"
#include <string.h>

zatm_profile zatm_standard(void)
{
    return (zatm_profile){
        6360, 6460, {{0.005802, 0.013558, 0.033100}},
        {{0.003996, 0.003996, 0.003996}}, {{0.000444, 0.000444, 0.000444}},
        {{0.000650, 0.001881, 0.000085}}
    };
}

static bool coefficients(zatm_rgb v)
{
    for (int i = 0; i < 3; ++i)
        if (!(v.c[i] >= 0 && v.c[i] <= 1000))
            return false;
    return true;
}

static bool physical(zatm_profile p)
{
    return p.ground >= 1 && p.top <= 1e7 && p.top - p.ground >= 0.001 &&
           p.top - p.ground <= 1000 && coefficients(p.rayleigh) &&
           coefficients(p.mie) && coefficients(p.absorption) && coefficients(p.ozone);
}

bool zatm_vertical(zatm_profile p, zatm_rgb *out)
{
    if (!out || (uintptr_t)out % alignof(zatm_rgb) || !physical(p))
        return false;
    double h = p.top - p.ground;
    double a = zatm_clamp(h - 10, 0, 15), b = zatm_clamp(h - 25, 0, 15);
    double ozone = a * a / 30 + b * (1 - b / 30);
    for (int i = 0; i < 3; ++i)
        out->c[i] = exp(p.rayleigh.c[i] * 8 * expm1(-h / 8) +
                        (p.mie.c[i] + p.absorption.c[i]) * 1.2 * expm1(-h / 1.2)
                        - p.ozone.c[i] * ozone);
    return true;
}

bool zatm_shape(size_t w, size_t h, size_t d, size_t capacity)
{
    return w >= 2 && h >= 2 && d && w <= SIZE_MAX / h &&
           w * h <= SIZE_MAX / d && w * h * d <= capacity &&
           capacity <= SIZE_MAX / sizeof(zatm_sample);
}

static bool separate(const void *a, size_t n, const void *b, size_t k)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && n <= UINTPTR_MAX - x && k <= UINTPTR_MAX - y &&
           (x + n <= y || y + k <= x);
}

static size_t bytes(zatm_grid g)
{
    return sizeof(zatm_rgb) * g.width * g.height;
}

static bool grid_ok(zatm_grid g)
{
    return g.data && (uintptr_t)g.data % alignof(zatm_rgb) == 0 &&
           zatm_shape(g.width, g.height, 1, g.capacity);
}

bool zatm_valid(zatm_model m)
{
    zatm_grid t = m.transmission, a = m.psi, b = m.factor;
    return physical(m.profile) && grid_ok(t) && grid_ok(a) && grid_ok(b) &&
           a.width == b.width && a.height == b.height &&
           separate(t.data, bytes(t), a.data, bytes(a)) &&
           separate(t.data, bytes(t), b.data, bytes(b)) &&
           separate(a.data, bytes(a), b.data, bytes(b));
}

bool zatm_output(zatm_model m, void *out, size_t n)
{
    return (uintptr_t)out % alignof(zatm_rgb) == 0 &&
           separate(out, n, m.transmission.data, bytes(m.transmission)) &&
           separate(out, n, m.psi.data, bytes(m.psi)) &&
           separate(out, n, m.factor.data, bytes(m.factor));
}

bool zatm_precompute(zatm_model m)
{
    if (!zatm_valid(m))
        return false;
    zatm_fill_transmission(m);
    zatm_fill_multiple(m);
    return true;
}

bool zatm_transmittance(zatm_model m, double r, double mu, zatm_rgb *out)
{
    if (!zatm_valid(m) || !zatm_output(m, out, sizeof *out) ||
        !(r >= m.profile.ground && r <= m.profile.top && fabs(mu) <= 1))
        return false;
    *out = zatm_solar(m, r, mu);
    return true;
}

// SHA3-256 over little-endian binary64 channel words, excluding struct padding.
static uint64_t rotate(uint64_t x, unsigned n)
{
    return n ? (x << n) | (x >> (64-n)) : x;
}

static void permute(uint64_t a[25])
{
    static const unsigned shift[25] = {
        0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39, 41,45,15,21,8, 18,2,61,56,14
    };
    unsigned lfsr = 1;
    for (int round = 0; round < 24; ++round) {
        uint64_t b[25], c[5];
        for (int x = 0; x < 5; ++x)
            c[x] = a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20];
        for (int j = 0; j < 25; ++j) {
            int x = j%5, y = j/5;
            uint64_t d = c[(x+4)%5] ^ rotate(c[(x+1)%5], 1);
            b[y+5*((2*x+3*y)%5)] = rotate(a[j]^d, shift[j]);
        }
        for (int j = 0; j < 25; ++j) {
            int row = j-j%5;
            a[j] = b[j] ^ (~b[row+(j+1)%5] & b[row+(j+2)%5]);
        }
        for (unsigned k = 0; k < 7; ++k) {
            if (lfsr & 1)
                a[0] ^= UINT64_C(1) << ((1u<<k)-1);
            lfsr = ((lfsr << 1) ^ ((lfsr & 128) ? 0x71 : 0)) & 255;
        }
    }
}

bool zatm_digest(const zatm_rgb *data, size_t count, uint8_t digest[32])
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    if ((uintptr_t)data % alignof(zatm_rgb) || !count || count > SIZE_MAX / sizeof *data ||
        !separate(data, count * sizeof *data, digest, 32))
        return false;
    uint64_t a[25] = {0};
    size_t pos = 0;
    for (size_t j = 0; j < count; ++j)
        for (int i = 0; i < 3; ++i) {
            if (!isfinite(data[j].c[i]))
                return false;
            uint64_t word;
            memcpy(&word, &data[j].c[i], sizeof word);
            a[pos++] ^= word;
            if (pos == 17) {
                permute(a);
                pos = 0;
            }
        }
    a[pos] ^= 6;
    a[16] ^= UINT64_C(1) << 63;
    permute(a);
    for (int i = 0; i < 32; ++i)
        digest[i] = (uint8_t)(a[i/8] >> (8*(i%8)));
    return true;
}
