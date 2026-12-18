// SPDX-License-Identifier: Apache-2.0
#include "../src/zlmi_internal.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

static void conversions(void)
{
    for (uint32_t u = 0; u < 65536; ++u) {
        float f = zlmi_float(u);
        if (!isnan(f))
            assert(zlmi_half(f) == u);
    }
    assert(zlmi_half(0x1p-25f) == 0);
    assert(zlmi_half(0x1.8p-24f) == 2);
    assert(zlmi_half(1 + 0x1p-11f) == 0x3c00);
    assert(zlmi_half(65520) == 0x7c00);
    assert(zlmi_pack((float[]){1,0.5f,0.25f}) == 0x81010100u);
    assert(zlmi_pack((float[]){65408,65408,65408}) == UINT32_MAX);
    assert(zlmi_pack((float[]){-1,NAN,0x1p-25f}) == 1u<<18);
    assert(zlmi_pack((float[]){1.998046875f,0,0}) == 0x88000100u);
    for (int i = 0; i <= 20000; ++i) {
        float v = (float)(6.5e-6 * pow(10, i/2000.0));
        float b[3];
        zlmi_unpack(zlmi_pack((float[]){v,v,v}), b);
        assert(fabsf(b[0]-v) < 0.005f*v);
    }
    for (int i = 0; i <= 12000; ++i) {
        float v = (float)pow(10, -3.0+i/2000.0);
        float a[3] = {v, v*0.8f, v*0.5f}, b[3];
        zlmi_unpack(zlmi_pack(a), b);
        for (unsigned j = 0; j < 3; ++j) {
            assert(fabsf(b[j]-a[j]) < 0.005f*a[j]);
            assert(fabsf(zlmi_float(zlmi_half(a[j]))-a[j]) < 0.001f*a[j]);
        }
    }
}

static void corrupt(uint8_t *buf, size_t n)
{
    float rgb[12] = {-1};
    zlmi_tile t = {0};
    for (size_t i = 0; i < n; ++i) {
        assert(!zlmi_decode(buf, i, &t, rgb, 12));
        for (unsigned bit = 1; bit <= 128; bit <<= 1) {
            buf[i] ^= bit;
            assert(!zlmi_decode(buf, n, &t, rgb, 12));
            buf[i] ^= bit;
        }
    }
    assert(!zlmi_decode(buf, n+1, &t, rgb, 12));
    assert(!zlmi_decode(buf, n, &t, rgb, 11));
    assert(t.format == 0 && rgb[0] == -1);
}

static void invalid_payload(uint8_t *buf, size_t n, unsigned fmt)
{
    zlmi_tile t = {0};
    float out[12] = {-1};
    unsigned width = fmt == ZLMI_FP16 ? 2 : 4;
    float bad[] = {NAN, INFINITY, -1};
    for (unsigned i = 0; i < 3; ++i) {
        zlmi_put(buf+n-width, width == 2 ? zlmi_half(bad[i]) : zlmi_bits(bad[i]), width);
        zlmi_checksum(buf, n, buf+76);
        assert(!zlmi_decode(buf, n, &t, out, 12));
        assert(t.format == 0 && out[0] == -1);
    }
}

static void container(unsigned fmt)
{
    zlmi_tile t = {fmt, 8,9,1,2,2,2,64,{17}}, result;
    float a[12] = {0.001f,0.001f,0.001f, 1,2,2, 999,1000,800, 0,-0.0f,0};
    float b[12];
    uint8_t buf[ZLMI_HEADER+49] = {0};
    size_t n = zlmi_size(&t);
    assert(n == ZLMI_HEADER + (fmt == 1 ? 16 : fmt == 2 ? 24 : 48));
    assert(!zlmi_encode(&t, a, 12, buf, n-1));
    assert(!zlmi_encode(&t, a, 11, buf, n));
    assert(zlmi_encode(&t, a, 12, buf, n) == n);
    assert(zlmi_decode(buf, n, &result, b, 12));
    assert(memcmp(&t, &result, sizeof t) == 0);
    if (fmt == ZLMI_FP32)
        assert(!memcmp(a, b, sizeof a));
    for (unsigned i = 0; i < 12; ++i)
        assert(fabsf(a[i]-b[i]) <= a[i]*(fmt == 1 ? 0.005f : 0.001f));
    corrupt(buf, n);
    if (fmt != ZLMI_RGB9E5)
        invalid_payload(buf, n, fmt);
    a[11] = NAN;
    assert(!zlmi_encode(&t, a, 12, buf, n));
    a[11] = -1;
    assert(!zlmi_encode(&t, a, 12, buf, n));
}

static void bounds(void)
{
    zlmi_tile t = {ZLMI_FP32, 1,1,0,0,1,1,1,{0}};
    uint8_t buf[ZLMI_HEADER+12];
    float a[3] = {0};
    assert(zlmi_encode(&t, a, 3, buf, sizeof buf));
    const uint8_t known[32] = {
        0x03,0xce,0x94,0x33,0x4d,0xa5,0xe9,0xe1,0x37,0xb1,0x5f,0x76,0x4c,0x1d,0x22,0x92,
        0x6d,0x73,0x25,0x02,0x23,0x3a,0x9a,0x24,0x0f,0x39,0x1e,0x37,0x5b,0xfe,0x04,0x0c
    };
    assert(!memcmp(buf+76, known, 32));
    memset(buf+8, 255, 8);
    memset(buf+24, 255, 8);
    zlmi_checksum(buf, sizeof buf, buf+76);
    assert(!zlmi_decode(buf, sizeof buf, &t, a, 3));
    t.tile_x = UINT32_MAX;
    assert(!zlmi_size(&t));
}

static void geometry(const zlmi_zone *z, const zlmi_instance *a, size_t n)
{
    unsigned kinds = 0;
    for (size_t i = 0; i < n; ++i) {
        const float *q = a[i].quat, *s = a[i].scale, *p = a[i].pos;
        assert(a[i].kind < 4);
        kinds |= 1u << a[i].kind;
        assert(fabs(q[0]*q[0]+q[1]*q[1]+q[2]*q[2]+q[3]*q[3]-1) < 1e-6);
        double r = hypot(s[0], s[2])/2;
        for (unsigned k = 0; k < 3; ++k) {
            double extent = k == 1 ? s[1]/2 : r;
            assert(s[k] > 0 && p[k]-extent > z->lo[k] && p[k]+extent < z->hi[k]);
        }
        for (size_t j = 0; j < i; ++j) {
            double d = hypot((double)p[0]-a[j].pos[0], (double)p[2]-a[j].pos[2]);
            assert(d >= r + hypot(a[j].scale[0], a[j].scale[2])/2 + z->spacing);
        }
    }
    assert(kinds == 15);
}

static void rubble(void)
{
    const uint8_t known[32] = {
        0x45,0x65,0x45,0xdd,0x87,0x72,0x91,0xac,0x1c,0x7b,0x1e,0x9f,0xbe,0xf9,0xae,0x1f,
        0xc8,0xe1,0xee,0xfe,0x1f,0x30,0x9e,0xc5,0x6a,0x50,0x88,0xbc,0xbe,0x9f,0x93,0x85
    };
    zlmi_instance a[256] = {0}, b[256];
    uint8_t x[32], y[32];
    zlmi_digest(a, 3, x);
    assert(!memcmp(x, known, 32));
    zlmi_zone z = {{0,0,0}, {12,1,8}, {6,0,0}, 0.03f, 584};
    assert(zlmi_scatter(&z, a, 256) == 256);
    geometry(&z, a, 256);
    assert(zlmi_scatter(&z, b, 256) == 256);
    zlmi_digest(a, 256, x);
    zlmi_digest(b, 256, y);
    assert(!memcmp(x, y, 32));
    ++z.seed;
    assert(zlmi_scatter(&z, b, 256) == 256);
    zlmi_digest(b, 256, y);
    assert(memcmp(x, y, 32));
    z.spacing = 100;
    assert(zlmi_scatter(&z, b, 256) == 1);
    z.spacing = NAN;
    assert(!zlmi_scatter(&z, b, 256));
}

int main(void)
{
    conversions();
    for (unsigned f = 1; f <= 3; ++f)
        container(f);
    bounds();
    rubble();
    puts("zlmio qualification passed");
    return 0;
}
