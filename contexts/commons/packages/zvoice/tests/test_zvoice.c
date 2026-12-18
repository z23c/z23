/* SPDX-License-Identifier: Apache-2.0 */
#include "zvoice/zvoice.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static zvoice_frame constant(int16_t value)
{
    zvoice_frame frame;
    for (int i = 0; i < ZVOICE_SAMPLES; ++i) frame.pcm[i] = value;
    return frame;
}

static void mulaw(void)
{
    assert(zvoice_mulaw_encode(0) == 255);
    assert(zvoice_mulaw_encode(INT16_MIN) == 0);
    assert(zvoice_mulaw_encode(INT16_MAX) == 128);
    assert(zvoice_mulaw_encode(1000) == 0xce);
    assert(zvoice_mulaw_decode(0x4e) == -988);
    assert(zvoice_mulaw_decode(0) == -32124);
    for (unsigned i = 0; i < 256; ++i)
        assert(zvoice_mulaw_encode(zvoice_mulaw_decode((uint8_t)i)) == (i == 127 ? 255 : i));
    for (int32_t i = INT16_MIN; i <= INT16_MAX; ++i) {
        int32_t error = zvoice_mulaw_decode(zvoice_mulaw_encode((int16_t)i)) - i;
        assert(error >= -644 && error <= 644);
    }
}

static void adpcm(void)
{
    static_assert(sizeof(zvoice_frame) == 4 * sizeof(zvoice_packet));
    zvoice_adpcm enc = {0}, dec = {0};
    zvoice_frame in = constant(INT16_MAX), out;
    zvoice_packet packet;
    in.pcm[1] = INT16_MIN;
    zvoice_adpcm_encode(&enc, &in, &packet);
    assert(packet.data[0] == 0xf7);
    zvoice_adpcm_decode(&dec, &packet, &out);
    assert(out.pcm[0] == 11 && out.pcm[1] == -19);
    assert(enc.predictor == dec.predictor && enc.index == dec.index);
    in = constant(INT16_MIN);
    zvoice_adpcm_encode(&enc, &in, &packet);
    zvoice_adpcm_decode(&dec, &packet, &out);
    assert(enc.predictor == dec.predictor && enc.index == dec.index);
    assert(out.pcm[79] < -32760);
    dec = (zvoice_adpcm){INT16_MAX, 255};
    packet = (zvoice_packet){.data = {0xf7, 0xff}};
    zvoice_adpcm_decode(&dec, &packet, &out);
    assert(out.pcm[0] == INT16_MAX && out.pcm[2] == INT16_MIN);
}

static void activity(void)
{
    zvoice_vad v = {1000, 1, 2, 0};
    zvoice_frame frame = constant(999), quiet = {0};
    assert(!zvoice_vad_frame(&v, &frame));
    frame = constant(-1000);
    frame.pcm[0] = 1000;
    assert(zvoice_vad_frame(&v, &frame));
    assert(zvoice_vad_frame(&v, &quiet));
    assert(zvoice_vad_frame(&v, &quiet));
    assert(!zvoice_vad_frame(&v, &quiet));
    frame.pcm[2] = 1000;
    assert(!zvoice_vad_frame(&v, &frame));
    v.min_rms = 32768;
    frame = constant(INT16_MIN);
    assert(zvoice_vad_frame(&v, &frame));
}

static void jitter(void)
{
    zvoice_jitter_buf b = {0};
    zvoice_frame a = constant(790), c = constant(-790), out;
    assert(zvoice_jitter_pop(&b, &out) == ZVOICE_WAIT);
    assert(zvoice_jitter_push(&b, 65535, &a));
    assert(zvoice_jitter_push(&b, 1, &a));
    assert(!zvoice_jitter_push(&b, 1, &c));
    assert(!zvoice_jitter_push(&b, 15, &c));
    assert(zvoice_jitter_push(&b, 0, &c));
    assert(zvoice_jitter_pop(&b, &out) == ZVOICE_WAIT);
    assert(zvoice_jitter_pop(&b, &out) == ZVOICE_AUDIO && out.pcm[0] == 790);
    assert(!zvoice_jitter_push(&b, 65535, &c));
    assert(zvoice_jitter_pop(&b, &out) == ZVOICE_AUDIO && out.pcm[0] == -790);
    assert(zvoice_jitter_pop(&b, &out) == ZVOICE_AUDIO && out.pcm[0] == 790);
    assert(zvoice_jitter_pop(&b, &out) == ZVOICE_PLC);
    assert(out.pcm[0] == 790 && out.pcm[40] == 390 && out.pcm[79] == 0);
    assert(b.target == 3 && !zvoice_jitter_push(&b, 2, &a));
    assert(zvoice_jitter_pop(&b, &out) == ZVOICE_WAIT && out.pcm[0] == 0);
    assert(zvoice_jitter_pop(&b, &out) == ZVOICE_PLC && out.pcm[0] == 0);
}

static void adaptation(void)
{
    zvoice_jitter_buf b = {0};
    zvoice_frame frame = {0}, out;
    for (uint16_t i = 0; i < 65; ++i) {
        assert(zvoice_jitter_push(&b, i, &frame));
        zvoice_result result = zvoice_jitter_pop(&b, &out);
        assert(result == (i ? ZVOICE_AUDIO : ZVOICE_WAIT));
    }
    assert(b.target == 1 && b.next == 65);
    for (int i = 0; i < 32; ++i) (void)zvoice_jitter_pop(&b, &out);
    assert(b.target == 5);
}

static void spatial(void)
{
    int16_t stereo[2 * ZVOICE_SAMPLES] = {0};
    zvoice_frame frame = constant(20000);
    zvoice_spatial_mix(&frame, (zvoice_position){0, 0, 2}, stereo);
    assert(stereo[0] == 10000 && stereo[1] == 10000);
    zvoice_spatial_mix(&frame, (zvoice_position){-1, 0, 0}, stereo);
    assert(stereo[0] == 30000 && stereo[1] == 10000);
    zvoice_spatial_mix(&frame, (zvoice_position){0}, stereo);
    assert(stereo[0] == INT16_MAX && stereo[1] == 30000);
    frame = constant(INT16_MIN);
    for (int i = 0; i < 2; ++i)
        zvoice_spatial_mix(&frame, (zvoice_position){1, 0, 0}, stereo);
    zvoice_spatial_mix(&frame, (zvoice_position){NAN, 0, 0}, stereo);
    assert(stereo[158] == INT16_MAX && stereo[159] == INT16_MIN);
}

static const double tau = 6.283185307179586;

static void quality(size_t n, bool chirp)
{
    int16_t x[960] = {0}, y[960] = {0};
    uint8_t packet[484];
    for (size_t i = 0; i < n; ++i) {
        double t = (double)i / (n * 50), u = tau * t;
        x[i] = (int16_t)(chirp ? 14000*sin(u*(300+67500*t)) :
            11000*sin(300*u)+5500*sin(700*u)+2700*sin(1600*u)+1800*sin(3000*u));
    }
    size_t bytes = zvc_encode(x, n, packet, sizeof packet);
    assert(bytes == (n == 320 ? 164 : 484));
    assert(zvc_decode(packet, bytes, y, n) == n);
    assert(x[0] == y[0] && packet[2] <= 88);
    if (n == 960) assert(!zvc_decode(packet, 164, y, n));
    double power = 0, error = 0;
    for (size_t i = 0; i < n; ++i) {
        double e = x[i] - y[i];
        power += (double)x[i] * x[i];
        error += e * e;
    }
    double snr = 10 * log10(power / error);
    printf("%zu Hz %s, %zu bytes, %.2f dB\n", n * 50,
           chirp ? "chirp" : "multitone", bytes, snr);
    assert(snr >= 25);
}

static void malformed(void)
{
    uint8_t packet[164];
    int16_t pcm[320] = {1234};
    assert(!zvc_encode(pcm, 320, packet, 163));
    assert(zvc_encode(pcm, 320, packet, 164) == 164);
    assert(!zvc_decode(packet, 164, pcm, 319));
    for (size_t n = 0; n < 164; ++n) assert(!zvc_decode(packet, n, pcm, 320));
    for (size_t bit = 0; bit < 164*8; ++bit) {
        packet[bit/8] ^= 1u << (bit%8);
        assert(!zvc_decode(packet, 164, pcm, 320));
        packet[bit/8] ^= 1u << (bit%8);
    }
    assert(pcm[0] == 1234);
}

static void bursts(void)
{
    zvc_vad v = {0};
    int16_t x[320];
    for (int frame = 0; frame < 30; ++frame) {
        for (int i = 0; i < 320; ++i)
            x[i] = frame < 10 ? (i*71%101)-50 : (int16_t)(220*cos(tau*i/320));
        assert(!zvc_gate(&v, x, 320));
    }
    assert(v.floor_power > 1024);
    for (int i = 0; i < 320; ++i) x[i] = (int16_t)(9000*cos(tau*i/40));
    assert(zvc_gate(&v, x, 320));
    assert(x[0] > 0 && x[0] < 9000 && x[40] == 9000);
    int sent = 0;
    for (int f = 0; f < 50; ++f) {
        for (int i = 0; i < 320; ++i) x[i] = 10;
        bool send = zvc_gate(&v, x, 320);
        assert(send == (f < ZVC_HANGOVER));
        sent += send;
    }
    assert(sent < 20 && x[319] == 0);
}

static void reorder(uint16_t first)
{
    zvc_jitter q;
    assert(zvc_init(&q, 320));
    int16_t x[320], expected[5][320];
    uint8_t p[164];
    const int order[] = {0,2,1,4,3};
    for (int i = 0; i < 5; ++i) {
        int k = order[i];
        for (int j = 0; j < 320; ++j) x[j] = 1000*k;
        assert(zvc_encode(x, 320, p, 164));
        assert(zvc_decode(p, 164, expected[k], 320));
        assert(zvc_push(&q, first+k, i*20, p, 164));
        assert(!zvc_push(&q, first+k, i*20, p, 164));
    }
    assert(q.target > 2 && q.target <= 6);
    for (unsigned i = 0; i < q.target; ++i) assert(zvc_pull(&q, x, 320) == ZVC_WAIT);
    for (int i = 0; i < 5; ++i) {
        assert(zvc_pull(&q, x, 320) == ZVC_AUDIO);
        assert(memcmp(x, expected[i], sizeof x) == 0);
    }
    assert(!zvc_push(&q, first+4, 120, p, 164));
}

static int jump(int previous, const int16_t *x)
{
    int peak = 0;
    for (int i = 0; i < 320; ++i) {
        int d = abs(x[i] - previous);
        if (d > peak) peak = d;
        previous = x[i];
    }
    return peak;
}

static void loss(void)
{
    zvc_jitter q;
    int16_t x[320], zero[320] = {0}, reference[320];
    uint8_t p[164];
    assert(zvc_init(&q, 320));
    for (int i = 0; i < 320; ++i) x[i] = (int16_t)(12000*cos(tau*i/80));
    assert(zvc_encode(x, 320, p, 164));
    assert(zvc_decode(p, 164, reference, 320));
    int previous = reference[319], baseline = previous, plc = 0, fill = 0;
    for (int i = 0; i < 20; ++i) {
        bool lost = i == 4 || i == 5 || i == 15;
        if (!lost) assert(zvc_push(&q, i, 20*i, p, 164));
        if (!i) {
            assert(zvc_pull(&q, x, 320) == ZVC_WAIT);
            assert(zvc_pull(&q, x, 320) == ZVC_WAIT);
        }
        assert(zvc_pull(&q, x, 320) == (lost ? ZVC_PLC : ZVC_AUDIO));
        const int16_t *raw = lost ? zero : reference;
        int a = jump(previous, x), b = jump(baseline, raw);
        if (a > plc) plc = a;
        if (b > fill) fill = b;
        previous = x[319];
        baseline = raw[319];
        if (lost) assert(q.lag == 80 || q.lag == 160);
    }
    printf("15%% loss, maximum jump %d vs zero fill %d\n", plc, fill);
    assert(plc < fill);
}

static void live_delay(void)
{
    zvc_jitter q;
    int16_t x[320] = {0};
    uint8_t p[164];
    assert(zvc_init(&q, 320));
    assert(zvc_encode(x, 320, p, 164));
    assert(zvc_push(&q, 0, 0, p, 164));
    assert(zvc_push(&q, 65535, 1, p, 164));
    assert(q.next == 65535);
    assert(zvc_pull(&q, x, 320) == ZVC_WAIT);
    assert(zvc_pull(&q, x, 320) == ZVC_WAIT);
    assert(zvc_pull(&q, x, 320) == ZVC_AUDIO);
    assert(!zvc_push(&q, 65535, 2, p, 164));
    assert(zvc_push(&q, 1, 150, p, 164));
    assert(zvc_pull(&q, x, 320) == ZVC_PLC);
    assert(q.next == 0 && q.delay == 3);
    for (int i = 2; i < 100; ++i) {
        assert(zvc_push(&q, i, 150 + 20*(i-1), p, 164));
        assert(zvc_pull(&q, x, 320) == ZVC_AUDIO);
    }
    assert(q.delay == 2 && q.next == 99);
}

static void bus(void)
{
    int16_t x[320] = {20000}, stereo[640] = {0};
    assert(zvc_spatial_mix(x, 320, 1, tau/4, stereo, 640));
    assert(stereo[0] == 0 && stereo[1] == 10000);
    assert(zvc_spatial_mix(x, 320, 0, -tau/4, stereo, 640));
    assert(stereo[0] == 20000 && stereo[1] == 10000);
    assert(!zvc_spatial_mix(x, 320, NAN, 0, stereo, 640));
    uint8_t digest[32];
    const uint8_t expected[] = {
        0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd,
        0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32
    };
    assert(zvc_digest((const uint8_t *)"abc", 3, digest));
    assert(!memcmp(digest, expected, 32));
}

int main(void)
{
    mulaw();
    adpcm();
    activity();
    jitter();
    adaptation();
    spatial();
    quality(320, false);
    quality(320, true);
    quality(960, false);
    quality(960, true);
    malformed();
    bursts();
    reorder(1);
    reorder(65534);
    loss();
    live_delay();
    bus();
    puts("zvoice tests passed");
    return 0;
}
