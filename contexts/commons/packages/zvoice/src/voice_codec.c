/* SPDX-License-Identifier: Apache-2.0 */
#include "zvoice_internal.h"

static const int16_t steps[] = {
    7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,
    60,66,73,80,88,97,107,118,130,143,157,173,190,209,230,253,279,
    307,337,371,408,449,494,544,598,658,724,796,876,963,1060,1166,
    1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,
    4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,10442,11487,
    12635,13899,15289,16818,18500,20350,22385,24623,27086,29794,32767
};

static int step_index(const zvoice_adpcm *s)
{
    return s->index > 88 ? 88 : s->index;
}

static int16_t advance(zvoice_adpcm *s, unsigned code)
{
    static const int adjustment[] = { -1,-1,-1,-1,2,4,6,8 };
    int index = step_index(s);
    int32_t step = steps[index], delta = step >> 3;
    if (code & 4) delta += step;
    if (code & 2) delta += step >> 1;
    if (code & 1) delta += step >> 2;
    s->predictor = clip(s->predictor + ((code & 8) ? -delta : delta));
    index += adjustment[code & 7];
    s->index = (uint8_t)(index < 0 ? 0 : index > 88 ? 88 : index);
    return s->predictor;
}

static unsigned encode_sample(zvoice_adpcm *s, int16_t sample)
{
    int32_t diff = (int32_t)sample - s->predictor;
    unsigned code = diff < 0 ? 8 : 0;
    if (diff < 0) diff = -diff;
    int step = steps[step_index(s)];
    for (unsigned bit = 4; bit; bit >>= 1, step >>= 1) {
        if (diff >= step) {
            code |= bit;
            diff -= step;
        }
    }
    advance(s, code);
    return code;
}

void zvoice_adpcm_encode(zvoice_adpcm *s, const zvoice_frame *in, zvoice_packet *out)
{
    for (int i = 0; i < ZVOICE_BYTES; ++i) {
        unsigned low = encode_sample(s, in->pcm[2*i]);
        out->data[i] = (uint8_t)(low | (encode_sample(s, in->pcm[2*i+1]) << 4));
    }
}

void zvoice_adpcm_decode(zvoice_adpcm *s, const zvoice_packet *in, zvoice_frame *out)
{
    for (int i = 0; i < ZVOICE_BYTES; ++i) {
        out->pcm[2*i] = advance(s, in->data[i] & 15);
        out->pcm[2*i+1] = advance(s, in->data[i] >> 4);
    }
}

/* CRC-8 over the predictor, index and packed codes, excluding byte 3. */
static uint8_t checksum(const uint8_t *packet, size_t bytes)
{
    uint8_t crc = bytes == 164 ? 1 : 2;
    for (size_t i = 0; i < bytes; ++i) {
        if (i == 3) continue;
        crc ^= packet[i];
        for (int b = 0; b < 8; ++b)
            crc = (uint8_t)((crc << 1) ^ ((crc & 128) ? 7 : 0));
    }
    return crc;
}

static int initial_index(const int16_t *pcm)
{
    int peak = 0;
    for (int i = 1; i <= 8; ++i) {
        int d = pcm[i] - pcm[i-1];
        if (d < 0) d = -d;
        if (d > peak) peak = d;
    }
    int index = 0;
    while (index < 88 && steps[index] < peak) ++index;
    return index;
}

/* Fit x[t] = 2*cos(w)*x[t-1] - x[t-2] to reconstructed samples only. */
typedef struct {
    int older, previous;
    int64_t cross, power;
} model;

static void predict(model *m, zvoice_adpcm *p)
{
    int x = p->predictor;
    m->cross = m->cross * 3 / 4 + (int64_t)m->previous * (x + m->older);
    m->power = m->power * 3 / 4 + (int64_t)m->previous * m->previous;
    m->older = m->previous;
    m->previous = x;
    if (m->power > 1024) {
        int64_t coefficient = 4096 * m->cross / m->power;
        if (coefficient > 8192) coefficient = 8192;
        if (coefficient < -8192) coefficient = -8192;
        p->predictor = clip((int)(coefficient * x / 4096) - m->older);
    }
}

static uint64_t encode_frame(zvoice_adpcm p, const int16_t *pcm, size_t count,
                             bool linear, uint8_t *data)
{
    model m = {0};
    uint64_t error = 0;
    if (data) data[0] = (count == ZVC_WIDE ? 2 : 0) | (linear ? 1 : 0);
    for (size_t i = 1; i < count; ++i) {
        if (linear) predict(&m, &p);
        unsigned code = encode_sample(&p, pcm[i]);
        int64_t d = pcm[i] - p.predictor;
        error += (uint64_t)(d * d);
        if (!data) continue;
        if (i & 1) data[i/2] |= (uint8_t)(code << 4);
        else data[i/2] = (uint8_t)code;
    }
    return error;
}

size_t zvc_encode(const int16_t *pcm, size_t count, uint8_t *packet, size_t capacity)
{
    size_t bytes = count / 2 + 4;
    if (!pcm || !packet || !valid_count(count) || capacity < bytes) return 0;
    zvoice_adpcm p = {pcm[0], initial_index(pcm)};
    packet[0] = (uint8_t)p.predictor;
    packet[1] = (uint8_t)((uint16_t)p.predictor >> 8);
    packet[2] = p.index;
    uint64_t plain = encode_frame(p, pcm, count, false, packet + 4);
    if (encode_frame(p, pcm, count, true, NULL) < plain) {
        encode_frame(p, pcm, count, true, packet + 4);
    }
    packet[3] = checksum(packet, bytes);
    return bytes;
}

size_t zvc_decode(const uint8_t *packet, size_t bytes, int16_t *pcm, size_t capacity)
{
    if (!packet || !pcm || (bytes != 164 && bytes != 484)) return 0;
    size_t count = (bytes - 4) * 2;
    if (capacity < count || packet[2] > 88 || checksum(packet, bytes) != packet[3])
        return 0;
    if ((packet[4] & 14) != (count == ZVC_WIDE ? 2 : 0)) return 0;
    int value = packet[0] + 256 * packet[1];
    if (value >= 32768) value -= 65536;
    zvoice_adpcm p = {(int16_t)value, packet[2]};
    pcm[0] = p.predictor;
    model m = {0};
    for (size_t i = 1; i < count; ++i) {
        if (packet[4] & 1) predict(&m, &p);
        int code = packet[4+i/2] >> ((i & 1) * 4);
        pcm[i] = (int16_t)advance(&p, code & 15);
    }
    return count;
}
