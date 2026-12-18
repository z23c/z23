/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVOICE_H
#define ZVOICE_H

#include <stddef.h>
#include <stdint.h>

enum { ZVOICE_SAMPLES = 80, ZVOICE_BYTES = ZVOICE_SAMPLES / 2, ZVOICE_RING = 16 };
typedef struct { int16_t pcm[ZVOICE_SAMPLES]; } zvoice_frame;
typedef struct { uint8_t data[ZVOICE_BYTES]; } zvoice_packet;
typedef struct { int16_t predictor; uint8_t index; } zvoice_adpcm;

uint8_t zvoice_mulaw_encode(int16_t sample);
int16_t zvoice_mulaw_decode(uint8_t code);
void zvoice_adpcm_encode(zvoice_adpcm *state, const zvoice_frame *in, zvoice_packet *out);
void zvoice_adpcm_decode(zvoice_adpcm *state, const zvoice_packet *in, zvoice_frame *out);

typedef struct {
    uint16_t min_rms;
    uint8_t max_crossings, hangover, remaining;
} zvoice_vad;

bool zvoice_vad_frame(zvoice_vad *vad, const zvoice_frame *frame);

typedef struct {
    zvoice_frame slots[ZVOICE_RING], last;
    bool present[ZVOICE_RING], started;
    uint16_t next;
    unsigned target, delay, stable;
} zvoice_jitter_buf;

typedef enum { ZVOICE_WAIT, ZVOICE_AUDIO, ZVOICE_PLC } zvoice_result;
bool zvoice_jitter_push(zvoice_jitter_buf *buf, uint16_t seq, const zvoice_frame *in);
zvoice_result zvoice_jitter_pop(zvoice_jitter_buf *buf, zvoice_frame *out);

typedef struct { double x, y, z; } zvoice_position;
void zvoice_spatial_mix(const zvoice_frame *in, zvoice_position relative,
                        int16_t stereo[2 * ZVOICE_SAMPLES]);

enum { ZVC_NARROW = 320, ZVC_WIDE = 960, ZVC_SLOTS = 16, ZVC_HANGOVER = 6 };

/* Sample count selects 16 or 48 kHz. Failure returns zero without writing. */
size_t zvc_encode(const int16_t *pcm, size_t count, uint8_t *packet, size_t capacity);
size_t zvc_decode(const uint8_t *packet, size_t bytes, int16_t *pcm, size_t capacity);

typedef struct {
    double floor_power, gain;
    unsigned hold;
} zvc_vad;

/* Start with zeroed state. Gates in place and returns the transmit decision. */
bool zvc_gate(zvc_vad *vad, int16_t *pcm, size_t count);

typedef struct {
    bool full;
    int16_t samples[ZVC_WIDE];
} zvc_slot;

typedef struct {
    zvc_slot slots[ZVC_SLOTS];
    int16_t history[ZVC_WIDE];
    size_t count, lag;
    uint16_t next, last;
    uint32_t arrival_ms;
    double jitter_ms;
    unsigned delay, target, startup, stable;
    bool started, playing, concealed;
} zvc_jitter;

typedef enum { ZVC_ERROR, ZVC_WAIT, ZVC_AUDIO, ZVC_PLC } zvc_result;

bool zvc_init(zvc_jitter *queue, size_t count);
bool zvc_push(zvc_jitter *queue, uint16_t sequence, uint32_t arrival_ms,
              const uint8_t *packet, size_t bytes);
/* Call once per 20 ms tick. WAIT writes silence without advancing sequence. */
zvc_result zvc_pull(zvc_jitter *queue, int16_t *pcm, size_t capacity);

/* Add to interleaved stereo, saturating. Azimuth in radians, right positive. */
bool zvc_spatial_mix(const int16_t *mono, size_t count, double distance,
                     double azimuth, int16_t *stereo, size_t capacity);
bool zvc_digest(const uint8_t *data, size_t bytes, uint8_t out[32]);

#endif
