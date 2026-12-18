/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWAVMIX_H
#define ZWAVMIX_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned buffers and state. Success is 1, rejection is 0. */

enum {
    ZWAVMIX_CH_MAX = 8,
    ZWAVMIX_CAP = 1048576
};

enum zwavmix_bq_kind {
    ZWAVMIX_BQ_LPF = 1,
    ZWAVMIX_BQ_HPF = 2,
    ZWAVMIX_BQ_BPF = 3,
    ZWAVMIX_BQ_PEAK = 4,
    ZWAVMIX_BQ_LOWSHELF = 5,
    ZWAVMIX_BQ_HIGHSHELF = 6
};

/*
 * Equal-power pan. pan is in [-1, 1]: -1 is left, 0 is center, +1 is right.
 * left = cos((pan+1)*pi/4), right = sin((pan+1)*pi/4), so left^2+right^2 = 1.
 * Rejection leaves *left and *right unchanged.
 */
int zwavmix_equal_power(double pan, double *left, double *right);

/*
 * Inverse-distance rolloff. ref_distance > 0, rolloff >= 0, distance >= 0.
 * At or inside the reference distance, or when rolloff is 0, gain is 1.
 * Farther out, gain = ref / (ref + rolloff * (distance - ref)).
 * rolloff 1 is pure inverse distance.
 */
int zwavmix_rolloff(double distance, double ref_distance, double rolloff,
                    double *gain);

int zwavmix_bus_clear(double *bus, size_t channels);

/* Add a frame onto the bus: bus[i] += frame[i] * gain. */
int zwavmix_bus_add(double *bus, const double *frame, size_t channels,
                    double gain);

/*
 * Add one mono sample. One channel receives sample * distance gain.
 * Two or more channels receive an equal-power image on 0 and 1.
 * Channels past the stereo pair are left unchanged.
 */
int zwavmix_bus_add_spatial(double *bus, size_t channels, double sample,
                            double pan, double distance, double ref_distance,
                            double rolloff);

/* Normalized biquad (a0 == 1) plus transposed direct-form II state. */
struct zwavmix_biquad {
    double b0, b1, b2;
    double a1, a2;
    double z1, z2;
};

/*
 * Second-order section from the audio EQ cookbook.
 * sample_rate > 0, 0 < freq_hz < sample_rate/2, Q > 0.
 * gain_db is used by peaking and shelf kinds and ignored by the others.
 * State is cleared. A rejection zeros the whole struct.
 */
int zwavmix_biquad_design(struct zwavmix_biquad *bq, int kind,
                          double sample_rate, double freq_hz, double q,
                          double gain_db);

int zwavmix_biquad_reset(struct zwavmix_biquad *bq);

/* One sample. A NULL section or a non-finite input returns 0 and does not
 * write state. Tiny state is flushed to 0. */
double zwavmix_biquad_tick(struct zwavmix_biquad *bq, double x);

/* Identical pointers are allowed. Any other overlap is rejected. */
int zwavmix_biquad_process(struct zwavmix_biquad *bq, const double *in,
                           double *out, size_t n);

/* Magnitude in dB at freq_hz. freq_hz may be 0 (DC) through Nyquist. */
int zwavmix_biquad_response_db(const struct zwavmix_biquad *bq, double freq_hz,
                               double sample_rate, double *db);

/*
 * Soft-knee compressor. attack and release are smoothing coefficients in
 * (0, 1]: 1 follows the peak in one sample. makeup_db is applied after the
 * knee. ceiling starts at 1 and holds the output inside [-ceiling, ceiling].
 */
struct zwavmix_comp {
    double threshold_db;
    double ratio;
    double knee_db;
    double makeup_db;
    double attack;
    double release;
    double env;
    double ceiling;
};

int zwavmix_comp_init(struct zwavmix_comp *c, double threshold_db, double ratio,
                      double knee_db, double attack, double release,
                      double makeup_db);

/* Static gain computer in dB, before makeup. Below the knee the gain is 0. */
int zwavmix_comp_gain_db(const struct zwavmix_comp *c, double level_db,
                         double *gain_db);

/* Identical pointers are allowed. Any other overlap is rejected. */
int zwavmix_comp_process(struct zwavmix_comp *c, const double *in, double *out,
                         size_t n);

/*
 * Cubic Hermite fractional read. t is in [0, 1). t == 0 copies y0 exactly.
 * ym1, y0, y1, y2 are the four surrounding source samples.
 */
int zwavmix_hermite(double ym1, double y0, double y1, double y2, double t,
                    double *out);

/*
 * Doppler reader. ratio is the source step per output sample (1 copies the
 * source, 2 doubles the frequency of a periodic buffer). slew in [0, 1]
 * moves ratio toward target once per output sample; 0 holds ratio still.
 * set_ratio with slew 0 snaps. set_ratio with slew > 0 stores the target.
 */
struct zwavmix_doppler {
    double ratio;
    double target;
    double slew;
    double pos;
};

int zwavmix_doppler_init(struct zwavmix_doppler *d, double ratio, double slew);
int zwavmix_doppler_set_ratio(struct zwavmix_doppler *d, double ratio);

/*
 * Render nout samples from in[0 .. nin). Overlap, NULL, non-finite input,
 * a step that would walk off the buffer, and lengths above ZWAVMIX_CAP are
 * rejected. On rejection *wrote is 0 when wrote is non-NULL and the other
 * pointers are usable. On success *wrote is nout.
 */
int zwavmix_doppler_process(struct zwavmix_doppler *d, const double *in,
                            size_t nin, double *out, size_t nout,
                            size_t *wrote);

#ifdef __cplusplus
}
#endif

#endif
