/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZDSP_H
#define ZDSP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned complex sample. Transforms run in place. */
struct zdsp_cpx {
    double re;
    double im;
};

enum zdsp_window_kind {
    ZDSP_WINDOW_RECT = 1,
    ZDSP_WINDOW_HANN = 2,
    ZDSP_WINDOW_HAMMING = 3,
    ZDSP_WINDOW_BLACKMAN = 4
};

enum zdsp_biquad_kind {
    ZDSP_BQ_LPF = 1,
    ZDSP_BQ_HPF = 2,
    ZDSP_BQ_BPF = 3,
    ZDSP_BQ_NOTCH = 4,
    ZDSP_BQ_PEAK = 5
};

/* Normalized RBJ biquad (a0 == 1) plus transposed Direct Form II state. */
struct zdsp_biquad {
    double b0, b1, b2;
    double a1, a2;
    double z1, z2;
};

enum zdsp_node_kind {
    ZDSP_GAIN = 1,
    ZDSP_BIQUAD = 2,
    ZDSP_SUM = 3,
    ZDSP_DELAY_FEEDBACK = 4
};

enum { ZDSP_GRAPH_CAP = 16 };

/*
 * One audio-graph node. Storage lives inside struct zdsp_graph.
 * DELAY_FEEDBACK reads and writes caller storage `delay` of length
 * `delay_n` (>= 1). Its `gain` field is the feedback coefficient.
 * GAIN uses `gain` as a linear amplitude. SUM adds in0 and in1.
 * An input index of -1 selects the block passed to zdsp_graph_process.
 */
struct zdsp_node {
    int kind;
    int in0;
    int in1;
    double gain;
    int delay_n;
    int delay_pos;
    double *delay;
    struct zdsp_biquad bq;
};

/* Fixed-capacity signal graph. The caller owns the struct and every delay line. */
struct zdsp_graph {
    struct zdsp_node nodes[ZDSP_GRAPH_CAP];
    int count;
    int order[ZDSP_GRAPH_CAP];
    int sink;
    int ready;
};

/*
 * Success returns 1. Failure returns 0.
 * In-place transforms that fail validation do not write.
 * Functions that fill a caller output buffer zero that buffer on failure
 * when the pointer and length are usable. Design zeros the biquad on failure.
 */

int zdsp_fft(struct zdsp_cpx *x, int n);
int zdsp_ifft(struct zdsp_cpx *x, int n);

/* Periodic windows. coherent_gain is sum(w)/n (1, 0.5, 0.54, 0.42). */
int zdsp_window(int kind, double *w, int n, double *coherent_gain);

int zdsp_biquad_design(struct zdsp_biquad *bq, int kind,
                       double freq_hz, double q, double gain_db,
                       double sample_rate_hz);
int zdsp_biquad_process(struct zdsp_biquad *bq, const double *in,
                        double *out, int n);
int zdsp_biquad_mag_db(const struct zdsp_biquad *bq, double freq_hz,
                       double sample_rate_hz, double *out_db);

/*
 * Direct-form FIR. state length is ncoef-1 (NULL when ncoef == 1) and
 * holds x[n-1], x[n-2], ... The caller zeroes it before the first block.
 */
int zdsp_fir_process(const double *coef, int ncoef,
                     const double *in, double *out, int n,
                     double *state);

/* Full linear convolution. out length is na+nb-1. */
int zdsp_convolve(const double *a, int na, const double *b, int nb,
                  double *out);
/* Full cross-correlation. out length is na+nb-1. out[nb-1] is lag 0. */
int zdsp_correlate(const double *a, int na, const double *b, int nb,
                   double *out);

/* Dominant bin on [0, Nyquist]. freq_hz = bin * sample_rate_hz / n. */
int zdsp_spectral_peak(const struct zdsp_cpx *spec, int n,
                       double sample_rate_hz, double *freq_hz, double *mag);

void zdsp_graph_init(struct zdsp_graph *g);
int zdsp_graph_add_gain(struct zdsp_graph *g, int input, double gain, int *id);
int zdsp_graph_add_biquad(struct zdsp_graph *g, int input,
                          const struct zdsp_biquad *bq, int *id);
int zdsp_graph_add_sum(struct zdsp_graph *g, int a, int b, int *id);
int zdsp_graph_add_delay(struct zdsp_graph *g, int input, double *line,
                         int delay_samples, double feedback, int *id);
/* Rewire an existing input. port 0 is in0; port 1 is SUM's second input. */
int zdsp_graph_connect(struct zdsp_graph *g, int node, int port, int src);
/*
 * Topological order. A cycle through only GAIN, BIQUAD and SUM is rejected.
 * DELAY_FEEDBACK (delay_samples >= 1) may close a cycle: its output is the
 * sample already stored in the line, so the feedback edge is one block late.
 */
int zdsp_graph_prepare(struct zdsp_graph *g);
/* Block render into out[0..n). The sink is the last node added. */
int zdsp_graph_process(struct zdsp_graph *g, const double *in,
                       double *out, int n);

/* FNV-1a 64. NULL with n == 0 hashes empty; NULL with n > 0 returns 0. */
uint64_t zdsp_fnv1a64(const void *data, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* ZDSP_H */
