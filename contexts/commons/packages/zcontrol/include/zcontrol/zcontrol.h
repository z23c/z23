/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCONTROL_H
#define ZCONTROL_H

struct zct_lpf {
    double hz, value;
};

struct zct_pid {
    double kp, ki, kd, derivative_hz, tracking_rate;
    double out_min, out_max, integral_min, integral_max;
    double integral, previous, derivative;
    bool initialized, saturated;
};

struct zct_ss {
    unsigned n, m, p;
    double A[8][8], B[8][4], C[4][8], D[4][4], x[8];
};

struct zct_kf {
    unsigned n, m;
    double F[6][6], P[6][6], Q[6][6], H[4][6], R[4][4], x[6];
};

/* Time in seconds, frequencies in Hz. */
bool zct_lpf_step(struct zct_lpf *f, double input, double dt, double *output);
bool zct_pid_step(struct zct_pid *c, double target, double measurement, double dt,
                  double *output);
/* y precedes state advance. Vectors have four slots. */
bool zct_ss_step(struct zct_ss *s, const double u[4], double y[4]);
bool zct_kf_predict(struct zct_kf *k);
bool zct_kf_update(struct zct_kf *k, const double z[4], double innovation[4]);

#endif
