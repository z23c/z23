/* SPDX-License-Identifier: Apache-2.0 */
#include "zmechanism/zmechanism.h"

static void cross_add(double *out, const double *a, const double *b) {
    out[0] += a[1]*b[2] - a[2]*b[1];
    out[1] += a[2]*b[0] - a[0]*b[2];
    out[2] += a[0]*b[1] - a[1]*b[0];
}

zmech_vec zmech_motion_cross(zmech_vec v, zmech_vec u) {
    zmech_vec out = {0};
    cross_add(out.x, v.x, u.x);
    cross_add(out.x+3, v.x, u.x+3);
    cross_add(out.x+3, v.x+3, u.x);
    return out;
}

zmech_vec zmech_force_cross(zmech_vec v, zmech_vec f) {
    zmech_vec out = {0};
    cross_add(out.x, v.x, f.x);
    cross_add(out.x, v.x+3, f.x+3);
    cross_add(out.x+3, v.x, f.x+3);
    return out;
}

zmech_vec zmech_apply(const zmech_mat *a, zmech_vec v) {
    zmech_vec out = {0};
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            out.x[i] += a->m[i][j] * v.x[j];
    return out;
}

zmech_mat zmech_transform(const double R[3][3], const double r[3]) {
    zmech_mat X = {0};
    for (int i = 0; i < 3; ++i) {
        cross_add(X.m[i+3], r, R[i]);
        for (int j = 0; j < 3; ++j)
            X.m[i][j] = X.m[i+3][j+3] = R[i][j];
    }
    return X;
}

zmech_mat zmech_inertia(double mass, const double c[3], const double principal[3]) {
    zmech_mat I = {0};
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        I.m[i][i] = principal[i] + mass*(c[j]*c[j] + c[k]*c[k]);
        I.m[i][j] = I.m[j][i] = -mass*c[i]*c[j];
        I.m[i][j+3] = I.m[j+3][i] = -mass*c[k];
        I.m[j][i+3] = I.m[i+3][j] = mass*c[k];
        I.m[i+3][i+3] = mass;
    }
    return I;
}
