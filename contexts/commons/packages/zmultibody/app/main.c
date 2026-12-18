#include "zmultibody/zmultibody.h"
#include <stdio.h>
int main(void) {
    zm_body b[2] = {0};
    b[0].rotation.w = b[1].rotation.w = 1;
    b[1].inverse_mass = 1;
    b[1].inverse_inertia = (zm_matrix){{1, 0, 0}, {0, 1, 0}, {0, 0, 1}};
    zm_joint j = {
        .kind = ZM_HINGE, .b = 1, .target = 2, .capacity = 8, .limited = true, .lower = -1, .upper = 1};
    j.frame_a.w = j.frame_b.w = 1;
    zm_world w = {.bodies = b,
                  .n = 2,
                  .joints = &j,
                  .m = 1,
                  .dt = 0.01,
                  .iterations = 12,
                  .projection = 3,
                  .beta = 0.2};
    for (unsigned i = 1; i <= 100; i++) {
        if (!zm_step(&w))
            return 1;
        if (i % 20 == 0)
            printf("%.2f s  spin %.6f rad/s\n", i * w.dt, b[1].spin.x);
    }
    return 0;
}
