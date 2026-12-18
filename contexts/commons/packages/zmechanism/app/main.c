/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmechanism/zmechanism.h"
#include <stdio.h>

int main(void) {
    const zmec_gear_stage train[] = {{10,30,.95,.008}, {10,40,.95,.004}, {10,20,.95,.01}};
    zmec_train t;
    zmec_backlash b;
    zmec_shaft s;
    zmec_response r;
    zmec_pose p;
    zmec_pulley belt;
    zmec_spring spring = {10, 2, 0, -1, 1, .5};
    if (!zmec_gear_train_eval(train, 3, 1, 1, 5, &t) ||
        !zmec_gear_step_backlash(t.backlash_rad, t.backlash_rad, -.001, &b) ||
        !zmec_shaft_torsion(77e9, .02, .5, 50, &s) ||
        !zmec_spring_damper_force(spring, 1.1, 2, &r) ||
        !zmec_fourbar_solve((zmec_links){4,1,3.5,3}, 1, 1, &p) ||
        !zmec_pulley_eval(.1,.2,.5,.3,100,20,10,&belt)) {
        fputs("Mechanical example outside model limits\n", stderr);
        return 1;
    }
    printf("%.0f:1 gear train reduces 1 rad/s to %.9g rad/s at %.9g N m\n",
           t.ratio, t.speed_rad_s, t.torque_nm);
    printf("Reflected inertia %.9g kg m^2, reversal travel %.9g rad\n",
           t.reflected_kg_m2, b.motion_rad);
    printf("Shaft twist %.9g rad, stress %.9g Pa\n", s.twist_rad, s.stress_pa);
    printf("Stop rebound %.9g m/s, spring and damping force %.9g N\n", r.velocity, r.force);
    printf("Coupler %.9g rad, rocker %.9g rad, transmission %.9g rad\n",
           p.theta3_rad, p.theta4_rad, p.mu_rad);
    printf("Belt limit %.9g N m, slip %s\n", belt.max_torque_nm, belt.slip ? "yes" : "no");
    zmech_model model = {.count=2, .gravity={0,-9.81,0},
        .link={{.parent=-1, .mass=1, .axis={0,0,1}, .com={0,-1,0}},
               {.parent=0, .mass=1, .axis={0,0,1}, .offset={0,-1,0}, .com={0,-1,0}}}};
    zmech_state state = {0};
    zmech_workspace work;
    state.joint[0].q[0] = .5;
    double energy;
    if (!zmech_aba_step(&model, &state, &work, .001, ZMECH_RK4) ||
        !zmech_aba_energy(&model, &state, &work, &energy)) {
        fputs("Double pendulum integration failed\n", stderr);
        return 1;
    }
    printf("Double pendulum energy after 1 ms %.12g J\n", energy);
    return 0;
}
