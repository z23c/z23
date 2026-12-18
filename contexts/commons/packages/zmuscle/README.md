# zmuscle

A double precision muscle pair and single axis joint model for animation.
Use metres, seconds, newtons, kilograms and radians. Link with -lm.

Supply one fiber per muscle, one result per fiber and a joint with positive
inertia. Use distinct storage for all three. A successful zmuscle_step
updates joint speed then angle using semi-implicit Euler integration.
Copy each result activation into its fiber for the next frame. The demo
derives length and velocity from joint motion with constant signed moment
arms. Positive velocity means lengthening. External torque adds to the sum
of projected tendon forces times signed arms.

The active Gaussian has width 0.25 and tapers smoothly to zero at length
ratios 0.4 and 1.6. Passive force reaches one maximum isometric force at
1.6. The velocity multiplier falls to zero at negative max_speed and
approaches eccentric_limit above one during lengthening. Excitation and
activation lie in [0,1]. Both time constants are positive with tau_act
smaller than tau_deact. Excitation is held constant during a step.

Resting pennation and ellipse radii refer to optimal_length. Fiber length
must exceed the fixed thickness optimal_length times sine of resting_angle.
Both ellipse axes scale by the square root of optimal_length over length.
This preserves volume and aspect ratio independently of pennation.

Scalar functions return NaN for invalid inputs. The passive curve accepts
positive ratios through 100 to bound its exponential. A failed step returns
false and leaves all outputs unchanged. A zero duration samples forces.
