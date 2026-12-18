# zaerowing

Integrate fixed-wing loads from caller-supplied sections. See app/main.c
for a rectangular wing with differential outboard controls. Build with
C23, the include directory and the standard math library.

Use SI units and radians. Body axes point forward, right and down. Supply
air-relative vehicle velocity and angular rate at the center of gravity.
Each arm points from that center to the section quarter chord. Area belongs
to one strip. Span, aspect ratio and efficiency describe its entire surface.
Bank rotates the local span around body x. A bank of pi/2 models a fin.
The model uses the component of local velocity normal to the span.

Positive incidence increases angle of attack. Each gain converts its
control angle to equivalent incidence. The zero-lift shift is exactly the
negative sum of the three gain times angle products. Choose opposite
aileron gains for the two sides. The section function accepts this shift
directly. Pitch coefficients refer to the quarter chord.

Attached lift follows the finite-wing slope with a compressibility correction
capped at Mach 0.85. A cubic blend from stall through stall plus transition
joins the attached coefficients to a Viterna-style flat plate with peak
drag increment 2. The separated center of pressure is at midchord.
Induced drag uses blended lift and the height multiplier
(16 h/b)^2 / (1 + (16 h/b)^2). Height above the runway is independent
of atmospheric altitude. The model is quasi-steady and omits spanwise flow,
wake interaction, stall history and transonic wave drag.

## Input limits

- Supply at least one strip within the declared capacity of at most 4096.
  Keep state, strip storage and result disjoint. Failure returns false and
  leaves the result unchanged.
- Use finite values. Atmospheric altitude ranges from -1000 to 20000 m and
  height from 0 to 1e7 m. Vector components have magnitude at most 1e6.
  Area, span and chord range from 1e-9 to 1e6. Gains have magnitude at most one.
- Angles range from -pi to pi. Stall ranges from 0.01 to 1 and transition
  width from 0.001 to 0.5. Aspect ratio ranges from 0.01 to 1000,
  efficiency from 0.01 to 1, baseline drag from 0 to 2 and baseline pitch
  from -2 to 2. Section Mach and height ratio must be nonnegative.

The digest folds force xyz followed by moment xyz using FNV-1a over the
signed significand and exponent of each output. Identical results give
identical digests. Math library rounding can vary.
