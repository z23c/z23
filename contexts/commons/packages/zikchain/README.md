# zikchain

Include `zikchain/zikchain.h` and link both source files with the math library.
Initialize records to zero before setting inputs. Angles are in radians.
Pass disjoint arrays, goal and result storage. Count is the active prefix
of capacity. Workspace fields are overwritten. A true result reports a valid
pose. Compare residual with tolerance to decide convergence. Iteration budgets
range from 1 to 1000000. Input vector components are bounded by 1e12 and
lengths must be at least 1e-12. Choose units that resolve links at the root.

## Reaching

Node zero is fixed with an identity frame. Each later node names an earlier
parent. Initial positions define lengths. Mark one or more nodes driven
and set their world targets. Each branch contributes one proposal at a fork.
The returned residual is the largest driven distance in the best sweep.

Local positive Z follows the incoming bone. Free joints transport the frame
by shortest swing. A cone caps swing and clamps requested axial twist to
[low, high]. A hinge rotates about local Y within the same interval. Limits
lie within [-pi, pi] and cone swing within [0, pi]. Frames are unit
quaternions with scalar first. Position targets leave axial roll unspecified.

## Damped tracking

The serial arm starts at the origin. Each joint turns around its local axis
then translates by its local link. Supply angle and rest within [low, high].
The residual combines Euclidean distance and shortest quaternion rotation
angle scaled by orientation_weight (0 through 1e6). Zero selects position
alone. Use a nonzero orientation quaternion for rotational tracking.

Damping ranges from 1e-12 to 1e12. Bias from zero to one scales the rest
displacement projected through the damped Jacobian. After convergence, a task correction compensates for curvature during posture
updates. Each trial changes
angles by at most 0.2 and backtracks on increasing error. Both methods
are local and can stop short at limits or stationary poses.

The pose digest folds binary64 bytes least significant first in array order,
using positions and frames for trees or angles for arms. Repeat with the
same inputs and floating point environment for reproducible results.
