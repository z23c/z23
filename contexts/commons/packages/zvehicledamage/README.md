# zvehicledamage

Caller-owned vehicle crush, zone health and mechanical degradation.

The body has twelve zones: nose, tail, two front fenders, two doors, roof,
floor and four suspension corners. An impact carries a point, an inward
normal, a closing speed and an impacting mass. Energy is the reduced-mass
kinetic term one half of `m_eff` times `v_n` squared. Nearby zones take
plastic crush with a smooth spatial falloff, biased toward panels that face
the blow. Health falls from 1 to 0 as crush grows to the zone limit. Hull
vertices move strictly inward by the nearby crush and never past that limit
or through the body centre.

Nose crush reduces drive power and raises heat and smoke. A corner strike
pulls steering, wobbles the wheel and can detach it. A door strike jams,
then detaches, the hinge. Floor and tail crush raise fire risk. Repair
restores one zone or the whole vehicle and reports the energy cost of each
zone.

Storage belongs to the caller. Invalid input leaves the vehicle and every
output unchanged.

The chassis supplies mass and the body dimensions. Collision contacts can
seed an impact. Finite mass checks come from the shared numeric contract.
