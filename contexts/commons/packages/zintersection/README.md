# zintersection

Coordinates right-hand traffic at four-leg intersections and three-leg
T-junctions. A movement starts at its named approach and follows a through,
left, or right route to a present leg. A crosswalk spans its named leg.

The signal plan gives through and right traffic one phase per axis, followed
by individual protected left turns. An exclusive pedestrian phase displays
WALK, then FLASHING DON'T WALK for pedestrians already crossing. Clearance
intervals separate releases. Signalized reservations require green, and any
occupied box holds the signal in all-red before the next release.

Initialize with a clear box and configure durations in seconds. Call
`zix_step` with elapsed time and the detected vehicle movement mask. Demand
on the current green can add one extension. Each call advances at most one
transition and the next displayed interval begins in full. An emergency
request selects one corridor for a fresh green after vehicle yellow and
all-red, or after pedestrian clearance and all-red. The usual rotation then
resumes with the phase following the interrupted one.

Register arrivals with `zix_arrive` before requesting entry. Report the same
tick for simultaneous arrivals and register the entire tick before polling.
At an all-way stop the oldest tick wins. Within it, a driver yields to an
approach on their right. Cars on the same approach at the same tick retain
registration order. When all four approaches tie, the smallest ID among the
approach heads goes first. The smallest ID also resolves ties among drivers
who can proceed.
Two-way stops serve queued priority-road traffic first. Roundabout entry yields
to conflicting circulating traffic reported by the caller.

Every vehicle needs a clear exit lane and an empty box. The box holds one
vehicle at a time until its owner calls `zix_release`. A blocked stop-queue
head keeps its position and can retry when its exit clears. At stop-controlled
junctions and roundabouts, reserve a crosswalk before displaying WALK and
release it after its last pedestrian clears. A crosswalk reservation and a
vehicle reservation exclude each other.

The junction and its bounded arrival queue live in caller-owned storage.
Callers serialize updates and provide current detection and clearance
observations. Invalid or denied operations leave the junction unchanged.
