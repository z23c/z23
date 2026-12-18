# zmissiongraph

Compose missions from objectives, prerequisite groups, outcome branches, and
exclusive choices. A graph starts zero-initialized and owns room for 64
objectives and 256 directed edges. Add locked objectives and edges, then call
`zmg_start` to activate roots and freeze the topology. Every edge participates
in the cycle check, including relationships that exclude either endpoint.

A prerequisite group accepts successful sources according to the objective's
AND or ANY setting. A branch group opens when any incoming outcome matches.
An objective with both groups waits for both. An unchosen exclusive objective
or an untaken outcome branch is skipped cleanly. An AND join keeps its first
terminal cause. If both a cleanly skipped and a failed prerequisite are
visible when it closes, the clean skip takes precedence. An ANY join skips
cleanly when all its prerequisites were cleanly skipped.
Choice objectives can be offered together. Positive progress commits the
selected objective and skips its locked or active exclusive siblings. A
non-choice objective activated through an outcome branch also commits its
exclusion at activation. Simultaneous activations follow topological order,
with the lowest available objective ID first.

Positive progress saturates at the target count. A zero time limit disables
the timer. Each step advances only the objectives active at entry and caps
timed failures at their deadline. A mandatory failure keeps the mission open
while recovery remains available, and resolves when a failure branch succeeds.
An applicable objective whose prerequisite group becomes impossible because
of a failed or stranded source enters `ZMG_STRANDED` without running. A
mandatory stranded objective fails the mission unless its own failure branch
can recover it. Recovery of the prerequisite alone leaves a success-only
dependency on that prerequisite unsatisfied. An ANY group can still open
through another successful source, including the failed prerequisite's
recovery objective.
Each activated recovery objective also follows its own mandatory or optional
rule. Use exclusive routes when only one recovery objective should run. A
mandatory failure with no viable recovery fails the mission. Optional bonuses
may stay active after the mission completes.

Query active IDs in ascending order. The counts distinguish the number copied
from the total, so a zero-capacity query can size a later request. Keep output
ranges disjoint. Save and restore whole graphs with caller-owned checkpoints.

Version 1 blobs contain a 16-byte header, 31 bytes per objective, 9 bytes per
edge, and an 8-byte checksum. Fields use little-endian byte order and timers
use binary64. Nodes are ordered by ID and edges by source, destination, then
kind. The header stores the four-byte signature, version, started flag,
mission status, a reserved zero byte, and both record counts. The checksum
covers all preceding bytes. Decoding requires the exact length and validates
the entire graph before replacing the destination.
