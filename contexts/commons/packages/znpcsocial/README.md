# znpcsocial

A deterministic, caller-owned social relationship graph for residents, groups,
and factions. The public interface uses ISO C23 and performs no allocation.
All scores are finite: affinity, trust, and respect occupy `[-1, 1]`, while
familiarity occupies `[0, 1]`. Every directed pair occurs at most once.

## Relationships

Initialize `znsoc_graph` with separate edge and rumor arrays. `znsoc_put_edge`
installs a complete validated edge; `znsoc_adjust` applies an unscaled delta;
`znsoc_set_roles` sets the family and coworker role flags. Explicit family and
coworker roles survive later bond classification, with family taking priority.

`znsoc_apply_event` changes the target's opinion of the actor. Greetings,
help, gifts, defense, fair trade, insults, betrayal, and witnessed crime have
distinct effects. Repeating one positive event kind reduces its effect by the
repeat-streak divisor; after 32 repeats its scores stop changing. Switching
event kinds starts a new streak. Harmful events do not receive this protection.
Betrayal removes 1.50 trust before clamping, and positive events restore only
one fifth of their usual trust while trust remains negative.

Bond thresholds include hysteresis. Friendship requires affinity 0.55, trust
0.35, and familiarity 0.35, but persists down to 0.40, 0.20, and 0.25. Rivals
and enemies likewise have separate entry and exit thresholds. `znsoc_decay`
cools scores toward neutral over elapsed seconds. Familiarity, friendship, and
family lengthen the cooling interval; negative trust cools at one fifth speed.

## Gossip and queries

A salient direct event records the target's actual opinion deltas as a rumor.
`znsoc_step_gossip` shares every new rumor known by the teller with one
listener. The listener's directed trust in the teller must exceed 0.3. Each
hop multiplies deltas by that trust and the supplied attenuation, which must
be strictly between zero and one. Rumor identities suppress repeats and
cycles, and four hops is the propagation limit. Rumors and their backing
arrays are bounded; an insufficient capacity rejects the whole step.

`znsoc_query_allies` and `znsoc_query_enemies` rank outgoing opinions into
caller-owned arrays. Equal scores use ascending resident identifiers.
`znsoc_faction_standing` computes weighted member opinions of a subject and
returns component scores, their mean, total weight, and contributor count.
Members without an opinion contribute neutral scores; the subject is skipped.

## Persistence and validation

`znsoc_encode` writes versioned little-endian edge and rumor records followed
by an FNV-1a 64-bit checksum. `znsoc_decode` verifies size, checksum, version,
record ranges, uniqueness, capacities, and timestamps before committing any
output byte. Re-encoding a decoded graph reproduces the same bytes.

Null required pointers, non-finite values, self-edges, invalid scores,
backward timestamps, arithmetic overflow, insufficient capacity, and aliased
buffers are rejected. Failed operations leave the graph and its tables
unchanged. `znsoc_get_edge` returns copies so callers cannot bypass validation.

The acceptance replay pins the serialized social scenario to FNV-1a 64-bit
digest `d11f75b6bda87ea6`.

Apache-2.0
