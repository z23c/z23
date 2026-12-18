# Atomic cross-region authority handoff

A caller-owned coordinator transfers a vehicle, driver, seated passengers,
attached cargo, and interaction locks as one island. The vehicle position
selects the destination grid cell. It must penetrate each crossed axis of
that cell beyond the configured hysteresis margin and meet every member's
authority margin.

Initialize one island of up to 256 members and count its members against the
source's entity capacity. Supply the vehicle and driver first, followed by
passengers and cargo. Player IDs refer to the shared session lobby, including
slots held during reconnect grace. Advance that lobby with its own millisecond clock.
Each interaction records its lock handle, actor,
subject, and elapsed and total ticks. Lock actors and subjects belong to
the island.

1. Begin at a tick boundary. The source retains the live authority record
   and freezes island simulation while the offer is outstanding.
2. Receive before the acknowledgment deadline. The target verifies the
   envelope, current epochs and roster, and reserves capacity. The fixed
   little-endian metadata binds membership, seat assignments, interactions,
   regions, sequence, and ticks to a full quantized motion snapshot.
3. Commit on the agreed tick. The dispatcher publishes all member epochs
   together and transfers the capacity charge. The target continues from
   the same live motion and interaction values, avoiding a second rounding
   step. On rejection call abort. Use expire when an acknowledgment deadline
   or an acknowledged commit tick has passed.

Serialize every coordinator call, authority query, and simulation update
through the caller's tick dispatcher. Keep each island and its envelopes in
caller-owned storage outside the call stack. Use one live island per set of
entity IDs and shared region counters per capacity domain. Keep region identity,
configuration, membership, and motion stable during a transaction. Inputs to
initialization and both envelope arguments must be disjoint from the island.
A multi-process caller needs authenticated transport and a shared commit
decision before it enables target-side simulation. The checksum detects
wire corruption.

The demo and test exercise the 100 m boundary with a 5 m margin, an exact
20 m/s transfer, and a rejected transfer into a full region. The test also
transfers 256 members with 32 interactions and rejects a 257-member island.
