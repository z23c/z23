# zworldevent

A caller-owned C23 scheduler for weather shifts, business hours, transit
arrivals, festivals, construction phases, emergencies, and emergent interactions.

## Clock and event windows

Initialize a scheduler at the world's current time. Register events with
`zweb_schedule`, advance by an integer millisecond delta with `zweb_step`,
or advance to an absolute time with `zweb_fast_forward`. Calling
`zweb_advance_to` at the current time settles pending changes at that time.
Time jumps visit event boundaries, including starts, phase changes, and
ends. Their cost depends on the boundaries crossed.

An occurrence uses a half-open window from its nominal start through its
duration. If a prerequisite or exclusive group delays activation, the event
enters the phase in effect when it becomes eligible. It expires if the
window closes first. Phases divide the nominal window as evenly as possible,
with any extra milliseconds assigned to the earliest phases. A prerequisite
is satisfied by its first successful completion. Recurrence opens a new
window each period and advances the occurrence index, including after an
expiry. Cancelling an event stops its series and preserves its completion count.

Events in the same nonzero exclusive group compete when their cell regions
overlap. At a shared activation time, higher priority wins and equal
priorities use the lower slot index. An active event keeps its place in the
group until completion or cancellation.

## Queries and snapshots

Local events occupy one cell. Regional events and queries extend their
radius on all three axes, and global events overlap every query. A query
returns active events and events with a current or future scheduled window.
Completion counts, phases, and the latest 64 transitions remain available
whether or not the caller queries a region. Handles identify events within
one ledger. Removing a final event with no dependents retires its handle.

Zero-initialize the store before the first save. To keep snapshots on a
durable medium, provide a synchronous write callback and retain all four
banks. The payload is written before its manifest is published, so a torn
save leaves the previous committed snapshot readable. After a failed write,
reload the backing image before retrying. Load validates the selected
versioned snapshot and replaces the scheduler only on success.

The sample program prints the snapshot digest after a 36-hour district
replay. The test compares it with minute-by-minute stepping, checks the
calendar and spatial queries, and verifies save, recovery, and rejection paths.
