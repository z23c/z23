# znpcschedule

Deterministic daily routines for large resident cohorts. The ISO C23 interface uses caller-owned schedules, override arrays, states, query results, and persistence buffers. It has no package dependencies and mutates no base schedule during evaluation.

## Routines

A `zns_schedule` references `zns_block` entries and names a shelter location. World time is finite, nonnegative seconds from Monday 00:00. Day masks use Monday through Sunday bits and apply to the occurrence's start day before jitter, including overnight blocks. An overnight block that starts on Sunday can be active at the Monday epoch. The reported start day index encodes pre-epoch days modulo 2^64. Each block has a location, activity, priority, optional outdoor flag, travel duration, and punctuality amplitude.

- Start and end seconds are in `[0, 86400)`. An end at or before its start wraps through midnight; equal endpoints describe a 24-hour block.
- Overlapping blocks are allowed. Higher priority wins, followed by the later occurrence start and then the lower block index. An override wins a tie against its base block.
- Jitter is reproducible from resident, absolute start day, block index, and the base or override domain using FNV-1a and a 64-bit avalanche. It shifts both ends of an occurrence.
- The first `travel_duration_sec` of a block is its travel window. The preceding block supplies the origin. Travel progress is linear and the reported activity is `ZNS_COMMUTE` until arrival.
- `zns_eval` reports the selected and next activities, locations, next-activity delay, occurrence indices, and travel state. During travel, `location_id` is the origin and `destination_location_id` is the destination. The `next_*` fields and `time_until_next_sec` describe arrival and the selected block's activity. When the selected block is itself a `ZNS_COMMUTE` block, those fields describe the next base occurrence, with weather shelter applied.

All time and field validation happens before an output is changed. An invalid call or a time with no active base block leaves the destination state intact.

## Weather and temporary events

`ZNS_WEATHER_HEAVY_RAIN` and `ZNS_WEATHER_SEVERE_STORM` redirect an active outdoor block to the schedule shelter. The result is `ZNS_SHELTER`, with travel cleared. Indoor residents and the stored blocks are unaffected; clearing the flags restores normal evaluation.

A `zns_override` contains a complete temporary block. Its `target_location_id` may name one interrupted base location or `ZNS_LOCATION_ANY`. Festivals, closures, and emergencies therefore use the same deterministic priority rules as ordinary blocks.

## Cohorts and occupancy

`zns_step_cohort` evaluates a caller-sized resident array. `zns_query_location` selects residents at a location and travelers whose origin or destination matches it. If any resident has no active block, both return `ZNS_NOT_FOUND` and leave all output arrays and counts intact. Both return `ZNS_CAPACITY` for a short output array. Location queries separately report total matches and the returned prefix. Zero-capacity counting needs no output arrays.

## Persistence

Version 1 images contain a fixed header, fixed-width block records, fixed-width override records, and an FNV-1a checksum. The checksum detects accidental corruption and provides no cryptographic tamper resistance. Integer fields and activity values are explicitly encoded little-endian, so image bytes do not depend on native structure layout.

`zns_serialized_size` computes the exact image size. `zns_serialize` validates the complete input before writing. `zns_deserialize` validates the header, checksum, exact length, every record, output capacities, and buffer disjointness before writing any destination object. Truncation, trailing bytes, corruption, unsupported fields, insufficient capacity, and aliased buffers are rejected without destination mutation. A successful decode can be serialized again for byte-for-byte comparison.
