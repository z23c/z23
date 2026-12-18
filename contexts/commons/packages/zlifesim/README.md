# zlifesim

A caller-owned C23 district simulation for resident schedules, jobs, shops,
relationships, and memories. The example runs six residents from 06:00 to
the following 06:00 and reloads the resulting district.

## Simulate a district

- Initialize a world with an absolute minute, nonnegative wage treasury,
  and optional store configuration. Register profiles with distinct
  resident IDs. Zero is reserved, and `ZLS_PLAYER_ID` identifies the player.
- Supply successive exclusive block ends from midnight through 1440.
  Use a location ID for a shared venue or commute waypoint. A zero
  location uses home for sleep, leisure, and socializing and workplace for
  commute and work. Shopping always takes place at the keeper's workplace.
- Advance the clock with `zls_advance_minutes`. Each call processes elapsed
  minutes in resident ID order and returns the activity and location at the
  resulting minute. One six-hour catch-up produces the same bytes as 360
  one-minute ticks from the same state. Integer utility scores can send a
  tired resident home to rest or divert a hungry resident to an open shop.
- The district pays each resident from the treasury after 60 minutes of
  actual work, if funds are available. The store has its own stock bag.
  Customers can buy one unit per day while the keeper is at work
  in the shop. A purchase transfers both the good and its price. Wallets
  and the treasury hold whole currency units and sum to at most
  `INT64_MAX`.
- Co-located residents who are socializing can converse at the top of the
  hour. Call `zls_interact` for a directed encounter with another resident
  or the player, and `zls_remember` to record an event. Explicit events fail
  when they would exceed capacity. Automatic events retain stronger
  memories, replacing the oldest among equal strengths first. Affinity
  moves toward zero and memory importance decays at midnight. Read a
  resident's memories in chronological order with `zls_memory_at`.

The caller owns all state and serializes access to each world. Resident
pointers can move when profiles are registered. The public fields can be
inspected after initialization. Use the API to update the world, including
`zls_set_needs` for external energy, hunger, and social inputs. It accepts
finite values from 0 to 1000 and truncates fractions toward zero.

## Save and reload

`zls_save` emits a versioned, checksummed byte stream with a world record
and a record for each resident. Supply a `ZLS_SAVE_CAP` buffer or a smaller
buffer known to fit. `zls_load` validates the stream and replaces the
destination only after validation succeeds. Re-saving a restored world
reproduces the original bytes across supported compilers.

For durable checkpoints, initialize a zeroed `zls_journal` and supply a
synchronous write callback. Persist image banks 0 and 1 and marker banks 2
and 3 independently. The inactive image is written before the marker that
publishes it. After an interrupted write, reload the backing banks and call
`zls_restore`. An absent callback keeps the checkpoint in caller memory.

The deterministic fixture in `tests/test_zlifesim.c` checks conservation,
catch-up parity, event bounds, invalid input, and snapshot recovery.
