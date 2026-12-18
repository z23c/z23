# zinput

Action-mapped controller and keyboard input in ISO C23. All state is caller
owned; there is no heap allocation.

## Pieces

- **Sticks and triggers** (`zin_stick_apply`, `zin_axis_apply`): scaled radial
  dead zone (`inner_dz`, `outer_dz`), power curve (`gamma`, in steps of 1/256),
  optional S-curve blend for fine aiming, and a continuous axial snap. Output
  is continuous at the inner edge and its length never exceeds 1.
- **Action map** (`zin_map_*`): five context layers. A lower enum value wins:
  global UI, minigame, car, VTOL, on foot. An active context claims every
  control it binds; unbound controls fall through. Bindings are button,
  two-button chord, 1D axis or 2D stick.
- **Edges and buffering** (`zin_tracker_*`, `zin_coyote_*`): pressed, held,
  released and cancelled edges, hold time, a press queue with a configurable
  window (default 120 ms), and a one-shot coyote grace timer.

## Ownership rules

- A button belongs to the context that claimed it when it went down. It does
  not press again in another context until it is let go.
- A chord fires only when the modifier is already down as the key goes down,
  and ends when either is let go. Pressing the modifier again under a held key
  does not restart it.
- A chord takes both of its buttons or neither: if a higher context holds
  either one, the chord does not fire and claims nothing.
- A context that gets a still-held button back resumes it with a new press.
- An action that stops because another context took its control reports
  `cancelled`, not `released`, so a charged strike does not fire by accident.
- Analog axes are not latched: they follow the current context at once.

## Determinism

Curves use only add, multiply, divide and square root. `zin_digest` hashes the
tracker field by field, so equal input streams give equal digests.

## Use

Each frame: fill `zin_raw`, call `zin_map_evaluate`, then
`zin_tracker_update` with a non-decreasing time in microseconds.
See `app/main.c`.
