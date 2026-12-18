# Pip companion forecaster

Chapter 16.4 gives Pip a forecasting and advice loop, a virtual-credit policy,
and a right-shoulder hover pose. The package uses ISO C23 and the pinned
`zcontract` library. The caller owns all storage and applies any market action.

Initialize `struct zpip_agent` with `{.calibration_temp = 1.0}` and
`struct zpip_body` with `{0}`. Supply disjoint storage to every call. Errors
preserve the bytes of the inputs, outputs, and persistent state. Callers
serialize access to their own state.

- `zpip_estimate_prob` combines a contract-specific prior and weighted
  log-odds evidence. Higher survival and test pass rates raise the forecast.
  Churn, fixups, stale claims, complexity above 15, and open bugs lower it.
  Temperature scales the result before clipping the YES probability to
  0.02–0.98. IDs are opaque caller labels.
- `zpip_decide_trade` compares the forecast with the current LMSR YES price.
  The denominator is one minus the price of the side being bought. Pip uses
  one quarter of the resulting Kelly fraction and caps the stake at the
  caller's credit fraction and one quarter of LMSR liquidity. A zero edge,
  an edge below the threshold, or an unaffordable positive stake produces HOLD.
  Confidence is twice the forecast's distance from 0.5.
- `zpip_record_settlement` takes the original YES forecast, the binary outcome,
  and realized net credits. It updates running Brier score, log loss, hit rate,
  and cumulative PnL. A small mixed-loss gradient nudges temperature within
  0.5–2.5. A forecast of exactly 0.5 counts as a YES prediction for hit rate.
- `zpip_rank_alerts` takes parallel telemetry and observation arrays. It
  returns up to the output capacity in descending order of
  `abs(edge) * (1.25 - estimate) + 0.25 * stale_claim_ratio`, omitting zero
  scores. Equal values use ascending subject ID, with input order preserved
  for equal IDs and values. The top alert sets the mood and beacon RGB. The
  caller can copy that mood into the body. An empty result is curious.
- `zpip_step_kinematics` uses metres, seconds and right-handed radians with
  +Y up and -Z forward. It rotates the local offset (0.85, 1.55, 0.45) about
  +Y, then integrates a critically damped spring toward the shoulder and
  its vertical bob. Frame intervals in (0, 10] are split into steps of at
  most 1/60 s. Positions and velocities are limited to `DBL_MAX / 1024`
  per component to leave headroom for integration. The visor looks toward
  the player during an alert and follows the player's heading otherwise.
  Blink and beacon pulse are repeating cycle fractions in [0, 1).
- `zpip_state_digest` hashes calibration, pose and decision fields with
  64-bit FNV-1a. Integers use eight little-endian bytes. Floating-point
  fields use a signed 53-bit significand and a signed binary exponent,
  each in its own eight-byte word. Signed zeros share an encoding. The
  digest represents the supplied numeric state, so state produced by math
  libraries with different rounding can yield different digests.

Run `./build/bin/z23-capsule check zpipagent --root=.` from the checkout root.
The demo and tests pin the same digest, `c88286e5858e0355`, for a snapshot
with exactly representable values.
