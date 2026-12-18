# zrestirgi

Spatiotemporal reservoir resampling for scalar indirect light. All storage
belongs to the caller. Start a reservoir with `{0}` and use the returned
records unchanged. Supply unit normals and independent uniform draws in
`[0,1)`, one per update or pair. Use distinct input and output records.
Failure leaves the output unchanged.

## Streaming

Call `zgi_update` with a sample, a nonnegative target and a positive proposal
density in the same measure. Each candidate adds target / density to w_sum
and increments M, including zero weights. Estimate the integral of f with
`f(y) * W`, where W = w_sum / (M p_hat(y)). Return zero for an all-zero
stream. The proposal must cover the target and the target must cover f.

## Reuse

For each source q and destination r, supply the target at r evaluated on
the source sample as `here`, and the target at q on the canonical sample
as `there`. Include visibility in both. Set the cross target to zero on
missing support. Both Jacobians map q to r. Evaluate `J_source` on the
source sample and `J_base` on the canonical sample using `zgi_shift`.
Use one for an identity map or an unused factor at zero cross target.

With S total neighbor count, each pair receives fraction M_i / S.
Its balance weights are proportional to (M_base / S) p_r J and p_q
in source solid angle. They sum to one pointwise, leaving full canonical
coverage wherever p_q vanishes. The source contribution includes J.
Unbiased reuse requires consistent support, exact change of measure and
sample-independent pair selection. The shift rejects zero distance and
absolute cosines at or below 1e-10. Clipping to [1/limit, limit] can bias
the result. Use a sufficiently wide interval for exact reuse.

Temporal reuse limits the history count before balancing and preserves its
contribution weight. Output count is current count plus capped history.
On excessive absolute depth difference or insufficient normal agreement,
the call returns false and the caller can retain the current reservoir.

The hemisphere test integrates mu (1 + 2 mu) over solid angle for cosine
mu, giving 7 pi / 3. It compares four fresh draws with reuse of seven
independent neighbors of equal size.
