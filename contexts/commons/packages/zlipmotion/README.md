# zlipmotion

Speech-timed mouth animation in ISO C23. Supply a phoneme timeline for
authored dialogue, or use mono PCM frames to animate speech as it arrives.
All input arrays, output poses, and live state belong to the caller.

## Timed dialogue

Convert phoneme tokens such as `M`, `AA1`, and `UW1` with
`zlm_viseme_for_token`. Supply each resulting viseme with a start time,
duration in seconds, and stress in `[0, 1]` in a `zlm_cue`. Order cues
by nondecreasing start time. Overlaps and pre-roll are supported.
A zero-length cue contributes nothing. The fifteen visemes are
`SIL PP FF TH DD KK CH SS NN RR AA E IH OH OU`.

Call `zlm_sample` at the desired absolute time. Use zero for audio energy
when only cue stress is available. Most visemes use a Gaussian dominance
curve centered on the cue midpoint, with a smooth taper to zero.
Bilabial closure has full dominance across the middle half of the cue
and takes priority over concurrent cues. Smooth ramps approach and leave
that plateau. The default support extends 90 ms before onset and 55 ms
after the cue ends.
Jaw opening follows the stress and vowel timing, and the jaw plus closure
weights sum to at most one. Silence is the remainder of the viseme
weights and has zero motion.

## Live speech

`zlm_analyze_pcm` measures RMS, AC RMS, and the fraction of sample
intervals with a zero crossing. Pass normalized mono samples in
`[-1, 1]` and a positive sample rate. Start with a zeroed `zlm_live`
and call `zlm_step_pcm` with the elapsed frame time in seconds.
The live mode blends generic vowel and fricative motion based on AC
energy and zero crossings. It uses a time-based, critically damped
response so a held input produces the same motion at different update
rates.

Both modes return six articulator channels and facial action weights.
An invalid call leaves caller state and outputs unchanged.
