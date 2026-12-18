# zreverb

An eight-line wet stereo reverb for mono streams. Keep a separate caller-owned
`zreverb` per stream, preferably in static storage. Initialization clears the tail.
Use rates from 8000 through 192000 Hz. Set DC and Nyquist decay times in seconds
from 0.01 through 3600 or positive infinity, with Nyquist no longer than DC.
Two infinite times sustain the network. Stop feeding it after excitation.

`zreverb_process` takes disjoint input, output and state regions. Supply two
output doubles per input frame, left then right. It rejects invalid blocks
before advancing the stream. Use normalized audio with headroom. The absolute
input limit is 1e100. Mix the dry path separately.

Three Schroeder all-pass stages feed prime delays near 6 to 15 ms.
Each return passes through a Walsh-Hadamard or Householder transform and
a one-pole filter. For each delay L the endpoint gains are
`g = 10^(-3 L / (rate T60))`. The pole is `(gDC - gNy)/(gDC + gNy)`
and the numerator is `gDC (1 - pole)`. Two orthogonal projections observe
the delay outputs without removing energy. Early gain from zero to one
adds independent velvet-noise patterns with one signed tap per time cell.

The sample primitives require initialized state, finite normalized samples
and separate writable stereo storage. Call `zreverb_diffuse` followed by
`zreverb_late` for the diffuse tail alone. The impulse test measures the
remaining stereo energy after half a second relative to the full response.
Link with the math library.
