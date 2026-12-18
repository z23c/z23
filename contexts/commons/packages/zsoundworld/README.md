# zsoundworld

Caller-owned world acoustics. Rooms and doorways form a portal graph. Each
emitter is heard through the shortest open-portal path, or through the wall
when a doorway is shut. Distance, aperture diffraction and four-band wall loss
shape the dry signal. A pair of wet networks crossfades as the listener changes
rooms. Footsteps, a harmonic engine, rain and a voice share one interleaved
stereo buffer.

`zsw_world` is a large value. Keep it in static or caller-provided storage and
do not move it after `zsw_init`. No function allocates.

Listener `forward` and `up` are unit vectors and perpendicular. `forward` (1, 0, 0)
with `up` (0, 0, 1) looks along +X. Rendered samples are finite and inside
(-1, 1). `zsw_digest` is FNV-1a-64 over the little-endian sample bits.

Run the package capsule check for `zsoundworld` from the repository root.

Apache-2.0. See [LICENSE](LICENSE).
