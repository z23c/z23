# zperception

ISO C23 perception for caller-owned scenes and memory. Link src/zperception.c
with the include directory and the standard math library (-lm). Build
app/main.c for a checked FNV-1a-64 example or tests/test_zperception.c for
the assertion suite. No heap, global state or clock is required.

Use finite right-handed coordinates in meters with +Z up. Set a nonzero
forward vector, horizontal half-angle in [0, π] and vertical half-angle in
[0, π/2] radians. Local yaw and elevation use zero roll, with +Y lateral
when facing vertically. Range and angle limits include their boundaries.
A solid closed box blocks if the slab intervals share any parameter strictly
between zero and one, including a tangent or a stationary point inside it.
Each solid box counts once. Sound loses 20 log10(distance / ref_m) dB
beyond the positive reference distance and wall_loss_db per hit. Sight
range and cone do not limit hearing.

Pass valid spans with separate output storage. Null input arrays require
zero length. Initialize the whole observer even for sound alone. Invalid
inputs return false or zero, clear query results and leave persistent state
unchanged. Semantic queries accept any overlapping tag and require every
requested sense (zero disables sensing). Results within the inclusive
radius sort by distance, then entity ID, keeping the nearest that fit.

Zero-initialize a zper_memory and retain it between frames. Recording
refreshes the entity at the newest end. At 32 distinct entities a new ID
replaces the least recently recorded one. Tick once per elapsed interval
in seconds. Confidence scales by exp2(-dt / half_life_s), exactly one half
per half-life. Tick removes entries strictly below min_conf, preserves
survivor order and leaves their observation timestamps unchanged.
