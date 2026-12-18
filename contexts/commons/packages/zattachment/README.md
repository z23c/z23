# zattachment

`zattachment` is a fixed-capacity C23 attachment graph for entities and their
named sockets. It supports hands, holsters, seats, cargo mounts, furniture
surfaces, and application-defined socket kinds. Hosts, sockets, and binding
slots are supplied by the caller; the registry never allocates or frees
storage.

A pose contains a binary64 position, a unit quaternion in `w,x,y,z` order, and
a positive uniform scale. Socket-local and attachment-local poses compose as
`parent * socket * attachment`. World evaluation walks up to eight attachment
edges, normalizes composed quaternions, and rejects non-finite arithmetic.
Roots are moved with `zatt_host_set_pose`; attached hosts derive their world
poses from their bindings.

Initialize `zatt_registry` with three arrays. Add categorized hosts with
`zatt_host_add`, then add sockets with `zatt_socket_add`. A socket specifies its
allowed category mask, mass limit, and whether occupancy is exclusive. The
mass check includes the incoming host and all its descendants.
`zatt_subtree_mass` instead reports only descendants of the queried host,
excluding that host's own body mass.

`zatt_attach` returns a generation-checked `zatt_binding`. Attachment rejects
an already attached item, self-attachment, direct and transitive cycles,
incompatible categories, excess mass, occupied exclusive sockets, excessive
depth, and full storage. Non-exclusive sockets accept multiple bindings, but
each item still has only one incoming binding.

`zatt_transfer` changes the destination socket and local offset in one
fail-closed operation. Every destination and depth check finishes before any
field changes, so rejection preserves the original binding exactly.
`zatt_detach` evaluates and returns the world pose, installs it as the detached
host's root pose, and advances the slot generation. Reusing the slot never
revives an older handle.

`zatt_sync_scene` maps `nodes[host_id]` to caller-created `zscene` nodes. It
mirrors the attachment hierarchy and writes the corresponding local poses in
one scene transaction. Three undo entries per host must remain available.
Invalid inputs are rejected before the transaction; operational failures roll
back the scene edits.

All public operations validate required pointers and leave output arguments
unchanged on failure. The package qualification covers analytical transform
composition, attached mass, scene synchronization, transfer rollback, cycles,
depth limits, detach continuity, stale-handle slot reuse, invalid inputs, and
capacity exhaustion. It also pins an FNV-1a 64-bit digest over quantized
scenario results.

Licensed under Apache-2.0.
