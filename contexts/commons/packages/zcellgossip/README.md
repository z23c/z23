# zcellgossip

A fixed-storage ISO C23 router for spatial publish/subscribe. Each instance
owns 27 topic slots, 256 peer slots, a 256-ID delivery ring and a separate
256-entry fetch ring. The caller supplies storage, authenticated peer
identities, scores, payload validation, transport and timeouts. Membership
and mesh are fixed 256-bit bitsets (`zcg_mask`, `ZCG_WORDS` 64-bit words), so
nothing is allocated. Slot `ZCG_PEERS` and above are refused.

## Integration

Include `<zcellgossip/zcellgossip.h>` and link `src/zcellgossip.c`.
See `app/main.c` for a runnable callback and routing example.

1. Call `zcg_init(&router, false, 128, emit, context)` for planar cells or
   use `true` for volumes. Serialize calls per router. Copy or dispatch
   directives synchronously without reentering the router.
2. Call `zcg_set_neighborhood(&router, x, y, z, 1)` on movement. Radius one
   selects a 3×3 square at fixed z or a 3×3×3 cube. Zero selects only the
   center. Other radii and coordinate overflow fail without side effects.
   Send local subscription changes to connected peers. Leaving a cell
   removes its mesh and outstanding requests. Overlapping cells keep state.
3. Assign stable slots 0–255. Set scores and diversity groups with
   `zcg_set_peer`. Feed remote subscriptions into `zcg_subscribe` and remote
   grafts into `zcg_graft`. Clear subscriptions before reusing a slot.
   Negative scores immediately evict a peer from every mesh and exclude
   it from routing. A group is a caller-defined failure domain.
4. Run `zcg_maintain_mesh` after membership changes and on a timer. Remote
   grafts may temporarily exceed eight. Outside the inclusive 4–8 band,
   rebuild toward six from eligible subscribers, taking distinct groups
   first, then higher scores and lower slot numbers. Sparse cells use all
   available peers. In-band meshes remain stable.
5. Supply globally unique 64-bit IDs across cells. Keep payloads accessible
   by ID. Call `zcg_publish` for local data and `zcg_receive` for verified
   inbound data. A true return accepts the message even with no targets.
   Zero TTL is rejected. One allows local delivery only. Each forwarding
   step subtracts one and skips the sender. Duplicate hits do not refresh
   the delivery ring.
6. For sizes up to and including the threshold, send the payload on
   `ZCG_PUSH` to mesh peers. Larger items emit only `ZCG_IHAVE` metadata
   to eligible non-mesh subscribers. With no such peers there is no lazy
   fanout. Use `zcg_ihave` on receipt to schedule one `ZCG_IWANT` per
   outstanding ID. Return the requested payload with the advertised TTL.
   Control exchanges consume no extra data hop. Cancel failed or expired
   requests with `zcg_cancel` to permit retry. New requests overwrite the
   oldest ring slot after 256 insertions. Validate bytes and ID before
   accepting data. Rate limits and retransmission belong to the caller.

## Local checks

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/zcellgossip.c tests/test_zcellgossip.c -o test
./test
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/zcellgossip.c app/main.c -o demo
./demo
```
