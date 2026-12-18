# zlogic

Simulate four-state circuits in integer picoseconds. The package uses ISO C23
and caller storage. Compile from this directory with either GCC or Clang.

```sh
cc -std=c23 -Iinclude src/zlogic.c tests/test_zlogic.c -o test_zlogic
./test_zlogic
cc -std=c23 -Iinclude src/zlogic.c app/main.c -o counter
./counter
```

## Circuit and timing

Pass distinct arrays and a result object to `zlg_run`. Net IDs start at zero.
Use 1–128 nets, up to 128 gates, and an in-range ID (such as zero) for unused
pins. Each run begins with all nets at X. Supply dated assignments as inputs,
including initial values and clock edges. A net holds its last assignment.
There is no electrical resolution of multiple drivers.

The simulator queues all inputs in array order. A binary min-heap orders
assignments by time and then insertion sequence. A transition visits its
fanout in gate declaration order. Each evaluation schedules a transport
update at least 1 ps later, preserving narrow pulses. A repeated assignment
consumes one event but creates no trace entry or further work. The trace
contains each change, including multiple transitions at one timestamp.

- AND and OR use controlling zero and one respectively. Z reads as X.
- MUX2 selects a for zero and b for one. An unknown selector preserves
  equal data inputs. BUF_TRI drives Z when disabled and X for unknown enable.
- DFF samples a on a strict 0 to 1 edge of b. Active-high c clears the
  output asynchronously with the same delay. An unknown reset at an edge
  or a transition to unknown reset schedules X.

Size the queue for simultaneous pending assignments and the trace for total
transitions. Both capacities are positive. The event budget counts popped
assignments and bounds feedback. On error the result and all queue and trace
entries written by that run are zeroed. Unused slots retain their prior data.

The test program checks gate tables, ripple timing and sums, transport order,
bounds and feedback. The demo verifies a synchronous four-bit counter through
wraparound and a separate asynchronous reset. It hashes each trace entry
as eight little-endian time bytes, two little-endian net bytes and one value
byte using FNV-1a-64, independent of structure padding.
