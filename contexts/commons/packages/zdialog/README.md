# zdialog

A C23 dialogue engine with caller-owned tables and sessions. Node and choice IDs
range from 1 to 64. Bit zero represents ID 1. Choice slices use zero-based
indices. Variables 0 through 31 hold signed counters or flags.

Start a session with `zdlg_session_start`, list choices in table order with
`zdlg_list_available`, and pass one ID to `zdlg_choose`. A zero destination
finishes the conversation. An active node with no available choices is a dead
end. The breadth-first audit follows all edges regardless of guards and lists
unreachable IDs in ascending order.

Supply separate output storage with room for the declared capacity. A null
array with zero capacity accepts an empty result. Errors clear supplied
outputs, including the declared array span. A rejected choice preserves the
session. A rejected start clears it.

Replay the same choice IDs from the same initial state and graph. FNV-1a-64
covers the current ID (4 bytes), finished flag (1), 32 counters (8 each),
visited and used masks (8 each), and steps (4), least significant byte first.
The digest describes state, so different paths can converge to the same digest.

```sh
cc -std=c23 -Iinclude src/zdialog.c tests/test_zdialog.c -o test_zdialog
./test_zdialog
cc -std=c23 -Iinclude src/zdialog.c app/main.c -o demo
./demo
```

Licensed under Apache-2.0.
