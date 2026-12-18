# zbitset

Use a bitset to intersect component masks, collision layers or AI filters.
Use a sparse set to iterate the matching entity IDs in a compact array.
The library uses C23, including `<stdbit.h>`, and caller-owned storage.

## Storage and errors

Pass a descriptor and separate, writable arrays of the declared element
types. Keep them alive and leave their contents under library control.
Output pointers designate separate objects. An unsuccessful initializer
zeros the supplied descriptor and leaves storage untouched. Other rejected
operations leave the set unchanged. Queries zero each supplied output on
error. Check the boolean status before consuming results.

## Bitsets

Supply a positive bit capacity and at least its ceiling divided by 64 in
words. Initialization clears every supplied word, including spare words.
Bit zero is the low bit of word zero. Padding stays zero.

Ranges cover `[start, start + len)`. Empty ranges can start at capacity.
Single-bit operations take constant time. Range operations visit each
affected word once. Count uses population counts. The inclusive next-set
scan skips empty words and locates the first hit with a trailing-zero count.
Start at zero and resume at the previous hit plus one. At capacity or when
no hit remains, the scan succeeds with both outputs zero. A larger starting
index is an error.

AND, OR, XOR and ANDNOT (`a & ~b`) operate one word at a time on equal
bit capacities. Word capacities can differ. Either input can also be the
destination. Partial overlaps are unsupported.

## Sparse sets

Supply two disjoint arrays of the same positive capacity. IDs range from
zero through capacity minus one. Initialization clears both arrays.
Membership, insertion and removal take constant time. Duplicate insertion
and absent removal report false. Removal moves the last ID into the hole,
so iteration order can change. For every live index `i < count`,
`sparse[dense[i]] == i`. Check membership before using an ID's index.

## Run from this directory

```sh
cc -std=c23 -Iinclude src/zbitset.c tests/test_zbitset.c -o test_zbitset
./test_zbitset
cc -std=c23 -Iinclude src/zbitset.c app/main.c -o demo
./demo
```

Keep assertions enabled for tests. The FNV-1a-64 digest of scan and dense
iteration results is `8d49788cde7ba8dc`. Each value contributes eight bytes
in least-significant-first order. The demo intersects two entity masks and
removes ID 64, leaving IDs 63, 129 and 65 in dense order.

Apache-2.0. See LICENSE.
