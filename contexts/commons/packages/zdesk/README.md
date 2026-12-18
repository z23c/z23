# zdesk · Creator SDK qualification app 3

This native C23 workspace exercises desktop editing without a display server.
The executable seeds a document board and a publishing board, clicks a card,
drags it into Done, checks undo and redo against content digests, then prints
the resulting workspace as JSON. A desktop host can paint the same rectangles
and pass pointer coordinates and keyboard actions to the same driver. This
package supplies the model and headless UI, with no window system dependency.

## Run from the package directory

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude src/zdesk.c app/main.c -o zdesk
./zdesk
cc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude src/zdesk.c tests/test_zdesk.c -o test_zdesk
./test_zdesk
```

The test reports CPU time for 1,000 layouts of 256 cards, checking a different
card center each pass. It also packs all cards into a single column at the
minimum viewport size.

## Host contract

- Zero-initialize caller-owned workspace, history and player objects. Use
  static storage for large objects. Allow about 104 KiB of temporary stack for
  snapshot encoding, loading or transaction validation. Supply distinct input
  and output buffers and valid object pointers.
- IDs 1 through 256 identify stable document slots. Boards 0 and 1 each have
  columns 0 through 2 (To do, Doing, Done). Display order follows ID. Priority
  is a byte. Title, body, comma-separated tags and assignee are UTF-8 strings
  with byte capacities 64, 256, 48 and 32 including the terminator. Zero all
  unused bytes. A title is required.
- Each successful zdesk_apply batch is one undo step. Create supplies a card,
  move supplies board and column, edit replaces document fields while retaining
  position, and delete takes only an ID. The 512-command history rejects
  overflow. A new successful batch discards the redo branch. Start a fresh
  history after replacing the workspace through load or merge.
- zdesk_solve lays out up to 256 children per line. It reserves padding,
  gaps and minima, divides remaining pixels by grow weight in child order
  and redistributes overflow at maxima. Impossible constraints return false.
  zdesk_layout needs at least 128 by 544 pixels. Rectangles exclude right
  and bottom edges. Hit IDs are 0 outside, card IDs inside cards, 400 plus
  board times three plus column for lanes, 300 plus board for boards, and
  500 for the root. Call layout before play. Click selects and drag drops
  the selection into a lane, including when another card is under the pointer.
- zdesk_inspect_json returns bytes excluding the terminator or zero on error.
  It quotes the decimal digest to preserve all 64 bits in JSON clients.

## Snapshot and collaboration

zdesk_save returns the encoded length or zero. Supply ZDESK_BYTES for the
largest frame. All integers use little endian. The header contains ASCII
ZDSK, a 16-bit version and a 16-bit card count. Each occupied slot in ascending
order contributes its 16-bit ID, board, column and priority bytes followed
by the fixed-width title, body, tags and (v2 only) assignee. The last eight
bytes hold FNV-1a-64 over all preceding bytes. Use the v2 checksum as the
content address. This detects accidental damage and provides no authentication.
Writing v1 drops assignees. Loading v1 sets them to empty strings. Failed
loads preserve the destination.

Merge compares each slot to a shared base. Position is one field. Independent
document fields merge separately. Divergent changes retain the local value
and append the card ID and field to the conflict list. Concurrent distinct
creations at one ID and delete versus edit report an existence conflict.
Keep the input versions for resolution and inspect the conflict count before
accepting the result.
