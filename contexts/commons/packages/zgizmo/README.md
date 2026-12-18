# zgizmo

Caller-owned 3D viewport selection and manipulation for a right-handed, Y-up
world measured in metres. Supply a perspective view-projection matrix, an eye
position and a vertical field of view. Cursor coordinates are normalized
device coordinates with Y up and a visible depth range of −1 to 1.

Initialize a session with a world and an array of selection entries. Click
selects the nearest oriented target bounds, toggle adds or removes the hit,
and box selection intersects target bounds with the finite selection frustum.
Targets pair an edit-world handle with local bounds and, optionally, a scene
node handle. When using scene bounds, propagate the scene's transforms before
picking. Keep the scene synchronized with committed edits in the consumer.

Use the draw descriptors for the viewport overlay. Hover reports the handle
under the cursor. Begin picks again and captures the frame and world state.
Updates expose local transform previews for rendering through
`zgizmo_preview`. Commit records changed transforms in one history entry.
An unchanged drag returns `ZWE_EMPTY` and creates no history entry. Cancel
discards the preview. A world change during a drag invalidates further updates
and commit.

The active object's world orientation defines the local frame. All selected
objects move around the same pivot. Translation aligns the pivot to the grid
on the dragged frame axes, rotation snaps in radians, and scale snaps in
increments relative to a factor of one. Scale stays above the positive
minimum. Non-uniform scaling preserves orientation and uses the lengths of
the stretched object axes for the new scale components. The TRS hierarchy
stores component-wise scale and has no shear component.

The demo runs the translate, rotate, cancel and scale scenarios against a
three-object scene. The test also checks selection, input rejection and
history, and pins a digest of the quantized scenario results.
