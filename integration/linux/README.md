# امتداد — Linux integration pilot (RC.1)

**Scope:** Linux only; experimental. No production MIME registry, no automatic install, no global changes, no filename modification during rendering. Based on IMTIDAD-0001 RC.1 at d551ba415304ff75bbabc0deae06a88f5bd4eae3979cc0bf75832f0e2dd79144. This is not an upstream merge or a final certification.

## Nautilus (first target)
`nautilus/imtidad_column.py` implements the documented Nautilus ColumnProvider and InfoProvider. The opt-in column «امتداد | Imtidad» uses UAX #9 isolates only in presentation. It shows the final suffix; original control characters are visibly escaped. The original Name column, file URI, opening and rename remain native. This does **not** replace the built-in Name renderer (that requires an upstream Nautilus change). Keep the column wide enough for the entire name; GUI ellipsis remains an upstream concern. No MIME association is installed by this extension.

`fixtures/mime-pilot.xml` is one synthetic .نص test fixture from the public spec proposal, for a disposable profile ONLY. It does not constitute a signed registry and must not be installed in a user's real profile. `?*.نص` uses one required leading character and the exact final suffix. On Debian 13, shared-mime-info 2.4 / GLib 2.84.4, `*.نص` produced a cache entry but `Gio.content_type_guess` returned `application/octet-stream`. `?*.نص` returned `text/plain` for three pilot names and retained controls for six others. Root cause not proven; preserve minimal reproduction for GLib/shared-mime-info upstream discussion. Generic glob matching cannot enforce all §4 constraints or prove contents. Do not use it as a production classifier or security decision.

## Execution
Run tests in a fresh checkout (Linux):
```
python3 tests/test_display.py
/usr/bin/python3 tests/pango_visual.py evidence
/usr/bin/python3 tests/mime_storage.py evidence
python3 tests/terminal_storage.py evidence
```
The actual GUI drill is separate: in a disposable Linux desktop with Nautilus 4.x Python extension loader, Mousepad, Xvfb, Openbox, xdotool, xclip, AT-SPI and a session bus:
```
mkdir -p evidence
bash tests/gui-session.sh evidence
```
The drill asserts the provider column is visible via accessibility, double-click opens the exact fixture in Mousepad, and F2 rename preserves Arabic suffix and original contents. It saves screenshots; do not count a screenshot as reviewed unless examined. A failed/unavailable GUI is an explicit failure, not a pass inferred from logical tests.

## Other targets
- VS Code: unpublished Linux-only `vscode/` companion TreeDataProvider. It opens the real URI, escapes controls in its custom view, and provides manual refresh. The stock Explorer is unchanged; GUI, clipboard and native rename still need measurement.
- Terminal: `terminal/imtidad-list.py` is a read-only companion, not a patch to ls/eza/fzf. TTY emits presentation string; non-TTY emits ASCII JSON of raw basenames. Actual emulator visual ordering still requires proof.
- Thunar: propose separating display text and GFile basename in list/icon cell renderers; test native open/rename/clipboard. No patch or upstream PR yet.
- Dolphin: propose a Qt/KIO display-only formatter; native URLs and raw basename for operations; test both layout directions. No patch or upstream PR yet.
- Mousepad: verify editor title, exact file contents and Save As preservation of raw suffix; this is a real GUI test requirement, not an API claim.

## References
- https://gnome.pages.gitlab.gnome.org/nautilus-python/class-nautilus-python-column-provider.html
- https://gnome.pages.gitlab.gnome.org/nautilus-python/class-nautilus-python-info-provider.html
- https://specifications.freedesktop.org/shared-mime-info/latest/
- https://code.visualstudio.com/api/extension-guides/tree-view

## GUI attempt 1
The first free Ubuntu 24.04 run (51102409697) installed Nautilus 46.4 and Mousepad 0.6.1 but failed at accessibility lookup of the display-only column, with no open/rename measured. The retry initializes the disposable profile before D-Bus and logs provider events and the synthetic accessibility tree.

## GUI attempt 2
Run 51103120225 reached real Nautilus and logged `column provider requested` and `display attribute set`; AT-SPI could not locate the app. GTK4 documents `GTK_A11Y=atspi`; the third try explicitly sets that backend and captures synthetic-session screenshots for review. No GUI open or rename was counted in attempts 1–2.

## GUI attempt 3
Run 51103781733 proved the actual Nautilus 46.4 column and exact isolated text through AT-SPI and a captured screenshot reviewed visually. It did not open Mousepad; the initial locator returned the table row rather than the native name cell. The next harness selects the actual label/cell and records click coordinates; no open/rename result is assumed.
