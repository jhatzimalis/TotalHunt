# TotalHunt dev tools

Dev-only checks for the app. No Node, no installs: headless Edge only. Chromium only; check Firefox and Safari by hand.

Both pages run from disk only, because they change the app's localStorage. Every run gets a fresh profile in the temp folder. Run the commands in Git Bash, from the repo folder. Start with these variables:

```
EDGE="C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"; ROOT="$(cygpath -m "$PWD")"; TMPDIR_W="$(cygpath -m "$TEMP")"
```

## Selftest

Runs the tests in four parts at the same time:

```
for i in 1 2 3 4; do "$EDGE" --headless=new --disable-gpu --no-first-run --disable-popup-blocking --allow-file-access-from-files --user-data-dir="$TMPDIR_W/th-run-$RANDOM-$i" --virtual-time-budget=30000 --dump-dom "file:///$ROOT/tools/selftest.html?part=$i/4" 2>/dev/null | sed '/<iframe id="app"/,$d' | sed -n '/<pre id="out">/,$p' & done; wait
```

Each part prints `RESULT: PASS n / FAIL m`, then one line per failure. All four must appear. `DID NOT FINISH` means the time budget is too low, or a test waits for something headless Edge never does. Without `?part=`, one run does all tests.

`fixtures/queries.txt` holds every query with fixed sample values, so a change to any query shows in a diff. The snapshot test fails until the file is written again. After an intended change, run this, then read the diff:

```
"$EDGE" --headless=new --disable-gpu --no-first-run --allow-file-access-from-files --user-data-dir="$TMPDIR_W/th-snap-$RANDOM" --virtual-time-budget=30000 --dump-dom "file:///$ROOT/tools/selftest.html?snapshot=1" 2>/dev/null | sed '/<iframe id="app"/,$d' | sed -n '/<pre id="out">/,$p' | sed 's/<pre id="out">//; /<\/pre>/,$d; s/&lt;/</g; s/&gt;/>/g; s/&amp;/\&/g' > tools/fixtures/queries.txt
```

The handoff tests open a second window, so the command needs `--disable-popup-blocking`.

## Handoff by hand

Open `tools/sender.html` from disk in a normal browser, choose a packet, and click **Open TotalHunt**. It plays the sending app: it waits for `ready` and posts the packet once.

The escaping tests read every literal back the way the vendor docs describe it. They don't run a query in a SIEM.

One test compares the `SHARED` blocks with `../TotalOSINT/`. It passes without checking when that folder isn't there.

## Screenshots

```
"$EDGE" --headless=new --disable-gpu --no-first-run --allow-file-access-from-files --user-data-dir="$TMPDIR_W/th-shot-$RANDOM" --window-size=600,900 --virtual-time-budget=4000 --screenshot="$ROOT/tools/baseline/<name>.png" "file:///$ROOT/tools/shot.html?w=390&theme=dark&state=busy"
```

- `w`: app width. `--window-size` must be at least as wide, and at least 600 (Edge's minimum).
- `h`: app height, 900 by default.
- `theme`: `dark` or `light`. `accent`: an accent color, such as `teal`.
- `platform`: `sentinel`, `defender`, `cortex`, or `splunk`. `recipe`: a recipe ID.
- `state=busy`: sample values, a left-out value, and an option on. `state=edited`: the same with a hand-edited query.
- `state=settings`: the Settings window with one custom recipe. `state=warning`: the Reset Site window. `state=packet`: a received handoff. `state=guide`: the quick guide. `state=nomatch`: a search with no match.
- `to`: a CSS selector to scroll to.
- `scroll=1`: scrolls the one-column layout to the end. `focus`: a CSS selector, to show its focus ring.

`baseline/` is git-ignored.

## Keyboard and screen reader

`keyboard-checklist.md` is a manual walkthrough. It marks which items the selftest covers.
