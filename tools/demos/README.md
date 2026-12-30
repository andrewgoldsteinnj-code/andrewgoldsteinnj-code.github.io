# Hosted demos: the tool behind `demos/tabletop/`, `demos/spending-limits/`, `demos/tool-pin-check/`, `demos/tripwire-tester/`, `demos/confused-deputy-lab/`, `demos/appsec-gate-explorer/`, `demos/priority-score/` and `demos/hidden-content-scanner/`

Eight demos on this site are built and tested in other repos. The copies under `demos/` come from those repos at a recorded commit. Nobody edits them by hand, and a test fails if a copy drifts from its record.

| Demo | Copied from |
|---|---|
| `demos/tabletop/` | the `demo/` folder of ai-incident-tabletop: a solo version of scenarios 4 and 6 |
| `demos/spending-limits/` | the `playground/` folder of agent-policy-proxy: the proxy's purchase limits, compiled from Go to WebAssembly |
| `demos/tool-pin-check/` | the `web/` folder of agent-mcp-hardened: the tool pin check on three sample tools, as a JavaScript copy tested against the Python |
| `demos/tripwire-tester/` | the `web/` folder of agent-honeypot: call a decoy tool, hide the token it returns in a log in eight ways and run the tripwire checker, as a JavaScript copy tested against the Python |
| `demos/confused-deputy-lab/` | the `web/` folder of aws-confused-deputy-lab: take out one of six controls from the fixed setup and see which of five attacks gets through, as a JavaScript copy of the lab tested against the Python |
| `demos/appsec-gate-explorer/` | the `web/` folder of appsec-pipeline: pick a situation or edit a sample scanner report and see what the three gates print and which of the five jobs fail, as a JavaScript copy of the gates tested against the Python |
| `demos/priority-score/` | the `web/` folder of ai-for-x-backbone: pick one of 12 made-up industries and see how its priority score is worked out from four numbers, as a JavaScript copy of the scoring rule tested against the Python |
| `demos/hidden-content-scanner/` | the `site/` folder of hidden-content-scanner: open a file or pick one of nine fictional samples and see the hidden text its nine rules find, with the project's Rust scanner compiled to WebAssembly. The WebAssembly file is a build output (see below) |

## Files

| File | What it is |
|---|---|
| `sources.json` | For each demo: the source repo, folder and commit, files left out, a `reviewed` flag, and a SHA-256 for every file as it is in the source and as it is on this site. A demo with a build output also has a `built` entry: the commit, the command, the toolchain and the size. Written by `sync.py`, never by hand. |
| `sync.py` | `check` compares the copies with the record. `sync` recopies them. `built` records a build output. Standard library only. It reads git objects and writes bytes. It never runs, imports or builds what it copies. |
| `test_demos.py` | Tests. They need no network and no checkout of the other repos. |

## Commands

Run these from the site root.

```
python3 tools/demos/sync.py check
python3 tools/demos/sync.py sync --repos-dir DIR [--ref origin/main]
python3 tools/demos/sync.py built NAME FILE --toolchain "$(rustc --version)"
python3 -m unittest discover -s tools/demos -v
```

`--repos-dir DIR` is a folder holding a clone of each source repo, named by repo (`DIR/agent-policy-proxy`). Without `--ref`, `sync` recopies at the recorded commit. With it, `sync` moves every demo to that ref and rewrites `sources.json`. Then run the tests and commit `demos/` and `sources.json` together. `built` is for a file the source repo does not commit, and it is described under The WebAssembly file below.

## What differs from the source

Every file is byte for byte the source file except these:

- The tabletop, spending limits and scanner `index.html` files get a back link to the project page and a page description for link previews. The pin check, tripwire tester, confused-deputy lab, gate explorer and priority score pages already have a description, so their `index.html` files get only the back link.
- `demos/spending-limits/index.html` also loads `site.css`, which the site adds. On a phone it shows each attempt as a small block instead of a table row. The proxy's own phone fix (agent-policy-proxy PR 10) keeps the page from scrolling sideways by letting the table scroll inside its box, but at 390px the Result column starts off screen (it begins at 376px and the box ends at 370px), and nothing on the page says to swipe. In blocks, the outcome and the amount are in view at once. `site.css` loads after `playground.css` and undoes its `white-space:nowrap` on cells. `playground.css` itself is untouched.
- `options.json` is left out of the tabletop copy. It is input for the source repo's data script and the page never loads it.
- `README.md` and `parity-check.js` are left out of the pin check copy and the tripwire tester copy. The second one is run by a test in the source repo with node, and the page never loads either.
- `README.md`, `controls.json`, `explain-check.js` and `parity-check.js` are left out of the confused-deputy lab copy. The two checks are run by tests in the source repo with node, `controls.json` is the hand-written source of `data.js`, and the page loads none of the four.
- `README.md`, `parity-check.js`, `samples.json` and the `samples/` folder are left out of the gate explorer copy. The check is run by tests in the source repo with node, and `samples.json` and `samples/` are the hand-written source of `samples.js`, which is the only one of them the page loads.
- `README.md` and `parity-check.js` are left out of the priority score copy. The check is run by tests in the source repo with node, and the page loads neither.
- `scanner.wasm` is not in the scanner repo's git, so it is not copied. It is built there and put in place with `sync.py built`, as described under The WebAssembly file.

The edits are listed in `PATCHES` and `ADDED` in `sync.py`, and the build outputs in `BUILT`. A sync stops if an edit does not match the source exactly once. The tool copies no subfolders: a `skip` entry that ends in a slash, such as `samples/`, leaves out a whole one, and a subfolder not named that way stops the sync.

## The review line

The eight source pages carry no "reviewed by Andrew Goldstein" line until he has read them (ai-incident-tabletop PR 6, agent-policy-proxy PR 10, hidden-content-scanner PR 2, and the pin check, tripwire tester, confused-deputy lab, gate explorer and priority score pages from the start), and the copies carry the sources' own words. This tool adds no claim and removes none. After he says he has read a page, the source repo's owner puts the line back there. Then run `sync --ref origin/main`, set `reviewed` to `true` for that demo in `sources.json`, and commit both. A test fails if a copy claims a review while its flag is `false`, so a restored line cannot reach the site by accident.

## The WebAssembly file

`playground.wasm` is about 5 MB and is a build output, not something to read. On Dec 29, 2026, `scripts/build-playground.sh --check` ran in agent-policy-proxy at b3b2bd4 with Go 1.27.5. It rebuilt the file, and the bytes matched the committed copy, which is the copy here. The recorded commit has since moved to 65f4936. That change touched only the page, its stylesheet and the proxy's progress log, not the Go code, so the file is the same one. A new version adds another 5 MB to this repo's history, so refresh it only when the proxy's purchase limits change.

`scanner.wasm` is the other one, at 96,282 bytes. The hidden-content-scanner repo does not commit it, so unlike the playground file it cannot be copied from git. On Dec 30, 2026, `scripts/build_wasm.sh` ran in a fresh checkout of hidden-content-scanner at 93d46e9 with `rustc 1.100.1 (20ddd0171 2026-11-25)`. The script builds the library for `wasm32-unknown-unknown` with `--release --locked`, and the project has no crates. A second build with the script's cargo command, from another fresh checkout in a different folder, gave the same bytes, and so did an earlier build in the project's own folder from identical files. The SHA-256 is b07b76aecacf2d827c280dce63173f3e1d12e1fe6112b0c9255ffe0843794b3e. A scan of the strings in the file for home folder paths, names and email addresses found none. It holds the project's relative `src/` file names, paths inside the Rust standard library and its allocator, and the fictional sample texts. `sources.json` records the commit, the command, the toolchain and the size, and `sync.py check` fails if the file changes or if the page files move to a newer commit without a rebuild. To refresh it, build at the new commit with the script, then run `python3 tools/demos/sync.py built hidden-content-scanner FILE --toolchain "$(rustc --version)"`. This tool never builds anything itself, so what it records for the toolchain is what the person who built the file says.

## What the page tests cover

`test_demos.py` also checks every page in `demos/`, not only the copies: a Content-Security-Policy with `default-src 'none'`, no script or style source beyond the site itself, no inline code unless the policy names its exact hash, no event handler or `style` attributes, no external loads, no `innerHTML`, `eval`, sockets or storage, and no em dash or en dash. The only `fetch` calls allowed are the spending limits and scanner pages loading their own `.wasm` file, and a test checks that each names that file and no address.

## Known limits

- First load of the spending limits page downloads about 5 MB. The page says "Loading the checks" until it is ready.
- On a narrow screen the results table is shown as blocks. Some screen readers then read it as plain text instead of a table.
- All eight demos were tested in desktop Chromium, including at phone widths. None was tested on a real phone, with a screen reader, in Safari or in Firefox.
- The pin check page needs the browser's built-in SHA-256, which only exists on https or localhost. On this site it runs over https. If it is missing, the page says so and stops.
- The tripwire tester has its own SHA-256 and its own copy of Python 3.12's character tables, so it does not depend on the browser's. It does need `crypto.getRandomValues`, which every current browser has on any address. Its copy of the checker is tested against the Python in agent-honeypot, and that test needs Python 3.12.
- The confused-deputy lab page needs nothing from the browser beyond JavaScript. It has its own copy of Python's text handling for plain ASCII and stops with an error on a policy value it cannot read exactly, so it never guesses. Its copy of the lab is tested against the Python in aws-confused-deputy-lab on 24,541 generated inputs and on all 64 combinations of the six controls, and that test needs node.
- The gate explorer page needs nothing from the browser beyond JavaScript. Its copy of the three gates is tested against the Python in appsec-pipeline on 27,000 generated reports and 6,400 changed samples, and that test needs node. It differs from the Python in a few small ways that `web/README.md` in that repo lists (the wording of a JSON error, the words NaN and Infinity, how large numbers print). Its "move the line" controls exist only on the page.
- The priority score page needs nothing from the browser beyond JavaScript. Its copy of the scoring rule is tested against the Python in ai-for-x-backbone on 12 sample industries and 2,580 generated cases, compared exactly, and that test needs node and pandas. The industries and numbers on it are made up, so it says nothing about a real industry. Marking a number as not measured and counting a gap as 0 exist only on the page, and the page says so. On a phone the sorted table fits the screen, but the industry names wrap onto several lines.
- The scanner page needs nothing from the browser beyond JavaScript and WebAssembly, and its first load downloads about 96 KB. This site's tests check the file's hash, the commit and toolchain recorded for it, and its WebAssembly header. They do not run it. The project's own node test runs its WebAssembly build on every sample and compares the result with the native program. After you open your own file the sample menu still shows the last sample you picked, while the result shows your file. A clean result means only that the nine rules found nothing, and the page says so.
